// Copyright (c) 2026 Wilson Brous, Ayden Yang, Carter Alfers and Andre Hamghalam,
// trading as Optic.fyi. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Optic-Source-Available
//
// Source-available, not open source. You may read this file to inspect how Optic
// uses its kernel privileges. All other rights are reserved: no use, copying,
// modification, redistribution, or use in a competing product without written
// permission from the copyright holders. See the LICENSE file at the repository root.

//! # opticdrv
//!
//! Non-PnP KMDF driver that exposes `\\.\OpticDrv` and supervises the
//! Optic user-mode service:
//!
//! * the service pings [`IOCTL_OPTIC_HEARTBEAT`][hb] at least every 10 s and
//!   queries [`IOCTL_OPTIC_DRIVER_STATUS`][st] for supervision counters;
//! * a periodic WDF timer fires every 10 s; three consecutive misses persist
//!   a tamper record and write an event-log entry;
//! * the service registers its PID ([`IOCTL_OPTIC_REGISTER_PID`][rp]) and the
//!   driver strips termination rights from user-mode handles to it, so the
//!   service cannot be killed from user mode while SCM stop and system
//!   shutdown (kernel handles, `LocalSystem` callers) still work.
//!
//! [hb]: opticdrv_core::ioctl::IOCTL_OPTIC_HEARTBEAT
//! [st]: opticdrv_core::ioctl::IOCTL_OPTIC_DRIVER_STATUS
//! [rp]: opticdrv_core::ioctl::IOCTL_OPTIC_REGISTER_PID
//!
//!
//! Only the service may talk to the device: the device ACL admits
//! `LocalSystem` and Administrators, and every request is additionally
//! checked for the installed service image path.
//!
//! Design notes, including what this driver deliberately does NOT do, live in
//! `README.md` ("Supervision design").

#![no_std]

extern crate alloc;

extern crate wdk_panic;

use core::{
    ffi::c_void,
    mem::size_of,
    sync::atomic::{AtomicPtr, AtomicUsize, Ordering},
};

use opticdrv_core::{
    heartbeat::{Heartbeat, Tick},
    ioctl::{
        HEARTBEAT_INTERVAL_MS, IOCTL_OPTIC_DRIVER_STATUS, IOCTL_OPTIC_HEARTBEAT,
        IOCTL_OPTIC_REGISTER_PID, RegisterPidRequest,
    },
    protect::{
        CallerFacts, PROCESS_ACCESS_TO_STRIP, Protection, THREAD_ACCESS_TO_STRIP, should_strip,
    },
    wide::ascii_to_utf16,
};
use wdk::println;
use wdk_alloc::WdkAllocator;
use wdk_sys::{
    _WDF_DRIVER_INIT_FLAGS, _WDF_EXECUTION_LEVEL, _WDF_IO_QUEUE_DISPATCH_TYPE,
    _WDF_SYNCHRONIZATION_SCOPE, _WDF_TRI_STATE, DRIVER_OBJECT, HANDLE, IO_ERROR_LOG_PACKET,
    KEY_READ, KEY_WRITE, NTSTATUS, OB_CALLBACK_REGISTRATION, OB_OPERATION_HANDLE_CREATE,
    OB_OPERATION_HANDLE_DUPLICATE, OB_OPERATION_REGISTRATION, OB_PRE_OPERATION_INFORMATION,
    OB_PREOP_CALLBACK_STATUS, PCUNICODE_STRING, PEPROCESS, PETHREAD, PUNICODE_STRING, PVOID,
    PsProcessType, PsThreadType, TOKEN_USER, ULONG, UNICODE_STRING, WDF_DRIVER_CONFIG,
    WDF_IO_QUEUE_CONFIG, WDF_NO_HANDLE, WDF_NO_OBJECT_ATTRIBUTES, WDF_OBJECT_ATTRIBUTES,
    WDF_TIMER_CONFIG, WDFDEVICE, WDFDRIVER, WDFKEY, WDFOBJECT, WDFQUEUE, WDFREQUEST, WDFTIMER,
    call_unsafe_wdf_function_binding,
    ntddk::{
        ExFreePool, IoAllocateErrorLogEntry, IoWriteErrorLogEntry, ObRegisterCallbacks,
        ObUnRegisterCallbacks, ObfDereferenceObject, PsGetCurrentProcessId, PsGetProcessId,
        PsGetThreadProcessId, PsLookupProcessByProcessId, RtlEqualSid, SeLocateProcessImageName,
    },
};

// Not in the ntddk.h bindgen output wdk-sys generates, so declared here with
// their wdm.h signatures. All are ntoskrnl exports. (`SeTokenGetUser` is
// declared in ntifs.h but not exported by ntoskrnl.lib, hence the Zw calls.)
unsafe extern "system" {
    fn PsGetProcessImageFileName(process: PEPROCESS) -> *mut i8;
    fn ZwOpenProcessToken(
        process_handle: HANDLE,
        desired_access: u32,
        token_handle: *mut HANDLE,
    ) -> NTSTATUS;
    fn ZwQueryInformationToken(
        token_handle: HANDLE,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> NTSTATUS;
    fn ZwClose(handle: HANDLE) -> NTSTATUS;
}

#[global_allocator]
static GLOBAL_ALLOCATOR: WdkAllocator = WdkAllocator;

/// Shared by the IOCTL path and the watchdog timer.
static HEARTBEAT: Heartbeat = Heartbeat::new();

/// Termination-protection state: the service PID registered over IOCTL.
static PROTECTION: Protection = Protection::new();

/// Handle from `ObRegisterCallbacks`, for unregistration at unload. Written
/// once at entry; null when registration failed or after unload.
static OB_REGISTRATION_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

/// `S-1-5-18` (`LocalSystem`) as three little-endian words: revision 1,
/// sub-authority count 1, authority 5 (NT), RID 18. Compared against the
/// caller's token user SID with `RtlEqualSid`.
static LOCAL_SYSTEM_SID: [u32; 3] = [0x0000_0101, 0x0500_0000, 18];

/// The `DRIVER_OBJECT` from entry, for error-log entries. Written once at
/// entry, before any IOCTL or timer can run; valid for driver lifetime.
static DRIVER_OBJECT_PTR: AtomicPtr<DRIVER_OBJECT> = AtomicPtr::new(core::ptr::null_mut());

/// The `WDFDRIVER` handle, for registry access from the timer path. Written
/// once at entry; valid for driver lifetime.
static WDF_DRIVER_HANDLE: AtomicUsize = AtomicUsize::new(0);

const STATUS_SUCCESS: NTSTATUS = 0;
/// `0xC0000010` as a signed `NTSTATUS`.
const STATUS_INVALID_DEVICE_REQUEST: NTSTATUS = -1_073_741_808;
/// `0xC0000022` as a signed `NTSTATUS`.
const STATUS_ACCESS_DENIED: NTSTATUS = -1_073_741_790;
/// `FILE_DEVICE_SECURE_OPEN`.
const FILE_DEVICE_SECURE_OPEN: ULONG = 0x0000_0100;
/// `OB_PREOP_SUCCESS` (wdm.h): the pre-operation callback completed normally.
/// Not exported by the generated bindings, hence declared here.
const OB_PREOP_SUCCESS: OB_PREOP_CALLBACK_STATUS = 0;

/// Driver-specific event code logged when the service goes unreachable.
/// Visible in Event Viewer under the `opticdrv` source.
const OPTIC_EVENT_SERVICE_UNREACHABLE: NTSTATUS = 0x0000_1001;

/// Tail of the service's NT image path. The volume prefix varies per machine
/// (`\Device\HarddiskVolumeN\...`), so only this lowercase tail is compared,
/// ASCII case-insensitive.
const SERVICE_IMAGE_SUFFIX: &str = "\\program files\\optic\\optic.exe";

/// Declares `static $name: [u16; _]` holding `$text` as UTF-16 (no terminator).
macro_rules! wide {
    ($name:ident, $text:literal) => {
        static $name: [u16; $text.len()] = ascii_to_utf16::<{ $text.len() }>($text);
    };
}

wide!(DEVICE_NAME, "\\Device\\OpticDrv");
wide!(SYMLINK_NAME, "\\DosDevices\\OpticDrv");
wide!(REG_TAMPER_EVENTS, "TamperEvents");
// SYSTEM and Administrators only: the service runs as LocalSystem.
wide!(DEVICE_SDDL, "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
// Altitude for the object callbacks. Unique to this driver; ordering has no
// meaning for `ObRegisterCallbacks` (unlike minifilters).
wide!(OB_ALTITUDE, "1000");

/// Borrows a static UTF-16 buffer as a `UNICODE_STRING`.
///
/// Contract: the buffer is `'static`, so the returned pointer never dangles;
/// the kernel only reads through it.
fn unicode_string(buffer: &'static [u16]) -> UNICODE_STRING {
    let bytes = u16::try_from(core::mem::size_of_val(buffer))
        .expect("UNICODE_STRING buffers are at most 65535 bytes");
    UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: buffer.as_ptr().cast_mut(),
    }
}

/// The `Size` field WDF expects for a config struct. Every WDF struct is far
/// below `ULONG::MAX` bytes; the assert proves it at compile time, so the
/// cast below cannot truncate. (This is the pattern from Microsoft's own
/// `sample-kmdf-driver`: clippy cannot evaluate the assert, hence the allow.)
#[allow(clippy::cast_possible_truncation)]
const fn wdf_struct_size<T>() -> ULONG {
    const {
        assert!(size_of::<T>() <= ULONG::MAX as usize);
    }
    size_of::<T>() as ULONG
}

/// `WDF_OBJECT_ATTRIBUTES_INIT` (an inline function in the headers, so not bound).
fn object_attributes() -> WDF_OBJECT_ATTRIBUTES {
    WDF_OBJECT_ATTRIBUTES {
        Size: wdf_struct_size::<WDF_OBJECT_ATTRIBUTES>(),
        ExecutionLevel: _WDF_EXECUTION_LEVEL::WdfExecutionLevelInheritFromParent,
        SynchronizationScope: _WDF_SYNCHRONIZATION_SCOPE::WdfSynchronizationScopeInheritFromParent,
        ..WDF_OBJECT_ATTRIBUTES::default()
    }
}

/// [`object_attributes`] with callbacks forced to run at `PASSIVE_LEVEL`.
///
/// Contract: the parent chain must also be passive-level (a passive child of a
/// dispatch-level parent is rejected by the framework).
fn passive_object_attributes() -> WDF_OBJECT_ATTRIBUTES {
    WDF_OBJECT_ATTRIBUTES {
        ExecutionLevel: _WDF_EXECUTION_LEVEL::WdfExecutionLevelPassive,
        ..object_attributes()
    }
}

/// Driver unload callback. Required by WDF for non-PnP drivers; WDF deletes the
/// control device and timer itself. The object callbacks are unregistered
/// here, before unload completes, so no callback can fire into a dead driver.
extern "C" fn evt_driver_unload(_driver: WDFDRIVER) {
    let handle = OB_REGISTRATION_HANDLE.swap(core::ptr::null_mut(), Ordering::AcqRel);
    if !handle.is_null() {
        // SAFETY: `handle` came from `ObRegisterCallbacks` at entry and is
        // unregistered exactly once (the swap clears the stash).
        unsafe {
            ObUnRegisterCallbacks(handle);
        }
    }
    PROTECTION.register(0);
    println!("opticdrv: unloaded");
}

/// Driver entry point.
///
/// # Safety
/// Called once by the kernel with a valid driver object and registry path.
// SAFETY: "DriverEntry" is the symbol the kernel loader looks up; nothing else exports it.
#[unsafe(export_name = "DriverEntry")]
pub unsafe extern "system" fn driver_entry(
    driver: &mut DRIVER_OBJECT,
    registry_path: PCUNICODE_STRING,
) -> NTSTATUS {
    let driver_ptr: *mut DRIVER_OBJECT = driver;
    DRIVER_OBJECT_PTR.store(driver_ptr, Ordering::Release);
    let mut config = WDF_DRIVER_CONFIG {
        Size: wdf_struct_size::<WDF_DRIVER_CONFIG>(),
        DriverInitFlags: _WDF_DRIVER_INIT_FLAGS::WdfDriverInitNonPnpDriver as ULONG,
        // Mandatory for non-PnP drivers: WdfDriverCreate fails with
        // STATUS_INVALID_PARAMETER (StartService error 87) without it.
        EvtDriverUnload: Some(evt_driver_unload),
        ..WDF_DRIVER_CONFIG::default()
    };
    let mut wdf_driver: WDFDRIVER = core::ptr::null_mut();

    // SAFETY: `driver` and `registry_path` come from the kernel, `config` is a
    // fully initialised WDF_DRIVER_CONFIG, and `wdf_driver` is a valid out pointer.
    let status = unsafe {
        call_unsafe_wdf_function_binding!(
            WdfDriverCreate,
            driver_ptr,
            registry_path,
            WDF_NO_OBJECT_ATTRIBUTES,
            &raw mut config,
            &raw mut wdf_driver,
        )
    };
    if !wdk::nt_success(status) {
        println!("opticdrv: WdfDriverCreate failed: {status:#x}");
        return status;
    }
    WDF_DRIVER_HANDLE.store(wdf_driver as usize, Ordering::Release);

    // Best-effort: without callbacks the heartbeat supervision still runs,
    // and the service simply stays killable until the next driver load.
    if let Err(status) = register_process_protection() {
        println!("opticdrv: process protection registration failed: {status:#x}");
    }

    // Best-effort: a missing key just means no outage was ever recorded.
    HEARTBEAT.seed_tamper_events(read_tamper_events(wdf_driver));

    match create_control_device(wdf_driver) {
        Ok(()) => {
            println!("opticdrv: started");
            STATUS_SUCCESS
        }
        Err(status) => {
            println!("opticdrv: control device setup failed: {status:#x}");
            status
        }
    }
}

/// Maps an `NTSTATUS` to `Err` unless it indicates success.
fn check(status: NTSTATUS) -> Result<(), NTSTATUS> {
    if wdk::nt_success(status) {
        Ok(())
    } else {
        Err(status)
    }
}

/// Creates `\Device\OpticDrv`, its DOS symlink, the IOCTL queue and the watchdog timer.
///
/// Postcondition on `Ok`: the device accepts IOCTLs and the timer is running.
/// On `Err` the framework deletes any partially created objects at driver unload.
fn create_control_device(driver: WDFDRIVER) -> Result<(), NTSTATUS> {
    let sddl = unicode_string(&DEVICE_SDDL);
    // SAFETY: `driver` is the handle returned by WdfDriverCreate; `sddl` outlives the call.
    let mut init = unsafe {
        call_unsafe_wdf_function_binding!(WdfControlDeviceInitAllocate, driver, &raw const sddl)
    };
    if init.is_null() {
        return Err(-1_073_741_670); // STATUS_INSUFFICIENT_RESOURCES (0xC000009A)
    }

    // SAFETY: `init` is the non-null init structure just allocated.
    unsafe {
        call_unsafe_wdf_function_binding!(
            WdfDeviceInitSetCharacteristics,
            init,
            FILE_DEVICE_SECURE_OPEN,
            0u8
        );
    }

    let name = unicode_string(&DEVICE_NAME);
    // SAFETY: `init` is valid and `name` outlives the call.
    check(unsafe {
        call_unsafe_wdf_function_binding!(WdfDeviceInitAssignName, init, &raw const name)
    })?;

    let mut device: WDFDEVICE = core::ptr::null_mut();
    // Passive execution level: the IOCTL handler queries process image names and the
    // watchdog timer writes the registry; both are illegal above PASSIVE_LEVEL. The
    // queue and timer inherit this level from the device.
    let mut device_attributes = passive_object_attributes();
    // SAFETY: `init` is valid (the framework consumes it on success or failure),
    // `device_attributes` is initialised and `device` is a valid out pointer.
    check(unsafe {
        call_unsafe_wdf_function_binding!(
            WdfDeviceCreate,
            &raw mut init,
            &raw mut device_attributes,
            &raw mut device,
        )
    })?;

    let symlink = unicode_string(&SYMLINK_NAME);
    // SAFETY: `device` was just created; `symlink` outlives the call.
    check(unsafe {
        call_unsafe_wdf_function_binding!(WdfDeviceCreateSymbolicLink, device, &raw const symlink)
    })?;

    let mut queue_config = WDF_IO_QUEUE_CONFIG {
        Size: wdf_struct_size::<WDF_IO_QUEUE_CONFIG>(),
        DispatchType: _WDF_IO_QUEUE_DISPATCH_TYPE::WdfIoQueueDispatchParallel,
        PowerManaged: _WDF_TRI_STATE::WdfUseDefault,
        DefaultQueue: 1,
        EvtIoDeviceControl: Some(evt_io_device_control),
        ..WDF_IO_QUEUE_CONFIG::default()
    };
    // SAFETY: `device` is valid, `queue_config` is initialised, the optional
    // queue handle out parameter is null.
    check(unsafe {
        call_unsafe_wdf_function_binding!(
            WdfIoQueueCreate,
            device,
            &raw mut queue_config,
            WDF_NO_OBJECT_ATTRIBUTES,
            WDF_NO_HANDLE.cast::<WDFQUEUE>(),
        )
    })?;

    let mut timer_config = WDF_TIMER_CONFIG {
        Size: wdf_struct_size::<WDF_TIMER_CONFIG>(),
        EvtTimerFunc: Some(evt_watchdog_timer),
        Period: 0,
        AutomaticSerialization: 0,
        ..WDF_TIMER_CONFIG::default()
    };
    let mut timer_attributes = passive_object_attributes();
    timer_attributes.ParentObject = device as WDFOBJECT;
    let mut timer: WDFTIMER = core::ptr::null_mut();
    // SAFETY: configs are initialised, the parent is the live device, `timer` is a valid out pointer.
    check(unsafe {
        call_unsafe_wdf_function_binding!(
            WdfTimerCreate,
            &raw mut timer_config,
            &raw mut timer_attributes,
            &raw mut timer,
        )
    })?;

    // SAFETY: `timer` was just created. A fresh timer is never already
    // running; the return only matters when restarting a live timer.
    let _was_running =
        unsafe { call_unsafe_wdf_function_binding!(WdfTimerStart, timer, watchdog_due_time()) };

    // SAFETY: `device` is fully configured; this opens it to I/O.
    unsafe {
        call_unsafe_wdf_function_binding!(WdfControlFinishInitializing, device);
    }
    Ok(())
}

/// Watchdog: once per interval, checks whether the service pinged. On the
/// threshold-crossing tick the outage is persisted and reported.
extern "C" fn evt_watchdog_timer(timer: WDFTIMER) {
    match HEARTBEAT.tick() {
        Tick::ServiceAlive { sequence } => {
            println!("opticdrv: heartbeat #{sequence}: service alive");
        }
        Tick::ServiceMissed {
            sequence,
            missed_total,
        } => {
            println!("opticdrv: heartbeat #{sequence}: service MISSED ({missed_total} total)");
        }
        Tick::ThresholdCrossed {
            sequence,
            missed_total,
            tamper_events,
        } => {
            println!(
                "opticdrv: heartbeat #{sequence}: service UNREACHABLE ({missed_total} misses, tamper record #{tamper_events})"
            );
            persist_tamper_events(tamper_events);
            // Saturating: the event id only needs to be unique-ish, and a
            // sequence past u32::MAX must not wrap onto an earlier one.
            write_service_unreachable_event(u32::try_from(sequence).unwrap_or(u32::MAX));
        }
    }
    // One-shot re-arm: a passive-level timer cannot be periodic (the framework
    // rejects it with STATUS_NOT_SUPPORTED, StartService error 50).
    // SAFETY: `timer` is the live timer this callback was invoked for.
    let _was_running =
        unsafe { call_unsafe_wdf_function_binding!(WdfTimerStart, timer, watchdog_due_time()) };
}

/// Relative due time of the next watchdog tick: negative, in 100 ns units.
fn watchdog_due_time() -> i64 {
    -i64::from(HEARTBEAT_INTERVAL_MS) * 10_000
}

/// Handles the service IOCTLs. The caller is verified first: anything but
/// the service gets `STATUS_ACCESS_DENIED`, unknown codes get
/// `STATUS_INVALID_DEVICE_REQUEST`.
extern "C" fn evt_io_device_control(
    _queue: WDFQUEUE,
    request: WDFREQUEST,
    _output_buffer_length: usize,
    _input_buffer_length: usize,
    io_control_code: ULONG,
) {
    if !verify_caller(request) {
        complete(request, STATUS_ACCESS_DENIED, 0);
        return;
    }
    if io_control_code == IOCTL_OPTIC_HEARTBEAT {
        complete_with_bytes(request, &HEARTBEAT.record_ping().to_bytes());
    } else if io_control_code == IOCTL_OPTIC_DRIVER_STATUS {
        let mut status = HEARTBEAT.status();
        status.protected_pid = PROTECTION.pid();
        complete_with_bytes(request, &status.to_bytes());
    } else if io_control_code == IOCTL_OPTIC_REGISTER_PID {
        handle_register_pid(request);
    } else {
        complete(request, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
}

/// Copies `bytes` into the request's output buffer and completes it.
/// A too-small caller buffer fails with the framework's status.
fn complete_with_bytes(request: WDFREQUEST, bytes: &[u8]) {
    let mut buffer: PVOID = core::ptr::null_mut();
    // SAFETY: `request` is a live request owned by this callback; the out
    // pointer is valid and the optional length pointer is null.
    let status = unsafe {
        call_unsafe_wdf_function_binding!(
            WdfRequestRetrieveOutputBuffer,
            request,
            bytes.len(),
            &raw mut buffer,
            core::ptr::null_mut::<usize>(),
        )
    };
    if !wdk::nt_success(status) {
        complete(request, status, 0);
        return;
    }
    // SAFETY: WDF guarantees `buffer` is writable for at least `bytes.len()`
    // bytes (the minimum requested above); `bytes` is a live Rust slice.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer.cast::<u8>(), bytes.len());
    }
    complete(request, STATUS_SUCCESS, bytes.len() as u64);
}

/// Operation registrations handed to `ObRegisterCallbacks`. Written once at
/// entry, before registration; the kernel reads it for the driver lifetime.
static mut OPERATION_REGISTRATIONS: [OB_OPERATION_REGISTRATION; 2] = [
    OB_OPERATION_REGISTRATION {
        ObjectType: core::ptr::null_mut(),
        Operations: 0,
        PreOperation: None,
        PostOperation: None,
    },
    OB_OPERATION_REGISTRATION {
        ObjectType: core::ptr::null_mut(),
        Operations: 0,
        PreOperation: None,
        PostOperation: None,
    },
];

/// Registers the object callbacks that strip termination rights from
/// user-mode handles to the protected service process.
///
/// Postcondition on `Ok`: callbacks are live and the handle is stashed for
/// unregistration at unload.
fn register_process_protection() -> Result<(), NTSTATUS> {
    // SAFETY: `PsProcessType` is a kernel-owned static.
    let process_type = unsafe { PsProcessType };
    // SAFETY: `PsThreadType` is a kernel-owned static.
    let thread_type = unsafe { PsThreadType };
    // SAFETY: written once at entry, before `ObRegisterCallbacks`; no
    // callback can run until registration succeeds below.
    unsafe {
        OPERATION_REGISTRATIONS[0] = OB_OPERATION_REGISTRATION {
            ObjectType: process_type,
            Operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
            PreOperation: Some(pre_operation),
            PostOperation: None,
        };
    }
    // SAFETY: same static, second entry.
    unsafe {
        OPERATION_REGISTRATIONS[1] = OB_OPERATION_REGISTRATION {
            ObjectType: thread_type,
            Operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
            PreOperation: Some(pre_operation),
            PostOperation: None,
        };
    }
    let mut registration = OB_CALLBACK_REGISTRATION {
        // OB_FLT_REGISTRATION_VERSION.
        Version: 0x0100,
        OperationRegistrationCount: 2,
        Altitude: unicode_string(&OB_ALTITUDE),
        RegistrationContext: core::ptr::null_mut(),
        OperationRegistration: core::ptr::addr_of_mut!(OPERATION_REGISTRATIONS).cast(),
    };
    let mut handle: PVOID = core::ptr::null_mut();
    // SAFETY: `registration` is fully initialised; the operations array is a
    // static that outlives the registration; `handle` is a valid out pointer.
    let status = unsafe { ObRegisterCallbacks(&raw mut registration, &raw mut handle) };
    check(status)?;
    OB_REGISTRATION_HANDLE.store(handle, Ordering::Release);
    Ok(())
}

/// Object pre-operation callback: strips termination rights from user-mode
/// handles to the protected process. Kernel handles, `LocalSystem` callers
/// (SCM stop, system shutdown) and the protected process itself keep their
/// rights; see [`should_strip`].
///
/// # Safety
/// Called by the object manager with a valid `information` pointer for the
/// duration of the call, in the caller's context at `PASSIVE_LEVEL`.
extern "C" fn pre_operation(
    _context: *mut c_void,
    information: *mut OB_PRE_OPERATION_INFORMATION,
) -> OB_PREOP_CALLBACK_STATUS {
    // SAFETY: per the `ObRegisterCallbacks` contract, `information` and its
    // `Parameters` are valid for the duration of this call.
    let info = unsafe { &*information };
    let operation = info.Operation;
    let registered = PROTECTION.pid();
    if registered == 0 {
        return OB_PREOP_SUCCESS;
    }
    // SAFETY: `PsProcessType` is a kernel-owned static.
    let process_type_ptr = unsafe { PsProcessType };
    // SAFETY: `process_type_ptr` points at the kernel's process-type variable.
    let process_type = unsafe { *process_type_ptr };
    // SAFETY: `PsThreadType` is a kernel-owned static.
    let thread_type_ptr = unsafe { PsThreadType };
    // SAFETY: `thread_type_ptr` points at the kernel's thread-type variable.
    let thread_type = unsafe { *thread_type_ptr };
    let (target_pid, target_process, mask) = if info.ObjectType == process_type {
        let process = info.Object as PEPROCESS;
        // SAFETY: `Object` is the process being opened, referenced by the
        // handle operation for the duration of this call.
        let pid = handle_to_pid(unsafe { PsGetProcessId(process) });
        (pid, Some(process), PROCESS_ACCESS_TO_STRIP)
    } else if info.ObjectType == thread_type {
        let thread = info.Object as PETHREAD;
        // SAFETY: `Object` is the thread being opened.
        let pid = handle_to_pid(unsafe { PsGetThreadProcessId(thread) });
        (pid, None, THREAD_ACCESS_TO_STRIP)
    } else {
        return OB_PREOP_SUCCESS;
    };
    if target_pid != registered {
        return OB_PREOP_SUCCESS;
    }
    let name_matches = match target_process {
        Some(process) => image_name_is_service(process),
        None => thread_process_image_is_service(target_pid),
    };
    if !PROTECTION.is_protected(target_pid, name_matches) {
        return OB_PREOP_SUCCESS;
    }
    // SAFETY: the callback runs in the caller's context.
    let current_pid = handle_to_pid(unsafe { PsGetCurrentProcessId() });
    // SAFETY: `Flags` is the union's plain-data member; bit 0 is `KernelHandle`.
    let is_kernel_handle = unsafe { info.__bindgen_anon_1.Flags } & 1 != 0;
    let caller = CallerFacts {
        is_self: current_pid == target_pid,
        is_kernel_handle,
        is_system: caller_is_system(),
    };
    if should_strip(true, caller) {
        // SAFETY: `Parameters` is valid alongside `information` (above).
        let parameters = unsafe { &mut *info.Parameters };
        if operation == OB_OPERATION_HANDLE_CREATE {
            // SAFETY: union field access; `Parameters` valid per contract.
            let desired = unsafe { parameters.CreateHandleInformation.DesiredAccess };
            parameters.CreateHandleInformation.DesiredAccess = desired & !mask;
        } else if operation == OB_OPERATION_HANDLE_DUPLICATE {
            // SAFETY: union field access; `Parameters` valid per contract.
            let desired = unsafe { parameters.DuplicateHandleInformation.DesiredAccess };
            parameters.DuplicateHandleInformation.DesiredAccess = desired & !mask;
        }
    }
    OB_PREOP_SUCCESS
}

/// Handles [`IOCTL_OPTIC_REGISTER_PID`]: records the caller's PID as the
/// protected process. The caller was already verified as the installed
/// service; the supplied PID must also be the caller's own, so a compromised
/// service cannot protect (or frame) another process.
fn handle_register_pid(request: WDFREQUEST) {
    let mut buffer: PVOID = core::ptr::null_mut();
    // SAFETY: `request` is a live request owned by this callback; the out
    // pointers are valid and the optional length pointer is null.
    let status = unsafe {
        call_unsafe_wdf_function_binding!(
            WdfRequestRetrieveInputBuffer,
            request,
            RegisterPidRequest::WIRE_SIZE,
            &raw mut buffer,
            core::ptr::null_mut::<usize>(),
        )
    };
    if !wdk::nt_success(status) {
        complete(request, status, 0);
        return;
    }
    if buffer.is_null() {
        complete(request, STATUS_INVALID_DEVICE_REQUEST, 0);
        return;
    }
    // SAFETY: WDF guarantees at least `WIRE_SIZE` readable bytes at `buffer`.
    let bytes =
        unsafe { core::slice::from_raw_parts(buffer.cast::<u8>(), RegisterPidRequest::WIRE_SIZE) };
    let Ok(parsed) = RegisterPidRequest::from_bytes(bytes) else {
        complete(request, STATUS_INVALID_DEVICE_REQUEST, 0);
        return;
    };
    // SAFETY: `request` is a live request owned by this callback.
    let requestor: u32 =
        unsafe { call_unsafe_wdf_function_binding!(WdfRequestGetRequestorProcessId, request) };
    if parsed.pid == 0 || parsed.pid != requestor {
        complete(request, STATUS_ACCESS_DENIED, 0);
        return;
    }
    PROTECTION.register(parsed.pid);
    complete(request, STATUS_SUCCESS, 0);
}

/// True when the calling process runs as `LocalSystem` (the Service Control
/// Manager, `wininit`, `csrss`): those callers keep termination rights so
/// Windows can still stop the service and shut down.
fn caller_is_system() -> bool {
    // `TOKEN_QUERY` (winnt.h) and `TokenUser` (TOKEN_INFORMATION_CLASS).
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    // NtCurrentProcess pseudo-handle: the callback runs in the caller's
    // context, so this opens the caller's own token.
    let current_process: HANDLE = -1isize as HANDLE;
    let mut token_handle: HANDLE = core::ptr::null_mut();
    // SAFETY: `current_process` is the pseudo-handle; `token_handle` is a
    // valid out pointer.
    let status = unsafe { ZwOpenProcessToken(current_process, TOKEN_QUERY, &raw mut token_handle) };
    if !wdk::nt_success(status) || token_handle.is_null() {
        return false;
    }
    // TOKEN_USER plus the SID that follows it fits comfortably in 256 bytes
    // (SECURITY_MAX_SID_SIZE is 68).
    let mut buffer = [0u8; 256];
    let mut returned: u32 = 0;
    let buffer_len = u32::try_from(buffer.len()).unwrap_or(0);
    // SAFETY: `token_handle` is open; `buffer` is writable for its full length.
    let status = unsafe {
        ZwQueryInformationToken(
            token_handle,
            TOKEN_USER_CLASS,
            buffer.as_mut_ptr().cast(),
            buffer_len,
            &raw mut returned,
        )
    };
    // SAFETY: `token_handle` was opened above and is closed exactly once.
    unsafe {
        ZwClose(token_handle);
    }
    if !wdk::nt_success(status) {
        return false;
    }
    // SAFETY: `buffer` now holds a TOKEN_USER; the SID follows the struct.
    let token_user = unsafe { buffer.as_ptr().cast::<TOKEN_USER>().read_unaligned() };
    let user_sid = token_user.User.Sid;
    if user_sid.is_null() {
        return false;
    }
    // SAFETY: both SIDs are valid: the queried one in `buffer` and the static.
    let equal = unsafe {
        RtlEqualSid(
            user_sid,
            LOCAL_SYSTEM_SID.as_ptr().cast_mut().cast::<c_void>(),
        )
    };
    equal != 0
}

/// True when `process`'s image name is `optic.exe` (case-insensitive).
///
/// Contract: `process` is referenced by the caller for the duration of the
/// call. The EPROCESS image name is a NUL-terminated ANSI string of at most
/// 15 bytes, so the terminator check rejects longer names sharing the prefix.
fn image_name_is_service(process: PEPROCESS) -> bool {
    const EXPECTED: &[u8] = b"optic.exe";
    // SAFETY: `process` is referenced (see contract); the returned pointer
    // borrows the EPROCESS image-name field.
    let name = unsafe { PsGetProcessImageFileName(process) };
    if name.is_null() {
        return false;
    }
    for (index, &expected) in EXPECTED.iter().enumerate() {
        // SAFETY: the image-name field is NUL-terminated within its bounds;
        // `index` stays within the expected name's length.
        let byte_ptr = unsafe { name.add(index) };
        // SAFETY: `byte_ptr` points into the NUL-terminated field (above).
        let actual = u8::try_from(unsafe { *byte_ptr }).unwrap_or(0);
        if actual.to_ascii_lowercase() != expected {
            return false;
        }
    }
    // SAFETY: same NUL-terminated field; the byte after the expected name
    // must be the terminator.
    let terminator_ptr = unsafe { name.add(EXPECTED.len()) };
    // SAFETY: `terminator_ptr` points into the field (above).
    let terminator = unsafe { *terminator_ptr };
    terminator == 0
}

/// True when the process with `pid` is the service image. Used for thread
/// objects, whose owning process must be looked up by PID.
fn thread_process_image_is_service(pid: u32) -> bool {
    let mut process: PEPROCESS = core::ptr::null_mut();
    let pid_handle: HANDLE = pid as HANDLE;
    // SAFETY: on success we own one reference, released below.
    let status = unsafe { PsLookupProcessByProcessId(pid_handle, &raw mut process) };
    if !wdk::nt_success(status) || process.is_null() {
        return false;
    }
    let matches = image_name_is_service(process);
    // SAFETY: balances the reference from `PsLookupProcessByProcessId`.
    unsafe {
        ObfDereferenceObject(process.cast());
    }
    matches
}

/// Converts a process/thread `HANDLE` (really a PID) to `u32`; 0 on overflow.
fn handle_to_pid(handle: HANDLE) -> u32 {
    u32::try_from(handle as usize).unwrap_or(0)
}

/// True only when the request comes from the installed Optic service: the
/// calling process's NT image path must end with [`SERVICE_IMAGE_SUFFIX`].
/// A renamed copy elsewhere fails the path; running code from the installed
/// image requires injecting into the service process itself. (The
/// short-name/session-id helpers are not exposed by `wdk-sys`, so the full
/// path query is used instead.)
fn verify_caller(request: WDFREQUEST) -> bool {
    // SAFETY: `request` is a live request owned by this callback.
    let pid: u32 =
        unsafe { call_unsafe_wdf_function_binding!(WdfRequestGetRequestorProcessId, request) };
    let mut process: PEPROCESS = core::ptr::null_mut();
    let pid_handle: HANDLE = pid as HANDLE;
    // SAFETY: `pid` came from WDF; on success we own one reference, released below.
    let status = unsafe { PsLookupProcessByProcessId(pid_handle, &raw mut process) };
    if !wdk::nt_success(status) || process.is_null() {
        return false;
    }
    let mut image_name: PUNICODE_STRING = core::ptr::null_mut();
    // SAFETY: `process` is referenced; on success we own the string, freed below.
    let status = unsafe { SeLocateProcessImageName(process, &raw mut image_name) };
    // SAFETY: `image_name` is either null or the owned string from the call above.
    let ok = wdk::nt_success(status) && unsafe { image_path_matches(image_name) };
    if !image_name.is_null() {
        // SAFETY: balances the allocation from `SeLocateProcessImageName`.
        unsafe {
            ExFreePool(image_name.cast());
        }
    }
    // SAFETY: balances the reference from `PsLookupProcessByProcessId`.
    unsafe {
        ObfDereferenceObject(process.cast());
    }
    ok
}

/// True when the image path ends with [`SERVICE_IMAGE_SUFFIX`], ASCII
/// case-insensitive. A null or short path is false, never a fault.
///
/// # Safety
/// `name` must be null or point to a valid `UNICODE_STRING`.
unsafe fn image_path_matches(name: PUNICODE_STRING) -> bool {
    if name.is_null() {
        return false;
    }
    // SAFETY: `name` is non-null and valid by contract.
    let length = unsafe { (*name).Length as usize / size_of::<u16>() };
    // SAFETY: same as above.
    let buffer = unsafe { (*name).Buffer };
    if buffer.is_null() || length < SERVICE_IMAGE_SUFFIX.len() {
        return false;
    }
    // SAFETY: a `UNICODE_STRING` buffer is valid for `Length` bytes (`length`
    // u16 units) by contract, and `buffer` was checked non-null above.
    let units = unsafe { core::slice::from_raw_parts(buffer, length) };
    let suffix = SERVICE_IMAGE_SUFFIX.as_bytes();
    units[length - suffix.len()..]
        .iter()
        .zip(suffix)
        .all(|(&unit, &want)| u8::try_from(unit).is_ok_and(|b| b.to_ascii_lowercase() == want))
}

/// Reads the persisted threshold-crossing count from the driver's
/// `Parameters` registry key. Best-effort: any failure (missing key on a
/// first install included) yields 0.
fn read_tamper_events(driver: WDFDRIVER) -> u32 {
    let Ok(key) = open_parameters_key(driver) else {
        return 0;
    };
    let name = unicode_string(&REG_TAMPER_EVENTS);
    let mut value: ULONG = 0;
    // SAFETY: `key` is open; `name` outlives the call; `value` is a valid out pointer.
    let status = unsafe {
        call_unsafe_wdf_function_binding!(
            WdfRegistryQueryULong,
            key,
            &raw const name,
            &raw mut value
        )
    };
    close_key(key);
    if wdk::nt_success(status) { value } else { 0 }
}

/// Persists the threshold-crossing count. Best-effort: failures only log.
/// The driver handle comes from the entry-time stash because the timer path
/// receives no driver handle of its own.
fn persist_tamper_events(tamper_events: u32) {
    let driver = WDF_DRIVER_HANDLE.load(Ordering::Acquire) as WDFDRIVER;
    if driver.is_null() {
        return;
    }
    let key = open_parameters_key(driver).inspect_err(|status| {
        println!("opticdrv: cannot open Parameters key: {status:#x}");
    });
    let Ok(key) = key else {
        return;
    };
    let name = unicode_string(&REG_TAMPER_EVENTS);
    // SAFETY: `key` is open and `name` outlives the call.
    let status = unsafe {
        call_unsafe_wdf_function_binding!(
            WdfRegistryAssignULong,
            key,
            &raw const name,
            tamper_events
        )
    };
    close_key(key);
    if !wdk::nt_success(status) {
        println!("opticdrv: cannot persist tamper record: {status:#x}");
    }
}

/// Opens (creating if needed) `HKLM\...\Services\opticdrv\Parameters`.
fn open_parameters_key(driver: WDFDRIVER) -> Result<WDFKEY, NTSTATUS> {
    let mut key: WDFKEY = core::ptr::null_mut();
    // SAFETY: `driver` is the live entry-time handle; `key` is a valid out pointer.
    check(unsafe {
        call_unsafe_wdf_function_binding!(
            WdfDriverOpenParametersRegistryKey,
            driver,
            KEY_READ | KEY_WRITE,
            WDF_NO_OBJECT_ATTRIBUTES,
            &raw mut key,
        )
    })?;
    Ok(key)
}

/// Closes a key from [`open_parameters_key`].
fn close_key(key: WDFKEY) {
    // SAFETY: `key` is open and not used after this call.
    unsafe {
        call_unsafe_wdf_function_binding!(WdfRegistryClose, key);
    }
}

/// Writes one `opticdrv` event-log entry for a service outage. Best-effort:
/// allocation failure or a missing driver object silently skips the entry.
/// The I/O manager owns (and frees) the packet after the write call.
fn write_service_unreachable_event(unique: u32) {
    let driver = DRIVER_OBJECT_PTR.load(Ordering::Acquire);
    if driver.is_null() {
        return;
    }
    let size = size_of::<IO_ERROR_LOG_PACKET>();
    let Ok(size_u8) = u8::try_from(size) else {
        return;
    };
    let driver_ptr: PVOID = driver.cast();
    // SAFETY: the driver object is valid for driver lifetime; the size fits `UCHAR`.
    let entry = unsafe { IoAllocateErrorLogEntry(driver_ptr, size_u8) };
    if entry.is_null() {
        return;
    }
    // SAFETY: `entry` is our fresh packet; zeroing `size` bytes is exact.
    unsafe {
        entry.cast::<u8>().write_bytes(0, size);
    }
    // SAFETY: `entry` is a valid packet; the borrow ends before the write call below.
    let packet = unsafe { &mut *entry.cast::<IO_ERROR_LOG_PACKET>() };
    packet.ErrorCode = OPTIC_EVENT_SERVICE_UNREACHABLE;
    packet.UniqueErrorValue = unique;
    // SAFETY: `entry` was just allocated and filled; ownership passes to the I/O manager.
    unsafe {
        IoWriteErrorLogEntry(entry);
    }
}

/// Completes `request` with `status` and `information` bytes transferred.
fn complete(request: WDFREQUEST, status: NTSTATUS, information: u64) {
    // SAFETY: every caller passes a live request it has not completed yet.
    unsafe {
        call_unsafe_wdf_function_binding!(
            WdfRequestCompleteWithInformation,
            request,
            status,
            information,
        );
    }
}
