// Copyright (c) 2026 Wilson Brous, Ayden Yang, Carter Alfers and Andre Hamghalam,
// trading as Optic.fyi. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Optic-Source-Available
//
// Source-available, not open source. You may read this file to inspect how Optic
// uses its kernel privileges. All other rights are reserved: no use, copying,
// modification, redistribution, or use in a competing product without written
// permission from the copyright holders. See the LICENSE file at the repository root.

//! Termination-protection bookkeeping, independent of WDK so it is unit-testable.
//!
//! The service registers its own PID once ([`crate::ioctl::IOCTL_OPTIC_REGISTER_PID`]);
//! the driver's object callbacks then strip termination rights from user-mode
//! handles to that process. This module owns the registered PID and the pure
//! strip/allow decision; the WDK shell supplies the caller facts (kernel
//! handle, SYSTEM token, self) and applies the access mask.

use core::sync::atomic::{AtomicU32, Ordering};

/// `PROCESS_TERMINATE` (winnt.h).
pub const PROCESS_TERMINATE: u32 = 0x0001;
/// `PROCESS_SUSPEND_RESUME` (winnt.h): suspending the service is a soft kill.
pub const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
/// `THREAD_TERMINATE` (winnt.h).
pub const THREAD_TERMINATE: u32 = 0x0001;

/// Access bits stripped from user-mode process handles to the protected process.
pub const PROCESS_ACCESS_TO_STRIP: u32 = PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME;
/// Access bits stripped from user-mode thread handles to the protected process.
pub const THREAD_ACCESS_TO_STRIP: u32 = THREAD_TERMINATE;

/// The registered protected PID (0 = none registered).
///
/// Written by the IOCTL path, read by the object callbacks. Lock-free: the
/// callbacks must never block.
#[derive(Debug)]
pub struct Protection {
    pid: AtomicU32,
}

impl Protection {
    /// Creates an empty protection state: nothing is protected.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pid: AtomicU32::new(0),
        }
    }

    /// Registers `pid` as the protected process. Registering 0 clears the
    /// registration (the service is gone or never registered).
    pub fn register(&self, pid: u32) {
        self.pid.store(pid, Ordering::Release);
    }

    /// The currently registered protected PID, or 0 when none is registered.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid.load(Ordering::Acquire)
    }

    /// True when `pid` is the registered process and its image name matched
    /// the service image. The name check guards against PID reuse after the
    /// service exits: an unrelated process that inherits the PID is not
    /// protected.
    #[must_use]
    pub fn is_protected(&self, pid: u32, image_name_matches: bool) -> bool {
        pid != 0 && pid == self.pid() && image_name_matches
    }
}

impl Default for Protection {
    fn default() -> Self {
        Self::new()
    }
}

/// Facts about the caller opening a handle, supplied by the WDK shell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallerFacts {
    /// The caller is the protected process itself.
    pub is_self: bool,
    /// The handle is a kernel handle (system shutdown, session teardown).
    pub is_kernel_handle: bool,
    /// The caller's token is `LocalSystem` (the Service Control Manager).
    pub is_system: bool,
}

/// Decides whether the callbacks strip termination rights from a handle.
///
/// Contract: strip only for a protected target opened by a user-mode caller
/// that is neither the protected process itself nor a `LocalSystem` process.
/// Kernel handles (system shutdown, session teardown) and SYSTEM callers
/// (the Service Control Manager stopping or force-killing a hung service)
/// always keep their rights, so Windows can still shut the service down.
#[must_use]
pub fn should_strip(target_is_protected: bool, caller: CallerFacts) -> bool {
    target_is_protected && !caller.is_self && !caller.is_kernel_handle && !caller.is_system
}

#[cfg(test)]
mod tests {
    use super::*;

    // If this fails: the stripped bits no longer match winnt.h and TerminateProcess
    // (or NtSuspendProcess) slips through with its rights intact.
    #[test]
    fn access_masks_match_winnt() {
        assert_eq!(PROCESS_TERMINATE, 0x0001);
        assert_eq!(PROCESS_SUSPEND_RESUME, 0x0800);
        assert_eq!(THREAD_TERMINATE, 0x0001);
        assert_eq!(PROCESS_ACCESS_TO_STRIP, 0x0801);
        assert_eq!(THREAD_ACCESS_TO_STRIP, 0x0001);
    }

    // If this fails: some caller class that must keep its rights (kernel,
    // SYSTEM, self) gets stripped, or an ordinary user-mode caller keeps
    // termination rights over the protected process.
    #[test]
    fn strip_decision_truth_table() {
        for target in [false, true] {
            for self_ in [false, true] {
                for kernel in [false, true] {
                    for system in [false, true] {
                        let caller = CallerFacts {
                            is_self: self_,
                            is_kernel_handle: kernel,
                            is_system: system,
                        };
                        let expected = target && !self_ && !kernel && !system;
                        assert_eq!(
                            should_strip(target, caller),
                            expected,
                            "target={target} self={self_} kernel={kernel} system={system}"
                        );
                    }
                }
            }
        }
    }

    // If this fails: an unregistered or reused PID is treated as protected,
    // so an unrelated process loses termination rights for ordinary callers.
    #[test]
    fn is_protected_requires_registration_match_and_name() {
        let protection = Protection::new();
        assert!(!protection.is_protected(0, true));
        assert!(!protection.is_protected(4242, true));

        protection.register(4242);
        assert!(protection.is_protected(4242, true));
        assert!(!protection.is_protected(4242, false));
        assert!(!protection.is_protected(4243, true));
        assert!(!protection.is_protected(0, true));

        protection.register(0);
        assert!(!protection.is_protected(4242, true));
    }
}
