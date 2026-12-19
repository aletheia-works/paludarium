//! The one way a thread of the machine waits: every wait of a system call
//! (a futex, a sleep, a readiness wait, a child's change) goes through
//! [`on`] or [`until`], so that what Linux does as a task wakes, such as a
//! deadline task's new deadline at a wakeup past its old one, has one place
//! to happen.

use paludarium_host::{ClockId, Host, WaitOutcome, WaitToken};
use paludarium_types::Errno;
use std::sync::atomic::AtomicBool;

/// Waits on `token` while it holds `expected`, until `deadline` or
/// `cancel` ([`Host::wait_on`]).
pub(crate) fn on(
    host: &dyn Host,
    token: &WaitToken,
    expected: u32,
    deadline: Option<(ClockId, u64)>,
    cancel: &AtomicBool,
) -> Result<WaitOutcome, Errno> {
    host.wait_on(token, expected, deadline, cancel)
}

/// Waits until `deadline` on `clock`, or `cancel` ([`Host::wait_until`]).
pub(crate) fn until(
    host: &dyn Host,
    clock: ClockId,
    deadline: u64,
    cancel: &AtomicBool,
) -> Result<WaitOutcome, Errno> {
    host.wait_until(clock, deadline, cancel)
}
