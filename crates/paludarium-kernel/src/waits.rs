//! The one way a thread of the machine waits: every wait of a system call
//! (a futex, a sleep, a readiness wait, a child's change) goes through
//! [`on`] or [`until`], so that what Linux does as a task wakes, such as a
//! deadline task's new deadline at a wakeup past its old one, has one place
//! to happen ([`Deadline`]).

use crate::threads::ThreadGroup;
use paludarium_host::{ClockId, Host, WaitOutcome, WaitToken};
use paludarium_types::Errno;
use std::cell::RefCell;
use std::sync::Weak;
use std::sync::atomic::AtomicBool;

/// The deadline task the calling host thread runs a system call of: its
/// group, its thread ID and what its host's CPU clock read as it started
/// ([`Deadline::enter`]).
struct Waker {
    group: Weak<ThreadGroup>,
    tid: u32,
    base: u64,
}

thread_local! {
    static WAKER: RefCell<Option<Waker>> = const { RefCell::new(None) };
    /// Whether the host measures the calling host thread's CPU time, which
    /// it does or not for as long as the thread lives.
    static MEASURED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Whether the host measures the calling thread's CPU time, rather than
/// [`crate::host_cpu_time`] standing the wall time in for it.
fn measured(host: &dyn Host) -> bool {
    MEASURED.with(|measured| match measured.get() {
        Some(known) => known,
        None => {
            let known = host.thread_cpu_time().is_ok();
            measured.set(Some(known));
            known
        }
    })
}

/// While it lives, the waits of the calling host thread are those of a
/// deadline task, whose state they bring up to date as it wakes.
pub(crate) struct Deadline(());

impl Deadline {
    /// Thread `tid` of `group` starts a system call; `used` is its
    /// [`crate::Usage`], and its host's CPU clock read `base` as it started.
    /// Only a deadline task's waits have to tell it of their wakeups:
    /// another's leave nothing to do, which `used` tells without a lock.
    /// A thread whose CPU time is not counted yet (no `base`) has none to
    /// charge, and its CPU clock's reading would be on another scale.
    pub(crate) fn enter(
        group: &std::sync::Arc<ThreadGroup>,
        tid: u32,
        used: &crate::Usage,
        base: Option<u64>,
    ) -> Option<Self> {
        if !used.deadline.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        let base = base?;
        WAKER.with(|waker| {
            *waker.borrow_mut() = Some(Waker {
                group: std::sync::Arc::downgrade(group),
                tid,
                base,
            });
        });
        Some(Self(()))
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        WAKER.with(|waker| waker.borrow_mut().take());
    }
}

/// A deadline task's CPU time as it starts to wait: where the host has no
/// CPU clock, the wall time stands for it, which the wait is not to add
/// to ([`woke`]).
fn asleep(host: &dyn Host) -> Option<u64> {
    WAKER.with(|waker| {
        let waker = waker.borrow();
        let waker = waker.as_ref()?;
        Some(crate::host_cpu_time(host).saturating_sub(waker.base))
    })
}

/// The calling thread has woken from a wait it started with `asleep` of
/// CPU time: a deadline task's runtime and deadline follow, by the time
/// now, and it counts its CPU time from now on.
fn woke(host: &dyn Host, asleep: Option<u64>) {
    let Some(asleep) = asleep else {
        return;
    };
    let Some((group, tid, base)) = WAKER.with(|waker| {
        waker
            .borrow()
            .as_ref()
            .map(|waker| (waker.group.clone(), waker.tid, waker.base))
    }) else {
        return;
    };
    let Some(group) = group.upgrade() else {
        return;
    };
    let now = host.clock(ClockId::Monotonic).unwrap_or(0);
    // A measured CPU clock did not move as the thread slept; the wall time
    // standing in for one did, by what is not to count.
    let awake = if measured(host) {
        asleep
    } else {
        now.saturating_sub(base)
    };
    group.deadline_woke(tid, now, asleep, awake);
}

/// Waits on `token` while it holds `expected`, until `deadline` or
/// `cancel` ([`Host::wait_on`]).
pub(crate) fn on(
    host: &dyn Host,
    token: &WaitToken,
    expected: u32,
    deadline: Option<(ClockId, u64)>,
    cancel: &AtomicBool,
) -> Result<WaitOutcome, Errno> {
    let asleep = asleep(host);
    let outcome = host.wait_on(token, expected, deadline, cancel);
    woke(host, asleep);
    outcome
}

/// Waits until `deadline` on `clock`, or `cancel` ([`Host::wait_until`]).
pub(crate) fn until(
    host: &dyn Host,
    clock: ClockId,
    deadline: u64,
    cancel: &AtomicBool,
) -> Result<WaitOutcome, Errno> {
    let asleep = asleep(host);
    let outcome = host.wait_until(clock, deadline, cancel);
    woke(host, asleep);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduling::SCHED_DEADLINE;
    use paludarium_host::testing::RecordingHost;
    use std::sync::Arc;

    const MS: u64 = 1_000_000;

    /// A deadline task that wakes past its deadline starts a new period
    /// from then, and its CPU time counts from the wakeup: the wait used
    /// none of its runtime, though this host, without a CPU clock, counts
    /// the wall time. Another task's waits leave it as it is.
    #[test]
    fn a_deadline_task_woken_past_its_deadline_starts_a_new_period() {
        let host = RecordingHost::new();
        host.set_clock(ClockId::Monotonic, 1000 * MS);
        let group = Arc::new(ThreadGroup::default());
        let cancel = AtomicBool::new(false);
        let used = crate::Usage::default();
        assert!(Deadline::enter(&group, 5, &used, Some(1000 * MS)).is_none());
        group.change_sched(5, |sched| {
            sched.policy = SCHED_DEADLINE;
            (sched.runtime, sched.deadline, sched.period) = (10 * MS, 30 * MS, 30 * MS);
            sched.dl_new_period(1000 * MS, 0);
        });
        used.deadline
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let entered = Deadline::enter(&group, 5, &used, Some(1000 * MS));
        assert!(entered.is_some());
        until(&host, ClockId::Monotonic, 1040 * MS, &cancel).unwrap();
        let dl = group.sched(5).dl;
        assert_eq!(
            (dl.deadline, dl.runtime),
            (1070 * MS, i64::try_from(10 * MS).unwrap())
        );
        assert_eq!(dl.cpu, 40 * MS);
        // Out of the call, its waits tell nothing.
        drop(entered);
        until(&host, ClockId::Monotonic, 1200 * MS, &cancel).unwrap();
        assert_eq!(group.sched(5).dl, dl);
    }

    /// A thread whose CPU time is not counted yet is not followed: its CPU
    /// clock would be on another scale than its deadline's.
    #[test]
    fn a_thread_not_counted_yet_is_not_followed() {
        let group = std::sync::Arc::new(ThreadGroup::default());
        let used = crate::Usage::default();
        used.deadline
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(Deadline::enter(&group, 5, &used, None).is_none());
        assert!(Deadline::enter(&group, 5, &used, Some(0)).is_some());
    }
}
