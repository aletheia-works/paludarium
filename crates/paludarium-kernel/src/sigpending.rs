//! `RLIMIT_SIGPENDING`: what a signal, or a POSIX timer, counts as among
//! those queued for its receiver's user, and what one past the limit does.
//!
//! A signal counts for the real user its receiver has as it is queued, until
//! it is taken or dropped, and a timer for its maker's until it is deleted
//! and its signal taken. They count as tasks do ([`crate::nproc`]), but no
//! user is exempt. Each holds its own part in the count, so that whatever
//! drops it gives that part back.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use paludarium_types::Errno;

use crate::nproc::{Charge, Counted, SignalCharge};
use crate::signals::{PendingSignal, TimerSignal};

/// `RLIMIT_SIGPENDING`'s number.
pub(crate) const RLIMIT_SIGPENDING: usize = 11;

/// Whether a real-time signal can find one of its number pending with that
/// number alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Beside {
    /// Its process was sent none such, so nobody need look.
    No,
    Maybe,
}
/// A process's soft limit, and the real-time signals that it was ever sent
/// with their numbers alone, as a signal set: sending one of any other looks
/// at none of those pending.
#[derive(Debug, Default)]
pub(crate) struct Limit {
    pub(crate) soft: AtomicU64,
    bare: AtomicU64,
}
impl Limit {
    pub(crate) fn new(soft: u64) -> Self {
        Self {
            soft: AtomicU64::new(soft),
            bare: AtomicU64::new(0),
        }
    }
}

/// A pending signal's part in its user's count.
#[derive(Clone, Debug, Default)]
pub(crate) enum Share {
    /// None was asked for yet, or none is needed.
    #[default]
    Unasked,
    /// It counts.
    Held(
        #[expect(dead_code, reason = "kept for its drop")] Arc<SignalCharge>,
        Beside,
    ),
    /// The limit left no room: only its number is pending.
    Bare,
}
/// How it counts is no part of what a signal says.
impl PartialEq for Share {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for Share {}

/// Whom the signals sent to a thread count for: the thread's task, and its
/// process's soft limit as it changes.
#[derive(Clone, Debug, Default)]
pub(crate) struct Account {
    task: Counted,
    limit: Arc<Limit>,
}

impl Account {
    pub(crate) fn new(task: Counted, limit: &Arc<Limit>) -> Self {
        Self {
            task,
            limit: Arc::clone(limit),
        }
    }
    /// The signals queued for its user, as `SigQ` shows them.
    pub(crate) fn queued(&self) -> u64 {
        self.task.get().map_or(0, |task| task.signals())
    }
    /// Counts `signal` as it is queued. At the limit a standard signal that
    /// `kill` or the kernel sends (`si_code` 0 or more) still counts, any
    /// other standard one and a real-time one of `kill` lose their siginfo,
    /// and every other real-time one is not sent (`EAGAIN`).
    pub(crate) fn queue(&self, signal: &mut PendingSignal) -> Result<(), Errno> {
        // SIGKILL carries nothing, and a timer's signal counts as its timer.
        if signal.number == 9 || !matches!(signal.share, Share::Unasked) {
            return Ok(());
        }
        let Some(task) = self.task.get() else {
            return Ok(());
        };
        let standard = signal.number < 32;
        let limit = (!standard || signal.code < 0).then(|| self.limit.soft.load(Ordering::Relaxed));
        let bit = crate::signals::bit(signal.number);
        if let Some(charge) = task.queue_signal(limit) {
            // The queue's lock, which the caller holds, orders this with the
            // sends of the same signal that set the bit.
            let beside = if self.limit.bare.load(Ordering::Relaxed) & bit == 0 {
                Beside::No
            } else {
                Beside::Maybe
            };
            signal.share = Share::Held(charge, beside);
        } else if standard || signal.code == 0 {
            self.limit.bare.fetch_or(bit, Ordering::Relaxed);
            *signal = PendingSignal {
                share: Share::Bare,
                target: signal.target,
                counted: signal.counted,
                born: signal.born,
                // `si_pid` and `si_uid` are 0 for any receiver.
                queued: Some([0; 48]),
                ..PendingSignal::user(signal.number, 0)
            };
        } else {
            return Err(Errno::EAGAIN);
        }
        Ok(())
    }
}

/// Counts a POSIX timer that `task` makes: `EAGAIN` at `limit`.
pub(crate) fn count_timer(task: &Charge, limit: u64) -> Result<Share, Errno> {
    let charge = task.queue_signal(Some(limit)).ok_or(Errno::EAGAIN)?;
    Ok(Share::Held(charge, Beside::Maybe))
}

/// Whether `signal`, sent now, is one with those `pending` for the same
/// thread or process: a standard one with any of its number, and a real-time
/// one that has only its number with any too. One that has its siginfo takes
/// the place of a real-time one that has not.
pub(crate) fn joins(pending: &mut Vec<PendingSignal>, signal: &PendingSignal) -> bool {
    let same = |s: &PendingSignal| s.number == signal.number && s.target == signal.target;
    if signal.number < 32 || matches!(signal.share, Share::Bare) {
        return pending.iter().any(same);
    }
    if matches!(signal.share, Share::Held(_, Beside::No)) {
        return false;
    }
    pending.retain(|s| !(same(s) && matches!(s.share, Share::Bare)));
    false
}

/// Whether the signal of `timer` is one with its last, which waits among
/// `pending`: that one then says so ([`TimerSignal::expire_again`]).
pub(crate) fn joins_own(pending: &mut [PendingSignal], timer: &TimerSignal) -> bool {
    let last = pending
        .iter_mut()
        .filter_map(|s| s.timer.as_mut())
        .find(|last| last.same_timer(timer));
    if let Some(last) = last {
        last.expire_again(timer);
        return true;
    }
    false
}

/// The signals a timer queued among `pending` from index `from` on take the
/// place of those with the same receiver that have only their number,
/// whichever that is: it is one with no other signal. Done once they were
/// counted, as it moves them.
pub(crate) fn replace_bare(pending: &mut Vec<PendingSignal>, from: usize) {
    let sent: Vec<_> = pending[from..]
        .iter()
        .filter(|s| s.timer.is_some())
        .map(|s| (s.number, s.target))
        .collect();
    if !sent.is_empty() {
        pending
            .retain(|s| !matches!(s.share, Share::Bare) || !sent.contains(&(s.number, s.target)));
    }
}

#[cfg(test)]
#[path = "sigpending_tests.rs"]
mod tests;
