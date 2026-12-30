//! `RLIMIT_SIGPENDING`: what a signal, or a POSIX timer, counts as among
//! those queued for its receiver's user, and what one past the limit does.
//!
//! A signal counts for the real user its receiver has as it is queued, until
//! it is taken or dropped, and a timer for its maker's until it is deleted
//! and its signal taken. They count as tasks do ([`crate::nproc`]), but no
//! user is exempt. Each holds its own part in the count, so that whatever
//! drops it gives that part back.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use paludarium_types::Errno;

use crate::nproc::{Charge, Counted, SignalCharge};
use crate::signals::{PendingSignal, PendingTarget, TimerSignal};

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

/// What `/proc` tells of a pending signal: enough to say whether Linux would
/// still have it pending.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Shown {
    pub(crate) number: i32,
    pub(crate) target: PendingTarget,
    pub(crate) born: u64,
    /// Of a periodic timer ([`crate::signals::Discards::gone`]).
    pub(crate) periodic: bool,
}
impl From<&PendingSignal> for Shown {
    fn from(signal: &PendingSignal) -> Self {
        Self {
            number: signal.number,
            target: signal.target,
            born: signal.born,
            periodic: signal.timer.is_some_and(|timer| timer.periodic),
        }
    }
}
/// The signals in one thread's hands, as other threads see them.
pub(crate) type Hands = Arc<Mutex<Vec<Shown>>>;

/// The signals that wait in one place, in the order they came: for the
/// process, or in the hands of a thread that took them in. A thread's list
/// is told to its [`Hands`] with each change, so within the lock the change
/// is made under: a signal that moves from a queue to it, under that queue's
/// lock, is always in one of the two.
#[derive(Debug, Default)]
pub(crate) struct Pending {
    list: Vec<PendingSignal>,
    hands: Option<Hands>,
}
impl Pending {
    /// Tells `hands` of it from now on.
    pub(crate) fn show_in(&mut self, hands: &Hands) {
        self.hands = Some(Arc::clone(hands));
        self.tell();
    }
    /// The process's signals of it are told no more: other threads have them.
    pub(crate) fn hide_process(&mut self) {
        if let Some(hands) = self.hands.take() {
            hands
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|signal| signal.target == PendingTarget::Thread);
        }
    }
    fn tell(&self) {
        if let Some(hands) = &self.hands {
            let mut hands = hands.lock().unwrap_or_else(PoisonError::into_inner);
            hands.clear();
            hands.extend(self.list.iter().map(Shown::from));
        }
    }
    /// Makes `change`, one that adds, removes or replaces signals, and tells
    /// them all again: [`Self::push`] and [`Self::remove`] tell of one.
    pub(crate) fn change<R>(&mut self, change: impl FnOnce(&mut Vec<PendingSignal>) -> R) -> R {
        let result = change(&mut self.list);
        self.tell();
        result
    }
    pub(crate) fn push(&mut self, signal: PendingSignal) {
        if let Some(hands) = &self.hands {
            let mut hands = hands.lock().unwrap_or_else(PoisonError::into_inner);
            hands.push(Shown::from(&signal));
        }
        self.list.push(signal);
    }
    pub(crate) fn remove(&mut self, index: usize) -> PendingSignal {
        if let Some(hands) = &self.hands {
            let mut hands = hands.lock().unwrap_or_else(PoisonError::into_inner);
            hands.remove(index);
        }
        self.list.remove(index)
    }
    /// The timer that has a signal here expired again, as `timer` says
    /// ([`TimerSignal::expire_again`]); that signal's overrun now, or none if
    /// it has none here.
    pub(crate) fn expire_own(&mut self, timer: &TimerSignal) -> Option<i32> {
        let own = |s: &PendingSignal| s.timer.is_some_and(|last| last.same_timer(timer));
        let at = self.list.iter().position(own)?;
        let last = self.list[at].timer.as_mut()?;
        last.expire_again(timer);
        let overrun = last.overrun;
        if let Some(hands) = &self.hands {
            let mut hands = hands.lock().unwrap_or_else(PoisonError::into_inner);
            hands[at] = Shown::from(&self.list[at]);
        }
        Some(overrun)
    }
    /// Marks the timers' signals from index `from` on counted; how many were
    /// not. `/proc` tells nothing of that.
    pub(crate) fn count_timers(&mut self, from: usize) -> u64 {
        let mut added = 0;
        for signal in self.list.iter_mut().skip(from) {
            if signal.timer.is_some() && !signal.counted {
                signal.counted = true;
                added += 1;
            }
        }
        added
    }
    /// None counts for its user any more.
    pub(crate) fn uncharge(&mut self) {
        for signal in &mut self.list {
            signal.share = Share::Unasked;
        }
    }
    /// Keeps the signals `stays` is true of, and tells them again if one went
    /// or is one sent at another time now: most looks change none.
    pub(crate) fn retain_mut(&mut self, mut stays: impl FnMut(&mut PendingSignal) -> bool) {
        let mut changed = false;
        self.list.retain_mut(|signal| {
            let born = signal.born;
            let stays = stays(signal);
            changed |= !stays || signal.born != born;
            stays
        });
        if changed {
            self.tell();
        }
    }
    pub(crate) fn retain(&mut self, mut stays: impl FnMut(&PendingSignal) -> bool) {
        self.retain_mut(|signal| stays(signal));
    }
    pub(crate) fn clear(&mut self) {
        self.retain(|_| false);
    }
}
/// A copy is no thread's.
impl Clone for Pending {
    fn clone(&self) -> Self {
        self.list.clone().into()
    }
}
impl From<Vec<PendingSignal>> for Pending {
    fn from(list: Vec<PendingSignal>) -> Self {
        Self { list, hands: None }
    }
}
impl PartialEq for Pending {
    fn eq(&self, other: &Self) -> bool {
        self.list == other.list
    }
}
impl Eq for Pending {}
impl std::ops::Deref for Pending {
    type Target = [PendingSignal];
    fn deref(&self) -> &Self::Target {
        &self.list
    }
}

/// Whether `signal`, sent now, is one with those `pending` for the same
/// thread or process: a standard one with any of its number, and a real-time
/// one that has only its number with any too. One that has its siginfo takes
/// the place of a real-time one that has not.
pub(crate) fn joins(pending: &mut Vec<PendingSignal>, signal: &PendingSignal) -> bool {
    let (joined, replaces) = meets(pending, signal);
    if replaces {
        pending.retain(|s| !replaced(s, signal));
    }
    joined
}

/// Whether `signal` is one with those `pending`, and whether it takes the
/// place of one there ([`replaced`]).
pub(crate) fn meets(pending: &[PendingSignal], signal: &PendingSignal) -> (bool, bool) {
    if signal.number < 32 || matches!(signal.share, Share::Bare) {
        let same = |s: &PendingSignal| s.number == signal.number && s.target == signal.target;
        return (pending.iter().any(same), false);
    }
    if matches!(signal.share, Share::Held(_, Beside::No)) {
        return (false, false);
    }
    (false, pending.iter().any(|s| replaced(s, signal)))
}

/// Whether `signal`, with more than its number, takes the place of `old`,
/// which has only that.
pub(crate) fn replaced(old: &PendingSignal, signal: &PendingSignal) -> bool {
    // Not one a bad frame made the forced signal ([`crate::signals::hold`]).
    old.number == signal.number
        && old.target == signal.target
        && matches!(old.share, Share::Bare)
        && !old.synchronous
}

/// Whether the signal of `timer` is one with its last, which waits among
/// `pending`: that one then says so ([`TimerSignal::expire_again`]). In a
/// [`Pending`], [`Pending::expire_own`] does it.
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
