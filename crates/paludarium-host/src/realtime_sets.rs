//! The sets of the host's realtime clock: each time it moved against the
//! monotonic clock other than by running, as Linux's `clock_was_set` tells
//! its timers. A set is what changes how far the realtime clock is ahead of
//! the monotonic one: `settimeofday`, `clock_settime`, a step of NTP, a
//! leap second, and a suspension, which stops the monotonic clock but not
//! the realtime one. Slewing changes the rate of both on Linux, and moves
//! the offset only slowly elsewhere, so it is no set.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

/// How many of the latest sets are kept, for the timers that look at the
/// clock less often than it is set.
const KEPT: usize = 8;

/// One set of the realtime clock: the time on the monotonic clock it was
/// noticed at, and how far the realtime clock is ahead of the monotonic one
/// after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RealtimeSet {
    pub at: u64,
    pub offset: i64,
}

/// How far `realtime` is ahead of `monotonic`, both in nanoseconds, as
/// Linux's `offs_real` is: negative where the realtime clock was set before
/// the host's boot.
pub fn offset_of(realtime: u64, monotonic: u64) -> i64 {
    let offset = i128::from(realtime) - i128::from(monotonic);
    i64::try_from(offset).unwrap_or(if offset < 0 { i64::MIN } else { i64::MAX })
}

/// Told of each set as it is noted, or asked with `None` whether it is
/// still wanted; false once it wants no more.
type Listener = Box<dyn Fn(Option<RealtimeSet>) -> bool + Send + Sync>;

/// Those told of each set as it is noted ([`RealtimeSets::listen`]).
#[derive(Default)]
struct Listeners(Mutex<Vec<Listener>>);
impl std::fmt::Debug for Listeners {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.0.lock().unwrap_or_else(PoisonError::into_inner).len();
        write!(f, "{count} listeners")
    }
}

/// The sets of the host's realtime clock noticed so far: how many, the
/// offset as it is, and the latest few.
#[derive(Debug, Default)]
pub struct RealtimeSets {
    count: AtomicU64,
    inner: Mutex<Inner>,
    listeners: Listeners,
}

#[derive(Debug, Default)]
struct Inner {
    /// The offset as last noticed; `None` before the first look.
    offset: Option<i64>,
    /// The monotonic time of the last look ([`RealtimeSets::look`]).
    looked: u64,
    /// The latest sets, the oldest first; the first is set number
    /// `count - recent.len()`.
    recent: VecDeque<RealtimeSet>,
}

impl RealtimeSets {
    pub const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            inner: Mutex::new(Inner {
                offset: None,
                looked: 0,
                recent: VecDeque::new(),
            }),
            listeners: Listeners(Mutex::new(Vec::new())),
        }
    }
    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// How many sets have been noticed.
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::SeqCst)
    }
    /// How far the realtime clock is ahead of the monotonic one, as last
    /// noticed; 0 before anything was.
    pub fn offset(&self) -> i64 {
        self.inner().offset.unwrap_or(0)
    }
    /// Starts from `offset` without a set, unless something was noticed
    /// before.
    pub fn start(&self, at: u64, offset: i64) {
        let mut inner = self.inner();
        if inner.offset.is_none() {
            inner.offset = Some(offset);
            inner.looked = at;
        }
    }
    /// Notes a set noticed at `at` on the monotonic clock, after which the
    /// realtime clock is `offset` ahead of it.
    pub fn note(&self, at: u64, offset: i64) {
        let mut inner = self.inner();
        inner.offset = Some(offset);
        inner.looked = at;
        if inner.recent.len() == KEPT {
            inner.recent.pop_front();
        }
        let set = RealtimeSet { at, offset };
        inner.recent.push_back(set);
        self.count.fetch_add(1, Ordering::SeqCst);
        drop(inner);
        self.listeners
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|listener| listener(Some(set)));
    }
    /// Tells `listener` of each set from now on, as it is noted, until it
    /// returns false: on a host that tells of its sets, as they happen;
    /// elsewhere, as a look notices them ([`Self::look`]). It is called on
    /// the thread that notes the set, and must not listen again. Each new
    /// listener first asks those kept, with `None`, whether they are still
    /// wanted, so that those no longer wanted are dropped though the clock
    /// is never set.
    pub fn listen(&self, listener: impl Fn(Option<RealtimeSet>) -> bool + Send + Sync + 'static) {
        let mut listeners = self
            .listeners
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        listeners.retain(|listener| listener(None));
        listeners.push(Box::new(listener));
    }
    /// For a host that does not tell of its sets: compares the offset read
    /// at `at` with the one before. A change of `skew` or more, or of more
    /// than a thousandth of the time since the last look, is a set: slewing
    /// moves the offset by at most half that (500 ppm), and the reads of the
    /// two clocks, one after the other, by less than `skew`. A smaller set
    /// is not seen.
    pub fn look(&self, at: u64, offset: i64, skew: u64) {
        let mut inner = self.inner();
        let Some(kept) = inner.offset else {
            inner.offset = Some(offset);
            inner.looked = at;
            return;
        };
        let allowed = skew.max(at.saturating_sub(inner.looked) / 1000);
        inner.looked = at;
        if offset.abs_diff(kept) < allowed {
            // Slewing, and the time between the reads: followed, not counted.
            inner.offset = Some(offset);
            return;
        }
        drop(inner);
        self.note(at, offset);
    }
    /// The sets after the first `count`, the oldest first; `None` where
    /// some of them are no longer kept.
    pub fn since(&self, count: u64) -> Option<Vec<RealtimeSet>> {
        let inner = self.inner();
        let total = self.count();
        let missed = usize::try_from(total.checked_sub(count)?).ok()?;
        let start = inner.recent.len().checked_sub(missed)?;
        Some(inner.recent.iter().skip(start).copied().collect())
    }
    /// When, on the monotonic clock, a timer due at `deadline` on the
    /// realtime clock expired, if it did by `now`: it was looked at
    /// after the first `count` sets, with the realtime clock `offset` ahead.
    /// Between sets it expires as the realtime clock reaches it; a set that
    /// takes the clock past it expires it as it is noticed, as Linux's
    /// `clock_was_set` fires the timers it passes. `None` where a set it
    /// needs is no longer kept, or it has not expired.
    pub fn expiry(&self, deadline: u64, count: u64, offset: i64, now: u64) -> Option<u64> {
        let mut spans = vec![(0, offset)];
        spans.extend(self.since(count)?.iter().map(|set| (set.at, set.offset)));
        let ends = spans.iter().skip(1).map(|&(at, _)| at).chain([now]);
        for (&(start, offset), end) in spans.iter().zip(ends) {
            let due = u64::try_from(i128::from(deadline) - i128::from(offset)).unwrap_or(0);
            let at = due.max(start);
            if at <= end {
                return Some(at);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listener_is_told_of_each_set_until_it_wants_no_more() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicI64;
        let sets = RealtimeSets::new();
        let seen = Arc::new(AtomicI64::new(0));
        let told = Arc::clone(&seen);
        sets.listen(move |set| {
            let Some(set) = set else {
                return told.load(Ordering::SeqCst) < 20;
            };
            told.store(set.offset, Ordering::SeqCst);
            set.offset < 20
        });
        sets.note(1, 10);
        assert_eq!(seen.load(Ordering::SeqCst), 10);
        sets.look(2, 30, 1);
        assert_eq!(seen.load(Ordering::SeqCst), 30);
        // It returned false: no longer told.
        sets.note(3, 40);
        assert_eq!(seen.load(Ordering::SeqCst), 30);
        assert_eq!(format!("{:?}", sets.listeners), "0 listeners");
    }

    #[test]
    fn a_new_listener_drops_those_no_longer_wanted_without_a_set() {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;
        let sets = RealtimeSets::new();
        let wanted = Arc::new(AtomicBool::new(true));
        let still = Arc::clone(&wanted);
        sets.listen(move |_| still.load(Ordering::SeqCst));
        sets.listen(|_| true);
        assert_eq!(format!("{:?}", sets.listeners), "2 listeners");
        wanted.store(false, Ordering::SeqCst);
        sets.listen(|_| true);
        assert_eq!(format!("{:?}", sets.listeners), "2 listeners");
    }
    #[test]
    fn a_look_counts_a_step_and_follows_slewing() {
        let sets = RealtimeSets::new();
        sets.look(1_000, 5_000_000_000, 1_000_000);
        assert_eq!((sets.count(), sets.offset()), (0, 5_000_000_000));
        // 400 µs of slewing over a second (400 ppm) is followed.
        sets.look(1_000_001_000, 5_000_400_000, 1_000_000);
        assert_eq!((sets.count(), sets.offset()), (0, 5_000_400_000));
        // A step of 2 ms within 10 ms is a set.
        sets.look(1_010_001_000, 5_002_400_000, 1_000_000);
        assert_eq!(sets.count(), 1);
        assert_eq!(
            sets.since(0),
            Some(vec![RealtimeSet {
                at: 1_010_001_000,
                offset: 5_002_400_000
            }])
        );
        // So is one back.
        sets.look(1_020_001_000, 4_000_000_000, 1_000_000);
        assert_eq!((sets.count(), sets.offset()), (2, 4_000_000_000));
    }

    #[test]
    fn only_the_latest_sets_are_kept() {
        let sets = RealtimeSets::new();
        sets.start(0, 0);
        for n in 1..=10 {
            sets.note(n, n as i64);
        }
        assert_eq!(sets.count(), 10);
        assert_eq!(sets.since(10), Some(vec![]));
        assert_eq!(sets.since(9).unwrap()[0].offset, 10);
        assert_eq!(sets.since(2).unwrap().len(), 8);
        assert_eq!(sets.since(1), None);
        assert_eq!(sets.since(11), None);
    }

    #[test]
    fn a_timer_expires_as_the_clock_reaches_it_or_as_a_set_passes_it() {
        let sets = RealtimeSets::new();
        sets.start(0, 1_000);
        // Due at 5_000 on the realtime clock, 4_000 on the monotonic one.
        assert_eq!(sets.expiry(5_000, 0, 1_000, 3_999), None);
        assert_eq!(sets.expiry(5_000, 0, 1_000, 4_500), Some(4_000));
        // Set back at 3_000: it is now due at 4_500.
        sets.note(3_000, 500);
        assert_eq!(sets.expiry(5_000, 0, 1_000, 4_200), None);
        assert_eq!(sets.expiry(5_000, 0, 1_000, 4_600), Some(4_500));
        // Set past it at 4_100: it expired then.
        sets.note(4_100, 2_000);
        assert_eq!(sets.expiry(5_000, 0, 1_000, 4_600), Some(4_100));
        assert_eq!(sets.expiry(5_000, 2, 2_000, 4_600), Some(3_000));
        assert_eq!(offset_of(1, 3), -2);
    }
}
