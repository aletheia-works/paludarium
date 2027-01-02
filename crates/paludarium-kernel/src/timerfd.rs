//! `timerfd_create`, `timerfd_settime` and `timerfd_gettime`. A timer file
//! counts its expirations lazily from the host clock whenever it is read or
//! polled, so blocking reads, `poll` and `epoll` see it through their usual
//! bounded waits.
use crate::events::{CLOEXEC, IN, NONBLOCK};
use crate::syscalls::{Context, Outcome, read_words, write_words};
use paludarium_host::{ClockId, FileHandle, FileStat, Host, RealtimeSets};
use paludarium_types::Errno;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

const TIMER_ABSTIME: u64 = 1;
const TIMER_CANCEL_ON_SET: u64 = 2;
const ECANCELED: Errno = Errno(125);
/// `TFD_IOC_SET_TICKS`, `_IOW('T', 0, __u64)`.
const SET_TICKS: u32 = 0x4008_5400;
/// Linux's largest time, which a later time saturates to.
const KTIME_MAX: u64 = i64::MAX as u64;

/// A `struct timespec` as nanoseconds: any non-negative time is valid, and
/// one past `KTIME_MAX` saturates to it, as Linux's `timespec64_to_ktime` does.
fn ktime(seconds: u64, nanos: u64) -> Result<u64, Errno> {
    if (seconds as i64) < 0 || nanos >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }
    Ok(seconds
        .saturating_mul(1_000_000_000)
        .saturating_add(nanos)
        .min(KTIME_MAX))
}

pub(crate) fn sys_timerfd_create(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome(create(c, a))
}
pub(crate) fn sys_timerfd_settime(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome(settime(c, a))
}
pub(crate) fn sys_timerfd_gettime(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome(gettime(c, a))
}
fn outcome(result: Result<u64, Errno>) -> Outcome {
    Outcome::Return(result.unwrap_or_else(Errno::to_syscall_return))
}

/// `timerfd_create(clockid, flags)`. CLOCK_BOOTTIME runs on the boot-time
/// clock, which counts the time the host was suspended, and the alarm
/// clocks as CLOCK_REALTIME and CLOCK_BOOTTIME. Unknown flags or clocks
/// give `EINVAL`, then an alarm clock without CAP_WAKE_ALARM `EPERM`, in
/// Linux's order.
fn create(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let clock = match a[0] as i32 {
        0 | 8 => ClockId::Realtime,
        1 => ClockId::Monotonic,
        7 | 9 => ClockId::Boottime,
        _ => return Err(Errno::EINVAL),
    };
    let flags = a[1] as i32 as u32;
    if flags & !(NONBLOCK | CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    if matches!(a[0] as i32, 8 | 9) {
        crate::syscalls::may_use_alarm(c)?;
    }
    // Linux's `ctx->moffs`: how far the realtime clock is ahead of the
    // monotonic one as the timer is made, for the timers that can be set to
    // cancel (`timerfd_setup_cancel`).
    let moffs = match clock {
        ClockId::Realtime => c
            .shared_host
            .realtime_sets()
            .map_or(0, RealtimeSets::offset),
        _ => 0,
    };
    let timer = Arc::new(TimerFile {
        host: Arc::clone(c.shared_host),
        clock,
        clockid: a[0] as i32,
        state: Mutex::new(State {
            clock,
            moffs,
            ..State::default()
        }),
        flags: AtomicU32::new(2 | flags & NONBLOCK),
        watchers: paludarium_host::WakeWatchers::default(),
        watched: AtomicBool::new(false),
    });
    c.files
        .install(timer, flags & CLOEXEC != 0, c.group.nofile())
        .map(u64::from)
}

/// A timerfd's own `ioctl` requests (Linux's `timerfd_ioctl`, built with
/// checkpoint/restore as distributions build it): `TFD_IOC_SET_TICKS` sets
/// the expirations a read gives, and any other request is `ENOTTY`. `None`
/// for any other file.
pub(crate) fn ioctl(
    c: &Context<'_>,
    file: &Arc<dyn FileHandle>,
    request: u64,
    argument: u64,
) -> Option<Result<u64, Errno>> {
    let timer = file.as_any()?.downcast_ref::<TimerFile>()?;
    Some(match request as u32 {
        SET_TICKS => read_words::<1>(c.mem, argument).and_then(|[ticks]| timer.set_ticks(ticks)),
        _ => Err(Errno::ENOTTY),
    })
}

/// The timer file `fd` names: EBADF for no descriptor, EINVAL for another file.
fn timer(c: &Context<'_>, fd: u64) -> Result<Arc<dyn FileHandle>, Errno> {
    let file = c.files.descriptor(fd)?.file;
    if file.as_any().is_some_and(|any| any.is::<TimerFile>()) {
        return Ok(file);
    }
    // One held with `O_PATH` is none for `fdget`.
    Err(if file.flags() & crate::files::O_PATH != 0 {
        Errno::EBADF
    } else {
        Errno::EINVAL
    })
}

fn as_timer(file: &Arc<dyn FileHandle>) -> &TimerFile {
    file.as_any()
        .and_then(|any| any.downcast_ref::<TimerFile>())
        .unwrap_or_else(|| unreachable!("checked by timer()"))
}

/// `timerfd_settime(fd, flags, new, old)`, in Linux's order: read `new`, check
/// the flags and times, find the timer, set whether a set of the realtime
/// clock cancels it, set it (clearing its count), then write the old
/// setting out. An absolute time is on the caller's time namespace's clock.
/// A relative time on `CLOCK_REALTIME` runs on the monotonic clock, as
/// Linux's hrtimers make it, so that no set moves it; on its alarm clock it
/// stays on the realtime clock (`alarm_start_timer`). A timer armed with a
/// time once a set it has not read canceled it fails with `ECANCELED`,
/// writing no old setting.
fn settime(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let [i_sec, i_nsec, v_sec, v_nsec] = read_words::<4>(c.mem, a[2])?;
    if a[1] as u32 as u64 & !(TIMER_ABSTIME | TIMER_CANCEL_ON_SET) != 0 {
        return Err(Errno::EINVAL);
    }
    let (interval, value) = (ktime(i_sec, i_nsec)?, ktime(v_sec, v_nsec)?);
    let file = timer(c, a[0])?;
    let timer = as_timer(&file);
    let absolute = a[1] & TIMER_ABSTIME != 0;
    let clock = if timer.clockid == 0 && !absolute {
        ClockId::Monotonic
    } else {
        timer.clock
    };
    let offsets = crate::syscalls::time_offsets(c);
    let old = {
        let mut state = timer.current()?;
        timer.setup_cancel(
            &mut state,
            timer.clock == ClockId::Realtime && absolute && a[1] & TIMER_CANCEL_ON_SET != 0,
        );
        let old = state.setting(timer.host.clock(state.clock)?);
        let now = timer.host.clock(clock)?;
        state.clock = clock;
        state.ticks = 0;
        state.expired = None;
        state.fired = None;
        state.deadline = (value != 0).then(|| {
            if absolute {
                crate::namespaces::host_time(offsets, timer.clockid, value)
            } else {
                now.saturating_add(value).min(KTIME_MAX)
            }
        });
        // Linux keeps the interval even when the zero value disarms the timer.
        state.interval = interval;
        state.settime_flags = a[1] as u32 & (TIMER_ABSTIME | TIMER_CANCEL_ON_SET) as u32;
        state.placed = None;
        if value != 0 && timer.canceled(&mut state) {
            return Err(ECANCELED);
        }
        old
    };
    if a[3] != 0 {
        write_words(c.mem, a[3], &old)?;
    }
    Ok(0)
}

fn gettime(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let file = timer(c, a[0])?;
    let timer = as_timer(&file);
    let mut state = timer.current()?;
    let setting = state.setting(timer.host.clock(state.clock)?);
    // `timerfd_gettime` moves a periodic timer on (`hrtimer_forward_now`).
    if state.interval != 0 {
        state.expired = None;
    }
    drop(state);
    write_words(c.mem, a[1], &setting)?;
    Ok(0)
}

struct State {
    /// The clock the timer runs on as it was last armed: the monotonic one
    /// for a relative time on `CLOCK_REALTIME`, else the timer's.
    clock: ClockId,
    /// The next expiry on [`Self::clock`]; `None` when disarmed.
    deadline: Option<u64>,
    /// The expiry a one-shot timer has had, which it keeps as Linux's
    /// hrtimer keeps its expiry: `timerfd_gettime` counts the time left
    /// from it, which a set of the realtime clock back before it makes more
    /// than none again (`timerfd_get_remaining`).
    fired: Option<u64>,
    interval: u64,
    /// Expirations not yet read.
    ticks: u64,
    /// Bumped on every expiry, so edge-triggered epoll sees each one.
    input_epoch: u64,
    /// The flags of the last `timerfd_settime` (`TFD_TIMER_ABSTIME`,
    /// `TFD_TIMER_CANCEL_ON_SET`).
    settime_flags: u32,
    /// What Linux's `ctx->ticks` is while the timer has expired and no
    /// read or `timerfd_gettime` has moved it on yet (`ctx->expired`): its
    /// callback counted the first expiry only, and the timer stays at it.
    expired: Option<u64>,
    /// How far the timer's clock was ahead of the monotonic clock when it
    /// was last looked at, while an epoll watches it: an expiry noticed
    /// later is placed on the monotonic clock by it, where the host keeps
    /// no sets of its realtime clock ([`Self::placed`]).
    offset: Option<u64>,
    /// The count of the realtime clock's sets, and how far it was ahead of
    /// the monotonic clock, when the timer was last looked at while an
    /// epoll watches it: an expiry on the realtime clock noticed later is
    /// placed across the sets since ([`RealtimeSets::expiry`]).
    placed: Option<(u64, i64)>,
    /// Whether a set of the realtime clock cancels it: an absolute timer on
    /// a realtime clock armed with `TFD_TIMER_CANCEL_ON_SET` (Linux's
    /// `ctx->might_cancel`).
    might_cancel: bool,
    /// How far the realtime clock was ahead of the monotonic one as the
    /// timer was made or its last cancel was read (Linux's `ctx->moffs`): a
    /// set to another offset cancels it.
    moffs: i64,
    /// A set has canceled it and no read has taken that yet (Linux's
    /// `ctx->moffs == KTIME_MAX`).
    marked: bool,
    /// The count of sets it has looked at while it could be canceled.
    seen: u64,
}
impl Default for State {
    fn default() -> Self {
        Self {
            clock: ClockId::Monotonic,
            deadline: None,
            fired: None,
            interval: 0,
            ticks: 0,
            input_epoch: 0,
            settime_flags: 0,
            expired: None,
            offset: None,
            placed: None,
            might_cancel: false,
            moffs: 0,
            marked: false,
            seen: 0,
        }
    }
}
impl State {
    /// Counts the expirations up to `now`, rearming a periodic timer; the
    /// first one's time, if there was one.
    fn advance(&mut self, now: u64) -> Option<u64> {
        let deadline = self.deadline.filter(|&d| now >= d)?;
        let expirations = match (now - deadline).checked_div(self.interval) {
            None => {
                self.deadline = None;
                self.fired = Some(deadline);
                1
            }
            Some(missed) => {
                let n = missed + 1;
                // Saturating at KTIME_MAX, as hrtimer_forward does: a period
                // that would pass it leaves the timer armed but never due.
                self.deadline = Some(
                    deadline
                        .saturating_add(n.saturating_mul(self.interval))
                        .min(KTIME_MAX),
                );
                n
            }
        };
        if self.expired.is_none() {
            self.expired = Some(self.ticks.saturating_add(1));
        }
        self.ticks = self.ticks.saturating_add(expirations);
        self.input_epoch = self.input_epoch.wrapping_add(1);
        Some(deadline)
    }
    /// `struct itimerspec`: the interval and the time to the next expiry,
    /// or to the one a one-shot timer has had.
    fn setting(&self, now: u64) -> [u64; 4] {
        let remaining = match (self.deadline, self.fired) {
            (Some(deadline), _) => deadline.saturating_sub(now).max(1),
            (None, Some(fired)) => fired.saturating_sub(now),
            (None, None) => 0,
        };
        [
            self.interval / 1_000_000_000,
            self.interval % 1_000_000_000,
            remaining / 1_000_000_000,
            remaining % 1_000_000_000,
        ]
    }
}

pub(crate) struct TimerFile {
    host: Arc<dyn Host>,
    clock: ClockId,
    /// The clock as `timerfd_create` named it.
    clockid: i32,
    state: Mutex<State>,
    flags: AtomicU32,
    /// The epoll interests told of its first expiry since they looked,
    /// placed at the expiry's time, as Linux's `timerfd_tmrproc` wakes them
    /// then ([`FileHandle::watch_wakes`]).
    watchers: paludarium_host::WakeWatchers,
    watched: AtomicBool,
}
impl TimerFile {
    /// What `/proc/self/fdinfo` adds for the timer, as Linux's
    /// `timerfd_show`: its clock, the expirations not read, the settime
    /// flags, and the time to the next expiry and the interval.
    pub(crate) fn fdinfo(&self) -> Vec<u8> {
        let Ok(state) = self.current() else {
            return Vec::new();
        };
        let now = self.host.clock(state.clock).unwrap_or(0);
        // An expired timer stays at its expiry until something moves it on.
        let fired = state.fired.map_or(0, |d| d.saturating_sub(now));
        let (ticks, remaining) = match state.expired {
            Some(ticks) if state.interval != 0 => (ticks, 0),
            Some(ticks) => (ticks, fired),
            None => (
                state.ticks,
                state.deadline.map_or(fired, |d| d.saturating_sub(now)),
            ),
        };
        format!(
            "clockid: {}\nticks: {}\nsettime flags: 0{:o}\nit_value: ({}, {})\nit_interval: ({}, {})\n",
            self.clockid,
            ticks,
            state.settime_flags,
            remaining / 1_000_000_000,
            remaining % 1_000_000_000,
            state.interval / 1_000_000_000,
            state.interval % 1_000_000_000,
        )
        .into_bytes()
    }
    /// The state with its expirations counted up to now, and the sets of
    /// the realtime clock since it was last looked at taken in.
    fn current(&self) -> Result<std::sync::MutexGuard<'_, State>, Errno> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.host.clock(state.clock)?;
        let expired = state.advance(now);
        self.follow_sets(&mut state);
        if !self.watched.load(Ordering::SeqCst) {
            return Ok(state);
        }
        if let Some(deadline) = expired {
            let at = self.expired_at(&mut state, deadline, now);
            self.watchers
                .woke_with(paludarium_host::wake_key::INPUT, || {
                    paludarium_host::wake_stamp_at(at)
                });
        } else if state.clock != ClockId::Monotonic {
            // Nothing expired: this look's clocks are kept for the next.
            self.expired_at(&mut state, 0, now);
        }
        Ok(state)
    }
    /// When, on the monotonic clock, the expiry at `deadline` on the
    /// timer's clock happened, its clock being at `now`. The monotonic clock
    /// needs no placing. The realtime one is placed across the sets since
    /// the look before this one, where the host keeps them, so that one that
    /// took the clock past the deadline expired it as it came, as Linux's
    /// `clock_was_set` fires it. Otherwise the clock is placed by how far it
    /// was ahead at the look before this one. This look's are kept.
    fn expired_at(&self, state: &mut State, deadline: u64, now: u64) -> u64 {
        if state.clock == ClockId::Monotonic {
            return deadline;
        }
        let monotonic = self.host.clock(ClockId::Monotonic).unwrap_or(now);
        let sets = (state.clock == ClockId::Realtime)
            .then(|| self.host.realtime_sets())
            .flatten();
        if let Some(sets) = sets {
            let looked = (sets.count(), sets.offset());
            let (count, offset) = state.placed.replace(looked).unwrap_or(looked);
            if let Some(at) = sets.expiry(deadline, count, offset, monotonic) {
                return at;
            }
        }
        let ahead = now.saturating_sub(monotonic);
        let ahead = state.offset.replace(ahead).unwrap_or(ahead);
        deadline.saturating_sub(ahead)
    }
    /// Takes in the sets of the realtime clock since it was last looked at,
    /// if one cancels it: a set to an offset other than the one it holds
    /// marks it, counts an expiry so that it reads as ready, and wakes its
    /// watchers then, as Linux's `timerfd_clock_was_set` does.
    fn follow_sets(&self, state: &mut State) {
        if !state.might_cancel {
            return;
        }
        let Some(sets) = self.host.realtime_sets() else {
            return;
        };
        let count = sets.count();
        if count == state.seen {
            return;
        }
        let since = sets.since(state.seen);
        state.seen = count;
        if state.marked {
            return;
        }
        // Where the sets are no longer all kept, one of them was another.
        let marking = match since {
            Some(sets) => sets
                .into_iter()
                .find(|set| set.offset != state.moffs)
                .map(Some),
            None => Some(None),
        };
        let Some(set) = marking else {
            return;
        };
        state.marked = true;
        state.ticks = state.ticks.saturating_add(1);
        state.input_epoch = state.input_epoch.wrapping_add(1);
        if self.watched.load(Ordering::SeqCst) {
            self.watchers
                .woke_with(paludarium_host::wake_key::INPUT, || match set {
                    Some(set) => paludarium_host::wake_stamp_at(set.at),
                    None => paludarium_host::wake_stamp(),
                });
        }
    }
    /// `TFD_IOC_SET_TICKS` with `ticks`: none is `EINVAL`, and a set of the
    /// realtime clock that canceled the timer is `ECANCELED`, taking it in.
    /// Otherwise the count a read gives is `ticks`, and the file reads as
    /// ready. An expired periodic timer still adds the periods it has gone
    /// past since its expiry to it as it is read, as Linux's read does.
    fn set_ticks(&self, ticks: u64) -> Result<u64, Errno> {
        if ticks == 0 {
            return Err(Errno::EINVAL);
        }
        let mut state = self.current()?;
        if self.canceled(&mut state) {
            return Err(ECANCELED);
        }
        let past = state
            .expired
            .map_or(0, |counted| state.ticks.saturating_sub(counted));
        if state.expired.is_some() {
            state.expired = Some(ticks);
        }
        state.ticks = ticks.saturating_add(past);
        state.input_epoch = state.input_epoch.wrapping_add(1);
        drop(state);
        if self.watched.load(Ordering::SeqCst) {
            self.watchers.woke_with(
                paludarium_host::wake_key::INPUT,
                paludarium_host::wake_stamp,
            );
        }
        Ok(0)
    }
    /// Puts the timer on the list of those a set cancels, or takes it off,
    /// as Linux's `timerfd_setup_cancel`: one that joins it takes in only
    /// the sets after, keeping the offset it holds.
    fn setup_cancel(&self, state: &mut State, cancels: bool) {
        if cancels && !state.might_cancel {
            state.seen = self.host.realtime_sets().map_or(0, RealtimeSets::count);
        }
        state.might_cancel = cancels;
    }
    /// Whether a set has canceled it, taking that in: it then holds the
    /// realtime clock's offset of now (Linux's `timerfd_canceled`).
    fn canceled(&self, state: &mut State) -> bool {
        if !state.might_cancel || !state.marked {
            return false;
        }
        state.marked = false;
        state.moffs = self.host.realtime_sets().map_or(0, RealtimeSets::offset);
        true
    }
}
impl FileHandle for TimerFile {
    fn operations(&self) -> paludarium_host::Operations {
        paludarium_host::Operations::Read
    }
    /// Its expiries, placed in time on the machine's clock of wake-ups,
    /// which from now on places every wake-up in time.
    fn watch_wakes(&self, waiter: &Arc<paludarium_host::FirstWakes>) -> bool {
        paludarium_host::WakeClock::time();
        // An expiry before this wakes only those that watched already, so
        // that it does not place the new one: Linux's callback was not there
        // yet, and `epoll_ctl` lists the timer as its poll finds it.
        let state = self.current();
        self.watchers.add(waiter);
        self.watched.store(true, Ordering::SeqCst);
        drop(state);
        true
    }
    /// Its expiry, and the sets of the clock that cancel it.
    fn catch_up(&self) {
        drop(self.current());
    }
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        let state = self.current()?;
        Ok((u32::from(state.ticks != 0) * IN, state.input_epoch, 0))
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if buf.len() < 8 {
            return Err(Errno::EINVAL);
        }
        let mut state = self.current()?;
        // A set cancels the expiries: the reader looks at the clock again.
        if self.canceled(&mut state) {
            state.ticks = 0;
            state.expired = None;
            return Err(ECANCELED);
        }
        if state.ticks == 0 {
            return Err(Errno::EAGAIN);
        }
        buf[..8].copy_from_slice(&state.ticks.to_le_bytes());
        state.ticks = 0;
        state.expired = None;
        Ok(8)
    }
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::ESPIPE)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(crate::files::anon_inode_stat())
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.flags.load(Ordering::SeqCst)
    }
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        crate::files::keep_setfl(&self.flags, flags);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    fn timer() -> TimerFile {
        TimerFile {
            host: Arc::new(paludarium_host::testing::RecordingHost::new()),
            clock: ClockId::Realtime,
            clockid: 0,
            state: Mutex::new(State::default()),
            flags: AtomicU32::new(2),
            watchers: paludarium_host::WakeWatchers::default(),
            watched: AtomicBool::new(false),
        }
    }
    #[test]
    fn file_operations() {
        let t = timer();
        assert_eq!(t.readiness(), Ok((0, 0, 0)));
        assert_eq!(t.seek(0, 0), Err(Errno::ESPIPE));
        assert_eq!(t.stat().unwrap().mode, 0o600);
        assert_eq!(t.truncate(0), Err(Errno::EINVAL));
        assert_eq!(t.flock(0), Err(Errno::ENOSYS));
        t.set_flags(NONBLOCK | 1).unwrap();
        assert_eq!(t.flags(), 2 | NONBLOCK);
    }
    #[test]
    fn periodic_expiry_rearms() {
        let mut state = State {
            deadline: Some(10),
            interval: 4,
            ..State::default()
        };
        state.advance(9);
        assert_eq!(state.ticks, 0);
        state.advance(19);
        assert_eq!(
            (state.ticks, state.deadline, state.input_epoch),
            (3, Some(22), 1)
        );
        assert_eq!(state.setting(21), [0, 4, 0, 1]);
        let mut huge = State {
            deadline: Some(KTIME_MAX - 1),
            interval: KTIME_MAX,
            ..State::default()
        };
        huge.advance(KTIME_MAX);
        assert_eq!((huge.ticks, huge.deadline), (1, Some(KTIME_MAX)));
        state.interval = 0;
        state.advance(22);
        assert_eq!((state.ticks, state.deadline), (4, None));
        assert_eq!(state.setting(30), [0, 0, 0, 0]);
    }
}
