//! `timerfd_create`, `timerfd_settime` and `timerfd_gettime`. A timer file
//! counts its expirations lazily from the host clock whenever it is read or
//! polled, so blocking reads, `poll` and `epoll` see it through their usual
//! bounded waits.
use crate::events::{CLOEXEC, IN, NONBLOCK};
use crate::syscalls::{Context, Outcome, read_words, write_words};
use paludarium_host::{ClockId, FileHandle, FileStat, Host};
use paludarium_types::Errno;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

const TIMER_ABSTIME: u64 = 1;
const TIMER_CANCEL_ON_SET: u64 = 2;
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
    let timer = Arc::new(TimerFile {
        host: Arc::clone(c.shared_host),
        clock,
        clockid: a[0] as i32,
        state: Mutex::new(State::default()),
        flags: AtomicU32::new(2 | flags & NONBLOCK),
        watchers: paludarium_host::WakeWatchers::default(),
        watched: AtomicBool::new(false),
    });
    c.files
        .install(timer, flags & CLOEXEC != 0, c.group.nofile())
        .map(u64::from)
}

/// The timer file `fd` names: EBADF for no descriptor, EINVAL for another file.
fn timer(c: &Context<'_>, fd: u64) -> Result<Arc<dyn FileHandle>, Errno> {
    let file = c.files.descriptor(fd)?.file;
    file.as_any()
        .is_some_and(|any| any.is::<TimerFile>())
        .then_some(file)
        .ok_or(Errno::EINVAL)
}

fn as_timer(file: &Arc<dyn FileHandle>) -> &TimerFile {
    file.as_any()
        .and_then(|any| any.downcast_ref::<TimerFile>())
        .unwrap_or_else(|| unreachable!("checked by timer()"))
}

/// `timerfd_settime(fd, flags, new, old)`, in Linux's order: read `new`, check
/// the flags and times, find the timer, set it (clearing its count), then
/// write the old setting out. An absolute time is on the caller's time
/// namespace's clock.
fn settime(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let [i_sec, i_nsec, v_sec, v_nsec] = read_words::<4>(c.mem, a[2])?;
    if a[1] as u32 as u64 & !(TIMER_ABSTIME | TIMER_CANCEL_ON_SET) != 0 {
        return Err(Errno::EINVAL);
    }
    let (interval, value) = (ktime(i_sec, i_nsec)?, ktime(v_sec, v_nsec)?);
    let file = timer(c, a[0])?;
    let timer = as_timer(&file);
    let now = timer.host.clock(timer.clock)?;
    let offsets = crate::syscalls::time_offsets(c);
    let old = {
        let mut state = timer.lock(now);
        let old = state.setting(now);
        state.ticks = 0;
        state.expired = None;
        state.deadline = (value != 0).then(|| {
            if a[1] & TIMER_ABSTIME != 0 {
                crate::namespaces::host_time(offsets, timer.clockid, value)
            } else {
                now.saturating_add(value).min(KTIME_MAX)
            }
        });
        // Linux keeps the interval even when the zero value disarms the timer.
        state.interval = interval;
        state.settime_flags = a[1] as u32 & (TIMER_ABSTIME | TIMER_CANCEL_ON_SET) as u32;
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
    let now = timer.host.clock(timer.clock)?;
    let mut state = timer.lock(now);
    let setting = state.setting(now);
    // `timerfd_gettime` moves a periodic timer on (`hrtimer_forward_now`).
    if state.interval != 0 {
        state.expired = None;
    }
    drop(state);
    write_words(c.mem, a[1], &setting)?;
    Ok(0)
}

#[derive(Default)]
struct State {
    /// The next expiry on the timer's clock; `None` when disarmed.
    deadline: Option<u64>,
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
    /// later is placed on the monotonic clock by it, as the host's clock
    /// may have been set since.
    offset: Option<u64>,
}
impl State {
    /// Counts the expirations up to `now`, rearming a periodic timer; the
    /// first one's time, if there was one.
    fn advance(&mut self, now: u64) -> Option<u64> {
        let deadline = self.deadline.filter(|&d| now >= d)?;
        let expirations = match (now - deadline).checked_div(self.interval) {
            None => {
                self.deadline = None;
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
    /// `struct itimerspec`: the interval and the time to the next expiry.
    fn setting(&self, now: u64) -> [u64; 4] {
        let remaining = self.deadline.map_or(0, |d| d.saturating_sub(now).max(1));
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
        let now = self.host.clock(self.clock).unwrap_or(0);
        // An expired timer stays at its expiry until something moves it on.
        let (ticks, remaining) = match state.expired {
            Some(ticks) => (ticks, 0),
            None => (
                state.ticks,
                state.deadline.map_or(0, |d| d.saturating_sub(now)),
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
    /// The state with its expirations counted up to `now`.
    fn lock(&self, now: u64) -> std::sync::MutexGuard<'_, State> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let expired = state.advance(now);
        if !self.watched.load(Ordering::SeqCst) {
            return state;
        }
        // The monotonic clock needs no placing; another is placed by how far
        // it was ahead at the look before this one, and this look's is kept.
        let ahead = match self.clock {
            ClockId::Monotonic => 0,
            _ => {
                let monotonic = self.host.clock(ClockId::Monotonic).unwrap_or(now);
                let ahead = now.saturating_sub(monotonic);
                state.offset.replace(ahead).unwrap_or(ahead)
            }
        };
        if let Some(deadline) = expired {
            self.watchers.woke_with(true, false, || {
                paludarium_host::wake_stamp_at(deadline.saturating_sub(ahead))
            });
        }
        state
    }
    fn current(&self) -> Result<std::sync::MutexGuard<'_, State>, Errno> {
        Ok(self.lock(self.host.clock(self.clock)?))
    }
}
impl FileHandle for TimerFile {
    /// Its expiries, placed in time on the machine's clock of wake-ups,
    /// which from now on places every wake-up in time.
    fn watch_wakes(&self, waiter: &Arc<paludarium_host::FirstWakes>) -> bool {
        paludarium_host::WakeClock::time();
        self.watchers.add(waiter);
        self.watched.store(true, Ordering::SeqCst);
        true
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
        self.flags.store(2 | flags & NONBLOCK, Ordering::SeqCst);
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
