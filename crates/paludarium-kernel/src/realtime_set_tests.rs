// Timers and a set of the host's realtime clock, which the guest cannot
// make (`clock_settime` needs CAP_SYS_TIME of the initial user namespace),
// so only a host that moves its clock shows them.

/// `TFD_NONBLOCK`, `TFD_TIMER_ABSTIME` and `TFD_TIMER_CANCEL_ON_SET`.
const NONBLOCK: u64 = 0o4000;
const ABSTIME: u64 = 1;
const CANCEL_ON_SET: u64 = 2;
const ECANCELED: Errno = Errno(125);
const HOUR: u64 = 3_600_000_000_000;

fn realtime(f: &Fixture) -> u64 {
    paludarium_host::Host::clock(&*f.host, paludarium_host::ClockId::Realtime).unwrap()
}
fn monotonic(f: &Fixture) -> u64 {
    paludarium_host::Host::clock(&*f.host, paludarium_host::ClockId::Monotonic).unwrap()
}
/// Sets the host's realtime clock `by` nanoseconds on, or back if negative.
fn set_realtime(f: &Fixture, by: i64) {
    let now = realtime(f);
    f.host.set_clock(
        paludarium_host::ClockId::Realtime,
        now.saturating_add_signed(by),
    );
}
/// A timerfd on `clock` that reads without blocking.
fn timerfd(f: &mut Fixture, clock: u64) -> u64 {
    let fd = f.ret(283, &[clock, NONBLOCK]);
    assert!(fd < 1 << 32, "{fd}");
    fd
}
/// `timerfd_settime(fd, flags, {0, value}, old)`.
fn arm(f: &mut Fixture, fd: u64, flags: u64, value: u64, old: u64) -> u64 {
    f.mem
        .write(
            GuestAddr(DATA),
            &[0, 0, value / 1_000_000_000, value % 1_000_000_000]
                .map(u64::to_le_bytes)
                .concat(),
        )
        .unwrap();
    f.ret(286, &[fd, flags, DATA, old])
}
/// The expirations a read gives, or its error.
fn read(f: &mut Fixture, fd: u64) -> Result<u64, Errno> {
    match f.ret(0, &[fd, DATA + 64, 8]) {
        8 => Ok(f.mem.read_u64(GuestAddr(DATA + 64)).unwrap()),
        r => Err(Errno(-(r as i64) as i32)),
    }
}
/// The time to the timer's next expiry, as `timerfd_gettime` gives it.
fn remaining(f: &mut Fixture, fd: u64) -> u64 {
    assert_eq!(f.ret(287, &[fd, DATA + 128]), 0);
    let seconds = f.mem.read_u64(GuestAddr(DATA + 128 + 16)).unwrap();
    let nanos = f.mem.read_u64(GuestAddr(DATA + 128 + 24)).unwrap();
    seconds * 1_000_000_000 + nanos
}
/// `poll` of `fd` for input, without waiting: its events.
fn polled(f: &mut Fixture, fd: u64) -> u16 {
    let pollfd = [&(fd as u32).to_le_bytes()[..], &1u16.to_le_bytes(), &[0; 2]].concat();
    f.mem.write(GuestAddr(DATA + 192), &pollfd).unwrap();
    f.ret(7, &[DATA + 192, 1, 0]);
    let mut revents = [0; 2];
    f.mem.read(GuestAddr(DATA + 198), &mut revents).unwrap();
    u16::from_le_bytes(revents)
}

/// Once the host's realtime clock is set, an absolute `CLOCK_REALTIME`
/// timer armed with `TFD_TIMER_CANCEL_ON_SET` is readable, and a read fails
/// with `ECANCELED` once, as Linux's `timerfd_clock_was_set` marks it; the
/// timer stays armed.
#[test]
fn a_timerfd_set_to_cancel_is_canceled_once_as_the_realtime_clock_is_set() {
    let mut f = fixture();
    f.host
        .set_clock(paludarium_host::ClockId::Monotonic, 1_000_000_000);
    let fd = timerfd(&mut f, 0);
    let at = realtime(&f) + HOUR;
    assert_eq!(arm(&mut f, fd, ABSTIME | CANCEL_ON_SET, at, 0), 0);
    assert_eq!(read(&mut f, fd), Err(Errno::EAGAIN));
    assert_eq!(polled(&mut f, fd), 0);
    set_realtime(&f, -60_000_000_000);
    assert_eq!(polled(&mut f, fd), 1);
    assert_eq!(read(&mut f, fd), Err(ECANCELED));
    assert_eq!(read(&mut f, fd), Err(Errno::EAGAIN));
    assert_eq!(polled(&mut f, fd), 0);
    assert_eq!(remaining(&mut f, fd), HOUR + 60_000_000_000);
    // Another set cancels it again.
    set_realtime(&f, 60_000_000_000);
    assert_eq!(read(&mut f, fd), Err(ECANCELED));
}

/// `timerfd_settime` arms the timer, then fails with `ECANCELED` for a set
/// not yet read, without writing the old setting.
#[test]
fn a_timerfd_s_settime_fails_with_ecanceled_for_a_set_not_yet_read() {
    let mut f = fixture();
    f.host
        .set_clock(paludarium_host::ClockId::Monotonic, 1_000_000_000);
    let fd = timerfd(&mut f, 0);
    let at = realtime(&f) + HOUR;
    assert_eq!(arm(&mut f, fd, ABSTIME | CANCEL_ON_SET, at, 0), 0);
    set_realtime(&f, (HOUR / 2) as i64);
    f.mem.write_u64(GuestAddr(DATA + 256), 7).unwrap();
    assert_eq!(
        arm(&mut f, fd, ABSTIME | CANCEL_ON_SET, at + HOUR, DATA + 256),
        errno(ECANCELED)
    );
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 256)).unwrap(), 7);
    assert_eq!(remaining(&mut f, fd), HOUR + HOUR / 2);
    assert_eq!(read(&mut f, fd), Err(Errno::EAGAIN));
    assert_eq!(arm(&mut f, fd, ABSTIME | CANCEL_ON_SET, at + HOUR, 0), 0);
}

/// Only an absolute timer on `CLOCK_REALTIME` (or its alarm clock) armed
/// with `TFD_TIMER_CANCEL_ON_SET` is canceled by a set, as Linux's
/// `timerfd_setup_cancel` lists only those.
#[test]
fn only_an_absolute_realtime_timerfd_set_to_cancel_is_canceled() {
    let mut f = fixture();
    f.host
        .set_clock(paludarium_host::ClockId::Monotonic, 1_000_000_000);
    let at = realtime(&f) + HOUR;
    let relative = timerfd(&mut f, 0);
    assert_eq!(arm(&mut f, relative, CANCEL_ON_SET, HOUR, 0), 0);
    let not_to_cancel = timerfd(&mut f, 0);
    assert_eq!(arm(&mut f, not_to_cancel, ABSTIME, at, 0), 0);
    let monotonic_timer = timerfd(&mut f, 1);
    assert_eq!(
        arm(&mut f, monotonic_timer, ABSTIME | CANCEL_ON_SET, 2 * HOUR, 0),
        0
    );
    let boot = timerfd(&mut f, 7);
    assert_eq!(arm(&mut f, boot, ABSTIME | CANCEL_ON_SET, 2 * HOUR, 0), 0);
    let alarm = timerfd(&mut f, 8);
    assert_eq!(arm(&mut f, alarm, ABSTIME | CANCEL_ON_SET, at, 0), 0);
    set_realtime(&f, -60_000_000_000);
    for fd in [relative, not_to_cancel, monotonic_timer, boot] {
        assert_eq!(read(&mut f, fd), Err(Errno::EAGAIN), "{fd}");
    }
    assert_eq!(read(&mut f, alarm), Err(ECANCELED));
}

/// A set cancels a timer only if the clock's offset from the monotonic one
/// differs from the one the timer last saw: its creation's, or the last
/// cancel read. A timer that missed a set while not set to cancel keeps the
/// offset from before it, so the next set cancels it even where it leaves
/// the offset as it is, and one armed after that set is not canceled.
#[test]
fn a_set_cancels_a_timerfd_whose_offset_differs_from_the_clock_s() {
    let mut f = fixture();
    f.host
        .set_clock(paludarium_host::ClockId::Monotonic, 1_000_000_000);
    let stale = timerfd(&mut f, 0);
    set_realtime(&f, HOUR as i64);
    let at = realtime(&f) + HOUR;
    let fresh = timerfd(&mut f, 0);
    for fd in [stale, fresh] {
        assert_eq!(arm(&mut f, fd, ABSTIME | CANCEL_ON_SET, at, 0), 0);
    }
    // A set to the time it is.
    set_realtime(&f, 0);
    assert_eq!(read(&mut f, stale), Err(ECANCELED));
    assert_eq!(read(&mut f, fresh), Err(Errno::EAGAIN));
    // Once read, the timer has the offset of now.
    set_realtime(&f, 0);
    assert_eq!(read(&mut f, stale), Err(Errno::EAGAIN));
}

/// A relative `CLOCK_REALTIME` timerfd runs on the monotonic clock, as
/// Linux's hrtimers make every relative realtime timer: a set moves
/// neither its expiry nor the time left. One on `CLOCK_REALTIME_ALARM`
/// stays on the realtime clock, so a set moves it.
#[test]
fn a_relative_realtime_timerfd_is_not_moved_by_a_set() {
    let mut f = fixture();
    f.host
        .set_clock(paludarium_host::ClockId::Monotonic, 1_000_000_000);
    let fd = timerfd(&mut f, 0);
    assert_eq!(arm(&mut f, fd, 0, 10_000_000_000, 0), 0);
    let alarm = timerfd(&mut f, 8);
    assert_eq!(arm(&mut f, alarm, 0, 10_000_000_000, 0), 0);
    set_realtime(&f, HOUR as i64);
    assert_eq!(read(&mut f, fd), Err(Errno::EAGAIN));
    assert_eq!(remaining(&mut f, fd), 10_000_000_000);
    assert_eq!(read(&mut f, alarm), Ok(1));
    set_realtime(&f, -2 * (HOUR as i64));
    let mono = monotonic(&f);
    f.host
        .set_clock(paludarium_host::ClockId::Monotonic, mono + 9_000_000_000);
    assert_eq!(remaining(&mut f, fd), 1_000_000_000);
    f.host
        .set_clock(paludarium_host::ClockId::Monotonic, mono + 10_000_000_000);
    assert_eq!(read(&mut f, fd), Ok(1));
}

/// An epoll lists an absolute `CLOCK_REALTIME` timerfd that a set of the
/// clock took past its deadline at the set, as Linux's `clock_was_set`
/// fires it then: before an eventfd written after the set, even when the
/// epoll looks at both only later.
#[test]
fn an_epoll_lists_a_realtime_timerfd_a_set_expired_at_the_set() {
    const IN: u32 = 1;
    let mut f = fixture();
    f.host
        .set_clock(paludarium_host::ClockId::Monotonic, 1_000_000_000);
    let event = f.ret(290, &[0, 0]);
    let fd = timerfd(&mut f, 0);
    let at = realtime(&f) + HOUR;
    assert_eq!(arm(&mut f, fd, ABSTIME, at, 0), 0);
    let epoll = f.ret(291, &[0]);
    for (target, data) in [(event, 1u64), (fd, 2)] {
        f.mem
            .write(
                GuestAddr(DATA + 320),
                &[&IN.to_le_bytes()[..], &data.to_le_bytes()].concat(),
            )
            .unwrap();
        assert_eq!(f.ret(233, &[epoll, 1, target, DATA + 320]), 0);
    }
    assert_eq!(f.ret(232, &[epoll, DATA + 384, 2, 0]), 0);
    // The clock is set past the deadline, then the eventfd is written.
    set_realtime(&f, (HOUR + 1_000_000_000) as i64);
    let mono = monotonic(&f);
    f.host
        .set_clock(paludarium_host::ClockId::Monotonic, mono + 1_000_000);
    f.mem.write_u64(GuestAddr(DATA + 448), 1).unwrap();
    assert_eq!(f.ret(1, &[event, DATA + 448, 8]), 8);
    assert_eq!(f.ret(232, &[epoll, DATA + 384, 2, 0]), 2);
    let first = f.mem.read_u64(GuestAddr(DATA + 384 + 4)).unwrap();
    let second = f.mem.read_u64(GuestAddr(DATA + 384 + 12 + 4)).unwrap();
    assert_eq!((first, second), (2, 1));
}

/// `timer_create(clock, sevp, &id)` with `sevp` SIGEV_NONE, or none (a
/// SIGALRM to the process), giving the timer's ID.
fn posix_timer(f: &mut Fixture, clock: u64, signal: bool) -> u64 {
    let (id, sev) = (DATA + 0x300, DATA + 0x340);
    f.mem.write_u64(GuestAddr(sev), 0).unwrap();
    f.mem.write_u64(GuestAddr(sev + 8), 1 << 32).unwrap(); // SIGEV_NONE
    let sevp = if signal { 0 } else { sev };
    assert_eq!(f.ret(nr::TIMER_CREATE, &[clock, sevp, id]), 0);
    u64::from(f.mem.read_u64(GuestAddr(id)).unwrap() as u32)
}
/// `timer_settime(timer, flags, {interval, value}, NULL)`.
fn posix_arm(f: &mut Fixture, timer: u64, flags: u64, interval: u64, value: u64) {
    let spec = DATA + 0x380;
    timer_spec(f, spec, interval, value);
    assert_eq!(f.ret(nr::TIMER_SETTIME, &[timer, flags, spec, 0]), 0);
}
/// The seconds `timer_gettime` gives as left.
fn posix_left(f: &mut Fixture, timer: u64) -> u64 {
    let state = DATA + 0x3c0;
    assert_eq!(f.ret(nr::TIMER_GETTIME, &[timer, state]), 0);
    f.mem.read_u64(GuestAddr(state + 16)).unwrap()
}

/// An absolute `CLOCK_REALTIME` POSIX timer expires when the realtime clock
/// reaches it, as Linux's hrtimer on the realtime base does, whatever set
/// of the clock came between: a set back puts it off.
#[test]
fn an_absolute_realtime_posix_timer_follows_a_set_of_the_clock() {
    let mut f = fixture();
    let timer = posix_timer(&mut f, 0, false);
    let at = realtime(&f) + HOUR;
    posix_arm(&mut f, timer, ABSTIME, 0, at);
    assert_eq!(posix_left(&mut f, timer), 3600);
    set_realtime(&f, -(HOUR as i64));
    assert_eq!(posix_left(&mut f, timer), 7200);
    set_realtime(&f, 2 * HOUR as i64);
    assert_eq!(posix_left(&mut f, timer), 0);
}

/// A set past an absolute `CLOCK_REALTIME` timer sends its signal at once,
/// and a periodic one counts as overruns the periods the set went past,
/// as `hrtimer_forward` counts them from the new time.
#[test]
fn a_set_past_an_absolute_realtime_posix_timer_sends_its_signal() {
    let mut f = fixture();
    let (set, timeout) = (DATA + 0x400, DATA + 0x410);
    let timer = posix_timer(&mut f, 0, true);
    let at = realtime(&f) + HOUR;
    posix_arm(&mut f, timer, ABSTIME, HOUR / 6, at);
    f.mem.write_u64(GuestAddr(set), 1 << 13).unwrap(); // SIGALRM
    // Blocked, as one left open would end the process.
    assert_eq!(f.ret(nr::RT_SIGPROCMASK, &[0, set, 0, 8]), 0);
    f.mem.write_u64(GuestAddr(timeout), 0).unwrap();
    f.mem.write_u64(GuestAddr(timeout + 8), 0).unwrap();
    assert_eq!(
        f.ret(nr::RT_SIGTIMEDWAIT, &[set, 0, timeout, 8]),
        errno(Errno::EAGAIN)
    );
    set_realtime(&f, 2 * HOUR as i64);
    assert_eq!(f.ret(nr::RT_SIGTIMEDWAIT, &[set, 0, timeout, 8]), 14);
    // Seven periods have passed: one signal and six overruns.
    assert_eq!(f.ret(nr::TIMER_GETOVERRUN, &[timer]), 6);
}

/// An absolute expiry that has passed stays where it is: the intervals since
/// then are overruns of the first signal, and the next one counts from it,
/// as Linux's `hrtimer_forward` has it.
#[test]
fn an_absolute_expiry_that_has_passed_keeps_its_intervals() {
    use paludarium_host::{ClockId, Host};
    const NANOS: u64 = 1_000_000_000;
    let mut f = fixture();
    let (set, timeout) = (DATA + 0x400, DATA + 0x410);
    f.mem.write_u64(GuestAddr(set), 1 << 13).unwrap(); // SIGALRM
    assert_eq!(f.ret(nr::RT_SIGPROCMASK, &[0, set, 0, 8]), 0);
    f.mem.write_u64(GuestAddr(timeout), 0).unwrap();
    f.mem.write_u64(GuestAddr(timeout + 8), 0).unwrap();
    for (clock, id) in [(0, ClockId::Realtime), (1, ClockId::Monotonic), (7, ClockId::Boottime)] {
        f.host.set_clock(id, 1_000 * NANOS);
        let now = f.host.clock(id).unwrap();
        for signal in [true, false] {
            let timer = posix_timer(&mut f, clock, signal);
            let spec = DATA + 0x380;
            let interval = now / 7 * 2;
            for (at, value) in [interval / NANOS, interval % NANOS, 0, 1].into_iter().enumerate() {
                let at = GuestAddr(spec + 8 * at as u64);
                f.mem.write_u64(at, value).unwrap();
            }
            assert_eq!(f.ret(nr::TIMER_SETTIME, &[timer, ABSTIME, spec, 0]), 0);
            let taken = f.ret(nr::RT_SIGTIMEDWAIT, &[set, 0, timeout, 8]);
            let overruns = f.ret(nr::TIMER_GETOVERRUN, &[timer]);
            let wanted = if signal { (14, 3) } else { (errno(Errno::EAGAIN), 0) };
            assert_eq!((taken, overruns), wanted, "clock {clock}");
            let left = posix_left(&mut f, timer);
            assert!(left <= now / 7 / NANOS, "clock {clock}: {left} s left");
        }
    }
}

/// A relative timer on `CLOCK_TAI` stays on that clock, which a set of the
/// realtime clock moves with it; one on `CLOCK_REALTIME` runs on the
/// monotonic clock (`__hrtimer_setup`), which no set moves.
#[test]
fn a_set_moves_a_relative_tai_posix_timer_but_not_a_realtime_one() {
    let mut f = fixture();
    let tai = posix_timer(&mut f, 11, false);
    let real = posix_timer(&mut f, 0, false);
    posix_arm(&mut f, tai, 0, 0, HOUR);
    posix_arm(&mut f, real, 0, 0, HOUR);
    set_realtime(&f, (HOUR / 2) as i64);
    assert_eq!(posix_left(&mut f, tai), 1800);
    assert_eq!(posix_left(&mut f, real), 3600);
}

/// A relative `clock_nanosleep` on `CLOCK_REALTIME` sleeps on the monotonic
/// clock, as Linux turns every relative realtime timer into a monotonic
/// one: a set back while it sleeps does not make it longer.
#[test]
fn a_relative_realtime_clock_nanosleep_is_not_moved_by_a_set() {
    let mut f = fixture();
    let req = DATA + 0x440;
    f.mem.write_u64(GuestAddr(req), 1).unwrap();
    f.mem.write_u64(GuestAddr(req + 8), 0).unwrap();
    // The realtime clock is set an hour back once the sleep has begun.
    let host = Arc::downgrade(&f.host);
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    f.host.hold_jumps(Arc::new(move || {
        if let Some(host) = host.upgrade()
            && !done.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            let now = paludarium_host::Host::clock(&*host, paludarium_host::ClockId::Realtime)
                .unwrap();
            host.set_clock(paludarium_host::ClockId::Realtime, now - HOUR);
        }
        (0, 0)
    }));
    let start = monotonic(&f);
    assert_eq!(f.ret(230, &[0, 0, req, 0]), 0); // clock_nanosleep
    let slept = monotonic(&f) - start;
    assert!((1_000_000_000..2_000_000_000).contains(&slept), "{slept}");
}

/// A `SIGEV_NONE` timer on the realtime clock is never armed on Linux, so a
/// one-shot one that a set went past shows time left again once the clock
/// is set back before it (`common_timer_get` reads it from its expiry).
#[test]
fn a_set_back_shows_time_left_again_on_a_sigev_none_realtime_timer() {
    let mut f = fixture();
    let timer = posix_timer(&mut f, 0, false);
    let at = realtime(&f) + HOUR / 12;
    posix_arm(&mut f, timer, ABSTIME, 0, at);
    // One that sends a signal, far off, has the expiry look at the clock.
    let far = posix_timer(&mut f, 0, true);
    let later = realtime(&f) + 10 * HOUR;
    posix_arm(&mut f, far, ABSTIME, 0, later);
    set_realtime(&f, HOUR as i64);
    // A look at the timers, as a wait makes, finds nothing to expire.
    let (set, timeout) = (DATA + 0x400, DATA + 0x410);
    f.mem.write_u64(GuestAddr(set), 1 << 13).unwrap();
    f.mem.write_u64(GuestAddr(timeout), 0).unwrap();
    f.mem.write_u64(GuestAddr(timeout + 8), 0).unwrap();
    assert_eq!(
        f.ret(nr::RT_SIGTIMEDWAIT, &[set, 0, timeout, 8]),
        errno(Errno::EAGAIN)
    );
    assert_eq!(posix_left(&mut f, timer), 0);
    set_realtime(&f, -(HOUR as i64));
    assert_eq!(posix_left(&mut f, timer), 300);
}

/// A one-shot timer that has expired keeps its expiry, which
/// `timerfd_gettime` counts from (Linux's `timerfd_get_remaining`, never
/// below 0): once the realtime clock is set back before it, an absolute
/// realtime one shows that time left again.
#[test]
fn an_expired_realtime_timerfd_shows_time_left_again_after_a_set_back() {
    let mut f = fixture();
    let fd = timerfd(&mut f, 0);
    let at = realtime(&f) + HOUR / 12;
    assert_eq!(arm(&mut f, fd, ABSTIME, at, 0), 0);
    set_realtime(&f, HOUR as i64);
    assert_eq!(read(&mut f, fd), Ok(1));
    assert_eq!(remaining(&mut f, fd), 0);
    set_realtime(&f, -(HOUR as i64));
    assert_eq!(remaining(&mut f, fd), HOUR / 12);
    // A timer disarmed by a zero value shows none.
    assert_eq!(arm(&mut f, fd, 0, 0, 0), 0);
    assert_eq!(remaining(&mut f, fd), 0);
}

/// `ioctl(fd, TFD_IOC_SET_TICKS, &ticks)`: its return.
fn set_ticks(f: &mut Fixture, fd: u64, ticks: u64) -> u64 {
    f.mem.write_u64(GuestAddr(DATA + 320), ticks).unwrap();
    f.ret(16, &[fd, 0x4008_5400, DATA + 320])
}

/// `TFD_IOC_SET_TICKS` on a timer a set has canceled fails with
/// `ECANCELED`, taking the cancel in as Linux's `timerfd_canceled` does: the
/// expiry the set counted is then read, and a count is set after it.
#[test]
fn setting_the_ticks_of_a_canceled_timerfd_fails_with_ecanceled() {
    let mut f = fixture();
    let fd = timerfd(&mut f, 0);
    let at = realtime(&f) + HOUR;
    assert_eq!(arm(&mut f, fd, ABSTIME | CANCEL_ON_SET, at, 0), 0);
    set_realtime(&f, (HOUR / 2) as i64);
    assert_eq!(set_ticks(&mut f, fd, 5), errno(ECANCELED));
    assert_eq!(read(&mut f, fd), Ok(1));
    assert_eq!(set_ticks(&mut f, fd, 5), 0);
    assert_eq!(read(&mut f, fd), Ok(5));
}

/// `TFD_IOC_SET_TICKS` sets the count a read gives: none is `EINVAL`, an
/// unreadable count `EFAULT`, and an expired periodic timer still adds the
/// periods it has gone past since its expiry as it is read.
#[test]
fn setting_a_timerfd_s_ticks_sets_what_a_read_gives() {
    let mut f = fixture();
    let fd = timerfd(&mut f, 1);
    assert_eq!(f.ret(16, &[fd, 0x4008_5400, 8]), errno(Errno::EFAULT));
    assert_eq!(set_ticks(&mut f, fd, 0), errno(Errno::EINVAL));
    assert_eq!(f.ret(16, &[fd, 0x4008_5401, DATA + 320]), errno(Errno::ENOTTY));
    assert_eq!(set_ticks(&mut f, fd, 9), 0);
    assert_eq!(set_ticks(&mut f, fd, 4), 0);
    assert_eq!(read(&mut f, fd), Ok(4));
    assert_eq!(read(&mut f, fd), Err(Errno::EAGAIN));
    // Bits above the request's 32 are not looked at.
    assert_eq!(f.ret(16, &[fd, 1 << 32 | 0x4008_5400, DATA + 320]), 0);
    assert_eq!(read(&mut f, fd), Ok(4));
    // Every 10 s from 10 s on, looked at 35 s on: three expiries, and the
    // count set at the first one gains the two since.
    f.mem
        .write(
            GuestAddr(DATA),
            &[10, 0, 10, 0].map(u64::to_le_bytes).concat(),
        )
        .unwrap();
    assert_eq!(f.ret(286, &[fd, 0, DATA, 0]), 0);
    let start = monotonic(&f);
    f.host
        .set_clock(paludarium_host::ClockId::Monotonic, start + 35_000_000_000);
    assert_eq!(set_ticks(&mut f, fd, 100), 0);
    assert_eq!(read(&mut f, fd), Ok(102));
}

/// A host that tells of the sets of its realtime clock tells the process
/// as each is noticed, so its waits look at the realtime POSIX timers at
/// the set, as Linux's `clock_was_set` fires them, rather than when a thread
/// next looks at the clock.
#[test]
fn a_set_wakes_the_waits_of_a_process_with_a_realtime_posix_timer_at_once() {
    let mut f = fixture();
    let timer = posix_timer(&mut f, 0, true);
    let at = realtime(&f) + 2 * HOUR;
    posix_arm(&mut f, timer, ABSTIME, 0, at);
    let before = f.kernel.group.timer_generation();
    set_realtime(&f, 3 * HOUR as i64);
    assert!(f.kernel.group.timer_generation() > before);
    // A set of less than a millisecond wakes nothing.
    let woken = f.kernel.group.timer_generation();
    set_realtime(&f, 1000);
    assert_eq!(f.kernel.group.timer_generation(), woken);
}
