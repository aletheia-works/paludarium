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
