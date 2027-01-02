#[test]
fn memory_shared_anonymous_rounds_length() {
    let mut f = fixture();
    let at = 0x6000_0000;
    assert_eq!(
        f.ret(syscalls::nr::MMAP, &[at, 4097, 3, 0x31, u64::MAX, 0]),
        at
    );
    f.mem.write(GuestAddr(at + 4096), &[42]).unwrap();
    let mut byte = [0];
    f.mem.read(GuestAddr(at + 4096), &mut byte).unwrap();
    assert_eq!(byte, [42]);
}
#[test]
fn memory_hint_rounds_down() {
    let mut f = fixture();
    assert_eq!(
        f.ret(
            syscalls::nr::MMAP,
            &[0x6000_007b, 4096, 3, 0x22, u64::MAX, 0]
        ),
        0x6000_0000
    );
}
#[test]
fn memory_prot_sem_accepted() {
    let mut f = fixture();
    assert_eq!(f.ret(syscalls::nr::MPROTECT, &[DATA, 4096, 8]), 0);
    assert!(f.mem.read(GuestAddr(DATA), &mut [0]).is_err());
}
#[test]
fn memory_noreplace_preserves_bytes() {
    let mut f = fixture();
    f.mem.write(GuestAddr(DATA), &[41]).unwrap();
    assert_eq!(
        f.ret(syscalls::nr::MMAP, &[DATA, 4096, 3, 0x100022, u64::MAX, 0]),
        errno(Errno::EEXIST)
    );
    let mut byte = [0];
    f.mem.read(GuestAddr(DATA), &mut byte).unwrap();
    assert_eq!(byte, [41]);
}
#[test]
fn memory_fixed_overflow_preserves_bytes() {
    let mut f = fixture();
    f.mem.write(GuestAddr(DATA), &[41]).unwrap();
    assert_eq!(
        f.ret(syscalls::nr::MMAP, &[DATA, u64::MAX, 3, 0x32, u64::MAX, 0]),
        errno(Errno::ENOMEM)
    );
    let mut byte = [0];
    f.mem.read(GuestAddr(DATA), &mut byte).unwrap();
    assert_eq!(byte, [41]);
}
#[test]
fn memory_zero_length_rejected() {
    let mut f = fixture();
    assert_eq!(
        f.ret(syscalls::nr::MMAP, &[0, 0, 3, 0x22, u64::MAX, 0]),
        errno(Errno::EINVAL)
    );
    assert_eq!(
        f.ret(syscalls::nr::MUNMAP, &[DATA, 0]),
        errno(Errno::EINVAL)
    );
}
#[test]
fn memory_fixed_replacement_zero_fills() {
    let mut f = fixture();
    f.mem.write(GuestAddr(DATA), &[41]).unwrap();
    assert_eq!(
        f.ret(syscalls::nr::MMAP, &[DATA, 4096, 3, 0x32, u64::MAX, 0]),
        DATA
    );
    let mut byte = [99];
    f.mem.read(GuestAddr(DATA), &mut byte).unwrap();
    assert_eq!(byte, [0]);
}
#[test]
fn memory_brk_failure_returns_current() {
    let mut f = fixture();
    assert_eq!(f.ret(syscalls::nr::BRK, &[u64::MAX]), 0x20_0000);
}

fn timespec(f: &mut Fixture, sec: i64, nsec: i64) {
    f.mem.write(GuestAddr(DATA), &sec.to_le_bytes()).unwrap();
    f.mem
        .write(GuestAddr(DATA + 8), &nsec.to_le_bytes())
        .unwrap();
}
#[test]
fn gettimeofday_and_time_read_the_real_time_clock() {
    let mut f = fixture();
    f.host
        .set_clock(paludarium_host::ClockId::Realtime, 5_000_123_456);
    f.host.set_clock(paludarium_host::ClockId::Monotonic, 7);
    f.mem.write(GuestAddr(DATA + 16), &[0xff; 8]).unwrap();
    assert_eq!(f.ret(syscalls::nr::GETTIMEOFDAY, &[DATA, DATA + 16]), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA)).unwrap(), 5);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 8)).unwrap(), 123);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 16)).unwrap(), 0);
    assert_eq!(f.ret(syscalls::nr::GETTIMEOFDAY, &[0, 0]), 0);
    let fault = Errno::EFAULT.to_syscall_return();
    assert_eq!(f.ret(syscalls::nr::GETTIMEOFDAY, &[8, 0]), fault);
    assert_eq!(f.ret(syscalls::nr::GETTIMEOFDAY, &[0, 8]), fault);
    assert_eq!(f.ret(syscalls::nr::TIME, &[DATA + 32]), 5);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 32)).unwrap(), 5);
    assert_eq!(f.ret(syscalls::nr::TIME, &[0]), 5);
    assert_eq!(f.ret(syscalls::nr::TIME, &[8]), fault);
}
#[test]
fn coarse_clocks_and_time_give_the_latest_tick() {
    let mut f = fixture();
    f.host
        .set_clock(paludarium_host::ClockId::Realtime, 5_999_999_999);
    f.host
        .set_clock(paludarium_host::ClockId::Monotonic, 2_000_500_000);
    // CLOCK_MONOTONIC_COARSE: the latest of the host's ticks, on whole
    // multiples of it; CLOCK_REALTIME_COARSE: the real time at that same
    // instant, whatever its own phase.
    let tick = syscalls::scheduler_slice(&*f.host).tick;
    let since = 2_000_500_000 % tick;
    assert_eq!(f.ret(syscalls::nr::CLOCK_GETTIME, &[5, DATA]), 0);
    let coarse = 5_999_999_999 - since;
    assert_eq!(f.mem.read_u64(GuestAddr(DATA)).unwrap(), coarse / 1_000_000_000);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 8)).unwrap(), coarse % 1_000_000_000);
    assert_eq!(f.ret(syscalls::nr::CLOCK_GETTIME, &[6, DATA]), 0);
    let coarse = 2_000_500_000 - since;
    assert_eq!(f.mem.read_u64(GuestAddr(DATA)).unwrap(), coarse / 1_000_000_000);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 8)).unwrap(), coarse % 1_000_000_000);
    // The precise clocks are not cut.
    assert_eq!(f.ret(syscalls::nr::CLOCK_GETTIME, &[0, DATA]), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 8)).unwrap(), 999_999_999);
    // time() gives CLOCK_REALTIME_COARSE's seconds.
    assert_eq!(f.ret(syscalls::nr::TIME, &[0]), 5);
    // A real time nearer its start than the monotonic clock is to its tick
    // stops at 0.
    f.host.set_clock(paludarium_host::ClockId::Realtime, since / 2);
    assert_eq!(f.ret(syscalls::nr::CLOCK_GETTIME, &[5, DATA]), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA)).unwrap(), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 8)).unwrap(), 0);
}
#[test]
fn time_clock_serialization() {
    let mut f = fixture();
    f.host
        .set_clock(paludarium_host::ClockId::Monotonic, 2_000_000_007);
    assert_eq!(f.ret(syscalls::nr::CLOCK_GETTIME, &[1, DATA]), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA)).unwrap(), 2);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 8)).unwrap(), 7);
}
#[test]
fn time_bad_clock() {
    let mut f = fixture();
    assert_eq!(
        f.ret(syscalls::nr::CLOCK_GETTIME, &[u64::MAX, DATA]),
        errno(Errno::EINVAL)
    );
}
#[test]
fn time_bad_pointer() {
    let mut f = fixture();
    assert_eq!(
        f.ret(syscalls::nr::CLOCK_GETTIME, &[1, 1]),
        errno(Errno::EFAULT)
    );
}
#[test]
fn time_negative_seconds() {
    let mut f = fixture();
    timespec(&mut f, -1, 0);
    assert_eq!(
        f.ret(syscalls::nr::NANOSLEEP, &[DATA, 0]),
        errno(Errno::EINVAL)
    );
}
#[test]
fn time_nanoseconds_range() {
    let mut f = fixture();
    timespec(&mut f, 0, 1_000_000_000);
    assert_eq!(
        f.ret(syscalls::nr::NANOSLEEP, &[DATA, 0]),
        errno(Errno::EINVAL)
    );
}
#[test]
fn time_relative_deadline() {
    let mut f = fixture();
    f.host.set_clock(paludarium_host::ClockId::Monotonic, 100);
    timespec(&mut f, 0, 42);
    assert_eq!(f.ret(syscalls::nr::NANOSLEEP, &[DATA, 0]), 0);
    assert_eq!(f.host.clock(paludarium_host::ClockId::Monotonic), Ok(142));
}
#[test]
fn time_absolute_deadline() {
    let mut f = fixture();
    f.host.set_clock(paludarium_host::ClockId::Monotonic, 100);
    timespec(&mut f, 0, 42);
    assert_eq!(
        f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[1, 1, DATA, DATA + 16]),
        0
    );
    assert_eq!(f.host.clock(paludarium_host::ClockId::Monotonic), Ok(100));
}
#[test]
fn clock_nanosleep_clocks_and_flags() {
    let mut f = fixture();
    f.host
        .set_clock(paludarium_host::ClockId::Realtime, 1_000);
    f.host.set_clock(paludarium_host::ClockId::Monotonic, 100);
    timespec(&mut f, 0, 42);
    // BOOTTIME sleeps on the boot-time clock (here the monotonic time), TAI
    // on the real-time one, and flags other than TIMER_ABSTIME are not
    // looked at.
    assert_eq!(f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[7, 2, DATA, 0]), 0);
    assert_eq!(f.host.clock(paludarium_host::ClockId::Monotonic), Ok(142));
    assert_eq!(f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[11, !1, DATA, 0]), 0);
    // Clocks that cannot sleep, before the request is read; unknown ones.
    for clock in [3, 4, 5, 6] {
        assert_eq!(
            f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[clock, 0, 8, 0]),
            errno(Errno::EOPNOTSUPP)
        );
    }
    for clock in [10, 12, u64::from(u32::MAX)] {
        assert_eq!(
            f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[clock, 0, DATA, 0]),
            errno(Errno::EINVAL)
        );
    }
}
/// The auxiliary clocks (16 to 23) are off: they cannot be read
/// (`ENODEV`, before the pointer is written), have a resolution of 1 ns,
/// and have no sleeps or timers (`EOPNOTSUPP`). Setting or adjusting one
/// is checked, wants `CAP_SYS_TIME` for a change (`EPERM`), and then gives
/// `ENODEV`. 15 and 24 are no clock.
#[test]
fn auxiliary_clocks_are_off() {
    let mut f = fixture();
    let root = f.thread.state.credentials.clone();
    let user = root.setresuid(1000, 1000, 1000).unwrap();
    for clock in 16..=23 {
        assert_eq!(
            f.ret(syscalls::nr::CLOCK_GETTIME, &[clock, 8]),
            errno(Errno::ENODEV)
        );
        timespec(&mut f, 7, 7);
        assert_eq!(f.ret(syscalls::nr::CLOCK_GETRES, &[clock, DATA]), 0);
        assert_eq!(f.mem.read_u64(GuestAddr(DATA)).unwrap(), 0);
        assert_eq!(f.mem.read_u64(GuestAddr(DATA + 8)).unwrap(), 1);
        for (credentials, set) in [(&root, Errno::ENODEV), (&user, Errno::EPERM)] {
            f.thread.state.credentials = credentials.clone();
            timespec(&mut f, 7, 7);
            assert_eq!(
                f.ret(syscalls::nr::CLOCK_SETTIME, &[clock, DATA]),
                errno(set)
            );
            timespec(&mut f, 0, 1_000_000_000);
            assert_eq!(
                f.ret(syscalls::nr::CLOCK_SETTIME, &[clock, DATA]),
                errno(Errno::EINVAL)
            );
        }
        f.thread.state.credentials = root.clone();
        assert_eq!(
            f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[clock, 0, 8, 0]),
            errno(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            f.ret(syscalls::nr::TIMER_CREATE, &[clock, 0, DATA]),
            errno(Errno::EOPNOTSUPP)
        );
    }
    for clock in [15, 24] {
        assert_eq!(
            f.ret(syscalls::nr::CLOCK_GETTIME, &[clock, DATA]),
            errno(Errno::EINVAL)
        );
        assert_eq!(
            f.ret(syscalls::nr::CLOCK_GETRES, &[clock, DATA]),
            errno(Errno::EINVAL)
        );
    }
    // clock_adjtime: modes (ADJ_OFFSET_SS_READ is 0xa001), tick, the offset
    // to set's part of a second, status and frequency, with root's answer
    // and a user's; nothing is written back.
    let (enodev, einval, eperm) = (Errno::ENODEV, Errno::EINVAL, Errno::EPERM);
    let cases: [(u32, i32, i64, i64, Errno, Errno); 14] = [
        (0, 0, 0, 0, enodev, enodev),
        (0xa001, 0, 0, 0, enodev, enodev),
        (0x8000, 0, 0, 0, einval, einval),
        (0x8001, 0, 0, 0, enodev, eperm),
        (0x0001, 0, 0, 0, enodev, eperm),
        (0x4000, 0, 0, 10_000, enodev, eperm),
        (0x4000, 0, 0, 8_999, einval, eperm),
        (0x0100, 0, 999_999, 0, enodev, eperm),
        (0x0100, 0, 1_000_000, 0, einval, eperm),
        (0x2100, 0, 1_000_000, 0, enodev, eperm),
        (0xa001 | 0x0010, 0x0010, 0, 0, einval, einval),
        (0xa001 | 0x0010, 0x0004, 0, 0, einval, einval),
        (0xa001 | 0x0080, 0, 0, 0, einval, einval),
        (0xa001 | 0x0002, 0, 0, 0, enodev, enodev),
    ];
    for (modes, status, part, tick, as_root, as_user) in cases {
        let mut timex = [0u8; 208];
        timex[..4].copy_from_slice(&modes.to_le_bytes());
        timex[8..16].copy_from_slice(&77i64.to_le_bytes());
        timex[40..44].copy_from_slice(&status.to_le_bytes());
        timex[80..88].copy_from_slice(&part.to_le_bytes());
        timex[88..96].copy_from_slice(&tick.to_le_bytes());
        for (credentials, want) in [(&root, as_root), (&user, as_user)] {
            f.thread.state.credentials = credentials.clone();
            f.mem.write(GuestAddr(DATA), &timex).unwrap();
            assert_eq!(
                f.ret(syscalls::nr::CLOCK_ADJTIME, &[16, DATA]),
                errno(want),
                "modes {modes:#x}"
            );
            assert_eq!(f.mem.read_u64(GuestAddr(DATA + 8)).unwrap(), 77);
        }
    }
    // A frequency past range.
    let mut timex = [0u8; 208];
    timex[..4].copy_from_slice(&(0xa001u32 | 0x0002).to_le_bytes());
    timex[16..24].copy_from_slice(&i64::MAX.to_le_bytes());
    f.mem.write(GuestAddr(DATA), &timex).unwrap();
    assert_eq!(
        f.ret(syscalls::nr::CLOCK_ADJTIME, &[16, DATA]),
        errno(Errno::EINVAL)
    );
}
/// The boot-time clocks read, sleep and time on the host's boot-time
/// clock, ahead of the monotonic one by the time the host was suspended,
/// and `sysinfo` takes its uptime from it.
#[test]
fn boot_time_clocks_count_the_time_suspended() {
    use paludarium_host::ClockId;
    let mut f = fixture();
    f.host.set_clock(ClockId::Monotonic, 100);
    f.host.set_clock(ClockId::Boottime, 5_000_000_100);
    for (clock, seconds) in [(1, 0), (4, 0), (7, 5), (9, 5)] {
        assert_eq!(f.ret(syscalls::nr::CLOCK_GETTIME, &[clock, DATA]), 0);
        let read = |at| f.mem.read_u64(GuestAddr(at)).unwrap();
        assert_eq!((read(DATA), read(DATA + 8)), (seconds, 100), "{clock}");
    }
    // An absolute sleep ends at the boot-time clock's time, 42 ns on.
    timespec(&mut f, 5, 142);
    assert_eq!(f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[7, 1, DATA, 0]), 0);
    assert_eq!(f.host.clock(ClockId::Monotonic), Ok(142));
    // A timerfd set to 10 ns past it has 10 ns left.
    let fd = f.ret(syscalls::nr::TIMERFD_CREATE, &[7, 0]);
    assert!((fd as i64) >= 0, "{fd}");
    let new = DATA + 64;
    for (at, value) in [(new, 0), (new + 8, 0), (new + 16, 5), (new + 24, 152)] {
        f.mem.write(GuestAddr(at), &u64::to_le_bytes(value)).unwrap();
    }
    assert_eq!(f.ret(syscalls::nr::TIMERFD_SETTIME, &[fd, 1, new, 0]), 0);
    assert_eq!(f.ret(syscalls::nr::TIMERFD_GETTIME, &[fd, DATA]), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 16)).unwrap(), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 24)).unwrap(), 10);
    // The uptime, rounded up to a second.
    assert_eq!(f.ret(syscalls::nr::SYSINFO, &[DATA]), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA)).unwrap(), 6);
}
/// A POSIX timer on `CLOCK_BOOTTIME` keeps its deadline on that clock: a
/// suspension of the host that passes it expires it as the host resumes,
/// with no more monotonic time, as Linux's boot-time hrtimer does. The
/// process's waits are woken to see it.
#[test]
fn a_boot_time_posix_timer_expires_as_the_host_resumes() {
    use paludarium_host::ClockId;
    const SECOND: u64 = 1_000_000_000;
    let mut f = fixture();
    f.host.set_clock(ClockId::Monotonic, SECOND);
    f.host.set_clock(ClockId::Boottime, 2 * SECOND);
    // SIGALRM blocked, to be seen pending.
    let mask = DATA + 0x200;
    f.mem.write_u64(GuestAddr(mask), 1 << 13).unwrap();
    assert_eq!(f.ret(syscalls::nr::RT_SIGPROCMASK, &[0, mask, 0, 8]), 0);
    let id = DATA + 0x100;
    assert_eq!(f.ret(syscalls::nr::TIMER_CREATE, &[7, 0, id]), 0);
    let new = DATA + 0x40;
    for (at, value) in [(new, 0), (new + 8, 0), (new + 16, 10), (new + 24, 0)] {
        f.mem.write_u64(GuestAddr(at), value).unwrap();
    }
    assert_eq!(f.ret(syscalls::nr::TIMER_SETTIME, &[0, 0, new, 0]), 0);
    let left = |f: &mut Fixture| {
        assert_eq!(f.ret(syscalls::nr::TIMER_GETTIME, &[0, DATA + 0x80]), 0);
        let read = |at| f.mem.read_u64(GuestAddr(DATA + 0x80 + at)).unwrap();
        read(16) * SECOND + read(24)
    };
    assert_eq!(left(&mut f), 10 * SECOND);
    // A suspension of 4 s counts towards it; one of a minute passes it.
    f.host.set_clock(ClockId::Boottime, 6 * SECOND);
    assert_eq!(left(&mut f), 6 * SECOND);
    f.host.set_clock(ClockId::Boottime, 66 * SECOND);
    // The process's waits see it within 10 ms of real time, the virtual
    // clock moving on by as little.
    let pending = DATA + 0x300;
    let mut seen = false;
    for _ in 0..500 {
        timespec(&mut f, 0, 1);
        assert_eq!(f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[1, 0, DATA, 0]), 0);
        assert_eq!(f.ret(syscalls::nr::RT_SIGPENDING, &[pending, 8]), 0);
        if f.mem.read_u64(GuestAddr(pending)).unwrap() & 1 << 13 != 0 {
            seen = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(seen);
    let mono = f.host.clock(ClockId::Monotonic).unwrap();
    assert!(mono < 2 * SECOND, "{mono}");
}
/// Linux's `make_process_cpuclock` and `make_thread_cpuclock`.
fn cpu_clock_id(pid: u32, thread: bool, which: i32) -> u64 {
    u64::from(((!(pid as i32)) << 3 | if thread { 4 } else { 0 } | which) as u32)
}
#[test]
fn cpu_clocks_of_tasks_by_number() {
    let mut f = fixture();
    let (einval, enotsup) = (errno(Errno::EINVAL), errno(Errno::EOPNOTSUPP));
    let pid = f.ret(39, &[]) as u32;
    let gettime = |f: &mut Fixture, id: u64| f.ret(syscalls::nr::CLOCK_GETTIME, &[id, DATA]);
    let getres = |f: &mut Fixture, id: u64| {
        let r = f.ret(syscalls::nr::CLOCK_GETRES, &[id, DATA]);
        (r, f.mem.read_u64(GuestAddr(DATA + 8)).unwrap())
    };
    // The caller's own clocks: by 0, by its number, and its thread's number
    // as a process clock too, which only clock_gettime takes.
    for which in 0..3 {
        assert_eq!(gettime(&mut f, cpu_clock_id(0, false, which)), 0);
        assert_eq!(gettime(&mut f, cpu_clock_id(pid, false, which)), 0);
        assert_eq!(gettime(&mut f, cpu_clock_id(pid, true, which)), 0);
    }
    // A tick for the clocks Linux counts by ticks, 1 ns for the run time.
    assert_eq!(getres(&mut f, cpu_clock_id(pid, false, 0)), (0, 1_000_000));
    assert_eq!(getres(&mut f, cpu_clock_id(pid, true, 1)), (0, 1_000_000));
    assert_eq!(getres(&mut f, cpu_clock_id(0, false, 2)), (0, 1));
    // No such task, a dynamic clock (no file here is one), the fourth kind.
    assert_eq!(gettime(&mut f, cpu_clock_id(0x0fff_fff0, false, 2)), einval);
    assert_eq!(getres(&mut f, cpu_clock_id(0x0fff_fff0, true, 2)).0, einval);
    assert_eq!(gettime(&mut f, cpu_clock_id(3, false, 3)), einval);
    assert_eq!(gettime(&mut f, cpu_clock_id(pid, true, 3)), einval);
    // A clockid_t is an int.
    assert_eq!(gettime(&mut f, 1 << 32 | 1), 0);
    assert_eq!(getres(&mut f, 1 << 32 | 6).0, 0);
    // Sleeps: none on a dynamic clock; a CPU clock reads the request first.
    timespec(&mut f, 0, 42);
    let nsleep = |f: &mut Fixture, id: u64, req: u64| {
        f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[id, 0, req, 0])
    };
    assert_eq!(nsleep(&mut f, cpu_clock_id(3, false, 3), 8), enotsup);
    assert_eq!(nsleep(&mut f, 2, 8), errno(Errno::EFAULT));
    assert_eq!(nsleep(&mut f, cpu_clock_id(pid, true, 2), 8), errno(Errno::EFAULT));
    assert_eq!(nsleep(&mut f, cpu_clock_id(pid, true, 2), DATA), einval);
    // No such task; on the process's clock by number, a time that has come
    // returns at once.
    assert_eq!(nsleep(&mut f, cpu_clock_id(0x0fff_fff0, false, 2), DATA), einval);
    timespec(&mut f, 0, 0);
    assert_eq!(nsleep(&mut f, 2, DATA), 0);
    assert_eq!(
        f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[cpu_clock_id(pid, false, 0), 1, DATA, 0]),
        0
    );
    timespec(&mut f, 0, 42);
    // Timers: on the thread's clock by its number; none on a dynamic clock,
    // and a task not found after the ID is out, which is then used up.
    let id = DATA + 64;
    let create = |f: &mut Fixture, clock: u64| f.ret(syscalls::nr::TIMER_CREATE, &[clock, 0, id]);
    assert_eq!(create(&mut f, cpu_clock_id(pid, true, 2)), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(id)).unwrap() as u32, 0);
    assert_eq!(create(&mut f, cpu_clock_id(3, false, 3)), enotsup);
    assert_eq!(create(&mut f, cpu_clock_id(0x0fff_fff0, false, 2)), einval);
    assert_eq!(f.mem.read_u64(GuestAddr(id)).unwrap() as u32, 1);
    assert_eq!(create(&mut f, cpu_clock_id(0, false, 0)), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(id)).unwrap() as u32, 2);
}
/// The process's CPU clock sleeps until the process has used the time; this
/// host counts wall time as CPU time.
#[test]
fn clock_nanosleep_on_the_process_cpu_clock() {
    let mut f = fixture();
    f.host.set_clock(paludarium_host::ClockId::Monotonic, 1_000_000_000);
    // A time that has passed, and nothing to sleep: at once.
    timespec(&mut f, 0, 0);
    assert_eq!(f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[2, 1, DATA, 0]), 0);
    assert_eq!(f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[2, 0, DATA, 0]), 0);
    assert_eq!(
        f.host.clock(paludarium_host::ClockId::Monotonic),
        Ok(1_000_000_000)
    );
    // A relative sleep ends once the time is used, by the tick, which is the
    // host's: 1 ms at 1000 Hz, 4 ms at 250 Hz.
    timespec(&mut f, 0, 2_500_000);
    assert_eq!(f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[2, 0, DATA, 0]), 0);
    let tick = syscalls::scheduler_slice(&*f.host).tick;
    assert_eq!(
        f.host.clock(paludarium_host::ClockId::Monotonic),
        Ok(1_000_000_000 + 2_500_000_u64.next_multiple_of(tick))
    );
    // Bad requests.
    timespec(&mut f, -1, 0);
    assert_eq!(
        f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[2, 0, DATA, 0]),
        errno(Errno::EINVAL)
    );
    assert_eq!(
        f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[2, 0, 8, 0]),
        errno(Errno::EFAULT)
    );
    // A signal ends it with the time left, and restart_syscall resumes it
    // on the same clock.
    timespec(&mut f, 2, 42);
    f.host.interrupt_next_wait();
    assert_eq!(
        f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[2, 0, DATA, DATA + 16]),
        errno(Errno(4))
    );
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 16)).unwrap(), 2);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 24)).unwrap(), 42);
    assert!(matches!(
        f.thread.state.restart_block,
        Some(signals::RestartBlock::Sleep {
            clock: signals::SleepClock::ProcessCpu,
            ..
        })
    ));
    // The other threads account their CPU time only while it sleeps.
    assert!(!f.kernel.group.cpu_timers_armed());
}
#[test]
fn alarm_clocks_sleep_and_time_with_cap_wake_alarm() {
    let mut f = fixture();
    f.host
        .set_clock(paludarium_host::ClockId::Realtime, 1_000);
    f.host.set_clock(paludarium_host::ClockId::Monotonic, 100);
    timespec(&mut f, 0, 42);
    // REALTIME_ALARM sleeps on the real-time clock, BOOTTIME_ALARM on the
    // monotonic one.
    assert_eq!(f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[8, 0, DATA, 0]), 0);
    assert_eq!(f.host.clock(paludarium_host::ClockId::Realtime), Ok(1_042));
    assert_eq!(f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[9, 0, DATA, 0]), 0);
    assert_eq!(f.host.clock(paludarium_host::ClockId::Monotonic), Ok(184));
    // The request first, then any flag but TIMER_ABSTIME, then the
    // capability.
    let nsleep = |f: &mut Fixture, clock: u64, flags: u64, req: u64| {
        f.ret(syscalls::nr::CLOCK_NANOSLEEP, &[clock, flags, req, 0])
    };
    assert_eq!(nsleep(&mut f, 8, 2, 8), errno(Errno::EFAULT));
    assert_eq!(nsleep(&mut f, 8, 2, DATA), errno(Errno::EINVAL));
    let root = f.thread.state.credentials.clone();
    f.thread.state.credentials = root.setresuid(1000, 1000, 1000).unwrap();
    assert_eq!(nsleep(&mut f, 9, 2, DATA), errno(Errno::EINVAL));
    assert_eq!(nsleep(&mut f, 9, 1, DATA), errno(Errno::EPERM));
    // timer_create writes the ID out, then refuses, and the ID is used up.
    assert_eq!(f.ret(syscalls::nr::TIMER_CREATE, &[8, 0, DATA + 64]), errno(Errno::EPERM));
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 64)).unwrap() as u32, 0);
    assert_eq!(f.ret(syscalls::nr::TIMER_CREATE, &[8, 0, 8]), errno(Errno::EFAULT));
    f.thread.state.credentials = root;
    assert_eq!(f.ret(syscalls::nr::TIMER_CREATE, &[9, 0, DATA + 64]), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 64)).unwrap() as u32, 2);
}
#[test]
fn timer_create_takes_the_requested_id_while_restoring_ids() {
    let mut f = fixture();
    let prctl = |f: &mut Fixture, value: u64, extra: u64| f.ret(157, &[77, value, extra, 0, 0]);
    let create = |f: &mut Fixture, want: i32, event: u64| {
        f.mem
            .write_u64(GuestAddr(DATA + 64), want as u32 as u64)
            .unwrap();
        match f.ret(syscalls::nr::TIMER_CREATE, &[1, event, DATA + 64]) {
            0 => i64::from(f.mem.read_u64(GuestAddr(DATA + 64)).unwrap() as u32 as i32),
            e => e as i64,
        }
    };
    let einval = errno(Errno::EINVAL) as i64;
    // GET, and nothing else but OFF and ON; the arguments after must be 0.
    assert_eq!(prctl(&mut f, 2, 0), 0);
    assert_eq!(prctl(&mut f, 3, 0), errno(Errno::EINVAL));
    assert_eq!(prctl(&mut f, 1, 1), errno(Errno::EINVAL));
    // Off, what the caller wrote is not looked at.
    assert_eq!(create(&mut f, -5, 0), 0);
    assert_eq!(prctl(&mut f, 1, 0), 0);
    assert_eq!(prctl(&mut f, 2, 0), 1);
    assert_eq!(create(&mut f, 7, 0), 7);
    assert_eq!(create(&mut f, 7, 0), errno(Errno(16)) as i64);
    assert_eq!(create(&mut f, -1, 0), einval);
    // An unreadable sigevent first, then the clock, then the requested
    // ID's read.
    f.mem
        .write_u64(GuestAddr(DATA + 64), 0x8000_0000)
        .unwrap();
    assert_eq!(f.ret(syscalls::nr::TIMER_CREATE, &[1, 8, DATA + 64]), errno(Errno::EFAULT));
    assert_eq!(f.ret(syscalls::nr::TIMER_CREATE, &[1, 0, DATA + 64]), errno(Errno::EINVAL));
    assert_eq!(f.ret(syscalls::nr::TIMER_CREATE, &[1, 0, 8]), errno(Errno::EFAULT));
    assert_eq!(f.ret(syscalls::nr::TIMER_CREATE, &[12, 0, 8]), errno(Errno::EINVAL));
    // The IDs handed out go on after the one requested.
    assert_eq!(prctl(&mut f, 0, 0), 0);
    assert_eq!(create(&mut f, -5, 0), 8);
    assert_eq!(prctl(&mut f, 1, 0), 0);
    assert_eq!(create(&mut f, i32::MAX, 0), i64::from(i32::MAX));
    assert_eq!(prctl(&mut f, 0, 0), 0);
    // Past INT_MAX the IDs come round to 0, which is in use.
    assert_eq!(create(&mut f, -5, 0), 1);
    // A refused sigevent uses its ID up: SIGEV_SIGNAL with signal 65.
    f.mem.write_u64(GuestAddr(DATA + 128), 0).unwrap();
    f.mem.write_u64(GuestAddr(DATA + 136), 65).unwrap();
    assert_eq!(create(&mut f, -5, DATA + 128), einval);
    assert_eq!(create(&mut f, -5, 0), 3);
    // /proc/<pid>/timers lists the newest first, whatever their IDs.
    let listed = f
        .kernel
        .group
        .timers
        .lock()
        .unwrap()
        .listed()
        .iter()
        .map(|(id, _)| *id)
        .collect::<Vec<_>>();
    assert_eq!(listed, [3, 1, i32::MAX, 8, 7, 0]);
}
#[test]
fn exec_turns_restoring_timer_ids_off_and_keeps_the_next_id() {
    let mut timers = crate::timers::Timers::default();
    timers.set_restore_ids(true);
    assert_eq!(timers.add(Default::default(), Some(4), Default::default()), Ok(4));
    timers.clear();
    assert!(!timers.restore_ids());
    assert_eq!(timers.create(Default::default()), Ok(5));
}
#[test]
fn time_interrupt_remaining() {
    let mut f = fixture();
    timespec(&mut f, 2, 42);
    f.host.interrupt_next_wait();
    assert_eq!(
        f.ret(syscalls::nr::NANOSLEEP, &[DATA, DATA + 16]),
        errno(Errno(4))
    );
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 16)).unwrap(), 2);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 24)).unwrap(), 42);
}
struct InterruptedWriteHost;
impl paludarium_host::Host for InterruptedWriteHost {
    fn read_stdin(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno(4))
    }
    fn write_stdout(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno(4))
    }
    fn write_stderr(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno(4))
    }
    fn random_bytes(&self, bytes: &mut [u8]) -> Result<(), paludarium_types::Error> {
        bytes.fill(0);
        Ok(())
    }
}

#[test]
fn signal_write_restart_frame_matches_native_context() {
    // Native write-restart-oracle: no restart (-4, after); restart (1, site).
    for (flags, expected_rax, expected_rip) in
        [(0, (-4i64) as u64, 0x400002), (0x10000000, 1, 0x400000)]
    {
        let mut f = fixture();
        f.kernel = Kernel::new(Arc::new(InterruptedWriteHost));
        f.thread.cpu.rip = GuestAddr(0x400002);
        f.thread.cpu.gpr[reg::RSP] = DATA + 0x2000;
        f.thread.state.signal_actions.insert(
            10,
            SignalAction {
                handler: 0x400100,
                flags,
                restorer: 0x400200,
                mask: 0,
            },
        );
        f.kernel.queue_signal(&mut f.thread, 10).unwrap();
        assert_eq!(f.call(nr::WRITE, &[1, DATA, 1]), Next::Resume);
        let mut bytes = [0; 8];
        let base = f.thread.cpu.gpr[reg::RSP];
        f.mem
            .read(GuestAddr(base + 48 + 13 * 8), &mut bytes)
            .unwrap();
        assert_eq!(u64::from_le_bytes(bytes), expected_rax);
        f.mem
            .read(GuestAddr(base + 48 + 16 * 8), &mut bytes)
            .unwrap();
        assert_eq!(u64::from_le_bytes(bytes), expected_rip);
        // The handler itself starts with 0 in rax either way.
        assert_eq!(f.thread.cpu.gpr[reg::RAX], 0);
    }
}
/// A call that a handler without `SA_RESTART` interrupts is not run again
/// for a second handler set up on the first, with `SA_RESTART` or for the
/// SIGSEGV that an `rseq` area which cannot be read forces: that handler
/// starts where it is set, not two bytes before.
#[test]
fn a_second_handler_is_not_moved_back_as_a_restart() {
    for forced in [false, true] {
        let mut f = fixture();
        f.kernel = Kernel::new(Arc::new(InterruptedWriteHost));
        f.thread.cpu.rip = GuestAddr(0x400002);
        f.thread.cpu.gpr[reg::RSP] = DATA + 0x2000;
        let second = if forced { 11 } else { 12 };
        for (number, handler, flags) in [(10, 0x400100, 0), (second, 0x400300, 0x10000000)] {
            f.thread.state.signal_actions.insert(
                number,
                SignalAction {
                    handler,
                    flags,
                    restorer: 0x400200,
                    mask: 0,
                },
            );
        }
        if forced {
            f.thread.state.rseq = Some(crate::rseq::Registration {
                address: 0x10,
                length: 32,
                signature: 0,
            });
        } else {
            f.kernel.queue_signal(&mut f.thread, 12).unwrap();
        }
        f.kernel.queue_signal(&mut f.thread, 10).unwrap();
        let next = f.call(nr::WRITE, &[1, DATA, 1]);
        if forced {
            // The area is as bad for the SIGSEGV's own handler: the
            // SIGSEGV ends the process.
            assert!(matches!(next, Next::Exit(_)), "{next:?}");
            continue;
        }
        assert_eq!(next, Next::Resume);
        assert_eq!(f.thread.cpu.rip, GuestAddr(0x400300));
        let frame = f.thread.cpu.gpr[reg::RSP];
        let saved = |slot: u64| f.mem.read_u64(GuestAddr(frame + 48 + slot * 8)).unwrap();
        assert_eq!(saved(16), 0x400100);
    }
}
/// A handler starts with 0 in rax, and its frame keeps the rax it
/// interrupted: of two handlers set up one after the other, the second's
/// frame keeps the 0 the first would have started with.
#[test]
fn a_handler_starts_with_0_in_rax_and_its_frame_keeps_the_old_one() {
    let mut f = signal_fixture();
    f.thread.state.signal_actions.insert(
        12,
        SignalAction {
            handler: 0x400300,
            flags: 0,
            restorer: 0x400200,
            mask: 0,
        },
    );
    f.thread.cpu.gpr[reg::RAX] = 7;
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    f.kernel.queue_signal(&mut f.thread, 12).unwrap();
    // One checkpoint sets up both, the second on the first.
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
    assert_eq!(f.thread.cpu.rip, GuestAddr(0x400300));
    assert_eq!(f.thread.cpu.gpr[reg::RAX], 0);
    let saved = |base: u64, slot: u64| f.mem.read_u64(GuestAddr(base + 48 + slot * 8)).unwrap();
    // The second's frame returns to the first's start, with its 0; the
    // first's, at the stack pointer that one kept, to the program with 7.
    let second = f.thread.cpu.gpr[reg::RSP];
    assert_eq!((saved(second, 13), saved(second, 16)), (0, 0x400100));
    let first = saved(second, 15);
    assert_eq!((saved(first, 13), saved(first, 16)), (7, 0x400000));
}
/// A handler starts with the floating-point state of a new program, and its
/// frame keeps the one it interrupted, which the return restores
/// (`fpu__clear_user_states`, as the guest `handler-registers` finds).
#[test]
fn a_handler_starts_with_no_floating_point_state_of_what_it_interrupts() {
    let mut f = signal_fixture();
    let new = f.thread.cpu.clone();
    f.thread.cpu.xmm = std::array::from_fn(|i| 0x11 << i);
    f.thread.cpu.mxcsr = 0x5f80;
    let was = f.thread.cpu.clone();
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
    let cpu = &f.thread.cpu;
    assert_eq!(cpu.rip, GuestAddr(0x400100));
    assert_eq!((cpu.xmm, cpu.mxcsr), (new.xmm, new.mxcsr));
    assert_eq!(cpu.x87, new.x87);
    let frame = cpu.gpr[reg::RSP];
    let state = f.mem.read_u64(GuestAddr(frame + 48 + 23 * 8)).unwrap();
    for (i, xmm) in was.xmm.iter().enumerate() {
        let kept = f.mem.read_u64(GuestAddr(state + 160 + 16 * i as u64));
        assert_eq!(kept, Ok(*xmm as u64), "xmm{i}");
    }
    // What the handler sets of the time stamp counter is the thread's.
    f.thread.cpu.tsc_faults = true;
    f.thread.cpu.gpr[reg::RSP] += 8;
    assert_eq!(f.call(nr::RT_SIGRETURN, &[]), Next::Resume);
    let cpu = &f.thread.cpu;
    assert_eq!((cpu.xmm, cpu.mxcsr), (was.xmm, was.mxcsr));
    assert_eq!(cpu.x87, was.x87);
    assert!(cpu.tsc_faults);
}

fn signal_fixture() -> Fixture {
    let mut f = fixture();
    f.thread.cpu.rip = GuestAddr(0x400000);
    f.thread.cpu.gpr[reg::RSP] = DATA + 0x2000;
    f.thread.state.signal_actions.insert(
        10,
        SignalAction {
            handler: 0x400100,
            flags: 0,
            restorer: 0x400200,
            mask: 0,
        },
    );
    f
}
#[test]
fn signal_blocked_queue_delivers_after_unmask() {
    let mut f = signal_fixture();
    f.thread.state.signal_mask = 1 << 9;
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
    assert_eq!(f.thread.cpu.rip, GuestAddr(0x400000));
    f.thread.state.signal_mask = 0;
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
    assert_eq!(f.thread.cpu.rip, GuestAddr(0x400100));
}
#[test]
fn signal_standard_queue_coalesces() {
    let mut f = signal_fixture();
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    assert_eq!(f.thread.state.pending.len(), 1);
}
#[test]
fn signal_frame_fault_does_not_change_registers_or_memory() {
    let mut f = signal_fixture();
    f.thread.cpu.gpr[reg::RSP] = 0x70000000;
    let before = f.thread.cpu.clone();
    f.mem.write(GuestAddr(DATA), &[41]).unwrap();
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    assert_eq!(
        f.kernel.checkpoint(&mut f.thread, &f.mem),
        Next::Exit(ExitStatus::Signaled(11))
    );
    assert_eq!(f.thread.cpu, before);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA)).unwrap(), 41);
}
#[test]
fn signal_return_preserves_registers_sse_and_mask() {
    let mut f = signal_fixture();
    f.thread.cpu.gpr[reg::R12] = 77;
    f.thread.cpu.xmm[3] = 0x123456789;
    f.thread.cpu.fs_base = 0x100;
    f.thread.cpu.gs_base = 0x200;
    f.thread.state.signal_mask = 1 << 11;
    let before = f.thread.cpu.clone();
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
    f.thread.cpu.gpr[reg::RSP] += 8;
    assert_eq!(f.call(nr::RT_SIGRETURN, &[]), Next::Resume);
    assert_eq!(f.thread.cpu, before);
    assert_eq!(f.thread.state.signal_mask, 1 << 11);
}
/// A `modify_ldt` read/write data segment of privilege 3, present or not.
fn ldt_data_segment(present: bool) -> u64 {
    0xffff | 3 << 40 | 1 << 44 | 3 << 45 | u64::from(present) << 47 | 0xf << 48 | 3 << 54
}
#[test]
fn signal_frame_shows_the_task_ss_and_sigreturn_restores_it() {
    use paludarium_cpu::segments::{DS, GS, SS};
    let mut f = signal_fixture();
    // Entry 1 (0xf) a stack segment, entry 2 (0x17) not present.
    f.mem
        .ldt()
        .lock()
        .unwrap()
        .extend([0, ldt_data_segment(true), ldt_data_segment(false)]);
    f.thread.cpu.segments[SS] = 0xf;
    f.thread.cpu.segments[DS] = 0xf;
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
    let base = f.thread.cpu.gpr[reg::RSP];
    // UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS; cs, gs, fs and ss.
    assert_eq!(f.mem.read_u64(GuestAddr(base + 8)).unwrap(), 6);
    let selectors = GuestAddr(base + 48 + 144);
    assert_eq!(f.mem.read_u64(selectors).unwrap(), 0x000f_0000_0000_0033);
    // The handler keeps a valid ss, and ds; what it loads into gs stays.
    assert_eq!(f.thread.cpu.segments, [0, 0x33, 0xf, 0xf, 0, 0]);
    f.thread.cpu.segments[GS] = 0xf;
    f.thread.cpu.segments[SS] = 0x2b;
    f.mem.write_u64(selectors, 0x002b_0000_0000_0030).unwrap();
    f.thread.cpu.gpr[reg::RSP] += 8;
    assert_eq!(f.call(nr::RT_SIGRETURN, &[]), Next::Resume);
    assert_eq!(f.thread.cpu.segments, [0, 0x33, 0x2b, 0xf, 0, 0xf]);
    // A task on a stack segment that no longer loads gets __USER_DS for
    // its handler, and shows its own in the frame.
    f.thread.cpu.segments[SS] = 0x17;
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
    let base = f.thread.cpu.gpr[reg::RSP];
    let selectors = GuestAddr(base + 48 + 144);
    assert_eq!(f.mem.read_u64(selectors).unwrap() >> 48, 0x17);
    assert_eq!(f.thread.cpu.segments[SS], 0x2b);
    // Without UC_STRICT_RESTORE_SS sigreturn replaces it too.
    f.mem.write_u64(GuestAddr(base + 8), 0).unwrap();
    f.thread.cpu.gpr[reg::RSP] += 8;
    assert_eq!(f.call(nr::RT_SIGRETURN, &[]), Next::Resume);
    assert_eq!(f.thread.cpu.segments[SS], 0x2b);
}
#[test]
fn sigreturn_to_a_stack_segment_that_does_not_load_faults_there() {
    use paludarium_cpu::segments::SS;
    let mut f = signal_fixture();
    f.mem
        .ldt()
        .lock()
        .unwrap()
        .extend([0, ldt_data_segment(true), ldt_data_segment(false)]);
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
    let base = f.thread.cpu.gpr[reg::RSP];
    f.mem
        .write_u64(GuestAddr(base + 48 + 144), 0x0017_0000_0000_0033)
        .unwrap();
    f.thread.cpu.gpr[reg::RSP] += 8;
    assert_eq!(f.call(nr::RT_SIGRETURN, &[]), Next::Resume);
    // The return's #SS(0x14) is SIGBUS, with no handler: the end.
    let fault = return_fault(&f).unwrap();
    assert_eq!(
        f.kernel.handle(&mut f.thread, &f.mem, fault),
        Next::Exit(ExitStatus::Signaled(7))
    );
    assert_eq!(f.thread.cpu.rip, GuestAddr(0x400000));
    assert_eq!(f.thread.cpu.segments[SS], 0x17);
}
/// What the thread does instead of running, where its cs or ss does not
/// load, as its way back to user space finds.
fn return_fault(f: &Fixture) -> Option<ExitReason> {
    let fault = paludarium_cpu::segments::return_fault(&f.thread.cpu, &f.mem)?;
    Some(ExitReason::SegmentFault {
        rip: f.thread.cpu.rip,
        trap: fault.trap(),
        error: fault.error(),
    })
}
/// What a return that cannot be done gives ([`bad_return`]).
#[derive(Debug, PartialEq)]
enum Returned {
    /// The process ends by the signal.
    Ends(i32),
    /// SIGSEGV's handler runs, with this `si_code`, whether SIGUSR2 is
    /// blocked, and the instruction pointer its frame returns to.
    Handler(i32, bool, u64),
    /// Another handler runs.
    Other,
}
/// How the frame of a return is spoilt.
#[derive(Clone, Copy)]
enum Spoilt {
    /// Its floating-point state cannot be read.
    State,
    /// Its instruction pointer is this address above user space.
    At(u64),
    /// Its instruction pointer is this address, and its floating-point
    /// state cannot be read.
    StateAt(u64),
    /// Its instruction pointer is this address, and its cs is no code
    /// segment.
    CodeAt(u64),
    /// Its floating-point state cannot be read, and its cs is no code
    /// segment.
    Segment,
    /// There is no frame where the stack pointer, which is this, says.
    Gone(u64),
}
/// A return from a handler through a frame spoilt as `how`, whose mask is
/// SIGUSR2 and `frame`, in a thread that blocks SIGSEGV and the signals of
/// `waits`, which wait for it; SIGSEGV's action is `segv` and the action of
/// those of `handled` is a handler.
fn bad_return(how: Spoilt, frame: u64, segv: u64, waits: &[i32], handled: &[i32]) -> Returned {
    bad_return_of(how, frame, segv, waits, handled, true)
}
/// [`bad_return`], in a thread that blocks SIGSEGV or (`blocks`) does not.
fn bad_return_of(
    how: Spoilt,
    frame: u64,
    segv: u64,
    waits: &[i32],
    handled: &[i32],
    blocks: bool,
) -> Returned {
    const SEGV: u64 = 1 << 10;
    const USR2: u64 = 1 << 11;
    let mut f = signal_fixture();
    let action = |handler| SignalAction {
        handler,
        flags: 0,
        restorer: 0x400200,
        mask: 0,
    };
    f.thread.state.signal_actions.insert(11, action(segv));
    for &number in handled {
        f.thread.state.signal_actions.insert(number, action(0x400400));
    }
    f.thread.state.signal_mask = if blocks { SEGV } else { 0 };
    for &number in waits {
        f.thread.state.signal_mask |= 1 << (number - 1);
        signals::queue(&mut f.thread.state, signals::PendingSignal::thread(number, -6));
    }
    f.thread.cpu.xmm[0] = 0xa;
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
    f.thread.cpu.xmm[0] = 0xb;
    let base = f.thread.cpu.gpr[reg::RSP];
    f.mem.write_u64(GuestAddr(base + 8 + 296), frame | USR2).unwrap();
    // The frame's r12 and rax.
    f.mem.write_u64(GuestAddr(base + 48 + 32), 0x1234).unwrap();
    f.mem.write_u64(GuestAddr(base + 48 + 104), 7).unwrap();
    match how {
        Spoilt::State => f.mem.write_u64(GuestAddr(base + 48 + 184), 8).unwrap(),
        Spoilt::At(at) => f.mem.write_u64(GuestAddr(base + 48 + 128), at).unwrap(),
        Spoilt::StateAt(at) => {
            f.mem.write_u64(GuestAddr(base + 48 + 128), at).unwrap();
            f.mem.write_u64(GuestAddr(base + 48 + 184), 8).unwrap();
        }
        Spoilt::CodeAt(at) => {
            f.mem.write_u64(GuestAddr(base + 48 + 128), at).unwrap();
            f.mem
                .write_u64(GuestAddr(base + 48 + 144), 0x002b_0000_0000_002b)
                .unwrap();
        }
        Spoilt::Segment => {
            f.mem.write_u64(GuestAddr(base + 48 + 184), 8).unwrap();
            f.mem
                .write_u64(GuestAddr(base + 48 + 144), 0x002b_0000_0000_002b)
                .unwrap();
        }
        Spoilt::Gone(stack) => {
            // SIGSEGV's handler has another stack to run on.
            f.thread.cpu.gpr[reg::RSP] = stack.wrapping_sub(8);
            f.thread.state.alt_stack.sp = DATA + 0x800;
            f.thread.state.alt_stack.size = 0x800;
            f.thread.state.alt_stack.flags = 0;
            if let Some(action) = f.thread.state.signal_actions.get_mut(&11) {
                action.flags |= 0x0800_0000;
            }
        }
    }
    f.thread.cpu.gpr[reg::RSP] = f.thread.cpu.gpr[reg::RSP].wrapping_add(8);
    let mut next = f.call(nr::RT_SIGRETURN, &[]);
    // Where the thread goes on at the frame's instruction pointer.
    let restored = |f: &Fixture| match how {
        Spoilt::At(at) | Spoilt::CodeAt(at) => f.thread.cpu.rip == GuestAddr(at),
        _ => false,
    };
    if next == Next::Resume && restored(&f) {
        // The frame is the thread's. The return to it is the fault of its
        // cs, or else running there that of a fetch above user space.
        let cpu = &f.thread.cpu;
        assert_eq!((cpu.gpr[reg::R12], cpu.gpr[reg::RAX]), (0x1234, 7));
        assert_eq!(f.thread.state.signal_mask, frame | USR2);
        let fault = return_fault(&f);
        assert_eq!(fault.is_some(), matches!(how, Spoilt::CodeAt(_)));
        let fault = fault.unwrap_or(ExitReason::PageFault {
            rip: cpu.rip,
            addr: cpu.rip,
            write: false,
            fetch: true,
            mapped: false,
            present: false,
        });
        next = f.kernel.handle(&mut f.thread, &f.mem, fault);
    }
    match next {
        Next::Exit(ExitStatus::Signaled(signal)) => Returned::Ends(signal),
        Next::Resume if f.thread.cpu.rip == GuestAddr(0x400300) => {
            let base = f.thread.cpu.gpr[reg::RSP];
            assert_eq!(f.thread.cpu.gpr[reg::RDI], 11);
            // Its frame has the registers of the spoilt one, with the 0
            // the call gave where that could not be restored.
            let at = |offset| f.mem.read_u64(GuestAddr(base + 48 + offset)).unwrap();
            let (r12, rax, to, cs) = (at(32), at(104), at(128), at(144) as u16);
            match how {
                // The floating-point state is a new thread's, and so is the
                // one the frame keeps.
                Spoilt::State | Spoilt::StateAt(_) | Spoilt::Segment => {
                    let kept = f.mem.read_u64(GuestAddr(at(184) + 160)).unwrap();
                    assert_eq!((r12, rax, kept), (0x1234, 0, 0));
                    assert_eq!(f.thread.cpu.xmm[0], 0);
                    let spoilt = matches!(how, Spoilt::Segment);
                    assert_eq!(cs, if spoilt { 0x2b } else { 0x33 });
                }
                // One whose address is taken is restored whole, so that
                // SIGSEGV's handler returns to that address; the callers
                // say which it is.
                Spoilt::At(at) => {
                    assert_eq!((r12 == 0x1234, rax == 7), (to == at, to == at));
                }
                // So is one whose cs does not load.
                Spoilt::CodeAt(at) => {
                    assert_eq!((r12, rax, to, cs), (0x1234, 7, at, 0x2b));
                }
                Spoilt::Gone(_) => assert_eq!(rax, 0),
            }
            let mut code = [0; 4];
            f.mem.read(GuestAddr(base + 8 + 304 + 8), &mut code).unwrap();
            if i32::from_le_bytes(code) == 1 {
                // The fault of the fetch: a page that is there for no user
                // (`err`), at the address (`si_addr`, `cr2`).
                let at = f.mem.read_u64(GuestAddr(base + 48 + 128)).unwrap();
                assert_eq!(f.mem.read_u64(GuestAddr(base + 48 + 152)).unwrap(), 0x15);
                assert_eq!(f.mem.read_u64(GuestAddr(base + 48 + 176)).unwrap(), at);
                assert_eq!(f.mem.read_u64(GuestAddr(base + 8 + 304 + 16)).unwrap(), at);
            }
            Returned::Handler(
                i32::from_le_bytes(code),
                f.thread.state.signal_mask & USR2 != 0,
                f.mem.read_u64(GuestAddr(base + 48 + 128)).unwrap(),
            )
        }
        Next::Resume if f.thread.cpu.rip == GuestAddr(0x400400) => Returned::Other,
        next => panic!("{next:?} at {:?}", f.thread.cpu.rip),
    }
}
/// The rows of the guest `sigreturn-bad-state`: a frame that goes to above
/// user space, in the `vsyscall` page or elsewhere, is as one that does not,
/// where its floating-point state cannot be read or its cs does not load.
#[test]
fn a_frame_s_bad_state_or_segment_is_the_same_wherever_it_goes() {
    use Returned::{Ends, Handler, Other};
    use Spoilt::{CodeAt, StateAt};
    const SEGV: u64 = 1 << 10;
    const HANDLER: u64 = 0x400300;
    let (gate, last) = (crate::vsyscall::START, 0xffff_ffff_ffff_f000);
    for at in [0x400000, gate, gate + 0xfff, last, 1 << 63] {
        for frame in [0, SEGV] {
            for segv in [0, 1, HANDLER] {
                let what = format!("{at:#x} {frame:#x} {segv:#x}");
                let forced = if (frame, segv) == (0, HANDLER) {
                    Handler(0x80, true, at)
                } else {
                    Ends(11)
                };
                // The SIGSEGV of a state that cannot be read is forced in
                // the call, ahead of the signals that wait; that of a cs
                // comes as the thread returns, after them.
                let goes = |how, waits: &[i32], handled: &[i32]| {
                    bad_return(how, frame, segv, waits, handled)
                };
                assert_eq!(goes(StateAt(at), &[], &[]), forced, "{what}");
                assert_eq!(goes(CodeAt(at), &[], &[]), forced, "{what}");
                for other in [8, 15] {
                    assert_eq!(goes(CodeAt(at), &[other], &[]), Ends(other), "{what}");
                    assert_eq!(goes(CodeAt(at), &[other], &[other]), Other, "{what}");
                    let handled = (frame, segv) == (0, HANDLER);
                    let first = if handled { Ends(other) } else { Ends(11) };
                    assert_eq!(goes(StateAt(at), &[other], &[]), first, "{what}");
                }
            }
        }
    }
}
/// A return to an entry of the `vsyscall` page runs it, as a call does: the
/// thread goes on where the frame's stack pointer says, with the result.
/// With nothing to read there it is the page's SIGSEGV, at the entry.
#[test]
fn a_return_to_an_entry_of_the_vsyscall_page_runs_it() {
    let entry = crate::vsyscall::START + 0x400;
    for caller in [DATA + 0x700, 1 << 63] {
        let mut f = signal_fixture();
        let action = |handler| SignalAction {
            handler,
            flags: 0,
            restorer: 0x400200,
            mask: 0,
        };
        f.thread.state.signal_actions.insert(11, action(0x400300));
        f.kernel.queue_signal(&mut f.thread, 10).unwrap();
        assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
        let base = f.thread.cpu.gpr[reg::RSP];
        f.mem.write_u64(GuestAddr(DATA + 0x700), 0x400500).unwrap();
        // The frame's rdi (`time`'s pointer), rax, rsp and rip.
        for (at, value) in [(64, 0), (104, 7), (120, caller), (128, entry)] {
            f.mem.write_u64(GuestAddr(base + 48 + at), value).unwrap();
        }
        f.thread.cpu.gpr[reg::RSP] = base + 8;
        assert_eq!(f.call(nr::RT_SIGRETURN, &[]), Next::Resume);
        assert_eq!((f.thread.cpu.rip, f.thread.cpu.gpr[reg::RAX]), (GuestAddr(entry), 7));
        let fetch = ExitReason::PageFault {
            rip: f.thread.cpu.rip,
            addr: f.thread.cpu.rip,
            write: false,
            fetch: true,
            mapped: false,
            present: false,
        };
        let next = f.kernel.handle(&mut f.thread, &f.mem, fetch);
        let cpu = &f.thread.cpu;
        if caller == 1 << 63 {
            assert!(matches!(next, Next::Exit(ExitStatus::Signaled(11))), "{next:?}");
            continue;
        }
        assert_eq!(next, Next::Resume);
        assert_eq!((cpu.rip, cpu.gpr[reg::RSP]), (GuestAddr(0x400500), caller + 8));
        assert_ne!(cpu.gpr[reg::RAX], 7);
    }
}
/// The rows of the guest `sigreturn-bad-rsp`, as Linux gives them: a frame
/// whose stack pointer is above user space is restored, with that stack
/// pointer, and the thread goes on. A signal that waits is taken: its
/// handler runs on the alternate stack, whose frame has the stack pointer,
/// and where it has none of its own the SIGSEGV of a frame that cannot be
/// written ends the process. So with an instruction pointer in the kernel's
/// half beside it.
#[test]
fn a_return_with_a_stack_above_user_space_restores_the_frame() {
    use paludarium_types::USER_ADDRESS_LIMIT;
    const ONSTACK: u64 = 0x0800_0000;
    for stack in [
        USER_ADDRESS_LIMIT - 0x1000,
        USER_ADDRESS_LIMIT,
        1 << 62,
        1 << 63,
        0xffff_ffff_8100_0000,
        0xffff_ffff_ffff_f800,
        u64::MAX,
    ] {
        for to in [0x400000, 0xffff_ffff_ffff_f000] {
            for (waits, flags) in [(false, 0), (true, 0), (true, ONSTACK)] {
                let what = format!("{stack:#x}, to {to:#x}, {waits}, {flags:#x}");
                let mut f = signal_fixture();
                let other = SignalAction {
                    handler: 0x400400,
                    flags,
                    restorer: 0x400200,
                    mask: 0,
                };
                f.thread.state.signal_actions.insert(12, other);
                f.thread.state.alt_stack.sp = DATA + 0x800;
                f.thread.state.alt_stack.size = 0x800;
                f.thread.state.alt_stack.flags = 0;
                if waits {
                    f.thread.state.signal_mask = 1 << 11;
                    signals::queue(&mut f.thread.state, signals::PendingSignal::thread(12, -6));
                }
                f.kernel.queue_signal(&mut f.thread, 10).unwrap();
                assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
                let base = f.thread.cpu.gpr[reg::RSP];
                f.mem.write_u64(GuestAddr(base + 8 + 296), 0).unwrap();
                f.mem.write_u64(GuestAddr(base + 48 + 32), 0x1234).unwrap();
                f.mem.write_u64(GuestAddr(base + 48 + 120), stack).unwrap();
                f.mem.write_u64(GuestAddr(base + 48 + 128), to).unwrap();
                f.thread.cpu.gpr[reg::RSP] = base + 8;
                let next = f.call(nr::RT_SIGRETURN, &[]);
                let cpu = &f.thread.cpu;
                if waits && flags == 0 {
                    assert_eq!(next, Next::Exit(ExitStatus::Signaled(11)), "{what}");
                    continue;
                }
                assert_eq!(next, Next::Resume, "{what}");
                assert_eq!(cpu.gpr[reg::R12], 0x1234, "{what}");
                if waits {
                    assert_eq!(cpu.rip, GuestAddr(0x400400), "{what}");
                    let base = cpu.gpr[reg::RSP];
                    assert!((DATA + 0x800..DATA + 0x1000).contains(&base), "{what}");
                    let saved = f.mem.read_u64(GuestAddr(base + 48 + 120)).unwrap();
                    assert_eq!(saved, stack, "{what}");
                } else {
                    let at = (cpu.rip, cpu.gpr[reg::RSP]);
                    assert_eq!(at, (GuestAddr(to), stack), "{what}");
                }
            }
        }
    }
}
/// Where the frame of a handler cannot be written, the signal is a SIGSEGV from
/// the kernel, which its handler takes on the alternate stack, with the action
/// and the masks as the guest `unwritable-frame` shows them on Linux. It ends
/// the process where that handler has no other stack, where the thread ignores
/// or blocks SIGSEGV, and where the frame was of SIGSEGV's own handler.
#[test]
fn a_frame_that_cannot_be_written_is_a_sigsegv_for_its_handler() {
    const ONSTACK: u64 = 0x0800_0000;
    const RESETHAND: u64 = 0x8000_0000;
    const HANDLER: u64 = 0x400400;
    const BAD: u64 = 0xffff_ffff_ffff_f800;
    const SEGV: u64 = 1 << 10;
    const OTHER: u64 = 1 << 11;
    const WAITED: u64 = 1 << 14;
    let ends = Next::Exit(ExitStatus::Signaled(11));
    for (number, segv, blocked, runs) in [
        (12, (HANDLER, ONSTACK), 0, true),
        (12, (HANDLER, ONSTACK), 1 << 14, true),
        (12, (HANDLER, ONSTACK), SEGV, false),
        (12, (HANDLER, 0), 0, false),
        (12, (0, 0), 0, false),
        (12, (1, 0), 0, false),
        (11, (HANDLER, 0), 0, false),
    ] {
        for (flags, waits) in [(0, false), (RESETHAND, false), (0, true)] {
            let what = format!("{number}, {segv:x?}, {blocked:#x}, {flags:#x}, {waits}");
            let mut f = signal_fixture();
            let action = |(handler, flags)| SignalAction {
                handler,
                flags,
                restorer: 0x400200,
                mask: 0,
            };
            f.thread.state.signal_actions.insert(12, action((0x400500, flags)));
            f.thread.state.signal_actions.insert(11, action(segv));
            f.thread.state.alt_stack.sp = DATA + 0x800;
            f.thread.state.alt_stack.size = 0x800;
            f.thread.state.alt_stack.flags = 0;
            f.thread.state.signal_mask = blocked;
            f.thread.state.wait_restore_mask = waits.then_some(OTHER | WAITED);
            f.thread.cpu.gpr[reg::RSP] = BAD;
            let rip = f.thread.cpu.rip.0;
            f.kernel.queue_signal(&mut f.thread, number).unwrap();
            let next = f.kernel.checkpoint(&mut f.thread, &f.mem);
            if !runs {
                assert_eq!(next, ends, "{what}");
                continue;
            }
            assert_eq!(next, Next::Resume, "{what}");
            let (state, cpu) = (&f.thread.state, &f.thread.cpu);
            assert_eq!(cpu.rip, GuestAddr(HANDLER), "{what}");
            assert_eq!(cpu.gpr[reg::RDI], 11, "{what}");
            let base = cpu.gpr[reg::RSP];
            assert!((DATA + 0x800..DATA + 0x1000).contains(&base), "{what}");
            let word = |at: u64| f.mem.read_u64(GuestAddr(base + at)).unwrap();
            assert_eq!((word(48 + 120), word(48 + 128)), (BAD, rip), "{what}");
            assert_eq!(word(312 + 8) as u32, 0x80, "{what}");
            let kept = if waits { OTHER | WAITED } else { blocked };
            assert_eq!(word(8 + 296), kept, "{what}");
            assert_eq!(state.signal_mask, blocked | SEGV, "{what}");
            assert_eq!(state.wait_restore_mask, None, "{what}");
            let reset = state.signal_actions[&12].handler == 0;
            assert_eq!(reset, flags == RESETHAND, "{what}");
        }
    }
}
/// The rows of the guest `sigreturn-kernel-rip` for an instruction pointer
/// above user space: the frame is restored, mask and registers, the signals
/// that wait are taken, and the return is the page fault of a fetch at that
/// address, or #GP's SIGSEGV where it is not canonical. The guest has the
/// first two of each. The fetch is made up here; that one is made there is
/// the guest's to show.
#[test]
fn a_return_to_above_user_space_restores_the_frame_and_faults_there() {
    use Returned::{Ends, Handler, Other};
    use Spoilt::At;
    const SEGV: u64 = 1 << 10;
    const HANDLER: u64 = 0x400300;
    let gate = crate::vsyscall::START;
    for (code, at) in [
        (1, 0xffff_ffff_ffff_f000),
        (1, !0 << 47),
        (1, gate - 1),
        // No entry of the `vsyscall` page.
        (0x80, gate + 1),
        (0x80, gate + 0xc00),
        (1, gate + 0x1000),
        (1, !0),
        (0x80, 1 << 63),
        (0x80, 1 << 62),
        (0x80, 1 << 47),
        (0x80, (!0 << 47) - 1),
    ] {
        // Nothing waits: the fault's SIGSEGV, fatal with no handler, where
        // ignored and where the frame blocks it.
        assert_eq!(bad_return(At(at), 0, 0, &[], &[]), Ends(11));
        assert_eq!(bad_return(At(at), 0, 1, &[], &[]), Ends(11));
        assert_eq!(bad_return(At(at), SEGV, HANDLER, &[], &[]), Ends(11));
        assert_eq!(bad_return(At(at), 0, HANDLER, &[], &[]), Handler(code, true, at));
        // A SIGSEGV that waits is taken first, its handler's frame going
        // back to the address; one the frame blocks waits on.
        assert_eq!(bad_return(At(at), 0, 0, &[11], &[]), Ends(11));
        assert_eq!(bad_return(At(at), 0, HANDLER, &[11], &[]), Handler(-6, true, at));
        assert_eq!(bad_return(At(at), SEGV, HANDLER, &[11], &[]), Ends(11));
        for other in [8, 15] {
            // So is another signal: it ends the process, or its handler
            // runs; one the frame keeps blocked leaves the fault.
            assert_eq!(bad_return(At(at), 0, 0, &[other], &[]), Ends(other));
            assert_eq!(bad_return(At(at), 0, HANDLER, &[other], &[]), Ends(other));
            assert_eq!(bad_return(At(at), 0, 0, &[other], &[other]), Other);
            assert_eq!(bad_return(At(at), 0, HANDLER, &[other], &[other]), Other);
            let kept = 1 << (other - 1);
            assert_eq!(
                bad_return(At(at), kept, HANDLER, &[other], &[other]),
                Handler(code, true, at)
            );
        }
    }
}
/// The rows of the guest `bad-return`, which Linux 7.4 gives so, then rows
/// the guest has not (a stack pointer below 8, a segment that does not
/// load), and those that are not as Linux, which the comments name.
#[test]
fn a_return_that_cannot_be_done_takes_the_mask_and_forces_sigsegv() {
    use Returned::{Ends, Handler, Other};
    use Spoilt::{Gone, State};
    const SEGV: u64 = 1 << 10;
    const HANDLER: u64 = 0x400300;
    // Forced: fatal where blocked or ignored, and with the frame's mask.
    assert_eq!(bad_return(State, SEGV, 0, &[], &[]), Ends(11));
    // Its handler's frame returns to where the spoilt one would have.
    assert_eq!(
        bad_return(State, 0, HANDLER, &[], &[]),
        Handler(0x80, true, 0x400000)
    );
    assert_eq!(bad_return(State, SEGV, HANDLER, &[], &[]), Ends(11));
    assert_eq!(bad_return(State, 0, 1, &[], &[]), Ends(11));
    assert_eq!(bad_return(State, SEGV, 1, &[], &[]), Ends(11));
    for other in [8, 4, 15, 2] {
        // The forced one goes first.
        assert_eq!(bad_return(State, SEGV, 0, &[other], &[]), Ends(11));
        assert_eq!(bad_return(State, 0, 0, &[other], &[]), Ends(11));
        // After its handler's frame the other signal is taken.
        assert_eq!(bad_return(State, 0, HANDLER, &[other], &[]), Ends(other));
        assert_eq!(bad_return(State, SEGV, 0, &[other], &[other]), Ends(11));
        assert_eq!(bad_return(State, 0, HANDLER, &[other], &[other]), Other);
        // One the frame's mask blocks waits on: its handler does not run.
        let kept = 1 << (other - 1);
        assert_eq!(bad_return(State, SEGV | kept, 0, &[other], &[]), Ends(11));
        assert_eq!(
            bad_return(State, kept, HANDLER, &[other], &[other]),
            Handler(0x80, true, 0x400000)
        );
    }
    // No frame: the mask stays as it was, and the call gives 0, also with
    // a stack pointer that has no room for a frame's start below it.
    assert_eq!(bad_return(Gone(24), 0, 0, &[], &[]), Ends(11));
    assert_eq!(bad_return(Gone(24), 0, HANDLER, &[], &[]), Ends(11));
    assert_eq!(bad_return(Gone(24), 0, 0, &[8], &[]), Ends(11));
    for stack in [24, 4] {
        assert!(matches!(
            bad_return_of(Gone(stack), 0, HANDLER, &[], &[], false),
            Handler(0x80, false, _)
        ));
    }
    // Not as Linux, which lets a SIGSEGV that waits for the thread take
    // the forced one in, in its turn among the others (after a SIGFPE,
    // with its own siginfo for a handler): the process ends at once.
    for frame in [0, SEGV] {
        for segv in [0, 1, HANDLER] {
            assert_eq!(bad_return(State, frame, segv, &[11], &[]), Ends(11));
            assert_eq!(bad_return(State, frame, segv, &[11, 8], &[]), Ends(11));
            assert_eq!(bad_return(Gone(24), frame, segv, &[11, 8], &[]), Ends(11));
        }
    }
    // Its cs, which would not load either, is the thread's all the same.
    assert_eq!(bad_return(Spoilt::Segment, SEGV, 0, &[], &[]), Ends(11));
    assert_eq!(
        bad_return(Spoilt::Segment, 0, HANDLER, &[], &[]),
        Handler(0x80, true, 0x400000)
    );
}
#[test]
fn modify_ldt_reloads_ds_and_es_that_name_the_table() {
    use paludarium_cpu::segments::{DS, ES, FS};
    let mut f = fixture();
    let n = syscalls::nr::MODIFY_LDT;
    let desc = |f: &mut Fixture, words: [u32; 4]| {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        f.mem.write(GuestAddr(DATA), &bytes).unwrap();
    };
    desc(&mut f, [1, 0x1000, 0xfff, 1]);
    assert_eq!(f.ret(n, &[0x11, DATA, 16]), 0);
    f.thread.cpu.segments[DS] = 0xf;
    f.thread.cpu.segments[ES] = 0x2b;
    f.thread.cpu.segments[FS] = 0xf;
    // Another entry changes: entry 1 still loads.
    desc(&mut f, [2, 0x1000, 0xfff, 1]);
    assert_eq!(f.ret(n, &[0x11, DATA, 16]), 0);
    assert_eq!(f.thread.cpu.segments[DS], 0xf);
    f.thread.cpu.segments[ES] = 0xf;
    // Entry 1 cleared: ds and es become null, fs stays as it was.
    desc(&mut f, [1, 0, 0, 1 << 3 | 1 << 5]);
    assert_eq!(f.ret(n, &[0x11, DATA, 16]), 0);
    assert_eq!(
        (f.thread.cpu.segments[DS], f.thread.cpu.segments[ES]),
        (0, 0)
    );
    assert_eq!(f.thread.cpu.segments[FS], 0xf);
}
#[test]
fn signal_frame_ignores_privileged_flag_edits() {
    let mut f = signal_fixture();
    let flags = f.thread.cpu.rflags;
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    let base = f.thread.cpu.gpr[reg::RSP];
    f.mem
        .write_u64(GuestAddr(base + 48 + 17 * 8), flags | (3 << 12))
        .unwrap();
    f.thread.cpu.gpr[reg::RSP] += 8;
    f.call(nr::RT_SIGRETURN, &[]);
    assert_eq!(f.thread.cpu.rflags & (3 << 12), flags & (3 << 12));
}
#[test]
fn signal_bad_fp_pointer_rejects_context() {
    let mut f = signal_fixture();
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    let base = f.thread.cpu.gpr[reg::RSP];
    f.mem
        .write_u64(GuestAddr(base + 48 + 184), 0x70000001)
        .unwrap();
    f.thread.cpu.gpr[reg::RSP] += 8;
    assert_eq!(
        f.call(nr::RT_SIGRETURN, &[]),
        Next::Exit(ExitStatus::Signaled(11))
    );
}
#[test]
fn signal_timer_periodic_coalesces_and_advances() {
    let mut f = signal_fixture();
    f.thread.state.timer = signals::RealTimer {
        deadline: Some(10),
        interval: 5,
    };
    signals::expire_timer(&mut f.thread.state, 26, || true);
    assert_eq!(f.thread.state.timer.deadline, Some(30));
    assert_eq!(f.thread.state.pending.len(), 1);
    signals::expire_timer(&mut f.thread.state, 31, || true);
    assert_eq!(f.thread.state.pending.len(), 1);
}
#[test]
fn signal_realtime_queue_has_no_invented_quota() {
    let mut f = signal_fixture();
    for _ in 0..2048 {
        f.kernel.queue_signal(&mut f.thread, 32).unwrap();
    }
    assert_eq!(f.thread.state.pending.len(), 2048);
    f.kernel.queue_signal(&mut f.thread, 9).unwrap();
    assert_eq!(
        f.kernel.checkpoint(&mut f.thread, &f.mem),
        Next::Exit(ExitStatus::Signaled(9))
    );
}

#[test]
fn a_wait_passes_over_an_ignored_signal_only_as_linux_would_have_dropped_it() {
    let mut state = crate::ThreadState::default();
    // SIGURG, ignored by default, pending as the thread neither blocks it
    // nor is traced (a child's SIGCHLD comes so): the wait goes on, and the
    // delivery takes it.
    signals::queue(&mut state, signals::PendingSignal::user(23, 0));
    assert_eq!(signals::next_pending(&state, true), None);
    assert_eq!(signals::next_pending(&state, false), Some(0));
    // Pending as the thread blocks it, then let through by a wait's mask:
    // it ends the wait.
    state.signal_mask = 0;
    state.wait_own_mask = Some((0, signals::bit(23)));
    assert_eq!(signals::next_pending(&state, true), Some(0));
    // That mask is gone once the call's own stands in no more.
    state.signal_mask = signals::bit(10);
    assert_eq!(signals::next_pending(&state, true), None);
    // A traced thread keeps it, whatever it blocks.
    state.wait_own_mask = None;
    let inbox = crate::inbox::SignalInbox::default();
    inbox.tif().set_traced(true);
    state.take_seat(inbox.tif(), state.signal_mask);
    assert_eq!(signals::next_pending(&state, true), Some(0));
}

#[test]
fn signal_realtime_selection_keeps_fifo_and_masks() {
    let mut f = signal_fixture();
    // Native same-process kill then sigqueue yielded si_code 0 then -1.
    signals::queue(&mut f.thread.state, signals::PendingSignal::user(36, 0));
    signals::queue(&mut f.thread.state, signals::PendingSignal::user(35, 0));
    signals::queue(&mut f.thread.state, signals::PendingSignal::user(35, -1));
    f.thread.state.signal_mask = 1 << 34;
    assert_eq!(signals::next_pending(&f.thread.state, false), Some(0));
    f.thread.state.signal_mask = 0;
    let first = signals::next_pending(&f.thread.state, false).unwrap();
    assert_eq!(f.thread.state.pending.remove(first).code, 0);
    let second = signals::next_pending(&f.thread.state, false).unwrap();
    assert_eq!(f.thread.state.pending.remove(second).code, -1);
    assert_eq!(f.thread.state.pending[0].number, 36);
}

#[test]
fn signal_pending_targets_keep_number_order_fifo_and_coalescing() {
    let mut f = signal_fixture();
    for pending in [
        signals::PendingSignal::user(35, 0),
        signals::PendingSignal::thread(36, -6),
        signals::PendingSignal::thread(35, -6),
        signals::PendingSignal::thread(35, -1),
    ] {
        signals::queue(&mut f.thread.state, pending);
    }
    for code in [-6, -1] {
        let index = signals::next_pending(&f.thread.state, false).unwrap();
        let selected = f.thread.state.pending.remove(index);
        assert_eq!(
            (selected.target, selected.number, selected.code),
            (signals::PendingTarget::Thread, 35, code)
        );
    }
    f.thread.state.signal_mask = 1 << 35;
    let index = signals::next_pending(&f.thread.state, false).unwrap();
    assert_eq!(
        f.thread.state.pending[index].target,
        signals::PendingTarget::Process
    );
    f.thread.state.pending.clear();
    for _ in 0..2 {
        signals::queue(&mut f.thread.state, signals::PendingSignal::user(10, 0));
        signals::queue(
            &mut f.thread.state,
            signals::PendingSignal::thread(10, -6),
        );
    }
    assert_eq!(f.thread.state.pending.len(), 2);
    assert_eq!(
        f.thread.state.pending[signals::next_pending(&f.thread.state, false).unwrap()].code,
        -6
    );
    signals::queue(&mut f.thread.state, signals::PendingSignal::user(9, 0));
    assert_eq!(
        f.thread.state.pending[signals::next_pending(&f.thread.state, false).unwrap()].number,
        9
    );
}

#[test]
fn signal_synchronous_fault_selects_thread_pending_queue() {
    let mut f = signal_fixture();
    let action = f.thread.state.signal_actions[&10];
    f.thread.state.signal_actions.insert(8, action);
    // An unmasked synchronous fault is thread-pending; blocked synchronous
    // faults terminate under the separately native-checked fault policy.
    f.thread.state.signal_mask = 0;
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    assert_eq!(
        f.kernel.handle(
            &mut f.thread,
            &f.mem,
            ExitReason::ArithmeticFault {
                rip: GuestAddr(0x400000)
            }
        ),
        Next::Resume
    );
    // SIGFPE is taken first (`dequeue_synchronous_signal`), and the
    // process's SIGUSR1 gets a frame on its own before either handler runs,
    // so SIGUSR1's runs first and returns into SIGFPE's.
    assert_eq!(f.thread.cpu.gpr[reg::RDI], 10);
    assert!(f.thread.state.pending.is_empty());
    f.thread.cpu.gpr[reg::RSP] += 8;
    assert_eq!(f.call(nr::RT_SIGRETURN, &[]), Next::Resume);
    assert_eq!(f.thread.cpu.gpr[reg::RDI], 8);
    assert_eq!(f.thread.cpu.rip, GuestAddr(0x400100));
}

#[test]
fn signal_thread_target_restart_preview_matches_delivery() {
    for restart in [false, true] {
        let mut f = fixture();
        f.kernel = Kernel::new(Arc::new(InterruptedWriteHost));
        f.thread.cpu.rip = GuestAddr(0x400002);
        f.thread.cpu.gpr[reg::RSP] = DATA + 0x2000;
        for number in [35, 36] {
            f.thread.state.signal_actions.insert(
                number,
                SignalAction {
                    handler: 0x400100,
                    restorer: 0x400200,
                    flags: if (number == 36) == restart {
                        0x10000000
                    } else {
                        0
                    },
                    mask: (1 << 34) | (1 << 35),
                },
            );
        }
        signals::queue(&mut f.thread.state, signals::PendingSignal::user(35, 0));
        signals::queue(
            &mut f.thread.state,
            signals::PendingSignal::thread(36, -6),
        );
        assert_eq!(f.call(nr::WRITE, &[1, DATA, 1]), Next::Resume);
        assert_eq!(f.thread.cpu.gpr[reg::RDI], 36);
        let base = f.thread.cpu.gpr[reg::RSP];
        assert_eq!(
            f.mem.read_u64(GuestAddr(base + 48 + 13 * 8)).unwrap(),
            if restart { 1 } else { (-4i64) as u64 }
        );
        assert_eq!(
            f.mem.read_u64(GuestAddr(base + 48 + 16 * 8)).unwrap(),
            if restart { 0x400000 } else { 0x400002 }
        );
    }
}

#[test]
fn signal_restart_preview_uses_selected_realtime_handler() {
    for restart in [false, true] {
        let mut f = fixture();
        f.kernel = Kernel::new(Arc::new(InterruptedWriteHost));
        f.thread.cpu.rip = GuestAddr(0x400002);
        f.thread.cpu.gpr[reg::RSP] = DATA + 0x2000;
        for number in [35, 36] {
            f.thread.state.signal_actions.insert(
                number,
                SignalAction {
                    handler: 0x400100,
                    restorer: 0x400200,
                    flags: if (number == 35) == restart {
                        0x10000000
                    } else {
                        0
                    },
                    mask: (1 << 34) | (1 << 35),
                },
            );
        }
        f.kernel.queue_signal(&mut f.thread, 36).unwrap();
        f.kernel.queue_signal(&mut f.thread, 35).unwrap();
        assert_eq!(f.call(nr::WRITE, &[1, DATA, 1]), Next::Resume);
        assert_eq!(f.thread.cpu.gpr[reg::RDI], 35);
        let base = f.thread.cpu.gpr[reg::RSP];
        assert_eq!(
            f.mem.read_u64(GuestAddr(base + 48 + 13 * 8)).unwrap(),
            if restart { 1 } else { (-4i64) as u64 }
        );
        assert_eq!(
            f.mem.read_u64(GuestAddr(base + 48 + 16 * 8)).unwrap(),
            if restart { 0x400000 } else { 0x400002 }
        );
    }
}
#[test]
fn signal_rep_budget_context_roundtrip() {
    let mut f = signal_fixture();
    f.mem
        .map(
            Some(GuestAddr(0x400000)),
            4096,
            Prot::READ_EXEC,
            MappingKind::Anonymous,
        )
        .unwrap();
    f.mem
        .write_initial(GuestAddr(0x400000), &[0xf3, 0xa6])
        .unwrap();
    f.thread.cpu.gpr[reg::RCX] = 4097;
    f.thread.cpu.gpr[reg::RSI] = DATA;
    f.thread.cpu.gpr[reg::RDI] = DATA;
    let reason = paludarium_cpu::run(&mut f.thread.cpu, &f.mem, 1);
    assert!(matches!(reason, ExitReason::BudgetExhausted { .. }));
    assert!(f.thread.cpu.repeat_continuation.is_some());
    let before = f.thread.cpu.clone();
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    f.kernel.handle(&mut f.thread, &f.mem, reason);
    assert!(f.thread.cpu.repeat_continuation.is_none());
    f.thread.cpu.gpr[reg::RSP] += 8;
    f.call(nr::RT_SIGRETURN, &[]);
    assert_eq!(f.thread.cpu, before);
}
#[test]
fn signal_changed_rep_return_discards_continuation() {
    let mut f = signal_fixture();
    f.mem
        .map(
            Some(GuestAddr(0x400000)),
            4096,
            Prot::READ_EXEC,
            MappingKind::Anonymous,
        )
        .unwrap();
    f.mem
        .write_initial(GuestAddr(0x400000), &[0xf3, 0xa6])
        .unwrap();
    f.thread.cpu.gpr[reg::RCX] = 4097;
    f.thread.cpu.gpr[reg::RSI] = DATA;
    f.thread.cpu.gpr[reg::RDI] = DATA;
    let reason = paludarium_cpu::run(&mut f.thread.cpu, &f.mem, 1);
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    f.kernel.handle(&mut f.thread, &f.mem, reason);
    let base = f.thread.cpu.gpr[reg::RSP];
    f.mem
        .write_u64(GuestAddr(base + 48 + 14 * 8), DATA + 65)
        .unwrap();
    f.thread.cpu.gpr[reg::RSP] += 8;
    f.call(nr::RT_SIGRETURN, &[]);
    assert!(f.thread.cpu.repeat_continuation.is_none());
}
/// The rows of the guest `alternate-stack` for the system call: each mode,
/// where the stack pointer is on it, and the order of its checks.
#[test]
fn sigaltstack_takes_and_shows_a_stack_as_linux_does() {
    const DISARM: u64 = 1 << 31;
    let (new, old) = (DATA + 0x300, DATA + 0x340);
    let mut f = signal_fixture();
    let set = |f: &mut Fixture, sp: u64, stack: [u64; 3], to: u64| {
        for (i, word) in stack.iter().enumerate() {
            f.mem.write_u64(GuestAddr(new + 8 * i as u64), *word).unwrap();
        }
        f.thread.cpu.gpr[reg::RSP] = sp;
        f.ret(nr::SIGALTSTACK, &[new, to])
    };
    let show = |f: &mut Fixture, sp: u64| {
        f.thread.cpu.gpr[reg::RSP] = sp;
        assert_eq!(f.ret(nr::SIGALTSTACK, &[0, old]), 0);
        [0, 8, 16].map(|at| f.mem.read_u64(GuestAddr(old + at)).unwrap())
    };
    let far = 0x10_0000;
    for (given, shown) in [
        ([0x7000, 0, 8192], [0x7000, 0, 8192]),
        ([0x7000, 1, 8192], [0x7000, 0, 8192]),
        ([0x7000, 2, 8192], [0, 2, 0]),
        ([0x7000, 2 | DISARM, 8192], [0, 2 | DISARM, 0]),
        ([0x7000, 1 | DISARM, 8192], [0x7000, DISARM, 8192]),
        ([1 << 63, 0, 8192], [1 << 63, 0, 8192]),
        ([0u64.wrapping_sub(4096), 0, 8192], [0u64.wrapping_sub(4096), 0, 8192]),
    ] {
        assert_eq!(set(&mut f, far, given, 0), 0, "{given:x?}");
        assert_eq!(show(&mut f, far), shown, "{given:x?}");
    }
    assert_eq!(set(&mut f, far, [0x7000, 3, 1], 0), errno(Errno::EINVAL));
    assert_eq!(set(&mut f, far, [0x7000, 0, 2047], 0), errno(Errno::ENOMEM));
    // The new one stays where the old one cannot be written.
    assert_eq!(set(&mut f, far, [0x7000, 0, 8192], 8), errno(Errno::EFAULT));
    for (sp, on) in [(0x6ff8, 0), (0x7000, 0), (0x7008, 1), (0x9000, 1), (0x9008, 0)] {
        assert_eq!(show(&mut f, sp), [0x7000, on, 8192], "{sp:#x}");
    }
    // Of a new one, its address is asked first, then whether it runs on the
    // old one, then what the new one is.
    f.thread.cpu.gpr[reg::RSP] = 0x9000;
    assert_eq!(f.ret(nr::SIGALTSTACK, &[8, 0]), errno(Errno::EFAULT));
    assert_eq!(set(&mut f, 0x9000, [0x7000, 7, 1], 0), errno(Errno::EPERM));
    // It is never on one that disarms.
    assert_eq!(set(&mut f, 0x7000, [0x7000, DISARM, 8192], 0), 0);
    assert_eq!(show(&mut f, 0x8000), [0x7000, DISARM, 8192]);
    assert_eq!(set(&mut f, 0x8000, [0x7000, 0, 8192], 0), 0);
}
/// The rows of the guest `alternate-stack` for a frame that its handler
/// changed: the return takes the stack where `sigaltstack` would, and is
/// done either way.
#[test]
fn a_return_takes_the_alternate_stack_that_sigaltstack_would() {
    const DISARM: u32 = 1 << 31;
    let stack = |sp, flags, size| AltStack { sp, flags, size };
    let (one, two) = (stack(DATA, 0, 0x1000), stack(DATA + 0x4000, 0, 0x1000));
    for (from, onstack, given, left) in [
        (one, false, two, two),
        // The handler runs on it as it returns.
        (one, true, two, one),
        (AltStack::default(), true, two, two),
        (stack(DATA, DISARM, 0x1000), true, two, two),
        (one, false, stack(DATA, 2, 0x1000), AltStack::default()),
        (one, false, stack(DATA + 0x4000, 0, 1000), one),
        (one, false, stack(DATA + 0x4000, 4, 0x1000), one),
        (one, false, stack(1 << 63, 0, 0x1000), stack(1 << 63, 0, 0x1000)),
    ] {
        for spoilt in [false, true] {
            let what = format!("{from:x?}, {onstack}, {given:x?}, {spoilt}");
            let mut f = signal_fixture();
            f.thread.state.alt_stack = from;
            let flags = if onstack { signals::SA_ONSTACK } else { 0 };
            f.thread.state.signal_actions.get_mut(&10).unwrap().flags = flags;
            f.kernel.queue_signal(&mut f.thread, 10).unwrap();
            assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
            let base = f.thread.cpu.gpr[reg::RSP];
            // The frame says what the stack was given as, and no more.
            let said = [24, 32, 40].map(|at| f.mem.read_u64(GuestAddr(base + at)).unwrap());
            assert_eq!(said, [from.sp, from.flags.into(), from.size], "{what}");
            for (at, word) in [(24, given.sp), (32, given.flags.into()), (40, given.size)] {
                f.mem.write_u64(GuestAddr(base + at), word).unwrap();
            }
            if spoilt {
                f.mem.write_u64(GuestAddr(base + 48 + 184), 8).unwrap();
            }
            f.thread.cpu.gpr[reg::RSP] = base + 8;
            let next = f.call(nr::RT_SIGRETURN, &[]);
            assert_eq!(f.thread.state.alt_stack, left, "{what}");
            if !spoilt {
                assert_eq!(next, Next::Resume, "{what}");
                assert_eq!(f.thread.cpu.rip, GuestAddr(0x400000), "{what}");
            }
        }
    }
}
/// The rows of the guest `alternate-stack` for a signal with the stack
/// pointer on the alternate stack, or not: where the frame is, or that the
/// process ends as it would leave the stack.
#[test]
fn a_frame_that_would_leave_the_alternate_stack_ends_the_process() {
    const DISARM: u32 = 1 << 31;
    let (low, size) = (DATA + 0x1000, 0x1000);
    for (flags, at, onstack, stays) in [
        (0, 0x800, false, true),
        (0, 0x800, true, true),
        (0, 0x100, false, false),
        (0, 0x100, true, false),
        // Below the red zone it is off the stack, and starts at its top.
        (0, 0x80, false, false),
        (0, 0x80, true, true),
        // Not on it.
        (0, 0, false, true),
        (DISARM, 0x100, false, true),
        (DISARM, 0x100, true, true),
    ] {
        let what = format!("{flags:#x}, {at:#x}, {onstack}");
        let mut f = signal_fixture();
        f.thread.state.alt_stack = AltStack { sp: low, flags, size };
        f.thread.state.signal_actions.get_mut(&10).unwrap().flags =
            if onstack { signals::SA_ONSTACK } else { 0 };
        f.thread.cpu.gpr[reg::RSP] = low + at;
        f.kernel.queue_signal(&mut f.thread, 10).unwrap();
        let next = f.kernel.checkpoint(&mut f.thread, &f.mem);
        if !stays {
            assert_eq!(next, Next::Exit(ExitStatus::Signaled(11)), "{what}");
            continue;
        }
        assert_eq!(next, Next::Resume, "{what}");
        let base = f.thread.cpu.gpr[reg::RSP];
        let top = onstack && (at <= 0x80 || flags != 0);
        assert_eq!(base > low + at, top, "{what}");
        // Any handler's start takes one that disarms away.
        let left = f.thread.state.alt_stack.size;
        assert_eq!(left, if flags == 0 { size } else { 0 }, "{what}");
    }
}
#[test]
fn signal_nested_altstack_frames_do_not_overlap() {
    let mut f = signal_fixture();
    f.thread.state.alt_stack = AltStack {
        sp: DATA,
        size: 8192,
        flags: 0,
    };
    f.thread.state.signal_actions.get_mut(&10).unwrap().flags =
        signals::SA_ONSTACK | signals::SA_NODEFER;
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    let first = f.thread.cpu.gpr[reg::RSP];
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    let second = f.thread.cpu.gpr[reg::RSP];
    assert!(second + 1024 < first);
    assert_eq!(first & 15, 8);
    assert_eq!(second & 15, 8);
    f.thread.cpu.gpr[reg::RSP] += 8;
    f.call(nr::RT_SIGRETURN, &[]);
    assert_eq!(f.thread.cpu.gpr[reg::RSP], first);
    f.thread.cpu.gpr[reg::RSP] += 8;
    f.call(nr::RT_SIGRETURN, &[]);
    assert_eq!(f.thread.cpu.gpr[reg::RSP], DATA + 8192);
}
/// `SA_RESETHAND` makes the action the default as its handler starts, with
/// the flags and the mask it had (`get_signal`; `undone-action.c`).
#[test]
fn an_undone_action_keeps_its_flags_and_mask() {
    let mut f = signal_fixture();
    let action = f.thread.state.signal_actions.get_mut(&10).unwrap();
    action.flags = signals::SA_RESETHAND | signals::SA_NODEFER;
    action.mask = 1 << 11;
    let was = *action;
    f.kernel.queue_signal(&mut f.thread, 10).unwrap();
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    assert_eq!(f.thread.cpu.rip.0, was.handler);
    let left = SignalAction { handler: 0, ..was };
    assert_eq!(f.thread.state.signal_actions[&10], left);
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    assert_eq!(f.thread.state.signal_actions[&10], left);
}
/// `rt_sigtimedwait` and a signalfd take what a fault raises first, then the
/// lowest number, as `next_signal` does (`wait-faults-first.c`).
#[test]
fn a_wait_takes_the_signals_of_faults_first() {
    let mut f = fixture();
    f.thread.state.signal_mask = !0;
    for number in [1, 15, 8, 31, 11, 10, 7] {
        f.kernel.queue_signal(&mut f.thread, number).unwrap();
    }
    f.mem.write_u64(GuestAddr(DATA), !0).unwrap();
    f.mem.write(GuestAddr(DATA + 16), &[0; 16]).unwrap();
    let took = [(); 7].map(|()| f.ret(nr::RT_SIGTIMEDWAIT, &[DATA, 0, DATA + 16, 8]));
    assert_eq!(took, [7, 8, 11, 31, 1, 10, 15]);
}
/// The rows of the guest `last-fault`: a handler's frame says of exceptions
/// what the last one of the thread's own code was, whatever its signal is of.
#[test]
fn a_handler_s_frame_shows_the_thread_s_last_exception() {
    let mut f = signal_fixture();
    let action = f.thread.state.signal_actions[&10];
    for number in [4, 11] {
        f.thread.state.signal_actions.insert(number, action);
    }
    f.thread.state.signal_actions.get_mut(&10).unwrap().flags = signals::SA_NODEFER;
    let rip = GuestAddr(0x400000);
    let page = |addr: u64, write| ExitReason::PageFault {
        rip,
        addr: GuestAddr(addr),
        write,
        fetch: false,
        mapped: false,
        present: false,
    };
    let opcode = ExitReason::InvalidOpcode {
        rip,
        bytes: paludarium_types::InstructionBytes::new(&[]),
    };
    for (fault, shown) in [
        (None, [0, 0, 0]),
        (Some(page(0x10, true)), [6, 14, 0x10]),
        (Some(page(0x20, false)), [4, 14, 0x20]),
        // Of a fault that is no page's, cr2 is the last page fault's.
        (Some(opcode), [0, 6, 0x20]),
        (Some(ExitReason::GeneralProtection { rip }), [0, 13, 0x20]),
    ] {
        let mut signals = vec![10];
        signals.splice(0..0, fault.is_some().then_some(0));
        for signal in signals {
            f.thread.cpu.gpr[reg::RSP] = DATA + 0x2000;
            f.thread.state.signal_mask = 0;
            let next = if signal == 0 {
                f.kernel.handle(&mut f.thread, &f.mem, fault.unwrap())
            } else {
                f.kernel.queue_signal(&mut f.thread, signal).unwrap();
                f.kernel.checkpoint(&mut f.thread, &f.mem)
            };
            assert_eq!(next, Next::Resume);
            let base = f.thread.cpu.gpr[reg::RSP];
            let said = [152, 160, 176].map(|at| f.mem.read_u64(GuestAddr(base + 48 + at)).unwrap());
            assert_eq!(said, shown, "{fault:?}, {signal}");
        }
    }
}
#[test]
fn default_stop_is_not_process_termination() {
    for number in [19, 20] {
        let mut f = fixture();
        let before = f.thread.cpu.clone();
        f.kernel.queue_signal(&mut f.thread, number).unwrap();
        let next = f.kernel.checkpoint(&mut f.thread, &f.mem);
        assert!(
            !matches!(next, Next::Exit(_)),
            "native reports a stopped child, not exit"
        );
        assert_eq!(f.thread.cpu, before);
        f.thread.state.signal_mask = 1 << 17;
        f.kernel.queue_signal(&mut f.thread, 18).unwrap();
        assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
        assert_eq!(f.thread.cpu, before);
    }
}
/// The rows of the guest `fetch-refused`: a fetch from memory that may be
/// read but not run brings the page in, and is refused as a page that is
/// there; from memory that may not be read either, as one that is not.
#[test]
fn a_fetch_that_is_refused_brings_its_page_in_first() {
    let mut f = signal_fixture();
    let action = f.thread.state.signal_actions[&10];
    f.thread.state.signal_actions.insert(11, action);
    for (prot, error, there) in [(1, 0x15, true), (0, 0x14, false)] {
        let page = f.ret(nr::MMAP, &[0, 4096, prot, 0x22, u64::MAX, 0]);
        for again in [false, true] {
            f.thread.cpu.gpr[reg::RSP] = DATA + 0x2000;
            f.thread.state.signal_mask = 0;
            let mut cpu = f.thread.cpu.clone();
            cpu.rip = GuestAddr(page);
            let fault = paludarium_cpu::run(&mut cpu, &f.mem, 1);
            let was = matches!(fault, ExitReason::PageFault { present: true, .. });
            assert_eq!(was, there && again, "{prot}");
            assert_eq!(f.kernel.handle(&mut f.thread, &f.mem, fault), Next::Resume);
            let base = f.thread.cpu.gpr[reg::RSP];
            let said = f.mem.read_u64(GuestAddr(base + 48 + 152)).unwrap();
            assert_eq!(said, error, "{prot} {again}");
        }
    }
}
#[test]
fn blocked_tstp_defers_stop_until_unmask() {
    let mut f = fixture();
    f.thread.state.signal_mask = 1 << 19;
    f.kernel.queue_signal(&mut f.thread, 20).unwrap();
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
    assert!(!f.thread.state.stopped);
    assert_eq!(f.thread.state.pending.len(), 1);
    f.thread.state.signal_mask = 0;
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Stopped);
}
/// The `struct itimerval` at `at`: interval, then value, each as seconds and
/// microseconds.
fn itimerval_at(f: &Fixture, at: u64) -> [u64; 4] {
    std::array::from_fn(|i| f.mem.read_u64(GuestAddr(at + 8 * i as u64)).unwrap())
}
fn set_monotonic(f: &Fixture, ns: u64) {
    f.host.set_clock(paludarium_host::ClockId::Monotonic, ns);
}
#[test]
fn itimer_getitimer_reports_the_real_timer() {
    let mut f = fixture();
    f.thread.state.signal_mask = 1 << 13; // SIGALRM blocked, to stay pending
    set_monotonic(&f, 1_000_000_000);
    // Interval 2.5 s, first expiry in 1.000_000_7 s.
    for (i, word) in [2, 500_000, 1, 7].into_iter().enumerate() {
        f.mem
            .write_u64(GuestAddr(DATA + 8 * i as u64), word)
            .unwrap();
    }
    assert_eq!(f.ret(nr::SETITIMER, &[0, DATA, 0]), 0);
    set_monotonic(&f, 1_250_000_000);
    assert_eq!(f.ret(nr::GETITIMER, &[0, DATA + 64]), 0);
    // The microseconds are cut down: 0.750_007 s left.
    assert_eq!(itimerval_at(&f, DATA + 64), [2, 500_000, 0, 750_007]);
    // Past the expiry the timer has gone on by its interval, and SIGALRM is
    // pending.
    set_monotonic(&f, 3_000_007_000);
    assert_eq!(f.ret(nr::GETITIMER, &[0, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [2, 500_000, 1, 500_000]);
    assert_eq!(f.ret(127, &[DATA + 128, 8]), 0); // rt_sigpending
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 128)).unwrap(), 1 << 13);
}
#[test]
fn itimer_getitimer_checks_as_linux() {
    let mut f = fixture();
    assert_eq!(f.ret(nr::GETITIMER, &[3, DATA]), errno(Errno::EINVAL));
    assert_eq!(f.ret(nr::GETITIMER, &[u64::MAX, 0]), errno(Errno::EINVAL));
    assert_eq!(f.ret(nr::GETITIMER, &[0, 0]), errno(Errno::EFAULT));
    // Only the low 32 bits name the timer.
    assert_eq!(f.ret(nr::GETITIMER, &[1 << 32, DATA]), 0);
    // The CPU-time timers start disarmed.
    for which in [1, 2] {
        f.mem.write_u64(GuestAddr(DATA), 9).unwrap();
        assert_eq!(f.ret(nr::GETITIMER, &[which, DATA]), 0);
        assert_eq!(itimerval_at(&f, DATA), [0; 4]);
    }
}
fn write_itimerval(f: &Fixture, at: u64, words: [u64; 4]) {
    for (i, word) in words.into_iter().enumerate() {
        f.mem.write_u64(GuestAddr(at + 8 * i as u64), word).unwrap();
    }
}
/// The fixture's host measures no thread CPU time, so a thread's CPU time
/// is the monotonic clock since its first system call.
#[test]
fn itimer_cpu_timers_count_cpu_time_and_send_their_signals() {
    let mut f = fixture();
    f.thread.state.signal_mask = 1 << 25 | 1 << 26; // SIGVTALRM, SIGPROF
    set_monotonic(&f, 1_000_000_000);
    // ITIMER_PROF: 10 ms, then every 5 ms. It is set a tick (1 ms) later.
    write_itimerval(&f, DATA, [0, 5_000, 0, 10_000]);
    assert_eq!(f.ret(nr::SETITIMER, &[2, DATA, DATA + 32]), 0);
    assert_eq!(itimerval_at(&f, DATA + 32), [0; 4]);
    set_monotonic(&f, 1_004_000_000);
    assert_eq!(f.ret(nr::GETITIMER, &[2, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [0, 5_000, 0, 7_000]);
    // ITIMER_VIRTUAL is apart: it is still disarmed.
    assert_eq!(f.ret(nr::GETITIMER, &[1, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [0; 4]);
    // At its expiry a checkpoint sends SIGPROF and sets it again by its
    // interval, once however far past.
    set_monotonic(&f, 1_030_000_000);
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    assert_eq!(f.ret(127, &[DATA + 128, 8]), 0); // rt_sigpending
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 128)).unwrap(), 1 << 26);
    // Its expiry (16 ms) has come: a tick left.
    assert_eq!(f.ret(nr::GETITIMER, &[2, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [0, 5_000, 0, 1_000]);
    // A value of 0 disarms it but keeps the interval, unlike ITIMER_REAL.
    write_itimerval(&f, DATA, [3, 0, 0, 0]);
    assert_eq!(f.ret(nr::SETITIMER, &[2, DATA, DATA + 32]), 0);
    assert_eq!(itimerval_at(&f, DATA + 32), [0, 5_000, 0, 1_000]);
    assert_eq!(f.ret(nr::GETITIMER, &[2, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [3, 0, 0, 0]);
    // A value clamped to KTIME_MAX, a tick later, is past what a signed
    // time holds, so it shows negative seconds as on Linux.
    write_itimerval(&f, DATA, [0, 0, u64::MAX >> 1, 0]);
    assert_eq!(f.ret(nr::SETITIMER, &[1, DATA, 0]), 0);
    assert_eq!(f.ret(nr::GETITIMER, &[1, DATA + 64]), 0);
    assert_eq!(
        itimerval_at(&f, DATA + 64),
        [0, 0, (-9_223_372_037i64) as u64, 146_224]
    );
    // ITIMER_VIRTUAL sends SIGVTALRM, once with no interval.
    write_itimerval(&f, DATA, [0, 0, 0, 2_000]);
    assert_eq!(f.ret(nr::SETITIMER, &[1, DATA, 0]), 0);
    set_monotonic(&f, 1_040_000_000);
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    assert_eq!(f.ret(127, &[DATA + 128, 8]), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 128)).unwrap(), 1 << 25 | 1 << 26);
    assert_eq!(f.ret(nr::GETITIMER, &[1, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [0; 4]);
}
/// The fixture's host measures no thread CPU time, so the CPU time is the
/// monotonic clock since the thread's first system call.
#[test]
fn rlimit_cpu_sends_sigxcpu_each_second_then_sigkill() {
    let mut f = fixture();
    f.thread.state.signal_mask = 1 << 23; // SIGXCPU blocked, to stay pending
    set_monotonic(&f, 1_000_000_000);
    write_itimerval(&f, DATA, [1, 3, 0, 0]); // soft 1 s, hard 3 s
    assert_eq!(f.ret(160, &[0, DATA]), 0); // setrlimit
    set_monotonic(&f, 1_900_000_000);
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    assert_eq!(f.ret(127, &[DATA + 128, 8]), 0); // rt_sigpending
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 128)).unwrap(), 0);
    // At the soft limit SIGXCPU comes, and the soft limit goes up a second.
    set_monotonic(&f, 2_000_000_000);
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    assert_eq!(f.ret(127, &[DATA + 128, 8]), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 128)).unwrap(), 1 << 23);
    assert_eq!(f.ret(97, &[0, DATA + 64]), 0); // getrlimit
    assert_eq!(itimerval_at(&f, DATA + 64)[..2], [2, 3]);
    // At the hard limit, SIGKILL.
    set_monotonic(&f, 4_000_000_000);
    assert_eq!(
        f.kernel.checkpoint(&mut f.thread, &f.mem),
        Next::Exit(ExitStatus::Signaled(9))
    );
}
/// Linux takes the limits to nanoseconds by a `u64` product, which wraps:
/// a soft limit of 2^55 s is 0 ns, so SIGXCPU comes at once.
#[test]
fn rlimit_cpu_limit_wraps_as_linux() {
    let mut f = fixture();
    f.thread.state.signal_mask = 1 << 23;
    set_monotonic(&f, 1_000_000_000);
    write_itimerval(&f, DATA, [1 << 55, u64::MAX, 0, 0]);
    assert_eq!(f.ret(160, &[0, DATA]), 0);
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    assert_eq!(f.ret(127, &[DATA + 128, 8]), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 128)).unwrap(), 1 << 23);
    assert_eq!(f.ret(97, &[0, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64)[..2], [(1 << 55) + 1, u64::MAX]);
}
#[test]
fn itimer_setitimer_checks_in_linux_order() {
    let mut f = fixture();
    set_monotonic(&f, 1_000);
    // The new value is read before the timer is checked.
    assert_eq!(f.ret(nr::SETITIMER, &[7, 8, 0]), errno(Errno::EFAULT));
    // And its times before the timer too.
    f.mem.write_u64(GuestAddr(DATA + 8), 1_000_000).unwrap();
    assert_eq!(f.ret(nr::SETITIMER, &[7, DATA, 0]), errno(Errno::EINVAL));
    f.mem.write_u64(GuestAddr(DATA + 8), 0).unwrap();
    f.mem.write_u64(GuestAddr(DATA + 16), 3).unwrap();
    assert_eq!(f.ret(nr::SETITIMER, &[7, DATA, 0]), errno(Errno::EINVAL));
    // An old value that cannot be written gives EFAULT with the timer set.
    assert_eq!(f.ret(nr::SETITIMER, &[0, DATA, 8]), errno(Errno::EFAULT));
    assert_eq!(f.ret(nr::GETITIMER, &[0, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [0, 0, 3, 0]);
    // A value of 0 disarms it and drops its interval.
    for (i, word) in [4, 0, 0, 0].into_iter().enumerate() {
        f.mem
            .write_u64(GuestAddr(DATA + 32 + 8 * i as u64), word)
            .unwrap();
    }
    assert_eq!(f.ret(nr::SETITIMER, &[0, DATA + 32, 0]), 0);
    assert_eq!(f.ret(nr::GETITIMER, &[0, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [0; 4]);
    // Seconds past KTIME_MAX are clamped, not refused.
    f.mem.write_u64(GuestAddr(DATA + 48), u64::MAX >> 1).unwrap();
    assert_eq!(f.ret(nr::SETITIMER, &[0, DATA + 32, 0]), 0);
    assert_eq!(f.ret(nr::GETITIMER, &[0, DATA + 64]), 0);
    let left = itimerval_at(&f, DATA + 64);
    assert_eq!(left[..2], [4, 0]);
    assert_eq!(left[2], (i64::MAX as u64 - 1_000) / 1_000_000_000);
    assert_eq!(f.ret(nr::SETITIMER, &[0, DATA, 0]), 0);
    // No new value disarms it, and the old one is written out.
    assert_eq!(f.ret(nr::SETITIMER, &[0, 0, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [0, 0, 3, 0]);
    assert_eq!(f.ret(nr::GETITIMER, &[0, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [0; 4]);
}
#[test]
fn itimer_alarm_rounds_what_was_left() {
    let mut f = fixture();
    set_monotonic(&f, 1_000);
    assert_eq!(f.ret(nr::ALARM, &[5]), 0);
    // 3.6 s left: rounded up.
    set_monotonic(&f, 1_400_001_000);
    assert_eq!(f.ret(nr::ALARM, &[10]), 4);
    // 3.4 s left: rounded down.
    set_monotonic(&f, 8_000_001_000);
    assert_eq!(f.ret(nr::ALARM, &[3]), 3);
    // Less than a second left is still 1.
    set_monotonic(&f, 10_999_999_000);
    assert_eq!(f.ret(nr::ALARM, &[0]), 1);
    // alarm(0) disarmed it.
    assert_eq!(f.ret(nr::ALARM, &[0]), 0);
    // alarm takes an unsigned int and clears the interval.
    for (i, word) in [1, 0, 1, 0].into_iter().enumerate() {
        f.mem
            .write_u64(GuestAddr(DATA + 8 * i as u64), word)
            .unwrap();
    }
    assert_eq!(f.ret(nr::SETITIMER, &[0, DATA, 0]), 0);
    assert_eq!(f.ret(nr::ALARM, &[(1 << 32) | 7]), 1);
    assert_eq!(f.ret(nr::GETITIMER, &[0, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [0, 0, 7, 0]);
}
/// A POSIX timer on the process's CPU clock counts the process's CPU time
/// (here the monotonic clock since the thread's first account) and sends
/// its signal at the checkpoint that finds it due, then runs on by its
/// interval.
#[test]
fn posix_timer_on_the_process_cpu_clock_sends_its_signal() {
    let mut f = fixture();
    f.thread.state.signal_mask = 1 << 9; // SIGUSR1 blocked, to stay pending
    set_monotonic(&f, 1_000_000_000);
    f.mem.write_u64(GuestAddr(DATA + 256), 42).unwrap();
    f.mem.write_u64(GuestAddr(DATA + 264), 10).unwrap(); // SIGEV_SIGNAL, SIGUSR1
    assert_eq!(f.ret(nr::TIMER_CREATE, &[2, DATA + 256, DATA + 320]), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 320)).unwrap() as u32, 0);
    write_itimerval(&f, DATA, [1, 0, 2, 0]); // every 1 s, from 2 s on
    assert_eq!(f.ret(nr::TIMER_SETTIME, &[0, 0, DATA, 0]), 0);
    set_monotonic(&f, 2_000_000_000);
    assert_eq!(f.ret(nr::TIMER_GETTIME, &[0, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [1, 0, 1, 0]);
    set_monotonic(&f, 2_999_999_999);
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    assert_eq!(f.ret(127, &[DATA + 128, 8]), 0); // rt_sigpending
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 128)).unwrap(), 0);
    set_monotonic(&f, 3_000_000_000);
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    assert_eq!(f.ret(127, &[DATA + 128, 8]), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 128)).unwrap(), 1 << 9);
    assert_eq!(f.ret(nr::TIMER_GETTIME, &[0, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [1, 0, 1, 0]);
    // The process's own clock by number 0; a task that is not there.
    let own = (!0u64 << 3) | 2;
    assert_eq!(f.ret(nr::TIMER_CREATE, &[own, DATA + 256, DATA + 320]), 0);
    assert_eq!(
        f.ret(nr::TIMER_CREATE, &[cpu_clock_id(0x0fff_fff0, false, 2), DATA + 256, DATA + 320]),
        errno(Errno::EINVAL)
    );
}
/// A SIGEV_NONE timer on the thread's CPU clock is never armed: reading it
/// moves its interval on past the clock, as Linux's `bump_cpu_timer`, and a
/// disarmed one shows no interval either.
#[test]
fn posix_timer_on_the_thread_cpu_clock_reads_as_linux() {
    let mut f = fixture();
    set_monotonic(&f, 1_000_000_000);
    f.mem.write_u64(GuestAddr(DATA + 264), 1 << 32).unwrap(); // SIGEV_NONE
    assert_eq!(f.ret(nr::TIMER_CREATE, &[3, DATA + 256, DATA + 320]), 0);
    write_itimerval(&f, DATA + 64, [7, 7, 7, 7]);
    // Absolute: at 0.5 s of the thread's CPU time, then every 0.25 s.
    write_itimerval(&f, DATA, [0, 250_000_000, 0, 500_000_000]);
    assert_eq!(f.ret(nr::TIMER_SETTIME, &[0, 1, DATA, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [0, 0, 0, 0]);
    set_monotonic(&f, 3_000_000_000); // 2 s of CPU time
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    assert_eq!(f.ret(nr::TIMER_GETTIME, &[0, DATA + 64]), 0);
    assert_eq!(
        itimerval_at(&f, DATA + 64),
        [0, 250_000_000, 0, 250_000_000]
    );
    // Disarming gives the old value; then nothing shows, the interval
    // included.
    write_itimerval(&f, DATA, [5, 0, 0, 0]);
    assert_eq!(f.ret(nr::TIMER_SETTIME, &[0, 0, DATA, DATA + 64]), 0);
    assert_eq!(
        itimerval_at(&f, DATA + 64),
        [0, 250_000_000, 0, 250_000_000]
    );
    assert_eq!(f.ret(nr::TIMER_GETTIME, &[0, DATA + 64]), 0);
    assert_eq!(itimerval_at(&f, DATA + 64), [0, 0, 0, 0]);
    // A value past KTIME_MAX is clamped to it, not refused.
    write_itimerval(&f, DATA, [0, 0, i64::MAX as u64, 0]);
    assert_eq!(f.ret(nr::TIMER_SETTIME, &[0, 0, DATA, 0]), 0);
}
/// The time is never set: what Linux takes gives EPERM, after Linux's
/// checks.
#[test]
fn setting_the_time_is_refused_after_linux_checks() {
    let mut f = fixture();
    let set = |f: &mut Fixture, words: [u64; 2]| {
        f.mem.write_u64(GuestAddr(DATA), words[0]).unwrap();
        f.mem.write_u64(GuestAddr(DATA + 8), words[1]).unwrap();
    };
    // settimeofday: a bad pointer, bad microseconds, a bad time zone
    // pointer, a time too late, and then EPERM even with nothing to set.
    assert_eq!(f.ret(164, &[1, 0]), errno(Errno::EFAULT));
    set(&mut f, [5, 1_000_000]);
    assert_eq!(f.ret(164, &[DATA, 0]), errno(Errno::EINVAL));
    set(&mut f, [5, 0]);
    assert_eq!(f.ret(164, &[DATA, 1]), errno(Errno::EFAULT));
    assert_eq!(f.ret(164, &[DATA, DATA]), errno(Errno::EPERM));
    set(&mut f, [8_277_292_036, 0]);
    assert_eq!(f.ret(164, &[DATA, 0]), errno(Errno::EINVAL));
    set(&mut f, [-1i64 as u64, 0]);
    assert_eq!(f.ret(164, &[DATA, 0]), errno(Errno::EINVAL));
    assert_eq!(f.ret(164, &[0, 0]), errno(Errno::EPERM));
    // clock_settime: only CLOCK_REALTIME, before the time is read.
    for clock in [1, 2, 3, 4, 7, 8, 11, 12] {
        assert_eq!(f.ret(227, &[clock, 1]), errno(Errno::EINVAL));
    }
    assert_eq!(f.ret(227, &[0, 1]), errno(Errno::EFAULT));
    set(&mut f, [5, 1_000_000_000]);
    assert_eq!(f.ret(227, &[0, DATA]), errno(Errno::EINVAL));
    set(&mut f, [8_277_292_035, 999_999_999]);
    assert_eq!(f.ret(227, &[0, DATA]), errno(Errno::EPERM));
    // A CPU clock reads the time first, then names its task, and is never
    // set: EPERM whatever the time, EINVAL with no such task. A dynamic
    // clock (CLOCKFD) reads it too, and no file here is one.
    let pid = f.ret(39, &[]) as u32;
    set(&mut f, [5, 1_000_000_000]);
    for (id, named) in [
        (cpu_clock_id(0, false, 2), errno(Errno::EPERM)),
        (cpu_clock_id(0, true, 0), errno(Errno::EPERM)),
        (cpu_clock_id(pid, false, 1), errno(Errno::EPERM)),
        (cpu_clock_id(pid, true, 2), errno(Errno::EPERM)),
        (cpu_clock_id(99_999, false, 2), errno(Errno::EINVAL)),
        (cpu_clock_id(0, false, 3), errno(Errno::EINVAL)),
    ] {
        assert_eq!(f.ret(227, &[id, 1]), errno(Errno::EFAULT), "{id:#x}");
        assert_eq!(f.ret(227, &[id, DATA]), named, "{id:#x}");
    }
}
/// iopl, ioperm and acct check their arguments as Linux does, then refuse
/// what would need the host: ports even to root, accounting to a file.
#[test]
fn port_access_and_accounting_are_refused_after_linux_checks() {
    let mut f = fixture();
    let ports = syscalls::nr::IOPERM;
    for (level, expected) in [(0, 0), (1 << 32, 0), (1, errno(Errno::EPERM)), (3, errno(Errno::EPERM))] {
        assert_eq!(f.ret(syscalls::nr::IOPL, &[level]), expected);
    }
    for level in [4, u64::from(u32::MAX), (1 << 32) | 4] {
        assert_eq!(f.ret(syscalls::nr::IOPL, &[level]), errno(Errno::EINVAL));
    }
    // ioperm: the range first, even when turning off; then turning on.
    for (from, num) in [(0, 0), (65_535, 2), (65_536, 1), (u64::MAX, 2)] {
        assert_eq!(f.ret(ports, &[from, num, 0]), errno(Errno::EINVAL));
    }
    assert_eq!(f.ret(ports, &[0, 65_536, 0]), 0);
    assert_eq!(f.ret(ports, &[0x80, 1, 1 << 32]), 0);
    assert_eq!(f.ret(ports, &[65_535, 1, 1]), errno(Errno::EPERM));
    // acct: root may turn accounting off, but not on.
    assert_eq!(f.ret(syscalls::nr::ACCT, &[0]), 0);
    assert_eq!(f.ret(syscalls::nr::ACCT, &[1]), errno(Errno::EPERM));
    let root = f.thread.state.credentials.clone();
    f.thread.state.credentials = root.setresuid(1000, 1000, 1000).unwrap();
    assert_eq!(f.ret(syscalls::nr::ACCT, &[0]), errno(Errno::EPERM));
    assert_eq!(f.ret(syscalls::nr::IOPL, &[0]), 0);
    assert_eq!(f.ret(ports, &[0, 1, 0]), 0);
    assert_eq!(f.ret(ports, &[0, 1, 1]), errno(Errno::EPERM));
}
/// adjtimex reads Linux's state at boot where the host tells none, and
/// refuses to change it.
#[test]
fn adjtimex_reads_an_unsynchronised_clock() {
    let mut f = fixture();
    f.host.set_ntp_state(None);
    f.host
        .set_clock(paludarium_host::ClockId::Realtime, 1_700_000_000_123_456_789);
    let timex = DATA + 0x100;
    f.mem.write(GuestAddr(timex), &[0x5a; 208]).unwrap();
    f.mem.write(GuestAddr(timex), &[0; 4]).unwrap(); // modes
    assert_eq!(f.ret(159, &[timex]), 5); // TIME_ERROR
    let word = |f: &Fixture, at: u64| f.mem.read_u64(GuestAddr(timex + at)).unwrap();
    let fields: Vec<u64> = [8, 16, 24, 32, 48, 56, 64, 72, 80, 88, 96, 104, 120, 152]
        .iter()
        .map(|&at| word(&f, at))
        .collect();
    assert_eq!(
        fields,
        [
            0, 0, 16_000_000, 16_000_000, 2, 1, 32_768_000, 1_700_000_000, 123_456,
            10_000, 0, 0, 0, 0
        ]
    );
    assert_eq!(word(&f, 40) as u32, 0x40); // STA_UNSYNC
    assert_eq!(word(&f, 160) as u32, 0); // tai
    // The modes and the padding are left as they were.
    assert_eq!(word(&f, 0), 0x5a5a_5a5a_0000_0000);
    assert_eq!(word(&f, 200), 0x5a5a_5a5a_5a5a_5a5a);
    // adjtime's read is taken; a change, or a single shot without its
    // bit, is not.
    f.mem.write_u64(GuestAddr(timex), 0xa001).unwrap();
    assert_eq!(f.ret(159, &[timex]), 5);
    f.mem.write_u64(GuestAddr(timex), 0x8000).unwrap();
    assert_eq!(f.ret(159, &[timex]), errno(Errno::EINVAL));
    for modes in [0x0001, 0x8001, 0x4000, 0xa101] {
        f.mem.write_u64(GuestAddr(timex), modes).unwrap();
        assert_eq!(f.ret(159, &[timex]), errno(Errno::EPERM));
    }
    // A read with a frequency past Linux's range.
    f.mem.write_u64(GuestAddr(timex), 0xa003).unwrap();
    f.mem.write_u64(GuestAddr(timex + 16), i64::MAX as u64).unwrap();
    assert_eq!(f.ret(159, &[timex]), errno(Errno::EINVAL));
    assert_eq!(f.ret(159, &[1]), errno(Errno::EFAULT));
    // clock_adjtime: the buffer first, then the clock.
    f.mem.write_u64(GuestAddr(timex), 0).unwrap();
    assert_eq!(f.ret(305, &[99, 1]), errno(Errno::EFAULT));
    assert_eq!(f.ret(305, &[0, timex]), 5);
    for (clock, e) in [
        (1, Errno::EOPNOTSUPP),
        (11, Errno::EOPNOTSUPP),
        (10, Errno::EINVAL),
        (12, Errno::EINVAL),
        (u64::from(u32::MAX), Errno::EOPNOTSUPP),
        (u64::from(!0u32 << 3 | 3), Errno::EINVAL),
    ] {
        assert_eq!(f.ret(305, &[clock, timex]), errno(e));
    }
}
/// adjtimex reads the host's NTP state where it tells one, with the time
/// in nanoseconds under STA_NANO, and in microseconds otherwise.
#[test]
fn adjtimex_reads_the_hosts_state() {
    let mut f = fixture();
    let mut state = paludarium_host::NtpState {
        result: 0, // TIME_OK
        offset: -12,
        freq: 345,
        maxerror: 6789,
        esterror: 10,
        status: 0x2001, // STA_NANO | STA_PLL
        constant: 7,
        precision: 1,
        tolerance: 32_768_000,
        tick: 9_999,
        ppsfreq: 11,
        jitter: 12,
        shift: 13,
        stabil: 14,
        jitcnt: 15,
        calcnt: 16,
        errcnt: 17,
        stbcnt: 18,
        tai: 37,
    };
    f.host.set_ntp_state(Some(state));
    f.host
        .set_clock(paludarium_host::ClockId::Realtime, 1_700_000_000_123_456_789);
    let timex = DATA + 0x100;
    f.mem.write(GuestAddr(timex), &[0x5a; 208]).unwrap();
    f.mem.write(GuestAddr(timex), &[0; 4]).unwrap(); // modes
    assert_eq!(f.ret(159, &[timex]), 0);
    let word = |f: &Fixture, at: u64| f.mem.read_u64(GuestAddr(timex + at)).unwrap();
    let fields: Vec<u64> = [
        8, 16, 24, 32, 48, 56, 64, 72, 80, 88, 96, 104, 120, 128, 136, 144, 152,
    ]
    .iter()
    .map(|&at| word(&f, at))
    .collect();
    assert_eq!(
        fields,
        [
            -12i64 as u64,
            345,
            6789,
            10,
            7,
            1,
            32_768_000,
            1_700_000_000,
            123_456_789,
            9_999,
            11,
            12,
            14,
            15,
            16,
            17,
            18
        ]
    );
    assert_eq!(word(&f, 40) as u32, 0x2001); // status
    assert_eq!(word(&f, 112) as u32, 13); // shift
    assert_eq!(word(&f, 160) as u32, 37); // tai
    assert_eq!(word(&f, 200), 0x5a5a_5a5a_5a5a_5a5a);
    // Without STA_NANO the time is in microseconds, and the result is the
    // host's state too.
    state.status = 0x40; // STA_UNSYNC
    state.result = 5; // TIME_ERROR
    f.host.set_ntp_state(Some(state));
    f.mem.write_u64(GuestAddr(timex), 0).unwrap();
    assert_eq!(f.ret(305, &[0, timex]), 5);
    assert_eq!(word(&f, 80), 123_456);
    // A change is still refused.
    f.mem.write_u64(GuestAddr(timex), 0x0001).unwrap();
    assert_eq!(f.ret(159, &[timex]), errno(Errno::EPERM));
}
/// modify_ldt keeps the address space's table as Linux's ldt.c does, and
/// gives its result as an unsigned int.
#[test]
fn modify_ldt_writes_and_reads_the_local_descriptor_table() {
    let mut f = fixture();
    let n = syscalls::nr::MODIFY_LDT;
    let low = |e: Errno| errno(e) as u32 as u64;
    let desc = |f: &mut Fixture, words: [u32; 4]| {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        f.mem.write(GuestAddr(DATA), &bytes).unwrap();
    };
    // No table: a read gives 0 even at a bad pointer; the default one is
    // zeros, at most 128 bytes.
    assert_eq!(f.ret(n, &[0, 8, 64]), 0);
    f.mem.write(GuestAddr(DATA + 256), &[0xff; 200]).unwrap();
    assert_eq!(f.ret(n, &[2, DATA + 256, 1000]), 128);
    let mut bytes = [1; 129];
    f.mem.read(GuestAddr(DATA + 256), &mut bytes).unwrap();
    assert!(bytes[..128].iter().all(|&b| b == 0) && bytes[128] == 0xff);
    assert_eq!(f.ret(n, &[2, 8, 1]), low(Errno::EFAULT));
    assert_eq!(f.ret(n, &[3, DATA, 16]), low(Errno::ENOSYS));
    // Writes: the size, the read, the entry number, then the contents.
    assert_eq!(f.ret(n, &[0x11, 8, 15]), low(Errno::EINVAL));
    assert_eq!(f.ret(n, &[0x11, 8, 16]), low(Errno::EFAULT));
    desc(&mut f, [8192, 0, 0, 0]);
    assert_eq!(f.ret(n, &[0x11, DATA, 16]), low(Errno::EINVAL));
    desc(&mut f, [1, 0x1234_5678, 0xabcde, 3 << 1 | 1 << 5]);
    assert_eq!(f.ret(n, &[1, DATA, 16]), low(Errno::EINVAL));
    desc(&mut f, [1, 0x1234_5678, 0xabcde, 3 << 1]);
    assert_eq!(f.ret(n, &[0x11, DATA, 16]), low(Errno::EINVAL));
    // A 32-bit data segment in entry 2, useable, page-granular.
    desc(&mut f, [2, 0x1234_5678, 0xabcde, 1 | 1 << 4 | 1 << 6]);
    assert_eq!(f.ret(n, &[0x11, DATA, 16]), 0);
    // 64 KiB at most, zero-filled past the 3 entries: past the 8 KiB here.
    assert_eq!(f.ret(n, &[0, DATA + 256, 1 << 20]), low(Errno::EFAULT));
    assert_eq!(f.ret(n, &[0, DATA + 256, 32]), 32);
    let entry = |f: &Fixture, i: u64| f.mem.read_u64(GuestAddr(DATA + 256 + i * 8)).unwrap();
    assert_eq!((entry(&f, 0), entry(&f, 1)), (0, 0));
    assert_eq!(entry(&f, 2), 0x12da_f334_5678_bcde);
    // Old mode drops `useable`; no base or limit clears the entry.
    desc(&mut f, [0, 0x1000, 0xfff, 1 | 1 << 6]);
    assert_eq!(f.ret(n, &[1, DATA, 16]), 0);
    assert_eq!(f.ret(n, &[0, DATA + 256, 24]), 24);
    assert_eq!(entry(&f, 0) >> 52 & 1, 0);
    desc(&mut f, [2, 0, 0, 1]);
    assert_eq!(f.ret(n, &[1, DATA, 16]), 0);
    assert_eq!(f.ret(n, &[0, DATA + 256, 24]), 24);
    assert_eq!(entry(&f, 2), 0);
    // A child of fork has a copy.
    let child = f.mem.fork().unwrap();
    assert_eq!(child.ldt().lock().unwrap().len(), 3);
}

/// `dequeue_signal` and `exit_to_user_mode_loop`: the thread's own pending
/// signals by number, then the process's by number, whatever order they came
/// in, each with a frame on the one before, before any handler runs. A
/// handler blocks its own signal, so the second SIGRTMIN+1 waits for the
/// first's to return. The handlers run last frame first.
#[test]
fn pending_signals_are_taken_the_threads_first_then_the_processs_each_by_number() {
    let mut f = signal_fixture();
    let (pid, tid) = (u64::from(f.thread.state.pid), u64::from(f.thread.tid));
    let blocked: u64 = [10, 12, 17, 34, 35].iter().map(|n| 1u64 << (n - 1)).sum();
    f.mem.write_u64(GuestAddr(DATA + 0x300), blocked).unwrap();
    assert_eq!(f.call(14, &[0, DATA + 0x300, 0, 8]), Next::Resume);
    for number in [10, 12, 17, 34, 35] {
        f.mem.write(GuestAddr(DATA + 0x200), &[0; 32]).unwrap();
        f.mem.write_u64(GuestAddr(DATA + 0x200), 0x400100).unwrap();
        f.mem
            .write_u64(GuestAddr(DATA + 0x208), 0x0400_0004)
            .unwrap();
        f.mem.write_u64(GuestAddr(DATA + 0x210), 0x400200).unwrap();
        f.call(13, &[number, DATA + 0x200, 0, 8]);
    }
    let info = |f: &mut Fixture, number: u64, value: u64| {
        f.mem.write(GuestAddr(DATA + 0x100), &[0; 128]).unwrap();
        f.mem
            .write(GuestAddr(DATA + 0x100), &(number as u32).to_le_bytes())
            .unwrap();
        f.mem
            .write(GuestAddr(DATA + 0x108), &(-1i32).to_le_bytes())
            .unwrap();
        f.mem.write_u64(GuestAddr(DATA + 0x118), value).unwrap();
    };
    // The thread's SIGUSR1, the process's SIGUSR2, two queued SIGRTMIN+1 of
    // the process's, the thread's SIGRTMIN+2 and the process's SIGCHLD.
    f.call(234, &[pid, tid, 10]);
    f.call(62, &[pid, 12]);
    for value in [11, 12] {
        info(&mut f, 34, value);
        f.call(129, &[pid, 34, DATA + 0x100]);
    }
    info(&mut f, 35, 21);
    f.call(297, &[pid, tid, 35, DATA + 0x100]);
    f.call(62, &[pid, 17]);
    f.mem.write_u64(GuestAddr(DATA + 0x300), blocked).unwrap();
    assert_eq!(f.call(14, &[1, DATA + 0x300, 0, 8]), Next::Resume);
    let mut ran = vec![f.thread.cpu.gpr[reg::RDI]];
    for _ in 0..5 {
        f.thread.cpu.gpr[reg::RSP] += 8;
        assert_eq!(f.call(nr::RT_SIGRETURN, &[]), Next::Resume);
        ran.push(f.thread.cpu.gpr[reg::RDI]);
    }
    assert_eq!(ran, [34, 34, 17, 12, 35, 10]);
    assert_eq!(f.thread.cpu.rip, GuestAddr(0x400100));
    f.thread.cpu.gpr[reg::RSP] += 8;
    f.call(nr::RT_SIGRETURN, &[]);
    assert_eq!(f.thread.state.signal_mask, 0);
    assert!(f.thread.state.pending.is_empty());
}

/// `next_signal`: in a queue, the synchronous signals first, then the lowest
/// number, whichever came first.
#[test]
fn a_queue_gives_its_synchronous_signals_then_its_lowest() {
    let mut f = signal_fixture();
    for number in [17, 12, 34, 10] {
        signals::queue(&mut f.thread.state, signals::PendingSignal::user(number, 0));
    }
    // A SIGSEGV sent, not raised by a fault, is still first of its queue.
    signals::queue(&mut f.thread.state, signals::PendingSignal::user(11, 0));
    let mut order = Vec::new();
    while let Some(index) = signals::next_pending(&f.thread.state, false) {
        order.push(f.thread.state.pending.remove(index).number);
    }
    assert_eq!(order, [11, 10, 12, 17, 34]);
}
/// A timer's signal still pending when `timer_settime` sets the timer again,
/// or when `timer_delete` deletes it, is dropped as it is taken, as Linux's
/// `posixtimer_deliver_signal` does from 6.13 on (`it_signal_seq`), though
/// `rt_sigpending` shows it until then. An expiry of the new setting while
/// it is still pending makes it current again: delivered once.
#[test]
fn posix_timer_signal_of_an_earlier_setting_is_dropped() {
    let mut f = fixture();
    f.thread.state.signal_mask = 1 << 9; // SIGUSR1 blocked, to stay pending
    set_monotonic(&f, 1_000_000_000);
    f.mem.write_u64(GuestAddr(DATA + 256), 42).unwrap();
    f.mem.write_u64(GuestAddr(DATA + 264), 10).unwrap(); // SIGEV_SIGNAL, SIGUSR1
    f.mem.write_u64(GuestAddr(DATA + 192), 1 << 9).unwrap(); // the set waited for
    f.mem.write_u64(GuestAddr(DATA + 200), 0).unwrap(); // no time to wait
    f.mem.write_u64(GuestAddr(DATA + 208), 0).unwrap();
    let pending = |f: &mut Fixture| {
        assert_eq!(f.ret(127, &[DATA + 128, 8]), 0); // rt_sigpending
        f.mem.read_u64(GuestAddr(DATA + 128)).unwrap()
    };
    let wait = |f: &mut Fixture| f.ret(nr::RT_SIGTIMEDWAIT, &[DATA + 192, 0, DATA + 200, 8]);
    let expire_at = |f: &mut Fixture, at: u64| {
        set_monotonic(f, at);
        f.kernel.checkpoint(&mut f.thread, &f.mem);
    };
    assert_eq!(f.ret(nr::TIMER_CREATE, &[1, DATA + 256, DATA + 320]), 0);
    write_itimerval(&f, DATA, [0, 0, 1, 0]); // once, 1 s on
    assert_eq!(f.ret(nr::TIMER_SETTIME, &[0, 0, DATA, 0]), 0);
    expire_at(&mut f, 2_000_000_000);
    assert_eq!(pending(&mut f), 1 << 9);
    // Set again: still pending, but dropped as it is taken.
    assert_eq!(f.ret(nr::TIMER_SETTIME, &[0, 0, DATA, 0]), 0);
    assert_eq!(pending(&mut f), 1 << 9);
    assert_eq!(wait(&mut f), errno(Errno::EAGAIN));
    assert_eq!(pending(&mut f), 0);
    // The new setting's expiry comes.
    expire_at(&mut f, 3_000_000_000);
    assert_eq!(wait(&mut f), 10);
    // One of the new setting expiring while the old is pending: once.
    assert_eq!(f.ret(nr::TIMER_SETTIME, &[0, 0, DATA, 0]), 0);
    expire_at(&mut f, 4_000_000_000);
    assert_eq!(f.ret(nr::TIMER_SETTIME, &[0, 0, DATA, 0]), 0);
    expire_at(&mut f, 5_000_000_000);
    assert_eq!(wait(&mut f), 10);
    assert_eq!(wait(&mut f), errno(Errno::EAGAIN));
    // Deleted: still pending, but dropped as it is taken.
    assert_eq!(f.ret(nr::TIMER_SETTIME, &[0, 0, DATA, 0]), 0);
    expire_at(&mut f, 6_000_000_000);
    assert_eq!(f.ret(nr::TIMER_DELETE, &[0]), 0);
    assert_eq!(pending(&mut f), 1 << 9);
    assert_eq!(wait(&mut f), errno(Errno::EAGAIN));
    assert_eq!(pending(&mut f), 0);
}
