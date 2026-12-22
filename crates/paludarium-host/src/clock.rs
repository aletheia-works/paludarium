#[cfg(not(target_arch = "wasm32"))]
use paludarium_types::Errno;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Clocks required by the guest ABI; values are not host syscall numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockId {
    Realtime,
    Monotonic,
    /// The monotonic time and the time the host was suspended, as Linux's
    /// `CLOCK_BOOTTIME`; the monotonic time where the host does not tell.
    Boottime,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    Complete,
    Interrupted,
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn native_clock(clock: ClockId) -> Result<u64, Errno> {
    match clock {
        ClockId::Realtime => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Errno::EIO)
            .and_then(|d| u64::try_from(d.as_nanos()).map_err(|_| Errno::ERANGE)),
        ClockId::Monotonic => since_boot(),
        ClockId::Boottime => since_boot_with_suspend(),
    }
}
/// The host's monotonic time, counted from its boot as Linux's
/// `CLOCK_MONOTONIC` counts it, so that the guest's monotonic clock, and
/// the offsets a time namespace takes, are the host's.
#[cfg(target_os = "linux")]
fn since_boot() -> Result<u64, Errno> {
    nanoseconds(rustix::time::clock_gettime(
        rustix::time::ClockId::Monotonic,
    ))
}
/// The host's time since boot with the time it was suspended, its
/// `CLOCK_BOOTTIME`, which the guest's boot-time clock and uptime are.
#[cfg(target_os = "linux")]
fn since_boot_with_suspend() -> Result<u64, Errno> {
    nanoseconds(rustix::time::clock_gettime(rustix::time::ClockId::Boottime))
}
/// macOS's time since boot without the time it slept (`CLOCK_UPTIME_RAW`,
/// `mach_absolute_time`), as Linux's `CLOCK_MONOTONIC`.
#[cfg(target_os = "macos")]
fn since_boot() -> Result<u64, Errno> {
    macos_clock(libc::CLOCK_UPTIME_RAW)
}
/// macOS's time since boot with the time it slept (`CLOCK_MONOTONIC_RAW`,
/// `mach_continuous_time`), as Linux's `CLOCK_BOOTTIME`.
#[cfg(target_os = "macos")]
fn since_boot_with_suspend() -> Result<u64, Errno> {
    macos_clock(libc::CLOCK_MONOTONIC_RAW)
}
#[cfg(target_os = "macos")]
fn macos_clock(id: libc::clockid_t) -> Result<u64, Errno> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the out pointer is a live, aligned timespec.
    if unsafe { libc::clock_gettime(id, &raw mut t) } != 0 {
        return Err(Errno::EIO);
    }
    u64::try_from(t.tv_sec)
        .ok()
        .and_then(|s| s.checked_mul(1_000_000_000))
        .and_then(|ns| ns.checked_add(u64::try_from(t.tv_nsec).ok()?))
        .ok_or(Errno::ERANGE)
}
/// Elsewhere the host's time since boot is read once, and `Instant` counts
/// on from it, as Windows' interrupt time has only 100 ns. A host that
/// gives none starts at 0.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_arch = "wasm32")))]
fn since_boot() -> Result<u64, Errno> {
    use std::{sync::OnceLock, time::Instant};
    static BASE: OnceLock<(Instant, u64)> = OnceLock::new();
    let (start, base) = *BASE.get_or_init(|| (Instant::now(), boot_base()));
    u64::try_from(start.elapsed().as_nanos())
        .ok()
        .and_then(|elapsed| elapsed.checked_add(base))
        .ok_or(Errno::ERANGE)
}
/// These hosts' time with suspend is not read: the boot-time clock is the
/// monotonic one, as for a host that never suspends.
#[cfg(not(any(target_os = "linux", target_os = "macos", target_arch = "wasm32")))]
fn since_boot_with_suspend() -> Result<u64, Errno> {
    since_boot()
}
/// Another Unix host's time since boot.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn boot_base() -> u64 {
    nanoseconds(rustix::time::clock_gettime(
        rustix::time::ClockId::Monotonic,
    ))
    .unwrap_or(0)
}
/// Windows' time since boot, without the time it slept, as Linux's
/// `CLOCK_MONOTONIC`. The precise reading (Windows 10 and later) counts
/// from the performance counter, as `Instant` does; the plain one is only
/// updated at each tick of the clock interrupt, so a base read from it is
/// up to a tick behind, by a different amount each time.
#[cfg(windows)]
fn boot_base() -> u64 {
    // Exported by KernelBase through its API set, not by kernel32.
    #[link(name = "api-ms-win-core-realtime-l1-1-1", kind = "raw-dylib")]
    unsafe extern "system" {
        fn QueryUnbiasedInterruptTimePrecise(time: *mut u64);
    }
    let mut time = 0;
    // SAFETY: the out pointer is a live, aligned u64.
    unsafe { QueryUnbiasedInterruptTimePrecise(&raw mut time) };
    time.saturating_mul(100)
}
/// A `timespec` in nanoseconds.
#[cfg(unix)]
fn nanoseconds(t: rustix::time::Timespec) -> Result<u64, Errno> {
    u64::try_from(t.tv_sec)
        .ok()
        .and_then(|s| s.checked_mul(1_000_000_000))
        .and_then(|ns| ns.checked_add(u64::try_from(t.tv_nsec).ok()?))
        .ok_or(Errno::ERANGE)
}
/// The calling thread's CPU time (user and system together).
#[cfg(unix)]
pub(crate) fn native_thread_cpu_time() -> Result<u64, Errno> {
    nanoseconds(rustix::time::clock_gettime(
        rustix::time::ClockId::ThreadCPUTime,
    ))
}
#[cfg(windows)]
pub(crate) fn native_thread_cpu_time() -> Result<u64, Errno> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentThread() -> *mut core::ffi::c_void;
    }
    // SAFETY: GetCurrentThread returns a pseudo-handle that needs no closing.
    thread_times(unsafe { GetCurrentThread() })
}
/// The CPU time of the thread `thread` is a handle to.
#[cfg(windows)]
fn thread_times(thread: *mut core::ffi::c_void) -> Result<u64, Errno> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetThreadTimes(
            thread: *mut core::ffi::c_void,
            creation: *mut u64,
            exit: *mut u64,
            kernel: *mut u64,
            user: *mut u64,
        ) -> i32;
    }
    let (mut creation, mut exit, mut kernel, mut user) = (0, 0, 0, 0);
    // SAFETY: each out pointer is a live, aligned u64 (a FILETIME); a handle
    // that is not a thread's fails the call.
    let ok = unsafe {
        GetThreadTimes(
            thread,
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        )
    };
    if ok == 0 {
        return Err(Errno::EIO);
    }
    // FILETIME counts 100-nanosecond intervals.
    kernel
        .checked_add(user)
        .and_then(|t| t.checked_mul(100))
        .ok_or(Errno::ERANGE)
}
#[cfg(not(any(unix, windows, target_arch = "wasm32")))]
pub(crate) fn native_thread_cpu_time() -> Result<u64, Errno> {
    Err(Errno::ENOSYS)
}
/// The CPU time of one host thread, the one that made it
/// ([`crate::Host::thread_cpu_clock`]), which any thread may read.
pub trait ThreadCpuClock: Send + Sync {
    /// The thread's CPU time in nanoseconds (user and system together);
    /// `None` when the host no longer knows the thread. Only for as long as
    /// the thread lives is the time sure to be its own: a host may give its
    /// number to a new thread, so whoever reads the clock lets go of it
    /// before the thread ends.
    fn read(&self) -> Option<u64>;
}
/// The calling thread's clock. The clock ID names the thread by its ID, not
/// by its `pthread_t`, so that nothing here points at a thread that ended,
/// and `clock_gettime` then gives `EINVAL`.
#[cfg(target_os = "linux")]
pub(crate) fn native_thread_cpu_clock() -> Option<std::sync::Arc<dyn ThreadCpuClock>> {
    struct Clock(libc::clockid_t);
    impl ThreadCpuClock for Clock {
        fn read(&self) -> Option<u64> {
            let mut time = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `time` is a live, aligned timespec the call writes;
            // any clock ID may be passed.
            let r = unsafe { libc::clock_gettime(self.0, &raw mut time) };
            let seconds = u64::try_from(time.tv_sec).ok().filter(|_| r == 0)?;
            seconds
                .checked_mul(1_000_000_000)?
                .checked_add(u64::try_from(time.tv_nsec).ok()?)
        }
    }
    let mut clock = 0;
    // SAFETY: `pthread_self` is the calling thread, which lives, and `clock`
    // a live clock ID the call writes.
    let r = unsafe { libc::pthread_getcpuclockid(libc::pthread_self(), &raw mut clock) };
    (r == 0).then(|| std::sync::Arc::new(Clock(clock)) as _)
}
/// The calling thread's clock: a send right to its port, which names no
/// other thread while it is held (the port of a thread that ended is a dead
/// name, and `thread_info` fails on it).
#[cfg(target_os = "macos")]
pub(crate) fn native_thread_cpu_clock() -> Option<std::sync::Arc<dyn ThreadCpuClock>> {
    // Deprecated in libc, for the `mach2` crate.
    unsafe extern "C" {
        static mach_task_self_: libc::mach_port_t;
        fn mach_thread_self() -> libc::mach_port_t;
        fn mach_port_deallocate(
            task: libc::mach_port_t,
            name: libc::mach_port_t,
        ) -> libc::kern_return_t;
    }
    struct Clock(libc::mach_port_t);
    impl ThreadCpuClock for Clock {
        fn read(&self) -> Option<u64> {
            let mut info = core::mem::MaybeUninit::<libc::thread_extended_info>::zeroed();
            let mut count = libc::THREAD_EXTENDED_INFO_COUNT;
            // SAFETY: the buffer holds the `count` words the call may write.
            let r = unsafe {
                libc::thread_info(
                    self.0,
                    libc::THREAD_EXTENDED_INFO as libc::thread_flavor_t,
                    info.as_mut_ptr().cast(),
                    &raw mut count,
                )
            };
            if r != libc::KERN_SUCCESS {
                return None;
            }
            // SAFETY: zeroed, which is valid for its integers, and then
            // filled by the call.
            let info = unsafe { info.assume_init() };
            info.pth_user_time.checked_add(info.pth_system_time)
        }
    }
    impl Drop for Clock {
        fn drop(&mut self) {
            // SAFETY: the right is this value's own, let go of once.
            let _ = unsafe { mach_port_deallocate(mach_task_self_, self.0) };
        }
    }
    // SAFETY: the call has no preconditions, and gives a right to let go of.
    let port = unsafe { mach_thread_self() };
    (port != 0).then(|| std::sync::Arc::new(Clock(port)) as _)
}
/// The calling thread's clock: a handle of its own to it, which names no
/// other thread while it is held, and gives the final times of one that
/// ended.
#[cfg(windows)]
pub(crate) fn native_thread_cpu_clock() -> Option<std::sync::Arc<dyn ThreadCpuClock>> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn GetCurrentThread() -> *mut core::ffi::c_void;
        fn DuplicateHandle(
            source_process: *mut core::ffi::c_void,
            source: *mut core::ffi::c_void,
            target_process: *mut core::ffi::c_void,
            target: *mut *mut core::ffi::c_void,
            access: u32,
            inherit: i32,
            options: u32,
        ) -> i32;
    }
    struct Clock(OwnedHandle);
    impl ThreadCpuClock for Clock {
        fn read(&self) -> Option<u64> {
            thread_times(self.0.as_raw_handle()).ok()
        }
    }
    let mut handle = core::ptr::null_mut();
    // SAFETY: the pseudo-handles need no closing, and `handle` is a live
    // pointer the call writes.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            GetCurrentThread(),
            GetCurrentProcess(),
            &raw mut handle,
            THREAD_QUERY_LIMITED_INFORMATION,
            0,
            0,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: the new handle is this value's own, closed once by its drop.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    Some(std::sync::Arc::new(Clock(handle)))
}
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    windows,
    target_arch = "wasm32"
)))]
pub(crate) fn native_thread_cpu_clock() -> Option<std::sync::Arc<dyn ThreadCpuClock>> {
    None
}
/// The calling thread's slice from `sched_getattr` (Linux 6.12 and later
/// report `se.slice` as `sched_runtime`), and the tick from the resolution
/// of `CLOCK_MONOTONIC_COARSE`.
#[cfg(target_os = "linux")]
pub(crate) fn native_scheduler_slice() -> Option<crate::SchedulerSlice> {
    // struct sched_attr: size, policy, flags, nice, priority, runtime, ...
    let mut attr = [0u64; 7];
    // SAFETY: `attr` is a live, aligned 56-byte buffer, the size passed.
    let r = unsafe { libc::syscall(libc::SYS_sched_getattr, 0, attr.as_mut_ptr(), 56u32, 0u32) };
    let mut resolution = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `resolution` is a live, aligned timespec the call writes.
    let ticked = unsafe { libc::clock_getres(libc::CLOCK_MONOTONIC_COARSE, &raw mut resolution) };
    let tick = u64::try_from(resolution.tv_nsec).ok()?;
    (r == 0 && ticked == 0 && attr[3] != 0 && resolution.tv_sec == 0 && tick != 0).then_some(
        crate::SchedulerSlice {
            slice: attr[3],
            tick,
        },
    )
}
#[cfg(not(any(target_os = "linux", target_arch = "wasm32")))]
pub(crate) fn native_scheduler_slice() -> Option<crate::SchedulerSlice> {
    None
}
/// The host's NTP state, from `adjtimex` with no mode, which only reads
/// and needs no privilege. The kernel's `struct __kernel_timex` is read
/// as the bytes it is, so the C library's `struct timex` plays no part.
#[cfg(target_os = "linux")]
pub(crate) fn native_ntp_state() -> Option<crate::NtpState> {
    // 208 bytes, aligned for its longs; `modes` (the first four) is 0.
    let mut timex = [0i64; 26];
    // SAFETY: `timex` is a live, aligned buffer of the 208 bytes the call
    // reads and writes.
    let result = unsafe { libc::syscall(libc::SYS_adjtimex, timex.as_mut_ptr()) };
    let result = i32::try_from(result).ok().filter(|r| *r >= 0)?;
    let word = |at: usize| timex[at / 8];
    // An int field is the low half of its long-sized slot.
    let int = |at: usize| word(at) as i32;
    Some(crate::NtpState {
        result,
        offset: word(8),
        freq: word(16),
        maxerror: word(24),
        esterror: word(32),
        status: int(40),
        constant: word(48),
        precision: word(56),
        tolerance: word(64),
        tick: word(88),
        ppsfreq: word(96),
        jitter: word(104),
        shift: int(112),
        stabil: word(120),
        jitcnt: word(128),
        calcnt: word(136),
        errcnt: word(144),
        stbcnt: word(152),
        tai: int(160),
    })
}
#[cfg(not(any(target_os = "linux", target_arch = "wasm32")))]
pub(crate) fn native_ntp_state() -> Option<crate::NtpState> {
    None
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn native_wait(
    clock: ClockId,
    deadline: u64,
    cancel: &AtomicBool,
) -> Result<WaitOutcome, Errno> {
    let mut waiting = crate::blocked::Waiting::new();
    let mut slept = false;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Ok(WaitOutcome::Interrupted);
        }
        let now = native_clock(clock)?;
        if now >= deadline {
            return Ok(WaitOutcome::Complete);
        }
        waiting.sleep();
        crate::switches::sleep(&mut slept);
        std::thread::sleep(Duration::from_nanos((deadline - now).min(10_000_000)));
    }
}

/// The sets of the host's realtime clock. On Linux a host thread reads a
/// timerfd armed with `TFD_TIMER_CANCEL_ON_SET`, which each set cancels;
/// on macOS one waits for the Mach notice of each change of the calendar
/// clock; on Windows a hidden window of its own is sent `WM_TIMECHANGE`.
/// Each way a look costs nothing and sees every set Linux counts, a resume
/// from suspension among them. Elsewhere, where that thread
/// cannot start, and once it has ended, each look compares the clocks
/// ([`RealtimeSets::look`]).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn native_realtime_sets() -> &'static crate::RealtimeSets {
    static SETS: crate::RealtimeSets = crate::RealtimeSets::new();
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let watching = {
        static WATCHING: AtomicBool = AtomicBool::new(false);
        static STARTED: std::sync::Once = std::sync::Once::new();
        STARTED.call_once(|| {
            watch_sets(&SETS, &WATCHING);
        });
        WATCHING.load(Ordering::SeqCst)
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let watching = false;
    seen(&SETS, watching)
}
/// `sets`, with the clocks compared first unless a host thread is
/// `watching` them.
#[cfg(not(target_arch = "wasm32"))]
fn seen(sets: &'static crate::RealtimeSets, watching: bool) -> &'static crate::RealtimeSets {
    if !watching && let Some((at, offset)) = read_offset() {
        sets.look(at, offset, SKEW);
    }
    sets
}
/// Clears its flag as it is dropped: as the thread that tells of the sets
/// ends, however it ends, or as it cannot start.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
struct Watching(&'static AtomicBool);
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl Drop for Watching {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}
/// The time between two reads of the clocks, one after the other, that is
/// taken for no set: as [`read_offset`] retries reads further apart, well
/// above it.
#[cfg(not(target_arch = "wasm32"))]
const SKEW: u64 = 1_000_000;
/// The monotonic time and how far the realtime clock is ahead of it, read
/// within 100 µs of each other; `None` where three tries could not.
#[cfg(not(target_arch = "wasm32"))]
fn read_offset() -> Option<(u64, i64)> {
    for _ in 0..3 {
        let before = since_boot().ok()?;
        let realtime = native_clock(ClockId::Realtime).ok()?;
        let after = since_boot().ok()?;
        if after.saturating_sub(before) <= 100_000 {
            let middle = before + (after - before) / 2;
            return Some((after, crate::offset_of(realtime, middle)));
        }
    }
    None
}
/// Starts the host thread that notes each set of the realtime clock, as a
/// timerfd armed far ahead with `TFD_TIMER_CANCEL_ON_SET` fails its read
/// with `ECANCELED`; false where it cannot. `watching` is set while the
/// thread runs.
#[cfg(target_os = "linux")]
fn watch_sets(sets: &'static crate::RealtimeSets, watching: &'static AtomicBool) -> bool {
    use rustix::time::{
        Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
        timerfd_settime,
    };
    let Ok(timer) = timerfd_create(TimerfdClockId::Realtime, TimerfdFlags::CLOEXEC) else {
        return false;
    };
    let far = Itimerspec {
        it_interval: Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        it_value: Timespec {
            tv_sec: i64::MAX / 2,
            tv_nsec: 0,
        },
    };
    let flags = TimerfdTimerFlags::ABSTIME | TimerfdTimerFlags::CANCEL_ON_SET;
    if timerfd_settime(&timer, flags, &far).is_err() {
        return false;
    }
    // The clocks are read once the timer is armed, from which on it sees
    // every set: one between the two is counted, though the offset already
    // has it, rather than missed.
    let Some((at, offset)) = read_offset() else {
        return false;
    };
    sets.start(at, offset);
    watching.store(true, Ordering::SeqCst);
    let ending = Watching(watching);
    std::thread::Builder::new()
        .name("realtime sets".into())
        .spawn(move || {
            let _ending = ending;
            let mut ticks = [0; 8];
            loop {
                match rustix::io::read(&timer, &mut ticks) {
                    Err(rustix::io::Errno::CANCELED) => {
                        if let Some((at, offset)) = read_offset() {
                            sets.note(at, offset);
                        }
                    }
                    Err(rustix::io::Errno::INTR) => {}
                    _ => return,
                }
            }
        })
        .is_ok()
}

/// Starts the host thread that notes each set of the realtime clock, as
/// macOS sends a Mach message for each change of its calendar clock
/// (`HOST_NOTIFY_CALENDAR_CHANGE`): a set of the time, and a wake from
/// sleep, which stops the monotonic clock (`CLOCK_UPTIME_RAW`) but not the
/// calendar one; false where it cannot. `watching` is set while the
/// thread runs.
#[cfg(target_os = "macos")]
fn watch_sets(sets: &'static crate::RealtimeSets, watching: &'static AtomicBool) -> bool {
    use std::mem::size_of;
    // <mach/host_notify.h>, <mach/port.h>, <mach/message.h>.
    const HOST_NOTIFY_CALENDAR_CHANGE: i32 = 0;
    const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
    const MACH_RCV_MSG: i32 = 2;
    const KERN_SUCCESS: i32 = 0;
    unsafe extern "C" {
        static mach_task_self_: u32;
        fn mach_host_self() -> u32;
        fn mach_port_allocate(task: u32, right: u32, name: *mut u32) -> i32;
        fn host_request_notification(host: u32, kind: i32, port: u32) -> i32;
        fn mach_msg(
            message: *mut u8,
            option: i32,
            send_size: u32,
            receive_size: u32,
            receive_name: u32,
            timeout: u32,
            notify: u32,
        ) -> i32;
    }
    // A notice is sent once for each request, which is made again as one
    // comes, before the clocks are read: no change after the read is
    // missed.
    let mut port = 0;
    // SAFETY: the task's own name is set before the program starts; the
    // out pointer is a live u32 the call writes the new receive right's
    // name to.
    let allocated =
        unsafe { mach_port_allocate(mach_task_self_, MACH_PORT_RIGHT_RECEIVE, &raw mut port) };
    if allocated != KERN_SUCCESS {
        return false;
    }
    // SAFETY: plain calls on the host's own name and the port above.
    let host = unsafe { mach_host_self() };
    let request = move || {
        // SAFETY: as above.
        let requested =
            unsafe { host_request_notification(host, HOST_NOTIFY_CALENDAR_CHANGE, port) };
        requested == KERN_SUCCESS
    };
    if !request() {
        return false;
    }
    let Some((at, offset)) = read_offset() else {
        return false;
    };
    sets.start(at, offset);
    watching.store(true, Ordering::SeqCst);
    let ending = Watching(watching);
    std::thread::Builder::new()
        .name("realtime sets".into())
        .spawn(move || {
            let _ending = ending;
            // Room for the empty message and the largest trailer, aligned
            // as a message header.
            let mut message = [0u64; 32];
            let size = (message.len() * size_of::<u64>()) as u32;
            loop {
                // SAFETY: the buffer is live, aligned and `size` bytes long;
                // the call only receives into it, on the port above.
                let received = unsafe {
                    mach_msg(
                        message.as_mut_ptr().cast(),
                        MACH_RCV_MSG,
                        0,
                        size,
                        port,
                        0,
                        0,
                    )
                };
                if received != KERN_SUCCESS {
                    return;
                }
                // The set told of is noted though no further notice can be
                // asked for, after which the clocks are compared again.
                let requested = request();
                if let Some((at, offset)) = read_offset() {
                    sets.note(at, offset);
                }
                if !requested {
                    return;
                }
            }
        })
        .is_ok()
}

/// Starts the host thread that notes each set of the realtime clock, as
/// Windows sends `WM_TIMECHANGE` to each top-level window when its time is
/// set, and `WM_POWERBROADCAST` with `PBT_APMRESUMEAUTOMATIC` on a resume
/// from sleep, which stops the monotonic clock (the unbiased interrupt
/// time) but not the system time, which the window asks for
/// (`RegisterSuspendResumeNotification`). The thread's window is a hidden
/// top-level one, as a message-only window is sent no broadcast; false
/// where it cannot be made. `watching` is set while the thread runs.
#[cfg(windows)]
fn watch_sets(sets: &'static crate::RealtimeSets, watching: &'static AtomicBool) -> bool {
    use core::ffi::c_void;
    use std::cell::Cell;
    // <winuser.h>.
    const WM_TIMECHANGE: u32 = 0x001E;
    const WM_POWERBROADCAST: u32 = 0x0218;
    const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;
    const DEVICE_NOTIFY_WINDOW_HANDLE: u32 = 0;
    type WindowProc = unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize;
    /// `WNDCLASSW`.
    #[repr(C)]
    struct WindowClass {
        style: u32,
        window_proc: WindowProc,
        class_extra: i32,
        window_extra: i32,
        instance: *mut c_void,
        icon: *mut c_void,
        cursor: *mut c_void,
        background: *mut c_void,
        menu_name: *const u16,
        class_name: *const u16,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassW(class: *const WindowClass) -> u16;
        fn CreateWindowExW(
            extended_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: *mut c_void,
            menu: *mut c_void,
            instance: *mut c_void,
            param: *mut c_void,
        ) -> *mut c_void;
        fn GetMessageW(message: *mut c_void, window: *mut c_void, first: u32, last: u32) -> i32;
        fn DispatchMessageW(message: *const c_void) -> isize;
        fn DefWindowProcW(window: *mut c_void, message: u32, w: usize, l: isize) -> isize;
        fn RegisterSuspendResumeNotification(recipient: *mut c_void, flags: u32) -> *mut c_void;
    }
    thread_local! {
        /// The sets the window of this thread notes.
        static TOLD: Cell<Option<&'static crate::RealtimeSets>> = const { Cell::new(None) };
    }
    unsafe extern "system" fn told(window: *mut c_void, message: u32, w: usize, l: isize) -> isize {
        let resumed = message == WM_POWERBROADCAST && w == PBT_APMRESUMEAUTOMATIC;
        if (message == WM_TIMECHANGE || resumed)
            && let Some(sets) = TOLD.get()
            && let Some((at, offset)) = read_offset()
        {
            sets.note(at, offset);
        }
        // SAFETY: the arguments are those Windows called the procedure with.
        unsafe { DefWindowProcW(window, message, w, l) }
    }
    let (started, start) = std::sync::mpsc::sync_channel(1);
    let ending = Watching(watching);
    let spawned = std::thread::Builder::new()
        .name("realtime sets".into())
        .spawn(move || {
            let _ending = ending;
            let name: Vec<u16> = "paludarium realtime sets\0".encode_utf16().collect();
            // SAFETY: no name asks for the program's own module.
            let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
            let class = WindowClass {
                style: 0,
                window_proc: told,
                class_extra: 0,
                window_extra: 0,
                instance,
                icon: std::ptr::null_mut(),
                cursor: std::ptr::null_mut(),
                background: std::ptr::null_mut(),
                menu_name: std::ptr::null(),
                class_name: name.as_ptr(),
            };
            // SAFETY: the class and its name live through the call. A class
            // already registered (by another watcher in this process) fails
            // here and serves the window below as it is.
            unsafe { RegisterClassW(&raw const class) };
            // SAFETY: the class name is live and registered; a window with
            // no parent and no visible style is a hidden top-level one.
            let window = unsafe {
                CreateWindowExW(
                    0,
                    name.as_ptr(),
                    std::ptr::null(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    instance,
                    std::ptr::null_mut(),
                )
            };
            // A window that does not ask for the resume may not be sent it
            // on a host with Modern Standby; elsewhere this asks for what
            // is sent anyway. A failure leaves only the time sets told.
            if !window.is_null() {
                // SAFETY: the window is the live one just made; it and the
                // registration are kept for as long as the thread runs.
                unsafe { RegisterSuspendResumeNotification(window, DEVICE_NOTIFY_WINDOW_HANDLE) };
            }
            // The clocks are read once the window is made, from which on
            // it is sent every set: one between the two is counted, though
            // the offset already has it, rather than missed.
            let offset = if window.is_null() {
                None
            } else {
                read_offset()
            };
            let Some((at, offset)) = offset else {
                let _ = started.send(false);
                return;
            };
            sets.start(at, offset);
            TOLD.set(Some(sets));
            watching.store(true, Ordering::SeqCst);
            let _ = started.send(true);
            // Room for a `MSG`, aligned as one.
            let mut message = [0usize; 8];
            loop {
                // SAFETY: the buffer is live, aligned and larger than a
                // `MSG`; the thread's own messages are taken into it.
                let got =
                    unsafe { GetMessageW(message.as_mut_ptr().cast(), std::ptr::null_mut(), 0, 0) };
                if got <= 0 {
                    return;
                }
                // SAFETY: the message is the one just taken.
                unsafe { DispatchMessageW(message.as_ptr().cast()) };
            }
        });
    spawned.is_ok() && start.recv() == Ok(true)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::time::Instant;
    /// The host's realtime clock starts from how far it is ahead of the
    /// monotonic one, with no set: on Linux the watching thread, elsewhere
    /// the comparison, counts none while the clock runs. A set the host
    /// really made meanwhile (a time daemon's step) is counted, and moves
    /// the offset by at least the threshold.
    #[test]
    fn the_host_s_realtime_clock_starts_with_no_set() {
        let sets = native_realtime_sets();
        let count = sets.count();
        let (_, offset) = read_offset().unwrap();
        assert!(
            sets.offset().abs_diff(offset) < SKEW || sets.count() != count,
            "{} {offset}",
            sets.offset()
        );
        std::thread::sleep(Duration::from_millis(20));
        let (_, later) = read_offset().unwrap();
        assert!(
            native_realtime_sets().count() == count || later.abs_diff(offset) >= SKEW,
            "a set was counted while the offset moved by {} ns",
            later.abs_diff(offset)
        );
    }
    /// The thread that is told of the sets of the host's realtime clock
    /// starts, from the offset as it is, and notes none while the clock
    /// runs on: a set it notes moved the offset, as a time daemon's step
    /// of the host's clock does.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn the_host_tells_of_the_sets_of_its_realtime_clock() {
        let sets: &'static crate::RealtimeSets = Box::leak(Box::new(crate::RealtimeSets::new()));
        let watching: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        assert!(watch_sets(sets, watching));
        assert!(watching.load(Ordering::SeqCst));
        let started = sets.offset();
        let (_, offset) = read_offset().unwrap();
        assert!(started.abs_diff(offset) < SKEW || sets.count() != 0);
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            sets.count() == 0 || sets.offset().abs_diff(started) >= SKEW,
            "{} sets noted, the offset moved by {} ns",
            sets.count(),
            sets.offset().abs_diff(started)
        );
    }
    /// A look compares the clocks, and so counts a set, only where no
    /// thread tells of the sets: where none started, or once it has ended.
    #[test]
    fn a_look_compares_the_clocks_unless_a_thread_tells_of_the_sets() {
        let sets: &'static crate::RealtimeSets = Box::leak(Box::new(crate::RealtimeSets::new()));
        let (at, offset) = read_offset().unwrap();
        sets.start(at, offset - 3_600_000_000_000);
        seen(sets, true);
        assert_eq!(sets.count(), 0);
        seen(sets, false);
        assert_eq!(sets.count(), 1);
    }
    /// Each set of the host's realtime clock is told as it is made, a set
    /// by less than the 1 ms a comparison of the clocks needs among them,
    /// with the offset it leaves; nothing looks at the clocks meanwhile.
    /// It sets the clock, by an hour and by 500 µs each way (Windows sets
    /// whole milliseconds, so there by up to 1 ms more or less), and puts
    /// it back however it ends: run only as root (an administrator on
    /// Windows) on a machine made for the run, with
    /// `PALUDARIUM_CLOCK_SETS=1`.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    #[ignore = "sets the host's realtime clock: run only as root on a throwaway machine"]
    fn a_set_of_the_host_s_realtime_clock_is_told_as_it_is_made() {
        /// Moves the realtime clock by `by` microseconds.
        #[cfg(windows)]
        fn move_clock(by: i64) {
            /// `SYSTEMTIME`.
            #[repr(C)]
            struct SystemTime([u16; 8]);
            #[link(name = "kernel32")]
            unsafe extern "system" {
                fn FileTimeToSystemTime(file: *const u64, system: *mut SystemTime) -> i32;
                fn SetSystemTime(system: *const SystemTime) -> i32;
            }
            // A `FILETIME` counts 100 ns from 1601.
            const FROM_1601: i64 = 116_444_736_000_000_000;
            let now = native_clock(ClockId::Realtime).unwrap() as i64 / 100;
            let file = (now + by * 10 + FROM_1601) as u64;
            let mut system = SystemTime([0; 8]);
            // SAFETY: both pointers are live and aligned for the call.
            let converted = unsafe { FileTimeToSystemTime(&raw const file, &raw mut system) };
            assert_ne!(converted, 0, "{}", std::io::Error::last_os_error());
            // SAFETY: `system` is a live SYSTEMTIME, in UTC.
            let set = unsafe { SetSystemTime(&raw const system) };
            assert_ne!(set, 0, "SetSystemTime: {}", std::io::Error::last_os_error());
        }
        /// Moves the realtime clock by `by` microseconds.
        #[cfg(unix)]
        fn move_clock(by: i64) {
            let now = native_clock(ClockId::Realtime).unwrap() as i64 / 1000 + by;
            let to = libc::timeval {
                tv_sec: (now / 1_000_000) as libc::time_t,
                tv_usec: (now % 1_000_000) as libc::suseconds_t,
            };
            // SAFETY: `to` is a live timeval; no time zone is passed.
            let set = unsafe { libc::settimeofday(&raw const to, std::ptr::null()) };
            assert_eq!(set, 0, "settimeofday: {}", std::io::Error::last_os_error());
        }
        /// How far the clock was moved, put back as it is dropped.
        struct Moved(i64);
        impl Drop for Moved {
            fn drop(&mut self) {
                if self.0 != 0 {
                    move_clock(-self.0);
                }
            }
        }
        assert_eq!(
            std::env::var("PALUDARIUM_CLOCK_SETS").as_deref(),
            Ok("1"),
            "this sets the host's realtime clock"
        );
        let sets = native_realtime_sets();
        let mut moved = Moved(0);
        for by in [3_600_000_000, -3_600_000_000, 500, -500] {
            let (count, before) = (sets.count(), sets.offset());
            let started = Instant::now();
            move_clock(by);
            moved.0 += by;
            while sets.count() == count && started.elapsed() < Duration::from_secs(1) {
                std::thread::sleep(Duration::from_micros(100));
            }
            let took = started.elapsed();
            let off = sets.offset() - before - by * 1000;
            println!("moved {by} µs: told after {took:?}, the offset off by {off} ns");
            assert!(sets.count() > count, "a set by {by} µs was not told");
            assert!(
                off.abs() < 20_000_000,
                "a set by {by} µs left the offset off by {off} ns"
            );
        }
    }
    /// The monotonic clock counts from the host's boot, as Linux's does.
    #[cfg(target_os = "linux")]
    #[test]
    fn monotonic_time_is_the_host_s_since_boot() {
        let host = || {
            nanoseconds(rustix::time::clock_gettime(
                rustix::time::ClockId::Monotonic,
            ))
            .unwrap()
        };
        let before = host();
        let value = native_clock(ClockId::Monotonic).unwrap();
        assert!((before..=host()).contains(&value), "{before} {value}");
    }
    /// The boot-time clock is the host's `CLOCK_BOOTTIME`, the monotonic
    /// time and the time the host was suspended.
    #[cfg(target_os = "linux")]
    #[test]
    fn boot_time_is_the_host_s_since_boot_with_suspend() {
        let host =
            || nanoseconds(rustix::time::clock_gettime(rustix::time::ClockId::Boottime)).unwrap();
        let before = host();
        let value = native_clock(ClockId::Boottime).unwrap();
        assert!((before..=host()).contains(&value), "{before} {value}");
    }
    /// On macOS the monotonic clock is the time since boot without sleep
    /// (`CLOCK_UPTIME_RAW`, which `Instant` reads), and the boot-time one
    /// adds the time asleep (`CLOCK_MONOTONIC_RAW`).
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_clocks_are_its_uptime_without_and_with_sleep() {
        for (clock, id) in [
            (ClockId::Monotonic, libc::CLOCK_UPTIME_RAW),
            (ClockId::Boottime, libc::CLOCK_MONOTONIC_RAW),
        ] {
            let before = macos_clock(id).unwrap();
            let value = native_clock(clock).unwrap();
            let after = macos_clock(id).unwrap();
            assert!(before > 0 && (before..=after).contains(&value), "{clock:?}");
        }
    }
    /// Elsewhere it starts at the host's time since boot and keeps going.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[test]
    fn monotonic_time_starts_at_the_host_s_boot_time() {
        let base = boot_base();
        let first = native_clock(ClockId::Monotonic).unwrap();
        assert!(base > 0 && first >= base, "{base} {first}");
        assert!(native_clock(ClockId::Monotonic).unwrap() >= first);
    }
    /// The boot-time clock never runs behind the monotonic one.
    #[test]
    fn boot_time_is_at_least_the_monotonic_time() {
        let monotonic = native_clock(ClockId::Monotonic).unwrap();
        assert!(native_clock(ClockId::Boottime).unwrap() >= monotonic);
    }
    #[test]
    fn thread_cpu_time_grows_with_work_and_not_past_wall_time() {
        let (wall, start) = (Instant::now(), native_thread_cpu_time().unwrap());
        // Spin for 30 ms, and on until the clock moves (at most 2 s): Windows
        // charges CPU time at the scheduler ticks (about 15.6 ms) that find
        // the thread running, which a busy machine can let pass without one.
        let (mut x, mut used) = (0u64, 0);
        while wall.elapsed() < Duration::from_millis(30)
            || used == 0 && wall.elapsed() < Duration::from_secs(2)
        {
            x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(7));
            used = native_thread_cpu_time().unwrap() - start;
        }
        let elapsed = u64::try_from(wall.elapsed().as_nanos()).unwrap();
        assert!(used > 0, "{used}");
        // Windows counts in 100 ns ticks of a coarser scheduler clock.
        assert!(used <= elapsed + 20_000_000, "{used} > {elapsed}");
        // Sleeping uses (almost) no CPU time.
        let before = native_thread_cpu_time().unwrap();
        std::thread::sleep(Duration::from_millis(30));
        assert!(native_thread_cpu_time().unwrap() - before < 20_000_000);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn a_thread_s_cpu_clock_is_read_by_another_thread_while_it_runs() {
        use std::sync::{Arc, mpsc};
        let stop = Arc::new(AtomicBool::new(false));
        let (send, receive) = mpsc::channel();
        let spinner = std::thread::spawn({
            let stop = Arc::clone(&stop);
            move || {
                send.send(native_thread_cpu_clock().unwrap()).unwrap();
                while !stop.load(Ordering::Relaxed) {
                    std::hint::spin_loop();
                }
                native_thread_cpu_time().unwrap()
            }
        });
        let clock = receive.recv().unwrap();
        // It makes no call meanwhile, and its time grows past 50 ms, never
        // back (at most 10 s, for a busy machine).
        let (wall, mut last) = (Instant::now(), clock.read().unwrap());
        let first = last;
        while last - first < 50_000_000 {
            let now = clock.read().unwrap();
            assert!(now >= last, "{now} < {last}");
            last = now;
            assert!(wall.elapsed() < Duration::from_secs(10), "{first} {last}");
            std::thread::sleep(Duration::from_millis(1));
        }
        // This thread's is another.
        let own = native_thread_cpu_clock().unwrap().read().unwrap();
        let time = native_thread_cpu_time().unwrap();
        assert!(time >= own && time - own < 20_000_000, "{own} {time}");
        stop.store(true, Ordering::Relaxed);
        let end = spinner.join().unwrap();
        // Its own last reading is no earlier, but for what the two round
        // (1 us on macOS, a scheduler's tick on Windows).
        assert!(end + 20_000_000 >= last, "{end} {last}");
        // Once it has gone, macOS knows it no more, which a join may be just
        // before, and Windows keeps its last time. Linux may have given its
        // number to another thread already, so it tells nothing then.
        #[cfg(target_os = "macos")]
        while clock.read().is_some() {
            assert!(wall.elapsed() < Duration::from_secs(60));
            std::thread::sleep(Duration::from_millis(1));
        }
        #[cfg(windows)]
        assert!(clock.read().unwrap() >= last);
    }
}
