//! A deterministic [`Host`] for tests and the differential harness:
//! records standard output and error, returns fixed "random" bytes and reads
//! standard input from a preset buffer.

use std::sync::{Mutex, PoisonError};

use paludarium_types::{Errno, Error};

use crate::{ClockId, Host, StdinState, StreamId, TerminalInfo, WaitOutcome};

/// How many times what a guest thread waits for began, and how many such
/// waits there are now.
pub type Busy = std::sync::Arc<dyn Fn() -> (u64, usize) + Send + Sync>;

struct Streams {
    terminals: [Option<TerminalInfo>; 3],
    monotonic: u64,
    /// How far the boot-time clock runs ahead of the monotonic one: the
    /// time a host was suspended.
    suspended: u64,
    realtime: u64,
    interrupt_wait: bool,
    stdin: Vec<u8>,
    stdin_pos: usize,
    /// Whether more input may still come, as on a terminal, and whether it
    /// was ever opened that way.
    stdin_open: bool,
    stdin_live: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    /// Whether standard output and standard error are full, as a pipe whose
    /// reader is slow ([`RecordingHost::set_output_full`]).
    output_full: [bool; 2],
    network: bool,
    /// Whether a thread's CPU time is the host thread's, not the virtual
    /// monotonic clock ([`RecordingHost::measure_cpu_time`]).
    cpu_time: bool,
    /// Whether `--mount` may show host directories, as the native host
    /// shows them ([`RecordingHost::mount_host_directories`]).
    mounts: bool,
    /// The state of the random bytes' generator, where they differ
    /// ([`RecordingHost::vary_random`]).
    random: Option<u64>,
    /// The signals the emulator started with ignored
    /// ([`RecordingHost::start_ignoring`]).
    ignored: u64,
    /// The NTP state [`Host::ntp_state`] gives in place of the machine's
    /// ([`RecordingHost::set_ntp_state`]).
    ntp: Option<Option<crate::NtpState>>,
    /// What may keep a wait from jumping
    /// ([`RecordingHost::hold_jumps`]).
    busy: Option<Busy>,
}

impl Default for Streams {
    fn default() -> Self {
        Self {
            terminals: [None; 3],
            monotonic: 0,
            suspended: 0,
            realtime: 1_700_000_000_000_000_000,
            interrupt_wait: false,
            stdin: Vec::new(),
            stdin_pos: 0,
            stdin_open: false,
            stdin_live: false,
            stdout: Vec::new(),
            stderr: Vec::new(),
            output_full: [false; 2],
            network: false,
            cpu_time: false,
            mounts: false,
            random: None,
            ignored: 0,
            ntp: None,
            busy: None,
        }
    }
}
impl Streams {
    fn now(&self, clock: ClockId) -> u64 {
        match clock {
            ClockId::Monotonic => self.monotonic,
            ClockId::Boottime => self.monotonic.saturating_add(self.suspended),
            ClockId::Realtime => self.realtime,
        }
    }
}
/// The real time, in nanoseconds, a wait on the virtual clock gives other
/// threads to wake it before it jumps to its deadline.
const GRACE: u64 = 10_000_000;
/// The longest that [`Busy`] keeps a wait from jumping, in real time.
#[cfg(not(target_arch = "wasm32"))]
const HELD: std::time::Duration = std::time::Duration::from_secs(5);
/// Whether `cancel` is set within `nanos` of real time.
#[cfg(not(target_arch = "wasm32"))]
fn cancelled_within(cancel: &std::sync::atomic::AtomicBool, nanos: u64) -> bool {
    use std::time::{Duration, Instant};
    let end = Instant::now() + Duration::from_nanos(nanos);
    loop {
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return true;
        }
        let now = Instant::now();
        if now >= end {
            return false;
        }
        std::thread::sleep((end - now).min(Duration::from_micros(100)));
    }
}
/// Records guest output in memory.
#[derive(Default)]
pub struct RecordingHost {
    streams: Mutex<Streams>,
}

impl RecordingHost {
    /// Sets terminal state for a single stream without affecting the others.
    pub fn set_terminal_info(&self, stream: StreamId, info: Option<TerminalInfo>) {
        self.lock().terminals[stream.index()] = info;
    }

    /// Sets a deterministic clock in nanoseconds. The boot-time clock is
    /// the monotonic one and the time suspended, which setting it sets (at
    /// least the monotonic time).
    pub fn set_clock(&self, clock: ClockId, value: u64) {
        let mut s = self.lock();
        match clock {
            ClockId::Monotonic => s.monotonic = value,
            ClockId::Boottime => s.suspended = value.saturating_sub(s.monotonic),
            ClockId::Realtime => s.realtime = value,
        }
    }
    /// Interrupts the next wait without consulting the host clock.
    pub fn interrupt_next_wait(&self) {
        self.lock().interrupt_wait = true;
    }
    /// The value every "random" byte has, but after [`Self::vary_random`].
    pub const RANDOM_BYTE: u8 = 0xa5;

    /// A host with empty standard input.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A host whose standard input yields `input`.
    #[must_use]
    pub fn with_stdin(input: &[u8]) -> Self {
        let host = Self::default();
        host.lock().stdin = input.to_vec();
        host
    }

    /// Keeps standard input open past its bytes, as a terminal stays open:
    /// [`Host::stdin_state`] then reports it readable only with bytes to
    /// read, and ended after [`Self::close_stdin`]. Reading past them still
    /// returns 0.
    pub fn open_stdin(&self) {
        let mut s = self.lock();
        s.stdin_open = true;
        s.stdin_live = true;
    }
    /// Adds bytes to standard input.
    pub fn push_stdin(&self, bytes: &[u8]) {
        self.lock().stdin.extend_from_slice(bytes);
    }
    /// Connects and resolves through the native host's network, for the
    /// differential tests of guests that use one.
    pub fn enable_network(&self) {
        self.lock().network = true;
    }
    /// Starts a wait's grace again while a guest thread waits for what `busy`
    /// counts, which slows it in real time though not on the virtual clock:
    /// the native JIT's synchronous compiling, in the differential tests.
    pub fn hold_jumps(&self, busy: Busy) {
        self.lock().busy = Some(busy);
    }
    /// Waits a grace as `wait` does, whose result says whether it ended early;
    /// again while a request of [`RecordingHost::hold_jumps`] was made in it,
    /// or waits at its start or end. It says so once the time held reaches
    /// [`HELD`], and goes on as if none had been.
    #[cfg(not(target_arch = "wasm32"))]
    fn grace(&self, mut wait: impl FnMut() -> bool) -> bool {
        let Some(busy) = self.lock().busy.clone() else {
            return wait();
        };
        let started = std::time::Instant::now();
        loop {
            let (before, waiting) = busy();
            if wait() {
                return true;
            }
            let (after, waits) = busy();
            if before == after && waiting == 0 && waits == 0 {
                return false;
            }
            if started.elapsed() >= HELD {
                eprintln!(
                    "paludarium: the virtual clock was held for {HELD:?} of real time while guest \
                     threads waited for compiling, and then jumped"
                );
                return false;
            }
        }
    }
    /// Measures each thread's CPU time on the native host, for the
    /// differential tests of guests that wait for CPU time to pass, which
    /// the virtual clock alone does not make pass.
    pub fn measure_cpu_time(&self) {
        self.lock().cpu_time = true;
    }
    /// Has the random bytes differ from draw to draw, the same in each run,
    /// for the differential tests of guests that count what random numbers
    /// choose.
    pub fn vary_random(&self) {
        self.lock().random = Some(0);
    }
    /// Shows the host directories a `--mount` names, as the native host
    /// does, for the differential tests of guests whose files must be on a
    /// host's file system (one whose inodes go once nothing uses them).
    pub fn mount_host_directories(&self) {
        self.lock().mounts = true;
    }
    /// Has the guest start with `signals` ignored (Linux numbers, bit
    /// `n - 1` for signal `n`), as a native host started with them ignored
    /// would.
    pub fn start_ignoring(&self, signals: u64) {
        self.lock().ignored = signals;
    }
    /// Gives `state` as the real-time clock's NTP state (`None`: the host
    /// tells none) in place of the machine's.
    pub fn set_ntp_state(&self, state: Option<crate::NtpState>) {
        self.lock().ntp = Some(state);
    }
    /// Makes standard output (`channel` 1) or standard error (2) full, or
    /// gives it room again, for [`Host::output_writable`]; writes still go.
    pub fn set_output_full(&self, channel: u32, full: bool) {
        let Some(index) = (channel as usize).checked_sub(1) else {
            return;
        };
        if let Some(full_now) = self.lock().output_full.get_mut(index) {
            *full_now = full;
        }
    }
    /// Ends standard input, which is then readable at its end.
    pub fn close_stdin(&self) {
        self.lock().stdin_open = false;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Streams> {
        self.streams.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Ends a wait at `deadline` on the virtual clock at once, unless it is
    /// cancelled or interrupted first.
    fn jump(
        &self,
        clock: ClockId,
        deadline: u64,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<WaitOutcome, Errno> {
        let mut s = self.lock();
        if cancel.load(std::sync::atomic::Ordering::SeqCst) || s.interrupt_wait {
            s.interrupt_wait = false;
            return Ok(WaitOutcome::Interrupted);
        }
        let elapsed = deadline.saturating_sub(s.now(clock));
        s.monotonic = s.monotonic.saturating_add(elapsed);
        s.realtime = s.realtime.saturating_add(elapsed);
        Ok(WaitOutcome::Complete)
    }

    /// Everything written to standard output so far.
    #[must_use]
    pub fn stdout(&self) -> Vec<u8> {
        self.lock().stdout.clone()
    }

    /// Everything written to standard error so far.
    #[must_use]
    pub fn stderr(&self) -> Vec<u8> {
        self.lock().stderr.clone()
    }
}

impl Host for RecordingHost {
    #[cfg(not(target_arch = "wasm32"))]
    fn mount_fs(&self, root: &std::path::Path) -> Result<std::sync::Arc<dyn crate::HostFs>, Errno> {
        if !self.lock().mounts {
            return Err(Errno::ENOSYS);
        }
        Ok(std::sync::Arc::new(crate::NativeFs::new(root)?))
    }
    fn terminal_info(&self, stream: StreamId) -> Result<Option<TerminalInfo>, Errno> {
        Ok(self.lock().terminals[stream.index()])
    }
    fn ignored_signals(&self) -> u64 {
        self.lock().ignored
    }

    fn clock(&self, clock: ClockId) -> Result<u64, Errno> {
        Ok(self.lock().now(clock))
    }
    fn thread_cpu_time(&self) -> Result<u64, Errno> {
        // WebAssembly has no thread CPU time to measure.
        #[cfg(not(target_arch = "wasm32"))]
        if self.lock().cpu_time {
            return crate::clock::native_thread_cpu_time();
        }
        Err(Errno::ENOSYS)
    }
    fn thread_cpu_clock(&self) -> Option<std::sync::Arc<dyn crate::ThreadCpuClock>> {
        #[cfg(not(target_arch = "wasm32"))]
        if self.lock().cpu_time {
            return crate::clock::native_thread_cpu_clock();
        }
        None
    }
    /// Gives other threads the wait's time, up to [`GRACE`], of real time
    /// to cancel it, then reaches its deadline at once on the virtual clock.
    /// A signal another process sends while this one sleeps still comes
    /// before the sleep ends, as it does on Linux, where the sleep lasts: a
    /// clock that jumped at once would let a long sleep end, and the
    /// sleeper exit, before a kill sent just as it started could land.
    fn wait_until(
        &self,
        clock: ClockId,
        deadline: u64,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<WaitOutcome, Errno> {
        let mut waiting = crate::blocked::Waiting::new();
        let remaining = {
            let mut s = self.lock();
            if s.interrupt_wait {
                s.interrupt_wait = false;
                return Ok(WaitOutcome::Interrupted);
            }
            deadline.saturating_sub(s.now(clock))
        };
        if remaining > 0 {
            waiting.sleep();
            crate::switches::sleep(&mut false);
        }
        #[cfg(not(target_arch = "wasm32"))]
        if self.grace(|| cancelled_within(cancel, remaining.min(GRACE))) {
            return Ok(WaitOutcome::Interrupted);
        }
        #[cfg(target_arch = "wasm32")]
        let _ = remaining;
        self.jump(clock, deadline, cancel)
    }
    /// A bounded wait gives other threads [`GRACE`] of real time to change
    /// the token, then reaches its deadline at once on the virtual clock, as
    /// [`Host::wait_until`] does here; an unbounded one waits in real time.
    fn wait_on(
        &self,
        token: &crate::WaitToken,
        expected: u32,
        deadline: Option<(ClockId, u64)>,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<WaitOutcome, Errno> {
        let mut waiting = crate::blocked::Waiting::new();
        let Some((clock, end)) = deadline else {
            return crate::threads::wait(self, token, expected, None, cancel);
        };
        if token.value() == expected && !cancel.load(std::sync::atomic::Ordering::SeqCst) {
            waiting.sleep();
            crate::switches::sleep(&mut false);
            let brief = || {
                crate::threads::wait_briefly(token, expected, GRACE);
                token.value() != expected || cancel.load(std::sync::atomic::Ordering::SeqCst)
            };
            #[cfg(not(target_arch = "wasm32"))]
            self.grace(brief);
            #[cfg(target_arch = "wasm32")]
            brief();
        }
        if token.value() != expected {
            return Ok(WaitOutcome::Complete);
        }
        self.jump(clock, end, cancel)
    }
    /// Only once [`RecordingHost::open_stdin`] made it a live stream: bytes
    /// to read, nothing yet, or its end after [`RecordingHost::close_stdin`].
    /// A preset buffer stays always readable, as before.
    fn stdin_state(&self) -> Option<StdinState> {
        let s = self.lock();
        if s.stdin_pos < s.stdin.len() {
            Some(StdinState::Readable)
        } else if s.stdin_live {
            Some(if s.stdin_open {
                StdinState::Waiting
            } else {
                StdinState::Ended
            })
        } else {
            None
        }
    }
    /// A live standard input ([`RecordingHost::open_stdin`]) stands for a
    /// pipe or terminal, which Linux signals with `O_ASYNC`.
    fn stdin_signals(&self) -> bool {
        self.lock().stdin_live
    }
    /// The recorded output streams stand for the pipes a test reads them
    /// through.
    fn output_signals(&self, channel: u32) -> bool {
        matches!(channel, 1 | 2)
    }
    fn output_writable(&self, channel: u32) -> Option<bool> {
        let index = (channel as usize).checked_sub(1)?;
        self.lock().output_full.get(index).map(|full| !full)
    }
    fn read_stdin(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        let mut s = self.lock();
        let start = s.stdin_pos.min(s.stdin.len());
        let n = buf.len().min(s.stdin.len() - start);
        buf[..n].copy_from_slice(&s.stdin[start..start + n]);
        s.stdin_pos = start + n;
        Ok(n)
    }

    fn write_stdout(&self, buf: &[u8]) -> Result<usize, Errno> {
        self.lock().stdout.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn write_stderr(&self, buf: &[u8]) -> Result<usize, Errno> {
        self.lock().stderr.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn random_bytes(&self, buf: &mut [u8]) -> Result<(), Error> {
        let mut s = self.lock();
        let Some(state) = &mut s.random else {
            buf.fill(Self::RANDOM_BYTE);
            return Ok(());
        };
        // SplitMix64.
        for chunk in buf.chunks_mut(8) {
            *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
    /// The machine's own, as [`Host::cpu_count`] is: the differential
    /// harness runs the guest on the machine it compares with.
    fn scheduler_slice(&self) -> Option<crate::SchedulerSlice> {
        #[cfg(not(target_arch = "wasm32"))]
        return crate::clock::native_scheduler_slice();
        #[cfg(target_arch = "wasm32")]
        None
    }
    /// The machine's own too, as [`Self::scheduler_slice`], unless
    /// [`RecordingHost::set_ntp_state`] gave another.
    fn ntp_state(&self) -> Option<crate::NtpState> {
        if let Some(state) = self.lock().ntp {
            return state;
        }
        #[cfg(not(target_arch = "wasm32"))]
        return crate::clock::native_ntp_state();
        #[cfg(target_arch = "wasm32")]
        None
    }
    fn connect(
        &self,
        address: core::net::SocketAddr,
    ) -> Result<std::sync::Arc<crate::net::Stream>, Errno> {
        #[cfg(not(target_arch = "wasm32"))]
        if self.lock().network {
            return crate::native_net::connect(address);
        }
        let _ = address;
        Err(crate::net::UNREACHABLE)
    }
    fn resolve(&self, name: &str) -> Result<std::sync::Arc<crate::net::Lookup>, Errno> {
        #[cfg(not(target_arch = "wasm32"))]
        if self.lock().network {
            return crate::native_net::resolve(name);
        }
        let _ = name;
        Err(crate::net::UNREACHABLE)
    }
    fn route_source(
        &self,
        address: core::net::SocketAddr,
    ) -> Result<Option<core::net::IpAddr>, Errno> {
        #[cfg(not(target_arch = "wasm32"))]
        if self.lock().network {
            return crate::native_net::route_source(address).map(Some);
        }
        let _ = address;
        Ok(None)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::{Duration, Instant};

    /// A long sleep on the virtual clock still takes real time, its grace,
    /// before it reaches its deadline, and then moves both clocks by it.
    #[test]
    fn a_long_wait_takes_its_grace_of_real_time_before_it_jumps() {
        let host = RecordingHost::new();
        let start = Instant::now();
        let outcome = host.wait_until(
            ClockId::Monotonic,
            10_101_000_000_000,
            &AtomicBool::new(false),
        );
        assert_eq!(outcome, Ok(WaitOutcome::Complete));
        assert!(start.elapsed() >= Duration::from_nanos(GRACE));
        assert_eq!(host.clock(ClockId::Monotonic), Ok(10_101_000_000_000));
        assert_eq!(
            host.clock(ClockId::Realtime),
            Ok(1_700_000_000_000_000_000 + 10_101_000_000_000)
        );
    }

    /// A wait does not jump while requests it is held for are being made or
    /// wait, and does once they end.
    #[test]
    fn a_wait_is_held_while_what_it_is_held_for_goes_on() {
        let end = Duration::from_millis(60);
        for waits in [true, false] {
            let host = RecordingHost::new();
            let start = Instant::now();
            let begun = std::sync::atomic::AtomicU64::new(0);
            host.hold_jumps(Arc::new(move || {
                let on = start.elapsed() < end;
                if on && !waits {
                    begun.fetch_add(1, Ordering::SeqCst);
                }
                (begun.load(Ordering::SeqCst), usize::from(on && waits))
            }));
            let outcome = if waits {
                host.wait_until(ClockId::Monotonic, 1_000_000_000, &AtomicBool::new(false))
            } else {
                let token = crate::WaitToken::default();
                host.wait_on(
                    &token,
                    token.value(),
                    Some((ClockId::Monotonic, 1_000_000_000)),
                    &AtomicBool::new(false),
                )
            };
            assert!(outcome.is_ok(), "{outcome:?}");
            assert!(start.elapsed() >= end, "{:?}", start.elapsed());
            assert_eq!(host.clock(ClockId::Monotonic), Ok(1_000_000_000));
        }
    }

    /// A wake another thread gives once the sleep has started ends it,
    /// without moving the clock: the kill-before-sleep case's parent kills
    /// a child that has just started a 10101 s nanosleep. Without the grace
    /// the sleep ended first, and the child exited before the kill. The
    /// grace itself tells that it started, and is held until the wake, so
    /// that a thread a loaded machine stalls does not outlast it.
    #[test]
    fn a_wake_after_a_long_wait_starts_interrupts_it() {
        let host = Arc::new(RecordingHost::new());
        let cancel = Arc::new(AtomicBool::new(false));
        let (started, waits) = std::sync::mpsc::channel();
        host.hold_jumps({
            let cancel = cancel.clone();
            Arc::new(move || {
                let _ = started.send(());
                (0, usize::from(!cancel.load(Ordering::SeqCst)))
            })
        });
        let waiter = {
            let (host, cancel) = (host.clone(), cancel.clone());
            std::thread::spawn(move || {
                host.wait_until(ClockId::Monotonic, 10_101_000_000_000, &cancel)
            })
        };
        // Long past any stall: only a wait with no grace sends nothing.
        waits.recv_timeout(Duration::from_secs(60)).unwrap();
        cancel.store(true, Ordering::SeqCst);
        assert_eq!(waiter.join().unwrap(), Ok(WaitOutcome::Interrupted));
        assert_eq!(host.clock(ClockId::Monotonic), Ok(0));
    }

    /// A wait already cancelled is interrupted, and one at its deadline
    /// completes, both without moving the clock. (No bound on the real time
    /// they take: a loaded machine can stall any thread.)
    #[test]
    fn a_cancelled_or_due_wait_ends_without_moving_the_clock() {
        let host = RecordingHost::new();
        assert_eq!(
            host.wait_until(
                ClockId::Monotonic,
                10_101_000_000_000,
                &AtomicBool::new(true)
            ),
            Ok(WaitOutcome::Interrupted)
        );
        assert_eq!(
            host.wait_until(ClockId::Monotonic, 0, &AtomicBool::new(false)),
            Ok(WaitOutcome::Complete)
        );
        assert_eq!(host.clock(ClockId::Monotonic), Ok(0));
    }
}
