//! A deterministic [`Host`] for tests and the differential harness:
//! records standard output and error, returns fixed "random" bytes and reads
//! standard input from a preset buffer.

use std::sync::{Mutex, PoisonError};

use paludarium_types::{Errno, Error};

use crate::{ClockId, Host, StdinState, StreamId, TerminalInfo, WaitOutcome};

/// How many times what a guest thread waits for began, and how many such
/// waits there are now.
pub type Busy = std::sync::Arc<dyn Fn() -> (u64, usize) + Send + Sync>;

/// Runs `run` on this thread, once, in the middle of the next
/// [`crate::WaitToken::notify`] or sleep on a token: after the first of the
/// two things the order of which loses no wake-up.
#[cfg(debug_assertions)]
pub fn between(run: Box<dyn FnOnce()>) {
    crate::threads::BETWEEN.set(Some(run));
}
/// Sleeps on `token` once, in real time, while it holds `expected`: whether a
/// change ended that, and not `nanos`.
pub fn sleep_once(token: &crate::WaitToken, expected: u32, nanos: u64) -> bool {
    let start = std::time::Instant::now();
    token.sleep(expected, nanos);
    start.elapsed().as_nanos() < u128::from(nanos)
}

/// A CPU clock a test sets, which all threads share, and which goes on by
/// itself only as it is read ([`RecordingHost::step_cpu_time`]).
#[derive(Debug, Default)]
pub struct CpuSteps {
    now: std::sync::atomic::AtomicU64,
    reads: std::sync::atomic::AtomicU64,
    /// How far each reading moves it on, in nanoseconds.
    each: u64,
    /// The CPU time each wait until a time uses, in nanoseconds.
    waits: std::sync::atomic::AtomicU64,
}
impl CpuSteps {
    /// Each wait until a time uses `ns` of CPU time from now on, as a real one
    /// uses some to start and to end.
    pub fn use_in_waits(&self, ns: u64) {
        self.waits.store(ns, std::sync::atomic::Ordering::SeqCst);
    }
    fn look(&self) -> u64 {
        use std::sync::atomic::Ordering::SeqCst;
        self.reads.fetch_add(1, SeqCst);
        self.now.fetch_add(self.each, SeqCst)
    }
    /// The threads use `ns` of CPU time.
    pub fn advance(&self, ns: u64) {
        self.now.fetch_add(ns, std::sync::atomic::Ordering::SeqCst);
    }
    /// What it shows, which is no reading.
    #[must_use]
    pub fn now(&self) -> u64 {
        self.now.load(std::sync::atomic::Ordering::SeqCst)
    }
    /// How often it was read.
    #[must_use]
    pub fn reads(&self) -> u64 {
        self.reads.load(std::sync::atomic::Ordering::SeqCst)
    }
}
/// [`CpuSteps`] as one thread's clock for the others.
struct Stepped(std::sync::Arc<CpuSteps>);
impl crate::ThreadCpuClock for Stepped {
    fn read(&self) -> Option<u64> {
        Some(self.0.look())
    }
}

struct Streams {
    /// What each [`Host::arm_stop`] asked for, in nanoseconds.
    stops: Vec<u64>,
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
    /// Which streams are regular files ([`RecordingHost::make_regular`]),
    /// and the positions of standard output's and standard error's, which
    /// their writes use.
    regular: [bool; 3],
    /// Which streams are `/dev/null` ([`RecordingHost::make_null`]).
    null: [bool; 3],
    output_pos: [usize; 2],
    network: bool,
    /// Whether a thread's CPU time is the host thread's, not the virtual
    /// monotonic clock ([`RecordingHost::measure_cpu_time`]).
    cpu_time: bool,
    /// A CPU clock of the test's own in its place
    /// ([`RecordingHost::step_cpu_time`]).
    cpu_steps: Option<std::sync::Arc<CpuSteps>>,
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

/// Writes `buf` into `out` at `at`, filling a gap with zeros, as a write
/// past the end of a regular file does.
fn put_at(out: &mut Vec<u8>, at: usize, buf: &[u8]) {
    if out.len() < at {
        out.resize(at, 0);
    }
    let end = at + buf.len();
    if out.len() < end {
        out.resize(end, 0);
    }
    out[at..end].copy_from_slice(buf);
}
impl Streams {
    /// A write to standard output (`channel` 1) or standard error (2): at
    /// the end of a pipe, or at the position of a regular file, which it
    /// moves.
    fn write_output(&mut self, channel: u32, buf: &[u8]) {
        let index = channel as usize - 1;
        let regular = self.regular[channel as usize];
        let at = self.output_pos[index];
        let out = if channel == 1 {
            &mut self.stdout
        } else {
            &mut self.stderr
        };
        if regular {
            put_at(out, at, buf);
            self.output_pos[index] = at + buf.len();
        } else {
            out.extend_from_slice(buf);
        }
    }
}
impl Default for Streams {
    fn default() -> Self {
        Self {
            stops: Vec::new(),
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
            regular: [false; 3],
            null: [false; 3],
            output_pos: [0; 2],
            network: false,
            cpu_time: false,
            cpu_steps: None,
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
/// threads to wake it before it jumps to its deadline, unless one of them
/// gets no turn in it ([`RecordingHost::grace`]).
const GRACE: u64 = 10_000_000;
/// The part of a grace every other guest thread has a turn in.
const ROUND: u64 = 2_000_000;
/// How long a round whose time is over waits before it looks again for the
/// turns it lacks.
#[cfg(not(target_arch = "wasm32"))]
const STEP: u64 = 100_000;
/// The longest that other guest threads and [`Busy`] keep a wait from
/// jumping, in real time.
#[cfg(not(target_arch = "wasm32"))]
const HELD: std::time::Duration = std::time::Duration::from_secs(5);
/// The guest threads of one [`RecordingHost`] and the turns each has had: one
/// each time it reads a clock, as the kernel does at every system call and
/// whenever a thread has run its budget, and each time a wait of it looks
/// whether it was woken, and was not. So a thread that runs, spins or waits
/// keeps having turns, and one the machine does not run has none, nor has one
/// that was woken and did not run since. One asleep in a wait that is not the
/// host's, for a lock another guest thread holds ([`crate::blocked`] shows
/// it), needs none: the clock may have to move for that other thread.
#[cfg(not(target_arch = "wasm32"))]
mod turns {
    use crate::blocked::Flag;
    use std::cell::RefCell;
    use std::sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    };

    /// What the clock knows of a guest thread.
    #[derive(Default)]
    pub(super) struct Thread {
        turns: AtomicU64,
        /// It is in a wait of the host, which gives it turns.
        waits: AtomicBool,
        /// The flag its waits set ([`crate::blocked::attach`]), as it last
        /// had a turn.
        asleep: Mutex<Option<Arc<Flag>>>,
    }
    impl Thread {
        fn asleep(&self) -> MutexGuard<'_, Option<Arc<Flag>>> {
            self.asleep.lock().unwrap_or_else(PoisonError::into_inner)
        }
        /// Whether it sleeps in a wait that is not the host's.
        fn sleeps_elsewhere(&self) -> bool {
            let asleep = self.asleep();
            asleep.as_ref().is_some_and(|asleep| asleep.waits())
                && !self.waits.load(Ordering::SeqCst)
        }
    }
    type Count = Arc<Thread>;
    std::thread_local! {
        /// The turns of the guest thread this host thread runs.
        static OWN: RefCell<Option<Count>> = const { RefCell::new(None) };
    }
    /// Each thread's turns, and whether [`Turns::start`] started it.
    #[derive(Clone, Default)]
    pub(super) struct Turns(Arc<Mutex<Vec<(Count, bool)>>>);
    /// A thread [`Turns::start`] started, until it ends or fails to start.
    struct Started(Turns, Count);
    impl Drop for Started {
        fn drop(&mut self) {
            let mut threads = self.0.threads();
            threads.retain(|(count, _)| !Arc::ptr_eq(count, &self.1));
            // Those that started the others run on alone, or no guest at all.
            if !threads.iter().any(|&(_, started)| started) {
                threads.clear();
            }
        }
    }
    /// The calling thread has a turn.
    pub(super) fn take() {
        OWN.with(|own| {
            if let Some(count) = &*own.borrow() {
                let flag = crate::blocked::attached();
                if flag.is_some() {
                    *count.asleep() = flag;
                }
                count.turns.fetch_add(1, Ordering::SeqCst);
            }
        });
    }
    /// The calling thread is in a wait of the host until what is returned
    /// goes.
    pub(super) fn wait() -> Wait {
        let own = OWN.with(|own| own.borrow().clone());
        if let Some(own) = &own {
            own.waits.store(true, Ordering::SeqCst);
        }
        Wait(own)
    }
    /// A wait of [`wait`].
    #[must_use]
    pub(super) struct Wait(Option<Count>);
    impl Drop for Wait {
        fn drop(&mut self) {
            if let Some(own) = &self.0 {
                own.waits.store(false, Ordering::SeqCst);
            }
        }
    }
    impl Turns {
        fn threads(&self) -> MutexGuard<'_, Vec<(Count, bool)>> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }
        /// `task`, for a thread about to start, which counts from now on:
        /// before it first runs it has had no turn. The caller, which runs a
        /// guest thread too, counts until the last thread so started ends.
        pub(super) fn start(&self, task: Box<dyn FnOnce() + Send>) -> Box<dyn FnOnce() + Send> {
            let caller = OWN.with(|own| Arc::clone(own.borrow_mut().get_or_insert_default()));
            let count = Count::default();
            let mut threads = self.threads();
            if !threads.iter().any(|(other, _)| Arc::ptr_eq(other, &caller)) {
                threads.push((caller, false));
            }
            threads.push((Arc::clone(&count), true));
            drop(threads);
            let started = Started(self.clone(), count);
            Box::new(move || {
                OWN.with(|own| *own.borrow_mut() = Some(Arc::clone(&started.1)));
                task();
                drop(started);
            })
        }
        /// The turns the threads other than the caller have had.
        pub(super) fn others(&self) -> Vec<(Count, u64)> {
            let own = OWN.with(|own| own.borrow().clone());
            self.threads()
                .iter()
                .filter(|(count, _)| own.as_ref().is_none_or(|own| !Arc::ptr_eq(own, count)))
                .map(|(count, _)| (Arc::clone(count), count.turns.load(Ordering::SeqCst)))
                .collect()
        }
        /// Whether every thread other than the caller has had a turn since
        /// `before`, ended, or sleeps where it has none.
        pub(super) fn all_since(&self, before: &[(Count, u64)]) -> bool {
            self.others().iter().all(|(count, now)| {
                let was = before
                    .iter()
                    .find(|(other, _)| Arc::ptr_eq(other, count))
                    .map_or(0, |&(_, was)| was);
                *now != was || count.sleeps_elsewhere()
            })
        }
    }
}
/// Whether `cancel` is set within `nanos` of real time.
#[cfg(not(target_arch = "wasm32"))]
fn cancelled_within(cancel: &std::sync::atomic::AtomicBool, nanos: u64) -> bool {
    use std::time::{Duration, Instant};
    let end = Instant::now() + Duration::from_nanos(nanos);
    loop {
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            return true;
        }
        turns::take();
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
    /// The sets of its realtime clock: each [`Self::set_clock`] of it.
    sets: crate::RealtimeSets,
    #[cfg(not(target_arch = "wasm32"))]
    turns: turns::Turns,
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
            ClockId::Realtime => {
                s.realtime = value;
                self.sets
                    .note(s.monotonic, crate::offset_of(value, s.monotonic));
            }
        }
    }
    /// The times [`Host::arm_stop`] was asked to call a stop after, in
    /// nanoseconds; it arms none.
    pub fn stops_armed(&self) -> Vec<u64> {
        self.lock().stops.clone()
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
    /// Waits up to `nanos` of real time, in rounds of up to [`ROUND`] that
    /// `wait` waits, whose result says whether the wait ended early. A round
    /// goes on until every other guest thread has had a turn in it: the
    /// clock does not jump over one that would have woken the wait but that
    /// a loaded machine did not run, however long that is. It starts again
    /// while a request of [`RecordingHost::hold_jumps`] was made in it, or
    /// waits at its start or end. It says so once the time held reaches
    /// [`HELD`], and goes on as if nothing had held it.
    #[cfg(not(target_arch = "wasm32"))]
    fn grace(&self, nanos: u64, mut wait: impl FnMut(u64) -> bool) -> bool {
        let busy = self.lock().busy.clone();
        let counts = || busy.as_ref().map_or((0, 0), |busy| busy());
        let started = std::time::Instant::now();
        loop {
            let (before, waiting) = counts();
            let mut left = nanos;
            // What the last round took too long, which the next makes up for:
            // not the time a thread held it, after which each has its own.
            let mut over = 0;
            // A wait too short for a round goes by real time alone.
            while left >= ROUND {
                let turns = self.turns.others();
                let start = std::time::Instant::now();
                let length = ROUND - over;
                let mut nanos = length;
                loop {
                    if wait(nanos) {
                        return true;
                    }
                    nanos = STEP;
                    if self.turns.all_since(&turns) {
                        break;
                    }
                    if started.elapsed() >= HELD {
                        eprintln!(
                            "paludarium: the virtual clock was held for {HELD:?} of real time by \
                             a guest thread that had no turn, and then jumped"
                        );
                        return false;
                    }
                }
                let took = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
                over = took.saturating_sub(length);
                if over > ROUND / 2 {
                    over = 0;
                }
                left -= ROUND;
            }
            if wait(left) {
                return true;
            }
            let (after, waits) = counts();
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
    /// Gives the threads a CPU clock that the test moves, and that each
    /// reading moves on by `each` nanoseconds.
    pub fn step_cpu_time(&self, each: u64) -> std::sync::Arc<CpuSteps> {
        let steps = std::sync::Arc::new(CpuSteps {
            each,
            ..CpuSteps::default()
        });
        self.lock().cpu_steps = Some(std::sync::Arc::clone(&steps));
        steps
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
    /// Puts a regular file behind `stream`, as a shell's redirect does:
    /// standard input's bytes, or what was written so far, are its
    /// contents, and its position is where the stream is now.
    pub fn make_regular(&self, stream: StreamId) {
        let mut s = self.lock();
        s.regular[stream.index()] = true;
        s.output_pos = [s.stdout.len(), s.stderr.len()];
    }
    /// Puts `/dev/null` behind `stream`, whose position the host refuses to
    /// tell (`EIO`), as nothing should ask for it.
    pub fn make_null(&self, stream: StreamId) {
        self.lock().null[stream.index()] = true;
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
    fn streams_refuse_past_end(&self) -> bool {
        true
    }
    /// The thread counts among those a wait's grace gives a turn.
    #[cfg(not(target_arch = "wasm32"))]
    fn spawn_thread(
        &self,
        task: Box<dyn FnOnce() + Send>,
    ) -> Result<Box<dyn crate::ThreadHandle>, Errno> {
        crate::threads::spawn(self.turns.start(task))
    }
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

    /// The clocks are virtual: they jump over waits.
    fn clocks_are_real(&self) -> bool {
        false
    }
    fn clock(&self, clock: ClockId) -> Result<u64, Errno> {
        #[cfg(not(target_arch = "wasm32"))]
        turns::take();
        Ok(self.lock().now(clock))
    }
    /// Recorded ([`Self::stops_armed`]), not armed: runs end as their
    /// budgets say.
    fn arm_stop(
        &self,
        after: u64,
        _stop: std::sync::Arc<dyn Fn() + Send + Sync>,
    ) -> Option<Box<dyn crate::ArmedStop>> {
        self.lock().stops.push(after);
        None
    }
    /// Every set of the realtime clock ([`Self::set_clock`]) is one; the
    /// clocks start where they are first looked at.
    fn realtime_sets(&self) -> Option<&crate::RealtimeSets> {
        let s = self.lock();
        self.sets
            .start(s.monotonic, crate::offset_of(s.realtime, s.monotonic));
        Some(&self.sets)
    }
    fn thread_cpu_time(&self) -> Result<u64, Errno> {
        if let Some(steps) = &self.lock().cpu_steps {
            return Ok(steps.look());
        }
        // WebAssembly has no thread CPU time to measure.
        #[cfg(not(target_arch = "wasm32"))]
        if self.lock().cpu_time {
            return crate::clock::native_thread_cpu_time();
        }
        Err(Errno::ENOSYS)
    }
    fn thread_cpu_clock(&self) -> Option<std::sync::Arc<dyn crate::ThreadCpuClock>> {
        if let Some(steps) = &self.lock().cpu_steps {
            return Some(std::sync::Arc::new(Stepped(std::sync::Arc::clone(steps))));
        }
        #[cfg(not(target_arch = "wasm32"))]
        if self.lock().cpu_time {
            return crate::clock::native_thread_cpu_clock();
        }
        None
    }
    /// Gives other threads the wait's time, up to [`GRACE`], of real time
    /// to cancel it, and the guest threads turns in it
    /// ([`RecordingHost::grace`]), then reaches its deadline at once on the
    /// virtual clock.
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
        // Ends after `waiting`, which shows the thread asleep.
        #[cfg(not(target_arch = "wasm32"))]
        let _wait = turns::wait();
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
        if self.grace(remaining.min(GRACE), |nanos| {
            cancelled_within(cancel, nanos)
        }) {
            return Ok(WaitOutcome::Interrupted);
        }
        #[cfg(target_arch = "wasm32")]
        let _ = remaining;
        if let Some(steps) = &self.lock().cpu_steps {
            steps.advance(steps.waits.load(std::sync::atomic::Ordering::SeqCst));
        }
        self.jump(clock, deadline, cancel)
    }
    /// A bounded wait gives other threads [`GRACE`] of real time to change
    /// the token, then reaches its deadline at once on the virtual clock, as
    /// [`Host::wait_until`] does here; an unbounded one waits in real time,
    /// and looks twice a [`ROUND`] so that it has its turns.
    fn wait_on(
        &self,
        token: &crate::WaitToken,
        expected: u32,
        deadline: Option<(ClockId, u64)>,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<WaitOutcome, Errno> {
        // Ends after `waiting`, which shows the thread asleep.
        #[cfg(not(target_arch = "wasm32"))]
        let _wait = turns::wait();
        let mut waiting = crate::blocked::Waiting::new();
        let Some((clock, end)) = deadline else {
            #[cfg(target_arch = "wasm32")]
            return crate::threads::wait(self, token, expected, None, cancel);
            #[cfg(not(target_arch = "wasm32"))]
            {
                let mut slept = false;
                loop {
                    if token.value() != expected {
                        return Ok(WaitOutcome::Complete);
                    }
                    if cancel.load(std::sync::atomic::Ordering::SeqCst) {
                        return Ok(WaitOutcome::Interrupted);
                    }
                    turns::take();
                    waiting.sleep();
                    crate::switches::sleep(&mut slept);
                    token.sleep(expected, ROUND / 2);
                }
            }
        };
        if token.value() == expected && !cancel.load(std::sync::atomic::Ordering::SeqCst) {
            waiting.sleep();
            crate::switches::sleep(&mut false);
            #[cfg(not(target_arch = "wasm32"))]
            self.grace(GRACE, |nanos| {
                token.sleep(expected, nanos);
                let woken =
                    token.value() != expected || cancel.load(std::sync::atomic::Ordering::SeqCst);
                if !woken {
                    turns::take();
                }
                woken
            });
            #[cfg(target_arch = "wasm32")]
            token.sleep(expected, GRACE);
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
        #[cfg(not(target_arch = "wasm32"))]
        turns::take();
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
        // The kernel's watch of the standard streams, a thread of the host's
        // too, does nothing but look at them.
        #[cfg(not(target_arch = "wasm32"))]
        turns::take();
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

    /// `EINVAL` past the largest position of a regular file, as Linux gives.
    fn write_stdout(&self, buf: &[u8]) -> Result<usize, Errno> {
        let mut s = self.lock();
        if s.regular[1] && s.output_pos[0] as u64 + buf.len() as u64 > i64::MAX as u64 {
            return Err(Errno::EINVAL);
        }
        s.write_output(1, buf);
        Ok(buf.len())
    }

    fn write_stderr(&self, buf: &[u8]) -> Result<usize, Errno> {
        let mut s = self.lock();
        if s.regular[2] && s.output_pos[1] as u64 + buf.len() as u64 > i64::MAX as u64 {
            return Err(Errno::EINVAL);
        }
        s.write_output(2, buf);
        Ok(buf.len())
    }
    fn stream_stat(&self, stream: StreamId) -> Option<crate::FileStat> {
        let s = self.lock();
        let null = s.null[stream.index()];
        if !s.regular[stream.index()] && !null {
            return None;
        }
        let size = match stream {
            _ if null => 0,
            StreamId::Stdin => s.stdin.len(),
            StreamId::Stdout => s.stdout.len(),
            StreamId::Stderr => s.stderr.len(),
        };
        Some(crate::FileStat {
            inode: 0,
            size: size as u64,
            mode: if null { 0o020_666 } else { 0o100_644 },
            uid: 0,
            gid: 0,
            links: 1,
            mtime_ns: i128::from(s.realtime),
            rdev: 0,
            blocks: None,
            attributes: 0,
        })
    }
    fn stream_is_null(&self, stream: StreamId) -> bool {
        self.lock().null[stream.index()]
    }
    fn stream_seek(&self, stream: StreamId, offset: i64, whence: u32) -> Result<u64, Errno> {
        let mut s = self.lock();
        if s.null[stream.index()] {
            return Err(Errno::EIO);
        }
        if !s.regular[stream.index()] {
            return Err(Errno::ESPIPE);
        }
        let (position, size) = match stream {
            StreamId::Stdin => (s.stdin_pos, s.stdin.len()),
            StreamId::Stdout => (s.output_pos[0], s.stdout.len()),
            StreamId::Stderr => (s.output_pos[1], s.stderr.len()),
        };
        let base = match whence {
            0 => 0,
            1 => position as i64,
            2 => size as i64,
            _ => return Err(Errno::EINVAL),
        };
        let to = base
            .checked_add(offset)
            .filter(|to| *to >= 0)
            .ok_or(Errno::EINVAL)?;
        let to = usize::try_from(to).map_err(|_| Errno::EINVAL)?;
        match stream {
            StreamId::Stdin => s.stdin_pos = to,
            StreamId::Stdout => s.output_pos[0] = to,
            StreamId::Stderr => s.output_pos[1] = to,
        }
        Ok(to as u64)
    }
    fn stream_read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let s = self.lock();
        if !s.regular[0] {
            return Err(Errno::ESPIPE);
        }
        let start = usize::try_from(offset).map_or(s.stdin.len(), |o| o.min(s.stdin.len()));
        let n = buf.len().min(s.stdin.len() - start);
        buf[..n].copy_from_slice(&s.stdin[start..start + n]);
        Ok(n)
    }
    fn stream_write_at(&self, channel: u32, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        let mut s = self.lock();
        let index = channel as usize;
        if !matches!(channel, 1 | 2) || !s.regular[index] {
            return Err(Errno::ESPIPE);
        }
        let at = usize::try_from(offset).map_err(|_| Errno::EINVAL)?;
        let out = if channel == 1 {
            &mut s.stdout
        } else {
            &mut s.stderr
        };
        put_at(out, at, buf);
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
        memory: Option<std::sync::Arc<dyn crate::net::Memory>>,
    ) -> Result<std::sync::Arc<crate::net::Stream>, Errno> {
        #[cfg(not(target_arch = "wasm32"))]
        if self.lock().network {
            return crate::native_net::connect(address, memory);
        }
        let _ = (address, memory);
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

    /// A wait does not jump while a guest thread has had no turn, however
    /// long the machine does not run it: here one that has not started to
    /// run, has run and then stalls, or was woken from a wait and stalls.
    /// Each then cancels the wait, which must not have jumped.
    #[test]
    fn a_wait_is_held_while_another_guest_thread_stalls() {
        const STALL: Duration = Duration::from_nanos(GRACE * 20);
        for waits_first in [None, Some(false), Some(true)] {
            let host = Arc::new(RecordingHost::new());
            let cancel = Arc::new(AtomicBool::new(false));
            let token = Arc::new(crate::WaitToken::default());
            let (ready, started) = std::sync::mpsc::channel();
            let thread = {
                let (host, cancel, token) = (host.clone(), cancel.clone(), token.clone());
                let own = host.clone();
                host.spawn_thread(Box::new(move || {
                    if let Some(waits) = waits_first {
                        own.clock(ClockId::Monotonic).unwrap();
                        ready.send(()).unwrap();
                        if waits {
                            own.wait_on(&token, 0, None, &AtomicBool::new(false))
                                .unwrap();
                        }
                    }
                    std::thread::sleep(STALL);
                    cancel.store(true, Ordering::SeqCst);
                }))
                .unwrap()
            };
            if waits_first.is_some() {
                started.recv().unwrap();
            }
            token.notify();
            assert_eq!(
                host.wait_until(ClockId::Monotonic, 10_101_000_000_000, &cancel),
                Ok(WaitOutcome::Interrupted),
                "{waits_first:?}"
            );
            assert_eq!(host.clock(ClockId::Monotonic), Ok(0));
            thread.join().unwrap();
        }
    }

    /// What a guest thread does as the clock is to jump over it.
    #[derive(Clone, Copy, Debug)]
    enum Does {
        /// It waits in the host, unwoken.
        Wait,
        /// It runs on without a wait.
        Spin,
        /// It sleeps until it gets a lock.
        Lock,
        /// It has ended.
        Nothing,
    }

    /// A guest thread that spins, or waits unwoken, has its turns, and one
    /// that sleeps for a lock or has ended needs none: the clock jumps over
    /// each.
    #[test]
    fn a_wait_jumps_over_guest_threads_that_run_wait_or_ended() {
        for does in [Does::Wait, Does::Spin, Does::Lock, Does::Nothing] {
            let host = Arc::new(RecordingHost::new());
            let end = Arc::new(AtomicBool::new(false));
            let lock = Arc::new(Mutex::new(()));
            let held = lock.lock().unwrap();
            let asleep = Arc::<crate::blocked::Flag>::default();
            let thread = {
                let (own, end, lock) = (host.clone(), end.clone(), lock.clone());
                let asleep = asleep.clone();
                host.spawn_thread(Box::new(move || match does {
                    Does::Wait => {
                        own.wait_on(&crate::WaitToken::default(), 0, None, &end)
                            .unwrap();
                    }
                    Does::Spin => {
                        while !end.load(Ordering::SeqCst) {
                            own.clock(ClockId::Monotonic).unwrap();
                        }
                    }
                    Does::Lock => {
                        let _attached = crate::blocked::attach(&asleep);
                        own.clock(ClockId::Monotonic).unwrap();
                        let mut waiting = crate::blocked::Waiting::new();
                        waiting.sleep();
                        drop(lock.lock().unwrap());
                    }
                    Does::Nothing => {}
                }))
                .unwrap()
            };
            let start = Instant::now();
            assert_eq!(
                host.wait_until(ClockId::Monotonic, 1_000_000_000, &AtomicBool::new(false)),
                Ok(WaitOutcome::Complete)
            );
            assert!(start.elapsed() < HELD, "{does:?}: {:?}", start.elapsed());
            end.store(true, Ordering::SeqCst);
            drop(held);
            thread.join().unwrap();
        }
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
