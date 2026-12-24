//! A thread's CPU time as other threads look at it ([`Usage::sample`]).

use crate::{CpuClock, ThreadGroup, ThreadState, Usage, account_cpu, proc::CpuTimes};
use paludarium_host::{ClockId::Monotonic, ThreadCpuClock, testing::RecordingHost};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering::SeqCst},
};

const MS: u64 = 1_000_000;

/// A clock the test sets, which fails at `u64::MAX`, as one of a thread
/// that ended does.
#[derive(Clone, Default)]
struct Stepped(Arc<AtomicU64>);
impl ThreadCpuClock for Stepped {
    fn read(&self) -> Option<u64> {
        Some(self.0.load(SeqCst)).filter(|&now| now != u64::MAX)
    }
}

/// Thread 5, which has the clock `clock` and another host thread runs, and
/// the host whose clock its own accounts read.
struct Fixture {
    host: RecordingHost,
    group: ThreadGroup,
    state: ThreadState,
    clock: Stepped,
}
impl Fixture {
    fn new() -> Self {
        let mut f = Self {
            host: RecordingHost::default(),
            group: ThreadGroup::default(),
            state: ThreadState::default(),
            clock: Stepped::default(),
        };
        f.host.set_clock(Monotonic, 1_000);
        f.clock.0.store(1_000, SeqCst);
        f.account();
        let owner = std::thread::spawn(paludarium_host::thread_number);
        *f.used().clock.lock().unwrap() = Some(CpuClock {
            clock: Arc::new(f.clock.clone()),
            base: 1_000,
            owner: owner.join().unwrap(),
            host: Arc::new(RecordingHost::default()),
        });
        f
    }
    fn used(&self) -> Arc<Usage> {
        Arc::clone(&self.state.cpu.used)
    }
    /// The thread's own account of its time.
    fn account(&mut self) -> u64 {
        account_cpu(&self.host, &self.group, &mut self.state, 5)
    }
    /// Both show `ns` since the thread's start.
    fn at(&self, ns: u64) {
        self.host.set_clock(Monotonic, 1_000 + ns);
        self.clock.0.store(1_000 + ns, SeqCst);
    }
    fn times(&self) -> Vec<u64> {
        let mut times = CpuTimes::default();
        self.group.add_cpu_times(&mut times);
        times.per_cpu
    }
}

#[test]
fn a_thread_that_makes_no_system_call_has_its_time_seen() {
    let f = Fixture::new();
    f.at(30 * MS);
    // What looks at every system call sees the last account.
    assert_eq!(f.used().cpu_time(), 0);
    assert_eq!(f.group.process_cpu(), 30 * MS);
    f.at(50 * MS);
    assert_eq!(f.group.last_thread_cpu(5), Some(50 * MS));
    f.at(60 * MS);
    assert_eq!(f.times(), [60 * MS]);
}

#[test]
fn a_thread_s_time_never_goes_back_and_counts_once() {
    let mut f = Fixture::new();
    // Another thread's look is ahead of the thread's own by what the two
    // round.
    f.clock.0.store(1_000 + 10 * MS + 700, SeqCst);
    assert_eq!(f.group.process_cpu(), 10 * MS + 700);
    f.host.set_clock(Monotonic, 1_000 + 10 * MS);
    assert_eq!(f.account(), 10 * MS + 700);
    f.clock.0.store(1_000 + 10 * MS + 200, SeqCst);
    assert_eq!(f.group.process_cpu(), 10 * MS + 700);
    f.at(20 * MS);
    assert_eq!(f.account(), 20 * MS);
    assert_eq!(f.group.process_cpu(), 20 * MS);
    assert_eq!(f.times(), [20 * MS]);
    // Looks and accounts from several threads at once add up to its time.
    let used = f.used();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..1000 {
                    let before = used.cpu_time();
                    f.clock.0.fetch_add(MS, SeqCst);
                    used.sample();
                    assert!(used.cpu_time() >= before + MS);
                }
            });
        }
    });
    assert_eq!(f.group.process_cpu(), 4020 * MS);
    assert_eq!(f.times(), [4020 * MS]);
}

#[test]
fn a_thread_another_moves_runs_on_the_new_cpu_at_once() {
    let mut f = Fixture::new();
    f.at(50 * MS);
    f.group.set_affinity(5, vec![0b100]);
    f.at(80 * MS);
    assert_eq!(f.times(), [50 * MS, 0, 30 * MS]);
    assert_eq!(f.used().time_on(0), (80 * MS, 50 * MS));
    assert_eq!(f.account(), 80 * MS);
    assert_eq!(f.used().migrations.load(SeqCst), 1);
    f.at(100 * MS);
    f.account();
    assert_eq!(f.times(), [50 * MS, 0, 50 * MS]);
}

#[test]
fn a_thread_that_ended_keeps_its_last_time() {
    let f = Fixture::new();
    f.at(70 * MS);
    f.used().retire();
    assert_eq!(f.group.process_cpu(), 70 * MS);
    // Its clock is not looked at any more, whatever it would show.
    assert_eq!(Arc::strong_count(&f.clock.0), 1);
    f.at(90 * MS);
    assert_eq!(f.group.process_cpu(), 70 * MS);
    f.used().retire();
    assert_eq!(f.group.last_thread_cpu(5), Some(70 * MS));
}

#[test]
fn a_clock_that_fails_leaves_the_last_time() {
    let f = Fixture::new();
    f.at(10 * MS);
    assert_eq!(f.group.process_cpu(), 10 * MS);
    f.clock.0.store(u64::MAX, SeqCst);
    assert_eq!(f.group.process_cpu(), 10 * MS);
    f.used().retire();
    assert_eq!(f.group.process_cpu(), 10 * MS);
}

/// What a thread ran before its first account is its first CPU's.
#[test]
fn time_before_the_first_account_counts_to_the_first_cpu() {
    let used = Usage::default();
    used.ran(30 * MS);
    let (mut times, mut system) = (Vec::new(), Vec::new());
    used.add_times(&mut times, &mut system);
    assert!(times.is_empty());
    used.time().arrive(1);
    used.ran(40 * MS);
    used.add_times(&mut times, &mut system);
    assert_eq!(times, [0, 40 * MS]);
    assert!(system.is_empty());
}

/// The clock of a thread where the host measures CPU time only as wall
/// time, and the one the host has.
#[test]
fn a_thread_s_clock_starts_with_it_and_ends_with_it() {
    for cpu_time in [false, true] {
        let host = Arc::new(RecordingHost::default());
        if cpu_time {
            host.measure_cpu_time();
        }
        host.set_clock(Monotonic, 5 * MS);
        let kernel = crate::Kernel::new(Arc::clone(&host) as _);
        let mut thread = crate::Thread::new(1, paludarium_cpu::CpuState::default());
        let clock = kernel.start_thread(&mut thread);
        let used = Arc::clone(&thread.state.cpu.used);
        // Its own looks tell of no other thread's reading.
        assert!(!used.sample());
        assert!(used.clock.lock().unwrap().is_some());
        if !cpu_time {
            host.set_clock(Monotonic, 8 * MS);
            std::thread::scope(|s| assert!(s.spawn(|| used.sample()).join().unwrap()));
            assert_eq!(used.cpu_time(), 3 * MS);
            // Asleep in a wait, its time stands still for the others.
            kernel.inbox.blocked_flag().store(true, SeqCst);
            host.set_clock(Monotonic, 20 * MS);
            std::thread::scope(|s| assert!(!s.spawn(|| used.sample()).join().unwrap()));
            assert_eq!(used.cpu_time(), 3 * MS);
            kernel.inbox.blocked_flag().store(false, SeqCst);
            std::thread::scope(|s| assert!(s.spawn(|| used.sample()).join().unwrap()));
            assert_eq!(used.cpu_time(), 15 * MS);
        }
        drop(clock);
        assert!(used.clock.lock().unwrap().is_none());
        assert!(std::thread::scope(|s| !s
            .spawn(|| used.sample())
            .join()
            .unwrap()));
    }
}

impl Fixture {
    /// A system call from `from` to `to` ms since the thread's start, its
    /// account taken at its entry.
    fn call(&mut self, from: u64, to: u64) {
        self.at(from * MS);
        self.account();
        self.state.cpu.enter_call(&self.host);
        self.at(to * MS);
        self.state.cpu.leave_call(&self.host);
    }
}

/// The time a timed system call takes, by the monotonic clock, is system
/// time, and the rest user time; the next calls are taken to take as long.
#[test]
fn a_system_call_s_time_is_system_time() {
    let mut f = Fixture::new();
    f.call(2, 5);
    f.at(10 * MS);
    f.account();
    let times = f.used().times();
    assert_eq!(
        (times.total, times.system, times.user()),
        (10 * MS, 3 * MS, 7 * MS)
    );
    // An untimed call counts the timed one's 3 ms, whatever it took.
    f.call(12, 13);
    f.at(20 * MS);
    f.account();
    let times = f.used().times();
    assert_eq!((times.total, times.system), (20 * MS, 6 * MS));
    assert_eq!(f.group.process_times(), times);
}

/// One call in [`crate::TIMED_CALLS`] is timed, and what it took moves the
/// estimate of the others a quarter of the way.
#[test]
fn one_call_in_sixteen_is_timed() {
    let mut f = Fixture::new();
    f.call(0, 4);
    let mut at = 10;
    for _ in 1..crate::TIMED_CALLS {
        f.call(at, at + 1);
        at += 10;
    }
    // Untimed: 15 calls of 4 ms each, the first's 4 ms too.
    f.at(at * MS);
    f.account();
    assert_eq!(f.used().times().system, 16 * 4 * MS);
    // The 17th is timed again: 8 ms, so the estimate is 5 ms.
    f.call(at, at + 8);
    f.call(at + 20, at + 21);
    f.at((at + 30) * MS);
    f.account();
    assert_eq!(f.used().times().system, (64 + 8 + 5) * MS);
}

/// An account in a timed call takes its time so far, and the rest of it
/// counts at the next.
#[test]
fn an_account_in_a_call_takes_its_time_so_far() {
    let mut f = Fixture::new();
    f.at(2 * MS);
    f.account();
    f.state.cpu.enter_call(&f.host);
    f.at(4 * MS);
    f.account();
    assert_eq!(f.used().times().system, 2 * MS);
    f.at(5 * MS);
    f.state.cpu.leave_call(&f.host);
    f.at(9 * MS);
    f.account();
    assert_eq!(f.used().times().system, 3 * MS);
}

/// A call's system time is no more than the CPU time the thread's account
/// adds, so that the user time another thread has seen never goes back.
#[test]
fn system_time_is_no_more_than_the_cpu_time_an_account_adds() {
    let mut f = Fixture::new();
    f.account();
    f.state.cpu.enter_call(&f.host);
    f.at(6 * MS);
    // Another thread brings its time up to now meanwhile: the call's time
    // so far is system time, and the rest of it once it ends.
    assert!(f.used().sample());
    let times = f.used().times();
    assert_eq!((times.system, times.user()), (6 * MS, 0));
    f.at(7 * MS);
    f.state.cpu.leave_call(&f.host);
    f.at(8 * MS);
    f.account();
    let times = f.used().times();
    assert_eq!((times.system, times.user()), (7 * MS, MS));
    // An untimed call is taken to take the timed one's 7 ms, but the thread
    // ran 2 ms: that is all it adds, and what is left over is dropped.
    f.state.cpu.enter_call(&f.host);
    f.at(10 * MS);
    f.state.cpu.leave_call(&f.host);
    f.account();
    let times = f.used().times();
    assert_eq!((times.system, times.user()), (9 * MS, MS));
    f.at(20 * MS);
    f.account();
    let times = f.used().times();
    assert_eq!((times.system, times.user()), (9 * MS, 11 * MS));
}

/// `/proc/stat` takes each CPU's system time from the threads.
#[test]
fn system_time_counts_to_the_cpu_the_thread_is_on() {
    let mut f = Fixture::new();
    f.used().time().arrive(1);
    f.state.cpu.enter_call(&f.host);
    f.at(4 * MS);
    f.state.cpu.leave_call(&f.host);
    f.account();
    let mut times = CpuTimes::default();
    f.group.add_cpu_times(&mut times);
    assert_eq!(times.system.get(1), Some(&(4 * MS)));
    assert_eq!(times.per_cpu.iter().sum::<u64>(), 4 * MS);
}

/// Where the host measures the thread's CPU time, a timed call is timed by
/// that clock: a call that waits 50 ms on the monotonic clock, using next
/// to no CPU time, adds next to none of the 5 ms of CPU time the thread
/// runs after it as system time, as Linux counts a task's system time
/// only as it runs in the kernel.
#[test]
fn a_call_is_timed_by_the_thread_s_cpu_clock_where_the_host_has_one() {
    use paludarium_host::Host;
    let mut f = Fixture::new();
    f.host.measure_cpu_time();
    let start = account_cpu(&f.host, &f.group, &mut f.state, 5);
    f.state.cpu.enter_call(&f.host);
    f.host.set_clock(Monotonic, 50 * MS);
    f.state.cpu.leave_call(&f.host);
    let cpu = || f.host.thread_cpu_time().unwrap();
    let ran_from = cpu();
    while cpu() < ran_from + 5 * MS {
        std::hint::black_box(0);
    }
    let used = account_cpu(&f.host, &f.group, &mut f.state, 5);
    let times = f.used().times();
    assert!(used.saturating_sub(start) >= 5 * MS, "{times:?}");
    assert!(times.system < MS, "{times:?}");
}

const DATA: u64 = 0x60_0000;
const GETPPID: u64 = 110;

/// Thread 1, started on this host thread, whose CPU clock the test moves.
struct Run {
    host: Arc<RecordingHost>,
    cpu: Arc<paludarium_host::testing::CpuSteps>,
    kernel: crate::Kernel,
    thread: crate::Thread,
    mem: paludarium_mmu::AddressSpace,
    clock: Option<crate::ThreadClock>,
    /// What the clock showed as the thread started.
    base: u64,
}
impl Run {
    /// One whose clock each reading moves on by `each` ns.
    fn new(each: u64) -> Self {
        let _ = paludarium_host::switches::take();
        let host = Arc::new(RecordingHost::default());
        let cpu = host.step_cpu_time(each);
        cpu.advance(MS);
        host.set_clock(Monotonic, 5 * MS);
        let kernel = crate::Kernel::new(Arc::clone(&host) as _);
        let mut thread = crate::Thread::new(1, paludarium_cpu::CpuState::default());
        thread.state.pid = 1;
        let mut mem = paludarium_mmu::AddressSpace::new();
        mem.map(
            Some(paludarium_types::GuestAddr(DATA)),
            0x2000,
            paludarium_mmu::Prot::READ_WRITE,
            paludarium_mmu::MappingKind::Anonymous,
        )
        .unwrap();
        let base = cpu.now();
        let clock = Some(kernel.start_thread(&mut thread));
        Self {
            host,
            cpu,
            kernel,
            thread,
            mem,
            clock,
            base,
        }
    }
    fn call(&mut self, number: u64, args: &[u64]) -> i64 {
        use paludarium_cpu::reg;
        self.thread.cpu.gpr[reg::RAX] = number;
        let regs = [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8, reg::R9];
        for (r, v) in regs.iter().zip(args) {
            self.thread.cpu.gpr[*r] = *v;
        }
        let reason = paludarium_types::ExitReason::Syscall {
            rip: paludarium_types::GuestAddr(0x1000),
        };
        let next = self.kernel.handle(&mut self.thread, &self.mem, reason);
        assert_eq!(next, crate::Next::Resume);
        self.thread.cpu.gpr[reg::RAX] as i64
    }
    fn long(&self, at: u64) -> u64 {
        self.mem.read_u64(paludarium_types::GuestAddr(at)).unwrap()
    }
    fn put(&self, at: u64, value: u64) {
        self.mem
            .write_u64(paludarium_types::GuestAddr(at), value)
            .unwrap();
    }
    /// The two words at `at`, seconds and `unit` ns, in ns.
    fn time(&self, at: u64, unit: u64) -> u64 {
        self.long(at) * 1_000_000_000 + self.long(at + 8) * unit
    }
    fn used(&self) -> Arc<Usage> {
        Arc::clone(&self.thread.state.cpu.used)
    }
    /// Another thread looks at this one's time.
    fn looked_at(&self) -> crate::CpuTime {
        let group = Arc::clone(&self.kernel.group);
        std::thread::scope(|s| s.spawn(|| group.process_times()).join().unwrap())
    }
}

/// A call that asks for no CPU time reads the clock only if it is timed: at
/// its entry and at its end.
#[test]
fn only_the_timed_calls_read_the_cpu_clock() {
    let mut r = Run::new(0);
    r.call(GETPPID, &[]);
    for (number, args) in [(GETPPID, vec![]), (228, vec![1, DATA])] {
        let before = r.cpu.reads();
        for _ in 0..10 * crate::TIMED_CALLS {
            assert!(r.call(number, &args) >= 0);
        }
        assert_eq!(r.cpu.reads() - before, 20, "call {number}");
    }
}

/// Each call that asks for the thread's CPU time gets it as of that call,
/// timed or not.
#[test]
fn whoever_asks_for_the_cpu_time_gets_it_as_of_now() {
    let mut r = Run::new(0);
    for i in 0..3 * crate::TIMED_CALLS {
        r.cpu.advance(3 * MS);
        let now = r.cpu.now() - r.base;
        // CLOCK_PROCESS_CPUTIME_ID and CLOCK_THREAD_CPUTIME_ID.
        for clock in [2, 3] {
            assert_eq!(r.call(228, &[clock, DATA]), 0);
            assert_eq!(r.time(DATA, 1), now, "clock {clock}, call {i}");
        }
        r.cpu.advance(2 * MS);
        let now = r.cpu.now() - r.base;
        for who in [0, 1] {
            assert_eq!(r.call(98, &[who, DATA]), 0);
            let sum = r.time(DATA, 1000) + r.time(DATA + 16, 1000);
            assert_eq!(sum, now, "getrusage {who}, call {i}");
        }
        r.cpu.advance(5 * MS);
        let now = r.cpu.now() - r.base;
        // times() counts in ticks of 10 ms, user and system time each.
        r.call(100, &[DATA]);
        assert_eq!(r.long(DATA) + r.long(DATA + 8), now / (10 * MS), "call {i}");
        assert_eq!(r.looked_at().total, now);
    }
}

/// A thread that ends after a few calls, which no account has counted yet,
/// has their time as system time, for its parent's `cutime` too.
#[test]
fn the_calls_before_a_thread_s_end_are_system_time() {
    let mut r = Run::new(MS);
    for _ in 0..5 {
        r.call(GETPPID, &[]);
        r.cpu.advance(3 * MS);
    }
    let used = r.used();
    drop(r.clock.take());
    // The first is timed and took 1 ms, as the four others are taken to.
    assert_eq!(used.times().system, 5 * MS);
}

/// Another thread that looks at a thread's time again and again leaves its
/// calls' time system time.
#[test]
fn looks_from_another_thread_leave_the_system_time() {
    let mut r = Run::new(MS);
    for _ in 0..4 * crate::TIMED_CALLS {
        r.call(GETPPID, &[]);
        r.cpu.advance(3 * MS);
        r.looked_at();
    }
    let times = r.looked_at();
    assert_eq!(times.system, 4 * crate::TIMED_CALLS * MS);
    assert!(times.user() >= 3 * times.system, "{times:?}");
}

/// Where the wall time stands in for the CPU time, a thread that computes
/// and then sleeps in a call has shown what it ran, as its clock tells
/// nothing meanwhile: every call reads it.
#[test]
fn a_sleeper_with_no_cpu_clock_has_shown_what_it_ran() {
    let host = Arc::new(RecordingHost::default());
    host.set_clock(Monotonic, 5 * MS);
    let mut r = Run::new(0);
    r.kernel = crate::Kernel::new(Arc::clone(&host) as _);
    r.thread = crate::Thread::new(1, paludarium_cpu::CpuState::default());
    r.clock = Some(r.kernel.start_thread(&mut r.thread));
    r.call(GETPPID, &[]);
    host.set_clock(Monotonic, 45 * MS);
    r.call(GETPPID, &[]);
    r.kernel.inbox.blocked_flag().store(true, SeqCst);
    host.set_clock(Monotonic, 95 * MS);
    assert_eq!(r.looked_at().total, 40 * MS);
    r.kernel.inbox.blocked_flag().store(false, SeqCst);
}

/// A thread in a call that has not read its clock ran up to it, so the
/// signal of a wall-clock timer that expires as it waits is its own
/// (`posix_timer_fn` sends to the task the interrupt finds); it has not run
/// when it looks again in the same wait.
#[test]
fn a_call_that_reads_no_clock_shows_the_thread_ran() {
    let mut r = Run::new(0);
    r.call(GETPPID, &[]);
    for _ in 0..3 {
        r.thread.state.cpu.ran_since_look();
        r.cpu.advance(MS);
        let reads = r.cpu.reads();
        assert!(!r.thread.state.cpu.due(&r.kernel.group, None));
        r.thread.state.cpu.enter_call(&*r.host);
        assert_eq!(r.cpu.reads(), reads);
        assert!(r.thread.state.cpu.ran_since_look());
        assert!(!r.thread.state.cpu.ran_since_look());
    }
}

/// `ITIMER_PROF` and `RLIMIT_CPU` run out at the first call or checkpoint
/// after the CPU time they count, whichever of the calls it is.
#[test]
fn the_cpu_time_timers_run_out_at_once_in_every_call() {
    for skew in 0..crate::TIMED_CALLS {
        let mut r = Run::new(0);
        for _ in 0..skew {
            r.call(GETPPID, &[]);
        }
        // SIGPROF (27) and SIGXCPU (24) blocked.
        r.put(DATA, 1 << 26 | 1 << 23);
        assert_eq!(r.call(14, &[0, DATA, 0, 8]), 0);
        for (at, value) in [(0, 0), (8, 0), (16, 0), (24, 30_000)] {
            r.put(DATA + at, value);
        }
        assert_eq!(r.call(38, &[2, DATA, 0]), 0);
        r.put(DATA, 1);
        r.put(DATA + 8, 100);
        assert_eq!(r.call(160, &[0, DATA]), 0);
        let pending = |r: &mut Run| {
            assert_eq!(r.call(127, &[DATA, 8]), 0);
            r.long(DATA)
        };
        r.cpu.advance(29 * MS);
        assert_eq!(pending(&mut r), 0, "{skew} calls before");
        r.cpu.advance(12 * MS);
        r.call(GETPPID, &[]);
        assert_eq!(pending(&mut r), 1 << 26, "{skew} calls before");
        r.cpu.advance(1_000 * MS);
        r.call(GETPPID, &[]);
        assert_eq!(pending(&mut r), 1 << 26 | 1 << 23, "{skew} calls before");
    }
}

/// An `ITIMER_PROF` that ran out in the code before a call that sleeps ends
/// the sleep at once, whichever of the calls it is: no CPU time passes in
/// the sleep to find it by.
#[test]
fn a_cpu_time_timer_that_ran_out_ends_the_next_sleep() {
    use paludarium_host::Host;
    for skew in 0..crate::TIMED_CALLS {
        let mut r = Run::new(0);
        for _ in 0..skew {
            r.call(GETPPID, &[]);
        }
        for (at, value) in [(0, 0), (8, 0), (16, 0), (24, 30_000)] {
            r.put(DATA + at, value);
        }
        assert_eq!(r.call(38, &[2, DATA, 0]), 0);
        r.cpu.advance(40 * MS);
        // poll for 10 s; SIGPROF then ends the process.
        r.thread.cpu.gpr[paludarium_cpu::reg::RAX] = 7;
        r.thread.cpu.gpr[paludarium_cpu::reg::RDI] = 0;
        r.thread.cpu.gpr[paludarium_cpu::reg::RSI] = 0;
        r.thread.cpu.gpr[paludarium_cpu::reg::RDX] = 10_000;
        let reason = paludarium_types::ExitReason::Syscall {
            rip: paludarium_types::GuestAddr(0x1000),
        };
        let next = r.kernel.handle(&mut r.thread, &r.mem, reason);
        assert!(matches!(next, crate::Next::Exit(_)), "{next:?}");
        let slept = r.host.clock(Monotonic).unwrap() - 5 * MS;
        assert!(slept < 1_000 * MS, "{skew} calls before: {slept} ns");
    }
}

impl Run {
    /// Opens software event `config` with the period, the `read_format` and
    /// the flags given, for the thread and the CPU `who`.
    fn event(&mut self, config: u64, attr: [u64; 3], who: [u64; 2], leader: u64) -> u64 {
        let at = DATA + 0x100;
        let words = [1 | 112 << 32, config, attr[0], 0, attr[1], attr[2]];
        for i in 0..14 {
            self.put(at + i * 8, words.get(i as usize).copied().unwrap_or(0));
        }
        let fd = self.call(298, &[at, who[0], who[1], leader, 0]);
        u64::try_from(fd).unwrap()
    }
}

/// The events of a group that are enabled and read in one call count the
/// same CPU time, though each reading of the clock moves it on.
#[test]
fn the_events_of_a_group_see_one_time() {
    const GROUP: u64 = 8;
    let mut r = Run::new(1_000);
    let me = [0, u64::MAX];
    let leader = r.event(1, [0, GROUP, 1], me, u64::MAX);
    let other = r.event(1, [0, GROUP, 1], me, leader);
    for round in 0..crate::TIMED_CALLS {
        // PERF_EVENT_IOC_ENABLE and _DISABLE, PERF_IOC_FLAG_GROUP.
        assert_eq!(r.call(16, &[leader, 0x2400, 1]), 0);
        r.cpu.advance(7 * MS);
        for _ in 0..round {
            r.call(GETPPID, &[]);
        }
        assert_eq!(r.call(0, &[leader, DATA, 24]), 24);
        let read = [r.long(DATA), r.long(DATA + 8), r.long(DATA + 16)];
        assert_eq!((read[0], read[1]), (2, read[2]), "round {round}");
        assert!(read[1] >= 7 * MS * (round + 1), "round {round}: {read:?}");
        assert_eq!(r.call(16, &[leader, 0x2401, 1]), 0);
    }
    assert_eq!(r.call(3, &[other]), 0);
}

/// What a call read of the clock is not what the next one shows: the thread
/// ran guest code in between.
#[test]
fn a_reading_in_a_call_does_not_stand_for_the_next_call() {
    let mut r = Run::new(0);
    let opened = r.cpu.now();
    // The task clock, which counts from its opening.
    let event = r.event(1, [0, 0, 0], [0, u64::MAX], u64::MAX);
    for i in 0..2 * crate::TIMED_CALLS + 1 {
        // getrusage, and clock_gettime of CLOCK_THREAD_CPUTIME_ID.
        for (number, args) in [(98, [0, DATA]), (228, [3, DATA])] {
            assert_eq!(r.call(number, &args), 0);
            r.cpu.advance(3 * MS);
            assert_eq!(r.call(0, &[event, DATA, 8]), 8);
            assert_eq!(r.long(DATA), r.cpu.now() - opened, "{number}, call {i}");
        }
        r.call(GETPPID, &[]);
    }
}

/// A sampling clock of a CPU takes no sample of what a thread ran there
/// before it was enabled, in the call that opened it or before.
#[test]
fn a_cpu_s_sampling_clock_leaves_out_the_time_before_it() {
    let mut r = Run::new(0);
    r.call(GETPPID, &[]);
    r.cpu.advance(100 * MS);
    // Opened enabled, it starts in a call that has not counted this.
    let fd = r.event(0, [10 * MS, 0, 0], [u64::MAX, 0], u64::MAX);
    let page = r.call(9, &[0, 3 * 4096, 3, 1, fd, 0]);
    let head = u64::try_from(page).unwrap() + 1024;
    // The CPU is idle, then the thread runs on it.
    r.host.set_clock(Monotonic, 55 * MS);
    r.call(GETPPID, &[]);
    assert_eq!(r.long(head), 0);
    r.cpu.advance(30 * MS);
    r.host.set_clock(Monotonic, 85 * MS);
    r.call(GETPPID, &[]);
    assert_ne!(r.long(head), 0);
}
