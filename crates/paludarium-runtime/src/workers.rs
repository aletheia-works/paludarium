//! Each real Host worker owns CPU/decoder/thread context and shares only process resources.
use paludarium_cpu::breakpoints::run_watched;
use paludarium_cpu::compile::{Compiler, run_compiled_until};
use paludarium_cpu::{
    DecodeCache, flag, reg, run_cached_until, run_cached_with_counted_hook_until, step_traced,
};
use paludarium_host::{ArmedStop, ClockId, Host, ThreadHandle};
use paludarium_jit::CodeCache;
use paludarium_kernel::{Kernel, Next, Processes, SignalInbox, Thread, ThreadGroup};
use paludarium_mmu::AddressSpace;
use paludarium_types::{Error, ErrorKind, ExitReason, ExitStatus, signal};
use std::sync::{
    Arc, Mutex, PoisonError,
    atomic::{AtomicBool, Ordering},
};

/// The stop armed for the next timer of a thread's process, kept from one run
/// to the next: arming one for each run would cost each system call.
#[derive(Default)]
struct TimerStop(Option<(u64, Arc<AtomicBool>, Box<dyn ArmedStop>)>);
impl TimerStop {
    /// Sees to it that the thread's run ends by its process's next timer, at
    /// `at` ([`Kernel::run_timer`]), by calling what `kicker` gives. A stop
    /// armed for an earlier time stays, as after the timer was set again or
    /// taken back: at most one run ends early for it, which costs less than
    /// taking it back at each call that sets a timer, and the next look arms
    /// the one still due.
    fn follow(
        &mut self,
        host: &dyn Host,
        at: Option<u64>,
        kicker: impl FnOnce() -> Arc<dyn Fn() + Send + Sync>,
    ) {
        let Some(at) = at else {
            return;
        };
        if let Some((armed, called, _)) = &self.0
            && *armed <= at
            && !called.load(Ordering::SeqCst)
        {
            return;
        }
        let called = Arc::new(AtomicBool::new(false));
        let kick = kicker();
        let stop = {
            let called = Arc::clone(&called);
            Arc::new(move || {
                called.store(true, Ordering::SeqCst);
                kick();
            })
        };
        // From now, not from the checkpoint that saw the timer: the thread
        // may have waited since, for its tracer or for a CPU of its rseq.
        let now = host.clock(ClockId::Monotonic).unwrap_or(0);
        self.0 = host
            .arm_stop(at.saturating_sub(now), stop)
            .map(|stop| (at, called, stop));
    }
}

pub(crate) struct Execution {
    host: Arc<dyn Host>,
    group: Arc<ThreadGroup>,
    processes: Arc<Processes>,
    kill: Arc<AtomicBool>,
    inbox: Arc<SignalInbox>,
    stopped: Arc<AtomicBool>,
    last_stop: Arc<Mutex<Option<ExitReason>>>,
    cache: Arc<dyn CodeCache>,
    accelerated: bool,
    compiler: Option<Arc<dyn Compiler>>,
    budget: u64,
    handles: Mutex<Vec<Box<dyn ThreadHandle>>>,
    results: Mutex<Vec<Result<ExitStatus, Error>>>,
}
impl Execution {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        host: Arc<dyn Host>,
        group: Arc<ThreadGroup>,
        processes: Arc<Processes>,
        kill: Arc<AtomicBool>,
        inbox: Arc<SignalInbox>,
        stopped: Arc<AtomicBool>,
        last_stop: Arc<Mutex<Option<ExitReason>>>,
        cache: Arc<dyn CodeCache>,
        accelerated: bool,
        compiler: Option<Arc<dyn Compiler>>,
        budget: u64,
    ) -> Self {
        Self {
            host,
            group,
            processes,
            kill,
            inbox,
            stopped,
            last_stop,
            cache,
            accelerated,
            compiler,
            budget,
            handles: Mutex::new(Vec::new()),
            results: Mutex::new(Vec::new()),
        }
    }
    /// Runs `thread`, which alone holds `memory`, so that an address space
    /// no thread uses any more goes away.
    pub fn execute(
        self: &Arc<Self>,
        mut kernel: Kernel,
        mut thread: Thread,
        memory: Arc<AddressSpace>,
    ) {
        self.execute_memory(&mut kernel, &mut thread, memory);
    }
    fn execute_memory(
        self: &Arc<Self>,
        kernel: &mut Kernel,
        thread: &mut Thread,
        mut memory: Arc<AddressSpace>,
    ) {
        // This host thread runs the task from now on, as Linux's `current`.
        kernel.enter_thread(thread.tid);
        let _clock = kernel.start_thread(thread);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.run(kernel, thread, &mut memory)
        }))
        .unwrap_or_else(|_| Err(Error::new(ErrorKind::Host, "execution worker panicked")));
        if result.is_err() {
            self.processes
                .stop_all(ExitStatus::Signaled(signal::SIGKILL));
        }
        let last = kernel.finish_thread(thread, &memory);
        // The address space goes before the exit is told (`exit_mm` before
        // `exit_notify`): what its mappings hold, such as an ELF
        // interpreter's file, is let go of before a parent's wait ends.
        drop(memory);
        // And no longer: what this host thread lets go of after this is no
        // task's doing.
        paludarium_mmu::set_current_actor(None);
        paludarium_mmu::faults::unbind();
        #[cfg(test)]
        late::hold(self, kernel, thread);
        if last {
            kernel.complete_process(
                result
                    .as_ref()
                    .copied()
                    .unwrap_or(ExitStatus::Signaled(signal::SIGKILL)),
            );
        }
        if last && kernel.process().pid == 1 || result.is_err() {
            self.results
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(result);
        }
        #[cfg(test)]
        late::told(self, thread);
    }
    fn run(
        self: &Arc<Self>,
        kernel: &mut Kernel,
        thread: &mut Thread,
        memory: &mut Arc<AddressSpace>,
    ) -> Result<ExitStatus, Error> {
        let mut decode = DecodeCache::new();
        let mut timer = TimerStop::default();
        let mut slept = None;
        loop {
            #[cfg(feature = "cost-profile")]
            paludarium_cpu::jit_cost::add(paludarium_cpu::jit_cost::Counter::Checkpoints, 1);
            if self.kill.load(Ordering::SeqCst) {
                #[cfg(feature = "cost-profile")]
                paludarium_cpu::jit_cost::add(paludarium_cpu::jit_cost::Counter::StopKill, 1);
                self.processes
                    .stop_all(ExitStatus::Signaled(signal::SIGKILL));
            }
            // Cleared before the signals are looked at, so that one sent
            // from here on ends the run that follows.
            kernel.run_stop().store(false, Ordering::SeqCst);
            // A thread with rseq takes a virtual CPU before it runs.
            let next = match kernel.checkpoint(thread, memory) {
                Next::Resume => kernel.enter_cpu(thread, memory),
                next => next,
            };
            match next {
                Next::Exit(status) => return Ok(status),
                Next::Stopped => {
                    self.stopped.store(true, Ordering::SeqCst);
                    kernel.sleep_stopped(&mut slept, || self.pause())?;
                    continue;
                }
                _ => self.stopped.store(false, Ordering::SeqCst),
            }
            timer.follow(&*self.host, kernel.run_timer(), || kernel.run_kicker());
            slept = None;
            // Shorter while a sampling clock counts the thread.
            let budget = kernel.run_budget(self.budget);
            // A deadline task's run ends as its runtime runs out; the timer
            // is taken back as the run ends.
            let _deadline = kernel
                .run_deadline()
                .and_then(|left| self.host.arm_stop(left, kernel.run_kicker()));
            paludarium_cpu::allow_iterations(budget);
            // JIT blocks execute at most 64 instructions. Smaller explicit
            // budgets retain exact interpreter checkpoint/kill semantics.
            // With the trap flag set, one instruction runs and traps; checked
            // once per run here, so a run without it pays nothing more.
            let breakpoints = thread.breakpoints();
            let traced = thread.cpu.rflags & flag::TF != 0;
            // RF holds back only an execute breakpoint for one instruction.
            if breakpoints.is_none() {
                thread.cpu.rflags &= !flag::RF;
            }
            // The return to user space, where it cannot be made.
            let fault = paludarium_cpu::segments::return_fault(&thread.cpu, memory);
            let reason = if let Some(fault) = fault {
                ExitReason::SegmentFault {
                    rip: thread.cpu.rip,
                    trap: fault.trap(),
                    error: fault.error(),
                }
            } else if let Some(breakpoints) = &breakpoints {
                // A tracer's hardware breakpoints: one instruction at a time,
                // one alone with the trap flag.
                let budget = if thread.cpu.rflags & flag::TF != 0 {
                    1
                } else {
                    budget
                };
                run_watched(
                    &mut thread.cpu,
                    memory,
                    budget,
                    &mut decode,
                    breakpoints,
                    kernel.run_stop(),
                )
            } else if thread.cpu.rflags & flag::TF != 0 {
                step_traced(&mut thread.cpu, memory, &mut decode)
            } else if self.accelerated && budget >= 64 {
                run_cached_with_counted_hook_until(
                    &mut thread.cpu,
                    memory,
                    budget,
                    &mut decode,
                    paludarium_cpu::AccelerationPolicy {
                        maximum_block: 64,
                        cache_rejections: self.cache.cache_rejections(),
                        skip_first_run: self.cache.skip_first_run(),
                        refuses: &|following| self.cache.refuses(following),
                    },
                    kernel.run_stop(),
                    |state, _, deterministic_rejection| {
                        #[cfg(feature = "cost-profile")]
                        paludarium_cpu::jit_cost::add(
                            paludarium_cpu::jit_cost::Counter::HookAttempts,
                            1,
                        );
                        let (result, rejected) = self.cache.try_run_with_hint(state, memory);
                        *deterministic_rejection = rejected;
                        result
                    },
                )
            } else if let Some(compiler) = &self.compiler {
                run_compiled_until(
                    &mut thread.cpu,
                    memory,
                    budget,
                    &mut decode,
                    compiler.as_ref(),
                    kernel.run_stop(),
                )
            } else {
                run_cached_until(
                    &mut thread.cpu,
                    memory,
                    budget,
                    &mut decode,
                    kernel.run_stop(),
                )
            };
            // One instruction at a time with the trap flag (set before the
            // run or by it) or a tracer's breakpoints, or ended early by a
            // stop: not a whole run.
            if traced
                || breakpoints.is_some()
                || thread.cpu.rflags & flag::TF != 0
                || kernel.run_stop().load(Ordering::Relaxed)
            {
                kernel.run_cut_short();
            }
            let next = kernel.handle(thread, memory, reason);
            if let Some(replacement) = kernel.take_exec_memory() {
                *memory = replacement;
                kernel.exec_finished();
                decode.restart();
                debug_assert!(decode.is_empty(), "the last program's code is left");
            }
            if let Some((mut child, mut child_thread)) = kernel.take_child() {
                let tid = child_thread.tid;
                let pid = child.process().pid;
                let child_memory = child.take_spawn_memory().unwrap_or_else(|| memory.clone());
                let execution = self.clone();
                let started = match self.host.spawn_thread(Box::new(move || {
                    execution.execute_memory(&mut child, &mut child_thread, child_memory)
                })) {
                    Ok(handle) => {
                        self.handles
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push(handle);
                        true
                    }
                    Err(error) => {
                        kernel.abandon_child(pid, tid);
                        thread.cpu.gpr[reg::RAX] = error.to_syscall_return();
                        false
                    }
                };
                // A traced parent reports the new task, if it started, and a
                // vfork parent waits for it.
                if let Err(error) = kernel.child_started(thread, started, &self.kill) {
                    thread.cpu.gpr[reg::RAX] = error.to_syscall_return();
                }
            }
            match next {
                Next::Resume | Next::Stopped => {}
                Next::Exit(status) => {
                    // Only an exception that ended the process: this thread
                    // ended it, not another, and by the exception's signal,
                    // not by another signal or for want of memory.
                    let ended = Some(status);
                    if signal_of(&reason).map(ExitStatus::Signaled) == ended
                        && thread.state.exit_status == ended
                        && self.group.status() == ended
                        && kernel.process().pid == 1
                    {
                        self.last_stop
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .get_or_insert(reason);
                    }
                    return Ok(status);
                }
                _ => {
                    return Err(
                        Error::new(ErrorKind::Internal, "unexpected kernel decision")
                            .with_rip(thread.cpu.rip),
                    );
                }
            }
        }
    }
    fn pause(&self) -> Result<(), Error> {
        let clock = ClockId::Monotonic;
        let now = self
            .host
            .clock(clock)
            .map_err(|_| Error::new(ErrorKind::Host, "worker clock"))?;
        self.host
            .wait_until(
                clock,
                now.saturating_add(10_000_000),
                &self.inbox.wake_token(),
            )
            .map_err(|_| Error::new(ErrorKind::Host, "worker wait"))?;
        Ok(())
    }
    pub fn finish(&self) -> Result<ExitStatus, Error> {
        let mut host_error = None;
        while self.processes.active_threads() != 0 {
            if self.kill.load(Ordering::SeqCst) {
                self.processes
                    .stop_all(ExitStatus::Signaled(signal::SIGKILL));
            }
            if let Err(error) = self.pause() {
                self.processes
                    .stop_all(ExitStatus::Signaled(signal::SIGKILL));
                host_error.get_or_insert(error);
            }
        }
        let handles =
            std::mem::take(&mut *self.handles.lock().unwrap_or_else(PoisonError::into_inner));
        for handle in handles {
            if handle.join().is_err() {
                host_error.get_or_insert_with(|| Error::new(ErrorKind::Host, "worker join"));
            }
        }
        self.stopped.store(false, Ordering::SeqCst);
        if let Some(error) = host_error {
            return Err(error);
        }
        let mut results = self.results.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(index) = results.iter().position(Result::is_err) {
            return results.remove(index);
        }
        if let Some(status) = self.group.status() {
            return Ok(status);
        }
        results
            .pop()
            .unwrap_or_else(|| Err(Error::new(ErrorKind::Internal, "missing worker result")))
    }
}

/// The signal an exception sends, or none for a stop that is no exception.
fn signal_of(reason: &ExitReason) -> Option<i32> {
    Some(match reason {
        ExitReason::PageFault { .. }
        | ExitReason::GeneralProtection { .. }
        | ExitReason::Halt { .. }
        | ExitReason::SegmentFault { trap: 13, .. } => signal::SIGSEGV,
        ExitReason::BusError { .. } | ExitReason::SegmentFault { .. } => signal::SIGBUS,
        ExitReason::InvalidOpcode { .. } => signal::SIGILL,
        ExitReason::ArithmeticFault { .. }
        | ExitReason::FloatingPointFault { .. }
        | ExitReason::MathFault { .. } => signal::SIGFPE,
        ExitReason::SingleStep { .. }
        | ExitReason::Breakpoint { .. }
        | ExitReason::HardwareBreakpoint { .. } => signal::SIGTRAP,
        // `Syscall`, and `BudgetExhausted`: the run stopped short.
        _ => return None,
    })
}

/// Holds back the host thread of a leader that an `execve` ended, until the
/// new program has ended too, for the tests that ask for it.
#[cfg(test)]
pub(crate) mod late {
    use super::*;
    use std::time::{Duration, Instant};
    /// The hosts that ask, and whether such a leader has gone on.
    static HOSTS: Mutex<Vec<(usize, bool)>> = Mutex::new(Vec::new());
    fn at(host: &Arc<dyn Host>) -> usize {
        Arc::as_ptr(host).cast::<()>() as usize
    }
    pub(crate) fn ask(host: &Arc<dyn Host>) {
        HOSTS.lock().unwrap().push((at(host), false));
    }
    /// Whether one was held back on `host`, which asks no more.
    pub(crate) fn asked(host: &Arc<dyn Host>) -> bool {
        let mut hosts = HOSTS.lock().unwrap();
        let i = hosts.iter().position(|&(h, _)| h == at(host)).unwrap();
        hosts.swap_remove(i).1
    }
    fn state(run: &Execution) -> Option<bool> {
        let hosts = HOSTS.lock().unwrap();
        hosts
            .iter()
            .find(|&&(host, _)| host == at(&run.host))
            .map(|&(_, gone_on)| gone_on)
    }
    fn until(ready: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(2);
        while !ready() {
            assert!(Instant::now() < end, "the other thread did not come");
            std::thread::yield_now();
        }
    }
    /// A leader goes on after the new program's status is told in the first
    /// process, and just before in another, where a wait would take its own.
    pub(super) fn hold(run: &Execution, kernel: &Kernel, thread: &Thread) {
        if state(run).is_none() {
            return;
        }
        let first = kernel.process().pid == 1;
        let ended = thread.state.exit_status.is_none();
        if ended && first {
            until(|| !run.results.lock().unwrap().is_empty());
        } else if ended {
            until(|| kernel.thread_group().active_threads() == 0);
        } else if !first && kernel.thread_group().active_threads() == 0 {
            until(|| state(run) == Some(true));
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    pub(super) fn told(run: &Execution, thread: &Thread) {
        if thread.state.exit_status.is_none() {
            let mut hosts = HOSTS.lock().unwrap();
            if let Some(host) = hosts.iter_mut().find(|(host, _)| *host == at(&run.host)) {
                host.1 = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use paludarium_host::testing::RecordingHost;

    /// The stop is armed for the time left as it is armed: a thread that
    /// waited since it saw the timer takes it no later for that, and one
    /// whose timer came due meanwhile at once.
    #[test]
    fn a_timer_s_stop_is_armed_for_the_time_still_left() {
        let host = RecordingHost::new();
        for now in [1_000_000, 3_000_000, 6_000_000] {
            host.set_clock(ClockId::Monotonic, now);
            TimerStop::default().follow(&host, Some(5_000_000), || Arc::new(|| {}));
        }
        TimerStop::default().follow(&host, None, || Arc::new(|| {}));
        assert_eq!(host.stops_armed(), [4_000_000, 2_000_000, 0]);
    }
}
