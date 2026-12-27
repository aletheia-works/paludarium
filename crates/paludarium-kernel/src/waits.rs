//! The one way a thread of the machine waits: every wait of a system call
//! (a futex, a sleep, a readiness wait, a child's change) goes through
//! [`on`] or [`until`], so that what Linux does as a task wakes, such as a
//! deadline task's new deadline at a wakeup past its old one, has one place
//! to happen ([`Deadline`]).

use crate::threads::ThreadGroup;
use paludarium_host::{ClockId, Host, WaitOutcome, WaitToken, switches};
use paludarium_types::Errno;
use std::cell::RefCell;
use std::sync::Weak;
use std::sync::atomic::AtomicBool;

/// The deadline task the calling host thread runs a system call of: its
/// group, its thread ID and what its host's CPU clock read as it started
/// ([`Deadline::enter`]).
struct Waker {
    group: Weak<ThreadGroup>,
    tid: u32,
    base: u64,
}

thread_local! {
    static WAKER: RefCell<Option<Waker>> = const { RefCell::new(None) };
    /// Whether the host measures the calling host thread's CPU time, which
    /// it does or not for as long as the thread lives.
    static MEASURED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Whether the host measures the calling thread's CPU time, rather than
/// [`crate::host_cpu_time`] standing the wall time in for it.
pub(crate) fn measured(host: &dyn Host) -> bool {
    MEASURED.with(|measured| match measured.get() {
        Some(known) => known,
        None => {
            let known = host.thread_cpu_time().is_ok();
            measured.set(Some(known));
            known
        }
    })
}

/// While it lives, the waits of the calling host thread are those of a
/// deadline task, whose state they bring up to date as it wakes.
pub(crate) struct Deadline(());

impl Deadline {
    /// Thread `tid` of `group` starts a system call; `used` is its
    /// [`crate::Usage`], and its host's CPU clock read `base` as it started.
    /// Only a deadline task's waits have to tell it of their wakeups:
    /// another's leave nothing to do, which `used` tells without a lock.
    /// A thread whose CPU time is not counted yet (no `base`) has none to
    /// charge, and its CPU clock's reading would be on another scale.
    pub(crate) fn enter(
        group: &std::sync::Arc<ThreadGroup>,
        tid: u32,
        used: &crate::Usage,
        base: Option<u64>,
    ) -> Option<Self> {
        if !used.deadline.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        let base = base?;
        WAKER.with(|waker| {
            *waker.borrow_mut() = Some(Waker {
                group: std::sync::Arc::downgrade(group),
                tid,
                base,
            });
        });
        Some(Self(()))
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        WAKER.with(|waker| waker.borrow_mut().take());
    }
}

/// A deadline task's CPU time as it starts to wait: where the host has no
/// CPU clock, the wall time stands for it, which the wait is not to add
/// to ([`woke`]).
fn asleep(host: &dyn Host) -> Option<u64> {
    WAKER.with(|waker| {
        let waker = waker.borrow();
        let waker = waker.as_ref()?;
        Some(crate::host_cpu_time(host).saturating_sub(waker.base))
    })
}

/// The deadline task the calling host thread runs a system call of
/// ([`Waker`]).
fn waker() -> Option<(std::sync::Arc<ThreadGroup>, u32, u64)> {
    WAKER.with(|waker| {
        let waker = waker.borrow();
        let waker = waker.as_ref()?;
        Some((waker.group.upgrade()?, waker.tid, waker.base))
    })
}

/// The wait that has just ended was a wake-up, as what it waited for came,
/// though the system call may go on to sleep again, as a transfer does for
/// its next part: that is another context switch, and a deadline task counts
/// the wake-up now ([`throttle`]).
pub(crate) fn woken(host: &dyn Host) {
    switches::over();
    if let Some((group, tid, base)) = waker() {
        throttle(host, &group, tid, Some(base));
    }
}

/// What a look at a file tells of a read or write of it that slept
/// ([`Slept::attempt`]). A look changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Found {
    /// There are bytes to take, or room to give some.
    Ready,
    /// The same, of a file for which Linux wakes only the first of the tasks
    /// that wait. One that finds nothing after all is taken not to have been
    /// woken, which is so where another waited longer. Nothing here tells who
    /// did: where this task had, and one that never waited took what there
    /// was, Linux counts the wake-up.
    First,
    /// Nothing yet: the call sleeps on.
    Nothing,
    /// Another end, such as an error or the end of the file, or a file whose
    /// looks tell nothing: only the call itself tells.
    Other,
}

/// Whether a system call has slept since its last wake-up that counted.
///
/// A deadline task that wakes past its deadline runs only as its next period
/// starts, so a call of its moves nothing before. The waits of a call end
/// for any change and every 10 ms, which are no wake-ups: a look at what it
/// waits for tells, without doing any of the call. Where no look can, the
/// wake-up counts once the call has done its work.
///
/// What ends a wait may come with a signal, or the signal before the call
/// runs again. The call then finds both, and most look at their file first: a
/// signal ends them only where there is still nothing to do ([`Self::wait`]).
#[derive(Default)]
pub(crate) struct Slept {
    asleep: bool,
    /// The error of a wait that a signal ended, before the last look.
    ended: Option<Errno>,
    /// The call looks for a signal before its file ([`Self::signals_first`]).
    signals_first: bool,
    /// The call waits no longer than a time of its own ([`Self::timed`]).
    timed: bool,
}

impl Slept {
    /// For a call that, once it has slept, ends for a signal whatever its
    /// file has: a read of an `AF_UNIX` stream, its `connect`, and a write to
    /// a TCP socket or a terminal.
    pub(crate) fn signals_first() -> Self {
        Self {
            signals_first: true,
            ..Self::default()
        }
    }
    /// For a socket's call with `SO_RCVTIMEO` or `SO_SNDTIMEO` where `timed`
    /// says so, which no `SA_RESTART` makes again after a signal ends it.
    pub(crate) fn timed(mut self, timed: bool) -> Self {
        self.timed = timed;
        self
    }
    /// The call ends for a signal with `error`.
    fn end(&self, c: &mut crate::syscalls::Context<'_>, error: Errno) -> Errno {
        if self.timed {
            c.process.restart = None;
        }
        error
    }
    /// A wait of the call has ended.
    pub(crate) fn waited(&mut self) {
        self.asleep = true;
    }
    /// Waits as [`crate::events::wait`], after an attempt that found nothing
    /// to do. Where a signal ends the wait the call makes one attempt more,
    /// and the wait it would go on to is that signal's `EINTR`.
    pub(crate) fn wait(
        &mut self,
        c: &mut crate::syscalls::Context<'_>,
        ticket: u32,
        deadline: Option<u64>,
    ) -> Result<(), Errno> {
        if let Some(error) = self.ended.take() {
            return Err(self.end(c, error));
        }
        let result = crate::events::wait(c, ticket, deadline);
        self.waited();
        match result {
            Err(error) if error == Errno(4) => self.ended = Some(error),
            result => result?,
        }
        Ok(())
    }
    /// [`Self::wait`] of a call with a signal mask of its own. A timer's signal
    /// that ends the process, which only that mask may leave open, ends the
    /// call before the last look: after it the mask would be gone. Any other
    /// is decided as it is sent.
    pub(crate) fn wait_masked(
        &mut self,
        c: &mut crate::syscalls::Context<'_>,
        ticket: u32,
        deadline: Option<u64>,
    ) -> Result<(), Errno> {
        self.wait(c, ticket, deadline)?;
        if self.ended() && crate::fanotify::fatal(c) {
            return Err(Errno(4));
        }
        Ok(())
    }
    /// Whether a signal ended the last wait: this is the last look.
    pub(crate) fn ended(&self) -> bool {
        self.ended.is_some()
    }
    /// [`Self::attempt`] of a call that may look for a signal first, which
    /// is there to find once the task runs again.
    pub(crate) fn attempt_in<'a, T>(
        &mut self,
        c: &mut crate::syscalls::Context<'a>,
        look: impl FnOnce() -> Found,
        attempt: impl FnOnce(&mut crate::syscalls::Context<'a>) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        let host = c.host;
        if !self.signals_first || !self.asleep {
            return self.attempt(host, look, || attempt(c));
        }
        if self.counts() {
            match look() {
                Found::Ready | Found::First => {
                    self.over(host);
                    self.sat_out(c)?;
                }
                Found::Nothing => return Err(Errno::EAGAIN),
                Found::Other => {}
            }
        }
        if let Some(error) = self.ended.take() {
            return Err(self.end(c, error));
        }
        attempt(c)
    }
    /// Takes in what came as the task waited for its next period, as another
    /// wait would: a signal then ends a call that looks for one first.
    fn sat_out(&mut self, c: &mut crate::syscalls::Context<'_>) -> Result<(), Errno> {
        if self.ended.is_some() {
            return Ok(());
        }
        let interrupted = c.inbox.drain(c.process).interrupted;
        c.group.drain_process(c.process);
        c.group
            .expire_timer(c.process, c.host.clock(ClockId::Monotonic)?);
        if interrupted || crate::events::signalled(c) {
            self.ended = Some(Errno(4));
        }
        Ok(())
    }
    /// Whether a wake-up of the call is to be counted before it moves
    /// anything: it slept, in a deadline task.
    pub(crate) fn counts(&self) -> bool {
        self.asleep && WAKER.with(|waker| waker.borrow().is_some())
    }
    /// Makes `attempt`, the wake-up counted before it if `look` finds the
    /// file ready. What it found may be gone by then: the attempt tells. Of a
    /// file that wakes only the first ([`Found::First`]) the task then sleeps
    /// on, as if it had not woken.
    pub(crate) fn attempt<T>(
        &mut self,
        host: &dyn Host,
        look: impl FnOnce() -> Found,
        attempt: impl FnOnce() -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        if self.counts() {
            match look() {
                Found::Ready => self.over(host),
                Found::First => {
                    let asleep = waker().and_then(|(group, tid, base)| {
                        let asleep = group.deadline_asleep(tid);
                        throttle(host, &group, tid, Some(base));
                        Some((group, tid, asleep?))
                    });
                    let result = attempt();
                    let again = matches!(result, Err(e) if e == Errno::EAGAIN);
                    self.asleep = again
                        && asleep
                            .is_some_and(|(group, tid, was)| group.deadline_sleeps_on(tid, &was));
                    if !self.asleep {
                        switches::over();
                    }
                    return result;
                }
                // Not the attempt: something may have come since the look.
                Found::Nothing => return Err(Errno::EAGAIN),
                Found::Other => {}
            }
        }
        attempt()
    }
    /// The call, if it slept, has woken ([`woken`]).
    pub(crate) fn over(&mut self, host: &dyn Host) {
        if std::mem::take(&mut self.asleep) {
            woken(host);
        }
    }
}

/// A wait the calling thread started with `asleep` of CPU time has ended: a
/// deadline task counts its CPU time from now on, and its wake-up as its
/// system call ends ([`throttle`]), if this was the call's last wait, or as
/// the call goes on ([`woken`]).
fn woke(host: &dyn Host, asleep: Option<u64>) {
    let Some(asleep) = asleep else {
        return;
    };
    let Some((group, tid, base)) = waker() else {
        return;
    };
    let now = host.clock(ClockId::Monotonic).unwrap_or(0);
    let awake = awake(host, now, base, asleep);
    if let Some(until) = group.deadline_waited(tid, asleep, awake, measured(host)) {
        sit_out(host, &group, tid, base, until);
    }
}

/// The CPU time of a thread that read `asleep` before a wait, at `now`
/// after it: a measured CPU clock did not move as the thread slept, while
/// the wall time standing in for one did, by what is not to count.
fn awake(host: &dyn Host, now: u64, base: u64, asleep: u64) -> u64 {
    if measured(host) {
        asleep
    } else {
        now.saturating_sub(base)
    }
}

/// Thread `tid`, throttled, does not run until its next period starts at
/// `until`, then has its runtime again. No signal ends the wait, as none
/// runs a task that is not to run (a kill waits for the period too); it
/// lasts a period at most. A task made other than a deadline task meanwhile
/// runs at once under its new policy, as Linux's replenishment then leaves
/// it be: the wait looks at the policy every [`SIT_OUT_SLICE`]. A host that
/// cannot wait, or whose clock cannot be read, gives the runtime back at
/// once rather than spin. The task is still runnable on Linux, only not
/// picked, so `/proc` shows it running (`R`): its waits here mark a flag of
/// their own, not the one `/proc` reads.
///
/// The slices use CPU time of the thread's, which is not the task's: its
/// runtime counts from the end of the last one.
fn sit_out(host: &dyn Host, group: &ThreadGroup, tid: u32, base: u64, until: u64) {
    let cpu = || crate::host_cpu_time(host).saturating_sub(base);
    let _runnable = paludarium_host::blocked::attach(&std::sync::Arc::default());
    loop {
        let now = host.clock(ClockId::Monotonic).unwrap_or(until);
        if now >= until {
            break;
        }
        if !group.sched(tid).deadline_policy() {
            group.deadline_goes_on(tid, None, cpu());
            return;
        }
        let slice = until.min(now.saturating_add(SIT_OUT_SLICE));
        if host
            .wait_until(ClockId::Monotonic, slice, &AtomicBool::new(false))
            .is_err()
        {
            break;
        }
    }
    let now = host.clock(ClockId::Monotonic).unwrap_or(0);
    group.deadline_goes_on(tid, Some(now), cpu());
}

/// How often a throttled task's wait looks at its policy, in nanoseconds.
const SIT_OUT_SLICE: u64 = 1_000_000;

/// Thread `tid` of `group`, a deadline task whose host's CPU clock read
/// `base` as it started, comes back from the kernel or from a run of its
/// code: its wake-up counts now, if it slept, and with no runtime left it
/// waits for its next period first. One
/// whose CPU time is not counted yet (no `base`) has used none.
pub(crate) fn throttle(host: &dyn Host, group: &ThreadGroup, tid: u32, base: Option<u64>) {
    let Some(base) = base else {
        return;
    };
    let cpu = crate::host_cpu_time(host).saturating_sub(base);
    let now = host.clock(ClockId::Monotonic).unwrap_or(0);
    if let Some(until) = group.deadline_throttle(tid, now, cpu, measured(host)) {
        sit_out(host, group, tid, base, until);
    }
}

/// While it lives, the thread's waits are a sleep apart from the ones before
/// and after it: a stop for its tracer or the wait for a page, which come
/// before or in the middle of a system call that may sleep itself. The other
/// waits of a system call are taken to be one sleep, until one of them was a
/// wake-up ([`woken`]).
pub(crate) struct Apart(());

impl Apart {
    pub(crate) fn new() -> Self {
        switches::over();
        Self(())
    }
}

impl Drop for Apart {
    fn drop(&mut self) {
        switches::over();
    }
}

/// Waits on `token` while it holds `expected`, until `deadline` or
/// `cancel` ([`Host::wait_on`]).
pub(crate) fn on(
    host: &dyn Host,
    token: &WaitToken,
    expected: u32,
    deadline: Option<(ClockId, u64)>,
    cancel: &AtomicBool,
) -> Result<WaitOutcome, Errno> {
    let asleep = asleep(host);
    let outcome = switches::part(|| host.wait_on(token, expected, deadline, cancel));
    woke(host, asleep);
    outcome
}

/// Waits until `deadline` on `clock`, or `cancel` ([`Host::wait_until`]).
pub(crate) fn until(
    host: &dyn Host,
    clock: ClockId,
    deadline: u64,
    cancel: &AtomicBool,
) -> Result<WaitOutcome, Errno> {
    let asleep = asleep(host);
    let outcome = switches::part(|| host.wait_until(clock, deadline, cancel));
    woke(host, asleep);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduling::{SCHED_DEADLINE, Wake};
    use paludarium_host::testing::RecordingHost;
    use std::sync::Arc;

    const MS: u64 = 1_000_000;

    /// A deadline task that wakes past its deadline starts a new period
    /// from then, and its CPU time counts from the wakeup: the wait used
    /// none of its runtime, though this host, without a CPU clock, counts
    /// the wall time. Another task's waits leave it as it is.
    #[test]
    fn a_deadline_task_woken_past_its_deadline_starts_a_new_period() {
        let host = RecordingHost::new();
        host.set_clock(ClockId::Monotonic, 1000 * MS);
        let group = Arc::new(ThreadGroup::default());
        let cancel = AtomicBool::new(false);
        let used = crate::Usage::default();
        assert!(Deadline::enter(&group, 5, &used, Some(1000 * MS)).is_none());
        group.change_sched(5, |sched| {
            sched.policy = SCHED_DEADLINE;
            (sched.runtime, sched.deadline, sched.period) = (10 * MS, 30 * MS, 30 * MS);
            sched.dl_new_period(1000 * MS, 0);
        });
        used.deadline
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let entered = Deadline::enter(&group, 5, &used, Some(1000 * MS));
        assert!(entered.is_some());
        // The call waits in parts, and only the last of them is a wake-up.
        let slept = group.sched(5).dl;
        for end in [1010, 1020, 1030, 1040] {
            until(&host, ClockId::Monotonic, end * MS, &cancel).unwrap();
            let dl = group.sched(5).dl;
            assert_eq!((dl.deadline, dl.runtime), (slept.deadline, slept.runtime));
        }
        throttle(&host, &group, 5, Some(1000 * MS));
        let dl = group.sched(5).dl;
        assert_eq!(
            (dl.deadline, dl.runtime),
            (1070 * MS, i64::try_from(10 * MS).unwrap())
        );
        assert_eq!(dl.cpu, 40 * MS);
        // Out of the call, its waits tell nothing.
        drop(entered);
        until(&host, ClockId::Monotonic, 1200 * MS, &cancel).unwrap();
        assert_eq!(group.sched(5).dl, dl);
    }

    /// A thread that left the class as it could not tell yet with what is
    /// marked until its call ends.
    #[test]
    fn a_task_that_left_is_marked_until_it_tells() {
        let host = RecordingHost::new();
        let group = Arc::new(ThreadGroup::default());
        let used = Arc::new(crate::Usage::default());
        group.register_cpu(5, Arc::clone(&used));
        group.mark_deadline(5, true);
        let marked = || used.deadline.load(std::sync::atomic::Ordering::SeqCst);
        assert!(marked());
        throttle(&host, &group, 5, Some(0));
        assert!(!marked());
    }

    /// Without a CPU clock, the time between the parts of a wait, and from the
    /// last one to the end of its call, is a part of the sleep, also where
    /// the host does not run the thread for long.
    #[test]
    fn a_deadline_task_pays_for_no_time_between_the_parts_of_its_wait() {
        let host = RecordingHost::new();
        host.set_clock(ClockId::Monotonic, 1000 * MS);
        let group = Arc::new(ThreadGroup::default());
        group.change_sched(5, |sched| {
            sched.policy = SCHED_DEADLINE;
            (sched.runtime, sched.deadline, sched.period) = (100 * MS, 1000 * MS, 1000 * MS);
            sched.dl_new_period(1000 * MS, 0);
        });
        let used = crate::Usage::default();
        used.deadline
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _entered = Deadline::enter(&group, 5, &used, Some(1000 * MS));
        // It runs for 30 ms first, so that its period goes on as it wakes.
        for start in [1030, 1100] {
            host.set_clock(ClockId::Monotonic, start * MS);
            until(
                &host,
                ClockId::Monotonic,
                (start + 10) * MS,
                &AtomicBool::new(false),
            )
            .unwrap();
        }
        host.set_clock(ClockId::Monotonic, 1200 * MS);
        throttle(&host, &group, 5, Some(1000 * MS));
        // Then for 3 more.
        host.set_clock(ClockId::Monotonic, 1203 * MS);
        throttle(&host, &group, 5, Some(1000 * MS));
        let dl = group.sched(5).dl;
        assert_eq!(dl.wake, Wake::Counted);
        assert_eq!(dl.deadline, 2000 * MS);
        assert_eq!(dl.runtime, i64::try_from(67 * MS).unwrap());
    }

    /// The parts of a wait are one sleep, and what comes after a wake-up, or
    /// after a sleep apart, is another.
    #[test]
    fn the_parts_of_a_wait_are_one_sleep() {
        let host = RecordingHost::new();
        let cancel = AtomicBool::new(false);
        let wait = || {
            for _ in 0..3 {
                let now = host.clock(ClockId::Monotonic).unwrap();
                until(&host, ClockId::Monotonic, now + 10 * MS, &cancel).unwrap();
            }
        };
        switches::over();
        let _ = switches::take();
        wait();
        assert_eq!(switches::take(), 1);
        // Counted already, though what it counted was taken.
        assert!(switches::slept());
        wait();
        assert_eq!(switches::take(), 0);
        woken(&host);
        wait();
        assert_eq!(switches::take(), 1);
        {
            let _apart = Apart::new();
            wait();
            assert_eq!(switches::take(), 1);
        }
        wait();
        assert_eq!(switches::take(), 1);
        // A wait of the host's own is none of them.
        switches::sleep(&mut false);
        assert_eq!(switches::take(), 1);
        switches::over();
    }

    /// Between the parts of a wait the thread shows asleep, as it does in
    /// them, until a wake-up, a sleep apart, a wait of another flag's or the
    /// end of its system call.
    #[test]
    fn a_thread_shows_asleep_between_the_parts_of_a_wait() {
        use paludarium_host::ThreadCpuClock;
        use paludarium_host::blocked::{Flag, attach};
        use std::sync::atomic::Ordering::SeqCst;
        let host = Arc::new(RecordingHost::new());
        let cancel = AtomicBool::new(false);
        let flag = Arc::<Flag>::default();
        // The wall time that stands in for a thread's CPU time.
        let wall = crate::WallClock {
            host: host.clone(),
            asleep: Arc::clone(&flag),
        };
        let part = || {
            let now = host.clock(ClockId::Monotonic).unwrap();
            until(&*host, ClockId::Monotonic, now + 10 * MS, &cancel).unwrap();
        };
        let attached = attach(&flag);
        switches::over();
        assert!(!flag.load(SeqCst));
        for _ in 0..3 {
            part();
            // It shows asleep, though no wait lasts: its clock can be read.
            assert!(flag.load(SeqCst) && !flag.waits());
            assert_eq!(wall.read(), host.clock(ClockId::Monotonic).ok());
        }
        // A wait of another kind on the way leaves it so.
        let mut lock = paludarium_host::blocked::Waiting::new();
        lock.sleep();
        assert!(flag.waits());
        assert_eq!(wall.read(), None);
        drop(lock);
        assert!(flag.load(SeqCst) && !flag.waits());
        woken(&*host);
        assert!(!flag.load(SeqCst));
        part();
        drop(Apart::new());
        assert!(!flag.load(SeqCst));
        // A throttled task's wait has a flag of its own, as it is runnable.
        part();
        let other = Arc::<Flag>::default();
        drop(attach(&other));
        assert!(!flag.load(SeqCst) && !other.load(SeqCst));
        part();
        assert!(flag.load(SeqCst));
        drop(attached);
        assert!(!flag.load(SeqCst));
    }

    /// A thread whose CPU time is not counted yet is not followed: its CPU
    /// clock would be on another scale than its deadline's.
    #[test]
    fn a_thread_not_counted_yet_is_not_followed() {
        let group = std::sync::Arc::new(ThreadGroup::default());
        let used = crate::Usage::default();
        used.deadline
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(Deadline::enter(&group, 5, &used, None).is_none());
        assert!(Deadline::enter(&group, 5, &used, Some(0)).is_some());
    }

    /// A deadline task of runtime 10 ms, deadline 30 ms and period 100 ms,
    /// thread 5 of a group, whose period started at 1000 ms with its CPU
    /// time 0; the host has no CPU clock, so wall time stands in for it.
    fn throttled_group(host: &RecordingHost) -> Arc<ThreadGroup> {
        host.set_clock(ClockId::Monotonic, 1000 * MS);
        let group = Arc::new(ThreadGroup::default());
        group.change_sched(5, |sched| {
            sched.policy = SCHED_DEADLINE;
            (sched.runtime, sched.deadline, sched.period) = (10 * MS, 30 * MS, 100 * MS);
            sched.dl_new_period(1000 * MS, 0);
        });
        group
    }

    /// A task that comes back with its runtime used up waits until its
    /// next period starts, then has it again; the wait uses none of it.
    #[test]
    fn a_task_out_of_runtime_sits_out_until_its_next_period() {
        let host = RecordingHost::new();
        let group = throttled_group(&host);
        host.set_clock(ClockId::Monotonic, 1015 * MS);
        throttle(&host, &group, 5, Some(1000 * MS));
        assert_eq!(host.clock(ClockId::Monotonic), Ok(1100 * MS));
        let dl = group.sched(5).dl;
        assert_eq!(
            (dl.deadline, dl.runtime, dl.cpu),
            (1130 * MS, 5 * MS as i64, 100 * MS)
        );
        // With runtime left, it goes on at once.
        throttle(&host, &group, 5, Some(1000 * MS));
        assert_eq!(host.clock(ClockId::Monotonic), Ok(1100 * MS));
    }

    /// A task that another made a deadline task while it waited, whose wait
    /// tells nothing, starts its first period as it comes back.
    #[test]
    fn a_task_made_a_deadline_task_in_its_wait_starts_a_period_as_it_wakes() {
        let host = RecordingHost::new();
        let group = throttled_group(&host);
        group.change_sched(5, |sched| {
            sched.dl = crate::scheduling::Dl {
                wake: Wake::Set,
                ..Default::default()
            };
        });
        host.set_clock(ClockId::Monotonic, 1060 * MS);
        throttle(&host, &group, 5, Some(1000 * MS));
        assert_eq!(host.clock(ClockId::Monotonic), Ok(1060 * MS));
        let dl = group.sched(5).dl;
        assert_eq!(
            (dl.deadline, dl.runtime, dl.cpu, dl.wake),
            (1090 * MS, 10 * MS as i64, 60 * MS, Wake::Counted)
        );
        // With a deadline still to come it keeps its runtime: the wait used
        // none of it.
        group.change_sched(5, |sched| {
            sched.dl = crate::scheduling::Dl {
                deadline: 1300 * MS,
                runtime: 5 * MS as i64,
                cpu: 60 * MS,
                wake: Wake::Set,
                ..Default::default()
            };
        });
        host.set_clock(ClockId::Monotonic, 1160 * MS);
        throttle(&host, &group, 5, Some(1000 * MS));
        assert_eq!(host.clock(ClockId::Monotonic), Ok(1160 * MS));
        let dl = group.sched(5).dl;
        assert_eq!(
            (dl.deadline, dl.runtime, dl.wake),
            (1300 * MS, 5 * MS as i64, Wake::Counted)
        );
    }

    /// A call that goes on after a wait, and sleeps again, wakes twice: with
    /// a deadline shorter than its period, the second wake-up keeps the
    /// deadline the first started.
    #[test]
    fn a_call_that_goes_on_after_a_wait_counts_its_wake_up() {
        let host = RecordingHost::new();
        let group = throttled_group(&host);
        let used = crate::Usage::default();
        used.deadline
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _entered = Deadline::enter(&group, 5, &used, Some(1000 * MS));
        let cancel = AtomicBool::new(false);
        until(&host, ClockId::Monotonic, 1200 * MS, &cancel).unwrap();
        woken(&host);
        assert_eq!(group.sched(5).dl.deadline, 1230 * MS);
        until(&host, ClockId::Monotonic, 1215 * MS, &cancel).unwrap();
        throttle(&host, &group, 5, Some(1000 * MS));
        let dl = group.sched(5).dl;
        // A third of the 15 ms left, in 20-bit fixed point.
        assert_eq!((dl.deadline, dl.runtime / 1000), (1230 * MS, 4999));
    }

    /// A task that wakes past a deadline shorter than its period does not
    /// run until the next one: it takes and gives nothing before, so that
    /// another may read what woke it.
    #[test]
    fn a_throttled_task_takes_and_gives_nothing_before_its_next_period() {
        for writes in [false, true] {
            let host = Arc::new(RecordingHost::new());
            host.set_clock(ClockId::Monotonic, 1000 * MS);
            let mut k = crate::Kernel::new(Arc::clone(&host) as _);
            k.enter_thread(1);
            let group = throttled_group(&host);
            let used = crate::Usage::default();
            used.deadline
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let _entered = Deadline::enter(&group, 5, &used, Some(1060 * MS));
            let tries = k.as_first(|c| {
                let hub = Arc::clone(&c.files.readiness);
                let [reader, writer] = crate::sockets::PipeEnd::pair(0, hub)
                    .unwrap()
                    .map(|end| end as Arc<dyn paludarium_host::FileHandle>);
                while writes && writer.write(&[0; 4096]).is_ok() {}
                let mut tries = Vec::new();
                // What the task waits for comes once it has found nothing,
                // past its deadline.
                let mut attempt = |file: &dyn Fn() -> Result<usize, Errno>| {
                    tries.push(host.clock(ClockId::Monotonic).unwrap());
                    let result = file();
                    if result == Err(Errno::EAGAIN) {
                        host.set_clock(ClockId::Monotonic, 1055 * MS);
                        let other = if writes {
                            reader.read(&mut [0; 4096])
                        } else {
                            writer.write(b"x")
                        };
                        assert!(other.is_ok());
                    }
                    result
                };
                if writes {
                    let done = crate::files::write_total(c, &writer, 1, false, false, |_, _| {
                        attempt(&|| writer.write(b"x"))
                    });
                    assert_eq!(done, Ok(1));
                } else {
                    let done = crate::files::wait_for_read(c, &reader, false, || {
                        attempt(&|| reader.read(&mut [0; 8]))
                    });
                    assert_eq!(done, Ok(1));
                }
                tries
            });
            assert_eq!(tries, [1000 * MS, 1100 * MS], "writes: {writes}");
        }
    }

    /// A stream's read with `SO_RCVTIMEO` that a signal ends is not made
    /// again, which one without is with `SA_RESTART`, whether it looks for
    /// the signal first or not.
    #[test]
    fn a_timed_call_ended_by_a_signal_is_not_restarted() {
        let mut k = crate::Kernel::new(Arc::new(RecordingHost::new()));
        k.enter_thread(1);
        k.as_first(|c| {
            for (slept, timed) in [
                (Slept::default(), false),
                (Slept::default(), true),
                (Slept::signals_first(), false),
                (Slept::signals_first(), true),
            ] {
                let first = slept.signals_first;
                let mut slept = slept.timed(timed);
                c.process.restart = Some(Default::default());
                c.cancellation
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                let ticket = c.files.readiness.token.value();
                assert_eq!(slept.wait(c, ticket, None), Ok(()));
                let mut looks = 0;
                let mut ended = slept.attempt_in(
                    c,
                    || Found::Other,
                    |_| {
                        looks += 1;
                        Err::<(), _>(Errno::EAGAIN)
                    },
                );
                if ended == Err(Errno::EAGAIN) {
                    ended = slept.wait(c, ticket, None);
                }
                c.cancellation
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                assert_eq!((ended, looks), (Err(Errno(4)), u32::from(!first)));
                assert_eq!(c.process.restart.is_none(), timed, "first: {first}");
            }
        });
    }

    /// What a blocked read waits for and a signal come together: a pipe's
    /// read gives the data, an `AF_UNIX` stream's `EINTR`, with the data left
    /// there. Without data both give `EINTR`.
    #[test]
    fn a_read_looks_once_more_as_a_signal_ends_its_wait() {
        type File = Arc<dyn paludarium_host::FileHandle>;
        let mut k = crate::Kernel::new(Arc::new(RecordingHost::new()));
        k.enter_thread(1);
        for (stream, data) in [(false, true), (true, true), (false, false), (true, false)] {
            let (read, looks, left) = k.as_first(|c| {
                let hub = Arc::clone(&c.files.readiness);
                let [reader, writer]: [File; 2] = if stream {
                    crate::sockets::SocketPairEnd::pair(1, hub)
                        .unwrap()
                        .map(|end| end as File)
                } else {
                    crate::sockets::PipeEnd::pair(0, hub)
                        .unwrap()
                        .map(|end| end as File)
                };
                let signal = c.cancellation;
                let mut looks = 0;
                let read = crate::files::wait_for_read(c, &reader, false, || {
                    looks += 1;
                    if looks == 1 {
                        if data {
                            assert_eq!(writer.write(b"x"), Ok(1));
                        }
                        signal.store(true, std::sync::atomic::Ordering::SeqCst);
                        return Err(Errno::EAGAIN);
                    }
                    reader.read(&mut [0; 4])
                });
                signal.store(false, std::sync::atomic::Ordering::SeqCst);
                (read, looks, reader.readiness().unwrap().0 & 1)
            });
            let gives = if data && !stream {
                Ok(1)
            } else {
                Err(Errno(4))
            };
            assert_eq!(read, gives, "stream: {stream}, data: {data}");
            assert_eq!(looks, if stream { 1 } else { 2 });
            assert_eq!(left, u32::from(data && stream));
        }
    }

    /// A look that finds nothing, past the task's deadline, is no wake-up,
    /// and leaves the call asleep; one that cannot tell leaves it to the
    /// call, which counts its wake-up afterwards.
    #[test]
    fn only_a_look_that_finds_something_counts_a_wake_up_first() {
        for (found, attempts, clock) in [
            (Found::Nothing, 0, 1050),
            (Found::Other, 1, 1050),
            (Found::Ready, 1, 1100),
        ] {
            let host = RecordingHost::new();
            let group = throttled_group(&host);
            let used = crate::Usage::default();
            used.deadline
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let _entered = Deadline::enter(&group, 5, &used, Some(1000 * MS));
            host.set_clock(ClockId::Monotonic, 1050 * MS);
            let before = group.sched(5).dl;
            let mut slept = Slept::default();
            // Before the call has slept, nothing looks.
            assert_eq!(slept.attempt(&host, || unreachable!(), || Ok(())), Ok(()));
            slept.waited();
            let mut made = 0;
            let result = slept.attempt(
                &host,
                || found,
                || {
                    made += 1;
                    Ok(())
                },
            );
            assert_eq!(made, attempts, "{found:?}");
            assert_eq!(result.is_ok(), attempts == 1, "{found:?}");
            assert_eq!(host.clock(ClockId::Monotonic), Ok(clock * MS), "{found:?}");
            assert_eq!(group.sched(5).dl == before, found != Found::Ready);
            assert_eq!(slept.counts(), found != Found::Ready, "{found:?}");
        }
    }

    /// A task that sat out the rest of its period for what another task took
    /// meanwhile is taken not to have been woken, where Linux wakes only the
    /// first that waits, which it was not unless it had waited longest:
    /// it runs at once for what comes in the next period, which its new
    /// deadline would have made it wait for too. Of a file that wakes all,
    /// the wake-up counts, as it does where something was left.
    #[test]
    fn a_wake_up_for_what_another_took_is_none_where_only_the_first_wakes() {
        for (found, left, waits) in [
            (Found::First, false, false),
            (Found::First, true, true),
            (Found::Ready, false, true),
        ] {
            for measured in [false, true] {
                // The thread keeps what its first host told.
                MEASURED.with(|known| known.set(None));
                let host = RecordingHost::new();
                let group = throttled_group(&host);
                let base = if measured {
                    host.step_cpu_time(0);
                    0
                } else {
                    1000 * MS
                };
                let used = crate::Usage::default();
                used.deadline
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                let _entered = Deadline::enter(&group, 5, &used, Some(base));
                let cancel = AtomicBool::new(false);
                let mut slept = Slept::default();
                until(&host, ClockId::Monotonic, 1050 * MS, &cancel).unwrap();
                slept.waited();
                let before = group.sched(5).dl;
                let wake = if measured { Wake::Waited } else { Wake::Set };
                assert_eq!(before.wake, wake);
                let attempt = || if left { Ok(()) } else { Err(Errno::EAGAIN) };
                let result = slept.attempt(&host, || found, attempt);
                let row = format!("{found:?} left={left} measured={measured}");
                assert_eq!(result.is_ok(), left, "{row}");
                assert_eq!(host.clock(ClockId::Monotonic), Ok(1100 * MS), "{row}");
                assert_eq!(slept.counts(), !waits, "{row}");
                let after = group.sched(5).dl;
                let same = (after.deadline, after.runtime, after.wake)
                    == (before.deadline, before.runtime, before.wake);
                assert_eq!(same, !waits, "{row}");
                until(&host, ClockId::Monotonic, 1150 * MS, &cancel).unwrap();
                slept.waited();
                let result = slept.attempt(&host, || found, || Ok(()));
                assert_eq!(result, Ok(()), "{row}");
                let clock = if waits { 1200 } else { 1150 };
                assert_eq!(host.clock(ClockId::Monotonic), Ok(clock * MS), "{row}");
            }
        }
    }

    /// A task that used up its runtime before a wait does not wake from it
    /// before its next period.
    #[test]
    fn a_wait_ended_with_no_runtime_left_ends_at_the_next_period() {
        let host = RecordingHost::new();
        let group = throttled_group(&host);
        let used = crate::Usage::default();
        used.deadline
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _entered = Deadline::enter(&group, 5, &used, Some(1000 * MS));
        host.set_clock(ClockId::Monotonic, 1012 * MS);
        let cancel = AtomicBool::new(false);
        until(&host, ClockId::Monotonic, 1050 * MS, &cancel).unwrap();
        assert_eq!(host.clock(ClockId::Monotonic), Ok(1100 * MS));
        let dl = group.sched(5).dl;
        assert_eq!((dl.deadline, dl.runtime), (1130 * MS, 8 * MS as i64));
    }

    /// A task whose runtime is shorter than what its thread uses to wait for
    /// the next period, on a host that measures CPU time, has all of it then.
    #[test]
    fn sitting_out_uses_none_of_the_next_runtime() {
        let host = RecordingHost::new();
        let group = throttled_group(&host);
        let cpu = host.step_cpu_time(0);
        cpu.use_in_waits(MS);
        cpu.advance(12 * MS);
        host.set_clock(ClockId::Monotonic, 1012 * MS);
        for period in 1..4 {
            throttle(&host, &group, 5, Some(0));
            let start = (1000 + 100 * period) * MS;
            assert_eq!(host.clock(ClockId::Monotonic), Ok(start));
            let dl = group.sched(5).dl;
            assert_eq!((dl.deadline, dl.runtime), (start + 30 * MS, 8 * MS as i64));
            // It goes on at once, and uses that and 2 ms more.
            throttle(&host, &group, 5, Some(0));
            assert_eq!(host.clock(ClockId::Monotonic), Ok(start));
            cpu.advance(10 * MS);
        }
    }

    /// Another task that asks what a deadline task has left counts what it has
    /// used, and with that all its runtime may be gone. The task has not
    /// stopped yet: what it uses until it does comes off its next runtime, as
    /// it does when nobody asks.
    #[test]
    fn a_task_asked_about_pays_until_it_stops() {
        for asked in [false, true] {
            let host = RecordingHost::new();
            let group = throttled_group(&host);
            let cpu = host.step_cpu_time(0);
            cpu.use_in_waits(MS);
            if asked {
                group.change_sched(5, |sched| sched.dl_charge(11 * MS));
                assert_eq!(group.sched(5).dl.runtime, -(MS as i64));
            }
            cpu.advance(14 * MS);
            host.set_clock(ClockId::Monotonic, 1014 * MS);
            throttle(&host, &group, 5, Some(0));
            assert_eq!(host.clock(ClockId::Monotonic), Ok(1100 * MS));
            let dl = group.sched(5).dl;
            assert_eq!(
                (dl.deadline, dl.runtime, dl.stopped),
                (1130 * MS, 6 * MS as i64, false),
                "asked: {asked}"
            );
        }
    }

    /// A throttled task made other than a deadline task does not wait for
    /// its next period: it runs under its new policy at once.
    #[test]
    fn a_task_leaving_the_class_stops_sitting_out() {
        let host = RecordingHost::new();
        let group = throttled_group(&host);
        host.set_clock(ClockId::Monotonic, 1015 * MS);
        group.change_sched(5, |sched| sched.policy = 0);
        sit_out(&host, &group, 5, 1000 * MS, 1100 * MS);
        assert_eq!(host.clock(ClockId::Monotonic), Ok(1015 * MS));
    }

    /// A throttled task is not asleep: the flag `/proc` reads as sleeping
    /// is never set while it waits for its next period, and is back as it
    /// was after.
    #[test]
    fn a_throttled_task_is_shown_running() {
        use std::sync::atomic::Ordering;
        let host = RecordingHost::new();
        let group = throttled_group(&host);
        host.set_clock(ClockId::Monotonic, 1015 * MS);
        let flag = Arc::<paludarium_host::blocked::Flag>::default();
        let (done, seen) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let watcher = {
            let (flag, done, seen) = (Arc::clone(&flag), Arc::clone(&done), Arc::clone(&seen));
            std::thread::spawn(move || {
                while !done.load(Ordering::SeqCst) {
                    if flag.load(Ordering::SeqCst) {
                        seen.store(true, Ordering::SeqCst);
                    }
                }
            })
        };
        {
            let _attached = paludarium_host::blocked::attach(&flag);
            throttle(&host, &group, 5, Some(1000 * MS));
        }
        done.store(true, Ordering::SeqCst);
        watcher.join().unwrap();
        assert_eq!(host.clock(ClockId::Monotonic), Ok(1100 * MS));
        assert!(!seen.load(Ordering::SeqCst));
        assert!(!flag.load(Ordering::SeqCst));
    }
}
