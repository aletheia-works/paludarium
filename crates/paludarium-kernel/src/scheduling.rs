//! Each thread's scheduling attributes and I/O priority, as Linux keeps them
//! in `task_struct`: the policy and real-time priority `sched_setscheduler`,
//! `sched_setparam` and `sched_setattr` set (with `SCHED_DEADLINE`'s
//! parameters, the normal policy's custom slice and the utilization clamps),
//! `SCHED_RESET_ON_FORK`, and the I/O priority `ioprio_set` gives the task's
//! I/O context. They are kept and reported, and inherited as Linux's
//! `sched_fork` and `copy_io` pass them on; the host still schedules every
//! guest thread as a normal one.

use paludarium_host::blocked::{Answer, Look};
use paludarium_types::Errno;

pub(crate) const SCHED_NORMAL: u32 = 0;
pub(crate) const SCHED_FIFO: u32 = 1;
pub(crate) const SCHED_RR: u32 = 2;
pub(crate) const SCHED_BATCH: u32 = 3;
pub(crate) const SCHED_IDLE: u32 = 5;
pub(crate) const SCHED_DEADLINE: u32 = 6;
pub(crate) const SCHED_EXT: u32 = 7;
/// The legacy flag of `sched_setscheduler`'s policy and
/// `sched_getscheduler`'s answer.
pub(crate) const SCHED_RESET_ON_FORK: u32 = 0x4000_0000;

pub(crate) const FLAG_RESET_ON_FORK: u64 = 0x01;
const FLAG_RECLAIM: u64 = 0x02;
const FLAG_DL_OVERRUN: u64 = 0x04;
pub(crate) const FLAG_KEEP_POLICY: u64 = 0x08;
pub(crate) const FLAG_KEEP_PARAMS: u64 = 0x10;
pub(crate) const FLAG_UTIL_CLAMP_MIN: u64 = 0x20;
pub(crate) const FLAG_UTIL_CLAMP_MAX: u64 = 0x40;
const FLAG_UTIL_CLAMP: u64 = FLAG_UTIL_CLAMP_MIN | FLAG_UTIL_CLAMP_MAX;
/// `SCHED_FLAG_ALL`.
pub(crate) const FLAG_ALL: u64 = 0x7f;
const FLAG_SUGOV: u64 = 0x1000_0000;
/// The flags a `SCHED_DEADLINE` task keeps (`SCHED_DL_FLAGS`).
const DL_FLAGS: u64 = FLAG_RECLAIM | FLAG_DL_OVERRUN | FLAG_SUGOV;
/// `SCHED_CAPACITY_SCALE`: the largest utilization clamp.
const CAPACITY: u32 = 1024;
/// `MAX_RT_PRIO - 1`.
pub(crate) const MAX_RT_PRIORITY: u32 = 99;
/// The timer slack the first task has, in nanoseconds (`init_task`'s
/// `timer_slack_ns`).
pub(crate) const TIMER_SLACK: u64 = 50_000;

/// One utilization clamp (`uclamp_se`): its value, and whether the task
/// asked for it (`user_defined`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Clamp {
    pub value: u32,
    pub user: bool,
}

/// `SCHED_GETATTR_FLAG_DL_DYNAMIC`: what a deadline task has left now.
pub(crate) const FLAG_DYNAMIC: u32 = 1;

/// Where a deadline task stands: the absolute deadline of its current
/// period, in nanoseconds of the monotonic clock, the runtime it has left
/// before then, and its CPU time when that was last brought up to date.
/// Using up the runtime moves the deadline on by a period and gives the
/// runtime again ([`Sched::dl_charge`]); a task that wakes too late to use
/// what it has left by its deadline starts a new period
/// ([`Sched::dl_wake`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Dl {
    pub deadline: u64,
    pub runtime: i64,
    pub cpu: u64,
    /// Whether a wake-up is still to be counted.
    pub wake: Wake,
    /// The task has stopped, throttled, until its next period: from its last
    /// charge until it goes on, which it tells itself both times. The CPU its
    /// thread uses meanwhile is the emulator's, to wait. One that has no
    /// runtime left and has not stopped yet still pays, whoever asks.
    pub stopped: bool,
}

/// What is left to count of a deadline task's wake-up. A system call waits
/// in parts and looks between them, so only its end tells which part ended
/// the sleep: the wake-up counts ([`Sched::dl_wake`]) as the task goes back
/// to its own code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Wake {
    #[default]
    Counted,
    /// A wait of it has ended, and has left its time out of the CPU time.
    Waited,
    /// The time until the call ends is still to be left out too: it is not
    /// measured, or another task set its attributes while it slept, in a wait
    /// that may not know of it.
    Set,
    /// Its attributes were set as it did not sleep, or may not have.
    Changed(Changed),
}

impl Dl {
    fn has(&self) -> Has {
        Has {
            deadline: self.deadline,
            runtime: self.runtime,
            cpu: self.cpu,
        }
    }
    fn take(&mut self, has: Has) {
        (self.deadline, self.runtime, self.cpu) = (has.deadline, has.runtime, has.cpu);
    }
    /// Whether its attributes were set as it was awake.
    pub(crate) fn changed_awake(&self) -> bool {
        matches!(self.wake, Wake::Changed(changed) if changed.awake.is_none())
    }
}

/// What was seen of a task as its attributes were set, once, from which the
/// task tells as it comes back whether it has a wake-up to count: if one was
/// `due` already, or if it has gone to sleep since, or on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Changed {
    /// How many parts of sleeps it had begun ([`paludarium_host::blocked`]).
    parts: u64,
    due: bool,
    /// When it was made a deadline task, if it was: it pays from then on.
    made: Option<u64>,
    /// If it was between two parts of a sleep: what it has if it turns out
    /// to have been awake. Until then it has what a task asleep has.
    awake: Option<Has>,
}

/// What a deadline task has, as [`Dl`] tells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Has {
    deadline: u64,
    runtime: i64,
    cpu: u64,
}

impl Has {
    /// [`Sched::dl_charge`]. One that has no period yet (no deadline) has no
    /// runtime to pay with.
    fn charge(&mut self, cpu: u64) {
        if self.deadline != 0 {
            let used = i64::try_from(cpu.saturating_sub(self.cpu)).unwrap_or(i64::MAX);
            self.runtime = self.runtime.saturating_sub(used);
        }
        self.cpu = self.cpu.max(cpu);
    }
}

/// A thread's scheduling attributes and I/O priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sched {
    pub policy: u32,
    /// `rt_priority`: 1 to 99 under `SCHED_FIFO` and `SCHED_RR`, else 0.
    pub priority: u32,
    pub reset_on_fork: bool,
    /// `SCHED_DEADLINE`'s runtime, relative deadline and period (the
    /// deadline when 0 was asked for), in nanoseconds, and its flags.
    pub runtime: u64,
    pub deadline: u64,
    pub period: u64,
    pub dl_flags: u64,
    /// Where a deadline task stands in its periods ([`Dl`]).
    pub dl: Dl,
    /// The task has ended. A leader's attributes stay to be read until its
    /// process is reaped, but take none of the machine's share.
    pub ended: bool,
    /// The normal policy's slice `sched_setattr` asked for (`custom_slice`).
    pub slice: Option<u64>,
    /// `uclamp_req`: the minimum and the maximum.
    pub clamps: [Clamp; 2],
    /// The I/O priority of the thread's I/O context, which it has once
    /// `ioprio_set` gives it one.
    pub io: Option<u16>,
    /// That I/O context (Linux's `io_context`), told apart by a number from
    /// [`new_io_context`]; 0 while it has none.
    pub io_context: u64,
    /// The timer slack (`timer_slack_ns`), which a real-time or deadline
    /// task has none of, and the one setting it to 0 gives back
    /// (`default_timer_slack_ns`, the slack of the task that made it).
    pub slack: u64,
    pub default_slack: u64,
}

impl Default for Sched {
    fn default() -> Self {
        Self {
            policy: SCHED_NORMAL,
            priority: 0,
            reset_on_fork: false,
            runtime: 0,
            deadline: 0,
            period: 0,
            dl_flags: 0,
            dl: Dl::default(),
            ended: false,
            slice: None,
            clamps: [
                Clamp {
                    value: 0,
                    user: false,
                },
                Clamp {
                    value: CAPACITY,
                    user: false,
                },
            ],
            io: None,
            io_context: 0,
            slack: TIMER_SLACK,
            default_slack: TIMER_SLACK,
        }
    }
}

/// A number for a new I/O context, which no other has had.
pub(crate) fn new_io_context() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// A task's priority as Linux numbers them (`normal_prio`): -1 for a
/// deadline task (`MAX_DL_PRIO - 1`), 99 less the real-time priority for a
/// real-time one (`MAX_RT_PRIO - 1 - rt_priority`), and 120 plus the nice
/// value for the others (`NICE_TO_PRIO`). A lower number runs first.
pub(crate) fn normal_prio(policy: u32, rt_priority: u32, nice: i32) -> i32 {
    if policy == SCHED_DEADLINE {
        -1
    } else if rt_policy(policy) {
        99 - rt_priority.cast_signed()
    } else {
        120 + nice
    }
}

pub(crate) fn rt_policy(policy: u32) -> bool {
    policy == SCHED_FIFO || policy == SCHED_RR
}
pub(crate) fn fair_policy(policy: u32) -> bool {
    policy == SCHED_NORMAL || policy == SCHED_BATCH || policy == SCHED_EXT
}
fn valid_policy(policy: u32) -> bool {
    fair_policy(policy) || rt_policy(policy) || policy == SCHED_IDLE || policy == SCHED_DEADLINE
}

impl Sched {
    pub(crate) fn deadline_policy(&self) -> bool {
        self.policy == SCHED_DEADLINE
    }
    /// A deadline task's absolute deadline, which orders it among the
    /// waiters for a priority-inheritance lock; 0 for another task.
    pub(crate) fn absolute_deadline(&self) -> u64 {
        if self.deadline_policy() {
            self.dl.deadline
        } else {
            0
        }
    }
    /// The runtime, as a signed count: what is left can go below 0.
    fn dl_budget(&self) -> i64 {
        i64::try_from(self.runtime).unwrap_or(i64::MAX)
    }
    /// A new period starts `now`: the deadline is the relative deadline
    /// from now, with the whole runtime, as a task that becomes a deadline
    /// task gets, and one that wakes too late for what it had.
    pub(crate) fn dl_new_period(&mut self, now: u64, cpu: u64) {
        self.dl = Dl {
            deadline: now.saturating_add(self.deadline),
            runtime: self.dl_budget(),
            cpu,
            wake: Wake::Counted,
            stopped: self.dl.stopped,
        };
    }
    /// The CPU time the task has used since it was last brought up to date
    /// (`cpu` now) comes off its runtime, which can go to 0 or below: the
    /// task is then throttled until its next period
    /// ([`Self::dl_throttled_until`]). One that has stopped ([`Dl::stopped`])
    /// uses none.
    pub(crate) fn dl_charge(&mut self, cpu: u64) {
        if !self.deadline_policy() {
            return;
        }
        if self.dl.stopped {
            self.dl.cpu = self.dl.cpu.max(cpu);
            return;
        }
        let mut has = self.dl.has();
        has.charge(cpu);
        self.dl.take(has);
    }
    /// While a deadline task has no runtime left, when its next period
    /// starts: its deadline, less the relative deadline, plus the period.
    pub(crate) fn dl_throttled_until(&self) -> Option<u64> {
        (self.deadline_policy() && self.dl.runtime <= 0).then(|| {
            self.dl
                .deadline
                .saturating_sub(self.deadline)
                .saturating_add(self.period)
        })
    }
    /// The next period of a throttled task has come at `now`: its deadline
    /// moves on by a period, and the runtime is given again, as many times
    /// as it takes for some to be left. A deadline still before `now` after
    /// that starts a new period.
    pub(crate) fn dl_replenish(&mut self, now: u64) {
        let budget = self.dl_budget();
        if !self.deadline_policy() || self.dl.runtime > 0 || budget <= 0 {
            return;
        }
        let periods = self.dl.runtime.unsigned_abs() / budget.unsigned_abs() + 1;
        self.dl.runtime = self
            .dl
            .runtime
            .saturating_add(budget.saturating_mul(i64::try_from(periods).unwrap_or(i64::MAX)));
        self.dl.deadline = self
            .dl
            .deadline
            .saturating_add(self.period.saturating_mul(periods));
        if self.dl.deadline < now {
            let cpu = self.dl.cpu;
            self.dl_new_period(now, cpu);
        }
    }
    /// What is left to count of the task's wake-up, which has begun `parts`
    /// parts of sleeps by now. One whose attributes were set as it was between
    /// two of them, and which slept no more, was awake then.
    pub(crate) fn dl_due(&mut self, parts: u64, measured: bool) -> Wake {
        let Wake::Changed(changed) = self.dl.wake else {
            return self.dl.wake;
        };
        let slept = changed.parts != parts;
        if !slept && let Some(awake) = changed.awake {
            self.dl.take(awake);
        }
        match (slept || changed.due, measured) {
            (false, _) => Wake::Counted,
            (true, true) => Wake::Waited,
            (true, false) => Wake::Set,
        }
    }
    /// The task comes back from a system call, or ends, at `now`, its CPU time
    /// `cpu`: it counts the wake-up it has left to ([`Self::dl_due`]).
    pub(crate) fn dl_settle(&mut self, now: u64, cpu: u64, parts: u64, measured: bool) {
        if !self.deadline_policy() {
            // One that has left has what it left with, to come back to.
            let _ = self.dl_due(parts, measured);
            self.dl.wake = Wake::Counted;
            return;
        }
        let made = match self.dl.wake {
            Wake::Changed(changed) if !measured => changed.made,
            _ => None,
        };
        self.dl.wake = self.dl_due(parts, measured);
        if let Some(made) = made {
            // The time stands in for its CPU time.
            let then = cpu.saturating_sub(now.saturating_sub(made));
            self.dl.cpu = self.dl.cpu.max(then);
        }
        if self.dl.wake == Wake::Set {
            self.dl.cpu = cpu;
        }
        if self.dl.wake != Wake::Counted {
            self.dl_wake(now, cpu);
        }
    }
    /// The task wakes at `now`, its CPU time `cpu`. Past its deadline, or
    /// with more runtime left than its density lets it use by then, it
    /// starts a new period; but a task whose deadline is shorter than its
    /// period keeps a deadline not yet passed, and its runtime is cut to
    /// what its density allows until then; past it, but before its next
    /// period, it is throttled until that starts. One made a deadline task
    /// as it slept has no deadline yet, and starts its first period.
    /// A task that has no runtime left is throttled: it wakes only at its
    /// next period ([`Self::dl_throttled_until`]), with none of this.
    pub(crate) fn dl_wake(&mut self, now: u64, cpu: u64) {
        if !self.deadline_policy() {
            return;
        }
        self.dl.wake = Wake::Counted;
        if self.dl.deadline == 0 {
            self.dl_new_period(now, cpu);
            return;
        }
        self.dl_charge(cpu);
        if self.dl.runtime <= 0 {
            return;
        }
        let passed = self.dl.deadline < now;
        if !passed && !self.dl_overflows(now) {
            return;
        }
        if passed && self.deadline < self.period {
            let next = self.dl.deadline.saturating_sub(self.deadline);
            if now < next.saturating_add(self.period) {
                self.dl.runtime = 0;
                return;
            }
        }
        if !passed && self.deadline != self.period {
            let laxity = self.dl.deadline - now;
            let density = u128::from(ratio(self.deadline, self.runtime));
            let runtime = (density * u128::from(laxity)) >> 20;
            self.dl.runtime = i64::try_from(runtime).unwrap_or(i64::MAX);
            return;
        }
        self.dl_new_period(now, cpu);
    }
    /// `sched_setattr` gives the task these attributes in place of `was`'s
    /// at `now`, its CPU time `cpu`. What it used as a deadline task counts
    /// first. A task made a deadline task, or one whose parameters change,
    /// starts a new period if its deadline has passed and keeps it
    /// otherwise; the same attributes again change nothing. One asleep, as
    /// `seen`, keeps what it had, none at first, until it wakes
    /// ([`Self::dl_wake`]). A task that was a deadline task before keeps the
    /// deadline and runtime it had then, as Linux keeps them when it leaves
    /// the class, but the CPU it used in between is not charged. One between
    /// two parts of a sleep has what one asleep has, for all that read it, also
    /// as it leaves the class; what it has if it was awake is kept beside
    /// that, in `was` too, until it tells ([`Self::dl_due`]). Returns the absolute deadline
    /// when it changed, for its waits to move.
    pub(crate) fn dl_set_from(
        &mut self,
        was: &mut Sched,
        now: u64,
        cpu: u64,
        seen: &(Look, u64),
    ) -> Option<u64> {
        let (look, parts) = seen;
        // What it has if it is awake, by a change before this one.
        let mut awake = None;
        let pays = was.deadline_policy() && !was.dl.stopped;
        if let Wake::Changed(last) = &mut was.dl.wake {
            if last.parts != *parts || matches!(look, Look::Asleep) {
                last.awake = None; // It slept on.
            }
            if let Look::Awake = look {
                if let Some(has) = last.awake.take() {
                    was.dl.take(has);
                }
            } else if let Some(has) = &mut last.awake {
                if pays {
                    has.charge(cpu);
                }
                has.cpu = cpu;
                awake = Some(*has);
            }
        }
        was.dl_charge(cpu);
        self.dl = was.dl;
        if !self.deadline_policy()
            && let Wake::Changed(last) = &mut self.dl.wake
        {
            if awake.is_some() {
                (last.due, last.made) = (false, None);
            } else {
                self.dl.wake = Wake::Counted; // Nothing of it is still to tell.
            }
        }
        if !was.deadline_policy() {
            self.dl.cpu = cpu;
        }
        let params = |sched: &Sched| (sched.policy, sched.runtime, sched.deadline, sched.period);
        // One that never was a deadline task has no deadline yet (0), also
        // as the clock starts from 0.
        let deadline = awake.map_or(self.dl.deadline, |has| has.deadline);
        let passed = deadline == 0 || deadline < now;
        if self.deadline_policy() && params(was) != params(self) {
            if matches!(look, Look::Asleep) {
                self.dl.wake = Wake::Set;
            } else {
                let made = (!was.deadline_policy()).then_some(now);
                let mut changed = Changed {
                    parts: *parts,
                    due: made.is_none() && was.dl.wake != Wake::Counted,
                    made,
                    awake: None,
                };
                if let (None, Wake::Changed(last)) = (made, was.dl.wake) {
                    changed.due = last.due || last.parts != *parts;
                    changed.made = last.made;
                }
                let mut then = *self;
                if let Some(has) = awake {
                    then.dl.take(has);
                }
                if passed {
                    changed.due = false;
                    then.dl_new_period(now, cpu);
                }
                if matches!(look, Look::Between(_)) {
                    changed.awake = Some(then.dl.has());
                } else {
                    self.dl = then.dl;
                }
                self.dl.wake = Wake::Changed(changed);
            }
        }
        (self.absolute_deadline() != was.absolute_deadline()).then(|| self.absolute_deadline())
    }
    /// Whether what it has is not decided yet, for one that left the class:
    /// it tells as the call it is in ends ([`Self::dl_settle`]).
    pub(crate) fn dl_undecided(&self) -> bool {
        !self.deadline_policy() && matches!(self.dl.wake, Wake::Changed(_))
    }
    /// The 0-lag time of a deadline task, which counts in the machine's
    /// share until then once it has left: its deadline, less the time its
    /// share takes to give the runtime it has left. Later than the deadline
    /// for one that used more than it had.
    fn zero_lag(&self) -> u64 {
        self.zero_lag_of(self.dl.has())
    }
    /// The same, if it was awake where it may have been
    /// ([`Self::dl_set_from`]).
    fn zero_lag_awake(&self) -> u64 {
        let awake = match self.dl.wake {
            Wake::Changed(changed) => changed.awake,
            _ => None,
        };
        self.zero_lag_of(awake.unwrap_or(self.dl.has()))
    }
    fn zero_lag_of(&self, has: Has) -> u64 {
        let left =
            i128::from(has.runtime) * i128::from(self.period) / i128::from(self.runtime.max(1));
        u64::try_from(i128::from(has.deadline) - left).unwrap_or(0)
    }
    /// Whether the runtime left, over the time left to the deadline, is
    /// more than the runtime over the relative deadline. Both sides are
    /// taken in units of 1024 ns, as Linux compares them.
    fn dl_overflows(&self, now: u64) -> bool {
        const SCALE: u32 = 10;
        let left = u128::from(self.deadline >> SCALE)
            * u128::from(u64::try_from(self.dl.runtime.max(0)).unwrap_or(0) >> SCALE);
        let right = u128::from(self.dl.deadline.saturating_sub(now) >> SCALE)
            * u128::from(self.runtime >> SCALE);
        right < left
    }
    /// Linux's `rt_or_dl_task_policy`.
    pub(crate) fn real_time_or_deadline(&self) -> bool {
        rt_policy(self.policy) || self.deadline_policy()
    }
    /// The timer slack `PR_SET_TIMERSLACK` or a write of `timerslack_ns`
    /// asks for, as they set it: none for a real-time or deadline task,
    /// and the default for 0.
    pub(crate) fn set_slack(&mut self, slack: u64) {
        self.slack = if self.real_time_or_deadline() {
            0
        } else if slack == 0 {
            self.default_slack
        } else {
            slack
        };
    }
    /// What `sched_getscheduler` reports.
    pub(crate) fn reported_policy(&self) -> u32 {
        self.policy
            | if self.reset_on_fork {
                SCHED_RESET_ON_FORK
            } else {
                0
            }
    }
    /// The bandwidth of a deadline task, as Linux's `to_ratio` (20 bits).
    pub(crate) fn bandwidth(&self) -> u64 {
        if self.deadline_policy() {
            ratio(self.period, self.runtime)
        } else {
            0
        }
    }
    /// The attributes a new thread or process starts with, as Linux's
    /// `sched_fork`, `uclamp_fork` and `copy_io`: with the reset flag, a
    /// real-time or deadline task's child is a normal one and the flag is
    /// gone; an I/O priority is kept when it has a class. Also whether the
    /// child's nice value goes back to 0 (a reset child whose parent was
    /// real-time, deadline or negatively niced); a deadline child that
    /// stays one is `EAGAIN`.
    pub(crate) fn forked(&self, nice: i32) -> Result<(Self, bool), Errno> {
        let mut child = *self;
        // copy_process: the child's default slack is the parent's slack.
        child.default_slack = self.slack;
        let mut reset_nice = false;
        if self.reset_on_fork {
            if self.deadline_policy() || rt_policy(self.policy) {
                child.policy = SCHED_NORMAL;
                child.priority = 0;
                child.runtime = 0;
                child.deadline = 0;
                child.period = 0;
                child.dl_flags = 0;
                reset_nice = true;
            } else if nice < 0 {
                reset_nice = true;
            }
            child.slice = None;
            child.reset_on_fork = false;
            child.clamps = Self::default().clamps;
        }
        if child.deadline_policy() {
            return Err(Errno(11)); // EAGAIN
        }
        // copy_io: without CLONE_IO, which clone refuses, a context with a
        // class is copied into a new one.
        child.io = self.io.filter(|&io| io_class(io) != 0);
        child.io_context = if child.io.is_some() {
            new_io_context()
        } else {
            0
        };
        Ok((child, reset_nice))
    }
}

/// Linux's `to_ratio(period, runtime)`: runtime over period in 20 bits.
pub(crate) fn ratio(period: u64, runtime: u64) -> u64 {
    if period == 0 {
        return 0;
    }
    ((u128::from(runtime) << 20) / u128::from(period)) as u64
}

/// What a CPU's fair server keeps for normal tasks, by default: the runtime
/// and period of `sched/fair_server/cpu<n>` in Linux's debugfs, in
/// nanoseconds.
const FAIR_SERVER_RUNTIME: u64 = 50_000_000;
const FAIR_SERVER_PERIOD: u64 = 1_000_000_000;

/// The time in each period, in microseconds, that real-time and deadline
/// tasks may take of a CPU: the machine's
/// `/proc/sys/kernel/sched_rt_runtime_us`, -1 for no limit, and
/// `sched_rt_period_us`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RtShare {
    pub runtime: i32,
    pub period: i32,
}

/// Which task a deadline task that left was: its thread group and ID.
type Who = (std::sync::Weak<crate::ThreadGroup>, u32);

/// A task that left `SCHED_DEADLINE` and still counts, until `until`.
#[derive(Debug)]
struct Leaving {
    until: u64,
    share: i64,
    /// Which one, while it may become a deadline task again.
    who: Option<Who>,
}

impl Leaving {
    fn is(&self, who: &Who) -> bool {
        self.who
            .as_ref()
            .is_some_and(|(group, tid)| *tid == who.1 && group.ptr_eq(&who.0))
    }
}

/// What the tasks that left `SCHED_DEADLINE` still take of the machine's
/// share, by their bandwidth ([`Sched::bandwidth`]).
#[derive(Debug, Default)]
pub(crate) struct Left {
    leaving: Vec<Leaving>,
    /// What tasks made normal as they slept past their 0-lag time left
    /// behind, until the next recount; less what a recount before the
    /// 0-lag time of a task left out, which comes off again at that time.
    stale: i64,
    /// Tasks made normal between two parts of a wait. Each tells as it goes
    /// on whether it slept on or had been woken, and counts as one that
    /// slept on until then.
    unsure: Vec<Unsure>,
}

/// A task that left between two parts of a wait, where that it slept on or had
/// been woken makes a difference to its share.
#[derive(Debug)]
struct Unsure {
    answer: std::sync::Arc<Answer>,
    slept_on: Leaves,
    woken: Leaves,
}

/// What a task that left does to the machine's share: `stale`, and what it
/// counts until its 0-lag time.
#[derive(Debug)]
struct Leaves {
    stale: i64,
    leaving: Leaving,
}

impl Leaves {
    fn taken(&self, now: u64) -> i64 {
        let counts = self.leaving.until > now;
        self.stale + if counts { self.leaving.share } else { 0 }
    }
}

impl Left {
    /// What they take at `now`, which can be below 0.
    pub(crate) fn taken(&mut self, now: u64) -> i64 {
        // Each answer is read once: it may come at any time.
        let (told, unsure) = std::mem::take(&mut self.unsure)
            .into_iter()
            .map(|task| (task.answer.slept_on(), task))
            .partition::<Vec<_>, _>(|(answer, _)| answer.is_some());
        self.unsure = unsure.into_iter().map(|(_, task)| task).collect();
        for (answer, task) in told {
            let leaves = if answer == Some(true) {
                task.slept_on
            } else {
                task.woken
            };
            self.stale += leaves.stale;
            self.leaving.push(leaves.leaving);
        }
        self.leaving.retain(|task| task.until > now);
        let unsure = self.unsure.iter().map(|task| task.slept_on.taken(now));
        self.stale + unsure.sum::<i64>() + self.leaving.iter().map(|task| task.share).sum::<i64>()
    }
    /// The task `was` leaves at `now`: it counts until its 0-lag time, and
    /// one asleep, by a `look` at it, past that until the next recount.
    pub(crate) fn leaves(&mut self, was: &Sched, now: u64, look: Look, who: Option<Who>) {
        let share = was.bandwidth() as i64;
        let leaves = |until, asleep| Leaves {
            stale: if asleep && until <= now { share } else { 0 },
            leaving: Leaving {
                until,
                share,
                who: who.clone(),
            },
        };
        let slept_on = leaves(was.zero_lag(), !matches!(look, Look::Awake));
        if let Look::Between(answer) = look {
            let woken = leaves(was.zero_lag_awake(), false);
            self.unsure.push(Unsure {
                answer,
                slept_on,
                woken,
            });
            return;
        }
        self.stale += slept_on.stale;
        self.leaving.push(slept_on.leaving);
    }
    /// Those that may still count until their 0-lag time.
    fn all(&mut self) -> impl Iterator<Item = &mut Leaving> {
        let unsure = self.unsure.iter_mut();
        let unsure = unsure.flat_map(|task| [&mut task.slept_on.leaving, &mut task.woken.leaving]);
        self.leaving.iter_mut().chain(unsure)
    }
    /// The task `who` is a deadline task again, and counts as one.
    pub(crate) fn returns(&mut self, who: &Who) {
        for task in self.all().filter(|task| task.is(who)) {
            task.until = 0;
        }
    }
    /// The task `who` ends: another that is given its ID is not it.
    pub(crate) fn ends(&mut self, who: &Who) {
        for task in self.all().filter(|task| task.is(who)) {
            task.who = None;
        }
    }
    /// Only the deadline tasks there are count at `now`. A task whose
    /// 0-lag time is still to come is taken off again then.
    pub(crate) fn recount(&mut self, now: u64) {
        self.stale -= self.taken(now);
        for task in &mut self.unsure {
            self.stale += task.slept_on.taken(now);
            for leaves in [&mut task.slept_on, &mut task.woken] {
                leaves.stale -= leaves.taken(now);
            }
        }
    }
}

/// Linux master's.
impl Default for RtShare {
    fn default() -> Self {
        Self {
            runtime: 1_000_000,
            period: 1_000_000,
        }
    }
}

/// Whether `taken` by deadline tasks and what the fair servers of `cpus`
/// CPUs keep fit in `whole`. A sum below 0, which a share taken off twice
/// can leave ([`Left`]), fits in nothing: Linux's is unsigned.
fn fits(taken: i64, cpus: usize, whole: u64) -> bool {
    let servers = ratio(FAIR_SERVER_PERIOD, FAIR_SERVER_RUNTIME) * cpus as u64;
    u64::try_from(taken.saturating_add_unsigned(servers)).is_ok_and(|sum| sum <= whole)
}

impl RtShare {
    /// Whether deadline tasks may take `sum` in all on a machine with
    /// `cpus` CPUs online: this share of each, less its fair server's.
    /// Without a limit they may take anything.
    pub(crate) fn admits(self, cpus: usize, sum: i64) -> bool {
        let Ok(runtime) = u64::try_from(self.runtime) else {
            return true;
        };
        fits(sum, cpus, ratio(self.period as u64, runtime) * cpus as u64)
    }
    /// Whether a write may make this the machine's share: `EINVAL` for a
    /// runtime below -1 or above the period, or a period that is not above
    /// 0; `EBUSY` when `taken`, the bandwidth of the machine's deadline
    /// tasks, and its CPUs' fair servers do not fit in it. No limit counts
    /// as the whole of each CPU here.
    pub(crate) fn check(self, cpus: usize, taken: i64) -> Result<(), Errno> {
        if self.period < 1 || !(-1..=self.period).contains(&self.runtime) {
            return Err(Errno::EINVAL);
        }
        let share = u64::try_from(self.runtime)
            .map_or(1 << 20, |runtime| ratio(self.period as u64, runtime));
        if !fits(taken, cpus, share * cpus as u64) {
            return Err(Errno(16)); // EBUSY
        }
        Ok(())
    }
}

/// `struct sched_attr` as `sched_setattr` reads it (`sched_copy_attr`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Attr {
    /// `None` keeps the policy (`SETPARAM_POLICY`).
    pub policy: Option<u32>,
    pub flags: u64,
    pub nice: i32,
    pub priority: u32,
    pub runtime: u64,
    pub deadline: u64,
    pub period: u64,
    pub util_min: u32,
    pub util_max: u32,
}

/// Linux's `__checkparam_dl`, with the default `sched_deadline_period_min_us`
/// (100) and `sched_deadline_period_max_us` (1 << 22).
fn check_deadline(attr: &Attr) -> bool {
    if attr.flags & FLAG_SUGOV != 0 {
        return true;
    }
    if attr.deadline == 0 || attr.runtime < 1 << 10 {
        return false;
    }
    if attr.deadline & 1 << 63 != 0 || attr.period & 1 << 63 != 0 {
        return false;
    }
    let period = if attr.period == 0 {
        attr.deadline
    } else {
        attr.period
    };
    if period < attr.deadline || attr.deadline < attr.runtime {
        return false;
    }
    (100_000..=(1 << 22) * 1000).contains(&period)
}

/// What deciding a change needs to know of the target thread.
pub(crate) struct Target {
    pub sched: Sched,
    pub nice: i32,
    /// Its RLIMIT_NICE and RLIMIT_RTPRIO soft limits.
    pub nice_limit: u64,
    pub rtprio_limit: u64,
    /// The caller may act on its priorities (`check_same_owner`).
    pub same_owner: bool,
    /// Its CPU mask lets it run on every CPU (`cpumask_subset`).
    pub every_cpu: bool,
    /// The normal policy's slice when it asked for none (`se.slice`).
    pub base_slice: u64,
}

/// What a deadline task must fit in: the machine's `share` of its `cpus`
/// CPUs, of which the other tasks take `others` ([`Left`] too).
#[derive(Clone, Copy)]
pub(crate) struct Room {
    pub share: RtShare,
    pub cpus: usize,
    pub others: i64,
}

/// The change [`set`] decided on: the new attributes, and the new nice
/// value for a normal policy.
pub(crate) struct Change {
    pub sched: Sched,
    pub nice: Option<i32>,
}

/// Linux's `__sched_setscheduler` for a caller with or without
/// CAP_SYS_NICE, in its order: the policy, the flags, the priority and the
/// deadline parameters (`EINVAL`), the permission (`EPERM`), the clamps
/// (`EINVAL`), then, for a change of anything, the deadline admission:
/// `EPERM` for a thread that may not run on every CPU, with CAP_SYS_NICE
/// too, and `EBUSY` when the
/// bandwidth of every deadline task would pass the machine's share (`room`).
/// Without a limit neither is asked.
pub(crate) fn set(
    target: &Target,
    attr: &Attr,
    may_nice: bool,
    room: Room,
) -> Result<Change, Errno> {
    let current = target.sched;
    let (policy, reset_on_fork) = match attr.policy {
        None => (current.policy, current.reset_on_fork),
        Some(policy) => {
            if !valid_policy(policy) {
                return Err(Errno::EINVAL);
            }
            (policy, attr.flags & FLAG_RESET_ON_FORK != 0)
        }
    };
    if attr.flags & !(FLAG_ALL | FLAG_SUGOV) != 0 || attr.priority > MAX_RT_PRIORITY {
        return Err(Errno::EINVAL);
    }
    if policy == SCHED_DEADLINE && !check_deadline(attr)
        || rt_policy(policy) != (attr.priority != 0)
    {
        return Err(Errno::EINVAL);
    }
    if !may_nice && !permitted(target, attr, policy, reset_on_fork) {
        return Err(Errno::EPERM);
    }
    if attr.flags & FLAG_SUGOV != 0 {
        return Err(Errno::EINVAL);
    }
    if attr.flags & FLAG_UTIL_CLAMP != 0 {
        validate_clamps(&current, attr)?;
    }
    let slice = current.slice.unwrap_or(target.base_slice);
    let unchanged = policy == current.policy
        && !(fair_policy(policy) && (attr.nice != target.nice || attr.runtime != slice))
        && !(rt_policy(policy) && attr.priority != current.priority)
        && !(policy == SCHED_DEADLINE
            && (attr.runtime != current.runtime
                || attr.deadline != current.deadline
                || attr.period != current.period
                || attr.flags & DL_FLAGS != current.dl_flags))
        && attr.flags & FLAG_UTIL_CLAMP == 0;
    if unchanged {
        return Ok(Change {
            sched: Sched {
                reset_on_fork,
                ..current
            },
            nice: None,
        });
    }
    if policy == SCHED_DEADLINE && room.share.runtime >= 0 {
        if !target.every_cpu {
            return Err(Errno::EPERM);
        }
        let period = if attr.period == 0 {
            attr.deadline
        } else {
            attr.period
        };
        let wanted = ratio(period, attr.runtime);
        let unchanged_bandwidth = current.deadline_policy() && wanted == current.bandwidth();
        if !unchanged_bandwidth && !room.share.admits(room.cpus, room.others + wanted as i64) {
            return Err(Errno(16)); // EBUSY
        }
    }
    let mut sched = current;
    sched.policy = policy;
    sched.reset_on_fork = reset_on_fork;
    sched.priority = attr.priority;
    let mut nice = None;
    if policy == SCHED_DEADLINE {
        sched.runtime = attr.runtime;
        sched.deadline = attr.deadline;
        sched.period = if attr.period == 0 {
            attr.deadline
        } else {
            attr.period
        };
        sched.dl_flags = attr.flags & DL_FLAGS;
    } else if fair_policy(policy) {
        nice = Some(attr.nice);
        // Linux 6.12's custom slice, from 0.1 ms to 100 ms.
        sched.slice = (attr.runtime != 0).then(|| attr.runtime.clamp(100_000, 100_000_000));
    }
    // __setscheduler_uclamp: a clamp the task did not ask for follows the
    // class (a FIFO or RR task's minimum is 1024, as 6.12's rt_task, which
    // leaves deadline tasks out), and -1 asks for that.
    for (index, (flag, value)) in [
        (FLAG_UTIL_CLAMP_MIN, attr.util_min),
        (FLAG_UTIL_CLAMP_MAX, attr.util_max),
    ]
    .into_iter()
    .enumerate()
    {
        let clamp = &mut sched.clamps[index];
        let reset = attr.flags & FLAG_UTIL_CLAMP == 0 && !clamp.user
            || attr.flags & flag != 0 && value == u32::MAX;
        if reset {
            *clamp = Clamp {
                value: if index == 0 && rt_policy(policy) {
                    CAPACITY
                } else {
                    [0, CAPACITY][index]
                },
                user: false,
            };
        }
        if attr.flags & flag != 0 && value != u32::MAX {
            // uclamp_se's value is 11 bits wide.
            *clamp = Clamp {
                value: value & 0x7ff,
                user: true,
            };
        }
    }
    // __setscheduler_params, which SCHED_FLAG_KEEP_PARAMS skips: a
    // real-time or deadline task has no timer slack, and one that is no
    // longer either gets its default back.
    if attr.flags & FLAG_KEEP_PARAMS == 0 {
        if sched.real_time_or_deadline() {
            sched.slack = 0;
        } else if sched.slack == 0 {
            sched.slack = sched.default_slack;
        }
    }
    Ok(Change { sched, nice })
}

/// Linux's `user_check_sched_setscheduler` without CAP_SYS_NICE.
fn permitted(target: &Target, attr: &Attr, policy: u32, reset_on_fork: bool) -> bool {
    let current = &target.sched;
    let nice_reduction = |nice: i32| (20 - nice) as u64 <= target.nice_limit;
    if fair_policy(policy) && attr.nice < target.nice && !nice_reduction(attr.nice) {
        return false;
    }
    if rt_policy(policy) {
        if policy != current.policy && target.rtprio_limit == 0 {
            return false;
        }
        if attr.priority > current.priority && u64::from(attr.priority) > target.rtprio_limit {
            return false;
        }
    }
    if policy == SCHED_DEADLINE {
        return false;
    }
    if current.policy == SCHED_IDLE && policy != SCHED_IDLE && !nice_reduction(target.nice) {
        return false;
    }
    target.same_owner && !(current.reset_on_fork && !reset_on_fork)
}

/// Whether the clamps `attr` sets can be had (`EINVAL`): each is at most the
/// whole capacity or, as in Linux master since 8127ec8458df, all ones, which
/// gives the default again; and the least use, set here or before, is not
/// past the most, unless either has its default.
fn validate_clamps(current: &Sched, attr: &Attr) -> Result<(), Errno> {
    // What each clamp will be: `None` for its default.
    let clamp = |index: usize, flag, asked: u32| {
        let set = attr.flags & flag != 0;
        let value = if set {
            asked
        } else {
            current.clamps[index].value
        };
        match value {
            u32::MAX => Ok(None),
            _ if set && value > CAPACITY => Err(Errno::EINVAL),
            _ => Ok(Some(value)),
        }
    };
    let least = clamp(0, FLAG_UTIL_CLAMP_MIN, attr.util_min)?;
    let most = clamp(1, FLAG_UTIL_CLAMP_MAX, attr.util_max)?;
    match least.zip(most) {
        Some((least, most)) if least > most => Err(Errno::EINVAL),
        _ => Ok(()),
    }
}

/// The class of an I/O priority (`IOPRIO_PRIO_CLASS`).
pub(crate) fn io_class(ioprio: u16) -> u16 {
    ioprio >> 13 & 7
}

/// Linux's `ioprio_check_cap`: a known class (none, real-time, best-effort,
/// idle), real-time only with CAP_SYS_NICE or CAP_SYS_ADMIN, and no level
/// for the class none. The hint bits are kept.
pub(crate) fn check_ioprio(ioprio: i32, may_realtime: bool) -> Result<(), Errno> {
    let class = (ioprio >> 13) & 7;
    let level = ioprio & 7;
    match class {
        1 if !may_realtime => Err(Errno::EPERM),
        1..=3 => Ok(()),
        0 if level == 0 => Ok(()),
        _ => Err(Errno::EINVAL),
    }
}

/// The I/O priority `ioprio_get` reports for a thread: the one it was
/// given, the class none (0) included, and 0 without one, as Linux does
/// (a class-none priority is not turned into one from the nice value).
pub(crate) fn reported_ioprio(sched: &Sched) -> u16 {
    sched.io.unwrap_or(0)
}

/// Linux's `ioprio_best`, which counts a priority without a class as
/// best-effort level 4.
pub(crate) fn best_ioprio(a: u16, b: u16) -> u16 {
    let normal = |io: u16| if io_class(io) == 0 { 2 << 13 | 4 } else { io };
    normal(a).min(normal(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The default share of 4 CPUs, of which no other task takes any.
    const NOBODY: Room = Room {
        share: RtShare {
            runtime: 1_000_000,
            period: 1_000_000,
        },
        cpus: 4,
        others: 0,
    };

    /// A deadline task with runtime 10, deadline 30 and period `period`,
    /// whose period started at 1000 with its CPU time 0.
    fn deadline_task(period: u64) -> Sched {
        let mut sched = Sched {
            policy: SCHED_DEADLINE,
            runtime: 10 << 10,
            deadline: 30 << 10,
            period: period << 10,
            ..Sched::default()
        };
        sched.dl_new_period(1000 << 10, 0);
        sched
    }

    /// A privileged caller too may not give the policy to a thread that a
    /// CPU mask keeps off a CPU; other policies do not mind the mask.
    #[test]
    fn only_a_thread_that_may_run_on_every_cpu_becomes_a_deadline_task() {
        let mut target = Target {
            sched: Sched::default(),
            nice: 0,
            nice_limit: 0,
            rtprio_limit: 0,
            same_owner: true,
            every_cpu: false,
            base_slice: 3_000_000,
        };
        let deadline = Attr {
            policy: Some(SCHED_DEADLINE),
            runtime: 1_000_000,
            deadline: 100_000_000,
            ..Attr::default()
        };
        let fifo = Attr {
            policy: Some(SCHED_FIFO),
            priority: 1,
            ..Attr::default()
        };
        let set_by_root = |target: &Target, attr: &Attr| {
            set(target, attr, true, NOBODY).map(|change| change.sched.policy)
        };
        assert_eq!(set_by_root(&target, &deadline), Err(Errno::EPERM));
        assert_eq!(set_by_root(&target, &fifo), Ok(SCHED_FIFO));
        target.every_cpu = true;
        assert_eq!(set_by_root(&target, &deadline), Ok(SCHED_DEADLINE));
    }
    /// Tasks of 1% of a CPU each fill 95% of every CPU, as they did on Linux
    /// 7.4 with 4 CPUs online (380 tasks) and with 3 (285).
    #[test]
    fn deadline_tasks_may_take_95_percent_of_each_cpu() {
        let target = Target {
            sched: Sched::default(),
            nice: 0,
            nice_limit: 0,
            rtprio_limit: 0,
            same_owner: true,
            every_cpu: true,
            base_slice: 3_000_000,
        };
        let attr = Attr {
            policy: Some(SCHED_DEADLINE),
            runtime: 1_000_000,
            deadline: 100_000_000,
            ..Attr::default()
        };
        let each = ratio(attr.deadline, attr.runtime) as i64;
        let default = RtShare::default();
        let taken = |share: RtShare, cpus| {
            let room = |others| Room {
                share,
                cpus,
                others,
            };
            (0..4096)
                .find(|n| set(&target, &attr, true, room(n * each)).is_err())
                .unwrap_or(4096)
        };
        assert_eq!([4, 3, 1].map(|cpus| taken(default, cpus)), [380, 285, 95]);
        let refused = set(
            &target,
            &attr,
            true,
            Room {
                others: 380 * each,
                ..NOBODY
            },
        );
        assert_eq!(refused.err(), Some(Errno(16))); // EBUSY
        // With other values of the two files.
        for (runtime, period, tasks) in [
            (950_000, 1_000_000, 360),
            (900_000, 1_000_000, 340),
            (500_000, 1_000_000, 180),
            (100_000, 1_000_000, 20),
            (60_000, 1_000_000, 4),
            (50_000, 1_000_000, 0),
            (-1, 1_000_000, 4096),
            (1_000_000, 2_000_000, 180),
            (500_000, 2_000_000, 80),
            (475_000, 500_000, 360),
        ] {
            let share = RtShare { runtime, period };
            assert_eq!(taken(share, 4), tasks, "{share:?}");
        }
        // Without a limit a task of one CPU is taken too.
        let bound = Target {
            every_cpu: false,
            ..target
        };
        assert_eq!(set(&bound, &attr, true, NOBODY).err(), Some(Errno::EPERM));
        let unlimited = Room {
            share: RtShare {
                runtime: -1,
                ..default
            },
            ..NOBODY
        };
        assert!(set(&bound, &attr, true, unlimited).is_ok());
        // A sum below 0, the servers' 5% of each CPU counted, fits in nothing.
        let percent = |n: i64| n * (1 << 20) / 100;
        assert!(default.admits(4, percent(-19)) && !default.admits(4, percent(-21)));
        assert_eq!(default.check(4, percent(-21)), Err(Errno(16)));
    }
    /// What Linux 7.4 gave a write that leaves the two files with these
    /// values, on 4 CPUs.
    #[test]
    fn a_share_of_real_time_must_hold_the_tasks_and_servers_there_are() {
        let half = ratio(100_000_000, 50_000_000) as i64;
        let (ok, invalid, busy) = (Ok(()), Err(Errno::EINVAL), Err(Errno(16)));
        for (runtime, period, tasks, expected) in [
            (-1, 1_000_000, 0, ok),
            (-2, 1_000_000, 0, invalid),
            (0, 1_000_000, 0, busy),
            (1, 1_000_000, 0, busy),
            (50_000, 1_000_000, 0, ok),
            (1_000_001, 1_000_000, 0, invalid),
            (1_000_000, 0, 0, invalid),
            (-1, 0, 0, invalid),
            (-1, -1, 0, invalid),
            (1_000_000, 999_999, 0, invalid),
            (1_000_000, 20_000_001, 0, ok),
            (1_000_000, i32::MAX, 0, busy),
            (-1, i32::MAX, 0, ok),
            (1, 1, 0, ok),
            (1, 20, 0, ok),
            (i32::MAX, i32::MAX, 0, ok),
            (100_000_000, i32::MAX, 0, busy),
            // With tasks of 50% of a CPU.
            (950_000, 1_000_000, 7, ok),
            (550_000, 1_000_000, 7, busy),
            (950_000, 1_100_000, 7, busy),
            (-1, 1_000_000, 7, ok),
            (1_000_000, 1_000_000, 64, busy),
            (-1, 1_000_000, 64, busy),
            (-1, 5_000_000, 64, busy),
        ] {
            let share = RtShare { runtime, period };
            assert_eq!(share.check(4, tasks * half), expected, "{share:?} {tasks}");
        }
    }
    /// Attributes set between two parts of a sleep, one after another, or
    /// the last once the task sleeps on: one that sleeps on still has what it
    /// had before the first, and one woken keeps the period that the first
    /// change started, if that has not passed.
    #[test]
    fn changes_between_the_parts_of_a_sleep_keep_what_the_task_had_before_them() {
        const US: u64 = 1 << 10;
        let between = || Look::Between(Default::default());
        let set = |sched: &mut Sched, runtime: u64, now: u64, seen: (Look, u64)| {
            let mut next = Sched {
                runtime: runtime * US,
                dl: Dl::default(),
                ..deadline_task(100)
            };
            next.dl_set_from(sched, now * US, 0, &seen);
            *sched = next;
        };
        // What it is, and what it has as it wakes at 2000, if it slept on.
        let old = deadline_task(100);
        let normal = Sched::default();
        for (first, before) in [(normal, 0), (old, old.dl.deadline)] {
            for (seen, slept) in [
                ((between(), 1), true),
                ((between(), 1), false),
                ((between(), 2), true),
                ((Look::Asleep, 2), true),
            ] {
                let row = format!("{before} {seen:?} {slept}");
                let parts = seen.1 + u64::from(slept);
                let asleep = matches!(seen.0, Look::Asleep);
                let mut sched = first;
                set(&mut sched, 5, 1100, (between(), 1));
                assert_eq!(sched.absolute_deadline(), before, "{row}");
                set(&mut sched, 6, 1101, seen);
                assert_eq!(sched.absolute_deadline(), before, "{row}");
                if !slept {
                    let _ = sched.dl_due(parts, true);
                    assert_eq!(sched.dl.deadline, 1130 * US, "{row}");
                    continue;
                }
                if !asleep {
                    assert_ne!(sched.dl_due(parts, true), Wake::Counted, "{row}");
                }
                assert_eq!(sched.dl.deadline, before, "{row}");
                sched.dl_settle(2000 * US, 0, parts, true);
                assert_eq!(sched.dl.deadline, 2030 * US, "{row}");
                assert_eq!(sched.dl.runtime, 6 << 10, "{row}");
            }
        }
        // Made normal then, it counts to the 0-lag time it had.
        let mut sched = old;
        set(&mut sched, 5, 1100, (between(), 1));
        let mut left = Left::default();
        let mut next = Sched::default();
        next.dl_set_from(&mut sched, 1101 * US, 0, &(between(), 1));
        left.leaves(&sched, 1101 * US, Look::Asleep, None);
        assert_eq!(left.stale, sched.bandwidth() as i64);
        assert_eq!(next.dl.deadline, old.dl.deadline);
        assert!(next.dl_undecided());
    }
    /// One made a deadline task between two parts of a sleep has no runtime
    /// yet, however much CPU time is counted before it tells.
    #[test]
    fn a_task_with_no_period_yet_has_no_runtime_to_pay_with() {
        for (slept, deadline) in [(false, 1130 << 10), (true, 1230 << 10)] {
            let mut sched = Sched {
                dl: Dl::default(),
                ..deadline_task(100)
            };
            let seen = (Look::Between(Default::default()), 1);
            sched.dl_set_from(&mut Sched::default(), 1100 << 10, 100, &seen);
            sched.dl_charge(400);
            assert_eq!((sched.dl.deadline, sched.dl.runtime), (0, 0));
            sched.dl_settle(1200 << 10, 500, 1 + u64::from(slept), true);
            let used = if slept { 0 } else { 400 };
            assert_eq!(sched.dl.deadline, deadline);
            sched.dl_charge(500);
            assert_eq!(sched.dl.runtime, (10 << 10) - used);
        }
    }
    /// A deadline task given other parameters, made normal and then a deadline
    /// task again, all between two parts of a sleep or the last after its
    /// call: it goes on with the deadline it had, or with that of the period
    /// it started if it was awake.
    #[test]
    fn a_task_that_left_between_the_parts_of_a_sleep_comes_back_to_what_it_had() {
        const US: u64 = 1 << 10;
        // Its own deadline is 1030, and the one of its new period 1080.
        for (slept, later, deadline) in [
            (false, false, 1080),
            (true, false, 1230),
            (false, true, 1080),
            (true, true, 1100),
        ] {
            let mut sched = deadline_task(100);
            let mut set = |next: Sched, now: u64, cpu, look, parts| {
                let mut next = next;
                next.dl_set_from(&mut sched, now * US, cpu, &(look, parts));
                sched = next;
                sched
            };
            let between = || Look::Between(Default::default());
            let fresh = Sched {
                dl: Dl::default(),
                ..deadline_task(100)
            };
            let other = Sched {
                runtime: 9 * US,
                ..fresh
            };
            let _ = set(other, 1050, 100, between(), 1);
            let left = set(Sched::default(), 1051, 200, between(), 1);
            assert!(left.dl_undecided());
            let parts = 1 + u64::from(slept);
            let row = format!("{slept} {later}");
            let back = if later {
                let mut told = left;
                told.dl_settle(1060 * US, 300, parts, true);
                assert!(!told.dl_undecided(), "{row}");
                let mut back = fresh;
                back.dl_set_from(&mut told, 1070 * US, 400, &(Look::Awake, parts));
                back
            } else {
                let mut back = set(fresh, 1070, 400, between(), 1);
                assert_eq!(back.dl.deadline, 1030 * US, "{row}");
                back.dl_settle(1200 * US, 400, parts, true);
                back
            };
            assert_eq!(back.dl.deadline, deadline * US, "{row}");
            if !slept {
                // It paid until it left, and not until it came back.
                assert_eq!(back.dl.runtime, (9 << 10) - 100, "{row}");
            }
        }
    }
    /// A task that left between two parts of a sleep counts until the 0-lag
    /// time of the period it has, and for good if it slept past that; or
    /// until that of the period it started, if it was awake. The machine
    /// counting anew takes it off, and once more at that time.
    #[test]
    fn a_task_that_left_between_the_parts_of_a_sleep_counts_as_it_tells() {
        use paludarium_host::{ClockId, Host as _, blocked, switches, testing::RecordingHost};
        const US: u64 = 1 << 10;
        for row in 0..16 {
            let [changed, slept, recounted, returns] = [1, 2, 4, 8].map(|bit| row & bit != 0);
            let row = format!("{changed} {slept} {recounted} {returns}");
            let flag = std::sync::Arc::<blocked::Flag>::default();
            let _attached = blocked::attach(&flag);
            let host = RecordingHost::new();
            let part = || {
                let cancel = std::sync::atomic::AtomicBool::new(false);
                let until = host.clock(ClockId::Monotonic).unwrap() + 1;
                crate::waits::until(&host, ClockId::Monotonic, until, &cancel).unwrap();
            };
            part();
            assert!(matches!(flag.look(), Look::Between(_)), "{row}");
            // Its 0-lag time is over, as is that of a new period, less the
            // CPU time it uses then.
            let mut sched = deadline_task(100);
            if changed {
                let mut next = sched;
                next.runtime = 9 * US;
                next.dl_set_from(&mut sched, 1050 * US, 0, &flag.seen());
                sched = next;
            }
            let share = sched.bandwidth() as i64;
            Sched::default().dl_set_from(&mut sched, 1051 * US, 8 * US, &flag.seen());
            let group = std::sync::Arc::<crate::ThreadGroup>::default();
            let who = (std::sync::Arc::downgrade(&group), 5);
            let mut left = Left::default();
            left.leaves(&sched, 1051 * US, flag.look(), Some(who.clone()));
            assert_eq!(left.taken(1051 * US), share, "{row}");
            let mut off = 0;
            if recounted {
                left.recount(1051 * US);
                assert_eq!(left.taken(1051 * US), 0, "{row}");
                off = share;
            }
            if returns {
                left.returns(&who);
            }
            if slept {
                part();
            }
            switches::over();
            let expected = if slept {
                [share - off; 2]
            } else if !changed {
                [0; 2]
            } else if returns {
                [-off; 2]
            } else {
                [share - off, -off]
            };
            let taken = [1060, 1070].map(|now| left.taken(now * US));
            assert_eq!(taken, expected, "{row}");
        }
    }
    /// Whoever reads what a deadline task has, and however often, before its
    /// sleep, between two parts of it or as it has woken, before a change of
    /// its attributes, after it and after a second one: it reads what one
    /// asleep has until the task tells, and changes nothing of what the task
    /// has in the end.
    #[test]
    fn reads_between_changes_of_a_deadline_task_change_nothing() {
        let look = |name| match name {
            "awake" => Look::Awake,
            "asleep" => Look::Asleep,
            _ => Look::Between(Default::default()),
        };
        for name in ["awake", "asleep", "between"] {
            for sleeps in [false, true] {
                if name == "asleep" && !sleeps {
                    continue;
                }
                for changes in 1..3 {
                    for now in [1010 << 10, 1100 << 10] {
                        let ends = [0, 1, 2, 3, 4, 5, 6, 7].map(|reads| {
                            let mut sched = deadline_task(100);
                            let read = |sched: &mut Sched, at: u32, cpu| {
                                let was = sched.dl.deadline;
                                if reads & 1 << at != 0 {
                                    sched.dl_charge(cpu);
                                }
                                if name != "awake" {
                                    let kept = deadline_task(100).dl.deadline;
                                    assert_eq!(sched.absolute_deadline(), kept);
                                }
                                assert_eq!(sched.dl.deadline, was);
                            };
                            read(&mut sched, 0, 50);
                            for change in 0..changes {
                                let mut next = Sched {
                                    runtime: (9 - change) << 10,
                                    ..deadline_task(100)
                                };
                                let cpu = 100 + change * 100;
                                let moved = next.dl_set_from(
                                    &mut sched,
                                    now + change,
                                    cpu,
                                    &(look(name), 1),
                                );
                                assert!(name == "awake" || moved.is_none());
                                sched = next;
                                read(&mut sched, 1 + change as u32, cpu + 50);
                            }
                            let parts = 1 + u64::from(sleeps);
                            if name != "asleep" {
                                sched.dl.wake = sched.dl_due(parts, true);
                            }
                            sched.dl_charge(500);
                            sched.dl
                        });
                        let row = format!("{name} sleeps {sleeps} {changes} at {now}");
                        assert!(ends.iter().all(|end| *end == ends[0]), "{row}: {ends:?}");
                        let passed = now > 1030 << 10;
                        let anew = passed && (name == "awake" || name == "between" && !sleeps);
                        let (deadline, runtime) = if anew {
                            (now + (30 << 10), (9 << 10) - 400)
                        } else {
                            (1030 << 10, (10 << 10) - 500)
                        };
                        assert_eq!(
                            (ends[0].deadline, ends[0].runtime),
                            (deadline, runtime),
                            "{row}"
                        );
                    }
                }
            }
        }
    }
    /// The CPU time counted since a change between two parts of a sleep still
    /// counts as the task turns out to have slept on, and only once.
    #[test]
    fn cpu_time_counted_since_a_change_is_not_given_back() {
        for (counted, now) in [(false, 1010), (true, 1010), (true, 1100)] {
            let mut was = deadline_task(100);
            let mut sched = Sched {
                runtime: 9 << 10,
                ..was
            };
            let seen = (Look::Between(Default::default()), 1);
            sched.dl_set_from(&mut was, now << 10, 100, &seen);
            if counted {
                sched.dl_charge(400);
            }
            assert_eq!(sched.dl_due(2, true), Wake::Waited);
            sched.dl_charge(500);
            assert_eq!(sched.dl.runtime, (10 << 10) - 500, "{counted} {now}");
        }
    }
    /// A new period gives the relative deadline from now and the whole
    /// runtime; another task has no deadline.
    #[test]
    fn a_new_period_gives_the_deadline_from_now_and_the_whole_runtime() {
        let mut sched = deadline_task(100);
        assert_eq!(sched.absolute_deadline(), 1030 << 10);
        assert_eq!(sched.dl.runtime, 10 << 10);
        sched.policy = SCHED_FIFO;
        assert_eq!(sched.absolute_deadline(), 0);
    }
    /// The clock may read 0 as a program starts (the tests' virtual one).
    #[test]
    fn a_task_made_a_deadline_task_as_the_clock_starts_has_its_runtime() {
        let mut normal = Sched::default();
        let mut made = Sched {
            policy: SCHED_DEADLINE,
            runtime: 500_000,
            deadline: 1_000_000,
            period: 1_000_000,
            ..Sched::default()
        };
        assert_eq!(made.dl_set_from(&mut normal, 0, 0, &AWAKE), Some(1_000_000));
        assert_eq!(made.dl_throttled_until(), None);
    }
    /// A task that leaves the class and comes back before its deadline
    /// keeps that deadline and the runtime it had, as Linux keeps them,
    /// but what it ran in between is not charged; back after its deadline,
    /// it starts a new period.
    #[test]
    fn a_task_back_in_the_class_keeps_its_deadline_until_it_passes() {
        let mut normal = Sched::default();
        let mut made = deadline_task(100);
        made.dl_set_from(&mut normal, 1000 << 10, 0, &AWAKE);
        // It used 4 of its 10, then left.
        let mut left = Sched {
            dl: made.dl,
            ..Sched::default()
        };
        let mut was = made;
        assert_eq!(
            left.dl_set_from(&mut was, 1004 << 10, 4 << 10, &AWAKE),
            Some(0)
        );
        assert_eq!(left.dl.runtime, 6 << 10);
        // Back at 1010, having run 6 more meanwhile.
        let mut was = left;
        let mut back = made;
        assert_eq!(
            back.dl_set_from(&mut was, 1010 << 10, 10 << 10, &AWAKE),
            Some(1030 << 10)
        );
        assert_eq!((back.dl.deadline, back.dl.runtime), (1030 << 10, 6 << 10));
        back.dl_charge(12 << 10);
        assert_eq!(back.dl.runtime, 4 << 10);
        // Back after its deadline: a new period.
        let mut was = left;
        let mut late = made;
        late.dl_set_from(&mut was, 1050 << 10, 50 << 10, &AWAKE);
        assert_eq!((late.dl.deadline, late.dl.runtime), (1080 << 10, 10 << 10));
    }

    /// `sched_setattr` starts a new period for a task made a deadline task
    /// or given new parameters past its deadline; one given new parameters
    /// before it keeps it, and the same attributes again keep everything.
    #[test]
    fn setattr_starts_a_new_period_only_for_new_parameters_past_the_deadline() {
        let mut normal = Sched::default();
        let mut made = deadline_task(100);
        assert_eq!(
            made.dl_set_from(&mut normal, 2000 << 10, 0, &AWAKE),
            Some(2030 << 10)
        );
        assert_eq!(made.dl.runtime, 10 << 10);
        // New parameters before the deadline: it is kept.
        let mut was = made;
        let mut longer = Sched {
            period: 200 << 10,
            ..made
        };
        assert_eq!(longer.dl_set_from(&mut was, 2010 << 10, 0, &AWAKE), None);
        assert_eq!(longer.dl.deadline, 2030 << 10);
        // Past it: a new period from now.
        let mut was = longer;
        let mut shorter = Sched {
            period: 50 << 10,
            ..longer
        };
        assert_eq!(
            shorter.dl_set_from(&mut was, 2040 << 10, 0, &AWAKE),
            Some(2070 << 10)
        );
        // The same attributes again, past the deadline, keep it.
        let mut was = shorter;
        let mut same = shorter;
        assert_eq!(same.dl_set_from(&mut was, 2080 << 10, 0, &AWAKE), None);
        assert_eq!(same.dl.deadline, 2070 << 10);
        // Leaving the policy takes the deadline away from its waits.
        let mut was = shorter;
        let mut fifo = Sched {
            policy: SCHED_FIFO,
            ..shorter
        };
        assert_eq!(fifo.dl_set_from(&mut was, 2080 << 10, 0, &AWAKE), Some(0));
    }

    /// The CPU it uses comes off its runtime. With none left it is throttled
    /// until its next period, which moves the deadline on by a period and
    /// gives the runtime again, as many times as it takes; a deadline left
    /// behind then starts a new period.
    #[test]
    fn a_task_out_of_runtime_waits_for_its_next_period() {
        let mut sched = deadline_task(100);
        sched.dl_charge(4 << 10);
        assert_eq!(sched.dl.runtime, 6 << 10);
        assert_eq!(sched.dl_throttled_until(), None);
        sched.dl_charge(10 << 10);
        // Its period started at 1000: the next one starts at 1100.
        assert_eq!(sched.dl_throttled_until(), Some(1100 << 10));
        sched.dl_replenish(1100 << 10);
        assert_eq!(
            (sched.dl.deadline, sched.dl.runtime),
            (1130 << 10, 10 << 10)
        );
        assert_eq!(sched.dl_throttled_until(), None);
        // 21 used of 10 left: two periods on, with 9 left.
        sched.dl_charge(31 << 10);
        assert_eq!(sched.dl_throttled_until(), Some(1200 << 10));
        sched.dl_replenish(1200 << 10);
        assert_eq!((sched.dl.deadline, sched.dl.runtime), (1330 << 10, 9 << 10));
        // Replenished late, the deadline is still behind: a new period.
        sched.dl_charge(41 << 10);
        sched.dl_replenish(2000 << 10);
        assert_eq!(
            (sched.dl.deadline, sched.dl.runtime),
            (2030 << 10, 10 << 10)
        );
        // Another task's CPU time counts for nothing.
        let mut other = Sched::default();
        other.dl_charge(5000);
        assert_eq!(other.dl, Dl::default());
        assert_eq!(other.dl_throttled_until(), None);
    }

    /// What a task's thread uses, stopped until its next period, does not
    /// come off the runtime that gives, also when it was given other
    /// attributes meanwhile. What it uses before it has stopped does, though
    /// another task's question has counted all its runtime by then.
    #[test]
    fn only_a_task_that_has_stopped_pays_for_nothing() {
        let mut sched = deadline_task(100);
        sched.dl_charge(12 << 10);
        assert_eq!(sched.dl.runtime, -(2 << 10));
        sched.dl_charge(13 << 10);
        assert_eq!(sched.dl.runtime, -(3 << 10));
        sched.dl.stopped = true;
        sched.dl_charge(40 << 10);
        assert_eq!((sched.dl.runtime, sched.dl.cpu), (-(3 << 10), 40 << 10));
        let mut renewed = sched;
        renewed.dl_new_period(1050 << 10, 41 << 10);
        renewed.dl_charge(50 << 10);
        assert_eq!((renewed.dl.runtime, renewed.dl.cpu), (10 << 10, 50 << 10));
        sched.dl_replenish(1100 << 10);
        sched.dl.stopped = false;
        sched.dl_charge(41 << 10);
        assert_eq!((sched.dl.deadline, sched.dl.runtime), (1130 << 10, 6 << 10));
    }

    /// A throttled task's wakeup changes nothing: it is up to its next
    /// period.
    #[test]
    fn a_throttled_task_wakes_with_its_deadline_as_it_was() {
        let mut sched = deadline_task(100);
        sched.dl_wake(2000 << 10, 10 << 10);
        assert_eq!((sched.dl.deadline, sched.dl.runtime), (1030 << 10, 0));
        assert_eq!(sched.dl_throttled_until(), Some(1100 << 10));
    }

    /// A wakeup past the deadline starts a new period, as one does with
    /// more runtime left than the time to the deadline allows; one that can
    /// still use what it has keeps it.
    #[test]
    fn a_wakeup_too_late_for_its_runtime_starts_a_new_period() {
        let mut sched = deadline_task(30);
        sched.dl_wake(1000 << 10, 0);
        assert_eq!(
            (sched.dl.deadline, sched.dl.runtime),
            (1030 << 10, 10 << 10)
        );
        // 2 left over 10 to go is less than 10 over 30: it keeps them.
        sched.dl_wake(1020 << 10, 8 << 10);
        assert_eq!((sched.dl.deadline, sched.dl.runtime), (1030 << 10, 2 << 10));
        // 10 left over 20 to go is more: a new period.
        let mut fresh = deadline_task(30);
        fresh.dl_wake(1010 << 10, 0);
        assert_eq!(
            (fresh.dl.deadline, fresh.dl.runtime),
            (1040 << 10, 10 << 10)
        );
        // Past the deadline: a new period.
        sched.dl_wake(1060 << 10, 8 << 10);
        assert_eq!(
            (sched.dl.deadline, sched.dl.runtime),
            (1090 << 10, 10 << 10)
        );
    }

    /// A task whose deadline is shorter than its period keeps a deadline
    /// not yet passed as it wakes, with its runtime cut to what its density
    /// allows by then; past it, it starts a new period.
    #[test]
    fn a_constrained_task_keeps_its_deadline_with_less_runtime() {
        let mut sched = deadline_task(100);
        sched.dl_wake(1015 << 10, 0);
        assert_eq!(sched.dl.deadline, 1030 << 10);
        // A third of the 15 left, in 20-bit fixed point: just under 5.
        assert_eq!(sched.dl.runtime, (5 << 10) - 1);
        // Past it, it waits for its next period, which gives a whole one.
        sched.dl_wake(1040 << 10, 0);
        assert_eq!(sched.dl_throttled_until(), Some(1100 << 10));
        sched.dl_replenish(1100 << 10);
        assert_eq!(
            (sched.dl.deadline, sched.dl.runtime),
            (1130 << 10, 10 << 10)
        );
        // Past the next period too: a new one.
        sched.dl_wake(1210 << 10, 0);
        assert_eq!(
            (sched.dl.deadline, sched.dl.runtime),
            (1240 << 10, 10 << 10)
        );
    }

    const AWAKE: (Look, u64) = (Look::Awake, 0);

    /// A task made a deadline task pays for the CPU time it used since where
    /// the host measures that, also if it slept, and for none of the sleep
    /// where the time stands in for it.
    #[test]
    fn a_task_made_a_deadline_task_pays_for_what_is_measured() {
        // Whether it slept, whether the host measures, and what it pays.
        for (slept, measured, pays) in [
            (true, true, 4),
            (true, false, 0),
            (false, true, 4),
            (false, false, 6),
        ] {
            let mut made = deadline_task(30);
            made.dl_set_from(&mut Sched::default(), 1000 << 10, 0, &AWAKE);
            // 6 later it has used 4, or the time is all there is to tell.
            let cpu = if measured { 4 } else { 6 };
            made.dl_settle(1006 << 10, cpu << 10, u64::from(slept), measured);
            made.dl_charge(cpu << 10);
            let period = if slept && !measured { 1036 } else { 1030 };
            assert_eq!(
                (made.dl.deadline, made.dl.runtime, made.dl.wake),
                (period << 10, (10 - pays) << 10, Wake::Counted),
                "{slept} {measured}"
            );
        }
    }

    /// What Linux 7.4 gave a sleeping task that another made a deadline task
    /// or gave new parameters: what it had until it wakes, and then a new
    /// period, unless its old deadline is still to come.
    #[test]
    fn attributes_set_while_a_task_sleeps_count_from_its_wake_up() {
        let mut normal = Sched::default();
        let mut made = deadline_task(100);
        made.dl = Dl::default();
        assert_eq!(
            made.dl_set_from(&mut normal, 1000 << 10, 0, &(Look::Asleep, 0)),
            None
        );
        assert_eq!((made.dl.deadline, made.dl.runtime), (0, 0));
        made.dl_wake(1060 << 10, 0);
        assert_eq!(
            (made.dl.deadline, made.dl.runtime, made.dl.wake),
            (1090 << 10, 10 << 10, Wake::Counted)
        );
        // New parameters before the deadline: it is kept, as it wakes too.
        let mut was = made;
        was.dl.runtime = 1 << 10;
        let mut longer = Sched {
            period: 200 << 10,
            ..was
        };
        assert_eq!(
            longer.dl_set_from(&mut was, 1070 << 10, 0, &(Look::Asleep, 0)),
            None
        );
        longer.dl_wake(1075 << 10, 0);
        assert_eq!(
            (longer.dl.deadline, longer.dl.runtime),
            (1090 << 10, 1 << 10)
        );
        // Past it: kept until it wakes, here before its next period.
        let mut was = longer;
        let mut shorter = Sched {
            period: 100 << 10,
            ..was
        };
        assert_eq!(
            shorter.dl_set_from(&mut was, 1100 << 10, 0, &(Look::Asleep, 0)),
            None
        );
        assert_eq!(
            (shorter.dl.deadline, shorter.dl.runtime),
            (1090 << 10, 1 << 10)
        );
        shorter.dl_wake(1110 << 10, 0);
        assert_eq!(shorter.dl_throttled_until(), Some(1160 << 10));
    }

    #[test]
    fn a_task_made_takes_its_makers_slack_as_its_default() {
        let mut parent = Sched::default();
        assert_eq!(
            (parent.slack, parent.default_slack),
            (TIMER_SLACK, TIMER_SLACK)
        );
        parent.set_slack(4000);
        let (mut child, _) = parent.forked(0).unwrap();
        assert_eq!((child.slack, child.default_slack), (4000, 4000));
        child.set_slack(7);
        assert_eq!(child.slack, 7);
        child.set_slack(0);
        assert_eq!(child.slack, 4000);
        // A real-time task has none.
        let mut fifo = Sched {
            policy: SCHED_FIFO,
            priority: 1,
            ..parent
        };
        fifo.set_slack(5);
        assert_eq!(fifo.slack, 0);
    }
}
