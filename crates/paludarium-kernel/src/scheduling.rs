//! Each thread's scheduling attributes and I/O priority, as Linux keeps them
//! in `task_struct`: the policy and real-time priority `sched_setscheduler`,
//! `sched_setparam` and `sched_setattr` set (with `SCHED_DEADLINE`'s
//! parameters, the normal policy's custom slice and the utilization clamps),
//! `SCHED_RESET_ON_FORK`, and the I/O priority `ioprio_set` gives the task's
//! I/O context. They are kept and reported, and inherited as Linux's
//! `sched_fork` and `copy_io` pass them on; the host still schedules every
//! guest thread as a normal one.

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
    /// When, in nanoseconds of the monotonic clock, `sched_setattr` last
    /// made the thread a deadline task or changed its deadline parameters:
    /// where its periods start ([`Self::absolute_deadline`]).
    pub dl_start: u64,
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
            dl_start: 0,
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
    /// A deadline task's absolute deadline at `now`, which orders it among
    /// the waiters for a priority-inheritance lock; 0 for another task.
    /// The emulator uses up no runtime, so the deadline is that of the
    /// period `now` falls in, counted from [`Self::dl_start`], as for a task
    /// that uses its runtime in every period: Linux moves it on by one
    /// period at each replenishment, and to `now` plus the relative deadline
    /// at a wakeup past it, which the emulator does not follow yet.
    pub(crate) fn absolute_deadline(&self, now: u64) -> u64 {
        if !self.deadline_policy() || self.period == 0 {
            return 0;
        }
        let first = self.dl_start.saturating_add(self.deadline);
        if now < first {
            return first;
        }
        let periods = (now - first) / self.period + 1;
        first.saturating_add(periods.saturating_mul(self.period))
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
/// `EPERM` for a thread that may not run on every CPU and `EBUSY` when the
/// bandwidth of every deadline task would pass `capacity` (the deadline
/// servers' share and the others' already taken off).
pub(crate) fn set(
    target: &Target,
    attr: &Attr,
    may_nice: bool,
    others_bandwidth: u64,
    capacity: u64,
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
    if !may_nice && policy == SCHED_DEADLINE && !target.every_cpu {
        return Err(Errno::EPERM);
    }
    if policy == SCHED_DEADLINE && attr.flags & FLAG_SUGOV == 0 {
        let period = if attr.period == 0 {
            attr.deadline
        } else {
            attr.period
        };
        let wanted = ratio(period, attr.runtime);
        let unchanged_bandwidth = current.deadline_policy() && wanted == current.bandwidth();
        if !unchanged_bandwidth && others_bandwidth + wanted > capacity {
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

    /// A deadline task's deadline is that of the period the time falls in,
    /// counted from when it became one; another task has none.
    #[test]
    fn a_deadline_tasks_deadline_is_that_of_the_period_now_falls_in() {
        let mut sched = Sched {
            policy: SCHED_DEADLINE,
            runtime: 10,
            deadline: 30,
            period: 100,
            dl_start: 1000,
            ..Sched::default()
        };
        assert_eq!(sched.absolute_deadline(1000), 1030);
        assert_eq!(sched.absolute_deadline(1029), 1030);
        assert_eq!(sched.absolute_deadline(1030), 1130);
        assert_eq!(sched.absolute_deadline(1345), 1430);
        sched.policy = SCHED_FIFO;
        assert_eq!(sched.absolute_deadline(1345), 0);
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
