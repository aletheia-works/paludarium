//! POSIX per-process timers (`timer_create` and family). Deadlines of the
//! wall clocks are kept on the monotonic clock, but for those Linux keeps
//! on the realtime clock: an absolute expiry on any of them, and a relative
//! one on `CLOCK_REALTIME_ALARM` or `CLOCK_TAI` ([`PosixTimer::wall`]); a
//! relative `CLOCK_REALTIME` timer runs on the monotonic clock, as Linux's
//! `__hrtimer_setup` makes it. Those of the boot-time clocks are kept
//! on the boot-time clock, so that a suspension of the host counts towards
//! them. Those of the CPU-time clocks are kept in that CPU time, as Linux's
//! `cpu_timer` expiry is.
use std::collections::BTreeMap;

use paludarium_types::Errno;

use crate::ThreadState;
use crate::signals::{PendingSignal, SI_TIMER, TimerSignal};
use crate::sigpending::Share;

/// The clock a timer runs on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum TimerClock {
    #[default]
    Monotonic,
    Realtime,
    /// `CLOCK_BOOTTIME` and `CLOCK_BOOTTIME_ALARM`: the deadline is on the
    /// boot-time clock, which counts the time the host was suspended.
    Boottime,
    /// `CLOCK_PROCESS_CPUTIME_ID`: the process's CPU time.
    Process,
    /// `CLOCK_THREAD_CPUTIME_ID`: the CPU time of the thread that created
    /// the timer. No task has ID 0, so `Thread(0)` names none.
    Thread(u32),
    /// Another process's CPU time, kept as the process rather than its ID,
    /// which another process may have once it is reaped; that process's
    /// checkpoints expire it ([`Timers::expire_foreign`]).
    OtherProcess(crate::processes::TaskRef),
}
impl TimerClock {
    pub(crate) fn is_cpu(self) -> bool {
        matches!(
            self,
            Self::Process | Self::Thread(_) | Self::OtherProcess(_)
        )
    }
}

/// What `/proc/<pid>/timers` shows of a timer, as Linux's `do_timer_create`
/// records it: the signal number given, also for `SIGEV_NONE`
/// (`sigq.info.si_signo`), the notification as given (`it_sigev_notify`),
/// and the clock ID as given (`it_clock`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Shown {
    pub signal: i32,
    pub notify: u32,
    pub clock: i32,
}

/// One timer. `signal` is `None` for `SIGEV_NONE`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PosixTimer {
    pub clock: TimerClock,
    pub signal: Option<i32>,
    /// SIGEV_THREAD_ID: the thread the signal goes to (Linux's `it_pid`).
    pub thread: Option<crate::processes::TaskRef>,
    pub value: u64,
    /// Whether this arming's deadline is on the realtime clock, which a
    /// set of the host's clock moves it with, rather than on the monotonic
    /// one: a `CLOCK_REALTIME`-family timer armed with `TIMER_ABSTIME`, or
    /// relative on `CLOCK_REALTIME_ALARM` or `CLOCK_TAI`, which
    /// `alarm_timer_arm` and the TAI hrtimer base keep on their clock.
    pub wall: bool,
    pub deadline: Option<u64>,
    pub interval: u64,
    /// Expirations missed while the previous signal was still pending.
    pub overrun: i32,
    /// Its signal, kept aside while it is ignored, with that signal's
    /// overrun: Linux's `signal->ignored_posix_timers`, which takes a periodic timer's
    /// signal that would be dropped as ignored, as it is sent or as
    /// `sigaction` makes it ignored, until `sigaction` no longer ignores it
    /// ([`Timers::take_aside`]).
    pub aside: Option<i32>,
    /// How many times `timer_settime` has set it (Linux's
    /// `it_signal_seq`). Each expiry stamps its signal with it, and one
    /// still pending is stamped again ([`TimerSignal::seq`]); a signal taken
    /// with an earlier stamp, or once the timer is deleted, is dropped as
    /// Linux's `posixtimer_deliver_signal` drops it
    /// ([`Timers::is_current`]).
    pub seq: u64,
    /// The stamp of the signal kept aside ([`Self::aside`]).
    pub aside_seq: u64,
    /// What `/proc/<pid>/timers` shows of it.
    pub shown: Shown,
}

/// The timers of one process: not inherited by `fork`, deleted by `exec`.
#[derive(Debug, Default)]
pub(crate) struct Timers {
    /// Where the search for a free ID starts: Linux's
    /// `next_posix_timer_id`, a counter that goes on past `INT_MAX`, of
    /// which an ID is the low 31 bits.
    next: u32,
    /// `PR_TIMER_CREATE_RESTORE_IDS`: `timer_create` takes the ID its
    /// caller wrote where the ID goes. A fork starts without it, and exec
    /// turns it off.
    restore_ids: bool,
    /// How many timers have been made, and when each was, which
    /// [`Self::listed`] orders them by, with its part in its maker's queued
    /// signals, which its signal shares while one is pending.
    made: u64,
    born: BTreeMap<i32, (u64, Share)>,
    table: BTreeMap<i32, PosixTimer>,
}

impl Timers {
    /// A new timer, with the ID `requested` (`EBUSY` if a timer has it),
    /// after which the search for a free ID goes on; or, with none
    /// requested, the first free ID from there, which comes round to 0
    /// past `INT_MAX` (`EAGAIN` once every ID is in use).
    pub(crate) fn add(
        &mut self,
        timer: PosixTimer,
        requested: Option<i32>,
        share: Share,
    ) -> Result<i32, Errno> {
        let id = match requested {
            Some(id) if self.table.contains_key(&id) => return Err(Errno(16)), // EBUSY
            Some(id) => {
                self.next = (id as u32).wrapping_add(1);
                id
            }
            None => (0..=i32::MAX as u32)
                .map(|_| {
                    let id = (self.next & i32::MAX as u32) as i32;
                    self.next = self.next.wrapping_add(1);
                    id
                })
                .find(|id| !self.table.contains_key(id))
                .ok_or(Errno::EAGAIN)?,
        };
        self.table.insert(id, timer);
        self.born.insert(id, (self.made, share));
        self.made += 1;
        Ok(id)
    }
    /// A new timer with the first free ID ([`Self::add`]).
    #[cfg(test)]
    pub(crate) fn create(&mut self, timer: PosixTimer) -> Result<i32, Errno> {
        self.add(timer, None, Share::Unasked)
    }
    pub(crate) fn restore_ids(&self) -> bool {
        self.restore_ids
    }
    pub(crate) fn set_restore_ids(&mut self, on: bool) {
        self.restore_ids = on;
    }
    pub(crate) fn get_mut(&mut self, id: i32) -> Result<&mut PosixTimer, Errno> {
        self.table.get_mut(&id).ok_or(Errno::EINVAL)
    }
    pub(crate) fn delete(&mut self, id: i32) -> Result<(), Errno> {
        self.born.remove(&id);
        self.table.remove(&id).map(|_| ()).ok_or(Errno::EINVAL)
    }
    /// exec: every timer goes and IDs are no longer restored, but the
    /// search for a free ID goes on where it was.
    pub(crate) fn clear(&mut self) {
        self.table.clear();
        self.born.clear();
        self.restore_ids = false;
    }
    /// Thread `tid` joins the process: a timer that signals an earlier
    /// thread of that ID, or is on its CPU clock, is that thread's alone
    /// (Linux keeps its `struct pid`, whose thread is gone), and names no
    /// thread (ID 0) from now on. It is done as a thread joins, not as one
    /// ends, since members and CPU times are looked up by ID alone: until
    /// another takes the ID both find nothing, and then this one place sets
    /// the signal and the clock right.
    pub(crate) fn forget_thread(&mut self, tid: u32) {
        for timer in self.table.values_mut() {
            if let Some(thread) = timer.thread.as_mut().filter(|thread| thread.id == tid) {
                *thread = crate::processes::TaskRef::default();
            }
            if timer.clock == TimerClock::Thread(tid) {
                timer.clock = TimerClock::Thread(0);
            }
        }
    }
    /// The timers `/proc/<pid>/timers` lists, newest first, as Linux's
    /// `signal->posix_timers` list puts each new one at its head.
    /// One whose signal is kept aside ([`PosixTimer::aside`]) is listed too:
    /// Linux's `ignored_posix_timers` holds it by a node of its own, and it
    /// stays on `posix_timers`.
    pub(crate) fn listed(&self) -> Vec<(i32, PosixTimer)> {
        let mut listed: Vec<(i32, PosixTimer)> =
            self.table.iter().map(|(&id, timer)| (id, *timer)).collect();
        listed.sort_by_key(|(id, _)| std::cmp::Reverse(self.born.get(id).map(|(made, _)| *made)));
        listed
    }
    pub(crate) fn get(&self, id: i32) -> Result<&PosixTimer, Errno> {
        self.table.get(&id).ok_or(Errno::EINVAL)
    }
    /// Whether a timer's signal is of its timer's current setting, and so
    /// delivered as it is taken: not one queued before `timer_settime` set
    /// it again, nor one of a deleted timer.
    pub(crate) fn is_current(&self, signal: &TimerSignal) -> bool {
        self.sent(signal)
            && self
                .table
                .get(&signal.id)
                .is_some_and(|timer| timer.seq == signal.seq)
    }
    /// Whether the timer that sent `signal` is still there, not deleted, nor
    /// another in its place with its ID.
    fn sent(&self, signal: &TimerSignal) -> bool {
        let made = self.born.get(&signal.id).map(|(made, _)| *made);
        made == Some(signal.made)
    }
    /// The next deadline on the monotonic clock, the boot-time clock being
    /// `suspended` ahead of it and the realtime clock `real` (which may be
    /// behind).
    pub(crate) fn next_deadline(&self, suspended: u64, real: i64) -> Option<u64> {
        self.table
            .values()
            .filter(|t| !t.clock.is_cpu() && !(t.wall && t.signal.is_none()))
            .filter_map(|t| match t.clock {
                TimerClock::Boottime => t.deadline.map(|d| d.saturating_sub(suspended)),
                _ if t.wall => t
                    .deadline
                    .map(|d| d.saturating_add_signed(real.saturating_neg())),
                _ => t.deadline,
            })
            .min()
    }
    /// Whether a timer whose deadline is on the realtime clock is armed to
    /// send a signal, so that a set of the clock has to be looked for.
    pub(crate) fn wall_armed(&self) -> bool {
        self.table
            .values()
            .any(|t| t.wall && t.deadline.is_some() && t.signal.is_some())
    }
    /// The next deadline on the boot-time clock of a timer that sends a
    /// signal.
    pub(crate) fn next_boot_deadline(&self) -> Option<u64> {
        self.table
            .values()
            .filter(|t| t.clock == TimerClock::Boottime && t.signal.is_some())
            .filter_map(|t| t.deadline)
            .min()
    }
    /// Whether a timer on a CPU-time clock is armed to send a signal, so
    /// that checkpoints have to bring the CPU time up to date for it
    /// (Linux never arms a `SIGEV_NONE` one).
    pub(crate) fn cpu_armed(&self) -> bool {
        self.table.values().any(|t| {
            matches!(t.clock, TimerClock::Process | TimerClock::Thread(_))
                && t.signal.is_some()
                && t.deadline.is_some()
        })
    }
    /// Whether a timer on process `task`'s CPU time is armed to send a
    /// signal, so that that process's checkpoints have to look at it. A
    /// timer on an earlier process its ID named is not on its time.
    pub(crate) fn foreign_armed(&self, task: crate::processes::TaskRef) -> bool {
        self.table.values().any(|t| {
            t.clock == TimerClock::OtherProcess(task) && t.signal.is_some() && t.deadline.is_some()
        })
    }
    /// As [`Self::expire`], for the timers on process `task`'s CPU time,
    /// which is `cpu`: Linux's tick of that process expires them, and not
    /// those on an earlier process its ID named.
    pub(crate) fn expire_foreign(
        &mut self,
        pending: &mut ThreadState,
        task: crate::processes::TaskRef,
        cpu: u64,
        queues: impl Fn(i32, Option<u32>) -> bool,
    ) -> Vec<Directed> {
        self.expire_by(
            pending,
            |timer| {
                (timer.clock == TimerClock::OtherProcess(task) && timer.signal.is_some())
                    .then_some(cpu)
            },
            queues,
        )
    }
    /// Queues the signal of every timer due at `now`, on the monotonic
    /// clock, at `now` and `suspended` on the boot-time clock, or at `now`
    /// and `real` on the realtime clock, into `pending`. An
    /// expiry while the timer's last signal is still pending counts as an
    /// overrun of that signal instead, as on Linux. The signals of
    /// SIGEV_THREAD_ID timers are returned with their thread instead, for
    /// that thread's inbox.
    ///
    /// `queues` says, for a signal and the thread a timer sends it to (none
    /// for the process), whether Linux's `prepare_signal` queues it: one it
    /// would drop as ignored is kept aside if the timer is periodic, and
    /// dropped if not, as `posixtimer_send_sigqueue` does.
    pub(crate) fn expire(
        &mut self,
        pending: &mut ThreadState,
        now: u64,
        (suspended, real): (u64, i64),
        queues: impl Fn(i32, Option<u32>) -> bool,
    ) -> Vec<Directed> {
        self.expire_by(
            pending,
            |timer| match timer.clock {
                TimerClock::Boottime => Some(now.saturating_add(suspended)),
                // A `SIGEV_NONE` one is never armed on Linux, so nothing
                // expires it: it is looked at as it is read, which a set of
                // the clock back can show it time left again by.
                _ if timer.wall && timer.signal.is_none() => None,
                _ if timer.wall => Some(now.saturating_add_signed(real)),
                clock => (!clock.is_cpu()).then_some(now),
            },
            queues,
        )
    }
    /// As [`Self::expire`], for the timers on the CPU-time clocks: the
    /// process's CPU time is `process`, and `thread` gives a live thread's
    /// (the timers of a thread that has exited never expire, as Linux
    /// removes them from their queue). A `SIGEV_NONE` timer is never armed
    /// on Linux, and is only moved on when it is read.
    pub(crate) fn expire_cpu(
        &mut self,
        pending: &mut ThreadState,
        process: u64,
        thread: impl Fn(u32) -> Option<u64>,
        queues: impl Fn(i32, Option<u32>) -> bool,
    ) -> Vec<Directed> {
        self.expire_by(
            pending,
            |timer| match timer.clock {
                _ if timer.signal.is_none() => None,
                TimerClock::Process => Some(process),
                TimerClock::Thread(tid) => thread(tid),
                TimerClock::Monotonic
                | TimerClock::Realtime
                | TimerClock::Boottime
                | TimerClock::OtherProcess(_) => None,
            },
            queues,
        )
    }
    /// Expires the timers for which `now` gives the time of their clock.
    fn expire_by(
        &mut self,
        pending: &mut ThreadState,
        now: impl Fn(&PosixTimer) -> Option<u64>,
        queues: impl Fn(i32, Option<u32>) -> bool,
    ) -> Vec<Directed> {
        let mut directed = Vec::new();
        let born = &self.born;
        let of = |id| born.get(&id).cloned().unwrap_or_default();
        for (&id, timer) in &mut self.table {
            let Some(now) = now(timer) else {
                continue;
            };
            let Some(deadline) = timer.deadline.filter(|&d| now >= d) else {
                continue;
            };
            // A one-shot timer (interval 0) expires once and disarms.
            let expirations = match (now - deadline).checked_div(timer.interval) {
                None => {
                    timer.deadline = None;
                    1
                }
                Some(missed) => {
                    let n = missed + 1;
                    timer.deadline = n
                        .checked_mul(timer.interval)
                        .and_then(|delta| deadline.checked_add(delta));
                    n
                }
            };
            let Some(number) = timer.signal else {
                continue;
            };
            let (made, share) = of(id);
            let mut missed = i32::try_from(expirations - 1).unwrap_or(i32::MAX);
            let thread = timer.thread.map(|thread| thread.id);
            let queued = queues(number, thread);
            if let Some(aside) = timer.aside {
                // Kept aside, the signal counts the expiry as an overrun, as
                // a pending one does.
                let overrun = aside.saturating_add(missed).saturating_add(1);
                timer.overrun = overrun;
                if !queued {
                    timer.aside = Some(overrun);
                    timer.aside_seq = timer.seq;
                    continue;
                }
                // Blocked since it was ignored: it is pending again, as
                // Linux moves it back from the ignored list.
                timer.aside = None;
                missed = overrun;
            }
            if let Some(tid) = thread {
                timer.overrun = missed;
                directed.push(Directed {
                    tid,
                    signal: PendingSignal {
                        timer: Some(TimerSignal {
                            id,
                            made,
                            overrun: missed,
                            value: timer.value,
                            seq: timer.seq,
                            periodic: timer.interval != 0,
                        }),
                        share,
                        ..PendingSignal::thread(number, SI_TIMER)
                    },
                    queued,
                });
                continue;
            }
            let signal = TimerSignal {
                id,
                made,
                overrun: missed,
                value: timer.value,
                seq: timer.seq,
                periodic: timer.interval != 0,
            };
            if let Some(queued) = pending
                .pending
                .iter_mut()
                .find_map(|s| s.timer.as_mut().filter(|t| t.same_timer(&signal)))
            {
                queued.expire_again(&signal);
                timer.overrun = queued.overrun;
                continue;
            }
            if !queued {
                timer.aside = (timer.interval != 0).then_some(missed);
                if timer.aside.is_some() {
                    timer.overrun = missed;
                    timer.aside_seq = timer.seq;
                }
                continue;
            }
            timer.overrun = missed;
            pending.pending.push(PendingSignal {
                timer: Some(signal),
                share,
                ..PendingSignal::user(number, SI_TIMER)
            });
        }
        directed
    }
    /// Records the overrun the signal of timer `id` ended up with.
    pub(crate) fn set_overrun(&mut self, id: i32, overrun: i32) {
        if let Some(timer) = self.table.get_mut(&id) {
            timer.overrun = overrun;
        }
    }
    /// Keeps aside a timer's signal, with its overrun and stamp, which was
    /// not queued or was taken away as ignored, if the timer is still there
    /// to send that signal and was periodic as it sent it
    /// (`posixtimer_sig_ignore`); it is dropped if not.
    pub(crate) fn set_aside(&mut self, signal: TimerSignal, number: i32) {
        if self.sent(&signal)
            && let Some(timer) = self.table.get_mut(&signal.id)
            && timer.signal == Some(number)
            && signal.periodic
        {
            timer.aside = Some(signal.overrun);
            timer.aside_seq = signal.seq;
            timer.overrun = signal.overrun;
        }
    }
    /// Takes the signals kept aside of the timers that send signal `number`,
    /// which is no longer ignored, each with the thread it is for, if any
    /// (`posixtimer_sig_unignore`).
    pub(crate) fn take_aside(&mut self, number: i32) -> Vec<(Option<u32>, PendingSignal)> {
        let mut taken = Vec::new();
        let born = &self.born;
        let of = |id| born.get(&id).cloned().unwrap_or_default();
        for (&id, timer) in &mut self.table {
            if timer.signal != Some(number) {
                continue;
            }
            let Some(overrun) = timer.aside.take() else {
                continue;
            };
            let (made, share) = of(id);
            let signal = TimerSignal {
                id,
                made,
                overrun,
                value: timer.value,
                seq: timer.aside_seq,
                periodic: true,
            };
            let base = if timer.thread.is_some() {
                PendingSignal::thread(number, SI_TIMER)
            } else {
                PendingSignal::user(number, SI_TIMER)
            };
            taken.push((
                timer.thread.map(|thread| thread.id),
                PendingSignal {
                    timer: Some(signal),
                    share,
                    ..base
                },
            ));
        }
        taken
    }
}

/// The signal of a SIGEV_THREAD_ID timer, for thread `tid`'s inbox; `queued`
/// is false when Linux's `prepare_signal` drops it as ignored, so that it
/// only adds to the overrun of the timer's signal pending there, if one is,
/// and is kept aside if not.
#[derive(Debug)]
pub(crate) struct Directed {
    pub tid: u32,
    pub signal: PendingSignal,
    pub queued: bool,
}
