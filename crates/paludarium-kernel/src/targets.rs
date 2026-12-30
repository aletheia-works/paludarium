//! Which thread a signal wakes, as Linux's `complete_signal` chooses it. Each
//! thread has a [`Tif`], which others read and set without its
//! [`crate::ThreadState`], and a thread group lists its threads' in
//! [`Targets`]. A thread takes the process's signals in only as its own says
//! ([`crate::ThreadGroup::drain_process`]).
//!
//! [`Targets`]' lock is a leaf: whoever holds it takes no other lock and lets
//! go of nothing but a [`Tif`], so it may be taken under any
//! ([`crate::ThreadGroup::sending`] has the order of the others). A send takes
//! it under an inbox's queue's, and a thread that is made under the members'.
//! What waits for a signal (a signal
//! file, `rt_sigtimedwait`, an io_uring poll) is told of it by the wake tokens
//! alone, which take no lock.
use paludarium_host::blocked::Flag;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::signals;

/// What `wants_signal` reads of a thread, with its `TIF_SIGPENDING`.
#[derive(Default)]
pub(crate) struct Tif {
    /// The signals it blocks, as it last told ([`crate::ThreadGroup::settle_mask`]).
    blocked: AtomicU64,
    /// Those of them it waits for (`rt_sigtimedwait`), which it blocks no
    /// more meanwhile, where Linux keeps them in `real_blocked`.
    waited: AtomicU64,
    /// It is to look at the process's signals: one was sent it was chosen
    /// for, or it may take one it could not before (`recalc_sigpending`).
    look: AtomicU64,
    /// A signal it may take is in its own hands, and not delivered yet.
    held: AtomicBool,
    /// It is in a group stop, or in a ptrace stop its tracer has not ended.
    halted: AtomicBool,
    trapped: AtomicBool,
    /// Its tracer has it stop, and no stop of it has begun since
    /// (`JOBCTL_TRAP_STOP`).
    trap: AtomicBool,
    /// How many traces have it as theirs: it is traced (`t->ptrace`) if any
    /// does.
    traced: AtomicU32,
    /// Whether it waits in the host, so that it is not `task_curr`.
    asleep: Arc<Flag>,
    /// It is in a wait only a fatal signal ends, which looks around now and
    /// then: it sleeps all along.
    killable: AtomicBool,
    /// It is in a wait Linux's task sleeps `TASK_KILLABLE` in, which
    /// `/proc` shows as `D (disk sleep)` ([`Self::sleep_uninterruptible`]).
    uninterruptible: AtomicBool,
    /// What wakes it from such a wait.
    wake: Arc<AtomicBool>,
    /// Its own pending standard signals as its last drain or take
    /// left them, or more: all of them until that first drain, and those
    /// queued for it since then without its inbox, which it has not drained
    /// yet ([`Self::queues`] counts on no fewer).
    own: AtomicU64,
    /// The generation each of `own` was sent in: a discard since then took
    /// it away, though the thread may still have it ([`Self::holds`]).
    born: [AtomicU64; 31],
    /// The signals it took in and has not delivered yet, its own and the
    /// process's.
    pub(crate) hands: crate::sigpending::Hands,
    /// Its process is the init of a nested PID namespace, as its
    /// [`Targets`] say.
    unkillable: AtomicBool,
    /// A run of its guest code is to end at the next look
    /// ([`Self::run_stop`]): what Linux's `kick_process` does to a running
    /// task by an interrupt, as a signal wakes it or the emulator
    /// interrupts it.
    kick: AtomicBool,
}

impl Tif {
    pub(crate) fn new(asleep: Arc<Flag>, wake: Arc<AtomicBool>) -> Self {
        Self {
            // A new thread looks, as `calculate_sigpending` has it.
            look: AtomicU64::new(1),
            own: AtomicU64::new(u64::MAX),
            asleep,
            wake,
            ..Self::default()
        }
    }
    /// Tells its own pending standard signals, each with the generation it
    /// was sent in ([`signals::own_set`]).
    pub(crate) fn set_own(&self, own: impl Iterator<Item = (i32, u64)>) {
        let set = own.fold(0, |set, (number, born)| {
            self.born[number as usize - 1].store(born, Ordering::SeqCst);
            set | signals::bit(number)
        });
        self.own.store(set, Ordering::SeqCst);
    }
    /// Whether standard signal `number` is pending for the thread alone, as
    /// it last told: not before it first tells, while `own` has every bit.
    /// Nor one that `discards` took away since it was sent, which the thread
    /// drops only at its next drain, whatever it tells until then.
    pub(crate) fn holds(&self, number: i32, discards: Option<&signals::Discards>) -> bool {
        self.own.load(Ordering::SeqCst) >> 63 == 0 && self.may_hold(number, discards)
    }
    /// [`Self::holds`], or it has not told yet.
    fn may_hold(&self, number: i32, discards: Option<&signals::Discards>) -> bool {
        (1..32).contains(&number)
            && self.own.load(Ordering::SeqCst) & signals::bit(number) != 0
            && discards.is_none_or(|discards| {
                let born = self.born[number as usize - 1].load(Ordering::SeqCst);
                !discards.discarded_since(number, born)
            })
    }
    /// Whether its process, the init of a nested PID namespace, drops
    /// signal `number` as it is sent when it has no handler for it, as
    /// Linux's `sig_task_ignored` with SIGNAL_UNKILLABLE does: all but
    /// SIGKILL and SIGSTOP, which its signal work takes (as
    /// `checkpoint_once` checks), one the kernel forces for a fault
    /// (`synchronous`), for which `force_sig_info_to_task` clears
    /// SIGNAL_UNKILLABLE, and every one while the thread is traced, as
    /// `sig_ignored` keeps those for the tracer to see.
    pub(crate) fn drops_unhandled(&self, number: i32, synchronous: bool) -> bool {
        self.unkillable.load(Ordering::SeqCst)
            && !synchronous
            && !matches!(number, 9 | 19)
            && !self.traced()
    }
    /// Whether Linux's `__send_signal_locked` queues signal `number` sent to
    /// this thread alone, and so wakes the process's signal files
    /// (`signalfd_notify`): `prepare_signal` does not drop it as ignored,
    /// as it does one neither blocked, nor waited for (`real_blocked`), nor
    /// for a traced thread, whose action ignores it (`ignored`); and no
    /// standard signal of its number is pending for the thread already
    /// (`legacy_queue`).
    pub(crate) fn queues(
        &self,
        number: i32,
        ignored: bool,
        discards: Option<&signals::Discards>,
    ) -> bool {
        let bit = 1u64 << (number - 1);
        let kept = self.blocked() & bit != 0 || self.traced() || !ignored;
        kept && !self.may_hold(number, discards)
    }
    pub(crate) fn blocked(&self) -> u64 {
        self.blocked.load(Ordering::SeqCst)
    }
    /// For a thread others may choose, [`Targets::block`].
    pub(crate) fn set_blocked(&self, mask: u64) {
        self.blocked.store(mask, Ordering::SeqCst);
    }
    /// The signals it waits for from now, 0 for none any more.
    pub(crate) fn wait_for(&self, set: u64) {
        self.waited.store(set, Ordering::SeqCst);
    }
    pub(crate) fn set_look(&self) {
        self.look.fetch_add(1, Ordering::SeqCst);
    }
    pub(crate) fn looks(&self) -> bool {
        self.look.load(Ordering::SeqCst) != 0
    }
    /// Whether it is to look already, which it then is anew: a signal comes,
    /// and one that settles whether to look ([`Targets::settle_look`]) may
    /// have asked what is pending before that.
    fn looks_anew(&self) -> bool {
        let anew = |asked| (asked != 0).then_some(asked + 1);
        self.look
            .try_update(Ordering::SeqCst, Ordering::SeqCst, anew)
            .is_ok()
    }
    /// Whether it was to look, which it does now.
    pub(crate) fn take_look(&self) -> bool {
        self.looks() && self.look.swap(0, Ordering::SeqCst) != 0
    }
    pub(crate) fn set_held(&self, held: bool) {
        if self.held.load(Ordering::SeqCst) != held {
            self.held.store(held, Ordering::SeqCst);
        }
    }
    pub(crate) fn set_halted(&self, halted: bool) {
        if self.halted.load(Ordering::SeqCst) != halted {
            self.halted.store(halted, Ordering::SeqCst);
            // `recalc_sigpending` as the stop ends.
            self.set_look();
        }
    }
    pub(crate) fn set_trap(&self, trap: bool) {
        self.trap.store(trap, Ordering::SeqCst);
    }
    /// Whether its tracer has it stop: a wait of it that asks
    /// [`crate::events::task_sigpending`] ends for that as for a signal, as
    /// Linux counts the trap in `recalc_sigpending`; its other waits do not
    /// ask yet (`docs/guide/limitations.md`).
    pub(crate) fn trap(&self) -> bool {
        self.trap.load(Ordering::SeqCst)
    }
    pub(crate) fn set_trapped(&self, trapped: bool) {
        self.trapped.store(trapped, Ordering::SeqCst);
    }
    /// A trace of it begins, or one that did ends.
    pub(crate) fn set_traced(&self, traced: bool) {
        if traced {
            self.traced.fetch_add(1, Ordering::SeqCst);
        } else {
            self.traced.fetch_sub(1, Ordering::SeqCst);
        }
    }
    /// Whether it is traced, which keeps a signal it ignores (`sig_ignored`).
    pub(crate) fn traced(&self) -> bool {
        self.traced.load(Ordering::SeqCst) != 0
    }
    /// It sleeps until what is returned goes (`TASK_KILLABLE`). Only
    /// [`Targets::sleep_killable`] has it do so.
    fn sleep_killable(self: &Arc<Self>) -> Killable {
        self.killable.store(true, Ordering::SeqCst);
        Killable(Arc::clone(self))
    }
    /// It is in a wait that Linux's task sleeps `TASK_KILLABLE` in, until
    /// what is returned goes: one of [`Targets::sleep_killable`] that `/proc`
    /// shows as `D (disk sleep)`, where a killable wait that stands for
    /// Linux's `TASK_INTERRUPTIBLE` (a fault that a signal retries) is `S`.
    pub(crate) fn sleep_uninterruptible(self: &Arc<Self>) -> Uninterruptible {
        self.uninterruptible.store(true, Ordering::SeqCst);
        Uninterruptible(Arc::clone(self))
    }
    /// Whether it is in a wait of [`Self::sleep_uninterruptible`].
    pub(crate) fn uninterruptible(&self) -> bool {
        self.uninterruptible.load(Ordering::SeqCst)
    }
    /// Whether it is not `task_curr`: a wait of it lasts, rather than that
    /// `/proc` still shows it asleep after one ([`Flag::waits`]).
    fn sleeps(&self) -> bool {
        self.asleep.waits() || self.killable.load(Ordering::SeqCst)
    }
    fn blocks(&self, bit: u64) -> bool {
        self.blocked() & !self.waited.load(Ordering::SeqCst) & bit != 0
    }
    /// `task_sigpending`.
    fn sigpending(&self) -> bool {
        self.looks() || self.held.load(Ordering::SeqCst)
    }
    /// `wants_signal` of a signal other than SIGKILL, by its bit, in a thread
    /// that does not exit.
    fn wants(&self, bit: u64) -> bool {
        !self.blocks(bit)
            && !self.halted.load(Ordering::SeqCst)
            && !self.trapped.load(Ordering::SeqCst)
            && (!self.sleeps() || !self.sigpending())
    }
    /// `signal_wake_up`.
    fn wake_up(&self) {
        self.set_look();
        self.kick();
        self.wake.store(true, Ordering::SeqCst);
    }
    /// `complete_signal` of signal `number`, directed at this thread.
    pub(crate) fn complete(&self, number: i32) {
        self.looks_anew();
        if number == 9 || self.wants(signals::bit(number)) {
            self.set_look();
            self.kick();
        }
    }
    /// Ends a run of its guest code at the next look, as Linux's
    /// `kick_process` does.
    pub(crate) fn kick(&self) {
        self.kick.store(true, Ordering::SeqCst);
    }
    /// What its runs of guest code look at to end early: set by
    /// [`Self::kick`], and cleared by the thread before it looks at its
    /// signals.
    pub(crate) fn run_stop(&self) -> &AtomicBool {
        &self.kick
    }
}

std::thread_local! {
    /// The flags of the guest thread this host thread runs the kernel for,
    /// while it does ([`Tif::enter`]).
    static CURRENT: std::cell::RefCell<Option<Arc<Tif>>> = const { std::cell::RefCell::new(None) };
}

/// The time a host thread runs the kernel for a guest thread
/// ([`Tif::enter`]); it gives back the one it ran for before.
#[must_use]
pub(crate) struct Entered(Option<Arc<Tif>>);
impl Drop for Entered {
    fn drop(&mut self) {
        let before = self.0.take();
        CURRENT.with(|current| *current.borrow_mut() = before);
    }
}

impl Tif {
    /// This host thread runs the kernel for the thread of these flags until
    /// what is returned goes, so that a wait deep in it, which has no
    /// context to hand, can show the thread in an uninterruptible sleep
    /// ([`uninterruptible_here`]).
    pub(crate) fn enter(self: &Arc<Self>) -> Entered {
        Entered(CURRENT.with(|current| current.borrow_mut().replace(Arc::clone(self))))
    }
}

/// [`Tif::sleep_uninterruptible`] of the thread this host thread runs the
/// kernel for, if any: a wait Linux's task sleeps `TASK_UNINTERRUPTIBLE` in
/// (a `mutex_lock`), which `/proc` shows as `D (disk sleep)` while it lasts.
pub(crate) fn uninterruptible_here() -> Option<Uninterruptible> {
    CURRENT.with(|current| current.borrow().as_ref().map(Tif::sleep_uninterruptible))
}

/// A wait of [`Tif::sleep_uninterruptible`].
pub(crate) struct Uninterruptible(Arc<Tif>);
impl Drop for Uninterruptible {
    fn drop(&mut self) {
        self.0.uninterruptible.store(false, Ordering::SeqCst);
    }
}

/// A wait of [`Targets::sleep_killable`].
pub(crate) struct Killable(Arc<Tif>);
impl Drop for Killable {
    fn drop(&mut self) {
        self.0.killable.store(false, Ordering::SeqCst);
    }
}

/// The task a signal for a process is sent to (`complete_signal`'s `p`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sent {
    /// The process's leader.
    Leader,
    /// This thread.
    Thread(u32),
    /// This thread, by itself in its call (`current`): it runs, though its
    /// process may be stopping.
    Itself(u32),
    /// This thread, or if it has gone, the first that has not
    /// (`find_alive_thread`).
    Alive(u32),
}

/// A thread group's threads that do not exit, in the order they were made, and
/// beside them those that do.
#[derive(Default)]
pub(crate) struct Targets(Mutex<List>);
#[derive(Default)]
struct List {
    leader: u32,
    /// The ID the leader had before the last `execve`, if it had another: one
    /// who found the thread by it before still means that thread.
    before: Option<u32>,
    /// `curr_target`.
    current: u32,
    threads: Vec<(u32, Arc<Tif>)>,
    /// Those of its threads that exit and can still be sent a signal by
    /// their ID, until [`Targets::reaped`]: such a one takes none, but its
    /// mask and its tracer decide. The leader stays to the end.
    exited: Vec<(u32, Arc<Tif>)>,
    /// The process is the init of a nested PID namespace (Linux's
    /// SIGNAL_UNKILLABLE).
    unkillable: bool,
    /// How many signals of the process's were told of
    /// ([`Targets::settle_look`]).
    sends: u64,
}
impl List {
    fn position(&self, tid: u32) -> Option<usize> {
        self.threads.iter().position(|&(id, _)| id == tid)
    }
    /// The ID that the thread `tid` was found by has now.
    fn now(&self, tid: u32) -> u32 {
        if self.before == Some(tid) {
            self.leader
        } else {
            tid
        }
    }
    /// Thread `tid`, if it exits.
    fn exits(&self, tid: u32) -> Option<&Arc<Tif>> {
        let mut exited = self.exited.iter();
        exited.find(|&&(id, _)| id == tid).map(|(_, tif)| tif)
    }
    /// Where `sent` is in the list, unless it exits.
    fn sent(&self, sent: Sent) -> Option<usize> {
        match sent {
            Sent::Leader => self.position(self.leader),
            Sent::Thread(tid) | Sent::Itself(tid) => self.position(self.now(tid)),
            Sent::Alive(tid) => self
                .position(tid)
                .or_else(|| (!self.threads.is_empty()).then_some(0)),
        }
    }
    /// The task `sent` is, which decides whether the signal is ignored
    /// (`sig_ignored`) and whether a tracer has its word first: also one that
    /// exits, though it is not chosen then to take the signal.
    fn receiver(&self, sent: Sent) -> Option<&Arc<Tif>> {
        let exited = || match sent {
            Sent::Leader => self.exits(self.leader),
            Sent::Thread(tid) | Sent::Itself(tid) => self.exits(self.now(tid)),
            Sent::Alive(_) => None,
        };
        self.sent(sent)
            .map(|at| &self.threads[at].1)
            .or_else(exited)
    }
    /// The thread `complete_signal` chooses for a signal of the process's, by
    /// its bit, sent through the one at `sent`: that one if it wants it, or
    /// the next that does.
    fn choose(&self, bit: u64, sent: Option<usize>) -> Option<usize> {
        let wants = |at: &usize| self.threads[*at].1.wants(bit);
        if let Some(at) = sent.filter(wants) {
            return Some(at);
        }
        let count = self.threads.len();
        if count == 1 && sent.is_some() {
            return None;
        }
        let first = self.position(self.current).unwrap_or(0);
        (0..count).map(|i| (first + i) % count).find(wants)
    }
}
impl Targets {
    fn list(&self) -> MutexGuard<'_, List> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// The thread `sent` is, unless it exits.
    pub(crate) fn named(&self, sent: Sent) -> Option<u32> {
        let list = self.list();
        list.sent(sent).map(|at| list.threads[at].0)
    }
    /// Whether the process is the init of a nested PID namespace.
    pub(crate) fn unkillable(&self) -> bool {
        self.list().unkillable
    }
    /// Makes it so, for its threads now and to come.
    pub(crate) fn set_unkillable(&self) {
        let mut list = self.list();
        list.unkillable = true;
        for (_, tif) in &list.threads {
            tif.unkillable.store(true, Ordering::SeqCst);
        }
    }
    /// Adds thread `tid`, the leader if it is the first.
    pub(crate) fn add(&self, tid: u32, tif: &Arc<Tif>) {
        let mut list = self.list();
        if list.leader == 0 {
            (list.leader, list.current) = (tid, tid);
        }
        tif.unkillable.store(list.unkillable, Ordering::SeqCst);
        // A new thread may have the ID.
        list.before = list.before.filter(|&before| before != tid);
        match list.position(tid) {
            Some(at) => list.threads[at].1 = Arc::clone(tif),
            None => list.threads.push((tid, Arc::clone(tif))),
        }
    }
    /// Thread `tid` exits (`exit_signals`, and `__exit_signal`'s
    /// `curr_target`).
    pub(crate) fn remove(&self, tid: u32) {
        let mut list = self.list();
        let Some(at) = list.position(tid) else {
            return;
        };
        let exited = list.threads.remove(at);
        list.exited.push(exited);
        if list.current == tid {
            let next = list.threads.get(at).or_else(|| list.threads.first());
            list.current = next.map_or(list.leader, |&(id, _)| id);
        }
    }
    /// No thread `tid` is there to send a signal to any more, unless it is
    /// the leader, which its parent waits for.
    pub(crate) fn reaped(&self, tid: u32) {
        let mut list = self.list();
        if tid != list.leader {
            list.exited.retain(|&(id, _)| id != tid);
        }
    }
    /// The group is one thread, the leader `tid`, from now (`de_thread`),
    /// which had ID `old`.
    pub(crate) fn exec(&self, old: u32, tid: u32, tif: &Arc<Tif>) {
        let mut list = self.list();
        list.before = Some(old).filter(|&old| old != tid);
        (list.leader, list.current) = (tid, tid);
        list.threads = vec![(tid, Arc::clone(tif))];
        list.exited.clear();
    }
    /// No thread is in a group stop any more: SIGCONT came.
    pub(crate) fn resume(&self) {
        for (_, tif) in &self.list().threads {
            tif.set_halted(false);
        }
    }
    /// Whether a thread other than `tid` runs: it neither waits in the host
    /// nor is stopped (`task_curr`, near enough).
    pub(crate) fn another_runs(&self, tid: u32) -> bool {
        let list = self.list();
        let mut threads = list.threads.iter();
        threads.any(|(id, tif)| {
            *id != tid
                && !tif.sleeps()
                && !tif.halted.load(Ordering::SeqCst)
                && !tif.trapped.load(Ordering::SeqCst)
        })
    }
    /// The first of its threads that does not exit (`find_alive_thread`).
    pub(crate) fn alive(&self) -> Option<u32> {
        self.list().threads.first().map(|&(tid, _)| tid)
    }
    /// The ID of the thread whose [`Tif`] `tif` is, unless it exits.
    pub(crate) fn tid_of(&self, tif: &Arc<Tif>) -> Option<u32> {
        let list = self.list();
        let mut threads = list.threads.iter();
        threads
            .find(|(_, other)| Arc::ptr_eq(other, tif))
            .map(|&(tid, _)| tid)
    }
    /// The flags of the task `sent` is, one that exits as well.
    pub(crate) fn receiver(&self, sent: Sent) -> Option<Arc<Tif>> {
        self.list().receiver(sent).cloned()
    }
    /// Whether `sent` blocks signal `number`, waited for or not, and whether
    /// it is traced, as `sig_ignored` asks.
    pub(crate) fn keeps(&self, sent: Sent, number: i32) -> bool {
        let list = self.list();
        list.receiver(sent).is_some_and(|tif| {
            tif.blocked() & signals::bit(number) != 0 || number != 9 && tif.traced()
        })
    }
    /// The thread of `tif` blocks `mask` from now. No mask of the process's
    /// changes while [`Self::open`] looks.
    pub(crate) fn block(&self, tif: &Tif, mask: u64) {
        let _list = self.list();
        tif.set_blocked(mask);
    }
    /// Whether the thread that `complete_signal` chooses for signal `number`
    /// leaves it open, not one that only waits for it (`real_blocked`): sent
    /// to `sent` for the process, or for that thread `alone`. The tracer of
    /// `sent` itself has its word first, not one of the thread chosen.
    pub(crate) fn open(&self, number: i32, sent: Sent, alone: bool) -> bool {
        let bit = signals::bit(number);
        let list = self.list();
        if list.receiver(sent).is_some_and(|tif| tif.traced()) {
            return false;
        }
        let sent = list.sent(sent);
        let at = if alone {
            sent.filter(|&at| list.threads[at].1.wants(bit))
        } else {
            list.choose(bit, sent)
        };
        at.is_some_and(|at| list.threads[at].1.blocked() & bit == 0)
    }
    /// The thread of `tif` sleeps until only a fatal signal ends its wait
    /// (`TASK_KILLABLE`), or what it waits for, until what is returned goes.
    /// Every such wait begins here, but `PTRACE_ATTACH`'s for a tracee that
    /// is stopping, which looks at the signals themselves, and `execve`'s for
    /// the other threads, which only the process's end cuts short.
    /// As a sleeping thread that is to look is
    /// chosen for no signal, it settles that first, as Linux's
    /// `recalc_sigpending` has it settled as the call began: until it sleeps
    /// it is chosen whether it is to look or not.
    pub(crate) fn sleep_killable(&self, tif: &Arc<Tif>, none: impl FnMut() -> bool) -> Killable {
        self.settle_look(tif, none);
        tif.sleep_killable()
    }
    /// The thread of `tif` is to look no more if `none` says that nothing is
    /// pending for it. A signal is queued before it is told of here or to
    /// `tif`, so one that `none` missed is told of after the question began:
    /// then it is asked again, and one told of after the end finds the
    /// thread as one that is not to look.
    fn settle_look(&self, tif: &Tif, mut none: impl FnMut() -> bool) {
        loop {
            let sends = self.list().sends;
            let asked = tif.look.load(Ordering::SeqCst);
            if asked == 0 || !none() {
                return;
            }
            let list = self.list();
            let settled = || {
                tif.look
                    .compare_exchange(asked, 0, Ordering::SeqCst, Ordering::SeqCst)
            };
            if list.sends == sends && settled().is_ok() {
                return;
            }
        }
    }
    /// `complete_signal` of signal `number`, queued for the process.
    pub(crate) fn complete(&self, number: i32, sent: Sent) {
        let mut list = self.list();
        list.sends += 1;
        if number == 9 {
            // Every thread gets SIGKILL of its own.
            list.threads.iter().for_each(|(_, tif)| tif.wake_up());
            return;
        }
        let bit = signals::bit(number);
        let sent = list.sent(sent);
        if let Some(at) = list.choose(bit, sent) {
            list.threads[at].1.wake_up();
            if Some(at) != sent {
                list.current = list.threads[at].0;
            }
        }
    }
    /// `retarget_shared_pending`: the signals `set`, pending for the process,
    /// are for the other threads than `tif`'s from now.
    pub(crate) fn retarget(&self, tif: &Tif, mut set: u64) {
        let mut list = self.list();
        list.sends += 1;
        let count = list.threads.len();
        let after = list
            .threads
            .iter()
            .position(|(_, other)| std::ptr::eq(&**other, tif))
            .map_or(0, |at| at + 1);
        for (_, other) in (0..count).map(|i| &list.threads[(after + i) % count]) {
            if std::ptr::eq(&**other, tif) || set & !other.blocked() == 0 {
                continue;
            }
            set &= other.blocked();
            if !other.sigpending() {
                other.wake_up();
            }
            if set == 0 {
                break;
            }
        }
    }
}

/// How a [`crate::ThreadState`] takes the process's signals in.
#[derive(Default)]
pub(crate) enum Seat {
    /// All it does not block, as no other thread does.
    #[default]
    Alone,
    /// As its thread's [`Tif`] says.
    Thread(Arc<Tif>),
    /// None: a copy of a thread's state.
    Copy,
}
impl Seat {
    pub(crate) fn tif(&self) -> Option<&Arc<Tif>> {
        match self {
            Self::Thread(tif) => Some(tif),
            _ => None,
        }
    }
    /// Whether the thread is to look at the process's signals now.
    pub(crate) fn looks(&self) -> bool {
        match self {
            Self::Alone => true,
            Self::Thread(tif) => tif.looks(),
            Self::Copy => false,
        }
    }
    pub(crate) fn take_look(&self) -> bool {
        match self {
            Self::Alone => true,
            Self::Thread(tif) => tif.take_look(),
            Self::Copy => false,
        }
    }
    /// The state is `tif`'s thread's, which blocks `mask`; whether it was not
    /// before ([`crate::ThreadState::take_seat`]).
    pub(crate) fn take(&mut self, tif: &Arc<Tif>, mask: u64) -> bool {
        let new = self.tif().is_none_or(|own| !Arc::ptr_eq(own, tif));
        if new {
            tif.set_blocked(mask);
            *self = Self::Thread(Arc::clone(tif));
        }
        new
    }
}
impl Clone for Seat {
    /// A copy of a state takes nothing until it is a thread's.
    fn clone(&self) -> Self {
        match self {
            Self::Alone => Self::Alone,
            _ => Self::Copy,
        }
    }
}
/// Two states that differ in this alone are the same.
impl PartialEq for Seat {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for Seat {}
impl std::fmt::Debug for Seat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Alone => "Alone",
            Self::Thread(_) => "Thread",
            Self::Copy => "Copy",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signal the thread takes ends its run, as Linux's `signal_wake_up`
    /// kicks a running task; one it blocks does not, and SIGKILL always
    /// does.
    #[test]
    fn a_signal_the_thread_takes_ends_its_run() {
        let tif = Tif::default();
        tif.set_blocked(signals::bit(10));
        tif.complete(10);
        assert!(!tif.run_stop().load(Ordering::SeqCst));
        tif.complete(12);
        assert!(tif.run_stop().load(Ordering::SeqCst));
        tif.run_stop().store(false, Ordering::SeqCst);
        tif.set_blocked(u64::MAX);
        tif.complete(9);
        assert!(tif.run_stop().load(Ordering::SeqCst));
        // One for the process that this thread is chosen for.
        let targets = Targets::default();
        let chosen = Arc::new(Tif::default());
        targets.add(7, &chosen);
        targets.complete(15, Sent::Leader);
        assert!(chosen.run_stop().load(Ordering::SeqCst));
    }

    /// A thread that settles whether to look, while a signal is queued and
    /// then told of, in every order of its steps (it begins, asks what is
    /// pending, ends) and the sender's two: once both are through, it is to
    /// look if the signal is one it leaves open, and else is not.
    #[test]
    fn a_thread_that_settles_misses_no_signal_in_any_order() {
        use std::cell::Cell;
        // When the signal is queued and told of: before the thread begins,
        // after that, after it asked, or after it ended.
        let orders = (0..4).flat_map(|queued| (queued..4).map(move |told| (queued, told)));
        for (queued, told) in orders {
            for (whole, blocked, sleeps) in (0..8).map(|n| (n & 1 != 0, n & 2 != 0, n & 4 != 0)) {
                let targets = Targets::default();
                let tif = Arc::new(Tif::default());
                targets.add(7, &tif);
                tif.set_blocked(if blocked { signals::bit(10) } else { 0 });
                tif.set_look();
                let _sleep = sleeps.then(|| tif.sleep_killable());
                let pending = Cell::new(false);
                let at = |step| {
                    if queued == step {
                        pending.set(true);
                    }
                    if told == step && whole {
                        targets.complete(10, Sent::Leader);
                    } else if told == step {
                        tif.complete(10);
                    }
                };
                let asked = Cell::new(false);
                at(0);
                targets.settle_look(&tif, || {
                    assert!(tif.looks(), "it looks all along");
                    let first = !asked.replace(true);
                    if first {
                        at(1);
                    }
                    let none = !pending.get() || blocked;
                    if first {
                        at(2);
                    }
                    none
                });
                at(3);
                let case = (queued, told, whole, blocked, sleeps);
                assert_eq!(tif.looks(), !blocked, "{case:?}");
            }
        }
    }

    #[test]
    fn an_uninterruptible_wait_is_one_until_its_guard_goes() {
        let tif = Arc::new(Tif::default());
        assert!(!tif.uninterruptible());
        let killable = tif.sleep_killable();
        // A killable wait alone (a fault a signal retries) is not one.
        assert!(!tif.uninterruptible());
        {
            let _shown = tif.sleep_uninterruptible();
            assert!(tif.uninterruptible());
            assert!(tif.sleeps());
        }
        assert!(!tif.uninterruptible());
        drop(killable);
        assert!(!tif.sleeps());
    }

    #[test]
    fn a_wait_deep_in_the_kernel_shows_the_entered_thread_uninterruptible() {
        // Outside the kernel's work for a thread, nothing is shown.
        assert!(uninterruptible_here().is_none());
        let outer = Arc::new(Tif::default());
        let inner = Arc::new(Tif::default());
        let entered = outer.enter();
        {
            let _shown = uninterruptible_here();
            assert!(outer.uninterruptible());
        }
        assert!(!outer.uninterruptible());
        // Within another, the inner thread's is shown, and the outer one's
        // again once the inner ends.
        {
            let _inner = inner.enter();
            let _shown = uninterruptible_here();
            assert!(inner.uninterruptible());
            assert!(!outer.uninterruptible());
        }
        let shown = uninterruptible_here();
        assert!(outer.uninterruptible() && !inner.uninterruptible());
        drop((shown, entered));
        assert!(uninterruptible_here().is_none());
    }
}
