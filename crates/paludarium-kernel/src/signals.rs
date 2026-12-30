//! Checked Linux x86-64 signal frame codec. Offsets are observed by signals-14.
use crate::sigpending::Share;
use crate::{AltStack, SS_DISABLE, SignalAction, ThreadState};
use paludarium_cpu::segments::{self, SegmentFault};
use paludarium_cpu::{CpuState, FX_WRITTEN, INITIAL_MXCSR, X87, flag, reg};
use paludarium_host::ClockId;
use paludarium_mmu::AddressSpace;
use paludarium_types::{GuestAddr, USER_ADDRESS_LIMIT};

pub(crate) const SA_ONSTACK: u64 = 0x0800_0000;
pub(crate) const SA_NODEFER: u64 = 0x4000_0000;
pub(crate) const SA_RESETHAND: u64 = 0x8000_0000;
pub(crate) const SA_RESTART: u64 = 0x1000_0000;
/// `SA_IMMUTABLE`, a bit of Linux's own: the action `force_exit_sig` and
/// seccomp's kill leave, which `sigaction` may not change or read, a tracer
/// does not see delivered, and a signal file does not take.
pub(crate) const SA_IMMUTABLE: u64 = 0x0080_0000;
/// The flags `sigaction` keeps of those it is given, and shows (Linux's
/// `UAPI_SA_FLAGS`): SA_NOCLDSTOP, SA_NOCLDWAIT, SA_SIGINFO, SA_ONSTACK,
/// SA_RESTART, SA_NODEFER, SA_RESETHAND, SA_EXPOSE_TAGBITS and SA_RESTORER.
/// The others are cleared, so that a program can tell a flag is not known.
pub(crate) const UAPI_SA_FLAGS: u64 = SA_NOCLDSTOP
    | SA_NOCLDWAIT
    | 4
    | SA_ONSTACK
    | SA_RESTART
    | SA_NODEFER
    | SA_RESETHAND
    | 0x800
    | 0x0400_0000;
/// The signals whose actions are `SA_IMMUTABLE`.
pub(crate) fn immutable_set(actions: &std::collections::BTreeMap<i32, SignalAction>) -> u64 {
    actions
        .iter()
        .filter(|(n, a)| (1..=64).contains(*n) && a.flags & SA_IMMUTABLE != 0)
        .fold(0, |set, (n, _)| set | 1 << (n - 1))
}
const FRAME_SIZE: usize = 1024;
const UC: usize = 8;
const SC: usize = UC + 40;
const MASK: usize = UC + 296;
const INFO: usize = UC + 304;
const REGS: [usize; 16] = [
    reg::R8,
    reg::R9,
    reg::R10,
    reg::R11,
    reg::R12,
    reg::R13,
    reg::R14,
    reg::R15,
    reg::RDI,
    reg::RSI,
    reg::RBP,
    reg::RBX,
    reg::RDX,
    reg::RAX,
    reg::RCX,
    reg::RSP,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PendingTarget {
    Process,
    Thread,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PendingSignal {
    pub target: PendingTarget,
    pub number: i32,
    pub code: i32,
    pub addr: u64,
    pub trap: u64,
    pub error: u64,
    pub synchronous: bool,
    /// The POSIX timer that queued this signal (SI_TIMER).
    pub timer: Option<TimerSignal>,
    /// `ITIMER_REAL` sent it.
    pub interval: bool,
    /// The child a SIGCHLD reports on; `code` is its `CLD_*` code.
    pub child: Option<ChildSignal>,
    /// The process that sent it (`si_pid`), when that is not the receiver.
    pub sender: Option<u32>,
    /// The kernel user ID `si_uid` names, when it is not the receiver's: the
    /// sender's real one, for all but `kill` as its namespace shows it
    /// ([`crate::users::Namespace::sent_uid`]).
    pub sender_uid: Option<u32>,
    /// The siginfo `rt_sigqueueinfo` or `rt_tgsigqueueinfo` gave: Linux's
    /// `kernel_siginfo`, the first 48 bytes, delivered as they are.
    pub queued: Option<[u8; 48]>,
    /// The discard generation it was sent in ([`Discards`]).
    pub born: u64,
    /// It was counted as an arrival as it was sent to its thread
    /// ([`crate::SignalInbox::send_to`]), so [`queue`] does not count it
    /// again.
    pub counted: bool,
    /// Its part in the signals queued for its receiver's user.
    pub share: Share,
}
/// The signal a refused segment-register load gives, as Linux's
/// `exc_general_protection` (SIGSEGV) and `exc_segment_not_present` and
/// `exc_stack_segment` (SIGBUS) do: `SI_KERNEL`, no address, and the
/// vector and error code in the frame's `trapno` and `err`.
pub(crate) fn segment_fault(trap: u8, error: u16) -> PendingSignal {
    PendingSignal {
        counted: false,
        share: Share::Unasked,
        target: PendingTarget::Thread,
        number: if trap == 13 {
            paludarium_types::signal::SIGSEGV
        } else {
            paludarium_types::signal::SIGBUS
        },
        code: 128,
        addr: 0,
        trap: u64::from(trap),
        error: u64::from(error),
        synchronous: true,
        timer: None,
        interval: false,
        child: None,
        sender: None,
        sender_uid: None,
        queued: None,
        born: generation(),
    }
}
/// `uc_flags` bits: the frame's `ss` is the task's (`UC_SIGCONTEXT_SS`),
/// and `rt_sigreturn` restores it as it is (`UC_STRICT_RESTORE_SS`). With
/// no XSAVE on the virtual CPU there is no `UC_FP_XSTATE`.
const UC_SIGCONTEXT_SS: u64 = 2;
const UC_STRICT_RESTORE_SS: u64 = 4;
/// `force_valid_ss`: `ss` if it would load as a stack segment, else
/// `__USER_DS`.
fn valid_stack(ss: u16, mem: &AddressSpace) -> u16 {
    let ldt = mem
        .ldt()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if segments::check_stack(ss, &ldt).is_ok() {
        ss
    } else {
        segments::USER_DS
    }
}
/// When a `sigaction` last discarded each signal's pending instances, as
/// Linux's `flush_sigqueue_mask` does for a signal it makes ignored. Each
/// discard takes the next generation, and every signal records the
/// generation it was sent in, so dropping the instances sent before a
/// discard keeps those sent after it, whenever a thread catches up.
///
/// A periodic timer's signal a thread catches up on is not dropped but
/// handed over, to be kept aside as Linux's `posixtimer_sig_ignore` keeps
/// it ([`crate::ThreadGroup::settle_handed`]), or kept by the thread if a
/// `sigaction` has lifted `SIG_IGN` since the discard, as
/// `posixtimer_sig_unignore` would have queued it to that thread again. A
/// handler that only replaced `SIG_DFL` lifts nothing: Linux leaves the
/// signal aside until its timer's next expiry.
pub(crate) struct Discards {
    generations: [std::sync::atomic::AtomicU64; 64],
    /// When a `sigaction` last lifted each signal's `SIG_IGN` ([`Self::lift`]),
    /// in the same generations.
    lifts: [std::sync::atomic::AtomicU64; 64],
    /// Each with the inbox, by address, whose drain handed it over (0 for
    /// none), which alone takes it back ([`Self::take_back`]).
    handed: std::sync::Mutex<Vec<(usize, PendingSignal)>>,
    any_handed: std::sync::atomic::AtomicBool,
}
static GENERATION: std::sync::Mutex<()> = std::sync::Mutex::new(());
static LATEST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// The generation a signal sent now belongs to.
pub(crate) fn generation() -> u64 {
    LATEST.load(std::sync::atomic::Ordering::SeqCst)
}
/// Gives signal `number`'s slot of `slots` the next generation.
fn stamp(slots: &[std::sync::atomic::AtomicU64; 64], number: i32) {
    use std::sync::atomic::Ordering;
    let _serial = GENERATION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let generation = LATEST.load(Ordering::SeqCst) + 1;
    if let Some(slot) = usize::try_from(number - 1).ok().and_then(|i| slots.get(i)) {
        slot.store(generation, Ordering::SeqCst);
    }
    LATEST.store(generation, Ordering::SeqCst);
}
impl Default for Discards {
    fn default() -> Self {
        Self {
            generations: std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0)),
            lifts: std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0)),
            handed: std::sync::Mutex::default(),
            any_handed: std::sync::atomic::AtomicBool::new(false),
        }
    }
}
impl Discards {
    /// Records a discard of signal `number` (1 to 64).
    pub(crate) fn mark(&self, number: i32) {
        stamp(&self.generations, number);
    }
    /// Whether signal `number` was discarded after generation `born`.
    pub(crate) fn discarded_since(&self, number: i32, born: u64) -> bool {
        use std::sync::atomic::Ordering;
        usize::try_from(number - 1)
            .ok()
            .and_then(|i| self.generations.get(i))
            .is_some_and(|slot| slot.load(Ordering::SeqCst) > born)
    }
    /// Whether [`Self::apply`] takes signal `number`, sent in generation
    /// `born`, away for good: a periodic timer's comes back as the ignore is
    /// lifted.
    pub(crate) fn gone(&self, number: i32, born: u64, periodic: bool) -> bool {
        self.discarded_since(number, born) && !(periodic && self.lifted(1 << (number - 1)) != 0)
    }
    /// Records that a `sigaction` lifted signal `number`'s `SIG_IGN`, after
    /// which Linux's `posixtimer_sig_unignore` has queued again what was
    /// kept aside.
    pub(crate) fn lift(&self, number: i32) {
        stamp(&self.lifts, number);
    }
    /// The signals of `set` (bit `n - 1` for signal `n`) whose `SIG_IGN` a
    /// `sigaction` lifted after their latest discard.
    pub(crate) fn lifted(&self, set: u64) -> u64 {
        use std::sync::atomic::Ordering;
        (0..64).filter(|i| set >> i & 1 != 0).fold(0, |lifted, i| {
            if self.lifts[i].load(Ordering::SeqCst) > self.generations[i].load(Ordering::SeqCst) {
                lifted | 1 << i
            } else {
                lifted
            }
        })
    }
    /// Drops the signals in `state` sent before their latest discard, but a
    /// periodic timer's: that one is handed over, and kept, as one sent now,
    /// if a `sigaction` lifted its `SIG_IGN` since ([`Self::lifted`]).
    /// Returns the signals it handed over, bit `n - 1` for signal `n`.
    pub(crate) fn apply(&self, state: &mut ThreadState) -> u64 {
        self.apply_by(state, 0)
    }
    /// [`Self::apply`] in the drain of the inbox at address `owner`, which
    /// may take back what it handed over.
    pub(crate) fn apply_by(&self, state: &mut ThreadState, owner: usize) -> u64 {
        use std::sync::atomic::Ordering;
        let discarded = |signal: &PendingSignal| self.discarded_since(signal.number, signal.born);
        // Most looks find none, though the list may be long.
        if !state.pending.iter().any(discarded) {
            refresh_own(state);
            return 0;
        }
        let mut handed = Vec::new();
        state.pending.retain_mut(|signal| {
            let kept = !discarded(signal);
            match signal.timer {
                Some(timer) if !kept && timer.periodic => {
                    if self.lifted(1 << (signal.number - 1)) != 0 {
                        signal.born = generation();
                        return true;
                    }
                    handed.push((owner, signal.clone()));
                    false
                }
                _ => kept,
            }
        });
        refresh_own(state);
        let set = handed
            .iter()
            .fold(0, |set, (_, signal)| set | 1 << (signal.number - 1));
        if !handed.is_empty() {
            self.handed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(handed);
            self.any_handed.store(true, Ordering::SeqCst);
        }
        set
    }
    /// The timers' signals handed over since this was last called.
    pub(crate) fn take_handed(&self) -> Vec<PendingSignal> {
        use std::sync::atomic::Ordering;
        if !self.any_handed.swap(false, Ordering::SeqCst) {
            return Vec::new();
        }
        std::mem::take(
            &mut *self
                .handed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
        .into_iter()
        .map(|(_, signal)| signal)
        .collect()
    }
    /// Takes back the signals of `set` (bit `n - 1` for signal `n`) the
    /// drain of the inbox at `owner` handed over and that are not yet kept
    /// aside, as ones sent now: a thread that handed them over as an ignore
    /// lifted keeps them, as Linux queued them again then to it. Another
    /// thread's stay, for the group to queue to that thread.
    pub(crate) fn take_back(&self, owner: usize, set: u64) -> Vec<PendingSignal> {
        let mut handed = self
            .handed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut back = Vec::new();
        handed.retain(|(by, signal)| {
            let taken = *by == owner && set >> (signal.number - 1) & 1 != 0;
            if taken {
                back.push(PendingSignal {
                    born: generation(),
                    ..signal.clone()
                });
            }
            !taken
        });
        back
    }
}
/// `si_pid`, `si_status` and the CPU time (`si_utime`) of a SIGCHLD.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChildSignal {
    pub pid: u32,
    /// The child's real user ID.
    pub uid: u32,
    pub status: i32,
    /// Its CPU time, `si_utime` and `si_stime`.
    pub cpu: crate::CpuTime,
}
pub(crate) const SIGCHLD: i32 = 17;
/// The handler value of an ignored signal, and SIGCHLD's `sa_flags`.
pub(crate) const SIG_IGN: u64 = 1;
/// Whether an action of `handler` ignores signal `number`: `SIG_IGN`, or
/// the default (`SIG_DFL`, 0) for a signal whose default is to be ignored
/// (SIGCHLD, SIGCONT, SIGURG and SIGWINCH), or, with `init_drops`, the
/// default for any signal. The caller says whether the init of a nested
/// PID namespace drops this one when it has no handler for it, which
/// differs by where the signal is looked at: as it is sent, by how it is
/// sent ([`crate::targets::Tif::drops_unhandled`]; a timer's, not forced,
/// SIGKILL and SIGSTOP included); as it is taken, all but SIGKILL and
/// SIGSTOP; and not at all where only the action counts (`sigaction`
/// taking pending ones away, a sleep, a wait choosing what interrupts it).
pub(crate) fn ignores(handler: u64, number: i32, init_drops: bool) -> bool {
    handler == SIG_IGN || handler == 0 && (matches!(number, 17 | 18 | 23 | 28) || init_drops)
}
/// `flush_signal_handlers(t, 0)`, as `execve` and `CLONE_CLEAR_SIGHAND` reset
/// the actions: a handled signal goes back to its default, and an ignored one
/// stays ignored, with no flags, restorer or mask.
pub(crate) fn flushed(
    actions: &std::collections::BTreeMap<i32, SignalAction>,
) -> std::collections::BTreeMap<i32, SignalAction> {
    actions
        .iter()
        .filter(|(_, action)| action.handler == SIG_IGN)
        .map(|(&number, _)| {
            (
                number,
                SignalAction {
                    handler: SIG_IGN,
                    ..SignalAction::default()
                },
            )
        })
        .collect()
}
pub(crate) const SA_NOCLDSTOP: u64 = 1;
pub(crate) const SA_NOCLDWAIT: u64 = 2;
/// `si_code` values of SIGCHLD.
pub(crate) const CLD_EXITED: i32 = 1;
pub(crate) const CLD_KILLED: i32 = 2;
pub(crate) const CLD_DUMPED: i32 = 3;
pub(crate) const CLD_STOPPED: i32 = 5;
pub(crate) const CLD_CONTINUED: i32 = 6;
/// `si_timerid`, `si_overrun` and `si_value` of a timer's signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TimerSignal {
    pub id: i32,
    /// Which timer the process made it is, as another may get the ID once
    /// it is deleted.
    pub made: u64,
    pub overrun: i32,
    pub value: u64,
    /// The timer's [`crate::timers::PosixTimer::seq`] as it expired: a
    /// signal of an earlier setting is dropped as it is taken.
    pub seq: u64,
    /// Whether the timer was periodic as it sent it (Linux's
    /// `it_sig_periodic`): only such a signal is kept aside while ignored.
    pub periodic: bool,
}
impl TimerSignal {
    /// Whether both are of one timer, not of two that had one ID in turn.
    pub(crate) fn same_timer(&self, other: &Self) -> bool {
        self.id == other.id && self.made == other.made
    }
    /// Its timer expired once more, as `later` says, while it waits: a timer
    /// has one signal, which counts that as an overrun, or has the later
    /// setting's alone if the timer was set again since.
    pub(crate) fn expire_again(&mut self, later: &Self) {
        self.overrun = if self.seq == later.seq {
            self.overrun.saturating_add(later.overrun).saturating_add(1)
        } else {
            later.overrun
        };
        self.seq = later.seq;
        self.periodic = later.periodic;
    }
}
/// `si_code` of a signal from a POSIX timer.
pub(crate) const SI_TIMER: i32 = -2;
/// `si_code` of a signal from `tkill` or `tgkill`.
pub(crate) const SI_TKILL: i32 = -6;
/// `si_code` of a signal the kernel sends itself (`SEND_SIG_PRIV`), which
/// carries no sender: `si_pid` and `si_uid` stay 0.
pub(crate) const SI_KERNEL: i32 = 0x80;
/// Whether a siginfo of `code` for signal `number` names its sender in
/// `si_pid` and `si_uid`, as Linux lays it out: `SI_USER`, the other codes
/// a process gives (`SI_QUEUE`, `SI_TKILL`, ...), `SI_KERNEL` and above,
/// and SIGCHLD's child codes do. A POSIX timer's (`SI_TIMER`) holds its
/// timer and overrun there instead, `SI_SIGIO` and the poll codes (1 to
/// `NSIGPOLL` of any other signal) a band and descriptor, and the codes of
/// the fault signals (SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV), SIGPOLL
/// and SIGSYS, up to each one's last, their own fields.
pub(crate) fn names_sender(number: i32, code: i32) -> bool {
    const SI_SIGIO: i32 = -5;
    if code <= 0 {
        return code != SI_TIMER && code != SI_SIGIO;
    }
    if code >= SI_KERNEL {
        return true;
    }
    let last = match number {
        4 => 11,  // SIGILL
        5 => 6,   // SIGTRAP
        7 => 5,   // SIGBUS
        8 => 15,  // SIGFPE
        11 => 10, // SIGSEGV
        17 => 6,  // SIGCHLD
        29 => 6,  // SIGPOLL
        31 => 2,  // SIGSYS
        _ => 0,
    };
    if code <= last {
        return number == 17;
    }
    code > 6
}
/// SIGBUS's `BUS_MCEERR_AR`: a memory error consumed by the access.
pub(crate) const BUS_MCEERR_AR: i32 = 4;
/// The 128-byte `siginfo_t` of `signal`, as Linux fills it for the frame and
/// for `rt_sigtimedwait`.
pub(crate) fn siginfo(process: &ThreadState, signal: &PendingSignal) -> [u8; 128] {
    let mut info = [0u8; 128];
    if let Some(queued) = signal.queued {
        info[..48].copy_from_slice(&queued);
        info[0..4].copy_from_slice(&signal.number.to_le_bytes());
        return info;
    }
    info[0..4].copy_from_slice(&signal.number.to_le_bytes());
    info[8..12].copy_from_slice(&signal.code.to_le_bytes());
    if let Some(timer) = signal.timer {
        info[16..20].copy_from_slice(&timer.id.to_le_bytes());
        info[20..24].copy_from_slice(&timer.overrun.to_le_bytes());
        info[24..32].copy_from_slice(&timer.value.to_le_bytes());
    } else if signal.synchronous && signal.code > 0 {
        // A fault's, not a sent one that a bad frame made the forced
        // one ([`hold`]), whose code is none of the kernel's.
        info[16..24].copy_from_slice(&signal.addr.to_le_bytes());
        // `force_sig_mceerr` gives the poisoned page's size (`PAGE_SHIFT`)
        // as `si_addr_lsb`.
        if signal.number == crate::signal::SIGBUS && signal.code == BUS_MCEERR_AR {
            info[24..26].copy_from_slice(&12u16.to_le_bytes());
        }
    } else if let Some(child) = signal.child {
        // Times are in USER_HZ ticks.
        info[16..20].copy_from_slice(&child.pid.to_le_bytes());
        // User IDs as the receiver's user namespace shows them.
        let uid = process
            .credentials
            .user
            .shown(crate::users::Ids::User, child.uid);
        info[20..24].copy_from_slice(&uid.to_le_bytes());
        info[24..28].copy_from_slice(&child.status.to_le_bytes());
        info[32..40].copy_from_slice(&(child.cpu.user() / 10_000_000).to_le_bytes());
        info[40..48].copy_from_slice(&(child.cpu.system / 10_000_000).to_le_bytes());
    } else if signal.code != SI_KERNEL {
        let sender = signal.sender.unwrap_or(process.pid);
        info[16..20].copy_from_slice(&sender.to_le_bytes());
        let uid = signal.sender_uid.unwrap_or(process.credentials.uid);
        let uid = process.credentials.user.shown(crate::users::Ids::User, uid);
        info[20..24].copy_from_slice(&uid.to_le_bytes());
    }
    info
}
impl PendingSignal {
    /// Whether a POSIX timer sent it, or `ITIMER_REAL`. What it tells of
    /// itself does not say: `rt_sigqueueinfo` gives any `si_code` to one that
    /// a process sends itself.
    pub(crate) fn is_a_timer_s(&self) -> bool {
        self.timer.is_some() || self.interval
    }
    pub fn user(number: i32, code: i32) -> Self {
        Self {
            counted: false,
            share: Share::Unasked,
            target: PendingTarget::Process,
            number,
            code,
            addr: 0,
            trap: 0,
            error: 0,
            synchronous: false,
            timer: None,
            interval: false,
            child: None,
            sender: None,
            sender_uid: None,
            queued: None,
            born: generation(),
        }
    }
    pub fn thread(number: i32, code: i32) -> Self {
        Self {
            target: PendingTarget::Thread,
            ..Self::user(number, code)
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SavedFrame {
    pub base: u64,
    pub cpu: CpuState,
    pub alt_stack: AltStack,
}
fn put(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}
fn get(b: &[u8], at: usize) -> u64 {
    let mut v = [0; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(v)
}
/// Signal `number`'s bit in a signal set.
pub(crate) fn bit(number: i32) -> u64 {
    1u64 << (number - 1)
}
pub(crate) fn unblockable() -> u64 {
    (1 << 8) | (1 << 18)
}
pub(crate) fn on_altstack(cpu: &CpuState, stack: AltStack) -> bool {
    stack.flags & SS_DISABLE == 0
        && cpu.gpr[reg::RSP] >= stack.sp
        && cpu.gpr[reg::RSP]
            .checked_sub(stack.sp)
            .is_some_and(|offset| offset < stack.size)
}
pub(crate) fn queue(process: &mut ThreadState, signal: PendingSignal) {
    if signal.number == 18 {
        process.stopped = false;
        process.pending.retain(|s| !matches!(s.number, 19..=22));
        refresh_own(process);
    } else if matches!(signal.number, 19..=22) {
        process.pending.retain(|s| s.number != 18);
        refresh_own(process);
    }
    // Standard signals coalesce; each real-time number retains FIFO order. A
    // timer's is one with no signal but its own.
    let joined = match &signal.timer {
        Some(timer) => process.pending.expire_own(timer).is_some(),
        None => {
            let (joined, replaces) = crate::sigpending::meets(&process.pending, &signal);
            if replaces {
                process
                    .pending
                    .retain(|old| !crate::sigpending::replaced(old, &signal));
            }
            joined
        }
    };
    if joined {
        return;
    }
    let mut signal = signal;
    // One the thread sends itself, as a fault or SIGPIPE, which counts
    // whatever the limit; one from an inbox was counted there.
    if matches!(signal.share, Share::Unasked)
        && signal.number != 9
        && let Some(task) = process.counted.get()
        && let Some(charge) = task.queue_signal(None)
    {
        signal.share = Share::Held(charge, crate::sigpending::Beside::Maybe);
    }
    if !signal.counted && wakes(process, &signal) {
        process.arrivals = process.arrivals.wrapping_add(1);
    }
    if signal.timer.is_some()
        && process
            .pending
            .iter()
            .any(|old| crate::sigpending::replaced(old, &signal))
    {
        process
            .pending
            .retain(|old| !crate::sigpending::replaced(old, &signal));
    }
    process.pending.push(signal);
}
/// Where the signal `number` sent to the thread itself waits as the thread
/// blocks it, which a fault's joins ([`queue`]). Not a timer's, which may be
/// of an earlier setting and then goes as it is taken.
pub(crate) fn blocked_like(process: &ThreadState, number: i32) -> Option<usize> {
    if process.signal_mask & (1 << (number - 1)) == 0 {
        return None;
    }
    process.pending.iter().position(|signal| {
        signal.number == number && signal.target == PendingTarget::Thread && signal.timer.is_none()
    })
}
/// Sends the calling thread SIGPIPE, as `send_sig` to `current` does.
pub(crate) fn broken_pipe(c: &mut crate::syscalls::Context<'_>) {
    c.group.send_own((c.tid, c.inbox), c.process, 13);
}
/// Sends the calling thread SIGXFSZ, for a file it would take past
/// `RLIMIT_FSIZE`, as [`broken_pipe`] sends SIGPIPE.
pub(crate) fn file_too_large(c: &mut crate::syscalls::Context<'_>) {
    c.group.send_own((c.tid, c.inbox), c.process, 25);
}
/// The standard signals pending for `process`'s thread alone, each with
/// the generation it was sent in, as
/// [`crate::targets::Tif::queues`] reads them: not one Linux would have
/// dropped as ignored, which waits here until delivery drops it.
pub(crate) fn own_set(process: &ThreadState) -> impl Iterator<Item = (i32, u64)> {
    process
        .pending
        .iter()
        .filter(|s| {
            s.target == PendingTarget::Thread && (1..32).contains(&s.number) && wakes(process, s)
        })
        .map(|s| (s.number, s.born))
}
/// Removes `process`'s pending signal at `index`, as its thread takes it,
/// and tells its [`crate::targets::Tif`] that it is no longer pending, so
/// that one sent next is counted as it is sent, not only at the thread's
/// next drain. It counts as queued no more, whatever is done with it.
pub(crate) fn take_pending(process: &mut ThreadState, index: usize) -> PendingSignal {
    let mut signal = process.pending.remove(index);
    signal.share = Share::Unasked;
    refresh_own(process);
    signal
}
/// Tells `process`'s [`crate::targets::Tif`] its own pending standard
/// signals after some of them went away, so that one of their numbers sent
/// next is counted as it is sent, not only at the thread's next drain.
pub(crate) fn refresh_own(process: &ThreadState) {
    if let Some(tif) = process.seat.tif() {
        tif.set_own(own_set(process));
    }
}
/// Whether Linux would queue `signal` for `process`, and so wake a signal
/// file (`signalfd_notify`): not when it is unblocked and ignored, which
/// `prepare_signal` drops as it is sent, as the init of a nested PID
/// namespace drops one it has no handler for
/// ([`crate::targets::Tif::drops_unhandled`]).
pub(crate) fn wakes(process: &ThreadState, signal: &PendingSignal) -> bool {
    let blocked = process.signal_mask & (1u64 << (signal.number - 1)) != 0;
    let action = process
        .signal_actions
        .get(&signal.number)
        .copied()
        .unwrap_or_default();
    let init_drops = process
        .seat
        .tif()
        .is_some_and(|tif| tif.drops_unhandled(signal.number, signal.synchronous));
    let ignored = ignores(action.handler, signal.number, init_drops);
    signal.synchronous || blocked || !ignored
}

/// The clock a sleep counts on: a host clock, the process's CPU time
/// (`CLOCK_PROCESS_CPUTIME_ID`), or the CPU time of another process or of
/// another thread of the process, kept as the task rather than its ID,
/// which another task may have once it is gone, so a restart cannot find
/// another task by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SleepClock {
    Host(ClockId),
    ProcessCpu,
    Process(crate::processes::TaskRef),
    Thread(crate::processes::TaskRef),
}
impl SleepClock {
    /// Whether it counts CPU time, which a sleep looks at every tick.
    pub(crate) fn is_cpu(self) -> bool {
        !matches!(self, Self::Host(_))
    }
}

/// A wait that `restart_syscall` resumes after a stop, with its absolute
/// deadline, as Linux's `restart_block` keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RestartBlock {
    /// nanosleep or a relative clock_nanosleep: the clock, the deadline on
    /// it and where the time left goes (0 for nowhere).
    Sleep {
        clock: SleepClock,
        deadline: u64,
        rem: u64,
    },
    /// poll with a timeout: its array and the monotonic deadline.
    Poll { fds: u64, nfds: u64, deadline: u64 },
    /// A timed futex wait, as Linux's `futex_wait_restart` resumes it: the
    /// word, the value it must still hold, the bitset, and the deadline on
    /// the wait's clock.
    Futex {
        uaddr: u64,
        value: u32,
        private: bool,
        mask: u32,
        clock: ClockId,
        deadline: u64,
    },
}

/// Whether Linux runs syscall `number` again when a signal that runs no
/// handler (a stop) interrupts it: the calls that return ERESTARTSYS or
/// ERESTARTNOHAND, listed as Linux has them, including some not implemented
/// here yet. The waits Linux resumes through restart_syscall with the time
/// left (nanosleep, a relative clock_nanosleep, poll and a futex wait with a
/// timeout) are not listed: they arm a [`RestartBlock`] themselves when
/// interrupted. epoll_wait, epoll_pwait, epoll_pwait2 and rt_sigtimedwait
/// give EINTR, as on Linux.
pub(crate) fn restarts_without_handler(number: u64, args: &[u64; 6]) -> bool {
    match number {
        // read, write, pread64, pwrite64, readv, writev, preadv, pwritev,
        // preadv2, pwritev2, wait4, waitid, pause, rt_sigsuspend, flock, the
        // blocking socket calls with sendmmsg and recvmmsg (a wait that
        // SO_RCVTIMEO or SO_SNDTIMEO limits gives EINTR instead, and clears
        // the restart itself), msgsnd, msgrcv, mq_timedsend,
        // mq_timedreceive, mq_notify (whose SIGEV_THREAD socket waits for
        // room), sendfile (whose pipe or socket output waits for
        // room, ERESTARTSYS as splice's wait_for_space), splice, tee and
        // vmsplice.
        0
        | 1
        | 17..=20
        | 295
        | 296
        | 327
        | 328
        | 299
        | 307
        | 61
        | 247
        | 34
        | 130
        | 73
        | 40
        | 43
        | 288
        | 44..=47
        | 69
        | 70
        | 242
        | 243
        | 244
        | 275
        | 276
        | 278 => true,
        // fcntl's F_SETLKW and F_OFD_SETLKW.
        72 => matches!(args[1], 7 | 38),
        // open, creat, openat, open_by_handle_at and openat2, which wait to
        // open a FIFO or for a lease's break, and truncate, which waits for
        // the break.
        2 | 76 | 85 | 257 | 304 | 437 => true,
        // execve and execveat, whose opens wait for a lease's break.
        59 | 322 => true,
        // poll with no timeout, and ppoll, select and pselect6 always: they
        // write the time left back to their timeout, so a restart goes on.
        7 => (args[2] as i32) < 0,
        23 | 270 | 271 => true,
        // futex FUTEX_WAIT and FUTEX_WAIT_BITSET without a timeout.
        202 => matches!(args[1] & 127, 0 | 9) && args[3] == 0,
        // futex_waitv and futex2's futex_wait, whose timeout is absolute
        // (`ERESTARTSYS`).
        449 | 455 => true,
        // syslog's SYSLOG_ACTION_READ, which waits for the log (`ERESTARTSYS`).
        103 => crate::syslog::waits(args[0]),
        // io_pgetevents (`ERESTARTNOHAND`); io_getevents gives EINTR.
        333 => true,
        _ => false,
    }
}

/// Whether a handler set with SA_RESTART runs the interrupted syscall
/// `number` again: the calls that return ERESTARTSYS. pause, rt_sigsuspend,
/// poll, ppoll, select, pselect6, msgsnd, msgrcv, io_pgetevents and an
/// absolute clock_nanosleep return ERESTARTNOHAND, and the waits armed to go on
/// through restart_syscall
/// ERESTART_RESTARTBLOCK, which a handler ends with EINTR whatever its flags.
/// The last two are not entered here: the interrupted wait records them (as
/// 230 or 219) in place of its own number.
pub(crate) fn restarts_with_handler(number: u64) -> bool {
    !matches!(
        number,
        7 | 23 | 34 | 69 | 70 | 130 | 219 | 230 | 270 | 271 | 333
    )
}

/// `SYNCHRONOUS_MASK`: what `next_signal` takes first of a queue.
const SYNCHRONOUS_MASK: u64 = (1 << (11 - 1))
    | (1 << (7 - 1))
    | (1 << (4 - 1))
    | (1 << (5 - 1))
    | (1 << (8 - 1))
    | (1 << (31 - 1));

/// Shared selection for delivery and syscall-restart preview, as Linux's
/// `get_signal` takes them: SIGKILL first, then a signal a fault raised
/// (`dequeue_synchronous_signal`), then the thread's own before the
/// process's (`dequeue_signal`). In each, `next_signal` takes SIGSEGV,
/// SIGBUS, SIGILL, SIGTRAP, SIGFPE and SIGSYS first, then the lowest number;
/// queue position breaks ties, so a real-time signal's instances come in the
/// order they were queued.
///
/// A wait (`skip_ignored`) passes over one its action ignores that Linux
/// would have dropped as it was sent (`sig_ignored`), as some come here
/// unfiltered (a child's SIGCHLD): one the thread's own mask does not block,
/// of a thread not traced. One it blocks ends the wait once the call's mask
/// lets it through (ppoll, pselect6, epoll_pwait, io_pgetevents,
/// io_uring_enter, rt_sigsuspend), as Linux's `signal_pending` sees it, and
/// goes as it is taken.
pub(crate) fn next_pending(process: &ThreadState, skip_ignored: bool) -> Option<usize> {
    let own_mask = match process.wait_own_mask {
        Some((wait, own)) if wait == process.signal_mask => own,
        _ => process.signal_mask,
    };
    let traced = process.seat.tif().is_some_and(|tif| tif.traced());
    process
        .pending
        .iter()
        .enumerate()
        .filter(|(_, signal)| {
            let bit = 1u64 << (signal.number - 1);
            let eligible = (signal.synchronous
                || matches!(signal.number, 9 | 19)
                || process.signal_mask & bit == 0)
                && (!process.stopped || matches!(signal.number, 9 | 18));
            let dropped = skip_ignored
                && !signal.synchronous
                && !traced
                && own_mask & bit == 0
                && ignores(
                    process
                        .signal_actions
                        .get(&signal.number)
                        .map_or(0, |action| action.handler),
                    signal.number,
                    false,
                );
            eligible && !dropped
        })
        .min_by_key(|(index, signal)| {
            (
                signal.number != 9,
                !signal.synchronous,
                signal.target != PendingTarget::Thread,
                SYNCHRONOUS_MASK & (1u64 << (signal.number - 1)) == 0,
                signal.number,
                *index,
            )
        })
        .map(|(index, _)| index)
}
pub(crate) fn install(
    process: &mut ThreadState,
    cpu: &mut CpuState,
    mem: &AddressSpace,
    signal: PendingSignal,
    action: SignalAction,
    stack_limits: (u64, u64, paludarium_mmu::Overcommit),
) -> Result<(), ()> {
    let old_stack = process.alt_stack;
    let already_on = on_altstack(cpu, old_stack);
    let top = if action.flags & SA_ONSTACK != 0 && !already_on && old_stack.flags & SS_DISABLE == 0
    {
        old_stack.sp.checked_add(old_stack.size).ok_or(())?
    } else {
        cpu.gpr[reg::RSP].checked_sub(128).ok_or(())?
    };
    let base = (top.checked_sub(FRAME_SIZE as u64).ok_or(())? & !15)
        .checked_sub(8)
        .ok_or(())?;
    if base
        .checked_add(FRAME_SIZE as u64)
        .is_none_or(|end| end > USER_ADDRESS_LIMIT)
        || action.handler >= USER_ADDRESS_LIMIT
        || action.restorer >= USER_ADDRESS_LIMIT
    {
        return Err(());
    }
    let mut b = [0u8; FRAME_SIZE];
    let fp = usize::try_from(((base + 440 + 63) & !63) - base).map_err(|_| ())?;
    put(&mut b, 0, action.restorer);
    let (cs, ss) = (cpu.segments[segments::CS], cpu.segments[segments::SS]);
    // `user_64bit_mode`: only a 64-bit task's frame restores SS strictly.
    put(
        &mut b,
        UC,
        if cs == segments::USER_CS {
            UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS
        } else {
            UC_SIGCONTEXT_SS
        },
    );
    put(&mut b, UC + 16, old_stack.sp);
    put(
        &mut b,
        UC + 24,
        u64::from(old_stack.flags | u32::from(already_on)),
    );
    put(&mut b, UC + 32, old_stack.size);
    for (slot, reg) in REGS.iter().enumerate() {
        put(&mut b, SC + slot * 8, cpu.gpr[*reg]);
    }
    put(&mut b, SC + 128, cpu.rip.0);
    put(&mut b, SC + 136, cpu.rflags);
    // cs, gs, fs and ss: gs and fs are 0, as Linux's 64-bit frame has them.
    put(&mut b, SC + 144, u64::from(cs) | u64::from(ss) << 48);
    put(&mut b, SC + 152, signal.error);
    put(&mut b, SC + 160, signal.trap);
    put(&mut b, SC + 168, process.signal_mask);
    put(
        &mut b,
        SC + 176,
        if signal.trap == 14 { signal.addr } else { 0 },
    );
    put(&mut b, SC + 184, base + fp as u64);
    put(&mut b, MASK, process.signal_mask);
    b[INFO..INFO + 128].copy_from_slice(&siginfo(process, &signal));
    b[fp..fp + FX_WRITTEN].copy_from_slice(&cpu.fx_image());
    // Writing the frame below a mapping that grows down extends it, as
    // Linux's fault on the user copy does.
    mem.grow_down(
        GuestAddr(base),
        stack_limits.0,
        stack_limits.1,
        stack_limits.2,
    );
    mem.write(GuestAddr(base), &b).map_err(|_| ())?;
    process.frames.push(SavedFrame {
        base,
        cpu: cpu.clone(),
        alt_stack: old_stack,
    });
    if action.flags & SA_RESETHAND != 0 {
        process
            .signal_actions
            .insert(signal.number, SignalAction::default());
    }
    process.signal_mask |= action.mask;
    if action.flags & SA_NODEFER == 0 {
        process.signal_mask |= 1u64 << (signal.number - 1)
    }
    process.signal_mask &= !unblockable();
    if old_stack.flags & (1 << 31) != 0
        && on_altstack(
            &CpuState {
                gpr: {
                    let mut g = cpu.gpr;
                    g[reg::RSP] = base;
                    g
                },
                ..cpu.clone()
            },
            old_stack,
        )
    {
        process.alt_stack = AltStack::default();
    }
    // A handler starts with the x87 and SSE state as after a reset.
    cpu.x87 = X87::default();
    cpu.mxcsr = INITIAL_MXCSR;
    cpu.rip = GuestAddr(action.handler);
    cpu.gpr[reg::RSP] = base;
    cpu.gpr[reg::RDI] = signal.number as u64;
    cpu.gpr[reg::RSI] = base + INFO as u64;
    cpu.gpr[reg::RDX] = base + UC as u64;
    cpu.rflags &= !(flag::DF | flag::TF | flag::RF);
    cpu.repeat_continuation = None;
    // The handler runs in `__USER_CS`, on the task's SS if that is still a
    // valid stack segment (`force_valid_ss`); DS and ES stay as they are.
    cpu.segments[segments::CS] = segments::USER_CS;
    cpu.segments[segments::SS] = valid_stack(ss, mem);
    Ok(())
}
/// `rt_sigreturn`'s `restore_sigcontext`. The frame's cs and ss are taken
/// with RPL 3; a cs of compatibility mode, which the virtual CPU does not
/// run, is refused. An ss that is no stack segment is replaced by `__USER_DS`
/// unless the frame says to restore it strictly (`force_valid_ss`); then the
/// context is restored and the return to it faults, as Linux's `iret` does,
/// which `Ok(Some(fault))` gives; so does a cs that is no code segment.
///
/// A frame that was read gives the thread its mask also where the rest
/// cannot be restored (`Err`), as Linux takes the mask first: the SIGSEGV
/// that follows ([`bad_frame`]) finds the signals that mask lets
/// through. A floating-point state that cannot be read leaves the frame's
/// registers restored, unless the return to them would fault on its cs or
/// ss. A call that fails gives 0, as the frame of
/// SIGSEGV's handler then shows.
pub(crate) fn restore(
    process: &mut ThreadState,
    cpu: &mut CpuState,
    mem: &AddressSpace,
) -> Result<Option<SegmentFault>, Refused> {
    // The restorer was reached through ret, so RSP points immediately after pretcode.
    let mut b = [0u8; 312];
    let read = cpu.gpr[reg::RSP]
        .checked_sub(8)
        .is_some_and(|base| mem.read(GuestAddr(base), &mut b).is_ok());
    if !read {
        cpu.gpr[reg::RAX] = 0;
        return Err(Refused::AsLinux);
    }
    let restored = restore_read(process, cpu, mem, &b);
    if restored.is_err() {
        process.signal_mask = get(&b, MASK) & !unblockable();
        cpu.gpr[reg::RAX] = 0;
    }
    restored
}
/// Why [`restore`] did not restore a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// As Linux refuses it: no frame could be read, or its floating-point
    /// state could not.
    AsLinux,
    /// Only here: Linux restores the frame, or runs what it leads to
    /// otherwise (a stack pointer or instruction pointer above user space,
    /// a compatibility-mode cs, an alternate stack it would take, a state
    /// that cannot be read in a frame whose cs or ss does not load).
    Here,
}
/// What becomes of a signal frame that could not be restored ([`bad_frame`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BadFrame {
    /// SIGSEGV is forced on the thread ([`crate::rseq::forced_sigsegv`]).
    Forced,
    /// The SIGSEGV that waits for the thread is the one it gets.
    Waiting,
    /// The process ends by this signal.
    Ends(i32),
}
/// What a signal frame that could not be restored leads to, in a thread
/// that a tracer follows (`traced`) or not, of a process that is the init
/// of its PID namespace (`init`) or not.
///
/// Linux forces SIGSEGV on the thread (`force_sig`): from the kernel
/// (`SI_KERNEL`), ahead of the signals that wait, and fatal where the
/// thread blocks or ignores it. Where a SIGSEGV waits for the thread
/// already, that one takes the forced one in and goes in its own turn
/// among the others. So one the thread has a handler for and does not
/// block is taken as any signal is, and one it blocks, ignores or has no
/// handler for ends the process, unless a SIGILL, SIGTRAP, SIGBUS or SIGFPE
/// that waits for the thread ends it first.
///
/// Only what this look can decide is done so: the SIGSEGV that waits is
/// the next signal the thread takes ([`hold`] then keeps it so), or the
/// first of those four is one with no action, which ends the process. In
/// every other case the process ends by SIGSEGV at once, which is not
/// always as Linux: with a tracer, where the SIGSEGV that waits is a
/// timer's (it may be dropped as it is taken), in the init of a PID
/// namespace before a signal with no action, where one of the four has a
/// handler, whose frame Linux would set up first, or is ignored, where a
/// SIGKILL or a fault's signal waits as well, or one of the five sent with
/// a code like a fault's, and for a frame that only the emulator refuses
/// ([`Refused::Here`]), which Linux would restore.
pub(crate) fn bad_frame(
    process: &ThreadState,
    refused: Refused,
    traced: bool,
    init: bool,
) -> BadFrame {
    use paludarium_types::signal::SIGSEGV;
    let own =
        |s: &PendingSignal, number: i32| s.number == number && s.target == PendingTarget::Thread;
    if !process.pending.iter().any(|s| own(s, SIGSEGV)) {
        return BadFrame::Forced;
    }
    let ends = BadFrame::Ends(SIGSEGV);
    // A signal sent with a code like the kernel's is one Linux takes as a
    // fault's, ahead of the others.
    let like_a_fault = |s: &PendingSignal| {
        let code = s.queued.map_or(s.code, |queued| {
            i32::from_le_bytes([queued[8], queued[9], queued[10], queued[11]])
        });
        code > 0
            && [4, 5, 7, 8, SIGSEGV]
                .into_iter()
                .any(|number| own(s, number))
    };
    if traced
        || refused == Refused::Here
        || process.pending.iter().any(|s| {
            own(s, SIGSEGV) && s.is_a_timer_s() || s.number == 9 || s.synchronous || like_a_fault(s)
        })
    {
        return ends;
    }
    let blocked = |number: i32| process.signal_mask & (1u64 << (number - 1)) != 0;
    let handler = |number: i32| {
        process
            .signal_actions
            .get(&number)
            .map_or(0, |action| action.handler)
    };
    // Those `next_pending` gives before a SIGSEGV of the thread's own.
    let first = [4, 5, 7, 8]
        .into_iter()
        .find(|&number| !blocked(number) && process.pending.iter().any(|s| own(s, number)));
    match first {
        Some(number) => {
            let timer_s = process
                .pending
                .iter()
                .any(|s| own(s, number) && s.is_a_timer_s());
            if handler(number) == 0 && !timer_s && !init {
                BadFrame::Ends(number)
            } else {
                ends
            }
        }
        None if !blocked(SIGSEGV) && handler(SIGSEGV) > 1 => {
            match next_pending(process, false).map(|index| &process.pending[index]) {
                Some(next) if own(next, SIGSEGV) => BadFrame::Waiting,
                _ => ends,
            }
        }
        None => ends,
    }
}
/// Makes the SIGSEGV that waits for the thread the one a bad frame forced
/// ([`BadFrame::Waiting`]): it keeps its place in the queue, and from now
/// it is taken before any signal that comes later, and ends the process if
/// the thread blocks or ignores it by then, as a forced signal does. Its
/// siginfo stays the one it came with ([`siginfo`] tells a sent signal from
/// a fault's by its code), and a timer's signal does not take its place
/// ([`crate::sigpending::replaced`]). A `sigaction` of another thread that
/// ignores SIGSEGV meanwhile discards it like any signal that waits.
pub(crate) fn hold(process: &mut ThreadState) {
    use paludarium_types::signal::SIGSEGV;
    let found = process
        .pending
        .iter()
        .position(|s| s.number == SIGSEGV && s.target == PendingTarget::Thread);
    if let Some(index) = found {
        process
            .pending
            .change(|pending| pending[index].synchronous = true);
    }
}
/// The siginfo of the signal `number` that waits for the thread, which a
/// process a bad frame ends by it ([`BadFrame::Ends`]) is ended with.
pub(crate) fn own_siginfo(process: &ThreadState, number: i32) -> Option<[u8; 128]> {
    process
        .pending
        .iter()
        .find(|s| s.number == number && s.target == PendingTarget::Thread && !s.is_a_timer_s())
        .map(|signal| siginfo(process, signal))
}
/// [`restore`], of the frame `b`.
fn restore_read(
    process: &mut ThreadState,
    cpu: &mut CpuState,
    mem: &AddressSpace,
    b: &[u8; 312],
) -> Result<Option<SegmentFault>, Refused> {
    let saved = process.frames.last().cloned();
    let mut restored = saved
        .as_ref()
        .map_or_else(|| cpu.clone(), |s| s.cpu.clone());
    for (slot, reg) in REGS.iter().enumerate() {
        restored.gpr[*reg] = get(b, SC + slot * 8);
    }
    restored.rip = GuestAddr(get(b, SC + 128));
    if restored.rip.0 >= USER_ADDRESS_LIMIT || restored.gpr[reg::RSP] >= USER_ADDRESS_LIMIT {
        return Err(Refused::Here);
    }
    let selectors = get(b, SC + 144);
    let cs = selectors as u16 | 3;
    let mut ss = (selectors >> 48) as u16 | 3;
    if get(b, UC) & UC_STRICT_RESTORE_SS == 0 {
        ss = valid_stack(ss, mem);
    }
    // `iret` checks CS before SS.
    let fault = {
        let ldt = mem
            .ldt()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match segments::check_code(cs, &ldt, true) {
            Ok(segments::CodeMode::Long) => segments::check_stack(ss, &ldt).err(),
            Ok(segments::CodeMode::Compatibility) => return Err(Refused::Here),
            Err(fault) => Some(fault),
        }
    };
    // DS, ES, FS and GS are the thread's, not members of the frame.
    restored.segments = cpu.segments;
    restored.segments[segments::CS] = cs;
    restored.segments[segments::SS] = ss;
    // `FIX_EFLAGS`: what popf may change, and RF, which an execute
    // breakpoint's frame keeps so that the instruction runs once.
    let fixed = flag::USER_WRITABLE | flag::RF;
    restored.rflags = (cpu.rflags & !fixed) | (get(b, SC + 136) & fixed) | flag::RESERVED1;
    // FS/GS bases are thread state, not members of Linux sigcontext.
    restored.fs_base = cpu.fs_base;
    restored.gs_base = cpu.gs_base;
    let fp = get(b, SC + 184);
    if fp != 0 {
        let mut f = [0u8; 512];
        let read = fp & 15 == 0
            && mem.read(GuestAddr(fp), &mut f).is_ok()
            && f[..FX_WRITTEN]
                .try_into()
                .is_ok_and(|written| restored.restore_fx_image(written));
        if !read {
            // A frame whose return would fault on its cs or ss as well is
            // left alone, like any other that cannot be restored.
            if fault.is_some() {
                return Err(Refused::Here);
            }
            // The registers of the frame are the thread's by now: the
            // handler of the SIGSEGV that follows returns to them. The
            // floating-point state stays the thread's own.
            restored.repeat_continuation = None;
            restored.x87 = cpu.x87;
            restored.mxcsr = cpu.mxcsr;
            restored.xmm = cpu.xmm;
            process.frames.pop();
            *cpu = restored;
            return Err(Refused::AsLinux);
        }
    }
    if saved.as_ref().is_none_or(|saved| {
        restored.rip != saved.cpu.rip
            || restored.rflags != saved.cpu.rflags
            || restored.gpr[reg::RCX] != saved.cpu.gpr[reg::RCX]
            || restored.gpr[reg::RSI] != saved.cpu.gpr[reg::RSI]
            || restored.gpr[reg::RDI] != saved.cpu.gpr[reg::RDI]
    }) {
        restored.repeat_continuation = None
    }
    let alt = AltStack {
        sp: get(b, UC + 16),
        flags: get(b, UC + 24) as u32 & !1,
        size: get(b, UC + 32),
    };
    if alt.flags & !(SS_DISABLE | (1 << 31)) != 0
        || alt
            .sp
            .checked_add(alt.size)
            .is_none_or(|end| end > USER_ADDRESS_LIMIT)
    {
        return Err(Refused::Here);
    }
    process.signal_mask = get(b, MASK) & !unblockable();
    process.alt_stack = alt;
    process.frames.pop();
    *cpu = restored;
    Ok(fault)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RealTimer {
    pub deadline: Option<u64>,
    pub interval: u64,
}
/// The index of the lowest-numbered signal in `set` (bit n-1 for signal n).
pub(crate) fn lowest_in(pending: &[PendingSignal], set: u64) -> Option<usize> {
    pending
        .iter()
        .enumerate()
        .filter(|(_, s)| (1..=64).contains(&s.number) && set >> (s.number - 1) & 1 != 0)
        .min_by_key(|(index, s)| (s.number, *index))
        .map(|(index, _)| index)
}
/// Whether signal `number`, of the default action, ends the process as it
/// is sent (`complete_signal`). SIGCHLD, SIGCONT, SIGURG and SIGWINCH are
/// ignored by default, and SIGSTOP, SIGTSTP, SIGTTIN and SIGTTOU stop;
/// SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV, SIGXCPU,
/// SIGXFSZ and SIGSYS dump a core, which their taker starts.
pub(crate) fn kills_at_send(number: i32) -> bool {
    (1..=64).contains(&number) && !matches!(number, 17..=23 | 28 | 3..=8 | 11 | 24 | 25 | 31)
}
/// Whether a waiting signal `number` ends the process, as a thread that
/// blocks `mask` finds it: SIGKILL, or one that [`kills_at_send`].
pub(crate) fn fatal(number: i32, mask: u64, action: SignalAction) -> bool {
    number == 9
        || kills_at_send(number) && mask & (1u64 << (number - 1)) == 0 && action.handler == 0
}
/// Whether a signal of a timer that `process` took in ends it
/// ([`crate::ThreadGroup::timer_ends`]).
pub(crate) fn timer_ends(process: &ThreadState) -> bool {
    process.pending.iter().any(|signal| {
        let action = process.signal_actions.get(&signal.number);
        signal.is_a_timer_s()
            && fatal(
                signal.number,
                process.signal_mask,
                action.copied().unwrap_or_default(),
            )
    })
}
/// The earliest deadline of the interval timer, the POSIX timers and what is
/// due in the session ([`crate::deadlines`]).
pub(crate) fn next_deadline(process: &ThreadState) -> Option<u64> {
    [next_timer(process), process.due]
        .into_iter()
        .flatten()
        .min()
}
/// The earliest deadline of the interval timer and the POSIX timers, on the
/// host's monotonic clock.
pub(crate) fn next_timer(process: &ThreadState) -> Option<u64> {
    [process.timer.deadline, process.posix_deadline]
        .into_iter()
        .flatten()
        .min()
}
/// Runs the interval timer out at `now`: its SIGALRM is queued if `queues`,
/// which `it_real_fn`'s send asks as `sig_ignored` does (an ignored one the
/// leader does not block is dropped), and the timer goes on either way.
pub(crate) fn expire_timer(process: &mut ThreadState, now: u64, queues: impl FnOnce() -> bool) {
    if let Some(deadline) = process.timer.deadline
        && now >= deadline
    {
        let interval = process.timer.interval;
        process.timer.deadline = if interval == 0 {
            None
        } else {
            (now - deadline)
                .checked_div(interval)
                .and_then(|n| n.checked_add(1))
                .and_then(|n| n.checked_mul(interval))
                .and_then(|delta| deadline.checked_add(delta))
        };
        if queues() {
            let signal = PendingSignal {
                interval: true,
                ..PendingSignal::user(14, SI_KERNEL)
            };
            queue(process, signal);
        }
    }
}

#[cfg(test)]
mod fatal_tests {
    use super::*;

    /// The codes whose siginfo names its sender, by signal.
    #[test]
    fn a_siginfo_names_its_sender_by_its_layout() {
        // What a process gives: all but a timer's and SI_SIGIO.
        for code in [0, -1, -3, -4, -6, -7, -60] {
            assert!(names_sender(10, code), "{code}");
        }
        assert!(!names_sender(10, SI_TIMER));
        assert!(!names_sender(10, -5));
        // SI_KERNEL and above.
        assert!(names_sender(10, SI_KERNEL));
        assert!(names_sender(11, 0x100));
        // A fault signal's codes up to its last, then the poll codes, then
        // none.
        for (number, last) in [(4, 11), (5, 6), (7, 5), (8, 15), (11, 10), (29, 6), (31, 2)] {
            for code in 1..=last {
                assert!(!names_sender(number, code), "{number} {code}");
            }
            assert_eq!(names_sender(number, last + 1), last + 1 > 6, "{number}");
        }
        // SIGCHLD's child codes name the child.
        for code in 1..=6 {
            assert!(names_sender(17, code), "{code}");
        }
        // Any other signal: poll codes up to NSIGPOLL.
        assert!(!names_sender(10, 1));
        assert!(!names_sender(40, 6));
        assert!(names_sender(10, 7));
        assert!(names_sender(17, 7));
    }

    /// `SIG_IGN` ignores every signal it can be set for, the default only
    /// SIGCHLD, SIGCONT, SIGURG and SIGWINCH, or every signal when the
    /// init of a nested PID namespace drops it, and a handler none.
    #[test]
    fn an_action_ignores_by_sig_ign_by_default_or_as_an_init_drops() {
        for number in 1..=64 {
            let by_default = matches!(number, 17 | 18 | 23 | 28);
            assert!(ignores(SIG_IGN, number, false), "{number}");
            assert!(ignores(SIG_IGN, number, true), "{number}");
            assert_eq!(ignores(0, number, false), by_default, "{number}");
            assert!(ignores(0, number, true), "{number}");
            assert!(!ignores(0x1000, number, false), "{number}");
            assert!(!ignores(0x1000, number, true), "{number}");
        }
    }

    /// `sig_fatal`, less the signals that dump core.
    #[test]
    fn a_fatal_signal_is_unblocked_and_of_a_default_action_that_ends() {
        let default = SignalAction::default();
        let handled = SignalAction {
            handler: 0x1000,
            ..default
        };
        for number in [1, 2, 9, 13, 14, 15, 16, 26, 27, 30, 34, 64] {
            assert!(fatal(number, 0, default), "{number}");
            assert_eq!(fatal(number, 1 << (number - 1), handled), number == 9);
            assert_eq!(fatal(number, 0, handled), number == 9);
            assert_eq!(fatal(number, 1 << (number - 1), default), number == 9);
        }
        for number in [
            3, 4, 5, 6, 7, 8, 11, 17, 18, 19, 20, 21, 22, 23, 24, 25, 28, 31,
        ] {
            assert!(!fatal(number, 0, default), "{number}");
        }
    }
}
