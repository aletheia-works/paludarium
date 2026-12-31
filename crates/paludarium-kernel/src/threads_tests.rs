use super::*;
use crate::credentials::TaskIds;
use crate::threads::{Core, Fate};
use paludarium_mmu::{MappingKind, Prot};
use paludarium_types::{Errno, GuestAddr};
use std::sync::atomic::Ordering;
const DATA: u64 = 0x600000;
#[test]
fn timer_receipt_survives_process_dispatch_and_owner_acknowledges_kind() {
    let inbox = SignalInbox::default();
    let mut other = ThreadState::default();
    inbox.timer_changed();
    inbox.drain_process(&mut other);
    assert!(inbox.wake_token().load(Ordering::SeqCst));
    let receipt = inbox.drain(&mut other);
    assert!(receipt.timer_changed);
    assert!(!receipt.interrupted);
    assert!(!inbox.wake_token().load(Ordering::SeqCst));
    inbox.timer_changed();
    inbox.interrupt();
    inbox.send_thread(10, 0).unwrap();
    inbox.drain_process(&mut other);
    let receipt = inbox.drain(&mut other);
    assert!(receipt.timer_changed && receipt.interrupted && receipt.signals);
    let receipt = inbox.drain(&mut other);
    assert!(!receipt.timer_changed && !receipt.interrupted && !receipt.signals);
    std::thread::scope(|scope| {
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(0);
        let inbox = &inbox;
        scope.spawn(move || {
            ack_rx.recv().unwrap();
            inbox.timer_changed();
            inbox.send_thread(12, 0).unwrap();
        });
        ack_tx.send(()).unwrap();
    });
    let receipt = inbox.drain(&mut other);
    assert!(receipt.timer_changed && receipt.signals && !receipt.interrupted);
}
#[test]
fn preentry_timer_metadata_keeps_sleep_deadline_but_real_interrupt_wins() {
    use paludarium_host::{ClockId, Host};
    for (changes, mode) in [(1, 0), (2, 0), (8, 0), (2, 1), (2, 2), (2, 3), (2, 4)] {
        let host = Arc::new(paludarium_host::testing::RecordingHost::new());
        let inbox = Arc::new(SignalInbox::default());
        let mut k = Kernel::new(host.clone()).with_signal_inbox(inbox.clone());
        k.group.register(1, inbox.clone());
        let group = k.group.clone();
        std::thread::spawn(move || {
            for i in 0..changes {
                group.set_timer(signals::RealTimer {
                    deadline: (i % 2 == 1).then_some(1_000_000_000),
                    interval: 0,
                });
            }
            group.drain_process(&mut ThreadState::default());
        })
        .join()
        .unwrap();
        if mode == 1 {
            inbox.interrupt();
        }
        assert!(inbox.wake_token().load(Ordering::SeqCst));
        let mut t = thread();
        match mode {
            2 => {
                t.state.signal_mask = 1 << 9;
                inbox.send_thread(10, 0).unwrap();
            }
            3 => {
                t.state.signal_actions.insert(
                    10,
                    SignalAction {
                        handler: 1,
                        ..SignalAction::default()
                    },
                );
                inbox.send_thread(10, 0).unwrap();
            }
            4 => k.group.stop(ExitStatus::Signaled(9)),
            _ => {}
        }
        let m = memory();
        m.write(GuestAddr(DATA + 8), &200_000_000u64.to_le_bytes())
            .unwrap();
        t.cpu.gpr[reg::RAX] = syscalls::nr::NANOSLEEP;
        t.cpu.gpr[reg::RDI] = DATA;
        let next = k.handle(
            &mut t,
            &m,
            ExitReason::Syscall {
                rip: GuestAddr(0x400000),
            },
        );
        if mode == 4 {
            assert!(matches!(next, Next::Exit(ExitStatus::Signaled(9))));
            continue;
        }
        assert!(matches!(next, Next::Resume));
        assert_eq!(
            t.cpu.gpr[reg::RAX],
            if mode == 1 {
                Errno(4).to_syscall_return()
            } else {
                0
            }
        );
        assert_eq!(
            host.clock(ClockId::Monotonic).unwrap(),
            if mode == 1 { 0 } else { 200_000_000 }
        );
    }
}
/// A signal sent to the process after its last checkpoint and before it
/// sleeps ends the sleep at once: the sleep takes it in while it expires the
/// timers, which clears the wake the host wait watches, so it must not wait
/// first. GNU parallel kills its `sleep 10101` placeholders in this window.
#[test]
fn a_signal_sent_before_a_sleep_ends_it_without_waiting() {
    use paludarium_host::{ClockId, Host};
    for (number, handled) in [(9, false), (15, false), (10, true)] {
        let host = Arc::new(paludarium_host::testing::RecordingHost::new());
        let inbox = Arc::new(SignalInbox::default());
        let mut k = Kernel::new(host.clone()).with_signal_inbox(inbox.clone());
        k.group.register(1, inbox.clone());
        let mut t = thread();
        if handled {
            let action = SignalAction {
                handler: 0x401000,
                ..SignalAction::default()
            };
            t.state.signal_actions.insert(number, action);
            k.group.set_action(number, action);
        }
        k.group
            .send_process_signal(signals::PendingSignal::user(number, 0))
            .unwrap();
        let m = memory();
        m.write(GuestAddr(DATA), &10_101u64.to_le_bytes()).unwrap();
        t.cpu.gpr[reg::RAX] = syscalls::nr::CLOCK_NANOSLEEP;
        t.cpu.gpr[reg::RDX] = DATA;
        t.cpu.gpr[reg::RSP] = DATA + 4096;
        let next = k.handle(
            &mut t,
            &m,
            ExitReason::Syscall {
                rip: GuestAddr(0x400000),
            },
        );
        assert_eq!(
            host.clock(ClockId::Monotonic).unwrap(),
            0,
            "signal {number}"
        );
        if handled {
            assert!(matches!(next, Next::Resume), "signal {number}");
            assert_eq!(t.cpu.rip, GuestAddr(0x401000), "signal {number}");
        } else {
            assert!(
                matches!(next, Next::Exit(ExitStatus::Signaled(n)) if n == number),
                "signal {number}"
            );
        }
    }
}
/// Sends the process an ignored SIGURG from its first clock reads: some
/// after the system call's own drains, before the sleep's.
struct SendOnClockHost {
    inner: paludarium_host::testing::RecordingHost,
    group: std::sync::OnceLock<Arc<ThreadGroup>>,
    sends: std::sync::atomic::AtomicU32,
}
impl paludarium_host::Host for SendOnClockHost {
    fn clock(&self, clock: paludarium_host::ClockId) -> Result<u64, Errno> {
        if let Some(group) = self.group.get()
            && self
                .sends
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        {
            group
                .send_process_signal(signals::PendingSignal::user(23, 0))
                .unwrap();
        }
        self.inner.clock(clock)
    }
    fn wait_until(
        &self,
        clock: paludarium_host::ClockId,
        deadline: u64,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<paludarium_host::WaitOutcome, Errno> {
        self.inner.wait_until(clock, deadline, cancel)
    }
    fn read_stdin(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        self.inner.read_stdin(buf)
    }
    fn write_stdout(&self, buf: &[u8]) -> Result<usize, Errno> {
        self.inner.write_stdout(buf)
    }
    fn write_stderr(&self, buf: &[u8]) -> Result<usize, Errno> {
        self.inner.write_stderr(buf)
    }
    fn random_bytes(&self, buf: &mut [u8]) -> Result<(), paludarium_types::Error> {
        self.inner.random_bytes(buf)
    }
}
/// A signal the process ignores, sent once a thread's system call has
/// taken its signals in, sets the thread's wake, and the sleep takes the
/// signal in before it waits: the wake must still be told from an
/// interruption, and the sleep sleeps on. Linux drops such a signal as it
/// is sent, and the sleep runs its course.
#[test]
fn an_ignored_signal_sent_as_a_sleep_starts_does_not_end_it() {
    use paludarium_host::{ClockId, Host};
    for sends in 1..=6 {
        let host = Arc::new(SendOnClockHost {
            inner: paludarium_host::testing::RecordingHost::new(),
            group: std::sync::OnceLock::new(),
            sends: std::sync::atomic::AtomicU32::new(sends),
        });
        // The process's signals come to its first thread's inbox; the
        // sleeper is another thread, whose wake they set.
        let first = Arc::new(SignalInbox::default());
        let mut k = Kernel::new(host.clone()).with_signal_inbox(first.clone());
        k.group.register(1, first);
        let inbox = Arc::new(SignalInbox::default());
        k.cancellation = inbox.wake_token();
        k.inbox = inbox.clone();
        k.group.register(2, inbox);
        assert!(host.group.set(k.group.clone()).is_ok());
        let mut t = thread();
        t.tid = 2;
        let m = memory();
        m.write(GuestAddr(DATA + 8), &200_000_000u64.to_le_bytes())
            .unwrap();
        t.cpu.gpr[reg::RAX] = syscalls::nr::NANOSLEEP;
        t.cpu.gpr[reg::RDI] = DATA;
        let next = k.handle(
            &mut t,
            &m,
            ExitReason::Syscall {
                rip: GuestAddr(0x400000),
            },
        );
        assert!(matches!(next, Next::Resume), "{sends} sends");
        assert_eq!(t.cpu.gpr[reg::RAX], 0, "{sends} sends");
        assert_eq!(
            host.inner.clock(ClockId::Monotonic).unwrap(),
            200_000_000,
            "{sends} sends"
        );
        assert_eq!(host.sends.load(Ordering::SeqCst), 0, "{sends} sends");
    }
}
fn memory() -> AddressSpace {
    let mem = AddressSpace::new();
    mem.map_shared(
        Some(GuestAddr(DATA)),
        4096,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    mem
}
fn kernel() -> Kernel {
    Kernel::new(Arc::new(paludarium_host::NativeHost))
}
fn thread() -> Thread {
    Thread {
        tid: 1,
        state: ThreadState {
            pid: 1,
            ..ThreadState::default()
        },
        cpu: CpuState::default(),
    }
}
fn clone(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, flags: u64) -> u64 {
    k.thread_syscall(t, m, 56, [flags, DATA + 4096, DATA, DATA + 4, DATA + 8, 0]);
    t.cpu.gpr[reg::RAX]
}
#[test]
fn clone_registers_and_tls() {
    let mut k = kernel();
    let mut t = thread();
    t.cpu.rip = GuestAddr(0x400123);
    let m = memory();
    let tid = clone(&mut k, &mut t, &m, 0x1390900);
    assert_eq!(tid, 2);
    let (_c, ct) = k.take_child().unwrap();
    assert_eq!(ct.cpu.gpr[reg::RAX], 0);
    assert_eq!(ct.cpu.gpr[reg::RSP], DATA + 4096);
    assert_eq!(ct.cpu.fs_base, DATA + 8);
    assert_eq!(ct.cpu.rip, t.cpu.rip);
    assert_eq!(ct.state.clear_child_tid, DATA + 4);
}
#[test]
fn clone_parent_child_tid() {
    let mut k = kernel();
    let mut t = thread();
    let m = memory();
    let tid = clone(&mut k, &mut t, &m, 0x1310900);
    let mut b = [0; 8];
    m.read(GuestAddr(DATA), &mut b).unwrap();
    assert_eq!(u32::from_le_bytes(b[..4].try_into().unwrap()) as u64, tid);
    assert_eq!(u32::from_le_bytes(b[4..].try_into().unwrap()) as u64, tid);
}
#[test]
fn clone_invalid_dependencies() {
    assert_eq!(
        clone(&mut kernel(), &mut thread(), &memory(), 0x10100),
        Errno::EINVAL.to_syscall_return()
    );
}
#[test]
fn clone_process_is_u8() {
    assert_eq!(
        clone(&mut kernel(), &mut thread(), &memory(), 0),
        Errno::ENOSYS.to_syscall_return()
    );
}
#[test]
fn clone_unknown_flags() {
    assert_eq!(
        clone(
            &mut kernel(),
            &mut thread(),
            &memory(),
            0x10900 | 0x20000000
        ),
        Errno::EINVAL.to_syscall_return()
    );
}
#[test]
fn clear_child_tid_on_finish() {
    let mut k = kernel();
    let mut t = thread();
    let m = memory();
    clone(&mut k, &mut t, &m, 0x1310900);
    let (mut child, mut ct) = k.take_child().unwrap();
    child.finish_thread(&mut ct, &m);
    let mut b = [0; 4];
    m.read(GuestAddr(DATA + 4), &mut b).unwrap();
    assert_eq!(b, [0; 4]);
    assert_eq!(k.group.active_threads(), 1);
}
/// A thread's CPU mask goes with it, so a thread that takes its TID again
/// does not find it; the leader keeps its own.
#[test]
fn an_ending_thread_s_cpu_mask_goes_with_it() {
    let mut k = kernel();
    let mut t = thread();
    let m = memory();
    let tid = clone(&mut k, &mut t, &m, 0x1310900) as u32;
    let (mut child, mut ct) = k.take_child().unwrap();
    k.group.set_affinity(1, vec![0b10]);
    child.group.set_affinity(tid, vec![0b1]);
    child.finish_thread(&mut ct, &m);
    assert_eq!(k.group.affinity(tid), None);
    assert_eq!(k.group.affinity(1), Some(vec![0b10]));
}
/// A robust list at `DATA + 0x100` with `entries` at the given addresses, each
/// followed 8 bytes on by its futex word.
fn robust_list(m: &AddressSpace, entries: &[u64], pending: u64) -> u64 {
    let head = DATA + 0x100;
    let mut at = head;
    for entry in entries {
        m.write_u64(GuestAddr(at), *entry).unwrap();
        at = *entry & !1;
    }
    m.write_u64(GuestAddr(at), head).unwrap();
    m.write_u64(GuestAddr(head + 8), 8).unwrap();
    m.write_u64(GuestAddr(head + 16), pending).unwrap();
    head
}
fn word(m: &AddressSpace, addr: u64) -> u32 {
    let mut bytes = [0; 4];
    m.read(GuestAddr(addr), &mut bytes).unwrap();
    u32::from_le_bytes(bytes)
}
fn set_word(m: &AddressSpace, addr: u64, value: u32) {
    m.write(GuestAddr(addr), &value.to_le_bytes()).unwrap();
}
#[test]
fn an_ending_thread_marks_the_robust_futexes_it_owned() {
    const DIED: u32 = 0x4000_0000;
    const WAITERS: u32 = 0x8000_0000;
    let mut k = kernel();
    let mut t = thread();
    let m = memory();
    clone(&mut k, &mut t, &m, 0x1310900);
    let (mut child, mut ct) = k.take_child().unwrap();
    let (a, b, c, d) = (DATA + 0x200, DATA + 0x300, DATA + 0x400, DATA + 0x500);
    set_word(&m, a + 8, ct.tid);
    set_word(&m, b + 8, ct.tid | WAITERS | DIED);
    set_word(&m, c + 8, ct.tid + 1);
    set_word(&m, d + 8, ct.tid);
    let head = robust_list(&m, &[a, b, c], d);
    child.group.set_robust_list(ct.tid, head);
    assert_eq!(child.group.robust_list(ct.tid), Some(head));
    child.finish_thread(&mut ct, &m);
    assert_eq!(word(&m, a + 8), DIED);
    assert_eq!(word(&m, b + 8), DIED | WAITERS);
    assert_eq!(word(&m, c + 8), ct.tid + 1, "another's");
    assert_eq!(word(&m, d + 8), DIED, "pending");
    assert_eq!(k.group.robust_list(ct.tid), None);
}
#[test]
fn a_robust_list_stops_where_it_cannot_be_read() {
    let mut k = kernel();
    let mut t = thread();
    let m = memory();
    clone(&mut k, &mut t, &m, 0x1310900);
    let (mut child, mut ct) = k.take_child().unwrap();
    let (a, b) = (DATA + 0x200, DATA + 0x300);
    set_word(&m, b + 8, ct.tid);
    // A misaligned futex word ends the walk, so nothing after it is marked.
    let head = robust_list(&m, &[a, b], 0);
    m.write_u64(GuestAddr(head + 8), 9).unwrap();
    child.group.set_robust_list(ct.tid, head);
    child.finish_thread(&mut ct, &m);
    assert_eq!(word(&m, b + 8), ct.tid);
}
#[test]
fn a_robust_list_made_into_a_ring_ends_at_the_limit() {
    let mut k = kernel();
    let mut t = thread();
    let m = memory();
    clone(&mut k, &mut t, &m, 0x1310900);
    let (mut child, mut ct) = k.take_child().unwrap();
    let a = DATA + 0x200;
    let head = robust_list(&m, &[a], 0);
    m.write_u64(GuestAddr(a), a).unwrap();
    set_word(&m, a + 8, ct.tid);
    child.group.set_robust_list(ct.tid, head);
    child.finish_thread(&mut ct, &m);
    assert_eq!(word(&m, a + 8), 0x4000_0000);
}
#[test]
fn a_released_pending_robust_futex_is_left_at_zero() {
    let mut k = kernel();
    let mut t = thread();
    let m = memory();
    clone(&mut k, &mut t, &m, 0x1310900);
    let (mut child, mut ct) = k.take_child().unwrap();
    let a = DATA + 0x200;
    let head = robust_list(&m, &[], a);
    child.group.set_robust_list(ct.tid, head);
    child.finish_thread(&mut ct, &m);
    assert_eq!(word(&m, a + 8), 0);
}
#[test]
fn an_ending_thread_passes_on_a_wake_its_pending_futex_may_have_had() {
    const DIED: u32 = 0x4000_0000;
    const WAITERS: u32 = 0x8000_0000;
    let mut k = kernel();
    let mut t = thread();
    let m = memory();
    let a = DATA + 0x200;
    // The word of the pending futex as the thread ends, its owner given as
    // an offset from the thread's ID (None: no owner), and whether one
    // waiter is woken.
    let cases: [(Option<u32>, u32, bool); 7] = [
        (None, 0, true),
        (None, DIED, true),
        (None, WAITERS, true),
        (Some(1), 0, true),
        (Some(1), DIED, true),
        (Some(1), WAITERS, false),
        (Some(1), WAITERS | DIED, false),
    ];
    for (owner, bits, woken) in cases {
        clone(&mut k, &mut t, &m, 0x1310900);
        let (mut child, mut ct) = k.take_child().unwrap();
        let value = owner.map_or(0, |n| ct.tid + n) | bits;
        set_word(&m, a + 8, value);
        let futexes = child.group.futexes.clone();
        let first = futexes
            .register(&m, a + 8, false, value, u32::MAX, 120)
            .unwrap();
        let second = futexes
            .register(&m, a + 8, false, value, u32::MAX, 120)
            .unwrap();
        let head = robust_list(&m, &[], a);
        child.group.set_robust_list(ct.tid, head);
        child.finish_thread(&mut ct, &m);
        let state =
            |w: &std::sync::Arc<futex::Waiter>| w.state.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(state(&first), u32::from(woken), "{value:#x}");
        assert_eq!(state(&second), 0, "{value:#x}: one only");
        assert_eq!(word(&m, a + 8), value, "{value:#x}: left");
        let _ = futexes.wake(&m, a + 8, false, 2, u32::MAX);
    }
}
#[test]
fn a_finished_thread_leaves_no_task_ids_behind() {
    let mut k = kernel();
    let mut t = thread();
    let m = memory();
    clone(&mut k, &mut t, &m, 0x10900);
    let (mut child, mut ct) = k.take_child().unwrap();
    let pid = k.process.pid;
    let leader = k.group.task_ids(pid, pid);
    let other = TaskIds {
        uid: 2000,
        euid: 2000,
        suid: 2000,
        ..TaskIds::default()
    };
    k.group.set_task_ids(ct.tid, other.clone());
    assert_eq!(k.group.task_ids(pid, ct.tid), other);
    // A thread's ID names that thread, as `capget` finds it.
    assert_eq!(k.processes.task_ids(ct.tid), Some(other));
    child.finish_thread(&mut ct, &m);
    assert_eq!(k.group.task_ids(pid, ct.tid), leader);
}
#[test]
fn individual_exit_does_not_stop_group() {
    let mut k = kernel();
    let mut t = thread();
    assert_eq!(
        k.thread_syscall(&mut t, &memory(), 60, [7, 0, 0, 0, 0, 0]),
        Some(Next::Exit(ExitStatus::Exited(7)))
    );
    assert_eq!(k.group.status(), None);
}
#[test]
fn a_leader_s_own_exit_shows_in_its_process_s_stat_until_a_new_leader() {
    let mut k = kernel();
    let mut t = thread();
    let m = memory();
    clone(&mut k, &mut t, &m, 0x10900);
    let (mut child, mut ct) = k.take_child().unwrap();
    let pid = k.process.pid;
    // Another thread's exit is its own.
    child.thread_syscall(&mut ct, &m, 60, [3, 0, 0, 0, 0, 0]);
    assert_eq!(k.group.leader_exit(), 0);
    assert_eq!(
        k.thread_syscall(&mut t, &m, 60, [5, 0, 0, 0, 0, 0]),
        Some(Next::Exit(ExitStatus::Exited(5)))
    );
    assert_eq!(k.group.leader_exit(), 5 << 8);
    assert_eq!(
        k.processes
            .view(pid)
            .map(|view| (view.zombie, view.exit_code)),
        Some((false, 5 << 8))
    );
    // execve's thread, the new leader, has not exited.
    drop(k.group.end_exec(pid, pid, Arc::default()));
    assert_eq!(k.group.leader_exit(), 0);
}
#[test]
fn exit_group_stops_all() {
    let mut k = kernel();
    let mut t = thread();
    k.thread_syscall(&mut t, &memory(), 231, [17, 0, 0, 0, 0, 0]);
    assert_eq!(k.group.status(), Some(ExitStatus::Exited(17)));
}
#[test]
fn futex_mismatch() {
    assert!(matches!(
        futex::Futexes::default().register(&memory(), DATA, false, 1, 1, 120),
        Err(Errno::EAGAIN)
    ));
}
#[test]
fn futex_fault() {
    assert!(matches!(
        futex::Futexes::default().register(&memory(), 0, false, 0, 1, 120),
        Err(Errno::EFAULT)
    ));
}
#[test]
fn futex_alignment() {
    assert!(matches!(
        futex::Futexes::default().register(&memory(), DATA + 1, false, 0, 1, 120),
        Err(Errno::EINVAL)
    ));
}
#[test]
fn futex_empty_mask() {
    assert!(matches!(
        futex::Futexes::default().register(&memory(), DATA, false, 0, 0, 120),
        Err(Errno::EINVAL)
    ));
}
#[test]
fn futex_bitset_selects_waiter() {
    let m = memory();
    let f = futex::Futexes::default();
    let a = f.register(&m, DATA, true, 0, 1, 120).unwrap();
    let b = f.register(&m, DATA, true, 0, 2, 120).unwrap();
    assert_eq!(f.wake(&m, DATA, true, 1, 2), Ok(1));
    assert_eq!(a.state.load(Ordering::SeqCst), 0);
    assert_eq!(b.state.load(Ordering::SeqCst), 1);
    assert_eq!(f.wake(&m, DATA, true, 1, 1), Ok(1));
}
#[test]
fn futex_private_shared_keys() {
    let m = memory();
    let f = futex::Futexes::default();
    let a = f.register(&m, DATA, true, 0, 1, 120).unwrap();
    assert_eq!(f.wake(&m, DATA, false, 1, 1), Ok(0));
    assert_eq!(a.state.load(Ordering::SeqCst), 0);
    assert_eq!(f.wake(&m, DATA, true, 1, 1), Ok(1));
}
#[test]
fn futex_shared_memory_keys_reach_other_spaces() {
    // One page of shared memory, at different addresses in two spaces.
    let pages = paludarium_mmu::SharedPages::new();
    let spaces = [(0x600000, 0), (0x700000, 0)].map(|(at, offset)| {
        let mem = AddressSpace::new();
        mem.map_shared(
            Some(GuestAddr(at)),
            4096,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        mem.share_pages(
            GuestAddr(at),
            4096,
            &pages,
            offset,
            paludarium_mmu::SharedWrites::Allowed,
        )
        .unwrap();
        mem
    });
    let f = futex::Futexes::default();
    let a = f
        .register(&spaces[0], 0x600008, false, 0, u32::MAX, 120)
        .unwrap();
    // A private wake names the waker's own space, as Linux's does.
    assert_eq!(f.wake(&spaces[1], 0x700008, true, 1, u32::MAX), Ok(0));
    assert_eq!(f.wake(&spaces[1], 0x700004, false, 1, u32::MAX), Ok(0));
    assert_eq!(f.wake(&spaces[1], 0x700008, false, 1, u32::MAX), Ok(1));
    assert_eq!(a.state.load(Ordering::SeqCst), 1);
    // Private memory keeps its words apart per space.
    let b = f
        .register(&memory(), DATA, false, 0, u32::MAX, 120)
        .unwrap();
    assert_eq!(f.wake(&memory(), DATA, false, 1, u32::MAX), Ok(0));
    assert_eq!(f.finish(&b, 2), 2);
}
#[test]
fn futex_wake_before_host_wait_retained() {
    let m = memory();
    let f = futex::Futexes::default();
    let a = f.register(&m, DATA, true, 0, 1, 120).unwrap();
    f.wake(&m, DATA, true, 1, 1).unwrap();
    assert_eq!(a.token.value(), 1);
    assert_eq!(f.finish(&a, 2), 1);
}
#[test]
fn futex_timeout_wins_once() {
    let m = memory();
    let f = futex::Futexes::default();
    let a = f.register(&m, DATA, true, 0, 1, 120).unwrap();
    assert_eq!(f.finish(&a, 2), 2);
    assert_eq!(f.wake(&m, DATA, true, 1, 1), Ok(0));
    assert_eq!(f.finish(&a, 3), 2);
}

#[test]
fn tkill_transport_preserves_code_and_thread_target() {
    for number in [200, 234] {
        let mut k = kernel();
        let mut t = thread();
        let m = memory();
        t.state.signal_mask = 1 << 35;
        t.cpu.gpr[reg::RAX] = number;
        t.cpu.gpr[reg::RDI] = 1;
        t.cpu.gpr[reg::RSI] = if number == 200 { 36 } else { 1 };
        t.cpu.gpr[reg::RDX] = 36;
        assert_eq!(
            k.handle(
                &mut t,
                &m,
                ExitReason::Syscall {
                    rip: GuestAddr(0x400000)
                }
            ),
            Next::Resume
        );
        assert_eq!(t.state.pending.len(), 1);
        assert_eq!(t.state.pending[0].target, signals::PendingTarget::Thread);
        assert_eq!(t.state.pending[0].code, -6);
    }
}

/// A runtime runs its next program with the inbox of the last, whose thread
/// ended.
#[test]
fn an_inbox_serves_the_next_thread_after_one_ended() {
    let inbox = Arc::new(SignalInbox::default());
    for _ in 0..2 {
        let k = kernel().with_signal_inbox(inbox.clone());
        k.group.register(1, inbox.clone());
        let mut state = ThreadState::default();
        inbox.send_thread(36, 0).unwrap();
        inbox.drain(&mut state);
        assert_eq!(state.pending.len(), 1);
        k.group.exit_signals(1, &mut state);
        inbox.send_thread(36, 0).unwrap();
        let mut next = ThreadState::default();
        inbox.drain(&mut next);
        assert!(next.pending.is_empty());
    }
}

/// A timer that finds its thread's inbox as the thread exits leaves no signal
/// there, which would count for as long as the inbox is kept.
#[test]
fn a_timer_sends_a_thread_that_exits_nothing() {
    let inbox = SignalInbox::default();
    let signal = || signals::PendingSignal {
        timer: Some(signals::TimerSignal {
            id: 3,
            made: 0,
            overrun: 0,
            value: 0,
            seq: 0,
            periodic: false,
        }),
        ..signals::PendingSignal::thread(36, signals::SI_TIMER)
    };
    assert!(inbox.send_timer(signal(), true).is_some());
    inbox.leave();
    assert_eq!(inbox.send_timer(signal(), true), None);
    let mut state = ThreadState::default();
    inbox.drain(&mut state);
    assert!(state.pending.is_empty());
}

/// A kernel no runtime gave an inbox has one for its first thread and the
/// process, as it does with one.
#[test]
fn the_first_threads_inbox_is_the_processs() {
    let k = kernel();
    assert!(Arc::ptr_eq(&k.inbox, &k.group.inbox_of_process()));
}

#[test]
fn process_dispatch_does_not_steal_initial_thread_signal() {
    let inbox = Arc::new(SignalInbox::default());
    let k = kernel().with_signal_inbox(inbox.clone());
    let mut child = ThreadState::default();
    inbox.send_thread(36, 0).unwrap();
    inbox.send(35).unwrap();
    k.group.drain_process(&mut child);
    assert_eq!(child.pending.len(), 1);
    assert_eq!(child.pending[0].number, 35);
    let mut initial = ThreadState::default();
    inbox.drain(&mut initial);
    assert_eq!(initial.pending.len(), 1);
    assert_eq!(initial.pending[0].number, 36);
    assert_eq!(initial.pending[0].target, signals::PendingTarget::Thread);
    assert_eq!(initial.pending[0].code, -6);
}

#[test]
fn process_signal_interrupts_registered_child_wait_token() {
    let inbox = Arc::new(SignalInbox::default());
    let k = kernel().with_signal_inbox(inbox.clone());
    let child = Arc::new(SignalInbox::default());
    k.group.register(2, child.clone());
    let handled = SignalAction {
        handler: 0x1000,
        ..SignalAction::default()
    };
    k.group.set_action(35, handled);
    inbox.send(35).unwrap();
    assert!(child.wake_token().load(Ordering::SeqCst));
    let mut child_state = ThreadState::default();
    child.drain(&mut child_state);
    k.group.drain_process(&mut child_state);
    assert_eq!(child_state.pending.len(), 1);
    assert_eq!(child_state.pending[0].number, 35);
    assert_eq!(
        child_state.pending[0].target,
        signals::PendingTarget::Process
    );
}

/// The first Host wait acknowledges entry before the other worker changes the
/// timer. No wall-clock sleep is used to infer guest/Host scheduling.
struct EnteredWaitHost {
    inner: paludarium_host::testing::RecordingHost,
    first: std::sync::atomic::AtomicBool,
    entered: std::sync::mpsc::SyncSender<u64>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}
impl paludarium_host::Host for EnteredWaitHost {
    fn clock(&self, clock: paludarium_host::ClockId) -> Result<u64, Errno> {
        self.inner.clock(clock)
    }
    fn wait_until(
        &self,
        clock: paludarium_host::ClockId,
        deadline: u64,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<paludarium_host::WaitOutcome, Errno> {
        if self.first.swap(false, Ordering::SeqCst) {
            self.entered.send(deadline).unwrap();
            self.release
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(3))
                .unwrap();
            assert!(
                cancel.load(Ordering::SeqCst),
                "timer update must wake the sleeping worker"
            );
        }
        self.inner.wait_until(clock, deadline, cancel)
    }
    fn wait_on(
        &self,
        token: &paludarium_host::WaitToken,
        expected: u32,
        deadline: Option<(paludarium_host::ClockId, u64)>,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<paludarium_host::WaitOutcome, Errno> {
        self.entered.send(deadline.unwrap().1).unwrap();
        self.release
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();
        if self.first.swap(false, Ordering::SeqCst) {
            assert!(cancel.load(Ordering::SeqCst));
        }
        paludarium_host::Host::wait_on(
            &paludarium_host::NativeHost,
            token,
            expected,
            deadline,
            cancel,
        )
    }
    fn read_stdin(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        self.inner.read_stdin(buf)
    }
    fn write_stdout(&self, buf: &[u8]) -> Result<usize, Errno> {
        self.inner.write_stdout(buf)
    }
    fn write_stderr(&self, buf: &[u8]) -> Result<usize, Errno> {
        self.inner.write_stderr(buf)
    }
    fn random_bytes(&self, buf: &mut [u8]) -> Result<(), paludarium_types::Error> {
        self.inner.random_bytes(buf)
    }
}
fn change_timer_after_host_wait(initial: Option<u64>, replacement: Option<u64>) {
    use paludarium_host::{ClockId, Host};
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let host = Arc::new(EnteredWaitHost {
        inner: paludarium_host::testing::RecordingHost::new(),
        first: std::sync::atomic::AtomicBool::new(true),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    });
    let inbox = Arc::new(SignalInbox::default());
    let mut k = Kernel::new(host.clone()).with_signal_inbox(inbox.clone());
    let group = k.group.clone();
    group.set_timer(signals::RealTimer {
        deadline: initial,
        interval: 0,
    });
    let mut t = thread();
    inbox.drain(&mut t.state);
    let m = memory();
    m.write(GuestAddr(DATA), &2u64.to_le_bytes()).unwrap();
    t.cpu.gpr[reg::RAX] = syscalls::nr::NANOSLEEP;
    t.cpu.gpr[reg::RDI] = DATA;
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        let next = k.handle(
            &mut t,
            &m,
            ExitReason::Syscall {
                rip: GuestAddr(0x400000),
            },
        );
        done_tx.send((next, t.cpu.gpr[reg::RAX])).unwrap();
    });
    assert_eq!(
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap(),
        initial.unwrap_or(2_000_000_000)
    );
    host.inner.set_clock(ClockId::Monotonic, 50_000_000);
    group.set_timer(signals::RealTimer {
        deadline: replacement,
        interval: 0,
    });
    // The timer-setting child's next checkpoint also drains process signals.
    // It must not acknowledge the sleeping parent's control notification.
    group.drain_process(&mut ThreadState::default());
    release_tx.send(()).unwrap();
    let (next, value) = done_rx
        .recv_timeout(std::time::Duration::from_secs(3))
        .unwrap();
    worker.join().unwrap();
    if let Some(deadline) = replacement {
        assert_eq!(next, Next::Exit(ExitStatus::Signaled(14)));
        assert_eq!(host.clock(ClockId::Monotonic), Ok(deadline));
    } else {
        assert_eq!(next, Next::Resume);
        assert_eq!(value, 0, "cancellation notification alone is not EINTR");
        assert_eq!(host.clock(ClockId::Monotonic), Ok(2_000_000_000));
    }
}
#[test]
fn timer_set_recomputes_existing_host_sleep() {
    change_timer_after_host_wait(None, Some(100_000_000));
}
#[test]
fn timer_shorten_recomputes_existing_host_sleep() {
    change_timer_after_host_wait(Some(1_500_000_000), Some(100_000_000));
}
#[test]
fn timer_cancel_notification_does_not_interrupt_sleep() {
    change_timer_after_host_wait(Some(100_000_000), None);
}

#[test]
fn timer_notification_does_not_interrupt_futex_wait() {
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let host = Arc::new(EnteredWaitHost {
        inner: paludarium_host::testing::RecordingHost::new(),
        first: std::sync::atomic::AtomicBool::new(true),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    });
    let mut k = Kernel::new(host).with_signal_inbox(Arc::new(SignalInbox::default()));
    let group = k.group.clone();
    let m = Arc::new(memory());
    let worker_mem = m.clone();
    let mut t = thread();
    t.cpu.gpr[reg::RAX] = 202;
    t.cpu.gpr[reg::RDI] = DATA;
    t.cpu.gpr[reg::RSI] = 128;
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        k.handle(
            &mut t,
            &worker_mem,
            ExitReason::Syscall {
                rip: GuestAddr(0x400000),
            },
        );
        done_tx.send(t.cpu.gpr[reg::RAX]).unwrap();
    });
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(3))
        .unwrap();
    group.set_timer(signals::RealTimer::default());
    release_tx.send(()).unwrap();
    // Re-entry proves the metadata wake did not return EINTR to the guest.
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(3))
        .unwrap();
    assert_eq!(group.futexes.wake(&m, DATA, true, 1, u32::MAX), Ok(1));
    release_tx.send(()).unwrap();
    assert_eq!(
        done_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap(),
        0
    );
    worker.join().unwrap();
}

#[test]
fn timer_notification_does_not_interrupt_flock_wait() {
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let host = Arc::new(EnteredWaitHost {
        inner: paludarium_host::testing::RecordingHost::new(),
        first: std::sync::atomic::AtomicBool::new(true),
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    });
    let mut k = Kernel::new(host).with_signal_inbox(Arc::new(SignalInbox::default()));
    let blocker = k.files.fs().whole().open(b"/lock", 0x42, 0o600).unwrap();
    blocker.flock(2).unwrap();
    let group = k.group.clone();
    let m = memory();
    m.write(GuestAddr(DATA), b"/lock\0").unwrap();
    let mut t = thread();
    t.cpu.gpr[reg::RAX] = 2;
    t.cpu.gpr[reg::RDI] = DATA;
    k.handle(
        &mut t,
        &m,
        ExitReason::Syscall {
            rip: GuestAddr(0x400000),
        },
    );
    let fd = t.cpu.gpr[reg::RAX];
    assert!((3..100).contains(&fd));
    t.cpu.gpr[reg::RAX] = 73;
    t.cpu.gpr[reg::RDI] = fd;
    t.cpu.gpr[reg::RSI] = 2;
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        k.handle(
            &mut t,
            &m,
            ExitReason::Syscall {
                rip: GuestAddr(0x400000),
            },
        );
        done_tx.send(t.cpu.gpr[reg::RAX]).unwrap();
    });
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(3))
        .unwrap();
    group.set_timer(signals::RealTimer::default());
    blocker.flock(8).unwrap();
    release_tx.send(()).unwrap();
    assert_eq!(
        done_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap(),
        0
    );
    worker.join().unwrap();
}

#[test]
fn futex_signal_frame_restarts_only_untimed_sa_restart() {
    for op in [128, 137, 393] {
        for timed in [false, true] {
            for restart in [false, true] {
                let mut k = Kernel::new(Arc::new(paludarium_host::testing::RecordingHost::new()));
                let m = memory();
                m.write(GuestAddr(DATA + 16), &1u64.to_le_bytes()).unwrap();
                let mut t = thread();
                t.state.signal_actions.insert(
                    10,
                    SignalAction {
                        handler: DATA + 64,
                        flags: 0x0400_0000 | if restart { 0x1000_0000 } else { 0 },
                        restorer: DATA + 80,
                        mask: 0,
                    },
                );
                k.queue_signal(&mut t, 10).unwrap();
                t.cpu.rip = GuestAddr(DATA + 122);
                t.cpu.gpr[reg::RSP] = DATA + 4096;
                t.cpu.gpr[reg::RAX] = 202;
                t.cpu.gpr[reg::RDI] = DATA;
                t.cpu.gpr[reg::RSI] = op;
                t.cpu.gpr[reg::R10] = if timed { DATA + 16 } else { 0 };
                t.cpu.gpr[reg::R9] = 1;
                assert_eq!(
                    k.handle(
                        &mut t,
                        &m,
                        ExitReason::Syscall {
                            rip: GuestAddr(DATA + 120)
                        }
                    ),
                    Next::Resume
                );
                let saved = &t.state.frames.last().unwrap().cpu;
                assert_eq!(
                    saved.rip,
                    GuestAddr(DATA + if restart && !timed { 120 } else { 122 })
                );
                assert_eq!(
                    saved.gpr[reg::RAX],
                    if restart && !timed {
                        202
                    } else {
                        Errno(4).to_syscall_return()
                    }
                );
            }
        }
    }
}
#[test]
fn a_waiting_thread_sees_a_handler_set_after_it_began_waiting() {
    let group = ThreadGroup::default();
    group.register(1, Arc::new(SignalInbox::default()));
    // The waiter's copy of the actions predates the handler.
    let mut waiter = ThreadState::default();
    group.set_action(
        signals::SIGCHLD,
        SignalAction {
            handler: 0x1000,
            ..SignalAction::default()
        },
    );
    group.send_process_from(signals::SIGCHLD, 2, 0).unwrap();
    group.drain_process(&mut waiter);
    assert!(signals::next_pending(&waiter, true).is_some());
}
#[test]
fn the_init_of_a_nested_pid_namespace_drops_a_kernel_signal_it_has_no_handler_for() {
    let taken = |group: &ThreadGroup, number: i32| {
        group
            .send_process_signal(signals::PendingSignal::user(number, 128))
            .unwrap();
        let mut state = ThreadState::default();
        group.drain_process(&mut state);
        state.pending.iter().any(|s| s.number == number)
    };
    let group = ThreadGroup::default();
    group.set_unkillable();
    let inbox = Arc::new(SignalInbox::default());
    group.set_process_inbox(Arc::clone(&inbox));
    group.register(1, Arc::clone(&inbox));
    // SIGPROF, with no handler, goes as it is sent, so that no wait of the
    // init's sees it. It is sent here as a process signal, which goes through
    // the same check as a CPU timer's, not through the timers themselves.
    assert!(!taken(&group, 27));
    // With a handler it comes.
    group.set_action(
        27,
        SignalAction {
            handler: 0x1000,
            ..SignalAction::default()
        },
    );
    assert!(taken(&group, 27));
    // So does one the init blocks, which it drops when it takes it.
    inbox.tif().set_blocked(signals::bit(26));
    group
        .send_process_signal(signals::PendingSignal::user(26, 128))
        .unwrap();
    let mut state = ThreadState {
        signal_mask: signals::bit(26),
        ..ThreadState::default()
    };
    group.drain_process(&mut state);
    assert!(group.process_pending_set().0 & signals::bit(26) != 0);
}
#[test]
fn the_init_of_a_nested_pid_namespace_keeps_a_traced_threads_signals_for_its_tracer() {
    let group = ThreadGroup::default();
    group.set_unkillable();
    let inbox = Arc::new(SignalInbox::default());
    group.set_process_inbox(Arc::clone(&inbox));
    group.register(1, Arc::clone(&inbox));
    let mut state = ThreadState::default();
    state.take_seat(inbox.tif(), 0);
    inbox.drain(&mut state);
    // Untraced, SIGUSR1 from inside the namespace goes as it is sent.
    assert!(group.drops_as_init(10, false, crate::targets::Sent::Thread(1)));
    group.send(1, 10, 1, 0).unwrap();
    inbox.drain(&mut state);
    assert!(state.pending.iter().all(|s| s.number != 10));
    // Traced, it is kept for the tracer to see, from any sender; SIGKILL
    // from inside still goes.
    inbox.tif().set_traced(true);
    assert!(!inbox.tif().drops_unhandled(10, false));
    assert!(!group.drops_as_init(10, false, crate::targets::Sent::Thread(1)));
    assert!(!group.drops_as_init(19, false, crate::targets::Sent::Thread(1)));
    assert!(group.drops_as_init(9, false, crate::targets::Sent::Thread(1)));
    group.send(1, 10, 1, 0).unwrap();
    inbox.drain(&mut state);
    assert!(state.pending.iter().any(|s| s.number == 10));
}
#[test]
fn every_thread_learns_of_a_process_signal_another_took() {
    let group = ThreadGroup::default();
    // What is sent here comes from outside the emulator, ignored or not.
    let process = Arc::new(SignalInbox::default());
    group.set_process_inbox(Arc::clone(&process));
    let (mut taker, mut other) = (ThreadState::default(), ThreadState::default());
    // Nothing sent yet.
    assert!(!group.drain_process(&mut taker));
    assert!(!group.drain_process(&mut other));
    process.send(signals::SIGCHLD).unwrap();
    // One thread takes the ignored SIGCHLD in; the other still learns that
    // a signal came, which is what woke it, so that its wait goes on.
    assert!(group.drain_process(&mut taker));
    assert!(group.drain_process(&mut other));
    assert!(signals::next_pending(&other, true).is_none());
    assert!(signals::next_pending(&taker, true).is_none());
    // Once each, until another comes.
    assert!(!group.drain_process(&mut taker));
    assert!(!group.drain_process(&mut other));
}
/// The leader of a forked process, whose inbox is the process's too, is told
/// of a SIGKILL just after it saw nothing to look at, and the signal leaves
/// the inbox before it waits: as it goes on with what it began, or as another
/// thread takes the process's signals in. Its wait still ends at once.
#[test]
fn a_signal_moved_before_its_thread_looks_still_wakes_it() {
    type Move = fn(&ThreadGroup, &mut ThreadState, &mut ThreadState);
    let moves: [(&str, Move); 4] = [
        // As `drain_process` goes on when the signal came after it
        // asked whether to look.
        ("the leader", |group, leader, _| {
            group.pass_process(leader);
        }),
        ("another thread", |group, _, other| {
            group.drain_process(other);
        }),
        ("another thread's rt_sigtimedwait", |group, _, _| {
            assert!(group.take_process_signal(signals::bit(10)).is_none());
        }),
        ("a look at what is pending", |group, _, _| {
            group.process_pending_set();
        }),
    ];
    for (by, moves) in moves {
        let group = ThreadGroup::default();
        let [leading, following] = [(); 2].map(|()| Arc::new(SignalInbox::default()));
        group.set_process_inbox(Arc::clone(&leading));
        group.register(2, Arc::clone(&leading));
        group.register(3, Arc::clone(&following));
        let [mut leader, mut other] = [&leading, &following].map(|inbox| {
            let mut state = ThreadState::default();
            state.take_seat(inbox.tif(), 0);
            group.drain_process(&mut state);
            inbox.drain(&mut state);
            state
        });
        let wake = leading.wake_token();
        assert!(!wake.load(Ordering::SeqCst), "{by}");
        group.send_process_from(12, 1, 0).unwrap();
        moves(&group, &mut leader, &mut other);
        assert!(signals::next_pending(&leader, true).is_none(), "{by}");
        assert!(wake.load(Ordering::SeqCst), "{by}");
        // As its wait ends it takes the signal, and nothing wakes it again.
        leading.drain(&mut leader);
        group.drain_process(&mut leader);
        assert!(signals::next_pending(&leader, true).is_some(), "{by}");
        assert!(!wake.load(Ordering::SeqCst), "{by}");
    }
}
#[test]
fn a_signal_taken_in_before_a_wait_still_explains_its_wake() {
    let group = ThreadGroup::default();
    // What is sent here comes from outside the emulator, ignored or not.
    let process = Arc::new(SignalInbox::default());
    group.set_process_inbox(Arc::clone(&process));
    let inbox = Arc::new(SignalInbox::default());
    group.register(2, Arc::clone(&inbox));
    let mut waiter = ThreadState::default();
    let wake = inbox.wake_token();
    // The wait counts the process's signals and clears its wake; an ignored
    // SIGURG sent then sets the wake again, and the drain just before the
    // wait takes it in.
    let notices = group.process_notices();
    inbox.drain(&mut waiter);
    process.send(23).unwrap();
    group.drain_process(&mut waiter);
    assert!(wake.load(Ordering::SeqCst));
    assert!(signals::next_pending(&waiter, true).is_none());
    // Once the wait wakes, the drain after it finds nothing new, but the
    // count tells that a signal woke it, so it waits on.
    assert!(!inbox.drain(&mut waiter).interrupted);
    assert!(!group.drain_process(&mut waiter));
    assert_ne!(group.process_notices(), notices);
}
#[test]
fn futex_wake_counts_before_it_compares() {
    let m = memory();
    let f = futex::Futexes::default();
    let waiters: Vec<_> = (0..3)
        .map(|_| f.register(&m, DATA, true, 0, u32::MAX, 120).unwrap())
        .collect();
    // Linux's `++ret >= nr_wake`: 0 and -1 wake one each.
    assert_eq!(f.wake(&m, DATA, true, 0, u32::MAX), Ok(1));
    assert_eq!(f.wake(&m, DATA, true, -1, u32::MAX), Ok(1));
    // futex2's strict wake of 0 wakes none.
    assert_eq!(f.wake_word(&m, DATA, true, false, 0, u32::MAX, true), Ok(0));
    assert_eq!(waiters[2].state.load(Ordering::SeqCst), 0);
    assert_eq!(f.wake(&m, DATA, true, 5, u32::MAX), Ok(1));
    // A private wake does not look at the page; a shared one does.
    assert_eq!(f.wake(&m, 0x7000_0000, true, 1, u32::MAX), Ok(0));
    assert_eq!(
        f.wake(&m, 0x7000_0000, false, 1, u32::MAX),
        Err(Errno::EFAULT)
    );
    // Past TASK_SIZE_MAX, and not aligned.
    assert_eq!(
        f.wake(&m, (1 << 47) - 4096, true, 1, u32::MAX),
        Err(Errno::EFAULT)
    );
    assert_eq!(f.wake(&m, DATA + 2, true, 1, u32::MAX), Err(Errno::EINVAL));
}
/// `FUTEX_ROBUST_UNLOCK` on a wake (Linux master since 7010c39d8f): once
/// the word's key is checked it sets the word to 0 and clears the robust
/// list's pending operation, 4 bytes of it with `FUTEX_ROBUST_LIST32`, then
/// wakes; on any other command it is `ENOSYS`, while `FUTEX_ROBUST_LIST32`
/// alone is only a flag. A pending operation that cannot be cleared is
/// `EFAULT`, and lets go of the caller's robust list when it is its own.
#[test]
fn a_robust_unlock_wake_unlocks_the_word_and_clears_the_pending_operation() {
    let mut k = kernel();
    let mut t = thread();
    let m = memory();
    let (word_at, pending_at) = (DATA + 0x200, DATA + 0x300);
    let futex = |k: &mut Kernel, t: &mut Thread, op: u64, at: u64, pending: u64| {
        set_word(&m, word_at, 7);
        m.write_u64(GuestAddr(pending_at), u64::MAX).unwrap();
        k.thread_syscall(t, &m, 202, [at, op, 1, 0, pending, u64::from(u32::MAX)]);
        let pending = m.read_u64(GuestAddr(pending_at)).unwrap();
        (t.cpu.gpr[reg::RAX], word(&m, word_at), pending)
    };
    let (enosys, efault) = (
        Errno::ENOSYS.to_syscall_return(),
        Errno::EFAULT.to_syscall_return(),
    );
    // FUTEX_UNLOCK_WAKE_LIST64, shared and private, and the bitset form.
    for op in [1 | 512, 1 | 512 | 128, 10 | 512 | 128] {
        assert_eq!(
            futex(&mut k, &mut t, op, word_at, pending_at),
            (0, 0, 0),
            "{op}"
        );
    }
    // FUTEX_UNLOCK_WAKE_LIST32: the pending operation's low 4 bytes.
    let list32 = futex(&mut k, &mut t, 1 | 512 | 1024 | 128, word_at, pending_at);
    assert_eq!(list32, (0, 0, 0xffff_ffff_0000_0000));
    // FUTEX_ROBUST_LIST32 alone is a plain wake.
    let plain = futex(&mut k, &mut t, 1 | 1024 | 128, word_at, pending_at);
    assert_eq!(plain, (0, 7, u64::MAX));
    // FUTEX_ROBUST_UNLOCK on a wait or a requeue.
    for op in [128 | 512, 3 | 128 | 512] {
        let refused = futex(&mut k, &mut t, op, word_at, pending_at);
        assert_eq!(refused, (enosys, 7, u64::MAX), "{op}");
    }
    // A misaligned word is EINVAL before anything is written.
    let misaligned = futex(&mut k, &mut t, 1 | 512 | 128, word_at + 2, pending_at);
    assert_eq!(misaligned, (Errno::EINVAL.to_syscall_return(), 7, u64::MAX));
    // A word that cannot be written: EFAULT, the pending operation kept.
    let unmapped = 0x7000_0000;
    let faulted = futex(&mut k, &mut t, 1 | 512 | 128, unmapped, pending_at);
    assert_eq!(faulted, (efault, 7, u64::MAX));
    // A pending operation that cannot be cleared: EFAULT, the word unlocked;
    // another's leaves the robust list, the caller's own lets go of it.
    let head = unmapped - 16;
    k.group.set_robust_list(t.tid, head);
    let other = futex(&mut k, &mut t, 1 | 512 | 128, word_at, unmapped + 8);
    assert_eq!((other.0, other.1), (efault, 0));
    assert_eq!(k.group.robust_list(t.tid), Some(head));
    let own = futex(&mut k, &mut t, 1 | 512 | 128, word_at, unmapped);
    assert_eq!((own.0, own.1), (efault, 0));
    assert_eq!(k.group.robust_list(t.tid), Some(0));
}
#[test]
fn futex_register_all_checks_every_key_before_any_value() {
    let m = memory();
    let f = futex::Futexes::default();
    let word = |addr, value| futex::Word {
        addr,
        private: true,
        numa: false,
        value,
        mask: u32::MAX,
    };
    // The first differs, but the second's key is bad.
    let misaligned = [word(DATA, 1), word(DATA + 2, 0)];
    assert!(matches!(
        f.register_all(&m, &misaligned, 120),
        Err(Errno::EINVAL)
    ));
    let unmapped_shared = [
        word(DATA, 1),
        futex::Word {
            private: false,
            ..word(0x7000_0000, 0)
        },
    ];
    assert!(matches!(
        f.register_all(&m, &unmapped_shared, 120),
        Err(Errno::EFAULT)
    ));
    // Values next, in order: a private word's page only now.
    assert!(matches!(
        f.register_all(&m, &[word(DATA, 1), word(0x7000_0000, 0)], 120),
        Err(Errno::EAGAIN)
    ));
    assert!(matches!(
        f.register_all(&m, &[word(DATA, 0), word(0x7000_0000, 0)], 120),
        Err(Errno::EFAULT)
    ));
    // Nothing stays queued after a failure.
    assert_eq!(f.wake(&m, DATA, true, 9, u32::MAX), Ok(0));
    // Queued, they share a token, and a wake of one leaves the other.
    let waiters = f
        .register_all(&m, &[word(DATA, 0), word(DATA + 4, 0)], 120)
        .unwrap();
    assert!(Arc::ptr_eq(&waiters[0].token, &waiters[1].token));
    assert_eq!(f.wake(&m, DATA + 4, true, 1, u32::MAX), Ok(1));
    assert_eq!(waiters[0].state.load(Ordering::SeqCst), 0);
    assert_eq!(waiters[1].state.load(Ordering::SeqCst), 1);
    assert_eq!(waiters[1].token.value(), 1);
}
#[test]
fn futex_numa_word_names_node_zero() {
    let m = memory();
    let f = futex::Futexes::default();
    let numa = futex::Word {
        addr: DATA + 8,
        private: true,
        numa: true,
        value: 0,
        mask: u32::MAX,
    };
    // Doubled, the word is aligned to 8.
    let odd = futex::Word {
        addr: DATA + 4,
        ..numa
    };
    assert!(matches!(
        f.register_all(&m, &[odd], 120),
        Err(Errno::EINVAL)
    ));
    // No node becomes node 0; another node is not possible.
    m.write(GuestAddr(DATA + 12), &u32::MAX.to_le_bytes())
        .unwrap();
    assert_eq!(
        f.wake_word(&m, DATA + 8, true, true, 1, u32::MAX, true),
        Ok(0)
    );
    assert_eq!(m.read_u64(GuestAddr(DATA + 8)).unwrap(), 0);
    m.write(GuestAddr(DATA + 12), &1u32.to_le_bytes()).unwrap();
    assert!(matches!(
        f.register_all(&m, &[numa], 120),
        Err(Errno::EINVAL)
    ));
    m.write(GuestAddr(DATA + 12), &0u32.to_le_bytes()).unwrap();
    let waiter = f.register_all(&m, &[numa], 120).unwrap();
    assert_eq!(
        f.wake_word(&m, DATA + 8, true, true, 1, u32::MAX, true),
        Ok(1)
    );
    assert_eq!(waiter[0].state.load(Ordering::SeqCst), 1);
}
#[test]
fn futex_requeue_wakes_then_moves_in_order() {
    let m = memory();
    let f = futex::Futexes::default();
    let (from, to) = ((DATA, true, false), (DATA + 4, true, false));
    // Four at `from` (one with a bitset no wake would match), one at `to`.
    let at_from: Vec<_> = [1, 2, 1, 1]
        .into_iter()
        .map(|mask| f.register(&m, DATA, true, 0, mask, 120).unwrap())
        .collect();
    let at_to = f.register(&m, DATA + 4, true, 0, u32::MAX, 120).unwrap();
    assert_eq!(f.requeue(&m, from, to, -1, 0, None), Err(Errno::EINVAL));
    assert_eq!(f.requeue(&m, from, to, 0, -1, None), Err(Errno::EINVAL));
    // Both keys before the value; the value then (EAGAIN).
    assert_eq!(
        f.requeue(&m, from, (DATA + 2, true, false), 0, 0, Some(1)),
        Err(Errno::EINVAL)
    );
    assert_eq!(f.requeue(&m, from, to, 0, 0, Some(1)), Err(Errno::EAGAIN));
    assert_eq!(f.requeue(&m, from, to, 0, 0, Some(0)), Ok(0));
    // One woken, two moved, whatever their bitsets; the last stays.
    assert_eq!(f.requeue(&m, from, to, 1, 2, Some(0)), Ok(3));
    let states: Vec<_> = at_from
        .iter()
        .map(|w| w.state.load(Ordering::SeqCst))
        .collect();
    assert_eq!(states, [1, 0, 0, 0]);
    // The moved ones wait at `to` after the one already there.
    assert_eq!(f.wake(&m, DATA + 4, true, 2, u32::MAX), Ok(2));
    assert_eq!(at_to.state.load(Ordering::SeqCst), 1);
    assert_eq!(at_from[1].state.load(Ordering::SeqCst), 1);
    assert_eq!(at_from[2].state.load(Ordering::SeqCst), 0);
    // A moved waiter that ends leaves its new queue.
    assert_eq!(f.finish(&at_from[2], 2), 2);
    assert_eq!(f.wake(&m, DATA + 4, true, 9, u32::MAX), Ok(0));
    assert_eq!(f.wake(&m, DATA, true, 9, u32::MAX), Ok(1));
}
#[test]
fn a_futex_wakes_the_highest_priority_first_then_the_first_to_come() {
    let m = memory();
    let f = futex::Futexes::default();
    // Priorities as Linux numbers them: nice 0 and nice 10 (120, 130) wait
    // alike, after real-time 49 and 89 (50, 10) and deadline (-1).
    let order = |prios: &[i32], at: u64| -> Vec<_> {
        prios
            .iter()
            .map(|&prio| f.register(&m, at, true, 0, u32::MAX, prio).unwrap())
            .collect()
    };
    let waiters = order(&[130, 50, 120, 10, 50, -1], DATA);
    let mut woken = Vec::new();
    for _ in 0..waiters.len() {
        assert_eq!(f.wake(&m, DATA, true, 1, u32::MAX), Ok(1));
        let index = (0..waiters.len())
            .find(|&i| !woken.contains(&i) && waiters[i].state.load(Ordering::SeqCst) == 1)
            .unwrap();
        woken.push(index);
    }
    assert_eq!(woken, [5, 3, 1, 4, 0, 2]);
    // A wake whose bits a first waiter lacks takes the next by the same
    // order.
    let picky = f.register(&m, DATA, true, 0, 1, 10).unwrap();
    let plain = order(&[120, 50], DATA);
    assert_eq!(f.wake(&m, DATA, true, 1, 2), Ok(1));
    assert_eq!(plain[1].state.load(Ordering::SeqCst), 1);
    assert_eq!(f.wake(&m, DATA, true, 9, u32::MAX), Ok(2));
    assert_eq!(picky.state.load(Ordering::SeqCst), 1);
    // A moved waiter keeps its priority: behind the ones of its own at the
    // other word and before those of a lower one.
    let at_to = order(&[120, 10], DATA + 4);
    let at_from = order(&[50, 10, 120], DATA);
    let (from, to) = ((DATA, true, false), (DATA + 4, true, false));
    assert_eq!(f.requeue(&m, from, to, 0, 3, None), Ok(3));
    let moved: Vec<_> = at_from.iter().chain(&at_to).collect();
    let mut woken = Vec::new();
    for _ in 0..moved.len() {
        assert_eq!(f.wake(&m, DATA + 4, true, 1, u32::MAX), Ok(1));
        let index = (0..moved.len())
            .find(|&i| !woken.contains(&i) && moved[i].state.load(Ordering::SeqCst) == 1)
            .unwrap();
        woken.push(index);
    }
    // at_to[1] (10), at_from[1] (10), at_from[0] (50), at_to[0], at_from[2].
    assert_eq!(woken, [4, 1, 0, 3, 2]);
}
/// `FUTEX_WAKE_OP`'s `val3`: the operation, its argument, the comparison
/// and its argument.
fn wake_op(op: u32, oparg: i32, cmp: u32, cmparg: i32) -> u32 {
    op << 28 | cmp << 24 | (oparg as u32 & 0xfff) << 12 | cmparg as u32 & 0xfff
}
#[test]
fn futex_wake_op_changes_the_word_then_wakes() {
    let m = memory();
    m.map_shared(
        Some(GuestAddr(DATA + 0x1000)),
        4096,
        Prot::READ,
        MappingKind::Anonymous,
    )
    .unwrap();
    let f = futex::Futexes::default();
    let read = |addr| {
        let mut bytes = [0; 4];
        m.read(GuestAddr(addr), &mut bytes).unwrap();
        i32::from_le_bytes(bytes)
    };
    let (first, second, rom) = (DATA, DATA + 4, DATA + 0x1000);
    m.write(GuestAddr(second), &7u32.to_le_bytes()).unwrap();
    let set = wake_op(0, 5, 0, 7);
    // Both keys first; an unknown operation then, before the word is
    // touched, so a read-only word gives ENOSYS when private and EFAULT
    // when shared, which needs it writable.
    assert_eq!(
        f.wake_op(&m, first + 2, second, true, 1, 1, set),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        f.wake_op(&m, first, second + 2, true, 1, 1, set),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        f.wake_op(&m, first, second, true, 1, 1, wake_op(5, 0, 0, 0)),
        Err(Errno::ENOSYS)
    );
    assert_eq!(
        f.wake_op(&m, first, rom, true, 1, 1, wake_op(5, 0, 0, 0)),
        Err(Errno::ENOSYS)
    );
    assert_eq!(
        f.wake_op(&m, first, rom, false, 1, 1, wake_op(5, 0, 0, 0)),
        Err(Errno::EFAULT)
    );
    assert_eq!(
        f.wake_op(&m, first, rom, true, 1, 1, set),
        Err(Errno::EFAULT)
    );
    assert_eq!(read(second), 7);
    // An unknown comparison is ENOSYS after the word has changed, and
    // nothing wakes.
    let waiters: Vec<_> = [1, 2, 1]
        .into_iter()
        .map(|mask| f.register(&m, first, true, 0, mask, 120).unwrap())
        .chain((0..2).map(|_| f.register(&m, second, true, 7, u32::MAX, 120).unwrap()))
        .collect();
    assert_eq!(
        f.wake_op(&m, first, second, true, 1, 1, wake_op(0, 9, 6, 0)),
        Err(Errno::ENOSYS)
    );
    assert_eq!(read(second), 9);
    let states = || -> Vec<u32> {
        waiters
            .iter()
            .map(|w| w.state.load(Ordering::SeqCst))
            .collect()
    };
    assert_eq!(states(), [0; 5]);
    m.write(GuestAddr(second), &7u32.to_le_bytes()).unwrap();
    // The old value 7 compares equal: one of each woken, a count of 0 too,
    // whatever their bitsets.
    assert_eq!(f.wake_op(&m, first, second, true, 0, 1, set), Ok(2));
    assert_eq!(states(), [1, 0, 0, 1, 0]);
    assert_eq!(read(second), 5);
    // 5 is not greater than 5: only the first word's.
    assert_eq!(
        f.wake_op(&m, first, second, true, 1, 9, wake_op(1, 1, 4, 5)),
        Ok(1)
    );
    assert_eq!(states(), [1, 1, 0, 1, 0]);
    assert_eq!(read(second), 6);
    // Or, and-not and xor, and arguments as shifts (taken modulo 32).
    assert_eq!(
        f.wake_op(&m, first + 8, second, true, 1, 1, wake_op(2 | 8, 4, 1, 6)),
        Ok(0)
    );
    assert_eq!(read(second), 22);
    assert_eq!(
        f.wake_op(&m, first + 8, second, true, 1, 1, wake_op(3, 6, 0, 0)),
        Ok(0)
    );
    assert_eq!(read(second), 16);
    assert_eq!(
        f.wake_op(&m, first + 8, second, true, 1, 1, wake_op(4 | 8, 33, 0, 0)),
        Ok(0)
    );
    assert_eq!(read(second), 18);
    assert_eq!(
        f.wake_op(&m, first + 8, second, true, 1, 1, wake_op(8, -1, 0, 0)),
        Ok(0)
    );
    assert_eq!(read(second), i32::MIN);
    // The old value and the argument compare as signed: `i32::MIN` is not
    // greater than or equal to 0, and -1 is less than or equal to -1.
    assert_eq!(
        f.wake_op(&m, first + 8, second, true, 1, 1, wake_op(0, -1, 5, 0)),
        Ok(0)
    );
    assert_eq!(
        f.wake_op(&m, first + 8, second, true, 1, 1, wake_op(0, -1, 3, -1)),
        Ok(1)
    );
    assert_eq!(states(), [1, 1, 0, 1, 1]);
    // Onto the same word, each count in turn.
    assert_eq!(
        f.wake_op(&m, first, first, true, 1, 1, wake_op(0, 0, 0, 0)),
        Ok(1)
    );
    let more = f.register(&m, first, true, 0, u32::MAX, 120).unwrap();
    let last = f.register(&m, first, true, 0, u32::MAX, 120).unwrap();
    assert_eq!(
        f.wake_op(&m, first, first, true, 1, 1, wake_op(0, 0, 3, 0)),
        Ok(2)
    );
    assert_eq!(states(), [1; 5]);
    assert_eq!(more.state.load(Ordering::SeqCst), 1);
    assert_eq!(last.state.load(Ordering::SeqCst), 1);
}
#[test]
fn futex_requeue_onto_its_own_word_leaves_waiters_in_place() {
    let m = memory();
    let f = futex::Futexes::default();
    let word = (DATA, true, false);
    let waiters: Vec<_> = (0..2)
        .map(|_| f.register(&m, DATA, true, 0, u32::MAX, 120).unwrap())
        .collect();
    // Each is counted once, and their order stays, as native gives.
    assert_eq!(f.requeue(&m, word, word, 0, 3, None), Ok(2));
    assert_eq!(f.requeue(&m, word, word, 0, 1, None), Ok(1));
    assert_eq!(f.wake(&m, DATA, true, 1, u32::MAX), Ok(1));
    assert_eq!(waiters[0].state.load(Ordering::SeqCst), 1);
    assert_eq!(waiters[1].state.load(Ordering::SeqCst), 0);
    // Woken first, up to the wake count.
    assert_eq!(f.requeue(&m, word, word, 1, 5, None), Ok(1));
    assert_eq!(waiters[1].state.load(Ordering::SeqCst), 1);
}

/// A group of threads `tids`, each with its inbox and state, all asleep as a
/// wait in the host shows them.
fn sleepers(tids: &[u32]) -> (Arc<ThreadGroup>, Vec<(Arc<SignalInbox>, ThreadState)>) {
    let group = Arc::new(ThreadGroup::default());
    let threads = tids
        .iter()
        .map(|&tid| {
            let inbox = Arc::new(SignalInbox::default());
            group.register(tid, Arc::clone(&inbox));
            inbox.blocked_flag().store(true, Ordering::SeqCst);
            let mut state = ThreadState::default();
            state.take_seat(inbox.tif(), 0);
            group.drain_process(&mut state);
            (inbox, state)
        })
        .collect();
    (group, threads)
}
/// The threads, by their place, that take a signal of the process's.
fn takers(group: &ThreadGroup, threads: &mut [(Arc<SignalInbox>, ThreadState)]) -> Vec<usize> {
    (0..threads.len())
        .filter(|&at| {
            let state = &mut threads[at].1;
            group.drain_process(state);
            !state.pending.change(std::mem::take).is_empty()
        })
        .collect()
}
/// SIGKILL ends the process as it is sent, also through a thread that begins
/// to exit and takes it no more. One that has left takes none, and a fatal
/// signal sent before stays what ended the process.
#[test]
fn sigkill_ends_the_process_whichever_thread_it_is_sent_to() {
    let ended = |by| Some(ExitStatus::Signaled(by));
    for (exits, left, before, expected) in [
        (false, false, None, ended(9)),
        (true, false, None, ended(9)),
        (true, true, None, None),
        (false, false, Some(15), ended(15)),
    ] {
        let (group, threads) = sleepers(&[1, 2]);
        if exits {
            group.begin_exit(1);
        }
        if left {
            threads[0].0.leave();
        }
        if let Some(number) = before {
            group.set_killed(number);
        }
        group.send(1, 9, 7, 0).unwrap();
        assert_eq!(group.status(), expected, "{exits} {left} {before:?}");
    }
}
/// A fatal signal ends its process as it is sent when the thread chosen for
/// it leaves it open: not one that waits for it, blocked, as `rt_sigtimedwait`
/// does, though another leaves it open, nor one that blocks it.
#[test]
fn a_signal_is_fatal_as_the_thread_chosen_for_it_takes_it() {
    #[derive(Clone, Copy, Debug)]
    enum Does {
        Leaves,
        Blocks,
        Waits,
    }
    use Does::{Blocks, Leaves, Waits};
    // What the leader and the other thread do, and whether it is fatal for
    // the process, for the leader alone and for the other alone.
    for (does, expected) in [
        ([Leaves, Leaves], [true, true, true]),
        ([Leaves, Blocks], [true, true, false]),
        ([Leaves, Waits], [true, true, false]),
        ([Blocks, Leaves], [true, false, true]),
        ([Blocks, Blocks], [false, false, false]),
        ([Blocks, Waits], [false, false, false]),
        ([Waits, Leaves], [false, false, true]),
        ([Waits, Blocks], [false, false, false]),
        ([Waits, Waits], [false, false, false]),
    ] {
        let (group, mut threads) = sleepers(&[1, 2]);
        for ((inbox, state), does) in threads.iter_mut().zip(does) {
            if !matches!(does, Leaves) {
                state.signal_mask = signals::bit(15);
                group.settle_mask(state);
            }
            if matches!(does, Waits) {
                inbox.tif().wait_for(signals::bit(15));
            }
        }
        let fatal = |sent, alone| {
            let sending = group.sending();
            group.fatal_at_send(&sending, 15, crate::targets::Sent::Thread(sent), alone)
        };
        assert_eq!(
            [fatal(1, false), fatal(1, true), fatal(2, true)],
            expected,
            "{does:?}"
        );
        // One sent from inside the process does the same.
        group.send(2, 15, 7, 0).unwrap();
        let ended = expected[2].then_some(ExitStatus::Signaled(15));
        assert_eq!(group.status(), ended, "{does:?}");
    }
}
/// One who asks how a process ends while another thread begins its core and
/// makes the file never hears of the end without the core.
#[test]
fn the_end_of_a_process_and_its_core_are_told_together() {
    use paludarium_host::testing::RecordingHost;
    let kernel = Kernel::new(Arc::new(RecordingHost::new()));
    let credentials = crate::credentials::Credentials::default();
    let file = kernel.files.create_core(&credentials).ok();
    for _ in 0..500 {
        let (group, _threads) = sleepers(&[1, 2]);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                assert!(group.begin_core(dump()));
                group.open_core(file.clone());
            });
            loop {
                match group.ending() {
                    None | Some((_, Core::Opens)) => std::hint::spin_loop(),
                    ended => {
                        assert_eq!(ended, Some((ExitStatus::Signaled(3), Core::Left)));
                        break;
                    }
                }
            }
        });
    }
}
/// A standard signal ends nothing while one of its number waits, wherever it
/// waits; a real-time one does. The first came when it had a handler.
#[test]
fn a_second_signal_is_one_with_the_first_that_waits() {
    use crate::targets::Sent;
    // Nor does one for a thread alone while that thread has one of its own to
    // take: it is not chosen then (`wants_signal`).
    for (number, alone, taken_in, waits, ends) in [
        (15, false, false, true, false),
        (15, false, true, true, false),
        (15, true, false, true, false),
        (15, true, true, true, false),
        (15, false, false, false, true),
        (15, true, false, false, true),
        (35, false, false, true, true),
        (35, true, false, true, false),
    ] {
        let (group, mut threads) = sleepers(&[1, 2]);
        let handler = |handler| {
            let action = crate::SignalAction {
                handler,
                ..Default::default()
            };
            group
                .shared_actions()
                .lock()
                .unwrap()
                .insert(number, action);
        };
        handler(0x1000);
        if waits && alone {
            group.send(2, number, 7, 0).unwrap();
        } else if waits {
            group.send_process_from(number, 7, 0).unwrap();
        }
        if taken_in {
            let (inbox, state) = &mut threads[usize::from(alone)];
            if alone {
                inbox.drain(state);
            } else {
                group.drain_process(state);
            }
            assert!(!state.pending.is_empty());
        }
        handler(0);
        let mut signal = signals::PendingSignal::user(number, 0);
        let fate = group.end_at_send(&group.sending(), &mut signal, Sent::Thread(2), alone);
        let case = (number, alone, taken_in, waits);
        assert_eq!(fate == Ok(Fate::Ends), ends, "{case:?}: {fate:?}");
        if waits && number < 32 && !alone {
            assert_eq!(fate, Ok(Fate::Dropped), "{case:?}");
        }
        let ended = ends.then_some(ExitStatus::Signaled(number));
        assert_eq!(group.status(), ended, "{case:?}");
    }
}
/// The signal of [`a_core_is_of_the_signal_that_ends_the_process`]'s dumps.
fn dump() -> crate::coredump::Dump {
    crate::coredump::Dump {
        signal: 3,
        dumper: 1,
        siginfo: [0; 128],
        limit: u64::MAX,
        threads: Vec::new(),
        file: None,
        clear_tids: Vec::new(),
        robust_lists: Vec::new(),
        futex_owners: Vec::new(),
    }
}
/// The signal a core is begun for ends the process, whatever is sent while
/// its file is made, and none is begun for a process that is ending. A core
/// with a file gives 0x80, also once the dump is over, and one without none.
#[test]
fn a_core_is_of_the_signal_that_ends_the_process() {
    use paludarium_host::testing::RecordingHost;
    let kernel = Kernel::new(Arc::new(RecordingHost::new()));
    let credentials = crate::credentials::Credentials::default();
    for made in [false, true] {
        let (group, _threads) = sleepers(&[1, 2]);
        assert!(group.begin_core(dump()));
        assert_eq!(group.ending(), Some((ExitStatus::Signaled(3), Core::Opens)));
        group.send(2, 9, 7, 0).unwrap();
        group.set_killed(9);
        let file = kernel.files.create_core(&credentials).ok();
        group.open_core(file.filter(|_| made));
        let core = if made { Core::Left } else { Core::None };
        assert_eq!(group.ending(), Some((ExitStatus::Signaled(3), core)));
        assert_eq!((group.dumping_core(), group.leaves_core()), (true, made));
        group.core.lock().unwrap().take();
        assert_eq!((group.dumping_core(), group.leaves_core()), (false, made));
    }
    let (group, _threads) = sleepers(&[1, 2]);
    group.send(2, 9, 7, 0).unwrap();
    assert!(!group.begin_core(dump()));
    assert_eq!(group.status(), Some(ExitStatus::Signaled(9)));
    assert_eq!((group.dumping_core(), group.leaves_core()), (false, false));
}
#[test]
fn a_signal_wakes_the_thread_complete_signal_chooses() {
    let (group, mut threads) = sleepers(&[1, 2, 3, 4]);
    // With a handler, they end nothing.
    for number in [10, 12] {
        let action = SignalAction {
            handler: 0x1000,
            ..SignalAction::default()
        };
        group.set_action(number, action);
    }
    let send = |number| group.send_process_from(number, 9, 0).unwrap();
    send(10);
    assert_eq!(takers(&group, &mut threads), [0]);
    // The leader blocks it: the one last chosen is tried first.
    threads[0].1.signal_mask = signals::bit(10);
    group.drain_process(&mut threads[0].1);
    send(10);
    assert_eq!(takers(&group, &mut threads), [1]);
    send(10);
    assert_eq!(takers(&group, &mut threads), [1]);
    // It sleeps on with one pending, so the next takes both.
    send(10);
    threads[0].1.signal_mask |= signals::bit(12);
    group.drain_process(&mut threads[0].1);
    send(12);
    group.drain_process(&mut threads[2].1);
    assert_eq!(threads[2].1.pending.len(), 2);
    threads[2].1.pending.clear();
    assert!(takers(&group, &mut threads).is_empty());
    // A thread in a group stop or a ptrace stop is not chosen.
    threads[2].0.tif().set_halted(true);
    threads[2].0.tif().set_look();
    group.drain_process(&mut threads[2].1);
    threads[3].0.tif().set_trapped(true);
    send(10);
    assert_eq!(takers(&group, &mut threads), [1]);
    // SIGKILL is every thread's.
    for (inbox, state) in &mut threads {
        inbox.drain(state);
    }
    send(9);
    assert_eq!(group.status(), Some(ExitStatus::Signaled(9)));
    for (inbox, state) in &mut threads {
        assert!(inbox.drain(state).interrupted);
    }
}
/// A standard signal sent while the process has one of its number is one with
/// it, so whichever thread takes that one never finds another.
#[test]
fn a_signal_sent_beside_a_waiting_one_is_not_queued() {
    let (group, _threads) = sleepers(&[1, 2]);
    let inbox = group.inbox_of_process();
    let queues = |number| {
        let before = inbox.notices();
        group.send_process_from(number, 9, 0).unwrap();
        inbox.notices() != before
    };
    assert!(queues(10));
    // Drained, it waits for the process.
    assert_eq!(group.process_pending_signals().len(), 1);
    assert!(!queues(10));
    // A real-time one is always one more.
    assert!(queues(40));
    assert_eq!(group.process_pending_signals().len(), 2);
    assert!(queues(40));
    assert!(group.take_process_signal(signals::bit(10)).is_some());
    assert!(group.take_process_signal(signals::bit(10)).is_none());
    assert!(queues(10));
}
/// So with the stop signals and SIGCONT, but one the other took away is no
/// longer waiting, to the process or to a thread that has not seen it.
#[test]
fn a_second_stop_signal_is_not_queued_until_sigcont_takes_the_first() {
    let (group, mut threads) = sleepers(&[1]);
    let (inbox, state) = &mut threads[0];
    state.signal_mask = u64::MAX;
    group.settle_mask(state);
    let queues = |number, to_thread| {
        let notices = || inbox.notices() + group.inbox_of_process().notices();
        let before = notices();
        if to_thread {
            let signal = signals::PendingSignal::thread(number, 0);
            group.send_thread_signal(1, signal).unwrap();
        } else {
            group.send_process_from(number, 9, 0).unwrap();
        }
        notices() != before
    };
    for to_thread in [false, true] {
        for (first, other) in [(20, 18), (18, 20)] {
            assert!(queues(first, to_thread), "{first}");
            // The thread has it, or the process.
            inbox.drain(state);
            assert_eq!(
                group.process_pending_signals().len(),
                usize::from(!to_thread)
            );
            assert!(!queues(first, to_thread), "{first}");
            assert!(queues(other, to_thread), "{first}");
            // The thread has not looked since; what it tells as it takes
            // another signal is no more than what it still has.
            inbox.tif().set_own(signals::own_set(state));
            assert!(queues(first, to_thread), "{first}");
            inbox.drain(state);
            let own = state.pending.iter().map(|s| s.number);
            let process = group.process_pending_signals();
            let left: Vec<i32> = own.chain(process.iter().map(|s| s.number)).collect();
            assert_eq!(left, [first], "{first}");
            state.pending.clear();
            inbox.tif().set_own(std::iter::empty());
            let set = signals::bit(first);
            assert_eq!(group.take_process_signal(set).is_some(), !to_thread);
        }
    }
}
/// `ShdPnd` and `SigPnd` have a signal as it waits and once a thread took it
/// in, though that thread looks no more, and not once it is delivered,
/// discarded or another thread's.
#[test]
fn the_pending_sets_follow_each_signal_to_its_end() {
    let (group, mut threads) = sleepers(&[1, 2]);
    let take = |state: &mut ThreadState| signals::take_pending(state, 0).number;
    // One for the process, delivered.
    group.send_process_from(10, 9, 0).unwrap();
    assert_eq!(group.shared_pending(), signals::bit(10));
    group.drain_process(&mut threads[0].1);
    assert!(group.process_pending_signals().is_empty());
    assert_eq!(group.shared_pending(), signals::bit(10));
    assert_eq!(group.own_pending(1), 0);
    assert_eq!(take(&mut threads[0].1), 10);
    assert_eq!(group.shared_pending(), 0);
    // A real-time one for a thread.
    let (inbox, state) = &mut threads[0];
    inbox.send_thread(34, 0).unwrap();
    assert_eq!(group.own_pending(1), signals::bit(34));
    inbox.drain(state);
    assert_eq!(group.own_pending(1), signals::bit(34));
    assert_eq!(group.shared_pending() | group.own_pending(2), 0);
    assert_eq!(take(state), 34);
    assert_eq!(group.own_pending(1), 0);
    // One ignored waits for a tracer to see it, and then for its thread.
    inbox.tif().set_traced(true);
    inbox.send_thread(28, 0).unwrap();
    inbox.drain(state);
    assert_eq!(group.own_pending(1), signals::bit(28));
    inbox.tif().set_traced(false);
    assert_eq!(group.own_pending(1), signals::bit(28));
    assert_eq!(take(state), 28);
    assert_eq!(group.own_pending(1), 0);
    // One a sleeping thread blocks goes as another ignores it.
    state.signal_mask = signals::bit(10);
    group.settle_mask(state);
    inbox.send_thread(10, 0).unwrap();
    inbox.drain(state);
    assert_eq!(group.own_pending(1), signals::bit(10));
    group.discard_pending(10, &mut threads[1].1);
    assert_eq!(group.own_pending(1), 0);
    // One the thread that took it in blocks then is another's to take.
    group.send_process_from(12, 9, 0).unwrap();
    group.drain_process(&mut threads[0].1);
    threads[0].1.signal_mask |= signals::bit(12);
    group.settle_mask(&mut threads[0].1);
    assert_eq!(group.shared_pending(), signals::bit(12));
    group.take_process(&mut threads[1].1);
    assert_eq!(take(&mut threads[1].1), 12);
    assert_eq!(group.shared_pending(), 0);
    // One ignored waits as both threads block it, until one that does no
    // more takes it in to drop it.
    for (_, state) in &mut threads {
        state.signal_mask = signals::bit(28);
        group.settle_mask(state);
    }
    let named = crate::targets::Sent::Thread(2);
    group
        .send_process_signal_to(signals::PendingSignal::user(28, 0), named)
        .unwrap();
    assert_eq!(group.shared_pending(), signals::bit(28));
    threads[0].1.signal_mask = 0;
    group.take_process(&mut threads[0].1);
    assert!(group.process_pending_signals().is_empty());
    assert_eq!(take(&mut threads[0].1), 28);
    assert_eq!(group.shared_pending(), 0);
}
/// A pending signal stays as its action comes to ignore it without a
/// `sigaction`, as `SA_RESETHAND` does, and a periodic timer's as the ignore
/// that discarded it is lifted, though its thread has not looked since.
#[test]
fn the_pending_sets_keep_what_a_thread_has_yet_to_look_at() {
    let (group, mut threads) = sleepers(&[1, 2]);
    let handler = crate::SignalAction {
        handler: 0x1000,
        ..crate::SignalAction::default()
    };
    group.set_action(28, handler);
    let (inbox, state) = &mut threads[0];
    inbox.send_thread(28, 0).unwrap();
    inbox.drain(state);
    group.set_action(28, crate::SignalAction::default());
    assert_eq!(group.own_pending(1), signals::bit(28));
    assert_eq!(signals::take_pending(state, 0).number, 28);
    let timer = |id, periodic| signals::PendingSignal {
        timer: Some(signals::TimerSignal {
            id,
            periodic,
            made: Default::default(),
            overrun: 0,
            value: 0,
            seq: 0,
        }),
        ..signals::PendingSignal::thread(10, -2)
    };
    for (periodic, left) in [(true, signals::bit(10)), (false, 0)] {
        let (inbox, state) = &mut threads[0];
        inbox.send_timer(timer(1, periodic), true);
        inbox.drain(state);
        group.discard_pending(10, &mut threads[1].1);
        assert_eq!(group.own_pending(1), 0, "{periodic}");
        group.unignore_timers(10, None);
        assert_eq!(group.own_pending(1), left, "{periodic}");
        threads[0].1.pending.clear();
    }
}
/// A process's signal that a `sigaction` discarded in one thread's hands shows
/// no more once that thread gives it back, as it blocks it or exits.
#[test]
fn a_discarded_signal_given_back_is_not_shown() {
    for exits in [false, true] {
        let (group, mut threads) = sleepers(&[1, 2]);
        group
            .send_process_signal(signals::PendingSignal::user(10, 0))
            .unwrap();
        group.take_process(&mut threads[0].1);
        assert_eq!(threads[0].1.pending.len(), 1);
        assert_eq!(group.shared_pending(), signals::bit(10));
        group.discard_pending(10, &mut threads[1].1);
        assert_eq!(group.shared_pending(), 0);
        let state = &mut threads[0].1;
        if exits {
            group.exit_signals(1, state);
        } else {
            state.signal_mask = signals::bit(10);
            group.settle_mask(state);
        }
        assert_eq!(group.shared_pending(), 0, "{exits}");
    }
}
/// A timer's signal its thread took in goes by the setting it expired with
/// last: a periodic one stays as the ignore that discarded it is lifted.
#[test]
fn the_pending_sets_follow_a_timer_set_again() {
    let timer = |seq, periodic| signals::PendingSignal {
        timer: Some(signals::TimerSignal {
            id: 1,
            periodic,
            made: Default::default(),
            overrun: 0,
            value: 0,
            seq,
        }),
        ..signals::PendingSignal::thread(10, -2)
    };
    for (periodic, left) in [(true, signals::bit(10)), (false, 0)] {
        let (group, mut threads) = sleepers(&[1, 2]);
        let (inbox, state) = &mut threads[0];
        state.signal_mask = signals::bit(10);
        group.settle_mask(state);
        for (seq, periodic) in [(0, !periodic), (1, periodic)] {
            signals::queue(state, timer(seq, periodic));
        }
        assert_eq!(state.pending.len(), 1);
        assert_eq!(inbox.own_pending(), signals::bit(10));
        group.discard_pending(10, &mut threads[1].1);
        assert_eq!(group.own_pending(1), 0);
        group.unignore_timers(10, None);
        assert_eq!(group.own_pending(1), left, "{periodic}");
    }
}
#[test]
fn a_thread_that_exits_or_blocks_a_signal_leaves_it_to_another() {
    let (group, mut threads) = sleepers(&[1, 2]);
    // The leader took it in, and exits before it delivers it.
    group.send_process_from(10, 9, 0).unwrap();
    group.drain_process(&mut threads[0].1);
    assert_eq!(threads[0].1.pending.len(), 1);
    group.exit_signals(1, &mut threads[0].1);
    assert_eq!(takers(&group, &mut threads[1..]), [0]);
    // Or it blocks it, as a handler's mask does.
    let (group, mut threads) = sleepers(&[1, 2]);
    group.send_process_from(10, 9, 0).unwrap();
    group.drain_process(&mut threads[0].1);
    threads[0].1.signal_mask = signals::bit(10);
    group.drain_process(&mut threads[0].1);
    assert!(threads[0].1.pending.is_empty());
    assert_eq!(takers(&group, &mut threads), [1]);
    // With no other, it waits for the thread that unblocks it.
    let (group, mut threads) = sleepers(&[1]);
    threads[0].1.signal_mask = signals::bit(10);
    group.drain_process(&mut threads[0].1);
    group.send_process_from(10, 9, 0).unwrap();
    assert!(takers(&group, &mut threads).is_empty());
    threads[0].1.signal_mask = 0;
    assert_eq!(takers(&group, &mut threads), [0]);
}
#[test]
fn an_ignored_signal_is_dropped_as_it_is_sent() {
    let (group, mut threads) = sleepers(&[1, 2]);
    let pending = || group.process_pending_set().0;
    // SIGWINCH, ignored by default, and SIGCONT, which takes a pending stop
    // signal away all the same.
    threads[0].1.signal_mask = signals::bit(20);
    group.drain_process(&mut threads[0].1);
    threads[1].1.signal_mask = signals::bit(20);
    group.drain_process(&mut threads[1].1);
    group.send_process_from(28, 9, 0).unwrap();
    group.send_process_from(20, 9, 0).unwrap();
    assert_eq!(pending(), signals::bit(20));
    group.send_process_from(18, 9, 0).unwrap();
    assert_eq!(pending(), 0);
    // Kept if both block it, or the leader is traced.
    for (_, state) in &mut threads {
        state.signal_mask = signals::bit(28);
        group.drain_process(state);
    }
    group.send_process_from(28, 9, 0).unwrap();
    assert_eq!(pending(), signals::bit(28));
    group.send_process_from(23, 9, 0).unwrap();
    assert_eq!(pending(), signals::bit(28));
    threads[0].0.tif().set_traced(true);
    group.send_process_from(23, 9, 0).unwrap();
    assert_eq!(pending(), signals::bit(28) | signals::bit(23));
}
#[test]
fn a_thread_that_finishes_leaves_the_processs_signals_it_took_in() {
    let (mut k, mut t, m) = (kernel(), thread(), memory());
    let other = Arc::new(SignalInbox::default());
    k.group.register(1, Arc::clone(&k.inbox));
    k.group.register(2, Arc::clone(&other));
    // Taken in, as a wait does, and not delivered.
    t.state.pending.push(signals::PendingSignal::user(10, 0));
    k.finish_thread(&mut t, &m);
    let mut state = ThreadState::default();
    k.group.drain_process(&mut state);
    assert_eq!(state.pending.len(), 1);
}
/// Thread 1, the leader, and thread 2 of a process, each with its state, and
/// the host whose clock their accounts read: it measures no thread CPU
/// time, so theirs is the monotonic clock since their first account.
fn two_threads() -> (
    paludarium_host::testing::RecordingHost,
    ThreadGroup,
    [(Arc<SignalInbox>, ThreadState); 2],
) {
    let host = paludarium_host::testing::RecordingHost::default();
    host.set_clock(paludarium_host::ClockId::Monotonic, 1_000);
    let group = ThreadGroup::default();
    group.set_process_inbox(Arc::default());
    let threads = [1, 2].map(|tid| {
        let inbox = Arc::new(SignalInbox::default());
        group.register(tid, Arc::clone(&inbox));
        let mut state = ThreadState::default();
        state.take_seat(inbox.tif(), 0);
        crate::account_cpu(&host, &group, &mut state, tid);
        // Neither has a look to take from its start.
        inbox.tif().take_look();
        (inbox, state)
    });
    (host, group, threads)
}
/// Linux's tick checks the CPU-time interval timers on the task that runs,
/// and sends their signals to it: a thread only woken in a wait, which ran
/// none of the time, leaves them to it, though it looks first.
#[test]
fn a_cpu_timer_s_signal_goes_to_the_thread_that_ran_its_time_out() {
    let (host, group, [(leader, mut sleeper), (runner, mut running)]) = two_threads();
    // ITIMER_PROF, 10 ms of CPU time on (and a tick).
    group.swap_cpu_timer(1, Some((10_000_000, 0)));
    let now = 1_000 + 20_000_000;
    host.set_clock(paludarium_host::ClockId::Monotonic, now);
    crate::account_cpu(&host, &group, &mut running, 2);
    group.expire_timer(&mut sleeper, now);
    assert_eq!(group.process_pending_set().0, 0);
    assert!(!leader.tif().looks() && !runner.tif().looks());
    group.expire_timer(&mut running, now);
    assert!(!leader.tif().looks());
    assert!(running.pending.iter().any(|s| s.number == 27));
    // The leader takes none of it.
    group.drain_process(&mut sleeper);
    assert!(sleeper.pending.is_empty());
}
/// A checkpoint between runs of a thread's code expires them whether or not
/// its account moved, and a thread that blocks the signal leaves it to the
/// one `complete_signal` picks from the last chosen on: the leader here.
#[test]
fn a_cpu_timer_s_signal_the_runner_blocks_goes_to_another_thread() {
    let (host, group, [(leader, _), (runner, mut running)]) = two_threads();
    running.signal_mask = 1 << 26;
    runner.tif().set_blocked(1 << 26);
    group.swap_cpu_timer(1, Some((10_000_000, 0)));
    let now = 1_000 + 20_000_000;
    host.set_clock(paludarium_host::ClockId::Monotonic, now);
    crate::account_cpu(&host, &group, &mut running, 2);
    // It has looked since its account: a look in a wait leaves the timer.
    assert!(running.cpu.ran_since_look());
    group.expire_timer(&mut running, now);
    assert_eq!(group.process_pending_set().0, 0);
    group.expire_timer_running(&mut running, now);
    assert!(leader.tif().looks());
    assert_eq!(group.process_pending_set().0, 1 << 26);
}
/// One that runs out again while its signal waits, taken in from the inbox,
/// queues no second, which its user would have counted until the next drain.
#[test]
fn a_cpu_timer_that_runs_out_again_counts_its_signal_once() {
    let (host, group, [(_, _), (runner, mut running)]) = two_threads();
    let counts = Arc::new(crate::nproc::Counts::default());
    let user = (1, 1000);
    let task = Arc::new(counts.first(crate::nproc::Place {
        user,
        owners: Vec::new(),
    }));
    let limit = Arc::new(crate::sigpending::Limit::new(9));
    runner.count_in(crate::sigpending::Account::new(
        crate::nproc::Counted::new(&task),
        &limit,
    ));
    running.signal_mask = 1 << 26;
    runner.tif().set_blocked(1 << 26);
    group.swap_cpu_timer(1, Some((10_000_000, 10_000_000)));
    for round in 1..3 {
        let now = 1_000 + round * 40_000_000;
        host.set_clock(paludarium_host::ClockId::Monotonic, now);
        crate::account_cpu(&host, &group, &mut running, 2);
        group.expire_cpu_timers(Some(2), 0);
        assert_eq!(counts.signals_of(user), 1, "{round}");
        group.drain_process(&mut running);
        assert_eq!(group.process_pending_set().0, 1 << 26);
    }
}
/// A CPU timer's signal is queued before another thread can set the timer
/// anew, so none of its last setting comes after that.
#[test]
fn a_cpu_timer_s_signal_comes_before_the_timer_is_set_again() {
    let (host, group, [(_, _), (runner, mut running)]) = two_threads();
    running.signal_mask = 1 << 26;
    runner.tif().set_blocked(1 << 26);
    for round in 0..3_000 {
        group.swap_cpu_timer(1, Some((10_000_000, 0)));
        let now = 1_000 + (round + 1) * 40_000_000;
        host.set_clock(paludarium_host::ClockId::Monotonic, now);
        crate::account_cpu(&host, &group, &mut running, 2);
        std::thread::scope(|scope| {
            scope.spawn(|| group.expire_cpu_timers(Some(2), 0));
            // Its time has run out: one tick is left until it expires.
            while group.swap_cpu_timer(1, None).1 != 0 {
                std::hint::spin_loop();
            }
            assert_eq!(group.process_pending_set().0, 1 << 26, "round {round}");
        });
        assert!(group.take_process_signal(1 << 26).is_some());
    }
}
/// A thread in `rt_sigtimedwait` chosen for a signal it waits for, which
/// its mask blocks, keeps that choice when a drain in its wait takes the
/// look and leaves the signal: the wait takes it from the process's set.
#[test]
fn a_drain_that_takes_the_look_leaves_it_to_a_wait_for_the_signal() {
    let (host, group, [(leader, mut waiting), (runner, mut running)]) = two_threads();
    waiting.signal_mask = 1 << 26;
    leader.tif().set_blocked(1 << 26);
    leader.tif().wait_for(1 << 26);
    running.signal_mask = 1 << 26;
    runner.tif().set_blocked(1 << 26);
    group.swap_cpu_timer(1, Some((10_000_000, 0)));
    let now = 1_000 + 20_000_000;
    host.set_clock(paludarium_host::ClockId::Monotonic, now);
    crate::account_cpu(&host, &group, &mut running, 2);
    group.expire_timer_running(&mut running, now);
    assert!(leader.tif().looks());
    // A timer's drain in the wait takes the look, and the signal stays.
    group.expire_timer(&mut waiting, now);
    assert!(!leader.tif().looks());
    assert!(waiting.pending.is_empty());
    assert!(waiting.looked);
    assert_eq!(group.process_pending_set().0, 1 << 26);
}
/// A thread that slept and has run less than a tick since sees the
/// CPU-time clocks a tick behind, so that the one that runs on finds a
/// timer that has just run out, as a tick seldom finds a task woken a
/// moment ago.
#[test]
fn a_thread_woken_less_than_a_tick_ago_leaves_a_cpu_timer_to_the_one_that_runs() {
    let (host, group, [(_, mut woken), (_, mut running)]) = two_threads();
    let _ = paludarium_host::switches::take();
    // ITIMER_PROF at 39.5 ms of the process's time (with the tick it is
    // set later by); both threads run 20 ms of it.
    group.swap_cpu_timer(1, Some((38_500_000, 0)));
    let now = 1_000 + 20_000_000;
    host.set_clock(paludarium_host::ClockId::Monotonic, now);
    crate::account_cpu(&host, &group, &mut running, 2);
    paludarium_host::switches::sleep(&mut false);
    crate::account_cpu(&host, &group, &mut woken, 1);
    assert!(running.cpu.ran_a_tick() && !woken.cpu.ran_a_tick());
    group.expire_timer_running(&mut woken, now);
    assert!(woken.pending.is_empty());
    assert_eq!(group.process_pending_set().0, 0);
    group.expire_timer_running(&mut running, now);
    assert!(running.pending.iter().any(|s| s.number == 27));
}
/// A thread that has run less than a tick since it slept leaves a CPU-time
/// timer that ran out a tick ago to another thread that runs, and with
/// none running it expires it itself.
#[test]
fn a_thread_woken_less_than_a_tick_ago_expires_a_cpu_timer_when_no_other_runs() {
    use std::sync::atomic::Ordering;
    let (host, group, [(_, mut woken), (other, mut running)]) = two_threads();
    let _ = paludarium_host::switches::take();
    // ITIMER_PROF at 30 ms of the process's time; it has run 40 ms.
    group.swap_cpu_timer(1, Some((29_000_000, 0)));
    let now = 1_000 + 20_000_000;
    host.set_clock(paludarium_host::ClockId::Monotonic, now);
    crate::account_cpu(&host, &group, &mut running, 2);
    paludarium_host::switches::sleep(&mut false);
    crate::account_cpu(&host, &group, &mut woken, 1);
    assert!(!woken.cpu.ran_a_tick());
    group.expire_timer_running(&mut woken, now);
    assert!(woken.pending.is_empty());
    assert_eq!(group.process_pending_set().0, 0);
    // The other waits in the host now.
    other.blocked_flag().store(true, Ordering::SeqCst);
    group.expire_timer_running(&mut woken, now);
    assert!(woken.pending.iter().any(|s| s.number == 27));
}
/// A timer on another process's CPU time names that process by its ID's
/// handing out: a new process the ID is handed out to again does not expire
/// a timer on the one before it, though it expires those on its own time.
#[test]
fn a_timer_on_an_ended_process_s_cpu_time_is_not_on_its_id_s_next_process() {
    use crate::processes::TaskRef;
    use crate::timers::{PosixTimer, TimerClock};
    let watcher = Arc::new(ThreadGroup::default());
    watcher.set_process_inbox(Arc::default());
    let on = |task, signal| PosixTimer {
        clock: TimerClock::OtherProcess(task),
        signal: Some(signal),
        deadline: Some(0),
        ..PosixTimer::default()
    };
    let (earlier, now) = (TaskRef::test(5, 1), TaskRef::test(5, 2));
    let stale = {
        let mut timers = watcher.timers.lock().unwrap();
        let stale = timers.create(on(earlier, 10)).unwrap();
        timers.create(on(now, 12)).unwrap();
        stale
    };
    let watched = ThreadGroup::default();
    watched.watch_cpu(now, &watcher);
    watched.expire_due(0);
    // SIGUSR2 alone, from the timer on the new process's time.
    assert_eq!(watcher.process_pending_set().0, 1 << 11);
    let mut timers = watcher.timers.lock().unwrap();
    assert_eq!(timers.get_mut(stale).unwrap().deadline, Some(0));
    assert!(timers.foreign_armed(earlier));
    assert!(!timers.foreign_armed(now));
}
/// A signal made pending in a process wakes the signal files of the
/// processes that share its dispositions (`CLONE_SIGHAND` without
/// `CLONE_THREAD`), as Linux's `signalfd_notify` wakes the
/// `sighand_struct`'s `signalfd_wqh`, and counts for them; not those of a
/// process with its own, nor after `execve` gives it its own.
#[test]
fn processes_sharing_the_dispositions_share_their_signal_arrivals() {
    let first = ThreadGroup::default();
    let sharing = first.fork(true);
    let apart = first.fork(false);
    let inboxes: Vec<_> = (0..3).map(|_| Arc::new(SignalInbox::default())).collect();
    first.register(1, Arc::clone(&inboxes[0]));
    sharing.register(2, Arc::clone(&inboxes[1]));
    apart.register(3, Arc::clone(&inboxes[2]));
    // A thread's own signals count from its first drain.
    for inbox in &inboxes {
        inbox.drain(&mut ThreadState::default());
    }
    let [hub, apart_hub] = [(); 2].map(|()| Arc::new(crate::events::ReadinessHub::default()));
    sharing.signal_arrivals().wait_on(&hub);
    apart.signal_arrivals().wait_on(&apart_hub);
    let tickets = || (hub.token.value(), apart_hub.token.value());
    let before = tickets();
    inboxes[0].send_thread(10, 0).unwrap();
    assert_ne!(tickets().0, before.0);
    assert_eq!(tickets().1, before.1);
    assert_eq!(inboxes[1].others_arrivals(), 1);
    assert_eq!(inboxes[2].others_arrivals(), 0);
    // A process-directed one counts for the other process as it is sent,
    // before its own process takes it in, and once for its own threads,
    // which add the process's count and the others' as `signalfd::observe`
    // does. Another of a standard number already pending counts for none.
    let seen = |group: &ThreadGroup, inbox: &SignalInbox| {
        group
            .process_pending_set()
            .1
            .wrapping_add(inbox.others_arrivals())
    };
    let own_before = seen(&first, &inboxes[0]);
    let before = tickets();
    first.send_process_from(12, 9, 0).unwrap();
    assert_ne!(tickets().0, before.0);
    assert_eq!(seen(&sharing, &inboxes[1]), 2);
    assert_eq!(first.process_pending_set().0, 1 << 11);
    assert_eq!(seen(&sharing, &inboxes[1]), 2);
    assert_eq!(seen(&first, &inboxes[0]), own_before.wrapping_add(1));
    assert_eq!(sharing.process_pending_set().0, 0);
    let before = tickets();
    first.send_process_from(12, 9, 0).unwrap();
    assert_eq!(tickets().0, before.0);
    assert_eq!(seen(&sharing, &inboxes[1]), 2);
    assert_eq!(seen(&first, &inboxes[0]), own_before.wrapping_add(1));
    // After `execve`, neither process's signals reach the other, and the
    // count the process's own files see does not move as it changes.
    let own_before = seen(&first, &inboxes[0]);
    first.exec_actions();
    assert_eq!(seen(&first, &inboxes[0]), own_before);
    let before = tickets();
    inboxes[0].send_thread(14, 0).unwrap();
    assert_eq!(tickets().0, before.0);
    assert_eq!(seen(&sharing, &inboxes[1]), 2);
    let own_before = seen(&first, &inboxes[0]);
    inboxes[1].send_thread(15, 0).unwrap();
    assert_eq!(seen(&first, &inboxes[0]), own_before);
}
/// `ITIMER_VIRTUAL` counts the process's user time alone, as Linux's
/// `CPUCLOCK_VIRT` does, and `ITIMER_PROF` its whole CPU time: the time a
/// system call takes moves only the second.
#[test]
fn itimer_virtual_counts_user_time_and_itimer_prof_all() {
    let (host, group, [_, (_, mut running)]) = two_threads();
    let at = |ms: u64| {
        let now = 1_000 + ms * 1_000_000;
        host.set_clock(paludarium_host::ClockId::Monotonic, now);
        now
    };
    // Both 5 ms on, and a tick: due at 6 ms.
    group.swap_cpu_timer(0, Some((5_000_000, 0)));
    group.swap_cpu_timer(1, Some((5_000_000, 0)));
    let pending = |state: &ThreadState, number| state.pending.iter().any(|s| s.number == number);
    // A system call of 8 ms, timed as the thread's first.
    at(0);
    crate::account_cpu(&host, &group, &mut running, 2);
    running.cpu.enter_call(&host);
    at(8);
    running.cpu.leave_call(&host);
    let now = at(9);
    crate::account_cpu(&host, &group, &mut running, 2);
    group.expire_timer(&mut running, now);
    assert!(pending(&running, 27));
    assert!(!pending(&running, 26));
    // 1 ms of user time so far: 5 ms left, and at 13 ms 1 ms short.
    assert_eq!(group.swap_cpu_timer(0, None), (0, 5_000_000));
    let now = at(13);
    crate::account_cpu(&host, &group, &mut running, 2);
    group.expire_timer(&mut running, now);
    assert!(!pending(&running, 26));
    let now = at(14);
    crate::account_cpu(&host, &group, &mut running, 2);
    group.expire_timer(&mut running, now);
    assert!(pending(&running, 26));
}
/// A thread's periodic SIGEV_THREAD_ID timer signal, already taken into
/// that thread's own state, is kept aside when `sigaction` makes it ignored
/// and queued to that thread again when the ignore lifts, as Linux's
/// `posixtimer_sig_ignore` and `posixtimer_sig_unignore` do; a one-shot
/// timer's is dropped.
#[test]
fn a_thread_s_periodic_timer_signal_taken_in_comes_back_when_unignored() {
    for periodic in [true, false] {
        let (_host, group, [(_, mut leader), (inbox, mut runner)]) = two_threads();
        runner.signal_mask = 1 << 9; // SIGUSR1 blocked, to stay pending
        group
            .timers
            .lock()
            .unwrap()
            .create(crate::timers::PosixTimer {
                signal: Some(10),
                thread: Some(crate::processes::TaskRef::test(2, 1)),
                deadline: Some(5_000),
                interval: if periodic { 1_000_000_000_000 } else { 0 },
                ..Default::default()
            })
            .unwrap();
        group.expire_due(5_000);
        inbox.drain(&mut runner);
        let has = |state: &ThreadState| state.pending.iter().any(|s| s.number == 10);
        assert!(has(&runner));
        let ignore = crate::SignalAction {
            handler: signals::SIG_IGN,
            ..Default::default()
        };
        group.set_action(10, ignore);
        group.discard_pending(10, &mut leader);
        // The thread catches up while it is ignored.
        group.apply_discards(&mut runner);
        assert!(!has(&runner));
        group.set_action(10, crate::SignalAction::default());
        group.unignore_timers(10, Some(1));
        inbox.drain(&mut runner);
        assert_eq!(has(&runner), periodic, "periodic {periodic}");
        // Caught up only once the ignore has lifted: a periodic one stays,
        // as Linux queued it to the thread again then.
        runner.pending.clear();
        group.timers.lock().unwrap().get_mut(0).unwrap().deadline = Some(6_000);
        group.expire_due(6_000);
        inbox.drain(&mut runner);
        assert!(has(&runner));
        group.set_action(10, ignore);
        group.discard_pending(10, &mut leader);
        group.set_action(10, crate::SignalAction::default());
        group.unignore_timers(10, Some(1));
        group.apply_discards(&mut runner);
        inbox.drain(&mut runner);
        assert_eq!(
            runner.pending.iter().filter(|s| s.number == 10).count(),
            usize::from(periodic),
            "periodic {periodic}, caught up late"
        );
    }
}
/// A thread's periodic timer signal ignored by default (SIGURG), taken in
/// while blocked, and discarded as `sigaction` gives it back `SIG_DFL`, is
/// kept aside: a handler then does not queue it again, as Linux does that
/// only when `SIG_IGN` gives way, and the timer's next expiry does.
#[test]
fn a_default_ignored_timer_signal_taken_in_waits_for_the_next_expiry() {
    let (_host, group, [(_, mut leader), (inbox, mut runner)]) = two_threads();
    runner.signal_mask = 1 << 22; // SIGURG blocked, to stay pending
    let handled = crate::SignalAction {
        handler: 0x1000,
        ..Default::default()
    };
    group.set_action(23, handled);
    group
        .timers
        .lock()
        .unwrap()
        .create(crate::timers::PosixTimer {
            signal: Some(23),
            thread: Some(crate::processes::TaskRef::test(2, 1)),
            deadline: Some(5_000),
            interval: 1_000_000,
            ..Default::default()
        })
        .unwrap();
    group.expire_due(5_000);
    inbox.drain(&mut runner);
    let has = |state: &ThreadState| state.pending.iter().any(|s| s.number == 23);
    assert!(has(&runner));
    group.set_action(23, crate::SignalAction::default());
    group.discard_pending(23, &mut leader);
    group.apply_discards(&mut runner);
    assert!(!has(&runner));
    // A handler again: nothing comes until the timer expires.
    group.set_action(23, handled);
    group.apply_discards(&mut runner);
    inbox.drain(&mut runner);
    assert!(!has(&runner));
    group.expire_due(1_005_000);
    inbox.drain(&mut runner);
    assert!(has(&runner));
}
/// The same, the thread catching up on the discard only after the handler
/// replaced `SIG_DFL`, in its own catch-up or in its inbox's drain: the
/// signal is still kept aside until the timer's next expiry, which counts
/// that expiry as its overrun, as Linux kept it aside at the discard and
/// the handler lifted no `SIG_IGN`. Had `SIG_IGN` come between, the
/// handler would have queued it again, and the thread keeps it.
#[test]
fn a_default_ignored_timer_signal_caught_up_after_a_handler_waits_for_the_next_expiry() {
    for (drained, ignored_between) in [(false, false), (true, false), (false, true), (true, true)] {
        let case = format!("drained {drained}, SIG_IGN between {ignored_between}");
        let (_host, group, [(_, mut leader), (inbox, mut runner)]) = two_threads();
        runner.signal_mask = 1 << 22; // SIGURG blocked, to stay pending
        let handled = crate::SignalAction {
            handler: 0x1000,
            ..Default::default()
        };
        group.set_action(23, handled);
        group
            .timers
            .lock()
            .unwrap()
            .create(crate::timers::PosixTimer {
                signal: Some(23),
                thread: Some(crate::processes::TaskRef::test(2, 1)),
                deadline: Some(5_000),
                interval: 1_000_000,
                ..Default::default()
            })
            .unwrap();
        group.expire_due(5_000);
        inbox.drain(&mut runner);
        let overruns = |state: &ThreadState| {
            state
                .pending
                .iter()
                .filter(|s| s.number == 23)
                .map(|s| s.timer.map_or(-1, |t| t.overrun))
                .collect::<Vec<_>>()
        };
        assert_eq!(overruns(&runner), [0], "{case}");
        group.set_action(23, crate::SignalAction::default());
        group.discard_pending(23, &mut leader);
        if ignored_between {
            group.set_action(
                23,
                crate::SignalAction {
                    handler: signals::SIG_IGN,
                    ..Default::default()
                },
            );
            group.discard_pending(23, &mut leader);
        }
        group.set_action(23, handled);
        if ignored_between {
            group.unignore_timers(23, Some(1));
        }
        // The thread catches up only now.
        if drained {
            inbox.drain(&mut runner);
            group.drain_process(&mut runner);
            inbox.drain(&mut runner);
        } else {
            group.apply_discards(&mut runner);
            inbox.drain(&mut runner);
        }
        if ignored_between {
            assert_eq!(overruns(&runner), [0], "{case}");
            continue;
        }
        assert_eq!(overruns(&runner), [] as [i32; 0], "{case}");
        group.expire_due(1_005_000);
        inbox.drain(&mut runner);
        assert_eq!(overruns(&runner), [1], "{case}");
    }
}
/// The same, the thread catching up in its inbox's drain, as a wait does,
/// and taking the signal back through the group's drain: before the ignore
/// lifts it is handed over, after it the thread keeps it.
#[test]
fn a_thread_catching_up_in_a_drain_hands_its_timer_signal_over() {
    for unignored_first in [false, true] {
        let (_host, group, [(_, mut leader), (inbox, mut runner)]) = two_threads();
        runner.signal_mask = 1 << 9; // SIGUSR1 blocked, to stay pending
        group
            .timers
            .lock()
            .unwrap()
            .create(crate::timers::PosixTimer {
                signal: Some(10),
                thread: Some(crate::processes::TaskRef::test(2, 1)),
                deadline: Some(5_000),
                interval: 1_000_000_000_000,
                ..Default::default()
            })
            .unwrap();
        group.expire_due(5_000);
        inbox.drain(&mut runner);
        let has = |state: &ThreadState| state.pending.iter().any(|s| s.number == 10);
        assert!(has(&runner));
        let ignore = crate::SignalAction {
            handler: signals::SIG_IGN,
            ..Default::default()
        };
        group.set_action(10, ignore);
        group.discard_pending(10, &mut leader);
        if unignored_first {
            group.set_action(10, crate::SignalAction::default());
            group.unignore_timers(10, Some(1));
            inbox.drain(&mut runner);
            assert!(has(&runner), "kept, caught up after the unignore");
            continue;
        }
        inbox.drain(&mut runner);
        assert!(!has(&runner), "handed over while ignored");
        group.set_action(10, crate::SignalAction::default());
        group.unignore_timers(10, Some(1));
        group.drain_process(&mut runner);
        inbox.drain(&mut runner);
        assert!(has(&runner), "back after the unignore");
    }
}
/// A periodic timer's signal a thread hands over is reported, and one taken
/// back (its ignore lifted meanwhile) is the thread's again as one sent
/// now: a later catch-up keeps it. A thread takes back only what it handed
/// over: another thread's signal of the same number stays, for the group to
/// queue to that thread.
#[test]
fn a_handed_over_timer_signal_taken_back_is_kept() {
    let discards = signals::Discards::default();
    let timer = |id| signals::TimerSignal {
        id,
        made: 0,
        overrun: 0,
        value: 0,
        seq: 0,
        periodic: true,
    };
    let [mut one, mut two] = [0, 1].map(|id| {
        let mut state = ThreadState::default();
        state.pending.push(signals::PendingSignal {
            timer: Some(timer(id)),
            ..signals::PendingSignal::thread(10, signals::SI_TIMER)
        });
        state
    });
    discards.mark(10);
    assert_eq!(discards.apply_by(&mut one, 1), 1 << 9);
    assert_eq!(discards.apply_by(&mut two, 2), 1 << 9);
    assert!(one.pending.is_empty() && two.pending.is_empty());
    let back = discards.take_back(1, 1 << 9);
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].timer.map(|t| t.id), Some(0));
    one.pending.change(|list| list.extend(back));
    assert_eq!(discards.apply_by(&mut one, 1), 0);
    assert_eq!(one.pending.len(), 1);
    let left = discards.take_handed();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].timer.map(|t| t.id), Some(1));
}
/// For a process sharing the dispositions, each real-time signal sent to
/// the other process counts as it is sent, however many of its number are
/// pending, and a timer's signal counts as the timer queues it, before any
/// thread of that process takes it in.
#[test]
fn a_sighand_peer_counts_real_time_and_timer_signals_as_they_are_queued() {
    let first = ThreadGroup::default();
    let sharing = first.fork(true);
    let [one, two] = [(); 2].map(|()| Arc::new(SignalInbox::default()));
    first.register(1, Arc::clone(&one));
    sharing.register(2, Arc::clone(&two));
    for inbox in [&one, &two] {
        inbox.drain(&mut ThreadState::default());
    }
    let hub = Arc::new(crate::events::ReadinessHub::default());
    sharing.signal_arrivals().wait_on(&hub);
    for count in 1..=2 {
        let before = hub.token.value();
        first.send_process_from(40, 9, 0).unwrap();
        assert_ne!(hub.token.value(), before);
        assert_eq!(two.others_arrivals(), count);
    }
    first
        .timers
        .lock()
        .unwrap()
        .create(crate::timers::PosixTimer {
            signal: Some(12),
            deadline: Some(5_000),
            ..Default::default()
        })
        .unwrap();
    let before = hub.token.value();
    first.expire_due(5_000);
    assert_ne!(hub.token.value(), before);
    assert_eq!(two.others_arrivals(), 3);
}
/// A periodic timer's signal kept aside while ignored counts for a process
/// sharing the dispositions as `sigaction` lifts the ignore and queues it
/// again, not as a thread takes it in.
#[test]
fn a_sighand_peer_counts_a_timer_signal_queued_again_at_unignore() {
    let first = ThreadGroup::default();
    let sharing = first.fork(true);
    let [one, two] = [(); 2].map(|()| Arc::new(SignalInbox::default()));
    first.register(1, Arc::clone(&one));
    sharing.register(2, Arc::clone(&two));
    for inbox in [&one, &two] {
        inbox.drain(&mut ThreadState::default());
    }
    first.set_action(
        12,
        crate::SignalAction {
            handler: signals::SIG_IGN,
            ..Default::default()
        },
    );
    first
        .timers
        .lock()
        .unwrap()
        .create(crate::timers::PosixTimer {
            signal: Some(12),
            deadline: Some(5_000),
            interval: 1_000_000_000_000,
            ..Default::default()
        })
        .unwrap();
    // Ignored as it expires: kept aside, counted for none.
    first.expire_due(5_000);
    assert_eq!(two.others_arrivals(), 0);
    let hub = Arc::new(crate::events::ReadinessHub::default());
    sharing.signal_arrivals().wait_on(&hub);
    let before = hub.token.value();
    first.set_action(12, crate::SignalAction::default());
    first.unignore_timers(12, Some(1));
    assert_ne!(hub.token.value(), before);
    assert_eq!(two.others_arrivals(), 1);
}
/// A timer on another process's CPU time counts its signal for a process
/// sharing the watcher's dispositions as that other process's checkpoint
/// queues it, before any thread of the watcher takes it in.
#[test]
fn a_sighand_peer_counts_a_signal_of_a_timer_on_another_process_s_time() {
    use crate::processes::TaskRef;
    use crate::timers::{PosixTimer, TimerClock};
    let watcher = Arc::new(ThreadGroup::default());
    watcher.set_process_inbox(Arc::default());
    let sharing = watcher.fork(true);
    let inbox = Arc::new(SignalInbox::default());
    sharing.register(2, Arc::clone(&inbox));
    inbox.drain(&mut ThreadState::default());
    let task = TaskRef::test(5, 1);
    watcher
        .timers
        .lock()
        .unwrap()
        .create(PosixTimer {
            clock: TimerClock::OtherProcess(task),
            signal: Some(12),
            deadline: Some(0),
            ..PosixTimer::default()
        })
        .unwrap();
    let hub = Arc::new(crate::events::ReadinessHub::default());
    sharing.signal_arrivals().wait_on(&hub);
    let before = hub.token.value();
    let watched = ThreadGroup::default();
    watched.watch_cpu(task, &watcher);
    watched.expire_due(0);
    assert_ne!(hub.token.value(), before);
    assert_eq!(inbox.others_arrivals(), 1);
    assert_eq!(watcher.process_pending_set().0, 1 << 11);
    assert_eq!(inbox.others_arrivals(), 1);
}
#[test]
fn a_childs_exit_signal_never_kills_the_init_of_a_nested_pid_namespace() {
    let child = signals::ChildSignal {
        pid: 2,
        uid: 0,
        status: 0,
        cpu: crate::CpuTime::default(),
    };
    for (nested, number, ends) in [(false, 9, true), (true, 9, false), (true, 19, false)] {
        let group = ThreadGroup::default();
        if nested {
            group.set_unkillable();
        }
        let inbox = Arc::new(SignalInbox::default());
        group.set_process_inbox(Arc::clone(&inbox));
        group.register(1, inbox);
        group.notify_exit(number, signals::CLD_EXITED, child, 1);
        let ended = ends.then_some(ExitStatus::Signaled(number));
        assert_eq!(group.status(), ended, "nested {nested}, signal {number}");
        assert_eq!(group.process_pending_set().0, 0);
    }
}
/// A signal that ends its process, one of a child that ended here, does as it
/// is sent. One sent while it had a handler has ended none, and does not as
/// the handler goes, nor for a wait that only a fatal signal ends.
#[test]
fn a_fatal_signal_ends_its_process_as_it_is_sent() {
    let child = signals::ChildSignal {
        pid: 2,
        uid: 0,
        status: 0,
        cpu: crate::CpuTime::default(),
    };
    let action = |handler| SignalAction {
        handler,
        ..SignalAction::default()
    };
    for handled in [false, true] {
        let (group, _threads) = sleepers(&[1, 2]);
        group.set_action(12, action(if handled { 0x1000 } else { 0 }));
        group.notify_exit(12, signals::CLD_EXITED, child, 1);
        let ended = (!handled).then_some(ExitStatus::Signaled(12));
        assert_eq!(group.status(), ended);
        assert_eq!(group.process_pending_set().0, signals::bit(12));
        group.set_action(12, action(0));
        assert_eq!(group.status(), ended, "its handler gone");
    }
}

/// Whether a fatal signal ends the process goes by the task it is sent to and
/// the thread chosen: for each sender, traced thread and thread that leaves
/// it open, with every thread asleep, one of them until a fatal signal.
#[test]
fn a_fatal_signal_goes_by_the_task_it_is_sent_to() {
    let bit = signals::bit(15);
    for (traced, open, alone, exits) in (0..36)
        .map(|n| (n % 3, n / 3 % 3 + 1, n / 9 % 2 == 1, n / 18 == 1))
        .filter(|&(.., alone, exits)| !(alone && exits))
    {
        let (group, mut threads) = sleepers(&[1, 2]);
        for (at, (inbox, state)) in threads.iter_mut().enumerate() {
            state.signal_mask = if open >> at & 1 == 1 { 0 } else { bit };
            group.settle_mask(state);
            // Whatever made it look before the wait: a mask, or a stop.
            inbox.tif().set_look();
        }
        if traced > 0 {
            group.trace_thread(traced).unwrap();
        }
        if exits {
            group.exit_signals(1, &mut threads[0].1);
        }
        let _first = (!exits).then(|| group.sleep_killable(&threads[0].0, 1));
        let _other = group.sleep_killable(&threads[1].0, 2);
        let signal = signals::PendingSignal::user(15, 0);
        if alone {
            group.send_thread_signal(1, signal).unwrap();
        } else {
            let sent = crate::targets::Sent::Thread(1);
            group.send_process_signal_to(signal, sent).unwrap();
        }
        let taken_by = if alone || exits {
            open & if alone { 1 } else { 2 }
        } else {
            open
        };
        let ends = traced != 1 && taken_by != 0;
        assert_eq!(
            group.status(),
            ends.then_some(ExitStatus::Signaled(15)),
            "traced {traced}, open {open}, alone {alone}, the leader exits {exits}"
        );
    }
}
/// An init whose leader has exited drops a signal by the mask that one had.
#[test]
fn an_exited_leaders_mask_decides_what_its_init_drops() {
    for blocks in [false, true] {
        let (group, mut threads) = sleepers(&[1, 2]);
        group.set_unkillable();
        if blocks {
            threads[0].1.signal_mask = signals::bit(15);
            group.settle_mask(&mut threads[0].1);
        }
        group.exit_signals(1, &mut threads[0].1);
        let signal = signals::PendingSignal::user(15, 0);
        let sent = crate::targets::Sent::Thread(1);
        group.send_process_signal_to(signal, sent).unwrap();
        let ended = blocks.then_some(ExitStatus::Signaled(15));
        assert_eq!(group.status(), ended, "the leader blocks it: {blocks}");
        assert!(blocks || group.shared_pending() == 0);
    }
}
/// A thread that exits decides what its init drops and whether a tracer has
/// its word first, as long as a signal can be sent to it by its ID.
#[test]
fn a_thread_that_exits_is_still_the_receiver() {
    let sent = crate::targets::Sent::Thread(2);
    for (tid, traced) in [(1, false), (1, true), (2, false), (2, true)] {
        let (group, mut threads) = sleepers(&[1, 2]);
        group.set_unkillable();
        let at = usize::from(tid == 2);
        threads[at].1.signal_mask = signals::bit(15);
        group.settle_mask(&mut threads[at].1);
        let sent = crate::targets::Sent::Thread(tid);
        // As it tells the mask here alone, before it publishes it.
        assert!(!group.drops_as_init(15, true, sent));
        group.exit_signals(tid, &mut threads[at].1);
        assert!(!group.drops_as_init(15, true, sent));
        if traced {
            assert!(group.trace_thread(tid).is_some());
        }
        let signal = signals::PendingSignal::user(15, 0);
        group.send_process_signal_to(signal, sent).unwrap();
        let ended = (!traced).then_some(ExitStatus::Signaled(15));
        assert_eq!(group.status(), ended, "thread {tid}, traced {traced}");
        assert_ne!(group.shared_pending(), 0);
    }
    // Once it is gone, nobody is.
    let (group, mut threads) = sleepers(&[1, 2]);
    group.exit_signals(2, &mut threads[1].1);
    group.targets.reaped(2);
    assert!(group.trace_thread(2).is_none());
    group.set_unkillable();
    assert!(group.drops_as_init(15, true, sent));
}
/// A thread that opens a signal, or takes its handler away, finds one that was
/// decided before that queued, so that no wait begins past it.
#[test]
fn a_change_waits_for_a_signal_that_is_being_sent() {
    for action in [false, true] {
        let (group, mut threads) = sleepers(&[1]);
        let (inbox, mut state) = threads.pop().unwrap();
        if action {
            let action = SignalAction {
                handler: 0x1000,
                ..SignalAction::default()
            };
            group.set_action(15, action);
        } else {
            state.signal_mask = signals::bit(15);
            group.settle_mask(&mut state);
        }
        let sending = group.sending();
        let leader = crate::targets::Sent::Leader;
        assert!(!group.fatal_at_send(&sending, 15, leader, false));
        std::thread::scope(|scope| {
            let changes = scope.spawn(|| {
                if action {
                    group.set_action(15, SignalAction::default());
                } else {
                    state.signal_mask = 0;
                    group.settle_mask(&mut state);
                }
                group.shared_pending()
            });
            std::thread::sleep(std::time::Duration::from_millis(20));
            assert!(!changes.is_finished(), "it waits for the sender");
            let signal = signals::PendingSignal::user(15, 0);
            group.queue_process_signal(signal, leader).unwrap();
            drop(sending);
            assert_eq!(changes.join().unwrap(), signals::bit(15));
        });
        assert!(inbox.tif().looks(), "an action: {action}");
    }
}
/// Processes that share their actions are sent signals one at a time, so that
/// a change of the actions by one waits for a signal to the other.
#[test]
fn a_change_of_shared_actions_waits_for_a_signal_to_either() {
    let (group, _threads) = sleepers(&[1]);
    for shares in [false, true] {
        let other = group.fork(shares);
        let sending = other.sending();
        let (done, changed) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                group.set_action(15, SignalAction::default());
                done.send(())
            });
            // Long enough for any machine where it is to come, and short where
            // it is not.
            let limit = std::time::Duration::from_millis(if shares { 20 } else { 20_000 });
            assert_eq!(changed.recv_timeout(limit).is_ok(), !shares);
            drop(sending);
        });
    }
}
/// A session's next program has the same inbox. What ended the one before is
/// not left for it, SIGKILL from outside ends it too, and a signal that came
/// between the two is taken at its first look.
#[test]
fn a_second_program_on_the_inbox_starts_without_the_firsts_end() {
    let inbox = Arc::new(SignalInbox::default());
    for (round, signal) in [15, 9, 15].into_iter().enumerate() {
        let group = Arc::new(ThreadGroup::default());
        group.set_process_inbox(Arc::clone(&inbox));
        group.register(1, Arc::clone(&inbox));
        inbox.serve(&group);
        let mut state = ThreadState {
            signal_mask: signals::bit(10),
            ..ThreadState::default()
        };
        state.take_seat(inbox.tif(), state.signal_mask);
        inbox.drain(&mut state);
        group.drain_process(&mut state);
        let taken: Vec<_> = state.pending.iter().map(|s| s.number).collect();
        assert_eq!(taken, if round == 2 { vec![15] } else { Vec::new() });
        let pending = taken.iter().fold(0, |set, &n| set | signals::bit(n));
        assert_eq!(group.shared_pending(), pending, "before signal {signal}");
        if round == 2 {
            break;
        }
        // One it blocks waits as it ends.
        inbox.send(10).unwrap();
        inbox.send(signal).unwrap();
        assert_eq!(group.status(), Some(ExitStatus::Signaled(signal)));
        group.begin_exit(1);
        group.exit_signals(1, &mut state);
        drop(group);
        if round == 1 {
            inbox.send(15).unwrap();
        }
    }
}
/// A thread that takes the leader's number in an `execve` brings its
/// namespaces along: what the old leader's exit left is not the process's.
#[test]
fn a_thread_that_becomes_the_leader_holds_its_namespaces() {
    let (group, threads) = sleepers(&[1, 2]);
    group.leave_namespaces(1);
    assert!(group.held_namespaces(1).is_none());
    assert!(group.held_namespaces(2).is_some());
    drop(group.end_exec(2, 1, Arc::clone(&threads[1].0)));
    assert!(group.held_namespaces(1).is_some());
    assert!(group.held_namespaces(2).is_none());
}
/// What a session's next program finds at its first look when `sent` came
/// from outside after the run of a program that ignored signal `ignored`
/// was over, with that process still held; and the program after it, which
/// must find nothing.
fn waits_for_the_next_program(ignored: i32, sent: &[i32]) -> Vec<i32> {
    let inbox = Arc::new(SignalInbox::default());
    let mut held = Vec::new();
    let mut found = Vec::new();
    for round in 0..3 {
        let group = Arc::new(ThreadGroup::default());
        group.set_process_inbox(Arc::clone(&inbox));
        group.register(1, Arc::clone(&inbox));
        inbox.serve(&group);
        let mut state = ThreadState::default();
        state.take_seat(inbox.tif(), state.signal_mask);
        inbox.drain(&mut state);
        group.drain_process(&mut state);
        let taken: Vec<_> = state.pending.iter().map(|s| s.number).collect();
        match round {
            0 => assert_eq!(taken, Vec::<i32>::new()),
            1 => found = taken,
            _ => assert_eq!(taken, Vec::<i32>::new(), "after {sent:?}"),
        }
        if round == 0 {
            let action = SignalAction {
                handler: 1,
                ..SignalAction::default()
            };
            group.set_action(ignored, action);
            // While it runs, a signal it ignores is dropped.
            inbox.send(ignored).unwrap();
            assert_eq!(group.shared_pending(), 0);
        }
        group.stop(ExitStatus::Exited(0));
        group.begin_exit(1);
        group.exit_signals(1, &mut state);
        // While it ends, with a thread left, SIGKILL is sent it no more.
        if round == 0 {
            inbox.send(9).unwrap();
        }
        group.unregister(1);
        held.push(group);
        if round == 0 {
            for &number in sent {
                inbox.send(number).unwrap();
            }
        }
    }
    found
}
/// A signal from outside that comes once a program's run is over waits for
/// the session's next program, though something still holds the process
/// that ended: SIGKILL, and one that program ignored, as one it did not.
/// Stops and SIGCONT take each other away as they wait.
#[test]
fn a_signal_after_a_run_is_over_waits_for_the_next_program() {
    assert_eq!(waits_for_the_next_program(10, &[15]), [15]);
    assert_eq!(waits_for_the_next_program(10, &[2]), [2]);
    assert_eq!(waits_for_the_next_program(10, &[19, 18, 19]), [19]);
    // Those three were lost: a SIGCONT is ignored unless it has a handler.
    assert_eq!(waits_for_the_next_program(10, &[18, 19, 18]), [18]);
    assert_eq!(waits_for_the_next_program(10, &[10]), [10]);
    assert_eq!(waits_for_the_next_program(10, &[9]), [9]);
}
/// A process whose run is over, still held, and the session's inbox.
fn over() -> (Arc<ThreadGroup>, Arc<SignalInbox>) {
    let inbox = Arc::new(SignalInbox::default());
    let group = Arc::new(ThreadGroup::default());
    group.set_process_inbox(Arc::clone(&inbox));
    group.register(1, Arc::clone(&inbox));
    inbox.serve(&group);
    let mut state = ThreadState::default();
    state.take_seat(inbox.tif(), state.signal_mask);
    group.stop(ExitStatus::Exited(0));
    group.begin_exit(1);
    group.exit_signals(1, &mut state);
    group.unregister(1);
    (group, inbox)
}
/// What the next program on `inbox` finds as it looks.
fn next_finds(inbox: &Arc<SignalInbox>) -> Vec<i32> {
    let group = Arc::new(ThreadGroup::default());
    group.set_process_inbox(Arc::clone(inbox));
    group.register(1, Arc::clone(inbox));
    inbox.serve(&group);
    let mut state = ThreadState::default();
    state.take_seat(inbox.tif(), state.signal_mask);
    inbox.drain(&mut state);
    group.drain_process(&mut state);
    state.pending.iter().map(|s| s.number).collect()
}
/// A signal from outside waits for a send to the process whose run is over
/// that is under way, so what that send takes out of the inbox as it ends
/// is not the later signal.
#[test]
fn a_send_under_way_does_not_take_a_later_signal_away() {
    let (group, inbox) = over();
    let sending = group.sending();
    let (done, sent) = std::sync::mpsc::channel();
    let later = Arc::clone(&inbox);
    let sender = std::thread::spawn(move || done.send(later.send(2)).unwrap());
    let short = std::time::Duration::from_millis(20);
    assert!(sent.recv_timeout(short).is_err());
    // What the send under way does last.
    inbox.clear();
    drop(sending);
    let long = std::time::Duration::from_secs(20);
    assert_eq!(sent.recv_timeout(long), Ok(Ok(())));
    sender.join().unwrap();
    assert_eq!(next_finds(&inbox), [2]);
}
/// A send that found the process whose run is over as the next program
/// began reaches that program, once, at its next look.
#[test]
fn a_send_that_meets_the_next_programs_start_reaches_it() {
    for number in [9, 15] {
        let (old, inbox) = over();
        let group = Arc::new(ThreadGroup::default());
        group.set_process_inbox(Arc::clone(&inbox));
        group.register(1, Arc::clone(&inbox));
        inbox.serve(&group);
        let mut state = ThreadState::default();
        state.take_seat(inbox.tif(), state.signal_mask);
        inbox.drain(&mut state);
        group.drain_process(&mut state);
        assert!(state.pending.is_empty());
        old.send_outside(number).unwrap();
        inbox.drain(&mut state);
        group.drain_process(&mut state);
        let taken: Vec<_> = state.pending.iter().map(|s| s.number).collect();
        assert_eq!(taken, [number]);
        state.pending.clear();
        inbox.drain(&mut state);
        group.drain_process(&mut state);
        assert!(state.pending.is_empty());
    }
}
/// A thread that took the leader's number in an `execve` is still found by the
/// one it had, until a new thread has that; one that exited is not, and no
/// other stands for it.
#[test]
fn a_thread_whose_number_changed_is_the_leader() {
    use crate::targets::Sent::Thread;
    let (group, mut threads) = sleepers(&[1, 2, 3]);
    let receives = |tid, inbox: &Arc<SignalInbox>| {
        let tif = group.targets.receiver(Thread(tid));
        tif.is_some_and(|tif| Arc::ptr_eq(&tif, inbox.tif()))
    };
    group.exit_signals(3, &mut threads[2].1);
    assert!(receives(3, &threads[2].0));
    group.targets.reaped(3);
    assert!(group.targets.receiver(Thread(3)).is_none());
    // Its parent's signal, which the leader blocks and thread 2 does not, does
    // not end an init for it.
    group.set_unkillable();
    assert!(group.drops_as_init(15, true, Thread(3)));
    drop(group.end_exec(2, 1, Arc::clone(&threads[1].0)));
    assert!(receives(1, &threads[1].0) && receives(2, &threads[1].0));
    let new = Arc::new(SignalInbox::default());
    group.register(2, Arc::clone(&new));
    assert!(receives(1, &threads[1].0) && receives(2, &new));
}
/// A thread's own signal ends the process though another thread has begun a
/// stop; one it handles counts as pending in a killable wait after it.
#[test]
fn a_threads_own_signal_counts_at_once() {
    let (group, mut threads) = sleepers(&[1, 2]);
    let (inbox, state) = &mut threads[0];
    inbox.blocked_flag().store(false, Ordering::SeqCst);
    assert!(group.job_stop());
    group.send_own((1, inbox), state, 13);
    assert_eq!(group.status(), Some(ExitStatus::Signaled(13)));

    let (group, mut threads) = sleepers(&[1]);
    let (inbox, state) = &mut threads[0];
    let action = SignalAction {
        handler: 0x1000,
        ..SignalAction::default()
    };
    group.set_action(13, action);
    inbox.blocked_flag().store(false, Ordering::SeqCst);
    group.send_own((1, inbox), state, 13);
    let _sleeps = group.sleep_killable(inbox, 1);
    let signal = signals::PendingSignal::user(15, 0);
    group.send_process_signal(signal).unwrap();
    assert_eq!(group.status(), None);
    assert_eq!(group.shared_pending(), signals::bit(15));
}
/// A signal a thread raises itself is decided as any other: SIGPIPE ends the
/// process at once, unless it is blocked, ignored, or an init's.
#[test]
fn a_threads_own_sigpipe_is_decided_as_it_is_raised() {
    let ignored = SignalAction {
        handler: 1,
        ..SignalAction::default()
    };
    for (blocked, ignores, init) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let (group, mut threads) = sleepers(&[1]);
        let (inbox, state) = &mut threads[0];
        inbox.blocked_flag().store(false, Ordering::SeqCst);
        if blocked {
            state.signal_mask = signals::bit(13);
            group.settle_mask(state);
        }
        if ignores {
            group.set_action(13, ignored);
        }
        if init {
            group.set_unkillable();
        }
        group.send_own((1, inbox), state, 13);
        let ends = !blocked && !ignores && !init;
        assert_eq!(group.status(), ends.then_some(ExitStatus::Signaled(13)));
        assert_eq!(!state.pending.is_empty(), blocked || ends);
    }
}
/// A timer's signal, for the process or for one thread, ends the process as
/// it is sent, as any other: not one that has a handler then, though the
/// handler goes while it waits.
#[test]
fn a_timers_fatal_signal_ends_its_process_as_it_is_sent() {
    let handled = SignalAction {
        handler: 0x1000,
        ..SignalAction::default()
    };
    for thread in [None, Some(crate::processes::TaskRef::test(1, 1))] {
        for handles in [false, true] {
            let (group, _threads) = sleepers(&[1]);
            if handles {
                group.set_action(12, handled);
            }
            let timer = crate::timers::PosixTimer {
                signal: Some(12),
                thread,
                deadline: Some(10),
                ..crate::timers::PosixTimer::default()
            };
            group.timers.lock().unwrap().create(timer).unwrap();
            group.expire_due(9);
            assert_eq!(group.status(), None);
            group.expire_due(10);
            let ended = (!handles).then_some(ExitStatus::Signaled(12));
            assert_eq!(group.status(), ended, "{thread:?}");
            group.set_action(12, SignalAction::default());
            assert_eq!(group.status(), ended, "{thread:?}, its handler gone");
        }
    }
    // ITIMER_REAL's.
    for handles in [false, true] {
        let (group, _threads) = sleepers(&[1]);
        if handles {
            group.set_action(14, handled);
        }
        group.set_timer(signals::RealTimer {
            deadline: Some(10),
            interval: 0,
        });
        group.expire_due(10);
        let ended = (!handles).then_some(ExitStatus::Signaled(14));
        assert_eq!(group.status(), ended);
        group.set_action(14, SignalAction::default());
        assert_eq!(group.status(), ended, "its handler gone");
    }
}

/// A timer's signal that the leader blocks waits, and ends the process as
/// it is sent if another thread leaves it open.
#[test]
fn a_timers_signal_ends_its_process_if_any_thread_leaves_it_open() {
    for open in [false, true] {
        let (group, threads) = sleepers(&[1, 2]);
        threads[0].0.tif().set_blocked(signals::bit(12));
        if !open {
            threads[1].0.tif().set_blocked(signals::bit(12));
        }
        let timer = crate::timers::PosixTimer {
            signal: Some(12),
            deadline: Some(10),
            ..crate::timers::PosixTimer::default()
        };
        group.timers.lock().unwrap().create(timer).unwrap();
        group.expire_due(10);
        assert_eq!(group.status(), open.then_some(ExitStatus::Signaled(12)));
    }
}

/// Timers that one look finds run out are each decided as if alone: a
/// handled signal that is queued first does not keep a fatal one of the
/// same look from ending the process.
#[test]
fn a_timers_fatal_signal_ends_its_process_beside_a_handled_one() {
    let (group, _threads) = sleepers(&[1]);
    group.set_action(
        14,
        SignalAction {
            handler: 0x1000,
            ..SignalAction::default()
        },
    );
    group.set_timer(signals::RealTimer {
        deadline: Some(10),
        interval: 0,
    });
    let timer = crate::timers::PosixTimer {
        signal: Some(15),
        thread: Some(crate::processes::TaskRef::test(1, 1)),
        deadline: Some(9),
        ..crate::timers::PosixTimer::default()
    };
    group.timers.lock().unwrap().create(timer).unwrap();
    group.expire_due(10);
    assert_eq!(group.status(), Some(ExitStatus::Signaled(15)));
}
/// A periodic timer's signal that still waits is not sent again, so its
/// next expiry decides nothing, though the thread blocks it no more: for a
/// thread and for the process.
#[test]
fn a_timers_signal_that_waits_is_not_decided_again() {
    for thread in [None, Some(crate::processes::TaskRef::test(1, 1))] {
        let (group, threads) = sleepers(&[1]);
        let tif = threads[0].0.tif();
        tif.set_blocked(signals::bit(12));
        let timer = crate::timers::PosixTimer {
            signal: Some(12),
            thread,
            deadline: Some(10),
            interval: 10,
            ..crate::timers::PosixTimer::default()
        };
        group.timers.lock().unwrap().create(timer).unwrap();
        group.expire_due(10);
        assert_eq!(group.status(), None, "{thread:?}");
        tif.set_blocked(0);
        group.expire_due(20);
        assert_eq!(group.status(), None, "{thread:?}, open at the next expiry");
    }
}
/// A timer's signal is one with a signal of its number that was sent
/// where it goes and that no thread has taken in yet: it decides nothing.
/// For the process that is one sent to the process; for a thread, one sent
/// to that thread.
#[test]
fn a_timers_signal_is_one_with_a_signal_not_taken_in_yet() {
    let (group, threads) = sleepers(&[1]);
    let tif = threads[0].0.tif();
    tif.set_blocked(signals::bit(14));
    group.send_process_from(14, 2, 0).unwrap();
    tif.set_blocked(0);
    group.set_timer(signals::RealTimer {
        deadline: Some(10),
        interval: 0,
    });
    group.expire_due(10);
    assert_eq!(group.status(), None, "sent to the process before");

    for waits in [true, false] {
        let (group, threads) = sleepers(&[1]);
        let tif = threads[0].0.tif();
        if waits {
            tif.set_blocked(signals::bit(12));
            threads[0].0.send_thread(12, 0).unwrap();
            tif.set_blocked(0);
        }
        let timer = crate::timers::PosixTimer {
            signal: Some(12),
            thread: Some(crate::processes::TaskRef::test(1, 1)),
            deadline: Some(10),
            ..crate::timers::PosixTimer::default()
        };
        group.timers.lock().unwrap().create(timer).unwrap();
        group.expire_due(10);
        let ended = (!waits).then_some(ExitStatus::Signaled(12));
        assert_eq!(group.status(), ended, "sent to the thread before: {waits}");
    }
}
/// What waits in the process's inbox for the leader alone is not the
/// process's: a timer's signal for the process is not one with it.
#[test]
fn a_timers_signal_is_not_one_with_the_leaders_own() {
    let (group, threads) = sleepers(&[1]);
    let tif = threads[0].0.tif();
    tif.set_blocked(signals::bit(14));
    group.inbox_of_process().send_thread(14, 0).unwrap();
    tif.set_blocked(0);
    group.set_timer(signals::RealTimer {
        deadline: Some(10),
        interval: 0,
    });
    group.expire_due(10);
    assert_eq!(group.status(), Some(ExitStatus::Signaled(14)));
}
/// Two timers for one thread that one look finds run out are each decided as
/// if alone, before either is queued: a handled signal, though its timer
/// comes first, does not keep the other's fatal one from ending the process.
/// Nor does one of the same number, which the first decides.
#[test]
fn a_threads_fatal_timer_signal_ends_its_process_beside_a_handled_one() {
    for first in [10, 15] {
        let (group, _threads) = sleepers(&[1]);
        group.set_action(
            10,
            SignalAction {
                handler: 0x1000,
                ..SignalAction::default()
            },
        );
        for (signal, deadline) in [(first, 10), (15, 9)] {
            let timer = crate::timers::PosixTimer {
                signal: Some(signal),
                thread: Some(crate::processes::TaskRef::test(1, 1)),
                deadline: Some(deadline),
                ..crate::timers::PosixTimer::default()
            };
            group.timers.lock().unwrap().create(timer).unwrap();
        }
        group.expire_due(10);
        assert_eq!(group.status(), Some(ExitStatus::Signaled(15)), "{first}");
    }
}
/// A thread's periodic timer's stop signal that runs out in one look with a
/// timer's SIGCONT is queued after the SIGCONT takes the stop signals away,
/// not purged with them: its timer still has it, and it is seen again as
/// the signal is asked for anew. (Queued before, it was purged and lost to
/// its timer.)
#[test]
fn a_threads_timer_signal_is_queued_after_what_takes_it_away() {
    {
        let (first, last) = (20, 18);
        let (group, mut threads) = sleepers(&[1]);
        for (signal, deadline, interval) in [(first, 9, 10), (last, 10, 0)] {
            let timer = crate::timers::PosixTimer {
                signal: Some(signal),
                thread: Some(crate::processes::TaskRef::test(1, 1)),
                deadline: Some(deadline),
                interval,
                ..crate::timers::PosixTimer::default()
            };
            group.timers.lock().unwrap().create(timer).unwrap();
        }
        group.expire_due(10);
        let (inbox, state) = &mut threads[0];
        inbox.drain(state);
        assert_eq!(group.own_pending(1) & signals::bit(first), 0, "{first}");
        group.unignore_timers(first, None);
        assert_ne!(group.own_pending(1) & signals::bit(first), 0, "{first}");
    }
}
/// The init of a nested PID namespace drops the SIGKILL and the SIGSTOP of a
/// timer, which no one forces.
#[test]
fn a_namespace_s_init_drops_a_timers_sigkill_and_sigstop() {
    for number in [9, 19] {
        let (group, _threads) = sleepers(&[1]);
        group.set_unkillable();
        let timer = crate::timers::PosixTimer {
            signal: Some(number),
            deadline: Some(10),
            ..crate::timers::PosixTimer::default()
        };
        group.timers.lock().unwrap().create(timer).unwrap();
        group.expire_due(10);
        assert_eq!((group.status(), group.shared_pending()), (None, 0));
        assert!(!group.is_stopped());
    }
}

/// A signal from outside that comes before the program runs is kept for its
/// first thread, SIGKILL too.
#[test]
fn a_signal_before_the_first_thread_is_not_lost() {
    let inbox = Arc::new(SignalInbox::default());
    let kernel = Kernel::new(Arc::new(paludarium_host::testing::RecordingHost::new()))
        .with_signal_inbox(Arc::clone(&inbox));
    inbox.send(15).unwrap();
    assert_eq!(kernel.group.status(), None);
    assert_eq!(kernel.group.shared_pending(), signals::bit(15));
    inbox.send(9).unwrap();
    assert_eq!(kernel.group.status(), None);
    assert_eq!(
        kernel.group.shared_pending(),
        signals::bit(15) | signals::bit(9)
    );
}

/// A caller of the priority-inheritance futexes whose PID namespace numbers
/// each task by its own ID, where tasks 10 to 19 live, 10 to 17 in the
/// caller's address space.
/// A caller of real-time priority `rank` (0: none, above 99: deadline).
fn pi_caller(task: u32, rank: u32) -> crate::futex::PiCaller<'static> {
    crate::futex::PiCaller {
        task,
        number: task,
        prio: match rank {
            0 => 120,
            1..=99 => 99 - rank.cast_signed(),
            _ => -1,
        },
        deadline: 0,
        number_of: &|task| task,
        task_of: &|number| (10..20).contains(&number).then_some((number, number < 18)),
    }
}
fn pi_word(mem: &AddressSpace) -> u32 {
    let mut word = [0; 4];
    mem.read(GuestAddr(DATA), &mut word).unwrap();
    u32::from_le_bytes(word)
}
fn pi_set(mem: &AddressSpace, value: u32) {
    mem.write(GuestAddr(DATA), &value.to_le_bytes()).unwrap();
}
fn pi_waiter(locked: Result<crate::futex::PiLocked, Errno>) -> Arc<crate::futex::Waiter> {
    match locked {
        Ok(crate::futex::PiLocked::Wait(waiter)) => waiter,
        _ => panic!("the caller does not wait"),
    }
}
const PI_WAITERS: u32 = 0x8000_0000;
const PI_DIED: u32 = 0x4000_0000;

#[test]
fn a_pi_lock_is_handed_to_its_waiters_by_rank_then_arrival() {
    let futexes = crate::futex::Futexes::default();
    let mem = memory();
    pi_set(&mem, 10);
    let lock = |task, rank| futexes.lock_pi(&mem, DATA, true, &pi_caller(task, rank), false);
    let low = pi_waiter(lock(11, 0));
    assert_eq!(pi_word(&mem), 10 | PI_WAITERS);
    let high = pi_waiter(lock(12, 5));
    let next = pi_waiter(lock(13, 5));
    let unlock = |task| futexes.unlock_pi(&mem, DATA, true, &pi_caller(task, 0));
    // The owner the kernel knows is 10: a word naming another is refused.
    pi_set(&mem, 13 | PI_WAITERS);
    assert_eq!(unlock(13), Err(Errno::EINVAL));
    pi_set(&mem, 10 | PI_WAITERS);
    assert_eq!(unlock(11), Err(Errno(1)));
    for (owner, heir, waiter) in [(10, 12, &high), (12, 13, &next), (13, 11, &low)] {
        assert_eq!(unlock(owner), Ok(0));
        assert_eq!(pi_word(&mem), heir | PI_WAITERS);
        assert_eq!(waiter.state.load(Ordering::SeqCst), 1);
    }
    // The last owner finds none waiting, and the word becomes 0.
    assert_eq!(unlock(11), Ok(0));
    assert_eq!(pi_word(&mem), 0);
    assert_eq!(unlock(11), Err(Errno(1)));
}

#[test]
fn a_pi_lock_takes_a_free_word_and_refuses_what_linux_master_does() {
    let futexes = crate::futex::Futexes::default();
    let mem = memory();
    let lock =
        |private, task, trylock| futexes.lock_pi(&mem, DATA, private, &pi_caller(task, 0), trylock);
    let taken = |result| matches!(result, Ok(crate::futex::PiLocked::Taken));
    // A word without an ID is free: FUTEX_OWNER_DIED stays, FUTEX_WAITERS goes.
    for (before, after) in [(0, 10), (PI_DIED, PI_DIED | 10), (PI_WAITERS, 10)] {
        pi_set(&mem, before);
        assert!(taken(lock(true, 10, false)));
        assert_eq!(pi_word(&mem), after);
    }
    pi_set(&mem, PI_DIED | PI_WAITERS);
    assert!(taken(lock(true, 10, true)));
    assert_eq!(pi_word(&mem), PI_DIED | 10);
    assert!(matches!(lock(true, 10, false), Err(Errno(35))));
    // No live task has the ID: FUTEX_WAITERS is set all the same.
    pi_set(&mem, 25);
    assert!(matches!(lock(true, 10, false), Err(Errno(3))));
    assert_eq!(pi_word(&mem), 25 | PI_WAITERS);
    // An owner in another address space: refused for the caller's own word.
    pi_set(&mem, 18);
    assert!(matches!(lock(true, 10, false), Err(Errno(1))));
    assert_eq!(pi_word(&mem), 18 | PI_WAITERS);
    let shared = pi_waiter(lock(false, 10, false));
    futexes.finish(&shared, 2);
    // A trylock of a held lock marks it and does not wait.
    pi_set(&mem, 11);
    assert!(matches!(lock(true, 10, true), Err(Errno::EAGAIN)));
    assert_eq!(pi_word(&mem), 11 | PI_WAITERS);
    // With a waiter, the word must name the owner it waits for.
    let waiter = pi_waiter(lock(true, 12, false));
    pi_set(&mem, 13 | PI_WAITERS);
    assert!(matches!(lock(true, 10, false), Err(Errno::EINVAL)));
    pi_set(&mem, PI_DIED | PI_WAITERS);
    futexes.finish(&pi_waiter(lock(true, 10, false)), 2);
    // The other waits meet the lock's waiter first.
    assert_eq!(
        futexes.wake(&mem, DATA, true, 1, u32::MAX),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        futexes.requeue(
            &mem,
            (DATA, true, false),
            (DATA + 8, true, false),
            0,
            1,
            None
        ),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        futexes.requeue(
            &mem,
            (DATA, true, false),
            (DATA + 8, true, false),
            0,
            0,
            None
        ),
        Ok(0)
    );
    futexes.finish(&waiter, 2);
    // A waiter of the other waits first: the lock refuses to wait behind it.
    pi_set(&mem, 11);
    let plain = futexes
        .register(&mem, DATA, true, 11, u32::MAX, 120)
        .unwrap();
    assert!(matches!(lock(true, 10, false), Err(Errno::EINVAL)));
    assert_eq!(
        futexes.unlock_pi(&mem, DATA, true, &pi_caller(11, 0)),
        Err(Errno::EINVAL)
    );
    assert_eq!(futexes.wake(&mem, DATA, true, 1, u32::MAX), Ok(1));
    assert_eq!(plain.state.load(Ordering::SeqCst), 1);
}

#[test]
fn an_ended_owner_hands_its_pi_lock_to_the_first_waiter_as_owner_died() {
    let futexes = crate::futex::Futexes::default();
    let mem = memory();
    pi_set(&mem, 10);
    let lock = |task| futexes.lock_pi(&mem, DATA, true, &pi_caller(task, 0), false);
    let heir = pi_waiter(lock(11));
    let next = pi_waiter(lock(12));
    // Another task's end, or one that owns nothing, changes nothing.
    futexes.release_pi(11);
    futexes.release_pi(13);
    assert_eq!(heir.state.load(Ordering::SeqCst), 0);
    futexes.release_pi(10);
    assert_eq!(heir.state.load(Ordering::SeqCst), 1);
    assert!(heir.orphaned());
    assert_eq!(next.state.load(Ordering::SeqCst), 0);
    // Until it claims the word, it stays first: a word the robust list
    // marked waits behind it, one with the ended owner's ID is refused, and
    // a second end hands nothing on.
    pi_set(&mem, PI_WAITERS | PI_DIED);
    let third = pi_waiter(lock(13));
    pi_set(&mem, 10 | PI_WAITERS);
    assert_eq!(lock(14).err(), Some(Errno::EINVAL));
    futexes.release_pi(10);
    assert_eq!(next.state.load(Ordering::SeqCst), 0);
    // The heir makes the word its own, whatever it held, and leaves the
    // queue even when it cannot.
    pi_set(&mem, PI_WAITERS | PI_DIED);
    assert_eq!(futexes.claim_pi(&mem, DATA, 11, &heir), Ok(()));
    assert_eq!(pi_word(&mem), 11 | PI_WAITERS | PI_DIED);
    pi_set(&mem, 10 | PI_WAITERS);
    assert_eq!(futexes.claim_pi(&mem, DATA, 11, &heir), Ok(()));
    assert_eq!(pi_word(&mem), 11 | PI_WAITERS | PI_DIED);
    assert_eq!(
        futexes.claim_pi(&mem, 0x7000_0000, 11, &heir),
        Err(Errno::EFAULT)
    );
    // It is the owner the others wait for, and its unlock hands it on.
    let unlock = |task| futexes.unlock_pi(&mem, DATA, true, &pi_caller(task, 0));
    assert_eq!(unlock(11), Ok(0));
    assert_eq!(pi_word(&mem), 12 | PI_WAITERS);
    assert_eq!(next.state.load(Ordering::SeqCst), 1);
    assert!(!next.orphaned());
    assert_eq!(unlock(12), Ok(0));
    assert_eq!(third.state.load(Ordering::SeqCst), 1);
    // With none left waiting, an owner's end leaves the word as it is.
    futexes.release_pi(13);
    assert_eq!(pi_word(&mem), 13 | PI_WAITERS);
}

/// `FUTEX_UNLOCK_PI` with `FUTEX_ROBUST_UNLOCK` (Linux master's
/// `futex_unlock_pi`): the pending operation is cleared once the unlock is
/// done, 4 bytes of it with `FUTEX_ROBUST_LIST32`; an unlock that fails
/// clears nothing, and one whose pending operation cannot be cleared is
/// `EFAULT`, unlocked all the same.
#[test]
fn a_robust_unlock_pi_clears_the_pending_operation_after_the_unlock() {
    let mut k = kernel();
    let mut t = thread();
    let m = memory();
    let (word_at, pending_at) = (DATA + 0x200, DATA + 0x300);
    let tid = t.tid;
    let futex = |k: &mut Kernel, t: &mut Thread, op: u64, held: u32, pending: u64| {
        set_word(&m, word_at, held);
        m.write_u64(GuestAddr(pending_at), u64::MAX).unwrap();
        k.thread_syscall(t, &m, 202, [word_at, op, 0, 0, pending, 0]);
        let pending = m.read_u64(GuestAddr(pending_at)).unwrap();
        (t.cpu.gpr[reg::RAX], word(&m, word_at), pending)
    };
    let efault = Errno::EFAULT.to_syscall_return();
    assert_eq!(
        futex(&mut k, &mut t, 7 | 512 | 128, tid, pending_at),
        (0, 0, 0)
    );
    assert_eq!(
        futex(&mut k, &mut t, 7 | 512 | 1024 | 128, tid, pending_at),
        (0, 0, 0xffff_ffff_0000_0000)
    );
    assert_eq!(
        futex(&mut k, &mut t, 7 | 512 | 128, tid + 1, pending_at),
        (Errno(1).to_syscall_return(), tid + 1, u64::MAX)
    );
    let head = 0x7000_0000 - 16;
    k.group.set_robust_list(t.tid, head);
    let other = futex(&mut k, &mut t, 7 | 512 | 128, tid, 0x7000_0008);
    assert_eq!((other.0, other.1), (efault, 0));
    assert_eq!(k.group.robust_list(t.tid), Some(head));
    let own = futex(&mut k, &mut t, 7 | 512 | 128, tid, 0x7000_0000);
    assert_eq!((own.0, own.1), (efault, 0));
    assert_eq!(k.group.robust_list(t.tid), Some(0));
}

/// `FUTEX_CMP_REQUEUE_PI` gives a free lock to the first
/// `FUTEX_WAIT_REQUEUE_PI` waiter, which wakes owning it, and moves the
/// rest, as many as asked, to wait for the lock, which an unlock then
/// hands to them in turn; a held lock gets one waiter moved even when none
/// is asked for.
#[test]
fn a_requeue_pi_gives_a_free_lock_to_the_first_and_moves_the_others() {
    let futexes = crate::futex::Futexes::default();
    let mem = memory();
    let word = |index: u64| DATA + 4 * index;
    let set = |index, value: u32| {
        mem.write(GuestAddr(word(index)), &value.to_le_bytes())
            .unwrap()
    };
    let value = |index: u64| {
        let mut bytes = [0; 4];
        mem.read(GuestAddr(word(index)), &mut bytes).unwrap();
        u32::from_le_bytes(bytes)
    };
    let caller = |task| crate::futex::PiCaller {
        task,
        number: task,
        prio: 120,
        deadline: 0,
        number_of: &|task| task,
        task_of: &|number| (10..6000).contains(&number).then_some((number, true)),
    };
    let wait = |task| {
        futexes
            .register_requeue_pi(&mem, word(0), true, 5, word(1), (task, 120, 0))
            .unwrap()
    };
    let requeue =
        |count| futexes.requeue_pi(&mem, (word(0), word(1)), true, 1, count, 5, &caller(10));
    let state = |waiter: &Arc<crate::futex::Waiter>| waiter.state.load(Ordering::SeqCst);
    set(0, 5);
    set(1, 0);
    let (first, second, third) = (wait(20), wait(21), wait(22));
    assert_eq!(requeue(1), Ok(2));
    assert_eq!(value(1), 20 | PI_WAITERS);
    assert_eq!((state(&first), first.requeued()), (1, false));
    assert_eq!((state(&second), second.requeued()), (0, true));
    assert_eq!((state(&third), third.requeued()), (0, false));
    // The unlock hands the lock on to the moved waiter.
    assert_eq!(futexes.unlock_pi(&mem, word(1), true, &caller(20)), Ok(0));
    assert_eq!((state(&second), value(1)), (1, 21 | PI_WAITERS));
    // A held lock: one waiter is moved for no count, and the word gets
    // FUTEX_WAITERS.
    set(1, 30);
    assert_eq!(requeue(0), Ok(1));
    assert_eq!(
        (state(&third), third.requeued(), value(1)),
        (0, true, 30 | PI_WAITERS)
    );
    futexes.finish(&third, 2);
    // A free word with nothing more to move is left without FUTEX_WAITERS.
    set(1, 0);
    let fourth = wait(23);
    assert_eq!(requeue(0), Ok(1));
    assert_eq!((state(&fourth), value(1)), (1, 23));
    assert_eq!(requeue(0), Ok(0), "none waits");
}

/// `FUTEX_CMP_REQUEUE_PI` refuses its arguments, other waits and a waiter
/// that would wait for itself as Linux does, and a wake or a requeue that
/// meets a `FUTEX_WAIT_REQUEUE_PI` waiter is `EINVAL`.
#[test]
fn a_requeue_pi_refuses_what_linux_refuses() {
    let futexes = crate::futex::Futexes::default();
    let mem = memory();
    let word = |index: u64| DATA + 4 * index;
    let set = |index, value: u32| {
        mem.write(GuestAddr(word(index)), &value.to_le_bytes())
            .unwrap()
    };
    let caller = |task| crate::futex::PiCaller {
        task,
        number: task,
        prio: 120,
        deadline: 0,
        number_of: &|task| task,
        task_of: &|number| (10..6000).contains(&number).then_some((number, true)),
    };
    let requeue_to = |to: u64, wake, count, compare| {
        futexes.requeue_pi(
            &mem,
            (word(0), word(to)),
            true,
            wake,
            count,
            compare,
            &caller(10),
        )
    };
    let requeue = |count| requeue_to(1, 1, count, 5);
    let einval = Err(Errno::EINVAL);
    set(0, 5);
    set(1, 0);
    assert_eq!(requeue_to(1, 2, 1, 5), einval, "wake not 1");
    assert_eq!(requeue_to(1, 0, 1, 5), einval, "wake not 1");
    assert_eq!(requeue_to(1, 1, -1, 5), einval, "below 0");
    assert_eq!(requeue_to(0, 1, 1, 5), einval, "the same word");
    assert_eq!(requeue_to(1, 1, 1, 6), Err(Errno::EAGAIN));
    // A plain waiter, and one for another lock.
    let plain = futexes
        .register(&mem, word(0), true, 5, u32::MAX, 120)
        .unwrap();
    assert_eq!(requeue(1), einval);
    futexes.finish(&plain, 2);
    let other = futexes
        .register_requeue_pi(&mem, word(0), true, 5, word(2), (20, 120, 0))
        .unwrap();
    assert_eq!(requeue(1), einval);
    // A wake or a requeue that meets it.
    assert_eq!(futexes.wake(&mem, word(0), true, 1, u32::MAX), einval);
    assert_eq!(
        futexes.requeue(
            &mem,
            (word(0), true, false),
            (word(3), true, false),
            1,
            1,
            None
        ),
        einval
    );
    assert_eq!(other.state.load(Ordering::SeqCst), 0);
    futexes.finish(&other, 2);
    // Its own word, and a later waiter that owns the lock: EDEADLK, with
    // those moved before it left moved.
    let wait = |task| {
        futexes
            .register_requeue_pi(&mem, word(0), true, 5, word(1), (task, 120, 0))
            .unwrap()
    };
    set(1, 20);
    let own = wait(20);
    assert_eq!(requeue(1), Err(Errno(35)));
    futexes.finish(&own, 2);
    set(1, 21);
    let (first, owner) = (wait(20), wait(21));
    assert_eq!(requeue(5), Err(Errno(35)));
    assert!(first.requeued());
    assert!(!owner.requeued());
    for waiter in [&first, &owner] {
        futexes.finish(waiter, 2);
    }
}

/// `FUTEX_WAIT_REQUEUE_PI` reads its timeout first, refuses the same word
/// twice and a word that changed, and ends at its absolute timeout;
/// `FUTEX_CLOCK_REALTIME` goes with the wait and not with the requeue.
#[test]
fn a_wait_requeue_pi_checks_its_words_and_ends_at_its_timeout() {
    let mut k = kernel();
    let mut t = thread();
    let m = memory();
    let (cond, lock, time) = (DATA + 0x200, DATA + 0x204, DATA + 0x300);
    set_word(&m, cond, 5);
    set_word(&m, lock, 0);
    let mut futex = |op: u64, uaddr2: u64, value: u64, timeout: u64| {
        k.thread_syscall(&mut t, &m, 202, [cond, op, value, timeout, uaddr2, 0]);
        t.cpu.gpr[reg::RAX]
    };
    m.write_u64(GuestAddr(time), 0).unwrap();
    m.write_u64(GuestAddr(time + 8), 1_000_000_000).unwrap();
    assert_eq!(
        futex(11 | 128, lock, 5, time),
        Errno::EINVAL.to_syscall_return(),
        "timespec"
    );
    assert_eq!(
        futex(11 | 128, lock, 5, 8),
        Errno::EFAULT.to_syscall_return(),
        "timespec"
    );
    m.write_u64(GuestAddr(time + 8), 0).unwrap();
    assert_eq!(
        futex(11 | 128, cond, 5, time),
        Errno::EINVAL.to_syscall_return(),
        "same"
    );
    assert_eq!(
        futex(11 | 128, lock, 6, time),
        Errno::EAGAIN.to_syscall_return()
    );
    let timedout = Errno(110).to_syscall_return();
    assert_eq!(futex(11 | 128, lock, 5, time), timedout);
    assert_eq!(futex(11 | 128 | 256, lock, 5, time), timedout);
    assert_eq!(
        futex(12 | 128 | 256, lock, 1, 1),
        Errno::ENOSYS.to_syscall_return()
    );
    // The requeue compares the word with val3, 0 here.
    assert_eq!(
        futex(12 | 128, lock, 1, 1),
        Errno::EAGAIN.to_syscall_return()
    );
    assert_eq!(word(&m, lock), 0);
}

/// A PI lock whose wait would close a cycle of owners that wait for each
/// other is `EDEADLK`, as Linux's chain walk finds it; so is one that
/// follows more than `max_lock_depth` (1024) owners that wait.
#[test]
fn a_pi_lock_that_would_wait_for_itself_is_edeadlk() {
    let futexes = crate::futex::Futexes::default();
    let mem = memory();
    mem.map_shared(
        Some(GuestAddr(DATA + 4096)),
        4096,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    let word = |index: u64| DATA + 4 * index;
    let set = |index, value: u32| {
        mem.write(GuestAddr(word(index)), &value.to_le_bytes())
            .unwrap()
    };
    let caller = |task| crate::futex::PiCaller {
        task,
        number: task,
        prio: 120,
        deadline: 0,
        number_of: &|task| task,
        task_of: &|number| (10..6000).contains(&number).then_some((number, true)),
    };
    let lock = |index, task| futexes.lock_pi(&mem, word(index), true, &caller(task), false);
    let trylock = |index, task| futexes.lock_pi(&mem, word(index), true, &caller(task), true);
    let value = |index: u64| {
        let mut bytes = [0; 4];
        mem.read(GuestAddr(word(index)), &mut bytes).unwrap();
        u32::from_le_bytes(bytes)
    };
    let edeadlk = |result: Result<crate::futex::PiLocked, Errno>| matches!(result, Err(Errno(35)));
    // 10 owns word 0 and waits for word 1, which 11 owns: 11 is refused
    // word 0, and so is 12 for word 1 when 11 waits for word 2, 12's.
    set(0, 10);
    set(1, 11);
    set(2, 12);
    let ten = pi_waiter(lock(1, 10));
    assert!(edeadlk(lock(0, 11)));
    assert_eq!(pi_word(&mem), 10 | PI_WAITERS);
    let eleven = pi_waiter(lock(2, 11));
    assert!(edeadlk(lock(0, 12)));
    // Another waits as usual, and so do they once 10 no longer waits.
    let thirteen = pi_waiter(lock(0, 13));
    futexes.finish(&ten, 2);
    let twelve = pi_waiter(lock(0, 12));
    for waiter in [&eleven, &thirteen, &twelve] {
        futexes.finish(waiter, 2);
    }
    // The owner of a lock that others wait for, which a word of
    // FUTEX_OWNER_DIED and no ID lets anyone wait for, has it at once, the
    // word left; a trylock puts its ID back in the word.
    set(3, 14);
    let waiting = pi_waiter(lock(3, 15));
    set(3, PI_DIED | PI_WAITERS);
    assert!(matches!(lock(3, 14), Ok(crate::futex::PiLocked::Taken)));
    assert_eq!(value(3), PI_DIED | PI_WAITERS);
    assert!(matches!(trylock(3, 14), Err(Errno::EAGAIN)));
    assert_eq!(value(3), 14 | PI_DIED | PI_WAITERS);
    let attached = pi_waiter(lock(3, 16));
    futexes.finish(&waiting, 2);
    futexes.finish(&attached, 2);
    // A chain of 1024 owners that wait is followed; one more is refused.
    let owners = 1026;
    for index in 0..owners {
        set(index, 100 + index as u32);
    }
    for index in 1..owners - 1 {
        drop(pi_waiter(lock(index - 1, 100 + index as u32)));
    }
    assert!(!edeadlk(lock(owners - 2, 5000)));
    drop(pi_waiter(lock(owners - 2, 100 + owners as u32 - 1)));
    assert!(edeadlk(lock(owners - 1, 5001)));
}

/// A caller of priority `prio` as Linux numbers them.
fn pi_prio_caller(task: u32, prio: i32) -> crate::futex::PiCaller<'static> {
    crate::futex::PiCaller {
        prio,
        ..pi_caller(task, 0)
    }
}

/// An owner is lent its first waiter's priority, which that waiter's own
/// waiters raise in turn (Linux's `rt_mutex_setprio` along the chain); a
/// waiter whose priority changes takes its new place behind those already
/// there with it (`rt_mutex_adjust_pi`).
#[test]
fn a_pi_owner_is_lent_its_first_waiters_priority_along_the_chain() {
    let futexes = crate::futex::Futexes::default();
    let mem = memory();
    let at = |index: u64| DATA + 8 * index;
    let set = |index, value: u32| {
        mem.write(GuestAddr(at(index)), &value.to_le_bytes())
            .unwrap()
    };
    let lock = |index, task, prio| {
        futexes.lock_pi(&mem, at(index), true, &pi_prio_caller(task, prio), false)
    };
    set(0, 10);
    assert_eq!(futexes.lent(10), None);
    let eleven = pi_waiter(lock(0, 11, 120));
    assert_eq!(futexes.lent(10), Some(120));
    let twelve = pi_waiter(lock(0, 12, 94));
    assert_eq!(futexes.lent(10), Some(94));
    let thirteen = pi_waiter(lock(0, 13, 94));
    // 11 becomes real-time 30 (69): first, and lends that.
    futexes.retune(11, 69, None, false);
    assert_eq!(futexes.lent(10), Some(69));
    // 12 goes to 69 and back to 94: it now waits behind 13.
    futexes.retune(11, 120, None, false);
    futexes.retune(12, 69, None, false);
    futexes.retune(12, 94, None, false);
    assert_eq!(futexes.lent(10), Some(94));
    let unlock = |index, task| futexes.unlock_pi(&mem, at(index), true, &pi_caller(task, 0));
    assert_eq!(unlock(0, 10), Ok(0));
    assert_eq!(thirteen.state.load(Ordering::SeqCst), 1);
    assert_eq!(twelve.state.load(Ordering::SeqCst), 0);
    // Along a chain: 14 holds word 1, which 13, the new owner of word 0,
    // waits for; 14 is lent what 13 is, through 13.
    set(1, 14);
    let waits = pi_waiter(lock(1, 13, 120));
    assert_eq!(futexes.lent(13), Some(94));
    assert_eq!(futexes.lent(14), Some(94));
    // 12 gives up: 13 is lent 11's, and so is 14.
    futexes.finish(&twelve, 2);
    assert_eq!(futexes.lent(13), Some(120));
    assert_eq!(futexes.lent(14), Some(120));
    // A deadline waiter (-1) comes before every real-time one.
    let deadline = pi_waiter(lock(0, 15, -1));
    assert_eq!(futexes.lent(14), Some(-1));
    for waiter in [&eleven, &waits, &deadline] {
        futexes.finish(waiter, 2);
    }
    assert_eq!(futexes.lent(13), None);
    assert_eq!(futexes.lent(14), None);
}

/// Deadline waiters take the lock and lend in the order of their absolute
/// deadlines, the earlier first, and of the same deadline the one there
/// first, as Linux's `rt_waiter_node_less`; a new deadline moves a waiter
/// behind those with the same one (`rt_mutex_adjust_pi`).
#[test]
fn deadline_waiters_go_in_the_order_of_their_deadlines() {
    let futexes = crate::futex::Futexes::default();
    let mem = memory();
    let at = |index: u64| DATA + 8 * index;
    for index in 0..2 {
        mem.write(GuestAddr(at(index)), &10u32.to_le_bytes())
            .unwrap();
    }
    let lock = |index, task, deadline| {
        let caller = crate::futex::PiCaller {
            deadline,
            ..pi_caller(task, 100)
        };
        futexes.lock_pi(&mem, at(index), true, &caller, false)
    };
    // Word 0: 11 (deadline 300) came before 12 (200); 13 (200) after both.
    let eleven = pi_waiter(lock(0, 11, 300));
    let twelve = pi_waiter(lock(0, 12, 200));
    let thirteen = pi_waiter(lock(0, 13, 200));
    // Word 1, of the same owner: 14 with the earliest deadline lends.
    let fourteen = pi_waiter(lock(1, 14, 100));
    assert_eq!(futexes.lent(10), Some(-1));
    // 12 gets a new deadline equal to 13's: it goes behind 13.
    futexes.retune(12, -1, Some(250), false);
    futexes.retune(12, -1, Some(200), false);
    // The same parameters again (no new deadline) leave 13 where it is.
    futexes.retune(13, -1, None, false);
    let unlock = |index, task| futexes.unlock_pi(&mem, at(index), true, &pi_caller(task, 0));
    assert_eq!(unlock(0, 10), Ok(0));
    assert_eq!(thirteen.state.load(Ordering::SeqCst), 1);
    for waiter in [&eleven, &twelve] {
        assert_eq!(waiter.state.load(Ordering::SeqCst), 0);
    }
    // 13 owns word 0 now: 12 (200) is first, before 11 (300).
    assert_eq!(unlock(0, 13), Ok(0));
    assert_eq!(twelve.state.load(Ordering::SeqCst), 1);
    assert_eq!(eleven.state.load(Ordering::SeqCst), 0);
    for waiter in [&eleven, &fourteen] {
        futexes.finish(waiter, 2);
    }
}

/// Of the first waiters of an owner's locks that wait with the same
/// priority, the one first longest lends: one that becomes first as the
/// waiter before it goes comes after the firsts of the other locks, as in
/// Linux's tree of an owner's waiters.
#[test]
fn of_equal_first_waiters_the_one_first_longest_lends() {
    let futexes = crate::futex::Futexes::default();
    let mem = memory();
    let at = |index: u64| DATA + 8 * index;
    for index in 0..2 {
        mem.write(GuestAddr(at(index)), &10u32.to_le_bytes())
            .unwrap();
    }
    let lock = |index, task, prio| {
        futexes.lock_pi(&mem, at(index), true, &pi_prio_caller(task, prio), false)
    };
    // 11 is first of word 0, 12 behind it; 13 is first of word 1. None is
    // real-time, so all wait as equals.
    let eleven = pi_waiter(lock(0, 11, 125));
    let twelve = pi_waiter(lock(0, 12, 120));
    let thirteen = pi_waiter(lock(1, 13, 125));
    assert_eq!(futexes.lent(10), Some(125));
    // 12 came before 13 but becomes first only now: 13 lends.
    futexes.finish(&eleven, 2);
    assert_eq!(futexes.lent(10), Some(125));
    futexes.finish(&thirteen, 2);
    assert_eq!(futexes.lent(10), Some(120));
    futexes.finish(&twelve, 2);
    assert_eq!(futexes.lent(10), None);
}

/// A nice change of an owner that is not real-time takes back a raise that
/// is not real-time either, until what it is lent changes (Linux's
/// `set_user_nice` and `rt_mutex_adjust_prio`); a real-time raise stays.
#[test]
fn a_nice_change_takes_back_a_raise_that_is_not_real_time() {
    let futexes = crate::futex::Futexes::default();
    let mem = memory();
    pi_set(&mem, 10);
    let lock = |task, prio| futexes.lock_pi(&mem, DATA, true, &pi_prio_caller(task, prio), false);
    let first = pi_waiter(lock(11, 110));
    assert_eq!(futexes.lent(10), Some(110));
    futexes.retune(10, 125, None, true);
    assert_eq!(futexes.lent(10), None);
    // Another waiter behind the first changes nothing; the first going does.
    let second = pi_waiter(lock(12, 115));
    assert_eq!(futexes.lent(10), None);
    futexes.finish(&first, 2);
    assert_eq!(futexes.lent(10), Some(115));
    // A real-time raise stays.
    let real_time = pi_waiter(lock(13, 90));
    futexes.retune(10, 126, None, true);
    assert_eq!(futexes.lent(10), Some(90));
    // A change that is not a nice change keeps what is lent.
    futexes.finish(&real_time, 2);
    futexes.retune(10, 130, None, false);
    assert_eq!(futexes.lent(10), Some(115));
    futexes.finish(&second, 2);
}

/// `kernel.max_lock_depth` sets how many owners that wait a waiter follows:
/// 0 or less refuses every wait behind an owner that waits.
#[test]
fn max_lock_depth_sets_how_far_a_pi_wait_follows_owners() {
    let futexes = crate::futex::Futexes::default();
    let mem = memory();
    let at = |index: u64| DATA + 8 * index;
    let set = |index, value: u32| {
        mem.write(GuestAddr(at(index)), &value.to_le_bytes())
            .unwrap()
    };
    let lock = |index, task| futexes.lock_pi(&mem, at(index), true, &pi_caller(task, 0), false);
    let edeadlk = |result: Result<crate::futex::PiLocked, Errno>| matches!(result, Err(Errno(35)));
    set(0, 10);
    set(1, 11);
    let ten = pi_waiter(lock(1, 10));
    for (most, refused) in [(0, true), (-5, true), (1, false)] {
        futexes.max_lock_depth.store(most, Ordering::SeqCst);
        match lock(0, 12) {
            Ok(crate::futex::PiLocked::Wait(waiter)) => {
                assert!(!refused, "{most}");
                futexes.finish(&waiter, 2);
            }
            result => assert_eq!(edeadlk(result), refused, "{most}"),
        }
    }
    // Behind an owner that does not wait, there is nothing to follow.
    futexes.max_lock_depth.store(0, Ordering::SeqCst);
    let behind = pi_waiter(lock(1, 13));
    futexes.finish(&behind, 2);
    futexes.finish(&ten, 2);
}
