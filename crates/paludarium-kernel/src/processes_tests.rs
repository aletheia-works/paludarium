#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use paludarium_mmu::{MappingKind, Prot};
use paludarium_types::{Errno, GuestAddr, PAGE_SIZE};
const DATA: u64 = 0x600000;
#[path = "ptrace_replay_tests.rs"]
mod ptrace_replay;
#[path = "replay_tests.rs"]
mod replay;
mod fd {
    use super::*;
    #[test]
    fn pipe_pointer_fault() {
        let (mut k, mut t, m) = setup();
        m.write(GuestAddr(DATA), b"/dev/null\0").unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 0x80000, 0, 0, 0, 0]);
        assert!(fd < 1024);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 0, [fd, DATA + 64, 8, 0, 0, 0]),
            0
        );
        assert!(k.files.for_exec().unwrap().descriptor(fd).is_err());
        assert_eq!(
            syscall(&mut k, &mut t, &m, 293, [1, 0, 0, 0, 0, 0]),
            Errno::EFAULT.to_syscall_return()
        );
    }
    #[test]
    fn pipe_invalid_flags() {
        let (mut k, mut t, m) = setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 293, [DATA, 1, 0, 0, 0, 0]),
            Errno::EINVAL.to_syscall_return()
        );
    }
    #[test]
    fn pipe_cloexec() {
        let (mut k, mut t, m) = setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 293, [DATA, 0x80000, 0, 0, 0, 0]),
            0
        );
        let fd = m.read_u64(GuestAddr(DATA)).unwrap() as u32;
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [fd as u64, 1, 0, 0, 0, 0]),
            1
        );
        assert!(k.files.for_exec().unwrap().descriptor(fd as u64).is_err());
        m.write(GuestAddr(DATA + 64), &1i32.to_le_bytes()).unwrap();
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                16,
                [fd as u64, 0x5421, DATA + 64, 0, 0, 0]
            ),
            0
        );
        assert_eq!(
            k.files.descriptor(fd as u64).unwrap().file.flags() & 0x800,
            0x800
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 16, [fd as u64, 0x5421, 1, 0, 0, 0]),
            Errno::EFAULT.to_syscall_return()
        );
    }
    #[test]
    fn vector_table_fault() {
        let (mut k, mut t, m) = setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 20, [1, 1, 1, 0, 0, 0]),
            Errno::EFAULT.to_syscall_return()
        );
    }
    #[test]
    fn vector_count_and_total_limit() {
        let (mut k, mut t, m) = setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 20, [1, DATA, 1025, 0, 0, 0]),
            Errno::EINVAL.to_syscall_return()
        );
        // A negative length is EINVAL, as import_iovec has it; a large one
        // is only cut to MAX_RW_COUNT.
        m.write_u64(GuestAddr(DATA), DATA).unwrap();
        m.write_u64(GuestAddr(DATA + 8), 1 << 63).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 20, [1, DATA, 1, 0, 0, 0]),
            Errno::EINVAL.to_syscall_return()
        );
        m.write_u64(GuestAddr(DATA + 8), 0x8000_0000).unwrap();
        assert_ne!(
            syscall(&mut k, &mut t, &m, 20, [1, DATA, 1, 0, 0, 0]),
            Errno::EINVAL.to_syscall_return()
        );
    }
    #[test]
    fn vector_payload_fault() {
        let (mut k, mut t, m) = setup();
        m.write_u64(GuestAddr(DATA), 1).unwrap();
        m.write_u64(GuestAddr(DATA + 8), 1).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 20, [1, DATA, 1, 0, 0, 0]),
            Errno::EFAULT.to_syscall_return()
        );
    }
    #[test]
    fn vector_concatenation() {
        let (mut k, mut t, m) = setup();
        m.write(GuestAddr(DATA + 64), b"abc").unwrap();
        for (offset, base, len) in [(0, DATA + 64, 1), (16, DATA + 65, 2)] {
            m.write_u64(GuestAddr(DATA + offset), base).unwrap();
            m.write_u64(GuestAddr(DATA + offset + 8), len).unwrap();
        }
        assert_eq!(syscall(&mut k, &mut t, &m, 20, [1, DATA, 2, 0, 0, 0]), 3);
    }
}
fn setup() -> (Kernel, Thread, AddressSpace) {
    let kernel = Kernel::new(Arc::new(paludarium_host::testing::RecordingHost::new()));
    // The test's thread runs the first process, as a worker's would.
    kernel.enter_thread(1);
    let thread = Thread::new(
        1,
        CpuState::new(GuestAddr(0x400000), GuestAddr(DATA + PAGE_SIZE)),
    );
    let mem = AddressSpace::new();
    mem.map_shared(
        Some(GuestAddr(DATA)),
        PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    (kernel, thread, mem)
}
fn syscall(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, n: u64, a: [u64; 6]) -> u64 {
    t.cpu.gpr[reg::RAX] = n;
    t.cpu.gpr[reg::RDI] = a[0];
    t.cpu.gpr[reg::RSI] = a[1];
    t.cpu.gpr[reg::RDX] = a[2];
    t.cpu.gpr[reg::R10] = a[3];
    t.cpu.gpr[reg::R8] = a[4];
    t.cpu.gpr[reg::R9] = a[5];
    k.handle(t, m, ExitReason::Syscall { rip: t.cpu.rip });
    t.cpu.gpr[reg::RAX]
}
/// Calls `replace`, a system call that maps at `at` in place of what is
/// there, up to 2,000 times, while another thread keeps mapping and
/// unmapping a page without an address, which takes `at` whenever it is
/// free. The first result that is not `at`, if any.
fn replaced_while_another_thread_maps(
    k: &mut Kernel,
    t: &mut Thread,
    m: &AddressSpace,
    at: u64,
    mut replace: impl FnMut(&mut Kernel, &mut Thread, &AddressSpace) -> u64,
) -> Option<u64> {
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok(other) =
                    m.map_shared(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
                {
                    let _ = m.unmap_shared(other, PAGE_SIZE);
                }
            }
        });
        let failed = (0..2_000).map(|_| replace(k, t, m)).find(|&got| got != at);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        failed
    })
}
/// The page `mmap` without an address takes first.
fn first_free_page(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> u64 {
    syscall(k, t, m, 9, [0, PAGE_SIZE, 3, 0x22, u64::MAX, 0])
}
#[test]
fn map_fixed_replaces_a_mapping_whatever_other_threads_map() {
    let (mut k, mut t, m) = setup();
    let at = first_free_page(&mut k, &mut t, &m);
    // Linux replaces the mapping under its mmap_lock: no other thread's
    // `mmap` takes the range between the unmap and the map (EEXIST).
    let failed = replaced_while_another_thread_maps(&mut k, &mut t, &m, at, |k, t, m| {
        syscall(k, t, m, 9, [at, PAGE_SIZE, 3, 0x32, u64::MAX, 0])
    });
    assert_eq!(failed, None);
}
fn fork(
    k: &mut Kernel,
    t: &mut Thread,
    m: &AddressSpace,
) -> (Box<Kernel>, Thread, Arc<AddressSpace>) {
    let pid = syscall(k, t, m, 57, [0; 6]);
    let (mut child, thread) = k.take_child().unwrap();
    assert_eq!(pid, u64::from(thread.tid));
    let memory = child.take_spawn_memory().unwrap();
    (child, thread, memory)
}
/// The signals that the next program on `k`'s inbox finds, which it takes.
fn waiting(k: &Kernel) -> Vec<i32> {
    let group = ThreadGroup::default();
    group.set_process_inbox(Arc::clone(&k.inbox));
    group.register(1, Arc::clone(&k.inbox));
    let mut state = ThreadState::default();
    state.take_seat(k.inbox.tif(), state.signal_mask);
    k.inbox.drain(&mut state);
    group.drain_process(&mut state);
    let mut found: Vec<_> = state.pending.iter().map(|s| s.number).collect();
    found.sort_unstable();
    found
}
/// While a process that the first one made still has a thread, the run goes
/// on: a signal from outside is sent the first process as while it ran,
/// though it has ended. Once no thread is left it waits for the next program.
#[test]
fn a_signal_from_outside_waits_only_once_the_whole_run_is_over() {
    let (mut k, mut t, m) = setup();
    // The first program ignores signal 10.
    let mut action = [0; 32];
    action[0] = 1;
    m.write(GuestAddr(DATA), &action).unwrap();
    assert_eq!(syscall(&mut k, &mut t, &m, 13, [10, DATA, 0, 8, 0, 0]), 0);
    let (mut child, mut thread, memory) = fork(&mut k, &mut t, &m);
    k.group.stop(ExitStatus::Exited(0));
    finish(&mut k, &mut t, &m, ExitStatus::Exited(0));
    assert_eq!(k.group.active_threads(), 0);
    for number in [9, 10, 18] {
        k.group.send_outside(number).unwrap();
    }
    assert_eq!(waiting(&k), []);
    finish(&mut child, &mut thread, &memory, ExitStatus::Signaled(9));
    for number in [9, 10, 18] {
        k.group.send_outside(number).unwrap();
    }
    assert_eq!(waiting(&k), [9, 10, 18]);
}
/// A run whose last thread ended by `exit` alone is over as any other.
#[test]
fn a_signal_from_outside_waits_after_a_last_thread_that_exits() {
    let (mut k, mut t, m) = setup();
    finish(&mut k, &mut t, &m, ExitStatus::Exited(0));
    assert_eq!(k.group.status(), None);
    k.group.send_outside(9).unwrap();
    assert_eq!(waiting(&k), [9]);
}
fn finish(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, status: ExitStatus) {
    k.finish_thread(t, m);
    k.complete_process(status);
}
mod process {
    use super::*;
    #[test]
    fn a_fork_with_no_room_for_a_pinned_page_leaves_nothing_behind() {
        let mut k = Kernel::new(Arc::new(paludarium_host::testing::RecordingHost::new()));
        k.enter_thread(1);
        let mut t = Thread::new(
            1,
            CpuState::new(GuestAddr(0x400000), GuestAddr(DATA + PAGE_SIZE)),
        );
        let meter = Arc::new(paludarium_mmu::MemoryMeter::new(PAGE_SIZE));
        let m = AddressSpace::new().with_memory_meter(Arc::clone(&meter));
        let at = GuestAddr(DATA);
        m.map_shared(
            Some(at),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        m.write(at, b"p").unwrap();
        let pinned = m.pin(at, 1).unwrap();
        let tasks = k.processes.task_counts();
        // fork, vfork without CLONE_VM, and a clone with new namespaces,
        // whose copy (`copy_namespaces`) comes after the memory's.
        for (number, flags) in [(57, 0), (56, 0x4011), (56, 0x7c02_0011)] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, number, [flags, 0, 0, 0, 0, 0]),
                Errno::ENOMEM.to_syscall_return()
            );
            assert!(k.take_child().is_none());
            assert!(k.vfork_wait.is_none());
            assert_eq!(k.processes.task_counts(), tasks);
            assert_eq!(meter.used(), PAGE_SIZE);
            // The parent's page is still the pinned one.
            m.write(at, b"q").unwrap();
            let mut buf = [0u8; 1];
            pinned.read(0, &mut buf);
            assert_eq!(&buf, b"q");
        }
        drop(pinned);
        let (_child, ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(ct.tid, tasks.1 + 1);
        let mut buf = [0u8; 1];
        cm.read(at, &mut buf).unwrap();
        assert_eq!(&buf, b"q");
    }
    /// Whichever of two processes that share their memory (`CLONE_VM`) writes
    /// what does not fit the limit, and whichever runs first after that, both
    /// end; one with a copy goes on. Linux 7.4 was measured to do so.
    #[test]
    fn a_page_that_does_not_fit_ends_every_process_that_shares_the_memory() {
        let killed = Next::Exit(ExitStatus::Signaled(9));
        for child_runs_first in [false, true] {
            let mut k = Kernel::new(Arc::new(paludarium_host::testing::RecordingHost::new()));
            k.enter_thread(1);
            let mut t = Thread::new(
                1,
                CpuState::new(GuestAddr(0x400000), GuestAddr(DATA + PAGE_SIZE)),
            );
            let meter = Arc::new(paludarium_mmu::MemoryMeter::new(PAGE_SIZE));
            let m = AddressSpace::new().with_memory_meter(meter);
            m.map_shared(
                Some(GuestAddr(DATA)),
                2 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
            m.write(GuestAddr(DATA), b"p").unwrap();
            let (mut copy, mut copy_thread, copy_memory) = fork(&mut k, &mut t, &m);
            syscall(&mut k, &mut t, &m, 56, [0x100 | 17, 0, 0, 0, 0, 0]);
            let (mut sharer, mut sharer_thread) = k.take_child().unwrap();
            assert!(sharer.take_spawn_memory().is_none());
            assert_eq!(sharer.checkpoint(&mut sharer_thread, &m), Next::Resume);

            assert!(m.write(GuestAddr(DATA + PAGE_SIZE), b"q").is_err());
            if child_runs_first {
                assert_eq!(sharer.checkpoint(&mut sharer_thread, &m), killed);
                assert_eq!(k.checkpoint(&mut t, &m), killed);
            } else {
                assert_eq!(k.checkpoint(&mut t, &m), killed);
                assert_eq!(sharer.checkpoint(&mut sharer_thread, &m), killed);
            }
            assert_eq!(
                copy.checkpoint(&mut copy_thread, &copy_memory),
                Next::Resume
            );
        }
    }
    /// A process made in the memory as the others end does too.
    #[test]
    fn a_child_made_in_memory_that_ran_out_ends_as_it_starts() {
        let killed = Next::Exit(ExitStatus::Signaled(9));
        let (mut k, mut t, m) = setup();
        let vm = [0x100 | 17, 0, 0, 0, 0, 0];
        syscall(&mut k, &mut t, &m, 56, vm);
        let (mut sharer, mut sharer_thread) = k.take_child().unwrap();
        assert_eq!(sharer.checkpoint(&mut sharer_thread, &m), Next::Resume);
        m.set_out_of_memory();
        assert_eq!(k.checkpoint(&mut t, &m), killed);
        // It was in the call as the signal came.
        for (register, value) in [(reg::RAX, 56), (reg::RDI, vm[0]), (reg::RSI, 0)] {
            sharer_thread.cpu.gpr[register] = value;
        }
        let reason = ExitReason::Syscall {
            rip: GuestAddr(0x400000),
        };
        assert_eq!(sharer.handle(&mut sharer_thread, &m, reason), killed);
        let (mut child, mut child_thread) = sharer.take_child().unwrap();
        // The first to end told every other: each that ends after it tells
        // nobody again.
        assert!(sharer.group.killed() && !child.group.killed());
        assert_eq!(child.checkpoint(&mut child_thread, &m), killed);
    }
    /// Processes that share their memory have one dumpable value: each reads
    /// what any of them set, by `PR_SET_DUMPABLE` or by a change of its IDs,
    /// and whoever asks about one of them is told the same. One that has
    /// ended has the value still, with what the other sets after it.
    #[test]
    fn processes_that_share_their_memory_have_one_dumpable_value() {
        let (mut k, mut t, m) = setup();
        let get = [3, 0, 0, 0, 0, 0];
        let set = |to| [4, to, 0, 0, 0, 0];
        syscall(&mut k, &mut t, &m, 56, [0x100 | 17, 0, 0, 0, 0, 0]);
        let (mut sharer, mut sharer_thread) = k.take_child().unwrap();
        let seen = |k: &Kernel, pid: u32| k.processes.view(pid).unwrap().dumpable as i32;
        let other = sharer_thread.tid;
        let both = |k: &Kernel| [seen(k, 1), seen(k, other)];
        assert_eq!(syscall(&mut k, &mut t, &m, 157, get), 1);
        assert_eq!(both(&k), [1, 1]);

        assert_eq!(syscall(&mut sharer, &mut sharer_thread, &m, 157, set(0)), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, get), 0);
        assert_eq!(both(&k), [0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, set(1)), 0);
        assert_eq!(syscall(&mut sharer, &mut sharer_thread, &m, 157, get), 1);
        assert_eq!(both(&k), [1, 1]);

        // A change of IDs, and the parent-death signal that it takes is the
        // thread's own.
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [1, 10, 0, 0, 0, 0]), 0);
        let user = [1000, 1000, 1000, 0, 0, 0];
        assert_eq!(syscall(&mut sharer, &mut sharer_thread, &m, 117, user), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, get), 0);
        assert_eq!(both(&k), [0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [2, DATA, 0, 0, 0, 0]), 0);
        let mut signal = [0; 4];
        m.read(GuestAddr(DATA), &mut signal).unwrap();
        assert_eq!(i32::from_le_bytes(signal), 10);

        // The one that ended, before it is waited for.
        finish(&mut sharer, &mut sharer_thread, &m, ExitStatus::Exited(0));
        assert_eq!(both(&k), [0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, set(1)), 0);
        assert_eq!(both(&k), [1, 1]);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, set(0)), 0);
        assert_eq!(both(&k), [0, 0]);
    }
    /// A process is seen with its maker's value from when it is there to be
    /// asked about, whatever it has shown of itself by then.
    #[test]
    fn a_new_process_is_seen_with_its_makers_value_before_it_shows_its_memory() {
        let seen = |k: &Kernel, pid: u32| k.processes.view(pid).unwrap().dumpable as i32;
        for shares in [false, true] {
            let (mut k, mut t, m) = setup();
            assert_eq!(syscall(&mut k, &mut t, &m, 157, [4, 0, 0, 0, 0, 0]), 0);
            let flags = if shares { 0x100 | 17 } else { 17 };
            syscall(&mut k, &mut t, &m, 56, [flags, 0, 0, 0, 0, 0]);
            let (child, thread) = k.take_child().unwrap();
            // As it was before it published its memory.
            let mut public = child.group.public(thread.tid).unwrap();
            public.memory = None;
            child.group.publish(thread.tid, public);
            assert_eq!(seen(&k, thread.tid), 0, "shares {shares}");
        }
    }
    /// A copy of the memory (`fork`) and a new program have values of their
    /// own.
    #[test]
    fn a_copy_of_the_memory_and_a_new_program_have_values_of_their_own() {
        let (mut k, mut t, m) = exec_setup();
        let get = [3, 0, 0, 0, 0, 0];
        let set = |to| [4, to, 0, 0, 0, 0];
        let seen = |k: &Kernel, pid: u32| k.processes.view(pid).unwrap().dumpable as i32;
        // The copy starts with the value.
        assert_eq!(syscall(&mut k, &mut t, &m, 157, set(0)), 0);
        let (mut copy, mut copy_thread, copy_memory) = fork(&mut k, &mut t, &m);
        let in_copy = |k: &mut Kernel, t: &mut Thread, a| syscall(k, t, &copy_memory, 157, a);
        assert_eq!(in_copy(&mut copy, &mut copy_thread, get), 0);
        assert_eq!(in_copy(&mut copy, &mut copy_thread, set(1)), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, get), 0);
        assert_eq!([seen(&k, 1), seen(&k, copy_thread.tid)], [0, 1]);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, set(1)), 0);
        assert_eq!(in_copy(&mut copy, &mut copy_thread, set(0)), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, get), 1);
        assert_eq!([seen(&k, 1), seen(&k, copy_thread.tid)], [1, 0]);
        // A change of IDs in the copy is the copy's.
        let (mut other, mut other_thread, other_memory) = fork(&mut k, &mut t, &m);
        let user = [1000, 1000, 1000, 0, 0, 0];
        let changed = syscall(&mut other, &mut other_thread, &other_memory, 117, user);
        assert_eq!(changed, 0);
        assert_eq!([seen(&k, 1), seen(&k, other_thread.tid)], [1, 0]);

        // A process in the memory that runs a program leaves it: the program
        // is dumpable, and those in the memory it left keep their value.
        assert_eq!(syscall(&mut k, &mut t, &m, 157, set(0)), 0);
        syscall(&mut k, &mut t, &m, 58, [0; 6]);
        let (mut child, mut child_thread) = k.take_child().unwrap();
        assert_eq!(seen(&k, child_thread.tid), 0);
        let exec = [DATA, 0, 0, 0, 0, 0];
        assert_eq!(syscall(&mut child, &mut child_thread, &m, 59, exec), 0);
        let own = child.take_exec_memory().unwrap();
        assert_eq!(syscall(&mut child, &mut child_thread, &own, 157, get), 1);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, get), 0);
        assert_eq!([seen(&k, 1), seen(&k, child_thread.tid)], [0, 1]);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, set(1)), 0);
        assert_eq!(syscall(&mut child, &mut child_thread, &own, 157, set(0)), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, get), 1);
        assert_eq!([seen(&k, 1), seen(&k, child_thread.tid)], [1, 0]);
    }
    /// A `vfork` child that runs another program shares its parent's memory
    /// no more from when the parent goes on.
    #[test]
    fn a_parent_whose_memory_ran_out_leaves_a_child_that_ran_execve() {
        let (mut k, mut t, m) = exec_setup();
        syscall(&mut k, &mut t, &m, 58, [0; 6]);
        let (mut child, mut child_thread) = k.take_child().unwrap();
        assert_eq!(child.checkpoint(&mut child_thread, &m), Next::Resume);
        let exec = [DATA, 0, 0, 0, 0, 0];
        assert_eq!(syscall(&mut child, &mut child_thread, &m, 59, exec), 0);
        // Its parent goes on before the child looks at anything again.
        m.set_out_of_memory();
        assert_eq!(
            k.checkpoint(&mut t, &m),
            Next::Exit(ExitStatus::Signaled(9))
        );
        let own = child.take_exec_memory().unwrap();
        assert_eq!(child.checkpoint(&mut child_thread, &own), Next::Resume);
    }
    #[test]
    fn sleep_on_another_process_cpu_clock() {
        let host = Arc::new(paludarium_host::testing::RecordingHost::new());
        let mut k = Kernel::new(Arc::clone(&host) as Arc<dyn paludarium_host::Host>);
        let mut t = Thread::new(
            1,
            CpuState::new(GuestAddr(0x400000), GuestAddr(DATA + PAGE_SIZE)),
        );
        let m = AddressSpace::new();
        m.map_shared(
            Some(GuestAddr(DATA)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let clock = u64::from(((!(ct.tid as i32)) << 3 | 2) as u32);
        let timespec = |seconds: u64, nanos: u64| {
            m.write_u64(GuestAddr(DATA), seconds).unwrap();
            m.write_u64(GuestAddr(DATA + 8), nanos).unwrap();
        };
        // A time the child's clock has reached: at once.
        timespec(0, 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 230, [clock, 1, DATA, 0, 0, 0]),
            0
        );
        // A relative sleep waits for the child's time; a signal ends it with
        // the time left, the child having used none.
        timespec(5, 0);
        host.interrupt_next_wait();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 230, [clock, 0, DATA, DATA + 16, 0, 0]),
            Errno(4).to_syscall_return()
        );
        assert_eq!(m.read_u64(GuestAddr(DATA + 16)).unwrap(), 5);
        assert!(matches!(
            t.state.restart_block,
            Some(crate::signals::RestartBlock::Sleep {
                clock: crate::signals::SleepClock::Process(task),
                ..
            }) if task == k.processes.task_ref(ct.tid)
        ));
        // The child accounted its CPU time only while the sleep lasted.
        assert!(!c.group.cpu_timers_armed());
        // Once reaped, the child is no task: the sleep restarted after a
        // stop finds none, and a new one is refused.
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::from(ct.tid), 0, 0, 0, 0, 0]),
            u64::from(ct.tid)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 219, [0; 6]),
            Errno::EINVAL.to_syscall_return()
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 230, [clock, 1, DATA, 0, 0, 0]),
            Errno::EINVAL.to_syscall_return()
        );
    }
    /// A wait for a child, `waitid`'s (`WEXITED`) too, ends as the interval
    /// timer expires.
    #[test]
    fn a_timer_ends_a_wait_for_a_child() {
        use paludarium_host::ClockId;
        for (n, a) in [(61, [u64::MAX, 0, 0, 0, 0, 0]), (247, [0, 0, 0, 4, 0, 0])] {
            let host = Arc::new(paludarium_host::testing::RecordingHost::new());
            let mut k = Kernel::new(Arc::clone(&host) as Arc<dyn paludarium_host::Host>);
            let mut t = Thread::new(
                1,
                CpuState::new(GuestAddr(0x400000), GuestAddr(DATA + PAGE_SIZE)),
            );
            let m = AddressSpace::new();
            let _child = fork(&mut k, &mut t, &m);
            let now = paludarium_host::Host::clock(&*host, ClockId::Monotonic).unwrap();
            let deadline = now + 25_000_000;
            k.group.set_timer(signals::RealTimer {
                deadline: Some(deadline),
                interval: 0,
            });
            t.cpu.gpr[reg::RAX] = n;
            for (register, value) in [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8, reg::R9]
                .into_iter()
                .zip(a)
            {
                t.cpu.gpr[register] = value;
            }
            let rip = t.cpu.rip;
            let next = k.handle(&mut t, &m, ExitReason::Syscall { rip });
            assert_eq!(next, Next::Exit(ExitStatus::Signaled(14)));
            let now = paludarium_host::Host::clock(&*host, ClockId::Monotonic).unwrap();
            assert!((deadline..deadline + 10_000_000).contains(&now));
        }
    }
    #[test]
    fn timer_on_another_process_cpu_clock() {
        use paludarium_host::ClockId;
        let host = Arc::new(paludarium_host::testing::RecordingHost::new());
        host.set_clock(ClockId::Monotonic, 1_000_000_000);
        let mut k = Kernel::new(Arc::clone(&host) as Arc<dyn paludarium_host::Host>);
        let mut t = Thread::new(
            1,
            CpuState::new(GuestAddr(0x400000), GuestAddr(DATA + PAGE_SIZE)),
        );
        let m = AddressSpace::new();
        m.map_shared(
            Some(GuestAddr(DATA)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let clock = u64::from(((!(ct.tid as i32)) << 3 | 2) as u32);
        // SIGUSR1, blocked so that it stays pending, SIGEV_SIGNAL, and 1 ms
        // of the child's time.
        t.state.signal_mask = 1 << 9;
        m.write_u64(GuestAddr(DATA + 0x40), 7).unwrap();
        m.write_u64(GuestAddr(DATA + 0x48), 10).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 222, [clock, DATA + 0x40, DATA, 0, 0, 0]),
            0
        );
        let id = m.read_u64(GuestAddr(DATA)).unwrap() & 0xffff_ffff;
        for (i, word) in [0, 0, 0, 1_000_000].into_iter().enumerate() {
            m.write_u64(GuestAddr(DATA + 0x80 + 8 * i as u64), word)
                .unwrap();
        }
        assert!(!c.group.cpu_timers_armed());
        assert_eq!(
            syscall(&mut k, &mut t, &m, 223, [id, 0, DATA + 0x80, 0, 0, 0]),
            0
        );
        // Now the child accounts its CPU time, and its checkpoint expires
        // the timer: the parent has SIGUSR1 pending.
        assert!(c.group.cpu_timers_armed());
        // The child's CPU time (here its wall time) counts from its first
        // account.
        c.checkpoint(&mut ct, &cm);
        host.set_clock(ClockId::Monotonic, 1_002_000_000);
        c.checkpoint(&mut ct, &cm);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 127, [DATA + 0x100, 8, 0, 0, 0, 0]),
            0
        );
        assert_eq!(m.read_u64(GuestAddr(DATA + 0x100)).unwrap(), 1 << 9);
        // A one-shot timer is done: the child stops accounting for it.
        c.checkpoint(&mut ct, &cm);
        assert!(!c.group.cpu_timers_armed());
        // Once the child is reaped, the timer cannot be set (ESRCH).
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::from(ct.tid), 0, 0, 0, 0, 0]),
            u64::from(ct.tid)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 223, [id, 0, DATA + 0x80, 0, 0, 0]),
            Errno(3).to_syscall_return()
        );
    }
    #[test]
    fn yama_lets_in_descendants_and_those_named() {
        let (mut k, mut t, m) = setup();
        let eperm = Errno::EPERM.to_syscall_return();
        const PR_SET_PTRACER: u64 = 0x5961_6d61;
        // Not root, so CAP_SYS_PTRACE lets no one in; still dumpable.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [4, 1, 0, 0, 0, 0]), 0);
        let parent = syscall(&mut k, &mut t, &m, 39, [0; 6]);
        let event = syscall(&mut k, &mut t, &m, 290, [0; 6]);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let (mut g, mut gt, gm) = fork(&mut c, &mut ct, &cm);
        let (mut s, mut st, sm) = fork(&mut k, &mut t, &m);
        let getfd = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, pid: u64| {
            let pidfd = syscall(k, t, m, 434, [pid, 0, 0, 0, 0, 0]);
            let copy = syscall(k, t, m, 438, [pidfd, event, 0, 0, 0, 0]);
            syscall(k, t, m, 3, [pidfd, 0, 0, 0, 0, 0]);
            if copy == eperm { eperm } else { 0 }
        };
        // A parent reaches its descendants; they do not reach it.
        let child = u64::from(ct.tid);
        assert_eq!(getfd(&mut k, &mut t, &m, child), 0);
        assert_eq!(getfd(&mut k, &mut t, &m, u64::from(gt.tid)), 0);
        assert_eq!(getfd(&mut c, &mut ct, &cm, parent), eperm);
        assert_eq!(getfd(&mut g, &mut gt, &gm, parent), eperm);
        // The child named, and its descendants, but not its sibling.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 157, [PR_SET_PTRACER, child, 0, 0, 0, 0]),
            0
        );
        assert_eq!(getfd(&mut c, &mut ct, &cm, parent), 0);
        assert_eq!(getfd(&mut g, &mut gt, &gm, parent), 0);
        assert_eq!(getfd(&mut s, &mut st, &sm, parent), eperm);
        assert_eq!(getfd(&mut s, &mut st, &sm, child), eperm);
        // Any process, then none again.
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                157,
                [PR_SET_PTRACER, u64::MAX, 0, 0, 0, 0]
            ),
            0
        );
        assert_eq!(getfd(&mut s, &mut st, &sm, parent), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 157, [PR_SET_PTRACER, 0, 0, 0, 0, 0]),
            0
        );
        assert_eq!(getfd(&mut c, &mut ct, &cm, parent), eperm);
    }
    #[test]
    fn unique_pid_tid() {
        let (mut k, mut t, m) = setup();
        let (_, a, _) = fork(&mut k, &mut t, &m);
        let (_, b, _) = fork(&mut k, &mut t, &m);
        assert_ne!(a.tid, b.tid);
        let id = syscall(&mut k, &mut t, &m, 56, [0x10900, 0, 0, 0, 0, 0]);
        assert_ne!(id, u64::from(a.tid));
        assert_ne!(id, u64::from(b.tid));
    }
    #[test]
    fn sessions_follow_setsid_and_bound_setpgid() {
        let (mut k, mut t, m) = setup();
        let eperm = Errno::EPERM.to_syscall_return();
        // The first process's group and session are outside the emulator.
        assert_eq!(syscall(&mut k, &mut t, &m, 124, [0; 6]), 0); // getsid
        assert_eq!(syscall(&mut k, &mut t, &m, 111, [0; 6]), 0); // getpgrp
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let child = u64::from(ct.tid);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 124, [0; 6]), 0);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 112, [0; 6]), child);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 111, [0; 6]), child);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 124, [child, 0, 0, 0, 0, 0]),
            child
        );
        // A session leader stays in its group, and a group of another
        // session cannot be joined.
        assert_eq!(syscall(&mut c, &mut ct, &cm, 109, [0; 6]), eperm);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 109, [child, 1, 0, 0, 0, 0]),
            eperm
        );
        let (_, gt, _) = fork(&mut c, &mut ct, &cm);
        let member = u64::from(gt.tid);
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 124, [member, 0, 0, 0, 0, 0]),
            child
        );
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 109, [member, 1, 0, 0, 0, 0]),
            eperm
        );
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 109, [member, member, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 109, [member, child, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 124, [99, 0, 0, 0, 0, 0]),
            Errno(3).to_syscall_return()
        );
    }
    #[test]
    fn nice_values_are_per_thread_and_inherited() {
        let (mut k, mut t, m) = setup();
        let get = |k: &mut Kernel, t: &mut Thread, which: u64, who: u64| {
            syscall(k, t, &m, 140, [which, who, 0, 0, 0, 0])
        };
        assert_eq!(get(&mut k, &mut t, 0, 0), 20);
        // The guest is root, so it may also lower its nice value.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 141, [0, 0, (-5i64) as u64, 0, 0, 0]),
            0
        );
        assert_eq!(get(&mut k, &mut t, 0, 0), 25);
        let tid = syscall(&mut k, &mut t, &m, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut thread_kernel, mut thread) = k.take_child().unwrap();
        assert_eq!(get(&mut k, &mut t, 0, tid), 25);
        assert_eq!(syscall(&mut k, &mut t, &m, 141, [0, tid, 7, 0, 0, 0]), 0);
        assert_eq!(
            (get(&mut k, &mut t, 0, tid), get(&mut k, &mut t, 0, 0)),
            (13, 25)
        );
        assert_eq!(get(&mut k, &mut t, 2, 0), 25); // PRIO_USER: the highest
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 140, [0; 6]), 25);
        // The thread's own value goes with it.
        thread_kernel.finish_thread(&mut thread, &m);
        assert_eq!(get(&mut k, &mut t, 0, tid), Errno(3).to_syscall_return());
        assert_eq!(syscall(&mut k, &mut t, &m, 141, [0, 0, 100, 0, 0, 0]), 0);
        assert_eq!(get(&mut k, &mut t, 0, 0), 1); // cut to 19
        assert_eq!(get(&mut k, &mut t, 3, 0), Errno::EINVAL.to_syscall_return());
    }
    #[test]
    fn parent_death_signals_are_each_threads_and_come_as_the_making_thread_exits() {
        let (mut k, mut t, m) = setup();
        // A thread of the parent makes the child.
        syscall(&mut k, &mut t, &m, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut maker, mut mt) = k.take_child().unwrap();
        let (mut c, mut ct, cm) = fork(&mut maker, &mut mt, &m);
        let death = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace| {
            assert_eq!(syscall(k, t, m, 157, [2, DATA, 0, 0, 0, 0]), 0);
            m.read_u64(GuestAddr(DATA)).unwrap() as u32
        };
        assert_eq!(syscall(&mut c, &mut ct, &cm, 157, [1, 10, 0, 0, 0, 0]), 0);
        // Another thread of the child has none until it sets its own.
        syscall(&mut c, &mut ct, &cm, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut other, mut ot) = c.take_child().unwrap();
        assert_eq!(death(&mut other, &mut ot, &cm), 0);
        assert_eq!(
            syscall(&mut other, &mut ot, &cm, 157, [1, 12, 0, 0, 0, 0]),
            0
        );
        assert_eq!(death(&mut other, &mut ot, &cm), 12);
        assert_eq!(death(&mut c, &mut ct, &cm), 10);
        // Blocked, so that they stay pending.
        let set = (1u64 << 9) | (1 << 11);
        cm.write(GuestAddr(DATA), &set.to_le_bytes()).unwrap();
        assert_eq!(syscall(&mut c, &mut ct, &cm, 14, [0, DATA, 0, 8, 0, 0]), 0);
        // What is pending, which is then taken (`rt_sigpending`,
        // `rt_sigtimedwait` with no wait).
        let taken = |c: &mut Kernel, ct: &mut Thread| {
            assert_eq!(syscall(c, ct, &cm, 127, [DATA, 8, 0, 0, 0, 0]), 0);
            let pending = cm.read_u64(GuestAddr(DATA)).unwrap();
            cm.write(GuestAddr(DATA), &set.to_le_bytes()).unwrap();
            cm.write(GuestAddr(DATA + 0x100), &[0; 16]).unwrap();
            while syscall(c, ct, &cm, 128, [DATA, 0, DATA + 0x100, 8, 0, 0]) as i64 > 0 {}
            (1..=64)
                .filter(|n| pending >> (n - 1) & 1 != 0)
                .collect::<Vec<i32>>()
        };
        // The leader's own children are not this thread's, and the parent
        // goes on: each of the child's threads' signals comes all the same.
        maker.finish_thread(&mut mt, &m);
        assert_eq!(taken(&mut c, &mut ct), [10, 12]);
        // The child is the leader's now, whose exit sends them again.
        finish(&mut k, &mut t, &m, ExitStatus::Exited(0));
        assert_eq!(taken(&mut c, &mut ct), [10, 12]);
    }
    #[test]
    fn parent_registration() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 110, [0; 6]), 1);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::MAX, 0, 1, 0, 0, 0]),
            0
        );
    }
    /// Sets `sig`'s handler through rt_sigaction and returns the old one.
    fn handler(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        sig: u64,
        new: Option<u64>,
    ) -> u64 {
        let act = new.map_or(0, |handler| {
            m.write(GuestAddr(DATA + 64), &[0; 32]).unwrap();
            m.write_u64(GuestAddr(DATA + 64), handler).unwrap();
            DATA + 64
        });
        assert_eq!(syscall(k, t, m, 13, [sig, act, DATA + 128, 8, 0, 0]), 0);
        m.read_u64(GuestAddr(DATA + 128)).unwrap()
    }
    #[test]
    fn clone_sighand_shares_dispositions() {
        let (mut k, mut t, m) = setup();
        // CLONE_VM | CLONE_SIGHAND | SIGCHLD, without CLONE_THREAD.
        syscall(&mut k, &mut t, &m, 56, [0x900 | 17, 0, 0, 0, 0, 0]);
        let (mut c, mut ct) = k.take_child().unwrap();
        assert_ne!(c.process.pid, k.process.pid);
        assert_eq!(handler(&mut c, &mut ct, &m, 10, Some(0x1234)), 0);
        assert_eq!(handler(&mut k, &mut t, &m, 10, Some(0x5678)), 0x1234);
        assert_eq!(handler(&mut c, &mut ct, &m, 10, None), 0x5678);
        // A plain CLONE_VM child gets a copy.
        syscall(&mut k, &mut t, &m, 56, [0x100 | 17, 0, 0, 0, 0, 0]);
        let (mut d, mut dt) = k.take_child().unwrap();
        assert_eq!(handler(&mut d, &mut dt, &m, 10, Some(0x9abc)), 0x5678);
        assert_eq!(handler(&mut k, &mut t, &m, 10, None), 0x5678);
    }
    #[test]
    fn clone_ignores_the_high_flag_bits() {
        let (mut k, mut t, m) = setup();
        assert_eq!(handler(&mut k, &mut t, &m, 10, Some(0x1234)), 0);
        // Bit 33 is no clone flag, and bit 32 (CLONE_CLEAR_SIGHAND) only
        // exists for clone3.
        for flags in [1 << 33 | 17, 1 << 32 | 17] {
            let pid = syscall(&mut k, &mut t, &m, 56, [flags, 0, 0, 0, 0, 0]);
            let (mut c, mut ct) = k.take_child().unwrap();
            assert_eq!(pid, u64::from(ct.tid));
            let cm = c.take_spawn_memory().unwrap();
            assert_eq!(handler(&mut c, &mut ct, &cm, 10, None), 0x1234);
        }
        // A thread too: CLONE_VM | CLONE_SIGHAND | CLONE_THREAD.
        let tid = syscall(&mut k, &mut t, &m, 56, [1 << 40 | 0x10900, 0, 0, 0, 0, 0]);
        assert!(tid < 1 << 32, "{tid:#x}");
    }
    #[test]
    fn clone_files_shares_the_record_locks_of_the_table() {
        let (mut k, mut t, m) = setup();
        m.write(GuestAddr(DATA), b"/tmp/shared-locks\0").unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 0o102, 0o600, 0, 0, 0]);
        let lock = |kind: i16| {
            let mut raw = [0u8; 32];
            raw[0..2].copy_from_slice(&kind.to_le_bytes());
            raw[16..24].copy_from_slice(&10i64.to_le_bytes());
            raw
        };
        // CLONE_FILES | SIGCHLD: a process sharing the parent's table.
        syscall(&mut k, &mut t, &m, 56, [0x400 | 17, 0, 0, 0, 0, 0]);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        cm.write(GuestAddr(DATA + 0x100), &lock(1)).unwrap();
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 72, [fd, 6, DATA + 0x100, 0, 0, 0]),
            0
        );
        // The parent's table holds the child's lock: no conflict for it.
        m.write(GuestAddr(DATA + 0x100), &lock(1)).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [fd, 5, DATA + 0x100, 0, 0, 0]),
            0
        );
        let mut got = [0u8; 2];
        m.read(GuestAddr(DATA + 0x100), &mut got).unwrap();
        assert_eq!(i16::from_le_bytes(got), 2, "F_UNLCK");
        // A forked child has a table of its own, and sees the child's pid.
        let (mut o, mut ot, om) = fork(&mut k, &mut t, &m);
        om.write(GuestAddr(DATA + 0x100), &lock(0)).unwrap();
        assert_eq!(
            syscall(&mut o, &mut ot, &om, 72, [fd, 5, DATA + 0x100, 0, 0, 0]),
            0
        );
        let mut raw = [0u8; 32];
        om.read(GuestAddr(DATA + 0x100), &mut raw).unwrap();
        assert_eq!(i16::from_le_bytes([raw[0], raw[1]]), 1, "F_WRLCK");
        assert_eq!(u32::from_le_bytes(raw[24..28].try_into().unwrap()), ct.tid);
        // The child's exit leaves the lock to the table's other task.
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        om.write(GuestAddr(DATA + 0x100), &lock(0)).unwrap();
        assert_eq!(
            syscall(&mut o, &mut ot, &om, 72, [fd, 5, DATA + 0x100, 0, 0, 0]),
            0
        );
        om.read(GuestAddr(DATA + 0x100), &mut raw).unwrap();
        assert_eq!(i16::from_le_bytes([raw[0], raw[1]]), 1, "F_WRLCK");
        // The parent's last exit lets it go.
        finish(&mut k, &mut t, &m, ExitStatus::Exited(0));
        om.write(GuestAddr(DATA + 0x100), &lock(0)).unwrap();
        assert_eq!(
            syscall(&mut o, &mut ot, &om, 72, [fd, 5, DATA + 0x100, 0, 0, 0]),
            0
        );
        om.read(GuestAddr(DATA + 0x100), &mut raw).unwrap();
        assert_eq!(i16::from_le_bytes([raw[0], raw[1]]), 2, "F_UNLCK");
    }
    #[test]
    fn fork_inherits_the_descriptor_limit() {
        let (mut k, mut t, m) = setup();
        m.write_u64(GuestAddr(DATA), 3).unwrap();
        m.write_u64(GuestAddr(DATA + 8), 4096).unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 160, [7, DATA, 0, 0, 0, 0]), 0);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 32, [0; 6]),
            Errno::EMFILE.to_syscall_return()
        );
    }
    #[test]
    fn exit_group_isolated() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        syscall(&mut c, &mut ct, &cm, 231, [7, 0, 0, 0, 0, 0]);
        assert_eq!(k.group.status(), None);
        assert_eq!(c.group.status(), Some(ExitStatus::Exited(7)));
    }
    #[test]
    fn zombie_reaped_once() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(7));
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                61,
                [u64::from(ct.tid), DATA, 0, 0, 0, 0]
            ),
            u64::from(ct.tid)
        );
        let mut status = [0; 4];
        m.read(GuestAddr(DATA), &mut status).unwrap();
        assert_eq!(i32::from_le_bytes(status), 7 << 8);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::from(ct.tid), 0, 0, 0, 0, 0]),
            Errno(10).to_syscall_return()
        );
    }
    #[test]
    fn all_threads_before_zombie() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        c.group.register(42, Arc::new(SignalInbox::default()));
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(3));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::from(ct.tid), 0, 1, 0, 0, 0]),
            0
        );
        c.abandon_thread(42);
        c.complete_process(ExitStatus::Exited(3));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::from(ct.tid), 0, 1, 0, 0, 0]),
            u64::from(ct.tid)
        );
    }
    #[test]
    fn efault_consumes_and_invalid_options() {
        let (mut k, mut t, m) = setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::MAX, 0, 16, 0, 0, 0]),
            Errno::EINVAL.to_syscall_return()
        );
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::from(ct.tid), 1, 0, 0, 0, 0]),
            Errno::EFAULT.to_syscall_return()
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::from(ct.tid), 0, 0, 0, 0, 0]),
            Errno(10).to_syscall_return()
        );
    }
    const EXITS: crate::processes::WaitFor = crate::processes::WaitFor {
        signals: crate::processes::ExitSignals::Sigchld,
        keep: false,
        exits: true,
        stops: false,
        continues: false,
    };
    /// Takes a pending SIGCHLD with rt_sigtimedwait (no wait) and returns
    /// its si_code, si_pid and si_status.
    fn take_sigchld(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> (u64, [u32; 3]) {
        m.write(
            GuestAddr(DATA),
            &[1u64 << 16, 0, 0].map(u64::to_le_bytes).concat(),
        )
        .unwrap();
        let number = syscall(k, t, m, 128, [DATA, DATA + 64, DATA + 8, 8, 0, 0]);
        let word = |at: u64| m.read_u64(GuestAddr(DATA + 64 + at)).unwrap() as u32;
        (number, [word(8), word(16), word(24)])
    }
    #[test]
    fn sigchld_carries_the_child() {
        let (mut k, mut t, m) = setup();
        // Blocked, so a syscall's return does not discard it (SIG_DFL).
        m.write_u64(GuestAddr(DATA), 1 << 16).unwrap();
        syscall(&mut k, &mut t, &m, 14, [0, DATA, 0, 8, 0, 0]);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(261));
        assert_eq!(take_sigchld(&mut k, &mut t, &m), (17, [1, ct.tid, 5]));
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        finish(&mut c, &mut ct, &cm, ExitStatus::Signaled(9));
        assert_eq!(take_sigchld(&mut k, &mut t, &m), (17, [2, ct.tid, 9]));
        // A stop and a continue, each with its CLD_* code.
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let own = u64::from(ct.tid);
        syscall(&mut c, &mut ct, &cm, 62, [own, 19, 0, 0, 0, 0]);
        assert_eq!(take_sigchld(&mut k, &mut t, &m), (17, [5, ct.tid, 19]));
        syscall(&mut k, &mut t, &m, 62, [u64::from(ct.tid), 18, 0, 0, 0, 0]);
        assert_eq!(take_sigchld(&mut k, &mut t, &m), (17, [6, ct.tid, 18]));
        let none = Errno::EAGAIN.to_syscall_return();
        assert_eq!(take_sigchld(&mut k, &mut t, &m).0, none);
        // SA_NOCLDSTOP: a stop and a continue send none, an exit still does.
        m.write(
            GuestAddr(DATA + 256),
            &[0u64, 1, 0, 0].map(u64::to_le_bytes).concat(),
        )
        .unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 13, [17, DATA + 256, 0, 8, 0, 0]),
            0
        );
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let own = u64::from(ct.tid);
        syscall(&mut c, &mut ct, &cm, 62, [own, 19, 0, 0, 0, 0]);
        assert_eq!(take_sigchld(&mut k, &mut t, &m).0, none);
        syscall(&mut k, &mut t, &m, 62, [u64::from(ct.tid), 18, 0, 0, 0, 0]);
        assert_eq!(take_sigchld(&mut k, &mut t, &m).0, none);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(take_sigchld(&mut k, &mut t, &m), (17, [1, ct.tid, 0]));
    }
    #[test]
    fn a_zombie_has_no_memory_or_kernel_stack_in_meminfo() {
        let (mut k, mut t, m) = setup();
        syscall(&mut k, &mut t, &m, 39, [0; 6]);
        let (_, before) = k.processes.memories();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        syscall(&mut c, &mut ct, &cm, 39, [0; 6]);
        assert_eq!(k.processes.memories().1, before + 1);
        // Not yet waited for, it is a zombie.
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(k.processes.memories().1, before);
    }
    #[test]
    fn ignored_sigchld_reaps_children_at_once() {
        let (k, mut t, m) = setup();
        let mut k = k.with_task_limit(3);
        let none = Errno::EAGAIN.to_syscall_return();
        let echild = Errno(10).to_syscall_return();
        m.write_u64(GuestAddr(DATA), 1 << 16).unwrap();
        syscall(&mut k, &mut t, &m, 14, [0, DATA, 0, 8, 0, 0]);
        let action = |k: &mut Kernel, t: &mut Thread, handler: u64, flags: u64| {
            let bytes = [handler, flags, 0, 0].map(u64::to_le_bytes).concat();
            m.write(GuestAddr(DATA + 256), &bytes).unwrap();
            assert_eq!(syscall(k, t, &m, 13, [17, DATA + 256, 0, 8, 0, 0]), 0);
        };
        // A zombie from before SIGCHLD is ignored stays for a wait.
        let (mut z, mut zt, zm) = fork(&mut k, &mut t, &m);
        finish(&mut z, &mut zt, &zm, ExitStatus::Exited(5));
        assert_eq!(take_sigchld(&mut k, &mut t, &m).0, 17);
        action(&mut k, &mut t, 1, 0);
        // Ignored: the child is gone at its exit, with no SIGCHLD even while
        // blocked, and gives its task back.
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(3));
        assert_eq!(take_sigchld(&mut k, &mut t, &m).0, none);
        let child = u64::from(ct.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [child, 0, 0, 0, 0, 0]),
            echild
        );
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(3));
        let zombie = u64::from(zt.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [zombie, 0, 0, 0, 0, 0]),
            zombie
        );
        // SA_NOCLDWAIT with a handler: reaped as well, but SIGCHLD comes.
        action(&mut k, &mut t, 0x401000, 2);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(4));
        assert_eq!(take_sigchld(&mut k, &mut t, &m), (17, [1, ct.tid, 4]));
        let child = u64::from(ct.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [child, 0, 0, 0, 0, 0]),
            echild
        );
        // A child whose exit signal is not SIGCHLD is not reaped.
        action(&mut k, &mut t, 1, 0);
        let pid = syscall(&mut k, &mut t, &m, 56, [0; 6]);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(6));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [pid, 0, 0x4000_0000, 0, 0, 0]),
            pid
        );
    }
    /// What `wait4` gives with `WNOHANG` and no flag, `__WCLONE`, `__WALL`
    /// and both, for `which`. No wait of these tests may sleep: one that did
    /// would hang where it has to fail.
    fn looks(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, which: u64) -> [u64; 4] {
        [0, 0x8000_0000, 0x4000_0000, 0xc000_0000]
            .map(|kind| syscall(k, t, m, 61, [which, 0, 1 | kind, 0, 0, 0]))
    }
    #[test]
    fn a_wait_takes_a_child_by_its_exit_signal() {
        let none = Errno(10).to_syscall_return();
        let (mut k, mut t, m) = setup();
        // SIGCHLD, no signal and SIGUSR1.
        for (number, live) in [
            (17, [0, none, 0, 0]),
            (0, [none, 0, 0, 0]),
            (10, [none, 0, 0, 0]),
        ] {
            let pid = syscall(&mut k, &mut t, &m, 56, [number, 0, 0, 0, 0, 0]);
            let (mut c, mut ct) = k.take_child().unwrap();
            let cm = c.take_spawn_memory().unwrap();
            assert_eq!(looks(&mut k, &mut t, &m, pid), live, "signal {number}");
            assert_eq!(looks(&mut k, &mut t, &m, u64::MAX), live, "signal {number}");
            // The caller's group.
            assert_eq!(looks(&mut k, &mut t, &m, 0), live, "signal {number}");
            finish(&mut c, &mut ct, &cm, ExitStatus::Exited(3));
            // waitid(P_PID, pid, 0, WNOHANG | WEXITED | WNOWAIT | kind).
            for (i, kind) in [0, 0x8000_0000, 0x4000_0000, 0xc000_0000]
                .iter()
                .enumerate()
            {
                assert_eq!(
                    syscall(
                        &mut k,
                        &mut t,
                        &m,
                        247,
                        [1, pid, 0, 0x0100_0005 | kind, 0, 0]
                    ),
                    live[i],
                    "signal {number}, flags {kind:#x}"
                );
            }
            let (wrong, right) = if number == 17 {
                (1 << 31, 0)
            } else {
                (0, 1 << 31)
            };
            assert_eq!(
                syscall(&mut k, &mut t, &m, 61, [pid, 0, 1 | wrong, 0, 0, 0]),
                none
            );
            assert_eq!(
                syscall(&mut k, &mut t, &m, 61, [pid, 0, 1 | right, 0, 0, 0]),
                pid
            );
        }
    }
    #[test]
    fn a_child_sends_sigchld_once_it_runs_a_program_or_is_adopted() {
        let none = Errno(10).to_syscall_return();
        let (mut k, mut t, m) = setup();
        let pid = syscall(&mut k, &mut t, &m, 56, [0; 6]);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        assert_eq!(looks(&mut k, &mut t, &m, pid), [none, 0, 0, 0]);
        c.processes
            .exec_renumber(&c.group, (ct.tid, ct.tid), &c.inbox);
        assert_eq!(looks(&mut k, &mut t, &m, pid), [0, none, 0, 0]);
        // A grandchild that sends none, which the first process adopts.
        let orphan = syscall(&mut c, &mut ct, &cm, 56, [0; 6]);
        let (mut g, mut gt) = c.take_child().unwrap();
        let gm = g.take_spawn_memory().unwrap();
        assert_eq!(looks(&mut c, &mut ct, &cm, orphan), [none, 0, 0, 0]);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(looks(&mut k, &mut t, &m, orphan), [0, none, 0, 0]);
        finish(&mut g, &mut gt, &gm, ExitStatus::Exited(0));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [orphan, 0, 1, 0, 0, 0]),
            orphan
        );
    }
    #[test]
    fn a_wait_takes_a_traced_child_whatever_its_exit_signal_and_no_thread_of_one() {
        let none = Errno(10).to_syscall_return();
        let (mut k, mut t, m) = setup();
        let pid = syscall(&mut k, &mut t, &m, 56, [0; 6]);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        // CLONE_VM | FS | FILES | SIGHAND | THREAD.
        let tid = syscall(&mut c, &mut ct, &cm, 56, [0x10f00, 0, 0, 0, 0, 0]);
        let (mut other, mut ot) = c.take_child().unwrap();
        assert_eq!(looks(&mut k, &mut t, &m, tid), [none; 4]);
        // PTRACE_SEIZE.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 101, [0x4206, pid, 0, 0, 0, 0]),
            0
        );
        assert_eq!(looks(&mut k, &mut t, &m, pid), [0; 4]);
        assert_eq!(looks(&mut k, &mut t, &m, tid), [none; 4]);
        other.finish_thread(&mut ot, &cm);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(5));
        assert_eq!(syscall(&mut k, &mut t, &m, 61, [pid, 0, 1, 0, 0, 0]), pid);
    }
    /// Takes a signal of any number without sleeping: its number, code,
    /// sender and status, or the number `EAGAIN` alone.
    fn take_any(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> (u64, [u32; 3]) {
        m.write(
            GuestAddr(DATA),
            &[u64::MAX, 0, 0].map(u64::to_le_bytes).concat(),
        )
        .unwrap();
        let number = syscall(k, t, m, 128, [DATA, DATA + 64, DATA + 8, 8, 0, 0]);
        let word = |at: u64| m.read_u64(GuestAddr(DATA + 64 + at)).unwrap() as u32;
        if number > 64 {
            return (number, [0; 3]);
        }
        (number, [word(8), word(16), word(24)])
    }
    /// A child whose exit sends `number`.
    fn cloned(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        number: u64,
    ) -> (Box<Kernel>, Thread, Arc<AddressSpace>) {
        syscall(k, t, m, 56, [number, 0, 0, 0, 0, 0]);
        let (mut c, ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        (c, ct, cm)
    }
    #[test]
    fn a_childs_exit_sends_the_signal_clone_named() {
        let nothing = (Errno::EAGAIN.to_syscall_return(), [0; 3]);
        let (mut k, mut t, m) = setup();
        m.write_u64(GuestAddr(DATA), u64::MAX).unwrap();
        syscall(&mut k, &mut t, &m, 14, [0, DATA, 0, 8, 0, 0]);
        for number in [17, 10, 11, 40] {
            let (mut c, mut ct, cm) = cloned(&mut k, &mut t, &m, number);
            finish(&mut c, &mut ct, &cm, ExitStatus::Exited(5));
            assert_eq!(take_any(&mut k, &mut t, &m), (number, [1, ct.tid, 5]));
            let (mut c, mut ct, cm) = cloned(&mut k, &mut t, &m, number);
            finish(&mut c, &mut ct, &cm, ExitStatus::Signaled(9));
            assert_eq!(take_any(&mut k, &mut t, &m), (number, [2, ct.tid, 9]));
            assert_eq!(take_any(&mut k, &mut t, &m), nothing);
        }
        let (mut c, mut ct, cm) = cloned(&mut k, &mut t, &m, 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(5));
        assert_eq!(take_any(&mut k, &mut t, &m), nothing);
    }
    #[test]
    fn a_childs_exit_sends_sigchld_to_a_parent_that_ran_a_program_since() {
        let nothing = (Errno::EAGAIN.to_syscall_return(), [0; 3]);
        let (mut k, mut t, m) = setup();
        m.write_u64(GuestAddr(DATA), u64::MAX).unwrap();
        syscall(&mut k, &mut t, &m, 14, [0, DATA, 0, 8, 0, 0]);
        let before = [10, 0].map(|number| cloned(&mut k, &mut t, &m, number));
        k.processes.mark_executed(1);
        let after = cloned(&mut k, &mut t, &m, 10);
        for (mut c, mut ct, cm) in before {
            // A wait still goes by the signal clone named.
            let none = Errno(10).to_syscall_return();
            assert_eq!(
                looks(&mut k, &mut t, &m, u64::from(ct.tid)),
                [none, 0, 0, 0]
            );
            finish(&mut c, &mut ct, &cm, ExitStatus::Exited(5));
            assert_eq!(take_any(&mut k, &mut t, &m), (17, [1, ct.tid, 5]));
        }
        let (mut c, mut ct, cm) = after;
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(5));
        assert_eq!(take_any(&mut k, &mut t, &m), (10, [1, ct.tid, 5]));
        assert_eq!(take_any(&mut k, &mut t, &m), nothing);
        // SIGCHLD ignored, such a child is reaped at once.
        let (mut c, mut ct, cm) = cloned(&mut k, &mut t, &m, 10);
        k.processes.mark_executed(1);
        m.write(
            GuestAddr(DATA + 256),
            &[1u64, 0, 0, 0].map(u64::to_le_bytes).concat(),
        )
        .unwrap();
        syscall(&mut k, &mut t, &m, 13, [17, DATA + 256, 0, 8, 0, 0]);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(5));
        assert_eq!(take_any(&mut k, &mut t, &m), nothing);
        let gone = Errno(10).to_syscall_return();
        assert_eq!(looks(&mut k, &mut t, &m, u64::from(ct.tid)), [gone; 4]);
        // One that still sends another signal stays to be waited for.
        let (mut c, mut ct, cm) = cloned(&mut k, &mut t, &m, 10);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(5));
        assert_eq!(take_any(&mut k, &mut t, &m), (10, [1, ct.tid, 5]));
        let pid = u64::from(ct.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [pid, 0, 0x8000_0001, 0, 0, 0]),
            pid
        );
    }
    #[test]
    fn clone_parent_makes_a_child_of_the_callers_parent() {
        const PARENT: u64 = 0x8000;
        let none = Errno(10).to_syscall_return();
        let (mut k, mut t, m) = setup();
        m.write_u64(GuestAddr(DATA), u64::MAX).unwrap();
        syscall(&mut k, &mut t, &m, 14, [0, DATA, 0, 8, 0, 0]);
        // The signal its maker's exit sends, whatever the call names: the
        // maker's own, SIGCHLD once the maker runs a program, and SIGCHLD
        // at the exit if the parent has run one since it made the maker.
        for (maker_execs, parent_execs, waits, sent) in [
            (false, false, [none, 0, 0, 0], 10),
            (true, false, [0, none, 0, 0], 17),
            (false, true, [none, 0, 0, 0], 17),
        ] {
            let (mut c, mut ct, cm) = cloned(&mut k, &mut t, &m, 10);
            if maker_execs {
                c.processes
                    .exec_renumber(&c.group, (ct.tid, ct.tid), &c.inbox);
            }
            if parent_execs {
                k.processes.mark_executed(1);
            }
            let (mut g, mut gt, gm) = cloned(&mut c, &mut ct, &cm, PARENT | 12);
            let pid = u64::from(gt.tid);
            assert_eq!(syscall(&mut g, &mut gt, &gm, 110, [0; 6]), 1);
            assert_eq!(looks(&mut k, &mut t, &m, pid), waits);
            assert_eq!(looks(&mut c, &mut ct, &cm, pid), [none; 4]);
            finish(&mut g, &mut gt, &gm, ExitStatus::Exited(5));
            assert_eq!(take_any(&mut k, &mut t, &m), (sent, [1, gt.tid, 5]));
            assert_eq!(
                syscall(&mut k, &mut t, &m, 61, [pid, 0, 0x4000_0001, 0, 0, 0]),
                pid
            );
            finish(&mut c, &mut ct, &cm, ExitStatus::Exited(5));
            assert_eq!(take_any(&mut k, &mut t, &m), (sent, [1, ct.tid, 5]));
            syscall(&mut k, &mut t, &m, 61, [u64::MAX, 0, 0x4000_0001, 0, 0, 0]);
        }
    }
    #[test]
    fn clone_parent_of_the_first_process_makes_one_no_one_waits_for() {
        let none = Errno(10).to_syscall_return();
        let (mut k, mut t, m) = setup();
        for end in [ExitStatus::Exited(5), ExitStatus::Signaled(9)] {
            let (mut c, mut ct, cm) = cloned(&mut k, &mut t, &m, 0x8000 | 17);
            assert_eq!(syscall(&mut c, &mut ct, &cm, 110, [0; 6]), 0);
            let pid = ct.tid;
            assert_eq!(looks(&mut k, &mut t, &m, u64::from(pid)), [none; 4]);
            finish(&mut c, &mut ct, &cm, end);
            assert!(k.processes.view(pid).is_none());
        }
    }
    #[test]
    fn clone_parent_is_refused_to_an_init_and_nothing_to_a_thread() {
        const PARENT: u64 = 0x8000;
        // CLONE_VM | FS | FILES | SIGHAND | THREAD.
        const THREAD: u64 = 0x10f00;
        let invalid = Errno::EINVAL.to_syscall_return();
        let (mut k, mut t, m) = setup();
        assert!(syscall(&mut k, &mut t, &m, 56, [THREAD | PARENT, 0, 0, 0, 0, 0]) < 1 << 22);
        let (mut other, mut ot) = k.take_child().unwrap();
        assert_eq!(syscall(&mut other, &mut ot, &m, 39, [0; 6]), 1);
        other.finish_thread(&mut ot, &m);
        // CLONE_NEWPID.
        let (mut c, mut ct, cm) = cloned(&mut k, &mut t, &m, 0x2000_0000 | 17);
        for flags in [PARENT | 17, THREAD | PARENT] {
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 56, [flags, 0, 0, 0, 0, 0]),
                invalid,
                "{flags:#x}"
            );
        }
        assert!(syscall(&mut c, &mut ct, &cm, 56, [17, 0, 0, 0, 0, 0]) < 1 << 22);
    }
    #[test]
    fn a_pidfd_handle_opens_only_a_task_something_has_named() {
        const PIDFS: u64 = (-10002i64) as u64;
        // CLONE_VM | FS | FILES | SIGHAND | THREAD.
        const THREAD: u64 = 0x10f00;
        let stale = Errno(116).to_syscall_return();
        let (mut k, mut t, m) = setup();
        let (_c, ct, _cm) = cloned(&mut k, &mut t, &m, 17);
        assert!(syscall(&mut k, &mut t, &m, 56, [THREAD, 0, 0, 0, 0, 0]) < 1 << 22);
        let (mut other, mut ot) = k.take_child().unwrap();
        // pidfd_open with no flags, then with PIDFD_THREAD (O_EXCL).
        for (tid, flags) in [(ct.tid, 0), (ot.tid, 0o200)] {
            let serial = k.processes.task_ref(tid).serial();
            m.write(GuestAddr(DATA), &8u32.to_le_bytes()).unwrap();
            m.write(GuestAddr(DATA + 4), &0xfeu32.to_le_bytes())
                .unwrap();
            m.write_u64(GuestAddr(DATA + 8), serial).unwrap();
            // No pidfd has named it: Linux's pid->attr is not there.
            assert_eq!(
                syscall(&mut k, &mut t, &m, 304, [PIDFS, DATA, 0, 0, 0, 0]),
                stale
            );
            let pidfd = syscall(&mut k, &mut t, &m, 434, [u64::from(tid), flags, 0, 0, 0, 0]);
            assert!(pidfd < 1 << 20, "{pidfd:#x}");
            assert_eq!(syscall(&mut k, &mut t, &m, 3, [pidfd, 0, 0, 0, 0, 0]), 0);
            // It stays once the pidfd is closed, while the task is there.
            let opened = syscall(&mut k, &mut t, &m, 304, [PIDFS, DATA, 0, 0, 0, 0]);
            assert!(opened < 1 << 20, "{opened:#x}");
            assert_eq!(syscall(&mut k, &mut t, &m, 3, [opened, 0, 0, 0, 0, 0]), 0);
        }
        other.finish_thread(&mut ot, &m);
    }
    /// `PIDFD_GET_INFO`'s task ID of the pidfd `fd`.
    fn pidfd_task(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64) -> u32 {
        const GET_INFO: u64 = 3 << 30 | 80 << 16 | 0xff << 8 | 11;
        m.write(GuestAddr(DATA + 0x700), &[0; 80]).unwrap();
        assert_eq!(
            syscall(k, t, m, 16, [fd, GET_INFO, DATA + 0x700, 0, 0, 0]),
            0
        );
        let mut id = [0; 4];
        m.read(GuestAddr(DATA + 0x710), &mut id).unwrap();
        u32::from_le_bytes(id)
    }
    /// One `recvmsg` of at most 16 bytes on `fd`: the bytes and the
    /// control messages' (type, first word).
    fn received_with(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        fd: u64,
    ) -> (Vec<u8>, Vec<(u32, u32)>) {
        let words = [0, 0, DATA + 0x480, 1, DATA + 0x600, 64, 0];
        m.write(
            GuestAddr(DATA + 0x400),
            &words.map(u64::to_le_bytes).concat(),
        )
        .unwrap();
        m.write(
            GuestAddr(DATA + 0x480),
            &[DATA + 0x500, 16].map(u64::to_le_bytes).concat(),
        )
        .unwrap();
        let count = syscall(k, t, m, 47, [fd, DATA + 0x400, 0, 0, 0, 0]);
        assert!(count <= 16, "{:#x}", count);
        let mut bytes = vec![0; count as usize];
        m.read(GuestAddr(DATA + 0x500), &mut bytes).unwrap();
        let used = m.read_u64(GuestAddr(DATA + 0x428)).unwrap() as usize;
        let mut control = vec![0; used];
        m.read(GuestAddr(DATA + 0x600), &mut control).unwrap();
        let mut messages = Vec::new();
        let mut at = 0;
        while at + 20 <= used {
            let len = u64::from_le_bytes(control[at..at + 8].try_into().unwrap()) as usize;
            let word = |i: usize| u32::from_le_bytes(control[i..i + 4].try_into().unwrap());
            messages.push((word(at + 12), word(at + 16)));
            at += len.next_multiple_of(8);
        }
        (bytes, messages)
    }
    /// An AF_UNIX socket keeps the thread that wrote or made the pair, as
    /// Linux master does beside the process: `SO_PASSPIDFD_THREAD` gives a
    /// pidfd of the writing thread after `SO_PASSPIDFD`'s of its process,
    /// and a stream read stops where another thread wrote only then;
    /// `SO_PEERPIDFD_THREAD` gives the thread that made the pair.
    #[test]
    fn af_unix_credentials_name_the_thread_that_wrote_or_made_the_pair() {
        // CLONE_VM | FS | FILES | SIGHAND | THREAD.
        const THREAD: u64 = 0x10f00;
        let (mut k, mut t, m) = setup();
        assert!(syscall(&mut k, &mut t, &m, 56, [THREAD, 0, 0, 0, 0, 0]) < 1 << 22);
        let (mut other, mut ot) = k.take_child().unwrap();
        let pair = |k: &mut Kernel, t: &mut Thread| {
            assert_eq!(syscall(k, t, &m, 53, [1, 1, 0, DATA + 0x300, 0, 0]), 0);
            let mut raw = [0; 8];
            m.read(GuestAddr(DATA + 0x300), &mut raw).unwrap();
            let fd = |i: usize| u64::from(u32::from_le_bytes(raw[i..i + 4].try_into().unwrap()));
            (fd(0), fd(4))
        };
        let set = |k: &mut Kernel, t: &mut Thread, fd: u64, name: u64| {
            m.write(GuestAddr(DATA + 0x320), &1u32.to_le_bytes())
                .unwrap();
            assert_eq!(syscall(k, t, &m, 54, [fd, 1, name, DATA + 0x320, 4, 0]), 0);
        };
        m.write(GuestAddr(DATA + 0x340), b"xy").unwrap();
        let write = |k: &mut Kernel, t: &mut Thread, fd: u64, at: u64| {
            assert_eq!(syscall(k, t, &m, 1, [fd, DATA + 0x340 + at, 1, 0, 0, 0]), 1);
        };
        // SO_PASSPIDFD alone: both threads are one writer.
        let (a, b) = pair(&mut k, &mut t);
        set(&mut k, &mut t, b, 76);
        write(&mut other, &mut ot, a, 0);
        write(&mut k, &mut t, a, 1);
        let (bytes, messages) = received_with(&mut k, &mut t, &m, b);
        assert_eq!(bytes, b"xy");
        assert_eq!(messages.iter().map(|m| m.0).collect::<Vec<_>>(), [4]);
        let pidfd = u64::from(messages[0].1);
        assert_eq!(pidfd_task(&mut k, &mut t, &m, pidfd), t.tid);
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [pidfd, 0, 0, 0, 0, 0]), 0);
        // With SO_PASSPIDFD_THREAD too, each thread's write is read alone,
        // with its process's pidfd, then its own.
        set(&mut k, &mut t, b, 86);
        m.write(GuestAddr(DATA + 0x320), &[0; 8]).unwrap();
        m.write(GuestAddr(DATA + 0x328), &8u32.to_le_bytes())
            .unwrap();
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                55,
                [b, 1, 86, DATA + 0x320, DATA + 0x328, 0]
            ),
            0
        );
        assert_eq!(m.read_u64(GuestAddr(DATA + 0x320)).unwrap(), 1);
        write(&mut other, &mut ot, a, 0);
        write(&mut k, &mut t, a, 1);
        for (expected, writer) in [(b"x", ot.tid), (b"y", t.tid)] {
            let (bytes, messages) = received_with(&mut k, &mut t, &m, b);
            assert_eq!(bytes, expected);
            assert_eq!(messages.iter().map(|m| m.0).collect::<Vec<_>>(), [4, 5]);
            let fds = [messages[0].1, messages[1].1].map(u64::from);
            assert_eq!(pidfd_task(&mut k, &mut t, &m, fds[0]), t.tid);
            assert_eq!(pidfd_task(&mut k, &mut t, &m, fds[1]), writer);
            for fd in fds {
                assert_eq!(syscall(&mut k, &mut t, &m, 3, [fd, 0, 0, 0, 0, 0]), 0);
            }
        }
        // SO_PEERPIDFD names the process that made a pair,
        // SO_PEERPIDFD_THREAD the thread.
        let (c, _) = pair(&mut other, &mut ot);
        for (name, task) in [(77, t.tid), (87, ot.tid)] {
            m.write(GuestAddr(DATA + 0x328), &4u32.to_le_bytes())
                .unwrap();
            let got = syscall(
                &mut k,
                &mut t,
                &m,
                55,
                [c, 1, name, DATA + 0x320, DATA + 0x328, 0],
            );
            assert_eq!(got, 0);
            let mut raw = [0; 4];
            m.read(GuestAddr(DATA + 0x320), &mut raw).unwrap();
            let pidfd = u64::from(u32::from_le_bytes(raw));
            assert_eq!(pidfd_task(&mut k, &mut t, &m, pidfd), task);
        }
        other.finish_thread(&mut ot, &m);
    }
    #[test]
    fn clone3_with_clone_newtime_keeps_the_exit_signal() {
        // CLONE_NEWTIME (0x80) is a bit of the exit signal in clone's
        // flags: the child of clone3 still has SIGCHLD, so a wait without
        // __WCLONE finds it.
        let (mut k, mut t, m) = setup();
        let words = [0x80u64, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0];
        m.write(GuestAddr(DATA + 512), &words.map(u64::to_le_bytes).concat())
            .unwrap();
        let pid = syscall(&mut k, &mut t, &m, 435, [DATA + 512, 88, 0, 0, 0, 0]);
        assert!(pid < 1 << 20, "{}", pid as i64);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(6));
        assert_eq!(syscall(&mut k, &mut t, &m, 61, [pid, 0, 0, 0, 0, 0]), pid);
    }
    /// `clone3`'s `CLONE_AUTOREAP` (1 << 34) needs no exit signal and no
    /// `CLONE_PARENT` (`EINVAL`); its child is reaped as it exits, with no
    /// SIGCHLD, and may not itself make a sibling with `CLONE_PARENT`.
    #[test]
    fn clone3_with_clone_autoreap_reaps_the_child_without_a_signal() {
        const AUTOREAP: u64 = 1 << 34;
        let (mut k, mut t, m) = setup();
        let clone3 = |k: &mut Kernel, t: &mut Thread, flags: u64, signal: u64| {
            let words = [flags, 0, 0, 0, signal, 0, 0, 0, 0, 0, 0];
            m.write(GuestAddr(DATA + 512), &words.map(u64::to_le_bytes).concat())
                .unwrap();
            syscall(k, t, &m, 435, [DATA + 512, 88, 0, 0, 0, 0])
        };
        let einval = Errno::EINVAL.to_syscall_return();
        assert_eq!(clone3(&mut k, &mut t, AUTOREAP, 17), einval);
        assert_eq!(clone3(&mut k, &mut t, AUTOREAP | 0x8000, 0), einval);
        let pid = clone3(&mut k, &mut t, AUTOREAP, 0);
        assert!(pid < 1 << 20, "{}", pid as i64);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        // Its own CLONE_PARENT child would be its parent's, which would not
        // know it is to reap it.
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 56, [0x8000, 0, 0, 0, 0, 0]),
            einval
        );
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(3));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::MAX, 0, 1, 0, 0, 0]),
            Errno(10).to_syscall_return()
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 127, [DATA, 8, 0, 0, 0, 0]), 0);
        assert_eq!(m.read_u64(GuestAddr(DATA)).unwrap() & 1 << 16, 0);
    }
    /// A child its parent traces is not reaped as it exits, neither one
    /// `CLONE_AUTOREAP` made nor one whose parent ignores SIGCHLD: its
    /// parent, as its tracer, waits for it, whatever its exit signal.
    #[test]
    fn a_child_its_parent_traces_waits_to_be_reaped() {
        const AUTOREAP: u64 = 1 << 34;
        let (mut k, mut t, m) = setup();
        let clone3 = |k: &mut Kernel, t: &mut Thread, flags: u64, signal: u64| {
            let words = [flags, 0, 0, 0, signal, 0, 0, 0, 0, 0, 0];
            m.write(GuestAddr(DATA + 512), &words.map(u64::to_le_bytes).concat())
                .unwrap();
            syscall(k, t, &m, 435, [DATA + 512, 88, 0, 0, 0, 0])
        };
        let pid = clone3(&mut k, &mut t, AUTOREAP, 0);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        // PTRACE_TRACEME.
        assert_eq!(syscall(&mut c, &mut ct, &cm, 101, [0; 6]), 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(3));
        // wait4 without __WALL: the tracer takes it whatever its signal.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [pid, DATA, 0, 0, 0, 0]),
            pid
        );
        assert_eq!(m.read_u64(GuestAddr(DATA)).unwrap() & 0xffff, 3 << 8);
        // SIGCHLD ignored.
        m.write(
            GuestAddr(DATA + 256),
            &[1u64, 0, 0, 0].map(u64::to_le_bytes).concat(),
        )
        .unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 13, [17, DATA + 256, 0, 8, 0, 0]),
            0
        );
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pid = u64::from(ct.tid);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 101, [0; 6]), 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(4));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [pid, DATA, 0, 0, 0, 0]),
            pid
        );
        assert_eq!(m.read_u64(GuestAddr(DATA)).unwrap() & 0xffff, 4 << 8);
        // A parent that lets such a child go, by exiting, reaps it then: the
        // subreaper above does not get it.
        let ignore = [1u64, 0, 0, 0].map(u64::to_le_bytes).concat();
        m.write(
            GuestAddr(DATA + 256),
            &[0u64; 4].map(u64::to_le_bytes).concat(),
        )
        .unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 13, [17, DATA + 256, 0, 8, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [36, 1, 0, 0, 0, 0]), 0);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        cm.write(GuestAddr(DATA + 256), &ignore).unwrap();
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 13, [17, DATA + 256, 0, 8, 0, 0]),
            0
        );
        let (mut g, mut gt, gm) = fork(&mut c, &mut ct, &cm);
        let grandchild = u64::from(gt.tid);
        assert_eq!(syscall(&mut g, &mut gt, &gm, 101, [0; 6]), 0);
        finish(&mut g, &mut gt, &gm, ExitStatus::Exited(5));
        let child = u64::from(ct.tid);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [grandchild, 0, 0, 0, 0, 0]),
            Errno(10).to_syscall_return()
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [child, 0, 0, 0, 0, 0]),
            child
        );
    }
    /// A zombie that a process other than its parent traces is not handed
    /// over as its parent exits, as Linux's `reparent_leader` skips a traced
    /// one: a new parent that ignores SIGCHLD does not reap it then, and its
    /// tracer still waits for it.
    #[test]
    fn a_traced_zombie_stays_when_its_parent_exits() {
        let (mut k, mut t, m) = setup();
        m.write(
            GuestAddr(DATA + 256),
            &[1u64, 0, 0, 0].map(u64::to_le_bytes).concat(),
        )
        .unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 13, [17, DATA + 256, 0, 8, 0, 0]),
            0
        );
        // PR_SET_CHILD_SUBREAPER.
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [36, 1, 0, 0, 0, 0]), 0);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let (mut g, mut gt, gm) = fork(&mut c, &mut ct, &cm);
        let grandchild = u64::from(gt.tid);
        // PTRACE_SEIZE.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 101, [0x4206, grandchild, 0, 0, 0, 0]),
            0
        );
        finish(&mut g, &mut gt, &gm, ExitStatus::Exited(6));
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [grandchild, DATA, 0, 0, 0, 0]),
            grandchild
        );
        assert_eq!(m.read_u64(GuestAddr(DATA)).unwrap() & 0xffff, 6 << 8);
    }
    /// `CLONE_PIDFD` (0x1000) puts a close-on-exec pidfd of the child, open
    /// for reading and writing, in the caller's table after the child's copy
    /// of it, and writes its number: for `clone` where `CLONE_PARENT_SETTID`
    /// writes the ID, so not with it (`EINVAL`), nor with `CLONE_DETACHED`;
    /// for `clone3` at its own address, which may not be that one. Where the
    /// number cannot be written no child is made (`EFAULT`).
    #[test]
    fn clone_pidfd_gives_the_caller_a_pidfd_of_the_child() {
        const PIDFD: u64 = 0x1000;
        let (mut k, mut t, m) = setup();
        let einval = Errno::EINVAL.to_syscall_return();
        let clone = |k: &mut Kernel, t: &mut Thread, flags: u64, at: u64| {
            syscall(k, t, &m, 56, [flags | 17, 0, at, 0, 0, 0])
        };
        assert_eq!(clone(&mut k, &mut t, PIDFD | 0x100000, DATA), einval);
        assert_eq!(clone(&mut k, &mut t, PIDFD | 0x400000, DATA), einval);
        assert_eq!(
            clone(&mut k, &mut t, PIDFD, 0x10),
            Errno::EFAULT.to_syscall_return()
        );
        assert!(k.take_child().is_none());
        m.write_u64(GuestAddr(DATA), 0).unwrap();
        let pid = clone(&mut k, &mut t, PIDFD, DATA);
        assert!(pid < 1 << 20, "{}", pid as i64);
        let fd = m.read_u64(GuestAddr(DATA)).unwrap();
        // F_GETFD and F_GETFL.
        assert_eq!(syscall(&mut k, &mut t, &m, 72, [fd, 1, 0, 0, 0, 0]), 1);
        assert_eq!(syscall(&mut k, &mut t, &m, 72, [fd, 3, 0, 0, 0, 0]), 2);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 72, [fd, 1, 0, 0, 0, 0]),
            Errno(9).to_syscall_return()
        );
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        // waitid(P_PIDFD, fd, WEXITED) reaps it.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 247, [3, fd, DATA + 64, 4, 0, 0]),
            0
        );
        let clone3 = |k: &mut Kernel, t: &mut Thread, pidfd: u64, parent_tid: u64| {
            let words = [PIDFD | 0x100000, pidfd, 0, parent_tid, 17, 0, 0, 0, 0, 0, 0];
            m.write(GuestAddr(DATA + 512), &words.map(u64::to_le_bytes).concat())
                .unwrap();
            syscall(k, t, &m, 435, [DATA + 512, 88, 0, 0, 0, 0])
        };
        assert_eq!(clone3(&mut k, &mut t, DATA, DATA), einval);
        m.write_u64(GuestAddr(DATA), 0).unwrap();
        let pid = clone3(&mut k, &mut t, DATA, DATA + 8);
        assert!(pid < 1 << 20, "{}", pid as i64);
        let fd = m.read_u64(GuestAddr(DATA)).unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 72, [fd, 3, 0, 0, 0, 0]), 2);
        assert_eq!(m.read_u64(GuestAddr(DATA + 8)).unwrap() & 0xffff_ffff, pid);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(syscall(&mut k, &mut t, &m, 61, [pid, 0, 0, 0, 0, 0]), pid);
    }
    /// `clone3`'s `CLONE_PIDFD_AUTOKILL` (1 << 36) needs `CLONE_PIDFD` and
    /// `CLONE_AUTOREAP` (`EINVAL`), and without `CLONE_NNP` CAP_SYS_ADMIN
    /// (`EPERM`). Its pidfd shows `O_TRUNC` in `F_GETFL`, and closing it,
    /// once no other descriptor has it, kills the child.
    #[test]
    fn clone_pidfd_autokill_kills_the_child_as_its_pidfd_closes() {
        const PIDFD: u64 = 0x1000;
        const AUTOREAP: u64 = 1 << 34;
        const NNP: u64 = 1 << 35;
        const AUTOKILL: u64 = 1 << 36;
        let (mut k, mut t, m) = setup();
        let clone3 = |k: &mut Kernel, t: &mut Thread, flags: u64| {
            let words = [flags, DATA, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            m.write(GuestAddr(DATA + 512), &words.map(u64::to_le_bytes).concat())
                .unwrap();
            syscall(k, t, &m, 435, [DATA + 512, 88, 0, 0, 0, 0])
        };
        let einval = Errno::EINVAL.to_syscall_return();
        assert_eq!(clone3(&mut k, &mut t, AUTOKILL | AUTOREAP), einval);
        assert_eq!(clone3(&mut k, &mut t, AUTOKILL | PIDFD), einval);
        m.write_u64(GuestAddr(DATA), 0).unwrap();
        let pid = clone3(&mut k, &mut t, AUTOKILL | PIDFD | AUTOREAP);
        assert!(pid < 1 << 20, "{}", pid as i64);
        let fd = m.read_u64(GuestAddr(DATA)).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [fd, 3, 0, 0, 0, 0]),
            2 | 0o1000
        );
        // F_SETFL changes O_NONBLOCK alone.
        assert_eq!(syscall(&mut k, &mut t, &m, 72, [fd, 4, 0o4000, 0, 0, 0]), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [fd, 3, 0, 0, 0, 0]),
            2 | 0o1000 | 0o4000
        );
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        // Another descriptor of the same file keeps it open.
        let other = syscall(&mut k, &mut t, &m, 32, [fd, 0, 0, 0, 0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [fd, 0, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 39, [0; 6]), pid);
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [other, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            c.checkpoint(&mut ct, &cm),
            Next::Exit(ExitStatus::Signaled(9))
        );
        // One without CAP_SYS_ADMIN needs CLONE_NNP.
        assert_eq!(syscall(&mut k, &mut t, &m, 105, [1000, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            clone3(&mut k, &mut t, AUTOKILL | PIDFD | AUTOREAP),
            Errno(1).to_syscall_return()
        );
        let pid = clone3(&mut k, &mut t, AUTOKILL | PIDFD | AUTOREAP | NNP);
        assert!(pid < 1 << 20, "{}", pid as i64);
    }
    /// `clone3`'s `CLONE_NNP` (1 << 35) gives the child `no_new_privs`,
    /// not the parent; with `CLONE_THREAD` it is `EINVAL`.
    #[test]
    fn clone3_with_clone_nnp_sets_no_new_privs_in_the_child() {
        const NNP: u64 = 1 << 35;
        let (mut k, mut t, m) = setup();
        let words = [
            NNP | 0x10000 | 0x800 | 0x100,
            0,
            0,
            0,
            0,
            DATA,
            4096,
            0,
            0,
            0,
            0,
        ];
        m.write(GuestAddr(DATA + 512), &words.map(u64::to_le_bytes).concat())
            .unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 435, [DATA + 512, 88, 0, 0, 0, 0]),
            Errno::EINVAL.to_syscall_return()
        );
        let words = [NNP, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0];
        m.write(GuestAddr(DATA + 512), &words.map(u64::to_le_bytes).concat())
            .unwrap();
        let pid = syscall(&mut k, &mut t, &m, 435, [DATA + 512, 88, 0, 0, 0, 0]);
        assert!(pid < 1 << 20, "{}", pid as i64);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        assert_eq!(syscall(&mut c, &mut ct, &cm, 157, [39, 0, 0, 0, 0, 0]), 1);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [39, 0, 0, 0, 0, 0]), 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(syscall(&mut k, &mut t, &m, 61, [pid, 0, 0, 0, 0, 0]), pid);
    }
    /// `clone3`'s `CLONE_EMPTY_MNTNS` implies `CLONE_NEWNS`, so it refuses
    /// `CLONE_FS` (`EINVAL`), and gives the child an empty mount namespace
    /// whose root is its working directory; `clone` reads no such bit.
    #[test]
    fn clone3_with_clone_empty_mntns_gives_the_child_an_empty_root() {
        const EMPTY: u64 = 1 << 37;
        let (mut k, mut t, m) = setup();
        m.write(GuestAddr(DATA), b"/sub\0").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 83, [DATA, 0o755, 0, 0, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 80, [DATA, 0, 0, 0, 0, 0]), 0);
        let clone3 = |k: &mut Kernel, t: &mut Thread, flags: u64| {
            let words = [flags, 0, 0, 0, 17, 0, 0, 0, 0, 0, 0];
            m.write(GuestAddr(DATA + 512), &words.map(u64::to_le_bytes).concat())
                .unwrap();
            syscall(k, t, &m, 435, [DATA + 512, 88, 0, 0, 0, 0])
        };
        assert_eq!(
            clone3(&mut k, &mut t, EMPTY | 0x200),
            Errno::EINVAL.to_syscall_return()
        );
        let pid = clone3(&mut k, &mut t, EMPTY);
        assert!(pid < 1 << 20, "{}", pid as i64);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        assert_eq!(syscall(&mut c, &mut ct, &cm, 79, [DATA, 64, 0, 0, 0, 0]), 2);
        cm.write(GuestAddr(DATA + 64), b"/x\0").unwrap();
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 83, [DATA + 64, 0o755, 0, 0, 0, 0]),
            Errno::ENOENT.to_syscall_return()
        );
        // The parent's namespace and working directory are as they were.
        m.write(GuestAddr(DATA + 64), b"/x\0").unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 79, [DATA, 64, 0, 0, 0, 0]), 5);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 83, [DATA + 64, 0o755, 0, 0, 0, 0]),
            0
        );
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
    }
    #[test]
    fn orphans_go_to_the_first_process_or_the_nearest_subreaper() {
        let (mut k, mut t, m) = setup();
        let getppid =
            |k: &mut Kernel, t: &mut Thread, m: &AddressSpace| syscall(k, t, m, 110, [0; 6]);
        // Without a subreaper the first process adopts a grandchild.
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let (mut g, mut gt, gm) = fork(&mut c, &mut ct, &cm);
        assert_eq!(getppid(&mut g, &mut gt, &gm), u64::from(ct.tid));
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(getppid(&mut g, &mut gt, &gm), 1);
        finish(&mut g, &mut gt, &gm, ExitStatus::Exited(7));
        let grandchild = u64::from(gt.tid);
        m.write_u64(GuestAddr(DATA + 8), 0).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [grandchild, DATA + 8, 0, 0, 0, 0]),
            grandchild
        );
        assert_eq!(m.read_u64(GuestAddr(DATA + 8)).unwrap() >> 8 & 0xff, 7);
        // A subreaper adopts its descendants; its children do not inherit it.
        let (mut s, mut st, sm) = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut s, &mut st, &sm, 157, [36, 1, 0, 0, 0, 0]), 0);
        assert_eq!(
            syscall(&mut s, &mut st, &sm, 157, [37, DATA + 16, 0, 0, 0, 0]),
            0
        );
        assert_eq!(sm.read_u64(GuestAddr(DATA + 16)).unwrap() as u32, 1);
        let (mut c, mut ct, cm) = fork(&mut s, &mut st, &sm);
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 157, [37, DATA + 16, 0, 0, 0, 0]),
            0
        );
        assert_eq!(cm.read_u64(GuestAddr(DATA + 16)).unwrap() as u32, 0);
        let (mut g, mut gt, gm) = fork(&mut c, &mut ct, &cm);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(getppid(&mut g, &mut gt, &gm), u64::from(st.tid));
        // An unset subreaper adopts nothing more.
        assert_eq!(syscall(&mut s, &mut st, &sm, 157, [36, 0, 0, 0, 0, 0]), 0);
        let (mut c, mut ct, cm) = fork(&mut s, &mut st, &sm);
        let (mut h, mut ht, hm) = fork(&mut c, &mut ct, &cm);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(getppid(&mut h, &mut ht, &hm), 1);
    }
    #[test]
    fn an_orphaned_zombie_is_reported_to_its_new_parent() {
        let (mut k, mut t, m) = setup();
        m.write_u64(GuestAddr(DATA), 1 << 16).unwrap();
        syscall(&mut k, &mut t, &m, 14, [0, DATA, 0, 8, 0, 0]);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let (mut g, mut gt, gm) = fork(&mut c, &mut ct, &cm);
        finish(&mut g, &mut gt, &gm, ExitStatus::Exited(9));
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        // SIGCHLD for the child, then for the zombie it left: one is kept
        // while the other is pending, so take them as they come.
        assert_eq!(take_sigchld(&mut k, &mut t, &m).0, 17);
        let grandchild = u64::from(gt.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [grandchild, 0, 0, 0, 0, 0]),
            grandchild
        );
        // With SIGCHLD ignored the adopted zombie is reaped at once, and a
        // child created with another exit signal gets SIGCHLD on adoption.
        let bytes = [1u64, 0, 0, 0].map(u64::to_le_bytes).concat();
        m.write(GuestAddr(DATA + 256), &bytes).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 13, [17, DATA + 256, 0, 8, 0, 0]),
            0
        );
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let (mut g, mut gt, gm) = fork(&mut c, &mut ct, &cm);
        let other = syscall(&mut c, &mut ct, &cm, 56, [0; 6]);
        let (mut o, mut ot) = c.take_child().unwrap();
        let om = o.take_spawn_memory().unwrap();
        finish(&mut g, &mut gt, &gm, ExitStatus::Exited(9));
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        let echild = Errno(10).to_syscall_return();
        let grandchild = u64::from(gt.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [grandchild, 0, 0, 0, 0, 0]),
            echild
        );
        finish(&mut o, &mut ot, &om, ExitStatus::Exited(0));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [other, 0, 0x4000_0000, 0, 0, 0]),
            echild
        );
    }
    #[test]
    fn stop_resumes_a_timed_futex_wait() {
        for changed in [false, true] {
            let (mut k, mut t, m) = setup();
            let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
            let pid = u64::from(ct.tid);
            cm.write_u64(GuestAddr(DATA), 7).unwrap();
            cm.write(
                GuestAddr(DATA + 64),
                &[1u64, 0].map(u64::to_le_bytes).concat(),
            )
            .unwrap();
            // FUTEX_WAIT_PRIVATE for 1 s, interrupted by a stop: rewound to
            // restart_syscall with the futex's deadline kept.
            assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 19, 0, 0, 0, 0]), 0);
            ct.cpu.rip = GuestAddr(0x40_1002);
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 202, [DATA, 128, 7, DATA + 64, 0, 0]),
                219
            );
            assert_eq!(ct.cpu.rip, GuestAddr(0x40_1000));
            assert!(matches!(
                ct.state.restart_block,
                Some(crate::signals::RestartBlock::Futex { value: 7, .. })
            ));
            assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 18, 0, 0, 0, 0]), 0);
            assert_eq!(c.checkpoint(&mut ct, &cm), Next::Resume);
            // Resumed, it rechecks the word (EAGAIN once it changed) and then
            // waits out the same deadline (ETIMEDOUT, nobody wakes it).
            if changed {
                cm.write_u64(GuestAddr(DATA), 8).unwrap();
            }
            let expected = if changed { Errno::EAGAIN } else { Errno(110) };
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 219, [0; 6]),
                expected.to_syscall_return()
            );
            assert!(ct.state.restart_block.is_none());
        }
    }
    #[test]
    fn stop_resumes_a_realtime_futex_bitset_wait() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pid = u64::from(ct.tid);
        cm.write_u64(GuestAddr(DATA), 7).unwrap();
        // FUTEX_WAIT_BITSET_PRIVATE | FUTEX_CLOCK_REALTIME until a second from
        // now on CLOCK_REALTIME: the block keeps that clock and deadline.
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 228, [0, DATA + 64, 0, 0, 0, 0]),
            0
        );
        let now = cm.read_u64(GuestAddr(DATA + 64)).unwrap();
        cm.write_u64(GuestAddr(DATA + 64), now + 1).unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 19, 0, 0, 0, 0]), 0);
        ct.cpu.rip = GuestAddr(0x40_1002);
        assert_eq!(
            syscall(
                &mut c,
                &mut ct,
                &cm,
                202,
                [DATA, 9 | 128 | 256, 7, DATA + 64, 0, u64::from(u32::MAX)]
            ),
            219
        );
        assert!(matches!(
            ct.state.restart_block,
            Some(crate::signals::RestartBlock::Futex {
                clock: paludarium_host::ClockId::Realtime,
                mask: u32::MAX,
                ..
            })
        ));
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 18, 0, 0, 0, 0]), 0);
        assert_eq!(c.checkpoint(&mut ct, &cm), Next::Resume);
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 219, [0; 6]),
            Errno(110).to_syscall_return()
        );
    }
    #[test]
    fn stop_restarts_a_blocking_read() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 293, [DATA, 0, 0, 0, 0, 0]), 0);
        let fd = cm.read_u64(GuestAddr(DATA)).unwrap() & 0xffff_ffff;
        let pid = u64::from(ct.tid);
        // A read interrupted by a stop runs again after the continue: the
        // syscall instruction is re-executed with its number in rax.
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 19, 0, 0, 0, 0]), 0);
        ct.cpu.rip = GuestAddr(0x40_1002);
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 0, [fd, DATA + 64, 1, 0, 0, 0]),
            0
        );
        assert_eq!(ct.cpu.rip, GuestAddr(0x40_1000));
        assert!(c.group.is_stopped());
        // A sleep resumes through restart_syscall with the deadline it had,
        // as Linux's restart block does: rewound with 219 in rax.
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 18, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 19, 0, 0, 0, 0]), 0);
        cm.write(
            GuestAddr(DATA + 128),
            &[1u64, 0].map(u64::to_le_bytes).concat(),
        )
        .unwrap();
        ct.cpu.rip = GuestAddr(0x40_1002);
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 35, [DATA + 128, 0, 0, 0, 0, 0]),
            219
        );
        assert_eq!(ct.cpu.rip, GuestAddr(0x40_1000));
        assert!(ct.state.restart_block.is_some());
        // After the continue (whose checkpoint keeps the restart block) the
        // restarted call sleeps out the rest and ends.
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 18, 0, 0, 0, 0]), 0);
        assert_eq!(c.checkpoint(&mut ct, &cm), Next::Resume);
        assert!(ct.state.restart_block.is_some());
        assert_eq!(syscall(&mut c, &mut ct, &cm, 219, [0; 6]), 0);
        assert!(ct.state.restart_block.is_none());
        // With no restart block left, restart_syscall is EINTR.
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 219, [0; 6]),
            Errno(4).to_syscall_return()
        );
    }
    #[test]
    fn a_handler_as_a_stop_ends_decides_the_restart() {
        // A call a stop interrupted is rewound to run again, but a signal
        // with a handler that comes with the SIGCONT is taken as the stop
        // ends, as Linux's get_signal goes on past do_signal_stop: pause,
        // and read with a handler that lacks SA_RESTART, return EINTR; read
        // with SA_RESTART runs again.
        for (number, restart, restarted) in [
            (34, false, false),
            (34, true, false),
            (0, false, false),
            (0, true, true),
        ] {
            let (mut k, mut t, m) = setup();
            let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
            assert_eq!(syscall(&mut c, &mut ct, &cm, 293, [DATA, 0, 0, 0, 0, 0]), 0);
            let fd = cm.read_u64(GuestAddr(DATA)).unwrap() & 0xffff_ffff;
            let pid = u64::from(ct.tid);
            c.group.set_action(
                10,
                crate::SignalAction {
                    handler: 0x40_2000,
                    flags: 0x0400_0000 | if restart { 0x1000_0000 } else { 0 },
                    restorer: 0x40_3000,
                    mask: 0,
                },
            );
            assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 19, 0, 0, 0, 0]), 0);
            ct.cpu.rip = GuestAddr(0x40_1002);
            syscall(&mut c, &mut ct, &cm, number, [fd, DATA + 64, 1, 0, 0, 0]);
            assert_eq!(ct.cpu.rip, GuestAddr(0x40_1000), "{number} {restart}");
            assert!(c.group.is_stopped());
            // Still stopped: a checkpoint keeps the call rewound.
            assert_eq!(c.checkpoint(&mut ct, &cm), Next::Stopped);
            assert_eq!(ct.cpu.rip, GuestAddr(0x40_1000));
            assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 18, 0, 0, 0, 0]), 0);
            assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 10, 0, 0, 0, 0]), 0);
            assert_eq!(c.checkpoint(&mut ct, &cm), Next::Resume);
            assert_eq!(ct.cpu.rip, GuestAddr(0x40_2000), "{number} {restart}");
            let saved = &ct.state.frames.last().unwrap().cpu;
            assert_eq!(
                (saved.rip, saved.gpr[reg::RAX]),
                if restarted {
                    (GuestAddr(0x40_1000), number)
                } else {
                    (GuestAddr(0x40_1002), Errno(4).to_syscall_return())
                },
                "{number} {restart}"
            );
        }
    }
    #[test]
    fn a_stop_that_ends_with_no_handler_runs_the_call_again() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pid = u64::from(ct.tid);
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 19, 0, 0, 0, 0]), 0);
        ct.cpu.rip = GuestAddr(0x40_1002);
        syscall(&mut c, &mut ct, &cm, 34, [0; 6]);
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 18, 0, 0, 0, 0]), 0);
        assert_eq!(c.checkpoint(&mut ct, &cm), Next::Resume);
        assert_eq!(
            (ct.cpu.rip, ct.cpu.gpr[reg::RAX]),
            (GuestAddr(0x40_1000), 34)
        );
        assert_eq!(ct.state.stop_rewound, None);
        // A handler later finds nothing to undo: it runs from the call.
        c.group.set_action(
            10,
            crate::SignalAction {
                handler: 0x40_2000,
                flags: 0x0400_0000,
                restorer: 0x40_3000,
                mask: 0,
            },
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 10, 0, 0, 0, 0]), 0);
        assert_eq!(c.checkpoint(&mut ct, &cm), Next::Resume);
        let saved = &ct.state.frames.last().unwrap().cpu;
        assert_eq!((saved.rip, saved.gpr[reg::RAX]), (GuestAddr(0x40_1000), 34));
    }
    #[test]
    fn sa_restart_handler_restarts_only_errestartsys_calls() {
        // A handler with SA_RESTART leaves a frame that runs read and recv
        // again (rax back to the number, rip at the syscall instruction),
        // as Linux restarts ERESTARTSYS; pause (ERESTARTNOHAND) and a call
        // whose handler lacks SA_RESTART return EINTR.
        for (number, restart, restarted) in [
            (0, true, true),
            (45, true, true),
            (0, false, false),
            (34, true, false),
        ] {
            let (mut k, mut t, m) = setup();
            let pair = if number == 45 { 53 } else { 293 };
            let args = if number == 45 {
                [1, 1, 0, DATA, 0, 0]
            } else {
                [DATA, 0, 0, 0, 0, 0]
            };
            assert_eq!(syscall(&mut k, &mut t, &m, pair, args), 0);
            let fd = m.read_u64(GuestAddr(DATA)).unwrap() & 0xffff_ffff;
            t.state.signal_actions.insert(
                10,
                crate::SignalAction {
                    handler: 0x40_2000,
                    flags: 0x0400_0000 | if restart { 0x1000_0000 } else { 0 },
                    restorer: 0x40_3000,
                    mask: 0,
                },
            );
            k.queue_signal(&mut t, 10).unwrap();
            t.cpu.rip = GuestAddr(0x40_1002);
            syscall(&mut k, &mut t, &m, number, [fd, DATA + 64, 1, 0, 0, 0]);
            assert_eq!(t.cpu.rip, GuestAddr(0x40_2000));
            let saved = &t.state.frames.last().unwrap().cpu;
            assert_eq!(
                (saved.rip, saved.gpr[reg::RAX]),
                if restarted {
                    (GuestAddr(0x40_1000), number)
                } else {
                    (GuestAddr(0x40_1002), Errno(4).to_syscall_return())
                },
                "{number} {restart}"
            );
        }
    }
    #[test]
    fn stop_and_continue_reports() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pid = u64::from(ct.tid);
        // The child stops itself; only WUNTRACED sees it, once.
        syscall(&mut c, &mut ct, &cm, 62, [pid, 19, 0, 0, 0, 0]);
        assert!(c.group.is_stopped());
        assert_eq!(syscall(&mut k, &mut t, &m, 61, [pid, DATA, 1, 0, 0, 0]), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [pid, DATA, 3, 0, 0, 0]),
            pid
        );
        assert_eq!(m.read_u64(GuestAddr(DATA)).unwrap() as u32, 0x137f);
        assert_eq!(syscall(&mut k, &mut t, &m, 61, [pid, DATA, 3, 0, 0, 0]), 0);
        // SIGCONT records a continue: WNOWAIT leaves it, CLD_CONTINUED.
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 18, 0, 0, 0, 0]), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 247, [1, pid, DATA, 0x0100_0009, 0, 0]),
            0
        );
        assert_eq!(m.read_u64(GuestAddr(DATA + 8)).unwrap() as u32, 6);
        assert_eq!(m.read_u64(GuestAddr(DATA + 24)).unwrap() as u32, 18);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [pid, DATA, 9, 0, 0, 0]),
            pid
        );
        assert_eq!(m.read_u64(GuestAddr(DATA)).unwrap() as u32, 0xffff);
        assert_eq!(syscall(&mut k, &mut t, &m, 61, [pid, DATA, 9, 0, 0, 0]), 0);
        // A continue of a running child is no event.
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 18, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 61, [pid, DATA, 9, 0, 0, 0]), 0);
    }
    #[test]
    fn a_sigcont_before_a_taken_stop_signal_stops_ends_the_stop() {
        let (mut k, mut t, m) = setup();
        let (c, ct, _cm) = fork(&mut k, &mut t, &m);
        let pid = u64::from(ct.tid);
        // The child has taken a stop signal in, and SIGCONT comes before it
        // stops, from a process or from outside the emulator: no stop starts,
        // and the parent hears of none.
        for (signal, outside) in (19..=22).flat_map(|n| [(n, false), (n, true)]) {
            let born = crate::signals::generation();
            if outside {
                c.group.send_outside(18).unwrap();
            } else {
                assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, 18, 0, 0, 0, 0]), 0);
            }
            assert!(!k.processes().job_stop(ct.tid, &c.group, signal, born));
            assert!(!c.group.is_stopped(), "signal {signal}, outside {outside}");
            assert_eq!(syscall(&mut k, &mut t, &m, 61, [pid, DATA, 3, 0, 0, 0]), 0);
        }
        // A SIGSTOP sent after the SIGCONT stops it.
        let born = crate::signals::generation();
        k.processes().job_stop(ct.tid, &c.group, 19, born);
        assert!(c.group.is_stopped());
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [pid, DATA, 3, 0, 0, 0]),
            pid
        );
    }
    /// A SIGCONT from outside the emulator that comes as a taken stop signal
    /// is about to stop, past the look for one: it ends the stop.
    #[test]
    fn a_sigcont_from_outside_as_a_stop_begins_leaves_no_stop() {
        let (mut k, mut t, m) = setup();
        let (c, _ct, _cm) = fork(&mut k, &mut t, &m);
        std::thread::scope(|scope| {
            k.processes().locked(|| {
                let sends = scope.spawn(|| c.group.send_outside(18));
                std::thread::sleep(std::time::Duration::from_millis(20));
                assert!(!sends.is_finished(), "it waits for the stop");
                assert!(c.group.job_stop());
            });
        });
        assert!(!c.group.is_stopped());
    }
    /// SIGCONT from a thread to itself, by `tkill`, `tgkill` and
    /// `pidfd_send_signal` with `PIDFD_SIGNAL_THREAD`: the call and its
    /// arguments, whose first may name the pidfd it needs.
    fn self_continues(c: &mut Kernel, ct: &mut Thread, cm: &AddressSpace) -> [(u64, [u64; 6]); 3] {
        let tid = u64::from(ct.tid);
        let pidfd = syscall(c, ct, cm, 434, [tid, 0, 0, 0, 0, 0]);
        [
            (200, [tid, 18, 0, 0, 0, 0]),
            (234, [tid, tid, 18, 0, 0, 0]),
            (424, [pidfd, 18, 0, 1, 0, 0]),
        ]
    }
    #[test]
    fn a_sigcont_to_the_own_process_waits_for_a_stop_that_starts() {
        for case in 0..3 {
            let (mut k, mut t, m) = setup();
            let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
            let (number, arguments) = self_continues(&mut c, &mut ct, &cm)[case];
            let group = Arc::clone(&c.group);
            let processes = k.processes();
            // As `job_stop` has it: under the table's lock it has seen that
            // no SIGCONT took the SIGSTOP away, and the stop is next.
            let born = crate::signals::generation();
            let mut sender = None;
            processes.locked(|| {
                assert!(!group.discarded_since(19, born));
                let (told, done) = std::sync::mpsc::channel();
                sender = Some(std::thread::spawn(move || {
                    let r = syscall(&mut c, &mut ct, &cm, number, arguments);
                    // No one listens once it has waited for the lock.
                    let _ = told.send(());
                    r
                }));
                // Time for a SIGCONT that does not wait for the lock to land.
                let _ = done.recv_timeout(std::time::Duration::from_millis(200));
                assert!(group.job_stop());
            });
            assert_eq!(sender.unwrap().join().unwrap(), 0, "call {number}");
            assert!(!group.is_stopped(), "call {number}");
        }
    }
    #[test]
    fn a_sigcont_to_the_own_process_is_a_continue_its_parent_sees() {
        for case in 0..3 {
            let (mut k, mut t, m) = setup();
            let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
            let pid = u64::from(ct.tid);
            let (number, arguments) = self_continues(&mut c, &mut ct, &cm)[case];
            // Another thread starts the stop as this one still runs.
            let born = crate::signals::generation();
            assert!(k.processes().job_stop(ct.tid, &c.group, 19, born));
            assert_eq!(syscall(&mut c, &mut ct, &cm, number, arguments), 0);
            assert!(!c.group.is_stopped(), "call {number}");
            // WNOHANG, WUNTRACED and WCONTINUED: the continue, no stop.
            assert_eq!(
                syscall(&mut k, &mut t, &m, 61, [pid, DATA, 11, 0, 0, 0]),
                pid,
                "call {number}"
            );
            assert_eq!(
                m.read_u64(GuestAddr(DATA)).unwrap() as u32,
                0xffff,
                "call {number}"
            );
            assert_eq!(syscall(&mut k, &mut t, &m, 61, [pid, DATA, 11, 0, 0, 0]), 0);
        }
    }
    /// A parent and its child, and the host they run on.
    struct ParentAndChild {
        parent: (Kernel, Thread, AddressSpace),
        child: (Box<Kernel>, Thread, Arc<AddressSpace>),
        host: Arc<paludarium_host::testing::RecordingHost>,
    }
    /// A child stopped by SIGSTOP, with a timer set to send SIGCONT to it
    /// (`notify` 0, or 4 for its thread) 1 ms from now, and the mask or
    /// SIGCONT's handler it has.
    fn stopped_with_a_timer(notify: u32, handler: u64, mask: u64) -> ParentAndChild {
        let host = Arc::new(paludarium_host::testing::RecordingHost::new());
        host.set_clock(paludarium_host::ClockId::Monotonic, 1_000_000_000);
        let mut k = Kernel::new(Arc::clone(&host) as Arc<dyn paludarium_host::Host>);
        k.enter_thread(1);
        let (_, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let write = |at: u64, value: u64| cm.write_u64(GuestAddr(DATA + at), value).unwrap();
        // sigaction: the handler, SA_RESTORER, a restorer, no mask.
        for (at, value) in [(0, handler), (8, 0x0400_0000), (16, 0x40_1000), (24, 0)] {
            write(at, value);
        }
        assert_eq!(syscall(&mut c, &mut ct, &cm, 13, [18, DATA, 0, 8, 0, 0]), 0);
        write(0, mask);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 14, [2, DATA, 0, 8, 0, 0]), 0);
        write(0, 7);
        write(8, 18 | u64::from(notify) << 32);
        write(16, u64::from(ct.tid));
        let made = [1, DATA, DATA + 0x40, 0, 0, 0];
        assert_eq!(syscall(&mut c, &mut ct, &cm, 222, made), 0);
        for (at, value) in [(0, 0), (8, 0), (16, 0), (24, 1_000_000)] {
            write(at, value);
        }
        assert_eq!(syscall(&mut c, &mut ct, &cm, 223, [0, 0, DATA, 0, 0, 0]), 0);
        let born = crate::signals::generation();
        assert!(k.processes().job_stop(ct.tid, &c.group, 19, born));
        ParentAndChild {
            parent: (k, t, m),
            child: (c, ct, cm),
            host,
        }
    }
    #[test]
    fn a_timers_sigcont_is_a_continue_the_parent_sees() {
        // Default, ignored, blocked, handled, and to the thread, as the
        // timer-cont guest has them on Linux 7.4; by a thread that waits
        // and by one at a checkpoint.
        for (name, notify, handler, mask) in [
            ("default", 0, 0, 0),
            ("ignored", 0, 1, 0),
            ("blocked", 0, 0, 1 << 17),
            ("handled", 0, 0x40_2000, 0),
            ("thread", 4, 0, 0),
        ] {
            for waits in [false, true] {
                let made = stopped_with_a_timer(notify, handler, mask);
                let (mut k, mut t, m) = made.parent;
                let (mut c, mut ct, cm) = made.child;
                let host = made.host;
                let pid = u64::from(ct.tid);
                // Before the timer's time nothing happens.
                c.group.expire_due(1_000_500_000);
                assert!(c.group.is_stopped(), "{name}");
                host.set_clock(paludarium_host::ClockId::Monotonic, 1_002_000_000);
                if waits {
                    c.group.expire_due(1_002_000_000);
                } else {
                    c.checkpoint(&mut ct, &cm);
                }
                assert!(!c.group.is_stopped(), "{name} {waits}");
                // WNOHANG, WUNTRACED and WCONTINUED: the continue, no stop.
                let wait = [pid, DATA, 11, 0, 0, 0];
                assert_eq!(syscall(&mut k, &mut t, &m, 61, wait), pid, "{name} {waits}");
                assert_eq!(
                    m.read_u64(GuestAddr(DATA)).unwrap() as u32,
                    0xffff,
                    "{name} {waits}"
                );
                assert_eq!(syscall(&mut k, &mut t, &m, 61, wait), 0, "{name} {waits}");
            }
        }
    }
    #[test]
    fn a_sigcont_as_a_childs_exit_signal_is_a_continue_the_parent_sees() {
        // Default, ignored and handled, as the exit-cont guest has them.
        for handler in [0, 1, 0x40_2000] {
            let (mut k, mut t, m) = setup();
            let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
            let pid = u64::from(ct.tid);
            for (at, value) in [(0, handler), (8, 0x0400_0000), (16, 0x40_1000), (24, 0)] {
                cm.write_u64(GuestAddr(DATA + at), value).unwrap();
            }
            let action = [18, DATA, 0, 8, 0, 0];
            assert_eq!(syscall(&mut c, &mut ct, &cm, 13, action), 0);
            // clone with SIGCONT as the exit signal.
            let kid = syscall(&mut c, &mut ct, &cm, 56, [18, 0, 0, 0, 0, 0]);
            let (mut g, mut gt) = c.take_child().unwrap();
            assert_eq!(kid, u64::from(gt.tid));
            let gm = g.take_spawn_memory().unwrap();
            let born = crate::signals::generation();
            assert!(k.processes().job_stop(ct.tid, &c.group, 19, born));
            finish(&mut g, &mut gt, &gm, ExitStatus::Exited(0));
            assert!(!c.group.is_stopped(), "{handler}");
            let wait = [pid, DATA, 11, 0, 0, 0];
            assert_eq!(syscall(&mut k, &mut t, &m, 61, wait), pid, "{handler}");
            assert_eq!(m.read_u64(GuestAddr(DATA)).unwrap() as u32, 0xffff);
            assert_eq!(syscall(&mut k, &mut t, &m, 61, wait), 0, "{handler}");
        }
    }
    #[test]
    fn child_changes_wake_the_waits_for_a_child() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pid = u64::from(ct.tid);
        let processes = k.processes();
        let mut ticket = processes.changed().value();
        // A stop, a continue, any other signal sent with kill (which may
        // interrupt a wait) and the exit each notify the waits.
        for signal in [19, 18, 17] {
            syscall(&mut c, &mut ct, &cm, 62, [pid, signal, 0, 0, 0, 0]);
            assert_ne!(processes.changed().value(), ticket, "signal {signal}");
            ticket = processes.changed().value();
        }
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_ne!(processes.changed().value(), ticket);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [pid, DATA, 0, 0, 0, 0]),
            pid
        );
    }
    #[test]
    fn racing_reapers() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        let processes = k.processes();
        let space = k.pid_space(1);
        let ids = std::thread::scope(|scope| {
            let a = processes.clone();
            let b = processes.clone();
            let (one, two) = (space.clone(), space.clone());
            let first = scope
                .spawn(move || a.reap((1, 1, false), &one, crate::processes::Wanted::Any, EXITS));
            let second = scope
                .spawn(move || b.reap((1, 1, false), &two, crate::processes::Wanted::Any, EXITS));
            [first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(
            ids.iter()
                .filter(|result| matches!(result, Ok(Some(_))))
                .count(),
            1
        );
        assert_eq!(
            ids.iter()
                .filter(|result| **result == Err(Errno(10)))
                .count(),
            1
        );
    }
}
mod limit_permissions {
    use super::*;
    fn become_user(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, uid: u64) {
        assert_eq!(syscall(k, t, m, 117, [uid, uid, uid, 0, 0, 0]), 0);
    }
    /// `prlimit64(pid, RLIMIT_NOFILE, {soft, hard}, NULL)`.
    fn set_limit(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        pid: u64,
        limit: [u64; 2],
    ) -> u64 {
        m.write_u64(GuestAddr(DATA), limit[0]).unwrap();
        m.write_u64(GuestAddr(DATA + 8), limit[1]).unwrap();
        syscall(k, t, m, 302, [pid, 7, DATA, 0, 0, 0])
    }
    fn set_nice(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        which: u64,
        who: u64,
        nice: i64,
    ) -> u64 {
        syscall(k, t, m, 141, [which, who, nice as u64, 0, 0, 0])
    }
    #[test]
    fn a_hard_limit_goes_up_only_with_cap_sys_resource() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        become_user(&mut c, &mut ct, &cm, 2000);
        let eperm = Errno::EPERM.to_syscall_return();
        assert_eq!(set_limit(&mut c, &mut ct, &cm, 0, [512, 2048]), 0);
        assert_eq!(set_limit(&mut c, &mut ct, &cm, 0, [2048, 2048]), 0);
        assert_eq!(set_limit(&mut c, &mut ct, &cm, 0, [1024, 2049]), eperm);
        // A soft limit above the hard one is refused for that first.
        assert_eq!(
            set_limit(&mut c, &mut ct, &cm, 0, [2050, 2049]),
            Errno::EINVAL.to_syscall_return()
        );
        assert_eq!(set_limit(&mut k, &mut t, &m, 0, [1024, 8192]), 0);
    }
    /// Whose thread it is comes before what the mask holds
    /// (`argument-order.c`).
    #[test]
    fn an_affinity_is_its_owner_s_to_change() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let (parent, child) = (u64::from(t.tid), u64::from(ct.tid));
        become_user(&mut c, &mut ct, &cm, 2000);
        let (eperm, einval) = (Errno::EPERM, Errno::EINVAL);
        for (mask, own) in [(1, 0), (0, einval.to_syscall_return())] {
            cm.write_u64(GuestAddr(DATA), mask).unwrap();
            m.write_u64(GuestAddr(DATA), mask).unwrap();
            let mut set = |pid| syscall(&mut c, &mut ct, &cm, 203, [pid, 8, DATA, 0, 0, 0]);
            assert_eq!([0, child].map(&mut set), [own; 2]);
            assert_eq!(set(parent), eperm.to_syscall_return());
            let by_root = syscall(&mut k, &mut t, &m, 203, [child, 8, DATA, 0, 0, 0]);
            assert_eq!(by_root, own);
        }
    }
    #[test]
    fn another_process_limits_need_its_ids_before_anything_else() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let target = u64::from(ct.tid);
        become_user(&mut c, &mut ct, &cm, 3000);
        let (mut s, mut st, sm) = fork(&mut k, &mut t, &m);
        become_user(&mut s, &mut st, &sm, 2000);
        let eperm = Errno::EPERM.to_syscall_return();
        assert_eq!(set_limit(&mut s, &mut st, &sm, target, [256, 1024]), eperm);
        assert_eq!(
            syscall(&mut s, &mut st, &sm, 302, [target, 7, 0, DATA, 0, 0]),
            eperm
        );
        assert_eq!(
            syscall(&mut s, &mut st, &sm, 302, [target, 99, 0, DATA, 0, 0]),
            eperm
        );
        assert_eq!(
            syscall(&mut s, &mut st, &sm, 302, [0, 99, 0, DATA, 0, 0]),
            Errno::EINVAL.to_syscall_return()
        );
        assert_eq!(set_limit(&mut k, &mut t, &m, target, [256, 1024]), 0);
    }
    #[test]
    fn a_thread_id_names_its_process_and_its_own_ids() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let leader = u64::from(ct.tid);
        let tid = syscall(&mut c, &mut ct, &cm, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut w, mut wt) = c.take_child().unwrap();
        become_user(&mut w, &mut wt, &cm, 2000);
        let (mut s, mut st, sm) = fork(&mut k, &mut t, &m);
        become_user(&mut s, &mut st, &sm, 2000);
        let eperm = Errno::EPERM.to_syscall_return();
        assert_eq!(
            syscall(&mut s, &mut st, &sm, 302, [tid, 7, 0, DATA, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut s, &mut st, &sm, 302, [leader, 7, 0, DATA, 0, 0]),
            eperm
        );
        // The thread by its own ID is itself; by the leader's it is not.
        assert_eq!(
            syscall(&mut w, &mut wt, &cm, 302, [tid, 7, 0, DATA, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut w, &mut wt, &cm, 302, [leader, 7, 0, DATA, 0, 0]),
            eperm
        );
        assert_eq!(set_nice(&mut s, &mut st, &sm, 0, tid, 3), 0);
        assert_eq!(set_nice(&mut s, &mut st, &sm, 0, leader, 3), eperm);
    }
    #[test]
    fn lowering_nice_needs_room_in_the_targets_limit_or_cap_sys_nice() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let target = u64::from(ct.tid);
        become_user(&mut c, &mut ct, &cm, 2000);
        let (mut s, mut st, sm) = fork(&mut k, &mut t, &m);
        become_user(&mut s, &mut st, &sm, 2000);
        let eacces = Errno::EACCES.to_syscall_return();
        assert_eq!(set_nice(&mut s, &mut st, &sm, 0, target, 5), 0);
        assert_eq!(set_nice(&mut s, &mut st, &sm, 0, target, 5), 0);
        assert_eq!(set_nice(&mut s, &mut st, &sm, 0, target, 4), eacces);
        // RLIMIT_NICE 30 of the target allows nice -10, whatever the sender's.
        m.write_u64(GuestAddr(DATA), 30).unwrap();
        m.write_u64(GuestAddr(DATA + 8), 30).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 302, [target, 13, DATA, 0, 0, 0]),
            0
        );
        assert_eq!(set_nice(&mut s, &mut st, &sm, 0, target, -10), 0);
        assert_eq!(set_nice(&mut s, &mut st, &sm, 0, target, -11), eacces);
        assert_eq!(set_nice(&mut k, &mut t, &m, 0, target, -20), 0);
    }
    #[test]
    fn prio_user_finds_the_real_user_id_and_a_refusal_wins() {
        let (mut k, mut t, m) = setup();
        let (mut a, mut at, am) = fork(&mut k, &mut t, &m);
        become_user(&mut a, &mut at, &am, 2000);
        let (mut b, mut bt, bm) = fork(&mut k, &mut t, &m);
        // Effective 2000, real 3000: not user 2000.
        assert_eq!(
            syscall(&mut b, &mut bt, &bm, 117, [3000, 2000, 3000, 0, 0, 0]),
            0
        );
        let (a_id, b_id) = (u64::from(at.tid), u64::from(bt.tid));
        assert_eq!(set_nice(&mut k, &mut t, &m, 2, 2000, 5), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 140, [0, a_id, 0, 0, 0, 0]), 15);
        assert_eq!(syscall(&mut k, &mut t, &m, 140, [0, b_id, 0, 0, 0, 0]), 20);
        assert_eq!(
            set_nice(&mut k, &mut t, &m, 2, 4000, 5),
            Errno(3).to_syscall_return()
        );
        // Who 0 is the caller's real user ID.
        assert_eq!(syscall(&mut a, &mut at, &am, 140, [2, 0, 0, 0, 0, 0]), 15);
        // In one group, the thread it may change changes though another refuses.
        let (mut o, mut ot, om) = fork(&mut k, &mut t, &m);
        become_user(&mut o, &mut ot, &om, 4000);
        let other = u64::from(ot.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 109, [a_id, a_id, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 109, [other, a_id, 0, 0, 0, 0]),
            0
        );
        let (mut s, mut st, sm) = fork(&mut k, &mut t, &m);
        become_user(&mut s, &mut st, &sm, 2000);
        assert_eq!(
            set_nice(&mut s, &mut st, &sm, 1, a_id, 7),
            Errno::EPERM.to_syscall_return()
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 140, [0, a_id, 0, 0, 0, 0]), 13);
        assert_eq!(syscall(&mut k, &mut t, &m, 140, [0, other, 0, 0, 0, 0]), 20);
        // The refusal stands though a later thread changes.
        assert_eq!(
            set_nice(&mut o, &mut ot, &om, 1, a_id, 9),
            Errno::EPERM.to_syscall_return()
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 140, [0, other, 0, 0, 0, 0]), 11);
    }
}
mod signal_permissions {
    use super::*;
    /// `setresuid` for thread `t`.
    fn become_user(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, uid: u64) {
        assert_eq!(syscall(k, t, m, 117, [uid, uid, uid, 0, 0, 0]), 0);
    }
    #[test]
    fn a_process_of_another_user_refuses_its_signal() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let child = u64::from(ct.tid);
        become_user(&mut c, &mut ct, &cm, 3000);
        let (mut s, mut st, sm) = fork(&mut k, &mut t, &m);
        become_user(&mut s, &mut st, &sm, 2000);
        let eperm = Errno::EPERM.to_syscall_return();
        assert_eq!(
            syscall(&mut s, &mut st, &sm, 62, [child, 0, 0, 0, 0, 0]),
            eperm
        );
        // An invalid signal is refused for that first.
        assert_eq!(
            syscall(&mut s, &mut st, &sm, 62, [child, 65, 0, 0, 0, 0]),
            Errno::EINVAL.to_syscall_return()
        );
        // Its session lets SIGCONT through, and root may send anything.
        assert_eq!(
            syscall(&mut s, &mut st, &sm, 62, [child, 18, 0, 0, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [child, 0, 0, 0, 0, 0]), 0);
        // A process of the same user may, through an ID `setresuid` recorded
        // and a `fork` passed on.
        let (mut o, mut ot, om) = fork(&mut c, &mut ct, &cm);
        assert_eq!(syscall(&mut o, &mut ot, &om, 62, [child, 0, 0, 0, 0, 0]), 0);
        let forked = u64::from(ot.tid);
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 62, [forked, 0, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut s, &mut st, &sm, 62, [forked, 0, 0, 0, 0, 0]),
            eperm
        );
        // Its own process, whoever that is.
        let own = u64::from(st.tid);
        assert_eq!(syscall(&mut s, &mut st, &sm, 62, [own, 0, 0, 0, 0, 0]), 0);
    }
    #[test]
    fn exec_records_the_ids_it_gives() {
        let (mut k, mut t, m) = exec_setup();
        k.files
            .fs()
            .whole()
            .set_owner(b"/child", true, Some(3000), None)
            .unwrap();
        k.files.fs().whole().set_mode(b"/child", 0o4755).unwrap();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let child = u64::from(ct.tid);
        become_user(&mut c, &mut ct, &cm, 2000);
        let (mut s, mut st, sm) = fork(&mut k, &mut t, &m);
        become_user(&mut s, &mut st, &sm, 3000);
        let eperm = Errno::EPERM.to_syscall_return();
        assert_eq!(
            syscall(&mut s, &mut st, &sm, 62, [child, 0, 0, 0, 0, 0]),
            eperm
        );
        // The set-user-ID program's owner is now the saved ID.
        cm.write(GuestAddr(DATA), b"/child\0").unwrap();
        assert_eq!(syscall(&mut c, &mut ct, &cm, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut s, &mut st, &sm, 62, [child, 0, 0, 0, 0, 0]), 0);
    }
}
fn exec_setup() -> (Kernel, Thread, AddressSpace) {
    let (mut k, t, m) = setup();
    let mut fs = paludarium_vfs::MemFs::new();
    fs.add_file(paludarium_vfs::GuestFile::new(
        "/child",
        paludarium_loader::testing::tiny_exec(&[0x90], b""),
    ))
    .unwrap();
    fs.add_file(paludarium_vfs::GuestFile::new("/bad", b"bad".to_vec()))
        .unwrap();
    k = k.with_file_system(Arc::new(fs));
    m.write(GuestAddr(DATA), b"/child\0").unwrap();
    (k, t, m)
}
mod exec {
    use super::*;
    /// A running program keeps the credentials from before its exec, which
    /// opened it, and their keyrings: until the next exec or the process's
    /// end, and in a `fork`ed child, which shares the program, too.
    #[test]
    fn a_program_keeps_the_keyrings_of_the_credentials_that_opened_it() {
        const CHILD: [u64; 6] = [DATA, 0, 0, 0, 0, 0];
        let (mut k, mut t, m) = exec_setup();
        // KEYCTL_JOIN_SESSION_KEYRING of a new one.
        assert!(syscall(&mut k, &mut t, &m, 250, [1, 0, 0, 0, 0, 0]) as i64 > 0);
        let before = k.group.keyrings(t.tid);
        assert_eq!(before.holders(), 2);
        assert_eq!(syscall(&mut k, &mut t, &m, 59, CHILD), 0);
        // The thread has new ones; the program holds the old.
        assert!(!before.same(&k.group.keyrings(t.tid)));
        assert_eq!(before.holders(), 2);
        let (c, ct, _) = fork(&mut k, &mut t, &m);
        let first = k.group.keyrings(t.tid);
        assert!(!first.same(&c.group.keyrings(ct.tid)));
        assert_eq!(syscall(&mut k, &mut t, &m, 59, CHILD), 0);
        assert_eq!(before.holders(), 2, "the child still runs it");
        // As the exit of its last thread does.
        c.group.release_program();
        assert_eq!(before.holders(), 1);
        assert_eq!(first.holders(), 2);
        k.group.release_program();
        assert_eq!(first.holders(), 1);
    }
    /// The strings an exec copies are bounded by the caller's
    /// `RLIMIT_STACK` as Linux's `bprm_stack_limits` bounds them: a quarter
    /// of it, at most 6 MiB and at least 128 KiB, less a pointer for each
    /// string, its name, the environment and the arguments counted.
    #[test]
    fn an_exec_bounds_its_strings_by_the_callers_stack_limit() {
        const LONGEST: u64 = 32 * 4096 - 1;
        let (mut k, mut t, m) = exec_setup();
        let args = 0x5000_0000;
        assert_eq!(
            syscall(&mut k, &mut t, &m, 9, [args, 0x42000, 3, 0x32, u64::MAX, 0]),
            args
        );
        let (long, last, vector, limit) = (args + 0x1000, args + 0x21000, args, args + 0x800);
        m.write(GuestAddr(long), &vec![b'x'; LONGEST as usize])
            .unwrap();
        let set = |k: &mut Kernel, t: &mut Thread, soft: u64| {
            m.write_u64(GuestAddr(limit), soft).unwrap();
            m.write_u64(GuestAddr(limit + 8), u64::MAX).unwrap();
            assert_eq!(syscall(k, t, &m, 302, [0, 3, limit, 0, 0, 0]), 0);
        };
        // `count` strings of the longest length each, the last of `tail`.
        let exec = |k: &mut Kernel, t: &mut Thread, count: u64, tail: u64| {
            for index in 0..count - 1 {
                m.write_u64(GuestAddr(vector + index * 8), long).unwrap();
            }
            m.write(GuestAddr(last), &vec![b'y'; tail as usize])
                .unwrap();
            m.write(GuestAddr(last + tail), &[0]).unwrap();
            m.write_u64(GuestAddr(vector + (count - 1) * 8), last)
                .unwrap();
            m.write_u64(GuestAddr(vector + count * 8), 0).unwrap();
            syscall(k, t, &m, 59, [DATA, vector, 0, 0, 0, 0])
        };
        // 8 MiB gives 2 MiB, which 16 strings, their pointers and the name
        // `/child` fill to the byte.
        let room = (2 << 20) - 16 * 8 - 7 - 15 * (LONGEST + 1) - 1;
        assert_eq!(
            exec(&mut k, &mut t, 16, room + 1),
            Errno(7).to_syscall_return()
        );
        assert_eq!(exec(&mut k, &mut t, 16, room), 0);
        assert!(k.take_exec_memory().is_some());
        // 32 MiB gives 6 MiB at most, more than 2.
        assert_eq!(exec(&mut k, &mut t, 24, 10), Errno(7).to_syscall_return());
        set(&mut k, &mut t, 32 << 20);
        assert_eq!(exec(&mut k, &mut t, 24, 10), 0);
        assert!(k.take_exec_memory().is_some());
        // 256 KiB gives the 128 KiB every exec has (`ARG_MAX`), not 64.
        set(&mut k, &mut t, 256 << 10);
        let room = (128 << 10) - 8 - 7 - 1;
        assert_eq!(
            exec(&mut k, &mut t, 1, room + 1),
            Errno(7).to_syscall_return()
        );
        assert_eq!(exec(&mut k, &mut t, 1, room), 0);
    }

    /// Landlock's check of an exec (`hook_file_open`) is of the program a
    /// path reaches, through `/proc/self/exe` too: a rule on `/proc` or a
    /// directory in it lets none run, and a rule made through
    /// `/proc/self/exe`, which an `O_PATH` open follows, is the program's
    /// own.
    #[test]
    fn landlock_checks_the_program_a_proc_link_leads_to() {
        // A system call with its leading arguments, the rest zero.
        let call = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, nr, lead: &[u64]| {
            let mut args = [0; 6];
            args[..lead.len()].copy_from_slice(lead);
            syscall(k, t, m, nr, args)
        };
        for (rule, runs) in [
            ("/proc", false),
            ("/proc/self", false),
            ("/", true),
            ("/proc/self/exe", true),
        ] {
            let (mut k, mut t, m) = exec_setup();
            assert_eq!(call(&mut k, &mut t, &m, 59, &[DATA]), 0);
            let _ = k.take_exec_memory();
            // A layer that handles EXECUTE and READ_FILE, with one rule.
            let attr = DATA + 0x100;
            m.write_u64(GuestAddr(attr), 5).unwrap();
            let ruleset = call(&mut k, &mut t, &m, 444, &[attr, 8]);
            m.write(GuestAddr(DATA + 0x200), format!("{rule}\0").as_bytes())
                .unwrap();
            let dir = call(&mut k, &mut t, &m, 2, &[DATA + 0x200, 0o10_000_000]);
            m.write(GuestAddr(attr + 8), &(dir as u32).to_le_bytes())
                .unwrap();
            assert_eq!(call(&mut k, &mut t, &m, 445, &[ruleset, 1, attr]), 0);
            assert_eq!(call(&mut k, &mut t, &m, 446, &[ruleset]), 0);
            let want = if runs {
                0
            } else {
                Errno::EACCES.to_syscall_return()
            };
            m.write(GuestAddr(DATA + 0x300), b"/proc/self/exe\0")
                .unwrap();
            assert_eq!(
                call(&mut k, &mut t, &m, 59, &[DATA + 0x300]),
                want,
                "{rule}"
            );
            let _ = k.take_exec_memory();
            m.write(GuestAddr(DATA), b"/child\0").unwrap();
            assert_eq!(call(&mut k, &mut t, &m, 59, &[DATA]), want, "{rule}");
        }
    }

    /// A time namespace has a `[vvar]` page of its own, its page 0, shared
    /// by the processes in it and counted by how many map it, as Linux
    /// master's: a fork that enters a new time namespace starts with none of
    /// `[vvar]` in (`vdso_join_timens`), page 0 brings page 1 (the machine's
    /// time data) in with it, and page 0 is private to the only process
    /// that maps it, shared (with its share of `Pss`) by two. The process
    /// that made the namespace is not in it, and keeps the machine's.
    #[test]
    fn a_time_namespace_has_a_vvar_page_of_its_own() {
        const SHIFT: u32 = paludarium_mmu::Usage::PSS_SHIFT;
        // Arguments that are all zero past the first two.
        let two = |first: u64, second: u64| {
            let mut args = [0; 6];
            args[..2].copy_from_slice(&[first, second]);
            args
        };
        let (mut k, mut t, m) = exec_setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 59, two(DATA, 0)), 0);
        let m = k.take_exec_memory().unwrap();
        let vvar = m.vdso().unwrap() - 6 * PAGE_SIZE;
        let page = |n: u64| vvar + n * PAGE_SIZE;
        // Pages in, shared clean, private clean and Pss in bytes.
        let usage = |m: &AddressSpace, n: u64| {
            let u = m.view().usage(page(n), page(n + 1)).unwrap();
            (u.resident, u.shared_clean, u.private_clean, u.pss >> SHIFT)
        };
        let exclusive =
            |m: &AddressSpace, n: u64| m.view().pagemap(page(n), 1).unwrap()[0] >> 56 & 1;
        const MACHINE: (u64, u64, u64, u64) = (1, 1, 0, 0);
        m.read(GuestAddr(page(0)), &mut [0]).unwrap();
        m.read(GuestAddr(page(2)), &mut [0]).unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 272, two(0x80, 0)), 0);
        let (mut a, mut at, am) = fork(&mut k, &mut t, &m);
        // Joining the namespace emptied the child's `[vvar]`.
        for n in 0..4 {
            assert_eq!(usage(&am, n).0, 0, "page {n}");
        }
        am.read(GuestAddr(page(0)), &mut [0]).unwrap();
        assert_eq!(usage(&am, 0), (1, 0, 1, PAGE_SIZE));
        assert_eq!(exclusive(&am, 0), 1);
        assert_eq!(usage(&am, 1), MACHINE);
        // A second process in the namespace shares it.
        let (mut b, mut bt, bm) = fork(&mut a, &mut at, &am);
        assert_eq!(usage(&am, 0), (1, 1, 0, PAGE_SIZE / 2));
        assert_eq!(usage(&bm, 0), (1, 1, 0, PAGE_SIZE / 2));
        assert_eq!(exclusive(&am, 0), 0);
        finish(&mut b, &mut bt, &bm, ExitStatus::Exited(0));
        drop(bm);
        assert_eq!(usage(&am, 0), (1, 0, 1, PAGE_SIZE));
        // The unsharer stays in the first namespace.
        assert_eq!(usage(&m, 0), MACHINE);
        assert_eq!(usage(&m, 2), MACHINE);
        // Until it enters the namespace by `setns`, which empties its
        // `[vvar]` too; its page 0 is then the one the child maps.
        let scratch = syscall(&mut k, &mut t, &m, 9, [0, PAGE_SIZE, 3, 0x22, u64::MAX, 0]);
        let path = format!("/proc/{}/ns/time\0", at.tid);
        m.write(GuestAddr(scratch), path.as_bytes()).unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, two(scratch, 0));
        assert_eq!(syscall(&mut k, &mut t, &m, 308, two(fd, 0x80)), 0);
        for n in 0..4 {
            assert_eq!(usage(&m, n).0, 0, "page {n}");
        }
        m.read(GuestAddr(page(0)), &mut [0]).unwrap();
        assert_eq!(usage(&m, 0), (1, 1, 0, PAGE_SIZE / 2));
        assert_eq!(usage(&am, 0), (1, 1, 0, PAGE_SIZE / 2));
    }

    /// An exec keeps a thread's time stamp counter off, as Linux keeps
    /// `TIF_NOTSC`.
    #[test]
    fn an_exec_keeps_the_time_stamp_counter_off() {
        for off in [false, true] {
            let (mut k, mut t, m) = exec_setup();
            let mut args = [0; 6];
            args[..2].copy_from_slice(&[26, if off { 2 } else { 1 }]);
            assert_eq!(syscall(&mut k, &mut t, &m, 157, args), 0);
            args[..2].copy_from_slice(&[DATA, 0]);
            assert_eq!(syscall(&mut k, &mut t, &m, 59, args), 0);
            assert_eq!(t.cpu.tsc_faults, off);
        }
    }

    /// The vDSO's clock functions make their system calls, as Linux's do
    /// on a machine whose clocksource the vDSO cannot read: with the time
    /// stamp counter off they do not fault, and strict mode kills the
    /// thread at the call.
    #[test]
    fn the_vdso_clocks_call_the_kernel_with_the_counter_off() {
        let image = paludarium_loader::vdso::image();
        for (name, number) in [("clock_gettime", 228), ("gettimeofday", 96)] {
            let at = paludarium_loader::vdso::symbol(image, &format!("__vdso_{name}"), "LINUX_2.6")
                .unwrap();
            for strict in [false, true] {
                let (mut k, mut t, m) = exec_setup();
                let mut args = [0; 6];
                args[0] = DATA;
                assert_eq!(syscall(&mut k, &mut t, &m, 59, args), 0);
                let m = k.take_exec_memory().unwrap();
                let (option, mode) = if strict { (22, 1) } else { (26, 2) };
                args[..2].copy_from_slice(&[option, mode]);
                assert_eq!(syscall(&mut k, &mut t, &m, 157, args), 0);
                assert!(t.cpu.tsc_faults);
                t.cpu.rip = GuestAddr(m.vdso().unwrap() + at);
                let reason = paludarium_cpu::run(&mut t.cpu, &m, 16);
                assert!(
                    matches!(reason, ExitReason::Syscall { .. }),
                    "{name}: {reason:?}"
                );
                assert_eq!(t.cpu.gpr[reg::RAX], number, "{name}");
                if strict {
                    let next = k.handle(&mut t, &m, reason);
                    assert_eq!(next, Next::Exit(ExitStatus::Signaled(9)), "{name}");
                }
            }
        }
    }

    /// An exec without arguments is given an empty one (`argc` 1), as Linux
    /// gives it since `do_execveat_common` adds it.
    #[test]
    fn an_exec_without_arguments_is_given_an_empty_one() {
        let (mut k, mut t, m) = exec_setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        let em = k.take_exec_memory().unwrap();
        let sp = t.cpu.gpr[reg::RSP];
        assert_eq!(em.read_u64(GuestAddr(sp)), Ok(1));
        let first = em.read_u64(GuestAddr(sp + 8)).unwrap();
        let mut byte = [1];
        em.read(GuestAddr(first), &mut byte).unwrap();
        assert_eq!(byte, [0]);
        assert_eq!(em.read_u64(GuestAddr(sp + 16)), Ok(0));
    }

    #[test]
    fn exec_applies_the_layout_flags_of_the_personality() {
        // ADDR_COMPAT_LAYOUT: mappings go up from TASK_UNMAPPED_BASE.
        let (mut k, mut t, m) = exec_setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 135, [0x20_0000, 0, 0, 0, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        let em = k.take_exec_memory().unwrap();
        assert_eq!(em.bottom_up(), Some(0x2aaa_aaaa_b000));
        let first = syscall(&mut k, &mut t, &em, 9, [0, 4096, 3, 0x22, u64::MAX, 0]);
        let second = syscall(&mut k, &mut t, &em, 9, [0, 4096, 3, 0x22, u64::MAX, 0]);
        // The vDSO and its data took the first nine pages at exec.
        assert_eq!((first, second), (0x2aaa_aaab_4000, 0x2aaa_aaab_5000));
        // The flag stays for the next exec; without it, top-down again.
        assert_eq!(
            syscall(&mut k, &mut t, &em, 135, [0, 0, 0, 0, 0, 0]),
            0x20_0000
        );
        em.map_shared(
            Some(GuestAddr(DATA)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        em.write(GuestAddr(DATA), b"/child\0").unwrap();
        assert_eq!(syscall(&mut k, &mut t, &em, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        assert_eq!(k.take_exec_memory().unwrap().bottom_up(), None);
        // MMAP_PAGE_ZERO: page 0, read and execute, for root.
        let (mut k, mut t, m) = exec_setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 135, [0x10_0000, 0, 0, 0, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        let em = k.take_exec_memory().unwrap();
        let zero = em.mappings().find(|mapping| mapping.start.0 == 0).unwrap();
        assert_eq!(
            (zero.length, zero.prot),
            (4096, Prot::READ.union(Prot::EXEC))
        );
        // A user without CAP_SYS_RAWIO gets none.
        let (mut k, mut t, m) = exec_setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 135, [0x10_0000, 0, 0, 0, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        let em = k.take_exec_memory().unwrap();
        assert!(em.mappings().all(|mapping| mapping.start.0 != 0));
    }
    #[test]
    fn scheduling_attributes_pass_to_children_as_sched_fork_has_them() {
        let (mut k, mut t, m) = setup();
        k.group.register(1, Arc::new(SignalInbox::default()));
        let attributes = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace| {
            let policy = syscall(k, t, m, 145, [0; 6]);
            assert_eq!(syscall(k, t, m, 143, [0, DATA, 0, 0, 0, 0]), 0);
            (
                policy,
                m.read_value(GuestAddr(DATA), 4).unwrap(),
                syscall(k, t, m, 140, [0; 6]),
            )
        };
        // SCHED_FIFO 5 and nice -5 pass on.
        m.write(GuestAddr(DATA + 0x80), &5u32.to_le_bytes())
            .unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 141, [0, 0, (-5i64) as u64, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 144, [0, 1, DATA + 0x80, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 251, [1, 0, 3 << 13, 0, 0, 0]),
            0
        );
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(attributes(&mut c, &mut ct, &cm), (1, 5, 25));
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 252, [1, 0, 0, 0, 0, 0]),
            3 << 13
        );
        // With SCHED_RESET_ON_FORK the child is a normal task with nice 0,
        // and the flag is gone.
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                144,
                [0, 0x4000_0001, DATA + 0x80, 0, 0, 0]
            ),
            0
        );
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(attributes(&mut c, &mut ct, &cm), (0, 0, 20));
        assert_eq!(attributes(&mut k, &mut t, &m), (0x4000_0001, 5, 25));
        // A priority of the class none does not pass on.
        assert_eq!(syscall(&mut k, &mut t, &m, 251, [1, 0, 0, 0, 0, 0]), 0);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 252, [1, 0, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 252, [1, 0, 0, 0, 0, 0]), 0);
    }
    /// An x86-64 ELF file of type `e_type` whose `phnum` program headers of
    /// `phentsize` bytes start at 64, the first of type `first` naming
    /// `/i` at 1024 when it is `PT_INTERP`.
    fn elf(e_type: u16, phentsize: u16, phnum: u16, first: u32) -> Vec<u8> {
        let mut file = vec![0; 2048];
        file[..4].copy_from_slice(b"\x7fELF");
        file[16..18].copy_from_slice(&e_type.to_le_bytes());
        file[18..20].copy_from_slice(&62u16.to_le_bytes());
        file[32..40].copy_from_slice(&64u64.to_le_bytes());
        file[54..56].copy_from_slice(&phentsize.to_le_bytes());
        file[56..58].copy_from_slice(&phnum.to_le_bytes());
        file[64..68].copy_from_slice(&first.to_le_bytes());
        file[72..80].copy_from_slice(&1024u64.to_le_bytes());
        file[96..104].copy_from_slice(&3u64.to_le_bytes());
        file[1024..1027].copy_from_slice(b"/i\0");
        file
    }
    fn reads(file: &[u8], interpreter: bool) -> Vec<usize> {
        let mut head = [0; 256];
        head.copy_from_slice(&file[..256]);
        let read = |at, out: &mut [u8]| crate::processes::bytes_at(file, at, out);
        if interpreter {
            crate::processes::interpreter_reads(&head, &read)
        } else {
            crate::processes::elf_reads(&head, &read)
        }
    }
    #[test]
    fn exec_reads_an_elf_file_as_load_elf_binary_does() {
        // The program headers, then the interpreter's name, each whole.
        assert_eq!(reads(&elf(3, 56, 2, 3), false), [112, 3]);
        assert_eq!(reads(&elf(2, 56, 2, 1), false), [112]);
        // No read of headers it does not take.
        assert_eq!(reads(&elf(1, 56, 2, 3), false), [0; 0]);
        assert_eq!(reads(&elf(3, 32, 2, 3), false), [0; 0]);
        assert_eq!(reads(&elf(3, 56, 0, 3), false), [0; 0]);
        // A short read of the program headers ends the load.
        assert_eq!(reads(&elf(3, 56, 100, 3)[..256], false), [192]);
        // A read past the end reads nothing, but is made.
        let mut far = elf(3, 56, 2, 3);
        far[32..40].copy_from_slice(&(1u64 << 40).to_le_bytes());
        assert_eq!(reads(&far, false), [0]);
        // One at a position past `i64::MAX`, or ending past it, is refused
        // before it is made (`rw_verify_area`).
        far[32..40].copy_from_slice(&(1u64 << 63).to_le_bytes());
        assert_eq!(reads(&far, false), [0; 0]);
        far[32..40].copy_from_slice(&(i64::MAX as u64 - 100).to_le_bytes());
        assert_eq!(reads(&far, false), [0; 0]);
        let mut name_far = elf(3, 56, 2, 3);
        name_far[72..80].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(reads(&name_far, false), [112]);
        // The interpreter's program headers, whatever its type.
        assert_eq!(reads(&elf(1, 56, 2, 3), true), [112]);
        assert_eq!(reads(&elf(1, 32, 2, 3), true), [0; 0]);
        let mut script = elf(3, 56, 2, 3);
        script[..4].copy_from_slice(b"#!/b");
        assert_eq!(reads(&script, true), [0; 0]);
    }
    /// `load_script`'s view of a first line.
    fn parsed(line: &[u8]) -> Result<Option<crate::processes::Script>, Errno> {
        let mut head = [0; 256];
        head[..line.len()].copy_from_slice(line);
        crate::processes::script_interpreter(&head)
    }
    #[test]
    fn a_first_line_names_an_interpreter_and_one_argument() {
        const ENOEXEC: Errno = Errno(8);
        let some = |name: &[u8], argument: Option<&[u8]>| {
            Ok(Some((name.to_vec(), argument.map(<[u8]>::to_vec))))
        };
        assert_eq!(parsed(b"#!/i\nrest"), some(b"/i", None));
        assert_eq!(parsed(b"#! \t/i\t a  b \t\n"), some(b"/i", Some(b"a  b")));
        assert_eq!(parsed(b"#!/i"), some(b"/i", None));
        assert_eq!(parsed(b"#!/i a"), some(b"/i", Some(b"a")));
        // Past the blanks a line with no newline has the rest of the buffer.
        assert_eq!(parsed(b"#!/i  "), some(b"/i", Some(b"")));
        assert_eq!(parsed(b"#!/i\0 a\n"), some(b"/i", None));
        assert_eq!(parsed(b"#!/i a\0b\n"), some(b"/i", Some(b"a")));
        assert_eq!(parsed(b"#!/i\r\n"), some(b"/i\r", None));
        // No name, or none it can tell is whole.
        assert_eq!(parsed(b"#!\n"), Err(ENOEXEC));
        assert_eq!(parsed(b"#!  \t\n"), Err(ENOEXEC));
        assert_eq!(parsed(b"#!"), some(b"", None));
        assert_eq!(parsed(&[b' '; 256][..]), Ok(None));
        let mut blanks = [b' '; 256];
        blanks[..2].copy_from_slice(b"#!");
        assert_eq!(parsed(&blanks), Err(ENOEXEC));
        let mut name = [b'x'; 256];
        name[..2].copy_from_slice(b"#!");
        assert_eq!(parsed(&name), Err(ENOEXEC));
        // The last byte of the buffer does not count, even a newline there.
        let mut cut = [b'x'; 256];
        cut[..5].copy_from_slice(b"#!/i ");
        cut[255] = b'\n';
        let (_, argument) = parsed(&cut).unwrap().unwrap();
        assert_eq!(argument.unwrap().len(), 250);
        // ... nor a terminator there.
        let mut last = [b'x'; 256];
        last[..2].copy_from_slice(b"#!");
        last[255] = b' ';
        assert_eq!(parsed(&last), Err(ENOEXEC));
        // Anything else is no script.
        assert_eq!(parsed(b"#"), Ok(None));
        assert_eq!(parsed(b""), Ok(None));
        assert_eq!(parsed(b"!#/i\n"), Ok(None));
    }
    /// `exec_setup` with these files, executable.
    fn with_scripts(files: &[(&str, &[u8])]) -> (Kernel, Thread, AddressSpace) {
        let (mut k, t, m) = setup();
        let mut fs = paludarium_vfs::MemFs::new();
        fs.add_file(paludarium_vfs::GuestFile::new(
            "/child",
            paludarium_loader::testing::tiny_exec(&[0x90], b""),
        ))
        .unwrap();
        for (name, bytes) in files {
            fs.add_file(paludarium_vfs::GuestFile::new(*name, bytes.to_vec()))
                .unwrap();
        }
        k = k.with_file_system(Arc::new(fs));
        (k, t, m)
    }
    fn run(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, path: &[u8]) -> u64 {
        let mut name = path.to_vec();
        name.push(0);
        m.write(GuestAddr(DATA), &name).unwrap();
        syscall(k, t, m, 59, [DATA, 0, 0, 0, 0, 0])
    }
    /// Reads the strings of the new image's stack: argc, then argv.
    fn arguments(k: &mut Kernel) -> Vec<Vec<u8>> {
        let memory = k.take_exec_memory().expect("an image");
        let sp = k.group.start_stack();
        let argc = memory.read_u64(GuestAddr(sp)).unwrap();
        (0..argc)
            .map(|i| {
                let mut at = memory.read_u64(GuestAddr(sp + 8 + 8 * i)).unwrap();
                let mut string = Vec::new();
                loop {
                    let mut byte = [0];
                    memory.read(GuestAddr(at), &mut byte).unwrap();
                    if byte[0] == 0 {
                        return string;
                    }
                    string.push(byte[0]);
                    at += 1;
                }
            })
            .collect()
    }
    /// A program that asks for the interpreter `path`.
    fn asks_for(path: &[u8]) -> Vec<u8> {
        let mut image = paludarium_loader::testing::tiny_exec(&[0x90], b"");
        // Turn its data segment's header into a PT_INTERP that names `path`,
        // at the end of the file.
        let offset = image.len() as u64;
        image.extend_from_slice(path);
        let header = 64 + 56;
        image[header..header + 4].copy_from_slice(&3u32.to_le_bytes());
        image[header + 8..header + 16].copy_from_slice(&offset.to_le_bytes());
        let size = (path.len() as u64).to_le_bytes();
        image[header + 32..header + 40].copy_from_slice(&size);
        image[header + 40..header + 48].copy_from_slice(&size);
        image
    }
    #[test]
    fn execs_reads_of_its_files_count_in_io() {
        let mut linker = paludarium_loader::testing::tiny_exec(&[0x90], b"");
        linker[16] = 3;
        let via_ld = asks_for(b"/ld\0");
        let (mut k, mut t, m) = with_scripts(&[
            ("/ok", &via_ld),
            ("/ld", &linker),
            ("/s", b"#!/child\n"),
            ("/text", b"#!/bad\n"),
            ("/bad", b"bad"),
        ]);
        let counted = |k: &mut Kernel, t: &mut Thread, path: &[u8], ret: u64| {
            let before = k.group.io(Some(t.tid));
            assert_eq!(run(k, t, &m, path), ret);
            let after = k.group.io(Some(t.tid));
            (after.rchar - before.rchar, after.syscr - before.syscr)
        };
        // The script's first bytes, then its interpreter's 256, and that
        // one's two program headers.
        assert_eq!(counted(&mut k, &mut t, b"/s", 0), (9 + 256 + 112, 3));
        // The program's first bytes, its program headers and its
        // interpreter's name; the interpreter's ELF header and its program
        // headers.
        assert_eq!(
            counted(&mut k, &mut t, b"/ok", 0),
            (256 + 112 + 4 + 64 + 112, 5)
        );
        // A failed exec counts what it read.
        assert_eq!(
            counted(&mut k, &mut t, b"/text", Errno(8).to_syscall_return()),
            (7 + 3, 2)
        );
        // None of it is a read or write the guest made.
        let io = k.group.io(Some(t.tid));
        assert_eq!((io.wchar, io.syscw), (0, 0));
    }
    /// Opens `path` with `flags` in `k`, as `open(2)` does.
    fn open(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, path: &[u8], flags: u64) -> u64 {
        let mut name = path.to_vec();
        name.push(0);
        m.write(GuestAddr(DATA + 0x200), &name).unwrap();
        syscall(k, t, m, 2, [DATA + 0x200, flags, 0o755, 0, 0, 0])
    }
    #[test]
    fn exec_and_writers_refuse_each_other_with_etxtbsy() {
        let mut linker = paludarium_loader::testing::tiny_exec(&[0x90], b"");
        linker[16] = 3;
        let via_ld = asks_for(b"/ld\0");
        let (mut k, mut t, m) = with_scripts(&[
            ("/ok", &via_ld),
            ("/ld", &linker),
            ("/script", b"#!/child\n"),
        ]);
        let busy = Errno(26).to_syscall_return();
        let close = |k: &mut Kernel, t: &mut Thread, fd: u64| {
            assert_eq!(syscall(k, t, &m, 3, [fd, 0, 0, 0, 0, 0]), 0);
        };
        // A description open for writing refuses the exec of its file, of a
        // script whose interpreter it is, and of a program whose ELF
        // interpreter it is (`do_open_execat`, `open_exec`).
        for (written, runs) in [
            (&b"/child"[..], &b"/child"[..]),
            (b"/child", b"/script"),
            (b"/script", b"/script"),
            (b"/ld", b"/ok"),
        ] {
            let fd = open(&mut k, &mut t, &m, written, 2);
            assert!(fd < 1024, "{fd:#x}");
            assert_eq!(run(&mut k, &mut t, &m, runs), busy);
            close(&mut k, &mut t, fd);
        }
        // A running program's file is not opened for writing, truncated by
        // an open, or by `truncate`; read, it is.
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(run(&mut c, &mut ct, &cm, b"/child"), 0);
        assert_eq!(open(&mut k, &mut t, &m, b"/child", 1), busy);
        assert_eq!(open(&mut k, &mut t, &m, b"/child", 0o1000), busy);
        m.write(GuestAddr(DATA + 0x200), b"/child\0").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 76, [DATA + 0x200, 0, 0, 0, 0, 0]),
            busy
        );
        let fd = open(&mut k, &mut t, &m, b"/child", 0);
        assert!(fd < 1024, "{fd:#x}");
        close(&mut k, &mut t, fd);
        // An ELF interpreter and a script are given back once loaded.
        let (mut l, mut lt, lm) = fork(&mut k, &mut t, &m);
        assert_eq!(run(&mut l, &mut lt, &lm, b"/ok"), 0);
        assert_eq!(open(&mut k, &mut t, &m, b"/ok", 1), busy);
        let (mut s, mut st, sm) = fork(&mut k, &mut t, &m);
        assert_eq!(run(&mut s, &mut st, &sm, b"/script"), 0);
        for path in [&b"/ld"[..], b"/script"] {
            let fd = open(&mut k, &mut t, &m, path, 1);
            assert!(fd < 1024, "{fd:#x}");
            close(&mut k, &mut t, fd);
        }
        // A fork runs the program too, until the last of them ends.
        let (mut g, mut gt, gm) = fork(&mut c, &mut ct, &cm);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        finish(&mut s, &mut st, &sm, ExitStatus::Exited(0));
        assert_eq!(open(&mut k, &mut t, &m, b"/child", 1), busy);
        finish(&mut g, &mut gt, &gm, ExitStatus::Exited(0));
        let fd = open(&mut k, &mut t, &m, b"/child", 1);
        assert!(fd < 1024, "{fd:#x}");
        close(&mut k, &mut t, fd);
        finish(&mut l, &mut lt, &lm, ExitStatus::Exited(0));
    }
    /// `AT_EXECVE_CHECK` says whether a file may run, whatever it holds, and
    /// runs nothing.
    #[test]
    fn a_check_of_a_program_runs_nothing() {
        const CHECK: u64 = 0x1_0000;
        const EMPTY_PATH: u64 = 0x1000;
        const CWD: u64 = -100i64 as u64;
        let (mut k, mut t, m) = with_scripts(&[
            ("/text", b"no program"),
            ("/lost", b"#!/no/interpreter\n"),
            ("/data", b""),
        ]);
        let put = |path: &[u8]| {
            m.write(GuestAddr(DATA), path).unwrap();
            m.write(GuestAddr(DATA + path.len() as u64), &[0]).unwrap();
        };
        put(b"/data");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 90, [DATA, 0o644, 0, 0, 0, 0]),
            0
        );
        let e = |error: Errno| error.to_syscall_return();
        let name = t.state.name;
        let kept = open(&mut k, &mut t, &m, b"/child", 0o2000000);
        let bad = 8;
        for (path, args, flags, result) in [
            (&b"/child"[..], 0, CHECK, 0),
            (b"/text", 0, CHECK, 0),
            (b"/lost", 0, CHECK, 0),
            // The file's error comes before the arguments', and a flag's
            // before the path's.
            (b"/child", bad, CHECK, e(Errno::EFAULT)),
            (b"/data", bad, CHECK, e(Errno::EACCES)),
            (b"/none", bad, CHECK, e(Errno::ENOENT)),
            (b"/none", bad, CHECK | 0x200, e(Errno::EINVAL)),
            // A run finds the file first too.
            (b"/none", bad, 0, e(Errno::ENOENT)),
            // Without the check the file's bytes count.
            (b"/text", 0, 0, e(Errno(8))),
        ] {
            put(path);
            assert_eq!(
                syscall(&mut k, &mut t, &m, 322, [CWD, DATA, args, 0, flags, 0]),
                result,
                "{} {flags:#x}",
                path.escape_ascii()
            );
        }
        assert_eq!(
            syscall(&mut k, &mut t, &m, 322, [CWD, bad, 0, 0, CHECK | 0x200, 0]),
            e(Errno::EINVAL)
        );
        put(b"");
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                322,
                [kept, DATA, 0, 0, CHECK | EMPTY_PATH, 0]
            ),
            0
        );
        assert!(k.take_exec_memory().is_none());
        assert_eq!(t.state.name, name);
        // Still open, though marked to close on exec.
        assert_eq!(syscall(&mut k, &mut t, &m, 72, [kept, 1, 0, 0, 0, 0]), 1);
    }
    #[test]
    fn execs_opens_break_a_write_lease_and_wait_for_it() {
        const SIGIO: u64 = 29;
        let mut linker = paludarium_loader::testing::tiny_exec(&[0x90], b"");
        linker[16] = 3;
        let via_ld = asks_for(b"/ld\0");
        let (mut k, mut t, m) = with_scripts(&[
            ("/ok", &via_ld),
            ("/ld", &linker),
            ("/script", b"#!/child\n"),
        ]);
        // The breaks' SIGIO stays pending.
        t.state.signal_mask |= 1 << (SIGIO - 1);
        for (leased, runs) in [
            (&b"/child"[..], &b"/child"[..]),
            (b"/child", b"/script"),
            (b"/script", b"/script"),
            (b"/ok", b"/ok"),
            (b"/ld", b"/ok"),
        ] {
            let fd = open(&mut k, &mut t, &m, leased, 0);
            assert!(fd < 1024, "{fd:#x}");
            let lease = |k: &mut Kernel, t: &mut Thread, call: u64, kind: u64| {
                syscall(k, t, &m, 72, [fd, call, kind, 0, 0, 0])
            };
            assert_eq!(lease(&mut k, &mut t, 1024, 1), 0);
            // A cancellation ends the wait, as a signal does, with the
            // write lease to become a read lease.
            k.cancellation
                .store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(
                run(&mut k, &mut t, &m, runs),
                Errno(4).to_syscall_return(),
                "{}",
                leased.escape_ascii()
            );
            k.cancellation
                .store(false, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(lease(&mut k, &mut t, 1025, 0), 0);
            // A read lease stands beside exec's open.
            assert_eq!(lease(&mut k, &mut t, 1024, 0), 0);
            let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
            assert_eq!(run(&mut c, &mut ct, &cm, runs), 0);
            finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
            assert_eq!(lease(&mut k, &mut t, 1025, 0), 0);
            assert_eq!(syscall(&mut k, &mut t, &m, 3, [fd, 0, 0, 0, 0, 0]), 0);
        }
    }
    /// The name and identity of a mapping of a file.
    type Mapped = (Option<Vec<u8>>, (u64, u64));
    /// What runs after an exec: what `/proc/self/exe` reads, the effective
    /// user, and the name and identity of each mapping of a file.
    #[derive(Debug)]
    struct Ran {
        exe: Vec<u8>,
        user: u32,
        files: Vec<Mapped>,
    }
    /// Execs `runs` in a child, with a write lease of `leased` that its open
    /// waits for, and lets it go once `meanwhile` ran in the parent: what the
    /// call gave the child, its program's name, and what runs ([`Ran`]).
    fn exec_waiting(
        (k, t, m): &mut (Kernel, Thread, AddressSpace),
        leased: &[u8],
        runs: &[u8],
        meanwhile: impl FnOnce(&mut Kernel, &mut Thread, &AddressSpace),
    ) -> (Next, u64, [u8; 16], Ran) {
        // The break's SIGIO stays pending, and the wait has no end.
        t.state.signal_mask |= 1 << (29 - 1);
        assert_eq!(sysctl(k, t, m, "fs/lease-break-time", b"0"), 1);
        let fd = open(k, t, m, leased, 0);
        assert!(fd < 1024, "{fd:#x}");
        assert_eq!(syscall(k, t, m, 72, [fd, 1024, 1, 0, 0, 0]), 0);
        let (mut c, mut ct, cm) = fork(k, t, m);
        cm.write(GuestAddr(DATA), &[runs, b"\0"].concat()).unwrap();
        let child = std::thread::spawn(move || {
            ct.cpu.gpr[reg::RAX] = 59;
            ct.cpu.gpr[reg::RDI] = DATA;
            ct.cpu.gpr[reg::RSI] = 0;
            ct.cpu.gpr[reg::RDX] = 0;
            let rip = ct.cpu.rip;
            let next = c.handle(&mut ct, &cm, ExitReason::Syscall { rip });
            let result = ct.cpu.gpr[reg::RAX];
            let name = ct.state.name;
            let ran = Ran {
                exe: c.group.executable(),
                user: ct.state.credentials.euid,
                files: c.take_exec_memory().map_or_else(Vec::new, |memory| {
                    let view = memory.view();
                    let mut at = 0;
                    let mapped = std::iter::from_fn(|| {
                        let vma = view.vma_from(at)?;
                        at = vma.end;
                        Some(vma)
                    });
                    let files = mapped.filter(|vma| vma.identity.1 != 0);
                    let named = files.map(|vma| {
                        let name = vma
                            .file
                            .and_then(|file| file.name.as_deref().map(<[u8]>::to_vec));
                        (name, vma.identity)
                    });
                    named.collect()
                }),
            };
            finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
            (next, result, name, ran)
        });
        // F_GETLEASE: F_RDLCK once the lease breaks.
        while syscall(k, t, m, 72, [fd, 1025, 0, 0, 0, 0]) == 1 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        meanwhile(k, t, m);
        assert_eq!(syscall(k, t, m, 72, [fd, 1024, 2, 0, 0, 0]), 0);
        let told = child.join().unwrap();
        assert_eq!(syscall(k, t, m, 3, [fd, 0, 0, 0, 0, 0]), 0);
        told
    }
    /// Where the vectors and strings of [`exec_with`]'s exec are.
    const STRINGS: u64 = 0x50_0000;
    /// The pages execs hold for their strings.
    fn held(processes: &crate::processes::Processes) -> u64 {
        let (memories, _, committed) = processes.charged_memories();
        committed - crate::proc::committed_pages(&memories) - processes.shmem_charges.pages()
    }
    /// Execs `runs` in a child under a strict overcommit with room for `room`
    /// pages more, with "a" and a string of `size` bytes as its arguments,
    /// while its open of `leased` waits for a lease. Once `meanwhile` ran in
    /// the parent, a cancellation (`cancelled`) or the lease's end ends the
    /// wait: what the call gave, and the pages held during the wait and after
    /// the exec.
    fn exec_with(
        (k, t, m): &mut (Kernel, Thread, AddressSpace),
        (leased, runs): (&[u8], &[u8]),
        (size, room, cancelled): (usize, u64, bool),
        meanwhile: impl FnOnce(&mut Kernel, &mut Thread, &AddressSpace),
    ) -> (u64, u64, u64) {
        t.state.signal_mask |= 1 << (29 - 1);
        let mapped = [STRINGS, 0x4000, 3, 0x32, u64::MAX, 0];
        assert_eq!(syscall(k, t, m, 9, mapped), STRINGS);
        let long = STRINGS + 0x100;
        m.write(GuestAddr(STRINGS + 0x40), b"a\0").unwrap();
        m.write(GuestAddr(long), &vec![b'x'; size]).unwrap();
        m.write_u64(GuestAddr(STRINGS), STRINGS + 0x40).unwrap();
        m.write_u64(GuestAddr(STRINGS + 8), long).unwrap();
        let fd = open(k, t, m, leased, 0);
        assert!(fd < 1024, "{fd:#x}");
        assert_eq!(syscall(k, t, m, 72, [fd, 1024, 1, 0, 0, 0]), 0);
        let (mut c, mut ct, cm) = fork(k, t, m);
        for name in ["user_reserve_kbytes", "admin_reserve_kbytes"] {
            assert_eq!(sysctl(k, t, m, &format!("vm/{name}"), b"0"), 1);
        }
        assert_eq!(sysctl(k, t, m, "fs/lease-break-time", b"0"), 1);
        let limit = format!("{}", (k.processes.committed_pages() + room + 1) * 4);
        let wrote = sysctl(k, t, m, "vm/overcommit_kbytes", limit.as_bytes());
        assert_eq!(wrote, limit.len() as u64);
        assert_eq!(sysctl(k, t, m, "vm/overcommit_memory", b"2"), 1);
        cm.write(GuestAddr(DATA), &[runs, b"\0"].concat()).unwrap();
        let cancellation = Arc::clone(&c.cancellation);
        let child = std::thread::spawn(move || {
            let result = syscall(&mut c, &mut ct, &cm, 59, [DATA, STRINGS, 0, 0, 0, 0]);
            let after = held(&c.processes);
            finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
            (result, after)
        });
        // F_GETLEASE: F_RDLCK once the lease breaks.
        while syscall(k, t, m, 72, [fd, 1025, 0, 0, 0, 0]) == 1 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let during = held(&k.processes);
        meanwhile(k, t, m);
        if cancelled {
            // Each try of the wait first clears one set before it.
            while !child.is_finished() {
                cancellation.store(true, std::sync::atomic::Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        } else {
            assert_eq!(syscall(k, t, m, 72, [fd, 1024, 2, 0, 0, 0]), 0);
        }
        let (result, after) = child.join().unwrap();
        (result, during, after)
    }
    /// The pages of an exec's strings are charged while it waits, for every
    /// task, and go back whichever way it ends.
    #[test]
    fn an_exec_holds_its_strings_pages_until_it_ends() {
        let mut linker = paludarium_loader::testing::tiny_exec(&[0x90], b"");
        linker[16] = 3;
        let via_ld = asks_for(b"/ld\0");
        let files: [(&str, &[u8]); 5] = [
            ("/ok", &via_ld),
            ("/ld", &linker),
            ("/script", b"#!/child\n"),
            ("/bad", b"no program"),
            ("/to-bad", b"#!/bad\n"),
        ];
        let (e2big, eintr, enomem) = [7, 4, 12]
            .map(|error| Errno(error).to_syscall_return())
            .into();
        // The file whose open waits, the one that runs, the pages held then,
        // and what the exec gives once it goes on.
        for (leased, runs, holds, gives) in [
            (&b"/child"[..], &b"/child"[..], 0, 0),
            (b"/child", b"/script", 2, 0),
            (b"/ld", b"/ok", 2, 0),
            (b"/bad", b"/to-bad", 2, Errno(8).to_syscall_return()),
        ] {
            for cancelled in [false, true] {
                let what = format!("{} {cancelled}", runs.escape_ascii());
                let mut parent = with_scripts(&files);
                let told = exec_with(
                    &mut parent,
                    (leased, runs),
                    (5000, 1000, cancelled),
                    |k, t, m| {
                        // What the exec holds is not there for another: of
                        // the 1000 pages, only the rest.
                        let mut take = |pages: u64| {
                            syscall(k, t, m, 9, [0, pages << 12, 3, 0x22, u64::MAX, 0])
                        };
                        assert_eq!(take(1001 - holds), enomem, "{what}");
                        let taken = take(1000 - holds);
                        assert_eq!(taken & 4095, 0, "{what}");
                        let given = syscall(k, t, m, 11, [taken, 1000 << 12, 0, 0, 0, 0]);
                        assert_eq!(given, 0, "{what}");
                    },
                );
                let result = if cancelled { eintr } else { gives };
                assert_eq!(told, (result, holds, 0), "{what}");
            }
        }
        // A script's strings are weighed against what is charged after the
        // wait for its open, not before: the page they reach is not there
        // once another task took it, and is there once one gave it back.
        let more = "b".repeat(200);
        let (first, second) = (format!("#!/two {more}\n"), format!("#!/child {more}\n"));
        let files = [("/one", first.as_bytes()), ("/two", second.as_bytes())];
        for (room, gives_back, refused) in [(2, false, true), (1, false, true), (1, true, false)] {
            let mut parent = with_scripts(&files);
            let (k, t, m) = &mut parent;
            let page = syscall(k, t, m, 9, [0, 4096, 3, 0x22, u64::MAX, 0]);
            let (result, during, after) = exec_with(
                &mut parent,
                (b"/two", b"/one"),
                (3699, room, false),
                |k, t, m| {
                    if gives_back {
                        assert_eq!(syscall(k, t, m, 11, [page, 4096, 0, 0, 0, 0]), 0);
                    } else if room == 2 {
                        let taken = syscall(k, t, m, 9, [0, 4096, 3, 0x22, u64::MAX, 0]);
                        assert_eq!(taken & 4095, 0);
                    }
                },
            );
            assert_eq!((during, after), (1, 0), "{room} {gives_back}");
            assert_eq!(result == e2big, refused, "{room} {gives_back} {result:#x}");
        }
    }
    /// Writes `text` to `/proc/sys/<name>`.
    fn sysctl(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, name: &str, text: &[u8]) -> u64 {
        let fd = open(k, t, m, format!("/proc/sys/{name}").as_bytes(), 1);
        assert!(fd < 1024, "{fd:#x}");
        m.write(GuestAddr(DATA + 0x300), text).unwrap();
        let wrote = syscall(k, t, m, 1, [fd, DATA + 0x300, text.len() as u64, 0, 0, 0]);
        assert_eq!(syscall(k, t, m, 3, [fd, 0, 0, 0, 0, 0]), 0);
        wrote
    }
    /// An exec looks each name up once: the file it opened, and asked for,
    /// runs, though its name goes to another file while the open waits.
    #[test]
    fn an_exec_runs_the_file_it_opened_whatever_takes_its_name() {
        let mut linker = paludarium_loader::testing::tiny_exec(&[0x90], b"");
        linker[16] = 3;
        let via_ld = asks_for(b"/ld\0");
        for (leased, runs) in [
            (&b"/child"[..], &b"/child"[..]),
            (b"/child", b"/script"),
            (b"/script", b"/script"),
            (b"/ok", b"/ok"),
            (b"/ld", b"/ok"),
        ] {
            for how in ["replaced", "moved", "removed"] {
                let mut parent = with_scripts(&[
                    ("/ok", &via_ld),
                    ("/ld", &linker),
                    ("/script", b"#!/child\n"),
                    ("/bad", b"no program"),
                ]);
                let what = format!("{} {how}", leased.escape_ascii());
                let (_, result, name, _) = exec_waiting(&mut parent, leased, runs, |k, t, m| {
                    let (old, new) = (DATA + 0x400, DATA + 0x500);
                    m.write(GuestAddr(old), &[leased, b"\0"].concat()).unwrap();
                    let gone = match how {
                        "replaced" => {
                            m.write(GuestAddr(new), b"/bad\0").unwrap();
                            syscall(k, t, m, 82, [new, old, 0, 0, 0, 0])
                        }
                        "moved" => {
                            m.write(GuestAddr(new), b"/moved\0").unwrap();
                            syscall(k, t, m, 82, [old, new, 0, 0, 0, 0])
                        }
                        _ => syscall(k, t, m, 87, [old, 0, 0, 0, 0, 0]),
                    };
                    assert_eq!(gone, 0, "{what}");
                });
                assert_eq!(result, 0, "{what}");
                let end = name.iter().position(|&b| b == 0).unwrap();
                assert_eq!(name[..end], runs[1..], "{what}");
            }
        }
    }
    /// A program or an interpreter whose name goes while exec's open of it
    /// waits keeps the rights its mount leaves it, the name it lost and its
    /// identity, though another link has that name by the time it runs. The
    /// event of its open opens that file.
    #[test]
    fn an_exec_keeps_what_the_file_it_opened_was() {
        const NOSUID: u64 = 2;
        for (quiet, user) in [(0, 5), (NOSUID, 0)] {
            for (runs, how) in [
                ("self", "removed"),
                ("self", "relinked"),
                ("script", "removed"),
            ] {
                let what = format!("{quiet} {runs} {how}");
                let script = b"#!/m/self\n";
                let mut parent = with_scripts(&[("/script", script)]);
                let (k, t, m) = &mut parent;
                let at = |i: u64, name: &str| {
                    let to = DATA + 0x600 + 0x20 * i;
                    m.write(GuestAddr(to), format!("{name}\0").as_bytes())
                        .unwrap();
                    to
                };
                let (dir, own, other) = (at(0, "/m"), at(1, "/m/self"), at(2, "/m/other"));
                assert_eq!(syscall(k, t, m, 83, [dir, 0o755, 0, 0, 0, 0]), 0);
                let mounted = [dir, dir, at(3, "tmpfs"), quiet, 0, 0];
                assert_eq!(syscall(k, t, m, 165, mounted), 0, "{what}");
                let fd = open(k, t, m, b"/m/self", 0o102);
                let image = paludarium_loader::testing::tiny_exec(&[0x90], b"");
                for part in image.chunks(256) {
                    m.write(GuestAddr(DATA + 0x100), part).unwrap();
                    let len = part.len() as u64;
                    assert_eq!(syscall(k, t, m, 1, [fd, DATA + 0x100, len, 0, 0, 0]), len);
                }
                // The owner first, as a change of it takes the set-ID bit away.
                assert_eq!(syscall(k, t, m, 93, [fd, 5, 5, 0, 0, 0]), 0);
                assert_eq!(syscall(k, t, m, 91, [fd, 0o4755, 0, 0, 0, 0]), 0);
                assert_eq!(syscall(k, t, m, 3, [fd, 0, 0, 0, 0, 0]), 0);
                // FAN_NONBLOCK; FAN_OPEN_EXEC.
                let fan = syscall(k, t, m, 300, [2, 0, 0, 0, 0, 0]);
                let mark = [fan, 1, 0x1000, -100i64 as u64, own, 0];
                assert_eq!(syscall(k, t, m, 301, mark), 0, "{what}");
                let inode = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64| {
                    let status = syscall(k, t, m, 5, [fd, DATA + 0x700, 0, 0, 0, 0]);
                    assert_eq!(status, 0, "{what}");
                    let word = |at: u64| m.read_u64(GuestAddr(DATA + 0x700 + at)).unwrap();
                    (word(0), word(8))
                };
                let fd = open(k, t, m, b"/m/self", 0);
                let key = inode(k, t, m, fd);
                assert_eq!(syscall(k, t, m, 3, [fd, 0, 0, 0, 0, 0]), 0);
                let name = if runs == "self" { "/m/self" } else { "/script" };
                let (_, result, _, ran) =
                    exec_waiting(&mut parent, b"/m/self", name.as_bytes(), |k, t, m| {
                        if how == "relinked" {
                            assert_eq!(syscall(k, t, m, 86, [own, other, 0, 0, 0, 0]), 0);
                        }
                        assert_eq!(syscall(k, t, m, 87, [own, 0, 0, 0, 0, 0]), 0);
                        if how == "relinked" {
                            assert_eq!(syscall(k, t, m, 86, [other, own, 0, 0, 0, 0]), 0);
                        }
                    });
                assert_eq!(result, 0, "{what}");
                assert_eq!(ran.user, user, "{what}");
                let lost = b"/m/self (deleted)";
                assert_eq!(ran.exe, lost, "{what}");
                assert!(!ran.files.is_empty(), "{what}");
                for (name, identity) in &ran.files {
                    assert_eq!(name.as_deref(), Some(&lost[..]), "{what}");
                    assert_eq!(*identity, key, "{what}");
                }
                let (k, t, m) = &mut parent;
                let got = syscall(k, t, m, 0, [fan, DATA + 0x700, 24, 0, 0, 0]);
                assert_eq!(got, 24, "{what}");
                let mut number = [0; 4];
                m.read(GuestAddr(DATA + 0x710), &mut number).unwrap();
                let opened = u64::from(u32::from_le_bytes(number));
                assert_eq!(inode(k, t, m, opened), key, "{what}");
            }
        }
    }
    /// A removed program run by its descriptor has the rights and the device of
    /// the mount it was opened on, here one from start-up, whatever is mounted
    /// over its folder since. A caller in another mount namespace, which has a
    /// copy of that mount, gets no rights.
    #[test]
    fn a_removed_program_keeps_to_its_mount_below_another() {
        const NOSUID: u64 = 2;
        const NEWNS: u64 = 0x2_0000;
        for (covered, user) in [(true, 5), (false, 0)] {
            let mut parent = with_scripts(&[]);
            let (k, t, m) = &mut parent;
            for (at, text) in [
                (0, "/d"),
                (0x20, "/d/self"),
                (0x40, "tmpfs"),
                (0x60, "/child"),
            ] {
                m.write(GuestAddr(DATA + 0x600 + at), format!("{text}\0").as_bytes())
                    .unwrap();
            }
            let (dir, own, tmpfs, child) = (DATA + 0x600, DATA + 0x620, DATA + 0x640, DATA + 0x660);
            assert_eq!(syscall(k, t, m, 83, [dir, 0o755, 0, 0, 0, 0]), 0);
            assert_eq!(syscall(k, t, m, 86, [child, own, 0, 0, 0, 0]), 0);
            assert_eq!(syscall(k, t, m, 92, [own, 5, 5, 0, 0, 0]), 0);
            assert_eq!(syscall(k, t, m, 90, [own, 0o4755, 0, 0, 0, 0]), 0);
            let fd = open(k, t, m, b"/d/self", 0);
            assert_eq!(syscall(k, t, m, 5, [fd, DATA + 0x700, 0, 0, 0, 0]), 0);
            let word =
                |m: &AddressSpace, at: u64| m.read_u64(GuestAddr(DATA + 0x700 + at)).unwrap();
            let key = (word(m, 0), word(m, 8));
            assert_eq!(syscall(k, t, m, 87, [own, 0, 0, 0, 0, 0]), 0);
            assert_eq!(syscall(k, t, m, 87, [child, 0, 0, 0, 0, 0]), 0);
            let done = if covered {
                syscall(k, t, m, 165, [dir, dir, tmpfs, NOSUID, 0, 0])
            } else {
                syscall(k, t, m, 272, [NEWNS, 0, 0, 0, 0, 0])
            };
            assert_eq!(done, 0);
            let empty = put_empty(m);
            assert_eq!(syscall(k, t, m, 322, [fd, empty, 0, 0, 0x1000, 0]), 0);
            assert_eq!(t.state.credentials.euid, user, "{covered}");
            let memory = k.take_exec_memory().expect("an image");
            let (view, mut at, mut mapped) = (memory.view(), 0, 0);
            while let Some(vma) = view.vma_from(at) {
                at = vma.end;
                if vma.identity.1 != 0 {
                    assert_eq!(vma.identity, key);
                    mapped += 1;
                }
            }
            assert_ne!(mapped, 0);
        }
    }
    /// An empty path.
    fn put_empty(m: &AddressSpace) -> u64 {
        m.write(GuestAddr(DATA + 0x5f0), b"\0").unwrap();
        DATA + 0x5f0
    }
    /// A trace that begins while an `execve` waits for its interpreter, the
    /// trace looked at already: it is refused if it would have kept the
    /// program from its owner's ID, which the program has, and it begins if
    /// not.
    #[test]
    fn a_trace_begun_as_an_exec_waits_leaves_what_the_exec_decided() {
        const CAP_SETUID: u64 = 1 << 7;
        let mut linker = paludarium_loader::testing::tiny_exec(&[0x90], b"");
        linker[16] = 3;
        for (capable, seized) in [(false, -1), (true, 0)] {
            let mut parent = with_scripts(&[("/ok", &asks_for(b"/ld\0")), ("/ld", &linker)]);
            let (k, t, _) = &mut parent;
            let fs = Arc::clone(k.files.fs().whole());
            fs.set_owner(b"/ok", true, Some(1001), None).unwrap();
            fs.set_mode(b"/ok", 0o4755).unwrap();
            // Its user, 0, may not take another's ID all the same, so that a
            // trace counts.
            t.state.credentials.permitted = crate::credentials::ALL_CAPABILITIES & !CAP_SETUID;
            t.state.credentials.effective = t.state.credentials.permitted;
            let (.., ran) = exec_waiting(&mut parent, b"/ld", b"/ok", |k, t, m| {
                if !capable {
                    t.state.credentials.effective = 0;
                }
                let seize = [0x4206, u64::from(t.tid + 1), 0, 0, 0, 0];
                assert_eq!(syscall(k, t, m, 101, seize) as i64, seized);
            });
            assert_eq!(ran.user, 1001, "capable {capable}");
        }
    }
    /// The first page of a new image's stack is weighed once, before the
    /// arguments are read: memory gone while an interpreter's open waits is
    /// missed past the point of no return, by SIGSEGV.
    #[test]
    fn an_exec_weighs_its_first_stack_page_once() {
        let mut parent = with_scripts(&[("/script", b"#!/child\n")]);
        let (next, ..) = exec_waiting(&mut parent, b"/child", b"/script", |k, t, m| {
            for (name, value) in [("overcommit_kbytes", "4"), ("overcommit_memory", "2")] {
                let name = format!("vm/{name}");
                assert_eq!(sysctl(k, t, m, &name, value.as_bytes()), 1);
            }
        });
        assert_eq!(
            next,
            Next::Exit(ExitStatus::Signaled(crate::signal::SIGSEGV))
        );
    }
    #[test]
    fn exec_asks_a_files_open_before_it_breaks_its_lease() {
        const WRITE_LEASE: u64 = 1;
        let mut linker = paludarium_loader::testing::tiny_exec(&[0x90], b"");
        linker[16] = 3;
        let via_ld = asks_for(b"/ld\0");
        let (mut k, mut t, m) = with_scripts(&[
            ("/ok", &via_ld),
            ("/ld", &linker),
            ("/script", b"#!/child\n"),
        ]);
        // The breaks' SIGIO stays pending.
        t.state.signal_mask |= 1 << (29 - 1);
        let name = DATA + 0x200;
        for (leased, runs) in [
            (&b"/child"[..], &b"/child"[..]),
            (b"/child", b"/script"),
            (b"/script", b"/script"),
            (b"/ok", b"/ok"),
            (b"/ld", b"/ok"),
        ] {
            // FAN_OPEN_EXEC_PERM, then FAN_OPEN_PERM.
            for event in [0x4_0000, 0x1_0000] {
                let what = format!("{} {event:#x}", leased.escape_ascii());
                let fd = open(&mut k, &mut t, &m, leased, 0);
                assert!(fd < 1024, "{fd:#x}");
                let lease = [fd, 1024, WRITE_LEASE, 0, 0, 0];
                assert_eq!(syscall(&mut k, &mut t, &m, 72, lease), 0);
                // FAN_CLASS_CONTENT | FAN_NONBLOCK, and inotify's IN_NONBLOCK.
                let fan = syscall(&mut k, &mut t, &m, 300, [0x6, 0, 0, 0, 0, 0]);
                let mark = [fan, 1, event, -100i64 as u64, name, 0];
                assert_eq!(syscall(&mut k, &mut t, &m, 301, mark), 0, "{what}");
                let watch = syscall(&mut k, &mut t, &m, 294, [0o4000, 0, 0, 0, 0, 0]);
                // IN_OPEN | IN_CLOSE_NOWRITE.
                let all = [watch, name, 0x30, 0, 0, 0];
                assert!(syscall(&mut k, &mut t, &m, 254, all) < 1024);
                // A child already killed waits for no answer.
                let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
                let kill = [u64::from(ct.tid), 9, 0, 0, 0, 0];
                assert_eq!(syscall(&mut c, &mut ct, &cm, 62, kill), 0);
                assert_eq!(
                    run(&mut c, &mut ct, &cm, runs),
                    Errno(4).to_syscall_return(),
                    "{what}"
                );
                let kept = syscall(&mut k, &mut t, &m, 72, [fd, 1025, 0, 0, 0, 0]);
                assert_eq!(kept, WRITE_LEASE, "{what}");
                // The open never made tells neither itself nor a close.
                let told = syscall(&mut k, &mut t, &m, 0, [watch, DATA, 4096, 0, 0, 0]);
                assert_eq!(told, Errno::EAGAIN.to_syscall_return(), "{what}");
                finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
                for fd in [watch, fan, fd] {
                    assert_eq!(syscall(&mut k, &mut t, &m, 3, [fd, 0, 0, 0, 0, 0]), 0);
                }
            }
        }
    }
    /// An open that empties a file does so once fanotify's groups let it
    /// through, by the file's path and by a descriptor's link, and is heard
    /// before the change.
    #[test]
    fn an_open_empties_a_file_once_its_permission_event_is_answered() {
        const IN_MODIFY_OPEN_CLOSE: u64 = 0x2 | 0x20 | 0x18;
        let name = DATA + 0x200;
        for removed in [false, true] {
            // To read, to write and to append, with O_TRUNC; by a link or not;
            // leased or not.
            for way in 0..12 {
                let flags = [0o1000, 0o1001, 0o3001][way / 4];
                let (link, leased) = (way & 1 != 0, way & 2 != 0);
                if removed && !link {
                    continue;
                }
                let what = format!("{flags:o} {removed} {link} {leased}");
                let (mut k, mut t, m) = with_scripts(&[("/f", b"bytes")]);
                // The break's SIGIO stays pending.
                t.state.signal_mask |= 1 << (29 - 1);
                let fd = open(&mut k, &mut t, &m, b"/f", 0);
                let fan = syscall(&mut k, &mut t, &m, 300, [0x6, 0, 0, 0, 0, 0]);
                // FAN_OPEN_PERM.
                let mark = [fan, 1, 0x1_0000, -100i64 as u64, name, 0];
                assert_eq!(syscall(&mut k, &mut t, &m, 301, mark), 0, "{what}");
                let watch = syscall(&mut k, &mut t, &m, 294, [0o4000, 0, 0, 0, 0, 0]);
                let all = [watch, name, IN_MODIFY_OPEN_CLOSE, 0, 0, 0];
                assert!(syscall(&mut k, &mut t, &m, 254, all) < 1024);
                if leased {
                    // F_SETLEASE, F_RDLCK.
                    let lease = [fd, 1024, 0, 0, 0, 0];
                    assert_eq!(syscall(&mut k, &mut t, &m, 72, lease), 0, "{what}");
                }
                if removed {
                    assert_eq!(syscall(&mut k, &mut t, &m, 87, [name, 0, 0, 0, 0, 0]), 0);
                }
                let path = if link {
                    format!("/proc/self/fd/{fd}")
                } else {
                    "/f".into()
                };
                // A child already killed waits for no answer.
                let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
                let kill = [u64::from(ct.tid), 9, 0, 0, 0, 0];
                assert_eq!(syscall(&mut c, &mut ct, &cm, 62, kill), 0);
                let refused = open(&mut c, &mut ct, &cm, path.as_bytes(), flags);
                assert_eq!(refused, Errno(4).to_syscall_return(), "{what}");
                let size = |k: &mut Kernel, t: &mut Thread| {
                    assert_eq!(syscall(k, t, &m, 5, [fd, DATA + 0x800, 0, 0, 0, 0]), 0);
                    m.read_u64(GuestAddr(DATA + 0x800 + 48)).unwrap()
                };
                assert_eq!(size(&mut k, &mut t), 5, "{what}");
                let told = syscall(&mut k, &mut t, &m, 0, [watch, DATA, 4096, 0, 0, 0]);
                assert_eq!(told, Errno::EAGAIN.to_syscall_return(), "{what}");
                if leased {
                    let kept = syscall(&mut k, &mut t, &m, 72, [fd, 1025, 0, 0, 0, 0]);
                    assert_eq!(kept, 0, "{what}");
                    assert_eq!(syscall(&mut k, &mut t, &m, 72, [fd, 1024, 2, 0, 0, 0]), 0);
                }
                finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
                // With the group gone nobody is asked.
                assert_eq!(syscall(&mut k, &mut t, &m, 3, [fan, 0, 0, 0, 0, 0]), 0);
                let opened = open(&mut k, &mut t, &m, path.as_bytes(), flags);
                assert!(opened < 1024, "{what} {opened:#x}");
                assert_eq!(size(&mut k, &mut t), 0, "{what}");
                let told = syscall(&mut k, &mut t, &m, 0, [watch, DATA, 4096, 0, 0, 0]);
                let events = (0..told / 16)
                    .map(|i| m.read_u64(GuestAddr(DATA + i * 16 + 4)).unwrap() as u32)
                    .collect::<Vec<_>>();
                assert_eq!(events, [0x20, 0x2], "{what}");
            }
        }
    }
    #[test]
    fn a_memfds_own_descriptor_is_no_writer_but_one_opened_again_is() {
        let (mut k, mut t, m) = exec_setup();
        let image = paludarium_loader::testing::tiny_exec(&[0x90], b"");
        m.write(GuestAddr(DATA + 0x100), b"m\0").unwrap();
        let fd = syscall(&mut k, &mut t, &m, 319, [DATA + 0x100, 0, 0, 0, 0, 0]);
        assert!(fd < 1024, "{fd:#x}");
        let len = image.len() as u64;
        let buffer = DATA + 16 * PAGE_SIZE;
        m.map_shared(
            Some(GuestAddr(buffer)),
            len.next_multiple_of(PAGE_SIZE),
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        m.write(GuestAddr(buffer), &image).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 1, [fd, buffer, len, 0, 0, 0]),
            len
        );
        // `memfd_create`'s descriptor is open for writing, yet runs.
        m.write(GuestAddr(DATA + 0x100), b"\0").unwrap();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let at = [fd, DATA + 0x100, 0, 0, 0x1000, 0];
        assert_eq!(syscall(&mut c, &mut ct, &cm, 322, at), 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        // Opened again for writing, it is a writer (`do_dentry_open`).
        let again = open(
            &mut k,
            &mut t,
            &m,
            format!("/proc/self/fd/{fd}").as_bytes(),
            2,
        );
        assert!(again < 1024, "{again:#x}");
        m.write(GuestAddr(DATA + 0x100), b"\0").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 322, at),
            Errno(26).to_syscall_return()
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [again, 0, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 322, at), 0);
    }
    #[test]
    fn exec_checks_the_interpreter_with_the_callers_permissions() {
        // Position independent, so it does not collide with the program.
        let mut linker = paludarium_loader::testing::tiny_exec(&[0x90], b"");
        linker[16] = 3;
        let (via_child, via_none, via_empty, via_dir) = (
            asks_for(b"/ld\0"),
            asks_for(b"/absent\0"),
            asks_for(b"\0\0"),
            asks_for(b"/\0"),
        );
        let (mut k, mut t, m) = with_scripts(&[
            ("/ok", &via_child),
            ("/none", &via_none),
            ("/empty", &via_empty),
            ("/dir", &via_dir),
            ("/ld", &linker),
        ]);
        let fail = |e: i32| Errno(e).to_syscall_return();
        assert_eq!(run(&mut k, &mut t, &m, b"/none"), fail(2));
        assert_eq!(run(&mut k, &mut t, &m, b"/empty"), fail(13));
        assert_eq!(run(&mut k, &mut t, &m, b"/dir"), fail(13));
        // Not executable, even for root.
        k.files.fs().whole().set_mode(b"/ld", 0o644).unwrap();
        assert_eq!(run(&mut k, &mut t, &m, b"/ok"), fail(13));
        // Executable but not readable: it runs, undumpable.
        k.files.fs().whole().set_mode(b"/ld", 0o111).unwrap();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let user = [2000, 2000, 2000, 0, 0, 0];
        assert_eq!(syscall(&mut c, &mut ct, &cm, 117, user), 0);
        assert_eq!(run(&mut c, &mut ct, &cm, b"/ok"), 0);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 157, [3, 0, 0, 0, 0, 0]), 0);
        // Readable: dumpable, and its set-ID bits do not count.
        k.files
            .fs()
            .whole()
            .set_owner(b"/ld", true, Some(3000), None)
            .unwrap();
        k.files.fs().whole().set_mode(b"/ld", 0o4755).unwrap();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 117, user), 0);
        assert_eq!(run(&mut c, &mut ct, &cm, b"/ok"), 0);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 157, [3, 0, 0, 0, 0, 0]), 1);
        assert_eq!(ct.state.credentials.euid, 2000);
    }
    #[test]
    fn a_script_runs_its_interpreter_with_its_path_in_place_of_argv_0() {
        let (mut k, mut t, m) = with_scripts(&[("/s", b"#!/child one two\n")]);
        m.write(GuestAddr(DATA), b"/s\0").unwrap();
        m.write(GuestAddr(DATA + 0x10), b"zero\0a\0").unwrap();
        let pointers = [DATA + 0x10, DATA + 0x15, 0].map(u64::to_le_bytes).concat();
        m.write(GuestAddr(DATA + 0x20), &pointers).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 59, [DATA, DATA + 0x20, 0, 0, 0, 0]),
            0
        );
        assert_eq!(arguments(&mut k), [&b"/child"[..], b"one two", b"/s", b"a"]);
    }
    #[test]
    fn a_script_of_scripts_goes_five_levels_down() {
        let files: Vec<(String, Vec<u8>)> = (1..=7)
            .map(|i| {
                let target = if i == 1 {
                    "/child".to_owned()
                } else {
                    format!("/s{}", i - 1)
                };
                (format!("/s{i}"), format!("#!{target}\n").into_bytes())
            })
            .collect();
        let refs: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
            .collect();
        let (mut k, mut t, m) = with_scripts(&refs);
        assert_eq!(
            run(&mut k, &mut t, &m, b"/s6"),
            Errno(40).to_syscall_return()
        );
        assert_eq!(
            run(&mut k, &mut t, &m, b"/s7"),
            Errno(40).to_syscall_return()
        );
        assert_eq!(run(&mut k, &mut t, &m, b"/s5"), 0);
        assert_eq!(arguments(&mut k).len(), 6);
    }
    #[test]
    fn an_interpreter_must_be_there_and_runnable() {
        let (mut k, mut t, m) = with_scripts(&[
            ("/none", b"#!/absent\n"),
            ("/empty", b"#!"),
            ("/text", b"#!/bad\n"),
            ("/bad", b"bad"),
            ("/line", b"#!\n"),
            ("/below", b"#!/child/x\n"),
        ]);
        let fail = |e: i32| Errno(e).to_syscall_return();
        assert_eq!(run(&mut k, &mut t, &m, b"/none"), fail(2));
        assert_eq!(run(&mut k, &mut t, &m, b"/empty"), fail(13));
        assert_eq!(run(&mut k, &mut t, &m, b"/text"), fail(8));
        assert_eq!(run(&mut k, &mut t, &m, b"/line"), fail(8));
        assert_eq!(run(&mut k, &mut t, &m, b"/below"), fail(20));
        assert_eq!(run(&mut k, &mut t, &m, b"/child/x"), fail(20));
        assert!(k.take_exec_memory().is_none());
    }
    #[test]
    fn an_interpreter_is_found_through_the_links_of_proc() {
        let (mut k, mut t, m) = with_scripts(&[
            ("/cwd", b"#!/proc/self/cwd/child\n"),
            ("/link", b"#!/to/child\n"),
            ("/fd", b"#!/proc/self/fd/90\n"),
            ("/below", b"#!/proc/self/fd/90/x\n"),
            ("/closed", b"#!/proc/self/fd/91\n"),
            ("/null", b"#!/dev/null\n"),
        ]);
        k.files
            .fs()
            .whole()
            .symlink(b"/proc/self/cwd", b"/to")
            .unwrap();
        m.write(GuestAddr(DATA), b"/child\0").unwrap();
        // O_PATH, then dup2.
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 0o10000000, 0, 0, 0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 33, [fd, 90, 0, 0, 0, 0]), 90);
        let fail = |e: i32| Errno(e).to_syscall_return();
        assert_eq!(run(&mut k, &mut t, &m, b"/below"), fail(20));
        assert_eq!(run(&mut k, &mut t, &m, b"/closed"), fail(2));
        assert_eq!(run(&mut k, &mut t, &m, b"/null"), fail(13));
        for script in [&b"/cwd"[..], b"/link", b"/fd", b"/to/child"] {
            let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
            assert_eq!(run(&mut c, &mut ct, &cm, script), 0, "{script:?}");
        }
        // The child's program is another process's link here.
        let parent = k.process().pid;
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let name = format!("/proc/{parent}/fd/90");
        assert_eq!(run(&mut c, &mut ct, &cm, name.as_bytes()), 0);
        // A removed file runs as the program and as an interpreter.
        k.files.fs().whole().unlink(b"/child", false).unwrap();
        assert_eq!(run(&mut k, &mut t, &m, b"/fd"), 0);
        assert_eq!(run(&mut k, &mut t, &m, b"/proc/self/fd/90"), 0);
    }
    /// A memfd that a descriptor's link names runs as a script's interpreter
    /// and as an ELF program's, as Linux's `open_exec` opens the file the
    /// link leads to, and so does a memfd that is a script itself.
    #[test]
    fn a_memfd_runs_as_an_interpreter() {
        // Position independent, so it does not collide with the program.
        let mut linker = paludarium_loader::testing::tiny_exec(&[0x90], b"");
        linker[16] = 3;
        let via_fd = asks_for(b"/proc/self/fd/91\0");
        let (mut k, mut t, m) = with_scripts(&[
            ("/script", b"#!/proc/self/fd/90 one\n"),
            ("/elf", &via_fd),
            ("/nested", b"#!/proc/self/fd/92\n"),
            ("/plain", b"#!/proc/self/fd/93\n"),
        ]);
        let buffer = DATA + 16 * PAGE_SIZE;
        m.map_shared(
            Some(GuestAddr(buffer)),
            4 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        // A memfd holding `bytes`, at descriptor `to`.
        let mut memfd = |bytes: &[u8], to: u64| {
            m.write(GuestAddr(DATA + 0x100), b"m\0").unwrap();
            let fd = syscall(&mut k, &mut t, &m, 319, [DATA + 0x100, 0, 0, 0, 0, 0]);
            assert!(fd < 1024, "{fd:#x}");
            m.write(GuestAddr(buffer), bytes).unwrap();
            let len = bytes.len() as u64;
            assert_eq!(
                syscall(&mut k, &mut t, &m, 1, [fd, buffer, len, 0, 0, 0]),
                len
            );
            assert_eq!(syscall(&mut k, &mut t, &m, 33, [fd, to, 0, 0, 0, 0]), to);
        };
        memfd(&paludarium_loader::testing::tiny_exec(&[0x90], b""), 90);
        memfd(&linker, 91);
        memfd(b"#!/proc/self/fd/90\n", 92);
        memfd(b"#!/proc/self/fd/90\n", 93);
        // One no one may execute.
        assert_eq!(syscall(&mut k, &mut t, &m, 91, [93, 0o644, 0, 0, 0, 0]), 0);
        assert_eq!(run(&mut k, &mut t, &m, b"/script"), 0);
        assert_eq!(
            arguments(&mut k),
            [&b"/proc/self/fd/90"[..], b"one", b"/script"]
        );
        assert_eq!(run(&mut k, &mut t, &m, b"/elf"), 0);
        assert_eq!(arguments(&mut k), [&b""[..]]);
        assert_eq!(run(&mut k, &mut t, &m, b"/nested"), 0);
        assert_eq!(
            arguments(&mut k),
            [&b"/proc/self/fd/90"[..], b"/proc/self/fd/92", b"/nested"]
        );
        assert_eq!(
            run(&mut k, &mut t, &m, b"/plain"),
            Errno::EACCES.to_syscall_return()
        );
    }
    /// A link that `fs.protected_symlinks` refuses is refused even where it
    /// leads to no file.
    #[test]
    fn an_interpreters_protected_link_is_refused_before_it_is_followed() {
        let (mut k, mut t, m) = with_scripts(&[("/s", b"#!/sticky/link\n")]);
        let fs = k.files.fs();
        let fs = fs.whole();
        fs.mkdir(b"/sticky", 0o755).unwrap();
        fs.set_mode(b"/sticky", 0o1777).unwrap();
        fs.symlink(b"/proc/self/fd/91", b"/sticky/link").unwrap();
        fs.set_owner(b"/sticky/link", false, Some(1000), None)
            .unwrap();
        for (protected, error) in [(0, 2), (1, 13)] {
            k.files
                .protected_symlinks
                .store(protected, std::sync::atomic::Ordering::Relaxed);
            let got = run(&mut k, &mut t, &m, b"/s");
            assert_eq!(got, Errno(error).to_syscall_return(), "{protected}");
        }
    }
    #[test]
    fn a_call_reaches_a_descriptors_file_by_each_name_of_its_link() {
        let (mut k, mut t, m) = with_scripts(&[("/f", b"longer than three")]);
        m.write(GuestAddr(DATA), b"/f\0").unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 2, 0, 0, 0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 33, [fd, 90, 0, 0, 0, 0]), 90);
        let parent = k.process().pid;
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        // Its own descriptor 90 is closed: the links are the parent's.
        let names = [
            format!("/proc/{parent}/fd/90"),
            format!("/proc/{parent}/task/{parent}/fd/90"),
            "/to".to_owned(),
        ];
        k.files
            .fs()
            .whole()
            .symlink(names[0].as_bytes(), b"/to")
            .unwrap();
        assert_eq!(syscall(&mut c, &mut ct, &cm, 3, [90, 0, 0, 0, 0, 0]), 0);
        for (i, name) in names.iter().enumerate() {
            let at = |k: &Kernel| k.files.fs().whole().metadata(b"/f", true).unwrap();
            cm.write(GuestAddr(DATA + 0x100), &[name.as_bytes(), b"\0"].concat())
                .unwrap();
            let path = DATA + 0x100;
            let i = i as u32;
            // truncate, chmod, chown and utime.
            let size = u64::from(9 - i);
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 76, [path, size, 0, 0, 0, 0]),
                0
            );
            let mode = u64::from(0o600 + i);
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 90, [path, mode, 0, 0, 0, 0]),
                0
            );
            let owner = u64::from(50 + i);
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 92, [path, owner, 7, 0, 0, 0]),
                0
            );
            let times = [5u64, 6 + u64::from(i)].map(u64::to_le_bytes).concat();
            cm.write(GuestAddr(DATA + 0x180), &times).unwrap();
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 132, [path, DATA + 0x180, 0, 0, 0, 0]),
                0
            );
            let stat = at(&k);
            assert_eq!(
                (
                    stat.size,
                    stat.mode & 0o7777,
                    stat.uid,
                    stat.gid,
                    stat.mtime_ns
                ),
                (
                    size,
                    0o600 + i,
                    50 + i,
                    7,
                    i128::from(6 + i) * 1_000_000_000
                ),
                "{name}"
            );
            // openat2 with RESOLVE_NO_MAGICLINKS, and without.
            for (resolve, refused) in [(2u64, true), (0, false)] {
                let how = [0o10000000, 0, resolve].map(u64::to_le_bytes).concat();
                cm.write(GuestAddr(DATA + 0x180), &how).unwrap();
                let a = [-100i64 as u64, path, DATA + 0x180, 24, 0, 0];
                let got = syscall(&mut c, &mut ct, &cm, 437, a);
                assert_eq!(got == Errno(40).to_syscall_return(), refused, "{name}");
            }
        }
    }
    #[test]
    fn the_interpreters_set_id_bits_count_not_the_scripts() {
        let (mut k, mut t, m) = with_scripts(&[("/s", b"#!/child\n")]);
        k.files
            .fs()
            .whole()
            .set_owner(b"/s", true, Some(3000), None)
            .unwrap();
        k.files.fs().whole().set_mode(b"/s", 0o4755).unwrap();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let user = [2000, 2000, 2000, 0, 0, 0];
        assert_eq!(syscall(&mut c, &mut ct, &cm, 117, user), 0);
        assert_eq!(run(&mut c, &mut ct, &cm, b"/s"), 0);
        assert_eq!(ct.state.credentials.euid, 2000);
        k.files
            .fs()
            .whole()
            .set_owner(b"/child", true, Some(3000), None)
            .unwrap();
        k.files.fs().whole().set_mode(b"/child", 0o4755).unwrap();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let user = [2000, 2000, 2000, 0, 0, 0];
        assert_eq!(syscall(&mut c, &mut ct, &cm, 117, user), 0);
        assert_eq!(run(&mut c, &mut ct, &cm, b"/s"), 0);
        assert_eq!(ct.state.credentials.euid, 3000);
    }
    #[test]
    fn executed_child_keeps_its_group_and_zombies_hold_theirs() {
        let (mut k, mut t, m) = exec_setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let child = u64::from(ct.tid);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 109, [child, child, 0, 0, 0, 0]),
            Errno::EACCES.to_syscall_return()
        );
        // The exec'd process can still change its own group.
        assert_eq!(syscall(&mut c, &mut ct, &cm, 109, [0; 6]), 0);
        // A group whose only member has exited, unreaped, can be joined.
        let (mut z, mut zt, zm) = fork(&mut k, &mut t, &m);
        let zombie = u64::from(zt.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 109, [zombie, zombie, 0, 0, 0, 0]),
            0
        );
        finish(&mut z, &mut zt, &zm, ExitStatus::Exited(0));
        let (_, mt, _) = fork(&mut k, &mut t, &m);
        let member = u64::from(mt.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 109, [member, zombie, 0, 0, 0, 0]),
            0
        );
    }
    #[test]
    fn argv_env_loaded() {
        let (mut k, mut t, m) = exec_setup();
        m.write(GuestAddr(DATA + 32), b"arg\0K=V\0").unwrap();
        m.write_u64(GuestAddr(DATA + 64), DATA + 32).unwrap();
        m.write_u64(GuestAddr(DATA + 80), DATA + 36).unwrap();
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                59,
                [DATA, DATA + 64, DATA + 80, 0, 0, 0]
            ),
            0
        );
        let replacement = k.take_exec_memory().unwrap();
        assert_eq!(replacement.read_u64(GuestAddr(t.cpu.gpr[reg::RSP])), Ok(1));
    }
    #[test]
    fn missing_executable() {
        let (mut k, mut t, m) = exec_setup();
        m.write(GuestAddr(DATA), b"/absent\0").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]),
            Errno::ENOENT.to_syscall_return()
        );
        assert!(k.take_exec_memory().is_none());
    }
    #[test]
    fn fault_vectors() {
        let (mut k, mut t, m) = exec_setup();
        for a in [
            [1, 0, 0, 0, 0, 0],
            [DATA, 1, 0, 0, 0, 0],
            [DATA, 0, 1, 0, 0, 0],
        ] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 59, a),
                Errno::EFAULT.to_syscall_return()
            );
        }
    }
    #[test]
    fn invalid_elf() {
        let (mut k, mut t, m) = exec_setup();
        m.write(GuestAddr(DATA), b"/bad\0").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]),
            Errno(8).to_syscall_return()
        );
        assert!(k.take_exec_memory().is_none());
    }
    #[test]
    fn closes_only_cloexec() {
        let (mut k, mut t, m) = exec_setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 72, [1, 2, 1, 0, 0, 0]), 0);
        syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]);
        assert!(k.files.descriptor(1).is_err());
        assert!(k.files.descriptor(2).is_ok());
    }
    #[test]
    fn a_set_user_id_program_runs_as_its_owner_undumpable_on_a_lower_stack_limit() {
        let (mut k, mut t, m) = exec_setup();
        k.files
            .fs()
            .whole()
            .set_owner(b"/child", true, Some(1001), None)
            .unwrap();
        k.files.fs().whole().set_mode(b"/child", 0o4755).unwrap();
        // RLIMIT_STACK up to infinity, then a user other than root.
        m.write_u64(GuestAddr(DATA + 64), u64::MAX).unwrap();
        m.write_u64(GuestAddr(DATA + 72), u64::MAX).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 160, [3, DATA + 64, 0, 0, 0, 0]),
            0
        );
        t.state.credentials = t.state.credentials.setresuid(1000, 1000, 1000).unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        let c = &t.state.credentials;
        assert_eq!([c.uid, c.euid, c.suid, c.fsuid], [1000, 1001, 1001, 1001]);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [3, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 97, [3, DATA + 64, 0, 0, 0, 0]),
            0
        );
        assert_eq!(m.read_u64(GuestAddr(DATA + 64)), Ok(8 << 20));
    }
    /// A child that sends its parent no signal, with a second thread, whose
    /// `execve` the tests do by its steps.
    fn two_threads(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> (Box<Kernel>, u32, u32) {
        syscall(k, t, m, 56, [0; 6]);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        let second = syscall(&mut c, &mut ct, &cm, 56, [0x10900, 0, 0, 0, 0, 0]);
        c.take_child().unwrap();
        (c, ct.tid, second as u32)
    }
    /// An attach to the leader just before another thread runs a program is
    /// gone with the leader, and so is its SIGSTOP.
    #[test]
    fn a_program_gets_the_sigstop_of_its_own_tracer_alone() {
        let (mut k, mut t, m) = setup();
        for _ in 0..300 {
            let (c, leader, second) = two_threads(&mut k, &mut t, &m);
            let inbox = c.group.member(second).unwrap();
            let meet = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    meet.wait();
                    c.processes
                        .exec_renumber(&c.group, (second, leader), &inbox);
                });
                meet.wait();
                syscall(&mut k, &mut t, &m, 101, [16, leader.into(), 0, 0, 0, 0]);
            });
            assert_eq!(
                inbox.queued_any(|s| s.number == 19),
                c.processes.traces.tracer_task(leader).is_some()
            );
        }
    }
    /// `PTRACE_KILL` and `PTRACE_INTERRUPT` by a number that an `execve`
    /// changes meanwhile do what they say or find no tracee, and act on no
    /// program that is not the caller's to trace.
    #[test]
    fn a_request_in_an_exec_is_to_the_tracee_or_to_nobody() {
        let (mut k, mut t, m) = setup();
        for round in 0..600 {
            let (c, leader, second) = two_threads(&mut k, &mut t, &m);
            let inbox = c.group.member(second).unwrap();
            let (kills, own) = (round % 2 == 0, round % 4 < 2);
            let task = u64::from(if own { second } else { leader });
            assert_eq!(
                syscall(&mut k, &mut t, &m, 101, [0x4206, task, 0, 0, 0, 0]),
                0
            );
            let request = if kills { 8 } else { 0x4207 };
            let meet = std::sync::Barrier::new(2);
            let given = std::thread::scope(|scope| {
                scope.spawn(|| {
                    meet.wait();
                    c.processes
                        .exec_renumber(&c.group, (second, leader), &inbox);
                });
                meet.wait();
                syscall(&mut k, &mut t, &m, 101, [request, task, 0, 0, 0, 0])
            });
            assert!(given == 0 || given == Errno(3).to_syscall_return());
            let acted = if kills {
                c.group.status().is_some()
            } else {
                inbox.interrupted()
            };
            // An interrupt of the leader is never the program's.
            let to_program = given == 0 && (kills || own);
            assert_eq!(acted, to_program, "kills {kills}, own {own}");
        }
    }
    /// A thread of a nested PID namespace that runs a program has a number
    /// there all through its `execve`: its own, and then the leader's.
    #[test]
    fn a_thread_that_runs_a_program_always_has_a_number() {
        let (mut k, mut t, m) = exec_setup();
        for _ in 0..100 {
            // CLONE_NEWPID
            syscall(&mut k, &mut t, &m, 56, [0x2000_0000 | 17, 0, 0, 0, 0, 0]);
            let (mut c, mut ct) = k.take_child().unwrap();
            let cm = c.take_spawn_memory().unwrap();
            let flags = [0x10900, 0, 0, 0, 0, 0];
            let second = syscall(&mut c, &mut ct, &cm, 56, flags) as u32;
            let (mut s, mut st) = c.take_child().unwrap();
            let (space, second) = (c.pid_space(ct.tid), {
                assert_eq!(second, 2);
                st.tid
            });
            let (group, leader) = (c.group.clone(), ct.tid);
            c.finish_thread(&mut ct, &cm);
            assert_eq!((space.number(leader), space.number(second)), (1, 2));
            std::thread::scope(|scope| {
                let runs = scope.spawn(|| {
                    let ran = syscall(&mut s, &mut st, &cm, 59, [DATA, 0, 0, 0, 0, 0]);
                    assert_eq!((ran, st.tid), (0, leader));
                });
                while !runs.is_finished() {
                    // It is there by a number that is gone only if it is there
                    // by that after the number went.
                    assert!(space.number(second) != 0 || !group.has_member(second));
                }
            });
            assert_eq!((space.number(leader), space.number(second)), (1, 0));
            assert_eq!(space.task(2), None);
        }
    }
    /// A parent that traces the leader of a child whose exit sends no
    /// SIGCHLD waits for it all through the `execve` of another thread.
    #[test]
    fn a_child_is_there_for_its_tracer_through_an_exec() {
        let (mut k, mut t, m) = setup();
        for _ in 0..300 {
            let (c, leader, second) = two_threads(&mut k, &mut t, &m);
            let inbox = c.group.member(second).unwrap();
            let child = u64::from(leader);
            assert_eq!(
                syscall(&mut k, &mut t, &m, 101, [0x4206, child, 0, 0, 0, 0]),
                0
            );
            std::thread::scope(|scope| {
                let runs = scope.spawn(|| {
                    std::thread::yield_now();
                    c.processes
                        .exec_renumber(&c.group, (second, leader), &inbox);
                });
                while !runs.is_finished() {
                    // WNOHANG
                    assert_eq!(syscall(&mut k, &mut t, &m, 61, [child, 0, 1, 0, 0, 0]), 0);
                }
            });
            assert_eq!(c.processes.traces.tracer_task(leader), None);
        }
    }
    #[test]
    fn exec_gives_a_program_its_file_capabilities_or_refuses_bad_ones() {
        let (mut k, mut t, m) = exec_setup();
        let set = |k: &Kernel, file: &[u8], value: Vec<u8>| {
            k.files
                .fs()
                .whole()
                .with_xattrs(file, true, &mut |map| {
                    map.insert(crate::permissions::CAPS.to_vec(), value.clone());
                })
                .unwrap();
        };
        // CAP_NET_BIND_SERVICE (10), effective, for a user who keeps
        // CAP_CHOWN (0) inheritable, which the file may inherit too.
        let mut v = 0x0200_0001u32.to_le_bytes().to_vec();
        v.extend_from_slice(&(1u32 << 10).to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(&[0; 8]);
        set(&k, b"/child", v);
        // PR_CAPBSET_DROP of CAP_SYS_ADMIN, which the thread's own `prctl`
        // reads back.
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [24, 21, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [23, 21, 0, 0, 0, 0]), 0);
        t.state.credentials = t
            .state
            .credentials
            .capset(
                crate::credentials::ALL_CAPABILITIES,
                crate::credentials::ALL_CAPABILITIES,
                1,
            )
            .and_then(|c| c.setresuid(1000, 1000, 1000))
            .unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        let c = &t.state.credentials;
        assert_eq!((c.permitted, c.effective), (1 << 10 | 1, 1 << 10 | 1));
        assert_eq!(
            c.bounding,
            crate::credentials::ALL_CAPABILITIES & !(1 << 21)
        );
        // A value of no revision refuses the exec, which leaves the thread
        // as it was, but only once the program is known to be one: a file
        // that is not is ENOEXEC first.
        set(&k, b"/child", vec![0; 4]);
        set(&k, b"/bad", vec![0; 4]);
        t.cpu.fs_base = 123;
        assert_eq!(
            syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]),
            (-22i64) as u64
        );
        assert_eq!(t.cpu.fs_base, 123);
        assert_eq!(t.state.credentials.permitted, 1 << 10 | 1);
        m.write(GuestAddr(DATA), b"/bad\0").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]),
            (-8i64) as u64
        );
    }
    #[test]
    fn failed_exec_preserves_state_and_fds() {
        let (mut k, mut t, m) = exec_setup();
        t.cpu.fs_base = 123;
        t.state.alt_stack.sp = 42;
        m.write(GuestAddr(DATA), b"/absent\0").unwrap();
        syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]);
        assert_eq!(t.cpu.fs_base, 123);
        assert_eq!(t.state.alt_stack.sp, 42);
        assert!(k.files.descriptor(1).is_ok());
    }
    #[test]
    fn exec_unshares_clone_sighand_dispositions() {
        let (mut k, mut t, m) = exec_setup();
        let act = |handler: u64| {
            m.write(GuestAddr(DATA + 64), &[0; 32]).unwrap();
            m.write_u64(GuestAddr(DATA + 64), handler).unwrap();
        };
        act(0x1234);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 13, [10, DATA + 64, 0, 8, 0, 0]),
            0
        );
        act(1);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 13, [12, DATA + 64, 0, 8, 0, 0]),
            0
        );
        syscall(&mut k, &mut t, &m, 56, [0x900 | 17, 0, 0, 0, 0, 0]);
        let (mut c, mut ct) = k.take_child().unwrap();
        assert_eq!(syscall(&mut c, &mut ct, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        // The parent keeps its handler; the new image has the default, and
        // the ignored signal stays ignored.
        assert_eq!(
            k.group.shared_actions().lock().unwrap()[&10].handler,
            0x1234
        );
        assert!(!ct.state.signal_actions.contains_key(&10));
        assert_eq!(ct.state.signal_actions[&12].handler, 1);
        // Nor does the parent's change reach it any more.
        act(0x5678);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 13, [14, DATA + 64, 0, 8, 0, 0]),
            0
        );
        c.sync_actions(&mut ct);
        assert!(!ct.state.signal_actions.contains_key(&10));
        assert!(!ct.state.signal_actions.contains_key(&14));
    }
    /// `flush_signal_handlers` and `de_thread`: what the thread has pending
    /// stays, and an ignored signal stays ignored with no flags or mask.
    #[test]
    fn exec_keeps_the_threads_pending_signals_and_clears_ignored_flags() {
        let (mut k, mut t, m) = exec_setup();
        t.state.signal_mask = 1 << 9;
        let (pid, tid) = (u64::from(t.state.pid), u64::from(t.tid));
        assert_eq!(syscall(&mut k, &mut t, &m, 234, [pid, tid, 10, 0, 0, 0]), 0);
        // SIGINT ignored, with SA_RESTART and SIGTERM in its mask.
        m.write(GuestAddr(DATA + 64), &[0; 32]).unwrap();
        m.write_u64(GuestAddr(DATA + 64), 1).unwrap();
        m.write_u64(GuestAddr(DATA + 72), 0x1000_0000).unwrap();
        m.write_u64(GuestAddr(DATA + 88), 1 << 14).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 13, [2, DATA + 64, 0, 8, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        assert!(t.state.pending.iter().any(|signal| signal.number == 10));
        let ignored = SignalAction {
            handler: 1,
            ..SignalAction::default()
        };
        assert_eq!(t.state.signal_actions[&2], ignored);
        assert_eq!(k.group.shared_actions().lock().unwrap()[&2], ignored);
        // It comes once it is unblocked, of its default action.
        m.write_u64(GuestAddr(DATA + 64), 1 << 9).unwrap();
        syscall(&mut k, &mut t, &m, 14, [1, DATA + 64, 0, 8, 0, 0]);
        assert_eq!(
            k.checkpoint(&mut t, &m),
            Next::Exit(ExitStatus::Signaled(10))
        );
    }
    #[test]
    fn tls_signals_reset_preserves_mask() {
        let (mut k, mut t, m) = exec_setup();
        t.cpu.fs_base = 123;
        t.state.signal_mask = 8;
        t.state.signal_actions.insert(
            10,
            SignalAction {
                handler: 123,
                ..SignalAction::default()
            },
        );
        t.state.signal_actions.insert(
            12,
            SignalAction {
                handler: 1,
                ..SignalAction::default()
            },
        );
        syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]);
        assert_eq!(t.cpu.fs_base, 0);
        assert_eq!(t.state.signal_mask, 8);
        assert!(!t.state.signal_actions.contains_key(&10));
        assert_eq!(t.state.signal_actions[&12].handler, 1);
    }
}
/// `RLIMIT_SIGPENDING`, by the rows of the measuring program named in each.
mod user_signals {
    use super::*;
    use crate::nproc::Counts;
    const EAGAIN: u64 = Errno::EAGAIN.0.wrapping_neg() as i64 as u64;
    const USER: u32 = 65534;
    const USER_KEY: (u32, u32) = (0xEFFF_FFFD, USER);
    const RT: u64 = 40;

    /// A child of user `USER`, with every signal blocked and `limit`.
    fn child(limit: u64) -> (Box<Kernel>, Thread, Arc<AddressSpace>, Arc<Counts>, Kernel) {
        let (mut k, mut t, m) = setup();
        let all = k.processes.counted(&t.state).unwrap().counts();
        let (mut r, mut rt, rm) = fork(&mut k, &mut t, &m);
        let id = u64::from(USER);
        assert_eq!(syscall(&mut r, &mut rt, &rm, 117, [id, id, id, 0, 0, 0]), 0);
        set_limit(&mut r, &mut rt, &rm, limit);
        rm.write_u64(GuestAddr(DATA + 0x800), !0).unwrap();
        let mask = [0, DATA + 0x800, 0, 8, 0, 0];
        assert_eq!(syscall(&mut r, &mut rt, &rm, 14, mask), 0);
        (r, rt, rm, all, k)
    }
    fn set_limit(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, soft: u64) {
        m.write_u64(GuestAddr(DATA + 0x800), soft).unwrap();
        m.write_u64(GuestAddr(DATA + 0x808), 100).unwrap();
        let set = [11, DATA + 0x800, 0, 0, 0, 0];
        assert_eq!(syscall(k, t, m, 160, set), 0);
    }
    /// `rt_sigqueueinfo` of `number` with `SI_QUEUE` to the process itself.
    fn sigqueue(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, number: u64) -> u64 {
        let mut info = [0u8; 128];
        info[8..12].copy_from_slice(&(-1i32).to_le_bytes());
        m.write(GuestAddr(DATA + 0x900), &info).unwrap();
        let pid = u64::from(k.process.pid);
        syscall(k, t, m, 129, [pid, number, DATA + 0x900, 0, 0, 0])
    }
    fn timer(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> u64 {
        syscall(k, t, m, 222, [1, 0, DATA + 0xa00, 0, 0, 0])
    }

    /// `at_limit`, `lowered`, `kill_standard`, `tgkill_both`.
    #[test]
    fn a_user_queues_no_signal_past_its_limit() {
        let (mut r, mut rt, rm, all, _k) = child(2);
        for expected in [0, 0, EAGAIN] {
            assert_eq!(sigqueue(&mut r, &mut rt, &rm, RT), expected);
        }
        assert_eq!(all.signals_of(USER_KEY), 2);
        let pid = u64::from(rt.tid);
        let tgkill = [pid, pid, RT, 0, 0, 0];
        assert_eq!(syscall(&mut r, &mut rt, &rm, 234, tgkill), EAGAIN);
        assert_eq!(timer(&mut r, &mut rt, &rm), EAGAIN);
        for number in [RT + 1, 10] {
            let kill = [pid, number, 0, 0, 0, 0];
            assert_eq!(syscall(&mut r, &mut rt, &rm, 62, kill), 0);
        }
        assert_eq!(all.signals_of(USER_KEY), 3);
        set_limit(&mut r, &mut rt, &rm, 4);
        for expected in [0, EAGAIN] {
            assert_eq!(sigqueue(&mut r, &mut rt, &rm, RT), expected);
        }
        // `ignoring_drops`: ignoring it takes the queued ones away.
        rm.write(GuestAddr(DATA + 0x900), &[0; 32]).unwrap();
        rm.write_u64(GuestAddr(DATA + 0x900), signals::SIG_IGN)
            .unwrap();
        let ignore = [RT, DATA + 0x900, 0, 8, 0, 0];
        assert_eq!(syscall(&mut r, &mut rt, &rm, 13, ignore), 0);
        assert_eq!(all.signals_of(USER_KEY), 1);
    }

    /// `timers`: a timer counts until it is deleted, and exit ends it.
    #[test]
    fn a_timer_counts_until_it_is_deleted() {
        let (mut r, mut rt, rm, all, _k) = child(1);
        assert_eq!(timer(&mut r, &mut rt, &rm), 0);
        assert_eq!(timer(&mut r, &mut rt, &rm), EAGAIN);
        assert_eq!(sigqueue(&mut r, &mut rt, &rm, RT), EAGAIN);
        assert_eq!(syscall(&mut r, &mut rt, &rm, 226, [0; 6]), 0);
        assert_eq!(all.signals_of(USER_KEY), 0);
        // A bad clock's timer is not there to count.
        let bad = [99, 0, DATA + 0xa00, 0, 0, 0];
        let failed = syscall(&mut r, &mut rt, &rm, 222, bad);
        assert_eq!(failed as i64, -i64::from(Errno::EINVAL.0));
        assert_eq!(all.signals_of(USER_KEY), 0);
        assert_eq!(timer(&mut r, &mut rt, &rm), 0);
        finish(&mut r, &mut rt, &rm, ExitStatus::Exited(0));
        assert_eq!(all.signals_of(USER_KEY), 0);
    }

    /// `itimer`: the alarm's signal is the kernel's, which counts past the
    /// limit, though it is the process's timer that queues it.
    #[test]
    fn an_alarm_counts_past_the_limit() {
        let (mut r, mut rt, rm, all, _k) = child(1);
        assert_eq!(sigqueue(&mut r, &mut rt, &rm, RT), 0);
        for (at, word) in [0, 0, 0, 1000].into_iter().enumerate() {
            let at = GuestAddr(DATA + 0x900 + 8 * at as u64);
            rm.write_u64(at, word).unwrap();
        }
        let set = [0, DATA + 0x900, 0, 0, 0, 0];
        assert_eq!(syscall(&mut r, &mut rt, &rm, 38, set), 0);
        assert_eq!(all.signals_of(USER_KEY), 1);
        r.group.expire_timer(&mut rt.state, u64::MAX / 2);
        assert_eq!(all.signals_of(USER_KEY), 2);
    }

    /// `exits`, `thread_pending_exits`, `child`: a zombie's signals count
    /// until it is reaped, and a child of `fork` has none of them.
    #[test]
    fn a_zombies_signals_count_until_it_is_reaped() {
        let (mut r, mut rt, rm, all, _k) = child(9);
        let (mut c, mut ct, cm) = fork(&mut r, &mut rt, &rm);
        let pid = u64::from(ct.tid);
        assert_eq!(sigqueue(&mut c, &mut ct, &cm, RT), 0);
        let tgkill = [pid, pid, RT, 0, 0, 0];
        assert_eq!(syscall(&mut c, &mut ct, &cm, 234, tgkill), 0);
        let (mut g, mut gt, gm) = fork(&mut c, &mut ct, &cm);
        assert_eq!(all.signals_of(USER_KEY), 2);
        finish(&mut g, &mut gt, &gm, ExitStatus::Exited(0));
        drop((g, gt));
        // The grandchild's SIGCHLD counts too.
        assert_eq!(all.signals_of(USER_KEY), 3);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        drop((c, ct));
        // And now the child's own, whose signal by tgkill went as it ended.
        assert_eq!(all.signals_of(USER_KEY), 3);
        assert_eq!(syscall(&mut r, &mut rt, &rm, 234, tgkill), 0);
        assert_eq!(syscall(&mut r, &mut rt, &rm, 200, [pid, RT, 0, 0, 0, 0]), 0);
        // `si_code` is SI_QUEUE.
        rm.write(GuestAddr(DATA + 0x908), &(-1i32).to_le_bytes())
            .unwrap();
        let queue = [pid, pid, RT, DATA + 0x900, 0, 0];
        assert_eq!(syscall(&mut r, &mut rt, &rm, 297, queue), 0);
        assert_eq!(all.signals_of(USER_KEY), 3);
        let reaped = syscall(&mut r, &mut rt, &rm, 61, [pid, 0, 0, 0, 0, 0]);
        assert_eq!(reaped, pid);
        assert_eq!(all.signals_of(USER_KEY), 1);
    }

    /// `leader_ended`: a leader's own signals go as it ends, though its
    /// process goes on, and it is sent no more.
    #[test]
    fn a_leader_that_ended_takes_no_signal() {
        let (mut r, mut rt, rm, all, _k) = child(9);
        let pid = u64::from(rt.tid);
        let tgkill = [pid, pid, RT, 0, 0, 0];
        assert_eq!(syscall(&mut r, &mut rt, &rm, 234, tgkill), 0);
        assert_eq!(sigqueue(&mut r, &mut rt, &rm, RT), 0);
        let made = syscall(&mut r, &mut rt, &rm, 56, [0x10900, 0, 0, 0, 0, 0]);
        assert!(made < 1 << 22);
        let (mut o, mut ot) = r.take_child().unwrap();
        r.finish_thread(&mut rt, &rm);
        assert_eq!(all.signals_of(USER_KEY), 1);
        assert_eq!(syscall(&mut o, &mut ot, &rm, 234, tgkill), 0);
        assert_eq!(syscall(&mut o, &mut ot, &rm, 200, [pid, RT, 0, 0, 0, 0]), 0);
        let queue = [pid, pid, RT, DATA + 0x900, 0, 0];
        assert_eq!(syscall(&mut o, &mut ot, &rm, 297, queue), 0);
        assert_eq!(all.signals_of(USER_KEY), 1);
        assert_eq!(sigqueue(&mut o, &mut ot, &rm, RT), 0);
        assert_eq!(all.signals_of(USER_KEY), 2);
    }

    /// `pipe_thread_exits`: SIGPIPE is the writing thread's own.
    #[test]
    fn a_broken_pipes_signal_goes_with_its_thread() {
        let (mut r, mut rt, rm, all, _k) = child(9);
        let made = syscall(&mut r, &mut rt, &rm, 56, [0x10900, 0, 0, 0, 0, 0]);
        assert!(made < 1 << 22);
        let (mut o, mut ot) = r.take_child().unwrap();
        let ends = DATA + 0x900;
        assert_eq!(syscall(&mut o, &mut ot, &rm, 22, [ends, 0, 0, 0, 0, 0]), 0);
        let both = rm.read_u64(GuestAddr(ends)).unwrap();
        let (read, write) = (both & 0xffff_ffff, both >> 32);
        assert_eq!(syscall(&mut o, &mut ot, &rm, 3, [read, 0, 0, 0, 0, 0]), 0);
        let wrote = syscall(&mut o, &mut ot, &rm, 1, [write, ends, 1, 0, 0, 0]);
        assert_eq!(wrote, Errno::EPIPE.to_syscall_return());
        assert_eq!(all.signals_of(USER_KEY), 1);
        o.finish_thread(&mut ot, &rm);
        assert_eq!(all.signals_of(USER_KEY), 0);
    }

    /// `cpu_timer_runner`, `child_of_thread`: what the kernel sends the
    /// process through a thread counts for that thread's user.
    #[test]
    fn a_signal_sent_through_a_thread_counts_for_its_user() {
        let (mut k, mut t, m) = setup();
        let all = k.processes.counted(&t.state).unwrap().counts();
        let (mut r, mut rt, rm) = fork(&mut k, &mut t, &m);
        rm.write_u64(GuestAddr(DATA + 0x800), !0).unwrap();
        let mask = [0, DATA + 0x800, 0, 8, 0, 0];
        assert_eq!(syscall(&mut r, &mut rt, &rm, 14, mask), 0);
        let made = syscall(&mut r, &mut rt, &rm, 56, [0x10900, 0, 0, 0, 0, 0]);
        assert!(made < 1 << 22);
        let (mut o, mut ot) = r.take_child().unwrap();
        let id = u64::from(USER);
        assert_eq!(syscall(&mut o, &mut ot, &rm, 117, [id, 0, 0, 0, 0, 0]), 0);
        let (mut c, mut ct, cm) = fork(&mut o, &mut ot, &rm);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(all.signals_of(USER_KEY), 1, "SIGCHLD");
        for (at, word) in [0, 0, 0, 1].into_iter().enumerate() {
            let at = GuestAddr(DATA + 0x900 + 8 * at as u64);
            rm.write_u64(at, word).unwrap();
        }
        let set = [2, DATA + 0x900, 0, 0, 0, 0];
        assert_eq!(syscall(&mut o, &mut ot, &rm, 38, set), 0);
        let used = Arc::new(crate::Usage::default());
        used.ran(1_000_000_000);
        o.group.register_cpu(ot.tid, used);
        o.group.expire_cpu_timers(Some(ot.tid), 0);
        assert_eq!(all.signals_of(USER_KEY), 2, "SIGPROF");
    }

    /// `timer_after_bare`: a timer that expires while `kill`'s signal of the
    /// same number waits without its siginfo leaves its own alone.
    #[test]
    fn a_timers_signal_takes_a_bare_ones_place() {
        let (mut k, mut t, m, all, _k) = child(1);
        let event = [0, RT].into_iter().chain([0, 0, 0, 1000]);
        for (at, word) in event.enumerate() {
            m.write_u64(GuestAddr(DATA + 0x940 + 8 * at as u64), word)
                .unwrap();
        }
        let make = [1, DATA + 0x940, DATA + 0xa00, 0, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 222, make), 0);
        // The timer fills the limit, so this has only its number.
        let pid = u64::from(t.tid);
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [pid, RT, 0, 0, 0, 0]), 0);
        assert_eq!(all.signals_of(USER_KEY), 1);
        let set = [0, 0, DATA + 0x950, 0, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 223, set), 0);
        k.group.expire_timer(&mut t.state, u64::MAX / 2);
        let taken = || k.group.take_process_signal(!0).map(|signal| signal.code);
        assert_eq!([taken(), taken()], [Some(crate::signals::SI_TIMER), None]);
    }

    /// `timer_exec_pending`: exec takes a timer's signal with the timer, and
    /// leaves the others.
    #[test]
    fn exec_takes_the_timers_signals() {
        let (mut first, mut thread, memory) = exec_setup();
        let (mut k, mut t, m) = fork(&mut first, &mut thread, &memory);
        let all = k.processes.counted(&t.state).unwrap().counts();
        let root = (USER_KEY.0, 0);
        m.write_u64(GuestAddr(DATA + 0x800), !0).unwrap();
        let mask = [0, DATA + 0x800, 0, 8, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 14, mask), 0);
        assert_eq!(sigqueue(&mut k, &mut t, &m, RT), 0);
        // One for the process and one for the thread (SIGEV_THREAD_ID).
        assert_eq!(timer(&mut k, &mut t, &m), 0);
        let event = [0, RT | 4 << 32, u64::from(t.tid)];
        for (at, word) in event.into_iter().enumerate() {
            m.write_u64(GuestAddr(DATA + 0x940 + 8 * at as u64), word)
                .unwrap();
        }
        let make = [1, DATA + 0x940, DATA + 0xa04, 0, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 222, make), 0);
        for (at, word) in [0, 0, 0, 1000].into_iter().enumerate() {
            m.write_u64(GuestAddr(DATA + 0x900 + 8 * at as u64), word)
                .unwrap();
        }
        for id in 0..2 {
            let set = [id, 0, DATA + 0x900, 0, 0, 0];
            assert_eq!(syscall(&mut k, &mut t, &m, 223, set), 0);
        }
        k.group.expire_timer(&mut t.state, u64::MAX / 2);
        assert_eq!(all.signals_of(root), 3);
        assert_eq!(syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        assert_eq!(all.signals_of(root), 1);
    }
}

/// `RLIMIT_NPROC`, as the rows named here measured it on Linux 7.4.
mod user_tasks {
    use super::*;
    use crate::nproc::{Counts, RLIMIT_NPROC};
    const THREAD: u64 = 0x10900;
    const NEWUSER: u64 = 0x1000_0000;
    const EAGAIN: u64 = Errno::EAGAIN.0.wrapping_neg() as i64 as u64;
    const USER: u32 = 65534;
    /// The first user namespace's inode, as its `/proc` link shows it.
    const FIRST: u32 = 0xEFFF_FFFD;

    fn limit(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, soft: u64) {
        m.write_u64(GuestAddr(DATA + 0x800), soft).unwrap();
        m.write_u64(GuestAddr(DATA + 0x808), 100).unwrap();
        let set = [RLIMIT_NPROC as u64, DATA + 0x800, 0, 0, 0, 0];
        assert_eq!(syscall(k, t, m, 160, set), 0);
    }
    fn become_user(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) {
        let id = u64::from(USER);
        assert_eq!(syscall(k, t, m, 117, [id, id, id, 0, 0, 0]), 0);
    }
    fn counts(k: &Kernel, t: &Thread) -> Arc<Counts> {
        k.processes.counted(&t.state).unwrap().counts()
    }
    fn thread(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> (Box<Kernel>, Thread) {
        let tid = syscall(k, t, m, 56, [THREAD, 0, 0, 0, 0, 0]);
        assert!(tid < 1 << 63, "clone: {}", tid as i64);
        k.take_child().unwrap()
    }

    /// `at_limit`, `threads`, `zombie`, `root`: children, threads and
    /// zombies count, each until it ends or is reaped, and root has no limit.
    #[test]
    fn a_user_makes_no_task_past_its_limit() {
        let (mut k, mut t, m) = setup();
        let all = counts(&k, &t);
        limit(&mut k, &mut t, &m, 1);
        let (mut r, mut rt, rm) = fork(&mut k, &mut t, &m);
        assert_eq!(all.of((FIRST, 0)), 2);
        limit(&mut r, &mut rt, &rm, 3);
        become_user(&mut r, &mut rt, &rm);
        assert_eq!((all.of((FIRST, 0)), all.of((FIRST, USER))), (1, 1));
        let (mut tk, mut tt) = thread(&mut r, &mut rt, &rm);
        let (mut c, mut ct, cm) = fork(&mut r, &mut rt, &rm);
        assert_eq!(all.of((FIRST, USER)), 3);
        for call in [57, 58] {
            assert_eq!(syscall(&mut r, &mut rt, &rm, call, [0; 6]), EAGAIN);
        }
        let refused = syscall(&mut r, &mut rt, &rm, 56, [THREAD, 0, 0, 0, 0, 0]);
        assert_eq!(refused, EAGAIN);
        assert_eq!(all.of((FIRST, USER)), 3);
        tk.finish_thread(&mut tt, &rm);
        drop(tk);
        let _more = thread(&mut r, &mut rt, &rm);
        let child = u64::from(ct.tid);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        drop(c);
        assert_eq!(syscall(&mut r, &mut rt, &rm, 57, [0; 6]), EAGAIN);
        let reaped = syscall(&mut r, &mut rt, &rm, 61, [child, 0, 0, 0, 0, 0]);
        assert_eq!(reaped, child);
        let _last = fork(&mut r, &mut rt, &rm);
    }

    /// Whatever stops a clone after it was counted, the count goes back.
    #[test]
    fn a_clone_that_fails_gives_its_count_back() {
        let (mut k, mut t, m) = setup();
        let all = counts(&k, &t);
        limit(&mut k, &mut t, &m, 50);
        let (mut r, mut rt, rm) = fork(&mut k, &mut t, &m);
        become_user(&mut r, &mut rt, &rm);
        let one = |all: &Counts| assert_eq!(all.of((FIRST, USER)), 1);
        let mut fails = |flags: u64, a2: u64, error: i32| {
            for flags in [flags, flags | THREAD] {
                let n = syscall(&mut r, &mut rt, &rm, 56, [flags, 0, a2, 0, 0, 0]);
                assert_eq!(n as i64, -i64::from(error), "clone {flags:#x}");
                assert!(r.take_child().is_none());
                one(&all);
            }
        };
        // CLONE_NEWUTS without the capability, then a pidfd that has no
        // place to be written.
        fails(0x0400_0000, 0, 1);
        fails(0x1000, 8, 14);
        // A set_tid it may not choose.
        rm.write(GuestAddr(DATA + 0x700), &7u32.to_le_bytes())
            .unwrap();
        let mut args = [0u64; 11];
        args[4] = 17;
        args[8] = DATA + 0x700;
        args[9] = 1;
        let bytes: Vec<u8> = args.iter().flat_map(|v| v.to_le_bytes()).collect();
        rm.write(GuestAddr(DATA + 0x600), &bytes).unwrap();
        let n = syscall(&mut r, &mut rt, &rm, 435, [DATA + 0x600, 88, 0, 0, 0, 0]);
        assert_eq!(n as i64, -1);
        one(&all);
        // A descriptor that is no cgroup's, as none is here: the pidfd that
        // was made goes again.
        let free = |r: &mut Kernel, rt: &mut Thread| {
            let fd = syscall(r, rt, &rm, 290, [0; 6]);
            assert_eq!(syscall(r, rt, &rm, 3, [fd, 0, 0, 0, 0, 0]), 0);
            fd
        };
        let next = free(&mut r, &mut rt);
        for flags in [0x2_0000_0000u64, 0x2_0000_1000] {
            let mut args = [0u64; 11];
            (args[0], args[1], args[4], args[10]) = (flags, DATA + 0x700, 17, 999);
            let bytes: Vec<u8> = args.iter().flat_map(|v| v.to_le_bytes()).collect();
            rm.write(GuestAddr(DATA + 0x600), &bytes).unwrap();
            let n = syscall(&mut r, &mut rt, &rm, 435, [DATA + 0x600, 88, 0, 0, 0, 0]);
            assert_eq!(n as i64, -9, "{flags:#x}");
            assert!(r.take_child().is_none());
            one(&all);
            assert_eq!(free(&mut r, &mut rt), next);
        }
        // And the most tasks there may be at all, asked after the user's.
        k.processes.set_task_limit(1);
        assert_eq!(syscall(&mut r, &mut rt, &rm, 57, [0; 6]), EAGAIN);
        one(&all);
    }

    /// Threads that another's exec, an `exit_group` or a signal from outside
    /// ends count no more, nor does anything once the machine is gone.
    #[test]
    fn tasks_that_end_from_outside_count_no_more() {
        let (mut k, mut t, m) = exec_setup();
        let all = counts(&k, &t);
        // The leader and a second thread end for the exec of a third, which
        // runs on as another user and is then the leader.
        let (mut other, mut ot) = thread(&mut k, &mut t, &m);
        let (mut e, mut et) = thread(&mut k, &mut t, &m);
        become_user(&mut e, &mut et, &m);
        assert_eq!((all.of((FIRST, 0)), all.of((FIRST, USER))), (2, 1));
        k.finish_thread(&mut t, &m);
        other.finish_thread(&mut ot, &m);
        drop(other);
        assert_eq!(all.of((FIRST, 0)), 1);
        assert_eq!(syscall(&mut e, &mut et, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        drop(k);
        assert_eq!((all.of((FIRST, 0)), all.of((FIRST, USER))), (0, 1));
        let em = e.take_exec_memory().unwrap();
        // A process of two threads that a signal ends, reaped.
        let (mut c, mut ct, cm) = fork(&mut e, &mut et, &em);
        let (mut ck, mut ckt) = thread(&mut c, &mut ct, &cm);
        assert_eq!(all.of((FIRST, USER)), 3);
        ck.finish_thread(&mut ckt, &cm);
        drop(ck);
        let child = u64::from(ct.tid);
        finish(&mut c, &mut ct, &cm, ExitStatus::Signaled(9));
        drop(c);
        assert_eq!(all.of((FIRST, USER)), 2);
        assert_eq!(
            syscall(&mut e, &mut et, &em, 61, [child, 0, 0, 0, 0, 0]),
            child
        );
        assert_eq!(all.of((FIRST, USER)), 1);
        drop((e, et));
        assert!(all.is_empty());
    }

    /// A process that ran a new program is the task it was: what it does to
    /// its user is its own count's, which goes as it is reaped.
    #[test]
    fn exec_keeps_the_count_of_its_task() {
        let (mut k, mut t, m) = exec_setup();
        let all = counts(&k, &t);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        become_user(&mut c, &mut ct, &cm);
        assert_eq!((all.of((FIRST, 0)), all.of((FIRST, USER))), (1, 1));
        let child = u64::from(ct.tid);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [child, 0, 0, 0, 0, 0]),
            child
        );
        assert_eq!((all.of((FIRST, 0)), all.of((FIRST, USER))), (1, 0));
    }

    /// `exec_over`, `exec_fault`: a change to a user past its limit goes
    /// through, and the next exec does not, before its path is looked at.
    #[test]
    fn exec_fails_after_a_change_to_a_user_past_its_limit() {
        let (mut k, mut t, m) = setup();
        let (mut a, mut at, am) = fork(&mut k, &mut t, &m);
        become_user(&mut a, &mut at, &am);
        let _b = fork(&mut a, &mut at, &am);
        limit(&mut k, &mut t, &m, 1);
        become_user(&mut k, &mut t, &m);
        for call in [59, 322] {
            assert_eq!(syscall(&mut k, &mut t, &m, call, [8; 6]), EAGAIN);
        }
        // Within the limit the mark goes, though the exec fails, and a
        // lower limit does not bring it back.
        let fault = Errno::EFAULT.to_syscall_return();
        for soft in [50, 1] {
            limit(&mut k, &mut t, &m, soft);
            assert_eq!(syscall(&mut k, &mut t, &m, 59, [8, 0, 0, 0, 0, 0]), fault);
        }
    }

    /// `ns_own_count`, `ns_raised_outside`: a task in a user namespace also
    /// counts for the namespace's owner, up to the owner's limit then.
    #[test]
    fn tasks_in_a_user_namespace_count_for_its_owner() {
        let (mut k, mut t, m) = setup();
        let all = counts(&k, &t);
        let (mut r, mut rt, rm) = fork(&mut k, &mut t, &m);
        limit(&mut r, &mut rt, &rm, 2);
        become_user(&mut r, &mut rt, &rm);
        assert_eq!(
            syscall(&mut r, &mut rt, &rm, 272, [NEWUSER, 0, 0, 0, 0, 0]),
            0
        );
        let inside = rt.state.credentials.place().user;
        assert_eq!((all.of((FIRST, USER)), all.of(inside)), (1, 1));
        limit(&mut r, &mut rt, &rm, 100);
        let (mut c, mut ct, cm) = fork(&mut r, &mut rt, &rm);
        assert_eq!((all.of((FIRST, USER)), all.of(inside)), (2, 2));
        assert_eq!(syscall(&mut c, &mut ct, &cm, 57, [0; 6]), EAGAIN);
        assert_eq!((all.of((FIRST, USER)), all.of(inside)), (2, 2));
    }
}
mod limits {
    use super::*;
    const THREAD: u64 = 0x10900;
    #[test]
    fn tasks_count_threads_and_unreaped_processes() {
        let (k, mut t, m) = setup();
        let mut k = k.with_task_limit(3);
        let eagain = Errno::EAGAIN.to_syscall_return();
        // The first process, a thread and a child fill the limit.
        let tid = syscall(&mut k, &mut t, &m, 56, [THREAD, 0, 0, 0, 0, 0]);
        let (mut thread_kernel, mut thread) = k.take_child().unwrap();
        assert_eq!(u64::from(thread.tid), tid);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut k, &mut t, &m, 57, [0; 6]), eagain);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 56, [THREAD, 0, 0, 0, 0, 0]),
            eagain
        );
        assert!(k.take_child().is_none());
        // A thread gives its task back when it ends.
        thread_kernel.finish_thread(&mut thread, &m);
        drop(thread_kernel);
        let (_d, dt, _dm) = fork(&mut k, &mut t, &m);
        // An exited child keeps its task until it is reaped.
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        drop(c);
        assert_eq!(syscall(&mut k, &mut t, &m, 57, [0; 6]), eagain);
        let child = u64::from(ct.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [child, 0, 0, 0, 0, 0]),
            child
        );
        let (_e, et, _em) = fork(&mut k, &mut t, &m);
        assert_ne!(et.tid, dt.tid);
    }
    #[test]
    fn exec_from_a_thread_keeps_one_task() {
        let (k, mut t, m) = exec_setup();
        let mut k = k.with_task_limit(2);
        syscall(&mut k, &mut t, &m, 56, [THREAD, 0, 0, 0, 0, 0]);
        let (mut e, mut et) = k.take_child().unwrap();
        // The leader ends first, so execve need not wait for it.
        k.finish_thread(&mut t, &m);
        assert_eq!(syscall(&mut e, &mut et, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        drop(k);
        // The thread now leads the process, which counts as one task.
        let em = e.take_exec_memory().unwrap();
        let (_c, _ct, _cm) = fork(&mut e, &mut et, &em);
        assert_eq!(
            syscall(&mut e, &mut et, &em, 57, [0; 6]),
            Errno::EAGAIN.to_syscall_return()
        );
    }
    /// A program that one of several threads runs is dumpable again, as one
    /// that the only thread runs.
    #[test]
    fn a_program_that_a_thread_runs_is_dumpable_again() {
        let (mut k, mut t, m) = exec_setup();
        let seen = |k: &Kernel, pid: u32| k.processes.view(pid).unwrap().dumpable as i32;
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [4, 0, 0, 0, 0, 0]), 0);
        syscall(&mut k, &mut t, &m, 56, [THREAD, 0, 0, 0, 0, 0]);
        let (mut e, mut et) = k.take_child().unwrap();
        assert_eq!(seen(&k, 1), 0);
        // The leader ends first, so execve need not wait for it.
        k.finish_thread(&mut t, &m);
        assert_eq!(syscall(&mut e, &mut et, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        assert_eq!(seen(&e, 1), 1);
        let em = e.take_exec_memory().unwrap();
        assert_eq!(syscall(&mut e, &mut et, &em, 157, [4, 0, 0, 0, 0, 0]), 0);
        assert_eq!(seen(&e, 1), 0);
    }
    /// And a process in the memory the threads left keeps the value it had.
    #[test]
    fn a_program_that_a_thread_runs_leaves_the_value_of_the_memory_it_left() {
        let (mut k, mut t, m) = exec_setup();
        let seen = |k: &Kernel, pid: u32| k.processes.view(pid).unwrap().dumpable as i32;
        syscall(&mut k, &mut t, &m, 56, [0x100 | 17, 0, 0, 0, 0, 0]);
        let (_sharer, sharer_thread) = k.take_child().unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [4, 0, 0, 0, 0, 0]), 0);
        assert_eq!([seen(&k, 1), seen(&k, sharer_thread.tid)], [0, 0]);
        syscall(&mut k, &mut t, &m, 56, [THREAD, 0, 0, 0, 0, 0]);
        let (mut e, mut et) = k.take_child().unwrap();
        // The leader ends first, so execve need not wait for it.
        k.finish_thread(&mut t, &m);
        assert_eq!(syscall(&mut e, &mut et, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        assert_eq!([seen(&e, 1), seen(&e, sharer_thread.tid)], [1, 0]);
        let em = e.take_exec_memory().unwrap();
        assert_eq!(syscall(&mut e, &mut et, &em, 157, [4, 0, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut e, &mut et, &em, 157, [4, 1, 0, 0, 0, 0]), 0);
        assert_eq!([seen(&e, 1), seen(&e, sharer_thread.tid)], [1, 0]);
    }
    #[test]
    fn open_files_are_capped_as_by_nr_open() {
        let (k, mut t, m) = setup();
        let mut k = k.with_open_file_limit(4);
        let get = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace| {
            assert_eq!(syscall(k, t, m, 302, [0, 7, 0, DATA, 0, 0]), 0);
            (
                m.read_u64(GuestAddr(DATA)).unwrap(),
                m.read_u64(GuestAddr(DATA + 8)).unwrap(),
            )
        };
        assert_eq!(get(&mut k, &mut t, &m), (4, 4));
        let set = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, soft: u64, hard: u64| {
            m.write_u64(GuestAddr(DATA + 16), soft).unwrap();
            m.write_u64(GuestAddr(DATA + 24), hard).unwrap();
            syscall(k, t, m, 302, [0, 7, DATA + 16, 0, 0, 0])
        };
        let eperm = Errno::EPERM.to_syscall_return();
        assert_eq!(set(&mut k, &mut t, &m, 4, 5), eperm);
        assert_eq!(set(&mut k, &mut t, &m, 2, 4), 0);
        assert_eq!(set(&mut k, &mut t, &m, 4, 4), 0);
        // Descriptors beyond the soft limit cannot be opened.
        m.write(GuestAddr(DATA + 64), b"/dev/null\0").unwrap();
        let emfile = Errno::EMFILE.to_syscall_return();
        let opened: Vec<u64> = (0..8)
            .map(|_| syscall(&mut k, &mut t, &m, 2, [DATA + 64, 0, 0, 0, 0, 0]))
            .collect();
        assert!(opened.contains(&emfile), "{opened:?}");
        assert!(
            opened.iter().all(|&fd| fd < 4 || fd == emfile),
            "{opened:?}"
        );
        // A child inherits the cap.
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(get(&mut c, &mut ct, &cm), (4, 4));
        assert_eq!(set(&mut c, &mut ct, &cm, 4, 5), eperm);
    }
}
mod ignored_pending {
    use super::*;
    const USR1: u64 = 1 << 9;
    const CHLD: u64 = 1 << 16;
    fn pending(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> u64 {
        assert_eq!(syscall(k, t, m, 127, [DATA + 128, 8, 0, 0, 0, 0]), 0);
        m.read_u64(GuestAddr(DATA + 128)).unwrap()
    }
    fn action(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, signal: u64, handler: u64) {
        let bytes = [handler, 0, 0, 0].map(u64::to_le_bytes).concat();
        m.write(GuestAddr(DATA + 256), &bytes).unwrap();
        assert_eq!(syscall(k, t, m, 13, [signal, DATA + 256, 0, 8, 0, 0]), 0);
    }
    fn block(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, set: u64) {
        m.write_u64(GuestAddr(DATA), set).unwrap();
        assert_eq!(syscall(k, t, m, 14, [0, DATA, 0, 8, 0, 0]), 0);
    }
    #[test]
    fn ignoring_discards_what_is_pending_but_not_what_comes_later() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m, USR1 | CHLD);
        syscall(&mut k, &mut t, &m, 62, [1, 10, 0, 0, 0, 0]);
        assert_eq!(pending(&mut k, &mut t, &m), USR1);
        action(&mut k, &mut t, &m, 10, 1);
        assert_eq!(pending(&mut k, &mut t, &m), 0);
        // Blocked, a signal sent while ignored stays pending.
        syscall(&mut k, &mut t, &m, 62, [1, 10, 0, 0, 0, 0]);
        assert_eq!(pending(&mut k, &mut t, &m), USR1);
        // SIG_DFL discards only a signal whose default is to ignore it.
        action(&mut k, &mut t, &m, 10, 0);
        assert_eq!(pending(&mut k, &mut t, &m), USR1);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(pending(&mut k, &mut t, &m), USR1 | CHLD);
        action(&mut k, &mut t, &m, 17, 0);
        assert_eq!(pending(&mut k, &mut t, &m), USR1);
    }
    #[test]
    fn other_threads_drop_what_they_took_in() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m, USR1);
        let tid = syscall(&mut k, &mut t, &m, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut e, mut et) = k.take_child().unwrap();
        syscall(&mut k, &mut t, &m, 234, [1, tid, 10, 0, 0, 0]);
        // The thread takes its signal in, then another thread ignores it.
        assert_eq!(pending(&mut e, &mut et, &m), USR1);
        action(&mut k, &mut t, &m, 10, 1);
        assert_eq!(pending(&mut e, &mut et, &m), 0);
        syscall(&mut k, &mut t, &m, 234, [1, tid, 10, 0, 0, 0]);
        assert_eq!(pending(&mut e, &mut et, &m), USR1);
    }
    #[test]
    fn a_signal_sent_after_the_discard_stays_however_it_is_queued() {
        // A thread that never took a signal in queues one to itself after
        // another thread made it ignored.
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m, USR1);
        let tid = syscall(&mut k, &mut t, &m, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut e, mut et) = k.take_child().unwrap();
        action(&mut k, &mut t, &m, 10, 1);
        assert_eq!(syscall(&mut e, &mut et, &m, 234, [1, tid, 10, 0, 0, 0]), 0);
        assert_eq!(pending(&mut e, &mut et, &m), USR1);
        // After an execve, which starts the thread's state afresh.
        let (mut k, mut t, m) = exec_setup();
        block(&mut k, &mut t, &m, USR1);
        action(&mut k, &mut t, &m, 10, 1);
        m.write(GuestAddr(DATA), b"/child\0").unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        let em = k.take_exec_memory().unwrap();
        em.map_shared(
            Some(GuestAddr(DATA)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        assert_eq!(syscall(&mut k, &mut t, &em, 234, [1, 1, 10, 0, 0, 0]), 0);
        assert_eq!(pending(&mut k, &mut t, &em), USR1);
    }
}
mod namespaces {
    use super::*;
    const NEWNS: u64 = 0x2_0000;
    const NEWCGROUP: u64 = 0x200_0000;
    const NEWUTS: u64 = 0x400_0000;
    const NEWIPC: u64 = 0x800_0000;
    const NEWUSER: u64 = 0x1000_0000;
    const NEWPID: u64 = 0x2000_0000;
    const NEWNET: u64 = 0x4000_0000;
    const NEWTIME: u64 = 0x80;
    /// The host and domain names `uname` reports.
    fn names(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> (Vec<u8>, Vec<u8>) {
        assert_eq!(syscall(k, t, m, 63, [DATA + 1024, 0, 0, 0, 0, 0]), 0);
        let mut bytes = [0; 65 * 6];
        m.read(GuestAddr(DATA + 1024), &mut bytes).unwrap();
        let field = |i: usize| {
            let field = &bytes[i * 65..(i + 1) * 65];
            field[..field.iter().position(|&b| b == 0).unwrap()].to_vec()
        };
        (field(1), field(5))
    }
    /// What the link at `path` reads.
    fn link(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, path: &str) -> Vec<u8> {
        m.write(GuestAddr(DATA), format!("{path}\0").as_bytes())
            .unwrap();
        let count = syscall(k, t, m, 89, [DATA, DATA + 512, 256, 0, 0, 0]);
        assert!(count < 256, "{path}: {}", count as i64);
        let mut bytes = vec![0; count as usize];
        m.read(GuestAddr(DATA + 512), &mut bytes).unwrap();
        bytes
    }
    fn set_name(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, n: u64, name: &[u8]) -> u64 {
        m.write(GuestAddr(DATA + 2048), name).unwrap();
        syscall(k, t, m, n, [DATA + 2048, name.len() as u64, 0, 0, 0, 0])
    }
    #[test]
    fn sethostname_and_setdomainname_change_what_uname_reports() {
        let (mut k, mut t, m) = setup();
        assert_eq!(
            names(&mut k, &mut t, &m),
            (b"paludarium".to_vec(), b"(none)".to_vec())
        );
        assert_eq!(set_name(&mut k, &mut t, &m, 170, b"box"), 0);
        assert_eq!(set_name(&mut k, &mut t, &m, 171, b"example.org"), 0);
        assert_eq!(
            names(&mut k, &mut t, &m),
            (b"box".to_vec(), b"example.org".to_vec())
        );
        // 64 bytes fill the field; 65 or a negative length are EINVAL.
        assert_eq!(set_name(&mut k, &mut t, &m, 170, &[b'a'; 64]), 0);
        assert_eq!(names(&mut k, &mut t, &m).0, vec![b'a'; 64]);
        let einval = Errno::EINVAL.to_syscall_return();
        assert_eq!(set_name(&mut k, &mut t, &m, 170, &[b'a'; 65]), einval);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 171, [DATA, u64::MAX, 0, 0, 0, 0]),
            einval
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 170, [1, 4, 0, 0, 0, 0]),
            Errno::EFAULT.to_syscall_return()
        );
        // An empty name, from any address.
        assert_eq!(syscall(&mut k, &mut t, &m, 171, [1, 0, 0, 0, 0, 0]), 0);
        assert_eq!(names(&mut k, &mut t, &m).1, b"");
        // Without CAP_SYS_ADMIN, EPERM before the length is looked at.
        t.state.credentials = t.state.credentials.setresuid(1000, 1000, 1000).unwrap();
        assert_eq!(
            set_name(&mut k, &mut t, &m, 170, &[b'a'; 65]),
            Errno::EPERM.to_syscall_return()
        );
    }
    /// `unshare` with `UNSHARE_EMPTY_MNTNS` gives a mount namespace whose one
    /// mount is an empty nullfs that nothing changes, now the root and the
    /// working directory; a chrooted caller needs `CAP_SYS_CHROOT` for it,
    /// as the new root takes it out of its root.
    #[test]
    fn unshare_empty_mntns_leaves_an_empty_root() {
        const EMPTY: u64 = 0x10_0000;
        let path = |m: &AddressSpace, at: u64, s: &str| {
            m.write(GuestAddr(at), format!("{s}\0").as_bytes()).unwrap();
            at
        };
        let (mut k, mut t, m) = setup();
        let sub = path(&m, DATA, "/sub");
        assert_eq!(syscall(&mut k, &mut t, &m, 83, [sub, 0o755, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 80, [sub, 0, 0, 0, 0, 0]), 0);
        // Chrooted without CAP_SYS_CHROOT: EPERM, and nothing changed.
        let root = path(&m, DATA, "/sub");
        assert_eq!(syscall(&mut k, &mut t, &m, 161, [root, 0, 0, 0, 0, 0]), 0);
        let chroot = t.state.credentials.clone();
        let mut bare = chroot.clone();
        bare.effective &= !(1 << 18);
        t.state.credentials = bare;
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [EMPTY, 0, 0, 0, 0, 0]),
            Errno::EPERM.to_syscall_return()
        );
        t.state.credentials = chroot;
        let before = syscall(&mut k, &mut t, &m, 79, [DATA, 64, 0, 0, 0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [EMPTY, 0, 0, 0, 0, 0]), 0);
        // The root and the working directory are the nullfs's root.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 79, [DATA, 64, 0, 0, 0, 0]),
            before
        );
        let mut cwd = [0; 2];
        m.read(GuestAddr(DATA), &mut cwd).unwrap();
        assert_eq!(&cwd, b"/\0");
        let slash = path(&m, DATA, "/");
        let fd = syscall(&mut k, &mut t, &m, 2, [slash, 0o20_0000, 0, 0, 0, 0]);
        assert!(fd < 1024, "{fd:#x}");
        let n = syscall(&mut k, &mut t, &m, 217, [fd, DATA + 0x100, 512, 0, 0, 0]);
        let mut records = vec![0; usize::try_from(n).unwrap()];
        m.read(GuestAddr(DATA + 0x100), &mut records).unwrap();
        let mut names = Vec::new();
        let mut at = 0;
        while at < records.len() {
            let length = usize::from(u16::from_le_bytes([records[at + 16], records[at + 17]]));
            let name = &records[at + 19..at + length];
            names.push(name[..name.iter().position(|&b| b == 0).unwrap()].to_vec());
            at += length;
        }
        assert_eq!(names, [b".".to_vec(), b"..".to_vec()]);
        // Nothing is made in it, by root too, as it has no names, nor
        // changed, as it is immutable.
        for (number, name, mode, error) in [
            (83, "/x", 0o755, Errno::ENOENT),
            (133, "/x", 0o10_644, Errno::ENOENT),
            (90, "/", 0o777, Errno::EPERM),
        ] {
            let at = path(&m, DATA, name);
            assert_eq!(
                syscall(&mut k, &mut t, &m, number, [at, mode, 0, 0, 0, 0]),
                error.to_syscall_return(),
                "{number} {name}"
            );
        }
        let at = path(&m, DATA, "/x");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 2, [at, 0o100, 0o644, 0, 0, 0]),
            Errno::ENOENT.to_syscall_return()
        );
        // Its statfs is nullfs's.
        let slash = path(&m, DATA, "/");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 137, [slash, DATA + 0x100, 0, 0, 0, 0]),
            0
        );
        let mut kind = [0; 8];
        m.read(GuestAddr(DATA + 0x100), &mut kind).unwrap();
        assert_eq!(u64::from_le_bytes(kind), 0x4e55_4c4c);
    }
    #[test]
    fn unshare_gives_new_namespaces_and_refuses_the_others() {
        let (mut k, mut t, m) = setup();
        let einval = Errno::EINVAL.to_syscall_return();
        // Nothing to unshare: one thread, its own dispositions and memory.
        for flags in [0, 0x100, 0x200, 0x400, 0x800, 0x1_0000, 0x4_0000, 0x4_0f00] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 272, [flags, 0, 0, 0, 0, 0]),
                0,
                "{flags:#x}"
            );
        }
        // Unknown flags, and the upper half of the register.
        for flags in [0x8, 0x1000, 0x1_0000_0000] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 272, [flags, 0, 0, 0, 0, 0]),
                einval
            );
        }
        let before = [
            "uts",
            "ipc",
            "mnt",
            "cgroup",
            "time",
            "time_for_children",
            "net",
        ]
        .map(|name| link(&mut k, &mut t, &m, &format!("/proc/self/ns/{name}")));
        assert_eq!(before[0], b"uts:[4026531838]");
        for flags in [NEWUTS, NEWIPC, NEWNS, NEWCGROUP, NEWTIME] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 272, [flags, 0, 0, 0, 0, 0]),
                0,
                "{flags:#x}"
            );
        }
        let after = [
            "uts",
            "ipc",
            "mnt",
            "cgroup",
            "time",
            "time_for_children",
            "net",
        ]
        .map(|name| link(&mut k, &mut t, &m, &format!("/proc/self/ns/{name}")));
        // New ones of each, but the time namespace, which is the children's.
        for i in [0, 1, 2, 3, 5] {
            assert_ne!(before[i], after[i], "{i}");
            assert_eq!(before[i][..4], after[i][..4]);
        }
        assert_eq!(before[4], after[4]);
        assert_eq!(before[6], after[6]);
        assert_eq!(&after[5][..5], b"time:");
        // Without CAP_SYS_ADMIN, EPERM, but a user namespace needs none.
        t.state.credentials = t.state.credentials.setresuid(1000, 1000, 1000).unwrap();
        for flags in [NEWUTS, NEWIPC, NEWNS, NEWCGROUP, NEWTIME, NEWPID, NEWNET] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 272, [flags, 0, 0, 0, 0, 0]),
                Errno::EPERM.to_syscall_return()
            );
        }
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [NEWUSER, 0, 0, 0, 0, 0]),
            0
        );
    }
    #[test]
    fn a_uts_namespace_keeps_its_names_from_others() {
        let (mut k, mut t, m) = setup();
        k.group.register(1, Arc::new(SignalInbox::default()));
        let pid = syscall(&mut k, &mut t, &m, 56, [17, 0, 0, 0, 0, 0]);
        assert!(pid < 1 << 20);
        let (mut child, mut ct) = k.take_child().unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [NEWUTS, 0, 0, 0, 0, 0]), 0);
        assert_eq!(set_name(&mut k, &mut t, &m, 170, b"inside"), 0);
        assert_eq!(names(&mut k, &mut t, &m).0, b"inside");
        assert_eq!(names(&mut child, &mut ct, &m).0, b"paludarium");
        // A child of the process starts in its new namespace.
        let pid = syscall(&mut k, &mut t, &m, 56, [17, 0, 0, 0, 0, 0]);
        assert!(pid < 1 << 20);
        let (mut second, mut st) = k.take_child().unwrap();
        assert_eq!(names(&mut second, &mut st, &m).0, b"inside");
        // A clone with CLONE_NEWUTS gives the child a new one of its own.
        let pid = syscall(&mut k, &mut t, &m, 56, [NEWUTS | 17, 0, 0, 0, 0, 0]);
        assert!(pid < 1 << 20);
        let (mut third, mut tt) = k.take_child().unwrap();
        assert_eq!(set_name(&mut third, &mut tt, &m, 170, b"third"), 0);
        assert_eq!(names(&mut k, &mut t, &m).0, b"inside");
        assert_ne!(
            link(&mut k, &mut t, &m, "/proc/self/ns/uts"),
            link(&mut third, &mut tt, &m, "/proc/self/ns/uts")
        );
    }
    #[test]
    fn clone_checks_namespace_flags_as_linux_does() {
        let (mut k, mut t, m) = setup();
        k.group.register(1, Arc::new(SignalInbox::default()));
        let einval = Errno::EINVAL.to_syscall_return();
        // CLONE_FS with a new mount or user namespace, and CLONE_SYSVSEM
        // with a new IPC namespace: no child.
        for flags in [NEWNS | 0x200, NEWUSER | 0x200, NEWIPC | 0x4_0000] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 56, [flags | 17, 0, 0, 0, 0, 0]),
                einval,
                "{flags:#x}"
            );
            assert!(k.take_child().is_none());
        }
        // A thread may not have a new user or PID namespace; the others
        // need CAP_SYS_ADMIN.
        for flags in [NEWUSER, NEWPID] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 56, [flags | 0x1_0900, 0, 0, 0, 0, 0]),
                einval
            );
        }
        let user = t.state.credentials.setresuid(1000, 1000, 1000).unwrap();
        let root = std::mem::replace(&mut t.state.credentials, user);
        for flags in [NEWUTS, NEWIPC, NEWNS, NEWCGROUP, NEWPID] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 56, [flags | 17, 0, 0, 0, 0, 0]),
                Errno::EPERM.to_syscall_return()
            );
            assert!(k.take_child().is_none());
        }
        t.state.credentials = root;
        // A thread with a new UTS namespace has its own names.
        let tid = syscall(&mut k, &mut t, &m, 56, [NEWUTS | 0x1_0b00, 0, 0, 0, 0, 0]);
        assert!(tid < 1 << 20, "{}", tid as i64);
        let (mut thread, mut tt) = k.take_child().unwrap();
        assert_eq!(set_name(&mut thread, &mut tt, &m, 170, b"thread"), 0);
        assert_eq!(names(&mut k, &mut t, &m).0, b"paludarium");
    }
    #[test]
    fn a_new_time_namespace_is_entered_by_children_and_exec() {
        let (mut k, mut t, m) = setup();
        k.group.register(1, Arc::new(SignalInbox::default()));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [NEWTIME, 0, 0, 0, 0, 0]),
            0
        );
        let children = link(&mut k, &mut t, &m, "/proc/self/ns/time_for_children");
        assert_ne!(link(&mut k, &mut t, &m, "/proc/self/ns/time"), children);
        // A fork is in it; a vfork-like child sharing the memory is not.
        let pid = syscall(&mut k, &mut t, &m, 56, [17, 0, 0, 0, 0, 0]);
        assert!(pid < 1 << 20);
        let (mut child, mut ct) = k.take_child().unwrap();
        assert_eq!(
            link(&mut child, &mut ct, &m, "/proc/self/ns/time"),
            children
        );
        let pid = syscall(&mut k, &mut t, &m, 56, [0x100 | 17, 0, 0, 0, 0, 0]);
        assert!(pid < 1 << 20);
        let (mut shared, mut st) = k.take_child().unwrap();
        assert_ne!(
            link(&mut shared, &mut st, &m, "/proc/self/ns/time"),
            children
        );
        // clone3's CLONE_NEWTIME gives the child a new one, which it enters
        // as a fork enters its children's (`timens_on_fork`).
        m.write(GuestAddr(DATA + 3072), &[0; 88]).unwrap();
        m.write_u64(GuestAddr(DATA + 3072), NEWTIME).unwrap();
        m.write_u64(GuestAddr(DATA + 3072 + 32), 17).unwrap();
        let pid = syscall(&mut k, &mut t, &m, 435, [DATA + 3072, 88, 0, 0, 0, 0]);
        assert!(pid < 1 << 20, "{}", pid as i64);
        let (mut third, mut tt) = k.take_child().unwrap();
        let own = link(&mut third, &mut tt, &m, "/proc/self/ns/time");
        assert_ne!(own, children);
        assert_eq!(
            link(&mut third, &mut tt, &m, "/proc/self/ns/time_for_children"),
            own
        );
    }
    /// `/proc/self/timens_offsets` sets the offsets of the time namespace
    /// children take until a task enters it: a fork in it reads its
    /// monotonic and boot-time clocks moved by them, and the real-time
    /// clock not; the caller's own clocks stay. Its uptime moves too, and
    /// an absolute time it sets a timer to is on its clocks.
    #[test]
    fn a_new_time_namespace_s_offsets_move_its_clocks_once_set() {
        let (mut k, mut t, m) = setup();
        k.group.register(1, Arc::new(SignalInbox::default()));
        let file = |k: &mut Kernel, t: &mut Thread, write: Option<&[u8]>| {
            m.write(GuestAddr(DATA), b"/proc/self/timens_offsets\0")
                .unwrap();
            let fd = syscall(k, t, &m, 2, [DATA, 2, 0, 0, 0, 0]);
            assert!(fd < 1024, "{}", fd as i64);
            let result = match write {
                Some(bytes) => {
                    m.write(GuestAddr(DATA + 512), bytes).unwrap();
                    let n = syscall(k, t, &m, 1, [fd, DATA + 512, bytes.len() as u64, 0, 0, 0]);
                    Err(n)
                }
                None => {
                    let n = syscall(k, t, &m, 0, [fd, DATA + 1024, 256, 0, 0, 0]);
                    let mut text = vec![0; n as usize];
                    m.read(GuestAddr(DATA + 1024), &mut text).unwrap();
                    Ok(text)
                }
            };
            syscall(k, t, &m, 3, [fd, 0, 0, 0, 0, 0]);
            result
        };
        let clock = |k: &mut Kernel, t: &mut Thread, id: u64| {
            assert_eq!(syscall(k, t, &m, 228, [id, DATA + 2048, 0, 0, 0, 0]), 0);
            let s = m.read_u64(GuestAddr(DATA + 2048)).unwrap();
            let ns = m.read_u64(GuestAddr(DATA + 2056)).unwrap();
            i128::from(s) * 1_000_000_000 + i128::from(ns)
        };
        assert_eq!(
            file(&mut k, &mut t, None).unwrap(),
            b"monotonic           0         0\nboottime            0         0\n"
        );
        // The first namespace has had its tasks from the start.
        let written = b"monotonic 1000 0\nboottime 2000 5\n";
        assert_eq!(
            file(&mut k, &mut t, Some(written)),
            Err(Errno::EACCES.to_syscall_return())
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [NEWTIME, 0, 0, 0, 0, 0]),
            0
        );
        for (bad, errno) in [
            (&b"realtime 1 0\n"[..], Errno::EINVAL),
            (b"monotonic 1 1000000000\n", Errno::EINVAL),
            (b"monotonic 1\n", Errno::EINVAL),
            (b"monotonic 1 0\n\nboottime 1 0\n", Errno::EINVAL),
            (b"monotonicc 1 0\n", Errno::EINVAL),
            (b"monotonic 1 -1\n", Errno::EINVAL),
            (b"monotonic -100000000000 0\n", Errno(34)),
            (b"boottime 9000000000 0\n", Errno(34)),
        ] {
            assert_eq!(
                file(&mut k, &mut t, Some(bad)),
                Err(errno.to_syscall_return()),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        assert_eq!(
            file(&mut k, &mut t, Some(written)),
            Err(written.len() as u64)
        );
        // Two lines are read, and the write takes no more.
        assert_eq!(
            file(&mut k, &mut t, Some(b"7 3 0\n1 4 0 and more\nboottime x\n")),
            Err(21)
        );
        assert_eq!(
            file(&mut k, &mut t, None).unwrap(),
            b"monotonic           4         0\nboottime            3         0\n"
        );
        assert_eq!(
            file(&mut k, &mut t, Some(written)),
            Err(written.len() as u64)
        );
        // By number too, and the other clock's stays.
        assert_eq!(file(&mut k, &mut t, Some(b"1 1000 0\n")), Err(9));
        assert_eq!(
            file(&mut k, &mut t, None).unwrap(),
            b"monotonic        1000         0\nboottime         2000         5\n"
        );
        let btime = |k: &mut Kernel, t: &mut Thread| {
            m.write(GuestAddr(DATA), b"/proc/stat\0").unwrap();
            let fd = syscall(k, t, &m, 2, [DATA, 0, 0, 0, 0, 0]);
            let mut text = Vec::new();
            loop {
                let n = syscall(k, t, &m, 0, [fd, DATA + 3072, 1024, 0, 0, 0]);
                assert!(n <= 1024, "{}", n as i64);
                if n == 0 {
                    break;
                }
                let mut chunk = vec![0; n as usize];
                m.read(GuestAddr(DATA + 3072), &mut chunk).unwrap();
                text.extend(chunk);
            }
            syscall(k, t, &m, 3, [fd, 0, 0, 0, 0, 0]);
            let text = String::from_utf8(text).unwrap();
            let line = text.lines().find_map(|l| l.strip_prefix("btime ")).unwrap();
            line.parse::<i64>().unwrap()
        };
        let parent_btime = btime(&mut k, &mut t);
        let (mono, boot, real) = (
            clock(&mut k, &mut t, 1),
            clock(&mut k, &mut t, 7),
            clock(&mut k, &mut t, 0),
        );
        let pid = syscall(&mut k, &mut t, &m, 56, [17, 0, 0, 0, 0, 0]);
        assert!(pid < 1 << 20);
        let (mut child, mut ct) = k.take_child().unwrap();
        let second = 1_000_000_000;
        let moved = |now: i128, before: i128| now - before;
        let child_mono = moved(clock(&mut child, &mut ct, 1), mono);
        assert!(
            (1000 * second..1001 * second).contains(&child_mono),
            "{child_mono}"
        );
        let child_boot = moved(clock(&mut child, &mut ct, 7), boot);
        assert!(
            (2000 * second..2001 * second).contains(&child_boot),
            "{child_boot}"
        );
        // Boot time is as early as the boot-time clock is ahead.
        let moved_btime = parent_btime - btime(&mut child, &mut ct);
        assert!((1999..=2001).contains(&moved_btime), "{moved_btime}");
        let child_real = moved(clock(&mut child, &mut ct, 0), real);
        assert!((0..second).contains(&child_real), "{child_real}");
        // The caller's own clocks stay.
        assert!(clock(&mut k, &mut t, 1) - mono < second);
        // An absolute time on its clocks is the child's: 5 s from its now
        // is 5 s left, for a timer file and a POSIX timer.
        let left = || {
            let s = m.read_u64(GuestAddr(DATA + 2560 + 16)).unwrap();
            let ns = m.read_u64(GuestAddr(DATA + 2560 + 24)).unwrap();
            i128::from(s) * 1_000_000_000 + i128::from(ns)
        };
        let at = |k: &mut Kernel, t: &mut Thread, id: u64| {
            let then = clock(k, t, id) + 5 * second;
            m.write(GuestAddr(DATA + 2560), &[0; 32]).unwrap();
            m.write_u64(GuestAddr(DATA + 2560 + 16), (then / second) as u64)
                .unwrap();
            m.write_u64(GuestAddr(DATA + 2560 + 24), (then % second) as u64)
                .unwrap();
        };
        for id in [1, 7] {
            let fd = syscall(&mut child, &mut ct, &m, 283, [id, 0, 0, 0, 0, 0]);
            assert!(fd < 1024, "{}", fd as i64);
            at(&mut child, &mut ct, id);
            let set = [fd, 1, DATA + 2560, 0, 0, 0];
            assert_eq!(syscall(&mut child, &mut ct, &m, 286, set), 0);
            let get = [fd, DATA + 2560, 0, 0, 0, 0];
            assert_eq!(syscall(&mut child, &mut ct, &m, 287, get), 0);
            let remaining = left();
            assert!(
                (4 * second..=5 * second).contains(&remaining),
                "{id}: {remaining}"
            );
            syscall(&mut child, &mut ct, &m, 3, [fd, 0, 0, 0, 0, 0]);
            // timer_create with no sigevent, then timer_settime and
            // timer_gettime.
            let made = [id, 0, DATA + 2600, 0, 0, 0];
            assert_eq!(syscall(&mut child, &mut ct, &m, 222, made), 0);
            let timer = m.read_u64(GuestAddr(DATA + 2600)).unwrap() as u32 as u64;
            at(&mut child, &mut ct, id);
            let set = [timer, 1, DATA + 2560, 0, 0, 0];
            assert_eq!(syscall(&mut child, &mut ct, &m, 223, set), 0);
            let get = [timer, DATA + 2560, 0, 0, 0, 0];
            assert_eq!(syscall(&mut child, &mut ct, &m, 224, get), 0);
            let remaining = left();
            assert!(
                (4 * second..=5 * second).contains(&remaining),
                "{id}: {remaining}"
            );
            syscall(&mut child, &mut ct, &m, 226, [timer, 0, 0, 0, 0, 0]);
        }
        // A task has entered it: no more writes.
        assert_eq!(
            file(&mut k, &mut t, Some(written)),
            Err(Errno::EACCES.to_syscall_return())
        );
    }
    #[test]
    fn o_path_opens_a_generated_file_s_path_alone_whatever_else_it_asks() {
        const O_PATH: u64 = 0o10000000;
        let (mut k, mut t, m) = setup();
        let mut call = |n, a| syscall(&mut k, &mut t, &m, n, a);
        for path in [
            "/proc",
            "/proc/self/status",
            "/dev",
            "/dev/null",
            "/dev/ptmx",
        ] {
            m.write(GuestAddr(DATA), format!("{path}\0").as_bytes())
                .unwrap();
            // With O_RDWR, O_CREAT and O_TRUNC.
            let fd = call(2, [DATA, O_PATH | 0o1102, 0, 0, 0, 0]);
            assert!(fd < 1024, "{path}: {}", fd as i64);
            assert_eq!(call(72, [fd, 3, 0, 0, 0, 0]), O_PATH, "{path}");
            let read = call(0, [fd, DATA + 512, 1, 0, 0, 0]);
            assert_eq!(read, Errno::EBADF.to_syscall_return(), "{path}");
            assert_eq!(call(3, [fd, 0, 0, 0, 0, 0]), 0);
        }
        // No pseudo-terminal was made, and a file is no directory.
        m.write(GuestAddr(DATA), b"/dev/pts/0\0").unwrap();
        let missing = call(2, [DATA, O_PATH, 0, 0, 0, 0]);
        assert_eq!(missing, Errno::ENOENT.to_syscall_return());
        m.write(GuestAddr(DATA), b"/proc/uptime\0").unwrap();
        let directory = call(2, [DATA, 0o200000, 0, 0, 0, 0]);
        assert_eq!(directory, Errno::ENOTDIR.to_syscall_return());
    }

    #[test]
    fn setns_enters_the_namespaces_of_a_file_or_a_process() {
        let (mut k, mut t, m) = setup();
        k.group.register(1, Arc::new(SignalInbox::default()));
        let pid = syscall(
            &mut k,
            &mut t,
            &m,
            56,
            [NEWUTS | NEWIPC | 17, 0, 0, 0, 0, 0],
        );
        assert!(pid < 1 << 20);
        let (mut child, mut ct) = k.take_child().unwrap();
        assert_eq!(set_name(&mut child, &mut ct, &m, 170, b"child"), 0);
        let theirs = link(&mut k, &mut t, &m, &format!("/proc/{pid}/ns/uts"));
        assert_eq!(theirs, link(&mut child, &mut ct, &m, "/proc/self/ns/uts"));
        m.write(GuestAddr(DATA), format!("/proc/{pid}/ns/uts\0").as_bytes())
            .unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 0, 0, 0, 0, 0]);
        assert!(fd < 1024, "{}", fd as i64);
        // A namespace file is only a handle: reading it is EINVAL, and its
        // descriptor's link names the namespace.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 0, [fd, DATA + 512, 8, 0, 0, 0]),
            einval()
        );
        assert_eq!(
            link(&mut k, &mut t, &m, &format!("/proc/self/fd/{fd}")),
            theirs
        );
        // The wrong kind, then the right one or none.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [fd, NEWIPC, 0, 0, 0, 0]),
            einval()
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [fd, NEWUTS, 0, 0, 0, 0]),
            0
        );
        assert_eq!(names(&mut k, &mut t, &m).0, b"child");
        assert_eq!(link(&mut k, &mut t, &m, "/proc/self/ns/uts"), theirs);
        // A pidfd and the namespaces to enter: none or an unknown flag is
        // EINVAL; a user namespace is the thread's own (EINVAL).
        let pidfd = syscall(&mut k, &mut t, &m, 434, [pid, 0, 0, 0, 0, 0]);
        assert!(pidfd < 1024);
        for flags in [0, 0x100, NEWUSER | NEWIPC] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 308, [pidfd, flags, 0, 0, 0, 0]),
                einval()
            );
        }
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [pidfd, NEWIPC, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            link(&mut k, &mut t, &m, "/proc/self/ns/ipc"),
            link(&mut child, &mut ct, &m, "/proc/self/ns/ipc")
        );
        // Neither a namespace file nor a pidfd.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [0, 0, 0, 0, 0, 0]),
            einval()
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [999, 0, 0, 0, 0, 0]),
            Errno::EBADF.to_syscall_return()
        );
        // Without CAP_SYS_ADMIN, EPERM.
        t.state.credentials = t.state.credentials.setresuid(1000, 1000, 1000).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [fd, 0, 0, 0, 0, 0]),
            Errno::EPERM.to_syscall_return()
        );
    }
    #[test]
    fn setns_into_a_mount_namespace_moves_to_its_root() {
        let (mut k, mut t, m) = setup();
        m.write(GuestAddr(DATA), b"/proc/self/ns/mnt\0").unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 0, 0, 0, 0, 0]);
        assert!(fd < 1024);
        m.write(GuestAddr(DATA), b"/namespaces\0").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 83, [DATA, 0o755, 0, 0, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 80, [DATA, 0, 0, 0, 0, 0]), 0);
        // A working directory another thread shares: EINVAL.
        let shared = k.files.for_clone(true, true).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [fd, 0, 0, 0, 0, 0]),
            einval()
        );
        // With another kind too, by a pidfd, as since Linux's 948e604aca8a
        // (7.0 enters both).
        let pidfd = syscall(&mut k, &mut t, &m, 434, [1, 0, 0, 0, 0, 0]);
        assert!(pidfd < 1024);
        let both = [pidfd, NEWNS | NEWUTS, 0, 0, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 308, both), einval());
        drop(shared);
        assert_eq!(syscall(&mut k, &mut t, &m, 308, both), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 308, [fd, 0, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 79, [DATA, 64, 0, 0, 0, 0]), 2);
        let mut cwd = [0; 2];
        m.read(GuestAddr(DATA), &mut cwd).unwrap();
        assert_eq!(&cwd, b"/\0");
        // A time namespace needs the thread alone (EUSERS).
        m.write(GuestAddr(DATA), b"/proc/self/ns/time\0").unwrap();
        let time = syscall(&mut k, &mut t, &m, 2, [DATA, 0, 0, 0, 0, 0]);
        k.group.register(1, Arc::new(SignalInbox::default()));
        k.group.register(2, Arc::new(SignalInbox::default()));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [time, 0, 0, 0, 0, 0]),
            Errno(87).to_syscall_return()
        );
    }
    /// `open_tree` with `OPEN_TREE_NAMESPACE` gives a new mount namespace
    /// whose root is a copy of the mount at the path, with `AT_RECURSIVE`
    /// the mounts below it too, which `setns` enters; of another user
    /// namespace's mount namespace, the copies are locked.
    #[test]
    fn open_tree_namespace_makes_a_namespace_of_a_copy() {
        let (mut k, mut t, m) = setup();
        let put = |m: &AddressSpace, at: u64, text: &str| {
            m.write(GuestAddr(DATA + at), format!("{text}\0").as_bytes())
                .unwrap();
            DATA + at
        };
        let (none, tmpfs) = (put(&m, 0, "none"), put(&m, 0x10, "tmpfs"));
        let (tree, inner) = (put(&m, 0x20, "/tree"), put(&m, 0x40, "/tree/in"));
        let (file, deep) = (put(&m, 0x60, "/tree/f"), put(&m, 0x80, "/tree/in/y"));
        let call = |k: &mut Kernel, t: &mut Thread, n: u64, a: &[u64]| {
            let mut all = [0; 6];
            all[..a.len()].copy_from_slice(a);
            syscall(k, t, &m, n, all)
        };
        assert_eq!(call(&mut k, &mut t, 83, &[tree, 0o755]), 0);
        assert_eq!(call(&mut k, &mut t, 165, &[none, tree, tmpfs, 0, 0]), 0);
        assert_eq!(call(&mut k, &mut t, 83, &[inner, 0o755]), 0);
        assert_eq!(call(&mut k, &mut t, 165, &[none, inner, tmpfs, 0, 0]), 0);
        for path in [file, deep] {
            let fd = call(&mut k, &mut t, 2, &[path, 0o101, 0o644]);
            assert!(fd < 1024);
            assert_eq!(call(&mut k, &mut t, 3, &[fd]), 0);
        }
        let fdcwd = (-100i64) as u64;
        let (namespace, recursive, cloexec) = (2, 0x8000, 0o2_000_000);
        // A file is ENOTDIR (Linux master's create_new_namespace), the
        // generated /proc not supported.
        assert_eq!(
            call(&mut k, &mut t, 428, &[fdcwd, file, namespace]),
            Errno::ENOTDIR.to_syscall_return()
        );
        let proc = put(&m, 0xa0, "/proc");
        assert_eq!(
            call(&mut k, &mut t, 428, &[fdcwd, proc, namespace]),
            Errno::EOPNOTSUPP.to_syscall_return()
        );
        let alone = call(&mut k, &mut t, 428, &[fdcwd, tree, namespace]);
        assert!(alone < 1024, "{}", alone as i64);
        let all = call(
            &mut k,
            &mut t,
            428,
            &[fdcwd, tree, namespace | recursive | cloexec],
        );
        assert!(all < 1024, "{}", all as i64);
        assert_eq!(call(&mut k, &mut t, 72, &[alone, 1]), 0);
        assert_eq!(call(&mut k, &mut t, 72, &[all, 1]), 1);
        let first = link(&mut k, &mut t, &m, "/proc/self/ns/mnt");
        let theirs = link(&mut k, &mut t, &m, &format!("/proc/self/fd/{alone}"));
        assert!(theirs.starts_with(b"mnt:[") && theirs != first);
        let mountinfo = |k: &mut Kernel, t: &mut Thread| {
            let path = put(&m, 0x100, "/proc/self/mountinfo");
            let fd = syscall(k, t, &m, 2, [path, 0, 0, 0, 0, 0]);
            let n = syscall(k, t, &m, 0, [fd, DATA + 0x400, 0xc00, 0, 0, 0]);
            assert_eq!(syscall(k, t, &m, 3, [fd, 0, 0, 0, 0, 0]), 0);
            let mut bytes = vec![0; n as usize];
            m.read(GuestAddr(DATA + 0x400), &mut bytes).unwrap();
            String::from_utf8(bytes).unwrap()
        };
        // The first namespace is as it was.
        assert_eq!(mountinfo(&mut k, &mut t).lines().count(), 9);
        // In the copy without recursion, the tmpfs is the root, and the
        // mount below is not there.
        let (top, below) = (put(&m, 0xc0, "/f"), put(&m, 0xe0, "/in/y"));
        let stat = DATA + 0x200;
        assert_eq!(call(&mut k, &mut t, 308, &[alone, NEWNS]), 0);
        assert_eq!(link(&mut k, &mut t, &m, "/proc/self/ns/mnt"), theirs);
        assert_eq!(call(&mut k, &mut t, 4, &[top, stat]), 0);
        assert_eq!(
            call(&mut k, &mut t, 4, &[below, stat]),
            Errno::ENOENT.to_syscall_return()
        );
        let (procs, null) = (put(&m, 0x160, "/proc/self"), put(&m, 0x180, "/dev/null"));
        // The generated /proc and /dev stay at its /proc and /dev, where
        // Linux has them only where the copy mounts them (a limitation).
        assert_eq!(call(&mut k, &mut t, 4, &[procs, stat]), 0);
        assert_eq!(call(&mut k, &mut t, 4, &[null, stat]), 0);
        let info = mountinfo(&mut k, &mut t);
        assert_eq!(info.lines().count(), 1, "{info}");
        assert!(info.contains(" / / rw,relatime - tmpfs none "), "{info}");
        // With it, the mount below comes along.
        assert_eq!(call(&mut k, &mut t, 308, &[all, 0]), 0);
        assert_eq!(call(&mut k, &mut t, 4, &[below, stat]), 0);
        let info = mountinfo(&mut k, &mut t);
        assert_eq!(info.lines().count(), 2, "{info}");
        assert!(info.contains(" / /in rw,relatime - tmpfs none "), "{info}");
        // From a new user namespace, a copy of a mount with one below it
        // needs AT_RECURSIVE (EINVAL), and its copies are locked.
        assert_eq!(call(&mut k, &mut t, 272, &[NEWUSER]), 0);
        let root = put(&m, 0x120, "/");
        assert_eq!(
            call(&mut k, &mut t, 428, &[fdcwd, root, namespace]),
            einval()
        );
        let locked = call(&mut k, &mut t, 428, &[fdcwd, root, namespace | recursive]);
        assert!(locked < 1024, "{}", locked as i64);
        assert_eq!(call(&mut k, &mut t, 308, &[locked, NEWNS]), 0);
        let inside = put(&m, 0x140, "/in");
        assert_eq!(call(&mut k, &mut t, 166, &[inside, 0]), einval());
        assert_eq!(call(&mut k, &mut t, 4, &[below, stat]), 0);
    }
    #[test]
    fn clone_ignores_the_upper_half_of_its_flags() {
        // sys_clone keeps the low 32 bits: the bit clone3's CLONE_NEWTIME
        // travels in is a plain fork from clone, as are CLONE_CLEAR_SIGHAND's,
        // with or without CAP_SYS_ADMIN, and the child stays in the time
        // namespace.
        let (mut k, mut t, m) = setup();
        k.group.register(1, Arc::new(SignalInbox::default()));
        let time = link(&mut k, &mut t, &m, "/proc/self/ns/time");
        t.state.credentials = t.state.credentials.setresuid(1000, 1000, 1000).unwrap();
        for high in [
            crate::namespaces::CLONE3_NEWTIME,
            crate::processes::CLONE_CLEAR_SIGHAND,
        ] {
            let pid = syscall(&mut k, &mut t, &m, 56, [high | 17, 0, 0, 0, 0, 0]);
            assert!(pid < 1 << 20, "{high:#x}: {}", pid as i64);
            let (mut child, mut ct) = k.take_child().unwrap();
            assert_eq!(link(&mut child, &mut ct, &m, "/proc/self/ns/time"), time);
            assert_eq!(
                link(&mut child, &mut ct, &m, "/proc/self/ns/time_for_children"),
                time
            );
        }
    }
    #[test]
    fn setns_into_a_time_namespace_enters_it_and_gives_it_to_children() {
        let (mut k, mut t, m) = setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [NEWTIME, 0, 0, 0, 0, 0]),
            0
        );
        let theirs = link(&mut k, &mut t, &m, "/proc/self/ns/time_for_children");
        assert_ne!(link(&mut k, &mut t, &m, "/proc/self/ns/time"), theirs);
        m.write(GuestAddr(DATA), b"/proc/self/ns/time_for_children\0")
            .unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 0, 0, 0, 0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 308, [fd, 0, 0, 0, 0, 0]), 0);
        assert_eq!(link(&mut k, &mut t, &m, "/proc/self/ns/time"), theirs);
        assert_eq!(
            link(&mut k, &mut t, &m, "/proc/self/ns/time_for_children"),
            theirs
        );
    }
    fn einval() -> u64 {
        Errno::EINVAL.to_syscall_return()
    }
    #[test]
    fn proc_lists_and_stats_the_namespace_links() {
        let (mut k, mut t, m) = setup();
        m.write(GuestAddr(DATA), b"/proc/self/ns\0").unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 0o200000, 0, 0, 0, 0]);
        assert!(fd < 1024, "{}", fd as i64);
        let count = syscall(&mut k, &mut t, &m, 217, [fd, DATA + 512, 1024, 0, 0, 0]);
        assert!(count < 1024);
        let mut bytes = vec![0; count as usize];
        m.read(GuestAddr(DATA + 512), &mut bytes).unwrap();
        let mut names = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let length = u16::from_le_bytes([bytes[at + 16], bytes[at + 17]]) as usize;
            let name = &bytes[at + 19..at + length];
            names.push(
                String::from_utf8_lossy(&name[..name.iter().position(|&b| b == 0).unwrap()])
                    .into_owned(),
            );
            at += length;
        }
        assert_eq!(
            names,
            [
                ".",
                "..",
                "net",
                "uts",
                "ipc",
                "pid",
                "pid_for_children",
                "user",
                "mnt",
                "cgroup",
                "time",
                "time_for_children"
            ]
        );
        // The link itself, and the namespace's file it leads to.
        m.write(GuestAddr(DATA), b"/proc/self/ns/uts\0").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 6, [DATA, DATA + 512, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            m.read_u64(GuestAddr(DATA + 512 + 24)).unwrap() as u32,
            0o120_777
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 4, [DATA, DATA + 512, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            m.read_u64(GuestAddr(DATA + 512 + 24)).unwrap() as u32,
            0o100_444
        );
        assert_eq!(
            m.read_u64(GuestAddr(DATA + 512 + 8)).unwrap(),
            4_026_531_838
        );
        m.write(GuestAddr(DATA), b"/proc/self/ns/nope\0").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 4, [DATA, DATA + 512, 0, 0, 0, 0]),
            Errno::ENOENT.to_syscall_return()
        );
    }
    #[test]
    fn unshare_files_and_fs_give_the_thread_its_own() {
        let (mut k, mut t, m) = setup();
        let shared = k.files.for_clone(true, true).unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [0x400, 0, 0, 0, 0, 0]), 0);
        // The identity is the working directory, the umask and the table.
        let (own, other) = (k.files.identity(), shared.identity());
        assert_eq!((own[..2] == other[..2], own[2] == other[2]), (true, false));
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [0x200, 0, 0, 0, 0, 0]), 0);
        let own = k.files.identity();
        assert_eq!((own[0] == other[0], own[1] == other[1]), (false, false));
    }
    #[test]
    fn unshare_refuses_a_shared_thread_group_dispositions_or_memory() {
        let einval = Errno::EINVAL.to_syscall_return();
        // A second thread: CLONE_THREAD, CLONE_SIGHAND and CLONE_VM.
        let (mut k, mut t, m) = setup();
        k.group.register(2, Arc::new(SignalInbox::default()));
        for flags in [0x100, 0x800, 0x1_0000] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 272, [flags, 0, 0, 0, 0, 0]),
                einval
            );
        }
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [0x400, 0, 0, 0, 0, 0]), 0);
        // Dispositions shared with a CLONE_VM | CLONE_SIGHAND child.
        let (mut k, mut t, m) = setup();
        k.group.register(1, Arc::new(SignalInbox::default()));
        assert_ne!(
            syscall(&mut k, &mut t, &m, 56, [0x900 | 17, 0, 0, 0, 0, 0]) as i64,
            -1
        );
        let (mut child, mut ct) = k.take_child().unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [0x800, 0, 0, 0, 0, 0]),
            einval
        );
        assert_eq!(
            syscall(&mut child, &mut ct, &m, 272, [0x100, 0, 0, 0, 0, 0]),
            einval
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [0x1_0000, 0, 0, 0, 0, 0]),
            0
        );
        // Memory shared with a CLONE_VM child, which has its own dispositions.
        let (mut k, mut t, m) = setup();
        k.group.register(1, Arc::new(SignalInbox::default()));
        k.publish(1, &t.state, &m);
        assert_ne!(
            syscall(&mut k, &mut t, &m, 56, [0x100 | 17, 0, 0, 0, 0, 0]) as i64,
            -1
        );
        let (mut child, mut ct) = k.take_child().unwrap();
        assert_eq!(
            syscall(&mut child, &mut ct, &m, 272, [0x800, 0, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut child, &mut ct, &m, 272, [0x100, 0, 0, 0, 0, 0]),
            einval
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [0x100, 0, 0, 0, 0, 0]),
            einval
        );
    }
    #[test]
    fn ioprio_get_reports_the_default_of_the_threads_found() {
        let (mut k, mut t, m) = setup();
        let ret = |k: &mut Kernel, t: &mut Thread, which: u64, who: u64| {
            syscall(k, t, &m, 252, [which, who, 0, 0, 0, 0])
        };
        let esrch = Errno(3).to_syscall_return();
        for which in 1..=3 {
            assert_eq!(ret(&mut k, &mut t, which, 0), 0, "{which}");
        }
        assert_eq!(ret(&mut k, &mut t, 1, 1), 0);
        assert_eq!(ret(&mut k, &mut t, 1, 99), esrch);
        assert_eq!(ret(&mut k, &mut t, 1, u64::MAX), esrch);
        assert_eq!(ret(&mut k, &mut t, 2, 99), esrch);
        assert_eq!(ret(&mut k, &mut t, 3, 4242), esrch);
        for which in [0, 4, u64::MAX] {
            assert_eq!(
                ret(&mut k, &mut t, which, 0),
                Errno::EINVAL.to_syscall_return()
            );
        }
        // Several threads: ioprio_best counts each as best-effort level 4.
        k.group.register(2, Arc::new(SignalInbox::default()));
        k.group.set_nice(2, 0);
        assert_eq!(ret(&mut k, &mut t, 1, 0), 0);
        assert_eq!(ret(&mut k, &mut t, 2, 0), 2 << 13 | 4);
        // The upper halves are not read.
        assert_eq!(
            ret(&mut k, &mut t, 0xffff_ffff_0000_0001, 0xffff_ffff_0000_0000),
            0
        );
    }
}
mod orphaned_groups {
    use super::*;
    const SIGHUP: u64 = 1 << 0;
    const SIGCONT: u64 = 1 << 17;
    /// The parent makes itself a subreaper, a child `m` starts a session, and
    /// its child `c` leads a group of that session with SIGHUP and SIGCONT
    /// blocked, so that they stay pending where the test can see them.
    fn session_with_group(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
    ) -> [(Box<Kernel>, Thread, Arc<AddressSpace>); 2] {
        assert_eq!(syscall(k, t, m, 157, [36, 1, 0, 0, 0, 0]), 0);
        let (mut s, mut st, sm) = fork(k, t, m);
        assert_eq!(
            syscall(&mut s, &mut st, &sm, 112, [0; 6]),
            u64::from(st.tid)
        );
        let (mut c, mut ct, cm) = fork(&mut s, &mut st, &sm);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 109, [0; 6]), 0);
        cm.write_u64(GuestAddr(DATA + 512), SIGHUP | SIGCONT)
            .unwrap();
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 14, [0, DATA + 512, 0, 8, 0, 0]),
            0
        );
        [(s, st, sm), (c, ct, cm)]
    }
    fn pending(c: &mut Kernel, ct: &mut Thread, cm: &AddressSpace) -> u64 {
        assert_eq!(syscall(c, ct, cm, 127, [DATA + 520, 8, 0, 0, 0, 0]), 0);
        cm.read_u64(GuestAddr(DATA + 520)).unwrap()
    }
    #[test]
    fn a_stopped_group_orphaned_by_an_exit_gets_sighup_and_sigcont() {
        let (mut k, mut t, m) = setup();
        let [(mut s, mut st, sm), (mut c, mut ct, cm)] = session_with_group(&mut k, &mut t, &m);
        syscall(&mut c, &mut ct, &cm, 62, [0, 19, 0, 0, 0, 0]);
        assert!(c.group.is_stopped());
        // The session leader linked the group to its session; its exit
        // leaves the group with a parent in another session.
        finish(&mut s, &mut st, &sm, ExitStatus::Exited(0));
        assert!(!c.group.is_stopped());
        assert_eq!(pending(&mut c, &mut ct, &cm), SIGHUP | SIGCONT);
        // From the kernel: si_code SI_KERNEL, and no sender.
        cm.write(
            GuestAddr(DATA + 528),
            &[SIGHUP, 0, 0].map(u64::to_le_bytes).concat(),
        )
        .unwrap();
        assert_eq!(
            syscall(
                &mut c,
                &mut ct,
                &cm,
                128,
                [DATA + 528, DATA + 640, DATA + 536, 8, 0, 0]
            ),
            1
        );
        let word = |at: u64| cm.read_u64(GuestAddr(DATA + 640 + at)).unwrap() as u32;
        assert_eq!((word(8), word(16)), (0x80, 0));
    }
    #[test]
    fn a_group_without_a_stopped_member_gets_nothing() {
        let (mut k, mut t, m) = setup();
        let [(mut s, mut st, sm), (mut c, mut ct, cm)] = session_with_group(&mut k, &mut t, &m);
        finish(&mut s, &mut st, &sm, ExitStatus::Exited(0));
        assert_eq!(pending(&mut c, &mut ct, &cm), 0);
    }
    #[test]
    fn a_group_still_linked_to_its_session_is_not_orphaned() {
        // Without the new session, the subreaper that adopts the child is in
        // another group of the same session and keeps the group linked.
        let (mut k, mut t, m) = setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [36, 1, 0, 0, 0, 0]), 0);
        let (mut s, mut st, sm) = fork(&mut k, &mut t, &m);
        let (mut c, mut ct, cm) = fork(&mut s, &mut st, &sm);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 109, [0; 6]), 0);
        cm.write_u64(GuestAddr(DATA + 512), SIGHUP | SIGCONT)
            .unwrap();
        syscall(&mut c, &mut ct, &cm, 14, [0, DATA + 512, 0, 8, 0, 0]);
        syscall(&mut c, &mut ct, &cm, 62, [0, 19, 0, 0, 0, 0]);
        finish(&mut s, &mut st, &sm, ExitStatus::Exited(0));
        assert!(c.group.is_stopped());
        assert_eq!(pending(&mut c, &mut ct, &cm), 0);
    }
    #[test]
    fn a_zombie_leader_reaped_on_adoption_still_has_its_group_told() {
        // The leader `z` of a group exits and stays a zombie; `g`, another
        // child of the session leader `s`, keeps the group linked and stops.
        // When `s` exits, the subreaper, which ignores SIGCHLD, adopts and
        // reaps `z` at once, and the group, now orphaned, is told.
        let (mut k, mut t, m) = setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [36, 1, 0, 0, 0, 0]), 0);
        let (mut s, mut st, sm) = fork(&mut k, &mut t, &m);
        syscall(&mut s, &mut st, &sm, 112, [0; 6]);
        let (mut z, mut zt, zm) = fork(&mut s, &mut st, &sm);
        assert_eq!(syscall(&mut z, &mut zt, &zm, 109, [0; 6]), 0);
        let (mut g, mut gt, gm) = fork(&mut s, &mut st, &sm);
        let (leader, member) = (u64::from(zt.tid), u64::from(gt.tid));
        assert_eq!(
            syscall(&mut s, &mut st, &sm, 109, [member, leader, 0, 0, 0, 0]),
            0
        );
        gm.write_u64(GuestAddr(DATA + 512), SIGHUP | SIGCONT)
            .unwrap();
        syscall(&mut g, &mut gt, &gm, 14, [0, DATA + 512, 0, 8, 0, 0]);
        let own = u64::from(gt.tid);
        syscall(&mut g, &mut gt, &gm, 62, [own, 19, 0, 0, 0, 0]);
        finish(&mut z, &mut zt, &zm, ExitStatus::Exited(0));
        assert!(g.group.is_stopped());
        let ignore = [1u64, 0, 0, 0].map(u64::to_le_bytes).concat();
        m.write(GuestAddr(DATA + 256), &ignore).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 13, [17, DATA + 256, 0, 8, 0, 0]),
            0
        );
        finish(&mut s, &mut st, &sm, ExitStatus::Exited(0));
        let echild = Errno(10).to_syscall_return();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [leader, 0, 1, 0, 0, 0]),
            echild
        );
        assert!(!g.group.is_stopped());
        assert_eq!(pending(&mut g, &mut gt, &gm), SIGHUP | SIGCONT);
    }
    #[test]
    fn the_exit_of_the_member_that_linked_its_own_group_orphans_it() {
        // `e` leads a group of the session and links it to its parent's
        // group; its child `g` stays in the group and stops.
        let (mut k, mut t, m) = setup();
        let [_, (mut e, mut et, em)] = session_with_group(&mut k, &mut t, &m);
        let (mut g, mut gt, gm) = fork(&mut e, &mut et, &em);
        let own = u64::from(gt.tid);
        syscall(&mut g, &mut gt, &gm, 62, [own, 19, 0, 0, 0, 0]);
        finish(&mut e, &mut et, &em, ExitStatus::Exited(0));
        assert!(!g.group.is_stopped());
        assert_eq!(pending(&mut g, &mut gt, &gm), SIGHUP | SIGCONT);
    }
}
mod kill_targets {
    use super::*;
    const USR1: u64 = 1 << 9;
    fn block(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) {
        m.write_u64(GuestAddr(DATA + 512), USR1).unwrap();
        assert_eq!(syscall(k, t, m, 14, [0, DATA + 512, 0, 8, 0, 0]), 0);
    }
    fn pending(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> u64 {
        assert_eq!(syscall(k, t, m, 127, [DATA + 520, 8, 0, 0, 0, 0]), 0);
        m.read_u64(GuestAddr(DATA + 520)).unwrap()
    }
    fn kill(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, target: i32, number: u64) -> u64 {
        syscall(k, t, m, 62, [i64::from(target) as u64, number, 0, 0, 0, 0])
    }
    fn esrch() -> u64 {
        Errno(3).to_syscall_return()
    }
    /// The first process with SIGUSR1 blocked, a child `c` in its group and
    /// a child `o` that leads a group of its own; both inherit the mask.
    fn family() -> [(Box<Kernel>, Thread, Arc<AddressSpace>); 3] {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m);
        let (c, ct, cm) = fork(&mut k, &mut t, &m);
        let (mut o, mut ot, om) = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut o, &mut ot, &om, 109, [0; 6]), 0);
        [(Box::new(k), t, Arc::new(m)), (c, ct, cm), (o, ot, om)]
    }
    #[test]
    fn zero_signals_the_whole_group_of_the_caller() {
        let [(mut k, mut t, m), (mut c, mut ct, cm), (mut o, mut ot, om)] = family();
        assert_eq!(kill(&mut c, &mut ct, &cm, 0, 10), 0);
        assert_eq!(pending(&mut k, &mut t, &m), USR1);
        assert_eq!(pending(&mut c, &mut ct, &cm), USR1);
        assert_eq!(pending(&mut o, &mut ot, &om), 0);
    }
    #[test]
    fn a_negative_target_names_a_group() {
        let [(mut k, mut t, m), (mut c, mut ct, cm), (mut o, mut ot, om)] = family();
        let group = -(ot.tid as i32);
        assert_eq!(kill(&mut k, &mut t, &m, group, 0), 0);
        assert_eq!(kill(&mut k, &mut t, &m, group, 10), 0);
        assert_eq!(pending(&mut o, &mut ot, &om), USR1);
        assert_eq!(pending(&mut k, &mut t, &m), 0);
        assert_eq!(pending(&mut c, &mut ct, &cm), 0);
        // A process that leads no group names none, whatever the signal.
        let none = -(ct.tid as i32);
        assert_eq!(kill(&mut k, &mut t, &m, none, 10), esrch());
        assert_eq!(kill(&mut k, &mut t, &m, none, 65), esrch());
        assert_eq!(
            kill(&mut k, &mut t, &m, group, 65),
            Errno::EINVAL.to_syscall_return()
        );
        assert_eq!(kill(&mut k, &mut t, &m, i32::MIN, 0), esrch());
    }
    #[test]
    fn minus_one_signals_all_but_the_first_process_and_the_caller() {
        let [(mut k, mut t, m), (mut c, mut ct, cm), (mut o, mut ot, om)] = family();
        assert_eq!(kill(&mut c, &mut ct, &cm, -1, 10), 0);
        assert_eq!(pending(&mut o, &mut ot, &om), USR1);
        assert_eq!(pending(&mut k, &mut t, &m), 0);
        assert_eq!(pending(&mut c, &mut ct, &cm), 0);
        assert_eq!(kill(&mut k, &mut t, &m, -1, 10), 0);
        assert_eq!(pending(&mut c, &mut ct, &cm), USR1);
        assert_eq!(pending(&mut k, &mut t, &m), 0);
        // With nobody else, there is no process to send to.
        let (mut k, mut t, m) = setup();
        assert_eq!(kill(&mut k, &mut t, &m, -1, 0), esrch());
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(kill(&mut c, &mut ct, &cm, -1, 0), esrch());
    }
    #[test]
    fn a_missing_process_is_esrch_before_an_invalid_signal() {
        let (mut k, mut t, m) = setup();
        assert_eq!(kill(&mut k, &mut t, &m, 99, 65), esrch());
        // A signal that is negative as an int is as invalid as one past 64.
        for number in [65, u64::from(u32::MAX), u64::MAX] {
            assert_eq!(
                kill(&mut k, &mut t, &m, 1, number),
                Errno::EINVAL.to_syscall_return()
            );
        }
    }
    #[test]
    fn the_target_and_the_signal_are_32_bit() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m);
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                62,
                [0xffff_ffff_0000_0001, 1 << 32 | 10, 0, 0, 0, 0]
            ),
            0
        );
        assert_eq!(pending(&mut k, &mut t, &m), USR1);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 62, [0xffff_fffe, 0, 0, 0, 0, 0]),
            esrch()
        );
    }
    #[test]
    fn a_thread_id_names_its_process() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        // CLONE_VM | CLONE_SIGHAND | CLONE_THREAD.
        let tid = syscall(&mut k, &mut t, &m, 56, [0x10900, 0, 0, 0, 0, 0]);
        assert!(tid > u64::from(ct.tid), "{tid:#x}");
        assert_eq!(kill(&mut c, &mut ct, &cm, tid as i32, 10), 0);
        assert_eq!(pending(&mut k, &mut t, &m), USR1);
    }
    #[test]
    fn a_zombie_still_counts() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 109, [0; 6]), 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        let pid = ct.tid as i32;
        assert_eq!(kill(&mut k, &mut t, &m, pid, 10), 0);
        assert_eq!(kill(&mut k, &mut t, &m, -pid, 10), 0);
        assert_eq!(kill(&mut k, &mut t, &m, -1, 10), 0);
        // It is found, and takes none of them.
        assert_eq!(c.group.shared_pending(), 0);
    }
}
mod signal_senders {
    use super::*;
    const USR1: u64 = 1 << 9;
    /// Blocks SIGUSR1, so that it stays pending where the test can see it.
    fn block(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) {
        m.write_u64(GuestAddr(DATA + 512), USR1).unwrap();
        assert_eq!(syscall(k, t, m, 14, [0, DATA + 512, 0, 8, 0, 0]), 0);
    }
    /// Takes the pending SIGUSR1 with rt_sigtimedwait (no wait) and returns
    /// its si_code and si_pid.
    fn take(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> (i32, u32) {
        m.write(
            GuestAddr(DATA),
            &[USR1, 0, 0].map(u64::to_le_bytes).concat(),
        )
        .unwrap();
        assert_eq!(
            syscall(k, t, m, 128, [DATA, DATA + 64, DATA + 8, 8, 0, 0]),
            10
        );
        let word = |at: u64| m.read_u64(GuestAddr(DATA + 64 + at)).unwrap() as u32;
        (word(8) as i32, word(16))
    }
    #[test]
    fn kill_reports_the_sender() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 62, [1, 10, 0, 0, 0, 0]), 0);
        assert_eq!(take(&mut k, &mut t, &m), (0, ct.tid));
        // Sent to its own group, the parent hears from the child as well.
        assert_eq!(syscall(&mut c, &mut ct, &cm, 62, [0, 10, 0, 0, 0, 0]), 0);
        assert_eq!(take(&mut k, &mut t, &m), (0, ct.tid));
        assert_eq!(take(&mut c, &mut ct, &cm), (0, ct.tid));
        // To itself, the sender is the receiver.
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [1, 10, 0, 0, 0, 0]), 0);
        assert_eq!(take(&mut k, &mut t, &m), (0, 1));
    }
    #[test]
    fn pidfd_send_signal_reports_the_sender() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pidfd = syscall(&mut c, &mut ct, &cm, 434, [1, 0, 0, 0, 0, 0]);
        assert!(pidfd < 1024, "{pidfd:#x}");
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 424, [pidfd, 10, 0, 0, 0, 0]),
            0
        );
        assert_eq!(take(&mut k, &mut t, &m), (0, ct.tid));
    }
    /// A pidfd of a task the caller's PID namespace does not number is
    /// `EINVAL`, before the signal is looked at.
    #[test]
    fn pidfd_send_signal_asks_whether_the_namespace_numbers_the_task() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m);
        let outer = syscall(&mut k, &mut t, &m, 434, [1, 0, 0, 0, 0, 0]);
        // CLONE_NEWPID, and SIGCHLD.
        syscall(&mut k, &mut t, &m, 56, [0x2000_0000 | 17, 0, 0, 0, 0, 0]);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        let own = syscall(&mut c, &mut ct, &cm, 434, [1, 0, 0, 0, 0, 0]);
        let below = syscall(&mut k, &mut t, &m, 434, [u64::from(ct.tid), 0, 0, 0, 0, 0]);
        let einval = Errno::EINVAL.to_syscall_return();
        for (number, info) in [(0, 0), (10, 0), (65, 0), (10, 8)] {
            let sent = [outer, number, info, 0, 0, 0];
            assert_eq!(syscall(&mut c, &mut ct, &cm, 424, sent), einval);
        }
        assert_eq!(k.group.shared_pending(), 0);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 424, [own, 0, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 424, [outer, 0, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 424, [below, 10, 0, 0, 0, 0]), 0);
    }
    /// What the pidfd names is looked for as the signal is sent, so another
    /// task that has its ID by then takes none.
    #[test]
    fn a_signal_by_pidfd_finds_no_later_task_of_the_id() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        // It leads a group, so that each scope finds it.
        assert_eq!(syscall(&mut c, &mut ct, &cm, 109, [0; 6]), 0);
        let ids = t.state.credentials.task_ids();
        let task = k.processes().task_ref(c.process().pid);
        let other = crate::processes::TaskRef::test(task.id, task.serial() + 1);
        for scope in [1, 2, 4] {
            let signal = || signals::PendingSignal::user(0, 0);
            let send = |task| {
                let sent = k
                    .processes()
                    .send_by_pidfd((1, &ids), task, scope, signal());
                sent.map_err(|e| e.0)
            };
            assert_eq!(send(task), Ok(()), "{scope}");
            assert_eq!(send(other), Err(3), "{scope}");
        }
    }
    /// A pidfd of a thread that is gone, whose ID the caller has by now, is
    /// not the caller's: a siginfo only the thread itself may send is
    /// refused (`EPERM`) before the task is looked for.
    #[test]
    fn a_pidfd_of_an_earlier_task_of_the_callers_id_is_not_the_callers() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m);
        let processes = k.processes();
        let own = processes.task_ref(t.tid);
        let earlier = crate::processes::TaskRef::test(own.id, own.serial() + 1);
        // SIGUSR1 with `SI_USER`.
        let info: Vec<u8> = [10u32, 0, 0, 0].map(u32::to_le_bytes).concat();
        m.write(GuestAddr(DATA + 256), &[0; 128]).unwrap();
        m.write(GuestAddr(DATA + 256), &info).unwrap();
        for (task, given) in [(own, 0), (earlier, Errno::EPERM.to_syscall_return())] {
            let attr = processes.pid_attr(own);
            let file = crate::processes::PidFd::kept(&processes, task, attr, true);
            let fd = k.files.reserve(64).unwrap();
            k.files
                .fill(fd, crate::files::Descriptor::unnamed(file, true));
            let send = [u64::from(fd), 10, DATA + 256, 0, 0, 0];
            assert_eq!(syscall(&mut k, &mut t, &m, 424, send), given);
        }
    }
    /// A stop made before a SIGCONT and sent by pidfd after it stops the
    /// process.
    #[test]
    fn a_stop_by_pidfd_is_sent_after_the_sigcont_before_it() {
        let (mut k, mut t, m) = setup();
        for scope in [1, 2, 4] {
            let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
            assert_eq!(syscall(&mut c, &mut ct, &cm, 109, [0; 6]), 0);
            let pid = c.process().pid;
            let stop = signals::PendingSignal::user(19, 0);
            let cont = [u64::from(pid), 18, 0, 0, 0, 0];
            assert_eq!(syscall(&mut k, &mut t, &m, 62, cont), 0);
            let ids = t.state.credentials.task_ids();
            let task = k.processes().task_ref(pid);
            k.processes()
                .send_by_pidfd((1, &ids), task, scope, stop)
                .unwrap();
            c.checkpoint(&mut ct, &cm);
            assert!(c.group.is_stopped(), "{scope}");
        }
    }
    #[test]
    fn pidfd_send_signal_takes_the_self_sentinels() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m);
        let send = |k: &mut Kernel, t: &mut Thread, pidfd: i64, number: u64| {
            syscall(k, t, &m, 424, [pidfd as u64, number, 0, 0, 0, 0])
        };
        // PIDFD_SELF_THREAD: the thread, as tkill sends (SI_TKILL).
        assert_eq!(send(&mut k, &mut t, -10000, 10), 0);
        assert_eq!(take(&mut k, &mut t, &m), (-6, 1));
        // PIDFD_SELF_THREAD_GROUP: the process, as kill sends (SI_USER).
        assert_eq!(send(&mut k, &mut t, -10001, 10), 0);
        assert_eq!(take(&mut k, &mut t, &m), (0, 1));
        assert_eq!(send(&mut k, &mut t, -10000, 0), 0);
        let einval = Errno::EINVAL.to_syscall_return();
        assert_eq!(send(&mut k, &mut t, -10000, 65), einval);
        assert_eq!(send(&mut k, &mut t, -10001, 65), einval);
        // Any other negative number is no descriptor.
        assert_eq!(
            send(&mut k, &mut t, -20000, 10),
            Errno::EBADF.to_syscall_return()
        );
    }
    #[test]
    fn the_parent_death_signal_comes_from_the_parent() {
        let (mut k, mut t, m) = setup();
        let (mut p, mut pt, pm) = fork(&mut k, &mut t, &m);
        let (mut c, mut ct, cm) = fork(&mut p, &mut pt, &pm);
        block(&mut c, &mut ct, &cm);
        // PR_SET_PDEATHSIG, SIGUSR1.
        assert_eq!(syscall(&mut c, &mut ct, &cm, 157, [1, 10, 0, 0, 0, 0]), 0);
        finish(&mut p, &mut pt, &pm, ExitStatus::Exited(0));
        assert_eq!(take(&mut c, &mut ct, &cm), (0, pt.tid));
    }
}
mod first_process_exit {
    use super::*;
    #[test]
    fn the_exit_of_the_first_process_kills_every_other() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let (mut g, mut gt, gm) = fork(&mut c, &mut ct, &cm);
        // One of them is stopped by job control; SIGKILL ends it all the same.
        let own = u64::from(gt.tid);
        assert_eq!(syscall(&mut g, &mut gt, &gm, 62, [own, 19, 0, 0, 0, 0]), 0);
        assert!(g.group.is_stopped());
        finish(&mut k, &mut t, &m, ExitStatus::Exited(0));
        assert_eq!(
            c.checkpoint(&mut ct, &cm),
            Next::Exit(ExitStatus::Signaled(9))
        );
        assert_eq!(
            g.checkpoint(&mut gt, &gm),
            Next::Exit(ExitStatus::Signaled(9))
        );
    }
    #[test]
    fn the_exit_of_another_process_kills_nobody() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let (mut g, mut gt, gm) = fork(&mut c, &mut ct, &cm);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(g.checkpoint(&mut gt, &gm), Next::Resume);
        assert_eq!(k.checkpoint(&mut t, &m), Next::Resume);
    }
}
#[test]
fn capget_reads_another_process_and_capabilities_decide() {
    let (mut k, mut t, m) = setup();
    let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
    // The child keeps CAP_KILL out of its effective set.
    let v3 = [0x2008_0522u32.to_le_bytes(), 0u32.to_le_bytes()].concat();
    cm.write(GuestAddr(DATA), &v3).unwrap();
    let sets = [0xffff_ffdfu32, u32::MAX, 0x3, 0x1ff, 0x1ff, 0]
        .map(u32::to_le_bytes)
        .concat();
    cm.write(GuestAddr(DATA + 0x100), &sets).unwrap();
    let args = [DATA, DATA + 0x100, 0, 0, 0, 0];
    assert_eq!(syscall(&mut c, &mut ct, &cm, 126, args), 0);
    // Its parent reads them by its ID.
    let named = [0x2008_0522u32.to_le_bytes(), ct.tid.to_le_bytes()].concat();
    m.write(GuestAddr(DATA), &named).unwrap();
    assert_eq!(syscall(&mut k, &mut t, &m, 125, args), 0);
    let mut raw = [0; 12];
    m.read(GuestAddr(DATA + 0x100), &mut raw).unwrap();
    assert_eq!(&raw[..4], &0xffff_ffdfu32.to_le_bytes());
    assert_eq!(&raw[8..12], &0x3u32.to_le_bytes());
    // Without CAP_KILL root cannot signal another user's process.
    let other = crate::credentials::Credentials::default()
        .setresuid(2000, 2000, 2000)
        .unwrap()
        .task_ids();
    let without = crate::credentials::Credentials::default()
        .capset(
            !(1 << 5) & crate::credentials::ALL_CAPABILITIES,
            crate::credentials::ALL_CAPABILITIES,
            0,
        )
        .unwrap()
        .task_ids();
    assert!(!without.may_signal(&other));
    assert!(
        crate::credentials::Credentials::default()
            .task_ids()
            .may_signal(&other)
    );
}
mod core_dumps {
    use super::*;
    const MAGIC: u64 = 0x1122_3344_5566_7788;
    /// Sets the RLIMIT_CORE soft limit, with no hard limit.
    fn core_limit(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, soft: u64) {
        m.write(
            GuestAddr(DATA + 512),
            &[soft, u64::MAX].map(u64::to_le_bytes).concat(),
        )
        .unwrap();
        assert_eq!(syscall(k, t, m, 160, [4, DATA + 512, 0, 0, 0, 0]), 0);
    }
    /// The child sends itself `signal`, ends by it and finishes.
    fn end_by(c: &mut Kernel, ct: &mut Thread, cm: &AddressSpace, signal: u64) {
        let own = u64::from(ct.tid);
        assert_eq!(syscall(c, ct, cm, 62, [own, signal, 0, 0, 0, 0]), 0);
        let status = ExitStatus::Signaled(signal as i32);
        assert_eq!(c.checkpoint(ct, cm), Next::Exit(status));
        finish(c, ct, cm, status);
    }
    /// The raw wait status of `pid`, reaped by the parent.
    fn wait_status(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, pid: u32) -> u32 {
        let pid = u64::from(pid);
        assert_eq!(syscall(k, t, m, 61, [pid, DATA, 0, 0, 0, 0]), pid);
        m.read_u64(GuestAddr(DATA)).unwrap() as u32
    }
    fn core(k: &Kernel) -> Option<Vec<u8>> {
        let file = k.files.fs().whole().open(b"/core", 0, 0).ok()?;
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match file.read(&mut buffer).unwrap() {
                0 => return Some(bytes),
                n => bytes.extend_from_slice(&buffer[..n]),
            }
        }
    }
    fn u16_at(b: &[u8], at: usize) -> u16 {
        u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
    }
    fn u32_at(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
    }
    fn u64_at(b: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
    }
    /// The program headers of a core: (type, offset, address, file size).
    fn segments(core: &[u8]) -> Vec<(u32, usize, u64, usize)> {
        (0..usize::from(u16_at(core, 56)))
            .map(|i| {
                let p = 64 + 56 * i;
                let size = u64_at(core, p + 32) as usize;
                (
                    u32_at(core, p),
                    u64_at(core, p + 8) as usize,
                    u64_at(core, p + 16),
                    size,
                )
            })
            .collect()
    }
    #[test]
    fn a_core_signal_writes_a_core_and_wait_reports_it() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        cm.write_u64(GuestAddr(DATA + 256), MAGIC).unwrap();
        core_limit(&mut c, &mut ct, &cm, u64::MAX);
        end_by(&mut c, &mut ct, &cm, 11);
        // WNOWAIT first: waitid reports CLD_DUMPED.
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                247,
                [1, u64::from(ct.tid), DATA + 64, 4 | 0x0100_0000, 0, 0]
            ),
            0
        );
        assert_eq!(m.read_u64(GuestAddr(DATA + 72)).unwrap() as u32, 3);
        // SIGSEGV with WCOREDUMP.
        assert_eq!(wait_status(&mut k, &mut t, &m, ct.tid), 11 | 0x80);
        let core = core(&k).expect("a core file");
        assert_eq!(core[..4], *b"\x7fELF");
        assert_eq!(u16_at(&core, 16), 4); // ET_CORE
        assert_eq!(u16_at(&core, 18), 62); // EM_X86_64
        assert_eq!(
            k.files.fs().whole().metadata(b"/core", false).unwrap().mode & 0o777,
            0o600
        );
        let segments = segments(&core);
        // The notes come first; the first is the thread's NT_PRSTATUS.
        let (kind, notes, _, _) = segments[0];
        assert_eq!(kind, 4);
        assert_eq!(u32_at(&core, notes + 8), 1);
        let status = notes + 20;
        assert_eq!(u16_at(&core, status + 12), 11); // pr_cursig
        assert_eq!(u32_at(&core, status + 32), ct.tid); // pr_pid
        assert_eq!(u32_at(&core, status + 36), 1); // pr_ppid
        // The memory holds what the child wrote.
        let &(_, offset, _, size) = segments
            .iter()
            .find(|&&(kind, _, address, _)| kind == 1 && address == DATA)
            .expect("the data mapping");
        assert_eq!(size, PAGE_SIZE as usize);
        assert_eq!(u64_at(&core, offset + 256), MAGIC);
        // The gate area comes last, whole, of zeros.
        let &(kind, offset, address, size) = segments.last().unwrap();
        assert_eq!(
            (kind, address, size),
            (1, 0xffff_ffff_ff60_0000, PAGE_SIZE as usize)
        );
        assert_eq!(core.len(), offset + size);
        assert!(core[offset..].iter().all(|&b| b == 0));
    }
    /// The child takes other IDs, stays dumpable and ends by SIGSEGV.
    fn end_as_user(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> u32 {
        let (mut c, mut ct, cm) = fork(k, t, m);
        core_limit(&mut c, &mut ct, &cm, u64::MAX);
        let (groups, users) = ([1100, 2100, 3100, 0, 0, 0], [1000, 2000, 3000, 0, 0, 0]);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 119, groups), 0);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 117, users), 0);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 157, [4, 1, 0, 0, 0, 0]), 0);
        end_by(&mut c, &mut ct, &cm, 11);
        ct.tid
    }
    #[test]
    fn a_core_belongs_to_the_filesystem_ids_and_names_the_real_ones() {
        let (mut k, mut t, m) = setup();
        k.files.fs().whole().set_mode(b"/", 0o777).unwrap();
        let pid = end_as_user(&mut k, &mut t, &m);
        assert_eq!(wait_status(&mut k, &mut t, &m, pid), 11 | 0x80);
        let stat = k.files.fs().whole().metadata(b"/core", false).unwrap();
        assert_eq!([stat.uid, stat.gid], [2000, 2100]);
        let core = core(&k).expect("a core");
        let (_, offset, _, size) = segments(&core)
            .into_iter()
            .find(|segment| segment.0 == 4)
            .expect("notes");
        let mut at = offset;
        let info = loop {
            assert!(at < offset + size, "no NT_PRPSINFO");
            let name = (u32_at(&core, at) as usize).next_multiple_of(4);
            let description = u32_at(&core, at + 4) as usize;
            if u32_at(&core, at + 8) == 3 {
                break at + 12 + name;
            }
            at += 12 + name + description.next_multiple_of(4);
        };
        assert_eq!(
            [u32_at(&core, info + 16), u32_at(&core, info + 20)],
            [1000, 1100]
        );
    }
    #[test]
    fn no_core_where_its_user_may_not_write_or_replace_it() {
        // A directory it may not write.
        let (mut k, mut t, m) = setup();
        k.files.fs().whole().set_mode(b"/", 0o755).unwrap();
        let pid = end_as_user(&mut k, &mut t, &m);
        assert_eq!(wait_status(&mut k, &mut t, &m, pid), 11);
        assert!(core(&k).is_none());
        // Root's old core in a sticky directory stays.
        let (mut k, mut t, m) = setup();
        k.files.fs().whole().set_mode(b"/", 0o1777).unwrap();
        k.files.fs().whole().open(b"/core", 0o101, 0o644).unwrap();
        let pid = end_as_user(&mut k, &mut t, &m);
        assert_eq!(wait_status(&mut k, &mut t, &m, pid), 11);
        assert_eq!(core(&k).as_deref(), Some(&[][..]));
    }
    /// A change of IDs leaves a process dumpable only when
    /// `fs.suid_dumpable` is 1. With 2 it is dumpable as root, to an
    /// absolute path or a pipe only, which `core` is not
    /// (`coredump_force_suid_safe`).
    #[test]
    fn a_change_of_ids_dumps_core_only_with_suid_dumpable_1() {
        for (value, dumps) in [(b'0', false), (b'1', true), (b'2', false)] {
            let (mut k, mut t, m) = setup();
            m.write(GuestAddr(DATA + 0x900), b"/proc/sys/fs/suid_dumpable\0")
                .unwrap();
            m.write(GuestAddr(DATA + 0xa00), &[value]).unwrap();
            let fd = syscall(&mut k, &mut t, &m, 2, [DATA + 0x900, 1, 0, 0, 0, 0]);
            assert_eq!(
                syscall(&mut k, &mut t, &m, 1, [fd, DATA + 0xa00, 1, 0, 0, 0]),
                1
            );
            let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
            core_limit(&mut c, &mut ct, &cm, u64::MAX);
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 119, [1000, 1000, 1000, 0, 0, 0]),
                0
            );
            end_by(&mut c, &mut ct, &cm, 11);
            let status = wait_status(&mut k, &mut t, &m, ct.tid);
            assert_eq!(status & 0x80 != 0, dumps, "suid_dumpable {value}");
            assert_eq!(core(&k).is_some(), dumps, "suid_dumpable {value}");
        }
    }
    #[test]
    fn no_core_under_the_default_limit_a_page_or_without_dumpable() {
        for (limit, dumpable) in [(None, true), (Some(4095), true), (Some(u64::MAX), false)] {
            let (mut k, mut t, m) = setup();
            let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
            if let Some(limit) = limit {
                core_limit(&mut c, &mut ct, &cm, limit);
            }
            if !dumpable {
                assert_eq!(syscall(&mut c, &mut ct, &cm, 157, [4, 0, 0, 0, 0, 0]), 0);
            }
            end_by(&mut c, &mut ct, &cm, 11);
            assert_eq!(wait_status(&mut k, &mut t, &m, ct.tid), 11);
            assert!(core(&k).is_none(), "{limit:?} {dumpable}");
        }
    }
    #[test]
    fn a_core_past_the_limit_is_cut_and_still_reported() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        core_limit(&mut c, &mut ct, &cm, 4096);
        end_by(&mut c, &mut ct, &cm, 6);
        assert_eq!(wait_status(&mut k, &mut t, &m, ct.tid), 6 | 0x80);
        let core = core(&k).expect("a cut core");
        assert!(
            core.len() <= 4096 && core.starts_with(b"\x7fELF"),
            "{}",
            core.len()
        );
    }
    #[test]
    fn a_signal_that_dumps_no_core_writes_none() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        core_limit(&mut c, &mut ct, &cm, u64::MAX);
        end_by(&mut c, &mut ct, &cm, 15);
        assert_eq!(wait_status(&mut k, &mut t, &m, ct.tid), 15);
        assert!(core(&k).is_none());
    }
    #[test]
    fn an_old_core_is_replaced() {
        let (mut k, mut t, m) = setup();
        let old = k.files.fs().whole().open(b"/core", 0o101, 0o644).unwrap();
        assert_eq!(old.write(b"old").unwrap(), 3);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        core_limit(&mut c, &mut ct, &cm, u64::MAX);
        end_by(&mut c, &mut ct, &cm, 11);
        assert_eq!(wait_status(&mut k, &mut t, &m, ct.tid), 11 | 0x80);
        assert!(core(&k).unwrap().starts_with(b"\x7fELF"));
        assert_eq!(
            k.files.fs().whole().metadata(b"/core", false).unwrap().mode & 0o777,
            0o600
        );
    }
}
mod queued_signals {
    use super::*;
    const USR1: u64 = 1 << 9;
    const RT: u64 = 1 << 33; // signal 34
    fn block(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, set: u64) {
        m.write_u64(GuestAddr(DATA + 512), set).unwrap();
        assert_eq!(syscall(k, t, m, 14, [0, DATA + 512, 0, 8, 0, 0]), 0);
    }
    /// A siginfo at DATA + 256: `code`, `si_pid` 99 and `si_value`, with
    /// `tail` written past the first 48 bytes.
    fn info(m: &AddressSpace, code: i32, value: u64, tail: u8) {
        let mut b = [0u8; 128];
        b[0..4].copy_from_slice(&77i32.to_le_bytes()); // replaced by the signal
        b[8..12].copy_from_slice(&code.to_le_bytes());
        b[16..20].copy_from_slice(&99u32.to_le_bytes());
        b[24..32].copy_from_slice(&value.to_le_bytes());
        b[100] = tail;
        m.write(GuestAddr(DATA + 256), &b).unwrap();
    }
    /// Takes a pending signal of `set` with rt_sigtimedwait (no wait) and
    /// returns its number and siginfo.
    fn take(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, set: u64) -> (u64, [u8; 128]) {
        m.write(GuestAddr(DATA), &[set, 0, 0].map(u64::to_le_bytes).concat())
            .unwrap();
        let number = syscall(k, t, m, 128, [DATA, DATA + 64, DATA + 8, 8, 0, 0]);
        let mut info = [0u8; 128];
        m.read(GuestAddr(DATA + 64), &mut info).unwrap();
        (number, info)
    }
    fn word(info: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(info[at..at + 8].try_into().unwrap())
    }
    #[test]
    fn the_siginfo_arrives_as_given() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m, USR1);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        // SI_QUEUE (-1) from the child, with its own si_pid and a value.
        info(&cm, -1, 0x1234, 0);
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 129, [1, 10, DATA + 256, 0, 0, 0]),
            0
        );
        let (number, got) = take(&mut k, &mut t, &m, USR1);
        assert_eq!(number, 10);
        assert_eq!(i32::from_le_bytes(got[0..4].try_into().unwrap()), 10);
        assert_eq!(i32::from_le_bytes(got[8..12].try_into().unwrap()), -1);
        assert_eq!(u32::from_le_bytes(got[16..20].try_into().unwrap()), 99);
        assert_eq!(word(&got, 24), 0x1234);
        // Only the first 48 bytes are taken.
        assert!(got[48..].iter().all(|&b| b == 0));
    }
    #[test]
    fn realtime_signals_queue_each_value() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m, RT);
        for value in [1, 2] {
            info(&m, -1, value, 0);
            assert_eq!(
                syscall(&mut k, &mut t, &m, 129, [1, 34, DATA + 256, 0, 0, 0]),
                0
            );
        }
        assert_eq!(word(&take(&mut k, &mut t, &m, RT).1, 24), 1);
        assert_eq!(word(&take(&mut k, &mut t, &m, RT).1, 24), 2);
    }
    #[test]
    fn only_the_caller_itself_may_give_a_kernel_or_kill_code() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m, USR1);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let eperm = Errno(1).to_syscall_return();
        for code in [0, 0x80, 1, -6] {
            info(&cm, code, 0, 0);
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 129, [1, 10, DATA + 256, 0, 0, 0]),
                eperm
            );
            // Even to a process that does not exist.
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 129, [999, 10, DATA + 256, 0, 0, 0]),
                eperm
            );
        }
        info(&m, 0, 0, 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 129, [1, 10, DATA + 256, 0, 0, 0]),
            0
        );
        assert_eq!(take(&mut k, &mut t, &m, USR1).0, 10);
    }
    #[test]
    fn errors_come_in_linuxs_order() {
        let (mut k, mut t, m) = setup();
        // A layout Linux does not know must leave the tail zero: below
        // SI_DETHREAD, or past the signal's codes, SI_KERNEL aside.
        for code in [-8, 0x81, 7] {
            info(&m, code, 0, 1);
            assert_eq!(
                syscall(&mut k, &mut t, &m, 129, [1, 10, DATA + 256, 0, 0, 0]),
                Errno(7).to_syscall_return(),
                "{code}"
            );
        }
        info(&m, -1, 0, 1);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 129, [1, 0, DATA + 256, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 129, [1, 10, 8, 0, 0, 0]),
            Errno::EFAULT.to_syscall_return()
        );
        for (pid, signal, error) in [
            (999, 10, Errno(3)),
            (0, 10, Errno(3)),
            (1, 65, Errno::EINVAL),
        ] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 129, [pid, signal, DATA + 256, 0, 0, 0]),
                error.to_syscall_return()
            );
        }
    }
    #[test]
    fn process_signals_keep_their_order_across_a_checkpoint() {
        let (k, mut t, m) = setup();
        // As the runtime sets it up: the leader's inbox is the process's.
        let mut k = k.with_signal_inbox(Arc::new(SignalInbox::default()));
        block(&mut k, &mut t, &m, USR1 | RT);
        // SIGUSR1 reaches the shared queue at a checkpoint, and a realtime
        // signal comes before the leader drains its own inbox, which is
        // also the process's: it must not overtake SIGUSR1.
        k.group.send_process_from(10, 2, 0).unwrap();
        k.group.drain_process(&mut t.state);
        k.group.send_process_from(34, 2, 0).unwrap();
        k.inbox.drain(&mut t.state);
        assert_eq!(take(&mut k, &mut t, &m, USR1 | RT).0, 10);
        assert_eq!(take(&mut k, &mut t, &m, USR1 | RT).0, 34);
    }
    #[test]
    fn rt_tgsigqueueinfo_reaches_one_thread() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m, USR1);
        info(&m, -1, 7, 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 297, [1, 1, 10, DATA + 256, 0, 0]),
            0
        );
        let (number, got) = take(&mut k, &mut t, &m, USR1);
        assert_eq!((number, word(&got, 24)), (10, 7));
        for (tgid, tid, error) in [
            (0, 1, Errno::EINVAL),
            (1, 0, Errno::EINVAL),
            (2, 1, Errno(3)),
            (1, 2, Errno(3)),
        ] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 297, [tgid, tid, 10, DATA + 256, 0, 0]),
                error.to_syscall_return()
            );
        }
    }
    /// [`info`] for pidfd_send_signal, which reads `si_signo` too.
    fn info_for(m: &AddressSpace, signo: i32, code: i32, value: u64, tail: u8) {
        info(m, code, value, tail);
        m.write(GuestAddr(DATA + 256), &signo.to_le_bytes())
            .unwrap();
    }
    #[test]
    fn pidfd_send_signal_sends_a_siginfo_as_given() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m, USR1);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pidfd = syscall(&mut c, &mut ct, &cm, 434, [1, 0, 0, 0, 0, 0]);
        assert!(pidfd < 1024, "{pidfd:#x}");
        info_for(&cm, 10, -1, 0x55, 0);
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 424, [pidfd, 10, DATA + 256, 0, 0, 0]),
            0
        );
        let (number, got) = take(&mut k, &mut t, &m, USR1);
        assert_eq!(number, 10);
        assert_eq!(i32::from_le_bytes(got[8..12].try_into().unwrap()), -1);
        assert_eq!(u32::from_le_bytes(got[16..20].try_into().unwrap()), 99);
        assert_eq!(word(&got, 24), 0x55);
        // To itself, by its own pidfd and each sentinel, any code goes.
        let own = syscall(&mut k, &mut t, &m, 434, [1, 0, 0, 0, 0, 0]);
        for pidfd in [own, -10000i64 as u64, -10001i64 as u64] {
            info_for(&m, 10, 0, 7, 0);
            assert_eq!(
                syscall(&mut k, &mut t, &m, 424, [pidfd, 10, DATA + 256, 0, 0, 0]),
                0
            );
            let (number, got) = take(&mut k, &mut t, &m, USR1);
            assert_eq!((number, word(&got, 24)), (10, 7));
            assert_eq!(i32::from_le_bytes(got[8..12].try_into().unwrap()), 0);
        }
    }
    #[test]
    fn pidfd_send_signal_checks_a_siginfo_in_linuxs_order() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pidfd = syscall(&mut c, &mut ct, &cm, 434, [1, 0, 0, 0, 0, 0]);
        let send = |c: &mut Kernel, ct: &mut Thread, number: u64, at: u64| {
            syscall(c, ct, &cm, 424, [pidfd, number, at, 0, 0, 0])
        };
        // Unreadable: EFAULT, before the signal number is looked at.
        assert_eq!(
            send(&mut c, &mut ct, 99, 8),
            Errno::EFAULT.to_syscall_return()
        );
        // An unknown layout's tail, for the signal si_signo names: E2BIG.
        info_for(&cm, 10, -8, 0, 1);
        assert_eq!(
            send(&mut c, &mut ct, 12, DATA + 256),
            Errno(7).to_syscall_return()
        );
        // si_signo must be the signal, before the code is looked at.
        info_for(&cm, 12, 0, 0, 0);
        let einval = Errno::EINVAL.to_syscall_return();
        assert_eq!(send(&mut c, &mut ct, 10, DATA + 256), einval);
        // A code kill, tkill or the kernel would give: only to itself.
        let eperm = Errno(1).to_syscall_return();
        for code in [0, 0x80, 1, -6] {
            info_for(&cm, 10, code, 0, 0);
            assert_eq!(send(&mut c, &mut ct, 10, DATA + 256), eperm, "{code}");
        }
        // Even with a signal number no signal has.
        info_for(&cm, 65, 0, 0, 0);
        assert_eq!(send(&mut c, &mut ct, 65, DATA + 256), eperm);
        info_for(&cm, 65, -1, 0, 0);
        assert_eq!(send(&mut c, &mut ct, 65, DATA + 256), einval);
        // Signal 0 checks only.
        info_for(&cm, 0, -1, 0, 0);
        assert_eq!(send(&mut c, &mut ct, 0, DATA + 256), 0);
    }
    #[test]
    fn only_the_leader_gives_its_process_a_kill_code_by_pidfd() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m, USR1);
        let own = syscall(&mut k, &mut t, &m, 434, [1, 0, 0, 0, 0, 0]);
        syscall(&mut k, &mut t, &m, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut other, mut ot) = k.take_child().unwrap();
        // task_pid(current) is the other thread's, not the process's.
        info_for(&m, 10, 0, 0, 0);
        let eperm = Errno(1).to_syscall_return();
        for pidfd in [own, -10001i64 as u64] {
            assert_eq!(
                syscall(
                    &mut other,
                    &mut ot,
                    &m,
                    424,
                    [pidfd, 10, DATA + 256, 0, 0, 0]
                ),
                eperm
            );
        }
        assert_eq!(
            syscall(
                &mut other,
                &mut ot,
                &m,
                424,
                [-10000i64 as u64, 10, DATA + 256, 0, 0, 0]
            ),
            0
        );
        // SI_QUEUE goes from it to the process.
        info_for(&m, 10, -1, 3, 0);
        assert_eq!(
            syscall(&mut other, &mut ot, &m, 424, [own, 10, DATA + 256, 0, 0, 0]),
            0
        );
        let (number, got) = take(&mut k, &mut t, &m, USR1);
        assert_eq!((number, word(&got, 24)), (10, 3));
    }
    #[test]
    fn pidfd_send_signal_takes_one_known_scope_flag_before_the_pidfd() {
        let (mut k, mut t, m) = setup();
        let einval = Errno::EINVAL.to_syscall_return();
        for flags in [8, 3, 6, 1 << 31] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 424, [999, 0, 0, flags, 0, 0]),
                einval
            );
        }
        let ebadf = Errno::EBADF.to_syscall_return();
        for flags in [0, 1, 2, 4] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 424, [999, 0, 0, flags, 0, 0]),
                ebadf
            );
        }
    }
    #[test]
    fn a_scope_flag_sends_to_the_thread_or_the_process_the_id_names() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m, USR1);
        let own = syscall(&mut k, &mut t, &m, 434, [1, 0, 0, 0, 0, 0]);
        syscall(&mut k, &mut t, &m, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut other, mut ot) = k.take_child().unwrap();
        // The process's pidfd, as a thread's, names its leader: SI_TKILL to
        // that thread alone, and so does PIDFD_SELF_THREAD_GROUP.
        for pidfd in [own, -10001i64 as u64] {
            assert_eq!(
                syscall(&mut other, &mut ot, &m, 424, [pidfd, 10, 0, 1, 0, 0]),
                0
            );
            assert!(k.group.take_process_signal(USR1).is_none());
            let (number, got) = take(&mut k, &mut t, &m, USR1);
            assert_eq!((number, word(&got, 8) as i32), (10, -6));
        }
        // PIDFD_SELF_THREAD with the thread group's flag names its process,
        // as kill does (SI_USER).
        assert_eq!(
            syscall(
                &mut other,
                &mut ot,
                &m,
                424,
                [-10000i64 as u64, 10, 0, 2, 0, 0]
            ),
            0
        );
        let signal = k.group.take_process_signal(USR1).unwrap();
        assert_eq!((signal.number, signal.code), (10, 0));
        // And a reserved code to it is the caller's own: allowed.
        info_for(&m, 10, 0, 0, 0);
        assert_eq!(
            syscall(
                &mut other,
                &mut ot,
                &m,
                424,
                [-10000i64 as u64, 10, DATA + 256, 2, 0, 0]
            ),
            0
        );
        assert!(k.group.take_process_signal(USR1).is_some());
    }
    #[test]
    fn the_process_group_flag_sends_to_the_group_the_id_leads() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m, USR1);
        let own = syscall(&mut k, &mut t, &m, 434, [1, 0, 0, 0, 0, 0]);
        // A reserved code goes to no process group, not even one's own.
        info_for(&m, 10, 0, 0, 0);
        let eperm = Errno::EPERM.to_syscall_return();
        for pidfd in [own, -10000i64 as u64, -10001i64 as u64] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 424, [pidfd, 10, DATA + 256, 4, 0, 0]),
                eperm
            );
        }
        // Once the process leads a group, the group takes SI_USER or SI_QUEUE.
        assert_eq!(syscall(&mut k, &mut t, &m, 109, [0; 6]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 424, [own, 10, 0, 4, 0, 0]), 0);
        let signal = k.group.take_process_signal(USR1).unwrap();
        assert_eq!((signal.number, signal.code), (10, 0));
        info_for(&m, 10, -1, 7, 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 424, [own, 10, DATA + 256, 4, 0, 0]),
            0
        );
        let (number, got) = take(&mut k, &mut t, &m, USR1);
        assert_eq!((number, word(&got, 24)), (10, 7));
        // Another thread's ID leads no group.
        syscall(&mut k, &mut t, &m, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut other, mut ot) = k.take_child().unwrap();
        assert_eq!(
            syscall(
                &mut other,
                &mut ot,
                &m,
                424,
                [-10000i64 as u64, 10, 0, 4, 0, 0]
            ),
            Errno(3).to_syscall_return()
        );
    }
    /// `poll` of `fd` for POLLIN with no wait: its revents.
    fn polled(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64) -> u64 {
        m.write_u64(GuestAddr(DATA + 768), fd | 1 << 32).unwrap();
        syscall(k, t, m, 7, [DATA + 768, 1, 0, 0, 0, 0]);
        m.read_u64(GuestAddr(DATA + 768)).unwrap() >> 48
    }
    #[test]
    fn a_thread_pidfd_names_the_thread_alone() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m, USR1);
        syscall(&mut k, &mut t, &m, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut other, mut ot) = k.take_child().unwrap();
        let tid = u64::from(ot.tid);
        // Only PIDFD_THREAD (O_EXCL) opens a thread that does not lead.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 434, [tid, 0, 0, 0, 0, 0]),
            Errno::ENOENT.to_syscall_return()
        );
        let pidfd = syscall(&mut k, &mut t, &m, 434, [tid, 0x80, 0, 0, 0, 0]);
        assert!(pidfd < 1024, "{pidfd:#x}");
        assert_eq!(polled(&mut k, &mut t, &m, pidfd), 0);
        // A signal goes to that thread, as from tkill, not to the process.
        assert_eq!(syscall(&mut k, &mut t, &m, 424, [pidfd, 10, 0, 0, 0, 0]), 0);
        assert!(k.group.take_process_signal(USR1).is_none());
        let (number, got) = take(&mut other, &mut ot, &m, USR1);
        assert_eq!((number, word(&got, 8) as i32), (10, -6));
        // With the thread group's flag, to its process.
        assert_eq!(syscall(&mut k, &mut t, &m, 424, [pidfd, 10, 0, 2, 0, 0]), 0);
        assert!(k.group.take_process_signal(USR1).is_some());
        // pidfd_getfd takes a descriptor of its process, as Linux's finds
        // the task by its own ID; waitid finds no child there.
        let esrch = Errno(3).to_syscall_return();
        let got = syscall(&mut k, &mut t, &m, 438, [pidfd, pidfd, 0, 0, 0, 0]);
        assert!(got < 1024, "{got:#x}");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 247, [3, pidfd, DATA + 1024, 5, 0, 0]),
            Errno(10).to_syscall_return()
        );
        // Its namespaces are the thread's.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [pidfd, 0x0400_0000, 0, 0, 0, 0]),
            0
        );
        // Gone at once with its exit: readable and hung up, and no longer
        // there to signal.
        other.finish_thread(&mut ot, &m);
        assert_eq!(polled(&mut k, &mut t, &m, pidfd), 0x11);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 424, [pidfd, 10, 0, 0, 0, 0]),
            esrch
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [pidfd, 0x0400_0000, 0, 0, 0, 0]),
            esrch
        );
    }
    #[test]
    fn a_thread_pidfd_of_the_leader_is_its_process_s_until_the_process_ends() {
        let (mut k, mut t, m) = setup();
        block(&mut k, &mut t, &m, USR1);
        let tid = u64::from(t.tid);
        let pidfd = syscall(&mut k, &mut t, &m, 434, [tid, 0x80, 0, 0, 0, 0]);
        assert!(pidfd < 1024, "{pidfd:#x}");
        // It sends to the leader thread, as from tkill.
        assert_eq!(syscall(&mut k, &mut t, &m, 424, [pidfd, 10, 0, 0, 0, 0]), 0);
        assert!(k.group.take_process_signal(USR1).is_none());
        let (number, got) = take(&mut k, &mut t, &m, USR1);
        assert_eq!((number, word(&got, 8) as i32), (10, -6));
        assert_eq!(polled(&mut k, &mut t, &m, pidfd), 0);
    }
    /// Linux's order for each way to send: an ID not above 0 is `EINVAL`,
    /// then a missing target `ESRCH`, and only then an invalid signal
    /// (65 or -1) `EINVAL`.
    #[test]
    fn a_missing_target_comes_before_an_invalid_signal() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let child = u64::from(ct.tid);
        let pidfd = syscall(&mut k, &mut t, &m, 434, [child, 0, 0, 0, 0, 0]);
        let own = u64::from(t.tid);
        let none = 4000u64;
        let (esrch, einval) = (
            Errno(3).to_syscall_return(),
            Errno::EINVAL.to_syscall_return(),
        );
        info_for(&m, 65, -1, 0, 0);
        for (name, n, a, want) in [
            ("kill none", 62, [none, 65, 0, 0, 0, 0], esrch),
            ("kill child", 62, [child, 65, 0, 0, 0, 0], einval),
            (
                "kill group none",
                62,
                [(-4000i64) as u64, 65, 0, 0, 0, 0],
                esrch,
            ),
            ("sigqueue none", 129, [none, 65, DATA + 256, 0, 0, 0], esrch),
            (
                "sigqueue child",
                129,
                [child, 65, DATA + 256, 0, 0, 0],
                einval,
            ),
            (
                "tgsigqueue none",
                297,
                [own, none, 65, DATA + 256, 0, 0],
                esrch,
            ),
            (
                "tgsigqueue own",
                297,
                [own, own, 65, DATA + 256, 0, 0],
                einval,
            ),
            ("tkill none", 200, [none, 65, 0, 0, 0, 0], esrch),
            ("tkill own", 200, [own, 65, 0, 0, 0, 0], einval),
            ("tkill zero", 200, [0, 10, 0, 0, 0, 0], einval),
            (
                "tkill negative signal",
                200,
                [own, (-1i64) as u64, 0, 0, 0, 0],
                einval,
            ),
            ("tgkill none", 234, [own, none, 65, 0, 0, 0], esrch),
            ("tgkill zero", 234, [0, own, 10, 0, 0, 0], einval),
            (
                "tgkill another process",
                234,
                [child, own, 65, 0, 0, 0],
                esrch,
            ),
            ("tgkill own", 234, [own, own, 65, 0, 0, 0], einval),
            ("pidfd child", 424, [pidfd, 65, 0, 0, 0, 0], einval),
        ] {
            assert_eq!(syscall(&mut k, &mut t, &m, n, a), want, "{name}");
        }
        // Once the child is reaped, its pidfd names nothing.
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [child, 0, 0, 0, 0, 0]),
            child
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 424, [pidfd, 65, 0, 0, 0, 0]),
            esrch
        );
    }
    /// `tkill` and `tgkill` reach a thread of another process, as Linux's
    /// `do_send_specific`, with `kill`'s permission check.
    #[test]
    fn tkill_reaches_another_process_s_thread() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        block(&mut c, &mut ct, &cm, USR1);
        syscall(&mut c, &mut ct, &cm, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut other, mut ot) = c.take_child().unwrap();
        let (child, tid) = (u64::from(ct.tid), u64::from(ot.tid));
        let me = u64::from(t.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 234, [child, tid, 10, 0, 0, 0]),
            0
        );
        assert!(c.group.take_process_signal(USR1).is_none());
        let (number, got) = take(&mut other, &mut ot, &cm, USR1);
        assert_eq!((number, word(&got, 8) as i32, word(&got, 16)), (10, -6, me));
        assert_eq!(syscall(&mut k, &mut t, &m, 200, [tid, 10, 0, 0, 0, 0]), 0);
        let (number, got) = take(&mut other, &mut ot, &cm, USR1);
        assert_eq!((number, word(&got, 8) as i32), (10, -6));
        // Signal 0 probes it; another process's ID with it is `ESRCH`.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 234, [child, tid, 0, 0, 0, 0]),
            0
        );
        let esrch = Errno(3).to_syscall_return();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 234, [me, tid, 10, 0, 0, 0]),
            esrch
        );
        // A user who may not signal it gets `EPERM`, after an invalid
        // signal's `EINVAL`.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        let eperm = Errno::EPERM.to_syscall_return();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 200, [tid, 10, 0, 0, 0, 0]),
            eperm
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 234, [child, tid, 0, 0, 0, 0]),
            eperm
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 200, [tid, 65, 0, 0, 0, 0]),
            Errno::EINVAL.to_syscall_return()
        );
        // Gone with its exit.
        other.finish_thread(&mut ot, &cm);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 200, [tid, 10, 0, 0, 0, 0]),
            esrch
        );
    }
}
mod signal_driven_io {
    use super::*;
    const O_ASYNC: u64 = 0o20000;
    fn fcntl(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        fd: u64,
        command: u64,
        arg: u64,
    ) -> u64 {
        syscall(k, t, m, 72, [fd, command, arg, 0, 0, 0])
    }
    /// Takes the process's pending signals `number`, which stay with the
    /// thread group while blocked.
    fn taken(k: &Kernel, number: i32) -> Vec<signals::PendingSignal> {
        std::iter::from_fn(|| k.group.take_process_signal(1 << (number - 1))).collect()
    }
    #[test]
    fn an_async_pipe_sends_its_owner_the_setsig_signal() {
        let (mut k, mut t, m) = setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 293, [DATA, 0, 0, 0, 0, 0]), 0);
        let fds = m.read_u64(GuestAddr(DATA)).unwrap();
        let (reader, writer) = (fds & 0xffff_ffff, fds >> 32);
        // Blocked, the signals stay pending to be looked at.
        t.state.signal_mask = 1 << 39;
        assert_eq!(fcntl(&mut k, &mut t, &m, reader, 8, 1), 0);
        assert_eq!(fcntl(&mut k, &mut t, &m, reader, 10, 40), 0);
        assert_eq!(fcntl(&mut k, &mut t, &m, reader, 4, O_ASYNC), 0);
        assert_eq!(fcntl(&mut k, &mut t, &m, reader, 3, 0) & O_ASYNC, O_ASYNC);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 1, [writer, DATA + 64, 1, 0, 0, 0]),
            1
        );
        let info: Vec<_> = taken(&k, 40).iter().filter_map(|s| s.queued).collect();
        assert_eq!(info.len(), 1);
        assert_eq!(info[0][8..12], 1i32.to_le_bytes(), "POLL_IN");
        assert_eq!(info[0][16..24], 0x41i64.to_le_bytes(), "band");
        assert_eq!(info[0][24..28], (reader as i32).to_le_bytes(), "fd");
        // The last writer's close tells the reader too.
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [writer, 0, 0, 0, 0, 0]), 0);
        assert_eq!(taken(&k, 40).len(), 1);
        // Without O_ASYNC nothing more comes.
        assert_eq!(fcntl(&mut k, &mut t, &m, reader, 4, 0), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 0, [reader, DATA + 64, 1, 0, 0, 0]),
            1
        );
        assert!(taken(&k, 40).is_empty());
    }
    #[test]
    fn any_file_keeps_an_owner_but_only_pipes_and_sockets_keep_o_async() {
        let (mut k, mut t, m) = setup();
        let event = syscall(&mut k, &mut t, &m, 290, [0; 6]);
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 4, O_ASYNC), 0);
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 3, 0) & O_ASYNC, 0);
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 8, 1), 0);
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 9, 0), 1);
        // A missing owner is ESRCH and keeps the one there was.
        assert_eq!(
            fcntl(&mut k, &mut t, &m, event, 8, 999_999),
            Errno(3).to_syscall_return()
        );
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 9, 0), 1);
        // F_SETOWN_EX with F_OWNER_TID, read back by F_GETOWN_EX.
        m.write(GuestAddr(DATA), &[0, 0, 0, 0, 1, 0, 0, 0]).unwrap();
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 15, DATA), 0);
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 16, DATA + 8), 0);
        assert_eq!(m.read_u64(GuestAddr(DATA + 8)).unwrap(), 1 << 32);
        m.write(GuestAddr(DATA), &[3, 0, 0, 0, 1, 0, 0, 0]).unwrap();
        assert_eq!(
            fcntl(&mut k, &mut t, &m, event, 15, DATA),
            Errno::EINVAL.to_syscall_return()
        );
        assert_eq!(
            fcntl(&mut k, &mut t, &m, event, 10, 65),
            Errno::EINVAL.to_syscall_return()
        );
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 10, 64), 0);
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 11, 0), 64);
    }
    #[test]
    fn a_closed_stream_peer_hangs_up_with_sigio() {
        let (mut k, mut t, m) = setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 53, [1, 1, 0, DATA, 0, 0]), 0);
        let fds = m.read_u64(GuestAddr(DATA)).unwrap();
        let (a, b) = (fds & 0xffff_ffff, fds >> 32);
        t.state.signal_mask = 1 << 28;
        assert_eq!(fcntl(&mut k, &mut t, &m, b, 8, 1), 0);
        assert_eq!(fcntl(&mut k, &mut t, &m, b, 4, O_ASYNC), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [a, 0, 0, 0, 0, 0]), 0);
        let io = taken(&k, 29);
        assert_eq!(io.len(), 1);
        assert_eq!(io[0].code, signals::SI_KERNEL);
    }
    /// A socket pair of `kind` with end `b` owned by process 1 with signal
    /// 40 (blocked) and O_ASYNC on both ends.
    fn async_pair(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, kind: u64) -> (u64, u64) {
        assert_eq!(syscall(k, t, m, 53, [1, kind, 0, DATA, 0, 0]), 0);
        let fds = m.read_u64(GuestAddr(DATA)).unwrap();
        let (a, b) = (fds & 0xffff_ffff, fds >> 32);
        t.state.signal_mask = 1 << 39 | 1 << 28 | 1 << 22;
        for fd in [a, b] {
            assert_eq!(fcntl(k, t, m, fd, 8, 1), 0);
            assert_eq!(fcntl(k, t, m, fd, 10, 40), 0);
            let flags = fcntl(k, t, m, fd, 3, 0);
            assert_eq!(fcntl(k, t, m, fd, 4, flags | O_ASYNC), 0);
        }
        (a, b)
    }
    /// The `si_code` and `si_fd` of each taken signal 40, oldest first.
    fn codes(k: &Kernel) -> Vec<(i32, i32)> {
        taken(k, 40)
            .iter()
            .filter_map(|signal| signal.queued)
            .map(|info| {
                let word = |at: usize| i32::from_le_bytes(info[at..at + 4].try_into().unwrap());
                (word(8), word(24))
            })
            .collect()
    }
    #[test]
    fn an_out_of_band_byte_sends_pollpri_then_pollin_and_sigurg() {
        let (mut k, mut t, m) = setup();
        let (a, b) = async_pair(&mut k, &mut t, &m, 1);
        m.write(GuestAddr(DATA + 64), b"z").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 44, [a, DATA + 64, 1, 1, 0, 0]),
            1
        );
        let b = b as i32;
        assert_eq!(codes(&k), [(5, b), (1, b)]);
        assert_eq!(taken(&k, 23).len(), 1);
        // Without F_SETSIG, SIGURG stands for POLL_PRI and SIGIO for the data.
        assert_eq!(fcntl(&mut k, &mut t, &m, b as u64, 10, 0), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 44, [a, DATA + 64, 1, 1, 0, 0]),
            1
        );
        assert!(codes(&k).is_empty());
        assert_eq!(taken(&k, 23).len(), 1);
        assert_eq!(taken(&k, 29).len(), 1);
    }
    #[test]
    fn a_full_socket_signals_its_writer_once_three_quarters_are_free() {
        let (mut k, mut t, m) = setup();
        let (a, b) = async_pair(&mut k, &mut t, &m, 1 | 0o4000);
        let full = loop {
            let sent = syscall(&mut k, &mut t, &m, 1, [a, DATA, 4096, 0, 0, 0]);
            if sent == Errno::EAGAIN.to_syscall_return() {
                break sent;
            }
        };
        assert_eq!(full, Errno::EAGAIN.to_syscall_return());
        // Every send told the reader; the writer has had nothing yet.
        assert!(
            codes(&k)
                .iter()
                .all(|&(code, fd)| (code, fd) == (1, b as i32))
        );
        // Room alone does not signal: only once the writer is writable to
        // poll, a quarter of its send buffer holding what waits, as
        // unix_write_space checks unix_writable.
        let writer = k.files.descriptor(a).unwrap().file;
        let writable = |writer: &Arc<dyn paludarium_host::FileHandle>| {
            writer.readiness().unwrap().0 & crate::events::OUT != 0
        };
        while !writable(&writer) {
            assert!(codes(&k).is_empty());
            assert_eq!(
                syscall(&mut k, &mut t, &m, 0, [b, DATA, 4096, 0, 0, 0]),
                4096
            );
        }
        assert_eq!(codes(&k), [(2, a as i32)]);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 0, [b, DATA, 4096, 0, 0, 0]),
            4096
        );
        assert!(codes(&k).is_empty());
    }
    #[test]
    fn a_waiting_stream_reader_gets_no_signal_for_what_ends_its_wait() {
        let (mut k, mut t, m) = setup();
        let (a, b) = async_pair(&mut k, &mut t, &m, 1);
        let reader = k.files.descriptor(b).unwrap().file;
        let b = b as i32;
        m.write(GuestAddr(DATA + 64), b"xy").unwrap();
        // Only the first part of a send ends the wait.
        crate::sockets::wait_data(&reader, true);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 1, [a, DATA + 64, 1, 0, 0, 0]),
            1
        );
        assert!(codes(&k).is_empty());
        assert_eq!(
            syscall(&mut k, &mut t, &m, 1, [a, DATA + 64, 1, 0, 0, 0]),
            1
        );
        assert_eq!(codes(&k), [(1, b)]);
        // An out-of-band byte still signals POLL_PRI, a shutdown nothing.
        crate::sockets::wait_data(&reader, true);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 44, [a, DATA + 64, 1, 1, 0, 0]),
            1
        );
        assert_eq!(codes(&k), [(5, b)]);
        assert_eq!(taken(&k, 23).len(), 1);
        crate::sockets::wait_data(&reader, true);
        assert_eq!(syscall(&mut k, &mut t, &m, 48, [a, 1, 0, 0, 0, 0]), 0);
        assert!(codes(&k).is_empty());
        // A wait that ended otherwise holds nothing back.
        crate::sockets::wait_data(&reader, true);
        crate::sockets::wait_data(&reader, false);
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [a, 0, 0, 0, 0, 0]), 0);
        assert_eq!(codes(&k), [(6, b)]);
    }
    #[test]
    fn a_datagram_reader_that_waits_still_gets_its_signal() {
        let (mut k, mut t, m) = setup();
        let (a, b) = async_pair(&mut k, &mut t, &m, 2);
        let reader = k.files.descriptor(b).unwrap().file;
        crate::sockets::wait_data(&reader, true);
        assert_eq!(syscall(&mut k, &mut t, &m, 1, [a, DATA, 1, 0, 0, 0]), 1);
        assert_eq!(codes(&k), [(1, b as i32)]);
    }
    #[test]
    fn shutdowns_signal_a_stream_peer_but_not_a_datagram_one() {
        let (mut k, mut t, m) = setup();
        let (a, b) = async_pair(&mut k, &mut t, &m, 1);
        assert_eq!(syscall(&mut k, &mut t, &m, 48, [a, 0, 0, 0, 0, 0]), 0);
        assert!(codes(&k).is_empty());
        assert_eq!(syscall(&mut k, &mut t, &m, 48, [a, 1, 0, 0, 0, 0]), 0);
        assert_eq!(codes(&k), [(1, b as i32)]);
        assert_eq!(syscall(&mut k, &mut t, &m, 48, [b, 2, 0, 0, 0, 0]), 0);
        assert_eq!(codes(&k), [(6, a as i32)]);
        let (c, d) = async_pair(&mut k, &mut t, &m, 2);
        assert_eq!(syscall(&mut k, &mut t, &m, 48, [c, 2, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [c, 0, 0, 0, 0, 0]), 0);
        assert!(codes(&k).is_empty());
        // A send to the closed peer is refused and signals nothing.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 44, [d, DATA, 0, 0, 0, 0]),
            Errno(111).to_syscall_return()
        );
        assert!(codes(&k).is_empty());
    }
    #[test]
    fn a_pipe_that_finds_nothing_or_no_room_still_signals() {
        let (mut k, mut t, m) = setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 293, [DATA, 0o4000, 0, 0, 0, 0]),
            0
        );
        let fds = m.read_u64(GuestAddr(DATA)).unwrap();
        let (reader, writer) = (fds & 0xffff_ffff, fds >> 32);
        t.state.signal_mask = 1 << 39;
        for fd in [reader, writer] {
            assert_eq!(fcntl(&mut k, &mut t, &m, fd, 8, 1), 0);
            assert_eq!(fcntl(&mut k, &mut t, &m, fd, 10, 40), 0);
            assert_eq!(fcntl(&mut k, &mut t, &m, fd, 4, O_ASYNC | 0o4000), 0);
        }
        assert_eq!(
            syscall(&mut k, &mut t, &m, 0, [reader, DATA, 1, 0, 0, 0]),
            Errno::EAGAIN.to_syscall_return()
        );
        assert_eq!(codes(&k), [(2, writer as i32)]);
        // An empty read signals nothing.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 0, [reader, DATA, 0, 0, 0, 0]),
            0
        );
        assert!(codes(&k).is_empty());
        while syscall(&mut k, &mut t, &m, 1, [writer, DATA, 4096, 0, 0, 0]) == 4096 {}
        assert!(codes(&k).iter().all(|&code| code == (1, reader as i32)));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 1, [writer, DATA, 1, 0, 0, 0]),
            Errno::EAGAIN.to_syscall_return()
        );
        assert_eq!(codes(&k), [(1, reader as i32)]);
        // The last reader's close tells the writer.
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [reader, 0, 0, 0, 0, 0]), 0);
        assert_eq!(codes(&k), [(2, writer as i32)]);
    }
    #[test]
    fn a_thread_owner_gets_a_signal_directed_at_it() {
        let (mut k, mut t, m) = setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 293, [DATA, 0, 0, 0, 0, 0]), 0);
        let fds = m.read_u64(GuestAddr(DATA)).unwrap();
        let (reader, writer) = (fds & 0xffff_ffff, fds >> 32);
        t.state.signal_mask = 1 << 39;
        m.write(GuestAddr(DATA + 16), &[0, 0, 0, 0, 1, 0, 0, 0])
            .unwrap();
        assert_eq!(fcntl(&mut k, &mut t, &m, reader, 15, DATA + 16), 0);
        assert_eq!(fcntl(&mut k, &mut t, &m, reader, 9, 0), 1);
        assert_eq!(fcntl(&mut k, &mut t, &m, reader, 10, 40), 0);
        assert_eq!(fcntl(&mut k, &mut t, &m, reader, 4, O_ASYNC), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 1, [writer, DATA, 1, 0, 0, 0]),
            1
        );
        let directed: Vec<_> = t.state.pending.iter().filter(|s| s.number == 40).collect();
        assert_eq!(directed.len(), 1);
        assert_eq!(directed[0].target, signals::PendingTarget::Thread);
        assert!(taken(&k, 40).is_empty());
    }
    #[test]
    fn owner_errors_and_a_group_owner_read_back_as_linux_gives_them() {
        let (mut k, mut t, m) = setup();
        let event = syscall(&mut k, &mut t, &m, 290, [0; 6]);
        let fault = Errno::EFAULT.to_syscall_return();
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 15, 8), fault);
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 16, 8), fault);
        assert_eq!(
            fcntl(&mut k, &mut t, &m, event, 8, i32::MIN as u32 as u64),
            Errno::EINVAL.to_syscall_return()
        );
        m.write(GuestAddr(DATA), &[1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff])
            .unwrap();
        assert_eq!(
            fcntl(&mut k, &mut t, &m, event, 15, DATA),
            Errno(3).to_syscall_return()
        );
        // F_SETOWN names group 1 negative: no group has the ID, but the
        // first process does, and Linux finds the ID, not a group. Reading
        // the owner back gives 0 while no process is in the group.
        assert_eq!(
            fcntl(&mut k, &mut t, &m, event, 8, (-1i32) as u32 as u64),
            0
        );
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 9, 0), 0);
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 16, DATA + 8), 0);
        assert_eq!(m.read_u64(GuestAddr(DATA + 8)).unwrap(), 2);
        // Once the first process leads group 1, the group is read back.
        assert_eq!(syscall(&mut k, &mut t, &m, 109, [0; 6]), 0);
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 9, 0) as i64, -1);
        assert_eq!(fcntl(&mut k, &mut t, &m, event, 16, DATA + 8), 0);
        assert_eq!(m.read_u64(GuestAddr(DATA + 8)).unwrap(), 1 << 32 | 2);
    }
}
mod socket_credentials {
    use super::*;
    const MESSAGE: u64 = DATA + 256;
    const CONTROL: u64 = DATA + 512;
    /// A socket pair of `kind` whose second end passes credentials.
    fn pair(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, kind: u64) -> (u64, u64) {
        assert_eq!(syscall(k, t, m, 53, [1, kind, 0, DATA, 0, 0]), 0);
        let fds = m.read_u64(GuestAddr(DATA)).unwrap();
        let (a, b) = (fds & 0xffff_ffff, fds >> 32);
        m.write(GuestAddr(DATA + 16), &1i32.to_le_bytes()).unwrap();
        assert_eq!(syscall(k, t, m, 54, [b, 1, 16, DATA + 16, 4, 0]), 0);
        (a, b)
    }
    /// A msghdr of one byte at DATA + 64 and `control_len` control bytes.
    fn message(m: &AddressSpace, control_len: u64) {
        m.write_u64(GuestAddr(DATA + 128), DATA + 64).unwrap();
        m.write_u64(GuestAddr(DATA + 136), 1).unwrap();
        m.write(GuestAddr(MESSAGE), &[0; 56]).unwrap();
        m.write_u64(GuestAddr(MESSAGE + 16), DATA + 128).unwrap();
        m.write_u64(GuestAddr(MESSAGE + 24), 1).unwrap();
        m.write_u64(GuestAddr(MESSAGE + 32), CONTROL).unwrap();
        m.write_u64(GuestAddr(MESSAGE + 40), control_len).unwrap();
    }
    fn send(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64, ids: [u32; 3]) -> u64 {
        m.write_u64(GuestAddr(CONTROL), 28).unwrap();
        m.write(GuestAddr(CONTROL + 8), &1u32.to_le_bytes())
            .unwrap();
        m.write(GuestAddr(CONTROL + 12), &2u32.to_le_bytes())
            .unwrap();
        for (i, id) in ids.into_iter().enumerate() {
            m.write(GuestAddr(CONTROL + 16 + 4 * i as u64), &id.to_le_bytes())
                .unwrap();
        }
        message(m, 32);
        syscall(k, t, m, 46, [fd, MESSAGE, 0, 0, 0, 0])
    }
    /// recvmsg's result and the credentials it gives.
    fn receive(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64) -> (u64, [u32; 3]) {
        m.write(GuestAddr(CONTROL), &[0; 64]).unwrap();
        message(m, 64);
        let n = syscall(k, t, m, 47, [fd, MESSAGE, 0x40, 0, 0, 0]);
        let mut raw = [0; 12];
        m.read(GuestAddr(CONTROL + 16), &mut raw).unwrap();
        let ids = [0, 4, 8].map(|i| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap()));
        (n, ids)
    }
    /// What a send that waits for room gives as something other than room
    /// ends its wait.
    #[test]
    fn a_send_that_waits_for_room_hears_of_a_close_a_shutdown_and_a_signal() {
        const NONBLOCK: u64 = 0o4000;
        let e = |number| Errno(number).to_syscall_return();
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum End {
            Close,
            Shut,
            PeerShut,
            Signal,
        }
        for (kind, end, len, gives) in [
            (1, End::Close, 4, e(104)),
            (5, End::Close, 4, e(104)),
            (1, End::Shut, 4, e(32)),
            (2, End::Shut, 4, e(32)),
            (5, End::Shut, 4, e(32)),
            (1, End::PeerShut, 4, e(32)),
            (5, End::PeerShut, 4, e(32)),
            // What went before the signal, which is no error then.
            (1, End::Signal, 1 << 20, 0),
        ] {
            for from in [None, Some(8)] {
                let (mut k, mut t, m) = setup();
                let much = syscall(&mut k, &mut t, &m, 9, [0, 1 << 20, 3, 0x22, u64::MAX, 0]);
                let (own, peer) = pair(&mut k, &mut t, &m, kind);
                assert_eq!(
                    syscall(&mut k, &mut t, &m, 72, [own, 4, NONBLOCK, 0, 0, 0]),
                    0
                );
                if end != End::Signal {
                    let full = (0..10_000).find(|_| {
                        syscall(&mut k, &mut t, &m, 1, [own, DATA, 0x800, 0, 0, 0]) == e(11)
                    });
                    assert!(full.is_some());
                }
                assert_eq!(syscall(&mut k, &mut t, &m, 72, [own, 4, 0, 0, 0, 0]), 0);
                let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
                let child = u64::from(ct.tid);
                assert_eq!(syscall(&mut c, &mut ct, &cm, 3, [peer, 0, 0, 0, 0, 0]), 0);
                let waits = Arc::clone(c.inbox.blocked_flag());
                let base = match from {
                    Some(bad) if end != End::Signal => bad,
                    _ => much,
                };
                let sender = std::thread::spawn(move || {
                    let got = syscall(&mut c, &mut ct, &cm, 1, [own, base, len, 0, 0, 0]);
                    (got, ct.state.pending.iter().any(|s| s.number == 13))
                });
                let start = std::time::Instant::now();
                while !waits.waits() {
                    assert!(start.elapsed() < std::time::Duration::from_secs(10));
                    std::thread::yield_now();
                }
                let (number, args) = match end {
                    End::Close => (3, [peer, 0]),
                    End::Shut => (48, [own, 1]),
                    End::PeerShut => (48, [peer, 0]),
                    End::Signal => (62, [child, 10]),
                };
                let args = [args[0], args[1], 0, 0, 0, 0];
                assert_eq!(syscall(&mut k, &mut t, &m, number, args), 0);
                let start = std::time::Instant::now();
                while !sender.is_finished() {
                    let late = start.elapsed() > std::time::Duration::from_secs(10);
                    assert!(!late, "{kind} {end:?} {base:#x} still waits");
                    std::thread::yield_now();
                }
                // The EPIPE that ends a wait raises no SIGPIPE.
                let (got, raised) = sender.join().unwrap();
                assert!(!raised, "{kind} {end:?} {base:#x}");
                if end == End::Signal {
                    assert!((1..len).contains(&got), "{:x}", got);
                } else {
                    assert_eq!(got, gives, "{kind} {end:?} {base:#x}");
                }
            }
        }
    }
    #[test]
    fn root_sends_the_credentials_of_any_process_and_ids() {
        let (mut k, mut t, m) = setup();
        let (_, child, _) = fork(&mut k, &mut t, &m);
        let (a, b) = pair(&mut k, &mut t, &m, 2);
        let child = child.tid;
        assert_eq!(send(&mut k, &mut t, &m, a, [child, 1234, 5678]), 1);
        assert_eq!(receive(&mut k, &mut t, &m, b), (1, [child, 1234, 5678]));
        // A process ID must name one, and neither ID be -1.
        let esrch = Errno(3).to_syscall_return();
        assert_eq!(send(&mut k, &mut t, &m, a, [999_999, 0, 0]), esrch);
        assert_eq!(send(&mut k, &mut t, &m, a, [0, 0, 0]), esrch);
        assert_eq!(send(&mut k, &mut t, &m, a, [u32::MAX, 0, 0]), esrch);
        let einval = Errno::EINVAL.to_syscall_return();
        assert_eq!(send(&mut k, &mut t, &m, a, [child, u32::MAX, 0]), einval);
        assert_eq!(send(&mut k, &mut t, &m, a, [child, 0, u32::MAX]), einval);
        // The IDs are checked before the process is looked up.
        assert_eq!(send(&mut k, &mut t, &m, a, [999_999, u32::MAX, 0]), einval);
        assert_eq!(
            receive(&mut k, &mut t, &m, b).0,
            Errno::EAGAIN.to_syscall_return()
        );
    }
    /// What is sent to a connection not accepted yet carries its sender's
    /// credentials though neither end passes them, and what is sent once it
    /// is accepted does not.
    #[test]
    fn what_a_connection_not_accepted_yet_gets_carries_credentials() {
        let (mut k, mut t, m) = setup();
        let pid = syscall(&mut k, &mut t, &m, 39, [0; 6]) as u32;
        let address = DATA + 940;
        m.write_u64(GuestAddr(DATA + 920), 1).unwrap();
        for (kind, name) in [(1, b"\x01\0\0emb1"), (5, b"\x01\0\0emb5")] {
            let listener = syscall(&mut k, &mut t, &m, 41, [1, kind, 0, 0, 0, 0]);
            let client = syscall(&mut k, &mut t, &m, 41, [1, kind, 0, 0, 0, 0]);
            m.write(GuestAddr(address), name).unwrap();
            for (number, a) in [
                (49, [listener, address, 7]),
                (50, [listener, 1, 0]),
                (42, [client, address, 7]),
            ] {
                let a = [a[0], a[1], a[2], 0, 0, 0];
                assert_eq!(syscall(&mut k, &mut t, &m, number, a), 0);
            }
            let byte = [client, DATA + 64, 1, 0, 0, 0];
            assert_eq!(syscall(&mut k, &mut t, &m, 1, byte), 1);
            // A stream's out-of-band byte too.
            let urgent = [client, DATA + 64, 1, 1, 0, 0];
            if kind == 1 {
                assert_eq!(syscall(&mut k, &mut t, &m, 44, urgent), 1);
            }
            let accepted = syscall(&mut k, &mut t, &m, 43, [listener, 0, 0, 0, 0, 0]);
            assert!(accepted < 1 << 12);
            assert_eq!(syscall(&mut k, &mut t, &m, 1, byte), 1);
            // SO_PASSCRED, and SO_OOBINLINE to read the urgent byte in place.
            for option in [16, 10] {
                let on = [accepted, 1, option, DATA + 920, 4, 0];
                assert_eq!(syscall(&mut k, &mut t, &m, 54, on), 0);
            }
            for _ in 0..if kind == 1 { 2 } else { 1 } {
                assert_eq!(receive(&mut k, &mut t, &m, accepted), (1, [pid, 0, 0]));
            }
            assert_eq!(
                receive(&mut k, &mut t, &m, accepted),
                (1, [0, 65534, 65534])
            );
        }
    }
    #[test]
    fn a_stream_does_not_read_writes_of_other_credentials_together() {
        let (mut k, mut t, m) = setup();
        let (_, child, _) = fork(&mut k, &mut t, &m);
        let pid = syscall(&mut k, &mut t, &m, 39, [0; 6]) as u32;
        let (a, b) = pair(&mut k, &mut t, &m, 1);
        assert_eq!(send(&mut k, &mut t, &m, a, [child.tid, 0, 0]), 1);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 1, [a, DATA + 64, 1, 0, 0, 0]),
            1
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 1, [a, DATA + 64, 1, 0, 0, 0]),
            1
        );
        // A peek stops where a read would.
        let peek = syscall(&mut k, &mut t, &m, 45, [b, DATA + 300, 8, 0x42, 0, 0]);
        assert_eq!(peek, 1);
        assert_eq!(receive(&mut k, &mut t, &m, b), (1, [child.tid, 0, 0]));
        // MSG_WAITALL stops there too, without waiting.
        let all = syscall(&mut k, &mut t, &m, 45, [b, DATA + 300, 2, 0x100, 0, 0]);
        assert_eq!(all, 2);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 1, [a, DATA + 64, 1, 0, 0, 0]),
            1
        );
        assert_eq!(send(&mut k, &mut t, &m, a, [child.tid, 0, 0]), 1);
        let all = syscall(&mut k, &mut t, &m, 45, [b, DATA + 300, 8, 0x102, 0, 0]);
        assert_eq!(all, 1);
        assert_eq!(receive(&mut k, &mut t, &m, b), (1, [pid, 0, 0]));
        assert_eq!(receive(&mut k, &mut t, &m, b), (1, [child.tid, 0, 0]));
        // Without SO_PASSCRED they are read together.
        m.write(GuestAddr(DATA + 16), &0i32.to_le_bytes()).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 54, [b, 1, 16, DATA + 16, 4, 0]),
            0
        );
        assert_eq!(send(&mut k, &mut t, &m, a, [child.tid, 0, 0]), 1);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 1, [a, DATA + 64, 1, 0, 0, 0]),
            1
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 0, [b, DATA + 300, 8, 0, 0, 0]),
            2
        );
    }
}
mod shm {
    use super::*;
    use paludarium_host::HostFs;
    const IPC_CREAT: u64 = 0o1000;
    const IPC_EXCL: u64 = 0o2000;
    const IPC_RMID: u64 = 0;
    const IPC_SET: u64 = 1;
    const IPC_STAT: u64 = 2;
    const IPC_INFO: u64 = 3;
    const SHM_STAT: u64 = 13;
    const SHM_INFO: u64 = 14;
    const SHM_RDONLY: u64 = 0o10000;
    const SHM_RND: u64 = 0o20000;
    const SHM_REMAP: u64 = 0o40000;
    const DS: u64 = DATA + 0x800;
    fn e(errno: Errno) -> u64 {
        errno.to_syscall_return()
    }
    fn shmget(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        key: u64,
        size: u64,
        flag: u64,
    ) -> u64 {
        syscall(k, t, m, 29, [key, size, flag, 0, 0, 0])
    }
    fn shmat(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        id: u64,
        addr: u64,
        flag: u64,
    ) -> u64 {
        syscall(k, t, m, 30, [id, addr, flag, 0, 0, 0])
    }
    fn shmdt(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, addr: u64) -> u64 {
        syscall(k, t, m, 67, [addr, 0, 0, 0, 0, 0])
    }
    /// `shm_perm.key`, `shm_perm.mode`, `shm_segsz` and `shm_nattch` of
    /// `IPC_STAT`, or its error.
    fn stat(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        id: u64,
    ) -> Result<(i32, u32, u64, u64), u64> {
        match syscall(k, t, m, 31, [id, IPC_STAT, DS, 0, 0, 0]) {
            0 => {
                let mut ds = [0u8; 112];
                m.read(GuestAddr(DS), &mut ds).unwrap();
                let word = |at: usize| u32::from_le_bytes(ds[at..at + 4].try_into().unwrap());
                let long = |at: usize| u64::from_le_bytes(ds[at..at + 8].try_into().unwrap());
                Ok((word(0) as i32, word(20), long(48), long(88)))
            }
            error => Err(error),
        }
    }
    fn nattch(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, id: u64) -> u64 {
        stat(k, t, m, id).unwrap().3
    }

    #[test]
    fn huge_segments_are_of_an_empty_hugetlbfs_pool() {
        const SHM_HUGETLB: u64 = 0o4000;
        const SHM_NORESERVE: u64 = 0o10000;
        const SHM_LOCK: u64 = 11;
        const HUGE: u64 = 2 << 20;
        let (mut k, mut t, m) = setup();
        let huge = IPC_CREAT | SHM_HUGETLB | 0o600;
        // Only 2 MiB pages, and a reservation fails.
        assert_eq!(
            shmget(&mut k, &mut t, &m, 0, 100, huge | SHM_NORESERVE | 30 << 26),
            e(Errno::EINVAL)
        );
        assert_eq!(shmget(&mut k, &mut t, &m, 0, 100, huge), e(Errno::ENOMEM));
        let id = shmget(&mut k, &mut t, &m, 0, 100, huge | SHM_NORESERVE | 21 << 26);
        assert_eq!(stat(&mut k, &mut t, &m, id), Ok((0, 0o600, 100, 0)));
        // It maps whole huge pages, on a huge page's boundary only.
        assert_eq!(
            shmat(&mut k, &mut t, &m, id, 0x4000_1000, 0),
            e(Errno::EINVAL)
        );
        let at = shmat(&mut k, &mut t, &m, id, 0, 0);
        assert!(at < 1 << 47 && at.is_multiple_of(HUGE), "{at:#x}");
        assert_eq!(nattch(&mut k, &mut t, &m, id), 1);
        // No page faults in.
        assert!(m.read(GuestAddr(at), &mut [0u8; 1]).is_err());
        assert_eq!(shmdt(&mut k, &mut t, &m, at), 0);
        assert_eq!(nattch(&mut k, &mut t, &m, id), 0);
        // A lock does nothing to it.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [id, SHM_LOCK, 0, 0, 0, 0]),
            0
        );
        assert_eq!(stat(&mut k, &mut t, &m, id), Ok((0, 0o600, 100, 0)));
    }

    #[test]
    fn keys_find_their_segment_after_the_checks_of_ipcget() {
        let (mut k, mut t, m) = setup();
        let id = shmget(&mut k, &mut t, &m, 42, 100, IPC_CREAT | 0o600);
        assert_eq!(id, 0);
        assert_eq!(shmget(&mut k, &mut t, &m, 42, 0, 0), id);
        assert_eq!(shmget(&mut k, &mut t, &m, 42, 100, IPC_CREAT | 0o600), id);
        assert_eq!(
            shmget(&mut k, &mut t, &m, 42, 100, IPC_CREAT | IPC_EXCL),
            e(Errno::EEXIST)
        );
        // A size larger than the segment's is refused before permissions.
        assert_eq!(shmget(&mut k, &mut t, &m, 42, 101, 0), e(Errno::EINVAL));
        assert_eq!(shmget(&mut k, &mut t, &m, 43, 100, 0o600), e(Errno::ENOENT));
        assert_eq!(
            shmget(&mut k, &mut t, &m, 43, 0, IPC_CREAT),
            e(Errno::EINVAL)
        );
        // A huge page segment reserves its pages from an empty pool.
        assert_eq!(
            shmget(&mut k, &mut t, &m, 43, 100, IPC_CREAT | 0o4000),
            e(Errno::ENOMEM)
        );
        // IPC_PRIVATE always makes a new segment, at the next index.
        assert_eq!(shmget(&mut k, &mut t, &m, 0, 1, IPC_CREAT | IPC_EXCL), 1);
        assert_eq!(shmget(&mut k, &mut t, &m, 0, 1, 0), 2);
        assert_eq!(stat(&mut k, &mut t, &m, id), Ok((42, 0o600, 100, 0)));
        // Indexes are given out in turn below 64 here, and one given out again
        // after a higher one has the next sequence number.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [1, IPC_RMID, 0, 0, 0, 0]),
            0
        );
        assert_eq!(stat(&mut k, &mut t, &m, 1), Err(e(Errno::EINVAL)));
        for index in 3..64 {
            assert_eq!(shmget(&mut k, &mut t, &m, 0, 1, 0), index);
            let rmid = [index, IPC_RMID, 0, 0, 0, 0];
            assert_eq!(syscall(&mut k, &mut t, &m, 31, rmid), 0);
        }
        assert_eq!(shmget(&mut k, &mut t, &m, 0, 1, 0), (1 << 15) + 1);
        assert_eq!(stat(&mut k, &mut t, &m, 1), Err(e(Errno::EINVAL)));
        // SHM_STAT takes an index and gives the ID.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [1, SHM_STAT, DS, 0, 0, 0]),
            (1 << 15) + 1
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [0, IPC_INFO, DS, 0, 0, 0]),
            2
        );
        assert_eq!(m.read_u64(GuestAddr(DS + 16)).unwrap(), 4096);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [0, SHM_INFO, DS, 0, 0, 0]),
            2
        );
        assert_eq!(m.read_u64(GuestAddr(DS)).unwrap() as u32, 3);
        assert_eq!(m.read_u64(GuestAddr(DS + 8)).unwrap(), 3);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [0, 0x102, DS, 0, 0, 0]),
            e(Errno::EINVAL)
        );
    }

    /// The whole of `path`, read through `open` and `read`.
    fn read_proc(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, path: &str) -> String {
        const PATH: u64 = DATA + 0x900;
        const BUF: u64 = DATA + 0xa00;
        m.write(GuestAddr(PATH), format!("{path}\0").as_bytes())
            .unwrap();
        let fd = syscall(k, t, m, 2, [PATH, 0, 0, 0, 0, 0]);
        let n = syscall(k, t, m, 0, [fd, BUF, 0x600, 0, 0, 0]);
        assert_eq!(syscall(k, t, m, 3, [fd, 0, 0, 0, 0, 0]), 0);
        let mut text = vec![0; n as usize];
        m.read(GuestAddr(BUF), &mut text).unwrap();
        String::from_utf8(text).unwrap()
    }

    /// Files of that name in the guest's file system, as `--mount /:/`
    /// gives it the host's `/proc`, are not the ones a guest reads.
    #[test]
    fn a_uts_sysctl_shows_the_namespace_not_a_file_of_its_name() {
        let (k, mut t, m) = setup();
        let fs = Arc::new(paludarium_vfs::MemFs::new());
        for directory in [&b"/proc"[..], b"/proc/sys", b"/proc/sys/kernel"] {
            match fs.mkdir(directory, 0o755) {
                Ok(()) | Err(Errno::EEXIST) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
        let names = [
            "arch",
            "domainname",
            "hostname",
            "osrelease",
            "ostype",
            "version",
        ];
        for name in names {
            let path = format!("/proc/sys/kernel/{name}");
            let file = fs.open(path.as_bytes(), 0o102, 0o644).unwrap();
            file.write(b"host\n").unwrap();
        }
        let mut k = k.with_file_system(Arc::clone(&fs) as Arc<dyn paludarium_vfs::FileSystem>);
        let shown = |k: &mut Kernel, t: &mut Thread| {
            names.map(|name| read_proc(k, t, &m, &format!("/proc/sys/kernel/{name}")))
        };
        let first = [
            "x86_64\n",
            "(none)\n",
            "paludarium\n",
            "7.4.0-paludarium\n",
            "Linux\n",
            "#1 SMP PREEMPT_DYNAMIC\n",
        ];
        assert_eq!(shown(&mut k, &mut t), first);
        assert_eq!(write_kernel(&mut k, &mut t, &m, "hostname", b"guest\n"), 6);
        assert_eq!(shown(&mut k, &mut t)[2], "guest\n");
        // A user of no privilege may not write it, and the file beneath
        // stays as it was.
        let user = t.state.credentials.setresuid(1000, 1000, 1000).unwrap();
        t.state.credentials = user;
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "hostname", b"other\n"),
            Errno::EACCES.to_syscall_return()
        );
        let mut beneath = [0; 16];
        let file = fs.open(b"/proc/sys/kernel/hostname", 0, 0).unwrap();
        assert_eq!(file.read(&mut beneath), Ok(5));
        assert_eq!(&beneath[..5], b"host\n");
    }

    /// The same of `/proc/net`: a guest sees its own namespace's files, and
    /// no other name, whatever the host's has there.
    #[test]
    fn proc_net_shows_the_namespace_not_a_mounted_one() {
        const PATH: u64 = DATA + 0x900;
        let (k, mut t, m) = setup();
        let fs = paludarium_vfs::MemFs::new();
        for directory in [
            &b"/proc"[..],
            b"/proc/net",
            b"/proc/self",
            b"/proc/self/net",
        ] {
            match fs.mkdir(directory, 0o755) {
                Ok(()) | Err(Errno::EEXIST) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
        for path in [
            &b"/proc/net/netstat"[..],
            b"/proc/net/dev",
            b"/proc/self/net/unix",
        ] {
            let file = fs.open(path, 0o102, 0o644).unwrap();
            file.write(b"host\n").unwrap();
        }
        let mut k = k.with_file_system(Arc::new(fs));
        for directory in ["net", "self/net", "thread-self/net"] {
            let dev = read_proc(&mut k, &mut t, &m, &format!("/proc/{directory}/dev"));
            assert!(dev.starts_with("Inter-|   Receive"), "{dev}");
            let unix = read_proc(&mut k, &mut t, &m, &format!("/proc/{directory}/unix"));
            assert!(unix.starts_with("Num       RefCount"), "{unix}");
            let netstat = read_proc(&mut k, &mut t, &m, &format!("/proc/{directory}/netstat"));
            assert!(netstat.starts_with("TcpExt: SyncookiesSent"), "{netstat}");
            for name in ["udplite", "stat/arp_cache"] {
                m.write(
                    GuestAddr(PATH),
                    format!("/proc/{directory}/{name}\0").as_bytes(),
                )
                .unwrap();
                // `open`, `stat` and `access`.
                for (number, b) in [(2, 0), (4, DATA + 0xa00), (21, 0)] {
                    assert_eq!(
                        syscall(&mut k, &mut t, &m, number, [PATH, b, 0, 0, 0, 0]),
                        Errno::ENOENT.to_syscall_return(),
                        "{directory}/{name}"
                    );
                }
            }
        }
        // A link to `self/net`.
        m.write(GuestAddr(PATH), b"/proc/net\0").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 89, [PATH, DATA + 0xa00, 64, 0, 0, 0]),
            8
        );
        let mut link = [0; 8];
        m.read(GuestAddr(DATA + 0xa00), &mut link).unwrap();
        assert_eq!(&link, b"self/net");
        // The directory lists the files there are.
        let fd = syscall(&mut k, &mut t, &m, 2, [PATH, 0o200000, 0, 0, 0, 0]);
        let n = syscall(&mut k, &mut t, &m, 217, [fd, DATA + 0xa00, 0x400, 0, 0, 0]);
        let mut listed = vec![0; n as usize];
        m.read(GuestAddr(DATA + 0xa00), &mut listed).unwrap();
        let mut names = Vec::new();
        let mut at = 0;
        while at < listed.len() {
            let size = usize::from(u16::from_le_bytes([listed[at + 16], listed[at + 17]]));
            let name = &listed[at + 19..at + size];
            let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            names.push(String::from_utf8(name[..end].to_vec()).unwrap());
            at += size;
        }
        assert_eq!(
            names,
            [
                ".",
                "..",
                "arp",
                "dev",
                "raw",
                "tcp",
                "udp",
                "icmp",
                "igmp",
                "raw6",
                "snmp",
                "tcp6",
                "udp6",
                "unix",
                "icmp6",
                "igmp6",
                "route",
                "snmp6",
                "packet",
                "netlink",
                "netstat",
                "anycast6",
                "if_inet6",
                "mcfilter",
                "sockstat",
                "dev_mcast",
                "mcfilter6",
                "protocols",
                "sockstat6",
                "ipv6_route"
            ]
        );
    }

    #[test]
    fn proc_sysvipc_lists_the_namespace_s_objects_as_linux_prints_them() {
        let (mut k, mut t, m) = setup();
        // A path on past one of the files is ENOTDIR, as on Linux.
        for path in [&b"/proc/sysvipc/msg/\0"[..], b"/proc/loadavg/x\0"] {
            m.write(GuestAddr(DATA + 0x900), path).unwrap();
            for number in [2, 4] {
                assert_eq!(
                    syscall(
                        &mut k,
                        &mut t,
                        &m,
                        number,
                        // No flags for `open`, a buffer for `stat`.
                        [
                            DATA + 0x900,
                            if number == 2 { 0 } else { DATA + 0x200 },
                            0,
                            0,
                            0,
                            0
                        ]
                    ),
                    Errno::ENOTDIR.to_syscall_return()
                );
            }
        }
        // Size 0, as Linux's, but read to the end.
        const STAT: u64 = DATA + 0x900;
        m.write(GuestAddr(STAT), b"/proc/sysvipc/shm\0").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 4, [STAT, DATA + 0x200, 0, 0, 0, 0]),
            0
        );
        assert_eq!(m.read_u64(GuestAddr(DATA + 0x200 + 48)).unwrap(), 0);
        let shm_header = "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n";
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sysvipc/shm"),
            shm_header
        );
        // A keyed segment with a page written, marked for removal while
        // attached: key 0 and SHM_DEST.
        let id = shmget(&mut k, &mut t, &m, 0x1234, 5000, IPC_CREAT | 0o640);
        let a = shmat(&mut k, &mut t, &m, id, 0, 0);
        m.write(GuestAddr(a + PAGE_SIZE), b"x").unwrap();
        assert_eq!(shmget(&mut k, &mut t, &m, 0, 100, IPC_CREAT | 0o600), 1);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [id, IPC_RMID, 0, 0, 0, 0]),
            0
        );
        let shm = read_proc(&mut k, &mut t, &m, "/proc/sysvipc/shm");
        let lines: Vec<&str> = shm.lines().collect();
        assert_eq!(lines.len(), 3, "{shm}");
        assert_eq!(&shm[..shm_header.len()], shm_header);
        assert_eq!(
            &lines[1][..68],
            "         0          0  1640                  5000     1     1      1"
        );
        let fields: Vec<&str> = lines[1].split_whitespace().collect();
        assert_eq!(&fields[7..11], ["0", "0", "0", "0"]);
        assert_eq!(&fields[14..], ["4096", "0"]);
        assert_eq!(lines[1].len(), lines[0].len());
        assert!(
            lines[2].starts_with(
                "         0          1   600                   100     1     0      0"
            )
        );
        // A set and a queue, each in its own file.
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                64,
                [0x2345, 3, IPC_CREAT | 0o600, 0, 0, 0]
            ),
            0
        );
        let sem = read_proc(&mut k, &mut t, &m, "/proc/sysvipc/sem");
        let sem: Vec<&str> = sem.lines().collect();
        assert_eq!(
            sem[0],
            "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime"
        );
        assert!(sem[1].starts_with(
            "      9029          0   600          3     0     0     0     0          0 "
        ));
        assert_eq!(sem[1].len(), sem[0].len());
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                68,
                [0x3456, IPC_CREAT | 0o620, 0, 0, 0, 0]
            ),
            0
        );
        m.write(
            GuestAddr(DATA + 0x800),
            &[1, 0, 0, 0, 0, 0, 0, 0, b'h', b'i'],
        )
        .unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 69, [0, DATA + 0x800, 2, 0, 0, 0]),
            0
        );
        let msg = read_proc(&mut k, &mut t, &m, "/proc/sysvipc/msg");
        let msg: Vec<&str> = msg.lines().collect();
        assert_eq!(
            msg[0],
            "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime"
        );
        assert!(msg[1].starts_with("     13398          0   620           2          1     1     0     0     0     0     0 "));
        assert_eq!(msg[1].len(), msg[0].len());
    }

    #[test]
    fn proc_sysvipc_shows_each_object_as_the_read_reaches_it() {
        let (mut k, mut t, m) = setup();
        const PATH: u64 = DATA + 0x900;
        const BUF: u64 = DATA + 0xa00;
        let early = shmget(&mut k, &mut t, &m, 0, 100, IPC_CREAT | 0o600);
        m.write(GuestAddr(PATH), b"/proc/sysvipc/shm\0").unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [PATH, 0, 0, 0, 0, 0]);
        assert!(fd < 1 << 63);
        // A read of 1 byte gathers the header alone.
        assert_eq!(syscall(&mut k, &mut t, &m, 0, [fd, BUF, 1, 0, 0, 0]), 1);
        // One made after that shows, and one removed before its line was
        // reached does not.
        let late = shmget(&mut k, &mut t, &m, 0, 200, IPC_CREAT | 0o600);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [early, IPC_RMID, 0, 0, 0, 0]),
            0
        );
        let n = syscall(&mut k, &mut t, &m, 0, [fd, BUF, 0x600, 0, 0, 0]);
        let mut text = vec![0; n as usize];
        m.read(GuestAddr(BUF), &mut text).unwrap();
        let text = String::from_utf8(text).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        let fields: Vec<&str> = lines[1].split_whitespace().collect();
        assert_eq!(fields[1], late.to_string());
        assert_eq!(fields[3], "200");
        // Nothing seeks from the end (`seq_lseek`); from the start, the
        // file is read again as it is now.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 8, [fd, 0, 2, 0, 0, 0]),
            Errno::EINVAL.to_syscall_return()
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 8, [fd, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [late, IPC_RMID, 0, 0, 0, 0]),
            0
        );
        let n = syscall(&mut k, &mut t, &m, 0, [fd, BUF, 0x600, 0, 0, 0]);
        let mut text = vec![0; n as usize];
        m.read(GuestAddr(BUF), &mut text).unwrap();
        assert_eq!(String::from_utf8(text).unwrap().lines().count(), 1);
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [fd, 0, 0, 0, 0, 0]), 0);
    }

    /// `kernel.max_lock_depth` takes any `int` and is what the machine's PI
    /// futexes follow ([`crate::futex::Futexes::max_lock_depth`]).
    #[test]
    fn max_lock_depth_is_the_machine_s_and_takes_any_int() {
        let (mut k, mut t, m) = setup();
        let depth = crate::futex::Futexes::machine().max_lock_depth;
        for (text, value) in [(&b"7"[..], 7), (b"-3", -3), (b"1024", 1024)] {
            let n = write_kernel(&mut k, &mut t, &m, "max_lock_depth", text);
            assert_eq!(n, text.len() as u64);
            assert_eq!(depth.load(std::sync::atomic::Ordering::SeqCst), value);
            assert_eq!(
                read_proc(&mut k, &mut t, &m, "/proc/sys/kernel/max_lock_depth"),
                format!("{value}\n")
            );
        }
    }

    const THREADS_MAX: &str = "/proc/sys/kernel/threads-max";

    /// As Linux 7.4 had it: at `kernel.threads-max` no one makes a task, root
    /// neither; a write below the tasks there are ends none of them and only
    /// stops new ones; a zombie counts until it is reaped.
    #[test]
    fn threads_max_stops_new_tasks_and_ends_none() {
        const THREAD: u64 = 0x10900;
        let eagain = Errno::EAGAIN.to_syscall_return();
        let (mut k, mut t, m) = setup();
        assert_eq!(write_kernel(&mut k, &mut t, &m, "threads-max", b"3"), 1);
        // The first process, a thread and a child fill it.
        syscall(&mut k, &mut t, &m, 56, [THREAD, 0, 0, 0, 0, 0]);
        let _thread = k.take_child().unwrap();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut k, &mut t, &m, 57, [0; 6]), eagain);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 56, [THREAD, 0, 0, 0, 0, 0]),
            eagain
        );
        assert_eq!(write_kernel(&mut k, &mut t, &m, "threads-max", b"1"), 1);
        assert_eq!(k.processes.task_counts().0, 3);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 57, [0; 6]), eagain);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 39, [0; 6]), ct.tid.into());
        assert_eq!(write_kernel(&mut k, &mut t, &m, "threads-max", b"3"), 1);
        let child = u64::from(ct.tid);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        drop(c);
        assert_eq!(syscall(&mut k, &mut t, &m, 57, [0; 6]), eagain);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [child, 0, 0, 0, 0, 0]),
            child
        );
        let _child = fork(&mut k, &mut t, &m);
    }

    /// The session's own limit and `kernel.threads-max` hold together: the
    /// smaller stops a clone, and neither changes what the other reads.
    #[test]
    fn the_smaller_of_threads_max_and_the_session_s_limit_holds() {
        let eagain = Errno::EAGAIN.to_syscall_return();
        let (k, mut t, m) = setup();
        let mut k = k.with_task_limit(2);
        let first = read_proc(&mut k, &mut t, &m, THREADS_MAX);
        assert_eq!(first, "32768\n");
        let _one = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut k, &mut t, &m, 57, [0; 6]), eagain);
        // A larger threads-max does not raise the session's limit.
        assert_eq!(write_kernel(&mut k, &mut t, &m, "threads-max", b"99"), 2);
        assert_eq!(syscall(&mut k, &mut t, &m, 57, [0; 6]), eagain);
        let (k, mut t, m) = setup();
        let mut k = k.with_task_limit(3);
        assert_eq!(write_kernel(&mut k, &mut t, &m, "threads-max", b"2"), 1);
        let _one = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut k, &mut t, &m, 57, [0; 6]), eagain);
    }

    /// One count and one limit for the machine: a child in PID and user
    /// namespaces of its own reads the same value, counts in the same tasks
    /// and is stopped with everyone else.
    #[test]
    fn threads_max_is_one_for_every_namespace() {
        const NEWUSER_NEWPID: u64 = 0x3000_0000;
        let eagain = Errno::EAGAIN.to_syscall_return();
        let (mut k, mut t, m) = setup();
        assert_eq!(write_kernel(&mut k, &mut t, &m, "threads-max", b"3"), 1);
        let n = syscall(&mut k, &mut t, &m, 56, [NEWUSER_NEWPID | 17, 0, 0, 0, 0, 0]);
        assert!(n < 1 << 63, "clone: {}", n as i64);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        assert_eq!(read_proc(&mut c, &mut ct, &cm, THREADS_MAX), "3\n");
        // Numbered 2 there, the third task of the machine.
        assert_eq!(syscall(&mut c, &mut ct, &cm, 57, [0; 6]), 2);
        let _grandchild = c.take_child().unwrap();
        assert_eq!(syscall(&mut c, &mut ct, &cm, 57, [0; 6]), eagain);
        assert_eq!(syscall(&mut k, &mut t, &m, 57, [0; 6]), eagain);
    }

    /// Only user 0 opens it to write.
    #[test]
    fn threads_max_is_written_by_root_alone() {
        let (mut k, mut t, m) = setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 105, [1000, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "threads-max", b"5"),
            Errno::EACCES.to_syscall_return()
        );
        assert_eq!(read_proc(&mut k, &mut t, &m, THREADS_MAX), "32768\n");
    }

    /// `access` with `mode` of `path`, by the effective IDs or the real ones.
    fn may(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        path: &str,
        mode: u64,
        effective: bool,
    ) -> bool {
        const PATH: u64 = DATA + 0x900;
        const AT_EACCESS: u64 = 0x200;
        m.write(GuestAddr(PATH), format!("{path}\0").as_bytes())
            .unwrap();
        let flags = if effective { AT_EACCESS } else { 0 };
        let at = [-100i64 as u64, PATH, mode, flags, 0, 0];
        let r = syscall(k, t, m, 439, at);
        assert!(r == 0 || r == Errno::EACCES.to_syscall_return(), "{path}");
        r == 0
    }

    /// `access` of `/proc/sys` answers as an open would: by the effective user
    /// ID, whatever the real and filesystem ones and the capabilities over
    /// files; but where a capability decides, by the one it checks with.
    #[test]
    fn access_of_a_sysctl_goes_by_the_effective_user() {
        const PATH: u64 = DATA + 0x900;
        const ROOTS: &str = "/proc/sys/fs/nr_open";
        const NEXT_ID: &str = "/proc/sys/kernel/shm_next_id";
        const USERS: &str = "/proc/sys/user/max_user_namespaces";
        // Real, effective and filesystem user; then for each file whether
        // `access` and `AT_EACCESS` let it be written.
        for (ruid, euid, fsuid, roots, next_id, users) in [
            (0, 0, 0, (true, true), (true, true), (true, true)),
            (0, 0, 1000, (true, true), (true, true), (true, true)),
            (1000, 0, 0, (true, true), (false, true), (false, true)),
            (0, 1000, 1000, (false, false), (true, false), (true, false)),
            (
                1000,
                1000,
                1000,
                (false, false),
                (false, false),
                (false, false),
            ),
        ] {
            let (mut k, mut t, m) = setup();
            let ids = [ruid, euid, u64::from(u32::MAX), 0, 0, 0];
            assert_eq!(syscall(&mut k, &mut t, &m, 117, ids), 0);
            syscall(&mut k, &mut t, &m, 122, [fsuid, 0, 0, 0, 0, 0]);
            for (path, writes) in [(ROOTS, roots), (NEXT_ID, next_id), (USERS, users)] {
                let who = format!("{ruid} {euid} {fsuid} {path}");
                let mut ask = |mode, effective| may(&mut k, &mut t, &m, path, mode, effective);
                assert_eq!((ask(2, false), ask(2, true)), writes, "{who}");
                assert_eq!((ask(4, false), ask(4, true)), (true, true), "{who}");
                assert_eq!((ask(1, false), ask(1, true)), (false, false), "{who}");
                m.write(GuestAddr(PATH), format!("{path}\0").as_bytes())
                    .unwrap();
                let fd = syscall(&mut k, &mut t, &m, 2, [PATH, 1, 0, 0, 0, 0]);
                assert_eq!(fd < 1 << 63, writes.1, "open {who}");
            }
        }
    }

    /// Mode 0200 lets not even root read, a constant takes no writes, and a
    /// directory none either.
    #[test]
    fn access_of_a_sysctl_goes_by_its_mode_for_root_too() {
        let (mut k, mut t, m) = setup();
        for (path, read, write, run) in [
            ("/proc/sys/vm/drop_caches", false, true, false),
            ("/proc/sys/kernel/ostype", true, false, false),
            ("/proc/sys/kernel/ns_last_pid", true, true, false),
            ("/proc/sys/kernel", true, false, true),
        ] {
            for effective in [false, true] {
                let mut ask = |mode| may(&mut k, &mut t, &m, path, mode, effective);
                assert_eq!((ask(4), ask(2), ask(1)), (read, write, run), "{path}");
                assert!(ask(0), "{path}");
            }
        }
    }

    /// The link of an open setting and its descriptor ask what the setting
    /// does, not its mode, which root's capabilities would pass.
    #[test]
    fn access_of_an_open_sysctl_asks_the_same() {
        const PATH: u64 = DATA + 0x900;
        const AT_EMPTY_PATH_EACCESS: u64 = 0x1200;
        let (mut k, mut t, m) = setup();
        for (path, flags, read, write) in [
            ("/proc/sys/vm/drop_caches", 1, false, true),
            ("/proc/sys/kernel/ostype", 0, true, false),
        ] {
            m.write(GuestAddr(PATH), format!("{path}\0").as_bytes())
                .unwrap();
            let fd = syscall(&mut k, &mut t, &m, 2, [PATH, flags, 0, 0, 0, 0]);
            assert!(fd < 1 << 63, "{path}");
            let link = format!("/proc/self/fd/{fd}");
            for (mode, expected) in [(4, read), (2, write), (1, false), (0, true)] {
                assert_eq!(
                    may(&mut k, &mut t, &m, &link, mode, true),
                    expected,
                    "{path}"
                );
                m.write(GuestAddr(PATH), b"\0").unwrap();
                let at = [fd, PATH, mode, AT_EMPTY_PATH_EACCESS, 0, 0];
                let r = syscall(&mut k, &mut t, &m, 439, at);
                assert_eq!(r == 0, expected, "{path} {mode}");
            }
        }
    }

    /// An open setting stays its network namespace's: whoever left the user
    /// namespace that owns that one may write their new one's only.
    #[test]
    fn access_of_an_open_sysctl_asks_its_own_namespace() {
        const PATH: u64 = DATA + 0x900;
        const NEW: u64 = 0x5000_0000; // CLONE_NEWUSER | CLONE_NEWNET
        const FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
        let (k, mut t, m) = setup();
        let mut k = k.with_network(crate::NetworkPolicy::new());
        assert_eq!(syscall(&mut k, &mut t, &m, 105, [1000, 0, 0, 0, 0, 0]), 0);
        // Its /proc/self files are its own again: PR_SET_DUMPABLE.
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [4, 1, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [NEW, 0, 0, 0, 0, 0]), 0);
        let mut open = |path: &str| {
            m.write(GuestAddr(PATH), format!("{path}\0").as_bytes())
                .unwrap();
            let fd = syscall(&mut k, &mut t, &m, 2, [PATH, 1, 0, 0, 0, 0]);
            assert!(fd < 1 << 63, "{path} {}", fd as i64);
            fd
        };
        // Whom its user namespace does not map makes no other one.
        let maps = [
            ("setgroups", "deny"),
            ("uid_map", "0 1000 1"),
            ("gid_map", "0 0 1"),
        ]
        .map(|(name, text)| (open(&format!("/proc/self/{name}")), text));
        let fd = open(FORWARD);
        for (file, text) in maps {
            m.write(GuestAddr(PATH), text.as_bytes()).unwrap();
            let len = text.len() as u64;
            let n = syscall(&mut k, &mut t, &m, 1, [file, PATH, len, 0, 0, 0]);
            assert_eq!(n, len, "{text}");
        }
        let link = format!("/proc/self/fd/{fd}");
        assert!(may(&mut k, &mut t, &m, &link, 2, true));
        // The open setting alone does not keep its network namespace.
        m.write(GuestAddr(PATH), b"/proc/self/ns/net\0").unwrap();
        let kept = syscall(&mut k, &mut t, &m, 2, [PATH, 0, 0, 0, 0, 0]);
        assert!(kept < 1 << 63, "{}", kept as i64);
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [NEW, 0, 0, 0, 0, 0]), 0);
        assert!(may(&mut k, &mut t, &m, FORWARD, 2, true));
        assert!(!may(&mut k, &mut t, &m, &link, 2, true));
        assert!(may(&mut k, &mut t, &m, &link, 4, true));
    }

    /// `ftruncate` checks the new size as for any file, and `fallocate` finds
    /// no such operation before it would.
    #[test]
    fn a_sysctls_size_is_limited_by_ftruncate_alone() {
        const PATH: u64 = DATA + 0x900;
        const BUF: u64 = DATA + 0xa00;
        let (mut k, mut t, m) = setup();
        t.state.signal_mask = 1 << 24; // SIGXFSZ stays pending.
        m.write(GuestAddr(BUF), &[4u64.to_le_bytes(); 2].concat())
            .unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 302, [0, 1, BUF, 0, 0, 0]), 0);
        m.write(GuestAddr(PATH), b"/proc/sys/kernel/shmmax\0")
            .unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [PATH, 1, 0, 0, 0, 0]);
        let unsupported = Errno::EOPNOTSUPP.to_syscall_return();
        let mut signals = |number, arguments| {
            let r = syscall(&mut k, &mut t, &m, number, arguments);
            let sent = t.state.pending.iter().any(|s| s.number == 25);
            t.state.pending.clear();
            (r, sent)
        };
        let too_big = Errno(27).to_syscall_return();
        assert_eq!(signals(285, [fd, 0, 0, 1 << 31, 0, 0]), (too_big, false));
        assert_eq!(signals(285, [fd, 0, 0, 100, 0, 0]), (unsupported, false));
        assert_eq!(signals(285, [fd, 0, 0, 1, 0, 0]), (unsupported, false));
        assert_eq!(signals(77, [fd, 4, 0, 0, 0, 0]), (0, false));
        assert_eq!(signals(77, [fd, 100, 0, 0, 0, 0]), (too_big, true));
    }

    /// `ftruncate` of a file of `/proc` changes nothing, whatever the size, if
    /// it is open to write.
    #[test]
    fn a_file_of_proc_takes_any_size() {
        const PATH: u64 = DATA + 0x900;
        let (mut k, mut t, m) = setup();
        for path in ["/proc/sys/kernel/shmmax", "/proc/self/comm"] {
            m.write(GuestAddr(PATH), format!("{path}\0").as_bytes())
                .unwrap();
            let mut open = |flags| syscall(&mut k, &mut t, &m, 2, [PATH, flags, 0, 0, 0, 0]);
            let (written, read) = (open(1), open(0));
            let mut truncate = |fd, len| syscall(&mut k, &mut t, &m, 77, [fd, len, 0, 0, 0, 0]);
            assert_eq!(truncate(written, 1), 0, "{path}");
            assert_eq!(truncate(written, (1 << 31) - 1), 0, "{path}");
            let too_big = Errno(27).to_syscall_return();
            assert_eq!(truncate(written, 1 << 31), too_big, "{path}");
            assert_eq!(
                truncate(read, 1),
                Errno::EINVAL.to_syscall_return(),
                "{path}"
            );
        }
    }

    /// Root opens a file of `/proc` without a write bit to write, which its
    /// descriptor says; only the write is refused.
    #[test]
    fn root_opens_any_file_of_proc_to_write() {
        const PATH: u64 = DATA + 0x900;
        const ESPIPE: Errno = Errno(29);
        let (mut k, mut t, m) = setup();
        for (path, write, pwrite) in [
            ("/proc/uptime", Errno(5), ESPIPE),
            ("/proc/cmdline", Errno(5), ESPIPE),
            ("/proc/self/auxv", Errno::EINVAL, Errno::EINVAL),
            ("/proc/self/pagemap", Errno::EINVAL, Errno::EINVAL),
            ("/proc/self/net/snmp", Errno::EACCES, ESPIPE),
        ] {
            m.write(GuestAddr(PATH), format!("{path}\0").as_bytes())
                .unwrap();
            let mut call = |number, a| syscall(&mut k, &mut t, &m, number, a);
            let fd = call(2, [PATH, 1, 0, 0, 0, 0]);
            assert!(fd < 1 << 63, "{path}");
            assert_eq!(call(72, [fd, 3, 0, 0, 0, 0]) & 3, 1, "{path}");
            let refused = write.to_syscall_return();
            assert_eq!(call(1, [fd, PATH, 1, 0, 0, 0]), refused, "{path}");
            let refused = pwrite.to_syscall_return();
            assert_eq!(call(18, [fd, PATH, 1, 0, 0, 0]), refused, "{path}");
            assert_eq!(call(77, [fd, 1, 0, 0, 0, 0]), 0, "{path}");
            let unread = Errno::EBADF.to_syscall_return();
            assert_eq!(call(0, [fd, PATH, 8, 0, 0, 0]), unread, "{path}");
            // Open to read, too, seq_open leaves nowhere to pwrite.
            let fd = call(2, [PATH, 0, 0, 0, 0, 0]);
            let refused = if pwrite == ESPIPE {
                ESPIPE
            } else {
                Errno::EBADF
            };
            let refused = refused.to_syscall_return();
            assert_eq!(call(18, [fd, PATH, 1, 0, 0, 0]), refused, "{path}");
        }
        // A list of sockets does not open so.
        m.write(GuestAddr(PATH), b"/proc/self/net/tcp\0").unwrap();
        let refused = Errno::EACCES.to_syscall_return();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 2, [PATH, 1, 0, 0, 0, 0]),
            refused
        );
    }

    /// A file of `/proc` has no more than a plain write: `sendfile`,
    /// `splice`, `copy_file_range` and an aio write into it are `EINVAL`.
    #[test]
    fn nothing_but_a_write_moves_bytes_into_a_file_of_proc() {
        const PATH: u64 = DATA + 0x900;
        const CONTEXT: u64 = DATA + 0xa00;
        const ENDS: u64 = DATA + 0xa10;
        const REQUESTS: u64 = DATA + 0xa20;
        const REQUEST: u64 = DATA + 0xa40;
        let (mut k, mut t, m) = setup();
        let mut call = |number, a| syscall(&mut k, &mut t, &m, number, a);
        m.write(GuestAddr(PATH), b"from\0").unwrap();
        let from = call(319, [PATH, 0, 0, 0, 0, 0]);
        assert_eq!(call(1, [from, PATH, 4, 0, 0, 0]), 4);
        assert_eq!(call(8, [from, 0, 0, 0, 0, 0]), 0);
        assert_eq!(call(22, [ENDS, 0, 0, 0, 0, 0]), 0);
        let mut ends = [0; 8];
        m.read(GuestAddr(ENDS), &mut ends).unwrap();
        let [input, output] = [0, 4].map(|at| u64::from(ends[at]));
        assert_eq!(call(1, [output, PATH, 1, 0, 0, 0]), 1);
        assert_eq!(call(206, [1, CONTEXT, 0, 0, 0, 0]), 0);
        let context = m.read_u64(GuestAddr(CONTEXT)).unwrap();
        m.write_u64(GuestAddr(REQUESTS), REQUEST).unwrap();
        // A file of the same file system, as a copy needs, with a size.
        m.write(GuestAddr(PATH), b"/proc/cmdline\0").unwrap();
        let sized = call(2, [PATH, 0, 0, 0, 0, 0]);
        for path in [
            "/proc/uptime",
            "/proc/self/auxv",
            "/proc/self/net/snmp",
            "/proc/self/comm",
            "/proc/self/clear_refs",
        ] {
            m.write(GuestAddr(PATH), format!("{path}\0").as_bytes())
                .unwrap();
            let fd = call(2, [PATH, 1, 0, 0, 0, 0]);
            assert!(fd < 1 << 63, "{path}");
            let refused = Errno::EINVAL.to_syscall_return();
            assert_eq!(call(40, [fd, from, 0, 1, 0, 0]), refused, "{path}");
            assert_eq!(call(275, [input, 0, fd, 0, 1, 0]), refused, "{path}");
            assert_eq!(call(326, [sized, 0, fd, 0, 1, 0]), refused, "{path}");
            let mut request = [0; 64];
            request[16] = 1; // IOCB_CMD_PWRITE
            request[20] = fd as u8;
            request[24..32].copy_from_slice(&PATH.to_le_bytes());
            request[32] = 1;
            m.write(GuestAddr(REQUEST), &request).unwrap();
            assert_eq!(
                call(209, [context, 1, REQUESTS, 0, 0, 0]),
                refused,
                "{path}"
            );
        }
    }

    /// A directory is not open to write, which every write of it says.
    #[test]
    fn a_directory_of_the_kernel_is_not_open_to_write() {
        const PATH: u64 = DATA + 0x900;
        let (mut k, mut t, m) = setup();
        let mut call = |number, a| syscall(&mut k, &mut t, &m, number, a);
        let paths = "/proc /proc/self /proc/sys /sys /sys/devices /dev /dev/mqueue";
        for path in paths.split(' ') {
            m.write(GuestAddr(PATH), format!("{path}\0").as_bytes())
                .unwrap();
            let fd = call(2, [PATH, 0, 0, 0, 0, 0]);
            assert!(fd < 1 << 63, "{path}");
            let refused = Errno::EBADF.to_syscall_return();
            assert_eq!(call(1, [fd, PATH, 1, 0, 0, 0]), refused, "{path}");
            assert_eq!(call(18, [fd, PATH, 1, 0, 0, 0]), refused, "{path}");
            let refused = Errno::EINVAL.to_syscall_return();
            assert_eq!(call(77, [fd, 1, 0, 0, 0, 0]), refused, "{path}");
        }
    }

    /// `truncate` by the path of a file of `/proc` or `/sys` asks as much as
    /// `ftruncate` of the size, and `/proc/sys` its own permission.
    #[test]
    fn truncate_by_path_asks_the_size_of_files_of_proc() {
        const PATH: u64 = DATA + 0x900;
        const TOO_BIG: Errno = Errno(27);
        let (mut k, mut t, m) = setup();
        for (path, results) in [
            ("/proc/uptime", [None, None, Some(TOO_BIG)]),
            ("/proc/sys/kernel/shmmax", [None, None, Some(TOO_BIG)]),
            ("/proc/sys/kernel/ostype", [Some(Errno::EACCES); 3]),
            ("/sys/devices/system/cpu/possible", [None; 3]),
            ("/sys", [Some(Errno::EISDIR); 3]),
            ("/sys/devices", [Some(Errno::EISDIR); 3]),
        ] {
            m.write(GuestAddr(PATH), format!("{path}\0").as_bytes())
                .unwrap();
            for (len, error) in [1, (1 << 31) - 1, 1 << 31].into_iter().zip(results) {
                let wanted = error.map_or(0, Errno::to_syscall_return);
                let got = syscall(&mut k, &mut t, &m, 76, [PATH, len, 0, 0, 0, 0]);
                assert_eq!(got, wanted, "{path} {len}");
            }
        }
        // Past the limit, which SIGXFSZ tells of too.
        t.state.signal_mask = 1 << 24;
        let four = [4u64.to_le_bytes(); 2].concat();
        m.write(GuestAddr(DATA + 0xa00), &four).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 302, [0, 1, DATA + 0xa00, 0, 0, 0]),
            0
        );
        for path in ["/proc/uptime", "/proc/sys/kernel/shmmax"] {
            m.write(GuestAddr(PATH), format!("{path}\0").as_bytes())
                .unwrap();
            let mut truncate = |len| syscall(&mut k, &mut t, &m, 76, [PATH, len, 0, 0, 0, 0]);
            assert_eq!(truncate(4), 0, "{path}");
            assert_eq!(truncate(5), TOO_BIG.to_syscall_return(), "{path}");
        }
    }

    /// Writes of `/proc` and `/sys` make no `generic_write_checks`: neither
    /// cut nor refused at `RLIMIT_FSIZE`.
    #[test]
    fn rlimit_fsize_does_not_limit_files_of_proc() {
        const PATH: u64 = DATA + 0x900;
        const BUF: u64 = DATA + 0xa00;
        const RLIMIT_FSIZE: u64 = 1;
        for limit in [0u64, 1, 4] {
            let (mut k, mut t, m) = setup();
            let both = [limit.to_le_bytes(), limit.to_le_bytes()].concat();
            m.write(GuestAddr(BUF), &both).unwrap();
            let set = [0, RLIMIT_FSIZE, BUF, 0, 0, 0];
            assert_eq!(syscall(&mut k, &mut t, &m, 302, set), 0);
            for (path, text) in [
                ("/proc/sys/kernel/shmmax", "123456"),
                ("/proc/sys/user/max_user_namespaces", "123456"),
                ("/proc/self/comm", "renamed"),
                ("/proc/self/oom_score_adj", "00100"),
                ("/proc/self/coredump_filter", "00000033"),
            ] {
                m.write(GuestAddr(PATH), format!("{path}\0").as_bytes())
                    .unwrap();
                let fd = syscall(&mut k, &mut t, &m, 2, [PATH, 1, 0, 0, 0, 0]);
                assert!(fd < 1 << 63, "{path}");
                m.write(GuestAddr(BUF), text.as_bytes()).unwrap();
                let len = text.len() as u64;
                let n = syscall(&mut k, &mut t, &m, 1, [fd, BUF, len, 0, 0, 0]);
                assert_eq!(n, len, "{path} at {limit}");
            }
            let shmmax = read_proc(&mut k, &mut t, &m, "/proc/sys/kernel/shmmax");
            assert_eq!(shmmax, "123456\n");
        }
    }

    /// A write of `text` to `/proc/sys/kernel/<name>`: its result, or the
    /// open's.
    fn write_kernel(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        name: &str,
        text: &[u8],
    ) -> u64 {
        const PATH: u64 = DATA + 0x900;
        const BUF: u64 = DATA + 0xa00;
        m.write(
            GuestAddr(PATH),
            format!("/proc/sys/kernel/{name}\0").as_bytes(),
        )
        .unwrap();
        let fd = syscall(k, t, m, 2, [PATH, 1, 0, 0, 0, 0]);
        if fd >= 1 << 63 {
            return fd;
        }
        m.write(GuestAddr(BUF), text).unwrap();
        let n = syscall(k, t, m, 1, [fd, BUF, text.len() as u64, 0, 0, 0]);
        assert_eq!(syscall(k, t, m, 3, [fd, 0, 0, 0, 0, 0]), 0);
        n
    }

    #[test]
    fn proc_sys_kernel_sets_and_enforces_the_namespace_s_ipc_limits() {
        let (mut k, mut t, m) = setup();
        let read = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, name: &str| {
            read_proc(k, t, m, &format!("/proc/sys/kernel/{name}"))
        };
        for (name, value) in [
            ("shmmax", "18446744073692774399\n"),
            ("shmall", "18446744073692774399\n"),
            ("shmmni", "4096\n"),
            ("msgmax", "8192\n"),
            ("msgmnb", "16384\n"),
            ("msgmni", "32000\n"),
            ("sem", "32000\t1024000000\t500\t32000\n"),
            ("perf_cpu_time_max_percent", "25\n"),
            ("perf_event_max_sample_rate", "100000\n"),
            ("perf_event_mlock_kb", "516\n"),
            ("perf_event_paranoid", "2\n"),
            ("unprivileged_bpf_disabled", "2\n"),
            ("max_lock_depth", "1024\n"),
        ] {
            assert_eq!(read(&mut k, &mut t, &m, name), value, "{name}");
        }
        // Shared memory: a segment's size, all their pages, their number.
        assert_eq!(write_kernel(&mut k, &mut t, &m, "shmmax", b"8192\n"), 5);
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "shmmax", b"-1"),
            e(Errno::EINVAL)
        );
        assert_eq!(write_kernel(&mut k, &mut t, &m, "shmall", b"2"), 1);
        assert_eq!(write_kernel(&mut k, &mut t, &m, "shmmni", b"1"), 1);
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "shmmni", b"32769"),
            e(Errno::EINVAL)
        );
        assert_eq!(shmget(&mut k, &mut t, &m, 0, 8193, 0o600), e(Errno::EINVAL));
        assert!(shmget(&mut k, &mut t, &m, 0, 8192, 0o600) < 1 << 31);
        assert_eq!(shmget(&mut k, &mut t, &m, 0, 1, 0o600), e(Errno::ENOSPC));
        assert_eq!(write_kernel(&mut k, &mut t, &m, "shmall", b"10"), 2);
        assert_eq!(shmget(&mut k, &mut t, &m, 0, 1, 0o600), e(Errno::ENOSPC));
        // A size whose pages wrap.
        write_kernel(&mut k, &mut t, &m, "shmmax", b"18446744073709551615");
        write_kernel(&mut k, &mut t, &m, "shmmni", b"5");
        write_kernel(&mut k, &mut t, &m, "shmall", b"18446744073709551615");
        assert_eq!(
            shmget(&mut k, &mut t, &m, 0, 0xffff_ffff_ffff_f001, 0o600),
            e(Errno::ENOSPC)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [0, IPC_INFO, DS, 0, 0, 0]),
            0
        );
        let info: Vec<u64> = (0..5)
            .map(|n| m.read_u64(GuestAddr(DS + n * 8)).unwrap())
            .collect();
        assert_eq!(info, [u64::MAX, 1, 5, 5, u64::MAX]);
        // Semaphores: a vector, of which a bad value sets none, as in master
        // (7.0 keeps those before it), and semmni back unless in its
        // bounds.
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "sem", b"1 2 x"),
            e(Errno::EINVAL)
        );
        assert_eq!(
            read(&mut k, &mut t, &m, "sem"),
            "32000\t1024000000\t500\t32000\n"
        );
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "sem", b"7 8 9 40000"),
            e(Errno::ERANGE)
        );
        assert_eq!(read(&mut k, &mut t, &m, "sem"), "7\t8\t9\t32000\n");
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "sem", b"11 22 33 1 99"),
            11
        );
        assert_eq!(read(&mut k, &mut t, &m, "sem"), "11\t22\t33\t1\n");
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "sem", b" \n"),
            e(Errno::EINVAL)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 64, [0, 12, 0o600, 0, 0, 0]),
            e(Errno::EINVAL)
        );
        assert!(syscall(&mut k, &mut t, &m, 64, [0, 11, 0o600, 0, 0, 0]) < 1 << 31);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 64, [0, 1, 0o600, 0, 0, 0]),
            e(Errno::ENOSPC)
        );
        // Message queues: a message's size, a new queue's bytes.
        assert_eq!(write_kernel(&mut k, &mut t, &m, "msgmax", b"4"), 1);
        assert_eq!(write_kernel(&mut k, &mut t, &m, "msgmnb", b"100"), 3);
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "msgmni", b"32769"),
            e(Errno::EINVAL)
        );
        let queue = syscall(&mut k, &mut t, &m, 68, [0, 0o600, 0, 0, 0, 0]);
        assert!(queue < 1 << 31);
        m.write_u64(GuestAddr(DATA + 0x400), 1).unwrap();
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                69,
                [queue, DATA + 0x400, 5, 0o4000, 0, 0]
            ),
            e(Errno::EINVAL)
        );
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                69,
                [queue, DATA + 0x400, 4, 0o4000, 0, 0]
            ),
            0
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 71, [queue, IPC_STAT, DS, 0, 0, 0]),
            0
        );
        assert_eq!(m.read_u64(GuestAddr(DS + 88)).unwrap(), 100);
        // auto_msgmni reads 0 and takes 0 or 1 to no effect.
        assert_eq!(read(&mut k, &mut t, &m, "auto_msgmni"), "0\n");
        assert_eq!(write_kernel(&mut k, &mut t, &m, "auto_msgmni", b"1"), 1);
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "auto_msgmni", b"2"),
            e(Errno::EINVAL)
        );
        assert_eq!(read(&mut k, &mut t, &m, "auto_msgmni"), "0\n");
        // A next ID is taken once, from 0.
        assert_eq!(read(&mut k, &mut t, &m, "msg_next_id"), "-1\n");
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "msg_next_id", b"-1"),
            e(Errno::EINVAL)
        );
        write_kernel(&mut k, &mut t, &m, "msgmni", b"10");
        assert_eq!(write_kernel(&mut k, &mut t, &m, "msg_next_id", b"65541"), 5);
        assert_eq!(read(&mut k, &mut t, &m, "msg_next_id"), "65541\n");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 68, [0, 0o600, 0, 0, 0, 0]),
            65541
        );
        assert_eq!(read(&mut k, &mut t, &m, "msg_next_id"), "-1\n");
        // shm_rmid_forced: a segment goes at its last detach.
        assert_eq!(read(&mut k, &mut t, &m, "shm_rmid_forced"), "0\n");
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "shm_rmid_forced", b"2"),
            e(Errno::EINVAL)
        );
        let kept = shmget(&mut k, &mut t, &m, 0, 1, 0o600);
        let gone = shmget(&mut k, &mut t, &m, 0, 1, 0o600);
        assert_eq!(write_kernel(&mut k, &mut t, &m, "shm_rmid_forced", b"1"), 1);
        let a = shmat(&mut k, &mut t, &m, gone, 0, 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 67, [a, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [gone, IPC_STAT, DS, 0, 0, 0]),
            e(Errno::EINVAL)
        );
        // One its maker, still running, never attached stays.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [kept, IPC_STAT, DS, 0, 0, 0]),
            0
        );
        // A new IPC namespace has Linux's defaults again.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [0x0800_0000, 0, 0, 0, 0, 0]),
            0
        );
        assert_eq!(read(&mut k, &mut t, &m, "msgmax"), "8192\n");
        assert_eq!(
            read(&mut k, &mut t, &m, "sem"),
            "32000\t1024000000\t500\t32000\n"
        );
    }

    #[test]
    fn a_sysctl_checks_its_writer_again_at_each_write() {
        let (mut k, mut t, m) = setup();
        const PATH: u64 = DATA + 0x900;
        const BUF: u64 = DATA + 0xa00;
        let open = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, name: &str| {
            m.write(
                GuestAddr(PATH),
                format!("/proc/sys/kernel/{name}\0").as_bytes(),
            )
            .unwrap();
            syscall(k, t, m, 2, [PATH, 1, 0, 0, 0, 0])
        };
        let write = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64, text: &[u8]| {
            m.write(GuestAddr(BUF), text).unwrap();
            syscall(k, t, m, 1, [fd, BUF, text.len() as u64, 0, 0, 0])
        };
        // Root opens them; another user who has the descriptor may not
        // write through it (`proc_sys_call_handler`'s `EPERM`).
        let msgmax = open(&mut k, &mut t, &m, "msgmax");
        let bpf = open(&mut k, &mut t, &m, "unprivileged_bpf_disabled");
        let root = t.state.credentials.clone();
        t.state.credentials = root.setresuid(1000, 1000, 1000).unwrap();
        assert_eq!(write(&mut k, &mut t, &m, msgmax, b"100"), e(Errno::EPERM));
        assert_eq!(write(&mut k, &mut t, &m, bpf, b"2"), e(Errno::EPERM));
        // So does a positioned write (pwrite64, and pwritev of one iovec).
        m.write(GuestAddr(BUF), b"100").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 18, [msgmax, BUF, 3, 0, 0, 0]),
            e(Errno::EPERM)
        );
        const IOV: u64 = DATA + 0xb00;
        m.write_u64(GuestAddr(IOV), BUF).unwrap();
        m.write_u64(GuestAddr(IOV + 8), 3).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 296, [msgmax, IOV, 1, 0, 0, 0]),
            e(Errno::EPERM)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 296, [bpf, IOV, 1, 0, 0, 0]),
            e(Errno::EPERM)
        );
        // Root without CAP_SYS_ADMIN may write msgmax, but not
        // unprivileged_bpf_disabled, which asks the writer's capability.
        let mut bare = root.clone();
        bare.effective &= !crate::credentials::CAP_SYS_ADMIN;
        t.state.credentials = bare;
        assert_eq!(write(&mut k, &mut t, &m, msgmax, b"100"), 3);
        assert_eq!(write(&mut k, &mut t, &m, bpf, b"2"), e(Errno::EPERM));
        // bpf_unpriv_handler asks before anything else: also for nothing
        // written, or a write past the start, which msgmax takes whole.
        assert_eq!(write(&mut k, &mut t, &m, msgmax, b""), 0);
        assert_eq!(write(&mut k, &mut t, &m, bpf, b""), e(Errno::EPERM));
        m.write(GuestAddr(BUF), b"2").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 18, [msgmax, BUF, 1, 1, 0, 0]),
            1
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 18, [bpf, BUF, 1, 1, 0, 0]),
            e(Errno::EPERM)
        );
        t.state.credentials = root;
        let bpf = open(&mut k, &mut t, &m, "unprivileged_bpf_disabled");
        assert_eq!(write(&mut k, &mut t, &m, bpf, b"2"), 1);
        // Root's positioned write at the start sets the value.
        m.write(GuestAddr(BUF), b"200").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 18, [msgmax, BUF, 3, 0, 0, 0]),
            3
        );
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sys/kernel/msgmax"),
            "200\n"
        );
    }

    /// `copy_file_range` into a sysctl never reaches its handler, as on
    /// Linux: from another filesystem it is `EXDEV`
    /// (`generic_copy_file_checks`; proc has no `copy_file_range`), and from
    /// another sysctl, whose size is 0, it copies nothing.
    #[test]
    fn copy_file_range_never_writes_a_sysctl() {
        let (mut k, mut t, m) = setup();
        const PATH: u64 = DATA + 0x900;
        m.write(GuestAddr(PATH), b"/proc/sys/kernel/msgmnb\0")
            .unwrap();
        let target = syscall(&mut k, &mut t, &m, 2, [PATH, 1, 0, 0, 0, 0]);
        // From a memfd, on a filesystem of its own.
        m.write(GuestAddr(PATH), b"m\0").unwrap();
        let memfd = syscall(&mut k, &mut t, &m, 319, [PATH, 0, 0, 0, 0, 0]);
        m.write(GuestAddr(PATH), b"100\n").unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 1, [memfd, PATH, 4, 0, 0, 0]), 4);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 326, [memfd, 0, target, 0, 4, 0]),
            e(Errno(18))
        );
        // From another sysctl: its size of 0 copies nothing, as on Linux.
        m.write(GuestAddr(PATH), b"/proc/sys/kernel/msgmax\0")
            .unwrap();
        let source = syscall(&mut k, &mut t, &m, 2, [PATH, 0, 0, 0, 0, 0]);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 326, [source, 0, target, 0, 16, 0]),
            0
        );
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sys/kernel/msgmnb"),
            "16384\n"
        );
        // Each has an inode of its own and a size of 0.
        let stat = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64| {
            assert_eq!(syscall(k, t, m, 5, [fd, DATA + 0x800, 0, 0, 0, 0]), 0);
            (
                m.read_u64(GuestAddr(DATA + 0x808)).unwrap(),
                m.read_u64(GuestAddr(DATA + 0x830)).unwrap(),
            )
        };
        let (source_inode, source_size) = stat(&mut k, &mut t, &m, source);
        let (target_inode, target_size) = stat(&mut k, &mut t, &m, target);
        assert_ne!(source_inode, target_inode);
        assert_eq!((source_size, target_size), (0, 0));
        // The size of 0 does not bound a read: pread gives the value, and
        // the end is 0 (`default_llseek`).
        assert_eq!(
            syscall(&mut k, &mut t, &m, 17, [source, DATA + 0xa00, 64, 0, 0, 0]),
            5
        );
        let mut text = [0; 5];
        m.read(GuestAddr(DATA + 0xa00), &mut text).unwrap();
        assert_eq!(&text, b"8192\n");
        assert_eq!(syscall(&mut k, &mut t, &m, 8, [source, 0, 2, 0, 0, 0]), 0);
    }

    #[test]
    fn the_perf_sample_rate_takes_linux_s_values_and_bounds_a_frequency() {
        let (mut k, mut t, m) = setup();
        let read = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, name: &str| {
            read_proc(k, t, m, &format!("/proc/sys/kernel/{name}"))
        };
        let einval = e(Errno::EINVAL);
        for (name, value) in [
            ("perf_event_max_sample_rate", &b"0"[..]),
            ("perf_cpu_time_max_percent", b"101"),
            ("perf_cpu_time_max_percent", b"-1"),
        ] {
            assert_eq!(
                write_kernel(&mut k, &mut t, &m, name, value),
                einval,
                "{name}"
            );
        }
        // 0 and 100 turn the lowering off, and the rate cannot be set then.
        for off in [&b"0"[..], b"100"] {
            assert_eq!(
                write_kernel(&mut k, &mut t, &m, "perf_cpu_time_max_percent", off),
                off.len() as u64
            );
            assert_eq!(
                write_kernel(&mut k, &mut t, &m, "perf_event_max_sample_rate", b"1000"),
                einval
            );
        }
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "perf_cpu_time_max_percent", b"25"),
            2
        );
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "perf_event_max_sample_rate", b"1"),
            1
        );
        assert_eq!(
            read(&mut k, &mut t, &m, "perf_event_max_sample_rate"),
            "1\n"
        );
        assert_eq!(k.processes().sysctls.perf_max_samples_per_tick(), 1);
        // A software clock with `freq`: above the rate is refused.
        const ATTR: u64 = DATA + 0x400;
        const FREQ: u64 = 1 << 10;
        m.write(GuestAddr(ATTR), &[0; 64]).unwrap();
        m.write(GuestAddr(ATTR), &1u32.to_le_bytes()).unwrap();
        m.write(GuestAddr(ATTR + 40), &FREQ.to_le_bytes()).unwrap();
        let open = [ATTR, 0, u64::MAX, u64::MAX, 0, 0];
        m.write(GuestAddr(ATTR + 16), &2u64.to_le_bytes()).unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 298, open), einval);
        m.write(GuestAddr(ATTR + 16), &1u64.to_le_bytes()).unwrap();
        assert!(syscall(&mut k, &mut t, &m, 298, open) < 1 << 31);
    }

    #[test]
    fn root_sets_the_machine_s_perf_and_bpf_sysctls_and_they_take_effect() {
        let (mut k, mut t, m) = setup();
        let read = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, name: &str| {
            read_proc(k, t, m, &format!("/proc/sys/kernel/{name}"))
        };
        assert_eq!(read(&mut k, &mut t, &m, "perf_event_paranoid"), "2\n");
        assert_eq!(read(&mut k, &mut t, &m, "unprivileged_bpf_disabled"), "2\n");
        const ATTR: u64 = DATA + 0x400;
        // A software clock over the whole of CPU 0, its kernel counted too.
        m.write(GuestAddr(ATTR), &[0; 64]).unwrap();
        m.write(GuestAddr(ATTR), &1u32.to_le_bytes()).unwrap();
        let cpu_wide = [ATTR, u64::MAX, 0, u64::MAX, 0, 0];
        // bpf(BPF_MAP_CREATE) of a one-element array.
        const MAP: u64 = DATA + 0x500;
        m.write(GuestAddr(MAP), &[0; 72]).unwrap();
        for (at, value) in [(0, 2u32), (4, 4), (8, 8), (12, 1)] {
            m.write(GuestAddr(MAP + at), &value.to_le_bytes()).unwrap();
        }
        let map = [0, MAP, 72, 0, 0, 0];
        let root = t.state.credentials.clone();
        let user = root.setresuid(1000, 1000, 1000).unwrap();
        t.state.credentials = user.clone();
        assert_eq!(syscall(&mut k, &mut t, &m, 298, cpu_wide), e(Errno::EACCES));
        assert_eq!(syscall(&mut k, &mut t, &m, 321, map), e(Errno::EPERM));
        // Only root opens them to write.
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "perf_event_paranoid", b"-1"),
            e(Errno::EACCES)
        );
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "unprivileged_bpf_disabled", b"0"),
            e(Errno::EACCES)
        );
        // -1 lets anyone count anything, 0 lets anyone make maps.
        t.state.credentials = root.clone();
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "perf_event_paranoid", b"-1"),
            2
        );
        assert_eq!(read(&mut k, &mut t, &m, "perf_event_paranoid"), "-1\n");
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "unprivileged_bpf_disabled", b"0"),
            1
        );
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "unprivileged_bpf_disabled", b"3"),
            e(Errno::EINVAL)
        );
        t.state.credentials = user.clone();
        assert!(syscall(&mut k, &mut t, &m, 298, cpu_wide) < 1 << 31);
        assert!(syscall(&mut k, &mut t, &m, 321, map) < 1 << 31);
        // Once 1, unprivileged_bpf_disabled stays 1; 2 could still change.
        t.state.credentials = root.clone();
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "unprivileged_bpf_disabled", b"2"),
            1
        );
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "unprivileged_bpf_disabled", b"1"),
            1
        );
        for value in [&b"0"[..], b"2"] {
            assert_eq!(
                write_kernel(&mut k, &mut t, &m, "unprivileged_bpf_disabled", value),
                e(Errno::EPERM)
            );
        }
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "unprivileged_bpf_disabled", b"1"),
            1
        );
        assert_eq!(read(&mut k, &mut t, &m, "unprivileged_bpf_disabled"), "1\n");
        t.state.credentials = user;
        assert_eq!(syscall(&mut k, &mut t, &m, 321, map), e(Errno::EPERM));
    }

    /// Yama's `ptrace_scope`, as `security/yama/yama_lsm.c` has it: 1 at
    /// first; 0 lets anyone who may read a process attach, 2 only one with
    /// `CAP_SYS_PTRACE` (also for `PTRACE_TRACEME`, of the tracer), 3 no one;
    /// a write needs `CAP_SYS_PTRACE` before anything else, takes 0 to 3, and
    /// 3 stays.
    #[test]
    fn yama_ptrace_scope_sets_who_may_attach() {
        let (mut k, mut t, m) = setup();
        let eperm = Errno::EPERM.to_syscall_return();
        let scope = "yama/ptrace_scope";
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sys/kernel/yama/ptrace_scope"),
            "1\n"
        );
        for bad in [&b"4"[..], b"-1"] {
            assert_eq!(
                write_kernel(&mut k, &mut t, &m, scope, bad),
                e(Errno::EINVAL)
            );
        }
        // Root without CAP_SYS_PTRACE: refused, also for nothing written or
        // a write past the start.
        let root = t.state.credentials.clone();
        let mut bare = root.clone();
        bare.effective &= !crate::credentials::CAP_SYS_PTRACE;
        t.state.credentials = bare;
        assert_eq!(write_kernel(&mut k, &mut t, &m, scope, b"0"), eperm);
        assert_eq!(write_kernel(&mut k, &mut t, &m, scope, b""), eperm);
        const PATH: u64 = DATA + 0x900;
        const BUF: u64 = DATA + 0xa00;
        m.write(GuestAddr(PATH), b"/proc/sys/kernel/yama/ptrace_scope\0")
            .unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [PATH, 1, 0, 0, 0, 0]);
        m.write(GuestAddr(BUF), b"0").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 18, [fd, BUF, 1, 1, 0, 0]),
            eperm
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [fd, 0, 0, 0, 0, 0]), 0);
        t.state.credentials = root.clone();
        // Not root, still dumpable: a sibling and a child.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [4, 1, 0, 0, 0, 0]), 0);
        let user = t.state.credentials.clone();
        let parent = syscall(&mut k, &mut t, &m, 39, [0; 6]);
        let event = syscall(&mut k, &mut t, &m, 290, [0; 6]);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let (mut s, mut st, sm) = fork(&mut k, &mut t, &m);
        let child = u64::from(ct.tid);
        let getfd = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, pid: u64| {
            let pidfd = syscall(k, t, m, 434, [pid, 0, 0, 0, 0, 0]);
            let copy = syscall(k, t, m, 438, [pidfd, event, 0, 0, 0, 0]);
            syscall(k, t, m, 3, [pidfd, 0, 0, 0, 0, 0]);
            if copy == eperm { eperm } else { 0 }
        };
        let set = |k: &mut Kernel, t: &mut Thread, value: &[u8]| {
            t.state.credentials = root.clone();
            let n = write_kernel(k, t, &m, scope, value);
            // A call of the user's own publishes its credentials again.
            t.state.credentials = user.clone();
            syscall(k, t, &m, 39, [0; 6]);
            n
        };
        assert_eq!(getfd(&mut s, &mut st, &sm, parent), eperm);
        assert_eq!(set(&mut k, &mut t, b"0"), 1);
        assert_eq!(getfd(&mut s, &mut st, &sm, parent), 0);
        // 2: not even the parent, without the capability; with it, yes.
        assert_eq!(set(&mut k, &mut t, b"2\n"), 2);
        assert_eq!(getfd(&mut k, &mut t, &m, child), eperm);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 101, [0; 6]), eperm);
        t.state.credentials = root.clone();
        assert_eq!(getfd(&mut k, &mut t, &m, child), 0);
        // 3: no one, which stays.
        assert_eq!(set(&mut k, &mut t, b"3"), 1);
        t.state.credentials = root.clone();
        assert_eq!(getfd(&mut k, &mut t, &m, child), eperm);
        t.state.credentials = user.clone();
        assert_eq!(syscall(&mut c, &mut ct, &cm, 101, [0; 6]), eperm);
        for value in [&b"0"[..], b"2"] {
            assert_eq!(set(&mut k, &mut t, value), e(Errno::EINVAL));
        }
        assert_eq!(set(&mut k, &mut t, b"3"), 1);
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sys/kernel/yama/ptrace_scope"),
            "3\n"
        );
    }

    /// The constants of `/proc/sys/kernel`: `cap_last_cap` and
    /// `ngroups_max` (0444), seccomp's `actions_avail`, and `random`'s
    /// files, whose `boot_id` stays and whose 0644 ints take a write whole
    /// and keep their value (`proc_do_rointvec`).
    #[test]
    fn kernel_constants_show_linux_s_values() {
        let (mut k, mut t, m) = setup();
        let read = |k: &mut Kernel, t: &mut Thread, name: &str| {
            read_proc(k, t, &m, &format!("/proc/sys/kernel/{name}"))
        };
        assert_eq!(read(&mut k, &mut t, "cap_last_cap"), "40\n");
        assert_eq!(read(&mut k, &mut t, "ngroups_max"), "65536\n");
        assert_eq!(
            read(&mut k, &mut t, "seccomp/actions_avail"),
            "kill_process kill_thread trap errno user_notif trace log allow\n"
        );
        for (name, value) in [
            ("poolsize", "256\n"),
            ("entropy_avail", "256\n"),
            ("write_wakeup_threshold", "256\n"),
            ("urandom_min_reseed_secs", "60\n"),
        ] {
            assert_eq!(read(&mut k, &mut t, &format!("random/{name}")), value);
        }
        let boot = read(&mut k, &mut t, "random/boot_id");
        let uuid = read(&mut k, &mut t, "random/uuid");
        for id in [&boot, &uuid] {
            let groups: Vec<usize> = id.trim_end().split('-').map(str::len).collect();
            assert_eq!(groups, [8, 4, 4, 4, 12], "{id}");
            assert!(id.ends_with('\n'));
            assert_eq!(id.as_bytes()[14], b'4', "{id}");
            assert!(b"89ab".contains(&id.as_bytes()[19]), "{id}");
        }
        assert_eq!(read(&mut k, &mut t, "random/boot_id"), boot);
        // Root may not open a 0444 one to write.
        for name in ["cap_last_cap", "random/uuid", "seccomp/actions_avail"] {
            assert_eq!(
                write_kernel(&mut k, &mut t, &m, name, b"1"),
                e(Errno::EACCES)
            );
        }
        // A 0644 one takes anything whole, and stays.
        let name = "random/write_wakeup_threshold";
        assert_eq!(write_kernel(&mut k, &mut t, &m, name, b"junk 7"), 6);
        assert_eq!(read(&mut k, &mut t, name), "256\n");
        // Not root: not to write.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, name, b"1"),
            e(Errno::EACCES)
        );
    }

    /// `fs.protected_hardlinks`, `fs.protected_fifos` and
    /// `fs.protected_regular`, as `fs/namei.c` has them: 0 at first, up to
    /// 1, 2 and 2, root's alone to write.
    #[test]
    fn the_protected_sysctls_take_their_range_from_root() {
        let (mut k, mut t, m) = setup();
        for (name, most) in [
            ("protected_hardlinks", 1),
            ("protected_fifos", 2),
            ("protected_regular", 2),
            ("protected_symlinks", 1),
        ] {
            let (path, name) = (format!("/proc/sys/fs/{name}"), format!("../fs/{name}"));
            assert_eq!(read_proc(&mut k, &mut t, &m, &path), "0\n");
            for bad in [(most + 1).to_string(), "-1".into(), "x".into()] {
                assert_eq!(
                    write_kernel(&mut k, &mut t, &m, &name, bad.as_bytes()),
                    e(Errno::EINVAL),
                    "{name} {bad}"
                );
            }
            for value in (0..=most).rev() {
                let text = format!("{value}\n");
                assert_eq!(write_kernel(&mut k, &mut t, &m, &name, text.as_bytes()), 2);
                assert_eq!(read_proc(&mut k, &mut t, &m, &path), text);
            }
        }
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "../fs/protected_fifos", b"0"),
            e(Errno::EACCES)
        );
    }

    /// The opens and links those sysctls check, of files of user 2000 in
    /// sticky directories of root's, `/dev/shm` among them, by root and by
    /// user 1000. With all of them 0, as at first, only the socket and the
    /// device are refused.
    #[test]
    fn the_protected_sysctls_check_opens_and_links_of_others_files() {
        const PATH: u64 = DATA + 0x100;
        const NEW: u64 = DATA + 0x200;
        const CREAT: u64 = 0o100;
        const RDWR_NONBLOCK: u64 = 0o4002;
        let (mut k, mut t, m) = setup();
        let at = |m: &AddressSpace, addr: u64, path: &str| {
            m.write(GuestAddr(addr), format!("{path}\0").as_bytes())
                .unwrap();
        };
        // Each is of the group 0, which user 1000 keeps, and holds nodes of
        // user 2000.
        for (dir, mode) in [
            ("/others", 0o1777),
            ("/group", 0o1770),
            ("/dev/shm", 0o1777),
        ] {
            at(&m, PATH, dir);
            if dir != "/dev/shm" {
                assert_eq!(
                    syscall(&mut k, &mut t, &m, 83, [PATH, 0o700, 0, 0, 0, 0]),
                    0
                );
                assert_eq!(syscall(&mut k, &mut t, &m, 92, [PATH, 0, 0, 0, 0, 0]), 0);
                assert_eq!(syscall(&mut k, &mut t, &m, 90, [PATH, mode, 0, 0, 0, 0]), 0);
            }
            for (name, kind) in [
                ("regular", 0o100000),
                ("fifo", 0o010000),
                ("socket", 0o140000),
            ] {
                at(&m, PATH, &format!("{dir}/{name}"));
                assert_eq!(
                    syscall(&mut k, &mut t, &m, 133, [PATH, kind | 0o600, 0, 0, 0, 0]),
                    0,
                    "{dir}/{name}"
                );
                assert_eq!(
                    syscall(&mut k, &mut t, &m, 90, [PATH, 0o666, 0, 0, 0, 0]),
                    0
                );
                assert_eq!(
                    syscall(&mut k, &mut t, &m, 94, [PATH, 2000, 2000, 0, 0, 0]),
                    0
                );
            }
        }
        let (mut user, mut ut, um) = fork(&mut k, &mut t, &m);
        assert_eq!(
            syscall(&mut user, &mut ut, &um, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        let eacces = e(Errno::EACCES);
        let mut made = 0;
        for level in 0..=2u64 {
            for (name, most) in [("hardlinks", 1), ("fifos", 2), ("regular", 2)] {
                let name = format!("../fs/protected_{name}");
                let value = level.min(most).to_string();
                assert_eq!(write_kernel(&mut k, &mut t, &m, &name, value.as_bytes()), 1);
            }
            let mut check = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, root: bool| {
                for dir in ["/others", "/group", "/dev/shm"] {
                    for name in ["regular", "fifo"] {
                        let path = format!("{dir}/{name}");
                        at(m, PATH, &path);
                        let mut open = |flags: u64| {
                            let fd = syscall(k, t, m, 2, [PATH, flags, 0o600, 0, 0, 0]);
                            if fd < 1024 {
                                assert_eq!(syscall(k, t, m, 3, [fd, 0, 0, 0, 0, 0]), 0);
                                0
                            } else {
                                fd
                            }
                        };
                        let case = format!("{path} {level} root={root}");
                        let refused = level >= if dir == "/group" { 2 } else { 1 };
                        assert_eq!(
                            open(CREAT | RDWR_NONBLOCK),
                            if refused { eacces } else { 0 },
                            "{case}"
                        );
                        // Without O_CREAT, and with O_EXCL, nothing changes.
                        assert_eq!(open(RDWR_NONBLOCK), 0, "{case}");
                        assert_eq!(
                            open(CREAT | 0o200 | RDWR_NONBLOCK),
                            e(Errno::EEXIST),
                            "{case}"
                        );
                    }
                    // A socket, which no open opens (ENXIO), at every level.
                    at(m, PATH, &format!("{dir}/socket"));
                    let mut open = |flags: u64| syscall(k, t, m, 2, [PATH, flags, 0o600, 0, 0, 0]);
                    let enxio = e(Errno(6));
                    assert_eq!(
                        open(CREAT | RDWR_NONBLOCK),
                        if dir == "/group" { enxio } else { eacces },
                        "{dir} {level} root={root}"
                    );
                    assert_eq!(open(RDWR_NONBLOCK), enxio, "{dir} {level} root={root}");
                    // Links: a regular file all may read and write is safe,
                    // a FIFO is not.
                    for name in ["regular", "fifo"] {
                        made += 1;
                        at(m, PATH, &format!("{dir}/{name}"));
                        at(m, NEW, &format!("{dir}/link{made}"));
                        let refused = name == "fifo" && level >= 1 && !root;
                        assert_eq!(
                            syscall(k, t, m, 86, [PATH, NEW, 0, 0, 0, 0]),
                            if refused { e(Errno::EPERM) } else { 0 },
                            "{dir}/{name} {level} root={root}"
                        );
                    }
                    // A name in use and a directory not there come first.
                    at(m, PATH, &format!("{dir}/fifo"));
                    at(m, NEW, &format!("{dir}/regular"));
                    assert_eq!(
                        syscall(k, t, m, 86, [PATH, NEW, 0, 0, 0, 0]),
                        e(Errno::EEXIST)
                    );
                    at(m, NEW, &format!("{dir}/none/link"));
                    assert_eq!(
                        syscall(k, t, m, 86, [PATH, NEW, 0, 0, 0, 0]),
                        e(Errno::ENOENT)
                    );
                }
            };
            check(&mut k, &mut t, &m, true);
            check(&mut user, &mut ut, &um, false);
        }
    }

    /// `fs.suid_dumpable`, as `fs/exec.c` has it: 0 at first, 0 to 2. A
    /// change of IDs leaves the process as dumpable as it says, which
    /// PR_GET_DUMPABLE shows; PR_SET_DUMPABLE takes only 0 and 1.
    #[test]
    fn suid_dumpable_sets_how_dumpable_a_change_of_ids_leaves_a_process() {
        let (mut k, mut t, m) = setup();
        let name = "../fs/suid_dumpable";
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sys/fs/suid_dumpable"),
            "0\n"
        );
        for bad in [&b"3"[..], b"-1", b"x"] {
            assert_eq!(
                write_kernel(&mut k, &mut t, &m, name, bad),
                e(Errno::EINVAL)
            );
        }
        for (value, after) in [(0, 0), (1, 1), (2, 2)] {
            assert_eq!(
                write_kernel(&mut k, &mut t, &m, name, format!("{value}\n").as_bytes()),
                2
            );
            assert_eq!(
                read_proc(&mut k, &mut t, &m, "/proc/sys/fs/suid_dumpable"),
                format!("{value}\n")
            );
            let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
            assert_eq!(syscall(&mut c, &mut ct, &cm, 157, [3, 0, 0, 0, 0, 0]), 1);
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 117, [1000, 1000, 1000, 0, 0, 0]),
                0
            );
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 157, [3, 0, 0, 0, 0, 0]),
                after,
                "suid_dumpable {value}"
            );
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 157, [4, 2, 0, 0, 0, 0]),
                e(Errno::EINVAL)
            );
            assert_eq!(syscall(&mut c, &mut ct, &cm, 157, [4, 1, 0, 0, 0, 0]), 0);
            assert_eq!(syscall(&mut c, &mut ct, &cm, 157, [3, 0, 0, 0, 0, 0]), 1);
        }
        // Only root opens it to write.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, name, b"0"),
            e(Errno::EACCES)
        );
    }

    /// `vm.mmap_min_addr`, as `security/min_addr.c` has it: 65536 at first,
    /// any `unsigned long`, written only with `CAP_SYS_RAWIO` (`EPERM`
    /// before anything else); a hint below it goes to it, and a fixed
    /// mapping below it needs `CAP_SYS_RAWIO`.
    #[test]
    fn mmap_min_addr_bounds_hints_and_fixed_mappings() {
        let (mut k, mut t, m) = setup();
        let m = m.with_min_addr(k.mmap_min_addr());
        let name = "../vm/mmap_min_addr";
        let read =
            |k: &mut Kernel, t: &mut Thread| read_proc(k, t, &m, "/proc/sys/vm/mmap_min_addr");
        let map = |k: &mut Kernel, t: &mut Thread, at: u64, flags: u64| {
            syscall(k, t, &m, 9, [at, 4096, 3, flags, u64::MAX, 0])
        };
        let (hinted, fixed) = (0x22, 0x10_0022);
        assert_eq!(read(&mut k, &mut t), "65536\n");
        assert_eq!(map(&mut k, &mut t, 0x3000, hinted), 0x10000);
        for bad in [&b"-1"[..], b"x"] {
            assert_eq!(
                write_kernel(&mut k, &mut t, &m, name, bad),
                e(Errno::EINVAL)
            );
        }
        // Root without CAP_SYS_RAWIO: refused, also for nothing written.
        let root = t.state.credentials.clone();
        let mut bare = root.clone();
        bare.effective &= !crate::credentials::CAP_SYS_RAWIO;
        t.state.credentials = bare;
        let eperm = e(Errno::EPERM);
        assert_eq!(write_kernel(&mut k, &mut t, &m, name, b"0"), eperm);
        assert_eq!(write_kernel(&mut k, &mut t, &m, name, b""), eperm);
        t.state.credentials = root;
        assert_eq!(write_kernel(&mut k, &mut t, &m, name, b"8192 "), 5);
        assert_eq!(read(&mut k, &mut t), "8192\n");
        // A hint below it is raised to it, one above kept.
        assert_eq!(map(&mut k, &mut t, 0x1000, hinted), 0x2000);
        assert_eq!(map(&mut k, &mut t, 0x3000, hinted), 0x3000);
        // Not page-aligned, a hint goes to the page above it.
        assert_eq!(write_kernel(&mut k, &mut t, &m, name, b"16385"), 5);
        assert_eq!(map(&mut k, &mut t, 0x4000, hinted), 0x5000);
        assert_eq!(write_kernel(&mut k, &mut t, &m, name, b"8192"), 4);
        // Without CAP_SYS_RAWIO a fixed mapping goes only from it up.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        assert_eq!(map(&mut k, &mut t, 0x1000, fixed), eperm);
        assert_eq!(map(&mut k, &mut t, 0x6000, fixed), 0x6000);
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, name, b"0"),
            e(Errno::EACCES)
        );
    }

    /// `vm.max_map_count`, as `mm/mmap.c` has it: 65530 at first, any
    /// `int` from 0. A space of more VMAs makes no new mapping (`do_mmap`)
    /// and its break does not grow (`do_brk_flags`); one of as many cuts no
    /// hole in a VMA (`vms_gather_munmap_vmas`) and splits none for a
    /// protection (`split_vma`).
    #[test]
    fn max_map_count_bounds_mappings_breaks_holes_and_splits() {
        let (mut k, mut t, m) = setup();
        let mut m = m.with_max_map_count(k.max_map_count());
        m.set_initial_break(GuestAddr(0x20_0000));
        let name = "../vm/max_map_count";
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sys/vm/max_map_count"),
            "65530\n"
        );
        for bad in [&b"-1"[..], b"x", b"2147483648"] {
            assert_eq!(
                write_kernel(&mut k, &mut t, &m, name, bad),
                e(Errno::EINVAL)
            );
        }
        let map = |k: &mut Kernel, t: &mut Thread, len: u64, prot: u64| {
            syscall(k, t, &m, 9, [0, len, prot, 0x22, u64::MAX, 0])
        };
        // Read-write and read-only, so that they do not merge.
        let at = map(&mut k, &mut t, 3 * 4096, 3);
        assert_eq!(at & 4095, 0);
        let count = m.map_count();
        let limit = format!("{count}\n");
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, name, limit.as_bytes()),
            limit.len() as u64
        );
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sys/vm/max_map_count"),
            limit
        );
        // As many as the limit: no hole, no split, but a new mapping.
        let enomem = e(Errno::ENOMEM);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 11, [at + 4096, 4096, 0, 0, 0, 0]),
            enomem
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 10, [at + 4096, 4096, 1, 0, 0, 0]),
            enomem
        );
        let second = map(&mut k, &mut t, 4096, 1);
        assert_eq!(second & 4095, 0);
        assert_eq!(m.map_count(), count + 1);
        // More than the limit: no new mapping, and the break stays.
        assert_eq!(map(&mut k, &mut t, 4096, 1), enomem);
        let brk = syscall(&mut k, &mut t, &m, 12, [0; 6]);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 12, [brk + 8192, 0, 0, 0, 0, 0]),
            brk
        );
        // A whole VMA unmapped: room again.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 11, [second, 4096, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 12, [brk + 8192, 0, 0, 0, 0, 0]),
            brk + 8192
        );
        assert_eq!(write_kernel(&mut k, &mut t, &m, name, b"65530"), 5);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 11, [at + 4096, 4096, 0, 0, 0, 0]),
            0
        );
    }

    #[test]
    fn overcommit_refuses_what_its_mode_does_not_allow() {
        let (mut k, mut t, mut m) = setup();
        m.set_initial_break(GuestAddr(0x20_0000));
        let enomem = e(Errno::ENOMEM);
        let mode = |k: &mut Kernel, t: &mut Thread, value: &[u8]| {
            assert_eq!(
                write_kernel(k, t, &m, "../vm/overcommit_memory", value),
                value.len() as u64
            );
        };
        // PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, and with
        // MAP_NORESERVE; MAP_SHARED | MAP_ANONYMOUS.
        let map = |k: &mut Kernel, t: &mut Thread, len: u64, prot: u64, flags: u64| {
            syscall(k, t, &m, 9, [0, len, prot, flags, u64::MAX, 0])
        };
        let unmap = |k: &mut Kernel, t: &mut Thread, at: u64, len: u64| {
            assert_eq!(syscall(k, t, &m, 11, [at, len, 0, 0, 0, 0]), 0);
        };
        let committed = |k: &mut Kernel, t: &mut Thread| -> u64 {
            let meminfo = read_proc(k, t, &m, "/proc/meminfo");
            let line = meminfo
                .lines()
                .find(|l| l.starts_with("Committed_AS:"))
                .unwrap();
            line.split_whitespace().nth(1).unwrap().parse().unwrap()
        };
        let (private, no_reserve, shared) = (0x22, 0x4022, 0x21);
        // 0, the machine's memory of 4 GiB and no swap: one request of
        // more is refused, whatever was charged before.
        let ram = 4 << 30;
        let over = ram + 4096;
        // The space counts once a mapping has published it.
        let page = map(&mut k, &mut t, 4096, 1, private);
        unmap(&mut k, &mut t, page, 4096);
        let base = committed(&mut k, &mut t);
        assert_eq!(base, 4);
        assert_eq!(map(&mut k, &mut t, over, 3, private), enomem);
        assert_eq!(map(&mut k, &mut t, over, 3, shared), enomem);
        let at = map(&mut k, &mut t, ram, 3, private);
        assert_eq!(at & 4095, 0);
        assert_eq!(committed(&mut k, &mut t), base + (ram >> 10));
        unmap(&mut k, &mut t, at, ram);
        assert_eq!(committed(&mut k, &mut t), base);
        // Not charged: MAP_NORESERVE, memory that is not written, or
        // shared memory that asks for no reserve.
        let at = map(&mut k, &mut t, over, 3, no_reserve);
        unmap(&mut k, &mut t, at, over);
        let at = map(&mut k, &mut t, over, 3, shared | 0x4000);
        unmap(&mut k, &mut t, at, over);
        let read_only = map(&mut k, &mut t, over, 1, private);
        assert_eq!(read_only & 4095, 0);
        // Written, it is charged.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 10, [read_only, over, 3, 0, 0, 0]),
            enomem
        );
        assert_eq!(committed(&mut k, &mut t), base);
        unmap(&mut k, &mut t, read_only, over);
        // The break that grows, and charged memory that grows.
        let brk = syscall(&mut k, &mut t, &m, 12, [0; 6]);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 12, [brk + over, 0, 0, 0, 0, 0]),
            brk
        );
        let page = map(&mut k, &mut t, 4096, 3, private);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 25, [page, 4096, over + 4096, 1, 0, 0]),
            enomem
        );
        // A segment of shared memory, unless it reserves nothing.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 29, [0, over, 0o600, 0, 0, 0]),
            enomem
        );
        let id = syscall(&mut k, &mut t, &m, 29, [0, over, 0o10600, 0, 0, 0]);
        assert!(id < 1 << 31);
        assert_eq!(syscall(&mut k, &mut t, &m, 31, [id, 0, 0, 0, 0, 0]), 0);
        // 1: anything.
        mode(&mut k, &mut t, b"1");
        let at = map(&mut k, &mut t, over, 3, private);
        assert_eq!(at & 4095, 0);
        unmap(&mut k, &mut t, at, over);
        // 2: below the commit limit, less the reserve of a 32nd of the
        // space's pages. Root keeps the administrator's.
        mode(&mut k, &mut t, b"2");
        let before = committed(&mut k, &mut t) / 4;
        let limit = 64;
        let kbytes = format!("{}", limit * 4);
        assert_eq!(
            write_kernel(
                &mut k,
                &mut t,
                &m,
                "../vm/overcommit_kbytes",
                kbytes.as_bytes()
            ),
            kbytes.len() as u64
        );
        // MAP_NORESERVE is charged too when overcommit is strict.
        assert_eq!(
            map(&mut k, &mut t, (limit - before) * 4096, 3, no_reserve),
            enomem
        );
        let most = map(&mut k, &mut t, (limit - before - 1) * 4096, 3, no_reserve);
        assert_eq!(most & 4095, 0);
        assert_eq!(committed(&mut k, &mut t) / 4, limit - 1);
        // Nothing more, not even through a fork.
        assert_eq!(map(&mut k, &mut t, 4096, 3, private), enomem);
        assert_eq!(syscall(&mut k, &mut t, &m, 57, [0; 6]), enomem);
        // A fixed mapping charges only what it adds.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 9, [most, 4096, 3, 0x32, u64::MAX, 0]),
            most
        );
        // The reserves are `vm.user_reserve_kbytes`, of which the space
        // keeps the smaller of it and a 32nd of its pages, and
        // `vm.admin_reserve_kbytes`, which only whoever lacks
        // CAP_SYS_ADMIN keeps.
        use paludarium_mmu::Overcommit;
        let room = |k: &Kernel, admin: bool| match k.processes.overcommit(&m, admin) {
            Overcommit::Never { room } => room,
            other => panic!("{other:?}"),
        };
        let total = i64::try_from(m.size_pages().1).unwrap();
        assert!(total >= 32, "{total}");
        assert_eq!(room(&k, true), 1 - (total / 32).min(32768));
        assert_eq!(room(&k, false), 1 - (total / 32).min(32768) - 2048);
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "../vm/user_reserve_kbytes", b"0"),
            1
        );
        assert_eq!(room(&k, true), 1);
        assert_eq!(room(&k, false), 1 - 2048);
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "../vm/admin_reserve_kbytes", b"4"),
            1
        );
        assert_eq!(room(&k, false), 0);
        // KiB that are not a whole page reserve nothing more.
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "../vm/user_reserve_kbytes", b"7"),
            1
        );
        assert_eq!(room(&k, true), 1 - 1);
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sys/vm/user_reserve_kbytes"),
            "7\n"
        );
        unmap(&mut k, &mut t, most, (limit - before - 1) * 4096);
        mode(&mut k, &mut t, b"0");
    }

    /// A strict overcommit refuses an exec as Linux's does. Before the point
    /// of no return, with the old image still charged: the stack's first
    /// page (`bprm_mm_init`'s `insert_vm_struct`, ENOMEM), then each page
    /// more the strings take (`get_arg_page`, E2BIG). After it, the old
    /// image let go: the rest of the new one, which ends the process by
    /// SIGSEGV.
    #[test]
    fn a_strict_overcommit_refuses_an_exec_as_linux_does() {
        let (mut k, mut t, m) = exec_setup();
        // Pages for an argument of two stack pages and its pointers.
        let args = 0x50_0000;
        assert_eq!(
            syscall(&mut k, &mut t, &m, 9, [args, 0x3000, 3, 0x32, u64::MAX, 0]),
            args
        );
        m.write(GuestAddr(args + 0x100), &[b'x'; 5000]).unwrap();
        m.write_u64(GuestAddr(args), args + 0x100).unwrap();
        for (name, value) in [("overcommit_memory", "2"), ("user_reserve_kbytes", "0")] {
            let name = format!("../vm/{name}");
            assert_eq!(write_kernel(&mut k, &mut t, &m, &name, value.as_bytes()), 1);
        }
        let room = |k: &mut Kernel, t: &mut Thread, pages: u64| {
            let kbytes = format!("{}", (k.processes.committed_pages() + pages) * 4);
            let n = kbytes.len() as u64;
            assert_eq!(
                write_kernel(k, t, &m, "../vm/overcommit_kbytes", kbytes.as_bytes()),
                n
            );
        };
        // Room for no page: the stack's first is refused.
        room(&mut k, &mut t, 1);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]),
            e(Errno::ENOMEM)
        );
        // It is refused before the arguments and the environment are read,
        // of a check too, but once the file is found.
        for [name, argv, envp, flags, error] in [
            [DATA, 8, 0, 0, 12],
            [DATA, 0, 8, 0, 12],
            [DATA, 8, 0, 0x1_0000, 12],
            [DATA, 0, 0, 0x1_0000, 12],
            [DATA + 2, 8, 0, 0, 2],
        ] {
            assert_eq!(
                syscall(
                    &mut k,
                    &mut t,
                    &m,
                    322,
                    [-100i64 as u64, name, argv, envp, flags, 0]
                ),
                e(Errno(error as i32)),
                "{name:#x} {argv} {envp} {flags:#x}"
            );
        }
        // Room for one: the second page of the strings is refused.
        room(&mut k, &mut t, 2);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 59, [DATA, args, 0, 0, 0, 0]),
            e(Errno(7))
        );
        // `AT_EXECVE_CHECK` copies the strings too, and lets one with room
        // for them through.
        let mut check = |k: &mut Kernel, args: u64| {
            syscall(
                k,
                &mut t,
                &m,
                322,
                [-100i64 as u64, DATA, args, 0, 0x1_0000, 0],
            )
        };
        assert_eq!(check(&mut k, args), e(Errno(7)));
        assert_eq!(check(&mut k, 0), 0);
        assert!(k.take_exec_memory().is_none());
        // Room for the strings and for what the old image gives back, but not
        // for the 128 KiB the stack then takes: SIGSEGV.
        let old = crate::proc::committed_pages(&[m.view()]);
        assert!(old < 32, "{old}");
        room(&mut k, &mut t, 2);
        t.cpu.gpr[reg::RAX] = 59;
        t.cpu.gpr[reg::RDI] = DATA;
        t.cpu.gpr[reg::RSI] = 0;
        t.cpu.gpr[reg::RDX] = 0;
        let rip = t.cpu.rip;
        assert_eq!(
            k.handle(&mut t, &m, ExitReason::Syscall { rip }),
            Next::Exit(ExitStatus::Signaled(crate::signal::SIGSEGV))
        );
    }

    /// Past the point of no return the old image's charge is given back
    /// only when no other process uses its space (`mmput`): not for a child
    /// that shares its parent's (`CLONE_VM`, as `vfork` does), whose exec
    /// then has room only for what the old image did not take.
    #[test]
    fn an_exec_gives_back_the_old_image_only_when_nothing_else_uses_it() {
        let run = |shared: bool| {
            let (mut k, mut t, m) = exec_setup();
            // 64 pages charged in the old image.
            let old = syscall(&mut k, &mut t, &m, 9, [0, 64 << 12, 3, 0x22, u64::MAX, 0]);
            assert_eq!(old & 4095, 0);
            for (name, value) in [("overcommit_memory", "2"), ("user_reserve_kbytes", "0")] {
                let name = format!("../vm/{name}");
                assert_eq!(write_kernel(&mut k, &mut t, &m, &name, value.as_bytes()), 1);
            }
            // The parent lives on, its space the child's.
            let mut _parent = None;
            let (mut k, mut t) = if shared {
                // CLONE_VM | SIGCHLD.
                let pid = syscall(&mut k, &mut t, &m, 56, [0x100 | 17, 0, 0, 0, 0, 0]);
                assert!(pid < 1 << 20);
                let child = k.take_child().unwrap();
                _parent = Some((k, t));
                child
            } else {
                (Box::new(k), t)
            };
            // Room for the strings' page and one more.
            let kbytes = format!("{}", (k.processes.committed_pages() + 2) * 4);
            let n = kbytes.len() as u64;
            assert_eq!(
                write_kernel(
                    &mut k,
                    &mut t,
                    &m,
                    "../vm/overcommit_kbytes",
                    kbytes.as_bytes()
                ),
                n
            );
            t.cpu.gpr[reg::RAX] = 59;
            t.cpu.gpr[reg::RDI] = DATA;
            t.cpu.gpr[reg::RSI] = 0;
            t.cpu.gpr[reg::RDX] = 0;
            let rip = t.cpu.rip;
            k.handle(&mut t, &m, ExitReason::Syscall { rip })
        };
        // Its own space: the 64 pages back make room for the new image.
        assert_ne!(
            run(false),
            Next::Exit(ExitStatus::Signaled(crate::signal::SIGSEGV))
        );
        // A shared one: they stay charged, and the stack's 128 KiB is refused.
        assert_eq!(
            run(true),
            Next::Exit(ExitStatus::Signaled(crate::signal::SIGSEGV))
        );
    }

    /// Overcommit that is not strict (0, the default, and 1) lets an exec
    /// through whatever the commit limit is, as the stack's growth.
    #[test]
    fn an_overcommit_that_is_not_strict_lets_an_exec_through() {
        for mode in [b"0", b"1"] {
            let (mut k, mut t, m) = exec_setup();
            let page = syscall(&mut k, &mut t, &m, 9, [0, 4096, 3, 0x22, u64::MAX, 0]);
            assert_eq!(page & 4095, 0);
            assert_eq!(
                write_kernel(&mut k, &mut t, &m, "../vm/overcommit_kbytes", b"4"),
                1
            );
            assert_eq!(
                write_kernel(&mut k, &mut t, &m, "../vm/overcommit_memory", mode),
                1
            );
            assert_eq!(syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
            let em = k.take_exec_memory().unwrap();
            let stack = em
                .view()
                .vma_from(paludarium_loader::STACK_TOP - 1)
                .unwrap();
            assert_eq!(stack.end - stack.start, 33 * 4096);
        }
    }

    /// With room enough, the exec goes through and its image is charged.
    #[test]
    fn a_strict_overcommit_lets_an_exec_with_room_through() {
        let (mut k, mut t, m) = exec_setup();
        let page = syscall(&mut k, &mut t, &m, 9, [0, 4096, 3, 0x22, u64::MAX, 0]);
        assert_eq!(page & 4095, 0);
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "../vm/overcommit_memory", b"2"),
            1
        );
        let kbytes = format!("{}", (k.processes.committed_pages() + 4096) * 4);
        let n = kbytes.len() as u64;
        assert_eq!(
            write_kernel(
                &mut k,
                &mut t,
                &m,
                "../vm/overcommit_kbytes",
                kbytes.as_bytes()
            ),
            n
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 59, [DATA, 0, 0, 0, 0, 0]), 0);
        let em = k.take_exec_memory().unwrap();
        // The stack: a page of strings and 128 KiB, charged.
        let stack = em
            .view()
            .vma_from(paludarium_loader::STACK_TOP - 1)
            .unwrap();
        assert_eq!(stack.end - stack.start, 33 * 4096);
        assert!(stack.flags & paludarium_mmu::vm::ACCOUNT != 0);
    }

    #[test]
    fn nr_open_and_pipe_max_size_bound_tables_limits_and_pipes() {
        let (mut k, mut t, m) = setup();
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sys/fs/nr_open"),
            "1048576\n"
        );
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sys/vm/max_map_count"),
            "65530\n"
        );
        // A hard RLIMIT_NOFILE past `nr_open` is `EPERM` (`do_prlimit`).
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "../fs/nr_open", b"64\n"),
            3
        );
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sys/fs/nr_open"),
            "64\n"
        );
        let limit = |k: &mut Kernel, t: &mut Thread, soft: u64, hard: u64| {
            m.write_u64(GuestAddr(DATA), soft).unwrap();
            m.write_u64(GuestAddr(DATA + 8), hard).unwrap();
            syscall(k, t, &m, 302, [0, 7, DATA, 0, 0, 0])
        };
        assert_eq!(limit(&mut k, &mut t, 64, 65), e(Errno::EPERM));
        assert_eq!(limit(&mut k, &mut t, 64, 64), 0);
        assert_eq!(write_kernel(&mut k, &mut t, &m, "../fs/nr_open", b"128"), 3);
        assert_eq!(limit(&mut k, &mut t, 100, 128), 0);
        // The table has room for 64 numbers; past them it grows only below
        // `nr_open`, and `dup2` reports what cannot as `EBADF`.
        assert_eq!(write_kernel(&mut k, &mut t, &m, "../fs/nr_open", b"64"), 2);
        assert_eq!(syscall(&mut k, &mut t, &m, 33, [0, 63, 0, 0, 0, 0]), 63);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 33, [0, 70, 0, 0, 0, 0]),
            e(Errno::EBADF)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [0, 0, 70, 0, 0, 0]),
            e(Errno::EMFILE)
        );
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "../fs/nr_open", b"1048576"),
            7
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 33, [0, 70, 0, 0, 0, 0]), 70);
        // Grown, the table keeps its room.
        assert_eq!(write_kernel(&mut k, &mut t, &m, "../fs/nr_open", b"64"), 2);
        assert_eq!(syscall(&mut k, &mut t, &m, 33, [0, 99, 0, 0, 0, 0]), 99);
        // A pipe of a user without CAP_SYS_RESOURCE starts at and may grow
        // to `pipe-max-size` at most; root's need not.
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "../fs/pipe-max-size", b"5000"),
            4
        );
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sys/fs/pipe-max-size"),
            "8192\n"
        );
        let pipe = |k: &mut Kernel, t: &mut Thread| {
            assert_eq!(syscall(k, t, &m, 22, [DATA + 0x100, 0, 0, 0, 0, 0]), 0);
            m.read_u64(GuestAddr(DATA + 0x100)).unwrap() & 0xffff_ffff
        };
        let root = pipe(&mut k, &mut t);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [root, 1032, 0, 0, 0, 0]),
            65536
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [root, 1031, 1 << 20, 0, 0, 0]),
            1 << 20
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        let user = pipe(&mut k, &mut t);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [user, 1032, 0, 0, 0, 0]),
            8192
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [user, 1031, 8193, 0, 0, 0]),
            e(Errno::EPERM)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [user, 1031, 100, 0, 0, 0]),
            4096
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [user, 1031, 8192, 0, 0, 0]),
            8192
        );
        // Shrinking root's past the limit is no growth.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [root, 1031, 1 << 19, 0, 0, 0]),
            1 << 19
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [root, 1031, 1 << 20, 0, 0, 0]),
            e(Errno::EPERM)
        );
    }

    #[test]
    fn a_pipe_past_the_hard_page_limit_is_enfile_and_a_fifo_s_open_enomem() {
        let (mut k, mut t, m) = setup();
        let path = DATA + 0x200;
        m.write(GuestAddr(path), b"/tmp/pages-fifo\0").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 133, [path, 0o010_666, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        k.processes.sysctls.pipe_pages.set_hard(8);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 22, [DATA + 0x100, 0, 0, 0, 0, 0]),
            e(Errno(23))
        );
        // O_RDONLY | O_NONBLOCK, so the open does not wait for a writer.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 2, [path, 0o4000, 0, 0, 0, 0]),
            e(Errno::ENOMEM)
        );
        // Within the limit, both are made.
        k.processes.sysctls.pipe_pages.set_hard(0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 22, [DATA + 0x100, 0, 0, 0, 0, 0]),
            0
        );
        assert!(syscall(&mut k, &mut t, &m, 2, [path, 0o4000, 0, 0, 0, 0]) < 1024);
    }

    #[test]
    fn an_embedder_s_open_file_ceiling_stays_whatever_nr_open_is() {
        let (k, mut t, m) = setup();
        let mut k = k.with_open_file_limit(100);
        assert_eq!(
            read_proc(&mut k, &mut t, &m, "/proc/sys/fs/nr_open"),
            "1048576\n"
        );
        assert_eq!(
            write_kernel(&mut k, &mut t, &m, "../fs/nr_open", b"2097152"),
            7
        );
        m.write_u64(GuestAddr(DATA), 100).unwrap();
        m.write_u64(GuestAddr(DATA + 8), 101).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 302, [0, 7, DATA, 0, 0, 0]),
            e(Errno::EPERM)
        );
    }

    #[test]
    fn attachments_share_memory_and_count_as_their_mappings() {
        let (mut k, mut t, m) = setup();
        let id = shmget(&mut k, &mut t, &m, 0, 3 * PAGE_SIZE - 10, 0o600);
        let a = shmat(&mut k, &mut t, &m, id, 0, 0);
        let b = shmat(&mut k, &mut t, &m, id, 0, SHM_RDONLY);
        assert!(a < 1 << 47 && b < 1 << 47 && a != b, "{a:#x} {b:#x}");
        m.write(GuestAddr(a + PAGE_SIZE), b"shared").unwrap();
        let mut seen = [0u8; 6];
        m.read(GuestAddr(b + PAGE_SIZE), &mut seen).unwrap();
        assert_eq!(&seen, b"shared");
        assert_eq!(nattch(&mut k, &mut t, &m, id), 2);
        // A read-only attachment may not become writable.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 10, [b, PAGE_SIZE, 3, 0, 0, 0]),
            e(Errno::EACCES)
        );
        // /proc/<pid>/maps names the segment's file, on 00:01, by its ID.
        let vma = m.view().vma_from(a).unwrap();
        assert_eq!(
            (vma.start, vma.end, vma.identity),
            (a, a + 3 * PAGE_SIZE, (1, id))
        );
        assert_eq!(
            vma.file.unwrap().name.unwrap(),
            b"/SYSV00000000 (deleted)".to_vec()
        );
        // mprotect splits an attachment where it changes it, as Linux splits
        // the VMA, which counts once more.
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                10,
                [a + PAGE_SIZE, PAGE_SIZE, 1, 0, 0, 0]
            ),
            0
        );
        assert_eq!(nattch(&mut k, &mut t, &m, id), 4);
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                10,
                [a + PAGE_SIZE, PAGE_SIZE, 3, 0, 0, 0]
            ),
            0
        );
        assert_eq!(nattch(&mut k, &mut t, &m, id), 4);
        assert_eq!(m.view().vma_from(a).unwrap().end, a + PAGE_SIZE);
        // Unchanged protection splits nothing.
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                10,
                [b + PAGE_SIZE, PAGE_SIZE, 1, 0, 0, 0]
            ),
            0
        );
        assert_eq!(nattch(&mut k, &mut t, &m, id), 4);
        // A fork copies them.
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(nattch(&mut k, &mut t, &m, id), 8);
        // shmdt takes every piece of the attachment.
        assert_eq!(shmdt(&mut c, &mut ct, &cm, a), 0);
        assert_eq!(nattch(&mut k, &mut t, &m, id), 5);
        assert_eq!(shmdt(&mut c, &mut ct, &cm, a), e(Errno::EINVAL));
        assert_eq!(shmdt(&mut c, &mut ct, &cm, a + 1), e(Errno::EINVAL));
        // Exiting detaches the rest.
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        drop((c, ct, cm));
        assert_eq!(nattch(&mut k, &mut t, &m, id), 4);
        // An unmapped head leaves a piece, still one attachment, that shmdt
        // from the old start finds by its offset.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 11, [b, PAGE_SIZE, 0, 0, 0, 0]),
            0
        );
        assert_eq!(nattch(&mut k, &mut t, &m, id), 4);
        assert_eq!(shmdt(&mut k, &mut t, &m, b), 0);
        assert_eq!(nattch(&mut k, &mut t, &m, id), 3);
        let mut ds = [0u8; 112];
        m.read(GuestAddr(DS), &mut ds).unwrap();
        assert_eq!(u32::from_le_bytes(ds[84..88].try_into().unwrap()), t.tid);
    }

    #[test]
    fn each_vma_opened_or_closed_stamps_the_segment_with_its_time_and_process() {
        let host = Arc::new(paludarium_host::testing::RecordingHost::new());
        let (_, mut t, m) = setup();
        let mut k = Kernel::new(host.clone());
        k.enter_thread(t.tid);
        let at = |seconds: u64| {
            host.set_clock(paludarium_host::ClockId::Realtime, seconds * 1_000_000_000)
        };
        // `shm_atime`, `shm_dtime`, `shm_lpid` and `shm_nattch`.
        let stamps = |k: &mut Kernel, t: &mut Thread, id: u64| {
            assert_eq!(syscall(k, t, &m, 31, [id, IPC_STAT, DS, 0, 0, 0]), 0);
            let mut ds = [0u8; 112];
            m.read(GuestAddr(DS), &mut ds).unwrap();
            let long = |at: usize| u64::from_le_bytes(ds[at..at + 8].try_into().unwrap());
            let lpid = u32::from_le_bytes(ds[84..88].try_into().unwrap());
            (long(56), long(64), lpid, long(88))
        };
        let id = shmget(&mut k, &mut t, &m, 0, 4 * PAGE_SIZE, 0o600);
        at(100);
        let a = shmat(&mut k, &mut t, &m, id, 0, 0);
        assert_eq!(stamps(&mut k, &mut t, id), (100, 0, 1, 1));
        // An unmap of part splits the rest off (open) and closes the part.
        at(200);
        let unmap = [a + 3 * PAGE_SIZE, PAGE_SIZE, 0, 0, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 11, unmap), 0);
        assert_eq!(stamps(&mut k, &mut t, id), (200, 200, 1, 1));
        // mlock and madvise split where they change the flags, as mprotect
        // does; advice the piece already has splits nothing.
        at(300);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 149, [a, PAGE_SIZE, 0, 0, 0, 0]),
            0
        );
        assert_eq!(stamps(&mut k, &mut t, id), (300, 200, 1, 2));
        at(400);
        let dontfork = [a + PAGE_SIZE, PAGE_SIZE, 10, 0, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 28, dontfork), 0);
        assert_eq!(stamps(&mut k, &mut t, id), (400, 200, 1, 3));
        at(450);
        assert_eq!(syscall(&mut k, &mut t, &m, 28, dontfork), 0);
        assert_eq!(stamps(&mut k, &mut t, id), (400, 200, 1, 3));
        // A fork opens the child's copies as the parent, all but the piece
        // it does not get.
        at(500);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(stamps(&mut k, &mut t, id), (500, 200, 1, 5));
        // The child's exit closes them as the child, whose thread lets go
        // of its space.
        at(600);
        c.enter_thread(ct.tid);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        let child = ct.tid;
        drop((c, ct, cm));
        k.enter_thread(t.tid);
        assert_eq!(stamps(&mut k, &mut t, id), (500, 600, child, 3));
        // A child in the same space (`CLONE_VM`, not a thread) stamps what
        // it unmaps as itself, and its exit, not the last in the space,
        // closes nothing.
        at(650);
        assert_ne!(
            syscall(&mut k, &mut t, &m, 56, [0x100 | 17, 0, 0, 0, 0, 0]),
            e(Errno::EINVAL)
        );
        let (mut v, mut vt) = k.take_child().unwrap();
        assert!(v.take_spawn_memory().is_none());
        v.enter_thread(vt.tid);
        assert_eq!(
            syscall(&mut v, &mut vt, &m, 11, [a, PAGE_SIZE, 0, 0, 0, 0]),
            0
        );
        let shared = vt.tid;
        assert_ne!(shared, child);
        at(660);
        finish(&mut v, &mut vt, &m, ExitStatus::Exited(0));
        drop((v, vt));
        k.enter_thread(t.tid);
        assert_eq!(stamps(&mut k, &mut t, id), (500, 650, shared, 2));
        // shmdt closes every piece.
        at(700);
        assert_eq!(shmdt(&mut k, &mut t, &m, a), 0);
        assert_eq!(stamps(&mut k, &mut t, id), (500, 700, 1, 0));
    }

    #[test]
    fn addresses_follow_shm_rnd_and_shm_remap() {
        let (mut k, mut t, m) = setup();
        let id = shmget(&mut k, &mut t, &m, 0, PAGE_SIZE, 0o600);
        let at = 0x7000_0000;
        assert_eq!(shmat(&mut k, &mut t, &m, id, at + 1, 0), e(Errno::EINVAL));
        assert_eq!(
            shmat(&mut k, &mut t, &m, id, 0, SHM_REMAP),
            e(Errno::EINVAL)
        );
        assert_eq!(
            shmat(&mut k, &mut t, &m, id, 1, SHM_RND | SHM_REMAP),
            e(Errno::EINVAL)
        );
        assert_eq!(shmat(&mut k, &mut t, &m, id, at + 1, SHM_RND), at);
        // Without SHM_REMAP the range must be free; with it, it is replaced.
        assert_eq!(shmat(&mut k, &mut t, &m, id, at, 0), e(Errno::EINVAL));
        assert_eq!(shmat(&mut k, &mut t, &m, id, DATA, 0), e(Errno::EINVAL));
        assert_eq!(shmat(&mut k, &mut t, &m, id, at, SHM_REMAP), at);
        assert_eq!(nattch(&mut k, &mut t, &m, id), 1);
        assert_eq!(shmat(&mut k, &mut t, &m, id + 1, 0, 0), e(Errno::EINVAL));
        assert_eq!(shmat(&mut k, &mut t, &m, u64::MAX, 0, 0), e(Errno::EINVAL));
        assert_eq!(shmdt(&mut k, &mut t, &m, at), 0);
        assert_eq!(nattch(&mut k, &mut t, &m, id), 0);
    }

    #[test]
    fn shm_remap_replaces_a_mapping_whatever_other_threads_map() {
        let (mut k, mut t, m) = setup();
        let id = shmget(&mut k, &mut t, &m, 0, PAGE_SIZE, 0o600);
        let at = first_free_page(&mut k, &mut t, &m);
        let failed = replaced_while_another_thread_maps(&mut k, &mut t, &m, at, |k, t, m| {
            shmat(k, t, m, id, at, SHM_REMAP)
        });
        assert_eq!(failed, None);
    }

    #[test]
    fn another_thread_sees_the_segment_whenever_shm_remap_replaces_it() {
        let (mut k, mut t, m) = setup();
        let id = shmget(&mut k, &mut t, &m, 0, PAGE_SIZE, 0o600);
        let at = shmat(&mut k, &mut t, &m, id, 0, 0);
        m.write(GuestAddr(at), &[0x5a]).unwrap();
        let stop = std::sync::atomic::AtomicBool::new(false);
        let reads = std::sync::atomic::AtomicU64::new(0);
        let seen = std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let mut seen = std::collections::BTreeSet::new();
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let mut byte = [0];
                    seen.insert(m.read(GuestAddr(at), &mut byte).ok().map(|()| byte[0]));
                    reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                seen
            });
            // Replaced while the reader reads, until it has read the page
            // 3,000,000 times.
            while reads.load(std::sync::atomic::Ordering::Relaxed) < 3_000_000 {
                assert_eq!(shmat(&mut k, &mut t, &m, id, at, SHM_REMAP), at);
            }
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
            reader.join().unwrap()
        });
        // Linux replaces the mapping with the segment under its mmap_lock:
        // the page is never unmapped, nor zero, in between.
        assert_eq!(seen, [Some(0x5a)].into());
    }

    #[test]
    fn removal_waits_for_the_last_detach() {
        let (mut k, mut t, m) = setup();
        let id = shmget(&mut k, &mut t, &m, 7, 64, IPC_CREAT | 0o640);
        let at = shmat(&mut k, &mut t, &m, id, 0, 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [id, IPC_RMID, 0, 0, 0, 0]),
            0
        );
        // Marked, it is found by its ID but not by its key.
        assert_eq!(stat(&mut k, &mut t, &m, id), Ok((0, 0o1640, 64, 1)));
        assert_eq!(shmget(&mut k, &mut t, &m, 7, 64, 0), e(Errno::ENOENT));
        let again = shmat(&mut k, &mut t, &m, id, 0, 0);
        assert_eq!(nattch(&mut k, &mut t, &m, id), 2);
        assert_eq!(shmdt(&mut k, &mut t, &m, at), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 11, [again, PAGE_SIZE, 0, 0, 0, 0]),
            0
        );
        assert_eq!(stat(&mut k, &mut t, &m, id), Err(e(Errno::EINVAL)));
        assert_eq!(shmget(&mut k, &mut t, &m, 7, 64, IPC_CREAT | IPC_EXCL), 1);
    }

    #[test]
    fn each_ipc_namespace_has_its_own_segments() {
        let (mut k, mut t, m) = setup();
        let id = shmget(&mut k, &mut t, &m, 5, 64, IPC_CREAT | 0o600);
        let at = shmat(&mut k, &mut t, &m, id, 0, 0);
        // unshare(CLONE_NEWIPC): no key or ID of the first namespace is found.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [0x800_0000, 0, 0, 0, 0, 0]),
            0
        );
        assert_eq!(shmget(&mut k, &mut t, &m, 5, 64, 0), e(Errno::ENOENT));
        assert_eq!(stat(&mut k, &mut t, &m, id), Err(e(Errno::EINVAL)));
        assert_eq!(shmget(&mut k, &mut t, &m, 5, 64, IPC_CREAT | 0o600), 0);
        // The attachment stays, and still shows the memory.
        m.write(GuestAddr(at), b"kept").unwrap();
        let mut seen = [0u8; 4];
        m.read(GuestAddr(at), &mut seen).unwrap();
        assert_eq!(&seen, b"kept");
    }

    #[test]
    fn permissions_follow_ipcperms_and_the_owner() {
        let (mut k, mut t, m) = setup();
        let id = shmget(&mut k, &mut t, &m, 9, 64, IPC_CREAT | 0o604);
        // setresgid and setresuid(1000, 1000, 1000) drop every capability.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 119, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        assert_eq!(shmget(&mut k, &mut t, &m, 9, 64, 0o600), e(Errno::EACCES));
        assert_eq!(shmget(&mut k, &mut t, &m, 9, 64, 0o004), id);
        assert_eq!(shmat(&mut k, &mut t, &m, id, 0, 0), e(Errno::EACCES));
        let at = shmat(&mut k, &mut t, &m, id, 0, SHM_RDONLY);
        assert!(at < 1 << 47, "{at:#x}");
        assert!(stat(&mut k, &mut t, &m, id).is_ok());
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [id, IPC_RMID, 0, 0, 0, 0]),
            e(Errno::EPERM)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [id, IPC_SET, 1, 0, 0, 0]),
            e(Errno::EFAULT)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [id, IPC_SET, DS, 0, 0, 0]),
            e(Errno::EPERM)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 31, [id, 11, 0, 0, 0, 0]),
            e(Errno::EPERM)
        );
    }
}
mod pid_namespaces {
    use super::*;
    const NEWPID: u64 = 0x2000_0000;
    const TERM: u64 = 1 << 14;
    const USR1: u64 = 1 << 9;
    type Process = (Box<Kernel>, Thread, Arc<AddressSpace>);
    fn e(error: Errno) -> u64 {
        error.to_syscall_return()
    }
    /// A child of `k` and the number `k`'s PID namespace gives it.
    fn spawn(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> (Process, u64) {
        let number = syscall(k, t, m, 57, [0; 6]);
        assert!(number < 1 << 20, "{}", number as i64);
        let (mut child, thread) = k.take_child().unwrap();
        let memory = child.take_spawn_memory().unwrap();
        ((child, thread, memory), number)
    }
    /// What the link at `path` reads, or the error.
    fn link(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, path: &str) -> Result<Vec<u8>, u64> {
        m.write(GuestAddr(DATA), format!("{path}\0").as_bytes())
            .unwrap();
        let count = syscall(k, t, m, 89, [DATA, DATA + 512, 256, 0, 0, 0]);
        if count >= 256 {
            return Err(count);
        }
        let mut bytes = vec![0; count as usize];
        m.read(GuestAddr(DATA + 512), &mut bytes).unwrap();
        Ok(bytes)
    }
    fn pending(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> u64 {
        assert_eq!(syscall(k, t, m, 127, [DATA + 520, 8, 0, 0, 0, 0]), 0);
        m.read_u64(GuestAddr(DATA + 520)).unwrap()
    }
    fn kill(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, target: u64, number: u64) -> u64 {
        syscall(k, t, m, 62, [target, number, 0, 0, 0, 0])
    }
    /// The text of the file at `path`, or the error.
    fn text(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, path: &str) -> Result<String, u64> {
        m.write(GuestAddr(DATA), format!("{path}\0").as_bytes())
            .unwrap();
        let fd = syscall(k, t, m, 2, [DATA, 0, 0, 0, 0, 0]);
        if fd >= 1 << 20 {
            return Err(fd);
        }
        let count = syscall(k, t, m, 0, [fd, DATA + 1024, 2048, 0, 0, 0]);
        syscall(k, t, m, 3, [fd, 0, 0, 0, 0, 0]);
        let mut bytes = vec![0; count as usize];
        m.read(GuestAddr(DATA + 1024), &mut bytes).unwrap();
        Ok(String::from_utf8(bytes).unwrap())
    }
    /// The device of the file at `path` (`st_dev`).
    fn device(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, path: &str) -> u64 {
        m.write(GuestAddr(DATA), format!("{path}\0").as_bytes())
            .unwrap();
        assert_eq!(
            syscall(k, t, m, 4, [DATA, DATA + 3072, 0, 0, 0, 0]),
            0,
            "{path}"
        );
        m.read_u64(GuestAddr(DATA + 3072)).unwrap()
    }
    /// A proc file system mounted in a PID namespace shows that namespace:
    /// its processes by their numbers there, `self` as the reader's number
    /// there (none for a reader outside), and the IDs in `status` and `stat`
    /// as it numbers them; each mount has a device of its own. The kernel's
    /// own `/proc` stays the first namespace's.
    #[test]
    fn a_proc_file_system_shows_the_pid_namespace_it_was_mounted_in() {
        let ((mut k, mut t, m), (mut i, mut it, im)) = namespace();
        for dir in ["/tmp/pp", "/tmp/pq"] {
            im.write(GuestAddr(DATA), format!("{dir}\0").as_bytes())
                .unwrap();
            assert_eq!(
                syscall(&mut i, &mut it, &im, 83, [DATA, 0o755, 0, 0, 0, 0]),
                0
            );
        }
        let mount = |i: &mut Kernel, it: &mut Thread, im: &AddressSpace, dir: &str| {
            im.write(GuestAddr(DATA), b"proc\0").unwrap();
            im.write(GuestAddr(DATA + 64), format!("{dir}\0").as_bytes())
                .unwrap();
            syscall(i, it, im, 165, [DATA, DATA + 64, DATA, 0, 0, 0])
        };
        assert_eq!(mount(&mut i, &mut it, &im, "/tmp/pp"), 0);
        assert_eq!(mount(&mut i, &mut it, &im, "/tmp/pq"), 0);
        let global = it.tid;
        assert_ne!(global, 1);
        // Inside: the init is 1, its parent outside 0.
        assert_eq!(
            link(&mut i, &mut it, &im, "/tmp/pp/self"),
            Ok(b"1".to_vec())
        );
        let status = text(&mut i, &mut it, &im, "/tmp/pp/self/status").unwrap();
        for line in [
            "Tgid:\t1\n",
            "Pid:\t1\n",
            "PPid:\t0\n",
            "NStgid:\t1\n",
            "NSpid:\t1\n",
        ] {
            assert!(status.contains(line), "{line:?} in {status}");
        }
        let stat = text(&mut i, &mut it, &im, "/tmp/pp/1/stat").unwrap();
        assert!(stat.starts_with("1 ("), "{stat}");
        assert_eq!(stat.split(' ').nth(3), Some("0"), "{stat}");
        assert_eq!(
            text(&mut i, &mut it, &im, &format!("/tmp/pp/{global}/status")),
            Err(e(Errno::ENOENT))
        );
        // The kernel's own `/proc` shows the first namespace's IDs.
        assert_eq!(
            link(&mut i, &mut it, &im, "/proc/self"),
            Ok(global.to_string().into_bytes())
        );
        // Outside the namespace, the mount has no `self`; its 1 is the init.
        assert_eq!(
            link(&mut k, &mut t, &m, "/tmp/pp/self"),
            Err(e(Errno::ENOENT))
        );
        let init = text(&mut k, &mut t, &m, "/tmp/pp/1/status").unwrap();
        assert!(init.contains("Pid:\t1\n"), "{init}");
        // Each mount is a device of its own.
        let devices = [
            device(&mut i, &mut it, &im, "/proc/self/status"),
            device(&mut i, &mut it, &im, "/tmp/pp/self/status"),
            device(&mut i, &mut it, &im, "/tmp/pq/self/status"),
        ];
        assert_ne!(devices[0], devices[1]);
        assert_ne!(devices[1], devices[2]);
        assert_eq!(device(&mut i, &mut it, &im, "/tmp/pp"), devices[1]);
        // What the reader is shown names the places as it reached them.
        let getcwd = |i: &mut Kernel, it: &mut Thread, im: &AddressSpace| {
            let n = syscall(i, it, im, 79, [DATA + 2048, 256, 0, 0, 0, 0]);
            let mut bytes = vec![0; n as usize - 1];
            im.read(GuestAddr(DATA + 2048), &mut bytes).unwrap();
            bytes
        };
        im.write(GuestAddr(DATA), b"/tmp/pp/1\0").unwrap();
        assert_eq!(syscall(&mut i, &mut it, &im, 80, [DATA, 0, 0, 0, 0, 0]), 0);
        assert_eq!(getcwd(&mut i, &mut it, &im), b"/tmp/pp/1");
        assert_eq!(
            link(&mut i, &mut it, &im, "/proc/self/cwd"),
            Ok(b"/tmp/pp/1".to_vec())
        );
        im.write(GuestAddr(DATA), b"/\0").unwrap();
        assert_eq!(syscall(&mut i, &mut it, &im, 80, [DATA, 0, 0, 0, 0, 0]), 0);
        im.write(GuestAddr(DATA), b"/tmp/pp/1\0").unwrap();
        let dir = syscall(&mut i, &mut it, &im, 2, [DATA, 0o200000, 0, 0, 0, 0]);
        assert!(dir < 1 << 20);
        assert_eq!(syscall(&mut i, &mut it, &im, 81, [dir, 0, 0, 0, 0, 0]), 0);
        assert_eq!(getcwd(&mut i, &mut it, &im), b"/tmp/pp/1");
        im.write(GuestAddr(DATA), b"status\0").unwrap();
        let at = syscall(&mut i, &mut it, &im, 257, [dir, DATA, 0, 0, 0, 0]);
        assert!(at < 1 << 20);
        assert_eq!(
            link(&mut i, &mut it, &im, &format!("/proc/self/fd/{at}")),
            Ok(b"/tmp/pp/1/status".to_vec())
        );
        im.write(GuestAddr(DATA), b"/tmp/pp/self/status\0").unwrap();
        let own = syscall(&mut i, &mut it, &im, 2, [DATA, 0, 0, 0, 0, 0]);
        assert_eq!(
            link(&mut i, &mut it, &im, &format!("/proc/self/fd/{own}")),
            Ok(b"/tmp/pp/1/status".to_vec())
        );
        // An absolute path from a descriptor there is the kernel's own
        // `/proc`'s again, and a descriptor's link by the process's number
        // there leads to its file.
        let read_fd = |i: &mut Kernel, it: &mut Thread, im: &AddressSpace, fd: u64| {
            let n = syscall(i, it, im, 0, [fd, DATA + 1024, 2048, 0, 0, 0]);
            let mut bytes = vec![0; n as usize];
            im.read(GuestAddr(DATA + 1024), &mut bytes).unwrap();
            String::from_utf8(bytes).unwrap()
        };
        im.write(GuestAddr(DATA), b"/proc/self/status\0").unwrap();
        let absolute = syscall(&mut i, &mut it, &im, 257, [dir, DATA, 0, 0, 0, 0]);
        assert!(absolute < 1 << 20);
        let own_status = read_fd(&mut i, &mut it, &im, absolute);
        assert!(
            own_status.contains(&format!("Pid:\t{global}\n")),
            "{own_status}"
        );
        let by_number = text(&mut i, &mut it, &im, &format!("/tmp/pp/1/fd/{own}")).unwrap();
        assert!(by_number.contains("Pid:\t1\n"), "{by_number}");
        // A bind mount of a directory there is of that file system, rooted
        // at the name it has there.
        im.write(GuestAddr(DATA), b"/tmp/pb\0").unwrap();
        assert_eq!(
            syscall(&mut i, &mut it, &im, 83, [DATA, 0o755, 0, 0, 0, 0]),
            0
        );
        im.write(GuestAddr(DATA + 64), b"/tmp/pp/1\0").unwrap();
        assert_eq!(
            syscall(&mut i, &mut it, &im, 165, [DATA + 64, DATA, 0, 4096, 0, 0]),
            0
        );
        let mountinfo = text(&mut i, &mut it, &im, "/proc/self/mountinfo").unwrap();
        let bound = mountinfo
            .lines()
            .find(|line| line.contains(" /tmp/pb "))
            .unwrap();
        assert!(bound.contains(" /1 /tmp/pb "), "{bound}");
        assert!(!mountinfo.contains('\0'));
        assert_eq!(device(&mut i, &mut it, &im, "/tmp/pb/status"), devices[1]);
        assert_eq!(
            text(&mut i, &mut it, &im, "/tmp/pb/status").unwrap(),
            text(&mut i, &mut it, &im, "/tmp/pp/1/status").unwrap()
        );
        // procfs's type.
        im.write(GuestAddr(DATA), b"/tmp/pp\0").unwrap();
        assert_eq!(
            syscall(&mut i, &mut it, &im, 137, [DATA, DATA + 3072, 0, 0, 0, 0]),
            0
        );
        assert_eq!(im.read_u64(GuestAddr(DATA + 3072)).unwrap(), 0x9fa0);
    }
    /// The first process, after `unshare(CLONE_NEWPID)`, and the init of
    /// the new namespace, its first child.
    fn namespace() -> ((Kernel, Thread, AddressSpace), Process) {
        let (mut k, mut t, m) = setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [NEWPID, 0, 0, 0, 0, 0]), 0);
        let (init, number) = spawn(&mut k, &mut t, &m);
        assert_eq!(number, u64::from(init.1.tid));
        ((k, t, m), init)
    }
    /// A link of the caller's descriptors leads to a file in the proc file
    /// system of a PID namespace the caller has no number in.
    #[test]
    fn a_descriptor_link_changes_a_proc_file_of_a_namespace_without_the_caller() {
        let ((mut k, mut t, m), (mut i, mut it, im)) = namespace();
        let string = |m: &AddressSpace, at: u64, text: &str| {
            m.write(GuestAddr(at), format!("{text}\0").as_bytes())
                .unwrap();
        };
        string(&im, DATA, "/tmp/pp");
        let made = syscall(&mut i, &mut it, &im, 83, [DATA, 0o755, 0, 0, 0, 0]);
        assert_eq!(made, 0);
        string(&im, DATA + 64, "proc");
        let mount = [DATA + 64, DATA, DATA + 64, 0, 0, 0];
        assert_eq!(syscall(&mut i, &mut it, &im, 165, mount), 0);
        string(&m, DATA, "/tmp/pp/version");
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 0, 0, 0, 0, 0]);
        assert!(fd < 1 << 12, "{}", fd as i64);
        string(&m, DATA, &format!("/proc/self/fd/{fd}"));
        let here = (-100i64) as u64;
        // chmod, chown, fchmodat, fchownat, fchmodat2 and utimensat.
        let got = [
            (90, [DATA, 0o600, 0, 0, 0, 0]),
            (92, [DATA, 11, 12, 0, 0, 0]),
            (268, [here, DATA, 0o640, 0, 0, 0]),
            (260, [here, DATA, 13, 14, 0, 0]),
            (452, [here, DATA, 0o604, 0, 0, 0]),
            (280, [here, DATA, 0, 0, 0, 0]),
        ]
        .map(|(n, a)| syscall(&mut k, &mut t, &m, n, a) as i64);
        assert_eq!(got, [0; 6]);
        let stat = syscall(&mut k, &mut t, &m, 5, [fd, DATA + 512, 0, 0, 0, 0]);
        assert_eq!(stat, 0);
        let word = |at| m.read_u64(GuestAddr(DATA + 512 + at)).unwrap() as u32;
        assert_eq!((word(24), word(28), word(32)), (0o100_604, 13, 14));
    }
    /// A watch by the link of a descriptor that holds a file of `net` in a
    /// proc file system of another PID namespace hears of its read and close.
    #[test]
    fn a_watch_by_link_hears_of_a_net_file_of_another_namespace() {
        let ((mut k, mut t, m), (mut i, mut it, im)) = namespace();
        let string = |m: &AddressSpace, at: u64, text: &str| {
            m.write(GuestAddr(at), format!("{text}\0").as_bytes())
                .unwrap();
        };
        string(&im, DATA, "/tmp/pp");
        let made = syscall(&mut i, &mut it, &im, 83, [DATA, 0o755, 0, 0, 0, 0]);
        assert_eq!(made, 0);
        string(&im, DATA + 64, "proc");
        let mount = [DATA + 64, DATA, DATA + 64, 0, 0, 0];
        assert_eq!(syscall(&mut i, &mut it, &im, 165, mount), 0);
        let mut call = |n: u64, a: [u64; 6]| syscall(&mut k, &mut t, &m, n, a);
        string(&m, DATA, "/tmp/pp/1/net/unix");
        let fd = call(2, [DATA, 0, 0, 0, 0, 0]);
        assert!(fd < 1 << 12, "{}", fd as i64);
        string(&m, DATA, &format!("/proc/self/fd/{fd}"));
        // inotify_init1 with IN_NONBLOCK, and inotify_add_watch.
        let on = call(294, [0o4000, 0, 0, 0, 0, 0]);
        assert_eq!(call(254, [on, DATA, 0xfff, 0, 0, 0]), 1);
        assert_eq!(call(0, [fd, DATA + 256, 1, 0, 0, 0]), 1);
        assert_eq!(call(3, [fd, 0, 0, 0, 0, 0]), 0);
        let mut heard = || {
            let n = call(0, [on, DATA + 512, 16, 0, 0, 0]) as i64;
            (n == 16).then(|| m.read_u64(GuestAddr(DATA + 516)).unwrap() as u32)
        };
        assert_eq!([heard(), heard(), heard()], [Some(0x1), Some(0x10), None]);
    }
    /// A watch and a mark by the link of a descriptor that holds a file of
    /// another PID namespace's proc file system ask of that file there: the
    /// link's own number, which another task has there, is read where the link
    /// is.
    #[test]
    fn a_watch_by_link_asks_of_a_file_of_another_namespace() {
        for (hidden, own, expected) in [
            (0, "self", [-13, 0, 0, 0, 0, 0]),
            (0, "1", [-13, 0, 0, 0, 0, 0]),
            (2, "self", [-13, 0, 0, 0, 0, 0]),
            (2, "1", [-13, 0, 0, 0, 0, 0]),
        ] {
            let ((mut k, mut t, m), (mut i, mut it, im)) = namespace();
            let string = |m: &AddressSpace, at: u64, text: &str| {
                m.write(GuestAddr(at), format!("{text}\0").as_bytes())
                    .unwrap();
            };
            string(&im, DATA, "/tmp/pp");
            let made = syscall(&mut i, &mut it, &im, 83, [DATA, 0o755, 0, 0, 0, 0]);
            assert_eq!(made, 0);
            string(&im, DATA + 64, "proc");
            string(&im, DATA + 80, &format!("hidepid={hidden}"));
            let mount = [DATA + 64, DATA, DATA + 64, 0, DATA + 80, 0];
            assert_eq!(syscall(&mut i, &mut it, &im, 165, mount), 0);
            let mut call = |n: u64, a: [u64; 6]| syscall(&mut k, &mut t, &m, n, a);
            // The symbolic link `self` itself (O_PATH | O_NOFOLLOW) at the end.
            let held = [
                ("1/fdinfo", 0),
                ("1/stat", 0),
                ("uptime", 0),
                ("1/net/unix", 0),
                ("1/ns/mnt", 0),
                ("self", 0o10_400_000),
            ]
            .map(|(name, flags)| {
                string(&m, DATA, &format!("/tmp/pp/{name}"));
                let fd = call(2, [DATA, flags, 0, 0, 0, 0]);
                assert!(fd < 1 << 12, "{name}: {}", fd as i64);
                fd
            });
            // setresgid and setresuid.
            for n in [119, 117] {
                assert_eq!(call(n, [65534, 65534, 65534, 0, 0, 0]), 0);
            }
            let asked = held.map(|fd| {
                string(&m, DATA, &format!("/proc/{own}/fd/{fd}"));
                let on = call(294, [0; 6]);
                let watched = call(254, [on, DATA, 0xfff, 0, 0, 0]) as i64;
                // FAN_CLASS_NOTIF | FAN_NONBLOCK | FAN_REPORT_FID.
                let group = call(300, [0x202, 0, 0, 0, 0, 0]);
                let marked = call(301, [group, 1, 1, -100i64 as u64, DATA, 0]) as i64;
                assert_eq!(watched.min(0), marked, "{own}, hidepid={hidden}");
                assert!(watched <= 1, "{watched}");
                marked
            });
            assert_eq!(asked, expected, "{own}, hidepid={hidden}");
            // Its own `fdinfo` file and link of each, whose proc file system
            // is not that of the file they are of (IN_DONT_FOLLOW,
            // FAN_MARK_DONT_FOLLOW). The links are root's own.
            for (fd, folder, expected) in held
                .iter()
                .flat_map(|fd| [(fd, "fdinfo", (1, 0)), (fd, "fd", (-13, -13))])
            {
                string(&m, DATA, &format!("/proc/{own}/{folder}/{fd}"));
                let on = call(294, [0; 6]);
                let watched = call(254, [on, DATA, 0xfff | 0x200_0000, 0, 0, 0]) as i64;
                let group = call(300, [0x202, 0, 0, 0, 0, 0]);
                let marked = call(301, [group, 1 | 4, 1, -100i64 as u64, DATA, 0]) as i64;
                let what = format!("{own}/{folder}/{fd}, hidepid={hidden}");
                assert_eq!((watched, marked), expected, "{what}");
            }
        }
    }
    /// A watch by the link of a descriptor of a namespace's file is of the
    /// namespace that it holds, not of the one that its name leads to by now.
    #[test]
    fn a_watch_by_link_is_of_the_namespace_held() {
        const NEWNS: u64 = 0x20000;
        let (mut k, mut t, m) = setup();
        let mut call = |n: u64, a: [u64; 6]| syscall(&mut k, &mut t, &m, n, a);
        let string = |text: &str| {
            m.write(GuestAddr(DATA), format!("{text}\0").as_bytes())
                .unwrap();
        };
        string("/proc/self/ns/mnt");
        let held = call(2, [DATA, 0, 0, 0, 0, 0]);
        assert!(held < 1 << 12, "{}", held as i64);
        let link = format!("/proc/self/fd/{held}");
        for (left, watches) in [(false, [1, 1]), (true, [1, 2])] {
            if left {
                assert_eq!(call(272, [NEWNS, 0, 0, 0, 0, 0]), 0);
            }
            let on = call(294, [0; 6]);
            let made = ["/proc/self/ns/mnt", &link].map(|path| {
                string(path);
                call(254, [on, DATA, 0xfff, 0, 0, 0])
            });
            assert_eq!(made, watches, "left: {left}");
        }
    }
    /// `/proc/locks` and the `lock:`, `Pid:` and `NSpid:` lines of `fdinfo`
    /// number processes as the PID namespace of the proc file system they
    /// are read in does, whoever reads them.
    #[test]
    fn locks_and_fdinfo_have_the_numbers_of_their_proc_file_system() {
        let (mut k, mut t, m) = setup();
        let own = syscall(&mut k, &mut t, &m, 434, [1, 0, 0, 0, 0, 0]);
        assert!(own < 1 << 12, "{}", own as i64);
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [NEWPID, 0, 0, 0, 0, 0]), 0);
        let ((mut i, mut it, im), number) = spawn(&mut k, &mut t, &m);
        let string = |m: &AddressSpace, at: u64, text: &str| {
            m.write(GuestAddr(at), format!("{text}\0").as_bytes())
                .unwrap();
        };
        string(&im, DATA, "/tmp/pp");
        assert_eq!(
            syscall(&mut i, &mut it, &im, 83, [DATA, 0o755, 0, 0, 0, 0]),
            0
        );
        string(&im, DATA + 64, "proc");
        let mount = [DATA + 64, DATA, DATA + 64, 0, 0, 0];
        assert_eq!(syscall(&mut i, &mut it, &im, 165, mount), 0);
        // A flock lock of each process, on a file of its own.
        let lock = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, path: &str| {
            string(m, DATA, path);
            let fd = syscall(k, t, m, 2, [DATA, 0o102, 0o600, 0, 0, 0]);
            assert_eq!(syscall(k, t, m, 73, [fd, 2, 0, 0, 0, 0]), 0);
            fd
        };
        lock(&mut k, &mut t, &m, "/tmp/outer");
        let inner = lock(&mut i, &mut it, &im, "/tmp/inner");
        let numbers = |locks: Result<String, u64>| -> Vec<String> {
            let pid = |line: &str| line.split_whitespace().nth(4).unwrap().to_owned();
            locks.unwrap().lines().map(pid).collect()
        };
        let mut first = [
            numbers(text(&mut k, &mut t, &m, "/proc/locks")),
            numbers(text(&mut i, &mut it, &im, "/proc/locks")),
        ];
        for list in &mut first {
            list.sort();
            assert_eq!(*list, ["1".to_owned(), number.to_string()]);
        }
        assert_eq!(numbers(text(&mut k, &mut t, &m, "/tmp/pp/locks")), ["1"]);
        assert_eq!(numbers(text(&mut i, &mut it, &im, "/tmp/pp/locks")), ["1"]);
        // The lock in fdinfo.
        let info = |i: &mut Kernel, it: &mut Thread, proc: &str, fd: u64| {
            text(i, it, &im, &format!("{proc}/self/fdinfo/{fd}")).unwrap()
        };
        let through = info(&mut i, &mut it, "/proc", inner);
        assert!(
            through.contains(&format!("FLOCK  ADVISORY  WRITE {number} ")),
            "{through}"
        );
        let through = info(&mut i, &mut it, "/tmp/pp", inner);
        assert!(through.contains("FLOCK  ADVISORY  WRITE 1 "), "{through}");
        // A pidfd of the reader, and one of a process outside.
        let inside = syscall(&mut i, &mut it, &im, 39, [0; 6]);
        assert_eq!(inside, 1);
        let inside = syscall(&mut i, &mut it, &im, 434, [1, 0, 0, 0, 0, 0]);
        for (proc, fd, lines) in [
            (
                "/proc",
                inside,
                format!("Pid:\t{number}\nNSpid:\t{number}\t1\n"),
            ),
            ("/tmp/pp", inside, "Pid:\t1\nNSpid:\t1\n".to_owned()),
            ("/proc", own, "Pid:\t1\nNSpid:\t1\n".to_owned()),
            ("/tmp/pp", own, "Pid:\t0\nNSpid:\t0\n".to_owned()),
        ] {
            let shown = info(&mut i, &mut it, proc, fd);
            assert!(shown.ends_with(&lines), "{proc}: {lines:?} in {shown}");
        }
    }
    /// `PIDFD_GET_INFO`'s IDs of a task in `fd`, as the caller numbers them
    /// (ID, process, parent), or the error.
    fn pidfd_ids(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        fd: u64,
    ) -> Result<[u32; 3], u64> {
        const GET_INFO: u64 = 3 << 30 | 80 << 16 | 0xff << 8 | 11;
        m.write(GuestAddr(DATA), &[0; 80]).unwrap();
        let result = syscall(k, t, m, 16, [fd, GET_INFO, DATA, 0, 0, 0]);
        if result != 0 {
            return Err(result);
        }
        let mut info = [0; 80];
        m.read(GuestAddr(DATA), &mut info).unwrap();
        let word = |at: usize| u32::from_le_bytes(info[at..at + 4].try_into().unwrap());
        Ok([word(16), word(20), word(24)])
    }
    #[test]
    fn a_fanotify_event_keeps_its_task_s_number_after_the_task_is_reaped() {
        let (_outside, (mut i, mut it, im)) = namespace();
        let path = DATA + 384;
        im.write(GuestAddr(path), b"/tmp/fan-pidns\0").unwrap();
        let file = syscall(&mut i, &mut it, &im, 2, [path, 0o101, 0o644, 0, 0, 0]);
        assert_eq!(syscall(&mut i, &mut it, &im, 3, [file, 0, 0, 0, 0, 0]), 0);
        // FAN_NONBLOCK | FAN_REPORT_FID, marked for FAN_OPEN, in the init.
        let fan = syscall(&mut i, &mut it, &im, 300, [0x202, 0, 0, 0, 0, 0]);
        let mark = [fan, 1, 0x20, -100i64 as u64, path, 0];
        assert_eq!(syscall(&mut i, &mut it, &im, 301, mark), 0);
        let ((mut c, mut ct, cm), number) = spawn(&mut i, &mut it, &im);
        assert_eq!(number, 2);
        assert!(syscall(&mut c, &mut ct, &cm, 2, [path, 0, 0, 0, 0, 0]) < 1 << 12);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(
            syscall(&mut i, &mut it, &im, 61, [number, 0, 0, 0, 0, 0]),
            number
        );
        // Read once the child is reaped, the event still gives its number.
        let n = syscall(&mut i, &mut it, &im, 0, [fan, DATA + 512, 1024, 0, 0, 0]);
        assert!(n > 0 && n < 1 << 12);
        let mut pid = [0; 4];
        im.read(GuestAddr(DATA + 512 + 20), &mut pid).unwrap();
        assert_eq!(i32::from_le_bytes(pid), 2);
    }
    /// Mounts a proc file system at `/tmp/kept` for the calling process.
    fn mount_proc(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) {
        m.write(GuestAddr(DATA), b"/tmp/kept\0").unwrap();
        assert_eq!(syscall(k, t, m, 83, [DATA, 0o755, 0, 0, 0, 0]), 0);
        m.write(GuestAddr(DATA + 64), b"proc\0").unwrap();
        let a = [DATA + 64, DATA, DATA + 64, 0, 0, 0];
        assert_eq!(syscall(k, t, m, 165, a), 0);
    }
    /// The int `request` of terminal `fd` gives.
    fn terminal_int(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        fd: u64,
        request: u64,
    ) -> i32 {
        m.write_u64(GuestAddr(DATA), 0x5555_5555).unwrap();
        assert_eq!(syscall(k, t, m, 16, [fd, request, DATA, 0, 0, 0]), 0);
        m.read_u64(GuestAddr(DATA)).unwrap() as i32
    }
    /// A terminal's foreground group keeps its number once the group is
    /// gone, for `TIOCGPGRP` and `/proc/<pid>/stat`, as Linux's `ctrl.pgrp`
    /// keeps its `struct pid`.
    #[test]
    fn a_terminal_keeps_its_foreground_group_s_number_after_it_is_gone() {
        const TIOCSCTTY: u64 = 0x540e;
        const TIOCGPGRP: u64 = 0x540f;
        const TIOCSPGRP: u64 = 0x5410;
        const TIOCGSID: u64 = 0x5429;
        const TIOCGPTPEER: u64 = 0x5441;
        const RDWR_NOCTTY: u64 = 0o402;
        let (_outside, (mut i, mut it, im)) = namespace();
        mount_proc(&mut i, &mut it, &im);
        assert_eq!(syscall(&mut i, &mut it, &im, 112, [0; 6]), 1);
        im.write(GuestAddr(DATA), b"/dev/ptmx\0").unwrap();
        let master = syscall(&mut i, &mut it, &im, 2, [DATA, RDWR_NOCTTY, 0, 0, 0, 0]);
        // TIOCSPTLCK.
        im.write_u64(GuestAddr(DATA), 0).unwrap();
        let unlock = [master, 0x4004_5431, DATA, 0, 0, 0];
        assert_eq!(syscall(&mut i, &mut it, &im, 16, unlock), 0);
        let peer = [master, TIOCGPTPEER, RDWR_NOCTTY, 0, 0, 0];
        let slave = syscall(&mut i, &mut it, &im, 16, peer);
        assert!(slave < 1 << 12, "{}", slave as i64);
        let control = [slave, TIOCSCTTY, 0, 0, 0, 0];
        assert_eq!(syscall(&mut i, &mut it, &im, 16, control), 0);
        let ((mut c, mut ct, cm), number) = spawn(&mut i, &mut it, &im);
        assert_eq!(number, 2);
        assert_eq!(syscall(&mut i, &mut it, &im, 109, [2, 0, 0, 0, 0, 0]), 0);
        im.write_u64(GuestAddr(DATA), 2).unwrap();
        let foreground = [slave, TIOCSPGRP, DATA, 0, 0, 0];
        assert_eq!(syscall(&mut i, &mut it, &im, 16, foreground), 0);
        for gone in [false, true] {
            if gone {
                finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
                let wait = [number, 0, 0, 0, 0, 0];
                assert_eq!(syscall(&mut i, &mut it, &im, 61, wait), number);
            }
            let stat = text(&mut i, &mut it, &im, "/tmp/kept/1/stat").unwrap();
            let shown = (
                terminal_int(&mut i, &mut it, &im, slave, TIOCGPGRP),
                terminal_int(&mut i, &mut it, &im, master, TIOCGPGRP),
                terminal_int(&mut i, &mut it, &im, slave, TIOCGSID),
                stat.rsplit(") ").next().unwrap().split(' ').nth(5),
            );
            assert_eq!(shown, (2, 2, 1, Some("2")), "gone {gone}");
        }
    }
    /// A robust futex names its owner by the number the owner's PID
    /// namespace gives it, by which its end finds it (`task_pid_vnr`).
    #[test]
    fn a_robust_futex_is_found_by_its_owner_s_number() {
        let (_outside, (mut i, mut it, im)) = namespace();
        let number = syscall(&mut i, &mut it, &im, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut other, mut ot) = i.take_child().unwrap();
        assert_eq!(syscall(&mut other, &mut ot, &im, 186, [0; 6]), number);
        // The head: its one entry, where the futex is from it, none pending.
        for (at, word) in [(0, DATA + 64), (8, 16), (16, 0), (64, DATA), (80, number)] {
            im.write_u64(GuestAddr(DATA + at), word).unwrap();
        }
        let robust = [DATA, 24, 0, 0, 0, 0];
        assert_eq!(syscall(&mut other, &mut ot, &im, 273, robust), 0);
        syscall(&mut other, &mut ot, &im, 60, [0; 6]);
        other.finish_thread(&mut ot, &im);
        // FUTEX_OWNER_DIED.
        assert_eq!(im.read_u64(GuestAddr(DATA + 80)).unwrap(), 0x4000_0000);
    }
    /// A `SIGEV_THREAD_ID` timer takes its thread by the caller's number for
    /// it, shows that, and shows no one once the thread has ended, as on
    /// Linux master (0a27f795030c; 7.0 shows the number it had).
    #[test]
    fn a_timer_shows_its_thread_s_number_until_the_thread_ends() {
        let (_outside, (mut i, mut it, im)) = namespace();
        mount_proc(&mut i, &mut it, &im);
        // CLONE_VM | CLONE_SIGHAND | CLONE_THREAD, and the two that store
        // its number.
        let clone = [0x110_0000 | 0x10900, 0, DATA + 512, DATA + 520, 0, 0];
        let number = syscall(&mut i, &mut it, &im, 56, clone);
        assert_eq!(number, 2);
        assert_eq!(im.read_u64(GuestAddr(DATA + 512)).unwrap() as u32, 2);
        assert_eq!(im.read_u64(GuestAddr(DATA + 520)).unwrap() as u32, 2);
        let (mut other, mut ot) = i.take_child().unwrap();
        // SIGEV_THREAD_ID with SIGUSR1, to the thread.
        for (at, word) in [0, 4 << 32 | 10, number].into_iter().enumerate() {
            im.write_u64(GuestAddr(DATA + 8 * at as u64), word).unwrap();
        }
        let create = [1, DATA, DATA + 128, 0, 0, 0];
        assert_eq!(syscall(&mut i, &mut it, &im, 222, create), 0);
        for gone in [false, true] {
            if gone {
                syscall(&mut other, &mut ot, &im, 60, [0; 6]);
                other.finish_thread(&mut ot, &im);
            }
            let timers = text(&mut i, &mut it, &im, "/tmp/kept/1/timers").unwrap();
            let notify = ["notify: signal/tid.2\n", "notify: none/pid.0\n"][usize::from(gone)];
            assert!(timers.contains(notify), "{gone} {timers}");
        }
    }
    /// A `SIGEV_THREAD_ID` timer whose thread has ended signals no later
    /// thread of that ID, and one on that thread's CPU clock is not on the
    /// later one's (ESRCH), as Linux keeps the `struct pid` itself.
    #[test]
    fn a_timer_of_an_ended_thread_does_not_signal_the_next_to_have_its_id() {
        let (mut k, mut t, m) = setup();
        let clone = [0x10900, 0, 0, 0, 0, 0];
        let tid = syscall(&mut k, &mut t, &m, 56, clone);
        let (mut first, mut ft) = k.take_child().unwrap();
        // SIGEV_THREAD_ID with SIGUSR1, in 1 ns, to that ID.
        let timer = |k: &mut Kernel, t: &mut Thread| {
            for (at, word) in [(0, 0), (8, 4 << 32 | 10), (16, tid)] {
                m.write_u64(GuestAddr(DATA + at), word).unwrap();
            }
            let create = [1, DATA, DATA + 64, 0, 0, 0];
            assert_eq!(syscall(k, t, &m, 222, create), 0);
            let id = m.read_u64(GuestAddr(DATA + 64)).unwrap() as u32;
            for (at, word) in [0, 0, 0, 1].into_iter().enumerate() {
                m.write_u64(GuestAddr(DATA + 8 * at as u64), word).unwrap();
            }
            let set = [u64::from(id), 0, DATA, 0, 0, 0];
            assert_eq!(syscall(k, t, &m, 223, set), 0);
        };
        timer(&mut k, &mut t);
        // One on that thread's CPU clock, and what setting it gives.
        let clock = u64::from(!(tid as u32) << 3 | 6);
        let on_clock = |k: &mut Kernel, t: &mut Thread| {
            let create = [clock, 0, DATA + 72, 0, 0, 0];
            assert_eq!(syscall(k, t, &m, 222, create), 0);
            m.read_u64(GuestAddr(DATA + 72)).unwrap() as u32
        };
        let set = |k: &mut Kernel, t: &mut Thread, id: u32| {
            for (at, word) in [0, 0, 1 << 20, 0].into_iter().enumerate() {
                m.write_u64(GuestAddr(DATA + 8 * at as u64), word).unwrap();
            }
            syscall(k, t, &m, 223, [u64::from(id), 0, DATA, 0, 0, 0])
        };
        let old = on_clock(&mut k, &mut t);
        assert_eq!(set(&mut k, &mut t, old), 0);
        syscall(&mut first, &mut ft, &m, 60, [0; 6]);
        first.finish_thread(&mut ft, &m);
        // Another thread takes the ID (clone3's set_tid).
        let mut args = [0u64; 11];
        (args[0], args[8], args[9]) = (0x10900, DATA + 128, 1);
        let bytes: Vec<u8> = args.iter().flat_map(|w| w.to_le_bytes()).collect();
        m.write(GuestAddr(DATA), &bytes).unwrap();
        m.write_u64(GuestAddr(DATA + 128), tid).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 435, [DATA, 88, 0, 0, 0, 0]),
            tid
        );
        let (mut next, mut nt) = k.take_child().unwrap();
        nt.state.signal_mask = 1 << 9;
        let pending = |k: &mut Kernel, nt: &mut Thread| {
            assert_eq!(syscall(k, nt, &m, 127, [DATA, 8, 0, 0, 0, 0]), 0);
            m.read_u64(GuestAddr(DATA)).unwrap()
        };
        k.group.expire_timer(&mut t.state, u64::MAX / 2);
        assert_eq!(pending(&mut next, &mut nt), 0);
        assert_eq!(set(&mut k, &mut t, old), e(Errno(3)));
        let new = on_clock(&mut k, &mut t);
        assert_eq!(set(&mut k, &mut t, new), 0);
        // One made for this thread reaches it.
        timer(&mut k, &mut t);
        k.group.expire_timer(&mut t.state, u64::MAX / 2);
        assert_eq!(pending(&mut next, &mut nt), 1 << 9);
    }
    /// A message queue keeps the registration of a process that shared its
    /// descriptors, and so closed none as it ended, with the number it had.
    #[test]
    fn a_queue_keeps_the_registration_of_a_process_that_shared_its_descriptors() {
        let (_outside, (mut i, mut it, im)) = namespace();
        im.write(GuestAddr(DATA), b"kept\0").unwrap();
        // O_RDWR | O_CREAT | O_NONBLOCK.
        let open = [DATA, 0o4102, 0o600, 0, 0, 0];
        let queue = syscall(&mut i, &mut it, &im, 240, open);
        assert!(queue < 1 << 12, "{}", queue as i64);
        let line = |k: &mut Kernel, t: &mut Thread| {
            syscall(k, t, &im, 8, [queue, 0, 0, 0, 0, 0]);
            let n = syscall(k, t, &im, 0, [queue, DATA + 1024, 256, 0, 0, 0]);
            let mut bytes = vec![0; n as usize];
            im.read(GuestAddr(DATA + 1024), &mut bytes).unwrap();
            let line = String::from_utf8(bytes).unwrap();
            line.split("NOTIFY_PID:").nth(1).unwrap().trim().to_owned()
        };
        // SIGEV_SIGNAL with SIGUSR1.
        im.write_u64(GuestAddr(DATA + 256), 0).unwrap();
        im.write_u64(GuestAddr(DATA + 264), 10).unwrap();
        let register = [queue, DATA + 256, 0, 0, 0, 0];
        for (flags, kept) in [(0x400 | 17, true), (17, false)] {
            // CLONE_FILES or not.
            let number = syscall(&mut i, &mut it, &im, 56, [flags, 0, 0, 0, 0, 0]);
            let (mut c, mut ct) = i.take_child().unwrap();
            let cm = c.take_spawn_memory().unwrap();
            cm.write_u64(GuestAddr(DATA + 256), 0).unwrap();
            cm.write_u64(GuestAddr(DATA + 264), 10).unwrap();
            assert_eq!(syscall(&mut c, &mut ct, &cm, 244, register), 0);
            finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
            let wait = [number, 0, 0, 0, 0, 0];
            assert_eq!(syscall(&mut i, &mut it, &im, 61, wait), number);
            if !kept {
                assert_eq!(line(&mut i, &mut it), "0");
                continue;
            }
            assert_eq!(line(&mut i, &mut it), number.to_string());
            let again = syscall(&mut i, &mut it, &im, 244, register);
            assert_eq!(again, e(Errno(16)));
            // Not the caller's to drop; a message drops it.
            let none = [queue, 0, 0, 0, 0, 0];
            assert_eq!(syscall(&mut i, &mut it, &im, 244, none), 0);
            assert_eq!(line(&mut i, &mut it), number.to_string());
            let send = [queue, DATA, 1, 0, 0, 0];
            assert_eq!(syscall(&mut i, &mut it, &im, 242, send), 0);
            assert_eq!(line(&mut i, &mut it), "0");
            let take = [queue, DATA + 1024, 8192, 0, 0, 0];
            assert_eq!(syscall(&mut i, &mut it, &im, 243, take), 1);
        }
    }
    /// A registration left by a process that shared its descriptors goes
    /// with the queue, and its netlink socket hears `NOTIFY_REMOVED`, as on
    /// Linux master (eb85469f0dd6).
    #[test]
    fn a_queue_s_end_drops_the_registration_left_on_it() {
        let (k, mut t, m) = setup();
        // A netlink socket needs a network.
        let mut k = k.with_network(crate::NetworkPolicy::new());
        m.write(GuestAddr(DATA), b"left\0").unwrap();
        let open = [DATA, 0o4102, 0o600, 0, 0, 0];
        let queue = syscall(&mut k, &mut t, &m, 240, open);
        let socket = syscall(&mut k, &mut t, &m, 41, [16, 3, 0, 0, 0, 0]);
        assert!(queue < 1 << 12 && socket < 1 << 12);
        // CLONE_FILES.
        syscall(&mut k, &mut t, &m, 56, [0x400 | 17, 0, 0, 0, 0, 0]);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        // SIGEV_THREAD, its cookie and the socket.
        cm.write(GuestAddr(DATA + 512), &[b'l'; 32]).unwrap();
        cm.write_u64(GuestAddr(DATA + 256), DATA + 512).unwrap();
        cm.write_u64(GuestAddr(DATA + 264), 2 << 32 | socket)
            .unwrap();
        let register = [queue, DATA + 256, 0, 0, 0, 0];
        assert_eq!(syscall(&mut c, &mut ct, &cm, 244, register), 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        // MSG_DONTWAIT.
        let receive = [socket, DATA + 512, 64, 0x40, 0, 0];
        let nothing = e(Errno::EAGAIN);
        assert_eq!(syscall(&mut k, &mut t, &m, 45, receive), nothing);
        // Unlinked, it is still open.
        assert_eq!(syscall(&mut k, &mut t, &m, 241, [DATA, 0, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 45, receive), nothing);
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [queue, 0, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 45, receive), 32);
        let mut cookie = [0; 32];
        m.read(GuestAddr(DATA + 512), &mut cookie).unwrap();
        assert_eq!((cookie[0], cookie[31]), (b'l', 2));
        assert_eq!(syscall(&mut k, &mut t, &m, 45, receive), nothing);
    }
    /// The process an `SCM_CREDENTIALS` message received on `fd` names.
    fn credentials_pid(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64) -> i32 {
        let (iov, control) = (DATA + 1152, DATA + 1280);
        m.write_u64(GuestAddr(iov), DATA + 1536).unwrap();
        m.write_u64(GuestAddr(iov + 8), 8).unwrap();
        for (at, word) in [0, 0, iov, 1, control, 64, 0].into_iter().enumerate() {
            m.write_u64(GuestAddr(DATA + 1024 + 8 * at as u64), word)
                .unwrap();
        }
        assert_eq!(syscall(k, t, m, 47, [fd, DATA + 1024, 0, 0, 0, 0]), 1);
        // SOL_SOCKET, SCM_CREDENTIALS.
        assert_eq!(m.read_u64(GuestAddr(control + 8)).unwrap(), 2 << 32 | 1);
        m.read_u64(GuestAddr(control + 16)).unwrap() as i32
    }
    /// The process `SO_PEERCRED` of `fd` names.
    fn peer_pid(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64) -> i32 {
        m.write_u64(GuestAddr(DATA + 1024), 12).unwrap();
        let a = [fd, 1, 17, DATA + 1040, DATA + 1024, 0];
        assert_eq!(syscall(k, t, m, 55, a), 0);
        m.read_u64(GuestAddr(DATA + 1040)).unwrap() as i32
    }
    /// A message's sender and a connection's peer keep the numbers they had
    /// once they are reaped, and one outside the reader's namespace is 0.
    #[test]
    fn a_socket_keeps_its_sender_s_and_peer_s_numbers_after_they_are_reaped() {
        let (mut k, mut t, m) = setup();
        // A datagram pair made outside, whose second end takes SO_PASSCRED.
        let pair = DATA + 900;
        assert_eq!(syscall(&mut k, &mut t, &m, 53, [1, 2, 0, pair, 0, 0]), 0);
        let ends = m.read_u64(GuestAddr(pair)).unwrap();
        let (near, far) = (ends & 0xffff_ffff, ends >> 32);
        m.write_u64(GuestAddr(DATA + 920), 1).unwrap();
        let on = [far, 1, 16, DATA + 920, 4, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 54, on), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [NEWPID, 0, 0, 0, 0, 0]), 0);
        let ((mut i, mut it, im), _) = spawn(&mut k, &mut t, &m);
        let byte = [near, DATA + 920, 1, 0, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 1, byte), 1);
        assert_eq!(credentials_pid(&mut i, &mut it, &im, far), 0);
        assert_eq!(peer_pid(&mut i, &mut it, &im, far), 0);
        // The init listens at an abstract name.
        let listener = syscall(&mut i, &mut it, &im, 41, [1, 1, 0, 0, 0, 0]);
        let address = DATA + 940;
        im.write(GuestAddr(address), b"\x01\0\0kept").unwrap();
        assert_eq!(
            syscall(&mut i, &mut it, &im, 49, [listener, address, 7, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut i, &mut it, &im, 50, [listener, 1, 0, 0, 0, 0]),
            0
        );
        let ((mut c, mut ct, cm), number) = spawn(&mut i, &mut it, &im);
        assert_eq!(number, 2);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 1, byte), 1);
        let client = syscall(&mut c, &mut ct, &cm, 41, [1, 1, 0, 0, 0, 0]);
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 42, [client, address, 7, 0, 0, 0]),
            0
        );
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(
            syscall(&mut i, &mut it, &im, 61, [number, 0, 0, 0, 0, 0]),
            number
        );
        let accepted = syscall(&mut i, &mut it, &im, 43, [listener, 0, 0, 0, 0, 0]);
        assert!(accepted < 1 << 12);
        let sender = credentials_pid(&mut i, &mut it, &im, far);
        let peer = peer_pid(&mut i, &mut it, &im, accepted);
        assert_eq!((sender, peer), (2, 2));
    }
    #[test]
    fn pidfd_get_info_numbers_a_task_in_the_caller_s_namespace_only() {
        let (mut k, mut t, m) = setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [NEWPID, 0, 0, 0, 0, 0]), 0);
        let me = t.tid;
        let own = syscall(&mut k, &mut t, &m, 434, [u64::from(me), 0, 0, 0, 0, 0]);
        let ((mut i, mut it, im), number) = spawn(&mut k, &mut t, &m);
        // From outside, the init by its number there, with its parent.
        let init = syscall(&mut k, &mut t, &m, 434, [number, 0, 0, 0, 0, 0]);
        let id = number as u32;
        assert_eq!(pidfd_ids(&mut k, &mut t, &m, init), Ok([id, id, me]));
        // Inside, the init is 1 with its parent outside as 0, and the pidfd
        // of the process outside that it inherited names a task its
        // namespace does not number (`EREMOTE`).
        let itself = syscall(&mut i, &mut it, &im, 434, [1, 0, 0, 0, 0, 0]);
        assert_eq!(pidfd_ids(&mut i, &mut it, &im, itself), Ok([1, 1, 0]));
        assert_eq!(pidfd_ids(&mut i, &mut it, &im, own), Err(e(Errno(66))));
    }
    #[test]
    fn unsharing_makes_the_next_child_the_init_of_a_new_namespace() {
        let (mut k, mut t, m) = setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [NEWPID, 0, 0, 0, 0, 0]), 0);
        // The caller stays where it is; its children take one with no
        // process yet, which its link leads to since Linux's a3bdc23ba8ea
        // (7.0: ENOENT).
        assert_eq!(syscall(&mut k, &mut t, &m, 39, [0; 6]), 1);
        let empty = link(&mut k, &mut t, &m, "/proc/self/ns/pid_for_children").unwrap();
        assert_ne!(
            link(&mut k, &mut t, &m, "/proc/self/ns/pid").unwrap(),
            empty
        );
        // Only one new namespace for children at a time.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [NEWPID, 0, 0, 0, 0, 0]),
            e(Errno::EINVAL)
        );
        // Nor a thread, which would be numbered in another namespace than
        // its process.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 56, [0x1_0900, 0, 0, 0, 0, 0]),
            e(Errno::EINVAL)
        );
        let ((mut i, mut it, im), number) = spawn(&mut k, &mut t, &m);
        assert_eq!(number, u64::from(it.tid));
        // Inside, the init is 1, with its parent, group and session
        // outside, as 0.
        for (call, value) in [(39, 1), (186, 1), (110, 0), (111, 0), (124, 0)] {
            assert_eq!(syscall(&mut i, &mut it, &im, call, [0; 6]), value, "{call}");
        }
        let children = link(&mut k, &mut t, &m, "/proc/self/ns/pid_for_children").unwrap();
        assert_eq!(children, empty);
        assert_eq!(
            link(&mut i, &mut it, &im, "/proc/self/ns/pid"),
            Ok(children.clone())
        );
        assert_ne!(
            link(&mut k, &mut t, &m, "/proc/self/ns/pid").unwrap(),
            children
        );
        // The next process in it is 2, also to the first process's wait.
        let ((mut c, mut ct, cm), number) = spawn(&mut i, &mut it, &im);
        assert_eq!(number, 2);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 39, [0; 6]), 2);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 110, [0; 6]), 1);
        // Inside, the numbers outside name nothing.
        assert_eq!(kill(&mut i, &mut it, &im, 2, 0), 0);
        assert_eq!(
            kill(&mut i, &mut it, &im, u64::from(ct.tid), 0),
            e(Errno(3))
        );
        assert_eq!(kill(&mut k, &mut t, &m, u64::from(ct.tid), 0), 0);
        // Its own group: setpgid names it by its number.
        assert_eq!(syscall(&mut c, &mut ct, &cm, 109, [0, 0, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 111, [0; 6]), 2);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 121, [u64::from(ct.tid), 0, 0, 0, 0, 0]),
            u64::from(ct.tid)
        );
        // A child that exits is reported by its number.
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(4));
        assert_eq!(
            syscall(&mut i, &mut it, &im, 61, [u64::MAX, DATA + 64, 0, 0, 0, 0]),
            2
        );
        assert_eq!(im.read_u64(GuestAddr(DATA + 64)).unwrap() as u32, 4 << 8);
    }
    /// A PID namespace with no init yet is opened by `pid_for_children`, and
    /// the first child of any process that enters it is its init (Linux's
    /// a3bdc23ba8ea).
    #[test]
    fn another_process_makes_the_init_of_a_namespace_it_enters() {
        let (mut k, mut t, m) = setup();
        let ((mut c, mut ct, cm), number) = spawn(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [NEWPID, 0, 0, 0, 0, 0]), 0);
        cm.write(GuestAddr(DATA), b"/proc/1/ns/pid_for_children\0")
            .unwrap();
        let fd = syscall(&mut c, &mut ct, &cm, 2, [DATA, 0, 0, 0, 0, 0]);
        assert!(fd < 1024, "{}", fd as i64);
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 308, [fd, NEWPID, 0, 0, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut c, &mut ct, &cm, 39, [0; 6]), number);
        let ((mut i, mut it, im), _) = spawn(&mut c, &mut ct, &cm);
        assert_eq!(syscall(&mut i, &mut it, &im, 39, [0; 6]), 1);
        // The maker's next child is the second.
        let ((mut n, mut nt, nm), _) = spawn(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut n, &mut nt, &nm, 39, [0; 6]), 2);
    }
    #[test]
    fn a_clone_with_a_new_namespace_starts_it() {
        let (mut k, mut t, m) = setup();
        let number = syscall(&mut k, &mut t, &m, 56, [NEWPID | 17, 0, 0, 0, 0, 0]);
        let (mut i, mut it) = k.take_child().unwrap();
        assert_eq!(number, u64::from(it.tid));
        let im = i.take_spawn_memory().unwrap();
        assert_eq!(syscall(&mut i, &mut it, &im, 39, [0; 6]), 1);
        // The parent's children still take its own.
        assert_eq!(
            link(&mut k, &mut t, &m, "/proc/self/ns/pid_for_children"),
            link(&mut k, &mut t, &m, "/proc/self/ns/pid")
        );
        // Without CAP_SYS_ADMIN, EPERM.
        let user = t.state.credentials.setresuid(1000, 1000, 1000).unwrap();
        t.state.credentials = user;
        assert_eq!(
            syscall(&mut k, &mut t, &m, 56, [NEWPID | 17, 0, 0, 0, 0, 0]),
            e(Errno::EPERM)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [NEWPID, 0, 0, 0, 0, 0]),
            e(Errno::EPERM)
        );
    }
    #[test]
    fn the_init_takes_only_the_signals_it_handles() {
        let ((mut k, mut t, m), (mut i, mut it, im)) = namespace();
        let ((mut c, mut ct, cm), _) = spawn(&mut i, &mut it, &im);
        // From inside, neither SIGTERM nor SIGKILL reaches it.
        assert_eq!(kill(&mut c, &mut ct, &cm, 1, 15), 0);
        assert_eq!(kill(&mut c, &mut ct, &cm, 1, 9), 0);
        assert_eq!(kill(&mut i, &mut it, &im, 0, 15), 0);
        assert_eq!(syscall(&mut i, &mut it, &im, 234, [1, 1, 9, 0, 0, 0]), 0);
        assert_eq!(pending(&mut i, &mut it, &im), 0);
        assert_eq!(i.checkpoint(&mut it, &im), Next::Resume);
        // A signal it blocks waits, as one it handles would.
        m.write_u64(GuestAddr(DATA + 512), USR1).unwrap();
        im.write_u64(GuestAddr(DATA + 512), USR1).unwrap();
        assert_eq!(
            syscall(&mut i, &mut it, &im, 14, [0, DATA + 512, 0, 8, 0, 0]),
            0
        );
        assert_eq!(kill(&mut c, &mut ct, &cm, 1, 10), 0);
        assert_eq!(pending(&mut i, &mut it, &im), USR1);
        // From outside, SIGTERM neither, but SIGKILL ends it.
        let init = u64::from(it.tid);
        assert_eq!(kill(&mut k, &mut t, &m, init, 15), 0);
        assert_eq!(pending(&mut i, &mut it, &im), USR1);
        assert_eq!(kill(&mut k, &mut t, &m, init, 9), 0);
        assert_eq!(
            i.checkpoint(&mut it, &im),
            Next::Exit(ExitStatus::Signaled(9))
        );
        // Another process of the namespace takes SIGTERM as any process.
        assert_eq!(kill(&mut i, &mut it, &im, 2, 0), 0);
        assert_eq!(pending(&mut c, &mut ct, &cm) & TERM, 0);
    }
    #[test]
    fn the_sender_is_shown_as_the_receiver_numbers_it() {
        let ((mut k, mut t, m), (mut i, mut it, im)) = namespace();
        let ((mut c, mut ct, cm), _) = spawn(&mut i, &mut it, &im);
        // SIGUSR1 blocked in the child, then sent from inside and outside.
        cm.write_u64(GuestAddr(DATA + 512), USR1).unwrap();
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 14, [0, DATA + 512, 0, 8, 0, 0]),
            0
        );
        let info = |c: &mut Box<Kernel>, ct: &mut Thread, cm: &AddressSpace| {
            cm.write_u64(GuestAddr(DATA + 512), USR1).unwrap();
            assert_eq!(
                syscall(c, ct, cm, 128, [DATA + 512, DATA + 600, 0, 8, 0, 0]),
                10
            );
            cm.read_u64(GuestAddr(DATA + 616)).unwrap() as u32
        };
        assert_eq!(kill(&mut i, &mut it, &im, 2, 10), 0);
        assert_eq!(info(&mut c, &mut ct, &cm), 1);
        assert_eq!(kill(&mut k, &mut t, &m, u64::from(ct.tid), 10), 0);
        assert_eq!(info(&mut c, &mut ct, &cm), 0);
    }
    /// A queued siginfo from outside the receiver's namespace loses its
    /// `si_pid`, and is forced, only where its layout names the sender: an
    /// `SI_TIMER` or `SI_SIGIO` one keeps those bytes, and its SIGKILL
    /// does not reach the init, which an `SI_QUEUE` one ends.
    #[test]
    fn a_queued_siginfo_from_outside_loses_only_a_sender_it_names() {
        let ((mut k, mut t, m), (mut i, mut it, im)) = namespace();
        let init = u64::from(it.tid);
        let queue = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, number: u64, code: i32| {
            let mut b = [0u8; 128];
            b[8..12].copy_from_slice(&code.to_le_bytes());
            b[16..20].copy_from_slice(&99u32.to_le_bytes());
            m.write(GuestAddr(DATA + 256), &b).unwrap();
            syscall(k, t, m, 129, [init, number, DATA + 256, 0, 0, 0])
        };
        // Signal 34, blocked, so the init keeps each one to be taken.
        const RT: u64 = 1 << 33;
        im.write_u64(GuestAddr(DATA + 512), RT).unwrap();
        assert_eq!(
            syscall(&mut i, &mut it, &im, 14, [0, DATA + 512, 0, 8, 0, 0]),
            0
        );
        for (code, pid) in [(-1, 0u32), (-2, 99), (-5, 99)] {
            assert_eq!(queue(&mut k, &mut t, &m, 34, code), 0, "{code}");
            im.write(GuestAddr(DATA), &[RT, 0, 0].map(u64::to_le_bytes).concat())
                .unwrap();
            assert_eq!(
                syscall(
                    &mut i,
                    &mut it,
                    &im,
                    128,
                    [DATA, DATA + 64, DATA + 8, 8, 0, 0]
                ),
                34
            );
            let mut info = [0u8; 128];
            im.read(GuestAddr(DATA + 64), &mut info).unwrap();
            assert_eq!(info[8..12], code.to_le_bytes(), "{code}");
            assert_eq!(info[16..20], pid.to_le_bytes(), "{code}");
        }
        // SIGKILL as a timer's or a poll's is not forced: the init drops it.
        for code in [-2, -5] {
            assert_eq!(queue(&mut k, &mut t, &m, 9, code), 0, "{code}");
            assert_eq!(i.checkpoint(&mut it, &im), Next::Resume, "{code}");
        }
        assert_eq!(queue(&mut k, &mut t, &m, 9, -1), 0);
        assert_eq!(
            i.checkpoint(&mut it, &im),
            Next::Exit(ExitStatus::Signaled(9))
        );
    }
    #[test]
    fn the_exit_of_the_init_ends_the_namespace() {
        let ((mut k, mut t, m), (mut i, mut it, im)) = namespace();
        let ((mut c, mut ct, cm), _) = spawn(&mut i, &mut it, &im);
        let ((mut g, mut gt, gm), number) = spawn(&mut c, &mut ct, &cm);
        assert_eq!(number, 3);
        // The child exits first: its own child goes to the init.
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(syscall(&mut g, &mut gt, &gm, 110, [0; 6]), 1);
        finish(&mut i, &mut it, &im, ExitStatus::Exited(5));
        // The rest of it gets SIGKILL, and nothing may join it.
        assert_eq!(
            g.checkpoint(&mut gt, &gm),
            Next::Exit(ExitStatus::Signaled(9))
        );
        let made = k.processes.forks();
        assert_eq!(syscall(&mut k, &mut t, &m, 57, [0; 6]), e(Errno::ENOMEM));
        assert!(k.take_child().is_none());
        assert_eq!(k.processes.forks(), made);
        // The init is not reported before the last of it is gone, which it
        // reaps itself.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::MAX, 0, 1, 0, 0, 0]),
            0
        );
        finish(&mut g, &mut gt, &gm, ExitStatus::Signaled(9));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::MAX, DATA + 64, 1, 0, 0, 0]),
            u64::from(it.tid)
        );
        assert_eq!(m.read_u64(GuestAddr(DATA + 64)).unwrap() as u32, 5 << 8);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::MAX, 0, 1, 0, 0, 0]),
            e(Errno(10))
        );
    }
    #[test]
    fn setns_enters_only_the_own_namespace_or_one_within_it() {
        let ((mut k, mut t, m), (mut i, mut it, im)) = namespace();
        let open = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, path: &str| {
            m.write(GuestAddr(DATA), format!("{path}\0").as_bytes())
                .unwrap();
            syscall(k, t, m, 2, [DATA, 0, 0, 0, 0, 0])
        };
        // From the init's namespace, the first one is outside.
        let first = open(&mut k, &mut t, &m, "/proc/self/ns/pid");
        let inner = open(&mut i, &mut it, &im, "/proc/self/ns/pid");
        assert!(first < 1024 && inner < 1024);
        let outer = open(&mut i, &mut it, &im, "/proc/1/ns/pid");
        assert_eq!(
            syscall(&mut i, &mut it, &im, 308, [outer, NEWPID, 0, 0, 0, 0]),
            e(Errno::EINVAL)
        );
        assert_eq!(
            syscall(&mut i, &mut it, &im, 308, [inner, NEWPID, 0, 0, 0, 0]),
            0
        );
        // The first process may enter the nested one for its children, and
        // back.
        let path = format!("/proc/{}/ns/pid", it.tid);
        let nested = open(&mut k, &mut t, &m, &path);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [first, NEWPID, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            link(&mut k, &mut t, &m, "/proc/self/ns/pid_for_children"),
            link(&mut k, &mut t, &m, "/proc/self/ns/pid")
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [nested, NEWPID, 0, 0, 0, 0]),
            0
        );
        // A process it forks now joins the namespace, as its number 2, with
        // its parent outside.
        let ((mut c, mut ct, cm), number) = spawn(&mut k, &mut t, &m);
        assert_eq!(number, u64::from(ct.tid));
        assert_eq!(syscall(&mut c, &mut ct, &cm, 39, [0; 6]), 2);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 110, [0; 6]), 0);
    }
}
mod set_tid {
    use super::*;
    use crate::credentials::Credentials;
    use crate::namespaces::{CLONE_NEWPID, CLONE_NEWUSER, Namespaces};
    fn root() -> Credentials {
        Credentials::default()
    }
    fn user() -> Credentials {
        Credentials {
            uid: 1000,
            euid: 1000,
            suid: 1000,
            fsuid: 1000,
            permitted: 0,
            effective: 0,
            ..Credentials::default()
        }
    }
    #[test]
    fn the_first_namespace_takes_an_id_not_in_use() {
        let (k, _t, _m) = setup();
        let processes = &k.processes;
        let first = Namespaces::default();
        let made = processes.forks();
        let next = processes.allocate().unwrap();
        // The next ID out of turn, which the next one passes over.
        assert_eq!(
            processes.allocate_in(&first.pid, &[next + 1], &root()),
            Ok(next + 1)
        );
        assert_eq!(processes.allocate().unwrap(), next + 2);
        for taken in [next + 1, next, 1] {
            assert_eq!(
                processes.allocate_in(&first.pid, &[taken], &root()),
                Err(Errno::EEXIST)
            );
        }
        assert_eq!(
            processes.allocate_in(&first.pid, &[next + 100], &root()),
            Ok(next + 100)
        );
        for number in [0, crate::namespaces::PID_MAX, u32::MAX] {
            assert_eq!(
                processes.allocate_in(&first.pid, &[number], &root()),
                Err(Errno::EINVAL)
            );
        }
        // More numbers than namespaces.
        assert_eq!(
            processes.allocate_in(&first.pid, &[next + 200, next + 201], &root()),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            processes.allocate_in(&first.pid, &[next + 200], &user()),
            Err(Errno::EPERM)
        );
        assert_eq!(processes.allocate().unwrap(), next + 3);
        // `/proc/stat` counts those that got an ID, chosen or in turn, and
        // none refused.
        assert_eq!(processes.forks(), made + 5);
    }

    #[test]
    fn a_nested_namespace_takes_its_numbers_from_the_innermost_out() {
        let (k, _t, _m) = setup();
        let processes = &k.processes;
        let space = Namespaces::default()
            .for_child(
                CLONE_NEWPID,
                false,
                &crate::credentials::Credentials::default(),
            )
            .unwrap()
            .pid;
        // Its first task must be its init, 1.
        assert_eq!(
            processes.allocate_in(&space, &[2], &root()),
            Err(Errno::EINVAL)
        );
        let init = processes.allocate_in(&space, &[1], &root()).unwrap();
        assert_eq!(space.number(init), 1);
        assert_eq!(space.init(), Some(init));
        assert_eq!(
            processes.allocate_in(&space, &[1], &root()),
            Err(Errno::EEXIST)
        );
        let five = processes.allocate_in(&space, &[5], &root()).unwrap();
        assert_eq!(space.number(five), 5);
        // The others go on from the last handed out, past those taken.
        let numbers: Vec<u32> = (0..5)
            .map(|_| space.number(processes.allocate_in(&space, &[], &root()).unwrap()))
            .collect();
        assert_eq!(numbers, [2, 3, 4, 6, 7]);
        // Both levels: the first namespace's number is the ID.
        let next = processes.allocate().unwrap();
        let both = processes
            .allocate_in(&space, &[9, next + 1], &root())
            .unwrap();
        assert_eq!((both, space.number(both)), (next + 1, 9));
        // A failure in the first namespace leaves no number in the inner.
        assert_eq!(
            processes.allocate_in(&space, &[10, next], &root()),
            Err(Errno::EEXIST)
        );
        assert_eq!(space.task(10), None);
        // Each number is checked before any is found taken.
        assert_eq!(
            processes.allocate_in(&space, &[5, 0], &root()),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            processes.allocate_in(&space, &[10, 1, 1], &root()),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn each_number_needs_the_capability_over_its_namespace() {
        let (k, _t, _m) = setup();
        let processes = &k.processes;
        let first = Namespaces::default();
        let owner = crate::namespaces::user_for(
            &first,
            &user(),
            CLONE_NEWUSER,
            crate::users::Most::UNLIMITED,
            false,
        )
        .unwrap();
        let space = first.for_child(CLONE_NEWPID, false, &owner).unwrap().pid;
        // The user who made the user namespace has every capability in it
        // but none in the first.
        let init = processes.allocate_in(&space, &[1], &user()).unwrap();
        assert_eq!(space.number(init), 1);
        assert_eq!(
            processes.allocate_in(&space, &[3, 4_000_000], &user()),
            Err(Errno::EPERM)
        );
        assert_eq!(space.task(3), None);
        // The capability is checked before a new namespace's want of an
        // init, as in Linux master (39c8806e2d88).
        let new = first
            .for_child(
                CLONE_NEWPID,
                false,
                &crate::credentials::Credentials::default(),
            )
            .unwrap()
            .pid;
        for (credentials, error) in [(user(), Errno::EPERM), (root(), Errno::EINVAL)] {
            assert_eq!(processes.allocate_in(&new, &[2], &credentials), Err(error));
        }
        // As does CAP_CHECKPOINT_RESTORE alone.
        let restorer = Credentials {
            effective: crate::credentials::CAP_CHECKPOINT_RESTORE,
            ..user()
        };
        assert_eq!(
            processes.allocate_in(&space, &[3, 4_000_000], &restorer),
            Ok(4_000_000)
        );
    }

    #[test]
    fn clone3_children_take_the_numbers_of_set_tid() {
        let (mut k, mut t, m) = setup();
        let next = k.processes.allocate().unwrap() + 1;
        // struct clone_args, then set_tid's one number.
        let mut args = [0u64; 12];
        args[4] = 17;
        args[8] = DATA + 128;
        args[9] = 1;
        let bytes: Vec<u8> = args.iter().flat_map(|w| w.to_le_bytes()).collect();
        m.write(GuestAddr(DATA), &bytes).unwrap();
        m.write(GuestAddr(DATA + 128), &next.to_le_bytes()).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 435, [DATA, 88, 0, 0, 0, 0]),
            u64::from(next)
        );
        let (_child, thread) = k.take_child().unwrap();
        assert_eq!(thread.tid, next);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 435, [DATA, 88, 0, 0, 0, 0]),
            Errno::EEXIST.to_syscall_return()
        );
        // A fork after it takes none.
        let forked = syscall(&mut k, &mut t, &m, 57, [0; 6]);
        assert_eq!(forked, u64::from(next) + 1);
    }
    /// `proc_fd_permission` lets a process change its own `fd`, not one
    /// opened for an earlier process of its number.
    #[test]
    fn an_fd_directory_is_its_processs_own_not_its_numbers() {
        let (mut k, mut t, m) = setup();
        let next = k.processes.allocate().unwrap() + 1;
        let mut args = [0u64; 12];
        args[4] = 17;
        args[8] = DATA + 128;
        args[9] = 1;
        let bytes: Vec<u8> = args.iter().flat_map(|w| w.to_le_bytes()).collect();
        let made = |k: &mut Kernel, t: &mut Thread| {
            m.write(GuestAddr(DATA), &bytes).unwrap();
            m.write(GuestAddr(DATA + 128), &next.to_le_bytes()).unwrap();
            assert_eq!(
                syscall(k, t, &m, 435, [DATA, 88, 0, 0, 0, 0]),
                u64::from(next)
            );
            k.take_child().unwrap()
        };
        let (mut child, mut thread) = made(&mut k, &mut t);
        m.write(
            GuestAddr(DATA + 256),
            format!("/proc/{next}/fd\0").as_bytes(),
        )
        .unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA + 256, 0, 0, 0, 0, 0]);
        assert!(fd < 1024, "{}", fd as i64);
        // The working directory too, which the later process takes over.
        let entered = syscall(&mut k, &mut t, &m, 81, [fd, 0, 0, 0, 0, 0]);
        assert_eq!(entered, 0);
        let memory = child.take_spawn_memory().unwrap();
        finish(&mut child, &mut thread, &memory, ExitStatus::Exited(0));
        let waited = syscall(&mut k, &mut t, &m, 61, [u64::from(next), 0, 0, 0, 0, 0]);
        assert_eq!(waited, u64::from(next));
        let (mut later, mut thread) = made(&mut k, &mut t);
        assert_eq!(
            syscall(&mut later, &mut thread, &m, 105, [65534, 0, 0, 0, 0, 0]),
            0
        );
        m.write(GuestAddr(DATA + 256), b"/proc/self/fd\0").unwrap();
        let own = syscall(&mut later, &mut thread, &m, 2, [DATA + 256, 0, 0, 0, 0, 0]);
        assert!(own < 1024, "{}", own as i64);
        let now = |fd| [fd, 0, 0, 0, 0, 0];
        assert_eq!(
            syscall(&mut later, &mut thread, &m, 280, now(fd)),
            Errno::EACCES.to_syscall_return()
        );
        assert_eq!(syscall(&mut later, &mut thread, &m, 280, now(own)), 0);
        for (name, flags) in [(&b".\0"[..], 0), (b"\0", 0x1000)] {
            m.write(GuestAddr(DATA + 256), name).unwrap();
            let named = [-100i64 as u64, DATA + 256, 0, flags, 0, 0];
            assert_eq!(
                syscall(&mut later, &mut thread, &m, 280, named),
                Errno::EACCES.to_syscall_return()
            );
        }
    }
}
mod user_namespaces {
    use super::*;
    const NEWUSER: u64 = 0x1000_0000;
    const NEWUTS: u64 = 0x400_0000;
    fn e(error: Errno) -> u64 {
        error.to_syscall_return()
    }
    fn path(m: &AddressSpace, at: u64, path: &str) {
        m.write(GuestAddr(at), format!("{path}\0").as_bytes())
            .unwrap();
    }
    /// What the file at `name` reads.
    fn read(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, name: &str) -> Vec<u8> {
        path(m, DATA, name);
        let fd = syscall(k, t, m, 2, [DATA, 0, 0, 0, 0, 0]);
        assert!(fd < 1024, "{name}: {}", fd as i64);
        let count = syscall(k, t, m, 0, [fd, DATA + 0x800, 512, 0, 0, 0]);
        assert!(count <= 512, "{name}: {}", count as i64);
        syscall(k, t, m, 3, [fd, 0, 0, 0, 0, 0]);
        let mut bytes = vec![0; count as usize];
        m.read(GuestAddr(DATA + 0x800), &mut bytes).unwrap();
        bytes
    }
    /// Writes `text` to the file at `name` in one write: its result.
    fn write(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, name: &str, text: &[u8]) -> u64 {
        path(m, DATA, name);
        let fd = syscall(k, t, m, 2, [DATA, 1, 0, 0, 0, 0]);
        if fd >= 1024 {
            return fd;
        }
        m.write(GuestAddr(DATA + 0x800), text).unwrap();
        let r = syscall(k, t, m, 1, [fd, DATA + 0x800, text.len() as u64, 0, 0, 0]);
        syscall(k, t, m, 3, [fd, 0, 0, 0, 0, 0]);
        r
    }
    /// The owner and group `stat` shows of `name`.
    fn owner(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, name: &str) -> (u32, u32) {
        path(m, DATA, name);
        assert_eq!(syscall(k, t, m, 4, [DATA, DATA + 0x400, 0, 0, 0, 0]), 0);
        let field = |at: u64| m.read_u64(GuestAddr(DATA + 0x400 + at)).unwrap() as u32;
        (field(28), field(32))
    }
    /// A user of ID 1000, with a file of its own and one of root's.
    fn user() -> (Kernel, Thread, AddressSpace) {
        let (mut k, mut t, m) = setup();
        for (name, uid) in [("/own", 1000), ("/root", 0)] {
            path(&m, DATA, name);
            let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 0o101, 0o644, 0, 0, 0]);
            assert!(fd < 1024);
            syscall(&mut k, &mut t, &m, 3, [fd, 0, 0, 0, 0, 0]);
            assert_eq!(
                syscall(&mut k, &mut t, &m, 92, [DATA, uid, uid, 0, 0, 0]),
                0
            );
        }
        assert_eq!(
            syscall(&mut k, &mut t, &m, 119, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        // Dumpable again, as a program the user started is, so that its
        // `/proc` files are its own.
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [4, 1, 0, 0, 0, 0]), 0);
        (k, t, m)
    }
    /// The files of a process that is not dumpable are root's of the user
    /// namespace its program runs in (`task_dump_owner`), for itself as for
    /// others: the first one's after `unshare`, shown as the overflow IDs,
    /// which it may not open, and its own namespace's once it runs a program
    /// there. Its directory is its own either way.
    #[test]
    fn an_undumpable_process_s_own_files_are_its_program_s_namespace_root_s() {
        let (mut k, mut t, m) = user();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [NEWUSER, 0, 0, 0, 0, 0]),
            0
        );
        for (file, text) in [
            ("setgroups", &b"deny"[..]),
            ("uid_map", b"0 1000 1\n"),
            ("gid_map", b"0 1000 1\n"),
        ] {
            let name = format!("/proc/self/{file}");
            let written = write(&mut k, &mut t, &m, &name, text);
            assert_eq!(written, text.len() as u64, "{name}");
        }
        let pid = k.process.pid;
        for (inner, root, opened) in [(false, 65534, e(Errno::EACCES)), (true, 0, 0)] {
            if inner {
                let user = t.state.credentials.user.clone();
                k.processes.executed_as(pid, (true, user), false, false);
            }
            assert_eq!(syscall(&mut k, &mut t, &m, 157, [4, 0, 0, 0, 0, 0]), 0);
            for dir in ["/proc/self".to_owned(), format!("/proc/{pid}")] {
                assert_eq!(owner(&mut k, &mut t, &m, &dir), (0, 0), "{dir}");
                for file in ["environ", "status", "mounts", "maps", "auxv"] {
                    let name = format!("{dir}/{file}");
                    assert_eq!(owner(&mut k, &mut t, &m, &name), (root, root), "{name}");
                }
                path(&m, DATA, &format!("{dir}/environ"));
                let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 0, 0, 0, 0, 0]);
                assert_eq!(if fd < 1024 { 0 } else { fd }, opened, "{dir}");
            }
        }
    }
    #[test]
    fn file_capabilities_written_in_a_namespace_name_its_own_root() {
        let (mut k, mut t, m) = user();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [NEWUSER, 0, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            write(&mut k, &mut t, &m, "/proc/self/setgroups", b"deny"),
            4
        );
        let map = b"1000 1000 1\n";
        assert_eq!(write(&mut k, &mut t, &m, "/proc/self/uid_map", map), 12);
        assert_eq!(write(&mut k, &mut t, &m, "/proc/self/gid_map", map), 12);
        let (name, value, out) = (DATA + 0x200, DATA + 0x300, DATA + 0x400);
        m.write(GuestAddr(name), b"security.capability\0").unwrap();
        let set = |k: &mut Kernel, t: &mut Thread, file: &str, revision: u32, root: u32| {
            let mut v = (revision | 1).to_le_bytes().to_vec();
            v.extend_from_slice(&[0; 16]);
            if revision == 0x0300_0000 {
                v.extend_from_slice(&root.to_le_bytes());
            }
            m.write(GuestAddr(value), &v).unwrap();
            path(&m, DATA, file);
            syscall(k, t, &m, 188, [DATA, name, value, v.len() as u64, 0, 0])
        };
        // Its CAP_SETFCAP is over the namespace only: a revision 2 value
        // names root, which the namespace does not map, and so does a root
        // it does not map; root's file is not one it may give them.
        assert_eq!(
            set(&mut k, &mut t, "/own", 0x0200_0000, 0),
            e(Errno::EINVAL)
        );
        assert_eq!(
            set(&mut k, &mut t, "/own", 0x0300_0000, 1001),
            e(Errno::EINVAL)
        );
        assert_eq!(
            set(&mut k, &mut t, "/root", 0x0300_0000, 1000),
            e(Errno::EPERM)
        );
        assert_eq!(set(&mut k, &mut t, "/own", 0x0300_0000, 1000), 0);
        path(&m, DATA, "/own");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 191, [DATA, name, out, 24, 0, 0]),
            24
        );
        let word = |at: u64| m.read_u64(GuestAddr(out + at)).unwrap() as u32;
        assert_eq!((word(0), word(20)), (0x0300_0001, 1000));
        // Its own root, which the first namespace maps to an ID other than
        // 0, reads the same there.
        let first = t.state.credentials.user.clone();
        t.state.credentials.user = crate::users::UserNs::default();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 191, [DATA, name, out, 24, 0, 0]),
            24
        );
        assert_eq!((word(0), word(20)), (0x0300_0001, 1000));
        t.state.credentials.user = first;
    }
    #[test]
    fn a_user_makes_one_and_maps_itself_as_root() {
        let (mut k, mut t, m) = user();
        let first = read(&mut k, &mut t, &m, "/proc/self/uid_map");
        assert_eq!(first, b"         0          0 4294967295\n");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [NEWUSER, 0, 0, 0, 0, 0]),
            0
        );
        // Unmapped, it is nobody, with every capability in the namespace.
        assert_eq!(syscall(&mut k, &mut t, &m, 102, [0; 6]), 65534);
        assert_eq!(syscall(&mut k, &mut t, &m, 104, [0; 6]), 65534);
        assert_eq!(owner(&mut k, &mut t, &m, "/own"), (65534, 65534));
        assert_eq!(
            t.state.credentials.effective,
            crate::credentials::ALL_CAPABILITIES
        );
        assert_eq!(read(&mut k, &mut t, &m, "/proc/self/uid_map"), b"");
        assert_eq!(read(&mut k, &mut t, &m, "/proc/self/setgroups"), b"allow\n");
        // Its own ID, alone; the group only once setgroups is denied.
        let map = "/proc/self/uid_map";
        assert_eq!(
            write(&mut k, &mut t, &m, map, b"0 1000 2\n"),
            e(Errno::EPERM)
        );
        assert_eq!(
            write(&mut k, &mut t, &m, map, b"0 1000\n"),
            e(Errno::EINVAL)
        );
        assert_eq!(write(&mut k, &mut t, &m, map, b"0 1000 1\n"), 9);
        assert_eq!(
            write(&mut k, &mut t, &m, map, b"0 1000 1\n"),
            e(Errno::EPERM)
        );
        let gids = "/proc/self/gid_map";
        assert_eq!(
            write(&mut k, &mut t, &m, gids, b"0 1000 1"),
            e(Errno::EPERM)
        );
        let setgroups = "/proc/self/setgroups";
        assert_eq!(write(&mut k, &mut t, &m, setgroups, b"deny"), 4);
        assert_eq!(
            write(&mut k, &mut t, &m, setgroups, b"allow\n"),
            e(Errno::EPERM)
        );
        assert_eq!(write(&mut k, &mut t, &m, gids, b"0 1000 1"), 8);
        assert_eq!(
            write(&mut k, &mut t, &m, setgroups, b"deny"),
            e(Errno::EPERM)
        );
        // Opening it to write needs CAP_SYS_ADMIN in the namespace.
        let caps = t.state.credentials.effective;
        t.state.credentials.effective = 0;
        assert_eq!(
            write(&mut k, &mut t, &m, setgroups, b"deny"),
            e(Errno::EACCES)
        );
        t.state.credentials.effective = caps;
        assert_eq!(
            read(&mut k, &mut t, &m, map),
            b"         0       1000          1\n"
        );
        // Now root there, its file root's and root's file nobody's.
        assert_eq!(syscall(&mut k, &mut t, &m, 102, [0; 6]), 0);
        assert_eq!(syscall(&mut k, &mut t, &m, 104, [0; 6]), 0);
        assert_eq!(owner(&mut k, &mut t, &m, "/own"), (0, 0));
        assert_eq!(owner(&mut k, &mut t, &m, "/root"), (65534, 65534));
        // IDs it does not map are EINVAL; setgroups is denied.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 105, [5, 0, 0, 0, 0, 0]),
            e(Errno::EINVAL)
        );
        path(&m, DATA, "/own");
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                92,
                [DATA, 5, u64::from(u32::MAX), 0, 0, 0]
            ),
            e(Errno::EINVAL)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 116, [0, 0, 0, 0, 0, 0]),
            e(Errno::EPERM)
        );
        // Its capabilities count for what the namespace maps and owns
        // only: not root's file, not the first UTS namespace.
        path(&m, DATA, "/root");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 90, [DATA, 0o600, 0, 0, 0, 0]),
            e(Errno::EPERM)
        );
        path(&m, DATA, "/own");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 90, [DATA, 0o600, 0, 0, 0, 0]),
            0
        );
        m.write(GuestAddr(DATA + 0x100), b"inside").unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 170, [DATA + 0x100, 6, 0, 0, 0, 0]),
            e(Errno::EPERM)
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [NEWUTS, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 170, [DATA + 0x100, 6, 0, 0, 0, 0]),
            0
        );
    }
    #[test]
    fn a_map_of_many_ids_needs_its_writers_capability_as_well_as_its_openers() {
        let (mut k, mut t, m) = user();
        t.state.credentials = crate::credentials::Credentials::default();
        // Root opens the maps of two children in new user namespaces.
        let mut fds = Vec::new();
        for _ in 0..2 {
            let pid = syscall(&mut k, &mut t, &m, 56, [NEWUSER | 17, 0, 0, 0, 0, 0]);
            assert!(pid < 1 << 20);
            k.take_child().unwrap();
            path(&m, DATA, &format!("/proc/{pid}/uid_map"));
            let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 1, 0, 0, 0, 0]);
            assert!(fd < 1024);
            fds.push(fd);
        }
        let map = b"0 1000 10";
        m.write(GuestAddr(DATA + 0x800), map).unwrap();
        let write = |k: &mut Kernel, t: &mut Thread, fd: u64| {
            syscall(k, t, &m, 1, [fd, DATA + 0x800, map.len() as u64, 0, 0, 0])
        };
        // Root, which still has CAP_SETUID, writes the first.
        assert_eq!(write(&mut k, &mut t, fds[0]), map.len() as u64);
        // As Linux's `new_idmap_permitted` asks `ns_capable` of the thread
        // that writes beside `file_ns_capable` of the opener, the second
        // fails once root has given up its capabilities.
        assert_eq!(syscall(&mut k, &mut t, &m, 105, [1000, 0, 0, 0, 0, 0]), 0);
        assert_eq!(write(&mut k, &mut t, fds[1]), e(Errno::EPERM));
    }
    /// A thread whose root `chroot` moved makes no user namespace
    /// (`create_user_ns`: `EPERM`, privileged or not), and enters one only
    /// with `CAP_SYS_CHROOT` in its own (`userns_install`, since Linux's
    /// 2f5b01184af4; 7.0 lets it).
    #[test]
    fn a_chrooted_thread_makes_no_user_namespace_and_enters_one_only_with_the_capability() {
        let (mut k, mut t, m) = user();
        let pid = syscall(&mut k, &mut t, &m, 56, [NEWUSER | 17, 0, 0, 0, 0, 0]);
        assert!(pid < 1 << 20);
        let (_c, _ct) = k.take_child().unwrap();
        path(&m, DATA, &format!("/proc/{pid}/ns/user"));
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 0, 0, 0, 0, 0]);
        assert!(fd < 1024, "{}", fd as i64);
        let owner = t.state.credentials.clone();
        t.state.credentials = crate::credentials::Credentials::default();
        path(&m, DATA, "/jail");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 83, [DATA, 0o755, 0, 0, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 161, [DATA, 0, 0, 0, 0, 0]), 0);
        let make = [NEWUSER, 0, 0, 0, 0, 0];
        let enter = [fd, NEWUSER, 0, 0, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 272, make), e(Errno::EPERM));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 56, [NEWUSER | 17, 0, 0, 0, 0, 0]),
            e(Errno::EPERM)
        );
        let root = std::mem::replace(&mut t.state.credentials, owner);
        assert_eq!(syscall(&mut k, &mut t, &m, 272, make), e(Errno::EPERM));
        assert_eq!(syscall(&mut k, &mut t, &m, 308, enter), e(Errno::EPERM));
        t.state.credentials = root;
        assert_eq!(syscall(&mut k, &mut t, &m, 308, enter), 0);
    }
    /// `setns` by a pidfd asks every capability of the caller as it is, in
    /// the user namespace that owns the namespace and in the one the caller
    /// is to be in: entering a user namespace with others gives the caller
    /// nothing to enter those with. A refusal leaves the caller as it was.
    #[test]
    fn setns_asks_the_caller_as_it_is_of_every_namespace() {
        const CHROOT: u64 = 1 << 18;
        const ADMIN: u64 = 1 << 21;
        // What root without `dropped` is given as it enters the user
        // namespace of user 1000's child, made with `made`, and `kinds`;
        // and whether root is then as it was.
        let enters = |made: u64, dropped: u64, kinds: u64| {
            let (mut k, mut t, m) = user();
            let pid = syscall(&mut k, &mut t, &m, 56, [NEWUSER | made | 17, 0, 0, 0, 0, 0]);
            assert!(pid < 1 << 20);
            let _child = k.take_child().unwrap();
            let mut root = crate::credentials::Credentials::default();
            root.effective &= !dropped;
            t.state.credentials = root.clone();
            let pidfd = syscall(&mut k, &mut t, &m, 434, [pid, 0, 0, 0, 0, 0]);
            assert!(pidfd < 1024);
            let before = k.group.namespaces(t.tid);
            let given = syscall(
                &mut k,
                &mut t,
                &m,
                308,
                [pidfd, NEWUSER | kinds, 0, 0, 0, 0],
            );
            let same = t.state.credentials == root
                && Arc::ptr_eq(&before.user, &k.group.namespaces(t.tid).user);
            (given, same)
        };
        // A namespace that the first user namespace owns: root has what it
        // takes there.
        for kind in [
            0x400_0000,
            0x800_0000,
            0x4000_0000,
            0x2000_0000,
            0x200_0000,
            0x80,
        ] {
            assert_eq!(enters(0, 0, kind), (0, false), "{kind:#x}");
        }
        // A mount namespace of the child's user namespace, which another
        // user made: root's own capabilities are asked there.
        const NEWNS: u64 = 0x2_0000;
        assert_eq!(enters(NEWNS, 0, NEWNS), (0, false));
        assert_eq!(enters(NEWNS, CHROOT, NEWNS), (e(Errno::EPERM), true));
        assert_eq!(enters(NEWNS, ADMIN, NEWNS), (e(Errno::EPERM), true));
        // The user who made the user namespace has every capability in it,
        // and none in the first one, which owns the network namespace: the
        // user namespace's step passes and the one after it refuses.
        let (mut k, mut t, m) = user();
        let pid = syscall(&mut k, &mut t, &m, 56, [NEWUSER | 17, 0, 0, 0, 0, 0]);
        assert!(pid < 1 << 20);
        let _child = k.take_child().unwrap();
        let before = t.state.credentials.clone();
        let pidfd = syscall(&mut k, &mut t, &m, 434, [pid, 0, 0, 0, 0, 0]);
        assert!(pidfd < 1024);
        let both = syscall(
            &mut k,
            &mut t,
            &m,
            308,
            [pidfd, NEWUSER | 0x4000_0000, 0, 0, 0, 0],
        );
        assert_eq!(both, e(Errno::EPERM));
        assert_eq!(t.state.credentials, before);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [pidfd, NEWUSER, 0, 0, 0, 0]),
            0
        );
    }
    #[test]
    fn another_user_namespace_sees_through_its_own() {
        let (mut k, mut t, m) = user();
        // A child makes one with a new UTS namespace, which it owns.
        let pid = syscall(
            &mut k,
            &mut t,
            &m,
            56,
            [NEWUSER | NEWUTS | 17, 0, 0, 0, 0, 0],
        );
        assert!(pid < 1 << 20);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        m.write(GuestAddr(DATA + 0x100), b"inside").unwrap();
        cm.write(GuestAddr(DATA + 0x100), b"inside").unwrap();
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 170, [DATA + 0x100, 6, 0, 0, 0, 0]),
            0
        );
        // The parent, its owner, writes the child's maps: as the parent's
        // namespace has the lower IDs.
        let map = format!("/proc/{pid}/uid_map");
        assert_eq!(write(&mut k, &mut t, &m, &map, b"0 1000 1"), 8);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 102, [0; 6]), 0);
        assert_eq!(
            read(&mut k, &mut t, &m, &map),
            b"         0       1000          1\n"
        );
        assert_eq!(
            read(&mut c, &mut ct, &cm, &map),
            b"         0       1000          1\n"
        );
        // Root of the first namespace may enter the child's, once.
        t.state.credentials = crate::credentials::Credentials::default();
        path(&m, DATA, &format!("/proc/{pid}/ns/user"));
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 0, 0, 0, 0, 0]);
        assert!(fd < 1024);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [fd, NEWUSER, 0, 0, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 102, [0; 6]), 65534);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [fd, NEWUSER, 0, 0, 0, 0]),
            e(Errno::EINVAL)
        );
    }
    #[test]
    fn a_signal_from_another_user_namespace_names_its_sender_as_the_receiver_sees_it() {
        let (mut k, mut t, m) = user();
        let parent = syscall(&mut k, &mut t, &m, 39, [0; 6]);
        let pid = syscall(&mut k, &mut t, &m, 56, [NEWUSER | 17, 0, 0, 0, 0, 0]);
        assert!(pid < 1 << 20);
        let (mut c, mut ct) = k.take_child().unwrap();
        let cm = c.take_spawn_memory().unwrap();
        // SIGUSR1, blocked on both sides, so each one is kept to be taken.
        const USR1: u64 = 1 << 9;
        for (k, t, m) in [(&mut k, &mut t, &m), (&mut c, &mut ct, &cm)] {
            m.write_u64(GuestAddr(DATA + 512), USR1).unwrap();
            assert_eq!(syscall(k, t, m, 14, [0, DATA + 512, 0, 8, 0, 0]), 0);
        }
        let queue =
            |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, to: u64, code: i32, uid: u32| {
                let mut b = [0u8; 128];
                b[8..12].copy_from_slice(&code.to_le_bytes());
                b[20..24].copy_from_slice(&uid.to_le_bytes());
                m.write(GuestAddr(DATA + 256), &b).unwrap();
                syscall(k, t, m, 129, [to, 10, DATA + 256, 0, 0, 0])
            };
        let take = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace| {
            m.write(
                GuestAddr(DATA),
                &[USR1, 0, 0].map(u64::to_le_bytes).concat(),
            )
            .unwrap();
            assert_eq!(
                syscall(k, t, m, 128, [DATA, DATA + 64, DATA + 8, 8, 0, 0]),
                10
            );
            let mut info = [0u8; 128];
            m.read(GuestAddr(DATA + 64), &mut info).unwrap();
            u32::from_le_bytes(info[20..24].try_into().unwrap())
        };
        // Before its maps, the child's own ID is the overflow ID, which
        // names nobody outside; kill names the child's own (Linux master,
        // 306d71b09190).
        let pidfd = syscall(&mut c, &mut ct, &cm, 434, [parent, 0, 0, 0, 0, 0]);
        assert!(pidfd < 1024);
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 424, [pidfd, 10, 0, 0, 0, 0]),
            0
        );
        assert_eq!(take(&mut k, &mut t, &m), 65534);
        for target in [parent, 0] {
            assert_eq!(
                syscall(&mut c, &mut ct, &cm, 62, [target, 10, 0, 0, 0, 0]),
                0
            );
            assert_eq!(take(&mut k, &mut t, &m), 1000);
        }
        // Its group's kill reached the child too, which sees itself as
        // nobody.
        assert_eq!(take(&mut c, &mut ct, &cm), 65534);
        let map = format!("/proc/{pid}/uid_map");
        assert_eq!(write(&mut k, &mut t, &m, &map, b"0 1000 1"), 8);
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 62, [parent, 10, 0, 0, 0, 0]),
            0
        );
        assert_eq!(take(&mut k, &mut t, &m), 1000);
        // A queued `si_uid` is read in the sender's namespace, the overflow
        // ID for one the receiver's does not map; a timer's layout has none,
        // and keeps its bytes.
        for (code, uid, seen) in [(-1, 0, 1000), (-1, 5, 65534), (-2, 5, 5)] {
            assert_eq!(queue(&mut c, &mut ct, &cm, parent, code, uid), 0);
            assert_eq!(take(&mut k, &mut t, &m), seen, "{code} {uid}");
        }
        for (uid, seen) in [(1000, 0), (7, 65534)] {
            assert_eq!(queue(&mut k, &mut t, &m, pid, -1, uid), 0);
            assert_eq!(take(&mut c, &mut ct, &cm), seen, "{uid}");
        }
        // In one namespace, the bytes stay as they are.
        assert_eq!(queue(&mut k, &mut t, &m, parent, -1, 7), 0);
        assert_eq!(take(&mut k, &mut t, &m), 7);
    }
}
mod sem {
    use super::*;
    const IPC_CREAT: u64 = 0o1000;
    const IPC_EXCL: u64 = 0o2000;
    const IPC_NOWAIT: i16 = 0o4000;
    const SEM_UNDO: i16 = 0x1000;
    const IPC_RMID: u64 = 0;
    const IPC_SET: u64 = 1;
    const IPC_STAT: u64 = 2;
    const IPC_INFO: u64 = 3;
    const GETPID: u64 = 11;
    const GETVAL: u64 = 12;
    const GETALL: u64 = 13;
    const GETNCNT: u64 = 14;
    const GETZCNT: u64 = 15;
    const SETVAL: u64 = 16;
    const SETALL: u64 = 17;
    const SEM_STAT: u64 = 18;
    const SEM_INFO: u64 = 19;
    const OPS: u64 = DATA + 0x400;
    const DS: u64 = DATA + 0x800;
    fn e(errno: i32) -> u64 {
        Errno(errno).to_syscall_return()
    }
    fn semget(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        key: u64,
        n: u64,
        flag: u64,
    ) -> u64 {
        syscall(k, t, m, 64, [key, n, flag, 0, 0, 0])
    }
    fn semctl(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        id: u64,
        n: u64,
        cmd: u64,
        arg: u64,
    ) -> u64 {
        syscall(k, t, m, 66, [id, n, cmd, arg, 0, 0])
    }
    /// `semop` with `ops` as `struct sembuf`s.
    fn semop(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        id: u64,
        ops: &[(u16, i16, i16)],
    ) -> u64 {
        write_ops(m, ops);
        syscall(k, t, m, 65, [id, OPS, ops.len() as u64, 0, 0, 0])
    }
    fn write_ops(m: &AddressSpace, ops: &[(u16, i16, i16)]) {
        let bytes: Vec<u8> = ops
            .iter()
            .flat_map(|&(num, op, flags)| {
                [num.to_le_bytes(), op.to_le_bytes(), flags.to_le_bytes()].concat()
            })
            .collect();
        m.write(GuestAddr(OPS), &bytes).unwrap();
    }

    #[test]
    fn semget_checks_as_ipcget_and_newary() {
        let (mut k, mut t, m) = setup();
        assert_eq!(semget(&mut k, &mut t, &m, 0, 32001, IPC_CREAT), e(22));
        assert_eq!(
            semget(&mut k, &mut t, &m, 0, (-1i64) as u64, IPC_CREAT),
            e(22)
        );
        assert_eq!(semget(&mut k, &mut t, &m, 0, 0, IPC_CREAT), e(22));
        let id = semget(&mut k, &mut t, &m, 42, 3, IPC_CREAT | 0o600);
        assert_eq!(id, 0);
        assert_eq!(semget(&mut k, &mut t, &m, 42, 0, 0), id);
        assert_eq!(
            semget(&mut k, &mut t, &m, 42, 3, IPC_CREAT | IPC_EXCL),
            e(17)
        );
        assert_eq!(semget(&mut k, &mut t, &m, 42, 4, 0), e(22));
        assert_eq!(semget(&mut k, &mut t, &m, 43, 1, 0o600), e(2));
        assert_eq!(semget(&mut k, &mut t, &m, 0, 1, 0), 1);
        // The information counts the sets and their semaphores.
        assert_eq!(semctl(&mut k, &mut t, &m, 0, 0, SEM_INFO, DS), 1);
        let mut info = [0u8; 40];
        m.read(GuestAddr(DS), &mut info).unwrap();
        let int = |at: usize| i32::from_le_bytes(info[at * 4..at * 4 + 4].try_into().unwrap());
        assert_eq!((int(7), int(9)), (2, 4));
        assert_eq!(semctl(&mut k, &mut t, &m, 0, 0, IPC_INFO, DS), 1);
        m.read(GuestAddr(DS), &mut info).unwrap();
        let int = |at: usize| i32::from_le_bytes(info[at * 4..at * 4 + 4].try_into().unwrap());
        assert_eq!(
            (int(1), int(2), int(4), int(5), int(7), int(8), int(9)),
            (32000, 1_024_000_000, 32000, 500, 20, 32767, 32767)
        );
    }

    #[test]
    fn values_their_errors_and_status() {
        let (mut k, mut t, m) = setup();
        let id = semget(&mut k, &mut t, &m, 0, 2, 0o640);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 1, SETVAL, 32768), e(34));
        assert_eq!(semctl(&mut k, &mut t, &m, id + 1, 1, SETVAL, 32768), e(34));
        assert_eq!(semctl(&mut k, &mut t, &m, id + 1, 1, SETVAL, 1), e(22));
        assert_eq!(semctl(&mut k, &mut t, &m, id, 2, SETVAL, 1), e(22));
        assert_eq!(semctl(&mut k, &mut t, &m, id, 1, SETVAL, 7), 0);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 1, GETVAL, 0), 7);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 1, GETPID, 0), 1);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, GETPID, 0), 0);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 5, GETVAL, 0), e(22));
        m.write(GuestAddr(DS), &[3, 0, 0xff, 0x7f]).unwrap();
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, SETALL, DS), 0);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, GETALL, DS + 8), 0);
        let mut all = [0u8; 4];
        m.read(GuestAddr(DS + 8), &mut all).unwrap();
        assert_eq!(all, [3, 0, 0xff, 0x7f]);
        m.write(GuestAddr(DS), &[0, 0x80]).unwrap();
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, SETALL, DS), e(34));
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, GETALL, 8), e(14));
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, 99, 0), e(22));
        assert_eq!(
            semctl(&mut k, &mut t, &m, (-1i64) as u64, 0, IPC_INFO, DS),
            e(22)
        );
        // IPC_STAT: the permissions, the count, the sequence number.
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, IPC_STAT, DS), 0);
        let mut ds = [0u8; 104];
        m.read(GuestAddr(DS), &mut ds).unwrap();
        let word = |ds: &[u8], at: usize| u32::from_le_bytes(ds[at..at + 4].try_into().unwrap());
        assert_eq!(word(&ds, 20), 0o640);
        assert_eq!(u64::from_le_bytes(ds[80..88].try_into().unwrap()), 2);
        ds[20..24].copy_from_slice(&0o1600u32.to_le_bytes());
        m.write(GuestAddr(DS), &ds).unwrap();
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, IPC_SET, DS), 0);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, SEM_STAT, DS), id);
        m.read(GuestAddr(DS), &mut ds).unwrap();
        assert_eq!(word(&ds, 20), 0o600);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, IPC_SET, 8), e(14));
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, IPC_RMID, 0), 0);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, GETVAL, 0), e(22));
        // The index is given out again with the next sequence number.
        assert_eq!(semget(&mut k, &mut t, &m, 0, 1, 0), 1);
    }

    #[test]
    fn operations_check_in_linux_order_and_do_not_wait_with_nowait() {
        let (mut k, mut t, m) = setup();
        let id = semget(&mut k, &mut t, &m, 0, 2, 0o600);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 65, [id, OPS, 501, 0, 0, 0]),
            e(7)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 65, [id, OPS, 0, 0, 0, 0]),
            e(22)
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 65, [id, 8, 1, 0, 0, 0]), e(14));
        assert_eq!(
            semop(&mut k, &mut t, &m, (-1i64) as u64, &[(0, 1, 0)]),
            e(22)
        );
        assert_eq!(semop(&mut k, &mut t, &m, id + 1, &[(0, 1, 0)]), e(22));
        assert_eq!(semop(&mut k, &mut t, &m, id, &[(2, 1, 0)]), e(27));
        assert_eq!(semop(&mut k, &mut t, &m, id, &[(0, -1, IPC_NOWAIT)]), e(11));
        assert_eq!(semop(&mut k, &mut t, &m, id, &[(0, 2, 0), (1, 1, 0)]), 0);
        assert_eq!(semop(&mut k, &mut t, &m, id, &[(0, 32766, 0)]), e(34));
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, GETVAL, 0), 2);
        assert_eq!(semop(&mut k, &mut t, &m, id, &[(1, 0, IPC_NOWAIT)]), e(11));
        // semtimedop: the timeout is read first and checked after the
        // count; a timeout of 0 gives up at once.
        write_ops(&m, &[(1, 0, 0)]);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 220, [id, OPS, 501, 8, 0, 0]),
            e(14)
        );
        m.write_u64(GuestAddr(DS), 0).unwrap();
        m.write_u64(GuestAddr(DS + 8), 1_000_000_000).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 220, [id, OPS, 1, DS, 0, 0]),
            e(22)
        );
        m.write_u64(GuestAddr(DS + 8), 0).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 220, [id, OPS, 1, DS, 0, 0]),
            e(11)
        );
        assert_eq!(semctl(&mut k, &mut t, &m, id, 1, GETZCNT, 0), 0);
    }

    #[test]
    fn a_wait_goes_through_when_the_value_lets_it_and_ends_when_the_set_goes() {
        let (mut k, mut t, m) = setup();
        let id = semget(&mut k, &mut t, &m, 0, 1, 0o600);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let waiter = std::thread::spawn(move || {
            let first = semop(&mut c, &mut ct, &cm, id, &[(0, -1, 0)]);
            let second = semop(&mut c, &mut ct, &cm, id, &[(0, -1, 0)]);
            (first, second, ct.tid)
        });
        let waiting = |k: &mut Kernel, t: &mut Thread| {
            while semctl(k, t, &m, id, 0, GETNCNT, 0) != 1 {
                std::thread::yield_now();
            }
        };
        waiting(&mut k, &mut t);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, GETZCNT, 0), 0);
        assert_eq!(semop(&mut k, &mut t, &m, id, &[(0, 1, 0)]), 0);
        waiting(&mut k, &mut t);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, IPC_RMID, 0), 0);
        let (first, second, child) = waiter.join().unwrap();
        assert_eq!((first, second), (0, e(43)));
        assert_ne!(child, 1);
    }

    /// A call with `SEM_UNDO` that a set refuses leaves the process its
    /// adjustments there, whose end writes the set's time
    /// (`semaphore-undo-refused.c`).
    #[test]
    fn a_refused_undo_leaves_adjustments() {
        let (mut k, mut t, m) = setup();
        for (number, change, error) in [(9, 1, 27), (0, -3, 11), (0, 32767, 34)] {
            for flag in [0, SEM_UNDO] {
                let id = semget(&mut k, &mut t, &m, 0, 1, 0o600);
                assert_eq!(semctl(&mut k, &mut t, &m, id, 0, SETVAL, 1), 0);
                let time = |k: &mut Kernel, t: &mut Thread| {
                    assert_eq!(semctl(k, t, &m, id, 0, IPC_STAT, DS), 0);
                    m.read_u64(GuestAddr(DS + 48)).unwrap()
                };
                assert_eq!(time(&mut k, &mut t), 0);
                let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
                let ops = [(number, change, flag | IPC_NOWAIT)];
                assert_eq!(semop(&mut c, &mut ct, &cm, id, &ops), e(error));
                finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
                let wrote = time(&mut k, &mut t) != 0;
                assert_eq!(wrote, flag != 0, "{number} {change} {flag}");
            }
        }
    }
    #[test]
    fn undo_lists_are_applied_by_the_last_thread_that_shares_them() {
        let (mut k, mut t, m) = setup();
        let id = semget(&mut k, &mut t, &m, 0, 1, 0o600);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, SETVAL, 5), 0);
        // A child of its own undoes as it ends.
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(semop(&mut c, &mut ct, &cm, id, &[(0, -2, SEM_UNDO)]), 0);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, GETVAL, 0), 3);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, GETVAL, 0), 5);
        assert_eq!(
            semctl(&mut k, &mut t, &m, id, 0, GETPID, 0),
            u64::from(ct.tid)
        );
        // A thread with CLONE_SYSVSEM shares the list, so its end leaves
        // the adjustment for the process's.
        let (mut f, mut ft, fm) = fork(&mut k, &mut t, &m);
        syscall(&mut f, &mut ft, &fm, 56, [0x50f00, 0, 0, 0, 0, 0]);
        let (mut tk, mut tt) = f.take_child().unwrap();
        assert_eq!(semop(&mut tk, &mut tt, &fm, id, &[(0, 1, SEM_UNDO)]), 0);
        tk.finish_thread(&mut tt, &fm);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, GETVAL, 0), 6);
        finish(&mut f, &mut ft, &fm, ExitStatus::Exited(0));
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, GETVAL, 0), 5);
        // SETVAL clears the adjustments; unshare(CLONE_SYSVSEM) leaves the
        // list as an exit does.
        assert_eq!(semop(&mut k, &mut t, &m, id, &[(0, 2, SEM_UNDO)]), 0);
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, SETVAL, 1), 0);
        assert_eq!(semop(&mut k, &mut t, &m, id, &[(0, 1, SEM_UNDO)]), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [0x40000, 0, 0, 0, 0, 0]),
            0
        );
        assert_eq!(semctl(&mut k, &mut t, &m, id, 0, GETVAL, 0), 1);
    }
}
mod msg {
    use super::*;
    const IPC_CREAT: u64 = 0o1000;
    const IPC_EXCL: u64 = 0o2000;
    const IPC_NOWAIT: u64 = 0o4000;
    const MSG_NOERROR: u64 = 0o10000;
    const MSG_EXCEPT: u64 = 0o20000;
    const MSG_COPY: u64 = 0o40000;
    const IPC_RMID: u64 = 0;
    const IPC_SET: u64 = 1;
    const IPC_STAT: u64 = 2;
    const IPC_INFO: u64 = 3;
    const MSG_STAT: u64 = 11;
    const MSG_INFO: u64 = 12;
    const BUF: u64 = DATA + 0x400;
    const DS: u64 = DATA + 0x800;
    fn e(errno: i32) -> u64 {
        Errno(errno).to_syscall_return()
    }
    fn send(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        id: u64,
        kind: i64,
        text: &[u8],
        flag: u64,
    ) -> u64 {
        m.write_u64(GuestAddr(BUF), kind as u64).unwrap();
        m.write(GuestAddr(BUF + 8), text).unwrap();
        syscall(k, t, m, 69, [id, BUF, text.len() as u64, flag, 0, 0])
    }
    /// What `msgrcv` gives: its result, and the type and text it wrote.
    fn receive(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        id: u64,
        size: u64,
        kind: i64,
        flag: u64,
    ) -> (u64, i64, Vec<u8>) {
        m.write(GuestAddr(BUF), &[0; 64]).unwrap();
        let r = syscall(k, t, m, 70, [id, BUF, size, kind as u64, flag, 0]);
        let mut text = vec![0; if r < 64 { r as usize } else { 0 }];
        m.read(GuestAddr(BUF + 8), &mut text).unwrap();
        (r, m.read_u64(GuestAddr(BUF)).unwrap() as i64, text)
    }
    /// `msg_cbytes`, `msg_qnum`, `msg_qbytes`, `msg_lspid` and `msg_lrpid`.
    fn status(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, id: u64) -> [u64; 5] {
        assert_eq!(syscall(k, t, m, 71, [id, IPC_STAT, DS, 0, 0, 0]), 0);
        let word = |at: u64| m.read_u64(GuestAddr(DS + at)).unwrap();
        [
            word(72),
            word(80),
            word(88),
            word(96) & 0xffff_ffff,
            word(96) >> 32,
        ]
    }
    #[test]
    fn msgget_finds_makes_and_refuses_as_ipcget() {
        let (mut k, mut t, m) = setup();
        let private = syscall(&mut k, &mut t, &m, 68, [0, 0o600, 0, 0, 0, 0]);
        assert!(private < 1 << 31);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 68, [7, 0o600, 0, 0, 0, 0]),
            e(2)
        );
        let keyed = syscall(&mut k, &mut t, &m, 68, [7, IPC_CREAT | 0o600, 0, 0, 0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 68, [7, 0, 0, 0, 0, 0]), keyed);
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                68,
                [7, IPC_CREAT | IPC_EXCL, 0, 0, 0, 0]
            ),
            e(17)
        );
        t.state.credentials = t.state.credentials.setresuid(1000, 1000, 1000).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 68, [7, 0o400, 0, 0, 0, 0]),
            e(13)
        );
    }
    #[test]
    fn messages_come_out_by_the_type_asked_for() {
        let (mut k, mut t, m) = setup();
        let id = syscall(&mut k, &mut t, &m, 68, [0, 0o600, 0, 0, 0, 0]);
        for (kind, text) in [(3, &b"three"[..]), (1, b"one"), (2, b"two"), (1, b"uno")] {
            assert_eq!(send(&mut k, &mut t, &m, id, kind, text, 0), 0);
        }
        assert_eq!(status(&mut k, &mut t, &m, id), [14, 4, 16384, 1, 0]);
        // MSG_COPY copies by position and leaves it there.
        assert_eq!(
            receive(&mut k, &mut t, &m, id, 64, 2, MSG_COPY | IPC_NOWAIT),
            (3, 2, b"two".to_vec())
        );
        assert_eq!(
            receive(&mut k, &mut t, &m, id, 64, 2, MSG_COPY),
            (e(22), 0, vec![])
        );
        assert_eq!(
            receive(&mut k, &mut t, &m, id, 64, 9, MSG_COPY | IPC_NOWAIT).0,
            e(42)
        );
        // Too small a buffer is E2BIG, unless MSG_NOERROR cuts the text.
        assert_eq!(receive(&mut k, &mut t, &m, id, 2, 2, 0).0, e(7));
        assert_eq!(
            receive(&mut k, &mut t, &m, id, 2, 2, MSG_NOERROR),
            (2, 2, b"tw".to_vec())
        );
        assert_eq!(
            receive(&mut k, &mut t, &m, id, 64, 3, MSG_EXCEPT),
            (3, 1, b"one".to_vec())
        );
        assert_eq!(
            receive(&mut k, &mut t, &m, id, 64, -2, 0),
            (3, 1, b"uno".to_vec())
        );
        assert_eq!(
            receive(&mut k, &mut t, &m, id, 64, 0, 0),
            (5, 3, b"three".to_vec())
        );
        assert_eq!(receive(&mut k, &mut t, &m, id, 64, 0, IPC_NOWAIT).0, e(42));
        assert_eq!(status(&mut k, &mut t, &m, id), [0, 0, 16384, 1, 1]);
    }
    #[test]
    fn calls_check_in_linux_order() {
        let (mut k, mut t, m) = setup();
        let id = syscall(&mut k, &mut t, &m, 68, [0, 0o600, 0, 0, 0, 0]);
        assert_eq!(send(&mut k, &mut t, &m, id, 0, b"x", 0), e(22));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 69, [id, BUF, 8193, 0, 0, 0]),
            e(22)
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 69, [id, 0, 1, 0, 0, 0]), e(14));
        assert_eq!(send(&mut k, &mut t, &m, id + 1, 1, b"x", 0), e(22));
        assert_eq!(
            send(&mut k, &mut t, &m, u64::from(u32::MAX), 1, b"x", 0),
            e(22)
        );
        assert_eq!(receive(&mut k, &mut t, &m, id, u64::MAX, 0, 0).0, e(22));
        assert_eq!(
            receive(
                &mut k,
                &mut t,
                &m,
                id,
                8,
                0,
                MSG_COPY | MSG_EXCEPT | IPC_NOWAIT
            )
            .0,
            e(22)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 71, [id, 0x100 | IPC_STAT, DS, 0, 0, 0]),
            e(22)
        );
        // A full queue: EAGAIN without waiting.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 71, [id, IPC_STAT, DS, 0, 0, 0]),
            0
        );
        m.write_u64(GuestAddr(DS + 88), 4).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 71, [id, IPC_SET, DS, 0, 0, 0]),
            0
        );
        assert_eq!(send(&mut k, &mut t, &m, id, 1, b"abc", 0), 0);
        assert_eq!(send(&mut k, &mut t, &m, id, 1, b"de", IPC_NOWAIT), e(11));
        // More than MSGMNB needs CAP_SYS_RESOURCE; another's queue, its owner.
        m.write_u64(GuestAddr(DS + 88), 16385).unwrap();
        let user = t.state.credentials.setresuid(1000, 1000, 1000).unwrap();
        let root = std::mem::replace(&mut t.state.credentials, user);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 71, [id, IPC_SET, DS, 0, 0, 0]),
            e(1)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 71, [id, IPC_RMID, 0, 0, 0, 0]),
            e(1)
        );
        assert_eq!(send(&mut k, &mut t, &m, id, 1, b"x", IPC_NOWAIT), e(13));
        t.state.credentials = root;
        assert_eq!(
            syscall(&mut k, &mut t, &m, 71, [id, IPC_SET, DS, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 71, [id, IPC_RMID, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 71, [id, IPC_STAT, DS, 0, 0, 0]),
            e(22)
        );
    }
    #[test]
    fn a_waiting_receiver_takes_a_message_sent_and_hears_of_the_removal() {
        let (mut k, mut t, m) = setup();
        let id = syscall(&mut k, &mut t, &m, 68, [0, 0o600, 0, 0, 0, 0]);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let child = u64::from(ct.tid);
        // The second receive waits for a type never sent, so that it cannot
        // take the type-4 message this thread reads, and waits on until the
        // queue is removed.
        let receiver = std::thread::spawn(move || {
            let first = receive(&mut c, &mut ct, &cm, id, 64, 5, 0);
            let second = receive(&mut c, &mut ct, &cm, id, 64, 6, 0);
            (first, second)
        });
        std::thread::sleep(std::time::Duration::from_millis(50));
        // Not the type it waits for, then the one.
        assert_eq!(send(&mut k, &mut t, &m, id, 4, b"four", 0), 0);
        assert_eq!(send(&mut k, &mut t, &m, id, 5, b"five", 0), 0);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while status(&mut k, &mut t, &m, id)[4] != child {
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert_eq!(status(&mut k, &mut t, &m, id)[..2], [4, 1]);
        assert_eq!(receive(&mut k, &mut t, &m, id, 64, 4, 0).0, 4);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 71, [id, IPC_RMID, 0, 0, 0, 0]),
            0
        );
        let (first, second) = receiver.join().unwrap();
        assert_eq!(first, (4, 5, b"five".to_vec()));
        assert_eq!(second.0, e(43));
    }
    #[test]
    fn info_gives_linux_defaults_and_what_is_in_use() {
        let (mut k, mut t, m) = setup();
        let info = |k: &mut Kernel, t: &mut Thread, cmd: u64| {
            let r = syscall(k, t, &m, 71, [0, cmd, DS, 0, 0, 0]);
            let mut raw = [0; 32];
            m.read(GuestAddr(DS), &mut raw).unwrap();
            let words: Vec<i32> = (0..7)
                .map(|i| i32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().unwrap()))
                .collect();
            (r, words, u16::from_le_bytes([raw[28], raw[29]]))
        };
        assert_eq!(
            info(&mut k, &mut t, IPC_INFO),
            (
                0,
                vec![512_000, 16384, 8192, 16384, 32000, 16, 16384],
                0xffff
            )
        );
        let id = syscall(&mut k, &mut t, &m, 68, [0, 0o600, 0, 0, 0, 0]);
        assert_eq!(send(&mut k, &mut t, &m, id, 1, b"abc", 0), 0);
        assert_eq!(
            info(&mut k, &mut t, MSG_INFO).1,
            vec![1, 1, 8192, 16384, 32000, 16, 3]
        );
        // MSG_STAT takes an index and gives the ID.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 71, [id & 0x7fff, MSG_STAT, DS, 0, 0, 0]),
            id
        );
    }
}
mod process_mrelease {
    use super::*;
    fn release(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, pidfd: i64, flags: u64) -> u64 {
        syscall(k, t, m, 448, [pidfd as u64, flags, 0, 0, 0, 0])
    }
    #[test]
    fn only_a_dying_process_has_memory_to_release() {
        let (mut k, mut t, m) = setup();
        let einval = Errno::EINVAL.to_syscall_return();
        let ebadf = Errno::EBADF.to_syscall_return();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pidfd = syscall(&mut k, &mut t, &m, 434, [u64::from(ct.tid), 0, 0, 0, 0, 0]) as i64;
        assert!(pidfd < 1024, "{pidfd:#x}");
        // The flags come first.
        assert_eq!(release(&mut k, &mut t, &m, pidfd, 1), einval);
        assert_eq!(release(&mut k, &mut t, &m, 1000, 1), einval);
        // No descriptor, and one of no pidfd.
        assert_eq!(release(&mut k, &mut t, &m, 1000, 0), ebadf);
        assert_eq!(release(&mut k, &mut t, &m, -20000, 0), ebadf);
        let eventfd = syscall(&mut k, &mut t, &m, 290, [0; 6]) as i64;
        assert_eq!(release(&mut k, &mut t, &m, eventfd, 0), ebadf);
        // A live process, and the caller, whose memory is in use.
        assert_eq!(release(&mut k, &mut t, &m, pidfd, 0), einval);
        assert_eq!(release(&mut k, &mut t, &m, -10000, 0), einval);
        assert_eq!(release(&mut k, &mut t, &m, -10001, 0), einval);
        let tid = u64::from(t.tid);
        let own = syscall(&mut k, &mut t, &m, 434, [tid, 0, 0, 0, 0, 0]) as i64;
        assert_eq!(release(&mut k, &mut t, &m, own, 0), einval);
        // A signal it handles, or blocks, leaves it be until it takes it.
        cm.write_u64(GuestAddr(DATA), 0x1000).unwrap();
        cm.write_u64(GuestAddr(DATA + 8), 0).unwrap();
        cm.write_u64(GuestAddr(DATA + 16), 0).unwrap();
        cm.write_u64(GuestAddr(DATA + 24), 0).unwrap();
        assert_eq!(syscall(&mut c, &mut ct, &cm, 13, [15, DATA, 0, 8, 0, 0]), 0);
        cm.write_u64(GuestAddr(DATA + 0x40), 1 << 9).unwrap();
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 14, [0, DATA + 0x40, 0, 8, 0, 0]),
            0
        );
        let child = u64::from(ct.tid);
        for signal in [15, 10] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 62, [child, signal, 0, 0, 0, 0]),
                0
            );
            assert_eq!(release(&mut k, &mut t, &m, pidfd, 0), einval, "{signal}");
        }
        // One whose default action ends it without a core dooms it as it
        // is sent, as SIGKILL does.
        assert_eq!(syscall(&mut k, &mut t, &m, 62, [child, 12, 0, 0, 0, 0]), 0);
        assert_eq!(release(&mut k, &mut t, &m, pidfd, 0), 0);
    }
    #[test]
    fn a_core_dumping_or_ignored_signal_is_fatal_only_once_taken() {
        let (mut k, mut t, m) = setup();
        let einval = Errno::EINVAL.to_syscall_return();
        let (_c, ct, _cm) = fork(&mut k, &mut t, &m);
        let pidfd = syscall(&mut k, &mut t, &m, 434, [u64::from(ct.tid), 0, 0, 0, 0, 0]) as i64;
        let child = u64::from(ct.tid);
        // SIGQUIT, SIGSEGV and SIGSYS dump a core; SIGCHLD and SIGURG are
        // ignored by default.
        for signal in [3, 11, 31, 17, 23] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 62, [child, signal, 0, 0, 0, 0]),
                0
            );
            assert_eq!(release(&mut k, &mut t, &m, pidfd, 0), einval, "{signal}");
        }
    }
    #[test]
    fn a_zombie_has_no_memory_to_find_and_a_reaped_process_is_gone() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pidfd = syscall(&mut k, &mut t, &m, 434, [u64::from(ct.tid), 0, 0, 0, 0, 0]) as i64;
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        let esrch = Errno(3).to_syscall_return();
        assert_eq!(release(&mut k, &mut t, &m, pidfd, 0), esrch);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::from(ct.tid), 0, 0, 0, 0, 0]),
            u64::from(ct.tid)
        );
        assert_eq!(release(&mut k, &mut t, &m, pidfd, 0), esrch);
    }
    /// A thread that ends holds its process's core dump as it looks up its
    /// parent in the process table, so `process_mrelease` must not wait for
    /// the dump with the table locked: each would wait for the other.
    #[test]
    fn it_waits_for_an_exit_with_the_process_table_free() {
        let (mut k, mut t, m) = setup();
        let (c, ct, _cm) = fork(&mut k, &mut t, &m);
        let child = ct.tid;
        let id = [u64::from(child), 0, 0, 0, 0, 0];
        let pidfd = syscall(&mut k, &mut t, &m, 434, id) as i64;
        let kill = [u64::from(child), 9, 0, 0, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 62, kill), 0);
        let own = t.tid;
        let processes = Arc::clone(&k.processes);
        let ending = c.group.core.lock().unwrap();
        std::thread::scope(|scope| {
            let (started, starts) = std::sync::mpsc::channel();
            let asked = scope.spawn(move || {
                started.send(()).unwrap();
                release(&mut k, &mut t, &m, pidfd, 0)
            });
            starts.recv().unwrap();
            // Long enough for it to reach the dump's lock.
            std::thread::sleep(std::time::Duration::from_millis(100));
            let (found, parent) = std::sync::mpsc::channel();
            scope.spawn(move || found.send(processes.parent_of(child)));
            let parent = parent.recv_timeout(std::time::Duration::from_secs(10));
            drop(ending);
            assert_eq!(asked.join().unwrap(), 0);
            assert_eq!(parent, Ok(own), "the process table stayed locked");
        });
    }
}
mod robust_lists {
    use super::*;
    const HEAD: u64 = DATA + 0x100;
    /// `get_robust_list(pid, DATA, DATA + 8)`, and the head it wrote.
    fn get(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, pid: u64) -> (u64, u64) {
        m.write_u64(GuestAddr(DATA), 1).unwrap();
        let r = syscall(k, t, m, 274, [pid, DATA, DATA + 8, 0, 0, 0]);
        (r, m.read_u64(GuestAddr(DATA)).unwrap())
    }
    #[test]
    fn another_process_s_list_is_read_by_who_may_read_it() {
        let (mut k, mut t, m) = setup();
        let (esrch, eperm) = (
            Errno(3).to_syscall_return(),
            Errno::EPERM.to_syscall_return(),
        );
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let child = u64::from(ct.tid);
        assert_eq!(get(&mut k, &mut t, &m, child), (0, 0));
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 273, [HEAD, 24, 0, 0, 0, 0]),
            0
        );
        assert_eq!(get(&mut k, &mut t, &m, child), (0, HEAD));
        assert_eq!(m.read_u64(GuestAddr(DATA + 8)), Ok(24));
        // The number is an `int`.
        assert_eq!(get(&mut k, &mut t, &m, child | 1 << 32), (0, HEAD));
        // CAP_SYS_PTRACE reads one that is not dumpable.
        assert_eq!(syscall(&mut c, &mut ct, &cm, 157, [4, 0, 0, 0, 0, 0]), 0);
        assert_eq!(get(&mut k, &mut t, &m, child), (0, HEAD));
        // Without it, only a dumpable process of the same IDs, and the
        // permission comes before the addresses.
        let user = [1000, 1000, 1000, 0, 0, 0];
        let (mut o, mut ot, om) = fork(&mut k, &mut t, &m);
        let other = u64::from(ot.tid);
        assert_eq!(syscall(&mut o, &mut ot, &om, 117, user), 0);
        assert_eq!(
            syscall(&mut o, &mut ot, &om, 273, [HEAD, 24, 0, 0, 0, 0]),
            0
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 117, user), 0);
        assert_eq!(get(&mut k, &mut t, &m, child).0, eperm);
        assert_eq!(syscall(&mut o, &mut ot, &om, 157, [4, 0, 0, 0, 0, 0]), 0);
        assert_eq!(get(&mut k, &mut t, &m, other).0, eperm);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 274, [other, 0, 0, 0, 0, 0]),
            eperm
        );
        assert_eq!(syscall(&mut o, &mut ot, &om, 157, [4, 1, 0, 0, 0, 0]), 0);
        assert_eq!(get(&mut k, &mut t, &m, other), (0, HEAD));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 274, [other, 0, DATA + 8, 0, 0, 0]),
            Errno::EFAULT.to_syscall_return()
        );
        // A zombie's list went as it ended, and it keeps its dumpability,
        // as Linux 7.1 and later keep it; a reaped process is gone.
        let (mut n, mut nt, nm) = fork(&mut k, &mut t, &m);
        let undumpable = u64::from(nt.tid);
        assert_eq!(syscall(&mut n, &mut nt, &nm, 157, [4, 0, 0, 0, 0, 0]), 0);
        finish(&mut n, &mut nt, &nm, ExitStatus::Exited(0));
        assert_eq!(get(&mut k, &mut t, &m, undumpable).0, eperm);
        finish(&mut o, &mut ot, &om, ExitStatus::Exited(0));
        assert_eq!(get(&mut k, &mut t, &m, other), (0, 0));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [other, 0, 0, 0, 0, 0]),
            other
        );
        assert_eq!(get(&mut k, &mut t, &m, other).0, esrch);
    }
}
/// Another process's `/proc/<pid>/stat` and `maps`, as its parent, a reader
/// of another user and a reader of its zombie see them (Linux's
/// `do_task_stat`, `proc_maps_open` and `m_start`).
mod proc_other {
    use super::*;
    /// What reading the whole of `path` gives, or the errno of its open.
    fn read(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, path: &str) -> Result<Vec<u8>, u64> {
        m.write(GuestAddr(DATA), format!("{path}\0").as_bytes())
            .unwrap();
        let fd = syscall(k, t, m, 2, [DATA, 0, 0, 0, 0, 0]);
        if fd > 1 << 20 {
            return Err(fd);
        }
        let mut text = Vec::new();
        loop {
            let n = syscall(k, t, m, 0, [fd, DATA + 1024, 2048, 0, 0, 0]);
            assert!(n <= 2048, "{path}: {}", n as i64);
            if n == 0 {
                break;
            }
            let mut bytes = vec![0; n as usize];
            m.read(GuestAddr(DATA + 1024), &mut bytes).unwrap();
            text.extend(bytes);
        }
        assert_eq!(syscall(k, t, m, 3, [fd, 0, 0, 0, 0, 0]), 0);
        Ok(text)
    }
    /// A memfd of 8192 bytes, the number of its descriptor, and a shared
    /// mapping of it that stored `0x1111` at its start and in its second
    /// page.
    fn mapped_memfd(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> (u64, u64) {
        m.write(GuestAddr(DATA), b"x\0").unwrap();
        let fd = syscall(k, t, m, 319, [DATA, 2, 0, 0, 0, 0]);
        assert_eq!(syscall(k, t, m, 77, [fd, 8192, 0, 0, 0, 0]), 0);
        let at = syscall(k, t, m, 9, [0, 8192, 3, 1, fd, 0]);
        for page in [0, 4096] {
            m.write_u64(GuestAddr(at + page), 0x1111).unwrap();
        }
        m.write(GuestAddr(DATA), format!("/proc/self/fd/{fd}\0").as_bytes())
            .unwrap();
        (fd, at)
    }
    fn size_of(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64) -> u64 {
        assert_eq!(syscall(k, t, m, 5, [fd, DATA + 512, 0, 0, 0, 0]), 0);
        m.read_u64(GuestAddr(DATA + 512 + 48)).unwrap()
    }
    /// `O_TRUNC` through a memfd's link empties it for its mappings too: a
    /// page of one is past the end, and zeros once the file grows again.
    #[test]
    fn a_memfd_opened_again_with_o_trunc_is_empty_in_its_mappings() {
        let (mut k, mut t, m) = setup();
        for flags in [0o1000, 0o1001, 0o1002] {
            let (fd, at) = mapped_memfd(&mut k, &mut t, &m);
            let again = syscall(&mut k, &mut t, &m, 2, [DATA, flags, 0, 0, 0, 0]);
            assert!(again < 1024, "{flags:o}: {again:#x}");
            assert_eq!(size_of(&mut k, &mut t, &m, fd), 0, "{flags:o}");
            for page in [0, 4096] {
                assert!(m.read_u64(GuestAddr(at + page)).is_err(), "{flags:o}");
            }
            assert_eq!(syscall(&mut k, &mut t, &m, 77, [fd, 8192, 0, 0, 0, 0]), 0);
            for page in [0, 4096] {
                assert_eq!(m.read_u64(GuestAddr(at + page)).unwrap(), 0, "{flags:o}");
            }
        }
    }
    /// An open that is refused as a program runs from the memfd
    /// (`ETXTBSY`) leaves its bytes.
    #[test]
    fn a_memfd_a_program_runs_from_keeps_its_bytes() {
        let (mut k, mut t, m) = setup();
        let (fd, at) = mapped_memfd(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut k, &mut t, &m, 11, [at, 8192, 0, 0, 0, 0]), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 5, [fd, DATA + 512, 0, 0, 0, 0]),
            0
        );
        let inode = m.read_u64(GuestAddr(DATA + 512 + 8)).unwrap();
        let running = k
            .files
            .caches
            .deny_write_access((crate::memfd::DEVICE, inode))
            .unwrap();
        for flags in [0o1000, 0o1001, 0o1002] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 2, [DATA, flags, 0, 0, 0, 0]),
                Errno(26).to_syscall_return(),
                "{flags:o}"
            );
            assert_eq!(size_of(&mut k, &mut t, &m, fd), 8192, "{flags:o}");
        }
        // The access mode 3 writes nothing, so nothing refuses it.
        for (flags, refused) in [(1, true), (2, true), (3, false)] {
            let got = syscall(&mut k, &mut t, &m, 2, [DATA, flags, 0, 0, 0, 0]);
            let busy = Errno(26).to_syscall_return();
            assert_eq!(got == busy, refused, "{flags:o}");
        }
        // `O_PATH` opens no file, whatever the other flags: it needs no
        // write access and empties nothing.
        for flags in [0o10_001_000, 0o10_001_001, 0o10_001_002] {
            let path = syscall(&mut k, &mut t, &m, 2, [DATA, flags, 0, 0, 0, 0]);
            assert!(path < 1024, "{flags:o}: {path:#x}");
            assert_eq!(size_of(&mut k, &mut t, &m, fd), 8192, "{flags:o}");
        }
        drop(running);
    }
    /// `O_PATH` opens no file, so with `O_TRUNC` it empties none, sealed
    /// against shrinking or not.
    #[test]
    fn a_memfd_opened_by_its_path_alone_keeps_its_bytes() {
        let (mut k, mut t, m) = setup();
        let (fd, at) = mapped_memfd(&mut k, &mut t, &m);
        // F_ADD_SEALS of F_SEAL_SHRINK, the second time.
        for seal in [false, true] {
            if seal {
                let args = [fd, 1033, 2, 0, 0, 0];
                assert_eq!(syscall(&mut k, &mut t, &m, 72, args), 0);
            }
            let path = syscall(&mut k, &mut t, &m, 2, [DATA, 0o10_001_000, 0, 0, 0, 0]);
            assert!(path < 1024, "{seal}: {path:#x}");
            assert_eq!(size_of(&mut k, &mut t, &m, fd), 8192, "{seal}");
            assert_eq!(m.read_u64(GuestAddr(at)).unwrap(), 0x1111, "{seal}");
        }
    }
    /// The fields of a `stat` line after the name: `fields[0]` is the
    /// state, the third field.
    fn fields(line: &[u8]) -> Vec<String> {
        let line = String::from_utf8_lossy(line).into_owned();
        let after = line.rfind(')').unwrap() + 2;
        line[after..].split_whitespace().map(String::from).collect()
    }
    /// A program's code, data and stack, as an exec records them.
    fn program() -> paludarium_loader::LoadedImage {
        paludarium_loader::LoadedImage {
            entry_point: GuestAddr(0x40_1000),
            program_entry: GuestAddr(0x40_1000),
            interpreter_base: 0,
            program_header_address: GuestAddr(0x40_0040),
            program_header_count: 2,
            initial_stack_pointer: GuestAddr(0x7fff_f000),
            initial_break: GuestAddr(0x40_4000),
            load_base: GuestAddr(0),
            auxv: [(0, 0); paludarium_loader::AUXV_ENTRIES],
            code: (0x40_1000, 0x40_2345),
            data: (0x40_3000, 0x40_3100),
            vdso: 0,
            fails: false,
        }
    }
    #[test]
    fn a_parent_sees_its_child_s_stat_and_another_user_sees_no_addresses() {
        let (mut k, mut t, m) = setup();
        // The program the child keeps from its parent at the fork.
        k.group.set_program(&program());
        let (child, ct, _cm) = fork(&mut k, &mut t, &m);
        // Blocked in a wait: `wchan` is 1 for a reader that may see it.
        child
            .inbox
            .blocked_flag()
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let path = format!("/proc/{}/stat", ct.tid);
        let line = read(&mut k, &mut t, &m, &path).unwrap();
        assert!(line.starts_with(format!("{} (", ct.tid).as_bytes()));
        assert!(line.ends_with(b"\n"));
        let seen = fields(&line);
        // 52 fields, the parent the fourth; the reader may see the memory,
        // so start_code, end_code, start_stack, start_data and end_data are
        // the program's.
        assert_eq!(seen.len() + 2, 52);
        assert_eq!(seen[1], t.tid.to_string());
        assert_eq!(&seen[23..26], ["4198400", "4203333", "2147479552"]);
        assert_eq!(&seen[42..44], ["4206592", "4206848"]);
        assert_eq!(seen[32], "1");
        // A reader of another user that ptrace_may_access refuses: 1 for
        // start_code and end_code, 0 for start_stack, wchan and every field
        // from start_data on.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [65534, 65534, 65534, 0, 0, 0]),
            0
        );
        let hidden = fields(&read(&mut k, &mut t, &m, &path).unwrap());
        assert_eq!(&hidden[23..26], ["1", "1", "0"]);
        assert_eq!(hidden[32], "0");
        assert!(
            hidden[42..50].iter().all(|field| field == "0"),
            "{hidden:?}"
        );
        // What does not tell where its memory is stays.
        assert_eq!(hidden[1], seen[1]);
        assert_eq!(hidden[20], seen[20]);
    }
    /// A thread that sees its group stopped sees the number of that stop,
    /// not of the one before, while others start and end stops.
    #[test]
    fn a_stop_is_seen_with_its_number() {
        use std::sync::atomic::{AtomicU64, Ordering};
        const STOPS: u64 = 200_000;
        let (k, _t, _m) = setup();
        let group = &k.group;
        // The stops that have ended.
        let ended = AtomicU64::new(0);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for n in 1..=STOPS {
                    assert!(group.job_stop());
                    group.job_continue();
                    ended.store(n, Ordering::SeqCst);
                }
            });
            loop {
                let ended = ended.load(Ordering::SeqCst);
                if ended == STOPS {
                    break;
                }
                if group.is_stopped() {
                    assert!(group.stops() > ended);
                }
            }
        });
        assert_eq!((group.is_stopped(), group.stops()), (false, STOPS));
        assert!(group.job_stop() && !group.job_stop());
        assert_eq!((group.is_stopped(), group.stops()), (true, STOPS + 1));
    }
    /// A stopped thread sleeps once for each stop, however often it looks,
    /// also when a SIGCONT and the next SIGSTOP come between two looks.
    #[test]
    fn each_stop_of_a_thread_is_one_context_switch() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pid = u64::from(ct.tid);
        let mut slept = None;
        let mut look = |c: &mut Kernel, ct: &mut Thread| {
            assert_eq!(c.checkpoint(ct, &cm), Next::Stopped);
            let _ = paludarium_host::switches::take();
            c.sleep_stopped(&mut slept, || {
                paludarium_host::switches::sleep(&mut false);
            });
            paludarium_host::switches::take()
        };
        // Sent on another host thread, as the sender is one: a call on this
        // one would end the sleep itself.
        let mut send = |signals: &[u64]| {
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    for &signal in signals {
                        let sent = syscall(&mut k, &mut t, &m, 62, [pid, signal, 0, 0, 0, 0]);
                        assert_eq!(sent, 0);
                    }
                });
            });
        };
        send(&[19]);
        assert_eq!([look(&mut c, &mut ct), look(&mut c, &mut ct)], [1, 0]);
        send(&[18, 19]);
        assert_eq!([look(&mut c, &mut ct), look(&mut c, &mut ct)], [1, 0]);
    }
    /// Another thread shows asleep only while it is blocked in a wait of
    /// the host, which a system call that does not wait never is; the
    /// stops a thread handles hand the host its flag.
    #[test]
    fn a_thread_shows_asleep_only_while_it_is_blocked() {
        let (mut k, mut t, m) = setup();
        let (child, ct, _cm) = fork(&mut k, &mut t, &m);
        let state = |k: &mut Kernel, t: &mut Thread| {
            let line = read(k, t, &m, &format!("/proc/{}/stat", ct.tid)).unwrap();
            fields(&line)[0].clone()
        };
        assert_eq!(state(&mut k, &mut t), "R");
        let flag = child.inbox.blocked_flag();
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(state(&mut k, &mut t), "S");
        flag.store(false, std::sync::atomic::Ordering::SeqCst);
        // Outside its stops, a wait of this host thread marks nothing.
        let mut waiting = paludarium_host::blocked::Waiting::new();
        waiting.sleep();
        assert!(!k.inbox.blocked());
    }
    /// A thread blocked in a read of an empty pipe is marked blocked while
    /// it waits: the child writes the byte only once it has seen the mark.
    #[test]
    fn a_read_that_waits_marks_its_thread_blocked() {
        use std::sync::atomic::Ordering;
        let (mut k, mut t, m) = setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 22, [DATA + 3500, 0, 0, 0, 0, 0]),
            0
        );
        let mut fds = [0u8; 8];
        m.read(GuestAddr(DATA + 3500), &mut fds).unwrap();
        let read_end = u64::from(u32::from_le_bytes(fds[..4].try_into().unwrap()));
        let write_end = u64::from(u32::from_le_bytes(fds[4..].try_into().unwrap()));
        let (mut child, mut ct, cm) = fork(&mut k, &mut t, &m);
        let flag = std::sync::Arc::clone(k.inbox.blocked_flag());
        let writer = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
            cm.write(GuestAddr(DATA + 3600), b"x").unwrap();
            syscall(
                &mut child,
                &mut ct,
                &cm,
                1,
                [write_end, DATA + 3600, 1, 0, 0, 0],
            )
        });
        let read = syscall(&mut k, &mut t, &m, 0, [read_end, DATA + 3700, 1, 0, 0, 0]);
        assert_eq!(writer.join().unwrap(), 1);
        assert_eq!(read, 1);
        assert!(!k.inbox.blocked());
    }
    /// A host that notes, each time the kernel reads its clock, whether the
    /// thread of `flag` shows asleep.
    struct LookingHost {
        inner: paludarium_host::testing::RecordingHost,
        flag: std::sync::OnceLock<Arc<paludarium_host::blocked::Flag>>,
        looks: std::sync::Mutex<Vec<bool>>,
        /// Runs as the guest writes to its standard output.
        written: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
    }
    impl LookingHost {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: paludarium_host::testing::RecordingHost::new(),
                flag: std::sync::OnceLock::new(),
                looks: std::sync::Mutex::default(),
                written: std::sync::OnceLock::new(),
            })
        }
    }
    impl paludarium_host::Host for LookingHost {
        fn clock(&self, clock: paludarium_host::ClockId) -> Result<u64, Errno> {
            if let Some(flag) = self.flag.get() {
                let asleep = flag.load(std::sync::atomic::Ordering::SeqCst);
                self.looks.lock().unwrap().push(asleep);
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
        fn wait_on(
            &self,
            token: &paludarium_host::WaitToken,
            expected: u32,
            deadline: Option<(paludarium_host::ClockId, u64)>,
            cancel: &std::sync::atomic::AtomicBool,
        ) -> Result<paludarium_host::WaitOutcome, Errno> {
            self.inner.wait_on(token, expected, deadline, cancel)
        }
        fn read_stdin(&self, buf: &mut [u8]) -> Result<usize, Errno> {
            self.inner.read_stdin(buf)
        }
        fn write_stdout(&self, buf: &[u8]) -> Result<usize, Errno> {
            if let Some(written) = self.written.get() {
                written();
            }
            self.inner.write_stdout(buf)
        }
        fn write_stderr(&self, buf: &[u8]) -> Result<usize, Errno> {
            self.inner.write_stderr(buf)
        }
        fn random_bytes(&self, buf: &mut [u8]) -> Result<(), paludarium_types::Error> {
            self.inner.random_bytes(buf)
        }
    }
    /// A thread that sleeps longer than one wait of the host shows asleep
    /// all the way, also as it looks whether to sleep on: a `poll`, an
    /// `epoll_wait` and a futex wait of 60 ms.
    #[test]
    fn a_long_wait_shows_its_thread_asleep_all_the_way() {
        let (_, mut t, m) = setup();
        let host = LookingHost::new();
        let mut k = Kernel::new(host.clone());
        k.enter_thread(1);
        let pipe = syscall(&mut k, &mut t, &m, 293, [DATA, 0, 0, 0, 0, 0]);
        assert_eq!(pipe, 0);
        let epoll = syscall(&mut k, &mut t, &m, 291, [0; 6]);
        assert!(epoll < 100);
        let mut fds = [0u8; 4];
        m.read(GuestAddr(DATA), &mut fds).unwrap();
        // `struct pollfd` for POLLIN of the pipe, and 60 ms.
        m.write(GuestAddr(DATA + 16), &fds).unwrap();
        m.write_u64(GuestAddr(DATA + 20), 1).unwrap();
        m.write_u64(GuestAddr(DATA + 32), 0).unwrap();
        m.write_u64(GuestAddr(DATA + 40), 60_000_000).unwrap();
        m.write_u64(GuestAddr(DATA + 48), 0).unwrap();
        host.flag.set(Arc::clone(k.inbox.blocked_flag())).unwrap();
        for (n, a, result) in [
            (7, [DATA + 16, 1, 60, 0, 0, 0], 0),
            (232, [epoll, DATA + 64, 1, 60, 0, 0], 0),
            (202, [DATA + 48, 128, 0, DATA + 32, 0, 0], -110i64 as u64),
        ] {
            host.looks.lock().unwrap().clear();
            assert_eq!(syscall(&mut k, &mut t, &m, n, a), result, "{n}");
            assert!(!k.inbox.blocked());
            let looks = std::mem::take(&mut *host.looks.lock().unwrap());
            let slept = looks.iter().position(|&asleep| asleep).unwrap();
            let last = looks.iter().rposition(|&asleep| asleep).unwrap();
            assert!(last - slept >= 5, "{n}: {looks:?}");
            assert!(
                looks[slept..=last].iter().all(|&asleep| asleep),
                "{n}: {looks:?}"
            );
        }
    }
    /// A thread that io_uring task work woke from its wait runs, though
    /// `/proc` still shows it asleep: with one signal pending already, it
    /// is still the one a signal of its process's is for, and a sibling that
    /// sleeps is left alone. Here the work is the write linked to a poll.
    #[test]
    fn a_thread_woken_for_its_task_work_takes_its_process_s_signals() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let (_, mut t, m) = setup();
        let host = LookingHost::new();
        let mut k = Kernel::new(host.clone());
        k.enter_thread(1);
        // Handlers for SIGUSR1 and SIGUSR2, whose default ends the process.
        for (at, word) in [(0, 0x40_2000), (8, 0x400_0000), (16, 0x40_3000), (24, 0)] {
            m.write_u64(GuestAddr(DATA + at), word).unwrap();
        }
        for number in [10, 12] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, 13, [number, DATA, 0, 8, 0, 0]),
                0
            );
        }
        let pipe = syscall(&mut k, &mut t, &m, 293, [DATA, 0, 0, 0, 0, 0]);
        assert_eq!(pipe, 0);
        let word = |at: u64| {
            let mut bytes = [0; 4];
            m.read(GuestAddr(at), &mut bytes).unwrap();
            u64::from(u32::from_le_bytes(bytes))
        };
        let (reads, writes) = (word(DATA), word(DATA + 4));
        // The ring: a poll of the pipe, and the write after it.
        let params = DATA + 0x100;
        m.write(GuestAddr(params), &[0; 120]).unwrap();
        let ring = syscall(&mut k, &mut t, &m, 425, [4, params, 0, 0, 0, 0]);
        assert!(ring < 100, "{ring:#x}");
        let mut map = |offset| syscall(&mut k, &mut t, &m, 9, [0, 0x1000, 3, 1, ring, offset]);
        let (rings, entries) = (map(0), map(0x1000_0000));
        let mut poll = [0u8; 64];
        (poll[0], poll[1], poll[4], poll[28]) = (6, 4, reads as u8, 1);
        let mut write = [0u8; 64];
        (write[0], write[4], write[24]) = (23, 1, 1);
        write[8..16].fill(0xff);
        write[16..24].copy_from_slice(&DATA.to_le_bytes());
        m.write(GuestAddr(entries), &poll).unwrap();
        m.write(GuestAddr(entries + 64), &write).unwrap();
        // Its entries in order, 0 and 1.
        let array = rings + word(params + 64);
        m.write_u64(GuestAddr(array), 1 << 32).unwrap();
        m.write(GuestAddr(rings + word(params + 44)), &[2, 0, 0, 0])
            .unwrap();
        // A sibling asleep in a wait.
        let sibling = Arc::new(crate::inbox::SignalInbox::default());
        k.group.register(99, Arc::clone(&sibling));
        sibling.blocked_flag().store(true, SeqCst);
        let mut state = crate::ThreadState::default();
        state.take_seat(sibling.tif(), 0);
        k.group.drain_process(&mut state);
        assert!(!sibling.tif().looks());
        // As the write runs, two signals come.
        let ran = Arc::new(AtomicBool::new(false));
        let written = {
            let (group, own) = (Arc::clone(&k.group), Arc::clone(&k.inbox));
            let (ran, caller) = (Arc::clone(&ran), std::thread::current().id());
            move || {
                assert_eq!(std::thread::current().id(), caller);
                // It slept before, and runs now.
                assert!(own.blocked() && !own.blocked_flag().waits());
                group.send_process_from(10, 9, 0).unwrap();
                assert!(own.tif().looks());
                group.send_process_from(12, 9, 0).unwrap();
                ran.store(true, SeqCst);
            }
        };
        assert!(host.written.set(Box::new(written)).is_ok());
        let (mut child, mut ct, cm) = fork(&mut k, &mut t, &m);
        let flag = Arc::clone(k.inbox.blocked_flag());
        let writer = std::thread::spawn(move || {
            while !flag.load(SeqCst) {
                std::thread::yield_now();
            }
            syscall(&mut child, &mut ct, &cm, 1, [writes, DATA, 1, 0, 0, 0])
        });
        syscall(&mut k, &mut t, &m, 426, [ring, 2, 2, 1, 0, 0]);
        assert_eq!(writer.join().unwrap(), 1);
        assert!(ran.load(SeqCst));
        assert!(!sibling.tif().looks());
    }
    /// A thread blocked after an entry that was no call (a fault it waits
    /// in, for a userfaultfd) shows `-1` and its two pointers in `syscall`,
    /// and `running` once it is not blocked.
    #[test]
    fn a_thread_blocked_in_a_fault_shows_no_call() {
        let (mut k, mut t, m) = setup();
        let (child, ct, _cm) = fork(&mut k, &mut t, &m);
        child.inbox.enter_kernel(crate::inbox::KernelEntry {
            number: u64::MAX,
            arguments: [0; 6],
            stack_pointer: 0x7ff0,
            instruction_pointer: 0x40_1000,
        });
        let path = format!("/proc/{}/syscall", ct.tid);
        let flag = child.inbox.blocked_flag();
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            read(&mut k, &mut t, &m, &path).unwrap(),
            b"-1 0x7ff0 0x401000\n"
        );
        flag.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(read(&mut k, &mut t, &m, &path).unwrap(), b"running\n");
    }
    #[test]
    fn a_parent_reads_its_child_s_maps_as_the_child_does_and_another_user_may_not() {
        let (mut k, mut t, m) = setup();
        let (mut child, mut ct, cm) = fork(&mut k, &mut t, &m);
        let theirs = read(&mut k, &mut t, &m, &format!("/proc/{}/maps", ct.tid)).unwrap();
        let own = read(&mut child, &mut ct, &cm, "/proc/self/maps").unwrap();
        assert!(!theirs.is_empty());
        assert_eq!(theirs, own);
        // `proc_maps_open` asks `ptrace_may_access`: EACCES.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [65534, 65534, 65534, 0, 0, 0]),
            0
        );
        assert_eq!(
            read(&mut k, &mut t, &m, &format!("/proc/{}/maps", ct.tid)),
            Err(Errno::EACCES.to_syscall_return())
        );
    }
    #[test]
    fn a_zombie_s_stat_has_no_memory_and_its_maps_read_nothing() {
        let (mut k, mut t, m) = setup();
        let (mut child, mut ct, cm) = fork(&mut k, &mut t, &m);
        finish(&mut child, &mut ct, &cm, ExitStatus::Exited(0));
        let seen = fields(&read(&mut k, &mut t, &m, &format!("/proc/{}/stat", ct.tid)).unwrap());
        // State Z, no mappings (vsize), and no code without memory; it is
        // not running, so `wchan` is 1 for a reader that may see it.
        assert_eq!(seen[0], "Z");
        assert_eq!(seen[32], "1");
        assert_eq!(seen[20], "0");
        assert_eq!(&seen[23..26], ["0", "0", "0"]);
        assert!(seen[42..49].iter().all(|field| field == "0"), "{seen:?}");
        // `m_start` finds no mm: the file opens and reads nothing.
        assert_eq!(
            read(&mut k, &mut t, &m, &format!("/proc/{}/maps", ct.tid)),
            Ok(Vec::new())
        );
        // Reaped, it is gone.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [u64::from(ct.tid), 0, 0, 0, 0, 0]),
            u64::from(ct.tid)
        );
        assert_eq!(
            read(&mut k, &mut t, &m, &format!("/proc/{}/stat", ct.tid)),
            Err(Errno::ENOENT.to_syscall_return())
        );
    }
    /// A task with no memory left keeps its files, as Linux master's
    /// `task_dump_owner` asks its `exec_state`, which outlives the memory
    /// (6b1c66c9; root's in 7.0). So a reader of the task's own user finds
    /// the missing memory of `environ` (0400, `ESRCH`), while `maps` (0444)
    /// opens and reads nothing. One that is not dumpable has root's files,
    /// which that reader may not open (`EACCES`), and its directory (0555).
    #[test]
    fn a_task_without_memory_keeps_its_files() {
        let (mut k, mut t, m) = setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 117, [1000, 1000, 1000, 0, 0, 0]),
            0
        );
        // Dumpable again after the change of IDs (PR_SET_DUMPABLE), so a
        // task with memory owns its files.
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [4, 1, 0, 0, 0, 0]), 0);
        let owner = |k: &mut Kernel, t: &mut Thread, path: &str| {
            m.write(GuestAddr(DATA), format!("{path}\0").as_bytes())
                .unwrap();
            assert_eq!(
                syscall(k, t, &m, 4, [DATA, DATA + 512, 0, 0, 0, 0]),
                0,
                "{path}"
            );
            let mut uid = [0; 4];
            m.read(GuestAddr(DATA + 512 + 28), &mut uid).unwrap();
            u32::from_le_bytes(uid)
        };
        let eacces = Err(Errno::EACCES.to_syscall_return());
        let esrch = Err(Errno(3).to_syscall_return());
        let empty = Ok(Vec::new());
        // A gone leader: its process runs on with another thread.
        let (leader, lt, _lm) = fork(&mut k, &mut t, &m);
        let pid = lt.tid;
        assert_eq!(owner(&mut k, &mut t, &format!("/proc/{pid}/environ")), 1000);
        assert!(read(&mut k, &mut t, &m, &format!("/proc/{pid}/environ")).is_ok());
        leader.group.register(42, Arc::new(SignalInbox::default()));
        leader.abandon_thread(pid);
        // A zombie process.
        let (mut zombie, mut zt, zm) = fork(&mut k, &mut t, &m);
        finish(&mut zombie, &mut zt, &zm, ExitStatus::Exited(0));
        // And one that ended undumpable.
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [4, 0, 0, 0, 0, 0]), 0);
        let (mut secret, mut st, sm) = fork(&mut k, &mut t, &m);
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [4, 1, 0, 0, 0, 0]), 0);
        finish(&mut secret, &mut st, &sm, ExitStatus::Exited(0));
        for (dir, uid, refused) in [
            (format!("/proc/{pid}"), 1000, &esrch),
            (format!("/proc/{pid}/task/{pid}"), 1000, &esrch),
            (format!("/proc/{}", zt.tid), 1000, &esrch),
            (format!("/proc/{}", st.tid), 0, &eacces),
        ] {
            assert_eq!(owner(&mut k, &mut t, &dir), 1000, "{dir}");
            for file in ["environ", "auxv", "pagemap", "maps", "status"] {
                assert_eq!(
                    owner(&mut k, &mut t, &format!("{dir}/{file}")),
                    uid,
                    "{dir}/{file}"
                );
            }
            for file in ["environ", "auxv", "pagemap", "mem"] {
                let path = format!("{dir}/{file}");
                assert_eq!(&read(&mut k, &mut t, &m, &path), refused, "{path}");
            }
            // KSM's (0400) open without memory, and are empty.
            for file in ["ksm_merging_pages", "ksm_stat"] {
                let path = format!("{dir}/{file}");
                assert_eq!(owner(&mut k, &mut t, &path), uid, "{path}");
                let expected = if uid == 1000 { &empty } else { &eacces };
                assert_eq!(&read(&mut k, &mut t, &m, &path), expected, "{path}");
            }
            assert_eq!(
                read(&mut k, &mut t, &m, &format!("{dir}/maps")),
                Ok(Vec::new())
            );
        }
    }
    /// `status` shows the credentials of the task its directory names, as
    /// Linux's `proc_pid_status`: the leader's for the process, and a
    /// thread's own under `task`, after that thread alone dropped its
    /// effective capabilities.
    #[test]
    fn status_shows_the_leader_s_credentials_and_a_thread_s_its_own() {
        let (mut k, mut t, m) = setup();
        let pid = k.process.pid;
        let cap_eff = |text: Vec<u8>| {
            let text = String::from_utf8(text).unwrap();
            let line = text.lines().find(|l| l.starts_with("CapEff:")).unwrap();
            u64::from_str_radix(line.trim_start_matches("CapEff:\t"), 16).unwrap()
        };
        let leader = cap_eff(read(&mut k, &mut t, &m, "/proc/self/status").unwrap());
        assert_ne!(leader, 0);
        let mut thread = k.group.public(pid).unwrap();
        thread.credentials.effective = 0;
        k.processes.hand_out(42);
        k.group.register(42, Arc::new(SignalInbox::default()));
        k.group.publish(42, thread);
        for path in [
            "/proc/self/status".to_owned(),
            format!("/proc/{pid}/task/{pid}/status"),
        ] {
            assert_eq!(
                cap_eff(read(&mut k, &mut t, &m, &path).unwrap()),
                leader,
                "{path}"
            );
        }
        let own = format!("/proc/{pid}/task/42/status");
        assert_eq!(cap_eff(read(&mut k, &mut t, &m, &own).unwrap()), 0);
    }
    /// A name of `map_files` that is a range is `ESRCH` in a task that has
    /// no memory left, a zombie or a leader that ended before its threads,
    /// as Linux master's `proc_map_files_lookup` asks `mm_access`
    /// (6650527444da), where 7.0 finds no mapping (`ENOENT`): so this is not
    /// compared with the CI's native kernel. Another name is `ENOENT` before
    /// that, and the directory is empty.
    #[test]
    fn a_range_of_map_files_is_esrch_without_memory() {
        let (mut k, mut t, m) = setup();
        let (leader, lt, _lm) = fork(&mut k, &mut t, &m);
        leader.group.register(42, Arc::new(SignalInbox::default()));
        let (mut zombie, mut zt, zm) = fork(&mut k, &mut t, &m);
        let esrch = Errno(3).to_syscall_return();
        let enoent = Errno::ENOENT.to_syscall_return();
        for pid in [lt.tid, zt.tid] {
            let mut look = |name: &str, expected: u64| {
                let path = format!("/proc/{pid}/map_files/{name}\0");
                m.write(GuestAddr(DATA), path.as_bytes()).unwrap();
                // stat, lstat, readlink and open.
                for (n, a) in [(4, 0), (6, 0), (89, 64), (2, 0)] {
                    let args = [DATA, if n == 2 { 0 } else { DATA + 512 }, a, 0, 0, 0];
                    assert_eq!(syscall(&mut k, &mut t, &m, n, args), expected, "{n} {path}");
                }
            };
            // No mapping of a file is there while it has memory.
            look("1000-2000", enoent);
            look("name", enoent);
            if pid == lt.tid {
                leader.abandon_thread(pid);
            } else {
                finish(&mut zombie, &mut zt, &zm, ExitStatus::Exited(0));
            }
            look("1000-2000", esrch);
            look("name", enoent);
        }
    }
    /// A link of `map_files` of a mapping whose file is an inode of no type,
    /// a ring of `io_uring` or AIO or a BPF map, leads to that inode: `stat`
    /// gives it, `O_PATH` opens it, and any other open is `ENXIO`, as the
    /// inode has none (`no_open`), or `ENOTDIR` for a directory.
    #[test]
    fn map_files_links_of_rings_and_bpf_maps_lead_to_their_inodes() {
        let (mut k, mut t, m) = setup();
        m.write(GuestAddr(DATA), &[0; 256]).unwrap();
        let ring = syscall(&mut k, &mut t, &m, 425, [4, DATA, 0, 0, 0, 0]);
        let sqes = syscall(&mut k, &mut t, &m, 9, [0, 4096, 3, 1, ring, 0x1000_0000]);
        m.write_u64(GuestAddr(DATA), 0).unwrap();
        assert_eq!(syscall(&mut k, &mut t, &m, 206, [1, DATA, 0, 0, 0, 0]), 0);
        let aio = m.read_u64(GuestAddr(DATA)).unwrap();
        // BPF_MAP_CREATE of an array of one 8-byte value, BPF_F_MMAPABLE.
        m.write(GuestAddr(DATA), &[0; 256]).unwrap();
        for (i, word) in [2u32, 4, 8, 1, 1024].into_iter().enumerate() {
            let at = GuestAddr(DATA + 4 * i as u64);
            m.write(at, &word.to_le_bytes()).unwrap();
        }
        let map = syscall(&mut k, &mut t, &m, 321, [0, DATA, 128, 0, 0, 0]);
        let values = syscall(&mut k, &mut t, &m, 9, [0, 4096, 3, 1, map, 0]);
        for (at, name, size, fd) in [
            (sqes, "anon_inode:[io_uring]", 0, Some(ring)),
            (aio, "/[aio] (deleted)", 4096, None),
            (values, "anon_inode:bpf-map", 0, Some(map)),
        ] {
            let vma = m.view().vma_from(at).unwrap();
            assert_eq!(vma.start, at, "{name}");
            let put = |path: &str| m.write(GuestAddr(DATA), path.as_bytes()).unwrap();
            let stat = |k: &mut Kernel, t: &mut Thread, n: u64, what: u64| {
                assert_eq!(syscall(k, t, &m, n, [what, DATA + 512, 0, 0, 0, 0]), 0);
                let mut found = [0; 56];
                m.read(GuestAddr(DATA + 512), &mut found).unwrap();
                found
            };
            put(&format!(
                "/proc/self/map_files/{:x}-{:x}\0",
                vma.start, vma.end
            ));
            let found = stat(&mut k, &mut t, 4, DATA);
            let word = |at: usize| u64::from_le_bytes(found[at..at + 8].try_into().unwrap());
            assert_eq!(
                (word(16), word(24) as u32, word(48)),
                (1, 0o600, size),
                "{name}"
            );
            assert_eq!(vma.identity, (word(0), word(8)), "{name}");
            // The same inode as the descriptor's that it was mapped from.
            if let Some(fd) = fd {
                assert_eq!(stat(&mut k, &mut t, 5, fd), found, "{name}");
            }
            for (flags, expected) in [(0, 6), (1, 6), (2, 6), (0o200_000, 20)] {
                assert_eq!(
                    syscall(&mut k, &mut t, &m, 2, [DATA, flags, 0, 0, 0, 0]),
                    Errno(expected).to_syscall_return(),
                    "{name} {flags:o}"
                );
            }
            let path = syscall(&mut k, &mut t, &m, 2, [DATA, 0o10_000_000, 0, 0, 0, 0]);
            assert!(path < 1024, "{name}");
            assert_eq!(stat(&mut k, &mut t, 5, path), found, "{name}");
            put(&format!("/proc/self/fd/{path}\0"));
            let n = syscall(&mut k, &mut t, &m, 89, [DATA, DATA + 512, 64, 0, 0, 0]);
            let mut shown = vec![0; usize::try_from(n).unwrap()];
            m.read(GuestAddr(DATA + 512), &mut shown).unwrap();
            assert_eq!(shown, name.as_bytes());
        }
    }
    /// A link of `map_files` of shared anonymous memory or a System V
    /// segment leads to the memory's file, which reads, writes, maps and
    /// changes its size as any other, and lives on without the mapping.
    #[test]
    fn map_files_links_of_shared_memory_open_its_file() {
        let (mut k, mut t, m) = setup();
        let anon = syscall(&mut k, &mut t, &m, 9, [0, 8192, 3, 0x21, u64::MAX, 0]);
        // shmget(IPC_PRIVATE, 8192, 0600), shmat, and IPC_RMID.
        let id = syscall(&mut k, &mut t, &m, 29, [0, 8192, 0o1600, 0, 0, 0]);
        let segment = syscall(&mut k, &mut t, &m, 30, [id, 0, 0, 0, 0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 31, [id, 0, 0, 0, 0, 0]), 0);
        for (at, name) in [
            (anon, "/dev/zero (deleted)"),
            (segment, "/SYSV00000000 (deleted)"),
        ] {
            let vma = m.view().vma_from(at).unwrap();
            assert_eq!(vma.start, at, "{name}");
            let link = |at: u64| format!("/proc/self/map_files/{at:x}-{:x}\0", at + 8192);
            let put = |path: &str| m.write(GuestAddr(DATA), path.as_bytes()).unwrap();
            let mut call = |n: u64, a: [u64; 4]| {
                let [a, b, c, d] = a;
                syscall(&mut k, &mut t, &m, n, [a, b, c, d, 0, 0])
            };
            let word = |at: u64| m.read_u64(GuestAddr(DATA + 512 + at)).unwrap();
            put(&link(at));
            assert_eq!(call(4, [DATA, DATA + 512, 0, 0]), 0, "{name}");
            let inode = word(8);
            assert_eq!(inode, vma.identity.1, "{name}");
            let (mode, size) = (word(24) as u32, word(48));
            assert_eq!((word(16), mode, size), (0, 0o100_777, 8192), "{name}");
            assert_eq!(
                call(2, [DATA, 0o200_000, 0, 0]),
                Errno::ENOTDIR.to_syscall_return()
            );
            for flags in [0, 1, 2, 0o10_000_000] {
                put(&link(at));
                let fd = call(2, [DATA, flags, 0, 0]);
                assert!(fd < 1024, "{name} {flags:o}: {fd:#x}");
                assert_eq!(call(5, [fd, DATA + 512, 0, 0]), 0);
                assert_eq!((word(8), word(48)), (inode, 8192), "{name}");
                put(&format!("/proc/self/fd/{fd}\0"));
                let n = call(89, [DATA, DATA + 512, 64, 0]);
                let mut shown = vec![0; usize::try_from(n).unwrap()];
                m.read(GuestAddr(DATA + 512), &mut shown).unwrap();
                assert_eq!(shown, name.as_bytes());
                assert_eq!(call(3, [fd, 0, 0, 0]), 0);
            }
            // What the mapping stores the file reads, and what the file
            // writes the mapping sees, on a page nothing touched before too.
            put(&link(at));
            let fd = call(2, [DATA, 2, 0, 0]);
            m.write_u64(GuestAddr(at + 8), 0x1111).unwrap();
            assert_eq!(call(17, [fd, DATA + 512, 8, 8]), 8, "{name}");
            assert_eq!(word(0), 0x1111, "{name}");
            m.write_u64(GuestAddr(DATA + 512), 0x2222).unwrap();
            assert_eq!(call(18, [fd, DATA + 512, 8, 4096]), 8, "{name}");
            assert_eq!(m.read_u64(GuestAddr(at + 4096)).unwrap(), 0x2222, "{name}");
            // Read past the end, and at the position.
            assert_eq!(call(17, [fd, DATA + 512, 8, 8192]), 0, "{name}");
            assert_eq!(call(8, [fd, 4096, 0, 0]), 4096);
            assert_eq!(call(0, [fd, DATA + 512, 8, 0]), 8);
            assert_eq!((word(0), call(8, [fd, 0, 1, 0])), (0x2222, 4104), "{name}");
            // Its own mappings, shared and private.
            let mut map = |flags: u64| syscall(&mut k, &mut t, &m, 9, [0, 8192, 3, flags, fd, 0]);
            let (shared, private) = (map(1), map(2));
            assert_eq!(m.read_u64(GuestAddr(shared + 8)).unwrap(), 0x1111, "{name}");
            assert_eq!(
                m.read_u64(GuestAddr(private + 8)).unwrap(),
                0x1111,
                "{name}"
            );
            m.write_u64(GuestAddr(shared + 16), 0x3333).unwrap();
            m.write_u64(GuestAddr(private + 24), 0x4444).unwrap();
            assert_eq!(m.read_u64(GuestAddr(at + 16)).unwrap(), 0x3333, "{name}");
            assert_eq!(m.read_u64(GuestAddr(at + 24)).unwrap(), 0, "{name}");
            // A futex in either mapping of the memory is the same.
            assert_eq!(
                m.shared_offset(GuestAddr(shared + 16)),
                m.shared_offset(GuestAddr(at + 16)),
                "{name}"
            );
            let again = m.view().vma_from(shared).unwrap();
            assert_eq!(again.identity.1, inode, "{name}");
            assert_eq!(
                again.file.unwrap().name.as_deref(),
                Some(name.as_bytes()),
                "{name}"
            );
            let mut call = |n: u64, a: [u64; 4]| {
                let [a, b, c, d] = a;
                syscall(&mut k, &mut t, &m, n, [a, b, c, d, 0, 0])
            };
            // The new mapping's link leads to the same file.
            put(&link(shared));
            assert_eq!(call(4, [DATA, DATA + 512, 0, 0]), 0, "{name}");
            assert_eq!((word(8), word(48)), (inode, 8192), "{name}");
            // F_GET_SEALS: F_SEAL_SEAL, as any shmem file not made to be
            // sealed.
            assert_eq!(call(72, [fd, 1034, 0, 0]), 1, "{name}");
            // The memory stays with the descriptor alone.
            for at in [shared, private] {
                assert_eq!(call(11, [at, 8192, 0, 0]), 0);
            }
            if at == anon {
                assert_eq!(call(11, [at, 8192, 0, 0]), 0);
            } else {
                assert_eq!(call(67, [at, 0, 0, 0]), 0);
            }
            assert_eq!(call(17, [fd, DATA + 512, 8, 16]), 8, "{name}");
            assert_eq!(word(0), 0x3333, "{name}");
            // ftruncate and a write past the end.
            assert_eq!(call(77, [fd, 12, 0, 0]), 0, "{name}");
            assert_eq!(call(18, [fd, DATA + 512, 8, 32]), 8, "{name}");
            assert_eq!(call(5, [fd, DATA + 512, 0, 0]), 0);
            assert_eq!(word(48), 40, "{name}");
            assert_eq!(call(17, [fd, DATA + 512, 8, 16]), 8, "{name}");
            assert_eq!(word(0), 0, "{name}");
            assert_eq!(call(3, [fd, 0, 0, 0]), 0);
        }
    }
    /// The links of huge page mappings lead to files of hugetlbfs, private,
    /// shared or a System V segment's, that read as holes.
    #[test]
    fn map_files_links_of_huge_pages_open_their_files() {
        const HUGE: u64 = 2 << 20;
        let (mut k, mut t, m) = setup();
        // MAP_NORESERVE | MAP_HUGETLB; IPC_CREAT | SHM_HUGETLB | SHM_NORESERVE.
        let map = |flags: u64| [0, HUGE, 3, 0x44000 | flags, u64::MAX, 0];
        let private = syscall(&mut k, &mut t, &m, 9, map(0x22));
        let shared = syscall(&mut k, &mut t, &m, 9, map(0x21));
        let id = syscall(&mut k, &mut t, &m, 29, [0, HUGE, 0o15600, 0, 0, 0]);
        let segment = syscall(&mut k, &mut t, &m, 30, [id, 0, 0, 0, 0, 0]);
        for (at, name, reserve) in [
            (
                private,
                "/anon_hugepage (deleted)",
                Errno::ENOMEM.to_syscall_return(),
            ),
            (
                shared,
                "/anon_hugepage (deleted)",
                Errno::ENOMEM.to_syscall_return(),
            ),
            (segment, "/SYSV00000000 (deleted)", 0),
        ] {
            let link = format!("/proc/self/map_files/{at:x}-{:x}\0", at + HUGE);
            m.write(GuestAddr(DATA), link.as_bytes()).unwrap();
            let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 2, 0, 0, 0, 0]);
            assert!(fd < 1024, "{name}: {fd:#x}");
            assert_eq!(
                syscall(&mut k, &mut t, &m, 8, [fd, 0, 2, 0, 0, 0]),
                HUGE,
                "{name}"
            );
            let own = format!("/proc/self/fd/{fd}\0");
            m.write(GuestAddr(DATA), own.as_bytes()).unwrap();
            let n = syscall(&mut k, &mut t, &m, 89, [DATA, DATA + 256, 256, 0, 0, 0]);
            let mut target = vec![0; n as usize];
            m.read(GuestAddr(DATA + 256), &mut target).unwrap();
            assert_eq!(target, name.as_bytes());
            m.write_u64(GuestAddr(DATA), 7).unwrap();
            let read = syscall(&mut k, &mut t, &m, 17, [fd, DATA, 8, 0, 0, 0]);
            assert_eq!((read, m.read_u64(GuestAddr(DATA)).unwrap()), (8, 0));
            let wrote = syscall(&mut k, &mut t, &m, 18, [fd, DATA, 8, 0, 0, 0]);
            assert_eq!(wrote, Errno::EINVAL.to_syscall_return(), "{name}");
            let again = syscall(&mut k, &mut t, &m, 9, [0, HUGE, 3, 1, fd, 0]);
            if reserve == 0 {
                assert_eq!(again % HUGE, 0, "{name}: {again:#x}");
            } else {
                assert_eq!(again, reserve, "{name}");
            }
            for size in [0, 2 * HUGE] {
                let set = syscall(&mut k, &mut t, &m, 77, [fd, size, 0, 0, 0, 0]);
                assert_eq!(
                    (set, syscall(&mut k, &mut t, &m, 8, [fd, 0, 2, 0, 0, 0])),
                    (0, size),
                    "{name}"
                );
            }
        }
    }
    /// Shared anonymous memory made shorter through its link has no page past
    /// the end in the mappings made before that, and zeros there once it
    /// grows again.
    #[test]
    fn shared_memory_made_shorter_ends_in_its_mappings() {
        let (mut k, mut t, m) = setup();
        let args = [0, 8192, 3, 0x21, u64::MAX, 0];
        let at = syscall(&mut k, &mut t, &m, 9, args);
        for page in [0, 4096] {
            m.write_u64(GuestAddr(at + page), 0x1111).unwrap();
            assert_eq!(m.read_u64(GuestAddr(at + page)).unwrap(), 0x1111);
        }
        let link = format!("/proc/self/map_files/{at:x}-{:x}\0", at + 8192);
        m.write(GuestAddr(DATA), link.as_bytes()).unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 2, 0, 0, 0, 0]);
        assert!(fd < 1024, "{fd:#x}");
        let mut resize = |size| syscall(&mut k, &mut t, &m, 77, [fd, size, 0, 0, 0, 0]);
        assert_eq!(m.read_u64(GuestAddr(at + 4096)).unwrap(), 0x1111);
        assert_eq!(resize(4096), 0);
        assert_eq!(m.read_u64(GuestAddr(at)).unwrap(), 0x1111);
        assert!(m.read_u64(GuestAddr(at + 4096)).unwrap_err().bus);
        assert!(m.write_u64(GuestAddr(at + 4096), 1).unwrap_err().bus);
        assert_eq!(resize(8192), 0);
        assert_eq!(m.read_u64(GuestAddr(at + 4096)).unwrap(), 0);
    }
    /// A System V segment made shorter through its link has no page past the
    /// end in the mappings made before that, and zeros there once it grows
    /// again; a new `shmat` maps what is there.
    #[test]
    fn a_segment_made_shorter_ends_in_its_mappings() {
        let (mut k, mut t, m) = setup();
        let id = syscall(&mut k, &mut t, &m, 29, [0, 8192, 0o1600, 0, 0, 0]);
        let at = syscall(&mut k, &mut t, &m, 30, [id, 0, 0, 0, 0, 0]);
        for page in [0, 4096] {
            m.write_u64(GuestAddr(at + page), 0x1111).unwrap();
        }
        let link = format!("/proc/self/map_files/{at:x}-{:x}\0", at + 8192);
        m.write(GuestAddr(DATA), link.as_bytes()).unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 2, 0, 0, 0, 0]);
        assert!(fd < 1024, "{fd:#x}");
        let mut resize = |size| syscall(&mut k, &mut t, &m, 77, [fd, size, 0, 0, 0, 0]);
        assert_eq!(resize(4096), 0);
        assert_eq!(m.read_u64(GuestAddr(at)).unwrap(), 0x1111);
        assert!(m.read_u64(GuestAddr(at + 4096)).is_err());
        assert!(m.write_u64(GuestAddr(at + 4096), 1).is_err());
        let short = syscall(&mut k, &mut t, &m, 30, [id, 0, 0, 0, 0, 0]);
        let vma = m.view().vma_from(short).unwrap();
        assert_eq!((vma.start, vma.end), (short, short + 4096));
        let mut resize = |size| syscall(&mut k, &mut t, &m, 77, [fd, size, 0, 0, 0, 0]);
        assert_eq!(resize(8192), 0);
        assert_eq!(m.read_u64(GuestAddr(at + 4096)).unwrap(), 0);
        for at in [at, short] {
            assert_eq!(syscall(&mut k, &mut t, &m, 67, [at, 0, 0, 0, 0, 0]), 0);
            assert!(m.read_u64(GuestAddr(at)).is_err());
        }
    }
    /// A reader whom the directory's mode lets open the `map_files` of a
    /// process it may not read, as root without `CAP_SYS_PTRACE`,
    /// `CAP_PERFMON` and `CAP_SYS_ADMIN` that of a root with them, lists `.` and `..` and is then `EACCES` each time, as
    /// `proc_map_files_readdir` asks `mm_access` after `dir_emit_dots`. One
    /// without memory lists nothing more.
    #[test]
    fn map_files_of_a_process_the_reader_may_not_read_lists_only_dots() {
        // CAP_SYS_PTRACE, CAP_SYS_ADMIN and CAP_PERFMON.
        const READERS: u64 = 1 << 19 | 1 << 21 | 1 << 38;
        let (mut k, mut t, m) = setup();
        let (mut child, mut ct, cm) = fork(&mut k, &mut t, &m);
        // MAP_SHARED | MAP_ANONYMOUS, a mapping of a file to list.
        let mapping = [0, PAGE_SIZE, 3, 0x21, u64::MAX, 0];
        assert_eq!(syscall(&mut child, &mut ct, &cm, 9, mapping) % PAGE_SIZE, 0);
        let path = format!("/proc/{}/map_files\0", ct.tid);
        m.write(GuestAddr(DATA), path.as_bytes()).unwrap();
        let eacces = Errno::EACCES.to_syscall_return();
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 0o200000, 0, 0, 0, 0]);
        assert!(fd < 1024, "{}", fd as i64);
        // How many bytes a call gives: `.` and `..` take 24 each.
        let list = |k: &mut Kernel, t: &mut Thread, room: u64| {
            syscall(k, t, &m, 217, [fd, DATA + 512, room, 0, 0, 0])
        };
        let all = t.state.credentials.effective;
        assert!(list(&mut k, &mut t, 1024) > 48);
        assert_eq!(syscall(&mut k, &mut t, &m, 8, [fd, 0, 0, 0, 0, 0]), 0);
        t.state.credentials.effective = all & !READERS;
        assert_eq!(list(&mut k, &mut t, 1024), 48);
        for room in [1024, 1024, 1] {
            assert_eq!(list(&mut k, &mut t, room), eacces, "{room}");
        }
        // One name at a time.
        assert_eq!(syscall(&mut k, &mut t, &m, 8, [fd, 0, 0, 0, 0, 0]), 0);
        assert_eq!(list(&mut k, &mut t, 24), 24);
        assert_eq!(list(&mut k, &mut t, 24), 24);
        assert_eq!(list(&mut k, &mut t, 24), eacces);
        // From there on once the reader may read it.
        t.state.credentials.effective = all;
        assert!((1..1024).contains(&list(&mut k, &mut t, 1024)));
        t.state.credentials.effective = all & !READERS;
        finish(&mut child, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(syscall(&mut k, &mut t, &m, 8, [fd, 0, 0, 0, 0, 0]), 0);
        assert_eq!(list(&mut k, &mut t, 1024), 48);
        assert_eq!(list(&mut k, &mut t, 1024), 0);
    }
    /// `CAP_PERFMON` or `CAP_SYS_ADMIN` in the first user namespace lets a
    /// reader without `CAP_SYS_PTRACE` see the memory of a process it may
    /// not trace, as `mm_access` lets it in read mode, but neither open its
    /// `mem` nor follow its links. `environ` asks for the effective
    /// capabilities as the others do, not the permitted ones.
    #[test]
    fn perfmon_and_admin_see_the_memory_of_a_process_the_reader_may_not_trace() {
        let (mut k, mut t, m) = setup();
        let (_child, ct, _cm) = fork(&mut k, &mut t, &m);
        let eacces = Errno::EACCES.to_syscall_return();
        let all = t.state.credentials.effective;
        let (trace, admin, perfmon) = (1 << 19, 1 << 21, 1 << 38);
        for (dropped, sees) in [
            (trace, true),
            (trace | admin, true),
            (trace | perfmon, true),
            (trace | admin | perfmon, false),
        ] {
            t.state.credentials.effective = all & !dropped;
            let mut open = |k: &mut Kernel, file: &str| {
                let path = format!("/proc/{}/{file}\0", ct.tid);
                m.write(GuestAddr(DATA), path.as_bytes()).unwrap();
                syscall(k, &mut t, &m, 2, [DATA, 0, 0, 0, 0, 0])
            };
            for file in [
                "environ",
                "auxv",
                "maps",
                "smaps",
                "smaps_rollup",
                "pagemap",
            ] {
                let fd = open(&mut k, file);
                assert_eq!(fd < 1024, sees, "{dropped:#x} {file}");
                assert!(sees || fd == eacces, "{dropped:#x} {file}");
            }
            // A range that is no mapping's.
            let missing = if sees {
                Errno::ENOENT.to_syscall_return()
            } else {
                eacces
            };
            assert_eq!(open(&mut k, "map_files/1000-2000"), missing, "{dropped:#x}");
            for file in ["mem", "exe", "cwd", "fdinfo"] {
                assert_eq!(open(&mut k, file), eacces, "{dropped:#x} {file}");
            }
            // process_madvise(MADV_COLD) of a page of its.
            t.state.credentials.effective = all;
            let pidfd = syscall(&mut k, &mut t, &m, 434, [ct.tid.into(), 0, 0, 0, 0, 0]);
            t.state.credentials.effective = all & !dropped;
            m.write_u64(GuestAddr(DATA), DATA).unwrap();
            m.write_u64(GuestAddr(DATA + 8), PAGE_SIZE).unwrap();
            let advised = syscall(&mut k, &mut t, &m, 440, [pidfd, DATA, 1, 20, 0, 0]);
            assert_eq!(
                advised,
                if sees { PAGE_SIZE } else { eacces },
                "{dropped:#x}"
            );
        }
    }
    /// `smaps_rollup` sums every VMA under one `[rollup]` line, for the
    /// reader's own process and another's, and its open is `ESRCH` once the
    /// other has no memory left, as Linux's `smaps_rollup_open` finds no
    /// `mm`.
    #[test]
    fn smaps_rollup_sums_the_vmas_and_is_esrch_without_memory() {
        let (mut k, mut t, m) = setup();
        let own = String::from_utf8(read(&mut k, &mut t, &m, "/proc/self/smaps_rollup").unwrap())
            .unwrap();
        assert!(own.lines().next().unwrap().ends_with(" [rollup]"), "{own}");
        assert!(
            own.contains("\nPss_Anon:") && own.ends_with(" kB\n"),
            "{own}"
        );
        let (mut zombie, mut zt, zm) = fork(&mut k, &mut t, &m);
        let path = format!("/proc/{}/smaps_rollup", zt.tid);
        assert!(read(&mut k, &mut t, &m, &path).is_ok());
        finish(&mut zombie, &mut zt, &zm, ExitStatus::Exited(0));
        assert_eq!(
            read(&mut k, &mut t, &m, &path),
            Err(Errno(3).to_syscall_return())
        );
    }
    /// A zombie keeps its `pid` and `user` links until it is reaped, as
    /// Linux's `pidns_get` and `userns_get` take them from its PID and
    /// credentials, while the others and `pid_for_children`, which need the
    /// `nsproxy` it gave up, are gone.
    #[test]
    fn a_zombie_keeps_its_pid_and_user_namespace_links() {
        let (mut k, mut t, m) = setup();
        let link = |k: &mut Kernel, t: &mut Thread, path: &str| {
            m.write(GuestAddr(DATA), format!("{path}\0").as_bytes())
                .unwrap();
            let n = syscall(k, t, &m, 89, [DATA, DATA + 1024, 256, 0, 0, 0]);
            if n >= 1 << 20 {
                return Err(n);
            }
            let mut target = vec![0; n as usize];
            m.read(GuestAddr(DATA + 1024), &mut target).unwrap();
            Ok::<_, u64>(target)
        };
        let (mut zombie, mut zt, zm) = fork(&mut k, &mut t, &m);
        finish(&mut zombie, &mut zt, &zm, ExitStatus::Exited(0));
        let pid = zt.tid;
        for name in ["pid", "user"] {
            let own = link(&mut k, &mut t, &format!("/proc/self/ns/{name}"));
            assert!(own.is_ok(), "{name}");
            assert_eq!(link(&mut k, &mut t, &format!("/proc/{pid}/ns/{name}")), own);
        }
        let enoent = Err(Errno::ENOENT.to_syscall_return());
        for name in ["net", "mnt", "uts", "pid_for_children"] {
            let path = format!("/proc/{pid}/ns/{name}");
            assert_eq!(link(&mut k, &mut t, &path), enoent, "{path}");
        }
    }
    /// An undumpable process is readable only with `CAP_SYS_PTRACE` in the
    /// user namespace its program runs in (Linux's `task_still_dumpable`),
    /// not in the one its credentials moved to: after `unshare` of a user
    /// namespace, a child with every capability there may not open its
    /// parent's `maps` (0444, which only that check refuses), while the
    /// parent's, still dumpable, it may.
    #[test]
    fn an_undumpable_process_needs_cap_sys_ptrace_where_its_program_runs() {
        let (mut k, mut t, m) = setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 272, [0x1000_0000, 0, 0, 0, 0, 0]),
            0
        );
        let pid = k.process.pid;
        let path = format!("/proc/{pid}/maps");
        {
            let (mut child, mut ct, cm) = fork(&mut k, &mut t, &m);
            assert!(read(&mut child, &mut ct, &cm, &path).is_ok());
        }
        assert_eq!(syscall(&mut k, &mut t, &m, 157, [4, 0, 0, 0, 0, 0]), 0);
        let (mut child, mut ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(
            read(&mut child, &mut ct, &cm, &path),
            Err(Errno::EACCES.to_syscall_return())
        );
    }
    /// A leader that ended before its process's other threads has, as
    /// Linux's zombie leader after `exit_mm`, `exit_files` and `exit_fs`,
    /// no memory, descriptors or directories in its process's directory or
    /// its own under `task`, while its process runs on.
    #[test]
    fn a_leader_that_ended_first_has_no_memory_descriptors_or_directories() {
        let (mut k, mut t, m) = setup();
        let (child, ct, _cm) = fork(&mut k, &mut t, &m);
        let pid = ct.tid;
        let link = |k: &mut Kernel, t: &mut Thread, path: &str| {
            m.write(GuestAddr(DATA), format!("{path}\0").as_bytes())
                .unwrap();
            syscall(k, t, &m, 89, [DATA, DATA + 1024, 256, 0, 0, 0])
        };
        // While it runs, its process's directory shows what it holds.
        assert!(
            !read(&mut k, &mut t, &m, &format!("/proc/{pid}/maps"))
                .unwrap()
                .is_empty()
        );
        assert!(link(&mut k, &mut t, &format!("/proc/{pid}/cwd")) < 1 << 20);
        child.group.register(42, Arc::new(SignalInbox::default()));
        child.abandon_thread(pid);
        let enoent = Errno::ENOENT.to_syscall_return();
        for dir in [format!("/proc/{pid}"), format!("/proc/{pid}/task/{pid}")] {
            let stat = fields(&read(&mut k, &mut t, &m, &format!("{dir}/stat")).unwrap());
            assert_eq!(stat[0], "Z", "{dir}");
            // No mappings (vsize, rss), and no code or stack.
            assert_eq!(&stat[20..22], ["0", "0"], "{dir}");
            assert_eq!(&stat[23..26], ["0", "0", "0"], "{dir}");
            assert_eq!(
                read(&mut k, &mut t, &m, &format!("{dir}/maps")),
                Ok(Vec::new())
            );
            assert_eq!(
                read(&mut k, &mut t, &m, &format!("{dir}/cmdline")),
                Ok(Vec::new())
            );
            assert_eq!(
                read(&mut k, &mut t, &m, &format!("{dir}/environ")),
                Err(Errno(3).to_syscall_return())
            );
            assert_eq!(link(&mut k, &mut t, &format!("{dir}/cwd")), enoent, "{dir}");
            assert_eq!(
                link(&mut k, &mut t, &format!("{dir}/root")),
                enoent,
                "{dir}"
            );
            assert_eq!(
                link(&mut k, &mut t, &format!("{dir}/fd/0")),
                enoent,
                "{dir}"
            );
            assert_eq!(
                link(&mut k, &mut t, &format!("{dir}/ns/net")),
                enoent,
                "{dir}"
            );
            // Its PID and user namespaces come from its PID and credentials.
            assert!(
                link(&mut k, &mut t, &format!("{dir}/ns/user")) < 1 << 20,
                "{dir}"
            );
            assert!(
                link(&mut k, &mut t, &format!("{dir}/ns/pid")) < 1 << 20,
                "{dir}"
            );
            let status = read(&mut k, &mut t, &m, &format!("{dir}/status")).unwrap();
            let status = String::from_utf8(status).unwrap();
            assert!(status.contains("\nFDSize:\t0\n"), "{status}");
            assert!(
                !status.contains("\nVmRSS:") && !status.contains("\nUmask:"),
                "{status}"
            );
            assert_eq!(
                read(&mut k, &mut t, &m, &format!("{dir}/statm")).unwrap(),
                b"0 0 0 0 0 0 0\n"
            );
        }
    }
}
/// A new task's kernel entry is its parent's in the call that made it, as
/// Linux's `copy_thread` copies `pt_regs`: what `/proc/<pid>/syscall` of a
/// child shows before it enters the kernel itself.
#[test]
fn a_child_starts_with_the_entry_of_the_call_that_made_it() {
    let (mut k, mut t, m) = setup();
    let (child, _, _) = fork(&mut k, &mut t, &m);
    let entry = child.inbox.entry();
    assert_eq!(entry.number, 57);
    assert_eq!(entry, k.inbox.entry());
}
mod mount_namespace_end {
    use super::*;
    type Process = (Box<Kernel>, Thread, Arc<AddressSpace>);
    fn spawn(k: &mut Kernel, t: &mut Thread, m: &AddressSpace) -> Process {
        let number = syscall(k, t, m, 57, [0; 6]);
        assert!(number < 1 << 20, "{}", number as i64);
        let (mut child, thread) = k.take_child().unwrap();
        let memory = child.take_spawn_memory().unwrap();
        (child, thread, memory)
    }
    /// The masks and pids of the events a read of `fan` gives.
    fn events(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fan: u64) -> Vec<(u64, i32)> {
        let n = syscall(k, t, m, 0, [fan, DATA + 1024, 2048, 0, 0, 0]);
        if n as i64 <= 0 {
            assert_eq!(n, Errno::EAGAIN.to_syscall_return());
            return Vec::new();
        }
        let mut bytes = vec![0; n as usize];
        m.read(GuestAddr(DATA + 1024), &mut bytes).unwrap();
        let mut out = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let event = &bytes[at..];
            let len = u32::from_le_bytes(event[..4].try_into().unwrap()) as usize;
            out.push((
                u64::from_le_bytes(event[8..16].try_into().unwrap()),
                i32::from_le_bytes(event[20..24].try_into().unwrap()),
            ));
            at += len;
        }
        out
    }
    #[test]
    fn a_namespace_that_ends_with_its_last_process_names_that_process() {
        const DETACH: u64 = 0x200_0000;
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = spawn(&mut k, &mut t, &m);
        // unshare(CLONE_NEWNS).
        assert_eq!(
            syscall(&mut c, &mut ct, &cm, 272, [0x2_0000, 0, 0, 0, 0, 0]),
            0
        );
        let table = Arc::downgrade(&c.files.mount_table());
        // FAN_REPORT_MNT | FAN_NONBLOCK, and FAN_MARK_ADD | FAN_MARK_MNTNS
        // on the child's namespace.
        let fan = syscall(&mut k, &mut t, &m, 300, [0x4002, 0, 0, 0, 0, 0]);
        assert!((fan as i64) >= 0);
        let path = format!("/proc/{}/ns/mnt\0", ct.tid);
        m.write(GuestAddr(DATA), path.as_bytes()).unwrap();
        let at = (-100i64) as u64;
        let mark = syscall(&mut k, &mut t, &m, 301, [fan, 0x111, DETACH, at, DATA, 0]);
        assert_eq!(mark, 0);
        assert!(events(&mut k, &mut t, &m, fan).is_empty());
        // The namespace ends as the child exits, before any wait, and each
        // of its mounts goes as the child's doing.
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(table.strong_count(), 0);
        let seen = events(&mut k, &mut t, &m, fan);
        // The copy has the parent's mounts, and one below its root.
        assert_eq!(seen.len(), 1 + k.files.fs().mounts().len(), "{seen:?}");
        let child = i32::try_from(ct.tid).unwrap();
        assert!(
            seen.iter().all(|&event| event == (DETACH, child)),
            "{seen:?}"
        );
        assert!(syscall(&mut k, &mut t, &m, 61, [u64::MAX, 0, 0, 0, 0, 0]) as i64 > 0);
        assert!(events(&mut k, &mut t, &m, fan).is_empty());
    }
}
mod proc_names {
    use super::*;
    use paludarium_host::HostFs;

    const PATH: u64 = DATA + 0x100;
    const OTHER: u64 = DATA + 0x200;
    const BUF: u64 = DATA + 0x400;

    /// A kernel over a filesystem that has a /proc of its own, as the host's is
    /// with `--mount /:/`: system files, names in a process's directory, a
    /// directory and a symbolic link paludarium does not make.
    fn planted() -> (Kernel, Thread, AddressSpace) {
        let (k, t, m) = setup();
        let fs = paludarium_vfs::MemFs::new();
        for d in [
            "/proc",
            "/proc/sys",
            "/proc/sys/vm",
            "/proc/sys/kernel",
            "/proc/self",
            "/proc/1",
            "/proc/tty",
        ] {
            fs.mkdir(d.as_bytes(), 0o755).unwrap();
        }
        for f in [
            "/proc/interrupts",
            "/proc/sys/vm/swappiness",
            "/proc/sys/kernel/planted",
            "/proc/self/stack",
            "/proc/1/stack",
            "/proc/tty/drivers",
        ] {
            fs.open(f.as_bytes(), 0o102, 0o644)
                .unwrap()
                .write(b"host\n")
                .unwrap();
        }
        fs.symlink(b"/etc", b"/proc/plink").unwrap();
        (k.with_file_system(Arc::new(fs)), t, m)
    }

    fn call(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        n: u64,
        path: &str,
        a: [u64; 3],
    ) -> i64 {
        m.write(GuestAddr(PATH), format!("{path}\0").as_bytes())
            .unwrap();
        syscall(k, t, m, n, [PATH, a[0], a[1], a[2], 0, 0]) as i64
    }

    fn names(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, dir: &str) -> Vec<String> {
        let fd = call(k, t, m, 2, dir, [0o200000, 0, 0]);
        assert!(fd >= 0, "{dir}: {fd}");
        let mut names = Vec::new();
        loop {
            let n = syscall(k, t, m, 217, [fd as u64, BUF, 0x300, 0, 0, 0]) as i64;
            assert!(n >= 0, "{dir}: {n}");
            if n == 0 {
                break;
            }
            let mut buf = vec![0; n as usize];
            m.read(GuestAddr(BUF), &mut buf).unwrap();
            let mut at = 0;
            while at < buf.len() {
                let len = usize::from(u16::from_le_bytes([buf[at + 16], buf[at + 17]]));
                let name = &buf[at + 19..at + len];
                let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                names.push(String::from_utf8_lossy(&name[..end]).into_owned());
                at += len;
            }
        }
        syscall(k, t, m, 3, [fd as u64, 0, 0, 0, 0, 0]);
        names
    }

    #[test]
    fn a_name_paludarium_does_not_make_is_enoent_whatever_the_filesystem_has() {
        let (mut k, mut t, m) = planted();
        m.write(GuestAddr(OTHER), b"user.x\0").unwrap();
        for path in [
            "/proc/interrupts",
            "/proc/sys/vm/swappiness",
            "/proc/sys/kernel/planted",
            "/proc/self/stack",
            "/proc/1/stack",
            "/proc/tty",
            "/proc/tty/drivers",
            "/proc/plink",
            "/proc/interrupts/x",
        ] {
            let k = &mut k;
            let t = &mut t;
            assert_eq!(call(k, t, &m, 4, path, [BUF, 0, 0]), -2, "stat {path}");
            assert_eq!(call(k, t, &m, 6, path, [BUF, 0, 0]), -2, "lstat {path}");
            assert_eq!(call(k, t, &m, 21, path, [0, 0, 0]), -2, "access {path}");
            assert_eq!(
                call(k, t, &m, 89, path, [BUF, 64, 0]),
                -2,
                "readlink {path}"
            );
            assert_eq!(call(k, t, &m, 2, path, [0, 0, 0]), -2, "open {path}");
            assert_eq!(call(k, t, &m, 80, path, [0, 0, 0]), -2, "chdir {path}");
            assert_eq!(call(k, t, &m, 76, path, [0, 0, 0]), -2, "truncate {path}");
            assert_eq!(
                call(k, t, &m, 191, path, [OTHER, BUF, 64]),
                -2,
                "getxattr {path}"
            );
        }
        m.write(GuestAddr(OTHER), b"/proc/renamed\0").unwrap();
        for path in [
            "/proc/interrupts",
            "/proc/newdir",
            "/proc/self/newdir",
            "/proc/sys/newdir",
        ] {
            let k = &mut k;
            let t = &mut t;
            assert_eq!(call(k, t, &m, 83, path, [0o755, 0, 0]), -2, "mkdir {path}");
            assert_eq!(
                call(k, t, &m, 2, path, [0o101, 0o644, 0]),
                -2,
                "creat {path}"
            );
            assert_eq!(call(k, t, &m, 87, path, [0, 0, 0]), -2, "unlink {path}");
            assert_eq!(call(k, t, &m, 84, path, [0, 0, 0]), -2, "rmdir {path}");
            assert_eq!(call(k, t, &m, 82, path, [OTHER, 0, 0]), -2, "rename {path}");
        }
        m.write(GuestAddr(OTHER), b"/etc\0").unwrap();
        for (n, call_name) in [(88, "symlink"), (86, "link")] {
            m.write(GuestAddr(PATH), b"/proc/made\0").unwrap();
            let r = syscall(&mut k, &mut t, &m, n, [OTHER, PATH, 0, 0, 0, 0]) as i64;
            assert_eq!(r, -2, "{call_name} /proc/made");
        }
        // What paludarium makes is there as before.
        let fd = call(&mut k, &mut t, &m, 2, "/proc/self/status", [0, 0, 0]);
        assert!(fd >= 0, "{fd}");
        assert_eq!(
            call(
                &mut k,
                &mut t,
                &m,
                4,
                "/proc/sys/kernel/version",
                [BUF, 0, 0]
            ),
            0
        );
    }

    #[test]
    fn a_listing_of_proc_has_only_what_paludarium_makes() {
        let (mut k, mut t, m) = planted();
        let planted = [
            "interrupts",
            "plink",
            "tty",
            "stack",
            "swappiness",
            "planted",
        ];
        for dir in ["/proc", "/proc/self", "/proc/sys/vm", "/proc/sys/kernel"] {
            let names = names(&mut k, &mut t, &m, dir);
            assert!(names.len() > 2, "{dir}: {names:?}");
            for name in &names {
                let made = dir == "/proc/sys/kernel" && name == "version";
                assert!(
                    made || !planted.contains(&name.as_str()),
                    "{dir}: {name} in {names:?}"
                );
            }
        }
        assert_eq!(
            names(&mut k, &mut t, &m, "/proc/sys/vm"),
            [
                ".",
                "..",
                "admin_reserve_kbytes",
                "drop_caches",
                "max_map_count",
                "mmap_min_addr",
                "overcommit_kbytes",
                "overcommit_memory",
                "overcommit_ratio",
                "unprivileged_userfaultfd",
                "user_reserve_kbytes"
            ]
        );
    }
}
/// What a file owner, a pidfd or a `/proc` directory keeps of the task it
/// names ([`crate::processes::TaskRef`]): today's results once the task is
/// reaped, and, with its ID handed out again as a test does by itself,
/// nothing of the new task.
mod task_refs {
    use super::*;
    const AT_FDCWD: u64 = -100_i64 as u64;
    fn esrch() -> u64 {
        Errno(3).to_syscall_return()
    }
    fn enoent() -> u64 {
        Errno::ENOENT.to_syscall_return()
    }
    /// Opens `path` with `flags` from `dir` (`AT_FDCWD` for none).
    fn open_at(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        dir: u64,
        path: &str,
        flags: u64,
    ) -> u64 {
        m.write(GuestAddr(DATA), format!("{path}\0").as_bytes())
            .unwrap();
        syscall(k, t, m, 257, [dir, DATA, flags, 0, 0, 0])
    }
    /// Reaps child `pid` (`wait4`).
    fn reap(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, pid: u64) {
        assert_eq!(syscall(k, t, m, 61, [pid, 0, 0, 0, 0, 0]), pid);
    }
    #[test]
    fn an_id_is_in_use_until_reaped_and_a_groups_until_its_last_member_leaves() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let child = ct.tid;
        let held = k.processes.task_ref(child);
        assert!(k.processes.refers(held));
        // A zombie's ID is still its own.
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert!(k.processes.refers(held));
        reap(&mut k, &mut t, &m, u64::from(child));
        assert!(!k.processes.refers(held));
        assert!(!k.processes.refers(k.processes.task_ref(child)));
        // A leader reaped while its group has another member: the group's
        // ID stays in use until that member leaves the group.
        let (mut a, mut at, am) = fork(&mut k, &mut t, &m);
        let (b, bt, bm) = fork(&mut k, &mut t, &m);
        let (leader, member) = (u64::from(at.tid), u64::from(bt.tid));
        assert_eq!(syscall(&mut a, &mut at, &am, 109, [0, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 109, [member, leader, 0, 0, 0, 0]),
            0
        );
        let group = k.processes.task_ref(at.tid);
        finish(&mut a, &mut at, &am, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, leader);
        assert!(k.processes.refers(group));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 109, [member, member, 0, 0, 0, 0]),
            0
        );
        assert!(!k.processes.refers(group));
        drop((b, bm));
    }
    #[test]
    fn a_pidfd_names_nothing_once_its_id_is_reaped_or_handed_out_again() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let child = u64::from(ct.tid);
        let pidfd = syscall(&mut k, &mut t, &m, 434, [child, 0, 0, 0, 0, 0]);
        assert!(pidfd < 1024);
        assert_eq!(syscall(&mut k, &mut t, &m, 424, [pidfd, 0, 0, 0, 0, 0]), 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, child);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 424, [pidfd, 0, 0, 0, 0, 0]),
            esrch()
        );
        // The same number for a new task: the old pidfd is not its.
        let (other, ot, om) = fork(&mut k, &mut t, &m);
        let again = u64::from(ot.tid);
        let old = syscall(&mut k, &mut t, &m, 434, [again, 0, 0, 0, 0, 0]);
        k.processes.hand_out(ot.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 424, [old, 0, 0, 0, 0, 0]),
            esrch()
        );
        let new = syscall(&mut k, &mut t, &m, 434, [again, 0, 0, 0, 0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 424, [new, 0, 0, 0, 0, 0]), 0);
        drop((other, om));
    }
    #[test]
    fn a_file_owner_is_gone_once_its_id_is_reaped_or_handed_out_again() {
        let (mut k, mut t, m) = setup();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 22, [DATA + 512, 0, 0, 0, 0, 0]),
            0
        );
        let mut fds = [0; 8];
        m.read(GuestAddr(DATA + 512), &mut fds).unwrap();
        let reader = u64::from(u32::from_le_bytes(fds[..4].try_into().unwrap()));
        let owner = |k: &mut Kernel, t: &mut Thread| syscall(k, t, &m, 72, [reader, 9, 0, 0, 0, 0]);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let child = u64::from(ct.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [reader, 8, child, 0, 0, 0]),
            0
        );
        assert_eq!(owner(&mut k, &mut t), child);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, child);
        assert_eq!(owner(&mut k, &mut t), 0);
        let (other, ot, om) = fork(&mut k, &mut t, &m);
        let again = u64::from(ot.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 72, [reader, 8, again, 0, 0, 0]),
            0
        );
        assert_eq!(owner(&mut k, &mut t), again);
        k.processes.hand_out(ot.tid);
        assert_eq!(owner(&mut k, &mut t), 0);
        drop((other, om));
    }
    #[test]
    fn a_proc_directory_shows_nothing_once_its_task_is_reaped_or_handed_out_again() {
        const DIRECTORY: u64 = 0o200_000;
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let child = ct.tid;
        let dir = open_at(
            &mut k,
            &mut t,
            &m,
            AT_FDCWD,
            &format!("/proc/{child}"),
            DIRECTORY,
        );
        assert!(dir < 1024);
        let number = |k: &mut Kernel, t: &mut Thread, fd: u64| {
            assert_eq!(syscall(k, t, &m, 5, [fd, DATA + 512, 0, 0, 0, 0]), 0);
            m.read_u64(GuestAddr(DATA + 512 + 8)).unwrap()
        };
        let own = number(&mut k, &mut t, dir);
        assert_ne!(own, 0);
        let status = open_at(&mut k, &mut t, &m, dir, "status", 0);
        assert!(status < 1024);
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [status, 0, 0, 0, 0, 0]), 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, u64::from(child));
        // The walk may not search it (`proc_pid_permission`); a listing
        // finds no task (`proc_pident_readdir`).
        let esrch = Errno(3).to_syscall_return();
        assert_eq!(open_at(&mut k, &mut t, &m, dir, "status", 0), esrch);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 217, [dir, DATA + 512, 512, 0, 0, 0]),
            enoent()
        );
        // Its inode stays while it is open, by any way to it.
        assert_eq!(number(&mut k, &mut t, dir), own);
        m.write(GuestAddr(DATA), b".\0").unwrap();
        let at = [dir, DATA, DATA + 512, 0, 0, 0];
        if syscall(&mut k, &mut t, &m, 262, at) == 0 {
            assert_eq!(m.read_u64(GuestAddr(DATA + 512 + 8)).unwrap(), own);
        }
        // The same number for a new task: the old directory is not its,
        // and `..` does not lead out of it either.
        let (other, ot, om) = fork(&mut k, &mut t, &m);
        let again = ot.tid;
        let path = format!("/proc/{again}");
        let old = open_at(&mut k, &mut t, &m, AT_FDCWD, &path, DIRECTORY);
        k.processes.hand_out(again);
        assert_eq!(open_at(&mut k, &mut t, &m, old, "status", 0), esrch);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 217, [old, DATA + 512, 512, 0, 0, 0]),
            enoent()
        );
        assert_eq!(open_at(&mut k, &mut t, &m, old, "..", DIRECTORY), esrch);
        let renewed = open_at(&mut k, &mut t, &m, AT_FDCWD, &path, DIRECTORY);
        assert_ne!(number(&mut k, &mut t, renewed), number(&mut k, &mut t, old));
        let new = open_at(&mut k, &mut t, &m, AT_FDCWD, &format!("{path}/status"), 0);
        assert!(new < 1024);
        drop((other, om));
    }
}
mod id_reuse {
    use super::*;
    const AT_FDCWD: u64 = -100_i64 as u64;
    const NEWPID: u64 = 0x2000_0000;
    const PID_MAX: &str = "/proc/sys/kernel/pid_max";
    const LAST_PID: &str = "/proc/sys/kernel/ns_last_pid";
    fn e(error: Errno) -> u64 {
        error.to_syscall_return()
    }
    fn put_path(m: &AddressSpace, path: &str) {
        m.write(GuestAddr(DATA), format!("{path}\0").as_bytes())
            .unwrap();
    }
    /// What the file at `path` reads.
    fn read(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, path: &str) -> Vec<u8> {
        put_path(m, path);
        let fd = syscall(k, t, m, 2, [DATA, 0, 0, 0, 0, 0]);
        assert!(fd < 1024, "{path}: {}", fd as i64);
        let count = syscall(k, t, m, 0, [fd, DATA + 0x800, 64, 0, 0, 0]);
        assert!(count <= 64, "{path}: {}", count as i64);
        syscall(k, t, m, 3, [fd, 0, 0, 0, 0, 0]);
        let mut bytes = vec![0; count as usize];
        m.read(GuestAddr(DATA + 0x800), &mut bytes).unwrap();
        bytes
    }
    /// Writes `text` to the file at `path` in one write: the open's error
    /// or the write's result.
    fn write(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, path: &str, text: &str) -> u64 {
        put_path(m, path);
        let fd = syscall(k, t, m, 2, [DATA, 1, 0, 0, 0, 0]);
        if fd >= 1024 {
            return fd;
        }
        m.write(GuestAddr(DATA + 0x800), text.as_bytes()).unwrap();
        let r = syscall(k, t, m, 1, [fd, DATA + 0x800, text.len() as u64, 0, 0, 0]);
        syscall(k, t, m, 3, [fd, 0, 0, 0, 0, 0]);
        r
    }
    fn reap(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, pid: u64) {
        assert_eq!(syscall(k, t, m, 61, [pid, 0, 0, 0, 0, 0]), pid);
    }
    /// Hands out IDs in turn, keeping each in use, until `last` is.
    fn use_up_to(k: &Kernel, last: u32) {
        loop {
            let id = k.processes.allocate().unwrap();
            assert!(id <= last, "{id}");
            if id == last {
                return;
            }
        }
    }
    #[test]
    fn pid_max_starts_at_linux_s_highest_and_takes_301_up_to_it() {
        let (mut k, mut t, m) = setup();
        assert_eq!(read(&mut k, &mut t, &m, PID_MAX), b"4194304\n");
        for bad in ["300", "4194305", "-1", "x"] {
            assert_eq!(
                write(&mut k, &mut t, &m, PID_MAX, bad),
                e(Errno::EINVAL),
                "{bad}"
            );
        }
        assert_eq!(write(&mut k, &mut t, &m, PID_MAX, "301\n"), 4);
        assert_eq!(read(&mut k, &mut t, &m, PID_MAX), b"301\n");
        // `set_tid` takes numbers below it.
        let space = Arc::clone(&k.group.namespaces(1).pid);
        let root = crate::credentials::Credentials::default();
        assert_eq!(
            k.processes.allocate_in(&space, &[301], &root),
            Err(Errno::EINVAL)
        );
        assert_eq!(k.processes.allocate_in(&space, &[300], &root), Ok(300));
        // Only the namespace's root may write it.
        t.state.credentials.euid = 1000;
        t.state.credentials.effective = 0;
        assert_eq!(write(&mut k, &mut t, &m, PID_MAX, "400"), e(Errno::EACCES));
        assert_eq!(read(&mut k, &mut t, &m, PID_MAX), b"301\n");
    }
    #[test]
    fn a_freed_id_is_handed_out_again_from_300_below_pid_max() {
        let (mut k, mut t, m) = setup();
        assert_eq!(write(&mut k, &mut t, &m, PID_MAX, "302"), 3);
        use_up_to(&k, 299);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let child = u64::from(ct.tid);
        assert_eq!(child, 300);
        let pidfd = syscall(&mut k, &mut t, &m, 434, [child, 0, 0, 0, 0, 0]);
        assert!(pidfd < 1024);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 5, [pidfd, DATA + 0x400, 0, 0, 0, 0]),
            0
        );
        let inode = m.read_u64(GuestAddr(DATA + 0x400 + 8)).unwrap();
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, child);
        // 301 next, then from 300 again, the one freed, and then none.
        assert_eq!(k.processes.allocate(), Ok(301));
        let (other, ot, om) = fork(&mut k, &mut t, &m);
        assert_eq!(u64::from(ot.tid), child);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 424, [pidfd, 0, 0, 0, 0, 0]),
            e(Errno(3))
        );
        let new = syscall(&mut k, &mut t, &m, 434, [child, 0, 0, 0, 0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 424, [new, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 5, [new, DATA + 0x400, 0, 0, 0, 0]),
            0
        );
        assert_ne!(m.read_u64(GuestAddr(DATA + 0x400 + 8)).unwrap(), inode);
        assert_eq!(syscall(&mut k, &mut t, &m, 57, [0; 6]), e(Errno::EAGAIN));
        // `/proc/loadavg` shows the last handed out in turn.
        let loadavg = read(&mut k, &mut t, &m, "/proc/loadavg");
        assert!(
            loadavg.ends_with(b" 300\n"),
            "{}",
            String::from_utf8_lossy(&loadavg)
        );
        drop((other, om));
    }
    #[test]
    fn a_working_directory_in_a_task_s_proc_directory_finds_nothing_once_it_is_gone() {
        let (mut k, mut t, m) = setup();
        assert_eq!(write(&mut k, &mut t, &m, PID_MAX, "302"), 3);
        use_up_to(&k, 299);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        put_path(&m, &format!("/proc/{}", ct.tid));
        assert_eq!(syscall(&mut k, &mut t, &m, 80, [DATA, 0, 0, 0, 0, 0]), 0);
        put_path(&m, "status");
        assert!(syscall(&mut k, &mut t, &m, 257, [AT_FDCWD, DATA, 0, 0, 0, 0]) < 1024);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, u64::from(ct.tid));
        assert_eq!(k.processes.allocate(), Ok(301));
        // The same ID for a new task, whose directory it is not.
        let (other, ot, om) = fork(&mut k, &mut t, &m);
        assert_eq!(ot.tid, ct.tid);
        // The walk may not search it (`proc_pid_permission`), for `..` too,
        // and `getcwd` finds it taken out of the dentry cache.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 257, [AT_FDCWD, DATA, 0, 0, 0, 0]),
            e(Errno(3))
        );
        put_path(&m, "..");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 80, [DATA, 0, 0, 0, 0, 0]),
            e(Errno(3))
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 79, [DATA + 0x800, 64, 0, 0, 0, 0]),
            e(Errno::ENOENT)
        );
        drop((other, om));
    }
    /// Another process's rename moves a working directory and a root under
    /// the name, as `d_move` moves the dentry its `fs_struct` holds; an
    /// exchange moves those under either name.
    #[test]
    fn another_process_s_rename_moves_a_working_directory_and_a_root() {
        let (mut k, mut t, m) = setup();
        for dir in ["/tmp/rn-a", "/tmp/rn-a/b", "/tmp/rn-x"] {
            put_path(&m, dir);
            assert_eq!(
                syscall(&mut k, &mut t, &m, 83, [DATA, 0o755, 0, 0, 0, 0]),
                0
            );
        }
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        put_path(&cm, "/tmp/rn-a/b");
        assert_eq!(syscall(&mut c, &mut ct, &cm, 80, [DATA, 0, 0, 0, 0, 0]), 0);
        let (mut r, mut rt, rm) = fork(&mut k, &mut t, &m);
        put_path(&rm, "/tmp/rn-a");
        assert_eq!(syscall(&mut r, &mut rt, &rm, 161, [DATA, 0, 0, 0, 0, 0]), 0);
        put_path(&rm, "/b");
        assert_eq!(syscall(&mut r, &mut rt, &rm, 80, [DATA, 0, 0, 0, 0, 0]), 0);
        let rename = |k: &mut Kernel, t: &mut Thread, from: &str, to: &str, flags: u64| {
            put_path(&m, from);
            m.write(GuestAddr(DATA + 0x400), format!("{to}\0").as_bytes())
                .unwrap();
            let (cwd, new) = (AT_FDCWD, DATA + 0x400);
            assert_eq!(syscall(k, t, &m, 316, [cwd, DATA, cwd, new, flags, 0]), 0);
        };
        let getcwd = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace| {
            let n = syscall(k, t, m, 79, [DATA + 0x800, 64, 0, 0, 0, 0]);
            assert!(n < 64, "{}", n as i64);
            let mut cwd = vec![0; n as usize - 1];
            m.read(GuestAddr(DATA + 0x800), &mut cwd).unwrap();
            String::from_utf8(cwd).unwrap()
        };
        let rooted = rt.tid;
        let root = |k: &mut Kernel, t: &mut Thread| {
            put_path(&m, &format!("/proc/{rooted}/root"));
            let n = syscall(k, t, &m, 89, [DATA, DATA + 0x800, 64, 0, 0, 0]);
            assert!(n < 64, "{}", n as i64);
            let mut at = vec![0; n as usize];
            m.read(GuestAddr(DATA + 0x800), &mut at).unwrap();
            String::from_utf8(at).unwrap()
        };
        rename(&mut k, &mut t, "/tmp/rn-a", "/tmp/rn-c", 0);
        assert_eq!(getcwd(&mut c, &mut ct, &cm), "/tmp/rn-c/b");
        assert_eq!(root(&mut k, &mut t), "/tmp/rn-c");
        assert_eq!(getcwd(&mut r, &mut rt, &rm), "/b");
        rename(&mut k, &mut t, "/tmp/rn-c", "/tmp/rn-x", 2);
        assert_eq!(getcwd(&mut c, &mut ct, &cm), "/tmp/rn-x/b");
        assert_eq!(root(&mut k, &mut t), "/tmp/rn-x");
        // The chrooted process's lookups follow its root and directory.
        put_path(&rm, "/b/..");
        assert_eq!(syscall(&mut r, &mut rt, &rm, 80, [DATA, 0, 0, 0, 0, 0]), 0);
        assert_eq!(getcwd(&mut r, &mut rt, &rm), "/");
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, u64::from(ct.tid));
        finish(&mut r, &mut rt, &rm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, u64::from(rt.tid));
    }
    /// Below a process's directory, only its `task` is searched as the
    /// directory itself is (`proc_pid_permission`); the thread's directory,
    /// `fd` and the rest let the walk in, find no name, and lead up.
    #[test]
    fn directories_below_a_gone_task_s_proc_directory_are_walked_as_on_linux() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pid = ct.tid;
        let open = |k: &mut Kernel, t: &mut Thread, dir: u64, path: &str| {
            put_path(&m, path);
            syscall(k, t, &m, 257, [dir, DATA, 0o200_000, 0, 0, 0])
        };
        let mut dirs = Vec::new();
        for path in ["", "/task", &format!("/task/{pid}"), "/fd"] {
            let fd = open(&mut k, &mut t, AT_FDCWD, &format!("/proc/{pid}{path}"));
            assert!(fd < 1024, "{path}");
            dirs.push(fd);
        }
        put_path(&m, &format!("/proc/{pid}/fd"));
        assert_eq!(syscall(&mut k, &mut t, &m, 80, [DATA, 0, 0, 0, 0, 0]), 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, u64::from(pid));
        let (base, tasks, thread, fds) = (dirs[0], dirs[1], dirs[2], dirs[3]);
        let ns = format!("{pid}");
        for (dir, path, errno) in [
            (base, "fd", 3),
            (base, ".", 3),
            (tasks, &ns[..], 3),
            (tasks, "..", 3),
            (thread, "fd", 2),
            (thread, &format!("../{pid}"), 3),
            (thread, "./../.", 3),
            (fds, "0", 2),
            (fds, "../fd", 3),
            (AT_FDCWD, "0", 2),
            (AT_FDCWD, "../fd", 3),
        ] {
            let root = t.state.credentials.clone();
            assert_eq!(
                open(&mut k, &mut t, dir, path),
                e(Errno(errno)),
                "{dir} {path}"
            );
            // The same for a user, whose permissions are asked on the way.
            t.state.credentials.fsuid = 1000;
            t.state.credentials.euid = 1000;
            t.state.credentials.effective = 0;
            assert_eq!(
                open(&mut k, &mut t, dir, path),
                e(Errno(errno)),
                "{dir} {path} as a user"
            );
            t.state.credentials = root;
        }
        // `fd` stays in the dentry cache, as `proc_flush_pid` takes out only
        // the process's and its threads' directories.
        let n = syscall(&mut k, &mut t, &m, 79, [DATA + 0x800, 64, 0, 0, 0, 0]);
        let mut cwd = vec![0; n as usize];
        m.read(GuestAddr(DATA + 0x800), &mut cwd).unwrap();
        assert_eq!(cwd, format!("/proc/{pid}/fd\0").as_bytes());
    }
    /// The open `fd` directory of a task that is gone has no `stat`, but is a
    /// directory still to a `truncate` by its link: a row of the guest
    /// `attributes`.
    #[test]
    fn a_gone_task_s_fd_directory_is_one_to_truncate_by_its_link() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pid = ct.tid;
        put_path(&m, &format!("/proc/{pid}/fd"));
        let fd = syscall(&mut k, &mut t, &m, 257, [AT_FDCWD, DATA, 0, 0, 0, 0]);
        assert!(fd < 1024, "{fd}");
        for gone in [false, true] {
            if gone {
                finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
                reap(&mut k, &mut t, &m, u64::from(pid));
                let stat = syscall(&mut k, &mut t, &m, 5, [fd, DATA + 0x400, 0, 0, 0, 0]);
                assert_eq!(stat, e(Errno::ENOENT));
            }
            put_path(&m, &format!("/proc/self/fd/{fd}"));
            let size = syscall(&mut k, &mut t, &m, 76, [DATA, 0, 0, 0, 0, 0]);
            assert_eq!(size, e(Errno(21)), "gone: {gone}"); // EISDIR
        }
    }
    /// A file of a task that is gone, opened again by its link or, a
    /// directory, by `.`, tells its watch and that of the directory it was in: rows of
    /// the guest `made-events-more`.
    #[test]
    fn files_of_a_gone_task_opened_again_tell_their_watches() {
        const IN_NONBLOCK: u64 = 0o4000;
        const OPEN: u32 = 0x4000_0020;
        const CLOSE: u32 = 0x4000_0010;
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pid = ct.tid;
        let mut opened = Vec::new();
        for (path, above) in [
            (format!("/proc/{pid}/fd"), format!("/proc/{pid}")),
            (
                format!("/proc/{pid}/task/{pid}"),
                format!("/proc/{pid}/task"),
            ),
            (format!("/proc/{pid}/task"), format!("/proc/{pid}")),
            (format!("/proc/{pid}/net/unix"), format!("/proc/{pid}/net")),
        ] {
            let watches = [&path, &above].map(|path| {
                let on = syscall(&mut k, &mut t, &m, 294, [IN_NONBLOCK, 0, 0, 0, 0, 0]);
                put_path(&m, path);
                let watch = syscall(&mut k, &mut t, &m, 254, [on, DATA, 0x30, 0, 0, 0]);
                assert_eq!(watch, 1, "{path}");
                on
            });
            put_path(&m, &path);
            let fd = syscall(&mut k, &mut t, &m, 257, [AT_FDCWD, DATA, 0, 0, 0, 0]);
            assert!(fd < 1024, "{path}");
            opened.push((path, fd, watches));
        }
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, u64::from(pid));
        for (path, fd, watches) in opened {
            // `proc_pid_permission` finds no task for its `task`; the others
            // have only their mode.
            let on = syscall(&mut k, &mut t, &m, 294, [IN_NONBLOCK, 0, 0, 0, 0, 0]);
            put_path(&m, &format!("/proc/self/fd/{fd}"));
            let watch = syscall(&mut k, &mut t, &m, 254, [on, DATA, 0x30, 0, 0, 0]);
            let task = path.ends_with("/task");
            assert_eq!(watch, if task { e(Errno(3)) } else { 1 }, "{path}");
            // A file of `net`, whose own watch hears nothing, has no `.`.
            let file = path.ends_with("unix");
            let ways = [(0, format!("/proc/self/fd/{fd}")), (fd, ".".to_owned())];
            for (dir, name) in ways.into_iter().take(if file { 1 } else { 2 }) {
                put_path(&m, &name);
                let again = syscall(&mut k, &mut t, &m, 257, [dir, DATA, 0, 0, 0, 0]);
                if task {
                    assert_eq!(again, e(Errno(3)), "{path} by {name}");
                    continue;
                }
                assert!(again < 1024, "{path} by {name}");
                assert_eq!(syscall(&mut k, &mut t, &m, 3, [again, 0, 0, 0, 0, 0]), 0);
            }
            if task {
                continue;
            }
            for (on, own) in watches.into_iter().zip([true, false]) {
                let n = syscall(&mut k, &mut t, &m, 0, [on, DATA + 0x800, 1024, 0, 0, 0]);
                if file && own {
                    assert_eq!(n, e(Errno::EAGAIN), "{path}");
                    continue;
                }
                assert!(n <= 1024, "{path}: {}", n as i64);
                let mut events = vec![0; n as usize];
                m.read(GuestAddr(DATA + 0x800), &mut events).unwrap();
                let (mut masks, mut at) = (Vec::new(), 0);
                while at < events.len() {
                    let word =
                        |i| u32::from_le_bytes(events[at + i..at + i + 4].try_into().unwrap());
                    let name = events[at + 16..at + 16 + word(12) as usize].split(|&b| b == 0);
                    let name = name.map(<[u8]>::to_vec).next().unwrap();
                    // The directory's watch hears of its other files too.
                    if name.is_empty() || path.as_bytes().ends_with(&name) {
                        masks.push(word(4));
                    }
                    at += 16 + word(12) as usize;
                }
                // The open before the task's end is one event with the next,
                // unless one of the directory's other files comes between.
                masks.dedup();
                let expected = match file {
                    true => vec![0x20, 0x10],
                    false => vec![OPEN, CLOSE, OPEN, CLOSE],
                };
                assert_eq!(masks, expected, "{path}");
            }
        }
    }
    /// The end of a process closes its files from the highest descriptor
    /// down, those the kernel makes among the others.
    #[test]
    fn the_end_of_a_process_tells_its_closes_in_order() {
        const IN_CLOSE: u64 = 0x18;
        let (mut k, mut t, m) = setup();
        let on = syscall(&mut k, &mut t, &m, 294, [0o4000, 0, 0, 0, 0, 0]);
        let paths = ["/tmp/a", "/dev/full", "/tmp/b", "/proc/uptime", "/tmp/c"];
        for path in paths {
            put_path(&m, path);
            if path.starts_with("/tmp") {
                let made = syscall(
                    &mut k,
                    &mut t,
                    &m,
                    257,
                    [AT_FDCWD, DATA, 0o100, 0o600, 0, 0],
                );
                assert_eq!(syscall(&mut k, &mut t, &m, 3, [made, 0, 0, 0, 0, 0]), 0);
            }
            assert!(syscall(&mut k, &mut t, &m, 254, [on, DATA, IN_CLOSE, 0, 0, 0]) < 9);
        }
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        for path in paths {
            put_path(&cm, path);
            assert!(syscall(&mut c, &mut ct, &cm, 257, [AT_FDCWD, DATA, 0, 0, 0, 0]) < 99);
        }
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        let n = syscall(&mut k, &mut t, &m, 0, [on, DATA + 0x800, 1024, 0, 0, 0]);
        assert_eq!(n, 5 * 16);
        let mut events = [0; 80];
        m.read(GuestAddr(DATA + 0x800), &mut events).unwrap();
        let watches: Vec<u8> = events.iter().copied().step_by(16).collect();
        assert_eq!(watches, [5, 4, 3, 2, 1]);
    }
    #[test]
    fn a_root_in_a_task_s_proc_directory_finds_nothing_once_it_is_gone() {
        let (mut k, mut t, m) = setup();
        assert_eq!(write(&mut k, &mut t, &m, PID_MAX, "302"), 3);
        use_up_to(&k, 299);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        // `/proc/self` is followed: the root is the child's own directory.
        put_path(&cm, "/proc/self");
        assert_eq!(syscall(&mut c, &mut ct, &cm, 161, [DATA, 0, 0, 0, 0, 0]), 0);
        put_path(&m, &format!("/proc/{}/root", ct.tid));
        let n = syscall(&mut k, &mut t, &m, 89, [DATA, DATA + 0x800, 64, 0, 0, 0]);
        let mut link = vec![0; n as usize];
        m.read(GuestAddr(DATA + 0x800), &mut link).unwrap();
        assert_eq!(link, format!("/proc/{}", ct.tid).as_bytes());
        put_path(&m, &format!("/proc/{}", ct.tid));
        assert_eq!(syscall(&mut k, &mut t, &m, 161, [DATA, 0, 0, 0, 0, 0]), 0);
        put_path(&m, "/");
        assert_eq!(syscall(&mut k, &mut t, &m, 80, [DATA, 0, 0, 0, 0, 0]), 0);
        assert_eq!(
            read(&mut k, &mut t, &m, "/stat")
                .split(|&b| b == b' ')
                .next(),
            Some(format!("{}", ct.tid).as_bytes())
        );
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, u64::from(ct.tid));
        put_path(&m, "/status");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 2, [DATA, 0, 0, 0, 0, 0]),
            e(Errno(3))
        );
        assert_eq!(k.processes.allocate(), Ok(301));
        // The same ID for a new task, whose directory it is not.
        let (other, ot, om) = fork(&mut k, &mut t, &m);
        assert_eq!(ot.tid, ct.tid);
        // The walk may not search the root, for `..` and `.` too, and it is
        // not opened itself.
        for path in ["/status", "/../status", "/..", "/.", "/"] {
            put_path(&m, path);
            assert_eq!(
                syscall(&mut k, &mut t, &m, 2, [DATA, 0o200_000, 0, 0, 0, 0]),
                e(Errno(3)),
                "{path}"
            );
        }
        // Its `stat` asks no permission (`pid_getattr`): root's directory.
        put_path(&m, "/");
        assert_eq!(
            syscall(
                &mut k,
                &mut t,
                &m,
                262,
                [AT_FDCWD, DATA, DATA + 0x400, 0, 0, 0]
            ),
            0
        );
        assert_eq!(m.read_u64(GuestAddr(DATA + 0x400 + 24)).unwrap(), 0o040_555);
        // A working directory taken at the root kept its task: nothing of
        // the new task's is found from it.
        put_path(&m, "status");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 257, [AT_FDCWD, DATA, 0, 0, 0, 0]),
            e(Errno(3))
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 79, [DATA + 0x800, 64, 0, 0, 0, 0]),
            e(Errno::ENOENT)
        );
        drop((other, om));
    }
    /// A thread's directory as the root lets the walk in once its task is
    /// gone: names are not found, `..` stays at the root.
    #[test]
    fn a_root_in_a_thread_s_proc_directory_finds_no_name_once_it_is_gone() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pid = ct.tid;
        put_path(&m, &format!("/proc/{pid}/task/{pid}"));
        assert_eq!(syscall(&mut k, &mut t, &m, 161, [DATA, 0, 0, 0, 0, 0]), 0);
        put_path(&m, "/");
        assert_eq!(syscall(&mut k, &mut t, &m, 80, [DATA, 0, 0, 0, 0, 0]), 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, u64::from(pid));
        for path in ["/status", "/../status", "/./../fd", "status", "../status"] {
            put_path(&m, path);
            assert_eq!(
                syscall(&mut k, &mut t, &m, 257, [AT_FDCWD, DATA, 0, 0, 0, 0]),
                e(Errno::ENOENT),
                "{path}"
            );
        }
        assert_eq!(
            syscall(&mut k, &mut t, &m, 79, [DATA + 0x800, 64, 0, 0, 0, 0]),
            e(Errno::ENOENT)
        );
    }
    /// A path from a directory of a gone task that names only `.` and
    /// `..` ends at a directory of that task, which Linux's walk holds:
    /// not the directory of a new task given the same ID. Its `stat` is
    /// `pid_getattr`'s (`proc_task_getattr`'s for `task`, `ENOENT` for
    /// `fd`), and `open` and `chdir` ask the permission of the directory
    /// itself.
    #[test]
    fn paths_that_end_at_a_gone_task_s_directory_find_that_directory() {
        const O_DIRECTORY: u64 = 0o200_000;
        const O_PATH: u64 = 0o10_000_000;
        let (mut k, mut t, m) = setup();
        assert_eq!(write(&mut k, &mut t, &m, PID_MAX, "302"), 3);
        use_up_to(&k, 299);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let pid = ct.tid;
        let at = |k: &mut Kernel, t: &mut Thread, n: u64, dir: u64, path: &str, a: u64| {
            put_path(&m, path);
            syscall(k, t, &m, n, [dir, DATA, a, 0, 0, 0])
        };
        let mut dirs = Vec::new();
        for path in ["", &format!("/task/{pid}"), "/fd"] {
            let fd = at(
                &mut k,
                &mut t,
                257,
                AT_FDCWD,
                &format!("/proc/{pid}{path}"),
                O_DIRECTORY,
            );
            assert!(fd < 1024, "{path}");
            dirs.push(fd);
        }
        let (base, thread, fds) = (dirs[0], dirs[1], dirs[2]);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, u64::from(pid));
        assert_eq!(k.processes.allocate(), Ok(301));
        // The same ID for a new task, whose directories these are not.
        let (other, ot, om) = fork(&mut k, &mut t, &m);
        assert_eq!(ot.tid, pid);
        let mode = |k: &mut Kernel, t: &mut Thread, dir: u64, path: &str| {
            put_path(&m, path);
            let r = syscall(k, t, &m, 262, [dir, DATA, DATA + 0x400, 0, 0, 0]);
            (r == 0)
                .then(|| m.read_u64(GuestAddr(DATA + 0x400 + 24)).unwrap() as u32)
                .ok_or(r)
        };
        assert_eq!(mode(&mut k, &mut t, thread, "."), Ok(0o040_555));
        assert_eq!(mode(&mut k, &mut t, thread, ".."), Ok(0o040_555));
        assert_eq!(mode(&mut k, &mut t, thread, "../.."), Err(e(Errno(3))));
        assert_eq!(mode(&mut k, &mut t, fds, ".."), Ok(0o040_555));
        assert_eq!(mode(&mut k, &mut t, fds, "."), Err(e(Errno::ENOENT)));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 5, [fds, DATA + 0x400, 0, 0, 0, 0]),
            e(Errno::ENOENT)
        );
        // `statx` the same, and an empty path is no directory of it.
        for (path, flags, result) in [(".", 0, 0), ("", 0, e(Errno::ENOENT)), (".", 0x100, 0)] {
            put_path(&m, path);
            assert_eq!(
                syscall(
                    &mut k,
                    &mut t,
                    &m,
                    332,
                    [thread, DATA, flags, 0x7ff, DATA + 0x400, 0]
                ),
                result,
                "{path} {flags}"
            );
        }
        // `open`: the process's directory refuses it, but for `O_PATH`;
        // the thread's and `fd` let it in, and list nothing.
        assert_eq!(at(&mut k, &mut t, 257, fds, "..", O_DIRECTORY), e(Errno(3)));
        let path_only = at(&mut k, &mut t, 257, fds, "..", O_PATH);
        assert!(path_only < 1024);
        assert_eq!(at(&mut k, &mut t, 257, fds, "..", 1), e(Errno::EISDIR));
        assert_eq!(at(&mut k, &mut t, 257, fds, "..", 0o100), e(Errno::EISDIR));
        for (dir, path) in [(thread, "."), (fds, "."), (fds, "./.")] {
            let fd = at(&mut k, &mut t, 257, dir, path, O_DIRECTORY);
            assert!(fd < 1024, "{dir} {path}");
            assert_eq!(
                syscall(&mut k, &mut t, &m, 217, [fd, DATA + 0x400, 512, 0, 0, 0]),
                e(Errno::ENOENT),
                "{dir} {path}"
            );
        }
        // `chdir` and `fchdir`: the same permission, and the working
        // directory holds the gone task's directory.
        assert_eq!(
            syscall(&mut k, &mut t, &m, 81, [base, 0, 0, 0, 0, 0]),
            e(Errno(3))
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 81, [thread, 0, 0, 0, 0, 0]), 0);
        put_path(&m, "..");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 80, [DATA, 0, 0, 0, 0, 0]),
            e(Errno(3))
        );
        assert_eq!(mode(&mut k, &mut t, AT_FDCWD, "."), Ok(0o040_555));
        assert_eq!(
            syscall(&mut k, &mut t, &m, 79, [DATA + 0x800, 64, 0, 0, 0, 0]),
            e(Errno::ENOENT)
        );
        put_path(&m, ".");
        assert_eq!(syscall(&mut k, &mut t, &m, 80, [DATA, 0, 0, 0, 0, 0]), 0);
        put_path(&m, "status");
        assert_eq!(
            syscall(&mut k, &mut t, &m, 257, [AT_FDCWD, DATA, 0, 0, 0, 0]),
            e(Errno::ENOENT)
        );
        assert_eq!(syscall(&mut k, &mut t, &m, 81, [fds, 0, 0, 0, 0, 0]), 0);
        let n = syscall(&mut k, &mut t, &m, 79, [DATA + 0x800, 64, 0, 0, 0, 0]);
        let mut cwd = vec![0; n as usize];
        m.read(GuestAddr(DATA + 0x800), &mut cwd).unwrap();
        assert_eq!(cwd, format!("/proc/{pid}/fd\0").as_bytes());
        drop((other, om));
    }
    #[test]
    fn a_timer_on_a_process_s_cpu_time_finds_no_task_once_its_id_is_handed_out_again() {
        let (mut k, mut t, m) = setup();
        assert_eq!(write(&mut k, &mut t, &m, PID_MAX, "302"), 3);
        use_up_to(&k, 299);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        // MAKE_PROCESS_CPUCLOCK(pid, CPUCLOCK_SCHED).
        let clock = (!u64::from(ct.tid) << 3) | 2;
        assert_eq!(
            syscall(&mut k, &mut t, &m, 222, [clock, 0, DATA + 0x400, 0, 0, 0]),
            0
        );
        let timer = m.read_u64(GuestAddr(DATA + 0x400)).unwrap() & 0xffff_ffff;
        // itimerspec: no interval, a value of one second.
        for (at, word) in [0u64, 0, 1, 0].iter().enumerate() {
            m.write(GuestAddr(DATA + 0x440 + 8 * at as u64), &word.to_le_bytes())
                .unwrap();
        }
        let arm = |k: &mut Kernel, t: &mut Thread| {
            syscall(k, t, &m, 223, [timer, 0, DATA + 0x440, 0, 0, 0])
        };
        assert_eq!(arm(&mut k, &mut t), 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, u64::from(ct.tid));
        assert_eq!(k.processes.allocate(), Ok(301));
        let (other, ot, om) = fork(&mut k, &mut t, &m);
        assert_eq!(ot.tid, ct.tid);
        assert_eq!(arm(&mut k, &mut t), e(Errno(3)));
        drop((other, om));
    }
    /// A queue's registration left by a process that shared its descriptors
    /// signals no process that has its ID since.
    #[test]
    fn a_left_queue_registration_does_not_signal_the_next_to_have_its_id() {
        let (mut k, mut t, m) = setup();
        // SIGUSR1 stays pending in the children: SIG_BLOCK.
        m.write_u64(GuestAddr(DATA), 1 << 9).unwrap();
        let block = [0, DATA, 0, 8, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 14, block), 0);
        m.write(GuestAddr(DATA), b"left\0").unwrap();
        // O_RDWR | O_CREAT | O_NONBLOCK.
        let open = [DATA, 0o4102, 0o600, 0, 0, 0];
        let queue = syscall(&mut k, &mut t, &m, 240, open);
        assert!(queue < 1024, "{}", queue as i64);
        let child = |k: &mut Kernel, t: &mut Thread| {
            assert_eq!(write(k, t, &m, LAST_PID, "299"), 3);
            // CLONE_FILES.
            let id = syscall(k, t, &m, 56, [0x400 | 17, 0, 0, 0, 0, 0]);
            assert_eq!(id, 300);
            let (mut c, ct) = k.take_child().unwrap();
            let cm = c.take_spawn_memory().unwrap();
            (c, ct, cm)
        };
        let (mut c, mut ct, cm) = child(&mut k, &mut t);
        // SIGEV_SIGNAL with SIGUSR1.
        cm.write_u64(GuestAddr(DATA + 256), 0).unwrap();
        cm.write_u64(GuestAddr(DATA + 264), 10).unwrap();
        let register = [queue, DATA + 256, 0, 0, 0, 0];
        assert_eq!(syscall(&mut c, &mut ct, &cm, 244, register), 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        reap(&mut k, &mut t, &m, 300);
        let (mut c, mut ct, cm) = child(&mut k, &mut t);
        let send = [queue, DATA, 1, 0, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 242, send), 0);
        let pending = [DATA + 256, 8, 0, 0, 0, 0];
        assert_eq!(syscall(&mut c, &mut ct, &cm, 127, pending), 0);
        assert_eq!(cm.read_u64(GuestAddr(DATA + 256)).unwrap(), 0);
    }
    #[test]
    fn a_nested_namespace_has_its_own_pid_max_owned_by_its_root() {
        let (mut k, mut t, m) = setup();
        assert_eq!(write(&mut k, &mut t, &m, PID_MAX, "5000"), 4);
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [NEWPID, 0, 0, 0, 0, 0]), 0);
        let number = syscall(&mut k, &mut t, &m, 57, [0; 6]);
        let (mut i, mut it) = k.take_child().unwrap();
        assert_eq!(number, u64::from(it.tid));
        let im = i.take_spawn_memory().unwrap();
        im.map_shared(
            Some(GuestAddr(DATA)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .ok();
        assert_eq!(read(&mut i, &mut it, &im, PID_MAX), b"4194304\n");
        assert_eq!(write(&mut i, &mut it, &im, PID_MAX, "301"), 3);
        assert_eq!(read(&mut i, &mut it, &im, PID_MAX), b"301\n");
        assert_eq!(read(&mut k, &mut t, &m, PID_MAX), b"5000\n");
    }
    /// A refused write leaves both files as they were; without a limit a
    /// deadline thread may leave CPUs and then keeps the limit from coming
    /// back only while there is no room for it.
    #[test]
    fn sched_rt_files_bound_the_deadline_threads_and_hold_those_there_are() {
        const RUNTIME: &str = "/proc/sys/kernel/sched_rt_runtime_us";
        const PERIOD: &str = "/proc/sys/kernel/sched_rt_period_us";
        let (mut k, mut t, m) = setup();
        let busy = e(Errno(16));
        for path in [RUNTIME, PERIOD] {
            assert_eq!(read(&mut k, &mut t, &m, path), b"1000000\n");
        }
        for (path, text, expected) in [
            (RUNTIME, "x", e(Errno::EINVAL)),
            (RUNTIME, "-2", e(Errno::EINVAL)),
            (RUNTIME, "1000001", e(Errno::EINVAL)),
            (RUNTIME, "0", busy),
            (PERIOD, "0", e(Errno::EINVAL)),
            (PERIOD, "999999", e(Errno::EINVAL)),
            (PERIOD, "2147483647", busy),
        ] {
            let wrote = write(&mut k, &mut t, &m, path, text);
            assert_eq!(wrote, expected, "{path} {text}");
            assert_eq!(read(&mut k, &mut t, &m, RUNTIME), b"1000000\n");
            assert_eq!(read(&mut k, &mut t, &m, PERIOD), b"1000000\n");
        }
        // `sched_setattr` of 90% of a CPU.
        let deadline = |k: &mut Kernel, t: &mut Thread, pid: u64| {
            let attr: [u64; 6] = [48 | 6 << 32, 0, 0, 90_000_000, 100_000_000, 0];
            for (at, word) in (DATA + 0x400..).step_by(8).zip(attr) {
                m.write_u64(GuestAddr(at), word).unwrap();
            }
            syscall(k, t, &m, 314, [pid, DATA + 0x400, 0, 0, 0, 0])
        };
        // 5% of each CPU, which its fair server takes.
        assert_eq!(write(&mut k, &mut t, &m, RUNTIME, "50000"), 5);
        assert_eq!(write(&mut k, &mut t, &m, RUNTIME, ""), 0);
        assert_eq!(deadline(&mut k, &mut t, 0), busy);
        assert_eq!(write(&mut k, &mut t, &m, RUNTIME, "-1"), 2);
        assert_eq!(read(&mut k, &mut t, &m, RUNTIME), b"-1\n");
        assert_eq!(deadline(&mut k, &mut t, 0), 0);
        // Its place on every CPU is not asked for while there is no limit.
        if k.host.cpu_count() > 1 {
            m.write_u64(GuestAddr(DATA + 0x400), 1).unwrap();
            let one = [0, 8, DATA + 0x400, 0, 0, 0];
            assert_eq!(syscall(&mut k, &mut t, &m, 203, one), 0);
            assert_eq!(write(&mut k, &mut t, &m, RUNTIME, "1000000"), 7);
            assert_eq!(syscall(&mut k, &mut t, &m, 203, one), busy);
        }
        // It does not fit in what the fair servers leave of this.
        assert_eq!(write(&mut k, &mut t, &m, RUNTIME, "50000"), busy);
        assert_eq!(write(&mut k, &mut t, &m, PERIOD, "20000000"), busy);
        // Without a limit there may be more than the CPUs have, which every
        // write is refused for then, one that sets nothing too.
        assert_eq!(write(&mut k, &mut t, &m, RUNTIME, "-1"), 2);
        // A deadline thread does not fork: `sched_setscheduler` to 0.
        m.write_u64(GuestAddr(DATA + 0x400), 0).unwrap();
        let normal = [0, 0, DATA + 0x400, 0, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 144, normal), 0);
        let children: Vec<_> = (0..2 * k.host.cpu_count())
            .map(|_| fork(&mut k, &mut t, &m))
            .collect();
        for (_, child, _) in &children {
            assert_eq!(deadline(&mut k, &mut t, u64::from(child.tid)), 0);
        }
        for text in ["", "-1", "1000000"] {
            assert_eq!(write(&mut k, &mut t, &m, RUNTIME, text), busy, "{text}");
        }
        assert_eq!(write(&mut k, &mut t, &m, RUNTIME, "x"), e(Errno::EINVAL));
        put_path(&m, PERIOD);
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 1, 0, 0, 0, 0]);
        let past = [fd, DATA, 1, 3, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 18, past), busy);
        drop(children);
        // Only root opens them to write.
        t.state.credentials.euid = 1000;
        t.state.credentials.fsuid = 1000;
        t.state.credentials.effective = 0;
        assert_eq!(write(&mut k, &mut t, &m, RUNTIME, "-1"), e(Errno::EACCES));
    }
    /// 50% of each CPU for deadline threads, taken whole by as many as there
    /// are CPUs of the children; the last two have no room.
    struct Full {
        host: Arc<paludarium_host::testing::RecordingHost>,
        k: Kernel,
        t: Thread,
        m: AddressSpace,
        children: Vec<(Box<Kernel>, Thread, Arc<AddressSpace>)>,
        now: u64,
    }
    impl Full {
        const RUNTIME: &str = "/proc/sys/kernel/sched_rt_runtime_us";
        const MS: u64 = 1_000_000;
        fn new() -> Self {
            let (_, t, m) = setup();
            let host = Arc::new(paludarium_host::testing::RecordingHost::new());
            let k = Kernel::new(Arc::clone(&host) as _);
            k.enter_thread(1);
            let mut full = Self {
                host,
                k,
                t,
                m,
                children: Vec::new(),
                now: 1000 * Self::MS,
            };
            full.after(0);
            full.write("550000", 6);
            // The queues of locks are one for all tests of the process, and
            // name who waits by its ID: each of these has 1000 of its own.
            static LAST: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
            let last = 1000 * LAST.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let last = last.to_string();
            let wrote = write(&mut full.k, &mut full.t, &full.m, LAST_PID, &last);
            assert_eq!(wrote, last.len() as u64);
            let cpus = full.k.host.cpu_count();
            for n in 0..cpus + 2 {
                let child = fork(&mut full.k, &mut full.t, &full.m);
                full.children.push(child);
                assert_eq!(full.deadline(n), if n < cpus { 0 } else { e(Errno(16)) });
            }
            // The first has used 20 of its 50 ms: its 0-lag time is 40 ms on.
            full.change(0, |sched| sched.dl.runtime -= 20 * Self::MS as i64);
            full
        }
        fn after(&mut self, ms: u64) {
            self.now += ms * Self::MS;
            self.host
                .set_clock(paludarium_host::ClockId::Monotonic, self.now);
        }
        fn write(&mut self, text: &str, expected: u64) {
            let wrote = write(&mut self.k, &mut self.t, &self.m, Self::RUNTIME, text);
            assert_eq!(wrote, expected, "{text}");
        }
        fn change(&self, n: usize, change: impl FnOnce(&mut crate::scheduling::Sched)) {
            let (kernel, thread, _) = &self.children[n];
            kernel.group.change_sched(thread.tid, change);
        }
        fn asleep(&self, n: usize) {
            let flag = self.children[n].0.inbox.blocked_flag();
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        /// `sched_setattr` of child `n` with these words of its attributes.
        fn set(&mut self, n: usize, attr: [u64; 6]) -> u64 {
            for (at, word) in (DATA + 0x400..).step_by(8).zip(attr) {
                self.m.write_u64(GuestAddr(at), word).unwrap();
            }
            let pid = u64::from(self.children[n].1.tid);
            let a = [pid, DATA + 0x400, 0, 0, 0, 0];
            syscall(&mut self.k, &mut self.t, &self.m, 314, a)
        }
        /// 50 ms of every 100.
        fn deadline(&mut self, n: usize) -> u64 {
            self.set(n, [48 | 6 << 32, 0, 0, 50 * Self::MS, 100 * Self::MS, 0])
        }
        /// The runtime and deadline `sched_getattr` gives of child `n`.
        fn getattr(&mut self, n: usize, flags: u64) -> [u64; 2] {
            let pid = u64::from(self.children[n].1.tid);
            let a = [pid, DATA + 0x500, 48, flags, 0, 0];
            assert_eq!(syscall(&mut self.k, &mut self.t, &self.m, 315, a), 0);
            [24, 32].map(|at| self.m.read_u64(GuestAddr(DATA + 0x500 + at)).unwrap())
        }
        fn normal(&mut self, n: usize) {
            assert_eq!(self.set(n, [48, 0, 0, 0, 0, 0]), 0);
        }
        /// How many of the last two children find room, or have it already.
        fn room(&mut self) -> usize {
            let children = self.children.len();
            (children - 2..children)
                .filter(|&n| match self.deadline(n) {
                    0 => true,
                    error => {
                        assert_eq!(error, e(Errno(16)));
                        false
                    }
                })
                .count()
        }
    }
    #[test]
    fn a_task_that_left_the_deadline_policy_counts_until_its_zero_lag_time() {
        for asleep in [false, true] {
            let mut full = Full::new();
            if asleep {
                full.asleep(0);
            }
            full.normal(0);
            assert_eq!(full.room(), 0);
            full.after(39);
            assert_eq!(full.room(), 0);
            full.after(1);
            assert_eq!(full.room(), 1);
        }
        let mut full = Full::new();
        let (mut c, mut ct, cm) = full.children.remove(0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
        assert_eq!(full.room(), 0);
        full.after(40);
        assert_eq!(full.room(), 1);
        // One that runs and leaves after that time counts no more at once.
        let mut full = Full::new();
        full.after(40);
        full.normal(0);
        assert_eq!(full.room(), 1);
    }
    /// A task made a deadline task that has not slept since counts no wake-up
    /// at the end of its call: its period goes on.
    #[test]
    fn a_new_deadline_task_that_did_not_sleep_keeps_its_period() {
        let mut full = Full::new();
        let made = full.now;
        full.after(10);
        for _ in 0..2 {
            let (c, ct, cm) = &mut full.children[1];
            assert_eq!(syscall(c, ct, cm, 39, [0; 6]), u64::from(ct.tid));
            let dl = c.group.sched(ct.tid).dl;
            assert_eq!(
                (dl.deadline, dl.wake),
                (made + 100 * Full::MS, crate::scheduling::Wake::Counted)
            );
        }
    }
    /// A deadline task past its deadline, whose runtime is changed between two
    /// parts of its wait for a priority-inheritance lock, still waits with the
    /// deadline it has: it gets the lock before one with a later deadline,
    /// which the period it would start awake ends after.
    #[test]
    fn a_change_between_the_parts_of_a_lock_wait_keeps_its_place() {
        use crate::futex::{PiCaller, PiLocked};
        use paludarium_host::{ClockId, blocked};
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let mut full = Full::new();
        full.after(150);
        let (group, tid) = (
            Arc::clone(&full.children[0].0.group),
            full.children[0].1.tid,
        );
        let mem = Arc::clone(&full.children[0].2);
        let (owner, other) = (tid + 500, tid + 501);
        let at = DATA + 0x800;
        mem.write(GuestAddr(at), &owner.to_le_bytes()).unwrap();
        let caller = |task, deadline| PiCaller {
            task,
            number: task,
            prio: -1,
            deadline,
            number_of: &|task| task,
            task_of: &|number| Some((number, true)),
        };
        let wait = |task, deadline| {
            let caller = caller(task, deadline);
            match group.futexes.lock_pi(&mem, at, true, &caller, false) {
                Ok(PiLocked::Wait(waiter)) => waiter,
                _ => panic!("{task} does not wait"),
            }
        };
        // Its deadline is 1100 ms, and would be 1250 were it awake.
        let first = wait(tid, group.absolute_deadline(tid));
        let second = wait(other, 1200 * Full::MS);
        let flag = Arc::clone(full.children[0].0.inbox.blocked_flag());
        let host = Arc::clone(&full.host);
        let until = full.now;
        std::thread::scope(|scope| {
            let (parted, parts) = std::sync::mpsc::channel();
            let (go, goes) = std::sync::mpsc::channel::<()>();
            scope.spawn(move || {
                let _attached = blocked::attach(&flag);
                let cancel = AtomicBool::new(false);
                crate::waits::until(&*host, ClockId::Monotonic, until + Full::MS, &cancel).unwrap();
                parted.send(()).unwrap();
                goes.recv().unwrap();
            });
            parts.recv().unwrap();
            let attr = [48 | 6 << 32, 0, 0, 30 * Full::MS, 100 * Full::MS, 0];
            assert_eq!(full.set(0, attr), 0);
            go.send(()).unwrap();
        });
        // Another test's machine at this time has no task of its ID.
        let mut another = Full::new();
        another.normal(0);
        let unlocked = group.futexes.unlock_pi(&mem, at, true, &caller(owner, 0));
        assert_eq!(unlocked, Ok(0));
        let woken = [&first, &second].map(|waiter| waiter.state.load(SeqCst));
        assert_eq!(woken, [1, 0]);
        group.futexes.finish(&second, 2);
    }
    /// A task made normal between two parts of a wait, past its 0-lag time,
    /// counts until the machine counts anew if it sleeps on, and no more if
    /// it had been woken, whichever it turns out to be, and whenever. Once the
    /// machine has counted anew, that changes nothing.
    #[test]
    fn a_task_between_the_parts_of_a_wait_leaves_as_it_goes_on() {
        use paludarium_host::{ClockId, blocked, switches};
        for (sleeps_on, recounted) in [(true, false), (false, false), (true, true), (false, true)] {
            let mut full = Full::new();
            full.after(30);
            let flag = Arc::clone(full.children[0].0.inbox.blocked_flag());
            std::thread::scope(|scope| {
                let (parted, parts) = std::sync::mpsc::channel();
                let (go, goes) = std::sync::mpsc::channel::<()>();
                let host = Arc::clone(&full.host);
                // The first part goes on to its 0-lag time.
                full.now += 10 * Full::MS;
                let until = full.now;
                scope.spawn(move || {
                    let _attached = blocked::attach(&flag);
                    let cancel = std::sync::atomic::AtomicBool::new(false);
                    let part = |until| {
                        crate::waits::until(&*host, ClockId::Monotonic, until, &cancel).unwrap();
                    };
                    part(until);
                    parted.send(flag.waits()).unwrap();
                    goes.recv().unwrap();
                    if sleeps_on {
                        part(until + Full::MS);
                    }
                    switches::over();
                    parted.send(flag.waits()).unwrap();
                });
                assert_eq!(parts.recv(), Ok(false));
                full.normal(0);
                assert_eq!(full.room(), 0);
                if recounted {
                    full.k.processes.recount_deadline(&*full.host);
                }
                go.send(()).unwrap();
                assert_eq!(parts.recv(), Ok(false));
            });
            let room = usize::from(!sleeps_on || recounted);
            assert_eq!(full.room(), room, "{sleeps_on} {recounted}");
        }
    }
    /// When, in a call that sleeps in parts, another task sets the attributes:
    /// before its sleep, in it, between two parts of which the second is slept
    /// too or is not, once it has woken, and after the call.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum During {
        Before,
        Asleep,
        SleepsOn,
        Woken,
        Awake,
        After,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Set {
        Deadline,
        Runtime,
        Normal,
    }
    /// The call begins at 0, sleeps from 10 to 30 ms and, unless the task was
    /// woken then, from 35 to 60, and ends at 70. A task `set` at each time of
    /// it, and what it has at the end: its deadline and its runtime, in ms,
    /// and whether one made normal then leaves room for another.
    fn set_during(set: Set, during: During) -> (Full, u64, [u64; 2]) {
        use paludarium_host::{ClockId, blocked, switches};
        let mut full = Full::new();
        if set == Set::Deadline {
            full.normal(1);
            full.after(100);
        }
        let start = full.now;
        let host = Arc::clone(&full.host);
        let (group, tid) = (
            Arc::clone(&full.children[1].0.group),
            full.children[1].1.tid,
        );
        let flag = Arc::clone(full.children[1].0.inbox.blocked_flag());
        let used = crate::Usage::default();
        used.deadline
            .store(set != Set::Deadline, std::sync::atomic::Ordering::SeqCst);
        let ms = |n| start + n * Full::MS;
        // As another thread does, whose own waits mark its own flag.
        let change = |full: &mut Full| {
            let done = match set {
                Set::Deadline => full.deadline(1),
                Set::Runtime => full.set(1, [48 | 6 << 32, 0, 0, 30 * Full::MS, 100 * Full::MS, 0]),
                Set::Normal => full.set(1, [48, 0, 0, 0, 0, 0]),
            };
            assert_eq!(done, 0, "{set:?} {during:?}");
        };
        let other = |full: &mut Full| {
            std::thread::scope(|scope| scope.spawn(|| change(full)).join().unwrap());
        };
        let cancel = std::sync::atomic::AtomicBool::new(false);
        {
            let _attached = blocked::attach(&flag);
            let _entered = crate::waits::Deadline::enter(&group, tid, &used, Some(start));
            full.after(10);
            if during == During::Before {
                other(&mut full);
            }
            if during == During::Asleep {
                let token = paludarium_host::WaitToken::default();
                std::thread::scope(|scope| {
                    scope.spawn(|| {
                        while !matches!(flag.look(), blocked::Look::Asleep) {
                            std::thread::yield_now();
                        }
                        change(&mut full);
                        full.after(20);
                        paludarium_host::Host::wake(&*host, &token);
                    });
                    crate::waits::on(&*host, &token, 0, None, &cancel).unwrap();
                });
            } else {
                crate::waits::until(&*host, ClockId::Monotonic, ms(30), &cancel).unwrap();
                full.now = ms(30);
            }
            full.after(5);
            if matches!(during, During::SleepsOn | During::Woken) {
                other(&mut full);
            }
            if during != During::Woken {
                crate::waits::until(&*host, ClockId::Monotonic, ms(60), &cancel).unwrap();
                full.now = ms(60);
            }
            switches::over();
            full.after(ms(65).saturating_sub(full.now) / Full::MS);
            if during == During::Awake {
                other(&mut full);
            }
            full.after(5);
        }
        crate::waits::throttle(&*host, &group, tid, Some(start));
        if during == During::After {
            full.after(5);
            other(&mut full);
            full.after(5);
            crate::waits::throttle(&*host, &group, tid, Some(start));
        }
        let sched = group.sched(tid);
        if set != Set::Normal {
            assert_eq!(sched.dl.wake, crate::scheduling::Wake::Counted);
        }
        let has = [
            sched.dl.deadline.saturating_sub(start),
            u64::try_from(sched.dl.runtime).unwrap(),
        ];
        (full, start, has.map(|ns| ns / Full::MS))
    }
    /// Attributes set at any time of a sleeping call: a task made a deadline
    /// task, or given a new runtime, wakes as one if it was asleep, slept on
    /// or fell asleep after that, and pays from then on if it did not. One made
    /// normal counts past its 0-lag time only if it was asleep.
    #[test]
    fn attributes_set_at_each_time_of_a_wait_count_as_the_task_was_then() {
        for (during, made, runtime, leaves_room) in [
            (During::Before, [170, 50], [170, 30], 1),
            (During::Asleep, [170, 50], [170, 30], 0),
            (During::SleepsOn, [170, 50], [170, 30], 0),
            (During::Woken, [135, 15], [170, 30], 1),
            (During::Awake, [165, 45], [170, 30], 1),
            // Its wake-up has counted before.
            (During::After, [175, 45], [170, 40], 1),
        ] {
            let (mut full, start, has) = set_during(Set::Deadline, during);
            assert_eq!(has, made, "made a deadline task: {during:?}");
            // It ends: its share is free at its 0-lag time.
            let free = start + (has[0] - 2 * has[1]) * Full::MS;
            let (mut c, mut ct, cm) = full.children.remove(1);
            finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
            if free > full.now {
                assert_eq!(full.room(), 0, "ended: {during:?}");
                full.after((free - full.now) / Full::MS);
            }
            assert_eq!(full.room(), 1, "ended, later: {during:?}");
            let (_, _, has) = set_during(Set::Runtime, during);
            assert_eq!(has, runtime, "given a runtime: {during:?}");
            let (mut full, _, _) = set_during(Set::Normal, during);
            assert_eq!(full.room(), leaves_room, "made normal: {during:?}");
        }
    }
    /// A leader that ended counts no more after its 0-lag time, though its
    /// other threads run on and it is there until the process is reaped.
    #[test]
    fn a_leader_that_ended_before_its_threads_counts_once() {
        let mut full = Full::new();
        full.normal(0);
        full.after(40);
        let (c, ct, cm) = &mut full.children[0];
        // CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
        let tid = syscall(c, ct, cm, 56, [0x1_0f00, 0, 0, 0, 0, 0]);
        assert!(tid < 1 << 63, "clone: {}", tid as i64);
        let other = c.take_child().unwrap();
        assert_eq!(full.deadline(0), 0);
        full.change(0, |sched| sched.dl.runtime -= 20 * Full::MS as i64);
        let (c, ct, cm) = &mut full.children[0];
        ct.state.exit_status = Some(ExitStatus::Exited(0));
        c.finish_thread(ct, cm);
        assert_eq!(full.room(), 0);
        full.after(39);
        assert_eq!(full.room(), 0);
        full.after(1);
        assert_eq!(full.room(), 1);
        drop(other);
    }
    #[test]
    fn a_task_made_normal_long_asleep_counts_until_the_next_recount() {
        for recount in ["read", "", "x", "550000"] {
            let mut full = Full::new();
            full.after(200);
            full.asleep(0);
            full.normal(0);
            full.after(10_000);
            assert_eq!(full.room(), 0);
            // An open alone counts nothing anew, nor does the task's end.
            put_path(&full.m, Full::RUNTIME);
            let fd = syscall(&mut full.k, &mut full.t, &full.m, 2, [DATA, 0, 0, 0, 0, 0]);
            assert!(fd < 1024);
            let (mut c, mut ct, cm) = full.children.remove(0);
            finish(&mut c, &mut ct, &cm, ExitStatus::Exited(0));
            assert_eq!(full.room(), 0);
            match recount {
                "read" => {
                    let line = read(&mut full.k, &mut full.t, &full.m, Full::RUNTIME);
                    assert_eq!(line, b"550000\n");
                }
                "x" => full.write("x", e(Errno::EINVAL)),
                text => full.write(text, text.len() as u64),
            }
            assert_eq!(full.room(), 1, "{recount}");
        }
    }
    /// The old share counts as it asks to be a deadline task again, and only
    /// the new one once it is.
    #[test]
    fn a_task_back_before_its_zero_lag_time_counts_once() {
        let mut full = Full::new();
        full.normal(0);
        assert_eq!(full.deadline(0), e(Errno(16)));
        full.normal(1);
        full.after(0);
        assert_eq!(full.deadline(0), 0);
        assert_eq!(full.room(), 1);
        // The one let in then is all there is room for.
        full.after(40);
        assert_eq!(full.room(), 1);
    }
    /// With `SCHED_GETATTR_FLAG_DL_DYNAMIC`: the runtime it has left, below 0
    /// once it used more, and the deadline by the monotonic clock.
    #[test]
    fn a_deadline_task_tells_what_it_has_left_and_its_absolute_deadline() {
        const MS: u64 = Full::MS;
        let mut full = Full::new();
        assert_eq!(full.getattr(0, 0), [50 * MS, 100 * MS]);
        assert_eq!(full.getattr(0, 1), [30 * MS, 1100 * MS]);
        full.change(0, |sched| sched.dl.runtime -= 31 * MS as i64);
        assert_eq!(full.getattr(0, 1), [MS.wrapping_neg(), 1100 * MS]);
        assert_eq!(full.getattr(0, 0), [50 * MS, 100 * MS]);
    }
    /// Made a deadline task as it sleeps, it has no runtime and no deadline
    /// until it wakes.
    #[test]
    fn a_task_made_a_deadline_task_asleep_has_no_period_until_it_wakes() {
        let mut full = Full::new();
        full.normal(1);
        full.change(1, |sched| sched.dl = Default::default());
        full.after(100);
        full.asleep(1);
        assert_eq!(full.deadline(1), 0);
        assert_eq!(full.getattr(1, 1), [0, 0]);
        assert_eq!(full.getattr(1, 0), [50 * Full::MS, 100 * Full::MS]);
    }
    /// A recount leaves out a task that left, whose 0-lag time takes its
    /// share off again, as its return does; the next recount puts that right.
    #[test]
    fn a_recount_before_the_zero_lag_time_takes_the_share_off_twice() {
        let mut full = Full::new();
        full.normal(0);
        full.write("550000", 6);
        full.after(40);
        assert_eq!(full.room(), 2);
        let mut full = Full::new();
        full.normal(0);
        full.write("550000", 6);
        assert_eq!(full.deadline(0), 0);
        full.after(40);
        assert_eq!(full.room(), 1);
        let mut full = Full::new();
        full.normal(0);
        full.write("550000", 6);
        full.after(40);
        full.write("550000", 6);
        assert_eq!(full.room(), 1);
    }
    #[test]
    fn ns_last_pid_moves_the_next_id_and_asks_the_writer_to_restore() {
        let (mut k, mut t, m) = setup();
        let last = k.processes.task_counts().1;
        assert_eq!(
            read(&mut k, &mut t, &m, LAST_PID),
            format!("{last}\n").as_bytes()
        );
        // Mode 0666, root's.
        put_path(&m, LAST_PID);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 4, [DATA, DATA + 0x400, 0, 0, 0, 0]),
            0
        );
        let mut mode = [0; 4];
        m.read(GuestAddr(DATA + 0x400 + 24), &mut mode).unwrap();
        assert_eq!(u32::from_le_bytes(mode), 0o100_666);
        assert_eq!(write(&mut k, &mut t, &m, LAST_PID, "500\n"), 4);
        assert_eq!(read(&mut k, &mut t, &m, LAST_PID), b"500\n");
        let (child, ct, cm) = fork(&mut k, &mut t, &m);
        assert_eq!(ct.tid, 501);
        assert_eq!(read(&mut k, &mut t, &m, LAST_PID), b"501\n");
        drop((child, cm));
        // From 0 to the namespace's `pid_max`, which it may be.
        assert_eq!(write(&mut k, &mut t, &m, PID_MAX, "1000"), 4);
        for bad in ["-1", "1001", "x"] {
            assert_eq!(
                write(&mut k, &mut t, &m, LAST_PID, bad),
                e(Errno::EINVAL),
                "{bad}"
            );
        }
        assert_eq!(write(&mut k, &mut t, &m, LAST_PID, "1000"), 4);
        assert_eq!(k.processes.allocate(), Ok(300));
        assert_eq!(write(&mut k, &mut t, &m, LAST_PID, "0"), 1);
        assert_eq!(read(&mut k, &mut t, &m, LAST_PID), b"0\n");
        // Anyone may open it to write; the write asks for
        // `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN`.
        t.state.credentials.euid = 1000;
        t.state.credentials.effective = 0;
        assert_eq!(write(&mut k, &mut t, &m, LAST_PID, "700"), e(Errno::EPERM));
        assert_eq!(read(&mut k, &mut t, &m, LAST_PID), b"0\n");
        t.state.credentials.effective = crate::credentials::CAP_CHECKPOINT_RESTORE;
        assert_eq!(write(&mut k, &mut t, &m, LAST_PID, "700"), 3);
        assert_eq!(read(&mut k, &mut t, &m, LAST_PID), b"700\n");
    }
    #[test]
    fn ns_last_pid_of_a_nested_namespace_is_its_own() {
        let (mut k, mut t, m) = setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [NEWPID, 0, 0, 0, 0, 0]), 0);
        syscall(&mut k, &mut t, &m, 57, [0; 6]);
        let (mut i, mut it) = k.take_child().unwrap();
        let im = i.take_spawn_memory().unwrap();
        im.map_shared(
            Some(GuestAddr(DATA)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .ok();
        let outer = read(&mut k, &mut t, &m, LAST_PID);
        assert_eq!(read(&mut i, &mut it, &im, LAST_PID), b"1\n");
        // Bounded by its own `pid_max`.
        assert_eq!(write(&mut i, &mut it, &im, PID_MAX, "400"), 3);
        assert_eq!(
            write(&mut i, &mut it, &im, LAST_PID, "401"),
            e(Errno::EINVAL)
        );
        assert_eq!(write(&mut i, &mut it, &im, LAST_PID, "50"), 2);
        let number = syscall(&mut i, &mut it, &im, 57, [0; 6]);
        assert_eq!(number, 51);
        assert_eq!(read(&mut i, &mut it, &im, LAST_PID), b"51\n");
        // The outer namespace's goes on as it was, by one for the child.
        let (_, child) = i.take_child().unwrap();
        assert_eq!(
            read(&mut k, &mut t, &m, LAST_PID),
            format!("{}\n", child.tid).as_bytes()
        );
        assert_ne!(read(&mut k, &mut t, &m, LAST_PID), outer);
    }
    /// An open file is of the PID namespace of the task that reads or
    /// writes it, as `pid_ns_ctl_handler` takes `current`'s, not of its
    /// opener's; and the write asks for a capability over that one's owner.
    #[test]
    fn an_open_ns_last_pid_is_of_who_reads_or_writes_it() {
        let (mut k, mut t, m) = setup();
        put_path(&m, LAST_PID);
        let fd = syscall(&mut k, &mut t, &m, 2, [DATA, 2, 0, 0, 0, 0]);
        assert!(fd < 1 << 12);
        let (at, len) = (DATA + 0x800, 32);
        let pread = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace| {
            let n = syscall(k, t, m, 17, [fd, at, len, 0, 0, 0]);
            let mut line = vec![0; usize::try_from(n).unwrap()];
            m.read(GuestAddr(at), &mut line).unwrap();
            String::from_utf8(line).unwrap()
        };
        let pwrite = |k: &mut Kernel, t: &mut Thread, m: &AddressSpace, text: &str| {
            m.write(GuestAddr(at), text.as_bytes()).unwrap();
            syscall(k, t, m, 18, [fd, at, text.len() as u64, 0, 0, 0])
        };
        // CLONE_NEWUSER with it: the new namespace is the new user's.
        let flags = NEWPID | 0x1000_0000;
        let (mut maker, mut mt, mm) = fork(&mut k, &mut t, &m);
        assert_eq!(
            syscall(&mut maker, &mut mt, &mm, 272, [flags, 0, 0, 0, 0, 0]),
            0
        );
        // The maker stays in the first namespace, but has lost its rights
        // over it.
        let outer = pread(&mut k, &mut t, &m);
        assert_eq!(pread(&mut maker, &mut mt, &mm), outer);
        assert_eq!(pwrite(&mut maker, &mut mt, &mm, "900"), e(Errno::EPERM));
        // Nor may it through `sendfile`, from a memfd.
        mm.write(GuestAddr(at), b"900\0").unwrap();
        let memfd = syscall(&mut maker, &mut mt, &mm, 319, [at, 0, 0, 0, 0, 0]);
        assert_eq!(
            syscall(&mut maker, &mut mt, &mm, 18, [memfd, at, 3, 0, 0, 0]),
            3
        );
        assert_eq!(
            syscall(&mut maker, &mut mt, &mm, 40, [fd, memfd, 0, 3, 0, 0]),
            e(Errno::EPERM)
        );
        syscall(&mut maker, &mut mt, &mm, 57, [0; 6]);
        let (mut i, mut it) = maker.take_child().unwrap();
        let im = i.take_spawn_memory().unwrap();
        let outer = pread(&mut k, &mut t, &m);
        assert_eq!(pread(&mut i, &mut it, &im), "1\n");
        assert_eq!(pwrite(&mut i, &mut it, &im, "50"), 2);
        assert_eq!(pread(&mut i, &mut it, &im), "50\n");
        assert_eq!(syscall(&mut i, &mut it, &im, 57, [0; 6]), 51);
        assert_eq!(pread(&mut i, &mut it, &im), "51\n");
        // The opener's went on by one, for that child, and is its own.
        let (_, child) = i.take_child().unwrap();
        assert_ne!(pread(&mut k, &mut t, &m), outer);
        assert_eq!(pread(&mut k, &mut t, &m), format!("{}\n", child.tid));
        assert_eq!(pwrite(&mut k, &mut t, &m, "900"), 3);
        assert_eq!(pread(&mut i, &mut it, &im), "51\n");
    }
    #[test]
    fn a_group_keeps_its_number_in_a_nested_namespace_after_its_leader_is_reaped() {
        let (mut k, mut t, m) = setup();
        assert_eq!(syscall(&mut k, &mut t, &m, 272, [NEWPID, 0, 0, 0, 0, 0]), 0);
        syscall(&mut k, &mut t, &m, 57, [0; 6]);
        let (mut i, mut it) = k.take_child().unwrap();
        let im = i.take_spawn_memory().unwrap();
        let spawn = |i: &mut Kernel, it: &mut Thread| {
            let number = syscall(i, it, &im, 57, [0; 6]);
            let (mut child, thread) = i.take_child().unwrap();
            let memory = child.take_spawn_memory().unwrap();
            (child, thread, memory, number)
        };
        let (mut a, mut at, am, leader) = spawn(&mut i, &mut it);
        let (b, _, bm, member) = spawn(&mut i, &mut it);
        assert_eq!((leader, member), (2, 3));
        assert_eq!(syscall(&mut a, &mut at, &am, 109, [0, 0, 0, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut i, &mut it, &im, 109, [3, 2, 0, 0, 0, 0]), 0);
        finish(&mut a, &mut at, &am, ExitStatus::Exited(0));
        reap(&mut i, &mut it, &im, 2);
        // The group's number is still its own: shown, and signalled.
        assert_eq!(syscall(&mut i, &mut it, &im, 121, [3, 0, 0, 0, 0, 0]), 2);
        assert_eq!(
            syscall(&mut i, &mut it, &im, 62, [-2_i64 as u64, 0, 0, 0, 0, 0]),
            0
        );
        drop((b, bm));
    }
}

/// `setns` by a pidfd of a process whose leader has ended while a thread
/// goes on is `ESRCH`, whatever namespaces it asks for: the leader has none
/// left to enter.
#[test]
fn setns_finds_no_namespaces_in_a_leader_that_ended() {
    const KINDS: [u64; 5] = [
        0x0400_0000,
        0x0800_0000,
        0x4000_0000,
        0x0002_0000,
        0x2000_0000,
    ];
    let (mut k, mut t, m) = setup();
    let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
    syscall(&mut c, &mut ct, &cm, 56, [0x10f00, 0, 0, 0, 0, 0]);
    let (_other, _ot) = c.take_child().unwrap();
    let pidfd = syscall(&mut k, &mut t, &m, 434, [u64::from(ct.tid), 0, 0, 0, 0, 0]);
    assert!(pidfd < 1 << 12);
    for kind in KINDS {
        assert_eq!(
            syscall(&mut k, &mut t, &m, 308, [pidfd, kind, 0, 0, 0, 0]),
            0
        );
    }
    syscall(&mut c, &mut ct, &cm, 60, [0; 6]);
    c.finish_thread(&mut ct, &cm);
    let esrch = Errno(3).to_syscall_return();
    for kind in KINDS {
        let entered = syscall(&mut k, &mut t, &m, 308, [pidfd, kind, 0, 0, 0, 0]);
        assert_eq!(entered, esrch, "{kind:#x}");
    }
}

/// A task whose exit has let go of its namespaces has none for `setns` by
/// its pidfd to enter, nor for the pidfd to give, though it has not yet
/// stopped being a thread of its process: both are `ESRCH`.
#[test]
fn a_task_that_let_go_of_its_namespaces_has_none_for_a_pidfd() {
    const KINDS: [u64; 5] = [
        0x0400_0000,
        0x0800_0000,
        0x4000_0000,
        0x0002_0000,
        0x2000_0000,
    ];
    // PIDFD_GET_NET_NAMESPACE.
    const GET_NET: u64 = 0xff04;
    let (mut k, mut t, m) = setup();
    let (c, ct, _cm) = fork(&mut k, &mut t, &m);
    let pidfd = syscall(&mut k, &mut t, &m, 434, [u64::from(ct.tid), 0, 0, 0, 0, 0]);
    assert!(pidfd < 1 << 12);
    for kind in KINDS {
        let entered = syscall(&mut k, &mut t, &m, 308, [pidfd, kind, 0, 0, 0, 0]);
        assert_eq!(entered, 0, "{kind:#x}");
    }
    assert!(syscall(&mut k, &mut t, &m, 16, [pidfd, GET_NET, 0, 0, 0, 0]) < 1 << 12);
    c.group.leave_namespaces(ct.tid);
    assert!(c.group.has_member(ct.tid));
    let esrch = Errno(3).to_syscall_return();
    for kind in KINDS {
        let entered = syscall(&mut k, &mut t, &m, 308, [pidfd, kind, 0, 0, 0, 0]);
        assert_eq!(entered, esrch, "{kind:#x}");
    }
    let given = syscall(&mut k, &mut t, &m, 16, [pidfd, GET_NET, 0, 0, 0, 0]);
    assert_eq!(given, esrch);
    // Its links are gone too, but those of its PID and user namespaces.
    let mut link = |name: &str| {
        let path = format!("/proc/{}/ns/{name}\0", ct.tid);
        m.write(GuestAddr(DATA), path.as_bytes()).unwrap();
        syscall(&mut k, &mut t, &m, 89, [DATA, DATA + 512, 256, 0, 0, 0])
    };
    assert_eq!(link("net"), Errno::ENOENT.to_syscall_return());
    assert_eq!(link("mnt"), Errno::ENOENT.to_syscall_return());
    assert!(link("pid") < 256);
    assert!(link("user") < 256);
}

/// `pidfd_getfd` of a process whose leader has ended while a thread goes
/// on is `ESRCH`, as Linux's `__pidfd_fget` finds the leader exiting: for
/// another process and for the thread itself.
#[test]
fn pidfd_getfd_finds_no_table_in_a_leader_that_ended() {
    let (mut k, mut t, m) = setup();
    let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
    syscall(&mut c, &mut ct, &cm, 56, [0x10f00, 0, 0, 0, 0, 0]);
    let (mut other, mut ot) = c.take_child().unwrap();
    let open = [u64::from(ct.tid), 0, 0, 0, 0, 0];
    let pidfd = syscall(&mut k, &mut t, &m, 434, open);
    let own = syscall(&mut other, &mut ot, &cm, 434, open);
    assert!(pidfd < 1 << 12 && own < 1 << 12);
    let event = syscall(&mut other, &mut ot, &cm, 290, [0; 6]);
    let (from, itself) = ([pidfd, event, 0, 0, 0, 0], [own, event, 0, 0, 0, 0]);
    assert!(syscall(&mut k, &mut t, &m, 438, from) < 1 << 12);
    assert!(syscall(&mut other, &mut ot, &cm, 438, itself) < 1 << 12);
    syscall(&mut c, &mut ct, &cm, 60, [0; 6]);
    c.finish_thread(&mut ct, &cm);
    let esrch = Errno(3).to_syscall_return();
    assert_eq!(syscall(&mut k, &mut t, &m, 438, from), esrch);
    assert_eq!(syscall(&mut other, &mut ot, &cm, 438, itself), esrch);
}
mod pidfd_info {
    use super::*;
    const IOCTL: u64 = 16;
    const MASK_ASKED: u64 = 1 << 4 | 1 << 5;
    /// `PIDFD_GET_INFO` for a struct of `size` bytes.
    fn get_info(size: u64) -> u64 {
        3 << 30 | size << 16 | 0xff << 8 | 11
    }
    /// The struct `PIDFD_GET_INFO` of `size` bytes fills at `DATA` for
    /// pidfd `fd` asked for `mask`, the rest of the page first all ones,
    /// and the call's result.
    fn info(
        k: &mut Kernel,
        t: &mut Thread,
        m: &AddressSpace,
        fd: u64,
        size: u64,
        mask: u64,
    ) -> (u64, Vec<u8>) {
        let mut page = vec![0xff; 128];
        page[..8].copy_from_slice(&mask.to_le_bytes());
        m.write(GuestAddr(DATA), &page).unwrap();
        let result = syscall(k, t, m, IOCTL, [fd, get_info(size), DATA, 0, 0, 0]);
        m.read(GuestAddr(DATA), &mut page).unwrap();
        (result, page)
    }
    fn u32_at(info: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(info[at..at + 4].try_into().unwrap())
    }
    fn u64_at(info: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(info[at..at + 8].try_into().unwrap())
    }
    #[test]
    fn a_child_is_described_and_then_its_exit() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let child = u64::from(ct.tid);
        let fd = syscall(&mut k, &mut t, &m, 434, [child, 0, 0, 0, 0, 0]);
        // Its IDs and credentials, and its cgroup's, even unasked.
        let (result, got) = info(&mut k, &mut t, &m, fd, 80, 0);
        assert_eq!(result, 0);
        assert_eq!(u64_at(&got, 0), 7);
        assert_eq!(u64_at(&got, 8), 1);
        assert_eq!(
            (u32_at(&got, 16), u32_at(&got, 20), u32_at(&got, 24)),
            (ct.tid, ct.tid, t.tid)
        );
        assert!((28..60).step_by(4).all(|at| u32_at(&got, at) == 0));
        // How a core would be dumped, and the bits Linux master has, after
        // the core dump's code (7.0 has no code, and 0x7f at byte 72).
        let (_, got) = info(&mut k, &mut t, &m, fd, 88, MASK_ASKED);
        assert_eq!(u64_at(&got, 0), 0x37);
        assert_eq!((u32_at(&got, 64), u32_at(&got, 68)), (4, 0));
        assert_eq!((u64_at(&got, 72), u64_at(&got, 80)), (0, 0xff));
        assert_eq!(u64_at(&got, 88), u64::MAX);
        // Only what fits a smaller struct, and zeros past a larger one's
        // part Linux knows.
        let (_, got) = info(&mut k, &mut t, &m, fd, 64, MASK_ASKED);
        assert_eq!((u64_at(&got, 0), u32_at(&got, 64)), (7, u32::MAX));
        let (_, got) = info(&mut k, &mut t, &m, fd, 72, MASK_ASKED);
        assert_eq!((u64_at(&got, 0), u64_at(&got, 72)), (0x17, u64::MAX));
        let (_, got) = info(&mut k, &mut t, &m, fd, 80, MASK_ASKED);
        assert_eq!((u64_at(&got, 0), u64_at(&got, 72)), (0x17, 0));
        assert_eq!(u64_at(&got, 80), u64::MAX);
        let (_, got) = info(&mut k, &mut t, &m, fd, 96, MASK_ASKED);
        assert_eq!((u64_at(&got, 88), u64_at(&got, 96)), (0, u64::MAX));
        // Not a pidfd's request, or no struct.
        let enotty = Errno::ENOTTY.to_syscall_return();
        for command in [get_info(56), get_info(80) & !(1 << 30), get_info(80) + 1] {
            assert_eq!(
                syscall(&mut k, &mut t, &m, IOCTL, [fd, command, DATA, 0, 0, 0]),
                enotty
            );
        }
        let einval = Errno::EINVAL.to_syscall_return();
        assert_eq!(
            syscall(&mut k, &mut t, &m, IOCTL, [fd, get_info(80), 0, 0, 0, 0]),
            einval
        );
        // FS_IOC_GETVERSION: generation 0, as on a 64-bit kernel.
        m.write(GuestAddr(DATA), &[0xff; 8]).unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, IOCTL, [fd, 0x8008_7601, DATA, 0, 0, 0]),
            0
        );
        let mut word = [0; 8];
        m.read(GuestAddr(DATA), &mut word).unwrap();
        assert_eq!(word, [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(
            syscall(&mut k, &mut t, &m, IOCTL, [fd, 0x8008_7601, 0, 0, 0, 0]),
            einval
        );
        // A zombie is still there, with no exit yet, and master still tells
        // how it would dump a core (6b1c66c9cca9), where 7.0 does not.
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(7));
        let (result, got) = info(&mut k, &mut t, &m, fd, 80, 1 << 3 | 1 << 4);
        assert_eq!(
            (result, u64_at(&got, 0), u32_at(&got, 16)),
            (0, 0x17, ct.tid)
        );
        assert_eq!(u32_at(&got, 64), 4);
        // Reaped: its exit, which only that asks for.
        let reaped = syscall(&mut k, &mut t, &m, 61, [child, 0, 0, 0, 0, 0]);
        assert_eq!(reaped, child);
        let (result, got) = info(&mut k, &mut t, &m, fd, 80, 1 << 3);
        assert_eq!(result, 0);
        assert_eq!(u64_at(&got, 0), 0xc);
        assert_eq!((u64_at(&got, 8), u32_at(&got, 60)), (1, 7 << 8));
        assert_eq!(u32_at(&got, 16), 0);
        let (result, _) = info(&mut k, &mut t, &m, fd, 80, 0);
        assert_eq!(result, Errno(3).to_syscall_return());
    }
    /// A pidfd of `task`, reaped or not, with what pidfs has of it now.
    fn stale_pidfd(k: &Kernel, task: crate::processes::TaskRef) -> Arc<crate::processes::PidFd> {
        let attr = k.processes.pid_attr(task);
        crate::processes::PidFd::kept(&k.processes, task, attr, false)
    }
    /// The pidfd record of the one event fanotify group `fan` has queued.
    fn event_pidfd(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fan: u64) -> i32 {
        let n = syscall(k, t, m, 0, [fan, DATA + 512, 1024, 0, 0, 0]);
        assert!(n > 0 && n < 1 << 12);
        let mut event = vec![0; n as usize];
        m.read(GuestAddr(DATA + 512), &mut event).unwrap();
        let mut at = usize::from(u16::from_le_bytes([event[6], event[7]]));
        while at + 4 <= event.len() {
            let len = usize::from(u16::from_le_bytes([event[at + 2], event[at + 3]]));
            if event[at] == 4 {
                return i32::from_le_bytes(event[at + 4..at + 8].try_into().unwrap());
            }
            assert_ne!(len, 0);
            at += len;
        }
        panic!("no pidfd record");
    }
    #[test]
    fn fanotify_gives_a_pidfd_of_a_zombie_and_of_one_reaped_with_their_exit() {
        let (mut k, mut t, m) = setup();
        let path = DATA + 384;
        m.write(GuestAddr(path), b"/tmp/fan-pidfd\0").unwrap();
        let file = syscall(&mut k, &mut t, &m, 2, [path, 0o101, 0o644, 0, 0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [file, 0, 0, 0, 0, 0]), 0);
        // FAN_NONBLOCK | FAN_REPORT_PIDFD | FAN_REPORT_FID, marked for FAN_OPEN.
        let fan = syscall(&mut k, &mut t, &m, 300, [0x282, 0, 0, 0, 0, 0]);
        let mark = [fan, 1, 0x20, -100i64 as u64, path, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 301, mark), 0);
        for waited_first in [false, true] {
            let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
            assert!(syscall(&mut c, &mut ct, &cm, 2, [path, 0, 0, 0, 0, 0]) < 1 << 12);
            finish(&mut c, &mut ct, &cm, ExitStatus::Exited(7));
            let child = u64::from(ct.tid);
            let wait = [child, 0, 0, 0, 0, 0];
            if waited_first {
                assert_eq!(syscall(&mut k, &mut t, &m, 61, wait), child);
                // Linux master gives one of a process reaped too
                // (82c6dd20479b), where 7.0 gives FAN_NOPIDFD.
                let pidfd = event_pidfd(&mut k, &mut t, &m, fan);
                assert!(pidfd >= 0);
                let (result, got) = info(&mut k, &mut t, &m, pidfd as u64, 80, 1 << 3);
                assert_eq!(
                    (result, u64_at(&got, 0), u32_at(&got, 60)),
                    (0, 0xc, 7 << 8)
                );
                continue;
            }
            // Of a zombie, a pidfd that gives its exit once it is reaped.
            let pidfd = event_pidfd(&mut k, &mut t, &m, fan);
            assert!(pidfd >= 0);
            let (result, got) = info(&mut k, &mut t, &m, pidfd as u64, 80, 1 << 3);
            assert_eq!((result, u32_at(&got, 16)), (0, ct.tid));
            assert_eq!(u64_at(&got, 0) & 1 << 3, 0);
            assert_eq!(syscall(&mut k, &mut t, &m, 61, wait), child);
            let (result, got) = info(&mut k, &mut t, &m, pidfd as u64, 80, 1 << 3);
            assert_eq!(
                (result, u64_at(&got, 0), u32_at(&got, 60)),
                (0, 0xc, 7 << 8)
            );
        }
    }
    /// With FAN_REPORT_TID the pidfd is the thread's (Linux master,
    /// 17171128513b), while it is there and once it has gone.
    #[test]
    fn fanotify_gives_the_thread_s_pidfd_with_its_id() {
        let (mut k, mut t, m) = setup();
        let path = DATA + 384;
        m.write(GuestAddr(path), b"/tmp/fan-thread\0").unwrap();
        let file = syscall(&mut k, &mut t, &m, 2, [path, 0o101, 0o644, 0, 0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 3, [file, 0, 0, 0, 0, 0]), 0);
        // FAN_NONBLOCK | FAN_REPORT_PIDFD | FAN_REPORT_TID | FAN_REPORT_FID.
        let fan = syscall(&mut k, &mut t, &m, 300, [0x382, 0, 0, 0, 0, 0]);
        let mark = [fan, 1, 0x20, -100i64 as u64, path, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 301, mark), 0);
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        for gone_first in [false, true] {
            syscall(&mut c, &mut ct, &cm, 56, [0x10900, 0, 0, 0, 0, 0]);
            let (mut other, mut ot) = c.take_child().unwrap();
            assert!(syscall(&mut other, &mut ot, &cm, 2, [path, 0, 0, 0, 0, 0]) < 1 << 12);
            let mut pidfd = -1;
            if !gone_first {
                pidfd = event_pidfd(&mut k, &mut t, &m, fan);
                let (result, got) = info(&mut k, &mut t, &m, pidfd as u64, 80, 0);
                assert_eq!(
                    (result, u32_at(&got, 16), u32_at(&got, 20)),
                    (0, ot.tid, ct.tid)
                );
            }
            syscall(&mut other, &mut ot, &cm, 60, [5, 0, 0, 0, 0, 0]);
            other.finish_thread(&mut ot, &cm);
            if gone_first {
                pidfd = event_pidfd(&mut k, &mut t, &m, fan);
            }
            assert!(pidfd >= 0);
            // O_RDWR and PIDFD_THREAD.
            let flags = [pidfd as u64, 3, 0, 0, 0, 0];
            assert_eq!(syscall(&mut k, &mut t, &m, 72, flags), 0o202);
            let (result, got) = info(&mut k, &mut t, &m, pidfd as u64, 80, 1 << 3);
            assert_eq!(
                (result, u64_at(&got, 0), u32_at(&got, 60)),
                (0, 0xc, 5 << 8)
            );
        }
    }
    /// A message's sender and a connection's peer, reaped before anyone
    /// asked for a pidfd of them, still get one, which gives their exit.
    #[test]
    fn a_socket_gives_a_pidfd_of_a_reaped_sender_and_peer_with_their_exit() {
        let (mut k, mut t, m) = setup();
        let pair = DATA + 900;
        assert_eq!(syscall(&mut k, &mut t, &m, 53, [1, 2, 0, pair, 0, 0]), 0);
        let ends = m.read_u64(GuestAddr(pair)).unwrap();
        let (near, far) = (ends & 0xffff_ffff, ends >> 32);
        // SO_PASSPIDFD.
        m.write_u64(GuestAddr(DATA + 920), 1).unwrap();
        let on = [far, 1, 76, DATA + 920, 4, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 54, on), 0);
        let listener = syscall(&mut k, &mut t, &m, 41, [1, 1, 0, 0, 0, 0]);
        let address = DATA + 940;
        m.write(GuestAddr(address), b"\x01\0\0gone").unwrap();
        for (number, a) in [(49, [listener, address, 7]), (50, [listener, 1, 0])] {
            let a = [a[0], a[1], a[2], 0, 0, 0];
            assert_eq!(syscall(&mut k, &mut t, &m, number, a), 0);
        }
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let byte = [near, DATA + 920, 1, 0, 0, 0];
        assert_eq!(syscall(&mut c, &mut ct, &cm, 1, byte), 1);
        let client = syscall(&mut c, &mut ct, &cm, 41, [1, 1, 0, 0, 0, 0]);
        let connect = [client, address, 7, 0, 0, 0];
        assert_eq!(syscall(&mut c, &mut ct, &cm, 42, connect), 0);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(7));
        let child = u64::from(ct.tid);
        assert_eq!(
            syscall(&mut k, &mut t, &m, 61, [child, 0, 0, 0, 0, 0]),
            child
        );
        let accepted = syscall(&mut k, &mut t, &m, 43, [listener, 0, 0, 0, 0, 0]);
        // The message's SCM_PIDFD.
        let (iov, control) = (DATA + 1152, DATA + 1280);
        m.write_u64(GuestAddr(iov), DATA + 1536).unwrap();
        m.write_u64(GuestAddr(iov + 8), 8).unwrap();
        for (at, word) in [0, 0, iov, 1, control, 64, 0].into_iter().enumerate() {
            m.write_u64(GuestAddr(DATA + 1024 + 8 * at as u64), word)
                .unwrap();
        }
        let receive = [far, DATA + 1024, 0, 0, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 47, receive), 1);
        assert_eq!(m.read_u64(GuestAddr(control + 8)).unwrap(), 4 << 32 | 1);
        let sender = m.read_u64(GuestAddr(control + 16)).unwrap() as i32;
        // The accepted socket's SO_PEERPIDFD.
        m.write_u64(GuestAddr(DATA + 1024), 4).unwrap();
        let a = [accepted, 1, 77, DATA + 1040, DATA + 1024, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 55, a), 0);
        let peer = m.read_u64(GuestAddr(DATA + 1040)).unwrap() as i32;
        for pidfd in [sender, peer] {
            assert!(pidfd >= 0, "{pidfd}");
            let (result, got) = info(&mut k, &mut t, &m, pidfd as u64, 80, 1 << 3);
            assert_eq!(
                (result, u64_at(&got, 0), u32_at(&got, 60)),
                (0, 0xc, 7 << 8)
            );
        }
    }
    /// `SCM_CREDENTIALS` may name a thread that leads no group, and the
    /// receiver's pidfd is of that thread, with its own exit once it ends,
    /// as `PIDFD_STALE` skips the check that gives `ENOENT`.
    #[test]
    fn a_socket_gives_a_pidfd_of_a_thread_named_as_the_sender() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        syscall(&mut c, &mut ct, &cm, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut other, mut ot) = c.take_child().unwrap();
        let pair = DATA + 900;
        assert_eq!(syscall(&mut k, &mut t, &m, 53, [1, 2, 0, pair, 0, 0]), 0);
        let ends = m.read_u64(GuestAddr(pair)).unwrap();
        let (near, far) = (ends & 0xffff_ffff, ends >> 32);
        // SO_PASSPIDFD.
        m.write_u64(GuestAddr(DATA + 920), 1).unwrap();
        let on = [far, 1, 76, DATA + 920, 4, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 54, on), 0);
        let (header, iov, control) = (DATA + 1024, DATA + 1152, DATA + 1280);
        m.write_u64(GuestAddr(iov), DATA + 1536).unwrap();
        m.write_u64(GuestAddr(iov + 8), 1).unwrap();
        let message = |room: u64| {
            for (at, word) in [0, 0, iov, 1, control, room, 0].into_iter().enumerate() {
                m.write_u64(GuestAddr(header + 8 * at as u64), word)
                    .unwrap();
            }
        };
        // Two messages name the thread; the second is read once it ended.
        for _ in 0..2 {
            // SOL_SOCKET, SCM_CREDENTIALS, then the thread, as user 0.
            for (at, word) in [28, 2 << 32 | 1, u64::from(ot.tid), 0]
                .into_iter()
                .enumerate()
            {
                m.write_u64(GuestAddr(control + 8 * at as u64), word)
                    .unwrap();
            }
            message(32);
            assert_eq!(
                syscall(&mut k, &mut t, &m, 46, [near, header, 0, 0, 0, 0]),
                1
            );
        }
        let receive = |k: &mut Kernel, t: &mut Thread| {
            message(64);
            assert_eq!(syscall(k, t, &m, 47, [far, header, 0, 0, 0, 0]), 1);
            // SOL_SOCKET, SCM_PIDFD.
            assert_eq!(m.read_u64(GuestAddr(control + 8)).unwrap(), 4 << 32 | 1);
            let pidfd = m.read_u64(GuestAddr(control + 16)).unwrap() as i32;
            assert!(pidfd >= 0, "{pidfd}");
            pidfd as u64
        };
        let early = receive(&mut k, &mut t);
        let (result, got) = info(&mut k, &mut t, &m, early, 80, 1 << 3);
        assert_eq!((result, u64_at(&got, 0)), (0, 7));
        assert_eq!((u32_at(&got, 16), u32_at(&got, 20)), (ot.tid, ct.tid));
        syscall(&mut other, &mut ot, &cm, 60, [5, 0, 0, 0, 0, 0]);
        other.finish_thread(&mut ot, &cm);
        let late = receive(&mut k, &mut t);
        for pidfd in [early, late] {
            let (result, got) = info(&mut k, &mut t, &m, pidfd, 80, 1 << 3);
            assert_eq!(
                (result, u64_at(&got, 0), u32_at(&got, 60)),
                (0, 0xc, 5 << 8)
            );
        }
    }
    #[test]
    fn a_stale_pidfd_shares_a_reaped_task_s_exit_or_has_none() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let (mut d, mut dt, dm) = fork(&mut k, &mut t, &m);
        let (held, other) = (k.processes.task_ref(ct.tid), k.processes.task_ref(dt.tid));
        // A pidfd of the first is open as both are reaped.
        let open = [u64::from(ct.tid), 0, 0, 0, 0, 0];
        assert!(syscall(&mut k, &mut t, &m, 434, open) < 1 << 12);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(7));
        finish(&mut d, &mut dt, &dm, ExitStatus::Exited(9));
        for tid in [ct.tid, dt.tid] {
            let pid = u64::from(tid);
            assert_eq!(syscall(&mut k, &mut t, &m, 61, [pid, 0, 0, 0, 0, 0]), pid);
        }
        // A stale pidfd shares what the open one has.
        let stale = stale_pidfd(&k, held);
        assert_eq!(stale.exit(), Some(7 << 8));
        // With none open as it was reaped, or with serial 0, from an ID
        // named once free, it has its own: no exit, no namespace.
        let free = k.processes.task_ref(dt.tid);
        for task in [other, free, free] {
            let stale = stale_pidfd(&k, task);
            assert_eq!((stale.exit(), stale.space().is_none()), (None, true));
        }
    }
    #[test]
    fn a_stale_pidfd_of_a_reaped_task_takes_nothing_from_its_id_s_next_holder() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        let held = k.processes.task_ref(ct.tid);
        finish(&mut c, &mut ct, &cm, ExitStatus::Exited(7));
        let pid = u64::from(ct.tid);
        assert_eq!(syscall(&mut k, &mut t, &m, 61, [pid, 0, 0, 0, 0, 0]), pid);
        // Another task takes the ID (clone3's set_tid), with no pidfd of
        // the first open as it was reaped.
        let mut args = [0u64; 12];
        args[4] = 17;
        args[8] = DATA + 128;
        args[9] = 1;
        let bytes: Vec<u8> = args.iter().flat_map(|w| w.to_le_bytes()).collect();
        m.write(GuestAddr(DATA), &bytes).unwrap();
        m.write(GuestAddr(DATA + 128), &ct.tid.to_le_bytes())
            .unwrap();
        assert_eq!(
            syscall(&mut k, &mut t, &m, 435, [DATA, 88, 0, 0, 0, 0]),
            pid
        );
        assert!(!k.processes.refers(held));
        // The first's stale pidfd has no namespace of the second's.
        let stale = stale_pidfd(&k, held);
        assert_eq!((stale.exit(), stale.space().is_none()), (None, true));
    }
    #[test]
    fn a_thread_s_pidfd_gives_the_thread_and_its_own_exit() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        syscall(&mut c, &mut ct, &cm, 56, [0x10900, 0, 0, 0, 0, 0]);
        let (mut other, mut ot) = c.take_child().unwrap();
        let tid = u64::from(ot.tid);
        let fd = syscall(&mut k, &mut t, &m, 434, [tid, 0o200, 0, 0, 0, 0]);
        let (result, got) = info(&mut k, &mut t, &m, fd, 80, 0);
        assert_eq!(result, 0);
        assert_eq!((u32_at(&got, 16), u32_at(&got, 20)), (ot.tid, ct.tid));
        // Its file handle opens it again while it is there.
        let (handle, empty) = (DATA + 0x200, DATA + 0x300);
        m.write_u64(GuestAddr(handle), 8).unwrap();
        m.write(GuestAddr(empty), &[0]).unwrap();
        let name = [fd, empty, handle, empty + 8, 0x1000, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, 303, name), 0);
        let open = [fd, handle, 0o200, 0, 0, 0];
        let again = syscall(&mut k, &mut t, &m, 304, open);
        assert!(again < 1 << 12, "{again:#x}");
        let (result, got) = info(&mut k, &mut t, &m, again, 80, 0);
        assert_eq!((result, u32_at(&got, 16)), (0, ot.tid));
        // Its own `exit(5)`, the raw call, kept as it is reaped at once.
        syscall(&mut other, &mut ot, &cm, 60, [5, 0, 0, 0, 0, 0]);
        assert_eq!(ot.state.exit_status, Some(ExitStatus::Exited(5)));
        other.finish_thread(&mut ot, &cm);
        let (result, got) = info(&mut k, &mut t, &m, fd, 80, 1 << 3);
        assert_eq!(
            (result, u64_at(&got, 0), u32_at(&got, 60)),
            (0, 0xc, 5 << 8)
        );
        assert_eq!(
            syscall(&mut k, &mut t, &m, 304, open),
            crate::files::ESTALE.to_syscall_return()
        );
        // The process's own pidfd still describes it.
        let own = syscall(&mut k, &mut t, &m, 434, [u64::from(ct.tid), 0, 0, 0, 0, 0]);
        let (result, got) = info(&mut k, &mut t, &m, own, 80, 1 << 3);
        assert_eq!((result, u64_at(&got, 0), u32_at(&got, 16)), (0, 7, ct.tid));
    }
    #[test]
    fn credentials_are_the_task_s_as_the_caller_sees_them() {
        let (mut k, mut t, m) = setup();
        let (mut c, mut ct, cm) = fork(&mut k, &mut t, &m);
        // setresuid(1, 2, 3) and setresgid(4, 5, 6); then undumpable.
        assert_eq!(syscall(&mut c, &mut ct, &cm, 119, [4, 5, 6, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 117, [1, 2, 3, 0, 0, 0]), 0);
        assert_eq!(syscall(&mut c, &mut ct, &cm, 157, [4, 0, 0, 0, 0, 0]), 0);
        let fd = syscall(&mut k, &mut t, &m, 434, [u64::from(ct.tid), 0, 0, 0, 0, 0]);
        let (result, got) = info(&mut k, &mut t, &m, fd, 80, 1 << 4);
        assert_eq!(result, 0);
        let ids: Vec<u32> = (28..60).step_by(4).map(|at| u32_at(&got, at)).collect();
        assert_eq!(ids, [1, 4, 2, 5, 3, 6, 2, 5]);
        assert_eq!((u64_at(&got, 0), u32_at(&got, 64)), (0x17, 2));
        drop(c);
    }
}

/// `socketpair` makes its sockets before it stores their numbers, as Linux
/// master's `__sys_socketpair` (65734bbe4a9f).
#[test]
fn a_socketpair_that_fails_leaves_its_array() {
    let (k, mut t, m) = setup();
    let mut k = k.with_network(crate::NetworkPolicy::new());
    let e = |number: i32| Errno(number).to_syscall_return();
    let mut pair = |family: u64, kind: u64, protocol: u64, at: u64| {
        syscall(&mut k, &mut t, &m, 53, [family, kind, protocol, at, 0, 0])
    };
    let untouched = u64::MAX;
    m.write_u64(GuestAddr(DATA), untouched).unwrap();
    // No such family, protocol or type, and a family with no pairs.
    for (family, kind, protocol, error) in
        [(200, 1, 0, 97), (1, 1, 7, 93), (1, 9, 0, 94), (2, 1, 0, 95)]
    {
        for at in [DATA, 8] {
            assert_eq!(pair(family, kind, protocol, at), e(error), "{family} {at}");
        }
    }
    assert_eq!(m.read_u64(GuestAddr(DATA)).unwrap(), untouched);
    // Made, but with nowhere to store them: both are closed again.
    assert_eq!(pair(1, 1, 0, 8), e(14));
    assert_eq!(pair(1, 1, 0, DATA), 0);
    let numbers = m.read_u64(GuestAddr(DATA)).unwrap();
    assert_eq!((numbers as u32, (numbers >> 32) as u32), (3, 4));
}
/// `/proc/sys/user` and what counts towards its limits
/// ([`crate::namespace_counts`]).
mod namespace_counts {
    use super::*;
    use crate::namespace_counts::Item;
    use crate::namespaces::{
        CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWTIME,
        CLONE_NEWUSER, CLONE_NEWUTS, Kind, Namespace,
    };
    const ENOSPC: Errno = Errno(28);
    /// Each kind with its flag and its file's name.
    const KINDS: [(Kind, u64, &str); 8] = [
        (Kind::Mnt, CLONE_NEWNS, "mnt"),
        (Kind::Uts, CLONE_NEWUTS, "uts"),
        (Kind::Ipc, CLONE_NEWIPC, "ipc"),
        (Kind::Pid, CLONE_NEWPID, "pid"),
        (Kind::Cgroup, CLONE_NEWCGROUP, "cgroup"),
        (Kind::Net, CLONE_NEWNET, "net"),
        (Kind::Time, CLONE_NEWTIME, "time"),
        (Kind::User, CLONE_NEWUSER, "user"),
    ];
    fn e(error: Errno) -> u64 {
        error.to_syscall_return()
    }
    /// A task and its memory.
    struct Task(Box<Kernel>, Thread, Arc<AddressSpace>);
    impl Task {
        fn first() -> Self {
            let (k, t, m) = setup();
            Self(Box::new(k), t, Arc::new(m))
        }
        fn call(&mut self, number: u64, args: &[u64]) -> u64 {
            let mut a = [0; 6];
            a[..args.len()].copy_from_slice(args);
            syscall(&mut self.0, &mut self.1, &self.2, number, a)
        }
        fn path(&self, path: &str) -> u64 {
            let bytes = format!("{path}\0");
            self.2.write(GuestAddr(DATA), bytes.as_bytes()).unwrap();
            DATA
        }
        fn open(&mut self, path: &str, flags: u64) -> u64 {
            let path = self.path(path);
            self.call(2, &[path, flags])
        }
        fn unshare(&mut self, flags: u64) -> u64 {
            self.call(272, &[flags])
        }
        /// Writes `text` to the limit of `kind`: the bytes taken, or the
        /// errno of the open or the write.
        fn write(&mut self, kind: &str, text: &str) -> u64 {
            self.write_file(&format!("/proc/sys/user/max_{kind}_namespaces"), text)
        }
        fn write_file(&mut self, path: &str, text: &str) -> u64 {
            let fd = self.open(path, 1);
            if fd >= 1024 {
                return fd;
            }
            let at = DATA + 0x800;
            self.2.write(GuestAddr(at), text.as_bytes()).unwrap();
            let r = self.call(1, &[fd, at, text.len() as u64]);
            self.call(3, &[fd]);
            r
        }
        fn limit(&mut self, kind: &str, most: u64) {
            let text = most.to_string();
            assert_eq!(self.write(kind, &text), text.len() as u64, "{kind}");
        }
        fn read(&mut self, kind: &str) -> String {
            self.read_file(&format!("/proc/sys/user/max_{kind}_namespaces"))
        }
        fn read_file(&mut self, path: &str) -> String {
            let fd = self.open(path, 0);
            assert!(fd < 1024, "{path}: {}", fd as i64);
            let count = self.call(0, &[fd, DATA + 0x800, 64]) as usize;
            self.call(3, &[fd]);
            let mut bytes = vec![0; count];
            self.2.read(GuestAddr(DATA + 0x800), &mut bytes).unwrap();
            String::from_utf8(bytes).unwrap()
        }
        /// How many of `kind` count for kernel user `user` of `at`.
        fn counted(&self, kind: impl Into<Item>, at: &Namespace, user: u32) -> u64 {
            let namespaces = self.0.group.namespaces(self.1.tid);
            namespaces.ledger.counted(kind, at, user)
        }
        /// How many of `kind` count for root of the first user namespace.
        fn made(&self, kind: impl Into<Item>) -> u64 {
            self.counted(kind, crate::users::first(), 0)
        }
        fn clone(&mut self, flags: u64) -> Self {
            let pid = self.call(56, &[flags | 17]);
            assert!(pid < 1 << 20, "{}", pid as i64);
            let (mut k, t) = self.0.take_child().unwrap();
            let m = k.take_spawn_memory().unwrap();
            Self(k, t, m)
        }
        fn exit(&mut self) {
            finish(&mut self.0, &mut self.1, &self.2, ExitStatus::Exited(0));
        }
        fn wait(&mut self, pid: u32) {
            assert_eq!(self.call(61, &[u64::from(pid), 0, 0]), u64::from(pid));
        }
        /// Becomes user 1000, with no capability, its `/proc` files its own.
        fn become_user(&mut self) {
            assert_eq!(self.call(119, &[1000, 1000, 1000]), 0);
            assert_eq!(self.call(117, &[1000, 1000, 1000]), 0);
            assert_eq!(self.call(157, &[4, 1]), 0);
        }
    }

    const INOTIFY_ADD_WATCH: u64 = 254;
    const INOTIFY_RM_WATCH: u64 = 255;
    const INOTIFY_INIT1: u64 = 294;
    const FANOTIFY_INIT: u64 = 300;
    const FANOTIFY_MARK: u64 = 301;
    /// `FAN_REPORT_FID`, which a group of any user's has.
    const REPORT_FID: u64 = 0x200;
    const AT_FDCWD: u64 = -100i64 as u64;
    impl Task {
        /// Makes the directory `path` and gives its name in memory.
        fn directory(&mut self, path: &str) -> u64 {
            let path = self.path(path);
            assert_eq!(self.call(83, &[path, 0o777]), 0);
            path
        }
        fn watch(&mut self, fd: u64, path: &str) -> u64 {
            let path = self.path(path);
            self.call(INOTIFY_ADD_WATCH, &[fd, path, 0x100])
        }
        fn mark(&mut self, fd: u64, how: u64, path: &str) -> u64 {
            let path = self.path(path);
            self.call(FANOTIFY_MARK, &[fd, how, 0x20, AT_FDCWD, path])
        }
        fn notify_limit(&mut self, name: &str, most: u64) {
            let text = most.to_string();
            let path = format!("/proc/sys/user/max_{name}");
            assert_eq!(self.write_file(&path, &text), text.len() as u64, "{name}");
        }
    }

    /// The first user namespace's limits on inotify and fanotify are the
    /// machine's in `/proc/sys/fs`, each file showing what the other took; a
    /// new one's are `INT_MAX` and its own.
    #[test]
    fn the_machine_s_notify_limits_are_the_first_user_namespace_s() {
        let mut a = Task::first();
        let names = [
            ("inotify_instances", "inotify/max_user_instances"),
            ("inotify_watches", "inotify/max_user_watches"),
            ("fanotify_groups", "fanotify/max_user_groups"),
            ("fanotify_marks", "fanotify/max_user_marks"),
        ];
        for (name, machine) in names {
            let name = format!("/proc/sys/user/max_{name}");
            let machine = format!("/proc/sys/fs/{machine}");
            assert_eq!(a.read_file(&name), a.read_file(&machine));
            assert_eq!(a.write_file(&name, "7"), 1);
            assert_eq!(a.read_file(&machine), "7\n");
            assert_eq!(a.write_file(&machine, "8"), 1);
            assert_eq!(a.read_file(&name), "8\n");
            let mut user = a.clone(CLONE_NEWUSER);
            assert_eq!(user.read_file(&name), "2147483647\n");
            assert_eq!(user.write_file(&name, "9"), 1);
            assert_eq!(user.read_file(&name), "9\n");
            assert_eq!(user.read_file(&machine), "8\n");
            assert_eq!(a.read_file(&name), "8\n");
        }
    }

    /// Watches count for the user that made their instance, in its user
    /// namespace and those above, and stop as each goes: removed, its file
    /// deleted, or its instance closed.
    #[test]
    fn inotify_counts_for_its_maker_and_up() {
        let (instances, watches) = (Item::InotifyInstance, Item::InotifyWatch);
        let mut a = Task::first();
        for path in ["/w1", "/w2", "/w3"] {
            a.directory(path);
        }
        a.notify_limit("inotify_instances", 1);
        let fd = a.call(INOTIFY_INIT1, &[0]);
        assert!(fd < 1024);
        assert_eq!(a.call(INOTIFY_INIT1, &[0]), e(Errno::EMFILE));
        a.notify_limit("inotify_watches", 2);
        let one = a.watch(fd, "/w1");
        assert!(one < 1024);
        assert!(a.watch(fd, "/w2") < 1024);
        assert_eq!(a.watch(fd, "/w3"), e(ENOSPC));
        assert_eq!(a.watch(fd, "/w1"), one);
        assert_eq!((a.made(instances), a.made(watches)), (1, 2));
        assert_eq!(a.call(INOTIFY_RM_WATCH, &[fd, one]), 0);
        assert_eq!(a.made(watches), 1);
        let path = a.path("/w2");
        assert_eq!(a.call(84, &[path]), 0);
        assert_eq!(a.made(watches), 0);

        // One in a new user namespace keeps to both limits.
        a.notify_limit("inotify_instances", 2);
        let mut user = a.clone(CLONE_NEWUSER);
        let own = user.call(INOTIFY_INIT1, &[0]);
        assert!(own < 1024);
        assert_eq!(user.call(INOTIFY_INIT1, &[0]), e(Errno::EMFILE));
        assert_eq!(a.made(instances), 2);
        user.notify_limit("inotify_watches", 0);
        assert_eq!(user.watch(own, "/w1"), e(ENOSPC));
        // The inherited instance is its maker's.
        assert!(user.watch(fd, "/w1") < 1024);
        user.notify_limit("inotify_watches", 2);
        assert!(user.watch(own, "/w1") < 1024);
        assert_eq!(a.made(watches), 2);
        assert_eq!(user.watch(own, "/w3"), e(ENOSPC));
        let namespace = Arc::clone(&user.1.state.credentials.user.0);
        assert_eq!(user.counted(watches, &namespace, 0), 1);
        user.exit();
        assert_eq!((a.made(instances), a.made(watches)), (1, 1));
        assert_eq!(a.call(3, &[fd]), 0);
        assert_eq!((a.made(instances), a.made(watches)), (0, 0));
    }

    /// The same for a fanotify group and its marks, which a group of
    /// `FAN_UNLIMITED_MARKS` has uncounted.
    #[test]
    fn fanotify_counts_for_its_maker_and_up() {
        let (groups, marks) = (Item::FanotifyGroup, Item::FanotifyMark);
        let (add, remove, flush) = (1, 2, 0x80);
        let mut a = Task::first();
        for path in ["/m1", "/m2", "/m3"] {
            a.directory(path);
        }
        a.notify_limit("fanotify_groups", 1);
        let fd = a.call(FANOTIFY_INIT, &[REPORT_FID, 0]);
        assert!(fd < 1024);
        assert_eq!(a.call(FANOTIFY_INIT, &[REPORT_FID, 0]), e(Errno::EMFILE));
        a.notify_limit("fanotify_marks", 2);
        assert_eq!(a.mark(fd, add, "/m1"), 0);
        assert_eq!(a.mark(fd, add, "/m2"), 0);
        assert_eq!(a.mark(fd, add, "/m2"), 0);
        assert_eq!(a.mark(fd, add, "/m3"), e(ENOSPC));
        assert_eq!((a.made(groups), a.made(marks)), (1, 2));
        assert_eq!(a.mark(fd, remove, "/m1"), 0);
        assert_eq!(a.made(marks), 1);
        let path = a.path("/m2");
        assert_eq!(a.call(84, &[path]), 0);
        assert_eq!(a.made(marks), 0);
        assert_eq!(a.mark(fd, add, "/m1"), 0);
        assert_eq!(a.mark(fd, flush, "/m1"), 0);
        assert_eq!(a.made(marks), 0);

        a.notify_limit("fanotify_groups", 3);
        let unlimited = a.call(FANOTIFY_INIT, &[REPORT_FID | 0x20, 0]);
        assert!(unlimited < 1024);
        for path in ["/m1", "/m3", "/"] {
            assert_eq!(a.mark(unlimited, add, path), 0);
        }
        assert_eq!((a.made(groups), a.made(marks)), (2, 0));
        assert_eq!(a.call(3, &[unlimited]), 0);

        a.notify_limit("fanotify_groups", 2);
        let mut user = a.clone(CLONE_NEWUSER);
        let own = user.call(FANOTIFY_INIT, &[REPORT_FID, 0]);
        assert!(own < 1024);
        assert_eq!(user.call(FANOTIFY_INIT, &[REPORT_FID, 0]), e(Errno::EMFILE));
        user.notify_limit("fanotify_marks", 0);
        assert_eq!(user.mark(own, add, "/m1"), e(ENOSPC));
        assert_eq!(user.mark(fd, add, "/m1"), 0);
        user.notify_limit("fanotify_marks", 9);
        assert_eq!(user.mark(own, add, "/m1"), 0);
        assert_eq!(user.mark(own, add, "/m3"), e(ENOSPC));
        assert_eq!((a.made(groups), a.made(marks)), (2, 2));
        user.exit();
        assert_eq!((a.made(groups), a.made(marks)), (1, 1));
        assert_eq!(a.call(3, &[fd]), 0);
        assert_eq!((a.made(groups), a.made(marks)), (0, 0));
    }

    /// An instance or group keeps the user namespace it counts in, and so
    /// that one's count, after the last task there has gone.
    #[test]
    fn a_notify_file_keeps_its_user_namespace() {
        for (number, args) in [(INOTIFY_INIT1, [0, 0]), (FANOTIFY_INIT, [REPORT_FID, 0])] {
            let mut a = Task::first();
            a.limit("user", 1);
            let mut user = a.clone(CLONE_NEWUSER);
            let pid = user.1.tid;
            let fd = user.call(number, &args);
            assert!(fd < 1024);
            let held = user.0.files.descriptor(fd).unwrap().file;
            user.exit();
            drop(user);
            a.wait(pid);
            assert_eq!(a.made(Kind::User), 1);
            assert_eq!(a.unshare(CLONE_NEWUSER), e(ENOSPC));
            drop(held);
            assert_eq!(a.made(Kind::User), 0);
            assert_eq!(a.unshare(CLONE_NEWUSER), 0);
        }
    }

    /// The first user namespace starts with half the threads of a machine
    /// with 4 GiB, a new one with `INT_MAX`; each shows its own. Whoever has
    /// `CAP_SYS_RESOURCE` in it writes, and nobody else, root neither, from
    /// 0 to `INT_MAX`.
    #[test]
    fn each_user_namespace_has_limits_its_own_capability_writes() {
        let mut a = Task::first();
        for (_, _, kind) in KINDS {
            assert_eq!(a.read(kind), "16384\n", "{kind}");
        }
        assert_eq!(a.write("uts", "7\n"), 2);
        for bad in ["-1", "2147483648", "x"] {
            assert_eq!(a.write("uts", bad), e(Errno::EINVAL), "{bad}");
        }
        assert_eq!(a.read("uts"), "7\n");
        let mut user = a.clone(0);
        user.become_user();
        let access = |t: &mut Task, mode| {
            let path = t.path("/proc/sys/user/max_uts_namespaces");
            t.call(21, &[path, mode])
        };
        assert_eq!(user.write("uts", "8"), e(Errno::EACCES));
        assert_eq!(access(&mut user, 4), 0);
        assert_eq!(access(&mut user, 2), e(Errno::EACCES));
        assert_eq!(user.unshare(CLONE_NEWUSER), 0);
        assert_eq!(user.read("uts"), "2147483647\n");
        assert_eq!(user.write("uts", "8"), 1);
        assert_eq!(user.read("uts"), "8\n");
        assert_eq!(a.read("uts"), "7\n");
        // Root without the capability.
        a.1.state.credentials.effective &= !crate::credentials::CAP_SYS_RESOURCE;
        assert_eq!(a.write("uts", "9"), e(Errno::EACCES));
        assert_eq!(access(&mut a, 1), e(Errno::EACCES));
    }

    /// At its limit a user makes no more of a kind with `unshare` or
    /// `clone`, whatever the other kinds it asks for with it, which are
    /// given back.
    #[test]
    fn a_refused_unshare_or_clone_leaves_the_counts_as_they_were() {
        let mut a = Task::first();
        let all = KINDS.iter().fold(0, |all, (_, flag, _)| all | flag);
        for (kind, flag, name) in KINDS {
            a.limit(name, 0);
            for flags in [flag, all] {
                assert_eq!(a.unshare(flags), e(ENOSPC), "unshare {name}");
                // `clone` has no flag for a time namespace.
                if flag != CLONE_NEWTIME {
                    let flags = flags & !CLONE_NEWTIME;
                    assert_eq!(a.call(56, &[flags | 17]), e(ENOSPC), "clone {name}");
                }
            }
            for (other, _, _) in KINDS {
                assert_eq!(a.made(other), 0, "{other:?} after {kind:?}");
            }
            a.limit(name, 1);
        }
        assert_eq!(a.unshare(CLONE_NEWUTS), 0);
        assert_eq!(a.made(Kind::Uts), 1);
        // The old one goes only once the new one is there.
        assert_eq!(a.unshare(CLONE_NEWUTS), e(ENOSPC));
        a.limit("uts", 2);
        assert_eq!(a.unshare(CLONE_NEWUTS), 0);
        assert_eq!(a.made(Kind::Uts), 1);
    }

    /// A kind the Landlock domain does not leave is `EPERM`, but at its limit
    /// a user is told that first (`ENOSPC`). Neither counts.
    #[test]
    fn a_limit_is_told_before_a_landlock_domain() {
        let mut a = Task::first();
        // A layer that handles LANDLOCK_PERMISSION_NAMESPACE_USE, with no rule.
        let ruleset = [0u64, 0, 0, 0, 0, 0, 1].map(u64::to_le_bytes).concat();
        a.2.write(GuestAddr(DATA), &ruleset).unwrap();
        let fd = a.call(444, &[DATA, ruleset.len() as u64, 0]);
        assert_eq!(a.call(446, &[fd, 0]), 0);
        for (kind, flag, name) in KINDS {
            for (most, refused) in [(0, ENOSPC), (1, Errno::EPERM), (1, Errno::EPERM)] {
                a.limit(name, most);
                assert_eq!(a.unshare(flag), e(refused), "unshare {name}, {most}");
                if flag != CLONE_NEWTIME {
                    assert_eq!(a.call(56, &[flag | 17]), e(refused), "clone {name}, {most}");
                }
                assert_eq!(a.made(kind), 0, "{name}");
            }
        }
    }

    /// A `clone` that fails after its namespaces are made gives them back
    /// too: `set_tid` here names a number in use.
    #[test]
    fn a_clone_that_fails_later_gives_its_namespaces_back() {
        let mut a = Task::first();
        let mut args = [0u64; 11];
        args[0] = CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWNS;
        args[4] = 17;
        args[8] = DATA + 128;
        args[9] = 1;
        let bytes: Vec<u8> = args.iter().flat_map(|w| w.to_le_bytes()).collect();
        a.2.write(GuestAddr(DATA), &bytes).unwrap();
        a.2.write(GuestAddr(DATA + 128), &1u32.to_le_bytes())
            .unwrap();
        assert_eq!(a.call(435, &[DATA, 88]), e(Errno::EEXIST));
        for (kind, _, _) in KINDS {
            assert_eq!(a.made(kind), 0, "{kind:?}");
        }
    }

    /// The refusal told is the first in the order the kinds are made in:
    /// a mount, UTS or IPC namespace's before a PID namespace's `EINVAL`,
    /// and that before the other kinds'.
    #[test]
    fn the_first_kind_refused_is_the_one_told() {
        let mut a = Task::first();
        assert_eq!(a.unshare(CLONE_NEWPID), 0);
        assert_eq!(a.unshare(CLONE_NEWPID), e(Errno::EINVAL));
        for (name, flag, told) in [
            ("mnt", CLONE_NEWNS, ENOSPC),
            ("uts", CLONE_NEWUTS, ENOSPC),
            ("ipc", CLONE_NEWIPC, ENOSPC),
            ("cgroup", CLONE_NEWCGROUP, Errno::EINVAL),
            ("net", CLONE_NEWNET, Errno::EINVAL),
            ("time", CLONE_NEWTIME, Errno::EINVAL),
        ] {
            a.limit(name, 0);
            assert_eq!(a.unshare(CLONE_NEWPID | flag), e(told), "{name}");
        }
        // A user namespace's limit comes before the chroot's `EPERM`.
        a.limit("user", 0);
        let jail = a.path("/jail");
        assert_eq!(a.call(83, &[jail, 0o755]), 0);
        assert_eq!(a.call(161, &[jail]), 0);
        assert_eq!(a.unshare(CLONE_NEWUSER), e(ENOSPC));
    }

    /// A namespace made in a nested user namespace counts for its maker
    /// there and for the nested one's maker in the namespaces above, each
    /// of which may refuse it.
    #[test]
    fn a_namespace_counts_up_to_the_first_user_namespace() {
        let mut a = Task::first();
        let mut b = a.clone(0);
        b.become_user();
        assert_eq!(b.unshare(CLONE_NEWUSER), 0);
        let outer = Arc::clone(&b.1.state.credentials.user.0);
        assert_eq!(b.write("uts", "1"), 1);
        let mut c = b.clone(0);
        assert_eq!(c.unshare(CLONE_NEWUTS), 0);
        assert_eq!(b.counted(Kind::Uts, &outer, 1000), 1);
        assert_eq!(b.counted(Kind::Uts, crate::users::first(), 1000), 1);
        assert_eq!(b.unshare(CLONE_NEWUTS), e(ENOSPC));
        // The first namespace's limit, though the nested one has room.
        assert_eq!(b.write("uts", "9"), 1);
        a.limit("uts", 1);
        assert_eq!(b.unshare(CLONE_NEWUTS), e(ENOSPC));
        assert_eq!(b.counted(Kind::Uts, &outer, 1000), 1);
        // Root of the first namespace has a count of its own.
        assert_eq!(a.unshare(CLONE_NEWUTS), 0);
        c.exit();
        assert_eq!(b.unshare(CLONE_NEWUTS), 0);
    }

    /// A task that ends lets go of its namespaces before its parent can
    /// learn of it, but of its PID and user ones only as it is reaped.
    #[test]
    fn a_zombie_keeps_its_pid_and_user_namespaces_alone() {
        let mut a = Task::first();
        let all = KINDS.iter().fold(0, |all, (_, flag, _)| all | flag);
        let mut b = a.clone(all & !CLONE_NEWTIME);
        assert_eq!(b.unshare(CLONE_NEWTIME), 0);
        for (kind, _, _) in KINDS {
            assert_eq!(a.made(kind), 1, "{kind:?}");
        }
        b.exit();
        let kept = |kind| u64::from(matches!(kind, Kind::Pid | Kind::User));
        for (kind, _, _) in KINDS {
            assert_eq!(a.made(kind), kept(kind), "{kind:?}");
        }
        let pid = b.1.tid;
        drop(b);
        a.wait(pid);
        for (kind, _, _) in KINDS {
            assert_eq!(a.made(kind), 0, "{kind:?}");
        }
    }

    /// A descriptor of a namespace's file keeps it counted, and the user
    /// namespace it counts in, once no task is in it.
    #[test]
    fn a_descriptor_keeps_a_namespace_counted() {
        let mut a = Task::first();
        let mut b = a.clone(CLONE_NEWUSER | CLONE_NEWUTS);
        let pid = b.1.tid;
        let fd = a.open(&format!("/proc/{pid}/ns/uts"), 0);
        assert!(fd < 1024, "{}", fd as i64);
        b.exit();
        drop(b);
        a.wait(pid);
        assert_eq!((a.made(Kind::Uts), a.made(Kind::User)), (1, 1));
        assert_eq!(a.call(3, &[fd]), 0);
        assert_eq!((a.made(Kind::Uts), a.made(Kind::User)), (0, 0));
    }

    /// A socket keeps its network namespace counted, and an attached
    /// segment its IPC namespace, once the task has left them.
    #[test]
    fn a_socket_and_a_segment_keep_their_namespaces_counted() {
        let mut a = Task::first();
        assert_eq!(a.unshare(CLONE_NEWNET | CLONE_NEWIPC), 0);
        let socket = a.call(41, &[2, 2, 0]);
        assert!(socket < 1024, "{}", socket as i64);
        let id = a.call(29, &[0, 4096, 0o1600]);
        let at = a.call(30, &[id, 0, 0]);
        assert_eq!(at % 4096, 0, "{}", at as i64);
        assert_eq!(a.unshare(CLONE_NEWNET | CLONE_NEWIPC), 0);
        assert_eq!((a.made(Kind::Net), a.made(Kind::Ipc)), (2, 2));
        assert_eq!(a.call(3, &[socket]), 0);
        assert_eq!(a.call(11, &[at, 4096]), 0);
        assert_eq!((a.made(Kind::Net), a.made(Kind::Ipc)), (1, 1));
    }

    /// A mount of a namespace's file keeps it counted, shows it once the
    /// task has left it, and lets it go as it is unmounted.
    #[test]
    fn a_mount_of_its_file_keeps_a_namespace_counted() {
        let mut a = Task::first();
        assert_eq!(a.unshare(CLONE_NEWUTS), 0);
        let inode = |t: &mut Task, path: &str| {
            let path = t.path(path);
            assert_eq!(t.call(4, &[path, DATA + 0x400]), 0);
            t.2.read_u64(GuestAddr(DATA + 0x408)).unwrap()
        };
        let first = inode(&mut a, "/proc/self/ns/uts");
        let file = a.path("/at");
        let fd = a.call(2, &[file, 0o101, 0o600]);
        assert_eq!(a.call(3, &[fd]), 0);
        a.2.write(GuestAddr(DATA), b"/at\0/proc/self/ns/uts\0")
            .unwrap();
        assert_eq!(a.call(165, &[DATA + 4, DATA, 0, 0x1000]), 0);
        assert_eq!(a.unshare(CLONE_NEWUTS), 0);
        assert_eq!(a.made(Kind::Uts), 2);
        assert_eq!(inode(&mut a, "/at"), first);
        assert_ne!(inode(&mut a, "/proc/self/ns/uts"), first);
        let at = a.path("/at");
        assert_eq!(a.call(166, &[at, 0]), 0);
        assert_eq!(a.made(Kind::Uts), 1);
    }

    /// Root neither writes a namespace's file nor changes it: open, access,
    /// truncate, chmod and chown by its link.
    #[test]
    fn nobody_writes_a_namespace_s_file() {
        let mut a = Task::first();
        for (nr, args) in [
            (2, [1, 0]),
            (2, [0o1000, 0]),
            (21, [2, 0]),
            (76, [0, 0]),
            (90, [0o600, 0]),
            (92, [1, 1]),
        ] {
            let link = a.path("/proc/self/ns/uts");
            let got = a.call(nr, &[link, args[0], args[1]]);
            assert_eq!(got, e(Errno::EPERM), "{nr} {args:?}");
        }
        let link = a.path("/proc/self/ns/uts");
        assert_eq!(a.call(21, &[link, 4]), 0);
    }

    /// `shmdt` finds a segment whose IPC namespace the task has left, and
    /// one whose namespace only the mapping keeps.
    #[test]
    fn shmdt_takes_a_segment_of_a_namespace_left() {
        let mut a = Task::first();
        assert_eq!(a.unshare(CLONE_NEWIPC), 0);
        let id = a.call(29, &[0, 4096, 0o1600]);
        let at = a.call(30, &[id, 0, 0]);
        assert_eq!(at % 4096, 0, "{}", at as i64);
        assert_eq!(a.unshare(CLONE_NEWIPC), 0);
        assert_eq!(a.made(Kind::Ipc), 2);
        assert_eq!(a.call(67, &[at]), 0);
        assert_eq!(a.made(Kind::Ipc), 1);
        assert_eq!(a.call(67, &[at]), e(Errno::EINVAL));
    }

    /// `open_tree` copies a mount of a mount namespace's file but with
    /// `OPEN_TREE_DROP_MNTNS_MOUNTS`, and a new namespace takes none.
    #[test]
    fn a_mount_of_a_mount_namespace_s_file_is_left_out_of_new_namespaces() {
        let mut a = Task::first();
        for dir in ["/on", "/to"] {
            let dir = a.path(dir);
            assert_eq!(a.call(83, &[dir, 0o755]), 0);
        }
        a.2.write(GuestAddr(DATA), b"/on\0tmpfs\0").unwrap();
        assert_eq!(a.call(165, &[DATA + 4, DATA, DATA + 4, 0]), 0);
        let file = a.path("/on/ns");
        let fd = a.call(2, &[file, 0o101, 0o600]);
        assert_eq!(a.call(3, &[fd]), 0);
        let mut newer = a.clone(CLONE_NEWNS);
        let link = format!("/on/ns\0/proc/{}/ns/mnt\0", newer.1.tid);
        a.2.write(GuestAddr(DATA), link.as_bytes()).unwrap();
        assert_eq!(a.call(165, &[DATA + 7, DATA, 0, 0x1000]), 0);
        newer.exit();
        let shown = |t: &mut Task, path: &str| {
            let path = t.path(path);
            assert_eq!(t.call(4, &[path, DATA + 0x400]), 0);
            // Its mode: a namespace's file is read-only.
            t.2.read_u64(GuestAddr(DATA + 0x418)).unwrap() as u32 & 0o777 == 0o444
        };
        assert!(shown(&mut a, "/on/ns"));
        // open_tree's AT_RECURSIVE | OPEN_TREE_CLONE, and with the flag.
        let here = -100i64 as u64;
        for (flags, kept) in [(0x8001, true), (0x8005, false)] {
            let on = a.path("/on");
            let tree = a.call(428, &[here, on, flags]);
            assert!(tree < 1024, "{}", tree as i64);
            a.2.write(GuestAddr(DATA), b"\0/to\0").unwrap();
            assert_eq!(a.call(429, &[tree, DATA, here, DATA + 1, 4]), 0);
            assert_eq!(shown(&mut a, "/to/ns"), kept, "{flags:#x}");
            let to = a.path("/to");
            assert_eq!(a.call(166, &[to, 2]), 0);
        }
        let mut b = a.clone(CLONE_NEWNS);
        assert!(!shown(&mut b, "/on/ns"));
        assert!(shown(&mut a, "/on/ns"));
    }

    /// A detached mount tree counts as a mount namespace until its
    /// descriptor closes or it is attached, and a namespace that
    /// `OPEN_TREE_NAMESPACE` makes until its descriptor closes. At the limit
    /// `fsmount` and `open_tree` are refused.
    #[test]
    fn a_detached_tree_counts_as_a_mount_namespace() {
        const CLONE: u64 = 1;
        const NAMESPACE: u64 = 2;
        let mut a = Task::first();
        let here = -100i64 as u64;
        let tmpfs = |a: &mut Task| {
            let kind = a.path("tmpfs");
            let context = a.call(430, &[kind, 0]);
            assert_eq!(a.call(431, &[context, 6, 0, 0, 0]), 0);
            let tree = a.call(432, &[context, 0, 0]);
            a.call(3, &[context]);
            tree
        };
        let open_tree = |a: &mut Task, path: &str, flags| {
            let path = a.path(path);
            a.call(428, &[here, path, flags])
        };
        let dir = a.path("/on");
        assert_eq!(a.call(83, &[dir, 0o755]), 0);
        let tree = tmpfs(&mut a);
        assert!(tree < 1024, "{}", tree as i64);
        assert_eq!(a.made(Kind::Mnt), 1);
        a.2.write(GuestAddr(DATA), b"\0/on\0").unwrap();
        // move_mount(tree, "", AT_FDCWD, "/on", MOVE_MOUNT_F_EMPTY_PATH)
        assert_eq!(a.call(429, &[tree, DATA, here, DATA + 1, 4]), 0);
        assert_eq!(a.made(Kind::Mnt), 0);
        assert_eq!(a.call(3, &[tree]), 0);
        for flags in [CLONE, NAMESPACE] {
            let tree = open_tree(&mut a, "/on", flags);
            assert!(tree < 1024, "{flags}: {}", tree as i64);
            assert_eq!(a.made(Kind::Mnt), 1, "{flags}");
            let twin = a.call(32, &[tree]);
            assert_eq!(a.call(3, &[tree]), 0);
            assert_eq!(a.made(Kind::Mnt), 1, "{flags}");
            assert_eq!(a.call(3, &[twin]), 0);
            assert_eq!(a.made(Kind::Mnt), 0, "{flags}");
        }
        a.limit("mnt", 0);
        assert_eq!(tmpfs(&mut a), e(ENOSPC));
        for flags in [CLONE, NAMESPACE] {
            assert_eq!(open_tree(&mut a, "/on", flags), e(ENOSPC));
        }
        // What is found first is told first.
        assert_eq!(open_tree(&mut a, "/none", CLONE), e(Errno::ENOENT));
        let file = a.path("/file");
        assert!(a.call(2, &[file, 0o101, 0o644]) < 1024);
        assert_eq!(open_tree(&mut a, "/file", NAMESPACE), e(Errno::ENOTDIR));
        assert_eq!(a.made(Kind::Mnt), 0);
    }
}
