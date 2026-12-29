use super::*;
use paludarium_host::testing::RecordingHost;
use paludarium_loader::testing::tiny_exec;
use paludarium_vfs::FileSystem;
use std::time::Duration;

/// write(1, DATA, 3); exit_group(3)
const HELLO: [u8; 34] = [
    0xb8, 1, 0, 0, 0, 0xbf, 1, 0, 0, 0, 0xbe, 0x00, 0x20, 0x40, 0x00, 0xba, 3, 0, 0, 0, 0x0f, 0x05,
    0xb8, 231, 0, 0, 0, 0xbf, 3, 0, 0, 0, 0x0f, 0x05,
];

fn session(code: &[u8], host: Arc<RecordingHost>) -> Session {
    let config = Config::new("/prog", vec![b"prog".to_vec()])
        .with_env("A", "1")
        .with_file("/prog", tiny_exec(code, b"hi\n"));
    Session::new(config, host).unwrap()
}

fn with_data(code: &[u8], data: &[u8], host: Arc<RecordingHost>) -> Session {
    let config =
        Config::new("/prog", vec![b"prog".to_vec()]).with_file("/prog", tiny_exec(code, data));
    Session::new(config, host).unwrap()
}

/// The code of a system call with these arguments, each zero-extended.
fn call(number: u32, arguments: [u32; 6]) -> Vec<u8> {
    // mov edi, esi, edx, r10d, r8d and r9d
    let into: [&[u8]; 6] = [
        &[0xbf],
        &[0xbe],
        &[0xba],
        &[0x41, 0xba],
        &[0x41, 0xb8],
        &[0x41, 0xb9],
    ];
    let mut code = vec![0xb8]; // mov eax
    code.extend(number.to_le_bytes());
    for (into, argument) in into.into_iter().zip(arguments) {
        code.extend(into);
        code.extend(argument.to_le_bytes());
    }
    code.extend([0x0f, 0x05]);
    code
}

/// Runs `s` beside the test, which fails, rather than waits for good, if the
/// guest does not end.
fn ends(s: &Arc<Session>) -> Result<ExitStatus, paludarium_types::Error> {
    let (done, finished) = std::sync::mpsc::channel();
    let running = Arc::clone(s);
    std::thread::spawn(move || done.send(running.run()));
    let result = finished.recv_timeout(Duration::from_secs(20));
    if result.is_err() {
        s.kill();
    }
    result.expect("the guest does not end")
}

#[test]
fn runs_a_program_to_exit_and_captures_output() {
    let host = Arc::new(RecordingHost::new());
    let s = session(&HELLO, host.clone());
    assert_eq!(s.run(), Ok(ExitStatus::Exited(3)));
    assert_eq!(host.stdout(), b"hi\n");
    assert_eq!(s.termination_detail(), None);
}

/// A thread that still runs as another ends the process with `exit_group`
/// has no exception, though its run stops short.
#[test]
fn a_thread_running_at_exit_group_leaves_no_termination_detail() {
    let code = [
        0xbf, 0, 0x0f, 0x01, 0, // mov edi, CLONE_VM | FS | FILES | SIGHAND | THREAD
        0x31, 0xf6, // xor esi, esi
        0x31, 0xd2, // xor edx, edx
        0x45, 0x31, 0xd2, // xor r10d, r10d
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0xb8, 56, 0, 0, 0, // mov eax, clone
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x75, 0x0a, // jne the old thread's part
        0xc6, 0x04, 0x25, 0x10, 0x20, 0x40, 0, 1, // mov byte [0x402010], 1
        0xeb, 0xfe, // itself, for good
        0x80, 0x3c, 0x25, 0x10, 0x20, 0x40, 0, 0, // cmp byte [0x402010], 0
        0x74, 0xf6, // je the compare
        0x31, 0xff, // xor edi, edi
        0xb8, 231, 0, 0, 0, // mov eax, exit_group
        0x0f, 0x05, // syscall
    ];
    for _ in 0..20 {
        let s = Arc::new(session(&code, Arc::new(RecordingHost::new())));
        assert_eq!(ends(&s), Ok(ExitStatus::Exited(0)));
        assert_eq!(s.termination_detail(), None);
    }
}

#[test]
fn runtime_cache_fallback_preserves_syscall_output_and_exit() {
    struct Fallback(std::sync::atomic::AtomicUsize);
    impl CodeCache for Fallback {
        fn try_run(
            &self,
            _: &mut paludarium_cpu::CpuState,
            _: &AddressSpace,
        ) -> Option<ExitReason> {
            self.0.fetch_add(1, Ordering::Relaxed);
            None
        }
        fn invalidate(&self, _: paludarium_types::GuestAddr) {}
    }
    let host = Arc::new(RecordingHost::new());
    let cache = Arc::new(Fallback(std::sync::atomic::AtomicUsize::new(0)));
    let s = session(&HELLO, host.clone()).with_code_cache(cache.clone());
    assert_eq!(s.run(), Ok(ExitStatus::Exited(3)));
    assert_eq!(host.stdout(), b"hi\n");
    assert!(cache.0.load(Ordering::Relaxed) > 0);
    assert_eq!(s.termination_detail(), None);
}

/// A cache that skips first runs is asked about a loop only once its block has
/// run, and never about code that runs once, nor about code it refuses from
/// the decoded instructions.
#[test]
fn a_cache_that_skips_first_runs_sees_only_code_that_runs_again() {
    struct Asked(std::sync::Mutex<Vec<u64>>, usize);
    impl CodeCache for Asked {
        fn skip_first_run(&self) -> bool {
            true
        }
        /// Refuses each time all but the last of the instructions known.
        fn refuses(&self, following: &[paludarium_decoder::Instruction]) -> usize {
            (following.len() - 1).min(self.1)
        }
        fn try_run(
            &self,
            state: &mut paludarium_cpu::CpuState,
            _: &AddressSpace,
        ) -> Option<ExitReason> {
            self.0.lock().unwrap().push(state.rip.0);
            None
        }
        fn invalidate(&self, _: paludarium_types::GuestAddr) {}
    }
    let asked = |code: &[u8], refused| {
        let cache = Arc::new(Asked(std::sync::Mutex::new(Vec::new()), refused));
        let s = session(code, Arc::new(RecordingHost::new())).with_code_cache(cache.clone());
        assert_eq!(s.run(), Ok(ExitStatus::Exited(3)));
        cache.0.lock().unwrap().clone()
    };
    assert_eq!(asked(&HELLO, 0), Vec::<u64>::new());
    // mov ecx, 3; again: nop; dec ecx; jnz again; mov eax, 231; mov edi, 3;
    // syscall. The first turn runs in the block of the first instruction, the
    // second is the first run of the block at `again`, the third its second.
    let code = [
        0xb9, 3, 0, 0, 0, 0x90, 0xff, 0xc9, 0x75, 0xfb, 0xb8, 231, 0, 0, 0, 0xbf, 3, 0, 0, 0, 0x0f,
        0x05,
    ];
    let again = asked(&code, 0);
    assert_eq!(again.len(), 3);
    assert_eq!(again, [again[0], again[0] + 1, again[0] + 3]);
    assert_eq!(asked(&code, usize::MAX), again[2..]);
}

#[test]
fn runtime_default_and_explicit_fallback_preserve_fault_detail() {
    for explicit_cache in [false, true] {
        let host = Arc::new(RecordingHost::new());
        let s = session(&[0x0f, 0x0b], host);
        let s = if explicit_cache {
            s.with_code_cache(Arc::new(NoopCodeCache))
        } else {
            s
        };
        assert_eq!(s.run(), Ok(ExitStatus::Signaled(signal::SIGILL)));
        assert!(matches!(
            s.termination_detail(),
            Some(ExitReason::InvalidOpcode { .. })
        ));
    }
}

#[test]
fn unimplemented_syscalls_are_recorded_once_in_order() {
    // mov eax, 999; syscall; mov eax, 500; syscall; mov eax, 999; syscall;
    // mov eax, 60; xor edi, edi; syscall
    let code = [
        0xb8, 0xe7, 0x03, 0, 0, 0x0f, 0x05, 0xb8, 0xf4, 0x01, 0, 0, 0x0f, 0x05, 0xb8, 0xe7, 0x03,
        0, 0, 0x0f, 0x05, 0xb8, 0x3c, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05,
    ];
    let s = session(&code, Arc::new(RecordingHost::new()));
    assert_eq!(s.unimplemented_syscalls(), Vec::<u64>::new());
    assert_eq!(s.run(), Ok(ExitStatus::Exited(0)));
    assert_eq!(s.unimplemented_syscalls(), vec![500, 999]);
}

#[test]
fn guest_exceptions_become_signals() {
    let host = Arc::new(RecordingHost::new());
    let s = session(&[0x0f, 0x0b], host.clone());
    assert_eq!(s.run(), Ok(ExitStatus::Signaled(signal::SIGILL)));
    assert!(matches!(
        s.termination_detail(),
        Some(ExitReason::InvalidOpcode { .. })
    ));
    let s = session(&[0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0], host.clone());
    assert_eq!(s.run(), Ok(ExitStatus::Signaled(signal::SIGSEGV)));
    let s = session(&[0xf4], host);
    assert_eq!(s.run(), Ok(ExitStatus::Signaled(signal::SIGSEGV)));
}

#[test]
fn kill_stops_an_endless_guest_at_a_budget_boundary() {
    let host = Arc::new(RecordingHost::new());
    let s = Arc::new(session(&[0xeb, 0xfe], host).with_budget(1000));
    let runner = {
        let s = Arc::clone(&s);
        std::thread::spawn(move || s.run())
    };
    std::thread::sleep(Duration::from_millis(50));
    s.kill();
    let result = runner.join().unwrap();
    assert_eq!(result, Ok(ExitStatus::Signaled(signal::SIGKILL)));
    // The kill is in the result. The budget only cuts a run into pieces and
    // ends no guest, so it is not told as an exception.
    assert_eq!(s.termination_detail(), None);
}

/// The exception of one thread stays the detail, though the process it ends
/// has another thread that runs, whose own run stops short.
#[test]
fn an_exception_is_told_though_another_thread_runs() {
    let code = [
        0xbf, 0, 0x0f, 0x01, 0, // mov edi, CLONE_VM | FS | FILES | SIGHAND | THREAD
        0x31, 0xf6, // xor esi, esi
        0x31, 0xd2, // xor edx, edx
        0x45, 0x31, 0xd2, // xor r10d, r10d
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0xb8, 56, 0, 0, 0, // mov eax, clone
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x75, 0x0a, // jne the old thread's part
        0xc6, 0x04, 0x25, 0x10, 0x20, 0x40, 0, 1, // mov byte [0x402010], 1
        0xeb, 0xfe, // itself, for good
        0x80, 0x3c, 0x25, 0x10, 0x20, 0x40, 0, 0, // cmp byte [0x402010], 0
        0x74, 0xf6, // je the compare
        0x0f, 0x0b, // ud2
    ];
    for _ in 0..20 {
        let s = Arc::new(session(&code, Arc::new(RecordingHost::new())));
        assert_eq!(ends(&s), Ok(ExitStatus::Signaled(signal::SIGILL)));
        assert!(
            matches!(
                s.termination_detail(),
                Some(ExitReason::InvalidOpcode { .. })
            ),
            "{:?}",
            s.termination_detail()
        );
    }
}

/// The exception that ended one run is not told of the next, which ends
/// without one.
#[test]
fn an_exception_is_not_told_of_the_next_run() {
    let code = [
        0xb8, 83, 0, 0, 0, // mov eax, mkdir
        0xbf, 0x00, 0x20, 0x40, 0, // mov edi, DATA
        0xbe, 0xed, 0x01, 0, 0, // mov esi, 0o755
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x75, 0x02, // jne past the ud2, as it is there already
        0x0f, 0x0b, // ud2
        0x31, 0xff, // xor edi, edi
        0xb8, 231, 0, 0, 0, // mov eax, exit_group
        0x0f, 0x05, // syscall
    ];
    let config = Config::new("/prog", vec![b"prog".to_vec()])
        .with_file("/prog", tiny_exec(&code, b"/tmp/d\0"));
    let s = Session::new(config, Arc::new(RecordingHost::new())).unwrap();
    let fs = s.initial_file_system().unwrap();
    let first = s.run_with_file_system(Arc::clone(&fs));
    assert_eq!(first, Ok(ExitStatus::Signaled(signal::SIGILL)));
    assert!(s.termination_detail().is_some());
    assert_eq!(s.run_with_file_system(fs), Ok(ExitStatus::Exited(0)));
    assert_eq!(s.termination_detail(), None);
}

/// A write that finds no memory under the limit ends the guest by SIGKILL:
/// the fault it stopped with is not what ended it.
#[test]
fn a_guest_out_of_memory_leaves_no_termination_detail() {
    let code = [
        0xb8, 9, 0, 0, 0, // mov eax, mmap
        0x31, 0xff, // xor edi, edi
        0xbe, 0, 0, 0, 4, // mov esi, 64 MiB
        0xba, 3, 0, 0, 0, // mov edx, PROT_READ | PROT_WRITE
        0x41, 0xba, 0x22, 0, 0, 0, // mov r10d, MAP_PRIVATE | MAP_ANONYMOUS
        0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov r8, -1
        0x45, 0x31, 0xc9, // xor r9d, r9d
        0x0f, 0x05, // syscall
        0xc6, 0x00, 1, // mov byte [rax], 1
        0x48, 0x05, 0, 0x10, 0, 0, // add rax, 4096
        0xeb, 0xf5, // to the mov
    ];
    let mut config =
        Config::new("/prog", vec![b"prog".to_vec()]).with_file("/prog", tiny_exec(&code, b""));
    config.limits.memory = Some(8 << 20);
    let s = Arc::new(Session::new(config, Arc::new(RecordingHost::new())).unwrap());
    assert_eq!(ends(&s), Ok(ExitStatus::Signaled(signal::SIGKILL)));
    assert_eq!(s.termination_detail(), None);
}

/// A signal (SIGTERM) sent to a thread running guest code ends its run at once, as
/// Linux interrupts a running task: with no budget to end the run, the
/// signal still takes the endless guest down.
#[test]
fn a_signal_reaches_a_guest_that_runs_without_end() {
    let host = Arc::new(RecordingHost::new());
    let s = Arc::new(session(&[0xeb, 0xfe], host).with_budget(u64::MAX));
    let (done, finished) = std::sync::mpsc::channel();
    {
        let s = Arc::clone(&s);
        std::thread::spawn(move || done.send(s.run()));
    }
    std::thread::sleep(Duration::from_millis(50));
    s.signal(15).unwrap();
    let result = finished.recv_timeout(Duration::from_secs(20));
    if result.is_err() {
        s.kill();
    }
    assert_eq!(result, Ok(Ok(ExitStatus::Signaled(15))));
    assert_eq!(s.termination_detail(), None);
}

/// An exception whose handler cannot be entered, as the stack is bad, ends
/// the guest by SIGSEGV, and is what is told.
#[test]
fn an_exception_whose_handler_cannot_be_entered_is_told() {
    let mut code = call(13, [8, 0x40_2000, 0, 8, 0, 0]); // rt_sigaction(SIGFPE, DATA, 0, 8)
    code.extend([
        0x31, 0xe4, // xor esp, esp
        0x31, 0xc9, // xor ecx, ecx
        0xf7, 0xf1, // div ecx
    ]);
    // The handler, SA_RESTORER, the restorer and no mask.
    let action = [0x40_1000u64, 0x0400_0000, 0x40_1000, 0];
    let data: Vec<u8> = action.into_iter().flat_map(u64::to_le_bytes).collect();
    let s = Arc::new(with_data(&code, &data, Arc::new(RecordingHost::new())));
    assert_eq!(ends(&s), Ok(ExitStatus::Signaled(signal::SIGSEGV)));
    let detail = s.termination_detail();
    assert!(
        matches!(detail, Some(ExitReason::ArithmeticFault { .. })),
        "{detail:?}"
    );
}

/// A guest that touches a missing page a `userfaultfd` with `features`
/// registered.
fn touches_a_registered_page(features: u64) -> (Arc<Session>, Arc<RecordingHost>) {
    const PAGE: u32 = 0x1000_0000;
    let code = [
        call(9, [PAGE, 4096, 3, 0x32, u32::MAX, 0]), // mmap, MAP_FIXED
        call(323, [0, 0, 0, 0, 0, 0]),               // userfaultfd, which is 3
        call(16, [3, 0xc018_aa3f, 0x40_2000, 0, 0, 0]), // UFFDIO_API
        call(16, [3, 0xc020_aa00, 0x40_2018, 0, 0, 0]), // UFFDIO_REGISTER
        vec![0x85, 0xc0, 0x75, 0x30],                // test eax, eax; jne the ud2
        call(1, [1, 0x40_2000, 1, 0, 0, 0]),         // write a byte: it is next
        vec![0x8a, 0x04, 0x25, 0, 0, 0, 0x10, 0x90], // mov al, [PAGE]; nop
        vec![0x0f, 0x0b],                            // ud2
    ]
    .concat();
    let data: Vec<u8> = [0xaa, features, 0, u64::from(PAGE), 4096, 1, 0]
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect();
    let host = Arc::new(RecordingHost::new());
    (Arc::new(with_data(&code, &data, host.clone())), host)
}

/// A page fault that a `userfaultfd` turns into SIGBUS is told.
#[test]
fn a_fault_that_a_userfaultfd_answers_with_sigbus_is_told() {
    let (s, _) = touches_a_registered_page(1 << 7); // UFFD_FEATURE_SIGBUS
    assert_eq!(ends(&s), Ok(ExitStatus::Signaled(signal::SIGBUS)));
    let detail = s.termination_detail();
    assert!(
        matches!(detail, Some(ExitReason::PageFault { .. })),
        "{detail:?}"
    );
}

/// A SIGSEGV sent to a thread that waits for a page is no page fault.
#[test]
fn a_sent_signal_is_not_told_as_the_fault_it_interrupts() {
    let (s, host) = touches_a_registered_page(0);
    let sender = {
        let s = Arc::clone(&s);
        std::thread::spawn(move || {
            // The page is touched right after the byte.
            for _ in 0..2000 {
                if !host.stdout().is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(100));
            s.signal(signal::SIGSEGV).unwrap();
        })
    };
    assert_eq!(ends(&s), Ok(ExitStatus::Signaled(signal::SIGSEGV)));
    sender.join().unwrap();
    assert_eq!(s.termination_detail(), None);
}

/// A guest whose filter traps `time`, which it calls through the `vsyscall`
/// page, has no SIGSYS handler: the entry's fault is not what ends it.
#[test]
fn a_trap_of_seccomp_at_a_vsyscall_is_not_told_as_its_fault() {
    let code = [
        call(157, [38, 1, 0, 0, 0, 0]),        // prctl(PR_SET_NO_NEW_PRIVS)
        call(317, [1, 0, 0x40_2000, 0, 0, 0]), // seccomp(SET_MODE_FILTER)
        vec![0x31, 0xff],                      // xor edi, edi
        vec![0x48, 0xc7, 0xc0, 0, 0x04, 0x60, 0xff], // mov rax, the entry of time
        vec![0xff, 0xd0],                      // call rax
        vec![0x0f, 0x0b],                      // ud2
    ]
    .concat();
    let instruction = |code: u16, yes: u8, no: u8, k: u32| {
        let k = k.to_le_bytes();
        let code = code.to_le_bytes();
        [code[0], code[1], yes, no, k[0], k[1], k[2], k[3]]
    };
    let mut data = 4u64.to_le_bytes().to_vec(); // struct sock_fprog
    data.extend(0x40_2010u64.to_le_bytes());
    data.extend(instruction(0x20, 0, 0, 0)); // the number
    data.extend(instruction(0x15, 0, 1, 201)); // time
    data.extend(instruction(0x06, 0, 0, 0x3_0000)); // SECCOMP_RET_TRAP
    data.extend(instruction(0x06, 0, 0, 0x7fff_0000)); // SECCOMP_RET_ALLOW
    let s = Arc::new(with_data(&code, &data, Arc::new(RecordingHost::new())));
    assert_eq!(ends(&s), Ok(ExitStatus::Signaled(31)));
    assert_eq!(s.termination_detail(), None);
}

/// A signal sent before a run waits for it, and what ended one run leaves
/// nothing for the next.
#[test]
fn a_session_runs_again_after_a_signal_ended_it() {
    // HELLO's write, then a loop without end.
    let mut code = HELLO[..22].to_vec();
    code.extend([0xeb, 0xfe]);
    let host = Arc::new(RecordingHost::new());
    let s = Arc::new(session(&code, host.clone()).with_budget(u64::MAX));
    let limit = Duration::from_secs(20);
    // Runs it beside the test, which so ends even if the program does not.
    let run = || {
        let (done, finished) = std::sync::mpsc::channel();
        let s = Arc::clone(&s);
        std::thread::spawn(move || done.send(s.run()));
        finished
    };
    let ends = |finished: std::sync::mpsc::Receiver<_>, number, round| {
        let result = finished.recv_timeout(limit);
        if result.is_err() {
            s.kill();
        }
        assert_eq!(
            result,
            Ok(Ok(ExitStatus::Signaled(number))),
            "round {round}"
        );
    };
    for (round, number) in [15, 15, 9, 10].into_iter().enumerate() {
        s.signal(15).unwrap();
        ends(run(), 15, round);
        let before = host.stdout().len();
        let finished = run();
        // Nothing left of the run before ends it: it writes and goes on.
        let started = std::time::Instant::now();
        while host.stdout().len() == before && started.elapsed() < limit {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(host.stdout().len() > before && finished.try_recv().is_err());
        s.signal(number).unwrap();
        ends(finished, number, round);
    }
}

/// A kill reaches a thread that runs without end through the same stop.
#[test]
fn kill_reaches_a_guest_that_runs_without_end() {
    let host = Arc::new(RecordingHost::new());
    let s = Arc::new(session(&[0xeb, 0xfe], host).with_budget(u64::MAX));
    let (done, finished) = std::sync::mpsc::channel();
    {
        let s = Arc::clone(&s);
        std::thread::spawn(move || done.send(s.run()));
    }
    std::thread::sleep(Duration::from_millis(50));
    s.kill();
    let result = finished.recv_timeout(Duration::from_secs(20));
    assert_eq!(result, Ok(Ok(ExitStatus::Signaled(signal::SIGKILL))));
}

/// A kill reaches every thread of the guest, each in a run without end:
/// one beside a main thread that runs without end too, and one whose main
/// thread has exited.
#[test]
fn kill_reaches_every_thread_that_runs_without_end() {
    // clone(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
    // CLONE_THREAD, 0, 0, 0, 0); test eax, eax; jz spin;
    let start = [
        0xb8, 0x38, 0, 0, 0, 0xbf, 0x00, 0x0f, 0x01, 0x00, 0x31, 0xf6, 0x31, 0xd2, 0x45, 0x31,
        0xd2, 0x4d, 0x31, 0xc0, 0x0f, 0x05, 0x85, 0xc0, 0x74, 0x09,
    ];
    // The main thread: `jmp .` (padded), or exit(0) of the thread alone.
    let spin = [0xeb, 0xfe, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90];
    let exit = [0xb8, 0x3c, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05];
    for main in [spin, exit] {
        // spin: jmp .
        let code = [&start[..], &main[..], &[0xeb, 0xfe]].concat();
        let host = Arc::new(RecordingHost::new());
        let s = Arc::new(session(&code, host).with_budget(u64::MAX));
        let (done, finished) = std::sync::mpsc::channel();
        {
            let s = Arc::clone(&s);
            std::thread::spawn(move || done.send(s.run()));
        }
        std::thread::sleep(Duration::from_millis(50));
        s.kill();
        let result = finished.recv_timeout(Duration::from_secs(20));
        assert_eq!(result, Ok(Ok(ExitStatus::Signaled(signal::SIGKILL))));
    }
}

/// A timer ends the run of a thread that makes no system call and has a
/// budget that never runs out: one timer, one set again to a sooner time, and
/// one set again to a later time.
#[test]
fn a_timer_ends_a_run_without_end() {
    for times in [
        &[(0u64, 20_000u64)][..],
        &[(1000, 0), (0, 20_000)],
        &[(0, 10_000), (0, 40_000)],
    ] {
        let mut code = Vec::new();
        let mut data = Vec::new();
        for (i, (seconds, us)) in times.iter().enumerate() {
            // setitimer(ITIMER_REAL, DATA + 32 * i, 0)
            code.extend_from_slice(&[0xb8, 38, 0, 0, 0, 0x31, 0xff, 0xbe]);
            code.extend_from_slice(&(0x40_2000 + 32 * i as u32).to_le_bytes());
            code.extend_from_slice(&[0x31, 0xd2, 0x0f, 0x05]);
            for value in [0, 0, *seconds, *us] {
                data.extend_from_slice(&value.to_le_bytes());
            }
        }
        // jmp .
        code.extend_from_slice(&[0xeb, 0xfe]);
        let config = Config::new("/prog", vec![b"prog".to_vec()])
            .with_file("/prog", tiny_exec(&code, &data));
        let host = Arc::new(paludarium_host::NativeHost::new());
        let s = Arc::new(Session::new(config, host).unwrap().with_budget(u64::MAX));
        let (done, finished) = std::sync::mpsc::channel();
        {
            let s = Arc::clone(&s);
            std::thread::spawn(move || done.send(s.run()));
        }
        let result = finished.recv_timeout(Duration::from_secs(20));
        s.kill();
        assert_eq!(
            result,
            Ok(Ok(ExitStatus::Signaled(14))), // SIGALRM
            "{times:?}"
        );
    }
}

/// So it does on a host that stops no run in time, where the runs are given
/// fewer instructions instead, from a timer still far away on.
#[test]
fn a_timer_ends_a_run_without_end_on_a_host_that_stops_none_in_time() {
    // setitimer(ITIMER_REAL, DATA, 0) with 40 ms; jmp .
    let code = [
        0xb8, 38, 0, 0, 0, 0x31, 0xff, 0xbe, 0x00, 0x20, 0x40, 0x00, 0x31, 0xd2, 0x0f, 0x05, 0xeb,
        0xfe,
    ];
    let data: Vec<u8> = [0u64, 0, 0, 40_000]
        .into_iter()
        .flat_map(u64::to_le_bytes)
        .collect();
    let host = Arc::new(RecordingHost::new());
    assert!(!host.stops_in_time());
    let config =
        Config::new("/prog", vec![b"prog".to_vec()]).with_file("/prog", tiny_exec(&code, &data));
    let s = Arc::new(
        Session::new(config, host.clone())
            .unwrap()
            .with_budget(u64::MAX),
    );
    let (done, finished) = std::sync::mpsc::channel();
    {
        let s = Arc::clone(&s);
        std::thread::spawn(move || done.send(s.run()));
    }
    // The host's clock goes on by a millisecond in about as long.
    let clock = paludarium_host::ClockId::Monotonic;
    let start = std::time::Instant::now();
    let mut result = finished.try_recv();
    while result.is_err() && start.elapsed() < Duration::from_secs(20) {
        host.set_clock(clock, host.clock(clock).unwrap() + 1_000_000);
        std::thread::sleep(Duration::from_millis(1));
        result = finished.try_recv();
    }
    s.kill();
    assert_eq!(result, Ok(Ok(ExitStatus::Signaled(14)))); // SIGALRM
}

/// A deadline task's run is to end as its runtime runs out: the host is
/// asked for a timer at most the runtime away, as Linux arms `HRTICK_DL`.
#[test]
fn a_deadline_task_s_run_is_timed_to_its_runtime() {
    // sched_setattr(0, DATA, 0); jmp .
    let code = [
        0xb8, 0x3a, 0x01, 0, 0, 0x31, 0xff, 0xbe, 0x00, 0x20, 0x40, 0x00, 0x31, 0xd2, 0x0f, 0x05,
        0xeb, 0xfe,
    ];
    // struct sched_attr: size 56, SCHED_DEADLINE, runtime 1 ms, deadline
    // and period 50 ms.
    let mut attr = Vec::new();
    attr.extend_from_slice(&56u32.to_le_bytes());
    attr.extend_from_slice(&6u32.to_le_bytes());
    attr.extend_from_slice(&[0; 16]);
    for ns in [1_000_000u64, 50_000_000, 50_000_000] {
        attr.extend_from_slice(&ns.to_le_bytes());
    }
    let host = Arc::new(RecordingHost::new());
    let config =
        Config::new("/prog", vec![b"prog".to_vec()]).with_file("/prog", tiny_exec(&code, &attr));
    let s = Arc::new(Session::new(config, host.clone()).unwrap());
    let (done, finished) = std::sync::mpsc::channel();
    {
        let s = Arc::clone(&s);
        std::thread::spawn(move || done.send(s.run()));
    }
    let start = std::time::Instant::now();
    while host.stops_armed().is_empty() && start.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(1));
    }
    s.kill();
    let result = finished.recv_timeout(Duration::from_secs(20));
    assert_eq!(result, Ok(Ok(ExitStatus::Signaled(signal::SIGKILL))));
    let stops = host.stops_armed();
    assert!(!stops.is_empty());
    assert!(stops.iter().all(|&ns| ns <= 1_000_000), "{stops:?}");
}

#[test]
fn rejects_unsupported_host_mounts_and_missing_programs() {
    let host: Arc<dyn Host> = Arc::new(RecordingHost::new());
    let mut config = Config::new("/prog", vec![]);
    config.mounts.push(Mount {
        host: PathBuf::from("."),
        guest: b"/mnt".to_vec(),
    });
    let err = Session::new(config, host.clone()).err().unwrap();
    assert_eq!(err.kind, ErrorKind::Host);
    assert_eq!(
        Session::new(Config::new("", vec![]), host.clone())
            .err()
            .unwrap()
            .kind,
        ErrorKind::InvalidProgram
    );
    let missing = Session::new(Config::new("/nothing", vec![]), host.clone()).unwrap();
    assert_eq!(missing.run().unwrap_err().kind, ErrorKind::InvalidProgram);
}

#[test]
fn invalid_programs_and_file_placements_are_errors() {
    let host: Arc<dyn Host> = Arc::new(RecordingHost::new());
    let config = Config::new("/prog", vec![]).with_file("/prog", b"#!/bin/sh\n".to_vec());
    let err = Session::new(config, host.clone())
        .unwrap()
        .run()
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::InvalidProgram);
    let config = Config::new("/prog", vec![]).with_file("relative", b"x".to_vec());
    let err = Session::new(config, host).unwrap().run().unwrap_err();
    assert_eq!(err.message, "invalid file placement");
}

#[test]
fn environment_reaches_the_guest_stack() {
    // The guest reads envp[0] ("A=1") from the initial stack and writes it:
    // mov rsi, [rsp+24] (argc=1, argv[0], NULL, envp[0]); write(1, rsi, 3); exit_group(0)
    let code = [
        0x48, 0x8b, 0x74, 0x24, 0x18, 0xb8, 1, 0, 0, 0, 0xbf, 1, 0, 0, 0, 0xba, 3, 0, 0, 0, 0x0f,
        0x05, 0xb8, 231, 0, 0, 0, 0x31, 0xff, 0x0f, 0x05,
    ];
    let host = Arc::new(RecordingHost::new());
    assert_eq!(
        session(&code, host.clone()).run(),
        Ok(ExitStatus::Exited(0))
    );
    assert_eq!(host.stdout(), b"A=1");
}
#[path = "signals_time_tests.rs"]
mod signals_time_tests;

#[test]
fn runtime_preload() {
    let host = Arc::new(RecordingHost::new());
    let s = session(&HELLO, host);
    let fs = s.file_system().unwrap();
    assert_eq!(
        &*fs.read_file(b"/prog").unwrap(),
        tiny_exec(&HELLO, b"hi\n")
    );
}
#[test]
fn runtime_default_private() {
    let host = Arc::new(RecordingHost::new());
    let s = session(&HELLO, host);
    assert!(
        s.file_system()
            .unwrap()
            .metadata(b"/etc/passwd", true)
            .is_err()
    );
}
#[test]
fn runtime_entries_follow_files_and_keep_their_times() {
    use paludarium_vfs::{EntryKind, GuestEntry};
    let entry = |path: &[u8], kind, mode, mtime_ns| GuestEntry {
        path: path.to_vec(),
        kind,
        mode,
        mtime_ns,
    };
    let config = Config::new("/bin/prog", vec![])
        .with_file("/bin/prog", tiny_exec(&HELLO, b"hi\n"))
        .with_entry(entry(b"/bin", EntryKind::Directory, 0o700, 3))
        .with_entry(entry(b"/tmp", EntryKind::Directory, 0o1770, 4))
        .with_entry(entry(
            b"/bin/run",
            EntryKind::HardLink(b"/bin/prog".to_vec()),
            0,
            0,
        ))
        .with_entry(entry(
            b"/w",
            EntryKind::Symlink(b"bin/run".to_vec()),
            0o777,
            5,
        ));
    let host = Arc::new(RecordingHost::new());
    let fs = Session::new(config, host).unwrap().file_system().unwrap();
    let bin = fs.metadata(b"/bin", false).unwrap();
    assert_eq!((bin.mode, bin.mtime_ns), (0o040700, 3));
    assert_eq!(fs.metadata(b"/tmp", false).unwrap().mode, 0o041770);
    assert_eq!(fs.metadata(b"/bin/run", false).unwrap().links, 2);
    assert_eq!(fs.metadata(b"/w", false).unwrap().mtime_ns, 5);
    let clash = Config::new("/a", vec![])
        .with_file("/a", b"x".to_vec())
        .with_entry(entry(b"/a", EntryKind::Directory, 0o755, 0));
    let host = Arc::new(RecordingHost::new());
    let err = Session::new(clash, host).unwrap().run().unwrap_err();
    assert_eq!(err.message, "invalid filesystem entry");
}
#[test]
fn runtime_tmp() {
    let host = Arc::new(RecordingHost::new());
    let s = session(&HELLO, host);
    assert_eq!(
        s.file_system()
            .unwrap()
            .metadata(b"/tmp", true)
            .unwrap()
            .mode
            & 0o170000,
        0o040000
    );
}
#[test]
fn runtime_mount() {
    let path =
        std::env::temp_dir().join(format!("paludarium-runtime-files-{}", std::process::id()));
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("a"), b"hello").unwrap();
    let mut config = Config::new("/prog", vec![]).with_file("/prog", tiny_exec(&HELLO, b"hi\n"));
    config.mounts.push(Mount {
        host: path.clone(),
        guest: b"/mnt".to_vec(),
    });
    let s = Session::new(config, Arc::new(paludarium_host::NativeHost::new())).unwrap();
    let fs = s.file_system().unwrap();
    assert_eq!(&*fs.read_file(b"/mnt/a").unwrap(), b"hello");
    fs.open(b"/mnt/b", 66, 0o600)
        .unwrap()
        .write(b"world")
        .unwrap();
    assert_eq!(std::fs::read(path.join("b")).unwrap(), b"world");
    drop(fs);
    drop(s);
    std::fs::remove_dir_all(path).unwrap();
}
#[test]
fn runtime_missing_mount_root() {
    let mut c = Config::new("/prog", vec![]);
    c.mounts.push(Mount {
        host: PathBuf::from("/paludarium-files-does-not-exist"),
        guest: b"/mnt".to_vec(),
    });
    assert!(Session::new(c, Arc::new(paludarium_host::NativeHost::new())).is_err());
}
#[test]
fn runtime_duplicate_mount() {
    let mut c = Config::new("/prog", vec![]);
    for _ in 0..2 {
        c.mounts.push(Mount {
            host: std::env::temp_dir(),
            guest: b"/mnt".to_vec(),
        });
    }
    assert!(Session::new(c, Arc::new(paludarium_host::NativeHost::new())).is_err());
}
#[test]
fn runtime_invalid_placement() {
    let c = Config::new("/prog", vec![]).with_file(b"/bad\0".to_vec(), vec![]);
    let s = Session::new(c, Arc::new(RecordingHost::new())).unwrap();
    assert!(s.file_system().is_err());
}
#[test]
fn runtime_cross_mount() {
    let root = std::env::temp_dir().join(format!("paludarium-files-cross-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let mut fs = MountedFs::new(MemFs::new());
    fs.mount(
        b"/mnt".to_vec(),
        Arc::new(paludarium_host::NativeFs::new(&root).unwrap()),
    )
    .unwrap();
    fs.open(b"/a", 66, 0o600).unwrap();
    assert_eq!(fs.link(b"/a", b"/mnt/a"), Err(paludarium_types::Errno(18)));
    assert!(std::fs::read_dir(&root).unwrap().next().is_none());
    drop(fs);
    std::fs::remove_dir(&root).unwrap();
}
