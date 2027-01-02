use super::*;
use paludarium_host::{ClockId, WaitOutcome, WaitToken};
use paludarium_mmu::{MappingKind, Prot};
use paludarium_types::{Errno, GuestAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
const DATA: u64 = 0x600000;
#[test]
fn et_unread_write_during_host_wait() {
    for socket in [false, true] {
        let mut f = Fixture::new();
        let (fd, writer) = if socket {
            let [a, b] =
                crate::sockets::SocketPairEnd::pair(0x801, Arc::clone(&f.kernel.files.readiness))
                    .unwrap();
            let fd = f.kernel.files.install(b, false, 1024).unwrap();
            (u64::from(fd), a as Arc<dyn paludarium_host::FileHandle>)
        } else {
            let fd = f.event(0);
            (fd, f.kernel.files.descriptor(fd).unwrap().file)
        };
        let bytes = if socket {
            vec![1]
        } else {
            1u64.to_le_bytes().to_vec()
        };
        writer.write(&bytes).unwrap();
        let e = f.epoll();
        f.add(e, fd, 1 | (1 << 31), 99);
        assert_eq!(f.poll(e, 0), 1);
        assert_eq!(f.poll(e, 0), 0);
        *f.host.action.lock().unwrap() = Some(Box::new(move || {
            writer.write(&bytes).unwrap();
        }));
        assert_eq!(f.poll(e, 20), 1);
        assert_eq!(f.host.now.load(Ordering::SeqCst), 0);
        assert_eq!(f.poll(e, 0), 0);
    }
}
#[test]
fn pwait_handler_uses_temporary_mask_and_returns_original() {
    for nodefer in [false, true] {
        let mut f = Fixture::new();
        let e = f.epoll();
        let original = (1 << 13) | (1 << 9);
        let action_mask = 1 << 11;
        f.thread.state.signal_mask = original;
        f.thread.cpu.gpr[reg::RSP] = DATA + 0x4000;
        f.thread.state.signal_actions.insert(
            14,
            SignalAction {
                handler: DATA + 0x1000,
                restorer: DATA + 0x1010,
                flags: 0x4000000 | if nodefer { signals::SA_NODEFER } else { 0 },
                mask: action_mask,
            },
        );
        // As `rt_sigaction` tells the process of it.
        let action = *f.thread.state.signal_actions.get(&14).unwrap();
        f.kernel.group.set_action(14, action);
        f.kernel.group.set_timer(signals::RealTimer {
            deadline: Some(5_000_000),
            interval: 0,
        });
        f.mem.write_u64(GuestAddr(DATA + 128), 0).unwrap();
        assert_eq!(
            f.ret(281, [e, DATA + 64, 1, 20, DATA + 128, 8]),
            Errno(4).to_syscall_return()
        );
        assert_eq!(f.thread.cpu.rip, GuestAddr(DATA + 0x1000));
        assert_eq!(f.thread.state.frames.len(), 1);
        assert_eq!(f.thread.state.wait_restore_mask, None);
        assert_eq!(
            f.thread.state.signal_mask,
            action_mask | if nodefer { 0 } else { 1 << 13 }
        );
        let frame = f.thread.cpu.gpr[reg::RSP];
        assert_eq!(f.mem.read_u64(GuestAddr(frame + 304)).unwrap(), original);
        f.thread.cpu.gpr[reg::RSP] += 8;
        f.ret(15, [0; 6]);
        assert_eq!(f.thread.state.signal_mask, original);
        assert!(f.thread.state.frames.is_empty());
        assert!(f.thread.state.pending.is_empty());
    }
}
#[test]
fn sigsuspend_and_pause_wait_for_a_handler() {
    for suspend in [true, false] {
        let mut f = Fixture::new();
        // SIGALRM is blocked; rt_sigsuspend's mask (0) lets it in, pause's does
        // not change the mask, so pause runs with it unblocked here.
        let original = if suspend {
            (1 << 13) | (1 << 9)
        } else {
            1 << 9
        };
        f.thread.state.signal_mask = original;
        f.thread.cpu.gpr[reg::RSP] = DATA + 0x4000;
        f.thread.state.signal_actions.insert(
            14,
            SignalAction {
                handler: DATA + 0x1000,
                restorer: DATA + 0x1010,
                flags: 0x4000000,
                mask: 1 << 11,
            },
        );
        // As `rt_sigaction` tells the process of it.
        let action = *f.thread.state.signal_actions.get(&14).unwrap();
        f.kernel.group.set_action(14, action);
        f.kernel.group.set_timer(signals::RealTimer {
            deadline: Some(5_000_000),
            interval: 0,
        });
        f.mem.write_u64(GuestAddr(DATA + 128), 0).unwrap();
        let result = if suspend {
            f.ret(130, [DATA + 128, 8, 0, 0, 0, 0])
        } else {
            f.ret(34, [0; 6])
        };
        assert_eq!(result, Errno(4).to_syscall_return());
        assert_eq!(f.thread.cpu.rip, GuestAddr(DATA + 0x1000));
        assert_eq!(f.thread.state.wait_restore_mask, None);
        // The handler runs with the suspend mask (or the mask), its sa_mask
        // and the signal itself; sigreturn brings the original mask back.
        let during = if suspend { 0 } else { original };
        assert_eq!(f.thread.state.signal_mask, during | (1 << 11) | (1 << 13));
        let frame = f.thread.cpu.gpr[reg::RSP];
        assert_eq!(f.mem.read_u64(GuestAddr(frame + 304)).unwrap(), original);
        f.thread.cpu.gpr[reg::RSP] += 8;
        f.ret(15, [0; 6]);
        assert_eq!(f.thread.state.signal_mask, original);
    }
}

/// Stops a thread inside rt_sigsuspend, whose mask (blocking only signal 4)
/// lets through SIGALRM, which `original` blocks.
fn stopped_in_sigsuspend(original: u64) -> Fixture {
    let mut f = Fixture::new();
    f.thread.state.signal_mask = original;
    f.mem.write_u64(GuestAddr(DATA + 128), 1 << 3).unwrap();
    f.kernel.queue_signal(&mut f.thread, 19).unwrap();
    f.thread.cpu.rip = GuestAddr(0x40_1002);
    f.thread.cpu.gpr[reg::RAX] = 130;
    f.thread.cpu.gpr[reg::RDI] = DATA + 128;
    f.thread.cpu.gpr[reg::RSI] = 8;
    let next = f.kernel.handle(
        &mut f.thread,
        &f.mem,
        ExitReason::Syscall {
            rip: GuestAddr(0x40_1002),
        },
    );
    // The call is rewound, and the suspend mask stays through the stop, as
    // Linux puts the saved mask back only as the signal work ends.
    assert_eq!(next, Next::Stopped);
    assert_eq!(f.thread.cpu.gpr[reg::RAX], 130);
    assert_eq!(f.thread.cpu.rip, GuestAddr(0x40_1000));
    assert!(f.thread.state.stopped);
    assert_eq!(f.thread.state.signal_mask, 1 << 3);
    assert_eq!(f.thread.state.wait_restore_mask, Some(original));
    f
}

#[test]
fn sigsuspend_stopped_keeps_its_mask_and_restarts() {
    let original = (1 << 13) | (1 << 9);
    let mut f = stopped_in_sigsuspend(original);
    // Still stopped: nothing changes.
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Stopped);
    assert_eq!(f.thread.state.signal_mask, 1 << 3);
    assert_eq!(f.thread.state.wait_restore_mask, Some(original));
    // A continue with no signal puts the original mask back, and the call
    // runs again with its own mask.
    f.kernel.queue_signal(&mut f.thread, 18).unwrap();
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
    assert!(!f.thread.state.stopped);
    assert_eq!(f.thread.state.signal_mask, original);
    assert_eq!(f.thread.state.wait_restore_mask, None);
    assert_eq!(f.thread.cpu.gpr[reg::RAX], 130);
    assert_eq!(f.thread.cpu.rip, GuestAddr(0x40_1000));
}

#[test]
fn sigsuspend_takes_a_signal_its_mask_lets_through_as_the_stop_ends() {
    for restart in [false, true] {
        let original = (1 << 13) | (1 << 9);
        let mut f = stopped_in_sigsuspend(original);
        f.thread.cpu.gpr[reg::RSP] = DATA + 0x4000;
        f.thread.state.signal_actions.insert(
            14,
            SignalAction {
                handler: DATA + 0x1000,
                restorer: DATA + 0x1010,
                flags: 0x4000000 | if restart { signals::SA_RESTART } else { 0 },
                mask: 0,
            },
        );
        // SIGALRM comes while the thread is stopped, then the continue.
        f.kernel.queue_signal(&mut f.thread, 14).unwrap();
        assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Stopped);
        f.kernel.queue_signal(&mut f.thread, 18).unwrap();
        assert_eq!(f.kernel.checkpoint(&mut f.thread, &f.mem), Next::Resume);
        // The handler runs with the suspend mask and the signal itself; its
        // frame returns past the call with EINTR and the original mask, even
        // with SA_RESTART, which does not run rt_sigsuspend again.
        assert_eq!(f.thread.cpu.rip, GuestAddr(DATA + 0x1000));
        assert_eq!(f.thread.state.wait_restore_mask, None);
        assert_eq!(f.thread.state.signal_mask, (1 << 3) | (1 << 13));
        let frame = f.thread.cpu.gpr[reg::RSP];
        assert_eq!(f.mem.read_u64(GuestAddr(frame + 304)).unwrap(), original);
        f.thread.cpu.gpr[reg::RSP] += 8;
        f.ret(15, [0; 6]);
        assert_eq!(f.thread.state.signal_mask, original);
        assert_eq!(f.thread.cpu.rip, GuestAddr(0x40_1002));
        assert_eq!(f.thread.cpu.gpr[reg::RAX], Errno(4).to_syscall_return());
    }
}

#[test]
fn sigsuspend_argument_errors() {
    let mut f = Fixture::new();
    let original = 1 << 9;
    f.thread.state.signal_mask = original;
    assert_eq!(
        f.ret(130, [DATA, 7, 0, 0, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    assert_eq!(
        f.ret(130, [0x10, 8, 0, 0, 0, 0]),
        Errno::EFAULT.to_syscall_return()
    );
    assert_eq!(f.thread.state.signal_mask, original);
}

#[test]
fn pwait_mask_restores_without_handler_for_masked_ignored_metadata() {
    for mode in 0..3 {
        let mut f = Fixture::new();
        let e = f.epoll();
        let original = 1 << 13;
        f.thread.state.signal_mask = original;
        let action = SignalAction {
            handler: if mode == 1 { 1 } else { DATA + 0x1000 },
            ..SignalAction::default()
        };
        f.thread.state.signal_actions.insert(14, action);
        f.kernel.group.set_action(14, action);
        let inbox = Arc::new(SignalInbox::default());
        f.kernel = f.kernel.with_signal_inbox(Arc::clone(&inbox));
        // The thread is the group's, as from its first checkpoint, so a
        // signal sent as `kill` sends it sees the wait's mask: SIG_IGN, which
        // that mask leaves unblocked, drops it as it is sent.
        f.kernel.group.register(f.thread.tid, Arc::clone(&inbox));
        f.thread.state.take_seat(inbox.tif(), original);
        let group = Arc::clone(&f.kernel.group);
        *f.host.action.lock().unwrap() = Some(Box::new(move || {
            if mode == 2 {
                inbox.timer_changed();
            } else {
                group.send_process_from(14, 2, 0).unwrap();
            }
        }));
        f.mem
            .write_u64(GuestAddr(DATA + 128), if mode == 0 { original } else { 0 })
            .unwrap();
        assert_eq!(f.ret(281, [e, DATA + 64, 1, 20, DATA + 128, 8]), 0);
        assert_eq!(f.thread.state.signal_mask, original);
        assert_eq!(f.thread.state.wait_restore_mask, None);
        assert!(f.thread.state.frames.is_empty());
    }
}
#[test]
fn tokio_musl_clone_accepts_ignored_detached_bit() {
    let mut f = Fixture::new();
    let flags = 0x100
        | 0x200
        | 0x400
        | 0x800
        | 0x10000
        | 0x40000
        | 0x80000
        | 0x100000
        | 0x200000
        | 0x400000;
    let tid = f.ret(
        56,
        [flags, DATA + 0x2000, DATA + 32, DATA + 40, DATA + 64, 0],
    );
    assert!((2..i32::MAX as u64).contains(&tid));
    assert_eq!(f.mem.read_u64(GuestAddr(DATA + 32)).unwrap(), tid);
    let (_, child) = f.kernel.pending_child.take().unwrap();
    assert_eq!(child.cpu.fs_base, DATA + 64);
    assert_eq!(child.state.clear_child_tid, DATA + 40);
}
#[test]
fn blocking_socket_write_retries_after_host_entry_and_metadata() {
    use paludarium_host::FileHandle;
    for metadata in [false, true] {
        let mut f = Fixture::new();
        let inbox = Arc::new(SignalInbox::default());
        f.kernel = f.kernel.with_signal_inbox(Arc::clone(&inbox));
        let [a, b] =
            crate::sockets::SocketPairEnd::pair(1, Arc::clone(&f.kernel.files.readiness)).unwrap();
        a.write(&vec![0; crate::sockets::SEND_WINDOW]).unwrap();
        let fd = f.kernel.files.install(a, false, 1024).unwrap();
        f.kernel.files.install(b.clone(), false, 1024).unwrap();
        let entered = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&entered);
        *f.host.action.lock().unwrap() = Some(Box::new(move || {
            observed.store(true, Ordering::SeqCst);
            if metadata {
                inbox.timer_changed();
            }
            // Reading it all frees the parts' room in the send buffer.
            let mut all = vec![0; crate::sockets::SEND_WINDOW];
            assert_eq!(b.read(&mut all), Ok(crate::sockets::SEND_WINDOW));
        }));
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let result = f.ret(1, [u64::from(fd), DATA, 128, 0, 0, 0]);
            tx.send(result).unwrap();
        });
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap(),
            128
        );
        assert!(entered.load(Ordering::SeqCst));
        worker.join().unwrap();
    }
}
#[test]
fn tokio_getrandom_checked_host_boundary() {
    let mut f = Fixture::new();
    assert_eq!(f.ret(318, [DATA, 16, 4, 0, 0, 0]), 16);
    let mut bytes = [1; 16];
    f.mem.read(GuestAddr(DATA), &mut bytes).unwrap();
    assert_eq!(bytes, [0; 16]);
    assert_eq!(
        f.ret(318, [1, 16, 4, 0, 0, 0]),
        Errno::EFAULT.to_syscall_return()
    );
}
type Action = Box<dyn FnOnce() + Send>;
#[derive(Default)]
struct TestHost {
    now: AtomicU64,
    /// How far `CLOCK_REALTIME` is ahead of the other clocks.
    realtime_ahead: AtomicU64,
    action: Mutex<Option<Action>>,
    /// The connections and lookups the guest started, for a test to drive.
    streams: Mutex<Vec<Arc<paludarium_host::net::Stream>>>,
    lookups: Mutex<Vec<(String, Arc<paludarium_host::net::Lookup>)>>,
    /// Whether a lookup ends as soon as the next one starts.
    ends_lookups: std::sync::atomic::AtomicBool,
    /// Whether a connection the guest starts is open at once, as the host's
    /// own can be before the guest's connect returns.
    open_at_once: std::sync::atomic::AtomicBool,
    /// Whether the guest's connections are the machine's own.
    native: std::sync::atomic::AtomicBool,
    /// What the host's routes give as the source address, once a test sets
    /// it; unset, the host cannot tell.
    route: Mutex<Option<Result<core::net::IpAddr, Errno>>>,
    /// The state of the random bytes' generator, once a test has them
    /// differ from draw to draw; unset, every byte is 0.
    random: Mutex<Option<u64>>,
    /// Whether a wait sleeps in real time until a change wakes it, and how
    /// many were not woken in the longest a test gives it.
    sleeps: AtomicBool,
    lost: AtomicU64,
    /// Whether a byte waits in the standard input, once a test sets it; unset,
    /// the host cannot tell.
    input: Mutex<Option<bool>>,
}
impl Host for TestHost {
    fn connect(
        &self,
        address: core::net::SocketAddr,
        memory: Option<Arc<dyn paludarium_host::net::Memory>>,
    ) -> Result<Arc<paludarium_host::net::Stream>, Errno> {
        if self.native.load(Ordering::SeqCst) {
            return paludarium_host::NativeHost::new().connect(address, memory);
        }
        let stream = paludarium_host::net::Stream::new(address);
        if let Some(memory) = memory {
            stream.set_memory(memory);
        }
        if self.open_at_once.load(Ordering::SeqCst) {
            stream.connected(Some("127.0.0.1:40001".parse().unwrap()));
        }
        self.streams
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::clone(&stream));
        Ok(stream)
    }
    fn resolve(&self, name: &str) -> Result<Arc<paludarium_host::net::Lookup>, Errno> {
        let lookup = paludarium_host::net::Lookup::new();
        let mut lookups = self.lookups.lock().unwrap_or_else(PoisonError::into_inner);
        if self.ends_lookups.load(Ordering::SeqCst)
            && let Some((_, before)) = lookups.last()
        {
            before.finish(Ok(Vec::new()));
        }
        lookups.push((name.to_owned(), Arc::clone(&lookup)));
        drop(lookups);
        Ok(lookup)
    }
    fn route_source(&self, _: core::net::SocketAddr) -> Result<Option<core::net::IpAddr>, Errno> {
        self.route
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .map_or(Ok(None), |route| route.map(Some))
    }
    fn read_stdin(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Ok(usize::from(self.input.lock().unwrap().is_some()))
    }
    fn stdin_state(&self) -> Option<paludarium_host::StdinState> {
        self.input.lock().unwrap().map(|there| {
            if there {
                paludarium_host::StdinState::Readable
            } else {
                paludarium_host::StdinState::Waiting
            }
        })
    }
    fn write_stdout(&self, b: &[u8]) -> Result<usize, Errno> {
        Ok(b.len())
    }
    fn write_stderr(&self, b: &[u8]) -> Result<usize, Errno> {
        Ok(b.len())
    }
    fn random_bytes(&self, b: &mut [u8]) -> Result<(), paludarium_types::Error> {
        let mut random = self.random.lock().unwrap();
        let Some(state) = random.as_mut() else {
            b.fill(0);
            return Ok(());
        };
        // SplitMix64.
        for chunk in b.chunks_mut(8) {
            *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
    fn clock(&self, id: ClockId) -> Result<u64, Errno> {
        let now = self.now.load(Ordering::SeqCst);
        Ok(match id {
            ClockId::Realtime => now + self.realtime_ahead.load(Ordering::SeqCst),
            _ => now,
        })
    }
    fn wait_on(
        &self,
        token: &WaitToken,
        expected: u32,
        deadline: Option<(ClockId, u64)>,
        cancel: &AtomicBool,
    ) -> Result<WaitOutcome, Errno> {
        let action = self
            .action
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(action) = action {
            action();
        }
        if self.sleeps.load(Ordering::SeqCst) {
            if !paludarium_host::testing::sleep_once(token, expected, 20_000_000_000) {
                self.lost.fetch_add(1, Ordering::SeqCst);
            }
            return Ok(WaitOutcome::Complete);
        }
        if token.value() != expected {
            return Ok(WaitOutcome::Complete);
        }
        if cancel.load(Ordering::SeqCst) {
            return Ok(WaitOutcome::Interrupted);
        }
        self.now
            .store(deadline.expect("bounded kernel wait").1, Ordering::SeqCst);
        Ok(WaitOutcome::Complete)
    }
}
struct Fixture {
    host: Arc<TestHost>,
    kernel: Kernel,
    thread: Thread,
    mem: AddressSpace,
}
impl Fixture {
    fn new() -> Self {
        let host = Arc::new(TestHost::default());
        let mut mem = AddressSpace::new();
        mem.map(
            Some(GuestAddr(DATA)),
            0x4000,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        Self {
            host: Arc::clone(&host),
            kernel: Kernel::new(host),
            thread: Thread::new(1, Default::default()),
            mem,
        }
    }
    fn ret(&mut self, n: u64, args: [u64; 6]) -> u64 {
        let frames = self.thread.state.frames.len();
        assert_eq!(self.next(n, args), Next::Resume);
        if self.thread.state.frames.len() > frames {
            // A handler was set up as the call ended: what the call
            // returned is in its frame, and the handler starts with 0.
            assert_eq!(self.thread.cpu.gpr[reg::RAX], 0);
            let frame = self.thread.cpu.gpr[reg::RSP];
            return self.mem.read_u64(GuestAddr(frame + 48 + 13 * 8)).unwrap();
        }
        self.thread.cpu.gpr[reg::RAX]
    }
    /// What comes after a call.
    fn next(&mut self, n: u64, args: [u64; 6]) -> Next {
        self.thread.cpu.gpr[reg::RAX] = n;
        for (r, v) in [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8, reg::R9]
            .into_iter()
            .zip(args)
        {
            self.thread.cpu.gpr[r] = v;
        }
        self.kernel.handle(
            &mut self.thread,
            &self.mem,
            ExitReason::Syscall {
                rip: GuestAddr(DATA + 0x3000),
            },
        )
    }
    fn event(&mut self, value: u32) -> u64 {
        self.ret(290, [value as u64, 0x800, 0, 0, 0, 0])
    }
    fn epoll(&mut self) -> u64 {
        self.ret(291, [0; 6])
    }
    fn add(&mut self, e: u64, fd: u64, mask: u32, data: u64) -> u64 {
        let mut bytes = mask.to_le_bytes().to_vec();
        bytes.extend_from_slice(&data.to_le_bytes());
        self.mem.write(GuestAddr(DATA), &bytes).unwrap();
        self.ret(233, [e, 1, fd, DATA, 0, 0])
    }
    fn put(&mut self, fd: u64, value: u64) -> u64 {
        self.mem.write_u64(GuestAddr(DATA + 32), value).unwrap();
        self.ret(1, [fd, DATA + 32, 8, 0, 0, 0])
    }
    fn poll(&mut self, e: u64, timeout: i32) -> u64 {
        self.ret(232, [e, DATA + 64, 4, timeout as u64, 0, 0])
    }
    fn data(&self) -> u64 {
        self.mem.read_u64(GuestAddr(DATA + 68)).unwrap()
    }
}

#[test]
fn epoll_wait_copies_each_event_as_it_takes_it_as_linux_does() {
    const IN: u32 = 1;
    let (efault, einval) = (
        Errno::EFAULT.to_syscall_return(),
        Errno::EINVAL.to_syscall_return(),
    );
    let mut f = Fixture::new();
    let (end, kernel) = (DATA + 0x4000, -4096i64 as u64);
    let (a, b) = (f.event(0), f.event(0));
    let e = f.epoll();
    assert_eq!(f.add(e, a, IN | 1 << 31, 1), 0); // EPOLLET
    let shot = IN | 1 << 30; // EPOLLONESHOT
    assert_eq!(f.add(e, b, shot, 2), 0);
    // With none ready an unmapped buffer is not looked at; one past user
    // space is, before the epoll is.
    assert_eq!(f.ret(232, [e, end, 1, 0, 0, 0]), 0);
    assert_eq!(f.ret(232, [e, kernel, 1, 0, 0, 0]), efault);
    assert_eq!(f.ret(232, [a, kernel, 1, 0, 0, 0]), efault);
    assert_eq!(f.ret(232, [a, end, 1, 0, 0, 0]), einval);
    // An event it cannot copy stays ready, edge-triggered or one-shot.
    for (fd, data) in [(a, 1), (b, 2)] {
        f.put(fd, 1);
        assert_eq!(f.ret(232, [e, end, 1, 0, 0, 0]), efault);
        assert_eq!(f.poll(e, 0), 1);
        assert_eq!(f.data(), data);
        assert_eq!(f.poll(e, 0), 0);
    }
    // Room for one of two: it comes, and the other stays.
    let modify = |f: &mut Fixture| {
        let mut bytes = shot.to_le_bytes().to_vec();
        bytes.extend_from_slice(&2u64.to_le_bytes());
        f.mem.write(GuestAddr(DATA), &bytes).unwrap();
        f.ret(233, [e, 3, b, DATA, 0, 0])
    };
    assert_eq!(modify(&mut f), 0);
    f.put(a, 1);
    assert_eq!(f.ret(232, [e, end - 12, 2, 0, 0, 0]), 1);
    let first = f.mem.read_u64(GuestAddr(end - 8)).unwrap();
    assert_eq!(f.poll(e, 0), 1);
    assert_eq!(first + f.data(), 3);
    // One across the end has its mask written before its data faults.
    assert_eq!(modify(&mut f), 0);
    f.mem.write(GuestAddr(end - 8), &[0; 8]).unwrap();
    assert_eq!(f.ret(232, [e, end - 8, 1, 0, 0, 0]), efault);
    assert_eq!(f.mem.read_u64(GuestAddr(end - 8)).unwrap(), u64::from(IN));
    assert_eq!(f.poll(e, 0), 1);
    assert_eq!(f.data(), 2);
}
#[test]
fn ofd_dup_keeps_interest() {
    let mut f = Fixture::new();
    let fd = f.event(0);
    let dup = f.ret(32, [fd, 0, 0, 0, 0, 0]);
    let e = f.epoll();
    assert_eq!(f.add(e, fd, 1, 11), 0);
    f.ret(3, [fd, 0, 0, 0, 0, 0]);
    f.put(dup, 1);
    assert_eq!(f.poll(e, 0), 1);
    assert_eq!(f.data(), 11);
}
#[test]
fn ofd_last_close_removes_interest() {
    let mut f = Fixture::new();
    let fd = f.event(1);
    let e = f.epoll();
    f.add(e, fd, 1, 11);
    f.ret(3, [fd, 0, 0, 0, 0, 0]);
    assert_eq!(f.poll(e, 0), 0);
}
#[test]
fn ofd_reuse_is_new_description() {
    let mut f = Fixture::new();
    let fd = f.event(1);
    let e = f.epoll();
    f.add(e, fd, 1, 11);
    f.ret(3, [fd, 0, 0, 0, 0, 0]);
    let other = f.event(1);
    assert_eq!(other, fd);
    assert_eq!(f.poll(e, 0), 0);
    assert_eq!(f.add(e, other, 1, 22), 0);
    assert_eq!(f.poll(e, 0), 1);
    assert_eq!(f.data(), 22);
}
#[test]
fn ofd_duplicates_register_separately() {
    let mut f = Fixture::new();
    let fd = f.event(1);
    let dup = f.ret(32, [fd, 0, 0, 0, 0, 0]);
    let e = f.epoll();
    f.add(e, fd, 1, 11);
    f.add(e, dup, 1, 22);
    assert_eq!(f.poll(e, 0), 2);
}
#[test]
fn ofd_status_flags_are_shared() {
    let mut f = Fixture::new();
    let fd = f.event(0);
    let dup = f.ret(32, [fd, 0, 0, 0, 0, 0]);
    f.ret(72, [dup, 4, 0, 0, 0, 0]);
    assert_eq!(f.ret(72, [fd, 3, 0, 0, 0, 0]), 2);
}
#[test]
fn ofd_cloexec_is_per_descriptor() {
    let mut f = Fixture::new();
    let fd = f.ret(290, [0, 0x80800, 0, 0, 0, 0]);
    let dup = f.ret(32, [fd, 0, 0, 0, 0, 0]);
    assert_eq!(f.ret(72, [fd, 1, 0, 0, 0, 0]), 1);
    assert_eq!(f.ret(72, [dup, 1, 0, 0, 0, 0]), 0);
}
#[test]
fn ofd_clone_shared_table() {
    let mut f = Fixture::new();
    let fd = f.event(1);
    let child = f.kernel.files.for_clone(true, false).unwrap();
    assert!(Arc::ptr_eq(
        &f.kernel.files.descriptor(fd).unwrap().file,
        &child.descriptor(fd).unwrap().file
    ));
    f.ret(3, [fd, 0, 0, 0, 0, 0]);
    assert!(child.descriptor(fd).is_err());
}
#[test]
fn ofd_clone_copied_table_keeps_description() {
    let mut f = Fixture::new();
    let fd = f.event(1);
    let child = f.kernel.files.for_clone(false, false).unwrap();
    f.ret(3, [fd, 0, 0, 0, 0, 0]);
    let mut bytes = [0; 8];
    assert_eq!(child.descriptor(fd).unwrap().file.read(&mut bytes), Ok(8));
    assert_eq!(u64::from_le_bytes(bytes), 1);
}

#[test]
fn integration_nested_epoll() {
    let mut f = Fixture::new();
    let fd = f.event(1);
    let child = f.epoll();
    let parent = f.epoll();
    f.add(child, fd, 1, 11);
    f.add(parent, child, 1, 32);
    assert_eq!(f.poll(parent, 0), 1);
    assert_eq!(f.data(), 32);
}
#[test]
fn integration_guest_pointer_errors() {
    let mut f = Fixture::new();
    let fd = f.event(1);
    assert_eq!(
        f.ret(0, [fd, 1, 8, 0, 0, 0]),
        Errno::EFAULT.to_syscall_return()
    );
    assert_eq!(
        f.ret(1, [fd, 1, 8, 0, 0, 0]),
        Errno::EFAULT.to_syscall_return()
    );
    assert_eq!(
        f.ret(53, [1, 1, 0, 1, 0, 0]),
        Errno::EFAULT.to_syscall_return()
    );
}
#[test]
fn integration_epoll_timeout() {
    let mut f = Fixture::new();
    let e = f.epoll();
    assert_eq!(f.poll(e, 20), 0);
    assert_eq!(f.host.now.load(Ordering::SeqCst), 20_000_000);
}
#[test]
fn integration_timer_metadata_before_wait() {
    let mut f = Fixture::new();
    let inbox = Arc::new(SignalInbox::default());
    f.kernel = f.kernel.with_signal_inbox(Arc::clone(&inbox));
    let e = f.epoll();
    inbox.timer_changed();
    assert_eq!(f.poll(e, 20), 0);
    assert_eq!(f.host.now.load(Ordering::SeqCst), 20_000_000);
}
#[test]
fn integration_metadata_during_wait() {
    let mut f = Fixture::new();
    let inbox = Arc::new(SignalInbox::default());
    f.kernel = f.kernel.with_signal_inbox(Arc::clone(&inbox));
    let e = f.epoll();
    *f.host.action.lock().unwrap() = Some(Box::new(move || inbox.timer_changed()));
    assert_eq!(f.poll(e, 20), 0);
    assert_eq!(f.host.now.load(Ordering::SeqCst), 20_000_000);
}
#[test]
fn integration_ready_before_host_registration() {
    let mut f = Fixture::new();
    let fd = f.event(0);
    let e = f.epoll();
    f.add(e, fd, 1, 12);
    let file = f.kernel.files.descriptor(fd).unwrap().file;
    *f.host.action.lock().unwrap() = Some(Box::new(move || {
        file.write(&1u64.to_le_bytes()).unwrap();
    }));
    assert_eq!(f.poll(e, 20), 1);
    assert_eq!(f.host.now.load(Ordering::SeqCst), 0);
    assert_eq!(f.data(), 12);
}
#[test]
fn integration_timer_signal_interrupts_wait() {
    let mut f = Fixture::new();
    let e = f.epoll();
    f.thread.cpu.gpr[reg::RSP] = DATA + 0x4000;
    f.thread.state.signal_actions.insert(
        14,
        SignalAction {
            handler: DATA + 0x1000,
            flags: 0x4000000,
            restorer: DATA + 0x1010,
            mask: 0,
        },
    );
    // As `rt_sigaction` tells the process of it.
    let action = *f.thread.state.signal_actions.get(&14).unwrap();
    f.kernel.group.set_action(14, action);
    f.kernel.group.set_timer(signals::RealTimer {
        deadline: Some(5_000_000),
        interval: 0,
    });
    assert_eq!(f.poll(e, 20), Errno(4).to_syscall_return());
    assert_eq!(f.host.now.load(Ordering::SeqCst), 5_000_000);
}
#[test]
fn integration_policy_and_socket_transfer() {
    let mut f = Fixture::new();
    for domain in [2, 10] {
        assert_eq!(
            f.ret(41, [domain, 1, 0, 0, 0, 0]),
            Errno(97).to_syscall_return()
        );
    }
    assert_eq!(f.ret(53, [1, 0x80801, 0, DATA, 0, 0]), 0);
    let mut bytes = [0; 8];
    f.mem.read(GuestAddr(DATA), &mut bytes).unwrap();
    let a = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64;
    let b = u32::from_le_bytes(bytes[4..].try_into().unwrap()) as u64;
    f.mem.write(GuestAddr(DATA + 32), b"hi").unwrap();
    assert_eq!(f.ret(44, [a, DATA + 32, 2, 0x4000, 0, 0]), 2);
    assert_eq!(f.ret(45, [b, DATA + 64, 2, 0, 0, 0]), 2);
    let mut received = [0; 2];
    f.mem.read(GuestAddr(DATA + 64), &mut received).unwrap();
    assert_eq!(&received, b"hi");
}
#[test]
fn fionread_and_siocoutq_count_what_waits() {
    let mut f = Fixture::new();
    let pair = |f: &mut Fixture, call: u64, args: [u64; 6]| {
        assert_eq!(f.ret(call, args), 0);
        let mut bytes = [0; 8];
        f.mem.read(GuestAddr(DATA), &mut bytes).unwrap();
        (
            u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64,
            u32::from_le_bytes(bytes[4..].try_into().unwrap()) as u64,
        )
    };
    let count = |f: &mut Fixture, fd: u64, request: u64| {
        f.mem
            .write(GuestAddr(DATA + 16), &(-7i32).to_le_bytes())
            .unwrap();
        let r = f.ret(16, [fd, request, DATA + 16, 0, 0, 0]);
        let mut bytes = [0; 4];
        f.mem.read(GuestAddr(DATA + 16), &mut bytes).unwrap();
        (r, i32::from_le_bytes(bytes))
    };
    f.mem.write(GuestAddr(DATA + 32), b"abcde").unwrap();
    // A stream counts its unread bytes; SIOCOUTQ, at the sender, what its
    // parts take of its send buffer, a 512-byte head and the sk_buff each.
    let (a, b) = pair(&mut f, 53, [1, 1, 0, DATA, 0, 0]);
    assert_eq!(f.ret(44, [a, DATA + 32, 3, 0, 0, 0]), 3);
    assert_eq!(f.ret(44, [a, DATA + 35, 2, 0, 0, 0]), 2);
    assert_eq!(count(&mut f, b, 0x541b), (0, 5));
    assert_eq!(count(&mut f, a, 0x5411), (0, 2 * 768));
    assert_eq!(count(&mut f, a, 0x541b), (0, 0));
    // A datagram socket counts its first datagram; SIOCOUTQ, at the
    // sender, what the datagrams that wait take of its send buffer, each a
    // 512-byte head and its sk_buff, until they are read.
    let (c, d) = pair(&mut f, 53, [1, 2, 0, DATA, 0, 0]);
    assert_eq!(f.ret(44, [c, DATA + 32, 3, 0, 0, 0]), 3);
    assert_eq!(f.ret(44, [c, DATA + 35, 2, 0, 0, 0]), 2);
    assert_eq!(count(&mut f, d, 0x541b), (0, 3));
    assert_eq!(count(&mut f, c, 0x5411), (0, 2 * 768));
    assert_eq!(f.ret(45, [d, DATA + 64, 8, 0, 0, 0]), 3);
    assert_eq!(count(&mut f, c, 0x5411), (0, 768));
    // A pipe counts at either end and has no SIOCOUTQ.
    let (r, w) = pair(&mut f, 293, [DATA, 0, 0, 0, 0, 0]);
    assert_eq!(f.ret(1, [w, DATA + 32, 4, 0, 0, 0]), 4);
    assert_eq!(count(&mut f, r, 0x541b), (0, 4));
    assert_eq!(count(&mut f, w, 0x541b), (0, 4));
    assert_eq!(
        count(&mut f, r, 0x5411),
        (Errno::ENOTTY.to_syscall_return(), -7)
    );
    assert_eq!(
        f.ret(16, [r, 0x541b, 8, 0, 0, 0]),
        Errno::EFAULT.to_syscall_return()
    );
}
/// A regular file's `FIONREAD` that an int cannot hold is the nearest one, as
/// in Linux master (its low 32 bits in 7.0).
#[test]
fn fionread_of_a_large_file_is_the_nearest_int() {
    let mut f = Fixture::new();
    f.mem.write(GuestAddr(DATA), b"/large\0").unwrap();
    let fd = f.ret(2, [DATA, 66, 0o600, 0, 0, 0]);
    let count = |f: &mut Fixture| {
        assert_eq!(f.ret(16, [fd, 0x541b, DATA + 16, 0, 0, 0]), 0);
        let mut bytes = [0; 4];
        f.mem.read(GuestAddr(DATA + 16), &mut bytes).unwrap();
        i32::from_le_bytes(bytes)
    };
    let max = i32::MAX as u64;
    for (at, expected) in [
        (0, 0),
        (5, -5),
        (max + 1, i32::MIN),
        (max + 2, i32::MIN),
        (1 << 32, i32::MIN),
    ] {
        assert_eq!(f.ret(8, [fd, at, 0, 0, 0, 0]), at);
        assert_eq!(count(&mut f), expected, "{at}");
    }
    assert_eq!(f.ret(8, [fd, 0, 0, 0, 0, 0]), 0);
    for (size, expected) in [(max, i32::MAX), (max + 1, i32::MAX), (1 << 32, i32::MAX)] {
        assert_eq!(f.ret(77, [fd, size, 0, 0, 0, 0]), 0, "{size}");
        assert_eq!(count(&mut f), expected, "{size}");
    }
}
#[test]
fn generic_ioctls_answer_for_every_file() {
    let mut f = Fixture::new();
    let fcntl = |f: &mut Fixture, fd: u64, command: u64| f.ret(72, [fd, command, 0, 0, 0, 0]);
    let ioctl_int = |f: &mut Fixture, fd: u64, request: u64, value: i32| {
        f.mem
            .write(GuestAddr(DATA + 16), &value.to_le_bytes())
            .unwrap();
        f.ret(16, [fd, request, DATA + 16, 0, 0, 0])
    };
    assert_eq!(f.ret(293, [DATA, 0, 0, 0, 0, 0]), 0);
    let mut bytes = [0; 4];
    f.mem.read(GuestAddr(DATA), &mut bytes).unwrap();
    let r = u64::from(u32::from_le_bytes(bytes));
    // FIOCLEX and FIONCLEX set and clear FD_CLOEXEC.
    assert_eq!(f.ret(16, [r, 0x5451, 0, 0, 0, 0]), 0);
    assert_eq!(fcntl(&mut f, r, 1), 1);
    assert_eq!(f.ret(16, [r, 0x5450, 0, 0, 0, 0]), 0);
    assert_eq!(fcntl(&mut f, r, 1), 0);
    // FIOASYNC turns O_ASYNC of a pipe on and off.
    assert_eq!(ioctl_int(&mut f, r, 0x5452, 2), 0);
    assert_eq!(fcntl(&mut f, r, 3) & 0o20000, 0o20000);
    assert_eq!(ioctl_int(&mut f, r, 0x5452, 0), 0);
    assert_eq!(fcntl(&mut f, r, 3) & 0o20000, 0);
    assert_eq!(
        f.ret(16, [r, 0x5452, 8, 0, 0, 0]),
        Errno::EFAULT.to_syscall_return()
    );
    // A file without `fasync` refuses only a change.
    let event = f.ret(290, [0, 0, 0, 0, 0, 0]);
    assert_eq!(ioctl_int(&mut f, event, 0x5452, 0), 0);
    assert_eq!(
        ioctl_int(&mut f, event, 0x5452, 1),
        Errno::ENOTTY.to_syscall_return()
    );
    // FIOQSIZE gives the bytes a regular file takes, as a loff_t.
    f.mem.write(GuestAddr(DATA + 32), b"q\0abcde").unwrap();
    let memfd = f.ret(319, [DATA + 32, 0, 0, 0, 0, 0]);
    assert_eq!(f.ret(1, [memfd, DATA + 34, 5, 0, 0, 0]), 5);
    f.mem.write(GuestAddr(DATA + 16), &[0xff; 8]).unwrap();
    assert_eq!(f.ret(16, [memfd, 0x5460, DATA + 16, 0, 0, 0]), 0);
    let mut size = [0; 8];
    f.mem.read(GuestAddr(DATA + 16), &mut size).unwrap();
    assert_eq!(u64::from_le_bytes(size), 4096);
    assert_eq!(
        f.ret(16, [r, 0x5460, DATA + 16, 0, 0, 0]),
        Errno::ENOTTY.to_syscall_return()
    );
    // FIGETBSZ gives the block size stat gives, of any file, as an int.
    for fd in [r, event, memfd] {
        f.mem.write(GuestAddr(DATA + 16), &[0xff; 8]).unwrap();
        assert_eq!(f.ret(16, [fd, 0x2, DATA + 16, 0, 0, 0]), 0);
        f.mem.read(GuestAddr(DATA + 16), &mut size).unwrap();
        assert_eq!(u64::from_le_bytes(size), 0xffff_ffff_0000_1000);
    }
    assert_eq!(
        f.ret(16, [r, 0x2, 8, 0, 0, 0]),
        Errno::EFAULT.to_syscall_return()
    );
    // An O_PATH descriptor answers none.
    f.mem.write(GuestAddr(DATA + 48), b"/\0").unwrap();
    let path = f.ret(257, [-100i64 as u64, DATA + 48, 0o10000000, 0, 0, 0]);
    assert!((path as i64) >= 0, "{}", path as i64);
    assert_eq!(
        f.ret(16, [path, 0x5451, 0, 0, 0, 0]),
        Errno::EBADF.to_syscall_return()
    );
    assert_eq!(
        f.ret(16, [path, 0x2, DATA + 16, 0, 0, 0]),
        Errno::EBADF.to_syscall_return()
    );
}
/// A `sockaddr_in` for `ip` and `port` at `at`.
fn inet_address(f: &Fixture, at: u64, ip: [u8; 4], port: u16) {
    let mut raw = [0; 16];
    raw[0] = 2;
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    raw[4..8].copy_from_slice(&ip);
    f.mem.write(GuestAddr(at), &raw).unwrap();
}
fn network_fixture(allow: &[&str]) -> Fixture {
    let mut f = Fixture::new();
    let policy = allow
        .iter()
        .fold(crate::NetworkPolicy::new(), |policy, entry| {
            policy.allow(entry).unwrap()
        });
    let kernel = std::mem::replace(&mut f.kernel, Kernel::new(f.host.clone()));
    f.kernel = kernel.with_network(policy);
    f
}
fn int_option(f: &mut Fixture, fd: u64, level: u64, name: u64) -> (u64, i32) {
    f.mem
        .write(GuestAddr(DATA + 0x200), &4u32.to_le_bytes())
        .unwrap();
    let r = f.ret(55, [fd, level, name, DATA + 0x204, DATA + 0x200, 0]);
    let mut raw = [0; 4];
    f.mem.read(GuestAddr(DATA + 0x204), &mut raw).unwrap();
    (r, i32::from_le_bytes(raw))
}
#[test]
fn unix_sockets_bind_listen_accept_and_connect() {
    let mut f = Fixture::new();
    // An abstract `sockaddr_un` for `name` at `at`; its length.
    let address = |f: &Fixture, at: u64, name: &[u8]| {
        let mut raw = vec![1, 0, 0];
        raw.extend_from_slice(name);
        f.mem.write(GuestAddr(at), &raw).unwrap();
        raw.len() as u64
    };
    let unix = |f: &mut Fixture, flags: u64| f.ret(41, [1, 1 | flags, 0, 0, 0, 0]);
    let listener = unix(&mut f, 0);
    let len = address(&f, DATA + 0x100, b"test");
    assert_eq!(
        f.ret(50, [listener, 1, 0, 0, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    assert_eq!(f.ret(49, [listener, DATA + 0x100, len, 0, 0, 0]), 0);
    let other = unix(&mut f, 0);
    assert_eq!(
        f.ret(49, [other, DATA + 0x100, len, 0, 0, 0]),
        Errno(98).to_syscall_return()
    );
    assert_eq!(
        f.ret(42, [other, DATA + 0x100, len, 0, 0, 0]),
        Errno(111).to_syscall_return()
    );
    assert_eq!(f.ret(50, [listener, 0, 0, 0, 0, 0]), 0);
    assert_eq!(readable(&mut f, listener) & 1, 0);
    // Backlog 0 takes one connection; a nonblocking one finds it full.
    let client = unix(&mut f, 0x800);
    assert_eq!(f.ret(42, [client, DATA + 0x100, len, 0, 0, 0]), 0);
    let late = unix(&mut f, 0x800);
    assert_eq!(
        f.ret(42, [late, DATA + 0x100, len, 0, 0, 0]),
        Errno::EAGAIN.to_syscall_return()
    );
    assert_eq!(readable(&mut f, listener) & 1, 1);
    // Data goes before the accept.
    f.mem.write(GuestAddr(DATA), b"hi").unwrap();
    assert_eq!(f.ret(1, [client, DATA, 2, 0, 0, 0]), 2);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    assert!((server as i64) >= 0);
    assert_eq!(f.ret(0, [server, DATA + 8, 8, 0, 0, 0]), 2);
    // Connected, the accepted socket cannot listen, though it has a name.
    assert_eq!(
        f.ret(50, [server, 1, 0, 0, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    // The accepted socket has the listener's name; the client has none.
    f.mem
        .write(GuestAddr(DATA + 0x80), &16u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(51, [server, DATA + 0x84, DATA + 0x80, 0, 0, 0]), 0);
    let mut raw = [0; 4];
    f.mem.read(GuestAddr(DATA + 0x80), &mut raw).unwrap();
    assert_eq!(u32::from_le_bytes(raw), len as u32);
    f.mem
        .write(GuestAddr(DATA + 0x80), &16u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(52, [server, DATA + 0x84, DATA + 0x80, 0, 0, 0]), 0);
    f.mem.read(GuestAddr(DATA + 0x80), &mut raw).unwrap();
    assert_eq!(u32::from_le_bytes(raw), 2);
    // A connection the listener closes before accepting it is reset.
    let pending = unix(&mut f, 0x800);
    assert_eq!(f.ret(42, [pending, DATA + 0x100, len, 0, 0, 0]), 0);
    assert_eq!(f.ret(3, [listener, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(0, [pending, DATA + 8, 8, 0, 0, 0]),
        Errno(104).to_syscall_return()
    );
    assert_eq!(f.ret(0, [pending, DATA + 8, 8, 0, 0, 0]), 0);
    // The name is free again.
    assert_eq!(f.ret(49, [other, DATA + 0x100, len, 0, 0, 0]), 0);
}
/// An edge-triggered wait on an AF_UNIX listener hears of every connection
/// that comes, also when as many wait as at the last event, and an accept is
/// no event.
#[test]
fn an_edge_triggered_listener_hears_of_each_connection() {
    let mut f = Fixture::new();
    f.mem
        .write(GuestAddr(DATA + 0x100), &[1, 0, 0, b'e'])
        .unwrap();
    let listener = f.ret(41, [1, 1 | 0x800, 0, 0, 0, 0]);
    assert_eq!(f.ret(49, [listener, DATA + 0x100, 4, 0, 0, 0]), 0);
    let e = f.epoll();
    // Watched before it listens, as an unconnected socket.
    assert_eq!(f.add(e, listener, 1 | (1 << 31), 7), 0);
    f.poll(e, 0);
    assert_eq!(f.ret(50, [listener, 4, 0, 0, 0, 0]), 0);
    assert_eq!(f.poll(e, 0), 0);
    let connect = |f: &mut Fixture| {
        let client = f.ret(41, [1, 1 | 0x800, 0, 0, 0, 0]);
        assert_eq!(f.ret(42, [client, DATA + 0x100, 4, 0, 0, 0]), 0);
    };
    for round in 0..3 {
        connect(&mut f);
        assert_eq!(f.poll(e, 0), 1, "round {round}");
        assert_eq!(f.poll(e, 0), 0, "round {round}");
        assert!((f.ret(43, [listener, 0, 0, 0, 0, 0]) as i64) >= 0);
    }
    connect(&mut f);
    connect(&mut f);
    assert_eq!(f.poll(e, 0), 1);
    assert!((f.ret(43, [listener, 0, 0, 0, 0, 0]) as i64) >= 0);
    assert_eq!(f.poll(e, 0), 0);
}
/// Room for a writer that no read made ends its wait: a larger send buffer,
/// and a larger pipe; and a socket that connects is hung up no more.
#[test]
fn an_epoll_finds_room_and_a_connection_no_wake_up_tells_of() {
    const OUT: u32 = 4;
    let mut f = Fixture::new();
    let fill = |f: &mut Fixture, fd: u64| {
        while (f.ret(1, [fd, DATA + 0x1000, 4096, 0, 0, 0]) as i64) > 0 {}
    };
    let (_reader, writer) = pair(&mut f, 293, [DATA + 0x780, 0x800, 0, 0, 0, 0]);
    let e = f.epoll();
    fill(&mut f, writer);
    assert_eq!(f.add(e, writer, OUT, 1), 0);
    assert_eq!(f.poll(e, 0), 0);
    assert_eq!(f.ret(72, [writer, 1031, 1 << 17, 0, 0, 0]), 1 << 17);
    assert_eq!(f.poll(e, 0), 1);

    let (_peer, socket) = pair(&mut f, 53, [1, 1 | 0x800, 0, DATA + 0x780, 0, 0]);
    let e = f.epoll();
    // A socket is writable while a quarter of its buffer holds what waits,
    // so a buffer that is full has to grow that much.
    let send_buffer = |f: &mut Fixture, size: u32| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &size.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [socket, 1, 7, DATA + 0x200, 4, 0]), 0);
    };
    send_buffer(&mut f, 8192);
    fill(&mut f, socket);
    assert_eq!(f.add(e, socket, OUT, 2), 0);
    assert_eq!(f.poll(e, 0), 0);
    send_buffer(&mut f, 1 << 20);
    assert_eq!(f.poll(e, 0), 1);

    f.mem
        .write(GuestAddr(DATA + 0x100), &[1, 0, 0, b'r'])
        .unwrap();
    let listener = f.ret(41, [1, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(49, [listener, DATA + 0x100, 4, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 4, 0, 0, 0, 0]), 0);
    let client = f.ret(41, [1, 1, 0, 0, 0, 0]);
    let e = f.epoll();
    // Edge-triggered: hung up and writable, told once.
    assert_eq!(f.add(e, client, OUT | (1 << 31), 3), 0);
    assert_eq!(f.poll(e, 0), 1);
    assert_eq!(f.poll(e, 0), 0);
    assert_eq!(f.ret(42, [client, DATA + 0x100, 4, 0, 0, 0]), 0);
    // `State::check` fails here unless the connection told of itself.
    f.poll(e, 0);
}
#[test]
fn unix_datagram_sockets_send_to_names() {
    let mut f = Fixture::new();
    let address = |f: &Fixture, at: u64, name: &[u8]| {
        let mut raw = vec![1, 0, 0];
        raw.extend_from_slice(name);
        f.mem.write(GuestAddr(at), &raw).unwrap();
        raw.len() as u64
    };
    let unix = |f: &mut Fixture| f.ret(41, [1, 2 | 0x800, 0, 0, 0, 0]);
    let receiver = unix(&mut f);
    let sender = unix(&mut f);
    // accept4's flags are checked before the socket refuses it.
    assert_eq!(
        f.ret(288, [receiver, 0, 0, 1, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    assert_eq!(
        f.ret(288, [receiver, 0, 0, 0, 0, 0]),
        Errno(95).to_syscall_return()
    );
    let a = address(&f, DATA + 0x100, b"a");
    let b = address(&f, DATA + 0x180, b"b");
    f.mem.write(GuestAddr(DATA), b"hi").unwrap();
    // No name, no peer.
    assert_eq!(
        f.ret(44, [sender, DATA, 2, 0, DATA + 0x100, a]),
        Errno(111).to_syscall_return()
    );
    assert_eq!(
        f.ret(1, [sender, DATA, 2, 0, 0, 0]),
        Errno(107).to_syscall_return()
    );
    assert_eq!(f.ret(49, [receiver, DATA + 0x100, a, 0, 0, 0]), 0);
    assert_eq!(f.ret(49, [sender, DATA + 0x180, b, 0, 0, 0]), 0);
    assert_eq!(f.ret(44, [sender, DATA, 2, 0, DATA + 0x100, a]), 2);
    // recvfrom gives the sender's name.
    f.mem
        .write(GuestAddr(DATA + 0x200), &110u32.to_le_bytes())
        .unwrap();
    assert_eq!(
        f.ret(45, [receiver, DATA + 8, 8, 0, DATA + 0x208, DATA + 0x200]),
        2
    );
    let mut raw = [0; 4];
    f.mem.read(GuestAddr(DATA + 0x200), &mut raw).unwrap();
    assert_eq!(u32::from_le_bytes(raw) as u64, b);
    let mut name = [0; 4];
    f.mem.read(GuestAddr(DATA + 0x208), &mut name).unwrap();
    assert_eq!(name, [1, 0, 0, b'b']);
    // Connected to another socket, the receiver refuses the sender.
    let third = unix(&mut f);
    let c = address(&f, DATA + 0x280, b"c");
    assert_eq!(f.ret(49, [third, DATA + 0x280, c, 0, 0, 0]), 0);
    assert_eq!(f.ret(42, [receiver, DATA + 0x280, c, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(44, [sender, DATA, 2, 0, DATA + 0x100, a]),
        Errno(1).to_syscall_return()
    );
    assert_eq!(f.ret(44, [third, DATA, 2, 0, DATA + 0x100, a]), 2);
    // The sender connects; once the receiver goes, a send is refused,
    // then finds no peer.
    f.mem.write(GuestAddr(DATA + 0x300), &[0, 0]).unwrap();
    assert_eq!(f.ret(42, [receiver, DATA + 0x300, 2, 0, 0, 0]), 0);
    assert_eq!(f.ret(42, [sender, DATA + 0x100, a, 0, 0, 0]), 0);
    assert_eq!(f.ret(1, [sender, DATA, 2, 0, 0, 0]), 2);
    assert_eq!(f.ret(3, [receiver, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(1, [sender, DATA, 2, 0, 0, 0]),
        Errno(111).to_syscall_return()
    );
    assert_eq!(
        f.ret(1, [sender, DATA, 2, 0, 0, 0]),
        Errno(107).to_syscall_return()
    );
}
#[test]
fn a_disconnected_datagram_socket_drops_its_queue_and_resets_its_peer() {
    let mut f = Fixture::new();
    let address = |f: &Fixture, at: u64, name: &[u8]| {
        let mut raw = vec![1, 0, 0];
        raw.extend_from_slice(name);
        f.mem.write(GuestAddr(at), &raw).unwrap();
        raw.len() as u64
    };
    let unix = |f: &mut Fixture| f.ret(41, [1, 2 | 0x800, 0, 0, 0, 0]);
    let [a, b, c] = [unix(&mut f), unix(&mut f), unix(&mut f)];
    let la = address(&f, DATA + 0x100, b"a");
    let lb = address(&f, DATA + 0x180, b"b");
    let lc = address(&f, DATA + 0x280, b"c");
    for (fd, at, len) in [(a, 0x100, la), (b, 0x180, lb), (c, 0x280, lc)] {
        assert_eq!(f.ret(49, [fd, DATA + at, len, 0, 0, 0]), 0);
    }
    assert_eq!(f.ret(42, [a, DATA + 0x180, lb, 0, 0, 0]), 0);
    assert_eq!(f.ret(42, [b, DATA + 0x100, la, 0, 0, 0]), 0);
    f.mem.write(GuestAddr(DATA), b"x").unwrap();
    assert_eq!(f.ret(1, [b, DATA, 1, 0, 0, 0]), 1);
    // a goes elsewhere with a datagram unread: it goes, and b is reset.
    assert_eq!(f.ret(42, [a, DATA + 0x280, lc, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(0, [a, DATA + 8, 8, 0, 0, 0]),
        Errno::EAGAIN.to_syscall_return()
    );
    assert_eq!(int_option(&mut f, b, 1, 4), (0, 104));
    assert_eq!(int_option(&mut f, b, 1, 4), (0, 0));
}
#[test]
fn a_unix_socket_names_its_peer_process_once_it_listens() {
    let mut f = Fixture::new();
    let peer = |f: &mut Fixture, fd: u64| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &12u32.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(55, [fd, 1, 17, DATA + 0x204, DATA + 0x200, 0]), 0);
        let mut raw = [0; 12];
        f.mem.read(GuestAddr(DATA + 0x204), &mut raw).unwrap();
        raw.chunks(4)
            .map(|id| i32::from_le_bytes(id.try_into().unwrap()))
            .collect::<Vec<_>>()
    };
    let socket = f.ret(41, [1, 1, 0, 0, 0, 0]);
    // None before it listens or connects.
    assert_eq!(peer(&mut f, socket), [0, -1, -1]);
    assert_eq!(
        f.ret(55, [socket, 1, 77, DATA + 0x204, DATA + 0x200, 0]),
        Errno(61).to_syscall_return()
    );
    f.mem
        .write(GuestAddr(DATA + 0x100), &[1, 0, 0, b'p'])
        .unwrap();
    assert_eq!(f.ret(49, [socket, DATA + 0x100, 4, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [socket, 1, 0, 0, 0, 0]), 0);
    // A listener names the process that called listen, as root.
    let listener = peer(&mut f, socket);
    assert_ne!(listener[0], 0);
    assert_eq!(listener[1..], [0, 0]);
}
/// `SO_PEERPIDFD` with a length too short for the pidfd's number makes none
/// and writes nothing, before it looks for a peer (Linux master since
/// fa827805a629).
#[test]
fn a_short_length_gets_no_pidfd_of_the_peer() {
    let mut f = Fixture::new();
    assert_eq!(f.ret(53, [1, 1, 0, DATA, 0, 0]), 0);
    let mut raw = [0; 4];
    f.mem.read(GuestAddr(DATA), &mut raw).unwrap();
    let pair = u64::from(u32::from_le_bytes(raw));
    let alone = f.ret(41, [1, 1, 0, 0, 0, 0]);
    let mut ask = |fd: u64, len: u32| {
        let mut bytes = [0xaa; 8];
        bytes[..4].copy_from_slice(&len.to_le_bytes());
        f.mem.write(GuestAddr(DATA + 0x200), &bytes).unwrap();
        let got = f.ret(55, [fd, 1, 77, DATA + 0x204, DATA + 0x200, 0]);
        f.mem.read(GuestAddr(DATA + 0x200), &mut bytes).unwrap();
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        (got, word(0), word(4))
    };
    for len in 0..4 {
        for fd in [pair, alone] {
            let got = ask(fd, len);
            assert_eq!(got, (Errno::EINVAL.to_syscall_return(), len, 0xaaaa_aaaa));
        }
    }
    // The next descriptor is free still, and a whole number takes it.
    assert_eq!(ask(pair, 8), (0, 4, alone as u32 + 1));
    assert_eq!(ask(alone, 4).0, Errno(61).to_syscall_return());
}
/// A socket that passes pidfds looks at the room left for `SCM_PIDFD`
/// before at the message's sender, as Linux's `scm_pidfd_recv`: a message
/// that carried none (sent while neither end passed credentials) is still
/// `MSG_CTRUNC` read with too little room, and has no `SCM_PIDFD` with
/// enough.
#[test]
fn too_little_room_for_a_pidfd_is_cut_with_no_sender_too() {
    let mut f = Fixture::new();
    assert_eq!(f.ret(53, [1, 2, 0, DATA, 0, 0]), 0);
    let mut raw = [0; 8];
    f.mem.read(GuestAddr(DATA), &mut raw).unwrap();
    let end = |i: usize| u64::from(u32::from_le_bytes(raw[i..i + 4].try_into().unwrap()));
    let (a, b) = (end(0), end(4));
    f.mem.write(GuestAddr(DATA + 0x100), b"ab").unwrap();
    for at in [0, 1] {
        assert_eq!(f.ret(1, [a, DATA + 0x100 + at, 1, 0, 0, 0]), 1);
    }
    f.mem
        .write(GuestAddr(DATA + 0x110), &1u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [b, 1, 76, DATA + 0x110, 4, 0]), 0);
    for (room, cut) in [(16u64, 8u64), (64, 0)] {
        let header = [0, 0, DATA + 0x280, 1, DATA + 0x300, room, 0];
        f.mem
            .write(
                GuestAddr(DATA + 0x200),
                &header.map(u64::to_le_bytes).concat(),
            )
            .unwrap();
        f.mem
            .write(
                GuestAddr(DATA + 0x280),
                &[DATA + 0x2c0, 4].map(u64::to_le_bytes).concat(),
            )
            .unwrap();
        assert_eq!(f.ret(47, [b, DATA + 0x200, 0x40, 0, 0, 0]), 1);
        let mut words = [0; 16];
        f.mem.read(GuestAddr(DATA + 0x228), &mut words).unwrap();
        let word = |i: usize| u64::from_le_bytes(words[i..i + 8].try_into().unwrap());
        // msg_controllen: nothing used; msg_flags.
        assert_eq!((word(0), word(8) & 0xffff_ffff), (0, cut));
    }
}
/// An inet socket refuses `SO_PASSPIDFD_THREAD` both ways, and
/// `SO_PEERPIDFD_THREAD`, which only an AF_UNIX socket records (Linux master
/// since be3a5e06b9a1 and e10899b2a098).
#[test]
fn an_inet_socket_refuses_the_thread_pidfd_options() {
    let mut f = network_fixture(&["127.0.0.1:80"]);
    let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
    f.mem.write(GuestAddr(DATA), &1u32.to_le_bytes()).unwrap();
    let refused = Errno(95).to_syscall_return();
    assert_eq!(f.ret(54, [fd, 1, 86, DATA, 4, 0]), refused);
    for name in [86, 87] {
        f.mem
            .write(GuestAddr(DATA + 8), &4u32.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(55, [fd, 1, name, DATA, DATA + 8, 0]), refused);
    }
}
/// `getsockopt` of `SOL_SOCKET`'s `name` with `*len` set to `len` and the
/// value's 8 bytes 0xaa: the result, `*len`, and the value's two words.
fn peer_option(f: &mut Fixture, fd: u64, name: u64, len: u32) -> (u64, u32, u32, u32) {
    let mut bytes = [0xaa; 16];
    bytes[..4].copy_from_slice(&len.to_le_bytes());
    f.mem.write(GuestAddr(DATA + 0x200), &bytes).unwrap();
    let got = f.ret(55, [fd, 1, name, DATA + 0x208, DATA + 0x200, 0]);
    f.mem.read(GuestAddr(DATA + 0x200), &mut bytes).unwrap();
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    (got, word(0), word(8), word(12))
}
/// Sockets but AF_UNIX record no peer process: their `SO_PEERPIDFD` is
/// `ENODATA`, or `EINVAL` with a length too short for a pidfd's number, and
/// writes nothing (Linux master since fa827805a629; 7.0 gives `ENODATA`).
/// Netlink and MCTP refuse the AF_UNIX-only thread options as inet does
/// (Linux master since be3a5e06b9a1 and e10899b2a098; 7.0 has none).
#[test]
fn other_sockets_have_no_peer_pidfd() {
    let mut f = network_fixture(&["127.0.0.1:80"]);
    let refused = Errno(95).to_syscall_return();
    for (family, kind, protocol) in [(2, 1, 0), (2, 2, 0), (10, 1, 0), (16, 3, 0), (45, 2, 0)] {
        let fd = f.ret(41, [family, kind, protocol, 0, 0, 0]);
        assert!((fd as i64) >= 0, "family {family}");
        let untouched = |len| (len, 0xaaaa_aaaa, 0xaaaa_aaaa);
        for len in 0..4 {
            let (got, a, b, c) = peer_option(&mut f, fd, 77, len);
            assert_eq!(got, Errno::EINVAL.to_syscall_return(), "family {family}");
            assert_eq!((a, b, c), untouched(len));
        }
        for len in [4, 8] {
            let (got, a, b, c) = peer_option(&mut f, fd, 77, len);
            assert_eq!(got, Errno(61).to_syscall_return(), "family {family}");
            assert_eq!((a, b, c), untouched(len));
        }
        if family == 2 || family == 10 {
            continue;
        }
        f.mem.write(GuestAddr(DATA), &1u32.to_le_bytes()).unwrap();
        assert_eq!(f.ret(54, [fd, 1, 86, DATA, 4, 0]), refused);
        assert_eq!(
            f.ret(54, [fd, 1, 86, DATA, 2, 0]),
            Errno::EINVAL.to_syscall_return()
        );
        for name in [86, 87] {
            assert_eq!(
                peer_option(&mut f, fd, name, 4).0,
                refused,
                "family {family} option {name}"
            );
        }
    }
}
/// `recvmsg` of a netlink socket into 256 bytes, with a control buffer of
/// 64 bytes or none: the result, `msg_flags` and the control messages.
fn netlink_receive(f: &mut Fixture, fd: u64, control: bool) -> (u64, u32, Vec<u8>) {
    let header = DATA + 0x400;
    let mut fields = [0u64; 7];
    fields[2] = DATA + 0x480;
    fields[3] = 1;
    if control {
        fields[4] = DATA + 0x500;
        fields[5] = 64;
    }
    let raw: Vec<u8> = fields.iter().flat_map(|v| v.to_le_bytes()).collect();
    f.mem.write(GuestAddr(header), &raw).unwrap();
    let iov: Vec<u8> = [DATA + 0x800, 256]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    f.mem.write(GuestAddr(DATA + 0x480), &iov).unwrap();
    let got = f.ret(47, [fd, header, 0, 0, 0, 0]);
    let mut back = [0; 56];
    f.mem.read(GuestAddr(header), &mut back).unwrap();
    let used = u64::from_le_bytes(back[40..48].try_into().unwrap());
    let flags = u32::from_le_bytes(back[48..52].try_into().unwrap());
    let mut controls = vec![0; used as usize];
    f.mem.read(GuestAddr(DATA + 0x500), &mut controls).unwrap();
    (got, flags, controls)
}
/// An `SCM_CREDENTIALS` control message of `ids`.
fn credentials_message(ids: [u32; 3]) -> Vec<u8> {
    let mut m = 28u64.to_le_bytes().to_vec();
    m.extend(1i32.to_le_bytes());
    m.extend(2i32.to_le_bytes());
    for id in ids {
        m.extend(id.to_le_bytes());
    }
    m.resize(32, 0);
    m
}
/// Netlink takes `SO_PASSCRED` and `SO_PASSSEC` (`sk_may_scm_recv`): with
/// the first, each `recvmsg` tells its sender's credentials, all 0 for the
/// kernel's and the sending process's for another socket's (`scm_recv`);
/// with either and no control buffer, `MSG_CTRUNC`.
#[test]
fn netlink_passes_credentials() {
    let mut f = network_fixture(&["127.0.0.1:80"]);
    let fd = f.ret(41, [16, 3, 0, 0, 0, 0]);
    f.mem.write(GuestAddr(DATA), &1u32.to_le_bytes()).unwrap();
    for name in [16, 34] {
        assert_eq!(int_option(&mut f, fd, 1, name), (0, 0));
        assert_eq!(f.ret(54, [fd, 1, name, DATA, 4, 0]), 0);
        assert_eq!(int_option(&mut f, fd, 1, name), (0, 1));
    }
    let noop: Vec<u8> = [
        16u32.to_le_bytes(),
        [1, 0, 5, 0],
        1u32.to_le_bytes(),
        [0; 4],
    ]
    .concat();
    f.mem.write(GuestAddr(DATA + 0x100), &noop).unwrap();
    // The kernel's acknowledgement; `SO_PASSSEC` adds nothing to it.
    assert_eq!(f.ret(44, [fd, DATA + 0x100, 16, 0, 0, 0]), 16);
    let (got, flags, controls) = netlink_receive(&mut f, fd, true);
    assert_eq!((got, flags), (36, 0));
    assert_eq!(controls, credentials_message([0, 0, 0]));
    for (credentials, security) in [(1u32, 0u32), (0, 1)] {
        f.mem
            .write(GuestAddr(DATA), &credentials.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [fd, 1, 16, DATA, 4, 0]), 0);
        f.mem
            .write(GuestAddr(DATA), &security.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [fd, 1, 34, DATA, 4, 0]), 0);
        assert_eq!(f.ret(44, [fd, DATA + 0x100, 16, 0, 0, 0]), 16);
        let (got, flags, controls) = netlink_receive(&mut f, fd, false);
        assert_eq!((got, flags, controls.len()), (36, 8, 0));
    }
    // Another socket's datagram carries its process and real IDs.
    f.mem.write(GuestAddr(DATA), &1u32.to_le_bytes()).unwrap();
    assert_eq!(f.ret(54, [fd, 1, 16, DATA, 4, 0]), 0);
    f.mem
        .write(GuestAddr(DATA + 0x200), &12u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(51, [fd, DATA + 0x204, DATA + 0x200, 0, 0, 0]), 0);
    let mut name = [0; 12];
    f.mem.read(GuestAddr(DATA + 0x204), &mut name).unwrap();
    let other = f.ret(41, [16, 3, 0, 0, 0, 0]);
    assert_eq!(
        f.ret(44, [other, DATA + 0x100, 16, 0, DATA + 0x204, 12]),
        16
    );
    let (pid, uid, gid) = (f.ret(39, [0; 6]), f.ret(102, [0; 6]), f.ret(104, [0; 6]));
    let (got, flags, controls) = netlink_receive(&mut f, fd, true);
    assert_eq!((got, flags), (16, 0));
    assert_eq!(
        controls,
        credentials_message([pid as u32, uid as u32, gid as u32])
    );
}
/// A netlink read into a buffer that runs into the page after the
/// fixture's memory takes the message and copies it out up to that page
/// (`netlink_recvmsg`): one that fits is read, one that reaches the page is
/// `EFAULT` with its first bytes written and lost, unless `MSG_PEEK` keeps
/// it; with none queued, `MSG_DONTWAIT` is `EAGAIN`, not `EFAULT`.
#[test]
fn netlink_reads_copy_out_up_to_the_fault() {
    let mut f = network_fixture(&["127.0.0.1:80"]);
    let fd = f.ret(41, [16, 3, 0, 0, 0, 0]);
    let end = DATA + 0x4000;
    let (efault, eagain) = (
        Errno::EFAULT.to_syscall_return(),
        Errno::EAGAIN.to_syscall_return(),
    );
    let ack = |f: &mut Fixture, seq: u32| {
        let noop: Vec<u8> = [16u32.to_le_bytes(), [1, 0, 5, 0], seq.to_le_bytes(), [0; 4]].concat();
        f.mem.write(GuestAddr(DATA + 0x100), &noop).unwrap();
        assert_eq!(f.ret(44, [fd, DATA + 0x100, 16, 0, 0, 0]), 16);
    };
    let first = |f: &Fixture, at: u64| {
        let mut b = [0; 4];
        f.mem.read(GuestAddr(at), &mut b).unwrap();
        u32::from_le_bytes(b)
    };
    let left = |f: &mut Fixture| f.ret(45, [fd, DATA + 0x800, 256, 0x40, 0, 0]);
    let header = |f: &mut Fixture, at: u64| {
        let iov: Vec<u8> = [at, 4096].iter().flat_map(|v| v.to_le_bytes()).collect();
        f.mem.write(GuestAddr(DATA + 0x480), &iov).unwrap();
        let fields = [0u64, 0, DATA + 0x480, 1, 0, 0, 0];
        let raw: Vec<u8> = fields.iter().flat_map(|v| v.to_le_bytes()).collect();
        f.mem.write(GuestAddr(DATA + 0x400), &raw).unwrap();
        DATA + 0x400
    };
    for how in 0..3 {
        let read = |f: &mut Fixture, at: u64, flags: u64| match how {
            0 => f.ret(0, [fd, at, 4096, 0, 0, 0]),
            1 => f.ret(45, [fd, at, 4096, flags, 0, 0]),
            _ => {
                let h = header(f, at);
                f.ret(47, [fd, h, flags, 0, 0, 0])
            }
        };
        // It fits before the page.
        ack(&mut f, 1);
        assert_eq!(read(&mut f, end - 100, 0), 36, "{how}");
        assert_eq!(first(&f, end - 100), 36);
        assert_eq!(left(&mut f), eagain);
        // It reaches the page: its first 20 bytes, then lost.
        ack(&mut f, 2);
        f.mem.write(GuestAddr(end - 20), &[0; 4]).unwrap();
        assert_eq!(read(&mut f, end - 20, 0), efault, "{how}");
        assert_eq!(first(&f, end - 20), 36);
        assert_eq!(left(&mut f), eagain);
        if how == 0 {
            continue;
        }
        // A peek keeps it.
        ack(&mut f, 3);
        f.mem.write(GuestAddr(end - 20), &[0; 4]).unwrap();
        assert_eq!(read(&mut f, end - 20, 2), efault, "{how}");
        assert_eq!(first(&f, end - 20), 36);
        assert_eq!(left(&mut f), 36);
        // None queued.
        assert_eq!(read(&mut f, end, 0x40), eagain, "{how}");
    }
}
/// No socket but AF_UNIX has a peer's credentials: `SO_PEERCRED` is
/// process 0 and IDs of -1 in the room asked for, and `SO_PEERGROUPS`
/// `ENODATA` (`cred_to_ucred`, `sk_get_peer_cred`).
#[test]
fn other_sockets_have_no_peer_credentials() {
    let mut f = network_fixture(&["127.0.0.1:80"]);
    for (family, kind) in [(2, 1), (2, 2), (10, 1), (16, 3), (45, 2)] {
        let fd = f.ret(41, [family, kind, 0, 0, 0, 0]);
        for (room, words) in [(16u32, 3), (12, 3), (8, 2)] {
            let mut bytes = [0xaa; 24];
            bytes[..4].copy_from_slice(&room.to_le_bytes());
            f.mem.write(GuestAddr(DATA + 0x200), &bytes).unwrap();
            assert_eq!(f.ret(55, [fd, 1, 17, DATA + 0x208, DATA + 0x200, 0]), 0);
            f.mem.read(GuestAddr(DATA + 0x200), &mut bytes).unwrap();
            let mut expected = [0xaa; 24];
            expected[..4].copy_from_slice(&(4 * words as u32).to_le_bytes());
            expected[8..8 + 4 * words]
                .copy_from_slice(&crate::sockets::NO_PEER_CREDENTIALS[..4 * words]);
            assert_eq!(bytes, expected, "family {family} room {room}");
        }
        assert_eq!(
            peer_option(&mut f, fd, 59, 64).0,
            Errno(61).to_syscall_return(),
            "family {family}"
        );
    }
}
/// `SIOCATMARK` is of streams alone, which have an out-of-band byte (Linux
/// master since d119775f2bad).
#[test]
fn only_an_af_unix_stream_has_a_mark() {
    let mut f = Fixture::new();
    for (kind, expected) in [
        (1, 0),
        (2, Errno(95).to_syscall_return()),
        (5, Errno(95).to_syscall_return()),
    ] {
        let alone = f.ret(41, [1, kind, 0, 0, 0, 0]);
        assert_eq!(f.ret(53, [1, kind, 0, DATA, 0, 0]), 0);
        let mut raw = [0; 4];
        f.mem.read(GuestAddr(DATA), &mut raw).unwrap();
        for fd in [alone, u64::from(u32::from_le_bytes(raw))] {
            f.mem.write(GuestAddr(DATA + 0x200), &[0xaa; 4]).unwrap();
            assert_eq!(f.ret(16, [fd, 0x8905, DATA + 0x200, 0, 0, 0]), expected);
            f.mem.read(GuestAddr(DATA + 0x200), &mut raw).unwrap();
            assert_eq!(raw, if kind == 1 { [0; 4] } else { [0xaa; 4] });
        }
    }
}
/// Every AF_UNIX socket takes `SO_RIGHTS_NOTRUNC` as an `int` of exactly 4
/// bytes, 0 or 1, and it cannot be read (Linux master since fd8756fa1487 and
/// de1c489b57c1).
#[test]
fn an_af_unix_socket_takes_rights_notrunc_as_0_or_1() {
    let mut f = Fixture::new();
    let invalid = Errno::EINVAL.to_syscall_return();
    for kind in [1, 2, 5] {
        let alone = f.ret(41, [1, kind, 0, 0, 0, 0]);
        assert_eq!(f.ret(53, [1, kind, 0, DATA, 0, 0]), 0);
        let mut raw = [0; 4];
        f.mem.read(GuestAddr(DATA), &mut raw).unwrap();
        for fd in [alone, u64::from(u32::from_le_bytes(raw))] {
            let set = |f: &mut Fixture, value: i32, len: u64| {
                f.mem
                    .write(GuestAddr(DATA + 0x200), &value.to_le_bytes())
                    .unwrap();
                f.ret(54, [fd, 1, 85, DATA + 0x200, len, 0])
            };
            assert_eq!(set(&mut f, 1, 4), 0);
            assert_eq!(set(&mut f, 0, 4), 0);
            assert_eq!(set(&mut f, 2, 4), invalid);
            assert_eq!(set(&mut f, -1, 4), invalid);
            assert_eq!(set(&mut f, 1, 3), invalid);
            assert_eq!(set(&mut f, 1, 8), invalid);
            // The length is looked at before the value is read.
            assert_eq!(f.ret(54, [fd, 1, 85, 8, 8, 0]), invalid);
            assert_eq!(
                f.ret(54, [fd, 1, 85, 8, 4, 0]),
                Errno::EFAULT.to_syscall_return()
            );
            f.mem
                .write(GuestAddr(DATA + 0x208), &4u32.to_le_bytes())
                .unwrap();
            assert_eq!(
                f.ret(55, [fd, 1, 85, DATA + 0x200, DATA + 0x208, 0]),
                Errno(92).to_syscall_return()
            );
        }
    }
}
/// `SO_INQ` is a stream's alone, an `int` of exactly 4 bytes, 0 or 1, and
/// cannot be read; on, each `recvmsg` that reads, or finds the end, ends its
/// control messages with `SCM_INQ`, the bytes left, cut as any (Linux's
/// `unix_stream_read_generic`). Another kind of socket refuses it, after
/// the length is looked at (Linux master since de1c489b57c1).
#[test]
fn a_stream_with_so_inq_tells_what_is_left() {
    let mut f = Fixture::new();
    let invalid = Errno::EINVAL.to_syscall_return();
    let refused = Errno(92).to_syscall_return();
    let set = |f: &mut Fixture, fd: u64, value: i32, len: u64| {
        f.mem
            .write(GuestAddr(DATA + 0x110), &value.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, 1, 84, DATA + 0x110, len, 0])
    };
    for kind in [2, 5] {
        let fd = f.ret(41, [1, kind, 0, 0, 0, 0]);
        assert_eq!(set(&mut f, fd, 1, 4), refused);
        assert_eq!(set(&mut f, fd, 1, 8), invalid);
    }
    assert_eq!(f.ret(53, [1, 1, 0, DATA, 0, 0]), 0);
    let mut raw = [0; 8];
    f.mem.read(GuestAddr(DATA), &mut raw).unwrap();
    let end = |i: usize| u64::from(u32::from_le_bytes(raw[i..i + 4].try_into().unwrap()));
    let (a, b) = (end(0), end(4));
    assert_eq!(set(&mut f, b, 2, 4), invalid);
    assert_eq!(set(&mut f, b, 1, 8), invalid);
    assert_eq!(set(&mut f, b, 1, 4), 0);
    f.mem
        .write(GuestAddr(DATA + 0x118), &4u32.to_le_bytes())
        .unwrap();
    assert_eq!(
        f.ret(55, [b, 1, 84, DATA + 0x110, DATA + 0x118, 0]),
        refused
    );
    f.mem.write(GuestAddr(DATA + 0x100), b"abcde").unwrap();
    assert_eq!(f.ret(1, [a, DATA + 0x100, 5, 0, 0, 0]), 5);
    // recvmsg of `len` bytes with `room` control bytes (none at 0): what it
    // returns, the control bytes used, msg_flags, and the first message's
    // length, type and data.
    let receive = |f: &mut Fixture, len: u64, room: u64| {
        let control = if room == 0 { 0 } else { DATA + 0x300 };
        let header = [0, 0, DATA + 0x280, 1, control, room, 0];
        f.mem
            .write(
                GuestAddr(DATA + 0x200),
                &header.map(u64::to_le_bytes).concat(),
            )
            .unwrap();
        f.mem
            .write(
                GuestAddr(DATA + 0x280),
                &[DATA + 0x2c0, len].map(u64::to_le_bytes).concat(),
            )
            .unwrap();
        f.mem.write(GuestAddr(DATA + 0x300), &[0xaa; 24]).unwrap();
        let r = f.ret(47, [b, DATA + 0x200, 0x40, 0, 0, 0]);
        let mut words = [0; 16];
        f.mem.read(GuestAddr(DATA + 0x228), &mut words).unwrap();
        let mut message = [0; 20];
        f.mem.read(GuestAddr(DATA + 0x300), &mut message).unwrap();
        let at = |i: usize| u32::from_le_bytes(message[i..i + 4].try_into().unwrap());
        let word = |i: usize| u64::from_le_bytes(words[i..i + 8].try_into().unwrap());
        (r, word(0), word(8) & 0xffff_ffff, (at(0), at(12), at(16)))
    };
    assert_eq!(receive(&mut f, 2, 64), (2, 24, 0, (20, 84, 3)));
    // No room: MSG_CTRUNC; only a header's: the header, cut.
    assert_eq!(receive(&mut f, 1, 0).2, 8);
    assert_eq!(receive(&mut f, 1, 16), (1, 16, 8, (16, 84, 0xaaaa_aaaa)));
    assert_eq!(receive(&mut f, 8, 64), (1, 24, 0, (20, 84, 0)));
    // Nothing to read: no message.
    let empty = receive(&mut f, 8, 64);
    assert_eq!((empty.0, empty.1), (Errno::EAGAIN.to_syscall_return(), 64));
    // The end of the stream tells 0.
    assert_eq!(f.ret(48, [a, 1, 0, 0, 0, 0]), 0);
    assert_eq!(receive(&mut f, 8, 64), (0, 24, 0, (20, 84, 0)));
    assert_eq!(set(&mut f, b, 0, 4), 0);
    assert_eq!(receive(&mut f, 8, 64).1, 0);
}
#[test]
fn an_accepted_stream_takes_the_listeners_so_inq() {
    let mut f = Fixture::new();
    let set = |f: &mut Fixture, fd: u64, value: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x110), &value.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, 1, 84, DATA + 0x110, 4, 0])
    };
    f.mem
        .write(GuestAddr(DATA + 0x100), b"\x01\0\0inq")
        .unwrap();
    let unix = |f: &mut Fixture| f.ret(41, [1, 1, 0, 0, 0, 0]);
    let listener = unix(&mut f);
    assert_eq!(f.ret(49, [listener, DATA + 0x100, 6, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 2, 0, 0, 0, 0]), 0);
    // On while the first client connects, off for the second.
    assert_eq!(set(&mut f, listener, 1), 0);
    let first = unix(&mut f);
    assert_eq!(f.ret(42, [first, DATA + 0x100, 6, 0, 0, 0]), 0);
    assert_eq!(set(&mut f, listener, 0), 0);
    let second = unix(&mut f);
    assert_eq!(f.ret(42, [second, DATA + 0x100, 6, 0, 0, 0]), 0);
    // The control bytes a recvmsg of the accepted `fd` uses, and the first
    // message's type.
    let receive = |f: &mut Fixture, fd: u64| {
        let header = [0, 0, DATA + 0x280, 1, DATA + 0x300, 64, 0];
        f.mem
            .write(
                GuestAddr(DATA + 0x200),
                &header.map(u64::to_le_bytes).concat(),
            )
            .unwrap();
        f.mem
            .write(
                GuestAddr(DATA + 0x280),
                &[DATA + 0x2c0, 8].map(u64::to_le_bytes).concat(),
            )
            .unwrap();
        assert_eq!(f.ret(47, [fd, DATA + 0x200, 0x40, 0, 0, 0]), 2);
        let mut raw = [0; 8];
        f.mem.read(GuestAddr(DATA + 0x228), &mut raw).unwrap();
        let mut kind = [0; 4];
        f.mem.read(GuestAddr(DATA + 0x30c), &mut kind).unwrap();
        (u64::from_le_bytes(raw), u32::from_le_bytes(kind))
    };
    f.mem.write(GuestAddr(DATA), b"pq").unwrap();
    for (client, used) in [(first, 24), (second, 0)] {
        let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
        assert!((server as i64) >= 0);
        assert_eq!(f.ret(1, [client, DATA, 2, 0, 0, 0]), 2);
        f.mem.write(GuestAddr(DATA + 0x300), &[0; 16]).unwrap();
        let got = receive(&mut f, server);
        assert_eq!(got.0, used);
        if used != 0 {
            assert_eq!(got.1, 84);
        }
    }
}
/// What a socket call gives for a file that is no socket (`ENOTSOCK`), one held
/// with `O_PATH` (`EBADF`), and which of two wrong arguments it tells of first:
/// `connect` its address before what the file is, and `socket` the type's flags,
/// then a family there cannot be, then the type, then a family there is not.
#[test]
fn a_socket_call_checks_its_arguments_in_linux_s_order() {
    let error = |n: i32| Errno(n).to_syscall_return();
    let mut f = network_fixture(&[]);
    f.mem.write(GuestAddr(DATA), b"/tmp\0").unwrap();
    let path = f.ret(2, [DATA, 0o10_000_000, 0, 0, 0, 0]);
    let file = f.ret(2, [DATA, 0, 0, 0, 0, 0]);
    let at = DATA + 0x100;
    f.mem.write(GuestAddr(at), &[0; 256]).unwrap();
    for (number, rest) in [
        (42, [at, 16, 0, 0, 0]),
        (43, [0; 5]),
        (288, [0; 5]),
        (44, [at, 1, 0, 0, 0]),
        (45, [at, 1, 0, 0, 0]),
        (46, [at, 0, 0, 0, 0]),
        (47, [at, 0, 0, 0, 0]),
        (48, [2, 0, 0, 0, 0]),
        (49, [at, 16, 0, 0, 0]),
        (50, [1, 0, 0, 0, 0]),
        (51, [at, at + 128, 0, 0, 0]),
        (52, [at, at + 128, 0, 0, 0]),
        (54, [1, 2, at, 4, 0]),
        (55, [1, 2, at, at + 128, 0]),
        (299, [at, 1, 0, 0, 0]),
        (307, [at, 1, 0, 0, 0]),
    ] {
        for (fd, expected) in [(path, 9), (file, 88), (1000, 9)] {
            let [a, b, c, d, e] = rest;
            let got = f.ret(number, [fd, a, b, c, d, e]);
            assert_eq!(got, error(expected), "{number} of {fd}");
        }
    }
    for (address, len, expected) in [
        (8, 16, 14),
        (at, 129, 22),
        (at, u64::MAX, 22),
        (8, 0, 88),
        (at, 1 << 32 | 16, 88),
    ] {
        let got = f.ret(42, [file, address, len, 0, 0, 0]);
        assert_eq!(got, error(expected), "{address:#x} {len:#x}");
        assert_eq!(f.ret(42, [path, address, len, 0, 0, 0]), error(9));
    }
    assert_eq!(f.ret(288, [file, 0, 0, 1, 0, 0]), error(22));
    for (family, kind, expected) in [
        (1, 0x11, 22),
        (99, 0x11, 22),
        (99, 1, 97),
        (99, 12, 97),
        (46, 12, 97),
        (45, 12, 22),
        (3, 12, 22),
        (3, 1, 97),
        (1, 11, 22),
        (2, 15, 22),
        (16, 11, 22),
        (u64::MAX, 1, 97),
    ] {
        for number in [41, 53] {
            let got = f.ret(number, [family, kind, 0, at, 0, 0]);
            assert_eq!(got, error(expected), "{number}: {family} {kind:#x}");
        }
    }
    let dirty = f.ret(41, [1 << 32 | 2, 2, 0, 0, 0, 0]);
    assert!(dirty < 1000, "{dirty:#x}");
    // A length below 0 comes before the level of an option.
    let unix = f.ret(41, [1, 1, 0, 0, 0, 0]);
    for (len, expected) in [(u64::MAX, 22), (4, 95)] {
        let got = f.ret(54, [unix, 99, 1, at, len, 0]);
        assert_eq!(got, error(expected), "{len:#x}");
    }
    let netlink = f.ret(41, [16, 2, 0, 0, 0, 0]);
    for (level, len, expected) in [(99, u64::MAX, 22), (1, 3, 22), (1, 4, 92), (99, 3, 92)] {
        let got = f.ret(54, [netlink, level, 999, at, len, 0]);
        assert_eq!(got, error(expected), "{level} {len:#x}");
    }
    // IPv4 looks at a datagram's length before it wants an address.
    for (family, expected) in [(2, 90), (10, 89)] {
        let socket = f.ret(41, [family, 2, 0, 0, 0, 0]);
        for (len, expected) in [(65_535, 89), (65_536, expected)] {
            let got = f.ret(44, [socket, DATA, len, 0, 0, 0]);
            assert_eq!(got, error(expected), "{family} {len}");
        }
    }
}
#[test]
fn inet_sockets_need_a_network() {
    let mut f = Fixture::new();
    assert_eq!(f.ret(41, [2, 1, 0, 0, 0, 0]), Errno(97).to_syscall_return());
    let mut f = network_fixture(&["127.0.0.1:80"]);
    // AF_UNIX makes streams, packet and datagram sockets without one.
    assert!((f.ret(41, [1, 1, 0, 0, 0, 0]) as i64) >= 0);
    assert!((f.ret(41, [1, 2, 0, 0, 0, 0]) as i64) >= 0);
    assert_eq!(
        f.ret(41, [2, 1 | 0x100000, 0, 0, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    assert_eq!(
        f.ret(41, [2, 1, 17, 0, 0, 0]),
        Errno(93).to_syscall_return()
    );
    assert_eq!(f.ret(41, [2, 5, 0, 0, 0, 0]), Errno(94).to_syscall_return());
    assert_eq!(f.ret(41, [2, 3, 1, 0, 0, 0]), Errno(1).to_syscall_return());
    assert_eq!(
        f.ret(41, [10, 2, 58, 0, 0, 0]),
        Errno(13).to_syscall_return()
    );
}
#[test]
fn a_nonblocking_connect_through_the_host_is_in_progress_however_soon_it_opens() {
    let mut f = network_fixture(&["127.0.0.1:80"]);
    f.host.open_at_once.store(true, Ordering::SeqCst);
    let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 80);
    // In progress, as Linux takes the handshake's answer after connect
    // returns; the next connect finds it open, and the one after connected.
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    // poll sees it writable at once, though it opened before the socket
    // set the stream's waker.
    let mut pollfd = (fd as i32).to_le_bytes().to_vec();
    pollfd.extend(4u16.to_le_bytes());
    pollfd.extend(0u16.to_le_bytes());
    f.mem.write(GuestAddr(DATA + 0x300), &pollfd).unwrap();
    assert_eq!(f.ret(7, [DATA + 0x300, 1, 0, 0, 0, 0]), 1);
    let mut revents = [0; 2];
    f.mem.read(GuestAddr(DATA + 0x306), &mut revents).unwrap();
    assert_eq!(u16::from_le_bytes(revents), 4);
    assert_eq!(f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(106).to_syscall_return()
    );
    // A blocking connect returns once it is open.
    let blocking = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(42, [blocking, DATA + 0x100, 16, 0, 0, 0]), 0);
}
#[test]
fn a_tcp_socket_connects_through_the_host() {
    let mut f = network_fixture(&["127.0.0.1:80"]);
    let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    assert!((fd as i64) >= 0);
    // A socket never connected.
    assert_eq!(
        f.ret(45, [fd, DATA, 8, 0, 0, 0]),
        Errno(107).to_syscall_return()
    );
    assert_eq!(
        f.ret(44, [fd, DATA, 1, 0x4000, 0, 0]),
        Errno::EPIPE.to_syscall_return()
    );
    // An address the policy does not name; on the loopback, a port no guest
    // socket listens on is refused instead (see `loopback_*`).
    inet_address(&f, DATA + 0x100, [192, 0, 2, 1], 81);
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(101).to_syscall_return()
    );
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 80);
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(114).to_syscall_return()
    );
    assert_eq!(int_option(&mut f, fd, 1, 4), (0, 0));
    assert_eq!(
        f.ret(44, [fd, DATA, 1, 0, 0, 0]),
        Errno::EAGAIN.to_syscall_return()
    );
    let stream = f.host.streams.lock().unwrap()[0].clone();
    assert_eq!(stream.peer(), "127.0.0.1:80".parse().unwrap());
    stream.connected(Some("127.0.0.1:40000".parse().unwrap()));
    assert_eq!(f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(106).to_syscall_return()
    );
    // Addresses.
    f.mem
        .write(GuestAddr(DATA + 0x80), &16u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(51, [fd, DATA + 0x84, DATA + 0x80, 0, 0, 0]), 0);
    let mut name = [0; 16];
    f.mem.read(GuestAddr(DATA + 0x84), &mut name).unwrap();
    assert_eq!(&name[..8], &[2, 0, 0x9c, 0x40, 127, 0, 0, 1]);
    assert_eq!(f.ret(52, [fd, DATA + 0x84, DATA + 0x80, 0, 0, 0]), 0);
    f.mem.read(GuestAddr(DATA + 0x84), &mut name).unwrap();
    assert_eq!(&name[..4], &[2, 0, 0, 80]);
    // Bytes both ways.
    f.mem.write(GuestAddr(DATA), b"hello").unwrap();
    assert_eq!(f.ret(1, [fd, DATA, 5, 0, 0, 0]), 5);
    assert_eq!(stream.take(10), b"hello");
    stream.receive(b"world");
    assert_eq!(
        crate::sockets::queued(&f.kernel.files.descriptor(fd).unwrap().file, false),
        Some(Ok(5))
    );
    assert_eq!(f.ret(45, [fd, DATA, 3, 2, 0, 0]), 3);
    assert_eq!(f.ret(0, [fd, DATA, 16, 0, 0, 0]), 5);
    let mut got = [0; 5];
    f.mem.read(GuestAddr(DATA), &mut got).unwrap();
    assert_eq!(&got, b"world");
    assert_eq!(
        f.ret(0, [fd, DATA, 16, 0, 0, 0]),
        Errno::EAGAIN.to_syscall_return()
    );
    // TCP_NODELAY and the keepalive range.
    f.mem
        .write(GuestAddr(DATA + 0x300), &1i32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [fd, 6, 1, DATA + 0x300, 4, 0]), 0);
    assert_eq!(int_option(&mut f, fd, 6, 1), (0, 1));
    f.mem
        .write(GuestAddr(DATA + 0x300), &0i32.to_le_bytes())
        .unwrap();
    assert_eq!(
        f.ret(54, [fd, 6, 4, DATA + 0x300, 4, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    assert_eq!(int_option(&mut f, fd, 6, 4), (0, 7200));
    assert_eq!(int_option(&mut f, fd, 1, 3), (0, 1));
    assert_eq!(
        int_option(&mut f, fd, 1, 9999).0,
        Errno(92).to_syscall_return()
    );
    // The end of input, then shutdown.
    stream.end();
    assert_eq!(f.ret(0, [fd, DATA, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(48, [fd, 1, 0, 0, 0, 0]), 0);
    assert_eq!(stream.finished(), (true, false));
    assert_eq!(
        f.ret(44, [fd, DATA, 1, 0x4000, 0, 0]),
        Errno::EPIPE.to_syscall_return()
    );
    assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
    assert_eq!(stream.finished(), (true, true));
}
/// The 16 bytes of `getsockname` (51) or `getpeername` (52) of `fd`.
fn name_of(f: &mut Fixture, call: u64, fd: u64) -> [u8; 16] {
    f.mem
        .write(GuestAddr(DATA + 0x80), &16u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(call, [fd, DATA + 0x84, DATA + 0x80, 0, 0, 0]), 0);
    let mut name = [0; 16];
    f.mem.read(GuestAddr(DATA + 0x84), &mut name).unwrap();
    name
}
/// A TCP socket listening on 127.0.0.1 with `backlog`, and its port.
const SECOND: u64 = 1_000_000_000;
fn loopback_listener(f: &mut Fixture, backlog: u64) -> (u64, u16) {
    let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [fd, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [fd, backlog, 0, 0, 0, 0]), 0);
    let name = name_of(f, 51, fd);
    (fd, u16::from_be_bytes([name[2], name[3]]))
}
/// A TCP socket connected to `port` on 127.0.0.1, blocking.
fn loopback_client(f: &mut Fixture, port: u16) -> u64 {
    let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]), 0);
    fd
}
fn readable(f: &mut Fixture, fd: u64) -> u32 {
    paludarium_host::FileHandle::readiness(&*f.kernel.files.descriptor(fd).unwrap().file)
        .unwrap()
        .0
}
/// A TCP socket gives `POLLWRNORM` with `POLLOUT`, a UDP one `POLLWRBAND`
/// too, and both `POLLRDNORM` with `POLLIN` (`poll-normal-bits.c`).
#[test]
fn inet_sockets_give_the_normal_bits_of_a_poll() {
    let mut f = network_fixture(&[]);
    let tcp = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(readable(&mut f, tcp), 0x114);
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(readable(&mut f, udp), 0x304);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, udp);
    let port = u16::from_be_bytes([name[2], name[3]]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(44, [udp, DATA, 1, 0, DATA + 0x100, 16]), 1);
    assert_eq!(readable(&mut f, udp), 0x345);
}
/// `getsockopt(TCP_INFO)` of `fd` with room for `room` bytes: the length
/// it gave and the bytes.
fn tcp_info(f: &mut Fixture, fd: u64, room: u32) -> (u64, Vec<u8>) {
    f.mem
        .write(GuestAddr(DATA + 0x300), &room.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(55, [fd, 6, 11, DATA + 0x400, DATA + 0x300, 0]), 0);
    let len = u64::from(read_u32(f, DATA + 0x300));
    let mut raw = vec![0; len as usize];
    f.mem.read(GuestAddr(DATA + 0x400), &mut raw).unwrap();
    (len, raw)
}
#[test]
fn tcp_info_tells_listeners_and_connections() {
    let mut f = network_fixture(&[]);
    let unconnected = f.ret(41, [2, 1, 0, 0, 0, 0]);
    let (len, raw) = tcp_info(&mut f, unconnected, 512);
    assert_eq!((len, raw[0], raw[7]), (280, 7, 1));
    let (listener, port) = loopback_listener(&mut f, 4);
    let client = loopback_client(&mut f, port);
    let (_, raw) = tcp_info(&mut f, listener, 512);
    let word = |raw: &[u8], at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
    let long = |raw: &[u8], at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
    // A listener: its state, the connection waiting and its backlog.
    assert_eq!((raw[0], word(&raw, 24), word(&raw, 28)), (10, 1, 4));
    let server = f.ret(288, [listener, 0, 0, 0, 0, 0]);
    assert!((server as i64) >= 0);
    // 100 bytes one way, read; then the client shuts down.
    f.mem.write(GuestAddr(DATA + 0x1000), &[7; 100]).unwrap();
    assert_eq!(f.ret(1, [client, DATA + 0x1000, 100, 0, 0, 0]), 100);
    let (_, raw) = tcp_info(&mut f, server, 512);
    assert_eq!(&raw[..8], &[1, 0, 0, 0, 0, 7, 0xaa, 1]);
    assert_eq!((long(&raw, 120), long(&raw, 128)), (0, 100));
    assert_eq!(f.ret(0, [server, DATA + 0x2000, 100, 0, 0, 0]), 100);
    let (_, raw) = tcp_info(&mut f, client, 512);
    assert_eq!((long(&raw, 120), long(&raw, 200)), (101, 100));
    assert_eq!((word(&raw, 156), word(&raw, 192)), (1, 2));
    assert_eq!(f.ret(48, [client, 1, 0, 0, 0, 0]), 0);
    let (_, raw) = tcp_info(&mut f, server, 512);
    assert_eq!((raw[0], long(&raw, 128), word(&raw, 152)), (8, 101, 1));
    // Its end is acknowledged 40 ms later, as Linux's `TCP_CLOSE_WAIT` side
    // delays it.
    let (_, raw) = tcp_info(&mut f, client, 512);
    assert_eq!((raw[0], word(&raw, 24)), (4, 1));
    f.host.now.fetch_add(40_000_000, Ordering::SeqCst);
    let (_, raw) = tcp_info(&mut f, client, 512);
    assert_eq!((raw[0], word(&raw, 24)), (5, 0));
    // The window scale its handshake offered stays, whatever buffer comes
    // after.
    f.mem
        .write(GuestAddr(DATA + 0x500), &4608u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [client, 1, 8, DATA + 0x500, 4, 0]), 0);
    assert_eq!(tcp_info(&mut f, client, 512).1[6], 0xaa);
    // A shorter room takes that much; UDP has no TCP options.
    let (len, raw) = tcp_info(&mut f, client, 8);
    assert_eq!((len, raw[0]), (8, 5));
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x300), &4u32.to_le_bytes())
        .unwrap();
    assert_eq!(
        f.ret(55, [udp, 6, 11, DATA + 0x400, DATA + 0x300, 0]) as i64,
        -95
    );
}
#[test]
fn data_tcp_holds_back_comes_at_its_time_whoever_looks() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 4);
    let pair = |f: &mut Fixture| {
        let client = loopback_client(f, port);
        let server = f.ret(288, [listener, 0, 0, 0x800, 0, 0]);
        assert!((server as i64) >= 0);
        (client, server)
    };
    let word = |raw: &[u8], at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
    let queued = |f: &mut Fixture, fd: u64, out: bool| {
        crate::sockets::queued(&f.kernel.files.descriptor(fd).unwrap().file, out)
    };
    f.host.now.store(1_000_000_000, Ordering::SeqCst);
    let start = f.host.now.load(Ordering::SeqCst);
    let (client, server) = pair(&mut f);
    // Sixteen bytes acknowledged at once, one whose acknowledgement waits,
    // and three held for it.
    for _ in 0..20 {
        assert_eq!(f.ret(1, [client, DATA, 1, 0, 0, 0]), 1);
    }
    assert_eq!(queued(&mut f, server, false), Some(Ok(17)));
    assert_eq!(queued(&mut f, client, true), Some(Ok(4)));
    // Every wait and sleep ends by then.
    let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
    assert_eq!(deadlines.next(), Some(start + 40_000_000));
    let now = start + 39_000_000;
    f.kernel.group.expire_timer(&mut f.thread.state, now);
    assert_eq!(
        crate::signals::next_deadline(&f.thread.state),
        Some(start + 40_000_000)
    );
    // Time passes with no call on the connection; a read then finds all of
    // it, come when it was due.
    f.host.now.store(start + 150_000_000, Ordering::SeqCst);
    let (_, raw) = tcp_info(&mut f, server, 512);
    assert_eq!(word(&raw, 52), 110);
    assert_eq!(deadlines.next(), None);
    assert_eq!(queued(&mut f, client, true), Some(Ok(0)));
    assert_eq!(f.ret(0, [server, DATA + 8, 64, 0, 0, 0]), 20);
    // A poll finds it too, and the thread's own checkpoint brings it.
    for by_poll in [true, false] {
        let (client, server) = pair(&mut f);
        for _ in 0..17 {
            assert_eq!(f.ret(1, [client, DATA, 1, 0, 0, 0]), 1);
        }
        assert_eq!(f.ret(0, [server, DATA + 8, 64, 0, 0, 0]), 17);
        // `MSG_MORE`, for 201 ms.
        assert_eq!(f.ret(44, [client, DATA, 5, 0x8000, 0, 0]), 5);
        assert_eq!(readable(&mut f, server) & 1, 0);
        let later = f.host.now.load(Ordering::SeqCst) + 201_000_000;
        assert_eq!(deadlines.next(), Some(later));
        f.host.now.store(later, Ordering::SeqCst);
        if !by_poll {
            let before = f.kernel.files.readiness.token.value();
            f.kernel.group.expire_timer(&mut f.thread.state, later);
            assert_ne!(f.kernel.files.readiness.token.value(), before);
            assert_eq!(f.thread.state.due, None);
        }
        assert_eq!(readable(&mut f, server) & 1, 1);
        assert_eq!(f.ret(0, [server, DATA + 8, 64, 0, 0, 0]), 5);
    }
    // A connection that goes takes its time along.
    let (client, server) = pair(&mut f);
    assert_eq!(f.ret(44, [client, DATA, 5, 0x8000, 0, 0]), 5);
    assert!(deadlines.next().is_some());
    assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    assert_eq!(deadlines.next(), None);
}
#[test]
fn loopback_servers_listen_and_accept() {
    // No policy entry: the guest's own loopback needs none.
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 8);
    assert!(port >= 32768);
    assert_eq!(int_option(&mut f, listener, 1, 30), (0, 1));
    assert_eq!(readable(&mut f, listener), 0);
    // Nothing waits: a nonblocking listener's accept is EAGAIN (accept4's
    // SOCK_NONBLOCK is the new socket's).
    assert_eq!(f.ret(72, [listener, 4, 0x800, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(288, [listener, 0, 0, 0x800, 0, 0]),
        Errno::EAGAIN.to_syscall_return()
    );
    let client = loopback_client(&mut f, port);
    assert_eq!(readable(&mut f, listener), 0x41);
    f.mem
        .write(GuestAddr(DATA + 0x40), &16u32.to_le_bytes())
        .unwrap();
    let server = f.ret(288, [listener, DATA + 0x44, DATA + 0x40, 0x80000, 0, 0]);
    assert!((server as i64) >= 0, "{}", server as i64);
    let mut peer = [0; 16];
    f.mem.read(GuestAddr(DATA + 0x44), &mut peer).unwrap();
    assert_eq!(peer, name_of(&mut f, 51, client));
    assert_eq!(name_of(&mut f, 52, server), peer);
    assert_eq!(name_of(&mut f, 51, server), name_of(&mut f, 52, client));
    assert_eq!(
        &name_of(&mut f, 51, server)[..8],
        &[2, 0, (port >> 8) as u8, port as u8, 127, 0, 0, 1]
    );
    assert_eq!(int_option(&mut f, server, 1, 30), (0, 0));
    assert_eq!(readable(&mut f, listener), 0);
    // Bytes both ways, and the end.
    f.mem.write(GuestAddr(DATA), b"ping").unwrap();
    assert_eq!(f.ret(1, [client, DATA, 4, 0, 0, 0]), 4);
    assert_eq!(f.ret(0, [server, DATA + 8, 16, 0, 0, 0]), 4);
    let mut got = [0; 4];
    f.mem.read(GuestAddr(DATA + 8), &mut got).unwrap();
    assert_eq!(&got, b"ping");
    assert_eq!(f.ret(1, [server, DATA, 2, 0, 0, 0]), 2);
    assert_eq!(f.ret(0, [client, DATA + 8, 16, 0, 0, 0]), 2);
    assert_eq!(f.ret(48, [client, 1, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(0, [server, DATA + 8, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(0, [client, DATA + 8, 16, 0, 0, 0]), 0);
    // Listener calls that do not apply.
    assert_eq!(
        f.ret(42, [listener, DATA + 0x100, 16, 0, 0, 0]),
        Errno(106).to_syscall_return()
    );
    assert_eq!(
        crate::sockets::queued(&f.kernel.files.descriptor(listener).unwrap().file, false),
        Some(Err(Errno::EINVAL))
    );
    assert_eq!(
        f.ret(288, [listener, 0, 0, 1, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    // SHUT_RD stops it: accept is EINVAL, a connection refused.
    assert_eq!(f.ret(48, [listener, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(43, [listener, 0, 0, 0, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    let late = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(
        f.ret(42, [late, DATA + 0x100, 16, 0, 0, 0]),
        Errno(111).to_syscall_return()
    );
}
#[test]
fn loopback_binds_check_as_linux() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 1);
    let tcp = |f: &mut Fixture| f.ret(41, [2, 1, 0, 0, 0, 0]);
    let bind = |f: &mut Fixture, fd: u64, ip: [u8; 4], port: u16| {
        inet_address(f, DATA + 0x100, ip, port);
        f.ret(49, [fd, DATA + 0x100, 16, 0, 0, 0])
    };
    // Bound already, not the guest's address, in use, too short.
    assert_eq!(
        bind(&mut f, listener, [127, 0, 0, 1], 0),
        Errno::EINVAL.to_syscall_return()
    );
    let other = tcp(&mut f);
    assert_eq!(
        bind(&mut f, other, [192, 0, 2, 1], 0),
        Errno(99).to_syscall_return()
    );
    assert_eq!(
        bind(&mut f, other, [127, 0, 0, 1], port),
        Errno(98).to_syscall_return()
    );
    assert_eq!(
        bind(&mut f, other, [0, 0, 0, 0], port),
        Errno(98).to_syscall_return()
    );
    assert_eq!(
        f.ret(49, [other, DATA + 0x100, 8, 0, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    // SO_REUSEADDR does not share a listener's port...
    f.mem
        .write(GuestAddr(DATA + 0x300), &1i32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [other, 1, 2, DATA + 0x300, 4, 0]), 0);
    assert_eq!(
        bind(&mut f, other, [127, 0, 0, 1], port),
        Errno(98).to_syscall_return()
    );
    // ...but one of two sockets that do not listen.
    let a = tcp(&mut f);
    assert_eq!(f.ret(54, [a, 1, 2, DATA + 0x300, 4, 0]), 0);
    assert_eq!(bind(&mut f, a, [127, 0, 0, 2], 4000), 0);
    assert_eq!(bind(&mut f, other, [127, 0, 0, 2], 4000), 0);
    assert_eq!(f.ret(50, [a, 1, 0, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(50, [other, 1, 0, 0, 0, 0]),
        Errno(98).to_syscall_return()
    );
    // Another address on the same port is free; a closed socket's port too.
    let b = tcp(&mut f);
    assert_eq!(bind(&mut f, b, [127, 0, 0, 3], 4000), 0);
    assert_eq!(f.ret(3, [b, 0, 0, 0, 0, 0]), 0);
    let c = tcp(&mut f);
    assert_eq!(bind(&mut f, c, [127, 0, 0, 3], 4000), 0);
    // UDP has ports of its own (TCP's 4000 is free to it), and does not
    // listen or accept.
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(bind(&mut f, udp, [127, 0, 0, 3], 4000), 0);
    assert_eq!(
        f.ret(50, [udp, 1, 0, 0, 0, 0]),
        Errno(95).to_syscall_return()
    );
    assert_eq!(
        f.ret(43, [udp, 0, 0, 0, 0, 0]),
        Errno(95).to_syscall_return()
    );
    // A socket never listening does not accept.
    assert_eq!(
        f.ret(43, [c, 0, 0, 0, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    // listen binds an unbound socket to every address.
    let d = tcp(&mut f);
    assert_eq!(f.ret(50, [d, 1, 0, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, d);
    assert_eq!(&name[4..8], &[0, 0, 0, 0]);
    assert!(u16::from_be_bytes([name[2], name[3]]) >= 32768);
}
#[test]
fn loopback_connections_in_progress_and_refused() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 0);
    // A nonblocking connect is in progress even when taken at once.
    let quick = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(
        f.ret(42, [quick, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    assert_eq!(readable(&mut f, quick) & 4, 4);
    assert_eq!(int_option(&mut f, quick, 1, 4), (0, 0));
    assert_eq!(f.ret(42, [quick, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(42, [quick, DATA + 0x100, 16, 0, 0, 0]),
        Errno(106).to_syscall_return()
    );
    // The queue (backlog 0) is full: the handshake is dropped, and the
    // client tries again 1 second later, once accept has made room.
    let waiting = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    assert_eq!(
        f.ret(42, [waiting, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    assert_eq!(readable(&mut f, waiting), 0);
    assert_eq!(
        f.ret(42, [waiting, DATA + 0x100, 16, 0, 0, 0]),
        Errno(114).to_syscall_return()
    );
    let first = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    assert!((first as i64) >= 0);
    assert_eq!(readable(&mut f, waiting), 0);
    f.host.now.store(SECOND - 1, Ordering::SeqCst);
    assert_eq!(readable(&mut f, waiting), 0);
    f.host.now.store(SECOND, Ordering::SeqCst);
    assert_eq!(f.ret(42, [waiting, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(readable(&mut f, listener), 0x41);
    // A port no guest socket listens on: a reset.
    let nobody = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 9);
    assert_eq!(
        f.ret(42, [nobody, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    assert_eq!(readable(&mut f, nobody) & 8, 8);
    assert_eq!(int_option(&mut f, nobody, 1, 4), (0, 111));
    let blocking = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(
        f.ret(42, [blocking, DATA + 0x100, 16, 0, 0, 0]),
        Errno(111).to_syscall_return()
    );
}
#[test]
fn a_dropped_handshake_is_tried_again_until_it_times_out() {
    let mut f = network_fixture(&[]);
    let at = |f: &mut Fixture, seconds: u64| f.host.now.store(seconds * SECOND, Ordering::SeqCst);
    let nonblocking = |f: &mut Fixture, port: u16| {
        let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
        inet_address(f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(
            f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
            Errno(115).to_syscall_return()
        );
        fd
    };
    // Backlog 0 holds one: the next is dropped and tried again at 1, 2, 3,
    // 4, 5, 7, 11… seconds; room made at 5.5 seconds takes it at 7.
    let (listener, port) = loopback_listener(&mut f, 0);
    let _held = loopback_client(&mut f, port);
    let late = nonblocking(&mut f, port);
    at(&mut f, 5);
    assert_eq!(readable(&mut f, late), 0);
    f.host.now.store(5 * SECOND + SECOND / 2, Ordering::SeqCst);
    let taken = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    assert!((taken as i64) >= 0);
    assert_eq!(readable(&mut f, late) & 4, 0);
    at(&mut f, 7);
    assert_eq!(readable(&mut f, late) & 4, 4);
    assert_eq!(int_option(&mut f, late, 1, 4), (0, 0));
    // One whose client closes is forgotten at the next look, not kept to
    // its next try.
    let syns = |f: &Fixture| f.kernel.files.network.as_ref().unwrap().syns();
    let closed = nonblocking(&mut f, port);
    assert_eq!(syns(&f), 1);
    assert_eq!(f.ret(3, [closed, 0, 0, 0, 0, 0]), 0);
    assert_eq!(readable(&mut f, listener), 0x41);
    assert_eq!(syns(&f), 0);
    // The tries run at their times though no one looks at a socket.
    let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
    let alone = nonblocking(&mut f, port);
    assert_eq!(deadlines.next(), Some(8 * SECOND));
    deadlines.run(|| Some(8 * SECOND - 1));
    assert_eq!(deadlines.next(), Some(8 * SECOND));
    at(&mut f, 8);
    deadlines.run(|| Some(8 * SECOND));
    assert_eq!((syns(&f), deadlines.next()), (1, Some(9 * SECOND)));
    assert_eq!(f.ret(3, [alone, 0, 0, 0, 0, 0]), 0);
    assert_eq!(syns(&f), 0);
    // A late run makes every try due by then.
    at(&mut f, 7);
    let late = nonblocking(&mut f, port);
    at(&mut f, 9);
    deadlines.run(|| Some(9 * SECOND));
    assert_eq!((syns(&f), deadlines.next()), (1, Some(10 * SECOND)));
    assert_eq!(f.ret(3, [late, 0, 0, 0, 0, 0]), 0);
    at(&mut f, 7);
    // Never given room, it gives up at 131 seconds with ETIMEDOUT.
    let given_up = nonblocking(&mut f, port);
    at(&mut f, 7 + 130);
    assert_eq!(readable(&mut f, given_up) & 8, 0);
    at(&mut f, 7 + 131);
    assert_eq!(readable(&mut f, given_up) & 8, 8);
    assert_eq!(int_option(&mut f, given_up, 1, 4), (0, 110));
    // Its listener gone, the next try is refused; another listening on the
    // port by then takes it instead.
    let refused = nonblocking(&mut f, port);
    let moved = {
        let (other, other_port) = loopback_listener(&mut f, 0);
        let _filler = loopback_client(&mut f, other_port);
        (other, other_port, nonblocking(&mut f, other_port))
    };
    assert_eq!(f.ret(3, [listener, 0, 0, 0, 0, 0]), 0);
    assert_eq!(readable(&mut f, refused) & 8, 0);
    at(&mut f, 7 + 132);
    assert_eq!(readable(&mut f, refused) & 8, 8);
    assert_eq!(int_option(&mut f, refused, 1, 4), (0, 111));
    let (other, other_port, waiting) = moved;
    assert_eq!(f.ret(3, [other, 0, 0, 0, 0, 0]), 0);
    // Another socket listens on that port before the next try.
    let again = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], other_port);
    assert_eq!(f.ret(49, [again, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [again, 4, 0, 0, 0, 0]), 0);
    at(&mut f, 7 + 133);
    assert_eq!(readable(&mut f, waiting) & 4, 4);
    assert_eq!(int_option(&mut f, waiting, 1, 4), (0, 0));
}
#[test]
fn loopback_closes_reset_what_is_left() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 8);
    // Closed with unread input: the peer reads what it had, then the reset.
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    f.mem.write(GuestAddr(DATA), b"abc").unwrap();
    assert_eq!(f.ret(1, [server, DATA, 3, 0, 0, 0]), 3);
    assert_eq!(f.ret(1, [client, DATA, 3, 0, 0, 0]), 3);
    assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(0, [client, DATA + 8, 16, 0, 0, 0]), 3);
    assert_eq!(
        f.ret(0, [client, DATA + 8, 16, 0, 0, 0]),
        Errno(104).to_syscall_return()
    );
    assert_eq!(f.ret(0, [client, DATA + 8, 16, 0, 0, 0]), 0);
    // Closed cleanly: the peer's end, then a write answered with a reset.
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(0, [client, DATA + 8, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(44, [client, DATA, 3, 0x4000, 0, 0]), 3);
    assert_eq!(
        f.ret(44, [client, DATA, 3, 0x4000, 0, 0]),
        Errno::EPIPE.to_syscall_return()
    );
    // A listener that closes resets what it had not handed out.
    let _kept_client = loopback_client(&mut f, port);
    let kept = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    let queued = loopback_client(&mut f, port);
    assert_eq!(f.ret(3, [listener, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(0, [queued, DATA + 8, 16, 0, 0, 0]),
        Errno(104).to_syscall_return()
    );
    // The port is held while a connection it accepted lives.
    let again = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(
        f.ret(49, [again, DATA + 0x100, 16, 0, 0, 0]),
        Errno(98).to_syscall_return()
    );
    // Closed first, that connection keeps it in `TIME_WAIT` for 60 seconds.
    assert_eq!(f.ret(3, [kept, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(49, [again, DATA + 0x100, 16, 0, 0, 0]),
        Errno(98).to_syscall_return()
    );
    f.host
        .now
        .store(crate::loopback::TIME_WAIT, Ordering::SeqCst);
    assert_eq!(f.ret(49, [again, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
}
/// The file at `path`, which ends in a zero, as the guest reads it.
fn read_file(f: &mut Fixture, path: &[u8]) -> String {
    f.mem.write(GuestAddr(DATA), path).unwrap();
    let fd = f.ret(257, [-100i64 as u64, DATA, 0, 0, 0, 0]);
    let len = f.ret(0, [fd, DATA + 0x1000, 0x1000, 0, 0, 0]);
    assert!(fd < 1024 && len < 0x1000, "{fd:#x} {len:#x}");
    assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
    let mut raw = vec![0; len as usize];
    f.mem.read(GuestAddr(DATA + 0x1000), &mut raw).unwrap();
    String::from_utf8(raw).unwrap()
}
/// What `/proc/net/snmp` counts of TCP after `MaxConn`, with the checksum
/// errors.
fn tcp_counts(f: &mut Fixture) -> Vec<u64> {
    let text = read_file(f, b"/proc/net/snmp\0");
    let line = text.lines().rfind(|line| line.starts_with("Tcp:")).unwrap();
    let line = line.strip_prefix("Tcp: 1 200 120000 -1 ").unwrap();
    line.split(' ')
        .map(|count| count.parse().unwrap())
        .collect()
}
/// The count of `TcpExt:`'s `item` in `/proc/net/netstat`.
fn tcp_ext(f: &mut Fixture, item: &str) -> u64 {
    let text = read_file(f, b"/proc/net/netstat\0");
    let mut lines = text.lines().filter(|line| line.starts_with("TcpExt:"));
    let (names, counts) = (lines.next().unwrap(), lines.next().unwrap());
    let at = names.split(' ').position(|name| name == item).unwrap();
    counts.split(' ').nth(at).unwrap().parse().unwrap()
}
/// Closes `fd` with a linger time of zero.
fn abort(f: &mut Fixture, fd: u64) {
    f.mem
        .write(GuestAddr(DATA + 0x200), &[1, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    assert_eq!(f.ret(54, [fd, 1, 13, DATA + 0x200, 8, 0]), 0);
    assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
}
#[test]
fn a_connection_that_is_over_is_not_reset() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 8);
    // What has gone out on `lo`, and what TCP counts.
    let counted = |f: &mut Fixture| (read_file(f, b"/proc/net/dev\0"), tcp_counts(f));
    let join = |f: &mut Fixture| {
        let client = loopback_client(f, port);
        let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
        assert!(server < 1024, "{server:#x}");
        (client, server)
    };
    // Ended both ways, whichever side closes first.
    for first in [0, 1] {
        let (client, server) = join(&mut f);
        for fd in [client, server] {
            assert_eq!(f.ret(48, [fd, 1, 0, 0, 0, 0]), 0);
        }
        let before = counted(&mut f);
        let ends = [client, server];
        abort(&mut f, ends[first]);
        assert_eq!(counted(&mut f), before);
        // The other has its peer's end, and no error.
        assert_eq!(f.ret(0, [ends[1 - first], DATA, 1, 0, 0, 0]), 0);
        assert_eq!(int_option(&mut f, ends[1 - first], 1, 4), (0, 0));
        abort(&mut f, ends[1 - first]);
        assert_eq!(counted(&mut f), before);
    }
    // Reset by its peer.
    let (client, server) = join(&mut f);
    let open = counted(&mut f);
    abort(&mut f, client);
    let reset = counted(&mut f);
    assert_ne!(reset.0, open.0);
    assert_eq!((reset.1[6], reset.1[9]), (open.1[6] + 1, open.1[9] + 1));
    abort(&mut f, server);
    assert_eq!(counted(&mut f), reset);
}
#[test]
fn a_close_with_unread_data_resets_only_what_goes_on() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 8);
    // The server writes what the client has not read as it closes; what
    // that counts of `OutRsts`, and the server's next read.
    let mut close = |over: bool| {
        let client = loopback_client(&mut f, port);
        let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
        assert_eq!(f.ret(1, [server, DATA, 5, 0, 0, 0]), 5);
        if over {
            for fd in [server, client] {
                assert_eq!(f.ret(48, [fd, 1, 0, 0, 0, 0]), 0);
            }
        }
        let before = tcp_counts(&mut f);
        assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
        let after = tcp_counts(&mut f);
        let read = f.ret(0, [server, DATA, 1, 0, 0, 0]);
        assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
        assert_eq!(after[6] - before[6], after[9] - before[9]);
        (after[9] - before[9], read)
    };
    assert_eq!(close(false), (1, Errno(104).to_syscall_return()));
    // Both ends have gone: there is nothing to reset.
    assert_eq!(close(true), (0, 0));
}
/// Attaches the classic filter `code` to `fd`, or detaches it if empty.
fn classic_filter(f: &mut Fixture, fd: u64, code: &[(u16, u8, u8, u32)]) {
    if code.is_empty() {
        assert_eq!(f.ret(54, [fd, 1, 27, DATA, 4, 0]), 0);
        return;
    }
    let mut bytes = Vec::new();
    for (op, yes, no, k) in code {
        bytes.extend(op.to_le_bytes());
        bytes.extend([*yes, *no]);
        bytes.extend(k.to_le_bytes());
    }
    f.mem.write(GuestAddr(DATA + 0x300), &bytes).unwrap();
    let mut program = (code.len() as u64).to_le_bytes().to_vec();
    program.extend((DATA + 0x300).to_le_bytes());
    f.mem.write(GuestAddr(DATA + 0x200), &program).unwrap();
    assert_eq!(f.ret(54, [fd, 1, 26, DATA + 0x200, 16, 0]), 0);
}
/// A listener on the loopback of IPv6 if `v6`, else of IPv4, and what
/// connects a new client to it.
fn version_listener(f: &mut Fixture, v6: bool) -> (u64, impl Fn(&mut Fixture, u8) -> u64 + use<>) {
    let family = if v6 { 10 } else { 2 };
    let len = if v6 { 28 } else { 16 };
    let mut address = vec![0; len as usize];
    address[0] = family as u8;
    if v6 {
        address[23] = 1;
    } else {
        address[4..8].copy_from_slice(&[127, 0, 0, 1]);
    }
    let listener = f.ret(41, [family, 1, 0, 0, 0, 0]);
    f.mem.write(GuestAddr(DATA), &address).unwrap();
    assert_eq!(f.ret(49, [listener, DATA, len, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 8, 0, 0, 0, 0]), 0);
    f.mem
        .write(GuestAddr(DATA + 0x40), &(len as u32).to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(51, [listener, DATA, DATA + 0x40, 0, 0, 0]), 0);
    f.mem.read(GuestAddr(DATA), &mut address).unwrap();
    (listener, move |f: &mut Fixture, ttl: u8| {
        let client = f.ret(41, [family, 1, 0, 0, 0, 0]);
        hops(f, client, v6, ttl);
        f.mem.write(GuestAddr(DATA), &address).unwrap();
        assert_eq!(f.ret(42, [client, DATA, len, 0, 0, 0]), 0);
        client
    })
}
/// Sets an option of `fd` to `value`, at `names`' level and name for its
/// IP version.
fn version_option(f: &mut Fixture, fd: u64, v6: bool, names: [(u64, u64); 2], value: u8) {
    let (level, name) = names[usize::from(v6)];
    f.mem
        .write(GuestAddr(DATA + 0x200), &u32::from(value).to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [fd, level, name, DATA + 0x200, 4, 0]), 0);
}
/// `IP_TTL` or `IPV6_UNICAST_HOPS`.
fn hops(f: &mut Fixture, fd: u64, v6: bool, value: u8) {
    version_option(f, fd, v6, [(0, 2), (41, 16)], value);
}
/// A TCP socket of no `IPV6_UNICAST_HOPS` reads `all`'s `hop_limit` until
/// it connects, and then that of the device its route goes out through,
/// as Linux reads the route it keeps (`do_ipv6_getsockopt`,
/// `ip6_dst_hoplimit`); so does the socket the listener accepts.
#[test]
fn a_connected_tcp_socket_reads_its_route_s_hop_limit() {
    let mut f = network_fixture(&[]);
    let write = |f: &mut Fixture, path: &[u8], text: &[u8]| {
        f.mem.write(GuestAddr(DATA), path).unwrap();
        let fd = f.ret(257, [-100i64 as u64, DATA, 1, 0, 0, 0]);
        assert!(fd < 1024, "{fd:#x}");
        f.mem.write(GuestAddr(DATA + 0x100), text).unwrap();
        let len = text.len() as u64;
        assert_eq!(f.ret(1, [fd, DATA + 0x100, len, 0, 0, 0]), len);
        assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
    };
    write(&mut f, b"/proc/sys/net/ipv6/conf/lo/hop_limit\0", b"33\n");
    write(&mut f, b"/proc/sys/net/ipv6/conf/all/hop_limit\0", b"44\n");
    let (listener, _) = version_listener(&mut f, true);
    let mut address = [0u8; 28];
    address[0] = 10;
    address[23] = 1;
    f.mem
        .write(GuestAddr(DATA + 0x40), &28u32.to_le_bytes())
        .unwrap();
    f.mem.write(GuestAddr(DATA), &address).unwrap();
    assert_eq!(f.ret(51, [listener, DATA, DATA + 0x40, 0, 0, 0]), 0);
    f.mem.read(GuestAddr(DATA), &mut address).unwrap();
    let client = f.ret(41, [10, 1, 0, 0, 0, 0]);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 44));
    f.mem.write(GuestAddr(DATA), &address).unwrap();
    assert_eq!(f.ret(42, [client, DATA, 28, 0, 0, 0]), 0);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 33));
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    assert!(server < 1024, "{server:#x}");
    assert_eq!(int_option(&mut f, server, 41, 16), (0, 33));
    // Its own, once set, and `all`'s again for the listener.
    hops(&mut f, client, true, 7);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 7));
    assert_eq!(int_option(&mut f, listener, 41, 16), (0, 44));
}
/// A connected TCP socket that lets its route go, as a new `IP_TOS`,
/// `IPV6_TCLASS` or `SO_MARK` makes it (`sk_dst_reset`), reads `all`'s
/// `hop_limit` until its next segment looks the route up again; the same
/// value again lets nothing go, but `SO_DONTROUTE` lets it go each time.
#[test]
fn a_tcp_socket_reads_all_s_hop_limit_until_a_segment_looks_its_route_up() {
    let mut f = network_fixture(&[]);
    let call = |f: &mut Fixture, number: u64, given: &[u64]| {
        let mut args = [0; 6];
        args[..given.len()].copy_from_slice(given);
        f.ret(number, args)
    };
    let write = |f: &mut Fixture, path: &[u8], text: &[u8]| {
        f.mem.write(GuestAddr(DATA), path).unwrap();
        let fd = call(f, 257, &[-100i64 as u64, DATA, 1]);
        assert!(fd < 1024, "{fd:#x}");
        f.mem.write(GuestAddr(DATA + 0x100), text).unwrap();
        let len = text.len() as u64;
        assert_eq!(call(f, 1, &[fd, DATA + 0x100, len]), len);
        assert_eq!(call(f, 3, &[fd]), 0);
    };
    write(&mut f, b"/proc/sys/net/ipv6/conf/lo/hop_limit\0", b"33\n");
    write(&mut f, b"/proc/sys/net/ipv6/conf/all/hop_limit\0", b"44\n");
    let (listener, _) = version_listener(&mut f, true);
    let mut address = [0u8; 28];
    address[0] = 10;
    address[23] = 1;
    f.mem
        .write(GuestAddr(DATA + 0x40), &28u32.to_le_bytes())
        .unwrap();
    f.mem.write(GuestAddr(DATA), &address).unwrap();
    assert_eq!(f.ret(51, [listener, DATA, DATA + 0x40, 0, 0, 0]), 0);
    f.mem.read(GuestAddr(DATA), &mut address).unwrap();
    let client = call(&mut f, 41, &[10, 1]);
    f.mem.write(GuestAddr(DATA), &address).unwrap();
    assert_eq!(f.ret(42, [client, DATA, 28, 0, 0, 0]), 0);
    let server = call(&mut f, 43, &[listener]);
    assert!(server < 1024, "{server:#x}");
    let set = |f: &mut Fixture, level: u64, name: u64, value: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &value.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [client, level, name, DATA + 0x200, 4, 0]), 0);
    };
    let send = |f: &mut Fixture| assert_eq!(f.ret(1, [client, DATA + 0x300, 1, 0, 0, 0]), 1);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 33));
    set(&mut f, 0, 1, 0x10);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 44));
    send(&mut f);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 33));
    // The same type of service again keeps the route.
    set(&mut f, 0, 1, 0x10);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 33));
    set(&mut f, 41, 67, 0x20);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 44));
    send(&mut f);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 33));
    set(&mut f, 1, 36, 5);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 44));
    send(&mut f);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 33));
    set(&mut f, 1, 36, 5);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 33));
    set(&mut f, 1, 5, 1);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 44));
    send(&mut f);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 33));
    set(&mut f, 1, 5, 1);
    assert_eq!(int_option(&mut f, client, 41, 16), (0, 44));
    // The accepted socket kept its own throughout.
    assert_eq!(int_option(&mut f, server, 41, 16), (0, 33));
}
/// `SO_MARK` of an internet socket: 0 at first, any value read back, one
/// an accepted connection takes from its listener; without `CAP_NET_RAW`
/// or `CAP_NET_ADMIN`, `EPERM`, after a short value's `EINVAL`.
#[test]
fn an_internet_socket_s_mark_needs_its_capabilities() {
    let mut f = network_fixture(&[]);
    let call = |f: &mut Fixture, number: u64, given: &[u64]| {
        let mut args = [0; 6];
        args[..given.len()].copy_from_slice(given);
        f.ret(number, args)
    };
    let set = |f: &mut Fixture, fd: u64, value: i32, len: u64| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &value.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, 1, 36, DATA + 0x200, len, 0])
    };
    let fail = |e: Errno| e.to_syscall_return();
    let (listener, port) = loopback_listener(&mut f, 4);
    assert_eq!(int_option(&mut f, listener, 1, 36), (0, 0));
    assert_eq!(set(&mut f, listener, -3, 4), 0);
    assert_eq!(int_option(&mut f, listener, 1, 36), (0, -3));
    let client = loopback_client(&mut f, port);
    let server = call(&mut f, 43, &[listener]);
    assert!(server < 1024, "{server:#x}");
    assert_eq!(int_option(&mut f, server, 1, 36), (0, -3));
    assert_eq!(int_option(&mut f, client, 1, 36), (0, 0));
    // Without the capabilities (`setuid` clears them).
    assert_eq!(call(&mut f, 105, &[1000]), 0);
    assert_eq!(set(&mut f, client, 1, 2), fail(Errno::EINVAL));
    assert_eq!(set(&mut f, client, 1, 4), fail(Errno::EPERM));
    assert_eq!(int_option(&mut f, client, 1, 36), (0, 0));
}
/// A datagram's `SO_MARK` control message: a `u32` goes, another length is
/// `EINVAL`; without `CAP_NET_RAW` or `CAP_NET_ADMIN` either is `EPERM`,
/// before its length is checked (`__sock_cmsg_send`).
#[test]
fn a_datagram_s_mark_message_needs_its_capabilities() {
    let mut f = network_fixture(&[]);
    let call = |f: &mut Fixture, number: u64, given: &[u64]| {
        let mut args = [0; 6];
        args[..given.len()].copy_from_slice(given);
        f.ret(number, args)
    };
    let fail = |e: Errno| e.to_syscall_return();
    let udp = call(&mut f, 41, &[2, 2]);
    let mut to = [0u8; 16];
    to[0] = 2;
    to[2..4].copy_from_slice(&9u16.to_be_bytes());
    to[4..8].copy_from_slice(&[127, 0, 0, 1]);
    f.mem.write(GuestAddr(DATA + 0x300), &to).unwrap();
    let send = |f: &mut Fixture, data_len: usize| {
        let mut cmsg = vec![0u8; (16 + data_len).next_multiple_of(8)];
        cmsg[..8].copy_from_slice(&(16 + data_len as u64).to_le_bytes());
        cmsg[8..12].copy_from_slice(&1i32.to_le_bytes());
        cmsg[12..16].copy_from_slice(&36i32.to_le_bytes());
        f.mem.write(GuestAddr(DATA + 0x400), &cmsg).unwrap();
        // One byte from DATA + 0x380, in one iovec at DATA + 0x500.
        let mut header = [0u8; 56];
        header[..8].copy_from_slice(&(DATA + 0x300).to_le_bytes());
        header[8..12].copy_from_slice(&16u32.to_le_bytes());
        header[16..24].copy_from_slice(&(DATA + 0x500).to_le_bytes());
        header[24..32].copy_from_slice(&1u64.to_le_bytes());
        header[32..40].copy_from_slice(&(DATA + 0x400).to_le_bytes());
        header[40..48].copy_from_slice(&(cmsg.len() as u64).to_le_bytes());
        f.mem
            .write(GuestAddr(DATA + 0x500), &(DATA + 0x380).to_le_bytes())
            .unwrap();
        f.mem
            .write(GuestAddr(DATA + 0x508), &1u64.to_le_bytes())
            .unwrap();
        f.mem.write(GuestAddr(DATA + 0x600), &header).unwrap();
        call(f, 46, &[udp, DATA + 0x600])
    };
    assert_eq!(send(&mut f, 4), 1);
    assert_eq!(send(&mut f, 2), fail(Errno::EINVAL));
    assert_eq!(call(&mut f, 105, &[1000]), 0);
    assert_eq!(send(&mut f, 2), fail(Errno::EPERM));
    assert_eq!(send(&mut f, 4), fail(Errno::EPERM));
}
/// `setsockopt` of an internet socket refuses a negative length at every
/// level, and at `SOL_SOCKET` a short one or a bad pointer before it looks
/// at the name.
#[test]
fn an_option_s_length_and_pointer_are_checked_before_its_name() {
    let fail = |e: Errno| e.to_syscall_return();
    let mut f = network_fixture(&[]);
    let tcp = f.ret(41, [2, 1, 0, 0, 0, 0]);
    let v6 = f.ret(41, [10, 2, 0, 0, 0, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x200), &1u32.to_le_bytes())
        .unwrap();
    for fd in [tcp, v6] {
        for level in [0, 1, 6, 17, 41, 99] {
            for name in [1, 2, 25, 200] {
                assert_eq!(
                    f.ret(54, [fd, level, name, DATA + 0x200, u64::from(u32::MAX), 0]),
                    fail(Errno::EINVAL),
                    "{level} {name}"
                );
            }
        }
        // `SO_TYPE`, `SO_LINGER`, `SO_RCVTIMEO` and names there are not.
        for name in [3, 13, 20, 200] {
            let set = |f: &mut Fixture, at: u64, len: u64| f.ret(54, [fd, 1, name, at, len, 0]);
            assert_eq!(set(&mut f, DATA + 0x200, 3), fail(Errno::EINVAL));
            assert_eq!(set(&mut f, 0, 0), fail(Errno::EINVAL));
            assert_eq!(set(&mut f, 0, 4), fail(Errno::EFAULT));
        }
        assert_eq!(f.ret(54, [fd, 1, 200, DATA + 0x200, 4, 0]), fail(Errno(92)));
    }
}
/// `IPV6_V6ONLY` of no pointer is 0, and a level an IPv6 socket does not
/// have reads as `ENOPROTOOPT`, an IPv4 one's as `EOPNOTSUPP`.
#[test]
fn an_ipv6_socket_s_options_take_no_pointer_and_refuse_other_levels() {
    let fail = |e: Errno| e.to_syscall_return();
    let mut f = network_fixture(&[]);
    let v4 = f.ret(41, [2, 2, 0, 0, 0, 0]);
    let v6 = f.ret(41, [10, 2, 0, 0, 0, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x200), &1u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [v6, 41, 26, DATA + 0x200, 4, 0]), 0);
    assert_eq!(int_option(&mut f, v6, 41, 26), (0, 1));
    assert_eq!(f.ret(54, [v6, 41, 26, 0, 3, 0]), fail(Errno::EINVAL));
    assert_eq!(f.ret(54, [v6, 41, 26, 0, 4, 0]), 0);
    assert_eq!(int_option(&mut f, v6, 41, 26), (0, 0));
    assert_eq!(int_option(&mut f, v6, 6, 1).0, fail(Errno(92)));
    assert_eq!(int_option(&mut f, v4, 6, 1).0, fail(Errno(95)));
}
/// `SO_PRIORITY` over 6, or negative, needs `CAP_NET_RAW` or
/// `CAP_NET_ADMIN`.
#[test]
fn a_priority_over_6_needs_a_capability() {
    let fail = |e: Errno| e.to_syscall_return();
    let mut f = network_fixture(&[]);
    let fd = f.ret(41, [2, 2, 0, 0, 0, 0]);
    let set = |f: &mut Fixture, value: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &value.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, 1, 12, DATA + 0x200, 4, 0])
    };
    assert_eq!(set(&mut f, 100), 0);
    assert_eq!(set(&mut f, 5), 0);
    assert_eq!(f.ret(105, [1000, 0, 0, 0, 0, 0]), 0);
    for (value, result) in [(7, fail(Errno::EPERM)), (-1, fail(Errno::EPERM)), (6, 0)] {
        assert_eq!(set(&mut f, value), result, "{value}");
    }
    assert_eq!(int_option(&mut f, fd, 1, 12), (0, 6));
}
/// `IP_LOCAL_PORT_RANGE` bounds the port taken for a socket, and with
/// `IP_BIND_ADDRESS_NO_PORT` a `bind` to port 0 leaves it to the connect;
/// `IP_PROTOCOL` shows the port, as Linux keeps both in one place.
#[test]
fn a_socket_s_port_comes_of_its_range_and_when_it_is_needed() {
    let fail = |errno: i32| Errno(errno).to_syscall_return();
    let set = |f: &mut Fixture, fd: u64, level: u64, name: u64, value: u32, len: u64| {
        f.mem
            .write(GuestAddr(DATA + 0x280), &value.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, level, name, DATA + 0x280, len, 0])
    };
    let port = |f: &mut Fixture, fd: u64| {
        let name = name_of(f, 51, fd);
        (u16::from_be_bytes([name[2], name[3]]), name[4..8].to_vec())
    };
    let bind = |f: &mut Fixture, fd: u64, last: u8| {
        inet_address(f, DATA + 0x100, [127, 0, 0, last], 0);
        f.ret(49, [fd, DATA + 0x100, 16, 0, 0, 0])
    };
    let mut f = network_fixture(&[]);
    let (_listener, listening) = loopback_listener(&mut f, 4);
    for kind in [1, 2] {
        let range = 40001 << 16 | 40000;
        let mut taken: Vec<u16> = (0..2)
            .map(|_| {
                let fd = f.ret(41, [2, kind, 0, 0, 0, 0]);
                assert_eq!(set(&mut f, fd, 0, 51, range, 4), 0);
                assert_eq!(bind(&mut f, fd, 1), 0);
                port(&mut f, fd).0
            })
            .collect();
        taken.sort_unstable();
        assert_eq!(taken, [40000, 40001]);
        let fd = f.ret(41, [2, kind, 0, 0, 0, 0]);
        assert_eq!(set(&mut f, fd, 0, 51, range, 4), 0);
        assert_eq!(int_option(&mut f, fd, 0, 51), (0, range.cast_signed()));
        assert_eq!(bind(&mut f, fd, 1), fail(98));
        assert_eq!(set(&mut f, fd, 0, 51, 40000 << 16 | 40001, 4), fail(22));
        assert_eq!(set(&mut f, fd, 0, 51, 0, 2), fail(22));
        // An end that the namespace's range does not have counts for nothing.
        assert_eq!(set(&mut f, fd, 0, 51, 32768 << 16 | 80, 4), 0);
        assert_eq!(bind(&mut f, fd, 2), 0);
        assert_eq!(port(&mut f, fd).0, 32768);

        let fd = f.ret(41, [2, kind, 0, 0, 0, 0]);
        assert_eq!(set(&mut f, fd, 0, 24, 5, 4), 0);
        assert_eq!(int_option(&mut f, fd, 0, 24), (0, 1));
        for last in [2, 3] {
            assert_eq!(bind(&mut f, fd, last), 0);
            assert_eq!(port(&mut f, fd), (0, vec![127, 0, 0, last]));
        }
        assert_eq!(int_option(&mut f, fd, 0, 52), (0, 0));
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], listening);
        assert_eq!(f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]), 0);
        let (own, ip) = port(&mut f, fd);
        assert!(own >= 32768);
        assert_eq!(ip, [127, 0, 0, 3]);
        assert_eq!(int_option(&mut f, fd, 0, 52), (0, own.into()));
        assert_eq!(bind(&mut f, fd, 4), fail(22));
        for name in [5, 22] {
            assert_eq!(int_option(&mut f, fd, 0, name), (0, 0));
        }
        assert_eq!(set(&mut f, fd, 0, 5, 1, 4), fail(22));
        assert_eq!(set(&mut f, fd, 0, 22, 1, 4), fail(92));
        // A disconnect gives the port back, which a TCP socket's name shows
        // still (`inet_sport`).
        let shown = if kind == 1 { own } else { 0 };
        f.mem.write(GuestAddr(DATA + 0x180), &[0; 16]).unwrap();
        assert_eq!(f.ret(42, [fd, DATA + 0x180, 16, 0, 0, 0]), 0);
        assert_eq!(port(&mut f, fd), (shown, vec![127, 0, 0, 3]));
        assert_eq!(int_option(&mut f, fd, 0, 52), (0, 0));
        let other = f.ret(41, [2, kind, 0, 0, 0, 0]);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 3], own);
        assert_eq!(f.ret(49, [other, DATA + 0x100, 16, 0, 0, 0]), 0);
    }
    // As one that was refused does, which took a port.
    let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 9);
    assert_eq!(f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]), fail(111));
    let (own, ip) = port(&mut f, fd);
    assert!(own >= 32768);
    assert_eq!(ip, [0; 4]);
    assert_eq!(int_option(&mut f, fd, 0, 52), (0, 0));
}
/// What a socket refuses first: a protocol there cannot be, a datagram's
/// length and `MSG_OOB` before it has no address, and for a listener that it
/// is one, whatever the address.
#[test]
fn an_internet_socket_s_errors_come_in_linux_s_order() {
    let fail = |errno: i32| Errno(errno).to_syscall_return();
    let mut f = network_fixture(&[]);
    for kind in [1, 2, 3] {
        for protocol in [u64::MAX, u64::from(u32::MAX), 263] {
            assert_eq!(f.ret(41, [2, kind, protocol, 0, 0, 0]), fail(22));
        }
    }
    assert_eq!(f.ret(41, [2, 1, 99, 0, 0, 0]), fail(93));
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(f.ret(44, [udp, DATA, 1, 1, 0, 0]), fail(95));
    assert_eq!(f.ret(44, [udp, DATA, 1, 0, 0, 0]), fail(89));
    assert_eq!(f.ret(16, [udp, 0x8905, DATA, 0, 0, 0]), fail(25));
    f.mem.write(GuestAddr(DATA + 0x100), &[10, 0]).unwrap();
    let tcp = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]), fail(97));
    let (listener, _) = loopback_listener(&mut f, 4);
    f.mem.write(GuestAddr(DATA + 0x100), &[10, 0]).unwrap();
    assert_eq!(f.ret(42, [listener, DATA + 0x100, 16, 0, 0, 0]), fail(106));
}
/// `TCP_SYNCNT` bounds how long a connection's SYN is sent again: until as
/// long has passed as so many doubled timeouts would take, as run on Linux
/// 6.18 for 1 to 3.
#[test]
fn a_syn_is_sent_again_as_often_as_the_socket_says() {
    const SECOND: u64 = 1_000_000_000;
    let fail = |errno: i32| Errno(errno).to_syscall_return();
    let mut f = network_fixture(&[]);
    let (_listener, port) = loopback_listener(&mut f, 0);
    let _held = loopback_client(&mut f, port);
    let set = |f: &mut Fixture, fd: u64, value: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x280), &value.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, 6, 7, DATA + 0x280, 4, 0])
    };
    let start = f.host.now.load(Ordering::SeqCst);
    for (count, over) in [(1, 3), (2, 7), (3, 19), (6, 131), (8, 371)] {
        let fd = f.ret(41, [2, 0x801, 0, 0, 0, 0]);
        assert_eq!(int_option(&mut f, fd, 6, 7), (0, 6));
        assert_eq!(set(&mut f, fd, 0), fail(22));
        assert_eq!(set(&mut f, fd, 128), fail(22));
        assert_eq!(set(&mut f, fd, count), 0);
        assert_eq!(int_option(&mut f, fd, 6, 7), (0, count));
        f.host.now.store(start, Ordering::SeqCst);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]), fail(115));
        f.host
            .now
            .store(start + (over - 1) * SECOND, Ordering::SeqCst);
        assert_eq!(readable(&mut f, fd) & 8, 0, "{count}");
        f.host.now.store(start + over * SECOND, Ordering::SeqCst);
        assert_eq!(readable(&mut f, fd) & 8, 8, "{count}");
        assert_eq!(int_option(&mut f, fd, 1, 4), (0, 110));
    }
}
/// A datagram carries its sender's mark and priority, or those of its
/// `sendmsg`, to `SO_RCVMARK`, `SO_RCVPRIORITY` and a filter; those of a
/// corked one are its first part's.
#[test]
fn a_datagram_tells_its_mark_and_priority() {
    const MARK: u32 = 36;
    const PRIORITY: u32 = 12;
    let eperm = Errno::EPERM.to_syscall_return();
    for v6 in [false, true] {
        let mut f = network_fixture(&[]);
        let (family, len) = if v6 { (10, 28) } else { (2, 16) };
        let mut address = vec![0; len as usize];
        address[0] = family as u8;
        if v6 {
            address[23] = 1;
        } else {
            address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        }
        let (to, from) = (
            f.ret(41, [family, 2, 0, 0, 0, 0]),
            f.ret(41, [family, 2, 0, 0, 0, 0]),
        );
        f.mem.write(GuestAddr(DATA + 0x100), &address).unwrap();
        assert_eq!(f.ret(49, [to, DATA + 0x100, len, 0, 0, 0]), 0);
        let name = name_of(&mut f, 51, to);
        address[2..4].copy_from_slice(&name[2..4]);
        f.mem.write(GuestAddr(DATA + 0x100), &address).unwrap();
        assert_eq!(f.ret(42, [from, DATA + 0x100, len, 0, 0, 0]), 0);
        let set = |f: &mut Fixture, fd: u64, level: u64, name: u64, value: i32| {
            f.mem
                .write(GuestAddr(DATA + 0x280), &value.to_le_bytes())
                .unwrap();
            assert_eq!(f.ret(54, [fd, level, name, DATA + 0x280, 4, 0]), 0);
        };
        // A send of 3 bytes with control messages of `SOL_SOCKET`.
        let send = |f: &mut Fixture, messages: &[(u32, u32)]| {
            for (i, (kind, value)) in messages.iter().enumerate() {
                control(f, CONTROL + 24 * i as u64, 1, *kind, &[*value]);
            }
            let len = 24 * messages.len() as u64;
            message(f, SEND, (0, 0), &[(BYTES, 3)], (CONTROL, len));
            f.ret(46, [from, SEND, 0, 0, 0, 0])
        };
        // The types and values of what comes beside, or the error.
        let receive = |f: &mut Fixture| -> Result<Vec<(u32, u32)>, u64> {
            message(f, RECEIVE, (0, 0), &[(IN, 64)], (RECEIVED, 128));
            let got = f.ret(47, [to, RECEIVE, 0x40, 0, 0, 0]);
            if (got as i64) < 0 {
                return Err(got);
            }
            let used = read_u64(f, RECEIVE + 40);
            Ok((0..used / 24)
                .map(|i| RECEIVED + 24 * i)
                .map(|at| {
                    assert_eq!((read_u64(f, at), read_u32(f, at + 8)), (20, 1));
                    (read_u32(f, at + 12), read_u32(f, at + 16))
                })
                .collect())
        };
        set(&mut f, from, 1, 36, 0x77);
        set(&mut f, from, 1, 12, 3);
        assert_eq!(send(&mut f, &[]), 3);
        assert_eq!(receive(&mut f), Ok(vec![]));
        for (name, value) in [(75, 5), (82, 1)] {
            assert_eq!(int_option(&mut f, to, 1, name), (0, 0));
            set(&mut f, to, 1, name, value);
            assert_eq!(int_option(&mut f, to, 1, name), (0, 1));
        }
        for (messages, wanted) in [
            (&[][..], (0x77, 3)),
            (&[(MARK, 0x1234)], (0x1234, 3)),
            (&[(PRIORITY, 9)], (0x77, 9)),
            (&[(MARK, 0), (PRIORITY, 0)], (0, 0)),
        ] {
            assert_eq!(send(&mut f, messages), 3);
            let wanted = vec![(MARK, wanted.0), (PRIORITY, wanted.1)];
            assert_eq!(receive(&mut f), Ok(wanted), "{messages:x?} {v6}");
        }
        // Corked (`UDP_CORK`): the first part's, whatever comes after it.
        set(&mut f, from, 17, 1, 1);
        assert_eq!(send(&mut f, &[(MARK, 0x55)]), 3);
        set(&mut f, from, 1, 12, 5);
        assert_eq!(send(&mut f, &[(MARK, 0x66), (PRIORITY, 1)]), 3);
        set(&mut f, from, 17, 1, 0);
        assert_eq!(receive(&mut f), Ok(vec![(MARK, 0x55), (PRIORITY, 3)]));
        // A filter that takes a mark of 0x1234 alone (`SKF_AD_MARK`).
        let code = [
            (0x20, 0, 0, 0xffff_f014),
            (0x15, 0, 1, 0x1234),
            (0x06, 0, 0, 0xffff),
            (0x06, 0, 0, 0),
        ];
        classic_filter(&mut f, to, &code);
        assert_eq!(send(&mut f, &[]), 3);
        let again = Errno::EAGAIN.to_syscall_return();
        assert_eq!(receive(&mut f), Err(again));
        assert_eq!(send(&mut f, &[(MARK, 0x1234)]), 3);
        assert_eq!(receive(&mut f), Ok(vec![(MARK, 0x1234), (PRIORITY, 5)]));
        classic_filter(&mut f, to, &[]);
        // Without the capabilities, a mark is refused, and so is a priority
        // outside 0 to 6.
        assert_eq!(f.ret(105, [1000, 0, 0, 0, 0, 0]), 0);
        assert_eq!(send(&mut f, &[(MARK, 0)]), eperm);
        for (value, answer) in [(6, 3), (7, eperm), (u32::MAX, eperm)] {
            assert_eq!(send(&mut f, &[(PRIORITY, value)]), answer, "{value}");
        }
    }
}
/// `IP_PKTINFO` of a send names the source it goes from and the device it
/// goes out through, in place of the socket's, and so does an IPv6 socket's
/// `IPV6_PKTINFO` to an IPv4 address.
#[test]
fn a_datagram_goes_from_the_source_its_send_names() {
    let mut f = veth_fixture();
    let errno = |e: i32| Errno(e).to_syscall_return();
    let to = f.ret(41, [2, 2, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x40, [0, 0, 0, 0], 5000);
    assert_eq!(f.ret(49, [to, DATA + 0x40, 16, 0, 0, 0]), 0);
    for (v6, bound) in [(false, false), (false, true), (true, false), (true, true)] {
        let (family, len) = if v6 { (10, 28) } else { (2, 16) };
        let address = |ip: [u8; 4], port: u16| {
            let mut raw = vec![0; len as usize];
            raw[0] = family as u8;
            raw[2..4].copy_from_slice(&port.to_be_bytes());
            if v6 {
                raw[18..20].fill(0xff);
                raw[20..24].copy_from_slice(&ip);
            } else {
                raw[4..8].copy_from_slice(&ip);
            }
            raw
        };
        let from = f.ret(41, [family, 2, 0, 0, 0, 0]);
        if bound {
            let own = address([127, 0, 0, 9], 0);
            f.mem.write(GuestAddr(DATA + 0x40), &own).unwrap();
            assert_eq!(f.ret(49, [from, DATA + 0x40, len, 0, 0, 0]), 0);
        }
        for (ip, source, device, wanted) in [
            ([127, 0, 0, 1], [0, 0, 0, 0], 0, Ok([127, 0, 0, 1])),
            ([127, 0, 0, 1], [127, 0, 0, 77], 0, Ok([127, 0, 0, 77])),
            ([127, 0, 0, 1], [10, 0, 0, 1], 1, Ok([10, 0, 0, 1])),
            ([10, 0, 0, 1], [0, 0, 0, 0], 0, Ok([10, 0, 0, 1])),
            ([10, 0, 0, 1], [127, 0, 0, 1], 0, Ok([127, 0, 0, 1])),
            // No route goes there but by the device named.
            ([9, 9, 9, 9], [0, 0, 0, 0], 0, Err(101)),
            ([9, 9, 9, 9], [10, 0, 0, 1], 1, Ok([10, 0, 0, 1])),
            ([9, 9, 9, 9], [127, 0, 0, 1], 1000, Err(22)),
            // No address here, a group and the limited broadcast address.
            ([127, 0, 0, 1], [10, 0, 0, 2], 0, Err(101)),
            ([127, 0, 0, 1], [224, 0, 0, 1], 0, Err(22)),
            ([127, 0, 0, 1], [255; 4], 0, Err(22)),
            // No device, which is looked at after the source.
            ([127, 0, 0, 1], [127, 0, 0, 1], 77, Err(19)),
            ([127, 0, 0, 1], [127, 0, 0, 1], -1, Err(19)),
            ([127, 0, 0, 1], [10, 0, 0, 2], 77, Err(101)),
        ] {
            f.mem
                .write(GuestAddr(DATA + 0x40), &address(ip, 5000))
                .unwrap();
            // An `in6_pktinfo` or an `in_pktinfo`, whose `ipi_addr` is unused.
            let info = if v6 {
                let mut info = [0; 20];
                info[10..12].fill(0xff);
                info[12..16].copy_from_slice(&source);
                info[16..].copy_from_slice(&i32::to_le_bytes(device));
                info.to_vec()
            } else {
                let mut info = i32::to_le_bytes(device).to_vec();
                info.extend(source);
                info.extend([9; 4]);
                info
            };
            let words: Vec<u32> = info
                .chunks(4)
                .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
                .collect();
            let (level, kind) = if v6 { (41, 50) } else { (0, 8) };
            let control_len = control(&f, CONTROL, level, kind, &words);
            let name = (DATA + 0x40, len as u32);
            message(&f, SEND, name, &[(BYTES, 3)], (CONTROL, control_len));
            let sent = f.ret(46, [from, SEND, 0, 0, 0, 0]);
            let what = format!("{ip:?} from {source:?} by {device}, {v6} {bound}");
            match wanted {
                Ok(source) => {
                    assert_eq!(sent, 3, "{what}");
                    message(&f, RECEIVE, (NAME, 16), &[(IN, 64)], (0, 0));
                    assert_eq!(f.ret(47, [to, RECEIVE, 0x40, 0, 0, 0]), 3, "{what}");
                    let came = read_u32(&f, NAME + 4).to_le_bytes();
                    assert_eq!(came, source, "{what}");
                }
                Err(e) => assert_eq!(sent, errno(e), "{what}"),
            }
        }
        assert_eq!(f.ret(3, [from, 0, 0, 0, 0, 0]), 0);
    }
}
/// `IPV6_PKTINFO` of a send to an IPv6 address: the source, where it is not
/// `::`, and the device, checked as `ip6_datagram_send_ctl` does.
#[test]
fn a_datagram_goes_from_the_ipv6_source_its_send_names() {
    let mut f = veth_fixture();
    let errno = |e: i32| Errno(e).to_syscall_return();
    let ip = |text: &str| text.parse::<core::net::Ipv6Addr>().unwrap().octets();
    let address = |to: [u8; 16], port: u16, scope: u32| {
        let mut raw = vec![10, 0];
        raw.extend(port.to_be_bytes());
        raw.extend([0; 4]);
        raw.extend(to);
        raw.extend(scope.to_le_bytes());
        raw
    };
    let to = f.ret(41, [10, 2, 0, 0, 0, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x40), &address([0; 16], 5000, 0))
        .unwrap();
    assert_eq!(f.ret(49, [to, DATA + 0x40, 28, 0, 0, 0]), 0);
    for bound in [false, true] {
        let from = f.ret(41, [10, 2, 0, 0, 0, 0]);
        if bound {
            f.mem
                .write(GuestAddr(DATA + 0x40), &address(ip("2001:db8::1"), 0, 0))
                .unwrap();
            assert_eq!(f.ret(49, [from, DATA + 0x40, 28, 0, 0, 0]), 0);
        }
        // `::` leaves the source to the socket, and else to the route.
        let own = if bound { "2001:db8::1" } else { "::1" };
        for (at, scope, source, device, wanted) in [
            ("::1", 0, "::", 0, Ok(own)),
            ("::1", 0, "::1", 0, Ok("::1")),
            ("::1", 0, "2001:db8::1", 1, Ok("2001:db8::1")),
            ("2001:db8::1", 0, "::1", 0, Ok("::1")),
            // No address here, and one of another device's link.
            ("::1", 0, "2001:db8::2", 0, Err(22)),
            ("::1", 0, "ff02::1", 0, Err(22)),
            ("::1", 0, "::ffff:127.0.0.1", 0, Err(22)),
            ("::1", 0, "::1", 1000, Err(22)),
            // A link-local source and no device.
            ("::1", 0, "fe80::1", 0, Err(22)),
            // No device, which is looked at before the source.
            ("::1", 0, "::1", 77, Err(19)),
            ("::1", 0, "2001:db8::2", 77, Err(19)),
            ("::1", 0, "::", -1, Err(19)),
            // Another device than the address's.
            ("fe80::1", 1000, "::", 1001, Err(22)),
            ("fe80::1", 1000, "::", 77, Err(22)),
        ] {
            f.mem
                .write(GuestAddr(DATA + 0x40), &address(ip(at), 5000, scope))
                .unwrap();
            let mut info = ip(source).to_vec();
            info.extend(i32::to_le_bytes(device));
            let words: Vec<u32> = info
                .chunks(4)
                .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
                .collect();
            let control_len = control(&f, CONTROL, 41, 50, &words);
            let name = (DATA + 0x40, 28);
            message(&f, SEND, name, &[(BYTES, 3)], (CONTROL, control_len));
            let sent = f.ret(46, [from, SEND, 0, 0, 0, 0]);
            let what = format!("{at}%{scope} from {source} by {device}, {bound}");
            match wanted {
                Ok(source) => {
                    assert_eq!(sent, 3, "{what}");
                    message(&f, RECEIVE, (NAME, 28), &[(IN, 64)], (0, 0));
                    assert_eq!(f.ret(47, [to, RECEIVE, 0x40, 0, 0, 0]), 3, "{what}");
                    let mut came = [0; 16];
                    f.mem.read(GuestAddr(NAME + 8), &mut came).unwrap();
                    assert_eq!(came, ip(source), "{what}");
                }
                Err(e) => assert_eq!(sent, errno(e), "{what}"),
            }
        }
        assert_eq!(f.ret(3, [from, 0, 0, 0, 0, 0]), 0);
    }
}
/// A segment carries its sender's mark to the filter of the other end, a
/// SYN to the listener's too.
#[test]
fn a_segment_tells_its_mark() {
    let mut f = network_fixture(&[]);
    let (listener, connect) = version_listener(&mut f, false);
    let code = [
        (0x20, 0, 0, 0xffff_f014),
        (0x15, 0, 1, 0x1234),
        (0x06, 0, 0, 0xffff),
        (0x06, 0, 0, 0),
    ];
    let before = connect(&mut f, 1);
    classic_filter(&mut f, listener, &code);
    let accepted = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    classic_filter(&mut f, accepted, &code);
    let read = |f: &mut Fixture| f.ret(45, [accepted, IN, 64, 0x40, 0, 0]);
    let again = Errno::EAGAIN.to_syscall_return();
    assert_eq!(f.ret(1, [before, BYTES, 3, 0, 0, 0]), 3);
    assert_eq!(read(&mut f), again);
    f.mem
        .write(GuestAddr(DATA + 0x280), &0x1234u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [before, 1, 36, DATA + 0x280, 4, 0]), 0);
    // The next segment; the one dropped comes again before it.
    assert_eq!(f.ret(1, [before, BYTES, 4, 0, 0, 0]), 4);
    f.host.now.fetch_add(1_500_000_000, Ordering::SeqCst);
    let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
    let now = f.host.now.load(Ordering::SeqCst);
    deadlines.run(|| Some(now));
    assert_eq!(read(&mut f), 7);
}
/// The options kept that change nothing ([`crate::inet`]'s `kept`): what
/// each reads as first and after each value, as run on Linux 7.4.
#[test]
fn options_with_no_effect_are_kept_as_linux_keeps_them() {
    const NONE: i32 = i32::MIN;
    const INVALID: i32 = Errno::EINVAL.0;
    const PERM: i32 = Errno::EPERM.0;
    let unknown = Errno(92).to_syscall_return();
    let mut f = network_fixture(&[]);
    let tcp = f.ret(41, [2, 1, 0, 0, 0, 0]);
    let udp = f.ret(41, [10, 2, 0, 0, 0, 0]);
    let set = |f: &mut Fixture, fd: u64, (level, name): (u64, u64), value: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x280), &value.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, level, name, DATA + 0x280, 4, 0])
    };
    // Each option's first value, then values with the error or what is read
    // after; `NONE` for one no `getsockopt` reads.
    type Rows = &'static [(i32, i32, i32)];
    let options: [((u64, u64), i32, Rows); 17] = [
        ((0, 7), 0, &[(5, 0, 1), (0, 0, 0)]),
        ((0, 18), 0, &[(5, 0, 1), (0, 0, 0)]),
        ((0, 23), 0, &[(5, 0, 1), (0, 0, 0)]),
        ((1, 1), 0, &[(5, 0, 1), (0, 0, 0)]),
        ((1, 14), 0, &[(1, 0, 0)]),
        ((1, 41), 0, &[(-1, 0, 1), (0, 0, 0)]),
        ((1, 43), 0, &[(2, 0, 1), (0, 0, 0)]),
        ((1, 46), 0, &[(1000, 0, 1000), (-1, INVALID, 1000)]),
        ((1, 53), NONE, &[(1, 0, NONE), (-1, 0, NONE)]),
        ((1, 69), 0, &[(3, 0, 1), (0, 0, 0)]),
        (
            (1, 70),
            NONE,
            &[
                (65535, 0, NONE),
                (65536, INVALID, NONE),
                (-1, INVALID, NONE),
            ],
        ),
        (
            (1, 74),
            1,
            &[(0, 0, 0), (2, INVALID, 0), (-1, 0, 1), (-2, INVALID, 1)],
        ),
        ((6, 16), 0, &[(1, 0, 1), (2, INVALID, 1), (0, 0, 0)]),
        ((6, 17), 0, &[(1, 0, 0), (2, INVALID, 0)]),
        (
            (6, 44),
            120_000,
            &[
                (999, INVALID, 120_000),
                (1000, 0, 1000),
                (120_001, INVALID, 1000),
            ],
        ),
        (
            (6, 45),
            200_000,
            &[
                (1000, INVALID, 200_000),
                (1001, 0, 2000),
                (200_001, INVALID, 2000),
            ],
        ),
        (
            (6, 46),
            200_000,
            &[
                (1000, INVALID, 200_000),
                (65536, 0, 66_000),
                (200_001, INVALID, 66_000),
            ],
        ),
    ];
    for (option, first, rows) in options {
        let (level, name) = option;
        // `SO_TXREHASH` and TCP's are not a UDP socket's.
        let ours: &[u64] = if level == 6 || name == 74 {
            &[tcp]
        } else {
            &[tcp, udp]
        };
        for &fd in ours {
            let read = |f: &mut Fixture, expected: i32, at: i32| {
                let (r, value) = int_option(f, fd, level, name);
                if expected == NONE {
                    assert_eq!(r, unknown, "{option:?} {at}");
                } else {
                    assert_eq!((r, value), (0, expected), "{option:?} {at}");
                }
            };
            read(&mut f, first, NONE);
            for &(value, error, after) in rows {
                let result = if error == 0 {
                    0
                } else {
                    Errno(error).to_syscall_return()
                };
                assert_eq!(set(&mut f, fd, option, value), result, "{option:?} {value}");
                read(&mut f, after, value);
            }
        }
    }
    let unsupported = Errno(95).to_syscall_return();
    assert_eq!(set(&mut f, udp, (1, 74), 1), unsupported);
    assert_eq!(int_option(&mut f, udp, 1, 74).0, unsupported);
    assert_eq!(set(&mut f, udp, (6, 44), 1000), unknown);
    // A connection takes them from its listener.
    let (listener, port) = loopback_listener(&mut f, 1);
    assert_eq!(set(&mut f, listener, (6, 44), 5000), 0);
    assert_eq!(set(&mut f, listener, (1, 46), 7), 0);
    let _client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    assert_eq!(int_option(&mut f, server, 6, 44), (0, 5000));
    assert_eq!(int_option(&mut f, server, 1, 46), (0, 7));
    // Without `CAP_NET_ADMIN`.
    let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(set(&mut f, fd, (1, 70), 5), 0);
    assert_eq!(f.ret(105, [1000, 0, 0, 0, 0, 0]), 0);
    for (option, value, error) in [
        ((1, 1), 1, Errno::EACCES.0),
        ((1, 1), 0, 0),
        ((1, 69), 1, PERM),
        ((1, 69), 0, 0),
        ((1, 70), 6, PERM),
        ((1, 70), 65536, PERM),
        ((1, 70), -1, INVALID),
        ((1, 70), 5, 0),
        ((1, 46), 1000, 0),
    ] {
        let result = if error == 0 {
            0
        } else {
            Errno(error).to_syscall_return()
        };
        assert_eq!(set(&mut f, fd, option, value), result, "{option:?} {value}");
    }
}
#[test]
fn a_listener_s_least_ttl_holds_for_its_requests() {
    // All but SYNs dropped (`tcp[13] & 2`), so the request waits.
    const SYNS: [(u16, u8, u8, u32); 4] = [
        (0x30, 0, 0, 13),
        (0x45, 1, 0, 2),
        (0x06, 0, 0, 0),
        (0x06, 0, 0, 0xffff),
    ];
    for v6 in [false, true] {
        let mut f = network_fixture(&[]);
        let (listener, connect) = version_listener(&mut f, v6);
        let waiting = |f: &mut Fixture| {
            classic_filter(f, listener, &SYNS);
            let client = connect(f, 64);
            classic_filter(f, listener, &[]);
            assert_eq!(readable(f, listener), 0);
            client
        };
        // `IP_MINTTL` or `IPV6_MINHOPCOUNT`.
        let least = |f: &mut Fixture, value| {
            version_option(f, listener, v6, [(0, 21), (41, 73)], value);
        };
        // Data opens it, unless its TTL is less than the listener takes now.
        for (value, opens) in [(64, 1), (65, 0)] {
            let client = waiting(&mut f);
            least(&mut f, value);
            assert_eq!(f.ret(1, [client, DATA, 5, 0, 0, 0]), 5);
            assert_eq!(readable(&mut f, listener), opens * 0x41, "{v6} {value}");
            if opens == 1 {
                let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
                // The accepted socket has what its listener took by then.
                let (level, name) = if v6 { (41, 73) } else { (0, 21) };
                assert_eq!(int_option(&mut f, server, level, name), (0, 64));
                assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
            }
            assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
            least(&mut f, 0);
        }
        // A reset drops it, the same way: `AttemptFails`.
        for (ttl, drops) in [(64, 1), (63, 0)] {
            let client = waiting(&mut f);
            least(&mut f, 64);
            hops(&mut f, client, v6, ttl);
            let before = tcp_counts(&mut f)[2];
            abort(&mut f, client);
            assert_eq!(tcp_counts(&mut f)[2] - before, drops, "{v6} {ttl}");
            least(&mut f, 0);
        }
    }
}
#[test]
fn a_listener_s_filter_sees_the_client_s_ttl_from_the_first() {
    for v6 in [false, true] {
        let mut f = network_fixture(&[]);
        let (listener, connect) = version_listener(&mut f, v6);
        // Only a TTL of 200 passes (`SKF_NET_OFF`), and no less is taken.
        let at = (-0x10_0000i32) as u32 + if v6 { 7 } else { 8 };
        let code = [
            (0x30, 0, 0, at),
            (0x15, 1, 0, 200),
            (0x06, 0, 0, 0),
            (0x06, 0, 0, 0xffff),
        ];
        classic_filter(&mut f, listener, &code);
        version_option(&mut f, listener, v6, [(0, 21), (41, 73)], 200);
        let client = connect(&mut f, 200);
        assert_eq!(readable(&mut f, listener), 0x41, "{v6}");
        assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    }
}
/// What a side sends after it closed and its end reached the other side
/// has the don't fragment bit, whatever its `IP_MTU_DISCOVER` was, as it
/// had before that option was taken: here its answer to the other's end.
#[test]
fn what_a_closed_side_sends_after_its_end_came_may_not_be_fragmented() {
    for mode in [0u32, 1, 3, 5] {
        let mut f = network_fixture(&[]);
        let (listener, port) = loopback_listener(&mut f, 8);
        let client = f.ret(41, [2, 1, 0, 0, 0, 0]);
        f.mem
            .write(GuestAddr(DATA + 0x200), &mode.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [client, 0, 10, DATA + 0x200, 4, 0]), 0);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(f.ret(42, [client, DATA + 0x100, 16, 0, 0, 0]), 0);
        let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
        assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
        assert_eq!(f.ret(0, [server, DATA, 16, 0, 0, 0]), 0);
        // Only a packet with the bit passes from here on.
        let at = (-0x10_0000i32) as u32 + 6;
        let code = [
            (0x30, 0, 0, at),
            (0x45, 0, 1, 0x40),
            (0x06, 0, 0, 0xffff),
            (0x06, 0, 0, 0),
        ];
        classic_filter(&mut f, server, &code);
        assert_eq!(f.ret(48, [server, 1, 0, 0, 0, 0]), 0);
        // `TCP_CLOSE`, as the answer to its end passed; else `TCP_LAST_ACK`.
        assert_eq!(tcp_info(&mut f, server, 1).1[0], 7, "{mode}");
    }
}
/// A request's last acknowledgement, here data, that finds its listener's
/// queue full is dropped and counted (`ListenOverflows`, `ListenDrops`,
/// the listener's `sk_drops`), and the request opens with what comes once
/// there is room (`tcp_v4_syn_recv_sock`).
#[test]
fn a_request_opens_only_with_room_in_its_listener_s_queue() {
    let mut f = network_fixture(&[]);
    let at = |f: &mut Fixture, millis: u64| {
        let now = 10 * SECOND + millis * (SECOND / 1000);
        f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    };
    let counts = |f: &mut Fixture| ["ListenOverflows", "ListenDrops"].map(|item| tcp_ext(f, item));
    at(&mut f, 0);
    let (listener, port) = loopback_listener(&mut f, 0);
    // Only SYNs pass: the first connection is a request.
    classic_filter(
        &mut f,
        listener,
        &[
            (0x30, 0, 0, 13),
            (0x45, 0, 1, 2),
            (0x06, 0, 0, 0xffff),
            (0x06, 0, 0, 0),
        ],
    );
    let held = loopback_client(&mut f, port);
    classic_filter(&mut f, listener, &[]);
    // The second fills the queue.
    loopback_client(&mut f, port);
    let before = counts(&mut f);
    f.mem.write(GuestAddr(DATA + 0x1000), &[7; 5]).unwrap();
    assert_eq!(f.ret(1, [held, DATA + 0x1000, 5, 0, 0, 0]), 5);
    let now = counts(&mut f);
    assert_eq!([now[0] - before[0], now[1] - before[1]], [1, 1]);
    // Only the second waits to be accepted.
    let (_, raw) = tcp_info(&mut f, listener, 512);
    assert_eq!(u32::from_le_bytes(raw[24..28].try_into().unwrap()), 1);
    let second = f.ret(288, [listener, 0, 0, 0x800, 0, 0]);
    assert_eq!(
        f.ret(45, [second, DATA + 0x2000, 16, 0x40, 0, 0]),
        Errno::EAGAIN.to_syscall_return()
    );
    // The data goes again once its timer runs, and opens the request.
    at(&mut f, 3_000);
    let opened = f.ret(288, [listener, 0, 0, 0x800, 0, 0]);
    assert!((opened as i64) >= 0, "{opened:#x}");
    assert_eq!(f.ret(45, [opened, DATA + 0x2000, 16, 0x40, 0, 0]), 5);
}
/// `TCP_DEFER_ACCEPT`: a connection waits for data, its end or the time to
/// pass before its listener has it, unless more wait already than the
/// backlog, when it is answered with a cookie and waits for nothing.
#[test]
fn a_deferred_connection_is_accepted_once_it_has_data() {
    let mut f = network_fixture(&[]);
    let at = |f: &mut Fixture, millis: u64| {
        let now = 10 * SECOND + millis * (SECOND / 1000);
        f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    };
    let defer = |f: &mut Fixture, fd: u64, seconds: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x280), &seconds.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [fd, 6, 9, DATA + 0x280, 4, 0]), 0);
    };
    let accept = |f: &mut Fixture, fd: u64| f.ret(288, [fd, 0, 0, 0x800, 0, 0]);
    let none = Errno::EAGAIN.to_syscall_return();
    at(&mut f, 0);
    let (listener, port) = loopback_listener(&mut f, 1);
    let flags = f.ret(72, [listener, 3, 0, 0, 0, 0]);
    assert_eq!(f.ret(72, [listener, 4, flags | 0x800, 0, 0, 0]), 0);
    for (seconds, given) in [
        (-1, 0),
        (1, 1),
        (4, 7),
        (128, 247),
        (i32::MAX, 14527),
        (2, 3),
    ] {
        defer(&mut f, listener, seconds);
        assert_eq!(int_option(&mut f, listener, 6, 9), (0, given));
    }
    let ends = |f: &mut Fixture, client: u64, how: usize| match how {
        0 => assert_eq!(f.ret(1, [client, DATA + 0x1000, 5, 0, 0, 0]), 5),
        1 => assert_eq!(f.ret(48, [client, 1, 0, 0, 0, 0]), 0),
        _ => {}
    };
    for how in 0..2 {
        let client = loopback_client(&mut f, port);
        assert_eq!(accept(&mut f, listener), none);
        assert_eq!(readable(&mut f, listener) & 1, 0);
        ends(&mut f, client, how);
        assert_eq!(readable(&mut f, listener) & 1, 1);
        let child = accept(&mut f, listener);
        assert!((child as i64) >= 0, "{child:#x}");
        assert_eq!(int_option(&mut f, child, 6, 9), (0, 0));
        assert_eq!(
            f.ret(45, [child, DATA + 0x2000, 16, 0x40, 0, 0]),
            if how == 0 { 5 } else { 0 }
        );
    }
    // Three seconds are two timeouts, the SYN-ACK going again at the last.
    let before = ["TCPTimeouts", "TCPSynRetrans", "TCPDeferAcceptDrop"].map(|i| tcp_ext(&mut f, i));
    let _client = loopback_client(&mut f, port);
    at(&mut f, 2_900);
    assert_eq!(accept(&mut f, listener), none);
    at(&mut f, 3_100);
    assert!((accept(&mut f, listener) as i64) >= 0);
    let now = ["TCPTimeouts", "TCPSynRetrans", "TCPDeferAcceptDrop"].map(|i| tcp_ext(&mut f, i));
    assert_eq!([0, 1, 2].map(|i| now[i] - before[i]), [2, 1, 1]);
    // Two wait, one more than the backlog: the third waits for nothing.
    for _ in 0..2 {
        loopback_client(&mut f, port);
        assert_eq!(accept(&mut f, listener), none);
    }
    assert_eq!(tcp_ext(&mut f, "SyncookiesSent"), 0);
    loopback_client(&mut f, port);
    assert!((accept(&mut f, listener) as i64) >= 0);
    assert_eq!(tcp_ext(&mut f, "SyncookiesSent"), 1);
    // No longer deferred, those that wait do until their timer runs.
    defer(&mut f, listener, 0);
    assert_eq!(accept(&mut f, listener), none);
    at(&mut f, 4_200);
    for _ in 0..2 {
        assert!((accept(&mut f, listener) as i64) >= 0);
    }
}
#[test]
fn a_reset_for_a_client_that_is_gone_has_the_default_ttl() {
    for v6 in [false, true] {
        let mut f = network_fixture(&[]);
        f.host.now.store(1_000_000_000, Ordering::SeqCst);
        let (listener, connect) = version_listener(&mut f, v6);
        // SYNs pass, and what has a TTL of 64.
        let at = (-0x10_0000i32) as u32 + if v6 { 7 } else { 8 };
        let code = [
            (0x30, 0, 0, 13),
            (0x45, 2, 0, 2),
            (0x30, 0, 0, at),
            (0x15, 0, 1, 64),
            (0x06, 0, 0, 0xffff),
            (0x06, 0, 0, 0),
        ];
        classic_filter(&mut f, listener, &code);
        let client = connect(&mut f, 200);
        let before = tcp_counts(&mut f)[2];
        abort(&mut f, client);
        assert_eq!(tcp_counts(&mut f)[2], before, "{v6}");
        // The request's SYN-ACK goes again, to no socket.
        f.host.now.fetch_add(1_500_000_000, Ordering::SeqCst);
        version_option(&mut f, listener, v6, [(0, 21), (41, 73)], 0);
        assert_eq!(tcp_counts(&mut f)[2], before + 1, "{v6}");
    }
}
/// A SYN-ACK sent again offers the MSS of the first: here on a
/// connection to the namespace's own address on a veth end, which goes
/// through the loopback, whatever the MTU of the device that has the
/// address. The client's filter passes only a SYN-ACK with the loopback's
/// MSS, and answers those sent again.
#[test]
fn a_syn_ack_sent_again_offers_what_the_first_did() {
    let mut f = veth_fixture();
    let at = |f: &mut Fixture, millis: u64| {
        let now = 10 * SECOND + millis * (SECOND / 1000);
        f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    };
    at(&mut f, 0);
    let listener = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [10, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [listener, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 8, 0, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, listener);
    let port = u16::from_be_bytes([name[2], name[3]]);
    // Only SYNs pass: the connection stays a request.
    let syns = [
        (0x30, 0, 0, 13),
        (0x45, 0, 1, 2),
        (0x06, 0, 0, 0xffff),
        (0x06, 0, 0, 0),
    ];
    classic_filter(&mut f, listener, &syns);
    let client = f.ret(41, [2, 1, 0, 0, 0, 0]);
    // A SYN-ACK passes only with an MSS of 65,495, and all else does.
    let loopback_mss = [
        (0x30, 0, 0, 13),
        (0x45, 0, 2, 2),
        (0x28, 0, 0, 22),
        (0x15, 0, 1, 65_495),
        (0x06, 0, 0, 0xffff),
        (0x06, 0, 0, 0),
    ];
    classic_filter(&mut f, client, &loopback_mss);
    inet_address(&f, DATA + 0x100, [10, 0, 0, 1], port);
    assert_eq!(f.ret(42, [client, DATA + 0x100, 16, 0, 0, 0]), 0);
    // Two more SYN-ACKs come in 3 seconds (`InSegs`), and the client
    // answers each that its filter passes; the listener's drops the answers.
    let before = tcp_counts(&mut f)[5];
    at(&mut f, 3_000);
    assert_eq!(tcp_counts(&mut f)[5] - before, 4);
}
/// `SIOCSIFMTU` and `IFLA_MTU` of a veth end: what they take, what its
/// netlink tells, and its IPv6, which it has at 1280 and more.
#[test]
fn a_veth_end_takes_another_mtu() {
    let mut f = veth_fixture();
    let errno = |e: i32| Errno(e).to_syscall_return();
    let fd = f.ret(41, [2, 2, 0, 0, 0, 0]);
    let route = f.ret(41, [16, 3, 0, 0, 0, 0]);
    let listener = f.ret(41, [16, 3 | 0o4000, 0, 0, 0, 0]);
    f.mem
        .write(
            GuestAddr(DATA + 0x40),
            &[16, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0],
        )
        .unwrap();
    assert_eq!(f.ret(49, [listener, DATA + 0x40, 12, 0, 0, 0]), 0);
    let ask = |f: &mut Fixture, name: &str, request: u64, mtu: i32| {
        let mut raw = [0; 40];
        raw[..name.len()].copy_from_slice(name.as_bytes());
        raw[16..20].copy_from_slice(&mtu.to_le_bytes());
        f.mem.write(GuestAddr(DATA + 0x400), &raw).unwrap();
        f.ret(16, [fd, request, DATA + 0x400, 0, 0, 0])
    };
    let link = |f: &mut Fixture, index: i32, mtu: i32| {
        let mut payload = [0, index, 0, 0].map(i32::to_le_bytes).concat();
        payload.extend([8, 0, 4, 0]);
        payload.extend(mtu.to_le_bytes());
        let len = netlink_request(f, DATA, 19, 5, 1, &payload);
        assert_eq!(f.ret(44, [route, DATA, len, 0, 0, 0]), len);
        let answer = netlink_replies(f, route)[0].4[..4].to_vec();
        i32::from_le_bytes(answer.try_into().unwrap())
    };
    // Whether `va` has IPv6: its directory of settings, and its addresses.
    let ipv6 = |f: &mut Fixture| {
        let path = b"/proc/sys/net/ipv6/conf/va\0";
        f.mem.write(GuestAddr(DATA + 0x500), path).unwrap();
        let open = f.ret(2, [DATA + 0x500, 0, 0, 0, 0, 0]);
        if open == errno(2) {
            return false;
        }
        assert_eq!(f.ret(3, [open, 0, 0, 0, 0, 0]), 0);
        true
    };
    let mut mtu = 1500;
    for by_request in [true, false] {
        for (given, wanted) in [
            (1400, 0),
            (1400, 0),
            (67, 22),
            (0, 22),
            (-1, 22),
            (65_536, 22),
            (68, 0),
            (1279, 0),
            (1280, 0),
            (65_535, 0),
            (1000, 0),
            (1500, 0),
        ] {
            let got = if by_request {
                ask(&mut f, "va", 0x8922, given) as i64
            } else {
                i64::from(link(&mut f, 1000, given))
            };
            assert_eq!(got, -i64::from(wanted), "{given} {by_request}");
            let told = f.ret(45, [listener, DATA + 0x800, 0x800, 0, 0, 0]);
            if wanted == 0 && given != mtu {
                mtu = given;
                assert!((told as i64) > 0, "{given} {by_request}");
                let again = f.ret(45, [listener, DATA + 0x800, 0x800, 0, 0, 0]);
                assert_eq!(again, errno(11), "{given} {by_request}");
            } else {
                assert_eq!(told, errno(11), "{given} {by_request}");
            }
            assert_eq!(ask(&mut f, "va", 0x8921, 0), 0);
            assert_eq!(read_u32(&f, DATA + 0x410), mtu as u32);
            assert_eq!(ipv6(&mut f), mtu >= 1280, "{given} {by_request}");
        }
    }
    // No such device, the other end, and `lo`, whose does not change.
    assert_eq!(ask(&mut f, "vx", 0x8922, 1400), errno(19));
    assert_eq!(link(&mut f, 77, 1400), -19);
    assert_eq!(ask(&mut f, "vb", 0x8922, 1400), 0);
    assert_eq!(ask(&mut f, "lo", 0x8922, 1400), errno(25));
    assert_eq!(link(&mut f, 1, 1400), -95);
    assert_eq!(ask(&mut f, "va", 0x8921, 0), 0);
    assert_eq!(read_u32(&f, DATA + 0x410), 1500);
    // The capability comes before the name.
    assert_eq!(f.ret(272, [0x1000_0000, 0, 0, 0, 0, 0]), 0);
    for name in ["va", "vx"] {
        assert_eq!(ask(&mut f, name, 0x8922, 1400), errno(1));
    }
}
/// `IP_MTU`, `IPV6_MTU` and `IPV6_PATHMTU` tell the MTU of the route a
/// socket keeps: from its connect, until it disconnects or a send finds
/// none; to the host's network, which has none known here, nothing.
#[test]
fn a_socket_tells_the_mtu_of_the_route_it_keeps() {
    let mut f = veth_fixture();
    let tell = |f: &mut Fixture, fd: u64, level: u64, name: u64, room: u32| {
        f.mem
            .write(GuestAddr(DATA + 0x308), &room.to_le_bytes())
            .unwrap();
        let r = f.ret(55, [fd, level, name, DATA + 0x310, DATA + 0x308, 0]) as i64;
        if r < 0 {
            r
        } else {
            i64::from(read_u32(f, DATA + 0x310 + u64::from(room) - 4))
        }
    };
    let v4 = |ip: [u8; 4]| {
        let mut name = vec![2, 0, 0x1b, 0x58];
        name.extend(ip);
        name.resize(16, 0);
        name
    };
    let v6 = |ip: [u8; 16]| {
        let mut name = vec![10, 0, 0x1b, 0x58, 0, 0, 0, 0];
        name.extend(ip);
        name.resize(28, 0);
        name
    };
    let connect = |f: &mut Fixture, fd: u64, name: &[u8]| {
        f.mem.write(GuestAddr(DATA + 0x100), name).unwrap();
        f.ret(42, [fd, DATA + 0x100, name.len() as u64, 0, 0, 0]) as i64
    };
    let request = |f: &mut Fixture, fd: u64, name: u64, value: i32| {
        let mut raw = [0; 40];
        raw[..2].copy_from_slice(b"va");
        raw[16..20].copy_from_slice(&value.to_le_bytes());
        f.mem.write(GuestAddr(DATA + 0x400), &raw).unwrap();
        assert_eq!(f.ret(16, [fd, name, DATA + 0x400, 0, 0, 0]), 0);
    };
    let mut there = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
    let fd = f.ret(41, [2, 2, 0, 0, 0, 0]);
    let six = f.ret(41, [10, 2, 0, 0, 0, 0]);
    let all = |f: &mut Fixture| {
        [
            tell(f, fd, 0, 14, 4),
            tell(f, six, 41, 24, 4),
            tell(f, six, 41, 61, 32),
            tell(f, six, 0, 14, 4),
        ]
    };
    assert_eq!(all(&mut f), [-107; 4]);
    assert_eq!(connect(&mut f, fd, &v4([10, 0, 0, 9])), 0);
    assert_eq!(connect(&mut f, six, &v6(there)), 0);
    assert_eq!(all(&mut f), [1500; 4]);
    assert_eq!(tell(&mut f, six, 41, 61, 31), -22);
    request(&mut f, fd, 0x8922, 1400);
    assert_eq!(all(&mut f), [1400; 4]);
    // Of a route gone with its device's flag, until the next send.
    request(&mut f, fd, 0x8914, 0);
    assert_eq!(all(&mut f), [1400; 4]);
    for fd in [fd, six] {
        assert_eq!(f.ret(44, [fd, DATA, 1, 0, 0, 0]) as i64, -101);
    }
    assert_eq!(all(&mut f), [-107; 4]);
    // On the loopback, whose MTU no IPv4 packet has.
    assert_eq!(connect(&mut f, fd, &v4([127, 0, 0, 1])), 0);
    there = [0; 16];
    there[15] = 1;
    assert_eq!(connect(&mut f, six, &v6(there)), 0);
    assert_eq!(all(&mut f), [65_535, 65_536, 65_536, 65_536]);
    for fd in [fd, six] {
        assert_eq!(connect(&mut f, fd, &[0; 16]), 0);
    }
    assert_eq!(all(&mut f), [-107; 4]);
    // To the host's network.
    let mut f = network_fixture(&["example.com"]);
    let fd = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(tell(&mut f, fd, 0, 14, 4), -107);
    assert_eq!(connect(&mut f, fd, &v4([203, 0, 113, 1])), 0);
    assert_eq!(tell(&mut f, fd, 0, 14, 4), -92);
}
/// A route's own MTU (`RTAX_MTU`) is the longest packet that goes by it,
/// but for a socket that goes by its device's (`IP_PMTUDISC_PROBE` on), and
/// the longest segment of a connection.
#[test]
fn a_route_s_own_mtu_cuts_what_goes_by_it() {
    let mut f = veth_fixture();
    let route = f.ret(41, [16, 3, 0, 0, 0, 0]);
    // 10.9.0.0/16 and 2001:db8:9::/48 through `va`, of an MTU of 1300.
    let attribute = |kind: u16, value: &[u8]| {
        let mut out = (4 + value.len() as u16).to_le_bytes().to_vec();
        out.extend(kind.to_le_bytes());
        out.extend(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    };
    let mut there = [0; 16];
    there[..6].copy_from_slice(&[0x20, 1, 0xd, 0xb8, 0, 9]);
    for (head, to) in [
        ([2u8, 16, 0, 0, 254, 4, 253, 1], &[10, 9, 0, 0][..]),
        ([10, 48, 0, 0, 254, 4, 0, 1], &there[..]),
    ] {
        let payload = [
            &head[..],
            &[0; 4],
            &attribute(1, to),
            &attribute(4, &1000u32.to_le_bytes()),
            &attribute(8, &attribute(2, &1300u32.to_le_bytes())),
        ]
        .concat();
        let len = netlink_request(&f, DATA, 24, 0x605, 1, &payload);
        assert_eq!(f.ret(44, [route, DATA, len, 0, 0, 0]), len);
        assert_eq!(netlink_replies(&mut f, route)[0].4[..4], [0; 4]);
    }
    let long = f.ret(9, [0, 0x1000, 3, 0x22, u64::MAX, 0]);
    for (family, level, name, headers) in [(2u64, 0u64, 10u64, 28), (10, 41, 23, 48)] {
        let mut to = vec![family as u8, 0, 0x1b, 0x58];
        if family == 2 {
            to.extend([10, 9, 0, 9]);
            to.resize(16, 0);
        } else {
            there[15] = 9;
            to.extend([0; 4]);
            to.extend(there);
            to.resize(28, 0);
        }
        f.mem.write(GuestAddr(DATA + 0x100), &to).unwrap();
        for connected in [false, true] {
            let fd = f.ret(41, [family, 2, 0, 0, 0, 0]);
            let (mut at, mut size) = (DATA + 0x100, to.len() as u64);
            if connected {
                assert_eq!(f.ret(42, [fd, at, size, 0, 0, 0]), 0);
                (at, size) = (0, 0);
            }
            for (discover, most) in [(2u32, 1300), (3, 1500), (4, 1500)] {
                f.mem
                    .write(GuestAddr(DATA + 0x200), &discover.to_le_bytes())
                    .unwrap();
                assert_eq!(f.ret(54, [fd, level, name, DATA + 0x200, 4, 0]), 0);
                for (len, gives) in [
                    (most - headers, most - headers),
                    (most - headers + 1, Errno(90).to_syscall_return()),
                ] {
                    assert_eq!(
                        f.ret(44, [fd, long, len, 0, at, size]),
                        gives,
                        "{family} {connected} {discover} {len}"
                    );
                }
            }
        }
    }
}
/// A veth pair, `va` (1000) and `vb` (1001), both up, in a new network
/// namespace, with 10.0.0.1/24 and 2001:db8::1/64 on `va`.
fn veth_fixture() -> Fixture {
    let mut f = Fixture::new();
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    let route = f.ret(41, [16, 3, 0, 0, 0, 0]);
    let attribute = |kind: u16, value: &[u8]| {
        let mut out = (4 + value.len() as u16).to_le_bytes().to_vec();
        out.extend(kind.to_le_bytes());
        out.extend(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    };
    let link = |index: u32, flags: u32| [0, index, flags, flags].map(u32::to_le_bytes).concat();
    let mut peer = link(1001, 0);
    peer.extend(attribute(3, b"vb\0"));
    let mut info = attribute(1, b"veth\0");
    info.extend(attribute(2, &attribute(1, &peer)));
    let mut pair = link(1000, 0);
    pair.extend(attribute(3, b"va\0"));
    pair.extend(attribute(18, &info));
    let v4 = attribute(2, &[10, 0, 0, 1]);
    let v6 = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let v6 = attribute(2, &v6);
    // The IPv6 one without duplicate address detection.
    let address = |head: [u8; 4], local: &[u8]| {
        let index = 1000u32.to_le_bytes();
        [&head[..], &index[..], local].concat()
    };
    for (kind, payload) in [
        (16, pair),
        (16, link(1, 1)),
        (16, link(1001, 1)),
        (16, link(1000, 1)),
        (20, address([2, 24, 0, 0], &v4)),
        (20, address([10, 64, 2, 0], &v6)),
    ] {
        let len = netlink_request(&f, DATA, kind, 0x405, 1, &payload);
        assert_eq!(f.ret(44, [route, DATA, len, 0, 0, 0]), len);
        assert_eq!(netlink_replies(&mut f, route)[0].4[..4], [0; 4], "{kind}");
    }
    f
}
/// A veth end drops a packet more than 4 bytes longer than its peer's MTU
/// (`is_skb_forwardable`): its sender hears of it with `IP_RECVERR`
/// (`ENOBUFS`), and the two ends and UDP count it.
#[test]
fn a_veth_end_drops_what_its_peer_s_mtu_does_not_let_in() {
    let mut f = veth_fixture();
    let route = f.ret(41, [16, 3, 0, 0, 0, 0]);
    let attribute = |kind: u16, value: &[u8]| {
        let mut out = (4 + value.len() as u16).to_le_bytes().to_vec();
        out.extend(kind.to_le_bytes());
        out.extend(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    };
    let link = |index: u32, flags: u32| [0, index, flags, flags].map(u32::to_le_bytes).concat();
    // `vc` (1002), whose peer `vd` (1003) has an MTU of 1000.
    let mut peer = link(1003, 0);
    peer.extend(attribute(3, b"vd\0"));
    peer.extend(attribute(4, &1000u32.to_le_bytes()));
    let mut info = attribute(1, b"veth\0");
    info.extend(attribute(2, &attribute(1, &peer)));
    let mut pair = link(1002, 0);
    pair.extend(attribute(3, b"vc\0"));
    pair.extend(attribute(18, &info));
    let address = [
        &[2, 24, 0, 0][..],
        &1002u32.to_le_bytes(),
        &attribute(2, &[10, 2, 0, 1]),
    ]
    .concat();
    for (kind, payload) in [
        (16, pair),
        (16, link(1003, 1)),
        (16, link(1002, 1)),
        (20, address),
    ] {
        let len = netlink_request(&f, DATA, kind, 0x405, 1, &payload);
        assert_eq!(f.ret(44, [route, DATA, len, 0, 0, 0]), len);
        assert_eq!(netlink_replies(&mut f, route)[0].4[..4], [0; 4], "{kind}");
    }
    let long = f.ret(9, [0, 0x1000, 3, 0x22, u64::MAX, 0]);
    let fd = f.ret(41, [2, 2, 0, 0, 0, 0]);
    // To the group 224.0.0.77, out through `vc` (`IP_MULTICAST_IF`).
    let through = [&[0; 8][..], &1002u32.to_le_bytes()].concat();
    f.mem.write(GuestAddr(DATA + 0x200), &through).unwrap();
    assert_eq!(f.ret(54, [fd, 0, 32, DATA + 0x200, 12, 0]), 0);
    let mut to = vec![2, 0, 0x1b, 0x58, 224, 0, 0, 77];
    to.resize(16, 0);
    f.mem.write(GuestAddr(DATA + 0x100), &to).unwrap();
    let counts = |f: &Fixture| {
        let file = f.kernel.files.descriptor(fd).unwrap().file;
        let network = Arc::clone(crate::inet::of(&file).unwrap().network());
        let devices = network.devices();
        let of = |index| devices.by_index(index).unwrap().stats64();
        (of(1002)[1], of(1002)[7], of(1003)[0], of(1003)[6])
    };
    let none = Errno(105).to_syscall_return();
    for (errors, len, gives) in [
        (0u32, 976, 976),
        (0, 977, 977),
        (1, 976, 976),
        (1, 977, none),
        (1, 3000, none),
    ] {
        f.mem
            .write(GuestAddr(DATA + 0x200), &errors.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [fd, 0, 11, DATA + 0x200, 4, 0]), 0);
        let (packets, dropped, came, lost) = counts(&f);
        assert_eq!(f.ret(44, [fd, long, len, 0, DATA + 0x100, 16]), gives);
        let went = u64::from(len == 976);
        let now = (
            packets + went,
            dropped + 1 - went,
            came + went,
            lost + 1 - went,
        );
        assert_eq!(counts(&f), now, "{errors} {len}");
    }
}
/// A device whose IPv6 is turned off leaves its groups, and joins them as it
/// is turned on, each told of with that (`ipv6_mc_down`, `ipv6_mc_up`).
#[test]
fn a_turn_of_a_device_s_ipv6_tells_of_its_groups() {
    let mut f = veth_fixture();
    let hears = f.ret(41, [16, 0x803, 0, 0, 0, 0]);
    // A socket hears the kernel once it has a port.
    f.mem.write(GuestAddr(DATA), &[0; 12]).unwrap();
    f.mem.write(GuestAddr(DATA), &16u16.to_le_bytes()).unwrap();
    assert_eq!(f.ret(49, [hears, DATA, 12, 0, 0, 0]), 0);
    // `RTNLGRP_IPV6_MCADDR`.
    f.mem.write(GuestAddr(DATA), &38u32.to_le_bytes()).unwrap();
    assert_eq!(f.ret(54, [hears, 270, 1, DATA, 4, 0]), 0);
    let at = |f: &mut Fixture, millis: u64| {
        let now = 10_000_000_000 + millis * 1_000_000;
        f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    };
    // Its link-local address joins its solicited-node group.
    at(&mut f, 3_000);
    netlink_replies(&mut f, hears);
    for (text, kind, ms) in [(b"1", 57, 6_000), (b"0", 56, 9_000)] {
        let path = b"/proc/sys/net/ipv6/conf/vb/disable_ipv6\0";
        f.mem.write(GuestAddr(DATA), path).unwrap();
        let fd = f.ret(257, [-100i64 as u64, DATA, 1, 0, 0, 0]);
        f.mem.write(GuestAddr(DATA), text).unwrap();
        assert_eq!(f.ret(1, [fd, DATA, 1, 0, 0, 0]), 1);
        assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
        at(&mut f, ms);
        let told = netlink_replies(&mut f, hears);
        assert!(!told.is_empty(), "{kind}");
        for message in told {
            assert_eq!(
                (message.0, &message.4[4..8]),
                (kind, &1001u32.to_le_bytes()[..])
            );
        }
    }
}
/// An anycast address `va` joins (`IPV6_JOIN_ANYCAST`) takes packets in
/// by its route (`RTN_ANYCAST`), as a local one does
/// (`ip6_rt_get_dev_rcu`): a datagram to it comes to a socket bound to
/// `::`. TCP takes no connection to it and answers no reset
/// (`tcp_v6_conn_request` asks for a local route), so a connect waits,
/// and times out. A join of no device goes to `va`, the device that route
/// goes through. Not joined, or once left, the prefix's route takes them
/// out of `va`, to no neighbour.
#[test]
fn an_anycast_address_takes_datagrams_in_but_no_connection() {
    const START: u64 = 10_000_000_000;
    let mut f = veth_fixture();
    f.host.now.store(START, Ordering::SeqCst);
    let v6 = |f: &Fixture, at: u64, last: u8, port: u16| -> u64 {
        let mut name = vec![10, 0];
        name.extend(port.to_be_bytes());
        name.extend([0; 4]);
        name.extend([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]);
        name.extend([0; 4]);
        f.mem.write(GuestAddr(at), &name).unwrap();
        at
    };
    let any = DATA + 0x500;
    let mut wildcard = vec![10, 0];
    wildcard.extend(4000u16.to_be_bytes());
    wildcard.resize(28, 0);
    f.mem.write(GuestAddr(any), &wildcard).unwrap();
    let r = f.ret(41, [10, 2, 0, 0, 0, 0]);
    assert_eq!(f.ret(49, [r, any, 28, 0, 0, 0]), 0);
    wildcard[3] = 4001u16.to_be_bytes()[1];
    wildcard[2] = 4001u16.to_be_bytes()[0];
    f.mem.write(GuestAddr(any), &wildcard).unwrap();
    let l = f.ret(41, [10, 1 | 0x800, 0, 0, 0, 0]);
    assert_eq!(f.ret(49, [l, any, 28, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [l, 4, 0, 0, 0, 0]), 0);
    let u = f.ret(41, [10, 2, 0, 0, 0, 0]);
    let datagram = |f: &mut Fixture| {
        let to = v6(f, DATA + 0x600, 0x77, 4000);
        assert_eq!(f.ret(44, [u, DATA + 0x400, 2, 0, to, 28]), 2);
        f.ret(45, [r, DATA + 0x800, 16, 0x40, 0, 0])
    };
    let eagain = Errno::EAGAIN.to_syscall_return();
    assert_eq!(datagram(&mut f), eagain);
    // `va` joins 2001:db8::77.
    let s = f.ret(41, [10, 2, 0, 0, 0, 0]);
    let mut request = vec![0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77];
    request.extend(1000u32.to_le_bytes());
    f.mem.write(GuestAddr(DATA + 0x700), &request).unwrap();
    assert_eq!(f.ret(54, [s, 41, 27, DATA + 0x700, 20, 0]), 0);
    assert_eq!(datagram(&mut f), 2);
    let c = f.ret(41, [10, 1 | 0x800, 0, 0, 0, 0]);
    let to = v6(&f, DATA + 0x600, 0x77, 4001);
    assert_eq!(
        f.ret(42, [c, to, 28, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    assert_eq!(f.ret(288, [l, 0, 0, 0x800, 0, 0]), eagain);
    assert_eq!(int_option(&mut f, c, 1, 4).1, 0);
    let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
    let later = START + 132 * 1_000_000_000;
    f.host.now.store(later, Ordering::SeqCst);
    deadlines.run(|| Some(later));
    assert_eq!(int_option(&mut f, c, 1, 4).1, 110);
    assert_eq!(f.ret(288, [l, 0, 0, 0x800, 0, 0]), eagain);
    // A join of no device takes the device the address's anycast route
    // goes through, `va`, not the `lo` a route request answers; another
    // socket joins it there too, and leaves.
    let other = f.ret(41, [10, 2, 0, 0, 0, 0]);
    let mut anywhere = request.clone();
    anywhere[16..].copy_from_slice(&0u32.to_le_bytes());
    f.mem.write(GuestAddr(DATA + 0x780), &anywhere).unwrap();
    assert_eq!(f.ret(54, [other, 41, 27, DATA + 0x780, 20, 0]), 0);
    assert_eq!(f.ret(54, [other, 41, 28, DATA + 0x780, 20, 0]), 0);
    // Left, it goes out again.
    assert_eq!(f.ret(54, [s, 41, 28, DATA + 0x700, 20, 0]), 0);
    assert_eq!(datagram(&mut f), eagain);
}
#[test]
fn a_connecting_socket_takes_no_unreachable_of_less_ttl() {
    connecting_past_unreachables(false);
}
#[test]
fn a_connecting_ipv6_socket_takes_no_unreachable_of_fewer_hops() {
    connecting_past_unreachables(true);
}
fn connecting_past_unreachables(v6: bool) {
    const SECOND: u64 = 1_000_000_000;
    // `IP_MINTTL` or `IPV6_MINHOPCOUNT`.
    const LEAST: [(u64, u64); 2] = [(0, 21), (41, 73)];
    let start = 10 * SECOND;
    let mut f = veth_fixture();
    let connect = |f: &mut Fixture, ttl: u8, least: u8| {
        f.host.now.store(start, Ordering::SeqCst);
        let client = f.ret(41, [if v6 { 10 } else { 2 }, 1 | 0x800, 0, 0, 0, 0]);
        if ttl > 0 {
            hops(f, client, v6, ttl);
        }
        version_option(f, client, v6, LEAST, least);
        // Nobody has 10.0.0.9 or 2001:db8::9.
        let len = if v6 {
            let mut address = [0; 28];
            address[..4].copy_from_slice(&[10, 0, 0x1b, 0x58]);
            address[8..12].copy_from_slice(&[0x20, 1, 0xd, 0xb8]);
            address[23] = 9;
            f.mem.write(GuestAddr(DATA), &address).unwrap();
            28
        } else {
            inet_address(f, DATA, [10, 0, 0, 9], 7000);
            16
        };
        let connected = f.ret(42, [client, DATA, len, 0, 0, 0]);
        assert_eq!(connected, Errno(115).to_syscall_return());
        client
    };
    // Its `SO_ERROR` at `at` milliseconds after the connect.
    let error = |f: &mut Fixture, client: u64, at: u64| {
        let now = start + at * (SECOND / 1000);
        f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
        int_option(f, client, 1, 4)
    };
    // The error goes with the default TTL, 64, whatever the socket's is:
    // what Linux master compares, and v7.0 over IPv6 alone.
    for (ttl, least, taken) in [
        (0, 64, true),
        (0, 65, false),
        (10, 64, true),
        (255, 200, false),
    ] {
        let client = connect(&mut f, ttl, least);
        assert_eq!(error(&mut f, client, 2_999), (0, 0));
        let expected = if taken { 113 } else { 0 };
        assert_eq!(
            error(&mut f, client, 3_000),
            (0, expected),
            "{v6} {ttl} {least}"
        );
        assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    }
    // The SYN of second 4 waits for its neighbour again, and brings
    // another error, which a lower minimum takes.
    let client = connect(&mut f, 0, 65);
    assert_eq!(error(&mut f, client, 3_000), (0, 0));
    version_option(&mut f, client, v6, LEAST, 64);
    assert_eq!(error(&mut f, client, 6_999), (0, 0));
    assert_eq!(error(&mut f, client, 7_000), (0, 113), "{v6}");
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    // Where none is taken, the handshake's tries run out.
    let client = connect(&mut f, 0, 65);
    for at in [3, 7, 14, 22, 38, 70, 130] {
        assert_eq!(error(&mut f, client, at * 1000), (0, 0), "{v6} {at}");
    }
    assert_eq!(error(&mut f, client, 131_000), (0, 110), "{v6}");
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
}
/// What `/proc/net/snmp` and `snmp6` count of ICMP: `InMsgs`, `InErrors`,
/// `InDestUnreachs`, `OutMsgs`, `OutRateLimitGlobal`, `OutRateLimitHost`
/// and `OutDestUnreachs`, then `IcmpMsg`'s lines, and ICMPv6's counts that
/// are not 0, but the sums and what goes of itself as the devices come up
/// (router solicitations and MLD reports).
fn icmp_counts(f: &mut Fixture) -> ([u64; 7], Vec<String>, Vec<String>) {
    let text = read_file(f, b"/proc/net/snmp\0");
    let line = text.lines().rfind(|l| l.starts_with("Icmp:")).unwrap();
    let values: Vec<u64> = line[6..].split(' ').map(|n| n.parse().unwrap()).collect();
    assert_eq!(values.len(), 29);
    let types = text.lines().filter(|l| l.starts_with("IcmpMsg:"));
    let types = types.map(str::to_string).collect();
    let text = read_file(f, b"/proc/net/snmp6\0");
    let six = text.lines().filter_map(|line| {
        let (name, count) = line.strip_prefix("Icmp6")?.split_once('\t')?;
        let name = name.trim_end();
        let left = [
            "Msgs",
            "RouterSolicits",
            "MLDv2Reports",
            "Type133",
            "Type143",
        ];
        (count != "0" && !left.iter().any(|l| name.ends_with(l))).then(|| format!("{name} {count}"))
    });
    (
        [0, 1, 3, 14, 16, 17, 18].map(|at| values[at]),
        types,
        six.collect(),
    )
}
/// Sends a byte from `fd` to `port` of `ip`, whose address it leaves at
/// `DATA + 0x100`.
fn send_to(f: &mut Fixture, fd: u64, ip: &[u8], port: u16) {
    let at = DATA + 0x100;
    let len = if let Ok(ip) = <[u8; 4]>::try_from(ip) {
        inet_address(f, at, ip, port);
        16
    } else {
        let mut address = [0; 28];
        address[0] = 10;
        address[2..4].copy_from_slice(&port.to_be_bytes());
        address[8..24].copy_from_slice(ip);
        f.mem.write(GuestAddr(at), &address).unwrap();
        28
    };
    assert_eq!(f.ret(44, [fd, at, 1, 0, at, len]), 1);
}
const LOOPBACK6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
#[test]
fn icmp_counts_the_loopback_s_port_unreachables() {
    let mut f = network_fixture(&[]);
    assert_eq!(icmp_counts(&mut f), ([0; 7], vec![], vec![]));
    let socket = f.ret(41, [2, 2, 0, 0, 0, 0]);
    let socket6 = f.ret(41, [10, 2, 0, 0, 0, 0]);
    send_to(&mut f, socket, &[127, 0, 0, 1], 7001);
    send_to(&mut f, socket6, &LOOPBACK6, 7001);
    let types = |count: u64| {
        vec![
            "IcmpMsg: InType3 OutType3".to_string(),
            format!("IcmpMsg: {count} {count}"),
        ]
    };
    assert_eq!(
        icmp_counts(&mut f),
        (
            [1, 0, 1, 1, 0, 0, 1],
            types(1),
            [
                "InDestUnreachs 1",
                "OutDestUnreachs 1",
                "InType1 1",
                "OutType1 1"
            ]
            .map(String::from)
            .to_vec()
        )
    );
    // From a socket connected elsewhere, which is not the one the error
    // looks for.
    for (fd, ip) in [(socket, &[127, 0, 0, 1][..]), (socket6, &LOOPBACK6)] {
        let at = DATA + 0x100;
        send_to(&mut f, fd, ip, 7001);
        let len = if ip.len() == 4 { 16 } else { 28 };
        let _ = f.ret(42, [fd, at, len, 0, 0, 0]);
        send_to(&mut f, fd, ip, 7002);
    }
    assert_eq!(
        icmp_counts(&mut f),
        (
            [3, 1, 3, 3, 0, 0, 3],
            types(3),
            [
                "InErrors 1",
                "InDestUnreachs 3",
                "OutDestUnreachs 3",
                "InType1 3",
                "OutType1 3"
            ]
            .map(String::from)
            .to_vec()
        )
    );
}
#[test]
fn each_namespace_counts_its_own_side_of_icmp() {
    let mut f = Fixture::new();
    f.host.now.store(10_000_000_000, Ordering::SeqCst);
    let (ns_a, ns_b) = pair_of_namespaces(&mut f);
    let both = |f: &mut Fixture| {
        [ns_a, ns_b].map(|ns| {
            enter(f, ns);
            icmp_counts(f)
        })
    };
    enter(&mut f, ns_a);
    let socket = f.ret(41, [2, 2, 0, 0, 0, 0]);
    let socket6 = f.ret(41, [10, 2, 0, 0, 0, 0]);
    // B's bucket for A's address lets six go at once.
    for _ in 0..8 {
        send_to(&mut f, socket, &[10, 0, 0, 2], 7001);
    }
    send_to(&mut f, socket6, &documentation(2), 7001);
    let [a, b] = both(&mut f);
    assert_eq!(a.0, [6, 0, 6, 0, 0, 0, 0]);
    assert_eq!(a.1, ["IcmpMsg: InType3", "IcmpMsg: 6"]);
    assert_eq!(b.0, [0, 0, 0, 6, 0, 2, 6]);
    assert_eq!(b.1, ["IcmpMsg: OutType3", "IcmpMsg: 6"]);
    // A asks for B's address, and B answers it.
    assert_eq!(
        a.2,
        [
            "InDestUnreachs 1",
            "InNeighborAdvertisements 1",
            "OutNeighborSolicits 1",
            "InType1 1",
            "InType136 1",
            "OutType135 1"
        ]
    );
    assert_eq!(
        b.2,
        [
            "InNeighborSolicits 1",
            "OutDestUnreachs 1",
            "OutNeighborAdvertisements 1",
            "InType135 1",
            "OutType1 1",
            "OutType136 1"
        ]
    );
}
#[test]
fn icmp_counts_the_errors_of_neighbours_that_give_up() {
    const SECOND: u64 = 1_000_000_000;
    let start = 10 * SECOND;
    let wait = |f: &mut Fixture, seconds: u64| {
        let now = start + seconds * SECOND;
        f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    };
    // A datagram's error finds its socket, unless that has closed.
    for closed in [false, true] {
        let mut f = veth_fixture();
        f.host.now.store(start, Ordering::SeqCst);
        let socket = f.ret(41, [2, 2, 0, 0, 0, 0]);
        send_to(&mut f, socket, &[10, 0, 0, 9], 7001);
        if closed {
            assert_eq!(f.ret(3, [socket, 0, 0, 0, 0, 0]), 0);
        }
        wait(&mut f, 2);
        assert_eq!(icmp_counts(&mut f).0, [0; 7]);
        wait(&mut f, 3);
        let unheard = u64::from(closed);
        assert_eq!(icmp_counts(&mut f).0, [1, unheard, 1, 1, 0, 0, 1]);
    }
    // A connect's, one for the one SYN that waits: it ends it, or, with a
    // lower TTL than it takes, does not.
    for least in [64, 65] {
        let mut f = veth_fixture();
        f.host.now.store(start, Ordering::SeqCst);
        let client = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
        version_option(&mut f, client, false, [(0, 21), (41, 73)], least);
        inet_address(&f, DATA, [10, 0, 0, 9], 7000);
        let connected = f.ret(42, [client, DATA, 16, 0, 0, 0]);
        assert_eq!(connected, Errno(115).to_syscall_return());
        wait(&mut f, 3);
        assert_eq!(icmp_counts(&mut f).0, [1, 0, 1, 1, 0, 0, 1], "{least}");
    }
}
/// Connections made while a neighbour nobody answers for is resolving fail
/// with it, 3 seconds after its first probe, whatever sent that; one made
/// after begins it again. One that takes no notice of the error
/// (`IP_MINTTL`, `IPV6_MINHOPCOUNT`) goes on, and its next SYN begins the
/// neighbour again for the connections that come then.
#[test]
fn connections_fail_together_with_their_neighbour() {
    const MILLI: u64 = 1_000_000;
    const START: u64 = 10_000 * MILLI;
    for v6 in [false, true] {
        let mut f = Fixture::new();
        *f.host.random.lock().unwrap() = Some(0);
        let (ns_a, _) = pair_of_namespaces(&mut f);
        enter(&mut f, ns_a);
        let at = |f: &mut Fixture, millis: u64| {
            let now = START + millis * MILLI;
            f.host.now.store(now, Ordering::SeqCst);
            let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
            deadlines.run(|| Some(now));
        };
        at(&mut f, 0);
        // A's loopback is up, for the host unreachable to come.
        let route = f.ret(41, [16, 3, 0, 0, 0, 0]);
        let lo = [0u32, 1, 1, 1].map(u32::to_le_bytes).concat();
        let len = netlink_request(&f, DATA, 16, 0x405, 1, &lo);
        assert_eq!(f.ret(44, [route, DATA, len, 0, 0, 0]), len);
        assert_eq!(netlink_replies(&mut f, route)[0].4[..4], [0; 4]);
        let name = |f: &mut Fixture, last: u8| {
            let mut name = [0u8; 28];
            if v6 {
                name[..4].copy_from_slice(&[10, 0, 0, 9]);
                name[8..24].copy_from_slice(&documentation(last));
            } else {
                name[..8].copy_from_slice(&[2, 0, 0, 9, 10, 0, 0, last]);
            }
            f.mem.write(GuestAddr(DATA + 0x200), &name).unwrap();
            if v6 { 28 } else { 16 }
        };
        let family = if v6 { 10 } else { 2 };
        let connect = |f: &mut Fixture, last: u8, deaf: bool| {
            let fd = f.ret(41, [family, 1 | 0x800, 0, 0, 0, 0]);
            if deaf {
                version_option(f, fd, v6, [(0, 21), (41, 73)], 255);
            }
            let size = name(f, last);
            let r = f.ret(42, [fd, DATA + 0x200, size, 0, 0, 0]);
            assert_eq!(r, Errno(115).to_syscall_return());
            fd
        };
        let datagram = |f: &mut Fixture, last: u8| {
            let fd = f.ret(41, [family, 2, 0, 0, 0, 0]);
            let size = name(f, last);
            assert_eq!(f.ret(44, [fd, DATA, 1, 0, DATA + 0x200, size]), 1);
        };
        let error = |f: &mut Fixture, fd: u64| int_option(f, fd, 1, 4);

        // By a connection, by a datagram, and by a SYN sent again.
        let first = connect(&mut f, 9, false);
        datagram(&mut f, 7);
        at(&mut f, 500);
        datagram(&mut f, 8);
        let deaf = connect(&mut f, 7, true);
        at(&mut f, 2_000);
        let second = connect(&mut f, 9, false);
        let third = connect(&mut f, 8, false);
        at(&mut f, 2_999);
        assert_eq!(error(&mut f, first), (0, 0), "{v6}");
        assert_eq!(error(&mut f, second), (0, 0), "{v6}");
        at(&mut f, 3_000);
        assert_eq!(error(&mut f, first), (0, 113), "{v6}");
        assert_eq!(error(&mut f, second), (0, 113), "{v6}");
        at(&mut f, 3_499);
        assert_eq!(error(&mut f, third), (0, 0), "{v6}");
        at(&mut f, 3_500);
        assert_eq!(error(&mut f, third), (0, 113), "{v6}");
        // Its neighbour failed: it begins again.
        let again = connect(&mut f, 9, false);
        at(&mut f, 5_000);
        // The deaf one's SYN of 3.5 seconds began this one's.
        let joins = connect(&mut f, 7, false);
        at(&mut f, 6_499);
        assert_eq!(error(&mut f, again), (0, 0), "{v6}");
        assert_eq!(error(&mut f, joins), (0, 0), "{v6}");
        at(&mut f, 6_500);
        assert_eq!(error(&mut f, again), (0, 113), "{v6}");
        assert_eq!(error(&mut f, joins), (0, 113), "{v6}");
        assert_eq!(error(&mut f, deaf), (0, 0), "{v6}");
    }
}
/// Two namespaces ([`pair_of_namespaces`]) at 10 seconds, A's loopback up,
/// for what waits for a neighbour that nobody has at first.
struct Waiting {
    f: Fixture,
    ns_a: u64,
    ns_b: u64,
    v6: bool,
}
impl Waiting {
    fn new(v6: bool) -> Self {
        Self::of(Fixture::new(), v6)
    }
    fn of(mut f: Fixture, v6: bool) -> Self {
        *f.host.random.lock().unwrap() = Some(0);
        let (ns_a, ns_b) = pair_of_namespaces(&mut f);
        enter(&mut f, ns_a);
        let mut this = Self { f, ns_a, ns_b, v6 };
        this.request(16, &[0u32, 1, 1, 1].map(u32::to_le_bytes).concat());
        this.at(0);
        this
    }
    /// Runs what is due `millis` after the start.
    fn at(&mut self, millis: u64) {
        let now = 10_000_000_000 + millis * 1_000_000;
        self.f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&self.f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    }
    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = (4 + value.len() as u16).to_le_bytes().to_vec();
        out.extend(kind.to_le_bytes());
        out.extend(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }
    fn request(&mut self, kind: u16, payload: &[u8]) {
        let f = &mut self.f;
        let fd = f.ret(41, [16, 3, 0, 0, 0, 0]);
        let len = netlink_request(f, DATA, kind, 0x405, 1, payload);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        assert_eq!(netlink_replies(f, fd)[0].4[..4], [0; 4], "{kind}");
        assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
    }
    fn ip(&self, last: u8) -> Vec<u8> {
        if self.v6 {
            documentation(last).to_vec()
        } else {
            vec![10, 0, 0, last]
        }
    }
    fn family(&self) -> u8 {
        if self.v6 { 10 } else { 2 }
    }
    /// An address on neither end's subnet.
    fn far(&self) -> Vec<u8> {
        let mut ip = self.ip(9);
        ip[if self.v6 { 5 } else { 1 }] = 9;
        ip
    }
    /// Adds A's route to [`Self::far`] through `last`, or deletes it.
    fn route(&mut self, last: u8, adds: bool) {
        self.route_by(Some(last), adds);
    }
    /// [`Self::route`], or with no `last` one through `lo`.
    fn route_by(&mut self, last: Option<u8>, adds: bool) {
        let bits = if self.v6 { 128 } else { 32 };
        let mut route = vec![self.family(), bits, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
        route.extend(Self::attribute(1, &self.far()));
        if let Some(last) = last {
            route.extend(Self::attribute(5, &self.ip(last)));
        }
        let device = if last.is_some() { 1000u32 } else { 1 };
        route.extend(Self::attribute(4, &device.to_le_bytes()));
        self.request(if adds { 24 } else { 25 }, &route);
    }
    /// B has `last` too, and listens on port 9.
    fn answers(&mut self, last: u8) {
        let ip = self.ip(last);
        self.has(&ip);
        self.listens(&ip);
    }
    /// B has `ip` too.
    fn has(&mut self, ip: &[u8]) {
        enter(&mut self.f, self.ns_b);
        let mut address = vec![self.family(), if self.v6 { 64 } else { 24 }, 2, 0];
        address.extend(1001u32.to_le_bytes());
        address.extend(Self::attribute(2, ip));
        self.request(20, &address);
        enter(&mut self.f, self.ns_a);
    }
    /// B listens on port 9 of its `ip`.
    fn listens(&mut self, ip: &[u8]) {
        self.listens_for(ip, 8);
    }
    /// [`Self::listens`] with `backlog`.
    fn listens_for(&mut self, ip: &[u8], backlog: u64) {
        enter(&mut self.f, self.ns_b);
        let size = self.name_of(ip);
        let family = u64::from(self.family());
        let listener = self.f.ret(41, [family, 1 | 0x800, 0, 0, 0, 0]);
        let f = &mut self.f;
        assert_eq!(f.ret(49, [listener, DATA + 0x200, size, 0, 0, 0]), 0);
        assert_eq!(f.ret(50, [listener, backlog, 0, 0, 0, 0]), 0);
        enter(&mut self.f, self.ns_a);
    }
    /// A's neighbour `last` is at an address nothing has, for good.
    fn misplaced(&mut self, last: u8) {
        let mut neighbour = vec![self.family(), 0, 0, 0];
        neighbour.extend(1000i32.to_le_bytes());
        neighbour.extend([0x80, 0, 0, 0]);
        neighbour.extend(Self::attribute(1, &self.ip(last)));
        neighbour.extend(Self::attribute(2, &[2, 0, 0, 0, 0, last]));
        self.request(28, &neighbour);
    }
    /// The network of `fd`, a socket of A's.
    fn network(&self, fd: u64) -> Arc<crate::inet::Network> {
        let file = self.f.kernel.files.descriptor(fd).unwrap().file;
        Arc::clone(crate::inet::of(&file).unwrap().network())
    }
    fn key(&self, last: u8) -> core::net::IpAddr {
        match <[u8; 4]>::try_from(self.ip(last)) {
            Ok(ip) => ip.into(),
            Err(ip) => <[u8; 16]>::try_from(ip).unwrap().into(),
        }
    }
    /// Another thread finds A's neighbour `last`, at an address nothing
    /// has, now, and `tells` those that wait for it, or not yet. A system
    /// call would run what is due as it ends. `fd` is any socket of A's.
    fn resolves(&mut self, fd: u64, last: u8, tells: bool) {
        self.resolves_to(fd, last, [2, 0, 0, 0, 0, last], tells);
    }
    /// [`Self::resolves`], at the address `mac`.
    fn resolves_to(&mut self, fd: u64, last: u8, mac: [u8; 6], tells: bool) {
        let (network, ip) = (self.network(fd), self.key(last));
        let now = self.f.host.now.load(Ordering::SeqCst);
        let events = network.addresses().neigh_learn(1000, ip, mac, now);
        assert_eq!(events.len(), 1);
        if tells {
            network.send_waiting(&events);
        }
    }
    fn name(&mut self, last: u8) -> u64 {
        self.name_of(&self.ip(last))
    }
    fn name_of(&mut self, ip: &[u8]) -> u64 {
        let mut name = [0u8; 28];
        let at = if self.v6 { 8 } else { 4 };
        name[..4].copy_from_slice(&[self.family(), 0, 0, 9]);
        name[at..at + ip.len()].copy_from_slice(ip);
        self.f.mem.write(GuestAddr(DATA + 0x200), &name).unwrap();
        if self.v6 { 28 } else { 16 }
    }
    /// A nonblocking connection to `last`, with the lowest TTL `least`.
    fn connect(&mut self, last: u8, least: u8) -> u64 {
        self.connect_to(&self.ip(last), least)
    }
    fn connect_to(&mut self, ip: &[u8], least: u8) -> u64 {
        let family = u64::from(self.family());
        let fd = self.f.ret(41, [family, 1 | 0x800, 0, 0, 0, 0]);
        self.takes_from(fd, least);
        let size = self.name_of(ip);
        let r = self.f.ret(42, [fd, DATA + 0x200, size, 0, 0, 0]);
        assert_eq!(r, Errno(115).to_syscall_return());
        fd
    }
    /// `IP_MINTTL` or `IPV6_MINHOPCOUNT`.
    fn takes_from(&mut self, fd: u64, least: u8) {
        version_option(&mut self.f, fd, self.v6, [(0, 21), (41, 73)], least);
    }
    fn datagram(&mut self, last: u8) {
        let family = u64::from(self.family());
        let fd = self.f.ret(41, [family, 2, 0, 0, 0, 0]);
        let size = self.name(last);
        let r = self.f.ret(44, [fd, DATA, 1, 0, DATA + 0x200, size]);
        assert_eq!(r, 1);
    }
    /// The socket's `SO_ERROR`, and whether it is connected.
    fn state(&mut self, fd: u64) -> (i32, bool) {
        let f = &mut self.f;
        f.mem
            .write(GuestAddr(DATA + 0x300), &28u32.to_le_bytes())
            .unwrap();
        let peer = f.ret(52, [fd, DATA + 0x200, DATA + 0x300, 0, 0, 0]);
        (int_option(f, fd, 1, 4).1, peer == 0)
    }
}
/// The SYN that waits for a neighbour goes once that resolves, as
/// `__neigh_update` sends what waits: it opens the connection, or is lost,
/// which brings no host unreachable, only the end of its tries.
#[test]
fn a_syn_goes_once_its_neighbour_resolves() {
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        // Datagrams ask first, so that the connections wait 0.4 seconds.
        t.datagram(9);
        t.datagram(8);
        t.at(2_600);
        let opens = t.connect(9, 0);
        let lost = t.connect(8, 0);
        t.at(2_700);
        t.answers(9);
        t.datagram(9);
        t.misplaced(8);
        t.at(2_700);
        assert_eq!(t.state(opens), (0, true), "{v6}");
        assert_eq!(t.state(lost), (0, false), "{v6}");
        t.at(100_000);
        assert_eq!(t.state(lost), (0, false), "{v6}");
        t.at(2_600 + 131_000);
        assert_eq!(t.state(lost), (110, false), "{v6}");
    }
}
/// The SYN sent again after a host unreachable the socket took no notice of
/// goes where its neighbour is valid by then: it opens the connection, or
/// is lost, and no host unreachable comes for it.
#[test]
fn a_syn_sent_again_goes_where_its_neighbour_resolved() {
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        let opens = t.connect(9, 255);
        let lost = t.connect(8, 255);
        t.at(3_200);
        for fd in [opens, lost] {
            assert_eq!(t.state(fd), (0, false), "{v6}");
            t.takes_from(fd, 0);
        }
        t.answers(9);
        t.misplaced(8);
        t.at(3_999);
        assert_eq!(t.state(opens), (0, false), "{v6}");
        t.at(4_000);
        assert_eq!(t.state(opens), (0, true), "{v6}");
        t.at(100_000);
        assert_eq!(t.state(lost), (0, false), "{v6}");
        t.at(131_000);
        assert_eq!(t.state(lost), (110, false), "{v6}");
    }
}
/// An IPv6 SYN sent again by another hop, where it is lost, or by no route,
/// waits no more for the neighbour that gave up: no host unreachable comes.
#[test]
fn a_syn_sent_again_elsewhere_leaves_the_neighbour_that_gave_up() {
    for elsewhere in [true, false] {
        let mut t = Waiting::new(true);
        let route = |last: u8| {
            let mut far = documentation(0);
            far[5] = 9;
            let mut route = vec![10, 64, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
            route.extend(Waiting::attribute(1, &far));
            route.extend(Waiting::attribute(5, &documentation(last)));
            route.extend(Waiting::attribute(4, &1000u32.to_le_bytes()));
            route
        };
        t.misplaced(4);
        t.request(24, &route(3));
        let fd = t.f.ret(41, [10, 1 | 0x800, 0, 0, 0, 0]);
        t.takes_from(fd, 255);
        let mut name = [0u8; 28];
        name[..4].copy_from_slice(&[10, 0, 0, 9]);
        name[8..24].copy_from_slice(&documentation(9));
        name[13] = 9;
        t.f.mem.write(GuestAddr(DATA + 0x200), &name).unwrap();
        let r = t.f.ret(42, [fd, DATA + 0x200, 28, 0, 0, 0]);
        assert_eq!(r, Errno(115).to_syscall_return());
        t.at(3_200);
        assert_eq!(t.state(fd), (0, false));
        t.takes_from(fd, 0);
        t.request(25, &route(3));
        if elsewhere {
            t.request(24, &route(4));
        }
        t.at(100_000);
        assert_eq!(t.state(fd), (0, false), "{elsewhere}");
        t.at(131_000);
        assert_eq!(t.state(fd), (110, false), "{elsewhere}");
    }
}
/// The SYN that waited goes to the neighbour it waited for, whatever its
/// route is by then.
#[test]
fn a_syn_goes_to_the_gateway_it_waited_for() {
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        let far = t.far();
        t.has(&far);
        t.listens(&far);
        t.route(3, true);
        let fd = t.connect_to(&far, 0);
        t.at(500);
        t.route(3, false);
        t.route(4, true);
        t.answers(3);
        t.datagram(3);
        t.at(500);
        assert_eq!(t.state(fd), (0, true), "{v6}");
    }
}
/// After a host unreachable the socket took no notice of, each SYN sent
/// again looks for a route, though the last found none.
#[test]
fn a_syn_sent_again_finds_the_route_that_came_back() {
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        let far = t.far();
        t.has(&far);
        t.listens(&far);
        t.route(3, true);
        let fd = t.connect_to(&far, 255);
        t.at(3_200);
        t.takes_from(fd, 0);
        t.route(3, false);
        t.at(4_500);
        t.route(2, true);
        t.at(4_999);
        assert_eq!(t.state(fd), (0, false), "{v6}");
        t.at(5_000);
        assert_eq!(t.state(fd), (0, true), "{v6}");
    }
}
/// A SYN lost past a neighbour is sent again by its route then: by another
/// gateway, to the neighbour's new address, once a route has come back, and
/// after a host unreachable the socket took no notice of too. Each timeout
/// counts, and each SYN sent again that had a route.
#[test]
fn a_lost_syn_is_sent_again_by_its_route_then() {
    const RETRANS_SEGS: usize = 7;
    for v6 in [false, true] {
        for case in ["gateway", "neighbour", "no route", "after an error"] {
            let mut t = Waiting::new(v6);
            let far = t.far();
            t.has(&far);
            t.listens(&far);
            t.route(3, true);
            let late = case == "after an error";
            if !late {
                t.misplaced(3);
            }
            let fd = t.connect_to(&far, if late { 255 } else { 0 });
            let (opens, sent) = match case {
                "gateway" => {
                    t.at(500);
                    t.route(3, false);
                    t.route(2, true);
                    (1_000, 1)
                }
                "neighbour" => {
                    t.at(500);
                    let mut neighbour = vec![t.family(), 0, 0, 0];
                    neighbour.extend(1000i32.to_le_bytes());
                    neighbour.extend([0; 4]);
                    neighbour.extend(Waiting::attribute(1, &t.ip(3)));
                    t.request(29, &neighbour);
                    let ip = t.ip(3);
                    t.has(&ip);
                    (1_000, 1)
                }
                "no route" => {
                    t.at(500);
                    t.route(3, false);
                    t.at(2_500);
                    t.route(2, true);
                    (3_000, 1)
                }
                _ => {
                    t.at(3_200);
                    t.takes_from(fd, 0);
                    t.misplaced(3);
                    t.at(4_500);
                    t.route(3, false);
                    t.route(2, true);
                    (5_000, 2)
                }
            };
            t.at(opens - 1);
            assert_eq!(t.state(fd), (0, false), "{v6} {case}");
            t.at(opens);
            assert_eq!(t.state(fd), (0, true), "{v6} {case}");
            let counts = (
                tcp_counts(&mut t.f)[RETRANS_SEGS],
                tcp_ext(&mut t.f, "TCPTimeouts"),
            );
            assert_eq!(counts, (sent, opens / 1000), "{v6} {case}");
        }
    }
}
/// A SYN into a route through `lo`, which IPv4 loses and IPv6 rejects
/// (ICMPv6's no route), goes by its route then as it is sent again; and one
/// sent again into such a route meets the same there.
#[test]
fn a_syn_sent_again_leaves_a_route_through_lo_or_takes_it() {
    const RETRANS_SEGS: usize = 7;
    for v6 in [false, true] {
        for leaves in [true, false] {
            let mut t = Waiting::new(v6);
            let far = t.far();
            t.has(&far);
            t.listens(&far);
            t.misplaced(3);
            let (first, then) = if leaves {
                (None, Some(2))
            } else {
                (Some(3), None)
            };
            t.route_by(first, true);
            let fd = t.connect_to(&far, 0);
            t.at(500);
            t.route_by(first, false);
            t.route_by(then, true);
            t.at(999);
            assert!(!t.state(fd).1, "{v6} {leaves}");
            t.at(1_000);
            let state = match (leaves, v6) {
                (true, _) => (0, true),
                (false, true) => (101, false),
                (false, false) => (0, false),
            };
            assert_eq!(t.state(fd), state, "{v6} {leaves}");
            assert_eq!(tcp_counts(&mut t.f)[RETRANS_SEGS], 1, "{v6} {leaves}");
        }
    }
}
/// A timer that runs late counts each timeout once: those after the SYN
/// that waited has gone are the listener's full queue's.
#[test]
fn a_late_timer_counts_each_timeout_once() {
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        let fd = t.connect(9, 0);
        t.at(750);
        let ip = t.ip(9);
        t.has(&ip);
        t.listens_for(&ip, 0);
        // One of B's own, through its loopback, takes the queue's place.
        enter(&mut t.f, t.ns_b);
        t.request(16, &[0u32, 1, 1, 1].map(u32::to_le_bytes).concat());
        let size = t.name(9);
        let family = u64::from(t.family());
        let own = t.f.ret(41, [family, 1 | 0x800, 0, 0, 0, 0]);
        t.f.ret(42, [own, DATA + 0x200, size, 0, 0, 0]);
        assert_eq!(t.state(own), (0, true), "{v6}");
        enter(&mut t.f, t.ns_a);
        // Another thread finds the neighbour: a system call of this one
        // would run what is due as it ends.
        let file = t.f.kernel.files.descriptor(fd).unwrap().file;
        let network = Arc::clone(crate::inet::of(&file).unwrap().network());
        drop(file);
        let now = t.f.host.now.load(Ordering::SeqCst);
        if v6 {
            let ip = <[u8; 16]>::try_from(ip).unwrap();
            network.nd_resolve(1000, ip.into(), now);
        } else {
            let ip = <[u8; 4]>::try_from(ip).unwrap();
            network.arp_resolve(1000, ip.into(), now);
        }
        t.at(2_500);
        assert_eq!(t.state(fd), (0, false), "{v6}");
        assert_eq!(tcp_ext(&mut t.f, "TCPTimeouts"), 2, "{v6}");
        enter(&mut t.f, t.ns_b);
        // As it came, and as it was sent again twice.
        assert_eq!(tcp_ext(&mut t.f, "ListenOverflows"), 3, "{v6}");
    }
}
/// A timer that runs late still sends the tries that came due after the SYN
/// that waited went, by their route then, before the connection times out.
#[test]
fn a_late_timer_sends_the_tries_after_the_syn_that_waited() {
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        let far = t.far();
        t.has(&far);
        t.listens(&far);
        t.route(3, true);
        let fd = t.connect_to(&far, 0);
        t.at(500);
        t.route(3, false);
        t.route(4, true);
        t.answers(4);
        t.at(750);
        // It resolves to an address nothing has: that SYN is lost.
        t.resolves(fd, 3, true);
        t.at(131_500);
        assert_eq!(t.state(fd), (0, true), "{v6}");
    }
}
/// A neighbour a late try asks for keeps the handshake no longer than its
/// tries last.
#[test]
fn a_late_try_does_not_put_off_the_end_of_the_handshake() {
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        let far = t.far();
        t.misplaced(3);
        t.route(3, true);
        let fd = t.connect_to(&far, 0);
        t.route(3, false);
        t.route(4, true);
        t.at(130_000);
        assert_eq!(t.state(fd), (0, false), "{v6}");
        t.at(130_999);
        assert_eq!(t.state(fd), (0, false), "{v6}");
        t.at(131_000);
        assert_eq!(t.state(fd), (110, false), "{v6}");
    }
}
/// A neighbour that resolved in time counts though the thread that found it
/// has yet to tell the connections as their time is up.
#[test]
fn a_neighbour_that_resolved_in_time_is_not_unreachable() {
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        let fd = t.connect(9, 0);
        t.at(2_900);
        t.resolves(fd, 9, false);
        t.at(3_000);
        // The SYN went, to an address nothing has.
        assert_eq!(t.state(fd), (0, false), "{v6}");
        t.at(131_000);
        assert_eq!(t.state(fd), (110, false), "{v6}");
    }
}
/// The same with a datagram that uses the neighbour after its time was up,
/// before the connections are told.
#[test]
fn a_neighbour_used_since_it_resolved_is_not_unreachable() {
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        let fd = t.connect(9, 0);
        t.at(2_900);
        t.resolves(fd, 9, false);
        let now = 13_000_000_000;
        t.f.host.now.store(now, Ordering::SeqCst);
        let (network, ip) = (t.network(fd), t.key(9));
        let (to, ..) = network.addresses().neigh_output(1000, ip, None, now);
        assert!(to.is_some());
        t.at(3_000);
        assert_eq!(t.state(fd), (0, false), "{v6}");
    }
}
/// A SYN whose neighbour resolved went then, though its connection is told
/// later: no timeout after that counts, however late the timer runs.
#[test]
fn a_neighbour_that_resolved_unheard_brings_no_timeout() {
    for (v6, timer) in [(false, 1_000), (false, 3_000), (true, 1_000), (true, 3_000)] {
        let mut t = Waiting::new(v6);
        let fd = t.connect(9, 0);
        t.at(750);
        t.answers(9);
        let network = t.network(fd);
        // B's end is 1001.
        let there = {
            let devices = network.devices();
            let veth = devices.by_index(1000).and_then(|d| d.veth.as_ref());
            let peer = veth.and_then(|v| v.peer.as_ref()).unwrap();
            peer.network.upgrade().unwrap()
        };
        let mac = |d: &crate::netdev::Device| d.veth.as_ref().map(|v| v.mac);
        let mac = there.devices().by_index(1001).and_then(mac).unwrap();
        t.resolves_to(fd, 9, mac, false);
        t.at(timer);
        assert_eq!(t.state(fd), (0, true), "{v6} {timer}");
        assert_eq!(tcp_ext(&mut t.f, "TCPTimeouts"), 0, "{v6} {timer}");
    }
}
/// The last SYN went with the neighbour that gave up: one that resolves
/// after sends nothing.
#[test]
fn a_dropped_syn_does_not_go_once_its_neighbour_resolves() {
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        let fd = t.connect(9, 255);
        // The last SYN goes at 67 seconds.
        t.at(71_000);
        t.takes_from(fd, 0);
        t.answers(9);
        t.datagram(9);
        t.at(130_999);
        assert_eq!(t.state(fd), (0, false), "{v6}");
        t.at(131_000);
        assert_eq!(t.state(fd), (110, false), "{v6}");
    }
}
/// A reset with less TTL than the socket takes ends nothing: its SYN goes
/// again, to a listener that has come by then.
#[test]
fn a_reset_of_too_low_a_ttl_leaves_the_connection_trying() {
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        let fd = t.connect(9, 255);
        t.at(3_200);
        let ip = t.ip(9);
        t.has(&ip);
        t.at(4_000);
        assert_eq!(t.state(fd), (0, false), "{v6}");
        t.takes_from(fd, 0);
        t.listens(&ip);
        t.at(5_000);
        assert_eq!(t.state(fd), (0, true), "{v6}");
    }
}
/// One SYN waits for a neighbour nobody has, though its timer runs at 1, 2
/// and 3 seconds: one host unreachable goes for it, and comes back but with
/// the loopback down, where the connection goes on. The SYN sent again at 4
/// seconds waits as the first did, and goes once the neighbour resolves.
#[test]
fn one_syn_waits_for_its_neighbour_and_brings_one_unreachable() {
    const RETRANS_SEGS: usize = 7;
    for (v6, up) in [(false, true), (true, true), (false, false), (true, false)] {
        let mut t = Waiting::new(v6);
        if !up {
            t.request(16, &[0u32, 1, 0, 1].map(u32::to_le_bytes).concat());
        }
        let fd = t.connect(9, 0);
        let counted = |t: &mut Waiting| {
            let six = icmp_counts(&mut t.f).2;
            let of = |name: &str| {
                let line = six.iter().find_map(|line| line.strip_prefix(name));
                line.map_or(0, |count| count.trim().parse().unwrap())
            };
            let four = icmp_counts(&mut t.f).0;
            let [sent, came]: [u64; 2] = if v6 {
                ["OutDestUnreachs", "InDestUnreachs"].map(of)
            } else {
                [four[6], four[2]]
            };
            let sent_again = tcp_counts(&mut t.f)[RETRANS_SEGS];
            [sent, came, sent_again, tcp_ext(&mut t.f, "TCPTimeouts")]
        };
        t.at(2_999);
        assert_eq!(counted(&mut t), [0, 0, 0, 2], "{v6} {up}");
        t.at(3_000);
        assert_eq!(counted(&mut t), [1, u64::from(up), 0, 3], "{v6} {up}");
        if up {
            assert_eq!(t.state(fd), (113, false), "{v6}");
            continue;
        }
        assert_eq!(t.state(fd), (0, false), "{v6}");
        t.at(4_500);
        assert_eq!(counted(&mut t), [1, 0, 1, 4], "{v6}");
        t.answers(9);
        t.datagram(9);
        t.at(4_500);
        assert_eq!(t.state(fd), (0, true), "{v6}");
    }
}
/// What joins the wait for a neighbour asks nothing of its own: one ARP
/// request or neighbour solicitation goes for all.
#[test]
fn a_neighbour_is_asked_for_once() {
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        let sent = |t: &mut Waiting| device(&mut t.f, t.ns_a, "va")[3];
        let before = sent(&mut t);
        t.datagram(9);
        t.datagram(9);
        t.connect(9, 0);
        assert_eq!(sent(&mut t) - before, 1, "{v6}");
    }
}
/// A request that uses a neighbour (`NTF_USE`) asks for it as a packet
/// does: once while it is not resolved, and a peer that answers learns who
/// asked.
#[test]
fn a_request_that_uses_a_neighbour_asks_for_it() {
    const NTF_USE: u8 = 1;
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        // The ends' link-local addresses are there.
        t.at(5000);
        let family = t.family();
        let kinds = |t: &mut Waiting, ns: u64| {
            enter(&mut t.f, ns);
            let fd = t.f.ret(41, [16, 3, 0, 0, 0, 0]);
            let mut all = vec![family];
            all.resize(12, 0);
            let len = netlink_request(&t.f, DATA, 30, 0x301, 1, &all);
            assert_eq!(t.f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
            let found = netlink_replies(&mut t.f, fd);
            enter(&mut t.f, t.ns_a);
            found.iter().filter(|reply| reply.0 == 28).count()
        };
        let uses = |t: &mut Waiting, last: u8| {
            let mut neighbour = vec![family, 0, 0, 0];
            neighbour.extend(1000i32.to_le_bytes());
            neighbour.extend([0, 0, NTF_USE, 0]);
            neighbour.extend(Waiting::attribute(1, &t.ip(last)));
            t.request(28, &neighbour);
        };
        let (ns_a, ns_b) = (t.ns_a, t.ns_b);
        let (here, there) = (kinds(&mut t, ns_a), kinds(&mut t, ns_b));
        uses(&mut t, 2);
        assert!(kinds(&mut t, ns_b) > there, "{v6}");
        if v6 {
            // Nobody has it: its solicitation, to its group.
            let sent = device(&mut t.f, ns_a, "va")[3];
            uses(&mut t, 9);
            uses(&mut t, 9);
            assert_eq!(device(&mut t.f, ns_a, "va")[3] - sent, 1);
            // ::2 and ::9, and their groups.
            assert_eq!(kinds(&mut t, ns_a) - here, 4);
        }
    }
}
/// 2001:db8::`last`.
fn documentation(last: u8) -> [u8; 16] {
    [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]
}
/// Two new network namespaces, A and B, with a veth pair, up: `va` (1000),
/// 10.0.0.1 and 2001:db8::1, in A, and `vb` (1001), 10.0.0.2 and
/// 2001:db8::2, in B.
fn pair_of_namespaces(f: &mut Fixture) -> (u64, u64) {
    let namespace = |f: &mut Fixture| {
        assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
        f.mem
            .write(GuestAddr(DATA), b"/proc/self/ns/net\0")
            .unwrap();
        let ns = f.ret(257, [-100i64 as u64, DATA, 0, 0, 0, 0]);
        let route = f.ret(41, [16, 3, 0, 0, 0, 0]);
        assert!(ns < 1024 && route < 1024, "{ns:#x} {route:#x}");
        (ns, route)
    };
    let attribute = |kind: u16, value: &[u8]| {
        let mut out = (4 + value.len() as u16).to_le_bytes().to_vec();
        out.extend(kind.to_le_bytes());
        out.extend(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    };
    let link = |index: u32, flags: u32| {
        let words = [0, index, flags, flags];
        words.map(u32::to_le_bytes).concat()
    };
    let request = |f: &mut Fixture, fd: u64, kind: u16, payload: &[u8]| {
        // `NLM_F_REQUEST`, `NLM_F_ACK` and `NLM_F_CREATE`.
        let len = netlink_request(f, DATA, kind, 0x405, 1, payload);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        let replies = netlink_replies(f, fd);
        assert_eq!(replies[0].4[..4], [0; 4], "{kind}");
    };
    let (ns_b, route_b) = namespace(f);
    let (ns_a, route_a) = namespace(f);
    // va, 10.0.0.1, here in A and its peer vb, 10.0.0.2, in B.
    let mut peer = link(1001, 0);
    peer.extend(attribute(3, b"vb\0"));
    peer.extend(attribute(28, &(ns_b as u32).to_le_bytes()));
    let mut info = attribute(1, b"veth\0");
    info.extend(attribute(2, &attribute(1, &peer)));
    let mut pair = link(1000, 0);
    pair.extend(attribute(3, b"va\0"));
    pair.extend(attribute(18, &info));
    request(f, route_a, 16, &pair);
    for (route, index, last) in [(route_a, 1000u32, 1), (route_b, 1001, 2)] {
        let mut address = vec![2, 24, 0, 0];
        address.extend(index.to_le_bytes());
        address.extend(attribute(1, &[10, 0, 0, last]));
        address.extend(attribute(2, &[10, 0, 0, last]));
        request(f, route, 20, &address);
        let mut address = vec![10, 64, 2, 0];
        address.extend(index.to_le_bytes());
        address.extend(attribute(2, &documentation(last)));
        request(f, route, 16, &link(index, 1));
        request(f, route, 20, &address);
    }
    (ns_a, ns_b)
}
/// A device's received bytes and packets, and its sent ones.
fn device(f: &mut Fixture, ns: u64, name: &str) -> [u64; 4] {
    enter(f, ns);
    let text = read_file(f, b"/proc/net/dev\0");
    let line = text
        .lines()
        .find(|line| line.trim_start().starts_with(&format!("{name}:")))
        .unwrap();
    let fields: Vec<u64> = line
        .split_once(':')
        .unwrap()
        .1
        .split_whitespace()
        .map(|field| field.parse().unwrap())
        .collect();
    [fields[0], fields[1], fields[8], fields[9]]
}
fn enter(f: &mut Fixture, ns: u64) {
    assert_eq!(f.ret(308, [ns, 0x4000_0000, 0, 0, 0, 0]), 0);
}
/// An IPv6 SYN sent again may take another hop of a multipath route, where
/// nothing answers either: one lost through 2001:db8::4, whose link address
/// is not vb's, may go on to 2001:db8::3, which nobody has, where it waits
/// for the neighbour: it counts once in `RetransSegs` as it goes into the
/// neighbour's queue, but leaves no frame. While one waits there none is
/// sent again, not by the other hop either (`skb_still_in_host_queue`).
#[test]
fn an_ipv6_syn_sent_again_to_another_lost_hop_counts_where_it_goes() {
    const SECOND: u64 = 1_000_000_000;
    const RETRANS_SEGS: usize = 7;
    // The frame of an IPv6 SYN: Ethernet, the IPv6 header and TCP's.
    const SYN: u64 = 14 + 40 + 40;
    let mut f = Fixture::new();
    *f.host.random.lock().unwrap() = Some(0);
    let (ns_a, _) = pair_of_namespaces(&mut f);
    let attribute = |kind: u16, value: &[u8]| {
        let mut out = (4 + value.len() as u16).to_le_bytes().to_vec();
        out.extend(kind.to_le_bytes());
        out.extend(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    };
    let request = |f: &mut Fixture, kind: u16, payload: &[u8]| {
        let fd = f.ret(41, [16, 3, 0, 0, 0, 0]);
        let len = netlink_request(f, DATA, kind, 0x405, 1, payload);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        assert_eq!(netlink_replies(f, fd)[0].4[..4], [0; 4], "{kind}");
        assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
    };
    let far = {
        let mut ip = documentation(9);
        ip[5] = 9;
        ip
    };
    enter(&mut f, ns_a);
    // 2001:db8::4 at 02:00:00:00:00:04, for good.
    let mut neighbour = vec![10, 0, 0, 0];
    neighbour.extend(1000i32.to_le_bytes());
    neighbour.extend([0x80, 0, 0, 0]);
    neighbour.extend(attribute(1, &documentation(4)));
    neighbour.extend(attribute(2, &[2, 0, 0, 0, 0, 4]));
    request(&mut f, 28, &neighbour);
    let mut hops = Vec::new();
    for last in [3, 4] {
        let gateway = attribute(5, &documentation(last));
        hops.extend((8 + gateway.len() as u16).to_le_bytes());
        hops.extend([0, 0]);
        hops.extend(1000i32.to_le_bytes());
        hops.extend(gateway);
    }
    let mut route = vec![10, 64, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
    route.extend(attribute(1, &far));
    route.extend(attribute(9, &hops));
    request(&mut f, 24, &route);
    let at = |f: &mut Fixture, millis: u64| {
        let now = 10 * SECOND + millis * (SECOND / 1000);
        f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    };
    // `RetransSegs`, and the bytes and packets va has sent.
    let counted = |f: &mut Fixture| {
        let text = read_file(f, b"/proc/net/dev\0");
        let line = text
            .lines()
            .find(|line| line.trim_start().starts_with("va:"))
            .unwrap();
        let fields: Vec<u64> = line
            .split_once(':')
            .unwrap()
            .1
            .split_whitespace()
            .map(|field| field.parse().unwrap())
            .collect();
        (tcp_counts(f)[RETRANS_SEGS], fields[8], fields[9])
    };
    at(&mut f, 0);
    let before = counted(&mut f);
    let mut name = [0u8; 28];
    name[..4].copy_from_slice(&[10, 0, 0x1b, 0x58]);
    name[8..24].copy_from_slice(&far);
    let clients: Vec<u64> = (0..16)
        .map(|_| {
            let fd = f.ret(41, [10, 1 | 0x800, 0, 0, 0, 0]);
            f.mem.write(GuestAddr(DATA + 0x200), &name).unwrap();
            let r = f.ret(42, [fd, DATA + 0x200, 28, 0, 0, 0]);
            assert_eq!(r, Errno(115).to_syscall_return());
            fd
        })
        .collect();
    // Of what va sent, the SYNs, told from the neighbour solicitations
    // by their length.
    let syns = |from: (u64, u64, u64), to: (u64, u64, u64)| {
        let (bytes, packets) = (to.1 - from.1, to.2 - from.2);
        let solicitations = (SYN * packets - bytes) / (SYN - NDISC);
        packets - solicitations
    };
    const NDISC: u64 = 14 + 40 + 24 + 8;
    let first = counted(&mut f);
    // Half the first SYNs took the hop whose link address is wrong, and
    // went out; the others wait for 2001:db8::3.
    assert_eq!(syns(before, first), 8);
    at(&mut f, 3_500);
    let after = counted(&mut f);
    // Those lost are sent again at 1, 2 and 3 seconds, out of va, but one
    // that goes into the neighbour's queue is not after: each counts once.
    let out = syns(first, after);
    assert_eq!(out, 9);
    let queued = after.0 - first.0 - out;
    assert!((1..=8).contains(&queued) && out + queued < 24, "{queued}");
    for fd in clients {
        abort(&mut f, fd);
    }
}
/// Two namespaces where A goes to B's 2001:db8:9::9 by a multipath route
/// through 2001:db8::2, which answers, and 2001:db8::3, which nobody has;
/// or, where SYNs are `lost`, has a link address not vb's; B listens on port
/// 7000 with `backlog`, if any, and A's 16 nonblocking sockets connect at 10
/// seconds. A's loopback is up, for ICMP's host unreachable to come.
struct SynRetries {
    f: Fixture,
    ns_b: u64,
    listener: Option<u64>,
    clients: Vec<u64>,
    /// Each client's state just after `connect`.
    first: Vec<(i32, bool)>,
    /// The connections whose first SYN took the hop that does not answer.
    waiting: Vec<u64>,
}
impl SynRetries {
    const START: u64 = 10_000_000_000;
    fn new(backlog: Option<u64>, lost: bool) -> Self {
        let mut f = Fixture::new();
        *f.host.random.lock().unwrap() = Some(0);
        let (ns_a, ns_b) = pair_of_namespaces(&mut f);
        let attribute = |kind: u16, value: &[u8]| {
            let mut out = (4 + value.len() as u16).to_le_bytes().to_vec();
            out.extend(kind.to_le_bytes());
            out.extend(value);
            out.resize(out.len().next_multiple_of(4), 0);
            out
        };
        let request = |f: &mut Fixture, kind: u16, payload: &[u8]| {
            let fd = f.ret(41, [16, 3, 0, 0, 0, 0]);
            let len = netlink_request(f, DATA, kind, 0x405, 1, payload);
            assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
            assert_eq!(netlink_replies(f, fd)[0].4[..4], [0; 4], "{kind}");
            assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
        };
        let far = {
            let mut ip = documentation(9);
            ip[5] = 9;
            ip
        };
        enter(&mut f, ns_b);
        let mut address = vec![10, 128, 2, 0];
        address.extend(1001u32.to_le_bytes());
        address.extend(attribute(2, &far));
        request(&mut f, 20, &address);
        let mut name = [0u8; 28];
        name[..4].copy_from_slice(&[10, 0, 0x1b, 0x58]);
        name[8..24].copy_from_slice(&far);
        f.mem.write(GuestAddr(DATA + 0x200), &name).unwrap();
        let listener = backlog.map(|backlog| {
            let listener = f.ret(41, [10, 1 | 0x800, 0, 0, 0, 0]);
            assert_eq!(f.ret(49, [listener, DATA + 0x200, 28, 0, 0, 0]), 0);
            assert_eq!(f.ret(50, [listener, backlog, 0, 0, 0, 0]), 0);
            listener
        });
        enter(&mut f, ns_a);
        let lo = [0u32, 1, 1, 1].map(u32::to_le_bytes).concat();
        request(&mut f, 16, &lo);
        if lost {
            // 2001:db8::3 at 02:00:00:00:00:03, for good.
            let mut neighbour = vec![10, 0, 0, 0];
            neighbour.extend(1000i32.to_le_bytes());
            neighbour.extend([0x80, 0, 0, 0]);
            neighbour.extend(attribute(1, &documentation(3)));
            neighbour.extend(attribute(2, &[2, 0, 0, 0, 0, 3]));
            request(&mut f, 28, &neighbour);
        }
        let mut hops = Vec::new();
        for last in [2, 3] {
            let gateway = attribute(5, &documentation(last));
            hops.extend((8 + gateway.len() as u16).to_le_bytes());
            hops.extend([0, 0]);
            hops.extend(1000i32.to_le_bytes());
            hops.extend(gateway);
        }
        let mut route = vec![10, 64, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
        route.extend(attribute(1, &far));
        route.extend(attribute(9, &hops));
        request(&mut f, 24, &route);
        let mut this = Self {
            f,
            ns_b,
            listener,
            clients: Vec::new(),
            first: Vec::new(),
            waiting: Vec::new(),
        };
        this.at(0);
        this.clients = (0..16)
            .map(|_| {
                let f = &mut this.f;
                let fd = f.ret(41, [10, 1 | 0x800, 0, 0, 0, 0]);
                f.mem.write(GuestAddr(DATA + 0x200), &name).unwrap();
                let r = f.ret(42, [fd, DATA + 0x200, 28, 0, 0, 0]);
                assert!(r == 0 || r == Errno(115).to_syscall_return(), "{r:#x}");
                fd
            })
            .collect();
        let first = this.states(&this.clients.clone());
        // A SYN to the hop that answers is answered at once; one to the
        // other waits.
        this.waiting = this
            .clients
            .iter()
            .zip(&first)
            .filter(|(_, state)| **state == (0, false))
            .map(|(&fd, _)| fd)
            .collect();
        // Some took each hop first.
        assert!(
            !this.waiting.is_empty() && this.waiting.len() < this.clients.len(),
            "{first:?}"
        );
        this.first = first;
        this
    }
    /// Runs what is due `millis` after the start.
    fn at(&mut self, millis: u64) {
        let now = Self::START + millis * 1_000_000;
        self.f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&self.f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    }
    /// Each socket's `SO_ERROR`, and whether it is connected
    /// (`getpeername`).
    fn states(&mut self, fds: &[u64]) -> Vec<(i32, bool)> {
        let f = &mut self.f;
        fds.iter()
            .map(|&fd| {
                f.mem
                    .write(GuestAddr(DATA + 0x300), &28u32.to_le_bytes())
                    .unwrap();
                let peer = f.ret(52, [fd, DATA + 0x200, DATA + 0x300, 0, 0, 0]);
                (int_option(f, fd, 1, 4).1, peer == 0)
            })
            .collect()
    }
    /// The connections B's listener takes from its queue.
    fn accept(&mut self) -> usize {
        let listener = self.listener.unwrap();
        enter(&mut self.f, self.ns_b);
        (0..self.clients.len())
            .take_while(|_| self.f.ret(43, [listener, 0, 0, 0, 0, 0]) < 1024)
            .count()
    }
}
/// An IPv6 SYN sent again after a timeout draws a new hash and route, as
/// Linux master's (`__sk_rethink_txhash_reset_dst`): a connection whose
/// first SYN was lost through one hop may take the other at 1 or 2 seconds,
/// and opens then; the others go on trying.
#[test]
fn an_ipv6_syn_sent_again_may_take_another_hop() {
    let mut t = SynRetries::new(Some(64), true);
    let waiting = t.waiting.clone();
    t.at(999);
    assert!(t.states(&waiting).iter().all(|&state| state == (0, false)));
    t.at(2_999);
    let later = t.states(&waiting);
    let opened = later.iter().filter(|&&state| state == (0, true)).count();
    assert!(opened > 0, "{later:?}");
    assert!(later.iter().all(|&(error, _)| error == 0), "{later:?}");
    // Each one that opened is in the listener's queue.
    let connected = t.clients.len() - waiting.len() + opened;
    assert_eq!(t.accept(), connected);
}
/// While a connection's SYN waits for its neighbour none is sent again, not
/// by a hop that would answer either: each whose first SYN took the hop
/// nobody has fails with that neighbour at 3 seconds (`EHOSTUNREACH`), and
/// `RetransSegs` counts none.
#[test]
fn an_ipv6_syn_that_waits_is_not_sent_again_by_another_hop() {
    const RETRANS_SEGS: usize = 7;
    let mut t = SynRetries::new(Some(64), false);
    let waiting = t.waiting.clone();
    t.at(2_999);
    let later = t.states(&waiting);
    assert!(later.iter().all(|&state| state == (0, false)), "{later:?}");
    t.at(3_000);
    let last = t.states(&waiting);
    assert!(last.iter().all(|&state| state == (113, false)), "{last:?}");
    assert_eq!(tcp_counts(&mut t.f)[RETRANS_SEGS], 0);
    assert_eq!(t.accept(), t.clients.len() - waiting.len());
}
/// A SYN sent again by another hop to a port nobody listens on is refused
/// as a first SYN is: the connection fails with `ECONNREFUSED`, and B
/// counts the SYN and its reset as for any other refusal.
#[test]
fn an_ipv6_syn_sent_again_by_another_hop_may_be_refused() {
    let mut t = SynRetries::new(None, true);
    // Those whose first SYN took the hop that answers are refused at once.
    let refused_first = t.clients.len() - t.waiting.len();
    assert!(
        t.first
            .iter()
            .all(|&state| state == (111, false) || state == (0, false))
    );
    let waiting = t.waiting.clone();
    t.at(3_000);
    let last = t.states(&waiting);
    let refused = last.iter().filter(|&&state| state == (111, false)).count();
    assert!(refused > 0, "{last:?}");
    assert!(
        last.iter()
            .all(|&state| state == (111, false) || state == (0, false)),
        "{last:?}"
    );
    // B's counts: a segment in, one out and a reset sent, for each.
    enter(&mut t.f, t.ns_b);
    let each = [0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0];
    let total = (refused_first + refused) as u64;
    assert_eq!(tcp_counts(&mut t.f), each.map(|count| count * total));
}
/// A SYN sent again by another hop to a listener whose queue is full waits
/// for room as a first SYN does: one sent again once there is room opens
/// its connection, and the rest time out (`ETIMEDOUT`) at 131 seconds, as
/// a queue of one leaves room for one each time.
#[test]
fn an_ipv6_syn_sent_again_by_another_hop_may_wait_for_room() {
    let mut t = SynRetries::new(Some(0), true);
    // A's SYNs that the full queue dropped: of those that took the hop that
    // answers, until one sent again by that hop joins them. Nobody accepts
    // before 4 seconds, and none gives up before 131.
    let syns = |t: &SynRetries| {
        let namespaces = t.f.kernel.group.namespaces(t.f.thread.tid);
        namespaces.net.sockets.network.get().unwrap().syns()
    };
    let dropped = syns(&t);
    let waiting = t.waiting.clone();
    t.at(2_999);
    assert!(syns(&t) > dropped, "{dropped}");
    t.at(3_000);
    // One that took the other hop while the queue was full still waits.
    let queued: Vec<u64> = waiting
        .iter()
        .zip(t.states(&waiting))
        .filter(|(_, state)| *state == (0, false))
        .map(|(&fd, _)| fd)
        .collect();
    assert!(!queued.is_empty());
    // Taking the connections leaves room, and each SYN sent again then
    // opens its connection.
    for millis in (4_000..=145_000).step_by(1_000) {
        t.accept();
        t.at(millis);
    }
    let last = t.states(&queued);
    assert!(
        last.iter()
            .all(|&state| state == (0, true) || state == (110, false)),
        "{last:?}"
    );
    assert!(last.contains(&(0, true)), "{last:?}");
}
/// A SYN that leaves and is lost is sent again at 1, 2 and 3 seconds, as
/// Linux's (`tcp_retransmit_skb`): each counts in A's `RetransSegs`, and as
/// a frame out of va and into vb, which drops it, as it is to a link
/// address not its own. One that waits for a neighbour nobody answers is
/// not sent again while the first waits in the neighbour's queue
/// (`skb_still_in_host_queue`): only ARP's requests go.
#[test]
fn a_lost_syn_is_sent_again_but_one_waiting_for_its_neighbour_is_not() {
    const SECOND: u64 = 1_000_000_000;
    const RETRANS_SEGS: usize = 7;
    let mut f = Fixture::new();
    let (ns_a, ns_b) = pair_of_namespaces(&mut f);
    let at = |f: &mut Fixture, millis: u64| {
        let now = 10 * SECOND + millis * (SECOND / 1000);
        f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    };
    let retrans = |f: &mut Fixture| {
        enter(f, ns_a);
        tcp_counts(f)[RETRANS_SEGS]
    };
    // Its timeouts and SYNs sent again (`TCPTimeouts`, `TCPSynRetrans`).
    let ext = |f: &mut Fixture| {
        enter(f, ns_a);
        [tcp_ext(f, "TCPTimeouts"), tcp_ext(f, "TCPSynRetrans")]
    };
    let connect = |f: &mut Fixture, last: u8| {
        enter(f, ns_a);
        let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
        inet_address(f, DATA + 0x100, [10, 0, 0, last], 7000);
        let r = f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]);
        assert_eq!(r, Errno(115).to_syscall_return());
        fd
    };
    // va's neighbour 10.0.0.9 is at 02:00:00:00:00:09, which is not vb.
    enter(&mut f, ns_a);
    let route = f.ret(41, [16, 3, 0, 0, 0, 0]);
    let mut neighbour = vec![2, 0, 0, 0];
    neighbour.extend(1000i32.to_le_bytes());
    neighbour.extend([0x80, 0, 0, 0]);
    neighbour.extend([8, 0, 1, 0, 10, 0, 0, 9]);
    neighbour.extend([10, 0, 2, 0, 2, 0, 0, 0, 0, 9, 0, 0]);
    let len = netlink_request(&f, DATA, 28, 0x405, 1, &neighbour);
    assert_eq!(f.ret(44, [route, DATA, len, 0, 0, 0]), len);
    assert_eq!(netlink_replies(&mut f, route)[0].4[..4], [0; 4]);
    at(&mut f, 0);
    let (va, vb, before, counted) = (
        device(&mut f, ns_a, "va"),
        device(&mut f, ns_b, "vb"),
        retrans(&mut f),
        ext(&mut f),
    );
    let lost = connect(&mut f, 9);
    at(&mut f, 3_500);
    // The SYN and three tries, of 74 bytes each, each after a timeout.
    assert_eq!(retrans(&mut f), before + 3);
    assert_eq!(ext(&mut f), [counted[0] + 3, counted[1] + 3]);
    let sent = device(&mut f, ns_a, "va");
    assert_eq!([sent[2] - va[2], sent[3] - va[3]], [4 * 74, 4]);
    let came = device(&mut f, ns_b, "vb");
    assert_eq!([came[0] - vb[0], came[1] - vb[1]], [4 * 74, 4]);
    abort(&mut f, lost);
    // 10.0.0.8 has no neighbour: ARP asks for it, and the SYN waits.
    let (va, before, counted) = (device(&mut f, ns_a, "va"), retrans(&mut f), ext(&mut f));
    let waiting = connect(&mut f, 8);
    // A second after it began, its timer runs all the same, and sends
    // nothing.
    at(&mut f, 5_000);
    assert_eq!(ext(&mut f), [counted[0] + 1, counted[1]]);
    at(&mut f, 7_000);
    assert_eq!(retrans(&mut f), before);
    let sent = device(&mut f, ns_a, "va");
    let (bytes, packets) = (sent[2] - va[2], sent[3] - va[3]);
    assert!(packets > 0 && bytes == packets * 42, "{bytes} {packets}");
    abort(&mut f, waiting);
}
/// A client that closes while another's run of the tries holds its own out
/// of their list counts no timeout after it closes, as Linux stops a closed
/// socket's timers (`tcp_close`); the one still open counts its three.
#[test]
fn a_client_closed_while_its_tries_are_out_counts_no_more_timeouts() {
    const SECOND: u64 = 1_000_000_000;
    let mut f = Fixture::new();
    let (ns_a, _) = pair_of_namespaces(&mut f);
    let at = |f: &mut Fixture, millis: u64| {
        let now = 10 * SECOND + millis * (SECOND / 1000);
        f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    };
    let timeouts = |f: &mut Fixture| {
        enter(f, ns_a);
        tcp_ext(f, "TCPTimeouts")
    };
    // va's neighbour 10.0.0.9 is at 02:00:00:00:00:09, which is not vb.
    enter(&mut f, ns_a);
    let route = f.ret(41, [16, 3, 0, 0, 0, 0]);
    let mut neighbour = vec![2, 0, 0, 0];
    neighbour.extend(1000i32.to_le_bytes());
    neighbour.extend([0x80, 0, 0, 0]);
    neighbour.extend([8, 0, 1, 0, 10, 0, 0, 9]);
    neighbour.extend([10, 0, 2, 0, 2, 0, 0, 0, 0, 9, 0, 0]);
    let len = netlink_request(&f, DATA, 28, 0x405, 1, &neighbour);
    assert_eq!(f.ret(44, [route, DATA, len, 0, 0, 0]), len);
    assert_eq!(netlink_replies(&mut f, route)[0].4[..4], [0; 4]);
    at(&mut f, 0);
    let before = timeouts(&mut f);
    let [closing, open] = [0; 2].map(|_| {
        let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
        inet_address(&f, DATA + 0x100, [10, 0, 0, 9], 7000);
        let r = f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]);
        assert_eq!(r, Errno(115).to_syscall_return());
        fd
    });
    let file = f.kernel.files.descriptor(open).unwrap().file;
    let network = Arc::clone(crate::inet::of(&file).unwrap().network());
    drop(file);
    network.with_tries_out(|| assert_eq!(f.ret(3, [closing, 0, 0, 0, 0, 0]), 0));
    at(&mut f, 3_500);
    assert_eq!(timeouts(&mut f), before + 3);
    abort(&mut f, open);
}
/// A SYN that a listener's full queue drops counts as an overflow and as
/// the listener's drop (`ListenOverflows`, `ListenDrops`); the client
/// sends it again after its timeout (`TCPTimeouts`, `TCPSynRetrans`), and
/// the queue, still full, drops it again.
#[test]
fn a_full_listen_queue_counts_each_syn_it_drops() {
    let mut f = network_fixture(&[]);
    let at = |f: &mut Fixture, millis: u64| {
        let now = 10 * SECOND + millis * (SECOND / 1000);
        f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    };
    let counts = |f: &mut Fixture| {
        [
            "ListenOverflows",
            "ListenDrops",
            "TCPTimeouts",
            "TCPSynRetrans",
        ]
        .map(|item| tcp_ext(f, item))
    };
    at(&mut f, 0);
    let (_, port) = loopback_listener(&mut f, 0);
    // The first fills the queue.
    loopback_client(&mut f, port);
    let before = counts(&mut f);
    let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    let r = f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]);
    assert_eq!(r, Errno(115).to_syscall_return());
    let grew = |f: &mut Fixture| {
        let now = counts(f);
        [0, 1, 2, 3].map(|i| now[i] - before[i])
    };
    assert_eq!(grew(&mut f), [1, 1, 0, 0]);
    at(&mut f, 1_500);
    assert_eq!(grew(&mut f), [2, 2, 1, 1]);
}
#[test]
fn each_namespace_counts_its_own_side_of_a_tcp_connection() {
    let mut f = Fixture::new();
    // A new namespace, as one of `/proc/self/ns/net`, and its route socket.
    let (ns_a, ns_b) = pair_of_namespaces(&mut f);
    // What A and B each count.
    let both = |f: &mut Fixture| {
        [ns_a, ns_b].map(|ns| {
            enter(f, ns);
            tcp_counts(f)
        })
    };
    let connect = |f: &mut Fixture, port: u16| {
        enter(f, ns_a);
        let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
        inet_address(f, DATA + 0x100, [10, 0, 0, 2], port);
        (fd, f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]))
    };
    enter(&mut f, ns_b);
    let listener = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [10, 0, 0, 2], 7000);
    assert_eq!(f.ret(49, [listener, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 8, 0, 0, 0, 0]), 0);
    assert_eq!(both(&mut f), [[0; 11]; 2]);

    // Refused: A's connection fails, and B sends the reset.
    let refused = connect(&mut f, 7001);
    assert_eq!(refused.1, Errno(111).to_syscall_return());
    assert_eq!(
        both(&mut f),
        [
            [1, 0, 1, 0, 0, 1, 1, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0]
        ]
    );
    // Open: the SYN and the last acknowledgement are A's.
    let (client, connected) = connect(&mut f, 7000);
    assert_eq!(connected, 0);
    assert_eq!(
        both(&mut f),
        [
            [2, 0, 1, 0, 1, 2, 3, 0, 0, 0, 0],
            [0, 1, 0, 0, 1, 3, 2, 0, 0, 1, 0]
        ]
    );
    // A resets it: each loses an open connection.
    abort(&mut f, client);
    assert_eq!(
        both(&mut f),
        [
            [2, 0, 1, 1, 0, 2, 4, 0, 0, 1, 0],
            [0, 1, 0, 1, 0, 4, 2, 0, 0, 1, 0]
        ]
    );
}
#[test]
fn tcp_counts_its_connections_and_segments_in_its_network() {
    let mut f = network_fixture(&[]);
    let counts = tcp_counts;
    let nonblocking = |f: &mut Fixture, port: u16| {
        let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
        inet_address(f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(
            f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
            Errno(115).to_syscall_return()
        );
        fd
    };
    assert_eq!(counts(&mut f), [0; 11]);
    // Refused: the SYN and its reset.
    nonblocking(&mut f, 9);
    assert_eq!(counts(&mut f), [1, 0, 1, 0, 0, 2, 2, 0, 0, 1, 0]);
    // Open, in the queue of the listener: three segments more.
    let (listener, port) = loopback_listener(&mut f, 0);
    let client = loopback_client(&mut f, port);
    assert_eq!(counts(&mut f), [2, 1, 1, 0, 2, 5, 5, 0, 0, 1, 0]);
    // The queue is full: the SYN comes and is dropped, sent again at 1 and
    // 2 seconds, and the last one gives up at 131 seconds.
    let waiting = nonblocking(&mut f, port);
    assert_eq!(counts(&mut f), [3, 1, 1, 0, 2, 6, 6, 0, 0, 1, 0]);
    f.host.now.store(2 * SECOND, Ordering::SeqCst);
    assert_eq!(readable(&mut f, waiting), 0);
    assert_eq!(counts(&mut f), [3, 1, 1, 0, 2, 8, 6, 2, 0, 1, 0]);
    f.host.now.store(131 * SECOND, Ordering::SeqCst);
    assert_eq!(readable(&mut f, waiting) & 8, 8);
    let after = counts(&mut f);
    assert_eq!((after[2], after[4]), (2, 2));
    assert_eq!(after[5], after[6] + after[7]);
    // The listener closes, which resets the one it had not handed out, and
    // that one's end, closed later, sends nothing more.
    assert_eq!(f.ret(3, [listener, 0, 0, 0, 0, 0]), 0);
    let reset = counts(&mut f);
    assert_eq!((reset[3], reset[4]), (2, 0));
    assert_eq!(
        (reset[5], reset[6], reset[9]),
        (after[5] + 1, after[6] + 1, 2)
    );
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    assert_eq!(counts(&mut f), reset);
}
#[test]
fn a_loopback_close_lingers_while_its_bytes_wait() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 8);
    // Writes from `fd` until neither buffer takes more; returns the bytes.
    let fill = |f: &mut Fixture, fd: u64| {
        let mut sent = 0;
        loop {
            let r = f.ret(44, [fd, DATA, 0x1000, 0x40, 0, 0]);
            if r == Errno::EAGAIN.to_syscall_return() {
                return sent;
            }
            sent += r;
        }
    };
    let linger = |f: &mut Fixture, fd: u64, seconds: u32| {
        let mut raw = 1u32.to_le_bytes().to_vec();
        raw.extend(seconds.to_le_bytes());
        f.mem.write(GuestAddr(DATA + 0x200), &raw).unwrap();
        assert_eq!(f.ret(54, [fd, 1, 13, DATA + 0x200, 8, 0]), 0);
    };
    let now = |f: &Fixture| f.host.now.load(Ordering::SeqCst);
    // The peer never reads: the close waits out its second, and the bytes
    // still reach the peer after it.
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    let sent = fill(&mut f, server);
    linger(&mut f, server, 1);
    assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
    assert_eq!(now(&f), SECOND);
    let mut received = 0;
    loop {
        let r = f.ret(0, [client, DATA + 0x1000, 0x1000, 0, 0, 0]);
        if r == 0 {
            break;
        }
        received += r;
    }
    assert_eq!(received, sent);
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    // Another descriptor keeps it open: only the last close waits.
    let start = now(&f);
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    fill(&mut f, server);
    linger(&mut f, server, 1);
    let other = f.ret(32, [server, 0, 0, 0, 0, 0]);
    assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
    assert_eq!(now(&f), start);
    assert_eq!(f.ret(3, [other, 0, 0, 0, 0, 0]), 0);
    assert_eq!(now(&f), start + SECOND);
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    // The peer reading it all ends the wait at once.
    let start = now(&f);
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    fill(&mut f, server);
    linger(&mut f, server, 5);
    let peer = Arc::clone(&f.kernel.files.descriptor(client).unwrap().file);
    *f.host.action.lock().unwrap() = Some(Box::new(move || {
        let mut chunk = [0; 0x1000];
        while peer.read(&mut chunk).is_ok_and(|n| n > 0) {}
    }));
    assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
    assert!(now(&f) < start + SECOND);
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    // Unread input resets the connection instead, and nothing left to send
    // has nothing to wait for.
    for unread in [true, false] {
        let start = now(&f);
        let client = loopback_client(&mut f, port);
        let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
        if unread {
            fill(&mut f, server);
            assert_eq!(f.ret(1, [client, DATA, 1, 0, 0, 0]), 1);
        } else {
            assert_eq!(f.ret(1, [server, DATA, 3, 0, 0, 0]), 3);
        }
        linger(&mut f, server, 5);
        assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
        assert_eq!(now(&f), start);
        assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    }
}
/// What an exec closes waits as any close does, though the memory it left ran
/// out for the processes that still share it.
#[test]
fn a_close_on_exec_lingers_when_the_memory_left_ran_out() {
    let mut f = network_fixture(&[]);
    let mut fs = paludarium_vfs::MemFs::new();
    fs.add_file(paludarium_vfs::GuestFile::new(
        "/child",
        paludarium_loader::testing::tiny_exec(&[0x90], b""),
    ))
    .unwrap();
    f.kernel = f.kernel.with_file_system(Arc::new(fs));
    let (listener, port) = loopback_listener(&mut f, 8);
    let _client = loopback_client(&mut f, port);
    // accept4 with SOCK_CLOEXEC.
    let server = f.ret(288, [listener, 0, 0, 0x80000, 0, 0]);
    while (f.ret(44, [server, DATA, 0x1000, 0x40, 0, 0]) as i64) > 0 {}
    let linger = [1u32.to_le_bytes(), 1u32.to_le_bytes()].concat();
    f.mem.write(GuestAddr(DATA + 0x200), &linger).unwrap();
    assert_eq!(f.ret(54, [server, 1, 13, DATA + 0x200, 8, 0]), 0);
    f.mem.write(GuestAddr(DATA), b"/child\0").unwrap();
    let start = f.host.now.load(Ordering::SeqCst);
    f.mem.set_out_of_memory();
    assert_eq!(f.next(59, [DATA, 0, 0, 0, 0, 0]), Next::Resume);
    assert_eq!(f.host.now.load(Ordering::SeqCst), start + SECOND);
    let own = f.kernel.take_exec_memory().unwrap();
    assert_eq!(f.kernel.checkpoint(&mut f.thread, &own), Next::Resume);
}
/// A receiver nobody reads offers no window again until a read frees half
/// its buffer, as Linux's `__tcp_select_window` keeps it at zero while the
/// free space is less than that and less than a segment: what a small read
/// frees does not bring a piece of data that waits.
/// A window rounded up to the scale's steps may pass the free room by less
/// than a step; what fills it is kept, as Linux's memory has room for it,
/// though something waits to be read: a full window drops nothing, and
/// the sender probes it.
#[test]
fn a_full_window_rounded_up_drops_nothing_and_is_probed() {
    let mut f = network_fixture(&[]);
    let call = |f: &mut Fixture, number: u64, given: &[u64]| {
        let mut args = [0; 6];
        args[..given.len()].copy_from_slice(given);
        f.ret(number, args)
    };
    let listener = call(&mut f, 41, &[2, 1]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(call(&mut f, 49, &[listener, DATA + 0x100, 16]), 0);
    assert_eq!(call(&mut f, 50, &[listener, 8]), 0);
    let name = name_of(&mut f, 51, listener);
    let client = loopback_client(&mut f, u16::from_be_bytes([name[2], name[3]]));
    let _server = call(&mut f, 43, &[listener]);
    // A byte left unread, and a user timeout of a second (`tcp-timers`).
    assert_eq!(call(&mut f, 44, &[client, DATA, 1, 0]), 1);
    f.mem
        .write(GuestAddr(DATA + 0x200), &1000u32.to_le_bytes())
        .unwrap();
    assert_eq!(call(&mut f, 54, &[client, 6, 18, DATA + 0x200, 4]), 0);
    let (drops, probes) = (
        tcp_ext(&mut f, "TCPRcvQDrop"),
        tcp_ext(&mut f, "TCPWinProbe"),
    );
    loop {
        let r = call(&mut f, 44, &[client, DATA, 0x1000, 0x40]);
        if r == Errno::EAGAIN.to_syscall_return() {
            break;
        }
        assert!(r <= 0x1000, "{r:#x}");
    }
    let start = f.host.now.load(Ordering::SeqCst);
    for millis in (10..=6000).step_by(10) {
        let now = start + millis * 1_000_000;
        f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    }
    assert_eq!(tcp_ext(&mut f, "TCPRcvQDrop"), drops);
    assert!(tcp_ext(&mut f, "TCPWinProbe") > probes);
}
/// Each end of a connection offers the window scale of the `SO_RCVBUF` it
/// had at the handshake, which its peer reads in `TCP_INFO` as that of
/// what it sends; one set later changes neither.
#[test]
fn tcp_info_has_the_scale_each_end_s_buffer_gave() {
    for (client_buffer, server_buffer, scales) in [
        (0, 0, (10, 10)),
        (70_000, 0, (1, 10)),
        (0, 200_000, (10, 2)),
        (5000, 70_000, (0, 1)),
    ] {
        let mut f = network_fixture(&[]);
        let set = |f: &mut Fixture, fd: u64, bytes: u32| {
            f.mem
                .write(GuestAddr(DATA + 0x200), &bytes.to_le_bytes())
                .unwrap();
            assert_eq!(f.ret(54, [fd, 1, 8, DATA + 0x200, 4, 0]), 0);
        };
        let listener = f.ret(41, [2, 1, 0, 0, 0, 0]);
        let client = f.ret(41, [2, 1, 0, 0, 0, 0]);
        for (fd, bytes) in [(client, client_buffer), (listener, server_buffer)] {
            if bytes > 0 {
                set(&mut f, fd, bytes);
            }
        }
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
        assert_eq!(f.ret(49, [listener, DATA + 0x100, 16, 0, 0, 0]), 0);
        assert_eq!(f.ret(50, [listener, 8, 0, 0, 0, 0]), 0);
        let name = name_of(&mut f, 51, listener);
        let port = u16::from_be_bytes([name[2], name[3]]);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(f.ret(42, [client, DATA + 0x100, 16, 0, 0, 0]), 0);
        let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
        let (own, theirs) = scales;
        for later in [false, true] {
            if later {
                set(&mut f, client, 3000);
                set(&mut f, server, 3000);
            }
            // The peer's in the low half, the socket's own in the high one.
            assert_eq!(tcp_info(&mut f, client, 280).1[6], theirs | own << 4);
            assert_eq!(tcp_info(&mut f, server, 280).1[6], own | theirs << 4);
        }
    }
}
/// A socket may bind an address its namespace does not have with
/// `IP_FREEBIND`, `IP_TRANSPARENT` or `ip_nonlocal_bind`. An IPv4 one sends
/// from it only when transparent, else `ENETUNREACH`; nothing answers a
/// connection from it, which times out.
#[test]
fn a_socket_binds_an_address_that_is_not_here_when_asked() {
    let mut f = network_fixture(&[]);
    let call = |f: &mut Fixture, number: u64, given: &[u64]| {
        let mut args = [0; 6];
        args[..given.len()].copy_from_slice(given);
        f.ret(number, args)
    };
    let set = |f: &mut Fixture, fd: u64, level: u64, name: u64, value: i32, len: u64| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &value.to_le_bytes())
            .unwrap();
        call(f, 54, &[fd, level, name, DATA + 0x200, len])
    };
    let away = |f: &mut Fixture, fd: u64| {
        inet_address(f, DATA + 0x100, [192, 0, 2, 1], 0);
        call(f, 49, &[fd, DATA + 0x100, 16])
    };
    let error = |n: i32| Errno(n).to_syscall_return();
    // IPv6's options are IPv4's, and take an `int`; IPv4's take a byte.
    let six = call(&mut f, 41, &[10, 2]);
    for (ipv6, ipv4) in [(78, 15), (75, 19)] {
        assert_eq!(set(&mut f, six, 41, ipv6, -1, 4), 0);
        assert_eq!(int_option(&mut f, six, 0, ipv4), (0, 1));
        assert_eq!(set(&mut f, six, 41, ipv6, 0, 1), error(22));
        assert_eq!(set(&mut f, six, 0, ipv4, 0, 0), error(22));
        assert_eq!(set(&mut f, six, 0, ipv4, 0, 1), 0);
        assert_eq!(int_option(&mut f, six, 41, ipv6), (0, 0));
    }
    let four = call(&mut f, 41, &[2, 2]);
    assert_eq!(set(&mut f, four, 41, 78, 1, 4), error(92));
    assert_eq!(away(&mut f, four), error(99));

    // The namespace's file lets any socket, and says so.
    let path = b"/proc/sys/net/ipv4/ip_nonlocal_bind\0";
    assert_eq!(read_file(&mut f, path), "0\n");
    for (value, bound) in [(&b"1\n"[..], 0), (b"0\n", error(99))] {
        f.mem.write(GuestAddr(DATA), path).unwrap();
        let file = call(&mut f, 257, &[-100i64 as u64, DATA, 1]);
        f.mem.write(GuestAddr(DATA + 0x800), value).unwrap();
        assert_eq!(call(&mut f, 1, &[file, DATA + 0x800, 2]), 2);
        assert_eq!(call(&mut f, 3, &[file]), 0);
        let socket = call(&mut f, 41, &[2, 2]);
        assert_eq!(away(&mut f, socket), bound);
    }

    // What is sent from there, to a socket that is here.
    let receiver = call(&mut f, 41, &[2, 2]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(call(&mut f, 49, &[receiver, DATA + 0x100, 16]), 0);
    let name = name_of(&mut f, 51, receiver);
    let port = u16::from_be_bytes([name[2], name[3]]);
    for (option, sent) in [(15, error(101)), (19, 1)] {
        let socket = call(&mut f, 41, &[2, 2]);
        assert_eq!(set(&mut f, socket, 0, option, 1, 4), 0);
        assert_eq!(away(&mut f, socket), 0);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(
            call(&mut f, 44, &[socket, DATA, 1, 0, DATA + 0x100, 16]),
            sent
        );
    }
    f.mem
        .write(GuestAddr(DATA + 0x300), &16u32.to_le_bytes())
        .unwrap();
    let from = [receiver, DATA + 0x1000, 8, 0x40, DATA + 0x400, DATA + 0x300];
    assert_eq!(call(&mut f, 45, &from), 1);
    let mut whose = [0; 8];
    f.mem.read(GuestAddr(DATA + 0x400), &mut whose).unwrap();
    assert_eq!(whose[4..], [192, 0, 2, 1]);

    // A connection from there: its answer goes elsewhere.
    let (listener, port) = loopback_listener(&mut f, 8);
    for (option, connected) in [(15, error(101)), (19, error(115))] {
        let client = call(&mut f, 41, &[2, 1 | 0o4000]);
        assert_eq!(set(&mut f, client, 0, option, 1, 4), 0);
        assert_eq!(away(&mut f, client), 0);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(call(&mut f, 42, &[client, DATA + 0x100, 16]), connected);
        assert_eq!(readable(&mut f, listener) & 1, 0);
        // Disconnected, it keeps the address without its port, and the
        // next connection from it is refused or answered no more than the
        // first.
        f.mem.write(GuestAddr(DATA + 0x100), &[0u8; 16]).unwrap();
        assert_eq!(call(&mut f, 42, &[client, DATA + 0x100, 16]), 0);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(call(&mut f, 42, &[client, DATA + 0x100, 16]), connected);
        assert_eq!(readable(&mut f, listener) & 1, 0);
        // Disconnected twice in a row, it keeps the address still. Only a
        // connection that then went out from it, which a refused one did
        // not, lets the next disconnect drop it, as any socket's: the
        // connection after that is from the loopback's address and heard.
        for _ in 0..2 {
            f.mem.write(GuestAddr(DATA + 0x100), &[0u8; 16]).unwrap();
            assert_eq!(call(&mut f, 42, &[client, DATA + 0x100, 16]), 0);
        }
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(call(&mut f, 42, &[client, DATA + 0x100, 16]), connected);
        assert_eq!(readable(&mut f, listener) & 1, 0);
        f.mem.write(GuestAddr(DATA + 0x100), &[0u8; 16]).unwrap();
        assert_eq!(call(&mut f, 42, &[client, DATA + 0x100, 16]), 0);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(call(&mut f, 42, &[client, DATA + 0x100, 16]), connected);
        assert_eq!(readable(&mut f, listener) & 1, u32::from(option == 19));
    }

    // The stub's answer goes to that address too: it is not asked, at the
    // loopback's port 53 or at one the host would carry it to. The
    // datagram's segments are checked as any other's.
    let asks = |f: &mut Fixture, bind: bool, to: [u8; 4], segment: i32| {
        let socket = call(f, 41, &[2, 2]);
        assert_eq!(set(f, socket, 0, 19, 1, 4), 0);
        if bind {
            assert_eq!(away(f, socket), 0);
        }
        assert_eq!(set(f, socket, 17, 103, segment, 4), 0);
        let query = dns_query(f, DATA + 0x2000, "example.com", 1);
        let len = if segment == 0 { query } else { 200 };
        inet_address(f, DATA + 0x100, to, 53);
        let sent = call(f, 44, &[socket, DATA + 0x2000, len, 0, DATA + 0x100, 16]);
        (sent, sent == len, readable(f, socket) & 1)
    };
    for to in [[127, 0, 0, 53], [192, 0, 2, 9]] {
        // The stub refuses a name the policy does not allow, at once.
        let here = asks(&mut f, false, to, 0);
        assert_eq!((here.1, here.2), (true, 1), "{to:?} {}", here.0 as i64);
        let there = asks(&mut f, true, to, 0);
        assert_eq!((there.1, there.2), (true, 0), "{to:?} {}", there.0 as i64);
        // More segments than one send carries, from there as from here.
        let refused = asks(&mut f, false, to, 1);
        assert_eq!((refused.1, refused.2), (false, 0), "{to:?}");
        assert_eq!(asks(&mut f, true, to, 1), refused, "{to:?}");
    }

    // What waits for more is checked as it is pushed, as any datagram: the
    // socket is transparent no longer, and it is lost.
    let corked = call(&mut f, 41, &[2, 2]);
    assert_eq!(set(&mut f, corked, 0, 19, 1, 4), 0);
    assert_eq!(away(&mut f, corked), 0);
    let name = name_of(&mut f, 51, receiver);
    let port = u16::from_be_bytes([name[2], name[3]]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    let more = [corked, DATA, 1, 0x8000, DATA + 0x100, 16];
    assert_eq!(call(&mut f, 44, &more), 1);
    assert_eq!(set(&mut f, corked, 0, 19, 0, 4), 0);
    let last = [corked, DATA, 2, 0, DATA + 0x100, 16];
    assert_eq!(call(&mut f, 44, &last), error(101));
    let came = call(&mut f, 45, &[receiver, DATA + 0x1000, 8, 0x40]);
    assert_eq!(came, error(11));
}
/// What main does, which sockets that may bind any address leave as it is:
/// a datagram that waits is checked as it is pushed, so one whose socket
/// was bound anew meanwhile, to an address no route leaves from, is refused;
/// and a socket bound to a broadcast address connects after two disconnects.
#[test]
fn a_binding_made_anew_is_checked_as_before() {
    let mut f = network_fixture(&[]);
    let error = |n: i32| Errno(n).to_syscall_return();
    let receiver = f.ret(41, [2, 2, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [receiver, DATA + 0x100, 16, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, receiver);
    let port = u16::from_be_bytes([name[2], name[3]]);
    let mapped = |f: &Fixture, ip: [u8; 4], port: u16| {
        let mut raw = [0; 28];
        raw[0] = 10;
        raw[2..4].copy_from_slice(&port.to_be_bytes());
        raw[18..20].copy_from_slice(&[0xff; 2]);
        raw[20..24].copy_from_slice(&ip);
        f.mem.write(GuestAddr(DATA + 0x100), &raw).unwrap();
    };
    let six = f.ret(41, [10, 2, 0, 0, 0, 0]);
    mapped(&f, [127, 0, 0, 1], port);
    let more = [six, DATA, 1, 0x8000, DATA + 0x100, 28];
    assert_eq!(f.ret(44, more), 1);
    f.mem.write(GuestAddr(DATA + 0x100), &[0u8; 28]).unwrap();
    assert_eq!(f.ret(42, [six, DATA + 0x100, 16, 0, 0, 0]), 0);
    mapped(&f, [127, 255, 255, 255], 0);
    assert_eq!(f.ret(49, [six, DATA + 0x100, 28, 0, 0, 0]), 0);
    mapped(&f, [127, 0, 0, 1], port);
    let last = [six, DATA, 1, 0, DATA + 0x100, 28];
    assert_eq!(f.ret(44, last), error(101));

    let (listener, port) = loopback_listener(&mut f, 4);
    let client = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 255, 255, 255], 0);
    assert_eq!(f.ret(49, [client, DATA + 0x100, 16, 0, 0, 0]), 0);
    for _ in 0..2 {
        f.mem.write(GuestAddr(DATA + 0x100), &[0u8; 16]).unwrap();
        assert_eq!(f.ret(42, [client, DATA + 0x100, 16, 0, 0, 0]), 0);
    }
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(42, [client, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(readable(&mut f, listener) & 1, 1);
}
/// An IPv6 socket bound to an IPv4-mapped address sends and connects to no
/// IPv6 one, and `::` is `127.0.0.1` from it, whatever looks at the packet.
#[test]
fn an_ipv4_mapped_source_reaches_ipv4_alone() {
    let name6 = |f: &mut Fixture, number: u64, fd: u64| {
        f.mem
            .write(GuestAddr(DATA + 0x240), &28u32.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(number, [fd, DATA + 0x280, DATA + 0x240, 0, 0, 0]), 0);
        let mut name = [0; 28];
        f.mem.read(GuestAddr(DATA + 0x280), &mut name).unwrap();
        name
    };
    for source in [[127, 0, 0, 1], [0; 4]] {
        let mut f = network_fixture(&[]);
        let mut address = [0; 28];
        address[0] = 10;
        f.mem.write(GuestAddr(DATA + 0x100), &address).unwrap();
        let ends = [2, 1].map(|kind| {
            let end = f.ret(41, [10, kind, 0, 0, 0, 0]);
            assert_eq!(f.ret(49, [end, DATA + 0x100, 28, 0, 0, 0]), 0);
            classic_filter(&mut f, end, &[(0x06, 0, 0, 0xffff)]);
            (kind, end, name6(&mut f, 51, end))
        });
        assert_eq!(f.ret(50, [ends[1].1, 4, 0, 0, 0, 0]), 0);
        for (kind, end, name) in ends {
            address[18..20].copy_from_slice(&[0xff; 2]);
            address[20..24].copy_from_slice(&source);
            f.mem.write(GuestAddr(DATA + 0x100), &address).unwrap();
            let from = f.ret(41, [10, kind, 0, 0, 0, 0]);
            assert_eq!(f.ret(49, [from, DATA + 0x100, 28, 0, 0, 0]), 0);
            let mut to = name;
            to[23] = 1;
            f.mem.write(GuestAddr(DATA + 0x140), &to).unwrap();
            f.mem.write(GuestAddr(DATA + 0x180), &name).unwrap();
            let refused = Errno(97).to_syscall_return();
            if kind == 2 {
                let send = |f: &mut Fixture, to: u64| f.ret(44, [from, DATA, 3, 0, to, 28]);
                assert_eq!(send(&mut f, DATA + 0x140), refused);
                assert_eq!(send(&mut f, DATA + 0x180), 3);
                f.mem
                    .write(GuestAddr(DATA + 0x200), &28u32.to_le_bytes())
                    .unwrap();
                let read = [end, DATA, 64, 0x40, DATA + 0x1c0, DATA + 0x200];
                assert_eq!(f.ret(45, read), 3);
                let mut came = [0; 16];
                f.mem.read(GuestAddr(DATA + 0x1c8), &mut came).unwrap();
                assert_eq!(came[10..], [0xff, 0xff, 127, 0, 0, 1]);
            }
            assert_eq!(f.ret(42, [from, DATA + 0x140, 28, 0, 0, 0]), refused);
            assert_eq!(name6(&mut f, 51, from)[20..24], source);
            assert_eq!(f.ret(42, [from, DATA + 0x180, 28, 0, 0, 0]), 0);
            let peer = name6(&mut f, 52, from);
            assert_eq!(peer[18..24], [0xff, 0xff, 127, 0, 0, 1]);
        }
    }
}
/// An IPv6 socket bound to an IPv4-mapped multicast or broadcast address,
/// which every namespace takes, connects to no IPv6 address, as from any
/// other IPv4-mapped one (`ip6_dst_lookup_tail`).
#[test]
fn a_group_or_broadcast_address_is_not_elsewhere() {
    let mut f = network_fixture(&[]);
    for last in [[224, 0, 0, 1], [255, 255, 255, 255], [127, 255, 255, 255]] {
        let listener = f.ret(41, [10, 1, 0, 0, 0, 0]);
        loopback6(&f, DATA + 0x100, 10, 0);
        assert_eq!(f.ret(49, [listener, DATA + 0x100, 28, 0, 0, 0]), 0);
        assert_eq!(f.ret(50, [listener, 4, 0, 0, 0, 0]), 0);
        let name = name_of(&mut f, 51, listener);
        let port = u16::from_be_bytes([name[2], name[3]]);
        let client = f.ret(41, [10, 1 | 0o4000, 0, 0, 0, 0]);
        let mut mapped = [0; 28];
        mapped[0] = 10;
        mapped[18..20].copy_from_slice(&[0xff; 2]);
        mapped[20..24].copy_from_slice(&last);
        f.mem.write(GuestAddr(DATA + 0x100), &mapped).unwrap();
        let bound = f.ret(49, [client, DATA + 0x100, 28, 0, 0, 0]);
        assert_eq!(bound, 0, "{last:?}");
        loopback6(&f, DATA + 0x100, 10, port);
        let connected = f.ret(42, [client, DATA + 0x100, 28, 0, 0, 0]);
        assert_eq!(connected, Errno(97).to_syscall_return(), "{last:?}");
        assert_eq!(readable(&mut f, listener) & 1, 0, "{last:?}");
    }
}
/// From an address its namespace does not have, a socket sends nothing out
/// through a veth end: the far end hears of no such neighbour.
#[test]
fn nothing_leaves_a_veth_end_from_an_address_that_is_not_here() {
    let mut f = Fixture::new();
    f.host.now.store(10_000_000_000, Ordering::SeqCst);
    let (ns_a, ns_b) = pair_of_namespaces(&mut f);
    enter(&mut f, ns_a);
    let error = |n: i32| Errno(n).to_syscall_return();
    f.mem
        .write(GuestAddr(DATA + 0x200), &1u32.to_le_bytes())
        .unwrap();
    for kind in [2, 1 | 0o4000] {
        let socket = f.ret(41, [2, kind, 0, 0, 0, 0]);
        assert_eq!(f.ret(54, [socket, 0, 19, DATA + 0x200, 4, 0]), 0);
        inet_address(&f, DATA + 0x100, [192, 0, 2, 1], 0);
        assert_eq!(f.ret(49, [socket, DATA + 0x100, 16, 0, 0, 0]), 0);
        inet_address(&f, DATA + 0x100, [10, 0, 0, 2], 9);
        if kind == 2 {
            let to = [socket, DATA, 1, 0, DATA + 0x100, 16];
            assert_eq!(f.ret(44, to), error(101));
        }
        assert_eq!(f.ret(42, [socket, DATA + 0x100, 16, 0, 0, 0]), error(101));
    }
    // How it was bound decides, not what the socket may do now.
    let six = f.ret(41, [10, 2, 0, 0, 0, 0]);
    assert_eq!(f.ret(54, [six, 41, 78, DATA + 0x200, 4, 0]), 0);
    let at = |f: &Fixture, last: u8, port: u16| {
        let mut raw = [0; 28];
        raw[0] = 10;
        raw[2..4].copy_from_slice(&port.to_be_bytes());
        raw[8..24].copy_from_slice(&documentation(last));
        f.mem.write(GuestAddr(DATA + 0x100), &raw).unwrap();
    };
    at(&f, 0x99, 0);
    assert_eq!(f.ret(49, [six, DATA + 0x100, 28, 0, 0, 0]), 0);
    f.mem
        .write(GuestAddr(DATA + 0x200), &0u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [six, 41, 78, DATA + 0x200, 4, 0]), 0);
    at(&f, 2, 9);
    let to = [six, DATA, 1, 0, DATA + 0x100, 28];
    assert_eq!(f.ret(44, to), error(101));
    assert_eq!(f.ret(42, [six, DATA + 0x100, 28, 0, 0, 0]), error(101));
    enter(&mut f, ns_b);
    let neighbours = read_file(&mut f, b"/proc/net/arp\0");
    assert!(!neighbours.contains("192.0.2.1"), "{neighbours}");
}
/// The address a connection off the loopback took for a socket is the
/// host's, which the guest's namespace need not have: it is not one the
/// guest bound, so the socket sends, asks the stub and connects again.
#[test]
fn a_source_a_connection_took_is_not_one_the_guest_bound() {
    let mut f = network_fixture(&["192.0.2.1", "example.com:443"]);
    *f.host.route.lock().unwrap() = Some(Ok(core::net::IpAddr::from([10, 0, 2, 15])));
    let receiver = f.ret(41, [2, 2, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [receiver, DATA + 0x100, 16, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, receiver);
    let port = u16::from_be_bytes([name[2], name[3]]);
    let u = f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [192, 0, 2, 1], 53);
    assert_eq!(f.ret(42, [u, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(&name_of(&mut f, 51, u)[4..8], &[10, 0, 2, 15]);
    let len = dns_query(&f, DATA + 0x2000, "example.com", 1);
    assert_eq!(f.ret(44, [u, DATA + 0x2000, len, 0, 0, 0]), len);
    assert_eq!(f.host.lookups.lock().unwrap().len(), 1);
    // To an address it names, and connected anew, to the loopback.
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(44, [u, DATA, 1, 0, DATA + 0x100, 16]), 1);
    assert_eq!(f.ret(42, [u, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(44, [u, DATA, 2, 0, 0, 0]), 2);
    assert_eq!(f.ret(45, [receiver, DATA + 0x1000, 8, 0x40, 0, 0]), 1);
    assert_eq!(f.ret(45, [receiver, DATA + 0x1000, 8, 0x40, 0, 0]), 2);
}
/// What a local route covers is here, though no device has the address: a
/// connection from such an IPv6 one is answered, and waits for nobody once
/// the route is gone.
#[test]
fn an_ipv6_address_that_a_local_route_covers_is_answered() {
    let mut f = network_fixture(&[]);
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    let request = |f: &mut Fixture, kind: u16, flags: u16, payload: &[u8]| {
        let fd = f.ret(41, [16, 3, 0, 0, 0, 0]);
        let len = netlink_request(f, DATA, kind, flags, 1, payload);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        assert_eq!(netlink_replies(f, fd)[0].4[..4], [0; 4], "{kind}");
    };
    let up = [0u32, 1, 1, 1].map(u32::to_le_bytes).concat();
    request(&mut f, 16, 0x405, &up);
    // `local 2001:db8::/64 dev lo`, in the local table.
    let mut route = vec![10, 64, 0, 0, 255, 3, 254, 2, 0, 0, 0, 0, 20, 0, 1, 0];
    route.extend(documentation(0));
    route.extend([8, 0, 4, 0, 1, 0, 0, 0]);
    let listener = f.ret(41, [10, 1 | 0o4000, 0, 0, 0, 0]);
    let at = |f: &Fixture, ip: [u8; 16], port: u16| {
        let mut raw = [0; 28];
        raw[0] = 10;
        raw[2..4].copy_from_slice(&port.to_be_bytes());
        raw[8..24].copy_from_slice(&ip);
        f.mem.write(GuestAddr(DATA + 0x100), &raw).unwrap();
    };
    let here = core::net::Ipv6Addr::LOCALHOST.octets();
    at(&f, here, 0);
    assert_eq!(f.ret(49, [listener, DATA + 0x100, 28, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 4, 0, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, listener);
    let port = u16::from_be_bytes([name[2], name[3]]);
    // One on every address, for a connection to what the route covers.
    let every = f.ret(41, [10, 1 | 0o4000, 0, 0, 0, 0]);
    at(&f, [0; 16], 0);
    assert_eq!(f.ret(49, [every, DATA + 0x100, 28, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [every, 4, 0, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, every);
    let every_port = u16::from_be_bytes([name[2], name[3]]);
    for (change, answered) in [(None, 0), (Some(24), 1), (Some(25), 0)] {
        if let Some(kind) = change {
            request(&mut f, kind, if kind == 24 { 0x405 } else { 5 }, &route);
        }
        let client = f.ret(41, [10, 1 | 0o4000, 0, 0, 0, 0]);
        f.mem
            .write(GuestAddr(DATA + 0x200), &1u32.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [client, 41, 78, DATA + 0x200, 4, 0]), 0);
        at(&f, documentation(9), 0);
        assert_eq!(f.ret(49, [client, DATA + 0x100, 28, 0, 0, 0]), 0);
        at(&f, here, port);
        f.ret(42, [client, DATA + 0x100, 28, 0, 0, 0]);
        let heard = [listener, client].map(|fd| readable(&mut f, fd) & 5);
        assert_eq!(heard, [answered, answered * 4], "{change:?}");
        assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
        while (f.ret(288, [listener, 0, 0, 0, 0, 0]) as i64) > 0 {}
        let client = f.ret(41, [10, 1 | 0o4000, 0, 0, 0, 0]);
        at(&f, documentation(9), every_port);
        f.ret(42, [client, DATA + 0x100, 28, 0, 0, 0]);
        assert_eq!(readable(&mut f, every) & 1, answered, "to it, {change:?}");
        assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
        while (f.ret(288, [every, 0, 0, 0, 0, 0]) as i64) > 0 {}
    }
}
/// Sockets bound, with no option, to an address that is then taken away
/// have no source to send from: a datagram and a connection are
/// `ENETUNREACH`, a connected socket's too, but for a datagram that waited,
/// whose route was found before. With the address back they go again.
#[test]
fn a_socket_whose_address_is_taken_away_reaches_nobody_until_it_is_back() {
    let mut f = network_fixture(&[]);
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    let request = |f: &mut Fixture, kind: u16, flags: u16, payload: &[u8]| {
        let fd = f.ret(41, [16, 3, 0, 0, 0, 0]);
        let len = netlink_request(f, DATA, kind, flags, 1, payload);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        assert_eq!(netlink_replies(f, fd)[0].4[..4], [0; 4], "{kind}");
    };
    request(
        &mut f,
        16,
        0x405,
        &[0u32, 1, 1, 1].map(u32::to_le_bytes).concat(),
    );
    let there = [198, 51, 100, 9];
    let mut address = vec![2, 32, 0, 0];
    address.extend(1u32.to_le_bytes());
    address.extend([8, 0, 2, 0]);
    address.extend(there);
    let receiver = f.ret(41, [2, 2, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [receiver, DATA + 0x100, 16, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, receiver);
    let port = u16::from_be_bytes([name[2], name[3]]);
    let (listener, listens) = loopback_listener(&mut f, 4);
    request(&mut f, 20, 0x405, &address);
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    let waits = f.ret(41, [2, 2, 0, 0, 0, 0]);
    let joined = f.ret(41, [2, 2, 0, 0, 0, 0]);
    let tcp = f.ret(41, [2, 1 | 0o4000, 0, 0, 0, 0]);
    for socket in [udp, waits, joined, tcp] {
        inet_address(&f, DATA + 0x100, there, 0);
        assert_eq!(f.ret(49, [socket, DATA + 0x100, 16, 0, 0, 0]), 0);
    }
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(42, [joined, DATA + 0x100, 16, 0, 0, 0]), 0);
    // `MSG_MORE`: the datagram waits while the address goes.
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(44, [waits, DATA, 1, 0x8000, DATA + 0x100, 16]), 1);
    request(&mut f, 21, 5, &address);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    let sent = f.ret(44, [udp, DATA, 1, 0, DATA + 0x100, 16]);
    let on = f.ret(44, [joined, DATA, 1, 0, 0, 0]);
    let connected = f.ret(42, [udp, DATA + 0x100, 16, 0, 0, 0]);
    let then = f.ret(44, [udp, DATA, 1, 0, 0, 0]);
    let pushed = f.ret(44, [waits, DATA, 2, 0, DATA + 0x100, 16]);
    let taken = [0; 2].map(|_| f.ret(45, [receiver, DATA + 0x400, 64, 0x40, 0, 0]) as i64);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], listens);
    let stream = f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]);
    let heard = readable(&mut f, listener) & 1;
    let rows = [sent, on, connected, then, pushed, stream].map(|r| r as i64);
    let gone = [-101, -101, -101, -89, 2, -101];
    assert_eq!((rows, taken, heard), (gone, [3, -11], 0));
    request(&mut f, 20, 0x405, &address);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    let sent = f.ret(44, [udp, DATA, 1, 0, DATA + 0x100, 16]);
    let on = f.ret(44, [joined, DATA, 1, 0, 0, 0]);
    let taken = [0; 3].map(|_| f.ret(45, [receiver, DATA + 0x400, 64, 0x40, 0, 0]) as i64);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], listens);
    let stream = f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]);
    let heard = readable(&mut f, listener) & 1;
    let rows = [sent, on, stream].map(|r| r as i64);
    assert_eq!((rows, taken, heard), ([1, 1, -115], [1, 1, -11], 1));
}
/// What changes nothing at a veth end. An IPv6 socket whose address is taken away
/// sends to the peer whatever IPv4's `ip_nonlocal_bind` says, and a TCP
/// socket bound to a subnet's broadcast address connects after two
/// disconnects and the subnet's end.
#[test]
fn an_address_taken_away_at_a_veth_end_changes_nothing() {
    let mut f = Fixture::new();
    f.host.now.store(10_000_000_000, Ordering::SeqCst);
    let (ns_a, _) = pair_of_namespaces(&mut f);
    enter(&mut f, ns_a);
    let request = |f: &mut Fixture, kind: u16, flags: u16, payload: &[u8]| {
        let fd = f.ret(41, [16, 3, 0, 0, 0, 0]);
        let len = netlink_request(f, DATA, kind, flags, 1, payload);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        assert_eq!(netlink_replies(f, fd)[0].4[..4], [0; 4], "{kind}");
    };
    request(
        &mut f,
        16,
        0x405,
        &[0u32, 1, 1, 1].map(u32::to_le_bytes).concat(),
    );
    let (listener, listens) = loopback_listener(&mut f, 4);
    let at = |f: &Fixture, last: u8, port: u16| {
        let mut raw = [0; 28];
        raw[0] = 10;
        raw[2..4].copy_from_slice(&port.to_be_bytes());
        raw[8..24].copy_from_slice(&documentation(last));
        f.mem.write(GuestAddr(DATA + 0x100), &raw).unwrap();
    };
    // A second address of the end's prefix, whose route stays without it.
    // `IFA_F_NODAD`: it is there at once.
    let mut second = vec![10, 64, 2, 0];
    second.extend(1000u32.to_le_bytes());
    second.extend([20, 0, 2, 0]);
    second.extend(documentation(0x33));
    request(&mut f, 20, 0x405, &second);
    let six = f.ret(41, [10, 2, 0, 0, 0, 0]);
    at(&f, 0x33, 0);
    assert_eq!(f.ret(49, [six, DATA + 0x100, 28, 0, 0, 0]), 0);
    let tcp = f.ret(41, [2, 1 | 0o4000, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [10, 0, 0, 255], 0);
    assert_eq!(f.ret(49, [tcp, DATA + 0x100, 16, 0, 0, 0]), 0);
    for _ in 0..2 {
        f.mem.write(GuestAddr(DATA + 0x100), &[0; 16]).unwrap();
        assert_eq!(f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]), 0);
    }
    request(&mut f, 21, 5, &second);
    let mut subnet = vec![2, 24, 0, 0];
    subnet.extend(1000u32.to_le_bytes());
    subnet.extend([8, 0, 2, 0, 10, 0, 0, 1]);
    request(&mut f, 21, 5, &subnet);
    let path = b"/proc/sys/net/ipv4/ip_nonlocal_bind\0";
    f.mem.write(GuestAddr(DATA), path).unwrap();
    let file = f.ret(257, [-100i64 as u64, DATA, 1, 0, 0, 0]);
    f.mem.write(GuestAddr(DATA + 0x800), b"1\n").unwrap();
    assert_eq!(f.ret(1, [file, DATA + 0x800, 2, 0, 0, 0]), 2);
    at(&f, 2, 9);
    let sent = f.ret(44, [six, DATA, 1, 0, DATA + 0x100, 28]);
    let connected = f.ret(42, [six, DATA + 0x100, 28, 0, 0, 0]);
    let then = f.ret(44, [six, DATA, 1, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], listens);
    let stream = f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]);
    let heard = readable(&mut f, listener) & 1;
    let rows = [sent, connected, then, stream].map(|r| r as i64);
    assert_eq!((rows, heard), ([1, 0, 1, -115], 1));
}
/// A link-local address that only another device than the one the socket
/// names has is missing to `bind` alone, which takes it with
/// `IPV6_FREEBIND`. The socket then connects as one bound to an address
/// that is here, while a device has it, and as one bound elsewhere once
/// none does.
#[test]
fn only_bind_misses_an_address_another_device_has() {
    let mut f = Fixture::new();
    f.host.now.store(10_000_000_000, Ordering::SeqCst);
    let (ns_a, _) = pair_of_namespaces(&mut f);
    enter(&mut f, ns_a);
    let request = |f: &mut Fixture, kind: u16, flags: u16, payload: &[u8]| {
        let fd = f.ret(41, [16, 3, 0, 0, 0, 0]);
        let len = netlink_request(f, DATA, kind, flags, 1, payload);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        assert_eq!(netlink_replies(f, fd)[0].4[..4], [0; 4], "{kind}");
    };
    request(
        &mut f,
        16,
        0x405,
        &[0u32, 1, 1, 1].map(u32::to_le_bytes).concat(),
    );
    // fe80::5 on the veth end, with `IFA_F_NODAD`.
    let mut local = [0u8; 16];
    (local[0], local[1], local[15]) = (0xfe, 0x80, 5);
    let mut address = vec![10, 64, 2, 0];
    address.extend(1000u32.to_le_bytes());
    address.extend([20, 0, 2, 0]);
    address.extend(local);
    request(&mut f, 20, 0x405, &address);
    let listener = f.ret(41, [10, 1, 0, 0, 0, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x100), &{
            let mut any = [0u8; 28];
            any[0] = 10;
            any
        })
        .unwrap();
    assert_eq!(f.ret(49, [listener, DATA + 0x100, 28, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 4, 0, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, listener);
    let port = u16::from_be_bytes([name[2], name[3]]);
    // Named with the loopback's scope, which is the socket's device then.
    let scoped = |f: &Fixture| {
        let mut raw = [0; 28];
        raw[0] = 10;
        raw[8..24].copy_from_slice(&local);
        raw[24..28].copy_from_slice(&1u32.to_le_bytes());
        f.mem.write(GuestAddr(DATA + 0x100), &raw).unwrap();
    };
    let client = |f: &mut Fixture, freebind: u32| {
        let fd = f.ret(41, [10, 1 | 0o4000, 0, 0, 0, 0]);
        f.mem
            .write(GuestAddr(DATA + 0x200), &freebind.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [fd, 41, 78, DATA + 0x200, 4, 0]), 0);
        scoped(f);
        (fd, f.ret(49, [fd, DATA + 0x100, 28, 0, 0, 0]) as i64)
    };
    assert_eq!(client(&mut f, 0).1, -99);
    let (first, second) = (client(&mut f, 1), client(&mut f, 1));
    assert_eq!((first.1, second.1), (0, 0));
    let connect = |f: &mut Fixture, fd: u64| {
        loopback6(f, DATA + 0x100, 10, port);
        f.ret(42, [fd, DATA + 0x100, 28, 0, 0, 0]) as i64
    };
    // While the veth end has it, the connection is answered.
    assert_eq!(connect(&mut f, first.0), -115);
    assert_eq!(readable(&mut f, listener) & 1, 1);
    assert!(f.ret(43, [listener, 0, 0, 0, 0, 0]) < 1024);
    assert_eq!(readable(&mut f, listener) & 1, 0);
    // Once no device has it, nothing answers.
    request(&mut f, 21, 5, &address);
    assert_eq!(connect(&mut f, second.0), -115);
    assert_eq!(readable(&mut f, listener) & 1, 0);
}
/// A listener on an address its namespace does not have yet (`IP_FREEBIND`)
/// is not reached before that comes, and is once it has.
#[test]
fn a_listener_hears_once_its_address_is_there() {
    let mut f = network_fixture(&[]);
    let namespace = f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]);
    assert_eq!(namespace, 0);
    let request = |f: &mut Fixture, kind: u16, payload: &[u8]| {
        let fd = f.ret(41, [16, 3, 0, 0, 0, 0]);
        let len = netlink_request(f, DATA, kind, 0x405, 1, payload);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        assert_eq!(netlink_replies(f, fd)[0].4[..4], [0; 4], "{kind}");
    };
    request(&mut f, 16, &[0u32, 1, 1, 1].map(u32::to_le_bytes).concat());
    let there = [198, 51, 100, 7];
    let listener = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x200), &1u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [listener, 0, 15, DATA + 0x200, 4, 0]), 0);
    inet_address(&f, DATA + 0x100, there, 7000);
    assert_eq!(f.ret(49, [listener, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 4, 0, 0, 0, 0]), 0);
    let connect = |f: &mut Fixture| {
        let client = f.ret(41, [2, 1, 0, 0, 0, 0]);
        inet_address(f, DATA + 0x100, there, 7000);
        f.ret(42, [client, DATA + 0x100, 16, 0, 0, 0])
    };
    assert_eq!(connect(&mut f), Errno(101).to_syscall_return());
    let mut address = vec![2, 32, 0, 0];
    address.extend(1u32.to_le_bytes());
    address.extend([8, 0, 2, 0]);
    address.extend(there);
    request(&mut f, 20, &address);
    assert_eq!(connect(&mut f), 0);
    let accepted = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    assert!(accepted < 1024, "{accepted:#x}");
    assert_eq!(name_of(&mut f, 51, accepted)[4..8], there);
}
/// A loopback receiver whose `SO_RCVBUF` is made smaller keeps the window
/// it offered, as Linux does with `tcp_shrink_window` at 0: what then
/// comes past its room is dropped (`TCPRcvQDrop`) and sent again, and all
/// of it arrives in order. With `tcp_shrink_window` at 1 and a window
/// scale, the window shrinks to the room instead, and nothing is dropped.
#[test]
fn a_smaller_receive_buffer_drops_what_does_not_fit_unless_the_window_shrinks() {
    for (shrink, connecting) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut f = network_fixture(&[]);
        let call = |f: &mut Fixture, number: u64, given: &[u64]| {
            let mut args = [0; 6];
            args[..given.len()].copy_from_slice(given);
            f.ret(number, args)
        };
        assert_eq!(
            read_file(&mut f, b"/proc/sys/net/ipv4/tcp_shrink_window\0"),
            "0\n"
        );
        if shrink {
            f.mem
                .write(GuestAddr(DATA), b"/proc/sys/net/ipv4/tcp_shrink_window\0")
                .unwrap();
            let fd = call(&mut f, 257, &[-100i64 as u64, DATA, 1]);
            f.mem.write(GuestAddr(DATA + 0x800), b"1\n").unwrap();
            assert_eq!(call(&mut f, 1, &[fd, DATA + 0x800, 2]), 2);
            assert_eq!(call(&mut f, 3, &[fd]), 0);
        }
        let set_buffer = |f: &mut Fixture, fd: u64, bytes: u32| {
            f.mem
                .write(GuestAddr(DATA + 0x200), &bytes.to_le_bytes())
                .unwrap();
            assert_eq!(call(f, 54, &[fd, 1, 8, DATA + 0x200, 4]), 0);
        };
        // A receive buffer the guest set, with a window scale of its own, on
        // the listener or on the socket that connects.
        let listener = call(&mut f, 41, &[2, 1]);
        if !connecting {
            set_buffer(&mut f, listener, 256 << 10);
        }
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
        assert_eq!(call(&mut f, 49, &[listener, DATA + 0x100, 16]), 0);
        assert_eq!(call(&mut f, 50, &[listener, 8]), 0);
        let name = name_of(&mut f, 51, listener);
        let client = call(&mut f, 41, &[2, 1]);
        if connecting {
            set_buffer(&mut f, client, 256 << 10);
        }
        let port = u16::from_be_bytes([name[2], name[3]]);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(call(&mut f, 42, &[client, DATA + 0x100, 16]), 0);
        let server = call(&mut f, 43, &[listener]);
        let (writer, reader) = if connecting {
            (server, client)
        } else {
            (client, server)
        };
        // The buffer is made small once a wide window has been offered.
        assert_eq!(call(&mut f, 44, &[writer, DATA, 1, 0x40]), 1);
        assert_eq!(call(&mut f, 45, &[reader, DATA + 0x1000, 1, 0x40]), 1);
        set_buffer(&mut f, reader, 4096);
        let start = f.host.now.load(Ordering::SeqCst);
        let at = |f: &mut Fixture, millis: u64| {
            let now = start + millis * 1_000_000;
            f.host.now.store(now, Ordering::SeqCst);
            let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
            deadlines.run(|| Some(now));
        };
        let drops = tcp_ext(&mut f, "TCPRcvQDrop");
        let whole = (256u64 << 10) + 1;
        let mut sent = 1;
        let mut got = 1;
        let mut millis = 0;
        while got < whole {
            assert!(
                millis < 120_000,
                "{shrink} {connecting}: {got} of {whole} by {millis} ms"
            );
            while sent < whole {
                let r = call(&mut f, 44, &[writer, DATA, 0x1000, 0x40]);
                if r == Errno::EAGAIN.to_syscall_return() {
                    break;
                }
                sent += r;
            }
            millis += 10;
            at(&mut f, millis);
            loop {
                let r = call(&mut f, 45, &[reader, DATA + 0x1000, 0x1000, 0x40]);
                if r == Errno::EAGAIN.to_syscall_return() {
                    break;
                }
                got += r;
            }
        }
        assert_eq!(got, whole, "{shrink} {connecting}");
        let dropped = tcp_ext(&mut f, "TCPRcvQDrop") - drops;
        assert_eq!(
            dropped > 0,
            !shrink,
            "{shrink} {connecting}: {dropped} dropped"
        );
    }
}
#[test]
fn a_small_read_does_not_open_a_full_window() {
    let mut f = network_fixture(&[]);
    // A call with the arguments given, the rest 0.
    let call = |f: &mut Fixture, number: u64, given: &[u64]| {
        let mut args = [0; 6];
        args[..given.len()].copy_from_slice(given);
        f.ret(number, args)
    };
    // SO_RCVBUF 10000 on the listener, which its connection takes: a
    // window of 10000, which the client cuts into segments of 5000.
    let listener = call(&mut f, 41, &[2, 1]);
    f.mem
        .write(GuestAddr(DATA + 0x200), &10000u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [listener, 1, 8, DATA + 0x200, 4, 0]), 0);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [listener, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(call(&mut f, 50, &[listener, 8]), 0);
    let name = name_of(&mut f, 51, listener);
    let client = loopback_client(&mut f, u16::from_be_bytes([name[2], name[3]]));
    let server = call(&mut f, 43, &[listener]);
    while f.ret(44, [client, DATA, 0x1000, 0x40, 0, 0]) != Errno::EAGAIN.to_syscall_return() {}
    let start = f.host.now.load(Ordering::SeqCst);
    let at = |f: &mut Fixture, millis: u64| {
        let now = start + millis * 1_000_000;
        f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    };
    at(&mut f, 10);
    assert_eq!(f.ret(45, [server, DATA + 0x1000, 3000, 0x40, 0, 0]), 3000);
    // The probe timer finds the window still shut.
    for millis in [500, 1000, 2000, 4000] {
        at(&mut f, millis);
    }
    assert_eq!(f.ret(45, [server, DATA + 0x1000, 0x4000, 0x40, 0, 0]), 7000);
    // Then the buffer is empty, and the window opens whole.
    at(&mut f, 4010);
    assert_eq!(
        f.ret(45, [server, DATA + 0x1000, 0x4000, 0x40, 0, 0]),
        10000
    );
}
#[test]
fn loopback_buffers_follow_the_sizes_the_guest_sets() {
    let mut f = network_fixture(&[]);
    let set = |f: &mut Fixture, fd: u64, name: u64, bytes: u32| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &bytes.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [fd, 1, name, DATA + 0x200, 4, 0]), 0);
    };
    // Writes 4 KiB at a time without waiting until nothing more fits.
    let fill = |f: &mut Fixture, fd: u64| {
        let mut sent = 0;
        loop {
            let r = f.ret(44, [fd, DATA, 0x1000, 0x40, 0, 0]);
            if r == Errno::EAGAIN.to_syscall_return() {
                return sent;
            }
            sent += r;
        }
    };
    let drain = |f: &mut Fixture, fd: u64| {
        let mut got = 0;
        loop {
            let r = f.ret(45, [fd, DATA + 0x1000, 0x1000, 0x40, 0, 0]);
            if r == Errno::EAGAIN.to_syscall_return() {
                return got;
            }
            got += r;
        }
    };
    // Unset, each way holds 256 KiB.
    let (listener, port) = loopback_listener(&mut f, 8);
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    let whole = 2 * paludarium_host::net::BUFFER as u64;
    // All but the last of the receive window, which, smaller than a
    // segment, waits for the probe timer (`tcp_snd_wnd_test`) and so keeps
    // that much of the send buffer; reading takes it all.
    let sent = fill(&mut f, client);
    assert!(sent < whole && sent > whole - 65536, "{sent}");
    assert_eq!(drain(&mut f, server), sent);
    // SO_SNDBUF 4096 (8192 doubled) on the client, SO_RCVBUF 4096 on the
    // listener, which its connections take: 8192 waiting, 4096 arrived.
    let small = f.ret(41, [2, 1, 0, 0, 0, 0]);
    set(&mut f, small, 8, 4096);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [small, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [small, 8, 0, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, small);
    let client = f.ret(41, [2, 1, 0, 0, 0, 0]);
    set(&mut f, client, 7, 4096);
    inet_address(
        &f,
        DATA + 0x100,
        [127, 0, 0, 1],
        u16::from_be_bytes([name[2], name[3]]),
    );
    assert_eq!(f.ret(42, [client, DATA + 0x100, 16, 0, 0, 0]), 0);
    let server = f.ret(43, [small, 0, 0, 0, 0, 0]);
    assert_eq!(fill(&mut f, client), 12288);
    // Reading moves more along, and a larger SO_SNDBUF set later takes
    // more at once.
    assert_eq!(drain(&mut f, server), 12288);
    set(&mut f, client, 7, 16384);
    assert_eq!(fill(&mut f, client), 32768 + 4096);
}
/// `TCP_LINGER2`: how long a closed socket waits for the other side's end
/// once its own was acknowledged, and below 0 not at all, when one that is
/// closed while it waits resets the connection (`__tcp_close`).
#[test]
fn a_closed_socket_waits_as_long_for_the_other_end_as_it_is_told() {
    let mut f = network_fixture(&[]);
    let at = |f: &mut Fixture, seconds: u64| {
        let now = seconds * SECOND;
        f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    };
    let taken = |f: &mut Fixture, port: u16| {
        let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
        inet_address(f, DATA + 0x100, [127, 0, 0, 1], port);
        let bound = f.ret(49, [fd, DATA + 0x100, 16, 0, 0, 0]);
        assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
        bound != 0
    };
    let (listener, port) = loopback_listener(&mut f, 8);
    let mut now = 1_000;
    for (seconds, kept, waits) in [
        (5, 5, 5),
        (0, 60, 60),
        (i32::MAX, 120, 120),
        (i32::MIN, -1, 0),
    ] {
        at(&mut f, now);
        let client = loopback_client(&mut f, port);
        let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
        f.mem
            .write(GuestAddr(DATA + 0x280), &seconds.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [client, 6, 8, DATA + 0x280, 4, 0]), 0);
        assert_eq!(int_option(&mut f, client, 6, 8), (0, kept));
        let name = name_of(&mut f, 51, client);
        let own = u16::from_be_bytes([name[2], name[3]]);
        assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
        if waits > 0 {
            at(&mut f, now + waits - 1);
            assert!(taken(&mut f, own), "{seconds}");
        }
        at(&mut f, now + waits + 1);
        assert!(!taken(&mut f, own), "{seconds}");
        assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
        now += 1_000;
    }
    // One that ended first resets the connection as it closes; the other
    // side has the end still, which came before the error.
    at(&mut f, now);
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    assert_eq!(f.ret(54, [client, 6, 8, DATA + 0x280, 4, 0]), 0);
    assert_eq!(f.ret(48, [client, 1, 0, 0, 0, 0]), 0);
    at(&mut f, now + 1);
    let before = tcp_ext(&mut f, "TCPAbortOnLinger");
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    assert_eq!(tcp_ext(&mut f, "TCPAbortOnLinger"), before + 1);
    assert_eq!(f.ret(45, [server, DATA + 0x2000, 16, 0x40, 0, 0]), 0);
    assert_eq!(
        f.ret(44, [server, DATA + 0x2000, 1, 0x4000, 0, 0]),
        Errno::EPIPE.to_syscall_return()
    );
}
/// `TCP_INQ` tells each `recvmsg` of what is left to read, the other side's
/// end as one more (`tcp_inq_hint`).
#[test]
fn a_tcp_socket_with_tcp_inq_tells_what_is_left() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 8);
    f.mem
        .write(GuestAddr(DATA + 0x280), &1u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [listener, 6, 36, DATA + 0x280, 4, 0]), 0);
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    assert_eq!(int_option(&mut f, server, 6, 36), (0, 1));
    // recvmsg of `len` bytes: what it returns and the number it was told.
    let receive = |f: &mut Fixture, len: u64, flags: u64| {
        let vector = [DATA + 0x1000, len];
        let header = [0, 0, DATA + 0x280, 1, DATA + 0x300, 64, 0];
        for (at, words) in [(0x280, &vector[..]), (0x200, &header[..])] {
            let raw: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            f.mem.write(GuestAddr(DATA + at), &raw).unwrap();
        }
        let got = f.ret(47, [server, DATA + 0x200, flags, 0, 0, 0]);
        assert_eq!(read_u32(f, DATA + 0x228), 24);
        let message = [0x300, 0x308, 0x30c, 0x310].map(|at| read_u32(f, DATA + at));
        assert_eq!(message[..3], [20, 6, 36]);
        (got, message[3])
    };
    assert_eq!(f.ret(1, [client, DATA + 0x1000, 10, 0, 0, 0]), 10);
    assert_eq!(receive(&mut f, 4, 2), (4, 10));
    assert_eq!(receive(&mut f, 4, 0), (4, 6));
    assert_eq!(receive(&mut f, 9, 0), (6, 0));
    assert_eq!(f.ret(1, [client, DATA + 0x1000, 3, 0, 0, 0]), 3);
    assert_eq!(f.ret(48, [client, 1, 0, 0, 0, 0]), 0);
    assert_eq!(receive(&mut f, 2, 0), (2, 2));
    assert_eq!(receive(&mut f, 2, 0), (1, 1));
    assert_eq!(receive(&mut f, 2, 0), (0, 1));
}
/// A send with `MSG_FASTOPEN` connects and then sends, as no one has a
/// cookie, and `TCP_FASTOPEN_CONNECT` changes nothing of a connect;
/// `tcpi_fastopen_client_fail` tells of both.
#[test]
fn a_fast_open_connects_as_any() {
    const FASTOPEN: u64 = 0x2000_0000;
    let mut f = network_fixture(&[]);
    let fail = |errno: i32| Errno(errno).to_syscall_return();
    let set = |f: &mut Fixture, fd: u64, name: u64, value: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x280), &value.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, 6, name, DATA + 0x280, 4, 0])
    };
    let (listener, port) = loopback_listener(&mut f, 8);
    for (value, kept) in [(5, 5), (5000, 4096)] {
        assert_eq!(set(&mut f, listener, 23, value), 0);
        assert_eq!(int_option(&mut f, listener, 6, 23), (0, kept));
    }
    assert_eq!(set(&mut f, listener, 23, -1), fail(22));
    assert_eq!(set(&mut f, listener, 30, 1), fail(22));

    let client = f.ret(41, [2, 1, 0, 0, 0, 0]);
    f.mem.write(GuestAddr(DATA + 0x180), &[0; 16]).unwrap();
    let to = |at: u64| [client, DATA + 0x1000, 3, FASTOPEN, DATA + at, 16];
    assert_eq!(f.ret(44, to(0x180)), fail(95));
    assert_eq!(
        f.ret(44, [client, DATA + 0x1000, 3, FASTOPEN, 0, 0]),
        fail(22)
    );
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(44, to(0x100)), 3);
    assert_eq!(f.ret(44, to(0x100)), fail(106));
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    assert_eq!(f.ret(45, [server, DATA + 0x2000, 16, 0x40, 0, 0]), 3);
    assert_eq!(int_option(&mut f, server, 6, 23), (0, 0));
    assert_eq!(set(&mut f, server, 23, 1), fail(22));

    let other = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(set(&mut f, other, 30, 2), fail(22));
    assert_eq!(set(&mut f, other, 30, 1), 0);
    assert_eq!(f.ret(42, [other, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(set(&mut f, other, 30, 0), fail(22));
    let failed = [client, other, server].map(|fd| tcp_info(&mut f, fd, 512).1[7] >> 1);
    assert_eq!(failed, [1, 1, 0]);
}
/// `TCP_CONGESTION` takes the names built into Linux, `SO_MAX_PACING_RATE`
/// 4 bytes or 8, and `SO_BUF_LOCK` tells of a buffer that was sized; an
/// accepted connection has its listener's.
#[test]
fn a_tcp_socket_keeps_how_it_is_to_send() {
    let mut f = network_fixture(&[]);
    let fail = |errno: i32| Errno(errno).to_syscall_return();
    let (listener, port) = loopback_listener(&mut f, 8);
    let set = |f: &mut Fixture, fd: u64, level: u64, name: u64, value: &[u8]| {
        f.mem.write(GuestAddr(DATA + 0x280), value).unwrap();
        let len = value.len() as u64;
        f.ret(54, [fd, level, name, DATA + 0x280, len, 0])
    };
    let get = |f: &mut Fixture, fd: u64, level: u64, name: u64, room: u32| {
        f.mem
            .write(GuestAddr(DATA + 0x300), &room.to_le_bytes())
            .unwrap();
        let at = [DATA + 0x400, DATA + 0x300];
        assert_eq!(f.ret(55, [fd, level, name, at[0], at[1], 0]), 0);
        let mut value = vec![0; read_u32(f, at[1]) as usize];
        f.mem.read(GuestAddr(at[0]), &mut value).unwrap();
        value
    };
    assert_eq!(
        get(&mut f, listener, 6, 13, 64),
        *b"cubic\0\0\0\0\0\0\0\0\0\0\0"
    );
    for (name, done) in [
        (&b""[..], fail(22)),
        (b"bbr", fail(2)),
        (b"renox", fail(2)),
        (b"reno\0x", 0),
    ] {
        assert_eq!(set(&mut f, listener, 6, 13, name), done);
    }
    assert_eq!(set(&mut f, listener, 6, 31, b"tls"), fail(2));
    for name in [26, 31] {
        assert_eq!(get(&mut f, listener, 6, name, 64), b"");
    }
    assert_eq!(get(&mut f, listener, 1, 47, 8), [0xff; 8]);
    assert_eq!(set(&mut f, listener, 1, 47, &[0xff; 4]), 0);
    assert_eq!(get(&mut f, listener, 1, 47, 8), [0xff; 8]);
    assert_eq!(set(&mut f, listener, 1, 47, &(1u64 << 33).to_le_bytes()), 0);
    assert_eq!(get(&mut f, listener, 1, 47, 4), [0xff; 4]);
    assert_eq!(set(&mut f, listener, 1, 47, &500u32.to_le_bytes()), 0);
    assert_eq!(get(&mut f, listener, 1, 47, 9), 500u64.to_le_bytes());
    assert_eq!(int_option(&mut f, listener, 1, 72), (0, 0));
    assert_eq!(set(&mut f, listener, 1, 8, &9000u32.to_le_bytes()), 0);
    assert_eq!(int_option(&mut f, listener, 1, 72), (0, 2));
    assert_eq!(set(&mut f, listener, 1, 72, &4u32.to_le_bytes()), fail(22));
    assert_eq!(set(&mut f, listener, 1, 72, &1u32.to_le_bytes()), 0);

    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    assert_eq!(get(&mut f, server, 6, 13, 4), b"reno");
    assert_eq!(get(&mut f, client, 6, 13, 5), b"cubic");
    assert_eq!(int_option(&mut f, server, 1, 47), (0, 500));
    assert_eq!(int_option(&mut f, server, 1, 72), (0, 1));
    // `tcpi_pacing_rate` and `tcpi_max_pacing_rate`.
    let (_, info) = tcp_info(&mut f, server, 512);
    assert_eq!(info[104..120], [500u64, 500].map(u64::to_le_bytes).concat());
}
#[test]
fn loopback_time_wait_holds_the_port_closed_first() {
    let mut f = network_fixture(&[]);
    let bind_on = |f: &mut Fixture, port: u16, reuse: bool| {
        let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
        if reuse {
            f.mem
                .write(GuestAddr(DATA + 0x200), &1u32.to_le_bytes())
                .unwrap();
            assert_eq!(f.ret(54, [fd, 1, 2, DATA + 0x200, 4, 0]), 0);
        }
        inet_address(f, DATA + 0x100, [127, 0, 0, 1], port);
        let r = f.ret(49, [fd, DATA + 0x100, 16, 0, 0, 0]);
        assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
        r
    };
    let port_of = |f: &mut Fixture, fd: u64| {
        let name = name_of(f, 51, fd);
        u16::from_be_bytes([name[2], name[3]])
    };
    let in_use = Errno(98).to_syscall_return();
    let (listener, port) = loopback_listener(&mut f, 8);
    // The client closes first: its port is held, even for SO_REUSEADDR, as
    // the closed socket had none; the server's, which closed second, is not.
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    let client_port = port_of(&mut f, client);
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(0, [server, DATA + 8, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bind_on(&mut f, client_port, false), in_use);
    assert_eq!(bind_on(&mut f, client_port, true), in_use);
    // Until 60 seconds have passed.
    f.host
        .now
        .store(crate::loopback::TIME_WAIT - 1, Ordering::SeqCst);
    assert_eq!(bind_on(&mut f, client_port, false), in_use);
    f.host
        .now
        .store(crate::loopback::TIME_WAIT, Ordering::SeqCst);
    assert_eq!(bind_on(&mut f, client_port, false), 0);
    // The 60 seconds count from the peer's end when it comes later, within
    // 60 seconds of the close (`FIN_WAIT2`, then `TIME_WAIT`).
    let at = |f: &mut Fixture, seconds: u64| f.host.now.store(seconds * SECOND, Ordering::SeqCst);
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    let late_port = port_of(&mut f, client);
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    at(&mut f, 90);
    assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
    at(&mut f, 149);
    assert_eq!(bind_on(&mut f, late_port, false), in_use);
    at(&mut f, 150);
    assert_eq!(bind_on(&mut f, late_port, false), 0);
    // A peer that stays open: the wait for its end gives up 60 seconds
    // after the close (`tcp_fin_timeout`), counted from the close when the
    // socket had shut its side down before.
    for shut in [false, true] {
        let client = loopback_client(&mut f, port);
        let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
        let open_port = port_of(&mut f, client);
        let closed = if shut {
            assert_eq!(f.ret(48, [client, 1, 0, 0, 0, 0]), 0);
            at(&mut f, 180);
            180
        } else {
            150
        };
        assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
        at(&mut f, closed + 59);
        assert_eq!(bind_on(&mut f, open_port, false), in_use);
        at(&mut f, closed + 60);
        assert_eq!(bind_on(&mut f, open_port, false), 0);
        assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
        at(&mut f, 150);
    }
    // A socket that shut its side down first and stays open gives the port
    // it took up 60 seconds after the peer's end, as its own hold goes to
    // `TIME_WAIT`; one the guest bound stays its own until it closes.
    for bound in [false, true] {
        let client = f.ret(41, [2, 1, 0, 0, 0, 0]);
        if bound {
            inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 45000);
            assert_eq!(f.ret(49, [client, DATA + 0x100, 16, 0, 0, 0]), 0);
        }
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(f.ret(42, [client, DATA + 0x100, 16, 0, 0, 0]), 0);
        let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
        let open_port = port_of(&mut f, client);
        assert_eq!(f.ret(48, [client, 1, 0, 0, 0, 0]), 0);
        at(&mut f, 160);
        assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
        at(&mut f, 219);
        assert_eq!(bind_on(&mut f, open_port, false), in_use);
        at(&mut f, 220);
        let expected = if bound { in_use } else { 0 };
        assert_eq!(bind_on(&mut f, open_port, false), expected);
        assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
        assert_eq!(bind_on(&mut f, open_port, false), 0);
        at(&mut f, 150);
    }
    // Held while its peer stays open too; a send to the closed side is
    // answered with a reset, which ends it.
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    let open_port = port_of(&mut f, client);
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bind_on(&mut f, open_port, false), in_use);
    f.mem.write(GuestAddr(DATA), b"x").unwrap();
    assert_eq!(f.ret(1, [server, DATA, 1, 0, 0, 0]), 1);
    assert_eq!(bind_on(&mut f, open_port, false), 0);
    assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
    // Closed with bytes the peer has no room for yet: held while they go
    // (Linux's `FIN_WAIT1`), then in `TIME_WAIT` once its end has reached
    // the peer first; a reset, as the peer closes with them unread, ends it.
    for drained in [true, false] {
        let client = loopback_client(&mut f, port);
        let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
        let full_port = port_of(&mut f, client);
        while f.ret(44, [client, DATA + 0x400, 0x1000, 0x40, 0, 0]) == 0x1000 {}
        assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
        assert_eq!(bind_on(&mut f, full_port, false), in_use);
        if drained {
            while f.ret(0, [server, DATA + 0x400, 0x1000, 0, 0, 0]) > 0 {}
        }
        assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
        let expected = if drained { in_use } else { 0 };
        assert_eq!(bind_on(&mut f, full_port, false), expected);
    }
    // A close with unread input resets: nothing is held.
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    let reset_port = port_of(&mut f, client);
    assert_eq!(f.ret(1, [server, DATA, 1, 0, 0, 0]), 1);
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bind_on(&mut f, reset_port, false), 0);
    assert_eq!(f.ret(3, [listener, 0, 0, 0, 0, 0]), 0);
    // A server that closes first holds the listener's port, which a new
    // socket with SO_REUSEADDR shares when the closed one had it too.
    let reusing = f.ret(41, [2, 1, 0, 0, 0, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x200), &1u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [reusing, 1, 2, DATA + 0x200, 4, 0]), 0);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [reusing, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [reusing, 8, 0, 0, 0, 0]), 0);
    let shared = port_of(&mut f, reusing);
    let client = loopback_client(&mut f, shared);
    let server = f.ret(43, [reusing, 0, 0, 0, 0, 0]);
    assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(3, [reusing, 0, 0, 0, 0, 0]), 0);
    assert_eq!(bind_on(&mut f, shared, false), in_use);
    assert_eq!(bind_on(&mut f, shared, true), 0);
}
/// Sets or reads the `int` option `name` of `SOL_SOCKET`.
fn socket_int(f: &mut Fixture, fd: u64, name: u64, value: Option<i32>) -> i32 {
    if let Some(value) = value {
        f.mem
            .write(GuestAddr(DATA + 0x300), &value.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [fd, 1, name, DATA + 0x300, 4, 0]), 0, "{value}");
    }
    f.mem
        .write(GuestAddr(DATA + 0x308), &4u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(55, [fd, 1, name, DATA + 0x300, DATA + 0x308, 0]), 0);
    let mut raw = [0; 4];
    f.mem.read(GuestAddr(DATA + 0x300), &mut raw).unwrap();
    i32::from_le_bytes(raw)
}
fn send_bytes(f: &mut Fixture, fd: u64, bytes: &[u8], flags: u64) {
    f.mem.write(GuestAddr(DATA), bytes).unwrap();
    let sent = f.ret(44, [fd, DATA, bytes.len() as u64, flags, 0, 0]);
    assert_eq!(sent, bytes.len() as u64);
}
fn receive_bytes(f: &mut Fixture, fd: u64, len: u64, flags: u64) -> Result<Vec<u8>, i64> {
    let r = f.ret(45, [fd, DATA + 0x400, len, flags, 0, 0]) as i64;
    let mut got = vec![0; usize::try_from(r).map_err(|_| r)?];
    f.mem.read(GuestAddr(DATA + 0x400), &mut got).unwrap();
    Ok(got)
}
/// `SO_RCVLOWAT` of a connection of the loopback: poll does not find it
/// readable with fewer bytes, and a blocking `recv` or `read` that has
/// fewer than it and its buffer ask for waits until its time is up and then
/// takes them; one that does not wait takes what there is. Setting it where
/// the bytes are there counts as an arrival. The end of the input is no
/// less than any mark.
#[test]
fn so_rcvlowat_holds_a_loopback_connections_readers_back() {
    const LOWAT: u64 = 18;
    const DONTWAIT: u64 = 0x40;
    const WAITALL: u64 = 0x100;
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 16);
    let client = loopback_client(&mut f, port);
    let server = f.ret(288, [listener, 0, 0, 0, 0, 0]);
    assert_eq!(socket_int(&mut f, server, LOWAT, None), 1);
    assert_eq!(socket_int(&mut f, server, LOWAT, Some(10)), 10);
    assert_eq!(socket_int(&mut f, client, LOWAT, None), 1);
    // SO_RCVTIMEO of 100 ms.
    let mut time = [0; 16];
    time[8..].copy_from_slice(&100_000u64.to_le_bytes());
    f.mem.write(GuestAddr(DATA + 0x300), &time).unwrap();
    assert_eq!(f.ret(54, [server, 1, 20, DATA + 0x300, 16, 0]), 0);
    let timed = |f: &mut Fixture, len: u64, flags: Option<u64>| {
        let start = f.host.now.load(Ordering::SeqCst);
        let got = match flags {
            Some(flags) => receive_bytes(f, server, len, flags).map(|bytes| bytes.len()),
            None => Ok(f.ret(0, [server, DATA + 0x400, len, 0, 0, 0]) as usize),
        };
        let waited = f.host.now.load(Ordering::SeqCst) - start >= 90_000_000;
        (got, waited)
    };
    send_bytes(&mut f, client, b"01234567", 0);
    assert_eq!(readable(&mut f, server) & 1, 0);
    // A peek is not held back.
    assert_eq!(timed(&mut f, 20, Some(2)), (Ok(8), false));
    // No more than the buffer's length is waited for.
    assert_eq!(timed(&mut f, 5, Some(0)), (Ok(5), false));
    assert_eq!(timed(&mut f, 20, Some(DONTWAIT)), (Ok(3), false));
    assert_eq!(timed(&mut f, 20, Some(DONTWAIT)), (Err(-11), false));
    send_bytes(&mut f, client, b"01234567", 0);
    assert_eq!(timed(&mut f, 20, Some(0)), (Ok(8), true));
    send_bytes(&mut f, client, b"01234567", 0);
    assert_eq!(timed(&mut f, 20, None), (Ok(8), true));
    send_bytes(&mut f, client, b"01234567", 0);
    assert_eq!(timed(&mut f, 9, Some(WAITALL)), (Ok(8), true));
    send_bytes(&mut f, client, b"01234567", 0);
    send_bytes(&mut f, client, b"8", 0);
    assert_eq!(readable(&mut f, server) & 1, 0);
    send_bytes(&mut f, client, b"9", 0);
    assert_eq!(readable(&mut f, server) & 1, 1);
    assert_eq!(socket_int(&mut f, server, LOWAT, Some(11)), 11);
    assert_eq!(readable(&mut f, server) & 1, 0);
    // An edge-triggered epoll hears of a mark set where its bytes are.
    let epoll = f.ret(291, [0, 0, 0, 0, 0, 0]);
    let mut event = [0u8; 12];
    event[..4].copy_from_slice(&(1u32 | 1 << 31).to_le_bytes());
    f.mem.write(GuestAddr(DATA + 0x500), &event).unwrap();
    assert_eq!(f.ret(233, [epoll, 1, server, DATA + 0x500, 0, 0]), 0);
    assert_eq!(f.ret(232, [epoll, DATA + 0x500, 1, 0, 0, 0]), 0);
    assert_eq!(socket_int(&mut f, server, LOWAT, Some(12)), 12);
    assert_eq!(f.ret(232, [epoll, DATA + 0x500, 1, 0, 0, 0]), 0);
    assert_eq!(socket_int(&mut f, server, LOWAT, Some(10)), 10);
    assert_eq!(f.ret(232, [epoll, DATA + 0x500, 1, 0, 0, 0]), 1);
    assert_eq!(f.ret(232, [epoll, DATA + 0x500, 1, 0, 0, 0]), 0);
    assert_eq!(socket_int(&mut f, server, LOWAT, Some(9)), 9);
    assert_eq!(f.ret(232, [epoll, DATA + 0x500, 1, 0, 0, 0]), 1);
    assert_eq!(socket_int(&mut f, server, LOWAT, Some(11)), 11);
    assert_eq!(timed(&mut f, 20, Some(0)), (Ok(10), true));
    send_bytes(&mut f, client, b"ab", 0);
    assert_eq!(readable(&mut f, server) & 1, 0);
    assert_eq!(f.ret(48, [client, 1, 0, 0, 0, 0]), 0);
    assert_eq!(readable(&mut f, server) & 1, 1);
    assert_eq!(timed(&mut f, 20, Some(0)), (Ok(2), false));
    assert_eq!(timed(&mut f, 20, Some(0)), (Ok(0), false));
}
/// `SO_RCVLOWAT` is at most half of the receive buffer, which grows to hold
/// it unless the guest set it: then the bytes of a mark above seven eighths
/// of the buffer are still waited for, and read whole. A negative one is
/// the largest there is, and 0 is 1.
#[test]
fn so_rcvlowat_is_held_by_the_receive_buffer() {
    const LOWAT: u64 = 18;
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 16);
    let client = loopback_client(&mut f, port);
    let server = f.ret(288, [listener, 0, 0, 0, 0, 0]);
    let buffer = socket_int(&mut f, server, 8, None);
    assert_eq!(socket_int(&mut f, server, LOWAT, Some(0)), 1);
    assert_eq!(socket_int(&mut f, server, 8, None), buffer);
    assert_eq!(socket_int(&mut f, server, LOWAT, Some(-5)), 16 << 20);
    assert_eq!(socket_int(&mut f, server, 8, None), 32 << 20);
    assert_eq!(socket_int(&mut f, server, LOWAT, Some(400_000)), 400_000);
    assert_eq!(socket_int(&mut f, server, 8, None), 32 << 20);
    assert_eq!(f.ret(72, [client, 4, 0o4000, 0, 0, 0]), 0);
    let came = |f: &mut Fixture, fd: u64| {
        assert_eq!(f.ret(16, [fd, 0x541b, DATA + 0x900, 0, 0, 0]), 0);
        let mut raw = [0; 4];
        f.mem.read(GuestAddr(DATA + 0x900), &mut raw).unwrap();
        i32::from_le_bytes(raw)
    };
    let piece = [7u8; 2000];
    let mut most = 0;
    // The sender goes on as its acknowledgements come, some after a while.
    for step in 0..400u64 {
        if step < 200 {
            send_bytes(&mut f, client, &piece, 0);
        } else {
            f.host.now.fetch_add(50_000_000, Ordering::SeqCst);
        }
        let ready = readable(&mut f, server) & 1;
        let here = came(&mut f, server);
        assert!(ready == 0 || here == 400_000, "{step}: {here}");
        most = most.max(here);
        if ready == 1 {
            break;
        }
    }
    assert_eq!((most, readable(&mut f, server) & 1), (400_000, 1));
    for _ in 0..200 {
        assert_eq!(f.ret(45, [server, DATA, 2000, 0x40, 0, 0]), 2000);
    }
    assert_eq!(f.ret(45, [server, DATA, 2000, 0x40, 0, 0]) as i64, -11);

    // One the guest set keeps its size, and the mark is half of it at most.
    let client = loopback_client(&mut f, port);
    let server = f.ret(288, [listener, 0, 0, 0, 0, 0]);
    assert_eq!(socket_int(&mut f, server, 8, Some(10_000)), 20_000);
    assert_eq!(socket_int(&mut f, server, LOWAT, Some(1_000_000)), 10_000);
    assert_eq!(socket_int(&mut f, server, 8, None), 20_000);
    // A smaller buffer leaves the mark, and is readable once it is full.
    assert_eq!(socket_int(&mut f, server, 8, Some(2500)), 5000);
    assert_eq!(socket_int(&mut f, server, LOWAT, None), 10_000);
    assert_eq!(f.ret(72, [client, 4, 0o4000, 0, 0, 0]), 0);
    let mut ready = 0;
    for _ in 0..200 {
        f.mem.write(GuestAddr(DATA), &[7; 500]).unwrap();
        let _ = f.ret(44, [client, DATA, 500, 0, 0, 0]);
        f.host.now.fetch_add(50_000_000, Ordering::SeqCst);
        ready = readable(&mut f, server) & 1;
        if ready == 1 {
            break;
        }
    }
    assert_eq!(ready, 1);
    // An edge-triggered epoll hears of a buffer made no larger than what
    // waits.
    let epoll = f.ret(291, [0, 0, 0, 0, 0, 0]);
    let mut event = [0u8; 12];
    event[..4].copy_from_slice(&(1u32 | 1 << 31).to_le_bytes());
    f.mem.write(GuestAddr(DATA + 0x500), &event).unwrap();
    assert_eq!(f.ret(233, [epoll, 1, server, DATA + 0x500, 0, 0]), 0);
    assert_eq!(f.ret(232, [epoll, DATA + 0x500, 1, 0, 0, 0]), 1);
    assert_eq!(f.ret(232, [epoll, DATA + 0x500, 1, 0, 0, 0]), 0);
    let full = came(&mut f, server);
    assert!((1..10_000).contains(&full), "{full}");
}
/// An error that comes to a connection once a read under `SO_RCVLOWAT` has
/// bytes stays for the next call.
#[test]
fn a_read_under_so_rcvlowat_leaves_the_reset_for_the_next() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 16);
    let client = loopback_client(&mut f, port);
    let server = f.ret(288, [listener, 0, 0, 0, 0, 0]);
    assert_eq!(socket_int(&mut f, server, 18, Some(100)), 100);
    send_bytes(&mut f, client, &[7; 50], 0);
    // `SO_LINGER` of no time: the close resets.
    f.mem
        .write(GuestAddr(DATA + 0x300), &[1, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    assert_eq!(f.ret(54, [client, 1, 13, DATA + 0x300, 8, 0]), 0);
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        receive_bytes(&mut f, server, 200, 0).map(|b| b.len()),
        Ok(50)
    );
    assert_eq!(receive_bytes(&mut f, server, 200, 0), Err(-104));
    assert_eq!(
        receive_bytes(&mut f, server, 200, 0).map(|b| b.len()),
        Ok(0)
    );
}
/// `SO_RCVLOWAT` is of a connection of the loopback alone: a socket not
/// connected, a listener, one that has disconnected and a UDP socket refuse
/// it and do not tell it, as before.
#[test]
fn so_rcvlowat_is_of_no_other_socket() {
    let mut f = network_fixture(&[]);
    let low = |f: &mut Fixture, fd: u64| {
        f.mem
            .write(GuestAddr(DATA + 0x300), &[5, 0, 0, 0, 4, 0, 0, 0])
            .unwrap();
        let set = f.ret(54, [fd, 1, 18, DATA + 0x300, 4, 0]) as i64;
        (
            set,
            f.ret(55, [fd, 1, 18, DATA + 0x300, DATA + 0x304, 0]) as i64,
        )
    };
    let stream = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(low(&mut f, stream), (-92, -92));
    let datagram = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(low(&mut f, datagram), (-92, -92));
    let (listener, port) = loopback_listener(&mut f, 16);
    assert_eq!(low(&mut f, listener), (-92, -92));
    let client = loopback_client(&mut f, port);
    assert_eq!(low(&mut f, client), (0, 0));
    assert_eq!(socket_int(&mut f, client, 18, None), 5);
    // `connect` with `AF_UNSPEC` ends the connection, and the mark with it.
    f.mem.write(GuestAddr(DATA + 0x100), &[0; 16]).unwrap();
    assert_eq!(f.ret(42, [client, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(low(&mut f, client), (-92, -92));
}
/// A loopback connection whose accepted end, the first, gives up a receive
/// after 100 ms.
fn patient_pair(f: &mut Fixture) -> (u64, u64) {
    let (listener, port) = loopback_listener(f, 16);
    let client = loopback_client(f, port);
    let server = f.ret(288, [listener, 0, 0, 0, 0, 0]);
    let mut time = [0; 16];
    time[8..].copy_from_slice(&100_000u64.to_le_bytes());
    f.mem.write(GuestAddr(DATA + 0x300), &time).unwrap();
    assert_eq!(f.ret(54, [server, 1, 20, DATA + 0x300, 16, 0]), 0);
    (server, client)
}
/// A `recvfrom`'s result, and for how many ms it waited.
fn timed_receive(f: &mut Fixture, a: [u64; 4]) -> (i64, u64) {
    let start = f.host.now.load(Ordering::SeqCst);
    let r = f.ret(45, [a[0], a[1], a[2], a[3], 0, 0]) as i64;
    (r, (f.host.now.load(Ordering::SeqCst) - start) / 1_000_000)
}
/// A receive for all of a buffer whose end cannot be written does not wait
/// to find the bytes that reach the fault, and waits once for fewer.
#[test]
fn a_receive_for_all_of_a_faulting_buffer_does_not_wait_to_look() {
    const WAITALL: u64 = 0x100;
    let mut f = network_fixture(&[]);
    let (server, client) = patient_pair(&mut f);
    let end = DATA + 0x4000;
    send_bytes(&mut f, client, b"abcdef", 0);
    let (r, waited) = timed_receive(&mut f, [server, end - 4, 8, WAITALL]);
    assert_eq!(r, -i64::from(Errno::EFAULT.0));
    assert!(waited < 90, "{waited}");
    assert_eq!(receive_bytes(&mut f, server, 16, 0x40).unwrap(), b"abcdef");
    send_bytes(&mut f, client, b"ab", 0);
    let (r, waited) = timed_receive(&mut f, [server, end - 4, 8, WAITALL]);
    assert_eq!(r, 2);
    assert!((90..190).contains(&waited), "{waited}");
}
/// A peek whose copy faults leaves `SO_PEEK_OFF` where it was, on a
/// connection and on a datagram socket.
#[test]
fn a_peek_that_faults_leaves_the_peek_offset() {
    const PEEK: u64 = 2;
    let mut f = network_fixture(&[]);
    let (server, client) = patient_pair(&mut f);
    let end = DATA + 0x4000;
    let efault = Errno::EFAULT.to_syscall_return();
    socket_int(&mut f, server, 42, Some(0));
    send_bytes(&mut f, client, b"abcdef", 0);
    assert_eq!(f.ret(45, [server, end - 4, 8, PEEK, 0, 0]), efault);
    assert_eq!(socket_int(&mut f, server, 42, None), 0);
    assert_eq!(f.ret(45, [server, end - 8, 8, PEEK, 0, 0]), 6);
    assert_eq!(socket_int(&mut f, server, 42, None), 6);
    // As it goes back where the page went after the peek looked.
    let file = Arc::clone(&f.kernel.files.descriptor(server).unwrap().file);
    crate::inet::of(&file).unwrap().unpeek(4);
    assert_eq!(socket_int(&mut f, server, 42, None), 2);
    crate::inet::of(&file).unwrap().unpeek(4);
    assert_eq!(socket_int(&mut f, server, 42, None), 0);
    socket_int(&mut f, server, 42, Some(-1));
    crate::inet::of(&file).unwrap().unpeek(4);
    assert_eq!(socket_int(&mut f, server, 42, None), -1);

    let socket = f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [socket, DATA + 0x100, 16, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, socket);
    let own = u16::from_be_bytes([name[2], name[3]]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], own);
    assert_eq!(f.ret(42, [socket, DATA + 0x100, 16, 0, 0, 0]), 0);
    socket_int(&mut f, socket, 42, Some(0));
    send_bytes(&mut f, socket, b"abcdef", 0);
    assert_eq!(f.ret(45, [socket, end - 4, 8, PEEK, 0, 0]), efault);
    assert_eq!(socket_int(&mut f, socket, 42, None), 0);
}
/// A read through io_uring of a datagram socket shut down for reading
/// completes with 0, though the ring itself reads without waiting.
#[test]
fn a_ring_read_of_a_datagram_socket_shut_for_reading_ends() {
    let mut f = network_fixture(&[]);
    let socket = f.ret(41, [2, 2, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [socket, DATA + 0x100, 16, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, socket);
    let own = u16::from_be_bytes([name[2], name[3]]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], own);
    assert_eq!(f.ret(42, [socket, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(48, [socket, 0, 0, 0, 0, 0]), 0);
    // A ring of 4 entries, its rings and entries mapped shared.
    let word = |f: &Fixture, at: u64| {
        let mut raw = [0; 4];
        f.mem.read(GuestAddr(at), &mut raw).unwrap();
        u32::from_le_bytes(raw)
    };
    let params = DATA + 0x1000;
    f.mem.write(GuestAddr(params), &[0; 120]).unwrap();
    let ring = f.ret(425, [4, params, 0, 0, 0, 0]);
    assert!(ring < 1024, "{ring:#x}");
    let array = u64::from(word(&f, params + 64));
    let rings = f.ret(9, [0, array + 16, 3, 1, ring, 0]);
    let entries = f.ret(9, [0, 4096, 3, 1, ring, 0x1000_0000]);
    // IORING_OP_READ of 8 bytes, in slot 0.
    let mut sqe = [0; 64];
    (sqe[0], sqe[24], sqe[32]) = (22, 8, 1);
    sqe[4..8].copy_from_slice(&(socket as u32).to_le_bytes());
    sqe[16..24].copy_from_slice(&(DATA + 0x400).to_le_bytes());
    f.mem.write(GuestAddr(entries), &sqe).unwrap();
    f.mem.write(GuestAddr(rings + array), &[0; 4]).unwrap();
    f.mem
        .write(GuestAddr(rings + 4), &1u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(426, [ring, 1, 0, 0, 0, 0]), 1);
    // One completion, of 0.
    assert_eq!((word(&f, rings + 8), word(&f, rings + 12)), (0, 1));
    assert_eq!((word(&f, rings + 64), word(&f, rings + 72)), (1, 0));
}
/// `MSG_PEEK` and `MSG_WAITALL`.
const PEEK_ALL: u64 = 0x102;
/// A peek for all of `len` bytes, as `then` happens once it sleeps: what it
/// gives, and whether it waited to its time ([`patient_pair`]).
fn peek_all(
    f: &mut Fixture,
    fd: u64,
    len: u64,
    then: impl FnOnce() + Send + 'static,
) -> (Result<String, i64>, bool) {
    receive_all(f, (fd, len, PEEK_ALL), then)
}
/// [`peek_all`] with other `flags`.
fn receive_all(
    f: &mut Fixture,
    (fd, len, flags): (u64, u64, u64),
    then: impl FnOnce() + Send + 'static,
) -> (Result<String, i64>, bool) {
    *f.host.action.lock().unwrap() = Some(Box::new(then));
    let (r, waited) = timed_receive(f, [fd, DATA + 0x400, len, flags]);
    *f.host.action.lock().unwrap() = None;
    let got = usize::try_from(r).map_err(|_| r).map(|n| {
        let mut got = vec![0; n];
        f.mem.read(GuestAddr(DATA + 0x400), &mut got).unwrap();
        String::from_utf8(got).unwrap()
    });
    (got, waited >= 90)
}
/// A peek for all of its buffer waits until so many bytes have come, or its
/// time is up, and leaves them; one that does not wait takes what there is.
/// `SO_PEEK_OFF` moves on by each part.
#[test]
fn a_peek_for_all_waits_for_all() {
    const DONTWAIT: u64 = 0x40;
    let mut f = network_fixture(&[]);
    let (server, client) = patient_pair(&mut f);
    let text = |text: &str| Ok(text.to_owned());
    send_bytes(&mut f, client, b"01234567", 0);
    assert_eq!(
        peek_all(&mut f, server, 8, || ()),
        (text("01234567"), false)
    );
    assert_eq!(peek_all(&mut f, server, 9, || ()), (text("01234567"), true));
    let got = timed_receive(&mut f, [server, DATA + 0x400, 9, PEEK_ALL | DONTWAIT]);
    assert_eq!(got, (8, 0));
    let sender = Arc::clone(&f.kernel.files.descriptor(client).unwrap().file);
    let send = |bytes: &'static [u8]| {
        let sender = Arc::clone(&sender);
        move || assert_eq!(sender.write(bytes), Ok(bytes.len()))
    };
    let got = peek_all(&mut f, server, 10, send(b"89a"));
    assert_eq!(got, (text("0123456789"), false));
    socket_int(&mut f, server, 42, Some(9));
    let got = peek_all(&mut f, server, 4, send(b"bcd"));
    assert_eq!(got, (text("9abc"), false));
    assert_eq!(socket_int(&mut f, server, 42, None), 13);
    // With fewer as its time is up, it has moved on by those.
    assert_eq!(peek_all(&mut f, server, 4, || ()), (text("d"), true));
    assert_eq!(socket_int(&mut f, server, 42, None), 14);
    let all = receive_bytes(&mut f, server, 20, DONTWAIT).unwrap();
    assert_eq!(all, b"0123456789abcd");
}
/// A peek for all that started at the urgent mark goes on past the bytes it
/// has and the urgent byte; one that reaches a mark ends there.
#[test]
fn a_peek_for_all_passes_the_urgent_byte_once() {
    let mut f = network_fixture(&[]);
    let (server, client) = patient_pair(&mut f);
    send_bytes(&mut f, client, b"X", 1);
    send_bytes(&mut f, client, b"ab", 0);
    let sender = Arc::clone(&f.kernel.files.descriptor(client).unwrap().file);
    let got = peek_all(&mut f, server, 4, move || {
        sender.write(b"cd").unwrap();
    });
    assert_eq!(got, (Ok("abcd".to_owned()), false));
    send_bytes(&mut f, client, b"Y", 1);
    let got = peek_all(&mut f, server, 9, || ());
    assert_eq!(got, (Ok("abcd".to_owned()), false));
}
/// What ends a peek for all with fewer: bytes that another call reads as it
/// sleeps, and a buffer that holds no more, which a read would have to
/// empty first.
#[test]
fn a_peek_for_all_ends_where_no_wait_gives_it_all() {
    let mut f = network_fixture(&[]);
    let (server, client) = patient_pair(&mut f);
    send_bytes(&mut f, client, b"abcd", 0);
    let reader = Arc::clone(&f.kernel.files.descriptor(server).unwrap().file);
    let got = peek_all(&mut f, server, 6, move || {
        assert_eq!(reader.read(&mut [0; 3]), Ok(3));
    });
    assert_eq!(got, (Ok("abcd".to_owned()), false));
    assert_eq!(receive_bytes(&mut f, server, 9, 0).unwrap(), b"d");
    // `SO_RCVBUF` of 1000 doubles to 2304, whose half is for the bytes.
    assert_eq!(socket_int(&mut f, server, 8, Some(1000)), 2304);
    send_bytes(&mut f, client, &[b'z'; 1000], 0);
    let got = timed_receive(&mut f, [server, DATA + 0x400, 1100, PEEK_ALL]);
    assert_eq!((got.0, got.1 >= 90), (1000, true));
    send_bytes(&mut f, client, &[b'z'; 152], 0);
    for (len, all) in [(1152, 1152), (1153, 1152), (0x2000, 1152)] {
        let got = timed_receive(&mut f, [server, DATA + 0x400, len, PEEK_ALL]);
        assert_eq!(got, (all, 0), "{len}");
    }
}
/// A peek for all whose further bytes run past the memory it can write ends
/// with those before them; where the first do, it is `EFAULT`.
#[test]
fn a_peek_for_all_ends_before_bytes_that_fault() {
    let mut f = network_fixture(&[]);
    let (server, client) = patient_pair(&mut f);
    let at = DATA + 0x4000 - 5;
    let sender = Arc::clone(&f.kernel.files.descriptor(client).unwrap().file);
    socket_int(&mut f, server, 42, Some(0));
    send_bytes(&mut f, client, b"abc", 0);
    *f.host.action.lock().unwrap() = Some(Box::new(move || {
        sender.write(b"def").unwrap();
    }));
    assert_eq!(timed_receive(&mut f, [server, at, 8, PEEK_ALL]).0, 3);
    assert_eq!(socket_int(&mut f, server, 42, None), 3);
    socket_int(&mut f, server, 42, Some(0));
    let got = timed_receive(&mut f, [server, at, 8, PEEK_ALL]);
    assert_eq!(got, (-i64::from(Errno::EFAULT.0), 0));
    assert_eq!(socket_int(&mut f, server, 42, None), 0);
}
/// A read for all of its buffer ends with the bytes it has where the urgent
/// mark is next, which comes as it sleeps, and where what comes runs past the
/// memory it can write; the next calls find those.
#[test]
fn a_read_for_all_leaves_what_ends_it() {
    const ALL: u64 = 0x100;
    for low in [1, 2] {
        for inline in [0, 1] {
            let mut f = network_fixture(&[]);
            let (server, client) = patient_pair(&mut f);
            socket_int(&mut f, server, 18, Some(low));
            socket_int(&mut f, server, 10, Some(inline));
            let sender = Arc::clone(&f.kernel.files.descriptor(client).unwrap().file);
            send_bytes(&mut f, client, b"abc", 0);
            let got = receive_all(&mut f, (server, 9, ALL), move || {
                crate::inet::of(&sender).unwrap().send_urgent(b"X").unwrap();
            });
            assert_eq!(got, (Ok("abc".to_owned()), false), "{low} {inline}");
            let urgent = receive_bytes(&mut f, server, 1, 1);
            send_bytes(&mut f, client, b"de", 0);
            let rest = receive_bytes(&mut f, server, 9, 0).unwrap();
            if inline == 0 {
                assert_eq!((urgent, &rest[..]), (Ok(b"X".to_vec()), &b"de"[..]));
            } else {
                assert_eq!((urgent, &rest[..]), (Err(-22), &b"Xde"[..]));
            }
        }
        for first in [&b"abc"[..], b"abcde"] {
            let mut f = network_fixture(&[]);
            let (server, client) = patient_pair(&mut f);
            socket_int(&mut f, server, 18, Some(low));
            let sender = Arc::clone(&f.kernel.files.descriptor(client).unwrap().file);
            send_bytes(&mut f, client, first, 0);
            *f.host.action.lock().unwrap() = Some(Box::new(move || {
                sender.write(b"ghi").unwrap();
            }));
            let at = DATA + 0x4000 - 5;
            let got = timed_receive(&mut f, [server, at, 8, ALL]);
            assert_eq!(got, (first.len() as i64, 0), "{low}");
            assert_eq!(receive_bytes(&mut f, server, 9, 0).unwrap(), b"ghi");
        }
    }
}
/// A peek for all of a connection the host carries waits for more, and
/// returns what there is once the stream is full or fails; the error is the
/// next call's that finds nothing.
#[test]
fn a_peek_for_all_of_a_host_connection_ends_at_a_full_buffer() {
    const FULL: usize = paludarium_host::net::BUFFER;
    let mut f = network_fixture(&["127.0.0.1"]);
    let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 80);
    let connecting = Errno(115).to_syscall_return();
    assert_eq!(f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]), connecting);
    let stream = f.host.streams.lock().unwrap()[0].clone();
    stream.connected(None);
    assert_eq!(f.ret(72, [fd, 4, 0, 0, 0, 0]), 0);
    let room = f.ret(9, [0, 2 * FULL as u64, 3, 0x22, u64::MAX, 0]);
    let started = f.host.now.load(Ordering::SeqCst);
    let mut peek = |then: Action| {
        *f.host.action.lock().unwrap() = Some(then);
        f.ret(45, [fd, room, 2 * FULL as u64, PEEK_ALL, 0, 0]) as i64
    };
    // It has no time of its own: only what comes ends it.
    stream.receive(&[7; 10]);
    let host = Arc::clone(&stream);
    let fills = Box::new(move || assert_eq!(host.receive(&[7; FULL]), FULL - 10));
    assert_eq!(peek(fills), FULL as i64);
    assert_eq!(peek(Box::new(|| panic!("it waited"))), FULL as i64);
    assert_eq!(stream.read(&mut vec![0; FULL - 5], false), Ok(FULL - 5));
    let host = Arc::clone(&stream);
    assert_eq!(peek(Box::new(move || host.fail(Errno(104)))), 5);
    assert_eq!(f.host.now.load(Ordering::SeqCst), started);
    *f.host.action.lock().unwrap() = None;
    // So it is after a read for all.
    assert_eq!(receive_bytes(&mut f, fd, 9, 0x100).map(|b| b.len()), Ok(5));
    assert_eq!(receive_bytes(&mut f, fd, 9, 0), Err(-104));
}
/// A deadline task that sleeps in a peek for all, with bytes there, has not
/// woken until the call is over, whatever else ends a wait of it: its new
/// period starts then.
#[test]
fn a_deadline_task_sleeps_on_in_a_peek_for_all() {
    const MS: u64 = 1_000_000;
    let mut f = network_fixture(&[]);
    let (server, client) = patient_pair(&mut f);
    send_bytes(&mut f, client, b"abc", 0);
    // 1 ms every 30.
    let attr = [48 | 6 << 32, 0, 0, MS, 30 * MS, 30 * MS].map(u64::to_le_bytes);
    f.mem
        .write(GuestAddr(DATA + 0x200), &attr.concat())
        .unwrap();
    assert_eq!(f.ret(314, [0, DATA + 0x200, 0, 0, 0, 0]), 0);
    let group = Arc::clone(&f.kernel.group);
    let used = crate::Usage::default();
    used.deadline.store(true, Ordering::SeqCst);
    let entered = crate::waits::Deadline::enter(&group, f.thread.tid, &used, Some(0));
    assert!(entered.is_some());
    let event = f.event(0);
    let event = Arc::clone(&f.kernel.files.descriptor(event).unwrap().file);
    let (host, of, tid) = (Arc::clone(&f.host), Arc::clone(&group), f.thread.tid);
    let (tell, told) = std::sync::mpsc::channel();
    let before = group.sched(tid).dl.deadline;
    let got = peek_all(&mut f, server, 5, move || {
        // Past its deadline another file wakes it, and it sleeps again.
        host.now.store(80 * MS, Ordering::SeqCst);
        event.write(&1u64.to_le_bytes()).unwrap();
        *host.action.lock().unwrap() = Some(Box::new(move || {
            tell.send(of.sched(tid).dl.deadline).unwrap();
        }));
    });
    assert_eq!(got, (Ok("abc".to_owned()), true));
    assert_eq!(told.recv(), Ok(before));
    assert_eq!(f.host.now.load(Ordering::SeqCst), 100 * MS);
    assert_eq!(group.sched(tid).dl.deadline, 130 * MS);
}
/// A connection's bytes are what a read that slept wakes for, unless
/// `SO_PEEK_OFF` may start its peek past them.
#[test]
fn a_peek_offset_leaves_a_woken_read_untold() {
    let mut f = network_fixture(&[]);
    let (server, client) = patient_pair(&mut f);
    send_bytes(&mut f, client, b"ab", 0);
    let look = |f: &mut Fixture| {
        let file = Arc::clone(&f.kernel.files.descriptor(server).unwrap().file);
        crate::inet::of(&file).unwrap().look()
    };
    assert!(look(&mut f) == crate::waits::Found::Ready);
    socket_int(&mut f, server, 42, Some(0));
    assert!(look(&mut f) == crate::waits::Found::Other);
}
/// `SO_PEEK_OFF`: a peek starts there and moves it on, a read moves it
/// back by what it took, not below 0; a peek passes a connection's urgent
/// byte and whole datagrams on its way. A negative one is none.
#[test]
fn so_peek_off_moves_with_peeks_and_reads() {
    const OFFSET: u64 = 42;
    const PEEK: u64 = 2;
    const TRUNC: u64 = 0x20;
    let again = Err(-i64::from(Errno::EAGAIN.0));
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 16);
    let client = loopback_client(&mut f, port);
    let server = f.ret(288, [listener, 0, 0, 0x800, 0, 0]);
    // What it returns, and where the next peek starts.
    let look = |f: &mut Fixture, fd: u64, len: u64, flags: u64| {
        let got = receive_bytes(f, fd, len, flags).map(|b| String::from_utf8(b).unwrap());
        (got, socket_int(f, fd, OFFSET, None))
    };
    let text = |text: &str| Ok(text.to_owned());
    assert_eq!(look(&mut f, server, 4, PEEK), (again.clone(), -1));
    socket_int(&mut f, server, OFFSET, Some(0));
    send_bytes(&mut f, client, b"abcdefghij", 0);
    assert_eq!(look(&mut f, server, 3, PEEK), (text("abc"), 3));
    assert_eq!(look(&mut f, server, 3, PEEK), (text("def"), 6));
    assert_eq!(look(&mut f, server, 2, 0), (text("ab"), 4));
    assert_eq!(look(&mut f, server, 9, PEEK), (text("ghij"), 8));
    assert_eq!(look(&mut f, server, 9, PEEK), (again.clone(), 8));
    assert_eq!(look(&mut f, server, 0, PEEK), (again.clone(), 8));
    assert_eq!(readable(&mut f, server) & 1, 1);
    socket_int(&mut f, server, OFFSET, Some(1));
    assert_eq!(look(&mut f, server, 9, 0), (text("cdefghij"), 0));
    // The urgent byte is passed over, and not counted.
    send_bytes(&mut f, client, b"abX", 1);
    send_bytes(&mut f, client, b"cd", 0);
    assert_eq!(look(&mut f, server, 9, PEEK), (text("ab"), 2));
    assert_eq!(look(&mut f, server, 9, PEEK), (text("cd"), 4));
    assert_eq!(look(&mut f, server, 9, PEEK), (text("d"), 5));
    assert_eq!(look(&mut f, server, 9, 0), (text("ab"), 3));
    assert_eq!(look(&mut f, server, 9, 0), (text("cd"), 1));
    // A splice does not move it.
    socket_int(&mut f, server, OFFSET, Some(5));
    send_bytes(&mut f, client, b"kl", 0);
    assert_eq!(f.ret(22, [DATA + 0x200, 0, 0, 0, 0, 0]), 0);
    let mut raw = [0; 8];
    f.mem.read(GuestAddr(DATA + 0x200), &mut raw).unwrap();
    let pipe = u64::from(u32::from_le_bytes(raw[4..].try_into().unwrap()));
    assert_eq!(f.ret(275, [server, 0, pipe, 0, 2, 0]), 2);
    assert_eq!(socket_int(&mut f, server, OFFSET, None), 5);
    socket_int(&mut f, server, OFFSET, Some(1));
    // Past all there is, the end.
    send_bytes(&mut f, client, b"ij", 0);
    assert_eq!(f.ret(48, [client, 1, 0, 0, 0, 0]), 0);
    assert_eq!(look(&mut f, server, 9, PEEK), (text("j"), 2));
    assert_eq!(look(&mut f, server, 9, PEEK), (text(""), 2));

    let socket = f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [socket, DATA + 0x100, 16, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, socket);
    let own = u16::from_be_bytes([name[2], name[3]]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], own);
    assert_eq!(f.ret(42, [socket, DATA + 0x100, 16, 0, 0, 0]), 0);
    socket_int(&mut f, socket, OFFSET, Some(0));
    for message in [&b"abcde"[..], b"", b"fgh"] {
        send_bytes(&mut f, socket, message, 0);
    }
    assert_eq!(look(&mut f, socket, 2, PEEK), (text("ab"), 2));
    // `MSG_TRUNC` gives, and moves by, the whole length.
    let r = f.ret(45, [socket, DATA + 0x400, 2, PEEK | TRUNC, 0, 0]);
    assert_eq!((r, socket_int(&mut f, socket, OFFSET, None)), (5, 7));
    assert_eq!(look(&mut f, socket, 9, PEEK), (text("h"), 8));
    assert_eq!(look(&mut f, socket, 9, PEEK), (again.clone(), 8));
    assert_eq!(look(&mut f, socket, 2, 0), (text("ab"), 6));
    // The empty one is returned once, and passed after that.
    socket_int(&mut f, socket, OFFSET, Some(0));
    assert_eq!(look(&mut f, socket, 9, PEEK), (text(""), 0));
    assert_eq!(look(&mut f, socket, 9, PEEK), (text("fgh"), 3));
    assert_eq!(look(&mut f, socket, 9, 0), (text(""), 3));
    socket_int(&mut f, socket, OFFSET, Some(-5));
    assert_eq!(look(&mut f, socket, 9, PEEK), (text("fgh"), -5));
    // A splice of a datagram moves it back, as a read does.
    socket_int(&mut f, socket, OFFSET, Some(5));
    assert_eq!(f.ret(275, [socket, 0, pipe, 0, 2, 0]), 2);
    assert_eq!(socket_int(&mut f, socket, OFFSET, None), 3);
}
#[test]
fn loopback_urgent_bytes_mark_the_stream_as_linux() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 16);
    let pair = |f: &mut Fixture| {
        let client = loopback_client(f, port);
        let server = f.ret(288, [listener, 0, 0, 0x800, 0, 0]);
        (client, server)
    };
    let send = |f: &mut Fixture, fd: u64, bytes: &[u8], flags: u64| {
        f.mem.write(GuestAddr(DATA), bytes).unwrap();
        f.ret(44, [fd, DATA, bytes.len() as u64, flags, 0, 0])
    };
    let recv = |f: &mut Fixture, fd: u64, len: u64, flags: u64| {
        let r = f.ret(45, [fd, DATA + 8, len, flags, 0, 0]);
        let mut got = vec![0; if (r as i64) > 0 { r as usize } else { 0 }];
        f.mem.read(GuestAddr(DATA + 8), &mut got).unwrap();
        (r as i64, got)
    };
    let ioctl = |f: &mut Fixture, fd: u64, request: u64| {
        assert_eq!(f.ret(16, [fd, request, DATA + 0x300, 0, 0, 0]), 0);
        let mut raw = [0; 4];
        f.mem.read(GuestAddr(DATA + 0x300), &mut raw).unwrap();
        i32::from_le_bytes(raw)
    };
    // (POLLIN | POLLPRI, SIOCATMARK, FIONREAD)
    let state = |f: &mut Fixture, fd: u64| {
        (
            readable(f, fd) & 3,
            ioctl(f, fd, 0x8905),
            ioctl(f, fd, 0x541b),
        )
    };
    let again = -(Errno::EAGAIN.0 as i64);
    let invalid = -(Errno::EINVAL.0 as i64);

    // The last byte is urgent: reads stop before it, MSG_OOB takes it once.
    let (client, server) = pair(&mut f);
    assert_eq!(send(&mut f, client, b"abc", 1), 3);
    assert_eq!(state(&mut f, server), (3, 0, 2));
    assert_eq!(recv(&mut f, server, 16, 0), (2, b"ab".to_vec()));
    assert_eq!(state(&mut f, server), (2, 1, 0));
    assert_eq!(recv(&mut f, server, 16, 1 | 2), (1, b"c".to_vec()));
    assert_eq!(recv(&mut f, server, 16, 1), (1, b"c".to_vec()));
    assert_eq!(state(&mut f, server), (0, 1, 0));
    assert_eq!(recv(&mut f, server, 16, 0).0, again);
    assert_eq!(recv(&mut f, server, 16, 1).0, invalid);
    // A read that starts at the mark passes over the byte, which is then
    // gone; a peek passes over it and leaves it.
    let (client, server) = pair(&mut f);
    assert_eq!(send(&mut f, client, b"abc", 1), 3);
    assert_eq!(send(&mut f, client, b"de", 0), 2);
    assert_eq!(recv(&mut f, server, 16, 0), (2, b"ab".to_vec()));
    assert_eq!(state(&mut f, server), (3, 1, 0));
    assert_eq!(recv(&mut f, server, 16, 2), (2, b"de".to_vec()));
    assert_eq!(recv(&mut f, server, 16, 1 | 2), (1, b"c".to_vec()));
    assert_eq!(recv(&mut f, server, 16, 0), (2, b"de".to_vec()));
    assert_eq!(state(&mut f, server), (0, 0, 0));
    assert_eq!(recv(&mut f, server, 16, 1).0, invalid);
    // A later urgent byte makes the earlier one ordinary.
    let (client, server) = pair(&mut f);
    assert_eq!(send(&mut f, client, b"ab", 1), 2);
    assert_eq!(send(&mut f, client, b"cd", 1), 2);
    assert_eq!(state(&mut f, server), (3, 0, 3));
    assert_eq!(recv(&mut f, server, 16, 0), (3, b"abc".to_vec()));
    assert_eq!(recv(&mut f, server, 16, 0).0, again);
    assert_eq!(recv(&mut f, server, 16, 1).0, invalid);
    // Only the urgent byte: no POLLIN, and a read loses it.
    let (client, server) = pair(&mut f);
    assert_eq!(send(&mut f, client, b"x", 1), 1);
    assert_eq!(state(&mut f, server), (2, 1, 0));
    assert_eq!(recv(&mut f, server, 16, 2).0, again);
    assert_eq!(recv(&mut f, server, 16, 0).0, again);
    assert_eq!(recv(&mut f, server, 16, 1).0, invalid);
    assert_eq!(state(&mut f, server), (0, 0, 0));
    // MSG_WAITALL stops at the mark; the peer's end follows a lost byte.
    let (client, server) = pair(&mut f);
    assert_eq!(send(&mut f, client, b"ab", 1), 2);
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    assert_eq!(recv(&mut f, server, 16, 0x100), (1, b"a".to_vec()));
    assert_eq!(recv(&mut f, server, 16, 0), (0, Vec::new()));
    assert_eq!(recv(&mut f, server, 16, 1).0, invalid);
    // SO_OOBINLINE reads it as data: still stopping before the mark, but
    // MSG_OOB is EINVAL and FIONREAD counts it.
    let (client, server) = pair(&mut f);
    f.mem
        .write(GuestAddr(DATA + 0x200), &1u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [server, 1, 10, DATA + 0x200, 4, 0]), 0);
    assert_eq!(send(&mut f, client, b"abc", 1), 3);
    assert_eq!(send(&mut f, client, b"de", 0), 2);
    assert_eq!(state(&mut f, server), (3, 0, 5));
    assert_eq!(recv(&mut f, server, 16, 1).0, invalid);
    assert_eq!(recv(&mut f, server, 16, 0), (2, b"ab".to_vec()));
    assert_eq!(state(&mut f, server), (3, 1, 3));
    assert_eq!(recv(&mut f, server, 16, 0), (3, b"cde".to_vec()));
    assert_eq!(state(&mut f, server), (0, 0, 0));
    // An empty MSG_OOB send marks nothing; a listener is ENOTCONN, a
    // socket never connected EINVAL; UDP refuses it on send and ignores it
    // on receive.
    let (client, server) = pair(&mut f);
    assert_eq!(send(&mut f, client, b"", 1), 0);
    assert_eq!(state(&mut f, server), (0, 0, 0));
    assert_eq!(recv(&mut f, listener, 16, 1).0, -107);
    let fresh = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(recv(&mut f, fresh, 16, 1).0, invalid);
    let udp = f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    assert_eq!(recv(&mut f, udp, 16, 1).0, again);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 9);
    f.mem.write(GuestAddr(DATA), b"u").unwrap();
    assert_eq!(
        f.ret(44, [udp, DATA, 1, 1, DATA + 0x100, 16]),
        -95i64 as u64
    );
}
#[test]
fn sockets_sharing_a_port_share_its_connections_and_datagrams() {
    let mut f = network_fixture(&[]);
    f.mem
        .write(GuestAddr(DATA + 0x300), &1i32.to_le_bytes())
        .unwrap();
    // Two of a group, bound to 127.0.0.1 on one port with SO_REUSEPORT.
    let shared = |f: &mut Fixture, kind: u64, port: u16| {
        let fd = f.ret(41, [2, kind | 0x800, 0, 0, 0, 0]);
        assert_eq!(f.ret(54, [fd, 1, 15, DATA + 0x300, 4, 0]), 0);
        inet_address(f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(f.ret(49, [fd, DATA + 0x100, 16, 0, 0, 0]), 0);
        let name = name_of(f, 51, fd);
        (fd, u16::from_be_bytes([name[2], name[3]]))
    };
    let accepted = |f: &mut Fixture, fd: u64| {
        let mut count = 0;
        while (f.ret(288, [fd, 0, 0, 0, 0, 0]) as i64) >= 0 {
            count += 1;
        }
        count
    };
    let (a, port) = shared(&mut f, 1, 0);
    let (b, _) = shared(&mut f, 1, port);
    assert_eq!(f.ret(50, [a, 64, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [b, 64, 0, 0, 0, 0]), 0);
    for _ in 0..32 {
        loopback_client(&mut f, port);
    }
    let (to_a, to_b) = (accepted(&mut f, a), accepted(&mut f, b));
    assert_eq!(to_a + to_b, 32);
    assert!(to_a > 0 && to_b > 0, "{to_a} {to_b}");
    // A listener that leaves the group takes no more.
    assert_eq!(f.ret(3, [a, 0, 0, 0, 0, 0]), 0);
    for _ in 0..8 {
        loopback_client(&mut f, port);
    }
    assert_eq!(accepted(&mut f, b), 8);

    let (c, port) = shared(&mut f, 2, 0);
    let (d, _) = shared(&mut f, 2, port);
    let received = |f: &mut Fixture, fd: u64| {
        let mut count = 0;
        while (f.ret(45, [fd, DATA + 8, 16, 0, 0, 0]) as i64) >= 0 {
            count += 1;
        }
        count
    };
    let send = |f: &mut Fixture| {
        let sender = f.ret(41, [2, 2, 0, 0, 0, 0]);
        inet_address(f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(f.ret(44, [sender, DATA, 1, 0, DATA + 0x100, 16]), 1);
        sender
    };
    for _ in 0..32 {
        send(&mut f);
    }
    let (to_c, to_d) = (received(&mut f, c), received(&mut f, d));
    assert_eq!(to_c + to_d, 32);
    assert!(to_c > 0 && to_d > 0, "{to_c} {to_d}");
    // A connected one takes only its peer's; the rest go to the other.
    let peer = send(&mut f);
    assert_eq!(received(&mut f, c) + received(&mut f, d), 1);
    let name = name_of(&mut f, 51, peer);
    inet_address(
        &f,
        DATA + 0x100,
        [127, 0, 0, 1],
        u16::from_be_bytes([name[2], name[3]]),
    );
    assert_eq!(f.ret(42, [c, DATA + 0x100, 16, 0, 0, 0]), 0);
    for _ in 0..8 {
        send(&mut f);
    }
    assert_eq!(received(&mut f, d), 8);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(44, [peer, DATA, 1, 0, DATA + 0x100, 16]), 1);
    assert_eq!(received(&mut f, c), 1);
}
/// What waits in a socket shut for reading is read, then the end. A TCP one
/// shut both ways fails once bytes come, and the error waits for a read; its
/// peer, which had its end, reads that alone (`shut-for-reading.c`).
#[test]
fn a_socket_shut_for_reading_gives_what_waits() {
    for (number, kind) in [(53, 1), (53, 5), (288, 1)] {
        for how in [0, 2] {
            let mut f = network_fixture(&[]);
            let [one, other] = if number == 53 {
                assert_eq!(f.ret(53, [1, kind, 0, DATA + 0x40, 0, 0]), 0);
                [0x40, 0x44].map(|at| u64::from(read_u32(&f, DATA + at)))
            } else {
                let (listener, port) = loopback_listener(&mut f, 4);
                let client = loopback_client(&mut f, port);
                [f.ret(43, [listener, 0, 0, 0, 0, 0]), client]
            };
            assert_eq!(f.ret(1, [other, DATA, 5, 0, 0, 0]), 5);
            assert_eq!(f.ret(48, [one, how, 0, 0, 0, 0]), 0);
            assert_eq!(f.ret(0, [one, DATA + 8, 16, 0, 0, 0]), 5);
            assert_eq!(f.ret(0, [one, DATA + 8, 16, 0, 0, 0]), 0);
            if number == 53 {
                continue;
            }
            assert_eq!(f.ret(1, [other, DATA, 3, 0, 0, 0]), 3);
            let (got, its) = if how == 0 {
                (3, None)
            } else {
                (Errno(104).to_syscall_return(), Some(0))
            };
            assert_eq!(f.ret(0, [one, DATA + 8, 16, 0, 0, 0]), got);
            assert_eq!(f.ret(0, [one, DATA + 8, 16, 0, 0, 0]), 0);
            if let Some(its) = its {
                assert_eq!(f.ret(0, [other, DATA + 8, 16, 0, 0, 0]), its);
            }
        }
    }
}
#[test]
fn a_udp_shutdown_ends_reads_and_refuses_sends() {
    let mut f = network_fixture(&[]);
    let a = f.ret(41, [2, 2, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [a, DATA + 0x100, 16, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, a);
    let port = u16::from_be_bytes([name[2], name[3]]);
    // Not connected: ENOTCONN, but the socket is shut all the same.
    assert_eq!(
        f.ret(48, [a, 0, 0, 0, 0, 0]),
        Errno(107).to_syscall_return()
    );
    assert_eq!(readable(&mut f, a), 0x304 | 0x41 | 0x2000);
    // A read that would wait ends with 0; one that would not is EAGAIN.
    assert_eq!(f.ret(0, [a, DATA + 8, 16, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(45, [a, DATA + 8, 16, 0x40, 0, 0]),
        Errno::EAGAIN.to_syscall_return()
    );
    // Datagrams still come, and are read.
    let b = f.ret(41, [2, 2, 0, 0, 0, 0]);
    f.mem.write(GuestAddr(DATA), b"hi").unwrap();
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(44, [b, DATA, 2, 0, DATA + 0x100, 16]), 2);
    assert_eq!(f.ret(0, [a, DATA + 8, 16, 0, 0, 0]), 2);
    // Shut for sending too: hung up, and a send is EPIPE with no SIGPIPE.
    assert_eq!(
        f.ret(48, [a, 1, 0, 0, 0, 0]),
        Errno(107).to_syscall_return()
    );
    assert_eq!(readable(&mut f, a) & 0x10, 0x10);
    assert_eq!(
        f.ret(44, [a, DATA, 2, 0, DATA + 0x100, 16]),
        Errno::EPIPE.to_syscall_return()
    );
    assert_eq!(f.ret(127, [DATA + 0x300, 8, 0, 0, 0, 0]), 0);
    let mut pending = [0; 8];
    f.mem.read(GuestAddr(DATA + 0x300), &mut pending).unwrap();
    assert_eq!(u64::from_le_bytes(pending) & (1 << 12), 0);
    // A connected socket's shutdown is 0.
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(42, [b, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(48, [b, 2, 0, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(48, [b, 3, 0, 0, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
}
#[test]
fn loopback_udp_datagrams() {
    let mut f = network_fixture(&[]);
    let udp = |f: &mut Fixture| f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    let port_of = |f: &mut Fixture, fd: u64| {
        let name = name_of(f, 51, fd);
        u16::from_be_bytes([name[2], name[3]])
    };
    let send_to = |f: &mut Fixture, fd: u64, bytes: &[u8], port: u16| {
        f.mem.write(GuestAddr(DATA), bytes).unwrap();
        inet_address(f, DATA + 0x100, [127, 0, 0, 1], port);
        f.ret(44, [fd, DATA, bytes.len() as u64, 0, DATA + 0x100, 16])
    };
    let a = udp(&mut f);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [a, DATA + 0x100, 16, 0, 0, 0]), 0);
    let port = port_of(&mut f, a);
    assert_eq!(readable(&mut f, a) & 1, 0);
    // An unbound sender takes a port on every address.
    let b = udp(&mut f);
    assert_eq!(send_to(&mut f, b, b"one", port), 3);
    let name = name_of(&mut f, 51, b);
    assert_eq!(&name[4..8], &[0, 0, 0, 0]);
    let b_port = u16::from_be_bytes([name[2], name[3]]);
    assert!(b_port >= 32768);
    assert_eq!(readable(&mut f, a) & 1, 1);
    assert_eq!(send_to(&mut f, b, b"three", port), 5);
    assert_eq!(
        crate::sockets::queued(&f.kernel.files.descriptor(a).unwrap().file, false),
        Some(Ok(3))
    );
    // recvfrom gives each datagram, cut to the buffer, and its sender.
    f.mem
        .write(GuestAddr(DATA + 0x40), &16u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(45, [a, DATA + 8, 16, 0, DATA + 0x44, DATA + 0x40]), 3);
    let mut from = [0; 8];
    f.mem.read(GuestAddr(DATA + 0x44), &mut from).unwrap();
    assert_eq!(
        from,
        [2, 0, (b_port >> 8) as u8, b_port as u8, 127, 0, 0, 1]
    );
    assert_eq!(f.ret(45, [a, DATA + 8, 2, 0x20, 0, 0]), 5);
    assert_eq!(
        f.ret(45, [a, DATA + 8, 16, 0, 0, 0]),
        Errno::EAGAIN.to_syscall_return()
    );
    // A connected socket takes datagrams only from its peer.
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], b_port);
    assert_eq!(f.ret(42, [a, DATA + 0x100, 16, 0, 0, 0]), 0);
    let c = udp(&mut f);
    assert_eq!(send_to(&mut f, c, b"x", port), 1);
    assert_eq!(readable(&mut f, a) & 1, 0);
    assert_eq!(send_to(&mut f, b, b"y", port), 1);
    assert_eq!(f.ret(0, [a, DATA + 8, 16, 0, 0, 0]), 1);
    // A send without an address goes to the peer; an unconnected one has
    // no peer.
    f.mem.write(GuestAddr(DATA), b"back").unwrap();
    assert_eq!(f.ret(1, [a, DATA, 4, 0, 0, 0]), 4);
    assert_eq!(f.ret(0, [b, DATA + 8, 16, 0, 0, 0]), 4);
    assert_eq!(
        f.ret(1, [c, DATA, 4, 0, 0, 0]),
        Errno(89).to_syscall_return()
    );
    // Connected to a port nothing takes: the next call gives the
    // loopback's ICMP answer once.
    let d = udp(&mut f);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 9);
    assert_eq!(f.ret(42, [d, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(&name_of(&mut f, 51, d)[4..8], &[127, 0, 0, 1]);
    assert_eq!(f.ret(1, [d, DATA, 4, 0, 0, 0]), 4);
    assert_eq!(readable(&mut f, d) & 8, 8);
    assert_eq!(
        f.ret(1, [d, DATA, 4, 0, 0, 0]),
        Errno(111).to_syscall_return()
    );
    assert_eq!(f.ret(1, [d, DATA, 4, 0, 0, 0]), 4);
    assert_eq!(int_option(&mut f, d, 1, 4), (0, 111));
    assert_eq!(int_option(&mut f, d, 1, 4), (0, 0));
    // Unconnected, nothing is told.
    assert_eq!(send_to(&mut f, c, b"x", 9), 1);
    assert_eq!(int_option(&mut f, c, 1, 4), (0, 0));
    // A port another UDP socket holds; Linux's buffer defaults.
    let e = udp(&mut f);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(
        f.ret(49, [e, DATA + 0x100, 16, 0, 0, 0]),
        Errno(98).to_syscall_return()
    );
    assert_eq!(int_option(&mut f, e, 1, 8), (0, 212_992));
    // A non-loopback address is outside the guest.
    f.mem.write(GuestAddr(DATA), b"z").unwrap();
    inet_address(&f, DATA + 0x100, [192, 0, 2, 1], port);
    assert_eq!(
        f.ret(44, [e, DATA, 1, 0, DATA + 0x100, 16]),
        Errno(101).to_syscall_return()
    );
}
/// The `sockaddr_in6` of `::1` at `port`, of `family` in its place.
fn loopback6(f: &Fixture, at: u64, family: u16, port: u16) {
    let mut raw = [0; 28];
    raw[..2].copy_from_slice(&family.to_le_bytes());
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    raw[23] = 1;
    f.mem.write(GuestAddr(at), &raw).unwrap();
}
#[test]
fn a_udp_send_checks_its_address_as_its_family_does() {
    const AT: u64 = DATA + 0x100;
    let mut f = network_fixture(&[]);
    let error = |e: i32| Errno(e).to_syscall_return();
    let udp = |f: &mut Fixture, family: u64| f.ret(41, [family, 2 | 0x800, 0, 0, 0, 0]);
    let send = |f: &mut Fixture, fd: u64, len: u64| f.ret(44, [fd, DATA, 1, 0, AT, len]);
    let to = udp(&mut f, 2);
    inet_address(&f, AT, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [to, AT, 16, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, to);
    let port = u16::from_be_bytes([name[2], name[3]]);
    let (four, six) = (udp(&mut f, 2), udp(&mut f, 10));
    // Port 0 is none to send to, whatever names it, and the address comes
    // before the data.
    inet_address(&f, AT, [127, 0, 0, 1], 0);
    assert_eq!(send(&mut f, four, 16), error(22));
    assert_eq!(send(&mut f, six, 16), error(22));
    assert_eq!(f.ret(44, [four, 8, 1, 0, AT, 16]), error(22));
    loopback6(&f, AT, 10, 0);
    assert_eq!(send(&mut f, six, 28), error(22));
    // Nothing was sent, but a send has bound a port before it looks at its
    // address, or finds that it has none, or at its flags.
    assert_ne!(&name_of(&mut f, 51, four)[2..4], &[0, 0]);
    assert_ne!(&name_of(&mut f, 51, six)[2..4], &[0, 0]);
    let lone = udp(&mut f, 2);
    assert_eq!(f.ret(44, [lone, DATA, 1, 0, 0, 0]), error(89));
    assert_ne!(&name_of(&mut f, 51, lone)[2..4], &[0, 0]);
    let written = udp(&mut f, 10);
    assert_eq!(f.ret(1, [written, DATA, 1, 0, 0, 0]), error(89));
    assert_ne!(&name_of(&mut f, 51, written)[2..4], &[0, 0]);
    let urgent = udp(&mut f, 2);
    assert_eq!(f.ret(44, [urgent, DATA, 1, 1, AT, 28]), error(95));
    assert_ne!(&name_of(&mut f, 51, urgent)[2..4], &[0, 0]);
    // One whose address cannot be read has not.
    let unread = udp(&mut f, 2);
    assert_eq!(f.ret(44, [unread, DATA, 1, 0, 8, 16]), error(14));
    assert_eq!(&name_of(&mut f, 51, unread)[2..4], &[0, 0]);
    // An IPv6 socket sends to an IPv4 address, in full...
    inet_address(&f, AT, [127, 0, 0, 1], port);
    assert_eq!(send(&mut f, six, 15), error(22));
    assert_eq!(send(&mut f, six, 16), 1);
    assert_eq!(f.ret(0, [to, DATA + 8, 16, 0, 0, 0]), 1);
    // ...but for an IPV6_V6ONLY one, whatever the port.
    let only = udp(&mut f, 10);
    f.mem
        .write(GuestAddr(DATA + 0x300), &1i32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [only, 41, 26, DATA + 0x300, 4, 0]), 0);
    assert_eq!(send(&mut f, only, 16), error(101));
    inet_address(&f, AT, [127, 0, 0, 1], 0);
    assert_eq!(send(&mut f, only, 16), error(101));
    // AF_UNSPEC is IPv4's own address to an IPv4 socket, and none to an
    // IPv6 one, which then needs a peer.
    inet_address(&f, AT, [127, 0, 0, 1], port);
    f.mem.write(GuestAddr(AT), &[0, 0]).unwrap();
    assert_eq!(send(&mut f, four, 16), 1);
    assert_eq!(f.ret(0, [to, DATA + 8, 16, 0, 0, 0]), 1);
    assert_eq!(send(&mut f, six, 16), error(89));
    // Another family: its length first, for IPv4.
    loopback6(&f, AT, 10, port);
    assert_eq!(send(&mut f, four, 28), error(97));
    assert_eq!(send(&mut f, four, 15), error(22));
    loopback6(&f, AT, 1, port);
    assert_eq!(send(&mut f, six, 28), error(22));
    // sendmsg's, the same.
    inet_address(&f, AT, [127, 0, 0, 1], port);
    let mut iov = [0; 16];
    iov[..8].copy_from_slice(&DATA.to_le_bytes());
    iov[8] = 1;
    f.mem.write(GuestAddr(DATA + 0x200), &iov).unwrap();
    let mut header = [0; 56];
    header[..8].copy_from_slice(&AT.to_le_bytes());
    header[8] = 16;
    header[16..24].copy_from_slice(&(DATA + 0x200).to_le_bytes());
    header[24] = 1;
    f.mem.write(GuestAddr(DATA + 0x240), &header).unwrap();
    assert_eq!(f.ret(46, [six, DATA + 0x240, 0, 0, 0, 0]), 1);
    assert_eq!(f.ret(0, [to, DATA + 8, 16, 0, 0, 0]), 1);
    inet_address(&f, AT, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(46, [six, DATA + 0x240, 0, 0, 0, 0]), error(22));
}
#[test]
fn an_ipv6_udp_socket_connects_to_an_ipv4_address() {
    const AT: u64 = DATA + 0x100;
    let mut f = network_fixture(&[]);
    let error = |e: i32| Errno(e).to_syscall_return();
    let udp = |f: &mut Fixture, family: u64| f.ret(41, [family, 2 | 0x800, 0, 0, 0, 0]);
    let name6 = |f: &mut Fixture, call: u64, fd: u64| {
        let size = GuestAddr(DATA + 0x80);
        f.mem.write(size, &28u32.to_le_bytes()).unwrap();
        assert_eq!(f.ret(call, [fd, DATA + 0x84, DATA + 0x80, 0, 0, 0]), 0);
        let mut name = [0; 28];
        f.mem.read(GuestAddr(DATA + 0x84), &mut name).unwrap();
        name
    };
    let to = udp(&mut f, 2);
    inet_address(&f, AT, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [to, AT, 16, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, to);
    let port = [name[2], name[3]];
    let six = udp(&mut f, 10);
    inet_address(&f, AT, [127, 0, 0, 1], u16::from_be_bytes(port));
    assert_eq!(f.ret(42, [six, AT, 15, 0, 0, 0]), error(22));
    // The failed connect has bound a port all the same.
    assert_ne!(&name_of(&mut f, 51, six)[2..4], &[0, 0]);
    assert_eq!(f.ret(42, [six, AT, 16, 0, 0, 0]), 0);
    // Its names are IPv4-mapped.
    let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
    let peer = name6(&mut f, 52, six);
    assert_eq!((&peer[2..4], &peer[8..24]), (&port[..], &mapped[..]));
    assert_eq!(&name6(&mut f, 51, six)[8..24], &mapped);
    assert_eq!(f.ret(1, [six, DATA, 1, 0, 0, 0]), 1);
    assert_eq!(f.ret(0, [to, DATA + 8, 16, 0, 0, 0]), 1);
    // An IPV6_V6ONLY socket has no such family to connect to, where it
    // would not reach the mapped address.
    let only = udp(&mut f, 10);
    f.mem
        .write(GuestAddr(DATA + 0x300), &1i32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [only, 41, 26, DATA + 0x300, 4, 0]), 0);
    assert_eq!(f.ret(42, [only, AT, 16, 0, 0, 0]), error(97));
    // TCP's takes no IPv4 address, and looks at the length first.
    let tcp = f.ret(41, [10, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(42, [tcp, AT, 16, 0, 0, 0]), error(22));
    assert_eq!(f.ret(42, [tcp, AT, 24, 0, 0, 0]), error(97));
}
#[test]
fn only_udp_over_ipv4_refuses_urgent_data() {
    const AT: u64 = DATA + 0x100;
    const URGENT: u64 = 1;
    let mut f = network_fixture(&[]);
    let error = |e: i32| Errno(e).to_syscall_return();
    let udp = |f: &mut Fixture, family: u64| f.ret(41, [family, 2 | 0x800, 0, 0, 0, 0]);
    let lone = |f: &mut Fixture, fd: u64| f.ret(44, [fd, DATA, 1, URGENT, 0, 0]);
    let to = udp(&mut f, 10);
    loopback6(&f, AT, 10, 4000);
    assert_eq!(f.ret(49, [to, AT, 28, 0, 0, 0]), 0);
    // To an IPv6 address it goes as any datagram, by the address or the peer.
    let six = udp(&mut f, 10);
    assert_eq!(f.ret(44, [six, DATA, 1, URGENT, AT, 28]), 1);
    assert_eq!(f.ret(0, [to, DATA + 8, 16, 0, 0, 0]), 1);
    assert_eq!(lone(&mut f, six), error(89));
    assert_eq!(f.ret(42, [six, AT, 28, 0, 0, 0]), 0);
    assert_eq!(lone(&mut f, six), 1);
    assert_eq!(f.ret(0, [to, DATA + 8, 16, 0, 0, 0]), 1);
    // To an IPv4 one it does not, from either family's socket.
    inet_address(&f, AT, [127, 0, 0, 1], 4000);
    assert_eq!(f.ret(44, [six, DATA, 1, URGENT, AT, 16]), error(95));
    assert_eq!(f.ret(42, [six, AT, 16, 0, 0, 0]), 0);
    assert_eq!(lone(&mut f, six), error(95));
    // Nor without a peer, from an IPv4 one.
    let four = udp(&mut f, 2);
    assert_eq!(lone(&mut f, four), error(95));
    assert_eq!(f.ret(42, [four, AT, 16, 0, 0, 0]), 0);
    assert_eq!(lone(&mut f, four), error(95));
}
#[test]
fn a_tcp_send_passes_over_its_address() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 1);
    let tcp = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]), 0);
    let end = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    // Of another family, then too short: it is copied, and not looked at.
    loopback6(&f, DATA + 0x100, 10, 0);
    assert_eq!(f.ret(44, [tcp, DATA, 1, 0, DATA + 0x100, 28]), 1);
    assert_eq!(f.ret(44, [tcp, DATA, 1, 0, DATA + 0x100, 1]), 1);
    assert_eq!(f.ret(0, [end, DATA + 8, 16, 0, 0, 0]), 2);
    assert_eq!(
        f.ret(44, [tcp, DATA, 1, 0, 8, 16]),
        Errno::EFAULT.to_syscall_return()
    );
}
#[test]
fn a_port_below_1024_needs_cap_net_bind_service() {
    const AT: u64 = DATA + 0x100;
    let mut f = network_fixture(&[]);
    let error = |e: i32| Errno(e).to_syscall_return();
    let four = |f: &mut Fixture, kind: u64, ip: [u8; 4], port: u16| {
        let fd = f.ret(41, [2, kind, 0, 0, 0, 0]);
        inet_address(f, AT, ip, port);
        f.ret(49, [fd, AT, 16, 0, 0, 0])
    };
    let six = |f: &mut Fixture, kind: u64, port: u16| {
        let fd = f.ret(41, [10, kind, 0, 0, 0, 0]);
        loopback6(f, AT, 10, port);
        f.ret(49, [fd, AT, 28, 0, 0, 0])
    };
    let here = [127, 0, 0, 1];
    assert_eq!(four(&mut f, 1, here, 81), 0);
    let bound = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(&f, AT, here, 4000);
    assert_eq!(f.ret(49, [bound, AT, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(105, [1000, 0, 0, 0, 0, 0]), 0);
    for kind in [1, 2] {
        assert_eq!(four(&mut f, kind, here, 1), error(13));
        assert_eq!(four(&mut f, kind, here, 1023), error(13));
        assert_eq!(four(&mut f, kind, here, 1024), 0);
        assert_eq!(four(&mut f, kind, here, 0), 0);
        assert_eq!(six(&mut f, kind, 1023), error(13));
        assert_eq!(six(&mut f, kind, 1025), 0);
        // IPv4's address is looked at first.
        assert_eq!(four(&mut f, kind, [192, 0, 2, 1], 81), error(99));
    }
    // Before the port is found taken, and before the socket is bound.
    assert_eq!(four(&mut f, 1, here, 81), error(13));
    inet_address(&f, AT, here, 82);
    assert_eq!(f.ret(49, [bound, AT, 16, 0, 0, 0]), error(13));
    // The capability counts in the user namespace of the network one: not
    // one gained in a new user namespace alone, but in its own network's.
    assert_eq!(f.ret(272, [0x1000_0000, 0, 0, 0, 0, 0]), 0);
    assert_eq!(four(&mut f, 1, [0; 4], 83), error(13));
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    assert_eq!(four(&mut f, 1, [0; 4], 83), 0);
}
#[test]
fn a_udp_connect_off_the_loopback_takes_the_route_source() {
    let mut f = network_fixture(&["192.0.2.1"]);
    *f.host.route.lock().unwrap() = Some(Ok(core::net::IpAddr::from([10, 0, 2, 15])));
    let u = f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [192, 0, 2, 1], 9);
    assert_eq!(f.ret(42, [u, DATA + 0x100, 16, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, u);
    assert_eq!(&name[4..8], &[10, 0, 2, 15]);
    let port = u16::from_be_bytes([name[2], name[3]]);
    // It keeps that address as it connects again, there and here.
    for to in [[192, 0, 2, 1], [192, 0, 2, 1], [127, 0, 0, 1]] {
        inet_address(&f, DATA + 0x100, to, 9);
        assert_eq!(f.ret(42, [u, DATA + 0x100, 16, 0, 0, 0]), 0, "{to:?}");
        assert_eq!(name_of(&mut f, 51, u), name);
    }
    // The port is held on that address only: the loopback's is free, every
    // address is not.
    let bind_on = |f: &mut Fixture, ip: [u8; 4]| {
        let fd = f.ret(41, [2, 2, 0, 0, 0, 0]);
        inet_address(f, DATA + 0x100, ip, port);
        f.ret(49, [fd, DATA + 0x100, 16, 0, 0, 0])
    };
    assert_eq!(bind_on(&mut f, [127, 0, 0, 1]), 0);
    assert_eq!(bind_on(&mut f, [0, 0, 0, 0]), Errno(98).to_syscall_return());
    // A bound address stays, and AF_UNSPEC gives the rest back.
    f.mem.write(GuestAddr(DATA + 0x100), &[0u8; 16]).unwrap();
    assert_eq!(f.ret(42, [u, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(name_of(&mut f, 51, u)[..8], [2, 0, 0, 0, 0, 0, 0, 0]);
    let mine = f.ret(41, [2, 2, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [mine, DATA + 0x100, 16, 0, 0, 0]), 0);
    inet_address(&f, DATA + 0x100, [192, 0, 2, 1], 9);
    assert_eq!(f.ret(42, [mine, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(&name_of(&mut f, 51, mine)[4..8], &[127, 0, 0, 1]);
    // A peer the policy does not allow learns nothing of the host's
    // addresses: the port stays on every address.
    let denied = f.ret(41, [2, 2, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [198, 51, 100, 1], 9);
    assert_eq!(f.ret(42, [denied, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(&name_of(&mut f, 51, denied)[4..8], &[0, 0, 0, 0]);
    // No route: the connect fails, with its port taken first.
    inet_address(&f, DATA + 0x100, [192, 0, 2, 1], 9);
    *f.host.route.lock().unwrap() = Some(Err(Errno(101)));
    let lost = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(
        f.ret(42, [lost, DATA + 0x100, 16, 0, 0, 0]),
        Errno(101).to_syscall_return()
    );
    assert_ne!(&name_of(&mut f, 51, lost)[2..4], &[0, 0]);
}
#[test]
fn a_udp_connect_off_the_loopback_takes_a_port() {
    let mut f = network_fixture(&[]);
    let udp = |f: &mut Fixture, family: u64| f.ret(41, [family, 2 | 0x800, 0, 0, 0, 0]);
    // Connected elsewhere on a host that cannot tell the route's source,
    // the socket keeps its port on every address.
    let u = udp(&mut f, 2);
    inet_address(&f, DATA + 0x100, [192, 0, 2, 1], 9);
    assert_eq!(f.ret(42, [u, DATA + 0x100, 16, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, u);
    assert_eq!(&name[..2], &[2, 0]);
    assert_eq!(&name[4..8], &[0, 0, 0, 0]);
    let port = u16::from_be_bytes([name[2], name[3]]);
    assert!(port >= 32768);
    assert_eq!(&name_of(&mut f, 52, u)[..8], &[2, 0, 0, 9, 192, 0, 2, 1]);
    // It takes no datagram from the loopback, and holds its port.
    let other = udp(&mut f, 2);
    f.mem.write(GuestAddr(DATA), b"x").unwrap();
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(44, [other, DATA, 1, 0, DATA + 0x100, 16]), 1);
    assert_eq!(readable(&mut f, u) & 1, 0);
    let taker = udp(&mut f, 2);
    inet_address(&f, DATA + 0x100, [0, 0, 0, 0], port);
    assert_eq!(
        f.ret(49, [taker, DATA + 0x100, 16, 0, 0, 0]),
        Errno(98).to_syscall_return()
    );
    // AF_UNSPEC gives the port back, as the guest did not name it.
    f.mem.write(GuestAddr(DATA + 0x100), &[0u8; 16]).unwrap();
    assert_eq!(f.ret(42, [u, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(name_of(&mut f, 51, u)[..8], [2, 0, 0, 0, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [0, 0, 0, 0], port);
    assert_eq!(f.ret(49, [taker, DATA + 0x100, 16, 0, 0, 0]), 0);
    // An IPv6-only socket has no route to an IPv4-mapped address.
    let v6 = udp(&mut f, 10);
    f.mem
        .write(GuestAddr(DATA + 0x200), &1u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [v6, 41, 26, DATA + 0x200, 4, 0]), 0);
    let mut mapped = [0u8; 28];
    mapped[0] = 10;
    mapped[3] = 9;
    mapped[18..20].copy_from_slice(&[0xff, 0xff]);
    mapped[20..24].copy_from_slice(&[192, 0, 2, 1]);
    f.mem.write(GuestAddr(DATA + 0x100), &mapped).unwrap();
    assert_eq!(
        f.ret(42, [v6, DATA + 0x100, 28, 0, 0, 0]),
        Errno(101).to_syscall_return()
    );
    // It took its port all the same, as Linux binds one first.
    f.mem
        .write(GuestAddr(DATA + 0x80), &28u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(51, [v6, DATA + 0x84, DATA + 0x80, 0, 0, 0]), 0);
    let mut name = [0u8; 4];
    f.mem.read(GuestAddr(DATA + 0x84), &mut name).unwrap();
    assert!(u16::from_be_bytes([name[2], name[3]]) >= 32768);
}
/// A Unix listener whose receiving is shut down refuses who connects, whether
/// it has room or not, and also once it listens again; who waited is accepted
/// (measured on Linux 7.4).
#[test]
fn a_unix_listener_shut_down_refuses_who_connects() {
    let mut f = Fixture::new();
    for (how, refuses) in [(0, true), (1, false), (2, true)] {
        let name = [1, 0, 0, b's', b'0' + how as u8];
        f.mem.write(GuestAddr(DATA + 0x100), &name).unwrap();
        let [own, first, late] = [0; 3].map(|_| f.ret(41, [1, 1 | 0x800, 0, 0, 0, 0]));
        let connect = |f: &mut Fixture, fd| f.ret(42, [fd, DATA + 0x100, 5, 0, 0, 0]);
        let or = |e: Errno| if refuses { Errno(111) } else { e }.to_syscall_return();
        assert_eq!(f.ret(49, [own, DATA + 0x100, 5, 0, 0, 0]), 0);
        assert_eq!(f.ret(50, [own, 0, 0, 0, 0, 0]), 0);
        assert_eq!(connect(&mut f, first), 0);
        assert_eq!(f.ret(48, [own, how, 0, 0, 0, 0]), 0);
        // Full, with itself too.
        assert_eq!(connect(&mut f, late), or(Errno::EAGAIN), "{how}");
        assert_eq!(connect(&mut f, own), or(Errno::EAGAIN), "{how}");
        assert!((f.ret(43, [own, 0, 0, 0, 0, 0]) as i64) >= 0);
        assert_eq!(f.ret(50, [own, 4, 0, 0, 0, 0]), 0);
        assert_eq!(connect(&mut f, own), or(Errno::EINVAL), "{how}");
        let came = connect(&mut f, late);
        assert_eq!(came, if refuses { or(Errno::EAGAIN) } else { 0 }, "{how}");
        let accepted = f.ret(43, [own, 0, 0, 0, 0, 0]);
        assert_eq!((accepted as i64) < 0, refuses, "{how}");
    }
}
/// No TCP socket connects to a group or to the broadcast address, whatever it
/// was before (measured on Linux 7.4): the host is not asked, though the policy
/// allows it or the port is DNS's.
#[test]
fn tcp_reaches_no_group_and_no_broadcast() {
    let mut f = network_fixture(&["239.1.2.3:9", "255.255.255.255:9", "[ff0e::1]:9"]);
    let (server, port) = loopback_listener(&mut f, 9);
    let to = DATA + 0x100;
    let none = DATA + 0x180;
    f.mem.write(GuestAddr(none), &[0; 28]).unwrap();
    let mapped = |ip: [u8; 4]| std::net::Ipv4Addr::from(ip).to_ipv6_mapped().octets();
    let group = |first: u8| {
        let mut ip = [0; 16];
        (ip[0], ip[1], ip[15]) = (0xff, first, 1);
        ip
    };
    let v4: [[u8; 4]; 3] = [[239, 1, 2, 3], [224, 0, 0, 1], [255; 4]];
    let v6 = [group(0xe), group(2), group(1), mapped(v4[0]), mapped(v4[2])];
    let all = v4
        .iter()
        .map(|ip| &ip[..])
        .chain(v6.iter().map(|ip| &ip[..]));
    for (ip, port_to) in all.flat_map(|ip| [(ip, 9u16), (ip, 53)]) {
        for history in ["fresh", "listened", "connected"] {
            let (family, len) = if ip.len() == 4 { (2, 16) } else { (10, 28) };
            let own = f.ret(41, [family, 1 | 0x800, 0, 0, 0, 0]);
            if history == "listened" {
                assert_eq!(f.ret(50, [own, 1, 0, 0, 0, 0]), 0);
            } else if history == "connected" {
                if family == 2 {
                    inet_address(&f, to, [127, 0, 0, 1], port);
                } else {
                    let mut raw = [0; 28];
                    raw[0] = 10;
                    raw[2..4].copy_from_slice(&port.to_be_bytes());
                    raw[8..24].copy_from_slice(&mapped([127, 0, 0, 1]));
                    f.mem.write(GuestAddr(to), &raw).unwrap();
                }
                // It does not wait, but the server has it at once.
                assert_eq!(
                    f.ret(42, [own, to, len, 0, 0, 0]),
                    Errno(115).to_syscall_return()
                );
                let accepted = f.ret(43, [server, 0, 0, 0, 0, 0]);
                assert_eq!(f.ret(3, [accepted, 0, 0, 0, 0, 0]), 0);
            }
            if history != "fresh" {
                assert_eq!(f.ret(42, [own, none, len, 0, 0, 0]), 0);
            }
            let mut raw = [0; 28];
            raw[0] = family as u8;
            raw[2..4].copy_from_slice(&port_to.to_be_bytes());
            let at = if family == 2 { 4 } else { 8 };
            raw[at..at + ip.len()].copy_from_slice(ip);
            f.mem.write(GuestAddr(to), &raw).unwrap();
            assert_eq!(
                f.ret(42, [own, to, len, 0, 0, 0]),
                Errno(101).to_syscall_return(),
                "{ip:?} port {port_to}, {history}"
            );
            assert_eq!(f.ret(3, [own, 0, 0, 0, 0, 0]), 0);
        }
    }
}
/// Once a TCP socket has listened it connects no more, and once it has begun
/// to connect, or was accepted, it listens no more; both also after it was
/// closed (measured on Linux 7.4).
#[test]
fn a_tcp_socket_is_a_listener_or_connects_for_good() {
    const EINVAL: u64 = Errno::EINVAL.0 as u64;
    let error = |e: u64| e.wrapping_neg();
    let mut f = network_fixture(&[]);
    let (server, port) = loopback_listener(&mut f, 5);
    let to = DATA + 0x100;
    let none = DATA + 0x180;
    f.mem.write(GuestAddr(none), &[0; 16]).unwrap();
    // Shut, dissolved, or both.
    for (shut, dissolve) in [(true, false), (false, true), (true, true)] {
        let (own, _) = loopback_listener(&mut f, 5);
        inet_address(&f, to, [127, 0, 0, 1], port);
        assert_eq!(f.ret(42, [own, to, 16, 0, 0, 0]), error(106));
        if shut {
            assert_eq!(f.ret(48, [own, 2, 0, 0, 0, 0]), 0);
        }
        if dissolve {
            assert_eq!(f.ret(42, [own, none, 16, 0, 0, 0]), 0);
        }
        assert_eq!(f.ret(42, [own, to, 16, 0, 0, 0]), error(EINVAL));
        // No route is told of first.
        inet_address(&f, to, [192, 0, 2, 1], 9);
        assert_eq!(f.ret(42, [own, to, 16, 0, 0, 0]), error(101));
        assert_eq!(f.ret(50, [own, 5, 0, 0, 0, 0]), 0);
    }
    // One that gave its port up shows it on, takes none by a connect, and
    // may have another.
    for dissolve in [false, true] {
        let own = f.ret(41, [2, 1, 0, 0, 0, 0]);
        assert_eq!(f.ret(50, [own, 5, 0, 0, 0, 0]), 0);
        let name = name_of(&mut f, 51, own);
        let had = u16::from_be_bytes([name[2], name[3]]);
        assert_ne!(had, 0);
        assert_eq!(f.ret(48, [own, 2, 0, 0, 0, 0]), 0);
        if dissolve {
            assert_eq!(f.ret(42, [own, none, 16, 0, 0, 0]), 0);
        }
        inet_address(&f, to, [127, 0, 0, 1], port);
        for _ in 0..2 {
            assert_eq!(name_of(&mut f, 51, own), name);
            assert_eq!(f.ret(42, [own, to, 16, 0, 0, 0]), error(EINVAL));
        }
        let other = f.ret(41, [2, 1, 0, 0, 0, 0]);
        inet_address(&f, to, [127, 0, 0, 1], had);
        assert_eq!(f.ret(49, [other, to, 16, 0, 0, 0]), 0);
        inet_address(&f, to, [127, 0, 0, 1], 0);
        assert_eq!(f.ret(49, [own, to, 16, 0, 0, 0]), 0);
        let now = name_of(&mut f, 51, own);
        assert_eq!(now[4..8], [127, 0, 0, 1]);
        assert!(now[2..4] != name[2..4] && now[2..4] != [0, 0]);
    }
    // One whose connect found no route may listen.
    inet_address(&f, to, [192, 0, 2, 1], 9);
    let unreached = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(42, [unreached, to, 16, 0, 0, 0]), error(101));
    assert_eq!(f.ret(50, [unreached, 5, 0, 0, 0, 0]), 0);
    // One refused, blocking or not, connected or accepted may not.
    for flags in [0, 0x800] {
        inet_address(&f, to, [127, 0, 0, 1], 1);
        let refused = f.ret(41, [2, 1 | flags, 0, 0, 0, 0]);
        let said = if flags == 0 { 111 } else { 115 };
        assert_eq!(f.ret(42, [refused, to, 16, 0, 0, 0]), error(said));
        assert_eq!(f.ret(50, [refused, 5, 0, 0, 0, 0]), error(EINVAL));
        assert_eq!(f.ret(42, [refused, none, 16, 0, 0, 0]), 0);
        assert_eq!(f.ret(50, [refused, 5, 0, 0, 0, 0]), error(EINVAL));
    }
    inet_address(&f, to, [127, 0, 0, 1], port);
    let client = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(42, [client, to, 16, 0, 0, 0]), 0);
    let accepted = f.ret(43, [server, 0, 0, 0, 0, 0]);
    for fd in [client, accepted] {
        assert_eq!(f.ret(50, [fd, 5, 0, 0, 0, 0]), error(EINVAL));
        assert_eq!(f.ret(42, [fd, none, 16, 0, 0, 0]), 0);
        assert_eq!(f.ret(50, [fd, 5, 0, 0, 0, 0]), error(EINVAL));
        assert_eq!(f.ret(42, [fd, to, 16, 0, 0, 0]), 0);
    }
}
#[test]
fn a_failed_connection_reports_its_error_once() {
    let mut f = network_fixture(&["127.0.0.1"]);
    let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 9);
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    f.host.streams.lock().unwrap()[0].fail(Errno(111));
    assert_eq!(int_option(&mut f, fd, 1, 4), (0, 111));
    assert_eq!(int_option(&mut f, fd, 1, 4), (0, 0));
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(103).to_syscall_return()
    );
    // Linux disconnected it: as a socket never connected.
    assert_eq!(
        f.ret(0, [fd, DATA, 4, 0, 0, 0]),
        Errno(107).to_syscall_return()
    );
    assert_eq!(
        f.ret(44, [fd, DATA, 1, 0x4000, 0, 0]),
        Errno::EPIPE.to_syscall_return()
    );
    // A blocking connect that fails gives the error itself.
    let blocking = f.ret(41, [2, 1, 0, 0, 0, 0]);
    let host = f.host.clone();
    *f.host.action.lock().unwrap() = Some(Box::new(move || {
        host.streams.lock().unwrap()[1].fail(Errno(111));
    }));
    assert_eq!(
        f.ret(42, [blocking, DATA + 0x100, 16, 0, 0, 0]),
        Errno(111).to_syscall_return()
    );
    assert_eq!(int_option(&mut f, blocking, 1, 4), (0, 0));
}
#[test]
fn a_socket_pair_is_unnamed_until_it_binds() {
    let mut f = Fixture::new();
    let pair = |f: &mut Fixture, kind: u64| {
        assert_eq!(f.ret(53, [1, kind, 0, DATA, 0, 0]), 0);
        let mut raw = [0; 4];
        f.mem.read(GuestAddr(DATA), &mut raw).unwrap();
        u64::from(u32::from_le_bytes(raw))
    };
    let stream = pair(&mut f, 1);
    f.mem
        .write(GuestAddr(DATA + 0x80), &16u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(51, [stream, DATA + 0x84, DATA + 0x80, 0, 0, 0]), 0);
    let mut name = [0; 6];
    f.mem.read(GuestAddr(DATA + 0x80), &mut name).unwrap();
    assert_eq!(name, [2, 0, 0, 0, 1, 0]);
    assert_eq!(f.ret(52, [stream, DATA + 0x84, DATA + 0x80, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(50, [stream, 1, 0, 0, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    assert_eq!(
        f.ret(43, [stream, 0, 0, 0, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    assert_eq!(
        f.ret(42, [stream, DATA, 2, 0, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    // An autobind names this end, which its peer's getpeername then gives.
    f.mem
        .write(GuestAddr(DATA + 0x40), &1u16.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(49, [stream, DATA + 0x40, 2, 0, 0, 0]), 0);
    let name = |f: &mut Fixture, number: u64, fd: u64| {
        f.mem
            .write(GuestAddr(DATA + 0x80), &16u32.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(number, [fd, DATA + 0x84, DATA + 0x80, 0, 0, 0]), 0);
        let mut name = [0; 12];
        f.mem.read(GuestAddr(DATA + 0x80), &mut name).unwrap();
        name
    };
    let own = name(&mut f, 51, stream);
    assert_eq!(own[..6], [8, 0, 0, 0, 1, 0]);
    assert_eq!(name(&mut f, 52, stream + 1), own);
    let datagram = pair(&mut f, 2);
    assert_eq!(
        f.ret(288, [datagram, 0, 0, 0, 0, 0]),
        Errno(95).to_syscall_return()
    );
    let event = f.event(0);
    assert_eq!(
        f.ret(49, [event, DATA, 2, 0, 0, 0]),
        Errno(88).to_syscall_return()
    );
    assert_eq!(
        f.ret(51, [99, DATA, DATA + 0x80, 0, 0, 0]),
        Errno::EBADF.to_syscall_return()
    );
}
/// `TCP_NOTSENT_LOWAT` of a connection the host carries, of 1000 bytes:
/// what waits in its stream for the host counts as unsent, in buffers of
/// `SND_MSS`. A write fills the last buffer, but takes no new one once 1000
/// bytes wait (`sk_stream_memory_free`); it is writable, and room signals
/// an `O_ASYNC` owner, only once twice what waits is below 1000
/// (`tcp_stream_memory_free` with `wake`, `sk_stream_write_space`).
#[test]
fn a_host_connection_takes_writes_below_its_low_water_mark() {
    let mut f = network_fixture(&["127.0.0.1"]);
    f.thread.state.signal_mask = 1 << 39;
    let room_signals =
        |f: &Fixture| std::iter::from_fn(|| f.kernel.group.take_process_signal(1 << 39)).count();
    let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 80);
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    let stream = f.host.streams.lock().unwrap()[0].clone();
    stream.connected(None);
    assert_eq!(f.ret(72, [fd, 8, 1, 0, 0, 0]), 0);
    assert_eq!(f.ret(72, [fd, 10, 40, 0, 0, 0]), 0);
    assert_eq!(f.ret(72, [fd, 4, 0o20000 | 0x800, 0, 0, 0]), 0);
    f.mem
        .write(GuestAddr(DATA + 0x200), &1000u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [fd, 6, 25, DATA + 0x200, 4, 0]), 0);
    let writable = |f: &mut Fixture| {
        let mut pollfd = (fd as i32).to_le_bytes().to_vec();
        pollfd.extend(4u16.to_le_bytes());
        pollfd.extend(0u16.to_le_bytes());
        f.mem.write(GuestAddr(DATA + 0x300), &pollfd).unwrap();
        f.ret(7, [DATA + 0x300, 1, 0, 0, 0, 0]) == 1
    };
    // Writes of one 4096-byte page, one or eight at a time (`writev`).
    f.mem.write(GuestAddr(DATA + 0x1000), &[7u8; 4096]).unwrap();
    let pages = |f: &mut Fixture, n: u64| {
        for i in 0..n {
            let at = DATA + 0x400 + i * 16;
            f.mem
                .write(GuestAddr(at), &(DATA + 0x1000).to_le_bytes())
                .unwrap();
            f.mem
                .write(GuestAddr(at + 8), &4096u64.to_le_bytes())
                .unwrap();
        }
        f.ret(20, [fd, DATA + 0x400, n, 0, 0, 0])
    };
    assert!(writable(&mut f));
    assert_eq!(pages(&mut f, 1), 4096);
    assert!(!writable(&mut f));
    // The last buffer fills, to 32 KiB: seven pages.
    assert_eq!(pages(&mut f, 7), 7 * 4096);
    assert_eq!(pages(&mut f, 1), Errno::EAGAIN.to_syscall_return());
    assert_eq!(room_signals(&f), 0);
    stream.take(8 * 4096 - 500);
    assert!(!writable(&mut f));
    assert_eq!(room_signals(&f), 0);
    stream.take(1);
    assert_eq!(room_signals(&f), 1);
    assert!(writable(&mut f));
}
#[test]
fn an_async_tcp_socket_signals_its_owner() {
    let mut f = network_fixture(&["127.0.0.1"]);
    // Blocked, the signals stay pending to be looked at.
    f.thread.state.signal_mask = 1 << 39;
    let taken = |f: &Fixture| -> Vec<(i32, i64)> {
        std::iter::from_fn(|| f.kernel.group.take_process_signal(1 << 39))
            .filter_map(|signal| signal.queued)
            .map(|info| {
                (
                    i32::from_le_bytes(info[8..12].try_into().unwrap()),
                    i64::from_le_bytes(info[16..24].try_into().unwrap()),
                )
            })
            .collect()
    };
    let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    assert_eq!(f.ret(72, [fd, 8, 1, 0, 0, 0]), 0);
    assert_eq!(f.ret(72, [fd, 9, 0, 0, 0, 0]), 1);
    assert_eq!(f.ret(72, [fd, 10, 40, 0, 0, 0]), 0);
    assert_eq!(f.ret(72, [fd, 4, 0o20000 | 0x800, 0, 0, 0]), 0);
    assert_eq!(f.ret(72, [fd, 3, 0, 0, 0, 0]) & 0o20000, 0o20000);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 80);
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    let stream = f.host.streams.lock().unwrap()[0].clone();
    // The connection opening is POLL_OUT, data POLL_IN, the peer's end
    // POLL_IN, and the end once this side has shut down too POLL_HUP.
    stream.connected(None);
    assert_eq!(taken(&f), [(2, 0x304)]);
    stream.receive(b"abc");
    assert_eq!(taken(&f), [(1, 0x41)]);
    // A full buffer found by a write signals POLL_OUT once the room is
    // half of what waits, and only once.
    let big = vec![0; paludarium_host::net::BUFFER];
    f.mem.write(GuestAddr(DATA + 0x400), &big[..4096]).unwrap();
    while f.ret(44, [fd, DATA + 0x400, 4096, 0x40, 0, 0]) == 4096 {}
    stream.take(paludarium_host::net::BUFFER / 4);
    assert_eq!(taken(&f), []);
    stream.take(paludarium_host::net::BUFFER / 8);
    stream.take(10);
    assert_eq!(taken(&f), [(2, 0x304)]);
    assert_eq!(f.ret(48, [fd, 1, 0, 0, 0, 0]), 0);
    stream.end();
    assert_eq!(taken(&f), [(6, 0x18), (1, 0x41)]);
    // A connection that fails is POLL_ERR.
    let other = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    assert_eq!(f.ret(72, [other, 8, 1, 0, 0, 0]), 0);
    assert_eq!(f.ret(72, [other, 10, 40, 0, 0, 0]), 0);
    // FIOASYNC turns it on as F_SETFL does.
    f.mem
        .write(GuestAddr(DATA + 0x300), &1i32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(16, [other, 0x5452, DATA + 0x300, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(42, [other, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    f.host.streams.lock().unwrap()[1].fail(Errno(111));
    assert_eq!(taken(&f), [(4, 0x8)]);
    // Without O_ASYNC nothing comes.
    assert_eq!(f.ret(72, [fd, 4, 0x800, 0, 0, 0]), 0);
    stream.receive(b"d");
    assert!(taken(&f).is_empty());
}
/// What becomes of a connection after its socket's last descriptor closed
/// signals nobody, whatever it is: the socket has no owner any more.
#[test]
fn a_closed_socket_signals_no_owner() {
    type Change = fn(&paludarium_host::net::Stream);
    let changes: [(&str, Change); 4] = [
        ("failed", |s| s.fail(Errno(104))),
        ("ended", |s| s.end()),
        ("sent", |s| drop(s.take(usize::MAX))),
        ("received", |s| {
            s.receive(b"abc");
        }),
    ];
    for closes in [false, true] {
        for (what, change) in changes {
            let mut f = network_fixture(&["127.0.0.1"]);
            f.thread.state.signal_mask = 1 << 39;
            let signals = |f: &Fixture| {
                std::iter::from_fn(|| f.kernel.group.take_process_signal(1 << 39)).count()
            };
            let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
            assert_eq!(f.ret(72, [fd, 8, 1, 0, 0, 0]), 0);
            assert_eq!(f.ret(72, [fd, 10, 40, 0, 0, 0]), 0);
            assert_eq!(f.ret(72, [fd, 4, 0o20000 | 0x800, 0, 0, 0]), 0);
            inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 80);
            assert_eq!(
                f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
                Errno(115).to_syscall_return()
            );
            let stream = f.host.streams.lock().unwrap()[0].clone();
            stream.connected(None);
            // Until a write finds no room, for what is sent to signal.
            while f.ret(44, [fd, DATA + 0x400, 4096, 0x40, 0, 0]) == 4096 {}
            signals(&f);
            if closes {
                assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
            }
            change(&stream);
            assert_eq!(signals(&f) > 0, !closes, "{what}, closed: {closes}");
        }
    }
}
/// A DNS query for `name` of type `kind` at `at`; returns its length.
fn dns_query(f: &Fixture, at: u64, name: &str, kind: u16) -> u64 {
    let mut bytes = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.extend_from_slice(&[0]);
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(&[0, 1]);
    f.mem.write(GuestAddr(at), &bytes).unwrap();
    bytes.len() as u64
}
#[test]
fn the_dns_stub_answers_over_tcp_too() {
    let mut f = network_fixture(&["example.com:443"]);
    let tcp = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    // Port 53 is the stub at any address, whatever the policy allows.
    inet_address(&f, DATA + 0x100, [10, 0, 0, 1], 53);
    // Nonblocking, in progress first, as with a real server; the stub is
    // open by the time the guest looks again.
    assert_eq!(
        f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    assert!(f.host.streams.lock().unwrap().is_empty());
    // A query framed with its length, split across two writes.
    let len = dns_query(&f, DATA + 2, "example.com", 1);
    f.mem
        .write(GuestAddr(DATA), &(len as u16).to_be_bytes())
        .unwrap();
    assert_eq!(f.ret(1, [tcp, DATA, 5, 0, 0, 0]), 5);
    assert_eq!(f.ret(1, [tcp, DATA + 5, len - 3, 0, 0, 0]), len - 3);
    assert_eq!(
        f.ret(0, [tcp, DATA + 0x400, 512, 0, 0, 0]),
        Errno::EAGAIN.to_syscall_return()
    );
    let (name, lookup) = f.host.lookups.lock().unwrap()[0].clone();
    assert_eq!(name, "example.com");
    lookup.finish(Ok(vec!["192.0.2.5".parse().unwrap()]));
    let n = f.ret(0, [tcp, DATA + 0x400, 512, 0, 0, 0]);
    let mut answer = vec![0; n as usize];
    f.mem.read(GuestAddr(DATA + 0x400), &mut answer).unwrap();
    assert_eq!(
        usize::from(u16::from_be_bytes([answer[0], answer[1]])),
        answer.len() - 2
    );
    assert_eq!(&answer[2..6], &[0xab, 0xcd, 0x81, 0x80]);
    assert_eq!(&answer[answer.len() - 4..], &[192, 0, 2, 5]);
    // Another name, answered at once; then the end once this side shuts down.
    let len = dns_query(&f, DATA + 2, "other.org", 1);
    f.mem
        .write(GuestAddr(DATA), &(len as u16).to_be_bytes())
        .unwrap();
    assert_eq!(f.ret(1, [tcp, DATA, len + 2, 0, 0, 0]), len + 2);
    assert_eq!(f.ret(48, [tcp, 1, 0, 0, 0, 0]), 0);
    let n = f.ret(0, [tcp, DATA + 0x400, 512, 0, 0, 0]);
    let mut answer = vec![0; n as usize];
    f.mem.read(GuestAddr(DATA + 0x400), &mut answer).unwrap();
    assert_eq!(answer[5] & 0xf, 3, "NXDOMAIN");
    assert_eq!(f.ret(0, [tcp, DATA + 0x400, 512, 0, 0, 0]), 0);
}
#[test]
fn a_long_tcp_answer_comes_whole_in_small_reads() {
    let mut f = network_fixture(&["example.com"]);
    let tcp = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 53], 53);
    assert_eq!(
        f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    // Two queries, the first answered after the second is queued, so that
    // their answers go out together.
    let mut framed = Vec::new();
    for _ in 0..2 {
        let len = dns_query(&f, DATA + 2, "example.com", 1);
        let mut query = vec![0; len as usize];
        f.mem.read(GuestAddr(DATA + 2), &mut query).unwrap();
        framed.extend_from_slice(&(len as u16).to_be_bytes());
        framed.extend_from_slice(&query);
    }
    f.mem.write(GuestAddr(DATA), &framed).unwrap();
    assert_eq!(
        f.ret(1, [tcp, DATA, framed.len() as u64, 0, 0, 0]),
        framed.len() as u64
    );
    let many: Vec<core::net::IpAddr> = (0..200u8)
        .map(|i| core::net::IpAddr::V4(core::net::Ipv4Addr::new(8, 8, i, 1)))
        .collect();
    let (_, lookup) = f.host.lookups.lock().unwrap()[0].clone();
    lookup.finish(Ok(many));
    assert_eq!(f.ret(48, [tcp, 1, 0, 0, 0, 0]), 0);
    let mut got = Vec::new();
    loop {
        let n = f.ret(0, [tcp, DATA + 0x400, 7, 0, 0, 0]);
        assert!((n as i64) >= 0, "{}", n as i64);
        if n == 0 {
            break;
        }
        let mut piece = vec![0; n as usize];
        f.mem.read(GuestAddr(DATA + 0x400), &mut piece).unwrap();
        got.extend(piece);
    }
    // Each answer holds all 200 records, each 16 bytes, after the 12-byte
    // header and the 17-byte question.
    let one = 2 + 12 + 17 + 200 * 16;
    assert_eq!(got.len(), 2 * one);
    for answer in got.chunks(one) {
        assert_eq!(
            usize::from(u16::from_be_bytes([answer[0], answer[1]])),
            one - 2
        );
        assert_eq!(&answer[8..10], &200u16.to_be_bytes());
    }
}
#[test]
fn tcp_answers_past_the_stream_buffer_come_as_reads_free_it() {
    let mut f = network_fixture(&["example.com"]);
    let tcp = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 53], 53);
    assert_eq!(
        f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    // Five queries whose answers of 4000 records, about 64 KiB each, pass
    // the stream's 256 KiB: the rest waits until reads free room.
    let mut framed = Vec::new();
    for _ in 0..5 {
        let len = dns_query(&f, DATA + 2, "example.com", 1);
        let mut query = vec![0; len as usize];
        f.mem.read(GuestAddr(DATA + 2), &mut query).unwrap();
        framed.extend_from_slice(&(len as u16).to_be_bytes());
        framed.extend_from_slice(&query);
    }
    f.mem.write(GuestAddr(DATA), &framed).unwrap();
    assert_eq!(
        f.ret(1, [tcp, DATA, framed.len() as u64, 0, 0, 0]),
        framed.len() as u64
    );
    let many: Vec<core::net::IpAddr> = (0..4000u32)
        .map(|i| core::net::IpAddr::V4(core::net::Ipv4Addr::from(0x0808_0000 + i)))
        .collect();
    f.host.lookups.lock().unwrap()[0].1.finish(Ok(many));
    let full = crate::sockets::queued(&f.kernel.files.descriptor(tcp).unwrap().file, false);
    assert_eq!(full, Some(Ok(paludarium_host::net::BUFFER)));
    assert_eq!(f.ret(48, [tcp, 1, 0, 0, 0, 0]), 0);
    let mut total = 0u64;
    loop {
        let n = f.ret(0, [tcp, DATA + 0x400, 4096, 0, 0, 0]);
        assert!((n as i64) >= 0, "{}", n as i64);
        if n == 0 {
            break;
        }
        total += n;
    }
    // 2 + 12 + 17 + 4000 * 16 bytes each.
    assert_eq!(total, 5 * (2 + 12 + 17 + 4000 * 16));
}
#[test]
fn a_client_that_reads_no_tcp_answers_fills_its_connection() {
    let mut f = network_fixture(&["example.com"]);
    let tcp = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 53], 53);
    assert_eq!(
        f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    // Queries answered at once: NXDOMAIN.
    let len = dns_query(&f, DATA + 2, "other.org", 1);
    let mut query = vec![0; len as usize + 2];
    query[..2].copy_from_slice(&(len as u16).to_be_bytes());
    f.mem.read(GuestAddr(DATA + 2), &mut query[2..]).unwrap();
    let one = query.len() as u64;
    let many = query.repeat(100);
    f.mem.write(GuestAddr(DATA + 0x1000), &many).unwrap();
    // The stub holds no more than so many, then the connection fills.
    let mut sent = 0u64;
    loop {
        let from = sent % one;
        let n = f.ret(1, [tcp, DATA + 0x1000 + from, 50 * one, 0, 0, 0]);
        if n as i64 <= 0 {
            assert_eq!(n, Errno::EAGAIN.to_syscall_return());
            break;
        }
        sent += n;
        assert!(sent < 4 << 20, "it never fills");
    }
    // Read, every whole query is answered.
    assert_eq!(f.ret(48, [tcp, 1, 0, 0, 0, 0]), 0);
    let mut got = 0u64;
    loop {
        let n = f.ret(0, [tcp, DATA + 0x400, 0xc00, 0, 0, 0]);
        assert!((n as i64) >= 0, "{}", n as i64);
        if n == 0 {
            break;
        }
        got += n;
    }
    assert_eq!(got, sent / one * one);
}
#[test]
fn the_dns_stub_answers_allowed_names_from_the_host() {
    let mut f = network_fixture(&["example.com:443"]);
    let udp = f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [0, 0, 0, 0], 0);
    assert_eq!(f.ret(49, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
    inet_address(&f, DATA + 0x100, [10, 0, 0, 1], 53);
    let len = dns_query(&f, DATA, "Example.com", 1);
    assert_eq!(f.ret(44, [udp, DATA, len, 0, DATA + 0x100, 16]), len);
    // The answer waits for the host.
    assert_eq!(
        f.ret(45, [udp, DATA + 0x400, 512, 0, 0, 0]),
        Errno::EAGAIN.to_syscall_return()
    );
    let (name, lookup) = f.host.lookups.lock().unwrap()[0].clone();
    assert_eq!(name, "example.com");
    lookup.finish(Ok(vec!["192.0.2.5".parse().unwrap()]));
    f.mem
        .write(GuestAddr(DATA + 0x80), &16u32.to_le_bytes())
        .unwrap();
    let n = f.ret(45, [udp, DATA + 0x400, 512, 0, DATA + 0x84, DATA + 0x80]);
    let mut answer = vec![0; n as usize];
    f.mem.read(GuestAddr(DATA + 0x400), &mut answer).unwrap();
    assert_eq!(&answer[..4], &[0xab, 0xcd, 0x81, 0x80]);
    assert_eq!(&answer[answer.len() - 4..], &[192, 0, 2, 5]);
    let mut from = [0; 8];
    f.mem.read(GuestAddr(DATA + 0x84), &mut from).unwrap();
    assert_eq!(from, [2, 0, 0, 53, 10, 0, 0, 1]);
    // The address it gave can be reached on the allowed port only.
    let tcp = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [192, 0, 2, 5], 80);
    assert_eq!(
        f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]),
        Errno(101).to_syscall_return()
    );
    inet_address(&f, DATA + 0x100, [192, 0, 2, 5], 443);
    assert_eq!(
        f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    // Another name is NXDOMAIN at once, without the host.
    inet_address(&f, DATA + 0x100, [10, 0, 0, 1], 53);
    let len = dns_query(&f, DATA, "other.org", 28);
    assert_eq!(f.ret(44, [udp, DATA, len, 0, DATA + 0x100, 16]), len);
    let n = f.ret(45, [udp, DATA + 0x400, 512, 0, 0, 0]);
    let mut answer = vec![0; n as usize];
    f.mem.read(GuestAddr(DATA + 0x400), &mut answer).unwrap();
    assert_eq!(answer[3] & 0xf, 3);
    assert_eq!(f.host.lookups.lock().unwrap().len(), 1);
    // Another UDP port is unreachable.
    inet_address(&f, DATA + 0x100, [10, 0, 0, 1], 54);
    assert_eq!(
        f.ret(44, [udp, DATA, len, 0, DATA + 0x100, 16]),
        Errno(101).to_syscall_return()
    );
}
/// Writes a `msghdr` at `at`: name, iovecs `(base, len)` at `at + 0x40`,
/// and control.
fn message(f: &Fixture, at: u64, name: (u64, u32), iov: &[(u64, u64)], control: (u64, u64)) {
    let mut header = [0; 56];
    header[..8].copy_from_slice(&name.0.to_le_bytes());
    header[8..12].copy_from_slice(&name.1.to_le_bytes());
    header[16..24].copy_from_slice(&(at + 0x40).to_le_bytes());
    header[24..32].copy_from_slice(&(iov.len() as u64).to_le_bytes());
    header[32..40].copy_from_slice(&control.0.to_le_bytes());
    header[40..48].copy_from_slice(&control.1.to_le_bytes());
    f.mem.write(GuestAddr(at), &header).unwrap();
    for (i, (base, len)) in iov.iter().enumerate() {
        let entry = at + 0x40 + 16 * i as u64;
        f.mem.write(GuestAddr(entry), &base.to_le_bytes()).unwrap();
        f.mem
            .write(GuestAddr(entry + 8), &len.to_le_bytes())
            .unwrap();
    }
}
/// Writes one control message at `at` and returns its length.
fn control(f: &Fixture, at: u64, level: u32, kind: u32, fds: &[u32]) -> u64 {
    let len = 16 + 4 * fds.len() as u64;
    f.mem.write(GuestAddr(at), &len.to_le_bytes()).unwrap();
    f.mem
        .write(GuestAddr(at + 8), &level.to_le_bytes())
        .unwrap();
    f.mem
        .write(GuestAddr(at + 12), &kind.to_le_bytes())
        .unwrap();
    for (i, fd) in fds.iter().enumerate() {
        f.mem
            .write(GuestAddr(at + 16 + 4 * i as u64), &fd.to_le_bytes())
            .unwrap();
    }
    len
}
fn read_u32(f: &Fixture, at: u64) -> u32 {
    let mut bytes = [0; 4];
    f.mem.read(GuestAddr(at), &mut bytes).unwrap();
    u32::from_le_bytes(bytes)
}
fn read_u64(f: &Fixture, at: u64) -> u64 {
    f.mem.read_u64(GuestAddr(at)).unwrap()
}
/// A pair of nonblocking descriptors made by `number` (socketpair or pipe2).
fn pair(f: &mut Fixture, number: u64, args: [u64; 6]) -> (u64, u64) {
    assert_eq!(f.ret(number, args), 0);
    let at = if number == 53 { args[3] } else { args[0] };
    (u64::from(read_u32(f, at)), u64::from(read_u32(f, at + 4)))
}
const SEND: u64 = DATA + 0x100;
const RECEIVE: u64 = DATA + 0x200;
const BYTES: u64 = DATA + 0x400;
const CONTROL: u64 = DATA + 0x500;
const NAME: u64 = DATA + 0x600;
const IN: u64 = DATA + 0x800;
const RECEIVED: u64 = DATA + 0x900;
/// recvmsg into 64 bytes at IN with `room` control bytes at RECEIVED (none
/// when 0), and a name buffer.
fn receive(f: &mut Fixture, fd: u64, len: u64, room: u64, flags: u64) -> u64 {
    let control = if room == 0 { 0 } else { RECEIVED };
    message(f, RECEIVE, (NAME, 128), &[(IN, len)], (control, room));
    f.ret(47, [fd, RECEIVE, flags, 0, 0, 0])
}
#[test]
fn scm_rights_passes_descriptors_over_a_stream() {
    let mut f = Fixture::new();
    let (a, b) = pair(&mut f, 53, [1, 0x801, 0, DATA, 0, 0]);
    let (r, w) = pair(&mut f, 293, [DATA + 8, 0x800, 0, 0, 0, 0]);
    f.mem.write(GuestAddr(BYTES), b"abcdef").unwrap();
    assert_eq!(f.ret(1, [a, BYTES, 2, 0, 0, 0]), 2);
    let len = control(&f, CONTROL, 1, 1, &[r as u32, w as u32]);
    message(&f, SEND, (0, 0), &[(BYTES + 2, 2)], (CONTROL, len));
    assert_eq!(f.ret(46, [a, SEND, 0, 0, 0, 0]), 2);
    assert_eq!(f.ret(1, [a, BYTES + 4, 2, 0, 0, 0]), 2);
    // The read goes on into the write that passed them, and ends there.
    assert_eq!(receive(&mut f, b, 64, 64, 0x4000_0000), 4);
    let mut bytes = [0; 4];
    f.mem.read(GuestAddr(IN), &mut bytes).unwrap();
    assert_eq!(&bytes, b"abcd");
    assert_eq!(read_u32(&f, RECEIVE + 8), 0);
    assert_eq!(read_u64(&f, RECEIVE + 40), 24);
    assert_eq!(read_u32(&f, RECEIVE + 48), 0x4000_0000);
    assert_eq!(read_u64(&f, RECEIVED), 24);
    assert_eq!(read_u32(&f, RECEIVED + 8), 1);
    assert_eq!(read_u32(&f, RECEIVED + 12), 1);
    let (x, y) = (
        u64::from(read_u32(&f, RECEIVED + 16)),
        u64::from(read_u32(&f, RECEIVED + 20)),
    );
    assert_eq!((x, y), (w + 1, w + 2));
    assert_eq!(f.ret(72, [x, 1, 0, 0, 0, 0]), 1);
    // The received write end is the same pipe.
    assert_eq!(f.ret(1, [y, BYTES, 1, 0, 0, 0]), 1);
    assert_eq!(f.ret(0, [r, IN, 8, 0, 0, 0]), 1);
    assert_eq!(receive(&mut f, b, 64, 64, 0), 2);
    assert_eq!(read_u64(&f, RECEIVE + 40), 0);
    assert_eq!(read_u32(&f, RECEIVE + 48), 0);
    // A control buffer with room for one: the other is closed, MSG_CTRUNC.
    assert_eq!(f.ret(46, [a, SEND, 0, 0, 0, 0]), 2);
    assert_eq!(receive(&mut f, b, 1, 20, 0), 1);
    assert_eq!(read_u64(&f, RECEIVE + 40), 20);
    assert_eq!(read_u32(&f, RECEIVE + 48), 8);
    assert_eq!(read_u64(&f, RECEIVED), 20);
    assert_eq!(u64::from(read_u32(&f, RECEIVED + 16)), y + 1);
    // The rest of that write comes without them.
    assert_eq!(receive(&mut f, b, 64, 64, 0), 1);
    assert_eq!(read_u64(&f, RECEIVE + 40), 0);
    // No control buffer: both are closed.
    assert_eq!(f.ret(46, [a, SEND, 0, 0, 0, 0]), 2);
    assert_eq!(receive(&mut f, b, 64, 0, 0), 2);
    assert_eq!(read_u32(&f, RECEIVE + 48), 8);
    // A stream write of no bytes passes nothing; an empty read still takes them.
    message(&f, SEND, (0, 0), &[(BYTES, 0)], (CONTROL, len));
    assert_eq!(f.ret(46, [a, SEND, 0, 0, 0, 0]), 0);
    message(&f, SEND, (0, 0), &[(BYTES, 1)], (CONTROL, len));
    assert_eq!(f.ret(46, [a, SEND, 0, 0, 0, 0]), 1);
    assert_eq!(receive(&mut f, b, 0, 64, 0), 0);
    assert_eq!(read_u64(&f, RECEIVE + 40), 24);
    assert_eq!(receive(&mut f, b, 64, 64, 0), 1);
    assert_eq!(read_u64(&f, RECEIVE + 40), 0);
    assert_eq!(
        receive(&mut f, b, 64, 64, 0x40),
        Errno::EAGAIN.to_syscall_return()
    );
}
#[test]
fn a_listener_only_its_connections_not_accepted_hold_is_collected() {
    let mut f = Fixture::new();
    let listener = f.ret(41, [1, 1, 0, 0, 0, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x700), &[1, 0, 0, b'g'])
        .unwrap();
    assert_eq!(f.ret(49, [listener, DATA + 0x700, 4, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 1, 0, 0, 0, 0]), 0);
    let client = f.ret(41, [1, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(42, [client, DATA + 0x700, 4, 0, 0, 0]), 0);
    // The client passes the listener to the connection it has not
    // accepted, which alone then holds it.
    let len = control(&f, CONTROL, 1, 1, &[listener as u32]);
    message(&f, SEND, (0, 0), &[(BYTES, 1)], (CONTROL, len));
    assert_eq!(f.ret(46, [client, SEND, 0, 0, 0, 0]), 1);
    assert_eq!(f.ret(3, [listener, 0, 0, 0, 0, 0]), 0);
    // Another socket goes: the listener is garbage, and its close resets
    // the connection. (Another test's socket may have gone first, so what
    // the client reads before this is not looked at, and that collection
    // closes what it took after releasing its lock, so the reset can come
    // just after this socket's own collection found nothing.)
    let (x, y) = pair(&mut f, 53, [1, 1, 0, DATA + 0x780, 0, 0]);
    assert_eq!(f.ret(3, [x, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(3, [y, 0, 0, 0, 0, 0]), 0);
    let start = std::time::Instant::now();
    let mut read = f.ret(45, [client, DATA + 0x300, 1, 0x40, 0, 0]);
    while read == Errno(11).to_syscall_return() && start.elapsed().as_secs() < 10 {
        std::thread::yield_now();
        read = f.ret(45, [client, DATA + 0x300, 1, 0x40, 0, 0]);
    }
    assert_eq!(read, Errno(104).to_syscall_return());
}
/// Takes the IDs real 1000, effective 2000, saved 3000 and the groups 1100,
/// 2100 and 3100.
fn leave_root(f: &mut Fixture) {
    assert_eq!(f.ret(119, [1100, 2100, 3100, 0, 0, 0]), 0);
    assert_eq!(f.ret(117, [1000, 2000, 3000, 0, 0, 0]), 0);
}
/// What `SO_PEERCRED` of `fd` gives: its process, user and group.
fn peer_credentials(f: &mut Fixture, fd: u64) -> [u32; 3] {
    f.mem
        .write(GuestAddr(DATA + 0x200), &12u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(55, [fd, 1, 17, DATA + 0x204, DATA + 0x200, 0]), 0);
    let mut raw = [0; 12];
    f.mem.read(GuestAddr(DATA + 0x204), &mut raw).unwrap();
    [0, 4, 8].map(|i| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap()))
}
#[test]
fn so_peercred_keeps_the_effective_ids_a_socket_was_made_with() {
    let mut f = Fixture::new();
    let pid = f.ret(39, [0; 6]) as u32;
    let (a, b) = pair(&mut f, 53, [1, 1, 0, DATA, 0, 0]);
    leave_root(&mut f);
    assert_eq!(peer_credentials(&mut f, a), [pid, 0, 0]);
    let (c, d) = pair(&mut f, 53, [1, 1, 0, DATA, 0, 0]);
    for end in [c, d] {
        assert_eq!(peer_credentials(&mut f, end), [pid, 2000, 2100]);
    }
    assert_eq!(peer_credentials(&mut f, b), [pid, 0, 0]);
}
#[test]
fn messages_carry_the_real_ids_and_scm_credentials_only_the_callers_own() {
    let mut f = Fixture::new();
    let pid = f.ret(39, [0; 6]) as u32;
    let (a, b) = pair(&mut f, 53, [1, 2, 0, DATA, 0, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x10), &1u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [b, 1, 16, DATA + 0x10, 4, 0]), 0);
    leave_root(&mut f);
    let received = |f: &mut Fixture| {
        message(f, SEND, (0, 0), &[(BYTES, 1)], (CONTROL, 64));
        assert_eq!(f.ret(47, [b, SEND, 0x40, 0, 0, 0]), 1);
        let mut raw = [0; 12];
        f.mem.read(GuestAddr(CONTROL + 16), &mut raw).unwrap();
        [0, 4, 8].map(|i| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap()))
    };
    // A plain write carries the real IDs.
    assert_eq!(f.ret(1, [a, BYTES, 1, 0, 0, 0]), 1);
    assert_eq!(received(&mut f), [pid, 1000, 1100]);
    let send = |f: &mut Fixture, ids: [u32; 3]| {
        let len = control(f, CONTROL, 1, 2, &ids);
        message(f, SEND, (0, 0), &[(BYTES, 1)], (CONTROL, len));
        f.ret(46, [a, SEND, 0, 0, 0, 0])
    };
    // Any of its own IDs goes through.
    assert_eq!(send(&mut f, [pid, 3000, 2100]), 1);
    assert_eq!(received(&mut f), [pid, 3000, 2100]);
    let fail = |e: i32| Errno(e).to_syscall_return();
    assert_eq!(send(&mut f, [pid, 4000, 1100]), fail(1));
    assert_eq!(send(&mut f, [pid, 1000, 4100]), fail(1));
    // Another process is refused before it is looked up.
    assert_eq!(send(&mut f, [pid + 1000, 1000, 1100]), fail(1));
    assert_eq!(send(&mut f, [0, 1000, 1100]), fail(1));
    // An ID of -1 comes first of all.
    assert_eq!(send(&mut f, [0, u32::MAX, 1100]), fail(22));
    assert_eq!(send(&mut f, [0, 1000, u32::MAX]), fail(22));
}
#[test]
fn a_stream_reader_stops_where_the_real_ids_change() {
    let mut f = Fixture::new();
    let (a, b) = pair(&mut f, 53, [1, 1, 0, DATA, 0, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x10), &1u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [b, 1, 16, DATA + 0x10, 4, 0]), 0);
    f.mem.write(GuestAddr(BYTES), b"ab").unwrap();
    assert_eq!(f.ret(1, [a, BYTES, 1, 0, 0, 0]), 1);
    leave_root(&mut f);
    assert_eq!(f.ret(1, [a, BYTES + 1, 1, 0, 0, 0]), 1);
    assert_eq!(f.ret(0, [b, BYTES, 2, 0, 0, 0]), 1);
    assert_eq!(f.ret(0, [b, BYTES, 2, 0, 0, 0]), 1);
}
/// `fstat` of `fd`: its mode, user and group.
fn mode_and_owner(f: &mut Fixture, fd: u64) -> [u32; 3] {
    assert_eq!(f.ret(5, [fd, DATA + 0x400, 0, 0, 0, 0]), 0);
    [24, 28, 32].map(|at| {
        let mut raw = [0; 4];
        f.mem.read(GuestAddr(DATA + 0x400 + at), &mut raw).unwrap();
        u32::from_le_bytes(raw)
    })
}
#[test]
fn pipes_and_sockets_belong_to_the_thread_that_made_them() {
    let mut f = Fixture::new();
    let (r, _) = pair(&mut f, 293, [DATA + 8, 0, 0, 0, 0, 0]);
    assert_eq!(mode_and_owner(&mut f, r)[1..], [0, 0]);
    leave_root(&mut f);
    let (r, w) = pair(&mut f, 293, [DATA + 8, 0, 0, 0, 0, 0]);
    assert_eq!(mode_and_owner(&mut f, r), [0o010600, 2000, 2100]);
    assert_eq!(mode_and_owner(&mut f, w), [0o010600, 2000, 2100]);
    let (a, b) = pair(&mut f, 53, [1, 1, 0, DATA, 0, 0]);
    assert_eq!(mode_and_owner(&mut f, a)[1..], [2000, 2100]);
    assert_eq!(mode_and_owner(&mut f, b)[1..], [2000, 2100]);
    let unix = f.ret(41, [1, 1, 0, 0, 0, 0]);
    assert_eq!(mode_and_owner(&mut f, unix)[1..], [2000, 2100]);
    // The filesystem IDs count, not the effective ones.
    assert_eq!(f.ret(122, [3000, 0, 0, 0, 0, 0]), 2000);
    assert_eq!(f.ret(123, [3100, 0, 0, 0, 0, 0]), 2100);
    let (r, _) = pair(&mut f, 293, [DATA + 8, 0, 0, 0, 0, 0]);
    assert_eq!(mode_and_owner(&mut f, r)[1..], [3000, 3100]);
}
#[test]
fn an_inet_socket_belongs_to_the_thread_that_made_it_and_changes_owner() {
    let mut f = network_fixture(&["127.0.0.1:80"]);
    leave_root(&mut f);
    let socket = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(mode_and_owner(&mut f, socket), [0o140777, 2000, 2100]);
    // Its owner keeps its user and takes a group it is in.
    assert_eq!(f.ret(93, [socket, 2000, 2100, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(93, [socket, 4000, u64::MAX, 0, 0, 0]),
        Errno(1).to_syscall_return()
    );
    assert_eq!(mode_and_owner(&mut f, socket)[1..], [2000, 2100]);
}
#[test]
fn a_socket_file_belongs_to_its_binder_who_needs_the_directory() {
    let mut f = Fixture::new();
    let address = |f: &mut Fixture, name: &[u8]| {
        let mut raw = vec![1, 0];
        raw.extend_from_slice(name);
        raw.push(0);
        f.mem.write(GuestAddr(DATA + 0x100), &raw).unwrap();
        raw.len() as u64
    };
    let fs = std::sync::Arc::clone(f.kernel.files.fs().whole());
    fs.set_mode(b"/", 0o777).unwrap();
    leave_root(&mut f);
    let socket = f.ret(41, [1, 1, 0, 0, 0, 0]);
    let len = address(&mut f, b"/mine");
    assert_eq!(f.ret(49, [socket, DATA + 0x100, len, 0, 0, 0]), 0);
    let stat = fs.metadata(b"/mine", false).unwrap();
    assert_eq!([stat.uid, stat.gid], [2000, 2100]);
    // No write permission on the directory, and none to search it.
    let other = f.ret(41, [1, 1, 0, 0, 0, 0]);
    let len = address(&mut f, b"/refused");
    fs.set_mode(b"/", 0o755).unwrap();
    assert_eq!(
        f.ret(49, [other, DATA + 0x100, len, 0, 0, 0]),
        Errno::EACCES.to_syscall_return()
    );
    assert!(fs.metadata(b"/refused", false).is_err());
    // It exists, whatever the directory.
    let len = address(&mut f, b"/mine");
    assert_eq!(
        f.ret(49, [other, DATA + 0x100, len, 0, 0, 0]),
        Errno(98).to_syscall_return()
    );
}
#[test]
fn connecting_needs_permission_to_write_what_the_path_names() {
    let mut f = Fixture::new();
    let fs = std::sync::Arc::clone(f.kernel.files.fs().whole());
    let address = |f: &mut Fixture, name: &[u8]| {
        let mut raw = vec![1, 0];
        raw.extend_from_slice(name);
        raw.push(0);
        f.mem.write(GuestAddr(DATA + 0x100), &raw).unwrap();
        raw.len() as u64
    };
    let listener = f.ret(41, [1, 1, 0, 0, 0, 0]);
    let len = address(&mut f, b"/s");
    assert_eq!(f.ret(49, [listener, DATA + 0x100, len, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 1, 0, 0, 0, 0]), 0);
    fs.set_mode(b"/s", 0o755).unwrap();
    fs.open(b"/r", 0o101, 0o644).unwrap();
    leave_root(&mut f);
    let client = f.ret(41, [1, 1, 0, 0, 0, 0]);
    let fail = |e: i32| Errno(e).to_syscall_return();
    assert_eq!(f.ret(42, [client, DATA + 0x100, len, 0, 0, 0]), fail(13));
    // The file's permission comes before whether it is a socket.
    let other = address(&mut f, b"/r");
    assert_eq!(f.ret(42, [client, DATA + 0x100, other, 0, 0, 0]), fail(13));
    fs.set_mode(b"/r", 0o666).unwrap();
    assert_eq!(f.ret(42, [client, DATA + 0x100, other, 0, 0, 0]), fail(111));
    let len = address(&mut f, b"/s");
    fs.set_mode(b"/s", 0o777).unwrap();
    assert_eq!(f.ret(42, [client, DATA + 0x100, len, 0, 0, 0]), 0);
}
/// `bind` and `connect` take a socket's path through the links of `/proc`
/// as the calls on files do, a name in `/dev` and `/proc` as `mknod` and
/// `stat` do.
#[test]
fn a_socket_path_goes_through_the_links_of_proc() {
    let mut f = Fixture::new();
    let fs = std::sync::Arc::clone(f.kernel.files.fs().whole());
    let on = |f: &mut Fixture, call: u64, name: &str| {
        let socket = f.ret(41, [1, 2, 0, 0, 0, 0]);
        let raw = [&[1, 0], name.as_bytes(), &[0]].concat();
        f.mem.write(GuestAddr(DATA + 0x100), &raw).unwrap();
        let r = f.ret(call, [socket, DATA + 0x100, raw.len() as u64, 0, 0, 0]) as i64;
        (socket, r)
    };
    let (bind, connect) = (49, 42);
    fs.mkdir(b"/d", 0o755).unwrap();
    f.mem.write(GuestAddr(DATA + 0x300), b"/d\0").unwrap();
    let dir = f.ret(2, [DATA + 0x300, 0o200000, 0, 0, 0, 0]);
    let (bound, made) = on(&mut f, bind, &format!("/proc/self/fd/{dir}/s"));
    assert_eq!(made, 0);
    assert_eq!(
        fs.metadata(b"/d/s", false).unwrap().mode & 0o170000,
        0o140000
    );
    // An O_PATH descriptor of the socket's file, and one of the socket.
    f.mem.write(GuestAddr(DATA + 0x300), b"/d/s\0").unwrap();
    let file = f.ret(2, [DATA + 0x300, 0o10000000, 0, 0, 0, 0]);
    fs.symlink(b"/proc/self/cwd/d", b"/l").unwrap();
    fs.symlink(format!("/proc/self/fd/{file}").as_bytes(), b"/m")
        .unwrap();
    for (name, expected) in [
        (format!("/proc/self/fd/{file}"), 0),
        (format!("/dev/fd/{file}"), 0),
        (format!("/proc/self/fd/{dir}/s"), 0),
        ("/proc/self/cwd/d/s".into(), 0),
        ("/proc/self/root/d/s".into(), 0),
        ("/l/s".into(), 0),
        ("/m".into(), 0),
        (format!("/proc/self/fd/{bound}"), -111),
        ("/proc/self/cwd".into(), -111),
        ("/dev/null".into(), -111),
        ("/proc/self/fd/99".into(), -2),
        (format!("/proc/self/fd/{file}/"), -20),
        (format!("/proc/self/fd/{file}/x"), -20),
    ] {
        assert_eq!(on(&mut f, connect, &name).1, expected, "connect {name}");
    }
    for (name, expected) in [
        (format!("/proc/self/fd/{file}"), -98),
        ("/proc/self/cwd".into(), -98),
        ("/m".into(), -98),
        ("/l/s".into(), -98),
        ("/dev/null".into(), -98),
        ("/dev/mqueue".into(), -98),
        ("/dev/mqueue/new".into(), -1),
        ("/proc/new".into(), -2),
        ("/proc/self/fd/99".into(), -2),
        (format!("/proc/self/fd/{file}/x"), -20),
        ("/l/new".into(), 0),
    ] {
        assert_eq!(on(&mut f, bind, &name).1, expected, "bind {name}");
    }
    assert!(fs.metadata(b"/d/new", false).is_ok());
    // The descriptor still reaches the socket once no path names its file.
    fs.unlink(b"/d/s", false).unwrap();
    assert_eq!(on(&mut f, connect, "/d/s").1, -2);
    let name = format!("/proc/self/fd/{file}");
    assert_eq!(on(&mut f, connect, &name).1, 0);
    assert_eq!(f.ret(3, [bound, 0, 0, 0, 0, 0]), 0);
    assert_eq!(on(&mut f, connect, &name).1, -111);
}
/// The link of a socket's own descriptor leads to its inode on sockfs, which
/// no socket is bound to (`ECONNREFUSED`), even where the number of that
/// inode is the one a socket's file has on the root's file system.
#[test]
fn a_sockets_own_link_is_no_socket_file_of_the_same_number() {
    let mut f = Fixture::new();
    let fs = std::sync::Arc::clone(f.kernel.files.fs().whole());
    let make = |name: &[u8]| {
        fs.open(name, 0o101, 0o644).unwrap();
        let inode = fs.metadata(name, false).unwrap().inode;
        fs.unlink(name, false).unwrap();
        inode
    };
    // A socket whose number the root's file system has yet to come to: its
    // files are numbered one after another.
    let (own, number) = loop {
        let own = f.ret(41, [1, 2, 0, 0, 0, 0]);
        assert_eq!(f.ret(5, [own, DATA + 0x200, 0, 0, 0, 0]), 0);
        let number = f.mem.read_u64(GuestAddr(DATA + 0x208)).unwrap();
        if number > make(b"/t") + 1 {
            break (own, number);
        }
        assert_eq!(f.ret(3, [own, 0, 0, 0, 0, 0]), 0);
        // Past the file just made, whatever other tests take meanwhile.
        crate::files::anonymous_inode();
    };
    while make(b"/t") + 1 < number {}
    let on = |f: &mut Fixture, call: u64, name: &str| {
        let socket = f.ret(41, [1, 2, 0, 0, 0, 0]);
        let raw = [&[1, 0], name.as_bytes(), &[0]].concat();
        f.mem.write(GuestAddr(DATA + 0x100), &raw).unwrap();
        f.ret(call, [socket, DATA + 0x100, raw.len() as u64, 0, 0, 0]) as i64
    };
    let (bind, connect) = (49, 42);
    assert_eq!(on(&mut f, bind, "/s"), 0);
    assert_eq!(fs.metadata(b"/s", false).unwrap().inode, number);
    assert_eq!(on(&mut f, connect, "/s"), 0);
    let link = format!("/proc/self/fd/{own}");
    assert_eq!(on(&mut f, connect, &link), -111);
}
/// A name relative to the working directory asks nothing of the directories
/// above it, and an absolute one starts at the process's root.
#[test]
fn a_socket_path_starts_at_the_working_directory_or_the_root() {
    let mut f = Fixture::new();
    let fs = std::sync::Arc::clone(f.kernel.files.fs().whole());
    fs.mkdir(b"/up", 0o755).unwrap();
    fs.mkdir(b"/up/in", 0o777).unwrap();
    fs.set_mode(b"/up/in", 0o777).unwrap();
    f.mem.write(GuestAddr(DATA + 0x300), b"/up/in\0").unwrap();
    assert_eq!(f.ret(80, [DATA + 0x300, 0, 0, 0, 0, 0]), 0);
    fs.set_mode(b"/up", 0).unwrap();
    let on = |f: &mut Fixture, call: u64, name: &[u8]| {
        let socket = f.ret(41, [1, 2, 0, 0, 0, 0]);
        let raw = [&[1, 0], name, &[0]].concat();
        f.mem.write(GuestAddr(DATA + 0x100), &raw).unwrap();
        f.ret(call, [socket, DATA + 0x100, raw.len() as u64, 0, 0, 0]) as i64
    };
    let (bind, connect) = (49, 42);
    // The change of root needs the capability.
    assert_eq!(f.ret(161, [DATA + 0x300, 0, 0, 0, 0, 0]), 0);
    leave_root(&mut f);
    assert_eq!(on(&mut f, bind, b"relative"), 0);
    assert_eq!(on(&mut f, connect, b"relative"), 0);
    assert_eq!(on(&mut f, bind, b"/absolute"), 0);
    assert_eq!(on(&mut f, connect, b"/absolute"), 0);
    assert!(fs.metadata(b"/up/in/relative", false).is_ok());
    assert!(fs.metadata(b"/up/in/absolute", false).is_ok());
    // No `/proc` is in that root.
    assert_eq!(on(&mut f, bind, b"/proc/self/cwd/none"), -2);
}
/// A file `/f` with `mode` and the group `gid`, belonging to user 2000, open
/// to read and write once the thread has left root.
fn set_id_file(f: &mut Fixture, mode: u32, gid: u32) -> u64 {
    f.mem.write(GuestAddr(DATA + 0x300), b"/f\0").unwrap();
    let fd = f.ret(2, [DATA + 0x300, 0o102, 0o777, 0, 0, 0]);
    let fs = f.kernel.files.fs();
    let fs = fs.whole();
    fs.set_mode(b"/f", mode).unwrap();
    fs.set_owner(b"/f", true, Some(2000), Some(gid)).unwrap();
    fd
}
fn file_mode(f: &Fixture) -> u32 {
    f.kernel
        .files
        .fs()
        .whole()
        .metadata(b"/f", false)
        .unwrap()
        .mode
        & 0o7777
}
#[test]
fn what_a_write_takes_from_a_file_depends_on_its_bits_and_group() {
    for (mode, gid, left) in [
        (0o6755, 2100, 0o0755),
        (0o4644, 2100, 0o0644),
        (0o2755, 2100, 0o0755),
        // Without group execution, the set-group-ID bit stays for a member.
        (0o2645, 2100, 0o2645),
        (0o2645, 4100, 0o0645),
        (0o0644, 2100, 0o0644),
    ] {
        let mut f = Fixture::new();
        let fd = set_id_file(&mut f, mode, gid);
        leave_root(&mut f);
        assert_eq!(f.ret(1, [fd, BYTES, 0, 0, 0, 0]), 0);
        assert_eq!(file_mode(&f), mode, "an empty write takes nothing");
        assert_eq!(f.ret(1, [fd, BYTES, 1, 0, 0, 0]), 1);
        assert_eq!(file_mode(&f), left, "{mode:o} {gid}");
    }
}
#[test]
fn a_write_takes_nothing_from_what_is_not_a_regular_file() {
    let mut f = Fixture::new();
    leave_root(&mut f);
    let (r, w) = pair(&mut f, 293, [DATA + 8, 0, 0, 0, 0, 0]);
    assert_eq!(f.ret(91, [w, 0o4600, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(1, [w, BYTES, 1, 0, 0, 0]), 1);
    assert_eq!(mode_and_owner(&mut f, r)[0], 0o014600);
}
#[test]
fn every_way_of_changing_a_file_takes_its_set_id_bits() {
    type Way = fn(&mut Fixture, u64) -> u64;
    let ways: [(&str, Way); 9] = [
        ("pwrite", |f, fd| f.ret(18, [fd, BYTES, 1, 0, 0, 0])),
        ("ftruncate", |f, fd| f.ret(77, [fd, 0, 0, 0, 0, 0])),
        ("truncate", |f, _| f.ret(76, [DATA + 0x300, 0, 0, 0, 0, 0])),
        ("O_TRUNC", |f, _| {
            let fd = f.ret(2, [DATA + 0x300, 0o1001, 0, 0, 0, 0]);
            assert!((fd as i64) >= 0);
            0
        }),
        ("fallocate", |f, fd| f.ret(285, [fd, 0, 0, 10, 0, 0])),
        ("writev", |f, fd| {
            let iov = [BYTES.to_le_bytes(), 1u64.to_le_bytes()].concat();
            f.mem.write(GuestAddr(DATA + 0x500), &iov).unwrap();
            f.ret(20, [fd, DATA + 0x500, 1, 0, 0, 0])
        }),
        ("sendfile", |f, fd| {
            f.mem.write(GuestAddr(DATA + 0x340), b"/g\0").unwrap();
            let from = f.ret(2, [DATA + 0x340, 0o102, 0o666, 0, 0, 0]);
            assert_eq!(f.ret(1, [from, BYTES, 1, 0, 0, 0]), 1);
            f.ret(40, [fd, from, DATA + 0x348, 1, 0, 0])
        }),
        ("copy_file_range", |f, fd| {
            f.mem.write(GuestAddr(DATA + 0x340), b"/g\0").unwrap();
            let from = f.ret(2, [DATA + 0x340, 0o102, 0o666, 0, 0, 0]);
            assert_eq!(f.ret(1, [from, BYTES, 1, 0, 0, 0]), 1);
            f.mem
                .write(GuestAddr(DATA + 0x348), &0u64.to_le_bytes())
                .unwrap();
            f.ret(326, [from, DATA + 0x348, fd, 0, 1, 0]);
            0
        }),
        ("splice", |f, fd| {
            let (r, w) = pair(f, 293, [DATA + 0x350, 0, 0, 0, 0, 0]);
            assert_eq!(f.ret(1, [w, BYTES, 1, 0, 0, 0]), 1);
            f.ret(275, [r, 0, fd, 0, 1, 0])
        }),
    ];
    for (name, way) in ways {
        let mut f = Fixture::new();
        f.kernel.files.fs().whole().set_mode(b"/", 0o777).unwrap();
        let fd = set_id_file(&mut f, 0o6755, 2100);
        leave_root(&mut f);
        way(&mut f, fd);
        assert_eq!(file_mode(&f), 0o0755, "{name}");
    }
    // CAP_FSETID keeps them.
    let mut f = Fixture::new();
    let fd = set_id_file(&mut f, 0o6755, 2100);
    assert_eq!(f.ret(1, [fd, BYTES, 1, 0, 0, 0]), 1);
    assert_eq!(f.ret(77, [fd, 0, 0, 0, 0, 0]), 0);
    assert_eq!(file_mode(&f), 0o6755);
}
#[test]
fn scm_rights_checks_like_linux() {
    let mut f = Fixture::new();
    let (a, _b) = pair(&mut f, 53, [1, 0x801, 0, DATA, 0, 0]);
    let (r, w) = pair(&mut f, 293, [DATA + 8, 0x800, 0, 0, 0, 0]);
    let send = |f: &mut Fixture, name: (u64, u32), control: (u64, u64), flags: u64| {
        message(f, SEND, name, &[(BYTES, 1)], control);
        f.ret(46, [a, SEND, flags, 0, 0, 0])
    };
    let fail = |e: i32| Errno(e).to_syscall_return();
    let len = control(&f, CONTROL, 1, 1, &[99]);
    assert_eq!(send(&mut f, (0, 0), (CONTROL, len), 0), fail(9));
    // SOL_SOCKET takes SCM_RIGHTS and SCM_CREDENTIALS only.
    let len = control(&f, CONTROL, 1, 3, &[r as u32, 0, 0]);
    assert_eq!(send(&mut f, (0, 0), (CONTROL, len), 0), fail(22));
    // Another level is skipped.
    let len = control(&f, CONTROL, 6, 2, &[]);
    assert_eq!(send(&mut f, (0, 0), (CONTROL, len), 0), 1);
    // A header longer than the buffer, or shorter than itself.
    assert_eq!(send(&mut f, (0, 0), (CONTROL, 12), 0), 1);
    f.mem
        .write(GuestAddr(CONTROL), &40u64.to_le_bytes())
        .unwrap();
    assert_eq!(send(&mut f, (0, 0), (CONTROL, 32), 0), fail(22));
    f.mem
        .write(GuestAddr(CONTROL), &8u64.to_le_bytes())
        .unwrap();
    assert_eq!(send(&mut f, (0, 0), (CONTROL, 32), 0), fail(22));
    assert_eq!(send(&mut f, (0, 0), (0, 1 << 31), 0), fail(105));
    // A stream sends its byte out of band.
    assert_eq!(send(&mut f, (0, 0), (0, 0), 1), 1);
    assert_eq!(send(&mut f, (NAME, 4), (0, 0), 0), fail(106));
    assert_eq!(send(&mut f, (NAME, u32::MAX), (0, 0), 0), fail(22));
    // A name of length 0 is no name.
    assert_eq!(send(&mut f, (NAME, 0), (0, 0), 0), 1);
    message(&f, SEND, (0, 0), &[(BYTES, 1)], (0, 0));
    f.mem
        .write(GuestAddr(SEND + 24), &1025u64.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(46, [a, SEND, 0, 0, 0, 0]), fail(90));
    assert_eq!(f.ret(46, [w, SEND, 0, 0, 0, 0]), fail(88));
    assert_eq!(f.ret(47, [r, SEND, 0, 0, 0, 0]), fail(88));
    assert_eq!(f.ret(46, [99, SEND, 0, 0, 0, 0]), fail(9));
}
#[test]
fn scm_rights_on_messages_and_queued_descriptors_close_with_the_socket() {
    let mut f = Fixture::new();
    let (a, b) = pair(&mut f, 53, [1, 0x802, 0, DATA, 0, 0]);
    let (r, w) = pair(&mut f, 293, [DATA + 8, 0x800, 0, 0, 0, 0]);
    f.mem.write(GuestAddr(BYTES), b"hello").unwrap();
    let len = control(&f, CONTROL, 1, 1, &[w as u32]);
    message(&f, SEND, (0, 0), &[(BYTES, 5)], (CONTROL, len));
    assert_eq!(f.ret(46, [a, SEND, 0, 0, 0, 0]), 5);
    assert_eq!(f.ret(46, [a, SEND, 0, 0, 0, 0]), 5);
    // A short buffer truncates the message, which keeps its descriptor.
    assert_eq!(receive(&mut f, b, 2, 64, 0), 2);
    assert_eq!(read_u32(&f, RECEIVE + 48), 0x20);
    assert_eq!(read_u64(&f, RECEIVE + 40), 24);
    let copy = u64::from(read_u32(&f, RECEIVED + 16));
    assert_eq!(f.ret(3, [copy, 0, 0, 0, 0, 0]), 0);
    // recvmsg with no buffer discards a whole message.
    assert_eq!(receive(&mut f, b, 0, 64, 0), 0);
    assert_eq!(read_u32(&f, RECEIVE + 48), 0x20);
    let copy = u64::from(read_u32(&f, RECEIVED + 16));
    assert_eq!(f.ret(3, [copy, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        receive(&mut f, b, 64, 64, 0),
        Errno::EAGAIN.to_syscall_return()
    );
    // Addresses: not AF_UNIX, abstract, a missing path, an existing one.
    let fail = |e: i32| Errno(e).to_syscall_return();
    for (address, error) in [
        (&b"\x02\x00abc"[..], 22),
        (b"\x01\x00\x00abc", 111),
        (b"\x01\x00/missing\x00", 2),
        (b"\x01\x00/tmp", 111),
    ] {
        f.mem.write(GuestAddr(NAME), address).unwrap();
        message(
            &f,
            SEND,
            (NAME, address.len() as u32),
            &[(BYTES, 1)],
            (0, 0),
        );
        assert_eq!(f.ret(46, [a, SEND, 0, 0, 0, 0]), fail(error));
    }
    // A descriptor still queued closes with the receiving socket.
    let len = control(&f, CONTROL, 1, 1, &[w as u32]);
    message(&f, SEND, (0, 0), &[(BYTES, 1)], (CONTROL, len));
    assert_eq!(f.ret(46, [a, SEND, 0, 0, 0, 0]), 1);
    assert_eq!(f.ret(3, [w, 0, 0, 0, 0, 0]), 0);
    assert_eq!(
        f.ret(0, [r, IN, 8, 0, 0, 0]),
        Errno::EAGAIN.to_syscall_return()
    );
    assert_eq!(f.ret(3, [b, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(0, [r, IN, 8, 0, 0, 0]), 0);
}
#[test]
fn socket_timeouts_end_blocking_calls_with_eagain() {
    let mut f = Fixture::new();
    let fail = |e: i32| Errno(e).to_syscall_return();
    let (a, b) = pair(&mut f, 53, [1, 1, 0, DATA, 0, 0]);
    let (value, len) = (NAME, NAME + 0x20);
    let set = |f: &mut Fixture, fd: u64, name: u64, seconds: i64, micros: i64| {
        f.mem
            .write(GuestAddr(value), &seconds.to_le_bytes())
            .unwrap();
        f.mem
            .write(GuestAddr(value + 8), &micros.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, 1, name, value, 16, 0])
    };
    let get = |f: &mut Fixture, fd: u64, name: u64| {
        f.mem.write(GuestAddr(len), &16u32.to_le_bytes()).unwrap();
        assert_eq!(f.ret(55, [fd, 1, name, value, len, 0]), 0);
        let mut raw = [0; 16];
        f.mem.read(GuestAddr(value), &mut raw).unwrap();
        (
            i64::from_le_bytes(raw[..8].try_into().unwrap()),
            i64::from_le_bytes(raw[8..].try_into().unwrap()),
        )
    };
    // Kept in ticks, rounded up; microseconds outside a second are EDOM.
    assert_eq!(set(&mut f, b, 20, 1, 234_567), 0);
    assert_eq!(get(&mut f, b, 20), (1, 235_000));
    assert_eq!(set(&mut f, b, 20, 0, 1_000_000), fail(33));
    // Too long a timeout waits for ever, as MAX_SCHEDULE_TIMEOUT does.
    let most = i64::MAX / 1000 - 1;
    assert_eq!(set(&mut f, b, 20, most - 1, 0), 0);
    assert_eq!(get(&mut f, b, 20), (most - 1, 0));
    assert_eq!(set(&mut f, b, 20, most, 0), 0);
    assert_eq!(get(&mut f, b, 20), (0, 0));
    // A blocking read waits no longer than the timeout, and so does a
    // write into a full buffer, which gives what it sent.
    assert_eq!(set(&mut f, b, 20, 0, 200_000), 0);
    assert_eq!(f.ret(45, [b, IN, 8, 0, 0, 0]), fail(11));
    assert_eq!(f.ret(0, [b, IN, 8, 0, 0, 0]), fail(11));
    assert_eq!(set(&mut f, a, 21, 0, 200_000), 0);
    assert_eq!(get(&mut f, a, 21), (0, 200_000));
    // A negative timeout does not wait, and a zero one waits for ever.
    assert_eq!(set(&mut f, b, 66, -1, 0), 0);
    assert_eq!(get(&mut f, b, 66), (0, 0));
    assert_eq!(f.ret(45, [b, IN, 8, 0, 0, 0]), fail(11));
}
/// An AF_UNIX socket's options that need a capability, as Linux checks it:
/// `SO_DEBUG` turned on is `EACCES` without it, `SO_SNDBUFFORCE`,
/// `SO_RCVBUFFORCE`, `SO_MARK` and a `SO_PRIORITY` outside 0 to 6 are
/// `EPERM`, and what they refuse changes nothing. `SO_BUSY_POLL` needs none.
#[test]
fn a_unix_socket_s_options_need_their_capabilities() {
    let mut f = Fixture::new();
    let fail = |errno: i32| Errno(errno).to_syscall_return();
    let set = |f: &mut Fixture, fd: u64, name: u64, value: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x100), &value.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, 1, name, DATA + 0x100, 4, 0])
    };
    let sockets = [1, 2].map(|kind| f.ret(41, [1, kind, 0, 0, 0, 0]));
    for fd in sockets {
        for (name, value) in [
            (1, 1),
            (12, 7),
            (32, 300_000),
            (33, 300_000),
            (36, 5),
            (46, 9),
        ] {
            assert_eq!(set(&mut f, fd, name, value), 0, "{name}");
        }
        assert_eq!(set(&mut f, fd, 46, -1), fail(22));
        assert_eq!(int_option(&mut f, fd, 1, 7), (0, 600_000));
        assert_eq!(int_option(&mut f, fd, 1, 8), (0, 600_000));
    }
    f.thread.state.credentials = f
        .thread
        .state
        .credentials
        .setresuid(1000, 1000, 1000)
        .unwrap();
    for fd in sockets {
        let refused = [
            (1, 1, 13),
            (12, 7, 1),
            (12, -1, 1),
            (32, 5000, 1),
            (33, 5000, 1),
            (36, 0, 1),
            (46, -1, 22),
        ];
        for (name, value, errno) in refused {
            assert_eq!(set(&mut f, fd, name, value), fail(errno), "{name} {value}");
        }
        let kept = [
            (1, 1),
            (12, 7),
            (7, 600_000),
            (8, 600_000),
            (36, 5),
            (46, 9),
        ];
        for (name, value) in kept {
            assert_eq!(int_option(&mut f, fd, 1, name), (0, value), "{name}");
        }
        // What needs none: off, 0 to 6, polling, and buffers in the limits.
        for (name, value) in [(1, 0), (12, 6), (46, 10), (46, 0), (7, 5000), (8, 5000)] {
            assert_eq!(set(&mut f, fd, name, value), 0, "{name} {value}");
        }
    }
}
/// The options that change nothing for an AF_UNIX socket are kept, and
/// those it refuses are refused, as run on Linux 6.18; some need
/// `CAP_NET_ADMIN`.
#[test]
fn a_unix_socket_keeps_the_options_that_change_nothing_for_it() {
    const NONE: i32 = i32::MIN;
    let mut f = Fixture::new();
    let fail = |errno: i32| Errno(errno).to_syscall_return();
    let set = |f: &mut Fixture, fd: u64, name: u64, value: u64, len: u64| {
        f.mem
            .write(GuestAddr(DATA + 0x280), &value.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, 1, name, DATA + 0x280, len, 0])
    };
    // Each option's first value, then values with the error and what is
    // read after; `NONE` for one no `getsockopt` reads.
    type Rows = &'static [(i32, i32, i32)];
    let options: [(u64, i32, Rows); 20] = [
        (40, 0, &[(5, 0, 1), (0, 0, 0)]),
        (41, 0, &[(5, 0, 1), (0, 0, 0)]),
        (43, 0, &[(5, 0, 1), (0, 0, 0)]),
        (45, 0, &[(5, 0, 1), (0, 0, 0)]),
        (47, -1, &[(5, 0, 5), (-1, 0, -1)]),
        (51, NONE, &[(0, 22, NONE)]),
        (52, NONE, &[(-1, 9, NONE)]),
        (53, NONE, &[(1, 0, NONE)]),
        (56, 0, &[(1, 92, 0)]),
        (60, 0, &[(1, 95, 0)]),
        (61, 0, &[(1, 22, 0)]),
        (62, 0, &[(5, 0, 5), (-1, 22, 5), (0, 0, 0)]),
        (68, NONE, &[(0, 22, NONE)]),
        (69, 0, &[(5, 0, 1), (0, 0, 0)]),
        (70, NONE, &[(5, 0, NONE), (65536, 22, NONE)]),
        (72, 0, &[(3, 0, 3), (4, 22, 3), (0, 0, 0)]),
        (73, 0, &[(5, 95, 0), (-1, 22, 0)]),
        (75, 0, &[(5, 0, 1), (0, 0, 0)]),
        (80, NONE, &[(0, 9, NONE)]),
        (82, 0, &[(5, 0, 1), (0, 0, 0)]),
    ];
    for kind in [1, 2] {
        let fd = f.ret(41, [1, kind, 0, 0, 0, 0]);
        for (name, first, rows) in options {
            let reads = |value: i32| match value {
                NONE => (fail(92), false, 0),
                value => (0, true, value),
            };
            let read = |f: &mut Fixture| {
                let (r, value) = int_option(f, fd, 1, name);
                (r, r == 0, if r == 0 { value } else { 0 })
            };
            assert_eq!(read(&mut f), reads(first), "{name}");
            for &(value, errno, after) in rows {
                let value = u64::from(value.cast_unsigned());
                let wanted = if errno == 0 { 0 } else { fail(errno) };
                assert_eq!(set(&mut f, fd, name, value, 4), wanted, "{name} {value}");
                assert_eq!(read(&mut f), reads(after), "{name} {value}");
            }
        }
        // `SO_TXREHASH` is TCP's.
        assert_eq!(set(&mut f, fd, 74, 1, 4), fail(95));
        assert_eq!(int_option(&mut f, fd, 1, 74).0, fail(95));
        // `SO_TXTIME` takes a clock and flags.
        assert_eq!(set(&mut f, fd, 61, 3 << 32 | 11, 8), 0);
        assert_eq!(int_option(&mut f, fd, 1, 61), (0, 11));
        assert_eq!(set(&mut f, fd, 61, 4 << 32 | 1, 8), fail(22));
        assert_eq!(set(&mut f, fd, 61, 7, 8), fail(22));
        // A size set locks it.
        assert_eq!(set(&mut f, fd, 7, 9000, 4), 0);
        assert_eq!(int_option(&mut f, fd, 1, 72), (0, 1));
        assert_eq!(set(&mut f, fd, 8, 9000, 4), 0);
        assert_eq!(int_option(&mut f, fd, 1, 72), (0, 3));
        // `SO_BINDTODEVICE`, whose name may be shorter than an `int`.
        let name = |name: &[u8; 8]| u64::from_le_bytes(*name);
        assert_eq!(set(&mut f, fd, 25, name(b"none\0\0\0\0"), 5), fail(19));
        assert_eq!(set(&mut f, fd, 25, name(b"lo\0\0\0\0\0\0"), 2), 0);
        assert_eq!(int_option(&mut f, fd, 1, 62), (0, 1));
        assert_eq!(int_option(&mut f, fd, 1, 25).0, fail(22));
    }
    let fd = f.ret(41, [1, 1, 0, 0, 0, 0]);
    let bound = f.ret(41, [1, 1, 0, 0, 0, 0]);
    assert_eq!(set(&mut f, bound, 62, 1, 4), 0);
    f.thread.state.credentials = f
        .thread
        .state
        .credentials
        .setresuid(1000, 1000, 1000)
        .unwrap();
    for (fd, name, value, len, errno) in [
        (fd, 69, 1, 4, 1),
        (fd, 70, 1, 4, 1),
        (fd, 61, 0, 8, 1),
        (bound, 62, 2, 4, 1),
        (bound, 25, 0, 0, 1),
    ] {
        assert_eq!(set(&mut f, fd, name, value, len), fail(errno), "{name}");
    }
    assert_eq!(set(&mut f, fd, 61, 1, 8), 0);
    assert_eq!(set(&mut f, fd, 62, 2, 4), 0);
}
/// `SO_PEERNAME` and `SO_PEERGROUPS`: the other end's address, and the
/// groups its process had as it listened, connected or made the pair; and
/// what a socket with none refuses first.
#[test]
fn a_unix_socket_tells_its_peer_s_name_and_groups() {
    let mut f = Fixture::new();
    let fail = |errno: i32| Errno(errno).to_syscall_return();
    let get = |f: &mut Fixture, fd: u64, name: u64, room: u32| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &room.to_le_bytes())
            .unwrap();
        let r = f.ret(55, [fd, 1, name, DATA + 0x204, DATA + 0x200, 0]);
        let len = read_u32(f, DATA + 0x200);
        let mut raw = vec![0; if r == 0 { len as usize } else { 0 }];
        f.mem.read(GuestAddr(DATA + 0x204), &mut raw).unwrap();
        (r, len, raw)
    };
    let alone = f.ret(41, [1, 1, 0, 0, 0, 0]);
    assert_eq!(get(&mut f, alone, 28, 2), (fail(107), 2, vec![]));
    assert_eq!(get(&mut f, alone, 59, 0), (fail(61), 0, vec![]));
    // It is not connected: that comes before an address or `MSG_OOB`.
    f.mem
        .write(GuestAddr(DATA + 0x300), b"\x01\0\0none")
        .unwrap();
    assert_eq!(f.ret(44, [alone, IN, 1, 0, DATA + 0x300, 7]), fail(95));
    let packets = f.ret(41, [1, 5, 0, 0, 0, 0]);
    assert_eq!(f.ret(45, [packets, IN, 1, 1, 0, 0]), fail(107));
    f.thread.state.credentials.groups = vec![10, 20];
    let (a, _) = pair(&mut f, 53, [1, 1, 0, DATA, 0, 0]);
    f.thread.state.credentials.groups = vec![30];
    assert_eq!(get(&mut f, a, 28, 2), (0, 2, vec![1, 0]));
    assert_eq!(get(&mut f, a, 28, 3), (fail(22), 3, vec![]));
    assert_eq!(get(&mut f, a, 59, 4), (fail(34), 8, vec![]));
    assert_eq!(
        get(&mut f, a, 59, 99),
        (0, 8, vec![10, 0, 0, 0, 20, 0, 0, 0])
    );
}
#[test]
fn socket_options_are_kept_as_linux_keeps_them() {
    let mut f = Fixture::new();
    let fail = |e: i32| Errno(e).to_syscall_return();
    let (a, b) = pair(&mut f, 53, [1, 0x801, 0, DATA, 0, 0]);
    let (value, len) = (NAME, NAME + 8);
    let set = |f: &mut Fixture, name: u64, v: i32, size: u64| {
        f.mem.write(GuestAddr(value), &v.to_le_bytes()).unwrap();
        f.ret(54, [a, 1, name, value, size, 0])
    };
    let get = |f: &mut Fixture, name: u64| {
        f.mem.write(GuestAddr(len), &4u32.to_le_bytes()).unwrap();
        let r = f.ret(55, [a, 1, name, value, len, 0]);
        (r, read_u32(f, value) as i32)
    };
    assert_eq!(get(&mut f, 3), (0, 1)); // SO_TYPE
    // SO_OOBINLINE takes any non-zero value as on.
    assert_eq!(set(&mut f, 10, 5, 4), 0);
    assert_eq!(get(&mut f, 10), (0, 1));
    // SO_SNDBUF doubles what it is given, and keeps a floor.
    assert_eq!(set(&mut f, 7, 50_000, 4), 0);
    assert_eq!(get(&mut f, 7), (0, 100_000));
    assert_eq!(set(&mut f, 7, 1, 4), 0);
    assert_eq!(get(&mut f, 7), (0, 4608));
    // SO_RCVLOWAT takes 0 as 1 and a negative value as INT_MAX, and
    // SO_PEEK_OFF any value.
    assert_eq!(set(&mut f, 18, 0, 4), 0);
    assert_eq!(get(&mut f, 18), (0, 1));
    assert_eq!(set(&mut f, 18, -5, 4), 0);
    assert_eq!(get(&mut f, 18), (0, i32::MAX));
    assert_eq!(get(&mut f, 42), (0, -1));
    assert_eq!(set(&mut f, 42, -2, 4), 0);
    assert_eq!(get(&mut f, 42), (0, -2));
    // SO_PASSSEC is kept, as any value but 0 is on.
    assert_eq!(get(&mut f, 34), (0, 0));
    assert_eq!(set(&mut f, 34, 5, 4), 0);
    assert_eq!(get(&mut f, 34), (0, 1));
    // SO_PASSRIGHTS is on until set to 0.
    assert_eq!(get(&mut f, 83), (0, 1));
    assert_eq!(set(&mut f, 83, 0, 4), 0);
    assert_eq!(get(&mut f, 83), (0, 0));
    // Too short a value, another level, and an unknown option.
    assert_eq!(set(&mut f, 9, 1, 2), fail(22));
    assert_eq!(f.ret(54, [a, 6, 1, value, 4, 0]), fail(95));
    assert_eq!(set(&mut f, 999, 1, 4), fail(92));
    assert_eq!(get(&mut f, 999).0, fail(92));
    // F_SETOWN names a live process or group; F_GETOWN gives it back.
    assert_eq!(f.ret(72, [b, 9, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(72, [b, 8, 999_999, 0, 0, 0]), fail(3));
    let pid = u64::from(f.thread.state.pid);
    assert_eq!(f.ret(72, [b, 8, pid, 0, 0, 0]), 0);
    assert_eq!(f.ret(72, [b, 9, 0, 0, 0, 0]), pid);
    // FIOGETOWN and SIOCGPGRP read the same owner into an int; FIOSETOWN
    // and SIOCSPGRP set it from one, and F_GETOWN sees it.
    let owner_of = |f: &mut Fixture, fd: u64, request: u64| {
        f.mem.write(GuestAddr(value), &[0xff; 4]).unwrap();
        let r = f.ret(16, [fd, request, value, 0, 0, 0]);
        let mut bytes = [0; 4];
        f.mem.read(GuestAddr(value), &mut bytes).unwrap();
        (r, i32::from_le_bytes(bytes))
    };
    let set_owner = |f: &mut Fixture, fd: u64, request: u64, who: i32| {
        f.mem.write(GuestAddr(value), &who.to_le_bytes()).unwrap();
        f.ret(16, [fd, request, value, 0, 0, 0])
    };
    assert_eq!(owner_of(&mut f, b, 0x8903), (0, pid as i32));
    assert_eq!(owner_of(&mut f, b, 0x8904), (0, pid as i32));
    assert_eq!(set_owner(&mut f, a, 0x8901, pid as i32), 0);
    assert_eq!(f.ret(72, [a, 9, 0, 0, 0, 0]), pid);
    assert_eq!(set_owner(&mut f, a, 0x8902, 0), 0);
    assert_eq!(owner_of(&mut f, a, 0x8903), (0, 0));
    assert_eq!(set_owner(&mut f, a, 0x8901, 999_999), fail(3));
    assert_eq!(set_owner(&mut f, a, 0x8902, i32::MIN), fail(22));
    assert_eq!(f.ret(16, [a, 0x8901, 8, 0, 0, 0]), fail(14));
    assert_eq!(f.ret(16, [a, 0x8904, 8, 0, 0, 0]), fail(14));
    // A pipe has none of them.
    let (r, _) = pair(&mut f, 293, [IN, 0, 0, 0, 0, 0]);
    assert_eq!(set_owner(&mut f, r, 0x8901, pid as i32), fail(25));
    assert_eq!(owner_of(&mut f, r, 0x8903).0, fail(25));
}
#[test]
fn recvfrom_peeks_waits_for_all_and_gives_whole_message_lengths() {
    let mut f = Fixture::new();
    let fail = |e: i32| Errno(e).to_syscall_return();
    let (a, b) = pair(&mut f, 53, [1, 0x801, 0, DATA, 0, 0]);
    let (c, d) = pair(&mut f, 53, [1, 1, 0, DATA, 0, 0]);
    let (p, q) = pair(&mut f, 53, [1, 0x802, 0, DATA, 0, 0]);
    let bytes = |f: &Fixture, len: usize| {
        let mut buf = vec![0; len];
        f.mem.read(GuestAddr(IN), &mut buf).unwrap();
        buf
    };
    f.mem.write(GuestAddr(BYTES), b"abcdef").unwrap();
    // MSG_PEEK leaves a stream's data; a read then takes it.
    assert_eq!(f.ret(44, [a, BYTES, 4, 0, 0, 0]), 4);
    assert_eq!(f.ret(45, [b, IN, 2, 2, 0, 0]), 2);
    assert_eq!(bytes(&f, 2), b"ab");
    assert_eq!(f.ret(45, [b, IN, 8, 0, 0, 0]), 4);
    assert_eq!(bytes(&f, 4), b"abcd");
    // MSG_WAITALL does not wait on a nonblocking socket, and ends with the
    // stream on a blocking one.
    assert_eq!(f.ret(44, [a, BYTES, 2, 0x80, 0, 0]), 2);
    assert_eq!(f.ret(45, [b, IN, 8, 0x100, 0, 0]), 2);
    assert_eq!(f.ret(44, [c, BYTES, 2, 0, 0, 0]), 2);
    assert_eq!(f.ret(48, [c, 1, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(45, [d, IN, 8, 0x100, 0, 0]), 2);
    // MSG_TRUNC gives a message's whole length, peeked or taken.
    assert_eq!(f.ret(44, [p, BYTES, 6, 0x8080, 0, 0]), 6);
    assert_eq!(f.ret(45, [q, IN, 2, 0x22, 0, 0]), 6);
    assert_eq!(f.ret(45, [q, IN, 2, 0x20, 0, 0]), 6);
    assert_eq!(bytes(&f, 2), b"ab");
    assert_eq!(f.ret(45, [q, IN, 2, 0x40, 0, 0]), fail(11));
    // A datagram socket has no out-of-band data at all.
    assert_eq!(f.ret(45, [q, IN, 2, 1, 0, 0]), fail(95));
    assert_eq!(f.ret(44, [p, BYTES, 1, 1, 0, 0]), fail(95));
    // The address is read first; a datagram socket refuses MSG_OOB before
    // it checks the address, and a stream after.
    assert_eq!(f.ret(44, [p, BYTES, 1, 1, NAME, 129]), fail(22));
    assert_eq!(f.ret(44, [p, BYTES, 1, 1, 8, 16]), fail(14));
    assert_eq!(f.ret(44, [p, BYTES, 1, 1, NAME, 16]), fail(95));
    assert_eq!(f.ret(44, [a, BYTES, 1, 1, NAME, 16]), fail(106));
}
#[test]
fn sendto_and_recvfrom_take_addresses_and_flags_like_sendmsg() {
    let mut f = Fixture::new();
    let fail = |e: i32| Errno(e).to_syscall_return();
    let (a, b) = pair(&mut f, 53, [1, 0x801, 0, DATA, 0, 0]);
    let (p, q) = pair(&mut f, 53, [1, 0x805, 0, DATA, 0, 0]);
    let (d, e) = pair(&mut f, 53, [1, 0x802, 0, DATA, 0, 0]);
    f.mem.write(GuestAddr(BYTES), b"abcd").unwrap();
    f.mem
        .write(GuestAddr(NAME), &[1, 0, b'/', b't', b'm', b'p', 0])
        .unwrap();
    // A stream takes no address, and one of no bytes is none.
    assert_eq!(f.ret(44, [a, BYTES, 1, 0, NAME, 16]), fail(106));
    assert_eq!(f.ret(44, [a, BYTES, 1, 0, NAME, 0]), 1);
    assert_eq!(f.ret(44, [a, BYTES, 1, 0, NAME, 129]), fail(22));
    assert_eq!(f.ret(44, [a, BYTES, 1, 0, NAME, u64::MAX]), fail(22));
    assert_eq!(f.ret(44, [a, BYTES, 1, 0, 8, 16]), fail(14));
    // Out of band, a stream sends a byte, and nothing is no byte to send.
    assert_eq!(f.ret(44, [a, BYTES, 0, 1, 0, 0]), fail(95));
    assert_eq!(f.ret(44, [a, BYTES + 1, 1, 0x4040, 0, 0]), 1);
    // recvfrom writes the peer's address length, 0.
    let len = NAME + 0x80;
    f.mem.write(GuestAddr(len), &77u32.to_le_bytes()).unwrap();
    assert_eq!(f.ret(45, [b, IN, 16, 0, NAME, len]), 2);
    assert_eq!(read_u32(&f, len), 0);
    assert_eq!(f.ret(45, [b, IN, 16, 0x40, 0, 0]), fail(11));
    // A stream has no out-of-band data to read.
    assert_eq!(f.ret(45, [b, IN, 16, 1, 0, 0]), fail(22));
    // A negative length or none is an error after the data is taken.
    assert_eq!(f.ret(44, [a, BYTES, 2, 0, 0, 0]), 2);
    f.mem.write(GuestAddr(len), &(-1i32).to_le_bytes()).unwrap();
    assert_eq!(f.ret(45, [b, IN, 1, 0, NAME, len]), fail(22));
    assert_eq!(read_u32(&f, len), u32::MAX);
    assert_eq!(f.ret(45, [b, IN, 1, 0, NAME, 0]), fail(14));
    assert_eq!(f.ret(45, [b, IN, 16, 0x40, 0, 0]), fail(11));
    // A packet ignores the address, and an empty buffer takes the message.
    assert_eq!(f.ret(44, [p, BYTES, 2, 0, NAME, 16]), 2);
    assert_eq!(f.ret(44, [p, BYTES + 2, 2, 0, 0, 0]), 2);
    assert_eq!(f.ret(45, [q, IN, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(45, [q, IN, 1, 0, 0, 0]), 1);
    let mut byte = [0];
    f.mem.read(GuestAddr(IN), &mut byte).unwrap();
    assert_eq!(&byte, b"c");
    assert_eq!(f.ret(45, [q, IN, 16, 0x40, 0, 0]), fail(11));
    // A datagram's address names no socket.
    assert_eq!(f.ret(44, [d, BYTES, 1, 0, NAME, 2]), fail(22));
    assert_eq!(f.ret(44, [d, BYTES, 1, 0, NAME, 7]), fail(111));
    // Descriptors that come to recvfrom close.
    let (r, w) = pair(&mut f, 293, [DATA + 8, 0x800, 0, 0, 0, 0]);
    let clen = control(&f, CONTROL, 1, 1, &[w as u32]);
    message(&f, SEND, (0, 0), &[(BYTES, 1)], (CONTROL, clen));
    assert_eq!(f.ret(46, [d, SEND, 0, 0, 0, 0]), 1);
    assert_eq!(f.ret(3, [w, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(45, [e, IN, 16, 0, 0, 0]), 1);
    assert_eq!(f.ret(0, [r, IN, 1, 0, 0, 0]), 0);
    assert_eq!(f.ret(44, [r, BYTES, 1, 0, 0, 0]), fail(88));
    assert_eq!(f.ret(45, [r, IN, 1, 0, 0, 0]), fail(88));
    // A buffer past the user half is EFAULT before the descriptor and the
    // address are checked; an unmapped one only when it is copied.
    let high = 0x7fff_ffff_f000;
    assert_eq!(f.ret(44, [r, high, 1, 0, 0, 0]), fail(14));
    assert_eq!(f.ret(45, [999, high - 1, 2, 0, 0, 0]), fail(14));
    assert_eq!(f.ret(44, [a, high, 1, 0, NAME, 129]), fail(14));
    assert_eq!(f.ret(44, [a, high - 1, 1, 0, NAME, 129]), fail(22));
    assert_eq!(f.ret(44, [r, 0xffff_8000_0000_0000, 1, 0, 0, 0]), fail(14));
    // A stream's address and a datagram's form and size are checked before
    // the data is copied, and a datagram's peer is looked up after.
    assert_eq!(f.ret(44, [a, 8, 1, 0, NAME, 16]), fail(106));
    assert_eq!(f.ret(44, [d, 8, 1, 0, NAME, 2]), fail(22));
    assert_eq!(f.ret(44, [d, 8, 1 << 20, 0, NAME, 7]), fail(90));
    assert_eq!(f.ret(44, [d, 8, 1, 0, NAME, 7]), fail(14));
    message(&f, SEND, (NAME, 7), &[(8, 1)], (0, 0));
    assert_eq!(f.ret(46, [d, SEND, 0, 0, 0, 0]), fail(14));
    message(&f, SEND, (NAME, 16), &[(8, 1)], (0, 0));
    assert_eq!(f.ret(46, [a, SEND, 0, 0, 0, 0]), fail(106));
}
#[test]
fn fchmod_and_fchown_change_pipes_and_sockets() {
    let mut f = Fixture::new();
    let (r, w) = pair(&mut f, 293, [DATA + 8, 0, 0, 0, 0, 0]);
    let (a, b) = pair(&mut f, 53, [1, 1, 0, DATA, 0, 0]);
    let stat = |f: &mut Fixture, fd: u64| {
        assert_eq!(f.ret(5, [fd, DATA + 0x100, 0, 0, 0, 0]), 0);
        (
            read_u32(f, DATA + 0x100 + 24),
            read_u32(f, DATA + 0x100 + 28),
            read_u32(f, DATA + 0x100 + 32),
        )
    };
    assert_eq!(stat(&mut f, w), (0o010_600, 0, 0));
    // Both ends of a pipe are one inode.
    assert_eq!(f.ret(91, [r, 0o4640, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(93, [w, 1000, 100, 0, 0, 0]), 0);
    assert_eq!(stat(&mut f, r), (0o010_640, 1000, 100));
    assert_eq!(stat(&mut f, w), (0o010_640, 1000, 100));
    // Each end of a socket pair is its own.
    assert_eq!(f.ret(91, [a, 0o600, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(93, [a, u32::MAX as u64, 7, 0, 0, 0]), 0);
    assert_eq!(stat(&mut f, a), (0o140_600, 0, 7));
    assert_eq!(stat(&mut f, b), (0o140_777, 0, 0));
}
#[test]
fn landlock_restricts_tcp_ports_and_device_ioctls() {
    const BIND: u64 = 1;
    const CONNECT: u64 = 2;
    const IOCTL_DEV: u64 = 1 << 15;
    let mut f = network_fixture(&[]);
    let errno = |e: i32| Errno(e).to_syscall_return();
    // A ruleset of both sizes' fields: the network's, and a device right.
    f.mem.write(GuestAddr(DATA), &[0; 32]).unwrap();
    f.mem
        .write(GuestAddr(DATA + 8), &(1u64 << 40).to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(444, [DATA, 16, 0, 0, 0, 0]), errno(22));
    f.mem
        .write(GuestAddr(DATA), &IOCTL_DEV.to_le_bytes())
        .unwrap();
    f.mem
        .write(GuestAddr(DATA + 8), &(BIND | CONNECT).to_le_bytes())
        .unwrap();
    let ruleset = f.ret(444, [DATA, 16, 0, 0, 0, 0]);
    assert!(ruleset < 1024);
    let port = |f: &mut Fixture, allowed: u64, port: u64| {
        f.mem
            .write(GuestAddr(DATA + 0x40), &allowed.to_le_bytes())
            .unwrap();
        f.mem
            .write(GuestAddr(DATA + 0x48), &port.to_le_bytes())
            .unwrap();
        f.ret(445, [ruleset, 2, DATA + 0x40, 0, 0, 0])
    };
    assert_eq!(port(&mut f, 0, 80), errno(42));
    assert_eq!(port(&mut f, 4, 80), errno(22));
    assert_eq!(port(&mut f, BIND, 65536), errno(22));
    assert_eq!(f.ret(445, [ruleset, 2, 0, 0, 0, 0]), errno(14));
    assert_eq!(port(&mut f, CONNECT, 8080), 0);
    assert_eq!(port(&mut f, BIND, 9090), 0);
    f.mem
        .write(GuestAddr(DATA + 0x300), b"/dev/null\0")
        .unwrap();
    let before = f.ret(2, [DATA + 0x300, 0, 0, 0, 0, 0]);
    assert!(before < 1024);
    assert_eq!(f.ret(446, [ruleset, 0, 0, 0, 0, 0]), 0);
    // An IPv4 address at DATA + 0x100: family, port, 127.0.0.1.
    let address = |f: &mut Fixture, family: u16, port: u16| {
        let mut raw = [0u8; 16];
        raw[..2].copy_from_slice(&family.to_le_bytes());
        raw[2..4].copy_from_slice(&port.to_be_bytes());
        raw[4..8].copy_from_slice(&[127, 0, 0, 1]);
        f.mem.write(GuestAddr(DATA + 0x100), &raw).unwrap();
    };
    let tcp = f.ret(41, [2, 1, 0, 0, 0, 0]);
    address(&mut f, 2, 9091);
    assert_eq!(f.ret(49, [tcp, DATA + 0x100, 16, 0, 0, 0]), errno(13));
    assert_eq!(f.ret(49, [tcp, DATA + 0x100, 8, 0, 0, 0]), errno(22));
    assert_eq!(f.ret(49, [tcp, DATA + 0x100, 1, 0, 0, 0]), errno(22));
    address(&mut f, 0, 9090);
    assert_eq!(f.ret(49, [tcp, DATA + 0x100, 16, 0, 0, 0]), errno(97));
    address(&mut f, 1, 9091);
    assert_eq!(f.ret(49, [tcp, DATA + 0x100, 16, 0, 0, 0]), errno(97));
    address(&mut f, 2, 9090);
    assert_eq!(f.ret(49, [tcp, DATA + 0x100, 16, 0, 0, 0]), 0);
    let tcp = f.ret(41, [2, 1, 0, 0, 0, 0]);
    address(&mut f, 2, 8081);
    assert_eq!(f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]), errno(13));
    address(&mut f, 0, 8081);
    assert_ne!(f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]), errno(13));
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    address(&mut f, 2, 9091);
    assert_eq!(f.ret(49, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
    // IPv6: AF_UNSPEC never binds, and IPv4's family is EINVAL.
    let six = f.ret(41, [10, 1, 0, 0, 0, 0]);
    f.mem.write(GuestAddr(DATA + 0x100), &[0; 28]).unwrap();
    assert_eq!(f.ret(49, [six, DATA + 0x100, 28, 0, 0, 0]), errno(97));
    assert_eq!(f.ret(49, [six, DATA + 0x100, 16, 0, 0, 0]), errno(22));
    address(&mut f, 2, 9091);
    assert_eq!(f.ret(49, [six, DATA + 0x100, 16, 0, 0, 0]), errno(22));
    // A device: FIONREAD needs IOCTL_DEV, FIOCLEX never does, and a
    // descriptor opened before keeps every right.
    let null = f.ret(2, [DATA + 0x300, 0, 0, 0, 0, 0]);
    assert!(null < 1024);
    assert_eq!(f.ret(16, [null, 0x541b, DATA, 0, 0, 0]), errno(13));
    assert_eq!(f.ret(16, [null, 0x5451, 0, 0, 0, 0]), 0);
    assert_ne!(f.ret(16, [before, 0x541b, DATA, 0, 0, 0]), errno(13));
}
/// A `struct ifreq` for interface `name` at `at`, with `flags`.
fn interface_request(f: &Fixture, at: u64, name: &[u8], flags: u16) {
    let mut raw = [0; 40];
    raw[..name.len()].copy_from_slice(name);
    raw[16..18].copy_from_slice(&flags.to_le_bytes());
    f.mem.write(GuestAddr(at), &raw).unwrap();
}
/// What `SIOCGIFFLAGS` (or `SIOCGIFINDEX`) gives for `lo` on `fd`.
fn loopback_field(f: &mut Fixture, fd: u64, request: u64) -> u64 {
    interface_request(f, DATA + 0x400, b"lo", 0);
    let r = f.ret(16, [fd, request, DATA + 0x400, 0, 0, 0]);
    assert_eq!(r, 0, "{}", r as i64);
    let mut raw = [0; 4];
    f.mem.read(GuestAddr(DATA + 0x410), &mut raw).unwrap();
    if request == 0x8913 {
        u64::from(u16::from_le_bytes([raw[0], raw[1]]))
    } else {
        u64::from(u32::from_le_bytes(raw))
    }
}
#[test]
fn the_first_network_has_its_loopback_up() {
    let mut f = network_fixture(&[]);
    let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(loopback_field(&mut f, fd, 0x8913), 0x49);
    assert_eq!(loopback_field(&mut f, fd, 0x8933), 1);
    interface_request(&f, DATA + 0x400, b"eth0", 0);
    assert_eq!(
        f.ret(16, [fd, 0x8913, DATA + 0x400, 0, 0, 0]),
        Errno(19).to_syscall_return()
    );
}
#[test]
fn a_new_network_namespace_has_only_a_loopback_that_starts_down() {
    // Even a session without a network has one in a new namespace.
    let mut f = Fixture::new();
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    let tcp = f.ret(41, [2, 1, 0, 0, 0, 0]);
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert!((tcp as i64) >= 0 && (udp as i64) >= 0);
    assert_eq!(loopback_field(&mut f, tcp, 0x8913), 0x8);
    // Down: nowhere to go, though IPv4's loopback addresses bind, and
    // without `::1`.
    let unreachable = Errno(101).to_syscall_return();
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 5000);
    let bound = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(49, [bound, DATA + 0x100, 16, 0, 0, 0]), 0);
    let v6 = f.ret(41, [10, 2, 0, 0, 0, 0]);
    let mut raw = [0; 28];
    raw[0] = 10;
    raw[23] = 1;
    f.mem.write(GuestAddr(DATA + 0x500), &raw).unwrap();
    assert_eq!(
        f.ret(49, [v6, DATA + 0x500, 28, 0, 0, 0]),
        Errno(99).to_syscall_return()
    );
    assert_eq!(f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]), unreachable);
    assert_eq!(f.ret(44, [udp, DATA, 1, 0, DATA + 0x100, 16]), unreachable);
    inet_address(&f, DATA + 0x100, [8, 8, 8, 8], 53);
    assert_eq!(f.ret(44, [udp, DATA, 1, 0, DATA + 0x100, 16]), unreachable);
    // Up, the loopback works, and the rest is still unreachable.
    interface_request(&f, DATA + 0x400, b"lo", 1);
    assert_eq!(f.ret(16, [tcp, 0x8914, DATA + 0x400, 0, 0, 0]), 0);
    assert_eq!(loopback_field(&mut f, udp, 0x8913), 0x49);
    assert_eq!(f.ret(49, [v6, DATA + 0x500, 28, 0, 0, 0]), 0);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 5001);
    // The sends that failed bound it to a port first (`inet_send_prepare`).
    assert_eq!(
        f.ret(49, [udp, DATA + 0x100, 16, 0, 0, 0]),
        Errno::EINVAL.to_syscall_return()
    );
    let receiver = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(f.ret(49, [receiver, DATA + 0x100, 16, 0, 0, 0]), 0);
    let sender = f.ret(41, [2, 2, 0, 0, 0, 0]);
    f.mem.write(GuestAddr(DATA), b"hi").unwrap();
    assert_eq!(f.ret(44, [sender, DATA, 2, 0, DATA + 0x100, 16]), 2);
    assert_eq!(f.ret(45, [receiver, DATA + 0x200, 8, 0x40, 0, 0]), 2);
    // No DNS stub: a query to port 53 finds no socket, as any datagram.
    inet_address(&f, DATA + 0x100, [127, 0, 0, 53], 53);
    assert_eq!(f.ret(44, [sender, DATA, 2, 0, DATA + 0x100, 16]), 2);
    assert_eq!(
        f.ret(45, [sender, DATA + 0x200, 8, 0x40, 0, 0]),
        Errno::EAGAIN.to_syscall_return()
    );
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 1);
    assert_eq!(
        f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]),
        Errno(111).to_syscall_return()
    );
    let other = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [192, 0, 2, 1], 80);
    assert_eq!(f.ret(42, [other, DATA + 0x100, 16, 0, 0, 0]), unreachable);
    // Down again, it loses `::1`, and has it back when it comes up.
    interface_request(&f, DATA + 0x400, b"lo", 0);
    assert_eq!(f.ret(16, [tcp, 0x8914, DATA + 0x400, 0, 0, 0]), 0);
    let again = f.ret(41, [10, 2, 0, 0, 0, 0]);
    assert_eq!(
        f.ret(49, [again, DATA + 0x500, 28, 0, 0, 0]),
        Errno(99).to_syscall_return()
    );
    interface_request(&f, DATA + 0x400, b"lo", 1);
    assert_eq!(f.ret(16, [tcp, 0x8914, DATA + 0x400, 0, 0, 0]), 0);
    assert_eq!(f.ret(49, [again, DATA + 0x500, 28, 0, 0, 0]), 0);
    // Setting flags needs CAP_NET_ADMIN, before the name is looked at.
    f.thread.state.credentials = f
        .thread
        .state
        .credentials
        .setresuid(1000, 1000, 1000)
        .unwrap();
    interface_request(&f, DATA + 0x400, b"nope", 0);
    assert_eq!(
        f.ret(16, [udp, 0x8914, DATA + 0x400, 0, 0, 0]),
        Errno::EPERM.to_syscall_return()
    );
}
#[test]
fn a_network_namespace_has_abstract_names_of_its_own() {
    let mut f = Fixture::new();
    let name = |f: &Fixture| {
        f.mem
            .write(GuestAddr(DATA + 0x100), b"\x01\x00\x00name")
            .unwrap();
        7
    };
    let first = f.ret(41, [1, 1, 0, 0, 0, 0]);
    let len = name(&f);
    assert_eq!(f.ret(49, [first, DATA + 0x100, len, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [first, 1, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    // The name is free in the new one, and a socket there does not reach
    // the first one's.
    let caller = f.ret(41, [1, 1 | 0x800, 0, 0, 0, 0]);
    assert_eq!(
        f.ret(42, [caller, DATA + 0x100, len, 0, 0, 0]),
        Errno(111).to_syscall_return()
    );
    let nested = f.ret(41, [1, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(49, [nested, DATA + 0x100, len, 0, 0, 0]), 0);
    let again = f.ret(41, [1, 1, 0, 0, 0, 0]);
    assert_eq!(
        f.ret(49, [again, DATA + 0x100, len, 0, 0, 0]),
        Errno(98).to_syscall_return()
    );
}
/// A netlink request at `at`: a header of `kind`, `flags` and `seq`, then
/// `payload`. Its length.
fn netlink_request(f: &Fixture, at: u64, kind: u16, flags: u16, seq: u32, payload: &[u8]) -> u64 {
    let len = 16 + payload.len();
    let mut raw = (len as u32).to_le_bytes().to_vec();
    raw.extend_from_slice(&kind.to_le_bytes());
    raw.extend_from_slice(&flags.to_le_bytes());
    raw.extend_from_slice(&seq.to_le_bytes());
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw.extend_from_slice(payload);
    f.mem.write(GuestAddr(at), &raw).unwrap();
    len as u64
}
/// The messages of the datagrams `fd` has, until `NLMSG_DONE` or nothing
/// waits: each one's type, flags, sequence number, port and payload.
fn netlink_replies(f: &mut Fixture, fd: u64) -> Vec<(u16, u16, u32, u32, Vec<u8>)> {
    let mut out = Vec::new();
    loop {
        let n = f.ret(45, [fd, DATA + 0x1000, 0x1000, 0x40, 0, 0]);
        if n as i64 <= 0 {
            return out;
        }
        let mut raw = vec![0; n as usize];
        f.mem.read(GuestAddr(DATA + 0x1000), &mut raw).unwrap();
        let mut rest = &raw[..];
        while rest.len() >= 16 {
            let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
            let kind = u16::from_le_bytes([rest[4], rest[5]]);
            out.push((
                kind,
                u16::from_le_bytes([rest[6], rest[7]]),
                u32::from_le_bytes(rest[8..12].try_into().unwrap()),
                u32::from_le_bytes(rest[12..16].try_into().unwrap()),
                rest[16..len].to_vec(),
            ));
            if kind == 3 {
                return out;
            }
            rest = &rest[(len + 3) & !3..];
        }
    }
}
#[test]
fn sock_diag_lists_the_namespaces_unix_sockets() {
    let mut f = Fixture::new();
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    let fd = f.ret(41, [16, 3, 4, 0, 0, 0]);
    assert!(fd < 1024);
    // A stream pair, then a datagram socket connected to an abstract one.
    assert_eq!(f.ret(53, [1, 1, 0, DATA + 0x800, 0, 0]), 0);
    let pair = [read_u32(&f, DATA + 0x800), read_u32(&f, DATA + 0x804)];
    let target = f.ret(41, [1, 2, 0, 0, 0, 0]);
    let sender = f.ret(41, [1, 2, 0, 0, 0, 0]);
    let mut name = 1u16.to_le_bytes().to_vec();
    name.extend_from_slice(b"\0diag");
    f.mem.write(GuestAddr(DATA + 0x900), &name).unwrap();
    assert_eq!(f.ret(49, [target, DATA + 0x900, 7, 0, 0, 0]), 0);
    assert_eq!(f.ret(42, [sender, DATA + 0x900, 7, 0, 0, 0]), 0);
    // A dump of every state, with the peers and names.
    let mut request = [0u8; 24];
    request[0] = 1;
    request[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    request[12..16].copy_from_slice(&0x5u32.to_le_bytes());
    let len = netlink_request(&f, DATA, 20, 0x301, 7, &request);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(replies.len(), 5);
    assert_eq!(replies[4].0, 3);
    // Each is a unix_diag_msg: the pair established, the datagram sockets
    // both established, as `unix_dgram_connect` sets them.
    let states: Vec<_> = replies[..4]
        .iter()
        .map(|r| (r.0, r.4[0], r.4[1], r.4[2]))
        .collect();
    assert_eq!(
        states,
        vec![(20, 1, 1, 1), (20, 1, 1, 1), (20, 1, 2, 1), (20, 1, 2, 1)]
    );
    let _ = (pair, sender);
    // Only listeners: none, so NLMSG_DONE alone.
    request[4..8].copy_from_slice(&(1u32 << 10).to_le_bytes());
    let len = netlink_request(&f, DATA, 20, 0x301, 8, &request);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!((replies.len(), replies[0].0), (1, 3));
    // Another family has no handler; an inode of none is ENOENT.
    let mut other = request;
    other[0] = 3;
    let len = netlink_request(&f, DATA, 20, 0x301, 9, &other);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    assert_eq!(
        &netlink_replies(&mut f, fd)[0].4[..4],
        &(-2i32).to_le_bytes()
    );
    request[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    let len = netlink_request(&f, DATA, 20, 0x1, 10, &request);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    assert_eq!(
        &netlink_replies(&mut f, fd)[0].4[..4],
        &(-2i32).to_le_bytes()
    );
}
/// An `inet_diag_req_v2` of `family` and `protocol` for `states`, with
/// `ext` and the source port and address `ip` (IPv4) and destination's.
fn inet_diag_request(
    (family, protocol, ext, states): (u8, u8, u8, u32),
    (source, source_port): ([u8; 4], u16),
    (destination, destination_port): ([u8; 4], u16),
) -> Vec<u8> {
    let mut request = vec![family, protocol, ext, 0];
    request.extend_from_slice(&states.to_le_bytes());
    request.extend_from_slice(&source_port.to_be_bytes());
    request.extend_from_slice(&destination_port.to_be_bytes());
    let mut source16 = [0u8; 16];
    source16[..4].copy_from_slice(&source);
    let mut destination16 = [0u8; 16];
    destination16[..4].copy_from_slice(&destination);
    request.extend_from_slice(&source16);
    request.extend_from_slice(&destination16);
    request.extend_from_slice(&0u32.to_le_bytes());
    request.extend_from_slice(&u64::MAX.to_le_bytes());
    request
}
/// Each `inet_diag_msg` of `replies` as its state, timer, source port,
/// destination port, queues and whether it has an inode.
fn inet_diag_rows(
    replies: &[(u16, u16, u32, u32, Vec<u8>)],
) -> Vec<(u8, u8, u16, u16, u32, u32, bool)> {
    replies
        .iter()
        .filter(|r| r.0 == 20)
        .map(|r| {
            let b = &r.4;
            let word = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
            (
                b[1],
                b[2],
                u16::from_be_bytes([b[4], b[5]]),
                u16::from_be_bytes([b[6], b[7]]),
                word(56),
                word(60),
                word(68) != 0,
            )
        })
        .collect()
}
#[test]
fn sock_diag_lists_the_namespaces_tcp_and_udp_sockets() {
    let mut f = network_fixture(&[]);
    let fd = f.ret(41, [16, 3, 4, 0, 0, 0]);
    assert!(fd < 1024);
    let (listener, port) = loopback_listener(&mut f, 8);
    let client = loopback_client(&mut f, port);
    let name = name_of(&mut f, 51, client);
    let client_port = u16::from_be_bytes([name[2], name[3]]);
    let all = u32::MAX;
    // The listener first, with one connection waiting of its backlog of 8;
    // then the client and the connection not yet accepted, which has no
    // socket file.
    let request = inet_diag_request((2, 6, 0, all), ([0; 4], 0), ([0; 4], 0));
    let len = netlink_request(&f, DATA, 20, 0x301, 7, &request);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(replies.last().unwrap().0, 3);
    assert_eq!(
        inet_diag_rows(&replies),
        vec![
            (10, 0, port, 0, 1, 8, true),
            (1, 0, client_port, port, 0, 0, true),
            (1, 0, port, client_port, 0, 0, false),
        ]
    );
    // Its attributes: the shutdown, the cgroup and the options.
    let kinds: Vec<u16> = crate::netlink::attribute_kinds(&replies[0].4[72..]);
    assert_eq!(kinds, vec![8, 15, 21, 22]);
    let server = f.ret(288, [listener, 0, 0, 0, 0, 0]);
    assert!((server as i64) >= 0);
    // One socket by its addresses: the client's connection, then the
    // listener for an address only it takes.
    let one = inet_diag_request(
        (2, 6, 0, 0),
        ([127, 0, 0, 1], client_port),
        ([127, 0, 0, 1], port),
    );
    let len = netlink_request(&f, DATA, 20, 0x1, 8, &one);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(replies[0].1, 0);
    assert_eq!(
        inet_diag_rows(&replies),
        vec![(1, 0, client_port, port, 0, 0, true)]
    );
    let one = inet_diag_request((2, 6, 0, 0), ([127, 0, 0, 1], port), ([127, 0, 0, 1], 1));
    let len = netlink_request(&f, DATA, 20, 0x1, 9, &one);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    assert_eq!(inet_diag_rows(&netlink_replies(&mut f, fd))[0].0, 10);
    // A filter of the listener's port takes it and the accepted side.
    let mut filtered = request.clone();
    let mut code = vec![11, 8, 12, 0, 0, 0];
    code.extend_from_slice(&port.to_le_bytes());
    filtered.extend_from_slice(&(4 + code.len() as u16).to_le_bytes());
    filtered.extend_from_slice(&1u16.to_le_bytes());
    filtered.extend_from_slice(&code);
    let len = netlink_request(&f, DATA, 20, 0x301, 10, &filtered);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let rows = inet_diag_rows(&netlink_replies(&mut f, fd));
    assert_eq!(
        rows.iter().map(|r| (r.0, r.2)).collect::<Vec<_>>(),
        vec![(10, port), (1, port)]
    );
    // The client closes first: it holds its port with no socket, in
    // FIN_WAIT2 until the accepted side, which has the end (CLOSE_WAIT),
    // closes too, then in TIME_WAIT. The accepted side holds back its
    // acknowledgement of the end.
    assert_eq!(f.ret(3, [client, 0, 0, 0, 0, 0]), 0);
    let len = netlink_request(&f, DATA, 20, 0x301, 11, &request);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    let rows = inet_diag_rows(&replies);
    assert_eq!(
        rows.iter().map(|r| (r.0, r.1, r.6)).collect::<Vec<_>>(),
        vec![(10, 0, true), (8, 5, true), (5, 3, false)]
    );
    // The peer's FIN waits to be read, as Linux's `copied_seq` counts it.
    assert_eq!(rows[1].4, 1);
    assert_eq!(f.ret(0, [server, DATA + 0x2000, 16, 0, 0, 0]), 0);
    let len = netlink_request(&f, DATA, 20, 0x301, 17, &request);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    assert_eq!(inet_diag_rows(&netlink_replies(&mut f, fd))[1].4, 0);
    assert_eq!(replies[2].4.len(), 72 + 8);
    assert_eq!(f.ret(3, [server, 0, 0, 0, 0, 0]), 0);
    let len = netlink_request(&f, DATA, 20, 0x301, 16, &request);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let rows = inet_diag_rows(&netlink_replies(&mut f, fd));
    assert_eq!(
        rows.iter().map(|r| (r.0, r.1, r.2)).collect::<Vec<_>>(),
        vec![(10, 0, port), (6, 3, client_port)]
    );
    // UDP: a bound socket, unconnected (TCP_CLOSE).
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
    let request = inet_diag_request((2, 17, 0, all), ([0; 4], 0), ([0; 4], 0));
    let len = netlink_request(&f, DATA, 20, 0x301, 12, &request);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let rows = inet_diag_rows(&netlink_replies(&mut f, fd));
    assert_eq!((rows.len(), rows[0].0), (1, 7));
    // A protocol with no handler: the dump's NLMSG_DONE says ENOENT, as
    // does the answer for one socket.
    let request = inet_diag_request((2, 99, 0, all), ([0; 4], 0), ([0; 4], 0));
    let len = netlink_request(&f, DATA, 20, 0x301, 13, &request);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(
        (replies[0].0, &replies[0].4[..4]),
        (3, &(-2i32).to_le_bytes()[..])
    );
    let len = netlink_request(&f, DATA, 20, 0x1, 14, &request);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(
        (replies[0].0, &replies[0].4[..4]),
        (2, &(-2i32).to_le_bytes()[..])
    );
    // Too short is EINVAL.
    let len = netlink_request(&f, DATA, 20, 0x301, 15, &request[..40]);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    assert_eq!(
        &netlink_replies(&mut f, fd)[0].4[..4],
        &(-22i32).to_le_bytes()
    );
}
/// A TCP connection's timer: its sender's while what it sent waits for its
/// acknowledgement, and, of the side that holds that back, `SO_KEEPALIVE`'s
/// before the acknowledgement's own, which Linux master alone tells of
/// (c698f5cc940d) and `/proc/net/tcp` does not.
#[test]
fn sock_diag_shows_the_timers_of_a_connection() {
    let mut f = network_fixture(&[]);
    let fd = f.ret(41, [16, 3, 4, 0, 0, 0]);
    let (listener, port) = loopback_listener(&mut f, 8);
    let client = loopback_client(&mut f, port);
    let server = f.ret(288, [listener, 0, 0, 0, 0, 0]);
    let request = inet_diag_request((2, 6, 0, 1 << 1), ([0; 4], 0), ([0; 4], 0));
    // The client's timer and the server's, each with its milliseconds.
    let timers = |f: &mut Fixture| {
        let len = netlink_request(f, DATA, 20, 0x301, 7, &request);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        let replies = netlink_replies(f, fd);
        let of = |from_server: bool| {
            let body = &replies
                .iter()
                .filter(|r| r.0 == 20)
                .find(|r| (r.4[4..6] == port.to_be_bytes()) == from_server)
                .unwrap()
                .4;
            let ms = u32::from_le_bytes(body[52..56].try_into().unwrap());
            (body[2], ms)
        };
        (of(false), of(true))
    };
    assert_eq!(timers(&mut f), ((0, 0), (0, 0)));
    // With `TCP_QUICKACK` off, the acknowledgement of a byte waits.
    f.mem.write(GuestAddr(DATA), &0u32.to_le_bytes()).unwrap();
    assert_eq!(f.ret(54, [server, 6, 12, DATA, 4, 0]), 0);
    assert_eq!(f.ret(1, [client, DATA, 1, 0, 0, 0]), 1);
    let (sender, receiver) = timers(&mut f);
    assert_eq!(sender.0, 1);
    assert!((1..=1000).contains(&sender.1), "{sender:?}");
    assert_eq!(receiver.0, 5);
    assert!((1..=40).contains(&receiver.1), "{receiver:?}");
    let shown = |f: &mut Fixture| {
        let text = read_file(f, b"/proc/net/tcp\0");
        let timer = |line: &str| line.split_whitespace().nth(5).unwrap()[..2].to_owned();
        let own = format!("0100007F:{port:04X}");
        let of = |from_server: bool| {
            text.lines()
                .filter(|line| line.split_whitespace().nth(3) == Some("01"))
                .find(|line| (line.split_whitespace().nth(1) == Some(&own)) == from_server)
                .map(timer)
        };
        (of(false).unwrap(), of(true).unwrap())
    };
    assert_eq!(shown(&mut f), ("01".to_owned(), "00".to_owned()));
    f.mem.write(GuestAddr(DATA), &1u32.to_le_bytes()).unwrap();
    assert_eq!(f.ret(54, [server, 1, 9, DATA, 4, 0]), 0);
    assert_eq!(timers(&mut f).1.0, 2);
    assert_eq!(shown(&mut f), ("01".to_owned(), "02".to_owned()));
}
#[test]
fn generic_netlink_has_its_controller_alone() {
    let mut f = Fixture::new();
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    let route = f.ret(41, [16, 3, 0, 0, 0, 0]);
    let fd = f.ret(41, [16, 3, 16, 0, 0, 0]);
    // SO_PROTOCOL, and its own table of ports: both take the process's ID.
    f.mem
        .write(GuestAddr(DATA + 0x200), &4u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(55, [fd, 1, 38, DATA + 0x100, DATA + 0x200, 0]), 0);
    assert_eq!(read_u32(&f, DATA + 0x100), 16);
    let mut any = [0u8; 12];
    any[..2].copy_from_slice(&16u16.to_le_bytes());
    f.mem.write(GuestAddr(DATA + 0x100), &any).unwrap();
    assert_eq!(f.ret(49, [route, DATA + 0x100, 12, 0, 0, 0]), 0);
    assert_eq!(f.ret(49, [fd, DATA + 0x100, 12, 0, 0, 0]), 0);
    f.mem
        .write(GuestAddr(DATA + 0x200), &12u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(51, [fd, DATA + 0x100, DATA + 0x200, 0, 0, 0]), 0);
    assert_eq!(read_u32(&f, DATA + 0x104), 1);
    // CTRL_CMD_GETFAMILY by name answers with nlctrl, with NLM_F_ACK then
    // acknowledged.
    let mut get = vec![3, 1, 0, 0, 11, 0, 2, 0];
    get.extend_from_slice(b"nlctrl\0\0");
    let len = netlink_request(&f, DATA, 16, 0x5, 7, &get);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(replies.len(), 2);
    assert_eq!((replies[0].0, replies[0].1, replies[0].2), (16, 0, 7));
    assert_eq!(&replies[0].4[..4], &[1, 2, 0, 0]);
    assert_eq!(replies[0].4.len(), 4 + 12 + 8 + 24 + 44 + 28);
    assert_eq!(
        (replies[1].0, &replies[1].4[..4]),
        (2, &0i32.to_le_bytes()[..])
    );
    // Another name, another family, and no family at all.
    get[8..15].copy_from_slice(b"nlctrX\0");
    let len = netlink_request(&f, DATA, 16, 0x1, 8, &get);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    assert_eq!(
        &netlink_replies(&mut f, fd)[0].4[..4],
        &(-2i32).to_le_bytes()
    );
    let len = netlink_request(&f, DATA, 17, 0x1, 9, &get);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    assert_eq!(
        &netlink_replies(&mut f, fd)[0].4[..4],
        &(-2i32).to_le_bytes()
    );
    let len = netlink_request(&f, DATA, 16, 0x1, 10, &get[..4]);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    assert_eq!(
        &netlink_replies(&mut f, fd)[0].4[..4],
        &(-22i32).to_le_bytes()
    );
    // The dump: nlctrl, then NLMSG_DONE in the same datagram.
    let len = netlink_request(&f, DATA, 16, 0x301, 11, &[3, 1, 0, 0]);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let n = f.ret(45, [fd, DATA + 0x1000, 0x1000, 0x40, 0, 0]);
    assert_eq!(n, 136 + 20);
    // The policy dump: two commands' and five attributes' messages, then
    // NLMSG_DONE apart.
    get[8..15].copy_from_slice(b"nlctrl\0");
    get[0] = 10;
    let len = netlink_request(&f, DATA, 16, 0x301, 12, &get);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(replies.len(), 8);
    assert!(
        replies[..7]
            .iter()
            .all(|r| (r.0, r.1, r.4[0]) == (16, 2, 10))
    );
    assert_eq!(replies[7].0, 3);
    // A command it has not is EOPNOTSUPP.
    let len = netlink_request(&f, DATA, 16, 0x1, 13, &[1, 1, 0, 0]);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    assert_eq!(
        &netlink_replies(&mut f, fd)[0].4[..4],
        &(-95i32).to_le_bytes()
    );
}
#[test]
fn netlink_dumps_and_sets_a_new_namespaces_loopback() {
    let mut f = Fixture::new();
    let errno = |e: i32| Errno(e).to_syscall_return();
    // No network, no netlink; a new namespace has one.
    assert_eq!(f.ret(41, [16, 3, 0, 0, 0, 0]), errno(97));
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(41, [16, 1, 0, 0, 0, 0]), errno(94));
    assert_eq!(f.ret(41, [16, 3, 9, 0, 0, 0]), errno(93));
    let fd = f.ret(41, [16, 3 | 0x80000, 0, 0, 0, 0]);
    assert!(fd < 1024);
    // Unbound, its name has port 0; a send binds it to the process's ID.
    f.mem
        .write(GuestAddr(DATA + 0x200), &12u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(51, [fd, DATA + 0x100, DATA + 0x200, 0, 0, 0]), 0);
    assert_eq!(read_u32(&f, DATA + 0x104), 0);
    let len = netlink_request(&f, DATA, 18, 0x301, 7, &[0]);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    assert_eq!(f.ret(51, [fd, DATA + 0x100, DATA + 0x200, 0, 0, 0]), 0);
    let port = read_u32(&f, DATA + 0x104);
    assert_eq!(port, 1);
    // The link dump: `lo`, down, then NLMSG_DONE in a datagram of its own.
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(replies.len(), 2);
    let (kind, flags, seq, to, payload) = &replies[0];
    assert_eq!((*kind, *flags, *seq, *to), (16, 2, 7, port));
    assert_eq!(&payload[2..8], &[4, 3, 1, 0, 0, 0]);
    assert_eq!(&payload[8..12], &8u32.to_le_bytes());
    assert_eq!(&replies[1].0, &3);
    assert_eq!(&replies[1].4, &0i32.to_le_bytes());
    // Down, there is no address; a dump of queueing disciplines is
    // EOPNOTSUPP.
    let len = netlink_request(&f, DATA, 22, 0x301, 8, &[0]);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].0, 3);
    let len = netlink_request(&f, DATA, 38, 0x301, 9, &[0]);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(replies[0].0, 2);
    assert_eq!(&replies[0].4[..4], &(-95i32).to_le_bytes());
    // RTM_NEWLINK with IFF_UP brings it up, acknowledged with NLM_F_ACK.
    let mut info = [0u8; 16];
    info[4..8].copy_from_slice(&1i32.to_le_bytes());
    info[8..12].copy_from_slice(&1u32.to_le_bytes());
    info[12..16].copy_from_slice(&1u32.to_le_bytes());
    let len = netlink_request(&f, DATA, 16, 0x5, 10, &info);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(replies.len(), 1);
    assert_eq!((replies[0].0, replies[0].1, replies[0].2), (2, 0x100, 10));
    assert_eq!(&replies[0].4[..4], &0i32.to_le_bytes());
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(loopback_field(&mut f, udp, 0x8913), 0x49);
    // Up, both addresses, IPv4's first; AF_INET6 alone gives `::1`.
    let len = netlink_request(&f, DATA, 22, 0x301, 11, &[0]);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(replies.len(), 3);
    assert_eq!(&replies[0].4[..8], &[2, 8, 0x80, 254, 1, 0, 0, 0]);
    assert_eq!(&replies[1].4[..8], &[10, 128, 0x80, 254, 1, 0, 0, 0]);
    let len = netlink_request(&f, DATA, 22, 0x301, 12, &[10]);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    assert_eq!(netlink_replies(&mut f, fd).len(), 2);
    // That dump's NLMSG_DONE comes after `::1`, in its datagram, as
    // `inet6_dump_ifaddr` is not split, and so does AF_INET6's link dump's
    // (`inet6_dump_ifinfo`); AF_INET's and the whole link dump's come in one
    // of their own.
    let receive = |f: &mut Fixture| f.ret(45, [fd, DATA + 0x1000, 0x1000, 0x40, 0, 0]);
    for (kind, seq, family, joined) in [
        (22, 15, 10, true),
        (22, 16, 2, false),
        (18, 17, 10, true),
        (18, 18, 0, false),
    ] {
        let len = netlink_request(&f, DATA, kind, 0x301, seq, &[family]);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        let first = receive(&mut f);
        let message = u64::from(read_u32(&f, DATA + 0x1000));
        // The ifinfomsg's family is the one asked for, or AF_UNSPEC.
        if kind == 18 {
            assert_eq!(read_u32(&f, DATA + 0x1010) & 0xff, u32::from(family));
        }
        if joined {
            assert_eq!(first, message + 20);
        } else {
            assert_eq!((first, receive(&mut f)), (message, 20));
        }
        assert_eq!(receive(&mut f), Errno::EAGAIN.to_syscall_return());
    }
    // RTM_GETLINK by name answers once, unless the name is another's.
    let mut by_name = [0u8; 24];
    by_name[16..20].copy_from_slice(&[7, 0, 3, 0]);
    by_name[20..23].copy_from_slice(b"lo\0");
    let len = netlink_request(&f, DATA, 18, 0x1, 13, &by_name[..23]);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(replies.len(), 1);
    assert_eq!((replies[0].0, replies[0].1), (16, 0));
    by_name[20..23].copy_from_slice(b"no\0");
    let len = netlink_request(&f, DATA, 18, 0x1, 14, &by_name[..23]);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(&replies[0].4[..4], &(-19i32).to_le_bytes());
    // Nothing waits: EAGAIN without waiting.
    assert_eq!(
        f.ret(45, [fd, DATA + 0x1000, 16, 0x40, 0, 0]),
        Errno::EAGAIN.to_syscall_return()
    );
    // A second socket binds elsewhere, and a datagram to it reaches it.
    let other = f.ret(41, [16, 2, 0, 0, 0, 0]);
    let mut name = [0u8; 12];
    name[0] = 16;
    f.mem.write(GuestAddr(DATA + 0x100), &name).unwrap();
    assert_eq!(f.ret(49, [other, DATA + 0x100, 12, 0, 0, 0]), 0);
    assert_eq!(f.ret(51, [other, DATA + 0x100, DATA + 0x200, 0, 0, 0]), 0);
    let other_port = read_u32(&f, DATA + 0x104);
    assert!((other_port as i32) < -4096);
    assert_eq!(f.ret(49, [other, DATA + 0x100, 11, 0, 0, 0]), errno(22));
    name[4..8].copy_from_slice(&port.to_le_bytes());
    f.mem.write(GuestAddr(DATA + 0x100), &name).unwrap();
    assert_eq!(f.ret(49, [other, DATA + 0x100, 12, 0, 0, 0]), errno(22));
    name[4..8].copy_from_slice(&other_port.to_le_bytes());
    f.mem.write(GuestAddr(DATA + 0x100), &name).unwrap();
    f.mem.write(GuestAddr(DATA), b"hi").unwrap();
    assert_eq!(f.ret(44, [fd, DATA, 2, 0, DATA + 0x100, 12]), 2);
    assert_eq!(
        f.ret(
            45,
            [other, DATA + 0x1000, 16, 0x40, DATA + 0x100, DATA + 0x200]
        ),
        2
    );
    assert_eq!(read_u32(&f, DATA + 0x104), port);
    // Without CAP_NET_ADMIN, anything but a GET is EPERM.
    f.thread.state.credentials = f
        .thread
        .state
        .credentials
        .setresuid(1000, 1000, 1000)
        .unwrap();
    let len = netlink_request(&f, DATA, 16, 0x1, 15, &info);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    let replies = netlink_replies(&mut f, fd);
    assert_eq!(&replies[0].4[..4], &(-1i32).to_le_bytes());
    assert_eq!(loopback_field(&mut f, udp, 0x8913), 0x49);
}
#[test]
fn netlink_dumps_the_routes_of_a_new_namespaces_loopback() {
    let mut f = Fixture::new();
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    let fd = f.ret(41, [16, 3, 0, 0, 0, 0]);
    let dump = |f: &mut Fixture, family: u8, seq: u32| {
        let len = netlink_request(f, DATA, 26, 0x301, seq, &[family]);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        netlink_replies(f, fd)
            .into_iter()
            .map(|(kind, _, _, _, payload)| {
                (kind, payload.get(1).copied(), payload.get(7).copied())
            })
            .collect::<Vec<_>>()
    };
    // Down, there is none.
    let done = (3, Some(0), None);
    assert_eq!(dump(&mut f, 0, 1), [done]);
    interface_request(&f, DATA + 0x400, b"lo", 1);
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(f.ret(16, [udp, 0x8914, DATA + 0x400, 0, 0, 0]), 0);
    // Up: IPv4's three, IPv6's one, then NLMSG_DONE.
    let local = (24, Some(8), Some(2));
    let host = (24, Some(32), Some(2));
    let broadcast = (24, Some(32), Some(3));
    let six = (24, Some(128), Some(2));
    assert_eq!(dump(&mut f, 0, 2), [local, host, broadcast, six, done]);
    assert_eq!(dump(&mut f, 2, 3), [local, host, broadcast, done]);
    assert_eq!(dump(&mut f, 10, 4), [six, done]);
    assert_eq!(dump(&mut f, 17, 5), [local, host, broadcast, six, done]);
    assert_eq!(dump(&mut f, 128, 6), [done]);
    // Route lookups: an `rtmsg` of `family` and `flags`, with a
    // destination; their reply's type, `rtm_type`, `rtm_flags`, and the
    // error of an NLMSG_ERROR.
    let lookup = |f: &mut Fixture, family: u8, flags: u32, dst: &[u8], seq: u32| {
        let mut payload = vec![family, 0, 0, 0, 0, 0, 0, 0];
        payload.extend_from_slice(&flags.to_le_bytes());
        if !dst.is_empty() {
            payload.extend_from_slice(&((4 + dst.len()) as u16).to_le_bytes());
            payload.extend_from_slice(&1u16.to_le_bytes());
            payload.extend_from_slice(dst);
        }
        let len = netlink_request(f, DATA, 26, 0x1, seq, &payload);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        let replies = netlink_replies(f, fd);
        assert_eq!(replies.len(), 1);
        let (kind, flags, _, _, payload) = &replies[0];
        assert_eq!(*flags, 0);
        if *kind == 2 {
            (
                2,
                0,
                0,
                i32::from_le_bytes(payload[..4].try_into().unwrap()),
            )
        } else {
            let route_flags = u32::from_le_bytes(payload[8..12].try_into().unwrap());
            (*kind, payload[7], route_flags, i32::from(payload[1]))
        }
    };
    let mut one = [0u8; 16];
    one[15] = 1;
    assert_eq!(
        lookup(&mut f, 2, 0, &[127, 1, 2, 3], 7),
        (24, 2, 0x8000_0200, 32)
    );
    assert_eq!(
        lookup(&mut f, 2, 0, &[127, 255, 255, 255], 8),
        (24, 3, 0x9000_0200, 32)
    );
    assert_eq!(lookup(&mut f, 2, 0, &[], 9), (24, 2, 0x8000_0200, 32));
    assert_eq!(lookup(&mut f, 2, 0, &[8, 8, 8, 8], 10), (2, 0, 0, -101));
    assert_eq!(
        lookup(&mut f, 2, 0x2000, &[127, 1, 2, 3], 11),
        (24, 2, 0, 8)
    );
    assert_eq!(lookup(&mut f, 10, 0, &one, 12), (24, 2, 0, 128));
    assert_eq!(lookup(&mut f, 10, 0, &[0; 16], 13), (2, 0, 0, -101));
    assert_eq!(lookup(&mut f, 0, 0, &[], 14), (2, 0, 0, -95));
    // No table entry is 0.0.0.0's; a destination too short for its family
    // is refused, and a longer one counts as its first bytes.
    assert_eq!(lookup(&mut f, 2, 0x2000, &[0; 4], 19), (2, 0, 0, -113));
    assert_eq!(lookup(&mut f, 2, 0, &[127, 0], 20), (2, 0, 0, -34));
    assert_eq!(
        lookup(&mut f, 2, 0, &[127, 0, 0, 1, 9, 9], 21),
        (24, 2, 0x8000_0200, 32)
    );
    assert_eq!(lookup(&mut f, 10, 0, &one[12..], 22), (2, 0, 0, -22));
    // A user ID it names is the one the answer gives, -1 none; one too
    // short is refused.
    let uid_lookup = |f: &mut Fixture, uid: &[u8], seq: u32| {
        let mut payload = vec![2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 1, 0, 127, 0, 0, 1];
        payload.extend_from_slice(&((4 + uid.len()) as u16).to_le_bytes());
        payload.extend_from_slice(&25u16.to_le_bytes());
        payload.extend_from_slice(uid);
        payload.resize(payload.len().next_multiple_of(4), 0);
        let len = netlink_request(f, DATA, 26, 0x1, seq, &payload);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        let (kind, _, _, _, reply) = netlink_replies(f, fd).remove(0);
        if kind == 2 {
            return Err(i32::from_le_bytes(reply[..4].try_into().unwrap()));
        }
        let mut at = &reply[12..];
        let mut found = None;
        while at.len() >= 4 {
            let len = usize::from(u16::from_le_bytes([at[0], at[1]]));
            if u16::from_le_bytes([at[2], at[3]]) == 25 {
                found = Some(u32::from_le_bytes(at[4..8].try_into().unwrap()));
            }
            at = &at[len.next_multiple_of(4).min(at.len())..];
        }
        Ok(found)
    };
    assert_eq!(
        uid_lookup(&mut f, &1000u32.to_le_bytes(), 23),
        Ok(Some(1000))
    );
    assert_eq!(
        uid_lookup(&mut f, &[0xe8, 3, 0, 0, 7, 7], 24),
        Ok(Some(1000))
    );
    assert_eq!(uid_lookup(&mut f, &[0xff; 4], 25), Ok(None));
    assert_eq!(uid_lookup(&mut f, &[0xe8, 3], 26), Err(-34));
    // An IPv6 lookup checks its length too.
    let mut payload = vec![10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 1, 0];
    payload.extend_from_slice(&one);
    payload.extend_from_slice(&[6, 0, 25, 0, 0xe8, 3, 0, 0]);
    let len = netlink_request(&f, DATA, 26, 0x1, 27, &payload);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    assert_eq!(
        &netlink_replies(&mut f, fd)[0].4[..4],
        &(-34i32).to_le_bytes()
    );
    // Short of an rtmsg, a lookup is EINVAL.
    let len = netlink_request(&f, DATA, 26, 0x1, 15, &[2]);
    assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
    assert_eq!(
        &netlink_replies(&mut f, fd)[0].4[..4],
        &(-22i32).to_le_bytes()
    );
    // Down again, the local IPv4 routes stay: the broadcast address is
    // local too, and `::1` is unreachable.
    interface_request(&f, DATA + 0x400, b"lo", 0);
    assert_eq!(f.ret(16, [udp, 0x8914, DATA + 0x400, 0, 0, 0]), 0);
    assert_eq!(dump(&mut f, 0, 16), [local, host, done]);
    assert_eq!(
        lookup(&mut f, 2, 0, &[127, 255, 255, 255], 17),
        (24, 2, 0x8000_0200, 32)
    );
    assert_eq!(lookup(&mut f, 10, 0, &one, 18), (2, 0, 0, -101));
}
/// `SIOCSIFADDR` and the requests beside it, as the guests
/// `interface-addresses` and `interface-addresses6` measure them.
#[test]
fn interface_requests_set_addresses() {
    const AT: u64 = DATA + 0x400;
    let mut f = network_fixture(&[]);
    let error = |n: i32| Errno(n).to_syscall_return();
    let socket = f.ret(41, [2, 2, 0, 0, 0, 0]);
    let request = |f: &mut Fixture, name: &[u8], command: u64, ip: [u8; 4]| {
        let mut raw = [0; 40];
        raw[..name.len()].copy_from_slice(name);
        raw[16] = 2;
        raw[20..24].copy_from_slice(&ip);
        f.mem.write(GuestAddr(AT), &raw).unwrap();
        let done = f.ret(16, [socket, command, AT, 0, 0, 0]);
        f.mem.read(GuestAddr(AT + 20), &mut raw[20..24]).unwrap();
        (done, [raw[20], raw[21], raw[22], raw[23]])
    };
    // What each gives: the address, its mask, broadcast address and peer.
    let of = |f: &mut Fixture, name: &[u8]| {
        [0x8915, 0x891b, 0x8919, 0x8917].map(|get| request(f, name, get, [0; 4]))
    };
    let ok = |values: [[u8; 4]; 4]| values.map(|value| (0, value));
    // `lo` has no broadcast address of its own.
    assert_eq!(request(&mut f, b"lo:1", 0x8916, [10, 1, 2, 3]).0, 0);
    let (local, none) = ([10, 1, 2, 3], [0; 4]);
    assert_eq!(
        of(&mut f, b"lo:1"),
        ok([local, [255, 0, 0, 0], none, local])
    );
    for (command, value) in [
        (0x891c, [255, 255, 255, 0]),
        (0x891a, [10, 1, 2, 9]),
        (0x8918, [10, 1, 2, 4]),
    ] {
        assert_eq!(request(&mut f, b"lo:1", command, value).0, 0);
    }
    let set = ok([local, [255, 255, 255, 0], [10, 1, 2, 9], [10, 1, 2, 4]]);
    assert_eq!(of(&mut f, b"lo:1"), set);
    for (name, command, value, gives) in [
        (&b"lo:1"[..], 0x8916, [224, 0, 0, 1], 22),
        (b"lo:1", 0x891c, [255, 0, 255, 0], 22),
        (b"lo:2", 0x891c, [255, 0, 0, 0], 99),
        (b"none", 0x8916, local, 19),
        (b"lo:2", 0x8914, none, 99),
    ] {
        assert_eq!(request(&mut f, name, command, value).0, error(gives));
    }
    assert_eq!(of(&mut f, b"lo:1"), set);
    // `SIOCSIFFLAGS` of a label, without `IFF_UP` (the family's place).
    let mut raw = [0; 40];
    raw[..4].copy_from_slice(b"lo:1");
    f.mem.write(GuestAddr(AT), &raw).unwrap();
    assert_eq!(f.ret(16, [socket, 0x8914, AT, 0, 0, 0]), 0);
    assert_eq!(of(&mut f, b"lo:1")[0].0, error(99));
    assert_eq!(of(&mut f, b"lo")[0], (0, [127, 0, 0, 1]));
    // An IPv6 socket's name a device by its index.
    let socket = f.ret(41, [10, 2, 0, 0, 0, 0]);
    let mut six = [0; 24];
    six[..2].copy_from_slice(&[0x20, 1]);
    (six[16], six[20]) = (64, 1);
    f.mem.write(GuestAddr(AT), &six).unwrap();
    for (command, gives) in [
        (0x8916, 0),
        (0x8916, error(17)),
        (0x8936, 0),
        (0x8936, error(99)),
        (0x8918, error(19)),
        (0x8916, 0),
    ] {
        assert_eq!(
            f.ret(16, [socket, command, AT, 0, 0, 0]),
            gives,
            "{command:#x}"
        );
    }
    // The length goes before whether the address is there.
    six[16] = 129;
    f.mem.write(GuestAddr(AT), &six).unwrap();
    assert_eq!(f.ret(16, [socket, 0x8916, AT, 0, 0, 0]), error(22));
}
#[test]
fn interface_requests_take_unix_and_netlink_sockets() {
    let mut f = network_fixture(&[]);
    let unix = f.ret(41, [1, 2, 0, 0, 0, 0]);
    assert_eq!(loopback_field(&mut f, unix, 0x8933), 1);
    let netlink = f.ret(41, [16, 3, 0, 0, 0, 0]);
    assert_eq!(loopback_field(&mut f, netlink, 0x8913), 0x49);
    // The first namespace's loopback has both addresses from the start.
    let len = netlink_request(&f, DATA, 22, 0x301, 1, &[0]);
    assert_eq!(f.ret(44, [netlink, DATA, len, 0, 0, 0]), len);
    assert_eq!(netlink_replies(&mut f, netlink).len(), 3);
}
/// What the interface requests give of `lo` and of `va`, with an address of
/// a label of its own, on sockets of each family: the bytes they write after
/// the name, and none of the others, or their error.
#[test]
fn interface_requests_tell_of_devices_and_their_addresses() {
    const ADDRESS: [u64; 4] = [0x8915, 0x8917, 0x8919, 0x891b];
    let mut f = veth_fixture();
    let errno = |e: i32| Errno(e).to_syscall_return();
    let route = f.ret(41, [16, 3, 0, 0, 0, 0]);
    // 10.0.0.2/24 to 10.0.0.9, broadcast 10.0.0.255, labelled `va:1`.
    let mut payload = vec![2, 24, 0, 0];
    payload.extend_from_slice(&1000u32.to_le_bytes());
    for (kind, value) in [
        (1u16, &[10, 0, 0, 9][..]),
        (2, &[10, 0, 0, 2]),
        (4, &[10, 0, 0, 255]),
        (3, b"va:1\0\0\0\0"),
    ] {
        payload.extend_from_slice(&(4 + value.len() as u16).to_le_bytes());
        payload.extend_from_slice(&kind.to_le_bytes());
        payload.extend_from_slice(value);
    }
    let len = netlink_request(&f, DATA, 20, 0x405, 1, &payload);
    assert_eq!(f.ret(44, [route, DATA, len, 0, 0, 0]), len);
    assert_eq!(netlink_replies(&mut f, route)[0].4[..4], [0; 4]);
    let inet = |ip: [u8; 4]| [&[2, 0, 0, 0][..], &ip, &[0; 8]].concat();
    let ask = |f: &mut Fixture, fd: u64, name: &str, request: u64, given: Option<[u8; 4]>| {
        let mut raw = [0xee; 40];
        raw[..16].fill(0);
        raw[..name.len()].copy_from_slice(name.as_bytes());
        if let Some(ip) = given {
            raw[16..32].copy_from_slice(&inet(ip));
        }
        f.mem.write(GuestAddr(DATA + 0x400), &raw).unwrap();
        let answer = f.ret(16, [fd, request, DATA + 0x400, 0, 0, 0]);
        if answer != 0 {
            return Err(answer as i64);
        }
        f.mem.read(GuestAddr(DATA + 0x400), &mut raw).unwrap();
        assert_eq!(&raw[..name.len()], name.as_bytes());
        let end = raw.iter().rposition(|&b| b != 0xee).unwrap() + 1;
        Ok(raw[16..end].to_vec())
    };
    for (family, kind) in [(2, 1), (2, 2), (10, 2), (1, 1), (16, 3)] {
        let fd = f.ret(41, [family, kind, 0, 0, 0, 0]);
        for (name, request, wanted) in [
            ("lo", 0x8921, Ok(65_536u32.to_le_bytes().to_vec())),
            ("va", 0x8921, Ok(1500u32.to_le_bytes().to_vec())),
            ("va:", 0x8921, Ok(1500u32.to_le_bytes().to_vec())),
            ("lo", 0x8942, Ok(1000u32.to_le_bytes().to_vec())),
            ("va:9", 0x8933, Ok(1000u32.to_le_bytes().to_vec())),
            ("lo:1", 0x8913, Ok(vec![0x49, 0])),
            ("lo", 0x891d, Ok(vec![0; 4])),
            ("lo", 0x8970, Ok(vec![0; 21])),
            ("lo", 0x8927, Ok(vec![4, 3, 0, 0, 0, 0, 0, 0])),
            ("lo", 0x8929, Err(-22)),
            ("lo", 0x891f, Err(-25)),
            ("v", 0x8921, Err(-19)),
            ("", 0x8927, Err(-19)),
        ] {
            let got = ask(&mut f, fd, name, request, None);
            assert_eq!(got, wanted, "{name} {request:#x} on {family}");
        }
        let link = ask(&mut f, fd, "va", 0x8927, None).unwrap();
        assert_eq!((link[..2].to_vec(), link.len()), (vec![1, 0], 8));
        // The addresses, which only AF_INET's sockets tell of.
        let none = [0; 4];
        for (name, given, answers) in [
            (
                "lo",
                None,
                Ok([[127, 0, 0, 1], [127, 0, 0, 1], none, [255, 0, 0, 0]]),
            ),
            (
                "va",
                Some([10, 0, 0, 2]),
                Ok([[10, 0, 0, 1], [10, 0, 0, 1], none, [255, 255, 255, 0]]),
            ),
            (
                "va:1",
                None,
                Ok([
                    [10, 0, 0, 2],
                    [10, 0, 0, 9],
                    [10, 0, 0, 255],
                    [255, 255, 255, 0],
                ]),
            ),
            ("vb", None, Err(-99)),
            ("va:2", Some([10, 0, 0, 1]), Err(-99)),
            ("none", None, Err(-19)),
        ] {
            for (i, request) in ADDRESS.into_iter().enumerate() {
                let wanted = match family {
                    2 => answers.map(|ips| inet(ips[i])),
                    _ => Err(-25),
                };
                let got = ask(&mut f, fd, name, request, given);
                assert_eq!(got, wanted, "{name} {request:#x} on {family}");
            }
        }
        // The list, in each room, and without a buffer.
        let list: Vec<u8> = [
            ("lo", [127, 0, 0, 1]),
            ("va", [10, 0, 0, 1]),
            ("va:1", [10, 0, 0, 2]),
        ]
        .iter()
        .flat_map(|(label, ip)| {
            let mut entry = label.as_bytes().to_vec();
            entry.resize(16, 0);
            entry.extend(inet(*ip));
            entry.resize(40, 0);
            entry
        })
        .collect();
        for (room, buffer, taken) in [
            (400i32, DATA + 0x500, 120),
            (120, DATA + 0x500, 120),
            (119, DATA + 0x500, 80),
            (39, DATA + 0x500, 0),
            (-1, DATA + 0x500, 0),
            (0, 0, 120),
        ] {
            f.mem.write(GuestAddr(DATA + 0x500), &[0xee; 400]).unwrap();
            let mut conf = [0; 16];
            conf[..4].copy_from_slice(&room.to_le_bytes());
            conf[8..].copy_from_slice(&buffer.to_le_bytes());
            f.mem.write(GuestAddr(DATA + 0x400), &conf).unwrap();
            assert_eq!(f.ret(16, [fd, 0x8912, DATA + 0x400, 0, 0, 0]), 0);
            assert_eq!(read_u32(&f, DATA + 0x400), taken, "room {room}");
            let mut got = [0; 400];
            f.mem.read(GuestAddr(DATA + 0x500), &mut got).unwrap();
            let written = if buffer == 0 { 0 } else { taken as usize };
            assert_eq!(got[..written], list[..written]);
            assert!(got[written..].iter().all(|&b| b == 0xee), "room {room}");
        }
        assert_eq!(f.ret(16, [fd, 0x8921, 8, 0, 0, 0]), errno(14));
        assert_eq!(f.ret(16, [fd, 0x8912, 8, 0, 0, 0]), errno(14));
        // A buffer at the very end of the addresses, with room and without.
        for (room, answer) in [(40, errno(14)), (0, 0)] {
            f.mem
                .write(GuestAddr(DATA + 0x400), &u64::to_le_bytes(room))
                .unwrap();
            f.mem.write(GuestAddr(DATA + 0x408), &[0xff; 8]).unwrap();
            assert_eq!(f.ret(16, [fd, 0x8912, DATA + 0x400, 0, 0, 0]), answer);
        }
        assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
    }
}
#[test]
fn a_unix_socket_asks_after_the_loopback_of_the_namespace_it_was_made_in() {
    let mut f = Fixture::new();
    let errno = |e: i32| Errno(e).to_syscall_return();
    // Without a network, an AF_UNIX socket of the first namespace has none.
    let first = f.ret(41, [1, 2, 0, 0, 0, 0]);
    interface_request(&f, DATA + 0x400, b"lo", 0);
    assert_eq!(f.ret(16, [first, 0x8913, DATA + 0x400, 0, 0, 0]), errno(25));
    // One made in a namespace reads and sets that one's loopback after the
    // caller has moved to another.
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    let made = f.ret(41, [1, 2, 0, 0, 0, 0]);
    let pair = f.ret(53, [1, 1, 0, DATA + 0x800, 0, 0]);
    assert_eq!(pair, 0);
    let paired = u64::from(read_u32(&f, DATA + 0x800));
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    let here = f.ret(41, [2, 2, 0, 0, 0, 0]);
    interface_request(&f, DATA + 0x400, b"lo", 1);
    assert_eq!(f.ret(16, [made, 0x8914, DATA + 0x400, 0, 0, 0]), 0);
    assert_eq!(loopback_field(&mut f, made, 0x8913), 0x49);
    assert_eq!(loopback_field(&mut f, paired, 0x8913), 0x49);
    assert_eq!(loopback_field(&mut f, here, 0x8913), 0x8);
    // Setting flags needs CAP_NET_ADMIN in the user namespace that owns the
    // socket's network namespace, not the caller's.
    assert_eq!(f.ret(272, [0x5000_0000, 0, 0, 0, 0, 0]), 0);
    let owned = f.ret(41, [1, 2, 0, 0, 0, 0]);
    interface_request(&f, DATA + 0x400, b"lo", 0);
    assert_eq!(
        f.ret(16, [made, 0x8914, DATA + 0x400, 0, 0, 0]),
        Errno::EPERM.to_syscall_return()
    );
    assert_eq!(f.ret(16, [here, 0x8914, DATA + 0x400, 0, 0, 0]), errno(1));
    interface_request(&f, DATA + 0x400, b"lo", 1);
    assert_eq!(f.ret(16, [owned, 0x8914, DATA + 0x400, 0, 0, 0]), 0);
    assert_eq!(loopback_field(&mut f, owned, 0x8913), 0x49);
    assert_eq!(loopback_field(&mut f, made, 0x8913), 0x49);
}
/// An `ifaddrmsg` of `lo` for `family` and `prefix`, with `IFA_LOCAL` and
/// `IFA_ADDRESS` of `ip`.
fn address_request(family: u8, prefix: u8, ip: &[u8]) -> Vec<u8> {
    let mut payload = vec![family, prefix, 0, 0, 1, 0, 0, 0];
    for kind in [2u16, 1] {
        payload.extend_from_slice(&((4 + ip.len()) as u16).to_le_bytes());
        payload.extend_from_slice(&kind.to_le_bytes());
        payload.extend_from_slice(ip);
    }
    payload
}
#[test]
fn netlink_adds_addresses_that_sockets_bind_and_reach() {
    let mut f = Fixture::new();
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    let fd = f.ret(41, [16, 3, 0, 0, 0, 0]);
    // The error of a request of `kind` and `flags` with `payload`.
    let ask = |f: &mut Fixture, kind: u16, flags: u16, payload: &[u8], seq: u32| {
        let len = netlink_request(f, DATA, kind, 0x5 | flags, seq, payload);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        let replies = netlink_replies(f, fd);
        assert_eq!(replies[0].0, 2);
        i32::from_le_bytes(replies[0].4[..4].try_into().unwrap())
    };
    let dump = |f: &mut Fixture, kind: u16, seq: u32| {
        let len = netlink_request(f, DATA, kind, 0x301, seq, &[0]);
        assert_eq!(f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        netlink_replies(f, fd)
            .into_iter()
            .filter(|reply| reply.0 != 3)
            .map(|reply| reply.4)
            .collect::<Vec<_>>()
    };
    let v6: [u8; 16] = "2001:db8::5"
        .parse::<core::net::Ipv6Addr>()
        .unwrap()
        .octets();
    // Added while down, before there is any route: 10.1.2.3/24 and
    // 2001:db8::5/64, each once.
    assert_eq!(
        ask(
            &mut f,
            20,
            0x600,
            &address_request(2, 24, &[10, 1, 2, 3]),
            1
        ),
        0
    );
    assert_eq!(
        ask(
            &mut f,
            20,
            0x600,
            &address_request(2, 24, &[10, 1, 2, 3]),
            2
        ),
        -17
    );
    assert_eq!(ask(&mut f, 20, 0x600, &address_request(10, 64, &v6), 3), 0);
    assert_eq!(
        ask(
            &mut f,
            20,
            0x600,
            &address_request(2, 33, &[10, 7, 7, 7]),
            4
        ),
        -22
    );
    let mut elsewhere = address_request(2, 24, &[10, 9, 9, 9]);
    elsewhere[4] = 2;
    assert_eq!(ask(&mut f, 20, 0x600, &elsewhere, 5), -19);
    assert_eq!(dump(&mut f, 22, 6).len(), 2);
    // Up: 127.0.0.1/8 first, then the address; ::1 after 2001:db8::5.
    interface_request(&f, DATA + 0x400, b"lo", 1);
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(f.ret(16, [udp, 0x8914, DATA + 0x400, 0, 0, 0]), 0);
    let addresses = dump(&mut f, 22, 7);
    let firsts: Vec<_> = addresses.iter().map(|a| (a[0], a[1])).collect();
    assert_eq!(firsts, [(2, 8), (2, 24), (10, 64), (10, 128)]);
    // The subnet is local on a loopback: a socket binds to it, and a
    // connection reaches a listener from the address.
    inet_address(&f, DATA + 0x100, [10, 1, 2, 77], 0);
    assert_eq!(f.ret(49, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
    let other = f.ret(41, [2, 2, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [10, 1, 3, 1], 0);
    assert_eq!(
        f.ret(49, [other, DATA + 0x100, 16, 0, 0, 0]),
        Errno(99).to_syscall_return()
    );
    let listener = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [10, 1, 2, 3], 6000);
    assert_eq!(f.ret(49, [listener, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 1, 0, 0, 0, 0]), 0);
    let client = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(42, [client, DATA + 0x100, 16, 0, 0, 0]), 0);
    f.mem
        .write(GuestAddr(DATA + 0x200), &16u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(51, [client, DATA + 0x180, DATA + 0x200, 0, 0, 0]), 0);
    let mut name = [0; 4];
    f.mem.read(GuestAddr(DATA + 0x184), &mut name).unwrap();
    assert_eq!(name, [10, 1, 2, 3]);
    // IPv6: the address binds; down, it goes, as every IPv6 address.
    let six = f.ret(41, [10, 2, 0, 0, 0, 0]);
    let mut raw = [0; 28];
    raw[0] = 10;
    raw[8..24].copy_from_slice(&v6);
    f.mem.write(GuestAddr(DATA + 0x500), &raw).unwrap();
    assert_eq!(f.ret(49, [six, DATA + 0x500, 28, 0, 0, 0]), 0);
    interface_request(&f, DATA + 0x400, b"lo", 0);
    assert_eq!(f.ret(16, [udp, 0x8914, DATA + 0x400, 0, 0, 0]), 0);
    let six = f.ret(41, [10, 2, 0, 0, 0, 0]);
    assert_eq!(
        f.ret(49, [six, DATA + 0x500, 28, 0, 0, 0]),
        Errno(99).to_syscall_return()
    );
    assert_eq!(dump(&mut f, 22, 8).len(), 2);
    // Removing it again is EADDRNOTAVAIL; removing 10.1.2.3/24 takes it.
    assert_eq!(ask(&mut f, 21, 0, &address_request(10, 64, &v6), 9), -99);
    assert_eq!(
        ask(&mut f, 21, 0, &address_request(2, 24, &[10, 1, 2, 3]), 10),
        0
    );
    assert_eq!(
        ask(&mut f, 21, 0, &address_request(2, 24, &[10, 1, 2, 3]), 11),
        -99
    );
    let other = f.ret(41, [2, 2, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [10, 1, 2, 77], 0);
    assert_eq!(
        f.ret(49, [other, DATA + 0x100, 16, 0, 0, 0]),
        Errno(99).to_syscall_return()
    );
    // Without CAP_NET_ADMIN, an address is EPERM to add.
    f.thread.state.credentials = f
        .thread
        .state
        .credentials
        .setresuid(1000, 1000, 1000)
        .unwrap();
    assert_eq!(
        ask(
            &mut f,
            20,
            0x600,
            &address_request(2, 24, &[10, 1, 2, 3]),
            12
        ),
        -1
    );
}
#[test]
fn netlink_tells_its_members_of_changes() {
    let mut f = Fixture::new();
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    let errno = |e: i32| Errno(e).to_syscall_return();
    // A member by bind (link, IPv4 addresses and routes, IPv6's link
    // information), one by NETLINK_ADD_MEMBERSHIP alone, unbound, and the
    // socket that asks.
    let monitor = f.ret(41, [16, 3, 0, 0, 0, 0]);
    let mut name = [0u8; 12];
    name[0] = 16;
    name[8..12].copy_from_slice(&(1u32 | 0x10 | 0x40 | 0x800).to_le_bytes());
    f.mem.write(GuestAddr(DATA + 0x100), &name).unwrap();
    assert_eq!(f.ret(49, [monitor, DATA + 0x100, 12, 0, 0, 0]), 0);
    let joined = f.ret(41, [16, 3, 0, 0, 0, 0]);
    let join = |f: &mut Fixture, fd: u64, name: u64, group: u32| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &group.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, 270, name, DATA + 0x200, 4, 0])
    };
    assert_eq!(join(&mut f, joined, 1, 5), 0);
    assert_eq!(join(&mut f, joined, 1, 0), errno(22));
    assert_eq!(join(&mut f, joined, 1, 40), errno(22));
    assert_eq!(join(&mut f, joined, 1, 39), 0);
    assert_eq!(join(&mut f, joined, 2, 39), 0);
    // NETLINK_LIST_MEMBERSHIPS: two words, whatever room there is.
    f.mem
        .write(GuestAddr(DATA + 0x300), &4u32.to_le_bytes())
        .unwrap();
    assert_eq!(
        f.ret(55, [joined, 270, 9, DATA + 0x304, DATA + 0x300, 0]),
        0
    );
    assert_eq!(read_u32(&f, DATA + 0x300), 8);
    assert_eq!(read_u32(&f, DATA + 0x304), 0x10);
    // The membership options are set alone (`ENOPROTOOPT` to get).
    f.mem
        .write(GuestAddr(DATA + 0x300), &4u32.to_le_bytes())
        .unwrap();
    assert_eq!(
        f.ret(55, [joined, 270, 1, DATA + 0x304, DATA + 0x300, 0]),
        errno(92)
    );
    let control = f.ret(41, [16, 3, 0, 0, 0, 0]);
    // Up, through SIOCSIFFLAGS: the link, then 127.0.0.1/8 and its routes,
    // then IPv6's own RTM_NEWLINK (`inet6_ifinfo_notify`).
    interface_request(&f, DATA + 0x400, b"lo", 1);
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(f.ret(16, [udp, 0x8914, DATA + 0x400, 0, 0, 0]), 0);
    let told = |f: &mut Fixture, fd: u64| {
        let mut out = Vec::new();
        loop {
            f.mem
                .write(GuestAddr(DATA + 0x200), &12u32.to_le_bytes())
                .unwrap();
            let n = f.ret(
                45,
                [fd, DATA + 0x1000, 0x1000, 0x40, DATA + 0x100, DATA + 0x200],
            );
            if n as i64 <= 0 {
                return out;
            }
            f.mem
                .write(GuestAddr(DATA + 0x200), &12u32.to_le_bytes())
                .unwrap();
            let mut raw = [0u8; 24];
            f.mem.read(GuestAddr(DATA + 0x1000), &mut raw).unwrap();
            let kind = u16::from_le_bytes([raw[4], raw[5]]);
            let seq = read_u32(f, DATA + 0x1008);
            out.push((kind, read_u32(f, DATA + 0x108), seq, raw[17]));
        }
    };
    f.mem
        .write(GuestAddr(DATA + 0x200), &12u32.to_le_bytes())
        .unwrap();
    let up = told(&mut f, monitor);
    let kinds: Vec<_> = up.iter().map(|t| (t.0, t.1)).collect();
    assert_eq!(
        kinds,
        [
            (16, 1),
            (20, 0x10),
            (24, 0x40),
            (24, 0x40),
            (24, 0x40),
            (16, 0x800)
        ]
    );
    // The unbound member hears nothing from the kernel itself.
    assert!(told(&mut f, joined).is_empty());
    // An address added through `control`, a member too: each bound member
    // hears of it with the request's sequence number, `control` before its
    // acknowledgement; the unbound one not at all.
    assert_eq!(join(&mut f, control, 1, 5), 0);
    let len = netlink_request(
        &f,
        DATA,
        20,
        0x605,
        33,
        &address_request(2, 24, &[10, 1, 2, 3]),
    );
    assert_eq!(f.ret(44, [control, DATA, len, 0, 0, 0]), len);
    let added = told(&mut f, monitor);
    assert_eq!(added[0], (20, 0x10, 33, 24));
    assert_eq!(added.len(), 4);
    assert!(told(&mut f, joined).is_empty());
    let answers = netlink_replies(&mut f, control);
    let kinds: Vec<_> = answers.iter().map(|a| a.0).collect();
    assert_eq!(kinds, [20, 2]);
    // With NLM_F_ECHO, `control` has its own copy, and is no member for it.
    let len = netlink_request(
        &f,
        DATA,
        20,
        0x60d,
        34,
        &address_request(2, 24, &[10, 9, 9, 9]),
    );
    assert_eq!(f.ret(44, [control, DATA, len, 0, 0, 0]), len);
    let answers = netlink_replies(&mut f, control);
    let kinds: Vec<_> = answers.iter().map(|a| (a.0, a.2)).collect();
    assert_eq!(kinds, [(20, 34), (2, 34)]);
    // Without CAP_NET_ADMIN, the multicast routing groups are EPERM.
    f.thread.state.credentials = f
        .thread
        .state
        .credentials
        .setresuid(1000, 1000, 1000)
        .unwrap();
    assert_eq!(join(&mut f, joined, 1, 30), errno(1));
    assert_eq!(join(&mut f, joined, 1, 32), 0);
}
#[test]
fn a_failed_udp_connect_puts_the_device_back_and_a_tcp_one_keeps_it() {
    let mut f = network_fixture(&["127.0.0.1:80"]);
    // fe80::1, port 9, with the scope ID `scope`.
    let link_local = |f: &Fixture, scope: u32| {
        let mut a = 10u16.to_le_bytes().to_vec();
        a.extend(9u16.to_be_bytes());
        a.extend(0u32.to_le_bytes());
        let mut ip = [0; 16];
        ip[..2].copy_from_slice(&[0xfe, 0x80]);
        ip[15] = 1;
        a.extend(ip);
        a.extend(scope.to_le_bytes());
        f.mem.write(GuestAddr(DATA + 0x100), &a).unwrap();
    };
    let unreachable = Errno(101).to_syscall_return();
    let invalid = Errno::EINVAL.to_syscall_return();
    // Linux master's `__ip6_datagram_connect` puts the socket's device
    // back when the route through the scope ID's fails, so a link-local
    // peer without one needs one again.
    let udp = f.ret(41, [10, 2, 0, 0, 0, 0]);
    link_local(&f, 999);
    assert_eq!(f.ret(42, [udp, DATA + 0x100, 28, 0, 0, 0]), unreachable);
    link_local(&f, 0);
    assert_eq!(f.ret(42, [udp, DATA + 0x100, 28, 0, 0, 0]), invalid);
    // `tcp_v6_connect` keeps it.
    let tcp = f.ret(41, [10, 1, 0, 0, 0, 0]);
    link_local(&f, 999);
    assert_eq!(f.ret(42, [tcp, DATA + 0x100, 28, 0, 0, 0]), unreachable);
    link_local(&f, 0);
    assert_eq!(f.ret(42, [tcp, DATA + 0x100, 28, 0, 0, 0]), unreachable);
}
/// The lines of `/proc/net/<name>` after the header, with the inode, the
/// column `at`, of each of `fds` put by its name.
fn proc_net(f: &mut Fixture, name: &str, at: usize, fds: &[(u64, &str)]) -> Vec<String> {
    f.mem
        .write(
            GuestAddr(DATA + 0x300),
            format!("/proc/net/{name}\0").as_bytes(),
        )
        .unwrap();
    let fd = f.ret(2, [DATA + 0x300, 0, 0, 0, 0, 0]);
    let n = f.ret(0, [fd, DATA + 0x300, 0xd00, 0, 0, 0]);
    assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
    let mut text = vec![0; n as usize];
    f.mem.read(GuestAddr(DATA + 0x300), &mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    let inodes: Vec<(String, &str)> = fds
        .iter()
        .map(|&(fd, name)| {
            assert_eq!(f.ret(5, [fd, DATA + 0x200, 0, 0, 0, 0]), 0);
            let mut inode = [0; 8];
            f.mem.read(GuestAddr(DATA + 0x208), &mut inode).unwrap();
            (u64::from_le_bytes(inode).to_string(), name)
        })
        .collect();
    text.lines()
        .skip(1)
        .map(|line| {
            let mut fields: Vec<&str> = line.split_whitespace().collect();
            if let Some((_, name)) = inodes.iter().find(|(inode, _)| fields[at] == inode) {
                fields[at] = name;
            }
            fields.join(" ")
        })
        .collect()
}
#[test]
fn proc_net_lists_the_sockets() {
    let mut f = network_fixture(&[]);
    let mut address = [0u8; 16];
    address[..8].copy_from_slice(&[2, 0, 0x03, 0xe9, 127, 0, 0, 1]);
    f.mem.write(GuestAddr(DATA + 0x100), &address).unwrap();
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(f.ret(49, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
    let tcp = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(49, [tcp, DATA + 0x100, 16, 0, 0, 0]), 0);
    // One bound alone is in neither table.
    assert!(proc_net(&mut f, "tcp", 9, &[]).is_empty());
    assert_eq!(f.ret(50, [tcp, 1, 0, 0, 0, 0]), 0);
    let one = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(42, [one, DATA + 0x100, 16, 0, 0, 0]), 0);
    let fds = [(udp, "udp"), (tcp, "tcp"), (one, "one")];
    let lines = proc_net(&mut f, "tcp", 9, &fds);
    assert_eq!(
        lines[0],
        "0: 0100007F:03E9 00000000:0000 0A 00000000:00000001 00:00000000 00000000 0 0 tcp 1 0000000000000000 100 0 0 10 0"
    );
    assert_eq!(lines.len(), 3);
    assert!(lines[1..].iter().any(|line| {
        line.contains(" 0100007F:03E9 01 00000000:00000000 00:00000000 ")
            && line.contains(" one 1 ")
    }));
    assert!(proc_net(&mut f, "tcp6", 9, &fds).is_empty());
    assert_eq!(
        proc_net(&mut f, "udp", 9, &fds),
        [
            "233: 0100007F:03E9 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 udp 2 0000000000000000 0"
        ]
    );
    // A listener, a connection it has not accepted, and its client.
    let name = b"\x01\0\0a\0b";
    f.mem.write(GuestAddr(DATA + 0x100), name).unwrap();
    let listener = f.ret(41, [1, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(49, [listener, DATA + 0x100, 6, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 1, 0, 0, 0, 0]), 0);
    let client = f.ret(41, [1, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(42, [client, DATA + 0x100, 6, 0, 0, 0]), 0);
    let mut lines = proc_net(&mut f, "unix", 6, &[(listener, "listener")]);
    lines.sort();
    assert_eq!(lines.len(), 3);
    assert_eq!(
        lines[0],
        "0000000000000000: 00000002 00000000 00010000 0001 01 listener @a@b"
    );
    assert_eq!(
        lines[1],
        "0000000000000000: 00000003 00000000 00000000 0001 02 0 @a@b"
    );
    assert!(lines[2].starts_with("0000000000000000: 00000003 00000000 00000000 0001 03 "));
    // A netlink socket shows once it is bound.
    let netlink = f.ret(41, [16, 3, 0, 0, 0, 0]);
    assert!(proc_net(&mut f, "netlink", 9, &[]).is_empty());
    let mut address = [0u8; 12];
    address[0] = 16;
    address[4..].copy_from_slice(&[77, 0, 0, 0, 0x11, 0, 0, 0]);
    f.mem.write(GuestAddr(DATA + 0x100), &address).unwrap();
    assert_eq!(f.ret(49, [netlink, DATA + 0x100, 12, 0, 0, 0]), 0);
    assert!(
        proc_net(&mut f, "netlink", 9, &[])[0]
            .starts_with("0000000000000000 0 77 00000011 0 0 0 2 0 ")
    );
}
#[test]
fn a_loopback_port_a_guest_socket_holds_is_not_the_hosts() {
    // The policy allows the host's loopback on every port.
    let mut f = network_fixture(&["127.0.0.1"]);
    let held = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 5000);
    assert_eq!(f.ret(49, [held, DATA + 0x100, 16, 0, 0, 0]), 0);
    // Bound but not listening: the guest's loopback refuses it, and
    // nothing goes to the host.
    let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    assert!(f.host.streams.lock().unwrap().is_empty());
    assert_eq!(int_option(&mut f, fd, 1, 4), (0, 111));
    // A port no guest socket holds goes to the host.
    let other = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 5001);
    assert_eq!(
        f.ret(42, [other, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    let streams = f.host.streams.lock().unwrap();
    assert_eq!(streams.len(), 1);
    assert_eq!(streams[0].peer(), "127.0.0.1:5001".parse().unwrap());
}
/// A recv whose buffer runs into the unmapped page after the fixture's
/// memory writes up to it: a stream keeps the send it faults in, a
/// datagram is lost.
#[test]
fn integration_recv_copies_out_up_to_the_fault() {
    let mut f = Fixture::new();
    let end = DATA + 0x4000;
    for (kind, kept) in [(1, true), (2, false)] {
        let (a, b) = pair(&mut f, 53, [1, kind, 0, DATA, 0, 0]);
        f.mem.write(GuestAddr(SEND), b"abcdefgh").unwrap();
        assert_eq!(f.ret(44, [a, SEND, 8, 0, 0, 0]), 8);
        assert_eq!(f.ret(44, [a, SEND, 3, 0, 0, 0]), 3);
        assert_eq!(
            f.ret(45, [b, end - 4, 8, 0, 0, 0]),
            Errno::EFAULT.to_syscall_return()
        );
        let mut wrote = [0; 4];
        f.mem.read(GuestAddr(end - 4), &mut wrote).unwrap();
        assert_eq!(&wrote, b"abcd");
        let next = f.ret(45, [b, RECEIVE, 16, 0x40, 0, 0]);
        assert_eq!(next, if kept { 11 } else { 3 });
        // Data shorter than the room before the hole is copied whole.
        assert_eq!(f.ret(44, [a, SEND, 2, 0, 0, 0]), 2);
        assert_eq!(f.ret(45, [b, end - 4, 8, 0, 0, 0]), 2);
        // However long the buffer is said to be: nothing is reserved past
        // the room.
        assert_eq!(f.ret(44, [a, SEND, 2, 0, 0, 0]), 2);
        assert_eq!(f.ret(45, [b, end - 4, 0x7fff_f000, 0, 0, 0]), 2);
    }
}
/// `read` and `readv` of an inet socket are its recvmsg: they fail only
/// where the data reaches the page that faults, and a datagram lost there
/// counts in `InErrors` of its own IP version, not in `InDatagrams`.
#[test]
fn inet_read_and_readv_copy_out_up_to_the_fault() {
    let mut f = network_fixture(&[]);
    let (end, vector) = (DATA + 0x4000, BYTES);
    let efault = Errno::EFAULT.to_syscall_return();
    let eagain = Errno::EAGAIN.to_syscall_return();
    let iov: Vec<u8> = [RECEIVE, 2, end - 4, 8]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    f.mem.write(GuestAddr(vector), &iov).unwrap();
    let tail = |f: &Fixture| {
        let mut wrote = [0; 4];
        f.mem.read(GuestAddr(end - 4), &mut wrote).unwrap();
        wrote
    };
    // InDatagrams and InErrors, of IPv4 and of IPv6.
    let counts = |f: &mut Fixture| {
        let name = GuestAddr(DATA + 0x1000);
        let mut text = |name_of: &[u8]| {
            f.mem.write(name, name_of).unwrap();
            let fd = f.ret(2, [name.0, 0, 0, 0, 0, 0]);
            let mut whole = Vec::new();
            loop {
                let n = f.ret(0, [fd, DATA + 0x1000, 0x400, 0, 0, 0]) as usize;
                if n == 0 {
                    break;
                }
                let mut part = vec![0; n];
                f.mem.read(name, &mut part).unwrap();
                whole.extend(part);
            }
            f.ret(3, [fd, 0, 0, 0, 0, 0]);
            String::from_utf8(whole).unwrap()
        };
        let v4 = text(b"/proc/net/snmp\0");
        let v6 = text(b"/proc/net/snmp6\0");
        let udp: Vec<&str> = v4
            .lines()
            .rfind(|line| line.starts_with("Udp:"))
            .unwrap()
            .split_whitespace()
            .collect();
        let six = |name: &str| {
            v6.lines()
                .find_map(|line| line.strip_prefix(name))
                .unwrap()
                .trim()
                .parse::<u64>()
                .unwrap()
        };
        (
            (udp[1].parse::<u64>().unwrap(), udp[3].parse().unwrap()),
            (six("Udp6InDatagrams"), six("Udp6InErrors")),
        )
    };
    // An IPv6 socket on every address, which takes IPv4's datagrams too.
    let to = f.ret(41, [10, 2 | 0x800, 0, 0, 0, 0]);
    let mut any = [0u8; 28];
    any[0] = 10;
    f.mem.write(GuestAddr(NAME), &any).unwrap();
    assert_eq!(f.ret(49, [to, NAME, 28, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, to);
    let port = u16::from_be_bytes([name[2], name[3]]);
    // Nothing has come: EAGAIN, whatever the buffer.
    assert_eq!(f.ret(0, [to, end, 8, 0, 0, 0]), eagain);
    f.mem.write(GuestAddr(SEND), b"abcdefgh").unwrap();
    for v6 in [false, true] {
        let from = f.ret(41, [if v6 { 10 } else { 2 }, 2, 0, 0, 0, 0]);
        let len = if v6 {
            any[2..4].copy_from_slice(&port.to_be_bytes());
            any[23] = 1;
            f.mem.write(GuestAddr(NAME), &any).unwrap();
            28
        } else {
            inet_address(&f, NAME, [127, 0, 0, 1], port);
            16
        };
        let send = |f: &mut Fixture, n: u64| {
            assert_eq!(f.ret(44, [from, SEND, n, 0, NAME, len]), n);
        };
        let before = counts(&mut f);
        // Lost, with the bytes up to the page written: read, readv, recv.
        send(&mut f, 8);
        assert_eq!(f.ret(0, [to, end - 4, 8, 0, 0, 0]), efault);
        assert_eq!(&tail(&f), b"abcd");
        send(&mut f, 8);
        assert_eq!(f.ret(19, [to, vector, 2, 0, 0, 0]), efault);
        assert_eq!(&tail(&f), b"cdef");
        send(&mut f, 8);
        // A peek that faults leaves it, and counts nothing.
        assert_eq!(f.ret(45, [to, end - 4, 8, 2, 0, 0]), efault);
        assert_eq!(f.ret(45, [to, end - 4, 8, 0, 0, 0]), efault);
        assert_eq!(f.ret(0, [to, RECEIVE, 8, 0, 0, 0]), eagain);
        // One that does not reach the page is read, however long the
        // buffer is said to be.
        send(&mut f, 4);
        assert_eq!(f.ret(0, [to, end - 4, 0x7fff_f000, 0, 0, 0]), 4);
        send(&mut f, 6);
        assert_eq!(f.ret(19, [to, vector, 2, 0, 0, 0]), 6);
        let after = counts(&mut f);
        let grown = |(a, b): (u64, u64), (c, d): (u64, u64)| (c - a, d - b);
        let (four, six) = (grown(before.0, after.0), grown(before.1, after.1));
        assert_eq!(
            (four, six),
            if v6 {
                ((0, 0), (2, 3))
            } else {
                ((2, 3), (0, 0))
            }
        );
    }

    // TCP keeps what a read faults in.
    let listener = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(&f, NAME, [127, 0, 0, 1], 0);
    assert_eq!(f.ret(49, [listener, NAME, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 1, 0, 0, 0, 0]), 0);
    let name = name_of(&mut f, 51, listener);
    let port = u16::from_be_bytes([name[2], name[3]]);
    inet_address(&f, NAME, [127, 0, 0, 1], port);
    let a = f.ret(41, [2, 1, 0, 0, 0, 0]);
    assert_eq!(f.ret(42, [a, NAME, 16, 0, 0, 0]), 0);
    let b = f.ret(288, [listener, 0, 0, 0x800, 0, 0]);
    assert_eq!(f.ret(0, [b, end, 8, 0, 0, 0]), eagain);
    assert_eq!(f.ret(1, [a, SEND, 8, 0, 0, 0]), 8);
    assert_eq!(f.ret(0, [b, end - 4, 8, 0, 0, 0]), efault);
    assert_eq!(&tail(&f), b"abcd");
    assert_eq!(f.ret(19, [b, vector, 2, 0, 0, 0]), efault);
    assert_eq!(&tail(&f), b"cdef");
    assert_eq!(f.ret(0, [b, RECEIVE, 16, 0, 0, 0]), 8);
    assert_eq!(f.ret(1, [a, SEND, 6, 0, 0, 0]), 6);
    assert_eq!(f.ret(19, [b, vector, 2, 0, 0, 0]), 6);
    // At the end of the stream there is nothing to copy.
    assert_eq!(f.ret(48, [a, 1, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(0, [b, end, 8, 0, 0, 0]), 0);
}
/// `read` and `readv` of an AF_UNIX socket are its recv (`sock_read_iter`):
/// they copy out up to the page that faults, a stream keeping the send it
/// faults in and giving the sends before it, a datagram lost.
#[test]
fn integration_socket_read_and_readv_copy_out_up_to_the_fault() {
    let mut f = Fixture::new();
    let end = DATA + 0x4000;
    let vector = BYTES;
    let eagain = Errno::EAGAIN.to_syscall_return();
    for (kind, kept) in [(1, true), (2, false), (5, false)] {
        let (a, b) = pair(&mut f, 53, [1, kind | 0o4000, 0, DATA, 0, 0]);
        f.mem.write(GuestAddr(SEND), b"abcdefgh").unwrap();
        // read: the bytes up to the page, then EFAULT.
        assert_eq!(f.ret(1, [a, SEND, 8, 0, 0, 0]), 8);
        assert_eq!(
            f.ret(0, [b, end - 4, 8, 0, 0, 0]),
            Errno::EFAULT.to_syscall_return()
        );
        let mut wrote = [0; 4];
        f.mem.read(GuestAddr(end - 4), &mut wrote).unwrap();
        assert_eq!(&wrote, b"abcd");
        assert_eq!(
            f.ret(0, [b, RECEIVE, 16, 0, 0, 0]),
            if kept { 8 } else { eagain }
        );
        // readv: 2 bytes, then 4 before the page.
        let iov: Vec<u8> = [RECEIVE, 2, end - 4, 8]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        f.mem.write(GuestAddr(vector), &iov).unwrap();
        assert_eq!(f.ret(1, [a, SEND, 8, 0, 0, 0]), 8);
        assert_eq!(
            f.ret(19, [b, vector, 2, 0, 0, 0]),
            Errno::EFAULT.to_syscall_return()
        );
        f.mem.read(GuestAddr(end - 4), &mut wrote).unwrap();
        assert_eq!(&wrote, b"cdef");
        assert_eq!(
            f.ret(0, [b, RECEIVE, 16, 0, 0, 0]),
            if kept { 8 } else { eagain }
        );
        // A stream gives the send before the one that faults.
        assert_eq!(f.ret(1, [a, SEND, 1, 0, 0, 0]), 1);
        assert_eq!(f.ret(1, [a, SEND, 8, 0, 0, 0]), 8);
        assert_eq!(f.ret(19, [b, vector, 2, 0, 0, 0]), 1);
        assert_eq!(f.ret(0, [b, RECEIVE, 16, 0, 0, 0]), 8);
        // Data shorter than the room is copied whole.
        assert_eq!(f.ret(1, [a, SEND, 3, 0, 0, 0]), 3);
        assert_eq!(f.ret(19, [b, vector, 2, 0, 0, 0]), 3);
    }
}

#[test]
fn integration_stream_send_from_a_faulting_buffer_sends_the_parts_before_it() {
    let mut f = Fixture::new();
    let end = DATA + 0x4000;
    let efault = Errno::EFAULT.to_syscall_return();
    let eagain = Errno::EAGAIN.to_syscall_return();
    let src = DATA + 0x1000;
    f.mem.write(GuestAddr(src), &[7u8; 8064]).unwrap();
    let (a, b) = pair(&mut f, 53, [1, 1 | 0o4000, 0, DATA, 0, 0]);
    // SO_SNDBUF 4096 is kept doubled: parts of 8192 / 2 - 64 bytes.
    f.mem
        .write(GuestAddr(BYTES), &4096u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [a, 1, 7, BYTES, 4, 0]), 0);
    // A read that faults in the second part takes the first.
    assert_eq!(f.ret(1, [a, src, 8064, 0, 0, 0]), 8064);
    assert_eq!(f.ret(0, [b, end - 6000, 8064, 0, 0, 0]), 4032);
    assert_eq!(f.ret(0, [b, src, 8064, 0, 0, 0]), 4032);
    // write, sendto and writev whose buffer faults in the second part send
    // the first; the reader finds only it.
    assert_eq!(f.ret(1, [a, end - 6000, 8064, 0, 0, 0]), 4032);
    assert_eq!(f.ret(0, [b, src, 8064, 0, 0, 0]), 4032);
    assert_eq!(f.ret(0, [b, src, 8064, 0, 0, 0]), eagain);
    assert_eq!(f.ret(44, [a, end - 6000, 8064, 0, 0, 0]), 4032);
    assert_eq!(f.ret(0, [b, src, 8064, 0, 0, 0]), 4032);
    let iov: Vec<u8> = [src, 100, end - 5000, 8000]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let vector = DATA + 0x3000;
    f.mem.write(GuestAddr(vector), &iov).unwrap();
    assert_eq!(f.ret(20, [a, vector, 2, 0, 0, 0]), 4032);
    assert_eq!(f.ret(0, [b, src, 8064, 0, 0, 0]), 4032);
    let header: Vec<u8> = [0, 0, vector, 2, 0, 0, 0]
        .iter()
        .flat_map(|v: &u64| v.to_le_bytes())
        .collect();
    f.mem.write(GuestAddr(vector + 0x100), &header).unwrap();
    assert_eq!(f.ret(46, [a, vector + 0x100, 0, 0, 0, 0]), 4032);
    assert_eq!(f.ret(0, [b, src, 8064, 0, 0, 0]), 4032);
    // One that faults in the first part sends nothing.
    assert_eq!(f.ret(1, [a, end - 100, 8064, 0, 0, 0]), efault);
    assert_eq!(f.ret(0, [b, src, 8064, 0, 0, 0]), eagain);
    // With MSG_OOB, a fault on the last byte alone leaves the data sent;
    // one byte, or a fault inside the data's first part, sends nothing.
    let oob = 1;
    assert_eq!(f.ret(44, [a, end - 100, 101, oob, 0, 0]), 100);
    assert_eq!(f.ret(0, [b, src, 8064, 0, 0, 0]), 100);
    assert_eq!(f.ret(44, [a, end, 1, oob, 0, 0]), efault);
    assert_eq!(f.ret(44, [a, end - 100, 200, oob, 0, 0]), efault);
    assert_eq!(f.ret(0, [b, src, 8064, 0, 0, 0]), eagain);
    // A peer that closed shut this end's sending down, which a send finds
    // before it copies anything.
    assert_eq!(f.ret(3, [b, 0, 0, 0, 0, 0]), 0);
    let nosignal = 0x4000;
    assert_eq!(
        f.ret(44, [a, end - 100, 8064, nosignal, 0, 0]),
        Errno::EPIPE.to_syscall_return()
    );
    // A datagram is whole or not at all.
    let (c, d) = pair(&mut f, 53, [1, 2 | 0o4000, 0, DATA, 0, 0]);
    assert_eq!(f.ret(1, [c, end - 100, 200, 0, 0, 0]), efault);
    assert_eq!(f.ret(0, [d, src, 8064, 0, 0, 0]), eagain);
}

/// Once a blocking stream send's data has gone, its out-of-band byte waits
/// for room in the full send buffer, as `queue_oob` allocates it before it
/// copies the byte: `SO_SNDTIMEO` ends the wait with the data's count, and
/// so does a byte that faults only after that wait.
#[test]
fn integration_an_out_of_band_byte_waits_for_room_after_its_data() {
    let mut f = Fixture::new();
    let end = DATA + 0x4000;
    f.mem.write(GuestAddr(end - 1), b"a").unwrap();
    f.mem.write(GuestAddr(SEND), b"ab").unwrap();
    let (dontwait, oob) = (0x40, 1);
    // How many one-byte sends fill the buffer.
    let (a, _) = pair(&mut f, 53, [1, 1, 0, DATA, 0, 0]);
    let mut fill = 0;
    while f.ret(44, [a, SEND, 1, dontwait, 0, 0]) == 1 {
        fill += 1;
    }
    let timeval: Vec<u8> = [0u64, 300_000]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    f.mem.write(GuestAddr(BYTES), &timeval).unwrap();
    let now = |f: &Fixture| f.host.now.load(Ordering::SeqCst);
    for (from, sent) in [(SEND, 1), (end - 1, 1)] {
        // One send short of full: the data goes, the byte finds no room.
        let (a, b) = pair(&mut f, 53, [1, 1, 0, DATA, 0, 0]);
        for _ in 1..fill {
            assert_eq!(f.ret(44, [a, SEND, 1, dontwait, 0, 0]), 1);
        }
        assert_eq!(f.ret(54, [a, 1, 21, BYTES, 16, 0]), 0);
        let start = now(&f);
        assert_eq!(f.ret(44, [a, from, 2, oob, 0, 0]), sent);
        assert!(now(&f) - start >= 300_000_000, "from {from:#x}");
        assert_eq!(
            f.ret(45, [b, RECEIVE, 8, oob | dontwait, 0, 0]),
            Errno::EINVAL.to_syscall_return()
        );
    }
}

/// A connection from va (10.0.0.1, in A) to a listener on vb (10.0.0.2:7000,
/// in B), opened at 10 seconds, whose client takes `TCP_USER_TIMEOUT` of
/// 2200 ms.
struct PathLost {
    f: Fixture,
    ns_a: u64,
    ns_b: u64,
    client: u64,
    server: u64,
}
impl PathLost {
    const START: u64 = 10_000_000_000;
    fn new() -> Self {
        Self::of(Fixture::new())
    }
    fn of(mut f: Fixture) -> Self {
        f.host.now.store(Self::START, Ordering::SeqCst);
        let (ns_a, ns_b) = pair_of_namespaces(&mut f);
        let name: [u8; 16] = [2, 0, 0x1b, 0x58, 10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0];
        f.mem.write(GuestAddr(DATA + 0x200), &name).unwrap();
        enter(&mut f, ns_b);
        let listener = f.ret(41, [2, 1, 0, 0, 0, 0]);
        assert_eq!(f.ret(49, [listener, DATA + 0x200, 16, 0, 0, 0]), 0);
        assert_eq!(f.ret(50, [listener, 1, 0, 0, 0, 0]), 0);
        enter(&mut f, ns_a);
        let client = f.ret(41, [2, 1, 0, 0, 0, 0]);
        f.mem
            .write(GuestAddr(DATA + 0x300), &2200u32.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [client, 6, 18, DATA + 0x300, 4, 0]), 0);
        assert_eq!(f.ret(42, [client, DATA + 0x200, 16, 0, 0, 0]), 0);
        let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
        assert!(server < 1024, "{server:#x}");
        Self {
            f,
            ns_a,
            ns_b,
            client,
            server,
        }
    }
    /// Runs what is due `millis` after the start.
    fn at(&mut self, millis: u64) {
        let now = Self::START + millis * 1_000_000;
        self.f.host.now.store(now, Ordering::SeqCst);
        let deadlines = Arc::clone(&self.f.kernel.files.readiness.deadlines);
        deadlines.run(|| Some(now));
    }
    /// Takes away (`RTM_DELADDR`) or gives back (`RTM_NEWADDR`) the
    /// address 10.0.0.`last`/24 of the end `index` in `ns`.
    fn address(&mut self, ns: u64, index: u32, last: u8, give: bool) {
        let attribute = |kind: u16, value: &[u8]| {
            let mut out = (4 + value.len() as u16).to_le_bytes().to_vec();
            out.extend(kind.to_le_bytes());
            out.extend(value);
            out
        };
        enter(&mut self.f, ns);
        let mut address = vec![2, 24, 0, 0];
        address.extend(index.to_le_bytes());
        address.extend(attribute(1, &[10, 0, 0, last]));
        address.extend(attribute(2, &[10, 0, 0, last]));
        let fd = self.f.ret(41, [16, 3, 0, 0, 0, 0]);
        let kind = if give { 20 } else { 21 };
        let len = netlink_request(&self.f, DATA, kind, 0x405, 1, &address);
        assert_eq!(self.f.ret(44, [fd, DATA, len, 0, 0, 0]), len);
        assert_eq!(netlink_replies(&mut self.f, fd)[0].4[..4], [0; 4], "{kind}");
        assert_eq!(self.f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
    }
    /// B's address goes, or comes back.
    fn peer(&mut self, give: bool) {
        let ns = self.ns_b;
        self.address(ns, 1001, 2, give);
    }
    /// A's address, and with it its route to B, goes, or comes back.
    fn own(&mut self, give: bool) {
        let ns = self.ns_a;
        self.address(ns, 1000, 1, give);
    }
    /// The client writes `bytes` bytes.
    fn write(&mut self, bytes: u64) {
        assert_eq!(
            self.f.ret(1, [self.client, DATA + 0x400, bytes, 0, 0, 0]),
            bytes
        );
    }
    /// The client's `SO_ERROR`.
    fn error(&mut self) -> i32 {
        int_option(&mut self.f, self.client, 1, 4).1
    }
    /// What the server reads now, without waiting.
    fn read(&mut self) -> u64 {
        self.f.ret(45, [self.server, DATA + 0x800, 64, 0x40, 0, 0])
    }
}

/// `SO_DONTROUTE` of an IPv4 socket, read back, keeps its lookups to the
/// routes of link scope or narrower (`ip_sock_rt_scope`): past a gateway,
/// a send, a datagram socket's connect and a TCP connect are
/// `ENETUNREACH`, while the gateway's own link still goes. A send with
/// `MSG_DONTROUTE` is kept so alone (`ip_sendmsg_scope`).
#[test]
fn a_socket_that_does_not_route_takes_no_gateway() {
    let mut p = PathLost::new();
    let f = &mut p.f;
    enter(f, p.ns_a);
    // 10.9.0.0/16 via 10.0.0.2, out through va, in the main table.
    let attribute = |kind: u16, value: &[u8]| {
        let mut out = (4 + value.len() as u16).to_le_bytes().to_vec();
        out.extend(kind.to_le_bytes());
        out.extend(value);
        out
    };
    let mut route = vec![2, 16, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
    route.extend(attribute(1, &[10, 9, 0, 0]));
    route.extend(attribute(5, &[10, 0, 0, 2]));
    route.extend(attribute(4, &1000u32.to_le_bytes()));
    let netlink = f.ret(41, [16, 3, 0, 0, 0, 0]);
    let len = netlink_request(f, DATA, 24, 0x605, 1, &route);
    assert_eq!(f.ret(44, [netlink, DATA, len, 0, 0, 0]), len);
    assert_eq!(netlink_replies(f, netlink)[0].4[..4], [0; 4]);
    let name = |f: &mut Fixture, at: u64, ip: [u8; 4]| {
        let mut name = [0u8; 16];
        name[0] = 2;
        name[2..4].copy_from_slice(&9u16.to_be_bytes());
        name[4..8].copy_from_slice(&ip);
        f.mem.write(GuestAddr(at), &name).unwrap();
    };
    // Clear of `int_option`'s room at `DATA + 0x200`.
    let (far, near) = (DATA + 0x500, DATA + 0x540);
    name(f, far, [10, 9, 0, 5]);
    name(f, near, [10, 0, 0, 2]);
    let unreachable = Errno(101).to_syscall_return();
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    let send =
        |f: &mut Fixture, to: u64, flags: u64| f.ret(44, [udp, DATA + 0x300, 1, flags, to, 16]);
    let dont_route = |f: &mut Fixture, fd: u64, on: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x280), &on.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [fd, 1, 5, DATA + 0x280, 4, 0]), 0);
    };
    assert_eq!(int_option(f, udp, 1, 5), (0, 0));
    assert_eq!(send(f, far, 0), 1);
    assert_eq!(send(f, far, 4), unreachable);
    assert_eq!(send(f, near, 4), 1);
    dont_route(f, udp, 1);
    assert_eq!(int_option(f, udp, 1, 5), (0, 1));
    assert_eq!(send(f, far, 0), unreachable);
    assert_eq!(send(f, near, 0), 1);
    assert_eq!(f.ret(42, [udp, far, 16, 0, 0, 0]), unreachable);
    dont_route(f, udp, 0);
    assert_eq!(f.ret(42, [udp, far, 16, 0, 0, 0]), 0);
    let tcp = f.ret(41, [2, 1, 0, 0, 0, 0]);
    dont_route(f, tcp, 1);
    assert_eq!(f.ret(42, [tcp, far, 16, 0, 0, 0]), unreachable);
}

/// Through a device named, a socket that does not route finds no route by
/// way of a gateway, so it goes on link from an address of the device's of
/// link scope (`ip_route_output_key_hash_rcu`'s `inet_select_addr(dev_out,
/// 0, RT_SCOPE_LINK)`), not from the gateway route's preferred source.
#[test]
fn a_socket_that_does_not_route_through_a_device_leaves_from_its_link_address() {
    let mut p = PathLost::new();
    let ns = p.ns_a;
    p.address(ns, 1000, 5, true);
    let f = &mut p.f;
    enter(f, ns);
    // 10.9.0.0/16 via 10.0.0.2 from 10.0.0.5, out through va.
    let attribute = |kind: u16, value: &[u8]| {
        let mut out = (4 + value.len() as u16).to_le_bytes().to_vec();
        out.extend(kind.to_le_bytes());
        out.extend(value);
        out
    };
    let mut route = vec![2, 16, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
    route.extend(attribute(1, &[10, 9, 0, 0]));
    route.extend(attribute(5, &[10, 0, 0, 2]));
    route.extend(attribute(4, &1000u32.to_le_bytes()));
    route.extend(attribute(7, &[10, 0, 0, 5]));
    let netlink = f.ret(41, [16, 3, 0, 0, 0, 0]);
    let len = netlink_request(f, DATA, 24, 0x605, 1, &route);
    assert_eq!(f.ret(44, [netlink, DATA, len, 0, 0, 0]), len);
    assert_eq!(netlink_replies(f, netlink)[0].4[..4], [0; 4]);
    let mut far = [0u8; 16];
    far[0] = 2;
    far[2..4].copy_from_slice(&9u16.to_be_bytes());
    far[4..8].copy_from_slice(&[10, 9, 0, 5]);
    f.mem.write(GuestAddr(DATA + 0x500), &far).unwrap();
    let source = |f: &mut Fixture, dont_route: i32| {
        let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
        f.mem
            .write(GuestAddr(DATA + 0x280), &1000i32.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [udp, 1, 62, DATA + 0x280, 4, 0]), 0);
        f.mem
            .write(GuestAddr(DATA + 0x280), &dont_route.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [udp, 1, 5, DATA + 0x280, 4, 0]), 0);
        assert_eq!(f.ret(42, [udp, DATA + 0x500, 16, 0, 0, 0]), 0);
        f.mem
            .write(GuestAddr(DATA + 0x5c0), &16u32.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(51, [udp, DATA + 0x580, DATA + 0x5c0, 0, 0, 0]), 0);
        let mut name = [0u8; 16];
        f.mem.read(GuestAddr(DATA + 0x580), &mut name).unwrap();
        [name[4], name[5], name[6], name[7]]
    };
    assert_eq!(source(f, 0), [10, 0, 0, 5]);
    assert_eq!(source(f, 1), [10, 0, 0, 1]);
}

/// A network namespace with `lo` up and 2001:db8:9::/64 through it, a
/// rejecting route, the address [2001:db8:9::5]:7 at `DATA + 0x600` and a 1
/// at `DATA + 0x300`; with its route netlink socket.
fn rejecting_route() -> (Fixture, u64) {
    let mut f = Fixture::new();
    f.host.now.store(PathLost::START, Ordering::SeqCst);
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    interface_request(&f, DATA + 0x400, b"lo", 1);
    let udp = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(f.ret(16, [udp, 0x8914, DATA + 0x400, 0, 0, 0]), 0);
    // 2001:db8:9::/64 dev lo.
    let ctl = f.ret(41, [16, 3, 0, 0, 0, 0]);
    let mut route = vec![10, 64, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
    route.extend([20, 0, 1, 0, 0x20, 1, 0x0d, 0xb8, 0, 9]);
    route.extend([0; 10]);
    route.extend([8, 0, 4, 0, 1, 0, 0, 0]);
    let len = netlink_request(&f, DATA, 24, 0x605, 1, &route);
    assert_eq!(f.ret(44, [ctl, DATA, len, 0, 0, 0]), len);
    let acks = netlink_replies(&mut f, ctl);
    assert_eq!(acks.len(), 1);
    assert_eq!(acks[0].4[..4], [0; 4]);
    // [2001:db8:9::5]:7.
    let mut name = vec![10, 0, 0, 7, 0, 0, 0, 0, 0x20, 1, 0x0d, 0xb8, 0, 9];
    name.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0]);
    f.mem.write(GuestAddr(DATA + 0x600), &name).unwrap();
    f.mem
        .write(GuestAddr(DATA + 0x300), &1u32.to_le_bytes())
        .unwrap();
    (f, ctl)
}
/// Runs what is due `millis` after [`PathLost::START`].
fn at_millis(f: &Fixture, millis: u64) {
    let now = PathLost::START + millis * 1_000_000;
    f.host.now.store(now, Ordering::SeqCst);
    let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
    deadlines.run(|| Some(now));
}

/// In a new network namespace an IPv6 route through `lo` is a rejecting
/// one (`fib6_is_reject`): a datagram into it is sent and dropped, and
/// ICMPv6's no route comes back, the pending error only of a socket that
/// asks for errors (`udpv6_err`); a connection keeps it as its soft error,
/// which `SO_ERROR` takes once, and fails with it as its SYN is sent again
/// a second later (`tcp_v6_err`).
#[test]
fn an_ipv6_route_through_lo_drops_what_it_takes_and_answers_no_route() {
    let (mut f, _) = rejecting_route();
    let send = |f: &mut Fixture, fd: u64| f.ret(44, [fd, DATA + 0x400, 2, 0, DATA + 0x600, 28]);
    let plain = f.ret(41, [10, 2, 0, 0, 0, 0]);
    assert_eq!(send(&mut f, plain), 2);
    assert_eq!(int_option(&mut f, plain, 1, 4).1, 0);
    let asking = f.ret(41, [10, 2, 0, 0, 0, 0]);
    assert_eq!(f.ret(54, [asking, 41, 25, DATA + 0x300, 4, 0]), 0);
    assert_eq!(send(&mut f, asking), 2);
    assert_eq!(int_option(&mut f, asking, 1, 4).1, 101);
    assert_eq!(int_option(&mut f, asking, 1, 4).1, 0);
    let tcp = f.ret(41, [10, 0x801, 0, 0, 0, 0]);
    assert_eq!(
        f.ret(42, [tcp, DATA + 0x600, 28, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    assert_eq!(int_option(&mut f, tcp, 1, 4).1, 101);
    assert_eq!(int_option(&mut f, tcp, 1, 4).1, 0);
    at_millis(&f, 900);
    assert_eq!(
        f.ret(42, [tcp, DATA + 0x600, 28, 0, 0, 0]),
        Errno(114).to_syscall_return()
    );
    at_millis(&f, 1000);
    assert_eq!(int_option(&mut f, tcp, 1, 4).1, 101);
}

/// A connection into a rejecting route looks at its `IPV6_MINHOPCOUNT` as
/// each error comes: one that refuses the first and takes the next fails
/// with that, and one that takes the first alone keeps it as its soft error
/// and tries on. A disconnect leaves the soft error, after `ECONNRESET`.
#[test]
fn a_rejected_connection_takes_errors_by_its_hop_count_at_each_try() {
    let (mut f, _) = rejecting_route();
    f.mem
        .write(GuestAddr(DATA + 0x304), &255u32.to_le_bytes())
        .unwrap();
    f.mem
        .write(GuestAddr(DATA + 0x308), &0u32.to_le_bytes())
        .unwrap();
    let least = |f: &mut Fixture, fd: u64, at: u64| f.ret(54, [fd, 41, 73, DATA + at, 4, 0]);
    let error = |f: &mut Fixture, fd: u64| int_option(f, fd, 1, 4).1;
    let [heard, unheard, gone] = [(); 3].map(|()| f.ret(41, [10, 0x801, 0, 0, 0, 0]));
    assert_eq!(least(&mut f, heard, 0x304), 0);
    for fd in [heard, unheard, gone] {
        assert_eq!(
            f.ret(42, [fd, DATA + 0x600, 28, 0, 0, 0]),
            Errno(115).to_syscall_return()
        );
    }
    assert_eq!(least(&mut f, heard, 0x308), 0);
    assert_eq!(least(&mut f, unheard, 0x304), 0);
    // connect to AF_UNSPEC.
    f.mem.write(GuestAddr(DATA + 0x700), &[0; 16]).unwrap();
    assert_eq!(f.ret(42, [gone, DATA + 0x700, 16, 0, 0, 0]), 0);
    assert_eq!([error(&mut f, gone), error(&mut f, gone)], [104, 101]);
    assert_eq!(error(&mut f, gone), 0);
    at_millis(&f, 1000);
    assert_eq!([error(&mut f, heard), error(&mut f, heard)], [101, 0]);
    assert_eq!([error(&mut f, unheard), error(&mut f, unheard)], [101, 0]);
    at_millis(&f, 2500);
    let again = |f: &mut Fixture| f.ret(42, [unheard, DATA + 0x600, 28, 0, 0, 0]);
    assert_eq!(again(&mut f), Errno(114).to_syscall_return());
    // It takes the one at 3 seconds.
    assert_eq!(least(&mut f, unheard, 0x308), 0);
    at_millis(&f, 3000);
    assert_eq!([error(&mut f, unheard), error(&mut f, unheard)], [101, 0]);
}

/// A disconnect leaves `ECONNRESET` pending on a socket that was connected,
/// whichever side had closed, but not once both had.
#[test]
fn a_disconnected_connection_has_a_reset_pending_unless_both_sides_closed() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 8);
    f.mem.write(GuestAddr(DATA + 0x700), &[0; 16]).unwrap();
    for (own, peer, pending) in [
        (false, false, 104),
        (false, true, 104),
        (true, false, 104),
        (true, true, 0),
    ] {
        let client = loopback_client(&mut f, port);
        let accepted = f.ret(43, [listener, 0, 0, 0, 0, 0]);
        if own {
            assert_eq!(f.ret(48, [client, 1, 0, 0, 0, 0]), 0);
        }
        if peer {
            assert_eq!(f.ret(3, [accepted, 0, 0, 0, 0, 0]), 0);
        }
        assert_eq!(f.ret(42, [client, DATA + 0x700, 16, 0, 0, 0]), 0);
        assert_eq!(int_option(&mut f, client, 1, 4).1, pending, "{own} {peer}");
        assert_eq!(int_option(&mut f, client, 1, 4).1, 0);
    }
}

/// No IPv6 route goes through a gateway that a rejecting route takes:
/// `EHOSTUNREACH`, as for one no route takes.
#[test]
fn a_gateway_behind_a_rejecting_route_is_unreachable() {
    let (mut f, ctl) = rejecting_route();
    // 2001:db8:a::/64 via 2001:db8:9::1 dev lo.
    let mut route = vec![10, 64, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0];
    route.extend([20, 0, 1, 0, 0x20, 1, 0x0d, 0xb8, 0, 10]);
    route.extend([0; 10]);
    route.extend([20, 0, 5, 0, 0x20, 1, 0x0d, 0xb8, 0, 9]);
    route.extend([0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    route.extend([8, 0, 4, 0, 1, 0, 0, 0]);
    let len = netlink_request(&f, DATA, 24, 0x605, 2, &route);
    assert_eq!(f.ret(44, [ctl, DATA, len, 0, 0, 0]), len);
    let acks = netlink_replies(&mut f, ctl);
    assert_eq!(acks[0].4[..4], (-113i32).to_le_bytes());
}

/// A connection whose peer's address goes loses what it sends, as Linux's
/// does, which the peer drops (`ip_route_input_slow` with forwarding off),
/// and times out at its user timeout with `ETIMEDOUT`, the peer having had
/// nothing.
#[test]
fn a_connection_whose_peer_address_goes_times_out() {
    let mut p = PathLost::new();
    p.peer(false);
    p.write(4);
    p.at(2400);
    assert_eq!(p.error(), 0);
    p.at(3000);
    assert_eq!(p.error(), 110);
    assert_eq!(p.read(), Errno(11).to_syscall_return());
}

/// Its route gone after what it sent was lost, the retransmission is not
/// sent, and leaves the route lookup's error (`inet_sk_rebuild_header`),
/// which the timeout gives in place of `ETIMEDOUT` (`tcp_write_err`).
#[test]
fn a_connection_whose_route_goes_times_out_with_the_route_error() {
    let mut p = PathLost::new();
    p.peer(false);
    p.write(4);
    p.at(300);
    p.own(false);
    p.at(3000);
    assert_eq!(p.error(), 101);
}

/// A retransmission that finds no route adds nothing to what was sent or
/// sent again, as Linux's `__tcp_retransmit_skb` looks the route up again
/// (`rebuild_header`) before it counts, and returns when that fails; only
/// the timer's own count of tries (`icsk_retransmits`) goes on.
#[test]
fn a_retransmission_with_no_route_is_not_counted() {
    let mut p = PathLost::new();
    p.peer(false);
    p.write(4);
    p.at(300);
    p.own(false);
    let counts = p.sent_counts();
    let tries = p.info_byte(2);
    p.at(2000);
    assert!(p.info_byte(2) > tries, "no retransmission was tried");
    assert_eq!(p.sent_counts(), counts);
}

/// The paths come back before the timeout: the next retransmission comes,
/// the peer reads it, and its acknowledgement clears the route's error, so
/// that the next timeout is `ETIMEDOUT` again.
#[test]
fn a_connection_whose_path_comes_back_goes_on() {
    let mut p = PathLost::new();
    p.peer(false);
    p.write(4);
    p.at(300);
    p.own(false);
    p.at(1000);
    p.own(true);
    p.peer(true);
    p.at(1700);
    assert_eq!(p.error(), 0);
    assert_eq!(p.read(), 4);
    p.peer(false);
    p.write(4);
    p.at(1700 + 6000);
    assert_eq!(p.error(), 110);
}

/// Letting the namespaces of connections that cross them go, on several
/// threads at once: a look at the crossings, which any change of a
/// namespace starts, may hold the last reference to another thread's
/// namespace for a moment, and letting it go tells netlink of it, which
/// looks again from inside that look. It must not wait on itself.
#[test]
fn letting_crossings_namespaces_go_does_not_wait_on_itself() {
    let (done, finished) = std::sync::mpsc::channel();
    for _ in 0..4 {
        let done = done.clone();
        std::thread::spawn(move || {
            for _ in 0..8 {
                let mut p = PathLost::new();
                p.peer(false);
                p.write(4);
                p.at(3000);
                assert_eq!(p.error(), 110);
                drop(p);
            }
            done.send(()).unwrap();
        });
    }
    for _ in 0..4 {
        assert!(
            finished
                .recv_timeout(std::time::Duration::from_secs(60))
                .is_ok(),
            "the namespaces did not go"
        );
    }
}

/// A neighbour entry that changes under a connection is looked at again:
/// once A's neighbour 10.0.0.2 is replaced (`NLM_F_REPLACE`) by a
/// permanent one at 02:00:00:00:00:09, which is not vb, the segments go to
/// an address vb does not take, and the write times out.
#[test]
fn a_connection_whose_neighbour_changes_times_out() {
    let mut p = PathLost::new();
    enter(&mut p.f, p.ns_a);
    let route = p.f.ret(41, [16, 3, 0, 0, 0, 0]);
    let mut neighbour = vec![2, 0, 0, 0];
    neighbour.extend(1000i32.to_le_bytes());
    neighbour.extend([0x80, 0, 0, 0]);
    neighbour.extend([8, 0, 1, 0, 10, 0, 0, 2]);
    neighbour.extend([10, 0, 2, 0, 2, 0, 0, 0, 0, 9, 0, 0]);
    // `NLM_F_REQUEST`, `NLM_F_ACK`, `NLM_F_REPLACE` and `NLM_F_CREATE`.
    let len = netlink_request(&p.f, DATA, 28, 0x505, 1, &neighbour);
    assert_eq!(p.f.ret(44, [route, DATA, len, 0, 0, 0]), len);
    assert_eq!(netlink_replies(&mut p.f, route)[0].4[..4], [0; 4]);
    p.write(4);
    p.at(2400);
    assert_eq!(p.error(), 0);
    p.at(3000);
    assert_eq!(p.error(), 110);
    assert_eq!(p.read(), Errno(11).to_syscall_return());
}

impl PathLost {
    /// The client's `tcp_info` byte at `at`: 2 `tcpi_retransmits`, 3
    /// `tcpi_probes`, 4 `tcpi_backoff`.
    fn info_byte(&mut self, at: usize) -> u8 {
        self.info(at, 1) as u8
    }
    /// The client's `tcp_info` field of `len` bytes at `at`.
    fn info(&mut self, at: usize, len: usize) -> u64 {
        let ns = self.ns_a;
        enter(&mut self.f, ns);
        self.f
            .mem
            .write(GuestAddr(DATA + 0x900), &232u32.to_le_bytes())
            .unwrap();
        let client = self.client;
        assert_eq!(
            self.f
                .ret(55, [client, 6, 11, DATA + 0xa00, DATA + 0x900, 0]),
            0
        );
        let mut bytes = [0u8; 8];
        self.f
            .mem
            .read(GuestAddr(DATA + 0xa00 + at as u64), &mut bytes[..len])
            .unwrap();
        u64::from_le_bytes(bytes)
    }
    /// The client's `tcpi_segs_out`, `tcpi_data_segs_out`, `tcpi_bytes_sent`
    /// and `tcpi_total_retrans`.
    fn sent_counts(&mut self) -> [u64; 4] {
        [
            self.info(136, 4),
            self.info(156, 4),
            self.info(200, 8),
            self.info(100, 4),
        ]
    }
}

/// What a connection writes after its route has gone is not sent, as
/// Linux's `tcp_write_xmit` stops at a transmission that fails: the probe
/// timer tries it again, counting its probes and backing off, and the
/// connection ends at its user timeout with `ETIMEDOUT`, as the failed
/// first send leaves no soft error.
#[test]
fn a_write_with_no_route_probes_and_times_out() {
    let mut p = PathLost::new();
    p.own(false);
    p.write(4);
    assert_eq!(p.info_byte(2), 0);
    p.at(1000);
    assert!(p.info_byte(3) >= 1, "no probe");
    assert_eq!(p.info_byte(3), p.info_byte(4));
    assert_eq!(p.info_byte(2), 0);
    assert_eq!(p.error(), 0);
    p.at(5000);
    assert_eq!(p.error(), 110);
    assert_eq!(p.read(), Errno(11).to_syscall_return());
}

/// A segment that finds no route is counted each time it is tried, as
/// Linux counts it in `__tcp_transmit_skb` before `ip_queue_xmit` looks up
/// its route: at the write, then at each probe. It is not a retransmission.
#[test]
fn a_write_with_no_route_counts_each_try() {
    let mut p = PathLost::new();
    let before = p.sent_counts();
    p.own(false);
    p.write(4);
    let [segs, data, bytes, retrans] = p.sent_counts();
    assert_eq!(
        [segs, data, bytes, retrans],
        [before[0] + 1, before[1] + 1, before[2] + 4, before[3]]
    );
    p.at(1000);
    let probes = u64::from(p.info_byte(3));
    assert!(probes >= 1, "no probe");
    assert_eq!(
        p.sent_counts(),
        [segs + probes, data + probes, bytes + 4 * probes, retrans]
    );
}

/// The same write goes once the route comes back, at the next probe, and
/// the probes stop.
#[test]
fn a_write_with_no_route_goes_once_the_route_comes_back() {
    let mut p = PathLost::new();
    p.own(false);
    p.write(4);
    p.at(1000);
    assert!(p.info_byte(3) >= 1, "no probe");
    p.own(true);
    p.at(4000);
    assert_eq!(p.error(), 0);
    assert_eq!(p.read(), 4);
    assert_eq!(p.info_byte(3), 0);
}
/// An epoll lists listening `AF_UNIX` sockets in the order connections
/// first came to them, as Linux's ready list does, not by descriptor.
#[test]
fn an_epoll_lists_unix_listeners_in_the_order_connections_first_came() {
    const IN: u32 = 1;
    let mut f = Fixture::new();
    let address = |f: &mut Fixture, name: u8| {
        f.mem
            .write(GuestAddr(DATA + 128), &[1, 0, 0, name])
            .unwrap();
    };
    let listener = |f: &mut Fixture, name: u8| {
        let fd = f.ret(41, [1, 1, 0, 0, 0, 0]);
        address(f, name);
        assert_eq!(f.ret(49, [fd, DATA + 128, 4, 0, 0, 0]), 0);
        assert_eq!(f.ret(50, [fd, 8, 0, 0, 0, 0]), 0);
        fd
    };
    let connect = |f: &mut Fixture, name: u8| {
        let fd = f.ret(41, [1, 1, 0, 0, 0, 0]);
        address(f, name);
        assert_eq!(f.ret(42, [fd, DATA + 128, 4, 0, 0, 0]), 0);
    };
    let (a, b) = (listener(&mut f, b'a'), listener(&mut f, b'b'));
    let e = f.epoll();
    assert_eq!(f.add(e, a, IN, 1), 0);
    assert_eq!(f.add(e, b, IN, 2), 0);
    connect(&mut f, b'b');
    connect(&mut f, b'a');
    connect(&mut f, b'b');
    assert_eq!(f.poll(e, 0), 2);
    let second = f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
    assert_eq!((f.data(), second), (2, 1));
}

/// An epoll lists a signal file at the signal that woke it, as Linux's
/// `signalfd_notify` wakes its waiters as the signal is sent, so before an
/// eventfd written after it, not by descriptor.
#[test]
fn an_epoll_lists_a_signal_file_at_the_signal_that_woke_it() {
    const IN: u32 = 1;
    const SIGUSR1: u64 = 10;
    let mut f = Fixture::new();
    let a = f.event(0);
    let set = 1u64 << (SIGUSR1 - 1);
    f.mem.write_u64(GuestAddr(DATA + 128), set).unwrap();
    assert_eq!(f.ret(14, [0, DATA + 128, 0, 8, 0, 0]), 0); // SIG_BLOCK
    let s = f.ret(289, [-1i64 as u64, DATA + 128, 8, 0, 0, 0]);
    let e = f.epoll();
    assert_eq!(f.add(e, a, IN, 1), 0);
    assert_eq!(f.add(e, s, IN, 2), 0);
    let pid = f.ret(39, [0; 6]);
    assert_eq!(f.ret(62, [pid, SIGUSR1, 0, 0, 0, 0]), 0);
    assert_eq!(f.put(a, 1), 8);
    assert_eq!(f.poll(e, 0), 2);
    let second = f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
    assert_eq!((f.data(), second), (2, 1));
}

/// The signal files of a process stand in one queue, as on Linux
/// (`signalfd_wqh`): a signal, or a new mask of one, wakes them all, the one
/// added last first, and an edge-triggered epoll reports each whose own
/// signals are pending again.
#[test]
fn a_new_mask_of_one_signal_file_wakes_them_all_the_last_first() {
    const IN: u32 = 1;
    const ET: u32 = 1 << 31;
    const SIGUSR1: u64 = 10;
    let mut f = Fixture::new();
    let set = 1u64 << (SIGUSR1 - 1);
    f.mem.write_u64(GuestAddr(DATA + 128), set).unwrap();
    assert_eq!(f.ret(14, [0, DATA + 128, 0, 8, 0, 0]), 0); // SIG_BLOCK
    let [a, b] = [(); 2].map(|()| f.ret(289, [-1i64 as u64, DATA + 128, 8, 0, 0, 0]));
    let e = f.epoll();
    assert_eq!(f.add(e, a, IN | ET, 1), 0);
    assert_eq!(f.add(e, b, IN | ET, 2), 0);
    assert_eq!(f.poll(e, 0), 0);
    let pid = f.ret(39, [0; 6]);
    assert_eq!(f.ret(62, [pid, SIGUSR1, 0, 0, 0, 0]), 0);
    let second = |f: &Fixture| f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
    assert_eq!(f.poll(e, 0), 2);
    assert_eq!((f.data(), second(&f)), (2, 1));
    assert_eq!(f.poll(e, 0), 0);
    let hub = Arc::clone(&f.kernel.files.readiness);
    let before = hub.token.value();
    assert_eq!(f.ret(289, [a, DATA + 128, 8, 0, 0, 0]), a);
    assert_ne!(hub.token.value(), before);
    assert_eq!(f.poll(e, 0), 2);
    assert_eq!((f.data(), second(&f)), (2, 1));
    assert_eq!(f.poll(e, 0), 0);
}

/// A signal file's mask changed through `signalfd4` wakes it, as Linux
/// wakes `signalfd_wqh`, and a later signal leaves it where the first one
/// put it.
#[test]
fn an_epoll_lists_a_signal_file_at_its_first_wake_and_at_a_mask_change() {
    const IN: u32 = 1;
    const SIGUSR1: u64 = 10;
    const SIGUSR2: u64 = 12;
    const SIGRTMIN: u64 = 34;
    let mut f = Fixture::new();
    let a = f.event(0);
    let blocked = [SIGUSR1, SIGUSR2, SIGRTMIN]
        .iter()
        .fold(0u64, |s, n| s | 1 << (n - 1));
    f.mem.write_u64(GuestAddr(DATA + 128), blocked).unwrap();
    assert_eq!(f.ret(14, [0, DATA + 128, 0, 8, 0, 0]), 0); // SIG_BLOCK
    let mask = |f: &mut Fixture, set: u64| f.mem.write_u64(GuestAddr(DATA + 136), set).unwrap();
    mask(&mut f, 1 << (SIGRTMIN - 1));
    let s = f.ret(289, [-1i64 as u64, DATA + 136, 8, 0, 0, 0]);
    let e = f.epoll();
    assert_eq!(f.add(e, a, IN, 1), 0);
    assert_eq!(f.add(e, s, IN, 2), 0);
    let pid = f.ret(39, [0; 6]);
    // Queued twice: the second signal does not move the file.
    let queue = |f: &mut Fixture| assert_eq!(f.ret(62, [pid, SIGRTMIN, 0, 0, 0, 0]), 0);
    queue(&mut f);
    assert_eq!(f.put(a, 1), 8);
    queue(&mut f);
    assert_eq!(f.poll(e, 0), 2);
    let second = |f: &Fixture| f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
    assert_eq!((f.data(), second(&f)), (2, 1));
    // Emptied, the files leave the list.
    let mut info = [0u8; 256];
    assert_eq!(f.ret(0, [s, DATA + 256, 256, 0, 0, 0]), 256);
    f.mem.read(GuestAddr(DATA + 256), &mut info).unwrap();
    assert_eq!(f.ret(0, [a, DATA + 32, 8, 0, 0, 0]), 8);
    // SIGUSR2 is pending but not taken; the mask comes to take it, and an
    // eventfd is written after.
    assert_eq!(f.ret(62, [pid, SIGUSR2, 0, 0, 0, 0]), 0);
    assert_eq!(f.poll(e, 0), 0);
    mask(&mut f, 1 << (SIGUSR2 - 1));
    assert_eq!(f.ret(289, [s, DATA + 136, 8, 0, 0, 0]), s);
    assert_eq!(f.put(a, 1), 8);
    assert_eq!(f.poll(e, 0), 2);
    assert_eq!((f.data(), second(&f)), (2, 1));
}

/// An epoll lists a timerfd at its expiry, as Linux's timer callback wakes
/// it then, so before an eventfd written after the deadline even when the
/// epoll first looks at both later, and not by descriptor.
#[test]
fn an_epoll_lists_a_timerfd_at_its_deadline() {
    const IN: u32 = 1;
    let mut f = Fixture::new();
    f.host.now.store(1_000_000_000, Ordering::SeqCst);
    let a = f.event(0);
    let t = f.ret(283, [1, 0, 0, 0, 0, 0]); // timerfd_create(CLOCK_MONOTONIC)
    // Due in 1000 ns, once.
    for (i, word) in [0u64, 0, 0, 1000].into_iter().enumerate() {
        f.mem
            .write_u64(GuestAddr(DATA + 128 + 8 * i as u64), word)
            .unwrap();
    }
    assert_eq!(f.ret(286, [t, 0, DATA + 128, 0, 0, 0]), 0);
    let e = f.epoll();
    assert_eq!(f.add(e, a, IN, 1), 0);
    assert_eq!(f.add(e, t, IN, 2), 0);
    // The timer expires, and the eventfd is written after.
    f.host.now.store(1_000_002_000, Ordering::SeqCst);
    assert_eq!(f.put(a, 1), 8);
    assert_eq!(f.poll(e, 0), 2);
    let second = f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
    assert_eq!((f.data(), second), (2, 1));
}

/// A `CLOCK_REALTIME` timerfd's expiry is placed on the monotonic clock by
/// how far the realtime clock was ahead, so it still comes before an
/// eventfd written after its deadline.
#[test]
fn an_epoll_lists_a_realtime_timerfd_at_its_deadline_on_the_monotonic_clock() {
    const IN: u32 = 1;
    let mut f = Fixture::new();
    f.host.now.store(1_000_000_000, Ordering::SeqCst);
    f.host.realtime_ahead.store(5_000_000_000, Ordering::SeqCst);
    let a = f.event(0);
    let t = f.ret(283, [0, 0, 0, 0, 0, 0]); // timerfd_create(CLOCK_REALTIME)
    // Due in 1000 ns, once.
    for (i, word) in [0u64, 0, 0, 1000].into_iter().enumerate() {
        f.mem
            .write_u64(GuestAddr(DATA + 128 + 8 * i as u64), word)
            .unwrap();
    }
    assert_eq!(f.ret(286, [t, 0, DATA + 128, 0, 0, 0]), 0);
    let e = f.epoll();
    assert_eq!(f.add(e, a, IN, 1), 0);
    assert_eq!(f.add(e, t, IN, 2), 0);
    f.host.now.store(1_000_002_000, Ordering::SeqCst);
    assert_eq!(f.put(a, 1), 8);
    assert_eq!(f.poll(e, 0), 2);
    let second = f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
    assert_eq!((f.data(), second), (2, 1));
}

/// Writes a loopback `sockaddr_in` for `port` at `DATA + 128`.
fn loopback_address(f: &mut Fixture, port: u16) {
    let mut address = [0u8; 16];
    address[0] = 2; // AF_INET
    address[2..4].copy_from_slice(&port.to_be_bytes());
    address[4..8].copy_from_slice(&[127, 0, 0, 1]);
    f.mem.write(GuestAddr(DATA + 128), &address).unwrap();
}

/// An epoll lists listening TCP sockets in the order connections first came
/// to them, as Linux's `sk_data_ready` of a listener wakes it, not by
/// descriptor.
#[test]
fn an_epoll_lists_tcp_listeners_in_the_order_connections_first_came() {
    const IN: u32 = 1;
    let mut f = network_fixture(&["127.0.0.1:80"]);
    let listener = |f: &mut Fixture, port: u16| {
        let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
        loopback_address(f, port);
        assert_eq!(f.ret(49, [fd, DATA + 128, 16, 0, 0, 0]), 0);
        assert_eq!(f.ret(50, [fd, 8, 0, 0, 0, 0]), 0);
        fd
    };
    let connect = |f: &mut Fixture, port: u16| {
        let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
        loopback_address(f, port);
        assert_eq!(f.ret(42, [fd, DATA + 128, 16, 0, 0, 0]), 0);
    };
    let (a, b) = (listener(&mut f, 7001), listener(&mut f, 7002));
    let e = f.epoll();
    assert_eq!(f.add(e, a, IN, 1), 0);
    assert_eq!(f.add(e, b, IN, 2), 0);
    connect(&mut f, 7002);
    connect(&mut f, 7001);
    connect(&mut f, 7002);
    assert_eq!(f.poll(e, 0), 2);
    let second = f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
    assert_eq!((f.data(), second), (2, 1));
}

/// An epoll lists UDP sockets in the order datagrams first came to them,
/// and accepted TCP connections in the order bytes first came, as Linux's
/// `sk_data_ready` wakes each, not by descriptor.
#[test]
fn an_epoll_lists_udp_and_tcp_sockets_in_the_order_data_first_came() {
    const IN: u32 = 1;
    let mut f = network_fixture(&["127.0.0.1:80"]);
    let udp = |f: &mut Fixture, port: u16| {
        let fd = f.ret(41, [2, 2, 0, 0, 0, 0]);
        loopback_address(f, port);
        assert_eq!(f.ret(49, [fd, DATA + 128, 16, 0, 0, 0]), 0);
        fd
    };
    let (a, b, sender) = (udp(&mut f, 7011), udp(&mut f, 7012), udp(&mut f, 7013));
    let send = |f: &mut Fixture, port: u16| {
        loopback_address(f, port);
        assert_eq!(f.ret(44, [sender, DATA, 1, 0, DATA + 128, 16]), 1);
    };
    let e = f.epoll();
    assert_eq!(f.add(e, a, IN, 1), 0);
    assert_eq!(f.add(e, b, IN, 2), 0);
    send(&mut f, 7012);
    send(&mut f, 7011);
    send(&mut f, 7012);
    assert_eq!(f.poll(e, 0), 2);
    let second = f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
    assert_eq!((f.data(), second), (2, 1));

    // Two connections to one listener, accepted, and written to the second
    // first.
    let listener = f.ret(41, [2, 1, 0, 0, 0, 0]);
    loopback_address(&mut f, 7021);
    assert_eq!(f.ret(49, [listener, DATA + 128, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 8, 0, 0, 0, 0]), 0);
    let mut clients = Vec::new();
    let mut accepted = Vec::new();
    for _ in 0..2 {
        let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
        loopback_address(&mut f, 7021);
        assert_eq!(f.ret(42, [fd, DATA + 128, 16, 0, 0, 0]), 0);
        clients.push(fd);
        accepted.push(f.ret(43, [listener, 0, 0, 0, 0, 0]));
    }
    let e = f.epoll();
    assert_eq!(f.add(e, accepted[0], IN, 1), 0);
    assert_eq!(f.add(e, accepted[1], IN, 2), 0);
    for i in [1, 0, 1] {
        assert_eq!(f.ret(1, [clients[i], DATA, 1, 0, 0, 0]), 1);
    }
    assert_eq!(f.poll(e, 0), 2);
    let second = f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
    assert_eq!((f.data(), second), (2, 1));
}

/// An epoll that watches TCP connections for output only, edge-triggered,
/// reports them at their peers' ends, in the order they came, as Linux's
/// `tcp_fin` wakes every waiter with no key (`sk_state_change`) and the
/// connection is still writable then.
#[test]
fn an_epoll_watching_for_output_lists_tcp_connections_at_their_peers_ends() {
    const OUT: u32 = 4;
    const ET: u32 = 1 << 31;
    let mut f = network_fixture(&["127.0.0.1:80"]);
    let listener = f.ret(41, [2, 1, 0, 0, 0, 0]);
    loopback_address(&mut f, 7031);
    assert_eq!(f.ret(49, [listener, DATA + 128, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(50, [listener, 8, 0, 0, 0, 0]), 0);
    let mut clients = Vec::new();
    let mut accepted = Vec::new();
    for _ in 0..2 {
        let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
        loopback_address(&mut f, 7031);
        assert_eq!(f.ret(42, [fd, DATA + 128, 16, 0, 0, 0]), 0);
        clients.push(fd);
        accepted.push(f.ret(43, [listener, 0, 0, 0, 0, 0]));
    }
    let e = f.epoll();
    assert_eq!(f.add(e, accepted[0], OUT | ET, 1), 0);
    assert_eq!(f.add(e, accepted[1], OUT | ET, 2), 0);
    // Both writable at once; the edge is taken.
    assert_eq!(f.poll(e, 0), 2);
    assert_eq!(f.poll(e, 0), 0);
    for i in [1, 0] {
        assert_eq!(f.ret(48, [clients[i], 1, 0, 0, 0, 0]), 0); // SHUT_WR
    }
    assert_eq!(f.poll(e, 0), 2);
    let second = f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
    assert_eq!((f.data(), second), (2, 1));
    // The end is one edge.
    assert_eq!(f.poll(e, 0), 0);
}

/// The `SIGIO` an `O_ASYNC` loopback socket gets for room comes once a poll
/// found none, and a send forgets that (`tcp_sendmsg_locked` clears
/// `SOCKWQ_ASYNC_NOSPACE`): corked under its low-water mark, two writes of
/// a segment each go and bring none, nor does the rest going uncorked.
#[test]
fn a_send_forgets_that_a_poll_found_no_room() {
    let mut f = network_fixture(&[]);
    f.thread.state.signal_mask = 1 << 39;
    let call = |f: &mut Fixture, number: u64, given: &[u64]| {
        let mut args = [0; 6];
        args[..given.len()].copy_from_slice(given);
        f.ret(number, args)
    };
    let room_signals = |f: &Fixture| {
        std::iter::from_fn(|| f.kernel.group.take_process_signal(1 << 39))
            .filter_map(|signal| signal.queued)
            .map(|info| i32::from_le_bytes(info[8..12].try_into().unwrap()))
            .filter(|&code| code == 2)
            .count()
    };
    let tcp_option = |f: &mut Fixture, fd: u64, name: u64, value: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &value.to_le_bytes())
            .unwrap();
        call(f, 54, &[fd, 6, name, DATA + 0x200, 4])
    };
    let (listener, port) = loopback_listener(&mut f, 8);
    let client = loopback_client(&mut f, port);
    let _server = call(&mut f, 43, &[listener]);
    // `tcpi_snd_mss`, from `TCP_INFO`.
    f.mem
        .write(GuestAddr(DATA + 0x208), &232u32.to_le_bytes())
        .unwrap();
    assert_eq!(
        call(&mut f, 55, &[client, 6, 11, DATA + 0x300, DATA + 0x208]),
        0
    );
    let mut raw = [0; 4];
    f.mem.read(GuestAddr(DATA + 0x310), &mut raw).unwrap();
    let segment = u64::from(u32::from_le_bytes(raw));
    assert!(segment > 1000, "{segment}");
    // Signal 40 to this process for its I/O.
    assert_eq!(call(&mut f, 72, &[client, 8, 1]), 0);
    assert_eq!(call(&mut f, 72, &[client, 10, 40]), 0);
    assert_eq!(call(&mut f, 72, &[client, 4, 0o20000 | 0x800]), 0);
    // Corked, 200 bytes stay; at a mark of 250 the socket is not writable,
    // which a poll finds.
    assert_eq!(tcp_option(&mut f, client, 25, 250), 0);
    assert_eq!(tcp_option(&mut f, client, 3, 1), 0);
    assert_eq!(call(&mut f, 44, &[client, DATA, 200, 0x40]), 200);
    assert_eq!(readable(&mut f, client) & crate::events::OUT, 0);
    room_signals(&f);
    // Two writes of a segment each, from one buffer of 4096 bytes again
    // and again (`writev`): each fills a segment, which goes, and leaves
    // more than half the mark behind it.
    f.mem.write(GuestAddr(DATA + 0x1000), &[7u8; 4096]).unwrap();
    let mut iovecs = Vec::new();
    let mut left = segment;
    while left > 0 {
        let piece = left.min(4096);
        iovecs.extend_from_slice(&(DATA + 0x1000).to_le_bytes());
        iovecs.extend_from_slice(&piece.to_le_bytes());
        left -= piece;
    }
    f.mem.write(GuestAddr(DATA + 0x2000), &iovecs).unwrap();
    let count = iovecs.len() as u64 / 16;
    for _ in 0..2 {
        assert_eq!(call(&mut f, 20, &[client, DATA + 0x2000, count]), segment);
    }
    assert_eq!(room_signals(&f), 0);
    // Uncorked, they go too.
    assert_eq!(tcp_option(&mut f, client, 3, 0), 0);
    assert_eq!(room_signals(&f), 0);
}

/// The `SIGIO` an `O_ASYNC` loopback socket gets for room waits for the
/// low-water mark (`sk_stream_write_space`): with a poll that found none,
/// bytes the peer's window lets go while twice what stays unsent reaches
/// the mark bring none, and the last of them one.
#[test]
fn an_async_loopback_socket_signals_room_below_its_low_water_mark() {
    let mut f = network_fixture(&[]);
    f.thread.state.signal_mask = 1 << 39;
    let call = |f: &mut Fixture, number: u64, given: &[u64]| {
        let mut args = [0; 6];
        args[..given.len()].copy_from_slice(given);
        f.ret(number, args)
    };
    let room_signals = |f: &Fixture| {
        std::iter::from_fn(|| f.kernel.group.take_process_signal(1 << 39))
            .filter_map(|signal| signal.queued)
            .map(|info| i32::from_le_bytes(info[8..12].try_into().unwrap()))
            .filter(|&code| code == 2)
            .count()
    };
    let option = |f: &mut Fixture, fd: u64, level: u64, name: u64, value: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &value.to_le_bytes())
            .unwrap();
        call(f, 54, &[fd, level, name, DATA + 0x200, 4])
    };
    let unsent = |f: &mut Fixture, fd: u64| {
        f.mem
            .write(GuestAddr(DATA + 0x208), &232u32.to_le_bytes())
            .unwrap();
        assert_eq!(call(f, 55, &[fd, 6, 11, DATA + 0x300, DATA + 0x208]), 0);
        let mut raw = [0; 4];
        f.mem.read(GuestAddr(DATA + 0x300 + 144), &mut raw).unwrap();
        u32::from_le_bytes(raw)
    };
    // The server's small receive buffer holds the client's bytes back.
    let (listener, port) = loopback_listener(&mut f, 8);
    assert_eq!(option(&mut f, listener, 1, 8, 2304), 0);
    let client = loopback_client(&mut f, port);
    let server = call(&mut f, 43, &[listener]);
    assert!(server < 1024, "{server:#x}");
    assert_eq!(option(&mut f, client, 6, 1, 1), 0);
    assert_eq!(call(&mut f, 72, &[client, 8, 1]), 0);
    assert_eq!(call(&mut f, 72, &[client, 10, 40]), 0);
    assert_eq!(call(&mut f, 72, &[client, 4, 0o20000 | 0x800]), 0);
    f.mem.write(GuestAddr(DATA + 0x1000), &[7u8; 4096]).unwrap();
    for _ in 0..2 {
        assert_eq!(call(&mut f, 44, &[client, DATA + 0x1000, 4096, 0x40]), 4096);
    }
    let held = unsent(&mut f, client);
    assert!(held > 1000, "{held}");
    // At a mark of 1000 the socket is not writable, which a poll finds.
    assert_eq!(option(&mut f, client, 6, 25, 1000), 0);
    assert_eq!(readable(&mut f, client) & crate::events::OUT, 0);
    room_signals(&f);
    // The server reads a little at a time, until its window lets some go:
    // more than half the mark stays behind.
    let mut left = held;
    for _ in 0..8 {
        assert!(call(&mut f, 0, &[server, DATA + 0x3000, 512]) > 0);
        left = unsent(&mut f, client);
        if left < held {
            break;
        }
    }
    assert!(left < held && left * 2 >= 1000, "{held} {left}");
    assert_eq!(room_signals(&f), 0);
    // It reads the rest, and the last bytes go.
    let mut read = 0;
    while unsent(&mut f, client) > 0 && read < 64 {
        call(&mut f, 0, &[server, DATA + 0x3000, 4096]);
        read += 1;
    }
    assert_eq!(unsent(&mut f, client), 0);
    assert_eq!(room_signals(&f), 1);
}

/// `TCP_NOTSENT_LOWAT` (`tcp_stream_memory_free`): a loopback socket reads
/// as writable only while twice what it has written and not sent is less
/// than the mark, its own or, while that is 0, its network namespace's
/// `tcp_notsent_lowat` (`UINT_MAX` there to begin with). Any value is kept,
/// a negative one read back as written.
#[test]
fn a_socket_with_bytes_held_is_writable_below_its_low_water_mark() {
    let mut f = network_fixture(&[]);
    let call = |f: &mut Fixture, number: u64, given: &[u64]| {
        let mut args = [0; 6];
        args[..given.len()].copy_from_slice(given);
        f.ret(number, args)
    };
    let option = |f: &mut Fixture, fd: u64, name: u64, value: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &value.to_le_bytes())
            .unwrap();
        call(f, 54, &[fd, 6, name, DATA + 0x200, 4])
    };
    let lowat = |f: &mut Fixture, fd: u64| {
        f.mem
            .write(GuestAddr(DATA + 0x208), &4u32.to_le_bytes())
            .unwrap();
        assert_eq!(call(f, 55, &[fd, 6, 25, DATA + 0x200, DATA + 0x208]), 0);
        let mut raw = [0; 4];
        f.mem.read(GuestAddr(DATA + 0x200), &mut raw).unwrap();
        i32::from_le_bytes(raw)
    };
    let namespace = |f: &mut Fixture, value: &[u8]| {
        f.mem
            .write(
                GuestAddr(DATA + 0x400),
                b"/proc/sys/net/ipv4/tcp_notsent_lowat\0",
            )
            .unwrap();
        let fd = call(f, 257, &[-100i64 as u64, DATA + 0x400, 1]);
        f.mem.write(GuestAddr(DATA + 0x500), value).unwrap();
        assert_eq!(
            call(f, 1, &[fd, DATA + 0x500, value.len() as u64]),
            value.len() as u64
        );
        assert_eq!(call(f, 3, &[fd]), 0);
    };
    assert_eq!(
        read_file(&mut f, b"/proc/sys/net/ipv4/tcp_notsent_lowat\0"),
        "4294967295\n"
    );
    let (listener, port) = loopback_listener(&mut f, 8);
    let client = loopback_client(&mut f, port);
    let _server = call(&mut f, 43, &[listener]);
    assert_eq!(lowat(&mut f, client), 0);
    // Corked, 100 bytes wait to be sent.
    assert_eq!(option(&mut f, client, 3, 1), 0);
    assert_eq!(call(&mut f, 1, &[client, DATA, 100]), 100);
    let out = |f: &mut Fixture| readable(f, client) & crate::events::OUT != 0;
    assert!(out(&mut f));
    for (mark, writable) in [(50, false), (200, false), (201, true), (-1, true)] {
        assert_eq!(option(&mut f, client, 25, mark), 0);
        assert_eq!(lowat(&mut f, client), mark);
        assert_eq!(out(&mut f), writable, "{mark}");
    }
    // While its own is 0, the namespace's.
    assert_eq!(option(&mut f, client, 25, 0), 0);
    namespace(&mut f, b"200");
    assert!(!out(&mut f));
    namespace(&mut f, b"201");
    assert!(out(&mut f));
    // Short of an `int`, `EINVAL`.
    f.mem.write(GuestAddr(DATA + 0x200), &[1, 0]).unwrap();
    assert_eq!(
        call(&mut f, 54, &[client, 6, 25, DATA + 0x200, 2]),
        Errno::EINVAL.to_syscall_return()
    );
    // Sent, nothing is held.
    namespace(&mut f, b"1");
    assert!(!out(&mut f));
    assert_eq!(option(&mut f, client, 3, 0), 0);
    assert!(out(&mut f));
    // A mark of 0 lets no new buffer go, but a write after `SHUT_WR` is
    // still `EPIPE` (`MSG_NOSIGNAL`, `MSG_DONTWAIT`), as Linux checks the
    // shutdown first.
    namespace(&mut f, b"0");
    assert_eq!(call(&mut f, 48, &[client, 1]), 0);
    assert_eq!(
        call(&mut f, 44, &[client, DATA, 10, 0x4040]),
        Errno::EPIPE.to_syscall_return()
    );
}

/// A connection to the host is listed when its bytes came to the host,
/// not when the emulator took them in, as Linux's `tcp_data_ready` wakes
/// its waiters as the segment comes: before an eventfd written after they
/// came, though the emulator took them in later still. So too when the
/// epoll watched the socket before it connected.
#[test]
fn an_epoll_lists_a_host_connection_at_the_time_its_bytes_came() {
    const IN: u32 = 1;
    for watched_first in [false, true] {
        let mut f = network_fixture(&["192.0.2.1:80"]);
        f.host.open_at_once.store(true, Ordering::SeqCst);
        f.host.now.store(1_000_000_000, Ordering::SeqCst);
        let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
        let a = f.event(0);
        let e = f.epoll();
        if watched_first {
            assert_eq!(f.add(e, fd, IN, 1), 0);
        }
        inet_address(&f, DATA + 0x100, [192, 0, 2, 1], 80);
        assert_eq!(f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]), 0);
        if !watched_first {
            assert_eq!(f.add(e, fd, IN, 1), 0);
        }
        assert_eq!(f.add(e, a, IN, 2), 0);
        // Nothing to read yet; the connection's own wake-up is taken.
        assert_eq!(f.poll(e, 0), 0);
        // The bytes come to the host at 1 µs; the eventfd is written at
        // 2 µs; the emulator takes the bytes in at 3 µs.
        f.host.now.store(1_000_002_000, Ordering::SeqCst);
        assert_eq!(f.put(a, 1), 8);
        f.host.now.store(1_000_003_000, Ordering::SeqCst);
        let stream = f.host.streams.lock().unwrap()[0].clone();
        assert_eq!(stream.receive_arrived(b"x", 2_000, 1_000_001_000), 1);
        assert_eq!(f.poll(e, 0), 2, "watched first: {watched_first}");
        let second = f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
        assert_eq!((f.data(), second), (1, 2), "watched first: {watched_first}");
    }
}

/// A timer on the ready list that expires again before the wait polls it is
/// reported once, edge-triggered: the wait takes in the expiry first.
#[test]
fn a_listed_timer_that_expires_again_is_reported_once() {
    const IN: u32 = 1;
    const ET: u32 = 1 << 31;
    let mut f = network_fixture(&[]);
    f.host.now.store(1_000_000_000, Ordering::SeqCst);
    let (timer, e) = (f.ret(283, [1, 0x800, 0, 0, 0, 0]), f.epoll());
    let expire = |f: &mut _, now: u64| {
        let f: &mut Fixture = f;
        for (n, value) in [0, 0, 0, 1_000].into_iter().enumerate() {
            f.mem
                .write_u64(GuestAddr(DATA + 0x200 + 8 * n as u64), value)
                .unwrap();
        }
        assert_eq!(f.ret(286, [timer, 0, DATA + 0x200, 0, 0, 0]), 0);
        f.host.now.store(now, Ordering::SeqCst);
    };
    expire(&mut f, 1_000_002_000);
    assert_eq!(f.add(e, timer, IN | ET, 1), 0);
    expire(&mut f, 1_000_004_000);
    assert_eq!(f.poll(e, 0), 1);
    assert_eq!(f.poll(e, 0), 0);
    expire(&mut f, 1_000_006_000);
    assert_eq!(f.poll(e, 0), 1);
    assert_eq!(f.poll(e, 0), 0);
}

/// A timer that expired before an epoll watched it, though nothing looked at
/// it since, does not wake that epoll's interest, which `epoll_ctl` lists as
/// its poll finds the timer; one that expires after does, at its deadline.
#[test]
fn an_expiry_before_a_timer_is_watched_does_not_place_it() {
    const IN: u32 = 1;
    let mut f = network_fixture(&[]);
    f.host.now.store(1_000_000_000, Ordering::SeqCst);
    let timer = f.ret(283, [1, 0x800, 0, 0, 0, 0]);
    let arm = |f: &mut Fixture| {
        for (n, value) in [0, 0, 0, 1_000].into_iter().enumerate() {
            f.mem
                .write_u64(GuestAddr(DATA + 0x200 + 8 * n as u64), value)
                .unwrap();
        }
        assert_eq!(f.ret(286, [timer, 0, DATA + 0x200, 0, 0, 0]), 0);
    };
    arm(&mut f);
    let file = f.kernel.files.descriptor(timer).unwrap().file;
    f.host.now.store(1_000_002_000, Ordering::SeqCst);
    let first = Arc::new(paludarium_host::FirstWakes::of(IN));
    assert!(file.watch_wakes(&first));
    assert_eq!(file.readiness().unwrap().0, IN);
    assert_eq!(first.get(), None);
    arm(&mut f);
    f.host.now.store(1_000_004_000, Ordering::SeqCst);
    assert_eq!(file.readiness().unwrap().0, IN);
    assert!(first.get().is_some());
}

/// A connection that fails as a wait polls it, which an earlier wake-up
/// asked for, is reported failed once, edge-triggered.
#[test]
fn a_failure_beside_a_poll_is_reported_once() {
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    const ET: u32 = 1 << 31;
    const TURNS: usize = 6_000;
    /// Tells the other thread as this one ends, by a panic too, so that the
    /// test fails and does not wait for ever.
    struct Ends<'a>(&'a AtomicBool);
    impl Drop for Ends<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let ended = AtomicBool::new(false);
    // Waits in a tight loop, so that the two threads meet closely, but gives
    // its processor up when that takes long. False once the other has ended.
    let until = |steps: &AtomicUsize, at_least: usize| {
        let mut turns = 0;
        while steps.load(Ordering::SeqCst) < at_least {
            if ended.load(Ordering::SeqCst) {
                return steps.load(Ordering::SeqCst) >= at_least;
            }
            turns += 1;
            if turns < 2_000 {
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
        true
    };
    let mut f = network_fixture(&["192.0.2.1:80"]);
    inet_address(&f, DATA + 0x100, [192, 0, 2, 1], 80);
    // The turn that has begun, and the stream to fail in it, at a later point
    // of the poll in each turn.
    let begun = AtomicUsize::new(0);
    // How many failures have come, their wake-ups included.
    let failed = AtomicUsize::new(0);
    let failing: std::sync::Mutex<Option<Arc<paludarium_host::net::Stream>>> = Default::default();
    let wrong = std::thread::scope(|scope| {
        scope.spawn(|| {
            let _ends = Ends(&ended);
            for turn in 1..=TURNS {
                if !until(&begun, 2 * turn - 1) {
                    return;
                }
                let stream = failing.lock().unwrap().take().unwrap();
                begun.fetch_add(1, Ordering::SeqCst);
                for _ in 0..turn % 256 {
                    std::hint::spin_loop();
                }
                stream.fail(Errno(104));
                failed.fetch_add(1, Ordering::SeqCst);
            }
        });
        let _ends = Ends(&ended);
        let mut wrong = Vec::new();
        for turn in 1..=TURNS {
            let fd = f.ret(41, [2, 0x801, 0, 0, 0, 0]);
            assert_eq!(f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]) as i64, -115);
            let stream = f.host.streams.lock().unwrap().pop().unwrap();
            let e = f.epoll();
            assert_eq!(f.add(e, fd, [0x10, 0x2000][turn % 2] | ET, 1), 0);
            let file = f.kernel.files.descriptor(e).unwrap().file;
            let epoll: &crate::epoll::EpollInstance =
                file.as_any().unwrap().downcast_ref().unwrap();
            epoll.collect(4);
            // The wake-up that asks for the poll.
            stream.connected(None);
            *failing.lock().unwrap() = Some(Arc::clone(&stream));
            begun.fetch_add(1, Ordering::SeqCst);
            assert!(until(&begun, 2 * turn));
            let mut told = epoll.collect(4).len();
            // Its wake-up has come too: what is not told now never is.
            assert!(until(&failed, turn));
            for _ in 0..3 {
                told += epoll.collect(4).len();
            }
            if told != 1 {
                wrong.push((turn, told));
            }
            assert_eq!(f.ret(3, [e, 0, 0, 0, 0, 0]), 0);
            assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
        }
        wrong
    });
    assert!(
        wrong.is_empty(),
        "of {TURNS}, by turn and how often each was told: {wrong:?}"
    );
}

/// Room to write that the emulator notices before it takes in bytes that came
/// earlier does not hold the socket back: the bytes' time lists it.
#[test]
fn late_bytes_from_the_host_go_before_room_found_since() {
    const IN: u32 = 1;
    const OUT: u32 = 4;
    const ET: u32 = 1 << 31;
    let mut f = network_fixture(&["192.0.2.1:80"]);
    f.host.open_at_once.store(true, Ordering::SeqCst);
    f.host.now.store(1_000_000_000, Ordering::SeqCst);
    let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
    let (a, e) = (f.event(0), f.epoll());
    inet_address(&f, DATA + 0x100, [192, 0, 2, 1], 80);
    assert_eq!(f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(1, [fd, DATA + 0x1000, 100, 0, 0, 0]), 100);
    assert_eq!(f.add(e, fd, IN | OUT | ET, 1), 0);
    assert_eq!(f.add(e, a, IN, 2), 0);
    assert_eq!(f.poll(e, 0), 1);
    assert_eq!(f.poll(e, 0), 0);
    // The bytes come to the host at 1 µs, the eventfd is written at 2 µs,
    // the host takes what was sent at 3 µs, and the emulator takes the bytes
    // in at 4 µs.
    f.host.now.store(1_000_002_000, Ordering::SeqCst);
    assert_eq!(f.put(a, 1), 8);
    f.host.now.store(1_000_003_000, Ordering::SeqCst);
    let stream = f.host.streams.lock().unwrap()[0].clone();
    assert_eq!(stream.take(100).len(), 100);
    f.host.now.store(1_000_004_000, Ordering::SeqCst);
    assert_eq!(stream.receive_arrived(b"x", 3_000, 1_000_001_000), 1);
    assert_eq!(f.poll(e, 0), 2);
    let second = f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
    assert_eq!((f.data(), second), (1, 2));
}

/// What happens to a host connection and an eventfd that an epoll watches
/// ([`an_epoll_lists_a_host_connection_by_one_rule`]).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Turn {
    /// Bytes are taken in that came before the two turns ahead of this one,
    /// so that they can belong before an event the send room came after.
    Receive,
    /// The host takes what waited to be sent.
    Room,
    ShutRead,
    ShutWrite,
    Event,
    Wait,
}
/// The rule of [`paludarium_host::FirstWakes`], and Linux's of the ready
/// list, for the two files: when each woke for input and for output since it
/// was polled, and its place on the list.
#[derive(Default)]
struct Rule {
    woke: [[Option<u64>; 2]; 2],
    listed: [Option<u64>; 2],
    seen: Vec<Turn>,
}
impl Rule {
    /// `turn` at `now`; what a wait gives, in order.
    fn turn(&mut self, turn: Turn, now: u64, edge: bool) -> Vec<(u32, u64)> {
        let (file, ways, at) = match turn {
            Turn::Receive => (0, 0..1, now - 2_500),
            Turn::Room => (0, 1..2, now),
            Turn::ShutRead | Turn::ShutWrite => (0, 0..2, now),
            Turn::Event => (1, 0..1, now),
            Turn::Wait => return self.wait(now, edge),
        };
        for way in ways {
            self.woke[file][way].get_or_insert(at);
        }
        self.seen.push(turn);
        Vec::new()
    }
    fn wait(&mut self, now: u64, edge: bool) -> Vec<(u32, u64)> {
        let seen = |turn| self.seen.contains(&turn);
        let bit = |on: bool, bit: u32| if on { bit } else { 0 };
        let input = seen(Turn::Receive) || seen(Turn::ShutRead);
        let ends = seen(Turn::ShutRead) && seen(Turn::ShutWrite);
        let shows = [
            4 | bit(input, 1) | bit(ends, 0x10),
            bit(seen(Turn::Event), 1),
        ];
        let mut list: Vec<_> = (0..2)
            .filter_map(|file| {
                let first = self.woke[file].iter().flatten().min().copied();
                Some((self.listed[file].or(first)?, file))
            })
            .collect();
        list.sort_unstable();
        let mut given = Vec::new();
        for (_, file) in list {
            (self.woke[file], self.listed[file]) = ([None; 2], None);
            if shows[file] != 0 {
                if !edge {
                    self.listed[file] = Some(now + given.len() as u64);
                }
                given.push((shows[file], file as u64 + 1));
            }
        }
        given
    }
}
/// Every order of the turns, with a wait at each place among them and two at
/// the end, gives what one rule says ([`Rule`]): each wake-up is reported by
/// one wait, edge-triggered, and the files come in the rule's order. With a
/// second machine, bytes that come on a thread that runs no guest call are
/// not placed, so there only what each wait gives is compared.
#[test]
fn an_epoll_lists_a_host_connection_by_one_rule() {
    let mut orders = vec![vec![]];
    for turn in [
        Turn::Receive,
        Turn::Room,
        Turn::ShutRead,
        Turn::ShutWrite,
        Turn::Event,
    ] {
        orders = orders
            .iter()
            .flat_map(|order: &Vec<Turn>| {
                (0..=order.len()).map(move |at| {
                    let mut order = order.clone();
                    order.insert(at, turn);
                    order
                })
            })
            .collect();
    }
    assert_eq!(orders.len(), 120);
    for (order, at) in orders
        .iter()
        .flat_map(|o| (0..=o.len()).map(move |at| (o, at)))
    {
        let mut turns = order.clone();
        turns.insert(at, Turn::Wait);
        turns.extend([Turn::Wait; 2]);
        for (edge, machines) in [(false, 1), (true, 1), (false, 2), (true, 2)] {
            one_rule_holds(&turns, edge, machines);
        }
    }
}
fn one_rule_holds(turns: &[Turn], edge: bool, machines: usize) {
    const START: u64 = 1_000_000_000;
    let mode = if edge { 1 << 31 } else { 0 };
    let mut f = network_fixture(&["192.0.2.1:80"]);
    let _other = (machines > 1).then(Fixture::new);
    f.host.open_at_once.store(true, Ordering::SeqCst);
    f.host.now.store(START, Ordering::SeqCst);
    let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
    let (a, e) = (f.event(0), f.epoll());
    inet_address(&f, DATA + 0x100, [192, 0, 2, 1], 80);
    assert_eq!(f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(1, [fd, DATA + 0x1000, 100, 0, 0, 0]), 100);
    assert_eq!(f.add(e, fd, 1 | 4 | mode, 1), 0);
    assert_eq!(f.add(e, a, 1 | mode, 2), 0);
    assert_eq!(f.poll(e, 0), 1);
    let stream = f.host.streams.lock().unwrap()[0].clone();
    let mut rule = Rule::default();
    rule.listed[0] = (!edge).then_some(START);
    for (n, &turn) in turns.iter().enumerate() {
        let now = START + (n as u64 + 2) * 1_000;
        f.host.now.store(now, Ordering::SeqCst);
        let mut given = Vec::new();
        match turn {
            Turn::Receive => {
                let receive = || stream.receive_arrived(b"x", 2_500, now - 2_500);
                let taken = if machines > 1 {
                    std::thread::scope(|s| s.spawn(receive).join().unwrap())
                } else {
                    receive()
                };
                assert_eq!(taken, 1);
            }
            Turn::Room => assert_eq!(stream.take(100).len(), 100),
            Turn::ShutRead => assert_eq!(f.ret(48, [fd, 0, 0, 0, 0, 0]), 0),
            Turn::ShutWrite => assert_eq!(f.ret(48, [fd, 1, 0, 0, 0, 0]), 0),
            Turn::Event => assert_eq!(f.put(a, 1), 8),
            Turn::Wait => {
                for at in 0..f.poll(e, 0) {
                    let at = DATA + 64 + 12 * at;
                    let data = f.mem.read_u64(GuestAddr(at + 4)).unwrap();
                    given.push((read_u32(&f, at), data));
                }
            }
        }
        let mut expected = rule.turn(turn, now, edge);
        if machines > 1 {
            given.sort_unstable();
            expected.sort_unstable();
        }
        assert_eq!(given, expected, "{turns:?} at {n}, edge {edge}, {machines}");
    }
}

/// Bytes the emulator takes in late do not move a socket that a shutdown for
/// writing has given its place meanwhile, as it wakes the waiters too
/// (`docs/guide/limitations.md`).
#[test]
fn late_bytes_from_the_host_leave_the_place_a_shutdown_gave() {
    const IN: u32 = 1;
    let mut f = network_fixture(&["192.0.2.1:80"]);
    f.host.open_at_once.store(true, Ordering::SeqCst);
    f.host.now.store(1_000_000_000, Ordering::SeqCst);
    let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
    let (a, e) = (f.event(0), f.epoll());
    inet_address(&f, DATA + 0x100, [192, 0, 2, 1], 80);
    assert_eq!(f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.add(e, fd, IN, 1), 0);
    assert_eq!(f.add(e, a, IN, 2), 0);
    assert_eq!(f.poll(e, 0), 0);
    // The bytes come to the host at 1 µs, the eventfd is written at 2 µs,
    // `SHUT_WR` comes at 3 µs, and the emulator takes the bytes in at 4 µs.
    f.host.now.store(1_000_002_000, Ordering::SeqCst);
    assert_eq!(f.put(a, 1), 8);
    f.host.now.store(1_000_003_000, Ordering::SeqCst);
    assert_eq!(f.ret(48, [fd, 1, 0, 0, 0, 0]), 0);
    f.host.now.store(1_000_004_000, Ordering::SeqCst);
    let stream = f.host.streams.lock().unwrap()[0].clone();
    assert_eq!(stream.receive_arrived(b"x", 3_000, 1_000_001_000), 1);
    assert_eq!(f.poll(e, 0), 2);
    let second = f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
    assert_eq!((f.data(), second), (2, 1));
}

/// `SO_SNDBUF` and `SO_RCVBUF` of every kind of socket take at most
/// `wmem_max` and `rmem_max`, a negative value being past them. The values
/// are what Linux 7.4 gave.
#[test]
fn buffers_are_at_most_the_limits_of_linux_master() {
    let mut f = network_fixture(&[]);
    // TCP, UDP over IPv4 and IPv6, AF_UNIX, AF_NETLINK and AF_MCTP.
    let kinds = [
        [2, 1, 0],
        [2, 2, 0],
        [10, 2, 0],
        [1, 1, 0],
        [1, 2, 0],
        [16, 3, 0],
        [45, 2, 0],
    ];
    for [family, kind, protocol] in kinds {
        let fd = f.ret(41, [family, kind, protocol, 0, 0, 0]);
        assert!((fd as i64) >= 0, "family {family}: {fd:#x}");
        for (option, least) in [(7, 4608), (8, 2304)] {
            for (value, kept) in [
                (0, least),
                (2304, 4608),
                (212_992, 425_984),
                (212_993, 425_986),
                (4_194_303, 8_388_606),
                (4_194_304, 8_388_608),
                (4_194_305, 8_388_608),
                (-1, 8_388_608),
            ] {
                f.mem
                    .write(GuestAddr(DATA + 0x300), &i32::to_le_bytes(value))
                    .unwrap();
                assert_eq!(f.ret(54, [fd, 1, option, DATA + 0x300, 4, 0]), 0);
                assert_eq!(
                    int_option(&mut f, fd, 1, option),
                    (0, kept),
                    "family {family}, type {kind}, option {option}, {value}"
                );
            }
        }
    }
}

/// An AF_UNIX datagram or packet whose head is larger than 4 MiB is
/// `ENOBUFS`, before its memory and its peer are looked at, however large the
/// send buffer; one past the buffer is `EMSGSIZE`. The values are Linux's.
#[test]
fn a_datagram_has_a_head_of_at_most_4_mib() {
    const WRITEV: u64 = 20;
    for kind in [2, 5] {
        let mut f = network_fixture(&[]);
        let (from, _to) = pair(&mut f, 53, [1, kind | 0x800, 0, DATA, 0, 0]);
        let lone = f.ret(41, [1, 2 | 0x800, 0, 0, 0, 0]);
        f.mem
            .write(GuestAddr(DATA + 0x300), &i32::to_le_bytes(4 << 20))
            .unwrap();
        for fd in [from, lone] {
            assert_eq!(f.ret(54, [fd, 1, 7, DATA + 0x300, 4, 0]), 0);
        }
        let mut send = |fd, len: u64, at: u64| {
            f.mem.write_u64(GuestAddr(DATA + 0x2000), at).unwrap();
            f.mem.write_u64(GuestAddr(DATA + 0x2008), len).unwrap();
            f.ret(WRITEV, [fd, DATA + 0x2000, 1, 0, 0, 0]) as i64
        };
        const NOWHERE: u64 = 8;
        // Up to the largest head it is the memory that is not there.
        assert_eq!(send(from, 4_263_616, NOWHERE), -14);
        assert_eq!(send(from, 4_263_617, NOWHERE), -105);
        assert_eq!(send(from, 8_388_576, NOWHERE), -105);
        assert_eq!(send(from, 8_388_577, NOWHERE), -90);
        assert_eq!(send(lone, 4_263_617, NOWHERE), -105);
    }
}

/// A datagram or packet that waits for room is `ENOBUFS` too once there is
/// some, by every call, whether its memory is there or not, and none of it is
/// sent; one a head can hold goes, or is `EFAULT`.
#[test]
fn a_datagram_that_waited_has_a_head_of_at_most_4_mib() {
    const NOWHERE: u64 = 8;
    const MOST: u64 = 4_263_616;
    for kind in [2, 5] {
        for call in [1, 20, 44, 46, 307] {
            for (len, there) in [
                (MOST, true),
                (MOST, false),
                (MOST + 1, true),
                (MOST + 1, false),
            ] {
                let mut f = network_fixture(&[]);
                let (from, to) = pair(&mut f, 53, [1, kind, 0, DATA, 0, 0]);
                f.mem
                    .write(GuestAddr(DATA + 0x300), &i32::to_le_bytes(4 << 20))
                    .unwrap();
                assert_eq!(f.ret(54, [from, 1, 7, DATA + 0x300, 4, 0]), 0);
                let bytes = f.ret(9, [0, 5 << 20, 3, 0x22, u64::MAX, 0]);
                assert!((bytes as i64) > 0);
                for _ in 0..4 {
                    assert_eq!(f.ret(44, [from, bytes, 1_600_000, 0x40, 0, 0]), 1_600_000);
                }
                assert_eq!(f.ret(44, [from, bytes, 1, 0x40, 0, 0]) as i64, -11);
                let peer = f.kernel.files.descriptor(to).unwrap().file;
                let waited = Arc::new(AtomicBool::new(false));
                let seen = Arc::clone(&waited);
                *f.host.action.lock().unwrap() = Some(Box::new(move || {
                    seen.store(true, Ordering::SeqCst);
                    let mut all = vec![0; 1_600_000];
                    for _ in 0..4 {
                        assert_eq!(peer.read(&mut all), Ok(1_600_000));
                    }
                }));
                let at = if there { bytes } else { NOWHERE };
                // An iovec, and a msghdr and mmsghdr of it.
                let (iov, message) = (DATA + 0x2000, DATA + 0x2100);
                f.mem.write(GuestAddr(message), &[0; 64]).unwrap();
                for (to, value) in [
                    (iov, at),
                    (iov + 8, len),
                    (message + 16, iov),
                    (message + 24, 1),
                ] {
                    f.mem.write_u64(GuestAddr(to), value).unwrap();
                }
                let result = match call {
                    1 | 44 => f.ret(call, [from, at, len, 0, 0, 0]),
                    20 => f.ret(call, [from, iov, 1, 0, 0, 0]),
                    46 => f.ret(call, [from, message, 0, 0, 0, 0]),
                    _ => f.ret(call, [from, message, 1, 0, 0, 0]),
                } as i64;
                let what = format!("type {kind}, call {call}, {len}, {there}");
                assert!(waited.load(Ordering::SeqCst), "{what}");
                let sent = match (len, there) {
                    (MOST, true) if call == 307 => 1,
                    (MOST, true) => MOST as i64,
                    (MOST, false) => -14,
                    _ => -105,
                };
                assert_eq!(result, sent, "{what}");
                let left = f.ret(45, [to, bytes, 5 << 20, 0x40, 0, 0]) as i64;
                assert_eq!(left, if sent > 0 { MOST as i64 } else { -11 }, "{what}");
            }
        }
    }
}

/// A datagram to a name nobody has that does not wait, or that no head can
/// hold, looks for room, and then for a head, before it looks the name up.
#[test]
fn a_datagram_to_nobody_looks_for_room_first() {
    const NOWHERE: u64 = 8;
    let mut f = network_fixture(&[]);
    let (from, _to) = pair(&mut f, 53, [1, 2 | 0x800, 0, DATA, 0, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x300), &i32::to_le_bytes(4 << 20))
        .unwrap();
    assert_eq!(f.ret(54, [from, 1, 7, DATA + 0x300, 4, 0]), 0);
    let bytes = f.ret(9, [0, 5 << 20, 3, 0x22, u64::MAX, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x400), b"\x01\0\0nobody")
        .unwrap();
    let send =
        |f: &mut Fixture, at: u64, len: u64| f.ret(44, [from, at, len, 0, DATA + 0x400, 9]) as i64;
    assert_eq!(send(&mut f, bytes, 1000), -111);
    assert_eq!(send(&mut f, NOWHERE, 1000), -14);
    assert_eq!(send(&mut f, bytes, 5_000_000), -105);
    assert_eq!(send(&mut f, NOWHERE, 5_000_000), -105);
    while f.ret(44, [from, bytes, 16_000, 0, 0, 0]) == 16_000 {}
    for at in [bytes, NOWHERE] {
        for len in [1000, 5_000_000] {
            assert_eq!(send(&mut f, at, len), -11, "{len} at {at:#x}");
        }
    }
    // One that would wait for room does so in the send itself, after the
    // name, under its one timeout.
    assert_eq!(f.ret(72, [from, 4, 2, 0, 0, 0]), 0);
    assert_eq!(send(&mut f, bytes, 1000), -111);
}

/// A netlink message to a group has such a head too, and one without a group
/// is as large as the send buffer takes.
#[test]
fn a_netlink_message_to_a_group_has_a_head_of_at_most_4_mib() {
    const NOWHERE: u64 = 8;
    let mut f = network_fixture(&[]);
    let to = f.ret(41, [16, 3 | 0x800, 0, 0, 0, 0]);
    let from = f.ret(41, [16, 3 | 0x800, 0, 0, 0, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x300), &i32::to_le_bytes(4 << 20))
        .unwrap();
    for (fd, option) in [(from, 7), (to, 8)] {
        assert_eq!(f.ret(54, [fd, 1, option, DATA + 0x300, 4, 0]), 0);
    }
    let address = |f: &mut Fixture, port: u32, groups: u32| {
        let mut raw = [0; 12];
        raw[0] = 16;
        raw[4..8].copy_from_slice(&port.to_le_bytes());
        raw[8..].copy_from_slice(&groups.to_le_bytes());
        f.mem.write(GuestAddr(DATA + 0x400), &raw).unwrap();
    };
    address(&mut f, 77, 0);
    assert_eq!(f.ret(49, [to, DATA + 0x400, 12, 0, 0, 0]), 0);
    let bytes = f.ret(9, [0, 9 << 20, 3, 0x22, u64::MAX, 0]);
    for (port, groups, len, at, sent) in [
        (77, 0, 8_388_576, bytes, 8_388_576),
        (77, 1, 4_193_984, bytes, 4_193_984),
        (77, 1, 4_193_985, bytes, -105),
        (77, 1, 4_193_985, NOWHERE, -105),
        (78, 1, 4_193_985, bytes, -105),
        (0, 1, 4_193_985, bytes, -105),
        (77, 1, 8_388_577, bytes, -90),
    ] {
        address(&mut f, port, groups);
        let what = format!("{port}, {groups}, {len}");
        let result = f.ret(44, [from, at, len, 0, DATA + 0x400, 12]) as i64;
        assert_eq!(result, sent, "{what}");
        let left = f.ret(45, [to, bytes, 9 << 20, 0, 0, 0]) as i64;
        assert_eq!(left, if sent > 0 { sent } else { -11 }, "{what}");
    }
    // The peer's group counts as an address's does.
    address(&mut f, 77, 1);
    assert_eq!(f.ret(42, [from, DATA + 0x400, 12, 0, 0, 0]), 0);
    assert_eq!(f.ret(1, [from, bytes, 4_193_985, 0, 0, 0]) as i64, -105);
}

/// The kernel's answer to a netlink request it refuses carries the request,
/// and where no head can hold that it is lost: the next receive is `ENOBUFS`.
/// With `NETLINK_CAP_ACK` it carries the request's header alone.
#[test]
fn an_answer_no_head_can_hold_is_lost() {
    const NO_ENOBUFS: u64 = 5;
    const CAP_ACK: u64 = 10;
    for (option, len, came) in [
        (0, 4_193_964, 4_193_984),
        (0, 4_193_965, -105),
        (NO_ENOBUFS, 4_193_965, -105),
        (CAP_ACK, 4_193_965, 36),
    ] {
        let mut f = network_fixture(&[]);
        let fd = f.ret(41, [16, 3 | 0x800, 0, 0, 0, 0]);
        for (level, name, value) in [(1, 7, 4 << 20), (270, option, 1)] {
            f.mem
                .write(GuestAddr(DATA + 0x300), &i32::to_le_bytes(value))
                .unwrap();
            if name != 0 {
                assert_eq!(f.ret(54, [fd, level, name, DATA + 0x300, 4, 0]), 0);
            }
        }
        let bytes = f.ret(9, [0, 9 << 20, 3, 0x22, u64::MAX, 0]);
        // Its length, then a type Linux has not, and `NLM_F_REQUEST`.
        let header = len | 2000 << 32 | 1 << 48;
        f.mem.write_u64(GuestAddr(bytes), header).unwrap();
        let what = format!("option {option}, {len}");
        assert_eq!(f.ret(1, [fd, bytes, len, 0, 0, 0]), len, "{what}");
        let receive = [fd, bytes, 9 << 20, 0, 0, 0];
        assert_eq!(f.ret(45, receive) as i64, came, "{what}");
        assert_eq!(f.ret(45, receive) as i64, -11, "{what}");
    }
}

/// `F_SETFL` leaves the same flags on each file that no open makes, and the
/// access mode it was made with: `O_APPEND`, `O_NONBLOCK` and `O_NOATIME`,
/// `O_DIRECT` on a pipe alone (`EINVAL`), and `O_ASYNC` where the file
/// signals. Set to append, all but a pipe refuse a `sendfile` of nothing.
/// The rows are Linux's (`setfl-kinds.c`, `sendfile-special.c`).
#[test]
fn f_setfl_is_kept_by_the_files_no_open_makes() {
    const APPEND: u64 = 0o2000;
    const NONBLOCK: u64 = 0o4000;
    const ASYNC: u64 = 0o20000;
    const DIRECT: u64 = 0o40000;
    const NOATIME: u64 = 0o1000000;
    const PIPE: u8 = 1;
    const SIGNALS: u8 = 2;
    let mut f = network_fixture(&[]);
    let ends = |f: &mut Fixture, number: u64, args: [u64; 6]| {
        assert_eq!(f.ret(number, args), 0);
        let mut raw = [0; 8];
        f.mem.read(GuestAddr(DATA), &mut raw).unwrap();
        [0, 4].map(|at| u64::from(u32::from_le_bytes(raw[at..at + 4].try_into().unwrap())))
    };
    let [read, write] = ends(&mut f, 22, [DATA, 0, 0, 0, 0, 0]);
    let [stream, _] = ends(&mut f, 53, [1, 1, 0, DATA, 0, 0]);
    let [datagram, _] = ends(&mut f, 53, [1, 2, 0, DATA, 0, 0]);
    f.mem.write(GuestAddr(DATA + 0x100), &[0; 8]).unwrap();
    f.mem.write(GuestAddr(DATA + 0x140), b"queue\0").unwrap();
    let pid = f.ret(39, [0; 6]);
    let mut made = vec![
        ("pipe, reading", read, 0, PIPE | SIGNALS),
        ("pipe, writing", write, 1, PIPE | SIGNALS),
        ("unix stream", stream, 2, SIGNALS),
        ("unix datagram", datagram, 2, SIGNALS),
    ];
    for (what, number, args, access, kind) in [
        ("TCP", 41, [2, 1, 0, 0, 0, 0], 2, SIGNALS),
        ("UDP", 41, [2, 2, 0, 0, 0, 0], 2, SIGNALS),
        ("netlink", 41, [16, 3, 0, 0, 0, 0], 2, 0),
        ("eventfd", 290, [0; 6], 2, 0),
        ("timerfd", 283, [1, 0, 0, 0, 0, 0], 2, 0),
        ("signalfd", 289, [u64::MAX, DATA + 0x100, 8, 0, 0, 0], 2, 0),
        ("pidfd", 434, [pid, 0, 0, 0, 0, 0], 2, 0),
        ("epoll", 291, [0; 6], 2, 0),
        ("inotify", 294, [0; 6], 0, SIGNALS),
        ("fanotify", 300, [0; 6], 2, 0),
        ("userfaultfd", 323, [0; 6], 0, 0),
        ("queue", 240, [DATA + 0x140, 0o102, 0o600, 0, 0, 0], 2, 0),
    ] {
        let fd = f.ret(number, args);
        assert!(fd < 1024, "{what}: {}", fd as i64);
        made.push((what, fd, access, kind));
    }
    f.mem
        .write(GuestAddr(DATA + 0x180), b"/proc/version\0")
        .unwrap();
    let from = f.ret(2, [DATA + 0x180, 0, 0, 0, 0, 0]);
    assert!(from < 1024);
    let mut wrong = Vec::new();
    for &(what, fd, access, kind) in &made {
        let direct = if kind & PIPE != 0 { DIRECT } else { 0 };
        let signals = if kind & SIGNALS != 0 { ASYNC } else { 0 };
        let mut before = access;
        for (asked, kept) in [
            (APPEND, APPEND),
            (APPEND | NONBLOCK, APPEND | NONBLOCK),
            (NOATIME, NOATIME),
            (DIRECT, direct),
            (ASYNC | APPEND, signals | APPEND),
            // An access mode, `O_TRUNC` and `O_SYNC`.
            (1 | 0o1000 | 0o4010000, 0),
            (NONBLOCK, NONBLOCK),
            (0, 0),
        ] {
            let refused = asked == DIRECT && direct == 0;
            let set = f.ret(72, [fd, 4, asked, 0, 0, 0]) as i64;
            let shown = f.ret(72, [fd, 3, 0, 0, 0, 0]);
            let after = if refused { before } else { access | kept };
            let expected = (if refused { -22 } else { 0 }, after);
            if (set, shown) != expected {
                wrong.push(format!(
                    "{what}, {asked:#o}: {set}, {shown:#o}, not {expected:?}"
                ));
            }
            before = after;
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    for (what, fd, _, kind) in made.into_iter().filter(|&(_, _, access, _)| access != 0) {
        assert_eq!(f.ret(72, [fd, 4, APPEND | NONBLOCK, 0, 0, 0]), 0);
        f.mem.write_u64(GuestAddr(DATA + 0x200), 1 << 20).unwrap();
        let sent = f.ret(40, [fd, from, DATA + 0x200, 4096, 0, 0]) as i64;
        let expected = if kind & PIPE != 0 { 0 } else { -22 };
        if sent != expected {
            wrong.push(format!("{what}, sendfile: {sent}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// An eventfd takes writes of 8 bytes and no others, each part of a vector as
/// one of its own, and no bytes of a `sendfile`, for which a file needs more
/// than a plain write.
#[test]
fn an_eventfd_takes_eight_bytes_a_write() {
    const EINVAL: i64 = -22;
    const EFAULT: i64 = -14;
    let mut f = network_fixture(&[]);
    let fd = f.ret(290, [0, 0o4000, 0, 0, 0, 0]);
    for (at, value) in [(0, 1), (8, 2), (16, 3)] {
        f.mem.write_u64(GuestAddr(DATA + at), value).unwrap();
    }
    let counted = |f: &mut Fixture| {
        f.mem.write_u64(GuestAddr(DATA + 0x80), 0).unwrap();
        let read = f.ret(0, [fd, DATA + 0x80, 8, 0, 0, 0]) as i64;
        assert!(read == 8 || read == -11);
        f.mem.read_u64(GuestAddr(DATA + 0x80)).unwrap()
    };
    let none = 8;
    for (at, len, wrote, count) in [
        (DATA, 0, EINVAL, 0),
        (DATA, 4, EINVAL, 0),
        (DATA, 8, 8, 1),
        (DATA, 9, EINVAL, 0),
        (DATA, 16, EINVAL, 0),
        (none, 8, EFAULT, 0),
        (none, 16, EINVAL, 0),
    ] {
        let gave = f.ret(1, [fd, at, len, 0, 0, 0]) as i64;
        assert_eq!((gave, counted(&mut f)), (wrote, count), "{at:#x}, {len}");
    }
    for (parts, wrote, count) in [
        (&[(0, 8), (8, 8), (16, 8)][..], 24, 6),
        (&[(0, 8), (0, 0), (16, 8)], 16, 4),
        (&[(0, 8), (8, 4)], 8, 1),
        (&[(0, 0), (8, 8)], EINVAL, 0),
        (&[(0, 4), (4, 4)], EINVAL, 0),
        (&[(0, 16)], EINVAL, 0),
        (&[(0, 0)], 0, 0),
    ] {
        for (slot, &(at, len)) in parts.iter().enumerate() {
            let entry = DATA + 0x100 + slot as u64 * 16;
            f.mem.write_u64(GuestAddr(entry), DATA + at).unwrap();
            f.mem.write_u64(GuestAddr(entry + 8), len).unwrap();
        }
        let gave = f.ret(20, [fd, DATA + 0x100, parts.len() as u64, 0, 0, 0]) as i64;
        assert_eq!((gave, counted(&mut f)), (wrote, count), "{parts:?}");
    }
    f.mem
        .write(GuestAddr(DATA + 0x180), b"/proc/version\0")
        .unwrap();
    let from = f.ret(2, [DATA + 0x180, 0, 0, 0, 0, 0]);
    let sent = f.ret(40, [fd, from, 0, 8, 0, 0]) as i64;
    assert_eq!((sent, counted(&mut f)), (EINVAL, 0));
}

/// A `sendfile` to a netlink socket from a file at its end sends nothing.
#[test]
fn a_sendfile_of_nothing_to_netlink_is_nothing() {
    let mut f = network_fixture(&[]);
    let fd = f.ret(41, [16, 3, 0, 0, 0, 0]);
    f.mem
        .write(GuestAddr(DATA + 0x340), b"/proc/version\0")
        .unwrap();
    let from = f.ret(2, [DATA + 0x340, 0, 0, 0, 0, 0]);
    assert!((from as i64) > 0);
    f.mem.write_u64(GuestAddr(DATA + 0x360), 1 << 20).unwrap();
    assert_eq!(f.ret(40, [fd, from, DATA + 0x360, 4096, 0, 0]), 0);
}

/// A datagram to a group of a netlink protocol reaches its members but for
/// the sender and the port it is for too, once however long it waits for
/// that port's room, and then the port, whose answer the send gives.
#[test]
fn a_netlink_group_hears_what_a_program_sends_it() {
    const REFUSED: i64 = -111;
    // `NETLINK_USERSOCK` has no kernel to send to; the others answer it
    // what they take for no request.
    for (protocol, kernel) in [(2, REFUSED), (0, 4), (4, 4), (16, 4)] {
        let mut f = network_fixture(&[]);
        let address = |f: &Fixture, port: u32, groups: u32| {
            let mut raw = [0; 12];
            raw[0] = 16;
            raw[4..8].copy_from_slice(&port.to_le_bytes());
            raw[8..].copy_from_slice(&groups.to_le_bytes());
            f.mem.write(GuestAddr(DATA + 0x400), &raw).unwrap();
        };
        let [from, member, both, apart] = [(71u32, 4u32), (72, 6), (73, 4), (74, 2)].map(|own| {
            let fd = f.ret(41, [16, 3 | 0o4000, protocol, 0, 0, 0]);
            assert!((fd as i64) > 0, "{protocol}");
            address(&f, own.0, own.1);
            assert_eq!(f.ret(49, [fd, DATA + 0x400, 12, 0, 0, 0]), 0);
            fd
        });
        let heard = |f: &mut Fixture| {
            [from, member, both, apart].map(|fd| {
                let mut got = 0;
                while f.ret(45, [fd, DATA + 0x500, 64, 0x40, 0, 0]) == 4 {
                    got += 1;
                }
                got
            })
        };
        for (port, groups, result, reaches) in [
            (0, 0b1100, kernel, [0, 1, 1, 0]),
            (73, 0b100, 4, [0, 1, 1, 0]),
            (74, 0b100, 4, [0, 1, 1, 1]),
            (99, 0b10, REFUSED, [0, 1, 0, 1]),
            (71, 0b100, 4, [1, 1, 1, 0]),
        ] {
            address(&f, port, groups);
            let sent = f.ret(44, [from, DATA, 4, 0, DATA + 0x400, 12]) as i64;
            let what = format!("{protocol}: port {port}, groups {groups:#b}");
            assert_eq!((sent, heard(&mut f)), (result, reaches), "{what}");
        }
        // As its peer, for a `write` too.
        address(&f, 0, 0b100);
        assert_eq!(f.ret(42, [from, DATA + 0x400, 12, 0, 0, 0]), 0);
        assert_eq!(f.ret(1, [from, DATA, 4, 0, 0, 0]) as i64, kernel);
        assert_eq!(heard(&mut f), [0, 1, 1, 0], "{protocol}");
        // One that finds no room has told the group, and one that waits for
        // it does so once.
        let bytes = f.ret(9, [0, 1 << 20, 3, 0x22, u64::MAX, 0]);
        address(&f, 73, 0);
        let mut filled = 0;
        while f.ret(44, [from, bytes, 50_000, 0, DATA + 0x400, 12]) == 50_000 {
            filled += 1;
        }
        assert_eq!(f.ret(72, [from, 4, 0, 0, 0, 0]), 0);
        address(&f, 73, 0b10);
        let receiver = f.kernel.files.descriptor(both).unwrap().file;
        *f.host.action.lock().unwrap() = Some(Box::new(move || {
            for _ in 0..filled {
                assert_eq!(receiver.read(&mut [0; 50_000]), Ok(50_000));
            }
        }));
        for (flags, result) in [(0x40, -11), (0, 4)] {
            let sent = f.ret(44, [from, DATA, 4, flags, DATA + 0x400, 12]) as i64;
            assert_eq!(sent, result, "{protocol}");
        }
        assert!(f.host.action.lock().unwrap().is_none());
        assert_eq!(heard(&mut f), [0, 2, 1, 2], "{protocol}");
    }
}

/// Without `CAP_NET_ADMIN` no group of `NETLINK_USERSOCK` is joined, left or
/// bound to, whichever it is and whatever else is wrong.
#[test]
fn a_usersock_group_needs_cap_net_admin_first() {
    let mut f = network_fixture(&[]);
    let fd = f.ret(41, [16, 3, 2, 0, 0, 0]);
    let bind = |f: &mut Fixture, port: u32, groups: u32| {
        let mut raw = [0; 12];
        raw[0] = 16;
        raw[4..8].copy_from_slice(&port.to_le_bytes());
        raw[8..].copy_from_slice(&groups.to_le_bytes());
        f.mem.write(GuestAddr(DATA + 0x400), &raw).unwrap();
        f.ret(49, [fd, DATA + 0x400, 12, 0, 0, 0]) as i64
    };
    let option = |f: &mut Fixture, name: u64, group: u32| {
        f.mem
            .write(GuestAddr(DATA + 0x400), &group.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, 270, name, DATA + 0x400, 4, 0]) as i64
    };
    assert_eq!(bind(&mut f, 71, 0), 0);
    assert_eq!(
        [0, 1, 33].map(|group| option(&mut f, 1, group)),
        [-22, 0, -22]
    );
    assert_eq!(f.ret(105, [1000, 0, 0, 0, 0, 0]), 0);
    for group in [0, 1, 32, 33] {
        assert_eq!([1, 2].map(|name| option(&mut f, name, group)), [-1, -1]);
    }
    assert_eq!((bind(&mut f, 72, 1), bind(&mut f, 72, 0)), (-1, -22));
}

/// A netlink send that waits goes where its socket was connected to as it
/// began, whatever it is connected to meanwhile.
#[test]
fn a_waiting_netlink_send_keeps_where_it_goes() {
    for len in [1000, 4_193_985] {
        for call in [1, 44] {
            for peer in [(77, 1), (78, 0), (78, 1)] {
                let mut f = network_fixture(&[]);
                let [first, second, from] = [(); 3].map(|()| f.ret(41, [16, 3, 0, 0, 0, 0]));
                f.mem
                    .write(GuestAddr(DATA + 0x300), &i32::to_le_bytes(4 << 20))
                    .unwrap();
                assert_eq!(f.ret(54, [from, 1, 7, DATA + 0x300, 4, 0]), 0);
                for (fd, port) in [(second, 78u32), (first, 77)] {
                    let mut raw = [0; 12];
                    raw[0] = 16;
                    raw[4..8].copy_from_slice(&port.to_le_bytes());
                    f.mem.write(GuestAddr(DATA + 0x400), &raw).unwrap();
                    assert_eq!(f.ret(49, [fd, DATA + 0x400, 12, 0, 0, 0]), 0);
                }
                assert_eq!(f.ret(42, [from, DATA + 0x400, 12, 0, 0, 0]), 0);
                let bytes = f.ret(9, [0, 5 << 20, 3, 0x22, u64::MAX, 0]);
                let mut filled = 0;
                while f.ret(44, [from, bytes, 100_000, 0x40, 0, 0]) == 100_000 {
                    filled += 1;
                }
                let file = |f: &Fixture, fd| f.kernel.files.descriptor(fd).unwrap().file;
                let (sender, receiver) = (file(&f, from), file(&f, first));
                *f.host.action.lock().unwrap() = Some(Box::new(move || {
                    crate::netlink::of(&sender).unwrap().connect_to(peer);
                    for _ in 0..filled {
                        assert_eq!(receiver.read(&mut [0; 100_000]), Ok(100_000));
                    }
                }));
                let what = format!("call {call}, {len}, {peer:?}");
                assert_eq!(f.ret(call, [from, bytes, len, 0, 0, 0]), len, "{what}");
                assert!(f.host.action.lock().unwrap().is_none(), "{what}");
                let mut receive = |fd| {
                    f.mem
                        .write(GuestAddr(DATA + 0x500), &12u32.to_le_bytes())
                        .unwrap();
                    let place = [fd, bytes, 5 << 20, 0x40, DATA + 0x400, DATA + 0x500];
                    let came = f.ret(45, place) as i64;
                    (came, f.mem.read_u64(GuestAddr(DATA + 0x404)).unwrap() >> 32)
                };
                assert_eq!(receive(first), (len as i64, 0), "{what}");
                assert_eq!(receive(second).0, -11, "{what}");
            }
        }
    }
}

/// The files of `/proc/sys/net/core`: what a write takes, what a new socket
/// starts with, and what `SO_SNDBUF` and `SO_RCVBUF` take of a socket there
/// already. A new network namespace shows the same values and no one writes
/// them there. All as Linux 7.4 gave.
#[test]
fn the_net_core_files_bound_and_start_every_socket_s_buffers() {
    let mut f = network_fixture(&[]);
    let path = |name: &str| format!("/proc/sys/net/core/{name}\0").into_bytes();
    let read = |f: &mut Fixture, name: &str| read_file(f, &path(name));
    let open = |f: &mut Fixture, name: &str| {
        f.mem.write(GuestAddr(DATA + 0x400), &path(name)).unwrap();
        f.ret(257, [-100i64 as u64, DATA + 0x400, 1, 0, 0, 0]) as i64
    };
    let write = |f: &mut Fixture, name: &str, value: &str| {
        let fd = open(f, name) as u64;
        f.mem
            .write(GuestAddr(DATA + 0x500), value.as_bytes())
            .unwrap();
        let r = f.ret(1, [fd, DATA + 0x500, value.len() as u64, 0, 0, 0]) as i64;
        assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
        r
    };
    let set = |f: &mut Fixture, fd: u64, option: u64, value: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x300), &value.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [fd, 1, option, DATA + 0x300, 4, 0]), 0);
        int_option(f, fd, 1, option).1
    };
    let buffers = |f: &mut Fixture, fd: u64| {
        let send = int_option(f, fd, 1, 7).1;
        (send, int_option(f, fd, 1, 8).1)
    };
    for (name, first, least) in [
        ("rmem_default", "212992\n", 2304),
        ("rmem_max", "4194304\n", 2304),
        ("wmem_default", "212992\n", 4608),
        ("wmem_max", "4194304\n", 4608),
    ] {
        assert_eq!(read(&mut f, name), first);
        for bad in [
            "0",
            "-1",
            "2147483648",
            "9003x",
            " ",
            &(least - 1).to_string(),
        ] {
            assert_eq!(write(&mut f, name, bad), -22, "{name} {bad}");
        }
        assert_eq!(write(&mut f, name, ""), 0);
        assert_eq!(read(&mut f, name), first);
        for (good, shown) in [
            (least.to_string(), least),
            ("2147483647".to_owned(), i32::MAX),
            ("0x2000".to_owned(), 8192),
            (" 9000\n".to_owned(), 9000),
        ] {
            assert_eq!(write(&mut f, name, &good), good.len() as i64);
            assert_eq!(read(&mut f, name), format!("{shown}\n"));
        }
        assert_eq!(write(&mut f, name, first), first.len() as i64);
    }
    // UDP over IPv4 and IPv6, AF_UNIX's three, AF_NETLINK and AF_MCTP.
    let kinds = [[2, 2], [10, 2], [1, 1], [1, 2], [1, 5], [16, 3], [45, 2]];
    let old: Vec<u64> = kinds
        .iter()
        .map(|&[family, kind]| f.ret(41, [family, kind, 0, 0, 0, 0]))
        .collect();
    // Also past the maximums.
    for (send, receive) in [(50_000, 60_001), (8_000_000, 9_000_000)] {
        write(&mut f, "wmem_default", &send.to_string());
        write(&mut f, "rmem_default", &receive.to_string());
        for (&[family, kind], &old) in kinds.iter().zip(&old) {
            let new = f.ret(41, [family, kind, 0, 0, 0, 0]);
            assert_eq!(buffers(&mut f, new), (send, receive), "{family} {kind}");
            assert_eq!(buffers(&mut f, old), (212_992, 212_992));
            assert_eq!(f.ret(3, [new, 0, 0, 0, 0, 0]), 0);
        }
        // TCP has its own.
        let tcp = f.ret(41, [2, 1, 0, 0, 0, 0]);
        assert_eq!(buffers(&mut f, tcp), (16_384, 131_072));
        assert_eq!(f.ret(3, [tcp, 0, 0, 0, 0, 0]), 0);
    }
    write(&mut f, "wmem_max", "20000");
    write(&mut f, "rmem_max", "30000");
    for &fd in &old {
        assert_eq!(buffers(&mut f, fd), (212_992, 212_992));
        assert_eq!(set(&mut f, fd, 7, 100_000), 40_000);
        assert_eq!(set(&mut f, fd, 8, -1), 60_000);
        assert_eq!(set(&mut f, fd, 8, 5000), 10_000);
    }
    write(&mut f, "wmem_max", "2147483647");
    write(&mut f, "rmem_max", "2147483647");
    for &fd in &old {
        assert_eq!(set(&mut f, fd, 7, 1 << 30), i32::MAX - 1);
        assert_eq!(set(&mut f, fd, 8, -1), i32::MAX - 1);
    }
    let mode = |f: &mut Fixture| {
        f.mem
            .write(GuestAddr(DATA + 0x400), &path("wmem_max"))
            .unwrap();
        assert_eq!(f.ret(4, [DATA + 0x400, DATA + 0x500, 0, 0, 0, 0]), 0);
        f.mem.read_u64(GuestAddr(DATA + 0x518)).unwrap() as u32
    };
    assert_eq!(mode(&mut f), 0o100_644);
    // CLONE_NEWNET.
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    assert_eq!(mode(&mut f), 0o100_444);
    assert_eq!(read(&mut f, "wmem_max"), "2147483647\n");
    assert_eq!(open(&mut f, "wmem_max"), -13);
    let new = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(buffers(&mut f, new), (8_000_000, 9_000_000));
    // An open file does not keep its network namespace: without it a read
    // is `ENOENT`.
    f.mem
        .write(GuestAddr(DATA + 0x400), &path("wmem_max"))
        .unwrap();
    let kept = f.ret(257, [-100i64 as u64, DATA + 0x400, 0, 0, 0, 0]);
    assert_eq!(f.ret(3, [new, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.ret(0, [kept, DATA + 0x500, 16, 0, 0, 0]) as i64, -2);
}

/// `SO_SNDBUFFORCE` and `SO_RCVBUFFORCE` pass the maximums, on every kind of
/// socket, for whoever has `CAP_NET_ADMIN` over the machine: not the root of
/// a user namespace, even in a network namespace it owns. A negative size is
/// 0. All as Linux 7.4 gave, but for `AF_MCTP`, which its kernel had not.
#[test]
fn forced_buffers_pass_the_maximums_for_the_machine_s_root() {
    let mut f = network_fixture(&[]);
    // TCP, UDP over IPv4 and IPv6, AF_UNIX's three, AF_NETLINK and AF_MCTP.
    let kinds = [
        [2, 1],
        [2, 2],
        [10, 2],
        [1, 1],
        [1, 2],
        [1, 5],
        [16, 3],
        [45, 2],
    ];
    let force = |f: &mut Fixture, fd: u64, option: u64, value: i32, len: u64| {
        f.mem
            .write(GuestAddr(DATA + 0x300), &value.to_le_bytes())
            .unwrap();
        f.ret(54, [fd, 1, option, DATA + 0x300, len, 0]) as i64
    };
    let sockets =
        |f: &mut Fixture| kinds.map(|[family, kind]| f.ret(41, [family, kind, 0, 0, 0, 0]));
    for fd in sockets(&mut f) {
        for (option, least) in [(7, 4608), (8, 2304)] {
            for (value, kept) in [
                (0, least),
                (5000, 10_000),
                (-1, least),
                (i32::MIN, least),
                (4_194_305, 8_388_610),
                (1_073_741_822, i32::MAX - 3),
                (1_073_741_824, i32::MAX - 1),
                (i32::MAX, i32::MAX - 1),
            ] {
                assert_eq!(force(&mut f, fd, option + 25, value, 4), 0);
                assert_eq!(int_option(&mut f, fd, 1, option), (0, kept), "{value}");
            }
            assert_eq!(force(&mut f, fd, option + 25, 0, 3), -22);
            assert_eq!(int_option(&mut f, fd, 1, option + 25).0 as i64, -92);
        }
    }
    // CLONE_NEWUSER, then CLONE_NEWNET too.
    for flags in [0x1000_0000, 0x4000_0000] {
        assert_eq!(f.ret(272, [flags, 0, 0, 0, 0, 0]), 0);
        for fd in sockets(&mut f) {
            for option in [7, 8] {
                let before = int_option(&mut f, fd, 1, option);
                assert_eq!(force(&mut f, fd, option + 25, 5000, 4), -1);
                assert_eq!(int_option(&mut f, fd, 1, option), before);
                // The length is looked at first.
                assert_eq!(force(&mut f, fd, option + 25, 5000, 3), -22);
            }
        }
    }
}

#[path = "socket_memory_tests.rs"]
mod socket_memory_tests;
/// `EPOLLEXCLUSIVE` is taken and ignored: each epoll that watches the file
/// has its event, and `epoll_ctl` accepts what Linux refuses with `EINVAL`:
/// the flag in an `EPOLL_CTL_MOD`, a change of an interest added with it,
/// one with `EPOLLONESHOT` or `EPOLLRDHUP`, and one in an epoll.
#[test]
fn epoll_exclusive_is_accepted_and_ignored() {
    const IN: u32 = 1;
    const RDHUP: u32 = 0x2000;
    const EXCLUSIVE: u32 = 1 << 28;
    const ONESHOT: u32 = 1 << 30;
    let mut f = network_fixture(&[]);
    let fd = f.event(0);
    let epolls = [f.epoll(), f.epoll()];
    for e in epolls {
        assert_eq!(f.add(e, fd, IN | EXCLUSIVE, 7), 0);
    }
    assert_eq!(f.put(fd, 1), 8);
    for e in epolls {
        assert_eq!(f.poll(e, 0), 1);
        assert_eq!(read_u32(&f, DATA + 64), IN);
        assert_eq!(f.data(), 7);
    }
    for events in [IN | EXCLUSIVE, IN] {
        f.mem.write(GuestAddr(DATA), &events.to_le_bytes()).unwrap();
        assert_eq!(f.ret(233, [epolls[0], 3, fd, DATA, 0, 0]), 0);
    }
    for events in [ONESHOT, RDHUP] {
        let e = f.epoll();
        assert_eq!(f.add(e, fd, IN | EXCLUSIVE | events, 1), 0);
    }
    let outer = f.epoll();
    assert_eq!(f.add(outer, epolls[1], IN | EXCLUSIVE, 1), 0);
}
/// What wakes every waiter of a socket lists it for an edge-triggered epoll
/// that watches it for output alone, with its event, before a file that
/// woke after: its own shutdown, of a connected UDP socket too, and the
/// peer's shutdown and close.
#[test]
fn an_epoll_for_output_hears_of_a_shutdown() {
    const OUT: u32 = 4;
    const ET: u32 = 1 << 31;
    for (domain, kind, what) in [
        (1, 1, "own"),
        (1, 1, "peer"),
        (1, 1, "close"),
        (1, 2, "own"),
        (1, 5, "own"),
        (1, 5, "peer"),
        (1, 5, "close"),
        (2, 1, "own"),
        (2, 1, "peer"),
        (2, 1, "close"),
        (2, 2, "own"),
    ] {
        let mut f = network_fixture(&[]);
        let (own, peer) = if domain == 1 {
            assert_eq!(f.ret(53, [1, kind, 0, DATA + 0x100, 0, 0]), 0);
            let pair = f.mem.read_u64(GuestAddr(DATA + 0x100)).unwrap();
            (pair & 0xffff_ffff, pair >> 32)
        } else {
            let listener = f.ret(41, [2, kind, 0, 0, 0, 0]);
            f.mem
                .write(
                    GuestAddr(DATA + 0x100),
                    &0x0100_007f_0000_0002u64.to_le_bytes(),
                )
                .unwrap();
            f.mem
                .write(GuestAddr(DATA + 0x110), &16u32.to_le_bytes())
                .unwrap();
            assert_eq!(f.ret(49, [listener, DATA + 0x100, 16, 0, 0, 0]), 0);
            assert_eq!(
                f.ret(51, [listener, DATA + 0x100, DATA + 0x110, 0, 0, 0]),
                0
            );
            if kind == 1 {
                assert_eq!(f.ret(50, [listener, 4, 0, 0, 0, 0]), 0);
            }
            let own = f.ret(41, [2, kind, 0, 0, 0, 0]);
            assert_eq!(f.ret(42, [own, DATA + 0x100, 16, 0, 0, 0]), 0);
            let peer = if kind == 1 {
                f.ret(43, [listener, 0, 0, 0, 0, 0])
            } else {
                0
            };
            (own, peer)
        };
        let other = f.event(0);
        let e = f.epoll();
        assert_eq!(f.add(e, own, OUT | ET, 1), 0);
        assert_eq!(f.add(e, other, 1 | ET, 2), 0);
        assert_eq!(f.poll(e, 0), 1, "{domain} {kind} {what}");
        assert_eq!(f.poll(e, 0), 0, "{domain} {kind} {what}");
        match what {
            "own" => assert_eq!(f.ret(48, [own, 1, 0, 0, 0, 0]), 0),
            "peer" => assert_eq!(f.ret(48, [peer, 1, 0, 0, 0, 0]), 0),
            _ => assert_eq!(f.ret(3, [peer, 0, 0, 0, 0, 0]), 0),
        }
        assert_eq!(f.put(other, 1), 8);
        assert_eq!(f.poll(e, 0), 2, "{domain} {kind} {what}");
        assert_eq!(f.data(), 1, "{domain} {kind} {what}");
    }
}
/// A pipe's write end shows an error once its last reader is gone, to `poll`
/// and to an epoll that did not ask for one, and none while it has one.
#[test]
fn a_pipe_without_readers_shows_an_error_to_its_writer() {
    let mut f = network_fixture(&[]);
    assert_eq!(f.ret(293, [DATA + 0x100, 0, 0, 0, 0, 0]), 0);
    let ends = f.mem.read_u64(GuestAddr(DATA + 0x100)).unwrap();
    let (reader, writer) = (ends & 0xffff_ffff, ends >> 32);
    let e = f.epoll();
    assert_eq!(f.add(e, writer, 1 | 1 << 31, 1), 0);
    assert_eq!(f.poll(e, 0), 0);
    let revents = |f: &mut Fixture| {
        let entry = writer | 4 << 32;
        f.mem
            .write(GuestAddr(DATA + 0x200), &entry.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(7, [DATA + 0x200, 1, 0, 0, 0, 0]), 1);
        f.mem.read_u64(GuestAddr(DATA + 0x200)).unwrap() >> 48
    };
    assert_eq!(revents(&mut f), 4);
    assert_eq!(f.ret(3, [reader, 0, 0, 0, 0, 0]), 0);
    assert_eq!(revents(&mut f), 4 | 8);
    assert_eq!(f.poll(e, 0), 1);
    assert_eq!(read_u32(&f, DATA + 64), 8);
}
/// A full pipe has no room for its writer once its last reader is gone
/// either, only the error.
#[test]
fn a_full_pipe_without_readers_shows_no_room() {
    let mut f = network_fixture(&[]);
    assert_eq!(f.ret(293, [DATA + 0x100, 0x800, 0, 0, 0, 0]), 0);
    let ends = f.mem.read_u64(GuestAddr(DATA + 0x100)).unwrap();
    let (reader, writer) = (ends & 0xffff_ffff, ends >> 32);
    while f.ret(1, [writer, DATA + 0x1000, 4096, 0, 0, 0]) == 4096 {}
    let (level, edge) = (f.epoll(), f.epoll());
    assert_eq!(f.add(level, writer, 4, 1), 0);
    assert_eq!(f.add(edge, writer, 4 | 1 << 31, 1), 0);
    assert_eq!((f.poll(level, 0), f.poll(edge, 0)), (0, 0));
    assert_eq!(f.ret(3, [reader, 0, 0, 0, 0, 0]), 0);
    for (epoll, again) in [(level, 1), (edge, 0)] {
        assert_eq!(f.poll(epoll, 0), 1);
        assert_eq!(read_u32(&f, DATA + 64), 8);
        assert_eq!(f.poll(epoll, 0), again);
    }
}
/// A socket tells of each thing once, by an edge, though a wait of another
/// thread comes between a change and the wake-up that tells of it: Linux's
/// waits do not look at a file that did not wake. What is done twice, as a
/// shutdown or an error after another, is told of twice.
#[test]
fn a_wait_beside_a_wake_up_reports_a_socket_once() {
    use std::sync::mpsc::channel;
    const MASKS: [u32; 4] = [0x2000, 1, 4, 0x2007];
    type Epoll = Arc<dyn paludarium_host::FileHandle>;
    fn wait(epoll: &Epoll) -> Vec<u32> {
        let any = epoll.as_any().unwrap();
        let epoll = any.downcast_ref::<crate::epoll::EpollInstance>().unwrap();
        epoll.collect(4).into_iter().map(|(mask, _)| mask).collect()
    }
    // The reports of what is done once and then again, for a socket watched
    // for `mask`, with a wait before each wake-up if `early`.
    let reports = |what: &str, mask: u32, early: bool| {
        let mut f = network_fixture(&["one.example:443", "two.example:443"]);
        let kind = if what.starts_with("udp") { 2 } else { 1 };
        let listener = f.ret(41, [2, kind | 0x800, 0, 0, 0, 0]);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 9000);
        assert_eq!(f.ret(49, [listener, DATA + 0x100, 16, 0, 0, 0]), 0);
        if kind == 1 {
            assert_eq!(f.ret(50, [listener, 4, 0, 0, 0, 0]), 0);
        }
        let own = f.ret(41, [2, kind, 0, 0, 0, 0]);
        if what == "udp error" {
            inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 9);
        }
        if !matches!(what, "udp unconnected" | "udp answer") {
            assert_eq!(f.ret(42, [own, DATA + 0x100, 16, 0, 0, 0]), 0);
        }
        let nonblocking = 0x802;
        assert_eq!(f.ret(72, [own, 4, nonblocking, 0, 0, 0]), 0);
        let peer = if kind == 1 {
            f.ret(43, [listener, 0, 0, 0, 0, 0])
        } else {
            0
        };
        if what == "udp answer" {
            inet_address(&f, DATA + 0x100, [10, 0, 0, 1], 53);
            for name in ["one.example", "two.example"] {
                let len = dns_query(&f, DATA + 0x1000, name, 1);
                let sent = f.ret(44, [own, DATA + 0x1000, len, 0, DATA + 0x100, 16]);
                assert_eq!(sent, len);
            }
        }
        let watched = if what == "tcp listener" {
            listener
        } else {
            own
        };
        let e = f.epoll();
        assert_eq!(f.add(e, watched, mask | 1 << 31, 1), 0);
        let epoll = f.kernel.files.descriptor(e).unwrap().file;
        wait(&epoll);
        // The waits beside the wake-ups, each on a thread of its own.
        let beside = Arc::new(std::sync::Mutex::new(Vec::new()));
        if early {
            let (epoll, beside) = (Arc::clone(&epoll), Arc::clone(&beside));
            crate::inet::BEFORE_WAKE.set(Some(Box::new(move || {
                let epoll = Arc::clone(&epoll);
                let (done, over) = channel();
                let one = std::thread::spawn(move || {
                    let told = wait(&epoll);
                    let _ = done.send(());
                    told
                });
                beside.lock().unwrap().push(one);
                // A wait held up until the wake-up is given goes on then.
                let _ = over.recv_timeout(std::time::Duration::from_millis(20));
            })));
        }
        [0, 1].map(|turn| {
            match what {
                "udp shutdown" | "udp unconnected" | "tcp shutdown" => {
                    f.ret(48, [own, 1, 0, 0, 0, 0]);
                }
                "udp both" => {
                    f.ret(48, [own, 2, 0, 0, 0, 0]);
                }
                "tcp peer" => {
                    f.ret(48, [peer, 1, 0, 0, 0, 0]);
                }
                "tcp data" => assert_eq!(f.put(peer, 1), 8),
                "tcp urgent" => assert_eq!(f.ret(44, [peer, DATA, 1, 1, 0, 0]), 1),
                "udp error" => {
                    // The second send only takes the first one's error.
                    while f.ret(44, [own, DATA, 1, 0, 0, 0]) != 1 {}
                }
                "udp answer" => {
                    let lookup = f.host.lookups.lock().unwrap()[turn].1.clone();
                    lookup.finish(Ok(vec!["192.0.2.7".parse().unwrap()]));
                }
                _ => {
                    let client = f.ret(41, [2, 1, 0, 0, 0, 0]);
                    assert_eq!(f.ret(42, [client, DATA + 0x100, 16, 0, 0, 0]), 0);
                }
            }
            let mut told = wait(&epoll);
            // What each of them took, however late its thread goes on.
            for one in beside.lock().unwrap().drain(..) {
                told.extend(one.join().unwrap());
            }
            if what == "udp answer" {
                assert!((f.ret(0, [own, DATA + 0x1000, 512, 0, 0, 0]) as i64) > 0);
            }
            told
        })
    };
    // For each of `MASKS`, how often the first and the second are told of.
    const TOLD: [(&str, [[usize; 2]; 4]); 10] = [
        ("udp shutdown", [[0, 0], [0, 0], [1, 1], [1, 1]]),
        ("udp both", [[1, 1], [1, 1], [1, 1], [1, 1]]),
        ("udp unconnected", [[0, 0], [0, 0], [1, 1], [1, 1]]),
        ("udp error", [[1, 1], [1, 1], [1, 1], [1, 1]]),
        ("udp answer", [[0, 0], [1, 1], [0, 0], [1, 1]]),
        ("tcp shutdown", [[0, 0], [0, 0], [1, 1], [1, 1]]),
        ("tcp peer", [[1, 0], [1, 0], [1, 0], [1, 0]]),
        ("tcp data", [[0, 0], [1, 1], [0, 0], [1, 1]]),
        ("tcp urgent", [[0, 0], [0, 1], [0, 0], [1, 1]]),
        ("tcp listener", [[0, 0], [1, 1], [0, 0], [1, 1]]),
    ];
    let turned = std::cell::Cell::new(0);
    for (what, expected) in TOLD {
        for (mask, expected) in MASKS.into_iter().zip(expected) {
            for early in [false, true] {
                let told = reports(what, mask, early);
                crate::inet::BEFORE_WAKE.set(None);
                let once = told.each_ref().map(Vec::len);
                assert_eq!(once, expected, "{what} {mask:#x}, early {early}: {told:x?}");
                turned.set(turned.get() + 1);
            }
        }
    }
    assert_eq!(turned.get(), TOLD.len() * 8);
}

/// The changes of an internet socket that wake nobody, which an epoll must
/// find all the same: `State::check` fails at the wait after one that did
/// not ask for a look, and so does the count.
#[test]
fn an_epoll_finds_what_a_socket_s_own_calls_change() {
    const IN: u32 = 1;
    const RDHUP: u32 = 0x2000;
    const ET: u32 = 1 << 31;
    let mut f = network_fixture(&[]);
    let address = DATA + 0x100;
    // `shutdown(SHUT_RD)` of a UDP socket, though it is not connected.
    let udp = f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    let e = f.epoll();
    assert_eq!(f.add(e, udp, IN, 1), 0);
    assert_eq!(f.poll(e, 0), 0);
    assert_eq!(
        f.ret(48, [udp, 0, 0, 0, 0, 0]),
        Errno(107).to_syscall_return()
    );
    assert_eq!(f.poll(e, 0), 1);
    // And of a TCP connection.
    let (listener, port) = loopback_listener(&mut f, 8);
    let client = loopback_client(&mut f, port);
    let e = f.epoll();
    assert_eq!(f.add(e, client, IN | RDHUP, 2), 0);
    assert_eq!(f.poll(e, 0), 0);
    assert_eq!(f.ret(48, [client, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.poll(e, 0), 1);
    // A connection refused as it starts.
    let refused = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    let e = f.epoll();
    assert_eq!(f.add(e, refused, IN | ET, 3), 0);
    // Hung up until it connects.
    assert_eq!(f.poll(e, 0), 1);
    assert_eq!(f.poll(e, 0), 0);
    inet_address(&f, address, [127, 0, 0, 1], 9);
    assert_eq!(
        f.ret(42, [refused, address, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    assert_eq!(f.poll(e, 0), 1);
    // The error `recvmmsg` keeps for later, after a message: the second
    // entry's iovec cannot be read.
    let udp = f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, address, [127, 0, 0, 1], 7051);
    assert_eq!(f.ret(49, [udp, address, 16, 0, 0, 0]), 0);
    let e = f.epoll();
    assert_eq!(f.add(e, udp, RDHUP, 4), 0);
    for _ in 0..2 {
        assert_eq!(f.ret(44, [udp, DATA, 1, 0, address, 16]), 1);
    }
    let entries = DATA + 0x800;
    f.mem.write(GuestAddr(entries), &[0; 128]).unwrap();
    for (entry, iovec) in [(entries, DATA + 0x900), (entries + 64, 8)] {
        f.mem.write_u64(GuestAddr(entry + 16), iovec).unwrap();
        f.mem.write_u64(GuestAddr(entry + 24), 1).unwrap();
    }
    f.mem
        .write_u64(GuestAddr(DATA + 0x900), DATA + 0xa00)
        .unwrap();
    f.mem.write_u64(GuestAddr(DATA + 0x908), 8).unwrap();
    assert_eq!(f.poll(e, 0), 0);
    assert_eq!(f.ret(299, [udp, entries, 2, 0x40, 0, 0]), 1);
    assert_eq!(f.poll(e, 0), 1);
    assert_eq!(f.ret(3, [listener, 0, 0, 0, 0, 0]), 0);
}

/// A name's lookup numbers its answer as it starts, before that comes.
#[test]
fn an_epoll_finds_a_query_that_waits_for_its_answer() {
    let mut f = network_fixture(&["example.com:443"]);
    let udp = f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    let e = f.epoll();
    assert_eq!(f.add(e, udp, 1, 1), 0);
    assert_eq!(f.poll(e, 0), 0);
    inet_address(&f, DATA + 0x100, [10, 0, 0, 1], 53);
    let len = dns_query(&f, DATA + 0x200, "example.com", 1);
    assert_eq!(
        f.ret(44, [udp, DATA + 0x200, len, 0, DATA + 0x100, 16]),
        len
    );
    assert_eq!(f.poll(e, 0), 0);
    let (_, lookup) = f.host.lookups.lock().unwrap()[0].clone();
    lookup.finish(Ok(vec!["192.0.2.5".parse().unwrap()]));
    assert_eq!(f.poll(e, 0), 1);
}

/// Stamps an io_uring command took and put back are waiting again, though
/// a wait in between found none.
#[test]
fn an_epoll_finds_the_stamps_put_back() {
    let mut f = network_fixture(&[]);
    // A stamp of no time is not taken.
    f.host.now.store(SECOND, Ordering::SeqCst);
    let udp = f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    // `SOF_TIMESTAMPING_TX_SOFTWARE`, `SOFTWARE` and `OPT_TSONLY`.
    f.mem
        .write(GuestAddr(DATA + 0x200), &2066u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [udp, 1, 37, DATA + 0x200, 4, 0]), 0);
    let e = f.epoll();
    assert_eq!(f.add(e, udp, 0, 1), 0);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 7052);
    let to = f.ret(41, [2, 2, 0, 0, 0, 0]);
    assert_eq!(f.ret(49, [to, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(44, [udp, DATA, 1, 0, DATA + 0x100, 16]), 1);
    assert_eq!(f.poll(e, 0), 1);
    let file = Arc::clone(&f.kernel.files.descriptor(udp).unwrap().file);
    let socket = crate::inet::of(&file).unwrap();
    let taken = socket.take_tx_stamps();
    assert_eq!(taken.len(), 1);
    assert_eq!(f.poll(e, 0), 0);
    socket.put_back(taken);
    assert_eq!(f.poll(e, 0), 1);
}

/// A TCP socket that waits for room below its low-water mark: a new mark,
/// its own or its namespace's, and bytes that go out, which the peer never
/// gets, are no wake-up, but an epoll finds them.
#[test]
fn an_epoll_finds_room_below_the_low_water_mark() {
    const OUT: u32 = 4;
    let mut f = network_fixture(&[]);
    let option = |f: &mut Fixture, fd: u64, name: u64, value: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &value.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [fd, 6, name, DATA + 0x200, 4, 0]), 0);
    };
    let namespace = |f: &mut Fixture, value: &[u8]| {
        f.mem
            .write(
                GuestAddr(DATA + 0x400),
                b"/proc/sys/net/ipv4/tcp_notsent_lowat\0",
            )
            .unwrap();
        let fd = f.ret(257, [-100i64 as u64, DATA + 0x400, 1, 0, 0, 0]);
        f.mem.write(GuestAddr(DATA + 0x500), value).unwrap();
        let len = value.len() as u64;
        assert_eq!(f.ret(1, [fd, DATA + 0x500, len, 0, 0, 0]), len);
        assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
    };
    let (listener, port) = loopback_listener(&mut f, 8);
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    // Corked, 100 bytes wait to be sent.
    option(&mut f, client, 3, 1);
    option(&mut f, client, 25, 50);
    assert_eq!(f.ret(44, [client, DATA, 40, 0x40, 0, 0]), 40);
    assert_eq!(f.ret(44, [client, DATA, 60, 0x40, 0, 0]), 60);
    let e = f.epoll();
    assert_eq!(f.add(e, client, OUT, 1), 0);
    assert_eq!(f.poll(e, 0), 0);
    option(&mut f, client, 25, 1000);
    assert_eq!(f.poll(e, 0), 1);
    // The namespace's.
    namespace(&mut f, b"50");
    option(&mut f, client, 25, 0);
    assert_eq!(f.poll(e, 0), 0);
    namespace(&mut f, b"1000");
    assert_eq!(f.poll(e, 0), 1);
    // The server's filter drops all, and a write fills the segment, which
    // goes: nothing is unsent, and nothing has come.
    let info = tcp_info(&mut f, client, 232).1;
    let segment = u64::from(u32::from_le_bytes(info[16..20].try_into().unwrap()));
    assert!(segment > 1000, "{segment}");
    classic_filter(&mut f, server, &[(0x06, 0, 0, 0)]);
    option(&mut f, client, 25, 150);
    assert_eq!(f.poll(e, 0), 0);
    let mut iovecs = Vec::new();
    let mut left = segment - 100;
    while left > 0 {
        let piece = left.min(4096);
        iovecs.extend_from_slice(&(DATA + 0x1000).to_le_bytes());
        iovecs.extend_from_slice(&piece.to_le_bytes());
        left -= piece;
    }
    f.mem.write(GuestAddr(DATA + 0x2000), &iovecs).unwrap();
    let count = iovecs.len() as u64 / 16;
    assert_eq!(
        f.ret(20, [client, DATA + 0x2000, count, 0, 0, 0]),
        segment - 100
    );
    assert_eq!(f.poll(e, 0), 1);
}

/// Bytes that reach the peer and leave too little room to wake a writer
/// still move what an epoll compares.
#[test]
fn an_epoll_finds_bytes_that_go_and_leave_too_little_room() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 8);
    let set = |f: &mut Fixture, fd: u64, level: u64, name: u64, value: i32| {
        f.mem
            .write(GuestAddr(DATA + 0x200), &value.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [fd, level, name, DATA + 0x200, 4, 0]), 0);
    };
    set(&mut f, listener, 1, 8, 2304);
    let client = loopback_client(&mut f, port);
    let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
    set(&mut f, client, 6, 1, 1);
    for _ in 0..4 {
        assert_eq!(f.ret(44, [client, DATA + 0x1000, 4096, 0x40, 0, 0]), 4096);
    }
    set(&mut f, client, 6, 25, 1000);
    let e = f.epoll();
    assert_eq!(f.add(e, client, 4, 1), 0);
    assert_eq!(f.poll(e, 0), 0);
    let departures = |f: &Fixture| {
        let file = Arc::clone(&f.kernel.files.descriptor(client).unwrap().file);
        file.readiness().unwrap().2
    };
    let before = departures(&f);
    for _ in 0..8 {
        assert!((f.ret(0, [server, DATA + 0x3000, 512, 0, 0, 0]) as i64) > 0);
        if departures(&f) != before {
            break;
        }
    }
    assert_ne!(departures(&f), before);
    assert_eq!(f.poll(e, 0), 0);
}

/// A handshake tried again at its time is found by a wait then, though no
/// system call of its socket ran it, and by one on an epoll that watches
/// that epoll.
#[test]
fn an_epoll_runs_what_is_due_before_it_looks() {
    for nested in [false, true] {
        let mut f = network_fixture(&[]);
        let (listener, port) = loopback_listener(&mut f, 0);
        let _first = loopback_client(&mut f, port);
        let waiting = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(
            f.ret(42, [waiting, DATA + 0x100, 16, 0, 0, 0]),
            Errno(115).to_syscall_return()
        );
        let inner = f.epoll();
        assert_eq!(f.add(inner, waiting, 4, 1), 0);
        let e = if nested {
            let outer = f.epoll();
            assert_eq!(f.add(outer, inner, 1, 2), 0);
            outer
        } else {
            inner
        };
        assert!((f.ret(43, [listener, 0, 0, 0, 0, 0]) as i64) >= 0);
        assert_eq!(f.poll(e, 0), 0);
        f.host.now.store(SECOND, Ordering::SeqCst);
        assert_eq!(f.poll(e, 0), 1, "{nested}");
    }
}
/// What is due runs too before a `poll` of the epoll itself looks.
#[test]
fn an_epoll_that_is_polled_runs_what_is_due_before_it_looks() {
    let mut f = network_fixture(&[]);
    let (listener, port) = loopback_listener(&mut f, 0);
    let _first = loopback_client(&mut f, port);
    let waiting = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(
        f.ret(42, [waiting, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    let e = f.epoll();
    assert_eq!(f.add(e, waiting, 4, 1), 0);
    assert!((f.ret(43, [listener, 0, 0, 0, 0, 0]) as i64) >= 0);
    let mut pollfd = (e as i32).to_le_bytes().to_vec();
    pollfd.extend([1, 0, 0, 0]);
    f.mem.write(GuestAddr(DATA + 0x300), &pollfd).unwrap();
    assert_eq!(f.ret(7, [DATA + 0x300, 1, 0, 0, 0, 0]), 0);
    f.host.now.store(SECOND, Ordering::SeqCst);
    assert_eq!(f.ret(7, [DATA + 0x300, 1, 0, 0, 0, 0]), 1);
}
/// Bytes the host took from a connection that is still not writable are no
/// wake-up, but the epoll hears of them, as [`FileHandle::tells_every_change`]
/// says: its check beside each wait would find the change untold.
#[test]
fn an_epoll_hears_of_room_that_wakes_no_writer() {
    let mut f = network_fixture(&["127.0.0.1"]);
    let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 80);
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    let stream = f.host.streams.lock().unwrap()[0].clone();
    stream.connected(None);
    f.mem
        .write(GuestAddr(DATA + 0x200), &1000u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [fd, 6, 25, DATA + 0x200, 4, 0]), 0);
    assert_eq!(f.ret(1, [fd, DATA + 0x1000, 2000, 0, 0, 0]), 2000);
    let e = f.epoll();
    assert_eq!(f.add(e, fd, 4, 1), 0);
    assert_eq!(f.poll(e, 0), 0);
    // 1,200 bytes are left, then 400.
    assert_eq!(stream.take(800).len(), 800);
    assert_eq!(f.poll(e, 0), 0);
    assert_eq!(stream.take(800).len(), 800);
    assert_eq!(f.poll(e, 0), 1);
}

/// A datagram that leaves its socket's send buffer wakes a wait for output,
/// wherever it goes, and one that waits for more or is refused does not.
#[test]
fn an_epoll_hears_of_a_datagram_that_left() {
    const OUT: u32 = 4;
    const ET: u32 = 1 << 31;
    let mut f = network_fixture(&[]);
    let to = DATA + 0x100;
    let udp = f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    let taker = f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    inet_address(&f, to, [127, 0, 0, 1], 7051);
    assert_eq!(f.ret(49, [taker, to, 16, 0, 0, 0]), 0);
    let e = f.epoll();
    assert_eq!(f.add(e, udp, OUT | ET, 1), 0);
    assert_eq!(f.poll(e, 0), 1);
    // To a socket, and to a port nobody has.
    for port in [7051, 9] {
        inet_address(&f, to, [127, 0, 0, 1], port);
        assert_eq!(f.poll(e, 0), 0, "{port}");
        assert_eq!(f.ret(44, [udp, DATA, 1, 0, to, 16]), 1);
        assert_eq!(f.poll(e, 0), 1, "{port}");
    }
    // `MSG_MORE` keeps it until the next send.
    inet_address(&f, to, [127, 0, 0, 1], 7051);
    assert_eq!(f.ret(44, [udp, DATA, 1, 0x8000, to, 16]), 1);
    assert_eq!(f.poll(e, 0), 0);
    assert_eq!(f.ret(44, [udp, DATA, 1, 0, to, 16]), 1);
    assert_eq!(f.poll(e, 0), 1);
    // Too long to go.
    assert_eq!(
        f.ret(44, [udp, DATA, 65_508, 0, to, 16]),
        Errno(90).to_syscall_return()
    );
    assert_eq!(f.poll(e, 0), 0);
    // One that waits is dropped as more than it can take comes, and leaves
    // the send buffer too.
    assert_eq!(f.ret(44, [udp, DATA, 1, 0x8000, to, 16]), 1);
    assert_eq!(f.poll(e, 0), 0);
    assert_eq!(
        f.ret(44, [udp, DATA, 65_508, 0x8000, to, 16]),
        Errno(90).to_syscall_return()
    );
    assert_eq!(f.poll(e, 0), 1);
}
/// A TCP socket that was refused and then shut down takes no `connect` until
/// it is disconnected.
#[test]
fn a_refused_socket_that_was_shut_down_connects_again_once_disconnected() {
    let mut f = network_fixture(&[]);
    let to = DATA + 0x100;
    inet_address(&f, to, [127, 0, 0, 1], 9);
    let tcp = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
    let connect = |f: &mut Fixture| f.ret(42, [tcp, to, 16, 0, 0, 0]);
    assert_eq!(connect(&mut f), Errno(115).to_syscall_return());
    assert_eq!(
        f.ret(48, [tcp, 1, 0, 0, 0, 0]),
        Errno(107).to_syscall_return()
    );
    for _ in 0..2 {
        assert_eq!(connect(&mut f), Errno(22).to_syscall_return());
    }
    f.mem.write(GuestAddr(to), &[0; 16]).unwrap();
    assert_eq!(connect(&mut f), 0);
    inet_address(&f, to, [127, 0, 0, 1], 9);
    assert_eq!(connect(&mut f), Errno(115).to_syscall_return());
    // Its error, which nobody read, stays as it is disconnected, for what
    // asks first: `SO_ERROR`, a read or a send.
    for (first, then) in [(55, 0), (0, 107), (44, 32)] {
        f.mem.write(GuestAddr(to), &[0; 16]).unwrap();
        assert_eq!(connect(&mut f), 0);
        if first == 55 {
            assert_eq!(int_option(&mut f, tcp, 1, 4), (0, 111));
            assert_eq!(int_option(&mut f, tcp, 1, 4), (0, then));
        } else {
            let ask = [tcp, DATA, 1, if first == 44 { 0x4000 } else { 0 }, 0, 0];
            assert_eq!(f.ret(first, ask), Errno(111).to_syscall_return());
            assert_eq!(f.ret(first, ask), Errno(then).to_syscall_return());
        }
        inet_address(&f, to, [127, 0, 0, 1], 9);
        assert_eq!(connect(&mut f), Errno(115).to_syscall_return());
    }
}
/// A connection that fails as its socket is disconnected leaves its error to
/// read: `ECONNRESET`, or what it failed with if that comes before the
/// disconnect looks at how it stands.
#[test]
fn an_error_that_comes_as_a_socket_is_disconnected_stays() {
    for opened in [false, true] {
        for meanwhile in [false, true] {
            let mut f = network_fixture(&["127.0.0.1"]);
            let to = DATA + 0x100;
            inet_address(&f, to, [127, 0, 0, 1], 9);
            let tcp = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
            assert_eq!(
                f.ret(42, [tcp, to, 16, 0, 0, 0]),
                Errno(115).to_syscall_return()
            );
            let stream = f.host.streams.lock().unwrap()[0].clone();
            if opened {
                stream.connected(Some("127.0.0.1:40001".parse().unwrap()));
            }
            if meanwhile {
                crate::inet::BEFORE_PHASE.set(Some(Box::new(move || stream.fail(Errno(111)))));
            }
            f.mem.write(GuestAddr(to), &[0; 16]).unwrap();
            assert_eq!(f.ret(42, [tcp, to, 16, 0, 0, 0]), 0);
            let error = if meanwhile { 111 } else { 104 };
            let label = format!("opened {opened}, meanwhile {meanwhile}");
            assert_eq!(int_option(&mut f, tcp, 1, 4), (0, error), "{label}");
            assert_eq!(int_option(&mut f, tcp, 1, 4), (0, 0), "{label}");
        }
    }
}
/// `shutdown` of a TCP socket that was never connected is `ENOTCONN`, yet it
/// marks the socket, which shows it, and wakes every wait.
#[test]
fn an_epoll_hears_of_a_shutdown_with_no_connection() {
    const ET: u32 = 1 << 31;
    for (how, shows) in [(0, 0x2011), (1, 0x10), (2, 0x2011)] {
        let mut f = network_fixture(&[]);
        let tcp = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
        let e = f.epoll();
        assert_eq!(f.add(e, tcp, 0x2001 | ET, 1), 0);
        assert_eq!(f.poll(e, 0), 1);
        assert_eq!(read_u32(&f, DATA + 64), 0x10);
        assert_eq!(f.poll(e, 0), 0);
        assert_eq!(
            f.ret(48, [tcp, how, 0, 0, 0, 0]),
            Errno(107).to_syscall_return()
        );
        assert_eq!(f.poll(e, 0), 1, "{how}");
        assert_eq!(read_u32(&f, DATA + 64), shows, "{how}");
    }
    // A listener that stops hangs up.
    let mut f = network_fixture(&[]);
    let (listener, _) = loopback_listener(&mut f, 8);
    let e = f.epoll();
    assert_eq!(f.add(e, listener, 1 | ET, 1), 0);
    assert_eq!(f.poll(e, 0), 0);
    assert_eq!(f.ret(48, [listener, 0, 0, 0, 0, 0]), 0);
    assert_eq!(f.poll(e, 0), 1);
    assert_eq!(read_u32(&f, DATA + 64), 0x10);
}
/// A datagram is in its socket's send buffer from when its bytes are copied,
/// and however it leaves, sent, dropped on its way or by an error of the
/// call, each wait for output hears of it once: an epoll, one that watches
/// that epoll, and a thread that waits with neither
/// ([`crate::events::ReadinessHub::token`]). One that was never copied, or
/// that `connect` takes back, tells nothing.
#[test]
fn every_way_a_datagram_leaves_its_send_buffer_tells() {
    const ET: u32 = 1 << 31;
    const MORE: u64 = 0x8000;
    const BIG: u64 = 0x80_0000;
    /// What a step does: a send of so many bytes with flags, one whose bytes
    /// cannot be read, a segment size first, the end of `UDP_CORK`,
    /// `connect` to `AF_UNSPEC`, and `shutdown` of its output.
    enum Step {
        Send(u64, u64),
        Fault(u64),
        Segments(i32, u64, u64),
        Uncork,
        UncorkSegments,
        Disconnect,
        Shutdown,
    }
    use Step::*;
    let errno = |e: i32| Errno(e).to_syscall_return();
    /// A name, and each step with what it gives and whether it tells.
    type Row = (&'static str, Vec<(Step, u64, bool)>);
    let rows: Vec<Row> = vec![
        ("sent", vec![(Send(3, 0), 3, true)]),
        ("not read", vec![(Fault(0), errno(14), true)]),
        ("not read, kept", vec![(Fault(MORE), errno(14), true)]),
        (
            "segments",
            vec![(Segments(60_000, 60_001, 0), 60_001, true)],
        ),
        ("one segment", vec![(Segments(1, 1, 0), 1, true)]),
        (
            "too many segments",
            vec![(Segments(1, 200, 0), errno(22), true)],
        ),
        (
            "too many segments, kept",
            vec![
                (Segments(1, 200, MORE), 200, false),
                (Send(1, 0), errno(22), true),
            ],
        ),
        (
            "kept",
            vec![(Send(3, MORE), 3, false), (Send(1, 0), 1, true)],
        ),
        (
            "kept, more not read",
            vec![(Send(3, MORE), 3, false), (Fault(0), errno(14), true)],
        ),
        (
            "kept, more too long",
            vec![
                (Send(3, MORE), 3, false),
                (Send(65_535, MORE), errno(90), true),
            ],
        ),
        (
            "kept, uncorked",
            vec![(Send(3, MORE), 3, false), (Uncork, 0, true)],
        ),
        (
            "too many segments, uncorked",
            vec![
                (Segments(1, 200, MORE), 200, false),
                (UncorkSegments, 0, true),
            ],
        ),
        (
            "kept, disconnected",
            vec![(Send(3, MORE), 3, false), (Disconnect, 0, false)],
        ),
        (
            "kept, shut down",
            vec![(Send(3, MORE), 3, false), (Shutdown, errno(107), true)],
        ),
    ];
    // To a socket, a port nobody has, and a route that rejects, whose error
    // the socket asks for or not.
    for (v6, whither) in [
        (false, "taken"),
        (false, "unused"),
        (true, "taken"),
        (true, "unused"),
        (true, "rejected"),
        (true, "rejected, asked"),
    ] {
        let mut t = Waiting::new(v6);
        t.f.mem
            .map(
                Some(GuestAddr(BIG)),
                0x10000,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        if whither.starts_with("rejected") {
            // Through `lo`, to an address the machine has not.
            t.route_by(None, true);
        }
        let family = u64::from(t.family());
        let ip = match (whither, v6) {
            ("taken" | "unused", false) => vec![127, 0, 0, 1],
            ("taken" | "unused", true) => core::net::Ipv6Addr::LOCALHOST.octets().to_vec(),
            _ => t.far(),
        };
        if whither == "taken" {
            let taker = t.f.ret(41, [family, 2, 0, 0, 0, 0]);
            let size = t.name_of(&ip);
            assert_eq!(t.f.ret(49, [taker, DATA + 0x200, size, 0, 0, 0]), 0);
        }
        for (name, steps) in &rows {
            let told = |t: &mut Waiting, e: u64| {
                let n = t.f.poll(e, 0);
                (n, t.f.poll(e, 0))
            };
            let fd = t.f.ret(41, [family, 2 | 0x800, 0, 0, 0, 0]);
            let option = |t: &mut Waiting, level: u64, name: u64, value: i32| {
                let at = GuestAddr(DATA + 0x300);
                t.f.mem.write(at, &value.to_le_bytes()).unwrap();
                assert_eq!(t.f.ret(54, [fd, level, name, DATA + 0x300, 4, 0]), 0);
            };
            if whither == "rejected, asked" {
                option(&mut t, 41, 25, 1);
            }
            let (e, outer) = (t.f.epoll(), t.f.epoll());
            assert_eq!(t.f.add(e, fd, 4 | ET, 1), 0);
            assert_eq!(t.f.add(outer, e, 1 | ET, 2), 0);
            told(&mut t, outer);
            told(&mut t, e);
            told(&mut t, outer);
            for (n, (step, gives, tells)) in steps.iter().enumerate() {
                let size = t.name_of(&ip);
                let to = DATA + 0x200;
                let hub = Arc::clone(&t.f.kernel.files.readiness);
                let before = hub.token.value();
                let r = match *step {
                    Send(len, flags) => t.f.ret(44, [fd, BIG, len, flags, to, size]),
                    Fault(flags) => t.f.ret(44, [fd, 8, 3, flags, to, size]),
                    Segments(each, len, flags) => {
                        option(&mut t, 17, 103, each);
                        t.f.ret(44, [fd, BIG, len, flags, to, size])
                    }
                    Uncork | UncorkSegments => {
                        option(&mut t, 17, 1, 1);
                        option(&mut t, 17, 1, 0);
                        0
                    }
                    Disconnect => {
                        t.f.mem.write(GuestAddr(to), &[0; 16]).unwrap();
                        t.f.ret(42, [fd, to, 16, 0, 0, 0])
                    }
                    Shutdown => t.f.ret(48, [fd, 1, 0, 0, 0, 0]),
                };
                let row = format!("{v6} {whither}, {name}, {n}");
                assert_eq!(r, *gives, "{row}");
                let heard = (u64::from(*tells), 0);
                assert!(!tells || hub.token.value() != before, "{row}");
                assert_eq!(told(&mut t, outer), heard, "{row}, nested");
                assert_eq!(told(&mut t, e), heard, "{row}");
                told(&mut t, outer);
            }
            for fd in [fd, e, outer] {
                assert_eq!(t.f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
            }
        }
    }
}
/// One that waits for its neighbour stays in the send buffer until it goes
/// to it, is dropped for one that came later, or the neighbour gives up.
#[test]
fn a_datagram_that_waits_for_its_neighbour_tells_as_it_leaves() {
    const ET: u32 = 1 << 31;
    for v6 in [false, true] {
        let mut t = Waiting::new(v6);
        let fd = t.f.ret(41, [u64::from(t.family()), 2 | 0x800, 0, 0, 0, 0]);
        let e = t.f.epoll();
        assert_eq!(t.f.add(e, fd, 4 | ET, 1), 0);
        assert_eq!(t.f.poll(e, 0), 1);
        let send = |t: &mut Waiting, last: u8| {
            let size = t.name(last);
            assert_eq!(t.f.ret(44, [fd, DATA, 1, 0, DATA + 0x200, size]), 1);
        };
        let hub = Arc::clone(&t.f.kernel.files.readiness);
        // It gives up.
        send(&mut t, 9);
        t.at(2_999);
        assert_eq!(t.f.poll(e, 0), 0, "{v6}");
        let before = hub.token.value();
        t.at(3_000);
        assert_ne!(hub.token.value(), before, "{v6}");
        assert_eq!(t.f.poll(e, 0), 1, "{v6}");
        // It is found.
        send(&mut t, 8);
        assert_eq!(t.f.poll(e, 0), 0, "{v6}");
        let before = hub.token.value();
        t.resolves(fd, 8, true);
        assert_ne!(hub.token.value(), before, "{v6}");
        assert_eq!(t.f.poll(e, 0), 1, "{v6}");
        assert_eq!(t.f.poll(e, 0), 0, "{v6}");
        // Kept for more (`MSG_MORE`), it is there before it waits.
        for (flags, len) in [(0x8000, 1), (0, 1)] {
            let size = t.name(7);
            let r = t.f.ret(44, [fd, DATA, len, flags, DATA + 0x200, size]);
            assert_eq!(r, len);
            assert_eq!(t.f.poll(e, 0), 0, "{v6} {flags}");
        }
        t.resolves(fd, 7, true);
        assert_eq!(t.f.poll(e, 0), 1, "{v6}");
        assert_eq!(t.f.poll(e, 0), 0, "{v6}");
    }
}
/// So it is of an IPv4 datagram a route takes to `lo`, whoever it is for: it
/// leaves its sender before it comes to its receiver.
#[test]
fn a_datagram_a_route_takes_to_lo_leaves_before_it_comes() {
    const ET: u32 = 1 << 31;
    for sender_first in [false, true] {
        let mut t = Waiting::new(false);
        t.route_by(None, true);
        let family = u64::from(t.family());
        let [from, to] = [(); 2].map(|()| t.f.ret(41, [family, 2 | 0x800, 0, 0, 0, 0]));
        let size = t.name_of(&[0; 4]);
        assert_eq!(t.f.ret(49, [to, DATA + 0x200, size, 0, 0, 0]), 0);
        let e = t.f.epoll();
        let mut watched = [(from, 4 | ET, 1), (to, 1 | ET, 2)];
        if !sender_first {
            watched.reverse();
        }
        for (fd, mask, data) in watched {
            assert_eq!(t.f.add(e, fd, mask, data), 0);
        }
        assert_eq!(t.f.poll(e, 0), 1);
        let far = t.far();
        let size = t.name_of(&far);
        assert_eq!(t.f.ret(44, [from, DATA, 1, 0, DATA + 0x200, size]), 1);
        assert_eq!(t.f.poll(e, 0), 2, "{sender_first}");
        let second = t.f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
        assert_eq!((t.f.data(), second), (1, 2), "{sender_first}");
    }
}
/// The stub that asks the host for names takes a datagram, or a part of one
/// kept for more, out of the send buffer like any other, and so does an
/// error.
#[test]
fn a_query_tells_as_it_leaves() {
    const OUT: u32 = 4;
    const ET: u32 = 1 << 31;
    let mut f = network_fixture(&["example.com:443"]);
    let udp = f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]);
    let e = f.epoll();
    assert_eq!(f.add(e, udp, OUT | ET, 1), 0);
    assert_eq!(f.poll(e, 0), 1);
    let to = DATA + 0x100;
    inet_address(&f, to, [10, 0, 0, 1], 53);
    let len = dns_query(&f, DATA + 0x200, "example.com", 1);
    let query = DATA + 0x200;
    let efault = Errno::EFAULT.to_syscall_return();
    for (n, (at, len, flags, gives, tells)) in [
        (query, len, 0, len, 1),
        (query, 5, 0x8000, 5, 0),
        (query + 5, len - 5, 0, len - 5, 1),
        (8, 5, 0, efault, 1),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(f.ret(44, [udp, at, len, flags, to, 16]), gives, "{n}");
        assert_eq!(f.poll(e, 0), tells, "{n}");
        assert_eq!(f.poll(e, 0), 0, "{n}");
    }
}
/// A datagram leaves its sender before it comes to its receiver, so an
/// epoll lists them so, whichever it watched first.
#[test]
fn a_datagram_leaves_before_it_comes() {
    const ET: u32 = 1 << 31;
    for (v6, last) in [(false, 1), (true, 1), (false, 255), (false, 224)] {
        for sender_first in [false, true] {
            let mut f = network_fixture(&[]);
            let family = if v6 { 10 } else { 2 };
            let [from, to] = [(); 2].map(|()| f.ret(41, [family, 2 | 0x800, 0, 0, 0, 0]));
            let address = |f: &Fixture, ip: &[u8]| {
                if let Ok(ip) = <[u8; 4]>::try_from(ip) {
                    inet_address(f, DATA + 0x100, ip, 7071);
                    16
                } else {
                    let mut name = [0; 28];
                    name[0] = 10;
                    name[2..4].copy_from_slice(&7071u16.to_be_bytes());
                    name[8..24].copy_from_slice(ip);
                    f.mem.write(GuestAddr(DATA + 0x100), &name).unwrap();
                    28
                }
            };
            let any: &[u8] = if v6 { &[0; 16] } else { &[0; 4] };
            let size = address(&f, any);
            assert_eq!(f.ret(49, [to, DATA + 0x100, size, 0, 0, 0]), 0);
            f.mem
                .write(GuestAddr(DATA + 0x200), &1u32.to_le_bytes())
                .unwrap();
            assert_eq!(f.ret(54, [from, 1, 6, DATA + 0x200, 4, 0]), 0);
            if last == 224 {
                // `IP_ADD_MEMBERSHIP` and `IP_MULTICAST_IF`, both `lo`.
                let group = [224, 0, 0, 1, 127, 0, 0, 1];
                f.mem.write(GuestAddr(DATA + 0x200), &group).unwrap();
                assert_eq!(f.ret(54, [to, 0, 35, DATA + 0x200, 8, 0]), 0);
                assert_eq!(f.ret(54, [from, 0, 32, DATA + 0x204, 4, 0]), 0);
            }
            let e = f.epoll();
            let mut watched = [(from, 4 | ET, 1), (to, 1 | ET, 2)];
            if !sender_first {
                watched.reverse();
            }
            for (fd, mask, data) in watched {
                assert_eq!(f.add(e, fd, mask, data), 0);
            }
            assert_eq!(f.poll(e, 0), 1);
            let ip = match (v6, last) {
                (true, _) => core::net::Ipv6Addr::LOCALHOST.octets().to_vec(),
                (_, 255) => vec![127, 255, 255, 255],
                (_, 224) => vec![224, 0, 0, 1],
                _ => vec![127, 0, 0, 1],
            };
            let size = address(&f, &ip);
            for (flags, count) in [(0, 2), (0x8000, 0), (0, 2)] {
                let row = format!("{v6} {last} {sender_first} {flags}");
                let r = f.ret(44, [from, DATA, 1, flags, DATA + 0x100, size]);
                assert_eq!(r, 1, "{row}");
                assert_eq!(f.poll(e, 0), count, "{row}");
                if count == 2 {
                    let second = f.mem.read_u64(GuestAddr(DATA + 80)).unwrap();
                    assert_eq!((f.data(), second), (1, 2), "{row}");
                }
            }
        }
    }
}
/// A new mask of a file's bits in an epoll (`EPOLL_CTL_MOD`) leaves the file
/// its place among those a wake-up tells of; added again, it is the last.
#[test]
fn a_file_an_epoll_watches_anew_keeps_its_place() {
    const SIGUSR1: u64 = 10;
    /// Operations on the files by number, and the order they are told in.
    type Row = (&'static [(u64, usize)], [u64; 3]);
    let steps: [Row; 6] = [
        (&[], [3, 2, 1]),
        (&[(3, 0)], [3, 2, 1]),
        (&[(3, 1)], [3, 2, 1]),
        (&[(3, 2), (3, 0), (3, 1)], [3, 2, 1]),
        (&[(2, 0), (1, 0)], [1, 3, 2]),
        (&[(0, 0), (3, 0)], [3, 2, 1]),
    ];
    for (quiet, (steps, order)) in [false, true]
        .into_iter()
        .flat_map(|quiet| steps.map(|row| (quiet, row)))
    {
        let mut f = Fixture::new();
        let set = 1u64 << (SIGUSR1 - 1);
        f.mem.write_u64(GuestAddr(DATA + 128), set).unwrap();
        assert_eq!(f.ret(14, [0, DATA + 128, 0, 8, 0, 0]), 0);
        let files = [(); 3].map(|()| f.ret(289, [-1i64 as u64, DATA + 128, 8, 0, 0, 0]));
        let e = f.epoll();
        for (file, data) in files.into_iter().zip(1..) {
            assert_eq!(f.add(e, file, 1, data), 0);
        }
        if quiet {
            assert_eq!(f.poll(e, 0), 0);
        }
        for &(op, n) in steps {
            // 0 is a new mask with no bit in it.
            let mut event = u32::from(op != 0).to_le_bytes().to_vec();
            event.extend((n as u64 + 1).to_le_bytes());
            f.mem.write(GuestAddr(DATA), &event).unwrap();
            let op = if op == 0 { 3 } else { op };
            assert_eq!(f.ret(233, [e, op, files[n], DATA, 0, 0]), 0);
        }
        let pid = f.ret(39, [0; 6]);
        assert_eq!(f.ret(62, [pid, SIGUSR1, 0, 0, 0, 0]), 0);
        assert_eq!(f.poll(e, 0), 3);
        let came = [0, 1, 2].map(|n| f.mem.read_u64(GuestAddr(DATA + 68 + 12 * n)).unwrap());
        assert_eq!(came, order, "{quiet} {steps:?}");
    }
}
/// A setting of `/proc/sys` wakes nobody: an epoll that watches another
/// whose file is ready still, and heard of it, hears nothing more.
#[test]
fn a_setting_tells_no_epoll_of_an_epoll_again() {
    let mut f = network_fixture(&[]);
    let (inner, outer, ready) = (f.epoll(), f.epoll(), f.ret(290, [1, 0, 0, 0, 0, 0]));
    assert_eq!(f.add(inner, ready, 1, 1), 0);
    assert_eq!(f.add(outer, inner, 1 | 1 << 31, 2), 0);
    let path = b"/proc/sys/net/ipv4/tcp_notsent_lowat\0";
    f.mem.write(GuestAddr(DATA + 0x400), path).unwrap();
    let setting = f.ret(257, [-100i64 as u64, DATA + 0x400, 1, 0, 0, 0]);
    assert_eq!(f.poll(outer, 0), 1);
    assert_eq!(f.poll(outer, 0), 0);
    f.mem.write(GuestAddr(DATA + 0x500), b"1000").unwrap();
    assert_eq!(f.ret(1, [setting, DATA + 0x500, 4, 0, 0, 0]), 4);
    assert_eq!(f.poll(outer, 0), 0);
    assert_eq!(f.poll(inner, 0), 1);
}
/// A TCP send looks at its socket before it reads its bytes: refused, or
/// shut down before there was a connection, it fails with that, though they
/// cannot be read.
#[test]
fn a_send_with_no_stream_fails_before_it_reads_its_bytes() {
    let (pipe, refused) = (Errno(32), Errno(111));
    for (how, first_refused, connects) in [
        (Some(1), false, false),
        (Some(2), false, false),
        (None, true, false),
        (Some(1), true, false),
        (Some(1), false, true),
        (Some(2), true, true),
    ] {
        for at in [8, DATA] {
            let mut f = network_fixture(&[]);
            let (_, port) = loopback_listener(&mut f, 8);
            let fd = f.ret(41, [2, 1 | 0x800, 0, 0, 0, 0]);
            let to = DATA + 0x100;
            if first_refused {
                inet_address(&f, to, [127, 0, 0, 1], 9);
                let r = f.ret(42, [fd, to, 16, 0, 0, 0]);
                assert_eq!(r, Errno(115).to_syscall_return());
                f.mem.write(GuestAddr(to), &[0; 16]).unwrap();
                assert_eq!(f.ret(42, [fd, to, 16, 0, 0, 0]), 0);
            }
            if let Some(how) = how {
                let r = f.ret(48, [fd, how, 0, 0, 0, 0]);
                assert_eq!(r, Errno(107).to_syscall_return());
            }
            if connects {
                inet_address(&f, to, [127, 0, 0, 1], port);
                let r = f.ret(42, [fd, to, 16, 0, 0, 0]);
                assert_eq!(r, Errno(115).to_syscall_return());
            }
            let row = format!("{how:?} {first_refused} {connects} {at:#x}");
            let mut send = || f.ret(44, [fd, at, 3, 0x4040, 0, 0]);
            let pending = first_refused && !connects;
            let first = if pending { refused } else { pipe };
            assert_eq!(send(), first.to_syscall_return(), "{row}");
            assert_eq!(send(), pipe.to_syscall_return(), "{row}");
        }
    }
}
/// `INET_DIAG_SHUTDOWN` of a bound socket that was shut down with no
/// connection shows both its marks, until it is disconnected.
#[test]
fn sock_diag_shows_the_shutdown_of_a_bound_socket() {
    for how in 0..4u64 {
        let mut f = network_fixture(&[]);
        let diag = f.ret(41, [16, 3, 4, 0, 0, 0]);
        let fd = f.ret(41, [2, 1, 0, 0, 0, 0]);
        let to = DATA + 0x100;
        inet_address(&f, to, [127, 0, 0, 1], 7061);
        assert_eq!(f.ret(49, [fd, to, 16, 0, 0, 0]), 0);
        if how < 3 {
            let r = f.ret(48, [fd, how, 0, 0, 0, 0]);
            assert_eq!(r, Errno(107).to_syscall_return());
        }
        let shows = |f: &mut Fixture| {
            let any = ([0; 4], 0);
            let request = inet_diag_request((2, 6, 1 << 7, u32::MAX), any, any);
            let len = netlink_request(f, DATA, 20, 0x301, 7, &request);
            assert_eq!(f.ret(44, [diag, DATA, len, 0, 0, 0]), len);
            let replies = netlink_replies(f, diag);
            let row = &replies.iter().find(|r| r.0 == 20).unwrap().4;
            // `INET_DIAG_SHUTDOWN`, one byte, after the `inet_diag_msg`.
            let at = (72..row.len())
                .step_by(4)
                .find(|&n| row[n..n + 4] == [5, 0, 8, 0]);
            row[at.unwrap() + 4]
        };
        assert_eq!(shows(&mut f), ((how + 1) & 3) as u8, "{how}");
    }
}

/// A change beside a wait ends it, wherever in the wait it comes: after the
/// wait looked and before it sleeps, in the middle of going to sleep, once it
/// sleeps, or with the wait going to sleep in the middle of the change. Of a
/// `poll`, and of an epoll, one of an epoll too, whose interest is level- or
/// edge-triggered or for once.
///
/// A change that looked at who sleeps before it moved the number would fail
/// each row of `changing` but the three of a datagram that leaves: its arrival
/// tells right after, and ends the wait. With that telling taken out, these
/// three fail too.
#[cfg(debug_assertions)]
#[test]
fn a_change_beside_a_wait_is_not_lost() {
    use paludarium_host::testing::between;
    const ET: u32 = 1 << 31;
    const ONCE: u32 = 1 << 30;
    let long_enough = || std::thread::sleep(std::time::Duration::from_millis(20));
    // What waits: a `poll`, or an epoll with a mask beside the event, in as
    // many epolls more.
    let waits = [
        ("poll", None, 0),
        ("level", Some(0), 0),
        ("edge", Some(ET), 0),
        ("once", Some(ONCE), 0),
        ("level in an epoll", Some(0), 1),
        ("edge in an epoll", Some(ET), 1),
        ("once in an epoll", Some(ONCE), 1),
        ("edge in two epolls", Some(ET), 2),
    ];
    let mut rows = 0;
    for source in ["eventfd", "datagram that comes", "datagram that leaves"] {
        for (name, mask, outer) in waits {
            // There is always room for a datagram, so only an edge waits.
            let leaves = source == "datagram that leaves";
            if leaves && mask != Some(ET) {
                continue;
            }
            for moment in ["looked", "going to sleep", "asleep", "changing"] {
                let label = format!("{source}, {name}, {moment}");
                let mut f = network_fixture(&[]);
                let (watched, changes) = if source == "eventfd" {
                    let e = f.event(0);
                    (e, e)
                } else {
                    let [from, to] = [(); 2].map(|()| f.ret(41, [2, 2 | 0x800, 0, 0, 0, 0]));
                    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 7072);
                    assert_eq!(f.ret(49, [to, DATA + 0x100, 16, 0, 0, 0]), 0);
                    assert_eq!(f.ret(42, [from, DATA + 0x100, 16, 0, 0, 0]), 0);
                    (if leaves { from } else { to }, from)
                };
                let events = if leaves { 4 } else { 1 };
                let mut waited = watched;
                if let Some(mask) = mask {
                    waited = f.epoll();
                    assert_eq!(f.add(waited, watched, events | mask, 1), 0);
                    assert_eq!(f.poll(waited, 0), u64::from(leaves), "{label}");
                    for _ in 0..outer {
                        let inner = std::mem::replace(&mut waited, f.epoll());
                        assert_eq!(f.add(waited, inner, 1, 1), 0);
                    }
                }
                let file = f.kernel.files.descriptor(changes).unwrap().file;
                let change = move || assert_eq!(file.write(&1u64.to_ne_bytes()), Ok(8));
                let hub = Arc::clone(&f.kernel.files.readiness);
                f.host.sleeps.store(true, Ordering::SeqCst);
                *f.host.action.lock().unwrap() = Some(match moment {
                    "looked" => Box::new(change),
                    "going to sleep" => Box::new(move || {
                        between(Box::new(move || {
                            std::thread::spawn(change).join().unwrap();
                        }));
                    }),
                    "asleep" => Box::new(move || {
                        std::thread::spawn(move || {
                            while hub.token.sleepers() == 0 {
                                std::thread::yield_now();
                            }
                            long_enough();
                            change();
                        });
                    }),
                    _ => Box::new(move || {
                        let (tell, told) = std::sync::mpsc::channel();
                        std::thread::spawn(move || {
                            between(Box::new(move || {
                                tell.send(()).unwrap();
                                // Time to go to sleep, or to go on instead.
                                for _ in 0..5 {
                                    long_enough();
                                }
                            }));
                            change();
                        });
                        told.recv().unwrap();
                    }),
                });
                let found = if mask.is_some() {
                    f.poll(waited, 1_000)
                } else {
                    let entry = watched | u64::from(events) << 32;
                    f.mem.write_u64(GuestAddr(DATA + 64), entry).unwrap();
                    f.ret(7, [DATA + 64, 1, 1_000, 0, 0, 0])
                };
                assert_eq!(found, 1, "{label}");
                assert_eq!(f.host.lost.load(Ordering::SeqCst), 0, "{label}: lost");
                rows += 1;
            }
        }
    }
    assert_eq!(rows, (8 + 8 + 3) * 4);
}

/// A `poll` or `select` of a file with keyed wake-ups makes the room it needs
/// as it first goes to sleep, and only then is `ENOMEM` its answer, however
/// the host's memory goes on. Asleep it has both its lists, and so a wake-up
/// for nothing makes it look at no file again; one that does not sleep makes
/// room for one list alone.
#[test]
fn a_wait_that_sleeps_ends_no_more_for_want_of_memory() {
    use crate::syscalls::{LOOKS, ROOM_WATCHED};
    let mut f = Fixture::new();
    let ring = f.ret(425, [4, DATA + 0x400, 0, 0, 0, 0]);
    assert!((ring as i64) >= 0);
    let mut wait = |call: u64, time: u64, room| {
        let input = match call {
            7 => (1u64 << 32) | ring,
            _ => 1 << ring,
        };
        f.mem.write(GuestAddr(DATA), &input.to_le_bytes()).unwrap();
        for (at, value) in [(0x10, 0), (0x18, time * 1000)] {
            f.mem
                .write(GuestAddr(DATA + at), &u64::to_le_bytes(value))
                .unwrap();
        }
        let args = match call {
            7 => [DATA, 1, time, 0, 0, 0],
            _ => [ring + 1, DATA, 0, 0, DATA + 0x10, 0],
        };
        ROOM_WATCHED.set(room);
        LOOKS.set(0);
        *f.host.action.lock().unwrap() = Some(Box::new(|| ROOM_WATCHED.set(0)));
        let result = f.ret(call, args);
        let slept = f.host.action.lock().unwrap().take().is_none();
        ROOM_WATCHED.set(usize::MAX);
        (result, slept, LOOKS.get())
    };
    let full = Errno::ENOMEM.to_syscall_return();
    for call in [7, 23] {
        // It looks as it starts and once its time is out, and not between.
        assert_eq!(wait(call, 25, 2), (0, true, 2), "{call}");
        assert_eq!(wait(call, 25, 1), (full, false, 1), "{call}");
        assert_eq!(wait(call, 25, 0), (full, false, 0), "{call}");
        assert_eq!(wait(call, 0, 1), (0, false, 1), "{call}");
    }
}

mod looks {
    use super::*;
    use crate::waits::Found;

    /// A call that may block, and what a look at its file finds.
    struct Case {
        name: &'static str,
        /// Makes the files, nonblocking, and gives the call and its arguments.
        make: fn(&mut Fixture) -> (u64, [u64; 6]),
        found: Found,
    }
    const FULL: [u64; 2] = [DATA + 0x1000, 0x1000];
    /// Two connected `AF_UNIX` sockets of `kind`, which do not block.
    fn unix_pair(f: &mut Fixture, kind: u64) -> [u64; 2] {
        assert_eq!(f.ret(53, [1, kind | 0x800, 0, DATA + 0x40, 0, 0]), 0);
        [0, 4].map(|at| u64::from(word(f, DATA + 0x40 + at)))
    }
    fn word(f: &Fixture, at: u64) -> u32 {
        let mut raw = [0; 4];
        f.mem.read(GuestAddr(at), &mut raw).unwrap();
        u32::from_le_bytes(raw)
    }
    /// Two connected TCP sockets on the loopback, which do not block.
    fn tcp_pair(f: &mut Fixture) -> [u64; 2] {
        let (listener, port) = loopback_listener(f, 8);
        let client = loopback_client(f, port);
        let server = f.ret(43, [listener, 0, 0, 0, 0, 0]);
        for fd in [client, server] {
            assert_eq!(f.ret(72, [fd, 4, 0x800, 0, 0, 0]), 0);
        }
        [client, server]
    }
    fn sent(f: &mut Fixture, fd: u64, bytes: &[u8], flags: u64) {
        f.mem.write(GuestAddr(DATA + 0x800), bytes).unwrap();
        let args = [fd, DATA + 0x800, bytes.len() as u64, flags, 0, 0];
        assert_eq!(f.ret(44, args), bytes.len() as u64);
    }
    /// A receive of up to a page from `fd`.
    fn receive(fd: u64, flags: u64) -> (u64, [u64; 6]) {
        (45, [fd, FULL[0], FULL[1], flags, 0, 0])
    }
    /// Makes `call` until it finds no more room.
    fn filled(f: &mut Fixture, call: (u64, [u64; 6])) -> (u64, [u64; 6]) {
        for _ in 0..10_000 {
            if f.ret(call.0, call.1) == Errno::EAGAIN.to_syscall_return() {
                return call;
            }
        }
        panic!("never full");
    }
    fn failed(f: &mut Fixture, fd: u64) {
        let file = Arc::clone(&f.kernel.files.descriptor(fd).unwrap().file);
        crate::sockets::endpoint(&file)
            .unwrap()
            .store_error(Errno(104));
    }
    fn pipes(f: &mut Fixture) -> [u64; 2] {
        assert_eq!(f.ret(293, [DATA + 0x40, 0x800, 0, 0, 0, 0]), 0);
        [0, 4].map(|at| u64::from(word(f, DATA + 0x40 + at)))
    }
    const PEEK: u64 = 2;
    const URGENT: u64 = 1;
    const STREAM: u64 = 1;
    const DATAGRAM: u64 = 2;
    const PACKET: u64 = 5;
    const CASES: &[Case] = &[
        Case {
            name: "stream",
            make: |f| receive(unix_pair(f, STREAM)[0], 0),
            found: Found::Nothing,
        },
        Case {
            name: "stream, a byte",
            make: |f| {
                let [a, b] = unix_pair(f, STREAM);
                sent(f, b, b"x", 0);
                receive(a, 0)
            },
            found: Found::Ready,
        },
        Case {
            name: "stream, a byte to peek at",
            make: |f| {
                let [a, b] = unix_pair(f, STREAM);
                sent(f, b, b"x", 0);
                receive(a, PEEK)
            },
            found: Found::Ready,
        },
        Case {
            name: "stream, a peek at an urgent byte",
            make: |f| {
                let [a, b] = unix_pair(f, STREAM);
                sent(f, b, b"x", URGENT);
                receive(a, PEEK)
            },
            found: Found::Other,
        },
        Case {
            name: "stream, a peek past an urgent byte",
            make: |f| {
                let [a, b] = unix_pair(f, STREAM);
                sent(f, b, b"x", URGENT);
                sent(f, b, b"y", 0);
                receive(a, PEEK)
            },
            found: Found::Other,
        },
        Case {
            name: "stream, a peek past what was seen and an urgent byte",
            make: |f| {
                let [a, b] = unix_pair(f, STREAM);
                f.mem.write(GuestAddr(DATA + 0x80), &[0; 4]).unwrap();
                assert_eq!(f.ret(54, [a, 1, 42, DATA + 0x80, 4, 0]), 0);
                sent(f, b, b"abc", 0);
                let peek = receive(a, PEEK);
                assert_eq!(f.ret(peek.0, peek.1), 3);
                sent(f, b, b"x", URGENT);
                peek
            },
            found: Found::Other,
        },
        Case {
            name: "stream, an error",
            make: |f| {
                let [a, b] = unix_pair(f, STREAM);
                sent(f, a, b"x", 0);
                assert_eq!(f.ret(3, [b, 0, 0, 0, 0, 0]), 0);
                receive(a, 0)
            },
            found: Found::Other,
        },
        Case {
            name: "datagram, one",
            make: |f| {
                let [a, b] = unix_pair(f, DATAGRAM);
                sent(f, b, b"x", 0);
                receive(a, 0)
            },
            found: Found::Other,
        },
        Case {
            name: "datagram, an error",
            make: |f| {
                let [a, _] = unix_pair(f, DATAGRAM);
                failed(f, a);
                receive(a, 0)
            },
            found: Found::Other,
        },
        Case {
            name: "packet, one",
            make: |f| {
                let [a, b] = unix_pair(f, PACKET);
                sent(f, b, b"x", 0);
                receive(a, 0)
            },
            found: Found::Other,
        },
        Case {
            name: "TCP",
            make: |f| receive(tcp_pair(f)[0], 0),
            found: Found::Nothing,
        },
        Case {
            name: "TCP, a byte",
            make: |f| {
                let [a, b] = tcp_pair(f);
                sent(f, b, b"x", 0);
                receive(a, 0)
            },
            found: Found::Ready,
        },
        Case {
            name: "TCP, a byte to peek at",
            make: |f| {
                let [a, b] = tcp_pair(f);
                sent(f, b, b"x", 0);
                receive(a, PEEK)
            },
            found: Found::Ready,
        },
        Case {
            name: "TCP, a peek at an urgent byte",
            make: |f| {
                let [a, b] = tcp_pair(f);
                sent(f, b, b"x", URGENT);
                receive(a, PEEK)
            },
            found: Found::Other,
        },
        Case {
            name: "TCP, a peek past an urgent byte",
            make: |f| {
                let [a, b] = tcp_pair(f);
                sent(f, b, b"x", URGENT);
                sent(f, b, b"y", 0);
                receive(a, PEEK)
            },
            found: Found::Other,
        },
        Case {
            name: "TCP, an error",
            make: |f| {
                let [a, b] = tcp_pair(f);
                sent(f, a, b"x", 0);
                assert_eq!(f.ret(3, [b, 0, 0, 0, 0, 0]), 0);
                receive(a, 0)
            },
            found: Found::Other,
        },
        Case {
            name: "UDP",
            make: |f| receive(f.ret(41, [2, 0x802, 0, 0, 0, 0]), 0),
            found: Found::Other,
        },
        Case {
            name: "UDP, an error",
            make: |f| {
                let fd = f.ret(41, [2, 0x802, 0, 0, 0, 0]);
                let file = Arc::clone(&f.kernel.files.descriptor(fd).unwrap().file);
                crate::inet::of(&file).unwrap().store_error(Errno(111));
                receive(fd, 0)
            },
            found: Found::Other,
        },
        Case {
            name: "netlink",
            make: |f| receive(f.ret(41, [16, 0x803, 0, 0, 0, 0]), 0),
            found: Found::Other,
        },
        Case {
            name: "netlink, an error",
            make: |f| {
                let fd = f.ret(41, [16, 0x803, 0, 0, 0, 0]);
                let file = Arc::clone(&f.kernel.files.descriptor(fd).unwrap().file);
                crate::netlink::of(&file).unwrap().store_error(Errno(105));
                receive(fd, 0)
            },
            found: Found::Other,
        },
        Case {
            name: "eventfd",
            make: |f| (0, [f.event(0), FULL[0], 8, 0, 0, 0]),
            found: Found::Nothing,
        },
        Case {
            name: "eventfd, one",
            make: |f| (0, [f.event(1), FULL[0], 8, 0, 0, 0]),
            found: Found::Ready,
        },
        Case {
            name: "pipe",
            make: |f| (0, [pipes(f)[0], FULL[0], FULL[1], 0, 0, 0]),
            found: Found::Nothing,
        },
        Case {
            name: "pipe, a byte",
            make: |f| {
                let [out, into] = pipes(f);
                assert_eq!(f.ret(1, [into, FULL[0], 1, 0, 0, 0]), 1);
                (0, [out, FULL[0], FULL[1], 0, 0, 0])
            },
            found: Found::First,
        },
        Case {
            name: "pipe, full",
            make: |f| {
                let into = pipes(f)[1];
                filled(f, (1, [into, FULL[0], FULL[1], 0, 0, 0]))
            },
            found: Found::Nothing,
        },
        Case {
            name: "pipe, room",
            make: |f| {
                let [out, into] = pipes(f);
                let write = filled(f, (1, [into, FULL[0], FULL[1], 0, 0, 0]));
                assert_eq!(f.ret(0, [out, FULL[0], FULL[1], 0, 0, 0]), FULL[1]);
                write
            },
            found: Found::First,
        },
        Case {
            name: "stream, full",
            make: |f| {
                let [a, _] = unix_pair(f, STREAM);
                filled(f, (1, [a, FULL[0], FULL[1], 0, 0, 0]))
            },
            found: Found::Other,
        },
        Case {
            name: "datagram, full",
            make: |f| {
                let [a, _] = unix_pair(f, DATAGRAM);
                filled(f, (1, [a, FULL[0], FULL[1], 0, 0, 0]))
            },
            found: Found::Other,
        },
        Case {
            name: "TCP, full",
            make: |f| {
                let [a, _] = tcp_pair(f);
                filled(f, (1, [a, FULL[0], FULL[1], 0, 0, 0]))
            },
            found: Found::Other,
        },
        Case {
            name: "stream, the end",
            make: |f| {
                let [a, b] = unix_pair(f, STREAM);
                assert_eq!(f.ret(3, [b, 0, 0, 0, 0, 0]), 0);
                receive(a, 0)
            },
            found: Found::Other,
        },
        Case {
            name: "stream, a byte and the end",
            make: |f| {
                let [a, b] = unix_pair(f, STREAM);
                sent(f, b, b"x", 0);
                assert_eq!(f.ret(3, [b, 0, 0, 0, 0, 0]), 0);
                receive(a, 0)
            },
            found: Found::Ready,
        },
        Case {
            name: "TCP, the end",
            make: |f| {
                let [a, b] = tcp_pair(f);
                assert_eq!(f.ret(3, [b, 0, 0, 0, 0, 0]), 0);
                receive(a, 0)
            },
            found: Found::Other,
        },
        Case {
            name: "TCP, a byte and the end",
            make: |f| {
                let [a, b] = tcp_pair(f);
                sent(f, b, b"x", 0);
                assert_eq!(f.ret(3, [b, 0, 0, 0, 0, 0]), 0);
                receive(a, 0)
            },
            found: Found::Ready,
        },
        Case {
            name: "pipe, the end",
            make: |f| {
                let [out, into] = pipes(f);
                assert_eq!(f.ret(3, [into, 0, 0, 0, 0, 0]), 0);
                (0, [out, FULL[0], FULL[1], 0, 0, 0])
            },
            found: Found::Other,
        },
        Case {
            name: "pipe, a byte and the end",
            make: |f| {
                let [out, into] = pipes(f);
                assert_eq!(f.ret(1, [into, FULL[0], 1, 0, 0, 0]), 1);
                assert_eq!(f.ret(3, [into, 0, 0, 0, 0, 0]), 0);
                (0, [out, FULL[0], FULL[1], 0, 0, 0])
            },
            found: Found::First,
        },
        Case {
            name: "pipe, no reader",
            make: |f| {
                let [out, into] = pipes(f);
                assert_eq!(f.ret(3, [out, 0, 0, 0, 0, 0]), 0);
                (1, [into, FULL[0], FULL[1], 0, 0, 0])
            },
            found: Found::Other,
        },
    ];
    /// What comes with it: nothing, a signal, or a timer that is due.
    const WITH: [&str; 3] = ["nothing", "a signal", "a timer"];
    /// A look tells what there is for the call and changes nothing, however
    /// often it is made: the call, the ones after it, the file's readiness
    /// and epochs, its error and the pending signals are what they are where
    /// nothing looked.
    #[test]
    fn a_look_tells_what_there_is_and_changes_nothing() {
        let mut wrong = Vec::new();
        for case in CASES {
            for with in WITH {
                let run = |looks: bool| {
                    let mut f = network_fixture(&[]);
                    let (number, args) = (case.make)(&mut f);
                    let file = Arc::clone(&f.kernel.files.descriptor(args[0]).unwrap().file);
                    // SIGUSR1 and SIGALRM stay pending, and so does SIGPIPE.
                    f.mem
                        .write(GuestAddr(DATA + 0x100), &0x3200u64.to_le_bytes())
                        .unwrap();
                    assert_eq!(f.ret(14, [0, DATA + 0x100, 0, 8, 0, 0]), 0);
                    match with {
                        "a signal" => assert_eq!(f.ret(62, [1, 10, 0, 0, 0, 0]), 0),
                        "a timer" => {
                            let soon = [0u64, 0, 0, 1].map(u64::to_le_bytes).concat();
                            f.mem.write(GuestAddr(DATA + 0x100), &soon).unwrap();
                            assert_eq!(f.ret(38, [0, DATA + 0x100, 0, 0, 0, 0]), 0);
                            f.host.now.fetch_add(1_000_000, Ordering::SeqCst);
                        }
                        _ => {}
                    }
                    let mut found = Vec::new();
                    let mut gave = Vec::new();
                    for _ in 0..4 {
                        if looks {
                            let reads = number != 1;
                            found.push(crate::sockets::look(&file, reads));
                            found.push(crate::sockets::look(&file, reads));
                        }
                        let ready = file.readiness();
                        let result = f.ret(number, args);
                        let mut bytes = [0; 64];
                        f.mem.read(GuestAddr(FULL[0]), &mut bytes).unwrap();
                        gave.push((ready, result, bytes));
                    }
                    assert_eq!(f.ret(127, [DATA + 0x100, 8, 0, 0, 0, 0]), 0);
                    let error = int_option(&mut f, args[0], 1, 4);
                    (found, gave, word(&f, DATA + 0x100), error)
                };
                let (looked, plain) = (run(true), run(false));
                if looked.0[..2] != [case.found; 2] {
                    wrong.push(format!("{}: found {:?}", case.name, &looked.0[..2]));
                }
                // The call agrees with what the look said.
                let slept = plain.1[0].1 == Errno::EAGAIN.to_syscall_return();
                if case.found != Found::Other && slept != (case.found == Found::Nothing) {
                    wrong.push(format!("{}: gave {:x}", case.name, plain.1[0].1));
                }
                if (&looked.1, looked.2, looked.3) != (&plain.1, plain.2, plain.3) {
                    wrong.push(format!("{} with {with}: changed by the looks", case.name));
                }
                let pending = [0, 0x200, 0x2000][WITH.iter().position(|&w| w == with).unwrap()];
                assert_eq!(plain.2 & 0x2200, pending, "{}, {with}", case.name);
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    type Event = Box<dyn FnOnce() + Send>;
    /// A call that blocks, and what it waits for.
    struct Blocked {
        name: &'static str,
        /// The call, its arguments, and the event that ends its wait.
        make: fn(&mut Fixture) -> (u64, [u64; 6], Event),
        /// What it gives after the event.
        gives: u64,
        /// It does its work though a signal comes with the event, as on Linux
        /// 7.4. Any other gives `EINTR`, whichever Linux does.
        first: bool,
    }
    fn file(f: &Fixture, fd: u64) -> Arc<dyn paludarium_host::FileHandle> {
        Arc::clone(&f.kernel.files.descriptor(fd).unwrap().file)
    }
    fn blocks(f: &mut Fixture, fd: u64) {
        assert_eq!(f.ret(72, [fd, 4, 0, 0, 0, 0]), 0);
    }
    fn writes(f: &Fixture, fd: u64, bytes: &'static [u8]) -> Event {
        let file = file(f, fd);
        Box::new(move || assert_eq!(file.write(bytes), Ok(bytes.len())))
    }
    fn empties(f: &Fixture, fd: u64) -> Event {
        let file = file(f, fd);
        Box::new(move || while file.read(&mut [0; 0x1000]).is_ok_and(|n| n > 0) {})
    }
    /// The thread blocks the signals of `mask`.
    fn block(f: &mut Fixture, mask: u64) {
        f.mem.write_u64(GuestAddr(DATA + 0x100), mask).unwrap();
        assert_eq!(f.ret(14, [0, DATA + 0x100, 0, 8, 0, 0]), 0);
    }
    /// A file of eight bytes in memory.
    fn memory_file(f: &mut Fixture) -> u64 {
        f.mem.write(GuestAddr(DATA + 0x100), b"f\0").unwrap();
        let fd = f.ret(319, [DATA + 0x100, 0, 0, 0, 0, 0]);
        assert_eq!(f.ret(77, [fd, 8, 0, 0, 0, 0]), 0);
        fd
    }
    const ONE: &[u8] = &[1, 0, 0, 0, 0, 0, 0, 0];
    /// A receive from one of `pair`, once the other has sent a byte.
    fn received(f: &mut Fixture, [a, b]: [u64; 2]) -> (u64, [u64; 6], Event) {
        blocks(f, a);
        let (call, args) = receive(a, 0);
        (call, args, writes(f, b, b"x"))
    }
    fn full_pipe(f: &mut Fixture) -> [u64; 2] {
        let [out, into] = pipes(f);
        filled(f, (1, [into, FULL[0], FULL[1], 0, 0, 0]));
        blocks(f, into);
        [out, into]
    }
    fn readable_pipe(f: &mut Fixture) -> (u64, Event) {
        let [out, into] = pipes(f);
        blocks(f, out);
        (out, writes(f, into, b"x"))
    }
    /// The same, whose event is that its only writer closes.
    fn closing_pipe(f: &mut Fixture) -> (u64, Event) {
        let [out, into] = pipes(f);
        blocks(f, out);
        let fds = Arc::clone(&f.kernel.files.fds);
        let into = u32::try_from(into).unwrap();
        let event = move || {
            let gone = fds.lock().unwrap().remove(&into);
            drop(gone.unwrap());
        };
        (out, Box::new(event))
    }
    /// The address and length of an open mask, as `pselect6` takes it.
    fn open_mask(f: &mut Fixture) -> [u64; 2] {
        // It alone lets the timer's signal in.
        block(f, 1 << 13);
        let words = [0, DATA + 0x700, 8].map(u64::to_le_bytes).concat();
        f.mem.write(GuestAddr(DATA + 0x700), &words).unwrap();
        [DATA + 0x700, DATA + 0x708]
    }
    const BLOCKED: &[Blocked] = &[
        Blocked {
            name: "pipe read",
            make: |f| {
                let (out, event) = readable_pipe(f);
                (0, [out, FULL[0], 8, 0, 0, 0], event)
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "standard input read",
            make: |f| {
                *f.host.input.lock().unwrap() = Some(false);
                let host = Arc::clone(&f.host);
                let event = move || *host.input.lock().unwrap() = Some(true);
                (0, [0, FULL[0], 8, 0, 0, 0], Box::new(event))
            },
            gives: 1,
            first: false,
        },
        Blocked {
            name: "pipe write",
            make: |f| {
                let [out, into] = full_pipe(f);
                (1, [into, FULL[0], 1, 0, 0, 0], empties(f, out))
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "splice from a pipe",
            make: |f| {
                let ((from, event), [_, to]) = (readable_pipe(f), pipes(f));
                blocks(f, to);
                (275, [from, 0, to, 0, 8, 0], event)
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "pipe read, the last writer gone",
            make: |f| {
                let (out, event) = closing_pipe(f);
                (0, [out, FULL[0], 8, 0, 0, 0], event)
            },
            gives: 0,
            first: true,
        },
        Blocked {
            name: "splice from a pipe to a file, the last writer gone",
            make: |f| {
                let ((from, event), to) = (closing_pipe(f), memory_file(f));
                (275, [from, 0, to, 0, 8, 0], event)
            },
            gives: 0,
            first: true,
        },
        Blocked {
            name: "splice from a pipe, the last writer gone",
            make: |f| {
                let ((from, event), [_, to]) = (closing_pipe(f), pipes(f));
                blocks(f, to);
                (275, [from, 0, to, 0, 8, 0], event)
            },
            gives: 0,
            first: false,
        },
        Blocked {
            name: "tee, the last writer gone",
            make: |f| {
                let ((from, event), [_, to]) = (closing_pipe(f), pipes(f));
                blocks(f, to);
                (276, [from, to, 8, 0, 0, 0], event)
            },
            gives: 0,
            first: false,
        },
        Blocked {
            name: "splice into a full pipe",
            make: |f| {
                let ([from, more], [out, into]) = (pipes(f), full_pipe(f));
                blocks(f, from);
                assert_eq!(f.ret(1, [more, FULL[0], 1, 0, 0, 0]), 1);
                (275, [from, 0, into, 0, 8, 0], empties(f, out))
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "splice from a pipe to a file",
            make: |f| {
                let ((from, event), to) = (readable_pipe(f), memory_file(f));
                (275, [from, 0, to, 0, 8, 0], event)
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "splice from a file into a full pipe",
            make: |f| {
                let (from, [out, into]) = (memory_file(f), full_pipe(f));
                (275, [from, 0, into, 0, 8, 0], empties(f, out))
            },
            gives: 8,
            first: true,
        },
        Blocked {
            name: "sendfile into a full pipe",
            make: |f| {
                let (from, [out, into]) = (memory_file(f), full_pipe(f));
                (40, [into, from, 0, 8, 0, 0], empties(f, out))
            },
            gives: 8,
            first: true,
        },
        Blocked {
            name: "vmsplice into a full pipe",
            make: |f| {
                let [out, into] = full_pipe(f);
                let part = [FULL[0], 8].map(u64::to_le_bytes).concat();
                f.mem.write(GuestAddr(DATA + 0x100), &part).unwrap();
                (278, [into, DATA + 0x100, 1, 0, 0, 0], empties(f, out))
            },
            gives: 8,
            first: true,
        },
        Blocked {
            name: "vmsplice from a pipe",
            make: |f| {
                let (out, event) = readable_pipe(f);
                let part = [FULL[0], 8].map(u64::to_le_bytes).concat();
                f.mem.write(GuestAddr(DATA + 0x100), &part).unwrap();
                (278, [out, DATA + 0x100, 1, 0, 0, 0], event)
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "inotify read",
            make: |f| {
                let fd = f.ret(294, [0; 6]);
                let file = file(f, fd);
                let event = move || crate::inotify::of(&file).unwrap().overflows();
                (0, [fd, FULL[0], 64, 0, 0, 0], Box::new(event))
            },
            gives: 16,
            first: true,
        },
        Blocked {
            name: "fanotify read",
            make: |f| {
                let fd = f.ret(300, [0; 6]);
                let file = file(f, fd);
                let event = move || crate::fanotify::of(&file).unwrap().overflows();
                (0, [fd, FULL[0], 64, 0, 0, 0], Box::new(event))
            },
            gives: 24,
            first: true,
        },
        Blocked {
            name: "tee",
            make: |f| {
                let ((from, event), [_, to]) = (readable_pipe(f), pipes(f));
                blocks(f, to);
                (276, [from, to, 8, 0, 0, 0], event)
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "eventfd read",
            make: |f| {
                let fd = f.event(0);
                blocks(f, fd);
                (0, [fd, FULL[0], 8, 0, 0, 0], writes(f, fd, ONE))
            },
            gives: 8,
            first: true,
        },
        Blocked {
            name: "eventfd write",
            make: |f| {
                let fd = f.event(0);
                assert_eq!(f.put(fd, u64::MAX - 1), 8);
                blocks(f, fd);
                let file = file(f, fd);
                let event = move || assert_eq!(file.read(&mut [0; 8]), Ok(8));
                (1, [fd, DATA + 32, 8, 0, 0, 0], Box::new(event))
            },
            gives: 8,
            first: true,
        },
        Blocked {
            name: "timerfd read",
            make: |f| {
                let fd = f.ret(283, [1, 0, 0, 0, 0, 0]);
                let soon = [0u64, 0, 0, 5_000_000].map(u64::to_le_bytes).concat();
                f.mem.write(GuestAddr(DATA + 0x100), &soon).unwrap();
                assert_eq!(f.ret(286, [fd, 0, DATA + 0x100, 0, 0, 0]), 0);
                let host = Arc::clone(&f.host);
                let event = move || host.now.store(5_000_000, Ordering::SeqCst);
                (0, [fd, FULL[0], 8, 0, 0, 0], Box::new(event))
            },
            gives: 8,
            first: true,
        },
        Blocked {
            name: "stream recv",
            make: |f| {
                let pair = unix_pair(f, STREAM);
                received(f, pair)
            },
            gives: 1,
            first: false,
        },
        Blocked {
            name: "stream write",
            make: |f| {
                let [a, b] = unix_pair(f, STREAM);
                filled(f, (1, [a, FULL[0], FULL[1], 0, 0, 0]));
                blocks(f, a);
                (1, [a, FULL[0], 1, 0, 0, 0], empties(f, b))
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "datagram recv",
            make: |f| {
                let pair = unix_pair(f, DATAGRAM);
                received(f, pair)
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "packet recv",
            make: |f| {
                let pair = unix_pair(f, PACKET);
                received(f, pair)
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "TCP recv",
            make: |f| {
                let pair = tcp_pair(f);
                received(f, pair)
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "TCP write",
            make: |f| {
                let [a, b] = tcp_pair(f);
                filled(f, (1, [a, FULL[0], FULL[1], 0, 0, 0]));
                blocks(f, a);
                (1, [a, FULL[0], 1, 0, 0, 0], empties(f, b))
            },
            gives: 1,
            first: false,
        },
        Blocked {
            name: "TCP accept",
            make: |f| {
                let (listener, port) = loopback_listener(f, 8);
                loopback_client(f, port);
                let event = crate::inet::of(&file(f, listener)).unwrap().hold_back();
                (43, [listener, 0, 0, 0, 0, 0], event)
            },
            gives: 5,
            first: true,
        },
        Blocked {
            name: "unix accept",
            make: |f| {
                let [listener, client] = [(); 2].map(|()| f.ret(41, [1, 1, 0, 0, 0, 0]));
                f.mem.write(GuestAddr(DATA + 0x100), b"\x01\0\0a").unwrap();
                assert_eq!(f.ret(49, [listener, DATA + 0x100, 4, 0, 0, 0]), 0);
                assert_eq!(f.ret(50, [listener, 8, 0, 0, 0, 0]), 0);
                assert_eq!(f.ret(42, [client, DATA + 0x100, 4, 0, 0, 0]), 0);
                let listening = file(f, listener);
                let event = listening
                    .as_any()
                    .and_then(|any| any.downcast_ref::<crate::sockets::SocketPairEnd>())
                    .and_then(crate::sockets::SocketPairEnd::unix)
                    .unwrap()
                    .hold_back();
                (43, [listener, 0, 0, 0, 0, 0], event)
            },
            gives: 5,
            first: true,
        },
        Blocked {
            name: "UDP recv",
            make: |f| {
                let [a, b] = [(); 2].map(|()| f.ret(41, [2, 2, 0, 0, 0, 0]));
                inet_address(f, DATA + 0x100, [127, 0, 0, 1], 0);
                assert_eq!(f.ret(49, [a, DATA + 0x100, 16, 0, 0, 0]), 0);
                let name = name_of(f, 51, a);
                let port = u16::from_be_bytes([name[2], name[3]]);
                inet_address(f, DATA + 0x100, [127, 0, 0, 1], port);
                assert_eq!(f.ret(42, [b, DATA + 0x100, 16, 0, 0, 0]), 0);
                received(f, [a, b])
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "signalfd read",
            make: |f| {
                block(f, 1 << 11);
                // The timer's signal too, which the thread does not block.
                f.mem
                    .write_u64(GuestAddr(DATA + 0x100), 1 << 11 | 1 << 13)
                    .unwrap();
                let fd = f.ret(289, [u64::MAX, DATA + 0x100, 8, 0, 0, 0]);
                let group = Arc::clone(&f.kernel.group);
                let event = move || group.send_process_from(12, 2, 0).unwrap();
                (0, [fd, FULL[0], 128, 0, 0, 0], Box::new(event))
            },
            gives: 128,
            first: true,
        },
        Blocked {
            name: "terminal read with a time",
            make: |f| {
                let [master, slave] = terminal(f);
                // VMIN 0 and VTIME 1, not canonical.
                assert_eq!(f.ret(16, [slave, 0x5401, DATA + 0x400, 0, 0, 0]), 0);
                let flags = word(f, DATA + 0x40c) & !2;
                f.mem
                    .write(GuestAddr(DATA + 0x40c), &flags.to_le_bytes())
                    .unwrap();
                f.mem.write(GuestAddr(DATA + 0x416), &[1, 0]).unwrap();
                assert_eq!(f.ret(16, [slave, 0x5402, DATA + 0x400, 0, 0, 0]), 0);
                (0, [slave, FULL[0], 8, 0, 0, 0], writes(f, master, b"x"))
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "terminal read",
            make: |f| {
                let [master, slave] = terminal(f);
                (0, [slave, FULL[0], 8, 0, 0, 0], writes(f, master, b"x\n"))
            },
            gives: 2,
            first: true,
        },
        Blocked {
            name: "master read",
            make: |f| {
                let [master, slave] = terminal(f);
                (0, [master, FULL[0], 8, 0, 0, 0], writes(f, slave, b"x"))
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "poll",
            make: |f| {
                let (out, event) = readable_pipe(f);
                f.mem
                    .write_u64(GuestAddr(DATA + 0x100), out | 1 << 32)
                    .unwrap();
                (7, [DATA + 0x100, 1, 50, 0, 0, 0], event)
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "ppoll",
            make: |f| {
                let ((out, event), [mask, _]) = (readable_pipe(f), open_mask(f));
                f.mem
                    .write_u64(GuestAddr(DATA + 0x100), out | 1 << 32)
                    .unwrap();
                (271, [DATA + 0x100, 1, 0, mask, 8, 0], event)
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "pselect6",
            make: |f| {
                let ((out, event), [_, both]) = (readable_pipe(f), open_mask(f));
                f.mem.write_u64(GuestAddr(DATA + 0x100), 1 << out).unwrap();
                (270, [out + 1, DATA + 0x100, 0, 0, 0, both], event)
            },
            gives: 1,
            first: true,
        },
        Blocked {
            name: "epoll_pwait",
            make: |f| {
                let ((out, event), [mask, _]) = (readable_pipe(f), open_mask(f));
                let e = f.epoll();
                assert_eq!(f.add(e, out, 1, 7), 0);
                (281, [e, DATA + 0x100, 1, 50, mask, 8], event)
            },
            gives: 1,
            first: true,
        },
    ];
    /// The write to a stream with some room, but not enough to wake it: only a
    /// signal does, and it then writes.
    #[test]
    fn a_stream_write_a_signal_wakes_takes_any_room() {
        let case = Blocked {
            name: "stream write",
            make: |f| {
                let [a, b] = unix_pair(f, STREAM);
                filled(f, (1, [a, FULL[0], FULL[1], 0, 0, 0]));
                blocks(f, a);
                let file = file(f, b);
                let event = move || assert_eq!(file.read(&mut [0; 0x1000]), Ok(0x1000));
                (1, [a, FULL[0], 1, 0, 0, 0], Box::new(event))
            },
            gives: 1,
            first: true,
        };
        for with in [With::EventAndSignal, With::LaterEventAndSignal] {
            let [gave, right] = answers(&case, with);
            assert_eq!(gave, right);
        }
    }
    /// A terminal's master and slave.
    fn terminal(f: &mut Fixture) -> [u64; 2] {
        let open = |f: &mut Fixture, path: &str| {
            f.mem
                .write(GuestAddr(DATA + 0x100), path.as_bytes())
                .unwrap();
            let fd = f.ret(257, [-100i64 as u64, DATA + 0x100, 0o402, 0, 0, 0]);
            assert!((fd as i64) >= 0, "{path}: {fd:x}");
            fd
        };
        let master = open(f, "/dev/ptmx\0");
        f.mem.write_u64(GuestAddr(DATA + 0x200), 0).unwrap();
        assert_eq!(f.ret(16, [master, 0x4004_5431, DATA + 0x200, 0, 0, 0]), 0);
        assert_eq!(f.ret(16, [master, 0x8004_5430, DATA + 0x200, 0, 0, 0]), 0);
        let path = format!("/dev/pts/{}\0", word(f, DATA + 0x200));
        [master, open(f, &path)]
    }
    /// What ends a wait, or comes with the event it waits for.
    #[derive(Clone, Copy, PartialEq)]
    enum With {
        Event,
        /// A signal with a handler.
        EventAndSignal,
        /// The same once the call has waited for longer than one wait lasts.
        LaterEventAndSignal,
        /// That of a timer, which the thread itself finds due as it wakes: not
        /// the leader, but the one that the process's signals go to.
        EventAndTimersSignal,
        Signal,
        /// The call has a time limit, if there is one for it, and that is up.
        SignalAndTime,
        /// Another thread made the file nonblocking before it sent the signal:
        /// not one that a poll or a splice from a file waits for.
        SignalAndNonblock,
        /// Work of an io_uring ring, which ends a wait as a signal does.
        EventAndWork,
        /// A timer's signal that ends the process.
        EventAndFatal,
        /// A tracer's interruption.
        EventAndInterruption,
        EventSignalAndInterruption,
    }
    /// What `case` gives as `with` ends its wait, and what it is to give.
    fn answers(case: &Blocked, with: With) -> [(Next, u64); 2] {
        use With::*;
        let mut f = network_fixture(&[]);
        let inbox = Arc::new(SignalInbox::default());
        let kernel = std::mem::replace(&mut f.kernel, Kernel::new(f.host.clone()));
        f.kernel = kernel.with_signal_inbox(Arc::clone(&inbox));
        f.kernel.group.register(f.thread.tid, Arc::clone(&inbox));
        if with == EventAndTimersSignal {
            f.kernel.group.set_process_inbox(Arc::default());
        }
        f.thread.state.take_seat(inbox.tif(), 0);
        f.thread.cpu.gpr[reg::RSP] = DATA + 0x3800;
        let (call, args, event) = (case.make)(&mut f);
        // Which sockets have, but for those a poll or an epoll waits for.
        let limited = matches!(with, SignalAndTime | EventAndWork) && {
            let limit = [0u64, 5_000].map(u64::to_le_bytes).concat();
            f.mem.write(GuestAddr(DATA + 0x600), &limit).unwrap();
            [20, 21].map(|name| f.ret(54, [args[0], 1, name, DATA + 0x600, 16, 0])) == [0; 2]
        };
        let action = SignalAction {
            handler: DATA + 0x3100,
            restorer: DATA + 0x3110,
            // A call with a limit is not made again, though SA_RESTART asks.
            flags: 0x400_0000 | if limited { 0x1000_0000 } else { 0 },
            mask: 0,
        };
        for signal in [10, 14] {
            if signal == 10 || with == EventAndTimersSignal {
                f.thread.state.signal_actions.insert(signal, action);
                f.kernel.group.set_action(signal, action);
            }
        }
        if with == EventAndTimersSignal {
            let mask = f.thread.state.signal_mask & !(1 << 13);
            f.mem.write_u64(GuestAddr(DATA + 0x600), mask).unwrap();
            assert_eq!(f.ret(14, [2, DATA + 0x600, 0, 8, 0, 0]), 0);
        }
        let now = f.host.now.load(Ordering::SeqCst);
        if matches!(with, EventAndFatal | EventAndTimersSignal) {
            f.kernel.group.set_timer(signals::RealTimer {
                deadline: Some(now + 5_000_000),
                interval: 0,
            });
        }
        let changed = f.kernel.files.descriptor(args[0]).ok();
        let changed = changed.map(|d| Arc::clone(&d.file));
        let (group, host) = (Arc::clone(&f.kernel.group), Arc::clone(&f.host));
        let nonblock = move || {
            if let Some(file) = changed {
                file.set_flags(file.flags() | 0x800).unwrap();
            }
        };
        let ends = move || {
            if !matches!(with, Signal | SignalAndTime | SignalAndNonblock) {
                event();
            }
            if with == SignalAndNonblock {
                nonblock();
            }
            if with == EventAndWork {
                inbox.notify_signal(true);
            }
            if !matches!(
                with,
                Event | EventAndTimersSignal | EventAndFatal | EventAndInterruption | EventAndWork
            ) {
                group.send_process_from(10, 2, 0).unwrap();
            }
            if matches!(with, EventAndInterruption | EventSignalAndInterruption) {
                inbox.interrupt();
            }
            let later = match with {
                // Past the time of each call that has one.
                SignalAndTime => 200_000_000,
                EventAndFatal | EventAndTimersSignal => 5_000_000,
                _ => 0,
            };
            host.now.fetch_max(now + later, Ordering::SeqCst);
        };
        let host = Arc::clone(&f.host);
        *f.host.action.lock().unwrap() = Some(if with == LaterEventAndSignal {
            Box::new(move || *host.action.lock().unwrap() = Some(Box::new(ends)))
        } else {
            Box::new(ends)
        });
        // Past its instruction, which a call made again goes back to.
        f.thread.cpu.rip = GuestAddr(DATA + 0x3002);
        let next = f.next(call, args);
        if f.thread.cpu.rip == GuestAddr(DATA + 0x3100) && with != Event {
            // What the call gave is in the handler's frame, past its return.
            f.thread.cpu.gpr[reg::RSP] += 8;
            assert_eq!(f.next(15, [0; 6]), Next::Resume);
        }
        let gave = f.thread.cpu.gpr[reg::RAX];
        let eintr = Errno(4).to_syscall_return();
        let right = match with {
            Event => (Next::Resume, case.gives),
            EventAndSignal | LaterEventAndSignal | EventAndTimersSignal if case.first => {
                (Next::Resume, case.gives)
            }
            EventAndWork if case.first => (Next::Resume, case.gives),
            // Made again, but for one with a limit.
            EventAndWork if !limited => (Next::Resume, call),
            // The timerfd's own time is what it waits for.
            SignalAndTime if case.name == "timerfd read" => (Next::Resume, 8),
            // These look at `O_NONBLOCK` before the signal as they wake.
            SignalAndNonblock if RECHECKS.contains(&case.name) => {
                (Next::Resume, Errno::EAGAIN.to_syscall_return())
            }
            EventAndFatal => (Next::Exit(ExitStatus::Signaled(14)), eintr),
            // These look once more after an interruption too.
            EventAndInterruption | EventSignalAndInterruption
                if ["poll", "ppoll", "pselect6"].contains(&case.name) =>
            {
                (Next::Resume, case.gives)
            }
            _ => (Next::Resume, eintr),
        };
        [(next, gave), right]
    }
    const RECHECKS: &[&str] = &[
        "pipe write",
        "terminal read",
        "terminal read with a time",
        "master read",
        "inotify read",
        "fanotify read",
    ];
    /// A signal that comes with what a call waits for leaves the answer to the
    /// kind of call. Without that event the signal is the answer, also where
    /// the call's time is up, which Linux looks at first for some of them
    /// (docs/guide/limitations.md). A timer's fatal signal ends every call
    /// without another look, and an interruption every one but a poll. Work of
    /// io_uring ends a wait as a signal does.
    #[test]
    fn a_call_a_signal_wakes_looks_once_more_and_no_more() {
        use With::*;
        let mut wrong = Vec::new();
        for case in BLOCKED {
            for (with, label) in [
                (Event, "the event"),
                (EventAndSignal, "the event and a signal"),
                (LaterEventAndSignal, "later, the event and a signal"),
                (EventAndTimersSignal, "the event and a timer's signal"),
                (Signal, "a signal"),
                (SignalAndTime, "a signal and the end of its time"),
                (SignalAndNonblock, "a signal, made nonblocking"),
                (EventAndWork, "the event and io_uring work"),
                (EventAndFatal, "the event and a timer's fatal signal"),
                (EventAndInterruption, "the event and an interruption"),
                (
                    EventSignalAndInterruption,
                    "the event, a signal and an interruption",
                ),
            ] {
                let [gave, right] = answers(case, with);
                if gave != right {
                    wrong.push(format!("{}, {label}: {gave:x?}", case.name));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}

/// A file whose wake-ups pass every wait by, though it is ready after them.
#[derive(Default)]
struct Unheard {
    mask: std::sync::atomic::AtomicU32,
    /// It is an ordinary file, whose events a look at it takes.
    once: bool,
    /// Its input's generation.
    input: std::sync::atomic::AtomicU64,
    /// The wake-ups that every wait hears.
    heard: std::sync::atomic::AtomicU64,
    watchers: paludarium_host::WakeWatchers,
}
impl paludarium_host::FileHandle for Unheard {
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        let mask = if self.once {
            self.mask.swap(0, Ordering::SeqCst)
        } else {
            self.mask.load(Ordering::SeqCst)
        };
        Ok((mask, self.input.load(Ordering::SeqCst), 0))
    }
    fn wakes_heard(&self, _: u32) -> Option<u64> {
        (!self.once).then(|| self.heard.load(Ordering::SeqCst))
    }
    fn watch_wakes(&self, waiter: &Arc<paludarium_host::FirstWakes>) -> bool {
        self.watchers.add(waiter);
        true
    }
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::ESPIPE)
    }
    fn stat(&self) -> Result<paludarium_host::FileStat, Errno> {
        Ok(crate::files::anon_inode_stat())
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Ok(())
    }
    fn flags(&self) -> u32 {
        2
    }
    fn set_flags(&self, _: u32) -> Result<(), Errno> {
        Ok(())
    }
}

/// A poll sleeps on when a file it waits for became ready with no wake-up for
/// it, and finds it when its time is out, a signal comes or another file is
/// ready: what it returns is what every file is then. An event that a file
/// tells of only once is not lost by the look that ends the sleep, and a
/// descriptor that names another file by then is looked at.
#[test]
fn a_poll_looks_at_every_file_before_it_ends() {
    const PRI: u32 = 2;
    for ends in [
        "time",
        "signal",
        "signal and file",
        "file",
        "once",
        "epoll",
        "replaced",
    ] {
        let mut f = Fixture::new();
        let file = Arc::new(Unheard::default());
        let fd = u64::from(f.kernel.files.install(file.clone(), false, 1024).unwrap());
        let other = f.event(0);
        let written = f.kernel.files.descriptor(other).unwrap().file;
        let watched = Arc::new(Unheard::default());
        watched.mask.store(4, Ordering::SeqCst);
        let e = f.epoll();
        let inner = f
            .kernel
            .files
            .install(watched.clone(), false, 1024)
            .unwrap();
        assert_eq!(f.add(e, u64::from(inner), 4 | 1 << 31, 0), 0);
        assert_eq!(f.poll(e, 0), 1);
        let once = Arc::new(Unheard {
            once: true,
            ..Unheard::default()
        });
        let told = f.kernel.files.install(once.clone(), false, 1024).unwrap();
        let second = match ends {
            "epoll" => e,
            "once" => u64::from(told),
            _ => other,
        };
        for (n, (fd, events)) in [(fd, PRI), (second, 1)].into_iter().enumerate() {
            let entry = fd | u64::from(events) << 32;
            f.mem
                .write_u64(GuestAddr(DATA + 64 + 8 * n as u64), entry)
                .unwrap();
        }
        if ends.starts_with("signal") {
            f.thread.cpu.gpr[reg::RSP] = DATA + 0x4000;
            f.thread.state.signal_actions.insert(
                14,
                SignalAction {
                    handler: DATA + 0x1000,
                    flags: 0x4000000,
                    restorer: DATA + 0x1010,
                    mask: 0,
                },
            );
            // As `rt_sigaction` tells the process of it.
            let action = *f.thread.state.signal_actions.get(&14).unwrap();
            f.kernel.group.set_action(14, action);
            f.kernel.group.set_timer(signals::RealTimer {
                deadline: Some(5_000_000),
                interval: 0,
            });
        }
        let hub = Arc::clone(&f.kernel.files.readiness);
        let (host, fds) = (Arc::clone(&f.host), Arc::clone(&f.kernel.files.fds));
        *f.host.action.lock().unwrap() = Some(Box::new(move || {
            if ends != "replaced" {
                file.mask.store(PRI, Ordering::SeqCst);
            }
            match ends {
                "signal and file" => {
                    host.now.store(5_000_000, Ordering::SeqCst);
                    assert_eq!(written.write(&1u64.to_le_bytes()), Ok(8));
                }
                "once" => once.mask.store(1, Ordering::SeqCst),
                "replaced" => {
                    let new = Unheard::default();
                    new.mask.store(PRI, Ordering::SeqCst);
                    let mut fds = fds.lock().unwrap();
                    fds.get_mut(&(fd as u32)).unwrap().file = Arc::new(new);
                }
                "file" => assert_eq!(written.write(&1u64.to_le_bytes()), Ok(8)),
                // As a terminal's new `termios`, for one that waits for
                // output too.
                "epoll" => {
                    watched.input.fetch_add(1, Ordering::SeqCst);
                    watched.watchers.woke_all();
                }
                _ => {}
            }
            hub.changed();
        }));
        let both = matches!(ends, "signal and file" | "file" | "once" | "epoll");
        assert_eq!(
            f.ret(7, [DATA + 64, 2, 20, 0, 0, 0]),
            1 + u64::from(both),
            "{ends}"
        );
        let slept = match ends {
            "time" => 20_000_000,
            "signal" | "signal and file" => 5_000_000,
            _ => 0,
        };
        assert_eq!(f.host.now.load(Ordering::SeqCst), slept, "{ends}");
        let answer = |n: u64| {
            let mut bytes = [0; 2];
            f.mem
                .read(GuestAddr(DATA + 70 + 8 * n), &mut bytes)
                .unwrap();
            u16::from_le_bytes(bytes)
        };
        assert_eq!(
            [answer(0), answer(1)],
            [PRI as u16, u16::from(both)],
            "{ends}"
        );
    }
}

/// Once a descriptor that a poll sleeps on names another file, the poll looks
/// at it at every change, though none wakes such a wait: whether the first file
/// is there or gone, and if it names one with other changes meanwhile.
#[test]
fn a_poll_looks_at_each_change_once_a_descriptor_names_another_file() {
    const PRI: u32 = 2;
    for (kept, between) in [(true, false), (false, false), (true, true)] {
        let mut f = Fixture::new();
        // Another that has such changes, so that the poll goes by them.
        let [old, still, new] = [(); 3].map(|()| Arc::new(Unheard::default()));
        let fd = f.kernel.files.install(old.clone(), false, 1024).unwrap();
        let other = f.kernel.files.install(still, false, 1024).unwrap();
        for (n, fd) in [fd, other].into_iter().enumerate() {
            let entry = u64::from(fd) | u64::from(PRI) << 32;
            f.mem
                .write_u64(GuestAddr(DATA + 64 + 8 * n as u64), entry)
                .unwrap();
        }
        let hub = Arc::clone(&f.kernel.files.readiness);
        let (fds, host) = (Arc::clone(&f.kernel.files.fds), Arc::clone(&f.host));
        let _old = kept.then_some(old);
        *f.host.action.lock().unwrap() = Some(Box::new(move || {
            // By way of one without such changes, where `between` says so.
            let other: Arc<dyn paludarium_host::FileHandle> = Arc::new(Unheard {
                once: true,
                ..Unheard::default()
            });
            let put = {
                let fds = Arc::clone(&fds);
                move |file| fds.lock().unwrap().get_mut(&fd).unwrap().file = file
            };
            put(if between { other } else { new.clone() });
            hub.changed();
            let next = Arc::clone(&host);
            *host.action.lock().unwrap() = Some(Box::new(move || {
                put(new.clone());
                hub.changed();
                *next.action.lock().unwrap() = Some(Box::new(move || {
                    new.mask.store(PRI, Ordering::SeqCst);
                    hub.changed();
                }));
            }));
        }));
        let row = (kept, between);
        assert_eq!(f.ret(7, [DATA + 64, 2, 20, 0, 0, 0]), 1, "{row:?}");
        assert_eq!(f.host.now.load(Ordering::SeqCst), 0, "{row:?}");
        let found = f.mem.read_u64(GuestAddr(DATA + 64)).unwrap();
        assert_eq!(found >> 48, u64::from(PRI), "{row:?}");
    }
}

/// A timer's signal that only the mask of a `ppoll` or a `pselect6` lets in,
/// and that ends the process, ends it though a file is ready by then. One
/// that is caught waits, blocked again, for the call that found the file.
#[test]
fn a_timer_ends_a_masked_poll_that_finds_a_file_ready() {
    const PRI: u32 = 2;
    for (call, how) in [271, 270]
        .into_iter()
        .flat_map(|call| ["ends", "caught"].map(|how| (call, how)))
    {
        let mut f = Fixture::new();
        let file = Arc::new(Unheard::default());
        let fd = u64::from(f.kernel.files.install(file.clone(), false, 1024).unwrap());
        f.thread.state.signal_mask = signals::bit(14);
        if how == "caught" {
            let action = SignalAction {
                handler: DATA + 0x1000,
                flags: 0x4000000,
                restorer: DATA + 0x1010,
                mask: 0,
            };
            f.thread.state.signal_actions.insert(14, action);
            f.kernel.group.set_action(14, action);
        }
        f.kernel.group.set_timer(signals::RealTimer {
            deadline: Some(5_000_000),
            interval: 0,
        });
        // No signal, and for `pselect6` where it is.
        for (at, value) in [(0x100, 0), (0x108, DATA + 0x100), (0x110, 8)] {
            f.mem.write_u64(GuestAddr(DATA + at), value).unwrap();
        }
        let args = if call == 271 {
            let entry = fd | u64::from(PRI) << 32;
            f.mem.write_u64(GuestAddr(DATA + 64), entry).unwrap();
            [DATA + 64, 1, 0, DATA + 0x100, 8, 0]
        } else {
            f.mem.write_u64(GuestAddr(DATA + 64), 1 << fd).unwrap();
            [fd + 1, 0, 0, DATA + 64, 0, DATA + 0x108]
        };
        let hub = Arc::clone(&f.kernel.files.readiness);
        *f.host.action.lock().unwrap() = Some(Box::new(move || {
            file.mask.store(PRI, Ordering::SeqCst);
            hub.changed();
        }));
        if how == "caught" {
            assert_eq!(f.ret(call, args), 1, "{call} {how}");
            assert_eq!(f.thread.state.signal_mask, signals::bit(14), "{call}");
            // It waits for the process again (`rt_sigpending`).
            assert_eq!(f.ret(127, [DATA + 0x200, 8, 0, 0, 0, 0]), 0);
            let waits = f.mem.read_u64(GuestAddr(DATA + 0x200)).unwrap();
            assert_eq!(waits, signals::bit(14), "{call}");
        } else {
            crate::syscalls::LOOKS.set(0);
            let next = f.next(call, args);
            assert_eq!(next, Next::Exit(ExitStatus::Signaled(14)), "{call}");
            assert_eq!(crate::syscalls::LOOKS.get(), 1, "{call}");
        }
        assert_eq!(f.host.now.load(Ordering::SeqCst), 5_000_000, "{call}");
    }
}

/// A signal that comes as the time of a `ppoll` or a `pselect6` runs out is
/// the answer, not the time: its handler runs though only the wait's mask lets
/// it in.
#[test]
fn a_signal_goes_before_the_time_of_a_wait_that_finds_nothing() {
    for call in [271, 270] {
        let mut f = Fixture::new();
        let file = Arc::new(Unheard::default());
        let fd = u64::from(f.kernel.files.install(file, false, 1024).unwrap());
        f.thread.state.signal_mask = signals::bit(14);
        // Where the handler runs.
        f.thread.cpu.gpr[reg::RSP] = DATA + 0x4000;
        let action = SignalAction {
            handler: DATA + 0x1000,
            flags: 0x4000000,
            restorer: DATA + 0x1010,
            mask: 0,
        };
        f.thread.state.signal_actions.insert(14, action);
        f.kernel.group.set_action(14, action);
        f.kernel.group.set_timer(signals::RealTimer {
            deadline: Some(5_000_000),
            interval: 0,
        });
        for (at, value) in [
            (0x100, 0),
            (0x108, DATA + 0x100),
            (0x110, 8),
            (0x118, 0),
            (0x120, 5_000_000),
        ] {
            f.mem.write_u64(GuestAddr(DATA + at), value).unwrap();
        }
        let time = DATA + 0x118;
        let args = if call == 271 {
            let entry = fd | 2 << 32;
            f.mem.write_u64(GuestAddr(DATA + 64), entry).unwrap();
            [DATA + 64, 1, time, DATA + 0x100, 8, 0]
        } else {
            f.mem.write_u64(GuestAddr(DATA + 64), 1 << fd).unwrap();
            [fd + 1, 0, 0, DATA + 64, time, DATA + 0x108]
        };
        let interrupted = Errno(4).to_syscall_return();
        assert_eq!(f.ret(call, args), interrupted, "{call}");
        assert_eq!(f.thread.cpu.rip, GuestAddr(DATA + 0x1000), "{call}");
        assert_eq!(f.host.now.load(Ordering::SeqCst), 5_000_000, "{call}");
    }
}

/// A poll of more entries than it keeps room for reads the first of them
/// before it asks for any: `EFAULT` where they cannot be read, and `ENOMEM`
/// where they can and there is no room. It answers for each in its place.
#[test]
fn a_poll_of_many_reads_the_first_before_it_asks_for_room() {
    let mut f = Fixture::new();
    let ready = f.event(1);
    let array = f.ret(9, [0, 0x3000, 3, 0x22, u64::MAX, 0]);
    assert!((array as i64) > 0);
    assert_eq!(f.ret(11, [array + 0x2000, 0x1000, 0, 0, 0, 0]), 0);
    let end = array + 0x2000;
    let count = 0x2000 / 8;
    // Every third one is ready, and every other of the rest switched off.
    let entry = |n: u64| match n % 3 {
        0 => (1 << 32) | ready,
        1 => (1 << 32) | 0xffff_ffff,
        _ => ready,
    };
    for n in 0..count {
        f.mem
            .write_u64(GuestAddr(array + 8 * n), entry(n) | 0x7777 << 48)
            .unwrap();
    }
    // As many as may be open.
    f.mem.write_u64(GuestAddr(DATA), 4096).unwrap();
    f.mem.write_u64(GuestAddr(DATA + 8), 4096).unwrap();
    assert_eq!(f.ret(160, [7, DATA, 0, 0, 0, 0]), 0);
    let error = |e: Errno| e.to_syscall_return();
    let room = &crate::syscalls::ROOM_WATCHED;
    for (name, left, at, entries, answer) in [
        ("unmapped", 0, end, 9, error(Errno::EFAULT)),
        ("unmapped later", 0, end - 64, 9, error(Errno::ENOMEM)),
        ("room", 1 << 20, end - 64, 9, error(Errno::EFAULT)),
        ("no room", 8, array, 9, error(Errno::ENOMEM)),
        // Room for the first part of them alone, which ends where nothing
        // is mapped: the room for the rest is never asked for.
        ("part", 520, end - 8 * 100, count, error(Errno::EFAULT)),
        // No more room is asked for than there are entries.
        ("nine", 9, array, 9, 3),
        ("all", count as usize, array, count, count.div_ceil(3)),
    ] {
        // The list of what is watched takes as much again for the entries
        // that are not switched off, and no more.
        let watched = if answer < 1 << 32 {
            (entries - (entries + 1) / 3) as usize
        } else {
            0
        };
        room.set(left + watched);
        let result = f.ret(7, [at, entries, 0, 0, 0, 0]);
        room.set(usize::MAX);
        assert_eq!(result, answer, "{name}");
        // Each of those asked about has its answer, and no other is written.
        let asked = if answer < 1 << 32 { entries } else { 0 };
        for n in 0..count {
            let found = f.mem.read_u64(GuestAddr(array + 8 * n)).unwrap();
            let revents = match (n < asked, name) {
                (true, _) => u64::from(n % 3 == 0),
                (false, _) => 0x7777,
            };
            assert_eq!(found, entry(n) | revents << 48, "{name}, {n}");
        }
    }
}

/// A poll reads its array once: what is written there while it sleeps changes
/// neither what it waits for nor its answer, so an event told of only once is
/// not lost. It writes `revents` at its first look and as it ends, for a file
/// or its time, and leaves what another call wrote there between them.
#[test]
fn a_poll_reads_its_array_once() {
    for ready in [true, false] {
        let mut f = Fixture::new();
        let keyed = Arc::new(Unheard::default());
        let once = Arc::new(Unheard {
            once: true,
            ..Unheard::default()
        });
        // A shared page, which the copy below writes for the poll to see.
        let array = f.ret(9, [0, 0x1000, 3, 0x21, u64::MAX, 0]);
        assert!((array as i64) > 0);
        for (n, (file, events)) in [(keyed.clone(), 2), (once.clone(), 1)]
            .into_iter()
            .enumerate()
        {
            let fd = f.kernel.files.install(file, false, 1024).unwrap();
            let entry = u64::from(fd) | events << 32 | 0x7777 << 48;
            f.mem
                .write_u64(GuestAddr(array + 8 * n as u64), entry)
                .unwrap();
        }
        let other = f.mem.fork().unwrap();
        let hub = Arc::clone(&f.kernel.files.readiness);
        let host = Arc::clone(&f.host);
        let revents = move |other: &AddressSpace| {
            [array, array + 8].map(|at| {
                let mut entry = [0; 8];
                other.read(GuestAddr(at), &mut entry).unwrap();
                u16::from_le_bytes([entry[6], entry[7]])
            })
        };
        *f.host.action.lock().unwrap() = Some(Box::new(move || {
            assert_eq!(revents(&other), [0; 2]);
            for at in [array, array + 8] {
                let taken = 0x5555 << 48 | 0xffff_ffff_u64;
                other.write(GuestAddr(at), &taken.to_le_bytes()).unwrap();
            }
            // A wake-up that the first file's wait hears, with nothing there.
            keyed.heard.fetch_add(1, Ordering::SeqCst);
            hub.changed();
            *host.action.lock().unwrap() = Some(Box::new(move || {
                assert_eq!(revents(&other), [0x5555; 2]);
                once.mask.store(u32::from(ready), Ordering::SeqCst);
                hub.changed();
            }));
        }));
        let found = u64::from(ready);
        crate::syscalls::LOOKS.set(0);
        assert_eq!(f.ret(7, [array, 2, 20, 0, 0, 0]), found);
        assert_eq!(crate::syscalls::LOOKS.get(), 3);
        let slept = if ready { 0 } else { 20_000_000 };
        assert_eq!(f.host.now.load(Ordering::SeqCst), slept);
        let word = |n: u64| f.mem.read_u64(GuestAddr(array + 8 * n)).unwrap();
        assert_eq!(
            [word(0), word(1)],
            [0xffff_ffff, found << 48 | 0xffff_ffff],
            "{ready}"
        );
    }
}

/// A poll that cannot write its array fails before it sleeps, whether a file
/// is ready or not.
#[test]
fn a_poll_that_cannot_write_its_array_fails_at_once() {
    for ready in [0, 1] {
        let mut f = Fixture::new();
        let file = Arc::new(Unheard::default());
        file.mask.store(ready, Ordering::SeqCst);
        let fd = f.kernel.files.install(file, false, 1024).unwrap();
        let array = f.ret(9, [0, 0x1000, 3, 0x22, u64::MAX, 0]);
        f.mem
            .write_u64(GuestAddr(array), u64::from(fd) | 1 << 32)
            .unwrap();
        assert_eq!(f.ret(10, [array, 0x1000, 1, 0, 0, 0]), 0);
        assert_eq!(
            f.ret(7, [array, 1, 20, 0, 0, 0]),
            Errno::EFAULT.to_syscall_return()
        );
        assert_eq!(f.host.now.load(Ordering::SeqCst), 0);
    }
}

/// As a signal or another thread's exit ends the process, or another thread's
/// `execve` the thread, a poll or a select neither looks again nor writes: a
/// thread that would serve a fault of that write may be gone. A tracer's
/// interruption ends it with what it finds.
#[test]
fn a_poll_looks_no_more_as_its_process_or_its_thread_ends() {
    const PRI: u32 = 2;
    for call in [7, 23] {
        for ends in ["killed", "exit", "execve", "tracer"] {
            let mut f = Fixture::new();
            let file = Arc::new(Unheard::default());
            let fd = u64::from(f.kernel.files.install(file.clone(), false, 1024).unwrap());
            let at = DATA + 64;
            let (asked, args, found) = if call == 7 {
                let entry = fd | u64::from(PRI) << 32;
                let found = entry | u64::from(PRI) << 48;
                (entry, [at, 1, u64::MAX, 0, 0, 0], found)
            } else {
                // Another in the set, which is not ready.
                let still = Arc::new(Unheard::default());
                let still = u64::from(f.kernel.files.install(still, false, 1024).unwrap());
                let both = 1 << fd | 1 << still;
                (both, [still + 1, 0, 0, at, 0, 0], 1 << fd)
            };
            f.mem.write_u64(GuestAddr(at), asked).unwrap();
            f.kernel
                .group
                .register(f.thread.tid, Arc::clone(&f.kernel.inbox));
            let hub = Arc::clone(&f.kernel.files.readiness);
            let (group, host) = (Arc::clone(&f.kernel.group), Arc::clone(&f.host));
            let inbox = Arc::clone(&f.kernel.inbox);
            let other = f.thread.tid + 1;
            *f.host.action.lock().unwrap() = Some(Box::new(move || {
                file.mask.store(PRI, Ordering::SeqCst);
                hub.changed();
                *host.action.lock().unwrap() = Some(Box::new(move || match ends {
                    "killed" => group.set_killed(15),
                    "exit" => group.stop(ExitStatus::Exited(3)),
                    "execve" => group.begin_exec(other).unwrap(),
                    _ => inbox.interrupt(),
                }));
            }));
            crate::syscalls::LOOKS.set(0);
            let next = f.next(call, args);
            let right = match ends {
                "killed" => Next::Exit(ExitStatus::Signaled(15)),
                "exit" => Next::Exit(ExitStatus::Exited(3)),
                "execve" => Next::Exit(ExitStatus::Exited(0)),
                _ => Next::Resume,
            };
            assert_eq!(next, right, "{call} {ends}");
            let (looks, holds) = if ends == "tracer" {
                (2, found)
            } else {
                (1, asked)
            };
            assert_eq!(crate::syscalls::LOOKS.get(), looks, "{call} {ends}");
            assert_eq!(f.mem.read_u64(GuestAddr(at)), Ok(holds), "{call} {ends}");
        }
    }
}

/// `select` finds which descriptors are open with no poll of them, which
/// would take an event told of only once.
#[test]
fn a_select_finds_an_event_told_once() {
    let mut f = Fixture::new();
    let file = Arc::new(Unheard {
        once: true,
        ..Unheard::default()
    });
    let fd = u64::from(f.kernel.files.install(file.clone(), false, 1024).unwrap());
    f.mem.write_u64(GuestAddr(DATA + 16), 0).unwrap();
    f.mem.write_u64(GuestAddr(DATA + 24), 0).unwrap();
    for (mask, found) in [(1, 1), (0, 0)] {
        file.mask.fetch_or(mask, Ordering::SeqCst);
        f.mem.write_u64(GuestAddr(DATA), 1 << fd).unwrap();
        assert_eq!(f.ret(23, [fd + 1, DATA, 0, 0, DATA + 16, 0]), found);
        assert_eq!(f.mem.read_u64(GuestAddr(DATA)), Ok(found << fd));
    }
}
