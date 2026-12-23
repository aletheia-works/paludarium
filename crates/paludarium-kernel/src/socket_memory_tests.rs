//! What sockets hold against the memory limit (`limits.memory`), through
//! the system call interface.
use super::*;
use crate::socket_memory;
use paludarium_mmu::MemoryMeter;

const SENDTO: u64 = 44;
const RECVFROM: u64 = 45;
const CLOSE: u64 = 3;
const MSG_PEEK: u64 = 2;
const NONBLOCK: u64 = 0x800;
/// More than any of these sockets holds here.
const PLENTY: u64 = 1 << 30;

/// `SOCK_STREAM`, `SOCK_DGRAM` and `SOCK_SEQPACKET`.
const KINDS: [u64; 3] = [1, 2, 5];

fn limited(max: u64) -> (Fixture, Arc<MemoryMeter>) {
    let f = Fixture::new();
    let meter = Arc::new(MemoryMeter::new(max));
    f.kernel.count_sockets(Arc::clone(&meter));
    (f, meter)
}
/// Two connected `AF_UNIX` sockets, which never block.
fn connected(f: &mut Fixture, kind: u64) -> (u64, u64) {
    pair(f, 53, [1, kind | NONBLOCK, 0, DATA, 0, 0])
}
fn send(f: &mut Fixture, fd: u64, len: u64) -> u64 {
    f.ret(SENDTO, [fd, DATA + 0x1000, len, 0, 0, 0])
}
fn receive_bytes(f: &mut Fixture, fd: u64, len: u64, flags: u64) -> u64 {
    f.ret(RECVFROM, [fd, DATA + 0x2000, len, flags, 0, 0])
}
/// Whether a send of `len` bytes ends the process.
fn send_ends(f: &mut Fixture, fd: u64, len: u64) -> bool {
    match f.next(SENDTO, [fd, DATA + 0x1000, len, 0, 0, 0]) {
        Next::Resume => false,
        next => {
            assert_eq!(next, Next::Exit(ExitStatus::Signaled(9)));
            true
        }
    }
}

#[test]
fn a_send_that_does_not_fit_the_memory_limit_ends_its_process() {
    for kind in KINDS {
        let (mut f, meter) = limited(PLENTY);
        let (from, _to) = connected(&mut f, kind);
        assert_eq!(meter.used(), 0, "{kind}");
        assert_eq!(send(&mut f, from, 1000), 1000);
        let one = meter.used();
        assert!(one >= 1000, "{kind}: {one}");

        // What it takes and no more fits.
        let (mut f, meter) = limited(one);
        let (from, _to) = connected(&mut f, kind);
        assert_eq!(send(&mut f, from, 1000), 1000);
        assert_eq!(meter.used(), one, "{kind}");
        assert!(send_ends(&mut f, from, 4000), "{kind}");
        assert_eq!(meter.used(), one, "{kind}");
        // It is told once.
        assert!(!socket_memory::take_over());

        let (mut f, meter) = limited(one - 1);
        let (from, _to) = connected(&mut f, kind);
        assert!(send_ends(&mut f, from, 1000), "{kind}");
        assert_eq!(meter.used(), 0, "{kind}");
    }
}

#[test]
fn what_leaves_a_socket_counts_no_more() {
    for kind in KINDS {
        let (mut f, meter) = limited(PLENTY);
        let (from, to) = connected(&mut f, kind);
        for _ in 0..3 {
            assert_eq!(send(&mut f, from, 1000), 1000);
        }
        let held = meter.used();
        assert!(held >= 3000, "{kind}: {held}");
        // Neither a peek nor another descriptor counts it again, nor does
        // closing that one give it back.
        assert_eq!(receive_bytes(&mut f, to, 1000, MSG_PEEK), 1000);
        assert_eq!(meter.used(), held, "{kind}");
        let copy = f.ret(32, [to, 0, 0, 0, 0, 0]);
        assert_eq!(meter.used(), held, "{kind}");
        assert_eq!(f.ret(CLOSE, [copy, 0, 0, 0, 0, 0]), 0);
        assert_eq!(meter.used(), held, "{kind}");
        // Nor does a fork, or that child's end.
        assert!((f.ret(57, [0; 6]) as i64) > 0);
        assert_eq!(meter.used(), held, "{kind}");
        drop(f.kernel.take_child());
        assert_eq!(meter.used(), held, "{kind}");
        for _ in 0..3 {
            assert_eq!(receive_bytes(&mut f, to, 1000, 0), 1000);
        }
        assert_eq!(meter.used(), 0, "{kind}");

        // Closed unread, it goes with the sockets.
        assert_eq!(send(&mut f, from, 1000), 1000);
        assert!(meter.used() > 0);
        assert_eq!(f.ret(CLOSE, [to, 0, 0, 0, 0, 0]), 0);
        assert_eq!(f.ret(CLOSE, [from, 0, 0, 0, 0, 0]), 0);
        assert_eq!(meter.used(), 0, "{kind}");
    }
}

#[test]
fn a_send_of_the_session_before_ends_nobody_on_the_same_host_thread() {
    let (mut f, _meter) = limited(PLENTY);
    let (from, _to) = connected(&mut f, KINDS[0]);
    // The process that sent it ended before it was told.
    assert_eq!(socket_memory::over(), Errno::ENOMEM);
    f.kernel.enter_thread(f.thread.tid);
    assert_eq!(
        f.next(SENDTO, [from, DATA + 0x1000, 1, 0, 0, 0]),
        Next::Resume
    );
}

/// Whatever a call goes on to after a send that did not fit, it waits for
/// nothing: here a socket's room and its data.
#[test]
fn a_call_that_sent_what_does_not_fit_waits_for_nothing() {
    const MSG_DONTWAIT: u64 = 0x40;
    for full in [true, false] {
        let (mut f, _meter) = limited(PLENTY);
        let (from, to) = pair(&mut f, 53, [1, 1, 0, DATA, 0, 0]);
        while full && (f.ret(SENDTO, [from, DATA, 4000, MSG_DONTWAIT, 0, 0]) as i64) > 0 {}
        assert_eq!(socket_memory::over(), Errno::ENOMEM);
        let next = if full {
            f.next(SENDTO, [from, DATA, 4000, 0, 0, 0])
        } else {
            f.next(RECVFROM, [to, DATA, 1, 0, 0, 0])
        };
        assert_eq!(next, Next::Exit(ExitStatus::Signaled(9)), "{full}");
    }
}

/// A send that does not fit ends the processes that share the sender's memory
/// (`CLONE_VM`) too, as Linux 7.4 was measured to; but none before the send
/// is over, and none with a copy.
#[test]
fn a_send_that_does_not_fit_ends_every_process_that_shares_the_memory() {
    let killed = Next::Exit(ExitStatus::Signaled(9));
    let (mut f, _meter) = limited(100);
    let (from, _to) = connected(&mut f, KINDS[0]);
    assert!((f.ret(57, [0; 6]) as i64) > 0);
    let (mut copy, mut copy_thread) = f.kernel.take_child().unwrap();
    let copy_memory = copy.take_spawn_memory().unwrap();
    assert!((f.ret(56, [0x100 | 17, 0, 0, 0, 0, 0]) as i64) > 0);
    let (mut sharer, mut sharer_thread) = f.kernel.take_child().unwrap();
    assert_eq!(sharer.checkpoint(&mut sharer_thread, &f.mem), Next::Resume);
    assert!(send_ends(&mut f, from, 1000));
    assert_eq!(sharer.checkpoint(&mut sharer_thread, &f.mem), killed);
    assert_eq!(
        copy.checkpoint(&mut copy_thread, &copy_memory),
        Next::Resume
    );
}
