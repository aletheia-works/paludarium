//! What sockets hold against the memory limit (`limits.memory`), through
//! the system call interface.
use super::*;
use crate::socket_memory;
use paludarium_mmu::MemoryMeter;
use std::collections::BTreeMap;

const SENDTO: u64 = 44;
const RECVFROM: u64 = 45;
const CLOSE: u64 = 3;
const MSG_PEEK: u64 = 2;
const NONBLOCK: u64 = 0x800;
/// More than any of these sockets holds here.
const PLENTY: u64 = 1 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Unix(u64),
    Udp,
    Tcp,
}
/// Those whose bytes count: not TCP yet.
const KINDS: [Kind; 4] = [Kind::Unix(1), Kind::Unix(2), Kind::Unix(5), Kind::Udp];

fn limited(allow: &[&str], max: u64) -> (Fixture, Arc<MemoryMeter>) {
    let f = network_fixture(allow);
    let meter = Arc::new(MemoryMeter::new(max));
    f.kernel.count_sockets(Arc::clone(&meter));
    (f, meter)
}
/// A sender and its receiver, connected, neither blocking.
fn connected(f: &mut Fixture, kind: Kind) -> (u64, u64) {
    match kind {
        Kind::Unix(kind) => pair(f, 53, [1, kind | NONBLOCK, 0, DATA, 0, 0]),
        Kind::Udp => {
            let to = f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
            inet_address(f, DATA + 0x100, [127, 0, 0, 1], 0);
            assert_eq!(f.ret(49, [to, DATA + 0x100, 16, 0, 0, 0]), 0);
            let name = name_of(f, 51, to);
            let from = f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
            let port = u16::from_be_bytes([name[2], name[3]]);
            inet_address(f, DATA + 0x100, [127, 0, 0, 1], port);
            assert_eq!(f.ret(42, [from, DATA + 0x100, 16, 0, 0, 0]), 0);
            (from, to)
        }
        Kind::Tcp => {
            let (listener, port) = loopback_listener(f, 5);
            let from = loopback_client(f, port);
            let to = f.ret(288, [listener, 0, 0, NONBLOCK, 0, 0]);
            assert_eq!(f.ret(CLOSE, [listener, 0, 0, 0, 0, 0]), 0);
            assert_eq!(f.ret(72, [from, 4, NONBLOCK, 0, 0, 0]), 0);
            (from, to)
        }
    }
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
        let (mut f, meter) = limited(&[], PLENTY);
        let (from, _to) = connected(&mut f, kind);
        assert_eq!(meter.used(), 0, "{kind:?}");
        assert_eq!(send(&mut f, from, 1000), 1000);
        let one = meter.used();
        assert!(one >= 1000, "{kind:?}: {one}");

        // What it takes and no more fits.
        let (mut f, meter) = limited(&[], one);
        let (from, _to) = connected(&mut f, kind);
        assert_eq!(send(&mut f, from, 1000), 1000);
        assert_eq!(meter.used(), one, "{kind:?}");
        assert!(send_ends(&mut f, from, 4000), "{kind:?}");
        assert_eq!(meter.used(), one, "{kind:?}");
        // It is told once.
        assert!(!socket_memory::take_over());

        let (mut f, meter) = limited(&[], one - 1);
        let (from, _to) = connected(&mut f, kind);
        assert!(send_ends(&mut f, from, 1000), "{kind:?}");
        assert_eq!(meter.used(), 0, "{kind:?}");
    }
}

#[test]
fn what_leaves_a_socket_counts_no_more() {
    for kind in KINDS {
        let (mut f, meter) = limited(&[], PLENTY);
        let (from, to) = connected(&mut f, kind);
        for _ in 0..3 {
            assert_eq!(send(&mut f, from, 1000), 1000);
        }
        let held = meter.used();
        assert!(held >= 3000, "{kind:?}: {held}");
        // Neither a peek nor another descriptor counts it again, nor does
        // closing that one give it back.
        assert_eq!(receive_bytes(&mut f, to, 1000, MSG_PEEK), 1000);
        assert_eq!(meter.used(), held, "{kind:?}");
        let copy = f.ret(32, [to, 0, 0, 0, 0, 0]);
        assert_eq!(meter.used(), held, "{kind:?}");
        assert_eq!(f.ret(CLOSE, [copy, 0, 0, 0, 0, 0]), 0);
        assert_eq!(meter.used(), held, "{kind:?}");
        // Nor does a fork, or that child's end.
        assert!((f.ret(57, [0; 6]) as i64) > 0);
        assert_eq!(meter.used(), held, "{kind:?}");
        drop(f.kernel.take_child());
        assert_eq!(meter.used(), held, "{kind:?}");
        for _ in 0..3 {
            assert_eq!(receive_bytes(&mut f, to, 1000, 0), 1000);
        }
        assert_eq!(meter.used(), 0, "{kind:?}");

        // Closed unread, it goes with the sockets.
        assert_eq!(send(&mut f, from, 1000), 1000);
        assert!(meter.used() > 0);
        assert_eq!(f.ret(CLOSE, [to, 0, 0, 0, 0, 0]), 0);
        assert_eq!(f.ret(CLOSE, [from, 0, 0, 0, 0, 0]), 0);
        assert_eq!(meter.used(), 0, "{kind:?}");
    }
}

#[test]
fn a_netlink_socket_at_the_memory_limit_is_as_one_with_a_full_buffer() {
    let (mut f, meter) = limited(&[], 0);
    let fd = f.ret(41, [16, 3 | NONBLOCK, 0, 0, 0, 0]);
    // RTM_GETLINK, a dump.
    let len = netlink_request(&f, DATA + 0x1000, 18, 0x301, 1, &[0; 16]);
    assert_eq!(send(&mut f, fd, len), len);
    assert_eq!(meter.used(), 0);
    assert_eq!(
        receive_bytes(&mut f, fd, 0x1000, 0),
        Errno(105).to_syscall_return()
    );
}

/// A netlink message to another socket that does not fit fails, whether its
/// sender may wait or not: no receive need make room for it.
#[test]
fn a_netlink_message_to_a_socket_that_does_not_fit_is_enomem() {
    // The one that may wait last: were it to wait here, it would for ever.
    for flags in [NONBLOCK, 0] {
        let (mut f, meter) = limited(&[], 60_000);
        let from = f.ret(41, [16, 3 | flags, 0, 0, 0, 0]);
        let to = f.ret(41, [16, 3 | NONBLOCK, 0, 0, 0, 0]);
        let mut name = [0; 12];
        name[0] = 16;
        name[4] = 77;
        f.mem.write(GuestAddr(DATA + 0x100), &name).unwrap();
        assert_eq!(f.ret(49, [to, DATA + 0x100, 12, 0, 0, 0]), 0);
        let sent = [from, DATA + 0x1000, 100, 0, DATA + 0x100, 12];
        assert_eq!(f.ret(SENDTO, sent), 100);
        assert_eq!(meter.used(), crate::skb::truesize(100) as u64);
        let other = filled(&mut f, &meter);
        assert_eq!(f.ret(SENDTO, sent), Errno::ENOMEM.to_syscall_return());
        // Nobody ends, and what was queued is there.
        assert_eq!(receive_bytes(&mut f, to, 0x1000, 0), 100);
        while receive_bytes(&mut f, other, 0x1000, 0) as i64 > 0 {}
        assert_eq!(meter.used(), 0);
        assert_eq!(f.ret(SENDTO, sent), 100);
    }
}

#[test]
fn a_netlink_message_counts_with_its_buffer() {
    let (mut f, meter) = limited(&[], PLENTY);
    let fd = f.ret(41, [16, 3 | NONBLOCK, 0, 0, 0, 0]);
    let len = netlink_request(&f, DATA + 0x1000, 18, 0x301, 1, &[0; 16]);
    assert_eq!(send(&mut f, fd, len), len);
    let held = meter.used();
    let first = receive_bytes(&mut f, fd, 0x1000, 0);
    assert_eq!(held, crate::skb::truesize(first as usize) as u64);
}

/// Leaves no room for a netlink message; the socket to read for some.
fn filled(f: &mut Fixture, meter: &MemoryMeter) -> u64 {
    let (from, to) = connected(f, Kind::Unix(1));
    while meter.max() - meter.used() >= 768 {
        let room = meter.max() - meter.used();
        let one = if room > 5000 { 4000 } else { 1 };
        assert_eq!(send(f, from, one), one);
    }
    to
}

#[test]
fn a_dump_the_memory_limit_has_no_room_for_ends_and_can_be_asked_again() {
    // RTM_GETLINK's, and nlctrl's of its own policies (CTRL_CMD_GETPOLICY,
    // CTRL_ATTR_FAMILY_ID).
    let links = (0, 18, vec![0; 16]);
    let policies = (16, 16, vec![10, 2, 0, 0, 6, 0, 1, 0, 16, 0, 0, 0]);
    // And of its families (CTRL_CMD_GETFAMILY).
    let families = (16, 16, vec![3, 2, 0, 0]);
    let dumps = [links, policies, families];
    // NETLINK_NO_ENOBUFS or not: without the error its reader would wait on.
    let dumps = dumps.iter().flat_map(|dump| [(dump, 0), (dump, 1)]);
    for ((protocol, kind, payload), silent) in dumps {
        let open = |f: &mut Fixture| {
            let fd = f.ret(41, [16, 3 | NONBLOCK, *protocol, 0, 0, 0]);
            let at = GuestAddr(DATA + 0x80);
            f.mem.write(at, &u32::to_le_bytes(silent)).unwrap();
            assert_eq!(f.ret(54, [fd, 270, 5, DATA + 0x80, 4, 0]), 0);
            fd
        };
        let ask = |f: &mut Fixture, fd| {
            let len = netlink_request(f, DATA + 0x1000, *kind, 0x301, 1, payload);
            assert_eq!(send(f, fd, len), len);
        };
        let (mut f, _) = limited(&[], PLENTY);
        let fd = open(&mut f);
        ask(&mut f, fd);
        let whole = netlink_replies(&mut f, fd);
        // NLMSG_DONE, after more than that.
        assert!(whole.len() > 1);
        assert_eq!(whole.last().unwrap().0, 3);

        let (mut f, meter) = limited(&[], 60_000);
        let to = filled(&mut f, &meter);
        let fd = open(&mut f);
        ask(&mut f, fd);
        assert_eq!(
            receive_bytes(&mut f, fd, 0x1000, 0),
            Errno(105).to_syscall_return()
        );
        // It is told once, and there is nothing more to come.
        for _ in 0..2 {
            assert_eq!(
                receive_bytes(&mut f, fd, 0x1000, 0),
                Errno::EAGAIN.to_syscall_return()
            );
        }
        let mut asked = (fd as u32).to_le_bytes().to_vec();
        asked.extend([1, 0, 0, 0]);
        f.mem.write(GuestAddr(DATA + 0x80), &asked).unwrap();
        assert_eq!(f.ret(7, [DATA + 0x80, 1, 0, 0, 0, 0]), 0);
        while receive_bytes(&mut f, to, 0x1000, 0) as i64 > 0 {}
        ask(&mut f, fd);
        assert_eq!(netlink_replies(&mut f, fd), whole);
        assert_eq!(meter.used(), 0);
    }
}

#[test]
fn a_netlink_socket_told_of_a_loss_by_so_error_hears_the_next_message() {
    let (mut f, meter) = limited(&[], 60_000);
    let to = filled(&mut f, &meter);
    let fd = f.ret(41, [16, 3 | NONBLOCK, 0, 0, 0, 0]);
    // NLMSG_NOOP with NLM_F_ACK: answered with an NLMSG_ERROR of 0.
    let ask = |f: &mut Fixture| {
        let len = netlink_request(f, DATA + 0x1000, 1, 5, 1, &[]);
        assert_eq!(send(f, fd, len), len);
    };
    ask(&mut f);
    f.mem
        .write(GuestAddr(DATA + 0x84), &4u32.to_le_bytes())
        .unwrap();
    // SO_ERROR takes it.
    assert_eq!(f.ret(55, [fd, 1, 4, DATA + 0x80, DATA + 0x84, 0]), 0);
    let mut error = [0; 4];
    f.mem.read(GuestAddr(DATA + 0x80), &mut error).unwrap();
    assert_eq!(u32::from_le_bytes(error), 105);
    while receive_bytes(&mut f, to, 0x1000, 0) as i64 > 0 {}
    ask(&mut f);
    assert_eq!(netlink_replies(&mut f, fd).len(), 1);
}

#[test]
fn a_dump_peeked_at_the_memory_limit_goes_on_as_it_is_read() {
    let (mut f, meter) = limited(&[], 60_000);
    let fd = f.ret(41, [16, 3 | NONBLOCK, 0, 0, 0, 0]);
    let len = netlink_request(&f, DATA + 0x1000, 18, 0x301, 1, &[0; 16]);
    assert_eq!(send(&mut f, fd, len), len);
    // Its first part is queued, and there is no room for the next.
    filled(&mut f, &meter);
    let first = receive_bytes(&mut f, fd, 0x1000, MSG_PEEK);
    assert!((first as i64) > 0);
    assert_eq!(receive_bytes(&mut f, fd, 0x1000, MSG_PEEK), first);
    assert_eq!(receive_bytes(&mut f, fd, 0x1000, 0), first);
    let rest = netlink_replies(&mut f, fd);
    assert_eq!(rest.last().unwrap().0, 3);
}

#[test]
fn a_dump_whose_end_waits_for_memory_is_still_going_on() {
    let (mut f, meter) = limited(&[], 60_000);
    let fd = f.ret(41, [16, 3 | NONBLOCK, 0, 0, 0, 0]);
    let ask = |f: &mut Fixture, seq| {
        let len = netlink_request(f, DATA + 0x1000, 18, 0x301, seq, &[0; 16]);
        assert_eq!(send(f, fd, len), len);
    };
    ask(&mut f, 1);
    // The links are queued, and there is no room for the NLMSG_DONE.
    let to = filled(&mut f, &meter);
    assert!(receive_bytes(&mut f, fd, 0x1000, MSG_PEEK) as i64 > 0);
    while receive_bytes(&mut f, to, 0x1000, 0) as i64 > 0 {}
    // Another is refused (EBUSY), and the first ends.
    ask(&mut f, 2);
    let replies = netlink_replies(&mut f, fd);
    let errors: Vec<_> = replies.iter().filter(|reply| reply.0 == 2).collect();
    assert_eq!(errors.len(), 1);
    assert_eq!(
        (errors[0].2, &errors[0].4[..4]),
        (2, &(-16i32).to_le_bytes()[..])
    );
    let last = replies.last().unwrap();
    assert_eq!((last.0, last.2), (3, 1));
}

/// Gives lo 200 IPv4 addresses, whose dump takes several parts, by the
/// netlink socket `fd`.
fn addressed(f: &mut Fixture, fd: u64) {
    for last in 1..=200 {
        // RTM_NEWADDR of 10.9.0.x/32.
        let mut address = vec![2, 32, 0, 0, 1, 0, 0, 0];
        address.extend([8, 0, 2, 0, 10, 9, 0, last]);
        let len = netlink_request(f, DATA + 0x1000, 20, 0x405, 1, &address);
        assert_eq!(send(f, fd, len), len);
        assert_eq!(netlink_replies(f, fd)[0].4[..4], [0; 4]);
    }
}
/// Where the longest read of a dump, 32 KiB, has room.
fn long_buffer(f: &mut Fixture) -> u64 {
    // mmap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS.
    let at = f.ret(9, [0, 0x8000, 3, 0x22, u64::MAX, 0]);
    assert_eq!(at % 0x1000, 0);
    at
}
/// What `fd`'s datagrams, read into the `most` bytes at `at`, hold until it
/// has none, by each request's sequence number: the bytes of its messages, whether its
/// `NLMSG_DONE` came, and an `NLMSG_ERROR`'s number, if any; and whether one
/// was `ENOBUFS`.
fn dumps(
    f: &mut Fixture,
    fd: u64,
    (at, most): (u64, u64),
) -> (BTreeMap<u32, (usize, bool, i32)>, bool) {
    let (mut out, mut lost) = (BTreeMap::new(), false);
    loop {
        let n = f.ret(RECVFROM, [fd, at, most, 0, 0, 0]);
        if n == Errno(105).to_syscall_return() {
            lost = true;
            continue;
        }
        if n == Errno::EAGAIN.to_syscall_return() {
            return (out, lost);
        }
        assert!(n <= most, "{}", n as i64);
        let mut raw = vec![0; n as usize];
        f.mem.read(GuestAddr(at), &mut raw).unwrap();
        let word = |at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
        let mut next = 0;
        while next < raw.len() {
            let len = word(next) as usize;
            let of: &mut (usize, bool, i32) = out.entry(word(next + 8)).or_default();
            match word(next + 4) as u16 {
                2 => of.2 = word(next + 16).cast_signed(),
                3 => {
                    assert!(!of.1, "ended twice");
                    of.1 = true;
                }
                _ => {
                    assert!(!of.1, "more after its end");
                    of.0 += len;
                }
            }
            next += len.next_multiple_of(4);
        }
    }
}

#[test]
fn a_dump_is_whole_or_tells_of_its_loss_however_much_memory_is_left() {
    let (mut f, meter) = limited(&[], 60_000);
    let fd = f.ret(41, [16, 3 | NONBLOCK, 0, 0, 0, 0]);
    addressed(&mut f, fd);
    let buffer = long_buffer(&mut f);
    let mut seq = 1;
    // RTM_GETADDR of IPv4's.
    let mut ask = |f: &mut Fixture| {
        seq += 1;
        let len = netlink_request(f, DATA + 0x1000, 22, 0x301, seq, &[2, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(send(f, fd, len), len);
        seq
    };
    let one = ask(&mut f);
    let whole = dumps(&mut f, fd, (buffer, 0x1000)).0[&one].0;
    assert!(whole > 12_000);
    let (from, to) = connected(&mut f, Kind::Unix(1));
    let (mut ended, mut told, mut refused) = (0, 0, 0);
    for most in [0x1000, 0x2000, 0x8000] {
        for left in (0..=24_000).step_by(800) {
            for (peek, second) in [(false, false), (true, false), (false, true), (true, true)] {
                let case = format!("most={most} left={left} peek={peek} second={second}");
                while meter.max() - meter.used() >= left + 768 {
                    let room = meter.max() - meter.used() - left;
                    let bytes = if room > 5000 { 4000 } else { 1 };
                    assert_eq!(send(&mut f, from, bytes), bytes, "{case}");
                }
                let first = ask(&mut f);
                // A look takes the error too.
                let peeked = peek.then(|| f.ret(RECVFROM, [fd, buffer, most, MSG_PEEK, 0, 0]));
                let peeked = peeked == Some(Errno(105).to_syscall_return());
                let other = second.then(|| ask(&mut f));
                let (got, lost) = dumps(&mut f, fd, (buffer, most));
                for asked in core::iter::once(first).chain(other) {
                    match got.get(&asked) {
                        Some(&(bytes, true, _)) => {
                            assert_eq!(bytes, whole, "{case}");
                            ended += 1;
                        }
                        Some(&(0, false, error)) if error != 0 => {
                            assert_eq!(error, -16, "{case}");
                            refused += 1;
                        }
                        // Lost, in part or before it began.
                        _ => {
                            assert!(lost || peeked, "{case}");
                            told += 1;
                        }
                    }
                }
                // Nothing of it is left to stop the next.
                while receive_bytes(&mut f, to, 0x1000, 0) as i64 > 0 {}
                let after = ask(&mut f);
                let (got, lost) = dumps(&mut f, fd, (buffer, most));
                assert_eq!((got[&after], lost), ((whole, true, 0), false), "{case}");
                assert_eq!(meter.used(), 0, "{case}");
            }
        }
    }
    assert!(
        ended > 0 && told > 0 && refused > 0,
        "{ended} {told} {refused}"
    );
}

#[test]
fn a_dump_takes_a_page_at_a_time_where_the_memory_limit_has_no_room_for_more() {
    let start = |max| {
        let (mut f, meter) = limited(&[], max);
        let fd = f.ret(41, [16, 3 | NONBLOCK, 0, 0, 0, 0]);
        addressed(&mut f, fd);
        // RTM_GETADDR of IPv4's.
        let len = netlink_request(&f, DATA + 0x1000, 22, 0x301, 1, &[2, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(send(&mut f, fd, len), len);
        (f, meter, fd)
    };
    let long = (DATA + 0x2000, 0x2000);
    let (mut f, _, fd) = start(PLENTY);
    let whole = dumps(&mut f, fd, long).0[&1];
    assert!(whole.0 > 12_000);

    let (mut f, meter, fd) = start(60_000);
    filled(&mut f, &meter);
    // A longer read asks for longer parts, of which there is no memory for
    // one once the first is read.
    let first = receive_bytes(&mut f, fd, long.1, 0);
    assert!((first as i64) > 0);
    let (rest, lost) = dumps(&mut f, fd, long);
    let (bytes, ended, error) = rest[&1];
    assert_eq!((first as usize + bytes, ended, error), whole);
    assert!(!lost);
}

#[test]
fn a_dump_the_receive_buffer_has_no_room_for_goes_on_after_a_later_receive() {
    for silent in [false, true] {
        let (mut f, meter) = limited(&[], 60_000);
        let fd = f.ret(41, [16, 3 | NONBLOCK, 0, 0, 0, 0]);
        // NETLINK_NO_ENOBUFS keeps the error from the reader, and no more.
        let at = GuestAddr(DATA + 0x80);
        f.mem.write(at, &u32::from(silent).to_le_bytes()).unwrap();
        assert_eq!(f.ret(54, [fd, 270, 5, DATA + 0x80, 4, 0]), 0);
        let file = f.kernel.files.descriptor(fd).unwrap().file;
        let ask = |f: &mut Fixture, seq| {
            let len = netlink_request(f, DATA + 0x1000, 18, 0x301, seq, &[0; 16]);
            assert_eq!(send(f, fd, len), len);
        };
        // As `mq_notify`'s cookies fill it, with no memory either.
        let to = filled(&mut f, &meter);
        let socket = crate::netlink::of(&file).unwrap();
        assert!(socket.charge(1 << 24));
        ask(&mut f, 1);
        let first = if silent { Errno::EAGAIN } else { Errno(105) };
        for error in [first, Errno::EAGAIN] {
            assert_eq!(
                receive_bytes(&mut f, fd, 0x1000, 0),
                error.to_syscall_return()
            );
        }
        socket.uncharge(1 << 24);
        while receive_bytes(&mut f, to, 0x1000, 0) as i64 > 0 {}
        // The dump is still going on (EBUSY), and reading that sends it on.
        ask(&mut f, 2);
        let replies = netlink_replies(&mut f, fd);
        let kinds: Vec<u16> = replies.iter().map(|reply| reply.0).collect();
        assert_eq!(replies[0].4[..4], (-16i32).to_le_bytes());
        assert_eq!((kinds[0], kinds[1]), (2, 16));
        assert_eq!(kinds.last(), Some(&3));
    }
}

/// What a netlink socket gives until it has nothing: whether the end of a
/// dump was in it, and whether it told of a loss.
fn ends(f: &mut Fixture, fd: u64) -> (bool, bool) {
    let (mut done, mut told) = (false, false);
    loop {
        let n = receive_bytes(f, fd, 0x1000, 0);
        if n == Errno::EAGAIN.to_syscall_return() {
            return (done, told);
        }
        if n == Errno(105).to_syscall_return() {
            told = true;
            continue;
        }
        let mut raw = vec![0; n as usize];
        f.mem.read(GuestAddr(DATA + 0x2000), &mut raw).unwrap();
        let mut rest = &raw[..];
        // A cookie is of zeros.
        while rest.len() >= 16 && rest[0] != 0 {
            let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
            done |= rest[4] == 3;
            rest = &rest[((len + 3) & !3).min(rest.len())..];
        }
    }
}

/// A dump of the links or of the generic families, asked for with
/// NETLINK_NO_ENOBUFS or not, with memory or not, with the receive buffer
/// full of a reservation or not, and with an answer queued before it or not:
/// once the reservation's cookie is read, it came
/// whole or its reader was told, and nothing of it is left.
#[test]
fn a_dump_comes_or_its_reader_is_told_whatever_held_it_up() {
    for ways in 0..32 {
        let [silent, starved, full, before, generic] = [1, 2, 4, 8, 16].map(|way| ways & way != 0);
        let what = format!(
            "silent {silent} starved {starved} full {full} before {before} generic {generic}"
        );
        // RTM_GETLINK, and nlctrl's CTRL_CMD_GETFAMILY.
        let (protocol, kind, payload) = if generic {
            (16, 16, vec![3, 2, 0, 0])
        } else {
            (0, 18, vec![0; 16])
        };
        let (mut f, meter) = limited(&[], 60_000);
        let fd = f.ret(41, [16, 3 | NONBLOCK, protocol, 0, 0, 0]);
        let at = GuestAddr(DATA + 0x80);
        f.mem.write(at, &u32::from(silent).to_le_bytes()).unwrap();
        assert_eq!(f.ret(54, [fd, 270, 5, DATA + 0x80, 4, 0]), 0);
        let file = f.kernel.files.descriptor(fd).unwrap().file;
        let socket = crate::netlink::of(&file).unwrap();
        let ask = |f: &mut Fixture, kind, flags, payload: &[u8]| {
            let len = netlink_request(f, DATA + 0x1000, kind, flags, 1, payload);
            assert_eq!(send(f, fd, len), len);
        };
        if before {
            // NLMSG_NOOP with NLM_F_ACK.
            ask(&mut f, 1, 5, &[]);
        }
        let to = starved.then(|| filled(&mut f, &meter));
        // Its bytes are what counts of the answer, an NLMSG_ERROR.
        let (_, size) = int_option(&mut f, fd, 1, 8);
        let charge = size as usize - if before { 36 } else { 0 };
        if full {
            assert!(socket.charge(charge), "{what}");
        }
        ask(&mut f, kind, 0x301, &payload);
        let (mut done, mut told) = ends(&mut f, fd);
        if full {
            assert!(!done, "{what}");
            assert_eq!(told, !silent, "{what}");
            socket.attach(vec![0; 32], charge);
            (done, told) = ends(&mut f, fd);
        }
        assert_ne!(done, told, "{what}");
        assert!(done || starved, "{what}");
        // An answer read before it makes room, which a short dump fits in.
        assert!(told || !starved || before, "{what}");
        while let Some(to) = to
            && receive_bytes(&mut f, to, 0x1000, 0) as i64 > 0
        {}
        ask(&mut f, kind, 0x301, &payload);
        assert_eq!(ends(&mut f, fd), (true, false), "{what}");
        assert_eq!(meter.used(), 0, "{what}");
    }
}

/// What sends on a dump whose first part went beside `mq_notify`'s
/// reservations, once the reader has it: whether its end then comes. A
/// receive that leaves the buffer half empty does, reservations counted, and
/// nothing else, nor is an error told, with NETLINK_NO_ENOBUFS or without,
/// as measured on Linux 7.4 (netlink-dump-held-latest).
#[test]
fn a_dump_beside_reservations_goes_on_with_a_receive_that_leaves_half_the_buffer() {
    const COOKIE: usize = 960;
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Way {
        Receive,
        CookieRead,
        Cancelled,
        CancelledAndRead,
        Grown,
        GrownAndRead,
    }
    use Way::*;
    let table = [
        // Reservations, what happens, whether the end comes.
        (1, Receive, true),
        (2, Receive, false),
        (2, CookieRead, true),
        (2, Cancelled, false),
        (2, CancelledAndRead, true),
        (2, Grown, false),
        (2, GrownAndRead, true),
    ];
    for (count, way, comes) in table {
        for silent in [false, true] {
            let what = format!("{count} {way:?} {silent}");
            let mut f = network_fixture(&[]);
            let fd = f.ret(41, [16, 3 | NONBLOCK, 0, 0, 0, 0]);
            let mut name = [0; 12];
            (name[0], name[4]) = (16, 77);
            f.mem.write(GuestAddr(DATA + 0x100), &name).unwrap();
            assert_eq!(f.ret(49, [fd, DATA + 0x100, 12, 0, 0, 0]), 0);
            let option = |f: &mut Fixture, level, name, value: u32| {
                let at = GuestAddr(DATA + 0x80);
                f.mem.write(at, &value.to_le_bytes()).unwrap();
                assert_eq!(f.ret(54, [fd, level, name, DATA + 0x80, 4, 0]), 0);
            };
            option(&mut f, 270, 5, silent.into());
            let file = f.kernel.files.descriptor(fd).unwrap().file;
            let socket = crate::netlink::of(&file).unwrap();
            for _ in 0..count {
                assert!(socket.charge(COOKIE));
            }
            // SO_RCVBUF, the least.
            option(&mut f, 1, 8, 1);
            let ask = |f: &mut Fixture| {
                let len = netlink_request(f, DATA + 0x1000, 18, 0x301, 1, &[0; 16]);
                assert_eq!(send(f, fd, len), len);
            };
            let message = |f: &mut Fixture| {
                f.mem.write(GuestAddr(DATA + 0x100), &name).unwrap();
                f.mem.write(GuestAddr(DATA + 0x1000), &[0; 32]).unwrap();
                let sent = [fd, DATA + 0x1000, 32, 0, DATA + 0x100, 12];
                assert_eq!(f.ret(SENDTO, sent), 32);
            };
            ask(&mut f);
            // The one link's part.
            assert!(receive_bytes(&mut f, fd, 0x1000, 0) as i64 > 0, "{what}");
            match way {
                Receive => {}
                CookieRead => socket.attach(vec![0; 32], COOKIE),
                Cancelled => socket.uncharge(COOKIE),
                CancelledAndRead => {
                    socket.uncharge(COOKIE);
                    message(&mut f);
                }
                Grown => option(&mut f, 1, 8, 65536),
                GrownAndRead => {
                    option(&mut f, 1, 8, 65536);
                    message(&mut f);
                }
            }
            assert_eq!(ends(&mut f, fd), (comes, false), "{what}");
        }
    }
}

/// What a socket is given, for want of memory or of room in its receive
/// buffer, with NETLINK_NO_ENOBUFS or not: whether the next receive of the
/// socket it goes to tells of the loss, whether that of the one that asked
/// does, where that is another, and what the send gives.
#[test]
fn whoever_would_wait_for_what_a_netlink_socket_has_no_room_for_is_told() {
    const FULL: u64 = (-11i64) as u64;
    const NO_MEMORY: u64 = (-12i64) as u64;
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Given {
        Answer,
        AnswerForAnother,
        Notice,
        Dump,
        Message,
    }
    use Given::*;
    let table = [
        // Given, memory short (or the buffer), silent, the receiver told,
        // whoever asked told, the send's error.
        (Answer, true, false, true, false, None),
        (Answer, true, true, true, false, None),
        (Answer, false, false, true, false, None),
        (Answer, false, true, false, false, None),
        (AnswerForAnother, true, false, false, true, None),
        (AnswerForAnother, true, true, false, true, None),
        (AnswerForAnother, false, false, true, false, None),
        (AnswerForAnother, false, true, false, false, None),
        (Notice, true, false, true, false, None),
        (Notice, true, true, false, false, None),
        (Notice, false, false, true, false, None),
        (Notice, false, true, false, false, None),
        (Dump, true, false, true, false, None),
        (Dump, true, true, true, false, None),
        (Dump, false, false, true, false, None),
        (Dump, false, true, false, false, None),
        (Message, true, false, false, false, Some(NO_MEMORY)),
        (Message, true, true, false, false, Some(NO_MEMORY)),
        (Message, false, false, false, false, Some(FULL)),
        (Message, false, true, false, false, Some(FULL)),
    ];
    for row in table {
        let (given, memory, silent, receiver, asker, error) = row;
        let (mut f, meter) = limited(&[], 60_000);
        // One of port 77 here, and in the namespace made next another.
        let open = |f: &mut Fixture, port: u8, groups: u8, silent: bool| {
            let fd = f.ret(41, [16, 3 | NONBLOCK, 0, 0, 0, 0]);
            let mut name = [0; 12];
            (name[0], name[4], name[8]) = (16, port, groups);
            f.mem.write(GuestAddr(DATA + 0x100), &name).unwrap();
            assert_eq!(f.ret(49, [fd, DATA + 0x100, 12, 0, 0, 0]), 0);
            let at = GuestAddr(DATA + 0x80);
            f.mem.write(at, &u32::from(silent).to_le_bytes()).unwrap();
            assert_eq!(f.ret(54, [fd, 270, 5, DATA + 0x80, 4, 0]), 0);
            fd
        };
        let there = open(&mut f, 77, 0, silent);
        f.mem
            .write(GuestAddr(DATA), b"/proc/self/ns/net\0")
            .unwrap();
        let ns = f.ret(257, [-100i64 as u64, DATA, 0, 0, 0, 0]);
        assert_eq!(f.ret(272, [0x4000_0000, 0, 0, 0, 0, 0]), 0);
        // The one that asks has the option the other way round where it is
        // not the receiver.
        let another = given == AnswerForAnother;
        let here = open(&mut f, 77, u8::from(given == Notice), silent != another);
        let other = open(&mut f, 78, 0, false);
        let ask = |f: &mut Fixture, fd, kind, flags, payload: &[u8]| {
            let len = netlink_request(f, DATA + 0x1000, kind, flags, 1, payload);
            assert_eq!(send(f, fd, len), len, "{row:?}");
        };
        // RTM_NEWNSID: NETNSA_NSID of 5 for the NETNSA_FD.
        let id = [0, 8 | 1 << 16, 5, 8 | 3 << 16, ns as u32];
        ask(&mut f, other, 88, 1, &id.map(u32::to_le_bytes).concat());
        assert_eq!(ends(&mut f, other), (false, false), "{row:?}");
        let (from, to) = if another { (here, there) } else { (here, here) };
        let file = f.kernel.files.descriptor(to).unwrap().file;
        let socket = crate::netlink::of(&file).unwrap();
        let (_, size) = int_option(&mut f, to, 1, 8);
        let give = |f: &mut Fixture| match given {
            // RTM_GETLINK of the first device.
            Answer => ask(
                f,
                from,
                18,
                1,
                &[0u32, 1, 0, 0].map(u32::to_le_bytes).concat(),
            ),
            // RTM_GETADDR of ::1, there (IFA_ADDRESS, IFA_TARGET_NETNSID).
            AnswerForAnother => {
                let asked = [10, 0, 20 | 1 << 16, 0, 0, 0, 1 << 24, 8 | 10 << 16, 5];
                ask(f, from, 22, 1, &asked.map(u32::to_le_bytes).concat());
            }
            // The loopback device goes up.
            Notice => ask(
                f,
                other,
                16,
                1,
                &[0u32, 1, 1, 1].map(u32::to_le_bytes).concat(),
            ),
            Dump => ask(f, from, 18, 0x301, &[0; 16]),
            Message => {
                let mut name = [0; 12];
                (name[0], name[4]) = (16, 77);
                f.mem.write(GuestAddr(DATA + 0x100), &name).unwrap();
                let sent = f.ret(SENDTO, [other, DATA + 0x1000, 100, 0, DATA + 0x100, 12]);
                assert_eq!(sent, error.unwrap_or(100), "{row:?}");
            }
        };
        let holder = memory.then(|| filled(&mut f, &meter));
        if !memory {
            assert!(socket.charge(size as usize), "{row:?}");
        }
        give(&mut f);
        assert_eq!(ends(&mut f, to), (false, receiver), "{row:?}");
        if another {
            assert_eq!(ends(&mut f, from), (false, asker), "{row:?}");
        }
        // With room again a message comes, whatever was lost before it.
        while let Some(holder) = holder
            && receive_bytes(&mut f, holder, 0x1000, 0) as i64 > 0
        {}
        if !memory {
            socket.uncharge(size as usize);
        }
        let mut name = [0; 12];
        (name[0], name[4]) = (16, 77);
        f.mem.write(GuestAddr(DATA + 0x100), &name).unwrap();
        // From itself, which is in the namespace it is in.
        let sent = f.ret(SENDTO, [to, DATA + 0x1000, 100, 0, DATA + 0x100, 12]);
        assert_eq!(sent, 100, "{row:?}");
        assert_eq!(receive_bytes(&mut f, to, 0x1000, 0), 100, "{row:?}");
        ends(&mut f, to);
        assert_eq!(meter.used(), 0, "{row:?}");
    }
}

#[test]
fn a_dump_goes_on_beside_one_reservation_in_the_least_receive_buffer() {
    const COOKIE: usize = 960;
    let mut f = network_fixture(&[]);
    let fd = f.ret(41, [16, 3 | NONBLOCK, 0, 0, 0, 0]);
    let file = f.kernel.files.descriptor(fd).unwrap().file;
    let socket = crate::netlink::of(&file).unwrap();
    // As three of `mq_notify`'s cookies fill it, two of which then come.
    for _ in 0..3 {
        assert!(socket.charge(COOKIE));
    }
    f.mem
        .write(GuestAddr(DATA + 0x80), &1u32.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [fd, 1, 8, DATA + 0x80, 4, 0]), 0);
    let len = netlink_request(&f, DATA + 0x1000, 18, 0x301, 1, &[0; 16]);
    assert_eq!(send(&mut f, fd, len), len);
    for error in [Errno(105), Errno::EAGAIN] {
        assert_eq!(
            receive_bytes(&mut f, fd, 0x1000, 0),
            error.to_syscall_return()
        );
    }
    for _ in 0..2 {
        socket.attach(vec![0; 32], COOKIE);
    }
    for _ in 0..2 {
        assert_eq!(receive_bytes(&mut f, fd, 0x1000, 0), 32);
    }
    let replies = netlink_replies(&mut f, fd);
    let kinds: Vec<u16> = replies.iter().map(|reply| reply.0).collect();
    assert_eq!((kinds[0], kinds.last()), (16, Some(&3)));
}

#[test]
fn a_netlink_socket_full_of_charges_alone_is_congested() {
    let mut f = network_fixture(&[]);
    let fd = f.ret(41, [16, 3 | NONBLOCK, 0, 0, 0, 0]);
    let file = f.kernel.files.descriptor(fd).unwrap().file;
    let socket = crate::netlink::of(&file).unwrap();
    let ask = |f: &mut Fixture| {
        let len = netlink_request(f, DATA + 0x1000, 1, 5, 1, &[]);
        assert_eq!(send(f, fd, len), len);
    };
    // As `mq_notify`'s cookies fill it.
    assert!(socket.charge(1 << 24));
    ask(&mut f);
    assert_eq!(int_option(&mut f, fd, 1, 4), (0, 105));
    socket.uncharge(1 << 24);
    // Until a receive finds the queue empty, it hears nothing.
    ask(&mut f);
    assert_eq!(
        receive_bytes(&mut f, fd, 0x1000, 0),
        Errno::EAGAIN.to_syscall_return()
    );
    ask(&mut f);
    assert_eq!(netlink_replies(&mut f, fd).len(), 1);
}

#[test]
fn a_segment_the_memory_limit_refuses_leaves_the_ones_before_it_heard_of() {
    let ask = |f: &mut Fixture| {
        let udp = f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
        inet_address(f, DATA + 0x100, [10, 0, 0, 1], 53);
        assert_eq!(f.ret(42, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
        // Answered at once: NXDOMAIN.
        let len = dns_query(f, DATA + 0x1000, "other.org", 1);
        assert_eq!(dns_query(f, DATA + 0x1000 + len, "other.org", 1), len);
        // UDP_SEGMENT.
        f.mem
            .write(GuestAddr(DATA + 0x80), &(len as u32).to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [udp, 17, 103, DATA + 0x80, 4, 0]), 0);
        (udp, len)
    };
    let (mut f, meter) = limited(&["example.com"], PLENTY);
    let (udp, len) = ask(&mut f);
    assert_eq!(send(&mut f, udp, 2 * len), 2 * len);
    let two = meter.used();

    let (mut f, _) = limited(&["example.com"], two - 1);
    let (udp, len) = ask(&mut f);
    let token = f.kernel.files.readiness.token.value();
    assert!(send_ends(&mut f, udp, 2 * len));
    assert_ne!(f.kernel.files.readiness.token.value(), token);
    let first = f.kernel.files.descriptor(udp).unwrap().file;
    assert_eq!(first.readiness().unwrap().0 & 1, 1);
}

/// An error a socket queues counts until it is read, or is dropped where
/// it does not fit, which ends nobody.
#[test]
fn a_queued_error_counts_until_it_is_read() {
    const MSG_ERRQUEUE: u64 = 0x2000;
    let refused = |f: &mut Fixture| {
        // Bound and closed: nobody has the port.
        let (udp, to) = connected(f, Kind::Udp);
        assert_eq!(f.ret(CLOSE, [to, 0, 0, 0, 0, 0]), 0);
        // IP_RECVERR.
        f.mem
            .write(GuestAddr(DATA + 0x80), &1u32.to_le_bytes())
            .unwrap();
        assert_eq!(f.ret(54, [udp, 0, 11, DATA + 0x80, 4, 0]), 0);
        assert_eq!(send(f, udp, 100), 100);
        udp
    };
    let (mut f, meter) = limited(&[], PLENTY);
    let udp = refused(&mut f);
    let one = meter.used();
    assert!(one >= 100, "{one}");
    assert_eq!(receive_bytes(&mut f, udp, 1000, MSG_ERRQUEUE), 100);
    assert_eq!(meter.used(), 0);

    let (mut f, meter) = limited(&[], one - 1);
    let udp = refused(&mut f);
    assert_eq!(meter.used(), 0);
    let none = receive_bytes(&mut f, udp, 1000, MSG_ERRQUEUE);
    assert_eq!(none, Errno::EAGAIN.to_syscall_return());
}

/// A socket of B's bound to port 9.
fn heard(t: &mut Waiting) -> u64 {
    enter(&mut t.f, t.ns_b);
    let to = t.f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
    let size = t.name_of(&[0; 4]);
    assert_eq!(t.f.ret(49, [to, DATA + 0x200, size, 0, 0, 0]), 0);
    enter(&mut t.f, t.ns_a);
    to
}
/// The neighbour ending in 9 is B, of which `to` is a socket; `other` is one
/// of A's that sent nothing.
fn resolves(t: &mut Waiting, other: u64, to: u64) {
    let mac = {
        let network = t.network(to);
        let devices = network.devices();
        let veth = devices.by_index(1001).and_then(|d| d.veth.as_ref());
        veth.unwrap().mac
    };
    t.resolves_to(other, 9, mac, true);
}
/// A datagram that waited goes without its stamps where they take more than
/// they did as it began to wait, and that does not fit: nobody sends it now.
#[test]
fn a_datagram_that_waited_goes_without_stamps_that_do_not_fit() {
    let mut t = Waiting::new(false);
    let meter = Arc::new(MemoryMeter::new(PLENTY));
    t.f.kernel.count_sockets(Arc::clone(&meter));
    let to = heard(&mut t);
    let from = t.f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
    let other = t.f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
    // Scheduled and sent, reported, without the packet, and then with it.
    set(&mut t.f, from, SO_TIMESTAMPING, 0x912);
    let size = t.name(9);
    let sent = [from, DATA + 0x1000, 1000, 0, DATA + 0x200, size];
    assert_eq!(t.f.ret(SENDTO, sent), 1000);
    set(&mut t.f, from, SO_TIMESTAMPING, 0x112);
    t.has(&[10, 0, 0, 9]);
    let rest = PLENTY - meter.used() - crate::skb::truesize(36) as u64;
    assert!(meter.take(rest));
    resolves(&mut t, other, to);
    assert_eq!(receive_bytes(&mut t.f, to, 1000, 0), 1000);
    let none = receive_bytes(&mut t.f, from, 4000, MSG_ERRQUEUE);
    assert_eq!(none, Errno::EAGAIN.to_syscall_return());
    assert_eq!(meter.used(), rest);
}

/// A datagram counts while it waits for its neighbour, and then where it
/// comes to, not at both at once; also when its socket has closed. The stamps
/// it asks for find room beside it as it goes, though not a byte more is free.
#[test]
fn a_datagram_counts_as_it_waits_for_its_neighbour() {
    for (closed, stamped) in [(false, false), (true, false), (false, true), (true, true)] {
        for len in [1, 1000, 3000] {
            // Once with room to spare, once with just enough.
            let mut max = PLENTY;
            for _ in 0..2 {
                let mut t = Waiting::new(false);
                let meter = Arc::new(MemoryMeter::new(max));
                t.f.kernel.count_sockets(Arc::clone(&meter));
                let to = heard(&mut t);
                let from = t.f.ret(41, [2, 2, 0, 0, 0, 0]);
                if stamped {
                    // Scheduled and sent, reported.
                    set(&mut t.f, from, SO_TIMESTAMPING, 0x112);
                }
                let other = t.f.ret(41, [2, 2, 0, 0, 0, 0]);
                let size = t.name(9);
                let sent = [from, DATA + 0x1000, len, 0, DATA + 0x200, size];
                assert_eq!(t.f.ret(SENDTO, sent), len);
                let waiting = meter.used();
                assert!(waiting >= len, "{closed} {stamped} {len}: {waiting}");
                if closed {
                    assert_eq!(t.f.ret(CLOSE, [from, 0, 0, 0, 0, 0]), 0);
                    assert_eq!(meter.used(), waiting);
                }
                t.has(&[10, 0, 0, 9]);
                assert_eq!(meter.used(), waiting);
                let none = receive_bytes(&mut t.f, to, len, 0);
                assert_eq!(none, Errno::EAGAIN.to_syscall_return());
                resolves(&mut t, other, to);
                assert!(
                    meter.used() >= len,
                    "{closed} {stamped} {len}: {}",
                    meter.used()
                );
                assert_eq!(
                    receive_bytes(&mut t.f, to, len, 0),
                    len,
                    "{closed} {stamped} {len}"
                );
                for _ in 0..if stamped && !closed { 2 } else { 0 } {
                    let stamp = receive_bytes(&mut t.f, from, 4000, MSG_ERRQUEUE);
                    assert!(stamp > len.min(1500), "{len}: {}", stamp as i64);
                    assert!(stamp < 4000, "{len}: {}", stamp as i64);
                }
                assert_eq!(meter.used(), 0);
                // And for the answer to each netlink request on the way, an
                // acknowledgement of 36 bytes.
                max = waiting + crate::skb::truesize(36) as u64;
            }
        }
    }
}

/// Sends `len` bytes from A, from a new socket, to port 9 of the address
/// ending in 9, which nobody has yet; and what they count.
fn waits(t: &mut Waiting, len: u64) -> (u64, Arc<MemoryMeter>) {
    let meter = Arc::new(MemoryMeter::new(PLENTY));
    t.f.kernel.count_sockets(Arc::clone(&meter));
    let from = t.f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
    let size = t.name(9);
    let sent = [from, DATA + 0x1000, len, 0, DATA + 0x200, size];
    assert_eq!(t.f.ret(SENDTO, sent), len);
    assert!(meter.used() >= len, "{}", meter.used());
    (from, meter)
}
/// Sets `fd`'s option of `level` and `name` to `value`.
fn set(f: &mut Fixture, fd: u64, (level, name): (u64, u64), value: u32) {
    f.mem
        .write(GuestAddr(DATA + 0x80), &value.to_le_bytes())
        .unwrap();
    assert_eq!(f.ret(54, [fd, level, name, DATA + 0x80, 4, 0]), 0);
}
const MSG_ERRQUEUE: u64 = 0x2000;
const IP_RECVERR: (u64, u64) = (0, 11);
const SO_TIMESTAMPING: (u64, u64) = (1, 37);

/// A datagram whose neighbour gives up counts no more then, though its
/// socket has closed and nobody asks.
#[test]
fn a_closed_socket_s_datagram_counts_until_its_neighbour_gives_up() {
    let mut t = Waiting::new(false);
    let (from, meter) = waits(&mut t, 1000);
    assert_eq!(t.f.ret(CLOSE, [from, 0, 0, 0, 0, 0]), 0);
    assert!(meter.used() >= 1000);
    t.at(60_000);
    assert_eq!(meter.used(), 0);
}

/// The error that tells of a datagram whose neighbour gave up takes the
/// room the datagram leaves.
#[test]
fn a_datagram_that_waited_leaves_its_room_to_its_error() {
    let mut t = Waiting::new(false);
    let (from, meter) = waits(&mut t, 1000);
    set(&mut t.f, from, IP_RECVERR, 1);
    // No more fits than waits.
    let waiting = meter.used();
    assert!(meter.take(PLENTY - waiting));
    t.at(60_000);
    let told = receive_bytes(&mut t.f, from, 1000, MSG_ERRQUEUE);
    assert!(told > 0 && told <= 1000, "{}", told as i64);
    assert_eq!(meter.used(), PLENTY - waiting);
}

/// The fragments dropped where too many wait for a neighbour count no more,
/// and are held no more.
#[test]
fn fragments_dropped_as_they_wait_count_no_more() {
    let mut t = Waiting::new(false);
    let (from, meter) = waits(&mut t, 3000);
    let (mut before, mut cut) = (0, 0);
    for _ in 0..100 {
        assert!(meter.used() <= 212_992, "{}", meter.used());
        before = before.max(meter.used());
        let size = t.name(9);
        let sent = [from, DATA + 0x1000, 3000, 0, DATA + 0x200, size];
        assert_eq!(t.f.ret(SENDTO, sent), 3000);
        for bytes in t.network(from).bytes_past_lost() {
            assert_eq!(bytes, 0);
            cut += 1;
        }
    }
    assert!(before > 200_000, "{before}");
    assert!(cut > 0);
}

/// Nor do the stamps of a datagram whose first fragment was dropped, as none
/// is made any more.
#[test]
fn a_datagram_that_lost_its_first_fragment_counts_no_stamps() {
    let waiting = |stamped: bool| {
        let mut t = Waiting::new(false);
        let (from, meter) = waits(&mut t, 3000);
        let one = meter.used();
        if stamped {
            set(&mut t.f, from, SO_TIMESTAMPING, 0x112);
        }
        let mut counts = Vec::new();
        for _ in 0..100 {
            let before = meter.used();
            let size = t.name(9);
            let sent = [from, DATA + 0x1000, 3000, 0, DATA + 0x200, size];
            assert_eq!(t.f.ret(SENDTO, sent), 3000);
            counts.push(meter.used().wrapping_sub(before));
        }
        assert_eq!(t.network(from).bytes_past_lost(), [0]);
        (one, counts[0], meter.used())
    };
    let (one, _, plain) = waiting(false);
    let (_, first, stamped) = waiting(true);
    let stamps = first - one;
    assert!(stamps > 2 * 1500, "{stamps}");
    assert_eq!(stamped - plain, plain / one * stamps);
}

/// The transmit stamps of a datagram count as its bytes do, until they are
/// read: a send that does not fit with them ends its process, with nothing
/// sent and no stamp left.
#[test]
fn a_datagram_s_transmit_stamps_count_with_it() {
    let (mut f, meter) = limited(&[], PLENTY);
    let (from, _to) = connected(&mut f, Kind::Udp);
    assert_eq!(send(&mut f, from, 1000), 1000);
    let one = meter.used();
    // Room for the datagram, for a stamp too, and for all but a byte.
    for max in [one, 2 * one, 3 * one - 1] {
        let (mut f, meter) = limited(&[], max);
        let (from, to) = connected(&mut f, Kind::Udp);
        // Scheduled and sent, reported.
        set(&mut f, from, SO_TIMESTAMPING, 0x112);
        assert!(send_ends(&mut f, from, 1000), "{max}");
        let left = if max < 2 * one { 0 } else { 2 * one };
        assert_eq!(meter.used(), left, "{max}");
        // Without the stamps' place, and with no more sent.
        let used = |fd| {
            let file = f.kernel.files.descriptor(fd).unwrap().file;
            crate::inet::of(&file).unwrap().buffered() as u64
        };
        assert_eq!((used(from), used(to)), (left, 0), "{max}");
    }
    let (mut f, meter) = limited(&[], 3 * one);
    let (from, to) = connected(&mut f, Kind::Udp);
    set(&mut f, from, SO_TIMESTAMPING, 0x112);
    for _ in 0..3 {
        assert!(!send_ends(&mut f, from, 1000));
        assert_eq!(meter.used(), 3 * one);
        assert_eq!(receive_bytes(&mut f, to, 1000, 0), 1000);
        for left in [1, 0] {
            let stamp = receive_bytes(&mut f, from, 2000, MSG_ERRQUEUE);
            assert!(stamp as i64 > 1000);
            assert_eq!(meter.used(), left * one);
        }
    }
}

/// Stamps the receive buffer has no place for count nothing, and end nobody.
#[test]
fn stamps_a_full_buffer_drops_need_no_memory() {
    const SO_RCVBUF: (u64, u64) = (1, 8);
    let (mut f, meter) = limited(&[], PLENTY);
    let (from, _to) = connected(&mut f, Kind::Udp);
    assert_eq!(send(&mut f, from, 1000), 1000);
    let one = meter.used();
    let (mut f, meter) = limited(&[], 2 * one);
    let (from, to) = connected(&mut f, Kind::Udp);
    // Scheduled and sent, reported: a place for the first.
    set(&mut f, from, SO_TIMESTAMPING, 0x112);
    set(&mut f, from, SO_RCVBUF, 2000);
    for _ in 0..3 {
        assert_eq!(send(&mut f, from, 1000), 1000);
        assert_eq!(meter.used(), 2 * one);
        assert_eq!(receive_bytes(&mut f, to, 1000, 0), 1000);
    }
    let stamp = receive_bytes(&mut f, from, 2000, MSG_ERRQUEUE);
    assert!(stamp as i64 > 1000);
    assert_eq!(meter.used(), 0);
}

/// A socket's stamp takes its place in the receive buffer before a datagram
/// to the socket itself does.
#[test]
fn a_transmit_stamp_takes_its_place_before_its_datagram() {
    const SO_RCVBUF: (u64, u64) = (1, 8);
    let (mut f, meter) = limited(&[], PLENTY);
    let (from, _to) = connected(&mut f, Kind::Udp);
    let name = name_of(&mut f, 51, from);
    let port = u16::from_be_bytes([name[2], name[3]]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(42, [from, DATA + 0x100, 16, 0, 0, 0]), 0);
    // Sent, reported, without the packet.
    set(&mut f, from, SO_TIMESTAMPING, 0x812);
    set(&mut f, from, SO_RCVBUF, 1);
    assert_eq!(send(&mut f, from, 3000), 3000);
    let again = Errno::EAGAIN.to_syscall_return();
    assert_eq!(receive_bytes(&mut f, from, 3000, 0), again);
    assert_eq!(receive_bytes(&mut f, from, 0, MSG_ERRQUEUE), 0);
    assert_eq!(meter.used(), 0);
    // Without a stamp the datagram comes.
    set(&mut f, from, SO_TIMESTAMPING, 0);
    assert_eq!(send(&mut f, from, 3000), 3000);
    assert_eq!(receive_bytes(&mut f, from, 3000, 0), 3000);
}

/// A TCP segment's stamp that does not fit is lost, as one the receive
/// buffer has no room for is: that ends nobody, and signals nobody
/// (`O_ASYNC`).
#[test]
fn a_tcp_stamp_the_memory_limit_has_no_room_for_is_lost() {
    for (max, kept) in [(PLENTY, true), (500, false)] {
        let (mut f, meter) = limited(&[], max);
        let (from, to) = connected(&mut f, Kind::Tcp);
        set(&mut f, from, SO_TIMESTAMPING, 0x12);
        // SIGIO, blocked, is seen pending.
        const SIGIO: u64 = 1 << 28;
        f.mem.write_u64(GuestAddr(DATA + 0x88), SIGIO).unwrap();
        assert_eq!(f.ret(14, [0, DATA + 0x88, 0, 8, 0, 0]), 0);
        let me = f.ret(39, [0; 6]);
        assert_eq!(f.ret(72, [from, 8, me, 0, 0, 0]), 0);
        assert_eq!(f.ret(72, [from, 4, 0x2000 | NONBLOCK, 0, 0, 0]), 0);
        assert!(!send_ends(&mut f, from, 1000));
        assert_eq!(f.ret(127, [DATA + 0x90, 8, 0, 0, 0, 0]), 0);
        let pending = f.mem.read_u64(GuestAddr(DATA + 0x90)).unwrap();
        assert_eq!(pending & SIGIO != 0, kept);
        assert_eq!(meter.used() > 1000, kept);
        let stamp = receive_bytes(&mut f, from, 2000, MSG_ERRQUEUE) as i64;
        assert_eq!(stamp > 1000, kept, "{stamp}");
        assert_eq!(meter.used(), 0);
        assert_eq!(receive_bytes(&mut f, to, 1000, 0), 1000);
    }
}

/// A TCP socket's stamps alone, without the packet
/// (`SOF_TIMESTAMPING_OPT_TSONLY`), count no packet, though the option was
/// set after a stamp was made with one.
#[test]
fn a_tcp_stamp_alone_counts_no_packet() {
    let (mut f, meter) = limited(&[], PLENTY);
    let (from, _to) = connected(&mut f, Kind::Tcp);
    set(&mut f, from, SO_TIMESTAMPING, 0x12);
    let before = meter.used();
    assert_eq!(send(&mut f, from, 1000), 1000);
    let whole = meter.used() - before;
    assert!(whole > 1000, "{whole}");
    assert!(receive_bytes(&mut f, from, 2000, MSG_ERRQUEUE) as i64 > 1000);
    set(&mut f, from, SO_TIMESTAMPING, 0x812);
    let before = meter.used();
    assert_eq!(send(&mut f, from, 1000), 1000);
    let alone = meter.used() - before;
    assert!(alone < 1000, "{alone}");
    assert_eq!(receive_bytes(&mut f, from, 2000, MSG_ERRQUEUE), 0);
    // One made with its packet, which it loses as the socket takes it in.
    set(&mut f, from, SO_TIMESTAMPING, 0x12);
    assert_eq!(send(&mut f, from, 1000), 1000);
    assert_eq!(meter.used() - before, whole);
    set(&mut f, from, SO_TIMESTAMPING, 0x812);
    let file = f.kernel.files.descriptor(from).unwrap().file;
    assert_ne!(file.readiness().unwrap().0 & 8, 0);
    assert_eq!(meter.used() - before, alone);
    assert_eq!(receive_bytes(&mut f, from, 2000, MSG_ERRQUEUE), 0);
    assert_eq!(meter.used(), before);
}

/// The stamps of a TCP socket count no more once it has closed, and none is
/// made then, while its bytes still go.
#[test]
fn a_closed_tcp_socket_s_stamps_count_no_more() {
    let (mut f, meter) = limited(&[], PLENTY);
    let (from, to) = connected(&mut f, Kind::Tcp);
    // Sent and acknowledged.
    set(&mut f, from, SO_TIMESTAMPING, 0x212);
    assert_eq!(send(&mut f, from, 1000), 1000);
    assert!(meter.used() > 0);
    assert_eq!(f.ret(CLOSE, [from, 0, 0, 0, 0, 0]), 0);
    assert_eq!(meter.used(), 0);
    assert_eq!(receive_bytes(&mut f, to, 1000, 0), 1000);
    assert_eq!(meter.used(), 0);
}

/// The answers of the DNS stub leave no storage behind once they are read.
#[test]
fn answers_read_leave_no_storage() {
    let (mut f, meter) = limited(&["example.com"], PLENTY);
    let udp = f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [10, 0, 0, 1], 53);
    assert_eq!(f.ret(42, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
    let len = dns_query(&f, DATA + 0x1000, "other.org", 1);
    let room = |f: &Fixture| {
        let file = f.kernel.files.descriptor(udp).unwrap().file;
        crate::inet::of(&file).unwrap().query_room()
    };
    for _ in 0..500 {
        assert_eq!(send(&mut f, udp, len), len);
    }
    assert!(room(&f) >= 500);
    for _ in 0..500 {
        assert!(receive_bytes(&mut f, udp, 512, 0) as i64 > 0);
    }
    assert_eq!(meter.used(), 0);
    assert!(room(&f) < 100, "{}", room(&f));
}

/// The DNS stub counts the segments of one send as any other receiver.
#[test]
fn the_segments_of_a_query_count_as_a_receiver_s() {
    let counts = |stub: bool| {
        let (mut f, meter) = limited(&["example.com"], PLENTY);
        let (udp, _to) = connected(&mut f, Kind::Udp);
        if stub {
            inet_address(&f, DATA + 0x100, [10, 0, 0, 1], 53);
            assert_eq!(f.ret(42, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
        }
        let len = dns_query(&f, DATA + 0x1000, "other.org", 1);
        assert_eq!(dns_query(&f, DATA + 0x1000 + len, "other.org", 1), len);
        // UDP_SEGMENT.
        set(&mut f, udp, (17, 103), len as u32);
        assert_eq!(send(&mut f, udp, 2 * len), 2 * len);
        meter.used()
    };
    assert!(counts(true) > 0);
    assert_eq!(counts(true), counts(false));
}

#[test]
fn a_query_to_the_dns_stub_counts_until_it_is_answered() {
    let ask = |f: &mut Fixture| {
        let udp = f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
        inet_address(f, DATA + 0x100, [10, 0, 0, 1], 53);
        assert_eq!(f.ret(42, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
        (udp, dns_query(f, DATA + 0x1000, "example.com", 1))
    };
    let (mut f, meter) = limited(&["example.com:443"], PLENTY);
    let (udp, len) = ask(&mut f);
    assert_eq!(send(&mut f, udp, len), len);
    let one = meter.used();
    assert!(one > len, "{one}");
    for sent in 2..4 {
        assert_eq!(send(&mut f, udp, len), len);
        assert_eq!(meter.used(), sent * one);
    }
    for (_, lookup) in f.host.lookups.lock().unwrap().iter() {
        lookup.finish(Ok(vec!["192.0.2.5".parse().unwrap()]));
    }
    for _ in 0..3 {
        assert!(receive_bytes(&mut f, udp, 512, 0) as i64 > 0);
    }
    assert_eq!(meter.used(), 0);

    let (mut f, _) = limited(&["example.com:443"], one - 1);
    let (udp, len) = ask(&mut f);
    assert!(send_ends(&mut f, udp, len));
}

#[test]
fn what_nobody_sent_ends_nobody() {
    assert_eq!(
        socket_memory::for_nobody(socket_memory::over),
        Errno::ENOMEM
    );
    assert!(!socket_memory::take_over());
    assert_eq!(socket_memory::over(), Errno::ENOMEM);
    assert!(socket_memory::take_over());
    assert!(!socket_memory::take_over());
}

#[test]
fn a_send_of_the_session_before_ends_nobody_on_the_same_host_thread() {
    let (mut f, _meter) = limited(&[], PLENTY);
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
        let (mut f, _meter) = limited(&[], PLENTY);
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
    let (mut f, _meter) = limited(&[], 100);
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
