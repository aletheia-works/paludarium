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
const KINDS: [Kind; 5] = [
    Kind::Unix(1),
    Kind::Unix(2),
    Kind::Unix(5),
    Kind::Udp,
    Kind::Tcp,
];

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

/// What a buffer of the most `SO_SNDBUF` and `SO_RCVBUF` take holds past the
/// default one counts, until the sockets close; and with less memory than it
/// takes, the send that does not fit ends its process.
#[test]
fn the_largest_buffers_count_whole() {
    const WRITEV: u64 = 20;
    const MIB: u64 = 1 << 20;
    for kind in KINDS {
        for max in [PLENTY, MIB] {
            let (mut f, meter) = limited(&[], max);
            let (from, to) = connected(&mut f, kind);
            set(&mut f, from, (1, 7), 4 << 20);
            set(&mut f, to, (1, 8), 4 << 20);
            // The same page many times over: as a queue of AF_UNIX takes few
            // datagrams, each of them is long.
            let pages = if matches!(kind, Kind::Unix(2 | 5)) {
                200
            } else {
                15
            };
            for page in 0..pages {
                for (word, value) in [DATA + 0x1000, 0x1000].into_iter().enumerate() {
                    let at = DATA + 0x2000 + 16 * page + 8 * word as u64;
                    f.mem.write_u64(GuestAddr(at), value).unwrap();
                }
            }
            let mut ended = false;
            // More than fits, as UDP tells of no loss.
            for _ in 0..300 {
                match f.next(WRITEV, [from, DATA + 0x2000, pages, 0, 0, 0]) {
                    Next::Resume => {}
                    next => {
                        assert_eq!(next, Next::Exit(ExitStatus::Signaled(9)));
                        ended = true;
                        break;
                    }
                }
            }
            let used = meter.used();
            assert_eq!(ended, max == MIB, "{kind:?}: {used}");
            if ended {
                assert!(used <= MIB, "{kind:?}: {used}");
                continue;
            }
            assert!(used > 2 * MIB, "{kind:?}: {used}");
            for fd in [from, to] {
                assert_eq!(f.ret(CLOSE, [fd, 0, 0, 0, 0, 0]), 0);
            }
            assert_eq!(meter.used(), 0, "{kind:?}");
        }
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
fn queries_in_segments_go_all_or_none() {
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

    let (mut f, meter) = limited(&["example.com"], two - 1);
    let (udp, len) = ask(&mut f);
    assert!(send_ends(&mut f, udp, 2 * len));
    let asker = f.kernel.files.descriptor(udp).unwrap().file;
    assert_eq!(asker.readiness().unwrap().0 & 1, 0);
    assert_eq!(meter.used(), 0);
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
/// of A's.
fn resolves(t: &mut Waiting, other: u64, to: u64) {
    let mac = {
        let network = t.network(to);
        let devices = network.devices();
        let veth = devices.by_index(1001).and_then(|d| d.veth.as_ref());
        veth.unwrap().mac
    };
    t.resolves_to(other, 9, mac, true);
}
/// A datagram counts while it waits for its neighbour, and then where it
/// comes to, not at both at once; also when its socket has closed.
#[test]
fn a_datagram_counts_as_it_waits_for_its_neighbour() {
    for closed in [false, true] {
        for len in [1, 1000, 3000] {
            // Once with room to spare, once with just enough.
            let mut max = PLENTY;
            for _ in 0..2 {
                let mut t = Waiting::new(false);
                let meter = Arc::new(MemoryMeter::new(max));
                t.f.kernel.count_sockets(Arc::clone(&meter));
                let to = heard(&mut t);
                let from = t.f.ret(41, [2, 2, 0, 0, 0, 0]);
                let other = t.f.ret(41, [2, 2, 0, 0, 0, 0]);
                let size = t.name(9);
                let sent = [from, DATA + 0x1000, len, 0, DATA + 0x200, size];
                assert_eq!(t.f.ret(SENDTO, sent), len);
                let waiting = meter.used();
                assert!(waiting >= len, "{closed} {len}: {waiting}");
                if closed {
                    assert_eq!(t.f.ret(CLOSE, [from, 0, 0, 0, 0, 0]), 0);
                    assert_eq!(meter.used(), waiting);
                }
                t.has(&[10, 0, 0, 9]);
                assert_eq!(meter.used(), waiting);
                let none = receive_bytes(&mut t.f, to, len, 0);
                assert_eq!(none, Errno::EAGAIN.to_syscall_return());
                resolves(&mut t, other, to);
                assert!(meter.used() >= len, "{closed} {len}: {}", meter.used());
                assert_eq!(receive_bytes(&mut t.f, to, len, 0), len, "{closed} {len}");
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
const UDP_SEGMENT: (u64, u64) = (17, 103);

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

/// The internet socket `fd` is.
fn internet<R>(f: &Fixture, fd: u64, of: impl FnOnce(&crate::inet::InetSocket) -> R) -> R {
    let file = f.kernel.files.descriptor(fd).unwrap().file;
    of(crate::inet::of(&file).unwrap())
}
const SO_RCVBUF: (u64, u64) = (1, 8);
/// How a stamped datagram goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    Loopback,
    /// To a port nobody has.
    Nobody,
    Veth,
    /// To a port nobody has across the pair.
    VethNobody,
    /// Once its neighbour resolves.
    Waiting,
}
/// What happens as it waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Meanwhile {
    Nothing,
    /// The stamps are to hold no packet (`SOF_TIMESTAMPING_OPT_TSONLY`).
    Alone,
    /// Nor were they as it was sent, but now they are.
    Whole,
    Closes,
}
/// What came of a send of 1000 bytes: whether its process ended, how many
/// bytes the receiver's buffer and the sender's hold and the memory limit
/// counts, and how many errors the sender was told of.
#[derive(Debug, PartialEq, Eq)]
struct Came {
    ended: bool,
    there: usize,
    here: usize,
    counted: u64,
    told: u64,
}
/// Sends a datagram that asks for two stamps by `path`, with room for `room`
/// bytes in the memory limit as it comes to its receiver, and `SO_RCVBUF`
/// set to `buffer`.
fn stamped(path: Path, room: u64, buffer: u32, meanwhile: Meanwhile) -> Came {
    let mut t = Waiting::new(false);
    let meter = Arc::new(MemoryMeter::new(PLENTY));
    t.f.kernel.count_sockets(Arc::clone(&meter));
    let (from, to) = if matches!(path, Path::Loopback | Path::Nobody) {
        connected(&mut t.f, Kind::Udp)
    } else {
        let to = heard(&mut t);
        (t.f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]), to)
    };
    let other = t.f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
    let mut sent = [from, DATA + 0x1000, 1000, 0, 0, 0];
    let across = matches!(path, Path::Veth | Path::VethNobody);
    if across || path == Path::Waiting {
        if across {
            t.has(&[10, 0, 0, 9]);
        }
        let size = t.name(9);
        sent[4..].copy_from_slice(&[DATA + 0x200, size]);
    }
    if across {
        // The neighbour resolves with the first.
        assert_eq!(t.f.ret(SENDTO, sent), 1000);
        assert_eq!(receive_bytes(&mut t.f, to, 1000, 0), 1000);
    }
    let nobody = matches!(path, Path::Nobody | Path::VethNobody);
    if nobody {
        assert_eq!(t.f.ret(CLOSE, [to, 0, 0, 0, 0, 0]), 0);
    }
    // Scheduled and sent, reported.
    let alone = |alone: bool| if alone { 0x912 } else { 0x112 };
    let first = alone(meanwhile == Meanwhile::Whole);
    set(&mut t.f, from, SO_TIMESTAMPING, first);
    set(&mut t.f, from, SO_RCVBUF, buffer);
    assert_eq!(meter.used(), 0);
    let mut ended = false;
    let socket = {
        let file = t.f.kernel.files.descriptor(from).unwrap().file;
        move |of: fn(&crate::inet::InetSocket) -> u64| of(crate::inet::of(&file).unwrap())
    };
    if path == Path::Waiting {
        assert_eq!(t.f.ret(SENDTO, sent), 1000);
        assert_eq!(meter.used(), truesize(1000));
        t.has(&[10, 0, 0, 9]);
        let now = alone(meanwhile == Meanwhile::Alone);
        set(&mut t.f, from, SO_TIMESTAMPING, now);
        let told = socket(|s| s.error_reports());
        let here = socket(|s| s.buffered() as u64);
        assert_eq!((told, here), (0, 0));
        if meanwhile == Meanwhile::Closes {
            drop(socket);
            assert_eq!(t.f.ret(CLOSE, [from, 0, 0, 0, 0, 0]), 0);
            assert_eq!(meter.used(), truesize(1000));
            assert!(meter.take(PLENTY - room));
            resolves(&mut t, other, to);
            return Came {
                ended,
                there: internet(&t.f, to, |s| s.buffered()),
                here: 0,
                counted: meter.used() - (PLENTY - room),
                told: 0,
            };
        }
        assert!(meter.take(PLENTY - room));
        resolves(&mut t, other, to);
    } else {
        assert!(meter.take(PLENTY - room));
        ended = t.f.next(SENDTO, sent) != Next::Resume;
    }
    Came {
        ended,
        there: if nobody {
            0
        } else {
            internet(&t.f, to, |s| s.buffered())
        },
        here: socket(|s| s.buffered() as u64) as usize,
        counted: meter.used() - (PLENTY - room),
        told: socket(|s| s.error_reports()),
    }
}
/// What a buffer of `len` bytes takes, of a datagram or a stamp of one.
fn truesize(len: usize) -> u64 {
    crate::skb::truesize(len) as u64
}

/// Whatever way a stamped datagram goes, however much room the memory limit
/// and the receive buffer have, and whatever happens as it waits: it counts
/// first, and where it does not fit its process ends, with nothing come and
/// no stamp told of; then as many stamps count as there is room for in both,
/// and ones there is none for take nothing and end nobody.
#[test]
fn stamps_take_what_their_datagram_leaves() {
    use Meanwhile::*;
    let waits = [Nothing, Alone, Whole, Closes].map(|m| (Path::Waiting, m));
    let direct =
        [Path::Loopback, Path::Nobody, Path::Veth, Path::VethNobody].map(|path| (path, Nothing));
    for (path, meanwhile) in direct.into_iter().chain(waits) {
        let nobody = matches!(path, Path::Nobody | Path::VethNobody);
        let data = if nobody { 0 } else { truesize(1000) };
        let stamp = truesize(if meanwhile == Alone { 0 } else { 1000 });
        for (stamps, spare) in [(0, 0), (1, -1), (1, 0), (2, -1), (2, 0), (3, 0)] {
            for buffer in [1, 2000, 3000, 100_000] {
                let room = data
                    .checked_add_signed(stamps * stamp as i64 + spare)
                    .unwrap();
                let limit = (2 * u64::from(buffer)).max(2304);
                let places = (1..=2).take_while(|n| n * stamp < limit).count() as u64;
                let made = if meanwhile == Closes {
                    0
                } else {
                    places.min((room - data) / stamp)
                };
                assert_eq!(
                    stamped(path, room, buffer, meanwhile),
                    Came {
                        ended: false,
                        there: data as usize,
                        here: (made * stamp) as usize,
                        counted: data + made * stamp,
                        // And of the port nobody has, where it is connected.
                        told: made + u64::from(path == Path::Nobody),
                    },
                    "{path:?} {meanwhile:?} {stamps} {spare} {buffer}"
                );
            }
        }
    }
    // Not even the datagram fits.
    for path in [Path::Loopback, Path::Veth] {
        for room in [0, truesize(1000) - 1] {
            let nothing = Came {
                ended: true,
                there: 0,
                here: 0,
                counted: 0,
                told: 0,
            };
            assert_eq!(stamped(path, room, 100_000, Nothing), nothing, "{path:?}");
        }
    }
}

/// The stamps that count are read, and count no more then.
#[test]
fn a_stamp_counts_until_it_is_read() {
    let (mut f, meter) = limited(&[], 3 * truesize(1000));
    let (from, to) = connected(&mut f, Kind::Udp);
    set(&mut f, from, SO_TIMESTAMPING, 0x112);
    for _ in 0..3 {
        assert!(!send_ends(&mut f, from, 1000));
        assert_eq!(meter.used(), 3 * truesize(1000));
        assert_eq!(receive_bytes(&mut f, to, 1000, 0), 1000);
        for left in [1, 0] {
            let stamp = receive_bytes(&mut f, from, 2000, MSG_ERRQUEUE);
            assert!(stamp as i64 > 1000);
            assert_eq!(meter.used(), left * truesize(1000));
        }
    }
}

/// A socket's stamp takes its place in the receive buffer before a datagram
/// to the socket itself does, which finds the buffer full, whether or not the
/// memory limit has room for the stamp then; and ends nobody.
#[test]
fn a_transmit_stamp_takes_its_place_before_its_datagram() {
    let own = |f: &mut Fixture| {
        let (from, _to) = connected(f, Kind::Udp);
        let name = name_of(f, 51, from);
        let port = u16::from_be_bytes([name[2], name[3]]);
        inet_address(f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(f.ret(42, [from, DATA + 0x100, 16, 0, 0, 0]), 0);
        set(f, from, SO_RCVBUF, 1);
        from
    };
    let again = Errno::EAGAIN.to_syscall_return();
    for (room, stamp) in [(PLENTY, 0), (truesize(0), 0), (truesize(0) - 1, again)] {
        let (mut f, meter) = limited(&[], PLENTY);
        let from = own(&mut f);
        // Sent, reported, without the packet.
        set(&mut f, from, SO_TIMESTAMPING, 0x812);
        let rest = PLENTY - room;
        assert!(meter.take(rest));
        assert_eq!(send(&mut f, from, 3000), 3000);
        assert_eq!(receive_bytes(&mut f, from, 0, MSG_ERRQUEUE), stamp);
        assert_eq!(receive_bytes(&mut f, from, 3000, 0), again);
        assert_eq!(meter.used(), rest);
    }
}

/// All the segments of a send count before any comes, and before its stamp.
#[test]
fn a_send_whose_last_segment_does_not_fit_comes_nowhere() {
    let segments = |max: u64| {
        let (mut f, meter) = limited(&[], max);
        let (from, to) = connected(&mut f, Kind::Udp);
        set(&mut f, from, UDP_SEGMENT, 500);
        set(&mut f, from, SO_TIMESTAMPING, 0x12);
        let ended = send_ends(&mut f, from, 1500);
        let there = internet(&f, to, |s| s.buffered());
        let told = internet(&f, from, |s| s.error_reports());
        (ended, there as u64, told, meter.used())
    };
    let (ended, there, told, used) = segments(PLENTY);
    assert_eq!((ended, told), (false, 1));
    assert!(there > 1500 && used > there);
    assert_eq!(segments(used), (false, there, 1, used));
    assert_eq!(segments(used - 1), (false, there, 0, there));
    assert_eq!(segments(there), (false, there, 0, there));
    assert_eq!(segments(there - 1), (true, 0, 0, 0));
}

/// A send in segments that does not fit ends its own process only: one that
/// sends at the same time, and fits, never finds the room gone.
#[test]
fn a_send_that_does_not_fit_leaves_another_s_room_alone() {
    // Many segments, and another's datagram that half of them leave no room.
    let (mut f, meter) = limited(&[], 60_000);
    assert!(30 * truesize(500) + truesize(20_000) > meter.max());
    let (from, _to) = connected(&mut f, Kind::Udp);
    let (other, other_to) = connected(&mut f, Kind::Udp);
    set(&mut f, from, UDP_SEGMENT, 500);
    let [from, other, other_to] = [from, other, other_to].map(|fd| shared(&f, fd));
    while_another(
        || {
            assert_eq!(from.write(&[1; 30_000]), Err(Errno::ENOMEM));
            assert!(socket_memory::take_over());
        },
        || {
            assert_eq!(other.write(&[2; 20_000]), Ok(20_000));
            assert!(!socket_memory::take_over());
            assert_eq!(other_to.read(&mut [0; 20_000]), Ok(20_000));
        },
    );
    assert_eq!(meter.used(), 0);
}

/// The segments of a send fill the receive buffer in turn: those after the
/// one that fills it are lost, and hold nothing.
#[test]
fn segments_past_the_receive_buffer_are_lost() {
    let (mut f, meter) = limited(&[], PLENTY);
    let (from, to) = connected(&mut f, Kind::Udp);
    set(&mut f, from, (17, 103), 500);
    assert_eq!(send(&mut f, from, 1500), 1500);
    let each = internet(&f, to, |s| s.buffered() as u64) / 3;
    for _ in 0..3 {
        assert_eq!(receive_bytes(&mut f, to, 1500, 0), 500);
    }
    set(&mut f, to, SO_RCVBUF, 1);
    assert!(each <= 2304 && 2 * each > 2304, "{each}");
    assert_eq!(send(&mut f, from, 1500), 1500);
    assert_eq!(internet(&f, to, |s| s.buffered() as u64), each);
    assert_eq!(internet(&f, to, |s| s.dropped()), 2);
    assert_eq!(meter.used(), each);
    assert_eq!(receive_bytes(&mut f, to, 1500, 0), 500);
    let again = Errno::EAGAIN.to_syscall_return();
    assert_eq!(receive_bytes(&mut f, to, 1500, 0), again);
}

/// The file `fd` is, for another thread to use.
fn shared(f: &Fixture, fd: u64) -> Arc<dyn paludarium_host::FileHandle> {
    f.kernel.files.descriptor(fd).unwrap().file
}
/// Runs `once` again and again on a thread of its own, and `meanwhile` as
/// often as it can until that is over.
fn while_another(once: impl Fn() + Sync, meanwhile: impl Fn()) {
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|threads| {
        let other = threads.spawn(|| {
            start.wait();
            (0..20_000).for_each(|_| once());
        });
        start.wait();
        while !other.is_finished() {
            meanwhile();
        }
    });
}

/// A datagram the memory limit has no room for takes no place in the receive
/// buffer, not for a moment: a smaller one sent there at the same time comes.
#[test]
fn a_datagram_that_does_not_fit_drops_no_other() {
    let (mut f, meter) = limited(&[], truesize(3000) - 1);
    let (from, to) = connected(&mut f, Kind::Udp);
    set(&mut f, to, SO_RCVBUF, 1);
    // To the same socket.
    let other = f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
    let name = name_of(&mut f, 51, to);
    let port = u16::from_be_bytes([name[2], name[3]]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(42, [other, DATA + 0x100, 16, 0, 0, 0]), 0);
    let [from, other, to] = [from, other, to].map(|fd| shared(&f, fd));
    while_another(
        || {
            // Where the smaller waits, the buffer is full, and it is lost.
            let sent = from.write(&[1; 3000]);
            let ended = socket_memory::take_over();
            assert!(matches!(
                (sent, ended),
                (Err(Errno::ENOMEM), true) | (Ok(3000), false)
            ));
        },
        || {
            assert_eq!(other.write(&[2; 1]), Ok(1));
            assert_eq!(to.read(&mut [0; 10]), Ok(1));
        },
    );
    assert_eq!(meter.used(), 0);
}

/// Nor does a stamp it has no room for: a datagram that comes to its socket
/// at the same time finds its place.
#[test]
fn a_stamp_that_does_not_fit_drops_no_datagram() {
    let (mut f, meter) = limited(&[], PLENTY);
    let (from, to) = connected(&mut f, Kind::Udp);
    let name = name_of(&mut f, 51, from);
    let port = u16::from_be_bytes([name[2], name[3]]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    assert_eq!(f.ret(42, [to, DATA + 0x100, 16, 0, 0, 0]), 0);
    // What the one sends finds the other's buffer full, and holds nothing.
    set(&mut f, to, SO_RCVBUF, 1);
    assert_eq!(send(&mut f, from, 3000), 3000);
    // Room for a stamp and no datagram besides.
    set(&mut f, from, SO_RCVBUF, 1500);
    set(&mut f, from, SO_TIMESTAMPING, 0x112);
    assert!(truesize(1000) < 3000 && truesize(1000) + truesize(1) > 3000);
    let full = PLENTY - truesize(1);
    assert!(meter.take(full - meter.used()));
    let [from, to] = [from, to].map(|fd| shared(&f, fd));
    while_another(
        || assert_eq!(from.write(&[1; 1000]), Ok(1000)),
        || {
            assert_eq!(to.write(&[2; 1]), Ok(1));
            assert_eq!(from.read(&mut [0; 10]), Ok(1));
        },
    );
    assert_eq!(meter.used(), full);
}

/// Nor does an error whose socket's receive buffer has no room for it take
/// any of the memory limit: another's send that fits then goes.
#[test]
fn an_error_that_does_not_fit_leaves_another_s_room_alone() {
    let (mut f, meter) = limited(&[], PLENTY);
    let (from, to) = connected(&mut f, Kind::Udp);
    let (other, other_to) = connected(&mut f, Kind::Udp);
    // Each datagram to it is refused, and there is room for one error.
    assert_eq!(f.ret(CLOSE, [to, 0, 0, 0, 0, 0]), 0);
    set(&mut f, from, IP_RECVERR, 1);
    set(&mut f, from, SO_RCVBUF, 1);
    let _ = send(&mut f, from, 500);
    let held = internet(&f, from, |s| s.buffered() as u64);
    assert!(held > 0 && meter.used() == held);
    let full = PLENTY - truesize(500);
    assert!(meter.take(full - held));
    let [from, other, other_to] = [from, other, other_to].map(|fd| shared(&f, fd));
    // An error is a small part of its send, so the two seldom meet.
    for _ in 0..10 {
        while_another(
            || {
                let _ = from.write(&[1; 500]);
            },
            || {
                assert_eq!(other.write(&[2; 500]), Ok(500));
                assert_eq!(other_to.read(&mut [0; 500]), Ok(500));
            },
        );
    }
    assert_eq!(meter.used(), full);
}

const GROUP: [u8; 4] = [239, 1, 1, 1];
/// Three sockets of one port that have joined [`GROUP`] on the loopback, and
/// the port.
fn members(f: &mut Fixture) -> ([u64; 3], u16) {
    let mut port = 0;
    let to = [(); 3].map(|()| {
        let fd = f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
        // `SO_REUSEADDR`.
        set(f, fd, (1, 2), 1);
        inet_address(f, DATA + 0x100, [0; 4], port);
        assert_eq!(f.ret(49, [fd, DATA + 0x100, 16, 0, 0, 0]), 0);
        let name = name_of(f, 51, fd);
        port = u16::from_be_bytes([name[2], name[3]]);
        // `IP_ADD_MEMBERSHIP`, on the loopback.
        let joins = [GROUP, [127, 0, 0, 1]].concat();
        f.mem.write(GuestAddr(DATA + 0x80), &joins).unwrap();
        assert_eq!(f.ret(54, [fd, 0, 35, DATA + 0x80, 8, 0]), 0);
        fd
    });
    (to, port)
}

/// A member that sends to its own group in segments, with a stamp: its socket
/// is the sender's and a receiver's, and each comes twice to every socket.
#[test]
fn a_member_s_own_datagram_counts_with_its_stamp() {
    let (mut f, meter) = limited(&[], PLENTY);
    let (to, port) = members(&mut f);
    set(&mut f, to[0], (0, 32), u32::from_ne_bytes([127, 0, 0, 1]));
    // `UDP_SEGMENT`; sent, reported.
    set(&mut f, to[0], (17, 103), 500);
    set(&mut f, to[0], SO_TIMESTAMPING, 0x12);
    inet_address(&f, DATA + 0x100, GROUP, port);
    let sent = [to[0], DATA + 0x1000, 1000, 0, DATA + 0x100, 16];
    assert_eq!(f.ret(SENDTO, sent), 1000);
    let [own, one, other] = to.map(|fd| internet(&f, fd, |s| s.buffered() as u64));
    assert!(
        one > 1000 && one == other && own > one,
        "{own} {one} {other}"
    );
    assert_eq!(internet(&f, to[0], |s| s.error_reports()), 1);
    assert_eq!(meter.used(), own + one + other);
    for fd in to {
        for _ in 0..2 {
            assert_eq!(receive_bytes(&mut f, fd, 1000, 0), 500);
        }
    }
    assert!((receive_bytes(&mut f, to[0], 1000, MSG_ERRQUEUE) as i64) > 500);
    assert_eq!(meter.used(), 0);
}

/// A datagram to a group counts for every socket it comes to at once, or
/// comes to none; and two sent at once do not wait for each other.
#[test]
fn a_datagram_to_a_group_comes_to_all_or_none() {
    let (mut f, meter) = limited(&[], PLENTY);
    let (to, port) = members(&mut f);
    let from = [(); 2].map(|()| {
        let fd = f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
        // `IP_MULTICAST_IF`.
        set(&mut f, fd, (0, 32), u32::from_ne_bytes([127, 0, 0, 1]));
        inet_address(&f, DATA + 0x100, GROUP, port);
        assert_eq!(f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]), 0);
        fd
    });
    let rest = PLENTY - 3 * truesize(1000);
    assert!(meter.take(rest));
    let came = |f: &Fixture| to.map(|fd| internet(f, fd, |s| s.buffered() as u64));
    assert!(!send_ends(&mut f, from[0], 1000));
    assert_eq!(came(&f), [truesize(1000); 3]);
    for fd in to {
        assert_eq!(receive_bytes(&mut f, fd, 1000, 0), 1000);
    }
    assert_eq!(meter.used(), rest);
    assert!(meter.take(1));
    let [one, other] = from.map(|fd| shared(&f, fd));
    let send = |from: &Arc<dyn paludarium_host::FileHandle>| {
        assert_eq!(from.write(&[1; 1000]), Err(Errno::ENOMEM));
        assert!(socket_memory::take_over());
    };
    while_another(|| send(&one), || send(&other));
    assert_eq!(came(&f), [0; 3]);
    // It came to none, so none dropped it.
    assert_eq!(to.map(|fd| internet(&f, fd, |s| s.dropped())), [0; 3]);
    assert_eq!(meter.used(), rest + 1);
}

/// A query to the DNS stub counts before its stamp does.
#[test]
fn a_query_s_stamp_takes_what_the_query_leaves() {
    let query = |max: u64, stamps: u32| {
        let (mut f, meter) = limited(&["example.com"], max);
        let udp = f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 53], 53);
        assert_eq!(f.ret(42, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
        set(&mut f, udp, SO_TIMESTAMPING, stamps);
        // With what may follow it, to take more than a stamp that holds
        // nothing.
        let len = dns_query(&f, DATA + 0x1000, "other.org", 1) + 400;
        let ended = send_ends(&mut f, udp, len);
        (
            ended,
            internet(&f, udp, |s| s.error_reports()),
            meter.used(),
        )
    };
    let (ended, told, used) = query(PLENTY, 0x12);
    assert_eq!((ended, told), (false, 1));
    let (_, told, one) = query(used - 1, 0x12);
    assert_eq!(told, 0);
    assert!(one > 0 && one < used);
    assert_eq!(query(one, 0x12), (false, 0, one));
    // Not even a stamp that would fit is told of without the query.
    assert!(truesize(0) < one);
    for stamps in [0x12, 0x812] {
        assert_eq!(query(one - 1, stamps), (true, 0, 0));
    }
}

/// `sendmmsg` stops at the datagram the memory limit has no room for, and
/// sends none after it.
#[test]
fn nothing_goes_after_a_datagram_that_does_not_fit() {
    for (across, stamps) in [(false, 0), (false, 0x112), (true, 0), (true, 0x112)] {
        let mut t = Waiting::new(false);
        let meter = Arc::new(MemoryMeter::new(PLENTY));
        t.f.kernel.count_sockets(Arc::clone(&meter));
        let (from, to) = if across {
            let to = heard(&mut t);
            t.has(&[10, 0, 0, 9]);
            let from = t.f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
            let size = t.name(9);
            assert_eq!(t.f.ret(42, [from, DATA + 0x200, size, 0, 0, 0]), 0);
            // The neighbour resolves with the first.
            assert_eq!(send(&mut t.f, from, 1), 1);
            assert_eq!(receive_bytes(&mut t.f, to, 1, 0), 1);
            (from, to)
        } else {
            connected(&mut t.f, Kind::Udp)
        };
        let f = &mut t.f;
        set(f, from, SO_TIMESTAMPING, stamps);
        // Two messages of one buffer each: 3000 bytes, and 1.
        for (at, len) in [(0, 3000), (1, 1)] {
            let (message, buffer) = (DATA + 0x300 + at * 64, DATA + 0x400 + at * 16);
            f.mem.write(GuestAddr(message), &[0; 64]).unwrap();
            f.mem.write_u64(GuestAddr(message + 16), buffer).unwrap();
            f.mem.write_u64(GuestAddr(message + 24), 1).unwrap();
            f.mem.write_u64(GuestAddr(buffer), DATA + 0x1000).unwrap();
            f.mem.write_u64(GuestAddr(buffer + 8), len).unwrap();
        }
        let rest = PLENTY - truesize(1000);
        assert_eq!(meter.used(), 0);
        assert!(meter.take(rest));
        let next = f.next(307, [from, DATA + 0x300, 2, 0, 0, 0]);
        assert_eq!(next, Next::Exit(ExitStatus::Signaled(9)));
        assert_eq!(internet(f, to, |s| s.buffered()), 0, "{across} {stamps}");
        assert_eq!(internet(f, from, |s| s.error_reports()), 0);
        assert_eq!(meter.used(), rest);
    }
}

/// Each of `fds` sends signal 34 with its number and the reason (`F_SETOWN`,
/// `F_SETSIG`, `O_ASYNC`), which queues in the order sent, blocked.
fn listens(f: &mut Fixture, fds: &[u64]) {
    let pid = f.ret(39, [0; 6]);
    f.mem.write_u64(GuestAddr(DATA + 0x80), 1 << 33).unwrap();
    assert_eq!(f.ret(14, [0, DATA + 0x80, 0, 8, 0, 0]), 0);
    for &fd in fds {
        for (command, value) in [(8, pid), (10, 34), (4, 0x2000 | NONBLOCK)] {
            assert_eq!(f.ret(72, [fd, command, value, 0, 0, 0]), 0);
        }
    }
}
const POLL_IN: u64 = 1;
const POLL_ERR: u64 = 4;
/// The descriptors told since, and of what, in order (`si_fd`, `si_code`).
fn signalled(f: &mut Fixture) -> Vec<(u64, u64)> {
    f.mem.write_u64(GuestAddr(DATA + 0x80), 1 << 33).unwrap();
    f.mem.write(GuestAddr(DATA + 0x90), &[0; 16]).unwrap();
    let mut told = Vec::new();
    while f.ret(128, [DATA + 0x80, DATA + 0x100, DATA + 0x90, 8, 0, 0]) == 34 {
        let at = |at| f.mem.read_u64(GuestAddr(DATA + 0x100 + at)).unwrap() & 0xffff_ffff;
        told.push((at(24), at(8)));
    }
    told
}

/// The sender hears of its stamps before the receiver does of the datagram.
#[test]
fn a_stamp_is_told_of_before_its_datagram() {
    let (mut f, _meter) = limited(&[], PLENTY);
    let (from, to) = connected(&mut f, Kind::Udp);
    set(&mut f, from, SO_TIMESTAMPING, 0x112);
    listens(&mut f, &[to, from]);
    assert_eq!(send(&mut f, from, 100), 100);
    let stamp = (from, POLL_ERR);
    assert_eq!(signalled(&mut f), [stamp, stamp, (to, POLL_IN)]);
}

/// The asker hears of its stamps before the answers of the DNS stub, also of
/// one the host has as the next query of the same send goes.
#[test]
fn a_stamp_is_told_of_before_an_answer() {
    let (mut f, _meter) = limited(&["example.com:443", "example.net:443"], PLENTY);
    f.host.ends_lookups.store(true, Ordering::SeqCst);
    let udp = f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 53], 53);
    assert_eq!(f.ret(42, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
    let len = dns_query(&f, DATA + 0x1000, "example.com", 1);
    assert_eq!(dns_query(&f, DATA + 0x1000 + len, "example.net", 1), len);
    set(&mut f, udp, UDP_SEGMENT, len as u32);
    set(&mut f, udp, SO_TIMESTAMPING, 0x112);
    listens(&mut f, &[udp]);
    assert_eq!(send(&mut f, udp, 2 * len), 2 * len);
    assert_eq!(f.host.lookups.lock().unwrap().len(), 2);
    let stamp = (udp, POLL_ERR);
    assert_eq!(signalled(&mut f), [stamp, stamp, (udp, POLL_IN)]);
}

/// How a socket takes what comes to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taker {
    Reads,
    /// Its receive buffer is full.
    Full,
    /// Its filter drops all.
    Drops,
}
/// How a send goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Going {
    Whole,
    /// As two datagrams (`UDP_SEGMENT`).
    Segments,
    /// Gathered from two sends (`MSG_MORE`).
    Corked,
}
/// What a send changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Changed {
    ended: bool,
    /// What more is in each receive buffer: the sender's, then the members'.
    buffered: Vec<u64>,
    /// How many each dropped.
    dropped: Vec<u32>,
    /// `NoPorts`, `InErrors`, `OutDatagrams` and `RcvbufErrors`.
    udp: [u64; 4],
    /// How many errors the sender was told of.
    told: u64,
    counted: u64,
    /// Who was told of what, in order, by their places in `buffered`; not
    /// seen of a corked send that ended its process.
    order: Vec<(usize, u64)>,
}
/// Sends by `way`, with two stamps, to a group of three sockets that are as
/// `takers` says, or to the DNS stub from a socket that is as the one taker
/// says, with `room` left in the memory limit.
fn sends(takers: &[Taker], way: Going, room: u64) -> Changed {
    let (mut f, meter) = limited(&["example.com"], PLENTY);
    let udp = f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
    set(&mut f, udp, (0, 32), u32::from_ne_bytes([127, 0, 0, 1]));
    let stub = takers.len() == 1;
    // Who takes, each with a datagram that fills its buffer first.
    let (them, to, port) = if stub {
        let (from, _) = connected(&mut f, Kind::Udp);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 0);
        assert_eq!(f.ret(49, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
        let name = name_of(&mut f, 51, udp);
        let port = u16::from_be_bytes([name[2], name[3]]);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(f.ret(42, [from, DATA + 0x100, 16, 0, 0, 0]), 0);
        set(&mut f, udp, SO_RCVBUF, 1);
        assert_eq!(send(&mut f, from, 1000), 1000);
        (vec![udp], [127, 0, 0, 53], 53)
    } else {
        let (to, port) = members(&mut f);
        for fd in to {
            set(&mut f, fd, SO_RCVBUF, 1);
        }
        inet_address(&f, DATA + 0x100, GROUP, port);
        let sent = [udp, DATA + 0x1000, 1000, 0, DATA + 0x100, 16];
        assert_eq!(f.ret(SENDTO, sent), 1000);
        (to.to_vec(), GROUP, port)
    };
    for (&fd, taker) in them.iter().zip(takers) {
        if *taker != Taker::Full {
            assert_eq!(receive_bytes(&mut f, fd, 1000, 0), 1000);
            set(&mut f, fd, SO_RCVBUF, 100_000);
        }
        if *taker == Taker::Drops {
            // `SO_ATTACH_FILTER`: one instruction, `ret 0`.
            f.mem
                .write(GuestAddr(DATA + 0x90), &[6, 0, 0, 0, 0, 0, 0, 0])
                .unwrap();
            f.mem.write_u64(GuestAddr(DATA + 0x80), 1).unwrap();
            f.mem
                .write_u64(GuestAddr(DATA + 0x88), DATA + 0x90)
                .unwrap();
            assert_eq!(f.ret(54, [fd, 1, 26, DATA + 0x80, 16, 0]), 0);
        }
    }
    inet_address(&f, DATA + 0x100, to, port);
    assert_eq!(f.ret(42, [udp, DATA + 0x100, 16, 0, 0, 0]), 0);
    let mut len = 1000;
    if stub {
        len = dns_query(&f, DATA + 0x1000, "other.org", 1);
        if way == Going::Segments {
            len += dns_query(&f, DATA + 0x1000 + len, "other.org", 1);
        }
    }
    if way == Going::Segments {
        set(&mut f, udp, UDP_SEGMENT, len as u32 / 2);
    }
    set(&mut f, udp, SO_TIMESTAMPING, 0x112);
    let mut all = vec![udp];
    if !stub {
        all.extend(&them);
    }
    listens(&mut f, &all);
    let sockets: Vec<_> = all
        .iter()
        .map(|&fd| f.kernel.files.descriptor(fd).unwrap().file)
        .collect();
    let look = |meter: &MemoryMeter| {
        let sockets: Vec<_> = sockets
            .iter()
            .map(|s| crate::inet::of(s).unwrap())
            .collect();
        let udp = sockets[0].udp_counts();
        Changed {
            buffered: sockets.iter().map(|s| s.buffered() as u64).collect(),
            dropped: sockets.iter().map(|s| s.dropped()).collect(),
            udp: [udp[1], udp[2], udp[3], udp[4]],
            told: sockets[0].error_reports(),
            counted: meter.used(),
            ..Changed::default()
        }
    };
    assert!(meter.take(PLENTY - meter.used() - room));
    let mut at = DATA + 0x1000;
    if way == Going::Corked {
        // `MSG_MORE`.
        assert_eq!(f.ret(SENDTO, [udp, at, 10, 0x8000, 0, 0]), 10);
        at += 10;
        len -= 10;
    }
    let before = look(&meter);
    // Written as another thread would, but for the corked one, so that what the
    // signals tell can be read also where the send would end its process.
    let corked = way == Going::Corked;
    let ended = if corked {
        f.next(SENDTO, [udp, at, len, 0, 0, 0]) != Next::Resume
    } else {
        let mut bytes = vec![0; len as usize];
        f.mem.read(GuestAddr(at), &mut bytes).unwrap();
        let went = sockets[0].write(&bytes);
        let over = socket_memory::take_over();
        let refused = Err(Errno::ENOMEM);
        assert_eq!(went, if over { refused } else { Ok(len as usize) });
        over
    };
    let after = look(&meter);
    let order = if ended && corked {
        Vec::new()
    } else {
        let told = signalled(&mut f).into_iter();
        let place = |fd| all.iter().position(|one| *one == fd).unwrap();
        told.map(|(fd, what)| (place(fd), what)).collect()
    };
    Changed {
        ended,
        buffered: (0..all.len())
            .map(|i| after.buffered[i] - before.buffered[i])
            .collect(),
        dropped: (0..all.len())
            .map(|i| after.dropped[i] - before.dropped[i])
            .collect(),
        udp: core::array::from_fn(|i| after.udp[i] - before.udp[i]),
        told: after.told - before.told,
        counted: after.counted - before.counted,
        order,
    }
}

/// Whoever takes a send, by whatever way it goes and however much room is
/// left: it goes whole, with each drop counted, or ends its process and
/// changes nothing. The stamps take what it leaves, and are told of first.
#[test]
fn a_send_that_does_not_fit_changes_nothing() {
    use Taker::{Drops, Full, Reads};
    let groups = [
        [Reads; 3],
        [Full, Reads, Reads],
        [Reads, Reads, Full],
        [Drops, Reads, Reads],
        [Full, Drops, Reads],
        [Full; 3],
        [Drops; 3],
    ];
    let mut refused = 0;
    for way in [Going::Whole, Going::Segments, Going::Corked] {
        let pieces = if way == Going::Segments { 2 } else { 1 };
        let groups = groups.iter().map(|takers| &takers[..]);
        for takers in groups.chain([&[Reads][..], &[Full], &[Drops]]) {
            let stub = takers.len() == 1;
            // What one taker's part takes, and one stamp, where all fits.
            let plenty = sends(if stub { &[Reads] } else { &[Reads; 3] }, way, PLENTY / 2);
            let stamp = plenty.buffered[0] / 2;
            let part = if stub {
                plenty.counted - 2 * stamp
            } else {
                plenty.buffered[1]
            };
            assert!(stamp > 0 && part > 0);
            // The stub does not ask the asker's filter or receive buffer.
            let takes = |taker: &Taker| stub || *taker == Reads;
            let data = part * takers.iter().filter(|taker| takes(taker)).count() as u64;
            for spare in [-1, 0, stamp as i64 - 1, stamp as i64, 2 * stamp as i64] {
                let Some(room) = data.checked_add_signed(spare) else {
                    continue;
                };
                let got = sends(takers, way, room);
                let row = format!("{takers:?} {way:?} {data} {spare}");
                let members = if stub { &[] } else { takers };
                let nothing = Changed {
                    ended: true,
                    buffered: vec![0; 1 + members.len()],
                    dropped: vec![0; 1 + members.len()],
                    ..Changed::default()
                };
                if spare < 0 {
                    refused += 1;
                    assert_eq!(got, nothing, "{row}");
                    continue;
                }
                // The asker's full buffer has no room for a stamp.
                let stamps = if takers == [Full] {
                    0
                } else {
                    spare as u64 / stamp
                };
                let lost =
                    |why: Taker| members.iter().filter(|taker| **taker == why).count() as u64;
                let mut want = Changed {
                    ended: false,
                    told: stamps,
                    counted: data + stamps * stamp,
                    udp: [
                        0,
                        pieces * (lost(Full) + lost(Drops)),
                        1,
                        pieces * lost(Full),
                    ],
                    order: vec![(0, POLL_ERR); stamps as usize],
                    ..nothing
                };
                want.buffered[0] = stamps * stamp;
                for (i, taker) in members.iter().enumerate() {
                    if *taker == Reads {
                        want.buffered[1 + i] = part;
                    } else {
                        want.dropped[1 + i] = pieces as u32;
                    }
                }
                // Then who takes it, each part of it.
                let mut order = got.order.clone();
                let then = order.split_off(stamps as usize);
                assert_eq!(order, want.order, "{row}");
                let place = |i| if stub { 0 } else { 1 + i };
                let mut parts: Vec<_> = (0..takers.len())
                    .filter(|&i| takes(&takers[i]))
                    .flat_map(|i| vec![(place(i), POLL_IN); pieces as usize])
                    .collect();
                let mut came = then.clone();
                came.sort_unstable();
                parts.sort_unstable();
                assert_eq!(came, parts, "{row}");
                want.order.extend(then);
                assert_eq!(got, want, "{row}");
            }
        }
    }
    // All but the groups that take nothing.
    assert_eq!(refused, 3 * 8);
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

/// How a connection to `path` came to be, with its sender and receiver.
fn tcp(path: Path) -> (Fixture, Arc<MemoryMeter>, u64, u64) {
    let (mut f, meter) = limited(&[], PLENTY);
    if path == Path::Loopback {
        let (from, to) = connected(&mut f, Kind::Tcp);
        return (f, meter, from, to);
    }
    let p = PathLost::of(f);
    let (mut f, from, to) = (p.f, p.client, p.server);
    enter(&mut f, p.ns_a);
    for fd in [from, to] {
        assert_eq!(f.ret(72, [fd, 4, NONBLOCK, 0, 0, 0]), 0);
    }
    assert_eq!(meter.used(), 0);
    (f, meter, from, to)
}
/// How the bytes of a TCP send go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    Whole,
    /// Its first ten from an earlier send (`MSG_MORE`).
    Corked,
    /// All corked (`TCP_CORK`), and let go once the options changed.
    Uncorked,
}
/// A page, whole ones of which a connection's bytes count as.
const PAGE: u64 = 4096;
/// What a connection takes however full the limit is.
const FIRST: usize = 0x4000;
const TCP_CORK: (u64, u64) = (6, 3);
/// `SOF_TIMESTAMPING_OPT_TSONLY`, and `_OPT_ID`.
const ALONE: u32 = 0x800;
const NUMBERED: u32 = 0x80;

/// Over whatever link and in whatever way the bytes go, and however much room
/// the memory limit and the receive buffer have: the bytes count first, and
/// where they do not fit their process ends with nothing changed; then as many
/// stamps count as there is room for in both, as the options are when they are
/// made, and those there is none for take nothing, are told of to nobody and
/// end nobody.
#[test]
fn stamps_take_what_their_tcp_bytes_leave() {
    let mut rows = 0;
    // Scheduled and sent, or sent and acknowledged, or all, reported.
    for kinds in [0x112, 0x212, 0x312] {
        for (path, sent) in [Path::Loopback, Path::Veth]
            .into_iter()
            .flat_map(|path| [Sent::Whole, Sent::Corked, Sent::Uncorked].map(|s| (path, s)))
        {
            for (before, after) in [(0, 0), (ALONE | NUMBERED, 0), (0, ALONE | NUMBERED)] {
                if sent != Sent::Uncorked && before != after {
                    continue;
                }
                for flags in [0, ALONE, NUMBERED] {
                    let before = kinds | before ^ flags;
                    let after = kinds | after ^ flags;
                    // What the stamps would take, in order: the frame with its
                    // headers, and of an acknowledgement the bytes alone.
                    let size = |headers: usize| {
                        truesize(if after & ALONE != 0 {
                            0
                        } else {
                            1000 + headers
                        })
                    };
                    let mut sizes = Vec::new();
                    for (kind, headers, info) in [(0x100, 66, 1), (2, 66, 0), (0x200, 0, 2)] {
                        if kinds & kind != 0 {
                            sizes.push((size(headers), info));
                        }
                    }
                    let all: u64 = sizes.iter().map(|(size, _)| size).sum();
                    let first = sizes[0].0;
                    for spare in [
                        -1,
                        0,
                        first as i64 - 1,
                        first as i64,
                        all as i64 - 1,
                        all as i64,
                    ] {
                        for buffer in [1, 1200, 100_000] {
                            let row =
                                format!("{path:?} {sent:?} {before:x} {after:x} {spare} {buffer}");
                            stamped_tcp((path, sent), (before, after), &sizes, spare, buffer, &row);
                            rows += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(rows, 3 * 2 * 5 * 3 * 6 * 3);
}
fn stamped_tcp(
    (path, sent): (Path, Sent),
    (before, after): (u32, u32),
    sizes: &[(u64, u64)],
    spare: i64,
    buffer: u32,
    row: &str,
) {
    let (mut f, meter, from, to) = tcp(path);
    set(&mut f, from, SO_TIMESTAMPING, before);
    set(&mut f, from, SO_RCVBUF, buffer);
    listens(&mut f, &[from, to]);
    let rest = PLENTY - PAGE.checked_add_signed(spare).unwrap();
    assert!(meter.take(rest));
    let mut len = 1000;
    let mut had = 0;
    if sent == Sent::Uncorked {
        set(&mut f, from, TCP_CORK, 1);
    }
    if sent == Sent::Corked && spare >= 0 {
        assert_eq!(f.ret(SENDTO, [from, DATA + 0x1000, 10, 0x8000, 0, 0]), 10);
        assert_eq!(
            receive_bytes(&mut f, to, 1000, 0),
            Errno::EAGAIN.to_syscall_return()
        );
        len -= 10;
        had = PAGE;
    }
    assert_eq!(meter.used() - rest, had, "{row}");
    let reports = |f: &Fixture| internet(f, from, |s| s.error_reports());
    // Written as another thread would, so that the signals can be read also
    // where the send would end its process.
    let went = shared(&f, from).write(&vec![7; len]);
    let over = socket_memory::take_over();
    assert_eq!(over, spare < 0, "{row}");
    if over {
        assert_eq!(went, Err(Errno::ENOMEM), "{row}");
        assert_eq!(meter.used() - rest, 0, "{row}");
        assert_eq!(reports(&f), 0, "{row}");
        assert_eq!(signalled(&mut f), [], "{row}");
        assert_eq!(
            receive_bytes(&mut f, to, 1000, 0),
            Errno::EAGAIN.to_syscall_return()
        );
        return;
    }
    assert_eq!(went, Ok(len), "{row}");
    if sent == Sent::Uncorked {
        assert_eq!((reports(&f), meter.used() - rest), (0, PAGE), "{row}");
        set(&mut f, from, SO_TIMESTAMPING, after);
        set(&mut f, from, TCP_CORK, 0);
    }
    // Those there is room for, each on its own.
    let limit = (2 * u64::from(buffer)).max(2304);
    let (mut taken, mut left) = (0, spare as u64);
    let mut stamps = Vec::new();
    for &(size, info) in sizes {
        if taken + size < limit && size <= left {
            taken += size;
            left -= size;
            stamps.push((size, info));
        }
    }
    let told: Vec<_> = signalled(&mut f).into_iter().map(|(fd, _)| fd).collect();
    let errors = told.iter().filter(|&&fd| fd == from).count() as u64;
    assert_eq!(errors, reports(&f), "{row}");
    assert!(
        errors <= stamps.len() as u64 && (errors > 0) == !stamps.is_empty(),
        "{row}"
    );
    assert_eq!(meter.used() - rest, PAGE + taken, "{row}");
    assert_eq!(internet(&f, from, |s| s.buffered()) as u64, taken, "{row}");
    // Read, each counts no more, and the bytes are all there.
    for (size, info) in stamps {
        let was = meter.used();
        let (got, told) = stamp_of(&mut f, from);
        let whole = after & ALONE == 0;
        let bytes = if whole {
            1000 + if info == 2 { 0 } else { 66 }
        } else {
            0
        };
        assert_eq!(got, bytes, "{row}");
        let key = if after & NUMBERED != 0 { 999 } else { 0 };
        assert_eq!(told, (info, key), "{row}");
        assert_eq!(was - meter.used(), size, "{row}");
    }
    let none = receive_bytes(&mut f, from, 10, MSG_ERRQUEUE);
    assert_eq!(none, Errno::EAGAIN.to_syscall_return(), "{row}");
    assert_eq!(receive_bytes(&mut f, to, 2000, 0), 1000, "{row}");
    assert_eq!(meter.used(), rest, "{row}");
}
/// The next of `fd`'s error queue: how many bytes it holds, and its `ee_info`
/// and `ee_data`.
fn stamp_of(f: &mut Fixture, fd: u64) -> (u64, (u64, u64)) {
    let at = |at| GuestAddr(DATA + 0x100 + at);
    // A message of one buffer and room for control messages.
    f.mem.write_u64(at(0), 0).unwrap();
    f.mem.write_u64(at(8), 0).unwrap();
    f.mem.write_u64(at(16), DATA + 0x180).unwrap();
    f.mem.write_u64(at(24), 1).unwrap();
    f.mem.write_u64(at(32), DATA + 0x200).unwrap();
    f.mem.write_u64(at(40), 0x200).unwrap();
    f.mem.write_u64(at(0x80), DATA + 0x2000).unwrap();
    f.mem.write_u64(at(0x88), 0x1000).unwrap();
    let got = f.ret(47, [fd, DATA + 0x100, MSG_ERRQUEUE, 0, 0, 0]);
    let len = f.mem.read_u64(at(40)).unwrap();
    let mut control = vec![0; len as usize];
    f.mem.read(GuestAddr(DATA + 0x200), &mut control).unwrap();
    let word = |at: usize| u64::from(u32::from_le_bytes(control[at..at + 4].try_into().unwrap()));
    let mut at = 0;
    loop {
        // `IP_RECVERR`'s `struct sock_extended_err`.
        if (word(at + 8), word(at + 12)) == (0, 11) {
            return (got, (word(at + 16 + 8), word(at + 16 + 12)));
        }
        at += (word(at) as usize).next_multiple_of(8);
    }
}

/// A stamp that is read leaves its room in the receive buffer, and the size of
/// that is the one the socket has as the stamp is made.
#[test]
fn a_tcp_stamp_finds_the_receive_buffer_as_it_is() {
    let (mut f, _meter, from, to) = tcp(Path::Loopback);
    // Sent, reported, without the packet.
    set(&mut f, from, SO_TIMESTAMPING, 0x812);
    set(&mut f, from, SO_RCVBUF, 1);
    // Three do not fit at once, and ten do one after another.
    for _ in 0..10 {
        assert_eq!(send(&mut f, from, 100), 100);
        assert_eq!(receive_bytes(&mut f, to, 100, 0), 100);
        assert_eq!(stamp_of(&mut f, from), (0, (0, 0)));
    }
    // With the packet, one alone is too large, unless the buffer grows first.
    set(&mut f, from, SO_TIMESTAMPING, 0x12);
    for (buffer, stamped) in [(1, false), (100_000, true), (1, false)] {
        set(&mut f, from, TCP_CORK, 1);
        assert_eq!(send(&mut f, from, 2000), 2000);
        set(&mut f, from, SO_RCVBUF, buffer);
        set(&mut f, from, TCP_CORK, 0);
        assert_eq!(receive_bytes(&mut f, to, 2000, 0), 2000);
        let got = receive_bytes(&mut f, from, 4000, MSG_ERRQUEUE);
        let none = Errno::EAGAIN.to_syscall_return();
        assert_eq!(got, if stamped { 2066 } else { none }, "{buffer}");
        // The next is corked with the other size.
        set(&mut f, from, SO_RCVBUF, if stamped { 100_000 } else { 1 });
    }
}

/// A connection answered only after its first SYN found the listener's queue
/// full counts as any other.
#[test]
fn a_connection_answered_late_counts_too() {
    let (mut f, meter) = limited(&[], PLENTY);
    let (listener, port) = loopback_listener(&mut f, 0);
    let _first = loopback_client(&mut f, port);
    let late = f.ret(41, [2, 1 | NONBLOCK, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
    let going = f.ret(42, [late, DATA + 0x100, 16, 0, 0, 0]);
    assert_eq!(going, Errno(115).to_syscall_return());
    let early = send(&mut f, late, 1000);
    assert_eq!(early, Errno::EAGAIN.to_syscall_return());
    f.ret(43, [listener, 0, 0, 0, 0, 0]);
    let now = f.host.now.load(Ordering::SeqCst) + 1_100_000_000;
    f.host.now.store(now, Ordering::SeqCst);
    let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
    deadlines.run(|| Some(now));
    // Corked, the bytes stay with the sender, whose stream is the first SYN's.
    set(&mut f, late, TCP_CORK, 1);
    assert_eq!(send(&mut f, late, 1000), 1000);
    assert_eq!(meter.used(), PAGE);
}

/// So does one whose SYN waited for its neighbour.
#[test]
fn a_connection_that_waited_for_its_neighbour_counts_too() {
    let (f, meter) = limited(&[], PLENTY);
    let mut t = Waiting::of(f, false);
    t.datagram(9);
    t.at(2_600);
    let fd = t.connect(9, 0);
    t.at(2_700);
    t.answers(9);
    t.datagram(9);
    t.at(2_700);
    assert_eq!(t.state(fd), (0, true));
    let before = meter.used();
    set(&mut t.f, fd, TCP_CORK, 1);
    assert_eq!(send(&mut t.f, fd, 1000), 1000);
    assert_eq!(meter.used(), before + PAGE);
}

/// Bytes a closed socket had not sent go on, and count until they are read,
/// but no stamp of them is made: nobody could read it.
#[test]
fn a_closed_socket_s_bytes_go_without_their_stamps() {
    let (mut f, meter, from, to) = tcp(Path::Loopback);
    set(&mut f, from, SO_TIMESTAMPING, 0x312);
    set(&mut f, from, TCP_CORK, 1);
    assert_eq!(send(&mut f, from, 1000), 1000);
    assert_eq!(meter.used(), PAGE);
    assert_eq!(f.ret(CLOSE, [from, 0, 0, 0, 0, 0]), 0);
    assert_eq!(meter.used(), PAGE);
    assert_eq!(receive_bytes(&mut f, to, 2000, 0), 1000);
    assert_eq!(meter.used(), 0);
}

/// What a socket closed unread held counts no more, though its peer's filter
/// drops the reset, so that the connection stays.
#[test]
fn what_nobody_reads_counts_no_more_though_the_reset_is_lost() {
    let (mut f, meter, from, to) = tcp(Path::Loopback);
    assert_eq!(send(&mut f, from, 1000), 1000);
    // `SO_ATTACH_FILTER`: one instruction, `ret 0`.
    f.mem
        .write(GuestAddr(DATA + 0x90), &[6, 0, 0, 0, 0, 0, 0, 0])
        .unwrap();
    f.mem.write_u64(GuestAddr(DATA + 0x80), 1).unwrap();
    f.mem
        .write_u64(GuestAddr(DATA + 0x88), DATA + 0x90)
        .unwrap();
    assert_eq!(f.ret(54, [from, 1, 26, DATA + 0x80, 16, 0]), 0);
    assert_eq!(meter.used(), PAGE);
    assert_eq!(f.ret(CLOSE, [to, 0, 0, 0, 0, 0]), 0);
    // Still connected.
    assert_eq!(readable(&mut f, from) & 0x18, 0);
    assert_eq!(meter.used(), 0);
}

/// Whichever way a connection's bytes stand, they count once: with those not
/// yet sent for want of the receiver's room, which come as it reads.
#[test]
fn a_connection_s_bytes_count_once_wherever_they_are() {
    for path in [Path::Loopback, Path::Veth] {
        let (mut f, meter, from, to) = tcp(path);
        set(&mut f, to, SO_RCVBUF, 1);
        let mut sent = 0;
        loop {
            let n = send(&mut f, from, 0x1000);
            if n as i64 <= 0 {
                assert_eq!(n, Errno::EAGAIN.to_syscall_return());
                break;
            }
            sent += n;
            // Whole pages of either side's.
            assert!(
                (sent..sent + 2 * PAGE).contains(&meter.used()),
                "{path:?} {sent}"
            );
        }
        assert!(sent > 100_000, "{path:?} {sent}");
        let mut now = f.host.now.load(Ordering::SeqCst);
        while sent > 0 {
            let n = receive_bytes(&mut f, to, 0x1000, 0);
            if n as i64 <= 0 {
                // A window that opened a little waits for a timer.
                assert_eq!(n, Errno::EAGAIN.to_syscall_return(), "{path:?} {sent}");
                now += 1_000_000_000;
                f.host.now.store(now, Ordering::SeqCst);
                let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
                deadlines.run(|| Some(now));
                continue;
            }
            sent -= n;
            assert!(
                (sent..sent + 2 * PAGE).contains(&meter.used()),
                "{path:?} {sent}"
            );
        }
        assert_eq!(meter.used(), 0, "{path:?}");
    }
}

/// A TCP connection to the DNS stub, neither blocking, and a query for
/// `name` in its frame at `DATA + 0x1000`: how long that is.
fn asks(f: &mut Fixture, name: &str) -> (u64, u64) {
    let tcp = f.ret(41, [2, 1, 0, 0, 0, 0]);
    inet_address(f, DATA + 0x100, [10, 0, 0, 1], 53);
    assert_eq!(f.ret(42, [tcp, DATA + 0x100, 16, 0, 0, 0]), 0);
    assert_eq!(f.ret(72, [tcp, 4, NONBLOCK, 0, 0, 0]), 0);
    let len = dns_query(f, DATA + 0x1002, name, 1);
    let frame = (len as u16).to_be_bytes();
    f.mem.write(GuestAddr(DATA + 0x1000), &frame).unwrap();
    (tcp, len + 2)
}
/// All that `fd` has to read now.
fn drained(f: &mut Fixture, fd: u64) -> u64 {
    let mut got = 0;
    loop {
        let n = receive_bytes(f, fd, 0x1000, 0);
        if n as i64 <= 0 {
            return got;
        }
        got += n;
    }
}

#[test]
fn a_tcp_query_to_the_dns_stub_counts_until_it_is_answered() {
    let (mut f, meter) = limited(&["example.com:443"], PLENTY);
    let (tcp, len) = asks(&mut f, "example.com");
    // Part of one counts, and so do many whole ones.
    assert_eq!(send(&mut f, tcp, 1), 1);
    assert_eq!(meter.used(), PAGE);
    let rest = [tcp, DATA + 0x1001, len - 1, 0, 0, 0];
    assert_eq!(f.ret(SENDTO, rest), len - 1);
    for _ in 1..100 {
        assert_eq!(send(&mut f, tcp, len), len);
    }
    let held = meter.used();
    assert!(held >= 100 * len, "{held}");
    // More than it works on at a time waits, and is answered too.
    for _ in 100..1000 {
        assert_eq!(send(&mut f, tcp, len), len);
    }
    let mut got = 0;
    let mut ended = 0;
    loop {
        let lookups = f.host.lookups.lock().unwrap().clone();
        if ended == lookups.len() {
            break;
        }
        for (_, lookup) in &lookups[ended..] {
            lookup.finish(Ok(vec!["192.0.2.5".parse().unwrap()]));
        }
        ended = lookups.len();
        got += drained(&mut f, tcp);
    }
    // Each answer is its query and one address of 16 bytes.
    assert_eq!(got, 1000 * (len + 16));
    assert_eq!(meter.used(), 0);

    // One that does not fit ends its process.
    let (mut f, _) = limited(&["example.com:443"], PAGE - 1);
    let (tcp, len) = asks(&mut f, "example.com");
    assert!(send_ends(&mut f, tcp, len));
}

/// A query the client shut its side in the midst of never ends: the stub
/// keeps nothing of it, and answers those before it.
#[test]
fn a_query_that_never_ends_counts_no_more() {
    for whole in [0, 1, 3] {
        for part in [1, 2, 5] {
            let (mut f, meter) = limited(&["example.com:443"], PLENTY);
            let (tcp, len) = asks(&mut f, "example.com");
            for _ in 0..whole {
                assert_eq!(send(&mut f, tcp, len), len);
            }
            assert_eq!(send(&mut f, tcp, part), part);
            let held = meter.used();
            assert!(held > 0);
            // shutdown(SHUT_WR).
            assert_eq!(f.ret(48, [tcp, 1, 0, 0, 0, 0]), 0);
            for (_, lookup) in f.host.lookups.lock().unwrap().iter() {
                lookup.finish(Ok(vec!["192.0.2.5".parse().unwrap()]));
            }
            assert_eq!(drained(&mut f, tcp), whole * (len + 16));
            assert_eq!(receive_bytes(&mut f, tcp, 1, 0), 0, "the end of input");
            assert_eq!(meter.used(), 0, "{whole} {part}");
        }
    }
}

/// The longest message, which the stub takes in more than one piece and which
/// is no query, does not keep it from the query behind it.
#[test]
fn the_longest_message_to_the_dns_stub_leaves_the_next_to_be_answered() {
    let (mut f, meter) = limited(&["example.com:443"], PLENTY);
    let (tcp, len) = asks(&mut f, "other.org");
    let mut bytes = vec![0; len as usize];
    f.mem.read(GuestAddr(DATA + 0x1000), &mut bytes).unwrap();
    let mut long = vec![0xff; 2 + 0xffff];
    long.extend(bytes);
    let mut left = &long[..];
    while !left.is_empty() {
        let n = shared(&f, tcp).write(left).unwrap();
        left = &left[n..];
    }
    // Its answer, NXDOMAIN, is as long as the query.
    assert_eq!(drained(&mut f, tcp), len);
    assert_eq!(meter.used(), 0);
}

/// Answers the memory limit has no room for come all the same, piece by
/// piece, as they are read; what each connection holds meanwhile past the limit
/// is no more than that and an answer.
#[test]
fn answers_past_the_memory_limit_come_as_they_are_read() {
    let (mut f, meter) = limited(&["example.com:443"], PLENTY);
    let addresses = 1000;
    let mut asked = Vec::new();
    for _ in 0..20 {
        let (tcp, len) = asks(&mut f, "example.com");
        for _ in 0..3 {
            assert_eq!(send(&mut f, tcp, len), len);
        }
        asked.push((tcp, len));
    }
    // Nothing more fits.
    let held = meter.used();
    let rest = PLENTY - held;
    assert!(meter.take(rest));
    for (_, lookup) in f.host.lookups.lock().unwrap().iter() {
        lookup.finish(Ok(vec!["192.0.2.5".parse().unwrap(); addresses]));
    }
    let answer = asked[0].1 + 16 * addresses as u64;
    let most = 20 * (FIRST as u64 + answer.next_multiple_of(PAGE) + PAGE);
    assert!(meter.used() - rest <= most, "{}", meter.used() - rest);
    for (tcp, len) in asked {
        // Those first bytes, and more only where answered queries gave their room back.
        // FIONREAD
        assert_eq!(f.ret(16, [tcp, 0x541b, DATA + 0x200, 0, 0, 0]), 0);
        let mut waits = [0; 4];
        f.mem.read(GuestAddr(DATA + 0x200), &mut waits).unwrap();
        let waits = u64::from(u32::from_le_bytes(waits));
        assert!(
            (FIRST as u64..=held + FIRST as u64).contains(&waits),
            "{waits} of {held}"
        );
        assert_eq!(drained(&mut f, tcp), 3 * (len + 16 * addresses as u64));
    }
    assert_eq!(meter.used(), rest);
}

/// A connection the host fails for want of its own memory tells a send so,
/// once: that is not the limit, and ends no process.
#[test]
fn a_connection_that_fails_with_enomem_ends_no_process() {
    for open in [false, true] {
        let (mut f, meter) = limited(&["127.0.0.1"], PLENTY);
        let fd = f.ret(41, [2, 1 | NONBLOCK, 0, 0, 0, 0]);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 9);
        let _ = f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]);
        let stream = Arc::clone(&f.host.streams.lock().unwrap()[0]);
        if open {
            stream.connected(None);
        }
        stream.fail(Errno::ENOMEM);
        // With `MSG_NOSIGNAL`.
        let sent = [100, 100, 0].map(|len| f.ret(SENDTO, [fd, DATA + 0x1000, len, 0x4000, 0, 0]));
        let [first, later] = [Errno::ENOMEM, Errno::EPIPE].map(Errno::to_syscall_return);
        assert_eq!(sent, [first, later, later], "{open}");
        assert_eq!(meter.used(), 0);
    }
}

/// Reads all that comes to `fd` until its end or its error, moving the time
/// on for the timers it waits for: how much that was.
fn read_out(f: &mut Fixture, fd: u64) -> u64 {
    let mut got = 0;
    for _ in 0..1000 {
        let n = receive_bytes(f, fd, 0x4000, 0);
        if n == Errno::EAGAIN.to_syscall_return() {
            let now = f.host.now.load(Ordering::SeqCst) + 1_000_000_000;
            f.host.now.store(now, Ordering::SeqCst);
            let deadlines = Arc::clone(&f.kernel.files.readiness.deadlines);
            deadlines.run(|| Some(now));
        } else if n as i64 <= 0 {
            return got;
        } else {
            got += n;
        }
    }
    panic!("no end of input after {got}");
}
/// Whatever a socket holds as it lets its connection go, however it does and
/// however its peer stands: once the peer, which stays open, has read what
/// comes, nothing counts any more, and no stamp was made since.
#[test]
fn a_connection_let_go_leaves_nothing_counted() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Goes {
        Closed,
        /// With a zero linger time.
        Aborted,
        /// `connect` with `AF_UNSPEC`.
        Dissolved,
        ShutThenClosed,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Left {
        Nothing,
        Unread,
        /// Corked.
        Unsent,
        Both,
        /// More than the peer has room for.
        Full,
    }
    let mut rows = 0;
    for path in [Path::Loopback, Path::Veth] {
        for goes in [
            Goes::Closed,
            Goes::Aborted,
            Goes::Dissolved,
            Goes::ShutThenClosed,
        ] {
            for left in [
                Left::Nothing,
                Left::Unread,
                Left::Unsent,
                Left::Both,
                Left::Full,
            ] {
                for (shut, unread) in [(false, false), (false, true), (true, false), (true, true)] {
                    let row = format!("{path:?} {goes:?} {left:?} {shut} {unread}");
                    let (mut f, meter, own, peer) = tcp(path);
                    set(&mut f, own, SO_TIMESTAMPING, 0x312);
                    if unread {
                        assert_eq!(send(&mut f, own, 500), 500);
                    }
                    if matches!(left, Left::Unread | Left::Both) {
                        assert_eq!(send(&mut f, peer, 0x1100), 0x1100);
                    }
                    if matches!(left, Left::Unsent | Left::Both) {
                        set(&mut f, own, TCP_CORK, 1);
                        assert_eq!(send(&mut f, own, 1000), 1000);
                    }
                    if left == Left::Full {
                        set(&mut f, peer, SO_RCVBUF, 1);
                        while (send(&mut f, own, 0x1000) as i64) > 0 {}
                    }
                    if shut {
                        assert_eq!(f.ret(48, [peer, 1, 0, 0, 0, 0]), 0);
                    }
                    if goes == Goes::ShutThenClosed {
                        assert_eq!(f.ret(48, [own, 1, 0, 0, 0, 0]), 0);
                    }
                    let made = crate::inet::STAMPS.get();
                    match goes {
                        Goes::Closed | Goes::ShutThenClosed => {
                            assert_eq!(f.ret(CLOSE, [own, 0, 0, 0, 0, 0]), 0);
                        }
                        Goes::Aborted => abort(&mut f, own),
                        Goes::Dissolved => {
                            f.mem.write(GuestAddr(DATA + 0x100), &[0; 16]).unwrap();
                            assert_eq!(f.ret(42, [own, DATA + 0x100, 16, 0, 0, 0]), 0);
                        }
                    }
                    read_out(&mut f, peer);
                    assert_eq!(meter.used(), 0, "{row}");
                    assert_eq!(crate::inet::STAMPS.get(), made, "{row}");
                    assert_eq!(f.ret(CLOSE, [peer, 0, 0, 0, 0, 0]), 0);
                    assert_eq!(meter.used(), 0, "{row}");
                    rows += 1;
                }
            }
        }
    }
    assert_eq!(rows, 2 * 4 * 5 * 4);
}

/// The stub takes a query out of its bytes only where the memory limit has
/// room for what that takes more, but for one, so that it always goes on. The
/// input ends only behind the last answer, whenever the client shut its side,
/// with the next query refused and an answer partly given too.
#[test]
fn short_queries_past_the_memory_limit_are_worked_on_one_by_one() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Shut {
        Never,
        /// With every query waiting.
        AtOnce,
        /// With the first answer there, and unread.
        Answered,
        /// With part of it read.
        PartRead,
    }
    // The last has one query worked on, and the last piece of its answer goes,
    // with less left of the pages they count than the next query takes.
    for (addresses, count) in [(1, 113), (1000, 113), (780, 106)] {
        for shut in [Shut::Never, Shut::AtOnce, Shut::Answered, Shut::PartRead] {
            for spare in [0, 700, PAGE, 5 * PAGE] {
                let row = format!("{addresses} {count} {shut:?} {spare}");
                let (mut f, meter) = limited(&["*.example.com:443"], PLENTY);
                let (tcp, len) = asks(&mut f, "q000.example.com");
                let mut query = vec![0; len as usize];
                f.mem.read(GuestAddr(DATA + 0x1000), &mut query).unwrap();
                assert!(count * len <= PAGE);
                // Each its own name, as those of one name share a lookup.
                let batch: Vec<u8> = (0..count)
                    .flat_map(|i| {
                        query[16..19].copy_from_slice(format!("{i:03}").as_bytes());
                        query.clone()
                    })
                    .collect();
                // Room for the bytes, and little more.
                let rest = PLENTY - PAGE - spare;
                assert!(meter.take(rest));
                assert_eq!(shared(&f, tcp).write(&batch), Ok(batch.len()));
                // At most the first is taken out past it.
                assert!(meter.used() <= PLENTY + PAGE, "{row}");
                let shuts = |f: &mut Fixture, now: Shut| {
                    if shut == now {
                        assert_eq!(f.ret(48, [tcp, 1, 0, 0, 0, 0]), 0);
                    }
                };
                shuts(&mut f, Shut::AtOnce);
                let answer = len + 16 * addresses as u64;
                let most = PLENTY + PAGE + FIRST as u64 + answer.next_multiple_of(PAGE);
                let mut got = 0;
                let mut ended = 0;
                while got < count * answer {
                    let lookups = f.host.lookups.lock().unwrap().clone();
                    assert!(ended < lookups.len(), "{row} {got}");
                    let first = ended == 0;
                    if first {
                        // Fewer than it works on at a time, but where five
                        // pages more hold them all.
                        assert!(count > 64);
                        assert_eq!(lookups.len() < 64, spare <= PAGE, "{row}");
                    }
                    for (_, lookup) in &lookups[ended..] {
                        lookup.finish(Ok(vec!["192.0.2.5".parse().unwrap(); addresses]));
                        let used = meter.used();
                        assert!(used <= most, "{row}: {used} of {most}");
                    }
                    ended = lookups.len();
                    if first {
                        shuts(&mut f, Shut::Answered);
                        got += receive_bytes(&mut f, tcp, 10, 0);
                        shuts(&mut f, Shut::PartRead);
                    }
                    got += drained(&mut f, tcp);
                    // Not the end, though all there is was read.
                    let end = got == count * answer && shut != Shut::Never;
                    let none = if end {
                        0
                    } else {
                        Errno::EAGAIN.to_syscall_return()
                    };
                    assert_eq!(receive_bytes(&mut f, tcp, 1, MSG_PEEK), none, "{row} {got}");
                }
                assert_eq!(meter.used(), rest, "{row}");
            }
        }
    }
}

/// The rest of a query that never comes is dropped as the client shuts its
/// side, also behind more whole ones than the stub works on, whose lookups
/// never end.
#[test]
fn a_query_cut_short_behind_many_counts_no_more() {
    let held = |whole: u64, part: usize| {
        let (mut f, meter) = limited(&["example.com:443"], PLENTY);
        let (tcp, len) = asks(&mut f, "example.com");
        for _ in 0..whole {
            assert_eq!(send(&mut f, tcp, len), len);
        }
        // Of a query of the greatest length.
        let rest = vec![0xff; part];
        assert_eq!(shared(&f, tcp).write(&rest), Ok(part));
        assert_eq!(f.ret(48, [tcp, 1, 0, 0, 0, 0]), 0);
        let held = meter.used();
        let mut got = 0;
        while got < whole * (len + 16) {
            let lookups = f.host.lookups.lock().unwrap().clone();
            for (_, lookup) in &lookups {
                lookup.finish(Ok(vec!["192.0.2.5".parse().unwrap()]));
            }
            got += drained(&mut f, tcp);
        }
        assert_eq!(receive_bytes(&mut f, tcp, 1, 0), 0, "the end of input");
        assert_eq!(meter.used(), 0);
        held
    };
    for whole in [1, 63, 64, 65, 200] {
        for part in [1, 2, 20_000] {
            assert_eq!(held(whole, part), held(whole, 0), "{whole} {part}");
        }
    }
}

/// A send holds the options until it has told the stamps of them: a change of
/// `SO_RCVBUF` beside it comes before or after, and is not undone.
#[test]
fn a_send_keeps_its_options_until_the_stamps_have_them() {
    let (mut f, _meter, from, _to) = tcp(Path::Loopback);
    set(&mut f, from, SO_TIMESTAMPING, 0x812);
    let sender = shared(&f, from);
    std::thread::scope(|scope| {
        internet(&f, from, |s| {
            s.with_state_locked(|options_held| {
                scope.spawn(|| assert_eq!(sender.write(&[1]), Ok(1)));
                // More than the moment it takes to copy them.
                let mut held = 0;
                for _ in 0..10_000 {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    held = if options_held() { held + 1 } else { 0 };
                    if held == 20 {
                        return;
                    }
                }
                panic!("the send does not keep its options");
            });
        });
    });
}

/// What a connection to the host takes at the limit depends on what it holds
/// alone: not on who waits for it and how, nor on whether it is shut for
/// reading, and an end or a reset behind it is heard.
#[test]
fn a_connection_takes_its_first_bytes_at_the_limit_whoever_waits() {
    const ET: u32 = 1 << 31;
    #[derive(Clone, Copy, Debug)]
    enum Waiter {
        Nobody,
        Read,
        Poll(u32),
        Epoll(u32),
        /// An epoll that watches an epoll.
        Nested(u32),
    }
    use Waiter::*;
    let waiters = [
        Nobody,
        Read,
        Poll(1),
        Poll(4),
        Epoll(1),
        Epoll(1 | ET),
        Epoll(4 | ET),
        Nested(1),
        Nested(1 | ET),
    ];
    for (max, taken) in [(0, FIRST), (PLENTY, 20_000)] {
        for waiter in waiters {
            for (shut, end) in [false, true]
                .map(|shut| [0, 1, 2].map(|end| (shut, end)))
                .concat()
            {
                let case = format!("{max} {waiter:?} {shut} {end}");
                let (mut f, meter) = limited(&["127.0.0.1"], max);
                let fd = f.ret(41, [2, 1 | NONBLOCK, 0, 0, 0, 0]);
                inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 80);
                f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]);
                let stream = f.host.streams.lock().unwrap()[0].clone();
                stream.connected(None);
                let watch = |f: &mut Fixture, fd: u64, events: u32| {
                    let epoll = f.ret(291, [0; 6]);
                    let mut event = events.to_le_bytes().to_vec();
                    event.extend([0; 8]);
                    f.mem.write(GuestAddr(DATA + 0x200), &event).unwrap();
                    assert_eq!(f.ret(233, [epoll, 1, fd, DATA + 0x200, 0, 0]), 0);
                    epoll
                };
                let epoll = match waiter {
                    Epoll(events) => watch(&mut f, fd, events),
                    Nested(events) => {
                        let inner = watch(&mut f, fd, events);
                        watch(&mut f, inner, events)
                    }
                    _ => 0,
                };
                let wait = |f: &mut Fixture| match waiter {
                    Nobody => 0,
                    Read => receive_bytes(f, fd, 1, 2),
                    Poll(events) => {
                        let mut poll = (fd as u32).to_le_bytes().to_vec();
                        poll.extend(events.to_le_bytes());
                        f.mem.write(GuestAddr(DATA + 0x200), &poll).unwrap();
                        f.ret(7, [DATA + 0x200, 1, 0, 0, 0, 0])
                    }
                    Epoll(_) | Nested(_) => f.ret(232, [epoll, DATA + 0x300, 1, 0, 0, 0]),
                };
                wait(&mut f);
                if shut {
                    // shutdown(SHUT_RD).
                    assert_eq!(f.ret(48, [fd, 0, 0, 0, 0, 0]), 0, "{case}");
                    wait(&mut f);
                }
                // Reads until nothing is left: how much, and what the last gave.
                let drain = |f: &mut Fixture| {
                    let mut all = 0;
                    loop {
                        let n = receive_bytes(f, fd, 0x1000, 0);
                        if n as i64 <= 0 {
                            break (all, n);
                        }
                        all += n;
                    }
                };
                let dry = if shut {
                    0
                } else {
                    Errno::EAGAIN.to_syscall_return()
                };
                // Twice: what is read makes room for as much again.
                for _ in 0..2 {
                    assert_eq!(stream.receive(&[7; 20_000]), taken, "{case}");
                    let more = if max == 0 { 0 } else { 20_000 };
                    assert_eq!(stream.receive(&[7; 20_000]), more, "{case}");
                    // Readable, or MSG_PEEK's one byte.
                    let heard = !matches!(waiter, Nobody | Poll(4) | Epoll(0x8000_0004));
                    if heard {
                        assert_eq!(wait(&mut f), 1, "{case}");
                    }
                    let all = (taken + more) as u64;
                    assert_eq!(drain(&mut f), (all, dry), "{case}");
                    assert_eq!(meter.used(), 0, "{case}");
                }
                // The end comes behind the last bytes.
                assert_eq!(stream.receive(&[7; FIRST]), FIRST, "{case}");
                match end {
                    0 => continue,
                    1 => stream.end(),
                    _ => stream.fail(Errno(104)),
                }
                let last = match end {
                    2 if !shut => Errno(104).to_syscall_return(),
                    _ => 0,
                };
                assert_eq!(drain(&mut f), (FIRST as u64, last), "{case}");
            }
        }
    }
}

/// However many connections there are, what they hold past the limit is a
/// 16 KiB each, which goes with them.
#[test]
fn many_connections_hold_16_kib_each_past_the_limit() {
    const MANY: u64 = 200;
    for max in [0, 0x2000, 0x8000] {
        let (mut f, meter) = limited(&["127.0.0.1"], max);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 80);
        let fds: Vec<u64> = (0..MANY)
            .map(|_| {
                let fd = f.ret(41, [2, 1 | NONBLOCK, 0, 0, 0, 0]);
                f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]);
                fd
            })
            .collect();
        let streams = f.host.streams.lock().unwrap().clone();
        assert_eq!(streams.len() as u64, MANY);
        // Open and idle, they hold nothing.
        for stream in &streams {
            stream.connected(None);
        }
        assert_eq!(meter.used(), 0, "{max}");
        let fill = || {
            for stream in &streams {
                stream.receive(&[7; 20_000]);
                stream.receive(&[7; 20_000]);
            }
        };
        fill();
        // The first takes all the limit has room for.
        let first = max.max(FIRST as u64);
        assert_eq!(meter.used(), first + (MANY - 1) * FIRST as u64, "{max}");
        // Read, they hold as much again and no more.
        for &fd in &fds {
            assert!(drained(&mut f, fd) > 0);
        }
        assert_eq!(meter.used(), 0, "{max}");
        fill();
        assert_eq!(meter.used(), first + (MANY - 1) * FIRST as u64, "{max}");
        for (closed, &fd) in fds.iter().enumerate() {
            assert_eq!(f.ret(3, [fd, 0, 0, 0, 0, 0]), 0);
            let left = MANY - 1 - closed as u64;
            assert_eq!(meter.used(), left * FIRST as u64, "{max} {closed}");
        }
    }
}

#[test]
fn a_wait_has_a_connection_try_again_once_memory_is_free() {
    let (mut f, _meter) = limited(&["127.0.0.1"], FIRST as u64 + PAGE);
    let (from, to) = connected(&mut f, Kind::Unix(1));
    let fd = f.ret(41, [2, 1 | NONBLOCK, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 80);
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    struct Kicks(AtomicU64);
    impl paludarium_host::net::Driver for Kicks {
        fn kick(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let kicks = Arc::new(Kicks(AtomicU64::new(0)));
    let stream = f.host.streams.lock().unwrap()[0].clone();
    stream.set_driver(Arc::clone(&kicks) as Arc<dyn paludarium_host::net::Driver>);
    stream.connected(None);
    assert_eq!(send(&mut f, from, 1), 1);
    assert_eq!(stream.receive(&[7; 0x5000]), FIRST);
    // Another thread reads; this one is in a wait, which only looks at what
    // is due.
    let held = f.kernel.files.descriptor(to).unwrap().file;
    assert_eq!(held.read(&mut [0]), Ok(1));
    let before = kicks.0.load(Ordering::SeqCst);
    f.kernel.files.readiness.deadlines.run(|| None);
    assert_eq!(kicks.0.load(Ordering::SeqCst), before + 1);
    assert_eq!(stream.receive(&[7; 4096]), 4096);
}

#[test]
fn what_the_host_has_waits_for_room_under_the_memory_limit() {
    let (mut f, meter) = limited(&["127.0.0.1"], 0x5000);
    let fd = f.ret(41, [2, 1 | NONBLOCK, 0, 0, 0, 0]);
    inet_address(&f, DATA + 0x100, [127, 0, 0, 1], 80);
    assert_eq!(
        f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]),
        Errno(115).to_syscall_return()
    );
    let stream = f.host.streams.lock().unwrap()[0].clone();
    stream.connected(None);
    // As much as fits, and nobody ends for the rest.
    let bytes = [7; 0x6000];
    let mut given = 0;
    loop {
        let n = stream.receive(&bytes[given..]);
        if n == 0 {
            break;
        }
        given += n;
    }
    assert_eq!(given, 0x5000);
    assert_eq!(meter.used(), 0x5000);
    // A read makes room for as much.
    assert_eq!(receive_bytes(&mut f, fd, 0x1000, 0), 0x1000);
    assert_eq!(meter.used(), 0x4000);
    assert_eq!(stream.receive(&bytes[given..]), 0x1000);
    // The guest's own sends count beside what waits, and end it.
    assert!(send_ends(&mut f, fd, 1));
}

/// An edge-triggered epoll hears of the bytes that come once memory is given
/// back, and of an end or a reset, from a guest that reads nothing: whoever
/// gave the memory back.
#[test]
fn an_epoll_hears_of_what_comes_once_memory_is_given_back() {
    use std::io::Write;
    const MAX: u64 = 100 * 0x1000;
    const EDGE: u32 = 1 << 31;
    for by_a_close in [true, false] {
        for more in [0, 0x1000] {
            let case = format!("by_a_close {by_a_close}, more {more}");
            let (mut f, meter) = limited(&["127.0.0.1"], MAX);
            f.host.native.store(true, Ordering::SeqCst);
            // Another socket of the guest holds memory, which its close frees.
            let (from, to) = connected(&mut f, Kind::Unix(1));
            assert_eq!(send(&mut f, from, 0x3000), 0x3000, "{case}");
            let held = meter.used();
            meter.take_past(MAX - held);
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let fd = f.ret(41, [2, 1 | NONBLOCK, 0, 0, 0, 0]);
            inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
            f.ret(42, [fd, DATA + 0x100, 16, 0, 0, 0]);
            let mut peer = listener.accept().unwrap().0;
            let epoll = f.ret(291, [0; 6]);
            let mut asked = [0; 12];
            asked[..4].copy_from_slice(&(EDGE | 0x2001).to_le_bytes());
            f.mem.write(GuestAddr(DATA + 0x200), &asked).unwrap();
            assert_eq!(f.ret(233, [epoll, 1, fd, DATA + 0x200, 0, 0]), 0);
            // Waits for an edge that shows `events`.
            let edge = |f: &mut Fixture, events: u32| {
                let start = std::time::Instant::now();
                loop {
                    if f.ret(232, [epoll, DATA + 0x300, 1, 0, 0, 0]) == 1 {
                        let mut got = [0; 4];
                        f.mem.read(GuestAddr(DATA + 0x300), &mut got).unwrap();
                        if u32::from_le_bytes(got) & events == events {
                            return;
                        }
                    }
                    assert!(start.elapsed().as_secs() < 10, "{case}: no {events:#x}");
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            };
            peer.write_all(&vec![7; FIRST + more]).unwrap();
            let queued = |f: &mut Fixture| {
                assert_eq!(f.ret(16, [fd, 0x541b, DATA + 0x400, 0, 0, 0]), 0);
                let mut n = [0; 4];
                f.mem.read(GuestAddr(DATA + 0x400), &mut n).unwrap();
                u32::from_le_bytes(n) as usize
            };
            while queued(&mut f) != FIRST {
                std::thread::yield_now();
            }
            // What it may hold past the limit is all it gets.
            std::thread::sleep(std::time::Duration::from_millis(30));
            while f.ret(232, [epoll, DATA + 0x300, 1, 0, 0, 0]) != 0 {}
            assert_eq!(queued(&mut f), FIRST, "{case}");
            if more != 0 {
                if by_a_close {
                    // One byte too few comes back first.
                    meter.give(FIRST as u64 - 1);
                    assert_eq!(f.ret(232, [epoll, DATA + 0x300, 1, 0, 0, 0]), 0);
                    std::thread::sleep(std::time::Duration::from_millis(30));
                    assert_eq!(queued(&mut f), FIRST, "{case}");
                    f.ret(CLOSE, [from, 0, 0, 0, 0, 0]);
                    f.ret(CLOSE, [to, 0, 0, 0, 0, 0]);
                } else {
                    meter.give(FIRST as u64 + 0x1000);
                }
                edge(&mut f, 1);
                while queued(&mut f) != FIRST + more {
                    std::thread::yield_now();
                }
                while f.ret(232, [epoll, DATA + 0x300, 1, 0, 0, 0]) != 0 {}
            }
            // The end needs no memory and no reader.
            drop(peer);
            edge(&mut f, 0x2001);
        }
    }
}

/// What a `poll` of more than a few entries keeps counts against the limit
/// while it waits: `ENOMEM` where it does not fit, and the process goes on.
#[test]
fn a_poll_of_many_counts_while_it_waits() {
    let count_of = |entries: u64, max: u64| {
        let (mut f, meter) = limited(&[], max);
        for n in 0..entries {
            let entry = GuestAddr(DATA + 0x1000 + 8 * n);
            f.mem.write_u64(entry, 1 << 32 | 0xffff_ffff).unwrap();
        }
        let seen = Arc::new(std::sync::Mutex::new(None));
        let (now, look) = (Arc::clone(&meter), Arc::clone(&seen));
        *f.host.action.lock().unwrap() = Some(Box::new(move || {
            *look.lock().unwrap() = Some(now.used());
        }));
        let answer = f.ret(7, [DATA + 0x1000, entries, 20, 0, 0, 0]);
        assert_eq!(meter.used(), 0, "{entries} of {max}");
        let seen = *seen.lock().unwrap();
        (answer, seen)
    };
    let no_room = Errno::ENOMEM.to_syscall_return();
    // A few count nothing.
    assert_eq!(count_of(8, 0), (0, Some(0)));
    let (answer, nine) = count_of(9, PLENTY);
    assert_eq!(answer, 0);
    let nine = nine.unwrap();
    assert!(nine > 9 * 8 && nine.is_multiple_of(9), "{nine}");
    // Up to 16 KiB count past a full limit; more has to fit, all of it.
    let past = (16 << 10) / (nine / 9);
    assert!(past > 9, "{past}");
    for entries in [9, past] {
        let all = nine / 9 * entries;
        assert_eq!(count_of(entries, 0), (0, Some(all)), "{entries}");
    }
    for entries in [past + 1, 520, 521, 1000] {
        let all = nine / 9 * entries;
        assert_eq!(count_of(entries, all), (0, Some(all)), "{entries}");
        assert_eq!(count_of(entries, all - 1), (no_room, None), "{entries}");
    }
}
