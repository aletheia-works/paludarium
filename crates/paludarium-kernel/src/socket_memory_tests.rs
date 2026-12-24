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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Unix(u64),
    Udp,
    Tcp,
}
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

/// A stamp that is dropped signals nobody (`O_ASYNC`), nor does one that a
/// UDP datagram leaves no room for.
#[test]
fn a_transmit_stamp_the_memory_limit_drops_signals_nobody() {
    let (mut f, meter) = limited(&[], PLENTY);
    let (from, _to) = connected(&mut f, Kind::Udp);
    assert_eq!(send(&mut f, from, 1000), 1000);
    let one = meter.used();
    for (kind, max, signalled) in [
        (Kind::Tcp, PLENTY, true),
        (Kind::Tcp, 500, false),
        (Kind::Udp, PLENTY, true),
        (Kind::Udp, 2 * one, true),
        (Kind::Udp, one, false),
    ] {
        let (mut f, _) = limited(&[], max);
        let (from, _to) = connected(&mut f, kind);
        set(&mut f, from, SO_TIMESTAMPING, 0x12);
        // SIGIO, blocked, is seen pending.
        const SIGIO: u64 = 1 << 28;
        f.mem.write_u64(GuestAddr(DATA + 0x88), SIGIO).unwrap();
        assert_eq!(f.ret(14, [0, DATA + 0x88, 0, 8, 0, 0]), 0);
        let me = f.ret(39, [0; 6]);
        assert_eq!(f.ret(72, [from, 8, me, 0, 0, 0]), 0);
        assert_eq!(f.ret(72, [from, 4, 0x2000 | NONBLOCK, 0, 0, 0]), 0);
        assert_eq!(send(&mut f, from, 1000), 1000);
        assert_eq!(f.ret(127, [DATA + 0x90, 8, 0, 0, 0, 0]), 0);
        let pending = f.mem.read_u64(GuestAddr(DATA + 0x90)).unwrap();
        assert_eq!(pending & SIGIO != 0, signalled, "{kind:?} {max}");
    }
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
                enter(&mut t.f, t.ns_b);
                let to = t.f.ret(41, [2, 2 | NONBLOCK, 0, 0, 0, 0]);
                let size = t.name_of(&[0; 4]);
                assert_eq!(t.f.ret(49, [to, DATA + 0x200, size, 0, 0, 0]), 0);
                enter(&mut t.f, t.ns_a);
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
                let mac = {
                    let network = t.network(to);
                    let devices = network.devices();
                    let veth = devices.by_index(1001).and_then(|d| d.veth.as_ref());
                    veth.unwrap().mac
                };
                t.resolves_to(other, 9, mac, true);
                assert!(meter.used() >= len, "{closed} {len}: {}", meter.used());
                assert_eq!(receive_bytes(&mut t.f, to, len, 0), len, "{closed} {len}");
                assert_eq!(meter.used(), 0);
                max = waiting;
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

/// Where the memory limit has room for a datagram and not for its transmit
/// stamp besides, the datagram comes, and its sender goes on.
#[test]
fn a_transmit_stamp_leaves_its_datagram_its_room() {
    let (mut f, meter) = limited(&[], PLENTY);
    let (from, _to) = connected(&mut f, Kind::Udp);
    assert_eq!(send(&mut f, from, 1000), 1000);
    let one = meter.used();
    // Room for the datagram alone, for a stamp too, and for both stamps.
    for (max, stamps) in [(one, 0), (2 * one, 1), (3 * one, 2)] {
        let (mut f, meter) = limited(&[], max);
        let (from, to) = connected(&mut f, Kind::Udp);
        // Scheduled and sent, reported.
        set(&mut f, from, SO_TIMESTAMPING, 0x112);
        assert_eq!(send(&mut f, from, 1000), 1000, "{max}");
        assert_eq!(meter.used(), (stamps + 1) * one, "{max}");
        assert_eq!(receive_bytes(&mut f, to, 1000, 0), 1000, "{max}");
        for _ in 0..stamps {
            let stamp = receive_bytes(&mut f, from, 2000, MSG_ERRQUEUE);
            assert!(stamp as i64 > 1000, "{max}");
        }
        // What found no room is not there uncounted.
        let none = receive_bytes(&mut f, from, 2000, MSG_ERRQUEUE);
        assert_eq!(none, Errno::EAGAIN.to_syscall_return(), "{max}");
        assert_eq!(meter.used(), 0, "{max}");
    }
}

/// A stamp is kept wherever it fits beside what its datagram takes where it
/// comes: nothing where nobody has the port, and no more than the whole
/// where a socket takes its segments so (`UDP_GRO`).
#[test]
fn a_transmit_stamp_leaves_no_more_room_than_its_datagram_takes() {
    const UDP_SEGMENT: (u64, u64) = (17, 103);
    const UDP_GRO: (u64, u64) = (17, 104);
    for heard in [false, true] {
        let mut max = PLENTY;
        // Once with room to spare, once with just enough.
        for _ in 0..2 {
            let (mut f, meter) = limited(&[], max);
            let (from, to) = connected(&mut f, Kind::Udp);
            // Sent, reported.
            set(&mut f, from, SO_TIMESTAMPING, 0x12);
            set(&mut f, from, UDP_SEGMENT, 100);
            if heard {
                set(&mut f, to, UDP_GRO, 1);
            } else {
                assert_eq!(f.ret(CLOSE, [to, 0, 0, 0, 0, 0]), 0);
            }
            assert_eq!(send(&mut f, from, 1000), 1000, "{heard}");
            let stamp = receive_bytes(&mut f, from, 2000, MSG_ERRQUEUE);
            assert!(stamp as i64 > 1000, "{heard} {max}");
            // The stamp's room is free again.
            let left = meter.used();
            if max == PLENTY {
                assert_eq!(send(&mut f, from, 1000) as i64 > 0, heard);
                max = if heard {
                    meter.used() - left
                } else {
                    // Of a packet alone.
                    let (mut f, meter) = limited(&[], PLENTY);
                    let (from, _to) = connected(&mut f, Kind::Udp);
                    assert_eq!(send(&mut f, from, 1000), 1000);
                    meter.used()
                };
            }
        }
    }
}

/// A socket's stamp takes its place in the receive buffer before a datagram
/// to the socket itself does, however little the memory limit has left, and
/// gives it up where the limit has no room for it.
#[test]
fn a_transmit_stamp_takes_its_place_before_its_datagram() {
    const SO_RCVBUF: (u64, u64) = (1, 8);
    // Room for the stamp alone, then with a datagram, then for anything.
    for max in [2000, 16_000, PLENTY] {
        let (mut f, meter) = limited(&[], max);
        let (from, to) = connected(&mut f, Kind::Udp);
        let name = name_of(&mut f, 51, from);
        let port = u16::from_be_bytes([name[2], name[3]]);
        inet_address(&f, DATA + 0x100, [127, 0, 0, 1], port);
        assert_eq!(f.ret(42, [from, DATA + 0x100, 16, 0, 0, 0]), 0);
        // Sent, reported, without the packet.
        set(&mut f, from, SO_TIMESTAMPING, 0x812);
        set(&mut f, from, SO_RCVBUF, 1);
        assert_eq!(send(&mut f, from, 3000), 3000, "{max}");
        let again = Errno::EAGAIN.to_syscall_return();
        assert_eq!(receive_bytes(&mut f, from, 3000, 0), again, "{max}");
        assert_eq!(receive_bytes(&mut f, from, 0, MSG_ERRQUEUE), 0, "{max}");
        assert_eq!(meter.used(), 0, "{max}");
        // Its place is free: the datagram comes with no stamp.
        set(&mut f, from, SO_TIMESTAMPING, 0);
        if max > 2000 {
            assert_eq!(send(&mut f, from, 3000), 3000, "{max}");
            assert_eq!(receive_bytes(&mut f, from, 3000, 0), 3000, "{max}");
        }
        assert_eq!(f.ret(CLOSE, [to, 0, 0, 0, 0, 0]), 0);
    }
    // A stamp there is no room for beside the datagram leaves its place.
    let (mut f, meter) = limited(&[], PLENTY);
    let (from, _to) = connected(&mut f, Kind::Udp);
    assert_eq!(send(&mut f, from, 1000), 1000);
    let one = meter.used();
    let (mut f, _) = limited(&[], one);
    let (from, to) = connected(&mut f, Kind::Udp);
    set(&mut f, from, SO_TIMESTAMPING, 0x12);
    set(&mut f, from, SO_RCVBUF, 2000);
    for _ in 0..20 {
        assert_eq!(send(&mut f, from, 1000), 1000);
        assert_eq!(receive_bytes(&mut f, to, 1000, 0), 1000);
    }
    assert_eq!(send(&mut f, from, 1000), 1000);
    assert_eq!(f.ret(CLOSE, [to, 0, 0, 0, 0, 0]), 0);
    // Room now, and a place: the next stamp is kept.
    assert_eq!(send(&mut f, from, 1000), 1000);
    let stamp = receive_bytes(&mut f, from, 2000, MSG_ERRQUEUE);
    assert!(stamp as i64 > 1000);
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
