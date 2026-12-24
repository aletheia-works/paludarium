//! The native network driver: each stream connects, receives and sends on
//! threads of its own with `std::net`, and each lookup resolves on one.
use crate::net::{Driver, Lookup, Sending, Stream, errno_from_net};
use core::net::{IpAddr, SocketAddr};
use paludarium_types::Errno;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};

/// Holds the connected socket for `TCP_NODELAY`.
#[derive(Default)]
struct Native {
    socket: OnceLock<TcpStream>,
    nodelay: std::sync::atomic::AtomicBool,
}
impl Driver for Native {
    /// The threads wait on the stream's own signal, which the kernel's
    /// changes already notify.
    fn kick(&self) {}
    fn set_nodelay(&self, on: bool) {
        self.nodelay.store(on, std::sync::atomic::Ordering::SeqCst);
        if let Some(socket) = self.socket.get() {
            let _ = socket.set_nodelay(on);
        }
    }
}

fn spawn(name: &str, task: impl FnOnce() + Send + 'static) -> Result<(), Errno> {
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(task)
        .map(drop)
        .map_err(|_| Errno::EAGAIN)
}

/// Starts connecting to `address`. The stream's `memory` is set before its
/// threads start, so that they take nothing in without counting it.
pub(crate) fn connect(
    address: SocketAddr,
    memory: Option<Arc<dyn crate::net::Memory>>,
) -> Result<Arc<Stream>, Errno> {
    let stream = Stream::new(address);
    if let Some(memory) = memory {
        stream.set_memory(memory);
    }
    let native = Arc::new(Native::default());
    stream.set_driver(Arc::clone(&native) as Arc<dyn Driver>);
    let driven = Arc::clone(&stream);
    spawn("paludarium-connect", move || {
        let socket = match TcpStream::connect(address) {
            Ok(socket) => socket,
            Err(e) => return driven.fail(errno_from_net(&e)),
        };
        let _ = socket.set_nodelay(native.nodelay.load(std::sync::atomic::Ordering::SeqCst));
        let reader = match socket.try_clone() {
            Ok(reader) => reader,
            Err(e) => return driven.fail(errno_from_net(&e)),
        };
        if let Ok(held) = socket.try_clone() {
            let _ = native.socket.set(held);
        }
        driven.connected(socket.local_addr().ok());
        let receiving = Arc::clone(&driven);
        if spawn("paludarium-receive", move || receive(&receiving, reader)).is_err() {
            return driven.fail(Errno::EAGAIN);
        }
        send(&driven, socket);
    })?;
    Ok(stream)
}

/// Reads while the stream has room, until the end, an error or the close.
/// On Linux the host's kernel stamps each segment as it comes
/// (`SO_TIMESTAMPNS`), and the bytes are woken and stamped as at that
/// time; elsewhere, as they are read.
fn receive(stream: &Stream, mut socket: TcpStream) {
    #[cfg(target_os = "linux")]
    let stamped = stamp_segments(&socket);
    let mut buf = vec![0; 64 * 1024];
    while let Some(room) = stream.wait_for_room() {
        // Into the thread's own buffer: under a memory limit, what does not
        // fit in the stream waits there, and the rest at the host.
        let buf = &mut buf[..room.min(64 * 1024)];
        #[cfg(target_os = "linux")]
        let read = if stamped {
            read_stamped(&socket, buf)
        } else {
            socket.read(buf).map(|n| (n, None))
        };
        #[cfg(not(target_os = "linux"))]
        let read = socket.read(buf).map(|n| (n, None::<u64>));
        match read {
            Ok((0, _)) => return stream.end(),
            Ok((n, Some(stamp))) if stream.arrival_times() => {
                let now = |clock| crate::clock::native_clock(clock).ok();
                match (
                    now(crate::ClockId::Realtime),
                    now(crate::ClockId::Monotonic),
                ) {
                    (Some(realtime), Some(monotonic)) => {
                        let offset = crate::clock::native_realtime_sets().offset();
                        let (ago, first) = arrival(stamp, realtime, monotonic, offset);
                        hand_over(stream, &buf[..n], |bytes| {
                            stream.receive_arrived(bytes, ago, first)
                        });
                    }
                    _ => hand_over(stream, &buf[..n], |bytes| stream.receive(bytes)),
                }
            }
            Ok((n, _)) => hand_over(stream, &buf[..n], |bytes| stream.receive(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return broke(stream, &e),
        }
    }
}
/// Fails `stream` with a receive's error, unless the guest has closed it.
fn broke(stream: &Stream, error: &std::io::Error) {
    if !stream.finished().1 {
        stream.fail(errno_from_net(error));
    }
}

/// Gives `bytes` to `stream` with `give`, which says how many it took. It
/// takes all that memory was kept for; any rest waits until it has some.
fn hand_over(stream: &Stream, mut bytes: &[u8], give: impl Fn(&[u8]) -> usize) {
    loop {
        bytes = &bytes[give(bytes)..];
        if bytes.is_empty() || stream.wait_for_memory(bytes.len()).is_none() {
            return;
        }
    }
}

/// Asks the host's kernel to stamp each segment of `socket` as it comes, on
/// its realtime clock; false where it will not.
#[cfg(target_os = "linux")]
fn stamp_segments(socket: &TcpStream) -> bool {
    use std::os::fd::AsRawFd;
    let on: libc::c_int = 1;
    // SAFETY: the descriptor is the open socket's, and the option's value
    // is the `int` it reads, of the size given.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMPNS,
            (&raw const on).cast(),
            core::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    }
}

/// Reads into `buf`, with the stamp on the realtime clock of the last
/// segment read, when the host's kernel gives one (`SCM_TIMESTAMPNS`).
#[cfg(target_os = "linux")]
fn read_stamped(socket: &TcpStream, buf: &mut [u8]) -> std::io::Result<(usize, Option<u64>)> {
    use std::os::fd::AsRawFd;
    // Room for one control message of a `struct timespec`, aligned for
    // its header.
    let mut control = [0u64; 8];
    let mut vector = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: a `msghdr` of zeros is a valid empty one.
    let mut message: libc::msghdr = unsafe { core::mem::zeroed() };
    message.msg_iov = &raw mut vector;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = core::mem::size_of_val(&control) as _;
    // SAFETY: the descriptor is the open socket's; the message points at
    // `buf` and `control`, which live through the call, with their sizes.
    let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, 0) };
    let n = usize::try_from(n).map_err(|_| std::io::Error::last_os_error())?;
    let mut stamp = None;
    // SAFETY: the kernel filled the control messages within the length it
    // set; the macros walk them within it, and a `SCM_TIMESTAMPNS` one
    // holds a `struct timespec`, read unaligned.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&raw const message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET
                && (*header).cmsg_type == libc::SCM_TIMESTAMPNS
            {
                let time: libc::timespec = libc::CMSG_DATA(header)
                    .cast::<libc::timespec>()
                    .read_unaligned();
                stamp = u64::try_from(time.tv_sec)
                    .ok()
                    .zip(u64::try_from(time.tv_nsec).ok())
                    .map(|(seconds, nanoseconds)| {
                        seconds
                            .saturating_mul(1_000_000_000)
                            .saturating_add(nanoseconds)
                    });
            }
            header = libc::CMSG_NXTHDR(&raw const message, header);
        }
    }
    Ok((n, stamp))
}

/// Where bytes the host stamped at `stamp` on its realtime clock came, now
/// `realtime` and `monotonic`, the realtime clock `offset` ahead of the
/// monotonic one: how long before now, and when on the monotonic clock.
fn arrival(stamp: u64, realtime: u64, monotonic: u64, offset: i64) -> (u64, u64) {
    let at = (i128::from(stamp) - i128::from(offset)).clamp(0, i128::from(monotonic));
    (
        realtime.saturating_sub(stamp),
        u64::try_from(at).unwrap_or(monotonic),
    )
}

/// Writes what the guest queues; shuts the sending down when the guest
/// does, and closes the connection after the guest closes the stream.
fn send(stream: &Stream, mut socket: TcpStream) {
    let mut shut = false;
    loop {
        match stream.wait_to_send(shut) {
            Sending::Bytes(bytes) => {
                let sent = socket.write_all(&bytes);
                drop(bytes);
                stream.driver_holds(0);
                if let Err(e) = sent {
                    stream.fail(errno_from_net(&e));
                    let _ = socket.shutdown(Shutdown::Both);
                    return;
                }
            }
            Sending::Shut => {
                shut = true;
                let _ = socket.shutdown(Shutdown::Write);
            }
            Sending::Closed => {
                // Waking the receiver, which reads no more.
                let _ = socket.shutdown(Shutdown::Both);
                return;
            }
        }
    }
}

/// The host's address a datagram to `address` leaves from: a UDP socket
/// connected there takes it from the host's routes, sending nothing.
pub(crate) fn route_source(address: SocketAddr) -> Result<IpAddr, Errno> {
    let any: SocketAddr = if address.is_ipv4() {
        (core::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (core::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    // The port plays no part in the route, and some hosts refuse port 0.
    let to = SocketAddr::new(address.ip(), address.port().max(1));
    let socket = std::net::UdpSocket::bind(any).map_err(|e| errno_from_net(&e))?;
    socket.connect(to).map_err(|e| errno_from_net(&e))?;
    Ok(socket.local_addr().map_err(|e| errno_from_net(&e))?.ip())
}

/// Starts resolving `name` with the host's resolver.
pub(crate) fn resolve(name: &str) -> Result<Arc<Lookup>, Errno> {
    let lookup = Lookup::new();
    let answered = Arc::clone(&lookup);
    let name = name.to_owned();
    spawn("paludarium-resolve", move || {
        answered.finish(match (name.as_str(), 0).to_socket_addrs() {
            Ok(found) => {
                let mut addresses: Vec<IpAddr> = Vec::new();
                for address in found {
                    if !addresses.contains(&address.ip()) {
                        addresses.push(address.ip());
                    }
                }
                Ok(addresses)
            }
            Err(e) => Err(errno_from_net(&e)),
        });
    })?;
    Ok(lookup)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use crate::net::{BUFFER, Event};
    use crate::net::{FIRST, Phase};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    fn until(what: impl Fn() -> bool) {
        let start = Instant::now();
        while !what() {
            assert!(start.elapsed() < Duration::from_secs(10), "timed out");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// A limit with no room at all, and the most that went past it.
    #[derive(Default)]
    struct Full {
        used: std::sync::atomic::AtomicUsize,
        most: std::sync::atomic::AtomicUsize,
    }
    impl crate::net::Memory for Full {
        fn take(&self, bytes: usize) -> bool {
            bytes == 0
        }
        fn take_past(&self, bytes: usize) {
            use std::sync::atomic::Ordering::SeqCst;
            let used = self.used.fetch_add(bytes, SeqCst) + bytes;
            self.most.fetch_max(used, SeqCst);
        }
        fn give(&self, bytes: usize) {
            self.used
                .fetch_sub(bytes, std::sync::atomic::Ordering::SeqCst);
        }
        fn starved(&self, _: std::sync::Weak<Stream>) {}
    }

    #[test]
    fn a_reader_gets_all_the_host_has_with_no_memory_left() {
        use std::sync::atomic::Ordering::SeqCst;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let sent: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        let bytes = sent.clone();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.write_all(&bytes).unwrap();
        });
        let memory = Arc::new(Full::default());
        let limit = Arc::clone(&memory) as Arc<dyn crate::net::Memory>;
        let stream = connect(address, Some(limit)).unwrap();
        until(|| stream.phase() == Phase::Open);
        // Nobody reads: all but the first bytes wait at the host.
        until(|| stream.queued().0 == FIRST);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(stream.queued().0, FIRST);
        let mut got = Vec::new();
        let mut buf = vec![0; 100_000];
        let start = Instant::now();
        loop {
            match stream.read(&mut buf, false) {
                Ok(0) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) => {
                    assert_eq!(e, Errno::EAGAIN);
                    assert!(start.elapsed() < Duration::from_secs(10), "timed out");
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        server.join().unwrap();
        assert!(got == sent);
        assert_eq!(memory.used.load(SeqCst), 0);
        assert_eq!(memory.most.load(SeqCst), FIRST);
    }

    #[test]
    fn an_end_behind_a_page_is_heard_with_no_memory_left_and_no_reader() {
        for (sent, reset) in [0, 1, FIRST]
            .map(|sent| [(sent, false), (sent, true)])
            .concat()
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let limit = Arc::new(Full::default()) as Arc<dyn crate::net::Memory>;
            let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            if reset {
                // Closed with a byte unread, the peer resets.
                (&socket).write_all(b"x").unwrap();
                assert_eq!(peer.peek(&mut [0]).unwrap(), 1);
            }
            let stream = Stream::new(socket.peer_addr().unwrap());
            stream.set_memory(limit);
            stream.connected(None);
            let receiver = {
                let stream = Arc::clone(&stream);
                std::thread::spawn(move || receive(&stream, socket))
            };
            peer.write_all(&vec![7; sent]).unwrap();
            until(|| stream.queued().0 == sent);
            drop(peer);
            receiver.join().unwrap();
            let failed = stream.phase() == Phase::Failed(Errno(104));
            assert_eq!((failed, stream.queued().0), (reset, sent), "{sent}");
            assert!(stream.readiness().read_closed);
        }
    }

    #[test]
    fn what_the_host_has_not_taken_counts() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        #[derive(Default)]
        struct Count(AtomicUsize);
        impl crate::net::Memory for Count {
            fn take(&self, bytes: usize) -> bool {
                self.take_past(bytes);
                true
            }
            fn take_past(&self, bytes: usize) {
                self.0.fetch_add(bytes, SeqCst);
            }
            fn give(&self, bytes: usize) {
                self.0.fetch_sub(bytes, SeqCst);
            }
            fn starved(&self, _: std::sync::Weak<Stream>) {}
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let memory = Arc::new(Count::default());
        let limit = Arc::clone(&memory) as Arc<dyn crate::net::Memory>;
        let stream = connect(listener.local_addr().unwrap(), Some(limit)).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        until(|| stream.phase() == Phase::Open);
        // The peer reads nothing: the host's buffers fill, and then the
        // sender waits with a piece it took.
        let mut sent = 0;
        let mut quiet = Instant::now();
        while quiet.elapsed() < Duration::from_millis(300) {
            match stream.write(&[7; 64 * 1024]) {
                Ok(n) => {
                    sent += n;
                    quiet = Instant::now();
                }
                Err(e) => {
                    assert_eq!(e, Errno::EAGAIN);
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        let queued = stream.queued().1;
        assert!(memory.0.load(SeqCst) > queued, "{queued}");
        stream.shutdown_write();
        let mut got = Vec::new();
        peer.read_to_end(&mut got).unwrap();
        assert_eq!(got.len(), sent);
        until(|| memory.0.load(SeqCst) == 0);
    }

    #[test]
    fn a_reset_under_a_memory_limit_is_no_clean_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let memory = Arc::new(Full::default()) as Arc<dyn crate::net::Memory>;
        // A stream at a full limit takes nothing to send, so the byte the
        // peer leaves unread goes by the socket itself.
        let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        (&socket).write_all(b"x").unwrap();
        assert_eq!(peer.peek(&mut [0]).unwrap(), 1);
        let stream = Stream::new(socket.peer_addr().unwrap());
        stream.set_memory(memory);
        stream.connected(None);
        let receiver = {
            let stream = Arc::clone(&stream);
            std::thread::spawn(move || receive(&stream, socket))
        };
        // Closed with a byte unread, it resets the connection.
        drop(peer);
        receiver.join().unwrap();
        assert_eq!(stream.phase(), Phase::Failed(Errno(104)));
    }

    #[test]
    fn a_stream_talks_to_a_local_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            let mut buf = [0; 5];
            peer.read_exact(&mut buf).unwrap();
            peer.write_all(&buf).unwrap();
            let mut rest = Vec::new();
            peer.read_to_end(&mut rest).unwrap();
            rest
        });
        let stream = connect(address, None).unwrap();
        stream.set_nodelay(true);
        until(|| stream.phase() == Phase::Open);
        assert_eq!(stream.local().map(|a| a.ip()), Some(address.ip()));
        assert_eq!(stream.write(b"hello"), Ok(5));
        until(|| stream.queued().0 == 5);
        let mut buf = [0; 5];
        assert_eq!(stream.read(&mut buf, false), Ok(5));
        assert_eq!(&buf, b"hello");
        stream.write(b"bye").unwrap();
        stream.shutdown_write();
        assert_eq!(server.join().unwrap(), b"bye");
        until(|| stream.readiness().read_closed);
        assert_eq!(stream.read(&mut buf, false), Ok(0));
        stream.close();
    }

    #[test]
    fn a_refused_connection_fails() {
        // The local port of a connection this test holds open: nothing
        // listens on it, and while it is held no other test can be given
        // it, as one could a port freed before connecting.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let held = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let address = held.local_addr().unwrap();
        let stream = connect(address, None).unwrap();
        until(|| stream.phase() != Phase::Connecting);
        assert_eq!(stream.phase(), Phase::Failed(Errno(111)));
        drop((held, listener));
    }

    /// Bytes a host stamped when they came: they came that long before
    /// now on the realtime clock, and, as far as the realtime clock is
    /// ahead of the monotonic one, at that time on the monotonic clock,
    /// which is no later than now.
    #[test]
    fn bytes_stamped_by_the_host_came_at_their_stamp() {
        assert_eq!(arrival(9_000, 10_000, 5_000, 4_500), (1_000, 4_500));
        assert_eq!(arrival(9_000, 10_000, 5_000, -1_000), (1_000, 5_000));
        assert_eq!(arrival(11_000, 10_000, 5_000, 4_500), (0, 5_000));
        assert_eq!(arrival(1_000, 10_000, 5_000, 4_500), (9_000, 0));
    }

    /// On Linux the host's kernel stamps each segment as it comes, so bytes
    /// that waited for room in the stream wake its waiters as at the time
    /// they came to the host, not when the stream took them; unless the
    /// stream takes no arrival times, as for a guest whose clocks are not
    /// the host's real ones, whose bytes wake as they are read.
    #[cfg(target_os = "linux")]
    #[test]
    fn bytes_that_waited_for_room_wake_as_when_they_came_to_the_host() {
        for times in [true, false] {
            let (woken, before, room) = woken_after_waiting_for_room(times);
            let at = woken.iter().find_map(|e| match e {
                Event::ReceivedAt(at) => Some(*at),
                _ => None,
            });
            if times {
                assert!(
                    at.is_some_and(|at| at >= before && at + 20_000_000 < room),
                    "{woken:?}, written at {before}, room at {room}"
                );
            } else {
                assert!(
                    at.is_none() && woken.contains(&Event::Received),
                    "{woken:?}"
                );
            }
        }
    }

    /// The events of a stream that takes arrival times or not, whose server
    /// writes a byte while the stream has no room and that gets room 50 ms
    /// later; with the monotonic times before the write and before the room.
    #[cfg(target_os = "linux")]
    fn woken_after_waiting_for_room(times: bool) -> (Vec<Event>, u64, u64) {
        use std::sync::Mutex;
        use std::sync::mpsc::channel;
        let monotonic = || crate::clock::native_clock(crate::ClockId::Monotonic).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (go, went) = channel::<()>();
        let (sent, written) = channel();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            went.recv().unwrap();
            let before = monotonic();
            peer.write_all(b"x").unwrap();
            sent.send(before).unwrap();
            went.recv().unwrap();
        });
        let stream = connect(address, None).unwrap();
        stream.set_limits(BUFFER, 0);
        stream.set_arrival_times(times);
        let events = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&events);
        stream.set_waker(Arc::new(move |event| seen.lock().unwrap().push(event)));
        until(|| stream.phase() == Phase::Open);
        go.send(()).unwrap();
        let before = written.recv().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let room = monotonic();
        stream.set_limits(BUFFER, BUFFER);
        until(|| {
            let woken = events.lock().unwrap();
            woken
                .iter()
                .any(|e| matches!(e, Event::Received | Event::ReceivedAt(_)))
        });
        go.send(()).unwrap();
        server.join().unwrap();
        stream.close();
        let woken = events.lock().unwrap().clone();
        (woken, before, room)
    }

    #[test]
    fn localhost_resolves() {
        let lookup = resolve("localhost").unwrap();
        until(|| lookup.result().is_some());
        let found = lookup.result().unwrap().unwrap();
        assert!(found.iter().all(IpAddr::is_loopback), "{found:?}");
    }
}
