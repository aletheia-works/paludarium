//! The native network driver: each stream connects, receives and sends on
//! threads of its own with `std::net`, and each lookup resolves on one.
use crate::net::{Driver, Lookup, PIECE, Sending, Stream, errno_from_net};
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
        stream.set_host_memory(memory);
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
            return driven.receiver_ends(Err(Errno::EAGAIN));
        }
        send(&driven, socket);
    })?;
    Ok(stream)
}

/// Reads as much as the stream may take, until the end, an error or the
/// close. On Linux the host's kernel stamps each segment as it comes
/// (`SO_TIMESTAMPNS`), and the bytes are woken and stamped as at that
/// time; elsewhere, as they are read. All that was read goes to the stream
/// at once, which counts it.
///
/// Under a memory limit it waits with no memory kept, and then reads a
/// piece without waiting, with memory kept for it first; where that does
/// not fit, or the host cannot do so, a short read.
///
/// While the stream may take nothing, for want of room or of memory, it
/// still looks whether anything is there: an end or a reset with no bytes
/// before it is told at once. One behind bytes is told after those.
fn receive(stream: &Stream, socket: TcpStream) {
    let ended = receive_all(stream, &socket);
    stream.receiver_ends(ended.map_err(|e| errno_from_net(&e)));
}
/// [`receive`] up to the end (`true`), an error, or until the guest closed
/// the stream or its sender found it broken (`false`).
fn receive_all(stream: &Stream, socket: &TcpStream) -> std::io::Result<bool> {
    use std::io::ErrorKind::Interrupted;
    #[cfg(target_os = "linux")]
    let stamped = stamp_segments(socket);
    #[cfg(not(target_os = "linux"))]
    let stamped = false;
    let mut buf = vec![0; PIECE];
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let limited = stream.limited();
    // The last read found a whole piece: there may be another.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let mut more = false;
    loop {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if limited {
            if !more && !wait_for_some(socket, QUIET_MS) {
                stream.quiet();
                wait_for_some(socket, -1);
            }
            let piece = stream.keep_piece();
            if piece > 0 {
                let read = read_at_once(socket, &mut buf[..piece], stamped);
                more = matches!(read, Ok((n, _)) if n == piece);
                if !matches!(read, Ok((1.., _))) {
                    stream.none_came();
                }
                match read {
                    Ok((0, _)) => return Ok(true),
                    Ok((n, stamp)) => hand_over(stream, &buf[..n], stamp),
                    Err(e) if waits(&e) => {}
                    Err(e) => return Err(e),
                }
                continue;
            }
            // What follows waits, so only once something is there.
            if std::mem::take(&mut more) {
                continue;
            }
        }
        // A shutdown wakes no read that waits there, so none does.
        #[cfg(windows)]
        while !wait_for_some(socket, LOOK_MS) {
            if stream.over() {
                return Ok(false);
            }
        }
        let Some(n) = stream.may_read() else {
            return Ok(false);
        };
        let read = if n == 0 {
            socket.peek(&mut buf[..1]).map(|n| (n, None))
        } else {
            read(socket, &mut buf[..n.min(PIECE)], stamped)
        };
        match read {
            Ok((0, _)) => return Ok(true),
            Ok(_) if n == 0 => {
                if !stream.wait_to_read() {
                    return Ok(false);
                }
            }
            Ok((n, stamp)) => hand_over(stream, &buf[..n], stamp),
            Err(e) if e.kind() == Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}
/// How long the receiver of a connection on which nothing comes waits
/// between two looks at whether it is over, in milliseconds.
#[cfg(windows)]
const LOOK_MS: i32 = 500;
/// Waits until something can be read, bytes, the end or an error, for
/// `timeout` milliseconds at most; `false` when nothing can.
#[cfg(windows)]
fn wait_for_some(socket: &TcpStream, timeout: i32) -> bool {
    use std::os::windows::io::AsRawSocket;
    /// `WSAPOLLFD`.
    #[repr(C)]
    struct Polled {
        socket: usize,
        events: i16,
        came: i16,
    }
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAPoll(polled: *mut Polled, count: u32, timeout: i32) -> i32;
    }
    /// `POLLIN`.
    const READABLE: i16 = 0x300;
    let mut one = Polled {
        socket: socket.as_raw_socket() as usize,
        events: READABLE,
        came: 0,
    };
    // SAFETY: `one` is one entry, of an open socket, and lives through the
    // call.
    unsafe { WSAPoll(&raw mut one, 1, timeout) != 0 }
}
/// How long a connection's storage is kept with nothing coming, in
/// milliseconds.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const QUIET_MS: libc::c_int = 10;
/// Gives `stream` all of the `bytes` read, the last of which came at `stamp`
/// on the realtime clock, where that is known.
fn hand_over(stream: &Stream, bytes: &[u8], stamp: Option<u64>) {
    let now = |clock| crate::clock::native_clock(clock).ok();
    let came = stamp.filter(|_| stream.arrival_times()).and_then(|stamp| {
        let realtime = now(crate::ClockId::Realtime)?;
        let monotonic = now(crate::ClockId::Monotonic)?;
        let offset = crate::clock::native_realtime_sets().offset();
        Some(arrival(stamp, realtime, monotonic, offset))
    });
    let (ago, first) = came.map_or((0, None), |(ago, first)| (ago, Some(first)));
    stream.receive_all(bytes, ago, first);
}
/// Reads into `buf`, waiting for a byte, with the stamp of the last where
/// the host's kernel gives one.
fn read(
    mut socket: &TcpStream,
    buf: &mut [u8],
    stamped: bool,
) -> std::io::Result<(usize, Option<u64>)> {
    #[cfg(target_os = "linux")]
    if stamped {
        return read_stamped(socket, buf, false);
    }
    let _ = stamped;
    socket.read(buf).map(|n| (n, None))
}
/// Waits until something can be read, bytes, the end or an error, for
/// `timeout` milliseconds at most (-1 for as long as it takes); `false` when
/// nothing can.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn wait_for_some(socket: &TcpStream, timeout: libc::c_int) -> bool {
    use std::os::fd::AsRawFd;
    let mut one = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `one` is one entry, of an open socket, and lives through the
    // call.
    unsafe { libc::poll(&raw mut one, 1, timeout) != 0 }
}
/// Whether a read that does not wait found nothing.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn waits(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{Interrupted, WouldBlock};
    matches!(e.kind(), WouldBlock | Interrupted)
}
/// [`read`] of what has come, without waiting: `WouldBlock` where nothing has.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_at_once(
    socket: &TcpStream,
    buf: &mut [u8],
    stamped: bool,
) -> std::io::Result<(usize, Option<u64>)> {
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "linux")]
    if stamped {
        return read_stamped(socket, buf, true);
    }
    let _ = stamped;
    // SAFETY: the descriptor is the open socket's, and `buf` lives through
    // the call, with its length.
    let n = unsafe {
        libc::recv(
            socket.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_DONTWAIT,
        )
    };
    let n = usize::try_from(n).map_err(|_| std::io::Error::last_os_error())?;
    Ok((n, None))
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
/// segment read, when the host's kernel gives one (`SCM_TIMESTAMPNS`);
/// `at_once` as [`read_at_once`].
#[cfg(target_os = "linux")]
fn read_stamped(
    socket: &TcpStream,
    buf: &mut [u8],
    at_once: bool,
) -> std::io::Result<(usize, Option<u64>)> {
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
    let flags = if at_once { libc::MSG_DONTWAIT } else { 0 };
    // SAFETY: the descriptor is the open socket's; the message points at
    // `buf` and `control`, which live through the call, with their sizes.
    let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, flags) };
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

/// How long the receiver of a broken connection has to hand over what came
/// before it is made to end.
const PATIENCE: std::time::Duration = std::time::Duration::from_millis(100);

/// Writes what the guest queues; shuts the sending down when the guest
/// does, and closes the connection after the guest closes the stream.
fn send(stream: &Stream, mut socket: TcpStream) {
    let mut shut = false;
    loop {
        match stream.wait_to_send(shut) {
            // They count until the write returns, whole: so long this copy of
            // them takes memory, though the host's socket has some already.
            Sending::Bytes(bytes) => {
                let sent = socket.write_all(&bytes);
                drop(bytes);
                stream.driver_holds(0);
                if let Err(e) = sent {
                    // The receiver may have bytes that came before, which a
                    // shutdown of both ways drops on some hosts. Then nobody
                    // reads what the host would still take while the guest
                    // keeps the socket, and a receiver that waits for more
                    // hears of nothing else, or on Windows looks for itself.
                    let _ = socket.shutdown(Shutdown::Write);
                    stream.breaks(errno_from_net(&e), PATIENCE);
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

    fn until(mut what: impl FnMut() -> bool) {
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
        fn take(&self, _: usize) -> bool {
            false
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
        fn room(&self) -> usize {
            0
        }
        fn starved(&self, _: std::sync::Weak<Stream>, _: usize) {}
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

    /// A limit of so many bytes, and the most that counted.
    struct Limit(usize, Full);
    impl crate::net::Memory for Limit {
        fn take(&self, bytes: usize) -> bool {
            use std::sync::atomic::Ordering::SeqCst;
            let fits = |used: usize| (used + bytes <= self.0).then_some(used + bytes);
            let Ok(used) = self.1.used.try_update(SeqCst, SeqCst, fits) else {
                return false;
            };
            self.1.most.fetch_max(used + bytes, SeqCst);
            true
        }
        fn take_past(&self, bytes: usize) {
            self.1.take_past(bytes);
        }
        fn give(&self, bytes: usize) {
            self.1.give(bytes);
        }
        fn room(&self) -> usize {
            self.0
                .saturating_sub(self.1.used.load(std::sync::atomic::Ordering::SeqCst))
        }
        fn starved(&self, _: std::sync::Weak<Stream>, _: usize) {}
    }
    /// Once no more comes, a connection still open keeps no memory for more,
    /// neither counted nor in storage; nor does one that waits at the limit
    /// keep storage it does not need.
    #[test]
    fn a_quiet_connection_keeps_no_memory() {
        use std::sync::atomic::Ordering::SeqCst;
        let memory = Arc::new(Limit(100 * FIRST, Full::default()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let limit = Arc::clone(&memory) as Arc<dyn crate::net::Memory>;
        let stream = connect(listener.local_addr().unwrap(), Some(limit)).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.write_all(&[7; 2 * PIECE]).unwrap();
        until(|| stream.queued().0 == 2 * PIECE);
        // How the bytes come decides how far the storage grew.
        until(|| memory.1.used.load(SeqCst) == stream.storage());
        assert!((2 * PIECE..=4 * PIECE).contains(&stream.storage()));
        assert_eq!(stream.read(&mut [0; 2 * PIECE], false), Ok(2 * PIECE));
        until(|| memory.1.used.load(SeqCst) == 0);
        until(|| stream.storage() == 0);
        // One that sent a little, too.
        assert_eq!(stream.write(b"x"), Ok(1));
        until(|| memory.1.used.load(SeqCst) == 0);
        // Read long after it came, too.
        peer.write_all(&[7; 2 * PIECE]).unwrap();
        until(|| stream.queued().0 == 2 * PIECE);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(stream.read(&mut [0; 2 * PIECE], false), Ok(2 * PIECE));
        assert!(stream.storage() == 0);
        // With others taking what was left.
        assert!(crate::net::Memory::take(&*memory, 100 * FIRST - 4 * PIECE));
        let sender = std::thread::spawn(move || {
            peer.write_all(&[7; 400_000]).unwrap();
            peer
        });
        until(|| stream.queued().0 >= 3 * PIECE);
        crate::net::Memory::take_past(&*memory, 4 * PIECE);
        assert!(stream.read(&mut [0; 3 * PIECE - 1], false).is_ok());
        until(|| {
            let waits = stream.queued().0;
            waits >= FIRST && stream.storage() <= 8 * waits
        });
        let mut rest = [0; PIECE];
        let mut quiet = Instant::now();
        while quiet.elapsed() < Duration::from_millis(100) {
            if stream.read(&mut rest, false).is_ok() {
                quiet = Instant::now();
            }
        }
        drop(sender.join().unwrap());
    }

    /// A receiver that finds more than fits already there, with the limit
    /// full, a page left, and about as much as its short reads and its pieces
    /// ask for: neither goes past the limit by more than the first bytes, and
    /// all comes as it is read.
    #[test]
    fn neither_a_short_read_nor_a_piece_passes_the_limit_by_more_than_the_first_bytes() {
        use crate::net::{Memory, PAGE};
        use std::sync::atomic::Ordering::SeqCst;
        const MAX: usize = 100 * FIRST;
        let near = |bytes| [bytes - PAGE, bytes, bytes + PAGE];
        for left in [&[0, PAGE][..], &near(FIRST), &near(PIECE), &near(2 * PIECE)].concat() {
            let memory = Arc::new(Limit(MAX, Full::default()));
            assert!(memory.take(MAX - left));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            let sender = std::thread::spawn(move || peer.write_all(&vec![7; 400_000]).unwrap());
            std::thread::sleep(Duration::from_millis(20));
            let stream = Stream::new(socket.peer_addr().unwrap());
            stream.set_host_memory(Arc::clone(&memory) as Arc<dyn Memory>);
            stream.connected(None);
            let receiver = {
                let stream = Arc::clone(&stream);
                std::thread::spawn(move || receive(&stream, socket))
            };
            // Nobody reads: it stops with the limit reached.
            until(|| stream.queued().0 >= left.max(FIRST));
            std::thread::sleep(Duration::from_millis(20));
            assert!(stream.queued().0 <= left + FIRST, "{left}");
            let mut rest = 400_000;
            let mut buf = vec![0; 100_000];
            until(|| {
                rest -= stream.read(&mut buf, false).unwrap_or(0);
                rest == 0
            });
            sender.join().unwrap();
            receiver.join().unwrap();
            let most = memory.1.most.load(SeqCst);
            assert!(most <= MAX + FIRST, "{left}: {}", most - MAX);
            assert_eq!(memory.1.used.load(SeqCst), MAX - left, "{left}");
        }
    }

    /// Connections that all begin to read while the limit has room, whose
    /// peers then send at once more than fits: nobody reads, and each goes
    /// past the limit by its first bytes at most, the rest waiting at the
    /// host; and all of it comes as it is read.
    #[test]
    fn many_peers_that_send_at_once_pass_the_limit_by_the_first_bytes_at_most() {
        use std::sync::atomic::Ordering::SeqCst;
        const MANY: usize = 8;
        for max in [0, FIRST, 6 * FIRST] {
            let memory = Arc::new(Limit(max, Full::default()));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut streams = Vec::new();
            let mut peers = Vec::new();
            for _ in 0..MANY {
                let limit = Arc::clone(&memory) as Arc<dyn crate::net::Memory>;
                streams.push(connect(listener.local_addr().unwrap(), Some(limit)).unwrap());
                peers.push(listener.accept().unwrap().0);
            }
            until(|| streams.iter().all(|stream| stream.phase() == Phase::Open));
            std::thread::sleep(Duration::from_millis(50));
            assert_eq!(memory.1.used.load(SeqCst), 0, "idle");
            let senders: Vec<_> = peers
                .into_iter()
                .map(|mut peer| {
                    std::thread::spawn(move || peer.write_all(&vec![7; 300_000]).unwrap())
                })
                .collect();
            until(|| streams.iter().all(|stream| stream.queued().0 >= FIRST));
            std::thread::sleep(Duration::from_millis(100));
            let queued: usize = streams.iter().map(|stream| stream.queued().0).sum();
            assert!(queued <= max + MANY * FIRST, "{max}: {queued}");
            let mut left = [300_000; MANY];
            let mut buf = vec![0; 100_000];
            until(|| {
                for (stream, left) in streams.iter().zip(&mut left) {
                    *left -= stream.read(&mut buf, false).unwrap_or(0);
                }
                left == [0; MANY]
            });
            for sender in senders {
                sender.join().unwrap();
            }
            let most = memory.1.most.load(SeqCst);
            assert!(most <= max + MANY * FIRST, "{max}: {most}");
            until(|| memory.1.used.load(SeqCst) == 0);
        }
    }

    /// How a peer ends: its side alone, the whole connection, or with a
    /// reset.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Ending {
        Half,
        Close,
        Reset,
    }
    /// Every ending behind every amount a stream may hold when it stops to
    /// read, without a limit, far below one, up to one and past one. With
    /// nobody reading, the ending is told as soon as the stream has all that
    /// came before it; behind more than it may take, once the guest has read
    /// that. All that came is read first, and then nothing counts.
    #[test]
    fn every_ending_is_told_behind_all_that_came_and_without_a_reader() {
        use std::sync::atomic::Ordering::SeqCst;
        const ROOM: usize = 3 * FIRST;
        let limits = [
            ("none", None),
            ("ample", Some(1000 * FIRST)),
            ("just", Some(FIRST)),
            ("past", Some(0)),
        ];
        let around = |bytes: usize| [bytes - 1, bytes, bytes + 1];
        let amounts = [&[0, 1][..], &around(FIRST), &around(ROOM)].concat();
        let mut cases = Vec::new();
        for (name, max) in limits {
            for &sent in &amounts {
                for ending in [Ending::Half, Ending::Close, Ending::Reset] {
                    cases.push((name, max, sent, ending));
                }
            }
        }
        let run = |(name, max, sent, ending): (&str, Option<usize>, usize, Ending)| {
            let case = format!("{name} {sent} {ending:?}");
            let until = |what: &str, done: &mut dyn FnMut() -> bool| {
                let start = Instant::now();
                while !done() {
                    assert!(start.elapsed().as_secs() < 10, "{case}: no {what}");
                    std::thread::sleep(Duration::from_millis(1));
                }
            };
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let socket = TcpStream::connect(address).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            if ending == Ending::Reset {
                // Closed with a byte unread, the peer resets.
                (&socket).write_all(b"x").unwrap();
                assert_eq!(peer.peek(&mut [0]).unwrap(), 1);
            }
            let stream = Stream::new(address);
            stream.set_limits(crate::net::BUFFER, ROOM);
            let memory = max.map(|max| Arc::new(Limit(max, Full::default())));
            if let Some(memory) = &memory {
                stream.set_host_memory(Arc::clone(memory) as Arc<dyn crate::net::Memory>);
            }
            stream.connected(None);
            let receiver = {
                let stream = Arc::clone(&stream);
                std::thread::spawn(move || receive(&stream, socket))
            };
            // What it takes with nobody reading.
            let takes = sent.min(max.map_or(ROOM, |max| ROOM.min(max.max(FIRST))));
            let bytes: Vec<u8> = (0..sent).map(|i| (i % 251) as u8).collect();
            peer.write_all(&bytes).unwrap();
            until("bytes", &mut || stream.queued().0 >= takes);
            let half = (ending == Ending::Half).then(|| peer.shutdown(Shutdown::Write).unwrap());
            let peer = half.map(|()| peer);
            if sent <= takes {
                until("ending", &mut || stream.readiness().read_closed);
            } else {
                std::thread::sleep(Duration::from_millis(20));
                // At the limit exactly, a read may be under way.
                assert!(stream.queued().0 <= takes + FIRST, "{case}");
            }
            let mut got = Vec::new();
            let mut buf = vec![0; 1000];
            let mut last = Ok(0);
            until("last read", &mut || {
                loop {
                    let told = stream.readiness();
                    last = stream.read(&mut buf, false);
                    // What tells of an end or a failure is never early.
                    assert!(!told.read_closed || last != Err(Errno::EAGAIN), "{case}");
                    let Ok(n @ 1..) = last else { break };
                    got.extend_from_slice(&buf[..n]);
                }
                last != Err(Errno::EAGAIN)
            });
            let reset = ending == Ending::Reset;
            assert_eq!(last, if reset { Err(Errno(104)) } else { Ok(0) }, "{case}");
            // A host may drop with a reset what it had not handed out.
            assert!(
                got == bytes || reset && got.len() >= takes && bytes.starts_with(&got),
                "{case}"
            );
            assert_eq!(stream.phase() == Phase::Failed(Errno(104)), reset, "{case}");
            receiver.join().unwrap();
            if let Some(memory) = memory {
                assert_eq!(
                    (memory.1.used.load(SeqCst), stream.storage()),
                    (0, 0),
                    "{case}"
                );
                let most = memory.1.most.load(SeqCst);
                assert!(most <= max.unwrap_or(0) + FIRST, "{case}: {most}");
            }
            drop(peer);
        };
        std::thread::scope(|scope| {
            for some in cases.chunks(cases.len().div_ceil(8)) {
                scope.spawn(move || some.iter().copied().for_each(run));
            }
        });
    }

    /// A connection its sender finds broken gives the guest all that came
    /// before, as far as that may count, and only then tells the error; and
    /// its receiver ends, though the peer does nothing and the guest neither
    /// reads nor closes.
    #[test]
    fn a_failed_send_comes_behind_what_came_and_ends_the_receiver() {
        use std::sync::atomic::Ordering::SeqCst;
        for max in [None, Some(crate::net::PAGE), Some(100 * FIRST)] {
            for came in [0, 1, FIRST, FIRST + 1, 3 * FIRST] {
                for shut in [false, true] {
                    let case = format!("{max:?} {came} {shut}");
                    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                    let address = listener.local_addr().unwrap();
                    let socket = TcpStream::connect(address).unwrap();
                    let (mut peer, _) = listener.accept().unwrap();
                    let stream = Stream::new(address);
                    let memory = max.map(|max| Arc::new(Limit(max, Full::default())));
                    if let Some(memory) = &memory {
                        stream.set_host_memory(Arc::clone(memory) as Arc<dyn crate::net::Memory>);
                    }
                    stream.connected(None);
                    // Queued before what comes fills the limit.
                    stream.write(b"x").unwrap();
                    let bytes: Vec<u8> = (0..came).map(|i| (i % 251) as u8).collect();
                    peer.write_all(&bytes).unwrap();
                    let receiver = {
                        let (reads, reader) = (Arc::clone(&stream), socket.try_clone().unwrap());
                        std::thread::spawn(move || receive(&reads, reader))
                    };
                    let takes = if max == Some(crate::net::PAGE) {
                        came.min(FIRST)
                    } else {
                        came
                    };
                    until(|| stream.queued().0 >= takes);
                    if shut {
                        // The peer's end came before the failure.
                        peer.shutdown(Shutdown::Write).unwrap();
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    // As the driver keeps one while the guest has the socket.
                    let kept = socket.try_clone().unwrap();
                    // Its writes fail from here on, and nothing else does.
                    socket.shutdown(Shutdown::Write).unwrap();
                    let error = errno_from_net(&(&socket).write(b"x").unwrap_err());
                    let sender = {
                        let stream = Arc::clone(&stream);
                        std::thread::spawn(move || send(&stream, socket))
                    };
                    for thread in [receiver, sender] {
                        until(|| thread.is_finished());
                        thread.join().unwrap();
                    }
                    // The host takes nothing more for it.
                    kept.set_nonblocking(true).unwrap();
                    let left = loop {
                        match (&kept).read(&mut [0; 4096]) {
                            Ok(1..) => {}
                            left => break left,
                        }
                    };
                    assert!(
                        !matches!(&left, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
                        "{case}"
                    );
                    assert_eq!(stream.phase(), Phase::Failed(error), "{case}");
                    let ready = stream.readiness();
                    assert!(
                        ready.failed && ready.readable && ready.read_closed,
                        "{case}"
                    );
                    let mut buf = vec![0; came + 1];
                    let mut got = 0;
                    let last = loop {
                        match stream.read(&mut buf[got..], false) {
                            Ok(n @ 1..) => got += n,
                            last => break last,
                        }
                    };
                    assert_eq!((got, last), (takes, Err(error)), "{case}");
                    assert_eq!(buf[..got], bytes[..got], "{case}");
                    if let Some(memory) = memory {
                        assert_eq!(memory.1.used.load(SeqCst), 0, "{case}");
                    }
                    drop(peer);
                }
            }
        }
    }
    /// Until its receiver has ended, nothing tells of a failed send.
    #[test]
    fn a_failure_is_told_once_a_read_gives_it() {
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        stream.set_host_memory(Arc::new(Full::default()));
        stream.connected(None);
        stream.breaks(Errno(104), Duration::ZERO);
        let ready = stream.readiness();
        assert!(!ready.failed && !ready.read_closed && !ready.readable);
        assert_eq!(stream.read(&mut [0; 9], false), Err(Errno::EAGAIN));
        // Nor does a write that nothing would send succeed, or end a process
        // for want of memory.
        assert!(!ready.writable);
        assert_eq!(stream.write(b"x"), Err(Errno::EAGAIN));
        stream.receive_all(&[8; 3], 0, None);
        stream.receiver_ends(Ok(true));
        assert!(stream.readiness().writable);
        assert_eq!(stream.write(b"x"), Err(Errno(104)));
        assert!(stream.readiness().failed);
        assert_eq!(stream.read(&mut [0; 9], false), Ok(3));
        assert_eq!(stream.read(&mut [0; 9], false), Err(Errno(104)));
    }

    /// A reset that came before the receiver reads, behind some bytes: a
    /// read that does not wait hears of it, and only once.
    #[test]
    fn a_reset_behind_the_first_bytes_is_no_clean_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let socket = TcpStream::connect(address).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        (&socket).write_all(b"x").unwrap();
        assert_eq!(peer.peek(&mut [0]).unwrap(), 1);
        peer.write_all(&[7; FIRST]).unwrap();
        drop(peer);
        std::thread::sleep(Duration::from_millis(50));
        let stream = Stream::new(address);
        stream.set_host_memory(Arc::new(Limit(100 * FIRST, Full::default())));
        stream.connected(None);
        receive(&stream, socket);
        assert_eq!(stream.phase(), Phase::Failed(Errno(104)));
        // A host may drop what was there with the reset.
        assert!([0, FIRST].contains(&stream.queued().0));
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
            fn room(&self) -> usize {
                usize::MAX
            }
            fn starved(&self, _: std::sync::Weak<Stream>, _: usize) {}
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
        stream.set_host_memory(memory);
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
