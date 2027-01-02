//! Outbound TCP streams and name lookups that a host drives for the guest.
//!
//! The kernel never waits on the host network. It reads, writes and polls
//! a [`Stream`], whose buffers a host driver fills and drains on its own
//! (threads natively, the JavaScript event loop in WebAssembly), and asks a
//! [`Lookup`] whether its answer has come. Both call the kernel's waker
//! whenever the driver changes them.
use core::net::{IpAddr, SocketAddr};
use paludarium_types::Errno;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

/// The most bytes a stream holds in each direction before reads wait for
/// the guest (receiving) or writes wait for the host (sending), unless the
/// kernel sets other limits ([`Stream::set_limits`]).
pub const BUFFER: usize = 256 * 1024;

/// `ENETUNREACH`: what a host without a network answers.
pub const UNREACHABLE: Errno = Errno(101);

/// What the kernel asks of the driver of a [`Stream`].
pub trait Driver: Send + Sync {
    /// The kernel changed the stream: bytes to send, room to receive, a
    /// shutdown or the close.
    fn kick(&self);
    /// `TCP_NODELAY` turned on or off.
    fn set_nodelay(&self, _on: bool) {}
}

/// The bytes in a page, whole ones of which a stream's bytes count as.
pub(crate) const PAGE: usize = 4096;
/// What a stream may hold of the bytes received, however full the limit is,
/// and the most a native driver reads at once under a limit without memory
/// kept for that. So however many bytes come at once, each stream goes past
/// the limit by no more ([`State::keep`]).
pub(crate) const FIRST: usize = 4 * PAGE;
/// The most bytes a stream takes from the host at a time.
pub(crate) const PIECE: usize = 64 * 1024;

/// With so much room left at the limit a stream keeps its storage while bytes
/// go on coming ([`State::flowing`]); with less it gives it back as it is
/// read.
#[cfg(not(target_arch = "wasm32"))]
const AMPLE: usize = 16 * PIECE;

/// What limits the memory the streams of a session hold together
/// ([`Stream::set_memory`]).
pub trait Memory: Send + Sync {
    /// Counts `bytes` more, unless they do not fit; whether they did. Not
    /// even none do once more counts than the limit.
    fn take(&self, bytes: usize) -> bool;
    /// Counts `bytes` more, past the limit if need be.
    fn take_past(&self, bytes: usize);
    /// Counts `bytes` no more.
    fn give(&self, bytes: usize);
    /// How many bytes more fit.
    fn room(&self) -> usize;
    /// `stream` could not take what came for it: its driver is to be
    /// kicked ([`Stream::relieve`]) once no more counts than the limit and
    /// `need` bytes more fit, whoever gave memory back. What was before this
    /// call is the caller's to find: it tries again.
    fn starved(&self, stream: Weak<Stream>, need: usize);
}

/// Where a stream's connection stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Connecting,
    Open,
    /// The connection could not be made, or broke, with this error.
    Failed(Errno),
}

/// What a driver changed in a [`Stream`], as its waker is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The connection opened.
    Connected,
    /// The connection could not be made, or broke.
    Failed,
    /// Bytes arrived.
    Received,
    /// Bytes arrived, the first of them at this time on the host's
    /// monotonic clock, before the emulator took them in
    /// ([`Stream::receive_arrived`]).
    ReceivedAt(u64),
    /// The peer ended its side.
    Ended,
    /// Queued bytes left for the host, freeing room.
    Sent,
    /// Fewer of the queued bytes wait to go out, though the peer has not
    /// taken them yet ([`Stream::went_out`]).
    Out,
}

/// What [`Stream::readiness`] finds: what a read or write would do now and
/// how often bytes have arrived and left, for edge-triggered waits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Readiness {
    /// A read would not wait: bytes, the end of input or an error.
    pub readable: bool,
    /// A write would not wait: room, or an error.
    pub writable: bool,
    /// The peer has ended its side, or the connection failed.
    pub read_closed: bool,
    /// The guest has shut its sending down or closed the stream.
    pub write_closed: bool,
    /// The connection failed.
    pub failed: bool,
    pub arrivals: u64,
    pub departures: u64,
}

/// Where the connection stands, whole: each change is made under one hold of
/// the state's lock, and what a call finds follows from this alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Life {
    Connecting,
    Open,
    /// Its sender found it broken by this error. The receiver still hands
    /// over what came, and the guest hears of nothing yet: no write finds
    /// room, and a read finds the bytes there are or waits.
    #[cfg_attr(
        target_arch = "wasm32",
        expect(dead_code, reason = "the relay's driver has no sender of its own")
    )]
    Breaking(Errno),
    /// It could not be made, or broke, and the guest hears of it.
    Failed(Errno),
}

struct State {
    life: Life,
    local: Option<SocketAddr>,
    received: VecDeque<u8>,
    received_end: bool,
    /// The most that the storage of the bytes received counts, once some
    /// came along with a failure ([`Stream::fail_behind`]).
    most: Option<usize>,
    sending: VecDeque<u8>,
    /// How many bytes were ever queued to send.
    queued_in_all: u64,
    /// The most bytes `received` and `sending` hold.
    receive_limit: usize,
    send_limit: usize,
    /// The window the sender last heard of ([`Stream::advertise`]), the
    /// bytes received when it heard it, and all the bytes received.
    told: usize,
    told_at: u64,
    came: u64,
    /// The receive window's scale, and the size of the segments that come.
    scale: u8,
    segment: usize,
    /// How many bytes a reader waits for ([`Stream::set_low`]): 1 but for a
    /// connection of the loopback whose guest set more. And the most bytes
    /// that came at once.
    low: usize,
    largest: usize,
    /// `tcp_shrink_window` of the connection's network namespace.
    shrink: Option<Arc<AtomicBool>>,
    send_shut: bool,
    closed: bool,
    arrivals: u64,
    departures: u64,
    /// When the last received bytes came, which all those unread take, as
    /// Linux's `tcp_try_coalesce` gives a segment joined to the unread one
    /// before it its time.
    stamp: Option<u64>,
    /// What limits the memory it holds, and what it counts there: whole
    /// pages of the bytes received and of those to send. A received byte
    /// counts from when a native driver has it from the host, or the stream
    /// has it from another, until the guest has read it, and one to send from
    /// the guest's write until the host's socket has it, or the other driver
    /// took it. `kept` is for what the driver may read at once. With
    /// `whole`, as for a connection to the host, the storage of both queues
    /// counts, not only what they hold ([`Stream::set_host_memory`]).
    memory: Option<Arc<dyn Memory>>,
    held: usize,
    kept: usize,
    whole: bool,
    /// The bytes of those to send its driver took and its host's socket has
    /// not taken yet.
    with_driver: usize,
    /// Its driver could not give it what came for want of memory: of so
    /// many bytes, or with 0 of a limit no longer passed.
    starved: Option<usize>,
    /// Bytes go on coming, for which the storage of those received is kept
    /// when they are read, and goes on counting: to give it back and take it
    /// again for each piece takes longer than to read the piece. Its driver
    /// says when no more came for a while ([`Stream::quiet`]).
    flowing: bool,
}

type Waker = Arc<dyn Fn() + Send + Sync>;
type StreamWaker = Arc<dyn Fn(Event) + Send + Sync>;
/// The real time, in nanoseconds since the epoch, that stamps what comes.
pub type Clock = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// A TCP connection the guest opened: its phase, addresses and buffers.
pub struct Stream {
    this: Weak<Stream>,
    peer: SocketAddr,
    state: Mutex<State>,
    waker: Mutex<Option<StreamWaker>>,
    driver: Mutex<Option<Arc<dyn Driver>>>,
    clock: Mutex<Option<Clock>>,
    /// Whether the driver may place bytes at the time the host's network
    /// stack got them ([`Self::set_arrival_times`]).
    arrival_times: AtomicBool,
    /// Native drivers wait on this with the state lock.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) signal: std::sync::Condvar,
}

impl State {
    /// What is left of the window the sender last heard of.
    fn window_left(&self) -> usize {
        let end = self.told_at + self.told as u64;
        usize::try_from(end.saturating_sub(self.came)).unwrap_or(usize::MAX)
    }
    /// Whether no more can come before a read: the buffer is full, or the
    /// window a sender was told has no more than a segment left, by the
    /// largest that came and at least 536 bytes.
    fn stopped(&self) -> bool {
        self.received.len() >= self.receive_limit
            || (self.segment != BUFFER && self.window_left() <= self.largest.max(536))
    }
    /// Whether a reader that passes over `skip` bytes need wait no more:
    /// as many as it waits for are there ([`Stream::set_low`]), or some
    /// are and no more can come before a read, or the input ended or the
    /// connection failed.
    fn heard(&self, skip: usize) -> bool {
        let n = self.received.len();
        self.received_end
            || matches!(self.life, Life::Failed(_))
            || (n > skip && (n - skip >= self.low || self.stopped()))
    }
    /// The window to offer now, as Linux chooses it. While less than half
    /// the buffer is free, the free room is cut to the scale's steps, and
    /// none is offered if that is less than a segment or than a sixteenth
    /// of the buffer. With a scale the window is the room rounded up to a
    /// step; without one, whole segments of it, unless the window last
    /// offered is within a segment of the room, or a segment fills the
    /// buffer and half of it more is free.
    fn choose(&self) -> usize {
        let full = self.receive_limit;
        let mut room = full.saturating_sub(self.received.len());
        let segment = self.segment.min(full);
        if segment == 0 {
            return 0;
        }
        let step = 1usize << self.scale;
        if room < full / 2 {
            room -= room % step;
            if room < full / 16 || room < segment {
                return 0;
            }
        }
        if self.scale > 0 {
            return room.next_multiple_of(step);
        }
        let last = self.told;
        if last + segment <= room || last > room {
            room - room % segment
        } else if segment == full && room > last + full / 2 {
            room
        } else {
            last
        }
    }
}
impl State {
    /// The window to offer with `tcp_shrink_window` on: the free room cut
    /// to the scale's steps, and none while less than half the buffer is
    /// free and that is less than a segment, a sixteenth of the buffer, or
    /// a step. It may end before the one offered before.
    fn shrunk(&self) -> usize {
        let full = self.receive_limit;
        let segment = self.segment.min(full);
        if segment == 0 {
            return 0;
        }
        let step = 1usize << self.scale;
        let mut room = full.saturating_sub(self.received.len());
        room -= room % step;
        if room < full / 2 && (room < full / 16 || room < segment || room < step) {
            return 0;
        }
        room
    }
}
/// Gives back the storage `queue` has far more of than what it holds needs:
/// all past a page of an empty one, and past twice what is held where that
/// is less than a quarter of it. Its bytes are counted as what it holds, so
/// what it keeps besides is no more than a few times that.
pub fn fit<T>(queue: &mut VecDeque<T>) {
    let page = PAGE / size_of::<T>().max(1);
    if queue.capacity() <= page {
        return;
    }
    if queue.is_empty() {
        *queue = VecDeque::new();
    } else if queue.capacity() / 4 > queue.len().max(page) {
        queue.shrink_to(2 * queue.len().max(page));
    }
}
/// The whole pages `queue` takes.
fn storage(queue: &VecDeque<u8>) -> usize {
    pages(queue.capacity())
}
/// `bytes` in whole pages.
const fn pages(bytes: usize) -> usize {
    bytes.div_ceil(PAGE) * PAGE
}
impl State {
    /// What it counts of its memory with `received` bytes more to read and
    /// `sending` more to send.
    fn counts(&self, received: usize, sending: usize) -> usize {
        if self.whole {
            return storage(&self.received).min(self.most.unwrap_or(usize::MAX))
                + pages(self.kept + received)
                + storage(&self.sending)
                + pages(self.with_driver + sending);
        }
        pages(self.received.len() + self.kept + received)
            + pages(self.sending.len() + self.with_driver + sending)
    }
    /// Counts what it holds now, more or less than before, past the limit if
    /// need be: bytes that went, or that came from where they counted.
    fn recount(&mut self) {
        let Some(memory) = &self.memory else { return };
        if self.whole && !self.flowing && self.received.is_empty() {
            self.received = VecDeque::new();
        } else if !self.flowing {
            fit(&mut self.received);
        }
        if self.whole && self.sending.is_empty() {
            self.sending = VecDeque::new();
        } else {
            fit(&mut self.sending);
        }
        let now = self.counts(0, 0);
        if now < self.held {
            memory.give(self.held - now);
        } else if now > self.held {
            memory.take_past(now - self.held);
        }
        self.held = now;
    }
    /// Counts `received` bytes more to read and `sending` more to send, if
    /// they fit.
    fn fits(&mut self, received: usize, sending: usize) -> bool {
        let Some(memory) = &self.memory else {
            return true;
        };
        let now = self.counts(received, sending);
        let more = now.saturating_sub(self.held);
        if more > 0 {
            if !memory.take(more) {
                return false;
            }
            self.held = now;
        }
        true
    }
    /// What the guest hears of [`Self::life`].
    fn phase(&self) -> Phase {
        match self.life {
            Life::Connecting => Phase::Connecting,
            Life::Open | Life::Breaking(_) => Phase::Open,
            Life::Failed(error) => Phase::Failed(error),
        }
    }
    /// The guest is to hear of `error`; whether it had not heard of one.
    fn fails(&mut self, error: Errno) -> bool {
        if matches!(self.life, Life::Failed(_)) {
            return false;
        }
        self.life = Life::Failed(if error == Errno::EAGAIN {
            Errno(105)
        } else {
            error
        });
        self.kept = 0;
        self.flowing = false;
        self.sending.clear();
        self.recount();
        self.arrivals += 1;
        self.departures += 1;
        true
    }
    /// The guest is to hear of the end of what comes.
    fn ends(&mut self) {
        self.kept = 0;
        self.flowing = false;
        self.recount();
        self.received_end = true;
        self.arrivals += 1;
        self.departures += 1;
    }
    /// Has the storage of the bytes received, where that counts, take `n`
    /// more: twice what it had where that fits, so that not each piece moves
    /// those before it, and else the pages it needs.
    fn grow(&mut self, n: usize) {
        let len = self.received.len();
        let need = pages(len + n);
        if !self.whole || len + n <= self.received.capacity() {
            return;
        }
        let twice = pages((2 * self.received.capacity()).min(self.receive_limit));
        if let Some(memory) = self.memory.as_ref().filter(|_| twice > need) {
            let now = self.counts(0, 0) - storage(&self.received) + twice;
            let more = now.saturating_sub(self.held);
            if more == 0 || memory.take(more) {
                self.held += more;
                self.received.reserve_exact(twice - len);
                return;
            }
        }
        self.received.reserve_exact(need - len);
    }
    /// Has the storage of the bytes to send take `n` more, if that fits:
    /// twice what it had, or else the pages it needs.
    fn grow_to_send(&mut self, n: usize) -> bool {
        let len = self.sending.len();
        if !self.whole || len + n <= self.sending.capacity() {
            return self.fits(0, if self.whole { 0 } else { n });
        }
        let Some(memory) = self.memory.clone() else {
            return true;
        };
        let need = pages(len + n);
        let twice = pages((2 * self.sending.capacity()).min(self.send_limit)).max(need);
        let more = |size: usize, s: &Self| {
            let now = s.counts(0, 0) - storage(&s.sending) + size;
            now.saturating_sub(s.held)
        };
        let size = if memory.take(more(twice, self)) {
            twice
        } else if memory.take(more(need, self)) || self.trim() && memory.take(more(need, self)) {
            need
        } else {
            return false;
        };
        self.held += more(size, self);
        self.sending.reserve_exact(size - len);
        true
    }
    /// Has the sender take up to `max` bytes, in a copy of its own that
    /// counts until it says they went. Near the limit the storage they
    /// leave is given back at once.
    #[cfg(not(target_arch = "wasm32"))]
    fn hand_to_sender(&mut self, max: usize) -> Vec<u8> {
        let n = max.min(self.sending.len());
        let bytes = self.sending.drain(..n).collect();
        self.with_driver += n;
        if self.whole && self.memory.as_ref().is_some_and(|m| m.room() < AMPLE) {
            self.sending.shrink_to(pages(self.sending.len()));
        }
        self.recount();
        self.departures += 1;
        bytes
    }
    /// Gives back the storage that counts with nothing in it, where that is
    /// so much that moving the bytes that stay is worth it; whether it did.
    fn trim(&mut self) -> bool {
        let len = self.received.len();
        self.flowing = false;
        if !self.whole || self.received.capacity() <= len + len / 2 + PAGE {
            return false;
        }
        self.received.shrink_to(pages(len));
        self.recount();
        true
    }
    /// Keeps memory for up to `want` bytes to come from the host, no more
    /// than the buffer has room for, and says for how many: fewer near the
    /// limit. At it a stream still takes what fills its [`FIRST`] bytes, which
    /// then counts past the limit, so that its reader always goes on,
    /// however it waits; with as much to read it takes none. The kernel
    /// never takes more from the host than counts.
    fn keep(&mut self, want: usize) -> usize {
        let room = self.receive_limit.saturating_sub(self.received.len());
        let want = want.min(room);
        if self.memory.is_none() {
            return want;
        }
        self.starved = None;
        if want <= self.kept {
            return want;
        }
        let before = self.kept;
        for piece in [PIECE, PIECE / 4, PAGE] {
            let piece = piece.min(want);
            if piece <= before {
                break;
            }
            self.kept = piece;
            if self.fits(0, 0) {
                return piece;
            }
        }
        self.kept = before;
        if before > 0 {
            return before;
        }
        // What the pages that count already have left, or the first.
        let waits = self.received.len();
        let first = (pages(waits).max(FIRST) - waits).min(want);
        if first > 0 {
            self.kept = first;
            self.recount();
            return first;
        }
        if want > 0 {
            self.starved = Some(PAGE);
        }
        0
    }
}
#[cfg(not(target_arch = "wasm32"))]
impl State {
    /// How many bytes its driver may read from the host now, which then count
    /// at once, past the limit if need be; 0 while it is to read none. It may
    /// start a read of so many and wait in it: nothing counts for one that
    /// waits, so an idle connection counts nothing. A read started at the
    /// limit fills the stream's [`FIRST`] bytes; one started below it is no
    /// longer than that, and others may take the room meanwhile. Either way
    /// it goes past the limit by that much at most, and its reader always
    /// goes on, however it waits.
    fn may_read(&mut self) -> usize {
        self.starved = None;
        let room = self.receive_limit.saturating_sub(self.received.len());
        let Some(memory) = self.memory.clone() else {
            return room;
        };
        if memory.take(0) || self.trim() && memory.take(0) {
            return room.min(FIRST);
        }
        let n = FIRST.saturating_sub(self.received.len()).min(room);
        if n == 0 && room > 0 {
            self.starved = Some(0);
        }
        n
    }
}
impl Drop for State {
    fn drop(&mut self) {
        if let Some(memory) = &self.memory {
            memory.give(self.held);
        }
    }
}
impl Stream {
    /// A stream connecting to `peer`, for a driver to take.
    #[must_use]
    pub fn new(peer: SocketAddr) -> Arc<Self> {
        Arc::new_cyclic(|this| Self {
            this: Weak::clone(this),
            peer,
            state: Mutex::new(State {
                life: Life::Connecting,
                local: None,
                received: VecDeque::new(),
                received_end: false,
                most: None,
                sending: VecDeque::new(),
                queued_in_all: 0,
                receive_limit: BUFFER,
                low: 1,
                largest: 0,
                send_limit: BUFFER,
                told: 0,
                told_at: 0,
                came: 0,
                scale: 0,
                segment: BUFFER,
                shrink: None,
                send_shut: false,
                closed: false,
                arrivals: 0,
                departures: 0,
                stamp: None,
                memory: None,
                held: 0,
                kept: 0,
                whole: false,
                with_driver: 0,
                starved: None,
                flowing: false,
            }),
            waker: Mutex::new(None),
            driver: Mutex::new(None),
            clock: Mutex::new(None),
            arrival_times: AtomicBool::new(false),
            #[cfg(not(target_arch = "wasm32"))]
            signal: std::sync::Condvar::new(),
        })
    }
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// The most bytes the stream holds to send and received, [`BUFFER`]
    /// each until set. A larger limit lets the guest write or the driver
    /// deliver more at once.
    pub fn set_limits(&self, send: usize, receive: usize) {
        {
            let mut s = self.lock();
            let waited = s.low > 1 && !s.heard(0);
            s.send_limit = send;
            s.receive_limit = receive;
            // A reader under a mark that a smaller buffer lets wait no
            // more: as an arrival, for an edge-triggered wait.
            s.arrivals += u64::from(waited && s.heard(0));
        }
        self.kick();
    }
    /// Counts the bytes it holds, both ways, in `memory`: a write that does
    /// not fit is `ENOMEM`, and bytes from the host wait there until they do.
    pub fn set_memory(&self, memory: Arc<dyn Memory>) {
        let mut s = self.lock();
        s.memory = Some(memory);
        s.recount();
    }
    /// [`Self::set_memory`] for a connection to the host, whose storage
    /// counts, also what of it holds nothing: this process has it.
    pub(crate) fn set_host_memory(&self, memory: Arc<dyn Memory>) {
        self.lock().whole = true;
        self.set_memory(memory);
    }
    /// There may be memory again for what its driver could not give it
    /// ([`Memory::starved`]).
    pub fn relieve(&self) {
        // A receiver that found no memory holds this until it waits.
        drop(self.lock());
        self.kick();
    }
    /// The driver the kernel tells of its changes.
    pub fn set_driver(&self, driver: Arc<dyn Driver>) {
        *self.driver.lock().unwrap_or_else(PoisonError::into_inner) = Some(driver);
    }
    /// What stamps the bytes as they come, which [`Self::read_stamped`]
    /// gives back. Bytes that came before it are stamped now, as the
    /// driver may deliver them as soon as the stream opens.
    pub fn set_clock(&self, clock: Clock) {
        *self.clock.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&clock));
        let mut s = self.lock();
        if s.stamp.is_none() && !s.received.is_empty() {
            s.stamp = clock();
        }
    }
    /// Lets the driver place bytes at the time the host's network stack got
    /// them, where it can tell ([`Self::receive_arrived`]): only where the
    /// guest's clocks run with the host's real time, which a test host's
    /// virtual clock does not ([`crate::Host::clocks_are_real`]). Until
    /// then, bytes are placed as the driver reads them.
    pub fn set_arrival_times(&self, on: bool) {
        self.arrival_times.store(on, Ordering::SeqCst);
    }
    /// Whether [`Self::set_arrival_times`] allowed arrival times.
    pub fn arrival_times(&self) -> bool {
        self.arrival_times.load(Ordering::SeqCst)
    }
    /// What the driver calls after each change it makes, with the change,
    /// until the stream is closed.
    pub fn set_waker(&self, waker: Arc<dyn Fn(Event) + Send + Sync>) {
        let mut kept = self.waker.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.lock().closed {
            *kept = Some(waker);
        }
    }
    fn wake(&self, event: Event) {
        #[cfg(not(target_arch = "wasm32"))]
        self.signal.notify_all();
        let waker = self
            .waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(waker) = waker {
            waker(event);
        }
    }
    fn kick(&self) {
        #[cfg(not(target_arch = "wasm32"))]
        self.signal.notify_all();
        let driver = self
            .driver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(driver) = driver {
            driver.kick();
        }
    }

    // The kernel's side.

    #[must_use]
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }
    #[must_use]
    pub fn phase(&self) -> Phase {
        self.lock().phase()
    }
    /// The host's address of the connection, once it is open.
    #[must_use]
    pub fn local(&self) -> Option<SocketAddr> {
        self.lock().local
    }
    /// Reads received bytes, keeping them with `peek`. `EAGAIN` while none
    /// have come; 0 at the end of input; the error of a failed connection.
    pub fn read(&self, buf: &mut [u8], peek: bool) -> Result<usize, Errno> {
        self.read_stamped(buf, peek).map(|(n, _)| n)
    }
    /// [`Self::read`], with the time the bytes read came, as Linux's
    /// `tcp_recvmsg` gives that of the segment it read from, even with an
    /// empty read; none at the end of input.
    pub fn read_stamped(&self, buf: &mut [u8], peek: bool) -> Result<(usize, Option<u64>), Errno> {
        self.read_from(0, buf, peek)
    }
    /// A peek that starts `from` bytes into what has come, with their
    /// time: `EAGAIN` while there is no more than that, as
    /// [`Self::read_stamped`] of nothing.
    pub fn peek_from(&self, from: usize, buf: &mut [u8]) -> Result<(usize, Option<u64>), Errno> {
        self.read_from(from, buf, true)
    }
    fn read_from(
        &self,
        from: usize,
        buf: &mut [u8],
        peek: bool,
    ) -> Result<(usize, Option<u64>), Errno> {
        let mut s = self.lock();
        if s.received.len() > from {
            let n = buf.len().min(s.received.len() - from);
            // In whole pieces: the queue's bytes lie in at most two.
            let (first, second) = s.received.as_slices();
            let skip = from.min(first.len());
            let (first, second) = (&first[skip..], &second[from - skip..]);
            let split = n.min(first.len());
            buf[..split].copy_from_slice(&first[..split]);
            buf[split..n].copy_from_slice(&second[..n - split]);
            let stamp = s.stamp;
            if !peek {
                s.received.drain(..n);
                s.recount();
                // A read tells the sender of the window it opens only once
                // that is at least twice what is left of the one it last
                // heard of, so that a slow reader does not open the window
                // a little at a time; until then the sender waits, or its
                // probe asks.
                let left = s.window_left();
                let grown = s.choose() >= left.saturating_mul(2);
                drop(s);
                if grown {
                    self.kick();
                }
            }
            return Ok((n, stamp));
        }
        match s.life {
            // Before the error of a failure since (`SOCK_DONE`).
            _ if s.received_end => Ok((0, None)),
            Life::Failed(e) => Err(e),
            _ => Err(Errno::EAGAIN),
        }
    }
    /// Queues bytes to send: `EAGAIN` while connecting or full, `EPIPE`
    /// once this side is shut down, the error of a failed connection,
    /// `ENOMEM` where its memory has no room for them ([`Self::set_memory`]).
    pub fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        self.write_ended(buf, |_| {}).map(|(n, _)| n)
    }
    /// [`Self::write`], which also gives where the bytes it queued end in
    /// all this stream has queued to send, as one write sees it however
    /// others go at once. `queued` hears how many it queued before the
    /// driver does, and so before the peer has any of them.
    pub fn write_ended(
        &self,
        buf: &[u8],
        queued: impl FnOnce(usize),
    ) -> Result<(usize, u64), Errno> {
        let mut s = self.lock();
        let room = Self::sendable(&s)?;
        if room == 0 && !buf.is_empty() {
            return Err(Errno::EAGAIN);
        }
        let n = buf.len().min(room);
        if !s.grow_to_send(n) {
            return Err(Errno::ENOMEM);
        }
        s.sending.extend(&buf[..n]);
        s.queued_in_all += n as u64;
        let end = s.queued_in_all;
        queued(n);
        drop(s);
        self.kick();
        Ok((n, end))
    }
    /// The room a write finds, or the error of one of any length.
    fn sendable(s: &State) -> Result<usize, Errno> {
        match s.life {
            Life::Failed(e) => Err(e),
            _ if s.send_shut || s.closed => Err(Errno::EPIPE),
            Life::Connecting => Err(Errno::EAGAIN),
            // Nothing sends them: a write waits for the error.
            Life::Breaking(_) => Ok(0),
            Life::Open => Ok(s.send_limit.saturating_sub(s.sending.len())),
        }
    }
    /// What a write looks at before its bytes ([`Self::write`]): `EAGAIN`
    /// when it would take none of them now, and its other errors.
    pub fn check_write(&self) -> Result<(), Errno> {
        match Self::sendable(&self.lock())? {
            0 => Err(Errno::EAGAIN),
            _ => Ok(()),
        }
    }
    /// Ends this side's sending once what is queued has gone.
    pub fn shutdown_write(&self) {
        self.lock().send_shut = true;
        self.kick();
    }
    /// Ends the guest's use of the stream; the driver sends what is queued
    /// and then closes the connection. The bytes received go, also those that
    /// come later: nobody will read them. Nobody hears of the connection from
    /// then on either.
    pub fn close(&self) {
        {
            let mut s = self.lock();
            s.closed = true;
            s.received = VecDeque::new();
            s.kept = 0;
            s.recount();
        }
        let waker = self
            .waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        // What it holds goes with no lock held.
        drop(waker);
        self.kick();
    }
    #[must_use]
    pub fn readiness(&self) -> Readiness {
        self.look().0
    }
    /// Its readiness and its phase, of one moment: a failure shows in both
    /// or in neither.
    #[must_use]
    pub fn look(&self) -> (Readiness, Phase) {
        let s = self.lock();
        let failed = matches!(s.life, Life::Failed(_));
        // A write takes any room, but the stream reads as writable only
        // once the room is at least half of what waits to be sent, as
        // Linux's `tcp_poll` asks (`sk_stream_is_writeable`): an
        // acknowledgement of a little does not wake a writer.
        let waits = s.sending.len();
        let room = s.send_limit.saturating_sub(waits);
        let ready = Readiness {
            readable: s.heard(0),
            writable: match s.life {
                Life::Connecting => false,
                Life::Open => s.send_shut || (room > 0 && room >= waits / 2),
                Life::Breaking(_) => s.send_shut,
                Life::Failed(_) => true,
            },
            read_closed: s.received_end || failed,
            write_closed: s.send_shut || s.closed,
            failed,
            arrivals: s.arrivals,
            departures: s.departures,
        };
        (ready, s.phase())
    }
    /// How many bytes a reader waits for.
    #[must_use]
    pub fn low(&self) -> usize {
        self.lock().low
    }
    /// Has a reader wait for `low` bytes, as Linux's `SO_RCVLOWAT` a TCP
    /// socket: fewer are not readable and wake no one ([`Self::unheard`]).
    /// Where the reader need not wait as it is set, that counts as an
    /// arrival, and the caller wakes its waiters: whether it is so.
    pub fn set_low(&self, low: usize) -> bool {
        let mut s = self.lock();
        s.low = low.max(1);
        let heard = s.heard(0);
        s.arrivals += u64::from(heard);
        heard
    }
    /// Whether bytes that came wake no one, being fewer than the reader
    /// waits for.
    #[must_use]
    pub fn unheard(&self) -> bool {
        let s = self.lock();
        s.low > 1 && !s.heard(0)
    }
    /// Whether a reader that passes over `skip` bytes need not wait.
    #[must_use]
    pub fn holds_past(&self, skip: usize) -> bool {
        self.lock().heard(skip)
    }
    /// Whether the bytes waiting to be read cannot come to be `count` before
    /// a read: they fill the buffer, its driver has no memory for more, or
    /// what is left of the window a sender was told takes fewer, and no more
    /// than a segment.
    #[must_use]
    pub fn full(&self, count: usize) -> bool {
        let s = self.lock();
        let n = s.received.len();
        s.starved.is_some()
            || n >= s.receive_limit
            || (s.stopped() && n.saturating_add(s.window_left()) < count)
    }
    /// The bytes waiting to be read and waiting to be sent.
    #[must_use]
    pub fn queued(&self) -> (usize, usize) {
        let s = self.lock();
        (s.received.len(), s.sending.len())
    }
    /// Passes `TCP_NODELAY` to the driver.
    pub fn set_nodelay(&self, on: bool) {
        let driver = self
            .driver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(driver) = driver {
            driver.set_nodelay(on);
        }
    }

    // The driver's side.

    /// The connection is open, from the host's address `local`.
    pub fn connected(&self, local: Option<SocketAddr>) {
        {
            let mut s = self.lock();
            if s.life != Life::Connecting {
                return;
            }
            s.life = Life::Open;
            s.local = local;
            s.departures += 1;
        }
        self.wake(Event::Connected);
    }
    /// The connection could not be made, or broke. `EAGAIN`, of a host that
    /// has no thread for it, is `ENOBUFS`, Linux's error of a connection it
    /// has no memory for: a call takes `EAGAIN` as one that is still to come,
    /// and would wait for good.
    pub fn fail(&self, error: Errno) {
        if self.lock().fails(error) {
            self.wake(Event::Failed);
        }
    }
    /// [`Self::fail`] for a driver that still has `rest`, which came before,
    /// as [`Self::receive_arrived`] has it. The stream takes all of it,
    /// though it be more than there is room for: a poll that shows the
    /// failure shows all there is to read, and nothing is left to wait for.
    /// What that adds does not count, or it could end the guest.
    pub fn fail_behind(&self, error: Errno, rest: &[u8], ago: u64, first: u64) {
        if self.put_in(Cow::Borrowed(rest), ago, Take::Rest) > 0 {
            self.wake(Event::ReceivedAt(first));
        }
        self.fail(error);
    }
    /// How many more received bytes the stream takes now.
    #[must_use]
    pub fn room(&self) -> usize {
        let s = self.lock();
        s.receive_limit.saturating_sub(s.received.len())
    }
    /// How many more received bytes a window may bring before what comes
    /// is dropped: the room, and less than a step of the window's scale
    /// past it, which a window rounded up to the steps may offer and
    /// Linux's memory has room for.
    #[must_use]
    pub fn room_rounded(&self) -> usize {
        let s = self.lock();
        let room = s.receive_limit.saturating_sub(s.received.len());
        room + (1 << s.scale) - 1
    }
    /// The window the sender is told, past the bytes received, for
    /// segments of `segment` bytes: see [`State::choose`]. It never ends
    /// before the one told before, though that may pass the free room
    /// after a smaller `SO_RCVBUF`; what then does not fit is dropped as
    /// it comes, for the sender to send again ([`Self::room_rounded`]). With `tcp_shrink_window` on and a scale, it is
    /// [`State::shrunk`] instead.
    pub fn advertise(&self, segment: usize) -> usize {
        let mut s = self.lock();
        s.segment = segment;
        let shrinks = s.scale > 0
            && s.shrink
                .as_ref()
                .is_some_and(|shrink| shrink.load(Ordering::SeqCst));
        let window = if shrinks {
            s.shrunk()
        } else {
            let left = s.window_left();
            let window = s.choose();
            if window < left {
                left.next_multiple_of(1 << s.scale)
            } else {
                window
            }
        };
        s.told = window;
        s.told_at = s.came;
        window
    }
    /// Sets the receive window's scale the connection's handshake offered.
    pub fn set_window_scale(&self, scale: u8) {
        self.lock().scale = scale.min(14);
    }
    /// Sets the switch, `tcp_shrink_window`, that lets the window shrink.
    pub fn set_shrink(&self, shrink: Arc<AtomicBool>) {
        self.lock().shrink = Some(shrink);
    }
    /// Bytes that came did not fit and were dropped: the window the sender
    /// heard of is forgotten, so the next is chosen afresh and none is
    /// kept for it, as Linux's acknowledgement then offers none
    /// (`ICSK_ACK_NOMEM`).
    pub fn refuse(&self) {
        let mut s = self.lock();
        s.told = 0;
        s.told_at = s.came;
    }
    /// Adds received bytes, stamped with the clock's time; returns how
    /// many fitted. Where its memory has no room for them ([`Self::set_memory`])
    /// it takes those that fill the pages it counts, and its [`FIRST`] bytes all
    /// the same, so that its reader always goes on.
    pub fn receive(&self, bytes: &[u8]) -> usize {
        self.receive_late(bytes, 0)
    }
    /// [`Self::receive`] of bytes that came `ago` nanoseconds before now.
    pub fn receive_late(&self, bytes: &[u8], ago: u64) -> usize {
        self.take_in(Cow::Borrowed(bytes), ago, Take::Memory)
    }
    /// [`Self::receive_late`] of bytes the first of which came to the host
    /// at `first` on its monotonic clock: their waiters are woken as at that
    /// time ([`Event::ReceivedAt`]).
    pub fn receive_arrived(&self, bytes: &[u8], ago: u64, first: u64) -> usize {
        let n = self.put_in(Cow::Borrowed(bytes), ago, Take::Memory);
        if n > 0 {
            self.wake(Event::ReceivedAt(first));
        }
        n
    }
    /// [`Self::receive_late`] of bytes a driver has already taken in for
    /// the stream, as the loopback's segments have: all of them, past the
    /// limit if need be, as Linux takes a segment that comes while nothing
    /// waits to be read (`sk_forced_mem_schedule`).
    pub fn receive_all_late(&self, bytes: Vec<u8>, ago: u64) -> usize {
        self.take_in(Cow::Owned(bytes), ago, Take::All)
    }
    fn take_in(&self, bytes: Cow<'_, [u8]>, ago: u64, take: Take) -> usize {
        let n = self.put_in(bytes, ago, take);
        if n > 0 {
            self.wake(Event::Received);
        }
        n
    }
    /// Adds what `take` says of `bytes`, stamped `ago` nanoseconds before
    /// now; wakes no one.
    fn put_in(&self, bytes: Cow<'_, [u8]>, ago: u64, take: Take) -> usize {
        let clock = self
            .clock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut s = self.lock();
        if s.closed {
            s.kept = 0;
            s.recount();
            return bytes.len();
        }
        let mut n = 0;
        if take == Take::All {
            n = bytes.len();
            s.kept = 0;
            s.grow(n);
            match bytes {
                Cow::Owned(bytes) if s.received.is_empty() => s.received = bytes.into(),
                bytes => s.received.extend(&bytes[..]),
            }
            s.recount();
        } else if take == Take::Rest {
            n = bytes.len();
            s.kept = 0;
            s.most = Some(storage(&s.received));
            s.received.reserve_exact(n);
            s.received.extend(&bytes[..]);
            s.recount();
        } else {
            // Piece by piece, as long as there is memory: the driver waits to
            // be kicked with what is left.
            let mut told = false;
            while n < bytes.len() {
                let kept = s.keep(bytes.len() - n);
                if kept > 0 {
                    s.kept = 0;
                    s.grow(kept);
                    s.received.extend(&bytes[n..n + kept]);
                    n += kept;
                    s.recount();
                } else if told || !self.starves(&s) {
                    break;
                } else {
                    told = true;
                }
            }
        }
        s.came += n as u64;
        s.largest = s.largest.max(n);
        if n > 0 {
            s.arrivals += 1;
            // Read under the lock, so a later delivery's time is the
            // one kept; a failed clock keeps the stamp there was.
            s.stamp = clock
                .and_then(|clock| clock())
                .map(|now| now.saturating_sub(ago))
                .or(s.stamp);
        }
        n
    }
    /// Tells its memory that it is `starved`, if it is, for what is given
    /// back from then on to kick its driver; whether it did.
    fn starves(&self, s: &State) -> bool {
        let Some((memory, need)) = s.memory.as_ref().zip(s.starved) else {
            return false;
        };
        memory.starved(Weak::clone(&self.this), need);
        true
    }
    /// The peer ended its side. It wakes every waiter, both ways, as
    /// Linux's `tcp_fin` wakes them with no key (`sk_state_change`): an
    /// edge-triggered wait for output alone hears it too.
    pub fn end(&self) {
        self.lock().ends();
        self.wake(Event::Ended);
    }
    /// The driver sent some of the queued bytes on, which stay queued until
    /// the peer takes them.
    pub fn went_out(&self) {
        let waker = self
            .waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(waker) = waker {
            waker(Event::Out);
        }
    }
    /// Takes up to `max` queued bytes to send, which count no more.
    pub fn take(&self, max: usize) -> Vec<u8> {
        self.take_out(max, false)
    }
    /// [`Self::take`] for a driver that holds the bytes a while, which
    /// count until it says so ([`Self::driver_holds`]).
    pub fn take_held(&self, max: usize) -> Vec<u8> {
        self.take_out(max, true)
    }
    /// The driver holds `bytes` for the stream now, in all.
    pub fn driver_holds(&self, bytes: usize) {
        let mut s = self.lock();
        if s.with_driver != bytes {
            s.with_driver = bytes;
            s.recount();
        }
    }
    /// [`Self::driver_holds`] where its memory has room for that; `false`,
    /// and nothing changed, where not. Past the limit it takes no more even
    /// in what is left of a page that counts, or it would hold more with each
    /// answer.
    pub fn driver_takes(&self, bytes: usize) -> bool {
        let mut s = self.lock();
        let more = bytes.saturating_sub(s.with_driver);
        let past = s.memory.as_ref().is_some_and(|memory| !memory.take(0));
        if more > 0 && past || !s.fits(0, more) {
            return false;
        }
        s.with_driver = bytes;
        s.recount();
        true
    }
    fn take_out(&self, max: usize, held: bool) -> Vec<u8> {
        let taken: Vec<u8> = {
            let mut s = self.lock();
            let n = max.min(s.sending.len());
            // What goes whole takes its storage along, for a receiver of this
            // process to keep, with nothing copied.
            let taken = if n == s.sending.len() {
                std::mem::take(&mut s.sending).into()
            } else {
                s.sending.drain(..n).collect()
            };
            if held && s.memory.is_some() {
                s.with_driver += n;
            }
            s.recount();
            if n > 0 {
                s.departures += 1;
            }
            taken
        };
        if !taken.is_empty() {
            self.wake(Event::Sent);
        }
        taken
    }
    /// Up to `max` of the bytes queued to send, from `at` on, which stay.
    pub fn waiting(&self, at: usize, max: usize) -> Vec<u8> {
        let s = self.lock();
        let end = at.saturating_add(max).min(s.sending.len());
        s.sending.range(at.min(end)..end).copied().collect()
    }
    /// Whether the peer's end came, as Linux's `SOCK_DONE` tells it, also
    /// where the connection failed after it.
    #[must_use]
    pub fn ended(&self) -> bool {
        self.lock().received_end
    }
    /// Whether nothing is queued and the guest has shut its sending down,
    /// and whether it has closed the stream.
    #[must_use]
    pub fn finished(&self) -> (bool, bool) {
        let s = self.lock();
        (s.sending.is_empty() && s.send_shut, s.closed)
    }

    /// For a native driver's sender: waits for bytes to send, for the
    /// shutdown (unless `shut` says it was seen) or for the close, once
    /// what is queued has gone. The bytes count until the sender says they
    /// went ([`Self::driver_holds`]).
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn wait_to_send(&self, shut: bool) -> Sending {
        let mut s = self.lock();
        loop {
            if matches!(s.life, Life::Failed(_)) {
                return Sending::Closed;
            }
            if !s.sending.is_empty() {
                let bytes = s.hand_to_sender(64 * 1024);
                drop(s);
                self.wake(Event::Sent);
                return Sending::Bytes(bytes);
            }
            if s.closed {
                return Sending::Closed;
            }
            if s.send_shut && !shut {
                return Sending::Shut;
            }
            s = self.signal.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
    }
    /// The sender found the connection broken by `error`. The receiver tells
    /// the guest, behind what it still hands over: all that may count now
    /// ([`Self::receiver_ends`]). This waits `patience` for that at most, and
    /// the socket is to be shut both ways then: it wakes a receiver that goes
    /// on, and has the host take nothing more for one that ended. With the
    /// peer's end told or the stream closed, no receiver is waited for.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn breaks(&self, error: Errno, patience: std::time::Duration) {
        let mut s = self.lock();
        if s.life != Life::Open || s.received_end || s.closed {
            let heard = s.fails(error);
            drop(s);
            if heard {
                self.wake(Event::Failed);
            }
            return;
        }
        s.life = Life::Breaking(error);
        self.signal.notify_all();
        let start = std::time::Instant::now();
        while matches!(s.life, Life::Breaking(_)) {
            let Some(left) = patience.checked_sub(start.elapsed()) else {
                return;
            };
            s = self
                .signal
                .wait_timeout(s, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
    /// The receiver hands nothing over any more, as the peer ended its side
    /// (`true`), the guest closed the stream or the sender found it broken
    /// (`false`), or a read failed. Only now does the guest hear of a failure,
    /// whoever found it, so that a read gives it as soon as anything tells of
    /// it; the end is told where there was none.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn receiver_ends(&self, end: Result<bool, Errno>) {
        let mut s = self.lock();
        let event = match (s.life, end) {
            (Life::Failed(_), _) => None,
            (Life::Breaking(_), Err(error)) => s.fails(error).then_some(Event::Failed),
            (Life::Breaking(error), Ok(_)) => s.fails(error).then_some(Event::Failed),
            (_, Err(error)) if !s.closed => s.fails(error).then_some(Event::Failed),
            (_, Ok(true)) => {
                s.ends();
                Some(Event::Ended)
            }
            _ => {
                s.kept = 0;
                s.flowing = false;
                s.recount();
                None
            }
        };
        drop(s);
        if let Some(event) = event {
            self.wake(event);
        }
    }
    /// Whether its receiver has nothing more to do: the guest has closed the
    /// stream, or the sender found it broken.
    #[cfg(windows)]
    pub(crate) fn over(&self) -> bool {
        let s = self.lock();
        s.closed || s.life != Life::Open
    }
    /// For a native driver's receiver: how many bytes it may read now
    /// ([`State::may_read`]); `None` once the guest has closed the stream.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn may_read(&self) -> Option<usize> {
        let mut s = self.lock();
        (!s.closed).then(|| s.may_read())
    }
    /// Waits until its receiver may read; `false` once the guest has closed
    /// the stream, or the sender found it broken. It is for one that knows
    /// bytes to be there: an end behind none is heard without waiting for
    /// the guest or for memory.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn wait_to_read(&self) -> bool {
        let mut s = self.lock();
        let mut told = false;
        loop {
            if s.closed {
                return false;
            }
            if s.may_read() > 0 {
                return true;
            }
            // What stays at the host goes with the connection.
            if s.life != Life::Open {
                return false;
            }
            // It looks once more after it has told: what was given back
            // before that kicks nobody.
            if !told && self.starves(&s) {
                told = true;
                continue;
            }
            told = false;
            s = self.signal.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
    }
    /// For a native driver's receiver that reads without waiting, and so
    /// keeps no memory from others for long: keeps some for a piece, and says
    /// for how many bytes; 0 where that does not fit or the guest has closed
    /// the stream. They count until [`Self::receive_all`], or until it says
    /// that none came ([`Self::none_came`]).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn keep_piece(&self) -> usize {
        let mut s = self.lock();
        let piece = PIECE.min(s.receive_limit.saturating_sub(s.received.len()));
        if s.closed || piece == 0 {
            return 0;
        }
        s.kept = piece;
        let mut fits = s.fits(0, 0);
        if !fits {
            s.kept = 0;
            if s.trim() {
                s.kept = piece;
                fits = s.fits(0, 0);
            }
        }
        if fits {
            s.flowing = s.memory.as_ref().is_some_and(|m| m.room() >= AMPLE);
            return piece;
        }
        s.kept = 0;
        0
    }
    /// No bytes came for a while: what storage they had, and do not need,
    /// is given back.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn quiet(&self) {
        let mut s = self.lock();
        s.flowing = false;
        s.recount();
    }
    /// How many bytes the storage of those received has room for.
    #[cfg(test)]
    pub(crate) fn storage(&self) -> usize {
        storage(&self.lock().received)
    }
    /// Whether a limit counts its memory.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn limited(&self) -> bool {
        self.lock().memory.is_some()
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn none_came(&self) {
        let mut s = self.lock();
        s.kept = 0;
        s.recount();
    }
    /// For a native driver's receiver, which holds on to nothing: adds all
    /// it read, though the buffer be made smaller meanwhile, as
    /// [`Self::receive_arrived`] with the time `first` where it has that.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn receive_all(&self, bytes: &[u8], ago: u64, first: Option<u64>) {
        if self.put_in(Cow::Borrowed(bytes), ago, Take::All) > 0 {
            self.wake(first.map_or(Event::Received, Event::ReceivedAt));
        }
    }
}

/// How many of the bytes that came a stream takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Take {
    /// Those its buffer and its memory have room for.
    Memory,
    /// All.
    All,
    /// All, with nothing more to come: they count no more than those before.
    Rest,
}

/// What a native driver's sender is to do next.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum Sending {
    Bytes(Vec<u8>),
    Shut,
    Closed,
}

/// A name lookup the host answers in its own time.
pub struct Lookup {
    state: Mutex<LookupState>,
}
#[derive(Default)]
struct LookupState {
    result: Option<Result<Vec<IpAddr>, Errno>>,
    wakers: Vec<Waker>,
}
impl Lookup {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::default(),
        })
    }
    /// Adds what is called once the host has the answer; `false`, and
    /// nothing added, when it has it already.
    pub fn add_waker(&self, waker: Arc<dyn Fn() + Send + Sync>) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.result.is_some() {
            return false;
        }
        state.wakers.push(waker);
        true
    }
    /// The answer: the addresses (none for a name that does not exist), or
    /// the error that kept the host from finding them.
    pub fn finish(&self, result: Result<Vec<IpAddr>, Errno>) {
        let wakers = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.result = Some(result);
            std::mem::take(&mut state.wakers)
        };
        for waker in wakers {
            waker();
        }
    }
    /// Whether the answer has come.
    #[must_use]
    pub fn done(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.result.is_some()
    }
    /// The answer, once it has come.
    #[must_use]
    pub fn result(&self) -> Option<Result<Vec<IpAddr>, Errno>> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .result
            .clone()
    }
}

/// The errno of a host network error, as Linux numbers it.
#[must_use]
pub fn errno_from_net(error: &std::io::Error) -> Errno {
    use std::io::ErrorKind as K;
    Errno(match error.kind() {
        K::ConnectionRefused => 111,
        K::ConnectionReset => 104,
        K::ConnectionAborted => 103,
        K::NotConnected => 107,
        K::AddrInUse => 98,
        K::AddrNotAvailable => 99,
        K::TimedOut => 110,
        K::HostUnreachable => 113,
        K::NetworkUnreachable => 101,
        K::NetworkDown => 100,
        K::BrokenPipe => 32,
        K::PermissionDenied => 13,
        _ => 5,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn counted(stream: &Stream) -> Arc<AtomicUsize> {
        let wakes = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&wakes);
        stream.set_waker(Arc::new(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
        }));
        wakes
    }

    /// A call that waits while a stream says `EAGAIN` ends when it fails.
    #[test]
    fn a_failed_stream_never_says_to_wait() {
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        assert_eq!(stream.check_write(), Err(Errno::EAGAIN));
        stream.fail(Errno::EAGAIN);
        assert_eq!(stream.check_write(), Err(Errno(105)));
        assert_eq!(stream.write(b"x"), Err(Errno(105)));
        assert_eq!(stream.read(&mut [0], false), Err(Errno(105)));
        assert_eq!(stream.phase(), Phase::Failed(Errno(105)));
    }

    /// Every length read from a queue whose bytes wrap around the end of its
    /// buffer: within the first piece, exactly to its end and past it, and
    /// none and more than there are.
    #[test]
    fn a_read_takes_the_bytes_in_order_across_the_queues_wrap_around() {
        let wrapped = || {
            let stream = Stream::new("127.0.0.1:80".parse().unwrap());
            stream.connected(None);
            // Fill the buffer, take from its front, and add as much again:
            // what was added goes on at the buffer's start.
            assert_eq!(stream.receive(&[0; 64]), 64);
            let spare = {
                let s = stream.lock();
                s.received.capacity() - s.received.len()
            };
            assert_eq!(stream.receive(&vec![0; spare]), spare);
            let kept = 7;
            let total = 64 + spare;
            let mut sink = vec![0; total - kept];
            assert_eq!(stream.read(&mut sink, false), Ok(total - kept));
            let added: Vec<u8> = (1..=20).collect();
            assert_eq!(stream.receive(&added), 20);
            let mut expected = vec![0; kept];
            expected.extend(added);
            let (first, second) = {
                let s = stream.lock();
                let (first, second) = s.received.as_slices();
                (first.len(), second.len())
            };
            assert_eq!((first, second), (kept, 20), "the queue does not wrap");
            (stream, expected)
        };
        for len in 0..=30 {
            let (stream, expected) = wrapped();
            let n = len.min(expected.len());
            let mut buf = vec![0xff; len];
            for peek in [true, false] {
                buf.fill(0xff);
                assert_eq!(stream.read(&mut buf, peek), Ok(n), "{len} {peek}");
                assert_eq!(buf[..n], expected[..n], "{len} {peek}");
                assert!(buf[n..].iter().all(|&byte| byte == 0xff), "{len} {peek}");
            }
            let mut rest = vec![0; expected.len()];
            if n < expected.len() {
                assert_eq!(stream.read(&mut rest, false), Ok(expected.len() - n));
                assert_eq!(rest[..expected.len() - n], expected[n..], "{len}");
            }
        }
    }

    /// A limit of `max` bytes.
    struct Limit {
        max: usize,
        used: AtomicUsize,
        starved: AtomicUsize,
    }
    impl Limit {
        fn new(max: usize) -> Arc<Self> {
            Arc::new(Self {
                max,
                used: AtomicUsize::new(0),
                starved: AtomicUsize::new(0),
            })
        }
        fn used(&self) -> usize {
            self.used.load(Ordering::SeqCst)
        }
    }
    impl Memory for Limit {
        fn take(&self, bytes: usize) -> bool {
            let fits = self.used() + bytes <= self.max;
            if fits {
                self.take_past(bytes);
            }
            fits
        }
        fn take_past(&self, bytes: usize) {
            self.used.fetch_add(bytes, Ordering::SeqCst);
        }
        fn give(&self, bytes: usize) {
            self.used.fetch_sub(bytes, Ordering::SeqCst);
        }
        fn room(&self) -> usize {
            self.max.saturating_sub(self.used())
        }
        fn starved(&self, _: Weak<Stream>, _: usize) {
            self.starved.fetch_add(1, Ordering::SeqCst);
        }
    }
    /// [`open_under`] of a connection to the host.
    #[cfg(not(target_arch = "wasm32"))]
    fn host_under(limit: &Arc<Limit>) -> Arc<Stream> {
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        stream.set_host_memory(Arc::clone(limit) as Arc<dyn Memory>);
        stream.connected(None);
        stream
    }
    fn open_under(limit: &Arc<Limit>) -> Arc<Stream> {
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        stream.set_memory(Arc::clone(limit) as Arc<dyn Memory>);
        stream.connected(None);
        stream
    }

    #[test]
    fn a_stream_counts_whole_pages_of_what_it_holds() {
        let limit = Limit::new(3 * PAGE);
        let stream = open_under(&limit);
        assert_eq!(limit.used(), 0);
        assert_eq!(stream.write(b"x"), Ok(1));
        assert_eq!(stream.write(&[7; PAGE - 1]), Ok(PAGE - 1));
        assert_eq!(limit.used(), PAGE);
        assert_eq!(stream.receive(&[7; PAGE + 1]), PAGE + 1);
        assert_eq!(limit.used(), 3 * PAGE);
        // Nothing of a write that does not fit is queued.
        assert_eq!(stream.write(b"x"), Err(Errno::ENOMEM));
        assert_eq!(stream.queued(), (PAGE + 1, PAGE));
        assert_eq!(limit.used(), 3 * PAGE);
        // A peek leaves it, a read gives it back.
        assert_eq!(stream.read(&mut [0; 2], true), Ok(2));
        assert_eq!(limit.used(), 3 * PAGE);
        assert_eq!(stream.read(&mut [0; 1], false), Ok(1));
        assert_eq!(limit.used(), 2 * PAGE);
        assert_eq!(stream.take(PAGE).len(), PAGE);
        assert_eq!(limit.used(), PAGE);
        assert_eq!(stream.write(b"x"), Ok(1));
        // What the loopback moves here counts past the limit.
        stream.receive_all_late(vec![7; 4 * PAGE], 0);
        assert_eq!(limit.used(), 6 * PAGE);
        // Closed, it holds what it has to send alone, whatever comes yet.
        stream.close();
        assert_eq!((limit.used(), stream.queued()), (PAGE, (0, 1)));
        assert_eq!(stream.receive(&[7; PAGE]), PAGE);
        assert_eq!(stream.receive_all_late(vec![7; PAGE], 0), PAGE);
        assert_eq!((limit.used(), stream.queued()), (PAGE, (0, 1)));
        assert_eq!(stream.take(1), b"x");
        assert_eq!(limit.used(), 0);
        // A stream that fails has nothing more to send, and one that goes
        // holds nothing.
        let stream = open_under(&limit);
        assert_eq!(stream.write(b"x"), Ok(1));
        stream.fail(Errno::EPIPE);
        assert_eq!(limit.used(), 0);
        stream.receive_all_late(b"x".to_vec(), 0);
        assert_eq!(limit.used(), PAGE);
        drop(stream);
        assert_eq!(limit.used(), 0);
    }

    #[test]
    fn a_full_limit_leaves_a_stream_the_pages_it_counts_or_its_first() {
        let limit = Limit::new(0);
        let stream = open_under(&limit);
        let bytes = [7; 3 * FIRST];
        assert_eq!(stream.receive(&bytes[..10]), 10);
        assert_eq!(limit.used(), PAGE);
        assert_eq!(stream.receive(&bytes), FIRST - 10);
        assert_eq!(stream.receive(&bytes), 0);
        assert_eq!(limit.used(), FIRST);
        // Read whole, it takes as much again; an end behind it is heard.
        let mut read = [0; FIRST];
        assert_eq!(stream.read(&mut read, false), Ok(FIRST));
        assert_eq!(stream.receive(&bytes), FIRST);
        stream.end();
        assert_eq!(stream.read(&mut read, false), Ok(FIRST));
        assert_eq!(stream.read(&mut read, false), Ok(0));
        assert_eq!(limit.used(), 0);
        // The page it counts past those is filled too.
        stream.receive_all_late(bytes[..=FIRST].to_vec(), 0);
        assert_eq!(stream.receive(&bytes), PAGE - 1);
        assert_eq!(limit.used(), FIRST + PAGE);
        // Nor does it take more than its buffer has room for.
        let stream = open_under(&limit);
        stream.set_limits(BUFFER, 100);
        assert_eq!(stream.receive(&bytes), 100);
    }

    #[test]
    fn what_the_driver_took_counts_until_it_went() {
        let limit = Limit::new(2 * PAGE);
        let stream = open_under(&limit);
        assert_eq!(stream.write(&[7; PAGE + 1]), Ok(PAGE + 1));
        assert_eq!(stream.take_held(PAGE), vec![7; PAGE]);
        assert_eq!(limit.used(), 2 * PAGE);
        assert_eq!(stream.take_held(PAGE), vec![7; 1]);
        assert_eq!(limit.used(), 2 * PAGE);
        assert_eq!(stream.write(&[7; PAGE]), Err(Errno::ENOMEM));
        stream.driver_holds(1);
        assert_eq!(limit.used(), PAGE);
        stream.driver_holds(0);
        assert_eq!(limit.used(), 0);
        // What it takes more has to fit, and else changes nothing.
        assert!(stream.driver_takes(2 * PAGE));
        assert!(!stream.driver_takes(2 * PAGE + 1));
        assert_eq!(limit.used(), 2 * PAGE);
        assert!(stream.driver_takes(1));
        assert_eq!(limit.used(), PAGE);
        // The rest of a page that counts already is room at the limit, and
        // none past it.
        limit.take_past(PAGE);
        assert!(stream.driver_takes(2));
        limit.take_past(PAGE);
        assert!(!stream.driver_takes(3));
        assert!(stream.driver_takes(1));
        limit.give(2 * PAGE);
    }

    #[test]
    fn a_limited_stream_keeps_little_storage_past_what_it_holds() {
        let limit = Limit::new(usize::MAX);
        let stream = open_under(&limit);
        let storage = || {
            let s = stream.lock();
            (s.received.capacity(), s.sending.capacity())
        };
        let bytes = vec![7; BUFFER];
        assert_eq!(stream.receive(&bytes), BUFFER);
        assert_eq!(stream.write(&bytes), Ok(BUFFER));
        assert!(storage().0 >= BUFFER && storage().1 >= BUFFER);
        let mut read = vec![0; BUFFER - 1];
        assert_eq!(stream.read(&mut read, false), Ok(BUFFER - 1));
        assert_eq!(stream.take(BUFFER - 1).len(), BUFFER - 1);
        assert!(storage().0 <= 4 * PAGE && storage().1 <= 4 * PAGE);
        assert_eq!(stream.receive(&bytes[1..]), BUFFER - 1);
        assert_eq!(stream.read(&mut vec![0; BUFFER], false), Ok(BUFFER));
        assert_eq!(storage().0, 0);
    }

    struct Kicks(AtomicUsize);
    impl Driver for Kicks {
        fn kick(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_stream_takes_all_that_there_is_memory_for() {
        let limit = Limit::new(1000 * PAGE);
        let stream = open_under(&limit);
        assert_eq!(stream.receive(&[7; 2 * PIECE + 1]), 2 * PIECE + 1);
        assert_eq!(limit.starved.load(Ordering::SeqCst), 0);
        // Told of what it could not take, its driver is kicked for it.
        let limit = Limit::new(6 * PAGE);
        let stream = open_under(&limit);
        assert_eq!(stream.receive(&[7; 2 * PIECE]), 6 * PAGE);
        assert_eq!(limit.starved.load(Ordering::SeqCst), 1);
    }

    /// Memory another gives back just before it hears who waits for some.
    struct Late(std::sync::atomic::AtomicBool);
    impl Memory for Late {
        fn take(&self, _: usize) -> bool {
            self.0.load(Ordering::SeqCst)
        }
        fn take_past(&self, _: usize) {}
        fn give(&self, _: usize) {}
        fn room(&self) -> usize {
            0
        }
        fn starved(&self, _: Weak<Stream>, _: usize) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    #[test]
    fn memory_given_back_as_a_stream_starts_to_wait_is_found() {
        let open = || {
            let stream = Stream::new("127.0.0.1:80".parse().unwrap());
            stream.set_memory(Arc::new(Late(false.into())));
            stream.connected(None);
            stream
        };
        // More than what it always takes.
        let first = [7; FIRST];
        assert_eq!(open().receive(&[7; 2 * FIRST]), 2 * FIRST);
        #[cfg(not(target_arch = "wasm32"))]
        {
            let (tell, told) = std::sync::mpsc::channel();
            let stream = open();
            assert_eq!(stream.receive(&first), FIRST);
            std::thread::spawn(move || tell.send(stream.wait_to_read()));
            let kept = told.recv_timeout(std::time::Duration::from_secs(10));
            assert_eq!(kept, Ok(true));
        }
    }
    /// Many streams under one limit, each with a read under way of what it
    /// might read when that began, and with bytes to send: whatever comes and
    /// goes, when, and whoever reads it, the storage of all counts at every
    /// step, and what came passes the limit by no more than the first bytes
    /// of each stream.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn all_storage_counts_and_passes_the_limit_by_the_first_bytes_at_most() {
        const MANY: usize = 12;
        let mut random = 1u64;
        let mut next = |below: usize| {
            random = random
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (random >> 33) as usize % below
        };
        for (max, sends) in [0, 2 * PAGE, 5 * FIRST, 1000 * PAGE]
            .map(|max| [(max, false), (max, true)])
            .concat()
        {
            let limit = Limit::new(max);
            let streams: Vec<_> = (0..MANY).map(|_| host_under(&limit)).collect();
            let mut under_way = [0; MANY];
            // The sender's own copies.
            let mut sending = [0; MANY];
            for step in 0..20_000 {
                let i = next(MANY);
                let stream = &streams[i];
                match next(if sends { 8 } else { 5 }) {
                    // A driver that reads without waiting: some, all or none.
                    0 | 1 if under_way[i] == 0 => {
                        let piece = stream.keep_piece();
                        match next(3) {
                            _ if piece == 0 => {}
                            0 => stream.none_came(),
                            1 => stream.receive_all(&vec![7; piece], 0, None),
                            _ => stream.receive_all(&vec![7; 1 + next(piece)], 0, None),
                        }
                        if next(20) == 0 {
                            stream.quiet();
                        }
                    }
                    // One that waits in its read: that begins, or some comes.
                    0..=2 if under_way[i] == 0 => under_way[i] = stream.may_read().unwrap(),
                    0..=2 => {
                        let n = std::mem::take(&mut under_way[i]);
                        let n = if next(2) == 0 { n } else { 1 + next(n) };
                        stream.receive_all(&vec![7; n], 0, None);
                    }
                    // The guest makes its buffer smaller or larger.
                    3 if next(8) == 0 => stream.set_limits(BUFFER, [100, FIRST, BUFFER][next(3)]),
                    3 | 4 => {
                        let _ = stream.read(&mut vec![0; 1 + next(2 * FIRST)], false);
                    }
                    5 => {
                        let _ = stream.write(&vec![7; 1 + next(2 * PIECE)]);
                    }
                    6 if sending[i] == 0 && stream.queued().1 > 0 => {
                        sending[i] = stream.lock().hand_to_sender(PIECE).len();
                    }
                    _ => {
                        sending[i] = 0;
                        stream.driver_holds(0);
                    }
                }
                let has: usize = streams
                    .iter()
                    .zip(&sending)
                    .map(|(stream, sent)| {
                        let s = stream.lock();
                        assert!(s.received.capacity() >= s.received.len());
                        storage(&s.received) + storage(&s.sending) + pages(*sent)
                    })
                    .sum();
                assert_eq!(limit.used(), has, "{max} {step}");
                assert!(sends || has <= max + MANY * FIRST, "{max} {step}: {has}");
            }
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn a_stream_may_read_no_more_than_may_count() {
        let limit = Limit::new(FIRST);
        let stream = host_under(&limit);
        let mut read = vec![0; 2 * FIRST];
        // Below the limit, and at it.
        assert_eq!(stream.may_read(), Some(FIRST));
        stream.receive_all(&[7; 100], 0, None);
        assert_eq!(stream.may_read(), Some(FIRST));
        stream.receive_all(&[7; FIRST], 0, None);
        assert_eq!(limit.used(), FIRST + PAGE);
        // Past it, it fills its first bytes.
        assert_eq!(stream.may_read(), Some(0));
        assert_eq!(stream.read(&mut read[..200], false), Ok(200));
        limit.take_past(FIRST);
        assert_eq!(stream.may_read(), Some(100));
        stream.receive_all(&[7; 100], 0, None);
        assert_eq!(stream.may_read(), Some(0));
        // Nor does it read more than its buffer has room for.
        assert_eq!(stream.read(&mut read, false), Ok(FIRST));
        stream.set_limits(BUFFER, 100);
        assert_eq!(stream.may_read(), Some(100));
        stream.close();
        assert_eq!((stream.may_read(), stream.wait_to_read()), (None, false));
        assert_eq!(limit.used(), FIRST);
        // Without a limit it may read all it has room for.
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        assert_eq!(stream.may_read(), Some(BUFFER));
        stream.receive_all(&[7; BUFFER], 0, None);
        assert_eq!(stream.may_read(), Some(0));
    }
    /// For a driver that does not wait and holds what found no room, wherever
    /// the guest stands and whatever comes: no more than the first bytes count
    /// past the limit, and nothing once the guest has read all.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn whatever_becomes_of_a_connection_its_count_goes_back() {
        type Step = fn(&Stream);
        let guests: [(&str, Step); 4] = [
            ("open", |_| {}),
            ("shut", Stream::shutdown_write),
            ("closed", Stream::close),
            ("shut and closed", |s| {
                s.shutdown_write();
                s.close();
            }),
        ];
        let events: [(&str, Step); 7] = [
            ("nothing", |_| {}),
            ("a byte", |s| {
                s.receive(&[7]);
            }),
            ("more than fits", |s| {
                s.receive(&vec![7; BUFFER]);
            }),
            ("the end", Stream::end),
            ("a failure", |s| s.fail(Errno(104))),
            ("a failure with the rest", |s| {
                s.fail_behind(Errno(104), &[7; PIECE], 0, 0);
            }),
            ("part of a send taken, then a failure", |s| {
                let _ = s.write(&[7; PIECE]);
                s.take(PIECE / 2);
                s.fail(Errno(104));
            }),
        ];
        for before in [0, 100, FIRST] {
            for max in [0, FIRST, PIECE + FIRST, 2 * BUFFER] {
                for (guest, acts) in guests {
                    for (event, comes) in events {
                        for steps in [[acts, comes], [comes, acts]] {
                            let name = format!("{before} {max} {guest} {event}");
                            let limit = Limit::new(max);
                            let stream = host_under(&limit);
                            assert_eq!(stream.receive(&vec![7; before]), before, "{name}");
                            for step in steps {
                                step(&stream);
                                assert!(limit.used() <= max + FIRST, "{name}");
                            }
                            // Nobody reads for a guest that closed: what comes is dropped.
                            if stream.finished().1 {
                                assert_eq!(stream.receive(&[7; PIECE]), PIECE, "{name}");
                                assert_eq!((stream.queued().0, limit.used()), (0, 0), "{name}");
                            }
                            while matches!(stream.read(&mut [0; PIECE], false), Ok(1..)) {}
                            stream.receiver_ends(Ok(false));
                            assert_eq!((stream.queued().0, limit.used()), (0, 0), "{name}");
                        }
                    }
                }
            }
        }
    }
    /// Whatever the driver still has as the connection fails is there to read
    /// once a poll shows the failure, the error comes behind it, and it adds
    /// nothing to what counts.
    #[test]
    fn a_failure_shows_with_all_that_came_before_it() {
        const RESET: Errno = Errno(104);
        for max in [None, Some(0), Some(FIRST), Some(BUFFER), Some(4 * BUFFER)] {
            for before in [0, 100, FIRST, BUFFER] {
                for rest in [0, 100, 6 * PIECE] {
                    let name = format!("{max:?} {before} {rest}");
                    let limit = Limit::new(max.unwrap_or(0));
                    let stream = if max.is_some() {
                        host_under(&limit)
                    } else {
                        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
                        stream.connected(None);
                        stream
                    };
                    let bytes: Vec<u8> = (0..before + rest).map(|i| (i % 251) as u8).collect();
                    let taken = stream.receive(&bytes[..before]);
                    let counted_before = limit.used();
                    let woken = counted(&stream);
                    stream.fail_behind(RESET, &bytes[taken..], 0, 0);
                    assert!(woken.load(Ordering::SeqCst) > 0, "{name}");
                    let (ready, phase) = stream.look();
                    assert!(ready.failed && ready.readable && ready.writable, "{name}");
                    assert_eq!(phase, Phase::Failed(RESET), "{name}");
                    assert_eq!(stream.queued().0, bytes.len(), "{name}");
                    assert_eq!(stream.write(b"x"), Err(RESET), "{name}");
                    assert!(limit.used() <= counted_before, "{name}");
                    let mut got = Vec::<u8>::new();
                    while got.len() < bytes.len() {
                        let mut part = vec![0; PIECE];
                        let n = stream.read(&mut part, false).unwrap();
                        // A read is short only at the end.
                        assert_eq!(n, PIECE.min(bytes.len() - got.len()), "{name}");
                        got.extend(&part[..n]);
                        assert!(limit.used() <= counted_before, "{name}");
                    }
                    assert!(got == bytes, "{name}");
                    assert_eq!(stream.read(&mut [0; 1], false), Err(RESET), "{name}");
                    assert_eq!(limit.used(), 0, "{name}");
                }
            }
        }
    }
    /// A driver that waits with bytes hands over what fits, with storage no
    /// longer than what counts, and the rest once there is room again.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn what_a_driver_waits_with_passes_the_limit_by_the_first_bytes_at_most() {
        for max in [
            0,
            PAGE,
            FIRST,
            3 * PAGE + 1,
            PIECE,
            PIECE + PAGE,
            BUFFER,
            4 * BUFFER,
        ] {
            for piece in [1000, PAGE, PIECE, BUFFER] {
                let limit = Limit::new(max);
                let stream = host_under(&limit);
                let bytes: Vec<u8> = (0..BUFFER + 1000).map(|i| (i % 251) as u8).collect();
                let (mut given, mut got) = (0, Vec::<u8>::new());
                while got.len() < bytes.len() {
                    while given < bytes.len() {
                        let end = bytes.len().min(given + piece);
                        let n = stream.receive(&bytes[given..end]);
                        given += n;
                        assert!(
                            limit.used() <= max + FIRST,
                            "{max} {piece} {}",
                            limit.used()
                        );
                        if n == 0 {
                            break;
                        }
                    }
                    let mut part = [0; 5000];
                    let n = stream.read(&mut part, false).unwrap();
                    assert!(n > 0, "{max} {piece}");
                    got.extend(&part[..n]);
                }
                assert!(got == bytes, "{max} {piece}");
                assert_eq!(limit.used(), 0, "{max} {piece}");
            }
        }
    }
    /// However a write grows the storage, it counts whole; where twice the
    /// storage does not fit the pages needed do, and where those do not, not
    /// even with what is kept for bytes to come given back, nothing changes.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn the_storage_of_the_bytes_to_send_counts_whole() {
        let limit = Limit::new(5 * PAGE);
        let stream = host_under(&limit);
        for (bytes, counts) in [(1, 1), (PAGE, 2), (PAGE, 4), (PAGE, 4), (PAGE, 5)] {
            assert_eq!(stream.write(&vec![7; bytes]), Ok(bytes));
            assert_eq!(limit.used(), counts * PAGE, "{bytes}");
        }
        assert_eq!(stream.write(&[7; PAGE]), Err(Errno::ENOMEM));
        assert_eq!((stream.queued().1, limit.used()), (4 * PAGE + 1, 5 * PAGE));
        // Taken by the sender, it counts there, and what is left alone here.
        let bytes = stream.lock().hand_to_sender(3 * PAGE);
        assert_eq!((bytes.len(), limit.used()), (3 * PAGE, 5 * PAGE));
        stream.driver_holds(0);
        assert_eq!(limit.used(), 2 * PAGE);
        // What a flowing stream keeps empty goes back for a write.
        let limit = Limit::new(AMPLE + PIECE);
        let stream = host_under(&limit);
        assert_eq!(stream.keep_piece(), PIECE);
        stream.receive_all(&[7; PIECE], 0, None);
        assert_eq!(stream.read(&mut [0; PIECE], false), Ok(PIECE));
        assert_eq!(limit.used(), PIECE);
        limit.take_past(AMPLE);
        assert_eq!(stream.write(b"x"), Ok(1));
        assert_eq!(limit.used(), AMPLE + PAGE);
    }
    /// Storage kept for what is to come counts, and goes back as soon as the
    /// limit leaves no room for a piece, or none at all.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn kept_storage_goes_back_near_the_limit() {
        const MAX: usize = AMPLE + 8 * PIECE;
        for left in [PIECE - PAGE, 0] {
            let limit = Limit::new(MAX);
            let stream = host_under(&limit);
            assert_eq!(stream.may_read(), Some(FIRST));
            for _ in 0..2 {
                assert_eq!(stream.keep_piece(), PIECE);
                stream.receive_all(&[7; PIECE], 0, None);
            }
            let read = 2 * PIECE - 100;
            assert_eq!(stream.read(&mut vec![0; read], false), Ok(read));
            // With room it stays, and counts.
            assert_eq!((stream.storage(), limit.used()), (2 * PIECE, 2 * PIECE));
            // Others take all, or all but less than a piece.
            limit.take_past(MAX - limit.used() - left);
            if left > 0 {
                assert_eq!(stream.keep_piece(), PIECE);
                stream.none_came();
            } else {
                limit.take_past(PAGE);
                assert_eq!(stream.may_read(), Some(FIRST));
            }
            assert_eq!(stream.storage(), PAGE, "{left}");
            assert!(limit.used() < MAX);
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_closed_stream_reads_on_no_more() {
        let limit = Limit::new(100 * PAGE);
        let stream = host_under(&limit);
        assert_eq!(stream.keep_piece(), PIECE);
        assert_eq!(limit.used(), PIECE);
        stream.receive_all(&[7; FIRST], 0, None);
        assert_eq!(limit.used(), FIRST);
        stream.close();
        assert_eq!((stream.keep_piece(), stream.wait_to_read()), (0, false));
        assert_eq!(limit.used(), 0);
    }
    #[test]
    fn a_relief_waits_for_a_receiver_about_to_wait() {
        let kicks = Arc::new(Kicks(AtomicUsize::new(0)));
        let stream = open_under(&Limit::new(0));
        stream.set_driver(Arc::clone(&kicks) as Arc<dyn Driver>);
        let looking = stream.lock();
        let relieved = {
            let stream = Arc::clone(&stream);
            std::thread::spawn(move || stream.relieve())
        };
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(kicks.0.load(Ordering::SeqCst), 0);
        drop(looking);
        relieved.join().unwrap();
        assert_eq!(kicks.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_stream_takes_its_first_bytes_at_the_limit() {
        let limit = Limit::new(0);
        let kicks = Arc::new(Kicks(AtomicUsize::new(0)));
        let kicked = || kicks.0.swap(0, Ordering::SeqCst);
        let stream = open_under(&limit);
        stream.set_driver(Arc::clone(&kicks) as Arc<dyn Driver>);
        let bytes = vec![7; 2 * PIECE];
        assert_eq!(stream.receive(&bytes[..10]), 10);
        assert_eq!(limit.used(), PAGE);
        assert_eq!(limit.starved.load(Ordering::SeqCst), 0);
        // It fills the first; the rest waits until some is read.
        assert_eq!(stream.receive(&bytes), FIRST - 10);
        assert_eq!(stream.receive(&bytes), 0);
        assert_eq!(limit.used(), FIRST);
        assert!(limit.starved.load(Ordering::SeqCst) > 0);
        assert_eq!(kicked(), 0);
        let mut read = vec![0; FIRST];
        assert_eq!(stream.read(&mut read[..10], false), Ok(10));
        assert_eq!(kicked(), 1);
        assert_eq!(stream.receive(&bytes), 10);
        assert_eq!(stream.read(&mut read, false), Ok(FIRST));
        assert_eq!((kicked(), limit.used()), (1, 0));
        assert_eq!(stream.receive(&bytes), FIRST);
        // Each has its own.
        let other = open_under(&limit);
        assert_eq!(other.receive(&bytes), FIRST);
        assert_eq!(limit.used(), 2 * FIRST);
        // The driver may read less than was kept for it.
        assert_eq!(stream.read(&mut read, false), Ok(FIRST));
        assert_eq!(stream.lock().keep(PIECE), FIRST);
        assert_eq!(stream.receive(&bytes[..1]), 1);
        assert_eq!(limit.used(), FIRST + PAGE);
        // An end behind them is heard.
        stream.end();
        assert_eq!(stream.read(&mut read, false), Ok(1));
        assert_eq!(stream.read(&mut read, false), Ok(0));
        drop((stream, other));
        assert_eq!(limit.used(), 0);
    }

    #[test]
    fn a_stream_waits_to_connect_then_carries_bytes_both_ways() {
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        let wakes = counted(&stream);
        assert_eq!(stream.write(b"x"), Err(Errno::EAGAIN));
        assert_eq!(stream.read(&mut [0; 4], false), Err(Errno::EAGAIN));
        assert!(!stream.readiness().writable);
        stream.connected(Some("127.0.0.1:5000".parse().unwrap()));
        assert_eq!(stream.phase(), Phase::Open);
        assert_eq!(stream.local(), Some("127.0.0.1:5000".parse().unwrap()));
        assert!(stream.readiness().writable);
        assert_eq!(stream.write(b"hello"), Ok(5));
        assert_eq!(stream.queued(), (0, 5));
        assert_eq!(stream.take(3), b"hel");
        assert_eq!(stream.take(9), b"lo");
        assert_eq!(stream.receive(b"abc"), 3);
        let mut buf = [0; 2];
        assert_eq!(stream.read(&mut buf, true), Ok(2));
        assert_eq!(stream.read(&mut buf, false), Ok(2));
        assert_eq!(&buf, b"ab");
        assert_eq!(stream.read(&mut buf, false), Ok(1));
        assert_eq!(stream.read(&mut buf, false), Err(Errno::EAGAIN));
        stream.end();
        assert!(stream.readiness().read_closed);
        assert_eq!(stream.read(&mut buf, false), Ok(0));
        assert!(wakes.load(Ordering::SeqCst) >= 5);
    }

    /// Whether as many bytes as a reader wants cannot come before a read: a
    /// full buffer, a window told to the sender that ends before them with
    /// no more than a segment left, and no memory for the driver.
    #[test]
    fn a_stream_is_full_for_more_than_can_come() {
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        stream.connected(None);
        stream.set_limits(BUFFER, 10000);
        assert_eq!(stream.receive(&[0; 9000]), 9000);
        assert!(!stream.full(20000));
        assert_eq!(stream.receive(&[0; 9000]), 1000);
        assert!(stream.full(20000));
        // 5000 more may come, and then 1000, of the 9000 it is told of.
        let told = Stream::new("127.0.0.1:80".parse().unwrap());
        told.connected(None);
        told.set_limits(BUFFER, 10000);
        assert_eq!(told.advertise(3000), 9000);
        assert_eq!(told.receive(&[0; 4000]), 4000);
        assert!(!told.full(9001));
        assert_eq!(told.receive(&[0; 4000]), 4000);
        assert_eq!([9000, 9001].map(|n| told.full(n)), [false, true]);
        let starved = open_under(&Limit::new(0));
        assert!(!starved.full(20000));
        assert_eq!(starved.receive(&[7; FIRST + 1]), FIRST);
        assert!(starved.full(20000));
    }

    /// A full stream reads as writable again only once the room is at
    /// least half of what waits, though a write takes any room.
    #[test]
    fn a_full_stream_is_writable_once_a_third_is_free() {
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        stream.connected(None);
        assert_eq!(stream.write(&vec![7; BUFFER]), Ok(BUFFER));
        assert!(!stream.readiness().writable);
        let _ = stream.take(BUFFER / 4);
        assert!(!stream.readiness().writable);
        assert_eq!(stream.write(b"x"), Ok(1));
        let _ = stream.take(BUFFER / 8);
        assert!(stream.readiness().writable);
    }

    /// The window offered: whole segments without a scale, the room
    /// rounded up to a step with one, none while less than half the buffer
    /// and less than a segment is free, and never less than what is left
    /// of the one offered before.
    #[test]
    fn the_window_offered_follows_linux_steps() {
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        stream.connected(None);
        stream.set_limits(BUFFER, 10000);
        assert_eq!(stream.advertise(3000), 9000);
        assert_eq!(stream.receive(&[0; 9000]), 9000);
        // 1000 free and 0 left: none.
        assert_eq!(stream.advertise(3000), 0);
        let mut buf = [0; 9000];
        assert_eq!(stream.read(&mut buf[..3000], false), Ok(3000));
        // 4000 free, less than half but more than a segment: one.
        assert_eq!(stream.advertise(3000), 3000);
        assert_eq!(stream.read(&mut buf[..2000], false), Ok(2000));
        assert_eq!(stream.advertise(3000), 6000);
        // Bytes that come take from the window, which does not shrink.
        assert_eq!(stream.receive(&[0; 1000]), 1000);
        assert_eq!(stream.advertise(3000), 5000);
        // With a scale of 3, less than half free is cut to 8 bytes.
        let scaled = Stream::new("127.0.0.1:80".parse().unwrap());
        scaled.connected(None);
        scaled.set_limits(BUFFER, 10000);
        scaled.set_window_scale(3);
        assert_eq!(scaled.receive(&[0; 6003]), 6003);
        assert_eq!(scaled.advertise(3000), 3992);
        // A smaller buffer set later keeps the window offered; with
        // `tcp_shrink_window` and a scale, the window shrinks to the room,
        // cut to the scale's steps.
        let kept = Stream::new("127.0.0.1:80".parse().unwrap());
        kept.connected(None);
        kept.set_limits(BUFFER, 10000);
        kept.set_window_scale(3);
        assert_eq!(kept.advertise(1000), 10000);
        kept.set_limits(BUFFER, 6003);
        assert_eq!(kept.advertise(1000), 10000);
        let on = Arc::new(AtomicBool::new(true));
        kept.set_shrink(Arc::clone(&on));
        assert_eq!(kept.advertise(1000), 6000);
        // Less than half free, and less than a segment: none.
        assert_eq!(kept.receive(&[0; 5000]), 5000);
        assert_eq!(kept.advertise(2000), 0);
        // A drop forgets the window told: without shrinking, the next is
        // chosen afresh.
        on.store(false, Ordering::SeqCst);
        kept.refuse();
        assert_eq!(kept.advertise(2000), 0);
        // What a driver has taken in is all kept, past the limit.
        assert_eq!(kept.receive(&[0; 7000]), 1003);
        assert_eq!(kept.receive_all_late(vec![0; 7000], 0), 7000);
    }

    #[test]
    fn a_write_ends_where_all_queued_so_far_ends() {
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        assert_eq!(stream.write_ended(b"x", |_| {}), Err(Errno::EAGAIN));
        stream.connected(None);
        assert_eq!(stream.write_ended(b"hello", |_| {}), Ok((5, 5)));
        assert_eq!(stream.take(3), b"hel");
        assert_eq!(stream.write(b"abc"), Ok(3));
        assert_eq!(stream.write_ended(b"de", |_| {}), Ok((2, 10)));
        // A write past the room queues and counts what fits; a full
        // buffer takes none.
        let big = vec![7; BUFFER];
        assert_eq!(
            stream.write_ended(&big, |_| {}),
            Ok((BUFFER - 7, BUFFER as u64 + 3))
        );
        assert_eq!(stream.write_ended(b"x", |_| {}), Err(Errno::EAGAIN));
    }

    #[test]
    fn buffers_hold_at_most_their_size() {
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        stream.connected(None);
        let big = vec![7; BUFFER + 10];
        assert_eq!(stream.write(&big), Ok(BUFFER));
        assert_eq!(stream.write(b"x"), Err(Errno::EAGAIN));
        assert!(!stream.readiness().writable);
        assert_eq!(stream.receive(&big), BUFFER);
        assert_eq!(stream.room(), 0);
        assert_eq!(stream.receive(b"x"), 0);
    }

    #[test]
    fn shutdown_close_and_failure() {
        let stream = Stream::new("[::1]:80".parse().unwrap());
        stream.connected(None);
        stream.write(b"ab").unwrap();
        stream.shutdown_write();
        assert_eq!(stream.write(b"c"), Err(Errno::EPIPE));
        assert_eq!(stream.finished(), (false, false));
        stream.take(2);
        assert_eq!(stream.finished(), (true, false));
        stream.close();
        assert_eq!(stream.finished(), (true, true));
        stream.fail(Errno(104));
        assert_eq!(stream.read(&mut [0], false), Err(Errno(104)));
        assert_eq!(stream.write(b"x"), Err(Errno(104)));
        let ready = stream.readiness();
        assert!(ready.readable && ready.writable && ready.failed && ready.read_closed);
    }

    #[test]
    fn a_lookup_answers_once_the_host_has() {
        let lookup = Lookup::new();
        let wakes = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&wakes);
        for _ in 0..2 {
            let seen = Arc::clone(&seen);
            assert!(lookup.add_waker(Arc::new(move || {
                seen.fetch_add(1, Ordering::SeqCst);
            })));
        }
        assert_eq!(lookup.result(), None);
        lookup.finish(Ok(vec!["192.0.2.1".parse().unwrap()]));
        assert!(!lookup.add_waker(Arc::new(|| {})));
        assert_eq!(
            lookup.result(),
            Some(Ok(vec!["192.0.2.1".parse().unwrap()]))
        );
        assert_eq!(wakes.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn host_network_errors_take_linux_numbers() {
        use std::io::{Error, ErrorKind};
        for (kind, errno) in [
            (ErrorKind::ConnectionRefused, 111),
            (ErrorKind::ConnectionReset, 104),
            (ErrorKind::TimedOut, 110),
            (ErrorKind::Other, 5),
        ] {
            assert_eq!(errno_from_net(&Error::from(kind)), Errno(errno));
        }
    }
    #[test]
    fn reads_give_the_time_the_last_bytes_came() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let stream = Stream::new(SocketAddr::from(([127, 0, 0, 1], 1)));
        let now = Arc::new(AtomicU64::new(1));
        let time = Arc::clone(&now);
        stream.set_clock(Arc::new(move || Some(time.load(Ordering::SeqCst))));
        stream.receive(b"ab");
        now.store(2, Ordering::SeqCst);
        stream.receive(b"cde");
        // The unread bytes all take the time the last came, an empty read
        // too.
        let mut buf = [0; 8];
        assert_eq!(stream.read_stamped(&mut buf[..1], true), Ok((1, Some(2))));
        assert_eq!(stream.read_stamped(&mut [], false), Ok((0, Some(2))));
        assert_eq!(stream.read_stamped(&mut buf[..2], false), Ok((2, Some(2))));
        now.store(3, Ordering::SeqCst);
        stream.receive(b"f");
        assert_eq!(stream.read_stamped(&mut buf, false), Ok((4, Some(3))));
        assert_eq!(&buf[..4], b"cdef");
        stream.end();
        assert_eq!(stream.read_stamped(&mut buf, false), Ok((0, None)));
    }
    #[test]
    fn bytes_before_the_clock_take_its_time_and_a_failed_clock_keeps_a_stamp() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let stream = Stream::new(SocketAddr::from(([127, 0, 0, 1], 1)));
        stream.receive(b"ab");
        let now = Arc::new(AtomicU64::new(5));
        let time = Arc::clone(&now);
        stream.set_clock(Arc::new(move || {
            Some(time.load(Ordering::SeqCst)).filter(|&t| t != 0)
        }));
        let mut buf = [0; 8];
        assert_eq!(stream.read_stamped(&mut buf[..1], false), Ok((1, Some(5))));
        now.store(0, Ordering::SeqCst);
        stream.receive(b"c");
        assert_eq!(stream.read_stamped(&mut buf, false), Ok((2, Some(5))));
    }

    #[test]
    fn bytes_that_came_earlier_wake_with_their_time_and_are_stamped_then() {
        let stream = Stream::new(SocketAddr::from(([127, 0, 0, 1], 1)));
        let events = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&events);
        stream.set_waker(Arc::new(move |event| {
            seen.lock().unwrap().push(event);
        }));
        stream.set_clock(Arc::new(|| Some(10_000)));
        stream.set_limits(BUFFER, 2);
        // The first came at 7 000 on the monotonic clock, the last 1 000
        // before now on the realtime one.
        assert_eq!(stream.receive_arrived(b"abc", 1_000, 7_000), 2);
        assert_eq!(*events.lock().unwrap(), [Event::ReceivedAt(7_000)]);
        let mut buf = [0; 8];
        assert_eq!(stream.read_stamped(&mut buf, false), Ok((2, Some(9_000))));
        // None fits: no one is woken.
        stream.set_limits(BUFFER, 0);
        assert_eq!(stream.receive_arrived(b"c", 0, 8_000), 0);
        assert_eq!(events.lock().unwrap().len(), 1);
    }

    /// Brings a stream to where `life` says, as its drivers do, with bytes
    /// to read or none, the peer's end told or not.
    #[cfg(not(target_arch = "wasm32"))]
    fn at(life: Life, bytes: usize, ended: bool) -> Arc<Stream> {
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        if life != Life::Connecting {
            stream.connected(None);
        }
        stream.receive_all(&vec![7; bytes], 0, None);
        match life {
            // Where the end was told, a failure is told at once: a receiver
            // still at work is needed for this one.
            Life::Breaking(error) => {
                assert!(!ended);
                stream.breaks(error, std::time::Duration::ZERO);
            }
            _ if ended => stream.receiver_ends(Ok(true)),
            _ => {}
        }
        if let Life::Failed(error) = life {
            stream.fail(error);
        }
        assert_eq!(stream.lock().life, life);
        stream
    }

    /// What each call finds in each place a connection can stand: with bytes
    /// to read or none, the peer's end told or not, and the guest's sending
    /// shut or not. All answers fit together: nothing says that a call would
    /// not wait while it would.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn every_call_answers_by_where_the_connection_stands() {
        const RESET: Errno = Errno(104);
        const WAIT: Errno = Errno::EAGAIN;
        let lives = [
            Life::Connecting,
            Life::Open,
            Life::Breaking(RESET),
            Life::Failed(RESET),
        ];
        for life in lives {
            for bytes in [0, 3] {
                for ended in [false, true] {
                    for shut in [false, true] {
                        let connecting = life == Life::Connecting;
                        if connecting && (bytes > 0 || ended)
                            || ended && matches!(life, Life::Breaking(_))
                        {
                            continue;
                        }
                        let case = format!("{life:?} {bytes} {ended} {shut}");
                        let stream = at(life, bytes, ended);
                        if shut {
                            stream.shutdown_write();
                        }
                        let failed = matches!(life, Life::Failed(_));
                        let read = match life {
                            _ if bytes > 0 => Ok(bytes),
                            Life::Failed(e) => Err(e),
                            _ if ended => Ok(0),
                            _ => Err(WAIT),
                        };
                        let write = match life {
                            Life::Failed(e) => Err(e),
                            _ if shut => Err(Errno::EPIPE),
                            Life::Open => Ok(1),
                            Life::Connecting | Life::Breaking(_) => Err(WAIT),
                        };
                        let (ready, phase) = stream.look();
                        assert_eq!(phase, stream.phase(), "{case}");
                        assert_eq!(matches!(phase, Phase::Failed(_)), failed, "{case}");
                        assert_eq!(phase == Phase::Connecting, connecting, "{case}");
                        assert_eq!(ready.failed, failed, "{case}");
                        assert_eq!(ready.read_closed, failed || ended, "{case}");
                        assert_eq!(ready.write_closed, shut, "{case}");
                        assert_eq!(ready.readable, read != Err(WAIT), "{case}");
                        // A connection still being made says of neither side
                        // that a call would not wait.
                        let writable = write != Err(WAIT) && !connecting;
                        assert_eq!(ready.writable, writable, "{case}");
                        assert_eq!(stream.check_write(), write.map(drop), "{case}");
                        assert_eq!(stream.write(b"x"), write, "{case}");
                        assert_eq!(stream.queued().1, usize::from(write == Ok(1)), "{case}");
                        assert_eq!(stream.read(&mut [0; 9], true), read, "{case}");
                        assert_eq!(stream.read(&mut [0; 9], false), read, "{case}");
                    }
                }
            }
        }
    }

    /// Where each event takes a connection from each place it can stand, and
    /// what it tells: a failure is told once, whoever finds it and whichever
    /// of the two threads ends first.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn every_event_moves_the_connection_once() {
        type Move = fn(&Stream);
        const A: Errno = Errno(104);
        const B: Errno = Errno(32);
        let moves: [(&str, Move); 7] = [
            ("the sender breaks", |s| {
                s.breaks(B, std::time::Duration::ZERO)
            }),
            ("the peer ended", |s| s.receiver_ends(Ok(true))),
            ("the receiver stopped", |s| s.receiver_ends(Ok(false))),
            ("a read failed", |s| s.receiver_ends(Err(B))),
            ("the guest shut", Stream::shutdown_write),
            ("the guest closed", Stream::close),
            ("it opens", |s| s.connected(None)),
        ];
        for life in [Life::Open, Life::Breaking(A), Life::Failed(A)] {
            for ended in [false, true] {
                for closed in [false, true] {
                    if ended && matches!(life, Life::Breaking(_)) {
                        continue;
                    }
                    for (what, act) in moves {
                        let case = format!("{life:?} {ended} {closed}: {what}");
                        let stream = at(life, 0, ended);
                        let events = Arc::new(Mutex::new(Vec::new()));
                        let seen = Arc::clone(&events);
                        stream.set_waker(Arc::new(move |event| {
                            seen.lock().unwrap().push(event);
                        }));
                        if closed {
                            stream.close();
                            // Nor does what is set after it hear of anything.
                            let seen = Arc::clone(&events);
                            stream.set_waker(Arc::new(move |event| {
                                seen.lock().unwrap().push(event);
                            }));
                        }
                        act(&stream);
                        let (to, told) = match (life, what) {
                            (Life::Open, "the sender breaks") if ended || closed => {
                                (Life::Failed(B), Some(Event::Failed))
                            }
                            (Life::Open, "the sender breaks") => (Life::Breaking(B), None),
                            (Life::Open, "a read failed") if !closed => {
                                (Life::Failed(B), Some(Event::Failed))
                            }
                            (Life::Open, "the peer ended") => (life, Some(Event::Ended)),
                            (Life::Breaking(_), "a read failed") => {
                                (Life::Failed(B), Some(Event::Failed))
                            }
                            (Life::Breaking(_), "the peer ended" | "the receiver stopped") => {
                                (Life::Failed(A), Some(Event::Failed))
                            }
                            // The sender ends with the first failure it finds.
                            (Life::Breaking(_), "the sender breaks") => {
                                (Life::Failed(B), Some(Event::Failed))
                            }
                            _ => (life, None),
                        };
                        // A closed one still moves on, for its threads to end,
                        // but its socket is gone.
                        let told = told.filter(|_| !closed);
                        assert_eq!(stream.lock().life, to, "{case}");
                        assert_eq!(*events.lock().unwrap(), Vec::from_iter(told), "{case}");
                    }
                }
            }
        }
    }

    /// From the break on, no write succeeds, also not between the receiver's
    /// end and the failure the guest hears of.
    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn no_write_succeeds_once_the_connection_broke() {
        for _ in 0..1_000 {
            let stream = at(Life::Breaking(Errno(104)), 0, false);
            // Each has found no room once before the receiver ends.
            let ready = Arc::new(std::sync::Barrier::new(5));
            let writers = [(); 4].map(|()| {
                let (stream, ready) = (Arc::clone(&stream), Arc::clone(&ready));
                std::thread::spawn(move || {
                    let first = stream.write(b"x");
                    ready.wait();
                    if first != Err(Errno::EAGAIN) {
                        return first;
                    }
                    loop {
                        match stream.write(b"x") {
                            Err(Errno::EAGAIN) => {}
                            other => return other,
                        }
                    }
                })
            });
            ready.wait();
            std::thread::sleep(std::time::Duration::from_micros(20));
            stream.receiver_ends(Ok(false));
            for writer in writers {
                assert_eq!(writer.join().unwrap(), Err(Errno(104)));
            }
        }
    }
}
