//! Typed host filesystem boundary. Guest syscall numbers never cross it.
use paludarium_types::Errno;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

/// The clock of the wake-ups made where no machine's clock was entered
/// ([`wake_stamp`]).
static WAKEUPS: AtomicU64 = AtomicU64::new(0);
/// The clock last entered, for the wake-ups of a host thread that runs no
/// guest call while it is the only machine's ([`CLOCKS`]).
static RECENT: Mutex<Weak<WakeClock>> = Mutex::new(Weak::new());
/// The machines' clocks that exist. With more than one, a wake-up made
/// where none was entered is stamped by [`WAKEUPS`], as which machine's
/// it is is not known, and two machines' stamps are not comparable.
static CLOCKS: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    /// The clock of the machine whose guest call this host thread runs; a
    /// thread that ran one keeps the machine's host alive no longer than
    /// the machine.
    static ENTERED: std::cell::RefCell<Weak<WakeClock>> =
        const { std::cell::RefCell::new(Weak::new()) };
}

/// A machine's clock of wake-ups, which only goes forward and is never 0.
/// Once something on the machine wants wake-ups placed in time
/// ([`Self::time`]), as an epoll watching a timer, whose expiry is noticed
/// after it happened, it is the machine's monotonic time in half
/// nanoseconds: a wake-up as it happens takes an even stamp, moved on by
/// two where wake-ups come within one nanosecond or the host's clock is
/// coarser, and a timer's expiry placed at its deadline
/// ([`wake_stamp_at`]) the odd one after the deadline's, as Linux's timer
/// fires after it. Before, it counts the wake-ups, so a file no such epoll
/// needs does not read the host's clock. A count never passes the time, as
/// each wake-up takes more than a nanosecond.
pub struct WakeClock {
    host: Arc<dyn crate::Host>,
    last: AtomicU64,
    timed: std::sync::atomic::AtomicBool,
}
impl WakeClock {
    pub fn new(host: Arc<dyn crate::Host>) -> Arc<Self> {
        CLOCKS.fetch_add(1, Ordering::SeqCst);
        Arc::new(Self {
            host,
            last: AtomicU64::new(0),
            timed: std::sync::atomic::AtomicBool::new(false),
        })
    }
    /// The calling host thread runs a guest call of `clock`'s machine.
    pub fn enter(clock: &Arc<Self>) {
        ENTERED.with(|entered| {
            let mut entered = entered.borrow_mut();
            if std::ptr::eq(entered.as_ptr(), Arc::as_ptr(clock)) {
                return;
            }
            *entered = Arc::downgrade(clock);
            *RECENT.lock().unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(clock);
        });
    }
    /// The calling host thread runs no machine's calls any more
    /// ([`crate::end_thread`]).
    pub(crate) fn leave() {
        ENTERED.with(|entered| *entered.borrow_mut() = Weak::new());
    }
    /// Whether the calling host thread keeps a clock.
    #[cfg(test)]
    pub(crate) fn entered() -> bool {
        ENTERED.with(|entered| entered.borrow().upgrade().is_some())
    }
    /// From now on the wake-ups of the machine whose call the calling host
    /// thread runs are placed in time.
    pub fn time() {
        if let Some(clock) = ENTERED.with(|entered| entered.borrow().upgrade()) {
            clock.timed.store(true, Ordering::SeqCst);
        }
    }
    /// The next stamp. A count never passes the time, as each wake-up takes
    /// more than a nanosecond, so a stamp counted before [`Self::time`] is
    /// below every one placed in time after it; a host that cannot read the
    /// clock moves it on by two.
    fn stamp(&self) -> u64 {
        if !self.timed.load(Ordering::SeqCst) {
            return self.last.fetch_add(1, Ordering::SeqCst) + 1;
        }
        let now = self.host.clock(crate::ClockId::Monotonic).unwrap_or(0);
        self.advance(|last| now.saturating_mul(2).max((last + 2) & !1))
    }
    /// The stamp of a timer's expiry at `deadline` on the monotonic clock,
    /// noticed after it: the odd one just after the deadline's, so after
    /// every wake-up that happened by then and before every one after it;
    /// the clock moves on past it, so later stamps are above it.
    fn stamp_at(&self, deadline: u64) -> u64 {
        let at = deadline.saturating_mul(2) | 1;
        self.advance(|last| last.max(at));
        at
    }
    /// Moves the clock on to what `next` gives for its last stamp.
    fn advance(&self, next: impl Fn(u64) -> u64) -> u64 {
        let mut last = self.last.load(Ordering::SeqCst);
        loop {
            let next = next(last);
            match self
                .last
                .compare_exchange(last, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return next,
                Err(moved) => last = moved,
            }
        }
    }
}
impl Drop for WakeClock {
    fn drop(&mut self) {
        CLOCKS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Now, on the clock of the machine's wake-ups ([`WakeClock`]), which only
/// goes forward and is never 0: what a file stamps on the first wake-up a
/// waiter has not looked at yet ([`FirstWakes`]), and what an epoll stamps
/// on what it puts on its ready list, so that the list holds its files in
/// the order Linux's `rdllist` does.
pub fn wake_stamp() -> u64 {
    match stamping_clock() {
        Some(clock) => clock.stamp(),
        None => WAKEUPS.fetch_add(1, Ordering::SeqCst) + 1,
    }
}

/// As [`wake_stamp`], for a timer's expiry at `deadline` on the monotonic
/// clock that was noticed after it: placed at the deadline once the
/// machine's wake-ups are placed in time, and as it is noticed before.
pub fn wake_stamp_at(deadline: u64) -> u64 {
    match stamping_clock() {
        Some(clock) if clock.timed.load(Ordering::SeqCst) => clock.stamp_at(deadline),
        Some(clock) => clock.stamp(),
        None => WAKEUPS.fetch_add(1, Ordering::SeqCst) + 1,
    }
}

/// The clock of the machine whose call the calling host thread runs; for
/// a thread that runs none, the only machine's, as no other's stamps can
/// be compared with it.
fn stamping_clock() -> Option<Arc<WakeClock>> {
    if let Some(clock) = ENTERED.with(|entered| entered.borrow().upgrade()) {
        return Some(clock);
    }
    // The count and the clock last entered are read one after the other: a
    // machine made or dropped in between can leave the one read here not
    // the only one, or none. This wake-up is then stamped by the count, or
    // by a clock its waiter's other stamps did not come from, and an epoll
    // can list it out of order. Only a wake-up on a thread that runs no
    // call, while a machine is made or dropped, can meet this.
    if CLOCKS.load(Ordering::SeqCst) != 1 {
        return None;
    }
    RECENT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .upgrade()
}

/// What a wake-up is for (Linux's `key_to_poll`), as the bits of `poll` that
/// a waiter waits for: one that waits for none of them does not hear it.
pub mod wake_key {
    /// Bytes to read, as an eventfd and a terminal say it.
    pub const INPUT: u32 = 0x41;
    /// Room to write, as those say it: `EPOLLOUT` alone, though a terminal
    /// gives `EPOLLWRNORM` too.
    pub const OUTPUT: u32 = 0x4;
    /// Bytes to read, as a socket says it (`sock_def_readable`).
    pub const SOCKET_INPUT: u32 = 0xc3;
    /// Room to write, as a socket says it (`sock_def_write_space`).
    pub const SOCKET_OUTPUT: u32 = 0x304;
    /// No key: every waiter hears it, as of an error or a hang-up too.
    pub const ALL: u32 = !0;
}

/// What [`FileHandle::wakes_by_key`] tells: for each key a count that moves
/// with every wake-up of that key, and whether it moves by one a wake-up, so
/// that a move by two is two wake-ups; a count that does not may move by
/// more for one wake-up, and tells only that there was one.
pub type WakesByKey = [(u32, u64, bool); 4];

/// The keys for input, and those for output.
const WAYS: [u32; 2] = [wake_key::SOCKET_INPUT, wake_key::SOCKET_OUTPUT];
/// When a file first woke a waiter for something it waits for, since the
/// waiter last polled it ([`Self::take`]), by [`wake_stamp`]; 0 when it has
/// not, as Linux's `ep_poll_callback` lists an item at its first wake-up and
/// leaves it where it is at those after.
///
/// There is a time for input and one for output, because the emulator can
/// hear of input late, after output that came later:
///
/// - One wake-up sets, in one step and to one time, each of the two that it
///   is for and that is not set ([`WakeWatchers::woke_with`]). One with no
///   key is for both. None moves a time that is set.
/// - The earlier of the two is the file's place.
/// - A poll clears both in one step ([`Self::take`]), so a wake-up belongs
///   to one poll: the one that clears it, or, where it comes after that,
///   the next.
/// - The times are of the clock of the machine whose thread the wake-up is
///   on ([`WakeClock`]). A thread that runs no guest call has none to go by
///   while there is more than one machine, so its wake-ups are told but not
///   placed.
#[derive(Default)]
pub struct FirstWakes {
    /// What it waits for ([`wake_key`]).
    events: u32,
    /// For input and for output ([`WAYS`]).
    first: Mutex<[u64; 2]>,
    /// Whether either is set, changed only with them, under their lock: a
    /// poll that finds none takes no lock, as for each of many files that
    /// stay ready.
    heard: AtomicBool,
    /// Where it asks to be looked at, and by what name, if it does
    /// ([`Self::queued_on`]).
    queue: Option<(Arc<WokenQueue>, WaiterKey)>,
    /// It asked, and its waiter has not begun to look since.
    queued: AtomicBool,
    /// The address of the one whose place it takes ([`Self::instead_of`]),
    /// or 0.
    instead: usize,
}
/// What a waiter calls itself on its [`WokenQueue`].
pub type WaiterKey = (u32, usize);
/// The waiters whose files changed since they were last looked at, each
/// once, so that an epoll looks at these and not at every file it watches.
///
/// Files put waiters here under locks of their own, so nothing else is
/// locked while its lock is held.
#[derive(Default)]
pub struct WokenQueue(Mutex<Vec<WaiterKey>>);
impl WokenQueue {
    /// Puts those that asked since the last call in `asked`, which is empty
    /// and the room of which the next ones go in. Each asks no more until
    /// its waiter calls [`FirstWakes::looking`].
    pub fn take(&self, asked: &mut Vec<WaiterKey>) {
        asked.clear();
        std::mem::swap(
            &mut *self.0.lock().unwrap_or_else(PoisonError::into_inner),
            asked,
        );
    }
    /// Once there are more than `most`, leaves each of those that `watches`
    /// still knows once: a waiter that takes another's place asks anew,
    /// whether or not that one had.
    pub fn trim(&self, most: usize, watches: impl Fn(&WaiterKey) -> bool) {
        let mut asked = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if asked.len() > most {
            asked.sort_unstable();
            asked.dedup();
            asked.retain(watches);
        }
    }
}
impl FirstWakes {
    /// One that waits for `events`, and looks on its own.
    pub fn of(events: u32) -> Self {
        Self {
            events,
            ..Self::default()
        }
    }
    /// One that asks on `queue`, as `key`, to be looked at whenever its file
    /// may have changed ([`FileHandle::tells_every_change`]).
    pub fn queued_on(queue: &Arc<WokenQueue>, key: WaiterKey, events: u32) -> Self {
        Self {
            queue: Some((Arc::clone(queue), key)),
            ..Self::of(events)
        }
    }
    /// Takes the place of `old` among those the file tells
    /// ([`WakeWatchers`]), as `old` waits for something else from now on.
    /// `old` lives until this one is there.
    pub fn instead_of(self, old: &Arc<Self>) -> Self {
        Self {
            instead: Arc::as_ptr(old) as usize,
            ..self
        }
    }
    /// The waiter is about to look at the file. It says so before it looks,
    /// never after, so that a change while it looks asks again.
    pub fn looking(&self) {
        // Reads what the last to ask wrote, so that what that one changed
        // before it asked is seen by the look.
        self.queued.swap(false, Ordering::SeqCst);
    }
    /// Whether it asked and its waiter has not begun to look since.
    pub fn asked(&self) -> bool {
        self.queued.load(Ordering::SeqCst)
    }
    /// Has the waiter look at the file, unless it is asked to already.
    fn ask(&self) {
        if let Some((queue, key)) = &self.queue
            && !self.queued.swap(true, Ordering::SeqCst)
        {
            queue
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(*key);
        }
    }
    /// The first wake-up it waits for since the last poll.
    pub fn get(&self) -> Option<u64> {
        if !self.heard.load(Ordering::SeqCst) {
            return None;
        }
        Self::earlier(*self.first())
    }
    /// As [`Self::get`], as the waiter is about to poll the file: what wakes
    /// it from here on is a first wake-up again, so one while it polls is not
    /// lost.
    pub fn take(&self) -> Option<u64> {
        if !self.heard.load(Ordering::SeqCst) {
            return None;
        }
        let mut first = self.first();
        self.heard.store(false, Ordering::SeqCst);
        Self::earlier(std::mem::take(&mut *first))
    }
    fn first(&self) -> std::sync::MutexGuard<'_, [u64; 2]> {
        self.first.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn earlier(first: [u64; 2]) -> Option<u64> {
        first.into_iter().filter(|&at| at != 0).min()
    }
}

/// The waiters a file tells of its wake-ups ([`FileHandle::watch_wakes`]).
#[derive(Default)]
pub struct WakeWatchers {
    waiters: Mutex<Vec<(Weak<FirstWakes>, u32)>>,
    /// Whether there may be any, so that a file nobody watches takes no
    /// lock to find that out. A waiter is added before it first looks at the
    /// file, so a change that finds none here is seen by that look.
    any: AtomicBool,
}
impl WakeWatchers {
    /// One more waiter to tell, of every wake-up it waits for.
    pub fn add(&self, waiter: &Arc<FirstWakes>) {
        self.add_ways(waiter, wake_key::ALL);
    }
    /// One more waiter to tell, of wake-ups for `ways` ([`wake_key`]) and
    /// those with no key, for a file whose other way another file's wake-ups
    /// give.
    pub fn add_ways(&self, waiter: &Arc<FirstWakes>, ways: u32) {
        let mut waiters = self.waiters.lock().unwrap_or_else(PoisonError::into_inner);
        waiters.retain(|(w, _)| w.strong_count() != 0);
        let after = waiters
            .iter()
            .position(|(w, _)| w.as_ptr() as usize == waiter.instead)
            .map_or(waiters.len(), |at| at + 1);
        waiters.insert(after, (Arc::downgrade(waiter), ways));
        self.any.store(true, Ordering::SeqCst);
    }
    /// Whether anybody may watch the file.
    pub fn watched(&self) -> bool {
        self.any.load(Ordering::SeqCst)
    }
    /// What a poll of the file gives may have changed though the file woke
    /// nobody: each waiter looks at it again, which is no wake-up and has no
    /// place in time. Called once the change can be seen.
    pub fn look(&self) {
        if !self.any.load(Ordering::SeqCst) {
            return;
        }
        let waiters = self.waiters.lock().unwrap_or_else(PoisonError::into_inner);
        for (w, _) in &*waiters {
            if let Some(w) = w.upgrade() {
                w.ask();
            }
        }
    }
    /// The file woke its waiters for `key` ([`wake_key`]): each that waits
    /// for some of it, and had not heard of such a wake-up since it last
    /// polled the file, hears of this one.
    pub fn woke(&self, key: u32) {
        self.woke_with(key, wake_stamp);
    }
    /// The file woke every waiter, whatever it waits for: with no key, as a
    /// shutdown or a close does (`sk_state_change`,
    /// `wake_up_interruptible_all`), or for an error or a hang-up, which
    /// each waits for.
    pub fn woke_all(&self) {
        self.woke(wake_key::ALL);
    }
    /// As [`Self::woke_all`], where the waiters stand in one queue that Linux
    /// adds each to the front of and wakes from there: the one added last
    /// hears first, so an epoll lists it first.
    pub fn woke_all_newest_first(&self) {
        if !self.any.load(Ordering::SeqCst) {
            return;
        }
        let mut waiters = self.waiters.lock().unwrap_or_else(PoisonError::into_inner);
        waiters.retain(|(w, _)| w.strong_count() != 0);
        for w in waiters.iter().rev().filter_map(|(w, _)| w.upgrade()) {
            let mut first = w.first();
            if first.contains(&0) {
                let at = wake_stamp().max(1);
                for first in first.iter_mut().filter(|first| **first == 0) {
                    *first = at;
                }
                w.heard.store(true, Ordering::SeqCst);
            }
            drop(first);
            w.ask();
        }
        self.any.store(!waiters.is_empty(), Ordering::SeqCst);
    }
    /// As [`Self::woke`], for a wake-up stamped by `stamp`, which runs only
    /// for a waiter that has not heard yet: a timer's expiry, noticed after
    /// it came, is stamped at its deadline ([`wake_stamp_at`]). One told of
    /// late does not move a waiter that a later one has woken the same way
    /// meanwhile, nor one a wait has listed.
    pub fn woke_with(&self, key: u32, stamp: impl FnOnce() -> u64) {
        if !self.any.load(Ordering::SeqCst) {
            return;
        }
        // Read only for a waiter that has not heard yet, so a file no epoll
        // watches does not read the clock.
        let mut stamp = Some(stamp);
        let mut at = 0;
        let mut waiters = self.waiters.lock().unwrap_or_else(PoisonError::into_inner);
        waiters.retain(|&(ref w, ways)| {
            let Some(w) = w.upgrade() else {
                return false;
            };
            let heard = |way: u32| key == wake_key::ALL || key & way & ways & w.events != 0;
            if WAYS.into_iter().any(heard) {
                let mut first = w.first();
                for (way, first) in WAYS.into_iter().zip(&mut *first) {
                    if heard(way) && *first == 0 {
                        if let Some(stamp) = stamp.take() {
                            at = stamp().max(1);
                        }
                        *first = at;
                        w.heard.store(true, Ordering::SeqCst);
                    }
                }
            }
            w.ask();
            true
        });
        self.any.store(!waiters.is_empty(), Ordering::SeqCst);
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileStat {
    pub inode: u64,
    pub size: u64,
    pub mode: u32,
    /// The owner (`st_uid`) and group (`st_gid`): root, 0, unless `chown`
    /// changed them.
    pub uid: u32,
    pub gid: u32,
    pub links: u64,
    /// Signed nanoseconds since the Unix epoch; includes the former u64 range.
    pub mtime_ns: i128,
    /// A device file's number, as `stat`'s `st_rdev` encodes it (0 for any
    /// other file).
    pub rdev: u64,
    /// The 512-byte blocks the file takes (`st_blocks`), when the file
    /// system counts them; otherwise its size rounded up to them.
    pub blocks: Option<u64>,
    /// The inode flags `FS_IOC_GETFLAGS` gives (`FS_IMMUTABLE_FL`,
    /// `FS_APPEND_FL`, ...), of a file system that keeps them; else 0.
    pub attributes: u32,
}
/// What `statfs` reports about the filesystem holding a path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsStats {
    /// Linux's `f_type` magic number.
    pub kind: u64,
    pub block_size: u64,
    pub blocks: u64,
    pub blocks_free: u64,
    pub blocks_available: u64,
    pub files: u64,
    pub files_free: u64,
    pub name_max: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub name: Vec<u8>,
    pub inode: u64,
    pub kind: u8,
}
/// A file's extended attributes, by full name (`user.a`).
pub type Xattrs = std::collections::BTreeMap<Vec<u8>, Vec<u8>>;
/// Whether an open with `flags` lets its description read: the access modes
/// `O_RDONLY` and `O_RDWR`. The mode 3 asks for both permissions at the open,
/// and then lets it do neither.
#[must_use]
pub const fn lets_read(flags: u32) -> bool {
    matches!(flags & 3, 0 | 2)
}
/// Whether an open with `flags` lets its description write: `O_WRONLY` and
/// `O_RDWR` ([`lets_read`]).
#[must_use]
pub const fn lets_write(flags: u32) -> bool {
    matches!(flags & 3, 1 | 2)
}
/// Which of read and write a file has, as Linux's `FMODE_CAN_READ` and
/// `FMODE_CAN_WRITE`: a call for one it has not is `EINVAL` before its range
/// or its memory is looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operations {
    /// Both.
    Both,
    /// A read alone.
    Read,
    /// A write alone.
    Write,
    /// Neither.
    Neither,
    /// Both, which refuse every call (`EINVAL`) and never look at the memory.
    Refusing,
}
impl Operations {
    /// Whether the file has a write, or without `write` a read.
    pub fn has(self, write: bool) -> bool {
        match self {
            Self::Both | Self::Refusing => true,
            Self::Read => !write,
            Self::Write => write,
            Self::Neither => false,
        }
    }
}
pub trait FileHandle: Send + Sync {
    /// Whether [`Self::write`] itself refuses a write whose end would pass the
    /// largest position, `i64::MAX`, from where the position is then (`EINVAL`
    /// or `EFBIG`, also of an append), and cuts an append to what still fits.
    /// The kernel then need not ask for the position before every write, which
    /// for a host's file is a call to the host. One that wraps another gives
    /// that one's.
    fn refuses_past_end(&self) -> bool {
        false
    }
    /// Which of read and write the file has. A file that wraps another gives
    /// that one's.
    fn operations(&self) -> Operations {
        Operations::Both
    }
    /// The lock that keeps one write of the file whole against every other
    /// (Linux's `i_rwsem`), which all its descriptions open for writing
    /// share; none for a file whose writes are whole by themselves.
    fn write_lock(&self) -> Option<Arc<std::sync::Mutex<()>>> {
        None
    }
    /// The lock that keeps one `read`, `write` or `lseek` of this
    /// description's position whole against another (Linux's
    /// `f_pos_lock`, which regular files and directories have, with
    /// `FMODE_ATOMIC_POS`); none for other files.
    fn position_lock(&self) -> Option<&std::sync::Mutex<()>> {
        None
    }
    /// Guest poll mask and separate rising-edge generations for input/output.
    /// Kernel-owned descriptions override this; ordinary files cannot join epoll.
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        Err(Errno::EPERM)
    }
    /// Whether the generations [`Self::readiness`] gives are the file's
    /// wake-ups, as Linux's keyed wake-ups are (`wake_up_poll`): the input
    /// generation moves only as the file wakes its waiters for input
    /// (`POLLIN`, `POLLPRI`, `POLLRDNORM`, `POLLRDBAND`), the output one only
    /// for output, and both for `POLLERR` or `POLLHUP`. A wait for such a
    /// file looks at it again only once a generation moved for what it waits
    /// for (`pollwake`, `ep_poll_callback`). Without, any change anywhere
    /// makes a wait look again, but one that [`Self::wakes_heard`] answers.
    fn keyed_wakeups(&self) -> bool {
        false
    }
    /// How many wake-ups a wait for `events` heard of a file without
    /// [`Self::keyed_wakeups`], if the file can tell. It is asked only for a
    /// wait that some of the file's wake-ups pass by, though it is ready
    /// after them: one for `POLLPRI` or `POLLRDNORM` without `POLLIN`, or for
    /// `POLLWRNORM` without `POLLOUT`.
    fn wakes_heard(&self, _events: u32) -> Option<u64> {
        None
    }
    /// The wake-ups a file without [`Self::keyed_wakeups`] has given, apart
    /// by the events each told of (its key, [`wake_key`]), and under 0 those
    /// that told of none, if the file can tell ([`WakesByKey`]). An io_uring
    /// poll completes with the key of the wake-up that it hears.
    fn wakes_by_key(&self) -> Option<WakesByKey> {
        None
    }
    /// Has the file tell `waiter` of its first wake-ups since the waiter
    /// last looked ([`FirstWakes`]), so that an epoll puts a file that woke
    /// on its ready list at its first wake-up, as Linux's `rdllist` does;
    /// false for a file that does not, which an epoll puts there when it
    /// finds that it woke.
    fn watch_wakes(&self, _waiter: &Arc<FirstWakes>) -> bool {
        false
    }
    /// Whether the waiters of [`Self::watch_wakes`] hear, at the latest as
    /// it can be seen, of every change after which [`Self::readiness`] gives
    /// a bit it did not give or another generation, by a wake-up or by
    /// [`WakeWatchers::look`]. An epoll then looks at the file only after it
    /// heard of one; at any other, on every wait. The answer never
    /// changes while the file is open.
    fn tells_every_change(&self) -> bool {
        false
    }
    /// Wakes the waiters of [`Self::watch_wakes`] for what has happened to
    /// the file by now that it would else notice only as it is looked at, as
    /// a timer that expired. An epoll calls it as it is about to poll the
    /// file, so that such a wake-up belongs to that poll, and one that comes
    /// while it polls to the next.
    fn catch_up(&self) {}
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }
    fn stdio_channel(&self) -> Option<u32> {
        None
    }
    fn guest_path_hint(&self) -> Option<Vec<u8>> {
        None
    }
    /// Where the file is now and whether that name was taken away, as the
    /// dentry the description was opened by tells it (`d_path`): none for a
    /// handle that does not follow its file's renames and removals.
    fn dentry_path(&self) -> Option<(Vec<u8>, bool)> {
        None
    }
    /// The device of the mount it was opened on, which stays its own once
    /// that mount is gone from its place; none if it does not know.
    fn mount_device(&self) -> Option<u64> {
        None
    }
    /// The number of the mount it was opened through, which stays its own
    /// wherever that mount is now; none if it does not know.
    fn mount_held(&self) -> Option<u64> {
        None
    }
    /// A number that the mounts of that mount's file system have in common,
    /// and no others while the file is open; none if it does not know its
    /// mount.
    fn mount_superblock(&self) -> Option<usize> {
        None
    }
    /// The flags that mount has now, as `mount` takes them, `MS_RDONLY` for a
    /// read-only superblock too: those it was detached with, for one that is
    /// in no namespace. None if it does not know its mount.
    fn mount_flags(&self) -> Option<u32> {
        None
    }
    /// Whether that mount's superblock is read-only now, which refuses a
    /// write before the file's mode is asked. None if it does not know its
    /// mount.
    fn mount_superblock_read_only(&self) -> Option<bool> {
        None
    }
    /// What keeps that mount writable while it lasts, or `EROFS` where it is
    /// read-only. None if it does not know its mount.
    fn mount_writer(&self) -> Option<Result<Box<dyn std::any::Any + Send + Sync>, Errno>> {
        None
    }
    /// The mount the description is on with what the kernel keeps of where the
    /// file is, by the name it was opened by. None where it has no such pair to
    /// give: it knows no mount, or is no file of one.
    fn mount_place(&self) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        None
    }
    /// What `fstatfs` reports of that mount, wherever it is: the statistics
    /// of its file system, if the mount knows them, and its `f_flags`. None
    /// if it does not know its mount.
    fn mount_statfs(&self) -> Option<(Option<FsStats>, u64)> {
        None
    }
    /// A copy of that mount, which is in no namespace and has the flags the
    /// mount has now, for [`Self::reopen_on`]. None if it does not know its
    /// mount.
    fn mount_copy(&self) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        None
    }
    /// Whether a rename moved the file out of the root of the mount the
    /// description was opened through, which Linux's `d_path` names `/`
    /// ([`Self::dentry_path`] gives that name).
    fn out_of_mount(&self) -> bool {
        false
    }
    /// The mount a rename moved the file out of the root of
    /// ([`Self::out_of_mount`]): where that mount is, and where another
    /// mount shows its root, if one does.
    fn left_mount(&self) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
        None
    }
    /// Once the mount namespace the description was opened in has ended,
    /// its mounts detached: the name `d_path` gives from the root of the
    /// mount the file is in, and whether that name was taken away. None
    /// while the namespace lasts, or where the name is unchanged.
    fn detached_name(&self) -> Option<(Vec<u8>, bool)> {
        None
    }
    /// Tells the kernel's inotify watches of `mask` on this open file
    /// itself (`fsnotify_file`), for a handle that knows where its file is
    /// now; false leaves it to the caller.
    fn notify_event(&self, _mask: u32) -> bool {
        false
    }
    /// Tells the kernel's inotify watches of `mask`, a change to the file
    /// (`fsnotify_change`), for a handle that tells them of its changes.
    fn notify_change(&self, _mask: u32) {}
    /// Whether its open's `O_TRUNC` is still to empty the file, by
    /// [`Self::empty`], as the open waits to be let through.
    fn empties(&self) -> bool {
        false
    }
    /// Empties the file where [`Self::empties`] (`handle_truncate`).
    fn empty(&self) -> Result<(), Errno> {
        Ok(())
    }
    /// Whether a lease may be taken on this open file (`F_SETLEASE`), as a
    /// file system with `setlease` lets one: the kernel's files of a mounted
    /// file system and memfds, not pseudo files.
    fn leasable(&self) -> bool {
        false
    }
    /// The flags of its open this description keeps among its status
    /// flags, which an open by path drops (`O_CLOEXEC` of one fanotify
    /// opened, as `dentry_open` keeps all it is given).
    fn kept_open_flags(&self) -> u32 {
        0
    }
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno>;
    fn write(&self, buf: &[u8]) -> Result<usize, Errno>;
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno>;
    fn stat(&self) -> Result<FileStat, Errno>;
    fn truncate(&self, size: u64) -> Result<(), Errno>;
    /// Nonblocking attempt. Kernel owns interruptible blocking retries.
    fn flock(&self, op: u32) -> Result<(), Errno>;
    fn flags(&self) -> u32;
    /// Whether it was opened to read (`FMODE_READ`, [`lets_read`]).
    fn opened_to_read(&self) -> bool {
        lets_read(self.flags())
    }
    /// Whether it was opened to write (`FMODE_WRITE`, [`lets_write`]).
    fn opened_to_write(&self) -> bool {
        lets_write(self.flags())
    }
    fn set_flags(&self, flags: u32) -> Result<(), Errno>;
    /// Runs `f` on the file's extended attributes; `EOPNOTSUPP` if it has none.
    fn with_xattrs(&self, _f: &mut dyn FnMut(&mut Xattrs)) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// Runs `f` on the file's inode flags (`FileStat::attributes`), as a
    /// file system's `fileattr_get` and `fileattr_set` reach them;
    /// `EOPNOTSUPP` if it keeps none.
    fn with_attributes(&self, _f: &mut dyn FnMut(&mut u32)) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// The pages from index `first` to `last` that the file's page cache
    /// holds, as `cachestat` counts them: none for a file whose pages the
    /// emulator does not keep.
    fn cached_pages(&self, _first: u64, _last: u64) -> u64 {
        0
    }
    /// Whether the file is shmem's (Linux's `vma_is_shmem` for a mapping
    /// of it), with its pages kept here, as [`Self::cached_pages`] counts
    /// them: a memfd, or a file of a tmpfs a guest mounted or of
    /// `/dev/shm`. A file of the in-memory file system from start-up says
    /// it is on a tmpfs but is not taken for one here, as it stands for the
    /// files a guest has on disk; nor is a host's file, on its tmpfs too.
    fn shmem_pages(&self) -> bool {
        false
    }
    /// Whether a mapping of the file is placed at a 2 MiB boundary, as
    /// Linux's `shmem_get_unmapped_area` places one of a file of a tmpfs
    /// mount whose `huge=` is not `never`, which may have huge folios.
    fn huge_placement(&self) -> bool {
        false
    }
    /// `fchmod`: replaces the permission bits with the low 12 bits of `mode`.
    fn set_mode(&self, _mode: u32) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }
    /// `fchown`: sets the owner and group; `None` leaves that one as it is.
    fn set_owner(&self, _uid: Option<u32>, _gid: Option<u32>) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }
    /// `futimens`: sets the access and modification times in nanoseconds
    /// since the Unix epoch; `None` leaves that time as it is.
    fn set_times(&self, _atime: Option<i128>, _mtime: Option<i128>) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }
    /// The file system the file is on, as `fstatfs`'s `f_type` numbers it
    /// (`TMPFS_MAGIC` for an in-memory one), which decides what
    /// `RWF_NOWAIT` and `RWF_DONTCACHE` a regular file takes: 0 for a host's
    /// file system Linux has no number for (macOS's, Windows'), and none
    /// for a file the kernel makes (`/proc`) or one whose file system cannot
    /// be told, which then takes neither flag.
    fn file_system(&self) -> Option<u64> {
        None
    }
    /// `fsync` and `fdatasync`. Kinds that cannot be synchronised (pipes,
    /// sockets, terminals, devices) give `EINVAL`, as on Linux.
    fn sync(&self) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    /// Reads from `offset` without moving the file position, filling `buf`
    /// unless the file ends first; `mmap` copies a file in with it. Kinds
    /// that cannot be mapped (pipes, sockets, terminals, devices, generated
    /// files) give `ENODEV`, as on Linux.
    fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::ENODEV)
    }
    /// Writes `buf` at `offset` without moving the file position (`pwrite`);
    /// an `O_APPEND` file appends instead, as on Linux. Kinds without it give
    /// `ENODEV`, and the kernel then writes through the file position.
    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize, Errno> {
        Err(Errno::ENODEV)
    }
    /// [`Self::write_at`] with `RWF_NOAPPEND`: at `offset` even in an
    /// `O_APPEND` file, growing it as needed, without moving the file
    /// position. A file that does not append writes as `write_at` does; an
    /// appending one of a kind without it gives `ENODEV`, and one whose host
    /// cannot turn its append off `EOPNOTSUPP`.
    fn write_at_unappended(&self, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        if self.flags() & 0o2000 == 0 {
            self.write_at(offset, buf)
        } else {
            Err(Errno::ENODEV)
        }
    }
    /// `fallocate`'s `FALLOC_FL_PUNCH_HOLE`: the bytes from `offset` to
    /// `offset + len` read as zeros afterwards, at those offsets even in an
    /// `O_APPEND` file, and the size stays; a file with holes frees the pages
    /// the range covers. Kinds without it give `EOPNOTSUPP`.
    fn zero_range(&self, _offset: u64, _len: u64) -> Result<(), Errno> {
        Err(Errno(95))
    }
    /// Writes `buf` at `offset` in place, at that offset even in an
    /// `O_APPEND` file, without moving the file position or growing the file
    /// (what lies past its end is left out): how the pages a shared mapping
    /// changed reach the file. Kinds that cannot be mapped give `ENODEV`.
    fn write_back(&self, _offset: u64, _buf: &[u8]) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }
    /// `fallocate` without a mode: allocates the range without changing what
    /// it reads. A file without holes has every byte allocated already.
    fn allocate(&self, _offset: u64, _len: u64) -> Result<(), Errno> {
        Ok(())
    }
    /// Takes the holes of `[offset, offset+len)` in as the file's pages,
    /// all or none (`ENOSPC` past a tmpfs mount's size): the holes
    /// `MADV_COLLAPSE` fills and the page a `userfaultfd` fills in a shmem
    /// file. Files whose pages the emulator does not keep have none.
    fn charge(&self, _offset: u64, _len: u64) -> Result<(), Errno> {
        Ok(())
    }
    /// Gives back the holes [`Self::charge`] took in, for a fill that then
    /// failed.
    fn uncharge(&self, _offset: u64, _len: u64) {}
    /// Takes in the page at `offset` for a fault of a shmem file's mapping,
    /// as `shmem_fault` does, in a large folio where the mount's `huge=`
    /// and the mapping allow one: `order` is the largest whose aligned
    /// extent around the page lies in the mapping at an offset aligned as
    /// its address (0 for none), `advised` its `MADV_HUGEPAGE` (`true`) or
    /// `MADV_NOHUGEPAGE`. `ENOSPC` past the mount's size.
    fn fault(&self, _offset: u64, _order: u8, _advised: Option<bool>) -> Result<(), Errno> {
        Ok(())
    }
    /// Opens the same file again with `flags` (an access mode, `O_TRUNC`,
    /// `O_APPEND`, `O_DIRECTORY`), as a new open file description with an
    /// offset of its own: how a link in `/proc/self/fd` opens a file no
    /// path names any more. Kinds without it give `ENXIO`.
    fn reopen(&self, _flags: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        Err(Errno(6))
    }
    /// Whether [`Self::reopen`] can open the file again, for a caller that
    /// must know before it tries: `true` for each kind that has its own,
    /// where the host lets it.
    fn reopens(&self) -> bool {
        false
    }
    /// [`Self::reopen`] through `_mount` ([`Self::mount_copy`]) instead of
    /// the mount this one was opened through.
    fn reopen_on(
        &self,
        flags: u32,
        _mount: &(dyn std::any::Any + Send + Sync),
    ) -> Result<Arc<dyn FileHandle>, Errno> {
        self.reopen(flags)
    }
}
/// What a call gives a file it makes, as the file appears: its permission bits
/// and the IDs of its maker. In a set-group-ID directory the file takes that
/// one's group, whatever `gid` says. A directory takes the bit too, in a mounted
/// host directory where the host gives it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct New {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// What the maker saw of the directory when it chose `mode` for a file
    /// that is no directory, for the file system to hold against the
    /// directory it makes the file in ([`New::settled`]). `None` where the
    /// maker did not look.
    pub above: Option<Look>,
}
/// A maker's look at the directory a file goes into.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Look {
    /// The group the directory gave then, if it was set-group-ID.
    pub group: Option<u32>,
    /// Whether the maker took a set-group-ID bit out of the mode for that
    /// group, of which it is no member.
    pub lost: bool,
}
impl New {
    /// The mode of a file that is no directory, made in a directory that
    /// gives the group `now` (`None`: the file keeps its maker's). The file's
    /// group and its set-group-ID bit are so decided by this one directory,
    /// as Linux's `inode_init_owner` and `mode_strip_sgid` decide them: the
    /// maker's choice where it saw the same, the bit back where the directory
    /// gives no group after all, and no bit beside a group the maker did not
    /// see, as for one who is not of it.
    pub fn settled(self, now: Option<u32>) -> u32 {
        const RUNS_AS_GROUP: u32 = 0o2010;
        match (self.above, now) {
            (None, _) => self.mode,
            (Some(look), now) if look.group == now => self.mode,
            (Some(look), None) if look.lost => self.mode | 0o2000,
            (Some(_), Some(_)) if self.mode & RUNS_AS_GROUP == RUNS_AS_GROUP => self.mode & !0o2000,
            _ => self.mode,
        }
    }
}
/// A file of root's.
impl From<u32> for New {
    fn from(mode: u32) -> Self {
        Self {
            mode,
            uid: 0,
            gid: 0,
            above: None,
        }
    }
}
pub trait HostFs: Send + Sync {
    /// The directory an absolute path and an absolute symbolic link start
    /// from, and that `..` does not leave: `/`, or the root a process gave
    /// itself with `chroot` (Linux's `fs->root`). Paths given to and taken
    /// from the filesystem are still from the machine's root.
    fn root(&self) -> &[u8] {
        b"/"
    }
    /// [`Self::open_as`], where a file it makes is root's.
    fn open(&self, path: &[u8], flags: u32, mode: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        self.open_as(path, flags, mode.into())
    }
    /// Opens the file at `path`, which is made as `new` says if it is not there
    /// and `flags` have `O_CREAT`.
    fn open_as(&self, path: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno>;
    fn metadata(&self, path: &[u8], follow: bool) -> Result<FileStat, Errno>;
    /// Where the walk of `path` ends, its last link followed with `follow`:
    /// the path without symbolic links, and whether the file is there (its
    /// last name need not be). `None` when the walk fails, and from a file
    /// system that does not tell.
    fn walk_end(&self, _path: &[u8], _follow: bool) -> Option<(Vec<u8>, bool)> {
        None
    }
    /// Whether the directory `path` is in may find it by other spellings of
    /// its last name too, as in another case: false where that cannot be
    /// told. The file is there, and its directories are resolved.
    fn takes_spellings(&self, _path: &[u8]) -> bool {
        false
    }
    /// The last name of `path` as its directory lists it, where that is
    /// another spelling of it: none where it is the same, or cannot be told.
    fn listed_name(&self, _path: &[u8]) -> Option<Vec<u8>> {
        None
    }
    /// [`Self::mkdir_as`] of a directory of root's.
    fn mkdir(&self, path: &[u8], mode: u32) -> Result<(), Errno> {
        self.mkdir_as(path, mode.into())
    }
    fn mkdir_as(&self, path: &[u8], new: New) -> Result<(), Errno>;
    fn unlink(&self, path: &[u8], directory: bool) -> Result<(), Errno>;
    fn link(&self, old: &[u8], new: &[u8]) -> Result<(), Errno>;
    /// [`Self::symlink_as`] of a link of root's.
    fn symlink(&self, target: &[u8], path: &[u8]) -> Result<(), Errno> {
        self.symlink_as(target, path, 0o777.into())
    }
    /// Makes a symbolic link, whose mode is not that of `new`: 0777, or in a
    /// mounted host directory what the host gives it.
    fn symlink_as(&self, target: &[u8], path: &[u8], new: New) -> Result<(), Errno>;
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno>;
    /// [`Self::readlink`] for a walk that follows the link at `path`, whose
    /// directories are resolved: `ELOOP` where its mount follows none
    /// (`MNT_NOSYMFOLLOW`).
    fn follow_link(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        self.readlink(path)
    }
    fn rename(&self, old: &[u8], new: &[u8]) -> Result<(), Errno>;
    /// `renameat2` with `flags`: `RENAME_NOREPLACE` (1) refuses to replace
    /// a file (`EEXIST`) and `RENAME_EXCHANGE` (2) swaps the two names. A
    /// filesystem without them gives `EINVAL`, as Linux's do.
    fn rename_with(&self, old: &[u8], new: &[u8], flags: u32) -> Result<(), Errno> {
        if flags == 0 {
            self.rename(old, new)
        } else {
            Err(Errno::EINVAL)
        }
    }
    fn read_dir(&self, path: &[u8]) -> Result<Vec<DirectoryEntry>, Errno>;
    /// `statfs`: the filesystem that holds `path` (which must exist).
    fn statfs(&self, _path: &[u8]) -> Result<FsStats, Errno> {
        Err(Errno::ENOSYS)
    }
    /// `mknod` of a socket (`S_IFSOCK`) at `path`, which must not exist, made
    /// as `new` says, as `bind` of an AF_UNIX socket to a
    /// path makes one; its status, whose inode the socket is found by.
    fn make_socket(&self, _path: &[u8], _new: New) -> Result<FileStat, Errno> {
        Err(Errno::EPERM)
    }
    /// Makes a FIFO at `path` as `new` says, as
    /// `mknod` with `S_IFIFO` makes one; its status.
    fn make_fifo(&self, _path: &[u8], _new: New) -> Result<FileStat, Errno> {
        Err(Errno::EPERM)
    }
    /// `O_TMPFILE`: a regular file with no name in the directory `dir`,
    /// made as `new` says, opened with `flags`. With no
    /// `O_EXCL` (`0o200`) a name can be given to it later
    /// ([`Self::link_file`]). A file system that makes none gives
    /// `EOPNOTSUPP`, as Linux's without `tmpfile`.
    fn tmpfile(&self, _dir: &[u8], _flags: u32, _new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        Err(Errno(95))
    }
    /// Gives the open `file`, which has no name, the name `new`, as `linkat`
    /// gives one to a file `O_TMPFILE` made: `ENOENT` for a file that
    /// cannot take one (one removed, or made with `O_EXCL`), `EXDEV` for a
    /// file of another file system.
    fn link_file(&self, _file: &dyn FileHandle, _new: &[u8]) -> Result<(), Errno> {
        Err(Errno::ENOENT)
    }
    /// As [`FileHandle::with_xattrs`], for `path`; with `follow` false a final
    /// symbolic link itself is meant.
    fn with_xattrs(
        &self,
        _path: &[u8],
        _follow: bool,
        _f: &mut dyn FnMut(&mut Xattrs),
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// As [`FileHandle::with_attributes`], for `path`; with `follow` false a
    /// final symbolic link itself is meant.
    fn with_attributes(
        &self,
        _path: &[u8],
        _follow: bool,
        _f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// [`Self::with_xattrs`] for an `f` that may change them, which a
    /// read-only mount refuses (`EROFS`).
    fn change_xattrs(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut Xattrs),
    ) -> Result<(), Errno> {
        self.with_xattrs(path, follow, f)
    }
    /// [`Self::with_attributes`] for an `f` that may change them, which a
    /// read-only mount refuses (`EROFS`).
    fn change_attributes(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        self.with_attributes(path, follow, f)
    }
    /// `chmod`: replaces the permission bits of `path` (following a final
    /// symbolic link) with the low 12 bits of `mode`.
    fn set_mode(&self, _path: &[u8], _mode: u32) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }
    /// `fchownat`: as [`FileHandle::set_owner`], for `path`; with `follow`
    /// false a final symbolic link itself is changed.
    fn set_owner(
        &self,
        _path: &[u8],
        _follow: bool,
        _uid: Option<u32>,
        _gid: Option<u32>,
    ) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }
    /// `utimensat`: as [`FileHandle::set_times`], for `path`; with `follow`
    /// false a final symbolic link itself is changed.
    fn set_times(
        &self,
        _path: &[u8],
        _follow: bool,
        _atime: Option<i128>,
        _mtime: Option<i128>,
    ) -> Result<(), Errno> {
        Err(Errno::EPERM)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host whose monotonic clock is set by hand.
    #[derive(Default)]
    struct Clocked(AtomicU64);
    impl crate::Host for Clocked {
        fn read_stdin(&self, _: &mut [u8]) -> Result<usize, Errno> {
            Ok(0)
        }
        fn write_stdout(&self, buf: &[u8]) -> Result<usize, Errno> {
            Ok(buf.len())
        }
        fn write_stderr(&self, buf: &[u8]) -> Result<usize, Errno> {
            Ok(buf.len())
        }
        fn random_bytes(&self, buf: &mut [u8]) -> Result<(), crate::Error> {
            buf.fill(0);
            Ok(())
        }
        /// `u64::MAX` stands for a host that cannot read the clock.
        fn clock(&self, _: crate::ClockId) -> Result<u64, Errno> {
            match self.0.load(Ordering::SeqCst) {
                u64::MAX => Err(Errno::ENOSYS),
                now => Ok(now),
            }
        }
    }

    /// Taken by the tests that make machines' clocks, whose count is the
    /// process's.
    static MACHINES: Mutex<()> = Mutex::new(());

    /// A wake-up for both ways sets both times in one step, a poll clears
    /// both in one, and the flag changes with them: whoever takes the lock
    /// finds both set and the flag up, or neither. So no wake-up is half one
    /// poll's and half the next one's, and none is lost.
    #[test]
    fn the_times_of_a_wake_up_and_their_flag_change_in_one_step() {
        const LOOKS: usize = 200_000;
        let watchers = WakeWatchers::default();
        let waiter = Arc::new(FirstWakes::of(1 | 4));
        watchers.add(&waiter);
        let (done, mut wrong) = (AtomicBool::new(false), 0);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    // Its own stamp: this thread would take another test's.
                    watchers.woke_with(wake_key::ALL, || 1);
                }
            });
            s.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    waiter.take();
                }
            });
            for _ in 0..LOOKS {
                let first = waiter.first();
                let set = first[0] != 0;
                let heard = waiter.heard.load(Ordering::SeqCst);
                wrong += usize::from((first[1] != 0) != set || heard != set);
            }
            done.store(true, Ordering::SeqCst);
        });
        assert_eq!(wrong, 0, "of {LOOKS}");
    }

    #[test]
    fn a_wake_is_counted_then_stamped_at_its_machines_time_and_only_goes_forward() {
        let _one = MACHINES.lock().unwrap_or_else(PoisonError::into_inner);
        let host = Arc::new(Clocked::default());
        let clock = WakeClock::new(Arc::clone(&host) as Arc<dyn crate::Host>);
        // On another thread, so no other test's clock is entered there.
        let stamps = std::thread::spawn(move || {
            WakeClock::enter(&clock);
            host.0.store(5_000, Ordering::SeqCst);
            // Counted until something wants them in time.
            let counted = [wake_stamp(), wake_stamp()];
            WakeClock::time();
            let at_time = wake_stamp();
            // Two in one nanosecond, and a clock that went back.
            let same = wake_stamp();
            host.0.store(4_000, Ordering::SeqCst);
            let back = wake_stamp();
            host.0.store(0, Ordering::SeqCst);
            let zero = wake_stamp();
            host.0.store(9_000, Ordering::SeqCst);
            (counted, [at_time, same, back, zero, wake_stamp()])
        })
        .join()
        .unwrap();
        assert_eq!(stamps, ([1, 2], [10_000, 10_002, 10_004, 10_006, 18_000]));
    }

    #[test]
    fn a_thread_that_runs_no_call_stamps_by_the_only_machine_or_by_none() {
        let _one = MACHINES.lock().unwrap_or_else(PoisonError::into_inner);
        let last = |clock: &WakeClock| clock.last.load(Ordering::SeqCst);
        let host = Arc::new(Clocked(AtomicU64::new(7_000)));
        let a = WakeClock::new(Arc::clone(&host) as Arc<dyn crate::Host>);
        let entered = Arc::clone(&a);
        let (dropped, with_error) = std::thread::spawn(move || {
            // A machine gone is not kept alive by the clock its call entered.
            let gone = Arc::new(Clocked::default());
            let clock = WakeClock::new(Arc::clone(&gone) as Arc<dyn crate::Host>);
            WakeClock::enter(&clock);
            drop(clock);
            let held = Arc::strong_count(&gone);
            WakeClock::enter(&entered);
            WakeClock::time();
            // A host that cannot read the clock still moves it on.
            host.0.store(u64::MAX, Ordering::SeqCst);
            let with_error = [wake_stamp(), wake_stamp()];
            host.0.store(7_000, Ordering::SeqCst);
            (held, with_error)
        })
        .join()
        .unwrap();
        assert_eq!(with_error, [2, 4]);
        assert_eq!(dropped, 1, "only the test holds the host");
        // With only this machine, a thread that runs no call stamps by it.
        let alone = std::thread::spawn(wake_stamp).join().unwrap();
        assert_eq!((alone, last(&a)), (14_000, 14_000));
        // With two, by neither: their stamps are not comparable.
        let b = WakeClock::new(Arc::new(Clocked::default()));
        let neither = std::thread::spawn(wake_stamp).join().unwrap();
        assert_eq!((last(&a), last(&b)), (14_000, 0));
        assert!(neither < 14_000);
    }

    #[test]
    fn an_expiry_is_placed_just_after_its_deadline_and_later_wakes_after_it() {
        let _one = MACHINES.lock().unwrap_or_else(PoisonError::into_inner);
        let host = Arc::new(Clocked(AtomicU64::new(5_000)));
        let clock = WakeClock::new(Arc::clone(&host) as Arc<dyn crate::Host>);
        let stamps = std::thread::spawn(move || {
            WakeClock::enter(&clock);
            // Before the clock is timed, an expiry is counted as noticed.
            let counted = wake_stamp_at(1_000);
            WakeClock::time();
            let at_deadline = wake_stamp();
            host.0.store(6_000, Ordering::SeqCst);
            let after = wake_stamp();
            // Expiries at the deadline of a wake-up, and after the last.
            let tied = wake_stamp_at(5_000);
            let late = wake_stamp_at(6_000);
            // Noticed in the same nanosecond: still after it.
            let next = wake_stamp();
            (counted, [at_deadline, tied, after, late, next])
        })
        .join()
        .unwrap();
        assert_eq!(stamps, (1, [10_000, 10_001, 12_000, 12_001, 12_002]));
    }

    /// A file and a filesystem that have only the methods they must have.
    #[test]
    fn a_waiter_asks_once_on_its_queue_until_it_looks() {
        let (queue, watchers) = (Arc::new(WokenQueue::default()), WakeWatchers::default());
        let asked = || {
            let mut asked = vec![(9, 9)];
            queue.take(&mut asked);
            asked
        };
        // Nobody watches yet: neither a look nor a wake-up finds a waiter.
        assert!(!watchers.watched());
        watchers.look();
        watchers.woke(wake_key::INPUT);
        watchers.woke_all_newest_first();
        let waiter = Arc::new(FirstWakes::queued_on(&queue, (3, 1), wake_key::INPUT));
        watchers.add(&waiter);
        assert!(watchers.watched() && !waiter.asked());
        assert_eq!(asked(), []);
        // Two changes ask once, and a look is no wake-up.
        watchers.look();
        watchers.look();
        assert!(waiter.asked());
        assert_eq!((asked(), waiter.get()), (vec![(3, 1)], None));
        // Taken from the queue, but its waiter has not begun to look.
        watchers.look();
        assert_eq!(asked(), []);
        waiter.looking();
        assert!(!waiter.asked());
        // Room to write is nothing it waits for, so no wake-up, but it looks.
        watchers.woke_with(wake_key::OUTPUT, || 5);
        assert_eq!((asked(), waiter.get()), (vec![(3, 1)], None));
        waiter.looking();
        watchers.woke_with(wake_key::INPUT, || 7);
        watchers.woke_with(wake_key::INPUT, || 8);
        assert_eq!((asked(), waiter.get()), (vec![(3, 1)], Some(7)));
        assert_eq!((waiter.take(), waiter.take()), (Some(7), None));
        // One that is gone is forgotten at the next wake-up.
        drop(waiter);
        watchers.woke(wake_key::INPUT);
        assert!(!watchers.watched());
        assert_eq!(asked(), []);
    }

    #[test]
    fn a_full_queue_keeps_each_watched_waiter_once() {
        let queue = Arc::new(WokenQueue::default());
        for key in [(2, 0), (1, 0), (2, 0), (3, 0)] {
            FirstWakes::queued_on(&queue, key, wake_key::INPUT).ask();
        }
        let mut asked = Vec::new();
        queue.trim(4, |_| false);
        assert_eq!(queue.0.lock().unwrap().len(), 4, "no more than the most");
        queue.trim(3, |&(fd, _)| fd != 3);
        queue.take(&mut asked);
        assert_eq!(asked, [(1, 0), (2, 0)]);
    }

    #[test]
    fn a_waiter_in_anothers_place_hears_in_its_turn_and_the_newest_first_where_asked() {
        // A count of its own, so that no other test's wake-ups come between.
        let _one = MACHINES.lock().unwrap_or_else(PoisonError::into_inner);
        let clock = WakeClock::new(Arc::new(Clocked::default()));
        std::thread::spawn(move || {
            WakeClock::enter(&clock);
            let watchers = WakeWatchers::default();
            let queue = Arc::new(WokenQueue::default());
            let waiter = |fd| FirstWakes::queued_on(&queue, (fd, 0), wake_key::INPUT);
            let (first, last) = (Arc::new(waiter(1)), Arc::new(waiter(2)));
            watchers.add(&first);
            watchers.add(&last);
            // Waits for something else from now on, where the first stood.
            let again = Arc::new(waiter(3).instead_of(&first));
            watchers.add(&again);
            drop(first);
            let mut asked = Vec::new();
            watchers.woke_all();
            queue.take(&mut asked);
            assert_eq!(asked, [(3, 0), (2, 0)]);
            assert_eq!(again.take(), last.take(), "one wake-up, one time");
            again.looking();
            last.looking();
            watchers.woke_all_newest_first();
            queue.take(&mut asked);
            assert_eq!(asked, [(2, 0), (3, 0)]);
            let (newest, oldest) = (last.get().unwrap(), again.get().unwrap());
            assert!(newest < oldest, "{newest} {oldest}");
            // Heard already: the time stays, though both look again.
            watchers.woke_all_newest_first();
            assert_eq!((last.get(), again.get()), (Some(newest), Some(oldest)));
        })
        .join()
        .unwrap();
    }

    #[test]
    fn a_waiter_told_of_one_way_hears_that_way_and_what_has_no_key() {
        let watchers = WakeWatchers::default();
        let waiter = Arc::new(FirstWakes::of(wake_key::INPUT | wake_key::OUTPUT));
        watchers.add_ways(&waiter, wake_key::SOCKET_OUTPUT);
        watchers.woke_with(wake_key::SOCKET_INPUT, || 3);
        assert_eq!(waiter.take(), None);
        watchers.woke_with(wake_key::SOCKET_OUTPUT, || 4);
        assert_eq!(waiter.take(), Some(4));
        watchers.woke_with(wake_key::ALL, || 5);
        assert_eq!(waiter.take(), Some(5));
    }

    #[test]
    fn an_access_mode_lets_a_description_read_write_both_or_neither() {
        let lets = |flags| (lets_read(flags), lets_write(flags));
        assert_eq!(
            [0, 1, 2, 3].map(lets),
            [(true, false), (false, true), (true, true), (false, false)]
        );
        let has = |of: Operations| (of.has(false), of.has(true));
        assert_eq!(has(Operations::Both), (true, true));
        assert_eq!(has(Operations::Read), (true, false));
        assert_eq!(has(Operations::Write), (false, true));
        assert_eq!(has(Operations::Neither), (false, false));
        assert_eq!(has(Operations::Refusing), (true, true));
    }

    struct BareFile;
    struct BareFs;
    impl FileHandle for BareFile {
        fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
            Ok(0)
        }
        fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
            Ok(buf.len())
        }
        fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
            Ok(0)
        }
        fn stat(&self) -> Result<FileStat, Errno> {
            Ok(FileStat::default())
        }
        fn truncate(&self, _: u64) -> Result<(), Errno> {
            Ok(())
        }
        fn flock(&self, _: u32) -> Result<(), Errno> {
            Ok(())
        }
        fn flags(&self) -> u32 {
            0
        }
        fn set_flags(&self, _: u32) -> Result<(), Errno> {
            Ok(())
        }
    }
    impl HostFs for BareFs {
        fn open_as(&self, _: &[u8], _: u32, _: New) -> Result<Arc<dyn FileHandle>, Errno> {
            Ok(Arc::new(BareFile))
        }
        fn metadata(&self, _: &[u8], _: bool) -> Result<FileStat, Errno> {
            Ok(FileStat::default())
        }
        fn mkdir_as(&self, _: &[u8], _: New) -> Result<(), Errno> {
            Ok(())
        }
        fn unlink(&self, _: &[u8], _: bool) -> Result<(), Errno> {
            Ok(())
        }
        fn link(&self, _: &[u8], _: &[u8]) -> Result<(), Errno> {
            Ok(())
        }
        fn symlink_as(&self, _: &[u8], _: &[u8], _: New) -> Result<(), Errno> {
            Ok(())
        }
        fn readlink(&self, _: &[u8]) -> Result<Vec<u8>, Errno> {
            Ok(Vec::new())
        }
        fn rename(&self, _: &[u8], _: &[u8]) -> Result<(), Errno> {
            Ok(())
        }
        fn read_dir(&self, _: &[u8]) -> Result<Vec<DirectoryEntry>, Errno> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn a_file_without_the_optional_methods_refuses_them_as_linux_does() {
        let file = BareFile;
        // The required methods, which the stand-in answers trivially.
        assert_eq!(file.read(&mut [0]), Ok(0));
        assert_eq!((file.write(b"x"), file.seek(0, 0)), (Ok(1), Ok(0)));
        assert_eq!(file.stat(), Ok(FileStat::default()));
        assert_eq!((file.truncate(0), file.flock(0)), (Ok(()), Ok(())));
        assert_eq!((file.flags(), file.set_flags(0)), (0, Ok(())));
        assert_eq!(file.readiness(), Err(Errno::EPERM));
        assert!(file.as_any().is_none());
        assert_eq!(file.stdio_channel(), None);
        assert_eq!(file.guest_path_hint(), None);
        assert_eq!(file.set_mode(0o644), Err(Errno::EPERM));
        assert_eq!(file.set_owner(Some(0), None), Err(Errno::EPERM));
        assert_eq!(file.set_times(Some(1), None), Err(Errno::EPERM));
        assert_eq!(file.sync(), Err(Errno::EINVAL));
        assert_eq!(file.read_at(0, &mut [0; 4]), Err(Errno::ENODEV));
        assert_eq!(file.write_at(0, b"x"), Err(Errno::ENODEV));
        assert_eq!(file.zero_range(0, 1), Err(Errno(95))); // EOPNOTSUPP
        assert_eq!(file.write_at_unappended(0, b"x"), Err(Errno::ENODEV));
        assert_eq!(file.write_back(0, b"x"), Err(Errno::ENODEV));
        assert_eq!(file.with_xattrs(&mut |_| ()), Err(Errno::EOPNOTSUPP));
        assert_eq!(file.with_attributes(&mut |_| ()), Err(Errno::EOPNOTSUPP));
        // ENXIO, on the mount the descriptor's link leads to too.
        assert!(!file.reopens());
        assert_eq!(file.reopen(0).err(), Some(Errno(6)));
        assert_eq!(file.reopen_on(0, &()).err(), Some(Errno(6)));
    }

    #[test]
    fn a_file_without_the_optional_methods_has_nothing_to_tell_or_to_hold() {
        let file = BareFile;
        assert_eq!(file.operations(), Operations::Both);
        assert!(file.opened_to_read() && !file.opened_to_write());
        assert!(!file.refuses_past_end());
        assert!(file.write_lock().is_none() && file.position_lock().is_none());
        // It wakes nobody, so an epoll asks it each time.
        assert!(!file.keyed_wakeups() && !file.tells_every_change());
        assert!(!file.watch_wakes(&Arc::new(FirstWakes::of(wake_key::INPUT))));
        file.catch_up();
        // It is on no mount and has no name.
        assert_eq!((file.dentry_path(), file.detached_name()), (None, None));
        assert_eq!((file.mount_device(), file.mount_held()), (None, None));
        assert_eq!((file.mount_superblock(), file.mount_flags()), (None, None));
        assert_eq!((file.mount_statfs(), file.left_mount()), (None, None));
        assert!(file.mount_copy().is_none() && !file.out_of_mount());
        assert_eq!(file.file_system(), None);
        // Nobody is told of what is done to it, and nobody can lease it.
        assert!(!file.notify_event(1) && !file.leasable());
        file.notify_change(1);
        assert_eq!((file.empties(), file.empty()), (false, Ok(())));
        assert_eq!(file.kept_open_flags(), 0);
        // Its pages are not counted or placed, and take no memory's limit.
        assert_eq!(file.cached_pages(0, 1), 0);
        assert!(!file.shmem_pages() && !file.huge_placement());
        assert_eq!((file.allocate(0, 1), file.charge(0, 1)), (Ok(()), Ok(())));
        file.uncharge(0, 1);
        assert_eq!(file.fault(0, 0, None), Ok(()));
    }

    #[test]
    fn a_filesystem_without_the_optional_methods_refuses_them() {
        let fs = BareFs;
        assert!(fs.open(b"/a", 0, 0).is_ok());
        assert_eq!(fs.metadata(b"/a", true), Ok(FileStat::default()));
        assert_eq!(
            (fs.mkdir(b"/d", 0), fs.unlink(b"/a", false)),
            (Ok(()), Ok(()))
        );
        assert_eq!(
            (fs.link(b"/a", b"/b"), fs.symlink(b"/a", b"/c")),
            (Ok(()), Ok(()))
        );
        assert_eq!(
            (fs.readlink(b"/c"), fs.read_dir(b"/")),
            (Ok(Vec::new()), Ok(Vec::new()))
        );
        assert_eq!(fs.rename(b"/a", b"/e"), Ok(()));
        assert_eq!(fs.statfs(b"/"), Err(Errno::ENOSYS));
        assert_eq!(fs.set_mode(b"/a", 0o644), Err(Errno::EPERM));
        assert_eq!(fs.set_owner(b"/a", true, None, None), Err(Errno::EPERM));
        assert_eq!(fs.set_times(b"/a", true, None, Some(1)), Err(Errno::EPERM));
        assert_eq!(fs.make_socket(b"/s", 0.into()), Err(Errno::EPERM));
        assert_eq!(fs.make_fifo(b"/p", 0.into()), Err(Errno::EPERM));
        assert_eq!(fs.tmpfile(b"/", 0, 0.into()).err(), Some(Errno(95))); // EOPNOTSUPP
        assert_eq!(fs.link_file(&BareFile, b"/f"), Err(Errno::ENOENT));
        let nothing = fs.with_xattrs(b"/a", true, &mut |_| ());
        assert_eq!(nothing, Err(Errno::EOPNOTSUPP));
        let nothing = fs.with_attributes(b"/a", true, &mut |_| ());
        assert_eq!(nothing, Err(Errno::EOPNOTSUPP));
        // A rename with no flags is the plain one; it knows no flag.
        assert_eq!(fs.rename_with(b"/a", b"/e", 0), Ok(()));
        assert_eq!(fs.rename_with(b"/a", b"/e", 1), Err(Errno::EINVAL));
        // Names are what they are, from its root.
        assert_eq!(
            (fs.root(), fs.follow_link(b"/c")),
            (&b"/"[..], Ok(Vec::new()))
        );
        assert_eq!(
            (fs.walk_end(b"/a", true), fs.listed_name(b"/a")),
            (None, None)
        );
        assert!(!fs.takes_spellings(b"/a"));
    }
}
