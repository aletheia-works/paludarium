//! AF_UNIX socket pairs, and pipes built on them, with the signals their
//! `O_ASYNC` sends. Buffers and peer lifetime belong to the Kernel.
use crate::events::{CLOEXEC, IN, INPUT, NONBLOCK, PRI, ROOM, ROOM_BAND, ReadinessHub};
use crate::fasync::{FileOwner, Notice, O_ASYNC, Reason, Registration};
use crate::files::{O_APPEND, O_DIRECT, O_NOATIME};
use crate::net_core::File;
use crate::socket_memory::HeldBytes;
use crate::syscalls::{Context, Outcome};
use crate::waits::Found;
use paludarium_host::net::fit;
use paludarium_host::{FileHandle, FileStat, wake_key};
use paludarium_types::Errno;
use paludarium_types::GuestAddr;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

// Per-stream flow-control window, not a per-guest memory/fd quota. Native
// queue capacity and packet accounting depend on the host; the oracle compares
// saturation, partial success and readiness transitions instead of byte counts.
pub(crate) const SEND_WINDOW: usize = 212_992;

/// The owner (`F_SETOWN`, `F_SETSIG`) and `O_ASYNC` registration of one
/// open file description of a pipe, as Linux keeps `f_owner` and the
/// `fasync` entry for each file.
#[derive(Default)]
pub(crate) struct Signalling {
    owner: FileOwner,
    registration: Option<Registration>,
    /// When `O_ASYNC` was turned on, by [`REGISTRATIONS`]: Linux's
    /// `fasync_insert_entry` puts a new entry first, so `kill_fasync`
    /// signals the latest first.
    since: u64,
}
/// Counts `O_ASYNC` registrations of pipe descriptions, to order them.
static REGISTRATIONS: AtomicU64 = AtomicU64::new(0);
/// The last socket cookie given (`net_cookie`'s counter), which every
/// family's sockets share.
static COOKIES: AtomicU64 = AtomicU64::new(0);
/// A new socket cookie, as `sock_gen_cookie` gives one when first asked.
pub(crate) fn new_cookie() -> u64 {
    COOKIES.fetch_add(1, Ordering::SeqCst) + 1
}
/// `SO_COOKIE`: the socket's cookie.
pub(crate) const SO_COOKIE: u32 = 57;
/// `SO_NETNS_COOKIE`: the cookie of the socket's network namespace.
pub(crate) const SO_NETNS_COOKIE: u32 = 71;
/// `SO_COOKIE` or `SO_NETNS_COOKIE` (`name`), as Linux's `sk_getsockopt`
/// gives them in `room` bytes: the socket's cookie, made when first asked
/// for, in at least 8 bytes (`EINVAL`), or its network namespace's `net`,
/// in exactly 8 (`EINVAL`).
pub(crate) fn cookie_option(
    name: u32,
    room: usize,
    cookie: impl FnOnce() -> u64,
    net: u64,
) -> Result<Vec<u8>, Errno> {
    let fits = if name == SO_COOKIE {
        room >= 8
    } else {
        room == 8
    };
    if !fits {
        return Err(Errno::EINVAL);
    }
    Ok(if name == SO_COOKIE { cookie() } else { net }
        .to_le_bytes()
        .to_vec())
}
/// Unidirectional anonymous pipe using the same buffered readiness transport.
pub(crate) struct PipeEnd {
    endpoint: Arc<SocketPairEnd>,
    reader: bool,
    /// One inode for both ends, as a pipe has on Linux.
    inode: u64,
    attributes: Arc<Attributes>,
    /// `O_NONBLOCK` of this open file description, which a pipe opened
    /// again through `/proc/self/fd` has of its own ([`FileHandle::reopen`]).
    nonblocking: AtomicBool,
    /// `O_DIRECT` of this description (`pipe2`, `F_SETFL`): its writes
    /// are packets ([`PipeBuf`], `is_packetized`). An open refuses it (`do_dentry_open`).
    direct: AtomicBool,
    /// `O_APPEND` and `O_NOATIME` of this description: a pipe keeps and
    /// tells them, and no more.
    unused: AtomicU32,
    /// The pipe's read and write ends, while some description holds each,
    /// which an open of the other end through a link takes.
    ends: Arc<Mutex<[Weak<SocketPairEnd>; 2]>>,
    /// The write end too, for a description of both opened `O_RDWR`, whose
    /// `endpoint` is the read end.
    writer: Option<Arc<SocketPairEnd>>,
    /// This description's owner and `O_ASYNC`, which the sides it reads or
    /// writes signal ([`Side`]'s `descriptions`).
    signalling: Arc<Mutex<Signalling>>,
    /// For a FIFO's description that a path opened, what tells its inotify
    /// watches of its close.
    closing: OnceLock<crate::inotify::Closing>,
}
/// The `user.*` attributes of a socket's inode, which Linux's sockfs keeps
/// (`sockfs_user_xattr_set`, since its dc0876b9846d).
#[derive(Default)]
pub(crate) struct SocketXattrs(Mutex<paludarium_host::Xattrs>);
impl SocketXattrs {
    /// Runs `f` on them, for a file's `with_xattrs`.
    pub(crate) fn with(
        &self,
        f: &mut dyn FnMut(&mut paludarium_host::Xattrs),
    ) -> Result<(), Errno> {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner));
        Ok(())
    }
}
/// What `fchmod`, `fchown` and `futimens` change on the inode of a pipe or
/// a socket, as Linux's `simple_setattr` keeps them: the mode, whose file
/// type stays, the owner and group, and the modification time; for a
/// FIFO's pipe also what stamps that time on each write ([`Stamp`]).
struct Attributes(Mutex<Owned>, OnceLock<Stamp>);
/// What a write that puts bytes in a FIFO calls with the time its ends
/// show, as Linux's `fifo_pipe_write` updates its inode's time: it gives
/// the time to stamp on the ends, once it stamped the node too, or `None`
/// when the time is still the one they show, or the mount that the end written
/// to was opened on is read-only.
pub(crate) type Stamp =
    Box<dyn Fn(i128, Option<&paludarium_vfs::HeldMount>) -> Option<i128> + Send + Sync>;
#[derive(Clone, Copy)]
struct Owned {
    mode: u32,
    uid: u32,
    gid: u32,
    mtime_ns: i128,
}
impl Attributes {
    fn new(mode: u32) -> Self {
        Self(
            Mutex::new(Owned {
                mode,
                uid: 0,
                gid: 0,
                mtime_ns: 0,
            }),
            OnceLock::new(),
        )
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, Owned> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn stat(&self, inode: u64) -> FileStat {
        let Owned {
            mode,
            uid,
            gid,
            mtime_ns,
        } = *self.lock();
        FileStat {
            inode,
            mode,
            uid,
            gid,
            mtime_ns,
            links: 1,
            ..FileStat::default()
        }
    }
    fn uid(&self) -> u32 {
        self.lock().uid
    }
    fn set_mode(&self, mode: u32) {
        let mut a = self.lock();
        a.mode = (a.mode & 0o170000) | (mode & 0o7777);
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) {
        let mut a = self.lock();
        a.uid = uid.unwrap_or(a.uid);
        a.gid = gid.unwrap_or(a.gid);
    }
    /// The access time is not kept, as no file's is here.
    fn set_times(&self, mtime: Option<i128>) {
        let mut a = self.lock();
        a.mtime_ns = mtime.unwrap_or(a.mtime_ns);
    }
}
#[cfg(test)]
mod pipe_tests {
    use super::*;
    fn pair() -> [Arc<PipeEnd>; 2] {
        PipeEnd::pair(0, Arc::default()).unwrap()
    }
    const NOBODY: PipeMaker = PipeMaker {
        user: 65534,
        resource: false,
        admin: false,
    };
    fn count(pages: &PipePages, user: u32) -> u64 {
        pages.change(user, 0, 0)
    }
    #[test]
    fn pipes_charge_their_makers_pages_within_the_limits() {
        let pages = Arc::new(PipePages::default());
        pages.set_soft(40);
        let max = 1 << 20;
        // Two pipes of 16 pages, then one past the soft limit of 2.
        let first = pair();
        first[0].start_within(max, NOBODY, &pages).unwrap();
        let second = pair();
        second[0].start_within(max, NOBODY, &pages).unwrap();
        assert_eq!(count(&pages, 65534), 32);
        let third = pair();
        third[0].start_within(max, NOBODY, &pages).unwrap();
        assert_eq!(third[0].size(), 8192);
        assert_eq!(count(&pages, 65534), 34);
        // Growing past the soft limit is EPERM and counts nothing; a
        // shrink is let through and gives pages back.
        assert_eq!(third[0].set_size(65536, max, NOBODY), Err(Errno::EPERM));
        assert_eq!(count(&pages, 65534), 34);
        assert_eq!(first[0].set_size(4096, max, NOBODY), Ok(4096));
        assert_eq!(count(&pages, 65534), 19);
        // CAP_SYS_RESOURCE or CAP_SYS_ADMIN is not held to the limits.
        let admin = PipeMaker {
            admin: true,
            ..NOBODY
        };
        assert_eq!(third[0].set_size(1 << 16, max, admin), Ok(65536));
        assert_eq!(count(&pages, 65534), 33);
        // Past the hard limit there is no pipe, and nothing is counted.
        pages.set_hard(40);
        let fourth = pair();
        assert_eq!(fourth[0].start_within(max, NOBODY, &pages), Ok(()));
        assert_eq!(count(&pages, 65534), 35);
        let fifth = pair();
        pages.set_hard(36);
        assert_eq!(fifth[0].start_within(max, NOBODY, &pages), Err(()));
        assert_eq!(count(&pages, 65534), 35);
        // Each user has a count of its own, and a pipe that goes gives its
        // pages back.
        let root = PipeMaker { user: 0, ..NOBODY };
        let other = pair();
        other[0].start_within(max, root, &pages).unwrap();
        assert_eq!(count(&pages, 0), 16);
        drop(other);
        assert_eq!(count(&pages, 0), 0);
        drop((first, second, third, fourth));
        assert_eq!(count(&pages, 65534), 0);
    }
    #[test]
    fn a_wait_for_the_pipe_s_lock_shows_the_thread_uninterruptible() {
        let [r, w] = pair();
        let held = r.hold();
        let tif = Arc::new(crate::targets::Tif::default());
        let waiter = {
            let tif = Arc::clone(&tif);
            std::thread::spawn(move || {
                let _entered = tif.enter();
                drop(w.hold());
            })
        };
        let start = std::time::Instant::now();
        while !tif.uninterruptible() {
            assert!(start.elapsed() < std::time::Duration::from_secs(10));
            std::thread::yield_now();
        }
        drop(held);
        waiter.join().unwrap();
        assert!(!tif.uninterruptible());
    }
    #[test]
    fn transfer() {
        let [r, w] = pair();
        w.write(b"abc").unwrap();
        let mut b = [0; 3];
        assert_eq!(r.read(&mut b), Ok(3));
        assert_eq!(&b, b"abc");
    }
    #[test]
    fn eof_after_last_writer() {
        let [r, w] = pair();
        let copy = Arc::clone(&w);
        drop(w);
        assert_eq!(r.read(&mut [0]), Err(Errno::EAGAIN));
        drop(copy);
        assert_eq!(r.read(&mut [0]), Ok(0));
    }
    #[test]
    fn broken_pipe_after_reader() {
        let [r, w] = pair();
        drop(r);
        assert_eq!(w.write(b"x"), Err(Errno(32)));
    }
    #[test]
    fn direction_is_enforced() {
        let [r, w] = pair();
        assert_eq!(r.write(b"x"), Err(Errno::EBADF));
        assert_eq!(w.read(&mut [0]), Err(Errno::EBADF));
    }
    #[test]
    fn flags_and_seek() {
        let [r, w] = PipeEnd::pair(NONBLOCK | CLOEXEC, Arc::default()).unwrap();
        assert_eq!(r.flags(), NONBLOCK);
        assert_eq!(w.flags(), NONBLOCK | 1);
        r.set_flags(0).unwrap();
        assert_eq!(r.flags(), 0);
        assert_eq!(r.seek(0, 0), Err(Errno::ESPIPE));
    }
    #[test]
    fn a_reopened_end_is_a_description_of_its_own() {
        let [r, w] = pair();
        let again = w.reopen(1 | NONBLOCK).unwrap();
        assert_eq!(again.flags(), 1 | NONBLOCK);
        assert_eq!(w.flags(), 1);
        w.set_flags(NONBLOCK).unwrap();
        again.set_flags(0).unwrap();
        assert_eq!((w.flags(), again.flags()), (1 | NONBLOCK, 1));
        // The same pipe, whose write end stays open while either does.
        assert_eq!(again.write(b"x"), Ok(1));
        drop(w);
        let mut byte = [0];
        assert_eq!(r.read(&mut byte), Ok(1));
        assert_eq!(r.read(&mut byte), Err(Errno::EAGAIN));
        drop(again);
        assert_eq!(r.read(&mut byte), Ok(0));
    }
    #[test]
    fn each_description_has_its_own_owner_and_o_async() {
        let [r, _w] = pair();
        let again = r.reopen(0).unwrap();
        let again = again
            .as_any()
            .and_then(|v| v.downcast_ref::<PipeEnd>())
            .unwrap();
        let owner = FileOwner {
            id: 7,
            ..FileOwner::default()
        };
        r.set_file_owner(owner.clone());
        r.set_async(Some(Registration {
            processes: Weak::new(),
            fd: 3,
        }));
        assert_eq!(r.file_owner(), owner);
        assert_eq!(r.flags() & O_ASYNC, O_ASYNC);
        assert_eq!(again.file_owner(), FileOwner::default());
        assert_eq!(again.flags() & O_ASYNC, 0);
        // The read side signals each description open with O_ASYNC, the
        // latest registered first.
        again.set_async(Some(Registration {
            processes: Weak::new(),
            fd: 4,
        }));
        let sides = r.endpoint.lock_sides();
        let fds: Vec<i32> = SocketPairEnd::notice(&sides, r.endpoint.side, Reason::In)
            .iter()
            .map(|notice| notice.to.fd)
            .collect();
        assert_eq!(fds, [4, 3]);
    }
    #[test]
    fn a_pipe_opened_read_write_is_both_ends() {
        let [r, w] = pair();
        let both = w.reopen(2 | NONBLOCK).unwrap();
        assert_eq!(both.flags(), 2 | NONBLOCK);
        // Writable with room, readable once it holds data, never hung up.
        assert_eq!(both.readiness().unwrap().0, ROOM);
        assert_eq!(both.write(b"ab"), Ok(2));
        assert_eq!(both.readiness().unwrap().0, INPUT | ROOM);
        let mut byte = [0];
        assert_eq!(both.read(&mut byte), Ok(1));
        assert_eq!(r.read(&mut byte), Ok(1));
        assert_eq!(byte, *b"b");
        // With every other description gone it is still both: no end of
        // the pipe, and no EPIPE.
        drop((r, w));
        assert_eq!(both.read(&mut byte), Err(Errno::EAGAIN));
        assert_eq!(both.readiness().unwrap().0, ROOM);
        assert_eq!(both.write(b"c"), Ok(1));
        assert_eq!(both.read(&mut byte), Ok(1));
        assert_eq!(byte, *b"c");
        // Through its link, each end opens as before.
        let reader = both.reopen(0).unwrap();
        assert_eq!(both.write(b"d"), Ok(1));
        assert_eq!(reader.read(&mut byte), Ok(1));
        assert_eq!(byte, *b"d");
        // Full, it is readable and not writable, as Linux's `pipe_poll`.
        let block = vec![0; 4096];
        while both.write(&block).is_ok() {}
        assert_eq!(both.readiness().unwrap().0, INPUT);
        assert_eq!(both.write(b"e"), Err(Errno::EAGAIN));
    }
    #[test]
    fn either_link_opens_either_end_even_after_it_closed() {
        let [r, w] = pair();
        // A writer through the read end, and a reader through the write end.
        let writer = r.reopen(1).unwrap();
        assert_eq!(writer.flags(), 1);
        let reader = w.reopen(0).unwrap();
        assert_eq!(writer.write(b"ab"), Ok(2));
        let mut byte = [0];
        assert_eq!(reader.read(&mut byte), Ok(1));
        assert_eq!(r.read(&mut byte), Ok(1));
        // Every writer gone: the end of the pipe, until a new one opens.
        drop((w, writer));
        assert_eq!(r.read(&mut byte), Ok(0));
        let writer = r.reopen(1 | NONBLOCK).unwrap();
        assert_eq!(r.read(&mut byte), Err(Errno::EAGAIN));
        assert_eq!(writer.write(b"c"), Ok(1));
        assert_eq!(reader.read(&mut byte), Ok(1));
        assert_eq!(byte, *b"c");
        // Every reader gone: a write is EPIPE, until a new reader opens,
        // which reads what was left unread, as Linux keeps the buffers.
        assert_eq!(writer.write(b"z"), Ok(1));
        drop((r, reader));
        assert_eq!(writer.write(b"d"), Err(Errno(32)));
        let reader = writer.reopen(0).unwrap();
        assert_eq!(writer.write(b"e"), Ok(1));
        let mut bytes = [0; 2];
        assert_eq!(reader.read(&mut bytes), Ok(2));
        assert_eq!(bytes, *b"ze");
    }
    #[test]
    fn readiness_transition() {
        let [r, w] = pair();
        assert_eq!(r.readiness().unwrap().0, 0);
        assert_eq!(w.readiness().unwrap().0, ROOM);
        w.write(b"x").unwrap();
        assert_eq!(r.readiness().unwrap().0, INPUT);
        drop(w);
        assert_eq!(r.readiness().unwrap().0, INPUT | 0x10);
    }
    #[test]
    fn buffered_bytes_before_eof() {
        let [r, w] = pair();
        w.write(b"ab").unwrap();
        drop(w);
        assert_eq!(r.read(&mut [0]), Ok(1));
        assert_eq!(r.read(&mut [0]), Ok(1));
        assert_eq!(r.read(&mut [0]), Ok(0));
    }
}
/// A new pipe holds 16 pages, as on Linux.
const PIPE_DEFAULT: usize = 16 * 4096;
/// A page: the most one of a pipe's buffers holds.
const PIPE_PAGE: usize = 4096;
/// The pages a new pipe of a user past `fs.pipe-user-pages-soft` holds.
const PIPE_MIN_PAGES: u64 = 2;
/// `fs.pipe-user-pages-soft` at first: 16 pages for each of 1024 files.
const PIPE_USER_PAGES_SOFT: u64 = 16 * 1024;

/// How many pages each user's pipes hold, by the kernel ID of the real user
/// that made each (a `user_struct`'s `pipe_bufs`), and the machine's
/// `fs.pipe-user-pages-soft` and `fs.pipe-user-pages-hard`, each 0 for no
/// limit. A user without `CAP_SYS_RESOURCE` and `CAP_SYS_ADMIN` past the
/// soft one has new pipes of 2 pages, and past the hard one none at all,
/// and past either may not grow a pipe.
pub(crate) struct PipePages {
    soft: AtomicU64,
    hard: AtomicU64,
    users: Mutex<BTreeMap<u32, u64>>,
}
impl Default for PipePages {
    fn default() -> Self {
        Self {
            soft: AtomicU64::new(PIPE_USER_PAGES_SOFT),
            hard: AtomicU64::new(0),
            users: Mutex::default(),
        }
    }
}
impl PipePages {
    /// `fs.pipe-user-pages-soft` and `fs.pipe-user-pages-hard`.
    pub(crate) fn limits(&self) -> (u64, u64) {
        (
            self.soft.load(Ordering::SeqCst),
            self.hard.load(Ordering::SeqCst),
        )
    }
    pub(crate) fn set_soft(&self, pages: u64) {
        self.soft.store(pages, Ordering::SeqCst);
    }
    pub(crate) fn set_hard(&self, pages: u64) {
        self.hard.store(pages, Ordering::SeqCst);
    }
    /// Moves `user`'s count from `old` pages of one pipe to `new`, giving
    /// what it counts then.
    fn change(&self, user: u32, old: u64, new: u64) -> u64 {
        let mut users = self.users.lock().unwrap_or_else(PoisonError::into_inner);
        let count = users.entry(user).or_default();
        *count = (*count + new).saturating_sub(old);
        let now = *count;
        if now == 0 {
            users.remove(&user);
        }
        now
    }
    /// Whether `count` is past the soft and the hard limit.
    fn past(&self, count: u64) -> (bool, bool) {
        let (soft, hard) = self.limits();
        (soft != 0 && count > soft, hard != 0 && count > hard)
    }
}
/// Who makes a pipe, for its pages: the kernel ID of its real user, and
/// whether it has `CAP_SYS_RESOURCE` (which `fs.pipe-max-size` and the
/// page limits ask) and `CAP_SYS_ADMIN` (which the page limits also take).
#[derive(Clone, Copy)]
pub(crate) struct PipeMaker {
    pub user: u32,
    pub resource: bool,
    pub admin: bool,
}
impl PipeMaker {
    /// The caller of credentials `creds`, whose real user's count a pipe
    /// goes on (`get_current_user`).
    pub(crate) fn of(creds: &crate::credentials::Credentials) -> Self {
        Self {
            user: creds.uid,
            resource: creds.capable(crate::credentials::CAP_SYS_RESOURCE),
            admin: creds.capable(crate::credentials::CAP_SYS_ADMIN),
        }
    }
    /// Whether the page limits hold for it (`pipe_is_unprivileged_user`).
    fn limited(self) -> bool {
        !self.resource && !self.admin
    }
}
/// A pipe's pages on its maker's count (`nr_accounted`).
struct PipeCharge {
    pages: Arc<PipePages>,
    user: u32,
    held: AtomicU64,
}
impl Drop for PipeCharge {
    fn drop(&mut self) {
        self.pages
            .change(self.user, self.held.load(Ordering::SeqCst), 0);
    }
}
/// One of a pipe's buffers, as Linux's `struct pipe_buffer` keeps it: its
/// unread bytes start `offset` into its page. A write of its own appends
/// to one that may `merge` (`PIPE_BUF_FLAG_CAN_MERGE`); a read stops at
/// the end of a `packet` (`PIPE_BUF_FLAG_PACKET`) and drops the rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PipeBuf {
    offset: usize,
    len: usize,
    packet: bool,
    merge: bool,
}
impl PipeBuf {
    /// A buffer of `len` bytes from the start of its page, which no write
    /// merges into, as `splice`, `vmsplice` and `tee` make them.
    pub(crate) fn spliced(len: usize, packet: bool) -> Self {
        Self {
            offset: 0,
            len,
            packet,
            merge: false,
        }
    }
}
/// How the bytes a pipe is given join its buffers.
pub(crate) enum PipeLayout {
    /// A `write`, as `anon_pipe_write`: the bytes past whole pages join
    /// the last buffer if it may merge and has room, and the rest go into
    /// new buffers of a page at most, packets if the description is
    /// `O_DIRECT`.
    Write { packet: bool },
    /// These buffers, in order, as `splice`, `vmsplice` and `tee` make
    /// them; as many whole ones as the pipe has room for.
    Buffers(Vec<PipeBuf>),
}
thread_local! {
    /// The layout of the pipe write this thread is making, which
    /// [`SocketPairEnd::send_data`] takes; a plain write without it.
    static PIPE_LAYOUT: std::cell::RefCell<Option<PipeLayout>> =
        const { std::cell::RefCell::new(None) };
}
impl PipeEnd {
    pub(crate) fn pair(flags: u32, hub: Arc<ReadinessHub>) -> Result<[Arc<Self>; 2], Errno> {
        Self::make(flags, hub, None)
    }
    /// The pipe of a FIFO, whose ends show the inode, mode and owner of the
    /// FIFO's node `node`, as Linux's inode of a FIFO is the file's.
    pub(crate) fn fifo(node: &FileStat, hub: Arc<ReadinessHub>) -> Result<[Arc<Self>; 2], Errno> {
        Self::make(0, hub, Some(node))
    }
    /// Has each write that puts bytes in this FIFO's pipe call `stamp`.
    pub(crate) fn stamp_writes(&self, stamp: Stamp) {
        let _ = self.attributes.1.set(stamp);
    }
    fn make(
        flags: u32,
        hub: Arc<ReadinessHub>,
        node: Option<&FileStat>,
    ) -> Result<[Arc<Self>; 2], Errno> {
        let [reader, writer] = SocketPairEnd::pair(1 | (flags & !O_DIRECT), hub)?;
        reader.pair.window.store(PIPE_DEFAULT, Ordering::SeqCst);
        reader.pair.pipe.store(true, Ordering::SeqCst);
        reader.shutdown(1)?;
        writer.shutdown(0)?;
        let (inode, attributes) = match node {
            Some(node) => {
                let attributes = Attributes::new(node.mode);
                attributes.set_owner(Some(node.uid), Some(node.gid));
                attributes.set_times(Some(node.mtime_ns));
                (node.inode, Arc::new(attributes))
            }
            None => (reader.inode, Arc::new(Attributes::new(0o010600))),
        };
        let ends = Arc::new(Mutex::new([
            Arc::downgrade(&reader),
            Arc::downgrade(&writer),
        ]));
        let ends = [
            Self {
                endpoint: reader,
                reader: true,
                inode,
                attributes: Arc::clone(&attributes),
                nonblocking: AtomicBool::new(flags & NONBLOCK != 0),
                // `__do_pipe_flags` gives O_DIRECT to the write end only.
                direct: AtomicBool::new(false),
                unused: AtomicU32::new(0),
                ends: Arc::clone(&ends),
                writer: None,
                signalling: Arc::default(),
                closing: OnceLock::new(),
            },
            Self {
                endpoint: writer,
                reader: false,
                inode,
                attributes,
                nonblocking: AtomicBool::new(flags & NONBLOCK != 0),
                direct: AtomicBool::new(flags & O_DIRECT != 0),
                unused: AtomicU32::new(0),
                ends,
                writer: None,
                signalling: Arc::default(),
                closing: OnceLock::new(),
            },
        ];
        Ok(ends.map(|end| {
            end.listen();
            Arc::new(end)
        }))
    }
}
impl PipeEnd {
    /// Keeps what tells this FIFO description's watches of its close.
    pub(crate) fn notify_close(&self, closing: crate::inotify::Closing) {
        let _ = self.closing.set(closing);
    }
    /// For a FIFO's description that a path opened, what tells its inotify
    /// watches of its close.
    pub(crate) fn closing(&self) -> Option<&crate::inotify::Closing> {
        self.closing.get()
    }
    /// [`FileHandle::reopen`], as the pipe end itself, which a FIFO keeps.
    pub(crate) fn open_again(&self, flags: u32) -> Result<Arc<Self>, Errno> {
        let (endpoint, reader, writer) = match flags & 3 {
            0 => (self.end(true), true, None),
            1 => (self.end(false), false, None),
            2 => (self.end(true), true, Some(self.end(false))),
            // As `fifo_open` answers the access mode 3.
            _ => return Err(Errno::EINVAL),
        };
        let description = Self {
            endpoint,
            reader,
            inode: self.inode,
            attributes: Arc::clone(&self.attributes),
            nonblocking: AtomicBool::new(flags & NONBLOCK != 0),
            direct: AtomicBool::new(false),
            unused: AtomicU32::new(flags & (O_APPEND | O_NOATIME)),
            ends: Arc::clone(&self.ends),
            writer,
            signalling: Arc::default(),
            closing: OnceLock::new(),
        };
        description.listen();
        Ok(Arc::new(description))
    }
}
impl PipeEnd {
    /// Puts this description on the sides it reads or writes, which signal
    /// it, dropping those of descriptions since closed.
    fn listen(&self) {
        let read_side = if self.reader {
            self.endpoint.side
        } else {
            1 - self.endpoint.side
        };
        let mut sides = self.endpoint.lock_sides();
        let mut join = |side: usize| {
            let descriptions = &mut sides[side].descriptions;
            descriptions.retain(|description| description.strong_count() != 0);
            descriptions.push(Arc::downgrade(&self.signalling));
        };
        if self.reader {
            join(read_side);
        }
        if !self.reader || self.writer.is_some() {
            join(1 - read_side);
        }
    }
    fn signalling(&self) -> std::sync::MutexGuard<'_, Signalling> {
        self.signalling
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
    /// `F_GETOWN`: who this description's signals go to.
    pub(crate) fn file_owner(&self) -> FileOwner {
        self.signalling().owner.clone()
    }
    /// `F_SETOWN` and `F_SETSIG`, for this description.
    pub(crate) fn set_file_owner(&self, owner: FileOwner) {
        self.signalling().owner = owner;
    }
    /// `F_SETFL` turning `O_ASYNC` on, with its registration, or off, for
    /// this description.
    pub(crate) fn set_async(&self, registration: Option<Registration>) {
        let mut signalling = self.signalling();
        signalling.registration = registration;
        signalling.since = REGISTRATIONS.fetch_add(1, Ordering::SeqCst);
    }
    /// The pipe's read end, or with `reader` false its write end: the one
    /// some description holds, or, when all of them closed, the end opened
    /// again ([`SocketPairEnd::reopened`]).
    fn end(&self, reader: bool) -> Arc<SocketPairEnd> {
        if reader == self.reader {
            return Arc::clone(&self.endpoint);
        }
        if let Some(writer) = self.writer.as_ref().filter(|_| !reader) {
            return Arc::clone(writer);
        }
        let mut ends = self.ends.lock().unwrap_or_else(PoisonError::into_inner);
        let end = &mut ends[usize::from(!reader)];
        if let Some(endpoint) = end.upgrade() {
            return endpoint;
        }
        let endpoint = SocketPairEnd::reopened(&self.endpoint.pair, 1 - self.endpoint.side);
        *end = Arc::downgrade(&endpoint);
        endpoint
    }
    /// `F_GETPIPE_SZ`.
    pub(crate) fn size(&self) -> u64 {
        let _held = self.hold();
        self.endpoint.pair.window() as u64
    }
    /// Sizes a new pipe as Linux's `alloc_pipe_info` does and charges its
    /// pages to `maker`'s count in `pages`: no more room than
    /// `fs.pipe-max-size` (`max_size`) without `CAP_SYS_RESOURCE`, and 2
    /// pages for a maker the limits hold past the soft one. Past the hard
    /// one there is no pipe: `Err`, which `pipe2` gives as `ENFILE` and a
    /// FIFO's open as `ENOMEM`.
    pub(crate) fn start_within(
        &self,
        max_size: u32,
        maker: PipeMaker,
        pages: &Arc<PipePages>,
    ) -> Result<(), ()> {
        let mut size = PIPE_DEFAULT;
        if size > max_size as usize && !maker.resource {
            size = max_size as usize;
        }
        let mut held = (size / PIPE_PAGE) as u64;
        let mut count = pages.change(maker.user, 0, held);
        if pages.past(count).0 && maker.limited() {
            count = pages.change(maker.user, held, PIPE_MIN_PAGES);
            held = PIPE_MIN_PAGES;
            size = PIPE_MIN_PAGES as usize * PIPE_PAGE;
        }
        if pages.past(count).1 && maker.limited() {
            pages.change(maker.user, held, 0);
            return Err(());
        }
        let pair = &self.endpoint.pair;
        pair.window.store(size, Ordering::SeqCst);
        let _ = pair.charge.set(PipeCharge {
            pages: Arc::clone(pages),
            user: maker.user,
            held: AtomicU64::new(held),
        });
        Ok(())
    }
    /// `F_SETPIPE_SZ`, as Linux's `pipe_set_size`: the size rounds up to a
    /// power of two of at least a page (`EINVAL` past 2^31), may grow past
    /// `fs.pipe-max-size` (`max_size`) only with `CAP_SYS_RESOURCE`, nor
    /// past either page limit for a caller they hold (`maker`, else
    /// `EPERM`), and may not drop below the pages the unread data fills
    /// (`EBUSY`). The pipe's pages move on its maker's count. Returns the
    /// new size.
    pub(crate) fn set_size(
        &self,
        size: u32,
        max_size: u32,
        maker: PipeMaker,
    ) -> Result<u64, Errno> {
        if size > 1 << 31 {
            return Err(Errno::EINVAL);
        }
        let size = size.max(4096).next_power_of_two() as usize;
        let _held = self.hold();
        let grows = size > self.endpoint.pair.window();
        if grows && size > max_size as usize && !maker.resource {
            return Err(Errno::EPERM);
        }
        // The new pages count before the limits are looked at, and go back
        // if the size does not change.
        let charge = self.endpoint.pair.charge.get();
        let slots = (size / PIPE_PAGE) as u64;
        let before = charge.map(|charge| {
            let before = charge.held.load(Ordering::SeqCst);
            (before, charge.pages.change(charge.user, before, slots))
        });
        let revert = || {
            if let (Some(charge), Some((before, _))) = (charge, before) {
                charge.pages.change(charge.user, slots, before);
            }
        };
        if let (Some(charge), Some((_, count))) = (charge, before) {
            let (soft, hard) = charge.pages.past(count);
            if grows && (soft || hard) && maker.limited() {
                revert();
                return Err(Errno::EPERM);
            }
        }
        let sides = self
            .endpoint
            .pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // The unread buffers are the reader's, as `pipe_resize_ring` counts
        // them.
        let used = sides[if self.reader {
            self.endpoint.side
        } else {
            1 - self.endpoint.side
        }]
        .pipe_bufs
        .len();
        if size / PIPE_PAGE < used {
            revert();
            return Err(Errno(16)); // EBUSY
        }
        if let Some(charge) = charge {
            charge.held.store(slots, Ordering::SeqCst);
        }
        self.endpoint.pair.window.store(size, Ordering::SeqCst);
        drop(sides);
        // The writers may have room now, or have none any more.
        for sent in &self.endpoint.pair.sent {
            sent.watchers.look();
        }
        self.endpoint.pair.hub.changed();
        Ok(size as u64)
    }
}
/// What `splice`, `tee` and `vmsplice` look at and take of a pipe
/// ([`crate::files`]'s `splice`), whichever end this description is.
impl PipeEnd {
    /// The side whose bytes the pipe's reader reads.
    fn read_side(&self) -> usize {
        if self.reader {
            self.endpoint.side
        } else {
            1 - self.endpoint.side
        }
    }
    /// Whether `other` is a description of this same pipe.
    pub(crate) fn same_pipe(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.endpoint.pair, &other.endpoint.pair)
    }
    /// Takes the pipe for what looks at its bytes or its room and then
    /// moves some, as Linux holds `pipe->mutex` meanwhile: the copies of
    /// `splice` and `vmsplice` may wait with it held, for a `userfaultfd`
    /// or for a file's data or room, and then everything else that moves
    /// the pipe's bytes, `FIONREAD`, `F_SETPIPE_SZ` and the close of an end
    /// ([`closing`]) wait for it, though a signal does not end their wait
    /// (`mutex_lock`); a poll does not. Not held while the pipe itself is
    /// waited for (`pipe_wait_readable`).
    pub(crate) fn hold(&self) -> Held<'_> {
        self.endpoint.pair.hold()
    }
    /// [`Self::hold`], if nothing holds the pipe.
    pub(crate) fn try_hold(&self) -> Option<Held<'_>> {
        self.endpoint.pair.try_hold()
    }
    /// Takes this pipe and another, in the order everyone takes the two
    /// (`pipe_double_lock`).
    pub(crate) fn hold_both<'a>(&'a self, other: &'a Self) -> [Held<'a>; 2] {
        let (one, two) = (&self.endpoint.pair, &other.endpoint.pair);
        if Arc::as_ptr(one) < Arc::as_ptr(two) {
            [one.hold(), two.hold()]
        } else {
            [two.hold(), one.hold()]
        }
    }
    /// The bytes waiting to be read.
    pub(crate) fn unread_bytes(&self) -> usize {
        self.endpoint.lock_sides()[self.read_side()].bytes.len()
    }
    /// The bytes the pipe's free buffers hold, a page each, as
    /// `splice_file_to_pipe` limits a splice into it.
    pub(crate) fn room(&self) -> usize {
        let used = self.endpoint.lock_sides()[self.read_side()].pipe_bufs.len();
        self.endpoint.pair.slots().saturating_sub(used) * PIPE_PAGE
    }
    /// Writes `bytes` laid out as `layout` says, through whichever end
    /// this description writes.
    fn write_laid(&self, bytes: &[u8], layout: PipeLayout) -> Result<usize, Errno> {
        let end = match &self.writer {
            Some(writer) => writer,
            None if self.reader => return Err(Errno::EBADF),
            None => &self.endpoint,
        };
        PIPE_LAYOUT.set(Some(layout));
        let written = end.write(bytes);
        PIPE_LAYOUT.take();
        written
    }
    /// Puts `bytes` in the pipe as the buffers `bufs`, which `splice`,
    /// `vmsplice` and `tee` make: as many whole ones as it has room for.
    /// Returns how many bytes went in.
    pub(crate) fn write_buffers(&self, bytes: &[u8], bufs: Vec<PipeBuf>) -> Result<usize, Errno> {
        self.write_laid(bytes, PipeLayout::Buffers(bufs))
    }
    /// The first buffers, up to `len` bytes, as another pipe takes them:
    /// `tee`'s copies (`link_pipe`) keep a packet's flag but merge with no
    /// write; a splice (`splice_pipe_to_pipe`) moves a whole buffer as it
    /// is, and a part of one as `tee` copies it. The last is shortened to
    /// what is left of `len`.
    pub(crate) fn buffers(&self, len: usize, tee: bool) -> Vec<PipeBuf> {
        let sides = self.endpoint.lock_sides();
        let mut left = len;
        let mut taken = Vec::new();
        for buf in &sides[self.read_side()].pipe_bufs {
            if left == 0 {
                break;
            }
            let n = buf.len.min(left);
            let whole = n == buf.len && !tee;
            taken.push(PipeBuf {
                len: n,
                merge: buf.merge && whole,
                ..*buf
            });
            left -= n;
        }
        taken
    }
    /// Takes `count` bytes from the pipe as a splice out of it does
    /// (`iter_file_splice_write`, `splice_pipe_to_pipe`): across packets,
    /// whose rest stays. Tells its writers there is room.
    pub(crate) fn take(&self, count: usize) -> Result<(), Errno> {
        if count == 0 {
            return Ok(());
        }
        self.endpoint.take_raw(self.read_side(), count);
        Ok(())
    }
    /// Whether some description still reads the pipe (Linux's `readers`).
    pub(crate) fn has_readers(&self) -> bool {
        !self.endpoint.lock_sides()[self.read_side()].closed
    }
    /// Whether some description still writes the pipe (`writers`).
    pub(crate) fn has_writers(&self) -> bool {
        !self.endpoint.lock_sides()[1 - self.read_side()].closed
    }
    /// The bytes of the first buffer, at most `len`; none with no unread
    /// bytes.
    pub(crate) fn first_buffer(&self, len: usize) -> Option<usize> {
        self.endpoint.lock_sides()[self.read_side()]
            .pipe_bufs
            .front()
            .map(|buf| buf.len.min(len))
    }
    /// Copies the first unread bytes into `buf`, leaving them in the pipe,
    /// and returns how many there were.
    pub(crate) fn peek(&self, buf: &mut [u8]) -> usize {
        let sides = self.endpoint.lock_sides();
        let bytes = &sides[self.read_side()].bytes;
        let count = buf.len().min(bytes.len());
        copy_queued(bytes, 0, &mut buf[..count]);
        count
    }
    /// A read of at most `want` bytes, not none, to `memory` (of `mem`), as `anon_pipe_read` makes it with the pipe held: buffer by
    /// buffer of the pipe, up to the end of a packet, and one whose bytes
    /// cannot all be copied stays, which is `EFAULT` before any other. An
    /// empty pipe is `EAGAIN`, or 0 with no writer.
    pub(crate) fn read_to(
        &self,
        mem: &paludarium_mmu::AddressSpace,
        memory: crate::files::Memory<'_>,
        want: usize,
    ) -> Result<usize, Errno> {
        if !self.reader {
            return Err(Errno::EBADF);
        }
        let _held = self.hold();
        let (lens, dropped) = {
            let sides = self.endpoint.lock_sides();
            let own = &sides[self.endpoint.side];
            let (taken, dropped) = own.pipe_read_plan(want);
            let mut left = taken;
            let lens: Vec<usize> = own
                .pipe_bufs
                .iter()
                .map(|buf| {
                    let n = buf.len.min(left);
                    left -= n;
                    n
                })
                .take_while(|&n| n != 0)
                .collect();
            (lens, dropped)
        };
        if lens.is_empty() {
            return if self.has_writers() {
                Err(Errno::EAGAIN)
            } else {
                Ok(0)
            };
        }
        let mut piece = Vec::new();
        let total = lens.iter().sum();
        piece.try_reserve(total).map_err(|_| Errno::ENOMEM)?;
        piece.resize(total, 0);
        self.peek(&mut piece);
        let mut done = 0;
        for len in lens {
            if !memory.store(mem, done, &piece[done..done + len]) {
                break;
            }
            done += len;
        }
        if done == 0 {
            return Err(Errno::EFAULT);
        }
        let dropped = if done == total { dropped } else { 0 };
        self.endpoint.take_read(done + dropped);
        Ok(done)
    }
    /// A write of `memory` (of `mem`) from its byte `done` to `total`, as `anon_pipe_write` makes it with the pipe held: as
    /// many of the pipe's buffers as there is room for, each put in once it
    /// is copied; one that cannot be copied whole ends it, and is `EFAULT`
    /// before any other. A full pipe is `EAGAIN`, and one no one reads
    /// `EPIPE`.
    pub(crate) fn write_from(
        &self,
        mem: &paludarium_mmu::AddressSpace,
        memory: crate::files::Memory<'_>,
        done: usize,
        total: usize,
    ) -> Result<usize, Errno> {
        let packet = self.direct.load(Ordering::SeqCst);
        if self.reader && self.writer.is_none() {
            return Err(Errno::EBADF);
        }
        let _held = self.hold();
        if !self.has_readers() {
            return Err(Errno(32));
        }
        let (merged, new) = self.endpoint.lock_sides()[self.read_side()].pipe_plan(
            &PipeLayout::Write { packet },
            total - done,
            self.endpoint.pair.slots(),
        );
        let merged = Some(merged).filter(|&len| len != 0).into_iter();
        let lens: Vec<usize> = merged.chain(new.iter().map(|buf| buf.len)).collect();
        if lens.is_empty() {
            return Err(Errno::EAGAIN);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve(lens.iter().sum())
            .map_err(|_| Errno::ENOMEM)?;
        for len in lens {
            let start = bytes.len();
            bytes.resize(start + len, 0);
            if !memory.load(mem, done + start, &mut bytes[start..]) {
                bytes.truncate(start);
                break;
            }
        }
        if bytes.is_empty() {
            return Err(Errno::EFAULT);
        }
        let written = self.write_laid(&bytes, PipeLayout::Write { packet })?;
        Ok(self.stamped(written))
    }
    /// `written`, after a write that put that many bytes in stamps a FIFO's
    /// time; an anonymous pipe's leaves it (`anon_pipe_write`), and so do
    /// `splice`, `vmsplice` and `tee` ([`Self::write_buffers`]).
    fn stamped(&self, written: usize) -> usize {
        if written != 0
            && let Some(stamp) = self.attributes.1.get()
        {
            // The shown time is read first, so that its guard is gone before
            // the stamp takes the same lock.
            let shown = self.attributes.lock().mtime_ns;
            let mount = self.closing().and_then(crate::inotify::Closing::mount);
            let Some(time) = stamp(shown, mount) else {
                return written;
            };
            self.attributes.set_times(Some(time));
        }
        written
    }
}
/// Where the `len` bytes from `skip` on of the buffers `segments` lie.
pub(crate) fn spans(
    segments: &[(u64, usize)],
    mut skip: usize,
    mut len: usize,
) -> impl Iterator<Item = (GuestAddr, usize)> {
    segments.iter().filter_map(move |&(base, length)| {
        let within = skip.min(length);
        skip -= within;
        let n = len.min(length - within);
        len -= n;
        (n != 0).then(|| (GuestAddr(base.wrapping_add(within as u64)), n))
    })
}
impl FileHandle for PipeEnd {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    /// A FIFO's: the one it was opened on, whatever is at its path now.
    fn mount_device(&self) -> Option<u64> {
        Some(self.closing()?.device())
    }
    fn mount_held(&self) -> Option<u64> {
        Some(self.closing()?.mount()?.id())
    }
    fn mount_superblock(&self) -> Option<usize> {
        Some(self.closing()?.mount()?.superblock())
    }
    fn mount_flags(&self) -> Option<u32> {
        Some(self.closing()?.mount()?.flags())
    }
    fn mount_superblock_read_only(&self) -> Option<bool> {
        Some(self.closing()?.mount()?.read_only().superblock)
    }
    fn mount_writer(&self) -> Option<Result<Box<dyn std::any::Any + Send + Sync>, Errno>> {
        Some(crate::page_cache::writer(self.closing()?.mount()?))
    }
    fn mount_place(&self) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        Some(Box::new(self.closing()?.dentry()?))
    }
    fn mount_statfs(&self) -> Option<(Option<paludarium_host::FsStats>, u64)> {
        Some(self.closing()?.mount()?.statfs())
    }
    /// Its end's wake-ups; for a description of both ends, input as the
    /// read end wakes and output as the write end does, as its readiness
    /// takes them.
    fn watch_wakes(&self, waiter: &Arc<paludarium_host::FirstWakes>) -> bool {
        match &self.writer {
            Some(writer) => {
                self.endpoint.watch_ways(waiter, wake_key::SOCKET_INPUT);
                writer.watch_ways(waiter, wake_key::SOCKET_OUTPUT);
            }
            None => self.endpoint.watch_ways(waiter, wake_key::ALL),
        }
        true
    }
    /// Bytes, room and the close of an end wake; a new size is a look.
    fn tells_every_change(&self) -> bool {
        true
    }
    fn read(&self, bytes: &mut [u8]) -> Result<usize, Errno> {
        if self.reader {
            // A read of nothing does not take the pipe (`anon_pipe_read`).
            let _held = (!bytes.is_empty()).then(|| self.hold());
            self.endpoint.read(bytes)
        } else {
            Err(Errno::EBADF)
        }
    }
    fn write(&self, bytes: &[u8]) -> Result<usize, Errno> {
        let packet = self.direct.load(Ordering::SeqCst);
        let _held = (!bytes.is_empty()).then(|| self.hold());
        let written = self.write_laid(bytes, PipeLayout::Write { packet })?;
        Ok(self.stamped(written))
    }
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        let (mask, input, output) = self.endpoint.readiness()?;
        // Both a reader and a writer: readable with unread data, writable
        // with room, and never hung up, as it is itself the other end.
        if let Some(writer) = &self.writer {
            let (room, _, output) = writer.readiness()?;
            let unread = if self.endpoint.unread() == 0 {
                0
            } else {
                INPUT
            };
            return Ok((mask & unread | room & ROOM, input, output));
        }
        // Unlike a socket, a pipe at end of file is not readable: Linux's
        // `pipe_poll` sets POLLIN only for unread data, and POLLHUP alone once
        // the writers are gone.
        let mask = if self.reader {
            mask & if self.endpoint.unread() == 0 {
                0x10
            } else {
                INPUT | 0x10
            }
        } else {
            mask & (ROOM | 8)
        };
        Ok((mask, input, output))
    }
    fn flags(&self) -> u32 {
        let nonblocking = if self.nonblocking.load(Ordering::SeqCst) {
            NONBLOCK
        } else {
            0
        };
        let access = if self.writer.is_some() {
            2
        } else {
            u32::from(!self.reader)
        };
        let signals = if self.signalling().registration.is_some() {
            O_ASYNC
        } else {
            0
        };
        let direct = if self.direct.load(Ordering::SeqCst) {
            O_DIRECT
        } else {
            0
        };
        access | nonblocking | signals | direct | self.unused.load(Ordering::SeqCst)
    }
    /// Every flag [`crate::files::setfl`] changes; `O_ASYNC` is this description's
    /// registration, which [`crate::fasync::set_flags`] makes.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.nonblocking
            .store(flags & NONBLOCK != 0, Ordering::SeqCst);
        self.direct.store(flags & O_DIRECT != 0, Ordering::SeqCst);
        self.unused
            .store(flags & (O_APPEND | O_NOATIME), Ordering::SeqCst);
        Ok(())
    }
    fn reopens(&self) -> bool {
        true
    }
    /// A new open file description of the pipe, as Linux's `fifo_open`
    /// makes for the link of a pipe: a reader for `O_RDONLY`, a writer for
    /// `O_WRONLY` and both for `O_RDWR`, whichever end the link is, with its
    /// own `O_NONBLOCK`. Each end and its buffer and `O_ASYNC` are shared
    /// with the other descriptions of it, and it closes when the last of
    /// them does; an end all of whose descriptions closed opens again, as a
    /// pipe, unlike a FIFO, neither waits for the other end nor refuses a
    /// writer without a reader.
    fn reopen(&self, flags: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        Ok(self.open_again(flags)?)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::ESPIPE)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        let mut stat = self.attributes.stat(self.inode);
        // A FIFO's file has the names its folders give it.
        if let Some(links) = self.closing().and_then(|opened| opened.links()) {
            stat.links = links;
        }
        Ok(stat)
    }
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.attributes.set_mode(mode);
        Ok(())
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        self.attributes.set_owner(uid, gid);
        Ok(())
    }
    fn set_times(&self, _: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        self.attributes.set_times(mtime);
        Ok(())
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
}

pub(crate) fn dispatch(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    let number = c.number;
    let result = match number {
        299 => receive_messages(c, a),
        307 => send_messages(c, a),
        _ => route(c, number, a),
    };
    Outcome::Return(result.unwrap_or_else(Errno::to_syscall_return))
}

/// `socketpair(family, type, protocol, sv)`, as Linux master's
/// `__sys_socketpair` (since 65734bbe4a9f): the type's flags are checked
/// (EINVAL), both descriptors taken (EMFILE), the sockets made, and only
/// then their numbers stored in `sv`, one at a time (EFAULT, the first
/// perhaps stored). So a family, protocol or type with no sockets, or a
/// family with no socket pairs (EOPNOTSUPP), leaves `sv` as it was.
fn socket_pair(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let kind = a[1] as u32;
    if kind & !(NONBLOCK | CLOEXEC | 0xf) != 0 {
        return Err(Errno::EINVAL);
    }
    let limit = c.group.nofile();
    let one = c.files.reserve(limit)?;
    let two = c
        .files
        .reserve(limit)
        .inspect_err(|_| c.files.unreserve(one))?;
    let ends = pair_ends(c, a, kind).and_then(|ends| {
        for (i, n) in (0u64..).zip([one, two]) {
            let at = a[3].checked_add(4 * i).ok_or(Errno::EFAULT)?;
            c.mem
                .write(GuestAddr(at), &n.to_le_bytes())
                .map_err(|_| Errno::EFAULT)?;
        }
        Ok(ends)
    });
    match ends {
        Ok(ends) => {
            for (n, end) in [one, two].into_iter().zip(ends) {
                let end = crate::files::Descriptor::unnamed(end, kind & CLOEXEC != 0);
                c.files.fill(n, end);
            }
            Ok(0)
        }
        Err(e) => {
            c.files.unreserve(one);
            c.files.unreserve(two);
            Err(e)
        }
    }
}
/// [`socket_pair`]'s sockets: AF_UNIX's as `unix_create` takes its protocol
/// (0 or `PF_UNIX`) and type (`SOCK_RAW` a datagram socket), another
/// family's made as `socket` makes them and then refused.
fn pair_ends(c: &Context<'_>, a: [u64; 6], kind: u32) -> Result<[Arc<dyn FileHandle>; 2], Errno> {
    match family(a[0], kind)? {
        1 => {
            if a[2] as u32 > 1 {
                return Err(Errno(93));
            }
            let kind = if kind & 0xf == 3 {
                kind & !0xf | SOCK_DGRAM
            } else {
                kind
            };
            Ok(crate::unix::pair(c, kind)?.map(|end| end as Arc<dyn FileHandle>))
        }
        crate::mctp::AF_MCTP => Err(crate::mctp::pair(c, a).err().unwrap_or(Errno::EOPNOTSUPP)),
        _ => {
            make(c, a)?;
            Err(Errno::EOPNOTSUPP)
        }
    }
}
/// The socket call `number` on the socket family of descriptor `a[0]`.
fn route(c: &mut Context<'_>, number: u64, a: [u64; 6]) -> Result<u64, Errno> {
    (|| match number {
        41 => {
            let socket = make(c, a)?;
            c.files
                .install(socket, a[1] as u32 & CLOEXEC != 0, c.group.nofile())
                .map(u64::from)
        }
        53 => socket_pair(c, a),
        43 | 288 => accept(c, a, if number == 288 { a[3] as u32 } else { 0 }),
        _ => match c.files.descriptor(a[0]) {
            Ok(d) => route_file(c, number, a, &d.file),
            // `setsockopt` and `getsockopt` look the descriptor up in their
            // own order.
            Err(_) if matches!(number, 54 | 55) => {
                if number == 54 {
                    set_option(c, a)
                } else {
                    get_option(c, a)
                }
            }
            // `sendto` and `recvfrom` check their buffer first.
            Err(e) if matches!(number, 44 | 45) => {
                user_buffer(a[1], a[2])?;
                Err(e)
            }
            Err(e) => Err(e),
        },
    })()
}

/// The socket call `number` on `file`, the socket of descriptor `a[0]` or
/// a request's file (`crate::io_uring`), by its family.
pub(crate) fn route_file(
    c: &mut Context<'_>,
    number: u64,
    a: [u64; 6],
    file: &Arc<dyn FileHandle>,
) -> Result<u64, Errno> {
    match number {
        42..=52 | 54 | 55 | 288 if crate::inet::of(file).is_some() => {
            crate::inet::dispatch(c, number, a, file)
        }
        42..=52 | 54 | 55 | 288 if crate::netlink::of(file).is_some() => {
            crate::netlink::dispatch(c, number, a, file)
        }
        42..=52 | 54 | 55 | 288 if crate::mctp::of(file).is_some() => {
            crate::mctp::dispatch(c, number, a, file)
        }
        42 | 43 | 49 | 50 | 51 | 52 | 288
            if let Some(socket) = endpoint(file).and_then(SocketPairEnd::unix) =>
        {
            crate::unix::dispatch(c, number, a, &socket)
        }
        // Every AF_UNIX socket is one of those: anything else is no socket,
        // which a `connect` finds once it has the address, but for a file
        // held with `O_PATH`.
        42 => {
            let error = no_socket(file);
            if error != Errno::EBADF {
                address_to_kernel(c, a[1], a[2])?;
            }
            Err(error)
        }
        43 | 49 | 50 | 51 | 52 | 288 => Err(no_socket(file)),
        48 => {
            let socket = file
                .as_any()
                .and_then(|v| v.downcast_ref::<SocketPairEnd>())
                .ok_or_else(|| no_socket(file))?;
            socket.shutdown(a[1])?;
            Ok(0)
        }
        54 => set_option_on(c, a, file),
        55 => get_option_on(c, a, file),
        44 => send_to_file(c, file, a),
        45 => receive_from_file(c, file, a),
        46 => send_message_file(c, file, a),
        47 => receive_message_file(c, file, a),
        _ => Err(Errno::ENOSYS),
    }
}

/// The family `number` of a socket of the type `kind`, whose flags are looked at
/// first (`EINVAL`), then whether there can be such a family (`EAFNOSUPPORT`),
/// and then such a type (`EINVAL`), before whether there is that family.
fn family(number: u64, kind: u32) -> Result<u64, Errno> {
    const AF_MAX: u32 = 46;
    const SOCK_MAX: u32 = 11;
    if kind & !(NONBLOCK | CLOEXEC | 0xf) != 0 {
        return Err(Errno::EINVAL);
    }
    let number = number as u32;
    if number >= AF_MAX {
        return Err(Errno(97));
    }
    if kind & 0xf >= SOCK_MAX {
        return Err(Errno::EINVAL);
    }
    Ok(u64::from(number))
}

/// The socket `socket` makes (`__sys_socket_file`): `AF_INET` and
/// `AF_INET6`, with a network, `AF_UNIX`, `AF_NETLINK` and `AF_MCTP`.
pub(crate) fn make(c: &Context<'_>, mut a: [u64; 6]) -> Result<Arc<dyn FileHandle>, Errno> {
    a[0] = family(a[0], a[1] as u32)?;
    match a[0] {
        1 => crate::unix::socket(c, a),
        // Counted in the namespace each is made in (`sock_net`), which
        // keeps it after a `setns`.
        16 => crate::netlink::socket(c, a).inspect(|socket| {
            if let Some(netlink) = crate::netlink::of(socket) {
                netlink.network().made(socket);
            }
        }),
        crate::mctp::AF_MCTP => crate::mctp::socket(c, a).inspect(|socket| {
            if let Some(network) = c.network() {
                network.made(socket);
            }
        }),
        2 | 10 => {
            let network = c.network().ok_or(Errno(97))?;
            crate::inet::socket(c, a, &network)
        }
        _ => Err(Errno(97)),
    }
}

/// Whether `file` is a socket (`sock_from_file`).
pub(crate) fn is_socket(file: &Arc<dyn FileHandle>) -> bool {
    crate::inet::of(file).is_some()
        || crate::netlink::of(file).is_some()
        || crate::mctp::of(file).is_some()
        || file.as_any().is_some_and(|v| v.is::<SocketPairEnd>())
}

/// Whether `file` is a stream or a sequenced-packet socket, which an
/// io_uring request with `MSG_WAITALL` goes on with after a short transfer
/// (`io_net_retry`).
pub(crate) fn is_stream(file: &Arc<dyn FileHandle>) -> bool {
    if let Some(socket) = crate::inet::of(file) {
        return !socket.is_datagram();
    }
    endpoint(file).is_some_and(|socket| matches!(socket.pair.kind, SOCK_STREAM | SOCK_SEQPACKET))
}

/// Whether `file` is a stream socket, whose receive `MSG_TRUNC` has drop the
/// bytes rather than tell a message's whole length.
pub(crate) fn is_byte_stream(file: &Arc<dyn FileHandle>) -> bool {
    if let Some(socket) = crate::inet::of(file) {
        return !socket.is_datagram();
    }
    endpoint(file).is_some_and(|socket| socket.pair.kind == SOCK_STREAM)
}

/// `accept` and `accept4` (`__sys_accept4`): the descriptor is looked up
/// (`EBADF`), the flags checked (`EINVAL`), and the new descriptor taken
/// (`EMFILE`) before anything is accepted, or the file found to be no
/// socket.
fn accept(c: &mut Context<'_>, a: [u64; 6], flags: u32) -> Result<u64, Errno> {
    let file = c.files.descriptor(a[0])?.file;
    if flags & !(NONBLOCK | CLOEXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    let fd = c.files.reserve(c.group.nofile())?;
    match accept_file(c, &file, a[1], a[2], u64::from(flags), false) {
        Ok((child, _)) => {
            let child = crate::files::Descriptor::unnamed(child, flags & CLOEXEC != 0);
            c.files.fill(fd, child);
            Ok(u64::from(fd))
        }
        Err(e) => {
            c.files.unreserve(fd);
            Err(e)
        }
    }
}

/// `accept` on the socket `file`, also for an io_uring request, `nowait` as
/// `O_NONBLOCK`: the connection, made as `flags` (`SOCK_NONBLOCK`) say,
/// with its peer's address written to `at` within the room at `len`, and
/// whether more wait (`arg->is_empty`, which only TCP tells). A netlink or
/// MCTP socket has no `accept` (`EOPNOTSUPP`), and a file that is no
/// socket is `ENOTSOCK`.
pub(crate) fn accept_file(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    at: u64,
    len: u64,
    flags: u64,
    nowait: bool,
) -> Result<(Arc<dyn FileHandle>, bool), Errno> {
    if crate::inet::of(file).is_some() {
        return crate::inet::accept_file(c, file, at, len, flags, nowait);
    }
    if let Some(socket) = endpoint(file).and_then(SocketPairEnd::unix) {
        return crate::unix::accept_file(c, &socket, at, len, flags, nowait).map(|f| (f, false));
    }
    if crate::netlink::of(file).is_some() || crate::mctp::of(file).is_some() {
        return Err(Errno::EOPNOTSUPP);
    }
    Err(no_socket(file))
}

/// `connect` of the socket `file` for an io_uring request
/// (`__sys_connect_file`), `nowait` as `O_NONBLOCK`, to the address `raw`
/// its preparation read from `at` (`len` bytes). A netlink or MCTP
/// socket, which never waits to connect, reads it again. `buffers` are what
/// a new socket started with when the request was first issued, which the
/// socket an AF_UNIX listener accepts of it has.
pub(crate) fn connect_file(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    raw: &[u8],
    at: u64,
    len: u64,
    nowait: bool,
    buffers: [i32; 2],
) -> Result<u64, Errno> {
    if let Some(socket) = crate::inet::of(file) {
        return crate::inet::connect_raw(c, socket, raw, nowait);
    }
    if let Some(socket) = endpoint(file).and_then(SocketPairEnd::unix) {
        return socket.connect(c, raw, nowait, Some(buffers));
    }
    route_file(c, 42, [0, at, len, 0, 0, 0], file)
}

/// Takes the pending error of the socket `file` (`sock_error`), 0 for
/// none, as an io_uring connect that was in progress completes with.
pub(crate) fn take_error(file: &Arc<dyn FileHandle>) -> i32 {
    crate::inet::of(file)
        .and_then(crate::inet::InetSocket::take_error)
        .map_or(0, |e| -e.0)
}

/// What a receive left to be read (`msg->msg_inq`), which an io_uring
/// receive's completion tells with `IORING_CQE_F_SOCK_NONEMPTY`: TCP's
/// unread bytes, or 1 once the peer finished (`tcp_inq_hint`), and an
/// AF_UNIX stream's (`u->inq_len`); `None` for any other socket, which
/// does not tell.
pub(crate) fn inq_hint(file: &Arc<dyn FileHandle>) -> Option<usize> {
    if let Some(socket) = crate::inet::of(file) {
        if socket.is_datagram() {
            return None;
        }
        let queued = socket.queued(false).unwrap_or(0);
        let finished = crate::aio::polled(file).0 & 0x2000 != 0;
        return Some(if queued == 0 && finished { 1 } else { queued });
    }
    let socket = endpoint(file)?;
    socket.unix()?;
    (socket.pair.kind == SOCK_STREAM).then(|| socket.lock_sides()[socket.side].bytes.len())
}

/// `MSG_WAITFORONE`, `MSG_CMSG_COMPAT`, and `UIO_MAXIOV`, where `sendmmsg`
/// stops.
const MSG_WAITFORONE: u64 = 0x10000;
const MSG_CMSG_COMPAT: u64 = 0x8000_0000;
const UIO_MAXIOV: u64 = 1024;
/// A `struct mmsghdr`: a `struct msghdr`, then the `msg_len` the call
/// writes, padded to 64 bytes.
const MMSGHDR: u64 = 64;
const MSG_LEN: u64 = 56;
/// Where `struct msghdr` keeps `msg_flags`.
const MSG_FLAGS: u64 = 48;

/// Takes the pending error of the socket `file` (`sock_error`), for
/// `recvmmsg`.
fn take_pending_error(file: &Arc<dyn FileHandle>) -> Option<Errno> {
    if let Some(socket) = crate::inet::of(file) {
        socket.take_error()
    } else if let Some(socket) = crate::netlink::of(file) {
        socket.take_error()
    } else {
        file.as_any()?.downcast_ref::<SocketPairEnd>()?.take_error()
    }
}
/// Makes `error` the pending error of the socket `file`, as `recvmmsg`
/// keeps an error that came after some messages.
fn store_pending_error(file: &Arc<dyn FileHandle>, error: Errno) {
    if let Some(socket) = crate::inet::of(file) {
        socket.store_error(error);
    } else if let Some(socket) = crate::netlink::of(file) {
        socket.store_error(error);
    } else if let Some(socket) = file
        .as_any()
        .and_then(|v| v.downcast_ref::<SocketPairEnd>())
    {
        socket.store_error(error);
    }
}
/// What a call on a socket gives for `file`, which is none: `ENOTSOCK`, and for
/// one opened with `O_PATH`, which `fdget` does not find, `EBADF`.
fn no_socket(file: &Arc<dyn FileHandle>) -> Errno {
    const O_PATH: u32 = 0o10_000_000;
    if file.flags() & O_PATH != 0 {
        Errno::EBADF
    } else {
        Errno(88)
    }
}
/// `move_addr_to_kernel`: an address of `len` bytes, 0 to 128 (`EINVAL`), which
/// are there (`EFAULT`).
fn address_to_kernel(c: &Context<'_>, at: u64, len: u64) -> Result<(), Errno> {
    let len = usize::try_from(len as u32 as i32).map_err(|_| Errno::EINVAL)?;
    let mut raw = [0; 128];
    let raw = raw.get_mut(..len).ok_or(Errno::EINVAL)?;
    c.mem.read(GuestAddr(at), raw).map_err(|_| Errno::EFAULT)
}
/// EBADF for no descriptor, ENOTSOCK for a file that is no socket, as
/// `sockfd_lookup_light`.
fn socket_of(c: &Context<'_>, fd: u64) -> Result<(), Errno> {
    let file = c.files.descriptor(fd)?.file;
    if crate::inet::of(&file).is_some()
        || crate::netlink::of(&file).is_some()
        || crate::mctp::of(&file).is_some()
        || file.as_any().is_some_and(|v| v.is::<SocketPairEnd>())
    {
        Ok(())
    } else {
        Err(no_socket(&file))
    }
}

/// The bytes the iovecs of the `struct msghdr` at `at` hold.
fn message_bytes(c: &Context<'_>, at: u64) -> Result<u64, Errno> {
    let [iov, count] = crate::syscalls::read_words::<2>(c.mem, at + 16)?;
    (0..count.min(UIO_MAXIOV)).try_fold(0u64, |total, index| {
        let length = c
            .mem
            .read_u64(GuestAddr(iov + index * 16 + 8))
            .map_err(|_| Errno::EFAULT)?;
        Ok(total.saturating_add(length))
    })
}

/// `sendmmsg(fd, msgvec, vlen, flags)`, as Linux's `__sys_sendmmsg`: each
/// message as `sendmsg` sends it, its count written to its `msg_len`, at
/// most `UIO_MAXIOV`. It stops at an error, and after a message only part
/// of which went, and gives the error only when no message went.
fn send_messages(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let flags = a[3] & 0xffff_ffff;
    if flags & MSG_CMSG_COMPAT != 0 {
        return Err(Errno::EINVAL);
    }
    let count = (a[2] & 0xffff_ffff).min(UIO_MAXIOV);
    socket_of(c, a[0])?;
    let mut sent = 0;
    let mut error = None;
    while sent < count {
        let entry = a[1].wrapping_add(sent * MMSGHDR);
        let result = route(c, 46, [a[0], entry, flags, 0, 0, 0]).and_then(|bytes| {
            let length = u32::try_from(bytes).unwrap_or(u32::MAX);
            c.mem
                .write(GuestAddr(entry + MSG_LEN), &length.to_le_bytes())
                .map_err(|_| Errno::EFAULT)?;
            Ok(bytes)
        });
        match result {
            Ok(bytes) => {
                sent += 1;
                if message_bytes(c, entry).is_ok_and(|total| bytes < total) {
                    break;
                }
            }
            Err(e) => {
                error = Some(e);
                break;
            }
        }
    }
    match error {
        Some(e) if sent == 0 => Err(e),
        _ => {
            // A wait a later message ended is not this call's to restart.
            if sent != 0 {
                c.process.restart = None;
            }
            Ok(sent)
        }
    }
}

/// `recvmmsg(fd, msgvec, vlen, flags, timeout)`, as Linux's
/// `__sys_recvmmsg` and `do_recvmmsg`: the timeout is read (EFAULT) and
/// checked (EINVAL) first. Each message is received as `recvmsg` receives
/// it, its count written to its `msg_len`; `MSG_WAITFORONE` waits for the
/// first only. The timeout is looked at only after each message, as on
/// Linux, so the first is waited for without it; the time left is written
/// back when a message came. It stops at an error, or after out-of-band
/// data, and gives the error only when no message came. One that came after
/// a message, other than `EAGAIN`, becomes the socket's pending error,
/// which the next call (that does not ask for `MSG_ERRQUEUE`) gives before
/// any message, and `SO_ERROR` too. Unlike `sendmmsg`, it takes any `vlen`,
/// as `do_recvmmsg` caps none.
fn receive_messages(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let mut flags = a[3] & 0xffff_ffff;
    if flags & MSG_CMSG_COMPAT != 0 {
        return Err(Errno::EINVAL);
    }
    let end = if a[4] == 0 {
        None
    } else {
        let [seconds, nanos] = crate::syscalls::read_words::<2>(c.mem, a[4])?;
        if (seconds as i64) < 0 || nanos >= 1_000_000_000 {
            return Err(Errno::EINVAL);
        }
        let now = c.host.clock(paludarium_host::ClockId::Monotonic)?;
        Some(now.saturating_add(seconds.saturating_mul(1_000_000_000).saturating_add(nanos)))
    };
    let count = a[2] & 0xffff_ffff;
    socket_of(c, a[0])?;
    let file = c.files.descriptor(a[0])?.file;
    if flags & MSG_ERRQUEUE == 0
        && let Some(error) = take_pending_error(&file)
    {
        return Err(error);
    }
    let mut received = 0;
    let mut error = None;
    let mut left = None;
    while received < count {
        let entry = a[1].wrapping_add(received * MMSGHDR);
        let result =
            route(c, 47, [a[0], entry, flags & !MSG_WAITFORONE, 0, 0, 0]).and_then(|bytes| {
                let length = u32::try_from(bytes).unwrap_or(u32::MAX);
                c.mem
                    .write(GuestAddr(entry + MSG_LEN), &length.to_le_bytes())
                    .map_err(|_| Errno::EFAULT)
            });
        if let Err(e) = result {
            error = Some(e);
            break;
        }
        received += 1;
        if flags & MSG_WAITFORONE != 0 {
            flags |= MSG_DONTWAIT;
        }
        // Nothing after a message gives an error: what came is counted.
        if let Some(end) = end {
            let Ok(now) = c.host.clock(paludarium_host::ClockId::Monotonic) else {
                break;
            };
            let remaining = end.saturating_sub(now);
            left = Some(remaining);
            if remaining == 0 {
                break;
            }
        }
        // recvmsg has just written the message's flags there.
        let message_flags = c.mem.read_u64(GuestAddr(entry + MSG_FLAGS)).unwrap_or(0);
        if message_flags & MSG_OOB != 0 {
            break;
        }
    }
    match error {
        Some(e) if received == 0 => return Err(e),
        // Linux keeps the error as it is, so a wait that a signal would
        // restart leaves `ERESTARTSYS` (512) there.
        Some(e) if e != Errno::EAGAIN => {
            let kept = if e == Errno(4) && c.process.restart.is_some() {
                Errno(512)
            } else {
                e
            };
            store_pending_error(&file, kept);
        }
        _ => {}
    }
    if received != 0 {
        c.process.restart = None;
    }
    if received != 0
        && let Some(remaining) = left
    {
        crate::syscalls::write_words(
            c.mem,
            a[4],
            &[remaining / 1_000_000_000, remaining % 1_000_000_000],
        )?;
    }
    Ok(received)
}

const MSG_OOB: u64 = 0x1;
const MSG_PEEK: u64 = 0x2;
const MSG_CTRUNC: u32 = 0x8;
const MSG_TRUNC: u32 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_ERRQUEUE: u64 = 0x2000;
const MSG_WAITALL: u64 = 0x100;
const MSG_NOSIGNAL: u64 = 0x4000;
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
const SOL_SOCKET: u32 = 1;
const SCM_RIGHTS: u32 = 1;
const SCM_CREDENTIALS: u32 = 2;
/// `struct ucred`: a process ID, a user and a group.
const UCRED: usize = 12;
/// `SCM_MAX_FD`: the most descriptors one message passes.
const MAX_PASSED: usize = 253;
/// `struct cmsghdr`: `cmsg_len` (8 bytes), `cmsg_level` and `cmsg_type`.
const CMSG_HEADER: usize = 16;
/// The largest control buffer sendmsg copies in: `sock_kmalloc` refuses one
/// of `net.core.optmem_max` (128 KiB by default since Linux 6.9) or more.
pub(crate) const MAX_CONTROL: u64 = 128 * 1024;

/// A `struct user_msghdr`, as Linux's `__copy_msghdr` checks it.
#[derive(Clone, Default)]
pub(crate) struct MessageHeader {
    /// `msg_name` when it and `msg_namelen` are both non-zero.
    pub(crate) name: Option<(u64, usize)>,
    /// Whether `msg_name` is set, so recvmsg writes back its length.
    pub(crate) has_name: bool,
    /// `msg_name` itself.
    name_at: u64,
    pub(crate) iov: Vec<(u64, usize)>,
    /// `msg_control` and `msg_controllen`.
    pub(crate) control: u64,
    pub(crate) control_len: u64,
    /// The pinned pages of the registered buffer an io_uring request sends
    /// from or receives into, which `iov` then has offsets into, not addresses.
    pub(crate) pinned: Option<Arc<paludarium_mmu::Pinned>>,
    /// Whether it is sent without copying, from more pieces of pages than a
    /// packet holds, which a datagram then cannot.
    pub(crate) past_packet: bool,
}
thread_local! {
    /// Whether a send refused its datagram for the pieces of pages it was to
    /// go from ([`MessageHeader::past_packet`]), after the packet was made.
    static REFUSED_FOR_PIECES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// `EMSGSIZE` for a datagram [`MessageHeader::past_packet`] refuses, noted
/// for [`refused_for_pieces`].
pub(crate) fn refuse_for_pieces() -> Errno {
    REFUSED_FOR_PIECES.set(true);
    Errno(90)
}
/// Whether a send refused its datagram for its pieces since this was last
/// asked: an io_uring zero-copy send then reports it as not copied, as
/// Linux frees the packet it made.
pub(crate) fn refused_for_pieces() -> bool {
    REFUSED_FOR_PIECES.take()
}
thread_local! {
    static READ_BEFORE: std::cell::RefCell<Option<(u64, MessageHeader)>> = const {
        std::cell::RefCell::new(None)
    };
}
/// Runs `f`, in which the `msghdr` at `at` is `header`, read before: an
/// io_uring request reads its message as it is prepared, and runs later.
pub(crate) fn with_header<T>(at: u64, header: &MessageHeader, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<(u64, MessageHeader)>);
    impl Drop for Restore {
        fn drop(&mut self) {
            READ_BEFORE.with(|read| read.replace(self.0.take()));
        }
    }
    let now = Some((at, header.clone()));
    let _restore = Restore(READ_BEFORE.with(|read| read.replace(now)));
    f()
}
thread_local! {
    /// The `msghdr` at an address that a receive reads and writes in place
    /// of the caller's memory ([`with_shadow_header`]).
    static SHADOW: std::cell::RefCell<Option<(u64, [u8; MSGHDR])>> = const {
        std::cell::RefCell::new(None)
    };
}
/// `struct user_msghdr`'s size.
const MSGHDR: usize = 56;
/// Runs `f` as [`with_header`] does, but with the lengths and flags a
/// receive writes back to the `msghdr` at `at` kept apart, and gives them:
/// an io_uring multishot receive of messages has the kernel's own `msghdr`
/// and writes them to its buffer (`io_recvmsg_multishot`). Its
/// `msg_namelen` is `name_room` as the receive starts.
pub(crate) fn with_shadow_header<T>(
    at: u64,
    header: &MessageHeader,
    name_room: u32,
    f: impl FnOnce() -> T,
) -> (T, [u8; MSGHDR]) {
    struct Restore(Option<(u64, [u8; MSGHDR])>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SHADOW.with(|shadow| shadow.replace(self.0.take()));
        }
    }
    let mut raw = [0; MSGHDR];
    raw[0..8].copy_from_slice(&header.name_at.to_le_bytes());
    raw[8..12].copy_from_slice(&name_room.to_le_bytes());
    raw[32..40].copy_from_slice(&header.control.to_le_bytes());
    raw[40..48].copy_from_slice(&header.control_len.to_le_bytes());
    let restore = Restore(SHADOW.with(|shadow| shadow.replace(Some((at, raw)))));
    let result = with_header(at, header, f);
    let raw = SHADOW
        .with(|shadow| shadow.borrow().map(|(_, raw)| raw))
        .unwrap_or([0; MSGHDR]);
    drop(restore);
    (result, raw)
}
/// Where `[addr, addr + len)` falls in the shadowed `msghdr`, if it does.
fn shadowed(addr: u64, len: usize) -> Option<usize> {
    SHADOW.with(|shadow| {
        let (at, _) = (*shadow.borrow())?;
        let start = usize::try_from(addr.checked_sub(at)?).ok()?;
        (start + len <= MSGHDR).then_some(start)
    })
}
/// Writes a field of a receive's `msghdr` (`EFAULT`), or of the one it was
/// given in place of it ([`with_shadow_header`]).
pub(crate) fn header_write(c: &Context<'_>, addr: u64, bytes: &[u8]) -> Result<(), Errno> {
    if let Some(start) = shadowed(addr, bytes.len()) {
        SHADOW.with(|shadow| {
            if let Some((_, raw)) = shadow.borrow_mut().as_mut() {
                raw[start..start + bytes.len()].copy_from_slice(bytes);
            }
        });
        return Ok(());
    }
    c.mem
        .write(GuestAddr(addr), bytes)
        .map_err(|_| Errno::EFAULT)
}
/// Reads a field of a receive's `msghdr`, as [`header_write`] writes it.
fn header_read(c: &Context<'_>, addr: u64, bytes: &mut [u8]) -> Result<(), Errno> {
    if let Some(start) = shadowed(addr, bytes.len()) {
        SHADOW.with(|shadow| {
            if let Some((_, raw)) = shadow.borrow().as_ref() {
                bytes.copy_from_slice(&raw[start..start + bytes.len()]);
            }
        });
        return Ok(());
    }
    c.mem
        .read(GuestAddr(addr), bytes)
        .map_err(|_| Errno::EFAULT)
}
impl MessageHeader {
    /// A receive's `msghdr` with a name of `name_room` bytes at `name` (none
    /// for 0), the bytes at `iov`, and `control_len` bytes of control at
    /// `control`.
    pub(crate) fn of_buffer(
        name: u64,
        name_room: usize,
        iov: (u64, usize),
        control: u64,
        control_len: u64,
    ) -> Self {
        Self {
            name: (name_room != 0).then_some((name, name_room.min(128))),
            has_name: name_room != 0,
            name_at: if name_room != 0 { name } else { 0 },
            iov: vec![iov],
            control,
            control_len,
            pinned: None,
            past_packet: false,
        }
    }
    /// A send of the buffers `iov` to the address `name`, if any, and its
    /// length: an io_uring send of several buffers, which goes as a message.
    pub(crate) fn of_send(name: Option<(u64, usize)>, iov: Vec<(u64, usize)>) -> Self {
        Self {
            name,
            has_name: name.is_some(),
            name_at: name.map_or(0, |(at, _)| at),
            iov,
            control: 0,
            control_len: 0,
            pinned: None,
            past_packet: false,
        }
    }
    /// The memory its data is in or goes to.
    pub(crate) fn memory(&self) -> crate::files::Memory<'_> {
        match &self.pinned {
            Some(pages) => crate::files::Memory::Pinned {
                pages,
                pieces: &self.iov,
            },
            None => crate::files::Memory::Guest(&self.iov),
        }
    }
}
/// Reads the `msghdr` at `at` (EFAULT): a negative `msg_namelen` with a name
/// is EINVAL, a longer one counts as `sockaddr_storage`'s 128 bytes, and
/// more than 1024 iovecs are EMSGSIZE.
pub(crate) fn message_header(
    c: &Context<'_>,
    at: u64,
    write: bool,
) -> Result<MessageHeader, Errno> {
    message_header_with(c, at, write, true)
}
/// [`message_header`], whose iovecs are read with `vectors`.
pub(crate) fn message_header_with(
    c: &Context<'_>,
    at: u64,
    write: bool,
    vectors: bool,
) -> Result<MessageHeader, Errno> {
    header_checked(c, at, write, vectors)
}
/// The `msghdr` at `at` for a recvmsg that copies its data out up to the
/// page that faults ([`receive_message_file`], inet's): its iovecs are
/// checked only as `import_iovec`'s `access_ok` checks them.
pub(crate) fn received_header(c: &Context<'_>, at: u64) -> Result<MessageHeader, Errno> {
    header_checked(c, at, false, true)
}
/// [`message_header_with`]; with `check`, the buffers of a header that is
/// written to are checked whole first.
fn header_checked(
    c: &Context<'_>,
    at: u64,
    check: bool,
    vectors: bool,
) -> Result<MessageHeader, Errno> {
    let before = READ_BEFORE.with(|read| read.borrow().clone());
    if let Some((_, header)) = before.filter(|(read, _)| *read == at) {
        if check && header.pinned.is_none() {
            for &(base, len) in &header.iov {
                c.copy_checked(base, len, true)?;
            }
        }
        return Ok(header);
    }
    let mut raw = [0; 56];
    c.mem
        .read(GuestAddr(at), &mut raw)
        .map_err(|_| Errno::EFAULT)?;
    let word = |i: usize| u64::from_le_bytes(raw[i..i + 8].try_into().unwrap_or_default());
    let name = word(0);
    let name_len = i32::from_le_bytes(raw[8..12].try_into().unwrap_or_default());
    if name != 0 && name_len < 0 {
        return Err(Errno::EINVAL);
    }
    let name_len = usize::try_from(name_len).unwrap_or(0).min(128);
    if word(24) > 1024 {
        return Err(Errno(90)); // EMSGSIZE
    }
    // A recvmsg that copies out whole sees that its buffers can be written
    // before it takes the data, which a failed copy would leave in place.
    // sendmsg's, and those of an AF_UNIX recvmsg, which copies out up to the
    // page that faults, are only checked as access_ok does: that check is
    // iovecs_checked's own, so the closure does nothing more.
    let iov = if !vectors {
        Vec::new()
    } else if check {
        crate::files::iovecs(c, word(16), word(24), true)?
    } else {
        crate::files::iovecs_checked(c.mem, word(16), word(24), |_, _| Ok(()))?
    };
    Ok(MessageHeader {
        name: (name != 0 && name_len != 0).then_some((name, name_len)),
        has_name: name != 0,
        name_at: name,
        iov,
        control: word(32),
        control_len: word(40),
        pinned: None,
        past_packet: false,
    })
}
/// The socket of descriptor `fd`: EBADF, or ENOTSOCK for another file.
fn socket(c: &Context<'_>, fd: u64) -> Result<Arc<dyn FileHandle>, Errno> {
    let file = c.files.descriptor(fd)?.file;
    if !file.as_any().is_some_and(|v| v.is::<SocketPairEnd>()) {
        return Err(no_socket(&file));
    }
    Ok(file)
}
/// A pipe held ([`PipeEnd::hold`]).
pub(crate) type Held<'a> = std::sync::MutexGuard<'a, ()>;
/// `file` leaves a descriptor table, for good once its caller lets go of
/// it: the last close of a pipe's description waits for what holds the pipe
/// (`pipe_release`). Not called with a table or the space locked.
pub(crate) fn closing(file: &Arc<dyn FileHandle>) {
    if Arc::strong_count(file) == 1
        && let Some(pipe) = pipe(file)
    {
        drop(pipe.hold());
    }
}
/// `file`, if it is a socket end ([`socket`] for a file already looked up).
fn socket_file(file: &Arc<dyn FileHandle>) -> Result<Arc<dyn FileHandle>, Errno> {
    if !file.as_any().is_some_and(|v| v.is::<SocketPairEnd>()) {
        return Err(no_socket(file));
    }
    Ok(Arc::clone(file))
}
/// The pipe description `file` is, which keeps its own owner and `O_ASYNC`.
pub(crate) fn pipe(file: &Arc<dyn FileHandle>) -> Option<&PipeEnd> {
    file.as_any()?.downcast_ref::<PipeEnd>()
}
/// Fills `buf` with the bytes of `queue` from `from` on, which it holds, in
/// at most two whole pieces: the queue lies in two where it wraps around.
fn copy_queued(queue: &VecDeque<u8>, from: usize, buf: &mut [u8]) {
    let (first, second) = queue.as_slices();
    let head = first.get(from..).unwrap_or_default();
    let (start, end) = buf.split_at_mut(head.len().min(buf.len()));
    start.copy_from_slice(&head[..start.len()]);
    let at = (from + start.len()).saturating_sub(first.len());
    end.copy_from_slice(&second[at..][..end.len()]);
}
/// The socket end of a socket or a pipe. A socket's end keeps its owner and
/// `O_ASYNC`; a pipe's are each description's own ([`pipe`]).
pub(crate) fn endpoint(file: &Arc<dyn FileHandle>) -> Option<&SocketPairEnd> {
    let any = file.as_any()?;
    any.downcast_ref::<SocketPairEnd>().or_else(|| {
        any.downcast_ref::<PipeEnd>()
            .map(|pipe| pipe.endpoint.as_ref())
    })
}
/// Whether a blocked read (`reads`) or write of `file` that finds both what it
/// waits for and a signal does its work, as those of these files were seen to
/// do on Linux 7.4. The read of an `AF_UNIX` stream and the write to TCP give
/// `EINTR` there, and other files were not compared. Not the guest's standard
/// input: its read is the host's, which may block with the signal waiting
/// where another reader was first, and it may be a stream.
pub(crate) fn looks_before_signals(file: &Arc<dyn FileHandle>, reads: bool) -> bool {
    let Some(any) = file.as_any() else {
        return false;
    };
    any.is::<PipeEnd>()
        || any.is::<crate::events::EventCounter>()
        || reads && any.is::<crate::timerfd::TimerFile>()
        || reads && crate::inet::of(file).is_some()
        || any
            .downcast_ref::<SocketPairEnd>()
            .is_some_and(|end| end.sends_in_parts() != reads)
}
/// What there is for a call that slept on `file`, a read (`reads`) or a
/// write: of a pipe, or a read of an `AF_UNIX` stream, of TCP or of an
/// eventfd. Any other is [`Found::Other`].
pub(crate) fn look(file: &Arc<dyn FileHandle>, reads: bool) -> Found {
    let Some(any) = file.as_any() else {
        return Found::Other;
    };
    if let Some(pipe) = any.downcast_ref::<PipeEnd>() {
        // The bytes last: none come once the writers are gone.
        let open = if reads {
            pipe.has_writers()
        } else {
            pipe.has_readers()
        };
        let ready = if reads {
            pipe.unread_bytes() != 0
        } else {
            open && pipe.room() != 0
        };
        return if ready {
            Found::First
        } else {
            found(false, open)
        };
    }
    if !reads {
        return Found::Other;
    }
    if any.is::<crate::events::EventCounter>() {
        let readable = |(mask, ..): (u32, u64, u64)| found(mask & IN != 0, true);
        return file.readiness().map_or(Found::Other, readable);
    }
    match any.downcast_ref::<SocketPairEnd>() {
        Some(socket) => socket.look(),
        None => crate::inet::of(file).map_or(Found::Other, crate::inet::InetSocket::look),
    }
}
/// [`Found`] of a file that is `ready`, or may get so while it is `open`.
pub(crate) fn found(ready: bool, open: bool) -> Found {
    match (ready, open) {
        (true, _) => Found::Ready,
        (false, true) => Found::Nothing,
        (false, false) => Found::Other,
    }
}
/// Signals the other end of `file`, if it is a pipe, for `reason`: its
/// read end for data (`POLL_IN`), its write end for room (`POLL_OUT`).
fn pipe_notify(file: &Arc<dyn FileHandle>, reason: Reason) {
    if let Some(pipe) = file.as_any().and_then(|any| any.downcast_ref::<PipeEnd>()) {
        let end = &pipe.endpoint;
        let read_side = if pipe.reader { end.side } else { 1 - end.side };
        let side = if reason == Reason::In {
            read_side
        } else {
            1 - read_side
        };
        end.notify(side, reason);
    }
}
/// The end of a read of a pipe, with or without data: its writer gets
/// `POLL_OUT`, as Linux's `pipe_read` gives it.
pub(crate) fn pipe_read_ended(file: &Arc<dyn FileHandle>) {
    pipe_notify(file, Reason::Out);
}
/// A write of a pipe that found it full, once per call: its reader gets
/// `POLL_IN` then too, as Linux's `pipe_write` gives it before a wait.
pub(crate) fn pipe_write_blocked(file: &Arc<dyn FileHandle>) {
    pipe_notify(file, Reason::In);
}
/// A blocking read of `file` starts (`waits`) or ends a wait. On a stream
/// socket open with `O_ASYNC`, the data, end or hang-up that ends the wait
/// then sends no signal, as Linux's `unix_stream_data_wait` sets
/// `SOCKWQ_ASYNC_WAITDATA` while it sleeps.
pub(crate) fn wait_data(file: &Arc<dyn FileHandle>, waits: bool) {
    if let Some(socket) = crate::inet::of(file) {
        return socket.wait_data(waits);
    }
    let Some(socket) = file
        .as_any()
        .and_then(|any| any.downcast_ref::<SocketPairEnd>())
    else {
        return;
    };
    if socket.pair.messages() {
        return;
    }
    let mut sides = socket.lock_sides();
    let own = &mut sides[socket.side];
    own.waiting_data = waits && own.registration.is_some();
}
/// A poll, select or `epoll_ctl` that asked whether `file` takes a write
/// found it full. A datagram or packet socket open with `O_ASYNC` then
/// signals `POLL_OUT` once a read frees room, as Linux's `unix_dgram_poll`
/// sets `SOCKWQ_ASYNC_NOSPACE` (a stream's `unix_poll` does not).
pub(crate) fn polled_full(file: &Arc<dyn FileHandle>) {
    let Some(socket) = file
        .as_any()
        .and_then(|any| any.downcast_ref::<SocketPairEnd>())
    else {
        return;
    };
    if !socket.pair.messages() {
        return;
    }
    let mut sides = socket.lock_sides();
    let own = &mut sides[socket.side];
    own.no_space |= own.registration.is_some();
}
/// What `FIONREAD` (`SIOCINQ`), or `SIOCOUTQ` with `outgoing`, counts of
/// `file`, or `None` for a file that is neither a pipe nor a socket. A pipe
/// counts its unread bytes at either end (Linux's `pipe_ioctl`) and has no
/// `SIOCOUTQ` (ENOTTY). A socket counts its unread bytes, out-of-band byte
/// included, a datagram socket its first datagram's (`unix_inq_len`).
/// `SIOCOUTQ` gives what a socket's messages or parts that wait take of
/// its send buffer (`unix_outq_len`).
pub(crate) fn queued(file: &Arc<dyn FileHandle>, outgoing: bool) -> Option<Result<usize, Errno>> {
    if let Some(socket) = crate::inet::of(file) {
        return Some(socket.queued(outgoing));
    }
    let any = file.as_any()?;
    if let Some(pipe) = any.downcast_ref::<PipeEnd>() {
        let end = &pipe.endpoint;
        let side = if pipe.reader { end.side } else { 1 - end.side };
        return Some(if outgoing {
            Err(Errno::ENOTTY)
        } else {
            let _held = pipe.hold();
            Ok(end.lock_sides()[side].bytes.len())
        });
    }
    let socket = any.downcast_ref::<SocketPairEnd>()?;
    let sides = socket.lock_sides();
    if outgoing {
        return Some(Ok(socket.sent.now()));
    }
    let own = &sides[socket.side];
    Some(Ok(if socket.pair.kind == SOCK_DGRAM {
        own.writes.front().map_or(0, |write| write.len)
    } else {
        own.bytes.len()
    }))
}
fn as_socket(file: &Arc<dyn FileHandle>) -> Result<&SocketPairEnd, Errno> {
    file.as_any()
        .and_then(|v| v.downcast_ref::<SocketPairEnd>())
        .ok_or_else(|| no_socket(file))
}
/// The descriptors and credentials the control messages pass, as Linux's
/// `__scm_send` reads them: each header must lie in the buffer (EINVAL),
/// levels other than `SOL_SOCKET` are skipped, and `SOL_SOCKET` takes only
/// `SCM_RIGHTS` and `SCM_CREDENTIALS` (EINVAL). `SCM_RIGHTS` passes at most
/// 253 descriptors in all (EINVAL), each open (EBADF). `SCM_CREDENTIALS` is
/// exactly one `struct ucred` (EINVAL), the last one counting: neither ID
/// may be -1 (EINVAL), `scm_check_creds` must allow it (EPERM), and then the
/// process ID must name a process or thread (ESRCH).
fn control_messages(c: &Context<'_>, control: &[u8]) -> Result<(Passed, Option<Ucred>), Errno> {
    let mut passed = Passed::new();
    let mut credentials = None;
    let mut at = 0;
    // CMSG_FIRSTHDR and CMSG_NXTHDR: a header must fit in what is left.
    while control.len().saturating_sub(at) >= CMSG_HEADER {
        let field = |i: usize| u32::from_le_bytes(control[i..i + 4].try_into().unwrap_or_default());
        let len = u64::from_le_bytes(control[at..at + 8].try_into().unwrap_or_default());
        // CMSG_OK.
        let len = usize::try_from(len)
            .ok()
            .filter(|len| (CMSG_HEADER..=control.len() - at).contains(len))
            .ok_or(Errno::EINVAL)?;
        if field(at + 8) == SOL_SOCKET && field(at + 12) == SCM_CREDENTIALS {
            if len != CMSG_HEADER + UCRED {
                return Err(Errno::EINVAL);
            }
            let [number, uid, gid] = [0, 4, 8].map(|i| field(at + CMSG_HEADER + i));
            // The process as the sender's PID namespace numbers it.
            let space = c.pid_space();
            let pid = if number.cast_signed() <= 0 {
                number
            } else {
                c.named(number)
            };
            let owner = FileOwner {
                kind: crate::fasync::OwnerKind::Process,
                id: pid,
                ..FileOwner::default()
            };
            // scm_check_creds takes the IDs in the sender's user namespace,
            // and refuses one it does not map (`-1` too) first.
            let user = &c.process.credentials.user;
            let (Some(uid), Some(gid)) = (
                user.kernel_of(crate::users::Ids::User, uid),
                user.kernel_of(crate::users::Ids::Group, gid),
            ) else {
                return Err(Errno::EINVAL);
            };
            if !c.process.credentials.may_send_credentials(
                number == space.number(c.process.pid),
                space.owner(),
                uid,
                gid,
            ) {
                return Err(Errno::EPERM);
            }
            if number.cast_signed() <= 0 || !c.processes.owner_exists(&owner) {
                return Err(Errno(3));
            }
            // A sender naming its own process sends from its thread, as
            // Linux master's `scm_replace_pid`.
            let thread = c
                .processes
                .task_ref(if pid == c.process.pid { c.tid } else { pid });
            credentials = Some(Ucred {
                pid: c.processes.task_ref(pid),
                numbers: Some(Arc::new(c.processes.kept_pid(pid))),
                attr: Some(c.processes.pid_attr(c.processes.task_ref(pid))),
                thread,
                thread_attr: Some(c.processes.pid_attr(thread)),
                uid,
                gid,
            });
        } else if field(at + 8) == SOL_SOCKET {
            if field(at + 12) != SCM_RIGHTS {
                return Err(Errno::EINVAL);
            }
            let count = (len - CMSG_HEADER) / 4;
            if count > MAX_PASSED || passed.len() + count > MAX_PASSED {
                return Err(Errno::EINVAL);
            }
            for i in 0..count {
                let fd = field(at + CMSG_HEADER + 4 * i) as i32;
                let fd = u64::try_from(fd).map_err(|_| Errno::EBADF)?;
                passed.push(c.files.descriptor(fd)?);
            }
        }
        // CMSG_ALIGN.
        at = at.saturating_add(len.next_multiple_of(8));
    }
    Ok((passed, credentials))
}
/// Writes the address of the socket that sent what was read to `at`, as
/// `move_addr_to_user` does: first its whole length at `len_at` (0 for an
/// unnamed socket's or a socket pair's) unless the length there is negative
/// (EINVAL, left as it was), then as much of the address as that length
/// gave room for, up to the page that faults (EFAULT, the whole length
/// already written).
fn put_address(
    c: &Context<'_>,
    from: Option<&crate::unix::Address>,
    at: u64,
    len_at: u64,
) -> Result<(), Errno> {
    let mut address = Vec::new();
    if let Some(name) = from.and_then(|from| from.get()) {
        address.extend(1u16.to_le_bytes());
        address.extend(name);
    }
    let mut raw = [0; 4];
    header_read(c, len_at, &mut raw)?;
    let given = i32::from_le_bytes(raw);
    if given >= 0 {
        header_write(c, len_at, &(address.len() as u32).to_le_bytes())?;
    }
    let room = usize::try_from(given).map_err(|_| Errno::EINVAL)?;
    let room = room.min(address.len());
    if c.copy_out(at, &address[..room]) != room {
        return Err(Errno::EFAULT);
    }
    Ok(())
}
/// The kernel's buffer for a read of `len` bytes of which `room` can be
/// copied out: one byte past the room is enough to tell a copy that would
/// fault ([`Received`]), so a large buffer that runs into an unmapped page
/// takes no more memory than that, as Linux copies straight to the guest.
fn read_buffer(len: usize, room: usize) -> Result<Vec<u8>, Errno> {
    let size = if room < len { room + 1 } else { len };
    let mut bytes = Vec::new();
    bytes.try_reserve(size).map_err(|_| Errno::ENOMEM)?;
    bytes.resize(size, 0);
    Ok(bytes)
}
/// How many bytes of the buffers `segments`, in order, can be written
/// before the first page that cannot ([`crate::inotify::writable`]).
pub(crate) fn room_of(c: &Context<'_>, segments: &[(u64, usize)]) -> usize {
    let mut room = 0;
    for &(base, len) in segments {
        let fits = crate::inotify::writable(c, base, len);
        room += fits;
        if fits < len {
            break;
        }
    }
    room
}
/// Copies what a read put in `bytes` out to `memory`, as
/// `skb_copy_datagram_msg` does: the bytes it took, then those of the
/// message or send the copy faulted in, up to the fault. A read that
/// faulted before it took any gives `EFAULT` (the message is gone, the
/// send stays, [`Received`]); one that took some returns them, as
/// `unix_stream_read_generic` gives `copied` before its error.
fn copied_out(
    c: &Context<'_>,
    memory: crate::files::Memory<'_>,
    bytes: &[u8],
    received: &Received,
) -> Result<(), Errno> {
    let wrote = memory.scatter_in_part(c, &bytes[..received.count + received.fault]);
    // A page unmapped since the read was planned faults before its end.
    if received.faulted && received.count == 0 || wrote < received.count {
        return Err(Errno::EFAULT);
    }
    Ok(())
}
/// Copies `bytes` out to the buffers `segments`, in order, up to the page
/// that faults ([`Context::copy_out`]); returns how many it wrote.
pub(crate) fn scatter_in_part(
    c: &Context<'_>,
    segments: &[(u64, usize)],
    mut bytes: &[u8],
) -> usize {
    let mut wrote = 0;
    for &(base, len) in segments {
        let (head, tail) = bytes.split_at(len.min(bytes.len()));
        let done = c.copy_out(base, head);
        wrote += done;
        if done < head.len() {
            break;
        }
        bytes = tail;
    }
    wrote
}
/// What a send of `len` bytes to `address` checks before the data is copied:
/// a stream socket takes no address (EISCONN for a connected one, else
/// EOPNOTSUPP) and `unix_seqpacket_sendmsg` ignores it, while `unix_dgram_sendmsg` checks it
/// with `unix_validate_addr` (EINVAL) and then the size (EMSGSIZE). Returns
/// whether the address is still to be looked up, after the copy.
fn check_address(socket: &SocketPairEnd, address: &[u8], len: usize) -> Result<bool, Errno> {
    match socket.pair.kind {
        // EOPNOTSUPP, or EISCONN.
        SOCK_STREAM if socket.unconnected.load(Ordering::SeqCst) => Err(Errno(95)),
        SOCK_STREAM => Err(Errno(106)),
        SOCK_SEQPACKET => Ok(false),
        _ => {
            crate::unix::validate(address)?;
            if len > socket.max_datagram() {
                return Err(Errno(90)); // EMSGSIZE
            }
            Ok(true)
        }
    }
}
/// `TASK_SIZE_MAX` on x86-64 with four-level page tables: the end of the user
/// half, less a guard page. With five-level ones Linux allows up to 2^56, so
/// a buffer between the two is EFAULT here before the descriptor is checked
/// and there only when it is copied.
const TASK_SIZE_MAX: u64 = 0x7fff_ffff_f000;
/// The length of the buffer of sendto or recvfrom, as `import_ubuf` takes it
/// before the descriptor is looked up: at most `MAX_RW_COUNT`, and EFAULT
/// when it reaches past the user half (`access_ok`). A buffer there that is
/// not mapped is EFAULT only when it is copied.
pub(crate) fn user_buffer(at: u64, len: u64) -> Result<usize, Errno> {
    let len = usize::try_from(len.min(0x7fff_f000)).map_err(|_| Errno::EFAULT)?;
    access_ok(at, len)?;
    Ok(len)
}
/// Linux's `access_ok`: EFAULT for `len` bytes at `at` that reach past the
/// user half.
pub(crate) fn access_ok(at: u64, len: usize) -> Result<(), Errno> {
    access_ok_u64(at, len as u64)
}
/// [`access_ok`] for a length that may not fit a `usize` (WebAssembly's 32
/// bits), such as an iovec's before it is cut.
pub(crate) fn access_ok_u64(at: u64, len: u64) -> Result<(), Errno> {
    match at.checked_add(len) {
        Some(end) if end <= TASK_SIZE_MAX => Ok(()),
        _ => Err(Errno::EFAULT),
    }
}
/// What a send of `len` bytes on socket `file` does before it looks at its
/// memory, the one order for every kind: its pending error, whether it is
/// connected and its sending has not ended, then room, which a blocking send
/// waits for (`tcp_sendmsg_locked`, `sock_alloc_send_pskb`). A send whose
/// memory is all there leaves these to the send itself, but a datagram that
/// they end ([`copied_in`]); any other does them first, as the memory may be
/// `EFAULT`, or take a `userfaultfd`'s time.
/// Nothing for a file that is no such socket; a UDP socket's come with its
/// route ([`crate::inet`]'s `datagram_sendable`), a netlink socket's before
/// this.
pub(crate) fn before_memory(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    len: usize,
    nosignal: bool,
    dontwait: bool,
) -> Result<(), Errno> {
    let look: &dyn Fn() -> Result<(), Errno> = if let Some(end) = socket_end(file) {
        &|| end.check_room(len)
    } else if let Some(socket) = crate::inet::of(file).filter(|socket| socket.is_stream()) {
        &|| socket.check_stream_send(true)
    } else {
        return Ok(());
    };
    crate::files::write_total(c, file, 0, nosignal, dontwait, |_, _| look().map(|()| 0)).map(|_| ())
}
/// The bytes of `memory`, in order, as a send with `flags` copies them in: up
/// to the first page that cannot be read, and whether one could not. Only a
/// stream sends what it copied before the fault
/// ([`SocketPairEnd::send_copied`]); any other socket's send is EFAULT. What
/// comes before the memory ([`before_memory`]) goes before the first fault.
fn copied_in(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &SocketPairEnd,
    memory: crate::files::Memory<'_>,
    flags: u64,
) -> Result<(Vec<u8>, bool), Errno> {
    let crate::files::Memory::Guest(segments) = memory else {
        let mut bytes = Vec::new();
        memory.gather(c, &mut bytes)?;
        return Ok((bytes, false));
    };
    let total = segments.iter().map(|&(_, len)| len).sum::<usize>();
    let ready = |&(base, len): &(u64, usize)| c.mem.readable_now(GuestAddr(base), len);
    let (nosignal, dontwait) = (flags & MSG_NOSIGNAL != 0, flags & MSG_DONTWAIT != 0);
    // A datagram's room comes before its address is looked up too. Here it
    // is only what ends the send: one that would wait for room and then go
    // waits in the send itself, under its one timeout.
    let nonblocking = dontwait || file.flags() & crate::events::NONBLOCK != 0;
    let full = nonblocking && socket.sent.now() >= socket.send_buffer();
    let ends = socket.pair.messages() && (full || head_fits(total).is_err());
    if ends || !segments.iter().all(ready) {
        before_memory(c, file, total, nosignal, dontwait)?;
    }
    let mut bytes = Vec::new();
    bytes.try_reserve(total).map_err(|_| Errno::ENOMEM)?;
    for &(base, len) in segments {
        let start = bytes.len();
        bytes.resize(start + len, 0);
        if c.mem.read(GuestAddr(base), &mut bytes[start..]).is_ok() {
            continue;
        }
        if !socket.sends_in_parts() {
            return Err(Errno::EFAULT);
        }
        bytes.truncate(start + crate::inotify::readable(c, base, len));
        c.mem
            .read(GuestAddr(base), &mut bytes[start..])
            .map_err(|_| Errno::EFAULT)?;
        return Ok((bytes, true));
    }
    Ok((bytes, false))
}
/// Up to `most` bytes of `segments` from byte `from`, read as far as the
/// first that cannot be, and whether one could not.
fn readable_from(
    c: &Context<'_>,
    segments: &[(u64, usize)],
    mut from: usize,
    most: usize,
) -> Result<(Vec<u8>, bool), Errno> {
    let mut bytes = Vec::new();
    bytes.try_reserve(most).map_err(|_| Errno::ENOMEM)?;
    for &(base, len) in segments {
        if from >= len {
            from -= len;
            continue;
        }
        let take = (len - from).min(most - bytes.len());
        let at = base + from as u64;
        from = 0;
        let start = bytes.len();
        bytes.resize(start + take, 0);
        if c.mem.read(GuestAddr(at), &mut bytes[start..]).is_err() {
            bytes.truncate(start + crate::inotify::readable(c, at, take));
            c.mem
                .read(GuestAddr(at), &mut bytes[start..])
                .map_err(|_| Errno::EFAULT)?;
            return Ok((bytes, true));
        }
        if bytes.len() == most {
            break;
        }
    }
    Ok((bytes, false))
}
#[cfg(test)]
thread_local! {
    /// How many bytes the last attempt of [`send_stream`] read.
    pub(crate) static STREAM_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
/// A stream's send of `total` bytes of `segments`, read from the guest's
/// memory as it goes: each attempt reads no more than the send buffer has
/// room for now, a part more, as Linux's `unix_stream_sendmsg` copies each
/// part in as it sends it. A sender that wakes to a full buffer reads one
/// part. The parts before the one a fault is in go
/// ([`SocketPairEnd::send_copied`]).
fn send_stream(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &SocketPairEnd,
    (segments, total): (&[(u64, usize)], usize),
    (nosignal, dontwait): (bool, bool),
    passed: &mut Passed,
    sender: &Sender,
) -> Result<u64, Errno> {
    crate::files::write_total(c, file, total, nosignal, dontwait, |c, done| {
        let part = socket.part_size();
        // Each part is charged more than its bytes, so this is at least
        // what the send takes.
        let room = socket.send_buffer().saturating_sub(socket.sent.now());
        let most = (room.div_ceil(part) + 1) * part;
        let most = (total - done).min(most);
        // All of it is one attempt, after which a nonblocking send ends:
        // what the peer has is counted, and an error is the send's only
        // when that is nothing. What can be read at once goes first; a page
        // that cannot be is waited for (`userfaultfd`) once its part is
        // next and has room, and no page of a later part with it.
        let mut sent = 0;
        let mut step = |c: &mut Context<'_>, sent: usize| {
            let (from, left) = (done + sent, most - sent);
            let read = || readable_from(c, segments, from, left);
            let (bytes, faulted) = paludarium_mmu::faults::unresolved(read)?;
            #[cfg(test)]
            STREAM_READ.set(sent + bytes.len());
            let ready = socket.send_copied(None, &bytes, passed, sender, faulted);
            if !faulted || ready != Err(Errno::EFAULT) {
                return ready.map(|count| (count, faulted));
            }
            let (bytes, faulted) = readable_from(c, segments, from, left.min(part))?;
            let count = socket.send_copied(None, &bytes, passed, sender, faulted)?;
            Ok((count, true))
        };
        loop {
            match step(c, sent) {
                Ok((count, more)) => {
                    sent += count;
                    if !more || count == 0 || sent == most {
                        return Ok(sent);
                    }
                }
                Err(_) if sent != 0 => return Ok(sent),
                Err(error) => return Err(error),
            }
        }
    })
}
/// The segments of a stream's send that [`send_stream`] reads as it goes:
/// any but one with `MSG_OOB`, whose last byte goes apart.
fn streamed<'a>(
    socket: &SocketPairEnd,
    memory: crate::files::Memory<'a>,
    flags: u64,
) -> Option<&'a [(u64, usize)]> {
    match memory {
        crate::files::Memory::Guest(segments)
            if socket.sends_in_parts() && flags & MSG_OOB == 0 =>
        {
            Some(segments)
        }
        _ => None,
    }
}
/// A `write` or `writev` of an AF_UNIX stream from `segments`: the parts
/// before the page that faults go ([`send_stream`]), with the writer's
/// credentials.
pub(crate) fn write_guest(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    segments: &[(u64, usize)],
    nosignal: bool,
    dontwait: bool,
) -> Result<u64, Errno> {
    let socket = as_socket(file)?;
    if let Some(segments) = streamed(socket, crate::files::Memory::Guest(segments), 0) {
        let total = segments.iter().map(|&(_, len)| len).sum();
        let sender = Sender::process(c);
        return send_stream(
            c,
            file,
            socket,
            (segments, total),
            (nosignal, dontwait),
            &mut Passed::new(),
            &sender,
        );
    }
    let (bytes, faulted) = copied_in(c, file, socket, crate::files::Memory::Guest(segments), 0)?;
    let sender = Sender::process(c);
    crate::files::write_with(c, file, &bytes, nosignal, dontwait, |b| {
        socket.send_copied(None, b, &mut Passed::new(), &sender, faulted)
    })
}
/// `sendto(fd, buf, len, flags, addr, addrlen)` on a socket pair: sendmsg
/// with one buffer and no control messages. As `move_addr_to_kernel`, an
/// address longer than `sockaddr_storage`'s 128 bytes, or negative, is EINVAL
/// and one of no bytes is none.
fn send_to_file(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    a: [u64; 6],
) -> Result<u64, Errno> {
    let len = user_buffer(a[1], a[2])?;
    let file = socket_file(file)?;
    let mut address = Vec::new();
    if a[4] != 0 {
        let len = usize::try_from(a[5] as u32 as i32)
            .ok()
            .filter(|&len| len <= 128)
            .ok_or(Errno::EINVAL)?;
        address.resize(len, 0);
        c.mem
            .read(GuestAddr(a[4]), &mut address)
            .map_err(|_| Errno::EFAULT)?;
    }
    let socket = as_socket(&file)?;
    socket.check_packet_send()?;
    socket.check_out_of_band_send(a[3], true, len)?;
    let lookup = !address.is_empty() && check_address(socket, &address, len)?;
    socket.check_out_of_band_send(a[3], false, len)?;
    socket.check_datagram_send(len)?;
    let one = [(a[1], len)];
    if let Some(segments) = streamed(socket, crate::files::Memory::Guest(&one), a[3]) {
        let sender = Sender::process(c);
        let flags = (a[3] & MSG_NOSIGNAL != 0, a[3] & MSG_DONTWAIT != 0);
        return send_stream(
            c,
            &file,
            socket,
            (segments, len),
            flags,
            &mut Passed::new(),
            &sender,
        );
    }
    let (bytes, faulted) = copied_in(c, &file, socket, crate::files::Memory::Guest(&one), a[3])?;
    let to = if lookup {
        let names = socket
            .unix()
            .map_or_else(|| c.unix_names(), |own| own.names());
        let to = crate::unix::find(c, &names, &address, SOCK_DGRAM)?;
        crate::unix::may_send(c, socket, &to)?;
        Some(to)
    } else {
        None
    };
    let sender = Sender::process(c);
    send_bytes(
        c,
        &file,
        socket,
        to.as_ref(),
        (&bytes, faulted, len),
        a[3],
        &mut Passed::new(),
        sender,
    )
}
/// `recvfrom(fd, buf, len, flags, addr, addrlen)` on a socket pair: recvmsg
/// with one buffer and no control buffer, so the descriptors a message passes
/// close. With `addr`, the sender's address goes there ([`put_address`]),
/// after the data is taken.
fn receive_from_file(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    a: [u64; 6],
) -> Result<u64, Errno> {
    let len = user_buffer(a[1], a[2])?;
    let file = socket_file(file)?;
    let socket = as_socket(&file)?;
    socket.check_out_of_band(a[3])?;
    let room = crate::inotify::writable(c, a[1], len);
    let mut bytes = read_buffer(len, room)?;
    let received = receive_with(c, &file, socket, &mut bytes, a[3], true, room)?;
    let returned = received.returned(a[3]);
    copied_out(
        c,
        crate::files::Memory::Guest(&[(a[1], len)]),
        &bytes,
        &received,
    )?;
    // Closed here, outside the socket's lock.
    drop(received.passed);
    if a[4] != 0 {
        put_address(c, received.from.as_ref(), a[4], a[5])?;
    }
    Ok(returned)
}
/// `read` (or `readv`) on a socket pair: recvfrom with no flags, but an empty
/// buffer ends it at once, and the descriptors that come close.
pub(crate) fn read(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    buf: &mut [u8],
    nowait: bool,
) -> Result<usize, Errno> {
    let socket = as_socket(file)?;
    let flags = if nowait { MSG_DONTWAIT } else { 0 };
    let received = receive_with(c, file, socket, buf, flags, false, usize::MAX)?;
    Ok(received.count)
}
/// [`read`] into the guest's buffers `segments`, in turn, as `read` and
/// `readv` of a socket are its recvmsg (`sock_read_iter`): what it takes
/// is copied out up to the page that faults, as [`receive_from_file`]'s.
pub(crate) fn read_guest(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    segments: &[(u64, usize)],
    nowait: bool,
) -> Result<u64, Errno> {
    let socket = as_socket(file)?;
    let flags = if nowait { MSG_DONTWAIT } else { 0 };
    let total = segments.iter().map(|&(_, len)| len).sum::<usize>();
    let room = room_of(c, segments);
    let mut bytes = read_buffer(total, room)?;
    let received = receive_with(c, file, socket, &mut bytes, flags, false, room)?;
    copied_out(c, crate::files::Memory::Guest(segments), &bytes, &received)?;
    // Closed here, outside the socket's lock.
    drop(received.passed);
    Ok(received.count as u64)
}
/// `sendmsg(fd, msg, flags)` on a socket pair, with `SCM_RIGHTS` and
/// `SCM_CREDENTIALS`. Of the
/// flags `MSG_NOSIGNAL`, `MSG_DONTWAIT` and, on a stream, `MSG_OOB` act
/// ([`send_bytes`]); `MSG_OOB` is EOPNOTSUPP on the other kinds, and the rest
/// are ignored, as Linux's AF_UNIX sockets ignore them.
fn send_message_file(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    a: [u64; 6],
) -> Result<u64, Errno> {
    let file = socket_file(file)?;
    let header = message_header(c, a[1], false)?;
    let mut address = Vec::new();
    if let Some((name, len)) = header.name {
        address.resize(len, 0);
        c.mem
            .read(GuestAddr(name), &mut address)
            .map_err(|_| Errno::EFAULT)?;
    }
    // ____sys_sendmsg: a control buffer past INT_MAX, or one that
    // sock_kmalloc refuses, is ENOBUFS.
    if header.control_len >= MAX_CONTROL {
        return Err(Errno(105));
    }
    let mut control = vec![0; usize::try_from(header.control_len).map_err(|_| Errno(105))?];
    c.mem
        .read(GuestAddr(header.control), &mut control)
        .map_err(|_| Errno::EFAULT)?;
    let socket = as_socket(&file)?;
    socket.check_packet_send()?;
    let (mut passed, credentials) = control_messages(c, &control)?;
    let total = header.iov.iter().map(|(_, len)| len).sum::<usize>();
    socket.check_out_of_band_send(a[2], true, total)?;
    // The address is checked, and the data then copied, in the protocol's
    // sendmsg after __scm_send.
    let lookup = header.name.is_some() && check_address(socket, &address, total)?;
    socket.check_out_of_band_send(a[2], false, total)?;
    socket.check_datagram_send(total)?;
    if let Some(segments) = streamed(socket, header.memory(), a[2]) {
        let sender = Sender {
            credentials,
            ..Sender::process(c)
        };
        let flags = (a[2] & MSG_NOSIGNAL != 0, a[2] & MSG_DONTWAIT != 0);
        let result = send_stream(
            c,
            &file,
            socket,
            (segments, total),
            flags,
            &mut passed,
            &sender,
        );
        // What was not passed closes here, outside the socket's lock.
        drop(passed);
        return result;
    }
    let (bytes, faulted) = copied_in(c, &file, socket, header.memory(), a[2])?;
    let to = if lookup {
        let names = socket
            .unix()
            .map_or_else(|| c.unix_names(), |own| own.names());
        let to = crate::unix::find(c, &names, &address, SOCK_DGRAM)?;
        crate::unix::may_send(c, socket, &to)?;
        Some(to)
    } else {
        None
    };
    let sender = Sender {
        credentials,
        ..Sender::process(c)
    };
    let result = send_bytes(
        c,
        &file,
        socket,
        to.as_ref(),
        (&bytes, faulted, total),
        a[2],
        &mut passed,
        sender,
    );
    // What was not passed closes here, outside the socket's lock.
    drop(passed);
    result
}
/// `recvmsg(fd, msg, flags)` on a socket pair, with timestamps,
/// `SCM_RIGHTS`, `SCM_CREDENTIALS` and the flags of [`receive_with`].
fn receive_message_file(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    a: [u64; 6],
) -> Result<u64, Errno> {
    let file = socket_file(file)?;
    let header = received_header(c, a[1])?;
    let socket = as_socket(&file)?;
    socket.check_out_of_band(a[2])?;
    let total = header.iov.iter().map(|(_, len)| len).sum::<usize>();
    let room = header.memory().room(c);
    let mut bytes = read_buffer(total, room)?;
    let received = receive_with(c, &file, socket, &mut bytes, a[2], true, room)?;
    let returned = received.returned(a[2]);
    copied_out(c, header.memory(), &bytes, &received)?;
    // ____sys_recvmsg starts msg_flags with MSG_CMSG_CLOEXEC, and
    // unix_stream_recv_urg adds MSG_OOB.
    let mut flags = (a[2] & (MSG_CMSG_CLOEXEC | MSG_OOB)) as u32;
    if received.truncated {
        flags |= MSG_TRUNC;
    }
    let credentials = socket
        .passes_credentials()
        .then(|| received.credentials.clone());
    let pidfds = [
        socket
            .passes_pidfd()
            .then(|| received.credentials.pidfd(c.processes, false)),
        socket
            .passes_thread_pidfd()
            .then(|| received.credentials.pidfd(c.processes, true)),
    ];
    let security = socket.passes_security();
    let from = received.from.clone();
    // A stream read of the out-of-band byte tells nothing, as Linux's
    // unix_stream_read_generic leaves before it would.
    let left = (socket.lock_sides()[socket.side].tell_queued && a[2] & MSG_OOB == 0)
        .then(|| queued(&file, false).and_then(Result::ok))
        .flatten()
        .map(|n| u32::try_from(n).unwrap_or(u32::MAX));
    let (used, cut) = deliver(
        c,
        &header,
        received,
        (credentials, pidfds, security, left),
        a[2] & MSG_CMSG_CLOEXEC != 0,
    );
    if cut {
        flags |= MSG_CTRUNC;
    }
    if let Some(at) = header.has_name.then_some(header.name_at) {
        put_address(c, from.as_ref(), at, a[1] + 8)?;
    }
    header_write(c, a[1] + 48, &flags.to_le_bytes())?;
    header_write(c, a[1] + 40, &used.to_le_bytes())?;
    Ok(returned)
}
/// Sends `bytes` for sendto or sendmsg with their `flags`. With `MSG_OOB` on
/// a stream, all but the last byte go as data and then, once they all have,
/// the last one out of band, as Linux's `unix_stream_sendmsg` and
/// `queue_oob`; the descriptors go with the first part sent, and every part
/// carries `sender`'s credentials. A datagram goes `to` the socket an
/// address named, if any. Bytes whose copy faulted, of the `len` asked
/// for, send the parts before the fault ([`copied_in`]); a fault on the
/// out-of-band byte alone sends all the data before it, which the send
/// then returns, as `unix_stream_sendmsg` returns `sent ? : err` when
/// `queue_oob`'s copy fails. After data, the byte waits for room in the
/// send buffer as a part does, also one that faults, as `queue_oob`
/// allocates it before it copies; an end to that wait (`SO_SNDTIMEO`, a
/// signal) returns the data's count.
#[expect(clippy::too_many_arguments, reason = "sendmsg's own parts")]
fn send_bytes(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &SocketPairEnd,
    to: Option<&Arc<crate::unix::UnixSocket>>,
    (bytes, faulted, len): (&[u8], bool, usize),
    flags: u64,
    passed: &mut Passed,
    sender: Sender,
) -> Result<u64, Errno> {
    let (nosignal, dontwait) = (flags & MSG_NOSIGNAL != 0, flags & MSG_DONTWAIT != 0);
    if flags & MSG_OOB != 0 && faulted && !bytes.is_empty() && bytes.len() + 1 == len {
        let sent = crate::files::write_with(c, file, bytes, nosignal, dontwait, |b| {
            socket.send(b, passed, &sender)
        })?;
        if sent == bytes.len() as u64 {
            let _room = crate::files::write_with(c, file, &[0], true, dontwait, |_| {
                socket.out_of_band_room()
            });
        }
        return Ok(sent);
    }
    let Some((&last, data)) = bytes
        .split_last()
        .filter(|_| flags & MSG_OOB != 0 && !faulted)
    else {
        return crate::files::write_with(c, file, bytes, nosignal, dontwait, |b| {
            socket.send_copied(to, b, passed, &sender, faulted)
        });
    };
    let sent = if data.is_empty() {
        0
    } else {
        crate::files::write_with(c, file, data, nosignal, dontwait, |b| {
            socket.send(b, passed, &sender)
        })?
    };
    if sent != data.len() as u64 {
        return Ok(sent);
    }
    // With the data gone, an out-of-band byte that cannot go leaves what was
    // sent, with no SIGPIPE, as unix_stream_sendmsg returns `sent ? : err`.
    let urgent = if sent == 0 {
        crate::files::write_with(c, file, &[last], nosignal, dontwait, |_| {
            socket.send_out_of_band(last, passed, &sender)
        })?
    } else {
        crate::files::write_with(c, file, &[last], true, dontwait, |_| {
            socket.send_out_of_band(last, passed, &sender)
        })
        .unwrap_or(0)
    };
    // The byte sends the receiving end's owner SIGURG, as Linux's
    // `sk_send_sigurg`.
    let owner = socket.peer_owner();
    if urgent != 0 && owner.id != 0 {
        c.processes.send_urgent(&owner);
    }
    Ok(sent + urgent)
}
/// Reads for recvmsg or recvfrom with their `flags`, or for read (not a
/// `message`: an empty buffer ends it at once), as Linux's AF_UNIX sockets
/// take them: `MSG_DONTWAIT` does not wait, and `MSG_PEEK` leaves the data,
/// and its descriptors, where they are, from `SO_PEEK_OFF` on. A blocking
/// stream read that is not a peek goes on until it has `SO_RCVLOWAT` bytes,
/// or with `MSG_WAITALL` until `bytes` is full, as Linux's
/// `sock_rcvlowat` sets its target; or until the stream ends or reaches its
/// out-of-band mark, descriptors come, the time is up or a signal arrives
/// after some data, which it then returns, or, with `SO_PASSCRED` or
/// `SO_PASSPIDFD`, data of other credentials comes. `MSG_OOB` takes a
/// stream's out-of-band byte, and never waits. Other flags have no effect.
/// The first `room` bytes of `bytes` can be copied out; a copy that would
/// go past them ends the read ([`Received`]).
fn receive_with(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    socket: &SocketPairEnd,
    bytes: &mut [u8],
    flags: u64,
    message: bool,
    room: usize,
) -> Result<Received, Errno> {
    let dontwait = flags & MSG_DONTWAIT != 0;
    let peek = flags & MSG_PEEK != 0;
    if flags & MSG_OOB != 0 {
        return socket.receive_out_of_band(bytes, peek);
    }
    // SO_RCVTIMEO bounds the whole call, its later waits too.
    let wait = deadline(c, file, true)?;
    let mut received = crate::files::wait_for_read_until(c, file, dontwait, wait, || {
        socket.receive_dontwait(bytes, message, peek, dontwait, room)
    })?;
    // A peek returns what it found, as unix_stream_read_generic does.
    let target = if flags & MSG_WAITALL != 0 {
        bytes.len()
    } else {
        socket.receive_low_water().min(bytes.len())
    };
    let wait_more = !peek && !socket.pair.messages() && !dontwait && socket.flags() & NONBLOCK == 0;
    while wait_more
        && (1..target).contains(&received.count)
        && received.passed.is_empty()
        && !received.at_mark
        && !received.faulted
    {
        let done = received.count;
        let more = crate::files::wait_for_read_until(c, file, false, wait, || {
            socket.receive_more(&mut bytes[done..], &received.credentials, room - done)
        });
        match more {
            Ok(more) if more.count != 0 || more.faulted => {
                received.count += more.count;
                received.length += more.count;
                received.passed = more.passed;
                received.at_mark = more.at_mark;
                received.discarded.extend(more.discarded);
                received.faulted = more.faulted;
                received.fault = more.fault;
            }
            // The end of the stream, or an error such as a signal after
            // some data, which Linux's unix_stream_read_generic returns
            // instead (`copied ? : err`).
            _ => break,
        }
    }
    Ok(received)
}
/// The pidfds a received message comes with, as `SCM_PIDFD` and
/// `SCM_PIDFD_THREAD`: `None` where the socket passes none, and in each
/// the pidfd, if the message carried a sender.
type SenderPidfds = [Option<Option<Arc<crate::processes::PidFd>>>; 2];
/// Writes the control messages of a received message, as Linux's
/// `__scm_recv_common`: with no control buffer, only `MSG_CTRUNC` tells of
/// them, and of `SO_PASSSEC`'s security context (`scm_has_secdata`), though
/// there is none. Otherwise a message's timestamp, as
/// `__sock_recv_timestamp` puts it before them, goes first, then
/// `credentials`, when the socket passes
/// them ([`put_control`]), then the descriptors ([`put_descriptors`]),
/// then, when the socket passes pidfds, a pidfd of the sender process,
/// and when it passes thread pidfds, one of the sending thread: `pidfds`,
/// each if it has one ([`put_pidfd`]), and last, with `SO_INQ`, the bytes
/// `queued` after the read (`SCM_INQ`). Returns the control bytes used
/// and whether anything was lost (`MSG_CTRUNC`).
fn deliver(
    c: &mut Context<'_>,
    header: &MessageHeader,
    received: Received,
    (credentials, pidfds, security, queued): (Option<Ucred>, SenderPidfds, bool, Option<u32>),
    cloexec: bool,
) -> (u64, bool) {
    let passed = received.passed;
    if header.control == 0 {
        return (
            0,
            received.timestamp.is_some()
                || credentials.is_some()
                || pidfds.iter().any(Option::is_some)
                || security
                || !passed.is_empty()
                || queued.is_some(),
        );
    }
    let mut room = (header.control, header.control_len);
    let mut cut = false;
    if let Some((at, timestamps)) = received.timestamp {
        cut |= timestamps.put(c, &mut room, at);
    }
    if let Some(credentials) = credentials {
        let mut ucred = [0; UCRED];
        // The sender as the receiver's PID namespace numbers it, or did if
        // it was reaped, as `scm_set_cred` reads its `struct pid`.
        // And its IDs as the receiver's user namespace shows them.
        let pid = credentials.number(&c.pid_space());
        let (uid, gid) = (c.shown_uid(credentials.uid), c.shown_gid(credentials.gid));
        for (i, id) in [pid, uid, gid].into_iter().enumerate() {
            ucred[4 * i..][..4].copy_from_slice(&id.to_le_bytes());
        }
        cut |= put_control(c, &mut room, SCM_CREDENTIALS, &ucred);
    }
    if !passed.is_empty() {
        cut |= put_descriptors(c, &mut room, passed, cloexec);
    }
    for (kind, pidfd) in [SCM_PIDFD, SCM_PIDFD_THREAD].into_iter().zip(pidfds) {
        if let Some(pidfd) = pidfd {
            cut |= put_pidfd(c, &mut room, kind, pidfd);
        }
    }
    if let Some(queued) = queued {
        cut |= put_control(c, &mut room, SO_INQ, &queued.to_le_bytes());
    }
    (header.control_len - room.1, cut)
}
/// Writes the `SCM_PIDFD` or `SCM_PIDFD_THREAD` message (`kind`) of a
/// message whose sender's pidfd is `pidfd`, as Linux's `scm_pidfd_recv`.
/// What is left of the control buffer is looked at first: with no room for
/// the whole message, nothing is installed and the message is lost
/// (`MSG_CTRUNC`), even for a message that carried no sender (one sent
/// while neither end passed credentials), which otherwise has none. The
/// close-on-exec pidfd is installed only then; one that cannot be installed
/// carries its error, negative, in place of a number. Returns whether it was
/// lost.
fn put_pidfd(
    c: &mut Context<'_>,
    room: &mut (u64, u64),
    kind: u32,
    pidfd: Option<Arc<crate::processes::PidFd>>,
) -> bool {
    if room.1 < (CMSG_HEADER + 4) as u64 {
        return true;
    }
    let Some(pidfd) = pidfd else {
        return false;
    };
    let number = match c.files.install(pidfd, true, c.group.nofile()) {
        Ok(fd) => fd as i32,
        Err(e) => -e.0,
    };
    put_control(c, room, kind, &number.to_le_bytes())
}
/// Writes a `SOL_SOCKET` control message of `kind` holding `data` at the
/// start of `room` (the address and length of what is left of the control
/// buffer), as Linux's `put_cmsg`: cut to what is left, nothing when not
/// even its header fits, and `room` as it was when it cannot be written.
/// Its header's fields are stored one at a time and then its data a word
/// at a time ([`put_words`]), up to the store that faults. Returns whether
/// it was cut.
pub(crate) fn put_control(c: &Context<'_>, room: &mut (u64, u64), kind: u32, data: &[u8]) -> bool {
    put_control_at(c, room, SOL_SOCKET, kind, data)
}
/// [`put_control`] of a message of another `level`.
pub(crate) fn put_control_at(
    c: &Context<'_>,
    room: &mut (u64, u64),
    level: u32,
    kind: u32,
    data: &[u8],
) -> bool {
    let (at, left) = *room;
    if left < CMSG_HEADER as u64 {
        return true;
    }
    let full = CMSG_HEADER + data.len();
    let len = usize::try_from(left).unwrap_or(usize::MAX).min(full);
    let data = &data[..len - CMSG_HEADER];
    // A message that would run past the top of memory is refused whole.
    let stored = at.checked_add(len as u64).is_some()
        && store(c, at, &(len as u64).to_le_bytes())
        && store(c, at + 8, &level.to_le_bytes())
        && store(c, at + 12, &kind.to_le_bytes())
        && put_words(c, at + 16, data) == data.len();
    if stored {
        let step = (full.next_multiple_of(8) as u64).min(left);
        *room = (at + step, left - step);
    }
    len < full
}
/// Installs the received descriptors and writes their `SCM_RIGHTS` message
/// in `room`, as Linux's `scm_detach_fds`: as many as it holds, each the
/// lowest free number, until one does not fit under `RLIMIT_NOFILE` or its
/// number cannot be written. The rest are closed. Returns whether any
/// descriptor was lost.
fn put_descriptors(
    c: &mut Context<'_>,
    room: &mut (u64, u64),
    passed: Passed,
    cloexec: bool,
) -> bool {
    let (control, left) = *room;
    let count = passed.len();
    let fit = left.saturating_sub(CMSG_HEADER as u64) / 4;
    let most = usize::try_from(fit).unwrap_or(usize::MAX).min(count);
    let mut installed = 0;
    for descriptor in passed.into_iter().take(most) {
        let Ok(n) = c.files.reserve(c.group.nofile()) else {
            break;
        };
        let at = control + (CMSG_HEADER + 4 * installed) as u64;
        if c.mem.write(GuestAddr(at), &n.to_le_bytes()).is_err() {
            c.files.unreserve(n);
            break;
        }
        c.files.fill(n, descriptor.received(cloexec));
        installed += 1;
    }
    // As scm_detach_fds: the descriptors go in first and the header after,
    // its level, type and then length, so a field that cannot be written
    // leaves the rest and msg_controllen as they were.
    if installed != 0 {
        let len = CMSG_HEADER + 4 * installed;
        let stored = store(c, control + 8, &SOL_SOCKET.to_le_bytes())
            && store(c, control + 12, &SCM_RIGHTS.to_le_bytes())
            && store(c, control, &(len as u64).to_le_bytes());
        if stored {
            let step = (len.next_multiple_of(8) as u64).min(left);
            *room = (control + step, left - step);
        }
    }
    installed < count
}
/// Stores `bytes` at `at` with one store, which writes all of them or, on a
/// fault, none: Linux's `put_user`.
fn store(c: &Context<'_>, at: u64, bytes: &[u8]) -> bool {
    c.mem.write(GuestAddr(at), bytes).is_ok()
}
/// Writes `bytes` to `at` as x86-64 Linux's `unsafe_copy_to_user`: 8 bytes
/// at a time while 8 are left, then 4, 2 and 1, each [`store`]d whole, up
/// to the first that faults. A word that straddles that page writes nothing
/// of it. Returns how many bytes were written.
fn put_words(c: &Context<'_>, at: u64, bytes: &[u8]) -> usize {
    let mut done = 0;
    for size in [8, 4, 2, 1] {
        while bytes.len() - done >= size {
            let Some(here) = at.checked_add(done as u64) else {
                return done;
            };
            if !store(c, here, &bytes[done..done + size]) {
                return done;
            }
            done += size;
        }
    }
    done
}

const SO_DEBUG: u32 = 1;
const SO_REUSEADDR: u32 = 2;
const SO_TYPE: u32 = 3;
const SO_ERROR: u32 = 4;
const SO_DONTROUTE: u32 = 5;
const SO_BROADCAST: u32 = 6;
const SO_SNDBUF: u32 = 7;
const SO_RCVBUF: u32 = 8;
const SO_KEEPALIVE: u32 = 9;
const SO_OOBINLINE: u32 = 10;
const SO_NO_CHECK: u32 = 11;
const SO_PRIORITY: u32 = 12;
const SO_LINGER: u32 = 13;
const SO_BSDCOMPAT: u32 = 14;
const SO_REUSEPORT: u32 = 15;
const SO_PASSCRED: u32 = 16;
const SO_PEERCRED: u32 = 17;
const SO_PASSPIDFD: u32 = 76;
const SO_PEERPIDFD: u32 = 77;
const SO_PASSRIGHTS: u32 = 83;
/// `SO_INQ`: a stream's `recvmsg` tells what is left to read
/// (`SCM_INQ`, the same number).
const SO_INQ: u32 = 84;
/// An AF_UNIX option of Linux master (fd8756fa1487) that receives a
/// descriptor refused by a security module as its error, not cut off.
const SO_RIGHTS_NOTRUNC: u32 = 85;
const SO_PASSPIDFD_THREAD: u32 = 86;
const SO_PEERPIDFD_THREAD: u32 = 87;
/// The control message of a pidfd of a message's sender.
const SCM_PIDFD: u32 = 4;
/// The control message of a pidfd of the thread that sent a message.
const SCM_PIDFD_THREAD: u32 = 5;
const SO_RCVLOWAT: u32 = 18;
const SO_SNDLOWAT: u32 = 19;
const SO_RCVTIMEO: u32 = 20;
const SO_SNDTIMEO: u32 = 21;
const SO_TIMESTAMP: u32 = 29;
const SO_TIMESTAMPNS: u32 = 35;
const SO_TIMESTAMP_NEW: u32 = 63;
const SO_TIMESTAMPNS_NEW: u32 = 64;
const SO_TIMESTAMPING: u32 = 37;
const SO_TIMESTAMPING_NEW: u32 = 65;
/// `SO_TIMESTAMPING`'s flags, as Linux's `SOF_TIMESTAMPING_*`.
const SOF_TX_HARDWARE: u32 = 1;
pub(crate) const SOF_TX_SOFTWARE: u32 = 1 << 1;
const SOF_RX_SOFTWARE: u32 = 1 << 3;
const SOF_SOFTWARE: u32 = 1 << 4;
const SOF_OPT_ID: u32 = 1 << 7;
pub(crate) const SOF_TX_SCHED: u32 = 1 << 8;
pub(crate) const SOF_TX_ACK: u32 = 1 << 9;
const SOF_OPT_CMSG: u32 = 1 << 10;
const SOF_OPT_TSONLY: u32 = 1 << 11;
const SOF_OPT_STATS: u32 = 1 << 12;
const SOF_BIND_PHC: u32 = 1 << 15;
pub(crate) const SOF_OPT_ID_TCP: u32 = 1 << 16;
const SOF_OPT_RX_FILTER: u32 = 1 << 17;
const SOF_TX_COMPLETION: u32 = 1 << 18;
/// Every flag Linux knows, up to `SOF_TIMESTAMPING_TX_COMPLETION`.
const SOF_MASK: u32 = (1 << 19) - 1;
/// The flags that ask for a stamp of what is sent
/// (`SOF_TIMESTAMPING_TX_RECORD_MASK`), which a sendmsg's own
/// `SO_TIMESTAMPING` sets for its message alone.
pub(crate) const SOF_TX_RECORD: u32 =
    SOF_TX_HARDWARE | SOF_TX_SOFTWARE | SOF_TX_SCHED | SOF_TX_ACK | SOF_TX_COMPLETION;
const SO_RCVTIMEO_NEW: u32 = 66;
const SO_SNDTIMEO_NEW: u32 = 67;
/// The kernel's tick rate, to which Linux rounds `SO_RCVTIMEO` and
/// `SO_SNDTIMEO` (`CONFIG_HZ`).
pub(crate) const HZ: u64 = 1000;
const SO_ACCEPTCONN: u32 = 30;
const SO_SNDBUFFORCE: u32 = 32;
const SO_RCVBUFFORCE: u32 = 33;
const SO_PASSSEC: u32 = 34;
const SO_MARK: u32 = 36;
const SO_PROTOCOL: u32 = 38;
const SO_DOMAIN: u32 = 39;
const SO_PEEK_OFF: u32 = 42;
const SO_BUSY_POLL: u32 = 46;
const SO_BINDTODEVICE: u32 = 25;
const SO_PEERNAME: u32 = 28;
const SO_RXQ_OVFL: u32 = 40;
const SO_SELECT_ERR_QUEUE: u32 = 45;
const SO_MAX_PACING_RATE: u32 = 47;
const SO_ATTACH_REUSEPORT_CBPF: u32 = 51;
const SO_ATTACH_REUSEPORT_EBPF: u32 = 52;
const SO_MEMINFO: u32 = 55;
const SO_INCOMING_NAPI_ID: u32 = 56;
const SO_PEERGROUPS: u32 = 59;
const SO_ZEROCOPY: u32 = 60;
const SO_TXTIME: u32 = 61;
const SO_BINDTOIFINDEX: u32 = 62;
const SO_DETACH_REUSEPORT_BPF: u32 = 68;
const SO_BUF_LOCK: u32 = 72;
const SO_RESERVE_MEM: u32 = 73;
const SO_DEVMEM_DONTNEED: u32 = 80;
/// `SOCK_SNDBUF_LOCK` and `SOCK_RCVBUF_LOCK`, which `SO_BUF_LOCK` shows: a
/// size the caller set, which Linux does not tune.
const SEND_BUFFER_SET: i32 = 1;
const RECEIVE_BUFFER_SET: i32 = 2;
/// `SO_RCVMARK` and `SO_RCVPRIORITY`, which give nothing of what an AF_UNIX
/// socket receives.
const SO_RCVMARK: u32 = 75;
const SO_RCVPRIORITY: u32 = 82;
const SO_INCOMING_CPU: u32 = 49;
/// `SO_ATTACH_FILTER`, a classic filter, and `SO_GET_FILTER`, which gets
/// it: one number, set and got.
const SO_ATTACH_FILTER: u32 = 26;
const SO_GET_FILTER: u32 = SO_ATTACH_FILTER;
/// `SO_DETACH_FILTER`, which is `SO_DETACH_BPF` too.
const SO_DETACH_FILTER: u32 = 27;
const SO_LOCK_FILTER: u32 = 44;
const SO_BPF_EXTENSIONS: u32 = 48;
const SO_ATTACH_BPF: u32 = 50;
/// `net.core.wmem_default` and `rmem_default` at first, a socket's buffers
/// until its pair reads those files.
const DEFAULT_BUFFER: i32 = 212_992;

/// The `SOL_SOCKET` options of one end that its `setsockopt` keeps, as
/// Linux's `sk_setsockopt` stores them. `SO_OOBINLINE` acts here, and
/// `SO_SNDBUF` bounds what the end sends ([`Charge`]); the others,
/// `SO_RCVBUF` among them, have no effect on an AF_UNIX socket on Linux
/// either.
#[derive(Clone, Copy)]
struct Options {
    debug: bool,
    reuse_address: bool,
    dont_route: bool,
    broadcast: bool,
    keep_alive: bool,
    out_of_band_inline: bool,
    no_check: bool,
    priority: i32,
    linger: Option<i32>,
    send_buffer: i32,
    receive_buffer: i32,
    mark: i32,
    receive_mark: bool,
    receive_priority: bool,
    busy_poll: i32,
    incoming_cpu: i32,
    receive_timeout: Timeout,
    send_timeout: Timeout,
    /// `SO_RCVLOWAT`: how many bytes a blocking stream read waits for.
    receive_low_water: i32,
    /// The options that an internet socket keeps too.
    kept: crate::inet::kept::Kept,
    /// `SO_RXQ_OVFL`, which makes no message of an AF_UNIX socket tell
    /// anything more.
    tell_drops: bool,
    /// `SO_SELECT_ERR_QUEUE`: an error shows as `POLLPRI` too.
    error_is_urgent: bool,
    /// `SO_BUF_LOCK`.
    buffer_lock: i32,
    /// `SO_MAX_PACING_RATE`, all ones for none.
    pacing_rate: u64,
    /// `SO_TXTIME`: the clock and the flags.
    transmit_time: (i32, u32),
    /// The device it is bound to, 0 for none.
    device: i32,
}
/// `SO_RCVTIMEO` or `SO_SNDTIMEO`, in ticks of [`HZ`], as Linux's
/// `sk_rcvtimeo` keeps it: a zero `timeval` waits for ever, and a negative
/// one not at all.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Timeout {
    #[default]
    Forever,
    Never,
    Ticks(u64),
}
impl Timeout {
    /// Linux's `sock_set_timeout` of a `timeval` (EDOM for microseconds
    /// outside a second).
    pub(crate) fn from_timeval(seconds: i64, micros: i64) -> Result<Self, Errno> {
        if !(0..1_000_000).contains(&micros) {
            return Err(Errno(33));
        }
        // MAX_SCHEDULE_TIMEOUT / HZ - 1: past it, Linux waits for ever.
        let most = i64::MAX / HZ.cast_signed() - 1;
        Ok(match (seconds, micros) {
            (..0, _) => Timeout::Never,
            (0, 0) => Timeout::Forever,
            (seconds, _) if seconds >= most => Timeout::Forever,
            _ => Timeout::Ticks(
                seconds
                    .cast_unsigned()
                    .saturating_mul(HZ)
                    .saturating_add(micros.cast_unsigned().div_ceil(1_000_000 / HZ)),
            ),
        })
    }
    /// The `timeval` getsockopt gives back, zero unless there is a limit.
    pub(crate) fn timeval(self) -> [u8; 16] {
        let (seconds, micros) = match self {
            Timeout::Ticks(ticks) => (ticks / HZ, ticks % HZ * (1_000_000 / HZ)),
            _ => (0, 0),
        };
        let mut timeval = [0; 16];
        timeval[..8].copy_from_slice(&seconds.to_le_bytes());
        timeval[8..].copy_from_slice(&micros.to_le_bytes());
        timeval
    }
}
/// How long a blocking socket call may wait, from when it starts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wait {
    Forever,
    Now,
    Until(u64),
}
impl Wait {
    /// The deadline for [`crate::events::wait`], `None` when the time is up.
    pub(crate) fn deadline(self, c: &Context<'_>) -> Result<Option<Option<u64>>, Errno> {
        Ok(match self {
            Wait::Forever => Some(None),
            Wait::Now => None,
            Wait::Until(end) => {
                (c.host.clock(paludarium_host::ClockId::Monotonic)? < end).then_some(Some(end))
            }
        })
    }
    pub(crate) fn forever(self) -> bool {
        self == Wait::Forever
    }
}
/// How long a blocking read (`receive`) or write of `file` may wait: a
/// socket's `SO_RCVTIMEO` or `SO_SNDTIMEO`, any other file for ever.
pub(crate) fn deadline(
    c: &Context<'_>,
    file: &Arc<dyn FileHandle>,
    receive: bool,
) -> Result<Wait, Errno> {
    if let Some(socket) = crate::inet::of(file) {
        return wait_for(c, socket.timeout(receive));
    }
    let Some(socket) = file
        .as_any()
        .and_then(|any| any.downcast_ref::<SocketPairEnd>())
    else {
        return Ok(Wait::Forever);
    };
    let options = *socket
        .options
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    wait_for(
        c,
        if receive {
            options.receive_timeout
        } else {
            options.send_timeout
        },
    )
}
/// How long a blocking call with `timeout` may wait, from now.
pub(crate) fn wait_for(c: &Context<'_>, timeout: Timeout) -> Result<Wait, Errno> {
    Ok(match timeout {
        Timeout::Forever => Wait::Forever,
        Timeout::Never => Wait::Now,
        Timeout::Ticks(ticks) => Wait::Until(
            c.host
                .clock(paludarium_host::ClockId::Monotonic)?
                .saturating_add(ticks.saturating_mul(1_000_000_000 / HZ)),
        ),
    })
}
impl Default for Options {
    fn default() -> Self {
        Options {
            debug: false,
            reuse_address: false,
            dont_route: false,
            broadcast: false,
            keep_alive: false,
            out_of_band_inline: false,
            no_check: false,
            priority: 0,
            linger: None,
            send_buffer: DEFAULT_BUFFER,
            receive_buffer: DEFAULT_BUFFER,
            mark: 0,
            receive_mark: false,
            receive_priority: false,
            busy_poll: 0,
            incoming_cpu: -1,
            receive_timeout: Timeout::Forever,
            send_timeout: Timeout::Forever,
            receive_low_water: 1,
            kept: crate::inet::kept::Kept::default(),
            tell_drops: false,
            error_is_urgent: false,
            buffer_lock: 0,
            pacing_rate: u64::MAX,
            transmit_time: (0, 0),
            device: 0,
        }
    }
}
/// `setsockopt(fd, level, name, value, len)` on a socket pair, as Linux's
/// `sk_setsockopt`: a socket pair has only `SOL_SOCKET` options
/// (EOPNOTSUPP for another level), an `int` value of fewer than 4 bytes is
/// EINVAL, and an unknown name, or one only read (`SO_PEERPIDFD`,
/// `SO_PEERPIDFD_THREAD`), is ENOPROTOOPT. `SO_PASSCRED` makes messages
/// carry credentials ([`Ucred`]), `SO_PASSPIDFD` them and a pidfd of their
/// sender ([`put_pidfd`]), `SO_PASSPIDFD_THREAD` them and a pidfd of the
/// thread that sent them (Linux master since be3a5e06b9a1), `SO_PASSSEC`
/// their sender's security context, which there is none of ([`deliver`]),
/// `SO_PASSRIGHTS` 0 refuses descriptors
/// (`EPERM` for a send that passes some), `SO_TIMESTAMP` and its kin, and
/// `SO_TIMESTAMPING`, timestamps ([`Timestamps`]), `SO_RCVLOWAT` sets what a
/// stream read waits for ([`receive_with`]; 0 is 1, and a negative value
/// `INT_MAX`), and `SO_PEEK_OFF` where a peek starts (any value, a negative
/// one for none). `SO_RCVTIMEO` and `SO_SNDTIMEO` take a
/// `timeval` ([`Timeout`]). `SO_INQ` and `SO_RIGHTS_NOTRUNC` take only an
/// `int` of exactly 4 bytes, 0 or 1 (EINVAL otherwise, the length looked at
/// before the value is read, and before any other check on Linux master).
/// `SO_INQ` is a stream's alone (ENOPROTOOPT otherwise), and makes its
/// `recvmsg` tell the bytes left (`SCM_INQ`, [`deliver`]).
/// `SO_RIGHTS_NOTRUNC`, of Linux master, changes nothing here, where no
/// security module refuses a descriptor, so it is not kept. Without the
/// capability it needs, an option is refused ([`may_set`]).
fn set_option(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let file = socket(c, a[0])?;
    set_option_on(c, a, &file)
}
/// [`set_option`] on `file`, the socket of `a[0]` or an io_uring request's.
fn set_option_on(
    c: &mut Context<'_>,
    a: [u64; 6],
    file: &Arc<dyn FileHandle>,
) -> Result<u64, Errno> {
    let socket = as_socket(file)?;
    let len = a[4] as u32 as i32;
    if len < 0 {
        return Err(Errno::EINVAL);
    }
    if a[1] as u32 != SOL_SOCKET {
        return Err(Errno(95));
    }
    let name = a[2] as u32;
    if name == SO_BINDTODEVICE {
        let index = named_device(c, socket, a[3], len)?;
        return bind_to_device(c, socket, index).map(|()| 0);
    }
    if len < 4 || matches!(name, SO_INQ | SO_RIGHTS_NOTRUNC) && len != 4 {
        return Err(Errno::EINVAL);
    }
    let value = i32::from_le_bytes(
        read_words(c, a[3], 4)?
            .try_into()
            .map_err(|_| Errno::EFAULT)?,
    );
    let on = value != 0;
    if name == SO_INQ {
        if socket.pair.kind != SOCK_STREAM {
            return Err(Errno(92));
        }
        if !matches!(value, 0 | 1) {
            return Err(Errno::EINVAL);
        }
        socket.lock_sides()[socket.side].tell_queued = on;
        return Ok(0);
    }
    if name == SO_RIGHTS_NOTRUNC {
        return if matches!(value, 0 | 1) {
            Ok(0)
        } else {
            Err(Errno::EINVAL)
        };
    }
    if let Some(result) = set_filter(c, socket, name, a[3], len, value) {
        return result;
    }
    may_set(c, socket, name, value)?;
    if let Some(result) = refused_option(c, socket, name, (a[3], len), value) {
        return result.map(|()| 0);
    }
    if name == SO_BINDTOIFINDEX {
        return bind_to_device(c, socket, value).map(|()| 0);
    }
    if name == SO_PASSCRED {
        socket.lock_sides()[socket.side].pass_credentials = on;
        return Ok(0);
    }
    if name == SO_PASSPIDFD {
        socket.lock_sides()[socket.side].pass_pidfd = on;
        return Ok(0);
    }
    if name == SO_PASSPIDFD_THREAD {
        socket.lock_sides()[socket.side].pass_pidfd_thread = on;
        return Ok(0);
    }
    if name == SO_PASSSEC {
        socket.lock_sides()[socket.side].pass_security = on;
        return Ok(0);
    }
    if name == SO_PASSRIGHTS {
        socket.lock_sides()[socket.side].refuses_rights = !on;
        return Ok(0);
    }
    if name == SO_PEEK_OFF {
        socket.lock_sides()[socket.side].peek_offset = value;
        return Ok(0);
    }
    if Timestamps::is_option(name) {
        if len == 8 && Timestamps::is_struct(name) {
            read_words(c, a[3], 8)?;
        }
        return socket.lock_sides()[socket.side]
            .timestamps
            .set(name, value, false)
            .map(|()| 0);
    }
    // What an option of more than an `int` has is read before the lock is
    // taken: the copy may wait for a `userfaultfd`.
    let raw = match name {
        SO_LINGER if len < 8 => return Err(Errno::EINVAL),
        SO_LINGER => read_words(c, a[3], 8)?,
        SO_RCVTIMEO | SO_SNDTIMEO | SO_RCVTIMEO_NEW | SO_SNDTIMEO_NEW if len < 16 => {
            return Err(Errno::EINVAL);
        }
        SO_RCVTIMEO | SO_SNDTIMEO | SO_RCVTIMEO_NEW | SO_SNDTIMEO_NEW => read_words(c, a[3], 16)?,
        // `struct sock_txtime`, exactly.
        SO_TXTIME if len != 8 => return Err(Errno::EINVAL),
        SO_TXTIME => read_words(c, a[3], 8)?,
        // An `unsigned long` if there is room for one, as `sk_setsockopt`
        // takes it, else an `unsigned int`, whose largest is no limit.
        SO_MAX_PACING_RATE if len >= 8 => read_words(c, a[3], 8)?,
        _ => Vec::new(),
    };
    let limits = &c.files.readiness.buffers;
    let mut options = socket
        .options
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    match name {
        SO_DEBUG => options.debug = on,
        SO_REUSEADDR => options.reuse_address = on,
        SO_DONTROUTE => options.dont_route = on,
        SO_BROADCAST => options.broadcast = on,
        SO_KEEPALIVE => options.keep_alive = on,
        SO_OOBINLINE => options.out_of_band_inline = on,
        SO_NO_CHECK => options.no_check = on,
        SO_PRIORITY => options.priority = value,
        SO_MARK => options.mark = value,
        SO_RCVMARK => options.receive_mark = on,
        SO_RCVPRIORITY => options.receive_priority = on,
        SO_BUSY_POLL => options.busy_poll = value,
        SO_INCOMING_CPU => options.incoming_cpu = value,
        SO_RCVLOWAT => options.receive_low_water = if value < 0 { i32::MAX } else { value.max(1) },
        SO_BSDCOMPAT => {}
        SO_RXQ_OVFL => options.tell_drops = on,
        SO_SELECT_ERR_QUEUE => options.error_is_urgent = on,
        SO_BUF_LOCK if value & !(SEND_BUFFER_SET | RECEIVE_BUFFER_SET) != 0 => {
            return Err(Errno::EINVAL);
        }
        SO_BUF_LOCK => options.buffer_lock = value,
        SO_MAX_PACING_RATE => {
            options.pacing_rate = match raw.as_slice().try_into() {
                Ok(rate) => u64::from_le_bytes(rate),
                Err(_) if value == -1 => u64::MAX,
                Err(_) => value.cast_unsigned().into(),
            };
        }
        SO_TXTIME => {
            let flags = u32::from_le_bytes(raw[4..8].try_into().map_err(|_| Errno::EFAULT)?);
            options.transmit_time = transmit_time(c, socket, value, flags)?;
        }
        SO_SNDBUF | SO_SNDBUFFORCE => {
            options.buffer_lock |= SEND_BUFFER_SET;
            options.send_buffer = limits.send(value, name == SO_SNDBUFFORCE);
            socket.pair.send_buffers[socket.side].store(
                usize::try_from(options.send_buffer).unwrap_or(0),
                Ordering::SeqCst,
            );
            // A sender waiting for room may now find it (`sk_write_space`).
            socket.sent.watchers.look();
            socket.pair.hub.changed();
        }
        SO_RCVBUF | SO_RCVBUFFORCE => {
            options.buffer_lock |= RECEIVE_BUFFER_SET;
            options.receive_buffer = limits.receive(value, name == SO_RCVBUFFORCE);
        }
        SO_LINGER => {
            let seconds = i32::from_le_bytes(raw[4..8].try_into().map_err(|_| Errno::EFAULT)?);
            options.linger = on.then_some(seconds);
        }
        SO_RCVTIMEO | SO_SNDTIMEO | SO_RCVTIMEO_NEW | SO_SNDTIMEO_NEW => {
            let word = |at: usize| {
                raw.get(at..at + 8)
                    .and_then(|b| b.try_into().ok())
                    .map(i64::from_le_bytes)
                    .ok_or(Errno::EFAULT)
            };
            let timeout = Timeout::from_timeval(word(0)?, word(8)?)?;
            if matches!(name, SO_RCVTIMEO | SO_RCVTIMEO_NEW) {
                options.receive_timeout = timeout;
            } else {
                options.send_timeout = timeout;
            }
        }
        // AF_UNIX takes no SO_REUSEPORT.
        SO_REUSEPORT => return Err(Errno(95)),
        _ if crate::inet::kept::is_kept(1, name.into(), false) => {
            let admin = c.process.credentials.capable(CAP_NET_ADMIN);
            options.kept.set((1, name.into()), value, false, admin)?;
        }
        _ => return Err(Errno(92)),
    }
    Ok(0)
}
/// `SO_TXTIME`'s clock and flags, as `sk_setsockopt` takes them: the two
/// flags there are (`EINVAL`), a clock but the monotonic one only with
/// `CAP_NET_ADMIN` over the socket's network (`EPERM`), and no clock but
/// the realtime, monotonic and TAI ones (`EINVAL`).
fn transmit_time(
    c: &Context<'_>,
    socket: &SocketPairEnd,
    clock: i32,
    flags: u32,
) -> Result<(i32, u32), Errno> {
    if flags & !3 != 0 {
        return Err(Errno::EINVAL);
    }
    if clock != 1 && !capable_over(c, socket, CAP_NET_ADMIN) {
        return Err(Errno::EPERM);
    }
    match clock {
        0 | 1 | 11 => Ok((clock, flags)),
        _ => Err(Errno::EINVAL),
    }
}
/// The options that an AF_UNIX socket refuses for what it is, of a value of
/// `len` bytes at `at` whose first `int` is `value`, `None` for another:
/// `SO_ZEROCOPY`, and `SO_RESERVE_MEM` of a size there can be, are
/// `EOPNOTSUPP`; a `SO_REUSEPORT` group's program is checked, and is
/// `EINVAL`, as the socket is in no group; and `SO_DEVMEM_DONTNEED` is
/// `EBADF`.
fn refused_option(
    c: &mut Context<'_>,
    socket: &SocketPairEnd,
    name: u32,
    (at, len): (u64, i32),
    value: i32,
) -> Option<Result<(), Errno>> {
    let locked = || {
        if socket.with_filter(|slot| slot.locked) {
            Err(Errno::EPERM)
        } else {
            Ok(())
        }
    };
    Some(match name {
        SO_ZEROCOPY => Err(Errno(95)),
        SO_RESERVE_MEM if !(0..=1 << 30).contains(&value) => Err(Errno::EINVAL),
        SO_RESERVE_MEM => Err(Errno(95)),
        SO_DEVMEM_DONTNEED => Err(Errno(9)),
        SO_ATTACH_REUSEPORT_CBPF => classic_program(c, at, len, locked).and(Err(Errno::EINVAL)),
        SO_ATTACH_REUSEPORT_EBPF if len != 4 => Err(Errno::EINVAL),
        SO_ATTACH_REUSEPORT_EBPF => locked()
            .and_then(|()| crate::bpf_prog::socket_filter(c, value.cast_unsigned()))
            .and(Err(Errno::EINVAL)),
        SO_DETACH_REUSEPORT_BPF => locked().and(Err(Errno::EINVAL)),
        _ => return None,
    })
}
/// Runs `f` on `socket`'s network namespace, `None` for the first one.
fn with_network<R>(
    socket: &SocketPairEnd,
    f: impl FnOnce(Option<&crate::inet::Network>) -> R,
) -> R {
    let unix = socket.unix();
    f(unix
        .as_ref()
        .and_then(|unix| unix.network())
        .map(AsRef::as_ref))
}
/// Whether the caller has `capability` in the user namespace that owns
/// `socket`'s network namespace.
fn capable_over(c: &Context<'_>, socket: &SocketPairEnd, capability: u64) -> bool {
    with_network(socket, |network| {
        let owner = network.map_or(crate::users::first().as_ref(), crate::inet::Network::owner);
        c.process.credentials.capable_in(capability, owner)
    })
}
/// The index of the device that `SO_BINDTODEVICE`'s `len` bytes at `at`
/// name, as `sock_setbindtodevice` reads them: at most 15, none or an empty
/// name for no device (0), and `ENODEV` for a name the socket's network has
/// no device of. The first one's devices are the host's, of which only the
/// loopback is known here.
fn named_device(c: &Context<'_>, socket: &SocketPairEnd, at: u64, len: i32) -> Result<i32, Errno> {
    let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
    let name = read_words(c, at, len.min(15))?;
    let name = name.split(|&b| b == 0).next().unwrap_or_default();
    if name.is_empty() {
        return Ok(0);
    }
    with_network(socket, |network| match network {
        Some(network) => network.devices().by_name(name).map(|d| d.index),
        None => (name == b"lo").then_some(1),
    })
    .ok_or(Errno::ENODEV)
}
/// Binds `socket` to the device of `index`, 0 for none, which changes
/// nothing for an AF_UNIX one, as `sock_bindtoindex_locked`: `EPERM` for one
/// bound to a device already, without `CAP_NET_RAW` in the user namespace
/// that owns its network namespace, and `EINVAL` for a negative index.
fn bind_to_device(c: &Context<'_>, socket: &SocketPairEnd, index: i32) -> Result<(), Errno> {
    let may_rebind = capable_over(c, socket, CAP_NET_RAW);
    let mut options = socket
        .options
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if options.device != 0 && !may_rebind {
        return Err(Errno::EPERM);
    }
    if index < 0 {
        return Err(Errno::EINVAL);
    }
    options.device = index;
    Ok(())
}
/// What `SO_BINDTODEVICE` gives in `len` bytes for a socket bound to the
/// device of `index` (`sock_getbindtodevice`): nothing for none, else its
/// name and NUL, in room for a whole name (`EINVAL` for less), and `ENODEV`
/// for an index the socket's network has no device of.
fn device_name(socket: &SocketPairEnd, index: i32, len: i32) -> Result<Vec<u8>, Errno> {
    if index == 0 {
        return Ok(Vec::new());
    }
    if len < 16 {
        return Err(Errno::EINVAL);
    }
    let mut name = with_network(socket, |network| match network {
        Some(network) => network.devices().by_index(index).map(|d| d.name.clone()),
        None => (index == 1).then(|| b"lo".to_vec()),
    })
    .ok_or(Errno::ENODEV)?;
    name.push(0);
    Ok(name)
}
const CAP_NET_ADMIN: u64 = 1 << 12;
const CAP_NET_RAW: u64 = 1 << 13;
/// Whether the caller has the capability that setting the option `name` of
/// `socket` to `value` needs, in the user namespace that owns its network
/// namespace: `CAP_NET_ADMIN` or `CAP_NET_RAW` for a mark or a priority
/// outside 0 to 6 (`EPERM`). A buffer past the limits (`SO_SNDBUFFORCE`,
/// `SO_RCVBUFFORCE`, [`crate::net_core::may_force`]) and `SO_DEBUG` turned
/// on (`EACCES`) need `CAP_NET_ADMIN` in the first user namespace.
/// `SO_BUSY_POLL` needs none, but a negative one is `EINVAL`.
fn may_set(c: &Context<'_>, socket: &SocketPairEnd, name: u32, value: i32) -> Result<(), Errno> {
    let credentials = &c.process.credentials;
    let admin = || capable_over(c, socket, CAP_NET_ADMIN);
    match name {
        SO_SNDBUFFORCE | SO_RCVBUFFORCE => crate::net_core::may_force(credentials),
        SO_MARK if !admin() && !capable_over(c, socket, CAP_NET_RAW) => Err(Errno::EPERM),
        SO_PRIORITY
            if !(0..=6).contains(&value) && !admin() && !capable_over(c, socket, CAP_NET_RAW) =>
        {
            Err(Errno::EPERM)
        }
        SO_DEBUG if value != 0 && !credentials.capable(CAP_NET_ADMIN) => Err(Errno(13)),
        SO_BUSY_POLL if value < 0 => Err(Errno::EINVAL),
        _ => Ok(()),
    }
}
/// A socket whose filter `SO_ATTACH_FILTER` and its kin set: an end of a
/// pair, or an INET socket.
pub(crate) trait Filtered {
    /// Runs `f` on the socket's filter and its lock, under the socket's
    /// lock.
    fn with_filter<R>(&self, f: impl FnOnce(&mut FilterSlot) -> R) -> R;
    /// The socket as `skb->sk`, and its owner (`sk_uid`).
    fn filter_socket(&self) -> (crate::bpf_prog::FilterSocket, u32);
}

/// A socket's filter (`sk_filter`) and whether `SO_LOCK_FILTER` locked it
/// (`SOCK_FILTER_LOCKED`).
#[derive(Clone, Default)]
pub(crate) struct FilterSlot {
    pub(crate) filter: Option<Filter>,
    pub(crate) locked: bool,
}

/// The filter options of `sk_setsockopt`, as it and net/core/filter.c take
/// them, of `value`, the int at `at` that every option reads first, of an
/// option of `len` bytes: `None` for another option. A lock that
/// `SO_LOCK_FILTER` sets keeps the filter as it is. The program is found
/// or made outside the socket's lock, which is then checked again:
/// `sk_setsockopt` holds the socket's lock throughout, so no
/// `SO_LOCK_FILTER` comes in between.
pub(crate) fn set_filter(
    c: &mut Context<'_>,
    socket: &impl Filtered,
    name: u32,
    at: u64,
    len: i32,
    value: i32,
) -> Option<Result<u64, Errno>> {
    let locked = || socket.with_filter(|slot| slot.locked);
    Some(match name {
        SO_ATTACH_BPF => {
            if len != 4 {
                return Some(Err(Errno::EINVAL));
            }
            if locked() {
                return Some(Err(Errno::EPERM));
            }
            crate::bpf_prog::socket_filter(c, value.cast_unsigned())
                .and_then(|program| attach(socket, crate::bpf_prog::Attached::Program(program)))
        }
        // SO_ATTACH_FILTER: copy_bpf_fprog_from_user takes a struct
        // sock_fprog, a length and the instructions' address, and
        // __get_filter copies them and converts them.
        SO_ATTACH_FILTER => {
            let unlocked = || if locked() { Err(Errno::EPERM) } else { Ok(()) };
            classic_program(c, at, len, unlocked).and_then(|classic| {
                attach(
                    socket,
                    crate::bpf_prog::Attached::Classic(Arc::new(classic)),
                )
            })
        }
        SO_DETACH_FILTER => socket.with_filter(|slot| {
            if slot.locked {
                return Err(Errno::EPERM);
            }
            slot.filter.take().map(|_| 0).ok_or(Errno(2)) // ENOENT
        }),
        SO_LOCK_FILTER => socket.with_filter(|slot| {
            if slot.locked && value == 0 {
                return Err(Errno::EPERM);
            }
            slot.locked = value != 0;
            Ok(0)
        }),
        _ => return None,
    })
}
/// The classic program that a `struct sock_fprog` of `len` bytes at `at`
/// names (`copy_bpf_fprog_from_user` and `__get_filter`), for a socket whose
/// filter is not locked, as `unlocked` tells once the struct is read.
fn classic_program(
    c: &Context<'_>,
    at: u64,
    len: i32,
    unlocked: impl Fn() -> Result<(), Errno>,
) -> Result<crate::bpf_classic::Classic, Errno> {
    if len != 16 {
        return Err(Errno::EINVAL);
    }
    let fprog = read_words(c, at, 16)?;
    unlocked()?;
    let count = usize::from(u16::from_le_bytes([fprog[0], fprog[1]]));
    let at = u64::from_le_bytes(fprog[8..16].try_into().map_err(|_| Errno::EFAULT)?);
    if at == 0 || count == 0 || count > crate::bpf_classic::MAX_INSNS {
        return Err(Errno::EINVAL);
    }
    crate::bpf_classic::prepare(read_words(c, at, count * 8)?)
}
/// `__sk_attach_prog`: `program` becomes the socket's filter, unless the
/// filter is locked (`EPERM`) or the socket has no room for it (`ENOMEM`):
/// it is charged before the old one is given back, against
/// `net.core.optmem_max` (`__sk_filter_charge`).
fn attach(socket: &impl Filtered, program: crate::bpf_prog::Attached) -> Result<u64, Errno> {
    let (of, owner) = socket.filter_socket();
    socket.with_filter(|slot| {
        if slot.locked {
            return Err(Errno::EPERM);
        }
        let held = slot.filter.as_ref().map_or(0, |f| f.program.filter_size());
        let size = program.filter_size();
        if size > MAX_CONTROL || held + size >= MAX_CONTROL {
            return Err(Errno::ENOMEM);
        }
        slot.filter = Some(Filter {
            program,
            socket: of,
            owner,
        });
        Ok(0)
    })
}
/// `SO_GET_FILTER` (`sk_get_filter`) into `at`, `len` bytes, with its
/// length in blocks at `len_at`: no filter is 0 blocks; one attached with
/// `SO_ATTACH_BPF` has no classic program to give (EACCES); a classic one
/// is its instructions, and its length in blocks, not bytes, which a
/// `len` of 0 only asks for, and one short of it is EINVAL. Instructions
/// that run into a page that faults are written up to it (EFAULT).
pub(crate) fn get_filter(
    c: &mut Context<'_>,
    socket: &impl Filtered,
    at: u64,
    len_at: u64,
    len: i32,
) -> Result<u64, Errno> {
    let Some(filter) = socket.with_filter(|slot| slot.filter.clone()) else {
        return put_length(c, len_at, 0);
    };
    let classic = filter.program.classic().ok_or(Errno::EACCES)?;
    let blocks = classic.blocks();
    if len != 0 {
        if (len.cast_unsigned() as usize) < blocks {
            return Err(Errno::EINVAL);
        }
        if c.copy_out(at, &classic.original) != classic.original.len() {
            return Err(Errno::EFAULT);
        }
    }
    put_length(c, len_at, blocks as u32)
}
/// `getsockopt(fd, level, name, value, len)` on a socket pair, as Linux's
/// `sk_getsockopt`: the value, cut to `*len` bytes, and its length back in
/// `*len` (EFAULT when either cannot be read or written, EINVAL for a
/// negative length, ENOPROTOOPT for an unknown name).
fn get_option(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let file = socket(c, a[0])?;
    get_option_on(c, a, &file)
}
/// [`get_option`] on `file`, the socket of `a[0]` or an io_uring request's.
fn get_option_on(
    c: &mut Context<'_>,
    a: [u64; 6],
    file: &Arc<dyn FileHandle>,
) -> Result<u64, Errno> {
    let socket = as_socket(file)?;
    if a[1] as u32 != SOL_SOCKET {
        return Err(Errno(95));
    }
    let len = option_length(c, a[4])?;
    if len < 0 {
        return Err(Errno::EINVAL);
    }
    let options = *socket
        .options
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let int = |value: i32| value.to_le_bytes().to_vec();
    let mut pending = None;
    let value = match a[2] as u32 {
        SO_DEBUG => int(options.debug.into()),
        SO_REUSEADDR => int(options.reuse_address.into()),
        SO_TYPE => int(socket.pair.kind.cast_signed()),
        SO_ACCEPTCONN => int(i32::from(socket.unix().is_some_and(|u| u.listening()))),
        SO_ERROR => int(socket.take_error().map_or(0, |error| error.0)),
        SO_BSDCOMPAT | SO_REUSEPORT | SO_PROTOCOL => int(0),
        SO_PASSSEC => int(socket.lock_sides()[socket.side].pass_security.into()),
        SO_PASSRIGHTS => int((!socket.lock_sides()[socket.side].refuses_rights).into()),
        // As Linux's `sk_getsockopt`: each names only the form it set.
        name if Timestamps::is_option(name) => {
            socket.lock_sides()[socket.side].timestamps.get(name)
        }
        SO_PASSCRED => int(socket.passes_credentials().into()),
        SO_PASSPIDFD => int(socket.lock_sides()[socket.side].pass_pidfd.into()),
        SO_PASSPIDFD_THREAD => int(socket.lock_sides()[socket.side].pass_pidfd_thread.into()),
        // A new pidfd of the peer process, installed only once its number
        // and `*len` are written; none for a `len` too short for the number
        // (Linux master since fa827805a629; 7.0 cut it).
        // And `SO_PEERPIDFD_THREAD` a new pidfd of the thread that
        // connected, listened or made the pair (Linux master since
        // e10899b2a098).
        SO_PEERPIDFD | SO_PEERPIDFD_THREAD => {
            if len < 4 {
                return Err(Errno::EINVAL);
            }
            let thread = a[2] as u32 == SO_PEERPIDFD_THREAD;
            // A socket with no peer process: ENODATA.
            let pidfd = socket
                .peer()
                .and_then(|peer| peer.ids.pidfd(c.processes, thread))
                .ok_or(ENODATA)?;
            let fd = c.files.reserve(c.group.nofile())?;
            pending = Some((fd, pidfd));
            int(fd as i32)
        }
        SO_DONTROUTE => int(options.dont_route.into()),
        SO_BROADCAST => int(options.broadcast.into()),
        SO_SNDBUF => int(options.send_buffer),
        SO_RCVBUF => int(options.receive_buffer),
        SO_KEEPALIVE => int(options.keep_alive.into()),
        SO_OOBINLINE => int(options.out_of_band_inline.into()),
        SO_NO_CHECK => int(options.no_check.into()),
        SO_PRIORITY => int(options.priority),
        SO_LINGER => {
            let mut linger = int(options.linger.is_some().into());
            linger.extend(options.linger.unwrap_or(0).to_le_bytes());
            linger
        }
        // The peer's process and effective IDs when it was recorded, or with
        // none process 0, and -1 for the IDs, as Linux's `cred_to_ucred`
        // gives them.
        SO_PEERCRED => {
            let peer = socket.peer().map(|peer| peer.ids.clone()).unwrap_or(Ucred {
                uid: u32::MAX,
                gid: u32::MAX,
                ..Ucred::default()
            });
            // An ID of -1, for no peer, stays.
            let (uid, gid) = if peer.uid == u32::MAX {
                (peer.uid, peer.gid)
            } else {
                (c.shown_uid(peer.uid), c.shown_gid(peer.gid))
            };
            [peer.number(&c.pid_space()), uid, gid]
                .iter()
                .flat_map(|id| id.to_le_bytes())
                .collect()
        }
        SO_SNDLOWAT | SO_DOMAIN => int(1),
        SO_RCVLOWAT => int(options.receive_low_water),
        SO_RCVTIMEO | SO_RCVTIMEO_NEW => options.receive_timeout.timeval().to_vec(),
        SO_SNDTIMEO | SO_SNDTIMEO_NEW => options.send_timeout.timeval().to_vec(),
        SO_MARK => int(options.mark),
        SO_RCVMARK => int(options.receive_mark.into()),
        SO_RCVPRIORITY => int(options.receive_priority.into()),
        SO_PEEK_OFF => int(socket.lock_sides()[socket.side].peek_offset),
        SO_BUSY_POLL => int(options.busy_poll),
        SO_RXQ_OVFL => int(options.tell_drops.into()),
        SO_SELECT_ERR_QUEUE => int(options.error_is_urgent.into()),
        SO_ZEROCOPY | SO_RESERVE_MEM | SO_INCOMING_NAPI_ID => int(0),
        SO_MEMINFO => socket
            .memory()
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect(),
        SO_BUF_LOCK => int(options.buffer_lock),
        SO_BINDTOIFINDEX => int(options.device),
        SO_BINDTODEVICE => device_name(socket, options.device, len)?,
        // As much as there is room for, all ones of either size for none.
        SO_MAX_PACING_RATE if len >= 8 => options.pacing_rate.to_le_bytes().to_vec(),
        SO_MAX_PACING_RATE => u32::try_from(options.pacing_rate)
            .unwrap_or(u32::MAX)
            .to_le_bytes()
            .to_vec(),
        SO_TXTIME => {
            let (clock, flags) = options.transmit_time;
            [clock.to_le_bytes(), flags.to_le_bytes()].concat()
        }
        // The peer's address as `getpeername` gives it, in no more room
        // than it takes (`EINVAL`).
        SO_PEERNAME => {
            let name = socket.unix().ok_or(Errno(107))?.peer_name()?;
            if name.len() < len.cast_unsigned() as usize {
                return Err(Errno::EINVAL);
            }
            name
        }
        // The peer's supplementary groups when it was recorded; `ENODATA`
        // for no peer, and for too little room `ERANGE`, and the length
        // they take.
        SO_PEERGROUPS => {
            let peer = socket.peer().ok_or(ENODATA)?;
            let groups: Vec<u8> = peer
                .groups
                .iter()
                .flat_map(|&group| c.shown_gid(group).to_le_bytes())
                .collect();
            if (len.cast_unsigned() as usize) < groups.len() {
                put_length(c, a[4], groups.len() as u32)?;
                return Err(Errno(34)); // ERANGE
            }
            groups
        }
        SO_INCOMING_CPU => int(options.incoming_cpu),
        SO_GET_FILTER => return get_filter(c, socket, a[3], a[4], len),
        SO_LOCK_FILTER => int(socket.with_filter(|slot| slot.locked).into()),
        // bpf_tell_extensions: SKF_AD_MAX.
        SO_BPF_EXTENSIONS => int(64),
        // The AF_UNIX socket's, of the namespace it was made in, whose
        // cookie is the first one's when it has no network here.
        name @ (SO_COOKIE | SO_NETNS_COOKIE) => {
            let Some(unix) = socket.unix() else {
                return Err(Errno(92));
            };
            let net = unix
                .network()
                .map_or(crate::namespaces::NET_NS_INIT_ID, |n| n.cookie());
            cookie_option(name, len.cast_unsigned() as usize, || unix.cookie(), net)?
        }
        name if crate::inet::kept::is_kept(1, name.into(), false) => {
            int(options.kept.get((1, name.into()), false)?)
        }
        _ => return Err(Errno(92)),
    };
    let len = value.len().min(len.cast_unsigned() as usize);
    // The value up to the page that faults (EFAULT), then `*len`.
    let done = if c.copy_out(a[3], &value[..len]) == len {
        put_length(c, a[4], len as u32)
    } else {
        Err(Errno::EFAULT)
    };
    if let Some((fd, pidfd)) = pending {
        match done {
            Ok(_) => c
                .files
                .fill(fd, crate::files::Descriptor::unnamed(pidfd, true)),
            Err(_) => c.files.unreserve(fd),
        }
    }
    done
}
thread_local! {
    /// The `getsockopt` length an io_uring socket command keeps in the
    /// kernel (`KERNEL_SOCKPTR(&optlen)`), which is read and written in
    /// place of the caller's memory while [`with_option_length`] runs.
    static OPTION_LENGTH: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}
/// Runs `f`, a `getsockopt`, with its length `len` kept here rather than
/// in the caller's memory, and gives the length it left there.
pub(crate) fn with_option_length<T>(len: i32, f: impl FnOnce() -> T) -> (T, i32) {
    struct Restore(Option<i32>);
    impl Drop for Restore {
        fn drop(&mut self) {
            OPTION_LENGTH.set(self.0);
        }
    }
    let restore = Restore(OPTION_LENGTH.replace(Some(len)));
    let out = f();
    let left = OPTION_LENGTH.get().unwrap_or(len);
    drop(restore);
    (out, left)
}
/// `SO_PEERCRED` of a socket that records no peer, as all but AF_UNIX:
/// process 0 and IDs of -1 (`cred_to_ucred` with none), cut to the room
/// asked for.
pub(crate) const NO_PEER_CREDENTIALS: [u8; 12] =
    [0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
/// `ENODATA`: `SO_PEERGROUPS` and `SO_PEERPIDFD` of a socket that records
/// no peer.
pub(crate) const ENODATA: Errno = Errno(61);
/// `SO_PEERPIDFD` of a socket that records no peer process, as all but
/// AF_UNIX: `EINVAL` for `room` too short for a pidfd's number (Linux
/// master since fa827805a629; 7.0 looked for the peer first), else
/// `ENODATA`.
pub(crate) fn no_peer_pidfd(room: usize) -> Errno {
    if room < 4 { Errno::EINVAL } else { ENODATA }
}
/// `getsockopt`'s `*len` at `at` (EFAULT), or the length
/// [`with_option_length`] keeps.
pub(crate) fn option_length(c: &Context<'_>, at: u64) -> Result<i32, Errno> {
    if let Some(len) = OPTION_LENGTH.get() {
        return Ok(len);
    }
    let mut raw = [0; 4];
    c.mem
        .read(GuestAddr(at), &mut raw)
        .map_err(|_| Errno::EFAULT)?;
    Ok(i32::from_le_bytes(raw))
}
/// `getsockopt`'s `*len` set to `len` (EFAULT), or the length
/// [`with_option_length`] keeps.
pub(crate) fn put_length(c: &Context<'_>, at: u64, len: u32) -> Result<u64, Errno> {
    if OPTION_LENGTH.get().is_some() {
        OPTION_LENGTH.set(Some(len.cast_signed()));
        return Ok(0);
    }
    c.mem
        .write(GuestAddr(at), &len.to_le_bytes())
        .map_err(|_| Errno::EFAULT)?;
    Ok(0)
}
/// `len` bytes of guest memory at `at` (EFAULT).
fn read_words(c: &Context<'_>, at: u64, len: usize) -> Result<Vec<u8>, Errno> {
    let mut bytes = vec![0; len];
    c.mem
        .read(GuestAddr(at), &mut bytes)
        .map_err(|_| Errno::EFAULT)?;
    Ok(bytes)
}

/// Descriptors passed with `SCM_RIGHTS`: what one write or message carries.
pub(crate) type Passed = Vec<crate::files::Descriptor>;
/// One successful write, or one part of a stream's, as Linux queues an
/// `sk_buff`.
struct Write {
    len: usize,
    passed: Passed,
    piece: Piece,
    credentials: Ucred,
    /// A message a peek has seen, which a peek from `SO_PEEK_OFF` passes
    /// over once its offset reaches the message's end, empty or not, as
    /// Linux's `skb->peeked`.
    peeked: bool,
    /// When a message was sent, in nanoseconds of real time, if the
    /// receiving end took timestamps then, or when a read first gave it
    /// one, as Linux's `skb->tstamp`.
    sent: Option<u64>,
    /// The name of the AF_UNIX socket that sent it, as Linux's `skb->sk`
    /// gives it to recvmsg's `msg_name`; none from a socket pair's end.
    from: Option<crate::unix::Address>,
    /// What a datagram or packet takes of its sender's send buffer while
    /// it waits.
    charge: Option<Charge>,
}
/// What an end of a pair has sent and that waits, and who watches that end.
#[derive(Default)]
struct Sent {
    /// What that takes of its send buffer ([`Charge`]).
    bytes: AtomicUsize,
    /// Who hears of the end's first wake-ups ([`FileHandle::watch_wakes`]):
    /// here, as room in the send buffer comes back without the pair's lock.
    watchers: paludarium_host::WakeWatchers,
}
impl Sent {
    fn now(&self) -> usize {
        self.bytes.load(Ordering::SeqCst)
    }
}
/// What a datagram or packet takes of its sender's send buffer, as Linux's
/// `skb_set_owner_w` charges `sk_wmem_alloc`, until the message goes:
/// read, dropped, or freed with its receiver.
struct Charge {
    sent: Arc<Sent>,
    size: usize,
    hub: Arc<ReadinessHub>,
    /// What it takes of the memory limit, as the socket allocates with
    /// `GFP_KERNEL_ACCOUNT`.
    _held: HeldBytes,
}
impl Drop for Charge {
    /// The sender may send again (`sock_wfree`).
    fn drop(&mut self) {
        self.sent.bytes.fetch_sub(self.size, Ordering::SeqCst);
        self.sent.watchers.look();
        self.hub.changed();
    }
}
/// What a datagram of `len` bytes takes of its sender's send buffer, as
/// x86-64 Linux 7.0 counts the `skb->truesize` `unix_dgram_sendmsg`
/// allocates: the `sk_buff` (256 bytes) and its head, the smallest power
/// of two that holds the bytes and the `skb_shared_info` (an AF_UNIX
/// socket allocates with `GFP_KERNEL_ACCOUNT`, which the small head cache
/// does not serve); past `SKB_MAX_ALLOC` the head keeps what that leaves,
/// and the rest, in whole pages and at most `MAX_SKB_FRAGS` (17) of them,
/// goes in page fragments.
fn truesize(len: usize) -> usize {
    let pages = crate::bpf_prog::unix_paged(len);
    let head = (len - pages).next_multiple_of(64) + crate::skb::SHARED_INFO;
    crate::skb::SKB + pages + head.next_power_of_two()
}
/// Whether a head can hold a datagram of `len` bytes ([`truesize`]),
/// `ENOBUFS` if not.
fn head_fits(len: usize) -> Result<(), Errno> {
    crate::skb::head_fits(len - crate::bpf_prog::unix_paged(len))
}
/// What a stream part of `len` bytes takes of its sender's send buffer, as
/// x86-64 Linux 7.0 counts the `skb->truesize` `unix_stream_sendmsg`
/// allocates: a head of at most `SKB_MAX_HEAD(0)` (3776) bytes, the
/// smallest power of two that holds it and the `skb_shared_info`, and the
/// rest in page fragments, whole pages of them.
fn stream_truesize(len: usize) -> usize {
    use crate::skb::{MAX_HEAD, PAGE, SHARED_INFO, SKB};
    let pages = len.min(len.saturating_sub(MAX_HEAD).next_multiple_of(PAGE));
    let head = (len - pages).next_multiple_of(64) + SHARED_INFO;
    SKB + head.next_power_of_two() + pages.next_multiple_of(PAGE)
}
/// The credentials a write carries, as Linux's `UNIXCB` keeps them for
/// `SCM_CREDENTIALS`: its sender's process ID, user and group when either
/// end passed credentials (`SO_PASSCRED`) as it was sent, or those it gave
/// itself, else none: process 0 and no user or group (`INVALID_UID`),
/// which a receiver reads as the overflow IDs.
#[derive(Clone, Debug)]
pub(crate) struct Ucred {
    /// The process (Linux's `struct pid`), ID 0 for none.
    pid: crate::processes::TaskRef,
    /// Its number in each PID namespace it is in, which stay once it is
    /// reaped, as its `struct pid` keeps them; `None` for a process of the
    /// first namespace alone, whose number there is its ID.
    numbers: Option<Arc<crate::namespaces::KeptPid>>,
    /// What pidfs keeps of it, as Linux's `pidfs_register_pid` makes it
    /// when the credentials are taken: a pidfd made of them gives its exit
    /// even when it was reaped with none open. `None` for no process.
    attr: Option<Arc<crate::processes::PidAttr>>,
    /// The thread that sent the write or recorded the peer, as Linux
    /// master keeps its `struct pid` beside the process's (c48ae5bcfc5b,
    /// 1592d8936131): the calling thread, or for credentials a sender gave,
    /// the calling thread when they name its own process, else the process
    /// they name. ID 0 for none.
    thread: crate::processes::TaskRef,
    /// What pidfs keeps of the thread, registered with the process's.
    thread_attr: Option<Arc<crate::processes::PidAttr>>,
    uid: u32,
    gid: u32,
}
/// The same process and IDs, as Linux's `unix_skb_scm_eq` compares them: by
/// the `struct pid`, not its numbers.
impl PartialEq for Ucred {
    fn eq(&self, other: &Self) -> bool {
        (self.pid, self.uid, self.gid) == (other.pid, other.uid, other.gid)
    }
}
impl Eq for Ucred {}
impl Default for Ucred {
    fn default() -> Self {
        Self {
            pid: crate::processes::TaskRef::default(),
            numbers: None,
            attr: None,
            thread: crate::processes::TaskRef::default(),
            thread_attr: None,
            uid: crate::users::INVALID,
            gid: crate::users::INVALID,
        }
    }
}
impl Ucred {
    /// What `SO_PEERCRED` records of the calling thread: its process and
    /// effective IDs, as Linux's `prepare_peercred` takes them and
    /// `cred_to_ucred` reads them.
    fn of_peer(c: &Context<'_>) -> Self {
        Self {
            uid: c.process.credentials.euid,
            gid: c.process.credentials.egid,
            ..Sender::process(c).credentials(true)
        }
    }
    /// A close-on-exec pidfd of the process, reaped or not, as Linux's
    /// `pidfd_prepare` makes it with `PIDFD_STALE` for `SCM_PIDFD` and an
    /// AF_UNIX socket's `SO_PEERPIDFD`, or with `thread`, of the thread
    /// with `PIDFD_THREAD` too, for `SCM_PIDFD_THREAD` and
    /// `SO_PEERPIDFD_THREAD`; none for no process.
    fn pidfd(
        &self,
        processes: &Arc<crate::processes::Processes>,
        thread: bool,
    ) -> Option<Arc<crate::processes::PidFd>> {
        let (task, attr) = if thread {
            (self.thread, &self.thread_attr)
        } else {
            (self.pid, &self.attr)
        };
        let attr = Arc::clone(attr.as_ref()?);
        Some(crate::processes::PidFd::kept(processes, task, attr, thread))
    }
    /// The process as PID namespace `space` numbers it, reaped or not, as
    /// Linux's `pid_vnr` of its `struct pid`: 0 for one outside it, and for
    /// none.
    fn number(&self, space: &crate::namespaces::Namespace) -> u32 {
        if space.is_first() {
            return self.pid.id;
        }
        self.numbers
            .as_ref()
            .map_or(0, |numbers| space.number_of(numbers))
    }
}
/// What an AF_UNIX socket records of its peer, as Linux's `sk_peer_pid` and
/// `sk_peer_cred`: the credentials whole, and so their keyrings, until the
/// socket goes. The sockets that record the same share it.
pub(crate) struct PeerRecord {
    ids: Ucred,
    /// Its supplementary groups, as the system numbers them.
    groups: Vec<u32>,
    _keyrings: crate::keys::Keyrings,
}
impl PeerRecord {
    /// The calling thread's.
    pub(crate) fn of(c: &Context<'_>) -> Arc<Self> {
        Arc::new(Self {
            ids: Ucred::of_peer(c),
            groups: c.process.credentials.groups.clone(),
            _keyrings: c.files.opener.keyrings(),
        })
    }
}
/// Who sends a write: the sending process and thread's real IDs, and the
/// credentials sendmsg's `SCM_CREDENTIALS` gave, if any.
#[derive(Clone, Default)]
pub(crate) struct Sender {
    pid: crate::processes::TaskRef,
    /// The calling thread.
    thread: crate::processes::TaskRef,
    /// The machine and the process's PID namespace; `None` for no process.
    origin: Option<(
        Arc<crate::processes::Processes>,
        Arc<crate::namespaces::Namespace>,
    )>,
    uid: u32,
    gid: u32,
    credentials: Option<Ucred>,
}
impl Sender {
    /// The calling thread.
    pub(crate) fn process(c: &Context<'_>) -> Self {
        Self {
            pid: c.processes.task_ref(c.process.pid),
            thread: c.processes.task_ref(c.tid),
            origin: Some((Arc::clone(c.processes), c.pid_space())),
            uid: c.process.credentials.uid,
            gid: c.process.credentials.gid,
            credentials: None,
        }
    }
    /// What a write by this sender carries, when an end `passes` them: its
    /// process and real IDs, as Linux's `maybe_add_creds`, or as
    /// [`Ucred`] says.
    fn credentials(&self, passes: bool) -> Ucred {
        match &self.credentials {
            Some(given) => given.clone(),
            None if passes => Ucred {
                pid: self.pid,
                numbers: self
                    .origin
                    .as_ref()
                    .filter(|(_, space)| !space.is_first())
                    .map(|(_, space)| Arc::new(space.keep(self.pid.id))),
                attr: self
                    .origin
                    .as_ref()
                    .map(|(processes, space)| processes.register(self.pid, Arc::clone(space))),
                thread: self.thread,
                thread_attr: self
                    .origin
                    .as_ref()
                    .map(|(processes, space)| processes.register(self.thread, Arc::clone(space))),
                uid: self.uid,
                gid: self.gid,
            },
            None => Ucred::default(),
        }
    }
}
/// What a stream's write is: data, or its out-of-band byte, as Linux's
/// `oob_skb`, which stays in the queue, empty, once `MSG_OOB` took it. A
/// read stops before either, and one that reaches it with nothing read yet
/// drops it, the byte too, and reads on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Piece {
    Data,
    OutOfBand,
    Taken,
}
/// What one read took: the bytes copied, the descriptors that came with them,
/// and whether a message was longer than the buffer (`MSG_TRUNC`).
#[derive(Default)]
pub(crate) struct Received {
    pub(crate) count: usize,
    pub(crate) passed: Passed,
    pub(crate) truncated: bool,
    /// The whole message's length, or the bytes copied from a stream.
    pub(crate) length: usize,
    /// A stream read stopped at the out-of-band mark.
    at_mark: bool,
    /// The credentials of the data read.
    pub(crate) credentials: Ucred,
    /// A stream read with `SO_PASSCRED` or `SO_PASSPIDFD` stopped before
    /// data of other credentials.
    other_sender: bool,
    /// The descriptors of dropped out-of-band bytes, closed with this,
    /// outside the socket's lock.
    discarded: Passed,
    /// A message's timestamp, and how the reading end takes it.
    timestamp: Option<(u64, Timestamps)>,
    /// The name of the socket that sent the data read.
    from: Option<crate::unix::Address>,
    /// The copy ran into the page that faults, `room` bytes into the
    /// buffer: what came before it is in the buffer, `fault` bytes past
    /// `count`, the bytes of the message, or of the stream's send, the
    /// fault is in. A message is taken all the same; a send stays.
    faulted: bool,
    fault: usize,
}
impl Received {
    /// The copy that ran into the page that faults, `room` bytes into the
    /// buffer, as a message's: none of it is taken as read, so the call
    /// gives `EFAULT`, as Linux's `__unix_dgram_recvmsg` after a short
    /// `skb_copy_datagram_msg`.
    fn fault_at(&mut self, room: usize) {
        self.fault = room;
        self.count = 0;
        self.faulted = true;
    }
    /// What recvmsg or recvfrom returns: with `MSG_TRUNC`, a message's
    /// whole length, even past the buffer, as Linux's AF_UNIX sockets do.
    fn returned(&self, flags: u64) -> u64 {
        if flags & u64::from(MSG_TRUNC) != 0 {
            self.length as u64
        } else {
            self.count as u64
        }
    }
}
impl Filtered for SocketPairEnd {
    fn with_filter<R>(&self, f: impl FnOnce(&mut FilterSlot) -> R) -> R {
        f(&mut self.lock_sides()[self.side].filtering)
    }
    fn filter_socket(&self) -> (crate::bpf_prog::FilterSocket, u32) {
        let socket = self.unix().map_or_else(Weak::new, |u| Arc::downgrade(&u));
        (crate::bpf_prog::FilterSocket::Unix(socket), self.owner())
    }
}
/// A socket filter: the program, the socket it runs for (`skb->sk`) and
/// that socket's owner (`sk_uid`), as `SO_ATTACH_BPF` or
/// `SO_ATTACH_FILTER` found them.
#[derive(Clone)]
pub(crate) struct Filter {
    pub(crate) program: crate::bpf_prog::Attached,
    pub(crate) socket: crate::bpf_prog::FilterSocket,
    pub(crate) owner: u32,
}
impl Pair {
    /// Runs `filter`, if there is one, on a message of `buf` from
    /// `sender`, outside the sides' lock: the bytes kept, or `None`.
    fn filter(&self, filter: Option<Filter>, buf: &[u8], sender: &Sender) -> Option<usize> {
        let Some(filter) = filter else {
            return Some(buf.len());
        };
        let mut kernel = crate::bpf_prog::Receiving {
            host: self.clock.get(),
            uid: sender.uid,
            gid: sender.gid,
            socket: filter.socket,
            owner: filter.owner,
        };
        crate::bpf_prog::sk_filter(&filter.program, buf, &mut kernel)
    }
}
/// Whether a side takes credentials, as Linux's `unix_may_passcred`:
/// `SO_PASSCRED`, `SO_PASSPIDFD` or `SO_PASSPIDFD_THREAD`.
fn passes(side: &Side) -> bool {
    side.pass_credentials || side.pass_pidfd || side.pass_pidfd_thread
}
/// Whether a stream read that took data of credentials `read` stops before
/// a write of `write`, as Linux's `unix_skb_scm_eq`: one of another process
/// or IDs, and, on an end that passes thread pidfds (`threads`), one
/// another thread wrote.
fn other_writer(threads: bool, read: &Ucred, write: &Ucred) -> bool {
    read != write || threads && read.thread != write.thread
}
/// Whether what the end on side `from` sends carries its sender's
/// credentials, as Linux's `unix_maybe_add_creds`: either end passes them,
/// or the other is not accepted yet, so nobody could ask for them.
fn carries(sides: &[Side; 2], from: usize) -> bool {
    passes(&sides[0]) || passes(&sides[1]) || sides[1 - from].embryo
}
/// A pipe's buffers on the side that holds its bytes.
impl Side {
    /// Where a write of `len` bytes to this pipe of `slots` buffers goes:
    /// how many join the last buffer, and the new buffers.
    fn pipe_plan(&self, layout: &PipeLayout, len: usize, slots: usize) -> (usize, Vec<PipeBuf>) {
        debug_assert!(
            !matches!(layout, PipeLayout::Buffers(bufs) if bufs.iter().map(|b| b.len).sum::<usize>() != len)
        );
        let mut free = slots.saturating_sub(self.pipe_bufs.len());
        match layout {
            PipeLayout::Write { packet } => {
                let mut merged = 0;
                let chars = len % PIPE_PAGE;
                if chars != 0
                    && let Some(last) = self.pipe_bufs.back()
                    && last.merge
                    && last.offset + last.len + chars <= PIPE_PAGE
                {
                    merged = chars;
                }
                let mut left = len - merged;
                let mut new = Vec::new();
                while left > 0 && free > 0 {
                    let n = left.min(PIPE_PAGE);
                    new.push(PipeBuf {
                        offset: 0,
                        len: n,
                        packet: *packet,
                        merge: !*packet,
                    });
                    left -= n;
                    free -= 1;
                }
                (merged, new)
            }
            PipeLayout::Buffers(bufs) => (0, bufs.iter().copied().take(free).collect()),
        }
    }
    /// Adds what [`Self::pipe_plan`] placed.
    fn pipe_add(&mut self, merged: usize, new: Vec<PipeBuf>) {
        if merged != 0
            && let Some(last) = self.pipe_bufs.back_mut()
        {
            last.len += merged;
        }
        self.pipe_bufs.extend(new);
    }
    /// How a read of at most `want` bytes takes them, as `anon_pipe_read`:
    /// the bytes it reads, and those of a packet it drops, as it ends at
    /// the end of a packet.
    fn pipe_read_plan(&self, want: usize) -> (usize, usize) {
        // A read of nothing touches no buffer (`anon_pipe_read`).
        if want == 0 {
            return (0, 0);
        }
        let mut taken = 0;
        for buf in &self.pipe_bufs {
            let chars = buf.len.min(want - taken);
            taken += chars;
            if buf.packet {
                return (taken, buf.len - chars);
            }
            if taken == want {
                break;
            }
        }
        (taken, 0)
    }
    /// Takes `count` bytes from the first buffers, freeing the emptied ones.
    fn pipe_take(&mut self, mut count: usize) {
        while count > 0 {
            let Some(front) = self.pipe_bufs.front_mut() else {
                break;
            };
            let n = front.len.min(count);
            front.offset += n;
            front.len -= n;
            count -= n;
            if front.len == 0 {
                self.pipe_bufs.pop_front();
            }
        }
    }
}
#[derive(Default)]
struct Side {
    /// The socket filter attached to this side's socket (`sk_filter`,
    /// `SO_ATTACH_BPF` or `SO_ATTACH_FILTER`), and `SOCK_FILTER_LOCKED`
    /// (`SO_LOCK_FILTER`).
    filtering: FilterSlot,
    /// The inode of the end on this side, which the other end's peer is
    /// (`UNIX_DIAG_PEER`).
    inode: u64,
    /// An AF_UNIX connection a listener has not accepted yet: the end on
    /// this side is an embryo, a socket with no inode of its own yet, as
    /// Linux's `sk_ino` is 0 until `accept` grafts it.
    embryo: bool,
    bytes: VecDeque<u8>,
    /// A pipe's buffers over `bytes`, oldest first ([`PipeBuf`]); empty for
    /// a socket.
    pipe_bufs: VecDeque<PipeBuf>,
    /// Remaining bytes per successful write, to retain poll callbacks when
    /// a peer consumes one write while later writes remain unread, and the
    /// descriptors the write passed.
    writes: VecDeque<Write>,
    closed: bool,
    read_shutdown: bool,
    write_shutdown: bool,
    input_epoch: u64,
    output_epoch: u64,
    /// What it has sent and that waits, and who hears of its first wake-ups.
    sent: Arc<Sent>,
    /// SOCK_DGRAM: a send found the peer closed, so this side has no peer
    /// any more (`ECONNREFUSED` once, then `ENOTCONN`).
    disconnected: bool,
    /// The pending error, as Linux's `sk_err`: what the next read,
    /// `SO_ERROR` or, but for a stream, send gives, once; `POLLERR` until
    /// then. `ECONNRESET` on a stream or packet socket whose peer closed
    /// with data it had not read, or before it was accepted
    /// (`unix_release_sock`).
    error: Option<Errno>,
    /// The peer has its `ECONNRESET` of this end's close already
    /// ([`SocketPairEnd::reset_peer`]).
    reset_peer: bool,
    /// `F_SETOWN` and `F_SETSIG`: who this end's `O_ASYNC` signals and a
    /// stream's out-of-band byte for it (SIGURG) go to, and with what.
    owner: FileOwner,
    /// `O_ASYNC`: this end signals its owner when it changes.
    registration: Option<Registration>,
    /// A pipe's open file descriptions that read (or, on the write side,
    /// write) it, each with its own owner and `O_ASYNC`, as Linux's
    /// `fasync_readers` and `fasync_writers` hold them.
    descriptions: Vec<Weak<Mutex<Signalling>>>,
    /// A send found the buffer full, so the space a read frees signals this
    /// end `POLL_OUT`, once, as Linux's `SOCKWQ_ASYNC_NOSPACE`.
    no_space: bool,
    /// A blocking read of this stream end, open with `O_ASYNC`, waits for
    /// data, so what ends the wait sends no signal, as Linux's
    /// `SOCKWQ_ASYNC_WAITDATA`.
    waiting_data: bool,
    /// `SO_PASSCRED`: what this end receives carries credentials, and so
    /// does what it sends.
    pass_credentials: bool,
    /// `SO_PASSPIDFD`: what this end receives comes with a pidfd of its
    /// sender (`SCM_PIDFD`), and carries credentials as with `SO_PASSCRED`.
    pass_pidfd: bool,
    /// `SO_PASSPIDFD_THREAD`: what this end receives comes with a pidfd of
    /// the thread that sent it (`SCM_PIDFD_THREAD`), after any
    /// `SCM_PIDFD`, and carries credentials as with `SO_PASSCRED`; a
    /// stream read stops before data another thread wrote.
    pass_pidfd_thread: bool,
    /// `SO_PASSSEC`: what this end receives would come with its sender's
    /// security context (`SCM_SECURITY`), which no security module gives
    /// here, as on a Linux whose module has none for AF_UNIX (AppArmor's
    /// `socket_getpeersec_dgram` is `ENOPROTOOPT`).
    pass_security: bool,
    /// `SO_PASSRIGHTS` 0: this end takes no descriptors, so a send that
    /// passes some to it is `EPERM`, as Linux's `sk_scm_rights`, which a
    /// new AF_UNIX socket has set.
    refuses_rights: bool,
    /// `SO_PEEK_OFF`: where a peek starts, moved on by each peek and back
    /// by each read, as Linux's `sk_peek_off`; a negative value is none.
    peek_offset: i32,
    /// `SO_INQ` on a stream end: each `recvmsg` that reads, or finds the end
    /// of the stream, ends its control messages with `SCM_INQ`, the bytes
    /// left to read ([`deliver`]).
    tell_queued: bool,
    /// `SO_TIMESTAMP` and its kin: what this end receives as messages comes
    /// with the time it was sent.
    timestamps: Timestamps,
}
impl Side {
    /// Whether it was sent something it did not read, as `unix_release_sock`
    /// looks: an empty message at the front is passed over, as what is left
    /// of an out-of-band byte is.
    fn holds_unread(&self) -> bool {
        let passed = self.writes.front().is_some_and(|write| write.len == 0);
        !self.bytes.is_empty() || self.writes.len() > usize::from(passed)
    }
}
impl Side {
    /// It woke its waiters for input: the generation moves, and who has
    /// not heard of a wake-up that way since it last looked hears of this.
    fn wake_input(&mut self) {
        self.input_epoch = self.input_epoch.wrapping_add(1);
        self.sent.watchers.woke(wake_key::SOCKET_INPUT);
    }
    /// It woke its waiters with no key, whatever they wait for, as
    /// `sk_state_change` and the close of a pipe's end do, or for an error,
    /// which every waiter takes.
    fn wake_all(&mut self) {
        self.input_epoch = self.input_epoch.wrapping_add(1);
        self.sent.watchers.woke_all();
    }
    /// It woke its waiters for output.
    fn wake_output(&mut self) {
        self.output_epoch = self.output_epoch.wrapping_add(1);
        self.sent.watchers.woke(wake_key::SOCKET_OUTPUT);
    }
}
/// The flags `SO_TIMESTAMP`, `SO_TIMESTAMPNS` and their `_NEW` forms set,
/// as Linux's `SOCK_RCVTSTAMP`, `SOCK_RCVTSTAMPNS` and `SOCK_TSTAMP_NEW`;
/// the last stays when they are turned off, and `SO_TIMESTAMPING` sets it
/// too. `flags` are `SO_TIMESTAMPING`'s (`sk_tsflags`), which add a
/// `SCM_TIMESTAMPING` to what `on` stamps, as AF_UNIX stamps nothing else.
#[derive(Clone, Copy, Default)]
pub(crate) struct Timestamps {
    on: bool,
    nanoseconds: bool,
    new: bool,
    flags: u32,
}
impl Timestamps {
    /// Whether `name` is a `SOL_SOCKET` option [`Self::set`] takes.
    pub(crate) fn is_option(name: u32) -> bool {
        matches!(
            name,
            SO_TIMESTAMP
                | SO_TIMESTAMPNS
                | SO_TIMESTAMP_NEW
                | SO_TIMESTAMPNS_NEW
                | SO_TIMESTAMPING
                | SO_TIMESTAMPING_NEW
        )
    }
    /// Whether option `name` takes a `struct so_timestamping` of 8 bytes,
    /// which Linux reads whole (EFAULT when it cannot).
    pub(crate) fn is_struct(name: u32) -> bool {
        matches!(name, SO_TIMESTAMPING | SO_TIMESTAMPING_NEW)
    }
    /// Sets option `name` to `value`: `SO_TIMESTAMP` and its kin as Linux's
    /// `__sock_set_timestamps`, `SO_TIMESTAMPING` (its flags, alone or at
    /// the head of a `struct so_timestamping`) as `sock_set_timestamping`,
    /// where `SOF_TIMESTAMPING_OPT_ID` newly set on a TCP socket that is
    /// closed or listening (`unconnected_tcp`) is EINVAL.
    pub(crate) fn set(
        &mut self,
        name: u32,
        value: i32,
        unconnected_tcp: bool,
    ) -> Result<(), Errno> {
        if !Self::is_struct(name) {
            let on = value != 0;
            self.on = on;
            self.nanoseconds = on && matches!(name, SO_TIMESTAMPNS | SO_TIMESTAMPNS_NEW);
            if on {
                self.new = matches!(name, SO_TIMESTAMP_NEW | SO_TIMESTAMPNS_NEW);
            }
            return Ok(());
        }
        let flags = value.cast_unsigned();
        if flags & !SOF_MASK != 0
            || flags & SOF_OPT_ID_TCP != 0 && flags & SOF_OPT_ID == 0
            || flags & SOF_OPT_ID != 0 && self.flags & SOF_OPT_ID == 0 && unconnected_tcp
            || flags & SOF_OPT_STATS != 0 && flags & SOF_OPT_TSONLY == 0
        {
            return Err(Errno::EINVAL);
        }
        // A PTP clock binds only to a socket bound to a device.
        if flags & SOF_BIND_PHC != 0 {
            return Err(Errno(95));
        }
        self.flags = flags;
        self.new = name == SO_TIMESTAMPING_NEW;
        Ok(())
    }
    /// Option `name` as Linux's `sk_getsockopt` gives it: each form of
    /// `SO_TIMESTAMP` only as set by that form, and `SO_TIMESTAMPING`'s
    /// flags with no PTP clock, through `_NEW` only when set through it.
    pub(crate) fn get(self, name: u32) -> Vec<u8> {
        if Self::is_struct(name) {
            let flags = if name == SO_TIMESTAMPING || self.new {
                self.flags
            } else {
                0
            };
            let mut value = flags.to_le_bytes().to_vec();
            value.extend(0i32.to_le_bytes());
            return value;
        }
        i32::from(match name {
            SO_TIMESTAMP => self.on && !self.new && !self.nanoseconds,
            SO_TIMESTAMPNS => self.nanoseconds && !self.new,
            SO_TIMESTAMP_NEW => self.on && self.new,
            _ => self.nanoseconds && self.new,
        })
        .to_le_bytes()
        .to_vec()
    }
    /// Whether a message received now would carry a timestamp, given one:
    /// as Linux's `__sock_recv_timestamp`, `SO_TIMESTAMP` or its kin, or
    /// `SO_TIMESTAMPING`'s software report.
    pub(crate) fn wanted(self) -> bool {
        self.on || self.timestamping(0).is_some()
    }
    /// `SO_TIMESTAMPING`'s flags (`sk_tsflags`).
    pub(crate) fn flags(self) -> u32 {
        self.flags
    }
    /// Whether `SOF_TIMESTAMPING_OPT_ID` is set, which numbers what is
    /// stamped, and `SOF_TIMESTAMPING_OPT_TSONLY`, which stamps without
    /// the packet.
    pub(crate) fn numbered(self) -> bool {
        self.flags & SOF_OPT_ID != 0
    }
    pub(crate) fn stamps_only(self) -> bool {
        self.flags & SOF_OPT_TSONLY != 0
    }
    /// Whether `SOF_TIMESTAMPING_SOFTWARE` is set, which reports software
    /// stamps.
    pub(crate) fn reports_software(self) -> bool {
        self.flags & SOF_SOFTWARE != 0
    }
    /// Whether `SOF_TIMESTAMPING_OPT_CMSG` is set, which gives an IPv4
    /// socket's stamp of a packet the packet's own control messages.
    pub(crate) fn packet_messages(self) -> bool {
        self.flags & SOF_OPT_CMSG != 0
    }
    /// What a send that `record` (`SOF_TIMESTAMPING_TX_RECORD_MASK`'s
    /// flags) asks for marks it with (`__sock_tx_timestamp`): whether
    /// anything at all, which numbers it, then whether it is stamped as it
    /// goes to the device's queue (`SOF_TIMESTAMPING_TX_SCHED`) and as the
    /// device sends it (`SOF_TIMESTAMPING_TX_SOFTWARE`). The hardware and
    /// completion stamps mark it too, but no device here makes them.
    pub(crate) fn sent_marks(record: u32) -> (bool, bool, bool) {
        let any = record & (SOF_TX_HARDWARE | SOF_TX_SOFTWARE | SOF_TX_SCHED | SOF_TX_COMPLETION);
        (
            any != 0,
            record & SOF_TX_SCHED != 0,
            record & SOF_TX_SOFTWARE != 0,
        )
    }
    /// Writes the timestamps of a message stamped `at` in `room`, as
    /// Linux's `__sock_recv_timestamp`: that of `SO_TIMESTAMP` or its kin,
    /// when on, then a `SCM_TIMESTAMPING` ([`Self::timestamping`]).
    /// Returns whether either was cut ([`put_control`]).
    pub(crate) fn put(self, c: &Context<'_>, room: &mut (u64, u64), at: u64) -> bool {
        self.put_from(c, room, at, false)
    }
    /// [`Self::put`] for a message from the error queue, whose
    /// `SCM_TIMESTAMPING` the flags report whatever they filter out of
    /// what is received (`skb_is_err_queue`).
    pub(crate) fn put_error(self, c: &Context<'_>, room: &mut (u64, u64), at: u64) -> bool {
        self.put_from(c, room, at, true)
    }
    fn put_from(self, c: &Context<'_>, room: &mut (u64, u64), at: u64, error: bool) -> bool {
        let mut cut = false;
        if self.on {
            cut |= put_control(c, room, self.kind(), &self.data(at));
        }
        let reported = if error {
            Timestamps {
                flags: self.flags & !SOF_OPT_RX_FILTER,
                ..self
            }
        } else {
            self
        };
        if let Some(data) = reported.timestamping(at) {
            let kind = if self.new {
                SO_TIMESTAMPING_NEW
            } else {
                SO_TIMESTAMPING
            };
            cut |= put_control(c, room, kind, &data);
        }
        cut
    }
    /// The control message type a timestamp goes in.
    fn kind(self) -> u32 {
        match (self.nanoseconds, self.new) {
            (false, false) => SO_TIMESTAMP,
            (true, false) => SO_TIMESTAMPNS,
            (false, true) => SO_TIMESTAMP_NEW,
            (true, true) => SO_TIMESTAMPNS_NEW,
        }
    }
    /// `at`, in nanoseconds since the epoch, as a `timeval` or a
    /// `timespec`, both 16 bytes on x86-64.
    fn data(self, at: u64) -> [u8; 16] {
        let seconds = at / 1_000_000_000;
        let nanoseconds = at % 1_000_000_000;
        let fraction = if self.nanoseconds {
            nanoseconds
        } else {
            nanoseconds / 1000
        };
        let mut data = [0; 16];
        data[..8].copy_from_slice(&seconds.to_le_bytes());
        data[8..].copy_from_slice(&fraction.to_le_bytes());
        data
    }
    /// The `struct scm_timestamping` for `at`, as Linux's
    /// `__sock_recv_timestamp`: three `timespec`s, the first the software
    /// one, when the flags report it (`SOF_TIMESTAMPING_SOFTWARE`) and take
    /// it on receipt or filter nothing out; no hardware stamps a message
    /// between local sockets.
    fn timestamping(self, at: u64) -> Option<[u8; 48]> {
        let flags = self.flags;
        if flags & SOF_SOFTWARE == 0
            || flags & SOF_RX_SOFTWARE == 0 && flags & SOF_OPT_RX_FILTER != 0
        {
            return None;
        }
        let mut data = [0; 48];
        data[..16].copy_from_slice(
            &Timestamps {
                nanoseconds: true,
                ..self
            }
            .data(at),
        );
        Some(data)
    }
}
struct Pair {
    sides: Mutex<[Side; 2]>,
    /// What each end's `SO_PEERCRED` names, as Linux's `sk_peer_pid` and
    /// `sk_peer_cred`: for a pair, the thread that made it, as
    /// `unix_socketpair` records its credentials.
    peers: Mutex<[Option<Arc<PeerRecord>>; 2]>,
    /// What each end has sent and that waits takes of its send buffer
    /// ([`Charge`]), and that buffer (`SO_SNDBUF`, doubled), which a read
    /// at the other end looks at to wake it, as Linux's `sock_wfree` calls
    /// the sender's `unix_write_space`.
    sent: [Arc<Sent>; 2],
    send_buffers: [AtomicUsize; 2],
    hub: Arc<ReadinessHub>,
    /// SOCK_STREAM, SOCK_DGRAM or SOCK_SEQPACKET. The last two keep message
    /// boundaries: each write is one message, and each read returns one
    /// whole message, truncated to the buffer, as on Linux.
    kind: u32,
    /// How many unread bytes each direction of a pipe holds, its capacity
    /// (`F_SETPIPE_SZ`); a socket's sender is bounded by its own send
    /// buffer instead ([`Charge`]).
    window: AtomicUsize,
    /// The pair is a pipe, whose `O_ASYNC` signals differ from a socket's.
    pipe: AtomicBool,
    /// Held by what moves a pipe's bytes ([`PipeEnd::hold`]).
    held: Mutex<()>,
    /// The host, whose real-time clock gives messages their timestamps.
    clock: std::sync::OnceLock<Arc<dyn paludarium_host::Host>>,
    /// The pages a pipe holds against its maker's count, given back when
    /// the pipe goes ([`PipePages`]).
    charge: OnceLock<PipeCharge>,
}
impl Pair {
    /// [`PipeEnd::try_hold`].
    fn try_hold(&self) -> Option<Held<'_>> {
        match self.held.try_lock() {
            Ok(held) => Some(held),
            Err(std::sync::TryLockError::Poisoned(held)) => Some(held.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }
    /// [`PipeEnd::hold`], the wait for which shows the thread asleep, and
    /// in `D (disk sleep)` as Linux's `mutex_lock` of the pipe's `mutex`
    /// sleeps `TASK_UNINTERRUPTIBLE`.
    fn hold(&self) -> Held<'_> {
        if let Some(held) = self.try_hold() {
            return held;
        }
        let _shown = crate::targets::uninterruptible_here();
        let mut waiting = paludarium_host::blocked::Waiting::new();
        waiting.sleep();
        paludarium_host::switches::sleep(&mut false);
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Whether end `side` may send as Linux's `unix_writable` sees it.
    fn writable(&self, side: usize) -> bool {
        (self.sent[side].now() + 1) * 4 <= self.send_buffers[side].load(Ordering::SeqCst)
    }
    fn messages(&self) -> bool {
        self.kind != SOCK_STREAM
    }
    fn window(&self) -> usize {
        self.window.load(Ordering::SeqCst)
    }
    /// How many buffers a pipe holds (`max_usage`), a page each.
    fn slots(&self) -> usize {
        self.window() / PIPE_PAGE
    }
    /// When a message sent to `peer` is stamped as sent: now, if the peer
    /// takes timestamps, as `unix_dgram_sendmsg` stamps it.
    fn sent_at(&self, peer: &Side) -> Option<u64> {
        if peer.timestamps.on { self.now() } else { None }
    }
    /// The real time, in nanoseconds, as Linux's `__net_timestamp` takes it.
    fn now(&self) -> Option<u64> {
        self.clock
            .get()?
            .clock(paludarium_host::ClockId::Realtime)
            .ok()
    }
}
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
const SOCK_SEQPACKET: u32 = 5;
/// The most bytes in one part of a stream write: a page's head, less
/// Linux's `skb_shared_info`, and 32 KiB of pages (`UNIX_SKB_FRAGS_SZ`), as
/// x86-64 Linux sizes them.
const MAX_PART: usize = 4096 - 320 + 32 * 1024;
/// Linux refuses a message longer than the send buffer less 32 bytes.
const MAX_MESSAGE: usize = SEND_WINDOW - 32;
pub(crate) struct SocketPairEnd {
    pair: Arc<Pair>,
    side: usize,
    flags: AtomicU32,
    /// Each end is a socket of its own, with its own inode.
    inode: u64,
    attributes: Attributes,
    xattrs: SocketXattrs,
    /// The `SOL_SOCKET` options set on this end ([`Options`]).
    options: Mutex<Options>,
    /// The AF_UNIX socket `socket` made, whose end this is
    /// ([`crate::unix`]).
    unix: std::sync::OnceLock<Weak<crate::unix::UnixSocket>>,
    /// That socket has not connected yet: it sends nothing and reads
    /// nothing.
    unconnected: AtomicBool,
    /// What the datagrams or packets this end sent and that wait take of
    /// its send buffer ([`Charge`]), as Linux's `sk_wmem_alloc`.
    sent: Arc<Sent>,
}
/// Whether what a closed end sent still waits unread somewhere
/// ([`SocketPairEnd::sent_watch`]).
pub(crate) struct SentWatch(Weak<Sent>);
impl SentWatch {
    pub(crate) fn waiting(&self) -> bool {
        self.0.upgrade().is_some_and(|sent| sent.now() > 0)
    }
}
/// Whether the other end of a closed end's connection is still open
/// ([`SocketPairEnd::peer_watch`]).
pub(crate) struct PeerWatch(Weak<Pair>, usize);
impl PeerWatch {
    pub(crate) fn open(&self) -> bool {
        self.0.upgrade().is_some_and(|pair| {
            !pair.sides.lock().unwrap_or_else(PoisonError::into_inner)[1 - self.1].closed
        })
    }
}
impl SocketPairEnd {
    /// What tells, once this end is closed, whether its peer still is open.
    pub(crate) fn peer_watch(&self) -> PeerWatch {
        PeerWatch(Arc::downgrade(&self.pair), self.side)
    }
    /// What tells, once this end is closed, whether what it sent waits.
    pub(crate) fn sent_watch(&self) -> SentWatch {
        SentWatch(Arc::downgrade(&self.sent))
    }
    /// `SO_SNDBUF` on this end, as Linux keeps it, doubled.
    fn send_buffer(&self) -> usize {
        self.pair.send_buffers[self.side].load(Ordering::SeqCst)
    }
    /// Gives this end the buffers to send and to receive that a new socket
    /// had when its `connect` began, as an accepted socket has.
    pub(crate) fn start_buffers(&self, [send, receive]: [i32; 2]) {
        let mut options = self.options.lock().unwrap_or_else(PoisonError::into_inner);
        options.send_buffer = send;
        options.receive_buffer = receive;
        self.pair.send_buffers[self.side]
            .store(usize::try_from(send).unwrap_or(0), Ordering::SeqCst);
    }
    /// Sets `SO_SNDBUF`, already doubled, as Linux keeps it.
    #[cfg(test)]
    fn set_send_buffer(&self, size: i32) {
        self.options
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send_buffer = size;
        self.pair.send_buffers[self.side]
            .store(usize::try_from(size).unwrap_or(0), Ordering::SeqCst);
    }
    /// Charges this end's send buffer `size` bytes for a message or part
    /// it sends, until that goes.
    fn charge(&self, size: usize) -> Result<Charge, Errno> {
        let held = self.pair.hub.hold_sent(size)?;
        self.sent.bytes.fetch_add(size, Ordering::SeqCst);
        Ok(Charge {
            sent: Arc::clone(&self.sent),
            size,
            hub: Arc::clone(&self.pair.hub),
            _held: held,
        })
    }
    /// Whether this socket end may send as `poll` sees it, as Linux's
    /// `unix_writable`: a quarter of its send buffer holds what it has sent
    /// and that waits, and one more.
    fn writable(&self) -> bool {
        self.pair.writable(self.side)
    }
    /// The longest datagram or packet this end sends: its send buffer less
    /// 32 bytes, as `unix_dgram_sendmsg` checks it (`EMSGSIZE` past it).
    fn max_datagram(&self) -> usize {
        self.send_buffer().saturating_sub(32)
    }
    /// The AF_UNIX socket `socket` made, whose end this is.
    pub(crate) fn unix(&self) -> Option<Arc<crate::unix::UnixSocket>> {
        self.unix.get().and_then(Weak::upgrade)
    }
    /// This end is `socket`'s, a stream or packet socket's unconnected until
    /// [`Self::connected`].
    pub(crate) fn attach(&self, socket: Weak<crate::unix::UnixSocket>) {
        let _ = self.unix.set(socket);
        self.unconnected
            .store(self.pair.kind != SOCK_DGRAM, Ordering::SeqCst);
    }
    /// Its socket has connected.
    pub(crate) fn connected(&self) {
        self.unconnected.store(false, Ordering::SeqCst);
        self.sent.watchers.look();
        self.pair.hub.changed();
    }
    /// SOCK_STREAM, SOCK_DGRAM or SOCK_SEQPACKET.
    pub(crate) fn kind(&self) -> u32 {
        self.pair.kind
    }
    /// The name of the protocol its socket was made with: Linux's
    /// `unix_stream_proto` for a stream, `unix_dgram_proto` for the others.
    pub(crate) fn protocol_name(&self) -> &'static str {
        if self.pair.kind == 1 {
            "UNIX-STREAM"
        } else {
            "UNIX"
        }
    }
    /// The host whose clock stamps messages.
    pub(crate) fn clock_from(&self, host: &Arc<dyn paludarium_host::Host>) {
        let _ = self.pair.clock.set(Arc::clone(host));
    }
    /// What this end's `SO_PEERCRED` names, if anything.
    pub(crate) fn peer(&self) -> Option<Arc<PeerRecord>> {
        self.pair
            .peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)[self.side]
            .clone()
    }
    /// This end's `SO_PEERCRED` names `peer`, as Linux's `init_peercred`
    /// and `copy_peercred` set it.
    pub(crate) fn set_peer(&self, peer: Option<Arc<PeerRecord>>) {
        self.pair
            .peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)[self.side] = peer;
    }
    /// A connection waits on this listening end's socket: `POLL_IN` with
    /// `O_ASYNC`, a wake for `poll` and `accept`, and the first wakeup of
    /// the epolls that watch it since they looked.
    pub(crate) fn arrived(&self) {
        self.sent.watchers.woke(wake_key::SOCKET_INPUT);
        self.notify(self.side, Reason::In);
        self.pair.hub.changed();
    }
    /// The peer's next read is `ECONNRESET`, as a listener's close leaves
    /// a connection it did not accept. This end's close then leaves no
    /// other, whatever it did not read.
    pub(crate) fn reset_peer(&self) {
        let notice = {
            let mut sides = self.lock_sides();
            sides[self.side].reset_peer = true;
            let peer = &mut sides[1 - self.side];
            peer.error = Some(Errno(104));
            peer.wake_all();
            Self::notice(&sides, 1 - self.side, Reason::Error)
        };
        self.pair.hub.changed();
        for notice in notice {
            notice.send();
        }
    }
    fn lock_sides(&self) -> std::sync::MutexGuard<'_, [Side; 2]> {
        self.pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
    /// `SO_PASSCRED` or `SO_PASSPIDFD` on this end.
    pub(crate) fn passes_any(&self) -> bool {
        passes(&self.lock_sides()[self.side])
    }
    /// Whether more than `limit` messages wait on this end, as Linux's
    /// `unix_recvq_full`.
    pub(crate) fn queue_full(&self, limit: usize) -> bool {
        self.lock_sides()[self.side].writes.len() > limit
    }
    /// `SO_PASSPIDFD` on this end.
    fn passes_pidfd(&self) -> bool {
        self.lock_sides()[self.side].pass_pidfd
    }
    /// `SO_PASSPIDFD_THREAD` on this end.
    fn passes_thread_pidfd(&self) -> bool {
        self.lock_sides()[self.side].pass_pidfd_thread
    }
    /// `SO_PASSCRED` on this end.
    fn passes_credentials(&self) -> bool {
        self.lock_sides()[self.side].pass_credentials
    }
    /// `SO_PASSSEC` on this end.
    fn passes_security(&self) -> bool {
        self.lock_sides()[self.side].pass_security
    }
    /// Takes `from`'s `SO_PASSCRED`, `SO_PASSPIDFD`, `SO_PASSPIDFD_THREAD`,
    /// `SO_PASSSEC`, `SO_PASSRIGHTS` and `SO_INQ`, as Linux's
    /// `unix_stream_connect` gives the socket a listener will accept the
    /// listener's `sk_scm_recv_flags` and `recvmsg_inq`.
    pub(crate) fn take_passing(&self, from: &Self) {
        let (credentials, pidfd, thread_pidfd, security, refuses_rights, tell_queued) = {
            let sides = from.lock_sides();
            let side = &sides[from.side];
            (
                side.pass_credentials,
                side.pass_pidfd,
                side.pass_pidfd_thread,
                side.pass_security,
                side.refuses_rights,
                side.tell_queued,
            )
        };
        let mut sides = self.lock_sides();
        let side = &mut sides[self.side];
        side.pass_credentials = credentials;
        side.pass_pidfd = pidfd;
        side.pass_pidfd_thread = thread_pidfd;
        side.pass_security = security;
        side.refuses_rights = refuses_rights;
        side.tell_queued = tell_queued;
    }
    /// `SO_RCVLOWAT` on this end.
    fn receive_low_water(&self) -> usize {
        let low = self
            .options
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .receive_low_water;
        usize::try_from(low).unwrap_or(1)
    }
    /// The bytes waiting to be read on this side.
    fn unread(&self) -> usize {
        self.pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner)[self.side]
            .bytes
            .len()
    }
    /// [`look`] for a read. Where an urgent byte is, or was, or a peek has an
    /// offset, whether there is something to take depends on the call.
    fn look(&self) -> Found {
        let sides = self.lock_sides();
        let (own, peer) = (&sides[self.side], &sides[1 - self.side]);
        if self.pair.kind != SOCK_STREAM
            || own.read_shutdown
            || own.peek_offset >= 0
            || own.writes.iter().any(|write| write.piece != Piece::Data)
        {
            return Found::Other;
        }
        let open = own.error.is_none() && !peer.closed && !peer.write_shutdown;
        found(!own.bytes.is_empty(), open)
    }
    /// The inode of this end's socket.
    pub(crate) fn inode(&self) -> u64 {
        self.inode
    }
    /// The owner of this end's socket, as Linux's `sk_uid` follows the
    /// socket file's.
    pub(crate) fn owner(&self) -> u32 {
        self.attributes.uid()
    }
    /// Whether this end is an AF_UNIX connection a listener has not
    /// accepted yet; [`Self::set_embryo`] says it is, or no longer.
    pub(crate) fn embryo(&self) -> bool {
        self.lock_sides()[self.side].embryo
    }
    pub(crate) fn set_embryo(&self, embryo: bool) {
        self.lock_sides()[self.side].embryo = embryo;
    }
    /// The inode of the other end, the peer of a stream or packet socket:
    /// 0 once it has closed or while it waits to be accepted, as Linux's
    /// `sock_i_ino` of an orphaned socket or an embryo.
    pub(crate) fn peer_inode(&self) -> u64 {
        let sides = self.lock_sides();
        let peer = &sides[1 - self.side];
        if peer.closed || peer.embryo {
            0
        } else {
            peer.inode
        }
    }
    /// This end's `sk_shutdown`, as Linux's `unix_shutdown` and
    /// `unix_release_sock` set it: what it shut down (`RCV_SHUTDOWN` 1,
    /// `SEND_SHUTDOWN` 2), and for a stream or packet socket with a peer
    /// (`connected`) what the peer shut down the other way, or both once
    /// it has closed.
    pub(crate) fn shutdown_mask(&self, connected: bool) -> u8 {
        let sides = self.lock_sides();
        let own = &sides[self.side];
        let mut mask = u8::from(own.read_shutdown) | u8::from(own.write_shutdown) << 1;
        if connected && self.pair.kind != SOCK_DGRAM {
            let peer = &sides[1 - self.side];
            if peer.closed {
                mask = 3;
            }
            mask |= u8::from(peer.write_shutdown) | u8::from(peer.read_shutdown) << 1;
        }
        mask
    }
    /// What waits to be read on this end, as Linux's `unix_inq_len` counts
    /// it (a datagram socket's first datagram), and what it sent that
    /// waits takes of its send buffer (`unix_outq_len`).
    pub(crate) fn queue_lengths(&self) -> (usize, usize) {
        let sides = self.lock_sides();
        let own = &sides[self.side];
        let incoming = if self.pair.kind == SOCK_DGRAM {
            own.writes.front().map_or(0, |write| write.len)
        } else {
            own.bytes.len()
        };
        (incoming, self.sent.now())
    }
    /// `SO_RCVBUF` and `SO_SNDBUF`, as Linux keeps them, doubled.
    pub(crate) fn buffers(&self) -> (i32, i32) {
        let options = self.options.lock().unwrap_or_else(PoisonError::into_inner);
        (options.receive_buffer, options.send_buffer)
    }
    /// `sk_get_meminfo`: what it receives is charged to the sender, so its
    /// receive memory is 0, as are its forward allocation, queued writes,
    /// option memory, backlog and drops.
    pub(crate) fn memory(&self) -> [u32; 9] {
        let (receive, send) = self.buffers();
        let sent = u32::try_from(self.queue_lengths().1).unwrap_or(u32::MAX);
        [
            0,
            receive.cast_unsigned(),
            sent,
            send.cast_unsigned(),
            0,
            0,
            0,
            0,
            0,
        ]
    }
    /// Only a SOCK_STREAM socket raises SIGPIPE with EPIPE, as on Linux.
    pub(crate) fn raises_sigpipe(&self) -> bool {
        self.pair.kind == SOCK_STREAM
    }
    pub fn pair(kind: u32, hub: Arc<ReadinessHub>) -> Result<[Arc<Self>; 2], Errno> {
        if kind & !(NONBLOCK | CLOEXEC | 0xf) != 0 {
            return Err(Errno::EINVAL);
        }
        if !matches!(kind & 0xf, SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET) {
            return Err(Errno(94)); // ESOCKTNOSUPPORT
        }
        let inodes: [u64; 2] = std::array::from_fn(|_| crate::files::anonymous_inode());
        let sent: [Arc<Sent>; 2] = Default::default();
        let send_buffer = hub.buffers.get(File::SendDefault);
        let receive_buffer = hub.buffers.get(File::ReceiveDefault);
        let pair = Arc::new(Pair {
            peers: Mutex::new([const { None }; 2]),
            sent: sent.clone(),
            send_buffers: std::array::from_fn(|_| {
                AtomicUsize::new(usize::try_from(send_buffer).unwrap_or(0))
            }),
            kind: kind & 0xf,
            window: AtomicUsize::new(SEND_WINDOW),
            pipe: AtomicBool::new(false),
            held: Mutex::default(),
            clock: std::sync::OnceLock::new(),
            charge: OnceLock::new(),
            sides: Mutex::new(std::array::from_fn(|side| Side {
                inode: inodes[side],
                sent: Arc::clone(&sent[side]),
                output_epoch: 1,
                peek_offset: -1,
                ..Side::default()
            })),
            hub,
        });
        Ok(std::array::from_fn(|side| {
            Arc::new(Self {
                pair: Arc::clone(&pair),
                side,
                flags: AtomicU32::new(2 | kind & NONBLOCK),
                inode: inodes[side],
                attributes: Attributes::new(0o140777),
                xattrs: SocketXattrs::default(),
                options: Mutex::new(Options {
                    send_buffer,
                    receive_buffer,
                    ..Options::default()
                }),
                unix: std::sync::OnceLock::new(),
                unconnected: AtomicBool::new(false),
                sent: Arc::clone(&pair.sent[side]),
            })
        }))
    }
    /// The end on `side` of a pipe, all of whose descriptions had closed,
    /// open again, as Linux's `fifo_open` counts a reader or writer back.
    /// The old end has closed by the time its last reference is gone, but
    /// its `Drop` may still be on the way: this waits for that.
    fn reopened(pair: &Arc<Pair>, side: usize) -> Arc<Self> {
        let end = Arc::new(Self {
            pair: Arc::clone(pair),
            side,
            flags: AtomicU32::new(2),
            inode: crate::files::anonymous_inode(),
            attributes: Attributes::new(0o140777),
            xattrs: SocketXattrs::default(),
            options: Mutex::default(),
            unix: std::sync::OnceLock::new(),
            unconnected: AtomicBool::new(false),
            sent: Arc::clone(&pair.sent[side]),
        });
        loop {
            let mut sides = pair.sides.lock().unwrap_or_else(PoisonError::into_inner);
            if sides[side].closed {
                sides[side].closed = false;
                for side in sides.iter_mut() {
                    side.wake_input();
                    side.wake_output();
                }
                break;
            }
            drop(sides);
            std::thread::yield_now();
        }
        pair.hub.changed();
        end
    }
    /// Wakes the peer as this end shuts down or closes: a stream or packet
    /// socket, or a pipe, with no key (`unix_shutdown`, `pipe_release`).
    fn wake_peer(&self, sides: &mut [Side; 2]) {
        let peer = &mut sides[1 - self.side];
        if self.pair.kind == SOCK_DGRAM {
            peer.wake_input();
        } else {
            peer.wake_all();
        }
    }
    pub fn shutdown(&self, how: u64) -> Result<(), Errno> {
        if how > 2 {
            return Err(Errno::EINVAL);
        }
        let mut sides = self
            .pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // `unix_shutdown` wakes every waiter, whichever way it was.
        sides[self.side].wake_all();
        if how == 0 || how == 2 {
            sides[self.side].read_shutdown = true;
        }
        if how == 1 || how == 2 {
            sides[self.side].write_shutdown = true;
        }
        // `unix_shutdown` wakes a stream or packet peer whichever way it was
        // too, as the peer then cannot write.
        if how != 0 || self.pair.kind != SOCK_DGRAM {
            self.wake_peer(&mut sides);
        }
        // A stream or packet peer hangs up when both directions shut down in
        // one call, and has data (its end) when only writing does, as Linux's
        // `unix_shutdown`.
        let reason = match how {
            2 => Some(Reason::HangUp),
            1 => Some(Reason::In),
            _ => None,
        };
        let notice = reason
            .filter(|_| self.pair.kind != SOCK_DGRAM && !self.is_pipe())
            .map(|reason| Self::waking_notice(&mut sides, 1 - self.side, reason))
            .unwrap_or_default();
        drop(sides);
        self.pair.hub.changed();
        for notice in notice {
            notice.send();
        }
        Ok(())
    }
}
impl SocketPairEnd {
    /// Reads into `buf`; `message` is the form of recvmsg and recvfrom
    /// (`sock_recvmsg`), which an empty buffer does not end at once as read's
    /// does (Linux's `sock_read_iter`). With `peek` (`MSG_PEEK`) the data
    /// stays.
    pub(crate) fn receive(
        &self,
        buf: &mut [u8],
        message: bool,
        peek: bool,
    ) -> Result<Received, Errno> {
        self.receive_dontwait(buf, message, peek, false, usize::MAX)
    }
    /// [`Self::receive`], with `MSG_DONTWAIT` (`dontwait`), which a
    /// datagram socket's read tells apart from one that waits, into a
    /// buffer whose first `room` bytes can be copied out ([`Received`]).
    pub(crate) fn receive_dontwait(
        &self,
        buf: &mut [u8],
        message: bool,
        peek: bool,
        dontwait: bool,
        room: usize,
    ) -> Result<Received, Errno> {
        // An unconnected AF_UNIX socket reads nothing: a stream's
        // `unix_stream_read_generic` is EINVAL, a packet socket's
        // `unix_seqpacket_recvmsg` ENOTCONN.
        if self.unconnected.load(Ordering::SeqCst) {
            return Err(if self.pair.messages() {
                Errno(107)
            } else {
                Errno::EINVAL
            });
        }
        {
            let mut sides = self.lock_sides();
            let own = &mut sides[self.side];
            // A datagram or packet socket's error comes before its queue,
            // as `__skb_try_recv_datagram` takes it; a stream's only once
            // nothing is queued (`unix_stream_read_generic`).
            let queued = !own.bytes.is_empty() || !own.writes.is_empty();
            if (self.pair.messages() || !queued)
                && let Some(error) = own.error.take()
            {
                return Err(error);
            }
        }
        if buf.is_empty() && !message {
            return Ok(Received::default());
        }
        let result = if self.pair.messages() {
            self.read_message(buf, peek, dontwait, room)
        } else {
            self.read_stream(buf, peek, None, room)
        };
        self.after_read(peek, &result);
        result
    }
    /// [`Self::receive`] in a read that already took some of a stream
    /// (`SO_RCVLOWAT`, `MSG_WAITALL`): as Linux's `manage_oob` counts the
    /// whole call, it stops at the out-of-band mark rather than drop or pass
    /// it, and with `SO_PASSCRED` before data of other `credentials` than it
    /// read.
    fn receive_more(
        &self,
        buf: &mut [u8],
        credentials: &Ucred,
        room: usize,
    ) -> Result<Received, Errno> {
        let result = self.read_stream(buf, false, Some(credentials.clone()), room);
        self.after_read(false, &result);
        result
    }
    /// sendmsg's and sendto's `MSG_OOB`, EOPNOTSUPP: a datagram or packet
    /// socket refuses it `before` the address is checked, as Linux's
    /// `unix_dgram_sendmsg` after `__scm_send`, and a stream after it, only
    /// for an empty send; [`send_bytes`] sends a stream's last byte out of
    /// band.
    fn check_out_of_band_send(&self, flags: u64, before: bool, len: usize) -> Result<(), Errno> {
        if flags & MSG_OOB != 0 && self.pair.messages() == before && (before || len == 0) {
            return Err(Errno(95));
        }
        Ok(())
    }
    /// recvmsg's and recvfrom's `MSG_OOB`: only a stream has out-of-band
    /// data (EOPNOTSUPP on the other kinds).
    fn check_out_of_band(&self, flags: u64) -> Result<(), Errno> {
        if flags & MSG_OOB != 0 && self.pair.messages() {
            // `unix_seqpacket_recvmsg` looks for a connection first.
            let unconnected = self.unconnected.load(Ordering::SeqCst);
            return Err(Errno(if unconnected { 107 } else { 95 }));
        }
        Ok(())
    }
    /// `SIOCATMARK`: a stream's next write is its out-of-band byte, or the
    /// place `MSG_OOB` took it from; only a stream has one, and another
    /// type is `EOPNOTSUPP` (Linux master since d119775f2bad, as later 7.0
    /// releases; 7.0.0 answered 0).
    pub(crate) fn at_mark(&self) -> Result<bool, Errno> {
        if self.pair.messages() {
            return Err(Errno(95));
        }
        Ok(self
            .pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner)[self.side]
            .writes
            .front()
            .is_some_and(|write| write.piece != Piece::Data))
    }
    /// Whether `SO_OOBINLINE` reads the out-of-band byte with the data.
    fn out_of_band_inline(&self) -> bool {
        self.options
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .out_of_band_inline
    }
    /// `F_GETOWN`: who this end's signals go to.
    pub(crate) fn file_owner(&self) -> FileOwner {
        self.pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner)[self.side]
            .owner
            .clone()
    }
    /// `F_SETOWN` and `F_SETSIG`.
    pub(crate) fn set_file_owner(&self, owner: FileOwner) {
        self.pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner)[self.side]
            .owner = owner;
    }
    /// Who this end's out-of-band bytes reach (the peer's owner).
    fn peer_owner(&self) -> FileOwner {
        self.pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner)[1 - self.side]
            .owner
            .clone()
    }
    /// `F_SETFL` turning `O_ASYNC` on, with its registration, or off.
    pub(crate) fn set_async(&self, registration: Option<Registration>) {
        self.pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner)[self.side]
            .registration = registration;
    }
    fn is_pipe(&self) -> bool {
        self.pair.pipe.load(Ordering::SeqCst)
    }
    /// Whether this is an AF_UNIX stream's end, which sends in parts.
    pub(crate) fn sends_in_parts(&self) -> bool {
        !self.is_pipe() && !self.pair.messages()
    }
    /// The signals side `side` owes for `reason`: to its owner if it is
    /// open with `O_ASYNC`, and for a pipe to the owner of each description
    /// of it that is.
    fn notice(sides: &[Side; 2], side: usize, reason: Reason) -> Vec<Notice> {
        let side = &sides[side];
        if side.closed {
            return Vec::new();
        }
        let own = side.registration.clone().map(|to| (to, side.owner.clone()));
        // The descriptions' latest registration first, as `kill_fasync`.
        let mut descriptions: Vec<_> = side
            .descriptions
            .iter()
            .filter_map(|description| {
                let description = description.upgrade()?;
                let description = description.lock().unwrap_or_else(PoisonError::into_inner);
                Some((
                    description.since,
                    description.registration.clone()?,
                    description.owner.clone(),
                ))
            })
            .collect();
        descriptions.sort_by_key(|&(since, ..)| std::cmp::Reverse(since));
        own.into_iter()
            .chain(descriptions.into_iter().map(|(_, to, owner)| (to, owner)))
            .map(|(to, owner)| Notice { to, owner, reason })
            .collect()
    }
    /// The signal side `side` owes for data, its end or a hang-up, which
    /// ends a wait for data: none if a read of it waits ([`wait_data`]),
    /// whose wait this ends, as Linux's `SOCK_WAKE_WAITD`.
    fn waking_notice(sides: &mut [Side; 2], side: usize, reason: Reason) -> Vec<Notice> {
        if std::mem::take(&mut sides[side].waiting_data) {
            return Vec::new();
        }
        Self::notice(sides, side, reason)
    }
    /// Signals side `side` for `reason`, if it is open with `O_ASYNC`.
    fn notify(&self, side: usize, reason: Reason) {
        let sides = self
            .pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let notice = Self::notice(&sides, side, reason);
        drop(sides);
        for notice in notice {
            notice.send();
        }
    }
    /// After a socket read that took data (`peeked` leaves it): a send that
    /// found no room signals its end `POLL_OUT` once that end is writable,
    /// as `unix_write_space` with `unix_writable` (a pipe's reads signal in
    /// [`pipe_read_ended`]).
    fn after_read<T>(&self, peeked: bool, result: &Result<T, Errno>) {
        if peeked || result.is_err() || self.is_pipe() {
            return;
        }
        let peer = 1 - self.side;
        let mut sides = self
            .pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let room = self.pair.writable(peer);
        if !(sides[peer].no_space && room) {
            return;
        }
        sides[peer].no_space = false;
        let notice = Self::notice(&sides, peer, Reason::Out);
        drop(sides);
        for notice in notice {
            notice.send();
        }
    }
    /// recvmsg's and recvfrom's `MSG_OOB` on a stream, as Linux's
    /// `unix_stream_recv_urg`: the out-of-band byte, which `peek` leaves,
    /// EINVAL when there is none.
    fn receive_out_of_band(&self, buf: &mut [u8], peek: bool) -> Result<Received, Errno> {
        let result = self.take_out_of_band(buf, peek);
        self.after_read(peek, &result);
        result
    }
    fn take_out_of_band(&self, buf: &mut [u8], peek: bool) -> Result<Received, Errno> {
        // With SO_OOBINLINE the byte comes with the data, not on its own.
        if self.out_of_band_inline() {
            return Err(Errno::EINVAL);
        }
        let mut sides = self
            .pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let own = &mut sides[self.side];
        let index = own
            .writes
            .iter()
            .position(|write| write.piece == Piece::OutOfBand)
            .ok_or(Errno::EINVAL)?;
        let at: usize = own.writes.iter().take(index).map(|write| write.len).sum();
        let count = buf.len().min(1);
        if let (Some(byte), Some(&value)) = (buf.first_mut(), own.bytes.get(at)) {
            *byte = value;
        }
        if !peek {
            own.bytes.remove(at);
            if let Some(write) = own.writes.get_mut(index) {
                write.piece = Piece::Taken;
                write.len = 0;
            }
            sides[1 - self.side].wake_output();
            self.pair.hub.changed();
        }
        Ok(Received {
            count,
            length: 1,
            ..Received::default()
        })
    }
    /// SOCK_SEQPACKET and SOCK_DGRAM read: the next whole message,
    /// truncated to `buf`, with its descriptors. An empty buffer reaches
    /// here only from recvmsg or recvfrom, and discards the message. A
    /// `peek` leaves the message, and gives copies of its descriptors, as
    /// Linux's `scm_fp_dup`; from `SO_PEEK_OFF` it starts that far in,
    /// past whole messages, as `__skb_try_recv_from_queue`, and the length
    /// it gives is what is left of the message from there. A copy that
    /// would fault, `room` bytes into `buf`, takes the message all the same,
    /// but a peek that does moves `SO_PEEK_OFF` no further ([`Received`]).
    fn read_message(
        &self,
        buf: &mut [u8],
        peek: bool,
        dontwait: bool,
        room: usize,
    ) -> Result<Received, Errno> {
        let nonblocking = dontwait || self.flags() & NONBLOCK != 0;
        let mut sides = self
            .pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let eof = sides[self.side].read_shutdown
            || sides[1 - self.side].closed
            || sides[1 - self.side].write_shutdown;
        let datagram = self.pair.kind == SOCK_DGRAM;
        let own = &mut sides[self.side];
        let offset = usize::try_from(own.peek_offset).ok();
        let mut skip = offset.unwrap_or(0);
        let mut start = 0;
        let found = own.writes.iter().position(|message| {
            let past = offset.is_some() && skip >= message.len && (skip != 0 || message.peeked);
            if past {
                skip -= message.len;
                start += message.len;
            }
            !past
        });
        let timestamps = own.timestamps;
        if peek && let Some(message) = found.and_then(|index| own.writes.get_mut(index)) {
            message.peeked = true;
            let timestamp = self.timestamp(&mut message.sent, timestamps);
            let left = message.len - skip;
            let count = buf.len().min(left);
            copy_queued(&own.bytes, start + skip, &mut buf[..count]);
            let mut received = Received {
                count,
                truncated: count < left,
                passed: message.passed.clone(),
                length: left,
                credentials: message.credentials.clone(),
                timestamp,
                from: message.from.clone(),
                ..Received::default()
            };
            // A peek that faults moves SO_PEEK_OFF no further.
            if count > room {
                received.fault_at(room);
            } else {
                Self::peeked(own, count);
            }
            return Ok(received);
        }
        let message = if peek { None } else { own.writes.pop_front() };
        let Some(message) = message else {
            // A datagram socket has no end of file from its peer: only its
            // own SHUT_RD ends a blocking read, as __skb_wait_for_more_packets
            // stops waiting at RCV_SHUTDOWN with no error. A read that does
            // not wait (O_NONBLOCK or MSG_DONTWAIT: no timeout) still finds
            // nothing, EAGAIN from __skb_try_recv_datagram, which
            // unix_dgram_recvmsg turns into an end of file only for
            // SOCK_SEQPACKET.
            return if datagram {
                if own.read_shutdown && !nonblocking {
                    Ok(Received::default())
                } else {
                    Err(Errno::EAGAIN)
                }
            } else if eof {
                Ok(Received::default())
            } else {
                Err(Errno::EAGAIN)
            };
        };
        let mut message = message;
        let timestamp = self.timestamp(&mut message.sent, timestamps);
        let count = buf.len().min(message.len);
        copy_queued(&own.bytes, 0, &mut buf[..count]);
        own.bytes.drain(..message.len);
        Self::consumed(own, message.len);
        fit(&mut own.bytes);
        fit(&mut own.writes);
        sides[1 - self.side].wake_output();
        self.pair.hub.changed();
        let mut received = Received {
            count,
            truncated: count < message.len,
            passed: message.passed,
            length: message.len,
            credentials: message.credentials.clone(),
            timestamp,
            from: message.from,
            ..Received::default()
        };
        if count > room {
            received.fault_at(room);
        }
        Ok(received)
    }
    /// The timestamp a message read by an end that takes `timestamps`
    /// gets: when it was `sent`, or else now, which it then keeps for a
    /// later read, as Linux's `__sock_recv_timestamp`.
    fn timestamp(
        &self,
        sent: &mut Option<u64>,
        timestamps: Timestamps,
    ) -> Option<(u64, Timestamps)> {
        if !timestamps.on {
            return None;
        }
        if sent.is_none() {
            *sent = self.pair.now();
        }
        sent.map(|at| (at, timestamps))
    }
}
impl SocketPairEnd {
    /// SOCK_STREAM read. As Linux's `unix_stream_read_generic`, it goes on
    /// across writes but ends with the first one that passed descriptors,
    /// which come with its first bytes read; an empty buffer still takes
    /// them. With `SO_PASSCRED` it also ends before a write of other
    /// credentials than the first it reads, or than `after` for a call that
    /// already read some ([`Self::receive_more`]). A `peek` from
    /// `SO_PEEK_OFF` on leaves the data where it is. It ends before the
    /// write a copy into `buf` would fault in, `room` bytes into it
    /// ([`Received`]).
    fn read_stream(
        &self,
        buf: &mut [u8],
        peek: bool,
        after: Option<Ucred>,
        room: usize,
    ) -> Result<Received, Errno> {
        let inline = self.out_of_band_inline();
        let mut sides = self
            .pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let eof = sides[self.side].read_shutdown
            || sides[1 - self.side].closed
            || sides[1 - self.side].write_shutdown;
        let pipe = self.is_pipe();
        let full = if pipe {
            sides[self.side].pipe_bufs.len() >= self.pair.slots()
        } else {
            sides[self.side].bytes.len() >= self.pair.window()
        };
        let own = &mut sides[self.side];
        let glue = passes(own);
        let threads = own.pass_pidfd_thread;
        // Past what the call read, the mark ends it.
        let mark = |write: &Write| write.piece != Piece::Data;
        if after.is_some() && own.writes.front().is_some_and(mark) {
            return Ok(Received {
                at_mark: true,
                ..Received::default()
            });
        }
        // The empty places out-of-band bytes were taken from go first.
        let mut discarded = Passed::new();
        if !peek {
            while let Some(taken) = own.writes.pop_front_if(|write| write.piece == Piece::Taken) {
                discarded.extend(taken.passed);
            }
        }
        if own.bytes.is_empty() {
            // Those places may have been all that was left.
            if !pipe && !peek {
                fit(&mut own.bytes);
                fit(&mut own.writes);
            }
            drop(sides);
            return if eof {
                Ok(Received {
                    discarded,
                    ..Received::default()
                })
            } else {
                Err(Errno::EAGAIN)
            };
        }
        if peek {
            let skip = usize::try_from(own.peek_offset).unwrap_or(0);
            let received = Self::peek_stream(own, buf, skip, inline, glue, room);
            Self::peeked(own, received.count);
            return if received.count == 0
                && received.passed.is_empty()
                && !buf.is_empty()
                && !received.at_mark
                && !received.other_sender
                && !received.faulted
            {
                if eof {
                    Ok(Received::default())
                } else {
                    Err(Errno::EAGAIN)
                }
            } else {
                Ok(received)
            };
        }
        let mut received = Received {
            discarded,
            ..Received::default()
        };
        // A pipe's read ends at the end of a packet, whose unread rest
        // goes, as `anon_pipe_read`.
        let (limit, dropped) = if pipe {
            own.pipe_read_plan(buf.len())
        } else {
            (buf.len(), 0)
        };
        let buf = &mut buf[..limit];
        let mut credentials = after;
        let mut consumed_write = false;
        while let Some(front) = own.writes.front_mut() {
            // Stop before the mark; at it, drop the out-of-band byte and read
            // on, as Linux's manage_oob.
            if front.piece != Piece::Data && received.count != 0 {
                received.at_mark = true;
                break;
            }
            // SO_OOBINLINE: at the mark, the byte is read as data.
            if front.piece == Piece::OutOfBand && inline {
                front.piece = Piece::Data;
            }
            if front.piece != Piece::Data {
                let dropped = own.writes.pop_front().ok_or(Errno::EIO)?;
                own.bytes.drain(..dropped.len);
                received.discarded.extend(dropped.passed);
                consumed_write = true;
                continue;
            }
            // Writes of other credentials are not read together, as
            // Linux's unix_skb_scm_eq.
            match &credentials {
                Some(read) if glue && other_writer(threads, read, &front.credentials) => {
                    received.other_sender = true;
                    break;
                }
                Some(_) => {}
                None => {
                    credentials = Some(front.credentials.clone());
                    received.from.clone_from(&front.from);
                }
            }
            let count = front.len.min(buf.len() - received.count);
            // The queue holds every write's bytes; were it ever short, the
            // read would fail and not the emulator.
            if own.bytes.len() < count {
                return Err(Errno::EIO);
            }
            // A send the copy cannot finish stays whole, with its bytes up
            // to the fault written, as unix_stream_read_generic consumes a
            // chunk only once it is copied.
            if received.count + count > room {
                let part = room.saturating_sub(received.count);
                copy_queued(&own.bytes, 0, &mut buf[received.count..][..part]);
                received.fault = part;
                received.faulted = true;
                break;
            }
            copy_queued(&own.bytes, 0, &mut buf[received.count..][..count]);
            own.bytes.drain(..count);
            received.count += count;
            front.len -= count;
            let passed = !front.passed.is_empty();
            if passed {
                received.passed = std::mem::take(&mut front.passed);
            }
            if front.len == 0 {
                own.writes.pop_front();
                consumed_write = true;
            }
            if passed || received.count == buf.len() {
                break;
            }
        }
        if pipe {
            let own = &mut sides[self.side];
            own.bytes.drain(..dropped);
            let mut rest = dropped;
            while rest > 0
                && let Some(front) = own.writes.front_mut()
            {
                let n = front.len.min(rest);
                front.len -= n;
                rest -= n;
                if front.len == 0 {
                    own.writes.pop_front();
                    consumed_write = true;
                }
            }
            own.pipe_take(received.count + dropped);
        } else {
            let own = &mut sides[self.side];
            fit(&mut own.bytes);
            fit(&mut own.writes);
        }
        Self::consumed(&mut sides[self.side], received.count);
        if full || consumed_write {
            sides[1 - self.side].wake_output();
        }
        self.pair.hub.changed();
        received.length = received.count;
        received.credentials = credentials.unwrap_or_default();
        // Only an out-of-band byte was there, and it is gone.
        if received.count == 0
            && received.passed.is_empty()
            && !buf.is_empty()
            && !received.other_sender
            && !received.faulted
        {
            drop(sides);
            return if eof {
                Ok(received)
            } else {
                drop(received);
                Err(Errno::EAGAIN)
            };
        }
        Ok(received)
    }
    /// What a stream read from `skip` bytes on would take, left in `own`:
    /// it stops after a write that passed descriptors, giving copies of
    /// them, when it `glue`s before one of other credentials, and before
    /// the one a copy would fault in, `room` bytes into `buf`.
    fn peek_stream(
        own: &Side,
        buf: &mut [u8],
        mut skip: usize,
        inline: bool,
        glue: bool,
        room: usize,
    ) -> Received {
        let mut received = Received::default();
        let mut credentials = None;
        let mut start = 0;
        for write in &own.writes {
            let at = start;
            start += write.len;
            // A peek stops at the mark, as a read does, or passes over it.
            if write.piece != Piece::Data {
                if received.count != 0 {
                    received.at_mark = true;
                    break;
                }
                if !(inline && write.piece == Piece::OutOfBand) {
                    continue;
                }
            }
            if skip >= write.len {
                skip -= write.len;
                continue;
            }
            match &credentials {
                Some(read)
                    if glue && other_writer(own.pass_pidfd_thread, read, &write.credentials) =>
                {
                    received.other_sender = true;
                    break;
                }
                Some(_) => {}
                None => {
                    credentials = Some(write.credentials.clone());
                    received.from.clone_from(&write.from);
                }
            }
            let count = (write.len - skip).min(buf.len() - received.count);
            let from = at + skip;
            if received.count + count > room {
                let part = room.saturating_sub(received.count);
                copy_queued(&own.bytes, from, &mut buf[received.count..][..part]);
                received.fault = part;
                received.faulted = true;
                break;
            }
            copy_queued(&own.bytes, from, &mut buf[received.count..][..count]);
            received.count += count;
            skip = 0;
            if !write.passed.is_empty() {
                received.passed = write.passed.clone();
                break;
            }
            if received.count == buf.len() {
                break;
            }
        }
        received.length = received.count;
        received.credentials = credentials.unwrap_or_default();
        received
    }
    /// A peek of `count` bytes moves `SO_PEEK_OFF` on (`sk_peek_offset_fwd`).
    fn peeked(own: &mut Side, count: usize) {
        if own.peek_offset >= 0 {
            let count = i32::try_from(count).unwrap_or(i32::MAX);
            own.peek_offset = own.peek_offset.saturating_add(count);
        }
    }
    /// A read of `count` bytes, or of a message that long, moves
    /// `SO_PEEK_OFF` back, not below 0 (`sk_peek_offset_bwd`).
    fn consumed(own: &mut Side, count: usize) {
        if own.peek_offset >= 0 {
            let count = i32::try_from(count).unwrap_or(i32::MAX);
            own.peek_offset = own.peek_offset.saturating_sub(count).max(0);
        }
    }
    /// Takes the first `count` bytes of a pipe's `side` as they lie, with
    /// no read's packet ends ([`PipeEnd::take`]), and tells the writer.
    fn take_raw(&self, side: usize, count: usize) {
        let mut sides = self.lock_sides();
        Self::drop_front(&mut sides[side], count);
        sides[1 - side].wake_output();
        drop(sides);
        self.pair.hub.changed();
    }
    /// Takes the first `count` bytes of this pipe's read end, copied out by
    /// a read ([`PipeEnd::read_to`]), and tells the writer as one does.
    fn take_read(&self, count: usize) {
        let mut sides = self.lock_sides();
        let own = &mut sides[self.side];
        let full = own.pipe_bufs.len() >= self.pair.slots();
        if Self::drop_front(own, count) || full {
            let peer = &mut sides[1 - self.side];
            peer.wake_output();
        }
        drop(sides);
        self.pair.hub.changed();
    }
    /// Drops the first `count` bytes of a pipe's `own`; whether some write's
    /// last byte was among them.
    fn drop_front(own: &mut Side, count: usize) -> bool {
        let count = count.min(own.bytes.len());
        own.bytes.drain(..count);
        let mut rest = count;
        let mut ended = false;
        while rest > 0
            && let Some(front) = own.writes.front_mut()
        {
            let n = front.len.min(rest);
            front.len -= n;
            rest -= n;
            if front.len == 0 {
                own.writes.pop_front();
                ended = true;
            }
        }
        own.pipe_take(count);
        ended
    }
}
impl Drop for SocketPairEnd {
    fn drop(&mut self) {
        let mut sides = self
            .pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        sides[self.side].closed = true;
        let own = &sides[self.side];
        let resets = !own.reset_peer && own.holds_unread();
        if !self.is_pipe() && self.pair.kind != SOCK_DGRAM && resets {
            sides[1 - self.side].error = Some(Errno(104));
        }
        self.wake_peer(&mut sides);
        // The last writer of a pipe gives its reader `POLL_IN`, its last
        // reader the writer `POLL_OUT` (`pipe_release`); a stream or packet
        // socket's peer hangs up (`unix_release_sock`).
        let reason = if self.is_pipe() {
            Some(if sides[self.side].write_shutdown {
                Reason::Out
            } else {
                Reason::In
            })
        } else {
            (self.pair.kind != SOCK_DGRAM).then_some(Reason::HangUp)
        };
        let notice = reason
            .map(|reason| Self::waking_notice(&mut sides, 1 - self.side, reason))
            .unwrap_or_default();
        // Linux frees the receive queue with the socket, and closes the
        // descriptors in it. Closing one may end another socket, even this
        // pair's other end, so it happens after the lock is released.
        let passed: Vec<Passed> = sides[self.side]
            .writes
            .iter_mut()
            .map(|write| std::mem::take(&mut write.passed))
            .collect();
        // What its senders sent and it never read stops taking their send
        // buffers.
        let charges: Vec<Charge> = sides[self.side]
            .writes
            .iter_mut()
            .filter_map(|write| write.charge.take())
            .collect();
        // So does the memory of a socket's; a pipe's next reader finds what
        // its last one left.
        if !self.is_pipe() {
            sides[self.side].bytes = VecDeque::new();
            sides[self.side].writes = VecDeque::new();
        }
        drop(sides);
        self.pair.hub.changed();
        for notice in notice {
            notice.send();
        }
        drop(passed);
        drop(charges);
        // Linux looks for garbage as a socket goes (`unix_release_sock`).
        if !self.is_pipe() {
            collect_garbage();
        }
    }
}

/// The pairs whose queues have held sockets passed with `SCM_RIGHTS`,
/// where [`collect_garbage`] looks, as Linux's garbage collector keeps the
/// sockets in flight (`unix_inflight`).
static IN_FLIGHT: Mutex<Vec<Weak<Pair>>> = Mutex::new(Vec::new());
/// One collection at a time.
static COLLECTION: Mutex<()> = Mutex::new(());
thread_local! {
    /// This thread is collecting: the sockets it closes start none.
    static COLLECTING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// This thread's last datagram found no room in its sender's send
    /// buffer: the send's own answer, which no other thread's send on the
    /// socket changes.
    static NO_ROOM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// Whether this thread's datagram or packet send on `file` just found no
/// room in its send buffer, rather than a full queue at the receiver.
pub(crate) fn out_of_room(file: &Arc<dyn FileHandle>) -> bool {
    NO_ROOM.replace(false) && socket_end(file).is_some()
}
/// Whether socket `file` still has too little room to wake a sender that
/// found none: Linux's `unix_write_space` wakes a sender in
/// `sock_alloc_send_pskb` only once it is writable. An end to its sending or
/// a pending error wakes it too (`sock_wait_for_wmem`).
pub(crate) fn sleeps_for_room(file: &Arc<dyn FileHandle>) -> bool {
    socket_end(file).is_some_and(|end| {
        !end.writable() && end.shutdown_mask(true) & 2 == 0 && {
            let sides = end.lock_sides();
            sides[end.side].error.is_none()
        }
    })
}
/// What ends a send that waited for room in `file` as it wakes, before it
/// looks for room again (`sock_alloc_send_pskb`): the pending error, which
/// goes with this, or `EPIPE` once its sending has ended.
pub(crate) fn error_on_waking(file: &Arc<dyn FileHandle>) -> Option<Errno> {
    let end = socket_end(file)?;
    let ended = || (end.shutdown_mask(true) & 2 != 0).then_some(Errno::EPIPE);
    end.take_error().or_else(ended)
}
/// Whether `file` is an end of a pipe.
pub(crate) fn is_pipe(file: &Arc<dyn FileHandle>) -> bool {
    file.as_any().is_some_and(|any| any.is::<PipeEnd>())
}
/// `file` as a socket's end, not a pipe's.
fn socket_end(file: &Arc<dyn FileHandle>) -> Option<&SocketPairEnd> {
    file.as_any()?
        .downcast_ref::<SocketPairEnd>()
        .filter(|end| !end.is_pipe())
}
/// A socket end, by its pair and side.
type EndId = (usize, usize);
impl SocketPairEnd {
    fn id(&self) -> EndId {
        (Arc::as_ptr(&self.pair) as usize, self.side)
    }
}
/// `pair` now holds a socket passed to one of its ends.
fn in_flight(pair: &Arc<Pair>) {
    let mut pairs = IN_FLIGHT.lock().unwrap_or_else(PoisonError::into_inner);
    if !pairs
        .iter()
        .any(|known| std::ptr::eq(known.as_ptr(), Arc::as_ptr(pair)))
    {
        pairs.push(Arc::downgrade(pair));
    }
}
/// Closes the sockets only unread messages hold, as Linux's `unix_gc`: a
/// socket in flight that no descriptor, nor anything else, holds but the
/// queues of sockets that are themselves such garbage. Their queues go,
/// with every descriptor in them, which closes the garbage and what else
/// only those messages held.
fn collect_garbage() {
    if COLLECTING.get() {
        return;
    }
    let one = COLLECTION.lock().unwrap_or_else(PoisonError::into_inner);
    let _collecting = Collecting::start();
    let pairs: Vec<Arc<Pair>> = {
        let mut known = IN_FLIGHT.lock().unwrap_or_else(PoisonError::into_inner);
        known.retain(|pair| pair.strong_count() > 0);
        known.iter().filter_map(Weak::upgrade).collect()
    };
    // Each socket in flight, with its holds and how many of them are in
    // queues, and the sockets each end's queue holds. The pairs are read
    // one at a time, so a socket's holds are the most seen at any of its
    // copies: a send that adds a copy while a descriptor holds the socket
    // adds a hold with it, which that copy's count sees.
    let mut held: BTreeMap<EndId, (usize, usize)> = BTreeMap::new();
    let mut queues: BTreeMap<EndId, Vec<EndId>> = BTreeMap::new();
    // The sockets in flight, looked at once their holds are all counted,
    // which a strong reference taken here would add to.
    let mut sockets: BTreeMap<EndId, Weak<dyn FileHandle>> = BTreeMap::new();
    for pair in &pairs {
        let sides = pair.sides.lock().unwrap_or_else(PoisonError::into_inner);
        for (side, own) in sides.iter().enumerate() {
            let queue = (Arc::as_ptr(pair) as usize, side);
            for descriptor in own.writes.iter().flat_map(|write| &write.passed) {
                if let Some(end) = socket_end(&descriptor.file) {
                    let entry = held.entry(end.id()).or_default();
                    entry.0 = entry.0.max(Arc::strong_count(&descriptor.file));
                    entry.1 += 1;
                    queues.entry(queue).or_default().push(end.id());
                    sockets
                        .entry(end.id())
                        .or_insert_with(|| Arc::downgrade(&descriptor.file));
                }
            }
        }
    }
    // A listener in flight holds what its connections not yet accepted
    // hold, as Linux's `unix_edge_successor` counts an embryo's
    // descriptors as its listener's: their queues are the listener's, and
    // go with it.
    let mut pending: BTreeMap<EndId, Vec<Arc<SocketPairEnd>>> = BTreeMap::new();
    for (id, file) in sockets {
        let Some(listener) = file
            .upgrade()
            .and_then(|file| socket_end(&file).and_then(SocketPairEnd::unix))
        else {
            continue;
        };
        let children = listener.pending();
        for child in &children {
            let held = queues.remove(&child.id()).unwrap_or_default();
            queues.entry(id).or_default().extend(held);
        }
        pending.insert(id, children);
    }
    // What a descriptor, or an end that is not garbage, reaches is alive.
    let candidate = |id: &EndId| held.get(id).is_some_and(|(all, queued)| all == queued);
    let mut alive: BTreeSet<EndId> = BTreeSet::new();
    let mut reached: Vec<EndId> = queues.keys().copied().filter(|id| !candidate(id)).collect();
    while let Some(id) = reached.pop() {
        for &child in queues.get(&id).into_iter().flatten() {
            if candidate(&child) && alive.insert(child) {
                reached.push(child);
            }
        }
    }
    let garbage = |id: &EndId| candidate(id) && !alive.contains(id);
    // A queue goes whole, before its socket closes, which so leaves nothing
    // unread: its peer hangs up with no `ECONNRESET`.
    let empty = |own: &mut Side| {
        own.bytes = VecDeque::new();
        std::mem::take(&mut own.writes)
    };
    let mut purged = Vec::new();
    for pair in &pairs {
        let mut sides = pair.sides.lock().unwrap_or_else(PoisonError::into_inner);
        for (side, own) in sides.iter_mut().enumerate() {
            let id = (Arc::as_ptr(pair) as usize, side);
            if garbage(&id) {
                purged.push(empty(own));
            }
        }
    }
    for (id, children) in &pending {
        if garbage(id) {
            for child in children {
                let mut sides = child.lock_sides();
                purged.push(empty(&mut sides[child.side]));
            }
        }
    }
    // A pair whose queues no longer hold a socket leaves the registry, so
    // that what each release looks through stays what is in flight.
    IN_FLIGHT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .retain(|known| known.upgrade().is_some_and(|pair| holds_sockets(&pair)));
    drop(pairs);
    // The descriptors close outside the collection, whose lock a release on
    // another thread waits for while it may hold locks they take.
    drop(one);
    drop(purged);
}
/// Whether a queue of `pair` holds a socket's descriptor.
fn holds_sockets(pair: &Pair) -> bool {
    let sides = pair.sides.lock().unwrap_or_else(PoisonError::into_inner);
    sides
        .iter()
        .flat_map(|own| &own.writes)
        .flat_map(|write| &write.passed)
        .any(|descriptor| socket_end(&descriptor.file).is_some())
}
/// This thread's collection, which ends, even by a panic, with this.
struct Collecting;
impl Collecting {
    fn start() -> Self {
        COLLECTING.set(true);
        Self
    }
}
impl Drop for Collecting {
    fn drop(&mut self) {
        COLLECTING.set(false);
    }
}
impl SocketPairEnd {
    /// Has `waiter` hear of this end's first wake-ups for `ways`
    /// ([`FileHandle::watch_wakes`]).
    pub(crate) fn watch_ways(&self, waiter: &Arc<paludarium_host::FirstWakes>, ways: u32) {
        self.sent.watchers.add_ways(waiter, ways);
    }
}
impl FileHandle for SocketPairEnd {
    fn with_xattrs(&self, f: &mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno> {
        self.xattrs.with(f)
    }
    fn watch_wakes(&self, waiter: &Arc<paludarium_host::FirstWakes>) -> bool {
        self.watch_ways(waiter, wake_key::ALL);
        true
    }
    /// Bytes, shutdowns, errors and the peer's close wake; room in the send
    /// buffer, as what was sent goes or `SO_SNDBUF` changes, is a look. A
    /// datagram end's room depends on another socket's queue too
    /// ([`crate::unix::UnixSocket`]), which does not tell this one.
    fn tells_every_change(&self) -> bool {
        self.pair.kind != SOCK_DGRAM
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        let sides = self
            .pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let own = &sides[self.side];
        let peer = &sides[1 - self.side];
        // An empty message is readable too, and so is the empty place a
        // stream's out-of-band byte was taken from.
        let readable = !own.bytes.is_empty() || !own.writes.is_empty();
        let urgent = own
            .writes
            .iter()
            .any(|write| write.piece == Piece::OutOfBand);
        // An error of a datagram or packet socket is urgent too with
        // `SO_SELECT_ERR_QUEUE` (`unix_dgram_poll`).
        let error = match own.error {
            Some(_) if self.pair.messages() && self.error_is_urgent() => 0x8 | PRI,
            Some(_) => 0x8,
            None => 0,
        };
        if self.pair.kind == SOCK_DGRAM {
            // Only this side's own shutdowns show; a closed peer does not.
            let shut = (u32::from(own.read_shutdown) * (INPUT | 0x2000))
                | (u32::from(own.read_shutdown && own.write_shutdown) * 0x10);
            let writable = self.writable();
            let mask =
                (u32::from(writable) * ROOM_BAND) | (u32::from(readable) * INPUT) | error | shut;
            return Ok((mask, own.input_epoch, own.output_epoch));
        }
        let eof = own.read_shutdown || peer.closed || peer.write_shutdown;
        // A socket is writable as a datagram one is (unix_writable); a
        // pipe while its capacity has room, whether or not it has a reader.
        let writable = if self.is_pipe() {
            peer.pipe_bufs.len() < self.pair.slots()
        } else {
            self.writable()
        };
        // A pipe's writer finds no reader (`pipe_poll`): only that end is
        // shut for reading.
        let unread = self.is_pipe() && own.read_shutdown && peer.closed;
        // A shutdown of the peer shuts the other way here (`unix_shutdown`):
        // an end shut both ways is hung up (`unix_poll`).
        let hung_up = !self.is_pipe()
            && (own.read_shutdown || peer.write_shutdown)
            && (own.write_shutdown || peer.read_shutdown);
        let mask = error
            | (u32::from(unread) * 0x8)
            | (u32::from(writable) * if self.is_pipe() { ROOM } else { ROOM_BAND })
            | (u32::from(readable || eof) * INPUT)
            | (u32::from(urgent) * PRI)
            | (u32::from(hung_up) * 0x10)
            | if peer.closed {
                0x2010
            } else if peer.write_shutdown || own.read_shutdown && !self.is_pipe() {
                0x2000
            } else {
                0
            };
        Ok((mask, own.input_epoch, own.output_epoch))
    }
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        // Descriptors that come to a plain read are closed, as Linux does.
        self.receive(buf, false, false)
            .map(|received| received.count)
    }
    /// A write with no sending process known, as a pipe's; the write
    /// syscalls send through [`Self::send`] with theirs.
    fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        self.send(buf, &mut Passed::new(), &Sender::default())
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::ESPIPE)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(self.attributes.stat(self.inode))
    }
    /// `sockfs_setattr`, through `simple_setattr`.
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.attributes.set_mode(mode);
        Ok(())
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        self.attributes.set_owner(uid, gid);
        Ok(())
    }
    fn set_times(&self, _: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        self.attributes.set_times(mtime);
        Ok(())
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.flags.load(Ordering::SeqCst)
    }
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        crate::files::keep_setfl(&self.flags, flags);
        Ok(())
    }
}
impl SocketPairEnd {
    /// Writes `buf` from `sender`, taking `passed` with the first bytes that
    /// go; what is left in it went nowhere (a stream write of no bytes
    /// passes nothing, as on Linux), and the caller closes it after the lock
    /// is released.
    pub(crate) fn send(
        &self,
        buf: &[u8],
        passed: &mut Passed,
        sender: &Sender,
    ) -> Result<usize, Errno> {
        self.send_to(None, buf, passed, sender)
    }
    /// [`Self::send`], to the AF_UNIX datagram socket `to` an address named.
    /// A datagram socket that `socket` made sends there or to the socket it
    /// is connected to ([`Self::send_datagram`]).
    pub(crate) fn send_to(
        &self,
        to: Option<&Arc<crate::unix::UnixSocket>>,
        buf: &[u8],
        passed: &mut Passed,
        sender: &Sender,
    ) -> Result<usize, Errno> {
        self.send_copied(to, buf, passed, sender, false)
    }
    /// [`Self::send_to`] of the bytes a stream's copy-in took before the
    /// page that faults, when `faulted`: as Linux's `unix_stream_sendmsg`
    /// copies each part in as it sends it, the parts before the one the
    /// fault is in go, and with none of them the send is EFAULT.
    pub(crate) fn send_copied(
        &self,
        to: Option<&Arc<crate::unix::UnixSocket>>,
        buf: &[u8],
        passed: &mut Passed,
        sender: &Sender,
        faulted: bool,
    ) -> Result<usize, Errno> {
        if self.unconnected.load(Ordering::SeqCst) {
            return Err(Errno(107));
        }
        if self.pair.kind == SOCK_DGRAM && (to.is_some() || self.unix().is_some()) {
            let result = self.send_datagram(to, buf, passed, sender);
            if result == Err(Errno::EAGAIN) {
                let mut sides = self.lock_sides();
                let own = &mut sides[self.side];
                own.no_space |= own.registration.is_some();
            }
            return result;
        }
        let part = self.part_size();
        let sockets = passed.iter().any(|d| socket_end(&d.file).is_some());
        let before = passed.len();
        let result = self.send_data(buf, passed, sender, part, faulted);
        if sockets && passed.len() < before {
            in_flight(&self.pair);
        }
        match result {
            // The peer has data (a message may be empty), as Linux's
            // `sk_data_ready` tells it for each part, but not for the first
            // when a read waited, which that part wakes.
            Ok((count, waited)) if count != 0 || self.pair.messages() => {
                for _ in usize::from(waited)..count.div_ceil(part).max(1) {
                    self.notify(1 - self.side, Reason::In);
                }
            }
            // Only while `O_ASYNC` is on, as Linux's `sk_set_bit`.
            Err(e) if e == Errno::EAGAIN => {
                let mut sides = self.lock_sides();
                let own = &mut sides[self.side];
                own.no_space |= own.registration.is_some();
            }
            _ => {}
        }
        result.map(|(count, _)| count)
    }
    /// A datagram to `to`, or else to the socket this end's is connected to,
    /// as Linux's `unix_dgram_sendmsg`: its first checks
    /// ([`Self::check_datagram_send`]); then, with no address, the peer
    /// ([`crate::unix::UnixSocket::peer`]), and that socket's checks
    /// ([`crate::unix::UnixSocket::receive_datagram`]).
    fn send_datagram(
        &self,
        to: Option<&Arc<crate::unix::UnixSocket>>,
        buf: &[u8],
        passed: &mut Passed,
        sender: &Sender,
    ) -> Result<usize, Errno> {
        self.check_datagram_send(buf.len())?;
        // sock_alloc_send_pskb: no room while what this end has sent and
        // that waits takes the whole send buffer, which a blocking send
        // waits for. Linux looks for room before it looks for the peer,
        // so an unconnected socket with none is EAGAIN, not ENOTCONN.
        self.room(buf.len())?;
        let to = match (to, self.unix()) {
            (Some(to), _) => Arc::clone(to),
            (None, Some(own)) => own.peer()?,
            (None, None) => return Err(Errno(107)),
        };
        to.receive_datagram(self, buf, passed, sender)
    }
    /// What a datagram of `len` bytes checks before its data is copied and
    /// where it goes is looked up, as Linux's `unix_dgram_sendmsg`: a socket
    /// that passes credentials is autobound, then the size (`EMSGSIZE`) and
    /// this end's shutdown (`EPIPE`, as `sock_alloc_send_pskb` finds it),
    /// and with room for it that its head is not larger than any
    /// (`ENOBUFS`); a send that waits for the room finds that in
    /// [`Self::room`].
    /// A packet socket's send, which `unix_seqpacket_sendmsg` hands to it
    /// once the socket is connected ([`Self::check_packet_send`]), finds the
    /// shutdown in its peer's too ([`Self::ended`]).
    pub(crate) fn check_datagram_send(&self, len: usize) -> Result<(), Errno> {
        let packet = self.pair.kind == SOCK_SEQPACKET;
        if !packet && self.pair.kind != SOCK_DGRAM {
            return Ok(());
        }
        self.check_packet_send()?;
        if let Some(own) = self.unix()
            && self.passes_any()
        {
            own.autobind()?;
        }
        if len > self.max_datagram() {
            return Err(Errno(90)); // EMSGSIZE
        }
        if let Some(error) = self.take_error() {
            return Err(error);
        }
        let sides = self.lock_sides();
        if sides[self.side].write_shutdown || packet && self.ended(&sides) {
            return Err(Errno(32));
        }
        // Before its memory and where it goes.
        if self.sent.now() < self.send_buffer() {
            return head_fits(len);
        }
        Ok(())
    }
    /// Whether the send buffer has room for a datagram or packet of `len`
    /// bytes, `EAGAIN` without, and then whether a head can hold it.
    fn room(&self, len: usize) -> Result<(), Errno> {
        let full = self.sent.now() >= self.send_buffer();
        NO_ROOM.set(full);
        if full {
            return Err(Errno::EAGAIN);
        }
        head_fits(len)
    }
    /// Whether the peer's close or its shutdown of reading ended this packet
    /// socket's sending, as `unix_release_sock` and `unix_shutdown` give the
    /// peer `SEND_SHUTDOWN`.
    fn ended(&self, sides: &[Side; 2]) -> bool {
        let peer = &sides[1 - self.side];
        peer.closed || peer.read_shutdown
    }
    /// What `unix_seqpacket_sendmsg` checks of a packet socket before all
    /// else of a send: its pending error, and that it is connected.
    fn check_packet_send(&self) -> Result<(), Errno> {
        if self.pair.kind != SOCK_SEQPACKET {
            return Ok(());
        }
        if let Some(error) = self.take_error() {
            return Err(error);
        }
        if self.unconnected.load(Ordering::SeqCst) {
            return Err(Errno(107));
        }
        Ok(())
    }
    /// Whether the send buffer has room for a send of `len` bytes, `EAGAIN`
    /// without, once nothing else refuses it ([`before_memory`]).
    fn check_room(&self, len: usize) -> Result<(), Errno> {
        self.check_datagram_send(0)?;
        if self.pair.kind == SOCK_STREAM {
            if self.unconnected.load(Ordering::SeqCst) {
                return Err(Errno(107));
            }
            if self.shutdown_mask(true) & 2 != 0 {
                return Err(Errno::EPIPE);
            }
        }
        // A stream goes in parts, whose heads are small.
        let result = self.room(if self.pair.messages() { len } else { 0 });
        if result != Err(Errno::EAGAIN) {
            return result;
        }
        let mut sides = self.lock_sides();
        let own = &mut sides[self.side];
        own.no_space |= own.registration.is_some();
        Err(Errno::EAGAIN)
    }
    /// `SO_SELECT_ERR_QUEUE`.
    fn error_is_urgent(&self) -> bool {
        self.options
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .error_is_urgent
    }
    /// The pending error, which goes with this (`sock_error`).
    pub(crate) fn take_error(&self) -> Option<Errno> {
        self.lock_sides()[self.side].error.take()
    }
    /// Makes `error` this end's pending error without reporting it, as
    /// `do_recvmmsg` writes `sk_err`: no wake, and no `POLL_ERR`.
    pub(crate) fn store_error(&self, error: Errno) {
        self.lock_sides()[self.side].error = Some(error);
    }
    /// Gives this end the pending `error`, as Linux's `sk_error_report`:
    /// `POLLERR`, and `POLL_ERR` with `O_ASYNC`.
    pub(crate) fn set_error(&self, error: Errno) {
        let notice = {
            let mut sides = self.lock_sides();
            let own = &mut sides[self.side];
            own.error = Some(error);
            own.wake_all();
            Self::notice(&sides, self.side, Reason::Error)
        };
        self.pair.hub.changed();
        for notice in notice {
            notice.send();
        }
    }
    /// Drops what waits on this end, as `skb_queue_purge` does when Linux's
    /// `unix_dgram_disconnected` disconnects a datagram socket; the
    /// descriptors it held, for the caller to close outside the lock, or
    /// `None` when nothing waited.
    pub(crate) fn purge(&self) -> Option<Vec<Passed>> {
        let mut sides = self.lock_sides();
        let purged = Self::take_queue(&mut sides[self.side])?;
        drop(sides);
        // A send that waits for room may now find it.
        self.pair.hub.changed();
        Some(purged)
    }
    /// Empties `own`'s queue, if anything waits there.
    fn take_queue(own: &mut Side) -> Option<Vec<Passed>> {
        if own.writes.is_empty() {
            return None;
        }
        own.bytes = VecDeque::new();
        own.pipe_bufs.clear();
        own.wake_input();
        own.wake_output();
        Some(
            std::mem::take(&mut own.writes)
                .into_iter()
                .map(|write| write.passed)
                .collect(),
        )
    }
    /// A datagram `sender` sent joins this end's queue, unless reading is
    /// shut down (`EPIPE`), it passes descriptors this end refuses
    /// (`SO_PASSRIGHTS`, `EPERM`), more than `limit` messages wait, or the
    /// bytes waiting leave no room for it (`EAGAIN`). Of `buf`, the first
    /// `keep` bytes join, which this end's filter left
    /// ([`Self::filtered`]); the sender is charged for all of them, as a
    /// trimmed `sk_buff` keeps its `truesize`.
    pub(crate) fn enqueue(
        &self,
        sender: &SocketPairEnd,
        buf: &[u8],
        keep: usize,
        passed: &mut Passed,
        from: &Sender,
        limit: Option<usize>,
    ) -> Result<usize, Errno> {
        let charge = truesize(buf.len());
        let (whole, buf) = (buf.len(), &buf[..keep.min(buf.len())]);
        let address = sender.unix().map(|socket| socket.address());
        // As Linux's unix_maybe_add_creds: either socket passing them.
        let sender_passes = sender.passes_any();
        let sockets = passed.iter().any(|d| socket_end(&d.file).is_some());
        let mut sides = self.lock_sides();
        let own = &mut sides[self.side];
        if own.read_shutdown {
            return Err(Errno(32));
        }
        if !passed.is_empty() && own.refuses_rights {
            return Err(Errno::EPERM);
        }
        // Only the queue's length bounds it, not its bytes: the sender's
        // send buffer does (`check_datagram_send`).
        if limit.is_some_and(|limit| own.writes.len() > limit) {
            return Err(Errno::EAGAIN);
        }
        let credentials = from.credentials(sender_passes || passes(own));
        // First what the memory limit has room for.
        let taken = sender.charge(charge)?;
        own.bytes
            .try_reserve(buf.len())
            .map_err(|_| Errno::ENOMEM)?;
        own.writes.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        own.wake_input();
        own.bytes.extend(buf);
        own.writes.push_back(Write {
            len: buf.len(),
            passed: std::mem::take(passed),
            piece: Piece::Data,
            credentials,
            peeked: false,
            sent: self.pair.sent_at(own),
            from: address,
            charge: Some(taken),
        });
        drop(sides);
        if sockets {
            in_flight(&self.pair);
        }
        self.pair.hub.changed();
        self.notify(self.side, Reason::In);
        Ok(whole)
    }
    /// `sk_filter` of a message `sender` sends to this end: the bytes of
    /// `buf` its filter keeps, all of them with none attached, or `None`
    /// when it drops the message.
    pub(crate) fn filtered(&self, buf: &[u8], sender: &Sender) -> Option<usize> {
        let filter = self.lock_sides()[self.side].filtering.filter.clone();
        self.pair.filter(filter, buf, sender)
    }
    /// The most bytes a stream write puts in one part, as Linux's
    /// `unix_stream_sendmsg` sizes its buffers: half the send buffer less 64
    /// bytes, and at most [`MAX_PART`]. A pipe's write is one part.
    fn part_size(&self) -> usize {
        if self.is_pipe() || self.pair.messages() {
            return usize::MAX;
        }
        let send_buffer = self
            .options
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send_buffer;
        usize::try_from(send_buffer / 2 - 64)
            .unwrap_or(1)
            .clamp(1, MAX_PART)
    }
    /// Sends `buf`, a stream's in parts of at most `part` bytes, the
    /// descriptors with the first, as Linux's `unix_stream_sendmsg` does;
    /// with the count, whether a read of the stream waited, which the send
    /// ends ([`wait_data`]). A stream's `buf` that is `faulted` ends with
    /// the bytes copied of the part the fault is in, which does not go.
    fn send_data(
        &self,
        buf: &[u8],
        passed: &mut Passed,
        sender: &Sender,
        part: usize,
        faulted: bool,
    ) -> Result<(usize, bool), Errno> {
        let from = self.unix().map(|socket| socket.address());
        let mut sides = self
            .pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // As Linux's unix_maybe_add_creds, as the write is sent.
        let credentials = sender.credentials(carries(&sides, self.side));
        // Every guest datagram socket is an AF_UNIX socket's, which sends
        // through `send_datagram`: only the bare pairs of unit tests come
        // here with a datagram.
        if self.pair.kind == SOCK_DGRAM {
            // unix_dgram_sendmsg's order: the size, this side's shutdown and
            // send buffer, then the peer.
            let [own, peer] = if self.side == 0 {
                let [a, b] = &mut *sides;
                [a, b]
            } else {
                let [a, b] = &mut *sides;
                [b, a]
            };
            if buf.len() > MAX_MESSAGE {
                return Err(Errno(90)); // EMSGSIZE
            }
            if own.write_shutdown {
                return Err(Errno(32));
            }
            // A closed peer's receive queue is freed with it.
            if !peer.closed && self.pair.window().saturating_sub(peer.bytes.len()) < buf.len() {
                return Err(Errno::EAGAIN);
            }
            if own.disconnected {
                return Err(Errno(107)); // ENOTCONN
            }
            if peer.closed {
                own.disconnected = true;
                // unix_dgram_disconnected: what this end has not read goes,
                // closed outside the lock.
                let purged = Self::take_queue(own);
                drop(sides);
                self.pair.hub.changed();
                drop(purged);
                return Err(Errno(111)); // ECONNREFUSED
            }
            if peer.read_shutdown {
                return Err(Errno(32));
            }
            peer.bytes
                .try_reserve(buf.len())
                .map_err(|_| Errno::ENOMEM)?;
            peer.writes.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
            peer.wake_input();
            peer.bytes.extend(buf);
            peer.writes.push_back(Write {
                len: buf.len(),
                passed: std::mem::take(passed),
                piece: Piece::Data,
                credentials,
                peeked: false,
                sent: self.pair.sent_at(peer),
                from: from.clone(),
                charge: None,
            });
            self.pair.hub.changed();
            return Ok((buf.len(), false));
        }
        // A packet socket sends as Linux's unix_dgram_sendmsg does for
        // unix_seqpacket_sendmsg: first the size, against its own send
        // buffer less 32 bytes (EMSGSIZE).
        if self.pair.messages() && buf.len() > self.max_datagram() {
            return Err(Errno(90));
        }
        if self.pair.messages() {
            // sock_alloc_send_pskb: this side's shutdown, then its send
            // buffer. The peer's shutdown of reading and its close are this
            // side's shutdown of writing too, as unix_shutdown and
            // unix_release_sock give a packet socket's peer SEND_SHUTDOWN.
            // A message goes whole or not at all, and an empty one is a
            // message too. It takes of the sender's send buffer what a
            // datagram does, which bounds it, not the peer's unread bytes.
            if sides[self.side].write_shutdown || self.ended(&sides) {
                return Err(Errno(32));
            }
            self.room(buf.len())?;
            // sk_filter: a message it drops is sent as far as the sender
            // knows, and one it trims keeps the bytes it says. It runs
            // outside the lock, after which the peer is checked again, as
            // unix_dgram_sendmsg checks `other` once it holds its lock.
            let filter = sides[1 - self.side].filtering.filter.clone();
            let mut keep = buf.len();
            if filter.is_some() {
                drop(sides);
                // A dropped message wakes nobody: given as though a read
                // waited, so that the caller sends no notice for it.
                let Some(kept) = self.pair.filter(filter, buf, sender) else {
                    return Ok((buf.len(), true));
                };
                keep = kept;
                sides = self
                    .pair
                    .sides
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
            }
            if sides[1 - self.side].closed || sides[1 - self.side].read_shutdown {
                return Err(Errno(32));
            }
            let peer = &mut sides[1 - self.side];
            // As unix_dgram_sendmsg, past the peer's shutdown.
            if !passed.is_empty() && peer.refuses_rights {
                return Err(Errno::EPERM);
            }
            let kept = &buf[..keep];
            // A trimmed sk_buff keeps its truesize.
            let taken = self.charge(truesize(buf.len()))?;
            peer.bytes
                .try_reserve(kept.len())
                .map_err(|_| Errno::ENOMEM)?;
            peer.writes.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
            peer.wake_input();
            peer.bytes.extend(kept);
            peer.writes.push_back(Write {
                len: kept.len(),
                passed: std::mem::take(passed),
                piece: Piece::Data,
                credentials,
                peeked: false,
                sent: self.pair.sent_at(peer),
                from: from.clone(),
                charge: Some(taken),
            });
            self.pair.hub.changed();
            return Ok((buf.len(), false));
        }
        // The whole parts before the one the copy faults in.
        let whole = if faulted {
            buf.len() / part * part
        } else {
            buf.len()
        };
        // A peer that closed or shut its reading down shut this end's
        // sending down, which unix_stream_sendmsg checks before any copy.
        if sides[self.side].write_shutdown
            || sides[1 - self.side].closed
            || sides[1 - self.side].read_shutdown
        {
            return Err(Errno(32));
        }
        // A first part that faults ends the send once it has room, as any
        // part waits for room before it is copied in.
        if whole == 0 && faulted {
            if self.sent.now() < self.send_buffer() {
                return Err(Errno::EFAULT);
            }
            NO_ROOM.set(true);
            return Err(Errno::EAGAIN);
        }
        let buf = &buf[..whole];
        let peer = &mut sides[1 - self.side];
        // A pipe takes what its capacity has room for. A stream socket
        // sends part by part while its send buffer has room, as Linux's
        // unix_stream_sendmsg, each part charged to it; the peer's unread
        // bytes bound nothing.
        let pipe = self.is_pipe();
        // A pipe's bytes go into its buffers as Linux places them
        // ([`PipeLayout`]): as many as its free buffers take.
        let mut placed = None;
        let count = if pipe {
            let layout = PIPE_LAYOUT
                .take()
                .unwrap_or(PipeLayout::Write { packet: false });
            let (merged, new) = peer.pipe_plan(&layout, buf.len(), self.pair.slots());
            let count = merged + new.iter().map(|b| b.len).sum::<usize>();
            placed = Some((merged, new));
            count
        } else {
            let (mut count, mut charged) = (0, self.sent.now());
            for chunk in buf.chunks(part) {
                if charged >= self.send_buffer() {
                    break;
                }
                charged += stream_truesize(chunk.len());
                count += chunk.len();
            }
            count
        };
        NO_ROOM.set(!pipe && count == 0 && !buf.is_empty());
        if count == 0 && !buf.is_empty() {
            return Err(Errno::EAGAIN);
        }
        // The first part, which takes the descriptors, finds the peer
        // refusing them (unix_stream_sendmsg); no bytes, no part.
        if count > 0 && !passed.is_empty() && peer.refuses_rights {
            return Err(Errno::EPERM);
        }
        // A pipe's all at once; a socket's parts as each is charged.
        if pipe {
            peer.bytes.try_reserve(count).map_err(|_| Errno::ENOMEM)?;
            peer.writes
                .try_reserve(count.div_ceil(part))
                .map_err(|_| Errno::ENOMEM)?;
        }
        let mut went = 0;
        for chunk in buf[..count].chunks(part) {
            let charge = if pipe {
                None
            } else {
                // The parts before one the memory limit has no room for
                // have gone.
                match self.charge(stream_truesize(chunk.len())) {
                    Ok(charge) => Some(charge),
                    Err(error) if went == 0 => return Err(error),
                    Err(_) => break,
                }
            };
            if peer.bytes.try_reserve(chunk.len()).is_err() || peer.writes.try_reserve(1).is_err() {
                if went == 0 {
                    return Err(Errno::ENOMEM);
                }
                break;
            }
            went += chunk.len();
            // Additional bytes wake a readable peer's poll callback as well.
            peer.wake_input();
            peer.bytes.extend(chunk);
            peer.writes.push_back(Write {
                len: chunk.len(),
                passed: std::mem::take(passed),
                piece: Piece::Data,
                credentials: credentials.clone(),
                peeked: false,
                sent: None,
                from: from.clone(),
                charge,
            });
        }
        if let Some((merged, new)) = placed {
            peer.pipe_add(merged, new);
        }
        let waited = std::mem::take(&mut peer.waiting_data);
        self.pair.hub.changed();
        Ok((went, waited))
    }
    /// Queues `byte` as the peer's out-of-band byte, after the stream's
    /// data, as Linux's `queue_oob`: an earlier one still unread becomes
    /// data, and the descriptors not sent yet go with it.
    pub(crate) fn send_out_of_band(
        &self,
        byte: u8,
        passed: &mut Passed,
        sender: &Sender,
    ) -> Result<usize, Errno> {
        if self.unconnected.load(Ordering::SeqCst) {
            return Err(Errno(107));
        }
        let result = self.queue_out_of_band(byte, passed, sender);
        // An `F_SETSIG` signal for the urgent byte (SIGURG goes besides),
        // then one for the data, unless a read waited, as Linux's
        // `queue_oob`.
        if let Ok(waited) = result {
            self.notify(1 - self.side, Reason::Priority);
            if !waited {
                self.notify(1 - self.side, Reason::In);
            }
        }
        result.map(|_| 1)
    }
    /// Whether the send buffer has room for an out-of-band byte, which
    /// `queue_oob` allocates before it copies the byte: `EAGAIN` while it
    /// has none, `EPIPE` once this end may send no more.
    pub(crate) fn out_of_band_room(&self) -> Result<usize, Errno> {
        let sides = self
            .pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if sides[self.side].write_shutdown {
            return Err(Errno(32));
        }
        let full = self.sent.now() >= self.send_buffer();
        NO_ROOM.set(full);
        if full { Err(Errno::EAGAIN) } else { Ok(1) }
    }
    /// Queues `byte`, returning whether a read of the stream waited.
    fn queue_out_of_band(
        &self,
        byte: u8,
        passed: &mut Passed,
        sender: &Sender,
    ) -> Result<bool, Errno> {
        let from = self.unix().map(|socket| socket.address());
        let mut sides = self
            .pair
            .sides
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let credentials = sender.credentials(carries(&sides, self.side));
        if sides[self.side].write_shutdown
            || sides[1 - self.side].closed
            || sides[1 - self.side].read_shutdown
        {
            return Err(Errno(32));
        }
        // queue_oob allocates the byte's own skb, which needs room in the
        // send buffer as a part does.
        let full = self.sent.now() >= self.send_buffer();
        NO_ROOM.set(full);
        if full {
            return Err(Errno::EAGAIN);
        }
        let peer = &mut sides[1 - self.side];
        if !passed.is_empty() && peer.refuses_rights {
            return Err(Errno::EPERM);
        }
        let charge = self.charge(truesize(1))?;
        peer.bytes.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        peer.writes.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
        for write in &mut peer.writes {
            if write.piece == Piece::OutOfBand {
                write.piece = Piece::Data;
            }
        }
        peer.wake_input();
        peer.bytes.push_back(byte);
        peer.writes.push_back(Write {
            len: 1,
            passed: std::mem::take(passed),
            piece: Piece::OutOfBand,
            credentials,
            peeked: false,
            sent: None,
            from,
            charge: Some(charge),
        });
        let waited = std::mem::take(&mut peer.waiting_data);
        self.pair.hub.changed();
        Ok(waited)
    }
}
#[cfg(test)]
mod cookie_tests {
    use super::*;
    #[test]
    fn cookie_options_take_linux_lengths() {
        let cookie = |name, room| cookie_option(name, room, || 0x0102, 7);
        assert_eq!(cookie(SO_COOKIE, 4), Err(Errno::EINVAL));
        assert_eq!(cookie(SO_COOKIE, 8), Ok(0x0102u64.to_le_bytes().to_vec()));
        assert_eq!(cookie(SO_COOKIE, 16), Ok(0x0102u64.to_le_bytes().to_vec()));
        assert_eq!(cookie(SO_NETNS_COOKIE, 4), Err(Errno::EINVAL));
        assert_eq!(cookie(SO_NETNS_COOKIE, 16), Err(Errno::EINVAL));
        assert_eq!(cookie(SO_NETNS_COOKIE, 8), Ok(7u64.to_le_bytes().to_vec()));
    }
}
#[cfg(test)]
mod events_tests {
    use super::*;
    fn pair() -> [Arc<SocketPairEnd>; 2] {
        SocketPairEnd::pair(1, Arc::default()).unwrap()
    }
    /// A listener's close resets a connection it did not accept once, also
    /// one that has something it never read.
    #[test]
    fn a_peer_reset_before_the_close_is_reset_once() {
        let [child, client] = pair();
        client.write(b"unread").unwrap();
        child.reset_peer();
        assert_eq!(client.read(&mut [0]), Err(Errno(104)));
        drop(child);
        assert_eq!(client.read(&mut [0]), Ok(0));
    }
    fn send(end: &SocketPairEnd, bytes: &[u8]) {
        assert_eq!(
            end.send(bytes, &mut Passed::new(), &Sender::default()),
            Ok(bytes.len())
        );
    }
    fn set_peek_offset(end: &SocketPairEnd, offset: i32) {
        end.lock_sides()[end.side].peek_offset = offset;
    }
    fn peek_offset(end: &SocketPairEnd) -> i32 {
        end.lock_sides()[end.side].peek_offset
    }
    #[test]
    fn a_stream_peek_starts_at_the_peek_offset() {
        let [a, b] = pair();
        send(&a, b"abc");
        send(&a, b"de");
        set_peek_offset(&b, 0);
        let mut buf = [0; 8];
        assert_eq!(b.receive(&mut buf[..2], true, true).unwrap().count, 2);
        let peeked = b.receive(&mut buf, true, true).unwrap();
        assert_eq!(&buf[..peeked.count], b"cde");
        assert_eq!(peek_offset(&b), 5);
        assert_eq!(b.receive(&mut buf, true, true).err(), Some(Errno::EAGAIN));
        // A read moves it back, not below 0.
        assert_eq!(b.receive(&mut buf[..2], true, false).unwrap().count, 2);
        assert_eq!(peek_offset(&b), 3);
        assert_eq!(b.receive(&mut buf, true, false).unwrap().count, 3);
        assert_eq!(peek_offset(&b), 0);
        // A negative offset is none, and stays.
        send(&a, b"f");
        set_peek_offset(&b, -2);
        assert_eq!(b.receive(&mut buf, true, true).unwrap().count, 1);
        assert_eq!(b.receive(&mut buf, true, false).unwrap().count, 1);
        assert_eq!(peek_offset(&b), -2);
    }
    /// Whole reads and peeks, peeks from `SO_PEEK_OFF` on, and a peek and a
    /// read that fault past the wrap.
    #[test]
    fn reads_and_peeks_keep_the_order_where_the_queue_wraps_around() {
        for kind in [SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET] {
            let [a, b] = SocketPairEnd::pair(kind, Arc::default()).unwrap();
            let bytes: [u8; 100] = std::array::from_fn(|i| i as u8);
            let read = |peek: bool, room: usize| {
                let mut buf = [255; 100];
                let got = b.receive_dontwait(&mut buf, true, peek, true, room);
                (got.unwrap(), buf)
            };
            let mut wrapped = 0;
            // The queue's room is no multiple of the messages after this one.
            send(&a, &bytes[..37]);
            send(&a, &bytes);
            b.receive(&mut [0; 37], true, false).unwrap();
            for _ in 0..200 {
                // A message always waits, so the queue moves round its room.
                send(&a, &bytes);
                assert_eq!(read(false, usize::MAX).1, bytes);
                let split = b.lock_sides()[b.side].bytes.as_slices().0.len();
                if !(2..99).contains(&split) {
                    continue;
                }
                wrapped += 1;
                assert_eq!(read(true, usize::MAX).1, bytes, "{kind} {split}");
                for from in [split - 1, split, split + 1] {
                    set_peek_offset(&b, i32::try_from(from).unwrap());
                    let (got, buf) = read(true, usize::MAX);
                    assert_eq!(buf[..got.count], bytes[from..], "{kind} {split}");
                }
                set_peek_offset(&b, -1);
                // A stream's bytes stay after a fault.
                let faults: &[bool] = if kind == SOCK_STREAM {
                    &[true, false]
                } else {
                    &[true]
                };
                for &peek in faults {
                    let (got, buf) = read(peek, split + 1);
                    assert!(got.faulted);
                    assert_eq!(got.fault, split + 1);
                    assert_eq!(buf[..=split], bytes[..=split], "{kind} {split}");
                }
            }
            assert!(wrapped > 1, "{kind}");
        }
    }
    #[test]
    fn a_stream_write_goes_in_parts() {
        let [a, b] = pair();
        send(&a, &[1; 100_000]);
        let parts = |end: &SocketPairEnd| -> Vec<usize> {
            end.lock_sides()[end.side]
                .writes
                .iter()
                .map(|write| write.len)
                .collect()
        };
        assert_eq!(parts(&b), [MAX_PART, MAX_PART, 100_000 - 2 * MAX_PART]);
        // Half the send buffer, less 64 bytes, as SO_SNDBUF 10000 sets it;
        // each part takes its truesize of the buffer, which the third finds
        // full.
        let [c, d] = pair();
        c.set_send_buffer(20_000);
        assert_eq!(
            c.send(&[2; 20_000], &mut Passed::new(), &Sender::default()),
            Ok(2 * 9936)
        );
        assert_eq!(parts(&d), [9936, 9936]);
        assert_eq!(c.sent.now(), 2 * stream_truesize(9936));
        // A plain read reads on across parts.
        let mut buf = vec![0; 200_000];
        assert_eq!(b.receive(&mut buf, true, false).unwrap().count, 100_000);
    }
    /// Room set aside for what waits for `end`'s reader.
    fn room(end: &SocketPairEnd) -> (usize, usize) {
        let sides = end.lock_sides();
        let side = &sides[end.side];
        (side.bytes.capacity(), side.writes.capacity())
    }
    #[test]
    fn a_send_the_memory_limit_refuses_sets_nothing_aside() {
        for kind in [SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET] {
            let hub = Arc::new(ReadinessHub::default());
            let meter = Arc::new(paludarium_mmu::MemoryMeter::new(0));
            let memory = crate::socket_memory::SocketMemory::new(meter);
            assert!(hub.memory.set(Arc::new(memory)).is_ok());
            let [a, b] = SocketPairEnd::pair(kind, hub).unwrap();
            let (bytes, mut passed) = ([7; 4000], Passed::new());
            let sent = if kind == SOCK_DGRAM {
                b.enqueue(&a, &bytes, 4000, &mut passed, &Sender::default(), None)
            } else {
                a.send(&bytes, &mut passed, &Sender::default())
            };
            assert_eq!(sent, Err(Errno::ENOMEM), "{kind}");
            assert!(crate::socket_memory::take_over());
            assert_eq!(room(&b), (0, 0), "{kind}");
        }
    }
    #[test]
    fn a_closed_socket_keeps_no_memory_for_what_it_never_read() {
        for kind in [SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET] {
            let [a, b] = SocketPairEnd::pair(kind, Arc::default()).unwrap();
            send(&a, &[7; 4000]);
            assert!(room(&b).0 >= 4000);
            drop(b);
            let sides = a.lock_sides();
            let gone = &sides[1 - a.side];
            assert_eq!((gone.bytes.capacity(), gone.writes.capacity()), (0, 0));
        }
    }
    /// A read wakes the writer before the message goes and gives its room
    /// back. A wait that looks in between finds none, and hears of the room
    /// as it comes.
    #[test]
    fn an_epoll_that_looked_before_a_message_goes_hears_of_its_room() {
        for kind in [SOCK_STREAM, SOCK_SEQPACKET] {
            let hub = Arc::default();
            let e = crate::epoll::EpollInstance::new(Arc::clone(&hub));
            let [writer, _reader] = SocketPairEnd::pair(kind, hub).unwrap();
            let waiting = writer.charge(writer.send_buffer()).unwrap();
            e.control(1, 3, writer.clone(), ROOM, 5).unwrap();
            assert!(e.collect(1).is_empty());
            drop(waiting);
            assert_eq!(e.collect(1), vec![(ROOM, 5)], "{kind}");
        }
    }
    #[test]
    fn a_drained_socket_keeps_little_memory() {
        for (kind, len) in [
            (SOCK_STREAM, 1000),
            (SOCK_DGRAM, 8000),
            (SOCK_SEQPACKET, 8000),
        ] {
            let [a, b] = SocketPairEnd::pair(kind, Arc::default()).unwrap();
            // As many as wait at once.
            let bytes = vec![7; len];
            let send = || a.send(&bytes, &mut Passed::new(), &Sender::default());
            let count = std::iter::from_fn(|| send().ok()).count();
            assert!(count * len > 2 * 4 * 4096, "{kind}: {count}");
            let most = 4 * 4096;
            assert!(room(&b).0 >= count * len);
            let mut buf = vec![0; len];
            for left in (0..count).rev() {
                assert_eq!(b.receive(&mut buf, true, false).unwrap().count, len);
                let (bytes, writes) = room(&b);
                let held = 4 * left * len + most;
                assert!(bytes <= held, "{kind} {left}: {bytes}");
                let held = 4 * left * size_of::<Write>() + most;
                assert!(
                    writes * size_of::<Write>() <= held,
                    "{kind} {left}: {writes}"
                );
            }
            let (bytes, writes) = room(&b);
            assert!(bytes <= 4096 && writes * size_of::<Write>() <= 4096);
        }
    }
    /// Nor does one whose queue had only the empty places out-of-band bytes
    /// were taken from.
    #[test]
    fn a_socket_drained_of_out_of_band_places_keeps_little_memory() {
        let [a, b] = pair();
        let mut buf = [0; 8];
        let mut most = 0;
        for _ in 0..200 {
            let sent = a.send_out_of_band(b'c', &mut Passed::new(), &Sender::default());
            assert_eq!(sent, Ok(1));
            assert_eq!(b.receive_out_of_band(&mut buf, false).unwrap().count, 1);
            most = most.max(room(&b).1 * size_of::<Write>());
        }
        assert!(most > 4096, "{most}");
        assert_eq!(
            b.receive(&mut buf, true, false).map(|read| read.count),
            Err(Errno::EAGAIN)
        );
        assert!(room(&b).1 * size_of::<Write>() <= 4096);
    }
    #[test]
    fn a_message_is_stamped_as_sent_or_as_first_read() {
        use paludarium_host::{ClockId, testing::RecordingHost};
        let host = Arc::new(RecordingHost::new());
        let [a, b] = SocketPairEnd::pair(SOCK_DGRAM, Arc::default()).unwrap();
        let _ = a.pair.clock.set(host.clone());
        let stamp = |peek| {
            let mut buf = [0; 4];
            b.receive(&mut buf, true, peek)
                .unwrap()
                .timestamp
                .map(|(at, _)| at)
        };
        b.lock_sides()[b.side].timestamps = Timestamps {
            on: true,
            nanoseconds: true,
            ..Timestamps::default()
        };
        host.set_clock(ClockId::Realtime, 1_500_000_000);
        send(&a, b"a");
        host.set_clock(ClockId::Realtime, 2_000_000_000);
        assert_eq!(stamp(false), Some(1_500_000_000));
        // Sent before the receiver took timestamps: the first read stamps it,
        // and a peek's stamp stays for the read after it.
        b.lock_sides()[b.side].timestamps.on = false;
        send(&a, b"b");
        b.lock_sides()[b.side].timestamps.on = true;
        host.set_clock(ClockId::Realtime, 3_000_000_000);
        assert_eq!(stamp(true), Some(3_000_000_000));
        host.set_clock(ClockId::Realtime, 4_000_000_000);
        assert_eq!(stamp(false), Some(3_000_000_000));
        let timestamps = b.lock_sides()[b.side].timestamps;
        assert_eq!(timestamps.kind(), SO_TIMESTAMPNS);
        let data = timestamps.data(1_500_002_000);
        assert_eq!(data[..8], 1u64.to_le_bytes());
        assert_eq!(data[8..], 500_002_000u64.to_le_bytes());
        // A timeval holds microseconds.
        let micros = Timestamps {
            nanoseconds: false,
            ..timestamps
        };
        assert_eq!(micros.data(1_500_002_000)[8..], 500_002u64.to_le_bytes());
        // SO_TIMESTAMPING's software stamp, in nanoseconds whatever the
        // other form, when its flags report it and do not filter it out.
        let stamping = |flags| Timestamps { flags, ..micros }.timestamping(1_500_002_000);
        assert_eq!(stamping(0), None);
        assert_eq!(stamping(SOF_RX_SOFTWARE), None);
        assert_eq!(stamping(SOF_SOFTWARE | SOF_OPT_RX_FILTER), None);
        for flags in [
            SOF_SOFTWARE,
            SOF_SOFTWARE | SOF_RX_SOFTWARE | SOF_OPT_RX_FILTER,
        ] {
            let data = stamping(flags).unwrap();
            assert_eq!(data[..16], timestamps.data(1_500_002_000));
            assert_eq!(data[16..], [0; 32]);
        }
    }
    #[test]
    fn timestamp_options_set_and_read_back_as_linux_has_them() {
        let mut t = Timestamps::default();
        // OPT_ID newly set needs a TCP socket's connection; set already, it
        // stays.
        assert_eq!(t.set(SO_TIMESTAMPING, 0x98, true), Err(Errno::EINVAL));
        assert_eq!(t.set(SO_TIMESTAMPING, 0x98, false), Ok(()));
        assert_eq!(t.set(SO_TIMESTAMPING, 0x98, true), Ok(()));
        assert_eq!(t.set(SO_TIMESTAMPING, 1 << 19, false), Err(Errno::EINVAL));
        assert_eq!(t.set(SO_TIMESTAMPING, -1, false), Err(Errno::EINVAL));
        assert_eq!(t.set(SO_TIMESTAMPING, 1 << 15, false), Err(Errno(95)));
        assert_eq!(t.get(SO_TIMESTAMPING), [0x98, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(t.get(SO_TIMESTAMPING_NEW), [0; 8]);
        // SO_TIMESTAMPNS_NEW on: each form reads only as it was set.
        assert_eq!(t.set(SO_TIMESTAMPNS_NEW, 1, false), Ok(()));
        let ints: Vec<_> = [
            SO_TIMESTAMP,
            SO_TIMESTAMPNS,
            SO_TIMESTAMP_NEW,
            SO_TIMESTAMPNS_NEW,
        ]
        .map(|name| t.get(name)[0])
        .into();
        assert_eq!(ints, [0, 0, 1, 1]);
        assert_eq!(t.get(SO_TIMESTAMPING_NEW)[0], 0x98);
        // SO_TIMESTAMPING's old form takes the _NEW choice back.
        assert_eq!(t.set(SO_TIMESTAMPING, 0x10, false), Ok(()));
        assert_eq!(t.get(SO_TIMESTAMPNS)[0], 1);
        assert!(t.wanted());
        assert_eq!(t.set(SO_TIMESTAMP, 0, false), Ok(()));
        assert!(t.wanted());
        assert_eq!(t.set(SO_TIMESTAMPING, 0x08, false), Ok(()));
        assert!(!t.wanted());
    }
    /// Passes `files` with one byte from `end`.
    fn pass(end: &SocketPairEnd, files: &[Arc<dyn FileHandle>]) {
        let mut passed: Passed = files
            .iter()
            .map(|file| crate::files::Descriptor::unnamed(Arc::clone(file), false))
            .collect();
        assert_eq!(end.send(b"x", &mut passed, &Sender::default()), Ok(1));
        assert!(passed.is_empty());
    }
    /// Another socket goes, which looks for garbage.
    fn release_another() {
        drop(pair());
    }
    /// Whether `closed` comes true soon. Another test's collection may have
    /// taken the garbage already, and closes it after releasing its lock.
    fn closes(closed: impl Fn() -> bool) -> bool {
        let start = std::time::Instant::now();
        while !closed() {
            if start.elapsed().as_secs() >= 10 {
                return false;
            }
            std::thread::yield_now();
        }
        true
    }
    #[test]
    fn datagrams_take_what_linux_counts() {
        // The head's power of two, and past SKB_MAX_ALLOC page
        // fragments, at most 17 pages of them, as native Linux counts them.
        let expected = [
            (0, 768),
            (192, 768),
            (193, 1280),
            (1000, 2304),
            (3776, 4352),
            (3777, 8448),
            (7872, 8448),
            (7873, 16640),
            (16064, 16640),
            (16065, 20736),
            (85696, 86272),
            (85697, 102656),
            (212_960, 332_032),
        ];
        for (len, size) in expected {
            assert_eq!(truesize(len), size, "{len} bytes");
        }
    }
    #[test]
    fn sockets_only_their_own_messages_hold_are_closed() {
        // A socket whose only hold waits in its own queue goes, and its
        // peer hangs up.
        let [a, b] = pair();
        pass(&a, &[b.clone() as Arc<dyn FileHandle>]);
        let gone = Arc::downgrade(&b);
        // Nothing is collected until a socket goes: no other test's
        // collection runs while this one looks. What is dropped then must
        // stay held by a queue, or its own collection would wait for the
        // lock forever.
        assert!(Arc::strong_count(&b) > 1);
        let other = COLLECTION.lock().unwrap_or_else(PoisonError::into_inner);
        drop(b);
        assert!(gone.upgrade().is_some());
        assert!(!a.lock_sides()[1].closed);
        drop(other);
        release_another();
        assert!(closes(|| gone.upgrade().is_none()));
        assert!(closes(|| a.lock_sides()[1].closed));
        // Its queue went first: it closed with nothing unread.
        assert!(a.lock_sides()[0].error.is_none());
        // So do two that hold each other, with a pipe end passed with them.
        let ([a, b], [c, d]) = (pair(), pair());
        let [reader, writer] = PipeEnd::pair(0, Arc::default()).unwrap();
        pass(&a, &[d.clone(), writer.clone()]);
        pass(&c, &[b.clone() as Arc<dyn FileHandle>]);
        let gone = [Arc::downgrade(&b), Arc::downgrade(&d)];
        let written = Arc::downgrade(&writer);
        assert!(Arc::strong_count(&b) > 1 && Arc::strong_count(&d) > 1);
        let other = COLLECTION.lock().unwrap_or_else(PoisonError::into_inner);
        drop((b, d, writer));
        assert!(gone.iter().all(|end| end.upgrade().is_some()));
        assert!(written.upgrade().is_some());
        assert!(!a.lock_sides()[1].closed && !c.lock_sides()[1].closed);
        drop(other);
        release_another();
        assert!(closes(|| gone.iter().all(|end| end.upgrade().is_none())));
        assert!(closes(|| written.upgrade().is_none()));
        assert!(closes(
            || a.lock_sides()[1].closed && c.lock_sides()[1].closed
        ));
        assert!(a.lock_sides()[0].error.is_none() && c.lock_sides()[0].error.is_none());
        drop(reader);
        // One a socket with a descriptor still holds stays, until that one
        // goes.
        let ([a, b], [c, d]) = (pair(), pair());
        pass(&c, &[b.clone() as Arc<dyn FileHandle>]);
        let kept = Arc::downgrade(&b);
        drop(b);
        release_another();
        assert!(kept.upgrade().is_some());
        assert!(!a.lock_sides()[1].closed);
        drop(d);
        assert!(kept.upgrade().is_none());
        drop(c);
    }
    /// A read whose copy would fault `room` bytes in.
    fn read_to(end: &SocketPairEnd, buf: &mut [u8], peek: bool, room: usize) -> Received {
        end.receive_dontwait(buf, true, peek, true, room).unwrap()
    }
    #[test]
    fn a_stream_read_that_faults_leaves_the_send_it_faults_in() {
        let [a, b] = pair();
        send(&a, b"abcd");
        send(&a, b"efgh");
        set_peek_offset(&b, 0);
        let mut buf = [0; 8];
        // A peek copies the first send and the second up to the fault, but
        // moves the offset past the first only.
        let peeked = read_to(&b, &mut buf, true, 6);
        assert_eq!((peeked.count, peeked.fault, peeked.faulted), (4, 2, true));
        assert_eq!(&buf[..6], b"abcdef");
        assert_eq!(peek_offset(&b), 4);
        set_peek_offset(&b, -1);
        let read = read_to(&b, &mut [0; 8], false, 6);
        assert_eq!((read.count, read.fault, read.faulted), (4, 2, true));
        // At the send's start, nothing is taken.
        let none = read_to(&b, &mut buf, false, 0);
        assert_eq!((none.count, none.fault, none.faulted), (0, 0, true));
        let rest = read_to(&b, &mut buf, false, 8);
        assert_eq!((&buf[..rest.count], rest.faulted), (&b"efgh"[..], false));
        // A hole past the data is no fault.
        send(&a, b"ij");
        let short = read_to(&b, &mut buf, false, 2);
        assert_eq!((short.count, short.faulted), (2, false));
    }
    #[test]
    fn a_message_read_that_faults_takes_the_message() {
        let [a, b] = SocketPairEnd::pair(SOCK_DGRAM, Arc::default()).unwrap();
        send(&a, b"abcdefgh");
        send(&a, b"two");
        set_peek_offset(&b, 0);
        let mut buf = [0; 8];
        let peeked = read_to(&b, &mut buf, true, 4);
        assert_eq!((peeked.count, peeked.fault, peeked.faulted), (0, 4, true));
        assert_eq!(&buf[..4], b"abcd");
        assert_eq!(peek_offset(&b), 0);
        let read = read_to(&b, &mut buf, false, 4);
        assert_eq!((read.count, read.fault, read.faulted), (0, 4, true));
        let next = read_to(&b, &mut buf, false, 8);
        assert_eq!(&buf[..next.count], b"two");
        // A message shorter than the room is copied whole.
        send(&a, b"ab");
        let short = read_to(&b, &mut buf, false, 2);
        assert_eq!((short.count, short.faulted), (2, false));
    }
    #[test]
    fn a_message_peek_passes_over_whole_messages() {
        let [a, b] = SocketPairEnd::pair(SOCK_DGRAM, Arc::default()).unwrap();
        send(&a, b"abc");
        send(&a, b"");
        send(&a, b"de");
        set_peek_offset(&b, 1);
        let mut buf = [0; 8];
        let peeked = b.receive(&mut buf[..1], true, true).unwrap();
        assert_eq!((buf[0], peeked.length, peeked.truncated), (b'b', 2, true));
        assert_eq!(b.receive(&mut buf, true, true).unwrap().count, 1);
        assert_eq!(peek_offset(&b), 3);
        // The empty message is peeked once, then passed over.
        let empty = b.receive(&mut buf, true, true).unwrap();
        assert_eq!((empty.count, empty.length), (0, 0));
        let peeked = b.receive(&mut buf, true, true).unwrap();
        assert_eq!(&buf[..peeked.count], b"de");
        assert_eq!(b.receive(&mut buf, true, true).err(), Some(Errno::EAGAIN));
        // A read moves it back by the whole message.
        assert_eq!(b.receive(&mut buf[..1], true, false).unwrap().length, 3);
        assert_eq!(peek_offset(&b), 2);
    }
    #[test]
    fn a_stream_keeps_its_out_of_band_byte_at_the_mark() {
        let [a, b] = pair();
        let mut buf = [0; 8];
        assert_eq!(a.send(b"ab", &mut Passed::new(), &Sender::default()), Ok(2));
        assert_eq!(
            a.send_out_of_band(b'c', &mut Passed::new(), &Sender::default()),
            Ok(1)
        );
        assert_ne!(b.readiness().unwrap().0 & PRI, 0);
        assert_eq!(b.at_mark(), Ok(false));
        // A read stops before the mark; the byte comes with MSG_OOB, once.
        let read = b.receive(&mut buf, true, false).unwrap();
        assert_eq!((read.count, read.at_mark), (2, true));
        assert_eq!(b.at_mark(), Ok(true));
        let peeked = b.receive_out_of_band(&mut buf, true).unwrap();
        assert_eq!((peeked.count, buf[0]), (1, b'c'));
        assert_eq!(b.receive_out_of_band(&mut buf, false).unwrap().count, 1);
        assert_eq!(b.readiness().unwrap().0 & PRI, 0);
        assert_eq!(b.at_mark(), Ok(true));
        assert_eq!(
            b.receive_out_of_band(&mut buf, false).err(),
            Some(Errno::EINVAL)
        );
        // A later byte makes an earlier one data; a read that reaches the
        // mark with nothing read drops the byte and reads on.
        assert_eq!(
            a.send_out_of_band(b'x', &mut Passed::new(), &Sender::default()),
            Ok(1)
        );
        assert_eq!(
            a.send_out_of_band(b'y', &mut Passed::new(), &Sender::default()),
            Ok(1)
        );
        assert_eq!(a.send(b"z", &mut Passed::new(), &Sender::default()), Ok(1));
        assert_eq!(b.receive(&mut buf, true, false).unwrap().count, 1);
        assert_eq!(buf[0], b'x');
        assert_eq!(b.receive(&mut buf, true, false).unwrap().count, 1);
        assert_eq!(buf[0], b'z');
        assert_eq!(
            b.receive_out_of_band(&mut buf, false).err(),
            Some(Errno::EINVAL)
        );
        assert_eq!(b.receive(&mut buf, true, false).err(), Some(Errno::EAGAIN));
    }
    #[test]
    fn socket_backpressure_partial_write_and_out_edge() {
        let [a, b] = pair();
        // Parts go while the send buffer has room, however much the peer
        // has not read; the last one takes it past full.
        let bytes = vec![7; SEND_WINDOW + 1];
        assert_eq!(a.write(&bytes), Ok(SEND_WINDOW + 1));
        assert_eq!(a.write(&[1]), Err(Errno::EAGAIN));
        let full = a.readiness().unwrap();
        assert_eq!(full.0 & ROOM, 0);
        // A part read only in part keeps its room.
        assert_eq!(b.read(&mut [0; 1]), Ok(1));
        assert_eq!(a.write(&[1]), Err(Errno::EAGAIN));
        let mut rest = vec![0; SEND_WINDOW];
        assert_eq!(b.read(&mut rest), Ok(SEND_WINDOW));
        let ready = a.readiness().unwrap();
        assert_ne!(ready.0 & ROOM, 0);
        assert!(ready.2 > full.2);
        assert_eq!(a.write(&[1]), Ok(1));
    }
    fn seqpacket() -> [Arc<SocketPairEnd>; 2] {
        SocketPairEnd::pair(SOCK_SEQPACKET, Arc::default()).unwrap()
    }
    #[test]
    fn seqpacket_keeps_message_boundaries_and_truncates() {
        let [a, b] = seqpacket();
        assert_eq!(a.write(b"first"), Ok(5));
        assert_eq!(a.write(b""), Ok(0));
        assert_eq!(a.write(b"second"), Ok(6));
        let mut bytes = [0; 3];
        // A short buffer gets the start of one message; the rest is gone.
        assert_eq!(b.read(&mut bytes), Ok(3));
        assert_eq!(&bytes, b"fir");
        // An empty read leaves the next message, an empty one, in place.
        assert_eq!(b.read(&mut []), Ok(0));
        assert_ne!(b.readiness().unwrap().0 & IN, 0);
        assert_eq!(b.read(&mut [0; 8]), Ok(0));
        let mut bytes = [0; 16];
        assert_eq!(b.read(&mut bytes), Ok(6));
        assert_eq!(&bytes[..6], b"second");
        assert_eq!(b.read(&mut bytes), Err(Errno::EAGAIN));
        assert_eq!(b.readiness().unwrap().0 & IN, 0);
        drop(a);
        assert_eq!(b.read(&mut bytes), Ok(0));
    }
    #[test]
    fn seqpacket_writes_whole_messages_or_none() {
        let [a, b] = seqpacket();
        assert_eq!(a.write(&vec![0; MAX_MESSAGE + 1]), Err(Errno(90)));
        // The longest message takes more than the whole send buffer, which
        // then has no room, even for an empty one, until it is read.
        assert_eq!(a.write(&vec![1; MAX_MESSAGE]), Ok(MAX_MESSAGE));
        assert_eq!(a.sent.now(), truesize(MAX_MESSAGE));
        assert_eq!(a.write(&[]), Err(Errno::EAGAIN));
        assert_eq!(b.read(&mut [0; 1]), Ok(1));
        assert_eq!(a.sent.now(), 0);
        assert_eq!(a.write(&[2; 32]), Ok(32));
        assert_eq!(a.write(&[3; 3]), Ok(3));
        let mut bytes = [0; 40];
        assert_eq!(b.read(&mut bytes), Ok(32));
        assert_eq!(b.read(&mut bytes), Ok(3));
        assert_eq!(&bytes[..3], &[3; 3]);
        assert!(SocketPairEnd::pair(3, Arc::default()).is_err_and(|e| e == Errno(94)));
    }
    #[test]
    fn events_socket_empty() {
        assert_eq!(pair()[0].read(&mut [0]), Err(Errno::EAGAIN));
    }
    #[test]
    fn events_socket_transfer() {
        let [a, b] = pair();
        a.write(b"hi").unwrap();
        let mut bytes = [0; 2];
        assert_eq!(b.read(&mut bytes), Ok(2));
        assert_eq!(&bytes, b"hi");
    }
    #[test]
    fn events_socket_bidirectional() {
        let [a, b] = pair();
        a.write(b"a").unwrap();
        b.write(b"b").unwrap();
        let mut byte = [0];
        a.read(&mut byte).unwrap();
        assert_eq!(byte, [b'b']);
        b.read(&mut byte).unwrap();
        assert_eq!(byte, [b'a']);
    }
    #[test]
    fn events_socket_partial() {
        let [a, b] = pair();
        a.write(b"abc").unwrap();
        assert_eq!(b.read(&mut [0; 2]), Ok(2));
        assert_eq!(b.read(&mut [0; 2]), Ok(1));
    }
    #[test]
    fn socket_peer_lifetime() {
        let [a, b] = pair();
        let copy = Arc::clone(&a);
        drop(a);
        assert_eq!(b.read(&mut [0]), Err(Errno::EAGAIN));
        drop(copy);
        assert_eq!(b.read(&mut [0]), Ok(0));
        assert_eq!(b.write(b"x"), Err(Errno(32)));
    }
    #[test]
    fn events_socket_shutdown() {
        let [a, b] = pair();
        a.shutdown(1).unwrap();
        assert_eq!(b.read(&mut [0]), Ok(0));
        assert_eq!(a.write(b"x"), Err(Errno(32)));
        assert_eq!(a.shutdown(3), Err(Errno::EINVAL));
    }
    #[test]
    fn socket_edges() {
        let [a, b] = pair();
        a.write(b"abc").unwrap();
        let e = b.readiness().unwrap().1;
        b.read(&mut [0]).unwrap();
        assert_eq!(b.readiness().unwrap().1, e);
        b.read(&mut [0; 2]).unwrap();
        a.write(b"d").unwrap();
        assert_eq!(b.readiness().unwrap().1, e + 1);
    }
    #[test]
    fn events_socket_flags() {
        let [a, _b] = SocketPairEnd::pair(1 | NONBLOCK | CLOEXEC, Arc::default()).unwrap();
        assert_eq!(a.flags(), 2 | NONBLOCK);
        a.set_flags(0).unwrap();
        assert_eq!(a.flags(), 2);
        assert!(SocketPairEnd::pair(1 | 0x4000, Arc::default()).is_err());
    }
    fn datagram() -> [Arc<SocketPairEnd>; 2] {
        SocketPairEnd::pair(SOCK_DGRAM | NONBLOCK, Arc::default()).unwrap()
    }
    #[test]
    fn datagram_keeps_messages_and_has_no_end_of_file() {
        let [a, b] = datagram();
        assert_eq!(a.write(b"abc"), Ok(3));
        assert_eq!(a.write(b""), Ok(0));
        assert_eq!(a.write(&vec![0; MAX_MESSAGE + 1]), Err(Errno(90)));
        let mut bytes = [0; 8];
        assert_eq!(b.read(&mut bytes[..2]), Ok(2));
        assert_eq!(b.read(&mut bytes), Ok(0));
        // Shutting down writes is this side's own; the peer sees no EOF.
        a.shutdown(1).unwrap();
        assert_eq!(a.write(b"x"), Err(Errno(32)));
        assert_eq!(b.read(&mut bytes), Err(Errno::EAGAIN));
        assert_eq!(b.readiness().unwrap().0, ROOM_BAND);
        assert_eq!(b.write(b"y"), Ok(1));
        assert_eq!(a.read(&mut bytes), Ok(1));
        // Its own SHUT_RD ends only a blocking read.
        b.shutdown(0).unwrap();
        assert_eq!(b.readiness().unwrap().0, ROOM_BAND | INPUT | 0x2000);
        assert_eq!(b.read(&mut bytes), Err(Errno::EAGAIN));
        b.set_flags(0).unwrap();
        assert_eq!(b.read(&mut bytes), Ok(0));
        assert_eq!(a.write(b"z"), Err(Errno(32)));
        b.shutdown(1).unwrap();
        assert_eq!(b.readiness().unwrap().0, ROOM_BAND | INPUT | 0x2000 | 0x10);
    }
    #[test]
    fn datagram_peer_close_refuses_then_disconnects() {
        let [a, b] = datagram();
        assert_eq!(b.write(b"zz"), Ok(2));
        assert_eq!(a.write(&vec![0; SEND_WINDOW - 32]), Ok(SEND_WINDOW - 32));
        drop(b);
        let mut bytes = [0; 8];
        assert_eq!(a.read(&mut bytes), Ok(2));
        assert_eq!(a.read(&mut bytes), Err(Errno::EAGAIN));
        assert_eq!(a.readiness().unwrap().0, ROOM_BAND);
        // The full queue went with the peer, so the send reaches the peer check.
        assert_eq!(a.write(&[1; 64]), Err(Errno(111)));
        assert_eq!(a.write(b"q"), Err(Errno(107)));
        assert!(!a.raises_sigpipe());
        assert!(SocketPairEnd::pair(SOCK_STREAM, Arc::default()).unwrap()[0].raises_sigpipe());
    }
}
