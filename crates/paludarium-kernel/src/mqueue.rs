//! POSIX message queues: `mq_open`, `mq_unlink`, `mq_timedsend`,
//! `mq_timedreceive`, `mq_notify` and `mq_getsetattr`, in the calling
//! thread's IPC namespace, as Linux's `ipc/mqueue.c` has them.
//!
//! A queue is a file of the IPC namespace's own `mqueue` filesystem, whose
//! root is a sticky directory anyone may write to: `mq_open` gives a
//! descriptor of it, always close-on-exec, which `poll`, `select` and
//! `epoll` watch (readable with a message, writable with room), `read`
//! shows the queue's state in, and `fork` shares; the first namespace's
//! filesystem is also `/dev/mqueue` ([`open_mounted`]). Its messages are taken
//! highest priority first, and in the order they were sent within one
//! priority. A receiver that finds the queue empty waits in turn, and a
//! message sent then goes straight to the first of them; a sender that
//! finds it full waits with its message, which the first receive then
//! queues. Waits end at an absolute `CLOCK_REALTIME` time (`ETIMEDOUT`) or
//! with a signal (`EINTR`, which a signal that runs no handler or one with
//! `SA_RESTART` restarts).
//!
//! The limits are the IPC namespace's, which its `/proc/sys/fs/mqueue`
//! files show and set ([`crate::sysctl`]), and which a new namespace starts
//! with at Linux's defaults: 256 queues (`queues_max`, `ENOSPC` past it
//! without `CAP_SYS_RESOURCE`), 10 messages (`msg_max`, and the default
//! `msg_default`) and 8192 bytes a message (`msgsize_max` and
//! `msgsize_default`); `CAP_SYS_RESOURCE` raises the former to 65536 and
//! 16 MiB. A queue made without attributes takes the smaller of each default
//! and its limit. Each queue charges its messages' bytes and its
//! bookkeeping against `RLIMIT_MSGQUEUE` (`EMFILE` past it) in each user
//! namespace its creator is in ([`accounts`]).
//!
//! `mq_notify` registers the calling process to hear when a message comes
//! to the empty queue while no receiver waits: by a signal (`SIGEV_SIGNAL`,
//! with `si_code` `SI_MESGQ`), by nothing (`SIGEV_NONE`), or by the
//! 32-byte cookie the caller gave, which goes to its netlink socket
//! (`SIGEV_THREAD`, as the C libraries' helper threads read it), its last
//! byte `NOTIFY_WOKENUP`; one the registration loses without a message
//! goes with `NOTIFY_REMOVED`. Its process closing a descriptor of the
//! queue, or ending, drops the registration; one that ends while another
//! process shares its descriptors closes none, and its registration stays
//! until a message or the queue's end.
use crate::events::{INPUT, NONBLOCK, ROOM, ReadinessHub};
use crate::namespaces::Namespace;
use crate::processes::Processes;
use crate::skb::{SKB, SMALL_HEAD};
use crate::syscalls::{Context, Outcome};
use crate::users::Ids as Kind;
use paludarium_host::{ClockId, FileHandle, FileStat, WaitOutcome, WaitToken};
use paludarium_types::{Errno, GuestAddr};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

const O_ACCMODE: u32 = 3;
const O_CREAT: u32 = 0o100;
const O_EXCL: u32 = 0o200;
const O_TRUNC: u32 = 0o1000;

const EBUSY: Errno = Errno(16);
const EINTR: Errno = Errno(4);
const EMSGSIZE: Errno = Errno(90);
const ENOTSOCK: Errno = Errno(88);
const ETIMEDOUT: Errno = Errno(110);

const CAP_SYS_RESOURCE: u64 = 1 << 24;
const CAP_FOWNER: u64 = 1 << 3;

/// `MQ_PRIO_MAX`: priorities are below it.
const MQ_PRIO_MAX: u64 = 32768;
/// An IPC namespace's defaults (`DFLT_QUEUESMAX`, `DFLT_MSGMAX`,
/// `DFLT_MSGSIZEMAX`, which `DFLT_MSG` and `DFLT_MSGSIZE` equal), and the
/// most `CAP_SYS_RESOURCE` allows (`HARD_MSGMAX`, `HARD_MSGSIZEMAX`), which
/// also bound what the sysctls take.
const QUEUES_MAX: i32 = 256;
const MSG_MAX: i32 = 10;
const MSGSIZE_MAX: i32 = 8192;
pub(crate) const HARD_MSGMAX: i32 = 65536;
pub(crate) const HARD_MSGSIZEMAX: i32 = 16 << 20;
/// `sizeof(struct msg_msg)` and `sizeof(struct posix_msg_tree_node)` on
/// x86-64, which a queue charges for each message it may hold.
const MSG_MSG_SIZE: u64 = 48;
const TREE_NODE_SIZE: u64 = 48;
/// The size a queue's file reports (`FILENT_SIZE`) until a truncate
/// changes it, and more than its state line ever takes: [`state_line`] cuts
/// the line to one byte less, whatever its numbers are.
pub(crate) const FILENT_SIZE: usize = 80;
/// The state line of a queue holding `bytes`, with the kind, the signal and
/// the process of its registration: 60 bytes while each number fits its
/// column, and never as many as [`FILENT_SIZE`].
pub(crate) fn state_line(
    bytes: u64,
    kind: impl std::fmt::Display,
    signal: impl std::fmt::Display,
    pid: impl std::fmt::Display,
) -> Vec<u8> {
    let mut line =
        format!("QSIZE:{bytes:<10} NOTIFY:{kind:<5} SIGNO:{signal:<5} NOTIFY_PID:{pid:<6}\n")
            .into_bytes();
    line.truncate(FILENT_SIZE - 1);
    line
}
/// The size the root's entries add to it (`DIRENT_SIZE`): it has two, `.`
/// and `..`, and one for each queue.
const DIRENT_SIZE: u64 = 20;
/// The most a truncate gives a queue's file: the `mqueue` filesystem keeps
/// the superblock's `s_maxbytes` (`MAX_NON_LFS`), which an open without
/// `O_LARGEFILE`, as `mq_open`'s is, may not ask past (`do_ftruncate`).
const MAX_NON_LFS: u64 = (1 << 31) - 1;
/// `struct mq_attr` and `struct sigevent`.
const ATTR_SIZE: usize = 64;
const SIGEVENT_SIZE: usize = 64;
/// How `mq_notify` tells (`SIGEV_*`).
const SIGEV_SIGNAL: i32 = 0;
const SIGEV_NONE: i32 = 1;
const SIGEV_THREAD: i32 = 2;
/// The cookie of `SIGEV_THREAD`, and what its last byte says.
const NOTIFY_COOKIE_LEN: usize = 32;
/// What the cookie's buffer takes of its socket's receive buffer, its
/// `truesize` on x86-64 Linux 7.0: `alloc_skb(NOTIFY_COOKIE_LEN)` takes its
/// head, with the `skb_shared_info`, from the small head cache
/// ([`SMALL_HEAD`]), beside the `sk_buff`.
const COOKIE_TRUESIZE: usize = SKB + SMALL_HEAD;
const NOTIFY_WOKENUP: u8 = 1;
const NOTIFY_REMOVED: u8 = 2;
/// `si_code` of a queue's notification.
pub(crate) const SI_MESGQ: i32 = -3;
/// Linux's largest time, which a later one saturates to.
const KTIME_MAX: u64 = i64::MAX as u64;
const S_IFREG: u32 = 0o100_000;
const S_IFSOCK: u32 = 0o140_000;
const S_IFMT: u32 = 0o170_000;

/// A count of `RLIMIT_MSGQUEUE` bytes: a user namespace, by its inode, and
/// a kernel user ID (Linux's `ucounts`).
type Account = (u32, u32);

/// Where a queue charges its bytes, from the creator's count up through
/// the user namespaces it is in, and the most each may hold: the
/// creator's (real user ID, its user namespace) up to its
/// `RLIMIT_MSGQUEUE`, then each namespace's owner in the parent, up to the
/// limit the owner had when it made the namespace (`inc_rlimit_ucounts`).
pub(crate) fn accounts(
    credentials: &crate::credentials::Credentials,
    limit: u64,
) -> Vec<(Account, u64)> {
    let mut accounts = vec![((credentials.user.0.inode, credentials.uid), limit)];
    let mut user = &credentials.user.0;
    while let Some(parent) = user.users.parent() {
        accounts.push((
            (parent.inode, user.users.owner()),
            user.users.most().msgqueue,
        ));
        user = parent;
    }
    accounts
}

/// The bytes the users' queues charge against `RLIMIT_MSGQUEUE` (Linux's
/// `UCOUNT_RLIMIT_MSGQUEUE`), by [`Account`], for the whole machine.
#[derive(Default)]
pub(crate) struct Charges(Mutex<BTreeMap<Account, u64>>);

impl Charges {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<Account, u64>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Charges each of `accounts` for `bytes`, as `inc_rlimit_ucounts`:
    /// `false`, with nothing charged, when one would pass its most or what
    /// Linux's counter, a `long`, cannot hold.
    fn charge(&self, accounts: &[(Account, u64)], bytes: u64) -> bool {
        let mut charges = self.lock();
        let fits = accounts.iter().all(|&(account, most)| {
            let charged = charges.get(&account).copied().unwrap_or_default();
            charged
                .checked_add(bytes)
                .is_some_and(|total| total <= most && total < i64::MAX as u64)
        });
        if fits {
            for &(account, _) in accounts {
                *charges.entry(account).or_default() += bytes;
            }
        }
        fits
    }
    fn release(&self, accounts: &[(Account, u64)], bytes: u64) {
        let mut charges = self.lock();
        for (account, _) in accounts {
            if let Some(charged) = charges.get_mut(account) {
                *charged = charged.saturating_sub(bytes);
                if *charged == 0 {
                    charges.remove(account);
                }
            }
        }
    }
}

/// The queues of an IPC namespace: its `mqueue` filesystem's names, and
/// how many queues there are, named or still open (`mq_queues_count`).
#[derive(Clone, Default)]
pub(crate) struct Queues(Arc<Table>);

impl std::fmt::Debug for Queues {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Queues")
    }
}

struct Table {
    names: Mutex<BTreeMap<Vec<u8>, Arc<Queue>>>,
    count: Arc<AtomicUsize>,
    limits: Limits,
    /// The filesystem user and group IDs of whoever made the namespace,
    /// whom its `mqueue` root belongs to (`mqueue_fill_super`): root for the
    /// first one.
    root: (AtomicU32, AtomicU32),
    /// When a queue was last made or unlinked in it, which stamps the root
    /// (`simple_inode_init_ts`, `simple_unlink`), in nanoseconds since the
    /// epoch; when the namespace was made, or 0 until the first one's root
    /// is first used.
    mtime: AtomicI64,
    /// The root's permission bits: sticky and anyone's to write (01777)
    /// until a `chmod` of `/dev/mqueue` changes them.
    mode: AtomicU32,
    /// The kernel's own mount of its filesystem (`mq_mnt`), which `mq_open`
    /// and `mq_unlink` go by whatever mounts show it, for one that a mount
    /// shows: no other can become read-only.
    mount: std::sync::OnceLock<paludarium_vfs::HeldMount>,
}

impl Default for Table {
    fn default() -> Self {
        Self {
            names: Mutex::default(),
            count: Arc::default(),
            limits: Limits::default(),
            root: Default::default(),
            mtime: AtomicI64::new(0),
            mode: AtomicU32::new(0o1777),
            mount: std::sync::OnceLock::new(),
        }
    }
}

/// An IPC namespace's limits and defaults, as its `/proc/sys/fs/mqueue`
/// files have them (`mq_queues_max`, `mq_msg_max`, `mq_msgsize_max`,
/// `mq_msg_default`, `mq_msgsize_default`): each an `int`, which
/// `queues_max` compares as unsigned.
pub(crate) struct Limits {
    pub(crate) queues_max: AtomicI32,
    pub(crate) msg_max: AtomicI32,
    pub(crate) msgsize_max: AtomicI32,
    pub(crate) msg_default: AtomicI32,
    pub(crate) msgsize_default: AtomicI32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            queues_max: AtomicI32::new(QUEUES_MAX),
            msg_max: AtomicI32::new(MSG_MAX),
            msgsize_max: AtomicI32::new(MSGSIZE_MAX),
            msg_default: AtomicI32::new(MSG_MAX),
            msgsize_default: AtomicI32::new(MSGSIZE_MAX),
        }
    }
}

impl Queues {
    /// Records that `mount` shows its filesystem.
    pub(crate) fn shown_on(&self, mount: &paludarium_vfs::HeldMount) {
        let own = crate::files::MQUEUE_MOUNT;
        let _ = self.0.mount.set(mount.internal(own));
    }
    /// What a call by a queue's name holds of the filesystem until it is
    /// through (`mnt_want_write`): `EROFS` while that is read-only.
    fn writer(&self) -> Result<Option<paludarium_vfs::MountPin>, Errno> {
        let mount = self.0.mount.get();
        mount.map(paludarium_vfs::HeldMount::writer).transpose()
    }
    /// Records the filesystem IDs of the thread that made the namespace,
    /// whose `mqueue` root becomes theirs, and the time of day in
    /// nanoseconds `at`, which stamps the root as `mqueue_fill_super` makes
    /// it, to the second.
    pub(crate) fn made_by(&self, uid: u32, gid: u32, at: u64) {
        self.0.root.0.store(uid, Ordering::SeqCst);
        self.0.root.1.store(gid, Ordering::SeqCst);
        let at = i64::try_from(at).unwrap_or(i64::MAX);
        self.0.stamp(at - at % 1_000_000_000);
    }
    /// The root's owner and mode, for the search of it.
    pub(crate) fn root_owner_and_mode(&self) -> FileStat {
        self.0.stat()
    }
    /// The status of the namespace's `mqueue` root: a directory of the
    /// mode `chmod` gave it, its maker's, whose size counts its entries
    /// (`.`, `..` and each queue) and whose time is when the namespace was
    /// made, or a queue was last made or unlinked in it.
    fn root_stat(&self, c: &Context<'_>) -> FileStat {
        let _ = self.0.mtime(c);
        self.0.stat()
    }
    /// The namespace's limits.
    pub(crate) fn limits(&self) -> &Limits {
        &self.0.limits
    }
}

impl Table {
    fn names(&self) -> MutexGuard<'_, BTreeMap<Vec<u8>, Arc<Queue>>> {
        self.names.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Stamps the root with the time `at`.
    fn stamp(&self, at: i64) {
        self.mtime.store(at, Ordering::SeqCst);
    }
    /// [`Queues::root_stat`] as it is now.
    fn stat(&self) -> FileStat {
        let entries = self.names().len() as u64 + 2;
        FileStat {
            inode: MOUNTED_ROOT_INODE,
            size: entries * DIRENT_SIZE,
            mode: 0o040_000 | self.mode.load(Ordering::SeqCst),
            uid: self.root.0.load(Ordering::SeqCst),
            gid: self.root.1.load(Ordering::SeqCst),
            links: 2,
            mtime_ns: i128::from(self.mtime.load(Ordering::SeqCst)),
            blocks: Some(0),
            ..FileStat::default()
        }
    }
    /// The root's modification time. The first namespace's, which Linux
    /// makes as it boots and paludarium does not see made, starts at the
    /// boot, the realtime clock less the monotonic one, to the second.
    fn mtime(&self, c: &Context<'_>) -> i64 {
        if self.mtime.load(Ordering::SeqCst) == 0 {
            let clock = |id| {
                c.host
                    .clock(id)
                    .map_or(0, |nanos| i64::try_from(nanos).unwrap_or(i64::MAX))
            };
            let boot = clock(ClockId::Realtime).saturating_sub(clock(ClockId::Monotonic));
            let _ = self.mtime.compare_exchange(
                0,
                boot - boot % 1_000_000_000,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
        self.mtime.load(Ordering::SeqCst)
    }
}

/// What a queue's registration tells.
enum Notice {
    None,
    Signal {
        number: i32,
        value: u64,
    },
    Thread {
        socket: Charge,
        cookie: [u8; NOTIFY_COOKIE_LEN],
    },
}

/// A `SIGEV_THREAD` cookie's hold on its netlink socket's receive buffer,
/// which Linux charges from the registration on (`netlink_attachskb`) and
/// gives back when it is never sent (`netlink_detachskb`).
struct Charge {
    socket: Arc<dyn FileHandle>,
    sent: bool,
}

impl Charge {
    /// Queues the cookie, which keeps its charge until it is received.
    fn send(mut self, cookie: &[u8]) {
        self.sent = true;
        if let Some(socket) = crate::netlink::of(&self.socket) {
            socket.attach(cookie.to_vec(), COOKIE_TRUESIZE);
        }
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        if !self.sent
            && let Some(socket) = crate::netlink::of(&self.socket)
        {
            socket.uncharge(COOKIE_TRUESIZE);
        }
    }
}

/// The process `mq_notify` registered (`notify_owner`, its ID's handing
/// out), as many `exec`s in as it was then (`notify_self_exec_id`), and its
/// user namespace, which shows the sender's user ID.
struct Registration {
    owner: crate::processes::KeptTask,
    execs: u64,
    user: crate::users::UserNs,
    notice: Notice,
}

impl Registration {
    fn kind(&self) -> i32 {
        match self.notice {
            Notice::None => SIGEV_NONE,
            Notice::Signal { .. } => SIGEV_SIGNAL,
            Notice::Thread { .. } => SIGEV_THREAD,
        }
    }
    /// Gives up the registration without a message (`remove_notification`):
    /// a `SIGEV_THREAD` socket is told `NOTIFY_REMOVED`.
    fn remove(self) {
        if let Notice::Thread { socket, mut cookie } = self.notice {
            cookie[NOTIFY_COOKIE_LEN - 1] = NOTIFY_REMOVED;
            socket.send(&cookie);
        }
    }
}

/// What a waiting receiver or sender is told: nothing yet, or that its
/// message was taken or given (`STATE_READY`).
#[derive(Default)]
struct Waiter {
    /// A receiver's message, once given, or a sender's, until taken.
    message: Mutex<Option<(u32, Vec<u8>)>>,
    ready: AtomicBool,
}

impl Waiter {
    fn message(&self) -> MutexGuard<'_, Option<(u32, Vec<u8>)>> {
        self.message.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Default)]
struct State {
    /// By priority, each in the order sent.
    messages: BTreeMap<u32, VecDeque<Vec<u8>>>,
    /// How many there are (`mq_curmsgs`) and their bytes (`qsize`).
    count: i64,
    bytes: u64,
    receivers: VecDeque<Arc<Waiter>>,
    senders: VecDeque<Arc<Waiter>>,
    registration: Option<Registration>,
    /// Bumped whenever Linux wakes the queue's pollers, so edge-triggered
    /// `epoll` sees each change.
    epoch: u64,
}

impl State {
    /// Drops the registration of the process `pid` names, if it has the
    /// queue's (`remove_notification`).
    fn unregister(&mut self, pid: crate::processes::TaskRef) {
        if self
            .registration
            .as_ref()
            .is_some_and(|registration| registration.owner.task == pid)
            && let Some(registration) = self.registration.take()
        {
            registration.remove();
        }
    }
    fn insert(&mut self, priority: u32, text: Vec<u8>) {
        self.count += 1;
        self.bytes += text.len() as u64;
        self.messages.entry(priority).or_default().push_back(text);
    }
    /// The first message of the highest priority (`msg_get`).
    fn take(&mut self) -> Option<(u32, Vec<u8>)> {
        let mut entry = self.messages.last_entry()?;
        let priority = *entry.key();
        let text = entry.get_mut().pop_front()?;
        if entry.get().is_empty() {
            entry.remove();
        }
        self.count -= 1;
        self.bytes -= text.len() as u64;
        Some((priority, text))
    }
}

/// A queue: its attributes, its file's owner and mode, and its state
/// (`struct mqueue_inode_info`).
pub(crate) struct Queue {
    maxmsg: i64,
    msgsize: i64,
    /// Its name in the `mqueue` filesystem, and whether that still names it.
    name: Vec<u8>,
    linked: AtomicBool,
    uid: AtomicU32,
    gid: AtomicU32,
    mode: AtomicU32,
    inode: u64,
    /// When it was made, or last sent to or received from (Linux's
    /// `simple_inode_init_ts`), in nanoseconds since the epoch, to the
    /// second.
    mtime: AtomicI64,
    /// Its file's size: `FILENT_SIZE`, or what a truncate set.
    size: AtomicU64,
    state: Mutex<State>,
    /// Notified whenever a waiter is told, or the queue changes.
    token: WaitToken,
    hub: Arc<ReadinessHub>,
    processes: Weak<Processes>,
    /// What it is counted and charged in, released when the queue goes.
    count: Arc<AtomicUsize>,
    charges: Arc<Charges>,
    charged: (Vec<(Account, u64)>, u64),
    heard: Heard,
}

/// Whom what is done with a queue, or with the root of its file system, is
/// told to: the watches on it and, where that file system is mounted, on
/// `/dev/mqueue`.
struct Heard {
    caches: Arc<crate::page_cache::PageCaches>,
    device: u64,
    mounted: bool,
}

impl Heard {
    fn of(c: &Context<'_>, queues: &Queues) -> Self {
        Self {
            caches: Arc::clone(&c.files.caches),
            device: c.files.mqueue_device,
            mounted: Arc::ptr_eq(&queues.0, &c.processes.mqueue_mount.0),
        }
    }
    /// The root as the directory of the queue `name`, if it is mounted.
    fn directory<'a>(&self, name: &'a [u8]) -> Option<((u64, u64), &'a [u8])> {
        self.mounted
            .then_some(((self.device, MOUNTED_ROOT_INODE), name))
    }
    /// The queue `name` was made (`fsnotify_create`).
    fn made(&self, name: &[u8]) {
        if self.caches.notify.watching() {
            self.caches.notify.made_name(self.directory(name));
        }
    }
    /// The queue `name` was unlinked (`fsnotify_delete`).
    fn unlinked(&self, name: &[u8]) {
        if self.caches.notify.watching() {
            self.caches.notify.made_name_gone(self.directory(name));
        }
    }
    /// A change of the root (`fsnotify_change`).
    fn root_changed(&self, stat: impl FnOnce() -> FileStat, mask: u32) {
        let notify = &self.caches.notify;
        if mask != 0 && !crate::inotify::kept_change(mask) && notify.watching() {
            notify.made_event(None, (self.device, &stat()), false, mask, (false, false));
        }
    }
}

/// What tells the watches of an open queue of its open, reads and last close
/// (`fsnotify_file`), as its open file description goes.
struct Opened {
    queue: Arc<Queue>,
    writing: bool,
}
impl crate::made_events::Tell for Opened {
    fn tell(&self, mask: u32) {
        self.queue.tell(mask, true);
    }
    fn tell_change(&self, mask: u32) {
        self.queue.tell(mask, false);
    }
    fn device(&self) -> u64 {
        self.queue.heard.device
    }
    /// The queue itself says which it is.
    fn again(&self) -> crate::made_events::Again {
        crate::made_events::Again::default()
    }
    fn watched_by_link(&self) -> u64 {
        self.device()
    }
}
impl Drop for Opened {
    fn drop(&mut self) {
        self.queue.tell(
            if self.writing {
                crate::inotify::CLOSE_WRITE
            } else {
                crate::inotify::CLOSE_NOWRITE
            },
            true,
        );
    }
}
/// Tells the watches of the open of the queue `file` is, then of its
/// `O_TRUNC`, and gives what tells them the rest. None for another file.
pub(crate) fn opened(file: &dyn FileHandle) -> Option<Arc<dyn crate::made_events::Tell>> {
    let file = file.as_any()?.downcast_ref::<QueueFile>()?;
    file.queue.tell(crate::inotify::OPEN, true);
    let truncated = file.truncated.swap(0, Ordering::SeqCst);
    if truncated != 0 {
        file.queue.tell(truncated, false);
    }
    Some(Arc::new(Opened {
        queue: Arc::clone(&file.queue),
        writing: file.writable(),
    }))
}

impl Drop for Queue {
    /// A registration its process left goes with the queue, its
    /// `SIGEV_THREAD` socket told, as Linux master's `mqueue_evict_inode`
    /// (since eb85469f0dd6, a fix for stable kernels).
    fn drop(&mut self) {
        let state = self.state.get_mut();
        let state = state.unwrap_or_else(PoisonError::into_inner);
        if let Some(registration) = state.registration.take() {
            registration.remove();
        }
        self.count.fetch_sub(1, Ordering::SeqCst);
        self.charges.release(&self.charged.0, self.charged.1);
        // An unlinked one ends here, not one whose namespace goes.
        let notify = &self.heard.caches.notify;
        if !*self.linked.get_mut() && notify.watching() {
            notify.made_gone((self.heard.device, &self.stat()));
        }
    }
}

impl Queue {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Tells the queue's watches, and by its name those of its directory, of
    /// `mask`: something done with an open file of it, or a change of it.
    fn tell(&self, mask: u32, opened: bool) {
        let notify = &self.heard.caches.notify;
        if notify.watching() {
            notify.made_event(
                self.heard.directory(&self.name),
                (self.heard.device, &self.stat()),
                false,
                mask,
                (opened, !self.linked.load(Ordering::SeqCst)),
            );
        }
    }
    /// Tells the queue's own watches that a name of it went
    /// (`fsnotify_link_count`).
    fn tell_unlinked(&self) {
        let notify = &self.heard.caches.notify;
        if notify.watching() {
            let file = (self.heard.device, &self.stat());
            notify.made_event(None, file, false, crate::inotify::ATTRIB, (false, false));
        }
    }
    fn changed(&self, state: &mut State) {
        state.epoch = state.epoch.wrapping_add(1);
        self.token.notify();
        self.hub.changed();
    }
    fn stat(&self) -> FileStat {
        FileStat {
            inode: self.inode,
            size: self.size.load(Ordering::SeqCst),
            mode: S_IFREG | self.mode.load(Ordering::SeqCst),
            uid: self.uid.load(Ordering::SeqCst),
            gid: self.gid.load(Ordering::SeqCst),
            links: u64::from(self.linked.load(Ordering::SeqCst)),
            mtime_ns: i128::from(self.mtime.load(Ordering::SeqCst)),
            blocks: Some(0),
            ..FileStat::default()
        }
    }
    /// Tells the registered process of a message that came to the empty
    /// queue from process `sender` with real user ID `uid`, and drops the
    /// registration (`__do_notify`), then wakes the pollers.
    fn notify(&self, state: &mut State, sender: u32, uid: u32) {
        if state.count == 1
            && let Some(registration) = state.registration.take()
        {
            match registration.notice {
                Notice::None => {}
                Notice::Signal { number, value } => {
                    let uid = registration.user.shown(Kind::User, uid);
                    // One whose process is gone signals no one, not the next
                    // to have its ID.
                    if let Some(processes) = self.processes.upgrade()
                        && processes.refers(registration.owner.task)
                    {
                        processes.notify_message_queue(
                            registration.owner.task.id,
                            registration.execs,
                            number,
                            sender,
                            uid,
                            value,
                        );
                    }
                }
                Notice::Thread { socket, mut cookie } => {
                    cookie[NOTIFY_COOKIE_LEN - 1] = NOTIFY_WOKENUP;
                    socket.send(&cookie);
                }
            }
        }
        self.changed(state);
    }
    /// The state line `read` gives (`mqueue_read_file`), with the
    /// registered process as `space` numbers it.
    fn line(&self, space: &Namespace) -> Vec<u8> {
        let state = self.lock();
        let (kind, signal, pid) = state.registration.as_ref().map_or((0, 0, 0), |r| {
            let signal = match r.notice {
                Notice::Signal { number, .. } => number,
                _ => 0,
            };
            (r.kind(), signal, r.owner.number(space))
        });
        state_line(state.bytes, kind, signal, pid)
    }
}

/// An open queue: a descriptor's file (`mqueue_file_operations`).
pub(crate) struct QueueFile {
    /// Its `f_pos_lock` ([`FileHandle::position_lock`]).
    position_lock: Mutex<()>,
    queue: Arc<Queue>,
    /// The access mode and `O_NONBLOCK`.
    flags: AtomicU32,
    position: AtomicU64,
    /// The PID namespace of whoever opened it, which `read` numbers the
    /// registered process in.
    space: Arc<Namespace>,
    /// The directory its link in `/proc/self/fd` names it in: none for
    /// `mq_open`'s, whose filesystem is mounted nowhere, `/dev/mqueue` for
    /// one opened there.
    mounted: &'static [u8],
    /// Whether it was opened with `O_LARGEFILE`, as `open` gives every file
    /// on x86-64 and `mq_open` does not.
    largefile: bool,
    /// The events of the change its open's `O_TRUNC` made, which are told
    /// after the open.
    truncated: AtomicU32,
}

impl QueueFile {
    /// What its link in `/proc/self/fd` reads: the queue's path in its
    /// filesystem, or under `/dev/mqueue` if opened there, marked
    /// ` (deleted)` once unlinked.
    pub(crate) fn link_target(&self) -> Vec<u8> {
        let mut path = [self.mounted, b"/", self.queue.name.as_slice()].concat();
        if !self.queue.linked.load(Ordering::SeqCst) {
            path.extend_from_slice(b" (deleted)");
        }
        path
    }
    fn readable(&self) -> bool {
        matches!(self.flags() & O_ACCMODE, 0 | 2)
    }
    fn writable(&self) -> bool {
        matches!(self.flags() & O_ACCMODE, 1 | 2)
    }
    fn nonblocking(&self) -> bool {
        self.flags() & NONBLOCK != 0
    }
}

impl FileHandle for QueueFile {
    fn operations(&self) -> paludarium_host::Operations {
        paludarium_host::Operations::Read
    }
    fn position_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.position_lock)
    }
    /// `mqueue_poll_file`: readable with a message, writable with room,
    /// whatever the access mode.
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        let state = self.queue.lock();
        let mut mask = 0;
        if state.count != 0 {
            mask |= INPUT;
        }
        if state.count < self.queue.maxmsg {
            mask |= ROOM;
        }
        Ok((mask, state.epoch, state.epoch))
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if !self.readable() {
            return Err(Errno::EBADF);
        }
        let line = self.queue.line(&self.space);
        let at = usize::try_from(self.position.load(Ordering::SeqCst)).unwrap_or(usize::MAX);
        let Some(rest) = line.get(at..) else {
            return Ok(0);
        };
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        self.position.fetch_add(n as u64, Ordering::SeqCst);
        Ok(n)
    }
    /// It has no `write` (`EINVAL`), once the access mode lets it write.
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        if self.writable() {
            Err(Errno::EINVAL)
        } else {
            Err(Errno::EBADF)
        }
    }
    /// The end is the file's size, up to which all is data (`ENXIO` for an
    /// offset that is not before it).
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        const ENXIO: Errno = Errno(6);
        let size = self.queue.size.load(Ordering::SeqCst);
        let base = match whence {
            0 => 0,
            1 => self.position.load(Ordering::SeqCst) as i64,
            2 => size as i64,
            3 | 4 => {
                let offset = u64::try_from(offset).ok().filter(|at| *at < size);
                let found = offset.ok_or(ENXIO)?;
                let found = if whence == 3 { found } else { size };
                self.position.store(found, Ordering::SeqCst);
                return Ok(found);
            }
            _ => return Err(Errno::EINVAL),
        };
        let position = base.checked_add(offset).ok_or(Errno::EINVAL)?;
        if position < 0 {
            return Err(Errno::EINVAL);
        }
        self.position.store(position as u64, Ordering::SeqCst);
        Ok(position as u64)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(self.queue.stat())
    }
    /// A truncate sets the size the file reports, as Linux's
    /// `simple_setattr` does, and nothing else: `EINVAL` for a description
    /// not open for writing, or past `MAX_NON_LFS` without `O_LARGEFILE`
    /// (`do_ftruncate`), and `EFBIG` for growing past `MAX_NON_LFS`
    /// (`inode_newsize_ok`).
    fn truncate(&self, size: u64) -> Result<(), Errno> {
        if !self.writable() || size > MAX_NON_LFS && !self.largefile {
            return Err(Errno::EINVAL);
        }
        if size > MAX_NON_LFS && size > self.queue.size.load(Ordering::SeqCst) {
            return Err(Errno(27)); // EFBIG
        }
        self.queue.size.store(size, Ordering::SeqCst);
        self.notify_change(crate::inotify::MODIFY);
        Ok(())
    }
    /// One made as a part of several is told with them.
    fn notify_change(&self, mask: u32) {
        if mask != 0 && !crate::inotify::kept_change(mask) {
            self.queue.tell(mask, false);
        }
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn reopens(&self) -> bool {
        true
    }
    /// A new description of the queue's file with the access mode and
    /// `O_NONBLOCK` of `flags`, as a truncate of its path opens it.
    fn reopen(&self, flags: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        Ok(Arc::new(QueueFile {
            position_lock: Mutex::default(),
            queue: Arc::clone(&self.queue),
            flags: AtomicU32::new(flags & (O_ACCMODE | NONBLOCK)),
            position: AtomicU64::new(0),
            space: Arc::clone(&self.space),
            mounted: self.mounted,
            largefile: true,
            truncated: AtomicU32::new(0),
        }))
    }
    /// `utimensat` and `futimens` set the modification time, to the second
    /// as `notify_change` truncates it; the access time is not kept.
    fn set_times(&self, atime: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        if let Some(mtime) = mtime {
            self.queue.mtime.store(to_second(mtime), Ordering::SeqCst);
        }
        self.notify_change(times_mask(atime, mtime));
        Ok(())
    }
    /// `fchmod` and `fchown` change the queue's file, as on Linux.
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.queue.mode.store(mode & 0o7777, Ordering::SeqCst);
        self.notify_change(crate::inotify::ATTRIB);
        Ok(())
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        if let Some(uid) = uid {
            self.queue.uid.store(uid, Ordering::SeqCst);
        }
        if let Some(gid) = gid {
            self.queue.gid.store(gid, Ordering::SeqCst);
        }
        if uid.is_some() || gid.is_some() {
            self.notify_change(crate::inotify::ATTRIB);
        }
        Ok(())
    }
    fn flags(&self) -> u32 {
        self.flags.load(Ordering::SeqCst)
    }
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        crate::files::keep_setfl(&self.flags, flags);
        Ok(())
    }
}

fn result(value: Result<u64, Errno>) -> Outcome {
    Outcome::Return(value.unwrap_or_else(Errno::to_syscall_return))
}

/// The time of day in nanoseconds, in whole seconds, which a queue's file
/// times are in: the `mqueue` filesystem sets no `s_time_gran`, so Linux
/// keeps its times to the second (`timestamp_truncate`).
fn now(c: &Context<'_>) -> i64 {
    let nanos = c
        .host
        .clock(ClockId::Realtime)
        .map_or(0, |nanos| i64::try_from(nanos).unwrap_or(i64::MAX));
    nanos - nanos % 1_000_000_000
}

/// The queues of the calling thread's IPC namespace.
fn queues(c: &Context<'_>) -> Queues {
    c.group.namespaces(c.tid).ipc.space.mq.clone()
}

/// A name as `getname` reads it: `EFAULT`, `ENAMETOOLONG` from 4096 bytes,
/// `ENOENT` for an empty one.
fn name(c: &Context<'_>, addr: u64) -> Result<Vec<u8>, Errno> {
    let name = crate::files::string(c, addr)?;
    if name.is_empty() {
        return Err(Errno::ENOENT);
    }
    Ok(name)
}

/// The `mqueue` root's lookup of `name` (`lookup_noperm` and
/// `simple_lookup`): `EACCES` for `.`, `..` or one with a `/`,
/// `ENAMETOOLONG` past 255 bytes.
fn look_up(name: &[u8]) -> Result<(), Errno> {
    if name == b"." || name == b".." || name.contains(&b'/') {
        return Err(Errno::EACCES);
    }
    if name.len() > 255 {
        return Err(Errno::ENAMETOOLONG);
    }
    Ok(())
}

/// The queue `fd` opens: `EBADF` for no descriptor or another file.
fn queue_file(c: &Context<'_>, fd: u64) -> Result<Arc<dyn FileHandle>, Errno> {
    let file = c.files.descriptor(u64::from(fd as u32))?.file;
    file.as_any()
        .is_some_and(|any| any.is::<QueueFile>())
        .then_some(file)
        .ok_or(Errno::EBADF)
}

fn as_queue(file: &Arc<dyn FileHandle>) -> &QueueFile {
    file.as_any()
        .and_then(|any| any.downcast_ref::<QueueFile>())
        .unwrap_or_else(|| unreachable!("checked by queue_file()"))
}

/// `mq_open(name, oflag, mode, attr)`, in Linux's order (`do_mq_open`,
/// `prepare_open`, `mqueue_create_attr`, `mqueue_get_inode`): the
/// attributes are read (`EFAULT`), then the name ([`name`]), a descriptor
/// (`EMFILE`). A name not in use is `ENOENT` without `O_CREAT`; with it, a
/// new queue past `queues_max` is `ENOSPC`, attributes of no messages or
/// bytes, or past the limits, `EINVAL`, and past `RLIMIT_MSGQUEUE`
/// `EMFILE`. A name in use is `EEXIST` with
/// `O_CREAT | O_EXCL`, an access mode of 3 `EINVAL`, and a mode its
/// permissions do not grant `EACCES`. While the namespace's `mqueue`
/// filesystem is read-only a queue is neither made nor opened for writing
/// (`EROFS`, before the permissions), and one opened for writing keeps it
/// from becoming so.
pub(crate) fn sys_mq_open(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    result(mq_open(c, a[0], a[1] as u32, a[2] as u32 & 0o7777, a[3]))
}

fn mq_open(c: &mut Context<'_>, at: u64, flags: u32, mode: u32, attr: u64) -> Result<u64, Errno> {
    let attr = if attr == 0 {
        None
    } else {
        let mut bytes = [0u8; ATTR_SIZE];
        c.mem
            .read(GuestAddr(attr), &mut bytes)
            .map_err(|_| Errno::EFAULT)?;
        let field =
            |at: usize| i64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or_default());
        Some((field(8), field(16)))
    };
    let name = name(c, at)?;
    // `get_unused_fd_flags`: a descriptor, before anything else.
    let fd = c.files.reserve(c.group.nofile())?;
    let opened = open_queue(c, &name, flags, mode, attr);
    let (queue, keeps) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            c.files.unreserve(fd);
            return Err(error);
        }
    };
    let file = Arc::new(QueueFile {
        position_lock: Mutex::default(),
        queue,
        flags: AtomicU32::new(flags & (O_ACCMODE | NONBLOCK)),
        position: AtomicU64::new(0),
        space: c.pid_space(),
        mounted: b"",
        largefile: false,
        truncated: AtomicU32::new(0),
    });
    let mut d = crate::files::Descriptor::unnamed(file, true);
    d.keeps = keeps.map(Arc::new);
    d.told = self::opened(&*d.file);
    c.files.fill(fd, d);
    Ok(u64::from(fd))
}

/// The queue `name` names, made with `O_CREAT` if there is none, and what its
/// description keeps of the filesystem's mount.
fn open_queue(
    c: &Context<'_>,
    name: &[u8],
    flags: u32,
    mode: u32,
    attr: Option<(i64, i64)>,
) -> Result<(Arc<Queue>, Option<paludarium_vfs::MountPin>), Errno> {
    look_up(name)?;
    let queues = queues(c);
    let writer = queues.writer();
    #[cfg(test)]
    crate::page_cache::before_writer();
    let read_only = writer.as_ref().err().copied();
    let queue = open_in(c, &queues, name, flags, mode, attr, read_only)?;
    // Taken while what the whole call holds still keeps the mount writable.
    let keeps = if paludarium_host::fs::lets_write(flags) {
        writer?
    } else {
        queues.0.mount.get().map(paludarium_vfs::HeldMount::pin)
    };
    Ok((queue, keeps))
}

/// A queue of `queues`, made with `O_CREAT` if there is none: with
/// `read_only` it is neither made nor opened for writing.
fn open_in(
    c: &Context<'_>,
    queues: &Queues,
    name: &[u8],
    flags: u32,
    mode: u32,
    attr: Option<(i64, i64)>,
    read_only: Option<Errno>,
) -> Result<Arc<Queue>, Errno> {
    let refused = |changes: bool| match read_only {
        Some(error) if changes => Err(error),
        _ => Ok(()),
    };
    let root = queues.root_stat(c);
    let mut names = queues.0.names();
    if let Some(queue) = names.get(name) {
        if crate::permissions::OpenIntent::of(flags).makes_only() {
            return Err(Errno::EEXIST);
        }
        if flags & O_ACCMODE == 3 {
            return Err(Errno::EINVAL);
        }
        // `inode_permission` with MAY_READ, MAY_WRITE or both.
        let mask = [4, 2, 6][(flags & O_ACCMODE) as usize];
        refused(mask & 2 != 0)?;
        crate::permissions::permission(&c.process.credentials, &queue.stat(), mask)?;
        return Ok(Arc::clone(queue));
    }
    if !crate::permissions::OpenIntent::of(flags).create {
        return Err(Errno::ENOENT);
    }
    refused(true)?;
    // `vfs_mkobj`'s `may_create`: writing and searching the root.
    crate::permissions::permission(&c.process.credentials, &root, 3)?;
    // `vfs_mkobj` keeps the set-ID and sticky bits.
    let mode = mode & !c.files.umask() & 0o7777;
    let queue = Arc::new(create(c, queues, name, mode, attr)?);
    names.insert(name.to_vec(), Arc::clone(&queue));
    queues.0.stamp(now(c));
    // Still under the lock of the names, as Linux's root is locked: the last
    // event of a name tells whether it is there.
    queue.heard.made(name);
    Ok(queue)
}

/// A new queue with permissions `mode` and attributes `attr` (the most
/// messages and bytes of one), else the defaults.
fn create(
    c: &Context<'_>,
    queues: &Queues,
    name: &[u8],
    mode: u32,
    attr: Option<(i64, i64)>,
) -> Result<Queue, Errno> {
    let credentials = &c.process.credentials;
    let resource = credentials.capable(CAP_SYS_RESOURCE);
    let count = &queues.0.count;
    let limit = |value: &AtomicI32| i64::from(value.load(Ordering::SeqCst));
    let limits = queues.limits();
    let queues_max = limits.queues_max.load(Ordering::SeqCst) as u32;
    if count.load(Ordering::SeqCst) >= queues_max as usize && !resource {
        return Err(Errno::ENOSPC);
    }
    let (msg_max, msgsize_max) = (limit(&limits.msg_max), limit(&limits.msgsize_max));
    let (maxmsg, msgsize) = attr.unwrap_or((
        msg_max.min(limit(&limits.msg_default)),
        msgsize_max.min(limit(&limits.msgsize_default)),
    ));
    if maxmsg <= 0 || msgsize <= 0 {
        return Err(Errno::EINVAL);
    }
    let (most, largest) = if resource {
        (i64::from(HARD_MSGMAX), i64::from(HARD_MSGSIZEMAX))
    } else {
        (msg_max, msgsize_max)
    };
    if maxmsg > most || msgsize > largest {
        return Err(Errno::EINVAL);
    }
    // Both are positive and within the hard limits, so nothing overflows.
    let (maxmsg_u, msgsize_u) = (maxmsg as u64, msgsize as u64);
    let bytes =
        maxmsg_u * msgsize_u + maxmsg_u * MSG_MSG_SIZE + maxmsg_u.min(MQ_PRIO_MAX) * TREE_NODE_SIZE;
    let charges = Arc::clone(&c.processes.mqueue_charges);
    let accounts = accounts(credentials, c.processes.soft_limit(c.process.pid, 12));
    if !charges.charge(&accounts, bytes) {
        return Err(Errno::EMFILE);
    }
    count.fetch_add(1, Ordering::SeqCst);
    let created = now(c);
    Ok(Queue {
        maxmsg,
        msgsize,
        name: name.to_vec(),
        linked: AtomicBool::new(true),
        uid: AtomicU32::new(credentials.fsuid),
        gid: AtomicU32::new(credentials.fsgid),
        mode: AtomicU32::new(mode),
        inode: own_inode(),
        mtime: AtomicI64::new(created),
        size: AtomicU64::new(FILENT_SIZE as u64),
        state: Mutex::default(),
        token: WaitToken::default(),
        hub: Arc::clone(&c.files.readiness),
        processes: Arc::downgrade(c.processes),
        count: Arc::clone(count),
        charges,
        charged: (accounts, bytes),
        heard: Heard::of(c, queues),
    })
}

/// `mq_unlink(name)`: the name ([`name`]), `EROFS` while the `mqueue`
/// filesystem is read-only, `ENOENT` for a name not in use,
/// then `vfs_unlink`'s checks on the sticky root, which only the queue's
/// owner, the root's (root) or `CAP_FOWNER` passes (`EPERM`). The queue
/// lasts while it is open.
pub(crate) fn sys_mq_unlink(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    result(mq_unlink(c, a[0]))
}

fn mq_unlink(c: &Context<'_>, at: u64) -> Result<u64, Errno> {
    let name = name(c, at)?;
    let queues = queues(c);
    let _held = queues.writer()?;
    look_up(&name)?;
    unlink_in(c, &queues, &name)
}

/// [`mq_unlink`] of `name` in `queues`.
fn unlink_in(c: &Context<'_>, queues: &Queues, name: &[u8]) -> Result<u64, Errno> {
    let root = queues.root_stat(c);
    let mut names = queues.0.names();
    let queue = names.get(name).ok_or(Errno::ENOENT)?;
    let credentials = &c.process.credentials;
    let stat = queue.stat();
    // `may_delete`: writing and searching the root, then its sticky bit.
    crate::permissions::permission(credentials, &root, 3)?;
    if root.mode & 0o1000 != 0
        && credentials.fsuid != stat.uid
        && credentials.fsuid != root.uid
        && !crate::permissions::capable(credentials, &stat, CAP_FOWNER)
    {
        return Err(Errno::EPERM);
    }
    if let Some(queue) = names.remove(name) {
        queue.linked.store(false, Ordering::SeqCst);
        queues.0.stamp(now(c));
        // Under the lock of the names, as in [`open_in`]. One that nothing has
        // open ends before its directory hears of it.
        queue.tell_unlinked();
        let heard = Heard::of(c, queues);
        drop(queue);
        heard.unlinked(name);
    }
    Ok(0)
}

/// The name a path under `/dev/mqueue` gives, where the first IPC
/// namespace's `mqueue` filesystem is mounted, as systemd mounts it when
/// Linux boots.
pub(crate) fn mounted_name(path: &[u8]) -> Option<&[u8]> {
    path.strip_prefix(b"/dev/mqueue/")
        .filter(|name| !name.is_empty() && !name.contains(&b'/'))
}

/// The mounted filesystem's queues: the first IPC namespace's.
fn mounted(c: &Context<'_>) -> Queues {
    c.processes.mqueue_mount.clone()
}

/// `/dev/mqueue`'s status: the first IPC namespace's root
/// ([`Queues::root_stat`]), a directory of mode 01777 until `chmod` changes
/// it, whose mode then rules lookups, opens, making and unlinking there.
pub(crate) fn mounted_root_stat(c: &Context<'_>) -> FileStat {
    mounted(c).root_stat(c)
}

/// The search of `/dev/mqueue` a lookup of a name in it makes
/// (`may_lookup`): `EACCES` unless the caller may search the root.
fn search_root(c: &Context<'_>) -> Result<(), Errno> {
    let credentials = &c.process.credentials;
    if crate::permissions::unchecked(credentials) {
        return Ok(());
    }
    crate::permissions::permission(credentials, &mounted_root_stat(c), 1)
}

/// `/dev/mqueue` opened: a directory whose status is the root's now, and
/// which `fchmod`, `fchown` and `futimens` change, as `chmod`, `chown`
/// and `utimensat` of its path do (`simple_setattr`). An open checks the
/// root's permissions for reading (`may_open`, `EACCES`), one with `O_PATH`
/// none.
pub(crate) struct MountedRoot {
    /// Its `f_pos_lock` ([`FileHandle::position_lock`]).
    position_lock: Mutex<()>,
    queues: Queues,
    position: Mutex<u64>,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
    heard: Heard,
}

impl MountedRoot {
    pub(crate) fn new(c: &Context<'_>) -> Self {
        let queues = mounted(c);
        let _ = queues.0.mtime(c);
        Self {
            position_lock: Mutex::default(),
            status: Default::default(),
            heard: Heard::of(c, &queues),
            queues,
            position: Mutex::new(0),
        }
    }
    /// The root as an open of it with `flags` gets it.
    pub(crate) fn open(c: &Context<'_>, flags: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        if crate::files::opens_to_write(flags) {
            return Err(Errno::EISDIR);
        }
        let root = Self {
            status: crate::files::StatusFlags::opened(flags),
            ..Self::new(c)
        };
        const O_PATH: u32 = 0o10_000_000;
        if flags & O_PATH == 0 {
            crate::permissions::permission(&c.process.credentials, &root.queues.0.stat(), 4)?;
        }
        Ok(Arc::new(root))
    }
}

impl FileHandle for MountedRoot {
    fn position_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.position_lock)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EISDIR)
    }
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EBADF)
    }
    /// From the start or the current entry; a directory has no end to seek
    /// from.
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        let mut position = self.position.lock().unwrap_or_else(PoisonError::into_inner);
        let base = match whence {
            0 => 0,
            1 => *position,
            _ => return Err(Errno::EINVAL),
        };
        *position = base.checked_add_signed(offset).ok_or(Errno::EINVAL)?;
        Ok(*position)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(self.queues.0.stat())
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EISDIR)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.status.of(0o200_000)
    }
    /// `F_SETFL`, as Linux's `setfl`.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.queues.0.mode.store(mode & 0o7777, Ordering::SeqCst);
        self.notify_change(crate::inotify::ATTRIB);
        Ok(())
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        if let Some(uid) = uid {
            self.queues.0.root.0.store(uid, Ordering::SeqCst);
        }
        if let Some(gid) = gid {
            self.queues.0.root.1.store(gid, Ordering::SeqCst);
        }
        if uid.is_some() || gid.is_some() {
            self.notify_change(crate::inotify::ATTRIB);
        }
        Ok(())
    }
    fn set_times(&self, atime: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        if let Some(mtime) = mtime {
            self.queues.0.stamp(to_second(mtime));
        }
        self.notify_change(times_mask(atime, mtime));
        Ok(())
    }
    fn notify_change(&self, mask: u32) {
        self.heard.root_changed(|| self.queues.0.stat(), mask);
    }
}

/// The events of a change of these times.
fn times_mask(atime: Option<i128>, mtime: Option<i128>) -> u32 {
    crate::inotify::Notifier::times_mask(atime.is_some(), mtime.is_some())
}

/// A time in nanoseconds to the second, as `notify_change` truncates the
/// `mqueue` filesystem's times, within an `i64`.
fn to_second(nanos: i128) -> i64 {
    let whole = nanos - nanos.rem_euclid(1_000_000_000);
    i64::try_from(whole).unwrap_or(if whole < 0 { i64::MIN } else { i64::MAX })
}

/// A new description of the queue `file` holds, as an open of its link in
/// `/proc/self/fd` with `flags` makes one (`do_dentry_open` of the inode):
/// `ENOTDIR` with `O_DIRECTORY`, the queue's permissions for the access
/// mode and for writing with `O_TRUNC` (`EACCES`), which then truncates it
/// as [`open_mounted`] does. With it comes the write access to `mount` that it
/// took, which the caller holds until the description has its own.
pub(crate) fn reopened(
    c: &Context<'_>,
    file: &Arc<dyn FileHandle>,
    flags: u32,
    mount: Option<&paludarium_vfs::HeldMount>,
) -> Result<(Arc<dyn FileHandle>, Option<paludarium_vfs::MountPin>), Errno> {
    const O_DIRECTORY: u32 = 0o200_000;
    if flags & O_DIRECTORY != 0 {
        return Err(Errno::ENOTDIR);
    }
    let queue = &as_queue(file).queue;
    let access = match mount {
        Some(mount) => write_access(c, &queue.stat(), flags, mount)?,
        None => None,
    };
    let mut mask = [4, 2, 6, 6][(flags & O_ACCMODE) as usize];
    if flags & O_TRUNC != 0 {
        mask |= 2;
    }
    crate::permissions::permission(&c.process.credentials, &queue.stat(), mask)?;
    let reopened = file.reopen(flags)?;
    if flags & O_TRUNC != 0 {
        empty(c, &reopened);
    }
    Ok((reopened, access))
}
/// Truncates the queue `file` was just opened at to nothing, as its
/// `O_TRUNC` asks (`handle_truncate`), dropping its set-ID bits: one change,
/// told after the open.
fn empty(c: &Context<'_>, file: &Arc<dyn FileHandle>) {
    let open = as_queue(file);
    let ((), told) = crate::inotify::as_one_change(|| {
        open.queue.size.store(0, Ordering::SeqCst);
        open.queue.mtime.store(now(c), Ordering::SeqCst);
        open.notify_change(crate::inotify::MODIFY);
        crate::permissions::remove_set_ids(&c.process.credentials, &**file);
    });
    open.truncated.store(told, Ordering::SeqCst);
}
const MOUNTED_ROOT_INODE: u64 = 1;
/// The inode number of a new queue, which is never its root's.
fn own_inode() -> u64 {
    match crate::files::anonymous_inode() {
        MOUNTED_ROOT_INODE => crate::files::anonymous_inode(),
        inode => inode,
    }
}

/// The status of the queue `/dev/mqueue/<name>` names (`ENOENT` for none).
pub(crate) fn mounted_stat(c: &Context<'_>, name: &[u8]) -> Result<FileStat, Errno> {
    search_root(c)?;
    mounted(c)
        .0
        .names()
        .get(name)
        .map(|queue| queue.stat())
        .ok_or(Errno::ENOENT)
}

/// The file of the queue `/dev/mqueue/<name>` names, which a call on that
/// path (`chmod`, `chown`, `utimensat`, `truncate`) changes as it would
/// the file a descriptor holds: the lookup's errors, and `ENOENT` for no
/// queue.
pub(crate) fn mounted_file(c: &Context<'_>, name: &[u8]) -> Result<Arc<dyn FileHandle>, Errno> {
    search_root(c)?;
    look_up(name)?;
    let queue = mounted(c)
        .0
        .names()
        .get(name)
        .cloned()
        .ok_or(Errno::ENOENT)?;
    Ok(Arc::new(QueueFile {
        position_lock: Mutex::default(),
        queue,
        flags: AtomicU32::new(0),
        position: AtomicU64::new(0),
        space: c.pid_space(),
        mounted: b"/dev/mqueue",
        largefile: true,
        truncated: AtomicU32::new(0),
    }))
}

/// Stamps the queue `file` holds, if it is one, as `ftruncate` does
/// (`ATTR_MTIME`), where a truncate of its path does not.
pub(crate) fn truncated(c: &Context<'_>, file: &dyn FileHandle) {
    if let Some(file) = file
        .as_any()
        .and_then(|any| any.downcast_ref::<QueueFile>())
    {
        file.queue.mtime.store(now(c), Ordering::SeqCst);
    }
}

/// Whether `file` is a queue's, whose filesystem `statfs` reports.
pub(crate) fn is_queue(file: &dyn FileHandle) -> bool {
    file.as_any().is_some_and(|any| any.is::<QueueFile>())
}
/// The device that the events of `file` go by, if it is a queue or the root of
/// their file system: the one it had at the machine's start, whatever is at its
/// path for the caller.
pub(crate) fn told_device(file: &dyn FileHandle) -> Option<u64> {
    let any = file.as_any()?;
    any.downcast_ref::<QueueFile>()
        .map(|file| &file.queue.heard)
        .or_else(|| any.downcast_ref::<MountedRoot>().map(|root| &root.heard))
        .map(|heard| heard.device)
}
/// Whether `file` is of the message queue file system: a queue or its root.
pub(crate) fn is_its(file: &dyn FileHandle) -> bool {
    told_device(file).is_some()
}

/// `/dev/mqueue`'s entries: `.`, `..` (`/dev`, inode `parent`), then the
/// queues by name.
pub(crate) fn mounted_entries(
    c: &Context<'_>,
    parent: u64,
) -> Vec<paludarium_host::DirectoryEntry> {
    const DT_DIR: u8 = 4;
    const DT_REG: u8 = 8;
    let queues = mounted(c);
    let names = queues.0.names();
    [
        (b".".to_vec(), MOUNTED_ROOT_INODE, DT_DIR),
        (b"..".to_vec(), parent, DT_DIR),
    ]
    .into_iter()
    .chain(
        names
            .iter()
            .map(|(name, queue)| (name.clone(), queue.inode, DT_REG)),
    )
    .map(|(name, inode, kind)| paludarium_host::DirectoryEntry { name, inode, kind })
    .collect()
}

/// `open` of `/dev/mqueue/<name>` with `flags`, as the `mqueue`
/// filesystem's `lookup` and `create` (`mqueue_create`) answer it: a queue
/// there, else with `O_CREAT` a new one of the namespace's default
/// attributes and `mode` less the umask; `EEXIST` with `O_EXCL`, `ENOENT`
/// without `O_CREAT`, `ENOTDIR` with `O_DIRECTORY`, and the queue's
/// permissions for the access mode (`EACCES`). `O_TRUNC` asks to write too
/// (`build_open_flags`), and truncates a queue that was there to nothing,
/// stamping it and dropping its set-ID bits (`handle_truncate`), whatever
/// the access mode.
pub(crate) fn open_mounted(
    c: &Context<'_>,
    name: &[u8],
    flags: u32,
    mode: u32,
) -> Result<Arc<dyn FileHandle>, Errno> {
    const O_DIRECTORY: u32 = 0o200_000;
    #[cfg(test)]
    crate::page_cache::before_writer();
    search_root(c)?;
    look_up(name)?;
    let queues = mounted(c);
    let exists = queues.0.names().contains_key(name);
    if exists && crate::permissions::OpenIntent::of(flags).makes_only() {
        return Err(Errno::EEXIST);
    }
    if flags & O_DIRECTORY != 0 && (exists || !crate::permissions::OpenIntent::of(flags).create) {
        return Err(if exists {
            Errno::ENOTDIR
        } else {
            Errno::ENOENT
        });
    }
    // `open`'s access mode 3 asks to read and write (`ACC_MODE`), and gives
    // neither.
    let asked = if flags & O_ACCMODE == 3 {
        flags & !O_ACCMODE | 2
    } else {
        flags
    };
    let queue = open_in(c, &queues, name, asked, mode & 0o7777, None, None)?;
    let truncates = exists && flags & O_TRUNC != 0;
    if truncates {
        crate::permissions::permission(&c.process.credentials, &queue.stat(), 2)?;
    }
    let file: Arc<dyn FileHandle> = Arc::new(QueueFile {
        position_lock: Mutex::default(),
        queue,
        flags: AtomicU32::new(flags & (O_ACCMODE | NONBLOCK)),
        position: AtomicU64::new(0),
        space: c.pid_space(),
        mounted: b"/dev/mqueue",
        largefile: true,
        truncated: AtomicU32::new(0),
    });
    if truncates {
        empty(c, &file);
    }
    Ok(file)
}

/// What an open with `flags` of `/dev/mqueue/<name>`, on the mount its walk
/// came to, holds of that until it is over: write access where it may make,
/// empty or write a queue, whichever it finds; and the flags to go on with. On
/// a read-only mount (`EROFS`) those make and empty none, whatever becomes of
/// the name meanwhile. What comes before that is the open's own to tell.
pub(crate) fn before_open(
    c: &Context<'_>,
    name: &[u8],
    flags: u32,
    mount: &paludarium_vfs::HeldMount,
) -> Result<(u32, Option<paludarium_vfs::MountPin>), Errno> {
    const O_DIRECTORY: u32 = 0o200_000;
    if flags & (O_CREAT | O_TRUNC) == 0 && !paludarium_host::fs::lets_write(flags) {
        return Ok((flags, None));
    }
    let error = match mount.writer() {
        Ok(writer) => return Ok((flags, Some(writer))),
        Err(error) => error,
    };
    #[cfg(test)]
    crate::page_cache::between_steps();
    search_root(c)?;
    look_up(name)?;
    let there = mounted(c).0.names().get(name).map(|queue| queue.stat());
    match there {
        None if crate::permissions::OpenIntent::of(flags).create => Err(error),
        None => Err(Errno::ENOENT),
        Some(_) if crate::permissions::OpenIntent::of(flags).makes_only() => Err(Errno::EEXIST),
        Some(_) if flags & O_DIRECTORY != 0 => Err(Errno::ENOTDIR),
        Some(queue) => {
            // Another thread may have made the mount writable since.
            let writes = write_access(c, &queue, flags, mount)?;
            Ok((flags & !O_CREAT, writes))
        }
    }
}

/// The write access to `mount` that an open with `flags` of the queue of
/// status `queue` takes: before the queue's permissions where it empties it
/// (`mnt_want_write`), else after them.
fn write_access(
    c: &Context<'_>,
    queue: &FileStat,
    flags: u32,
    mount: &paludarium_vfs::HeldMount,
) -> Result<Option<paludarium_vfs::MountPin>, Errno> {
    if flags & O_TRUNC == 0 {
        if !paludarium_host::fs::lets_write(flags) {
            return Ok(None);
        }
        let mask = if flags & O_ACCMODE == 1 { 2 } else { 6 };
        crate::permissions::permission(&c.process.credentials, queue, mask)?;
    }
    mount.writer().map(Some)
}

/// Whether `/dev/mqueue/<name>` names a queue, after the lookup's errors.
pub(crate) fn mounted_there(c: &Context<'_>, name: &[u8]) -> Result<bool, Errno> {
    search_root(c)?;
    look_up(name)?;
    Ok(mounted(c).0.names().contains_key(name))
}

/// A new name `/dev/mqueue/<name>`, as `filename_create` and the `mqueue`
/// root's operations answer it: the lookup's errors, `EEXIST` for a name
/// in use, then `landlock`'s check (`security_path_mkdir` and the like),
/// then a queue of the namespace's default attributes and permissions
/// `mode` less the umask for a regular file (`vfs_create` and
/// `mqueue_create`), or the error in place of its mode for anything else,
/// which the root has no operation to make: `EPERM` (`mknod`, `symlink`), or
/// `EOPNOTSUPP` for `mkdir`, as on master (48bcdb86d9ff).
pub(crate) fn make_mounted(
    c: &Context<'_>,
    name: &[u8],
    regular: Result<u32, Errno>,
    landlock: impl FnOnce() -> Result<(), Errno>,
) -> Result<u64, Errno> {
    if mounted_there(c, name)? {
        return Err(Errno::EEXIST);
    }
    landlock()?;
    let mode = match regular {
        Ok(mode) => mode,
        // `vfs_mkdir`, `vfs_mknod` and `vfs_symlink` check `may_create`
        // before they find no operation.
        Err(error) => {
            may_change_root(c)?;
            return Err(error);
        }
    };
    open_in(
        c,
        &mounted(c),
        name,
        O_CREAT | O_EXCL,
        mode & 0o7777,
        None,
        None,
    )?;
    Ok(0)
}

/// `may_create` and `may_delete`'s check of the root: writing and
/// searching it (`EACCES`).
pub(crate) fn may_change_root(c: &Context<'_>) -> Result<(), Errno> {
    crate::permissions::permission(&c.process.credentials, &mounted_root_stat(c), 3)
}

/// `unlink` of `/dev/mqueue/<name>`, as [`mq_unlink`], and `rmdir`, in
/// the order of Linux's `do_unlinkat` and `do_rmdir`: the lookup
/// (`ENAMETOOLONG`, `ENOENT`), `ENOTDIR` for `unlink` of a name that ends in
/// a `slash`, then `landlock`'s check of the removal
/// (`security_path_unlink`), then `ENOTDIR` for `rmdir` of a queue, or
/// `mq_unlink`'s sticky check.
pub(crate) fn unlink_mounted(
    c: &Context<'_>,
    name: &[u8],
    directory: bool,
    slash: bool,
    landlock: impl FnOnce() -> Result<(), Errno>,
) -> Result<u64, Errno> {
    search_root(c)?;
    look_up(name)?;
    let queues = mounted(c);
    if !queues.0.names().contains_key(name) {
        return Err(Errno::ENOENT);
    }
    // `unlink` of a name with a trailing slash (`filename_unlinkat`).
    if slash && !directory {
        return Err(Errno::ENOTDIR);
    }
    landlock()?;
    if directory {
        return Err(Errno::ENOTDIR);
    }
    unlink_in(c, &queues, name)
}

/// A `struct timespec` timeout at `at`, none for a null one, as
/// `prepare_timeout` reads it (`EFAULT`) and checks it (`EINVAL` for a
/// negative time or nanoseconds past a second): its nanoseconds since the
/// epoch, up to Linux's largest time.
fn timeout(c: &Context<'_>, at: u64) -> Result<Option<u64>, Errno> {
    if at == 0 {
        return Ok(None);
    }
    let [seconds, nanos] = crate::syscalls::read_words::<2>(c.mem, at)?;
    if (seconds as i64) < 0 || nanos >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }
    Ok(Some(
        seconds
            .saturating_mul(1_000_000_000)
            .saturating_add(nanos)
            .min(KTIME_MAX),
    ))
}

/// `mq_timedsend(mqdes, msg_ptr, msg_len, msg_prio, abs_timeout)`, in
/// Linux's order (`do_mq_timedsend`): the timeout ([`timeout`]), a priority
/// from `MQ_PRIO_MAX` (`EINVAL`), the queue (`EBADF`), its access mode
/// (`EBADF` without writing), a message past `mq_msgsize` (`EMSGSIZE`), the
/// message (`EFAULT`); then to the first waiting receiver, or into the
/// queue, which tells the registered process if it was empty. A full queue
/// is `EAGAIN` with `O_NONBLOCK`, else a wait for room until the timeout
/// (`ETIMEDOUT`) or a signal (`EINTR`).
pub(crate) fn sys_mq_timedsend(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    result(mq_timedsend(c, a[0], a[1], a[2], a[3] as u32 as u64, a[4]))
}

fn mq_timedsend(
    c: &mut Context<'_>,
    fd: u64,
    at: u64,
    len: u64,
    priority: u64,
    abs: u64,
) -> Result<u64, Errno> {
    let deadline = timeout(c, abs)?;
    if priority >= MQ_PRIO_MAX {
        return Err(Errno::EINVAL);
    }
    let file = queue_file(c, fd)?;
    let open = as_queue(&file);
    if !open.writable() {
        return Err(Errno::EBADF);
    }
    let queue = &open.queue;
    if len > queue.msgsize as u64 {
        return Err(EMSGSIZE);
    }
    let mut text = vec![0u8; len as usize];
    c.mem
        .read(GuestAddr(at), &mut text)
        .map_err(|_| Errno::EFAULT)?;
    let priority = priority as u32;
    let waiter = {
        let mut state = queue.lock();
        if state.count == queue.maxmsg {
            if open.nonblocking() {
                return Err(Errno::EAGAIN);
            }
            let waiter = Arc::new(Waiter {
                message: Mutex::new(Some((priority, text))),
                ready: AtomicBool::new(false),
            });
            state.senders.push_back(Arc::clone(&waiter));
            waiter
        } else {
            if let Some(receiver) = state.receivers.pop_front() {
                // `pipelined_send`: straight to the receiver.
                *receiver.message() = Some((priority, text));
                receiver.ready.store(true, Ordering::SeqCst);
                queue.token.notify();
            } else {
                state.insert(priority, text);
                queue.notify(&mut state, c.process.pid, c.process.credentials.uid);
            }
            queue.mtime.store(now(c), Ordering::SeqCst);
            return Ok(0);
        }
    };
    wait(c, queue, &waiter, deadline, false).map(|_| 0)
}

/// `mq_timedreceive(mqdes, msg_ptr, msg_len, msg_prio, abs_timeout)`, in
/// Linux's order (`do_mq_timedreceive`): the timeout ([`timeout`]), the
/// queue (`EBADF`), its access mode (`EBADF` without reading), a buffer
/// smaller than `mq_msgsize` (`EMSGSIZE`); then the first message of the
/// highest priority, the first waiting sender's message taking its place.
/// An empty queue is `EAGAIN` with `O_NONBLOCK`, else a wait for a message
/// until the timeout (`ETIMEDOUT`) or a signal (`EINTR`). The priority and
/// then the message are written (`EFAULT`, the message gone all the same);
/// it returns the message's length.
pub(crate) fn sys_mq_timedreceive(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    result(mq_timedreceive(c, a[0], a[1], a[2], a[3], a[4]))
}

fn mq_timedreceive(
    c: &mut Context<'_>,
    fd: u64,
    at: u64,
    len: u64,
    priority_at: u64,
    abs: u64,
) -> Result<u64, Errno> {
    let deadline = timeout(c, abs)?;
    let file = queue_file(c, fd)?;
    let open = as_queue(&file);
    if !open.readable() {
        return Err(Errno::EBADF);
    }
    let queue = &open.queue;
    if len < queue.msgsize as u64 {
        return Err(EMSGSIZE);
    }
    let taken = {
        let mut state = queue.lock();
        if let Some(taken) = state.take() {
            // `pipelined_receive`: the first waiting sender's message takes
            // the room, else the pollers hear of it.
            if let Some(sender) = state.senders.pop_front() {
                if let Some((priority, text)) = sender.message().take() {
                    state.insert(priority, text);
                }
                sender.ready.store(true, Ordering::SeqCst);
                queue.token.notify();
            } else {
                queue.changed(&mut state);
            }
            queue.mtime.store(now(c), Ordering::SeqCst);
            Ok(taken)
        } else if open.nonblocking() {
            return Err(Errno::EAGAIN);
        } else {
            let waiter = Arc::new(Waiter::default());
            state.receivers.push_back(Arc::clone(&waiter));
            Err(waiter)
        }
    };
    let (priority, text) = match taken {
        Ok(taken) => taken,
        Err(waiter) => wait(c, queue, &waiter, deadline, true)?.unwrap_or_default(),
    };
    if priority_at != 0 {
        c.mem
            .write(GuestAddr(priority_at), &priority.to_le_bytes())
            .map_err(|_| Errno::EFAULT)?;
    }
    // `store_msg`'s `copy_to_user`: the text up to a fault. The priority
    // above is `put_user`, all of it or none.
    if c.copy_out(at, &text) < text.len() {
        return Err(Errno::EFAULT);
    }
    Ok(text.len() as u64)
}

/// Waits until `waiter` is told, as Linux's `wq_sleep`: then a receiver
/// has its message. Else it leaves the queue's waiters with `EINTR` for a
/// signal or the end of the thread group, or `ETIMEDOUT` once the realtime
/// clock reaches `deadline`.
fn wait(
    c: &mut Context<'_>,
    queue: &Queue,
    waiter: &Arc<Waiter>,
    deadline: Option<u64>,
    receiving: bool,
) -> Result<Option<(u32, Vec<u8>)>, Errno> {
    let leave = |error: Errno| {
        let mut state = queue.lock();
        if waiter.ready.load(Ordering::SeqCst) {
            return Ok(waiter.message().take());
        }
        let waiters = if receiving {
            &mut state.receivers
        } else {
            &mut state.senders
        };
        waiters.retain(|other| !Arc::ptr_eq(other, waiter));
        Err(error)
    };
    let mut interrupted = false;
    loop {
        let ticket = queue.token.value();
        if waiter.ready.load(Ordering::SeqCst) {
            return Ok(waiter.message().take());
        }
        c.group.drain_process(c.process);
        interrupted |= c.inbox.drain(c.process).interrupted;
        interrupted |= !c.inbox.owns_wake(c.cancellation) && c.cancellation.load(Ordering::SeqCst);
        let now = match c.host.clock(ClockId::Monotonic) {
            Ok(now) => now,
            Err(error) => return leave(error),
        };
        c.group.expire_timer(c.process, now);
        if c.group.status().is_some()
            || crate::signals::next_pending(c.process, true).is_some()
            || interrupted
        {
            return leave(EINTR);
        }
        let mut end = now
            .saturating_add(10_000_000)
            .min(crate::signals::next_deadline(c.process).unwrap_or(u64::MAX));
        if let Some(deadline) = deadline {
            let real = match c.host.clock(ClockId::Realtime) {
                Ok(real) => real,
                Err(error) => return leave(error),
            };
            if real >= deadline {
                return leave(ETIMEDOUT);
            }
            end = end.min(now.saturating_add(deadline - real));
        }
        let outcome = match crate::waits::on(
            c.host,
            &queue.token,
            ticket,
            Some((ClockId::Monotonic, end)),
            c.cancellation,
        ) {
            Err(error) if error == Errno::ENOSYS => {
                crate::waits::until(c.host, ClockId::Monotonic, end, c.cancellation)
            }
            outcome => outcome,
        };
        match outcome {
            Ok(WaitOutcome::Interrupted) => {
                interrupted |= c.inbox.drain(c.process).interrupted;
            }
            Ok(_) => {}
            Err(error) => return leave(error),
        }
    }
}

/// The netlink socket descriptor `signo` names (`EBADF`, `ENOTSOCK`, and
/// `EINVAL` for another socket), with the cookie's buffer charged to its
/// receive buffer, as `do_mq_notify` attaches it: while the socket holds
/// something and has no room for it, it waits, interruptibly
/// (`ERESTARTSYS`), until a receive makes room, and looks the descriptor
/// up again.
fn charged(c: &mut Context<'_>, signo: i32) -> Result<Charge, Errno> {
    loop {
        let ticket = c.files.readiness.token.value();
        let socket = c.files.descriptor(u64::from(signo as u32))?.file;
        if socket.stat()?.mode & S_IFMT != S_IFSOCK {
            return Err(ENOTSOCK);
        }
        let Some(netlink) = crate::netlink::of(&socket) else {
            return Err(Errno::EINVAL);
        };
        if netlink.charge(COOKIE_TRUESIZE) {
            return Ok(Charge {
                socket,
                sent: false,
            });
        }
        drop(socket);
        crate::events::wait(c, ticket, None)?;
    }
}

/// `mq_notify(mqdes, notification)`, in Linux's order (`do_mq_notify`):
/// the `struct sigevent` is read (`EFAULT`); a `sigev_notify` other than
/// `SIGEV_NONE`, `SIGEV_SIGNAL` and `SIGEV_THREAD` is `EINVAL`, and so is a
/// signal past 64 or, as in Linux master (1184f5e82009), 0;
/// `SIGEV_THREAD`'s cookie is read (`EFAULT`) and its `sigev_signo` must be
/// a descriptor (`EBADF`) of a socket (`ENOTSOCK`) of netlink (`EINVAL`),
/// whose receive buffer the cookie is charged to, waiting for room
/// ([`charged`]). Then the queue (`EBADF`). No notification drops the
/// caller's own registration, if it has one; another process's is `EBUSY`;
/// else the caller's process registers.
pub(crate) fn sys_mq_notify(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    result(mq_notify(c, a[0], a[1]))
}

fn mq_notify(c: &mut Context<'_>, fd: u64, at: u64) -> Result<u64, Errno> {
    let notice = if at == 0 {
        None
    } else {
        let mut event = [0u8; SIGEVENT_SIZE];
        c.mem
            .read(GuestAddr(at), &mut event)
            .map_err(|_| Errno::EFAULT)?;
        let value = u64::from_le_bytes(event[0..8].try_into().unwrap_or_default());
        let signo = i32::from_le_bytes(event[8..12].try_into().unwrap_or_default());
        let kind = i32::from_le_bytes(event[12..16].try_into().unwrap_or_default());
        Some(match kind {
            SIGEV_NONE => Notice::None,
            SIGEV_SIGNAL if (1..=64).contains(&signo) => Notice::Signal {
                number: signo,
                value,
            },
            SIGEV_THREAD => {
                let mut cookie = [0u8; NOTIFY_COOKIE_LEN];
                c.mem
                    .read(GuestAddr(value), &mut cookie)
                    .map_err(|_| Errno::EFAULT)?;
                Notice::Thread {
                    socket: charged(c, signo)?,
                    cookie,
                }
            }
            _ => return Err(Errno::EINVAL),
        })
    };
    let file = queue_file(c, fd)?;
    let queue = &as_queue(&file).queue;
    let pid = c.process.pid;
    let mut state = queue.lock();
    match notice {
        None => state.unregister(c.processes.task_ref(pid)),
        Some(_) if state.registration.is_some() => return Err(EBUSY),
        Some(notice) => {
            let execs = c.processes.execs(pid).unwrap_or_default();
            state.registration = Some(Registration {
                owner: c.processes.kept_task(pid),
                execs,
                user: c.process.credentials.user.clone(),
                notice,
            });
        }
    }
    Ok(0)
}

/// `mq_getsetattr(mqdes, newattr, oldattr)`, as Linux's: the new
/// attributes are read (`EFAULT`), and flags but `O_NONBLOCK` are `EINVAL`;
/// then the queue (`EBADF`). The old attributes, with the descriptor's
/// `O_NONBLOCK`, are written (`EFAULT`) after the new flag is set.
pub(crate) fn sys_mq_getsetattr(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    result(mq_getsetattr(c, a[0], a[1], a[2]))
}

fn mq_getsetattr(c: &mut Context<'_>, fd: u64, new: u64, old: u64) -> Result<u64, Errno> {
    let flags = if new == 0 {
        None
    } else {
        let mut bytes = [0u8; ATTR_SIZE];
        c.mem
            .read(GuestAddr(new), &mut bytes)
            .map_err(|_| Errno::EFAULT)?;
        Some(i64::from_le_bytes(
            bytes[0..8].try_into().unwrap_or_default(),
        ))
    };
    if flags.is_some_and(|flags| flags & !i64::from(NONBLOCK) != 0) {
        return Err(Errno::EINVAL);
    }
    let file = queue_file(c, fd)?;
    let open = as_queue(&file);
    let attr = {
        let state = open.queue.lock();
        let mut attr = [0u8; ATTR_SIZE];
        let nonblocking = i64::from(open.flags() & NONBLOCK);
        for (at, value) in [
            nonblocking,
            open.queue.maxmsg,
            open.queue.msgsize,
            state.count,
        ]
        .into_iter()
        .enumerate()
        {
            attr[at * 8..at * 8 + 8].copy_from_slice(&value.to_le_bytes());
        }
        if let Some(flags) = flags {
            let mode = open.flags() & O_ACCMODE;
            open.flags
                .store(mode | flags as u32 & NONBLOCK, Ordering::SeqCst);
        }
        attr
    };
    // `copy_to_user`: what fits before a fault is written.
    if old != 0 && c.copy_out(old, &attr) < attr.len() {
        return Err(Errno::EFAULT);
    }
    Ok(0)
}

/// After this process closed `d`, drops its registration on the queue `d`
/// opens, as Linux's `mqueue_flush_file` does on every close.
pub(crate) fn closed(c: &Context<'_>, d: &crate::files::Descriptor) {
    if let Some(open) = d
        .file
        .as_any()
        .and_then(|any| any.downcast_ref::<QueueFile>())
    {
        open.queue
            .lock()
            .unregister(c.processes.task_ref(c.process.pid));
    }
}

/// After process `pid` ended, the last to hold `files`, drops its
/// registrations on the queues among them, as each of their closes does on
/// Linux.
pub(crate) fn exited<'a>(files: impl Iterator<Item = &'a Arc<dyn FileHandle>>, pid: u32) {
    for file in files {
        if let Some(open) = file
            .as_any()
            .and_then(|any| any.downcast_ref::<QueueFile>())
        {
            let Some(processes) = open.queue.processes.upgrade() else {
                continue;
            };
            open.queue.lock().unregister(processes.task_ref(pid));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn messages_come_highest_priority_first_in_the_order_sent() {
        let mut state = State::default();
        for (priority, text) in [(1, "a"), (5, "b"), (1, "c"), (5, "d"), (0, "e")] {
            state.insert(priority, text.as_bytes().to_vec());
        }
        assert_eq!((state.count, state.bytes), (5, 5));
        let order: Vec<_> = std::iter::from_fn(|| state.take())
            .map(|(priority, text)| (priority, String::from_utf8(text).unwrap()))
            .collect();
        assert_eq!(
            order,
            [(5, "b"), (5, "d"), (1, "a"), (1, "c"), (0, "e")].map(|(p, t)| (p, t.to_owned()))
        );
        assert_eq!((state.count, state.bytes), (0, 0));
        assert!(state.messages.is_empty());
    }

    #[test]
    fn charges_stop_at_the_limit_and_are_given_back() {
        let charges = Charges::default();
        let seven = [((1, 7), 1000)];
        assert!(charges.charge(&seven, 600));
        assert!(!charges.charge(&seven, 401));
        assert!(charges.charge(&[((1, 8), 1000)], 1000));
        assert!(charges.charge(&seven, 400));
        charges.release(&seven, 1000);
        assert!(charges.charge(&seven, 1000));
        assert!(!charges.charge(&[((1, 9), u64::MAX)], u64::MAX));
    }

    #[test]
    fn a_nested_user_charges_its_namespace_owner_too() {
        let charges = Charges::default();
        // User 0 of namespace 2, which user 7 of namespace 1 made with a
        // limit of 1000, beside user 7's own queues.
        let nested = [((2, 0), 5000), ((1, 7), 1000)];
        assert!(charges.charge(&[((1, 7), 5000)], 900));
        assert!(!charges.charge(&nested, 200));
        assert!(charges.charge(&nested, 100));
        assert_eq!(charges.lock().get(&(2, 0)), Some(&100));
        assert_eq!(charges.lock().get(&(1, 7)), Some(&1000));
        charges.release(&nested, 100);
        assert_eq!(charges.lock().get(&(2, 0)), None);
    }
}
