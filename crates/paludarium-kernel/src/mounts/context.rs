//! The file system context of `fsopen` and `fspick` (Linux's `fs_context`,
//! `fs/fsopen.c`), which `fsconfig` fills and acts on and `fsmount` mounts,
//! in Linux master's order of checks. The types are those `mount`
//! takes.
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use paludarium_host::{FileHandle, FileStat};
use paludarium_types::{Errno, GuestAddr};
use paludarium_vfs::{NewTmpfs, Route, mount_flags as mnt};

use super::bpffs::{self, Bpffs};
use super::devptsfs::{self, Devpts};
use super::procfs::{self, Procfs};
use super::sysfs::{self, Sysfs};
use super::{
    AT_FDCWD, CAP_SYS_ADMIN, Changed, Logged, MS_RDONLY, MS_RMT_MASK, O_CLOEXEC, O_NOFOLLOW,
    O_PATH, Refused, Tmpfs, Value, built_tmpfs, common_flag, may_mount, outcome, over_superblock,
    reconfigure_superblock, user_string,
};
use crate::syscalls::{Context, Outcome};

const EBUSY: Errno = Errno(16);
const ENODATA: Errno = Errno(61);
const EMSGSIZE: Errno = Errno(90);
const O_RDWR: u32 = 2;

const FSOPEN_CLOEXEC: u64 = 1;
const FSPICK_CLOEXEC: u64 = 1;
const FSPICK_SYMLINK_NOFOLLOW: u64 = 2;
const FSPICK_NO_AUTOMOUNT: u64 = 4;
const FSPICK_EMPTY_PATH: u64 = 8;
const FSCONFIG_SET_FLAG: u64 = 0;
const FSCONFIG_SET_STRING: u64 = 1;
const FSCONFIG_SET_BINARY: u64 = 2;
const FSCONFIG_SET_PATH: u64 = 3;
const FSCONFIG_SET_PATH_EMPTY: u64 = 4;
const FSCONFIG_SET_FD: u64 = 5;
const FSCONFIG_CMD_CREATE: u64 = 6;
const FSCONFIG_CMD_RECONFIGURE: u64 = 7;
const FSCONFIG_CMD_CREATE_EXCL: u64 = 8;
const FSMOUNT_CLOEXEC: u64 = 1;
const FSMOUNT_NAMESPACE: u64 = 2;
const MOUNT_ATTR_RDONLY: u64 = 0x01;
const MOUNT_ATTR_NOSUID: u64 = 0x02;
const MOUNT_ATTR_NODEV: u64 = 0x04;
const MOUNT_ATTR_NOEXEC: u64 = 0x08;
const MOUNT_ATTR_ATIME: u64 = 0x70;
const MOUNT_ATTR_NOATIME: u64 = 0x10;
const MOUNT_ATTR_STRICTATIME: u64 = 0x20;
const MOUNT_ATTR_NODIRATIME: u64 = 0x80;
const MOUNT_ATTR_NOSYMFOLLOW: u64 = 0x0020_0000;
/// `FSMOUNT_VALID_FLAGS`.
const FSMOUNT_VALID: u64 = MOUNT_ATTR_RDONLY
    | MOUNT_ATTR_NOSUID
    | MOUNT_ATTR_NODEV
    | MOUNT_ATTR_NOEXEC
    | MOUNT_ATTR_ATIME
    | MOUNT_ATTR_NODIRATIME
    | MOUNT_ATTR_NOSYMFOLLOW;
/// How many messages the log keeps (`struct fc_log`'s buffer), the oldest
/// going for a new one.
const LOG_SIZE: usize = 8;
/// The longest key and string value `fsconfig` takes, with its 0.
const PARAM_MAX: u64 = 256;
/// The largest blob `FSCONFIG_SET_BINARY` takes.
const BLOB_MAX: u64 = 1024 * 1024;

/// Where a context is (`enum fs_context_phase`); it is never seen between
/// steps, so the steps of `CREATING` and `RECONFIGURING` are not here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    CreateParams,
    AwaitingMount,
    AwaitingReconf,
    ReconfParams,
    Failed,
}

/// What a context makes or changes.
enum Purpose {
    /// A new tmpfs, BPF, proc or sysfs file system (`FS_CONTEXT_FOR_MOUNT`): its
    /// options, then the superblock `FSCONFIG_CMD_CREATE` made, which
    /// `fsmount` takes.
    Mount {
        options: Options,
        made: Option<Made>,
    },
    /// The superblock `picked` (`FS_CONTEXT_FOR_RECONFIGURE`), which the
    /// context keeps and changes whatever becomes of the mount it was picked
    /// at, and the options asked of it, a proc file system's own in `proc` and a
    /// devpts's in `pts`. `held` keeps the mount table of the
    /// namespace `FSMOUNT_NAMESPACE` made, and is never read: it only keeps
    /// the table, and so the superblock's mount there, alive after the
    /// namespace has ended.
    Reconfigure {
        picked: paludarium_vfs::SuperHeld,
        asked: Box<Tmpfs>,
        proc: Box<Procfs>,
        pts: Box<Devpts>,
        held: Option<Arc<paludarium_vfs::MountTable>>,
    },
}

/// A new superblock's options, by its type.
enum Options {
    Tmpfs(Box<Tmpfs>),
    Bpf(Box<Bpffs>),
    Proc(Box<Procfs>),
    Sys(Box<Sysfs>),
    /// The kernel's own devtmpfs again, which takes tmpfs's options.
    Dev(Box<Tmpfs>),
    /// A devpts's, the common flags it names, and the user namespace of
    /// the caller of `fsopen` (`fc->user_ns`), which is asked for
    /// CAP_SYS_ADMIN when it is made and then owns it.
    Pts(Box<(Devpts, Tmpfs, Arc<crate::namespaces::Namespace>)>),
}

/// The superblock `FSCONFIG_CMD_CREATE` made: a tmpfs's, a BPF file
/// system's or a devpts's, or a proc file system's, whose files are the kernel's own
/// `/proc`'s and whose mount `fsmount` makes.
enum Made {
    Memory(NewTmpfs),
    Proc(Box<Procfs>),
    /// The sysfs of a network namespace, whose superblock other mounts may
    /// show too.
    Sys(Box<Sysfs>, paludarium_vfs::GeneratedSuper),
    /// The kernel's own devtmpfs, reconfigured with these options, which
    /// `fsmount` mounts again.
    Dev(Box<Tmpfs>),
    /// A new devpts, with its superblock and the source it was given.
    Pts(
        Arc<crate::pty::Devpts>,
        paludarium_vfs::GeneratedSuper,
        Option<Vec<u8>>,
    ),
}

struct State {
    phase: Phase,
    purpose: Purpose,
    /// It has a superblock (`fc->root`): from `FSCONFIG_CMD_CREATE` on, or
    /// from `fspick`.
    root: bool,
    /// The common flags its parameters set or cleared so far. `fsmount` and
    /// a reconfiguration forget which it was and not that they were named,
    /// so a later reconfiguration clears those not set again.
    named: u64,
    /// The messages not read yet, oldest first, each as `read` gives it.
    log: VecDeque<Vec<u8>>,
}

/// A descriptor of a file system context (`anon_inode:[fscontext]`): `read`
/// gives its messages one at a time.
pub(crate) struct FsContext {
    state: Mutex<State>,
    status: AtomicU32,
}
impl FsContext {
    fn new(purpose: Purpose, phase: Phase, root: bool) -> Self {
        Self {
            state: Mutex::new(State {
                phase,
                purpose,
                root,
                named: 0,
                log: VecDeque::new(),
            }),
            status: AtomicU32::new(O_RDWR),
        }
    }
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
impl State {
    /// `logfc`: `e <message>\n`, the oldest going once there are
    /// [`LOG_SIZE`], of a context of the type `kind`.
    fn log(&mut self, kind: &str, refused: &Refused) {
        let of_devtmpfs = matches!(
            self.purpose,
            Purpose::Mount {
                options: Options::Dev(_),
                ..
            }
        );
        let times = match refused.logged {
            _ if refused.message.is_empty() => 0,
            // devtmpfs passes its options on to a context of its own, whose
            // log nothing reads.
            Logged::Own | Logged::OwnTwice if of_devtmpfs => 0,
            Logged::OwnTwice => 2,
            Logged::Whole | Logged::Named | Logged::Own => 1,
        };
        for _ in 0..times {
            match refused.logged {
                Logged::Whole => self.say('e', &refused.message),
                _ => self.say('e', &format!("{kind}: {}", refused.message)),
            }
        }
    }
    /// Logs `message` at `level`: `e` for an error, `w` for a warning.
    fn say(&mut self, level: char, message: &str) {
        if self.log.len() == LOG_SIZE {
            self.log.pop_front();
        }
        self.log
            .push_back(format!("{level} {message}\n").into_bytes());
    }
}
impl FileHandle for FsContext {
    fn operations(&self) -> paludarium_host::Operations {
        paludarium_host::Operations::Read
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    /// `fscontext_read` (Linux master's): the oldest message, `ENODATA` for
    /// none, and `EMSGSIZE`, keeping it, when it does not fit.
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        let mut state = self.state();
        let message = state.log.front().ok_or(ENODATA)?;
        if message.len() > buf.len() {
            return Err(EMSGSIZE);
        }
        let n = message.len();
        buf[..n].copy_from_slice(message);
        state.log.pop_front();
        Ok(n)
    }
    /// It has no `write` (`FMODE_CAN_WRITE`).
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    /// It has no `llseek` (`FMODE_LSEEK`).
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::ESPIPE)
    }
    /// An anonymous inode's.
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(crate::files::anon_inode_stat())
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Ok(())
    }
    fn flags(&self) -> u32 {
        self.status.load(Ordering::SeqCst)
    }
    /// `F_SETFL`: the access mode stays (`setfl`).
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        let before = self.status.load(Ordering::SeqCst);
        self.status
            .store(crate::files::setfl(before, flags), Ordering::SeqCst);
        Ok(())
    }
}

pub(crate) fn sys_fsopen(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome(fsopen(c, a[0], a[1] & 0xffff_ffff))
}
pub(crate) fn sys_fsconfig(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome(fsconfig(c, a))
}
pub(crate) fn sys_fsmount(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome(fsmount(c, a[0], a[1] & 0xffff_ffff, a[2] & 0xffff_ffff))
}
pub(crate) fn sys_fspick(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome(fspick(c, a[0], a[1], a[2] & 0xffff_ffff))
}

/// Installs a context's descriptor, open for reading and writing.
fn installed(c: &mut Context<'_>, context: FsContext, cloexec: bool) -> Result<u64, Errno> {
    c.files
        .install(Arc::new(context), cloexec, c.group.nofile())
        .map(u64::from)
}

/// `fsopen(fs_name, flags)`: `CAP_SYS_ADMIN` over the caller's mount
/// namespace (`EPERM`), the flags (`EINVAL`), the name (`EFAULT`, `EINVAL`
/// beyond a page), then the type: tmpfs, the BPF file system, proc, sysfs
/// (`EPERM` without CAP_SYS_ADMIN over the caller's network namespace),
/// devtmpfs or devpts, or `ENODEV` for any other, as from a kernel without it. The
/// context starts from the type's defaults (`shmem_init_fs_context`,
/// `bpf_init_fs_context`), devtmpfs's from none, as it reconfigures the
/// kernel's own (`devtmpfs_init_fs_context`).
fn fsopen(c: &mut Context<'_>, name: u64, flags: u64) -> Result<u64, Errno> {
    let namespaces = c.group.namespaces(c.tid);
    if !may_mount(c, &namespaces.mnt) {
        return Err(Errno::EPERM);
    }
    if flags & !FSOPEN_CLOEXEC != 0 {
        return Err(Errno::EINVAL);
    }
    let name = user_string(c, name, super::PAGE)?.ok_or(Errno::EFAULT)?;
    let options = match &name[..] {
        b"tmpfs" => Options::Tmpfs(Box::new(Tmpfs::fresh(c, None))),
        b"bpf" => Options::Bpf(Box::new(Bpffs::fresh(c, None))),
        b"proc" => Options::Proc(Box::new(Procfs::fresh(None))),
        b"sysfs" => Options::Sys(Box::new(Sysfs::fresh(c, None)?)),
        super::DEVTMPFS_NAME => Options::Dev(Box::new(Tmpfs::fresh(c, None))),
        b"devpts" => {
            let user = Arc::clone(&c.process.credentials.user.0);
            Options::Pts(Box::new((Devpts::default(), Tmpfs::fresh(c, None), user)))
        }
        _ => return Err(super::ENODEV),
    };
    let purpose = Purpose::Mount {
        options,
        made: None,
    };
    let context = FsContext::new(purpose, Phase::CreateParams, false);
    installed(c, context, flags & FSOPEN_CLOEXEC != 0)
}

/// `fspick(dfd, path, flags)`: `CAP_SYS_ADMIN` over the caller's mount
/// namespace (`EPERM`), the flags (`EINVAL`), the lookup (its last link
/// followed unless `FSPICK_SYMLINK_NOFOLLOW`, an empty path naming `dfd`
/// with `FSPICK_EMPTY_PATH`), then the root of a mount (`EINVAL`), whose
/// superblock the context reconfigures. `/dev/mqueue` is not supported
/// (`EOPNOTSUPP`).
fn fspick(c: &mut Context<'_>, dfd: u64, ptr: u64, flags: u64) -> Result<u64, Errno> {
    let namespaces = c.group.namespaces(c.tid);
    if !may_mount(c, &namespaces.mnt) {
        return Err(Errno::EPERM);
    }
    let known = FSPICK_CLOEXEC | FSPICK_SYMLINK_NOFOLLOW | FSPICK_NO_AUTOMOUNT | FSPICK_EMPTY_PATH;
    if flags & !known != 0 {
        return Err(Errno::EINVAL);
    }
    let empty = flags & FSPICK_EMPTY_PATH != 0;
    let follow = flags & FSPICK_SYMLINK_NOFOLLOW == 0;
    let raw = crate::files::mounted_name(c, dfd, crate::files::string(c, ptr)?, follow)?;
    let found = match crate::files::mount_at(c, dfd, raw.clone(), follow, empty)? {
        Some(found) => found,
        None if crate::files::names_node_at(
            c,
            (dfd, raw.clone()),
            (follow, empty),
            crate::devices::Entry::Pts,
        )? =>
        {
            Route::from_root("/dev/pts")
        }
        None if crate::files::names_node_at(
            c,
            (dfd, raw.clone()),
            (follow, empty),
            crate::devices::Entry::Directory,
        )? =>
        {
            Route::from_root("/dev")
        }
        None if crate::files::names_proc_at(c, dfd, raw.clone(), follow, empty)? => {
            Route::from_root("/proc")
        }
        // The queues' file system is not supported.
        None if crate::files::names_node_at(
            c,
            (dfd, raw),
            (follow, empty),
            crate::devices::Entry::Mqueue,
        )? =>
        {
            return Err(Errno::EOPNOTSUPP);
        }
        // Another file the kernel generates is no mount's root.
        None => return Err(Errno::EINVAL),
    };
    let target = (c.files.namespaced().starting_in(&found)).target(&found)?;
    if !target.root {
        return Err(Errno::EINVAL);
    }
    let picked = c.files.namespaced().held(target.id).ok_or(Errno::EINVAL)?;
    let purpose = Purpose::Reconfigure {
        picked,
        asked: Box::new(Tmpfs::fresh(c, None)),
        proc: Box::new(Procfs::fresh(None)),
        pts: Box::default(),
        held: None,
    };
    let context = FsContext::new(purpose, Phase::ReconfParams, true);
    installed(c, context, flags & FSPICK_CLOEXEC != 0)
}

/// The value `fsconfig` was given, read from the caller.
enum Given {
    Flag,
    String(Vec<u8>),
    /// A blob, a path or a descriptor, which no tmpfs parameter takes.
    Other,
}

/// `fsconfig(fd, cmd, key, value, aux)`, as Linux master's: a descriptor
/// number (`EINVAL` for a negative one), then each command's arguments
/// (`EINVAL`; `EOPNOTSUPP` for an unknown command), then the descriptor
/// (`EBADF`, `EINVAL` for another kind of file), the key and the value
/// (`EFAULT`, `EINVAL` beyond 255 bytes; a path as a lookup names it, a
/// descriptor `EBADF`). A parameter is taken while the context is
/// gathering them (`EBUSY` otherwise), as `mount`'s options are, a refused
/// one logging Linux's message; `FSCONFIG_CMD_CREATE` (and `_EXCL`) makes
/// the superblock, needing `CAP_SYS_ADMIN` over the caller's user namespace
/// (`EPERM`; for a devpts, over that of the caller of `fsopen`), and `FSCONFIG_CMD_RECONFIGURE` changes a picked or mounted
/// one, as `MS_REMOUNT` does but only for the flags named; a context that
/// failed takes nothing more (`EBUSY`).
fn fsconfig(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let (fd, cmd, key, value) = (a[0] as i32, a[1] & 0xffff_ffff, a[2], a[3]);
    let aux = a[4] as i32;
    if fd < 0 {
        return Err(Errno::EINVAL);
    }
    let fine = match cmd {
        FSCONFIG_SET_FLAG => key != 0 && value == 0 && aux == 0,
        FSCONFIG_SET_STRING => key != 0 && value != 0 && aux == 0,
        FSCONFIG_SET_BINARY => {
            key != 0 && value != 0 && aux > 0 && i64::from(aux) <= BLOB_MAX as i64
        }
        FSCONFIG_SET_PATH | FSCONFIG_SET_PATH_EMPTY => {
            key != 0 && value != 0 && (aux == -100 || aux >= 0)
        }
        FSCONFIG_SET_FD => key != 0 && value == 0 && aux >= 0,
        FSCONFIG_CMD_CREATE | FSCONFIG_CMD_CREATE_EXCL | FSCONFIG_CMD_RECONFIGURE => {
            key == 0 && value == 0 && aux == 0
        }
        _ => return Err(Errno::EOPNOTSUPP),
    };
    if !fine {
        return Err(Errno::EINVAL);
    }
    let file = c.files.descriptor(fd as u64)?.file;
    let Some(context) = file.as_any().and_then(|v| v.downcast_ref::<FsContext>()) else {
        return Err(Errno::EINVAL);
    };
    let key = user_string(c, key, PARAM_MAX)?;
    let given = match cmd {
        FSCONFIG_SET_FLAG => Given::Flag,
        FSCONFIG_SET_STRING => Given::String(user_string(c, value, PARAM_MAX)?.unwrap_or_default()),
        FSCONFIG_SET_BINARY => {
            let mut blob = vec![0; aux as usize];
            c.mem
                .read(GuestAddr(value), &mut blob)
                .map_err(|_| Errno::EFAULT)?;
            Given::Other
        }
        FSCONFIG_SET_PATH | FSCONFIG_SET_PATH_EMPTY => {
            // `getname_flags`: the name itself, empty only with
            // `LOOKUP_EMPTY`; tmpfs looks no path up.
            let name = crate::files::string(c, value)?;
            if name.is_empty() && cmd == FSCONFIG_SET_PATH {
                return Err(Errno::ENOENT);
            }
            Given::Other
        }
        FSCONFIG_SET_FD => {
            c.files.descriptor(aux as u64)?;
            Given::Other
        }
        _ => Given::Flag,
    };
    let mut state = context.state();
    // `finish_clean_context`: a context mounted or reconfigured gathers
    // parameters for the next reconfiguration.
    if state.phase == Phase::AwaitingReconf {
        if let Purpose::Reconfigure {
            asked, proc, pts, ..
        } = &mut state.purpose
        {
            **asked = Tmpfs::fresh(c, None);
            **proc = Procfs::fresh(None);
            **pts = Devpts::default();
        }
        state.phase = Phase::ReconfParams;
    }
    match cmd {
        FSCONFIG_CMD_CREATE | FSCONFIG_CMD_CREATE_EXCL => {
            create(c, &mut state, cmd == FSCONFIG_CMD_CREATE_EXCL)
        }
        FSCONFIG_CMD_RECONFIGURE => reconfigure(c, &mut state),
        _ => {
            if !matches!(state.phase, Phase::CreateParams | Phase::ReconfParams) {
                return Err(EBUSY);
            }
            let key = key.unwrap_or_default();
            let value = match &given {
                Given::Flag => Value::Flag,
                Given::String(s) => Value::String(s),
                Given::Other => Value::Other,
            };
            let kind = match &state.purpose {
                Purpose::Mount {
                    options: Options::Tmpfs(_),
                    ..
                } => "tmpfs",
                Purpose::Mount {
                    options: Options::Bpf(_),
                    ..
                } => bpffs::KIND,
                Purpose::Mount {
                    options: Options::Proc(_),
                    ..
                } => procfs::KIND,
                Purpose::Mount {
                    options: Options::Sys(_),
                    ..
                } => sysfs::KIND,
                Purpose::Mount {
                    options: Options::Dev(_),
                    ..
                } => super::DEVTMPFS,
                Purpose::Mount {
                    options: Options::Pts(_),
                    ..
                } => devptsfs::KIND,
                Purpose::Reconfigure { picked, .. } => picked.kind,
            };
            let parsed = match &mut state.purpose {
                Purpose::Mount {
                    options: Options::Tmpfs(options),
                    ..
                } => options.parse(c, &key, value),
                Purpose::Mount {
                    options: Options::Bpf(options),
                    ..
                } => options.parse(c, &key, value),
                Purpose::Mount {
                    options: Options::Proc(options),
                    ..
                } => options.parse(c, &key, value, false),
                Purpose::Mount {
                    options: Options::Sys(options),
                    ..
                } => options.parse(&key, value),
                Purpose::Mount {
                    options: Options::Dev(options),
                    ..
                } => options.parse(c, &key, value),
                // As `mount`'s options of the type are.
                Purpose::Mount {
                    options: Options::Pts(options),
                    ..
                } => {
                    let (asked, common, _) = &mut **options;
                    asked.parse(c, common, &key, value)
                }
                Purpose::Reconfigure { asked, .. }
                    if kind == "tmpfs" || kind == super::DEVTMPFS =>
                {
                    asked.parse(c, &key, value)
                }
                Purpose::Reconfigure { asked, proc, .. } if kind == procfs::KIND => {
                    let parsed = proc.parse(c, &key, value, true);
                    asked.sb_set = proc.sb_set;
                    asked.sb_clear = proc.sb_clear;
                    parsed
                }
                Purpose::Reconfigure { asked, pts, .. } if kind == devptsfs::KIND => {
                    pts.parse(c, asked, &key, value)
                }
                // A BPF file system parses into a context its reconfigure
                // drops, the common flags aside.
                Purpose::Reconfigure { asked, .. } if kind == bpffs::KIND => {
                    if asked.parse_common(&key) {
                        Ok(())
                    } else {
                        Bpffs::fresh(c, None).parse(c, &key, value)
                    }
                }
                // Another file system takes only the common flags here.
                Purpose::Reconfigure { asked, .. } => {
                    if asked.parse_common(&key) {
                        Ok(())
                    } else {
                        Err(Refused::plain(format!(
                            "{kind}: Unknown parameter '{}'",
                            String::from_utf8_lossy(&key)
                        )))
                    }
                }
            };
            match parsed {
                Ok(()) => {
                    if let Some((set, clear)) = common_flag(&key) {
                        state.named |= set | clear;
                    }
                    Ok(0)
                }
                Err(refused) => {
                    state.log(kind, &refused);
                    Err(refused.errno)
                }
            }
        }
    }
}

/// `vfs_cmd_create`: a context gathering parameters for a new superblock
/// (`EBUSY`), `CAP_SYS_ADMIN` over the caller's user namespace, or for a
/// devpts over that of the caller of `fsopen` (`mount_capable`, `EPERM`), then the superblock (`vfs_get_tree`), which
/// a failure leaves the context without. With `exclusive` a superblock that
/// is there already, which only sysfs's can be, is `EBUSY`.
fn create(c: &Context<'_>, state: &mut State, exclusive: bool) -> Result<u64, Errno> {
    if state.phase != Phase::CreateParams {
        return Err(EBUSY);
    }
    let capable = match &state.purpose {
        // Its user namespace is its PID namespace's owner.
        Purpose::Mount {
            options: Options::Proc(_),
            ..
        } => Procfs::capable(c),
        // Its network namespace's owner.
        Purpose::Mount {
            options: Options::Sys(options),
            ..
        } => options.capable(c),
        // devtmpfs is not `FS_USERNS_MOUNT`: the first user namespace's.
        Purpose::Mount {
            options: Options::Dev(_),
            ..
        } => c.process.credentials.capable(super::CAP_SYS_ADMIN),
        // The user namespace the context was opened in.
        Purpose::Mount {
            options: Options::Pts(options),
            ..
        } => (c.process.credentials).capable_in(super::CAP_SYS_ADMIN, &options.2),
        _ => c.process.credentials.administers_own(),
    };
    if !capable {
        return Err(Errno::EPERM);
    }
    let Purpose::Mount { options, made } = &mut state.purpose else {
        return Err(EBUSY);
    };
    let built: Result<Made, Refused> = match options {
        Options::Tmpfs(options) => built_tmpfs(c, (**options).clone(), 0, mnt::RELATIME)
            .map(Made::Memory)
            .map_err(Refused::from),
        Options::Bpf(options) => (**options)
            .clone()
            .built(c, 0, mnt::RELATIME)
            .map(Made::Memory)
            .map_err(Refused::from),
        Options::Proc(options) => Ok(Made::Proc(options.clone())),
        Options::Sys(options) => {
            let (superblock, new) = options.superblock(c, 0);
            if exclusive && !new {
                state.phase = Phase::Failed;
                state.say('w', "sysfs: reusing existing filesystem not allowed");
                return Err(EBUSY);
            }
            Ok(Made::Sys(options.clone(), superblock))
        }
        // Its options reconfigure the one superblock, whose message a
        // refusal logs.
        Options::Dev(options) => {
            super::devtmpfs_reconfigured(c, options).map(|()| Made::Dev(options.clone()))
        }
        // A devpts of its own, as each `mount` of the type makes one.
        Options::Pts(options) => {
            let (asked, common, user) = &**options;
            let sb_flags = common.sb_set & !common.sb_clear;
            let (devpts, superblock) = super::made_devpts(c, asked.options, sb_flags, user);
            Ok(Made::Pts(devpts, superblock, common.source.clone()))
        }
    };
    match built {
        Ok(new) => {
            *made = Some(new);
            state.root = true;
            state.phase = Phase::AwaitingMount;
            Ok(0)
        }
        Err(refused) => {
            state.phase = Phase::Failed;
            // Only a devtmpfs's says anything here, to no one.
            state.log(super::DEVTMPFS, &refused);
            Err(refused.errno)
        }
    }
}

/// `vfs_cmd_reconfigure`: a context gathering parameters for a
/// reconfiguration (`EBUSY`), `CAP_SYS_ADMIN` over the superblock's user
/// namespace (`EPERM`), then `reconfigure_super` with the flags named
/// (`EINVAL` for one a remount may not change) and tmpfs's own, a failure
/// failing the context; then it gathers for the next one.
fn reconfigure(c: &Context<'_>, state: &mut State) -> Result<u64, Errno> {
    if state.phase != Phase::ReconfParams {
        return Err(EBUSY);
    }
    let Purpose::Reconfigure {
        picked,
        asked,
        proc,
        pts,
        ..
    } = &state.purpose
    else {
        return Err(EBUSY);
    };
    let found = picked.clone();
    if !over_superblock(c, (found.kind, found.kept.as_ref(), found.owner.as_ref())) {
        state.phase = Phase::Failed;
        return Err(Errno::EPERM);
    }
    let asked = (**asked).clone();
    let proc = (found.kind == procfs::KIND).then(|| (**proc).clone());
    let pts = (found.kind == devptsfs::KIND).then(|| (**pts).clone());
    let result = changed(
        c,
        &found,
        (&asked, proc.as_ref(), pts.as_ref()),
        state.named,
    );
    match result {
        Ok(()) => {
            state.phase = Phase::AwaitingReconf;
            Ok(0)
        }
        Err(refused) => {
            state.log(found.kind, &refused);
            state.phase = Phase::Failed;
            Err(refused.errno)
        }
    }
}

/// `reconfigure_super` of `found`'s superblock with the flags `asked` sets
/// of those `mask` has, and its options (a proc file system's in `proc`, a
/// devpts's in `pts`).
fn changed(
    c: &Context<'_>,
    found: &paludarium_vfs::SuperHeld,
    (asked, proc, pts): (&Tmpfs, Option<&Procfs>, Option<&Devpts>),
    mask: u64,
) -> Result<(), Refused> {
    if mask & !MS_RMT_MASK != 0 {
        return Err(Errno::EINVAL.into());
    }
    let read_only = (mask & MS_RDONLY != 0).then_some(asked.sb_set & MS_RDONLY != 0);
    let asked_of = (asked, proc, pts);
    let of = (found.kind, found.kept.as_ref());
    let held = Changed::Held(found);
    reconfigure_superblock(c, of, held, asked_of, read_only, mask, asked.sb_set)
}

/// `fsmount(fs_fd, flags, attr_flags)`, as Linux master's: the flags
/// (`EINVAL`), `CAP_SYS_ADMIN` over the caller's mount namespace
/// (`EPERM`), the mount attributes (`EINVAL`, one access-time setting),
/// then the descriptor (`EBADF`, `EINVAL` for another kind of file), a
/// superblock (`EINVAL` before one is made) not yet mounted (`EBUSY`). It
/// gives an `O_PATH` descriptor of the new mount, in a detached tree of its
/// own, as `open_tree` gives one; the context then reconfigures it, also
/// when the caller's Landlock domain does not leave it the mount namespace
/// that tree is (`EPERM`). With `FSMOUNT_NAMESPACE`, new in Linux master, it
/// needs `CAP_SYS_ADMIN` in the caller's user namespace instead (`EPERM`),
/// and gives a descriptor of a new mount namespace with the mount as its
/// root, as `open_tree`'s `OPEN_TREE_NAMESPACE` gives one, the kernel's own
/// devtmpfs too; a proc file system as the root is not supported
/// (`EOPNOTSUPP`).
fn fsmount(c: &mut Context<'_>, fd: u64, flags: u64, attrs: u64) -> Result<u64, Errno> {
    if flags & !(FSMOUNT_CLOEXEC | FSMOUNT_NAMESPACE) != 0 {
        return Err(Errno::EINVAL);
    }
    let creds = &c.process.credentials;
    if flags & FSMOUNT_NAMESPACE != 0 {
        if !creds.capable_in(CAP_SYS_ADMIN, &creds.user.0) {
            return Err(Errno::EPERM);
        }
    } else {
        let namespaces = c.group.namespaces(c.tid);
        if !may_mount(c, &namespaces.mnt) {
            return Err(Errno::EPERM);
        }
    }
    if attrs & !FSMOUNT_VALID != 0 {
        return Err(Errno::EINVAL);
    }
    let mut mount_flags = 0;
    for (attr, flag) in [
        (MOUNT_ATTR_RDONLY, mnt::READONLY),
        (MOUNT_ATTR_NOSUID, mnt::NOSUID),
        (MOUNT_ATTR_NODEV, mnt::NODEV),
        (MOUNT_ATTR_NOEXEC, mnt::NOEXEC),
        (MOUNT_ATTR_NODIRATIME, mnt::NODIRATIME),
        (MOUNT_ATTR_NOSYMFOLLOW, mnt::NOSYMFOLLOW),
    ] {
        if attrs & attr != 0 {
            mount_flags |= flag;
        }
    }
    mount_flags |= match attrs & MOUNT_ATTR_ATIME {
        MOUNT_ATTR_STRICTATIME => 0,
        MOUNT_ATTR_NOATIME => mnt::NOATIME,
        0 => mnt::RELATIME,
        _ => return Err(Errno::EINVAL),
    };
    let file = c.files.descriptor(fd)?.file;
    let Some(context) = file.as_any().and_then(|v| v.downcast_ref::<FsContext>()) else {
        return Err(Errno::EINVAL);
    };
    let mut state = context.state();
    if !state.root {
        return Err(Errno::EINVAL);
    }
    if state.phase != Phase::AwaitingMount {
        return Err(EBUSY);
    }
    // `mount_too_revealing`, which leaves the superblock to mount.
    let kind = match &state.purpose {
        Purpose::Mount {
            made: Some(Made::Proc(_)),
            ..
        } => Some(procfs::KIND),
        Purpose::Mount {
            made: Some(Made::Sys(..)),
            ..
        } => Some(sysfs::KIND),
        _ => None,
    };
    if let Some(kind) = kind
        && let Err(errno) = super::revealing(c, kind, mount_flags)
    {
        state.say('e', "VFS: Mount too revealing");
        return Err(errno);
    }
    let Purpose::Mount { made, .. } = &mut state.purpose else {
        return Err(EBUSY);
    };
    let namespace = flags & FSMOUNT_NAMESPACE != 0;
    if namespace && kind == Some(procfs::KIND) {
        return Err(Errno::EOPNOTSUPP);
    }
    let Some(new) = made.take() else {
        return Err(EBUSY);
    };
    // As Linux master's `fsmount`, the mount is made and the context
    // cleaned before the descriptor is: a descriptor it cannot have
    // (`EMFILE`) leaves the context cleaned, and the mount goes with the
    // last hold on it (`dissolve_on_fput`), so a second `fsmount` is
    // `EBUSY` there too. Making the mount itself does not fail.
    let proc = matches!(new, Made::Proc(_) | Made::Dev(_) | Made::Pts(..));
    let (point, pin, id) = match new {
        Made::Memory(mut new) => {
            new.flags = mount_flags;
            c.files.namespaced().mount_detached(new)?
        }
        Made::Proc(options) => match (*options).clone().fsmount(c, mount_flags) {
            Ok(made) => made,
            Err(errno) => {
                *made = Some(Made::Proc(options));
                return Err(errno);
            }
        },
        Made::Sys(options, superblock) => match options.fsmount(c, &superblock, mount_flags) {
            Ok(made) => made,
            Err(errno) => {
                *made = Some(Made::Sys(options, superblock));
                return Err(errno);
            }
        },
        Made::Dev(options) => {
            // A mount not made leaves the superblock to mount, as
            // `vfs_create_mount` failing leaves Linux's context.
            let source = options.source.clone().unwrap_or_else(|| b"none".to_vec());
            let mounted = crate::files::devtmpfs_root(c, mount_flags).and_then(|root| {
                let superblock = &c.files.dev_super.superblock;
                c.files
                    .namespaced()
                    .mount_detached_generated_super(root, superblock, source, 0)
            });
            match mounted {
                Ok(made) => made,
                Err(errno) => {
                    *made = Some(Made::Dev(options));
                    return Err(errno);
                }
            }
        }
        Made::Pts(devpts, superblock, source) => {
            let root = crate::files::devpts_root(c, mount_flags, &devpts);
            let from = source.clone().unwrap_or_else(|| b"none".to_vec());
            let mounted =
                (c.files.namespaced()).mount_detached_generated_super(root, &superblock, from, 0);
            match mounted {
                Ok(made) => made,
                Err(errno) => {
                    *made = Some(Made::Pts(devpts, superblock, source));
                    return Err(errno);
                }
            }
        }
    };
    // `vfs_clean_context`: the context now reconfigures the new mount's
    // superblock.
    let picked = c.files.namespaced().held(id).ok_or(Errno::EINVAL)?;
    state.purpose = Purpose::Reconfigure {
        picked,
        asked: Box::new(Tmpfs::fresh(c, None)),
        proc: Box::new(Procfs::fresh(None)),
        pts: Box::default(),
        held: None,
    };
    state.phase = Phase::AwaitingReconf;
    let cloexec = flags & FSMOUNT_CLOEXEC != 0;
    if namespace {
        // The namespace has a copy of the mount, which then goes; the
        // context reconfigures the copy's superblock, the same one.
        let (fd, _, table) =
            super::namespace_from(c, (&Route::from_root(point), false), false, cloexec)?;
        if let Purpose::Reconfigure { held, .. } = &mut state.purpose {
            *held = Some(table);
        }
        return Ok(fd);
    }
    drop(state);
    // Refused only now (`ENOSPC`, `EPERM`), so the mount goes and the context is
    // cleaned then too.
    pin.keep_while_detached(super::count_detached(c)?);
    let cloexec = if cloexec { O_CLOEXEC } else { 0 };
    let opened = crate::files::open_at(c, AT_FDCWD, point, O_PATH | O_NOFOLLOW | cloexec, 0, 0);
    // A proc file system's files hold no pin on the mount: the descriptor
    // keeps it.
    match opened {
        Ok(fd) if proc => c.files.keep_mount(fd as u32, pin),
        _ => drop(pin),
    }
    opened
}
