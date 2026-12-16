//! The `ioctl` requests of a namespace file that Linux's nsfs answers
//! (`ns_ioctl`): the namespace's owner, parent and type, a user
//! namespace's owner's ID, the numbers of a PID namespace's tasks, and of a
//! mount namespace its ID, what it has and its neighbours. `NS_GET_ID` is
//! not here (`ENOTTY`).
use crate::credentials::CAP_SYS_ADMIN;
use crate::namespaces::{Kind, Namespace, NamespaceFile, mount_table};
use crate::syscalls::Context;
use paludarium_host::FileHandle;
use paludarium_types::{Errno, GuestAddr};
use paludarium_vfs::FileSystem;
use std::sync::Arc;

/// `_IO(NSIO, 1)` to `_IO(NSIO, 4)`.
const NS_GET_USERNS: u32 = 0xb701;
const NS_GET_PARENT: u32 = 0xb702;
const NS_GET_NSTYPE: u32 = 0xb703;
const NS_GET_OWNER_UID: u32 = 0xb704;
/// `_IOR(NSIO, 5, __u64)`.
const NS_GET_MNTNS_ID: u32 = 0x8008_b705;
/// `_IOR(NSIO, 6, int)` to `_IOR(NSIO, 9, int)`.
const NS_GET_PID_FROM_PIDNS: u32 = 0x8004_b706;
const NS_GET_TGID_FROM_PIDNS: u32 = 0x8004_b707;
const NS_GET_PID_IN_PIDNS: u32 = 0x8004_b708;
const NS_GET_TGID_IN_PIDNS: u32 = 0x8004_b709;
/// `_IOR(NSIO, 10, ...)` to `_IOR(NSIO, 12, ...)` without their sizes, any
/// of which from the struct's first version's on is taken.
const NS_MNT_GET_INFO: u32 = 0x8000_b70a;
const NS_MNT_GET_NEXT: u32 = 0x8000_b70b;
const NS_MNT_GET_PREV: u32 = 0x8000_b70c;
/// `MNT_NS_INFO_SIZE_VER0`, the size of `struct mnt_ns_info` and the least
/// a caller's may have.
const INFO_SIZE: u32 = 16;

/// A namespace file's `ioctl` request `command` with argument `arg`;
/// `None` for a file that is not one, or a request nsfs does not take,
/// which goes on as any other file's.
pub(crate) fn ioctl(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    command: u64,
    arg: u64,
) -> Option<Result<u64, Errno>> {
    let ns = &file.as_any()?.downcast_ref::<NamespaceFile>()?.namespace;
    let command = command as u32;
    let result = match command {
        NS_GET_USERNS => owner(c, ns).and_then(|found| open(c, found)),
        NS_GET_PARENT => parent(c, ns).and_then(|found| open(c, found)),
        NS_GET_NSTYPE => Ok(ns.kind.flag()),
        NS_GET_OWNER_UID => owner_uid(c, ns, arg),
        NS_GET_PID_FROM_PIDNS
        | NS_GET_TGID_FROM_PIDNS
        | NS_GET_PID_IN_PIDNS
        | NS_GET_TGID_IN_PIDNS => number(c, ns, command, arg),
        NS_GET_MNTNS_ID if ns.kind != Kind::Mnt => Err(Errno::EINVAL),
        NS_GET_MNTNS_ID => {
            let id = mount_table(ns, c.files).namespace_id();
            write(c, arg, &id.to_le_bytes())
        }
        _ => {
            let size = command >> 16 & 0x3fff;
            let request = command & !(0x3fff << 16);
            if size < INFO_SIZE {
                return None;
            }
            match request {
                NS_MNT_GET_INFO if ns.kind != Kind::Mnt || arg == 0 => Err(Errno::EINVAL),
                NS_MNT_GET_INFO => info(c, ns, arg),
                NS_MNT_GET_NEXT | NS_MNT_GET_PREV => {
                    neighbour(c, ns, request == NS_MNT_GET_PREV, arg)
                }
                _ => return None,
            }
        }
    };
    Some(result)
}

fn write(c: &Context<'_>, at: u64, bytes: &[u8]) -> Result<u64, Errno> {
    c.mem
        .write(GuestAddr(at), bytes)
        .map_err(|_| Errno::EFAULT)?;
    Ok(0)
}

/// The number that the caller's PID namespace gives the task PID namespace
/// `ns` numbers `pid`, or, for the `IN_PIDNS` requests, the other way
/// round; that of its process for the `TGID` ones. `pid` is the argument
/// itself, an `int`. `ESRCH` for a task that is not there (Linux 7.0's
/// `ENOTTY` is a slip that 725ecd80688b fixed, as in the CI runners'
/// kernel) and for one the namespace asked does not number.
fn number(c: &Context<'_>, ns: &Namespace, request: u32, pid: u64) -> Result<u64, Errno> {
    if ns.kind != Kind::Pid {
        return Err(Errno::EINVAL);
    }
    const ESRCH: Errno = Errno(3);
    let own = c.pid_space();
    let into = matches!(request, NS_GET_PID_IN_PIDNS | NS_GET_TGID_IN_PIDNS);
    let (from, to) = if into { (&*own, ns) } else { (ns, &*own) };
    let task = from.task(pid as u32).ok_or(ESRCH)?;
    let process = c.processes.process_of_task(task).ok_or(ESRCH)?;
    let leader = matches!(request, NS_GET_TGID_FROM_PIDNS | NS_GET_TGID_IN_PIDNS);
    match to.number(if leader { process } else { task }) {
        0 => Err(ESRCH),
        number => Ok(number.into()),
    }
}

/// A close-on-exec descriptor of `namespace` open for reading
/// (`open_namespace`).
pub(crate) fn open(c: &mut Context<'_>, namespace: Arc<Namespace>) -> Result<u64, Errno> {
    let file = NamespaceFile::new(namespace, 0);
    c.files
        .install(Arc::new(file), true, c.group.nofile())
        .map(u64::from)
}

/// The user namespace that owns `ns` (a user namespace's parent), if it is
/// the caller's or below it (`ns_get_owner`, `EPERM`); the first user
/// namespace has none.
fn owner(c: &Context<'_>, ns: &Namespace) -> Result<Arc<Namespace>, Errno> {
    let owner = match ns.kind {
        Kind::User => Arc::clone(ns.users.parent().ok_or(Errno::EPERM)?),
        _ => ns.owner_shared(),
    };
    let own = &c.process.credentials.user.0;
    let mut at = &owner;
    while !Arc::ptr_eq(at, own) {
        at = at.users.parent().ok_or(Errno::EPERM)?;
    }
    Ok(owner)
}

/// The namespace `ns` was made in: a user namespace's as [`owner`] gives
/// it, a PID namespace's if it is the caller's or below it
/// (`pidns_get_parent`, `EPERM`). The other kinds have none (`EINVAL`).
fn parent(c: &Context<'_>, ns: &Namespace) -> Result<Arc<Namespace>, Errno> {
    match ns.kind {
        Kind::User => owner(c, ns),
        Kind::Pid => ns
            .pid_parent()
            .filter(|parent| parent.is_within(&c.pid_space()))
            .map(Arc::clone)
            .ok_or(Errno::EPERM),
        _ => Err(Errno::EINVAL),
    }
}

/// `NS_GET_OWNER_UID`: the ID of the user who made user namespace `ns`, as
/// the caller's user namespace shows it.
fn owner_uid(c: &Context<'_>, ns: &Namespace, arg: u64) -> Result<u64, Errno> {
    if ns.kind != Kind::User {
        return Err(Errno::EINVAL);
    }
    let reader = &c.process.credentials.user;
    let uid = reader.shown(crate::users::Ids::User, ns.users.owner());
    write(c, arg, &uid.to_le_bytes())
}

/// The `struct mnt_ns_info` of mount namespace `ns` to `at`
/// (`copy_ns_info_to_user`): its size, the mounts in it but for the one
/// below its root, and its ID.
fn info(c: &Context<'_>, ns: &Namespace, at: u64) -> Result<u64, Errno> {
    let table = mount_table(ns, c.files);
    let id = table.namespace_id();
    let mounts = c.files.namespaced_for(table).mounts().len() as u32;
    let mut out = [0; INFO_SIZE as usize];
    out[..4].copy_from_slice(&INFO_SIZE.to_le_bytes());
    out[4..8].copy_from_slice(&mounts.to_le_bytes());
    out[8..].copy_from_slice(&id.to_le_bytes());
    write(c, at, &out)
}

/// `NS_MNT_GET_NEXT` and, with `previous`, `NS_MNT_GET_PREV`: opens the
/// mount namespace whose ID is the next above or below `ns`'s, of those
/// the caller has CAP_SYS_ADMIN over (`ENOENT` for none), and writes its
/// [`info`], without which (`EFAULT`) the descriptor goes again. Only for
/// a caller in the first PID namespace with CAP_SYS_ADMIN over it
/// (`may_see_all_namespaces`, `EPERM`), which is asked before the kind of
/// `ns` (`EINVAL`).
fn neighbour(c: &mut Context<'_>, ns: &Namespace, previous: bool, arg: u64) -> Result<u64, Errno> {
    if !c.pid_space().is_first() || !c.process.credentials.capable(CAP_SYS_ADMIN) {
        return Err(Errno::EPERM);
    }
    if ns.kind != Kind::Mnt {
        return Err(Errno::EINVAL);
    }
    let from = mount_table(ns, c.files).namespace_id();
    let found = c
        .group
        .namespaces(c.tid)
        .mount_namespaces()
        .into_iter()
        .map(|other| (mount_table(&other, c.files).namespace_id(), other))
        .filter(|(id, other)| {
            (if previous { *id < from } else { *id > from })
                && c.process
                    .credentials
                    .capable_in(CAP_SYS_ADMIN, other.owner())
        })
        .min_by_key(|(id, _)| id.abs_diff(from))
        .map(|(_, other)| other)
        .ok_or(Errno::ENOENT)?;
    let fd = open(c, Arc::clone(&found))?;
    if let Err(error) = info(c, &found, arg) {
        c.files.uninstall(fd as u32);
        return Err(error);
    }
    Ok(fd)
}
