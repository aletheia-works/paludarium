//! The `ioctl` requests of a namespace file that Linux's nsfs answers
//! (`ns_ioctl`): the namespace's owner, parent and type, a user
//! namespace's owner's ID, the numbers of a PID namespace's tasks, and of a
//! mount namespace what it has and its neighbours, and any one's ID; and
//! `listns`, which lists those IDs.
use crate::credentials::CAP_SYS_ADMIN;
use crate::namespaces::{Kind, Namespace, NamespaceFile, mount_table};
use crate::syscalls::{Context, Outcome, outcome};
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
/// `_IOR(NSIO, 13, __u64)`.
const NS_GET_ID: u32 = 0x8008_b70d;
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
        NS_GET_MNTNS_ID | NS_GET_ID => write(c, arg, &ns.id().to_le_bytes()),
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

/// Whether the caller sees every namespace (`may_see_all_namespaces`): one
/// in the first PID namespace with CAP_SYS_ADMIN over it.
fn sees_all(c: &Context<'_>) -> bool {
    c.pid_space().is_first() && c.process.credentials.capable(CAP_SYS_ADMIN)
}

/// `NS_ID_REQ_SIZE_VER0`, the size of `struct ns_id_req`: its size, a spare
/// word, the last ID listed, the kinds asked for, another spare word and the
/// ID of the user namespace that owns what is asked for.
const REQUEST_SIZE: u64 = 32;
/// The most IDs a call takes.
const LIST_MAX: u64 = 1_000_000;
/// `LISTNS_CURRENT_USER`: the caller's own user namespace.
const CURRENT_USER: u64 = u64::MAX;

/// `listns(req, ns_ids, nr_ns_ids, flags)`.
pub(crate) fn sys_listns(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    outcome(list(c, a[0], a[1], a[2], a[3] & 0xffff_ffff))
}

/// `listns`, as in Linux master: no flags (`EINVAL`), the count
/// (`EOVERFLOW` past a million), the array in user space (`EFAULT`), then
/// the request: its size (`EFAULT`, `E2BIG` beyond a page, `EINVAL` below
/// the first version's), a spare word that is not 0 (`EINVAL`; Linux does
/// not look at the second) and a kind there is not (`EOPNOTSUPP`). It gives
/// the IDs, in order, after the one the request names, of the namespaces of
/// the kinds it asks for, of any with none; with a user namespace's ID
/// (`EINVAL` for none there is) only of those that one owns. `ENOENT` says
/// that none is after the one named, among those of the kind if it asks for
/// one kind only, or the owner's. One who may not see every namespace
/// ([`sees_all`]) is shown its own only, but the owner and what is after the
/// one named are looked for among all, so these errors tell it, as in Linux,
/// that a namespace is there.
fn list(c: &mut Context<'_>, req: u64, ids: u64, nr: u64, flags: u64) -> Result<u64, Errno> {
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    if nr > LIST_MAX {
        return Err(Errno(75)); // EOVERFLOW
    }
    if !crate::mounts::accessible(ids, nr * 8) {
        return Err(Errno::EFAULT);
    }
    let mut size = [0; 4];
    c.mem
        .read(GuestAddr(req), &mut size)
        .map_err(|_| Errno::EFAULT)?;
    let size = u64::from(u32::from_le_bytes(size));
    let raw = crate::files::copy_struct(c, req, size, REQUEST_SIZE)?;
    let word = |at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap_or_default());
    if word(0) >> 32 != 0 {
        return Err(Errno::EINVAL);
    }
    let (last, kinds, owner) = (word(8), word(16) & 0xffff_ffff, word(24));
    if kinds & !crate::namespaces::ALL != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    let own = c.group.namespaces(c.tid);
    // The namespaces and what shows them are of one moment: one that a task
    // leaves for a new one it owns is not looked at between the two.
    let (mut all, shown) = {
        let _still = crate::namespaces::Entered::still();
        let all = own.all();
        let shown = shown(&all);
        (all, shown)
    };
    // Which of them it tells of does not change what the errors say.
    let told = told(all.clone(), shown);
    let user = &c.process.credentials.user.0;
    if owner != 0 {
        let owner = match owner {
            CURRENT_USER => Arc::clone(user),
            id => all
                .iter()
                .find(|ns| ns.kind == Kind::User && ns.id() == id)
                .map(Arc::clone)
                .ok_or(Errno::EINVAL)?,
        };
        // The first user namespace is its own owner here, and nobody's in
        // Linux.
        let first = crate::users::first();
        all.retain(|ns| std::ptr::eq(ns.owner(), &*owner) && !Arc::ptr_eq(ns, first));
    } else if kinds.count_ones() == 1 {
        all.retain(|ns| ns.kind.flag() == kinds);
    }
    if last != 0 {
        all.retain(|ns| ns.id() > last);
        if all.is_empty() {
            return Err(Errno::ENOENT);
        }
    }
    let sees_all = sees_all(c);
    let mine = [
        &own.net,
        &own.uts,
        &own.ipc,
        &own.pid,
        user,
        &own.mnt,
        &own.cgroup,
        &own.time,
    ];
    let out: Vec<u8> = all
        .iter()
        .filter(|ns| kinds == 0 || ns.kind.flag() & kinds != 0)
        .filter(|ns| sees_all || mine.iter().any(|own| Arc::ptr_eq(own, ns)))
        .filter(|ns| told.iter().any(|told| Arc::ptr_eq(told, ns)))
        .take(nr as usize)
        .flat_map(|ns| ns.id().to_le_bytes())
        .collect();
    // Those before a page the caller may not write are written.
    if c.copy_out(ids, &out) < out.len() {
        return Err(Errno::EFAULT);
    }
    Ok(out.len() as u64 / 8)
}

/// Which of `all` something shows, or is not a user namespace; to be asked
/// while none is entered or left ([`crate::namespaces::Entered::still`]).
pub(crate) fn shown(all: &[Arc<Namespace>]) -> Vec<bool> {
    let first = crate::users::first();
    all.iter()
        .map(|ns| ns.kind != Kind::User || ns.entered() || Arc::ptr_eq(ns, first))
        .collect()
}

/// Those of `all` that `listns` tells of, by which are `shown`: every one
/// but a user namespace that no task is in, no open file or mount of its
/// link shows ([`crate::namespaces::Entered`]), and that owns none of the
/// others it tells of, though something still keeps it.
pub(crate) fn told(all: Vec<Arc<Namespace>>, mut told: Vec<bool>) -> Vec<Arc<Namespace>> {
    loop {
        let owners: Vec<usize> = (0..all.len())
            .filter(|&i| !told[i])
            .filter(|&i| {
                let owned = |j: usize| told[j] && j != i && std::ptr::eq(all[j].owner(), &*all[i]);
                (0..all.len()).any(owned)
            })
            .collect();
        if owners.is_empty() {
            break;
        }
        for i in owners {
            told[i] = true;
        }
    }
    let mut told = told.into_iter();
    all.into_iter()
        .filter(|_| told.next() == Some(true))
        .collect()
}

/// `NS_MNT_GET_NEXT` and, with `previous`, `NS_MNT_GET_PREV`: opens the
/// mount namespace whose ID is the next above or below `ns`'s, of those
/// the caller has CAP_SYS_ADMIN over (`ENOENT` for none), and writes its
/// [`info`], without which (`EFAULT`) the descriptor goes again. Only for
/// a caller in the first PID namespace with CAP_SYS_ADMIN over it
/// (`may_see_all_namespaces`, `EPERM`), which is asked before the kind of
/// `ns` (`EINVAL`).
fn neighbour(c: &mut Context<'_>, ns: &Namespace, previous: bool, arg: u64) -> Result<u64, Errno> {
    if !sees_all(c) {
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
