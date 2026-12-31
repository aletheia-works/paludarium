//! The calls that make, remove or rename a name in a directory of `/proc`
//! or `/dev`, which the kernel generates, in Linux's order: the directory
//! (`filename_parentat`), the last name (`.`, `..`), its lookup (procfs
//! finds no name it does not have, `ENOENT`, where devtmpfs has a negative
//! dentry), the trailing slashes, the permission to write the directory
//! (`may_create`, `may_delete`) and then the directory's operation, which
//! procfs and devpts do not have (`EPERM`, and `EOPNOTSUPP` for a new
//! regular file or directory of devpts, as on master, 48bcdb86d9ff).
//!
//! The directory's permission is procfs's own: a process's directory and
//! a thread's are immutable (`S_IMMUTABLE`, `EPERM` before any mode), a
//! process's `fd` lets its own threads in (`proc_fd_permission`), and no
//! directory of `/proc/sys` may be written (`proc_sys_permission`); the
//! rest go by their mode, as `/dev` (devtmpfs, 0755 root).
use super::{device, generated_stat, landlock_name};
use crate::permissions::{MAY_EXEC, MAY_WRITE, permission};
use crate::syscalls::Context;
use paludarium_host::FileStat;
use paludarium_types::Errno;
use paludarium_vfs::Route;

const DIRECTORY: u32 = 0o040000;
const TYPE: u32 = 0o170000;
const EBUSY: Errno = Errno(16);
const EROFS: Errno = Errno(30);
const EXDEV: Errno = Errno(18);
const ENOTEMPTY: Errno = Errno(39);
const RENAME_NOREPLACE: u32 = 1;
const RENAME_EXCHANGE: u32 = 2;

/// The last name of a path, as `filename_parentat` sorts it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Last {
    Name,
    Dot,
    DotDot,
    Root,
}

/// Where a name is: the file system that holds its directory, as the
/// mount a walk to it ends on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Holder {
    Proc,
    /// devtmpfs, which has every directory operation.
    Dev,
    /// `/dev/pts`, which has none.
    Devpts,
}

/// A name the call takes: its directory, the path to it and how it ends.
struct Name {
    /// The directory, normalized, from the machine's root.
    dir: Route,
    /// The name's own path, without the slashes it ends in.
    path: Route,
    last: Last,
    /// The path ends in a slash.
    trailing: bool,
    /// The path as written has a `..` in it.
    goes_up: bool,
    holder: Holder,
}

/// The name `raw` (as written) resolves to at `p` (from the machine's
/// root, as [`super::Files::parent_linked`] gives it), when its
/// directory is in `/proc` or `/dev`. None for any other: `/dev/shm`, the
/// queues of `/dev/mqueue` and `/proc` or `/dev` themselves, whose
/// directory is the root's.
fn name(raw: &[u8], p: &[u8]) -> Option<Name> {
    let trimmed = |s: &[u8]| -> usize { s.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1) };
    let raw_end = trimmed(raw);
    let last = last_of(raw);
    let end = trimmed(p);
    let path = p[..end].to_vec();
    // The directory the name, `.` or `..` is in.
    let dir = parent(&path)?;
    let holder = holder(&dir)?;
    Some(Name {
        dir: Route::from_root(dir),
        path: Route::from_root(path),
        last,
        trailing: raw.len() > raw_end,
        goes_up: raw.split(|&b| b == b'/').any(|part| part == b".."),
        holder,
    })
}

/// How the path `raw` ends, as written.
fn last_of(raw: &[u8]) -> Last {
    let end = raw.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
    let written = &raw[..end];
    match written.rsplit(|&b| b == b'/').next().unwrap_or(written) {
        _ if end == 0 => Last::Root,
        b"." => Last::Dot,
        b".." => Last::DotDot,
        _ => Last::Name,
    }
}

/// The directory, normalized, that holds the last name of `path`.
fn parent(path: &[u8]) -> Option<Vec<u8>> {
    let at = path.iter().rposition(|&b| b == b'/')?;
    let dir = if at == 0 {
        b"/".to_vec()
    } else {
        path[..at].to_vec()
    };
    Some(paludarium_vfs::normalize_path(&dir).unwrap_or(dir))
}

/// The root's directory, when the name `raw` resolves to at `p` is
/// `/proc`, `/dev` or `/sys` itself, which the machine's root holds with a
/// mount on it.
fn top<'a>(raw: &[u8], p: &[u8]) -> Option<&'a [u8]> {
    let end = p.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
    let written = raw.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
    let last = raw[..written].rsplit(|&b| b == b'/').next().unwrap_or(&[]);
    let named = paludarium_vfs::normalize_path(&p[..end]).ok()?;
    let mounted = super::Generated::of(&named).root() || named == b"/sys";
    (mounted && last != b"." && last != b"..").then_some(b"/")
}

/// The file system of the generated directory `dir`, a normalized path.
fn holder(dir: &[u8]) -> Option<Holder> {
    let under =
        |base: &[u8]| dir == base || dir.starts_with(base) && dir.get(base.len()) == Some(&b'/');
    let kind = super::Generated::of(dir);
    if kind.in_proc() {
        Some(Holder::Proc)
    } else if under(b"/dev/pts") {
        Some(Holder::Devpts)
    } else if kind.mounted() && !under(b"/dev/mqueue") {
        Some(Holder::Dev)
    } else {
        None
    }
}

/// How procfs checks the permission on a directory of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// `/proc/<pid>` and `/proc/<pid>/task/<tid>` (`S_IMMUTABLE`).
    Immutable,
    /// A process's `fd`, and whether the reader is of that process.
    Descriptors {
        own: bool,
    },
    /// `/proc/sys` and the directories below.
    Sysctl,
    Mode,
}

fn kind(c: &Context<'_>, dir: &[u8]) -> Kind {
    let Some(rest) = dir.strip_prefix(b"/proc/") else {
        return Kind::Mode;
    };
    let parts: Vec<&[u8]> = rest.split(|&b| b == b'/').collect();
    let number = |part: &[u8]| -> Option<u32> { std::str::from_utf8(part).ok()?.parse().ok() };
    // A process's directory, its own (`self`) or a thread's of it
    // (`thread-self`, a `task` directory), and what is below.
    let (pid, below) = match parts[0] {
        b"sys" => return Kind::Sysctl,
        // A thread's own `task` directory.
        b"thread-self" => (c.process.pid, &parts[1..]),
        part => {
            let pid = match part {
                b"self" => c.process.pid,
                _ => match number(part) {
                    Some(pid) => pid,
                    None => return Kind::Mode,
                },
            };
            match parts.get(1..3) {
                Some([b"task", tid]) if number(tid).is_some() => (pid, &parts[3..]),
                _ => (pid, &parts[1..]),
            }
        }
    };
    match below {
        [] => Kind::Immutable,
        [b"fd"] => Kind::Descriptors {
            own: pid == c.process.pid,
        },
        _ => Kind::Mode,
    }
}

/// `inode_permission` of the directory for `mask`.
fn allowed(c: &Context<'_>, dir: &[u8], stat: &FileStat, mask: u32) -> Result<(), Errno> {
    let creds = &c.process.credentials;
    match kind(c, dir) {
        Kind::Immutable if mask & MAY_WRITE != 0 => Err(Errno::EPERM),
        Kind::Sysctl if mask & MAY_WRITE != 0 => Err(Errno::EACCES),
        Kind::Descriptors { own: true } => Ok(()),
        _ => permission(creds, stat, mask),
    }
}

/// `filename_parentat` of the name: its directory is there and is one,
/// and may be searched.
fn directory(c: &Context<'_>, name: &Name) -> Result<FileStat, Errno> {
    let stat = match generated_stat(c, &name.dir, true)? {
        Some((stat, ..)) => stat,
        // A directory root added to `/dev`.
        None if name.holder == Holder::Dev => c.files.fs().metadata(&name.dir, true)?,
        None => return Err(Errno::ENOENT),
    };
    if stat.mode & TYPE != DIRECTORY {
        return Err(Errno::ENOTDIR);
    }
    allowed(c, &name.dir, &stat, MAY_EXEC)?;
    Ok(stat)
}

/// `EROFS` for a name the call reached through a read-only mount of the
/// files the kernel generates, whose names then stay as they are.
fn writable_mount(c: &Context<'_>, name: &Name) -> Result<(), Errno> {
    // A walk by the directory's own path has not looked for a mount yet.
    if crate::proc_mounts::reached(&name.dir).is_none() {
        let _ = c.files.through_generated(&name.dir, true);
    }
    match c.files.generated_flags(&name.dir) {
        Some((_, read_only)) if read_only.mount => Err(EROFS),
        _ => Ok(()),
    }
}

/// The lookup in `/dev/pts` of a name longer than any (`ENAMETOOLONG`),
/// which procfs only does not have.
fn fits(name: &Name) -> Result<(), Errno> {
    let last = name.path.rsplit(|&b| b == b'/').next().unwrap_or_default();
    if name.holder == Holder::Devpts && last.len() > 255 {
        return Err(Errno::ENAMETOOLONG);
    }
    Ok(())
}

/// The lookup of the name in its directory: its file, none for one that is
/// not there in `/dev` or `/dev/pts` (a negative dentry), and `ENOENT` in
/// `/proc`, whose lookups find only what is there.
fn looked_up(c: &Context<'_>, name: &Name) -> Result<Option<FileStat>, Errno> {
    fits(name)?;
    let found = match generated_stat(c, &name.path, false) {
        Err(Errno::ENOENT) if name.holder == Holder::Devpts => return Ok(None),
        found => found?,
    };
    match found {
        Some((stat, ..)) => Ok(Some(stat)),
        // `/dev/shm`, a mount of the file system's own.
        None if mount_point(c, name) => Ok(c.files.fs().metadata(&name.path, false).ok()),
        None if name.holder == Holder::Proc => Err(Errno::ENOENT),
        // A name root added to `/dev`, or none there (a negative dentry).
        None if name.holder == Holder::Dev => Ok(c.files.fs().metadata(&name.path, false).ok()),
        None => Ok(None),
    }
}

/// `may_delete_dentry` of the name's file `victim`, before its type is
/// checked: the permission to write the directory, then the file itself,
/// which a process's or a thread's directory refuses (`S_IMMUTABLE`).
fn deletable(c: &Context<'_>, name: &Name, dir: &FileStat, victim: &FileStat) -> Result<(), Errno> {
    allowed(c, &name.dir, dir, MAY_WRITE | MAY_EXEC)?;
    if is_directory(victim) && kind(c, &name.path) == Kind::Immutable {
        return Err(Errno::EPERM);
    }
    Ok(())
}

/// What the lookup of a name [`added`] to `/dev` itself finds before a call
/// that makes it goes on as it did (a name in a directory added there is
/// left as it was, and so is a path with a `..` in it, whose way the walk
/// has yet to check as written): a name no directory can hold
/// (`ENAMETOOLONG`), before the permission to write the directory and before
/// a link's two mounts are compared, and a name that is not there and ends
/// in a slash, which only a call that makes a directory (`directory`) goes
/// on with (`ENOENT`). Where the way to the name, from `dir` as `raw` is
/// written, is not searched, or the mount is read-only, the call is left
/// as it was too.
fn added_new(
    c: &Context<'_>,
    (dir, raw): (u64, &[u8]),
    name: &Name,
    directory: bool,
) -> Result<(), Errno> {
    match added_lookup(c, name, directory) {
        Err(error) if writable_mount(c, name).is_ok() && super::way_searched(c, dir, raw) => {
            Err(error)
        }
        _ => Ok(()),
    }
}

/// [`added_new`]'s answer, whatever the way to the name is and whether or
/// not the mount is read-only.
fn added_lookup(c: &Context<'_>, name: &Name, directory: bool) -> Result<(), Errno> {
    if name.dir != b"/dev" || name.goes_up {
        return Ok(());
    }
    let last = name.path.rsplit(|&b| b == b'/').next().unwrap_or_default();
    if last.len() > paludarium_vfs::NAME_MAX {
        return Err(Errno::ENAMETOOLONG);
    }
    if name.trailing && !directory && looked_up(c, name)?.is_none() {
        return Err(Errno::ENOENT);
    }
    Ok(())
}

/// Whether the name is one in `/dev` (or in a directory added there) that
/// the kernel does not make: one root added, or none yet, which devtmpfs
/// keeps as any file system keeps its names ([`crate::files::Files::dev_names`]),
/// so the call goes on as on any other.
fn added(c: &Context<'_>, name: &Name) -> bool {
    name.holder == Holder::Dev
        && name.last == Last::Name
        && crate::devices::entry(&name.path).is_none()
        && (name.dir == b"/dev" || crate::devices::entry(&name.dir).is_none())
        && !mount_point(c, name)
}

fn is_directory(stat: &FileStat) -> bool {
    stat.mode & TYPE == DIRECTORY
}

/// Whether the name is a mount point, which no call removes or renames
/// (`EBUSY`): `/dev/pts` and `/dev/mqueue`, and `/dev/shm` while its tmpfs
/// is mounted, then an empty directory of devtmpfs's as one root made.
fn mount_point(c: &Context<'_>, name: &Name) -> bool {
    match &name.path[..] {
        b"/dev/pts" | b"/dev/mqueue" => true,
        path @ b"/dev/shm" => c
            .files
            .namespaced()
            .target(path)
            .is_ok_and(|target| target.root),
        _ => false,
    }
}

/// `unlink` (`directory_call` false) and `rmdir` of the name `raw` resolves to
/// at `p`, when it is in a generated directory: Linux's error, or `EPERM`
/// for a name the kernel makes in `/dev`, which devtmpfs would let root
/// remove. None for a name elsewhere, or one in `/dev` the kernel does not
/// make ([`added`]), whose call goes on.
pub(crate) fn remove(c: &Context<'_>, raw: &[u8], p: &[u8], directory_call: bool) -> Option<Errno> {
    if let Some(top) = top(raw, p) {
        // `may_delete_dentry` in the root's directory, then the mount on
        // the name: `unlink` finds a directory (`EISDIR`), `rmdir` a mount
        // point (`EBUSY`).
        return Some(match c.files.fs().metadata(&Route::from_root(top), true) {
            Err(e) => e,
            Ok(stat) => permission(&c.process.credentials, &stat, MAY_WRITE | MAY_EXEC)
                .err()
                .unwrap_or(if directory_call { EBUSY } else { Errno::EISDIR }),
        });
    }
    let name = name(raw, p)?;
    if added(c, &name) {
        return None;
    }
    Some(
        removed(c, &name, directory_call)
            .err()
            .unwrap_or(Errno::EPERM),
    )
}

fn removed(c: &Context<'_>, name: &Name, directory_call: bool) -> Result<(), Errno> {
    let dir = directory(c, name)?;
    match (name.last, directory_call) {
        (Last::Name, _) => {}
        (_, false) => return Err(Errno::EISDIR),
        (Last::Dot, true) => return Err(Errno::EINVAL),
        (Last::DotDot, true) => return Err(ENOTEMPTY),
        (Last::Root, true) => return Err(EBUSY),
    }
    writable_mount(c, name)?;
    let victim = looked_up(c, name)?.ok_or(Errno::ENOENT)?;
    // `do_unlinkat`'s trailing slash, once the name is found.
    if !directory_call && name.trailing {
        return Err(if is_directory(&victim) {
            Errno::EISDIR
        } else {
            Errno::ENOTDIR
        });
    }
    let request = if directory_call {
        crate::landlock::REMOVE_DIR
    } else {
        crate::landlock::REMOVE_FILE
    };
    landlock_name(c, &name.path, request)?;
    deletable(c, name, &dir, &victim)?;
    match (directory_call, is_directory(&victim)) {
        (true, false) => return Err(Errno::ENOTDIR),
        (false, true) => return Err(Errno::EISDIR),
        _ => {}
    }
    if name.holder == Holder::Dev && mount_point(c, name) {
        return Err(EBUSY);
    }
    Err(Errno::EPERM)
}

/// What a call makes, as far as a directory without an operation for it
/// answers in its own way.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum New {
    Directory,
    /// A regular file.
    File,
    Other,
}

/// Whether `raw`, which leads to `p`, names a directory the kernel
/// generates or a name in one: what [`make`] and [`link_to`] answer for.
pub(crate) fn holds(raw: &[u8], p: &[u8]) -> bool {
    top(raw, p).is_some() || name(raw, p).is_some()
}

/// `mkdir`, `mknod` and `symlink` (of a `new` name) of the name
/// `raw` resolves to at `p`, when it is in a generated directory: Linux's
/// error. None for a name elsewhere, or one in `/dev` the kernel does not
/// make ([`added`]), which devtmpfs makes as any file system does, once its
/// lookup refuses nothing ([`added_new`]).
///
/// `request` is Landlock's right to make it.
pub(crate) fn make(
    c: &Context<'_>,
    dir: u64,
    raw: &[u8],
    p: &[u8],
    new: New,
    request: u64,
) -> Option<Errno> {
    if top(raw, p).is_some() {
        return Some(Errno::EEXIST);
    }
    let name = name(raw, p)?;
    if added(c, &name) {
        return added_new(c, (dir, raw), &name, new == New::Directory).err();
    }
    Some(made(c, &name, new, request).err().unwrap_or(Errno::ENOENT))
}

fn made(c: &Context<'_>, name: &Name, new: New, request: u64) -> Result<(), Errno> {
    let dir = directory(c, name)?;
    if name.last != Last::Name {
        return Err(Errno::EEXIST);
    }
    if looked_up(c, name)?.is_some() {
        return Err(Errno::EEXIST);
    }
    // `filename_create`: a name that is not there ends in no slash unless
    // a directory is made.
    if name.trailing && new != New::Directory {
        return Err(Errno::ENOENT);
    }
    writable_mount(c, name)?;
    landlock_name(c, &name.path, request)?;
    // `may_create_dentry`, then devpts has no operation to make a name.
    allowed(c, &name.dir, &dir, MAY_WRITE | MAY_EXEC)?;
    if name.holder == Holder::Devpts {
        return Err(if new == New::Other {
            Errno::EPERM
        } else {
            Errno::EOPNOTSUPP
        });
    }
    Ok(())
}

/// The new name of `link(old, new)` that `raw` resolves to at `p`, when it
/// is in a generated directory, once the old file was found: the new
/// name's errors (`filename_create`), then `EXDEV`, as no file elsewhere
/// is on that file system, and else the permission to write the directory
/// (`may_create_dentry`) and `EPERM`, as procfs links nothing. None for a
/// name elsewhere.
pub(crate) fn link_to(
    c: &Context<'_>,
    dir: u64,
    old: &[u8],
    raw: &[u8],
    p: &[u8],
) -> Option<Errno> {
    if top(raw, p).is_some() {
        return Some(Errno::EEXIST);
    }
    let name = name(raw, p)?;
    // A new name in `/dev` the kernel does not make, of a file that is not
    // one of the kernel's: `filename_create` finds it there (`EEXIST`)
    // before the mounts are compared, else the link goes on (`EXDEV`
    // across mounts).
    if added(c, &name) && crate::devices::entry(old).is_none() {
        // The old name is looked up first: only a file that is there, on
        // another mount, has the new name's lookup answer before `EXDEV`.
        let old_there = holder_of(old) != Some(Holder::Dev)
            && !old.ends_with(b"/")
            && c.files.fs().metadata(&Route::from_root(old), false).is_ok();
        if old_there && let Err(error) = added_new(c, (dir, raw), &name, false) {
            return Some(error);
        }
        return match looked_up(c, &name) {
            Ok(Some(_)) => Some(Errno::EEXIST),
            // A file on another mount (`EXDEV`), before the permission.
            Ok(None) if holder_of(old) != Some(Holder::Dev) => Some(EXDEV),
            Ok(None) => None,
            Err(e) => Some(e),
        };
    }
    let linked = || -> Result<(), Errno> {
        let dir = directory(c, &name)?;
        if name.last != Last::Name || looked_up(c, &name)?.is_some() {
            return Err(Errno::EEXIST);
        }
        if name.trailing {
            return Err(Errno::ENOENT);
        }
        writable_mount(c, &name)?;
        if holder_of(old) != Some(name.holder) {
            return Err(EXDEV);
        }
        allowed(c, &name.dir, &dir, MAY_WRITE | MAY_EXEC)?;
        Err(Errno::EPERM)
    };
    linked().err()
}

/// The file system of the file at the resolved `path`, when it is a
/// generated one.
fn holder_of(path: &[u8]) -> Option<Holder> {
    let path = paludarium_vfs::normalize_path(path).ok()?;
    holder(&parent(&path)?)
}

/// Whether the old name of `link(old, new)`, written `raw` and at the
/// resolved `old`, is in a generated directory: there, a name that is not
/// there is `ENOENT`, and one that is no directory `ENOTDIR` with a
/// trailing slash, before the new name is looked at. An empty `raw` is a
/// descriptor's file, by the path it has.
pub(crate) fn link_from(
    c: &Context<'_>,
    raw: &[u8],
    old: &[u8],
    follow: bool,
) -> Option<Result<(), Errno>> {
    holder_of(old)?;
    let old = Route::from_root(paludarium_vfs::normalize_path(old).ok()?);
    let raw = if raw.is_empty() { &old[..] } else { raw };
    // A name root added to `/dev`, which is found as any other.
    if name(raw, &old).is_some_and(|name| added(c, &name)) {
        return None;
    }
    Some(
        match generated_stat(c, &old, follow || raw.ends_with(b"/")) {
            Ok(Some((stat, ..))) if raw.ends_with(b"/") && !is_directory(&stat) => {
                Err(Errno::ENOTDIR)
            }
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err(Errno::ENOENT),
            Err(e) => Err(e),
        },
    )
}

/// `renameat2(old, new, flags)` of the names `old_raw` and `new_raw`
/// resolve to at `old` and `new`, when either is in a generated directory:
/// Linux's error (`EXDEV` between file systems), `0` for a name renamed
/// onto itself, and else `EPERM` (devtmpfs would rename it as root). None
/// when neither is.
pub(crate) fn rename(
    c: &Context<'_>,
    (old_raw, old): (&[u8], &Route),
    (new_raw, new): (&[u8], &Route),
    flags: u32,
) -> Option<Result<u64, Errno>> {
    let old_name = name(old_raw, old);
    let new_name = name(new_raw, new);
    // Names root added to `/dev`, and names elsewhere: the rename goes on
    // as on any file system (`EXDEV` across mounts); one of the kernel's
    // own names on either side stays its own.
    let plain = |name: &Option<Name>, raw: &[u8], p: &[u8]| {
        name.as_ref()
            .map_or(top(raw, p).is_none(), |name| added(c, name))
    };
    if (old_name.as_ref().is_some_and(|name| added(c, name))
        || new_name.as_ref().is_some_and(|name| added(c, name)))
        && plain(&old_name, old_raw, old)
        && plain(&new_name, new_raw, new)
    {
        // One name elsewhere is on another mount: `EXDEV`, before either
        // name is looked up.
        if old_name.is_none() || new_name.is_none() {
            return Some(Err(EXDEV));
        }
        return None;
    }
    if old_name.is_none() && new_name.is_none() {
        if top(old_raw, old).is_none() && top(new_raw, new).is_none() {
            return None;
        }
        return Some(renamed_top(c, (old_raw, old), (new_raw, new), flags));
    }
    Some(renamed(
        c,
        old_name.as_ref(),
        new_name.as_ref(),
        (old, new),
        flags,
    ))
}

/// `renameat2` where `/proc` or `/dev` itself is a name, in the root's
/// directory, and the other is not in a generated directory: both are on
/// the root's file system or it is `EXDEV`; a name onto itself is `0`; the
/// permission to change each directory, the new name's type, and then the
/// mount on `/proc` or `/dev` (`EBUSY`).
fn renamed_top(
    c: &Context<'_>,
    (old_raw, old): (&[u8], &Route),
    (new_raw, new): (&[u8], &Route),
    flags: u32,
) -> Result<u64, Errno> {
    let creds = &c.process.credentials;
    let fs = c.files.fs();
    let normal = |p: &Route| p.normalized().unwrap_or_else(|_| p.clone());
    let (old, new) = (normal(old), normal(new));
    elsewhere(c, &old)?;
    elsewhere(c, &new)?;
    let (old_dir, new_dir) = (
        Route::from_root(parent(&old).ok_or(EBUSY)?),
        Route::from_root(parent(&new).ok_or(EBUSY)?),
    );
    if device(c, &old_dir) != device(c, &new_dir) {
        return Err(EXDEV);
    }
    if last_of(old_raw) != Last::Name {
        return Err(EBUSY);
    }
    if last_of(new_raw) != Last::Name {
        return Err(if flags & RENAME_NOREPLACE != 0 {
            Errno::EEXIST
        } else {
            EBUSY
        });
    }
    let stat_of = |p: &Route, raw: &[u8]| -> Option<FileStat> {
        // `/sys` is a mount of the table, not a generated directory.
        let generated = top(raw, p).and_then(|_| {
            generated_stat(c, p, false)
                .ok()
                .flatten()
                .map(|(stat, ..)| stat)
        });
        generated.or_else(|| fs.metadata(p, false).ok())
    };
    let old_file = stat_of(&old, old_raw).ok_or(Errno::ENOENT)?;
    let new_file = stat_of(&new, new_raw);
    if flags & RENAME_NOREPLACE != 0 && new_file.is_some() {
        return Err(Errno::EEXIST);
    }
    let exchange = flags & RENAME_EXCHANGE != 0;
    if exchange && new_file.is_none() {
        return Err(Errno::ENOENT);
    }
    let (old_trailing, new_trailing) = (old_raw.ends_with(b"/"), new_raw.ends_with(b"/"));
    if exchange && new_trailing && !new_file.as_ref().is_some_and(is_directory) {
        return Err(Errno::ENOTDIR);
    }
    if !is_directory(&old_file) && (old_trailing || !exchange && new_trailing) {
        return Err(Errno::ENOTDIR);
    }
    if new_file.is_some() && old == new {
        return Ok(0);
    }
    let writable = |dir: &Route| -> Result<(), Errno> {
        permission(creds, &fs.metadata(dir, true)?, MAY_WRITE | MAY_EXEC)
    };
    writable(&old_dir)?;
    writable(&new_dir)?;
    if let Some(file) = &new_file {
        let is_dir = if exchange {
            is_directory(file)
        } else {
            is_directory(&old_file)
        };
        match (is_dir, is_directory(file)) {
            (true, false) => return Err(Errno::ENOTDIR),
            (false, true) => return Err(Errno::EISDIR),
            _ => {}
        }
    }
    Err(EBUSY)
}

/// `filename_parentat` of a name not in a generated directory, at the
/// resolved `p`: its directory is there and is one.
fn elsewhere(c: &Context<'_>, p: &[u8]) -> Result<(), Errno> {
    let end = p.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
    let Some(dir) = parent(&p[..end]) else {
        return Ok(());
    };
    let stat = c.files.fs().metadata(&Route::from_root(dir), true)?;
    if stat.mode & TYPE != DIRECTORY {
        return Err(Errno::ENOTDIR);
    }
    Ok(())
}

fn renamed(
    c: &Context<'_>,
    old: Option<&Name>,
    new: Option<&Name>,
    paths: (&[u8], &[u8]),
    flags: u32,
) -> Result<u64, Errno> {
    // `filename_parentat` of each, then their mounts.
    let old_dir = match old {
        Some(name) => Some(directory(c, name)?),
        None => {
            elsewhere(c, paths.0)?;
            None
        }
    };
    let new_dir = match new {
        Some(name) => Some(directory(c, name)?),
        None => {
            elsewhere(c, paths.1)?;
            None
        }
    };
    let (Some(old), Some(new), Some(old_dir), Some(new_dir)) = (old, new, old_dir, new_dir) else {
        return Err(EXDEV);
    };
    if old.holder != new.holder {
        return Err(EXDEV);
    }
    if old.last != Last::Name {
        return Err(EBUSY);
    }
    if new.last != Last::Name {
        return Err(if flags & RENAME_NOREPLACE != 0 {
            Errno::EEXIST
        } else {
            EBUSY
        });
    }
    writable_mount(c, old)?;
    // `__start_renaming`'s lookups.
    let old_file = looked_up(c, old)?.ok_or(Errno::ENOENT)?;
    let new_file = looked_up(c, new)?;
    if flags & RENAME_NOREPLACE != 0 && new_file.is_some() {
        return Err(Errno::EEXIST);
    }
    if flags & RENAME_EXCHANGE != 0 && new_file.is_none() {
        return Err(Errno::ENOENT);
    }
    let exchange = flags & RENAME_EXCHANGE != 0;
    if exchange && new.trailing && !new_file.as_ref().is_some_and(is_directory) {
        return Err(Errno::ENOTDIR);
    }
    if !is_directory(&old_file) && (old.trailing || !exchange && new.trailing) {
        return Err(Errno::ENOTDIR);
    }
    // `vfs_rename`: a name onto itself changes nothing.
    if new_file.is_some() && old.path == new.path {
        return Ok(0);
    }
    let directory_rename = is_directory(&old_file);
    deletable(c, old, &old_dir, &old_file)?;
    match &new_file {
        None => allowed(c, &new.dir, &new_dir, MAY_WRITE | MAY_EXEC)?,
        Some(file) => {
            deletable(c, new, &new_dir, file)?;
            let is_dir = if exchange {
                is_directory(file)
            } else {
                directory_rename
            };
            match (is_dir, is_directory(file)) {
                (true, false) => return Err(Errno::ENOTDIR),
                (false, true) => return Err(Errno::EISDIR),
                _ => {}
            }
        }
    }
    if old.holder == Holder::Dev && (mount_point(c, old) || mount_point(c, new)) {
        return Err(EBUSY);
    }
    Err(Errno::EPERM)
}

/// Whether `p` is the root of a mount the kernel makes: `/proc`, `/dev` or
/// `/sys`, or one in `/dev`.
pub(crate) fn mounted_directory(p: &[u8]) -> bool {
    paludarium_vfs::normalize_path(p).is_ok_and(|at| {
        super::Generated::of(&at).root()
            || matches!(
                &at[..],
                b"/sys" | b"/dev/pts" | b"/dev/mqueue" | b"/dev/shm"
            )
    })
}

/// The look-up of what the `.` or `..` that `p` ends in comes after: it must
/// be a directory that is there (`/dev/none/..`).
fn before_dots(c: &Context<'_>, p: &Route) -> Result<(), Errno> {
    let end = crate::permissions::trimmed(p);
    // A path whose dots the walk took out already is where they led.
    match end.iter().rposition(|&b| b == b'/') {
        Some(slash) if slash > 0 && matches!(last_of(p), Last::Dot | Last::DotDot) => {
            let (stat, ..) = super::named(c, &p.prefix(slash), true)?;
            is_directory(&stat).then_some(()).ok_or(Errno::ENOTDIR)
        }
        _ => Ok(()),
    }
}

/// What an open with `O_CREAT` of `raw`, which names a directory, gives:
/// `EISDIR` for a name that ends in a slash, before the lookup, else `EEXIST`
/// with `O_EXCL` (`exclusive`) and `EISDIR` without.
pub(crate) fn create_of_directory(raw: &[u8], exclusive: bool) -> Errno {
    let slash = raw.ends_with(b"/") && last_of(raw) == Last::Name;
    if exclusive && !slash {
        Errno::EEXIST
    } else {
        Errno::EISDIR
    }
}

/// An open with `O_CREAT` (`flags`) of the name `raw` resolves to at `p`,
/// when it is in a generated directory or is `/proc` or `/dev`, as
/// `open_last_lookups` and `do_open` take it: a trailing slash is `EISDIR`,
/// a file that is there `EEXIST` with `O_EXCL` and a directory `EISDIR`;
/// one that is not there is `ENOENT` in `/proc`, which makes no file. None
/// for an open that goes on: a file that is there and no directory, without
/// `O_EXCL`, or a name in `/dev` the kernel does not make ([`added`]) that
/// is not too long ([`added_lookup`]).
pub(crate) fn open_create(c: &Context<'_>, raw: &[u8], p: &Route, flags: u32) -> Option<Errno> {
    let intent = crate::permissions::OpenIntent::of(flags);
    if !intent.create {
        return None;
    }
    let exclusive = intent.exclusive;
    let follow = !exclusive && intent.may_follow();
    // A file that is there: `EEXIST` with `O_EXCL`, `EISDIR` for a
    // directory, else the open goes on.
    let there = |stat: &FileStat| -> Option<Errno> {
        if exclusive {
            Some(Errno::EEXIST)
        } else if is_directory(stat) {
            Some(Errno::EISDIR)
        } else {
            None
        }
    };
    // The root of a mount of `/proc`, `/dev` or `/sys` or of one in `/dev`, by
    // its `.` or a `..` to it, where a walk has ended: no directory above it is
    // searched. The open checks the way for a path as written.
    let dots = matches!(last_of(raw), Last::Dot | Last::DotDot);
    if dots && mounted_directory(p) {
        if let Err(error) = before_dots(c, p) {
            return Some(error);
        }
        return Some(if exclusive {
            Errno::EEXIST
        } else {
            Errno::EISDIR
        });
    }
    if top(raw, p).is_some() {
        if raw.ends_with(b"/") {
            return Some(Errno::EISDIR);
        }
        return if exclusive {
            Some(Errno::EEXIST)
        } else {
            Some(Errno::EISDIR)
        };
    }
    let name = name(raw, p)?;
    if added(c, &name) {
        // A slash after the name is `EISDIR` before any lookup.
        return (!name.trailing)
            .then(|| added_lookup(c, &name, false).err())
            .flatten();
    }
    let opened = || -> Result<Option<Errno>, Errno> {
        let dir = directory(c, &name)?;
        if name.last != Last::Name {
            return Ok(if exclusive {
                Some(Errno::EEXIST)
            } else {
                Some(Errno::EISDIR)
            });
        }
        if name.trailing {
            return Err(Errno::EISDIR);
        }
        fits(&name)?;
        let found = match generated_stat(c, &name.path, follow) {
            Err(Errno::ENOENT) if name.holder == Holder::Devpts => None,
            found => found?,
        };
        if let Some((stat, ..)) = found {
            return Ok(there(&stat));
        }
        // `/dev/shm`, whose directory the mount on it holds.
        if mount_point(c, &name) {
            return Ok(there(&c.files.fs().metadata(&name.path, true)?));
        }
        if name.holder == Holder::Proc {
            return Err(Errno::ENOENT);
        }
        writable_mount(c, &name)?;
        landlock_name(c, &name.path, crate::landlock::MAKE_REG)?;
        allowed(c, &name.dir, &dir, MAY_WRITE | MAY_EXEC)?;
        Err(if name.holder == Holder::Devpts {
            Errno::EOPNOTSUPP
        } else {
            Errno::ENOENT
        })
    };
    match opened() {
        Ok(error) => error,
        Err(error) => Some(error),
    }
}
