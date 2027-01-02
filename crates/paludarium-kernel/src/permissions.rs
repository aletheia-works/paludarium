//! Linux's discretionary access control (`fs/namei.c`, `fs/attr.c`): the
//! permission bits and owners of files against a thread's filesystem IDs,
//! supplementary groups and capabilities. Root, with every filesystem
//! capability and filesystem IDs of 0, passes every permission check but
//! executing a file that no one may execute, so its path walks skip them
//! until a file of the machine has been made immutable or append-only; the
//! inode flags refuse root too, so from then on root walks as well, and
//! `chmod`, `chown` and `times` check them before their shortcut for root.
use crate::credentials::Credentials;
use crate::files::{Files, attributes};
use paludarium_host::{FileHandle, FileStat};
use paludarium_types::Errno;
pub(crate) use paludarium_vfs::slash_after_name;
use paludarium_vfs::{MountPin, Route};
use std::sync::atomic::Ordering;

pub(crate) const MAY_EXEC: u32 = 1;
pub(crate) const MAY_WRITE: u32 = 2;
pub(crate) const MAY_READ: u32 = 4;
const CAP_CHOWN: u64 = 1 << 0;
const CAP_DAC_OVERRIDE: u64 = 1 << 1;
const CAP_DAC_READ_SEARCH: u64 = 1 << 2;
const CAP_FOWNER: u64 = 1 << 3;
const CAP_FSETID: u64 = 1 << 4;
const DIRECTORY: u32 = 0o040000;
const REGULAR: u32 = 0o100000;
const FIFO: u32 = 0o010000;
const SYMLINK: u32 = 0o120000;
const TYPE: u32 = 0o170000;
const EROFS: Errno = Errno(30);

/// Whether `path` is in `/proc` or `/dev`, which the kernel makes: Linux's
/// are mounts of their own, written to whatever the root's flags. Not
/// `/dev/shm`, a tmpfs the mount table holds.
fn generated(path: &[u8]) -> bool {
    let path = paludarium_vfs::normalize_path(path).unwrap_or_else(|_| path.to_vec());
    crate::files::Generated::of(&path).mounted()
}
/// `raw` without the slashes it ends in, but for a root.
pub(crate) fn trimmed(raw: &[u8]) -> &[u8] {
    let end = raw.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
    &raw[..end]
}
/// Whether the last name of `raw` is a name (`LAST_NORM`), not `.`, `..`
/// or a root.
pub(crate) fn last_is_name(raw: &[u8]) -> bool {
    let raw = trimmed(raw);
    let name = raw.rsplit(|&b| b == b'/').next().unwrap_or(raw);
    !name.is_empty() && name != b"." && name != b".."
}
/// Whether an open that may make the file at `path` finds a slash after its
/// name, there or, past the links it follows, in the last one's text: no file
/// is made of such a name (`EISDIR`), whatever its mount or its directory says.
pub(crate) fn slash_ends(fs: &dyn paludarium_host::HostFs, path: &[u8]) -> bool {
    let mut path = path.to_vec();
    for _ in 0..=40 {
        if slash_after_name(&path) {
            return true;
        }
        let Ok(text) = fs.readlink(&path) else {
            return false;
        };
        if text.first() == Some(&b'/') {
            path = match fs.root() {
                b"/" => text,
                root => [root, &text].concat(),
            };
        } else {
            let at = path.iter().rposition(|&b| b == b'/').map_or(0, |at| at + 1);
            path.truncate(at);
            path.extend_from_slice(&text);
        }
    }
    false
}
/// `raw` without the slashes it ends in, which would have a walk follow
/// the last name; a root stays one.
fn last_itself(raw: &[u8]) -> &[u8] {
    match trimmed(raw) {
        [] => raw,
        name => name,
    }
}
/// The directory the last name of `raw` is in, from `dir`.
fn directory_of(files: &Files, dir: u64, raw: &[u8]) -> Option<Route> {
    let raw = trimmed(raw);
    let parent: &[u8] = match raw.iter().rposition(|&b| b == b'/') {
        Some(0) => b"/",
        Some(at) => &raw[..at],
        None => b".",
    };
    files.path(dir, parent.to_vec()).ok()
}

/// The directory that holds the last name of `raw` is there (`ENOENT`) and one
/// (`ENOTDIR`), as `filename_parentat` finds it. Where the file system tells of
/// none, as on a way through a link of `/proc`, a name that is there says that
/// it is.
fn holder_there(files: &Files, (dir, raw): (u64, &[u8])) -> Result<(), Errno> {
    let raw = trimmed(raw);
    let end = raw.iter().rposition(|&b| b == b'/').map_or(0, |at| at + 1);
    let Ok(holder) = files.path(dir, [&raw[..end], b"."].concat()) else {
        return Ok(());
    };
    let there = |path: Route| files.fs().metadata(&path, false).is_ok();
    match files.fs().metadata(&holder, true) {
        Ok(stat) if stat.mode & TYPE != DIRECTORY => Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) if files.path(dir, raw.to_vec()).is_ok_and(there) => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Ok(()),
    }
}

/// Whether the last `.` or `..` of `raw` comes after a directory. One that a
/// link of `/proc` leads to is known by where the whole path does.
fn in_directory(files: &Files, dir: u64, raw: &[u8]) -> bool {
    let is_one = |path: Route| {
        files
            .fs()
            .metadata(&path, true)
            .is_ok_and(|stat| stat.mode & TYPE == DIRECTORY)
    };
    directory_of(files, dir, raw).is_some_and(is_one)
        || files.path(dir, raw.to_vec()).is_ok_and(is_one)
}

/// A last name of `raw` that no directory can hold (`ENAMETOOLONG`), as
/// `filename_create` and an open that may make the file find it when they
/// look the name up: after the walk to
/// its directory, which the thread may search (`EACCES`) and which is there
/// (`ENOENT`) and a directory (`ENOTDIR`), and before the mount, the
/// permission to write the directory and the file a link is to have a say.
/// The walk is the one of the permissions, which goes through the links of
/// `/proc` as the call does. It does not tell what is missing on the way:
/// a path with no link and no `..` in it does ([`missing_on_the_way`]).
/// Where neither can tell of the directory, and in a directory of the
/// kernel's, the call is left to answer as it did.
pub(crate) fn long_new_name(
    at: &(impl Walked + ?Sized),
    creds: &Credentials,
    dir: u64,
    raw: &[u8],
) -> Result<(), Errno> {
    // No path this short has such a name: most calls end here.
    if raw.len() <= paludarium_vfs::NAME_MAX {
        return Ok(());
    }
    let name = trimmed(raw).rsplit(|&b| b == b'/').next().unwrap_or(&[]);
    if name.len() <= paludarium_vfs::NAME_MAX {
        return Ok(());
    }
    let files = at.files();
    let name = last_itself(raw);
    // Root's too, whose calls are not walked for their permissions.
    let found = walk(at, creds, dir, name, files.jumped(name), false, false)?;
    let Some(parent) = directory_of(files, dir, raw) else {
        return Ok(());
    };
    if generated(&parent) {
        return Ok(());
    }
    match found.parent {
        Some(parent) if parent.mode & TYPE == DIRECTORY => Err(Errno::ENAMETOOLONG),
        Some(_) => Ok(()),
        None => missing_on_the_way(files, &parent),
    }
}
/// What is wrong on the way to the directory `parent`, and with it, where
/// every name on the way is a plain one: one that is not there (`ENOENT`) or
/// no directory (`ENOTDIR`). A link, a `.` or `..`, or one of the kernel's
/// own names on the way leaves it untold. Of a place that keeps the mount its
/// walk started on, the names to the directory it started in are not looked
/// up: the walk did not go by them, and something may cover them since.
pub(crate) fn missing_on_the_way(files: &Files, parent: &Route) -> Result<(), Errno> {
    let start = parent.len() - parent.parted().1.len();
    let ends = (start.max(1)..=parent.len()).filter(|&at| at == parent.len() || parent[at] == b'/');
    // The first name after the start, and after the slash that ends it.
    let mut from = (start + usize::from(parent.get(start) == Some(&b'/'))).max(1);
    for end in ends {
        let (name, here) = (&parent[from.min(end)..end], parent.prefix(end));
        from = end + 1;
        if name.is_empty() {
            continue;
        }
        if matches!(name, b"." | b"..") || generated(&here) {
            return Ok(());
        }
        match files.fs().metadata(&here, false) {
            Ok(stat) if stat.mode & TYPE == DIRECTORY => {}
            Ok(stat) if stat.mode & TYPE == SYMLINK => return Ok(()),
            Ok(_) => return Err(Errno::ENOTDIR),
            Err(Errno::ENOENT) => return Err(Errno::ENOENT),
            Err(_) => return Ok(()),
        }
    }
    Ok(())
}
/// What `filename_create` says of a last name to make, once the directory
/// it is in is found, before the mount or the file system has a say: one
/// that is no name (`.`, `..` or a root) is there (`EEXIST`), and so is
/// what a name with a trailing slash names, a link itself; one that is not
/// there can be made with a slash only as a `directory` (`ENOENT`).
pub(crate) fn new_name(files: &Files, dir: u64, raw: &[u8], directory: bool) -> Result<(), Errno> {
    if raw.is_empty() {
        return Ok(());
    }
    if last_is_name(raw) {
        if directory || raw.last() != Some(&b'/') {
            return Ok(());
        }
        let path = files.path(dir, trimmed(raw).to_vec())?;
        if generated(&path) {
            return Ok(());
        }
        return Err(match files.fs().metadata(&path, false) {
            Ok(_) => Errno::EEXIST,
            Err(error) => error,
        });
    }
    let found = trimmed(raw).is_empty() || in_directory(files, dir, raw);
    if found { Err(Errno::EEXIST) } else { Ok(()) }
}
/// `rmdir` and `unlink` of a last name that is no name, once the
/// directory it is in is found (`filename_parentat`): `..` is ENOTEMPTY
/// and `.` EINVAL to `rmdir` (a root EBUSY), and each EISDIR to `unlink`.
pub(crate) fn removable_name(
    files: &Files,
    dir: u64,
    raw: &[u8],
    directory: bool,
) -> Result<(), Errno> {
    if last_is_name(raw) {
        return Ok(());
    }
    const ENOTEMPTY: Errno = Errno(39);
    const EBUSY: Errno = Errno(16);
    let name = trimmed(raw);
    if !name.is_empty() && !in_directory(files, dir, raw) {
        return Ok(());
    }
    Err(match name {
        _ if !directory => Errno::EISDIR,
        [] => EBUSY,
        name if name.ends_with(b"..") => ENOTEMPTY,
        _ => Errno::EINVAL,
    })
}
/// `mnt_want_write` of the mount holding the file at `path`, its last
/// link followed with `follow`: `EROFS` when it or its superblock is
/// read-only. A file that is not there is the call's to find.
pub(crate) fn want_write(files: &Files, path: &Route, follow: bool) -> Result<(), Errno> {
    let fs = files.fs();
    // One of the kernel's, on the mount the call came to it through; a link
    // it follows out of `/proc` leads to a file on another.
    if crate::files::Generated::of(path).kernels() {
        let read_only = files
            .generated_flags(path)
            .is_some_and(|(_, read_only)| read_only.mount);
        return if read_only && !(follow && crate::proc::leads_out(path)) {
            Err(EROFS)
        } else {
            Ok(())
        };
    }
    if !path.starts_with(b"/")
        || !fs.read_only(path, follow).mount
        || fs.metadata(path, follow).is_err()
    {
        return Ok(());
    }
    Err(EROFS)
}
/// [`want_write`] for the file `d` holds: of the mount it was opened on,
/// wherever that is now, not of the one its path leads to. A namespace's file
/// is on nsfs's own mount, never read-only, unless a bind mount showed it.
/// What it gives keeps the mount writable, for the caller to hold until the
/// file is changed.
pub(crate) fn want_write_opened(
    files: &Files,
    d: &crate::files::Descriptor,
) -> Result<Option<MountPin>, Errno> {
    if let Some(pin) = &d.keeps {
        return pin.mount().writer().map(Some);
    }
    if crate::files::is_namespace(d) {
        return Ok(None);
    }
    // One of the kernel's own files is on the mount its path gives.
    if !crate::files::Generated::of(&d.path).kernels()
        && let Some(writer) = d.file.mount_writer()
    {
        return Ok(writer?.downcast().ok().map(|writer| *writer));
    }
    want_write(files, &Route::from_root(&d.path[..]), false).map(|()| None)
}
/// Whether the superblock of the mount `d` holds its file on is read-only
/// (`sb_rdonly`): none for a file that does not know its mount, and for one
/// of the kernel's own files, whose mount its path gives.
pub(crate) fn held_superblock_read_only(d: &crate::files::Descriptor) -> Option<bool> {
    match &d.keeps {
        Some(pin) => Some(pin.mount().read_only().superblock),
        None if crate::files::is_namespace(d) => Some(false),
        None if crate::files::Generated::of(&d.path).kernels() => None,
        None => d.file.mount_superblock_read_only(),
    }
}
/// What [`want_write_opened`] would tell, for a call that only asks and
/// changes nothing (`access`, an open that is refused): it takes no write
/// access, so it keeps no mount from becoming read-only.
pub(crate) fn may_write_opened(files: &Files, d: &crate::files::Descriptor) -> Result<(), Errno> {
    let read_only = match &d.keeps {
        Some(pin) => Some(pin.mount().flags() & paludarium_vfs::mount_flags::READONLY != 0),
        None if crate::files::is_namespace(d) => Some(false),
        None => held_read_only(&*d.file, &d.path),
    };
    match read_only {
        Some(true) => Err(EROFS),
        Some(false) => Ok(()),
        None => want_write(files, &Route::from_root(&d.path[..]), false),
    }
}
/// Whether the mount `file` was opened on, at `path`, is read-only: none for
/// one that does not know its mount, and for one of the kernel's own files,
/// whose mount its path gives.
pub(crate) fn held_read_only(file: &dyn paludarium_host::FileHandle, path: &[u8]) -> Option<bool> {
    if crate::files::Generated::of(path).kernels() {
        return None;
    }
    let flags = file.mount_flags()?;
    Some(flags & paludarium_vfs::mount_flags::READONLY != 0)
}
/// `mnt_want_write` of the mount of the directory holding the last name of
/// `raw` from `dir`, as `unlink`, `rmdir` and `rename` take it once the
/// directory is found and the name is one (`filename_parentat`): before
/// the name is looked up, or any permission to change the directory.
pub(crate) fn want_write_parent(files: &Files, dir: u64, raw: &[u8]) -> Result<(), Errno> {
    if !last_is_name(raw) || !files.fs().any_read_only() {
        return Ok(());
    }
    match directory_of(files, dir, raw) {
        Some(parent) => want_write_in(files, &parent),
        None => Ok(()),
    }
}
/// [`want_write`] for a change to the directory `parent`, if it is one.
fn want_write_in(files: &Files, parent: &Route) -> Result<(), Errno> {
    // A directory of the kernel's is by its own path, which the caller's
    // namespace may not have (a devtmpfs as its root): its mount says.
    if crate::files::Generated::of(parent).kernels() {
        return want_write(files, parent, true);
    }
    match files.fs().metadata(parent, true) {
        Ok(stat) if stat.mode & TYPE == DIRECTORY => want_write(files, parent, true),
        _ => Ok(()),
    }
}
/// `filename_create`'s `mnt_want_write` of a new name `raw` from `dir`:
/// once its directory is found, the name is one and is not there
/// (`EEXIST` first), and it ends in no slash unless a directory is made
/// (`ENOENT` first); before the permission to write the directory.
pub(crate) fn want_write_new(
    files: &Files,
    dir: u64,
    raw: &[u8],
    directory: bool,
) -> Result<(), Errno> {
    if !last_is_name(raw) || raw.last() == Some(&b'/') && !directory || !files.fs().any_read_only()
    {
        return Ok(());
    }
    if files
        .path(dir, trimmed(raw).to_vec())
        .is_ok_and(|p| files.fs().metadata(&p, false).is_ok())
    {
        return Ok(());
    }
    want_write_parent(files, dir, raw)
}
/// `sb_permission`: writing a regular file, a directory or a symbolic
/// link of a read-only superblock is `EROFS`, before its mode is checked.
pub(crate) fn superblock_writable(
    files: &Files,
    path: &Route,
    follow: bool,
    stat: &FileStat,
) -> Result<(), Errno> {
    if matches!(stat.mode & TYPE, REGULAR | DIRECTORY | SYMLINK)
        && path.starts_with(b"/")
        && !generated(path)
        && files.fs().read_only(path, follow).superblock
    {
        return Err(EROFS);
    }
    Ok(())
}

/// `capable_wrt_inode_uidgid`: `capability` in the thread's own user
/// namespace, which maps the file's owner and group.
pub(crate) fn capable(creds: &Credentials, stat: &FileStat, capability: u64) -> bool {
    use crate::users::Ids;
    creds.may_use(capability)
        && creds.user.id_of(Ids::User, stat.uid).is_some()
        && creds.user.id_of(Ids::Group, stat.gid).is_some()
}

/// `in_group_p`: the filesystem group or a supplementary one.
pub(crate) fn in_group(creds: &Credentials, gid: u32) -> bool {
    creds.fsgid == gid || creds.groups.binary_search(&gid).is_ok()
}

/// Whether no check on files can fail for `creds` (but executing a file
/// with no execute bit), and nothing they make needs another owner.
pub(crate) fn unchecked(creds: &Credentials) -> bool {
    let all = CAP_CHOWN | CAP_DAC_OVERRIDE | CAP_DAC_READ_SEARCH | CAP_FOWNER | CAP_FSETID;
    creds.may_use(all)
        && creds.fsuid == 0
        && creds.fsgid == 0
        && creds.user == crate::users::UserNs::default()
}

/// `inode_owner_or_capable`.
pub(crate) fn owner_or_capable(creds: &Credentials, stat: &FileStat) -> bool {
    creds.fsuid == stat.uid || capable(creds, stat, CAP_FOWNER)
}

/// `inode_permission`'s check of an immutable file, then
/// `generic_permission`: the owner's bits for the owner, the group's for a
/// member when they differ from the others', else the others'; then
/// `CAP_DAC_READ_SEARCH` to read or search and `CAP_DAC_OVERRIDE` for the
/// rest, but executing a file no one may execute (EACCES).
pub(crate) fn permission(creds: &Credentials, stat: &FileStat, mask: u32) -> Result<(), Errno> {
    let mask = mask & 7;
    // `inode_permission`: nobody may write an immutable file (EPERM).
    if mask & MAY_WRITE != 0 && attributes::immutable(stat) {
        return Err(Errno::EPERM);
    }
    let mut mode = stat.mode;
    if creds.fsuid == stat.uid {
        mode >>= 6;
    } else if mask & (mode ^ (mode >> 3)) != 0 && in_group(creds, stat.gid) {
        mode >>= 3;
    }
    if mask & !mode == 0 {
        return Ok(());
    }
    if stat.mode & TYPE == DIRECTORY {
        if mask & MAY_WRITE == 0 && capable(creds, stat, CAP_DAC_READ_SEARCH) {
            return Ok(());
        }
        if capable(creds, stat, CAP_DAC_OVERRIDE) {
            return Ok(());
        }
        return Err(Errno::EACCES);
    }
    if mask == MAY_READ && capable(creds, stat, CAP_DAC_READ_SEARCH) {
        return Ok(());
    }
    if (mask & MAY_EXEC == 0 || stat.mode & 0o111 != 0) && capable(creds, stat, CAP_DAC_OVERRIDE) {
        return Ok(());
    }
    Err(Errno::EACCES)
}

/// The mode of a file that is no directory, made with `mode` in the directory
/// `parent`, before the umask. It takes the group of a set-group-ID directory,
/// and so keeps a set-group-ID bit with group execution only from a member of
/// that group or with `CAP_FSETID`.
pub(crate) fn new_mode(creds: &Credentials, parent: &FileStat, mode: u32) -> u32 {
    let runs_as_group = parent.mode & 0o2000 != 0 && mode & 0o2010 == 0o2010;
    if runs_as_group && !in_group(creds, parent.gid) && !capable(creds, parent, CAP_FSETID) {
        return mode & !0o2000;
    }
    mode
}

/// The mode a call makes a file with and, where it chose that by a look at the
/// file's directory ([`new_mode`]), what it saw there.
#[derive(Clone, Copy)]
pub(crate) struct Chosen {
    pub(crate) mode: u32,
    pub(crate) above: Option<Option<u32>>,
}
impl Chosen {
    /// [`new_mode`] of `mode` in `parent`, with the group `parent` gives.
    pub(crate) fn of(creds: &Credentials, parent: &FileStat, mode: u32) -> Self {
        Self {
            mode: new_mode(creds, parent, mode),
            above: Some((parent.mode & 0o2000 != 0).then_some(parent.gid)),
        }
    }
    /// What `creds` makes with it, less `umask`.
    pub(crate) fn made_by(self, creds: &Credentials, umask: u32) -> paludarium_host::New {
        paludarium_host::New {
            above: self.above,
            ..creds.makes(self.mode & !umask)
        }
    }
}
impl From<u32> for Chosen {
    fn from(mode: u32) -> Self {
        Self { mode, above: None }
    }
}

/// `may_create`: writing and searching the directory a name goes into.
pub(crate) fn may_create(creds: &Credentials, parent: &FileStat) -> Result<(), Errno> {
    permission(creds, parent, MAY_WRITE | MAY_EXEC)
}

/// `may_delete`: writing and searching the directory, and in a sticky one
/// (`check_sticky`) owning the file or the directory, or `CAP_FOWNER`
/// (EPERM). Nothing goes from an append-only directory, nor goes an
/// append-only or immutable file (EPERM).
fn may_delete(creds: &Credentials, parent: &FileStat, file: &FileStat) -> Result<(), Errno> {
    permission(creds, parent, MAY_WRITE | MAY_EXEC)?;
    if attributes::append_only(parent) {
        return Err(Errno::EPERM);
    }
    if parent.mode & 0o1000 != 0
        && creds.fsuid != file.uid
        && creds.fsuid != parent.uid
        && !capable(creds, file, CAP_FOWNER)
    {
        return Err(Errno::EPERM);
    }
    attributes::unchangeable(file)
}

/// `fs.protected_fifos` and `fs.protected_regular`: 0, 1 or 2.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Protected {
    pub(crate) fifos: i32,
    pub(crate) regular: i32,
}

/// `may_create_in_sticky`, the check of an `O_CREAT` open of `file`, which is
/// there already, in the directory `parent`: in a sticky directory, a file
/// that neither its opener nor the directory's owner owns is `EACCES` when
/// others may write the directory, whatever capabilities the opener has,
/// and, where the file's sysctl is 2, when its group may. A FIFO and a
/// regular file are checked only as their sysctl is not 0; a device or a
/// socket always is.
pub(crate) fn may_create_in_sticky(
    creds: &Credentials,
    protected: Protected,
    parent: &FileStat,
    file: &FileStat,
) -> Result<(), Errno> {
    let level = match file.mode & TYPE {
        REGULAR => Some(protected.regular),
        FIFO => Some(protected.fifos),
        _ => None,
    };
    if parent.mode & 0o1000 == 0
        || level == Some(0)
        || file.uid == parent.uid
        || file.uid == creds.fsuid
    {
        return Ok(());
    }
    if parent.mode & 0o002 != 0 || parent.mode & 0o020 != 0 && level.is_some_and(|level| level >= 2)
    {
        return Err(Errno::EACCES);
    }
    Ok(())
}

/// `may_linkat` with `fs.protected_hardlinks` set: a file of another owner
/// is linked only with `CAP_FOWNER` over it, or when it is safe
/// (`safe_hardlink_source`): a regular file without the set-user-ID bit, or
/// the set-group-ID bit of a program its group runs, which the linker may
/// read and write. Else `EPERM`.
pub(crate) fn may_link(creds: &Credentials, file: &FileStat) -> Result<(), Errno> {
    let safe = file.mode & TYPE == REGULAR
        && file.mode & 0o4000 == 0
        && file.mode & 0o2010 != 0o2010
        && permission(creds, file, MAY_READ | MAY_WRITE).is_ok();
    if safe || owner_or_capable(creds, file) {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}

/// `may_follow_link` with `fs.protected_symlinks` set, the check of a
/// symbolic link at `path` that a path, or such a link, ends in: in a sticky
/// directory others may write, only the link's owner follows it, or anyone
/// if the directory's owner made it, whatever capabilities the thread has
/// (`EACCES`). It comes before the `ELOOP` of a walk or a mount that follows
/// no link (`pick_link`).
pub(crate) fn may_follow_link(
    files: &Files,
    creds: &Credentials,
    path: &Route,
) -> Result<(), Errno> {
    if files.protected_symlinks.load(Ordering::Relaxed) == 0 {
        return Ok(());
    }
    let fs = files.fs();
    let at = path.iter().rposition(|&b| b == b'/').unwrap_or(0);
    let (Ok(link), Ok(parent)) = (
        fs.metadata(path, false),
        fs.metadata(&path.prefix(at.max(1)), true),
    ) else {
        return Ok(());
    };
    if link.mode & TYPE == SYMLINK
        && parent.mode & 0o1002 == 0o1002
        && link.uid != creds.fsuid
        && link.uid != parent.uid
    {
        return Err(Errno::EACCES);
    }
    Ok(())
}

/// [`may_follow_link`] of each link a lookup of `raw` from `dir` follows at
/// its end: the last name's when `follow` or a trailing slash says so, and
/// the one its target ends in, and so on. A link on the way to another name
/// is not checked, and what a walk fails at before is left for the call to
/// find.
pub(crate) fn may_follow_links(
    files: &Files,
    creds: &Credentials,
    dir: u64,
    raw: &[u8],
    follow: bool,
) -> Result<(), Errno> {
    may_follow_to(files, creds, dir, raw, follow, false)
}
/// [`may_follow_links`], for an open that may `make` the file, which follows
/// no link that a last link's text has a slash after.
fn may_follow_to(
    files: &Files,
    creds: &Credentials,
    dir: u64,
    raw: &[u8],
    follow: bool,
    make: bool,
) -> Result<(), Errno> {
    if files.protected_symlinks.load(Ordering::Relaxed) == 0 || !follow && raw.last() != Some(&b'/')
    {
        return Ok(());
    }
    let Ok(mut path) = files.path(dir, raw.to_vec()) else {
        return Ok(());
    };
    // As many as a walk follows (`MAXSYMLINKS`).
    for _ in 0..40 {
        path = path.prefix(trimmed(&path).len());
        let fs = files.fs();
        if !last_is_name(&path)
            || !fs
                .metadata(&path, false)
                .is_ok_and(|stat| stat.mode & TYPE == SYMLINK)
        {
            return Ok(());
        }
        may_follow_link(files, creds, &path)?;
        let Ok(target) = fs.follow_link(&path) else {
            return Ok(());
        };
        if target.first() == Some(&b'/') {
            path = files.root_place().followed_by(&target);
        } else {
            let at = path.iter().rposition(|&b| b == b'/').map_or(0, |at| at + 1);
            path = path.prefix(at).followed_by(&target);
        }
        if make && target.last() == Some(&b'/') {
            return Ok(());
        }
    }
    Ok(())
}

/// What a path walk found: the directory that holds the last component and
/// the file it names. A file that is not there has a directory and no
/// file; with neither, the walk could not tell (a missing or non-directory
/// component, a path paludarium makes itself, too many links), which the
/// call then reports itself.
#[derive(Default)]
pub(crate) struct Found {
    pub(crate) parent: Option<FileStat>,
    pub(crate) file: Option<FileStat>,
    /// The last name was a link whose text ends in a slash, which only a
    /// directory takes, whether or not the walk came as far as `parent`.
    link_slash: bool,
}
impl Found {
    /// The file `stat` describes, found with no walk.
    pub(crate) fn of(stat: FileStat) -> Self {
        Self {
            file: Some(stat),
            ..Self::default()
        }
    }
}

/// What a walk ([`walk`]) goes through: the files of a call, and for a call
/// that has them, where the links of `/proc` lead.
pub(crate) trait Walked {
    fn files(&self) -> &Files;
    /// Where the walk goes on that came to `at`, in `/proc` or `/dev` or in a
    /// mount that shows them, with `rest` after it, when a magic link there leads
    /// out of them: the path from there, and how much of it is what the link led
    /// to.
    fn led(&self, at: &[u8], rest: &[u8]) -> Result<Option<(Vec<u8>, usize)>, Errno>;
}
/// A walk with no call around it goes through no link of `/proc`.
impl Walked for Files {
    fn files(&self) -> &Files {
        self
    }
    fn led(&self, _: &[u8], _: &[u8]) -> Result<Option<(Vec<u8>, usize)>, Errno> {
        Ok(None)
    }
}
impl Walked for crate::syscalls::Context<'_> {
    fn files(&self) -> &Files {
        self.files
    }
    fn led(&self, at: &[u8], rest: &[u8]) -> Result<Option<(Vec<u8>, usize)>, Errno> {
        crate::files::led_by_magic_links(self, at, rest)
    }
}

/// Linux's path walk (`link_path_walk`) of `raw` from `dir` (`AT_FDCWD` or
/// a descriptor), with its permission checks: searching (`MAY_EXEC`) each
/// directory a component is looked up in, from the starting directory,
/// whose own ancestors are not checked, and through each symbolic link on
/// the way and, when `follow`, the last. Returns what it found. The kernel's
/// own files in `/proc` and `/dev` are not checked, but a walk that a link
/// of `/proc` leads out of them goes on where that led. An absolute path or
/// link starts at the process's root, where `..` stays, and one that went
/// through a magic link at the file it led to ([`Files::jumped`]).
///
/// The first `jumped` bytes of `raw`, if any, are the file that
/// a magic link on the way led to: the walk goes on from it, as from a
/// starting directory. An open that may `make` the file goes no further than
/// the directory of a name that a last link's text has a slash after.
fn walk(
    at: &(impl Walked + ?Sized),
    creds: &Credentials,
    dir: u64,
    raw: &[u8],
    jumped: Option<usize>,
    follow: bool,
    make: bool,
) -> Result<Found, Errno> {
    let files = at.files();
    let follow = follow || raw.last() == Some(&b'/');
    // Up out of a mount of the kernel's files a walk goes from where that is, not
    // from where the kernel has the files itself.
    let up = match jumped {
        None if raw.first() != Some(&b'/') => up_out_of_a_mount(files, dir, raw)?,
        _ => None,
    };
    let climbs = up.is_some();
    let (start, raw) = match jumped {
        Some(at) => (Route::from_root(&raw[..at]), &raw[at..]),
        None if raw.first() == Some(&b'/') => (files.root_place(), raw),
        None => (files.path(dir, b".".to_vec())?, raw),
    };
    // `/proc`'s own directories have no place in the file system.
    let start = match up.or_else(|| crate::files::resolved(files, &start)) {
        Some(start) => start,
        None => match paludarium_vfs::normalize_path(&start) {
            // One of the kernel's, which the walk may go up and out of.
            Ok(own) if crate::files::generated(&own) => Route::from_root(own),
            _ => return Ok(Found::default()),
        },
    };
    walk_on(at, creds, start, raw, follow, make, climbs)
}
/// [`walk`] of `raw` from the directory `start`, which it keeps as the place
/// the walk started in: `climbs` where that is the place of a mount of the
/// kernel's files it goes up out of.
pub(crate) fn walk_on(
    at: &(impl Walked + ?Sized),
    creds: &Credentials,
    start: Route,
    raw: &[u8],
    follow: bool,
    make: bool,
    climbs: bool,
) -> Result<Found, Errno> {
    let files = at.files();
    let components = |path: &[u8]| -> Vec<Vec<u8>> {
        path.split(|&b| b == b'/')
            .filter(|part| !part.is_empty())
            .map(<[u8]>::to_vec)
            .collect()
    };
    let root = files.root_place();
    let mut place = start;
    let led_to = |path: &[u8]| {
        let names = components(path);
        names
            .iter()
            .fold(Route::from_root("/"), |at, name| at.join(name))
    };
    let mut pending: Vec<Vec<u8>> = components(raw).into_iter().rev().collect();
    let mut links = 0;
    let mut link_slash = false;
    // Whether a slash comes after the last name, which follows a link there.
    let mut slash = raw.last() == Some(&b'/');
    while let Some(part) = pending.pop() {
        let here = place.clone();
        // A walk that starts in `/dev` or a mount there (the working directory
        // or a descriptor of it) searches it too, for any name, `.` and `..`
        // as well, as Linux's `may_lookup` does.
        let names = || std::iter::once(&part).chain(pending.iter().rev());
        searched_in_dev(files, creds, &here, names())?;
        // So are `/proc` and its directories, wherever they are mounted.
        let in_proc = crate::proc_nodes::directory(files, &here);
        if let Some(directory) = &in_proc {
            permission(creds, directory, MAY_EXEC)?;
        }
        if !matches!(&part[..], b"." | b"..")
            && !pending.is_empty()
            && let below = here.join(&part)
            && let Some(directory) = crate::proc_nodes::directory(files, &below)
        {
            permission(creds, &directory, MAY_EXEC)?;
            // The walk goes on from one of `/proc`'s directories to the
            // other, by their names alone.
            if in_proc.is_some() {
                place = below;
                continue;
            }
        }
        // The root of the proc file system an `openat2` walk ended in was searched
        // just now. What the file system shows at `/proc` may be another's.
        if here == b"/proc" && crate::proc_mounts::own_paths() {
            return Ok(Found::default());
        }
        if in_proc.is_some() && crate::files::generated(&here) {
            match &part[..] {
                b"." => continue,
                b".." if here != b"/proc" && here.shown() != root.shown() => {
                    place.climb();
                    continue;
                }
                b".." if here.shown() == root.shown() => continue,
                _ => {}
            }
        }
        // The kernel's own files are checked where it makes them; a name
        // root added to `/dev`, and what is below it, is walked as on any
        // file system, from `/dev`'s own mode.
        if crate::files::generated(&here) && !walked_below_dev(&here, &part) {
            let next = [trimmed(&here), &b"/"[..], &part].concat();
            let Some((led, rest)) = out_of_generated(at, &next, &pending, slash, make && slash)?
            else {
                return Ok(Found::default());
            };
            (place, pending) = (led_to(&led), components(&rest));
            pending.reverse();
            continue;
        }
        // `/dev` as the kernel shows it, with any mode root gave it.
        let directory = if here == b"/dev" {
            files.dev_nodes.stat(crate::devices::Entry::Directory)
        } else {
            match files.fs().metadata(&here, false) {
                Ok(directory) => as_it_is(files, &here, directory),
                Err(_) => {
                    // A directory of the kernel's that a mount shows elsewhere.
                    let next = [trimmed(&here), &b"/"[..], &part].concat();
                    let Some((led, rest)) =
                        out_of_generated(at, &next, &pending, slash, make && slash)?
                    else {
                        return Ok(Found::default());
                    };
                    (place, pending) = (led_to(&led), components(&rest));
                    pending.reverse();
                    continue;
                }
            }
        };
        if directory.mode & TYPE != DIRECTORY {
            return Ok(Found::default());
        }
        // The kernel's files in a mount are checked where it makes them.
        if !climbs || !shows(files, &here, |file, _| file.starts_with(b"/proc")) {
            permission(creds, &directory, MAY_EXEC)?;
        }
        match &part[..] {
            b"." => continue,
            b".." => {
                // The root by its path, whatever mount the walk is on there.
                place = if here.shown() != root.shown() {
                    // From the directory the walk started in and above, on
                    // the mount it started on.
                    files.fs().up(&place).unwrap_or(place)
                } else {
                    // It stays, and where the walk started in this directory
                    // goes on into what covers it since.
                    files.fs().into_cover(&place).unwrap_or(place)
                };
                continue;
            }
            _ => {}
        }
        let last = pending.is_empty();
        if make && link_slash && last {
            return Ok(Found {
                parent: Some(directory),
                file: None,
                link_slash,
            });
        }
        let candidate = here.join(&part);
        // `/dev` on the way to a name root added there is walked into.
        let into_added = pending
            .last()
            .is_some_and(|next| walked_below_dev(&candidate, next));
        // `/dev` itself is searched with any mode root gave it, on the way
        // to any name there, the kernel's own as well, and so is `/dev/pts`.
        searched_in_dev(files, creds, &candidate, pending.iter().rev())?;
        if crate::files::generated(&candidate) && !into_added {
            let Some((led, rest)) =
                out_of_generated(at, &candidate, &pending, slash, make && slash)?
            else {
                return Ok(Found::default());
            };
            (place, pending) = (led_to(&led), components(&rest));
            pending.reverse();
            continue;
        }
        let stat = if into_added {
            files.dev_nodes.stat(crate::devices::Entry::Directory)
        } else {
            match files.fs().metadata(&candidate, false) {
                Ok(stat) => {
                    // A mount of the kernel's files takes every name in it for a
                    // directory, one that has no inode number.
                    if stat.inode == 0
                        && let Some((led, rest)) =
                            out_of_generated(at, &candidate, &pending, slash, make && slash)?
                    {
                        (place, pending) = (led_to(&led), components(&rest));
                        pending.reverse();
                        continue;
                    }
                    if last && climbs && shows(files, &candidate, made_by_the_kernel) {
                        return Ok(Found::default());
                    }
                    as_it_is(files, &candidate, stat)
                }
                // A nullfs has no names, nor takes new ones: its lookup is
                // `ENOENT`, before any creation's checks.
                Err(_)
                    if last && attributes::immutable(&directory) && nullfs(files, &candidate) =>
                {
                    return Err(Errno::ENOENT);
                }
                Err(_) => {
                    // The file system has no names of the kernel's files that a
                    // mount shows at another place.
                    if let Some((led, rest)) =
                        out_of_generated(at, &candidate, &pending, slash, make && slash)?
                    {
                        (place, pending) = (led_to(&led), components(&rest));
                        pending.reverse();
                        continue;
                    }
                    return Ok(Found {
                        parent: last.then_some(directory),
                        file: None,
                        link_slash,
                    });
                }
            }
        };
        if stat.mode & TYPE == SYMLINK && (!last || follow) {
            links += 1;
            let Ok(target) = files.fs().follow_link(&candidate) else {
                return Ok(Found::default());
            };
            // The call's own walk goes on past a link of `/proc` with a new
            // count, so what is after this link must not be left unchecked.
            if links > 40 {
                return Err(Errno(40)); // ELOOP
            }
            if target.is_empty() {
                return Ok(Found::default());
            }
            link_slash |= last && target.last() == Some(&b'/');
            slash |= link_slash;
            if target.first() == Some(&b'/') {
                place.clone_from(&root);
            }
            pending.extend(components(&target).into_iter().rev());
            continue;
        }
        if last {
            return Ok(Found {
                parent: Some(directory),
                file: Some(stat),
                link_slash,
            });
        }
        place = candidate;
    }
    // The path ends in a directory reached by `.`, `..` or a link, or is the
    // starting directory itself.
    let end = place;
    if crate::files::generated(&end) || climbs && shows(files, &end, made_by_the_kernel) {
        // The kernel's own, which is checked where it makes it.
        return Ok(Found::default());
    }
    Ok(Found {
        parent: None,
        file: files.fs().metadata(&end, false).ok(),
        link_slash,
    })
}

/// Where a mount shows the directory a relative path `raw` starts in, if that
/// is one of the kernel's and the path goes up out of the mount.
fn up_out_of_a_mount(files: &Files, dir: u64, raw: &[u8]) -> Result<Option<Route>, Errno> {
    let namespace = files.namespaced();
    if !raw.windows(2).any(|two| two == b"..") || !namespace.shows_generated() {
        return Ok(None);
    }
    let root = files.root();
    let on = |place: &[u8]| {
        namespace
            .generated_in(&root, place, false)
            .map(|at| at.mount)
    };
    let Ok(place) = files.named(dir, b".".to_vec())?.normalized() else {
        return Ok(None);
    };
    let Some(mount) = on(&place) else {
        return Ok(None);
    };
    if crate::files::generated(&place) {
        return Ok(None);
    }
    // How far the start is below the mount's root.
    let mut below = 0_i64;
    let mut above = &place[..];
    while let Some(slash) = above.iter().rposition(|&b| b == b'/').filter(|&at| at > 0) {
        above = &above[..slash];
        if on(above) != Some(mount) {
            break;
        }
        below += 1;
    }
    let mut left = false;
    for name in raw.split(|&b| b == b'/') {
        below += match name {
            b"" | b"." => 0,
            b".." => -1,
            _ => 1,
        };
        left |= below < 0;
    }
    Ok(left.then_some(place))
}
/// Whether a mount shows, at `path`, a file of the kernel's of which `is` holds:
/// its own path, and the directory and the name in that.
fn shows(files: &Files, path: &[u8], is: impl Fn(&[u8], (&[u8], &[u8])) -> bool) -> bool {
    let shown = files.namespaced().generated_in(&files.root(), path, false);
    shown.is_some_and(|at| {
        let slash = at.file.iter().rposition(|&b| b == b'/').unwrap_or(0);
        is(&at.file, (&at.file[..slash.max(1)], &at.file[slash + 1..]))
    })
}
/// Whether the kernel makes `file`, which is `name` in `directory`, rather than
/// root having added it to `/dev`.
fn made_by_the_kernel(file: &[u8], (directory, name): (&[u8], &[u8])) -> bool {
    crate::files::Generated::of(file).kernels() && !walked_below_dev(directory, name)
}

/// Where a walk goes on: the path that led there, and the names after it.
type Ahead = (Vec<u8>, Vec<u8>);

/// Where a walk that comes to `at`, in `/proc` or `/dev`, with the names
/// `pending` after it (the next one last) and a `slash` at its end, goes on when
/// a magic link leads out of them ([`Walked::led`]): the directory that link
/// led to and the names after it. None when the walk stays with the kernel's
/// own files. An open that may make the file itself `tells` of the last name, so
/// the walk goes no further than the directory of that.
fn out_of_generated(
    walked: &(impl Walked + ?Sized),
    at: &[u8],
    pending: &[Vec<u8>],
    slash: bool,
    tells: bool,
) -> Result<Option<Ahead>, Errno> {
    let (told, before) = match pending.split_first() {
        None if tells => return Ok(None),
        Some((last, before)) if tells && !matches!(&last[..], b"." | b"..") => (Some(last), before),
        _ => (None, pending),
    };
    let mut rest = Vec::new();
    for name in before.iter().rev() {
        rest.push(b'/');
        rest.extend_from_slice(name);
    }
    if slash {
        rest.push(b'/');
    }
    Ok(walked.led(at, &rest)?.map(|(mut path, led)| {
        let mut rest = path.split_off(led);
        if let Some(last) = told {
            rest.push(b'/');
            rest.extend_from_slice(last);
        }
        (path, rest)
    }))
}

/// Whether the directory `path` is in is a nullfs's.
fn nullfs(files: &Files, path: &Route) -> bool {
    let parent = match path.iter().rposition(|b| *b == b'/') {
        Some(at) => path.prefix(at.max(1)),
        None => return false,
    };
    files
        .fs()
        .statfs(&parent)
        .is_ok_and(|stats| stats.kind == paludarium_vfs::NULL_FS_MAGIC)
}

/// Whether `part` names, in `here`, a name of `/dev` the kernel does not
/// make (one root added, or none yet), rather than one of its own, a mount
/// on `/dev` (`shm`, `pts`, `mqueue`) or `.` and `..`.
fn added_below_dev(here: &[u8], part: &[u8]) -> bool {
    here == b"/dev"
        && !matches!(part, b"." | b".." | b"shm" | b"pts" | b"mqueue")
        && crate::devices::entry(&[b"/dev/", part].concat()).is_none()
}
/// Whether a walk goes on from `/dev` (`here`) to `part` on the file system: a
/// name root added there, or `/dev/shm`, whose mount holds its own files.
fn walked_below_dev(here: &[u8], part: &[u8]) -> bool {
    here == b"/dev" && part == b"shm" || added_below_dev(here, part)
}
/// Searches the one directory `here` for the name `part`, as [`walk`] does
/// each that it goes through. What is there and no directory, or not there,
/// is left for the walk to tell. `known` is what the file system gave for
/// `here`, if the walk has asked it.
pub(crate) fn search_one(
    files: &Files,
    creds: &Credentials,
    here: &Route,
    part: &[u8],
    known: Option<FileStat>,
) -> Result<(), Errno> {
    if unchecked(creds) {
        return Ok(());
    }
    if let Some(directory) = crate::proc_nodes::directory(files, here) {
        return permission(creds, &directory, MAY_EXEC);
    }
    if crate::files::generated(here) {
        return searched_in_dev(files, creds, here, std::iter::once(&part.to_vec()));
    }
    match known.or_else(|| files.fs().metadata(here, false).ok()) {
        Some(stat) if stat.mode & TYPE == DIRECTORY => {
            permission(creds, &as_it_is(files, here, stat), MAY_EXEC)
        }
        _ => Ok(()),
    }
}
/// Searches `/dev`, `/dev/pts` and `/dev/mqueue`, with any mode root gave
/// them, for each of `names` that a walk going on from `at` looks up in them,
/// `.` and `..` too.
fn searched_in_dev<'a>(
    files: &Files,
    creds: &Credentials,
    at: &[u8],
    names: impl Iterator<Item = &'a Vec<u8>>,
) -> Result<(), Errno> {
    use crate::devices::Entry;
    // The root of a devpts `mount` made, which a walk from a descriptor or
    // a working directory in it starts at: its own mode. `..` leaves it.
    if let Some((_, [])) = crate::devices::pts_made(at) {
        let nodes = files.nodes_of(at);
        for name in names {
            permission(creds, &nodes.stat(Entry::Pts), MAY_EXEC)?;
            if name != b"." {
                break;
            }
        }
        return Ok(());
    }
    let mut directory: &[u8] = match at {
        b"/dev" => b"/dev",
        b"/dev/pts" => b"/dev/pts",
        b"/dev/mqueue" => b"/dev/mqueue",
        _ => return Ok(()),
    };
    let root = files.root();
    for name in names {
        let stat = match directory {
            b"/dev" => files.dev_nodes.stat(Entry::Directory),
            b"/dev/pts" => files.dev_nodes.stat(Entry::Pts),
            _ => files.mqueue_root.root_owner_and_mode(),
        };
        permission(creds, &stat, MAY_EXEC)?;
        directory = match (directory, &name[..]) {
            (at, b".") => at,
            // `..` stays at the process's root.
            (at, b"..") if root == at => at,
            (b"/dev", b"pts") => b"/dev/pts",
            (b"/dev", b"mqueue") => b"/dev/mqueue",
            (b"/dev/pts" | b"/dev/mqueue", b"..") => b"/dev",
            _ => break,
        };
    }
    Ok(())
}
/// `stat`, which the file system gave for `path`, with the mode and owner
/// `/dev` or `/dev/pts` has now where a bind mount shows it: the mount holds
/// what they were when it was made.
fn as_it_is(files: &Files, path: &[u8], stat: FileStat) -> FileStat {
    use crate::devices::Entry;
    if stat.mode & TYPE != DIRECTORY {
        return stat;
    }
    let shown = files.namespaced().generated_in(&files.root(), path, false);
    match shown.and_then(|at| Some((crate::devices::entry(&at.file)?, at))) {
        Some((entry @ (Entry::Directory | Entry::Pts), at)) => files.nodes_of(&at.file).stat(entry),
        _ => stat,
    }
}

/// [`walk`] with the thread's credentials. Root skips it while no file may
/// be immutable or append-only, and then walks too, as those flags refuse
/// root as well.
pub(crate) fn search(
    at: &(impl Walked + ?Sized),
    creds: &Credentials,
    dir: u64,
    raw: &[u8],
    follow: bool,
) -> Result<Found, Errno> {
    let found = searched(at, creds, dir, raw, follow, false)?;
    // A slash after the last name, or its link's own, asks for a directory
    // before the call looks at the file's permission.
    if follow
        && (found.link_slash || raw.last() == Some(&b'/'))
        && found.file.is_some_and(|file| file.mode & TYPE != DIRECTORY)
    {
        return Err(Errno::ENOTDIR);
    }
    Ok(found)
}
/// [`search`], leaving to an open, which may `make` the file, what a slash
/// after the last name asks.
fn searched(
    at: &(impl Walked + ?Sized),
    creds: &Credentials,
    dir: u64,
    raw: &[u8],
    follow: bool,
    make: bool,
) -> Result<Found, Errno> {
    let files = at.files();
    if unchecked(creds) && !attributes::any_flagged(files) {
        return Ok(Found::default());
    }
    walk(at, creds, dir, raw, files.jumped(raw), follow, make)
}

/// The walk of an open with `flags`, and what the walk itself refuses: the one
/// place that tells which links an open follows and what a slash after its last
/// name, or after a last link's text, asks. An open that may make the file is
/// `EISDIR` for such a slash once the directory of the name is found, whatever is
/// there; any other needs a directory there (`ENOTDIR`).
pub(crate) fn search_to_open(
    at: &(impl Walked + ?Sized),
    creds: &Credentials,
    dir: u64,
    raw: &[u8],
    flags: u32,
) -> Result<Found, Errno> {
    let files = at.files();
    const O_DIRECTORY: u32 = 0o200000;
    let intent = OpenIntent::of(flags);
    let follow = intent.follows_last();
    let make = intent.makes();
    // A name with a trailing slash is no file to make, whatever is there,
    // once the directory it is in is found: a link there is not followed
    // first (`open_last_lookups`).
    if make && slash_after_name(raw) {
        // Where the open's own walk went on from is told of the whole path.
        let name = trimmed(raw);
        let jumped = files
            .jumped(raw)
            .filter(|&at| at <= name.len())
            .or_else(|| files.jumped(name));
        // A walk through `/dev` does not tell of `/dev/shm`, whose files are
        // the file system's.
        let in_a_directory = walk(at, creds, dir, name, jumped, false, false)?
            .parent
            .is_some()
            || directory_of(files, dir, raw).is_some_and(|parent| {
                !generated(&parent)
                    && files
                        .fs()
                        .metadata(&parent, true)
                        .is_ok_and(|stat| stat.mode & TYPE == DIRECTORY)
            });
        if in_a_directory {
            return Err(Errno::EISDIR);
        }
    }
    may_follow_to(files, creds, dir, raw, follow, make)?;
    let found = searched(at, creds, dir, raw, follow, make)?;
    if found.link_slash && make && found.parent.is_some() {
        return Err(Errno::EISDIR);
    }
    // What must be a directory is asked before the permission of the file.
    if (found.link_slash || raw.last() == Some(&b'/') || flags & O_DIRECTORY != 0)
        && found
            .file
            .is_some_and(|file| !matches!(file.mode & TYPE, DIRECTORY | SYMLINK))
    {
        return Err(Errno::ENOTDIR);
    }
    Ok(found)
}
/// What the flags of an open ask of the last name of its path: read once
/// from the flags, never kept, so that each place that asks reads the same
/// bits the same way. What a slash after the name asks is not here, as each
/// place looks at another text for it (the path given, or the one reached).
#[derive(Clone, Copy)]
pub(crate) struct OpenIntent {
    /// `O_NOFOLLOW`.
    nofollow: bool,
    /// `O_CREAT`.
    pub(crate) create: bool,
    /// `O_EXCL`, whatever `O_CREAT` is.
    pub(crate) exclusive: bool,
    /// `O_PATH`.
    path: bool,
}
impl OpenIntent {
    pub(crate) const fn of(flags: u32) -> Self {
        const O_CREAT: u32 = 0o100;
        const O_EXCL: u32 = 0o200;
        const O_NOFOLLOW: u32 = 0o400000;
        const O_PATH: u32 = 0o10000000;
        Self {
            nofollow: flags & O_NOFOLLOW != 0,
            create: flags & O_CREAT != 0,
            exclusive: flags & O_EXCL != 0,
            path: flags & O_PATH != 0,
        }
    }
    /// Without `O_NOFOLLOW`: what follows a last link unless making the file
    /// alone keeps it from that.
    pub(crate) const fn may_follow(self) -> bool {
        !self.nofollow
    }
    /// `O_CREAT | O_EXCL`: the open makes the file or fails, and follows no
    /// last link, as `O_NOFOLLOW` does not.
    pub(crate) const fn makes_only(self) -> bool {
        self.create && self.exclusive
    }
    /// Whether the open follows its last link.
    pub(crate) const fn follows_last(self) -> bool {
        !self.nofollow && !self.makes_only()
    }
    /// Whether the open may make the file: `O_CREAT`, which `O_PATH` drops.
    pub(crate) const fn makes(self) -> bool {
        self.create && !self.path
    }
    /// `O_NOFOLLOW` without `O_PATH`: the open takes no link as its last
    /// name, and does not follow one.
    pub(crate) const fn refuses_link(self) -> bool {
        self.nofollow && !self.path
    }
    /// `O_PATH | O_NOFOLLOW`: the open takes a link at its last name itself.
    pub(crate) const fn takes_link(self) -> bool {
        self.nofollow && self.path
    }
}

/// `open`'s checks (`may_open`, `may_o_create`): reading or writing the
/// file it opens, as its access mode and `O_TRUNC` ask, or writing and
/// searching the directory a new file goes into. Returns that directory's
/// status when the call creates the file, for its mode ([`new_mode`]).
/// `looked_up` is a path the call has looked up already, as this open follows
/// it, with the file there, if any. `makes` is where the walk ended if it found no file there, past any links: the name of the file
/// the call makes.
pub(crate) fn open(
    at: &(impl Walked + ?Sized),
    creds: &Credentials,
    dir: u64,
    raw: &[u8],
    flags: u32,
    looked_up: Option<(&Route, Option<FileStat>)>,
    makes: Option<&Route>,
) -> Result<Option<FileStat>, Errno> {
    let files = at.files();
    const O_TRUNC: u32 = 0o1000;
    const O_PATH: u32 = 0o10000000;
    let intent = OpenIntent::of(flags);
    let follow = intent.follows_last();
    let found = search_to_open(at, creds, dir, raw, flags)?;
    // After what a slash after the name is told (`EISDIR`).
    if intent.makes() {
        long_new_name(at, creds, dir, raw)?;
    }
    open_writable(files, dir, raw, flags, follow, makes)?;
    // A device on a mount without devices (`may_open_dev`), whoever opens
    // it, before its permission. One of the kernel's own is refused where
    // it opens.
    if flags & O_PATH == 0
        && let Ok(path) = files.path(dir, raw.to_vec())
        && match looked_up {
            Some((known, file)) if path == *known => file,
            _ => files.fs().metadata(&path, follow).ok(),
        }
        .is_some_and(|stat| matches!(stat.mode & TYPE, 0o020000 | 0o060000))
        && crate::files::mount_says(files, &path, crate::files::ST_NODEV)
    {
        return Err(Errno::EACCES);
    }
    match (found.parent, found.file) {
        (Some(parent), None) if intent.create => {
            may_create(creds, &parent)?;
            Ok(Some(parent))
        }
        // An existing file with O_EXCL is EEXIST, which open finds.
        (_, Some(file)) if flags & O_PATH == 0 && !intent.makes_only() => {
            let mut mask = match flags & 3 {
                0 => MAY_READ,
                1 => MAY_WRITE,
                _ => MAY_READ | MAY_WRITE,
            };
            if flags & O_TRUNC != 0 {
                mask |= MAY_WRITE;
            }
            match file.mode & TYPE {
                // A symbolic link not followed is ELOOP, and a directory
                // opened to write or with O_CREAT EISDIR, which open finds.
                SYMLINK => Ok(None),
                DIRECTORY if mask & MAY_WRITE != 0 || intent.create => Ok(None),
                _ => {
                    permission(creds, &file, mask)?;
                    attributes::may_open(creds, &file, flags).map(|()| None)
                }
            }
        }
        _ => Ok(None),
    }
}

/// The `EROFS` of `open` that comes before its checks of permission: a
/// new file on a read-only mount (`lookup_open`), `O_TRUNC` of a regular
/// file there (`do_open`), and writing a file of a read-only superblock
/// (`sb_permission`); `O_TMPFILE` in a directory there (`do_tmpfile`).
/// Writing a file on a read-only mount is refused after them, as the file
/// is opened (`file_get_write_access`).
fn open_writable(
    files: &Files,
    dir: u64,
    raw: &[u8],
    flags: u32,
    follow: bool,
    makes: Option<&Route>,
) -> Result<(), Errno> {
    let intent = OpenIntent::of(flags);
    const O_TRUNC: u32 = 0o1000;
    const O_DIRECTORY: u32 = 0o200000;
    const O_PATH: u32 = 0o10000000;
    const O_TMPFILE: u32 = 0o20000000;
    if flags & O_PATH != 0 || !files.fs().any_read_only() {
        return Ok(());
    }
    if let Some(slash) = makes.and_then(|name| name.iter().rposition(|&b| b == b'/')) {
        let parent = makes.map_or_else(|| Route::from_root("/"), |name| name.prefix(slash.max(1)));
        return want_write_in(files, &parent);
    }
    let Ok(path) = files.path(dir, raw.to_vec()) else {
        return Ok(());
    };
    if flags & O_TMPFILE != 0 {
        return want_write(files, &path, true);
    }
    // One of the kernel's, whose lookup and type have been checked
    // (`open_create`): no file is made of it.
    if crate::files::Generated::of(&path).kernels() {
        return Ok(());
    }
    let stat = match files.fs().metadata(&path, follow) {
        Ok(stat) => stat,
        Err(Errno::ENOENT) if intent.create => {
            return want_write_new(files, dir, raw, false);
        }
        // Of a name no file can have, as the open's own walk tells.
        Err(_) => return Ok(()),
    };
    let kind = stat.mode & TYPE;
    if intent.create && (intent.exclusive || kind == DIRECTORY)
        || flags & O_DIRECTORY != 0 && kind != DIRECTORY
    {
        return Ok(());
    }
    if flags & O_TRUNC != 0 && kind == REGULAR {
        want_write(files, &path, follow)?;
    }
    if (flags & 3 != 0 || flags & O_TRUNC != 0) && kind != SYMLINK && kind != DIRECTORY {
        superblock_writable(files, &path, follow, &stat)?;
    }
    Ok(())
}

/// `mkdir`, `symlink` and `link`'s new name (a `directory` for `mkdir`): a
/// name that a directory can hold ([`long_new_name`]) and
/// that is not there yet goes into a directory on a mount that is
/// not read-only (`EROFS`), which the thread may write and search (one
/// that is is EEXIST, which the call finds). Returns that directory's
/// status, for the new file's mode ([`new_mode`]).
pub(crate) fn create(
    at: &(impl Walked + ?Sized),
    creds: &Credentials,
    dir: u64,
    raw: &[u8],
    directory: bool,
) -> Result<Option<FileStat>, Errno> {
    let files = at.files();
    long_new_name(at, creds, dir, raw)?;
    // The last name is not followed with a trailing slash either.
    let found = search(at, creds, dir, last_itself(raw), false)?;
    new_name(files, dir, raw, directory)?;
    if found.file.is_none() {
        want_write_new(files, dir, raw, directory)?;
    }
    match (found.parent, found.file) {
        (Some(parent), None) => may_create(creds, &parent).map(|()| Some(parent)),
        _ => Ok(None),
    }
}

/// `unlink` and `rmdir` (`directory`): a directory on a mount that is not
/// read-only (`EROFS`, before the name is looked up), the name, which is
/// not followed, with a trailing slash either, then [`may_delete`] on a
/// file that is there. What `unlink` says of a name with a slash comes
/// before that (`filename_unlinkat`).
pub(crate) fn delete(
    at: &(impl Walked + ?Sized),
    creds: &Credentials,
    dir: u64,
    raw: &[u8],
    directory: bool,
) -> Result<(), Errno> {
    let files = at.files();
    let found = search(at, creds, dir, last_itself(raw), false)?;
    want_write_parent(files, dir, raw)?;
    if !directory && slash_after_name(raw) {
        let path = files.path(dir, trimmed(raw).to_vec())?;
        let stat = files.fs().metadata(&path, false)?;
        return Err(if stat.mode & TYPE == DIRECTORY {
            Errno::EISDIR
        } else {
            Errno::ENOTDIR
        });
    }
    match (found.parent, found.file) {
        (Some(parent), Some(file)) => may_delete(creds, &parent, &file),
        _ => Ok(()),
    }
}

/// The names of a `rename` whose directories are there, as
/// `filename_renameat2` looks them up in those directories.
struct Renamed {
    /// Each name's directory, as a walk to it ends, and its own path.
    old: (Route, Route),
    new: (Route, Route),
    /// Which end in a slash.
    slash: (bool, bool),
}

impl Renamed {
    /// Both names, or `EXDEV` with their directories on two mounts, bind
    /// mounts of the same files too. None where a directory is not there or
    /// a last name is no name, which the call finds.
    fn of(files: &Files, old: (u64, &[u8]), new: (u64, &[u8])) -> Result<Option<Self>, Errno> {
        let place = |(dir, raw): (u64, &[u8])| -> Option<(Route, Route)> {
            let parent = crate::files::looked_up_at(files, &directory_of(files, dir, raw)?)?;
            let stat = files.fs().metadata(&parent, true).ok()?;
            if !last_is_name(raw) || stat.mode & TYPE != DIRECTORY {
                return None;
            }
            let name = trimmed(raw).rsplit(|&b| b == b'/').next()?;
            let path = parent.join(name);
            Some((parent, path))
        };
        let (Some(from), Some(to)) = (place(old), place(new)) else {
            return Ok(None);
        };
        if files.fs().mount_id(&from.0) != files.fs().mount_id(&to.0) {
            return Err(Errno(18)); // EXDEV
        }
        Ok(Some(Self {
            old: from,
            new: to,
            slash: (slash_after_name(old.1), slash_after_name(new.1)),
        }))
    }
    /// What the lookups and a trailing slash say, before any permission to
    /// change the directories: the old name not there (`ENOENT`), the new
    /// one there or not as the flags refuse it, one of them a directory the
    /// other is in (`EINVAL`, `ENOTEMPTY`), and a slash after a name that
    /// is no directory (`ENOTDIR`).
    fn check(&self, files: &Files, flags: u32) -> Result<(), Errno> {
        const NOREPLACE: u32 = 1;
        const EXCHANGE: u32 = 2;
        let directory = |stat: &FileStat| stat.mode & TYPE == DIRECTORY;
        let within = |dir: &[u8], of: &[u8]| {
            dir.strip_prefix(of)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
        };
        let old = files.fs().metadata(&self.old.1, false)?;
        let new = match files.fs().metadata(&self.new.1, false) {
            Ok(stat) => Some(stat),
            Err(Errno::ENOENT) => None,
            Err(error) => return Err(error),
        };
        let exchange = flags & EXCHANGE != 0;
        match &new {
            Some(_) if flags & NOREPLACE != 0 => return Err(Errno::EEXIST),
            None if exchange => return Err(Errno::ENOENT),
            _ => {}
        }
        if directory(&old) && within(&self.new.0, &self.old.1) {
            return Err(Errno::EINVAL);
        }
        if new.as_ref().is_some_and(directory) && within(&self.old.0, &self.new.1) {
            return Err(if exchange { Errno::EINVAL } else { Errno(39) }); // ENOTEMPTY
        }
        if exchange && self.slash.1 && !new.as_ref().is_some_and(directory) {
            return Err(Errno::ENOTDIR);
        }
        if !directory(&old) && (self.slash.0 || !exchange && self.slash.1) {
            return Err(Errno::ENOTDIR);
        }
        Ok(())
    }
}

/// What a rename asks of the caller's permissions on the names' files, in
/// `vfs_rename`'s order, after the security hooks have seen the rename
/// ([`rename`] finds it): nothing when both names are one file; deleting
/// the old name; deleting the file the new name replaces, or creating the
/// name; and writing a directory that moves to another one, whose `..`
/// changes.
pub(crate) struct RenameAccess {
    old_parent: FileStat,
    source: FileStat,
    new_parent: FileStat,
    target: Option<FileStat>,
    exchange: bool,
}
impl RenameAccess {
    /// The checks, as `creds`.
    pub(crate) fn check(&self, creds: &Credentials) -> Result<(), Errno> {
        let Self {
            old_parent,
            source,
            new_parent,
            target,
            exchange,
        } = self;
        if target.is_some_and(|target| target.inode == source.inode) {
            return Ok(());
        }
        may_delete(creds, old_parent, source)?;
        match target {
            Some(target) => may_delete(creds, new_parent, target)?,
            None => may_create(creds, new_parent)?,
        }
        if source.mode & TYPE == DIRECTORY && old_parent.inode != new_parent.inode {
            permission(creds, source, MAY_WRITE)?;
        }
        // An exchange also moves the other directory to the first's parent.
        if let Some(target) = target.filter(|t| *exchange && t.mode & TYPE == DIRECTORY)
            && old_parent.inode != new_parent.inode
        {
            permission(creds, &target, MAY_WRITE)?;
        }
        Ok(())
    }
}

/// `rename`'s checks of the names, when both are on one filesystem (else
/// EXDEV, which the call finds first): its mount not read-only (`EROFS`,
/// before the names are looked up), then what `do_renameat2` refuses
/// before the security hooks see the rename. What the rename then asks of
/// the caller's permissions comes after those hooks ([`RenameAccess`]),
/// `None` when it asks nothing.
pub(crate) fn rename(
    at: &(impl Walked + ?Sized),
    creds: &Credentials,
    old: (u64, &[u8]),
    new: (u64, &[u8]),
    flags: u32,
    devices: impl Fn() -> bool,
) -> Result<Option<RenameAccess>, Errno> {
    let files = at.files();
    let from = search(at, creds, old.0, last_itself(old.1), false)?;
    let to = search(at, creds, new.0, last_itself(new.1), false)
        .or_else(|e| holder_there(files, old).and(Err(e)))?;
    let names = Renamed::of(files, old, new)?;
    // Both ways are walked before either last name is looked up.
    if names.is_none() {
        holder_there(files, old)?;
        // One that is missing is told of as the names are.
        match holder_there(files, new) {
            Err(Errno::ENOENT) => {}
            found => found?,
        }
    }
    // `filename_renameat2`: two names in directories of one mount
    // (else EXDEV, which the call finds), then that mount writable.
    if files.fs().any_read_only()
        && last_is_name(old.1)
        && last_is_name(new.1)
        && let (Some(a), Some(b)) = (
            directory_of(files, old.0, old.1),
            directory_of(files, new.0, new.1),
        )
        && files.fs().metadata(&b, true).is_ok()
        && files.fs().mount_id(&a) == files.fs().mount_id(&b)
    {
        want_write_parent(files, old.0, old.1)?;
    }
    if let Some(names) = names {
        names.check(files, flags)?;
    }
    let (Some(old_parent), Some(source), Some(new_parent)) = (from.parent, from.file, to.parent)
    else {
        return Ok(None);
    };
    // Another mount is the filesystem's EXDEV.
    if !devices() {
        return Ok(None);
    }
    // renameat2's: a name RENAME_NOREPLACE would replace, and one
    // RENAME_EXCHANGE would swap with nothing, before any permission.
    // By the bit, as Linux tests it: RENAME_NOREPLACE with
    // RENAME_WHITEOUT refuses a name that is there too.
    match &to.file {
        Some(_) if flags & 1 != 0 => return Err(Errno::EEXIST),
        None if flags & 2 != 0 => return Err(Errno::ENOENT),
        _ => {}
    }
    Ok(Some(RenameAccess {
        old_parent,
        source,
        new_parent,
        target: to.file,
        exchange: flags == 2,
    }))
}

/// `CAP_MKNOD`, which `RENAME_WHITEOUT` needs.
pub(crate) fn may_mknod(creds: &Credentials) -> bool {
    creds.capable(1 << 27)
}

/// `chmod`'s checks (`may_setattr`, `setattr_prepare`): not an immutable
/// or append-only file, then the owner or `CAP_FOWNER`, else EPERM.
/// Returns the mode to set, without the set-group-ID bit when the thread
/// is not in the file's group and lacks `CAP_FSETID`.
pub(crate) fn chmod(creds: &Credentials, stat: &FileStat, mode: u32) -> Result<u32, Errno> {
    attributes::unchangeable(stat)?;
    changeable(stat)?;
    if unchecked(creds) {
        return Ok(mode);
    }
    if !owner_or_capable(creds, stat) {
        return Err(Errno::EPERM);
    }
    if mode & 0o2000 != 0 && !in_group(creds, stat.gid) && !capable(creds, stat, CAP_FSETID) {
        return Ok(mode & !0o2000);
    }
    Ok(mode)
}

/// `chown`'s checks (`may_setattr`, `chown_ok`, `chgrp_ok`): an owner or
/// group to set on an immutable or append-only file is EPERM; a new owner
/// only with `CAP_CHOWN` (the owner may name itself), a new group by the
/// owner when it is a member, or with `CAP_CHOWN`; else EPERM. Returns
/// whether a file keeps a set-group-ID bit without group execution
/// (`setattr_should_drop_sgid`): a member of its group, or `CAP_FSETID`.
pub(crate) fn chown(
    creds: &Credentials,
    stat: &FileStat,
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<bool, Errno> {
    if uid.is_some() || gid.is_some() {
        attributes::unchangeable(stat)?;
    }
    changeable(stat)?;
    let owner = creds.fsuid == stat.uid;
    let chown = capable(creds, stat, CAP_CHOWN);
    if uid.is_some_and(|uid| !(owner && uid == stat.uid) && !chown) {
        return Err(Errno::EPERM);
    }
    if gid.is_some_and(|gid| !(owner && (gid == stat.gid || in_group(creds, gid))) && !chown) {
        return Err(Errno::EPERM);
    }
    Ok(in_group(creds, stat.gid) || capable(creds, stat, CAP_FSETID))
}

/// The file capabilities' attribute (`XATTR_NAME_CAPS`).
pub(crate) const CAPS: &[u8] = b"security.capability";

/// What a write takes from `file` ([`remove_set_ids`]): nothing from one of
/// `/sys`, whose own write does not ask for it (`kernfs_fop_write_iter`),
/// where a truncation does.
pub(crate) fn after_write(creds: &Credentials, file: &dyn FileHandle) {
    if !crate::sysfs::opened(file) {
        remove_set_ids(creds, file);
    }
}
/// What a write or a truncation takes from a regular file: its file
/// capabilities, whoever writes (`cap_inode_killpriv`), and without
/// `CAP_FSETID` (`setattr_should_drop_suidgid`) its set-user-ID bit, and its
/// set-group-ID bit with group execution or when the thread is not in its
/// group. Linux's `file_remove_privs` and `do_truncate`. The watches hear of
/// the bits (`IN_ATTRIB`), not of the capabilities.
pub(crate) fn remove_set_ids(creds: &Credentials, file: &dyn FileHandle) {
    let Ok(stat) = file.stat() else {
        return;
    };
    if stat.mode & TYPE != REGULAR {
        return;
    }
    let _ = crate::inotify::unnoticed(|| {
        file.with_xattrs(&mut |map| {
            crate::kept_xattrs::remove(map, CAPS);
        })
    });
    if capable(creds, &stat, CAP_FSETID) {
        return;
    }
    let mut kill = stat.mode & 0o4000;
    if stat.mode & 0o2000 != 0 && (stat.mode & 0o010 != 0 || !in_group(creds, stat.gid)) {
        kill |= 0o2000;
    }
    if kill != 0 {
        let _ = file.set_mode(stat.mode & 0o7777 & !kill);
    }
}

/// `utimensat`'s check (`may_setattr`, `setattr_prepare`): an immutable
/// file is not touched, and any other change of its times, one of them now
/// and the other left out too, is refused on an immutable or append-only
/// one (EPERM); then the owner or `CAP_FOWNER` sets any time; anyone else
/// may only `touch` it, both times to now, with permission to write it
/// (EACCES), and else gets EPERM.
pub(crate) fn times(creds: &Credentials, stat: &FileStat, touch: bool) -> Result<(), Errno> {
    if !touch {
        attributes::unchangeable(stat)?;
    } else if attributes::immutable(stat) {
        return Err(Errno::EPERM);
    }
    let owns = unchecked(creds) || owner_or_capable(creds, stat);
    if touch && !owns {
        permission(creds, stat, MAY_WRITE)?;
    }
    changeable(stat)?;
    if touch || owns {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}

/// An eventfd's, a pidfd's and the kernel's other inodes of no type keep no
/// new mode, owner or time, whoever asks (`anon_inode_setattr`).
fn changeable(stat: &FileStat) -> Result<(), Errno> {
    if stat.mode & TYPE == 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(())
}

/// `truncate`'s checks (`vfs_truncate`), on a file found: a directory is
/// EISDIR, any other file but a regular one EINVAL, it is on a mount that
/// is not read-only (`writable`, EROFS), and it needs permission to
/// write, and not to be append-only (EPERM).
pub(crate) fn truncate(
    creds: &Credentials,
    stat: &FileStat,
    writable: impl FnOnce() -> Result<(), Errno>,
) -> Result<(), Errno> {
    match stat.mode & TYPE {
        DIRECTORY => Err(Errno::EISDIR),
        REGULAR => {
            writable()?;
            permission(creds, stat, MAY_WRITE)?;
            if attributes::append_only(stat) {
                return Err(Errno::EPERM);
            }
            Ok(())
        }
        _ => Err(Errno::EINVAL),
    }
}

/// exec's checks (`do_open_execat`, `would_dump`) of the program `raw`
/// names from the working directory, at `path`: it must be there and a
/// regular file, not on a `noexec` mount, the thread may execute
/// (EACCES). Returns the file, whose set-user-ID and set-group-ID bits exec
/// takes, and whether the thread may also read it; a program it may not
/// read runs undumpable.
pub(crate) fn exec(
    at: &(impl Walked + ?Sized),
    creds: &Credentials,
    dir: u64,
    raw: &[u8],
    path: &Route,
) -> Result<(FileStat, bool), Errno> {
    let files = at.files();
    // A descriptor's own file (`AT_EMPTY_PATH`) is searched for in no
    // directory.
    if !raw.is_empty() {
        may_follow_links(files, creds, dir, raw, true)?;
        search(at, creds, dir, raw, true)?;
    }
    let stat = files.fs().metadata(path, true)?;
    if stat.mode & TYPE != REGULAR {
        return Err(Errno::EACCES);
    }
    // Nor does one on a mount that runs nothing (`may_open`'s
    // `path_noexec`), before its permission.
    if crate::files::mount_says(files, path, crate::files::ST_NOEXEC) {
        return Err(Errno::EACCES);
    }
    permission(creds, &stat, MAY_EXEC)?;
    let readable = permission(creds, &stat, MAY_READ).is_ok();
    // Landlock's check of the open for execution (`hook_file_open`).
    if let Some(resolved) = crate::files::resolved(files, path) {
        crate::landlock::check_with(
            &creds.landlock,
            crate::landlock::Identity::on(files, &|p| crate::files::file_identity(files, p)),
            &resolved,
            crate::landlock::READ_FILE | crate::landlock::EXECUTE,
        )?;
    }
    Ok((stat, readable))
}

#[cfg(test)]
mod permissions_tests {
    use super::*;

    fn file(mode: u32, uid: u32, gid: u32) -> FileStat {
        FileStat {
            mode,
            uid,
            gid,
            ..FileStat::default()
        }
    }
    /// User 1000 in group 2000, with 4000 as a supplementary group.
    fn user() -> Credentials {
        let mut user = Credentials::default()
            .setresgid(2000, 2000, 2000)
            .and_then(|c| c.setresuid(1000, 1000, 1000))
            .unwrap();
        user.groups = vec![4000];
        user
    }

    #[test]
    fn the_owner_group_or_other_bits_apply_and_root_overrides_them() {
        let (user, root) = (user(), Credentials::default());
        // The owner's bits alone, even when others may do more.
        assert_eq!(
            permission(&user, &file(0o100047, 1000, 0), MAY_READ),
            Err(Errno::EACCES)
        );
        assert_eq!(
            permission(&user, &file(0o100640, 0, 2000), MAY_READ),
            Ok(())
        );
        assert_eq!(
            permission(&user, &file(0o100640, 0, 4000), MAY_READ),
            Ok(())
        );
        assert_eq!(
            permission(&user, &file(0o100640, 0, 2000), MAY_WRITE),
            Err(Errno::EACCES)
        );
        assert_eq!(permission(&user, &file(0o100604, 0, 0), MAY_READ), Ok(()));
        // Root reads and writes anything, searches any directory, and
        // executes a file only when someone may.
        let secret = file(0o100000, 1000, 1000);
        assert_eq!(permission(&root, &secret, MAY_READ | MAY_WRITE), Ok(()));
        assert_eq!(permission(&root, &secret, MAY_EXEC), Err(Errno::EACCES));
        assert_eq!(
            permission(&root, &file(0o100001, 1000, 1000), MAY_EXEC),
            Ok(())
        );
        assert_eq!(
            permission(&root, &file(0o040000, 1000, 1000), MAY_EXEC),
            Ok(())
        );
        // CAP_DAC_READ_SEARCH alone reads files and searches directories.
        let mut reader = user.clone();
        reader.effective = CAP_DAC_READ_SEARCH;
        assert_eq!(permission(&reader, &secret, MAY_READ), Ok(()));
        assert_eq!(permission(&reader, &secret, MAY_WRITE), Err(Errno::EACCES));
        assert_eq!(
            permission(&reader, &file(0o040000, 0, 0), MAY_EXEC | MAY_READ),
            Ok(())
        );
        assert_eq!(
            permission(&reader, &file(0o040000, 0, 0), MAY_WRITE),
            Err(Errno::EACCES)
        );
        assert!(unchecked(&root) && !unchecked(&user) && !unchecked(&reader));
    }

    #[test]
    fn a_sticky_directory_keeps_others_files() {
        let user = user();
        let sticky = file(0o041777, 0, 0);
        assert_eq!(
            may_delete(&user, &sticky, &file(0o100666, 0, 0)),
            Err(Errno::EPERM)
        );
        assert_eq!(may_delete(&user, &sticky, &file(0o100600, 1000, 0)), Ok(()));
        assert_eq!(
            may_delete(&user, &file(0o041777, 1000, 0), &file(0o100600, 0, 0)),
            Ok(())
        );
        assert_eq!(
            may_delete(&user, &file(0o040755, 0, 0), &file(0o100600, 1000, 0)),
            Err(Errno::EACCES)
        );
        assert_eq!(
            may_delete(&Credentials::default(), &sticky, &file(0o100600, 1, 1)),
            Ok(())
        );
    }

    /// `fs.protected_fifos` and `fs.protected_regular`, each of 0 to 2, for
    /// each kind of file: only a file neither the opener's nor the
    /// directory owner's is refused, in a sticky directory others may write
    /// from 1 on, and its group may from 2 on. Root is refused as anyone is.
    #[test]
    fn an_o_creat_open_in_a_sticky_directory_is_checked_by_the_kind_of_file() {
        let refused = Err(Errno::EACCES);
        let (others, group) = (file(0o041777, 0, 0), file(0o041770, 0, 1000));
        for creds in [user(), Credentials::default()] {
            for level in 0..=2 {
                // The other sysctl does not count.
                for other in [0, 2] {
                    for (kind, protected) in [
                        (
                            REGULAR,
                            Protected {
                                regular: level,
                                fifos: other,
                            },
                        ),
                        (
                            FIFO,
                            Protected {
                                regular: other,
                                fifos: level,
                            },
                        ),
                    ] {
                        let open = |parent: &FileStat, uid: u32| {
                            may_create_in_sticky(
                                &creds,
                                protected,
                                parent,
                                &file(kind | 0o666, uid, 0),
                            )
                        };
                        let when = |refuses: bool| if refuses { refused } else { Ok(()) };
                        let case = format!("{} {kind:o} {level} {other}", creds.fsuid);
                        assert_eq!(open(&others, 2000), when(level >= 1), "{case}");
                        assert_eq!(open(&group, 2000), when(level >= 2), "{case}");
                        // Its own, the directory owner's, and a directory
                        // that is not sticky or only its owner writes.
                        assert_eq!(open(&others, creds.fsuid), Ok(()), "{case}");
                        assert_eq!(open(&others, 0), Ok(()), "{case}");
                        assert_eq!(open(&file(0o040777, 0, 0), 2000), Ok(()), "{case}");
                        assert_eq!(open(&file(0o041755, 0, 0), 2000), Ok(()), "{case}");
                    }
                }
            }
            // A device or a socket is refused whatever the sysctls are,
            // where others may write the directory.
            for kind in [0o020000, 0o060000, 0o140000] {
                for level in 0..=2 {
                    let protected = Protected {
                        regular: level,
                        fifos: level,
                    };
                    let node = file(kind | 0o666, 2000, 0);
                    let open = |parent| may_create_in_sticky(&creds, protected, parent, &node);
                    assert_eq!(open(&others), refused, "{kind:o} {level}");
                    assert_eq!(open(&group), Ok(()), "{kind:o} {level}");
                }
            }
        }
    }

    #[test]
    fn a_file_of_another_owner_is_linked_only_when_it_is_safe() {
        let user = user();
        let link = |mode: u32, uid: u32| may_link(&user, &file(mode, uid, 0));
        // One it may read and write is safe, but not one with the set-ID
        // bits, nor one that is no regular file.
        assert_eq!(link(0o100666, 0), Ok(()));
        assert_eq!(link(0o102666, 0), Ok(()));
        for mode in [
            0o100644, 0o100622, 0o104666, 0o102676, 0o010666, 0o020666, 0o120777, 0o140777,
        ] {
            assert_eq!(link(mode, 0), Err(Errno::EPERM), "{mode:o}");
            // Its own it links, whatever it is.
            assert_eq!(link(mode, 1000), Ok(()), "{mode:o}");
        }
        // CAP_FOWNER links any; CAP_DAC_OVERRIDE only makes one readable
        // and writable.
        let with = |capability| {
            let mut creds = user.clone();
            creds.effective = capability;
            creds
        };
        assert_eq!(may_link(&with(CAP_FOWNER), &file(0o104600, 0, 0)), Ok(()));
        let over = with(CAP_DAC_OVERRIDE);
        assert_eq!(may_link(&over, &file(0o100600, 0, 0)), Ok(()));
        assert_eq!(may_link(&over, &file(0o104600, 0, 0)), Err(Errno::EPERM));
    }

    #[test]
    fn the_owner_changes_modes_groups_and_times() {
        let user = user();
        let mine = file(0o100640, 1000, 3000);
        assert_eq!(
            chmod(&user, &file(0o100644, 0, 0), 0o600),
            Err(Errno::EPERM)
        );
        // Outside the file's group the set-group-ID bit goes.
        assert_eq!(chmod(&user, &mine, 0o2750), Ok(0o750));
        assert_eq!(
            chmod(&user, &file(0o100640, 1000, 2000), 0o2750),
            Ok(0o2750)
        );
        assert_eq!(chown(&user, &mine, Some(0), None), Err(Errno::EPERM));
        assert_eq!(chown(&user, &mine, Some(1000), None), Ok(false));
        assert_eq!(chown(&user, &mine, None, Some(5000)), Err(Errno::EPERM));
        assert_eq!(chown(&user, &mine, None, Some(4000)), Ok(false));
        assert_eq!(chown(&user, &file(0o100640, 0, 2000), None, None), Ok(true));
        assert_eq!(
            chown(&user, &file(0o100640, 0, 2000), None, Some(2000)),
            Err(Errno::EPERM)
        );
        assert_eq!(
            chown(&Credentials::default(), &mine, Some(5), Some(5)),
            Ok(true)
        );
        assert_eq!(times(&user, &mine, false), Ok(()));
        assert_eq!(times(&user, &file(0o100666, 0, 0), true), Ok(()));
        assert_eq!(
            times(&user, &file(0o100666, 0, 0), false),
            Err(Errno::EPERM)
        );
        assert_eq!(
            times(&user, &file(0o100644, 0, 0), true),
            Err(Errno::EACCES)
        );
        assert_eq!(
            truncate(&user, &file(0o040777, 0, 0), || Ok(())),
            Err(Errno::EISDIR)
        );
        assert_eq!(
            truncate(&user, &file(0o010666, 0, 0), || Ok(())),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            truncate(&user, &file(0o100644, 0, 0), || Ok(())),
            Err(Errno::EACCES)
        );
    }

    #[test]
    fn access_takes_the_real_ids() {
        let root = Credentials::default();
        let away = root.setresuid(0, 1000, 0).unwrap();
        let checked = away.for_access();
        assert_eq!((checked.fsuid, checked.effective), (0, away.permitted));
        let back = root.setresuid(1000, 0, 0).unwrap().for_access();
        assert_eq!((back.fsuid, back.effective), (1000, 0));
    }
}
