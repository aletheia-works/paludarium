//! Native filesystem operations relative to a retained directory capability.
use crate::{DirectoryEntry, FileHandle, FileStat, FsStats, HostFs, New};
#[cfg(windows)]
use cap_fs_ext::OpenOptionsMaybeDirExt;
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use fs2::FileExt;
use paludarium_types::Errno;
use std::{
    io::SeekFrom,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, RwLock},
};

mod position;
use position::Positioned;
/// A write to a program that runs, or a run of a file open for writing.
#[cfg(unix)]
const ETXTBSY: Errno = Errno(26);
fn err(e: std::io::Error) -> Errno {
    // Only Linux host codes share the guest's errno namespace.
    #[cfg(target_os = "linux")]
    if let Some(code) = e.raw_os_error() {
        return Errno(code);
    }
    #[cfg(not(target_os = "linux"))]
    if let Some(errno) = e.raw_os_error().and_then(host_code) {
        return errno;
    }
    match e.kind() {
        std::io::ErrorKind::NotFound => Errno::ENOENT,
        std::io::ErrorKind::PermissionDenied => Errno(13), // EACCES
        std::io::ErrorKind::AlreadyExists => Errno::EEXIST,
        std::io::ErrorKind::NotADirectory => Errno::ENOTDIR,
        std::io::ErrorKind::IsADirectory => Errno::EISDIR,
        std::io::ErrorKind::DirectoryNotEmpty => Errno(39), // ENOTEMPTY
        std::io::ErrorKind::Interrupted => Errno(4),        // EINTR
        std::io::ErrorKind::Unsupported => Errno::ENOSYS,
        _ => crate::errno_from_io(&e),
    }
}
/// The guest's errno for a host error code that `std` gives no stable
/// [`std::io::ErrorKind`] of its own.
#[cfg(all(unix, not(target_os = "linux")))]
fn host_code(code: i32) -> Option<Errno> {
    use rustix::io::Errno as Host;
    Some(match Host::from_raw_os_error(code) {
        Host::NXIO => Errno(6),
        Host::NODEV => Errno(19),
        Host::NFILE => Errno(23),
        Host::MFILE => Errno(24),
        Host::NAMETOOLONG => Errno(36),
        // Darwin's answer to `O_NOFOLLOW` too.
        Host::LOOP => Errno(40),
        Host::OVERFLOW => Errno(75),
        Host::NOTSUP | Host::OPNOTSUPP => Errno(95),
        _ => return None,
    })
}
/// The guest's errno for a host error code that `std` gives no stable
/// [`std::io::ErrorKind`] of its own, or another one.
#[cfg(windows)]
fn host_code(code: i32) -> Option<Errno> {
    const ERROR_TOO_MANY_OPEN_FILES: i32 = 4;
    const ERROR_FILENAME_EXCED_RANGE: i32 = 206;
    const ERROR_STOPPED_ON_SYMLINK: i32 = 681;
    const ERROR_TOO_MANY_LINKS: i32 = 1142;
    const ERROR_CANT_RESOLVE_FILENAME: i32 = 1921;
    Some(match code {
        ERROR_TOO_MANY_OPEN_FILES => Errno(24),  // EMFILE
        ERROR_FILENAME_EXCED_RANGE => Errno(36), // ENAMETOOLONG
        // cap-std gives the first for a link not followed and the second
        // for too many followed ([`link_err`] has the one of the host's).
        ERROR_STOPPED_ON_SYMLINK | ERROR_TOO_MANY_LINKS | ERROR_CANT_RESOLVE_FILENAME => {
            Errno(40) // ELOOP
        }
        _ => return None,
    })
}
#[cfg(not(any(unix, windows)))]
fn host_code(_: i32) -> Option<Errno> {
    None
}
/// [`err`] of `link`, where Windows' `ERROR_TOO_MANY_LINKS` is the file's
/// own: no more names for it (`EMLINK`).
fn link_err(e: std::io::Error) -> Errno {
    #[cfg(windows)]
    if e.kind() == std::io::ErrorKind::TooManyLinks {
        return Errno(31);
    }
    err(e)
}
fn lock_err(e: std::io::Error) -> Errno {
    // Windows ERROR_LOCK_VIOLATION is not categorized as WouldBlock by std.
    if e.raw_os_error() == fs2::lock_contended_error().raw_os_error() {
        Errno::EAGAIN
    } else {
        err(e)
    }
}
/// A host file's identity: its device (on Windows its volume) and inode.
/// Hosts that are neither Unix nor Windows give neither.
type Key = (u64, u64);
/// The owner and group of files of one device, by their inodes.
type Owners = std::collections::HashMap<u64, (u32, u32)>;
/// What the files of one host device share.
///
/// The order of the locks of this file is: `naming`, the lock of a
/// [`Hidden`] file, `owners` or [`hidden_files`]; a call that takes one of them
/// has let go of those after it. [`NativeFile::file`], which a call on an open
/// file holds as long as the host takes, comes with none but the last two after it:
/// no call waits for it with one of these.
///
/// A call that holds `naming` or `owners` asks the host for one name in a
/// directory it has open already ([`Place`] has the exceptions), so that it waits
/// for this device alone, and never opens a file that was there, which may be a FIFO that waits
/// for its other end.
#[derive(Default)]
struct Device {
    /// Held by each call that gives a file a name, which so come one after
    /// another.
    naming: Mutex<()>,
    /// The owners and groups `chown` gave host files, and the files a guest
    /// made took, for as long as this emulator runs. The host files themselves
    /// keep theirs, so a file with no entry shows as root's, as every host file
    /// did before. One table for the process, so that the same host file seen
    /// through two mounts has one owner. Removing a file leaves its entry, which
    /// a file made later with its inode drops ([`made`]), so the table grows
    /// with the files given an owner during the run.
    ///
    /// Held while a file is made, so that no status tells of it without its
    /// owner. Where a file system gives a file another device than its
    /// directory's, as an overlay may, a status can come in between.
    owners: Mutex<Owners>,
}
impl Device {
    fn owners(&self) -> MutexGuard<'_, Owners> {
        self.owners.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn naming(&self) -> MutexGuard<'_, ()> {
        #[cfg(test)]
        files_tests::run(&files_tests::BEFORE_NAMING);
        self.naming.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
static DEVICES: LazyLock<RwLock<std::collections::HashMap<u64, &'static Device>>> =
    LazyLock::new(RwLock::default);
/// The device `number`, if [`device`] was asked for it before.
fn known_device(number: u64) -> Option<&'static Device> {
    let devices = DEVICES.read().unwrap_or_else(PoisonError::into_inner);
    devices.get(&number).copied()
}
/// The device `number`, kept for the rest of the run.
fn device(number: u64) -> &'static Device {
    known_device(number).unwrap_or_else(|| {
        let mut devices = DEVICES.write().unwrap_or_else(PoisonError::into_inner);
        devices
            .entry(number)
            .or_insert_with(|| Box::leak(Box::default()))
    })
}
/// `chown` of the host file `key`: `None` keeps that one as it was.
fn record_owner(key: Key, uid: Option<u32>, gid: Option<u32>) {
    let mut owners = device(key.0).owners();
    let entry = owners.entry(key.1).or_insert((0, 0));
    if let Some(uid) = uid {
        entry.0 = uid;
    }
    if let Some(gid) = gid {
        entry.1 = gid;
    }
}
/// Records a file just made at `key` as `new` says, or with the `group` that
/// its directory gives it ([`group_given`]). `owners` are those of the device
/// `number`, held since before it was made. An inode the host reuses for it may
/// still have the owner of the file that had it, which this replaces.
fn made(
    (number, mut owners): (u64, MutexGuard<'_, Owners>),
    key: Key,
    group: Option<u32>,
    new: New,
) {
    if key.0 != number {
        // Never two of them at once.
        drop(owners);
        owners = device(key.0).owners();
    }
    match (new.uid, group.unwrap_or(new.gid)) {
        (0, 0) => owners.remove(&key.1),
        owner => owners.insert(key.1, owner),
    };
}
/// The group that the directory with the metadata `above`, one of the device of
/// `owners`, gives what is made in it, if any (its set-group-ID bit).
fn group_given(owners: &Owners, above: &cap_std::fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        (above.mode() & 0o2000 != 0).then(|| owners.get(&above.ino()).map_or(0, |owner| owner.1))
    }
    #[cfg(not(unix))]
    {
        let _ = (owners, above);
        None
    }
}
/// Where a call gives a file a name.
struct Place {
    /// The directory, open, so that what the call then asks of the host is about
    /// this one alone. None for the mount's own, and where `name` is the whole
    /// path: on Windows, where a directory that is open keeps those above it
    /// from being renamed, on macOS for one that may not be read, and for a last
    /// name with a slash after it, `.` or `..`.
    dir: Option<Dir>,
    name: PathBuf,
    /// The status of the directory.
    above: cap_std::fs::Metadata,
    /// The number of the directory's device.
    number: u64,
}
impl Place {
    /// The directory to ask, in a mount of `root`, and the name to ask it for.
    fn at<'a>(&'a self, root: &'a Dir) -> (&'a Dir, &'a Path) {
        (self.dir.as_ref().unwrap_or(root), &self.name)
    }
    /// [`Self::at`] for calls of the host's own, which would follow links in a
    /// path out of the mount: none where the name is more than one.
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    fn bare<'a>(&'a self, root: &'a Dir) -> Option<(&'a Dir, &'a Path)> {
        let mut names = self.name.components();
        let one = matches!(names.next(), Some(std::path::Component::Normal(_)));
        (one && names.next().is_none()).then(|| self.at(root))
    }
    fn device(&self) -> &'static Device {
        device(self.number)
    }
}
/// The [`Key`] of an open host file.
fn file_key(file: &std::fs::File) -> Result<Key, Errno> {
    #[cfg(windows)]
    {
        cap_key(&windows_metadata(file)?)
    }
    #[cfg(not(windows))]
    {
        let m = file.metadata().map_err(err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok((m.dev(), m.ino()))
        }
        #[cfg(not(unix))]
        {
            let _ = m;
            Ok((0, 0))
        }
    }
}
/// An open file's metadata on Windows, read from its handle. std's file
/// index and link count (`windows_by_handle`) are unstable; cap-std reads
/// them with `GetFileInformationByHandle`.
#[cfg(windows)]
fn windows_metadata(file: &std::fs::File) -> Result<cap_std::fs::Metadata, Errno> {
    cap_std::fs::Metadata::from_file(file).map_err(err)
}
/// [`file_key`] of metadata read through the retained directory.
fn cap_key(m: &cap_std::fs::Metadata) -> Result<Key, Errno> {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        Ok((m.dev(), m.ino()))
    }
    #[cfg(windows)]
    {
        // The metadata of a path and of an open file is read from a handle
        // on Windows, so cap-std has the file index.
        use cap_fs_ext::MetadataExt;
        Ok((m.dev(), m.ino()))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = m;
        Ok((0, 0))
    }
}
/// The recorded owner and group of `key`, root's if none.
fn owner_of(key: Key) -> (u32, u32) {
    known_device(key.0)
        .and_then(|device| device.owners().get(&key.1).copied())
        .unwrap_or((0, 0))
}
/// A guest time (nanoseconds since the Unix epoch) as a host time.
fn system_time(ns: i128) -> Result<std::time::SystemTime, Errno> {
    let magnitude = u64::try_from(ns.unsigned_abs() / 1_000_000_000).map_err(|_| Errno::EINVAL)?;
    let nanos = u32::try_from(ns.unsigned_abs() % 1_000_000_000).map_err(|_| Errno::EINVAL)?;
    let offset = std::time::Duration::new(magnitude, nanos);
    if ns >= 0 {
        std::time::UNIX_EPOCH.checked_add(offset)
    } else {
        std::time::UNIX_EPOCH.checked_sub(offset)
    }
    .ok_or(Errno::EINVAL)
}
/// Windows keeps only a read-only attribute, which is set when the guest mode
/// has no write bit. std's `File::set_permissions` cannot clear it when it is
/// the only attribute: it writes the attributes through `FILE_BASIC_INFO`,
/// where 0 means "unchanged". This writes `FILE_ATTRIBUTE_NORMAL` instead.
#[cfg(windows)]
mod read_only {
    use std::os::windows::{
        fs::MetadataExt,
        io::{AsRawHandle, FromRawHandle},
    };
    const READONLY: u32 = 0x1;
    const NORMAL: u32 = 0x80;
    const FILE_BASIC_INFO_CLASS: i32 = 0;
    /// `FILE_BASIC_INFO`; zero times are left unchanged.
    #[repr(C)]
    struct BasicInfo {
        creation: i64,
        access: i64,
        write: i64,
        change: i64,
        attributes: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetFileInformationByHandle(
            handle: *mut core::ffi::c_void,
            class: i32,
            info: *const core::ffi::c_void,
            size: u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ReOpenFile(
            handle: *mut core::ffi::c_void,
            access: u32,
            share: u32,
            flags: u32,
        ) -> *mut core::ffi::c_void;
    }
    /// `change` on `file`, or, where its handle has no right to change the
    /// attributes, as one opened only to read has none, on another handle of
    /// the same file that has it. Linux asks only who owns the file.
    pub(super) fn with_right(
        file: &std::fs::File,
        change: impl Fn(&std::fs::File) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        const ERROR_ACCESS_DENIED: i32 = 5;
        const READ_AND_WRITE_ATTRIBUTES: u32 = 0x80 | 0x100;
        const SHARE_ALL: u32 = 0x7;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        match change(file) {
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {}
            done => return done,
        }
        // SAFETY: `file` owns a live handle for the call.
        let handle = unsafe {
            ReOpenFile(
                file.as_raw_handle(),
                READ_AND_WRITE_ATTRIBUTES,
                SHARE_ALL,
                FILE_FLAG_BACKUP_SEMANTICS,
            )
        };
        // `INVALID_HANDLE_VALUE`.
        if handle.addr() == usize::MAX {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `ReOpenFile` gave this new handle, which nothing else owns.
        change(&unsafe { std::fs::File::from_raw_handle(handle) })
    }
    pub(super) fn set(file: &std::fs::File, mode: u32) -> std::io::Result<()> {
        let current = file.metadata()?.file_attributes();
        let attributes = match (current & !READONLY, mode & 0o222 == 0) {
            (rest, true) => rest | READONLY,
            (0, false) => NORMAL,
            (rest, false) => rest,
        };
        let info = BasicInfo {
            creation: 0,
            access: 0,
            write: 0,
            change: 0,
            attributes,
        };
        // SAFETY: `file` owns a live handle for the call, and `info` is a
        // FILE_BASIC_INFO that outlives it; the size passed is its own.
        let done = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FILE_BASIC_INFO_CLASS,
                std::ptr::from_ref(&info).cast(),
                u32::try_from(size_of::<BasicInfo>()).unwrap_or(u32::MAX),
            )
        };
        if done == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}
/// Another handle of the file `file` holds, to write. It is opened by that
/// handle, not by a name, which may be gone or another file's by now.
#[cfg(windows)]
fn another_to_write(file: &std::fs::File) -> std::io::Result<std::fs::File> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ReOpenFile(
            handle: *mut core::ffi::c_void,
            access: u32,
            share: u32,
            flags: u32,
        ) -> *mut core::ffi::c_void;
    }
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const SHARE_ALL: u32 = 0x7;
    // SAFETY: `file` owns a live handle for the call.
    let handle = unsafe { ReOpenFile(file.as_raw_handle(), GENERIC_WRITE, SHARE_ALL, 0) };
    // `INVALID_HANDLE_VALUE`.
    if handle.addr() == usize::MAX {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `ReOpenFile` gave this new handle, which nothing else owns.
    Ok(unsafe { std::fs::File::from_raw_handle(handle) })
}
fn path(b: &[u8]) -> Result<PathBuf, Errno> {
    if b.contains(&0) {
        return Err(Errno::EINVAL);
    }
    #[cfg(target_os = "macos")]
    if b.split(|c| *c == b'/').any(|name| name.starts_with(HIDDEN)) {
        return Err(Errno::ENOENT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(PathBuf::from(std::ffi::OsStr::from_bytes(b)))
    }
    #[cfg(not(unix))]
    {
        Ok(PathBuf::from(
            std::str::from_utf8(b).map_err(|_| Errno::EINVAL)?,
        ))
    }
}
fn bytes(p: &Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        p.as_os_str().as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        p.to_string_lossy().as_bytes().to_vec()
    }
}
fn mtime_ns(time: std::time::SystemTime) -> Result<i128, Errno> {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => i128::try_from(duration.as_nanos()).map_err(|_| Errno(75)),
        Err(before) => i128::try_from(before.duration().as_nanos())
            .ok()
            .and_then(i128::checked_neg)
            .ok_or(Errno(75)),
    }
}
#[cfg(not(windows))]
pub(crate) fn stat(m: std::fs::Metadata) -> Result<FileStat, Errno> {
    let mtime_ns = mtime_ns(m.modified().map_err(|_| Errno::EIO)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (uid, gid) = owner_of((m.dev(), m.ino()));
        Ok(FileStat {
            inode: m.ino(),
            size: m.len(),
            mode: m.mode(),
            uid,
            gid,
            links: shown_links((m.dev(), m.ino()), m.nlink()),
            mtime_ns,
            // A host device's number is in the host's encoding; none is
            // passed on.
            rdev: 0,
            // st_blocks is in 512-byte blocks on every Unix host.
            blocks: Some(m.blocks()),
            attributes: 0,
        })
    }
    #[cfg(not(unix))]
    {
        let (inode, links) = (0, 1);
        let (uid, gid) = owner_of((0, inode));
        Ok(FileStat {
            inode,
            size: m.len(),
            mode: if m.is_dir() {
                0o040755
            } else if m.is_symlink() {
                0o120777
            } else {
                0o100644
            },
            uid,
            gid,
            links,
            mtime_ns,
            rdev: 0,
            blocks: None,
            attributes: 0,
        })
    }
}
/// Ambient authority is used only to acquire the explicitly configured root.
pub struct NativeFs {
    root: Dir,
    /// Windows has no handle-based free-space query; its statfs asks for the
    /// mount's own directory, which the user named.
    #[cfg(windows)]
    root_path: PathBuf,
}
impl NativeFs {
    /// [`HostFs::open`] of a file, not of a symbolic link itself.
    fn open_file(&self, p: &[u8], f: u32, new: New) -> Result<NativeFile, Errno> {
        let mut o = OpenOptions::new();
        // Windows requires an explicit directory-capable open. The existing
        // post-open metadata check still enforces Linux O_DIRECTORY.
        #[cfg(windows)]
        o.maybe_dir(f & 65536 != 0);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            o.mode(new.mode);
        }
        // An open of a directory never empties a file, whatever is there.
        let truncates = f & 512 != 0 && f & 65536 == 0;
        o.read(f & 3 != 1)
            // A host empties no file it opens only to read.
            .write(f & 3 != 0 || f & (128 | 512) != 0)
            .truncate(truncates);
        // Not `append`, which refuses O_TRUNC and opens for writing whatever
        // the access mode. The host tells of a file that is no directory before
        // it asks whether that may be written.
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            let mut flags = rustix::fs::OFlags::empty();
            flags.set(rustix::fs::OFlags::APPEND, f & 1024 != 0);
            flags.set(rustix::fs::OFlags::DIRECTORY, f & 65536 != 0);
            o.custom_flags(flags.bits() as i32);
        }
        // A Windows handle that appends may not empty its file: another does,
        // once this one is open.
        #[cfg(windows)]
        let empties = {
            let appends = f & 1024 != 0 && f & 3 != 0;
            let empties = appends && truncates && f & 192 != 192;
            o.append(appends).truncate(truncates && !empties);
            empties
        };
        if f & 131072 != 0 {
            o.follow(FollowSymlinks::No);
        }
        let relative = path(p)?;
        // The file that is there, through a symbolic link unless O_NOFOLLOW, as
        // the open itself goes.
        let look = || {
            if f & 131072 != 0 {
                self.root.symlink_metadata(&relative)
            } else {
                self.root.metadata(&relative)
            }
        };
        let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
        let (makes, exclusive) = (f & 64 != 0, f & 192 == 192);
        // Opened as it is there, or made as it is not: each again if another
        // call or process made or removed it since. A file another process
        // makes is taken as the guest's.
        let mut tries = 0..100;
        let file = loop {
            let found = (makes && !exclusive).then(look);
            // Not every host refuses it, or with this error.
            if f & 128 == 0 && matches!(&found, Some(Ok(there)) if there.is_dir()) {
                return Err(Errno::EISDIR);
            }
            if !exclusive && !matches!(&found, Some(Err(e)) if gone(e)) {
                match self.root.open_with(&relative, &o) {
                    Ok(file) => break file.into_std(),
                    Err(e) if makes && gone(&e) => {}
                    Err(e) => return Err(err(e)),
                }
            }
            if let Some(file) = self.make_file(p, f, &o, new)? {
                return Ok(NativeFile::new(file, f));
            }
            if exclusive || tries.next().is_none() {
                return Err(Errno::EEXIST);
            }
        };
        if f & 65536 != 0 {
            if !file.metadata().map_err(err)?.is_dir() {
                return Err(Errno::ENOTDIR);
            }
            // A Windows host opens a directory to write it as well.
            if f & (3 | 512) != 0 {
                return Err(Errno::EISDIR);
            }
        }
        #[cfg(windows)]
        if empties {
            another_to_write(&file)
                .and_then(|other| other.set_len(0))
                .map_err(err)?;
        }
        Ok(NativeFile::new(file, f))
    }
    /// The file that an open of `p` with the flags `f`, `how` it opens one that
    /// is there, makes; none if something is there. That one is not opened, as
    /// the open could wait ([`Device`]).
    fn make_file(
        &self,
        p: &[u8],
        f: u32,
        how: &OpenOptions,
        new: New,
    ) -> Result<Option<std::fs::File>, Errno> {
        let mut whole = path(p)?;
        // A link whose file is missing has it made, but for O_NOFOLLOW and
        // O_EXCL. One link more than Linux follows is looked at.
        let mut links = if f & (131072 | 128) == 0 { 0..41 } else { 0..0 };
        while links.next().is_some()
            && let Ok(found) = self.root.symlink_metadata(&whole)
            && found.is_symlink()
        {
            let to = self.root.read_link_contents(&whole).map_err(err)?;
            whole = whole.parent().unwrap_or(Path::new("")).join(to);
        }
        let mut how = how.clone();
        how.write(true).create_new(true);
        let place = self.place(&whole)?;
        let (dir, name) = place.at(&self.root);
        let _naming = place.device().naming();
        let owners = place.device().owners();
        let group = group_given(&owners, &place.above);
        let file = match dir.open_with(name, &how) {
            Ok(file) => file.into_std(),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(None),
            Err(e) => return Err(err(e)),
        };
        #[cfg(test)]
        files_tests::run(&files_tests::AFTER_MAKE);
        made((place.number, owners), file_key(&file)?, group, new);
        Ok(Some(file))
    }
    /// The [`Place`] of the name `whole`, whose directory must be there.
    fn place(&self, whole: &Path) -> Result<Place, Errno> {
        // From the host's root it would leave the mount.
        if whole.has_root() {
            return Err(Errno(13));
        }
        let p = bytes(whole);
        let ends = |b: &u8| *b == b'/' || cfg!(windows) && *b == b'\\';
        // Without the slashes after the name.
        let named = &p[..p.iter().rposition(|b| !ends(b)).map_or(0, |at| at + 1)];
        let (parent, name) = match named.iter().rposition(ends) {
            Some(at) => (&named[..at], &named[at + 1..]),
            None => (&b"."[..], named),
        };
        let parent = path(parent)?;
        let own = parent == Path::new(".");
        let whole_name = named.len() != p.len() || matches!(name, b"" | b"." | b"..");
        let dir = if cfg!(windows) || own || whole_name {
            None
        } else {
            self.directory(&parent)?
        };
        let above = match &dir {
            Some(dir) => dir.dir_metadata(),
            None => self.root.metadata(&parent),
        }
        .map_err(err)?;
        Ok(Place {
            name: match &dir {
                Some(_) => path(name)?,
                None => whole.to_path_buf(),
            },
            number: cap_key(&above)?.0,
            dir,
            above,
        })
    }
    /// The directory `p`, to ask it for names; none if the host opens it only for
    /// one who may read it, who this is not.
    fn directory(&self, p: &Path) -> Result<Option<Dir>, Errno> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use cap_std::fs::OpenOptionsExt;
            use rustix::fs::OFlags;
            let mut how = OpenOptions::new();
            how.read(true)
                .custom_flags((OFlags::PATH | OFlags::DIRECTORY).bits() as i32);
            let dir = self.root.open_with(p, &how).map_err(err)?;
            Ok(Some(Dir::from_std_file(dir.into_std())))
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        match self.root.open_dir(p) {
            Ok(dir) => Ok(Some(dir)),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(None),
            Err(e) => Err(err(e)),
        }
    }
    /// An open with the access mode 3, which asks the host for reading and
    /// writing and then does neither. The host's file is open only to read:
    /// open for writing it would keep the host from running the file.
    #[cfg(unix)]
    fn open_for_neither(&self, p: &[u8], f: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        const O_RDWR: u32 = 2;
        let to_read = f & !(3 | 64 | 128 | 512);
        let asked = match self.open_file(p, f & !3 | O_RDWR, new) {
            // A program that runs refuses writers alone.
            Err(ETXTBSY) if f & 512 == 0 => None,
            asked => Some(asked?),
        };
        let kept = match (self.open_file(p, to_read, 0.into()), asked) {
            (Ok(file), None) => file,
            (Err(e), None) => return Err(e),
            (Ok(file), Some(asked)) if file.same_as(&asked)? => file,
            // Its mode does not let this process read it, or its name went:
            // the guest has its file, which the host cannot run meanwhile.
            (_, Some(asked)) => asked,
        };
        *kept.flags.lock().unwrap_or_else(PoisonError::into_inner) = f;
        Ok(Arc::new(kept))
    }
    pub fn new(root: &Path) -> Result<Self, Errno> {
        Ok(Self {
            root: Dir::open_ambient_dir(root, cap_std::ambient_authority()).map_err(err)?,
            #[cfg(windows)]
            root_path: root.to_path_buf(),
        })
    }
    /// The [`Key`] of the host file at `p`.
    fn key(&self, p: &[u8], follow: bool) -> Result<Key, Errno> {
        let p = path(p)?;
        let m = if follow {
            self.root.metadata(p)
        } else {
            self.root.symlink_metadata(p)
        }
        .map_err(err)?;
        cap_key(&m)
    }
    /// Whether the directory at `p`, the mount's own for none, is one that
    /// ignores case (`FS_CASEFOLD_FL`).
    #[cfg(target_os = "linux")]
    fn folds_case(&self, p: &[u8]) -> bool {
        const FS_CASEFOLD_FL: u32 = 0x4000_0000;
        let folds = || {
            let directory = if p.is_empty() {
                self.root.try_clone().ok()?
            } else {
                self.root.open_dir(path(p).ok()?).ok()?
            };
            let flags = rustix::fs::ioctl_getflags(&directory).ok()?;
            Some(flags.bits() & FS_CASEFOLD_FL != 0)
        };
        folds().unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    fn folds_case(&self, _: &[u8]) -> bool {
        false
    }
    /// The last name of `p` as the host spells it once it opened the file by
    /// it (`F_GETPATH`), which tells one of several links from the others.
    /// None for a file that cannot be opened, or that an open would wait for
    /// or do something to.
    #[cfg(target_os = "macos")]
    fn opened_name(&self, p: &Path) -> Option<std::ffi::OsString> {
        use rustix::fs::{Mode, OFlags};
        use std::os::unix::ffi::OsStringExt;
        const EVENTS_ONLY: OFlags = OFlags::from_bits_retain(0x8000); // O_EVTONLY
        const THE_LINK: OFlags = OFlags::from_bits_retain(0x20_0000); // O_SYMLINK
        let kind = self.root.symlink_metadata(p).ok()?.file_type();
        if !(kind.is_dir() || kind.is_file() || kind.is_symlink()) {
            return None;
        }
        let above = match p.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(parent) => self.root.open_dir(parent),
            None => self.root.try_clone(),
        };
        let how = EVENTS_ONLY | THE_LINK | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = rustix::fs::openat(&above.ok()?, p.file_name()?, how, Mode::empty()).ok()?;
        let mut path = rustix::fs::getpath(&file).ok()?.into_bytes();
        let name = path.split_off(path.iter().rposition(|&b| b == b'/')? + 1);
        (!name.is_empty()).then(|| std::ffi::OsString::from_vec(name))
    }
    /// Makes the file `p`, which is no open's, with `make`, which is given the
    /// directory and the name, and records whose it is ([`made`]); one that is
    /// gone already has nothing to record.
    fn making(
        &self,
        p: &[u8],
        new: New,
        make: impl FnOnce(&Dir, &Path) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let place = self.place(&path(p)?)?;
        let (dir, name) = place.at(&self.root);
        let _naming = place.device().naming();
        let owners = place.device().owners();
        let group = group_given(&owners, &place.above);
        make(dir, name)?;
        #[cfg(test)]
        files_tests::run(&files_tests::AFTER_MAKE);
        if let Ok(found) = dir.symlink_metadata(name) {
            made((place.number, owners), cap_key(&found)?, group, new);
        }
        Ok(())
    }
}
struct NativeFile {
    file: Mutex<Positioned>,
    flags: Mutex<u32>,
    /// On a macOS host, the name a file `O_TMPFILE` made has there.
    #[cfg(target_os = "macos")]
    hidden: Option<Hidden>,
}
/// The start of the names a macOS host gives the files `O_TMPFILE` makes
/// there, as it has no file without a name: the guest finds none of them.
#[cfg(target_os = "macos")]
const HIDDEN: &[u8] = b".paludarium-tmpfile-";
/// The name of a file `O_TMPFILE` made in a host directory on a macOS host,
/// [`HIDDEN`] and a number, in its directory (`dir`) until its last close,
/// when it goes. Its count of links shows one less ([`shown_links`]), and
/// `link_file` names it with host links to this name.
#[cfg(target_os = "macos")]
struct Hidden {
    dir: rustix::fd::OwnedFd,
    name: std::ffi::OsString,
    key: Key,
    /// Whether it may take a name while it has none: made without
    /// `O_EXCL` and never named yet, as Linux's `I_LINKABLE`. Its lock is
    /// the file's, as Linux's inode lock: `link_file` holds it while it
    /// checks and names the file, and the removal of a name of the file
    /// ([`NativeFs::name_lock`]) while it removes it.
    linkable: Arc<Mutex<bool>>,
}
#[cfg(target_os = "macos")]
impl Drop for Hidden {
    fn drop(&mut self) {
        let _ = rustix::fs::unlinkat(&self.dir, &self.name, rustix::fs::AtFlags::empty());
        if hidden_files().remove(&self.key).is_some() {
            HIDDEN_COUNT.fetch_sub(1, std::sync::atomic::Ordering::Release);
        }
    }
}
/// The host files that have a [`Hidden`] name, with their locks.
#[cfg(target_os = "macos")]
type HiddenFiles = std::collections::HashMap<Key, Arc<Mutex<bool>>>;
#[cfg(target_os = "macos")]
fn hidden_files() -> std::sync::MutexGuard<'static, HiddenFiles> {
    static HIDDEN_FILES: std::sync::OnceLock<Mutex<HiddenFiles>> = std::sync::OnceLock::new();
    HIDDEN_FILES
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}
/// How many entries [`hidden_files`] has, so that `stat` and the removal
/// of a name take its lock only while there is one.
#[cfg(target_os = "macos")]
static HIDDEN_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// The count of links the guest sees for the host file `key` with `links`:
/// one less for a file with a [`Hidden`] name.
#[cfg(unix)]
fn shown_links(key: Key, links: u64) -> u64 {
    #[cfg(target_os = "macos")]
    if HIDDEN_COUNT.load(std::sync::atomic::Ordering::Acquire) != 0
        && hidden_files().contains_key(&key)
    {
        return links.saturating_sub(1);
    }
    let _ = key;
    links
}
impl NativeFile {
    /// Whether both are open files of one host file.
    #[cfg(unix)]
    fn same_as(&self, other: &Self) -> Result<bool, Errno> {
        let key =
            |of: &Self| file_key((of.file.lock().unwrap_or_else(PoisonError::into_inner)).still());
        Ok(key(self)? == key(other)?)
    }
    fn new(file: std::fs::File, flags: u32) -> Self {
        Self {
            file: Mutex::new(Positioned::new(file)),
            flags: Mutex::new(flags),
            #[cfg(target_os = "macos")]
            hidden: None,
        }
    }
    /// Writes `len` bytes at `offset`, those of `data` or zeros, in place
    /// up to the end of the file, keeping the position: `zero_range` and
    /// `write_back`.
    fn write_in_place(&self, offset: u64, len: u64, data: Option<&[u8]>) -> Result<(), Errno> {
        if !self.opened_to_write() {
            return Err(Errno::EBADF);
        }
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let end = offset
            .saturating_add(len)
            .min(file.still().metadata().map_err(err)?.len());
        if offset >= end {
            return Ok(());
        }
        // An append-mode file writes at its end, so append is off for these
        // writes, under the same lock; a host that cannot turn it off refuses.
        #[cfg(unix)]
        let flags = rustix::fs::fcntl_getfl(file.still()).map_err(|e| err(e.into()))?;
        #[cfg(unix)]
        if flags.contains(rustix::fs::OFlags::APPEND) {
            rustix::fs::fcntl_setfl(file.still(), flags - rustix::fs::OFlags::APPEND)
                .map_err(|e| err(e.into()))?;
        }
        #[cfg(not(unix))]
        if self.flags() & 1024 != 0 {
            return Err(Errno(95));
        }
        let position = file.position().map_err(err)?;
        let zeros = vec![
            0;
            if data.is_some() {
                0
            } else {
                usize::try_from(end - offset)
                    .unwrap_or(1 << 20)
                    .min(1 << 20)
            }
        ];
        let mut written = file
            .seek(SeekFrom::Start(offset))
            .map_err(err)
            .map(|_| offset);
        while let Ok(at) = written
            && at < end
        {
            // Both differences are below `len`, which came from a buffer
            // when there is `data`.
            let piece = match data {
                Some(data) => &data[(at - offset) as usize..(end - offset) as usize],
                None => {
                    &zeros[..usize::try_from(end - at)
                        .unwrap_or(zeros.len())
                        .min(zeros.len())]
                }
            };
            written = file
                .write_all(piece)
                .map_err(err)
                .map(|()| at + piece.len() as u64);
        }
        let restored = file.seek(SeekFrom::Start(position)).map_err(err);
        #[cfg(unix)]
        rustix::fs::fcntl_setfl(file.still(), flags).map_err(|e| err(e.into()))?;
        written.and(restored).map(|_| ())
    }

    /// `lseek` on the host ([`FileHandle::seek`]).
    fn sought(&self, o: i64, w: u32) -> Result<u64, Errno> {
        if (o, w) == (0, 1) {
            let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
            return file.position().map_err(err);
        }
        let s = match w {
            0 => SeekFrom::Start(u64::try_from(o).map_err(|_| Errno::EINVAL)?),
            1 => SeekFrom::Current(o),
            2 => SeekFrom::End(o),
            3 | 4 => return self.seek_data(o, w == 3),
            _ => return Err(Errno::EINVAL),
        };
        self.file
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .seek(s)
            .map_err(err)
    }
    /// `lseek` with `SEEK_DATA` (`data`) or `SEEK_HOLE`, asked of the host
    /// where it answers (Linux and macOS), as Linux asks the file system.
    /// Elsewhere, or when the host's file system cannot tell, the whole file
    /// is data, as Linux's `generic_file_llseek` has it for a file system
    /// without holes: the offset itself is data and the end of the file the
    /// next hole. `ENXIO` for a negative offset or one at or past the end.
    fn seek_data(&self, o: i64, data: bool) -> Result<u64, Errno> {
        const ENXIO: Errno = Errno(6);
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let offset = u64::try_from(o).map_err(|_| ENXIO)?;
        let size = file.still().metadata().map_err(err)?.len();
        if offset >= size {
            return Err(ENXIO);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use rustix::fs::SeekFrom as Whence;
            let whence = if data {
                Whence::Data(offset)
            } else {
                Whence::Hole(offset)
            };
            // The offset is checked already, so another error means the
            // host's file system cannot tell (EINVAL, ENOTSUP or what a
            // volume without holes gives): it falls back.
            match file.sought(|file| rustix::fs::seek(file, whence)) {
                Ok(at) => return Ok(at),
                Err(rustix::io::Errno::NXIO) => return Err(ENXIO),
                Err(_) => {}
            }
        }
        let at = if data { offset } else { size };
        file.seek(SeekFrom::Start(at)).map_err(err)
    }
}
/// The times `utimensat` takes, those not given left as they are.
#[cfg(unix)]
fn timestamps(atime: Option<i128>, mtime: Option<i128>) -> Result<rustix::fs::Timestamps, Errno> {
    let spec = |ns: Option<i128>| -> Result<rustix::fs::Timespec, Errno> {
        Ok(match ns {
            None => rustix::fs::Timespec {
                tv_sec: 0,
                tv_nsec: rustix::fs::UTIME_OMIT,
            },
            Some(ns) => rustix::fs::Timespec {
                tv_sec: i64::try_from(ns.div_euclid(1_000_000_000)).map_err(|_| Errno::EINVAL)?,
                tv_nsec: i64::try_from(ns.rem_euclid(1_000_000_000)).map_err(|_| Errno::EINVAL)?,
            },
        })
    };
    Ok(rustix::fs::Timestamps {
        last_access: spec(atime)?,
        last_modification: spec(mtime)?,
    })
}
impl FileHandle for NativeFile {
    /// As Linux's `write` does (`EINVAL`), and macOS's (`EFBIG`), whose append
    /// looks only at the file's end: there it goes on.
    fn refuses_past_end(&self) -> bool {
        cfg!(any(target_os = "linux", target_os = "macos"))
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn reopens(&self) -> bool {
        cfg!(target_os = "linux")
    }
    /// On a Linux host, the same host file opened again through the host's
    /// own `/proc/self/fd`, which reaches it with no path that names it.
    /// Other hosts have none (`ENXIO`).
    #[cfg(target_os = "linux")]
    fn reopen(&self, flags: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let link = {
            let file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
            let file = file.still();
            // Before any open that could empty it.
            if flags & 65536 != 0 && !file.metadata().map_err(err)?.is_dir() {
                return Err(Errno::ENOTDIR);
            }
            format!("/proc/self/fd/{}", file.as_raw_fd())
        };
        // O_TRUNC empties the file even for a read-only open, which then
        // stays read-only: the truncation goes through a handle of its own,
        // which asks to read too, so that no file is emptied by an open that
        // then fails.
        // So does the question whether mode 3 may read and write it, asked
        // with O_APPEND, without which no append-only file opens to write.
        let append = if flags & 1024 != 0 {
            rustix::fs::OFlags::APPEND.bits() as i32
        } else {
            0
        };
        if flags & 3 == 3 || flags & 512 != 0 && flags & 3 == 0 {
            let asked = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .truncate(flags & 512 != 0)
                .custom_flags(append)
                .open(&link)
                .map_err(err);
            match asked {
                Err(ETXTBSY) if flags & 512 == 0 => {}
                asked => drop(asked?),
            }
        }
        let writes = crate::fs::lets_write(flags);
        // The access mode and O_APPEND as asked: std's `append` would make
        // the host file writable.
        let file = std::fs::OpenOptions::new()
            .read(flags & 3 != 1)
            .write(writes)
            .truncate(flags & 512 != 0 && writes)
            .custom_flags(append)
            .open(link)
            .map_err(err)?;
        Ok(Arc::new(NativeFile::new(file, flags)))
    }
    fn read_at(&self, offset: u64, b: &mut [u8]) -> Result<usize, Errno> {
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        // A host may refuse to seek past its largest file size.
        if offset >= file.still().metadata().map_err(err)?.len() {
            return Ok(0);
        }
        let position = file.position().map_err(err)?;
        file.seek(SeekFrom::Start(offset)).map_err(err)?;
        let mut done = 0;
        let result = loop {
            match file.read(&mut b[done..]) {
                Ok(0) => break Ok(done),
                Ok(n) => {
                    done += n;
                    if done == b.len() {
                        break Ok(done);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => break Err(err(e)),
            }
        };
        file.seek(SeekFrom::Start(position)).map_err(err)?;
        result
    }
    fn read(&self, b: &mut [u8]) -> Result<usize, Errno> {
        if !self.opened_to_read() {
            return Err(Errno::EBADF);
        }
        self.file
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .read(b)
            .map_err(err)
    }
    fn write_at(&self, offset: u64, b: &[u8]) -> Result<usize, Errno> {
        if !self.opened_to_write() {
            return Err(Errno::EBADF);
        }
        // One lock over the seek, the write and the restore keeps the file
        // position, as pwrite does; an append-mode file still appends.
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let position = file.position().map_err(err)?;
        file.seek(SeekFrom::Start(offset)).map_err(err)?;
        let result = file.write(b).map_err(err);
        file.seek(SeekFrom::Start(position)).map_err(err)?;
        result
    }
    /// Under one lock, append is off for the write, as in
    /// `write_in_place`, and the position and flags are put back; a host
    /// that cannot turn it off refuses (`EOPNOTSUPP`).
    fn write_at_unappended(&self, offset: u64, b: &[u8]) -> Result<usize, Errno> {
        if !self.opened_to_write() {
            return Err(Errno::EBADF);
        }
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(unix)]
        let flags = rustix::fs::fcntl_getfl(file.still()).map_err(|e| err(e.into()))?;
        #[cfg(unix)]
        let appending = flags.contains(rustix::fs::OFlags::APPEND);
        #[cfg(unix)]
        if appending {
            rustix::fs::fcntl_setfl(file.still(), flags - rustix::fs::OFlags::APPEND)
                .map_err(|e| err(e.into()))?;
        }
        #[cfg(not(unix))]
        if self.flags() & 1024 != 0 {
            return Err(Errno(95));
        }
        let position = file.position().map_err(err);
        let result = position.as_ref().map_err(|&e| e).and_then(|_| {
            file.seek(SeekFrom::Start(offset)).map_err(err)?;
            file.write(b).map_err(err)
        });
        // Append comes back first, whatever the write did. A failure to put
        // it back is the call's error even after a write, as the
        // description no longer appends for the writes after it.
        #[cfg(unix)]
        if appending {
            rustix::fs::fcntl_setfl(file.still(), flags).map_err(|e| err(e.into()))?;
        }
        if let Ok(position) = position {
            file.seek(SeekFrom::Start(position)).map_err(err)?;
        }
        result
    }
    fn write(&self, b: &[u8]) -> Result<usize, Errno> {
        if !self.opened_to_write() {
            return Err(Errno::EBADF);
        }
        self.file
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write(b)
            .map_err(err)
    }
    fn seek(&self, o: i64, w: u32) -> Result<u64, Errno> {
        self.sought(o, w)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        let file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(windows)]
        return cap_stat(windows_metadata(file.still())?);
        #[cfg(not(windows))]
        stat(file.still().metadata().map_err(err)?)
    }
    fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.write_in_place(offset, len, None)
    }
    fn write_back(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        self.write_in_place(offset, buf.len() as u64, Some(buf))
    }
    fn truncate(&self, n: u64) -> Result<(), Errno> {
        self.file
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .still()
            .set_len(n)
            .map_err(err)
    }
    fn flock(&self, o: u32) -> Result<(), Errno> {
        let f = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        match o & !4 {
            1 => FileExt::try_lock_shared(f.still()),
            2 => FileExt::try_lock_exclusive(f.still()),
            8 => FileExt::unlock(f.still()),
            _ => return Err(Errno::EINVAL),
        }
        .map_err(lock_err)
    }
    fn flags(&self) -> u32 {
        *self.flags.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        let file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(unix)]
        return file
            .still()
            .set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode & 0o7777))
            .map_err(err);
        #[cfg(windows)]
        return read_only::with_right(file.still(), |file| read_only::set(file, mode)).map_err(err);
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        let key = file_key((self.file.lock().unwrap_or_else(PoisonError::into_inner)).still())?;
        record_owner(key, uid, gid);
        Ok(())
    }
    fn set_times(&self, atime: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        // An `O_PATH` descriptor of the host, a symbolic link's
        // ([`NativeFs::open_link`]), takes times by an empty path alone.
        #[cfg(target_os = "linux")]
        {
            let file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
            let flags = rustix::fs::fcntl_getfl(file.still()).map_err(|e| err(e.into()))?;
            if flags.contains(rustix::fs::OFlags::PATH) {
                let times = timestamps(atime, mtime)?;
                let itself = rustix::fs::AtFlags::EMPTY_PATH;
                return rustix::fs::utimensat(file.still(), "", &times, itself)
                    .map_err(|e| err(e.into()));
            }
        }
        let mut times = std::fs::FileTimes::new();
        if let Some(atime) = atime {
            times = times.set_accessed(system_time(atime)?);
        }
        if let Some(mtime) = mtime {
            times = times.set_modified(system_time(mtime)?);
        }
        let file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(windows)]
        return read_only::with_right(file.still(), |file| file.set_times(times)).map_err(err);
        #[cfg(not(windows))]
        file.still().set_times(times).map_err(err)
    }
    /// On a Linux host the host file system's own number, or none when
    /// `fstatfs` fails (a file system taking no flag); elsewhere 0.
    fn file_system(&self) -> Option<u64> {
        #[cfg(target_os = "linux")]
        return rustix::fs::fstatfs(
            self.file
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .still(),
        )
        .ok()
        .map(|s| s.f_type as u64);
        #[cfg(not(target_os = "linux"))]
        Some(0)
    }
    fn sync(&self) -> Result<(), Errno> {
        self.file
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .still()
            .sync_all()
            .map_err(err)
    }
    fn set_flags(&self, f: u32) -> Result<(), Errno> {
        // The guest's flags take `O_DIRECT` and `O_NOATIME` too, as Linux's
        // `setfl` does; the host's file is left without them.
        const SETFL: u32 = 0o2000 | 0o4000 | 0o40000 | 0o1000000;
        let save = || {
            let mut saved = self.flags.lock().unwrap_or_else(PoisonError::into_inner);
            *saved = (*saved & !SETFL) | (f & SETFL);
        };
        // With the access mode 3 nothing is read or written by the host's
        // file, which may be without the guest's flags: they stay here. An
        // append-only file keeps its `O_APPEND`, as the host would say.
        let before = self.flags();
        if before & 3 == 3 {
            #[cfg(target_os = "linux")]
            if (before ^ f) & 0o2000 != 0 {
                use rustix::fs::{AtFlags, StatxAttributes, StatxFlags};
                let file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
                let itself = AtFlags::EMPTY_PATH;
                if rustix::fs::statx(file.still(), "", itself, StatxFlags::empty())
                    .is_ok_and(|s| s.stx_attributes.contains(StatxAttributes::APPEND))
                {
                    return Err(Errno::EPERM);
                }
            }
            save();
            return Ok(());
        }
        #[cfg(unix)]
        {
            let file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
            let current = rustix::fs::fcntl_getfl(file.still()).map_err(|e| err(e.into()))?;
            let mutable = rustix::fs::OFlags::APPEND | rustix::fs::OFlags::NONBLOCK;
            // `f` holds Linux's values (O_APPEND 0o2000, O_NONBLOCK 0o4000),
            // which are not the host's on macOS and the BSDs.
            let mut wanted = rustix::fs::OFlags::empty();
            wanted.set(rustix::fs::OFlags::APPEND, f & 1024 != 0);
            wanted.set(rustix::fs::OFlags::NONBLOCK, f & 2048 != 0);
            let flags = (current & !mutable) | wanted;
            rustix::fs::fcntl_setfl(file.still(), flags).map_err(|e| err(e.into()))?;
            save();
            Ok(())
        }
        #[cfg(not(unix))]
        {
            Err(Errno::ENOSYS)
        }
    }
}
/// On a Linux host, a node of type `kind` (a socket or a FIFO) made with
/// `mknodat` in the mounted directory, with exactly the permission bits of
/// `new` where `/proc` is mounted (otherwise the host's umask takes some away).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn make_node(
    fs: &NativeFs,
    p: &[u8],
    new: New,
    kind: rustix::fs::FileType,
) -> Result<FileStat, Errno> {
    let whole = path(p)?;
    // The name without a slash after it.
    let named = whole.parent().zip(whole.file_name());
    let (above, name) = named.ok_or(Errno::EEXIST)?;
    let p = &bytes(&above.join(name));
    fs.making(p, new, |dir, name| {
        make_bare_node(dir, name, new.mode, kind)
    })?;
    fs.metadata(p, false)
}
/// [`make_node`] of the one name `name` in `dir`, but for its owner.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn make_bare_node(dir: &Dir, name: &Path, m: u32, kind: rustix::fs::FileType) -> Result<(), Errno> {
    use rustix::fs::{FileType, Mode, OFlags};
    let mode = Mode::from_raw_mode(m & 0o7777);
    let fail = |e: rustix::io::Errno| err(e.into());
    rustix::fs::mknodat(dir, name, kind, mode, 0).map_err(fail)?;
    // The umask took bits away. The node itself, not whatever its name
    // may meanwhile lead to, gets them back: `fchmodat` cannot refuse
    // to follow a symbolic link, so through a descriptor of the node.
    let node = rustix::fs::openat(
        dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(fail)?;
    if FileType::from_raw_mode(rustix::fs::fstat(&node).map_err(fail)?.st_mode) != kind {
        // Something else took the name since: not ours to remove.
        return Err(Errno::EEXIST);
    }
    // Without `/proc` (a chroot, a minimal container) the node keeps
    // the bits the host's umask left it, still a node that works.
    let own = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&node));
    let _ = rustix::fs::chmod(own.as_str(), mode);
    Ok(())
}

impl NativeFs {
    /// The symbolic link `p` itself, opened as a path (`O_PATH |
    /// O_NOFOLLOW` with `flags`) by its name in its directory, whose `fstat`
    /// reads the link however it is renamed or removed since: Linux's
    /// `O_PATH`, or macOS's `O_SYMLINK`. `None` when `p` is no link.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn open_link(&self, p: &[u8], flags: u32) -> Result<Option<Arc<dyn FileHandle>>, Errno> {
        use rustix::fs::{Mode, OFlags};
        let relative = path(p)?;
        if !self
            .root
            .symlink_metadata(&relative)
            .map_err(err)?
            .file_type()
            .is_symlink()
        {
            return Ok(None);
        }
        let name = relative.file_name().ok_or(Errno::ENOENT)?;
        let parent = match relative.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => self.root.open_dir(dir),
            _ => self.root.try_clone(),
        }
        .map_err(err)?;
        #[cfg(target_os = "linux")]
        let own = OFlags::PATH | OFlags::NOFOLLOW;
        #[cfg(target_os = "macos")]
        let own = OFlags::SYMLINK | OFlags::RDONLY;
        let fd = rustix::fs::openat(&parent, name, own | OFlags::CLOEXEC, Mode::empty())
            .map_err(|e| err(e.into()))?;
        Ok(Some(Arc::new(NativeFile::new(
            std::fs::File::from(fd),
            flags,
        ))))
    }
}
impl NativeFs {
    /// The lock of the file `p` in `dir` if it has a [`Hidden`] name, for the
    /// removal of that name ([`Hidden::linkable`]); none otherwise. The
    /// file is looked up before its lock is taken, so a rename by another
    /// thread in between can leave the caller holding another file's lock.
    #[cfg(target_os = "macos")]
    fn name_lock((dir, p): (&Dir, &Path)) -> Option<Arc<Mutex<bool>>> {
        if HIDDEN_COUNT.load(std::sync::atomic::Ordering::Acquire) == 0 {
            return None;
        }
        let key = cap_key(&dir.symlink_metadata(p).ok()?).ok()?;
        hidden_files().get(&key).cloned()
    }
}
impl HostFs for NativeFs {
    /// A file with no name in the directory `dir`, with the access and
    /// `O_APPEND` of `flags` and exactly the permission bits of `new`. On
    /// a Linux host, the host's own `O_TMPFILE` (and `O_EXCL`), which gives
    /// `EOPNOTSUPP` where its file system makes none; on a macOS host, a
    /// file with a [`Hidden`] name.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn tmpfile(&self, dir: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        use rustix::fs::{Mode, OFlags};
        let dir = if dir.is_empty() { b"." } else { dir };
        let parent = self.root.open_dir(path(dir)?).map_err(err)?;
        let above = parent.dir_metadata().map_err(err)?;
        let mut own = OFlags::CLOEXEC
            | match flags & 3 {
                0 => OFlags::RDONLY,
                1 => OFlags::WRONLY,
                _ => OFlags::RDWR,
            };
        if flags & 1024 != 0 {
            own |= OFlags::APPEND;
        }
        #[cfg(target_os = "linux")]
        let file = {
            if flags & 0o200 != 0 {
                own |= OFlags::EXCL;
            }
            rustix::fs::openat(&parent, ".", own | OFlags::TMPFILE, Mode::RUSR | Mode::WUSR)
                .map(std::fs::File::from)
                .map_err(|e| err(e.into()))?
        };
        // Mode 3 does neither, so it holds the file only to read, as
        // `open_for_neither` does, if the host's umask lets it be read.
        #[cfg(target_os = "linux")]
        let file = if flags & 3 == 3 {
            use std::os::fd::AsRawFd;
            std::fs::File::open(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap_or(file)
        } else {
            file
        };
        #[cfg(target_os = "macos")]
        let (file, name) = {
            use std::os::unix::ffi::OsStrExt;
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            loop {
                let mut name = HIDDEN.to_vec();
                name.extend_from_slice(
                    format!(
                        "{}-{}",
                        std::process::id(),
                        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    )
                    .as_bytes(),
                );
                let name = std::ffi::OsStr::from_bytes(&name).to_owned();
                match rustix::fs::openat(
                    &parent,
                    &name,
                    own | OFlags::CREATE | OFlags::EXCL,
                    Mode::RUSR | Mode::WUSR,
                ) {
                    Ok(fd) => break (std::fs::File::from(fd), name),
                    Err(rustix::io::Errno::EXIST) => {}
                    Err(e) => return Err(err(e.into())),
                }
            }
        };
        let key = file_key(&file);
        // A file whose name cannot be kept takes it away again.
        #[cfg(target_os = "macos")]
        if key.is_err() {
            let _ = rustix::fs::unlinkat(&parent, &name, rustix::fs::AtFlags::empty());
        }
        let key = key?;
        #[cfg(target_os = "macos")]
        let hidden = {
            let linkable = Arc::new(Mutex::new(flags & 0o200 == 0));
            if hidden_files().insert(key, Arc::clone(&linkable)).is_none() {
                HIDDEN_COUNT.fetch_add(1, std::sync::atomic::Ordering::Release);
            }
            Hidden {
                dir: std::os::fd::OwnedFd::from(parent.into_std_file()),
                name,
                key,
                linkable,
            }
        };
        #[cfg(test)]
        files_tests::run(&files_tests::AFTER_MAKE);
        // The directory's by the handle the file was made with, not by a name
        // that may be another's by now. No other call has this file yet, so its
        // owner is in time.
        let group = group_given(&device(cap_key(&above)?.0).owners(), &above);
        made((key.0, device(key.0).owners()), key, group, new);
        let handle = NativeFile {
            #[cfg(target_os = "macos")]
            hidden: Some(hidden),
            ..NativeFile::new(file, flags)
        };
        FileHandle::set_mode(&handle, new.mode)?;
        Ok(Arc::new(handle))
    }
    /// The name `new` for `file`, which has none: on a Linux host as the
    /// host's own `linkat` gives one, through `/proc/self/fd`; on a macOS
    /// host a host link to its [`Hidden`] name. `ENOENT` for a file that
    /// cannot take one, `EXDEV` for one of another file system.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn link_file(&self, file: &dyn FileHandle, new: &[u8]) -> Result<(), Errno> {
        use rustix::fs::AtFlags;
        let Some(file) = file
            .as_any()
            .and_then(|any| any.downcast_ref::<NativeFile>())
        else {
            return Err(Errno(18));
        };
        // A descriptor of its own, as one call on the file may hold it for
        // long: the lock on names is not to wait for that ([`Device`]).
        let own = {
            let file = file.file.lock().unwrap_or_else(PoisonError::into_inner);
            file.still().try_clone().map_err(err)?
        };
        let place = self.place(&path(new)?)?;
        let (parent, name) = place.bare(&self.root).ok_or(Errno(13))?;
        let _naming = place.device().naming();
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let link = format!("/proc/self/fd/{}", own.as_raw_fd());
            rustix::fs::linkat(rustix::fs::CWD, link, parent, name, AtFlags::SYMLINK_FOLLOW)
                .map_err(|e| link_err(e.into()))
        }
        #[cfg(target_os = "macos")]
        {
            let Some(hidden) = &file.hidden else {
                return Err(Errno::ENOENT);
            };
            let mut linkable = hidden
                .linkable
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !*linkable && stat(own.metadata().map_err(err)?)?.links == 0 {
                return Err(Errno::ENOENT);
            }
            #[cfg(test)]
            files_tests::run(&files_tests::AFTER_CHECK);
            rustix::fs::linkat(&hidden.dir, &hidden.name, parent, name, AtFlags::empty())
                .map_err(|e| link_err(e.into()))?;
            *linkable = false;
            Ok(())
        }
    }
    fn open_as(&self, p: &[u8], f: u32, m: New) -> Result<Arc<dyn FileHandle>, Errno> {
        if f & (64 | 65536) == 64 | 65536 {
            return Err(Errno::EINVAL);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if f & (0o10000000 | 131072) == 0o10000000 | 131072
            && let Some(link) = self.open_link(p, f)?
        {
            return Ok(link);
        }
        #[cfg(unix)]
        if f & 3 == 3 && f & 0o10000000 == 0 {
            return self.open_for_neither(p, f, m);
        }
        Ok(Arc::new(self.open_file(p, f, m)?))
    }
    fn metadata(&self, p: &[u8], follow: bool) -> Result<FileStat, Errno> {
        let p = path(p)?;
        let m = if follow {
            self.root.metadata(p)
        } else {
            self.root.symlink_metadata(p)
        }
        .map_err(err)?;
        cap_stat(m)
    }
    /// Asked with the case of its ASCII letters changed. Whether the
    /// directory takes other spellings of the rest of a name is only told on
    /// Linux; elsewhere it is said to, and [`Self::listed_name`] tells.
    fn takes_spellings(&self, p: &[u8]) -> bool {
        let at = p.iter().rposition(|&b| b == b'/').map_or(0, |at| at + 1);
        let name = &p[at..];
        if name.is_empty() || name == b"." || name == b".." {
            return false;
        }
        if !name.is_ascii() && (cfg!(not(target_os = "linux")) || self.folds_case(&p[..at])) {
            return true;
        }
        if !name.iter().any(u8::is_ascii_alphabetic) {
            return false;
        }
        let mut other = p.to_vec();
        for b in &mut other[at..] {
            if b.is_ascii_alphabetic() {
                *b ^= 0x20;
            }
        }
        let (Ok(file), Ok(found)) = (self.metadata(p, false), self.key(&other, false)) else {
            return false;
        };
        self.key(p, false) == Ok(found)
            && (file.mode & 0o170_000 == 0o040_000
                || file.links <= 1
                || self.listed_name(&other).is_some()
                || self.listed_name(p).is_some())
    }
    fn listed_name(&self, p: &[u8]) -> Option<Vec<u8>> {
        let relative = path(p).ok()?;
        let name = relative.file_name()?;
        #[cfg(target_os = "macos")]
        if let Some(listed) = self.opened_name(&relative) {
            return (listed != name).then(|| bytes(Path::new(&listed)));
        }
        let above = relative.parent().unwrap_or(Path::new(""));
        let entries = if above.as_os_str().is_empty() {
            self.root.entries()
        } else {
            self.root.read_dir(above)
        };
        let mut names = Vec::new();
        for entry in entries.ok()? {
            let listed = entry.ok()?.file_name();
            if listed == name {
                return None;
            }
            names.push(bytes(&above.join(listed)));
        }
        let key = self.key(p, false).ok()?;
        let mut same = names
            .into_iter()
            .filter(|other| self.key(other, false) == Ok(key));
        // Of several links to the file, which one it is cannot be told.
        match (same.next(), same.next()) {
            (Some(one), None) => Some(bytes(Path::new(path(&one).ok()?.file_name()?))),
            _ => None,
        }
    }
    fn statfs(&self, p: &[u8]) -> Result<FsStats, Errno> {
        // The path must exist, as for Linux's statfs.
        let relative = path(p)?;
        let metadata = self.root.metadata(&relative).map_err(err)?;
        #[cfg(unix)]
        {
            // A handle opened within the mount: the directory itself, or the
            // file's parent directory, which is on the same filesystem.
            let dir = if metadata.is_dir() {
                self.root.open_dir(&relative)
            } else {
                match relative.parent().filter(|p| !p.as_os_str().is_empty()) {
                    Some(parent) => self.root.open_dir(parent),
                    None => self.root.try_clone(),
                }
            }
            .map_err(err)?;
            let s = rustix::fs::fstatvfs(&dir).map_err(|e| err(e.into()))?;
            #[cfg(target_os = "linux")]
            let kind = rustix::fs::fstatfs(&dir).map_err(|e| err(e.into()))?.f_type as u64;
            // Other hosts' filesystem magic numbers are not Linux's.
            #[cfg(not(target_os = "linux"))]
            let kind = 0;
            Ok(FsStats {
                kind,
                block_size: s.f_frsize,
                blocks: s.f_blocks,
                blocks_free: s.f_bfree,
                blocks_available: s.f_bavail,
                files: s.f_files,
                files_free: s.f_ffree,
                name_max: s.f_namemax,
            })
        }
        #[cfg(windows)]
        {
            let _ = metadata;
            let block = fs2::allocation_granularity(&self.root_path)
                .map_err(err)?
                .max(1);
            Ok(FsStats {
                kind: 0,
                block_size: block,
                blocks: fs2::total_space(&self.root_path).map_err(err)? / block,
                blocks_free: fs2::free_space(&self.root_path).map_err(err)? / block,
                blocks_available: fs2::available_space(&self.root_path).map_err(err)? / block,
                files: 0,
                files_free: 0,
                name_max: 255,
            })
        }
    }
    fn set_mode(&self, p: &[u8], mode: u32) -> Result<(), Errno> {
        let p = path(p)?;
        #[cfg(unix)]
        return self
            .root
            .set_permissions(
                p,
                <cap_std::fs::Permissions as cap_std::fs::PermissionsExt>::from_mode(mode & 0o7777),
            )
            .map_err(err);
        #[cfg(windows)]
        {
            // The explicit access mode, FILE_READ_ATTRIBUTES |
            // FILE_WRITE_ATTRIBUTES, replaces read(true) and is allowed on a
            // read-only file; the open goes through the retained capability.
            use cap_std::fs::OpenOptionsExt;
            let mut options = OpenOptions::new();
            options.read(true).access_mode(0x80 | 0x100).maybe_dir(true);
            let file = self.root.open_with(p, &options).map_err(err)?.into_std();
            read_only::set(&file, mode).map_err(err)
        }
    }
    fn set_owner(
        &self,
        p: &[u8],
        follow: bool,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), Errno> {
        record_owner(self.key(p, follow)?, uid, gid);
        Ok(())
    }
    fn set_times(
        &self,
        p: &[u8],
        follow: bool,
        atime: Option<i128>,
        mtime: Option<i128>,
    ) -> Result<(), Errno> {
        use cap_fs_ext::{DirExt, SystemTimeSpec};
        // cap-primitives 4.0.3 panics on a time before the Unix epoch
        // (duration_since(UNIX_EPOCH).unwrap()). std's File::set_times takes
        // such times, so set them through an opened file. A symbolic link
        // itself cannot be opened: on Unix its parent directory is opened
        // within the mount and the final name changed with
        // AT_SYMLINK_NOFOLLOW, which cannot lead outside; elsewhere it is
        // refused.
        if atime.is_some_and(|t| t < 0) || mtime.is_some_and(|t| t < 0) {
            if !follow {
                #[cfg(unix)]
                {
                    let (parent, name) = match p.iter().rposition(|b| *b == b'/') {
                        Some(i) => (&p[..i], &p[i + 1..]),
                        None => (&b""[..], p),
                    };
                    let parent = if parent.is_empty() {
                        self.root.try_clone().map_err(err)?
                    } else {
                        self.root.open_dir(path(parent)?).map_err(err)?
                    };
                    let times = timestamps(atime, mtime)?;
                    return rustix::fs::utimensat(
                        &parent,
                        path(name)?,
                        &times,
                        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                    )
                    .map_err(|e| err(e.into()));
                }
                #[cfg(not(unix))]
                return Err(Errno::EINVAL);
            }
            let file = self
                .root
                .open_with(path(p)?, OpenOptions::new().read(true))
                .map_err(err)?
                .into_std();
            let handle = NativeFile::new(file, 0);
            return FileHandle::set_times(&handle, atime, mtime);
        }
        let spec = |ns: Option<i128>| -> Result<Option<SystemTimeSpec>, Errno> {
            ns.map(|ns| {
                system_time(ns)
                    .map(|t| SystemTimeSpec::Absolute(cap_std::time::SystemTime::from_std(t)))
            })
            .transpose()
        };
        let (atime, mtime) = (spec(atime)?, spec(mtime)?);
        let p = path(p)?;
        if follow {
            self.root.set_times(p, atime, mtime)
        } else {
            self.root.set_symlink_times(p, atime, mtime)
        }
        .map_err(err)
    }
    /// On a Linux host, a socket node made in the mounted directory
    /// ([`make_node`]). Other hosts cannot make one inside the mount without
    /// root (macOS) or at all, so it stays `EPERM` there.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn make_socket(&self, p: &[u8], new: New) -> Result<FileStat, Errno> {
        make_node(self, p, new, rustix::fs::FileType::Socket)
    }
    /// On a Linux host, a FIFO made in the mounted directory ([`make_node`]);
    /// `EPERM` elsewhere, as for a socket.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn make_fifo(&self, p: &[u8], new: New) -> Result<FileStat, Errno> {
        make_node(self, p, new, rustix::fs::FileType::Fifo)
    }
    fn mkdir_as(&self, p: &[u8], new: New) -> Result<(), Errno> {
        let builder = cap_std::fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            let mut builder = builder;
            use cap_std::fs::DirBuilderExt;
            builder.mode(new.mode);
            builder
        };
        self.making(p, new, |dir, name| {
            dir.create_dir_with(name, &builder).map_err(err)
        })
    }
    fn unlink(&self, p: &[u8], d: bool) -> Result<(), Errno> {
        #[cfg(target_os = "macos")]
        let lock = Self::name_lock((&self.root, &path(p)?));
        #[cfg(target_os = "macos")]
        let _held = lock
            .as_ref()
            .map(|l| l.lock().unwrap_or_else(PoisonError::into_inner));
        // Windows has a link to a directory be a directory of its own kind:
        // removing directories takes it away, and removing files does not.
        #[cfg(windows)]
        let is_link = || {
            self.metadata(p, false)
                .is_ok_and(|found| found.mode & 0o170000 == 0o120000)
        };
        #[cfg(windows)]
        if d && is_link() {
            return Err(Errno::ENOTDIR);
        }
        let removed = if d {
            self.root.remove_dir(path(p)?)
        } else {
            let removed = self.root.remove_file(path(p)?);
            #[cfg(windows)]
            let removed = match removed {
                Err(_) if is_link() => {
                    cap_fs_ext::DirExt::remove_file_or_symlink(&self.root, path(p)?)
                }
                removed => removed,
            };
            removed
        };
        removed.map_err(|error| {
            // Linux says itself what is of the wrong kind. For a directory
            // to unlink macOS gives EPERM, whether or not the one above
            // lets anything be removed, which Linux finds first; Windows
            // has one ERROR_ACCESS_DENIED.
            #[cfg(not(target_os = "linux"))]
            {
                let unclear = if cfg!(windows) {
                    true
                } else {
                    !d && error.raw_os_error() == Some(1) // EPERM
                };
                match self.metadata(p, false).map(|s| is_directory(&s)) {
                    Ok(true) if unclear && !d => {
                        #[cfg(target_os = "macos")]
                        if let Err(refused) = self.changes_names_beside(p) {
                            return refused;
                        }
                        return Errno::EISDIR;
                    }
                    Ok(false) if unclear && d => return Errno::ENOTDIR,
                    _ => {}
                }
            }
            err(error)
        })
    }
    fn link(&self, a: &[u8], b: &[u8]) -> Result<(), Errno> {
        let (old, new) = (self.place(&path(a)?)?, self.place(&path(b)?)?);
        let ((from, a), (to, b)) = (old.at(&self.root), new.at(&self.root));
        let _naming = new.device().naming();
        from.hard_link(a, to, b).map_err(link_err)
    }
    fn symlink_as(&self, a: &[u8], b: &[u8], new: New) -> Result<(), Errno> {
        let target = path(a)?;
        #[cfg(not(windows))]
        let make = |dir: &Dir, link: &Path| dir.symlink(&target, link).map_err(err);
        // Windows records whether a reparse point targets a directory.
        // Resolve the target from the link's parent through the retained
        // capability; never inspect an ambient path to select its type.
        // Creating a link does not access its target. Keep unresolvable
        // targets as file links, including cross-mount guest targets which
        // MountedFs resolves separately. Subsequent Host access still uses
        // the retained capability and rejects targets outside that root.
        #[cfg(windows)]
        let directory = {
            let resolved = path(b)?.parent().unwrap_or(Path::new("")).join(&target);
            let found = self.root.metadata(resolved);
            found.is_ok_and(|metadata| metadata.is_dir())
        };
        #[cfg(windows)]
        let make = |dir: &Dir, link: &Path| {
            if directory {
                dir.symlink_dir(&target, link)
            } else {
                dir.symlink_file(&target, link)
            }
            .map_err(err)
        };
        self.making(b, new, make)
    }
    fn readlink(&self, p: &[u8]) -> Result<Vec<u8>, Errno> {
        self.root
            .read_link_contents(path(p)?)
            .map(|p| bytes(&p))
            .map_err(err)
    }
    fn rename(&self, a: &[u8], b: &[u8]) -> Result<(), Errno> {
        let rename = || -> Result<(), Errno> {
            #[cfg(windows)]
            if self.rename_ends_before(a, b)? {
                return Ok(());
            }
            let (old, new) = (self.place(&path(a)?)?, self.place(&path(b)?)?);
            let (from, to) = (old.at(&self.root), new.at(&self.root));
            // The device of both, or the host refuses it.
            let _naming = new.device().naming();
            // The name it replaces goes as an unlink's does.
            #[cfg(target_os = "macos")]
            let lock = Self::name_lock(to);
            #[cfg(target_os = "macos")]
            let _held = lock
                .as_ref()
                .map(|l| l.lock().unwrap_or_else(PoisonError::into_inner));
            from.0.rename(from.1, to.0, to.1).map_err(err)
        };
        // Of a directory `b` that `a` is in, Linux says that it is not empty
        // (`ENOTEMPTY`), once both are found on one file system; the host may
        // say first that it is a directory, and Windows that it may not.
        #[cfg(not(target_os = "linux"))]
        {
            rename().map_err(|error| {
                let unclear = error == Errno::EISDIR || cfg!(windows) && error == Errno(13);
                if unclear && self.holds(b, a) {
                    Errno(39)
                } else {
                    error
                }
            })
        }
        #[cfg(target_os = "linux")]
        {
            rename()
        }
    }
    /// The host's own `renameat2` (Linux) or `renameatx_np` (macOS), on the
    /// final names in their parent directories, which are opened within the
    /// mount. Other hosts have neither flag (`EINVAL`), which Linux finds
    /// after a name that is missing (`ENOENT`) or in the way (`EEXIST`).
    fn rename_with(&self, a: &[u8], b: &[u8], flags: u32) -> Result<(), Errno> {
        if flags == 0 {
            return self.rename(a, b);
        }
        if flags & !3 != 0 || flags == 3 {
            return Err(Errno::EINVAL);
        }
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            use rustix::fs::RenameFlags;
            let parent = |p: &[u8]| -> Result<(Dir, PathBuf), Errno> {
                let relative = path(p)?;
                let name = PathBuf::from(relative.file_name().ok_or(Errno(16))?); // EBUSY: the mount itself
                let dir = match relative.parent().filter(|p| !p.as_os_str().is_empty()) {
                    Some(parent) => self.root.open_dir(parent),
                    None => self.root.try_clone(),
                }
                .map_err(err)?;
                Ok((dir, name))
            };
            let (old_dir, old) = parent(a)?;
            let (new_dir, new) = parent(b)?;
            let number = cap_key(&new_dir.dir_metadata().map_err(err)?)?.0;
            let _naming = device(number).naming();
            let flags = if flags == 1 {
                RenameFlags::NOREPLACE
            } else {
                RenameFlags::EXCHANGE
            };
            rustix::fs::renameat_with(&old_dir, &old, &new_dir, &new, flags)
                .map_err(|e| err(e.into()))
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
        {
            self.metadata(a, false)?;
            let new = self.metadata(b, false);
            // A name that is not there has a directory it would be in.
            if new.is_err()
                && let Some(at) = b.iter().rposition(|&c| c == b'/').filter(|&at| at > 0)
                && !is_directory(&self.metadata(&b[..at], true)?)
            {
                return Err(Errno::ENOTDIR);
            }
            match (flags, new) {
                (1, Ok(_)) => Err(Errno::EEXIST),
                (2, Err(error)) => Err(error),
                _ => Err(Errno::EINVAL),
            }
        }
    }
    fn read_dir(&self, p: &[u8]) -> Result<Vec<DirectoryEntry>, Errno> {
        let entries = self.root.read_dir(path(p)?).map_err(err)?;
        #[cfg(target_os = "macos")]
        let entries = entries.filter(|entry| {
            use std::os::unix::ffi::OsStrExt;
            entry
                .as_ref()
                .map_or(true, |e| !e.file_name().as_bytes().starts_with(HIDDEN))
        });
        entries
            .map(|entry| {
                let e = entry.map_err(err)?;
                let m = e.metadata().map_err(err)?;
                // Windows DirEntry metadata lacks handle-only fields such
                // as link count. DirectoryEntry does not expose those fields.
                #[cfg(unix)]
                let inode = {
                    use cap_std::fs::MetadataExt;
                    m.ino()
                };
                #[cfg(not(unix))]
                let inode = 0;
                Ok(DirectoryEntry {
                    name: bytes(Path::new(&e.file_name())),
                    inode,
                    kind: if m.is_dir() {
                        4
                    } else if m.is_symlink() {
                        10
                    } else {
                        8
                    },
                })
            })
            .collect()
    }
}
#[cfg(not(target_os = "linux"))]
fn is_directory(stat: &FileStat) -> bool {
    stat.mode & 0o170_000 == 0o040_000
}
#[cfg(not(target_os = "linux"))]
impl NativeFs {
    /// Whether the name `p` is in the directory `directory` or in one below
    /// it, wherever the links in its path lead.
    fn holds(&self, directory: &[u8], p: &[u8]) -> bool {
        let found = || {
            if !is_directory(&self.metadata(directory, false)?) {
                return Ok(false);
            }
            let directory = self.key(directory, false)?;
            let p = path(p)?;
            let above = p.parent().filter(|p| !p.as_os_str().is_empty());
            let above = above.unwrap_or(Path::new("."));
            let above = self.root.canonicalize(above).map_err(err)?;
            Ok::<_, Errno>(above.ancestors().any(|above| {
                !above.as_os_str().is_empty()
                    && self
                        .key(&bytes(above), false)
                        .is_ok_and(|key| key == directory)
            }))
        };
        found().unwrap_or(false)
    }
}
#[cfg(target_os = "macos")]
impl NativeFs {
    /// Whether the directory `p` is in lets its names be removed, or why
    /// not: it may be written, and if it is sticky, it or `p` is the
    /// caller's own (`EPERM`).
    fn changes_names_beside(&self, p: &[u8]) -> Result<(), Errno> {
        use rustix::fs::{Access, AtFlags};
        let relative = path(p)?;
        let above = match relative.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(parent) => self.root.open_dir(parent),
            None => self.root.try_clone(),
        }
        .map_err(err)?;
        rustix::fs::accessat(
            &above,
            ".",
            Access::WRITE_OK | Access::EXEC_OK,
            AtFlags::EACCESS,
        )
        .map_err(|e| err(e.into()))?;
        // The owners the host knows, not those a guest's `chown` gave.
        let name = relative.file_name().ok_or(Errno::EINVAL)?;
        let file = rustix::fs::statat(&above, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| err(e.into()))?;
        let above = rustix::fs::fstat(&above).map_err(|e| err(e.into()))?;
        let caller = rustix::process::geteuid().as_raw();
        let owners = [above.st_uid, file.st_uid];
        if kept_by_sticky(u32::from(above.st_mode), owners, caller) {
            return Err(Errno(1)); // EPERM
        }
        Ok(())
    }
}
/// Whether a directory of the mode `mode` keeps a name from `caller`, as
/// neither of the two `owners`, its own and the file's, is that user: only
/// in a sticky one, and not from root.
#[cfg(target_os = "macos")]
fn kept_by_sticky(mode: u32, owners: [u32; 2], caller: u32) -> bool {
    mode & 0o1000 != 0 && caller != 0 && !owners.contains(&caller)
}
#[cfg(windows)]
impl NativeFs {
    /// Whether a rename of `a` to `b` has nothing to do, as the two name one
    /// file, or the error Linux finds in what they are: Windows would take
    /// `a` away for the first, and tells the others apart by no error of
    /// their own. Between two volumes it has one, which Linux gives first too.
    fn rename_ends_before(&self, a: &[u8], b: &[u8]) -> Result<bool, Errno> {
        if self.volume_of(a)? != self.volume_of(b)? {
            return Ok(false);
        }
        let (Ok(old), Ok(new)) = (self.metadata(a, false), self.metadata(b, false)) else {
            return Ok(false);
        };
        if a == b {
            return Ok(true);
        }
        // One name in another case is one the host renames.
        let lower = |p: &[u8]| String::from_utf8_lossy(p).to_lowercase();
        if old.links > 1 && old.inode != 0 && old.inode == new.inode && lower(a) != lower(b) {
            return Ok(true);
        }
        match (is_directory(&old), is_directory(&new)) {
            (true, false) => Err(Errno::ENOTDIR),
            (false, true) => Err(Errno::EISDIR),
            _ => Ok(false),
        }
    }
    /// The serial number of the volume the name `p` is on, that of the
    /// directory it is in.
    fn volume_of(&self, p: &[u8]) -> Result<u64, Errno> {
        use cap_fs_ext::MetadataExt;
        let p = path(p)?;
        let above = p.parent().filter(|p| !p.as_os_str().is_empty());
        let above = above.unwrap_or(Path::new("."));
        Ok(self.root.metadata(above).map_err(err)?.dev())
    }
}
fn cap_stat(m: cap_std::fs::Metadata) -> Result<FileStat, Errno> {
    let mtime_ns = mtime_ns(m.modified().map_err(|_| Errno::EIO)?.into_std())?;
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        let (uid, gid) = owner_of((m.dev(), m.ino()));
        Ok(FileStat {
            inode: m.ino(),
            size: m.len(),
            mode: m.mode(),
            uid,
            gid,
            links: shown_links((m.dev(), m.ino()), m.nlink()),
            mtime_ns,
            // A host device's number is in the host's encoding; none is
            // passed on.
            rdev: 0,
            // st_blocks is in 512-byte blocks on every Unix host.
            blocks: Some(m.blocks()),
            attributes: 0,
        })
    }
    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        let links = {
            // Read from a handle, as in `cap_key`.
            use cap_fs_ext::MetadataExt;
            m.nlink()
        };
        #[cfg(not(windows))]
        let links = 1;
        let key = cap_key(&m)?;
        let (inode, (uid, gid)) = (key.1, owner_of(key));
        Ok(FileStat {
            inode,
            size: m.len(),
            mode: if m.is_dir() {
                0o040755
            } else if m.is_symlink() {
                0o120777
            } else {
                0o100644
            },
            uid,
            gid,
            links,
            mtime_ns,
            rdev: 0,
            blocks: None,
            attributes: 0,
        })
    }
}
#[cfg(test)]
mod files_tests {
    use super::*;
    type Hook = std::cell::RefCell<Option<Box<dyn FnMut()>>>;
    thread_local! {
        /// Run by `link_file` on this thread between its check and the
        /// host's link.
        #[cfg(target_os = "macos")]
        pub(super) static AFTER_CHECK: Hook = const { std::cell::RefCell::new(None) };
        /// Run by a call on this thread that made a file, before it records the
        /// owner: with the locks held, but for a file without a name.
        pub(super) static AFTER_MAKE: Hook = const { std::cell::RefCell::new(None) };
        /// Run by a call on this thread that is about to take the lock on names.
        pub(super) static BEFORE_NAMING: Hook = const { std::cell::RefCell::new(None) };
    }
    pub(super) fn run(hook: &'static std::thread::LocalKey<Hook>) {
        hook.with(|hook| {
            if let Some(hook) = hook.borrow_mut().as_mut() {
                hook();
            }
        });
    }
    /// The position remembered for `file`, if any, is where the host has it,
    /// and `lseek` tells the same and has it remembered.
    fn agrees(file: &Arc<dyn FileHandle>, after: &str) -> u64 {
        let native = file.as_any().unwrap().downcast_ref::<NativeFile>().unwrap();
        let both = || native.file.lock().unwrap().both();
        let (kept, host) = both();
        assert!(kept.is_none_or(|at| at == host), "{after}: {kept:?} {host}");
        assert_eq!(file.seek(0, 1), Ok(host), "{after}");
        assert_eq!(both(), (Some(host), host), "{after}");
        host
    }
    /// After each call that can move a file, whether it does all, some or
    /// none of its work or fails, first with the position remembered.
    #[test]
    fn the_position_kept_of_a_file_is_the_hosts() {
        let x = Fixture::new();
        let fs = x.fs();
        let file = fs.open(b"f", 66, 0o600).unwrap();
        assert_eq!(agrees(&file, "open"), 0);
        assert_eq!(file.write(b"0123456789"), Ok(10));
        assert_eq!(agrees(&file, "write"), 10);
        let mut b = [0; 8];
        for (offset, whence, at) in [
            (0, 0, Ok(0)),
            (3, 1, Ok(3)),
            (-4, 1, Err(Errno::EINVAL)),
            (-1, 0, Err(Errno::EINVAL)),
            (-2, 2, Ok(8)),
            (0, 5, Err(Errno::EINVAL)),
            (4, 3, Ok(4)),
            (4, 4, Ok(10)),
            (10, 3, Err(Errno(6))),
            (4, 0, Ok(4)),
        ] {
            let before = agrees(&file, "before a seek");
            assert_eq!(file.seek(offset, whence), at, "{offset} by {whence}");
            assert_eq!(agrees(&file, "seek"), at.unwrap_or(before));
        }
        // A read of all it asks for, a short one, one at the end and one of
        // nothing.
        for (len, read, at) in [(3, 3, 7), (8, 3, 10), (8, 0, 10), (0, 0, 10)] {
            assert_eq!(file.read(&mut b[..len]), Ok(read));
            assert_eq!(agrees(&file, "read"), at);
        }
        file.seek(5, 0).unwrap();
        for (offset, read) in [(0, 8), (8, 2), (10, 0), (1 << 40, 0)] {
            assert_eq!(file.read_at(offset, &mut b), Ok(read));
            assert_eq!(agrees(&file, "read_at"), 5);
        }
        assert_eq!(file.write_at(20, b"ab"), Ok(2));
        assert_eq!(agrees(&file, "write_at"), 5);
        file.zero_range(1, 3).unwrap();
        assert_eq!(agrees(&file, "zero_range"), 5);
        file.write_back(1, b"123").unwrap();
        assert_eq!(agrees(&file, "write_back"), 5);
        file.truncate(2).unwrap();
        assert_eq!(agrees(&file, "truncate"), 5);
        assert_eq!(file.read(&mut b), Ok(0));
        assert_eq!(agrees(&file, "read past the end"), 5);
        assert_eq!(file.write(b"x"), Ok(1));
        assert_eq!(agrees(&file, "write past the end"), 6);
        // `O_APPEND`, from the open and set later, writes at the end.
        let end = fs.open(b"f", 2 | 0o2000, 0).unwrap();
        assert_eq!(agrees(&end, "open to append"), 0);
        assert_eq!(end.write(b"yz"), Ok(2));
        assert_eq!(agrees(&end, "append"), 8);
        end.seek(1, 0).unwrap();
        assert_eq!(end.write_at(0, b"-"), Ok(1));
        assert_eq!(agrees(&end, "write_at while appending"), 1);
        #[cfg(unix)]
        {
            assert_eq!(end.write_at_unappended(0, b"-"), Ok(1));
            assert_eq!(agrees(&end, "write_at_unappended"), 1);
            file.seek(1, 0).unwrap();
            file.set_flags(0o2000).unwrap();
            assert_eq!(agrees(&file, "set_flags"), 1);
            assert_eq!(file.write(b"!"), Ok(1));
            assert_eq!(agrees(&file, "append, set later"), 10);
        }
    }
    /// The host refuses what the guest's flags let through, so each call
    /// fails after it began.
    #[test]
    fn the_position_kept_of_a_file_is_the_hosts_after_the_host_fails() {
        let x = Fixture::new();
        x.fs()
            .open(b"f", 66, 0o600)
            .unwrap()
            .write(b"0123")
            .unwrap();
        let native = |read: bool| -> Arc<dyn FileHandle> {
            let host = std::fs::OpenOptions::new()
                .read(read)
                .write(!read)
                .open(x.base.join("root/f"));
            Arc::new(NativeFile::new(host.unwrap(), 2))
        };
        let mut b = [0; 2];
        let to_read = native(true);
        to_read.seek(3, 0).unwrap();
        assert!(to_read.write(b"a").is_err());
        assert_eq!(agrees(&to_read, "write"), 3);
        assert!(to_read.write_at(1, b"a").is_err());
        assert_eq!(agrees(&to_read, "write_at"), 3);
        assert!(to_read.write_at_unappended(1, b"a").is_err());
        assert_eq!(agrees(&to_read, "write_at_unappended"), 3);
        assert!(to_read.zero_range(1, 2).is_err());
        assert_eq!(agrees(&to_read, "zero_range"), 3);
        let to_write = native(false);
        to_write.seek(2, 0).unwrap();
        assert!(to_write.read(&mut b).is_err());
        assert_eq!(agrees(&to_write, "read"), 2);
        assert!(to_write.read_at(1, &mut b).is_err());
        assert_eq!(agrees(&to_write, "read_at"), 2);
    }
    /// Threads that share one open file, as the guest's threads and forked
    /// processes do, move it while others ask where it is.
    #[test]
    fn the_position_kept_of_a_file_is_the_hosts_while_threads_move_it() {
        let x = Fixture::new();
        let file = x.fs().open(b"f", 66, 0o600).unwrap();
        file.write(&[b'.'; 4096]).unwrap();
        std::thread::scope(|threads| {
            for mover in 0..4 {
                let file = &file;
                threads.spawn(move || {
                    let mut b = [0; 7];
                    for i in 0..500 {
                        match mover {
                            0 => drop(file.read(&mut b)),
                            1 => drop(file.write(&b[..3])),
                            2 => drop(file.seek(i, 0)),
                            _ => drop(file.read_at(9, &mut b)),
                        }
                    }
                });
            }
            for _ in 0..2 {
                threads.spawn(|| {
                    let native = file.as_any().unwrap().downcast_ref::<NativeFile>();
                    for _ in 0..500 {
                        file.seek(0, 1).unwrap();
                        let (kept, host) = native.unwrap().file.lock().unwrap().both();
                        assert!(kept.is_none_or(|at| at == host), "{kept:?} {host}");
                    }
                });
            }
        });
        agrees(&file, "all of them");
    }
    /// The flags `F_SETFL` changes, each alone, all and none, on a file
    /// opened with the access mode 3 in every way there is: the guest's
    /// change, `O_ASYNC` apart, which no regular file keeps, and the host's
    /// file, whatever flags that way gave it, stays as it is.
    #[test]
    fn flags_of_a_file_opened_with_mode_3_stay_the_guests() {
        const APPEND: u32 = 0o2000;
        const ASYNC: u32 = 0o20000;
        const KEPT: u32 = APPEND | 0o4000 | 0o40000 | 0o1000000;
        let x = Fixture::new();
        let fs = x.fs();
        fs.open(b"f", 66, 0o600).unwrap();
        #[allow(unused_mut)]
        let mut ways = vec![
            ("plain", fs.open(b"f", 3, 0).unwrap()),
            ("appending", fs.open(b"f", 3 | APPEND, 0).unwrap()),
            ("emptied", fs.open(b"f", 3 | 512, 0).unwrap()),
            (
                "emptied, appending",
                fs.open(b"f", 3 | 512 | APPEND, 0).unwrap(),
            ),
            ("made", fs.open(b"n", 3 | 64 | APPEND, 0o600).unwrap()),
        ];
        // Unless root made it, this process may not open it to read again.
        #[cfg(unix)]
        ways.push((
            "made unreadable",
            fs.open(b"u", 3 | 64 | APPEND, 0o200).unwrap(),
        ));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        ways.push((
            "unnamed",
            fs.tmpfile(b".", 0o20200000 | 3 | APPEND, 0o600.into())
                .unwrap(),
        ));
        #[cfg(target_os = "linux")]
        for (what, flags) in [("again", 3), ("again, appending", 3 | APPEND)] {
            ways.push((what, ways[0].1.reopen(flags).unwrap()));
        }
        for (what, file) in ways {
            #[cfg(unix)]
            let host = || {
                let file = file.as_any().unwrap().downcast_ref::<NativeFile>().unwrap();
                rustix::fs::fcntl_getfl(file.file.lock().unwrap().still()).unwrap()
            };
            #[cfg(unix)]
            let before = host();
            let fixed = file.flags() & !KEPT;
            for asked in [APPEND, 0o4000, 0o40000, 0o1000000, ASYNC, KEPT, 0] {
                for flags in [asked, asked | APPEND] {
                    assert_eq!(file.set_flags(flags), Ok(()), "{what} {flags:o}");
                    assert_eq!(file.flags(), fixed | flags & KEPT, "{what} {flags:o}");
                    #[cfg(unix)]
                    assert_eq!(host(), before, "{what} {flags:o}");
                }
            }
        }
    }

    /// The handle that empties a file is of the file that was opened, though
    /// it was renamed since and another has its name.
    #[cfg(windows)]
    #[test]
    fn another_handle_to_write_is_of_the_same_file() {
        let x = Fixture::new();
        let root = x.base.join("root");
        std::fs::write(root.join("f"), b"bytes").unwrap();
        let mut o = std::fs::OpenOptions::new();
        let file = o.append(true).open(root.join("f")).unwrap();
        std::fs::rename(root.join("f"), root.join("moved")).unwrap();
        std::fs::write(root.join("f"), b"other").unwrap();
        another_to_write(&file).unwrap().set_len(0).unwrap();
        assert_eq!(std::fs::read(root.join("moved")).unwrap(), b"");
        assert_eq!(std::fs::read(root.join("f")).unwrap(), b"other");
    }
    /// `O_TRUNC | O_APPEND` empties the file, new or not, and the writes
    /// then go to its end; `O_EXCL` empties none that is there. `O_APPEND`
    /// alone asks for no permission to write.
    #[test]
    fn an_open_that_empties_the_file_appends_to_it() {
        const TRUNC_APPEND: u32 = 0o3000;
        let x = Fixture::new();
        let (fs, root) = (x.fs(), x.base.join("root"));
        for access in 0..3 {
            for (make, name) in [(0, "f"), (64, "f"), (64, "n"), (192, "x")] {
                let what = format!("{access} {make} {name}");
                if name == "f" {
                    std::fs::write(root.join("f"), b"bytes").unwrap();
                } else {
                    let _ = std::fs::remove_file(root.join(name));
                }
                let file = fs
                    .open(name.as_bytes(), access | make | TRUNC_APPEND, 0o600)
                    .unwrap();
                assert_eq!(std::fs::read(root.join(name)).unwrap(), b"", "{what}");
                assert_eq!(file.flags() & 0o2003, access | 0o2000, "{what}");
                if access != 0 {
                    assert_eq!(file.write(b"ab"), Ok(2), "{what}");
                    assert_eq!(file.seek(0, 0), Ok(0), "{what}");
                    assert_eq!(file.write(b"c"), Ok(1), "{what}");
                    assert_eq!(std::fs::read(root.join(name)).unwrap(), b"abc", "{what}");
                }
            }
            std::fs::write(root.join("f"), b"bytes").unwrap();
            let there = fs.open(b"f", access | 192 | TRUNC_APPEND, 0o600);
            assert_eq!(there.err(), Some(Errno::EEXIST));
            assert_eq!(std::fs::read(root.join("f")).unwrap(), b"bytes");
        }
        let mut permissions = std::fs::metadata(root.join("f")).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(root.join("f"), permissions.clone()).unwrap();
        let file = fs.open(b"f", 0o2000, 0).unwrap();
        let mut bytes = [0; 5];
        assert_eq!(file.read(&mut bytes), Ok(5));
        drop(file);
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(root.join("f"), permissions).unwrap();
    }
    /// `O_DIRECTORY | O_TRUNC` of a file is refused and leaves its bytes.
    #[test]
    fn an_open_of_a_directory_empties_no_file() {
        const DIRECTORY: u32 = 0o200000;
        let x = Fixture::new();
        let (fs, root) = (x.fs(), x.base.join("root"));
        std::fs::write(root.join("f"), b"bytes").unwrap();
        std::fs::create_dir(root.join("empty")).unwrap();
        for access in 0..4 {
            for more in [0, 0o2000, 0o400000] {
                let flags = access | more | DIRECTORY | 0o1000;
                let opened = fs.open(b"f", flags, 0).map(|_| ());
                assert_eq!(opened, Err(Errno::ENOTDIR), "{flags:o}");
                assert_eq!(
                    std::fs::read(root.join("f")).unwrap(),
                    b"bytes",
                    "{flags:o}"
                );
                let opened = fs.open(b"empty", flags, 0).map(|_| ());
                assert_eq!(opened, Err(Errno::EISDIR), "{flags:o}");
            }
            #[cfg(target_os = "linux")]
            {
                let held = fs.open(b"f", 0, 0).unwrap();
                let opened = held.reopen(access | DIRECTORY | 0o1000).map(|_| ());
                assert_eq!(opened, Err(Errno::ENOTDIR), "{access}");
                assert_eq!(std::fs::read(root.join("f")).unwrap(), b"bytes", "{access}");
            }
        }
        fs.open(b"empty", DIRECTORY, 0).unwrap();
    }
    /// The host's file of an open with the access mode 3 is open only to
    /// read, so that the host can run it, after all such an open does to it.
    #[cfg(unix)]
    #[test]
    fn a_file_opened_with_mode_3_is_open_to_read_on_the_host() {
        use std::os::unix::fs::PermissionsExt;
        const TMPFILE: u32 = 0o20200000;
        let root = std::env::temp_dir().join(format!("paludarium-mode-3-{}", std::process::id()));
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::write(root.join("f"), b"bytes").unwrap();
        let fs = NativeFs::new(&root).unwrap();
        let to_read = |file: &Arc<dyn FileHandle>, what: &str| {
            assert_eq!(file.flags() & 3, 3, "{what}");
            let file = file.as_any().unwrap().downcast_ref::<NativeFile>().unwrap();
            let host = rustix::fs::fcntl_getfl(file.file.lock().unwrap().still()).unwrap();
            assert_eq!(host.bits() & 3, 0, "{what}");
        };
        let plain = fs.open(b"f", 3, 0).unwrap();
        to_read(&plain, "plain");
        to_read(&fs.open(b"f", 3 | 1024, 0).unwrap(), "appending");
        to_read(&fs.open(b"new", 3 | 64 | 128, 0o600).unwrap(), "new");
        assert!(root.join("new").exists());
        assert_eq!(
            fs.open(b"new", 3 | 64 | 128, 0o600).err(),
            Some(Errno::EEXIST)
        );
        #[cfg(target_os = "linux")]
        {
            to_read(&plain.reopen(3).unwrap(), "again");
            to_read(&plain.reopen(3 | 1024).unwrap(), "again, appending");
            // One this process may only write is refused before it is emptied.
            std::fs::write(root.join("w"), b"bytes").unwrap();
            let held = fs.open(b"w", 1, 0).unwrap();
            std::fs::set_permissions(root.join("w"), PermissionsExt::from_mode(0o200)).unwrap();
            let readable = std::fs::File::open(root.join("w")).is_ok();
            assert_eq!(held.reopen(3 | 512).is_ok(), readable);
            let len = std::fs::metadata(root.join("w")).unwrap().len();
            assert_eq!(len, if readable { 0 } else { 5 });
            to_read(
                &fs.tmpfile(b"dir", TMPFILE | 3, 0o600.into()).unwrap(),
                "unnamed",
            );
        }
        let _ = TMPFILE;
        to_read(&fs.open(b"f", 3 | 512, 0).unwrap(), "emptied");
        assert_eq!(std::fs::metadata(root.join("f")).unwrap().len(), 0);
        // One the host lets nobody but root write is not opened by others.
        std::fs::set_permissions(root.join("f"), PermissionsExt::from_mode(0o444)).unwrap();
        let writable = std::fs::OpenOptions::new().write(true).open(root.join("f"));
        assert_eq!(fs.open(b"f", 3, 0).is_ok(), writable.is_ok());
        std::fs::remove_dir_all(&root).unwrap();
    }
    /// Removing the last name of a file `O_TMPFILE` made, which it may not
    /// take again, waits for a `link_file` that has found it named, as
    /// Linux does both under the inode's lock: the file is never named
    /// after it lost its last name.
    #[cfg(target_os = "macos")]
    #[test]
    fn removing_the_last_name_waits_for_a_link_that_found_it_named() {
        use std::sync::atomic::AtomicBool;
        const TMPFILE: u32 = 0o20200000;
        let base = std::env::temp_dir().join(format!(
            "paludarium-tmpfile-race-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(base.join("root/dir")).unwrap();
        let fs = Arc::new(NativeFs::new(&base.join("root")).unwrap());
        let file = fs.tmpfile(b"dir", TMPFILE | 2, 0o600.into()).unwrap();
        fs.link_file(&*file, b"dir/a").unwrap();
        let (checked, start) = std::sync::mpsc::channel();
        let removed = Arc::new(AtomicBool::new(false));
        let remover = {
            let (fs, removed) = (Arc::clone(&fs), Arc::clone(&removed));
            std::thread::spawn(move || {
                start.recv().unwrap();
                fs.unlink(b"dir/a", false).unwrap();
                removed.store(true, Ordering::SeqCst);
            })
        };
        let removed_meanwhile = Arc::new(AtomicBool::new(false));
        AFTER_CHECK.with(|hook| {
            let (removed, meanwhile) = (Arc::clone(&removed), Arc::clone(&removed_meanwhile));
            *hook.borrow_mut() = Some(Box::new(move || {
                checked.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(200));
                meanwhile.store(removed.load(Ordering::SeqCst), Ordering::SeqCst);
            }));
        });
        assert_eq!(fs.link_file(&*file, b"dir/b"), Ok(()));
        AFTER_CHECK.with(|hook| hook.borrow_mut().take());
        remover.join().unwrap();
        assert!(!removed_meanwhile.load(Ordering::SeqCst));
        assert_eq!(file.stat().unwrap().links, 1);
        drop(file);
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn a_host_file_names_its_file_system_as_statfs_does() {
        let base = std::env::temp_dir().join(format!(
            "paludarium-dontcache-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("f"), b"x").unwrap();
        let fs = NativeFs::new(&base).unwrap();
        let kind = fs.open(b"f", 0, 0).unwrap().file_system();
        let expected = fs.statfs(b"f").unwrap().kind;
        assert_eq!(kind, Some(expected));
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn mtime_system_time_before_epoch() {
        for ns in [1, 99, 100, 101, 500_000_000, 1_000_000_000] {
            let represented_ns = if cfg!(windows) { ns / 100 * 100 } else { ns };
            assert_eq!(
                mtime_ns(std::time::UNIX_EPOCH - std::time::Duration::from_nanos(ns)),
                Ok(-i128::from(represented_ns))
            );
        }
    }
    #[test]
    fn mtime_system_time_epoch_positive_range() {
        for ns in [0, 1, 99, 100, 101, 1_500_000_000, u64::MAX] {
            let represented_ns = if cfg!(windows) { ns / 100 * 100 } else { ns };
            assert_eq!(
                mtime_ns(std::time::UNIX_EPOCH + std::time::Duration::from_nanos(ns)),
                Ok(i128::from(represented_ns))
            );
        }
    }
    /// A link opened as a path stays the link itself: its inode and its
    /// count of links read the same through it after a rename, and after
    /// an unlink.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_link_opened_as_a_path_is_the_link_itself_wherever_it_goes() {
        let base = std::env::temp_dir().join(format!(
            "paludarium-link-path-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(base.join("root/dir")).unwrap();
        let fs = NativeFs::new(&base.join("root")).unwrap();
        fs.symlink(b"target", b"dir/l").unwrap();
        let link = fs.open(b"dir/l", 0o10000000 | 131072, 0).unwrap();
        let held = link.stat().unwrap();
        assert_eq!(held.mode & 0o170000, 0o120000);
        assert_eq!(held.links, 1);
        fs.rename(b"dir/l", b"moved").unwrap();
        assert_eq!(link.stat().unwrap().inode, held.inode);
        fs.unlink(b"moved", false).unwrap();
        let now = link.stat().unwrap();
        assert_eq!((now.inode, now.links), (held.inode, 0));
        let _ = std::fs::remove_dir_all(&base);
    }
    /// The times set through a link opened as a path are the link's own, and
    /// one not given stays.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_link_opened_as_a_path_takes_times() {
        let base = std::env::temp_dir().join(format!(
            "paludarium-link-times-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&base).unwrap();
        let fs = NativeFs::new(&base).unwrap();
        fs.open(b"target", 64 | 1, 0o644).unwrap();
        fs.symlink(b"target", b"l").unwrap();
        let target = fs.metadata(b"target", false).unwrap().mtime_ns;
        let link = fs.open(b"l", 0o10000000 | 131072, 0).unwrap();
        for (given, now) in [(Some(8_000_000_009), 8_000_000_009), (None, 8_000_000_009)] {
            link.set_times(Some(7_000_000_000), given).unwrap();
            assert_eq!(fs.metadata(b"l", false).unwrap().mtime_ns, now);
        }
        assert_eq!(fs.metadata(b"target", false).unwrap().mtime_ns, target);
        let _ = std::fs::remove_dir_all(&base);
    }
    /// `O_TMPFILE` in a host directory: a file with no name, in no listing,
    /// that `link_file` names as Linux's `linkat` does, once more after
    /// that, never again once it has no name left, and never when made with
    /// `O_EXCL`; nothing of it stays in the directory after its last close.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn an_unnamed_file_in_a_host_directory_takes_names_with_link_file() {
        const TMPFILE: u32 = 0o20200000;
        let base = std::env::temp_dir().join(format!(
            "paludarium-tmpfile-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(base.join("root/dir")).unwrap();
        let fs = NativeFs::new(&base.join("root")).unwrap();
        let names = |fs: &NativeFs| -> Vec<Vec<u8>> {
            let mut names: Vec<_> = fs
                .read_dir(b"dir")
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect();
            names.sort();
            names
        };
        let file = fs.tmpfile(b"dir", TMPFILE | 2, 0o640.into()).unwrap();
        let made = file.stat().unwrap();
        assert_eq!((made.mode, made.links), (0o100640, 0));
        assert!(names(&fs).is_empty());
        assert_eq!(file.write(b"data"), Ok(4));
        fs.link_file(&*file, b"dir/a").unwrap();
        assert_eq!(fs.metadata(b"dir/a", true).unwrap().links, 1);
        assert_eq!(file.stat().unwrap().links, 1);
        fs.link_file(&*file, b"dir/b").unwrap();
        assert_eq!(fs.link_file(&*file, b"dir/a"), Err(Errno::EEXIST));
        assert_eq!(file.stat().unwrap().links, 2);
        assert_eq!(names(&fs), [b"a".to_vec(), b"b".to_vec()]);
        let mut read = [0; 4];
        assert_eq!(fs.open(b"dir/b", 0, 0).unwrap().read(&mut read), Ok(4));
        assert_eq!(&read, b"data");
        fs.unlink(b"dir/a", false).unwrap();
        fs.unlink(b"dir/b", false).unwrap();
        assert_eq!(file.stat().unwrap().links, 0);
        assert_eq!(fs.link_file(&*file, b"dir/c"), Err(Errno::ENOENT));
        let excl = fs
            .tmpfile(b"dir", TMPFILE | 2 | 0o200, 0o600.into())
            .unwrap();
        assert_eq!(fs.link_file(&*excl, b"dir/d"), Err(Errno::ENOENT));
        assert!(names(&fs).is_empty());
        // The names a macOS host gives them stay out of the guest's reach.
        #[cfg(target_os = "macos")]
        for entry in std::fs::read_dir(base.join("root/dir")).unwrap() {
            let name = entry.unwrap().file_name();
            let name = format!("dir/{}", name.to_str().unwrap());
            assert_eq!(fs.metadata(name.as_bytes(), false), Err(Errno::ENOENT));
            assert_eq!(fs.open(name.as_bytes(), 0, 0).err(), Some(Errno::ENOENT));
        }
        drop((file, excl));
        assert_eq!(std::fs::read_dir(base.join("root/dir")).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn make_fifo_makes_a_fifo_node_on_linux_hosts() {
        let base = std::env::temp_dir().join(format!(
            "paludarium-fifo-node-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(base.join("root/dir")).unwrap();
        let fs = NativeFs::new(&base.join("root")).unwrap();
        let made = fs.make_fifo(b"dir/f", 0o640.into());
        if cfg!(any(target_os = "linux", target_os = "android")) {
            assert_eq!(made.unwrap().mode, 0o010640);
            assert_eq!(fs.metadata(b"dir/f", false).unwrap().mode, 0o010640);
            assert_eq!(fs.make_fifo(b"dir/f", 0o640.into()), Err(Errno::EEXIST));
            assert_eq!(fs.make_fifo(b"missing/f", 0o640.into()), Err(Errno::ENOENT));
            assert!(fs.make_fifo(b"../outside", 0o640.into()).is_err());
            assert!(!base.join("outside").exists());
        } else {
            assert_eq!(made, Err(Errno::EPERM));
        }
        let _ = std::fs::remove_dir_all(&base);
    }
    /// A symbolic link is a file to `unlink`, `rmdir` and `rename`, also one
    /// to a directory, which Windows makes a directory of its own kind.
    #[test]
    fn a_link_to_a_directory_is_removed_and_renamed_as_a_file() {
        let base = std::env::temp_dir().join(format!(
            "paludarium-directory-link-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(base.join("dir/in")).unwrap();
        std::fs::create_dir_all(base.join("empty")).unwrap();
        std::fs::write(base.join("file"), b"file").unwrap();
        let fs = NativeFs::new(&base).unwrap();
        let mut rows = Vec::new();
        for target in ["dir", "empty", "file", "none"] {
            fs.symlink(target.as_bytes(), b"link").unwrap();
            rows.push((target, "rmdir", fs.unlink(b"link", true)));
            rows.push((target, "there", fs.metadata(b"link", false).map(drop)));
            let _ = fs.symlink(target.as_bytes(), b"link");
            rows.push((target, "unlink", fs.unlink(b"link", false)));
            rows.push((target, "gone", fs.metadata(b"link", false).map(drop)));
            let _ = fs.symlink(target.as_bytes(), b"link");
            // The link over a file, a file over the link, and one over another.
            std::fs::write(base.join("old"), b"old").unwrap();
            rows.push((target, "link over file", fs.rename(b"link", b"old")));
            let text = fs
                .readlink(b"old")
                .map(|text| assert_eq!(text, target.as_bytes()));
            rows.push((target, "its text", text));
            let _ = fs.symlink(target.as_bytes(), b"link");
            std::fs::write(base.join("new"), b"new").unwrap();
            rows.push((target, "file over link", fs.rename(b"new", b"link")));
            let whole = std::fs::read(base.join("link")).map(|read| read == b"new");
            rows.push((
                target,
                "its bytes",
                whole.map_err(|_| Errno::EIO).map(|same| assert!(same)),
            ));
            for name in ["link", "old", "new"] {
                let at = base.join(name);
                let _ = std::fs::remove_file(&at).or_else(|_| std::fs::remove_dir(&at));
            }
            fs.symlink(target.as_bytes(), b"link").unwrap();
            fs.symlink(b"dir", b"other").unwrap();
            rows.push((target, "link over link", fs.rename(b"link", b"other")));
            for name in ["link", "other"] {
                let at = base.join(name);
                let _ = std::fs::remove_file(&at).or_else(|_| std::fs::remove_dir(&at));
            }
        }
        // What the links lead to stays, and a directory is still one.
        for (name, directory, error) in [
            ("dir", false, Errno::EISDIR),
            ("dir", true, Errno(39)), // ENOTEMPTY
            ("file", true, Errno::ENOTDIR),
        ] {
            assert_eq!(fs.unlink(name.as_bytes(), directory), Err(error), "{name}");
        }
        assert!(base.join("empty").is_dir());
        rows.retain(|&(_, way, ref result)| {
            let expected = match way {
                "rmdir" => Err(Errno::ENOTDIR),
                "gone" => Err(Errno::ENOENT),
                _ => Ok(()),
            };
            *result != expected
        });
        assert_eq!(rows, []);
        drop(fs);
        std::fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn make_socket_makes_a_socket_node_on_linux_hosts() {
        let base = std::env::temp_dir().join(format!(
            "paludarium-socket-node-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(base.join("root/dir")).unwrap();
        let fs = NativeFs::new(&base.join("root")).unwrap();
        let made = fs.make_socket(b"dir/s", 0o751.into());
        if cfg!(any(target_os = "linux", target_os = "android")) {
            // The bits as given, whatever the host's umask.
            assert_eq!(made.unwrap().mode, 0o140751);
            assert_eq!(fs.metadata(b"dir/s", false).unwrap().mode, 0o140751);
            assert_eq!(fs.make_socket(b"dir/s", 0o751.into()), Err(Errno::EEXIST));
            assert_eq!(
                fs.make_socket(b"missing/s", 0o751.into()),
                Err(Errno::ENOENT)
            );
            // A path out of the mount stays out of reach.
            assert!(fs.make_socket(b"../outside", 0o751.into()).is_err());
            assert!(!base.join("outside").exists());
        } else {
            assert_eq!(made, Err(Errno::EPERM));
        }
        // Windows keeps the mounted directory open while its handle lives.
        drop(fs);
        std::fs::remove_dir_all(base).unwrap();
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    // Fixture-only policy: open descendants can temporarily deny a Windows
    // parent-directory rename (independently verified by the test below).
    // Never change NativeFs error mapping or retry permission errors elsewhere.
    fn retry_fixture_exchange(
        name: &str,
        directory_rename: bool,
        deadline: std::time::Instant,
        conflicts: &AtomicU64,
        mut operation: impl FnMut() -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        loop {
            match operation() {
                Ok(()) => return Ok(()),
                Err(error)
                    if error.raw_os_error() == Some(32)
                        || (directory_rename && error.raw_os_error() == Some(5)) =>
                {
                    conflicts.fetch_add(1, Ordering::Relaxed);
                    if std::time::Instant::now() >= deadline {
                        return Err(error);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(error) => {
                    eprintln!(
                        "FILES_WINDOWS_EXCHANGE operation={name} os_error={:?} error={error}",
                        error.raw_os_error()
                    );
                    return Err(error);
                }
            }
        }
    }

    #[test]
    fn fixture_directory_rename_retries_transient_handle_denial() {
        for code in [5, 32] {
            let conflicts = AtomicU64::new(0);
            let mut calls = 0;
            retry_fixture_exchange(
                "directory-rename",
                true,
                std::time::Instant::now() + std::time::Duration::from_secs(1),
                &conflicts,
                || {
                    calls += 1;
                    if calls == 1 {
                        Err(std::io::Error::from_raw_os_error(code))
                    } else {
                        Ok(())
                    }
                },
            )
            .unwrap();
            assert_eq!(calls, 2);
            assert_eq!(conflicts.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn fixture_persistent_directory_permission_is_deadline_failure() {
        let conflicts = AtomicU64::new(0);
        let mut calls = 0;
        let error = retry_fixture_exchange(
            "directory-rename",
            true,
            std::time::Instant::now(),
            &conflicts,
            || {
                calls += 1;
                Err(std::io::Error::from_raw_os_error(5))
            },
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(5));
        assert_eq!(calls, 1);
    }

    #[test]
    fn fixture_nonrename_permission_is_not_retried() {
        let conflicts = AtomicU64::new(0);
        let mut calls = 0;
        let error = retry_fixture_exchange(
            "remove-symlink",
            false,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            &conflicts,
            || {
                calls += 1;
                Err(std::io::Error::from_raw_os_error(5))
            },
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(5));
        assert_eq!(calls, 1);
        assert_eq!(conflicts.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn fixture_unrelated_errors_propagate_unchanged() {
        let conflicts = AtomicU64::new(0);
        let error = retry_fixture_exchange(
            "directory-rename",
            true,
            std::time::Instant::now() + std::time::Duration::from_secs(1),
            &conflicts,
            || Err(std::io::Error::from_raw_os_error(13)),
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(13));
        assert_eq!(conflicts.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn seek_data_and_hole_ask_the_host() {
        const ENXIO: Errno = Errno(6);
        let fixture = Fixture::new();
        let f = fixture.fs().open(b"sparse", 66, 0o644).unwrap();
        let (size, at) = (1u64 << 20, 1u64 << 19);
        f.truncate(size).unwrap();
        assert_eq!(f.write_at(at, b"x"), Ok(1));
        for (offset, whence) in [(-1, 3), (-1, 4), (size as i64, 3), (size as i64, 4)] {
            assert_eq!(f.seek(offset, whence), Err(ENXIO), "{offset} {whence}");
        }
        // A host file system with holes finds the written block; one without
        // them has only data, up to the end.
        let found = (f.seek(0, 3).unwrap(), f.seek(0, 4).unwrap());
        let sparse = found == (at, 0);
        assert!(sparse || found == (0, size), "{found:?}");
        let hole = f.seek(at as i64, 4).unwrap();
        assert!(hole > at && hole <= size, "{hole}");
        assert_eq!(f.seek(0, 1), Ok(hole));
        let blocks = f.stat().unwrap().blocks;
        if cfg!(unix) {
            let blocks = blocks.unwrap();
            assert!(blocks > 0);
            if sparse {
                assert!(blocks * 512 < size, "{blocks}");
            }
        } else {
            assert_eq!(blocks, None);
        }
    }

    struct Fixture {
        base: PathBuf,
        fs: Option<NativeFs>,
    }
    impl Fixture {
        fn new() -> Self {
            let base = std::env::temp_dir().join(format!(
                "paludarium-files-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(base.join("root")).unwrap();
            std::fs::write(base.join("sentinel"), b"outside").unwrap();
            let fs = NativeFs::new(&base.join("root")).unwrap();
            Self { base, fs: Some(fs) }
        }
        fn fs(&self) -> &NativeFs {
            self.fs.as_ref().unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(self.fs.take());
            std::fs::remove_dir_all(&self.base).unwrap();
        }
    }
    #[test]
    fn native_io() {
        let x = Fixture::new();
        let f = x.fs().open(b"a", 66, 0o600).unwrap();
        assert_eq!(f.write(b"abc"), Ok(3));
        f.seek(0, 0).unwrap();
        let mut b = [0; 3];
        assert_eq!(f.read(&mut b), Ok(3));
        assert_eq!(&b, b"abc");
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn mtime_retained_file_and_path_stat_pre_epoch() {
        let x = Fixture::new();
        let handle = x.fs().open(b"mtime", 66, 0o600).unwrap();
        let file = std::fs::File::open(x.base.join("root/mtime")).unwrap();
        for ns in [1, 500_000_000, 1_000_000_000] {
            file.set_times(
                std::fs::FileTimes::new()
                    .set_modified(std::time::UNIX_EPOCH - std::time::Duration::from_nanos(ns)),
            )
            .unwrap();
            assert_eq!(handle.stat().unwrap().mtime_ns, -i128::from(ns));
            assert_eq!(
                x.fs().metadata(b"mtime", true).unwrap().mtime_ns,
                -i128::from(ns)
            );
        }
    }
    #[test]
    fn zero_range_writes_in_place_and_keeps_the_position() {
        let x = Fixture::new();
        let f = x.fs().open(b"a", 66, 0o600).unwrap();
        assert_eq!(f.write(b"abcdef"), Ok(6));
        assert_eq!(f.zero_range(1, 2), Ok(()));
        assert_eq!(f.zero_range(5, 100), Ok(())); // cut at the end
        assert_eq!(f.zero_range(9, 1), Ok(())); // past the end: nothing
        assert_eq!(std::fs::read(x.base.join("root/a")).unwrap(), b"a\0\0de\0");
        assert_eq!((f.seek(0, 1), f.stat().unwrap().size), (Ok(6), 6));
        let read_only = x.fs().open(b"a", 0, 0).unwrap();
        assert_eq!(read_only.zero_range(0, 1), Err(Errno::EBADF));
        // A host that cannot turn O_APPEND off for the writes refuses.
        #[cfg(not(unix))]
        assert_eq!(
            x.fs().open(b"a", 1025, 0).unwrap().zero_range(0, 1),
            Err(Errno(95))
        );
    }
    #[cfg(unix)]
    #[test]
    fn write_at_unappended_writes_at_the_offset_and_keeps_appending() {
        let x = Fixture::new();
        let f = x.fs().open(b"a", 1090, 0o600).unwrap();
        assert_eq!(f.write(b"abc"), Ok(3));
        assert_eq!(f.write_at_unappended(1, b"XY"), Ok(2));
        assert_eq!(f.write_at_unappended(5, b"!"), Ok(1)); // grows the file
        assert_eq!(std::fs::read(x.base.join("root/a")).unwrap(), b"aXY\0\0!");
        assert_eq!(f.seek(0, 1), Ok(3));
        // The handle still appends afterwards, at a position or an offset.
        assert_eq!(f.write(b"?"), Ok(1));
        assert_eq!(f.write_at(0, b"#"), Ok(1));
        assert_eq!(std::fs::read(x.base.join("root/a")).unwrap(), b"aXY\0\0!?#");
        let read_only = x.fs().open(b"a", 0, 0).unwrap();
        assert_eq!(read_only.write_at_unappended(0, b"x"), Err(Errno::EBADF));
    }
    #[cfg(unix)]
    #[test]
    fn zero_range_writes_in_place_even_when_appending() {
        let x = Fixture::new();
        let f = x.fs().open(b"a", 66, 0o600).unwrap();
        assert_eq!(f.write(b"abcdef"), Ok(6));
        let appending = x.fs().open(b"a", 1025, 0).unwrap();
        assert_eq!(appending.zero_range(1, 2), Ok(()));
        assert_eq!(appending.zero_range(5, 100), Ok(())); // cut at the end
        assert_eq!(appending.zero_range(9, 1), Ok(()));
        assert_eq!(std::fs::read(x.base.join("root/a")).unwrap(), b"a\0\0de\0");
        // The handle still appends afterwards.
        assert_eq!(appending.write(b"!"), Ok(1));
        assert_eq!(std::fs::read(x.base.join("root/a")).unwrap(), b"a\0\0de\0!");
        let read_only = x.fs().open(b"a", 0, 0).unwrap();
        assert_eq!(read_only.zero_range(0, 1), Err(Errno::EBADF));
    }
    /// `F_SETFL` with Linux's flag values, as Go's `os.OpenFile` sets and
    /// clears `O_NONBLOCK` on every file it opens: `O_APPEND` stays, and the
    /// writes still go to the end.
    #[cfg(unix)]
    #[test]
    fn set_flags_keeps_appending_with_the_guest_flag_values() {
        const O_LARGEFILE: u32 = 0o100000;
        let x = Fixture::new();
        let f = x.fs().open(b"a", 66, 0o600).unwrap();
        assert_eq!(f.write(b"abc"), Ok(3));
        let appending = x.fs().open(b"a", 1025, 0).unwrap();
        assert_eq!(appending.set_flags(1025 | 2048 | O_LARGEFILE), Ok(()));
        assert_eq!(appending.set_flags(1025 | O_LARGEFILE), Ok(()));
        assert_eq!(appending.flags() & 3075, 1025);
        assert_eq!(appending.write(b"!"), Ok(1));
        assert_eq!(std::fs::read(x.base.join("root/a")).unwrap(), b"abc!");
        // Turned off, the next write goes to the position again.
        assert_eq!(appending.set_flags(1), Ok(()));
        assert_eq!(appending.seek(0, 0), Ok(0));
        assert_eq!(appending.write(b"A"), Ok(1));
        assert_eq!(std::fs::read(x.base.join("root/a")).unwrap(), b"Abc!");
    }
    #[test]
    fn write_back_writes_in_place_within_the_file() {
        let x = Fixture::new();
        let f = x.fs().open(b"a", 66, 0o600).unwrap();
        assert_eq!(f.write(b"abcdef"), Ok(6));
        assert_eq!(f.write_back(1, b"XY"), Ok(()));
        assert_eq!(f.write_back(4, b"0123"), Ok(())); // cut at the end
        assert_eq!(f.write_back(9, b"!"), Ok(())); // past the end: nothing
        assert_eq!(std::fs::read(x.base.join("root/a")).unwrap(), b"aXYd01");
        assert_eq!((f.seek(0, 1), f.stat().unwrap().size), (Ok(6), 6));
        let read_only = x.fs().open(b"a", 0, 0).unwrap();
        assert_eq!(read_only.write_back(0, b"z"), Err(Errno::EBADF));
        #[cfg(unix)]
        {
            let appending = x.fs().open(b"a", 1025, 0).unwrap();
            assert_eq!(appending.write_back(0, b"A"), Ok(()));
            assert_eq!(appending.write(b"!"), Ok(1));
            assert_eq!(std::fs::read(x.base.join("root/a")).unwrap(), b"AXYd01!");
        }
    }
    #[test]
    fn native_links() {
        let x = Fixture::new();
        let file = x.fs().open(b"a", 66, 0o600).unwrap();
        x.fs().link(b"a", b"b").unwrap();
        assert_eq!(x.fs().metadata(b"a", true).unwrap().links, 2);
        assert_eq!(file.stat().unwrap().links, 2);
        x.fs().unlink(b"a", false).unwrap();
        assert_eq!(x.fs().metadata(b"b", true).unwrap().links, 1);
        assert_eq!(file.stat().unwrap().links, 1);
    }
    #[test]
    fn owners_last_for_the_run_and_hold_for_every_name() {
        let x = Fixture::new();
        let ids = |p: &[u8]| {
            let s = x.fs().metadata(p, false).unwrap();
            (s.uid, s.gid)
        };
        let file = x.fs().open(b"a", 66, 0o600).unwrap();
        assert_eq!(ids(b"a"), (0, 0));
        x.fs().set_owner(b"a", true, Some(1000), None).unwrap();
        assert_eq!((ids(b"a"), file.stat().unwrap().uid), ((1000, 0), 1000));
        file.set_owner(None, Some(50)).unwrap();
        x.fs().link(b"a", b"b").unwrap();
        assert_eq!(ids(b"b"), (1000, 50));
        // A symbolic link has an owner of its own.
        x.fs().symlink(b"a", b"l").unwrap();
        x.fs().set_owner(b"l", false, Some(7), Some(8)).unwrap();
        assert_eq!((ids(b"l"), ids(b"a")), ((7, 8), (1000, 50)));
        // A file made again under a name starts as root's.
        x.fs().mkdir(b"d", 0o755).unwrap();
        x.fs().open(b"d/f", 66, 0o600).unwrap();
        x.fs().set_owner(b"d/f", true, Some(3), Some(4)).unwrap();
        x.fs().unlink(b"d/f", false).unwrap();
        x.fs().open(b"d/f", 66, 0o600).unwrap();
        assert_eq!(ids(b"d/f"), (0, 0));
        // A file made in a set-group-ID directory takes its group. Windows
        // keeps no set-group-ID bit.
        if cfg!(unix) {
            x.fs().set_owner(b"d", true, None, Some(60)).unwrap();
            x.fs().set_mode(b"d", 0o2775).unwrap();
            x.fs().open(b"d/g", 66, 0o600).unwrap();
            x.fs().mkdir(b"d/e", 0o755).unwrap();
            assert_eq!((ids(b"d/g"), ids(b"d/e")), ((0, 60), (0, 60)));
            // O_CREAT through a dangling symbolic link makes its target.
            x.fs().symlink(b"h", b"d/dl").unwrap();
            x.fs().open(b"d/dl", 66, 0o600).unwrap();
            assert_eq!(ids(b"d/h"), (0, 60));
        }
        drop(file);
    }
    /// `call`, with `then` run where `hook` is.
    #[cfg(unix)]
    fn hooked<T>(
        hook: &'static std::thread::LocalKey<Hook>,
        then: impl FnMut() + 'static,
        call: impl FnOnce() -> T,
    ) -> T {
        hook.with(|hook| *hook.borrow_mut() = Some(Box::new(then)));
        let out = call();
        hook.with(|hook| hook.borrow_mut().take());
        out
    }
    #[cfg(unix)]
    const LONG: std::time::Duration = std::time::Duration::from_secs(5);
    #[cfg(unix)]
    const SHORT: std::time::Duration = std::time::Duration::from_millis(100);
    /// Whether `call` ends on a thread of its own, within [`LONG`].
    #[cfg(unix)]
    fn ends(call: impl FnOnce() + Send + 'static) -> bool {
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            call();
            let _ = done.send(());
        });
        wait.recv_timeout(LONG).is_ok()
    }
    /// The owner of a file goes with it, whatever other calls do with names.
    #[cfg(unix)]
    #[test]
    fn names_and_owners_go_together() {
        use super::files_tests::{AFTER_MAKE, BEFORE_NAMING};
        const ROOTS: [&[u8]; 3] = [b"directory", b"link", b"file"];
        for roots in ROOTS {
            let x = Fixture::new();
            let mine = New {
                mode: 0o711,
                uid: 1000,
                gid: 1000,
            };
            if roots == b"directory" {
                x.fs().mkdir(b"roots", 0o755).unwrap();
            } else {
                x.fs().open(b"roots", 66, 0o600).unwrap();
            }
            std::thread::scope(|threads| {
                let (made, start) = std::sync::mpsc::channel();
                let (asks, asked) = std::sync::mpsc::channel();
                let fs = x.fs();
                threads.spawn(move || {
                    start.recv().unwrap();
                    let asks = move || asks.send(()).unwrap();
                    hooked(&BEFORE_NAMING, asks, || fs.rename(b"roots", b"new")).unwrap();
                });
                // The rename has come to the lock, and has time to go past it.
                let wait = move || {
                    made.send(()).unwrap();
                    asked.recv_timeout(LONG).unwrap();
                    std::thread::sleep(SHORT);
                };
                let out = hooked(&AFTER_MAKE, wait, || match roots {
                    b"directory" => x.fs().mkdir_as(b"new", mine),
                    b"link" => x.fs().symlink_as(b"to", b"new", mine),
                    _ => x.fs().open_as(b"new", 66, mine).map(drop),
                });
                assert_eq!(out, Ok(()));
            });
            let moved = x.fs().metadata(b"new", false).unwrap();
            assert_eq!((moved.uid, moved.gid), (0, 0), "{roots:?}");
        }
    }
    /// While a host makes a file, however long it takes, calls on the files of
    /// another device do not wait for it.
    #[cfg(unix)]
    #[test]
    fn a_file_being_made_holds_up_its_own_device_alone() {
        use super::files_tests::AFTER_MAKE;
        let x = Fixture::new();
        let devices = std::sync::Arc::new(NativeFs::new(Path::new("/dev")).unwrap());
        let of = |fs: &NativeFs, p: &[u8]| fs.key(p, true).unwrap().0;
        assert_ne!(of(x.fs(), b"."), of(&devices, b"null"));
        let looked = || {
            let (devices, ended) = (devices.clone(), Arc::new(Mutex::new(None)));
            let tell = ended.clone();
            let look = move || {
                let devices = devices.clone();
                *tell.lock().unwrap() = Some(ends(move || {
                    devices.metadata(b"null", true).unwrap();
                    // One that gives a name, which is there.
                    devices.mkdir(b"null", 0o700).unwrap_err();
                }));
            };
            (look, ended)
        };
        type Make = fn(&NativeFs) -> Result<(), Errno>;
        let ways: [(&str, Make); 3] = [
            ("mkdir", |fs| fs.mkdir(b"d", 0o700)),
            ("symlink", |fs| fs.symlink(b"to", b"l")),
            ("open", |fs| fs.open(b"f", 0o102, 0o600).map(drop)),
        ];
        for (way, make) in ways {
            let (look, ended) = looked();
            assert_eq!(hooked(&AFTER_MAKE, look, || make(x.fs())), Ok(()), "{way}");
            assert_eq!(*ended.lock().unwrap(), Some(true), "{way}");
        }
    }
    /// A link to an open file that waits for a long write to it holds up no
    /// call on other names.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_link_that_waits_for_its_file_holds_up_no_names() {
        let x = Fixture::new();
        // Not every file system has files without a name.
        let Ok(file) = x.fs().tmpfile(b"", 2, 0o600.into()) else {
            return;
        };
        // A second name is one that the file is asked for on every host.
        x.fs().link_file(&*file, b"first").unwrap();
        let native = file.as_any().unwrap().downcast_ref::<NativeFile>().unwrap();
        let writes = native.file.lock().unwrap();
        std::thread::scope(|threads| {
            let (starts, started) = std::sync::mpsc::channel();
            let (fs, linked) = (x.fs(), &file);
            let link = threads.spawn(move || {
                starts.send(()).unwrap();
                fs.link_file(&**linked, b"named")
            });
            started.recv().unwrap();
            std::thread::sleep(SHORT);
            let again = NativeFs::new(&x.base.join("root")).unwrap();
            let made = ends(move || again.mkdir(b"d", 0o700).unwrap());
            drop(writes);
            assert_eq!(link.join().unwrap(), Ok(()));
            assert!(made);
        });
    }
    /// The group that a file without a name takes is that of the directory it
    /// was made in, whatever has that one's name by then.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_file_without_a_name_takes_the_group_of_the_directory_it_is_in() {
        let x = Fixture::new();
        x.fs().mkdir(b"d", 0o755).unwrap();
        x.fs().set_owner(b"d", true, None, Some(60)).unwrap();
        x.fs().set_mode(b"d", 0o2775).unwrap();
        let root = x.base.join("root");
        let moves = move || {
            std::fs::rename(root.join("d"), root.join("gone")).unwrap();
            std::fs::create_dir(root.join("d")).unwrap();
        };
        let new = New {
            mode: 0o600,
            uid: 1000,
            gid: 1000,
        };
        let make = || x.fs().tmpfile(b"d", 2, new);
        let Ok(file) = hooked(&super::files_tests::AFTER_MAKE, moves, make) else {
            return;
        };
        let made = file.stat().unwrap();
        assert_eq!((made.uid, made.gid), (1000, 60));
    }
    /// An open that was to make a file and finds a FIFO made meanwhile waits
    /// for the other end of it with no lock held.
    #[cfg(unix)]
    #[test]
    fn an_open_that_waits_for_a_fifo_holds_up_no_names() {
        let x = Fixture::new();
        let fifo = x.base.join("root/fifo");
        std::thread::scope(|threads| {
            let (makes, made) = std::sync::mpsc::channel();
            let (fs, at) = (x.fs(), fifo.clone());
            let mut first = true;
            let make = move || {
                if std::mem::take(&mut first) {
                    let run = std::process::Command::new("mkfifo").arg(&at).status();
                    assert!(run.unwrap().success());
                    makes.send(()).unwrap();
                }
            };
            let hook = &super::files_tests::BEFORE_NAMING;
            let open = threads.spawn(move || hooked(hook, make, || fs.open(b"fifo", 0o101, 0o600)));
            made.recv().unwrap();
            std::thread::sleep(SHORT);
            let again = NativeFs::new(&x.base.join("root")).unwrap();
            let ended = ends(move || again.mkdir(b"d", 0o700).unwrap());
            let other = std::fs::File::open(&fifo).unwrap();
            open.join().unwrap().unwrap();
            drop(other);
            assert!(ended);
        });
    }
    #[test]
    fn native_rename_flags() {
        let x = Fixture::new();
        x.fs().open(b"a", 66, 0o600).unwrap().write(b"abc").unwrap();
        x.fs().open(b"b", 66, 0o600).unwrap();
        x.fs().mkdir(b"d", 0o755).unwrap();
        let size = |p: &[u8]| x.fs().metadata(p, false).map(|s| s.size);
        assert_eq!(x.fs().rename_with(b"a", b"b", 3), Err(Errno::EINVAL));
        for flags in [1, 2] {
            let to = |new| x.fs().rename_with(b"a", new, flags);
            assert_eq!(to(b"none/c"), Err(Errno::ENOENT));
            assert_eq!(to(b"b/c"), Err(Errno::ENOTDIR));
        }
        if cfg!(any(target_os = "linux", target_vendor = "apple")) {
            assert_eq!(x.fs().rename_with(b"a", b"b", 1), Err(Errno::EEXIST));
            x.fs().rename_with(b"a", b"d/c", 1).unwrap();
            x.fs().rename_with(b"d/c", b"b", 2).unwrap();
            assert_eq!((size(b"b"), size(b"d/c")), (Ok(3), Ok(0)));
            assert_eq!(x.fs().rename_with(b"b", b"e", 2), Err(Errno::ENOENT));
        } else {
            assert_eq!(x.fs().rename_with(b"a", b"b", 1), Err(Errno::EEXIST));
            assert_eq!(x.fs().rename_with(b"a", b"c", 1), Err(Errno::EINVAL));
            assert_eq!(x.fs().rename_with(b"a", b"b", 2), Err(Errno::EINVAL));
            assert_eq!(x.fs().rename_with(b"a", b"c", 2), Err(Errno::ENOENT));
            assert_eq!(x.fs().rename_with(b"c", b"a", 1), Err(Errno::ENOENT));
        }
    }
    /// What a rename and a removal find in the names' files is Linux's
    /// error, and two names of one file both stay, whatever the host says.
    #[test]
    fn names_of_the_wrong_kind_are_refused_as_on_linux() {
        let x = Fixture::new();
        let fs = x.fs();
        fs.open(b"f", 66, 0o600).unwrap().write(b"abc").unwrap();
        fs.mkdir(b"d", 0o755).unwrap();
        fs.mkdir(b"e", 0o755).unwrap();
        fs.open(b"d/in", 66, 0o600).unwrap();
        fs.link(b"f", b"link").unwrap();
        for (from, to, out) in [
            (&b"f"[..], &b"e"[..], Err(Errno::EISDIR)),
            (b"e", b"f", Err(Errno::ENOTDIR)),
            (b"d/in", b"d", Err(Errno(39))),
            (b"none", b"e", Err(Errno::ENOENT)),
            (b"f", b"link", Ok(())),
            (b"f", b"f", Ok(())),
            (b"e", b"e", Ok(())),
        ] {
            let names = [from, b" ", to].concat();
            assert_eq!(fs.rename(from, to), out, "{}", names.escape_ascii());
        }
        assert_eq!(fs.unlink(b"e", false), Err(Errno::EISDIR));
        assert_eq!(fs.unlink(b"f", true), Err(Errno::ENOTDIR));
        for name in [&b"f"[..], b"link"] {
            assert_eq!(
                fs.metadata(name, false).map(|s| (s.size, s.links)),
                Ok((3, 2))
            );
        }
        fs.rename(b"f", b"F").unwrap();
        fs.rename(b"F", b"new").unwrap();
        assert!(fs.metadata(b"f", false).is_err());
        fs.rename(b"new", b"link").unwrap();
        fs.unlink(b"link", false).unwrap();
    }
    /// Whether the renamed file is in the directory it would replace is told
    /// by where the links on its way lead, not by the path.
    #[cfg(unix)]
    #[test]
    fn a_rename_onto_a_directory_above_follows_the_links_on_the_way() {
        let x = Fixture::new();
        let fs = x.fs();
        for directory in [&b"d"[..], b"d/in", b"beside"] {
            fs.mkdir(directory, 0o755).unwrap();
        }
        for file in [&b"d/in/f"[..], b"beside/f"] {
            fs.open(file, 66, 0o600).unwrap();
        }
        fs.symlink(b"../beside", b"d/jump").unwrap();
        fs.symlink(b"../d/in", b"beside/back").unwrap();
        for (from, out) in [
            (&b"d/in/f"[..], Errno(39)),
            (b"d/jump", Errno(39)),
            (b"d/jump/f", Errno::EISDIR),
            (b"beside/f", Errno::EISDIR),
            (b"beside/back/f", Errno(39)),
            (b"beside/back", Errno::EISDIR),
            (b"d/in", Errno(39)),
            (b"d/in/none", Errno::ENOENT),
        ] {
            assert_eq!(fs.rename(from, b"d"), Err(out), "{}", from.escape_ascii());
        }
    }
    /// A directory that lets nothing in it be removed is what Linux finds
    /// first, whatever the name is.
    #[cfg(unix)]
    #[test]
    fn a_directory_that_refuses_a_removal_is_found_before_its_file() {
        use std::os::unix::fs::PermissionsExt;
        let x = Fixture::new();
        x.fs().mkdir(b"d", 0o755).unwrap();
        x.fs().mkdir(b"d/in", 0o755).unwrap();
        let shut = x.base.join("root/d");
        let mode = |mode| std::fs::set_permissions(&shut, PermissionsExt::from_mode(mode)).unwrap();
        mode(0o555);
        // Root may write there all the same.
        let root = std::fs::write(shut.join("probe"), b"").is_ok();
        let out = x.fs().unlink(b"d/in", false);
        mode(0o755);
        assert_eq!(out, Err(if root { Errno::EISDIR } else { Errno(13) }));
    }
    /// A sticky directory keeps a name but from its own owner, the file's
    /// and root.
    #[test]
    #[cfg(target_os = "macos")]
    fn a_sticky_directory_keeps_the_names_of_others() {
        let (sticky, open) = (0o041_777, 0o040_777);
        assert!(super::kept_by_sticky(sticky, [0, 502], 501));
        for (mode, owners, caller) in [
            (sticky, [501, 502], 501),
            (sticky, [0, 501], 501),
            (sticky, [501, 502], 0),
            (open, [0, 502], 501),
        ] {
            assert!(!super::kept_by_sticky(mode, owners, caller));
        }
    }
    #[test]
    fn native_error_namespace() {
        use std::io::{Error, ErrorKind};
        assert_eq!(lock_err(fs2::lock_contended_error()), Errno::EAGAIN);
        for (kind, expected) in [
            (ErrorKind::NotFound, Errno::ENOENT),
            (ErrorKind::AlreadyExists, Errno::EEXIST),
            (ErrorKind::NotADirectory, Errno::ENOTDIR),
            (ErrorKind::WouldBlock, Errno::EAGAIN),
            (ErrorKind::PermissionDenied, Errno(13)),
        ] {
            assert_eq!(err(Error::from(kind)), expected);
        }
        #[cfg(target_os = "linux")]
        assert_eq!(err(Error::from_raw_os_error(40)), Errno(40)); // ELOOP
        #[cfg(target_os = "macos")]
        for (host, guest) in [
            (6, 6),    // ENXIO
            (18, 18),  // EXDEV
            (19, 19),  // ENODEV
            (23, 23),  // ENFILE
            (24, 24),  // EMFILE
            (27, 27),  // EFBIG
            (28, 28),  // ENOSPC
            (30, 30),  // EROFS
            (31, 31),  // EMLINK
            (35, 11),  // EAGAIN
            (45, 95),  // ENOTSUP
            (62, 40),  // ELOOP
            (63, 36),  // ENAMETOOLONG
            (69, 122), // EDQUOT
            (70, 116), // ESTALE
            (84, 75),  // EOVERFLOW
            (102, 95), // EOPNOTSUPP
        ] {
            assert_eq!(err(Error::from_raw_os_error(host)), Errno(guest), "{host}");
        }
        #[cfg(windows)]
        for (host, guest) in [
            (4, 24),     // ERROR_TOO_MANY_OPEN_FILES
            (17, 18),    // ERROR_NOT_SAME_DEVICE
            (19, 30),    // ERROR_WRITE_PROTECT
            (39, 28),    // ERROR_HANDLE_DISK_FULL
            (112, 28),   // ERROR_DISK_FULL
            (170, 16),   // ERROR_BUSY
            (206, 36),   // ERROR_FILENAME_EXCED_RANGE
            (223, 27),   // ERROR_FILE_TOO_LARGE
            (681, 40),   // ERROR_STOPPED_ON_SYMLINK
            (1142, 40),  // ERROR_TOO_MANY_LINKS, cap-std's for links followed
            (1295, 122), // ERROR_DISK_QUOTA_EXCEEDED
            (1921, 40),  // ERROR_CANT_RESOLVE_FILENAME
        ] {
            assert_eq!(err(Error::from_raw_os_error(host)), Errno(guest), "{host}");
        }
        // What the host says of `link` itself is too many names of a file.
        #[cfg(windows)]
        assert_eq!(link_err(Error::from_raw_os_error(1142)), Errno(31));
    }
    /// What the host gives for a link not followed, one that leads to
    /// itself and a name too long is what Linux gives.
    #[cfg(unix)]
    #[test]
    fn host_links_and_long_names_give_the_errnos_of_linux() {
        const O_NOFOLLOW: u32 = 0o400_000;
        let x = Fixture::new();
        x.fs().open(b"a", 66, 0o600).unwrap();
        x.fs().symlink(b"a", b"l").unwrap();
        x.fs().symlink(b"gone", b"none").unwrap();
        x.fs().symlink(b"loop", b"loop").unwrap();
        let open = |name: &[u8], flags| x.fs().open(name, flags, 0o600).err();
        for flags in [0, 1, 2, 64, 66, 512 | 2] {
            assert_eq!(open(b"l", O_NOFOLLOW | flags), Some(Errno(40)), "{flags}");
            assert_eq!(
                open(b"none", O_NOFOLLOW | flags),
                Some(Errno(40)),
                "{flags}"
            );
            assert_eq!(open(b"loop", flags), Some(Errno(40)), "{flags}");
        }
        assert_eq!(open(b"l", O_NOFOLLOW | 64 | 128), Some(Errno::EEXIST));
        assert_eq!(x.fs().metadata(b"loop", true).err(), Some(Errno(40)));
        let long = [b'n'; 256];
        assert_eq!(open(&long, 66), Some(Errno(36)));
        assert_eq!(x.fs().mkdir(&long, 0o755), Err(Errno(36)));
        assert_eq!(x.fs().metadata(&long, true).err(), Some(Errno(36)));
    }
    #[test]
    fn fixture_releases_root_before_removing_directory() {
        let fixture = Fixture::new();
        let base = fixture.base.clone();
        fixture.fs().open(b"a", 66, 0o600).unwrap();
        drop(fixture);
        assert!(!base.exists());
    }
    #[test]
    fn native_rename() {
        let x = Fixture::new();
        x.fs()
            .open(b"a", 66, 0o600)
            .unwrap()
            .write(b"data")
            .unwrap();
        x.fs().rename(b"a", b"b").unwrap();
        assert_eq!(x.fs().metadata(b"a", true), Err(Errno::ENOENT));
        assert_eq!(x.fs().metadata(b"b", true).unwrap().size, 4);
    }
    #[test]
    fn native_directory() {
        let x = Fixture::new();
        x.fs().mkdir(b"d", 0o700).unwrap();
        x.fs().open(b"d/a", 66, 0o600).unwrap();
        assert_eq!(x.fs().read_dir(b"d").unwrap().len(), 1);
        assert!(x.fs().unlink(b"d", true).is_err());
        x.fs().unlink(b"d/a", false).unwrap();
        x.fs().unlink(b"d", true).unwrap();
    }
    #[test]
    fn native_parent_escape() {
        let x = Fixture::new();
        assert!(x.fs().open(b"../sentinel", 2, 0).is_err());
        assert!(x.fs().rename(b"../sentinel", b"stolen").is_err());
        assert!(x.fs().link(b"../sentinel", b"stolen").is_err());
        assert_eq!(std::fs::read(x.base.join("sentinel")).unwrap(), b"outside");
    }
    #[test]
    #[cfg(unix)]
    fn native_symlink_escape() {
        let x = Fixture::new();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("../sentinel", x.base.join("root/escape")).unwrap();
            assert!(x.fs().open(b"escape", 2, 0).is_err());
            assert!(x.fs().metadata(b"escape", true).is_err());
            assert_eq!(x.fs().readlink(b"escape").unwrap(), b"../sentinel");
            assert_eq!(std::fs::read(x.base.join("sentinel")).unwrap(), b"outside");
        }
    }
    #[test]
    fn native_lock() {
        let x = Fixture::new();
        let a = x.fs().open(b"a", 66, 0o600).unwrap();
        let b = x.fs().open(b"a", 2, 0).unwrap();
        a.flock(2 | 4).unwrap();
        assert_eq!(b.flock(2 | 4), Err(Errno::EAGAIN));
        a.flock(8).unwrap();
        b.flock(2 | 4).unwrap();
    }
    #[test]
    fn native_nofollow() {
        let x = Fixture::new();
        x.fs().open(b"a", 66, 0o600).unwrap();
        x.fs().symlink(b"a", b"s").unwrap();
        assert!(x.fs().open(b"s", 131072, 0).is_err());
        assert_eq!(
            x.fs().metadata(b"s", false).unwrap().mode & 0o170000,
            0o120000
        );
    }
    #[test]
    fn native_symlink_rename_race() {
        #[cfg(unix)]
        {
            const NAME: &str = "native_fs::files_tests::native_symlink_rename_race";
            if std::env::var_os("PALUDARIUM_FILES_RACE_CHILD").is_none() {
                let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", NAME, "--nocapture"])
                    .env("PALUDARIUM_FILES_RACE_CHILD", "1")
                    .spawn()
                    .unwrap();
                let start = std::time::Instant::now();
                loop {
                    if let Some(status) = child.try_wait().unwrap() {
                        assert!(status.success());
                        break;
                    }
                    if start.elapsed() > std::time::Duration::from_secs(30) {
                        child.kill().unwrap();
                        child.wait().unwrap();
                        panic!("files race exceeded 30 seconds")
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                return;
            }
            let x = Fixture::new();
            std::fs::create_dir(x.base.join("outside")).unwrap();
            std::fs::write(x.base.join("outside/sentinel"), b"outside").unwrap();
            x.fs().mkdir(b"pivot", 0o700).unwrap();
            x.fs()
                .open(b"pivot/sentinel", 66, 0o600)
                .unwrap()
                .write(b"inside")
                .unwrap();
            let root = x.base.join("root");
            let outside = x.base.join("outside");
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let done = Arc::clone(&stop);
            let attacker = std::thread::spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    std::fs::rename(root.join("pivot"), root.join("held")).unwrap();
                    std::os::unix::fs::symlink(&outside, root.join("pivot")).unwrap();
                    std::fs::remove_file(root.join("pivot")).unwrap();
                    std::fs::rename(root.join("held"), root.join("pivot")).unwrap();
                }
            });
            for _ in 0..1000 {
                if let Ok(f) = x.fs().open(b"pivot/sentinel", 2, 0) {
                    let _ = f.write(b"inside");
                }
                let _ = x.fs().metadata(b"pivot/sentinel", true);
                let _ = x.fs().read_dir(b"pivot");
                let _ = x.fs().open(b"pivot/new", 66, 0o600);
                let _ = x.fs().link(b"pivot/sentinel", b"pivot/link");
                let _ = x.fs().rename(b"pivot/new", b"pivot/renamed");
                let _ = x.fs().unlink(b"pivot/renamed", false);
                let _ = x.fs().unlink(b"pivot/link", false);
            }
            stop.store(true, Ordering::Relaxed);
            attacker.join().unwrap();
            assert_eq!(
                std::fs::read(x.base.join("outside/sentinel")).unwrap(),
                b"outside"
            );
            assert_eq!(
                std::fs::read_dir(x.base.join("outside")).unwrap().count(),
                1
            );
        }
    }

    /// The mode and the times change by a handle opened only to read, which
    /// on Windows has no right to change them itself.
    #[test]
    fn the_mode_and_times_change_by_a_handle_that_only_reads() {
        let x = Fixture::new();
        drop(x.fs().open(b"f", 0o101, 0o644).unwrap());
        let file = x.fs().open(b"f", 0, 0).unwrap();
        file.set_times(None, Some(8_000_000_000)).unwrap();
        assert_eq!(file.stat().unwrap().mtime_ns, 8_000_000_000);
        for (mode, writable) in [(0o444, false), (0o644, true)] {
            file.set_mode(mode).unwrap();
            let now = std::fs::metadata(x.base.join("root/f")).unwrap();
            assert_eq!(!now.permissions().readonly(), writable);
        }
    }

    /// An open again to read that empties the file leaves it as it is when it
    /// may not read it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_reopen_that_fails_does_not_empty_the_file() {
        use std::os::unix::fs::PermissionsExt;
        let x = Fixture::new();
        let file = x.fs().open(b"f", 0o102, 0o644).unwrap();
        file.write(b"bytes").unwrap();
        let path = x.base.join("root/f");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o200)).unwrap();
        // Root reads it all the same.
        let read = std::fs::File::open(&path).is_ok();
        let again = file.reopen(0o1000).map(drop);
        let (result, size) = if read {
            (Ok(()), 0)
        } else {
            (Err(Errno::EACCES), 5)
        };
        assert_eq!(again, result);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), size);
    }

    #[cfg(windows)]
    #[test]
    fn native_windows_recreated_symlink_has_distinct_handle_identity() {
        use std::os::windows::fs::OpenOptionsExt;
        let index = |file: &std::fs::File| cap_key(&windows_metadata(file).unwrap()).unwrap().1;
        let x = Fixture::new();
        let outside = x.base.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("sentinel"), b"outside").unwrap();
        let link = x.base.join("root/pending-link");
        std::os::windows::fs::symlink_dir(&outside, &link).unwrap();
        // Retain the old reparse-point handle across name deletion/recreation.
        // Windows CI permits recreation with DELETE sharing; validate identity
        // and cleanup rather than assuming a delete-pending permission failure.
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(7) // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            .custom_flags(0x0220_0000) // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
            .open(&link)
            .unwrap();
        let old_id = index(&handle);
        std::fs::remove_dir(&link).unwrap();
        std::os::windows::fs::symlink_dir(&outside, &link).unwrap();
        let replacement = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(7)
            .custom_flags(0x0220_0000)
            .open(&link)
            .unwrap();
        let new_id = index(&replacement);
        assert_ne!(old_id, new_id, "old handle must not alias replacement link");
        assert_eq!(index(&handle), old_id);
        drop(handle);
        assert_eq!(index(&replacement), new_id);
        assert_eq!(std::fs::read_link(&link).unwrap(), outside);
        assert_eq!(std::fs::read(link.join("sentinel")).unwrap(), b"outside");
        drop(replacement);
        std::fs::remove_dir(&link).unwrap();
        assert_eq!(std::fs::read(outside.join("sentinel")).unwrap(), b"outside");
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
        let base = x.base.clone();
        drop(x);
        assert!(!base.exists());
    }

    #[cfg(windows)]
    #[test]
    fn native_windows_open_child_blocks_parent_rename_until_close() {
        let x = Fixture::new();
        let root = x.base.join("root");
        x.fs().mkdir(b"parent", 0o700).unwrap();
        let child = x.fs().open(b"parent/child", 66, 0o600).unwrap();
        child.write(b"inside").unwrap();
        let error = std::fs::rename(root.join("parent"), root.join("moved")).unwrap_err();
        println!(
            "FILES_WINDOWS_OPEN_CHILD_RENAME os_error={:?}",
            error.raw_os_error()
        );
        assert_eq!(error.raw_os_error(), Some(5));
        assert!(root.join("parent").is_dir());
        assert!(!root.join("moved").exists());
        drop(child);
        std::fs::rename(root.join("parent"), root.join("moved")).unwrap();
        assert_eq!(std::fs::read(root.join("moved/child")).unwrap(), b"inside");
        let base = x.base.clone();
        drop(x);
        assert!(!base.exists());
    }

    #[cfg(windows)]
    #[test]
    fn native_windows_symlink_rename_race() {
        use std::sync::{Barrier, atomic::AtomicBool};
        const NAME: &str = "native_fs::files_tests::native_windows_symlink_rename_race";
        if std::env::var_os("PALUDARIUM_FILES_WINDOWS_RACE_CHILD").is_none() {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env("PALUDARIUM_FILES_WINDOWS_RACE_CHILD", "1")
                .spawn()
                .unwrap();
            let start = std::time::Instant::now();
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success(), "Windows fixture child failed: {status}");
                    println!(
                        "FILES_WINDOWS_WATCHDOG elapsed_ms={} child_exit={status}",
                        start.elapsed().as_millis()
                    );
                    return;
                }
                if start.elapsed() >= std::time::Duration::from_secs(30) {
                    child.kill().unwrap();
                    let status = child.wait().unwrap();
                    panic!("Windows fixture exceeded 30 seconds; killed/reaped: {status}");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }

        // Every ambient operation below is confined to this newly created fixture.
        let x = Fixture::new();
        let root = x.base.join("root");
        let outside = x.base.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("sentinel"), b"outside").unwrap();
        std::os::windows::fs::symlink_dir(&outside, root.join("permission-probe"))
            .expect("Windows fixture directory symlink permission is required; no skip");
        assert!(
            std::fs::symlink_metadata(root.join("permission-probe"))
                .unwrap()
                .is_symlink()
        );
        std::fs::remove_dir(root.join("permission-probe")).unwrap();
        println!("FILES_WINDOWS_SYMLINK_PERMISSION=true");
        x.fs().mkdir(b"pivot", 0o700).unwrap();
        x.fs()
            .open(b"pivot/sentinel", 66, 0o600)
            .unwrap()
            .write(b"inside")
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let exchanges = Arc::new(AtomicU64::new(0));
        let sharing_conflicts = Arc::new(AtomicU64::new(0));
        let active_operation = Arc::new(AtomicU64::new(0));
        let barrier = Arc::new(Barrier::new(2));
        let done = Arc::clone(&stop);
        let count = Arc::clone(&exchanges);
        let conflicts = Arc::clone(&sharing_conflicts);
        let active = Arc::clone(&active_operation);
        let ready = Arc::clone(&barrier);
        let attacker = std::thread::spawn(move || -> std::io::Result<()> {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(25);
            ready.wait();
            while !done.load(Ordering::Acquire) {
                // Windows can temporarily deny renaming an open directory.
                // Count only complete real directory/symlink exchanges.
                retry_fixture_exchange("rename-pivot-to-held", true, deadline, &conflicts, || {
                    let result = std::fs::rename(root.join("pivot"), root.join("held"));
                    if result
                        .as_ref()
                        .is_err_and(|error| error.raw_os_error() == Some(5))
                    {
                        eprintln!(
                            "FILES_WINDOWS_RENAME_CONTEXT active_operation={} pivot_metadata={:?} held_exists={}",
                            active.load(Ordering::Acquire),
                            std::fs::symlink_metadata(root.join("pivot"))
                                .map(|m| (m.is_dir(), m.is_symlink())),
                            root.join("held").exists()
                        );
                    }
                    result
                })?;
                let link = std::os::windows::fs::symlink_dir(&outside, root.join("pivot"));
                if let Err(error) = link {
                    eprintln!(
                        "FILES_WINDOWS_EXCHANGE operation=create-pivot-symlink os_error={:?} error={error}",
                        error.raw_os_error()
                    );
                    std::fs::rename(root.join("held"), root.join("pivot"))?;
                    return Err(error);
                }
                std::thread::yield_now();
                retry_fixture_exchange(
                    "remove-pivot-symlink",
                    false,
                    deadline,
                    &conflicts,
                    || std::fs::remove_dir(root.join("pivot")),
                )?;
                retry_fixture_exchange("rename-held-to-pivot", true, deadline, &conflicts, || {
                    std::fs::rename(root.join("held"), root.join("pivot"))
                })?;
                count.fetch_add(1, Ordering::Release);
            }
            Ok(())
        });
        barrier.wait();
        for _ in 0..1000 {
            active_operation.store(1, Ordering::Release); // open/write sentinel
            if let Ok(file) = x.fs().open(b"pivot/sentinel", 2, 0) {
                let _ = file.write(b"inside");
            }
            active_operation.store(2, Ordering::Release); // metadata
            let _ = x.fs().metadata(b"pivot/sentinel", true);
            active_operation.store(3, Ordering::Release); // directory iteration
            let _ = x.fs().read_dir(b"pivot");
            active_operation.store(4, Ordering::Release); // create file
            let _ = x.fs().open(b"pivot/new", 66, 0o600);
            active_operation.store(5, Ordering::Release); // hard link
            let _ = x.fs().link(b"pivot/sentinel", b"pivot/link");
            active_operation.store(6, Ordering::Release); // file rename
            let _ = x.fs().rename(b"pivot/new", b"pivot/renamed");
            active_operation.store(7, Ordering::Release); // unlink renamed file
            let _ = x.fs().unlink(b"pivot/renamed", false);
            active_operation.store(8, Ordering::Release); // unlink hard link
            let _ = x.fs().unlink(b"pivot/link", false);
            active_operation.store(0, Ordering::Release);
        }
        stop.store(true, Ordering::Release);
        attacker
            .join()
            .expect("fixture exchange thread panicked")
            .expect("fixture exchange failed");
        let exchanges = exchanges.load(Ordering::Acquire);
        assert!(exchanges > 0, "no real Windows exchange occurred");
        assert_eq!(
            std::fs::read(x.base.join("outside/sentinel")).unwrap(),
            b"outside"
        );
        let listing: Vec<_> = std::fs::read_dir(x.base.join("outside"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(listing, [std::ffi::OsString::from("sentinel")]);
        let base = x.base.clone();
        drop(x); // Closes NativeFs directory handle before strict fixture deletion.
        assert!(!base.exists());
        println!(
            "FILES_WINDOWS_RACE iterations=1000 exchanges={exchanges} outside_unchanged=true cleanup=true"
        );
        println!(
            "FILES_WINDOWS_SHARING_CONFLICTS={}",
            sharing_conflicts.load(Ordering::Relaxed)
        );
    }
}
