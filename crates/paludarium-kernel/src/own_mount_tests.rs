//! The mount an open file goes by, which is the one it was opened on wherever
//! that is by now. The expected results are Linux 7.4's.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;
use paludarium_vfs::Route;

const CLOSE: u64 = 3;
const SYMLINK: u64 = 88;
const TIMES: u64 = 0x60_5000;
const OPEN: u64 = 2;
const MMAP: u64 = 9;
const MKDIR: u64 = 83;
const UNLINK: u64 = 87;
const CHMOD: u64 = 90;
const FCHMOD: u64 = 91;
const CHOWN: u64 = 92;
const FCHOWN: u64 = 93;
const MKNOD: u64 = 133;
const MOUNT: u64 = 165;
const UMOUNT2: u64 = 166;
const FCHOWNAT: u64 = 260;
const UNSHARE: u64 = 272;
const UTIMENSAT: u64 = 280;
const FCHMODAT2: u64 = 452;
const MS_RDONLY: u64 = 1;
const MS_NOEXEC: u64 = 8;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const MNT_DETACH: u64 = 2;
const CLONE_NEWNS: u64 = 0x2_0000;
const O_PATH: u64 = 0o10000000;
const O_NOFOLLOW: u64 = 0o400000;
const O_NONBLOCK: u64 = 0o4000;
const AT_EMPTY_PATH: u64 = 0x1000;
const EROFS: i64 = -30;
const EPERM: i64 = -1;
const EBUSY: i64 = -16;

/// A tmpfs on `/tmp/a`, and an empty `/tmp/b`.
fn made() -> Env {
    let mut e = Env::new();
    for dir in ["/tmp/a", "/tmp/b"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    let (at, kind) = (e.put(0, "/tmp/a"), e.put(1, "tmpfs"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    e
}
/// Binds `from` on `/tmp/b`, unless it is empty, whose mount then has `flags`.
fn bind(e: &mut Env, from: &str, flags: u64) {
    let at = e.put(1, "/tmp/b");
    if !from.is_empty() {
        let from = e.put(0, from);
        assert_eq!(e.call(MOUNT, [from, at, 0, MS_BIND, 0]), 0);
    }
    let flags = MS_REMOUNT | MS_BIND | flags;
    assert_eq!(e.call(MOUNT, [0, at, 0, flags, 0]), 0);
}
/// Where the mount of a file opened on `/tmp/b` is once `place` ran, and
/// whether its flag counts.
const WAYS: [(&str, bool); 6] = [
    ("there", true),
    ("set since", true),
    ("detached", true),
    ("covered by one set", false),
    ("covered by one not set", true),
    ("another namespace's is set", false),
];
/// Mounts `/tmp/b` for [`WAYS`]'s `way`.
fn before(e: &mut Env, way: &str, flag: u64) {
    let first = matches!(way, "there" | "detached" | "covered by one not set");
    bind(e, "/tmp/a", if first { flag } else { 0 });
}
fn place(e: &mut Env, way: &str, flag: u64) {
    match way {
        "set since" => bind(e, "", flag),
        "detached" => assert_eq!(e.on(UMOUNT2, "/tmp/b", [MNT_DETACH, 0]), 0),
        "covered by one set" => bind(e, "/tmp/a", flag),
        "covered by one not set" => bind(e, "/tmp/a", 0),
        "another namespace's is set" => {
            assert_eq!(e.call(UNSHARE, [CLONE_NEWNS, 0, 0, 0, 0]), 0);
            bind(e, "", flag);
        }
        _ => {}
    }
}
fn opened(e: &mut Env, path: &str, flags: u64) -> u64 {
    let fd = e.on(OPEN, path, [flags, 0]);
    u64::try_from(fd).unwrap_or_else(|_| panic!("{path}: {fd}"))
}

#[test]
fn a_descriptors_file_changes_as_its_own_mount_allows() {
    for (way, read_only) in WAYS {
        for (kind, removed) in [(0o100644, false), (0o010644, false), (0o100644, true)] {
            let mut e = made();
            assert_eq!(e.on(MKNOD, "/tmp/a/f", [kind, 0]), 0);
            before(&mut e, way, MS_RDONLY);
            let open = opened(&mut e, "/tmp/b/f", O_NONBLOCK);
            let path = opened(&mut e, "/tmp/b/f", O_PATH);
            if removed {
                assert_eq!(e.on(UNLINK, "/tmp/a/f", [0, 0]), 0);
            }
            place(&mut e, way, MS_RDONLY);
            let times = [7u64, 0, 8, 0].map(u64::to_le_bytes).concat();
            e.m.write(GuestAddr(TIMES), &times).unwrap();
            let none = e.put(0, "");
            let link = e.put(1, &format!("/proc/self/fd/{path}"));
            let here = (-100i64) as u64;
            for (n, a) in [
                (FCHMOD, [open, 0o600, 0, 0, 0]),
                (FCHOWN, [open, 1, 2, 0, 0]),
                (UTIMENSAT, [open, 0, TIMES, 0, 0]),
                (FCHMODAT2, [path, none, 0o600, AT_EMPTY_PATH, 0]),
                (FCHOWNAT, [path, none, 1, 2, AT_EMPTY_PATH]),
                (UTIMENSAT, [path, none, TIMES, AT_EMPTY_PATH, 0]),
                (CHMOD, [link, 0o600, 0, 0, 0]),
                (CHOWN, [link, 1, 2, 0, 0]),
                (UTIMENSAT, [here, link, TIMES, 0, 0]),
            ] {
                let expected = if read_only { EROFS } else { 0 };
                assert_eq!(e.call(n, a), expected, "{way} {kind:o} {removed} {n}");
            }
            // The name shows what changed, a FIFO's node too.
            if !removed {
                let shown = Route::from_root("/tmp/a/f");
                let stat = e.k.files.fs().metadata(&shown, false).unwrap();
                let changed = [stat.mode & 0o777, stat.uid, stat.gid] == [0o600, 1, 2];
                assert_eq!(changed, !read_only, "{way} {kind:o} {stat:?}");
            }
        }
    }
}

#[test]
fn a_file_maps_to_run_as_its_own_mount_allows() {
    const READ_EXEC: u64 = 5;
    const MAP_PRIVATE: u64 = 2;
    for (way, noexec) in WAYS {
        let mut e = made();
        assert_eq!(e.on(MKNOD, "/tmp/a/f", [0o100755, 0]), 0);
        before(&mut e, way, MS_NOEXEC);
        let fd = opened(&mut e, "/tmp/b/f", 0);
        place(&mut e, way, MS_NOEXEC);
        let mapped = e.call(MMAP, [0, 4096, READ_EXEC, MAP_PRIVATE, fd]);
        assert_eq!(mapped == EPERM, noexec, "{way}: {mapped:x}");
        assert!(noexec || mapped > 0, "{way}: {mapped:x}");
    }
}

#[test]
fn a_writer_of_a_file_on_a_detached_mount_keeps_its_superblock_writable() {
    const O_RDWR: u64 = 2;
    const EBUSY: i64 = -16;
    for removed in [false, true] {
        let mut e = made();
        assert_eq!(e.on(MKNOD, "/tmp/a/f", [0o100644, 0]), 0);
        bind(&mut e, "/tmp/a", 0);
        let fd = opened(&mut e, "/tmp/b/f", 0);
        if removed {
            assert_eq!(e.on(UNLINK, "/tmp/a/f", [0, 0]), 0);
        }
        assert_eq!(e.on(UMOUNT2, "/tmp/b", [MNT_DETACH, 0]), 0);
        let link = format!("/proc/self/fd/{fd}");
        let writer = opened(&mut e, &link, O_RDWR);
        let at = e.put(1, "/tmp/a");
        let remount = [0, at, 0, MS_REMOUNT | MS_RDONLY, 0];
        assert_eq!(e.call(MOUNT, remount), EBUSY, "{removed}");
        if removed {
            // On Linux the open file itself refuses it too.
            continue;
        }
        assert_eq!(e.call(CLOSE, [writer, 0, 0, 0, 0]), 0);
        assert_eq!(e.call(MOUNT, remount), 0);
        assert_eq!(e.on(OPEN, &link, [O_RDWR, 0]), EROFS);
    }
}

/// The mode, owner, group, size and modification time in seconds of the file
/// itself at `path`.
fn status(e: &mut Env, path: &str) -> (u64, u64, u64, u64, u64) {
    const LSTAT: u64 = 6;
    const OUT: u64 = 0x60_5100;
    assert_eq!(e.on(LSTAT, path, [OUT, 0]), 0, "{path}");
    let word = |at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
    let (mode, owner, group) = (word(24), word(24) >> 32, word(32) & 0xffff_ffff);
    (mode & 0o777, owner, group, word(48), word(88))
}
/// The descriptor of a symbolic link itself goes by the link's mount, not by
/// the one its target is on, and changes the link where another mount covers
/// it.
#[test]
fn a_symbolic_links_descriptor_goes_by_the_links_own_mount() {
    const EOPNOTSUPP: i64 = -95;
    for covered in [false, true] {
        let mut e = made();
        assert_eq!(e.on(MKNOD, "/tmp/a/f", [0o100644, 0]), 0);
        assert_eq!(e.two(SYMLINK, "/tmp/b/f", "/tmp/a/l"), 0);
        bind(&mut e, "/tmp/a", if covered { 0 } else { MS_RDONLY });
        let path = if covered { "/tmp/b/l" } else { "/tmp/a/l" };
        let fd = opened(&mut e, path, O_PATH | 0o400000);
        if covered {
            bind(&mut e, "/tmp/a", MS_RDONLY);
        }
        let times = [7u64, 0, 8, 0].map(u64::to_le_bytes).concat();
        e.m.write(GuestAddr(TIMES), &times).unwrap();
        let none = e.put(0, "");
        let link = e.put(1, &format!("/proc/self/fd/{fd}"));
        let owned = e.call(FCHOWNAT, [fd, none, 1, 2, AT_EMPTY_PATH]);
        assert_eq!(owned, 0, "{covered}");
        assert_eq!(status(&mut e, "/tmp/a/l").1, 1, "{covered}");
        assert_eq!(status(&mut e, "/tmp/a/f").1, 0, "{covered}");
        assert_eq!(e.call(CHOWN, [link, 5, 6, 0, 0]), 0, "{covered}");
        let here = (-100i64) as u64;
        assert_eq!(e.call(UTIMENSAT, [here, link, TIMES, 0, 0]), 0, "{covered}");
        assert_eq!(e.call(CHMOD, [link, 0o600, 0, 0, 0]), EOPNOTSUPP);
        let (mode, owner, group, _, time) = status(&mut e, "/tmp/a/l");
        assert_eq!((mode, owner, group, time), (0o777, 5, 6, 8), "{covered}");
        assert_eq!(status(&mut e, "/tmp/a/f").1, 0, "{covered}");
    }
}

#[test]
fn an_open_that_a_read_only_mount_refuses_does_not_empty_the_file() {
    const O_RDWR: u64 = 2;
    const O_TRUNC: u64 = 0o1000;
    const TRUNCATE: u64 = 76;
    let mut e = made();
    assert_eq!(e.on(MKNOD, "/tmp/a/f", [0o100644, 0]), 0);
    assert_eq!(e.on(TRUNCATE, "/tmp/a/f", [5, 0]), 0);
    bind(&mut e, "/tmp/a", MS_RDONLY);
    let fd = opened(&mut e, "/tmp/b/f", 0);
    assert_eq!(e.on(UMOUNT2, "/tmp/b", [MNT_DETACH, 0]), 0);
    let link = format!("/proc/self/fd/{fd}");
    for flags in [O_RDWR | O_TRUNC, O_TRUNC] {
        assert_eq!(e.on(OPEN, &link, [flags, 0]), EROFS, "{flags:o}");
        assert_eq!(status(&mut e, "/tmp/a/f").3, 5, "{flags:o}");
    }
}

/// A FIFO's change does not reach the file of another file system that has
/// its path and its inode number.
#[test]
fn a_fifos_change_stays_off_the_file_that_covers_it() {
    const INODE: u64 = 0x60_5108;
    let mut e = made();
    let mut inodes = [0; 2];
    let mut open = 0;
    for inode in &mut inodes {
        let (at, kind) = (e.put(0, "/tmp/b"), e.put(1, "tmpfs"));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
        assert_eq!(e.on(MKNOD, "/tmp/b/f", [0o010644, 0]), 0);
        status(&mut e, "/tmp/b/f");
        *inode = e.m.read_u64(GuestAddr(INODE)).unwrap();
        if open == 0 {
            open = opened(&mut e, "/tmp/b/f", O_NONBLOCK);
        }
    }
    assert_eq!(inodes[0], inodes[1]);
    let before = status(&mut e, "/tmp/b/f");
    bind(&mut e, "", MS_RDONLY);
    let times = [7u64, 0, 8, 0].map(u64::to_le_bytes).concat();
    e.m.write(GuestAddr(TIMES), &times).unwrap();
    assert_eq!(e.call(FCHMOD, [open, 0o600, 0, 0, 0]), 0);
    assert_eq!(e.call(FCHOWN, [open, 1, 2, 0, 0]), 0);
    assert_eq!(e.call(UTIMENSAT, [open, 0, TIMES, 0, 0]), 0);
    assert_eq!(status(&mut e, "/tmp/b/f"), before);
}

/// The copy `open_tree` makes of a removed file's mount keeps the flags that
/// one had, whatever a later remount gives it.
#[test]
fn a_copy_of_a_mount_keeps_its_own_flags() {
    const OPEN_TREE: u64 = 428;
    const O_RDWR: u64 = 2;
    for (first, later) in [(0, MS_RDONLY), (MS_RDONLY, 0)] {
        let mut e = made();
        assert_eq!(e.on(MKNOD, "/tmp/a/f", [0o100644, 0]), 0);
        bind(&mut e, "/tmp/a", first);
        let fd = opened(&mut e, "/tmp/b/f", 0);
        assert_eq!(e.on(UNLINK, "/tmp/a/f", [0, 0]), 0);
        let none = e.put(0, "");
        let copy = e.call(OPEN_TREE, [fd, none, AT_EMPTY_PATH | 1, 0, 0]);
        let copy = u64::try_from(copy).unwrap();
        bind(&mut e, "", later);
        let result = |flags| if flags == MS_RDONLY { EROFS } else { 0 };
        for (fd, flags) in [(copy, first), (fd, later)] {
            let none = e.put(0, "");
            let changed = e.call(FCHMODAT2, [fd, none, 0o600, AT_EMPTY_PATH, 0]);
            assert_eq!(changed, result(flags), "{first} {later}");
            let again = e.on(OPEN, &format!("/proc/self/fd/{fd}"), [O_RDWR, 0]);
            assert_eq!(again.min(0), result(flags), "{first} {later}");
        }
    }
}

/// A change or an open through a descriptor's link in `/proc/self/fd` does
/// not reach the file of another file system that has its path and its inode
/// number.
#[test]
fn a_descriptors_link_leads_past_the_file_that_covers_its_own() {
    const INODE: u64 = 0x60_5108;
    const TRUNCATE: u64 = 76;
    const O_WRONLY_TRUNC: u64 = 0o1001;
    let mut e = made();
    let mut inodes = [0; 2];
    let mut open = 0;
    for inode in &mut inodes {
        let (at, kind) = (e.put(0, "/tmp/b"), e.put(1, "tmpfs"));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
        assert_eq!(e.on(MKNOD, "/tmp/b/f", [0o100644, 0]), 0);
        assert_eq!(e.on(TRUNCATE, "/tmp/b/f", [5, 0]), 0);
        status(&mut e, "/tmp/b/f");
        *inode = e.m.read_u64(GuestAddr(INODE)).unwrap();
        if open == 0 {
            open = opened(&mut e, "/tmp/b/f", 0);
        }
    }
    assert_eq!(inodes[0], inodes[1]);
    let before = status(&mut e, "/tmp/b/f");
    let link = format!("/proc/self/fd/{open}");
    let times = [7u64, 0, 8, 0].map(u64::to_le_bytes).concat();
    e.m.write(GuestAddr(TIMES), &times).unwrap();
    assert_eq!(e.on(CHMOD, &link, [0o600, 0]), 0);
    assert_eq!(e.on(CHOWN, &link, [1, 2]), 0);
    let at = e.put(0, &link);
    let here = (-100i64) as u64;
    assert_eq!(e.call(UTIMENSAT, [here, at, TIMES, 0, 0]), 0);
    assert!(e.on(OPEN, &link, [O_WRONLY_TRUNC, 0]) >= 0);
    assert_eq!(status(&mut e, "/tmp/b/f"), before);
    assert_eq!(e.on(UMOUNT2, "/tmp/b", [MNT_DETACH, 0]), 0);
    let (mode, owner, group, size, _) = status(&mut e, "/tmp/b/f");
    assert_eq!((mode, owner, group, size), (0o600, 1, 2, 0));
}

/// A host folder, removed with this.
pub(super) struct Folder(std::path::PathBuf);
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
/// Start-up mounts alone: a host folder on `/data` with a file `f`, to which
/// the link `/l` on the root leads. The folder goes with the second value.
pub(super) fn start_up(name: &str) -> (Env, Folder) {
    let host = std::env::temp_dir().join(format!("paludarium-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&host).unwrap();
    let mut e = Env::new();
    let mut mounted = paludarium_vfs::MountedFs::new(paludarium_vfs::MemFs::new());
    let data = std::sync::Arc::new(paludarium_host::NativeFs::new(&host).unwrap());
    mounted.mount(b"/data".to_vec(), data).unwrap();
    e.k.files.set_file_system(std::sync::Arc::new(mounted));
    let made = u64::try_from(e.on(OPEN, "/data/f", [0o101, 0o644])).unwrap();
    assert_eq!(e.call(CLOSE, [made, 0, 0, 0, 0]), 0);
    assert_eq!(e.two(SYMLINK, "/data/f", "/l"), 0);
    (e, Folder(host))
}
/// Among start-up mounts alone, a file opened through a link into another one
/// goes by the mount it is on, not by the link's.
#[test]
fn a_file_reached_by_a_link_goes_by_the_start_up_mount_it_is_on() {
    const EBUSY: i64 = -16;
    let (mut e, _folder) = start_up("start-up");
    let read_only = |e: &mut Env| {
        let at = e.put(1, "/data");
        let flags = MS_REMOUNT | MS_BIND | MS_RDONLY;
        e.call(MOUNT, [0, at, 0, flags, 0])
    };
    let writer = opened(&mut e, "/l", 1);
    assert_eq!(read_only(&mut e), EBUSY);
    assert_eq!(e.call(CLOSE, [writer, 0, 0, 0, 0]), 0);
    let fd = opened(&mut e, "/l", 0);
    // Not its mode, which a Windows host changes only by a file it writes.
    assert_eq!(e.call(FCHOWN, [fd, 1, 2, 0, 0]), 0);
    assert_eq!(read_only(&mut e), 0);
    assert_eq!(e.call(FCHOWN, [fd, 3, 4, 0, 0]), EROFS);
    let link = format!("/proc/self/fd/{fd}");
    assert_eq!(e.on(CHOWN, &link, [3, 4]), EROFS);
}

/// `FAN_OPEN_PERM` asked of opens of `path`, by a group of its own.
fn asked_of(e: &mut Env, path: &str) -> i64 {
    const FAN_CLASS_CONTENT: u64 = 4;
    const FAN_OPEN_PERM: u64 = 0x1_0000;
    let group = u64::try_from(e.call(300, [FAN_CLASS_CONTENT, 0, 0, 0, 0])).unwrap();
    let at = e.put(1, path);
    e.call(301, [group, 1, FAN_OPEN_PERM, (-100i64) as u64, at])
}
/// An open that empties a file does so through symbolic links too while a
/// fanotify group answers opens of another, on a host that cannot open a file
/// again by its handle as on one that can.
#[test]
fn an_open_empties_a_host_file_reached_by_links() {
    const O_TRUNC: u64 = 0o1000;
    const O_APPEND: u64 = 0o2000;
    let (mut e, folder) = start_up("emptied-by-links");
    for (target, link) in [("/l", "/chain"), ("data/f", "/r"), ("r", "/chain-r")] {
        assert_eq!(e.two(SYMLINK, target, link), 0);
    }
    let mut names = vec!["/data/f", "/l", "/chain", "/r", "/chain-r"];
    // A Windows host makes links only for some users.
    if cfg!(unix) {
        for (target, link) in [
            ("f", "/data/r"),
            ("r", "/data/chain"),
            ("/data/f", "/data/l"),
        ] {
            assert_eq!(e.two(SYMLINK, target, link), 0);
        }
        names.extend(["/data/r", "/data/chain", "/data/l"]);
    }
    let other = opened(&mut e, "/other", 0o101);
    assert_eq!(e.call(CLOSE, [other, 0, 0, 0, 0]), 0);
    let mut failed = Vec::new();
    for marked in [false, true] {
        if marked {
            assert_eq!(asked_of(&mut e, "/other"), 0);
        }
        for name in &names {
            for flags in [O_TRUNC, O_TRUNC | 1, O_TRUNC | 2, O_TRUNC | O_APPEND | 1] {
                std::fs::write(folder.0.join("f"), b"bytes").unwrap();
                let fd = e.on(OPEN, name, [flags, 0]);
                let size = std::fs::metadata(folder.0.join("f")).unwrap().len();
                if fd < 0 || size != 0 {
                    failed.push(format!("{name} {flags:o} {marked}: {fd}, {size}"));
                }
                if let Ok(fd) = u64::try_from(fd) {
                    assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
                }
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
}
/// A mount does not become read-only while an open that empties one of its
/// files waits for a fanotify group's answer, whatever its access mode.
#[test]
fn an_open_that_waits_to_empty_a_file_keeps_its_mount_writable() {
    let (mut e, _folder) = start_up("waits");
    assert_eq!(asked_of(&mut e, "/data/f"), 0);
    let read_only = |e: &mut Env, on: u64| {
        let at = e.put(1, "/data");
        e.call(MOUNT, [0, at, 0, MS_REMOUNT | MS_BIND | on, 0])
    };
    for flags in [0o1000, 0o1001, 0o3001] {
        // As a system call's open, whose groups are asked once it is made.
        let asks = crate::fanotify::gather();
        let waits = e.k.files.fs().whole().open(b"/data/f", flags, 0).unwrap();
        drop(asks);
        assert!(waits.empties(), "{flags:o}");
        assert_eq!(read_only(&mut e, MS_RDONLY), EBUSY, "{flags:o}");
        drop(waits);
        assert_eq!(read_only(&mut e, MS_RDONLY), 0, "{flags:o}");
        assert_eq!(read_only(&mut e, 0), 0, "{flags:o}");
    }
}

/// The link of such a file's descriptor still leads to it in a copy of the
/// mount namespace, whose mounts have numbers of their own.
#[test]
fn a_file_reached_by_a_link_is_found_in_a_copy_of_the_namespace() {
    const O_RDWR: u64 = 2;
    let (mut e, _folder) = start_up("copied");
    let fd = opened(&mut e, "/l", 0);
    let link = format!("/proc/self/fd/{fd}");
    for (flags, owner) in [(0, 1), (CLONE_NEWNS, 2)] {
        assert_eq!(e.call(UNSHARE, [flags, 0, 0, 0, 0]), 0);
        assert!(e.on(OPEN, &link, [O_RDWR, 0]) >= 0, "{flags}");
        // Not its mode, which a Windows host changes only by a file it writes.
        assert_eq!(e.on(CHOWN, &link, [owner, 0]), 0, "{flags}");
        assert_eq!(status(&mut e, "/data/f").1, owner, "{flags}");
    }
}

/// The link of a symbolic link's descriptor changes it once it has another
/// name or none, not what took its name.
#[test]
fn a_renamed_or_removed_symbolic_link_changes_by_its_descriptors_link() {
    const RENAME: u64 = 82;
    for removed in [false, true] {
        for taken in [false, true] {
            let mut e = made();
            assert_eq!(e.two(SYMLINK, "f", "/tmp/a/l"), 0);
            let fd = opened(&mut e, "/tmp/a/l", O_PATH | O_NOFOLLOW);
            let gone = if removed {
                e.on(UNLINK, "/tmp/a/l", [0, 0])
            } else {
                e.two(RENAME, "/tmp/a/l", "/tmp/a/m")
            };
            assert_eq!(gone, 0);
            if taken {
                assert_eq!(e.two(SYMLINK, "f", "/tmp/a/l"), 0);
            }
            let label = format!("{removed} {taken}");
            let times = [7u64, 0, 8, 0].map(u64::to_le_bytes).concat();
            e.m.write(GuestAddr(TIMES), &times).unwrap();
            let link = e.put(1, &format!("/proc/self/fd/{fd}"));
            let here = (-100i64) as u64;
            assert_eq!(e.call(CHOWN, [link, 5, 6, 0, 0]), 0, "{label}");
            assert_eq!(e.call(UTIMENSAT, [here, link, TIMES, 0, 0]), 0, "{label}");
            if !removed {
                let (_, owner, group, _, time) = status(&mut e, "/tmp/a/m");
                assert_eq!((owner, group, time), (5, 6, 8), "{label}");
            }
            if taken {
                assert_eq!(status(&mut e, "/tmp/a/l").1, 0, "{label}");
            }
        }
    }
}

/// An open by a descriptor's link is on the mount the descriptor is on, where
/// another one shows the file at its path now.
#[test]
fn an_open_by_a_descriptors_link_is_on_its_own_mount() {
    const FSTAT: u64 = 5;
    const OUT: u64 = 0x60_5100;
    const TRUNC: u64 = 0o1000;
    for own_read_only in [false, true] {
        let mut e = made();
        assert_eq!(e.on(MKNOD, "/tmp/a/f", [0o100644, 0]), 0);
        assert_eq!(e.on(76, "/tmp/a/f", [5, 0]), 0);
        bind(&mut e, "/tmp/a", if own_read_only { MS_RDONLY } else { 0 });
        let fd = opened(&mut e, "/tmp/b/f", 0);
        bind(&mut e, "/tmp/a", if own_read_only { 0 } else { MS_RDONLY });
        let link = format!("/proc/self/fd/{fd}");
        for flags in [2, 1, TRUNC, 2 | TRUNC] {
            let got = e.on(OPEN, &link, [flags, 0]);
            assert_eq!(
                got.min(0),
                if own_read_only { EROFS } else { 0 },
                "{flags:o}"
            );
        }
        assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
        let size = e.m.read_u64(GuestAddr(OUT + 48)).unwrap();
        assert_eq!(size, if own_read_only { 5 } else { 0 });
        // One of a folder asks for a folder still.
        assert_eq!(e.on(OPEN, &link, [0o200000, 0]), -20);
    }
}
/// Where the descriptor `fd` says its file is.
fn named(e: &mut Env, fd: u64) -> String {
    const OUT: u64 = 0x60_6000;
    let length = e.on(89, &format!("/proc/self/fd/{fd}"), [OUT, 200]);
    let Ok(length) = usize::try_from(length) else {
        return format!("{length}");
    };
    let mut bytes = vec![0; length];
    e.m.read(GuestAddr(OUT), &mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}
/// The name a removed file has once its mount is detached, or once a rename
/// took it out of the root of its mount: the same while it is open on a copy
/// of that mount too. The list of open files has no fixed order, so each is
/// tried often.
#[test]
fn a_copy_of_a_mount_leaves_a_removed_files_name_as_it_is() {
    const OPEN_TREE: u64 = 428;
    let mut got = std::collections::BTreeMap::new();
    for out in [false, true] {
        for copied in [false, true] {
            for _ in 0..60 {
                let mut e = made();
                assert_eq!(e.on(MKDIR, "/tmp/a/r", [0o755, 0]), 0);
                assert_eq!(e.on(MKDIR, "/tmp/a/r/d", [0o755, 0]), 0);
                bind(&mut e, "/tmp/a/r", 0);
                assert_eq!(e.on(MKNOD, "/tmp/b/d/f", [0o100644, 0]), 0);
                let fd = opened(&mut e, "/tmp/b/d/f", 0);
                assert_eq!(e.on(UNLINK, "/tmp/b/d/f", [0, 0]), 0);
                if copied {
                    let none = e.put(0, "");
                    let copy = e.call(OPEN_TREE, [fd, none, AT_EMPTY_PATH | 1, 0, 0]);
                    assert!(copy >= 0, "{copy}");
                    opened(&mut e, &format!("/proc/self/fd/{copy}"), 0);
                }
                let done = if out {
                    e.two(82, "/tmp/a/r/d", "/tmp/a/d")
                } else {
                    e.on(UMOUNT2, "/tmp/b", [MNT_DETACH, 0])
                };
                assert_eq!(done, 0);
                *got.entry((out, copied, named(&mut e, fd))).or_insert(0) += 1;
            }
        }
    }
    let mut wanted = std::collections::BTreeMap::new();
    for copied in [false, true] {
        wanted.insert((false, copied, "/d/f (deleted)".to_string()), 60);
        wanted.insert((true, copied, "/ (deleted)".to_string()), 60);
    }
    assert_eq!(got, wanted);
}
/// A file that an open made by way of links, the last of its path or one
/// before it, goes by the mount it was made on: once that is set read-only
/// or detached, or another covers it. `O_EXCL` follows no last link.
#[test]
fn a_file_made_by_way_of_a_link_goes_by_the_mount_it_was_made_on() {
    const CHDIR: u64 = 80;
    const CREAT: u64 = 0o102;
    const EXCL: u64 = 0o302;
    const EEXIST: i64 = -17;
    let linked = || {
        let mut e = made();
        bind(&mut e, "/tmp/a", 0);
        for (to, at) in [
            ("/tmp/b/new", "/tmp/l"),
            ("/tmp/b", "/tmp/d"),
            ("/proc/self/cwd", "/tmp/c"),
        ] {
            assert_eq!(e.two(SYMLINK, to, at), 0);
        }
        assert_eq!(e.on(CHDIR, "/tmp/b", [0, 0]), 0);
        e
    };
    assert_eq!(linked().on(OPEN, "/tmp/l", [EXCL, 0o644]), EEXIST);
    // By the descriptor that made it, or by a later one that only reads: a
    // writer keeps its mount from being set read-only.
    for (way, again) in [
        ("set", true),
        ("detached", true),
        ("covered", true),
        ("detached", false),
        ("covered", false),
    ] {
        for (path, flags) in [
            ("/tmp/l", CREAT),
            ("/tmp/d/new", CREAT),
            ("/tmp/d/new", EXCL),
            ("/tmp/b/new", EXCL),
            ("/tmp/c/new", CREAT),
            ("/tmp/c/new", EXCL),
        ] {
            let label = format!("{way} {again} {path} {flags:o}");
            let mut e = linked();
            let mut fd = opened(&mut e, path, flags);
            assert_eq!(e.on(CHMOD, "/tmp/a/new", [0o644, 0]), 0, "{label}");
            if again {
                assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
                fd = opened(&mut e, path, 0);
            }
            match way {
                "set" => bind(&mut e, "", MS_RDONLY),
                "detached" => assert_eq!(e.on(UMOUNT2, "/tmp/b", [MNT_DETACH, 0]), 0),
                _ => bind(&mut e, "/tmp/a", MS_RDONLY),
            }
            let (expected, mode) = if way == "set" {
                (EROFS, 0o644)
            } else {
                (0, 0o600)
            };
            assert_eq!(e.call(FCHMOD, [fd, 0o600, 0, 0, 0]), expected, "{label}");
            assert_eq!(status(&mut e, "/tmp/a/new").0, mode, "{label}");
        }
    }
}

/// A file keeps the mount it was opened on in use, however it was opened:
/// `umount2` of it is `EBUSY` until the file is closed.
#[test]
fn a_file_keeps_its_mount_in_use_however_it_was_opened() {
    const CLOSE: u64 = 3;
    const O_CREAT: u64 = 0o100;
    const O_EXCL: u64 = 0o200;
    const O_DIRECTORY: u64 = 0o200000;
    const O_NOFOLLOW: u64 = 0o400000;
    const O_TMPFILE: u64 = 0o20200000;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/a", [0o755, 0]), 0);
    for (to, at) in [("/tmp/a/f", "/tmp/to-f"), ("/tmp/a/new", "/tmp/to-new")] {
        assert_eq!(e.two(SYMLINK, to, at), 0);
    }
    // Whether it is opened again by its descriptor's link, then removed.
    let ways = [
        ("/tmp/a/f", 0, false, false),
        ("/tmp/a/f", 2, false, false),
        ("/tmp/a/f", 3, false, false),
        ("/tmp/a/new", 2 | O_CREAT, false, false),
        ("/tmp/a/new", 2 | O_CREAT | O_EXCL, false, false),
        ("/tmp/a/f", O_PATH, false, false),
        ("/tmp/a/f", 0, true, false),
        ("/tmp/a/f", O_PATH, true, false),
        ("/tmp/a/f", 0, false, true),
        ("/tmp/a", 2 | O_TMPFILE, false, false),
        ("/tmp/a", O_DIRECTORY, false, false),
        ("/tmp/a", O_PATH, false, false),
        ("/tmp/a/fifo", O_PATH, false, false),
        ("/tmp/a/fifo", O_NONBLOCK, false, false),
        ("/tmp/a/fifo", 2, false, false),
        ("/tmp/a/fifo", O_NONBLOCK, false, true),
        ("/tmp/a/fifo", 2, true, false),
        ("/tmp/a/link", O_PATH | O_NOFOLLOW, false, false),
        ("/tmp/a/nothing", O_PATH | O_NOFOLLOW, false, false),
        ("/tmp/a/link", 0, false, false),
        ("/tmp/to-f", 0, false, false),
        ("/tmp/to-new", 2 | O_CREAT, false, false),
    ];
    let mut wrong = Vec::new();
    for (path, flags, again, removed) in ways {
        let (at, kind) = (e.put(0, "/tmp/a"), e.put(1, "tmpfs"));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
        assert_eq!(e.on(MKNOD, "/tmp/a/f", [0o100644, 0]), 0);
        assert_eq!(e.on(MKNOD, "/tmp/a/fifo", [0o010644, 0]), 0);
        assert_eq!(e.two(SYMLINK, "f", "/tmp/a/link"), 0);
        assert_eq!(e.two(SYMLINK, "/none", "/tmp/a/nothing"), 0);
        let mut fd = opened(&mut e, path, flags);
        if again {
            let other = if flags & O_PATH == 0 { O_PATH } else { 0 };
            let link = opened(&mut e, &format!("/proc/self/fd/{fd}"), other);
            assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
            fd = link;
        }
        if removed {
            assert_eq!(e.on(UNLINK, path, [0, 0]), 0);
        }
        let open = e.on(UMOUNT2, "/tmp/a", [0, 0]);
        assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
        if open != EBUSY {
            wrong.push(format!("{path} {flags:o} {again} {removed}: {open}"));
            continue;
        }
        assert_eq!(e.on(UMOUNT2, "/tmp/a", [0, 0]), 0, "{path} {flags:o}");
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// An open by a descriptor's link does with the file it finds what an open by
/// its path does, whether the descriptor's own mount still shows it there or
/// not: the same refusals, and the same for a file it empties (`O_TRUNC`).
#[test]
fn an_open_by_a_descriptors_link_does_all_that_one_by_path_does() {
    const EISDIR: i64 = -21;
    const ENOTDIR: i64 = -20;
    const ENXIO: i64 = -6;
    const READ: u64 = 0;
    const READ_WRITE: u64 = 2;
    const CREAT: u64 = 0o100;
    const TRUNC: u64 = 0o1000;
    const DIRECTORY: u64 = 0o200000;
    const SETRESUID: u64 = 117;
    const INOTIFY_INIT1: u64 = 294;
    const INOTIFY_ADD_WATCH: u64 = 254;
    const SETXATTR: u64 = 188;
    const GETXATTR: u64 = 191;
    const ENODATA: i64 = -61;
    const OUT: u64 = 0x60_6000;
    const MODIFY: u32 = 2;
    const FLAGS: [u64; 10] = [
        0,
        1,
        2,
        CREAT,
        TRUNC,
        1 | TRUNC,
        2 | CREAT | TRUNC,
        DIRECTORY,
        O_PATH,
        O_PATH | DIRECTORY,
    ];
    for (kind, expected) in [
        (0o106755, [0, 0, 0, 0, 0, 0, 0, ENOTDIR, 0, ENOTDIR]),
        (
            0o040755,
            [0, EISDIR, EISDIR, EISDIR, EISDIR, EISDIR, EISDIR, 0, 0, 0],
        ),
        (0o010644, [0, ENXIO, 0, 0, 0, ENXIO, 0, ENOTDIR, 0, ENOTDIR]),
        (
            0o140644,
            [
                ENXIO, ENXIO, ENXIO, ENXIO, ENXIO, ENXIO, ENXIO, ENOTDIR, 0, ENOTDIR,
            ],
        ),
    ] {
        for way in ["path", "there", "covered", "hidden", "detached", "removed"] {
            for (flags, expected) in FLAGS.into_iter().zip(expected) {
                let label = format!("{kind:o} {way} {flags:o}");
                // The pipe of a FIFO is not opened there (being implemented,
                // in docs/guide/limitations.md).
                if kind == 0o010644
                    && matches!(way, "hidden" | "detached" | "removed")
                    && flags & (O_PATH | DIRECTORY) == 0
                {
                    continue;
                }
                let mut e = made();
                if kind == 0o040755 {
                    assert_eq!(e.on(MKDIR, "/tmp/a/f", [0o755, 0]), 0);
                } else {
                    assert_eq!(e.on(MKNOD, "/tmp/a/f", [kind, 0]), 0);
                }
                let regular = kind == 0o106755;
                if regular {
                    // The capability is `VFS_CAP_REVISION_2` with none set.
                    let caps = [0x0200_0000u32, 1, 0, 0, 0].map(u32::to_le_bytes).concat();
                    assert_eq!(e.on(76, "/tmp/a/f", [5, 0]), 0);
                    assert_eq!(e.on(CHOWN, "/tmp/a/f", [1000, 1000]), 0);
                    assert_eq!(e.on(CHMOD, "/tmp/a/f", [0o6755, 0]), 0);
                    e.m.write(GuestAddr(OUT), &caps).unwrap();
                    let (at, name) = (e.put(0, "/tmp/a/f"), e.put(1, "security.capability"));
                    assert_eq!(e.call(SETXATTR, [at, name, OUT, 20, 0]), 0, "{label}");
                } else {
                    assert_eq!(e.on(CHOWN, "/tmp/a/f", [1000, 1000]), 0);
                }
                bind(&mut e, "/tmp/a", 0);
                let fd = opened(&mut e, "/tmp/b/f", O_PATH);
                let reader = regular.then(|| opened(&mut e, "/tmp/b/f", 0));
                let watch = e.call(INOTIFY_INIT1, [O_NONBLOCK, 0, 0, 0, 0]) as u64;
                let at = e.put(0, "/tmp/b/f");
                let mask = u64::from(MODIFY);
                assert!(e.call(INOTIFY_ADD_WATCH, [watch, at, mask, 0, 0]) >= 0);
                match way {
                    "covered" => bind(&mut e, "/tmp/a", 0),
                    "hidden" => {
                        let (at, tmpfs) = (e.put(0, "/tmp/b"), e.put(1, "tmpfs"));
                        assert_eq!(e.call(MOUNT, [tmpfs, at, tmpfs, 0, 0]), 0);
                    }
                    "detached" => assert_eq!(e.on(UMOUNT2, "/tmp/b", [MNT_DETACH, 0]), 0),
                    "removed" => {
                        let folder = if kind == 0o040755 { 84 } else { UNLINK };
                        assert_eq!(e.on(folder, "/tmp/a/f", [0, 0]), 0);
                    }
                    _ => {}
                }
                assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
                let path = match way {
                    "path" => "/tmp/b/f".to_owned(),
                    _ => format!("/proc/self/fd/{fd}"),
                };
                let got = e.on(OPEN, &path, [flags | O_NONBLOCK, 0o644]);
                assert_eq!(got.min(0), expected, "{label}");
                let Some(reader) = reader else { continue };
                let emptied = flags & TRUNC != 0;
                assert_eq!(e.call(5, [reader, OUT, 0, 0, 0]), 0);
                let mode = e.m.read_u64(GuestAddr(OUT + 24)).unwrap() & 0o7777;
                let size = e.m.read_u64(GuestAddr(OUT + 48)).unwrap();
                let left = if emptied { (0, 0o755) } else { (5, 0o6755) };
                assert_eq!((size, mode), left, "{label}");
                // `fgetxattr`.
                let name = e.put(1, "security.capability");
                let capability = e.call(GETXATTR + 2, [reader, name, OUT, 20, 0]);
                assert_eq!(capability, if emptied { ENODATA } else { 20 }, "{label}");
                let heard = e.call(READ, [watch, OUT, 200, 0, 0]);
                assert_eq!(heard > 0, emptied, "{label} {heard}");
                if emptied {
                    let event = e.m.read_u64(GuestAddr(OUT)).unwrap() >> 32;
                    // With `IN_ATTRIB`, of the set-ID bits it lost.
                    assert_eq!(event as u32, MODIFY | 4, "{label}");
                }
                if got >= 0 && flags & 3 == READ_WRITE {
                    assert_eq!(e.call(1, [got as u64, OUT, 1, 0, 0]), 1, "{label}");
                }
            }
        }
    }
}
/// One that empties the file waits for a write in progress, as one by its path
/// does.
#[test]
fn an_open_by_link_with_o_trunc_waits_for_the_write_in_progress() {
    use std::sync::{Arc, atomic::AtomicBool, atomic::Ordering::SeqCst, mpsc};
    let mut e = made();
    assert_eq!(e.on(MKNOD, "/tmp/a/f", [0o100644, 0]), 0);
    let fd = opened(&mut e, "/tmp/a/f", 2);
    assert_eq!(e.on(UNLINK, "/tmp/a/f", [0, 0]), 0);
    let lock = e.k.files.descriptor(fd).unwrap().file.write_lock().unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let (holding, held) = mpsc::channel();
    let writer = {
        let done = Arc::clone(&done);
        std::thread::spawn(move || {
            let _whole = lock.lock().unwrap();
            holding.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(100));
            done.store(true, SeqCst);
        })
    };
    held.recv().unwrap();
    assert!(e.on(OPEN, &format!("/proc/self/fd/{fd}"), [0o1001, 0]) >= 0);
    assert!(done.load(SeqCst));
    writer.join().unwrap();
}
/// The groups that a file's open asks hear of it once, also where the host
/// or the file system opens no file again and the open by a descriptor's link
/// goes by the path.
#[test]
fn an_open_by_link_asks_for_permission_once_on_every_host() {
    const TRUNC: u64 = 0o1000;
    const OUT: u64 = 0x60_6000;
    const HOST: (&str, &str) = ("/data", "/data/f");
    const SYS: (&str, &str) = ("/sys", "/sys/kernel/time/aux_clocks/0/aux_clock_enable");
    for flags in [0, 1, TRUNC, 1 | TRUNC] {
        for ((mount, file), leased) in [(HOST, false), (HOST, true), (SYS, false)] {
            let what = format!("{file} {flags:o} {leased}");
            let (mut e, _folder) = if mount == HOST.0 {
                let (e, folder) = start_up(&format!("asked-{flags}-{leased}"));
                (e, Some(folder))
            } else {
                (Env::new(), None)
            };
            // SIGIO, of the lease's break.
            e.t.state.signal_mask |= 1 << (29 - 1);
            let fd = opened(&mut e, file, 0);
            // Another mount of the file system shows the file there.
            let at = e.put(0, mount);
            assert_eq!(e.call(MOUNT, [at, at, 0, MS_BIND, 0]), 0, "{what}");
            // FAN_CLASS_CONTENT | FAN_NONBLOCK, and FAN_OPEN_PERM.
            let fan = e.call(300, [0x6, 0, 0, 0, 0]) as u64;
            let at = e.put(0, file);
            let here = (-100i64) as u64;
            assert_eq!(e.call(301, [fan, 1, 0x1_0000, here, at]), 0, "{what}");
            if leased {
                // F_SETLEASE, F_RDLCK; an open that does not wait for it.
                assert_eq!(e.call(72, [fd, 1024, 0, 0, 0]), 0, "{what}");
            }
            let path = e.put(0, &format!("/proc/self/fd/{fd}"));
            assert!(e.call(57, [0; 5]) > 0);
            let (mut k, mut t) = e.k.take_child().unwrap();
            let m = k.take_spawn_memory().unwrap();
            let opener = std::thread::spawn(move || {
                use paludarium_cpu::reg;
                k.enter_thread(t.tid);
                t.cpu.gpr[reg::RAX] = OPEN;
                t.cpu.gpr[reg::RDI] = path;
                t.cpu.gpr[reg::RSI] = flags | O_NONBLOCK;
                let rip = t.cpu.rip;
                k.handle(&mut t, &m, paludarium_types::ExitReason::Syscall { rip });
                t.cpu.gpr[reg::RAX] as i64
            });
            let mut asked = 0;
            loop {
                let done = opener.is_finished();
                if e.call(0, [fan, OUT, 24, 0, 0]) == 24 {
                    asked += 1;
                    let file = e.m.read_u64(GuestAddr(OUT + 16)).unwrap() & 0xffff_ffff;
                    // FAN_ALLOW.
                    e.m.write_u64(GuestAddr(OUT), file | 1 << 32).unwrap();
                    assert_eq!(e.call(1, [fan, OUT, 8, 0, 0]), 8, "{what}");
                    assert_eq!(e.call(CLOSE, [file, 0, 0, 0, 0]), 0, "{what}");
                } else if done {
                    break;
                }
                std::thread::yield_now();
            }
            let got = opener.join().unwrap();
            // EWOULDBLOCK while the lease is being broken, by an open to write
            // alone: emptying the file does not break it.
            let breaks = leased && flags & 3 != 0;
            assert_eq!(got.min(0), if breaks { -11 } else { 0 }, "{what}");
            assert_eq!(asked, 1, "{what}");
        }
    }
}
/// The link of a descriptor from before the process had a mount namespace of
/// its own leads to no mount there, though another one is on that place now:
/// it is neither unmounted nor bound, nor takes a mount.
#[test]
fn a_link_from_another_namespace_names_no_mount_of_this_one() {
    const EINVAL: i64 = -22;
    let mut e = made();
    let tmpfs = |e: &mut Env| {
        let (at, kind) = (e.put(0, "/tmp/b"), e.put(1, "tmpfs"));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    };
    tmpfs(&mut e);
    let fd = opened(&mut e, "/tmp/b", O_PATH);
    assert_eq!(e.call(UNSHARE, [CLONE_NEWNS, 0, 0, 0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "/tmp/b", [MNT_DETACH, 0]), 0);
    tmpfs(&mut e);
    let link = format!("/proc/self/fd/{fd}");
    assert_eq!(e.on(UMOUNT2, &link, [MNT_DETACH, 0]), EINVAL);
    for (from, to) in [(&link[..], "/tmp/a"), ("/tmp/a", &link[..])] {
        let (from, to) = (e.put(0, from), e.put(1, to));
        assert_eq!(e.call(MOUNT, [from, to, 0, MS_BIND, 0]), EINVAL);
    }
    // The one mount there is the last.
    assert_eq!(e.on(UMOUNT2, "/tmp/b", [0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "/tmp/b", [0, 0]), EINVAL);
}

/// A write on an open FIFO gives its time to the FIFO's node, not to the file
/// of another mount that has its name and its number.
#[test]
fn a_write_on_a_fifo_gives_its_time_to_its_own_node_alone() {
    const NANOSLEEP: u64 = 35;
    const RENAME: u64 = 82;
    const FSTAT: u64 = 5;
    const STAT: u64 = 4;
    const WRITE: u64 = 1;
    /// The number of what `call` finds, and when it was last written.
    fn seen(e: &mut Env, call: u64, what: u64) -> (u64, u64) {
        let out = e.put(0x40, "");
        assert_eq!(e.call(call, [what, out, 0, 0, 0]), 0);
        let word = |at: u64| {
            let mut bytes = [0; 8];
            e.m.read(GuestAddr(out + at), &mut bytes).unwrap();
            u64::from_le_bytes(bytes)
        };
        (word(8), word(88))
    }
    let mut e = made();
    assert_eq!(e.on(MKNOD, "/tmp/a/f", [0o010_777, 0]), 0);
    let fd = e.on(OPEN, "/tmp/a/f", [2, 0]) as u64;
    let (number, made_at) = seen(&mut e, FSTAT, fd);
    let (at, kind) = (e.put(0, "/tmp/a"), e.put(1, "tmpfs"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    let same = (0..8).map(|n| format!("/tmp/a/{n}")).find(|name| {
        e.make(name);
        let name = e.put(1, name);
        seen(&mut e, STAT, name).0 == number
    });
    assert_eq!(e.two(RENAME, &same.unwrap(), "/tmp/a/f"), 0);
    let name = e.put(1, "/tmp/a/f");
    let before = seen(&mut e, STAT, name);
    assert_eq!(before.0, number);
    let second = e.put(2, "");
    e.m.write(GuestAddr(second), &[1_u64.to_le_bytes(), [0; 8]].concat())
        .unwrap();
    assert_eq!(e.call(NANOSLEEP, [second, 0, 0, 0, 0]), 0);
    assert_eq!(e.call(WRITE, [fd, name, 1, 0, 0]), 1);
    assert!(seen(&mut e, FSTAT, fd).1 > made_at);
    let name = e.put(1, "/tmp/a/f");
    assert_eq!(seen(&mut e, STAT, name), before);
}

/// A message queue's file system runs nothing: neither an exec of a queue nor
/// a mapping of one to run it gets as far as to find that it has no bytes.
#[test]
fn a_queue_is_neither_run_nor_mapped_to_run() {
    const MQ_OPEN: u64 = 240;
    const EXECVEAT: u64 = 322;
    const EACCES: i64 = -13;
    const ENODEV: i64 = -19;
    let mut e = Env::new();
    let name = e.put(0, "queue");
    let fd = e.call(MQ_OPEN, [name, 0o102, 0o700, 0, 0]) as u64;
    let none = e.put(0, "");
    assert_eq!(e.call(EXECVEAT, [fd, none, 0, 0, AT_EMPTY_PATH]), EACCES);
    for (prot, answer) in [(1, ENODEV), (5, EPERM)] {
        assert_eq!(e.call6(MMAP, [0, 4096, prot, 2, fd, 0]), answer, "{prot}");
    }
}
