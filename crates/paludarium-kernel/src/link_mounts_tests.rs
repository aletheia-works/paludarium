//! A file reached through a symbolic link into another mount is on its own
//! mount, and the link itself on the link's.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use crate::own_mount_tests::Folder;
use paludarium_types::GuestAddr;
use paludarium_vfs::HostFs as _;

const WRITE: u64 = 1;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const STAT: u64 = 4;
const FSTAT: u64 = 5;
const LSTAT: u64 = 6;
const FCNTL: u64 = 72;
const FTRUNCATE: u64 = 77;
const MKDIR: u64 = 83;
const SYMLINK: u64 = 88;
const MKNOD: u64 = 133;
const MOUNT: u64 = 165;
const STATX: u64 = 332;
const GET_HINT: u64 = 1035;
const SET_HINT: u64 = 1036;
const HERE: u64 = (-100i64) as u64;
const OUT: u64 = 0x60_6000;

/// `/data` as another mount, from start-up or made since, with the file `f`,
/// to which the link `/links/l` leads. The start-up one's host folder, which
/// `name` tells apart, goes with the second value.
fn mounted(start_up: bool, name: &str) -> (Env, Option<Folder>) {
    let (mut e, folder) = if start_up {
        let (e, folder) = crate::own_mount_tests::start_up(name);
        (e, Some(folder))
    } else {
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/data", [0o755, 0]), 0);
        let (at, kind) = (e.put(1, "/data"), e.put(2, "tmpfs"));
        assert_eq!(e.call(MOUNT, [at, at, kind, 0, 0]), 0);
        assert_eq!(e.on(MKNOD, "/data/f", [0o100_644, 0]), 0);
        (e, None)
    };
    assert_eq!(e.on(MKDIR, "/links", [0o755, 0]), 0);
    assert_eq!(e.two(SYMLINK, "/data/f", "/links/l"), 0);
    (e, folder)
}
fn device(e: &mut Env, call: u64, path: &str) -> u64 {
    assert_eq!(e.on(call, path, [OUT, 0]), 0, "{path}");
    e.m.read_u64(GuestAddr(OUT)).unwrap()
}
#[test]
fn a_link_and_its_file_on_another_mount_have_the_device_and_mount_of_each() {
    for start_up in [true, false] {
        let (mut e, _folder) = mounted(start_up, "link-device");
        let e = &mut e;
        let (file, link) = (device(e, STAT, "/data/f"), device(e, STAT, "/links"));
        assert_ne!(file, link);
        assert_eq!(device(e, STAT, "/links/l"), file, "stat, {start_up}");
        assert_eq!(device(e, LSTAT, "/links/l"), link, "lstat, {start_up}");
        // Opened, and the link itself (`O_PATH | O_NOFOLLOW`).
        for (flags, own) in [(0, file), (0o10_400_000, link)] {
            let fd = e.on(OPEN, "/links/l", [flags, 0]);
            assert_eq!(e.call(FSTAT, [fd as u64, OUT, 0, 0, 0]), 0);
            let got = e.m.read_u64(GuestAddr(OUT)).unwrap();
            assert_eq!(got, own, "fstat, {flags:o} {start_up}");
        }
        let mount = |e: &mut Env, path: &str, flags: u64| {
            let at = e.put(0, path);
            // `STATX_MNT_ID`.
            assert_eq!(e.call(STATX, [HERE, at, flags, 0x1000, OUT]), 0);
            e.m.read_u64(GuestAddr(OUT + 144)).unwrap()
        };
        let (file, link) = (mount(e, "/data/f", 0), mount(e, "/links", 0));
        assert_ne!(file, link);
        assert_eq!(mount(e, "/links/l", 0), file, "statx, {start_up}");
        assert_eq!(mount(e, "/links/l", 0x100), link, "statx, {start_up}");
    }
}
/// A bind mount has the device of what it binds, but an ID of its own.
#[test]
fn a_link_into_a_bind_mount_of_its_own_file_system_is_on_its_own_mount() {
    const LINK: u64 = 86;
    const MS_BIND: u64 = 4096;
    let (mut e, _) = mounted(false, "");
    assert_eq!(e.on(MKDIR, "/bound", [0o755, 0]), 0);
    let (from, at) = (e.put(1, "/data"), e.put(2, "/bound"));
    assert_eq!(e.call(MOUNT, [from, at, 0, MS_BIND, 0]), 0);
    assert_eq!(e.two(SYMLINK, "/bound/f", "/data/l"), 0);
    let mut mount = |path: &str, flags: u64| {
        let at = e.put(0, path);
        assert_eq!(e.call(STATX, [HERE, at, flags, 0x1000, OUT]), 0);
        e.m.read_u64(GuestAddr(OUT + 144)).unwrap()
    };
    let (own, bound) = (mount("/data", 0), mount("/bound", 0));
    assert_ne!(own, bound);
    assert_eq!(mount("/data/l", 0), bound);
    assert_eq!(mount("/data/l", 0x100), own);
    assert_eq!(e.two(LINK, "/data/l", "/bound/m"), -18);
    assert_eq!(e.two(LINK, "/data/l", "/data/m"), 0);
}
#[test]
fn a_file_opened_through_a_link_across_mounts_is_heard_of_in_its_own_folder() {
    // IN_OPEN, IN_MODIFY (the second one like it joins the first) and
    // IN_CLOSE_WRITE.
    const HEARD: [u32; 3] = [0x20, 0x2, 0x8];
    for start_up in [true, false] {
        let (mut e, _folder) = mounted(start_up, "link-heard");
        let e = &mut e;
        let watches = ["/data", "/links"].map(|folder| {
            let watch = e.call(294, [0o4000, 0, 0, 0, 0]) as u64;
            let at = e.put(0, folder);
            assert!(e.call(254, [watch, at, 0xfff, 0, 0]) >= 0);
            watch
        });
        let fd = e.on(OPEN, "/links/l", [1, 0]) as u64;
        assert_eq!(e.call(WRITE, [fd, OUT, 1, 0, 0]), 1);
        assert_eq!(e.call(FTRUNCATE, [fd, 0, 0, 0, 0]), 0);
        assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
        let mut heard = Vec::new();
        let got = e.call(0, [watches[0], OUT, 4096, 0, 0]);
        let mut at = 0;
        while (at as i64) < got {
            let mask = e.m.read_u64(GuestAddr(OUT + at + 4)).unwrap() as u32;
            let name = e.m.read_u64(GuestAddr(OUT + at + 8)).unwrap() >> 32;
            heard.push(mask);
            at += 16 + name;
        }
        assert_eq!(heard, HEARD, "{start_up}");
        let link = e.call(0, [watches[1], OUT, 4096, 0, 0]);
        assert_eq!(link, -11, "{start_up}");
    }
}
#[test]
fn an_open_through_a_link_across_mounts_breaks_the_files_lease() {
    const F_SETLEASE: u64 = 1024;
    const O_NONBLOCK: u64 = 0o4000;
    for start_up in [true, false] {
        let (mut e, _folder) = mounted(start_up, "link-lease");
        let e = &mut e;
        let fd = e.on(OPEN, "/data/f", [0, 0]) as u64;
        assert_eq!(e.call(FCNTL, [fd, F_SETLEASE, 0, 0, 0]), 0);
        let write = e.on(OPEN, "/links/l", [1 | O_NONBLOCK, 0]);
        assert_eq!(write, -11, "{start_up}");
    }
}
/// `RESOLVE_NO_XDEV` stops at a link into another mount only when it is
/// followed: the link itself is on the mount it was found on.
#[test]
fn a_walk_that_crosses_no_mount_reaches_a_link_into_another() {
    const NO_XDEV: u64 = 1;
    const NO_SYMLINKS: u64 = 4;
    const PATH_NOFOLLOW: u64 = 0o10_400_000;
    for start_up in [true, false] {
        let (mut e, _folder) = mounted(start_up, "link-walk");
        let folder = e.on(OPEN, "/links", [0o200_000, 0]) as u64;
        let mut open = |flags: u64, resolve: u64| {
            for (i, word) in [flags, 0, resolve].into_iter().enumerate() {
                let at = GuestAddr(OUT + i as u64 * 8);
                e.m.write_u64(at, word).unwrap();
            }
            let at = e.put(0, "l");
            e.call(437, [folder, at, OUT, 24, 0])
        };
        assert!(open(PATH_NOFOLLOW, NO_XDEV) >= 0, "{start_up}");
        assert_eq!(open(0, NO_XDEV), -18, "{start_up}");
        assert_eq!(open(0, NO_XDEV | NO_SYMLINKS), -40, "{start_up}");
    }
}
/// A link made on one file system takes nothing from the file of the same
/// inode number on another it leads to.
#[test]
fn a_link_made_to_a_file_of_its_inode_number_keeps_the_files_write_hint() {
    let (mut e, _) = mounted(false, "");
    assert_eq!(e.on(MKDIR, "/other", [0o755, 0]), 0);
    let (at, kind) = (e.put(1, "/other"), e.put(2, "tmpfs"));
    assert_eq!(e.call(MOUNT, [at, at, kind, 0, 0]), 0);
    let fd = e.on(OPEN, "/data/f", [2, 0]) as u64;
    e.m.write_u64(GuestAddr(OUT), 3).unwrap();
    assert_eq!(e.call(FCNTL, [fd, SET_HINT, OUT, 0, 0]), 0);
    assert_eq!(e.two(SYMLINK, "/data/f", "/other/l"), 0);
    let inode = |e: &mut Env, path: &str| {
        assert_eq!(e.on(LSTAT, path, [OUT, 0]), 0);
        e.m.read_u64(GuestAddr(OUT + 8)).unwrap()
    };
    assert_eq!(inode(&mut e, "/other/l"), inode(&mut e, "/data/f"));
    assert_eq!(e.call(FCNTL, [fd, GET_HINT, OUT, 0, 0]), 0);
    assert_eq!(e.m.read_u64(GuestAddr(OUT)).unwrap(), 3);
}
/// A start-up mount on `/data`, with the machine's own in-memory file `f`
/// shown in it.
fn in_memory() -> Env {
    let mut e = Env::new();
    let base = paludarium_vfs::MemFs::new();
    base.mkdir(b"/data", 0o755).unwrap();
    drop(base.open(b"/data/f", 0o102, 0o644).unwrap());
    let mut both = paludarium_vfs::MountedFs::new(base);
    let other = std::sync::Arc::new(paludarium_vfs::MemFs::new());
    both.mount(b"/data".to_vec(), other).unwrap();
    e.k.files.set_file_system(std::sync::Arc::new(both));
    e
}
fn mount_another(e: &mut Env) {
    assert_eq!(e.on(MKDIR, "/new", [0o755, 0]), 0);
    let (at, kind) = (e.put(1, "/new"), e.put(2, "tmpfs"));
    assert_eq!(e.call(MOUNT, [at, at, kind, 0, 0]), 0);
}
/// A file the machine keeps in memory below a start-up mount stays one file
/// to everything that tells files apart once anything else is mounted.
#[test]
fn an_in_memory_file_in_a_start_up_mount_stays_the_same_once_another_is_made() {
    const FLOCK: u64 = 73;
    const EXCLUSIVE_NOW: u64 = 2 | 4;
    let mut e = in_memory();
    let place = |e: &mut Env| {
        let at = e.put(0, "/data/f");
        assert_eq!(e.call(STATX, [HERE, at, 0, 0x1000, OUT]), 0);
        let mount = e.m.read_u64(GuestAddr(OUT + 144)).unwrap();
        (device(e, STAT, "/data/f"), mount)
    };
    let before = place(&mut e);
    assert_eq!(before.0, device(&mut e, STAT, "/data"));
    let fd = e.on(OPEN, "/data/f", [2, 0]) as u64;
    assert_eq!(e.call(WRITE, [fd, OUT, 5, 0, 0]), 5);
    e.m.write_u64(GuestAddr(OUT), 3).unwrap();
    assert_eq!(e.call(FCNTL, [fd, SET_HINT, OUT, 0, 0]), 0);
    assert_eq!(e.call(FLOCK, [fd, EXCLUSIVE_NOW, 0, 0, 0]), 0);
    // A shared mapping, written before the mount and after it.
    let map = e.call6(9, [0, 4096, 3, 1, fd, 0]) as u64;
    e.m.write(GuestAddr(map), b"A").unwrap();
    let watch = e.call(294, [0o4000, 0, 0, 0, 0]) as u64;
    let at = e.put(0, "/data/f");
    assert!(e.call(254, [watch, at, 0x20, 0, 0]) >= 0);

    mount_another(&mut e);
    assert_eq!(place(&mut e), before);
    assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
    assert_eq!(e.m.read_u64(GuestAddr(OUT)).unwrap(), before.0);
    let again = e.on(OPEN, "/data/f", [2, 0]) as u64;
    assert!(e.call(0, [watch, OUT, 64, 0, 0]) > 0, "IN_OPEN");
    assert_eq!(e.call(FCNTL, [again, GET_HINT, OUT, 0, 0]), 0);
    assert_eq!(e.m.read_u64(GuestAddr(OUT)).unwrap(), 3);
    assert_eq!(e.call(FLOCK, [again, EXCLUSIVE_NOW, 0, 0, 0]), -11);
    e.m.write(GuestAddr(map + 1), b"B").unwrap();
    assert_eq!(e.call(0, [again, OUT, 2, 0, 0]), 2);
    let mut read = [0; 2];
    e.m.read(GuestAddr(OUT), &mut read).unwrap();
    assert_eq!(&read, b"AB");
}
/// The same for a lease taken before the mount.
#[test]
fn a_lease_on_an_in_memory_file_in_a_start_up_mount_is_broken_after_another() {
    let mut e = in_memory();
    let fd = e.on(OPEN, "/data/f", [0, 0]) as u64;
    assert_eq!(e.call(FCNTL, [fd, 1024, 0, 0, 0]), 0);
    mount_another(&mut e);
    assert_eq!(e.on(OPEN, "/data/f", [1 | 0o4000, 0]), -11);
}
