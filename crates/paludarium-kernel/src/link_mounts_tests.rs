//! A file reached through a symbolic link into another mount is on its own
//! mount, and the link itself on the link's.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::fanotify_tests::Disk;
use crate::nosymfollow_tests::Env;
use crate::own_mount_tests::Folder;
use paludarium_types::GuestAddr;
use paludarium_vfs::{HostFs as _, MemFs, MountedFs};
use std::sync::Arc;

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
/// A link whose text ends in slashes leads to a directory alone, which is on
/// its own mount too.
#[test]
fn a_link_that_ends_in_slashes_is_on_the_mount_of_its_folder() {
    for start_up in [true, false] {
        let (mut e, _folder) = mounted(start_up, "link-slashes");
        let e = &mut e;
        assert_eq!(e.two(SYMLINK, "/data//", "/links/d"), 0);
        assert_eq!(e.two(SYMLINK, "/data/f/", "/links/s"), 0);
        let data = device(e, STAT, "/data");
        assert_eq!(device(e, STAT, "/links/d"), data, "{start_up}");
        assert_eq!(device(e, STAT, "/links/d/f"), data, "{start_up}");
        let fd = e.on(OPEN, "/links/d", [0o200_000, 0]);
        assert_eq!(e.call(FSTAT, [fd as u64, OUT, 0, 0, 0]), 0);
        let got = e.m.read_u64(GuestAddr(OUT)).unwrap();
        assert_eq!(got, data, "{start_up}");
        let link = device(e, STAT, "/links");
        assert_eq!(device(e, LSTAT, "/links/s"), link, "{start_up}");
        assert_eq!(e.on(STAT, "/links/s", [OUT, 0]), -20, "{start_up}");
        assert_eq!(e.on(OPEN, "/links/s", [0, 0]), -20, "{start_up}");
        // `O_CREAT`
        assert_eq!(e.on(OPEN, "/links/s", [0o100, 0o600]), -21, "{start_up}");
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
/// A file, each of its names, and a folder of the file system beside it.
struct Row {
    name: &'static str,
    /// The mount of its file system, from start-up unless `made`, none
    /// (`""`) for the machine's in-memory one, and its place there. It is
    /// made after others, so its inode number is free in the file system
    /// beside.
    file: (&'static str, &'static str),
    /// The other start-up mounts.
    others: &'static [&'static str],
    /// A bind mount or a tmpfs to make at the second path.
    made: Option<(&'static str, &'static str)>,
    names: &'static [&'static str],
    beside: &'static str,
}
const ROWS: [Row; 7] = [
    Row {
        name: "start-up",
        file: ("/data", "/f"),
        others: &[],
        made: None,
        names: &["/data/f"],
        beside: "/",
    },
    Row {
        name: "nested",
        file: ("/a/b", "/f"),
        others: &["/a"],
        made: None,
        names: &["/a/b/f"],
        beside: "/a",
    },
    Row {
        name: "in memory",
        file: ("", "/data/f"),
        others: &["/data"],
        made: None,
        names: &["/data/f"],
        beside: "/data",
    },
    Row {
        name: "in memory, the root covered",
        file: ("", "/f"),
        others: &["/"],
        made: None,
        names: &["/f"],
        beside: "/",
    },
    Row {
        name: "made on a start-up one",
        file: ("/data/over", "/f"),
        others: &["/data"],
        made: Some(("tmpfs", "/data/over")),
        names: &["/data/over/f"],
        beside: "/data",
    },
    Row {
        name: "bound",
        file: ("/data", "/f"),
        others: &[],
        made: Some(("/data", "/bound")),
        names: &["/bound/f", "/data/f"],
        beside: "/",
    },
    Row {
        name: "uncovered",
        file: ("/a", "/b/f"),
        others: &["/a/b"],
        made: Some(("/a", "/bound")),
        names: &["/bound/b/f"],
        beside: "/a/b",
    },
];
fn filled(fs: &MemFs, file: &str) {
    for i in 0..60 {
        drop(
            fs.open(format!("/before{i}").as_bytes(), 0o102, 0o644)
                .unwrap(),
        );
    }
    if let Some(end) = file.rfind('/').filter(|&end| end > 0) {
        fs.mkdir(&file.as_bytes()[..end], 0o755).unwrap();
    }
    drop(fs.open(file.as_bytes(), 0o102, 0o644).unwrap());
}
impl Row {
    fn env(&self) -> Env {
        let mut e = Env::new();
        let (at, file) = self.file;
        let base = MemFs::new();
        if at.is_empty() {
            filled(&base, file);
        }
        let mut fs = MountedFs::new(base);
        // The outer ones first, as their folders hold the inner ones.
        let mut points: Vec<_> = self.others.to_vec();
        let made = self.made.is_some_and(|(_, point)| point == at);
        points.extend((!at.is_empty() && !made).then_some(at));
        points.sort_unstable();
        for point in points {
            let mounted = MemFs::new();
            if point == at {
                filled(&mounted, file);
            }
            if point == "/a" && at != "/a" {
                mounted.mkdir(b"/b", 0o755).unwrap();
            }
            fs.mount(point.into(), Arc::new(Disk(mounted))).unwrap();
        }
        e.k.files.set_file_system(Arc::new(fs));
        if let Some((what, point)) = self.made {
            assert_eq!(e.on(MKDIR, point, [0o755, 0]), 0, "{}", self.name);
            let (from, at, kind) = (e.put(1, what), e.put(2, point), e.put(3, "tmpfs"));
            let flags = if what == "tmpfs" { 0 } else { 4096 };
            assert_eq!(e.call(MOUNT, [from, at, kind, flags, 0]), 0);
            if what == "tmpfs" {
                for i in 0..60 {
                    let name = format!("{point}/before{i}");
                    assert_eq!(e.on(MKNOD, &name, [0o100_644, 0]), 0);
                }
                assert_eq!(e.on(MKNOD, self.names[0], [0o100_644, 0]), 0);
            }
        }
        e
    }
    /// A file of the inode number of the row's in the other file system, or
    /// of the one it would have had were it not kept in memory.
    fn beside(&self, e: &mut Env) -> String {
        let inode = |e: &mut Env, path: &str| {
            assert_eq!(e.on(STAT, path, [OUT, 0]), 0, "{path}");
            e.m.read_u64(GuestAddr(OUT + 8)).unwrap()
        };
        let own = inode(e, self.names[0]);
        for i in 0..80 {
            let path = format!("{}/beside{i}", self.beside.trim_end_matches('/'));
            assert_eq!(e.on(MKNOD, &path, [0o100_644, 0]), 0, "{path}");
            let other = inode(e, &path);
            assert!(!self.file.0.is_empty() || other != own, "{}", self.name);
            if other == own % (1 << 47) {
                return path;
            }
        }
        panic!("{}: no file of inode {own}", self.name);
    }
}
/// The device of `path` and the ID of its mount, the same however asked.
fn place(e: &mut Env, path: &str) -> (u64, u64) {
    let own = device(e, STAT, path);
    assert_eq!(device(e, LSTAT, path), own, "lstat {path}");
    let at = e.put(0, path);
    assert_eq!(e.call(STATX, [HERE, at, 0, 0x1000, OUT]), 0);
    let numbers = e.m.read_u64(GuestAddr(OUT + 136)).unwrap();
    // A small device is its minor number alone.
    assert_eq!(numbers, own << 32, "statx {path}");
    let mount = e.m.read_u64(GuestAddr(OUT + 144)).unwrap();
    for flags in [0, 0o10_000_000] {
        let fd = e.on(OPEN, path, [flags, 0]) as u64;
        assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
        let opened = e.m.read_u64(GuestAddr(OUT)).unwrap();
        assert_eq!(opened, own, "fstat {flags:o} {path}");
        assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
    }
    (own, mount)
}
fn mount_another(e: &mut Env) {
    assert_eq!(e.on(MKDIR, "/new", [0o755, 0]), 0);
    let (at, kind) = (e.put(1, "/new"), e.put(2, "tmpfs"));
    assert_eq!(e.call(MOUNT, [at, at, kind, 0, 0]), 0);
}
/// Everything that tells files apart takes a file for one, by whatever name
/// and once something else is mounted, and never for the file of the same
/// inode number on the file system beside it.
#[test]
fn a_file_is_one_to_all_that_keep_something_of_it_wherever_it_is_mounted() {
    const FLOCK: u64 = 73;
    const EXCLUSIVE_NOW: u64 = 2 | 4;
    for row in &ROWS {
        let name = row.name;
        let mut e = row.env();
        let e = &mut e;
        let twin = row.beside(e);
        let fd = e.on(OPEN, row.names[0], [2, 0]) as u64;
        assert_eq!(e.call(WRITE, [fd, OUT, 5, 0, 0]), 5, "{name}");
        e.m.write_u64(GuestAddr(OUT), 3).unwrap();
        assert_eq!(e.call(FCNTL, [fd, SET_HINT, OUT, 0, 0]), 0);
        assert_eq!(e.call(FLOCK, [fd, EXCLUSIVE_NOW, 0, 0, 0]), 0);
        let map = e.call6(9, [0, 4096, 3, 1, fd, 0]) as u64;
        let watch = e.call(294, [0o4000, 0, 0, 0, 0]) as u64;
        let at = e.put(0, row.names[0]);
        assert!(e.call(254, [watch, at, 0x2, 0, 0]) >= 0);
        let places: Vec<_> = row.names.iter().map(|path| place(e, path)).collect();
        for (round, letter) in [(0, b"A"), (1, b"B")] {
            if round == 1 {
                mount_another(e);
            }
            e.m.write(GuestAddr(map), letter).unwrap();
            // The file beside it, which has bytes of its own.
            let other = place(e, &twin);
            if row.file.0.is_empty() {
                assert_eq!(other, places[0], "one mount to all: {name} {round}");
            } else {
                assert_ne!(other.0, places[0].0, "{name} {round}");
            }
            let other = e.on(OPEN, &twin, [2, 0]) as u64;
            assert_eq!(e.call(FCNTL, [other, GET_HINT, OUT, 0, 0]), 0);
            assert_eq!(e.m.read_u64(GuestAddr(OUT)).unwrap(), 0, "{name} {round}");
            assert_eq!(e.call(FLOCK, [other, EXCLUSIVE_NOW, 0, 0, 0]), 0, "{name}");
            e.m.write(GuestAddr(OUT), b"z").unwrap();
            assert_eq!(e.call(WRITE, [other, OUT, 1, 0, 0]), 1);
            assert_eq!(e.call(CLOSE, [other, 0, 0, 0, 0]), 0);
            assert_eq!(e.call(0, [watch, OUT, 64, 0, 0]), -11, "{name} {round}");
            for (path, before) in row.names.iter().zip(&places) {
                let what = format!("{name}, {path}, {round}");
                assert_eq!(place(e, path), *before, "{what}");
                assert_eq!(before.0, places[0].0, "{what}");
                let again = e.on(OPEN, path, [2, 0]) as u64;
                assert_eq!(e.call(FCNTL, [again, GET_HINT, OUT, 0, 0]), 0);
                assert_eq!(e.m.read_u64(GuestAddr(OUT)).unwrap(), 3, "{what}");
                assert_eq!(
                    e.call(FLOCK, [again, EXCLUSIVE_NOW, 0, 0, 0]),
                    -11,
                    "{what}"
                );
                assert_eq!(e.call(0, [again, OUT, 1, 0, 0]), 1);
                let mut read = [0];
                e.m.read(GuestAddr(OUT), &mut read).unwrap();
                assert_eq!(&read, letter, "{what}");
                assert_eq!(e.call(WRITE, [again, OUT, 1, 0, 0]), 1);
                assert!(e.call(0, [watch, OUT, 64, 0, 0]) > 0, "{what}");
                assert_eq!(e.call(CLOSE, [again, 0, 0, 0, 0]), 0);
            }
        }
    }
}
/// An open file stays on its mount once another file is mounted over its
/// name, one of the same file system too.
#[test]
fn a_file_covered_since_its_open_tells_the_mount_it_was_opened_on() {
    const BIND: u64 = 4096;
    for row in &ROWS {
        let mut e = row.env();
        let (name, path) = (row.name, row.names[0]);
        let (_, mount) = place(&mut e, path);
        let fd = e.on(OPEN, path, [0, 0]) as u64;
        assert_eq!(e.on(MKNOD, "/cover", [0o100_644, 0]), 0);
        let (from, at) = (e.put(1, "/cover"), e.put(2, path));
        assert_eq!(e.call(MOUNT, [from, at, at, BIND, 0]), 0, "{name}");
        assert_ne!(place(&mut e, path).1, mount, "{name}");
        let empty = e.put(0, "");
        assert_eq!(e.call(STATX, [fd, empty, 0x1000, 0x1000, OUT]), 0);
        let now = e.m.read_u64(GuestAddr(OUT + 144)).unwrap();
        assert_eq!(now, mount, "{name}");
        let info = e.on(OPEN, &format!("/proc/self/fdinfo/{fd}"), [0, 0]) as u64;
        let read = e.call(0, [info, OUT, 512, 0, 0]) as usize;
        let mut text = vec![0; read];
        e.m.read(GuestAddr(OUT), &mut text).unwrap();
        let text = String::from_utf8(text).unwrap();
        assert!(
            text.contains(&format!("mnt_id:\t{mount}\n")),
            "{name}: {text}"
        );
    }
}
/// A mount is one file system to a program, the files kept in memory that
/// show in it too: by `st_dev`, `f_fsid`, `mountinfo` and a mark on it.
#[test]
fn a_file_is_of_the_file_system_of_its_folder() {
    const STATFS: u64 = 137;
    for row in &ROWS {
        let mut e = row.env();
        let (name, path) = (row.name, row.names[0]);
        let folder = path.rsplit_once('/').unwrap().0;
        let folder = if folder.is_empty() { "/" } else { folder };
        let own = place(&mut e, path);
        assert_eq!(own.0, device(&mut e, STAT, folder), "{name}");
        let mut fsid = |path: &str| {
            assert_eq!(e.on(STATFS, path, [OUT, 0]), 0, "{name}");
            e.m.read_u64(GuestAddr(OUT + 56)).unwrap()
        };
        assert_eq!(fsid(path), fsid(folder), "{name}");
        let info = e.on(OPEN, "/proc/self/mountinfo", [0, 0]) as u64;
        let read = e.call(0, [info, OUT, 2048, 0, 0]) as usize;
        let mut text = vec![0; read];
        e.m.read(GuestAddr(OUT), &mut text).unwrap();
        let text = String::from_utf8(text).unwrap();
        let listed = text.lines().any(|line| {
            let mut words = line.split(' ');
            let id = words.next().unwrap().parse() == Ok(own.1);
            id && words.nth(1) == Some(&format!("0:{}", own.0))
        });
        assert!(listed, "{name}: {own:?} in {text}");
        // FAN_NONBLOCK, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_OPEN.
        let group = e.call(300, [2, 0, 0, 0, 0]) as u64;
        let at = e.put(0, folder);
        assert_eq!(e.call(301, [group, 0x101, 0x20, HERE, at]), 0, "{name}");
        assert!(e.on(OPEN, path, [0, 0]) >= 0);
        assert!(e.call(0, [group, OUT, 256, 0, 0]) > 0, "{name}");
    }
}
/// A walk from the file's folder crosses no mount to reach it, unless one is
/// mounted there, and a removed file cannot be linked again (`ENOENT`), but
/// in another mount (`EXDEV`).
#[test]
fn a_file_is_in_the_mount_of_its_folder_whatever_its_device() {
    const NO_XDEV: u64 = 1;
    const FOLDER: u64 = 0o200_000;
    let walk = |e: &mut Env, folder: &str, path: &str| {
        let fd = e.on(OPEN, folder, [FOLDER, 0]) as u64;
        for (i, word) in [0, 0, NO_XDEV].into_iter().enumerate() {
            e.m.write_u64(GuestAddr(OUT + i as u64 * 8), word).unwrap();
        }
        let at = e.put(0, path);
        e.call(437, [fd, at, OUT, 24, 0])
    };
    for row in &ROWS {
        let mut e = row.env();
        let (name, path) = (row.name, row.names[0]);
        let (folder, file) = path.rsplit_once('/').unwrap();
        let folder = if folder.is_empty() { "/" } else { folder };
        assert!(walk(&mut e, folder, file) >= 0, "{name}");
        // A mount of the same file system is another mount.
        if let Some((_, point)) = row.made {
            assert_eq!(walk(&mut e, "/", &path[1..]), -18, "{name} {point}");
        }
        assert_eq!(e.on(MKDIR, "/elsewhere", [0o755, 0]), 0);
        let (at, kind) = (e.put(1, "/elsewhere"), e.put(2, "tmpfs"));
        assert_eq!(e.call(MOUNT, [at, at, kind, 0, 0]), 0);
        let fd = e.on(OPEN, path, [0, 0]);
        assert_eq!(e.on(87, path, [0, 0]), 0, "{name}");
        let own = format!("/proc/self/fd/{fd}");
        for (new, error) in [
            (format!("{folder}/again"), -2),
            ("/elsewhere/again".into(), -18),
        ] {
            let (from, to) = (e.put(1, &own), e.put(2, &new));
            assert_eq!(
                e.call(265, [HERE, from, HERE, to, 0x400]),
                error,
                "{name} {new}"
            );
        }
    }
}
/// The same for a lease, which another mount made since does not hide.
#[test]
fn a_lease_is_broken_by_an_open_of_its_file_alone_wherever_it_is_mounted() {
    const F_SETLEASE: u64 = 1024;
    const WRITE_NOW: u64 = 1 | 0o4000;
    for row in &ROWS {
        for another in [false, true] {
            for path in row.names {
                let mut e = row.env();
                let twin = row.beside(&mut e);
                let fd = e.on(OPEN, row.names[0], [0, 0]) as u64;
                assert_eq!(e.call(FCNTL, [fd, F_SETLEASE, 0, 0, 0]), 0, "{}", row.name);
                if another {
                    mount_another(&mut e);
                }
                assert!(
                    e.on(OPEN, &twin, [WRITE_NOW, 0]) >= 0,
                    "{} {another}",
                    row.name
                );
                let own = e.on(OPEN, path, [WRITE_NOW, 0]);
                assert_eq!(own, -11, "{} {path} {another}", row.name);
            }
        }
    }
}
/// One function tells the mount of a name and of a descriptor: whatever is
/// mounted, and however the file is named, `link` and `rename` go on in its
/// mount and give `EXDEV` into another.
#[test]
fn a_file_is_linked_and_renamed_in_its_mount_however_it_is_named() {
    const RENAMEAT: u64 = 264;
    const LINKAT: u64 = 265;
    const UNLINK: u64 = 87;
    const EMPTY: u64 = 0x1000;
    const FOLLOW: u64 = 0x400;
    const UNNAMED: u64 = 0o20_200_002;
    // What is mounted, and where: from start-up without a type.
    let kinds = [
        ("", "/in"),
        ("", "/dev/shm/in"),
        ("start-up", "/data"),
        ("tmpfs", "/data"),
        ("tmpfs", "/dev/foo"),
        ("bind", "/data"),
        ("bind", "/dev/foo"),
    ];
    let mut wrong = Vec::new();
    for (kind, at) in kinds {
        let mut e = Env::new();
        if kind == "start-up" {
            let mut fs = MountedFs::new(MemFs::new());
            fs.mount(at.into(), Arc::new(Disk(MemFs::new()))).unwrap();
            e.k.files.set_file_system(Arc::new(fs));
        } else {
            let made = e.on(MKDIR, at, [0o755, 0]);
            assert!(made == 0 || made == -17, "{at}: {made}");
            assert_eq!(e.on(MKDIR, "/bound", [0o755, 0]), 0);
            let from = if kind == "bind" { "/bound" } else { "tmpfs" };
            let (from, on, tmpfs) = (e.put(1, from), e.put(2, at), e.put(3, "tmpfs"));
            let flags = if kind == "bind" { 4096 } else { 0 };
            if !kind.is_empty() {
                assert_eq!(e.call(MOUNT, [from, on, tmpfs, flags, 0]), 0, "{at}");
            }
        }
        // Another mount.
        assert_eq!(e.on(MKDIR, "/out", [0o755, 0]), 0);
        let (on, tmpfs) = (e.put(1, "/out"), e.put(2, "tmpfs"));
        assert_eq!(e.call(MOUNT, [on, on, tmpfs, 0, 0]), 0);
        let folder = e.on(OPEN, at, [0o200_000, 0]) as u64;
        let file = format!("{at}/f");
        let names = ["path", "dirfd", "empty", "proc", "removed", "unnamed"];
        for call in [LINKAT, RENAMEAT] {
            for way in names {
                for (to, same) in [("/out", false), (at, true)] {
                    e.on(UNLINK, &file, [0, 0]);
                    e.on(UNLINK, &format!("{at}/g"), [0, 0]);
                    assert_eq!(e.on(MKNOD, &file, [0o100_644, 0]), 0, "{file}");
                    let fd = match way {
                        "unnamed" => e.on(OPEN, at, [UNNAMED, 0o644]),
                        _ => e.on(OPEN, &file, [2, 0]),
                    };
                    // A host's folder has no unnamed files here.
                    if (kind, way) == ("start-up", "unnamed") {
                        assert_eq!(fd, -95);
                        continue;
                    }
                    assert!(fd >= 0, "{kind} {at} {way}: {fd}");
                    let fd = fd as u64;
                    if way == "removed" {
                        assert_eq!(e.on(UNLINK, &file, [0, 0]), 0);
                    }
                    let (dir, name, flags) = match way {
                        "path" => (HERE, file.clone(), 0),
                        "dirfd" => (folder, "f".into(), 0),
                        "proc" => (HERE, format!("/proc/self/fd/{fd}"), FOLLOW),
                        _ => (fd, String::new(), EMPTY),
                    };
                    let (from, new) = (e.put(0, &name), e.put(1, &format!("{to}/g")));
                    let flags = if call == LINKAT { flags } else { 0 };
                    let got = e.call(call, [dir, from, HERE, new, flags]);
                    let expected = match (way, call, same) {
                        // Its name is one of `/proc`, or none.
                        ("proc", RENAMEAT, _) => -18,
                        ("empty" | "removed" | "unnamed", RENAMEAT, _) => -2,
                        (_, _, false) => -18,
                        ("removed", _, true) => -2,
                        _ => 0,
                    };
                    if got != expected {
                        let call = if call == LINKAT { "link" } else { "rename" };
                        wrong.push(format!(
                            "{kind} {at} {way} {call} to {to}: {got}, not {expected}"
                        ));
                    }
                    e.call(CLOSE, [fd, 0, 0, 0, 0]);
                }
            }
        }
        // A walk that crosses no mount (`RESOLVE_NO_XDEV`) stops above one.
        assert_eq!(e.on(MKNOD, &format!("{at}/walked"), [0o100_644, 0]), 0);
        let (above, last) = at.rsplit_once('/').unwrap();
        let above = e.on(
            OPEN,
            if above.is_empty() { "/" } else { above },
            [0o200_000, 0],
        ) as u64;
        let into = if kind.is_empty() { 0 } else { -18 };
        for (dir, name, expected) in [
            (folder, "walked".to_owned(), 0),
            (above, format!("{last}/walked"), into),
        ] {
            for (i, word) in [0, 0, 1].into_iter().enumerate() {
                e.m.write_u64(GuestAddr(OUT + i as u64 * 8), word).unwrap();
            }
            let path = e.put(0, &name);
            let got = e.call(437, [dir, path, OUT, 24, 0]).min(0);
            if got != expected {
                wrong.push(format!(
                    "{kind} {at}: a walk to {name}: {got}, not {expected}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
/// A walk with `RESOLVE_NO_XDEV` stays on the mount its directory was opened
/// on, whatever has been mounted over that directory since, until it comes back
/// to the directory, where that is on top.
#[test]
fn a_walk_that_crosses_no_mount_starts_on_the_mount_its_folder_is_held_on() {
    const FCHDIR: u64 = 81;
    const OPENAT2: u64 = 437;
    let mut wrong = Vec::new();
    for kind in ["itself", "bind", "tmpfs"] {
        for at in ["/dir", "/dev/dir"] {
            let mut e = Env::new();
            let up = at.trim_end_matches("dir");
            for folder in [at, &format!("{at}/sub"), "/other", "/other/sub"] {
                assert_eq!(e.on(MKDIR, folder, [0o755, 0]), 0, "{folder}");
            }
            for file in [
                &format!("{at}/name"),
                "/other/name",
                &format!("{up}sibling"),
            ] {
                assert_eq!(e.on(MKNOD, file, [0o100_644, 0]), 0, "{file}");
            }
            assert_eq!(e.two(SYMLINK, "/", &format!("{up}top")), 0);
            let sub = format!("{at}/sub");
            let open = |e: &mut Env| {
                [at, &sub].map(|path| {
                    let fd = e.on(OPEN, path, [0o200_000, 0]);
                    assert!(fd >= 0, "{path}: {fd}");
                    fd as u64
                })
            };
            let before = open(&mut e);
            let from = match kind {
                "itself" => at,
                "bind" => "/other",
                _ => "tmpfs",
            };
            let flags = if kind == "tmpfs" { 0 } else { 4096 };
            let (from, on, tmpfs) = (e.put(1, from), e.put(2, at), e.put(3, "tmpfs"));
            assert_eq!(e.call(MOUNT, [from, on, tmpfs, flags, 0]), 0);
            if kind == "tmpfs" {
                assert_eq!(e.on(MKDIR, &sub, [0o755, 0]), 0);
                assert_eq!(e.on(MKNOD, &format!("{at}/name"), [0o100_644, 0]), 0);
            }
            let after = open(&mut e);
            // From the folder and from the one in it: what the walk without
            // the flag reaches, and whether it leaves the mount of the folder
            // opened before the mount was made, and after.
            let top = if up == "/" { 0 } else { -18 };
            let walks = [
                (0, ".", 0, 0),
                (0, "..", 0, -18),
                (0, "../sibling", 0, -18),
                (0, "../top", top, -18),
                (0, "../dir", -18, -18),
                (0, "../dir/name", -18, -18),
                (0, "name", 0, 0),
                (0, "sub/../name", -18, 0),
                (0, "sub/../../sibling", -18, -18),
                (1, "..", -18, 0),
                (1, "../name", -18, 0),
                (1, "../..", -18, -18),
                (1, "../../sibling", -18, -18),
            ];
            for (which, name, held, new) in walks {
                for (when, dir, stays) in [
                    ("before", before[which], held),
                    ("after", after[which], new),
                ] {
                    for (flag, expected) in [(0, 0), (2, 0), (1, stays)] {
                        for by in ["descriptor", "working folder"] {
                            let from = if by == "descriptor" { dir } else { HERE };
                            assert_eq!(e.call(FCHDIR, [dir, 0, 0, 0, 0]), 0);
                            for (i, word) in [0, 0, flag].into_iter().enumerate() {
                                e.m.write_u64(GuestAddr(OUT + i as u64 * 8), word).unwrap();
                            }
                            let path = e.put(0, name);
                            let got = e.call(OPENAT2, [from, path, OUT, 24, 0]);
                            if got >= 0 {
                                e.call(CLOSE, [got as u64, 0, 0, 0, 0]);
                            }
                            if got.min(0) != expected {
                                wrong.push(format!(
                                    "{kind} on {at}, {by} {which} opened {when}, {name} with {flag}: {got}, not {expected}"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
/// The mounts of a machine as Linux keeps them, each on a place of another, and
/// the walk of a path from a directory of one of them.
struct Model(Vec<(&'static str, usize)>);
impl Model {
    /// The mount on top at `place` of the mount `on`.
    fn top(&self, mut on: usize, place: &str) -> usize {
        while let Some(over) = (1..self.0.len()).find(|&m| self.0[m] == (place, on)) {
            on = over;
        }
        on
    }
    /// Whether a walk with `RESOLVE_NO_XDEV` and `resolve` of `path` from
    /// `start`, a directory of the mount `on`, reaches its end.
    fn reaches(&self, mut on: usize, start: &str, path: &str, resolve: u64) -> bool {
        let (beneath, in_root) = (resolve & 8 != 0, resolve & 0x10 != 0);
        let root = if beneath || in_root { start } else { "/" };
        // An absolute link leaves a walk that knows no root yet: one from a
        // directory learns the process's as its first `..` asks for it
        // (`nd_jump_root`, `handle_dots`).
        let mut rooted = in_root || path.starts_with('/');
        // A path from the process's root starts there, and not at `start`.
        if path.starts_with('/') && root == "/" {
            on = self.top(0, "/");
        }
        let mut place = start.to_owned();
        let mut pending: Vec<String> = Vec::new();
        let mut next = path.to_owned();
        loop {
            if next.starts_with('/') {
                // Back to the root, the process's or the walk's own.
                if beneath || !rooted || !in_root && self.top(0, "/") != on {
                    return false;
                }
                root.clone_into(&mut place);
            }
            pending.extend(next.rsplit('/').map(str::to_owned));
            next.clear();
            while let Some(name) = pending.pop() {
                rooted |= name == "..";
                match &name[..] {
                    "" | "." => continue,
                    ".." if place == root => {
                        if beneath {
                            return false;
                        }
                    }
                    ".." if on != 0 && place == self.0[on].0 => return false,
                    ".." => {
                        let end = place.rfind('/').unwrap().max(1);
                        place.truncate(end);
                    }
                    _ => {
                        if place != "/" {
                            place.push('/');
                        }
                        place.push_str(&name);
                    }
                }
                if self.top(on, &place) != on {
                    return false;
                }
                if name == "abs" || name == "back" {
                    let end = place.rfind('/').unwrap().max(1);
                    place.truncate(end);
                    next = if name == "abs" {
                        "/name"
                    } else {
                        "../dir/name"
                    }
                    .into();
                    break;
                }
            }
            if next.is_empty() {
                return true;
            }
        }
    }
}
/// What each directory of the walks below holds.
const FOLDERS: [&str; 11] = [
    "",
    "/child",
    "/child/dir",
    "/sub",
    "/sub/dir",
    "/dir",
    "/dir/child",
    "/dir/child/dir",
    "/dir/sub",
    "/dir/sub/dir",
    "/dir/dir",
];
/// A walk that crosses no mount goes as the model's does, wherever its directory
/// is, whatever covers that since it was opened, and whatever else is mounted
/// there: from a descriptor and from the working directory.
#[test]
fn a_walk_that_crosses_no_mount_goes_as_on_a_tree_of_mounts() {
    const FCHDIR: u64 = 81;
    const OPENAT2: u64 = 437;
    let filled = |fs: &MemFs, folders: &[&str]| {
        for folder in folders {
            if !folder.is_empty() {
                fs.mkdir(folder.as_bytes(), 0o755).unwrap();
            }
            for file in ["name", "f"] {
                drop(
                    fs.open(format!("{folder}/{file}").as_bytes(), 0o102, 0o644)
                        .unwrap(),
                );
            }
            for (to, link) in [("/name", "abs"), ("../dir/name", "back")] {
                let link = format!("{folder}/{link}");
                fs.symlink(to.as_bytes(), link.as_bytes()).unwrap();
            }
        }
    };
    let fill = |e: &mut Env, at: &str, folders: &[&str]| {
        for folder in folders {
            let made = e.on(MKDIR, &format!("{at}{folder}"), [0o755, 0]);
            assert!(made == 0 || made == -17, "{at}{folder}: {made}");
            for file in ["name", "f"] {
                assert_eq!(
                    e.on(MKNOD, &format!("{at}{folder}/{file}"), [0o100_644, 0]),
                    0
                );
            }
            for (to, link) in [("/name", "abs"), ("../dir/name", "back")] {
                assert_eq!(e.two(SYMLINK, to, &format!("{at}{folder}/{link}")), 0);
            }
        }
    };
    // The folders of what is on `/m/dir`, and of what is on `child` there.
    let inside = ["", "/child", "/child/dir", "/sub", "/sub/dir", "/dir"];
    let least = ["", "/dir"];
    let mut wrong = Vec::new();
    let mut walks = 0;
    for kind in ["none", "start-up", "tmpfs", "bind"] {
        for below in [false, true] {
            for cover in ["none", "itself", "bind", "tmpfs", "two"] {
                for on_cover in [false, true] {
                    if kind == "none" && below || cover == "none" && on_cover {
                        continue;
                    }
                    let mut model = Model(vec![("/", 0)]);
                    let mut e = Env::new();
                    let mount = |e: &mut Env, from: &str, at: &str| {
                        let bind = if from == "tmpfs" { 0 } else { 4096 };
                        let (from, on, kind) = (e.put(1, from), e.put(2, at), e.put(3, "tmpfs"));
                        assert_eq!(e.call(MOUNT, [from, on, kind, bind, 0]), 0, "{at}");
                    };
                    if kind == "start-up" {
                        let mut fs = MountedFs::new(MemFs::new());
                        let outer = MemFs::new();
                        filled(&outer, &FOLDERS);
                        fs.mount(b"/m".to_vec(), Arc::new(Disk(outer))).unwrap();
                        if below {
                            let inner = MemFs::new();
                            filled(&inner, &least);
                            (fs.mount(b"/m/dir/child".to_vec(), Arc::new(Disk(inner)))).unwrap();
                        }
                        e.k.files.set_file_system(Arc::new(fs));
                    }
                    assert_eq!(e.on(MKNOD, "/name", [0o100_644, 0]), 0);
                    fill(&mut e, "/dir", &[""]);
                    fill(&mut e, "/source", &FOLDERS);
                    let from = if kind == "tmpfs" { "tmpfs" } else { "/source" };
                    match kind {
                        "none" => fill(&mut e, "/m", &FOLDERS),
                        "start-up" => {}
                        _ => {
                            assert_eq!(e.on(MKDIR, "/m", [0o755, 0]), 0);
                            mount(&mut e, from, "/m");
                            if kind == "tmpfs" {
                                fill(&mut e, "/m", &FOLDERS);
                            }
                            if below {
                                mount(&mut e, from, "/m/dir/child");
                                if kind == "tmpfs" {
                                    fill(&mut e, "/m/dir/child", &least);
                                }
                            }
                        }
                    }
                    let held = usize::from(kind != "none");
                    if kind != "none" {
                        model.0.push(("/m", 0));
                    }
                    if below {
                        model.0.push(("/m/dir/child", held));
                    }
                    let starts = ["/m", "/m/dir", "/m/dir/sub"];
                    let open = |e: &mut Env| {
                        starts.map(|path| {
                            let fd = e.on(OPEN, path, [0o200_000, 0]);
                            assert!(fd >= 0, "{path}: {fd}");
                            fd as u64
                        })
                    };
                    let before = open(&mut e);
                    let mut top = held;
                    let covers: &[&str] = match cover {
                        "none" => &[],
                        "itself" => &["/m/dir"],
                        "bind" => &["/source/dir"],
                        "tmpfs" => &["tmpfs"],
                        _ => &["tmpfs", "/source/dir"],
                    };
                    for from in covers {
                        mount(&mut e, from, "/m/dir");
                        if *from == "tmpfs" {
                            fill(&mut e, "/m/dir", &inside);
                        }
                        model.0.push(("/m/dir", top));
                        top = model.0.len() - 1;
                    }
                    if on_cover {
                        mount(&mut e, "tmpfs", "/m/dir/child");
                        fill(&mut e, "/m/dir/child", &least);
                        model.0.push(("/m/dir/child", top));
                    }
                    let after = open(&mut e);
                    let paths = [
                        ".",
                        "..",
                        "name",
                        "child",
                        "child/f",
                        "child/..",
                        "child/dir/f",
                        "sub/../name",
                        "../name",
                        "../dir/name",
                        "../..",
                        "abs",
                        "back",
                        "/name",
                        "dir/../f",
                    ];
                    for (i, start) in starts.into_iter().enumerate() {
                        for (when, dir) in [("before", before[i]), ("after", after[i])] {
                            // `/m` is never covered; what is in `/m/dir` may be.
                            let on = if when == "after" && i > 0 { top } else { held };
                            for path in paths {
                                // The files that each directory has.
                                let short = i == 2
                                    && (path.contains("child")
                                        || path.contains("sub")
                                        || path.starts_with("dir"));
                                if short {
                                    continue;
                                }
                                for resolve in [1, 9, 0x11] {
                                    let reaches = model.reaches(on, start, path, resolve);
                                    // Listed in `limitations.md`: from a covered directory a
                                    // name leads to the cover's files, so not to a mount there.
                                    let hidden = on != top && i > 0 && on_cover;
                                    for by in ["descriptor", "working folder"] {
                                        let from = if by == "descriptor" { dir } else { HERE };
                                        assert_eq!(e.call(FCHDIR, [dir, 0, 0, 0, 0]), 0);
                                        for (i, word) in [0, 0, resolve].into_iter().enumerate() {
                                            e.m.write_u64(GuestAddr(OUT + i as u64 * 8), word)
                                                .unwrap();
                                        }
                                        let at = e.put(0, path);
                                        let got = e.call(OPENAT2, [from, at, OUT, 24, 0]);
                                        if got >= 0 {
                                            e.call(CLOSE, [got as u64, 0, 0, 0, 0]);
                                        }
                                        walks += 1;
                                        let listed =
                                            hidden && path.starts_with("child") && got == -18;
                                        if got.min(0) != if reaches { 0 } else { -18 } && !listed {
                                            wrong.push(format!("{kind}, below {below}, {cover} on it, on that {on_cover}: {path} with {resolve} from {start} opened {when} by {by}: {got}, not {reaches}"));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {walks}\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
/// An open that makes its file through a link makes it on the mount the link
/// leads to, which refuses it if it is read-only, whatever the link's own is.
#[test]
fn a_file_made_through_a_link_is_on_the_mount_it_leads_to() {
    const MS_RDONLY: u64 = 1;
    const MS_REMOUNT: u64 = 32;
    const CREATE: u64 = 0o101;
    const UNLINK: u64 = 87;
    for start_up in [true, false] {
        let (mut e, _folder) = mounted(start_up, "link-made");
        for (to, name) in [
            ("/data/new", "/links/new"),
            ("new", "/links/again"),
            ("/data/none/new", "/links/none"),
            ("/data/new/", "/links/slash"),
            ("/links/made", "/data/back"),
        ] {
            assert_eq!(e.two(SYMLINK, to, name), 0);
        }
        assert_eq!(e.open("/links/new", CREATE), 0, "{start_up}");
        assert_eq!(e.on(UNLINK, "/data/new", [0, 0]), 0);
        let at = e.put(1, "/data");
        let remount = [0, at, 0, MS_REMOUNT | MS_RDONLY, 0];
        assert_eq!(e.call(MOUNT, remount), 0);
        for name in ["/links/new", "/links/again", "/data/new"] {
            assert_eq!(e.open(name, CREATE), -30, "{name}, {start_up}");
        }
        assert_eq!(e.open("/links/none", CREATE), -2, "{start_up}");
        assert_eq!(e.open("/links/slash", CREATE), -21, "{start_up}");
        // A link on it leads out of it.
        assert_eq!(e.open("/data/back", CREATE), 0, "{start_up}");
        assert_eq!(e.on(UNLINK, "/links/made", [0, 0]), 0);
    }
}
