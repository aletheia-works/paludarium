//! A file reached through a symbolic link into another mount is on its own
//! mount, and the link itself on the link's.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use crate::own_mount_tests::Folder;
use paludarium_types::GuestAddr;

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
