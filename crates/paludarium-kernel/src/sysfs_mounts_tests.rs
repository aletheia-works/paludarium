//! Mounts of sysfs: one superblock for each network namespace, which all
//! show the machine's files. The expected results are Linux 7.4's.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const DATA: u64 = 0x60_0000;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const READ: u64 = 0;
const FSTAT: u64 = 5;
const MKDIR: u64 = 83;
const READLINK: u64 = 89;
const CHMOD: u64 = 90;
const CHOWN: u64 = 92;
const MOUNT: u64 = 165;
const UMOUNT2: u64 = 166;
const UNSHARE: u64 = 272;
const FSOPEN: u64 = 430;
const FSCONFIG: u64 = 431;
const FSMOUNT: u64 = 432;
const MOVE_MOUNT: u64 = 429;
const INOTIFY_ADD_WATCH: u64 = 254;
const INOTIFY_INIT1: u64 = 294;
const IN_NONBLOCK: u64 = 0o4000;
const IN_DELETE_SELF: u64 = 0x400;
const MNT_DETACH: u64 = 2;
const CLONE_NEWNS: u64 = 0x2_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWNET: u64 = 0x4000_0000;
const MS_RDONLY: u64 = 1;
const MS_SYNCHRONOUS: u64 = 16;
const MS_REMOUNT: u64 = 32;
const MS_DIRSYNC: u64 = 128;
const MS_NOATIME: u64 = 1024;
const MS_BIND: u64 = 4096;
const MS_LAZYTIME: u64 = 1 << 25;
const FDCWD: u64 = -100_i64 as u64;

const EPERM: i64 = -1;
const EBUSY: i64 = -16;
const EINVAL: i64 = -22;
const EROFS: i64 = -30;

fn made() -> Env {
    let mut e = Env::new();
    for dir in ["/tmp/a", "/tmp/b"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    e
}
fn sysfs(e: &mut Env, at: &str, flags: u64, data: Option<&str>) -> i64 {
    let (source, at, kind) = (e.put(0, "s"), e.put(1, at), e.put(2, "sysfs"));
    let data = data.map_or(0, |data| e.put(3, data));
    e.call(MOUNT, [source, at, kind, flags, data])
}
fn remount(e: &mut Env, at: &str, flags: u64) -> i64 {
    let at = e.put(1, at);
    e.call(MOUNT, [0, at, 0, MS_REMOUNT | flags, 0])
}
fn stat(e: &mut Env, path: &str) -> [u64; 4] {
    assert_eq!(e.stat(path), 0, "{path}");
    let word = |at| e.m.read_u64(GuestAddr(DATA + 0x4000 + at)).unwrap();
    // st_dev, st_ino, st_mode and st_uid, st_gid.
    [word(0), word(8), word(24), u64::from(word(32) as u32)]
}
fn device(e: &mut Env, path: &str) -> u64 {
    stat(e, path)[0]
}
/// `st_dev` of the open file `fd`.
fn open_device(e: &mut Env, fd: u64) -> u64 {
    assert_eq!(e.call(FSTAT, [fd, DATA + 0x5000, 0, 0, 0]), 0);
    e.m.read_u64(GuestAddr(DATA + 0x5000)).unwrap()
}
/// The mount's and the superblock's `ro` or `rw` of the last mount on `at`.
fn access(e: &mut Env, at: &str) -> (String, String) {
    let line = shown(e, at);
    let first = |options: &str| options.split(',').next().unwrap().to_owned();
    (
        first(line.split(' ').nth(5).unwrap()),
        first(line.rsplit(' ').next().unwrap()),
    )
}
/// The superblock's options of the last mount on `at`.
fn super_options(e: &mut Env, at: &str) -> String {
    let line = shown(e, at);
    line.rsplit(' ').next().unwrap().to_owned()
}
/// mountinfo's line of the last mount on `at`.
fn shown(e: &mut Env, at: &str) -> String {
    let fd = e.on(OPEN, "/proc/self/mountinfo", [0, 0]) as u64;
    let mut text = Vec::new();
    loop {
        let n = e.call(READ, [fd, DATA + 0x6000, 0x1000, 0, 0]);
        assert!(n >= 0);
        if n == 0 {
            break;
        }
        let mut part = vec![0; n as usize];
        e.m.read(GuestAddr(DATA + 0x6000), &mut part).unwrap();
        text.extend(part);
    }
    e.call(CLOSE, [fd, 0, 0, 0, 0]);
    let text = String::from_utf8(text).unwrap();
    let mut found = text.lines().filter(|l| l.split(' ').nth(4) == Some(at));
    found.next_back().unwrap().to_owned()
}
/// The oldest message of the context `fs`.
fn log(e: &mut Env, fs: u64) -> String {
    let n = e.call(READ, [fs, DATA + 0x5000, 256, 0, 0]);
    let mut text = vec![0; usize::try_from(n).unwrap()];
    e.m.read(GuestAddr(DATA + 0x5000), &mut text).unwrap();
    String::from_utf8(text).unwrap()
}
fn pair(mount: &str, superblock: &str) -> (String, String) {
    (mount.to_owned(), superblock.to_owned())
}

/// Each mount shows the superblock of `/sys`, which none of the options
/// changes, and which takes no second mount at its root.
#[test]
fn a_mount_of_sysfs_shows_the_superblock_of_sys() {
    let mut e = made();
    let sys = device(&mut e, "/sys");
    assert_eq!(sysfs(&mut e, "/tmp/a", 0, Some("ro")), 0);
    assert_eq!(sysfs(&mut e, "/tmp/b", MS_RDONLY, None), 0);
    assert_eq!(device(&mut e, "/tmp/a"), sys);
    assert_eq!(device(&mut e, "/tmp/b/devices/system/cpu/online"), sys);
    assert_eq!(access(&mut e, "/tmp/a"), pair("rw", "rw"));
    assert_eq!(access(&mut e, "/tmp/b"), pair("ro", "rw"));
    for at in ["/sys", "/tmp/a", "/tmp/b"] {
        assert_eq!(sysfs(&mut e, at, 0, None), EBUSY, "{at}");
    }
    for data in ["bogus", "mode=755", "source=x"] {
        assert_eq!(sysfs(&mut e, "/tmp", 0, Some(data)), EINVAL, "{data}");
    }
    assert_eq!(e.on(CHMOD, "/tmp/b/kernel", [0o755, 0]), EROFS);
    // An open file keeps the mount it was opened on, and names its path.
    let file = "/tmp/a/devices/system/cpu/online";
    let fd = e.on(OPEN, file, [0, 0]) as u64;
    assert_eq!(e.on(UMOUNT2, "/tmp/a", [0, 0]), EBUSY);
    let link = e.put(0, &format!("/proc/self/fd/{fd}"));
    let n = e.call(READLINK, [link, DATA + 0x5000, 256, 0, 0]);
    let mut name = vec![0; usize::try_from(n).unwrap()];
    e.m.read(GuestAddr(DATA + 0x5000), &mut name).unwrap();
    assert_eq!(name, file.as_bytes());
    assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "/tmp/a", [0, 0]), 0);
    assert_ne!(device(&mut e, "/tmp/a"), sys);
}

/// A remount of any mount makes the superblock read-only for all, unless
/// `MS_BIND` asks for that mount alone.
#[test]
fn a_remount_of_sysfs_reaches_its_other_mounts() {
    let mut e = made();
    assert_eq!(sysfs(&mut e, "/tmp/a", 0, None), 0);
    assert_eq!(remount(&mut e, "/tmp/a", MS_BIND | MS_RDONLY), 0);
    assert_eq!(access(&mut e, "/tmp/a"), pair("ro", "rw"));
    assert_eq!(access(&mut e, "/sys"), pair("rw", "rw"));
    assert_eq!(remount(&mut e, "/tmp/a", MS_RDONLY), 0);
    assert_eq!(access(&mut e, "/sys"), pair("rw", "ro"));
    assert_eq!(e.on(CHMOD, "/sys/kernel", [0o755, 0]), EROFS);
    // A new mount leaves it so.
    assert_eq!(sysfs(&mut e, "/tmp/b", 0, None), 0);
    assert_eq!(access(&mut e, "/tmp/b"), pair("rw", "ro"));
    assert_eq!(remount(&mut e, "/tmp/b", 0), 0);
    assert_eq!(access(&mut e, "/sys"), pair("rw", "rw"));
    assert_eq!(e.on(CHMOD, "/sys/kernel", [0o755, 0]), 0);
}

/// Another network namespace has a superblock of its own, which its first
/// mount makes read-only or not, and which ends with its last mount.
#[test]
fn a_network_namespace_has_a_sysfs_of_its_own() {
    let mut e = made();
    let sys = device(&mut e, "/sys");
    assert_eq!(e.call(UNSHARE, [CLONE_NEWNET, 0, 0, 0, 0]), 0);
    assert_eq!(sysfs(&mut e, "/tmp/a", MS_RDONLY, None), 0);
    assert_eq!(sysfs(&mut e, "/tmp/b", 0, None), 0);
    let own = device(&mut e, "/tmp/a");
    assert_ne!(own, sys);
    assert_eq!(device(&mut e, "/tmp/b"), own);
    assert_eq!(access(&mut e, "/tmp/b"), pair("rw", "ro"));
    assert_eq!(access(&mut e, "/sys"), pair("rw", "rw"));
    for at in ["/tmp/a", "/tmp/b"] {
        assert_eq!(e.on(UMOUNT2, at, [0, 0]), 0);
    }
    assert_eq!(sysfs(&mut e, "/tmp/a", 0, None), 0);
    assert_eq!(access(&mut e, "/tmp/a"), pair("rw", "rw"));
    // On another namespace's, it goes.
    assert_eq!(sysfs(&mut e, "/sys", 0, None), 0);
}

/// The first mount's flags are the superblock's, which a remount changes
/// for every mount, but for `dirsync`.
#[test]
fn a_superblock_of_sysfs_keeps_its_flags() {
    let mut e = made();
    assert_eq!(sysfs(&mut e, "/tmp/a", MS_SYNCHRONOUS, None), 0);
    assert_eq!(super_options(&mut e, "/tmp/a"), "rw");
    assert_eq!(e.on(UMOUNT2, "/tmp/a", [0, 0]), 0);
    assert_eq!(e.call(UNSHARE, [CLONE_NEWNET, 0, 0, 0, 0]), 0);
    let flags = MS_SYNCHRONOUS | MS_DIRSYNC | MS_LAZYTIME;
    assert_eq!(sysfs(&mut e, "/tmp/a", flags, None), 0);
    assert_eq!(sysfs(&mut e, "/tmp/b", 0, None), 0);
    assert_eq!(super_options(&mut e, "/tmp/b"), "rw,sync,dirsync,lazytime");
    assert_eq!(remount(&mut e, "/tmp/b", 0), 0);
    assert_eq!(super_options(&mut e, "/tmp/a"), "rw,dirsync");
    assert_eq!(remount(&mut e, "/tmp/a", MS_SYNCHRONOUS), 0);
    assert_eq!(super_options(&mut e, "/tmp/b"), "rw,sync,dirsync");
    assert_eq!(super_options(&mut e, "/sys"), "rw");
}

/// An open file keeps the superblock once its mount is gone, and a watch
/// ends with it.
#[test]
fn an_open_file_keeps_the_superblock_of_sysfs() {
    let mut e = made();
    assert_eq!(e.call(UNSHARE, [CLONE_NEWNET, 0, 0, 0, 0]), 0);
    assert_eq!(sysfs(&mut e, "/tmp/a", MS_RDONLY, None), 0);
    let fd = e.on(OPEN, "/tmp/a/kernel", [0, 0]) as u64;
    assert_eq!(e.on(UMOUNT2, "/tmp/a", [MNT_DETACH, 0]), 0);
    assert_eq!(sysfs(&mut e, "/tmp/b", 0, None), 0);
    assert_eq!(super_options(&mut e, "/tmp/b"), "ro");
    assert_eq!(open_device(&mut e, fd), device(&mut e, "/tmp/b"));
    let watch = e.call(INOTIFY_INIT1, [IN_NONBLOCK, 0, 0, 0, 0]) as u64;
    let at = e.put(0, "/tmp/b");
    assert!(e.call(INOTIFY_ADD_WATCH, [watch, at, IN_DELETE_SELF, 0, 0]) > 0);
    assert_eq!(e.on(UMOUNT2, "/tmp/b", [0, 0]), 0);
    let events = [watch, DATA + 0x5000, 256, 0, 0];
    assert_eq!(e.call(READ, events), -11);
    assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
    // IN_UNMOUNT of a directory (IN_ISDIR), then IN_IGNORED.
    assert_eq!(e.call(READ, events), 32);
    let mask = |at| e.m.read_u64(GuestAddr(DATA + 0x5000 + at)).unwrap() >> 32;
    assert_eq!((mask(0), mask(16)), (0x4000_2000, 0x8000));
    assert_eq!(sysfs(&mut e, "/tmp/a", 0, None), 0);
    assert_eq!(super_options(&mut e, "/tmp/a"), "rw");
}

/// An open file has the device of the mount it was opened on, also of a
/// tmpfs, once that is gone from its place and another is there.
#[test]
fn an_open_file_keeps_its_device() {
    let mut e = made();
    assert_eq!(e.mount("/tmp/a", 0), 0);
    let own = device(&mut e, "/tmp/a");
    e.make("/tmp/a/f");
    let fd = e.on(OPEN, "/tmp/a/f", [0, 0]) as u64;
    let directory = e.on(OPEN, "/tmp/a", [0, 0]) as u64;
    assert_eq!(e.on(UMOUNT2, "/tmp/a", [MNT_DETACH, 0]), 0);
    assert_ne!(device(&mut e, "/tmp/a"), own);
    assert_eq!(e.mount("/tmp/a", 0), 0);
    for fd in [fd, directory] {
        assert_eq!(open_device(&mut e, fd), own);
    }
}

/// `FSCONFIG_CMD_CREATE_EXCL` takes only a superblock that is new.
#[test]
fn an_exclusive_context_refuses_the_superblock_that_is_there() {
    let mut e = made();
    let exclusive = |e: &mut Env| {
        let kind = e.put(0, "sysfs");
        let fs = e.call(FSOPEN, [kind, 0, 0, 0, 0]) as u64;
        (fs, e.call(FSCONFIG, [fs, 8, 0, 0, 0]))
    };
    let refused = |e: &mut Env| {
        let (fs, made) = exclusive(e);
        assert_eq!(made, EBUSY);
        assert_eq!(
            log(e, fs),
            "w sysfs: reusing existing filesystem not allowed\n"
        );
        assert_eq!(e.call(FSCONFIG, [fs, 6, 0, 0, 0]), EBUSY);
    };
    refused(&mut e);
    assert_eq!(e.call(UNSHARE, [CLONE_NEWNET, 0, 0, 0, 0]), 0);
    let (fs, made) = exclusive(&mut e);
    assert_eq!(made, 0);
    // The context has it.
    refused(&mut e);
    assert_eq!(e.call(CLOSE, [fs, 0, 0, 0, 0]), 0);
    assert_eq!(exclusive(&mut e).1, 0);
}

/// A user namespace mounts only the sysfs of a network namespace it owns,
/// within the terms of the one it sees.
#[test]
fn a_user_namespace_mounts_the_sysfs_it_owns() {
    let mut e = made();
    let new = CLONE_NEWUSER | CLONE_NEWNS;
    assert_eq!(e.call(UNSHARE, [new, 0, 0, 0, 0]), 0);
    assert_eq!(sysfs(&mut e, "/tmp/a", 0, None), EPERM);
    let kind = e.put(0, "sysfs");
    assert_eq!(e.call(FSOPEN, [kind, 0, 0, 0, 0]), EPERM);
    assert_eq!(e.call(UNSHARE, [CLONE_NEWNET, 0, 0, 0, 0]), 0);
    assert_eq!(sysfs(&mut e, "/tmp/a", 0, None), 0);
    assert_eq!(sysfs(&mut e, "/tmp/b", MS_NOATIME, None), EPERM);
    // The mount is the namespace's, and no superblock of sysfs is.
    assert_eq!(remount(&mut e, "/tmp/a", MS_RDONLY), EPERM);
    assert_eq!(remount(&mut e, "/tmp/a", 0), EPERM);
    assert_eq!(remount(&mut e, "/tmp/a", MS_BIND | MS_RDONLY), 0);
    assert_eq!(remount(&mut e, "/sys", 0), EPERM);
}

/// `fsopen("sysfs")` mounts the same superblock, and says which parameter it
/// does not know and that a mount would show too much.
#[test]
fn a_context_mounts_sysfs() {
    let mut e = made();
    let sys = device(&mut e, "/sys");
    let kind = e.put(0, "sysfs");
    let fs = e.call(FSOPEN, [kind, 0, 0, 0, 0]) as u64;
    let bogus = e.put(0, "bogus");
    assert_eq!(e.call(FSCONFIG, [fs, 0, bogus, 0, 0]), EINVAL);
    assert_eq!(e.call(FSCONFIG, [fs, 6, 0, 0, 0]), 0);
    let at = e.call(FSMOUNT, [fs, 0, 0, 0, 0]);
    assert!(at >= 0, "{at}");
    let (empty, a) = (e.put(0, ""), e.put(1, "/tmp/a"));
    assert_eq!(e.call(MOVE_MOUNT, [at as u64, empty, FDCWD, a, 4]), 0);
    assert_eq!(device(&mut e, "/tmp/a"), sys);
    assert_eq!(log(&mut e, fs), "e sysfs: Unknown parameter 'bogus'\n");

    let new = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET;
    assert_eq!(e.call(UNSHARE, [new, 0, 0, 0, 0]), 0);
    let kind = e.put(0, "sysfs");
    let fs = e.call(FSOPEN, [kind, 0, 0, 0, 0]) as u64;
    assert_eq!(e.call(FSCONFIG, [fs, 6, 0, 0, 0]), 0);
    // MOUNT_ATTR_NOATIME
    assert_eq!(e.call(FSMOUNT, [fs, 0, 0x10, 0, 0]), EPERM);
    assert_eq!(log(&mut e, fs), "e VFS: Mount too revealing\n");
    assert!(e.call(FSMOUNT, [fs, 0, 0, 0, 0]) >= 0);
}

/// `chmod` and `chown` change a name for every mount and open file.
#[test]
fn the_mode_and_owner_of_a_name_in_sysfs_change() {
    let mut e = made();
    assert_eq!(sysfs(&mut e, "/tmp/a", 0, None), 0);
    for (path, mode) in [("", 0o40_555), ("/devices", 0o40_755)] {
        let (there, own) = (format!("/tmp/a{path}"), format!("/sys{path}"));
        assert_eq!(stat(&mut e, &own)[2], mode, "{own}");
        assert_eq!(e.on(CHMOD, &there, [0o711, 0]), 0);
        assert_eq!(e.on(CHOWN, &there, [1, 2]), 0);
        let [_, _, changed, group] = stat(&mut e, &own);
        assert_eq!((changed, group), (1 << 32 | 0o40_711, 2), "{own}");
    }
}
