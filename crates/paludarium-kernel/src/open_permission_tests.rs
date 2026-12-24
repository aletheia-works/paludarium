//! What an open of the kernel's files in `/dev` and `/proc` asks before it
//! opens them: the file's own permission, no directory to write, and a
//! read-only mount after the permission. The differential case
//! `kernel_opens` compares the same with Linux.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const DATA: u64 = 0x60_0000;
const OPEN: u64 = 2;
const IOCTL: u64 = 16;
const MKDIR: u64 = 83;
const CHMOD: u64 = 90;
const CHOWN: u64 = 92;
const MOUNT: u64 = 165;
const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const TIOCSPTLCK: u64 = 0x4004_5431;

const RDONLY: u64 = 0o400;
const WRONLY: u64 = 0o401;
const RDWR: u64 = 0o402;
const TRUNC: u64 = 0o1000;
const O_PATH: u64 = 0o10_000_000;
const DIRECTORY: u64 = 0o200_000;
const NOFOLLOW: u64 = 0o400_000;

const EIO: i64 = -5;
const EACCES: i64 = -13;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EROFS: i64 = -30;
const ELOOP: i64 = -40;

/// Opens `path` as user and group 1000 without capabilities.
fn as_user(e: &mut Env, path: &str, flags: u64) -> i64 {
    let root = e.t.state.credentials.clone();
    e.t.state.credentials.fsuid = 1000;
    e.t.state.credentials.fsgid = 1000;
    e.t.state.credentials.groups = Vec::new();
    e.t.state.credentials.effective = 0;
    let opened = e.open(path, flags);
    e.t.state.credentials = root;
    opened
}
fn remount(e: &mut Env, at: &str, flags: u64) {
    let at = e.put(1, at);
    assert_eq!(e.call(MOUNT, [0, at, 0, MS_REMOUNT | flags, 0]), 0);
}

#[test]
fn a_terminal_opens_for_whom_its_mode_lets() {
    let mut e = Env::new();
    let master = e.on(OPEN, "/dev/ptmx", [RDWR, 0]);
    assert!(master >= 0);
    let slave = "/dev/pts/0";
    // Its permission comes before the lock.
    assert_eq!(as_user(&mut e, slave, RDWR), EACCES);
    assert_eq!(e.open(slave, RDWR), EIO);
    e.m.write(GuestAddr(DATA + 0x5000), &[0; 4]).unwrap();
    let unlock = [master as u64, TIOCSPTLCK, DATA + 0x5000, 0, 0];
    assert_eq!(e.call(IOCTL, unlock), 0);
    // 0620, root's and the group `tty`'s: root opens it whatever it is.
    for (mode, uid, gid, read, write) in [
        (0o620, 0, 5, EACCES, EACCES),
        (0o622, 0, 5, EACCES, 0),
        (0o604, 0, 5, 0, EACCES),
        (0o620, 0, 1000, EACCES, 0),
        (0o606, 0, 1000, EACCES, EACCES),
        (0o400, 1000, 5, 0, EACCES),
        (0o600, 1000, 5, 0, 0),
    ] {
        assert_eq!(e.on(CHMOD, slave, [mode, 0]), 0);
        assert_eq!(e.on(CHOWN, slave, [uid, gid]), 0);
        let both = read.min(write);
        for (flags, want) in [
            (RDONLY, read),
            (WRONLY, write),
            (RDWR, both),
            (RDONLY | TRUNC, both),
            (O_PATH, 0),
        ] {
            let label = format!("{mode:o} {uid}:{gid} {flags:o}");
            assert_eq!(as_user(&mut e, slave, flags), want, "{label}");
            assert_eq!(e.open(slave, flags), 0, "{label}");
        }
    }
}

#[test]
fn no_directory_of_the_kernels_opens_to_write() {
    let mut e = Env::new();
    for path in [
        "/proc",
        "/proc/self",
        "/proc/1",
        "/proc/self/fd",
        "/proc/self/fdinfo",
        "/proc/self/task",
        "/proc/sys/kernel",
        "/dev",
        "/dev/fd",
        "/dev/pts",
    ] {
        for flags in [WRONLY, RDWR, RDONLY | TRUNC] {
            assert_eq!(e.open(path, flags), EISDIR, "{path} {flags:o}");
        }
        for flags in [RDONLY, O_PATH, O_PATH | RDWR] {
            assert_eq!(e.open(path, flags), 0, "{path} {flags:o}");
        }
    }
}

/// A file's permission is asked before its read-only mount, but after its
/// read-only superblock, and after the mount by an open that cuts it.
#[test]
fn a_read_only_mount_refuses_whom_the_file_lets_write() {
    // No write bit, root's alone to write, and a setting nobody writes.
    let files = ["/proc/uptime", "/proc/self/comm", "/proc/sys/kernel/ostype"];
    let by_root = [0, 0, EACCES];
    let mut e = Env::new();
    for (path, root) in files.into_iter().zip(by_root) {
        for flags in [WRONLY, WRONLY | TRUNC] {
            assert_eq!(e.open(path, flags), root, "{path} {flags:o}");
            assert_eq!(as_user(&mut e, path, flags), EACCES, "{path} {flags:o}");
        }
    }
    remount(&mut e, "/proc", MS_BIND | MS_RDONLY);
    for (path, root) in files.into_iter().zip([EROFS, EROFS, EACCES]) {
        assert_eq!(e.open(path, WRONLY), root, "{path}");
        assert_eq!(as_user(&mut e, path, WRONLY), EACCES, "{path}");
        assert_eq!(e.open(path, WRONLY | TRUNC), EROFS, "{path}");
        assert_eq!(as_user(&mut e, path, WRONLY | TRUNC), EROFS, "{path}");
    }
    remount(&mut e, "/proc", MS_BIND);
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    let (at, kind) = (e.put(1, "/tmp/p"), e.put(2, "proc"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    remount(&mut e, "/tmp/p", MS_RDONLY);
    for path in files {
        let path = path.replacen("/proc", "/tmp/p", 1);
        assert_eq!(e.open(&path, WRONLY), EROFS, "{path}");
        assert_eq!(as_user(&mut e, &path, WRONLY), EROFS, "{path}");
    }
}

/// A link that may not be followed, and a file that is no directory, come
/// before the permission and the mount.
#[test]
fn a_link_and_a_file_that_is_no_directory_come_first() {
    let mut e = Env::new();
    for how in [MS_BIND, MS_BIND | MS_RDONLY, MS_RDONLY] {
        remount(&mut e, "/proc", how);
        for flags in [WRONLY, RDWR, RDONLY | TRUNC, RDWR | TRUNC] {
            for (path, more, want) in [
                ("/proc/mounts", NOFOLLOW, ELOOP),
                ("/proc/self", NOFOLLOW, ELOOP),
                ("/proc/mounts", DIRECTORY, ENOTDIR),
                ("/proc/uptime", DIRECTORY, ENOTDIR),
                ("/proc/self/comm", DIRECTORY, ENOTDIR),
                ("/proc/sys/kernel/ostype", DIRECTORY, ENOTDIR),
            ] {
                let label = format!("{how} {path} {:o}", flags | more);
                assert_eq!(e.open(path, flags | more), want, "{label}");
                assert_eq!(as_user(&mut e, path, flags | more), want, "{label}");
            }
        }
    }
}
