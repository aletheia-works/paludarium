//! The flags of a superblock (`sync`, `mand`) as `statfs` and mountinfo
//! show them, for each type of file system. The expected results are Linux
//! 7.4's.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const OUT: u64 = 0x60_5000;
const READ: u64 = 0;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const MKDIR: u64 = 83;
const STATFS: u64 = 137;
const FSTATFS: u64 = 138;
const MOUNT: u64 = 165;
const UNSHARE: u64 = 272;
const CLONE_NEWNET: u64 = 0x4000_0000;
const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_SYNCHRONOUS: u64 = 16;
const MS_NOEXEC: u64 = 8;
const MS_REMOUNT: u64 = 32;
const MS_MANDLOCK: u64 = 64;
const MS_DIRSYNC: u64 = 128;
const MS_BIND: u64 = 4096;
const BOTH: u64 = MS_SYNCHRONOUS | MS_MANDLOCK;

fn made() -> Env {
    let mut e = Env::new();
    for dir in ["/tmp/a", "/tmp/b"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    e
}
fn mount(e: &mut Env, kind: &str, at: &str, flags: u64) -> i64 {
    let (source, at, kind) = (e.put(0, "s"), e.put(1, at), e.put(2, kind));
    e.call(MOUNT, [source, at, kind, flags, 0])
}
fn bind(e: &mut Env, from: &str, at: &str) -> i64 {
    let (from, at) = (e.put(0, from), e.put(1, at));
    e.call(MOUNT, [from, at, 0, MS_BIND, 0])
}
fn remount(e: &mut Env, at: &str, flags: u64) -> i64 {
    let at = e.put(1, at);
    e.call(MOUNT, [0, at, 0, MS_REMOUNT | flags, 0])
}
/// `f_flags` of `path`.
fn flags(e: &mut Env, path: &str) -> u64 {
    assert_eq!(e.on(STATFS, path, [OUT, 0]), 0, "{path}");
    e.m.read_u64(GuestAddr(OUT + 80)).unwrap()
}
/// What mountinfo shows of the superblock of the last mount on `at`.
fn shown(e: &mut Env, at: &str) -> String {
    let fd = e.on(OPEN, "/proc/self/mountinfo", [0, 0]) as u64;
    let mut text = Vec::new();
    loop {
        let n = e.call(READ, [fd, OUT, 0x1000, 0, 0]);
        assert!(n >= 0);
        if n == 0 {
            break;
        }
        let mut part = vec![0; n as usize];
        e.m.read(GuestAddr(OUT), &mut part).unwrap();
        text.extend(part);
    }
    assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
    let text = String::from_utf8(text).unwrap();
    let line = text
        .lines()
        .rfind(|line| line.split(' ').nth(4) == Some(at))
        .unwrap();
    line.rsplit(' ').next().unwrap().to_owned()
}

/// Every type's superblock has the flags its first mount gave it, on each of
/// its mounts, and a remount of one changes them for all.
#[test]
fn statfs_gives_the_superblocks_sync_and_mand() {
    for kind in ["tmpfs", "proc", "sysfs", "bpf"] {
        let mut e = made();
        // The sysfs of a new network namespace is new.
        assert_eq!(e.call(UNSHARE, [CLONE_NEWNET, 0, 0, 0, 0]), 0);
        assert_eq!(mount(&mut e, kind, "/tmp/a", MS_SYNCHRONOUS), 0, "{kind}");
        assert_eq!(flags(&mut e, "/tmp/a"), 0x1030, "{kind}");
        assert!(shown(&mut e, "/tmp/a").starts_with("rw,sync"), "{kind}");
        assert_eq!(bind(&mut e, "/tmp/a", "/tmp/b"), 0, "{kind}");
        assert_eq!(remount(&mut e, "/tmp/b", BOTH), 0, "{kind}");
        for at in ["/tmp/a", "/tmp/b"] {
            assert_eq!(flags(&mut e, at), 0x1070, "{kind} {at}");
            assert!(shown(&mut e, at).starts_with("rw,sync,mand"), "{kind} {at}");
        }
        // The mount's own flags leave them.
        assert_eq!(remount(&mut e, "/tmp/b", MS_BIND | MS_NOSUID), 0, "{kind}");
        assert_eq!(flags(&mut e, "/tmp/b"), 0x1072, "{kind}");
        assert_eq!(remount(&mut e, "/tmp/a", 0), 0, "{kind}");
        assert_eq!(flags(&mut e, "/tmp/b"), 0x1022, "{kind}");
        assert_eq!(remount(&mut e, "/tmp/a", MS_MANDLOCK | MS_RDONLY), 0);
        assert_eq!(flags(&mut e, "/tmp/b"), 0x1063, "{kind}");
        // Another file system of the type has its own.
        if kind != "sysfs" {
            assert_eq!(mount(&mut e, kind, "/tmp/b", MS_DIRSYNC), 0, "{kind}");
            assert_eq!(flags(&mut e, "/tmp/b"), 0x1020, "{kind}");
            assert!(shown(&mut e, "/tmp/b").starts_with("rw,dirsync"), "{kind}");
        }
    }
}

/// Every mount of type devtmpfs is of `/dev`'s superblock: a remount of one
/// changes its flags for all, read-only too, a new one's options leave them,
/// and none goes on the root of another.
#[test]
fn devtmpfs_has_one_superblock() {
    const EBUSY: i64 = -16;
    const EROFS: i64 = -30;
    let mut e = made();
    assert_eq!(flags(&mut e, "/dev"), 0x102a);
    assert_eq!(mount(&mut e, "devtmpfs", "/tmp/a", 0), 0);
    assert_eq!(flags(&mut e, "/tmp/a"), 0x1020);
    for at in ["/tmp/a", "/dev"] {
        assert_eq!(mount(&mut e, "devtmpfs", at, 0), EBUSY, "{at}");
    }
    assert_eq!(remount(&mut e, "/tmp/a", BOTH), 0);
    assert_eq!(flags(&mut e, "/tmp/a"), 0x1070);
    assert_eq!(flags(&mut e, "/dev"), 0x107a);
    assert_eq!(shown(&mut e, "/dev"), "rw,sync,mand,mode=755,inode64");
    let (kind, at, data) = (
        e.put(0, "devtmpfs"),
        e.put(1, "/tmp/b"),
        e.put(2, "nomand,ro"),
    );
    assert_eq!(e.call(MOUNT, [0, at, kind, MS_SYNCHRONOUS, data]), 0);
    for at in ["/tmp/a", "/tmp/b"] {
        assert_eq!(flags(&mut e, at), 0x1070, "{at}");
    }
    assert_eq!(remount(&mut e, "/tmp/a", MS_RDONLY), 0);
    assert_eq!(flags(&mut e, "/dev"), 0x102b);
    assert_eq!(shown(&mut e, "/dev"), "ro,mode=755,inode64");
    assert_eq!(e.on(MKDIR, "/dev/new", [0o755, 0]), EROFS);
    assert_eq!(remount(&mut e, "/tmp/b", 0), 0);
    assert_eq!(flags(&mut e, "/dev"), 0x102a);
    assert_eq!(e.on(MKDIR, "/dev/new", [0o755, 0]), 0);
}

/// A mount from start-up tells its flags as a remount leaves them, by a file
/// on it too.
#[test]
fn statfs_follows_a_remount_of_a_mount_from_start_up() {
    let mut e = made();
    for (at, file, own) in [
        ("/proc", "/proc/self/status", ""),
        ("/sys", "/sys/kernel", ""),
        ("/dev", "/dev/null", ",mode=755,inode64"),
    ] {
        for (asked, told, superblock) in [
            (BOTH, 0x1070, "rw,sync,mand"),
            (0, 0x1020, "rw"),
            (MS_BIND | MS_RDONLY | MS_NOEXEC, 0x1029, "rw"),
            (MS_BIND | MS_NOSUID, 0x1022, "rw"),
        ] {
            assert_eq!(remount(&mut e, at, asked), 0, "{at} {asked:#x}");
            for path in [at, file] {
                assert_eq!(flags(&mut e, path), told, "{path} {asked:#x}");
            }
            let superblock = format!("{superblock}{own}");
            assert_eq!(shown(&mut e, at), superblock, "{at} {asked:#x}");
        }
    }
    assert_eq!(remount(&mut e, "/", BOTH), 0);
    assert_eq!(flags(&mut e, "/tmp"), 0x1070);
}

/// A namespace's file is on nsfs's internal mount, or on a bind of its own,
/// whatever the proc mount its link is on has.
#[test]
fn a_namespace_file_has_none_of_procs_flags() {
    const FILE: &str = "/proc/self/ns/net";
    let mut e = made();
    let opened = e.on(OPEN, FILE, [0, 0]) as u64;
    e.make("/tmp/f");
    assert_eq!(bind(&mut e, FILE, "/tmp/f"), 0);
    let check = |e: &mut Env, label: &str| {
        assert_eq!(flags(e, FILE), 0x20, "{label}");
        assert_eq!(flags(e, "/tmp/f"), 0x20, "{label}");
        for fd in [opened, e.on(OPEN, FILE, [0, 0]) as u64] {
            assert_eq!(e.call(FSTATFS, [fd, OUT, 0, 0, 0]), 0, "{label}");
            let told = e.m.read_u64(GuestAddr(OUT + 80)).unwrap();
            assert_eq!(told, 0x20, "{label}");
        }
    };
    check(&mut e, "as it starts");
    assert_eq!(remount(&mut e, "/proc", BOTH | MS_NOSUID), 0);
    check(&mut e, "/proc remounted");
    assert_eq!(mount(&mut e, "proc", "/proc", MS_SYNCHRONOUS), 0);
    assert_eq!(flags(&mut e, "/proc/self/status"), 0x1030);
    check(&mut e, "another on /proc");
    // The bind has flags of its own.
    let own = MS_BIND | MS_NOSUID;
    assert_eq!(remount(&mut e, "/tmp/f", own), 0);
    assert_eq!(flags(&mut e, "/tmp/f") & 2, 2);
}

/// A file opened on `/proc` stays on that mount, and tells its flags, once
/// another is mounted over it.
#[test]
fn an_open_file_of_proc_keeps_its_mounts_flags() {
    let mut e = made();
    let fds = ["/proc", "/proc/self/status"].map(|at| e.on(OPEN, at, [0, 0]) as u64);
    assert_eq!(mount(&mut e, "proc", "/proc", MS_SYNCHRONOUS), 0);
    assert_eq!(flags(&mut e, "/proc"), 0x1030);
    // A path the kernel's own links and dots lead on is on the new one.
    for path in [
        "/dev/fd/.",
        "/dev/fd/..",
        "/dev/fd",
        "/proc/./self",
        "/proc/self/fd/.",
        "/proc/self/fd/../status",
    ] {
        assert_eq!(flags(&mut e, path), 0x1030, "{path}");
    }
    for fd in fds {
        assert_eq!(e.call(FSTATFS, [fd, OUT, 0, 0, 0]), 0);
        assert_eq!(e.m.read_u64(GuestAddr(OUT + 80)).unwrap(), 0x102e);
    }
}
