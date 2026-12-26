//! Remounts of `/dev/pts`: the options they take, what a new terminal is
//! then, and what a read-only or `nodev` one refuses. The expected results
//! are Linux 7.4's.
//!
//! No differential test compares them. A native run would change the options
//! of the one devpts the machine's other tests make terminals in, and a
//! devpts of the guest's own, mounted over `/dev/pts`, is not supported here
//! (`mount` of type `devpts` is `ENODEV`).
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const DATA: u64 = 0x60_0000;
const OUT: u64 = DATA + 0x4000;
const FDCWD: u64 = -100_i64 as u64;
const READ: u64 = 0;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const IOCTL: u64 = 16;
const ACCESS: u64 = 21;
const CHDIR: u64 = 80;
const MKDIR: u64 = 83;
const UNLINK: u64 = 87;
const SYMLINK: u64 = 88;
const CHMOD: u64 = 90;
const CHOWN: u64 = 92;
const CHROOT: u64 = 161;
const MOUNT: u64 = 165;
const FSCONFIG: u64 = 431;
const FSPICK: u64 = 433;
const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_NODEV: u64 = 4;
const MS_NOEXEC: u64 = 8;
const MS_SYNCHRONOUS: u64 = 16;
const MS_REMOUNT: u64 = 32;
const MS_MANDLOCK: u64 = 64;
const MS_BIND: u64 = 4096;
const RDWR_NOCTTY: u64 = 0o402;
const TIOCSPTLCK: u64 = 0x4004_5431;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;
const EROFS: i64 = -30;
const ELOOP: i64 = -40;
const EOPNOTSUPP: i64 = -95;

const PTS: &str = "/dev/pts";
/// What distributions mount it with.
const USUAL: &str = "gid=5,mode=620";

fn remount(e: &mut Env, at: &str, flags: u64, data: &str) -> i64 {
    let (at, data) = (e.put(1, at), e.put(2, data));
    e.call(MOUNT, [0, at, 0, MS_REMOUNT | flags, data])
}
/// The mount's and the superblock's options in the last mountinfo line of
/// `at`.
fn shown(e: &mut Env, at: &str) -> String {
    let fd = e.on(OPEN, "/proc/self/mountinfo", [0, 0]);
    assert!(fd >= 0);
    let mut text = Vec::new();
    loop {
        let n = e.call(READ, [fd as u64, OUT, 0x1000, 0, 0]);
        if n <= 0 {
            break;
        }
        let mut bytes = vec![0; n as usize];
        e.m.read(GuestAddr(OUT), &mut bytes).unwrap();
        text.extend(bytes);
    }
    e.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
    let text = String::from_utf8(text).unwrap();
    let line = text
        .lines()
        .rfind(|line| line.split(' ').nth(4) == Some(at))
        .unwrap();
    let own = line.split(' ').nth(5).unwrap();
    format!("{own} {}", line.rsplit(' ').next().unwrap())
}
/// The mode, owner and group of `path`.
fn owned(e: &mut Env, path: &str) -> (u32, u32, u32) {
    assert_eq!(e.stat(path), 0, "{path}");
    let word = |at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
    (word(24) as u32, (word(24) >> 32) as u32, word(32) as u32)
}
fn master(e: &mut Env, ptmx: &str) -> i64 {
    let fd = e.on(OPEN, ptmx, [RDWR_NOCTTY, 0]);
    if fd >= 0 {
        let zero = e.put(3, "\0\0\0");
        assert_eq!(e.call(IOCTL, [fd as u64, TIOCSPTLCK, zero, 0, 0]), 0);
    }
    fd
}
fn close(e: &mut Env, fd: i64) {
    assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
}

#[test]
fn a_remount_starts_from_the_default_options() {
    let mut e = Env::new();
    let first = master(&mut e, "/dev/ptmx");
    assert_eq!(owned(&mut e, "/dev/pts/0"), (0o020_620, 0, 5));
    assert_eq!(e.on(CHMOD, "/dev/pts/ptmx", [0o604, 0]), 0);
    assert_eq!(owned(&mut e, "/dev/pts/ptmx"), (0o020_604, 0, 0));
    // The options, what the superblock shows, the mode of `ptmx`, and a new
    // slave's mode, owner and group.
    let none = "mode=600,ptmxmode=000";
    for (data, options, ptmx, slave) in [
        ("", none, 0, (0o600, 0, 0)),
        (USUAL, "gid=5,mode=620,ptmxmode=000", 0, (0o620, 0, 5)),
        (
            "uid=7,gid=8,mode=666,ptmxmode=666",
            "uid=7,gid=8,mode=666,ptmxmode=666",
            0o666,
            (0o666, 7, 8),
        ),
        ("mode=17777", "mode=7777,ptmxmode=000", 0, (0o7777, 0, 0)),
        (
            "ptmxmode=17777",
            "mode=600,ptmxmode=7777",
            0o7777,
            (0o600, 0, 0),
        ),
        ("mode=0644,mode=600", none, 0, (0o600, 0, 0)),
        ("max=1048576", none, 0, (0o600, 0, 0)),
        ("max=0x10", "mode=600,ptmxmode=000,max=16", 0, (0o600, 0, 0)),
        ("max=010", "mode=600,ptmxmode=000,max=8", 0, (0o600, 0, 0)),
        ("newinstance", none, 0, (0o600, 0, 0)),
        ("source=x", none, 0, (0o600, 0, 0)),
        ("sync", "sync,mode=600,ptmxmode=000", 0, (0o600, 0, 0)),
        (",,mode=611,", "mode=611,ptmxmode=000", 0, (0o611, 0, 0)),
        ("uid=0", "uid=0,mode=600,ptmxmode=000", 0, (0o600, 0, 0)),
        ("mode=0", "mode=000,ptmxmode=000", 0, (0, 0, 0)),
    ] {
        assert_eq!(remount(&mut e, PTS, 0, data), 0, "{data}");
        assert_eq!(shown(&mut e, PTS), format!("rw,relatime rw,{options}"));
        assert_eq!(owned(&mut e, "/dev/pts/ptmx"), (0o020_000 | ptmx, 0, 0));
        let fd = master(&mut e, "/dev/ptmx");
        let (mode, uid, gid) = slave;
        assert_eq!(
            owned(&mut e, "/dev/pts/1"),
            (0o020_000 | mode, uid, gid),
            "{data}"
        );
        close(&mut e, fd);
    }
    // The terminal that was there keeps its own.
    assert_eq!(owned(&mut e, "/dev/pts/0"), (0o020_620, 0, 5));
    close(&mut e, first);
}

#[test]
fn a_refused_option_changes_nothing() {
    let mut e = Env::new();
    let before = shown(&mut e, PTS);
    for data in [
        "mode=9",
        "mode=",
        "mode",
        "max=0",
        "max=1048577",
        "max=-1",
        "newinstance=1",
        "bogus",
        "uid=-1",
        "uid=4294967295",
        "uid=4294967296",
        "gid=x",
        "gid=",
        "uid",
        "nosuid",
        "dirsync",
        "gid=5,bogus",
        "MODE=600",
        "source=x,source=y",
    ] {
        assert_eq!(remount(&mut e, PTS, 0, data), EINVAL, "{data}");
        assert_eq!(shown(&mut e, PTS), before, "{data}");
    }
    // Neither a file of it nor another one of the kernel's is a mount.
    for file in ["/dev/pts/ptmx", "/dev/null", "/proc/self/comm"] {
        assert_eq!(remount(&mut e, file, 0, ""), EINVAL, "{file}");
    }
    // Nor is a name that is not there.
    for file in ["/dev/pts/7", "/dev/pts/x", "/proc/self/none"] {
        assert_eq!(remount(&mut e, file, 0, ""), -2, "{file}");
    }
    assert_eq!(remount(&mut e, "/dev/mqueue", 0, ""), EOPNOTSUPP);
}

#[test]
fn max_is_how_many_numbers_there_are() {
    let mut e = Env::new();
    let first = master(&mut e, "/dev/ptmx");
    assert_eq!(remount(&mut e, PTS, 0, "max=2"), 0);
    let second = master(&mut e, "/dev/ptmx");
    assert!(second >= 0);
    assert_eq!(master(&mut e, "/dev/ptmx"), ENOSPC);
    // Fewer than are open: those stay, and only a number below it is free.
    assert_eq!(remount(&mut e, PTS, 0, "max=1"), 0);
    close(&mut e, second);
    assert_eq!(master(&mut e, "/dev/ptmx"), ENOSPC);
    close(&mut e, first);
    let again = master(&mut e, "/dev/ptmx");
    assert!(again >= 0);
    assert_eq!(e.stat("/dev/pts/0"), 0);
    close(&mut e, again);
}

/// What a read-only superblock and a read-only mount of it both refuse.
fn refuses_changes(e: &mut Env) {
    let fd = master(e, "/dev/ptmx");
    assert!(fd >= 0);
    let own = master(e, "/dev/pts/ptmx");
    assert!(own >= 0);
    close(e, own);
    for (call, path, rest) in [
        (CHMOD, "/dev/pts/0", [0o640, 0]),
        (CHOWN, "/dev/pts/0", [3, 4]),
        (CHMOD, "/dev/pts/ptmx", [0o606, 0]),
        (CHMOD, PTS, [0o755, 0]),
        (MKDIR, "/dev/pts/d", [0o755, 0]),
    ] {
        assert_eq!(e.on(call, path, rest), EROFS, "{call} {path}");
    }
    // One that is there is not made anew; one that is not cannot be.
    const O_CREAT: u64 = 0o100;
    for file in ["/dev/pts/0", "/dev/pts/ptmx"] {
        let fd = e.on(OPEN, file, [RDWR_NOCTTY | O_CREAT, 0o600]);
        assert!(fd >= 0, "{file}: {fd}");
        close(e, fd);
        let made = e.on(OPEN, file, [RDWR_NOCTTY | O_CREAT | 0o200, 0o600]);
        assert_eq!(made, EEXIST, "{file}");
        assert_eq!(e.on(MKDIR, file, [0o755, 0]), EEXIST, "{file}");
    }
    for file in ["/dev/pts/new", "/dev/pts/7"] {
        assert_eq!(e.on(OPEN, file, [O_CREAT | 1, 0o600]), EROFS, "{file}");
    }
    // A device is written to all the same.
    assert_eq!(e.on(ACCESS, "/dev/pts/0", [2, 0]), 0);
    assert_eq!(e.open("/dev/pts/0", RDWR_NOCTTY), 0);
    close(e, fd);
}

#[test]
fn flags_of_the_superblock_and_of_the_mount() {
    let mut e = Env::new();
    let quiet = MS_NOSUID | MS_NOEXEC;
    let usual = "gid=5,mode=620,ptmxmode=666";
    assert_eq!(
        remount(&mut e, PTS, quiet | MS_SYNCHRONOUS | MS_MANDLOCK, USUAL),
        0
    );
    assert_eq!(
        shown(&mut e, PTS),
        "rw,nosuid,noexec,relatime rw,sync,mand,gid=5,mode=620,ptmxmode=000"
    );
    assert_eq!(remount(&mut e, PTS, quiet | MS_RDONLY, usual), 0);
    assert_eq!(
        shown(&mut e, PTS),
        format!("ro,nosuid,noexec,relatime ro,{usual}")
    );
    refuses_changes(&mut e);
    assert_eq!(remount(&mut e, PTS, quiet, usual), 0);
    // Nobody makes a file there, writable or not.
    const MKNOD: u64 = 133;
    for dir in ["/dev/pts", "/sys", "/sys/kernel"] {
        let new = format!("{dir}/new");
        for flags in [0o101, 0o301] {
            assert_eq!(e.on(OPEN, &new, [flags, 0o600]), EOPNOTSUPP, "{new}");
        }
        for (mode, error) in [
            (0o100600, EOPNOTSUPP),
            (0o600, EOPNOTSUPP),
            (0o010600, EPERM),
        ] {
            assert_eq!(e.on(MKNOD, &new, [mode, 0]), error, "{new} {mode:o}");
        }
        // By a link to its name too, but for one that follows none.
        let link = "/tmp/to-new";
        assert_eq!(e.two(SYMLINK, &new, link), 0);
        for (flags, error) in [(0o101, EOPNOTSUPP), (0o301, EEXIST), (0o400_101, ELOOP)] {
            assert_eq!(e.on(OPEN, link, [flags, 0o600]), error, "{new} {flags:o}");
        }
        assert_eq!(e.on(UNLINK, link, [0, 0]), 0);
        // The walk, and the permission to write there, come first.
        let below = format!("{dir}/none/new");
        assert_eq!(e.on(OPEN, &below, [0o101, 0o600]), ENOENT, "{below}");
        assert_eq!(e.on(MKNOD, &below, [0o100600, 0]), ENOENT, "{below}");
        let root = e.t.state.credentials.clone();
        e.t.state.credentials.fsuid = 1000;
        e.t.state.credentials.fsgid = 1000;
        e.t.state.credentials.effective = 0;
        assert_eq!(e.on(OPEN, &new, [0o101, 0o600]), EACCES, "{new}");
        assert_eq!(e.on(MKNOD, &new, [0o100600, 0]), EACCES, "{new}");
        e.t.state.credentials = root;
    }
    // `MS_BIND` changes the mount alone, and its options are not read.
    let bind = MS_BIND | quiet | MS_RDONLY;
    assert_eq!(remount(&mut e, PTS, bind, "mode=600"), 0);
    assert_eq!(
        shown(&mut e, PTS),
        format!("ro,nosuid,noexec,relatime rw,{usual}")
    );
    refuses_changes(&mut e);
    // On a `nodev` mount only the `ptmx` of `/dev` itself opens.
    assert_eq!(remount(&mut e, PTS, MS_BIND | MS_NODEV, ""), 0);
    let fd = master(&mut e, "/dev/ptmx");
    assert!(fd >= 0);
    assert_eq!(master(&mut e, "/dev/pts/ptmx"), EACCES);
    assert_eq!(e.open("/dev/pts/0", RDWR_NOCTTY), EACCES);
    assert_eq!(e.open("/dev/pts/7", RDWR_NOCTTY), -2);
    // By a symbolic link too, and once it is known to be no directory.
    for (link, to) in [("/tmp/slave", "/dev/pts/0"), ("/tmp/ptmx", "/dev/pts/ptmx")] {
        let (to, link_at) = (e.put(1, to), e.put(2, link));
        assert_eq!(e.call(SYMLINK, [to, link_at, 0, 0, 0]), 0);
        assert_eq!(e.open(link, RDWR_NOCTTY), EACCES, "{link}");
        assert_eq!(e.open(link, 0o200_000), ENOTDIR, "{link}");
    }
    assert_eq!(e.open("/dev/pts/0", 0o200_000), ENOTDIR);
    let o_path = 0o10_000_000;
    assert!(e.on(OPEN, "/dev/pts/0", [o_path, 0]) >= 0);
    assert_eq!(e.on(CHMOD, "/dev/pts/0", [0o640, 0]), 0);
    assert_eq!(e.on(CHOWN, "/dev/pts/0", [3, 4]), 0);
    assert_eq!(owned(&mut e, "/dev/pts/0"), (0o020_640, 3, 4));
    close(&mut e, fd);
}

#[test]
fn another_mount_of_it_has_the_same_options() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/pts", [0o755, 0]), 0);
    assert_eq!(e.bind(PTS, "/tmp/pts"), 0);
    let options = "gid=9,mode=602,ptmxmode=000";
    assert_eq!(remount(&mut e, "/tmp/pts", 0, "gid=9,mode=602"), 0);
    for at in ["/tmp/pts", PTS] {
        let line = shown(&mut e, at);
        assert!(line.ends_with(&format!(" rw,{options}")), "{line}");
    }
    let fd = master(&mut e, "/dev/ptmx");
    assert_eq!(owned(&mut e, "/tmp/pts/0"), (0o020_602, 0, 9));
    close(&mut e, fd);
}

#[test]
fn a_context_picks_it() {
    let mut e = Env::new();
    // Set, then reconfigure: a refused option leaves the others as they
    // are, and the reconfiguration takes the defaults.
    for (key, value, set, says, options) in [
        ("mode", "622", 0, "", "mode=622"),
        (
            "bogus",
            "1",
            EINVAL,
            "e devpts: Unknown parameter 'bogus'\n",
            "mode=600",
        ),
        (
            "max",
            "0",
            EINVAL,
            "e max must be greater than 0\n",
            "mode=600",
        ),
        ("max", "1048577", EINVAL, "e max out of range\n", "mode=600"),
    ] {
        let pts = e.put(0, PTS);
        let fd = e.call(FSPICK, [FDCWD, pts, 0, 0, 0]);
        assert!(fd >= 0, "{fd}");
        let fd = fd as u64;
        let (at, text) = (e.put(1, key), e.put(2, value));
        assert_eq!(e.call(FSCONFIG, [fd, 1, at, text, 0]), set, "{key}={value}");
        assert_eq!(e.call(FSCONFIG, [fd, 7, 0, 0, 0]), 0);
        let n = e.call(READ, [fd, OUT, 256, 0, 0]);
        let mut said = vec![0; usize::try_from(n).unwrap_or(0)];
        e.m.read(GuestAddr(OUT), &mut said).unwrap();
        assert_eq!(String::from_utf8(said).unwrap(), says);
        assert_eq!(
            shown(&mut e, PTS),
            format!("rw,nosuid,noexec,relatime rw,{options},ptmxmode=000")
        );
        close(&mut e, fd as i64);
    }
}

#[test]
fn it_makes_no_name_of_a_callers() {
    let mut e = Env::new();
    for dir in ["/dev/pts", "/dev/mqueue", "/sys", "/sys/kernel"] {
        let name = format!("{dir}/d");
        assert_eq!(e.on(MKDIR, &name, [0o755, 0]), EOPNOTSUPP, "{dir}");
        assert_eq!(e.two(SYMLINK, "x", &name), EPERM, "{dir}");
    }
    assert_eq!(e.on(MKDIR, "/dev/pts/ptmx", [0o755, 0]), -17);
    assert_eq!(e.stat("/dev/pts/d"), -2);
    let root = e.t.state.credentials.clone();
    e.t.state.credentials.fsuid = 1000;
    e.t.state.credentials.fsgid = 1000;
    e.t.state.credentials.effective = 0;
    assert_eq!(e.on(MKDIR, "/dev/pts/d", [0o755, 0]), EACCES);
    e.t.state.credentials = root;
}

#[test]
fn a_mode_of_its_directory_is_searched() {
    let mut e = Env::new();
    let fd = master(&mut e, "/dev/ptmx");
    assert_eq!(e.on(MKDIR, "/tmp/pts", [0o755, 0]), 0);
    assert_eq!(e.bind(PTS, "/tmp/pts"), 0);
    let (to, link) = (e.put(1, PTS), e.put(2, "/tmp/link"));
    assert_eq!(e.call(SYMLINK, [to, link, 0, 0, 0]), 0);
    assert_eq!(e.on(CHDIR, "/dev", [0, 0]), 0);
    assert_eq!(e.on(CHMOD, PTS, [0o700, 0]), 0);
    assert_eq!(owned(&mut e, PTS), (0o040_700, 0, 0));
    let root = e.t.state.credentials.clone();
    e.t.state.credentials.fsuid = 1000;
    e.t.state.credentials.fsgid = 1000;
    e.t.state.credentials.effective = 0;
    assert_eq!(e.stat(PTS), 0);
    for path in [
        "/dev/pts/0",
        "/dev/./pts/0",
        "/dev//pts/./0",
        "/dev/pts/../null",
        "/dev/pts/.",
        "pts/0",
        "./pts/0",
        "/tmp/pts/0",
        "/tmp/pts/ptmx",
        "/tmp/link/0",
    ] {
        assert_eq!(e.stat(path), EACCES, "{path}");
    }
    assert_eq!(e.stat("/dev/null"), 0);
    assert_eq!(e.stat("/tmp/pts"), 0);
    assert_eq!(e.open(PTS, 0), EACCES);
    e.t.state.credentials = root;
    assert_eq!(e.stat("/dev/pts/0"), 0);
    assert_eq!(e.stat("/tmp/pts/0"), 0);
    close(&mut e, fd);
}

#[test]
fn dot_dot_searches_dev_but_from_a_root_in_it() {
    let mut e = Env::new();
    let fd = master(&mut e, "/dev/ptmx");
    assert_eq!(e.on(CHDIR, PTS, [0, 0]), 0);
    assert_eq!(e.on(CHMOD, "/dev", [0o700, 0]), 0);
    let root = e.t.state.credentials.clone();
    let as_other = |e: &mut Env, path: &str| {
        e.t.state.credentials.fsuid = 1000;
        e.t.state.credentials.fsgid = 1000;
        e.t.state.credentials.effective = 0;
        let found = e.stat(path);
        e.t.state.credentials = root.clone();
        found
    };
    assert_eq!(as_other(&mut e, "0"), 0);
    assert_eq!(as_other(&mut e, "../null"), EACCES);
    assert_eq!(as_other(&mut e, "/dev/pts/0"), EACCES);
    assert_eq!(e.on(CHROOT, PTS, [0, 0]), 0);
    assert_eq!(as_other(&mut e, "/0"), 0);
    assert_eq!(as_other(&mut e, "/../ptmx"), 0);
    assert_eq!(as_other(&mut e, "../0"), 0);
    close(&mut e, fd);
}

/// A link that goes through `/proc` or `/dev` and out again names a file of
/// the read-only mount, which takes no new one.
#[test]
fn a_link_by_way_of_proc_makes_nothing_on_a_read_only_mount() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/work", [0o755, 0]), 0);
    assert_eq!(e.bind("/tmp/work", "/tmp/work"), 0);
    assert_eq!(remount(&mut e, "/tmp/work", MS_BIND | MS_RDONLY, ""), 0);
    for (link, to) in [
        ("/tmp/by-proc", "/proc/../tmp/work/new"),
        ("/tmp/by-pts", "/dev/pts/../../tmp/work/new"),
        ("/tmp/direct", "/tmp/work/new"),
    ] {
        let (to, at) = (e.put(1, to), e.put(2, link));
        assert_eq!(e.call(SYMLINK, [to, at, 0, 0, 0]), 0);
        for flags in [0o101, 0o102, 0o1101] {
            assert_eq!(e.on(OPEN, link, [flags, 0o600]), EROFS, "{link} {flags:o}");
            assert_eq!(e.stat("/tmp/work/new"), -2, "{link} {flags:o}");
        }
    }
}

#[test]
fn a_remount_of_dev_makes_its_own_nodes_read_only() {
    let mut e = Env::new();
    assert_eq!(remount(&mut e, "/dev", MS_RDONLY, ""), 0);
    assert_eq!(e.on(CHMOD, "/dev/null", [0o600, 0]), EROFS);
    // devpts is another mount.
    assert_eq!(e.on(CHMOD, "/dev/pts/ptmx", [0o600, 0]), 0);
    assert_eq!(remount(&mut e, "/dev", 0, ""), 0);
    assert_eq!(e.on(CHMOD, "/dev/null", [0o600, 0]), 0);
}
/// An open with `O_CREAT` by a symbolic link gives what the path the link
/// leads to gives: of a link that ends in the name, but with `O_EXCL` or
/// `O_NOFOLLOW`, and of one to its directory, with each of the flags.
#[test]
fn a_link_to_what_the_kernel_makes_creates_as_its_path_does() {
    const EXCL: u64 = 0o200;
    const NOFOLLOW: u64 = 0o400_000;
    const DIRECTORY: u64 = 0o200_000;
    let mut wrong = Vec::new();
    let mut e = Env::new();
    let held = master(&mut e, "/dev/ptmx");
    assert!(held >= 0);
    let places = [
        ("/dev/pts", "0"),
        ("/dev/pts", "ptmx"),
        ("/dev/pts", "new"),
        ("/dev", "null"),
        ("/dev", "pts"),
        ("/dev", "fd"),
        ("/dev", "shm"),
        ("/proc", "uptime"),
        ("/proc", "new"),
        ("/proc", "self"),
        ("/proc/self", "comm"),
        ("/proc/sys/kernel", "new"),
    ];
    for (n, (dir, name)) in places.into_iter().enumerate() {
        for (to, at) in [
            (dir.to_owned(), format!("/tmp/d{n}")),
            (format!("{dir}/{name}"), format!("/tmp/n{n}")),
        ] {
            let (to, at) = (e.put(1, &to), e.put(2, &at));
            assert_eq!(e.call(SYMLINK, [to, at, 0, 0, 0]), 0);
        }
    }
    for flags in [MS_NOSUID | MS_NOEXEC, MS_NOSUID | MS_NOEXEC | MS_RDONLY] {
        for at in [PTS, "/dev", "/proc"] {
            assert_eq!(remount(&mut e, at, flags, ""), 0, "{at}");
        }
        for (n, (dir, name)) in places.into_iter().enumerate() {
            for slash in ["", "/"] {
                for how in [
                    RDWR_NOCTTY,
                    0,
                    RDWR_NOCTTY | DIRECTORY,
                    RDWR_NOCTTY | EXCL,
                    RDWR_NOCTTY | NOFOLLOW,
                ] {
                    let mut open = |path: &str| {
                        let fd = e.on(OPEN, path, [how | 0o100, 0o600]);
                        if fd >= 0 {
                            close(&mut e, fd);
                        }
                        fd.min(0)
                    };
                    let direct = open(&format!("{dir}/{name}{slash}"));
                    let by_directory = open(&format!("/tmp/d{n}/{name}{slash}"));
                    if how & DIRECTORY != 0 {
                        assert_eq!(direct, EINVAL, "{dir}/{name}{slash}");
                    }
                    if by_directory != direct {
                        wrong.push(format!(
                            "{flags} {dir}/{name}{slash} {how:o}: {by_directory} by its directory, not {direct}"
                        ));
                    }
                    let by_name = open(&format!("/tmp/n{n}{slash}"));
                    let expected = match (slash, how & EXCL, how & NOFOLLOW) {
                        _ if how & DIRECTORY != 0 => EINVAL,
                        ("/", ..) => EISDIR,
                        (_, EXCL, _) => EEXIST,
                        (_, _, NOFOLLOW) => ELOOP,
                        _ => direct,
                    };
                    if by_name != expected {
                        wrong.push(format!(
                            "{flags} {dir}/{name}{slash} {how:o}: {by_name} by its name, not {expected}"
                        ));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}
/// An open of `/dev/shm`, on which a tmpfs is mounted, with `O_CREAT` finds
/// a directory, on a writable and on a read-only `/dev`, whoever opens it.
#[test]
fn a_mount_in_dev_is_a_directory_to_an_open_that_creates() {
    const EXCL: u64 = 0o200;
    let mut e = Env::new();
    for flags in [MS_NOSUID, MS_NOSUID | MS_RDONLY] {
        assert_eq!(remount(&mut e, "/dev", flags, ""), 0);
        for user in [0, 1000] {
            e.t.state.credentials.fsuid = user;
            for (how, expected) in [
                (0o100, EISDIR),
                (RDWR_NOCTTY | 0o100, EISDIR),
                (RDWR_NOCTTY | 0o1100, EISDIR),
                (RDWR_NOCTTY | 0o100 | EXCL, EEXIST),
            ] {
                assert_eq!(
                    e.on(OPEN, "/dev/shm", [how, 0o600]),
                    expected,
                    "{flags} {user} {how:o}"
                );
            }
            e.t.state.credentials.fsuid = 0;
        }
    }
}
/// A link in `/dev/shm` to that directory, opened from a descriptor of it, is
/// a directory to a user who may not search `/dev`, which the walk does not go
/// through; one that leads there by `/dev` is `EACCES`.
#[test]
fn a_walk_in_dev_shm_does_not_search_dev() {
    const OPENAT: u64 = 257;
    const CREAT: u64 = 0o100;
    const EXCL: u64 = 0o200;
    let mut e = Env::new();
    for (to, at) in [(".", "/dev/shm/here"), ("/dev", "/dev/shm/dev")] {
        let (to, at) = (e.put(1, to), e.put(2, at));
        assert_eq!(e.call(SYMLINK, [to, at, 0, 0, 0]), 0);
    }
    let shm = e.on(OPEN, "/dev/shm", [0o200_000, 0]) as u64;
    assert_eq!(e.on(CHMOD, "/dev", [0o700, 0]), 0);
    e.t.state.credentials.fsuid = 1000;
    e.t.state.credentials.fsgid = 1000;
    e.t.state.credentials.effective = 0;
    for (name, flags, expected) in [
        ("here", CREAT, EISDIR),
        ("here/", CREAT, EISDIR),
        ("here/.", CREAT, EISDIR),
        ("here", CREAT | EXCL, EEXIST),
        ("here/here", CREAT | EXCL, EEXIST),
        ("here/", CREAT | EXCL, EISDIR),
        ("here/.", CREAT | EXCL, EEXIST),
        ("dev/shm", CREAT, EACCES),
        ("dev/shm/", CREAT | EXCL, EACCES),
    ] {
        let path = e.put(1, name);
        let got = e.call(OPENAT, [shm, path, flags, 0o600, 0]);
        assert_eq!(got, expected, "{name} {flags:o}");
    }
    let path = e.put(1, "here/new");
    assert!(e.call(OPENAT, [shm, path, CREAT | EXCL, 0o600, 0]) >= 0);
}
/// An `O_CREAT` open that ends at `/dev/shm` searches `/dev` only when its walk
/// goes through it, whichever way it comes: `EACCES` then to a user who may not
/// search `/dev`, else `EISDIR`, or `EEXIST` with `O_EXCL`, which follows no
/// last link.
/// The ways that still differ from Linux, by a relative path through a link in
/// `/proc`, are in `docs/guide/limitations.md`.
#[test]
fn dev_is_searched_only_by_a_walk_through_it() {
    const OPENAT: u64 = 257;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/closed", [0o755, 0]), 0);
    for (to, at) in [
        ("/dev/shm", "/tmp/shm"),
        (".", "/dev/shm/here"),
        ("..", "/dev/shm/up"),
        (".", "/tmp/closed/here"),
    ] {
        let (to, at) = (e.put(1, to), e.put(2, at));
        assert_eq!(e.call(SYMLINK, [to, at, 0, 0, 0]), 0);
    }
    let [root, tmp, dev, shm, pts] = ["/", "/tmp", "/dev", "/dev/shm", "/dev/pts"].map(|at| {
        let fd = e.on(OPEN, at, [0o200_000, 0]);
        assert!(fd >= 0, "{at}");
        fd as u64
    });
    for (to, at) in [
        (format!("/proc/self/fd/{pts}/."), "/tmp/by-pts"),
        (format!("/proc/self/fd/{root}/dev/pts/."), "/tmp/to-pts"),
        (format!("/proc/self/fd/{root}/tmp/."), "/tmp/to-tmp"),
        (format!("/proc/self/fd/{root}/tmp/shm"), "/tmp/by-root"),
        (format!("/proc/self/fd/{shm}/here"), "/tmp/by-shm"),
        (format!("/proc/self/fd/{shm}/new"), "/tmp/by-new"),
        (format!("/proc/self/fd/{shm}/."), "/tmp/by-dot"),
        (format!("/proc/self/fd/{root}/dev/shm"), "/tmp/by-dev"),
    ] {
        let (to, at) = (e.put(1, &to), e.put(2, at));
        assert_eq!(e.call(SYMLINK, [to, at, 0, 0, 0]), 0);
    }
    for closed in ["/dev", "/tmp/closed"] {
        assert_eq!(e.on(CHMOD, closed, [0o700, 0]), 0);
    }
    e.t.state.credentials.fsuid = 1000;
    e.t.state.credentials.fsgid = 1000;
    e.t.state.credentials.effective = 0;
    let rows = [
        // By its path, and by a link that leads through /dev.
        (FDCWD, "/dev/shm".into(), EACCES, EACCES),
        (root, "dev/shm".into(), EACCES, EACCES),
        (dev, "shm".into(), EACCES, EACCES),
        (FDCWD, "/tmp/shm".into(), EACCES, EEXIST),
        (FDCWD, "/tmp/shm/".into(), EISDIR, EISDIR),
        (FDCWD, "/tmp/shm/.".into(), EACCES, EACCES),
        (tmp, "shm".into(), EACCES, EEXIST),
        (shm, "../tmp/shm".into(), EACCES, EACCES),
        // The same past a link in /proc.
        (
            FDCWD,
            format!("/proc/self/fd/{root}/tmp/shm"),
            EACCES,
            EEXIST,
        ),
        (root, format!("proc/self/fd/{root}/dev/shm"), EACCES, EACCES),
        (root, format!("proc/self/fd/{dev}/shm"), EACCES, EACCES),
        (FDCWD, "/tmp/by-root".into(), EACCES, EEXIST),
        (tmp, "by-root".into(), EACCES, EEXIST),
        // From inside, without /dev.
        (shm, "here".into(), EISDIR, EEXIST),
        (shm, "here/here".into(), EISDIR, EEXIST),
        (FDCWD, format!("/proc/self/fd/{shm}/here"), EISDIR, EEXIST),
        (root, format!("proc/self/fd/{shm}/here"), EISDIR, EEXIST),
        (FDCWD, format!("/proc/self/fd/{shm}"), EISDIR, EEXIST),
        (root, format!("proc/self/fd/{shm}"), EISDIR, EEXIST),
        (FDCWD, "/tmp/by-shm".into(), EISDIR, EEXIST),
        (tmp, "by-shm".into(), EISDIR, EEXIST),
        (tmp, "by-dev".into(), EACCES, EEXIST),
        (FDCWD, "/tmp/by-dot".into(), EISDIR, EEXIST),
        (tmp, "by-dot".into(), EISDIR, EEXIST),
        (tmp, "by-pts".into(), EISDIR, EEXIST),
        (tmp, "to-pts".into(), EACCES, EEXIST),
        (tmp, "to-tmp".into(), EISDIR, EEXIST),
        // Out of it and back.
        (shm, "../shm".into(), EACCES, EACCES),
        (shm, "up/shm".into(), EACCES, EACCES),
        (shm, "..".into(), EISDIR, EEXIST),
        (shm, "../".into(), EISDIR, EEXIST),
        (shm, ".".into(), EISDIR, EEXIST),
        (shm, "./".into(), EISDIR, EEXIST),
        (pts, ".".into(), EISDIR, EEXIST),
        (pts, "..".into(), EISDIR, EEXIST),
        (shm, "up".into(), EISDIR, EEXIST),
        (root, format!("proc/self/fd/{shm}/../shm"), EACCES, EACCES),
        // A closed directory elsewhere.
        (root, "tmp/closed/here".into(), EACCES, EACCES),
    ];
    let mut wrong = Vec::new();
    for (dir, name, plain, exclusive) in &rows {
        for (flags, expected) in [(0o100, *plain), (0o300, *exclusive)] {
            let path = e.put(1, name);
            let got = e.call(OPENAT, [*dir, path, flags, 0o600, 0]);
            if got != expected {
                wrong.push(format!(
                    "{name} from {dir} {flags:o}: {got}, not {expected}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
    // A new file is made there too.
    let path = e.put(1, "by-new");
    assert!(e.call(OPENAT, [tmp, path, 0o102, 0o600, 0]) >= 0);
}
/// `.` and `..` that end at a mount's root in `/dev`, or at `/dev` or `/proc`,
/// are a directory to an open with `O_CREAT`, whoever asks.
#[test]
fn dots_with_o_creat_end_at_a_directory() {
    const OPENAT: u64 = 257;
    let mut e = Env::new();
    let at = [
        "/dev",
        "/dev/shm",
        "/dev/pts",
        "/dev/mqueue",
        "/proc",
        "/proc/self",
    ];
    let at = at.map(|at| (at, e.on(OPEN, at, [0o200_000, 0])));
    for user in [0, 1000] {
        e.t.state.credentials.fsuid = user;
        for (from, fd) in at {
            assert!(fd >= 0, "{from}");
            for name in [".", "./", "..", "../"] {
                for (flags, expected) in [(0o100, EISDIR), (0o102, EISDIR), (0o302, EEXIST)] {
                    let path = e.put(1, name);
                    let got = e.call(OPENAT, [fd as u64, path, flags, 0o600, 0]);
                    assert_eq!(got, expected, "{name} from {from} {flags:o} by {user}");
                }
            }
        }
    }
    // A `..` is looked up only in a directory that is there.
    e.t.state.credentials.fsuid = 0;
    assert!(e.on(OPEN, "/dev/shm/file", [0o101, 0o600]) >= 0);
    let mut wrong = Vec::new();
    for from in ["/dev/shm", "/dev/pts", "/dev", "/proc"] {
        for (name, expected) in [("none/..", ENOENT), ("none/.", ENOENT)] {
            for flags in [0o100, 0o300] {
                let path = format!("{from}/{name}");
                let got = e.on(OPEN, &path, [flags, 0o600]);
                if got != expected {
                    wrong.push(format!("{path} {flags:o}: {got}"));
                }
            }
        }
    }
    for flags in [0o100, 0o300] {
        let got = e.on(OPEN, "/dev/shm/file/..", [flags, 0o600]);
        if got != ENOTDIR {
            wrong.push(format!("file/.. {flags:o}: {got}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
/// `.` and `..` are looked up in the directory they come after: a user who
/// may not search it gets `EACCES`, whatever the open asks, by a path, from a
/// descriptor of it and by a link.
#[test]
fn dots_search_the_directory_they_come_after() {
    const OPENAT: u64 = 257;
    let mut e = Env::new();
    let mut wrong = Vec::new();
    let mounts = ["/dev/shm", "/dev/pts", "/dev/mqueue"].map(|at| {
        let fd = e.on(OPEN, at, [0o200_000, 0]);
        assert!(fd >= 0, "{at}");
        for dots in [".", ".."] {
            let links = [
                (format!("{at}/{dots}"), format!("/tmp/path{fd}{dots}")),
                (
                    format!("/proc/self/fd/{fd}/{dots}"),
                    format!("/tmp/fd{fd}{dots}"),
                ),
                // A slash after the dots of a link's text changes nothing.
                (format!("{at}/{dots}/"), format!("/tmp/path{fd}{dots}s")),
                (
                    format!("/proc/self/fd/{fd}/{dots}/"),
                    format!("/tmp/fd{fd}{dots}s"),
                ),
            ];
            for (to, link) in links {
                let (to, link) = (e.put(1, &to), e.put(2, &link));
                assert_eq!(e.call(SYMLINK, [to, link, 0, 0, 0]), 0);
            }
        }
        (at, fd)
    });
    let credentials = |e: &mut Env, user: u32| {
        e.t.state.credentials.fsuid = user;
        e.t.state.credentials.fsgid = user;
        e.t.state.credentials.effective = if user == 0 { u64::MAX } else { 0 };
    };
    for (at, fd) in mounts {
        for mode in [0o700, 0o744, 0o711, 0o755] {
            credentials(&mut e, 0);
            assert_eq!(e.on(CHMOD, at, [mode, 0]), 0);
            credentials(&mut e, 1000);
            for dots in [".", ".."] {
                let ways = [
                    (FDCWD, format!("{at}/{dots}"), false),
                    (FDCWD, format!("{at}/{dots}/"), false),
                    (fd as u64, dots.to_string(), false),
                    (fd as u64, format!("{dots}/"), false),
                    (FDCWD, format!("/tmp/path{fd}{dots}"), true),
                    (FDCWD, format!("/tmp/fd{fd}{dots}"), true),
                    (FDCWD, format!("/tmp/path{fd}{dots}s"), true),
                    (FDCWD, format!("/tmp/fd{fd}{dots}s"), true),
                ];
                for (dir, name, link) in ways {
                    for flags in [0o100, 0o102, 0o300, 0, 0o10_000_000] {
                        let read = dots == ".." || mode & 0o4 != 0;
                        // An open by a link that leads through `/proc` does
                        // not ask for the permissions of what it finds yet
                        // (`docs/guide/limitations.md`).
                        if at == "/dev/shm" && flags == 0 && !read && name.starts_with("/tmp/fd") {
                            continue;
                        }
                        let expected = match flags {
                            0o300 if link => EEXIST,
                            _ if mode & 1 == 0 => EACCES,
                            0o300 => EEXIST,
                            0o100 | 0o102 => EISDIR,
                            0 if !read => EACCES,
                            _ => 0,
                        };
                        let path = e.put(1, &name);
                        let got = e.call(OPENAT, [dir, path, flags, 0o600, 0]).min(0);
                        if got != expected {
                            wrong.push(format!(
                                "{at} {mode:o} {name} {flags:o}: {got}, not {expected}"
                            ));
                        }
                    }
                }
            }
        }
    }
    // A name below `/dev/shm`, and the directories themselves to read.
    credentials(&mut e, 0);
    for (at, _) in mounts {
        assert_eq!(e.on(CHMOD, at, [0o711, 0]), 0);
    }
    assert_eq!(e.on(MKDIR, "/dev/shm/closed", [0o700, 0]), 0);
    assert!(e.on(OPEN, "/dev/shm/closed/file", [0o101, 0o644]) >= 0);
    assert_eq!(e.on(MKDIR, "/dev/shm/open", [0o755, 0]), 0);
    assert!(e.on(OPEN, "/dev/shm/open/file", [0o101, 0o644]) >= 0);
    credentials(&mut e, 1000);
    for (name, flags, expected) in [
        ("/dev/shm", 0, EACCES),
        ("/dev/pts", 0, EACCES),
        ("/dev/mqueue", 0, EACCES),
        ("/dev/shm", 0o10_000_000, 0),
        ("/dev/pts", 0o10_000_000, 0),
        ("/dev/mqueue", 0o10_000_000, 0),
        ("/dev/shm/closed", 0, EACCES),
        ("/dev/shm/closed/.", 0o10_000_000, EACCES),
        ("/dev/shm/closed/..", 0o100, EACCES),
        ("/dev/shm/closed/file", 0, EACCES),
        ("/dev/shm/closed/file", 0o100, EACCES),
        ("/dev/shm/closed/none", 0o100, EACCES),
        ("/dev/shm/closed/none/", 0o100, EACCES),
        ("/dev/shm/open/file", 0, 0),
        ("/dev/shm/open/file", 1, EACCES),
        ("/dev/shm/open/file/.", 0o100, ENOTDIR),
        ("/dev/shm/open/none", 0, ENOENT),
        ("/dev/shm/open/none", 0o100, EACCES),
        ("/dev/shm/none", 0o100, EACCES),
        ("/dev/shm/open/../open/file", 0, 0),
        ("/dev/shm/closed/../open/file", 0, EACCES),
    ] {
        let got = e.on(OPEN, name, [flags, 0o600]).min(0);
        if got != expected {
            wrong.push(format!("{name} {flags:o}: {got}, not {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}
/// A link into `/proc` is followed where the walk comes to it, whatever dots
/// are before and after it: the directories above the one it leads to are not
/// searched. A mount in `/dev` is searched as the user the call asks for, and
/// a full descriptor table is told first.
#[test]
fn dots_around_a_descriptors_link_are_walked_in_their_order() {
    const OPENAT: u64 = 257;
    const SETRLIMIT: u64 = 160;
    const EMFILE: i64 = -24;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/shut", [0o755, 0]), 0);
    assert_eq!(e.on(MKDIR, "/tmp/shut/d", [0o755, 0]), 0);
    assert_eq!(e.on(MKDIR, "/tmp/shut/d/sub", [0o755, 0]), 0);
    let fd = e.on(OPEN, "/tmp/shut/d", [0o200_000, 0]);
    let shm = e.on(OPEN, "/dev/shm", [0o200_000, 0]);
    assert!(fd >= 0 && shm >= 0);
    assert_eq!(e.on(CHMOD, "/tmp/shut", [0o700, 0]), 0);
    let ways = [
        format!("/proc/self/fd/{fd}/."),
        format!("/proc/self/./fd/{fd}/."),
        format!("/proc/thread-self/./fd/{fd}/."),
        format!("/proc/thread-self/./fd/{fd}/sub/."),
        format!("/proc/self/../self/fd/{fd}/./sub/./."),
        format!("/proc/self/fd/../fd/{fd}/sub/.."),
    ];
    for (n, way) in ways.iter().enumerate() {
        let (to, link) = (e.put(1, way), e.put(2, &format!("/tmp/way{n}")));
        assert_eq!(e.call(SYMLINK, [to, link, 0, 0, 0]), 0);
    }
    let (to, link) = (
        e.put(1, &format!("/proc/self/fd/{shm}/.")),
        e.put(2, "/tmp/shm"),
    );
    assert_eq!(e.call(SYMLINK, [to, link, 0, 0, 0]), 0);
    assert_eq!(e.on(CHOWN, "/dev/shm", [1000, 1000]), 0);
    assert_eq!(e.on(CHMOD, "/dev/shm", [0o700, 0]), 0);
    let user = |e: &mut Env, real: u32, effective: u32| {
        let credentials = &mut e.t.state.credentials;
        (credentials.uid, credentials.gid) = (real, real);
        (credentials.fsuid, credentials.fsgid) = (effective, effective);
        credentials.effective = 0;
        credentials.permitted = 0;
    };
    user(&mut e, 2000, 2000);
    for (n, way) in ways.iter().enumerate() {
        let name = format!("/tmp/way{n}");
        assert_eq!(e.on(OPEN, &name, [0o100, 0o600]), EISDIR, "{way}");
        assert_eq!(e.on(OPEN, &name, [0o300, 0o600]), EEXIST, "{way}");
    }
    for name in ["/dev/shm/.", "/tmp/shm"] {
        user(&mut e, 1000, 2000);
        assert_eq!(e.on(ACCESS, name, [0, 0]), 0, "{name}");
        assert_eq!(e.on(OPEN, name, [0o100, 0o600]), EACCES, "{name}");
        user(&mut e, 2000, 1000);
        assert_eq!(e.on(ACCESS, name, [0, 0]), EACCES, "{name}");
        assert_eq!(e.on(OPEN, name, [0o100, 0o600]), EISDIR, "{name}");
    }
    user(&mut e, 2000, 2000);
    let none = e.put(3, &"\0".repeat(16));
    assert_eq!(e.call(SETRLIMIT, [7, none, 0, 0, 0]), 0);
    for (dir, name) in [(shm as u64, "."), (shm as u64, ".."), (FDCWD, "/dev/shm/.")] {
        let name_at = e.put(1, name);
        let got = e.call(OPENAT, [dir, name_at, 0o100, 0o600, 0]);
        assert_eq!(got, EMFILE, "{name}");
    }
}
/// A link into `/proc` whose names before a `..` are not there, or no
/// directory, leads nowhere, whatever comes after the `..`.
#[test]
fn what_a_dot_comes_after_is_looked_up_before_a_link_behind_it() {
    let mut e = Env::new();
    let fd = e.on(OPEN, "/tmp", [0o200_000, 0]);
    assert!(fd >= 0);
    let pid = e.call(39, [0; 5]);
    let mut wrong = Vec::new();
    let ways = [
        ("/proc/none/../self/fd/N/.", ENOENT),
        ("/proc/none/../self/fd//N/.", ENOENT),
        ("/proc/none/../self/fd/N//.", ENOENT),
        ("/proc/none/../self/fd/N/new", ENOENT),
        ("/proc/none/../self/cwd/new", ENOENT),
        ("/proc/none/./self/fd/N/.", ENOENT),
        ("/proc/self/none/../fd/N/.", ENOENT),
        ("/proc/none/../PID/fd/N/.", ENOENT),
        ("/proc/none/../PID/fd//N/.", ENOENT),
        ("/proc/none/../PID/fd/N/new", ENOENT),
        ("/proc/none/../PID/cwd/new", ENOENT),
        ("/proc/PID/none/../fd/N/.", ENOENT),
        ("/proc/PID/comm/../fd/N/new", ENOTDIR),
        ("/proc/PID/task/PID/none/../fd/N/.", ENOENT),
        ("/proc/no-such-entry/../self/fd//N/.", ENOENT),
        ("/proc/PID/fd/N/.", EISDIR),
        ("/proc/PID/../PID/fd/N/new", 0),
        ("/proc/self/none/../fd/N/new", ENOENT),
        ("/proc/self/comm/../fd/N/.", ENOTDIR),
        ("/proc/self/comm/../fd/N/new", ENOTDIR),
        ("/proc/self/comm/./../fd/N/new", ENOTDIR),
        ("/proc/self/fd/99/../N/.", ENOENT),
        ("/proc/self/fd/N/none/../.", ENOENT),
        ("/proc/self/fd/N/none/../new", ENOENT),
        ("/proc/self/fd/N/.", EISDIR),
        ("/proc/self/fd/N//.", EISDIR),
        ("/proc/self/fd//N/.", EISDIR),
        ("/proc/self/fd/N/..", EISDIR),
        ("/proc/self/fd/N/../tmp/.", EISDIR),
        ("/proc/self/../self/fd/N/.", EISDIR),
        ("/proc/self/fd/../fd/N/.", EISDIR),
        ("/proc/self/./fd/N/./.", EISDIR),
        ("/proc/self/../self/fd/N/new", 0),
        ("/proc/self/fd/../fd/N/new", 0),
        ("/proc/self/fd/N/../tmp/new", 0),
        ("/proc/self/fd/N/./new", 0),
    ];
    for (way, expected) in ways {
        let to = way
            .replace("PID", &pid.to_string())
            .replace('N', &fd.to_string());
        let (to, link) = (e.put(1, &to), e.put(2, "/tmp/link"));
        assert_eq!(e.call(SYMLINK, [to, link, 0, 0, 0]), 0);
        let got = e.on(OPEN, "/tmp/link", [0o102, 0o600]).min(0);
        if got != expected {
            wrong.push(format!("{way}: {got}, not {expected}"));
        }
        assert_eq!(e.on(UNLINK, "/tmp/link", [0, 0]), 0);
        e.on(UNLINK, "/tmp/new", [0, 0]);
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}
/// `O_CREAT | O_EXCL` of a symbolic link to a name that is not there is
/// `EEXIST`, whatever the mount the link leads to.
#[test]
fn a_new_name_is_no_link_to_a_read_only_mount() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/fixed", [0o755, 0]), 0);
    let (tmpfs, at) = (e.put(1, "tmpfs"), e.put(2, "/tmp/fixed"));
    assert_eq!(e.call(MOUNT, [tmpfs, at, tmpfs, MS_RDONLY, 0]), 0);
    let (to, at) = (e.put(1, "/tmp/fixed/new"), e.put(2, "/tmp/link"));
    assert_eq!(e.call(SYMLINK, [to, at, 0, 0, 0]), 0);
    assert_eq!(e.on(OPEN, "/tmp/link", [0o302, 0o600]), EEXIST);
    assert_eq!(e.on(OPEN, "/tmp/link", [0o102, 0o600]), EROFS);
}
/// The calls that take a mount find what a symbolic link leads to in
/// `/proc` and `/dev` as they find it by its own path, with a slash after
/// the name too, and by as many links as one walk follows.
#[test]
fn a_link_leads_to_the_mounts_the_kernel_makes() {
    const UMOUNT2: u64 = 166;
    const MNT_EXPIRE: u64 = 4;
    const MNT_FORCE: u64 = 1;
    let mut e = Env::new();
    let places = [
        ("/dev/pts", "", 0, 0),
        ("/dev", "", 0, 0),
        ("/proc", "", 0, 0),
        ("/dev/pts", "/ptmx", EINVAL, ENOTDIR),
        ("/dev/pts", "/none", ENOENT, ENOENT),
        ("/dev", "/null", EINVAL, ENOTDIR),
        ("/dev", "/fd", EINVAL, EINVAL),
        ("/proc", "/uptime", EINVAL, ENOTDIR),
        ("/proc", "/self", EINVAL, EINVAL),
        ("/proc", "/none", ENOENT, ENOENT),
        ("/proc/self", "/comm", EINVAL, ENOTDIR),
    ];
    let mut wrong = Vec::new();
    for (n, (dir, name, plain, slashed)) in places.into_iter().enumerate() {
        let (by_directory, by_name) = (format!("/tmp/d{n}"), format!("/tmp/n{n}"));
        for (to, at) in [
            (dir.to_owned(), &by_directory),
            (format!("{dir}{name}"), &by_name),
        ] {
            let (to, at) = (e.put(1, &to), e.put(2, at));
            assert_eq!(e.call(SYMLINK, [to, at, 0, 0, 0]), 0);
        }
        for (slash, expected) in [("", plain), ("/", slashed)] {
            let direct = format!("{dir}{name}{slash}");
            let calls = |e: &mut Env, path: &str| {
                let changed = remount(e, path, 0, "");
                let bound = remount(e, path, MS_BIND, "");
                let expired = e.on(UMOUNT2, path, [MNT_EXPIRE | MNT_FORCE, 0]);
                let path = e.put(1, path);
                let picked = e.call(FSPICK, [FDCWD, path, 0, 0, 0]);
                if picked >= 0 {
                    close(e, picked);
                }
                [changed, bound, expired, picked.min(0)]
            };
            let own = calls(&mut e, &direct);
            assert_eq!(own[..2], [expected; 2], "{direct}");
            for path in [
                format!("{by_directory}{name}{slash}"),
                format!("{by_name}{slash}"),
            ] {
                let by_link = calls(&mut e, &path);
                if by_link != own {
                    wrong.push(format!("{path} to {direct}: {by_link:?}, not {own:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    for (to, expected) in [(PTS, 0), ("/proc", 0), ("/dev/null", EINVAL)] {
        for links in [1, 21, 40, 41] {
            let mut e = Env::new();
            for n in 0..links {
                let end = if n + 1 == links {
                    to.to_owned()
                } else {
                    format!("/tmp/l{}", n + 1)
                };
                let (end, at) = (e.put(1, &end), e.put(2, &format!("/tmp/l{n}")));
                assert_eq!(e.call(SYMLINK, [end, at, 0, 0, 0]), 0);
            }
            let expected = if links > 40 { ELOOP } else { expected };
            let done = remount(&mut e, "/tmp/l0", 0, "");
            assert_eq!(done, expected, "{to} by {links}");
        }
    }
}
/// `fspick` picks the kernel's own `/dev` and `/proc`, whose contexts take
/// the options a remount of them takes.
#[test]
fn a_context_picks_the_kernels_own_dev_and_proc() {
    let mut e = Env::new();
    for (at, key, value) in [("/dev", "mode", "711"), ("/proc", "hidepid", "2")] {
        let at = e.put(1, at);
        let picked = e.call(FSPICK, [FDCWD, at, 0, 0, 0]);
        assert!(picked >= 0, "{picked}");
        let (key, value) = (e.put(2, key), e.put(3, value));
        assert_eq!(e.call(FSCONFIG, [picked as u64, 1, key, value, 0]), 0);
        assert_eq!(e.call(FSCONFIG, [picked as u64, 7, 0, 0, 0]), 0);
        close(&mut e, picked);
    }
    assert!(shown(&mut e, "/proc").ends_with("hidepid=invisible"));
    // A tmpfs's `mode` is for a new one.
    assert_eq!(owned(&mut e, "/dev").0, 0o040_755);
    let null = e.put(1, "/dev/null");
    assert_eq!(e.call(FSPICK, [FDCWD, null, 0, 0, 0]), EINVAL);
}
