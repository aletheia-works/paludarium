//! Files opened with the access mode 3, which asks for reading and writing and
//! then allows neither. The expected results are Linux 7.4's.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;

const READ: u64 = 0;
const WRITE: u64 = 1;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const LSEEK: u64 = 8;
const MMAP: u64 = 9;
const PREAD: u64 = 17;
const PWRITE: u64 = 18;
const READV: u64 = 19;
const WRITEV: u64 = 20;
const FCNTL: u64 = 72;
const FLOCK: u64 = 73;
const FSYNC: u64 = 74;
const FTRUNCATE: u64 = 77;
const CHMOD: u64 = 90;
const FCHMOD: u64 = 91;
const SETRESUID: u64 = 117;
const MKNOD: u64 = 133;
const MOUNT: u64 = 165;
const READAHEAD: u64 = 187;
const FALLOCATE: u64 = 285;
const MODE_3: u64 = 3;
const EBADF: i64 = -9;
const EACCES: i64 = -13;
const EISDIR: i64 = -21;
const EINVAL: i64 = -22;
const ESPIPE: i64 = -29;
const EROFS: i64 = -30;

fn opened(e: &mut Env, path: &str) -> u64 {
    let fd = e.on(OPEN, path, [MODE_3, 0]);
    u64::try_from(fd).unwrap_or_else(|_| panic!("{path}: {fd}"))
}

#[test]
fn a_file_opened_with_mode_3_is_neither_read_nor_written() {
    let mut e = Env::new();
    for (path, pwrite) in [
        ("/tmp/m/f", EBADF),
        ("/dev/null", EBADF),
        ("/proc/version", ESPIPE),
        ("/proc/self/comm", ESPIPE),
        ("/proc/self/mem", EBADF),
        ("/proc/sys/kernel/domainname", EBADF),
        ("/sys/devices/system/cpu/online", ESPIPE),
    ] {
        let fd = opened(&mut e, path);
        let at = e.put(0, "bytes");
        for (n, args, expected) in [
            // `F_GETFL`, with `O_LARGEFILE`.
            (FCNTL, [fd, 3, 0, 0, 0], 0o100_003),
            (READ, [fd, at, 4, 0, 0], EBADF),
            (READ, [fd, at, 0, 0, 0], EBADF),
            (WRITE, [fd, at, 4, 0, 0], EBADF),
            (WRITE, [fd, at, 0, 0, 0], EBADF),
            (PREAD, [fd, at, 4, 0, 0], EBADF),
            (PWRITE, [fd, at, 4, 0, 0], pwrite),
            (READV, [fd, at, 0, 0, 0], EBADF),
            (WRITEV, [fd, at, 0, 0, 0], EBADF),
            (LSEEK, [fd, 0, 0, 0, 0], 0),
            (FTRUNCATE, [fd, 2, 0, 0, 0], EINVAL),
            (FALLOCATE, [fd, 0, 0, 8, 0], EBADF),
            (READAHEAD, [fd, 0, 4, 0, 0], EBADF),
            (MMAP, [0, 4096, 1, 2, fd], EACCES),
            (FLOCK, [fd, 1, 0, 0, 0], EBADF),
            (FLOCK, [fd, 2 | 4, 0, 0, 0], EBADF),
            (FLOCK, [fd, 8, 0, 0, 0], 0),
        ] {
            assert_eq!(e.call(n, args), expected, "{path} {n} {args:x?}");
        }
        assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
    }
    let fd = opened(&mut e, "/tmp/m/f");
    assert_eq!(e.call(FCHMOD, [fd, 0o640, 0, 0, 0]), 0);
}

#[test]
fn an_open_with_mode_3_asks_for_reading_and_writing() {
    let mut e = Env::new();
    assert_eq!(e.on(OPEN, "/tmp/m/d", [MODE_3, 0]), EISDIR);
    assert_eq!(e.on(MKNOD, "/tmp/m/p", [0o010666, 0]), 0);
    assert_eq!(e.on(OPEN, "/tmp/m/p", [MODE_3 | 0o4000, 0]), EINVAL);
    assert_eq!(e.on(CHMOD, "/tmp/m", [0o755, 0]), 0);
    let modes = [
        ("/tmp/m/f", 0o444, false),
        ("/tmp/m/d/g", 0o222, false),
        ("/tmp/m/in/f", 0o666, true),
    ];
    for (path, mode, _) in modes {
        assert_eq!(e.on(CHMOD, path, [mode, 0]), 0);
    }
    assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
    for (path, _, allowed) in modes {
        let fd = e.on(OPEN, path, [MODE_3, 0]);
        assert_eq!(fd >= 0, allowed, "{path}: {fd}");
        assert!(allowed || fd == EACCES, "{path}: {fd}");
    }
}

#[test]
fn a_file_opened_with_mode_3_is_no_writer_of_its_mount() {
    const MS_REMOUNT: u64 = 32;
    let mut e = Env::new();
    let _open = opened(&mut e, "/tmp/m/f");
    let at = e.put(1, "/tmp/m");
    assert_eq!(e.call(MOUNT, [0, at, 0, MS_REMOUNT | 1, 0]), 0);
    assert_eq!(e.on(OPEN, "/tmp/m/f", [MODE_3, 0]), EROFS);
}

/// It asks a domain for no right to the file, as it can do nothing with it.
#[test]
fn a_domain_without_rights_lets_a_file_be_opened_with_mode_3() {
    const HANDLED: u64 = 0xf | 1 << 14;
    let mut e = Env::new();
    let at = e.put(0, "12345678");
    e.m.write(paludarium_types::GuestAddr(at), &HANDLED.to_le_bytes())
        .unwrap();
    let rules = e.call(444, [at, 8, 0, 0, 0]);
    assert!(rules >= 0, "{rules}");
    assert_eq!(e.call(157, [38, 1, 0, 0, 0]), 0);
    assert_eq!(e.call(446, [rules as u64, 0, 0, 0, 0]), 0);
    for mode in 0..3 {
        assert_eq!(e.on(OPEN, "/tmp/m/f", [mode, 0]), EACCES, "{mode}");
    }
    let _open = opened(&mut e, "/tmp/m/f");
    assert_eq!(e.on(OPEN, "/tmp/m/f", [MODE_3 | 0o1000, 0]), EACCES);
}

/// `pwrite64` refuses a file without `FMODE_PWRITE` (`ESPIPE`) before it asks
/// for the access mode, but an `O_PATH` descriptor before both.
#[test]
fn a_positioned_write_of_a_file_made_as_it_is_read_is_refused_first() {
    let mut e = Env::new();
    for path in [
        "/proc/version",
        "/proc/self/comm",
        "/sys/devices/system/cpu/online",
    ] {
        for (flags, expected) in [(0, ESPIPE), (0o10_000_000, EBADF)] {
            let fd = e.on(OPEN, path, [flags, 0]);
            assert!(fd >= 0, "{path}: {fd}");
            let at = e.put(0, "bytes");
            let got = e.call(PWRITE, [fd as u64, at, 4, 0, 0]);
            assert_eq!(got, expected, "{path} {flags:o}");
        }
    }
}

/// A list of `/proc/net` refuses only an open that lets it be written.
#[test]
fn a_list_of_the_network_opens_with_mode_3() {
    let mut e = Env::new();
    for path in ["/proc/net/tcp", "/proc/self/net/unix"] {
        for (mode, expected) in [(0, 0), (1, EACCES), (2, EACCES), (MODE_3, 0)] {
            let got = e.on(OPEN, path, [mode, 0]);
            assert_eq!(got.min(0), expected, "{path} {mode}");
        }
    }
}

#[test]
fn a_folder_of_sysfs_is_not_synchronised() {
    let mut e = Env::new();
    for (path, expected) in [
        ("/sys/devices/system/cpu", EINVAL),
        ("/sys/devices/system/cpu/online", 0),
    ] {
        let fd = e.on(OPEN, path, [0, 0]);
        assert!(fd >= 0, "{path}: {fd}");
        for call in [FSYNC, FSYNC + 1] {
            let got = e.call(call, [fd as u64, 0, 0, 0, 0]);
            assert_eq!(got, expected, "{path} {call}");
        }
    }
}

/// A terminal becomes its opener's only by an open that lets it be read.
#[test]
fn a_terminal_opened_with_mode_3_does_not_become_its_openers() {
    const IOCTL: u64 = 16;
    const SETSID: u64 = 112;
    const TIOCSPTLCK: u64 = 0x4004_5431;
    const ENXIO: i64 = -6;
    for (mode, expected) in [(MODE_3, ENXIO), (1, ENXIO), (2, 0)] {
        let mut e = Env::new();
        e.call(SETSID, [0, 0, 0, 0, 0]);
        let main = e.on(OPEN, "/dev/ptmx", [2 | 0o400, 0]);
        assert!(main >= 0, "{main}");
        let unlocked = e.put(0, "\0\0\0");
        assert_eq!(e.call(IOCTL, [main as u64, TIOCSPTLCK, unlocked, 0, 0]), 0);
        let side = e.on(OPEN, "/dev/pts/0", [mode, 0]);
        assert!(side >= 0, "{mode}: {side}");
        let own = e.on(OPEN, "/dev/tty", [0, 0]);
        assert_eq!(own.min(0), expected, "{mode}");
    }
}
