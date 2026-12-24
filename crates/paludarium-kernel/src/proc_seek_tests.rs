//! Where `lseek` takes the files and directories of `/proc`, whose size is
//! 0: by the `llseek` Linux gives each, `seq_lseek`, `generic_file_llseek`
//! or `default_llseek`.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;

const PREAD: u64 = 17;
const READ: u64 = 0;
const LSEEK: u64 = 8;
const OPEN: u64 = 2;
const O_DIRECTORY: u64 = 0o200_000;

const SET: u64 = 0;
const CUR: u64 = 1;
const END: u64 = 2;
const SEEK_DATA: u64 = 3;
const SEEK_HOLE: u64 = 4;

const ENXIO: i64 = -6;
const EINVAL: i64 = -22;
const BUFFER: u64 = 8;

fn opened(e: &mut Env, path: &str, flags: u64) -> u64 {
    let fd = e.on(OPEN, path, [flags, 0]);
    assert!(fd >= 0, "{path}: {fd}");
    fd as u64
}
/// Each seek of `steps` and what it gives.
fn seeks(e: &mut Env, path: &str, flags: u64, steps: &[(i64, u64, i64)]) -> u64 {
    let fd = opened(e, path, flags);
    for &(offset, whence, expected) in steps {
        let got = e.call(LSEEK, [fd, offset as u64, whence, 0, 0]);
        assert_eq!(got, expected, "{path}: {offset} from {whence}");
    }
    fd
}
/// What `generic_file_llseek` and `default_llseek` give alike: a seek that
/// fails leaves the position where it was.
const EMPTY: [(i64, u64, i64); 15] = [
    (5, SET, 5),
    (1, CUR, 6),
    (-7, CUR, EINVAL),
    (0, SEEK_DATA, ENXIO),
    (3, SEEK_DATA, ENXIO),
    (-1, SEEK_DATA, ENXIO),
    (i64::MIN, SEEK_DATA, ENXIO),
    (0, SEEK_HOLE, ENXIO),
    (3, SEEK_HOLE, ENXIO),
    (-1, SEEK_HOLE, ENXIO),
    (0, 5, EINVAL),
    (-1, END, EINVAL),
    (0, CUR, 6),
    (3, END, 3),
    (0, END, 0),
];

/// Linux master's `default_llseek` is `ENXIO` from a negative offset too
/// (7a5783cfac71), where 7.0 gives `EINVAL` for `SEEK_DATA` and goes to 0
/// for `SEEK_HOLE`: so this is not compared with the CI's native kernel.
#[test]
fn a_sysctl_has_neither_data_nor_a_hole() {
    let mut e = Env::new();
    for path in ["/proc/sys/fs/nr_open", "/proc/self/oom_score_adj"] {
        let fd = seeks(&mut e, path, 0, &EMPTY);
        let far = 0x8000_0000;
        assert_eq!(e.call(LSEEK, [fd, far, SET, 0, 0]), far as i64, "{path}");
        let last = i64::MAX;
        assert_eq!(e.call(LSEEK, [fd, last as u64, SET, 0, 0]), last);
        assert_eq!(e.call(LSEEK, [fd, 1, CUR, 0, 0]), EINVAL, "{path}");
        // A read may end at the last position, and not past it.
        let buffer = e.put(BUFFER, "");
        assert_eq!(e.call(READ, [fd, buffer, 8, 0, 0]), EINVAL, "{path}");
        assert_eq!(e.call(LSEEK, [fd, last as u64 - 8, SET, 0, 0]), last - 8);
        assert_eq!(e.call(READ, [fd, buffer, 8, 0, 0]), 0, "{path}");
    }
}
#[test]
fn a_file_with_a_read_of_its_own_seeks_as_an_empty_one() {
    let mut e = Env::new();
    for (path, flags) in [
        ("/proc/self/cmdline", 0),
        ("/proc/self/environ", 0),
        ("/proc/self/auxv", 0),
        ("/proc/self/loginuid", 0),
        ("/proc/self/sessionid", 0),
        ("/proc/self/oom_adj", 0),
        ("/proc/self/coredump_filter", 0),
        ("/proc", O_DIRECTORY),
        ("/proc/self", O_DIRECTORY),
        ("/proc/self/fd", O_DIRECTORY),
        ("/proc/self/ns", O_DIRECTORY),
        ("/proc/sys/fs", O_DIRECTORY),
    ] {
        let fd = seeks(&mut e, path, flags, &EMPTY);
        // `/proc`'s file system keeps `s_maxbytes` at `MAX_NON_LFS`.
        let last = 0x7fff_ffff;
        assert_eq!(e.call(LSEEK, [fd, last, SET, 0, 0]), last as i64, "{path}");
        assert_eq!(e.call(LSEEK, [fd, last + 1, SET, 0, 0]), EINVAL, "{path}");
        assert_eq!(e.call(LSEEK, [fd, 1, CUR, 0, 0]), EINVAL, "{path}");
        assert_eq!(e.call(LSEEK, [fd, 0, CUR, 0, 0]), last as i64, "{path}");
        if flags == 0 {
            // A `pread` goes further than any `lseek`, and reads nothing.
            let buffer = e.put(BUFFER, "");
            let read = e.call(PREAD, [fd, buffer, 8, last + 1, 0]);
            assert_eq!(read, 0, "{path}");
            assert_eq!(e.call(READ, [fd, buffer, 8, 0, 0]), 0, "{path}");
        }
    }
}
/// `coredump_filter`'s text is read from where an `lseek` went.
#[test]
fn a_read_goes_on_from_where_the_seek_went() {
    let mut e = Env::new();
    let fd = opened(&mut e, "/proc/self/coredump_filter", 0);
    let buffer = e.put(BUFFER, "");
    assert_eq!(e.call(READ, [fd, buffer, 64, 0, 0]), 9);
    assert_eq!(e.call(LSEEK, [fd, 6, END, 0, 0]), 6);
    assert_eq!(e.call(READ, [fd, buffer, 64, 0, 0]), 3);
    assert_eq!(e.call(LSEEK, [fd, 0, SET, 0, 0]), 0);
    assert_eq!(e.call(READ, [fd, buffer, 64, 0, 0]), 9);
}
#[test]
fn a_seq_file_seeks_from_the_start_or_the_position_only() {
    let mut e = Env::new();
    for path in [
        "/proc/cpuinfo",
        "/proc/cmdline",
        "/proc/version",
        "/proc/self/status",
        "/proc/self/comm",
        "/proc/self/maps",
        "/proc/self/oom_score",
    ] {
        seeks(
            &mut e,
            path,
            0,
            &[
                (1, SET, 1),
                (1, CUR, 2),
                (0, END, EINVAL),
                (0, SEEK_DATA, EINVAL),
                (0, SEEK_HOLE, EINVAL),
                (-1, SET, EINVAL),
                (0, CUR, 2),
                (0x8000_0000, SET, 0x8000_0000),
            ],
        );
    }
}
/// `/dev` and `/dev/pts` seek as `dcache_dir_lseek` does.
#[test]
fn a_directory_of_devices_has_no_end() {
    let mut e = Env::new();
    for path in ["/dev", "/dev/pts"] {
        let steps = [
            (2, SET, 2),
            (0, END, EINVAL),
            (0, SEEK_DATA, EINVAL),
            (0, CUR, 2),
        ];
        seeks(&mut e, path, O_DIRECTORY, &steps);
    }
}
