//! `link` looks the new name up alone (`filename_create`) for a file with
//! no name too, and only then asks of the file: whether it is on
//! the new name's mount (`EXDEV`), may be written beside (`EACCES`) and
//! still has a link (`ENOENT`).
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;

const OPEN: u64 = 2;
const MKDIR: u64 = 83;
const UNLINK: u64 = 87;
const CHMOD: u64 = 90;
const LCHOWN: u64 = 94;
const SETRESUID: u64 = 117;
const MKNOD: u64 = 133;
const MOUNT: u64 = 165;
const LINKAT: u64 = 265;

const FDCWD: u64 = (-100i64) as u64;
const AT_EMPTY_PATH: u64 = 0x1000;
const O_PATH: u64 = 0o10_000_000;
const O_TMPFILE_EXCL: u64 = 0o20_200_000 | 0o200 | 2;
const MS_RDONLY_REMOUNT_BIND: u64 = 1 | 32 | 4096;

const ENOENT: i64 = -2;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const EXDEV: i64 = -18;
const ENOTDIR: i64 = -20;
const EROFS: i64 = -30;
const ENAMETOOLONG: i64 = -36;

/// New names in `/proc` and `/dev`, in a proc file system mounted at
/// `/tmp/m/p` and below a mount over `/dev/over`.
const AT_KERNELS: [&str; 11] = [
    "/proc/self/status",
    "/proc/version",
    "/proc/missing/new",
    "/proc/version/new",
    "/dev/null",
    "/dev/null/new",
    "/tmp/m/p/version",
    "/tmp/m/p/missing/new",
    "/tmp/m/p/version/new",
    "/dev/over/new",
    "/dev/over/missing/new",
];

impl Env {
    /// `mount` of a file system of `kind` at `at`.
    fn mount_of(&mut self, kind: &str, at: &str, flags: u64) -> i64 {
        let (none, at, kind) = (self.put(0, "none"), self.put(1, at), self.put(2, kind));
        self.call(MOUNT, [none, at, kind, flags, 0])
    }
    /// A descriptor of a file no name leads to any more: a regular file
    /// or a FIFO made at `/tmp/m/gone` and removed, or what `O_TMPFILE`
    /// with `O_EXCL` made in `/tmp/m`.
    fn unnamed(&mut self, kind: &str) -> u64 {
        let fd = match kind {
            "tmpfile" => self.on(OPEN, "/tmp/m", [O_TMPFILE_EXCL, 0o600]),
            "fifo" => {
                assert_eq!(self.on(MKNOD, "/tmp/m/gone", [0o010_644, 0]), 0);
                self.on(OPEN, "/tmp/m/gone", [O_PATH, 0])
            }
            _ => self.on(OPEN, "/tmp/m/gone", [0o102, 0o644]),
        };
        assert!(fd >= 0, "{kind}: {fd}");
        if kind != "tmpfile" {
            assert_eq!(self.on(UNLINK, "/tmp/m/gone", [0, 0]), 0);
        }
        fd as u64
    }
    /// `linkat` of the file `fd` holds, by an empty path, to `new`.
    fn link_held(&mut self, fd: u64, new: &str) -> i64 {
        let (empty, new) = (self.put(0, ""), self.put(4, new));
        self.call(LINKAT, [fd, empty, FDCWD, new, AT_EMPTY_PATH])
    }
}

/// What is wrong with the new name is told of a file with no name too,
/// before the mount it is on is asked.
#[test]
fn the_new_name_comes_before_the_mount_of_a_file_without_a_name() {
    let long = format!("/tmp/m/in/{}", "x".repeat(256));
    let below = format!("/tmp/m/in/missing/{}", "x".repeat(256));
    for kind in ["removed", "tmpfile", "fifo"] {
        let mut e = Env::new();
        let fd = e.unnamed(kind);
        for (new, error) in [
            ("/tmp/m/in/missing/new", ENOENT),
            ("/tmp/m/in/f/new", ENOTDIR),
            ("/tmp/m/in/f", EEXIST),
            (&below[..], ENOENT),
            (&long[..], ENAMETOOLONG),
            ("/tmp/m/in/new", EXDEV),
        ] {
            assert_eq!(e.link_held(fd, new), error, "{kind}, {new}");
        }
        assert_eq!(e.mount("/tmp/m/in", MS_RDONLY_REMOUNT_BIND), 0);
        for (new, error) in [
            ("/tmp/m/in/new", EROFS),
            ("/tmp/m/in/missing/new", ENOENT),
            ("/tmp/m/in/f", EEXIST),
            (&long[..], ENAMETOOLONG),
        ] {
            assert_eq!(e.link_held(fd, new), error, "{kind}, read-only, {new}");
        }
    }
}

/// A new name among the kernel's files is told of as before, whether in
/// `/proc` and `/dev`, in a proc file system mounted at another place or
/// below a mount over a name in `/dev`, read-only or not: Linux tells what
/// is wrong with the name there too (`EEXIST`, `ENOENT`, `ENOTDIR`).
#[test]
fn a_new_name_among_the_kernels_files_is_told_as_before() {
    for kind in ["removed", "tmpfile", "fifo"] {
        let mut e = Env::new();
        let fd = e.unnamed(kind);
        assert_eq!(e.on(MKDIR, "/tmp/m/p", [0o755, 0]), 0);
        assert_eq!(e.mount_of("proc", "/tmp/m/p", 0), 0);
        assert_eq!(e.on(MKDIR, "/dev/over", [0o755, 0]), 0);
        assert_eq!(e.mount_of("tmpfs", "/dev/over", 0), 0);
        let here: Vec<i64> = AT_KERNELS.iter().map(|new| e.link_held(fd, new)).collect();
        assert_eq!(here, [EXDEV; 11], "{kind}, {AT_KERNELS:?}");
        for at in ["/proc", "/dev", "/tmp/m/p", "/dev/over"] {
            assert_eq!(e.mount_of("none", at, MS_RDONLY_REMOUNT_BIND), 0, "{at}");
        }
        let here: Vec<i64> = AT_KERNELS.iter().map(|new| e.link_held(fd, new)).collect();
        assert_eq!(here, [EXDEV; 11], "{kind}, read-only, {AT_KERNELS:?}");
    }
}

/// On its own mount, a removed file is told what is wrong with the new name
/// first, then that the directory may not be written, and last that it has
/// no link.
#[test]
fn the_new_name_comes_before_a_removed_file_has_no_link() {
    let long = format!("/tmp/m/d/{}", "x".repeat(256));
    for kind in ["removed", "fifo"] {
        let mut e = Env::new();
        assert_eq!(e.on(CHMOD, "/tmp/m", [0o777, 0]), 0);
        assert_eq!(e.on(MKNOD, "/tmp/m/gone", [0o010_644, 0]), 0);
        assert_eq!(e.on(UNLINK, "/tmp/m/gone", [0, 0]), 0);
        let fd = e.unnamed(kind);
        for (new, error) in [
            ("/tmp/m/f/new", ENOTDIR),
            ("/tmp/m/missing/new", ENOENT),
            ("/tmp/m/d/", EEXIST),
            ("/tmp/m/d/new/", ENOENT),
            (&long[..], ENAMETOOLONG),
            ("/tmp/m/d/new", ENOENT),
        ] {
            assert_eq!(e.link_held(fd, new), error, "{kind}, {new}");
        }
    }
    // The user's own, in a directory the user may not write.
    let mut e = Env::new();
    assert_eq!(e.on(CHMOD, "/tmp/m", [0o777, 0]), 0);
    assert_eq!(e.on(MKNOD, "/tmp/m/gone", [0o010_666, 0]), 0);
    assert_eq!(e.on(LCHOWN, "/tmp/m/gone", [1000, 0]), 0);
    assert_eq!(e.call(SETRESUID, [1000, 1000, 0, 0, 0]), 0);
    let fd = e.on(OPEN, "/tmp/m/gone", [O_PATH, 0]) as u64;
    assert_eq!(e.on(UNLINK, "/tmp/m/gone", [0, 0]), 0);
    assert_eq!(e.link_held(fd, "/tmp/m/d/new"), EACCES);
    assert_eq!(e.link_held(fd, "/tmp/m/new"), ENOENT);
}
