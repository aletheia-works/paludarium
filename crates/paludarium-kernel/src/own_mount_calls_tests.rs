//! What the calls on extended attributes, inode flags and `fstatfs` take from
//! the mount an open file was opened on, wherever that is by now. The expected
//! results are Linux 7.4's.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const DATA: u64 = 0x60_0000;
const OUT: u64 = DATA + 0x4000;
const ZEROS: u64 = DATA + 0x4800;
const BAD: u64 = -4096i64 as u64;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const IOCTL: u64 = 16;
const RENAME: u64 = 82;
const MKDIR: u64 = 83;
const RMDIR: u64 = 84;
const UNLINK: u64 = 87;
const SYMLINK: u64 = 88;
const FCHMOD: u64 = 91;
const FCHOWN: u64 = 93;
const SETUID: u64 = 105;
const MKNOD: u64 = 133;
const STATFS: u64 = 137;
const FSTATFS: u64 = 138;
const MOUNT: u64 = 165;
const UMOUNT2: u64 = 166;
const FSETXATTR: u64 = 190;
const FGETXATTR: u64 = 193;
const FREMOVEXATTR: u64 = 199;
const UTIMENSAT: u64 = 280;
const MEMFD_CREATE: u64 = 319;
const SETXATTRAT: u64 = 463;
const REMOVEXATTRAT: u64 = 466;
const SETFLAGS: u64 = 0x4008_6602;
const FSSETXATTR: u64 = 0x401c_5820;
const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MNT_DETACH: u64 = 2;
const O_NONBLOCK: u64 = 0o4000;
const O_PATH: u64 = 0o10_000_000;
const O_NOFOLLOW: u64 = 0o400_000;
const AT_EMPTY_PATH: u64 = 0x1000;
const EPERM: i64 = -1;
const E2BIG: i64 = -7;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const EROFS: i64 = -30;
const ERANGE: i64 = -34;
const ENODATA: i64 = -61;
const EOPNOTSUPP: i64 = -95;

const A: &str = "/tmp/a";
const B: &str = "/tmp/b";

fn tmpfs(e: &mut Env, at: &str, data: &str) {
    let (at, kind, data) = (e.put(1, at), e.put(2, "tmpfs"), e.put(3, data));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, data]), 0);
}
fn bind(e: &mut Env, from: &str, at: &str) {
    let (from, at) = (e.put(0, from), e.put(1, at));
    assert_eq!(e.call(MOUNT, [from, at, 0, MS_BIND, 0]), 0);
}
fn read_only(e: &mut Env, at: &str) {
    let at = e.put(1, at);
    let flags = MS_REMOUNT | MS_BIND | MS_RDONLY;
    assert_eq!(e.call(MOUNT, [0, at, 0, flags, 0]), 0);
}
/// A file, a directory, a FIFO and a symbolic link in `at`.
fn fill(e: &mut Env, at: &str) {
    assert_eq!(e.on(MKNOD, &format!("{at}/f"), [0o100_644, 0]), 0);
    assert_eq!(e.on(MKDIR, &format!("{at}/d"), [0o755, 0]), 0);
    assert_eq!(e.on(MKNOD, &format!("{at}/q"), [0o010_644, 0]), 0);
    assert_eq!(e.two(SYMLINK, "f", &format!("{at}/l")), 0);
}
/// A small tmpfs with files of its own on `/tmp/a`, and an empty `/tmp/b`.
fn made() -> Env {
    let mut e = Env::new();
    for dir in [A, B] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    tmpfs(&mut e, A, "size=1m,nr_inodes=100");
    fill(&mut e, A);
    e
}
fn opened(e: &mut Env, path: &str, flags: u64) -> u64 {
    let fd = e.on(OPEN, path, [flags, 0]);
    u64::try_from(fd).unwrap_or_else(|_| panic!("{path}: {fd}"))
}

/// Where the mount a file was opened on goes, and whether it is read-only
/// then.
const WAYS: [(&str, bool); 8] = [
    ("there", false),
    ("read-only", true),
    ("read-only, covered", true),
    ("read-only, moved", true),
    ("read-only, detached", true),
    ("covered", false),
    ("covered by a read-only one", false),
    ("detached", false),
];
fn go(e: &mut Env, way: &str) {
    if way.starts_with("read-only") {
        read_only(e, A);
    }
    if way.contains("covered") {
        tmpfs(e, A, "size=2m,nr_inodes=200");
        fill(e, A);
    }
    if way.ends_with("a read-only one") {
        read_only(e, A);
    }
    if way.ends_with("moved") {
        let (from, to) = (e.put(0, A), e.put(1, B));
        assert_eq!(e.call(MOUNT, [from, to, 0, MS_MOVE, 0]), 0);
    }
    if way.ends_with("detached") {
        assert_eq!(e.on(UMOUNT2, A, [MNT_DETACH, 0]), 0);
    }
}

/// Changes the open file `fd` in each way, with the results `changes`.
fn change(e: &mut Env, fd: u64, what: &str, changes: [i64; 5]) {
    let (name, value) = (e.put(4, "trusted.a"), e.put(5, "v"));
    e.m.write(GuestAddr(ZEROS), &[0; 28]).unwrap();
    let [set, remove, again, flags, xflags] = changes;
    for (n, a, expected) in [
        (FSETXATTR, [fd, name, value, 1, 0], set),
        (FREMOVEXATTR, [fd, name, 0, 0, 0], remove),
        (FREMOVEXATTR, [fd, name, 0, 0, 0], again),
        (IOCTL, [fd, SETFLAGS, ZEROS, 0, 0], flags),
        (IOCTL, [fd, FSSETXATTR, ZEROS, 0, 0], xflags),
    ] {
        assert_eq!(e.call(n, a), expected, "{what}: {n} {a:x?}");
    }
}

/// Sets and removes an attribute of `fd` by an empty path.
fn at_empty(e: &mut Env, fd: u64, what: &str, expected: i64) {
    let (at, value, none) = (e.put(4, "trusted.a"), e.put(5, "v"), e.put(6, ""));
    for (i, word) in [value, 1].into_iter().enumerate() {
        let place = GuestAddr(OUT + i as u64 * 8);
        e.m.write(place, &word.to_le_bytes()).unwrap();
    }
    let set = [fd, none, AT_EMPTY_PATH, at, OUT, 16];
    assert_eq!(e.call6(SETXATTRAT, set), expected, "{what}");
    let remove = [fd, none, AT_EMPTY_PATH, at, 0];
    assert_eq!(e.call(REMOVEXATTRAT, remove), expected, "{what}");
}

#[test]
fn attributes_and_flags_change_as_the_files_own_mount_allows() {
    for (way, refused) in WAYS {
        for removed in [false, true] {
            for (name, flags) in [("f", 0), ("d", 0), ("q", O_NONBLOCK), ("f", O_PATH)] {
                let what = format!("{way}, {name} {flags:o}, removed: {removed}");
                let mut e = made();
                let path = format!("{A}/{name}");
                let fd = opened(&mut e, &path, flags);
                if removed {
                    let n = if name == "d" { RMDIR } else { UNLINK };
                    assert_eq!(e.on(n, &path, [0, 0]), 0);
                }
                go(&mut e, way);
                if flags == O_PATH {
                    change(&mut e, fd, &what, [EBADF; 5]);
                    at_empty(&mut e, fd, &what, EBADF);
                    continue;
                }
                if name != "q" || refused {
                    at_empty(&mut e, fd, &what, if refused { EROFS } else { 0 });
                }
                // A FIFO keeps no flags.
                let flags = if name == "q" { ENOTTY } else { 0 };
                let expected = match (refused, name) {
                    (true, _) => [EROFS; 5],
                    // A FIFO's open end holds no attributes (a limitation).
                    (false, "q") => continue,
                    (false, _) => [0, 0, ENODATA, flags, flags],
                };
                change(&mut e, fd, &what, expected);
            }
        }
    }
}

/// What is wrong with a change's own arguments comes before the read-only
/// mount, and what is wrong with it for the file after.
#[test]
fn a_read_only_mount_refuses_after_the_arguments_and_before_the_file() {
    // `FS_XFLAG_FILESTREAM`, which tmpfs does not keep, and one Linux does
    // not know.
    let xflags = [0x4000u32, 1 << 22];
    for refused in [false, true] {
        for owner in [true, false] {
            let mut e = made();
            let fd = opened(&mut e, "/tmp/a/f", 0);
            let fifo = opened(&mut e, "/tmp/a/q", O_NONBLOCK);
            if refused {
                read_only(&mut e, A);
            }
            if !owner {
                assert_eq!(e.call(SETUID, [65534, 0, 0, 0, 0]), 0);
            }
            let otherwise = |then: i64| if refused { EROFS } else { then };
            let (name, empty, value) = (e.put(4, "trusted.a"), e.put(6, ""), e.put(5, "v"));
            let odd = |i: usize| ZEROS + 0x100 * (i as u64 + 1);
            for (i, flag) in xflags.into_iter().enumerate() {
                e.m.write(GuestAddr(odd(i)), &[0; 28]).unwrap();
                e.m.write(GuestAddr(odd(i)), &flag.to_le_bytes()).unwrap();
            }
            for (n, a, expected) in [
                (FSETXATTR, [fd, name, value, 1, 4], EINVAL),
                (FSETXATTR, [fd, empty, value, 1, 0], ERANGE),
                (FSETXATTR, [fd, name, value, 65537, 0], E2BIG),
                (FSETXATTR, [fd, name, BAD, 1, 0], EFAULT),
                (FREMOVEXATTR, [fd, empty, 0, 0, 0], ERANGE),
                (FREMOVEXATTR, [fd, BAD, 0, 0, 0], EFAULT),
                (IOCTL, [fd, SETFLAGS, BAD, 0, 0], EFAULT),
                (IOCTL, [fd, FSSETXATTR, BAD, 0, 0], EFAULT),
                (IOCTL, [fd, FSSETXATTR, odd(1), 0, 0], EOPNOTSUPP),
                (
                    IOCTL,
                    [fd, FSSETXATTR, odd(0), 0, 0],
                    otherwise(if owner { EOPNOTSUPP } else { EPERM }),
                ),
                (IOCTL, [fifo, SETFLAGS, BAD, 0, 0], EFAULT),
                (IOCTL, [fifo, SETFLAGS, ZEROS, 0, 0], otherwise(ENOTTY)),
                (IOCTL, [fifo, FSSETXATTR, odd(0), 0, 0], otherwise(ENOTTY)),
            ] {
                assert_eq!(e.call(n, a), expected, "{refused} {owner}: {n} {a:x?}");
            }
        }
    }
}

/// The type, blocks, blocks in use, inodes, inodes in use and flags `fstatfs`
/// gives of `fd`.
fn counts(e: &mut Env, fd: u64) -> [u64; 6] {
    assert_eq!(e.call(FSTATFS, [fd, OUT, 0, 0, 0]), 0);
    told(e)
}
fn told(e: &Env) -> [u64; 6] {
    let [kind, blocks, free, files, files_free, flags] =
        [0, 16, 24, 40, 48, 80].map(|at| e.m.read_u64(GuestAddr(OUT + at)).unwrap());
    let used = blocks.wrapping_sub(free);
    [
        kind,
        blocks,
        used,
        files,
        files.wrapping_sub(files_free),
        flags,
    ]
}
const TMPFS_MAGIC: u64 = 0x0102_1994;

#[test]
fn fstatfs_tells_of_the_files_own_file_system() {
    for (way, refused) in WAYS {
        for (name, flags) in [
            ("f", 0),
            ("f", O_PATH),
            ("d", 0),
            ("q", 2),
            ("q", O_PATH),
            ("l", O_PATH | O_NOFOLLOW),
        ] {
            for gone in ["", "renamed", "removed"] {
                let what = format!("{way}, {name} {flags:o} {gone}");
                let mut e = made();
                let path = format!("{A}/{name}");
                let fd = opened(&mut e, &path, flags);
                let was = identity(&mut e, fd);
                if gone == "renamed" {
                    assert_eq!(e.two(RENAME, &path, "/tmp/a/other"), 0);
                }
                if gone == "removed" {
                    let n = if name == "d" { RMDIR } else { UNLINK };
                    assert_eq!(e.on(n, &path, [0, 0]), 0);
                }
                go(&mut e, way);
                // The root and the four files; the end of a removed FIFO
                // does not keep its inode (a limitation).
                let inodes = 5 - u64::from(gone == "removed" && name == "q" && flags == 2);
                let mount = if refused { 0x1021 } else { 0x1020 };
                let whole = counts(&mut e, fd);
                assert_eq!(identity(&mut e, fd), was, "{what}");
                assert_eq!(whole[1] * 4096, 1 << 20, "{what}");
                assert_eq!(
                    whole,
                    [TMPFS_MAGIC, 256, whole[2], 100, inodes, mount],
                    "{what}"
                );
                // A `statfs` by its link in `/proc` tells the same.
                let link = format!("/proc/self/fd/{fd}");
                assert_eq!(e.on(STATFS, &link, [OUT, 0]), 0, "{what}");
                assert_eq!(told(&e), whole, "{what}");
            }
        }
    }
}

/// A remount of the file system changes what a file of a mount that is
/// covered or in no tree tells.
#[test]
fn fstatfs_follows_a_remount_of_the_files_file_system() {
    for way in ["covered", "detached"] {
        let mut e = made();
        bind(&mut e, A, B);
        let fd = opened(&mut e, "/tmp/a/f", 0);
        go(&mut e, way);
        let (at, data) = (e.put(1, B), e.put(3, "size=3m"));
        assert_eq!(e.call(MOUNT, [0, at, 0, MS_REMOUNT | MS_RDONLY, data]), 0);
        let [_, blocks, _, _, _, flags] = counts(&mut e, fd);
        assert_eq!((blocks, flags), (768, 0x1021), "{way}");
    }
}

/// Files of the root and of `/dev`, whose mounts are from start-up, tell of
/// their own file system too once another covers it.
#[test]
fn fstatfs_tells_of_a_file_system_from_start_up_that_is_covered() {
    for (dir, name) in [
        ("/tmp", "/tmp/f"),
        (B, "/tmp/b/f"),
        ("/dev/shm", "/dev/shm/f"),
    ] {
        for removed in [false, true] {
            let mut e = Env::new();
            if dir == B {
                // No mount goes on `/dev` itself here.
                assert_eq!(e.on(MKDIR, B, [0o755, 0]), 0);
                bind(&mut e, "/dev", B);
            }
            assert_eq!(e.on(MKNOD, name, [0o100_644, 0]), 0);
            let fd = opened(&mut e, name, 0);
            if removed {
                assert_eq!(e.on(UNLINK, name, [0, 0]), 0);
            }
            let whole = counts(&mut e, fd);
            tmpfs(&mut e, dir, "size=2m,nr_inodes=200");
            assert_eq!(e.on(MKNOD, name, [0o100_644, 0]), 0);
            assert_eq!(counts(&mut e, fd), whole, "{name} {removed}");
            let there = opened(&mut e, name, 0);
            assert_eq!(counts(&mut e, there)[1], 512, "{name} {removed}");
        }
    }
}

/// The kernel's own files go by the mount they were opened on as well.
#[test]
fn a_kernels_file_goes_by_the_mount_it_was_opened_on() {
    const PROC_SUPER_MAGIC: u64 = 0x9fa0;
    for (way, refused) in [
        ("there", false),
        ("read-only", true),
        ("read-only, covered", true),
        ("read-only, detached", true),
        ("covered by a read-only one", false),
        ("detached", false),
    ] {
        let mut e = Env::new();
        for dir in [A, B] {
            assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        }
        bind(&mut e, "/proc", A);
        let fd = opened(&mut e, "/tmp/a/version", 0);
        let device = {
            bind(&mut e, "/dev", B);
            opened(&mut e, "/tmp/b/null", 0)
        };
        go(&mut e, way);
        match way {
            "read-only" => read_only(&mut e, B),
            "read-only, detached" => {
                read_only(&mut e, B);
                assert_eq!(e.on(UMOUNT2, B, [MNT_DETACH, 0]), 0);
            }
            _ => {}
        }
        let whole = counts(&mut e, fd);
        assert_eq!(whole[0], PROC_SUPER_MAGIC, "{way}");
        assert_eq!(whole[5] & 1, u64::from(refused), "{way}");
        let (name, value) = (e.put(4, "trusted.a"), e.put(5, "v"));
        let set = [fd, name, value, 1, 0];
        let expected = if refused { EROFS } else { EOPNOTSUPP };
        assert_eq!(e.call(FSETXATTR, set), expected, "{way}");
        e.m.write(GuestAddr(ZEROS), &[0; 28]).unwrap();
        let flags = [fd, SETFLAGS, ZEROS, 0, 0];
        let expected = if refused { EROFS } else { ENOTTY };
        assert_eq!(e.call(IOCTL, flags), expected, "{way}");
        if way == "read-only" || way == "read-only, detached" {
            assert_eq!(counts(&mut e, device)[5] & 1, 1, "{way}");
            assert_eq!(
                e.call(FSETXATTR, [device, name, value, 1, 0]),
                EROFS,
                "{way}"
            );
        }
    }
}

/// A memfd is on a mount of the kernel's own, which has no limit to tell.
#[test]
fn a_memfds_file_system_has_no_limit() {
    let mut e = Env::new();
    let name = e.put(0, "m");
    let fd = e.call(MEMFD_CREATE, [name, 0, 0, 0, 0]) as u64;
    assert_eq!(counts(&mut e, fd), [TMPFS_MAGIC, 0, 0, 0, 0, 0x20]);
    assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
}

/// An attribute set by a descriptor of a covered file is that file's.
#[test]
fn a_covered_files_attributes_stay_its_own() {
    let mut e = made();
    let fd = opened(&mut e, "/tmp/a/f", 0);
    go(&mut e, "covered");
    let there = opened(&mut e, "/tmp/a/f", 0);
    let (name, value) = (e.put(4, "trusted.a"), e.put(5, "v"));
    assert_eq!(e.call(FSETXATTR, [fd, name, value, 1, 0]), 0);
    assert_eq!(e.call(FGETXATTR, [fd, name, OUT, 8, 0]), 1);
    assert_eq!(e.call(FGETXATTR, [there, name, OUT, 8, 0]), ENODATA);
}

/// The kernel's files opened through a bind mount of `from` on `/tmp/b`, or
/// through a new file system of the type `kind`.
const KERNELS: [(&str, &str, &str, u64); 12] = [
    ("/proc", "", "/version", 0),
    ("/proc", "", "/self/fd", 0),
    ("/proc", "", "/self/ns/mnt", 0),
    ("/proc", "", "/self/ns/mnt", O_PATH | O_NOFOLLOW),
    ("/dev", "", "/null", 0),
    ("/dev/pts", "", "", 0),
    ("/dev/shm", "", "", 0),
    ("/dev/mqueue", "", "", 0),
    ("/sys", "", "/kernel", 0),
    ("", "proc", "/version", 0),
    ("", "sysfs", "/kernel", 0),
    ("", "bpf", "", 0),
];
/// The type, the sizes of a block, the longest name and the number of the
/// file system `fd` is on.
fn identity(e: &mut Env, fd: u64) -> [u64; 5] {
    assert_eq!(e.call(FSTATFS, [fd, OUT, 0, 0, 0]), 0);
    [0, 8, 72, 64, 56].map(|at| e.m.read_u64(GuestAddr(OUT + at)).unwrap())
}

/// `fstatfs` and the changes of each kind of the kernel's files go by the
/// mount it was opened on, but those of a namespace's file, whose link leads
/// out of `/proc` to a mount that is never read-only.
#[test]
fn each_kind_of_the_kernels_files_goes_by_its_own_mount() {
    const UNSHARE: u64 = 272;
    const CLONE_NEWNET: u64 = 0x4000_0000;
    for (from, kind, path, flags) in KERNELS {
        let mut there = None;
        for (way, refused) in WAYS {
            if way.ends_with("moved") {
                continue;
            }
            let what = format!("{from}{kind}{path} {flags:o}, {way}");
            let mut e = Env::new();
            for dir in [A, B] {
                assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
            }
            if kind.is_empty() {
                bind(&mut e, from, B);
            } else {
                // A sysfs of its own, whose only mount goes.
                if kind == "sysfs" {
                    assert_eq!(e.call(UNSHARE, [CLONE_NEWNET, 0, 0, 0, 0]), 0);
                }
                let (at, kind) = (e.put(1, B), e.put(2, kind));
                assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
            }
            if refused {
                read_only(&mut e, B);
            }
            let fd = opened(&mut e, &format!("{B}{path}"), flags);
            let was = (identity(&mut e, fd), counts(&mut e, fd));
            assert_eq!(was.0[3], 255, "{what}");
            if way.contains("covered") {
                tmpfs(&mut e, B, "size=2m,nr_inodes=200");
            }
            if way.ends_with("a read-only one") {
                read_only(&mut e, B);
            }
            if way.ends_with("detached") {
                assert_eq!(e.on(UMOUNT2, B, [MNT_DETACH, 0]), 0);
            }
            let now = (identity(&mut e, fd), counts(&mut e, fd));
            assert_eq!(now, was, "{what}");
            let (name, value) = (e.put(4, "user.a"), e.put(5, "v"));
            e.m.write(GuestAddr(ZEROS), &[0; 28]).unwrap();
            let done = [
                (FSETXATTR, [fd, name, value, 1, 0]),
                (FREMOVEXATTR, [fd, name, 0, 0, 0]),
                (IOCTL, [fd, SETFLAGS, ZEROS, 0, 0]),
                (IOCTL, [fd, FSSETXATTR, ZEROS, 0, 0]),
                (FCHMOD, [fd, 0o755, 0, 0, 0]),
            ]
            .map(|(n, a)| e.call(n, a));
            let there = *there.get_or_insert(done);
            let out = path.contains("/ns/");
            let expected = if refused && !out { [EROFS; 5] } else { there };
            assert_eq!(done, expected, "{what}");
            let flags = match (from, path) {
                _ if flags != 0 => EBADF,
                ("/dev/shm", _) => 0,
                _ => ENOTTY,
            };
            assert_eq!(there[2..4], [flags; 2], "{what}");
        }
    }
}

/// A change takes the descriptor once: while another thread puts an `O_PATH`
/// descriptor of another file on its number and takes it away again, it
/// changes the file it checked or is `EBADF`, and never changes the other.
#[test]
fn a_change_by_a_descriptor_is_of_the_file_it_checked() {
    use std::sync::atomic::{AtomicBool, Ordering};
    /// Ends the other thread also where a check here panics, as the scope
    /// waits for it.
    struct Ends<'a>(&'a AtomicBool);
    impl Drop for Ends<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let mut e = made();
    assert_eq!(e.on(MKNOD, &format!("{A}/other"), [0o100_644, 0]), 0);
    let (file, path) = (format!("{A}/f"), format!("{A}/other"));
    let [slot, open] = [(); 2].map(|()| opened(&mut e, &file, 0));
    let only_path = opened(&mut e, &path, O_PATH);
    let state = |e: &Env| {
        let stat =
            e.k.files
                .descriptor(only_path)
                .unwrap()
                .file
                .stat()
                .unwrap();
        (stat.mode, stat.uid, stat.gid, stat.mtime_ns)
    };
    let before = state(&e);
    e.m.write(GuestAddr(OUT), &[0; 32]).unwrap();
    // Another thread's, with the same table.
    let other = e.k.files.for_clone(true, true).unwrap();
    let done = &AtomicBool::new(false);
    std::thread::scope(|scope| {
        let _ends = Ends(done);
        scope.spawn(move || {
            while !done.load(Ordering::Relaxed) {
                for from in [only_path, open] {
                    let d = other.descriptor(from).unwrap();
                    other.replace(slot as u32, d).unwrap();
                }
            }
        });
        let wrong = (0..20_000).find_map(|_| {
            [
                (FCHMOD, [slot, 0o600, 0, 0, 0]),
                (FCHOWN, [slot, 7, 7, 0, 0]),
                (UTIMENSAT, [slot, 0, OUT, 0, 0]),
            ]
            .into_iter()
            .find_map(|(n, a)| {
                let got = e.call(n, a);
                ((got != 0 && got != EBADF) || state(&e) != before).then_some((n, got))
            })
        });
        assert_eq!(wrong, None);
    });
}
