//! Paths with more than one slash in a row, which name what the path with
//! one names.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const OUT: u64 = 0x60_4000;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const FSTAT: u64 = 5;
const LSTAT: u64 = 6;

/// The device and inode a `stat` call wrote.
fn written(e: &Env) -> (u64, u64) {
    let word = |at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
    (word(0), word(8))
}
/// What calls on `path` give: an open's result (0 for a descriptor), and
/// the status with the file's place.
fn seen(e: &mut Env, path: &str) -> Vec<(i64, u64, u64)> {
    let mut all = Vec::new();
    let fd = e.on(OPEN, path, [0, 0]);
    if fd >= 0 {
        assert_eq!(e.call(FSTAT, [fd as u64, OUT, 0, 0, 0]), 0);
        assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
        let (device, inode) = written(e);
        all.push((0, device, inode));
    } else {
        all.push((fd, 0, 0));
    }
    // stat, lstat, access, readlink, chdir, statfs, listxattr.
    for (n, rest) in [
        (4, [OUT, 0]),
        (LSTAT, [OUT, 0]),
        (21, [4, 0]),
        (89, [OUT, 100]),
        (80, [0, 0]),
        (137, [OUT, 0]),
        (194, [0, 0]),
    ] {
        let got = e.on(n, path, rest);
        let (device, inode) = if got == 0 && (n == 4 || n == LSTAT) {
            written(e)
        } else {
            (0, 0)
        };
        all.push((got, device, inode));
        assert_eq!(e.on(80, "/", [0, 0]), 0);
    }
    all
}
#[test]
fn more_slashes_in_a_row_are_one() {
    let mut e = Env::new();
    let null = e.on(OPEN, "/dev/null", [0, 0]);
    assert_eq!(e.two(88, "/proc//sysvipc//msg", "/tmp/to"), 0);
    let link = format!("/proc/self/fd/{null}");
    let mut wrong = Vec::new();
    for (odd, plain) in [
        ("//proc/version".to_string(), "/proc/version"),
        ("/proc//version".to_string(), "/proc/version"),
        ("/proc///version".to_string(), "/proc/version"),
        ("/proc/version//".to_string(), "/proc/version/"),
        ("/proc//".to_string(), "/proc/"),
        ("/proc/sysvipc//msg".to_string(), "/proc/sysvipc/msg"),
        ("/proc//sysvipc//".to_string(), "/proc/sysvipc/"),
        ("/tmp/to".to_string(), "/tmp/to"),
        ("/proc//self".to_string(), "/proc/self"),
        ("/proc//self//status".to_string(), "/proc/self/status"),
        ("/proc//self//fd".to_string(), "/proc/self/fd"),
        (format!("/proc/self//fd//{null}"), &link[..]),
        ("/proc//self//cwd".to_string(), "/proc/self/cwd"),
        ("/proc//net//tcp".to_string(), "/proc/net/tcp"),
        ("/proc//mounts".to_string(), "/proc/mounts"),
        (
            "/proc//sys//kernel//ostype".to_string(),
            "/proc/sys/kernel/ostype",
        ),
        ("/dev//null".to_string(), "/dev/null"),
        ("//dev/null".to_string(), "/dev/null"),
        ("/dev//pts//".to_string(), "/dev/pts/"),
        ("/dev//fd".to_string(), "/dev/fd"),
        ("/tmp//m//d//g".to_string(), "/tmp/m/d/g"),
    ] {
        let (a, b) = (seen(&mut e, &odd), seen(&mut e, plain));
        if a != b {
            wrong.push((odd, a, b));
        }
    }
    let version = e.on(OPEN, "/proc/version", [0, 0]);
    let to = e.on(OPEN, "/tmp/to", [0, 0]);
    let directory = e.on(OPEN, "/proc", [0, 0]) as u64;
    let name = e.put(4, "sysvipc//msg");
    let at = e.call(257, [directory, name, 0, 0, 0]);
    assert!(
        wrong.is_empty() && version >= 0 && to >= 0 && at >= 0,
        "{wrong:#?} {to} {at}"
    );
}
#[test]
fn a_bind_mounts_source_takes_more_slashes_too() {
    let mut e = Env::new();
    for (source, at) in [("/proc//sysvipc", "/tmp/m/d"), ("/dev//null", "/tmp/m/f")] {
        assert_eq!(e.bind(source, at), 0, "{source}");
    }
    let opened = e.on(OPEN, "/tmp//m//d//msg", [0, 0]);
    assert!(opened >= 0, "{opened}");
}
/// `openat2` with `RESOLVE_*` flags, whose walk is its own.
#[test]
fn a_restricted_open_takes_more_slashes_too() {
    const NO_XDEV: u64 = 1;
    const NO_MAGICLINKS: u64 = 2;
    const NO_SYMLINKS: u64 = 4;
    const BENEATH: u64 = 8;
    const IN_ROOT: u64 = 16;
    let mut e = Env::new();
    let mut failed = Vec::new();
    for (dir, paths, flags) in [
        (
            "/",
            &["/proc//sysvipc//msg", "//proc//version", "/dev//null"][..],
            &[NO_MAGICLINKS, NO_SYMLINKS, IN_ROOT][..],
        ),
        ("/", &["proc//sysvipc//msg", "dev//null"], &[BENEATH]),
        (
            "/proc",
            &["sysvipc//msg", ".//version"],
            &[NO_XDEV, BENEATH, IN_ROOT],
        ),
        ("/proc", &["//sysvipc//msg", "/version"], &[IN_ROOT]),
        ("/dev", &[".//null"], &[NO_XDEV, BENEATH, IN_ROOT]),
        ("/dev", &["//null"], &[IN_ROOT]),
    ] {
        let from = e.on(OPEN, dir, [0, 0]) as u64;
        for (path, &flag) in paths.iter().flat_map(|p| flags.iter().map(move |f| (p, f))) {
            let (place, how) = (e.put(4, path), e.put(5, ""));
            for (i, word) in [0, 0, flag].into_iter().enumerate() {
                e.m.write_u64(GuestAddr(how + i as u64 * 8), word).unwrap();
            }
            let opened = e.call(437, [from, place, how, 24, 0]);
            if opened < 0 {
                failed.push((dir, *path, flag, opened));
            }
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}
/// `FSCONFIG_SET_PATH` of a tmpfs flag, whose path nothing looks up.
#[test]
fn a_mount_parameters_path_is_not_looked_up() {
    let mut e = Env::new();
    let (kind, key) = (e.put(4, "tmpfs"), e.put(5, "ro"));
    let context = e.call(430, [kind, 0, 0, 0, 0]);
    assert!(context >= 0, "{context}");
    let got = ["/proc/self/exe/child", "//proc/self/exe/child"].map(|path| {
        let value = e.put(6, path);
        e.call(431, [context as u64, 3, key, value, -100_i64 as u64])
    });
    assert_eq!(got, [0, 0]);
}

/// `rename` of or onto `.`, `..` or a root: both ways are walked, then come
/// two mounts, and then the old name and the new one. The answers are Linux
/// 7.4's (the differential case `rename_dots`).
#[test]
fn a_rename_takes_no_dots() {
    let mut e = Env::new();
    for at in [
        "/tmp/r",
        "/tmp/r/d",
        "/tmp/r/d/in",
        "/tmp/r/other",
        "/tmp/r/gone",
    ] {
        assert_eq!(e.on(83, at, [0o755, 0]), 0);
    }
    e.make("/tmp/r/file");
    assert_eq!(e.mount("/tmp/r/other", 0), 0);
    assert_eq!(e.on(80, "/tmp/r", [0, 0]), 0);
    let mut wrong = Vec::new();
    for (old, new, flags, expected) in [
        ("d", ".", 0, -16),
        ("d", "d/.", 0, -16),
        ("d/.", "name", 0, -16),
        ("d/..", "name", 0, -16),
        ("none", "..", 0, -16),
        ("..", "none/name", 0, -2),
        ("..", "file/name", 0, -20),
        ("none/..", ".", 0, -2),
        ("file/..", ".", 0, -20),
        (".", "other/.", 0, -18),
        ("other/.", "other/name", 0, -16),
        ("/", "/tmp/r/d", 0, -16),
        ("d", "..", 1, -17),
        ("..", "d", 1, -16),
        ("..", "..", 1, -16),
        ("d", "..", 2, -16),
        ("", "..", 0, -2),
        ("..", "", 0, -2),
    ] {
        let (a, b) = (e.put(0, old), e.put(1, new));
        let cwd = -100i64 as u64;
        let got = e.call(316, [cwd, a, cwd, b, flags]);
        if got != expected {
            wrong.push(format!("{old} {new} {flags}: {got}, not {expected}"));
        }
    }
    assert_eq!(e.on(80, "gone", [0, 0]), 0);
    assert_eq!(e.on(84, "/tmp/r/gone", [0, 0]), 0);
    for (old, new) in [(".", ".."), ("..", "."), ("..", "../x"), ("x", ".")] {
        let got = e.two(82, old, new);
        if got != -16 {
            wrong.push(format!("gone {old} {new}: {got}"));
        }
    }
    assert_eq!(e.stat("/tmp/r/d/in"), 0);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Two paths that each have something wrong: both ways are walked before either
/// last name of a `rename` is looked up, and a path is not read before its turn
/// has come. A `link` looks its old file up first, and refuses a new name that
/// is there before a directory or another mount's file. The answers are Linux
/// 7.4's (the differential case `rename_link_order`).
#[test]
fn the_ways_are_walked_before_the_names_are_looked_up() {
    let mut e = Env::new();
    for at in ["/tmp/r", "/tmp/r/d", "/tmp/r/full", "/tmp/r/other"] {
        assert_eq!(e.on(83, at, [0o755, 0]), 0);
    }
    e.make("/tmp/r/file");
    assert_eq!(e.two(88, "loop", "/tmp/r/loop"), 0);
    assert_eq!(e.mount("/tmp/r/other", 0), 0);
    e.make("/tmp/r/other/file");
    assert_eq!(e.on(80, "/tmp/r", [0, 0]), 0);
    let long = "n".repeat(300);
    let far = "./".repeat(2500);
    let (rename, link) = (82, 86);
    let mut wrong = Vec::new();
    for (call, old, new, expected) in [
        (rename, "gone", "file/x", -20),
        (rename, "gone", "loop/x", -40),
        (rename, "gone/", "file/x", -20),
        (rename, "gone", "none/x", -2),
        (rename, "none/x", "file/x", -2),
        (rename, "file/x", "none/x", -20),
        (rename, "file/x", "", -20),
        (rename, "loop/x", &far, -40),
        (rename, "gone", &far, -36),
        (rename, "file", "", -2),
        (rename, "gone", &long, -2),
        (link, "file/x", "", -20),
        (link, "file/", &far, -20),
        (link, "gone", &far, -2),
        (link, "file", &far, -36),
        (link, "d", "file", -17),
        (link, "d", "full", -17),
        (link, "d", "d", -17),
        (link, "d", "new", -1),
        (link, "d", "none/x", -2),
        (link, "other/file", "other", -17),
        (link, "other/file", "file", -17),
        (link, "other/file", "new", -18),
    ] {
        let (a, b) = (e.put(0, old), e.put(6, new));
        let got = e.call(call, [a, b, 0, 0, 0]);
        if got != expected {
            wrong.push(format!("{call} {old} {new:.9}: {got}, not {expected}"));
        }
        // An address there is nothing at is found wrong in the same turn.
        if new == far {
            let got = e.call(call, [a, 8, 0, 0, 0]);
            let expected = if expected == -36 { -14 } else { expected };
            if got != expected {
                wrong.push(format!("{call} {old} at 8: {got}, not {expected}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
