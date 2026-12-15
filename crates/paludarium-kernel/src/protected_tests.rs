//! Where `fs.protected_hardlinks`, `fs.protected_fifos` and
//! `fs.protected_regular` come among the other checks of a link and of an
//! open, as `fs/namei.c` orders them.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;

const CHMOD: u64 = 90;
const LCHOWN: u64 = 94;
const LINK: u64 = 86;
const MKDIR: u64 = 83;
const MKNOD: u64 = 133;
const SETRESUID: u64 = 117;
const SYMLINK: u64 = 88;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const MS_RDONLY: u64 = 1;
const NOSYMFOLLOW: u64 = 256;

const O_WRONLY_CREAT: u64 = 0o101;
const O_TRUNC: u64 = 0o1000;
const O_PATH: u64 = 0o10_000_000;
const O_NOFOLLOW: u64 = 0o400_000;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const EXDEV: i64 = -18;
const EISDIR: i64 = -21;
const EROFS: i64 = -30;
const ELOOP: i64 = -40;

/// Root writes `value` to `/proc/sys/fs/<name>`.
fn set(e: &mut Env, name: &str, value: &str) {
    let fd = e.on(2, &format!("/proc/sys/fs/{name}"), [1, 0]);
    assert!(fd >= 0, "{name}: {fd}");
    let text = e.put(3, value);
    let written = e.call(1, [fd as u64, text, value.len() as u64, 0, 0]);
    assert_eq!(written, value.len() as i64);
    assert_eq!(e.call(3, [fd as u64, 0, 0, 0, 0]), 0);
}
/// `path`, made by root, becomes user 2000's, with `mode` (a symbolic link
/// keeps its own).
fn give(e: &mut Env, path: &str, mode: Option<u64>) {
    if let Some(mode) = mode {
        assert_eq!(e.on(CHMOD, path, [mode, 0]), 0, "{path}");
    }
    assert_eq!(e.on(LCHOWN, path, [2000, 2000]), 0, "{path}");
}
/// The sticky `/tmp/m/s`, with a regular file and a socket of user 2000.
fn sticky() -> Env {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/m/s", [0o755, 0]), 0);
    assert_eq!(e.on(CHMOD, "/tmp/m/s", [0o1777, 0]), 0);
    e.make("/tmp/m/s/f");
    give(&mut e, "/tmp/m/s/f", Some(0o644));
    assert_eq!(e.on(MKNOD, "/tmp/m/s/socket", [0o140_600, 0]), 0);
    give(&mut e, "/tmp/m/s/socket", Some(0o666));
    e
}

/// The directory that counts is the one that holds the file the open comes
/// to. A name with a trailing slash is `EISDIR`, a link not followed and a
/// mount that follows none `ELOOP`, and `O_PATH` takes no `O_CREAT`; the
/// check comes before `O_TRUNC`'s `EROFS`.
#[test]
fn an_o_creat_open_is_checked_once_the_file_is_found() {
    let mut e = sticky();
    set(&mut e, "protected_regular", "1");
    assert_eq!(e.two(SYMLINK, "s/f", "/tmp/m/tof"), 0);
    assert_eq!(e.two(SYMLINK, "/tmp/m/f", "/tmp/m/s/out"), 0);
    for (path, flags, gives) in [
        ("/tmp/m/s/f", O_WRONLY_CREAT, EACCES),
        ("/tmp/m/s/../s/./f", O_WRONLY_CREAT, EACCES),
        // By a link from elsewhere, and by one there to elsewhere.
        ("/tmp/m/tof", O_WRONLY_CREAT, EACCES),
        ("/tmp/m/s/out", O_WRONLY_CREAT, 0),
        ("/tmp/m/s/f/", O_WRONLY_CREAT, EISDIR),
        ("/tmp/m/tof/", O_WRONLY_CREAT, EISDIR),
        ("/tmp/m/s/socket/", O_WRONLY_CREAT, EISDIR),
        ("/tmp/m/s/.", O_WRONLY_CREAT, EISDIR),
        ("/tmp/m/tof", O_WRONLY_CREAT | O_NOFOLLOW, ELOOP),
        ("/tmp/m/s/f", O_PATH | O_WRONLY_CREAT, 0),
        ("/tmp/m/s/none", O_WRONLY_CREAT, 0),
    ] {
        assert_eq!(e.open(path, flags), gives, "{path} {flags:o}");
        // The same by the walk of `openat2`'s flags (`RESOLVE_NO_MAGICLINKS`),
        // which refuses the flags `O_PATH` drops.
        if flags & O_PATH == 0 {
            let found = e.openat2(path, flags, 2);
            let gives = if path.ends_with("none") { 0 } else { gives };
            assert_eq!(found, gives, "openat2 {path} {flags:o}");
        }
    }
    assert_eq!(e.mount("/tmp/m", MS_REMOUNT | MS_BIND | NOSYMFOLLOW), 0);
    assert_eq!(e.open("/tmp/m/tof", O_WRONLY_CREAT), ELOOP);
    // Read-only, which a file still open to write would keep it from being.
    let mut e = sticky();
    set(&mut e, "protected_regular", "1");
    assert_eq!(e.mount("/tmp/m", MS_REMOUNT | MS_BIND | MS_RDONLY), 0);
    assert_eq!(e.open("/tmp/m/s/f", O_WRONLY_CREAT | O_TRUNC), EACCES);
    assert_eq!(e.open("/tmp/m/f", O_WRONLY_CREAT | O_TRUNC), EROFS);
}

/// The new name is looked up first (`EEXIST`, `ENOENT` for a trailing
/// slash, `EROFS`), and the mounts compared (`EXDEV`); writing its
/// directory is asked after (`EACCES`).
#[test]
fn a_link_is_checked_once_its_new_name_is_free() {
    let mut e = sticky();
    set(&mut e, "protected_hardlinks", "1");
    assert_eq!(e.on(CHMOD, "/tmp/m", [0o777, 0]), 0);
    for dir in ["/tmp/m/bound", "/tmp/m/ro", "/tmp/m/closed"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    assert_eq!(e.bind("/tmp/m/s", "/tmp/m/bound"), 0);
    assert_eq!(e.bind("/tmp/m/s", "/tmp/m/ro"), 0);
    assert_eq!(e.mount("/tmp/m/ro", MS_REMOUNT | MS_BIND | MS_RDONLY), 0);
    assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
    for (new, gives) in [
        ("/tmp/m/new", EPERM),
        ("/tmp/m/closed/new", EPERM),
        ("/tmp/m/f", EEXIST),
        ("/tmp/m/f/", EEXIST),
        ("/tmp/m/d/", EEXIST),
        ("/tmp/m/d/.", EEXIST),
        ("/tmp/m/new/", ENOENT),
        ("/tmp/m/none/new", ENOENT),
        ("/tmp/m/bound/new", EXDEV),
        ("/tmp/m/ro/new", EROFS),
        ("/tmp/m/ro/f", EEXIST),
    ] {
        assert_eq!(e.two(LINK, "/tmp/m/s/f", new), gives, "{new}");
    }
    assert_eq!(e.two(LINK, "/tmp/m/s/none", "/tmp/m/new"), ENOENT);
}

/// With the sysctl 0 the same names fail the same way, and only writing the
/// directory is left to refuse.
#[test]
fn a_link_not_checked_finds_the_same_names() {
    let mut e = sticky();
    assert_eq!(e.on(CHMOD, "/tmp/m", [0o777, 0]), 0);
    for dir in ["/tmp/m/bound", "/tmp/m/ro", "/tmp/m/closed"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    assert_eq!(e.on(CHMOD, "/tmp/m/s", [0o755, 0]), 0);
    assert_eq!(e.bind("/tmp/m/s", "/tmp/m/bound"), 0);
    assert_eq!(e.bind("/tmp/m/s", "/tmp/m/ro"), 0);
    assert_eq!(e.mount("/tmp/m/ro", MS_REMOUNT | MS_BIND | MS_RDONLY), 0);
    assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
    for (new, gives) in [
        ("/tmp/m/new", 0),
        ("/tmp/m/closed/new", EACCES),
        ("/tmp/m/f", EEXIST),
        ("/tmp/m/none/new", ENOENT),
        // The bind mount's directory, which the user may not write either.
        ("/tmp/m/bound/new", EXDEV),
        ("/tmp/m/ro/new", EROFS),
        ("/tmp/m/bound/f", EEXIST),
        ("/tmp/m/bound/none/new", ENOENT),
    ] {
        assert_eq!(e.two(LINK, "/tmp/m/s/f", new), gives, "{new}");
    }
}
