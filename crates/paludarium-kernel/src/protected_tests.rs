//! Where `fs.protected_hardlinks`, `fs.protected_fifos`,
//! `fs.protected_regular` and `fs.protected_symlinks` come among the other
//! checks of a link, of an open and of a path walk, as `fs/namei.c` orders
//! them.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;

const BIND: u64 = 49;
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
    // By a descriptor's link, whose own directory, `/proc/self/fd`, counts.
    let fd = e.on(2, "/tmp/m/s/f", [0, 0]);
    assert!(fd >= 0, "{fd}");
    let by_fd = format!("/proc/self/fd/{fd}");
    assert_eq!(e.open(&by_fd, O_WRONLY_CREAT), 0);
    assert_eq!(e.two(SYMLINK, &by_fd, "/tmp/m/s/byfd"), 0);
    assert_eq!(e.open("/tmp/m/s/byfd", O_WRONLY_CREAT), 0);
    assert_eq!(e.call(3, [fd as u64, 0, 0, 0, 0]), 0);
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

/// `/tmp/m/s`, sticky, with user 2000's links `f` to `/tmp/m/f`, `d` to
/// `/tmp/m/d`, `none` to a name that is not there and `chain` to `/tmp/m/l`,
/// and links of root's, the directory's owner, and of user 1000.
fn links() -> Env {
    let mut e = Env::new();
    assert_eq!(e.on(CHMOD, "/tmp/m/f", [0o777, 0]), 0);
    assert_eq!(e.on(MKDIR, "/tmp/m/s", [0o755, 0]), 0);
    assert_eq!(e.on(CHMOD, "/tmp/m/s", [0o1777, 0]), 0);
    for (target, name, owner) in [
        ("/tmp/m/f", "f", 2000),
        ("../d", "d", 2000),
        ("/tmp/m/missing", "none", 2000),
        ("/tmp/m/l", "chain", 2000),
        ("/tmp/m/f", "root", 0),
        ("/tmp/m/f", "user", 1000),
        // To a link of another's: its own may be followed, not that one.
        ("f", "to-f", 0),
    ] {
        let at = format!("/tmp/m/s/{name}");
        assert_eq!(e.two(SYMLINK, target, &at), 0);
        assert_eq!(e.on(LCHOWN, &at, [owner, owner]), 0);
    }
    // From a directory that is not sticky to a link in one that is.
    assert_eq!(e.two(SYMLINK, "s/f", "/tmp/m/tof"), 0);
    e
}

/// `may_follow_link` of the links a path ends in, for root as for a user,
/// and only with the sysctl set, in a sticky directory others may write.
#[test]
fn only_the_link_owners_follow_a_last_link_in_a_sticky_directory() {
    const O_RDONLY: u64 = 0;
    for uid in [0, 1000] {
        for on in [false, true] {
            let mut e = links();
            if on {
                set(&mut e, "protected_symlinks", "1");
            }
            assert_eq!(e.call(SETRESUID, [uid, uid, uid, 0, 0]), 0);
            let refused = |gives: i64| if on { EACCES } else { gives };
            for (path, gives) in [
                ("/tmp/m/s/f", refused(0)),
                ("/tmp/m/s/chain", refused(0)),
                ("/tmp/m/s/d", refused(0)),
                ("/tmp/m/s/d/", refused(0)),
                ("/tmp/m/s/to-f", refused(0)),
                ("/tmp/m/tof", refused(0)),
                // Before the name it leads to is looked up.
                ("/tmp/m/s/none", refused(ENOENT)),
                // On the way to another name no link is checked.
                ("/tmp/m/s/d/g", 0),
                ("/tmp/m/s/d/.", 0),
                ("/tmp/m/s/d/..", 0),
                ("/tmp/m/s/root", 0),
                ("/tmp/m/s/user", if uid == 0 { refused(0) } else { 0 }),
                ("/tmp/m/l", 0),
            ] {
                let case = format!("{path} uid={uid} on={on}");
                assert_eq!(e.open(path, O_RDONLY), gives, "{case}");
                assert_eq!(e.stat(path), gives, "stat {case}");
                // `openat2`'s own walk (`RESOLVE_NO_MAGICLINKS`).
                assert_eq!(e.openat2(path, O_RDONLY, 2), gives, "openat2 {case}");
            }
            // Not followed, it is not checked.
            assert_eq!(e.open("/tmp/m/s/f", O_PATH | O_NOFOLLOW), 0);
            assert_eq!(e.open("/tmp/m/s/f", O_NOFOLLOW), ELOOP);
            assert_eq!(e.open("/tmp/m/s/f", 0o301), EEXIST);
            // A new file through a link that leads nowhere.
            let made = e.open("/tmp/m/s/none", O_WRONLY_CREAT);
            assert_eq!(made, refused(0));
        }
    }
    // Neither bit alone is enough.
    for mode in [0o777, 0o1775] {
        let mut e = links();
        set(&mut e, "protected_symlinks", "1");
        assert_eq!(e.on(CHMOD, "/tmp/m/s", [mode, 0]), 0);
        assert_eq!(e.open("/tmp/m/s/f", O_RDONLY), 0, "{mode:o}");
    }
}

/// The check comes before the `ELOOP` of a mount that follows no link and of
/// `RESOLVE_NO_SYMLINKS` (`pick_link`), which is left where the check passes.
#[test]
fn a_protected_link_is_refused_before_one_not_to_be_followed() {
    const NO_SYMLINKS: u64 = 4;
    const BENEATH: u64 = 8;
    let mut e = links();
    assert_eq!(e.mount("/tmp/m", MS_REMOUNT | MS_BIND | NOSYMFOLLOW), 0);
    for (on, other, root) in [("0", ELOOP, ELOOP), ("1", EACCES, ELOOP)] {
        set(&mut e, "protected_symlinks", on);
        for (path, gives) in [
            ("/tmp/m/s/f", other),
            ("/tmp/m/s/none", other),
            ("/tmp/m/s/root", root),
            ("/tmp/m/s/d/g", ELOOP),
            // The first link is on the mount too.
            ("/tmp/m/tof", ELOOP),
        ] {
            assert_eq!(e.open(path, 0), gives, "{path} {on}");
            assert_eq!(e.open(path, O_WRONLY_CREAT), gives, "O_CREAT {path} {on}");
            assert_eq!(e.stat(path), gives, "stat {path} {on}");
            assert_eq!(e.openat2(path, 0, 2), gives, "openat2 {path} {on}");
        }
    }
    let mut e = links();
    for (on, refused) in [("0", false), ("1", true)] {
        set(&mut e, "protected_symlinks", on);
        let or = |other: i64| if refused { EACCES } else { other };
        assert_eq!(e.openat2("/tmp/m/s/f", 0, NO_SYMLINKS), or(ELOOP));
        assert_eq!(e.openat2("/tmp/m/s/root", 0, NO_SYMLINKS), ELOOP);
        assert_eq!(e.on(80, "/tmp/m/s", [0, 0]), 0);
        // And before the `EXDEV` of an absolute link beneath a directory.
        assert_eq!(e.openat2("f", 0, BENEATH), or(EXDEV));
        assert_eq!(e.openat2("root", 0, BENEATH), EXDEV);
    }
}

/// Every call that follows a path's last link asks, and one that does not
/// follow it does not.
#[test]
fn every_call_that_follows_a_last_link_checks_it() {
    const FDCWD: u64 = -100_i64 as u64;
    const OUT: u64 = 0x60_4000;
    let mut e = links();
    let before = calls(&mut e, FDCWD, OUT);
    for (name, result, _) in &before {
        assert_ne!(*result, EACCES, "{name}");
    }
    let mut e = links();
    set(&mut e, "protected_symlinks", "1");
    for ((name, result, follows), (_, before, _)) in
        calls(&mut e, FDCWD, OUT).into_iter().zip(before)
    {
        assert_eq!(result, if follows { EACCES } else { before }, "{name}");
    }
}

/// A name to make or to remove is not followed, with a trailing slash
/// either (`filename_create`, `filename_parentat`), so that another's link
/// there gives what it gives with the sysctl 0. A followed old name of
/// `linkat` is refused before the new one is looked at.
#[test]
fn a_name_to_make_or_remove_follows_no_last_link() {
    const UNLINK: u64 = 87;
    const RENAME: u64 = 82;
    const LINKAT: u64 = 265;
    const CWD: u64 = -100_i64 as u64;
    const FOLLOW: u64 = 0x400;
    const ENOTDIR: i64 = -20;
    const EADDRINUSE: i64 = -98;
    for on in ["0", "1"] {
        let mut e = links();
        set(&mut e, "protected_symlinks", on);
        for path in ["/tmp/m/s/f", "/tmp/m/s/f/", "/tmp/m/s/d/", "/tmp/m/s/none/"] {
            let case = format!("{path} {on}");
            assert_eq!(e.on(MKDIR, path, [0o755, 0]), EEXIST, "mkdir {case}");
            for kind in [0o100_600, 0o010_600, 0o140_600, 0o020_600] {
                let made = e.on(MKNOD, path, [kind, 0]);
                assert_eq!(made, EEXIST, "mknod {kind:o} {case}");
            }
            assert_eq!(e.two(SYMLINK, "x", path), EEXIST, "symlink {case}");
            assert_eq!(e.two(LINK, "/tmp/m/f", path), EEXIST, "link {case}");
            let bound = e.socket(BIND, path);
            assert_eq!(bound, EADDRINUSE, "bind {case}");
        }
        for path in ["/tmp/m/s/f/", "/tmp/m/s/d/", "/tmp/m/s/none/"] {
            let case = format!("{path} {on}");
            assert_eq!(e.on(UNLINK, path, [0, 0]), ENOTDIR, "unlink {case}");
            let moved = e.two(RENAME, path, "/tmp/m/s/moved");
            assert_eq!(moved, ENOTDIR, "rename {case}");
            let opened = e.openat2(path, O_WRONLY_CREAT, 2);
            assert_eq!(opened, EISDIR, "openat2 {case}");
        }
        // `O_CREAT | O_EXCL` follows none, whatever the walk may follow.
        for resolve in [0, 2, 4] {
            let opened = e.openat2("/tmp/m/s/f", 0o301, resolve);
            assert_eq!(opened, EEXIST, "{resolve} {on}");
        }
        for (old, gives) in [("/tmp/m/s/f", EEXIST), ("/tmp/m/s/none", ENOENT)] {
            let (a, b) = (e.put(0, old), e.put(1, "/tmp/m/l"));
            let gives = if on == "1" { EACCES } else { gives };
            let linked = e.call(LINKAT, [CWD, a, CWD, b, FOLLOW]);
            assert_eq!(linked, gives, "linkat {old} {on}");
            let linked = e.call(LINKAT, [CWD, a, CWD, b, 0]);
            assert_eq!(linked, EEXIST, "linkat no follow {old} {on}");
        }
    }
}

/// Each call's name, what it gives on a link of another user's in a sticky
/// directory, and whether it follows that link.
fn calls(e: &mut Env, cwd: u64, out: u64) -> Vec<(&'static str, i64, bool)> {
    let file = e.put(0, "/tmp/m/s/f");
    let directory = e.put(1, "/tmp/m/s/d");
    let new = e.put(2, "/tmp/m/s/new");
    let name = e.put(3, "user.x");
    let empty = e.put(4, "");
    let slash = e.put(5, "/tmp/m/s/d/");
    let watch = e.call(294, [0, 0, 0, 0, 0]) as u64;
    let mut got = Vec::new();
    for (call, n, a, follows) in [
        ("truncate", 76, [file, 0, 0, 0, 0], true),
        ("access", 21, [file, 4, 0, 0, 0], true),
        ("faccessat2", 439, [cwd, file, 4, 0x100, 0], false),
        ("chmod", 90, [file, 0o777, 0, 0, 0], true),
        ("chown", 92, [file, 0, 0, 0, 0], true),
        ("lchown", 94, [file, 2000, 2000, 0, 0], false),
        ("utimensat", 280, [cwd, file, 0, 0, 0], true),
        ("utimensat no follow", 280, [cwd, file, 0, 0x100, 0], false),
        ("statfs", 137, [file, out, 0, 0, 0], true),
        ("statx", 332, [cwd, file, 0, 0x7ff, out], true),
        (
            "statx no follow",
            332,
            [cwd, file, 0x100, 0x7ff, out],
            false,
        ),
        ("lstat", 6, [file, out, 0, 0, 0], false),
        ("lstat with a slash", 6, [slash, out, 0, 0, 0], true),
        ("readlink", 89, [file, out, 64, 0, 0], false),
        ("getxattr", 191, [file, name, out, 64, 0], true),
        ("lgetxattr", 192, [file, name, out, 64, 0], false),
        ("listxattr", 194, [file, out, 64, 0, 0], true),
        ("setxattr", 188, [file, name, name, 1, 0], true),
        ("removexattr", 197, [file, name, 0, 0, 0], true),
        (
            "name_to_handle_at",
            303,
            [cwd, file, out, out + 256, 0x400],
            true,
        ),
        ("inotify_add_watch", 254, [watch, file, 2, 0, 0], true),
        (
            "inotify no follow",
            254,
            [watch, file, 0x0200_0002, 0, 0],
            false,
        ),
        ("linkat", 265, [cwd, file, cwd, new, 0x400], true),
        (
            "mount",
            165,
            [directory, directory, empty, MS_BIND, 0],
            true,
        ),
        ("umount2", 166, [directory, 0, 0, 0, 0], true),
        ("umount2 no follow", 166, [directory, 8, 0, 0, 0], false),
        ("open_tree", 428, [cwd, directory, 1, 0, 0], true),
        ("mount_setattr", 442, [cwd, directory, 0, out, 32], true),
        ("mkdir", 83, [directory, 0o755, 0, 0, 0], false),
        ("mkdir with a slash", 83, [slash, 0o755, 0, 0, 0], false),
        ("rmdir", 84, [directory, 0, 0, 0, 0], false),
        ("rmdir with a slash", 84, [slash, 0, 0, 0, 0], false),
        ("execve", 59, [file, 0, 0, 0, 0], true),
        ("execveat no follow", 322, [cwd, file, 0, 0, 0x100], false),
        ("chdir", 80, [directory, 0, 0, 0, 0], true),
        ("chroot", 161, [directory, 0, 0, 0, 0], true),
    ] {
        // For `mount_setattr`, `MOUNT_ATTR_NOSUID` to set: with nothing to
        // change it looks nothing up.
        let mut attributes = [0; 64];
        attributes[0] = 2;
        e.m.write(paludarium_types::GuestAddr(out), &attributes)
            .unwrap();
        // A watch or a descriptor has a number of its own.
        got.push((call, e.call(n, a).min(0), follows));
    }
    got
}

/// A link's target is walked as any path: a `..` after a link in it goes up
/// from where that link leads. And a script's interpreter is looked up as
/// the program is.
#[test]
fn a_target_with_dots_and_an_interpreter_are_checked_where_they_lead() {
    const EXECVE: u64 = 59;
    const WRITE: u64 = 1;
    for (on, refused) in [("0", false), ("1", true)] {
        let mut e = links();
        set(&mut e, "protected_symlinks", on);
        let or = |other: i64| if refused { EACCES } else { other };
        assert_eq!(e.on(MKDIR, "/tmp/m/s/sub", [0o755, 0]), 0);
        assert_eq!(e.on(MKDIR, "/tmp/m/e", [0o755, 0]), 0);
        for (target, name) in [
            ("../s/sub", "in"),
            ("in/../f", "up"),
            ("./../s/./f", "dots"),
            ("in/../root", "allowed"),
        ] {
            assert_eq!(e.two(SYMLINK, target, &format!("/tmp/m/e/{name}")), 0);
        }
        for (path, gives) in [
            ("/tmp/m/e/up", or(0)),
            ("/tmp/m/e/dots", or(0)),
            ("/tmp/m/e/in/../f", or(0)),
            ("/tmp/m/e/allowed", 0),
        ] {
            assert_eq!(e.open(path, 0), gives, "{path} {on}");
            assert_eq!(e.stat(path), gives, "stat {path} {on}");
            assert_eq!(e.openat2(path, 0, 2), gives, "openat2 {path} {on}");
        }
        let fd = e.on(2, "/tmp/m/script", [0o101, 0o755]) as u64;
        let text = "#!/tmp/m/s/f\n";
        let at = e.put(3, text);
        assert_eq!(e.call(WRITE, [fd, at, text.len() as u64, 0, 0]), 13);
        assert_eq!(e.call(3, [fd, 0, 0, 0, 0]), 0);
        let ran = e.on(EXECVE, "/tmp/m/script", [0, 0]);
        assert_eq!(ran == EACCES, refused, "{ran} {on}");
    }
}
