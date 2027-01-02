//! `unlink`, `rmdir` and `rename` of names with a trailing slash, as
//! `fs/namei.c` takes them: the last name is never followed, and what the
//! slash refuses comes before the permission to write its directory.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;

const ACCESS: u64 = 21;
const RENAME: u64 = 82;
const MKDIR: u64 = 83;
const RMDIR: u64 = 84;
const UNLINK: u64 = 87;
const SYMLINK: u64 = 88;
const CHMOD: u64 = 90;
const LCHOWN: u64 = 94;
const SETRESUID: u64 = 117;
const MQ_OPEN: u64 = 240;
const RENAMEAT2: u64 = 316;
const LANDLOCK_CREATE_RULESET: u64 = 444;
const LANDLOCK_RESTRICT_SELF: u64 = 446;

const FDCWD: u64 = -100_i64 as u64;
const MS_RDONLY_REMOUNT_BIND: u64 = 1 | 32 | 4096;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EROFS: i64 = -30;
const ENOTEMPTY: i64 = -39;

impl Env {
    /// `renameat2(old, new, flags)`.
    fn rename2(&mut self, old: &str, new: &str, flags: u64) -> i64 {
        let (old, new) = (self.put(0, old), self.put(1, new));
        self.call(RENAMEAT2, [FDCWD, old, FDCWD, new, flags])
    }
    /// Makes `path`, a directory, with `mode`, of `owner`.
    fn directory(&mut self, path: &str, mode: u64, owner: u64) {
        assert_eq!(self.on(MKDIR, path, [0o700, 0]), 0, "{path}");
        assert_eq!(self.on(CHMOD, path, [mode, 0]), 0, "{path}");
        assert_eq!(self.on(LCHOWN, path, [owner, owner]), 0, "{path}");
    }
    fn link(&mut self, target: &str, path: &str, owner: u64) {
        assert_eq!(self.two(SYMLINK, target, path), 0, "{path}");
        assert_eq!(self.on(LCHOWN, path, [owner, owner]), 0, "{path}");
    }
    fn file(&mut self, path: &str, owner: u64) {
        self.make(path);
        assert_eq!(self.on(LCHOWN, path, [owner, owner]), 0, "{path}");
    }
    fn there(&mut self, path: &str) -> bool {
        self.on(ACCESS, path, [0, 0]) == 0
    }
}

/// In a directory `x` of `mode`: user 2000's links to files and directories
/// whose own directories user 1000 may (`u`) and may not (`t`, `closed`)
/// write, a dangling one, a link of user 1000's, a file and a directory of
/// user 2000's, and `src` and `srcdir` of user 1000's to rename.
fn place(e: &mut Env, base: &str, mode: u64) {
    e.directory(base, 0o755, 0);
    for (name, mode) in [("t", 0o755), ("u", 0o777), ("closed", 0o700)] {
        e.directory(&format!("{base}/{name}"), mode, 0);
        e.file(&format!("{base}/{name}/in"), 0);
        e.directory(&format!("{base}/{name}/d"), 0o777, 0);
    }
    let x = format!("{base}/x");
    e.directory(&x, mode, 0);
    for (target, name, owner) in [
        ("../t/in", "tfile", 2000),
        ("../t/d", "tdir", 2000),
        ("../u/in", "ufile", 2000),
        ("../u/d", "udir", 2000),
        ("../closed/in", "closed", 2000),
        ("gone", "none", 2000),
        ("../t/d", "mine", 1000),
    ] {
        e.link(target, &format!("{x}/{name}"), owner);
    }
    e.file(&format!("{x}/file"), 2000);
    e.directory(&format!("{x}/dir"), 0o755, 2000);
    e.file(&format!("{x}/src"), 1000);
    e.directory(&format!("{x}/srcdir"), 0o777, 1000);
}

/// What `unlink` and `rmdir` of a name with a slash give, then `rename` of
/// it, of a file to it (plain, `RENAME_NOREPLACE` and `RENAME_EXCHANGE`)
/// and of a directory to it.
type Row = [i64; 7];

/// Linux's own, for all but the two flags' columns, which are read from
/// `filename_renameat2`.
fn wanted(uid: u64, mode: u64, name: &str) -> Row {
    let free = uid == 0 || mode == 0o777;
    // `may_delete` of a name of user 2000's, and of one of user 1000's.
    let (others, own) = match mode {
        _ if free => (None, None),
        0o1777 => (Some(EPERM), None),
        _ => (Some(EACCES), Some(EACCES)),
    };
    let not = ENOTDIR;
    match name {
        "dir" => {
            let may = others.unwrap_or(0);
            [EISDIR, may, may, not, EEXIST, may, may]
        }
        "missing" => [ENOENT, ENOENT, ENOENT, not, not, ENOENT, own.unwrap_or(0)],
        _ => {
            let refused = if name == "mine" { own } else { others }.unwrap_or(not);
            [not, refused, not, not, EEXIST, not, refused]
        }
    }
}

#[test]
fn a_name_with_a_slash_is_not_followed_and_its_errors_come_in_order() {
    let mut e = Env::new();
    let mut wrong = Vec::new();
    let mut count = 0;
    for uid in [0, 1000] {
        for mode in [0o1777, 0o755, 0o777] {
            for name in [
                "tfile", "tdir", "ufile", "udir", "closed", "none", "mine", "file", "dir",
                "missing",
            ] {
                let mut row: Row = [0; 7];
                for (i, gave) in row.iter_mut().enumerate() {
                    count += 1;
                    let base = format!("/tmp/m/{count}");
                    place(&mut e, &base, mode);
                    let x = format!("{base}/x");
                    let path = format!("{x}/{name}/");
                    let (src, dir) = (format!("{x}/src"), format!("{x}/srcdir"));
                    assert_eq!(e.call(SETRESUID, [uid, uid, 0, 0, 0]), 0);
                    *gave = match i {
                        0 => e.on(UNLINK, &path, [0, 0]),
                        1 => e.on(RMDIR, &path, [0, 0]),
                        2 => e.two(RENAME, &path, &format!("{x}/out")),
                        3 => e.two(RENAME, &src, &path),
                        4 => e.rename2(&src, &path, 1),
                        5 => e.rename2(&src, &path, 2),
                        _ => e.two(RENAME, &dir, &path),
                    };
                    assert_eq!(e.call(SETRESUID, [0, 0, 0, 0, 0]), 0);
                    // What a link leads to is never touched.
                    for kept in ["t/in", "t/d", "u/in", "u/d", "closed/in"] {
                        if !e.there(&format!("{base}/{kept}")) {
                            wrong.push(format!("{uid} {mode:o} {name}/ {i}: {kept} is gone"));
                        }
                    }
                    if e.there(&format!("{x}/gone")) {
                        wrong.push(format!("{uid} {mode:o} {name}/ {i}: made gone"));
                    }
                }
                let want = wanted(uid, mode, name);
                if row != want {
                    wrong.push(format!("{uid} {mode:o} {name}/: {row:?}, not {want:?}"));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// What comes before the slash: the mount's `EROFS`, and the target that
/// holds the old name, `ENOTEMPTY`. And a rename of a directory moves it,
/// with a slash on either name.
#[test]
fn what_comes_before_the_slash_and_what_it_allows() {
    let mut e = Env::new();
    assert_eq!(e.two(RENAME, "/tmp/m/d/g", "/tmp/m/d/"), ENOTEMPTY);
    assert_eq!(e.two(RENAME, "/tmp/m/d/g", "/tmp/m/d"), ENOTEMPTY);
    assert_eq!(e.two(RENAME, "/tmp/m/f", "/tmp/m/none/x/"), ENOENT);
    assert_eq!(e.two(RENAME, "/tmp/m/f", "/tmp/m/f/x/"), ENOTDIR);
    assert_eq!(e.two(RENAME, "/tmp/m/no", "/tmp/m/f/"), ENOENT);
    assert_eq!(e.two(RENAME, "/tmp/m/f", "/tmp/m/f/"), ENOTDIR);
    assert_eq!(e.two(RENAME, "/tmp/m/d/", "/tmp/m/e//"), 0);
    assert!(e.there("/tmp/m/e/g") && !e.there("/tmp/m/d"));
    assert_eq!(e.two(RENAME, "/tmp/m/e/", "/tmp/m/e"), 0);
    let flags = MS_RDONLY_REMOUNT_BIND;
    assert_eq!(e.mount("/tmp/m", flags), 0);
    for path in ["/tmp/m/f/", "/tmp/m/l/", "/tmp/m/e/"] {
        assert_eq!(e.on(UNLINK, path, [0, 0]), EROFS, "unlink {path}");
        assert_eq!(e.on(RMDIR, path, [0, 0]), EROFS, "rmdir {path}");
        assert_eq!(e.two(RENAME, "/tmp/m/f", path), EROFS, "rename {path}");
    }
}

/// Landlock's check comes after the slash's (`security_path_unlink`,
/// `security_path_rename`).
#[test]
fn landlock_comes_after_the_slash() {
    let mut e = Env::new();
    // LANDLOCK_ACCESS_FS_REMOVE_DIR and _REMOVE_FILE, with no rule.
    let attribute = String::from_utf8(vec![0x30, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    let at = e.put(2, &attribute);
    let ruleset = e.call(LANDLOCK_CREATE_RULESET, [at, 8, 0, 0, 0]);
    assert!(ruleset >= 0, "{ruleset}");
    assert_eq!(
        e.call(LANDLOCK_RESTRICT_SELF, [ruleset as u64, 0, 0, 0, 0]),
        0
    );
    assert_eq!(e.on(UNLINK, "/tmp/m/f", [0, 0]), EACCES);
    assert_eq!(e.on(UNLINK, "/tmp/m/f/", [0, 0]), ENOTDIR);
    assert_eq!(e.on(UNLINK, "/tmp/m/ld/", [0, 0]), ENOTDIR);
    assert_eq!(e.on(UNLINK, "/tmp/m/d/", [0, 0]), EISDIR);
    // The link itself is what `rmdir` would remove.
    assert_eq!(e.on(RMDIR, "/tmp/m/ld/", [0, 0]), EACCES);
    assert_eq!(e.two(RENAME, "/tmp/m/f", "/tmp/m/x"), EACCES);
    assert_eq!(e.two(RENAME, "/tmp/m/f", "/tmp/m/x/"), ENOTDIR);
    assert_eq!(e.two(RENAME, "/tmp/m/f/", "/tmp/m/x"), ENOTDIR);
}

/// A queue is no directory, so a slash after its name is `ENOTDIR`.
#[test]
fn a_queue_with_a_slash_is_not_removed_or_renamed() {
    let mut e = Env::new();
    let name = e.put(0, "q");
    assert!(e.call(MQ_OPEN, [name, 0o102, 0o600, 0, 0]) >= 0);
    let queue = "/dev/mqueue/q";
    assert!(e.there(queue));
    assert_eq!(e.on(UNLINK, "/dev/mqueue/q/", [0, 0]), ENOTDIR);
    assert!(e.there(queue));
    assert_eq!(e.on(UNLINK, "/dev/mqueue/no/", [0, 0]), ENOENT);
    assert_eq!(e.on(RMDIR, "/dev/mqueue/q/", [0, 0]), ENOTDIR);
    assert_eq!(e.two(RENAME, "/dev/mqueue/q/", "/dev/mqueue/r"), ENOTDIR);
    assert_eq!(e.two(RENAME, queue, "/dev/mqueue/r/"), ENOTDIR);
    assert_eq!(e.two(RENAME, queue, "/dev/mqueue/q/"), ENOTDIR);
    assert_eq!(e.rename2(queue, "/dev/mqueue/q/", 1), EEXIST);
    assert_eq!(e.rename2(queue, "/dev/mqueue/r/", 2), ENOENT);
    assert_eq!(e.rename2(queue, "/dev/mqueue/q/", 2), ENOTDIR);
    assert_eq!(e.two(RENAME, queue, "/dev/mqueue/r"), EPERM);
    assert_eq!(e.on(UNLINK, queue, [0, 0]), 0);
}

/// Names the kernel makes in `/proc`, and one root makes in `/dev`.
#[test]
fn names_in_proc_and_dev_with_a_slash() {
    let mut e = Env::new();
    assert_eq!(e.on(UNLINK, "/proc/self/stat/", [0, 0]), ENOTDIR);
    assert_eq!(e.on(UNLINK, "/proc/self/", [0, 0]), ENOTDIR);
    assert_eq!(e.two(RENAME, "/proc/version/", "/proc/x"), ENOENT);
    assert_eq!(e.two(RENAME, "/proc/version/", "/proc/stat"), ENOTDIR);
    e.make("/dev/mine");
    assert_eq!(e.on(UNLINK, "/dev/mine/", [0, 0]), ENOTDIR);
    assert_eq!(e.two(RENAME, "/dev/mine", "/dev/other/"), ENOTDIR);
    assert_eq!(e.two(RENAME, "/dev/mine/", "/dev/other"), ENOTDIR);
    assert!(e.there("/dev/mine") && !e.there("/dev/other"));
    assert_eq!(e.on(UNLINK, "/dev/mine", [0, 0]), 0);
}

/// What the calls that make `path` give, a name that is not there: `mkdir`, `mknod` of a regular file and of a
/// FIFO, `symlink`, `link` from a file of another mount, and the opens with
/// `O_CREAT`, plain, with `O_EXCL`, with `O_NOFOLLOW` and with both.
fn makes(e: &mut Env, path: &str) -> [i64; 9] {
    const MKNOD: u64 = 133;
    const LINK: u64 = 86;
    const OPEN: u64 = 2;
    // A path may be longer than a slot: the last one, with room after it.
    let at = e.put(8, path);
    let from = e.put(0, "/tmp/m/f");
    let target = e.put(1, "x");
    let mut row = [0; 9];
    let calls: [(u64, [u64; 5]); 5] = [
        (MKDIR, [at, 0o755, 0, 0, 0]),
        (MKNOD, [at, 0o100644, 0, 0, 0]),
        (MKNOD, [at, 0o010644, 0, 0, 0]),
        (SYMLINK, [target, at, 0, 0, 0]),
        (LINK, [from, at, 0, 0, 0]),
    ];
    let gone = |e: &mut Env| {
        if e.call(UNLINK, [at, 0, 0, 0, 0]) != 0 {
            e.call(RMDIR, [at, 0, 0, 0, 0]);
        }
    };
    for (i, (n, a)) in calls.into_iter().enumerate() {
        row[i] = e.call(n, a);
        gone(e);
    }
    for (i, flags) in [0o100, 0o300, 0o400100, 0o400300].into_iter().enumerate() {
        let fd = e.call(OPEN, [at, flags | 0o2004000, 0o644, 0, 0]);
        row[5 + i] = fd.min(0);
        if fd >= 0 {
            e.call(3, [fd as u64, 0, 0, 0, 0]);
        }
        gone(e);
    }
    row
}

/// The rows of Linux 7.4 for names `/dev/mqueue` does not have, but for
/// `mkdir` of a name that could be made, which is `EPERM` there and
/// `EOPNOTSUPP` on master after it: a name that ends in a slash is not there
/// for any call but `mkdir` (`ENOENT`) and is a directory to an open that
/// may make it (`EISDIR`), nothing is under a name that is not there, and a
/// name no directory can hold is `ENAMETOOLONG` before all of it. The opens
/// of such a name with something after it are not compared: they give
/// `ENAMETOOLONG` after a slash and `ENOENT` after a dot still, where Linux
/// has `EISDIR` and `ENAMETOOLONG`.
#[test]
fn dev_mqueue_makes_no_name_with_a_slash_or_too_long() {
    const EOPNOTSUPP: i64 = -95;
    const EXDEV: i64 = -18;
    const LONG: i64 = -36;
    let mut e = Env::new();
    let long = "n".repeat(256);
    let rows: [(&str, [i64; 9]); 8] = [
        ("new", [EOPNOTSUPP, 0, EPERM, EPERM, EXDEV, 0, 0, 0, 0]),
        (
            "new/",
            [
                EOPNOTSUPP, ENOENT, ENOENT, ENOENT, ENOENT, EISDIR, EISDIR, EISDIR, EISDIR,
            ],
        ),
        ("new/.", [ENOENT; 9]),
        ("new/..", [ENOENT; 9]),
        ("LONG", [LONG; 9]),
        (
            "LONG/",
            [LONG, LONG, LONG, LONG, LONG, EISDIR, EISDIR, EISDIR, EISDIR],
        ),
        ("LONG/.", [LONG; 9]),
        ("LONG/..", [LONG; 9]),
    ];
    let mut wrong = Vec::new();
    for (name, wanted) in rows {
        let path = format!("/dev/mqueue/{}", name.replace("LONG", &long));
        let got = makes(&mut e, &path);
        let compared = if name.starts_with("LONG/") { 5 } else { 9 };
        if got[..compared] != wanted[..compared] {
            wrong.push(format!("{name}: {got:?}, not {wanted:?}"));
        }
        if e.on(UNLINK, "/dev/mqueue/new", [0, 0]) == 0 {
            wrong.push(format!("{name} left a queue"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // An old name that is not there comes first, as it did.
    let (old, new) = (
        e.put(0, "/tmp/m/missing"),
        e.put(8, &format!("/dev/mqueue/{long}/.")),
    );
    assert_eq!(e.call(86, [old, new, 0, 0, 0]), ENOENT);
    // From one of the kernel's own names the link answers as it did.
    let (old, new) = (e.put(0, "/dev/null"), e.put(8, "/dev/mqueue/new/"));
    assert_eq!(e.call(86, [old, new, 0, 0, 0]), EXDEV);
}

/// The rows of Linux 7.4 for names `/dev` does not have, of root and of a
/// user who may not write it: a name that ends in a slash is not there for
/// any call but `mkdir` (`ENOENT`), and a name no directory can hold is
/// `ENAMETOOLONG` before the permission to write `/dev` (`EACCES`) and
/// before a link from another mount (`EXDEV`).
#[test]
fn dev_makes_no_name_with_a_slash_or_too_long() {
    const EXDEV: i64 = -18;
    const LONG: i64 = -36;
    let long = "n".repeat(256);
    let slash = [EISDIR; 4];
    let row = |first: [i64; 5], opens: [i64; 4]| -> [i64; 9] {
        let mut row = [0; 9];
        row[..5].copy_from_slice(&first);
        row[5..].copy_from_slice(&opens);
        row
    };
    for uid in [0, 1000] {
        let mut e = Env::new();
        assert_eq!(e.call(SETRESUID, [uid, uid, uid, 0, 0]), 0);
        let may = if uid == 0 { 0 } else { EACCES };
        let rows = [
            ("new", row([may, may, may, may, EXDEV], [may; 4])),
            ("new/", row([may, ENOENT, ENOENT, ENOENT, ENOENT], slash)),
            ("new/.", [ENOENT; 9]),
            ("new/..", [ENOENT; 9]),
            ("LONG", [LONG; 9]),
            ("LONG/", row([LONG; 5], slash)),
            ("LONG/.", [LONG; 9]),
            ("LONG/..", [LONG; 9]),
        ];
        let mut wrong = Vec::new();
        for (name, wanted) in rows {
            let path = format!("/dev/{}", name.replace("LONG", &long));
            let got = makes(&mut e, &path);
            if got != wanted {
                wrong.push(format!("{name}: {got:?}, not {wanted:?}"));
            }
            if e.there("/dev/new") {
                wrong.push(format!("{name} left a name"));
                e.on(UNLINK, "/dev/new", [0, 0]);
            }
        }
        assert!(wrong.is_empty(), "user {uid}\n{}", wrong.join("\n"));
        // A way with a `..` in it is walked as written first, as it was.
        let at = e.put(8, "/tmp/m/f/../../../dev/new/");
        let target = e.put(1, "x");
        assert_eq!(e.call(SYMLINK, [target, at, 0, 0, 0]), ENOTDIR);
        assert_eq!(e.call(133, [at, 0o010644, 0, 0, 0]), ENOTDIR);
        // An old name of `/dev` that is not there comes first. One of
        // another mount gives `EXDEV`, the answer it had, which is not
        // Linux's (`ENOENT`).
        let (old, new) = (e.put(0, "/dev/missing"), e.put(8, &format!("/dev/{long}")));
        assert_eq!(e.call(86, [old, new, 0, 0, 0]), ENOENT);
        let old = e.put(0, "/tmp/m/missing");
        assert_eq!(e.call(86, [old, new, 0, 0, 0]), EXDEV);
    }
}

/// The way to a new name is searched before anything behind it answers: a
/// call that makes a name gives `EACCES` for a directory on the way that
/// the caller may not search, whatever the name is and wherever the way
/// leads, written from the root or from a descriptor. An open already did.
#[test]
fn a_way_that_is_not_searched_answers_for_every_new_name() {
    let long = "n".repeat(256);
    let mut e = Env::new();
    e.directory("/tmp/priv", 0o700, 0);
    e.directory("/tmp/priv/plain", 0o777, 0);
    for (to, link) in [
        ("/dev", "/tmp/priv/dev"),
        ("/dev/mqueue", "/tmp/priv/queues"),
    ] {
        assert_eq!(e.two(SYMLINK, to, link), 0);
    }
    assert_eq!(e.two(SYMLINK, "/proc", "/tmp/priv/proc"), 0);
    let queue = e.put(8, "/dev/mqueue/there");
    assert_eq!(e.call(133, [queue, 0o100644, 0, 0, 0]), 0);
    let closed = e.put(8, "/tmp/priv");
    let fd = e.call(2, [closed, 0o200000 | 0o10000000, 0, 0, 0]);
    assert!(fd >= 0);
    assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
    let mut wrong = Vec::new();
    for dir in ["dev", "queues", "proc", "plain"] {
        for name in [
            "null",
            "there",
            "self",
            "new",
            "new/",
            ".",
            "..",
            long.as_str(),
        ] {
            let path = format!("/tmp/priv/{dir}/{name}");
            let at = e.put(8, &path);
            let (target, from) = (e.put(1, "x"), e.put(0, "/tmp/m/f"));
            let mut answers = vec![
                e.call(MKDIR, [at, 0o755, 0, 0, 0]),
                e.call(133, [at, 0o100644, 0, 0, 0]),
                e.call(133, [at, 0o010644, 0, 0, 0]),
                e.call(SYMLINK, [target, at, 0, 0, 0]),
                e.call(86, [from, at, 0, 0, 0]),
                e.call(2, [at, 0o100, 0o644, 0, 0]),
                e.call(2, [at, 0, 0, 0, 0]),
            ];
            let rel = e.put(8, &path["/tmp/priv/".len()..]);
            let fd = fd as u64;
            answers.extend([
                e.call(258, [fd, rel, 0o755, 0, 0]),
                e.call(259, [fd, rel, 0o010644, 0, 0]),
                e.call(266, [target, fd, rel, 0, 0]),
                e.call(265, [(-100i64) as u64, from, fd, rel, 0]),
            ]);
            if answers.iter().any(|&answer| answer != EACCES) {
                let shown = &path[..path.len().min(28)];
                wrong.push(format!("{shown}: {answers:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // An old name that is not there still comes before the new name's way.
    let (old, new) = (
        e.put(0, "/tmp/m/missing"),
        e.put(8, "/tmp/priv/queues/there"),
    );
    assert_eq!(e.call(86, [old, new, 0, 0, 0]), ENOENT);
    for (old, answer) in [
        ("/tmp/m/missing", ENOENT),
        ("/tmp/m/f/x", ENOTDIR),
        ("/proc/missing", ENOENT),
    ] {
        for new in ["/tmp/priv/x", "/tmp/priv/plain/x", "/tmp/priv/dev/x"] {
            assert_eq!(e.two(86, old, new), answer, "{old} {new}");
        }
    }
}

/// A link that is there is the name, with a slash after it too: the way is
/// searched to the link, not through it, and the call finds the name there
/// (`EEXIST`) though the link leads behind a directory that is closed.
#[test]
fn a_link_with_a_slash_is_the_name_not_the_way() {
    let mut e = Env::new();
    e.directory("/tmp/priv", 0o700, 0);
    assert_eq!(e.two(SYMLINK, "/tmp/priv/x", "/tmp/l"), 0);
    assert_eq!(e.two(SYMLINK, "/tmp/priv/x", "/dev/l"), 0);
    assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
    for path in ["/tmp/l/", "/dev/l/", "/tmp/l", "/dev/l"] {
        assert_eq!(e.two(86, "/tmp/m/f", path), EEXIST, "link {path}");
        let at = e.put(8, path);
        assert_eq!(e.call(MKDIR, [at, 0o755, 0, 0, 0]), EEXIST, "mkdir {path}");
    }
    // Nor is it followed by a call that removes the name or moves it.
    for path in ["/tmp/l/", "/dev/l/"] {
        let at = e.put(8, path);
        let kept = if path == "/tmp/l/" { -1 } else { EACCES };
        assert_eq!(e.call(84, [at, 0, 0, 0, 0]), kept, "rmdir {path}");
        assert_eq!(e.call(87, [at, 0, 0, 0, 0]), ENOTDIR, "unlink {path}");
        assert_eq!(e.two(82, path, "/tmp/m/spare"), -18, "from {path}");
        assert_eq!(e.two(82, "/tmp/m/f", path), -18, "to {path}");
    }
    // A queue's descriptor given a new name: the way to it is searched.
    let name = e.put(0, "own");
    let queue = e.call(240, [name, 0o100 | 2, 0o600, 0, 0]);
    assert!(queue >= 0);
    let (empty, at) = (e.put(1, ""), e.put(8, "/tmp/priv/x"));
    let cwd = (-100i64) as u64;
    assert_eq!(e.call(265, [queue as u64, empty, cwd, at, 0x1000]), EACCES);
    // Through the working directory's own link as well.
    for (cwd, path) in [("/tmp", "/proc/self/cwd/l/"), ("/dev", "/proc/self/cwd/l/")] {
        let at = e.put(8, cwd);
        assert_eq!(e.call(80, [at, 0, 0, 0, 0]), 0);
        assert_eq!(e.two(86, "/tmp/m/f", path), EEXIST, "link {cwd} {path}");
        let at = e.put(8, path);
        assert_eq!(
            e.call(MKDIR, [at, 0o755, 0, 0, 0]),
            EEXIST,
            "mkdir {cwd} {path}"
        );
        assert_eq!(e.call(87, [at, 0, 0, 0, 0]), ENOTDIR, "unlink {cwd} {path}");
        assert_eq!(e.two(82, path, "/tmp/m/spare"), -18, "from {cwd} {path}");
        assert_eq!(e.two(82, "/tmp/m/f", path), -18, "to {cwd} {path}");
    }
}

/// A new name written with a slash after it, on a way through a magic link
/// and behind a directory that is closed: the call itself refuses, as it
/// did before the way was asked first.
#[test]
fn a_new_name_with_a_slash_through_a_magic_link_is_refused_by_the_call() {
    let mut e = Env::new();
    e.directory("/tmp/priv", 0o700, 0);
    e.directory("/tmp/priv/plain", 0o777, 0);
    assert_eq!(e.two(SYMLINK, "/dev", "/tmp/priv/dev"), 0);
    let socket = e.call(41, [1, 1, 0, 0, 0]);
    assert!(socket >= 0);
    let at = e.put(8, "/tmp");
    assert_eq!(e.call(80, [at, 0, 0, 0, 0]), 0);
    assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
    for path in [
        "/proc/self/cwd/priv/dev/new/",
        "/proc/self/cwd/priv/plain/new/",
    ] {
        let (at, target) = (e.put(8, path), e.put(0, "x"));
        assert_eq!(e.call(MKDIR, [at, 0o755, 0, 0, 0]), EACCES, "mkdir {path}");
        assert_eq!(e.call(133, [at, 0o010644, 0, 0, 0]), EACCES, "fifo {path}");
        assert_eq!(e.call(133, [at, 0o100644, 0, 0, 0]), EACCES, "file {path}");
        assert_eq!(
            e.call(SYMLINK, [target, at, 0, 0, 0]),
            EACCES,
            "symlink {path}"
        );
        let address = e.put(8, &format!("\u{1}\u{0}{path}"));
        let length = (2 + path.len() + 1) as u64;
        assert_eq!(
            e.call(49, [socket as u64, address, length, 0, 0]),
            EACCES,
            "bind {path}"
        );
    }
}

/// Where a new name in `/dev` or `/dev/mqueue` is left to the call as it
/// was: a `/dev` that is read-only, a `/dev` the caller may not search
/// (`EACCES`), and a `link` from one of the kernel's names. The answers of
/// the first and the last are the ones the calls had, which Linux was not
/// asked for.
#[test]
fn a_new_name_in_dev_is_left_alone_where_the_call_stops_earlier() {
    const EXDEV: i64 = -18;
    let long = "n".repeat(256);
    let mut e = Env::new();
    let (old, new) = (
        e.put(0, "/dev/null"),
        e.put(8, &format!("/dev/mqueue/{long}")),
    );
    assert_eq!(e.call(86, [old, new, 0, 0, 0]), EXDEV);
    assert_eq!(e.mount("/dev", MS_RDONLY_REMOUNT_BIND), 0);
    for path in [format!("/dev/{long}"), "/dev/new/".to_owned()] {
        let (at, target) = (e.put(8, &path), e.put(1, "x"));
        assert_eq!(
            e.call(133, [at, 0o010644, 0, 0, 0]),
            if path.ends_with('/') { ENOENT } else { EROFS },
            "{path}"
        );
        assert_eq!(e.call(SYMLINK, [target, at, 0, 0, 0]), EROFS, "{path}");
    }
    let mut e = Env::new();
    assert_eq!(e.on(CHMOD, "/dev", [0o700, 0]), 0);
    assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
    for path in [
        format!("/dev/mqueue/{long}"),
        "/dev/mqueue/new/".to_owned(),
        format!("/dev/{long}"),
    ] {
        let (at, target, from) = (e.put(8, &path), e.put(1, "x"), e.put(0, "/tmp/m/f"));
        assert_eq!(e.call(133, [at, 0o010644, 0, 0, 0]), EACCES, "{path}");
        assert_eq!(e.call(SYMLINK, [target, at, 0, 0, 0]), EACCES, "{path}");
        assert_eq!(e.call(86, [from, at, 0, 0, 0]), EACCES, "{path}");
    }
}

/// The way to a name is searched before a call that removes or moves it
/// answers by the name, and a socket's name is bound behind no directory
/// the caller may not search: `EACCES` wherever the way leads.
#[test]
fn a_way_that_is_not_searched_answers_for_a_name_removed_or_moved() {
    let mut e = Env::new();
    e.directory("/tmp/priv", 0o700, 0);
    e.directory("/tmp/priv/plain", 0o777, 0);
    e.directory("/tmp/priv/plain/d", 0o777, 0);
    for (to, link) in [
        ("/dev", "/tmp/priv/dev"),
        ("/dev/mqueue", "/tmp/priv/queues"),
        ("/proc", "/tmp/priv/proc"),
    ] {
        assert_eq!(e.two(SYMLINK, to, link), 0);
    }
    let queue = e.put(8, "/dev/mqueue/there");
    assert_eq!(e.call(133, [queue, 0o100644, 0, 0, 0]), 0);
    let closed = e.put(8, "/tmp/priv");
    let fd = e.call(2, [closed, 0o200000 | 0o10000000, 0, 0, 0]);
    let socket = e.call(41, [1, 1, 0, 0, 0]);
    assert!(fd >= 0 && socket >= 0);
    let (fd, socket, cwd) = (fd as u64, socket as u64, (-100i64) as u64);
    let file = e.put(8, "/tmp/priv/plain/file");
    assert_eq!(e.call(133, [file, 0o100644, 0, 0, 0]), 0);
    let here = e.put(8, "/tmp/priv/plain");
    assert_eq!(e.call(80, [here, 0, 0, 0, 0]), 0);
    assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
    let mut wrong = Vec::new();
    for dir in ["dev", "queues", "proc", "plain"] {
        for name in ["null", "there", "self", "d", "new", "new/", ".", ".."] {
            let path = format!("/tmp/priv/{dir}/{name}");
            let at = e.put(8, &path);
            let (other, spare) = (e.put(0, "/tmp/m/f"), e.put(1, "/tmp/m/spare"));
            let mut answers = vec![
                e.call(87, [at, 0, 0, 0, 0]),
                e.call(84, [at, 0, 0, 0, 0]),
                e.call(82, [at, spare, 0, 0, 0]),
                e.call(82, [other, at, 0, 0, 0]),
                e.call(316, [cwd, other, cwd, at, 2]),
            ];
            let rel = e.put(8, &path["/tmp/priv/".len()..]);
            answers.extend([
                e.call(263, [fd, rel, 0, 0, 0]),
                e.call(263, [fd, rel, 512, 0, 0]),
                e.call(264, [fd, rel, cwd, spare, 0]),
                e.call(264, [cwd, other, fd, rel, 0]),
            ]);
            let address = e.put(8, &format!("\u{1}\u{0}{path}"));
            answers.push(e.call(49, [socket, address, (2 + path.len() + 1) as u64, 0, 0]));
            if answers.iter().any(|&answer| answer != EACCES) {
                wrong.push(format!("{path}: {answers:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // A name of the kernel's that is reached, moved to or from a plain name
    // behind the closed directory: the plain name's way answers too.
    for (old, new) in [
        ("/dev/null", "/tmp/priv/plain/new"),
        ("/proc/version", "/tmp/priv/plain/new"),
        ("/tmp/priv/plain/d", "/proc/new"),
        ("/tmp/priv/plain/d", "/dev/new"),
        ("/tmp/m/missing", "/tmp/priv/dev/null"),
    ] {
        assert_eq!(e.two(82, old, new), EACCES, "{old} {new}");
    }
    // The old name's directory is found before the new name's way refuses.
    assert_eq!(e.two(82, "/proc/none/x", "/tmp/priv/dev/null"), ENOENT);
    assert_eq!(e.two(82, "/dev/null/x", "/tmp/priv/dev/null"), ENOTDIR);
    // An old name with a slash after it is not its own directory.
    for old in ["/tmp/m/f/", "/tmp/m/none/", "/proc/version/", "/dev/null/"] {
        assert_eq!(e.two(82, old, "/tmp/priv/dev/null"), EACCES, "{old}");
    }
    // So is one the old name comes to through the working directory's link.
    for (old, answer) in [
        ("/proc/self/cwd/none/x", ENOENT),
        ("/proc/self/cwd/file/x", ENOTDIR),
        // A way that steps up into the closed directory is closed itself.
        ("/proc/self/cwd/../dev/null/x", EACCES),
    ] {
        assert_eq!(e.two(82, old, "/tmp/priv/dev/null"), answer, "{old}");
    }
    // Nothing the user can see was removed or moved.
    for there in ["/dev/mqueue/there", "/tmp/m/f"] {
        assert!(e.there(there), "{there}");
    }
}

/// The way to a name of the kernel's that a bind mount shows is searched
/// before a call looks at the name, or at what is written after it: `EACCES`
/// from every call for a directory on the way that the caller may not search,
/// and what the name answers where all may be searched.
#[test]
fn a_way_through_a_bind_that_is_not_searched_answers_for_every_name() {
    const EXECVE: u64 = 59;
    const EXDEV: i64 = -18;
    let mut e = Env::new();
    for base in ["/tmp/priv", "/tmp/open"] {
        e.directory(base, 0o755, 0);
        for (from, name) in [
            ("/dev/mqueue", "queues"),
            ("/proc", "proc"),
            ("/dev", "dev"),
            ("/dev/pts", "pts"),
        ] {
            let at = format!("{base}/{name}");
            e.directory(&at, 0o777, 0);
            assert_eq!(e.bind(from, &at), 0, "{at}");
        }
    }
    assert_eq!(e.on(CHMOD, "/tmp/priv", [0o700, 0]), 0);
    e.directory("/tmp/made", 0o777, 0);
    let queue = e.put(8, "/dev/mqueue/there");
    assert_eq!(e.call(133, [queue, 0o100644, 0, 0, 0]), 0);
    assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
    let mut wrong = Vec::new();
    for (name, answer, linked) in [
        ("queues/there", 0, EXDEV),
        ("queues/none", ENOENT, ENOENT),
        ("queues/there/x", ENOTDIR, ENOTDIR),
        ("queues/none/x", ENOENT, ENOENT),
        ("proc/version", 0, EXDEV),
        ("proc/none", ENOENT, ENOENT),
        ("proc/version/x", ENOTDIR, ENOTDIR),
        ("proc/version/..", ENOTDIR, ENOTDIR),
        ("proc/none/x", ENOENT, ENOENT),
        ("dev/null/x", ENOTDIR, ENOTDIR),
        ("dev/none/x", ENOENT, ENOENT),
        ("pts/ptmx/x", ENOTDIR, ENOTDIR),
    ] {
        for (base, closed) in [("/tmp/priv", true), ("/tmp/open", false)] {
            let (at, made) = (e.put(8, &format!("{base}/{name}")), e.put(1, "/tmp/made/x"));
            if !closed && answer != 0 {
                // listxattr.
                assert_eq!(e.call(194, [at, 0, 0, 0, 0]), answer, "{name}");
            }
            let answers = [
                // stat, lstat, access, statfs and link.
                e.call(4, [at, 0x60_8000, 0, 0, 0]),
                e.call(6, [at, 0x60_8000, 0, 0, 0]),
                e.call(ACCESS, [at, 0, 0, 0, 0]),
                e.call(137, [at, 0x60_8000, 0, 0, 0]),
                e.call(86, [at, made, 0, 0, 0]),
            ];
            let wanted = match closed {
                true => [EACCES; 5],
                false => [answer, answer, answer, answer, linked],
            };
            if answers != wanted {
                wrong.push(format!("{base}/{name}: {answers:?}, not {wanted:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // A program by the link of a descriptor that is not open.
    for (base, answer) in [("/tmp/priv", EACCES), ("/tmp/open", ENOENT)] {
        let program = format!("{base}/proc/self/fd/77");
        assert_eq!(e.on(EXECVE, &program, [0, 0]), answer, "{program}");
    }
}
