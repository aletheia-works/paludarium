//! What a Landlock domain lets a program do, seen through the system calls:
//! which rights a move asks for and which error it gets without them, how
//! layers add up, and what a TCP address is refused for.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const WRITE_CALL: u64 = 1;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const SOCKET: u64 = 41;
const CONNECT: u64 = 42;
const SENDTO: u64 = 44;
const BIND: u64 = 49;
const LISTEN: u64 = 50;
const FTRUNCATE: u64 = 77;
const MKDIR: u64 = 83;
const RENAME: u64 = 82;
const LINK: u64 = 86;
const UNLINK: u64 = 87;
const SYMLINK: u64 = 88;
const SETXATTR: u64 = 188;
const RENAMEAT2: u64 = 316;
const CREATE_RULESET: u64 = 444;
const ADD_RULE: u64 = 445;
const RESTRICT_SELF: u64 = 446;

const FDCWD: u64 = -100_i64 as u64;
const O_PATH: u64 = 0o10_000_000;
const EXCHANGE: u64 = 2;
const WHITEOUT: u64 = 4;
const STREAM: u64 = 1;
const DGRAM: u64 = 2;

// LANDLOCK_ACCESS_FS_*.
const EXECUTE: u64 = 1 << 0;
const WRITE: u64 = 1 << 1;
const READ: u64 = 1 << 2;
const RMDIR: u64 = 1 << 4;
const RMFILE: u64 = 1 << 5;
const MKDIRS: u64 = 1 << 7;
const MKFILE: u64 = 1 << 8;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
const RESOLVE_UNIX: u64 = 1 << 16;
/// All that moving and replacing files and directories asks for.
const MOVE: u64 = RMDIR | RMFILE | MKDIRS | MKFILE | REFER;
// LANDLOCK_ACCESS_NET_*.
const BIND_TCP: u64 = 1 << 0;
const CONNECT_TCP: u64 = 1 << 1;
const BIND_UDP: u64 = 1 << 2;
const SEND_UDP: u64 = 1 << 3;

const ENOENT: i64 = -2;
const EACCES: i64 = -13;
const EXDEV: i64 = -18;
const EINVAL: i64 = -22;
const EPROTOTYPE: i64 = -91;
const EOPNOTSUPP: i64 = -95;
const EAFNOSUPPORT: i64 = -97;
const ECONNREFUSED: i64 = -111;

/// A layer: the rights it handles, and its rules.
type Layer<'a> = (u64, &'a [(&'a str, u64)]);

impl Env {
    fn words(&self, slot: u64, words: &[u64]) -> u64 {
        let at = self.put(slot, "");
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        self.m.write(GuestAddr(at), &bytes).unwrap();
        at
    }
    fn ruleset(&mut self, attr: &[u64]) -> i64 {
        let at = self.words(0x50, attr);
        self.call(CREATE_RULESET, [at, attr.len() as u64 * 8, 0, 0, 0])
    }
    /// A rule of `ruleset` that allows `rights` on and beneath `path`.
    fn beneath(&mut self, ruleset: i64, path: &str, rights: u64) -> i64 {
        let parent = self.on(OPEN, path, [O_PATH, 0]);
        assert!(parent >= 0, "{path}");
        let at = self.words(0x50, &[rights, parent as u64]);
        let got = self.call(ADD_RULE, [ruleset as u64, 1, at, 0, 0]);
        self.call(CLOSE, [parent as u64, 0, 0, 0, 0]);
        got
    }
    fn port(&mut self, ruleset: i64, port: u64, rights: u64) {
        let at = self.words(0x50, &[rights, port]);
        assert_eq!(self.call(ADD_RULE, [ruleset as u64, 2, at, 0, 0]), 0);
    }
    fn enforce(&mut self, ruleset: i64) {
        assert!(ruleset >= 0, "{ruleset}");
        let ruleset = ruleset as u64;
        assert_eq!(self.call(RESTRICT_SELF, [ruleset, 0, 0, 0, 0]), 0);
        self.call(CLOSE, [ruleset, 0, 0, 0, 0]);
    }
    fn restrict(&mut self, layers: &[Layer<'_>]) {
        for (handled, rules) in layers {
            let ruleset = self.ruleset(&[*handled]);
            for (path, rights) in *rules {
                assert_eq!(self.beneath(ruleset, path, *rights), 0, "{path}");
            }
            self.enforce(ruleset);
        }
    }
    /// `renameat2` with `flags`.
    fn moved(&mut self, (old, new): (&str, &str), flags: u64) -> i64 {
        let (old, new) = (self.put(0, old), self.put(1, new));
        self.call(RENAMEAT2, [FDCWD, old, FDCWD, new, flags])
    }
    /// In `base`: directories `a`, with a file `f` and a directory `d`, and
    /// `b`, with a file `g` and a directory `e`.
    fn two_directories(&mut self, base: &str) {
        for dir in ["", "/a", "/a/d", "/b", "/b/e"] {
            assert_eq!(self.on(MKDIR, &format!("{base}{dir}"), [0o755, 0]), 0);
        }
        self.make(&format!("{base}/a/f"));
        self.make(&format!("{base}/b/g"));
    }
    fn unix(&mut self, kind: u64) -> u64 {
        let fd = self.call(SOCKET, [1, kind, 0, 0, 0]);
        assert!(fd >= 0, "{fd}");
        fd as u64
    }
    /// The address of `path` at `slot`, and its length.
    fn address(&self, slot: u64, path: &str) -> (u64, u64) {
        let at = self.put(slot, &format!("\u{1}\0{path}"));
        (at, path.len() as u64 + 3)
    }
    /// A socket of `kind` bound to `path`, listening if a stream's.
    fn serve(&mut self, kind: u64, path: &str) -> u64 {
        let fd = self.unix(kind);
        let (at, len) = self.address(0x50, path);
        assert_eq!(self.call(BIND, [fd, at, len, 0, 0]), 0, "{path}");
        if kind == STREAM {
            assert_eq!(self.call(LISTEN, [fd, 8, 0, 0, 0]), 0);
        }
        fd
    }
    /// What a new socket of `kind` gets that connects to `path`.
    fn connects(&mut self, kind: u64, path: &str) -> i64 {
        let fd = self.unix(kind);
        let (at, len) = self.address(0x50, path);
        let got = self.call(CONNECT, [fd, at, len, 0, 0]);
        self.call(CLOSE, [fd, 0, 0, 0, 0]);
        got
    }
    /// What `fd` gets that sends a byte to `path`.
    fn sends(&mut self, fd: u64, path: &str) -> i64 {
        let (at, len) = self.address(0x50, path);
        self.send(fd, at, [at, len])
    }
    /// `sendto` of the byte at `at`, to the address and length `to`.
    fn send(&mut self, fd: u64, at: u64, to: [u64; 2]) -> i64 {
        self.call6(SENDTO, [fd, at, 1, 0, to[0], to[1]])
    }
}

#[derive(Clone, Copy, Debug)]
enum How {
    Link,
    Rename,
    Flags(u64),
}
use How::{Flags, Link, Rename};

const A: &str = "/tmp/t/a";
const B: &str = "/tmp/t/b";
const T: &str = "/tmp/t";
const F: &str = "/tmp/t/a/f";
const D: &str = "/tmp/t/a/d";
const G: &str = "/tmp/t/b/g";
const E: &str = "/tmp/t/b/e";
/// A name in `b` that is not there.
const NEW: &str = "/tmp/t/b/new";

/// The layers, the move of a name to another, and what it gets.
type Case<'a> = (&'a [Layer<'a>], How, (&'a str, &'a str), i64);

/// Makes each move in a file system of its own.
#[track_caller]
fn expect(cases: &[Case<'_>]) {
    for (layers, how, names, want) in cases {
        let mut e = Env::new();
        e.two_directories(T);
        e.restrict(layers);
        let got = match how {
            Link => e.two(LINK, names.0, names.1),
            Rename => e.two(RENAME, names.0, names.1),
            Flags(flags) => e.moved(*names, *flags),
        };
        assert_eq!(got, *want, "{how:?} {names:?} {layers:x?}");
    }
}

/// Within a directory: the right to make the new name and, for a rename, to
/// remove the old one and what it replaces; `REFER` is not asked for, and
/// what is missing is `EACCES`.
#[test]
fn a_move_within_a_directory_needs_to_make_and_remove() {
    let here = (F, "/tmp/t/a/x");
    let dir = (D, "/tmp/t/a/x");
    expect(&[
        (&[(MOVE, &[(A, MKFILE | RMFILE)])], Rename, here, 0),
        (&[(MOVE, &[(A, MKFILE)])], Rename, here, EACCES),
        (&[(MOVE, &[(A, RMFILE)])], Rename, here, EACCES),
        (&[(MOVE, &[(A, MKFILE)])], Link, here, 0),
        (&[(MOVE, &[(A, RMFILE)])], Link, here, EACCES),
        (&[(MOVE, &[(A, MKDIRS | RMDIR)])], Rename, dir, 0),
        (&[(MOVE, &[(A, MKFILE | RMFILE)])], Rename, dir, EACCES),
        // Half from the directory's rule, half from one above it.
        (&[(MOVE, &[(A, MKFILE), (T, RMFILE)])], Rename, here, 0),
        // The file's own rule is not its directory's.
        (&[(EXECUTE | RMFILE, &[(F, EXECUTE)])], Rename, here, EACCES),
        // What no layer handles is not asked for.
        (&[(READ, &[])], Rename, here, 0),
        // Each of two layers gives what it handles.
        (
            &[(MKFILE, &[(A, MKFILE)]), (RMFILE, &[(A, RMFILE)])],
            Rename,
            here,
            0,
        ),
        (
            &[(MKFILE, &[(A, MKFILE)]), (MKFILE, &[(B, MKFILE)])],
            Rename,
            here,
            EACCES,
        ),
        // An exchange makes and removes both.
        (
            &[(MOVE, &[(A, MKFILE | RMFILE | MKDIRS | RMDIR)])],
            Flags(EXCHANGE),
            (F, D),
            0,
        ),
        (
            &[(MOVE, &[(A, MKFILE | RMFILE | MKDIRS)])],
            Flags(EXCHANGE),
            (F, D),
            EACCES,
        ),
        (
            &[(MOVE, &[(A, MKFILE | RMFILE | RMDIR)])],
            Flags(EXCHANGE),
            (F, D),
            EACCES,
        ),
        // A name that is not there is, before any right.
        (
            &[(MOVE, &[])],
            Rename,
            ("/tmp/t/a/no", "/tmp/t/a/x"),
            ENOENT,
        ),
        (&[(MOVE, &[])], Flags(EXCHANGE), here, ENOENT),
    ]);
}

/// Between directories: `REFER` on both, without which the move is `EXDEV`;
/// a missing right to make or remove is `EACCES` first.
#[test]
fn a_move_between_directories_needs_refer_on_both() {
    let to = (F, NEW);
    let makes = MKFILE | REFER;
    let removes = RMFILE | REFER;
    expect(&[
        (&[(MOVE, &[(A, removes), (B, makes)])], Rename, to, 0),
        (&[(MOVE, &[(A, RMFILE), (B, makes)])], Rename, to, EXDEV),
        (&[(MOVE, &[(A, removes), (B, MKFILE)])], Rename, to, EXDEV),
        (&[(MOVE, &[(A, REFER), (B, makes)])], Rename, to, EACCES),
        (&[(MOVE, &[(A, removes), (B, REFER)])], Rename, to, EACCES),
        (&[(MOVE, &[(A, RMFILE), (B, REFER)])], Rename, to, EACCES),
        (&[(MOVE, &[(B, makes)])], Rename, to, EACCES),
        (&[(MOVE, &[(T, removes), (B, MKFILE)])], Rename, to, 0),
        // A link removes nothing.
        (&[(MOVE, &[(A, REFER), (B, makes)])], Link, to, 0),
        (&[(MOVE, &[(B, makes)])], Link, to, EXDEV),
        (&[(MOVE, &[(A, REFER), (B, REFER)])], Link, to, EACCES),
        // A layer that handles any file right denies `REFER`, though its
        // ruleset did not name it.
        (&[(READ, &[(T, READ)])], Rename, to, EXDEV),
        (&[(READ, &[])], Link, to, EXDEV),
        (
            &[(MOVE, &[(T, MOVE)]), (READ, &[(T, READ)])],
            Rename,
            to,
            EXDEV,
        ),
        // The name a rename replaces is removed there.
        (
            &[(MOVE, &[(A, removes), (B, makes)])],
            Rename,
            (F, G),
            EACCES,
        ),
        (
            &[(MOVE, &[(A, removes), (B, makes | RMFILE)])],
            Rename,
            (F, G),
            0,
        ),
        (
            &[(MOVE, &[(A, RMDIR | REFER), (B, MKDIRS | REFER)])],
            Rename,
            (D, E),
            EACCES,
        ),
        (&[(MOVE, &[(T, MKDIRS | RMDIR | REFER)])], Rename, (D, E), 0),
        // An exchange removes and makes on both sides, each what is there;
        // with all of that here, the directory still gains rights in `a`.
        (
            &[(MOVE, &[(A, removes | MKDIRS), (B, MKFILE | RMDIR | REFER)])],
            Flags(EXCHANGE),
            (F, E),
            EXDEV,
        ),
        (
            &[(MOVE, &[(A, removes | makes), (B, MKFILE | RMDIR | REFER)])],
            Flags(EXCHANGE),
            (F, E),
            EACCES,
        ),
        (
            &[(MOVE, &[(A, removes | MKDIRS), (B, makes | RMFILE)])],
            Flags(EXCHANGE),
            (F, E),
            EACCES,
        ),
        // A whiteout is made where the file was; no file system here has
        // them (`EINVAL`), which comes after Landlock.
        (
            &[(MOVE, &[(A, removes), (B, makes)])],
            Flags(WHITEOUT),
            to,
            EACCES,
        ),
        (
            &[(MOVE, &[(A, removes | MKFILE), (B, makes)])],
            Flags(WHITEOUT),
            to,
            EINVAL,
        ),
    ]);
}

/// A file does not move to where a rule would allow on it what is denied
/// where it is: `EXDEV`, after a missing right to make or remove.
#[test]
fn a_move_gains_no_right() {
    let to = (F, NEW);
    let dir = (D, NEW);
    let all = MOVE | READ | WRITE | EXECUTE;
    let moves: (&str, u64) = (T, MOVE);
    expect(&[
        (&[(all, &[moves])], Rename, to, 0),
        (&[(all, &[moves, (B, READ)])], Rename, to, EXDEV),
        (&[(all, &[moves, (B, READ)])], Link, to, EXDEV),
        (
            &[(all, &[moves, (A, READ | WRITE), (B, READ)])],
            Rename,
            to,
            0,
        ),
        (&[(all, &[moves, (A, READ), (B, WRITE)])], Rename, to, EXDEV),
        // What is allowed above both is no gain.
        (&[(all, &[moves, (T, READ), (B, READ)])], Rename, to, 0),
        (&[(all, &[moves, ("/", READ), (B, READ)])], Rename, to, 0),
        // The file's own rule goes with it; its replaced one's does not.
        (&[(all, &[moves, (F, READ), (B, READ)])], Rename, to, 0),
        (&[(all, &[moves, (F, WRITE), (B, READ)])], Rename, to, EXDEV),
        (&[(all, &[moves, (G, READ)])], Rename, (F, G), 0),
        // To make names means nothing for a file, but does for a directory.
        (&[(all, &[(A, MOVE & !MKDIRS), (B, MOVE)])], Rename, to, 0),
        (
            &[(all, &[(A, MOVE & !MKFILE), (B, MOVE)])],
            Rename,
            dir,
            EXDEV,
        ),
        (&[(all, &[(A, MOVE), (B, MOVE)])], Rename, dir, 0),
        // With a right to make missing as well.
        (
            &[(all, &[(A, MOVE), (B, MOVE & !MKFILE | READ)])],
            Rename,
            to,
            EACCES,
        ),
        // An exchange may gain on neither side.
        (
            &[(all, &[moves, (A, READ)])],
            Flags(EXCHANGE),
            (F, G),
            EXDEV,
        ),
        (
            &[(all, &[moves, (B, READ)])],
            Flags(EXCHANGE),
            (F, G),
            EXDEV,
        ),
        (
            &[(all, &[moves, (A, READ), (G, READ)])],
            Flags(EXCHANGE),
            (F, G),
            0,
        ),
        (
            &[(all, &[(A, MOVE), (B, MOVE & !MKFILE)])],
            Flags(EXCHANGE),
            (D, E),
            EXDEV,
        ),
        // Each layer is asked on its own: one that allows the right on both
        // does not make up for one that does not.
        (
            &[
                (all, &[moves, (T, READ)]),
                (MOVE | READ, &[moves, (B, READ)]),
            ],
            Rename,
            to,
            EXDEV,
        ),
        (
            &[
                (MOVE | READ, &[moves, (A, READ), (B, READ)]),
                (MOVE | WRITE, &[moves, (T, WRITE)]),
            ],
            Rename,
            to,
            0,
        ),
    ]);
}

/// Landlock looks at a rename before the caller's permissions on the
/// directories do (`security_path_rename` before `vfs_rename`'s
/// `may_delete`): where both refuse, Landlock's `EXDEV` is what the rename
/// gets, not `EACCES`. Its name checks still come first.
#[test]
fn a_rename_meets_landlock_before_the_permissions() {
    const SETRESUID: u64 = 117;
    let mut e = Env::new();
    e.two_directories(T);
    // Neither directory gives the move `REFER`.
    e.restrict(&[(MOVE, &[(A, RMFILE), (B, MKFILE)])]);
    // As nobody, who may write in neither directory.
    assert_eq!(e.call(SETRESUID, [65534, 65534, 65534, 0, 0]), 0);
    assert_eq!(e.two(RENAME, F, NEW), EXDEV);
    // Within one directory Landlock asks no `REFER`, so the permission
    // refuses.
    assert_eq!(e.two(RENAME, F, "/tmp/t/a/x"), EACCES);
    // A name that is not there, before either.
    assert_eq!(e.two(RENAME, "/tmp/t/a/no", NEW), ENOENT);
}

/// On another mount than the root's, a right `/` allows does not say that
/// the file had it, unless `/`'s rule leaves nothing to ask.
#[test]
fn a_rule_on_the_root_does_not_excuse_a_gain_on_another_mount() {
    let all = MOVE | READ | WRITE;
    for (root, want) in [(READ, EXDEV), (READ | WRITE, 0), (MOVE | READ | WRITE, 0)] {
        let mut e = Env::new();
        e.two_directories("/tmp/m/t");
        e.restrict(&[(
            all,
            &[("/tmp/m/t", MOVE), ("/tmp/m/t/b", READ), ("/", root)],
        )]);
        let got = e.two(RENAME, "/tmp/m/t/a/f", "/tmp/m/t/b/new");
        assert_eq!(got, want, "{root:#x}");
    }
    // A directory above the mount, but for the root, does.
    let mut e = Env::new();
    e.two_directories("/tmp/m/t");
    e.restrict(&[(
        all,
        &[("/tmp/m/t", MOVE), ("/tmp/m/t/b", READ), ("/tmp", READ)],
    )]);
    let got = e.two(RENAME, "/tmp/m/t/a/f", "/tmp/m/t/b/new");
    assert_eq!(got, 0);
    // The rights the move itself needs may come from `/`.
    let mut e = Env::new();
    e.two_directories("/tmp/m/t");
    e.restrict(&[(all, &[("/", MOVE)])]);
    let got = e.two(RENAME, "/tmp/m/t/a/f", "/tmp/m/t/b/new");
    assert_eq!(got, 0);
}

/// An open asks every layer for each right its mode needs, from any of the
/// rules on the file and above it, and keeps whether it may be truncated.
#[test]
fn an_open_adds_up_the_rules_above_the_file() {
    const RDWR: u64 = 2;
    let both = READ | WRITE | TRUNCATE;
    let cases: [(&[Layer<'_>], i64, i64); 7] = [
        (&[(both, &[(F, READ), (A, WRITE), ("/", TRUNCATE)])], 0, 0),
        (&[(both, &[(F, READ), (A, WRITE)])], 0, EACCES),
        (&[(both, &[(F, READ), (B, WRITE)])], EACCES, 0),
        (&[(READ, &[(A, READ)]), (WRITE, &[(T, WRITE)])], 0, 0),
        (&[(READ, &[(A, READ)]), (READ, &[(B, READ)])], EACCES, 0),
        (
            &[
                (TRUNCATE, &[(A, TRUNCATE)]),
                (TRUNCATE | READ, &[(A, READ)]),
            ],
            0,
            EACCES,
        ),
        (&[(MOVE, &[])], 0, 0),
    ];
    for (layers, opens, truncates) in cases {
        let mut e = Env::new();
        e.two_directories(T);
        e.restrict(layers);
        let fd = e.on(OPEN, F, [RDWR, 0]);
        assert_eq!(fd.min(0), opens, "{layers:x?}");
        if fd >= 0 {
            let got = e.call(FTRUNCATE, [fd as u64, 0, 0, 0, 0]);
            assert_eq!(got, truncates, "{layers:x?}");
        }
    }
}

/// A file that an open makes where links lead is made in its own directory,
/// and that one is asked for the right, by however many links it comes.
#[test]
fn a_file_made_through_links_is_asked_of_its_own_directory() {
    const CREATE: u64 = 0o101;
    for (opened, links) in [
        ("/tmp/yes/one", &[("/tmp/no/new", "/tmp/yes/one")][..]),
        ("/tmp/yes/one", &[("../no/new", "/tmp/yes/one")]),
        (
            "/tmp/yes/two",
            &[("/tmp/no/new", "/tmp/yes/one"), ("one", "/tmp/yes/two")],
        ),
        (
            "/tmp/yes/far",
            &[
                ("/tmp/no/new", "/tmp/yes/one"),
                ("/dev/../tmp/yes/one", "/tmp/yes/far"),
            ],
        ),
        (
            "/tmp/yes/far",
            &[
                ("../no/new", "/tmp/yes/one"),
                ("one", "/tmp/yes/two"),
                ("/dev/../tmp/yes/two", "/tmp/yes/far"),
            ],
        ),
    ] {
        for allowed in [false, true] {
            let mut e = Env::new();
            for dir in ["/tmp/yes", "/tmp/no"] {
                assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
            }
            for (to, at) in links {
                assert_eq!(e.two(SYMLINK, to, at), 0);
            }
            let rules = [("/tmp/yes", MKFILE), ("/tmp/no", MKFILE)];
            e.restrict(&[(MKFILE, &rules[..1 + usize::from(allowed)])]);
            let made = e.on(OPEN, opened, [CREATE, 0o644]);
            let there = e.on(OPEN, "/tmp/no/new", [O_PATH, 0]);
            let what = format!("{opened} by {links:?}, allowed {allowed}");
            if allowed {
                assert!(made >= 0 && there >= 0, "{what}: {made} {there}");
            } else {
                assert_eq!((made, there), (EACCES, ENOENT), "{what}");
            }
            // One named in the directory that has the right is made.
            assert!(e.on(OPEN, "/tmp/yes/plain", [CREATE, 0o644]) >= 0);
        }
    }
}

/// A read-only mount where links lead is told before Landlock is asked, and
/// a link is read from the caller's root.
#[test]
fn a_file_made_through_links_is_looked_for_as_the_open_does() {
    const CREATE: u64 = 0o101;
    const MOUNT: u64 = 165;
    const CHROOT: u64 = 161;
    const EROFS: i64 = -30;
    let mut e = Env::new();
    for dir in ["/tmp/yes", "/tmp/ro"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    let (at, kind) = (e.put(1, "/tmp/ro"), e.put(2, "tmpfs"));
    assert_eq!(e.call(MOUNT, [at, at, kind, 1, 0]), 0);
    assert_eq!(e.two(SYMLINK, "/tmp/ro/new", "/tmp/yes/one"), 0);
    assert_eq!(e.two(SYMLINK, "/dev/../tmp/yes/one", "/tmp/yes/far"), 0);
    e.restrict(&[(MKFILE, &[("/tmp/yes", MKFILE)])]);
    for name in ["/tmp/ro/new", "/tmp/yes/one", "/tmp/yes/far"] {
        assert_eq!(e.on(OPEN, name, [CREATE, 0o644]), EROFS, "{name}");
    }

    for allowed in [false, true] {
        let mut e = Env::new();
        for dir in [
            "/tmp/r",
            "/tmp/r/dev",
            "/tmp/r/tmp",
            "/tmp/r/tmp/yes",
            "/tmp/r/tmp/no",
        ] {
            assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        }
        // The same names outside the root, where no rule is.
        for dir in ["/tmp/yes", "/tmp/no"] {
            assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        }
        let (from, at) = (e.put(0, "/dev"), e.put(1, "/tmp/r/dev"));
        assert_eq!(e.call(MOUNT, [from, at, 0, 4096, 0]), 0);
        assert_eq!(e.two(SYMLINK, "/tmp/no/new", "/tmp/r/tmp/yes/one"), 0);
        assert_eq!(
            e.two(SYMLINK, "/dev/../tmp/yes/one", "/tmp/r/tmp/yes/far"),
            0
        );
        assert_eq!(e.on(CHROOT, "/tmp/r", [0, 0]), 0);
        assert_eq!(e.on(80, "/", [0, 0]), 0);
        let rules = [("/tmp/yes", MKFILE), ("/tmp/no", MKFILE)];
        e.restrict(&[(MKFILE, &rules[..1 + usize::from(allowed)])]);
        let made = e.on(OPEN, "/tmp/yes/far", [CREATE, 0o644]);
        let there = e.on(OPEN, "/tmp/no/new", [O_PATH, 0]);
        if allowed {
            assert!(made >= 0 && there >= 0, "{made} {there}");
        } else {
            assert_eq!((made, there), (EACCES, ENOENT));
        }
    }
}

/// What `bind` and `connect` of a TCP socket are refused for, where no rule
/// allows the port: a short address, then a family of another kind, then
/// the port.
#[test]
fn a_tcp_address_is_looked_at_before_its_port() {
    const UNSPEC: u16 = 0;
    const UNIX: u16 = 1;
    const V4: u16 = 2;
    const V6: u16 = 10;
    const UNSHARE: u64 = 272;
    const CLONE_NEWNET: u64 = 0x4000_0000;
    let mut e = Env::new();
    // A network, with nothing in it.
    assert_eq!(e.call(UNSHARE, [CLONE_NEWNET, 0, 0, 0, 0]), 0);
    let first = e.ruleset(&[0, BIND_TCP | CONNECT_TCP]);
    e.port(first, 80, BIND_TCP | CONNECT_TCP);
    e.port(first, 81, BIND_TCP | CONNECT_TCP);
    e.enforce(first);
    let second = e.ruleset(&[0, BIND_TCP]);
    e.port(second, 81, BIND_TCP);
    e.enforce(second);
    // A layer that handles no TCP right changes nothing.
    e.restrict(&[(READ, &[("/tmp", READ)])]);

    let check = |e: &mut Env, v6: bool, n: u64, family: u16, port: u16, ip: u8, len: u64| {
        let fd = e.call(SOCKET, [if v6 { 10 } else { 2 }, 1, 0, 0, 0]);
        assert!(fd >= 0, "{fd}");
        let mut raw = [0u8; 28];
        raw[..2].copy_from_slice(&family.to_le_bytes());
        raw[2..4].copy_from_slice(&port.to_be_bytes());
        raw[4] = ip;
        let at = e.put(0x50, "");
        e.m.write(GuestAddr(at), &raw).unwrap();
        let got = e.call(n, [fd as u64, at, len, 0, 0]);
        e.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
        got
    };
    // (IPv6 socket, family, length): what `bind` and `connect` to port 9 get.
    for (v6, family, len, binds, connects) in [
        (false, V4, 1, EINVAL, EINVAL),
        (false, V4, 15, EINVAL, EINVAL),
        (false, V4, 16, EACCES, EACCES),
        (false, V6, 23, EINVAL, EINVAL),
        (false, V6, 28, EINVAL, EINVAL),
        (false, UNSPEC, 15, EINVAL, 0),
        (false, UNSPEC, 16, EACCES, 0),
        (true, V4, 15, EINVAL, EINVAL),
        (true, V4, 16, EINVAL, EINVAL),
        (true, V4, 28, EINVAL, EINVAL),
        (true, V6, 23, EINVAL, EINVAL),
        (true, V6, 24, EACCES, EACCES),
        (true, V6, 28, EACCES, EACCES),
        (true, UNSPEC, 23, EINVAL, 0),
        (true, UNSPEC, 24, EAFNOSUPPORT, 0),
        (false, UNIX, 16, EAFNOSUPPORT, EAFNOSUPPORT),
        (true, UNIX, 28, EAFNOSUPPORT, EAFNOSUPPORT),
    ] {
        let case = (v6, family, len);
        assert_eq!(
            check(&mut e, v6, BIND, family, 9, 0, len),
            binds,
            "{case:?}"
        );
        let got = check(&mut e, v6, CONNECT, family, 9, 0, len);
        assert_eq!(got, connects, "{case:?}");
    }
    // An address of no family that is not 0.0.0.0, whatever its port.
    for port in [9, 81] {
        let got = check(&mut e, false, BIND, UNSPEC, port, 127, 16);
        assert_eq!(got, EAFNOSUPPORT);
    }
    // Every layer that handles the right has to allow the port.
    for (port, binds) in [(80, true), (81, false)] {
        let got = check(&mut e, false, BIND, V4, port, 0, 16);
        assert_eq!(got == EACCES, binds, "{port}: {got}");
        let got = check(&mut e, false, CONNECT, V4, port, 127, 16);
        assert_ne!(got, EACCES, "{port}");
    }
}

/// ABI 9: a socket's file is found by `connect` and by a send only where a
/// rule allows `RESOLVE_UNIX`, unless a thread of the same domain or of one
/// below it made the socket.
#[test]
fn a_socket_file_is_resolved_only_where_a_rule_allows_it() {
    let mut e = Env::new();
    for dir in ["/tmp/open", "/tmp/shut"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    for (kind, name) in [(STREAM, "s"), (DGRAM, "d")] {
        e.serve(kind, &format!("/tmp/open/{name}"));
        e.serve(kind, &format!("/tmp/shut/{name}"));
        e.serve(kind, &format!("/tmp/shut/{name}2"));
    }
    assert_eq!(e.two(SYMLINK, "/tmp/shut/s", "/tmp/open/link"), 0);
    e.make("/tmp/shut/file");
    // Descriptors of both directories and of sockets' files there, one of
    // them removed.
    e.serve(STREAM, "/tmp/shut/gone");
    let [open, shut, held, gone] = ["/tmp/open", "/tmp/shut", "/tmp/shut/s", "/tmp/shut/gone"]
        .map(|path| e.on(OPEN, path, [O_PATH, 0]));
    assert_eq!(e.on(UNLINK, "/tmp/shut/gone", [0, 0]), 0);
    let before = e.unix(DGRAM);
    let (at, len) = e.address(0x50, "/tmp/shut/d");
    assert_eq!(e.call(CONNECT, [before, at, len, 0, 0]), 0);

    assert_eq!(e.ruleset(&[1 << 17]), EINVAL);
    let ruleset = e.ruleset(&[RESOLVE_UNIX]);
    assert_eq!(e.beneath(ruleset, "/tmp/open", RESOLVE_UNIX), 0);
    // A right that a file's own rule may give, too.
    assert_eq!(e.beneath(ruleset, "/tmp/shut/s2", RESOLVE_UNIX), 0);
    assert_eq!(e.beneath(ruleset, "/tmp/shut/d2", RESOLVE_UNIX), 0);
    e.enforce(ruleset);

    let socket = e.unix(DGRAM);
    for (path, kind, want) in [
        ("/tmp/open/s", STREAM, 0),
        ("/tmp/open/d", DGRAM, 0),
        ("/tmp/shut/s2", STREAM, 0),
        ("/tmp/shut/d2", DGRAM, 0),
        ("/tmp/shut/s", STREAM, EACCES),
        ("/tmp/shut/d", DGRAM, EACCES),
        // Where the link leads decides, not where it is.
        ("/tmp/open/link", STREAM, EACCES),
        // What is wrong with the file or the socket comes first.
        ("/tmp/shut/file", STREAM, ECONNREFUSED),
        ("/tmp/shut/s", DGRAM, EPROTOTYPE),
    ] {
        assert_eq!(e.connects(kind, path), want, "{path}");
        if kind == DGRAM {
            let sent = if want == 0 { 1 } else { want };
            assert_eq!(e.sends(socket, path), sent, "{path}");
        }
    }
    // A link of /proc leads past no rule.
    for (link, want) in [
        (format!("{open}/s"), 0),
        (format!("{shut}/s2"), 0),
        (format!("{shut}/s"), EACCES),
        (held.to_string(), EACCES),
        (gone.to_string(), EACCES),
    ] {
        let path = format!("/proc/self/fd/{link}");
        assert_eq!(e.connects(STREAM, &path), want, "{path}");
    }
    // One connected before looks up no file.
    assert_eq!(e.send(before, at, [0, 0]), 1);

    // A socket this domain made is in reach without a rule, for it and for a
    // domain below; to the one below, its own is and this one's is not if it
    // handles the right as well.
    e.serve(STREAM, "/tmp/shut/mine");
    assert_eq!(e.connects(STREAM, "/tmp/shut/mine"), 0);
    let other = e.ruleset(&[1 << 2]);
    e.enforce(other);
    assert_eq!(e.connects(STREAM, "/tmp/shut/mine"), 0);
    let nested = e.ruleset(&[RESOLVE_UNIX]);
    e.enforce(nested);
    assert_eq!(e.connects(STREAM, "/tmp/shut/mine"), EACCES);
    assert_eq!(e.connects(STREAM, "/tmp/open/s"), EACCES);
    e.serve(STREAM, "/tmp/shut/nested");
    assert_eq!(e.connects(STREAM, "/tmp/shut/nested"), 0);
}

/// A descriptor of a bound socket's file is the file's, whose attributes
/// are its file system's; the socket's own takes only `user.*` ones.
#[test]
fn an_o_path_descriptor_of_a_socket_file_has_the_files_attributes() {
    let mut e = Env::new();
    let socket = e.serve(DGRAM, "/tmp/x");
    let file = e.on(OPEN, "/tmp/x", [O_PATH, 0]);
    assert!(file >= 0, "{file}");
    for (fd, want) in [(file as u64, 0), (socket, EOPNOTSUPP)] {
        let path = e.put(0, &format!("/proc/self/fd/{fd}"));
        for (name, want) in [("trusted.a", want), ("user.a", 0)] {
            let name = e.put(1, name);
            assert_eq!(e.call(SETXATTR, [path, name, path, 1, 0]), want, "{fd}");
        }
    }
}

const IOCTL: u64 = 16;
const SENDFILE: u64 = 40;
const SENDMSG: u64 = 46;
const UNSHARE: u64 = 272;
const UNSPEC: u16 = 0;
const V4: u16 = 2;
const V6: u16 = 10;
const EFAULT: i64 = -14;
const EDESTADDRREQ: i64 = -89;

impl Env {
    /// A network of its own, its loopback up.
    fn network(&mut self) {
        assert_eq!(self.call(UNSHARE, [0x4000_0000, 0, 0, 0, 0]), 0);
        let fd = self.inet(V4, DGRAM);
        // SIOCSIFFLAGS of `lo`, IFF_UP
        let at = self.words(0x50, &[u64::from_le_bytes(*b"lo\0\0\0\0\0\0"), 0, 1, 0, 0]);
        assert_eq!(self.call(IOCTL, [fd, 0x8914, at, 0, 0]), 0);
    }
    fn inet(&mut self, family: u16, kind: u64) -> u64 {
        let fd = self.call(SOCKET, [u64::from(family), kind, 0, 0, 0]);
        assert!(fd >= 0, "{fd}");
        fd as u64
    }
    /// The loopback's address of `family`, or IPv4's as `AF_UNSPEC` (`any`
    /// for 0.0.0.0), with `port`.
    fn name(&self, family: u16, port: u16, any: bool) -> u64 {
        let mut raw = [0u8; 28];
        raw[..2].copy_from_slice(&family.to_le_bytes());
        raw[2..4].copy_from_slice(&port.to_be_bytes());
        match (family, any) {
            (_, true) => {}
            (V6, _) => raw[23] = 1,
            _ => raw[4..8].copy_from_slice(&[127, 0, 0, 1]),
        }
        let at = self.put(0x51, "");
        self.m.write(GuestAddr(at), &raw).unwrap();
        at
    }
    fn binds(&mut self, fd: u64, family: u16, port: u16) -> i64 {
        let at = self.name(family, port, true);
        self.call(BIND, [fd, at, 28, 0, 0])
    }
    fn joins(&mut self, fd: u64, family: u16, port: u16) -> i64 {
        let at = self.name(family, port, false);
        self.call(CONNECT, [fd, at, 28, 0, 0])
    }
    /// `sendto` of one byte to the address.
    fn datagram(&mut self, fd: u64, family: u16, port: u16) -> i64 {
        let at = self.name(family, port, false);
        self.send(fd, at, [at, 28])
    }
}

/// ABI 10: a UDP socket's `bind` needs the right for its port, and what
/// names a port to send to needs the other for that one.
#[test]
fn a_udp_socket_binds_and_sends_only_to_the_ports_allowed() {
    for family in [V4, V6] {
        let mut e = Env::new();
        e.network();
        let server = e.inet(family, DGRAM);
        assert_eq!(e.binds(server, family, 81), 0);
        let ruleset = e.ruleset(&[0, BIND_UDP | SEND_UDP]);
        e.port(ruleset, 80, BIND_UDP);
        e.port(ruleset, 81, SEND_UDP);
        e.enforce(ruleset);

        let fd = e.inet(family, DGRAM);
        // Port 0 asks for any port, which no rule allows here.
        for port in [0, 81, 9] {
            assert_eq!(e.binds(fd, family, port), EACCES, "{port}");
        }
        // Nor may it take a port on its way: the one it names is allowed.
        assert_eq!(e.joins(fd, family, 81), EACCES);
        assert_eq!(e.datagram(fd, family, 81), EACCES);
        assert_eq!(e.call6(SENDTO, [fd, 0, 0, 0, 0, 0]), EACCES);
        let at = e.put(0x52, "x");
        assert_eq!(e.call(WRITE_CALL, [fd, at, 1, 0, 0]), EACCES);
        // To name no port takes none.
        assert_eq!(e.joins(fd, UNSPEC, 9), 0);

        assert_eq!(e.binds(fd, family, 80), 0);
        assert_eq!(e.datagram(fd, family, 81), 1);
        for port in [80, 9] {
            assert_eq!(e.datagram(fd, family, port), EACCES, "{port}");
            assert_eq!(e.joins(fd, family, port), EACCES, "{port}");
        }
        assert_eq!(e.call(WRITE_CALL, [fd, at, 1, 0, 0]), EDESTADDRREQ);
        assert_eq!(e.joins(fd, family, 81), 0);
        assert_eq!(e.call(WRITE_CALL, [fd, at, 1, 0, 0]), 1);
        assert_eq!(e.call6(SENDTO, [fd, at, 1, 0, 0, 0]), 1);
        // The address of a send counts, not the one connected to.
        assert_eq!(e.datagram(fd, family, 9), EACCES);

        // sendmsg's address, with no data.
        let name = e.name(family, 9, false);
        let header = e.words(0x50, &[name, 28, 0, 0, 0, 0, 0]);
        assert_eq!(e.call(SENDMSG, [fd, header, 0, 0, 0]), EACCES);

        // What is wrong with the address comes first, and the data after.
        let name = e.name(family, 9, false);
        assert_eq!(e.send(fd, name, [name, 1]), EINVAL);
        assert_eq!(e.send(fd, name, [name, 15]), EINVAL);
        assert_eq!(e.send(fd, 8, [name, 28]), EACCES);
        let name = e.name(family, 81, false);
        assert_eq!(e.send(fd, 8, [name, 28]), EFAULT);
    }
}

/// An IPv4 socket sends to an address of no family as to IPv4's, so its port
/// is the one asked for; an IPv6 one may not name such an address at all.
#[test]
fn a_datagram_to_an_address_of_no_family_is_ipv4s() {
    let mut e = Env::new();
    e.network();
    let server = e.inet(V4, DGRAM);
    assert_eq!(e.binds(server, V4, 81), 0);
    let (four, six) = (e.inet(V4, DGRAM), e.inet(V6, DGRAM));
    assert_eq!(e.binds(four, V4, 80), 0);
    assert_eq!(e.binds(six, V6, 82), 0);
    assert_eq!(e.datagram(four, UNSPEC, 81), 1);
    let buffer = e.put(0x52, "");
    let got = e.call6(45, [server, buffer, 8, 0x40, 0, 0]);
    assert_eq!(got, 1);
    let ruleset = e.ruleset(&[0, SEND_UDP]);
    e.port(ruleset, 81, SEND_UDP);
    e.enforce(ruleset);
    assert_eq!(e.datagram(four, UNSPEC, 81), 1);
    assert_eq!(e.datagram(four, UNSPEC, 9), EACCES);
    let name = e.name(UNSPEC, 81, false);
    assert_eq!(e.send(four, name, [name, 15]), EINVAL);
    assert_eq!(e.datagram(six, UNSPEC, 81), EACCES);
}

/// A port a socket takes on its way is asked for only of a layer that
/// handles binding, and a rule for port 0 allows it.
#[test]
fn a_udp_socket_takes_a_port_where_port_0_is_allowed() {
    let mut e = Env::new();
    e.network();
    let ruleset = e.ruleset(&[0, SEND_UDP]);
    e.port(ruleset, 81, SEND_UDP);
    e.enforce(ruleset);
    let fd = e.inet(V4, DGRAM);
    assert_eq!(e.datagram(fd, V4, 81), 1);
    let ruleset = e.ruleset(&[0, BIND_UDP]);
    e.port(ruleset, 0, BIND_UDP);
    e.enforce(ruleset);
    let fd = e.inet(V4, DGRAM);
    assert_eq!(e.joins(fd, V4, 81), 0);
    let fd = e.inet(V4, DGRAM);
    assert_eq!(e.binds(fd, V4, 0), 0);
    let fd = e.inet(V4, DGRAM);
    assert_eq!(e.binds(fd, V4, 7000), EACCES);
    // No TCP socket is asked for a UDP right.
    let fd = e.inet(V4, STREAM);
    assert_eq!(e.binds(fd, V4, 7000), 0);
    assert_eq!(e.joins(fd, V4, 7001), ECONNREFUSED);
}

/// A file sent to a UDP socket is a send of its own, and a TCP socket that
/// would connect as it sends (`MSG_FASTOPEN`) connects.
#[test]
fn other_ways_to_send_ask_as_well() {
    let mut e = Env::new();
    e.network();
    let ruleset = e.ruleset(&[0, BIND_UDP | CONNECT_TCP]);
    e.enforce(ruleset);
    let file = e.on(OPEN, "/tmp/m/f", [1, 0]);
    let at = e.put(0x52, "x");
    assert_eq!(e.call(WRITE_CALL, [file as u64, at, 1, 0, 0]), 1);
    let file = e.on(OPEN, "/tmp/m/f", [0, 0]);
    let fd = e.inet(V4, DGRAM);
    assert_eq!(e.call(SENDFILE, [fd, file as u64, 0, 1, 0]), EACCES);
    let fd = e.inet(V4, STREAM);
    let to = e.name(V4, 81, false);
    let got = e.call6(SENDTO, [fd, at, 1, 0x2000_0000, to, 16]);
    assert_eq!(got, EACCES);
}

/// What `sendmsg` has to read comes first: with a control buffer that is not
/// there, nothing is said of the address.
#[test]
fn a_message_is_read_before_its_address_is_looked_at() {
    let mut e = Env::new();
    e.network();
    let ruleset = e.ruleset(&[0, SEND_UDP]);
    e.enforce(ruleset);
    let fd = e.inet(V4, DGRAM);
    let data = e.put(0x52, "x");
    let part = e.words(0x53, &[data, 1]);
    for (family, len, want) in [(V4, 16, EACCES), (1, 16, EAFNOSUPPORT), (V4, 1, EINVAL)] {
        let to = e.name(family, 81, false);
        for (control, want) in [([8, 24], EFAULT), ([0, 0], want)] {
            let message = e.words(0x54, &[to, len, part, 1, control[0], control[1], 0]);
            let got = e.call(SENDMSG, [fd, message, 0, 0, 0]);
            assert_eq!(
                got, want,
                "family {family}, {len} bytes, control {control:?}"
            );
        }
    }
}

/// The masks and the rule flag that keep denials out of the log: nothing is
/// logged here, so only what is wrong with them shows.
#[test]
fn quiet_masks_and_rules_are_checked_and_allow_nothing() {
    const ENOMSG: i64 = -42;
    const E2BIG: i64 = -7;
    const SIGNAL: u64 = 1 << 1;
    let mut e = Env::new();
    for (attr, want) in [
        (&[READ, BIND_UDP, SIGNAL, WRITE, 0, 0][..], EINVAL),
        (&[READ, BIND_UDP, SIGNAL, 0, SEND_UDP, 0], EINVAL),
        (&[READ, BIND_UDP, SIGNAL, 0, 0, 1], EINVAL),
        (&[0, 0, 0, READ, 0, 0], EINVAL),
        (&[0, 0, 0, 0, 0, 0], ENOMSG),
        (&[READ, 0, 0, READ, 0, 0, 0, 1], E2BIG),
    ] {
        assert_eq!(e.ruleset(attr), want, "{attr:?}");
    }
    let quiet = e.ruleset(&[READ, BIND_UDP, SIGNAL, READ, BIND_UDP, SIGNAL, 0]);
    let files = e.ruleset(&[READ, BIND_UDP, 0, READ]);
    assert!(quiet >= 0 && files >= 0);
    let parent = e.on(OPEN, "/tmp/m/d", [O_PATH, 0]) as u64;
    let mut rule = |ruleset: i64, kind: u64, words: [u64; 2], flags: u64| {
        let at = e.words(0x50, &words);
        e.call(ADD_RULE, [ruleset as u64, kind, at, flags, 0])
    };
    for (ruleset, kind, words, flags, want) in [
        (quiet, 1, [0, parent], 0, ENOMSG),
        (quiet, 1, [0, parent], 1, 0),
        (quiet, 1, [WRITE, parent], 1, EINVAL),
        (quiet, 1, [0, parent], 2, EINVAL),
        (quiet, 1, [0, parent], 3, EINVAL),
        (quiet, 2, [0, 80], 0, ENOMSG),
        (quiet, 2, [0, 80], 1, 0),
        (quiet, 2, [0, 1 << 16], 1, EINVAL),
        // A ruleset that keeps nothing of the kind out of the log.
        (files, 2, [BIND_UDP, 80], 1, EINVAL),
        (files, 2, [BIND_UDP, 80], 0, 0),
        (files, 1, [READ, parent], 1, 0),
    ] {
        let got = rule(ruleset, kind, words, flags);
        assert_eq!(got, want, "{kind} {words:?} {flags}");
    }
    e.enforce(quiet);
    assert_eq!(e.on(OPEN, "/tmp/m/d/g", [0, 0]), EACCES);
    assert_eq!(e.call(CREATE_RULESET, [0, 0, 1, 0, 0]), 12);
}

/// ABI 11: with `LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS` a thread without
/// privileges may take a ruleset, and gets `no_new_privs` only where it did.
#[test]
fn a_thread_gives_up_new_privileges_as_it_takes_a_ruleset() {
    const PRCTL: u64 = 157;
    const SETUID: u64 = 105;
    const SUBDOMAINS_OFF: u64 = 1 << 2;
    const TSYNC: u64 = 1 << 3;
    const NO_NEW_PRIVS: u64 = 1 << 4;
    const NONE: u64 = u32::MAX as u64;
    const EPERM: i64 = -1;
    const E2BIG: i64 = -7;
    const EBADF: i64 = -9;
    const EBADFD: i64 = -77;
    let has = |e: &mut Env| e.call(PRCTL, [39, 0, 0, 0, 0]);
    let restrict = |e: &mut Env, fd: u64, flags: u64| e.call(RESTRICT_SELF, [fd, flags, 0, 0, 0]);

    // One layer too many.
    let mut e = Env::new();
    for _ in 0..16 {
        e.restrict(&[(READ, &[("/", READ)])]);
    }
    let ruleset = e.ruleset(&[READ]) as u64;
    assert_eq!(restrict(&mut e, ruleset, NO_NEW_PRIVS), E2BIG);
    assert_eq!(has(&mut e), 0);

    for others in [0, TSYNC] {
        let mut e = Env::new();
        let file = e.on(OPEN, "/tmp/m/f", [0, 0]) as u64;
        let ruleset = e.ruleset(&[READ]) as u64;
        assert_eq!(e.call(SETUID, [1000, 0, 0, 0, 0]), 0);
        for (fd, flags, want) in [
            (ruleset, 0, EPERM),
            (ruleset, NO_NEW_PRIVS | 1 << 5, EINVAL),
            (file, NO_NEW_PRIVS, EBADFD),
            (99, NO_NEW_PRIVS, EBADF),
            // It is a ruleset that it goes with.
            (NONE, NO_NEW_PRIVS, EBADF),
            (NONE, NO_NEW_PRIVS | SUBDOMAINS_OFF, EBADF),
        ] {
            assert_eq!(restrict(&mut e, fd, flags | others), want, "{fd} {flags}");
            assert_eq!(has(&mut e), 0, "{fd} {flags}");
        }
        assert_eq!(restrict(&mut e, ruleset, NO_NEW_PRIVS | others), 0);
        assert_eq!(has(&mut e), 1);
        assert_eq!(e.on(OPEN, "/tmp/m/f", [0, 0]), EACCES);
        // The other threads get it with the ruleset only.
        assert_eq!(e.k.group.no_new_privs(), others != 0);
    }
}

/// `LANDLOCK_PERMISSION_CAPABILITY_USE`.
const CAPABILITY_USE: u64 = 1 << 1;
const ALL: u64 = (1 << 41) - 1;

impl Env {
    /// A layer that leaves only the capabilities `allowed` usable.
    fn keep_capabilities(&mut self, allowed: u64) {
        let ruleset = self.ruleset(&[0, 0, 0, 0, 0, 0, CAPABILITY_USE]);
        let at = self.words(0x50, &[CAPABILITY_USE, allowed, 1]);
        assert_eq!(self.call(ADD_RULE, [ruleset as u64, 4, at, 0, 0]), 0);
        self.enforce(ruleset);
    }
    fn text(&mut self, path: &str) -> String {
        let fd = self.on(OPEN, path, [0, 0]);
        assert!(fd >= 0, "{path}: {fd}");
        let buffer = self.put(0x60, "");
        let n = self.call(0, [fd as u64, buffer, 0x1000, 0, 0]);
        let mut bytes = vec![0; n as usize];
        self.m.read(GuestAddr(buffer), &mut bytes).unwrap();
        String::from_utf8(bytes).unwrap()
    }
    fn writes(&mut self, path: &str, text: &str) -> i64 {
        let fd = self.on(OPEN, path, [1, 0]);
        assert!(fd >= 0, "{path}: {fd}");
        let at = self.put(0x60, text);
        self.call(WRITE_CALL, [fd as u64, at, text.len() as u64, 0, 0])
    }
}

/// A ruleset's capabilities, and what a rule on them is refused for.
#[test]
fn a_capability_rule_is_looked_at_in_order() {
    const ENOMSG: i64 = -42;
    let mut e = Env::new();
    assert_eq!(e.ruleset(&[0, 0, 0, 0, 0, 0, 1 << 2]), EINVAL);
    assert_eq!(e.ruleset(&[0, 0, 0, 0, 0, 0, 0]), ENOMSG);
    let files = e.ruleset(&[READ]);
    let handles = e.ruleset(&[0, 0, 0, 0, 0, 0, CAPABILITY_USE]);
    for (ruleset, words, flags, want) in [
        (handles, [0, 1, 1], 1, EINVAL),
        (handles, [0, 1, 1], 0, ENOMSG),
        (handles, [1, 1, 1], 0, EINVAL),
        (handles, [3, 1, 1], 0, EINVAL),
        (files, [CAPABILITY_USE, 0, 0], 0, EINVAL),
        (handles, [CAPABILITY_USE, 0, 0], 0, ENOMSG),
        (handles, [CAPABILITY_USE, 0, 1], 0, 0),
        // A capability there is not.
        (handles, [CAPABILITY_USE, 1 << 63, 0], 0, 0),
    ] {
        let at = e.words(0x50, &words);
        let got = e.call(ADD_RULE, [ruleset as u64, 4, at, flags, 0]);
        assert_eq!(got, want, "{words:?} {flags}");
    }
    let got = e.call(ADD_RULE, [handles as u64, 4, 8, 0, 0]);
    assert_eq!(got, EFAULT);
}

/// Every way a thread uses a capability asks the domain as well: each call
/// here works for root, and not without the one capability.
#[test]
fn a_capability_is_used_only_where_every_layer_allows_it() {
    const EPERM: i64 = -1;
    const CHOWN: u32 = 0;
    const DAC_OVERRIDE: u32 = 1;
    const SETGID: u32 = 6;
    const SETUID: u32 = 7;
    const SETPCAP: u32 = 8;
    const SYS_RAWIO: u32 = 17;
    const SYS_CHROOT: u32 = 18;
    const SYS_ADMIN: u32 = 21;
    const PRCTL: u64 = 157;
    type Use = fn(&mut Env) -> i64;
    let uses: [(&str, u32, i64, Use); 15] = [
        ("chown", CHOWN, EPERM, |e| {
            e.on(92, "/tmp/m/f", [1000, 1000])
        }),
        ("open", DAC_OVERRIDE, EACCES, |e| {
            let fd = e.on(OPEN, "/tmp/m/closed", [1, 0]);
            fd.min(0)
        }),
        ("setgid", SETGID, EPERM, |e| e.call(106, [5, 0, 0, 0, 0])),
        ("setuid", SETUID, EPERM, |e| e.call(105, [5, 0, 0, 0, 0])),
        ("PR_CAPBSET_DROP", SETPCAP, EPERM, |e| {
            e.call(PRCTL, [24, 1, 0, 0, 0])
        }),
        ("PR_SET_SECUREBITS", SETPCAP, EPERM, |e| {
            e.call(PRCTL, [28, 4, 0, 0, 0])
        }),
        // Capability 0 is inheritable, and neither was nor is permitted.
        ("capset", SETPCAP, EPERM, |e| {
            let header = e.words(0x50, &[0x2008_0522]);
            let low = |word: u64| word & 0xffff_ffff;
            let sets = e.words(0x52, &[low(!1) | low(!1) << 32, 1 | 0x1ff << 32, 0x1ff]);
            e.call(126, [header, sets, 0, 0, 0])
        }),
        ("mmap", SYS_RAWIO, EPERM, |e| {
            e.call6(9, [0, 0x1000, 3, 0x32, u64::MAX, 0])
        }),
        ("chroot", SYS_CHROOT, EPERM, |e| e.on(161, "/tmp", [0, 0])),
        ("setns", SYS_CHROOT, EPERM, |e| {
            let fd = e.on(OPEN, "/proc/self/ns/mnt", [0, 0]);
            e.call(308, [fd as u64, NEWNS, 0, 0, 0])
        }),
        ("unshare", SYS_ADMIN, EPERM, |e| {
            e.call(UNSHARE, [NEWNS, 0, 0, 0, 0])
        }),
        ("sethostname", SYS_ADMIN, EPERM, |e| {
            let name = e.put(0x50, "x");
            e.call(170, [name, 1, 0, 0, 0])
        }),
        ("seccomp", SYS_ADMIN, EACCES, |e| {
            // One instruction that allows all.
            let filter = e.words(0x50, &[0x7fff_0000 << 32 | 6]);
            let program = e.words(0x52, &[1, filter]);
            e.call(317, [1, 0, program, 0, 0])
        }),
        ("landlock_restrict_self", SYS_ADMIN, EPERM, |e| {
            let ruleset = e.ruleset(&[READ]) as u64;
            e.call(RESTRICT_SELF, [ruleset, 0, 0, 0, 0])
        }),
        // Past the check, it has no argument.
        ("io_uring_register", SYS_ADMIN, EACCES, |e| {
            let got = e.call(427, [u64::from(u32::MAX), 11, 0, 0, 0]);
            if got == EINVAL { 0 } else { got }
        }),
    ];
    let prepared = |name: &str| {
        let mut e = Env::new();
        e.make("/tmp/m/closed");
        assert_eq!(e.on(90, "/tmp/m/closed", [0, 0]), 0);
        if name == "capset" {
            let header = e.words(0x50, &[0x2008_0522]);
            let low = |word: u64| word & 0xffff_ffff;
            let sets = e.words(0x52, &[low(!1) | low(!1) << 32, 0x1ff << 32, 0x1ff]);
            assert_eq!(e.call(126, [header, sets, 0, 0, 0]), 0);
        }
        e
    };
    for (name, cap, denied, go) in uses {
        let mut e = prepared(name);
        assert_eq!(go(&mut e), 0, "{name} freely");
        let mut e = prepared(name);
        e.keep_capabilities(1 << cap | 1 << SYS_ADMIN);
        e.keep_capabilities(ALL);
        assert_eq!(go(&mut e), 0, "{name} allowed");
        // Any layer denies it.
        let mut e = prepared(name);
        e.keep_capabilities(ALL);
        e.keep_capabilities(ALL & !(1 << cap));
        assert_eq!(go(&mut e), denied, "{name} denied");
    }
}

/// What only looks at the sets does not: what a thread is shown, and what a
/// new user namespace keeps of its maker's `CAP_SETFCAP`.
#[test]
fn a_denied_capability_is_still_held() {
    const SETFCAP: u32 = 31;
    let line = |e: &mut Env| {
        let status = e.text("/proc/self/status");
        let line = status.lines().find(|l| l.starts_with("CapEff")).unwrap();
        line.to_owned()
    };
    let mut e = Env::new();
    let before = line(&mut e);
    e.keep_capabilities(ALL & !(1 << SETFCAP));
    assert_eq!(line(&mut e), before);
    assert_eq!(e.call(UNSHARE, [0x1000_0000, 0, 0, 0, 0]), 0);
    // Root of the first namespace as its own root.
    assert_eq!(e.writes("/proc/self/uid_map", "0 0 1"), 5);
}

/// `LANDLOCK_PERMISSION_NAMESPACE_USE`.
const NAMESPACE_USE: u64 = 1 << 0;
const NEWNS: u64 = 0x2_0000;
const NEWUTS: u64 = 0x400_0000;
const NEWUSER: u64 = 0x1000_0000;
const NEWPID: u64 = 0x2000_0000;
/// Each namespace type and its name in `/proc/<pid>/ns`.
const NAMESPACES: [(u64, &str); 8] = [
    (0x80, "time"),
    (NEWNS, "mnt"),
    (0x200_0000, "cgroup"),
    (NEWUTS, "uts"),
    (0x800_0000, "ipc"),
    (NEWUSER, "user"),
    (NEWPID, "pid"),
    (0x4000_0000, "net"),
];
const CLONE: u64 = 56;
const SETNS: u64 = 308;
const CLONE3: u64 = 435;
const OPEN_TREE: u64 = 428;
const FSOPEN: u64 = 430;
const FSCONFIG: u64 = 431;
const FSMOUNT: u64 = 432;

impl Env {
    /// A layer that leaves only the namespace types `allowed` usable.
    fn keep_namespaces(&mut self, allowed: u64) {
        let ruleset = self.ruleset(&[0, 0, 0, 0, 0, 0, NAMESPACE_USE]);
        let at = self.words(0x50, &[NAMESPACE_USE, allowed, 1]);
        assert_eq!(self.call(ADD_RULE, [ruleset as u64, 3, at, 0, 0]), 0);
        self.enforce(ruleset);
    }
    fn open_tree(&mut self, path: &str, flags: u64) -> i64 {
        let path = self.put(0, path);
        self.call(OPEN_TREE, [FDCWD, path, flags, 0, 0])
    }
}

/// What a rule on namespace types is refused for, and that a rule of the
/// other permission is not taken for one.
#[test]
fn a_namespace_rule_is_looked_at_in_order() {
    const ENOMSG: i64 = -42;
    let mut e = Env::new();
    let spaces = e.ruleset(&[0, 0, 0, 0, 0, 0, NAMESPACE_USE]);
    let capabilities = e.ruleset(&[0, 0, 0, 0, 0, 0, CAPABILITY_USE]);
    let both = e.ruleset(&[0, 0, 0, 0, 0, 0, NAMESPACE_USE | CAPABILITY_USE]);
    for (ruleset, kind, words, flags, want) in [
        (spaces, 3, [0, NEWUTS, 0], 1, EINVAL),
        (spaces, 3, [0, NEWUTS, 0], 0, ENOMSG),
        (spaces, 3, [4, NEWUTS, 0], 0, EINVAL),
        (both, 3, [CAPABILITY_USE, NEWUTS, 0], 0, EINVAL),
        (both, 3, [3, NEWUTS, 0], 0, EINVAL),
        (both, 4, [NAMESPACE_USE, 1, 0], 0, EINVAL),
        (capabilities, 3, [NAMESPACE_USE, NEWUTS, 0], 0, EINVAL),
        (spaces, 4, [CAPABILITY_USE, 1, 0], 0, EINVAL),
        (spaces, 3, [NAMESPACE_USE, 0, 0], 0, ENOMSG),
        (spaces, 3, [NAMESPACE_USE, 0, NEWUTS], 0, 0),
        // A flag that names no namespace.
        (spaces, 3, [NAMESPACE_USE, 1, 0], 0, 0),
        (both, 3, [NAMESPACE_USE, NEWUTS, 0], 0, 0),
        (both, 4, [CAPABILITY_USE, 1, 0], 0, 0),
        (both, 5, [NAMESPACE_USE, 1, 0], 0, EINVAL),
    ] {
        let at = e.words(0x50, &words);
        let got = e.call(ADD_RULE, [ruleset as u64, kind, at, flags, 0]);
        assert_eq!(got, want, "{kind} {words:?} {flags}");
    }
    let got = e.call(ADD_RULE, [spaces as u64, 3, 8, 0, 0]);
    assert_eq!(got, EFAULT);
}

/// Making and entering a namespace of each type works for root, and not
/// where a layer does not allow the type.
#[test]
fn a_namespace_is_used_only_where_every_layer_allows_its_type() {
    const EPERM: i64 = -1;
    const SIGCHLD: u64 = 17;
    let every = NAMESPACES.iter().fold(0, |all, (flag, _)| all | flag);
    let made = |flag: u64, how: u64, layers: &[u64]| {
        let mut e = Env::new();
        for &allowed in layers {
            e.keep_namespaces(allowed);
        }
        match how {
            CLONE => e.call(CLONE, [flag | SIGCHLD, 0, 0, 0, 0]).min(0),
            CLONE3 => {
                let args = e.words(0x50, &[flag, 0, 0, 0, SIGCHLD, 0, 0, 0]);
                e.call(CLONE3, [args, 64, 0, 0, 0]).min(0)
            }
            _ => e.call(how, [flag, 0, 0, 0, 0]),
        }
    };
    for (flag, name) in NAMESPACES {
        for how in [UNSHARE, CLONE, CLONE3] {
            // `clone` takes CLONE_NEWTIME's bit for one of the signal's.
            if (flag, how) == (0x80, CLONE) {
                continue;
            }
            let made = |layers: &[u64]| made(flag, how, layers);
            assert_eq!(made(&[]), 0, "{name} {how} freely");
            assert_eq!(made(&[flag, every]), 0, "{name} {how} allowed");
            for layers in [[every, every & !flag], [every & !flag, every]] {
                assert_eq!(made(&layers), EPERM, "{name} {how} denied");
            }
        }
        // Its own namespace: the domain is asked before what the kind asks,
        // as the user namespace a thread is in is EINVAL.
        let entered = |allowed: u64| {
            let mut e = Env::new();
            let fd = e.on(OPEN, &format!("/proc/self/ns/{name}"), [0, 0]) as u64;
            let before = e.call(SETNS, [fd, 0, 0, 0, 0]);
            e.keep_namespaces(allowed);
            (before, e.call(SETNS, [fd, 0, 0, 0, 0]))
        };
        let free = if flag == NEWUSER { EINVAL } else { 0 };
        assert_eq!(entered(flag), (free, free), "{name}");
        assert_eq!(entered(every & !flag), (free, EPERM), "{name}");
    }
}

/// One type that is denied fails the whole call, in the order the
/// namespaces are made, and nothing has changed.
#[test]
fn a_denied_namespace_leaves_the_others_unmade() {
    const EPERM: i64 = -1;
    let names = |e: &mut Env| {
        NAMESPACES.map(|(_, name)| {
            let (path, at) = (e.put(0, &format!("/proc/self/ns/{name}")), e.put(0x60, ""));
            let n = e.call(89, [path, at, 64, 0, 0]);
            let mut link = vec![0; n as usize];
            e.m.read(GuestAddr(at), &mut link).unwrap();
            link
        })
    };
    let mut e = Env::new();
    e.keep_namespaces(NEWUSER | NEWPID);
    let before = names(&mut e);
    assert_eq!(e.call(UNSHARE, [NEWUSER | NEWUTS, 0, 0, 0, 0]), EPERM);
    assert_eq!(names(&mut e), before);
    // A second PID namespace for the children is EINVAL, which is found
    // after the types before it and before its own.
    assert_eq!(e.call(UNSHARE, [NEWPID, 0, 0, 0, 0]), 0);
    assert_eq!(e.call(UNSHARE, [NEWPID, 0, 0, 0, 0]), EINVAL);
    assert_eq!(e.call(UNSHARE, [NEWPID | NEWUTS, 0, 0, 0, 0]), EPERM);
    e.keep_namespaces(NEWUTS);
    assert_eq!(e.call(UNSHARE, [NEWPID, 0, 0, 0, 0]), EINVAL);
}

/// Detaching a mount makes a mount namespace, whether it is to be entered or
/// only holds the mount.
#[test]
fn a_detached_mount_needs_a_mount_namespace() {
    const EPERM: i64 = -1;
    const ENOTDIR: i64 = -20;
    const COPY: u64 = 1;
    const NAMESPACE: u64 = 2;
    let run = |allowed: Option<u64>| {
        let mut e = Env::new();
        let kind = e.put(0, "tmpfs");
        let context = e.call(FSOPEN, [kind, 0, 0, 0, 0]);
        assert!(context >= 0, "{context}");
        let context = context as u64;
        assert_eq!(e.call(FSCONFIG, [context, 6, 0, 0, 0]), 0);
        if let Some(allowed) = allowed {
            e.keep_namespaces(allowed);
        }
        [
            e.open_tree("/tmp/m", 0),
            e.open_tree("/tmp/none", COPY),
            e.open_tree("/tmp/m/f", NAMESPACE),
            e.open_tree("/tmp/m", COPY),
            e.open_tree("/tmp/m", NAMESPACE),
            e.call(FSMOUNT, [context, 0, 0x30, 0, 0]),
            e.call(FSMOUNT, [context, 0, 0, 0, 0]),
            e.call(FSMOUNT, [context, 0, 0, 0, 0]),
        ]
        .map(|got| got.min(0))
    };
    const EBUSY: i64 = -16;
    let free = [0, ENOENT, ENOTDIR, 0, 0, EINVAL, 0, EBUSY];
    assert_eq!(run(None), free);
    assert_eq!(run(Some(NEWNS)), free);
    // The context is used up all the same.
    let denied = [0, ENOENT, ENOTDIR, EPERM, EPERM, EINVAL, EPERM, EBUSY];
    assert_eq!(run(Some(NEWUTS)), denied);
}

/// `fsmount` with `FSMOUNT_NAMESPACE` makes a mount namespace for the
/// caller, after the mount: a domain that does not leave it one is `EPERM`,
/// which uses the context up all the same, and the limit on mount
/// namespaces is looked at first (`ENOSPC`).
#[test]
fn fsmount_s_namespace_needs_a_mount_namespace() {
    const EPERM: i64 = -1;
    const EBUSY: i64 = -16;
    const ENOSPC: i64 = -28;
    const FSMOUNT_NAMESPACE: u64 = 2;
    let run = |allowed: Option<u64>, limit: Option<&str>| {
        let mut e = Env::new();
        if let Some(limit) = limit {
            let path = "/proc/sys/user/max_mnt_namespaces";
            assert_eq!(e.writes(path, limit), limit.len() as i64);
        }
        let kind = e.put(0, "tmpfs");
        let context = e.call(FSOPEN, [kind, 0, 0, 0, 0]);
        assert!(context >= 0, "{context}");
        let context = context as u64;
        assert_eq!(e.call(FSCONFIG, [context, 6, 0, 0, 0]), 0);
        if let Some(allowed) = allowed {
            e.keep_namespaces(allowed);
        }
        [
            e.call(FSMOUNT, [context, FSMOUNT_NAMESPACE, 0, 0, 0]),
            e.call(FSMOUNT, [context, FSMOUNT_NAMESPACE, 0, 0, 0]),
        ]
        .map(|got| got.min(0))
    };
    assert_eq!(run(None, None), [0, EBUSY]);
    assert_eq!(run(Some(NEWNS), None), [0, EBUSY]);
    assert_eq!(run(Some(NEWUTS), None), [EPERM, EBUSY]);
    assert_eq!(run(Some(NEWUTS), Some("0")), [ENOSPC, EBUSY]);
}

/// A namespace that asks for a capability needs both permissions, a user
/// namespace only its type.
#[test]
fn the_two_permissions_add_up() {
    const EPERM: i64 = -1;
    const SYS_ADMIN: u64 = 1 << 21;
    for (types, capabilities, user, uts, both) in [
        (NEWUSER | NEWUTS, SYS_ADMIN, 0, 0, 0),
        (NEWUSER | NEWUTS, 0, 0, EPERM, EPERM),
        (NEWUSER, SYS_ADMIN, 0, EPERM, EPERM),
        (NEWUTS, SYS_ADMIN, EPERM, 0, EPERM),
    ] {
        let got = [NEWUSER, NEWUTS, NEWUSER | NEWUTS].map(|flags| {
            let mut e = Env::new();
            let ruleset = e.ruleset(&[0, 0, 0, 0, 0, 0, NAMESPACE_USE | CAPABILITY_USE]);
            let at = e.words(0x50, &[NAMESPACE_USE, types, 0]);
            assert_eq!(e.call(ADD_RULE, [ruleset as u64, 3, at, 0, 0]), 0);
            let at = e.words(0x50, &[CAPABILITY_USE, capabilities, 1]);
            assert_eq!(e.call(ADD_RULE, [ruleset as u64, 4, at, 0, 0]), 0);
            e.enforce(ruleset);
            e.call(UNSHARE, [flags, 0, 0, 0, 0])
        });
        assert_eq!(got, [user, uts, both], "{types:#x} {capabilities:#x}");
    }
}

/// An open that makes its file through a link makes it where the link leads:
/// the rights of that directory decide, not those of the link's own, and then
/// what the file itself may be opened for.
#[test]
fn a_file_made_through_a_link_needs_the_rights_where_it_goes() {
    const CREATE: u64 = 0o101;
    for (rules, made) in [
        (&[][..], EACCES),
        (&[("/links", MKFILE)], EACCES),
        (&[("/data", MKFILE)], 0),
    ] {
        let mut e = Env::new();
        for dir in ["/links", "/data"] {
            assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        }
        assert_eq!(e.two(SYMLINK, "/data/new", "/links/l"), 0);
        assert_eq!(e.two(SYMLINK, "l", "/links/again"), 0);
        e.restrict(&[(MKFILE, rules)]);
        for name in ["/links/l", "/links/again", "/data/new"] {
            assert_eq!(e.open(name, CREATE), made, "{name} {rules:?}");
            let there = if made == 0 { 0 } else { ENOENT };
            assert_eq!(e.on(UNLINK, "/data/new", [0, 0]), there, "{name}");
        }
    }
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/data", [0o755, 0]), 0);
    assert_eq!(e.two(SYMLINK, "/data/new", "/l"), 0);
    e.restrict(&[(MKFILE | WRITE, &[("/", MKFILE)])]);
    assert_eq!(e.open("/l", CREATE), EACCES);
    // It was made before its open was refused.
    assert_eq!(e.on(UNLINK, "/data/new", [0, 0]), 0);
}
/// What the walk of an open finds, and a directory to write, come before
/// Landlock's say, also past a link.
#[test]
fn an_open_that_finds_no_file_to_open_is_not_landlock_s() {
    const WRONLY: u64 = 1;
    const CREATE: u64 = 0o101;
    const ENOTDIR: i64 = -20;
    const EISDIR: i64 = -21;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/data", [0o755, 0]), 0);
    assert_eq!(e.on(MKDIR, "/data/dir", [0o755, 0]), 0);
    e.make("/data/file");
    let ends = [
        ("new", ENOENT, EACCES),
        ("new/", ENOENT, EISDIR),
        ("new/.", ENOENT, ENOENT),
        ("none/new", ENOENT, ENOENT),
        ("file", EACCES, EACCES),
        ("file/", ENOTDIR, EISDIR),
        ("file/new", ENOTDIR, ENOTDIR),
        ("dir", EISDIR, EISDIR),
        ("dir/", EISDIR, EISDIR),
    ];
    for (at, (end, ..)) in ends.iter().enumerate() {
        let to = format!("/data/{end}");
        assert_eq!(e.two(SYMLINK, &to, &format!("/l{at}")), 0);
    }
    // A file to write on a read-only mount.
    const MS_RDONLY: u64 = 1;
    assert_eq!(e.on(MKDIR, "/ro", [0o755, 0]), 0);
    let (at, kind) = (e.put(1, "/ro"), e.put(2, "tmpfs"));
    assert_eq!(e.call(165, [at, at, kind, 0, 0]), 0);
    e.make("/ro/file");
    let remount = [0, at, 0, 32 | MS_RDONLY, 0];
    assert_eq!(e.call(165, remount), 0);
    assert_eq!(e.two(SYMLINK, "/ro/file", "/lro"), 0);
    e.restrict(&[(MKFILE | WRITE | READ, &[])]);
    for name in ["/ro/file", "/lro"] {
        assert_eq!(e.open(name, WRONLY), -30, "{name}");
        assert_eq!(e.open(name, 0), EACCES, "{name}");
    }
    for (at, (end, write, make)) in ends.into_iter().enumerate() {
        for name in [format!("/data/{end}"), format!("/l{at}")] {
            assert_eq!(e.open(&name, WRONLY), write, "{name} to {end}");
            assert_eq!(e.open(&name, CREATE), make, "make {name} to {end}");
        }
    }
}

/// An exec of a file that no directory holds gets its answer: the places to
/// look for a rule at end at the root for it too.
#[test]
fn an_exec_of_a_file_without_a_path_is_refused() {
    const MQ_OPEN: u64 = 240;
    const EXECVE: u64 = 59;
    const EXECVEAT: u64 = 322;
    const EMPTY_PATH: u64 = 0x1000;
    for by_link in [false, true] {
        let mut e = Env::new();
        let name = e.put(0, "queue");
        let fd = e.call(MQ_OPEN, [name, 0o102, 0o700, 0, 0]);
        assert!(fd >= 0, "{fd}");
        e.restrict(&[(EXECUTE | READ, &[])]);
        let got = if by_link {
            e.on(EXECVE, &format!("/proc/self/fd/{fd}"), [0, 0])
        } else {
            let none = e.put(0, "");
            e.call(EXECVEAT, [fd as u64, none, 0, 0, EMPTY_PATH])
        };
        assert_eq!(got, EACCES, "{by_link}");
    }
}

/// A name for an open file: of the file `O_TMPFILE` made, or of one that has
/// a name, by an empty path or by its link in `/proc/self/fd`.
fn name_opened(e: &mut Env, fd: i64, to: &str, by_link: bool) -> i64 {
    const LINKAT: u64 = 265;
    let (path, flags) = if by_link {
        (format!("/proc/self/fd/{fd}"), 0x400)
    } else {
        (String::new(), 0x1000)
    };
    let (old, new) = (e.put(0x51, &path), e.put(0x52, to));
    e.call(LINKAT, [fd as u64, old, FDCWD, new, flags])
}

/// The first name of a file `O_TMPFILE` made is asked of the domain as a
/// further name of a file that has one, where the new directory alone decides.
#[test]
fn a_file_without_a_name_gets_one_as_any_other_does() {
    const O_TMPFILE: u64 = 0o20_200_000;
    const LINKED: &str = "/tmp/to-a/new";
    let mut wrong = Vec::new();
    let mut seen = std::collections::BTreeMap::new();
    let rights = [0, MKFILE, REFER, MKFILE | REFER, MKFILE | REFER | EXECUTE];
    for (a, b) in rights.iter().flat_map(|a| rights.map(|b| (*a, b))) {
        for to in ["/tmp/a/new", LINKED, "/tmp/b/new", "/tmp/none/new"] {
            for by_link in [false, true] {
                let answers = [false, true].map(|unnamed| {
                    let mut e = Env::new();
                    e.two_directories("/tmp/t");
                    for (dir, at) in [("/tmp/t/a", "/tmp/a"), ("/tmp/t/b", "/tmp/b")] {
                        assert_eq!(e.two(RENAME, dir, at), 0);
                    }
                    assert_eq!(e.two(SYMLINK, "a", "/tmp/to-a"), 0);
                    let fd = if unnamed {
                        e.on(OPEN, "/tmp/to-a", [O_TMPFILE | 2, 0o600])
                    } else {
                        e.on(OPEN, "/tmp/a/f", [2, 0])
                    };
                    assert!(fd >= 0, "{fd}");
                    let rules: Vec<_> = [("/tmp/a", a), ("/tmp/b", b)]
                        .into_iter()
                        .filter(|(_, rights)| *rights != 0)
                        .collect();
                    e.restrict(&[(MKFILE | REFER | EXECUTE, &rules)]);
                    name_opened(&mut e, fd, to, by_link)
                });
                *seen.entry(answers[0]).or_insert(0) += 1;
                if answers[0] != answers[1] && answers[0] != EXDEV {
                    wrong.push((a, b, to, by_link, answers));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} differ: {wrong:#?}", wrong.len());
    // Every answer there is came up.
    let answers: Vec<_> = seen.keys().copied().collect();
    assert_eq!(answers, [EXDEV, EACCES, ENOENT, 0], "{seen:?}");
}

/// The directory of a first name is the one its path leads to: a `..` after a
/// symbolic link goes up from where that leads.
#[test]
fn a_first_name_after_dots_is_asked_of_its_own_directory() {
    const O_TMPFILE: u64 = 0o20_200_000;
    const CONNECT_TCP: u64 = 1 << 1;
    // Beneath /tmp/a, and beneath /tmp/b; none for a domain of network rights.
    let all = Some((MKFILE, MKFILE));
    for (allowed, expected) in [
        (None, 0),
        (all, 0),
        (Some((0, MKFILE)), 0),
        (Some((MKFILE, 0)), EACCES),
    ] {
        for to in [
            "/tmp/a/up/../new",
            "/tmp/a/up/../e/new",
            "/tmp/a/./up/../e/../new",
        ] {
            for by_link in [false, true] {
                let mut e = Env::new();
                e.two_directories("/tmp/t");
                for (dir, at) in [("/tmp/t/a", "/tmp/a"), ("/tmp/t/b", "/tmp/b")] {
                    assert_eq!(e.two(RENAME, dir, at), 0);
                }
                assert_eq!(e.two(SYMLINK, "/tmp/b/e", "/tmp/a/up"), 0);
                let fd = e.on(OPEN, "/tmp/a", [O_TMPFILE | 2, 0o600]);
                assert!(fd >= 0, "{fd}");
                if let Some((a, b)) = allowed {
                    let rules: Vec<_> = [("/tmp/a", a), ("/tmp/b", b)]
                        .into_iter()
                        .filter(|(_, rights)| *rights != 0)
                        .collect();
                    e.restrict(&[(MKFILE, &rules)]);
                } else {
                    let ruleset = e.ruleset(&[0, CONNECT_TCP]);
                    e.enforce(ruleset);
                }
                let got = name_opened(&mut e, fd, to, by_link);
                assert_eq!(got, expected, "{allowed:?} {to} {by_link}");
            }
        }
    }
}

/// Nor does a file get its first name that may not change or only grow. What is
/// at the name, and then the domain, tell first.
#[test]
fn an_unchangeable_file_without_a_name_gets_none() {
    const O_TMPFILE: u64 = 0o20_200_000;
    const SETFLAGS: u64 = 0x4008_6602;
    const EPERM: i64 = -1;
    const EEXIST: i64 = -17;
    const ENOTDIR: i64 = -20;
    for (flag, refused) in [(0x10, EPERM), (0x20, EPERM), (0x40, 0)] {
        for (domain, allowed) in [(false, refused), (true, EACCES)] {
            for by_link in [false, true] {
                for (to, expected) in [
                    ("/tmp/new", allowed),
                    ("/tmp/there", EEXIST),
                    ("/tmp/none/new", ENOENT),
                    ("/tmp/there/new", ENOTDIR),
                ] {
                    let mut e = Env::new();
                    e.make("/tmp/there");
                    let fd = e.on(OPEN, "/tmp", [O_TMPFILE | 2, 0o600]);
                    let at = e.words(0x50, &[flag]);
                    assert_eq!(e.call(16, [fd as u64, SETFLAGS, at, 0, 0]), 0);
                    if domain {
                        e.restrict(&[(MKFILE, &[])]);
                    }
                    let got = name_opened(&mut e, fd, to, by_link);
                    assert_eq!(got, expected, "{flag:x} {domain} {by_link} {to}");
                }
            }
        }
    }
}

/// What is wrong with a first name is told before anything that refuses the file.
#[test]
fn a_first_name_is_looked_at_before_its_file() {
    const O_TMPFILE: u64 = 0o20_200_000;
    const SETFLAGS: u64 = 0x4008_6602;
    let long = ["/tmp", "/tmp/none", "/tmp/there"];
    let long = long.map(|dir| format!("{dir}/{}", "x".repeat(256)));
    let mut wrong = Vec::new();
    for (to, expected) in [
        ("/tmp/there", -17),
        ("/tmp/there/", -17),
        ("/tmp/dangling", -17),
        ("/tmp/dangling/", -17),
        ("/tmp/.", -17),
        ("/tmp/free/", ENOENT),
        ("/tmp/none/new", ENOENT),
        ("/tmp/none/new/", ENOENT),
        ("/tmp/there/new", -20),
        (&long[0][..], -36),
        (&long[1][..], ENOENT),
        (&long[2][..], -20),
    ] {
        for refused in ["not", "domain", "flag"] {
            for by_link in [false, true] {
                let mut e = Env::new();
                e.make("/tmp/there");
                assert_eq!(e.two(SYMLINK, "nowhere", "/tmp/dangling"), 0);
                let fd = e.on(OPEN, "/tmp", [O_TMPFILE | 2, 0o600]);
                assert!(fd >= 0, "{fd}");
                match refused {
                    "domain" => e.restrict(&[(MKFILE, &[])]),
                    "flag" => {
                        let at = e.words(0x50, &[0x10]);
                        assert_eq!(e.call(16, [fd as u64, SETFLAGS, at, 0, 0]), 0);
                    }
                    _ => {}
                }
                let got = name_opened(&mut e, fd, to, by_link);
                if got != expected {
                    wrong.push((to.get(..20).unwrap_or(to), refused, by_link, got, expected));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} differ: {wrong:#?}", wrong.len());
}

/// The errors, or 0, of an open of the terminal and of `TCGETS` on it.
fn opened_terminal(e: &mut Env, fd: i64) -> [i64; 2] {
    let at = e.put(3, "");
    let told = match u64::try_from(fd) {
        Ok(fd) => {
            let told = e.call(IOCTL, [fd, 0x5401, at, 0, 0]);
            e.call(CLOSE, [fd, 0, 0, 0, 0]);
            told
        }
        Err(_) => 0,
    };
    [fd.min(0), told]
}

const IOCTL_DEV: u64 = 1 << 15;
const TIOCGPTPEER: u64 = 0x5441;
const NOCTTY: u64 = 0o400;

/// The master at `path`, whose terminal is unlocked.
fn master_of(e: &mut Env, path: &str) -> u64 {
    let master = u64::try_from(e.on(OPEN, path, [NOCTTY | 2, 0])).unwrap();
    let zero = e.put(1, "\0\0\0");
    assert_eq!(e.call(IOCTL, [master, 0x4004_5431, zero, 0, 0]), 0);
    master
}

/// `TIOCGPTPEER` asks as an open of the terminal by its name does, in the
/// devpts its master is in.
#[test]
fn a_terminal_by_its_master_asks_as_by_its_name() {
    for (devpts, rule, handled, allowed) in [
        ("/dev/pts", None, READ | WRITE, [EACCES, 0]),
        ("/dev/pts", None, IOCTL_DEV, [0, EACCES]),
        (
            "/dev/pts",
            Some("/dev/pts"),
            READ | WRITE | IOCTL_DEV,
            [0, 0],
        ),
        ("/dev/pts", Some("/dev"), READ | WRITE | IOCTL_DEV, [0, 0]),
        (
            "/dev/pts",
            Some("/tmp"),
            READ | WRITE | IOCTL_DEV,
            [EACCES, 0],
        ),
        ("/tmp/p", Some("/tmp"), READ | WRITE | IOCTL_DEV, [0, 0]),
        ("/tmp/p", Some("/dev/pts"), READ | WRITE | IOCTL_DEV, [0, 0]),
        (
            "/tmp/p",
            Some("/dev"),
            READ | WRITE | IOCTL_DEV,
            [EACCES, 0],
        ),
    ] {
        for mode in 0..3 {
            let mut e = Env::new();
            assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
            if devpts != "/dev/pts" {
                assert_eq!(e.bind("/dev/pts", devpts), 0);
            }
            let master = master_of(&mut e, &format!("{devpts}/ptmx"));
            let rules: Vec<_> = rule.iter().map(|rule| (*rule, handled)).collect();
            e.restrict(&[(handled, &rules)]);
            let what = format!("{devpts}, rule on {rule:?} of {handled:#x}, {mode}");
            // The open by its name is the one in `/dev/pts`.
            if devpts == "/dev/pts" {
                let named = e.on(OPEN, "/dev/pts/0", [NOCTTY | mode, 0]);
                let got = opened_terminal(&mut e, named);
                assert_eq!(got, allowed, "by its name: {what}");
            }
            let peer = e.call(IOCTL, [master, TIOCGPTPEER, NOCTTY | mode, 0, 0]);
            assert_eq!(opened_terminal(&mut e, peer), allowed, "{what}");
        }
    }
}

/// One refused leaves no number, no terminal open and no controlling one.
#[test]
fn a_refused_terminal_leaves_nothing() {
    const READ_CALL: u64 = 0;
    const SETSID: u64 = 112;
    const EAGAIN: i64 = -11;
    let mut e = Env::new();
    e.call(SETSID, [0; 5]);
    let master = master_of(&mut e, "/dev/ptmx");
    e.restrict(&[(READ | WRITE, &[("/tmp", READ | WRITE)])]);
    let next = e.on(OPEN, "/tmp", [O_PATH, 0]);
    e.call(CLOSE, [u64::try_from(next).unwrap(), 0, 0, 0, 0]);
    // Before it finds that another holds the terminal, too.
    for _ in 0..2 {
        assert_eq!(e.call(IOCTL, [master, TIOCGPTPEER, 2, 0, 0]), EACCES);
        let one = e.put(1, "\x01\0\0");
        assert_eq!(e.call(IOCTL, [master, 0x4004_5431, one, 0, 0]), 0);
    }
    assert_eq!(e.on(OPEN, "/tmp", [O_PATH, 0]), next);
    let at = e.put(3, "");
    assert_eq!(e.call(72, [master, 4, 0o4002, 0, 0]), 0);
    // EIO once a terminal was opened and closed.
    assert_eq!(e.call(READ_CALL, [master, at, 1, 0, 0]), EAGAIN);
    // TIOCGSID: the terminal is no session's.
    assert_eq!(e.call(IOCTL, [master, 0x5429, at, 0, 0]), -25);
}
