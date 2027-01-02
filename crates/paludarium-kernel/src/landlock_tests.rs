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

/// A name is asked of the directory it is made in or removed from, however
/// the path comes there: the calls that make or remove a name answer as they
/// do for the name given in that directory itself.
#[test]
fn a_name_is_asked_of_the_directory_it_is_made_or_removed_in() {
    const MKNOD: u64 = 133;
    const RMDIR_CALL: u64 = 84;
    const FIFO: u64 = 0o010_644;
    let rights = MOVE | (1 << 9) | (1 << 10) | (1 << 12);
    // The same directory by its own name, and by a way that comes to it.
    for way in ["/tmp/no", "/tmp/yes/l/..", "/tmp/yes/l/../k"] {
        for allowed in [false, true] {
            let mut e = Env::new();
            for dir in ["/tmp/yes", "/tmp/no", "/tmp/no/sub", "/tmp/no/old"] {
                assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
            }
            for file in [
                "/tmp/no/file",
                "/tmp/no/from",
                "/tmp/yes/own",
                "/tmp/yes/out",
            ] {
                assert!(e.on(OPEN, file, [0o101, 0o644]) >= 0);
            }
            assert_eq!(e.two(SYMLINK, "/tmp/no/sub", "/tmp/yes/l"), 0);
            assert_eq!(e.two(SYMLINK, "/tmp/no", "/tmp/no/k"), 0);
            let rules = [("/tmp/yes", rights), ("/tmp/no", rights)];
            e.restrict(&[(rights, &rules[..1 + usize::from(allowed)])]);
            let at = |name: &str| format!("{way}/{name}");
            let socket = e.unix(STREAM);
            let (path, len) = e.address(0x50, &at("socket"));
            let got = [
                e.on(MKDIR, &at("made"), [0o755, 0]),
                e.on(MKNOD, &at("fifo"), [FIFO, 0]),
                e.two(SYMLINK, "to", &at("link")),
                e.two(LINK, "/tmp/yes/own", &at("hard")),
                e.two(RENAME, "/tmp/yes/out", &at("in")),
                e.two(RENAME, &at("from"), "/tmp/yes/taken"),
                e.call(BIND, [socket, path, len, 0, 0]),
                e.on(UNLINK, &at("file"), [0, 0]),
                e.on(RMDIR_CALL, &at("old"), [0, 0]),
            ];
            let want = if allowed { 0 } else { EACCES };
            assert_eq!(got, [want; 9], "{way}, allowed {allowed}");
        }
    }
}

/// What a walk refuses on the way to a name is told before Landlock is
/// asked of a directory the walk does not come to: a file that is no
/// directory, and a link on a mount that follows none.
#[test]
fn a_way_that_the_walk_refuses_is_told_before_landlock() {
    const RMDIR_CALL: u64 = 84;
    const MOUNT: u64 = 165;
    const ENOTDIR: i64 = -20;
    const ELOOP: i64 = -40;
    let mut e = Env::new();
    for dir in ["/tmp/yes", "/tmp/no", "/tmp/no/sub", "/tmp/held"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    for file in ["/tmp/no/f", "/tmp/no/sub/f", "/tmp/no/x"] {
        assert!(e.on(OPEN, file, [0o101, 0o644]) >= 0);
    }
    assert_eq!(e.two(SYMLINK, "/tmp/no/f", "/tmp/yes/fl"), 0);
    assert_eq!(e.two(SYMLINK, "/tmp/no/sub", "/tmp/yes/l"), 0);
    // A mount that follows no link, with a link in it.
    let (kind, at) = (e.put(0, "tmpfs"), e.put(1, "/tmp/held"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 256, 0]), 0);
    assert_eq!(e.two(SYMLINK, "/tmp/no/sub", "/tmp/held/l"), 0);
    let rights = MOVE | (1 << 12);
    e.restrict(&[(rights, &[("/tmp/yes", rights), ("/tmp/held", rights)])]);
    let got = [
        e.on(MKDIR, "/tmp/yes/fl/../made", [0o755, 0]),
        e.two(SYMLINK, "to", "/tmp/yes/fl/../link"),
        e.on(UNLINK, "/tmp/yes/fl/../x", [0, 0]),
        e.on(RMDIR_CALL, "/tmp/yes/l/f/..", [0, 0]),
        e.on(MKDIR, "/tmp/held/l/../made", [0o755, 0]),
        e.on(UNLINK, "/tmp/held/l/../x", [0, 0]),
    ];
    assert_eq!(got, [ENOTDIR, ENOTDIR, ENOTDIR, ENOTDIR, ELOOP, ELOOP]);
}

/// A file of no path, as one that standard input holds, is asked of the root
/// alone: a rule on the root allows it, and one on another directory does not.
#[test]
fn a_file_of_no_path_is_asked_of_the_root() {
    use crate::files::file_identity;
    use crate::landlock::{Identity, check_with};
    use paludarium_vfs::Route;
    for (rule, allowed) in [("/", true), ("/tmp", false)] {
        let mut e = Env::new();
        let ruleset = e.ruleset(&[READ]);
        assert_eq!(e.beneath(ruleset, rule, READ), 0);
        e.enforce(ruleset);
        let files = &e.k.files;
        // The file itself is one that no rule names.
        let object = |p: &Route| match p.shown() {
            b"" => Some((u64::MAX, 1)),
            _ => file_identity(files, p),
        };
        let domain = &e.t.state.credentials.landlock;
        let none = Route::from_root("");
        let asked = check_with(domain, Identity::on(files, &object), &none, READ);
        assert_eq!(asked.is_ok(), allowed, "{rule}");
    }
}

/// A check goes up from a file by the directories that hold one another on
/// its mount: for a place below what covers a directory above it since, the
/// rule on that directory still counts, as it does for the file by its path
/// before the cover.
#[test]
fn a_check_goes_up_by_the_directories_that_hold_the_file() {
    use crate::files::file_identity;
    use crate::landlock::{Identity, check_with};
    use paludarium_vfs::Route;
    const MOUNT: u64 = 165;
    let mut e = Env::new();
    for dir in ["/tmp/t", "/tmp/t/dir"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    assert!(e.on(OPEN, "/tmp/t/dir/name", [0o101, 0o644]) >= 0);
    let dir = Route::from_root("/tmp/t/dir");
    let held = e.k.files.fs().held_there(&dir).unwrap();
    let ruleset = e.ruleset(&[READ]);
    assert_eq!(e.beneath(ruleset, "/tmp/t", READ), 0);
    let asked = |e: &Env, place: &Route| {
        let files = &e.k.files;
        let object = |p: &Route| file_identity(files, p);
        let domain = &e.t.state.credentials.landlock;
        check_with(domain, Identity::on(files, &object), place, READ).is_ok()
    };
    let by_path = dir.join(b"name");
    let below = Route::on(held, b"/tmp/t/dir".to_vec()).join(b"name");
    // A mount since on a directory above, and then the domain.
    let (kind, at) = (e.put(0, "tmpfs"), e.put(1, "/tmp"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    e.enforce(ruleset);
    // The path leads to no file by now; the place is where it was.
    assert!(!asked(&e, &by_path));
    assert!(asked(&e, &below));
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

/// An exec by a descriptor is asked of the file and of what is above it,
/// wherever its mount and its directory are by then: a rule there lets it
/// run, which the file, being no program, ends with `ENOEXEC`.
#[test]
fn an_exec_by_a_descriptor_is_asked_of_where_its_file_is() {
    const EXECVE: u64 = 59;
    const EXECVEAT: u64 = 322;
    const CHMOD: u64 = 90;
    const MOUNT: u64 = 165;
    const MS_MOVE: u64 = 8192;
    const ENOEXEC: i64 = -8;
    for (rule, renamed, want) in [
        ("/tmp/to", false, ENOEXEC),
        ("/tmp/to/d", false, ENOEXEC),
        ("/tmp/to/e", true, ENOEXEC),
        ("/tmp", false, ENOEXEC),
        ("/", false, ENOEXEC),
        ("/tmp/m", false, EACCES),
        ("/tmp/m", true, EACCES),
        ("/tmp/to/e", false, EACCES),
    ] {
        for by_link in [false, true] {
            let mut e = Env::new();
            assert_eq!(e.on(MKDIR, "/tmp/to", [0o755, 0]), 0);
            e.make("/tmp/m/d/p");
            assert_eq!(e.on(CHMOD, "/tmp/m/d/p", [0o755, 0]), 0);
            let fd = e.on(OPEN, "/tmp/m/d/p", [O_PATH, 0]);
            assert!(fd >= 0, "{fd}");
            let (from, to) = (e.put(0, "/tmp/m"), e.put(1, "/tmp/to"));
            assert_eq!(e.call(MOUNT, [from, to, 0, MS_MOVE, 0]), 0);
            if renamed {
                assert_eq!(e.two(RENAME, "/tmp/to/d", "/tmp/to/e"), 0);
            } else {
                assert_eq!(e.on(MKDIR, "/tmp/to/e", [0o755, 0]), 0);
            }
            e.restrict(&[(EXECUTE | READ, &[(rule, EXECUTE | READ)])]);
            let got = if by_link {
                e.on(EXECVE, &format!("/proc/self/fd/{fd}"), [0, 0])
            } else {
                let none = e.put(0, "");
                e.call(EXECVEAT, [fd as u64, none, 0, 0, 0x1000])
            };
            assert_eq!(got, want, "{rule} {renamed} {by_link}");
        }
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
/// further name of a file that has one in the directory it was made in.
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
                if answers[0] != answers[1] {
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
                    // Out of the directory it was made in.
                    let rules = [("/tmp/a", a | REFER), ("/tmp/b", b | REFER)];
                    e.restrict(&[(MKFILE | REFER, &rules)]);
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

/// A devpts `mount` made is asked for as where it is mounted: a rule on the
/// machine's own `/dev/pts` or on `/dev` allows nothing in it. The open by
/// its name and `TIOCGPTPEER` ask alike. Linux 7.4's answers, which the
/// `devpts_instances` differential test compares too.
#[test]
fn a_terminal_of_a_new_devpts_asks_as_where_it_is_mounted() {
    for (rule, allowed) in [
        (None, [EACCES, 0]),
        (Some("/tmp/p"), [0, 0]),
        (Some("/tmp"), [0, 0]),
        (Some("/dev/pts"), [EACCES, 0]),
        (Some("/dev"), [EACCES, 0]),
    ] {
        for mode in 0..3 {
            let mut e = Env::new();
            assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
            let (at, kind) = (e.put(1, "/tmp/p"), e.put(2, "devpts"));
            assert_eq!(e.call(165, [kind, at, kind, 0, 0]), 0);
            let own = master_of(&mut e, "/dev/ptmx");
            let master = master_of(&mut e, "/tmp/p/ptmx");
            let handled = READ | WRITE | IOCTL_DEV;
            let rules: Vec<_> = rule.iter().map(|rule| (*rule, handled)).collect();
            e.restrict(&[(handled, &rules)]);
            let what = format!("rule on {rule:?}, {mode}");
            let named = e.on(OPEN, "/tmp/p/0", [NOCTTY | mode, 0]);
            assert_eq!(
                opened_terminal(&mut e, named),
                allowed,
                "by its name: {what}"
            );
            let peer = e.call(IOCTL, [master, TIOCGPTPEER, NOCTTY | mode, 0, 0]);
            assert_eq!(opened_terminal(&mut e, peer), allowed, "{what}");
            let _ = own;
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

/// What rules there are for an open by a link of `/proc`, and whether they
/// reach a file that is in `/a`.
/// The path of the link itself is asked for first, which `/proc` has a rule for.
const PLACES: [(&str, i64); 6] = [
    ("/", 0),
    ("/a", 0),
    ("/a/f", 0),
    ("/proc", EACCES),
    ("/b", EACCES),
    ("/dev", EACCES),
];

/// An open by a descriptor's link asks for the file the descriptor holds, where
/// that is, besides the link, and for the link alone once no name is left of it.
#[test]
fn an_open_by_a_descriptors_link_asks_for_its_file() {
    const MKNOD: u64 = 133;
    for (rule, allowed) in PLACES {
        for (fifo, removed) in [(false, false), (false, true), (true, false), (true, true)] {
            for link in ["/proc/self/fd/", "/dev/fd/", "/proc/thread-self/fd/"] {
                let mut e = Env::new();
                for dir in ["/a", "/b"] {
                    assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
                }
                if fifo {
                    assert_eq!(e.on(MKNOD, "/a/f", [0o010_777, 0]), 0);
                } else {
                    e.make("/a/f");
                }
                let fd = e.on(OPEN, "/a/f", [O_PATH, 0]);
                let kept = e.on(OPEN, "/a/f", [2, 0]);
                assert!(fd >= 0 && kept >= 0);
                let link = format!("{link}{fd}");
                let all = READ | WRITE | TRUNCATE;
                let ruleset = e.ruleset(&[all]);
                for rule in [rule, "/proc", "/dev"] {
                    assert_eq!(e.beneath(ruleset, rule, all), 0);
                }
                if removed {
                    assert_eq!(e.on(UNLINK, "/a/f", [0, 0]), 0);
                }
                e.enforce(ruleset);
                let what = format!("{link}, rule on {rule}, fifo {fifo}, removed {removed}");
                for flags in [0, 1, 2, 0o1001] {
                    // One whose name is gone is asked for by its link alone.
                    let alone = by_the_link_alone(|| e.open(&link, flags)).min(0);
                    let allowed = if removed { alone } else { allowed };
                    let got = e.open(&link, flags);
                    assert_eq!(got.min(0), allowed, "{what}: {flags:o}");
                }
                assert!(e.open(&link, O_PATH) >= 0, "{what}");
            }
        }
    }
}

/// An open by a link of a process's directory, or by a symbolic link to one, asks
/// for the file it leads to, and for no right on the link: one in no hierarchy
/// opens without a rule, and a rule on `/proc` takes nothing from the file's.
#[test]
fn an_open_by_a_link_of_proc_asks_for_no_right_on_the_link() {
    const PIPE: u64 = 22;
    const MEMFD: u64 = 319;
    const ELOOP: i64 = -40;
    const NOFOLLOW: u64 = 0o400000;
    const OPENAT: u64 = 257;
    const O_EMPTYPATH: u64 = 0o400_000_000;
    for (rule, allowed) in [("/a", 0), ("/b", EACCES), ("/proc", EACCES), ("", EACCES)] {
        for links in [false, true] {
            let mut e = Env::new();
            for dir in ["/a", "/b"] {
                assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
            }
            e.make("/a/f");
            let fd = e.on(OPEN, "/a/f", [O_PATH, 0]);
            assert_eq!(e.on(CHDIR, "/a", [0, 0]), 0);
            let ends = e.put(3, "        ");
            assert_eq!(e.call(PIPE, [ends, 0, 0, 0, 0]), 0);
            let mut end = [0; 4];
            e.m.read(GuestAddr(ends), &mut end).unwrap();
            let pipe = u32::from_le_bytes(end);
            let memfd = e.on(MEMFD, "m", [0, 0]);
            let by_fd = format!("/proc/self/fd/{fd}");
            assert_eq!(e.two(SYMLINK, &by_fd, "/b/s"), 0);
            const ALL: u64 = WHOLE | 1 << 3;
            let ruleset = e.ruleset(&[ALL]);
            if !rule.is_empty() {
                assert_eq!(e.beneath(ruleset, rule, ALL), 0);
            }
            if links {
                // It lets nothing be written.
                assert_eq!(e.beneath(ruleset, "/proc", READ), 0);
            }
            e.enforce(ruleset);
            let what = format!("rule on {rule}, on the links {links}");
            const DUP2: u64 = 33;
            assert_eq!(e.call(DUP2, [fd as u64, 0, 0, 0, 0]), 0);
            for link in [&by_fd, &format!("/dev/fd/{fd}"), "/dev/stdin", "/b/s"] {
                assert_eq!(e.open(link, 0).min(0), allowed, "{what}: {link}");
                assert_eq!(e.open(link, 0o1001).min(0), allowed, "{what}: {link}");
                let again = e.on(OPEN, link, [1, 0]);
                assert_eq!(again.min(0), allowed, "{what}: {link}");
                if again >= 0 {
                    let cut = e.call(FTRUNCATE, [again as u64, 0, 0, 0, 0]);
                    assert_eq!(cut, 0, "{what}: {link}");
                }
                assert_eq!(e.open(link, NOFOLLOW), ELOOP, "{what}: {link}");
            }
            assert_eq!(e.open("/proc/self/cwd", 0).min(0), allowed, "{what}");
            let empty = e.put(0, "");
            let got = e.call(OPENAT, [fd as u64, empty, O_EMPTYPATH, 0, 0]);
            assert_eq!(got.min(0), allowed, "{what}: no path");
            // One may not be cut, which no rule is asked for.
            let by_pipe = format!("/proc/self/fd/{pipe}");
            let again = e.on(OPEN, &by_pipe, [2, 0]) as u64;
            assert_eq!(e.call(FTRUNCATE, [again, 0, 0, 0, 0]), -22, "{what}");
            for link in [
                by_pipe.clone(),
                format!("/dev/fd/{memfd}"),
                "/proc/self/ns/uts".to_string(),
            ] {
                assert!(e.open(&link, 0) >= 0, "{what}: {link}");
            }
        }
    }
}

/// The open file has no more rights than its file had at the open.
#[test]
fn a_file_opened_by_a_link_keeps_its_own_rights() {
    for (rule, resized) in [("/a", 0), ("/proc", EACCES)] {
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/a", [0o755, 0]), 0);
        e.make("/a/f");
        let fd = e.on(OPEN, "/a/f", [O_PATH, 0]);
        e.restrict_by_link(TRUNCATE, &[(rule, TRUNCATE)]);
        let again = e.on(OPEN, &format!("/proc/self/fd/{fd}"), [1, 0]);
        assert!(again >= 0);
        let got = e.call(FTRUNCATE, [again as u64, 0, 0, 0, 0]);
        assert_eq!(got, resized, "rule on {rule}");
    }
}

/// What `open` gives where the link alone is asked for, as it was before the
/// file that a link leads to was.
fn by_the_link_alone<T>(open: impl FnOnce() -> T) -> T {
    crate::files::LINK_ALONE.set(true);
    let got = open();
    crate::files::LINK_ALONE.set(false);
    got
}

/// A file that was renamed, or whose directory was, is below the directories it
/// is in now, not those that have its old names.
#[test]
fn a_file_that_was_renamed_is_below_where_it_is_now() {
    for state in ["renamed", "its directory renamed"] {
        for (rule, allowed) in [("a", EACCES), ("b", 0), ("itself", 0), ("", 0)] {
            let mut e = Env::new();
            for dir in ["/a", "/b", "/new"] {
                assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
            }
            e.make("/a/f");
            e.make("/new/f");
            let fd = e.on(OPEN, "/a/f", [O_PATH, 0]);
            let ruleset = e.ruleset(&[READ]);
            assert_eq!(e.beneath(ruleset, "/proc", READ), 0);
            if rule == "itself" {
                assert_eq!(e.beneath(ruleset, "/a/f", READ), 0);
            }
            match state {
                "renamed" => assert_eq!(e.two(RENAME, "/a/f", "/b/f"), 0),
                _ => {
                    assert_eq!(e.two(RENAME, "/a", "/b/a"), 0);
                    assert_eq!(e.two(RENAME, "/new", "/a"), 0);
                }
            }
            if rule != "itself" {
                assert_eq!(e.beneath(ruleset, &format!("/{rule}"), READ), 0);
            }
            e.enforce(ruleset);
            let link = format!("/proc/self/fd/{fd}");
            assert_eq!(by_the_link_alone(|| e.open(&link, 0)).min(0), 0);
            assert_eq!(e.open(&link, 0).min(0), allowed, "{state}, rule on {rule}");
        }
    }
}

/// Files on mounts of the kernel's own are in no hierarchy that is asked for.
#[test]
fn a_link_to_a_file_in_no_hierarchy_opens() {
    const PIPE: u64 = 22;
    const MEMFD: u64 = 319;
    let mut e = Env::new();
    let ends = e.put(3, "        ");
    assert_eq!(e.call(PIPE, [ends, 0, 0, 0, 0]), 0);
    let mut end = [0; 4];
    e.m.read(GuestAddr(ends), &mut end).unwrap();
    let pipe = i64::from(u32::from_le_bytes(end));
    let memfd = e.on(MEMFD, "m", [0, 0]);
    let namespace = e.on(OPEN, "/proc/self/ns/uts", [0, 0]);
    const MQ_OPEN: u64 = 240;
    let queue = e.on(MQ_OPEN, "q", [0o102, 0o600]);
    assert!(memfd >= 0 && namespace >= 0 && queue >= 0);
    e.restrict_by_link(READ | WRITE | TRUNCATE, &[]);
    for fd in [pipe, memfd, namespace, queue] {
        let got = e.open(&format!("/proc/self/fd/{fd}"), 0);
        assert!(got >= 0, "{fd}: {got}");
    }
    assert!(e.open("/proc/self/ns/uts", 0) >= 0);
}

const CHDIR: u64 = 80;
const RMDIR_CALL: u64 = 84;
const WHOLE: u64 = READ | WRITE | TRUNCATE;
const TRUNCATE_CALL: u64 = 76;

impl Env {
    /// Has `rights` handled and given by `rules`, and to all links of `/proc`.
    fn restrict_by_link(&mut self, rights: u64, rules: &[(&str, u64)]) {
        let rules = [rules, &[("/proc", rights)]].concat();
        self.restrict(&[(rights, &rules)]);
    }
    /// A child, and its number.
    fn fork(&mut self) -> (Env, i64) {
        const FORK: u64 = 57;
        let pid = self.call(FORK, [0; 5]);
        assert!(pid > 0, "{pid}");
        let (mut k, t) = self.k.take_child().unwrap();
        let m = k.take_spawn_memory().unwrap();
        (Env { k, t, m }, pid)
    }
}

/// Takes the descriptor `fd` out of every table while `f` runs.
fn in_flight(e: &mut Env, fd: i64, f: impl FnOnce(&mut Env)) -> i64 {
    const SENDMSG: u64 = 46;
    const RECVMSG: u64 = 47;
    const SOCKETPAIR: u64 = 53;
    let pair = e.words(4, &[0]);
    assert_eq!(e.call(SOCKETPAIR, [1, DGRAM, 0, pair, 0]), 0);
    let mut ends = [0; 8];
    e.m.read(GuestAddr(pair), &mut ends).unwrap();
    let end = |at: usize| u64::from(u32::from_le_bytes(ends[at * 4..][..4].try_into().unwrap()));
    let byte = e.put(5, "x");
    let vector = e.words(6, &[byte, 1]);
    // SOL_SOCKET, SCM_RIGHTS.
    let rights = e.words(7, &[20, 1 | 1 << 32, fd as u64]);
    let message = e.words(8, &[0, 0, vector, 1, rights, 24, 0]);
    assert_eq!(e.call(SENDMSG, [end(0), message, 0, 0, 0]), 1);
    assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
    f(e);
    let message = e.words(8, &[0, 0, vector, 1, rights, 24, 0]);
    assert_eq!(e.call(RECVMSG, [end(1), message, 0, 0, 0]), 1);
    let mut got = [0; 4];
    e.m.read(GuestAddr(rights + 16), &mut got).unwrap();
    i64::from(u32::from_le_bytes(got))
}

/// In a new mount namespace the root still counts for the files from the old
/// one, and their directories: leaving the namespace is no
/// way around a rule.
#[test]
fn a_file_from_another_mount_namespace_is_below_the_root() {
    const UNSHARE: u64 = 272;
    for removed in [false, true] {
        for rule in ["/", "/a", "/b"] {
            let mut e = Env::new();
            for dir in ["/a", "/b"] {
                assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
            }
            e.make("/a/f");
            let fd = e.on(OPEN, "/a/f", [2, 0]);
            if removed {
                assert_eq!(e.on(UNLINK, "/a/f", [0, 0]), 0);
            }
            assert_eq!(e.call(UNSHARE, [0x20000, 0, 0, 0, 0]), 0);
            e.restrict_by_link(WHOLE, &[(rule, WHOLE)]);
            let link = format!("/proc/self/fd/{fd}");
            // One whose name is gone is asked for by its link alone.
            let alone = by_the_link_alone(|| e.open(&link, 0o1001)).min(0);
            let allowed = match (removed, rule) {
                (true, _) => alone,
                (false, "/b") => EACCES,
                (false, _) => 0,
            };
            let what = format!("rule on {rule}, removed {removed}");
            assert_eq!(e.open(&link, 0o1001).min(0), allowed, "{what}");
        }
    }
}

/// The directory of an ended task tells that before Landlock is asked.
#[test]
fn an_ended_tasks_directory_is_refused_for_that_first() {
    const WAIT4: u64 = 61;
    let mut e = Env::new();
    let (mut other, pid) = e.fork();
    let fd = e.on(OPEN, &format!("/proc/{pid}"), [O_PATH, 0]);
    assert!(fd >= 0, "{fd}");
    other.k.finish_thread(&mut other.t, &other.m);
    other
        .k
        .complete_process(paludarium_types::ExitStatus::Exited(0));
    assert_eq!(e.call(WAIT4, [pid as u64, 0, 0, 0, 0]), pid);
    e.restrict_by_link(WHOLE | 1 << 3, &[]);
    let link = format!("/proc/self/fd/{fd}");
    assert_eq!(e.open(&link, 0), -3); // ESRCH
    assert_eq!(e.open(&link, 1), -21); // EISDIR
}

/// The file of a process in another mount namespace is where that has it, not
/// where the caller has a directory of the same name.
#[test]
fn a_file_of_another_mount_namespace_is_not_in_the_callers_directory() {
    const SETNS: u64 = 308;
    for (rule, allowed) in [("/a", EACCES), ("/", 0)] {
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/a", [0o755, 0]), 0);
        let (mut maker, pid) = e.fork();
        assert_eq!(maker.call(UNSHARE, [0x20000, 0, 0, 0, 0]), 0);
        assert_eq!(maker.mount("/a", 0), 0);
        maker.make("/a/f");
        let namespace = e.on(OPEN, &format!("/proc/{pid}/ns/mnt"), [0, 0]);
        assert!(namespace >= 0, "{namespace}");
        e.restrict_by_link(WHOLE, &[(rule, WHOLE)]);
        // In the domain, as one outside it has links the caller may not follow.
        let (mut other, pid) = e.fork();
        assert_eq!(other.call(SETNS, [namespace as u64, 0, 0, 0, 0]), 0);
        let fd = other.on(OPEN, "/a/f", [O_PATH, 0]);
        assert!(fd >= 0, "{fd}");
        let link = format!("/proc/{pid}/fd/{fd}");
        assert_eq!(e.open(&link, 0), allowed, "rule on {rule}");
    }
}

/// A file the kernel makes is where the mount that it was opened on shows it: a
/// bind mount too, and in a copy of the mount namespace.
#[test]
fn a_kernels_file_is_where_its_mount_shows_it() {
    const UNSHARE: u64 = 272;
    for (from, name, flags) in [
        ("/dev", "null", 0),
        ("/dev/pts", "ptmx", NOCTTY),
        ("/dev/mqueue", "q", 0o102),
        ("/proc", "version", 0),
    ] {
        for bound in [false, true] {
            for unshared in [false, true] {
                let at = if bound { "/jail/d" } else { from };
                let own = format!("{at}/{name}");
                for (rule, allowed) in [
                    (at, 0),
                    (from, 0),
                    (&own[..], 0),
                    ("/", 0),
                    ("/jail", if bound { 0 } else { EACCES }),
                    ("/b", EACCES),
                ] {
                    let mut e = Env::new();
                    for dir in ["/jail", "/jail/d", "/b"] {
                        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
                    }
                    if bound {
                        assert_eq!(e.bind(from, at), 0);
                    }
                    let fd = e.on(OPEN, &own, [flags, 0o600]);
                    assert!(fd >= 0, "{own}: {fd}");
                    if unshared {
                        assert_eq!(e.call(UNSHARE, [0x20000, 0, 0, 0, 0]), 0);
                    }
                    let link = "/proc/self/fd";
                    e.restrict(&[(READ, &[(rule, READ), (link, READ)])]);
                    let got = e.open(&format!("/proc/self/fd/{fd}"), NOCTTY).min(0);
                    // `/proc/self/fd` is no directory above the file.
                    assert_eq!(got, allowed, "{own}, rule on {rule}, unshared {unshared}");
                }
            }
        }
    }
}

/// The root of a file system of the kernel's is the directory a rule names.
#[test]
fn a_link_to_a_kernels_directory_asks_for_it() {
    const READ_DIR: u64 = 1 << 3;
    for dir in ["/dev", "/dev/pts", "/dev/mqueue", "/proc"] {
        for (rule, allowed, slash) in [
            (dir, 0, ""),
            ("/", 0, ""),
            ("/b", EACCES, ""),
            (dir, 0, "/"),
            ("/b", EACCES, "/"),
        ] {
            let mut e = Env::new();
            assert_eq!(e.on(MKDIR, "/b", [0o755, 0]), 0);
            let fd = e.on(OPEN, &format!("{dir}{slash}"), [O_PATH, 0]);
            assert!(fd >= 0, "{dir}: {fd}");
            e.restrict(&[(READ_DIR, &[(rule, READ_DIR), ("/proc/self/fd", READ_DIR)])]);
            let got = e.open(&format!("/proc/self/fd/{fd}"), 0o200000).min(0);
            assert_eq!(got, allowed, "{dir}{slash}, rule on {rule}");
        }
    }
}

/// A file of the kernel's that a mount shows alone is where that is.
#[test]
fn a_kernels_file_mounted_on_a_file_is_there() {
    for (rule, allowed) in [("/a", 0), ("/a/v", 0), ("/proc/version", 0), ("/b", EACCES)] {
        let mut e = Env::new();
        for dir in ["/a", "/b"] {
            assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        }
        e.make("/a/v");
        assert_eq!(e.bind("/proc/version", "/a/v"), 0);
        let fd = e.on(OPEN, "/a/v", [0, 0]);
        assert!(fd >= 0, "{fd}");
        e.restrict(&[(READ, &[(rule, READ), ("/proc/self/fd", READ)])]);
        let got = e.open(&format!("/proc/self/fd/{fd}"), 0).min(0);
        assert_eq!(got, allowed, "rule on {rule}");
    }
}

/// Each proc file system is a hierarchy of its own, whatever is at `/proc`.
#[test]
fn a_file_of_one_proc_is_not_in_another() {
    for bound in [false, true] {
        for (rule, allowed) in [("/m", 0), ("/m/p", 0), ("/proc", EACCES), ("/b", EACCES)] {
            // The link is asked for in the other one too (`limitations.md`).
            if !bound && rule == "/m" {
                continue;
            }
            let mut e = Env::new();
            for dir in ["/m", "/m/p", "/b"] {
                assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
            }
            let proc = |e: &mut Env, at: &str| {
                let words = ["none", at, "proc"];
                let [none, at, kind] = [0, 1, 2].map(|i| e.put(i, words[i as usize]));
                assert_eq!(e.call(165, [none, at, kind, 0, 0]), 0); // mount
            };
            if bound {
                assert_eq!(e.bind("/proc", "/m/p"), 0);
            } else {
                proc(&mut e, "/m/p");
            }
            proc(&mut e, "/proc");
            let fd = e.on(OPEN, "/m/p/version", [0, 0]);
            assert!(fd >= 0, "{fd}");
            e.restrict(&[(READ, &[(rule, READ), ("/proc/self/fd", READ)])]);
            let got = e.open(&format!("/proc/self/fd/{fd}"), 0).min(0);
            assert_eq!(got, allowed, "bound {bound}, rule on {rule}");
        }
    }
}

/// A file that another process opened before it left the mount namespace.
#[test]
fn a_file_of_a_process_that_left_is_in_its_copy() {
    const UNSHARE: u64 = 272;
    for (rule, allowed) in [("/", 0), ("/a", 0), ("/b", EACCES)] {
        let mut e = Env::new();
        for dir in ["/a", "/b"] {
            assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        }
        e.make("/a/f");
        let fd = e.on(OPEN, "/a/f", [2, 0]);
        e.restrict_by_link(WHOLE, &[(rule, WHOLE)]);
        let pid = e.call(39, [0; 5]); // getpid
        let (mut child, _) = e.fork();
        assert_eq!(e.call(UNSHARE, [0x20000, 0, 0, 0, 0]), 0);
        let link = format!("/proc/{pid}/fd/{fd}");
        assert_eq!(child.open(&link, 0).min(0), allowed, "rule on {rule}");
    }
}

/// The check of a link's file lets through what the check of the link alone
/// refuses only where a rule reaches the file, or the file is in no hierarchy;
/// and what that one lets through is open with no more rights, or refused.
#[test]
fn the_check_of_a_links_file_lets_nothing_more_through() {
    const MKNOD: u64 = 133;
    const MQ_OPEN: u64 = 240;
    const MEMFD: u64 = 319;
    const ALL: u64 = WHOLE | 1 << 3;
    const ETXTBSY: i64 = -26;
    let (mut kept, mut fewer, mut more) = (0, 0, 0);
    // `ruled`: a rule reaches the file where it is now.
    let mut both = |e: &mut Env, what: &str, ruled: bool, call: &mut dyn FnMut(&mut Env) -> i64| {
        // Each on its own descriptor, and what that may do then.
        let mut one = |alone: bool| {
            crate::files::LINK_ALONE.set(alone);
            let got = call(e);
            crate::files::LINK_ALONE.set(false);
            let cut = if got >= 0 {
                let cut = e.call(FTRUNCATE, [got as u64, 0, 0, 0, 0]);
                assert_eq!(e.call(CLOSE, [got as u64, 0, 0, 0, 0]), 0);
                cut
            } else {
                0
            };
            (got.min(0), cut)
        };
        let (path, file) = (one(true), one(false));
        if path.0 == ETXTBSY && file.0 == EACCES {
            // An open to read empties the file only once it is open.
            assert!(what.ends_with(", 1000") && !ruled, "{what}");
        } else if path.0 == EACCES && file.0 == 0 {
            assert!(ruled, "{what}");
            more += 1;
        } else if path.0 == EACCES {
            // Or the open itself refuses it, which is told first.
            assert!(!ruled || file.0 != EACCES, "{what}");
        } else if path.0 < 0 {
            assert_eq!(file, path, "{what}");
        } else if file.0 == 0 {
            assert!(
                file.1 == path.1 || file.1 == EACCES,
                "{what}: {path:?} {file:?}"
            );
            kept += 1;
        } else {
            assert_eq!(file.0, EACCES, "{what}");
            assert!(!ruled, "{what}");
            fewer += 1;
        }
    };
    for state in ["", "removed", "renamed", "covered", "read-only", "running"] {
        for rules in [
            &["/"][..],
            &["/proc"],
            &["/dev"],
            &["/a"],
            &["/proc", "/a"],
            &["/proc", "/dev"],
            &["/proc", "/b"],
            &["/proc/self/fd"],
            &["/l", "/proc"],
            &[],
        ] {
            let mut e = Env::new();
            for dir in ["/a", "/a/d", "/b", "/new"] {
                assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
            }
            assert_eq!(e.bind("/a", "/a"), 0);
            for file in ["/a/f", "/new/f", "/l"] {
                e.make(file);
            }
            assert_eq!(e.on(MKNOD, "/a/p", [0o010_600, 0]), 0);
            if state == "running" {
                e.k.set_executable(b"/a/f");
            }
            let mut fds = vec![
                e.on(OPEN, "/a/f", [O_PATH, 0]),
                e.on(OPEN, "/a/p", [2, 0]),
                e.on(MEMFD, "m", [0, 0]),
                e.on(MQ_OPEN, "q", [0o102, 0o600]),
            ];
            for path in [
                "/a/d",
                "/dev/null",
                "/proc/version",
                "/proc/self",
                "/proc/self/ns/uts",
            ] {
                fds.push(e.on(OPEN, path, [0, 0]));
            }
            assert!(fds.iter().all(|&fd| fd >= 0), "{fds:?}");
            assert_eq!(e.on(CHDIR, "/a/d", [0, 0]), 0);
            let ruleset = e.ruleset(&[ALL]);
            for rule in rules {
                let rights = if *rule == "/l" { WHOLE } else { ALL };
                assert_eq!(e.beneath(ruleset, rule, rights), 0, "{rule}");
            }
            match state {
                "removed" => assert_eq!(e.on(UNLINK, "/a/f", [0, 0]), 0),
                "renamed" => assert_eq!(e.two(RENAME, "/a/f", "/a/g"), 0),
                "covered" => assert_eq!(e.bind("/new", "/a"), 0),
                "read-only" => assert_eq!(e.mount("/a", 0x1021), 0),
                _ => {}
            }
            let last = fds[0];
            assert_eq!(e.two(SYMLINK, &format!("/proc/self/fd/{last}"), "/s"), 0);
            e.enforce(ruleset);
            // What is above each file, none for one in no hierarchy.
            let below = |dir, gone: bool| Some(if gone { vec!["/"] } else { vec![dir, "/"] });
            // A directory that covers it takes nothing from a descriptor's file,
            // but a walk to the working directory's path comes to that.
            let covered = state == "covered";
            let file = below("/a", state == "removed");
            let mut links: Vec<(String, Option<Vec<&str>>)> = vec![
                ("/s".into(), file.clone()),
                ("/proc/self/cwd".into(), below("/a", covered)),
                ("/proc/self/root".into(), Some(vec!["/"])),
                ("/proc/self/exe".into(), below("/a", state != "running")),
            ];
            let above = [
                file,
                below("/a", false),
                None,
                Some(vec![]),
                below("/a", false),
                below("/dev", false),
                below("/proc", false),
                below("/proc", false),
                None,
            ];
            for (fd, above) in fds.into_iter().zip(above) {
                links.push((format!("/proc/self/fd/{fd}"), above.clone()));
                links.push((format!("/dev/fd/{fd}"), above));
            }
            for (link, above) in &links {
                let ruled = (above.as_ref())
                    .is_none_or(|above| above.iter().any(|dir| rules.contains(dir)));
                // Not one that would wait for a writer.
                for flags in [0, 1, 2, 0o1000, 0o1001, 0o1002, 0o100, 0o200000, O_PATH] {
                    let what = format!("{state}, rules on {rules:?}: {link}, {flags:o}");
                    // The descriptor itself, for what it may do then.
                    let mut open = |e: &mut Env| e.on(OPEN, link, [flags | 0o4000, 0o644]);
                    both(&mut e, &what, ruled, &mut open);
                }
            }
        }
    }
    assert!(
        kept > 1000 && fewer > 500 && more > 500,
        "{kept} {fewer} {more}"
    );
}

const NEW_MOUNTS: [u64; 5] = [0x20000, 0, 0, 0, 0];

impl Env {
    fn dirs(&mut self, dirs: &[&str]) {
        for dir in dirs {
            assert_eq!(self.on(MKDIR, dir, [0o755, 0]), 0, "{dir}");
        }
    }
    /// `mount` of `kind` at `at`.
    fn new_mount(&mut self, kind: &str, at: &str, options: &str) {
        let words = ["none", at, kind, options];
        let [none, at, kind, options] = [0, 1, 2, 3].map(|i| self.put(i, words[i as usize]));
        assert_eq!(self.call(165, [none, at, kind, 0, options]), 0);
    }
    /// `mount` of `from` at `at` with `flags`.
    fn mount_from(&mut self, from: &str, at: &str, flags: u64) {
        let (from, at) = (self.put(0, from), self.put(1, at));
        assert_eq!(self.call(165, [from, at, 0, flags, 0]), 0);
    }
    /// Has `right` handled and given by a rule on `rule` and to the links of
    /// descriptors.
    fn restrict_link(&mut self, right: u64, rule: &str) {
        self.restrict(&[(right, &[(rule, right), ("/proc/self/fd", right)])]);
    }
    fn relink(&mut self, fd: i64, flags: u64) -> i64 {
        self.on(OPEN, &format!("/proc/self/fd/{fd}"), [flags | NOCTTY, 0])
    }
}

/// `/dev` may be a directory like any other, and is one in the view of another
/// process too.
#[test]
fn an_ordinary_dev_counts_in_the_view_of_another_process() {
    for rule in ["/dev", "/", "/b"] {
        let mut e = Env::new();
        e.dirs(&["/n"]);
        assert_eq!(e.mount("/n", 0), 0);
        e.dirs(&["/n/dev", "/n/old", "/n/proc", "/n/b"]);
        assert_eq!(e.bind("/proc", "/n/proc"), 0);
        assert_eq!(e.two(155, "/n", "/n/old"), 0); // pivot_root
        e.make("/dev/foo");
        let fd = e.on(OPEN, "/dev/foo", [0, 0]);
        assert!(fd >= 0, "{fd}");
        e.restrict_by_link(READ, &[(rule, READ)]);
        let pid = e.call(39, [0; 5]); // getpid
        let (mut child, _) = e.fork();
        assert_eq!(child.call(272, NEW_MOUNTS), 0);
        // `pivot_root` moved the mounts: the file is asked for where it is now.
        let link = format!("/proc/{pid}/fd/{fd}");
        let alone = by_the_link_alone(|| child.open(&link, 0)).min(0);
        assert_eq!(alone, 0);
        let allowed = if rule == "/b" { EACCES } else { 0 };
        assert_eq!(child.open(&link, 0).min(0), allowed, "rule on {rule}");
    }
}

/// Where the file of a process with a root of its own is does not depend on
/// that root.
#[test]
fn a_file_of_a_chrooted_process_is_where_it_was() {
    for (path, rules) in [
        ("/dev/null", &["/dev", "/dev/null", "/"][..]),
        ("/dev/shm/f", &["/dev/shm", "/dev", "/"]),
        ("/a/f", &["/a", "/"]),
    ] {
        for rule in rules.iter().chain(&["/jail", "/b"]) {
            let mut e = Env::new();
            e.dirs(&["/a", "/b", "/jail"]);
            e.make("/a/f");
            e.make("/dev/shm/f");
            let fd = e.on(OPEN, path, [0, 0]);
            assert!(fd >= 0, "{path}: {fd}");
            e.restrict_by_link(READ, &[(rule, READ)]);
            let pid = e.call(39, [0; 5]); // getpid
            let (mut child, _) = e.fork();
            assert_eq!(e.on(161, "/jail", [0, 0]), 0); // chroot
            let got = child.open(&format!("/proc/{pid}/fd/{fd}"), 0);
            let allowed = if rules.contains(rule) { 0 } else { EACCES };
            assert_eq!(got, allowed, "{path}, rule on {rule}");
        }
    }
}

/// The directories of a file on a mount of the kernel's are those that lead there.
#[test]
fn a_kernels_directory_is_the_one_of_its_mount() {
    for (rule, allowed) in [("/jail/dev/shm", 0), ("/jail", 0), ("/b", EACCES)] {
        let mut e = Env::new();
        e.dirs(&["/jail", "/jail/dev", "/b"]);
        assert_eq!(e.bind("/dev", "/jail/dev"), 0);
        e.make("/jail/dev/shm/f");
        let fd = e.on(OPEN, "/jail/dev/shm/f", [0, 0]);
        assert!(fd >= 0, "{fd}");
        e.restrict_link(READ, rule);
        assert_eq!(e.relink(fd, 0).min(0), allowed, "rule on {rule}");
    }
}

/// So is one that was opened again since its mount namespace was left, and it
/// needs a rule as before.
#[test]
fn a_file_opened_again_in_a_new_namespace_is_where_it_was() {
    for (dir, name) in [("/a", "f"), ("/dev", "null")] {
        for how in ["link", "directory", "twice"] {
            for (rule, allowed) in [("/", 0), (dir, 0), ("/b", EACCES)] {
                let mut e = Env::new();
                e.dirs(&["/a", "/b"]);
                e.make("/a/f");
                let mut fd = e.on(OPEN, &format!("{dir}/{name}"), [0, 0]);
                let folder = e.on(OPEN, dir, [O_PATH, 0]);
                assert_eq!(e.call(272, NEW_MOUNTS), 0);
                if how == "twice" {
                    fd = e.relink(fd, 0);
                    assert_eq!(e.call(272, NEW_MOUNTS), 0);
                }
                fd = if how == "directory" {
                    let name = e.put(0, name);
                    e.call(257, [folder as u64, name, 0, 0, 0]) // openat
                } else {
                    e.relink(fd, 0)
                };
                assert!(fd >= 0, "{fd}");
                e.restrict_link(READ, rule);
                let got = e.relink(fd, 0).min(0);
                assert_eq!(got, allowed, "{dir}, {how}, rule on {rule}");
            }
        }
    }
}

/// A terminal that its master opened is in `/dev/pts`.
#[test]
fn a_terminal_of_its_master_is_in_its_directory() {
    const IOCTL: u64 = 16;
    for (rule, allowed) in [
        ("/dev", 0),
        ("/dev/pts", 0),
        ("/dev/pts/0", 0),
        ("/", 0),
        ("/b", EACCES),
    ] {
        for ptmx in ["/dev/ptmx", "/dev/pts/ptmx"] {
            let mut e = Env::new();
            e.dirs(&["/b"]);
            let master = e.on(OPEN, ptmx, [2 | NOCTTY, 0]) as u64;
            let zero = e.put(1, "\0\0\0");
            assert_eq!(e.call(IOCTL, [master, 0x4004_5431, zero, 0, 0]), 0);
            let fd = e.call(IOCTL, [master, 0x5441, 2 | NOCTTY, 0, 0]);
            assert!(fd >= 0, "{fd}");
            e.restrict_link(READ, rule);
            assert_eq!(e.relink(fd, 0).min(0), allowed, "{ptmx}, rule on {rule}");
        }
    }
}

/// The directory of a symbolic link that a file was opened through is not above
/// that file, whatever became of the mounts since.
#[test]
fn the_directory_of_a_link_on_the_way_does_not_count() {
    for (to, name) in [("/b", "f"), ("/dev", "null"), ("/p", "version")] {
        for since in ["", "namespace", "again"] {
            for (rule, allowed) in [("/a", EACCES), ("/", 0)] {
                let mut e = Env::new();
                e.dirs(&["/a", "/b", "/p"]);
                e.make("/b/f");
                assert_eq!(e.bind("/proc", "/p"), 0);
                assert_eq!(e.two(SYMLINK, to, "/a/link"), 0);
                let mut fd = e.on(OPEN, &format!("/a/link/{name}"), [0, 0]);
                assert!(fd >= 0, "{fd}");
                if !since.is_empty() {
                    assert_eq!(e.call(272, NEW_MOUNTS), 0);
                }
                if since == "again" {
                    fd = e.relink(fd, 0);
                }
                e.restrict_link(READ, rule);
                let got = e.relink(fd, 0).min(0);
                assert_eq!(got, allowed, "{to}/{name}, {since}, rule on {rule}");
            }
        }
    }
}

/// The directories above an open file are those of the mount that it was opened on
/// and those above that mount, by where each is now, whatever has its name or covers
/// it. Without a rule on one of them it does not open.
#[test]
fn an_open_file_is_below_its_own_mount() {
    const MKNOD: u64 = 133;
    const OPENAT: u64 = 257;
    const OPEN_TREE: u64 = 428;
    const MOVE_MOUNT: u64 = 429;
    const CLONE: u64 = 1;
    const RECURSIVE: u64 = 0x8000;
    const MOVE: u64 = 0x2000;
    const HERE: u64 = -100_i64 as u64;
    let mut wrong = Vec::new();
    type Rules = &'static [(&'static str, bool)];
    // Where a name of the file's path is gone, another file has it, the file is
    // out of its mount, or its mount is in no tree of mounts any more: the link
    // alone is asked for there, as before, whatever the rule is on.
    let left = [
        "out of its mount, in what has the name of its root",
        "out of its mount",
        "out of its mount, removed",
        "out of its mount, whose root is removed",
        "out of its mount, whose root is renamed",
        "removed",
        "another has its name",
        "renamed unseen",
        "a link by its old name in a new directory",
        "in a namespace that ended",
        "unmounted",
    ];
    let states: [(&str, Rules); 35] = [
        (
            "out of its mount, in what has the name of its root",
            &[("/a/d", true), ("/a", true), ("/b", false)],
        ),
        (
            "out of its mount",
            &[("/b", true), ("/a/d", true), ("/m", true), ("/a", false)],
        ),
        (
            "out of its mount, removed",
            &[("/b", true), ("/a/d", true), ("/m", true), ("/a", false)],
        ),
        (
            "out of its mount, whose root is removed",
            &[("/b", true), ("/a/d", false), ("/a", false)],
        ),
        (
            "out of its mount, whose root is renamed",
            &[("/b", true), ("/y/d", true), ("/y", false)],
        ),
        ("removed", &[("/a", true), ("/", true), ("/b", false)]),
        ("another has its name", &[("/a", true), ("/a/f", false)]),
        ("renamed unseen", &[("/b", true), ("/a", false)]),
        ("a fifo renamed unseen", &[("/b", true), ("/a", false)]),
        (
            "a fifo with a link by its old name",
            &[("/b", true), ("/a", false)],
        ),
        (
            "a link by its old name in a new directory",
            &[("/", true), ("/a", false)],
        ),
        (
            "moved in the namespace before",
            &[("/y", true), ("/x", false)],
        ),
        ("covered", &[("/", true), ("/a", false), ("/b", false)]),
        ("covered by the same file", &[("/", true), ("/a", false)]),
        ("a covered fifo", &[("/", true), ("/m", false)]),
        (
            "a tree attached",
            &[("/a", true), ("/", true), ("/b", false)],
        ),
        (
            "a file by a tree attached",
            &[("/a", true), ("/", true), ("/b", false)],
        ),
        ("a tree", &[("/a", true), ("/a/d", true), ("/", false)]),
        (
            "a mount in a tree",
            &[("/a/sub", true), ("/a", true), ("/", false)],
        ),
        (
            "a tree of the namespace before",
            &[("/a", true), ("/", false)],
        ),
        ("moved", &[("/y", true), ("/a", true), ("/x", false)]),
        (
            "moved to where a link has the name",
            &[
                ("/y", true),
                ("/y/n/d", true),
                ("/y/n/m", false),
                ("/x", false),
            ],
        ),
        (
            "moved in a new namespace",
            &[("/y/n", true), ("/y", false), ("/", true)],
        ),
        (
            "in a namespace that ended",
            &[("/m", true), ("/", false), ("/y", false)],
        ),
        (
            "another mount has the place",
            &[("/y", true), ("/b", false)],
        ),
        ("unmounted", &[("/a", true), ("/", false), ("/m", false)]),
        (
            "unmounted but in use",
            &[("/a", true), ("/", false), ("/m", false)],
        ),
        ("a process with a root and a link", &[]),
        ("a link and two names", &[("/a", true), ("/b", false)]),
        ("a device after pivot_root", &[("/old", true), ("/", true)]),
        (
            "a device in a mount moved",
            &[("/y", true), ("/dev", true), ("/x", false)],
        ),
        ("a covered file of proc", &[("/", true), ("/proc", false)]),
        (
            "a queue removed",
            &[("/dev/mqueue", true), ("/dev", true), ("/b", false)],
        ),
        (
            "a queue made again",
            &[("/dev/mqueue", true), ("/b", false)],
        ),
        ("a mounted namespace", &[]),
    ];
    let cases = states.iter().flat_map(|(state, rules)| {
        let none = (*state, None, *state == "a mounted namespace");
        std::iter::once(none).chain(rules.iter().map(|(rule, to)| (*state, Some(*rule), *to)))
    });
    for (state, rule, allowed) in cases {
        let mut e = Env::new();
        e.dirs(&[
            "/a", "/a/d", "/a/sub", "/b", "/m", "/x", "/x/m", "/y", "/y/n",
        ]);
        e.make("/a/f");
        e.make("/a/d/f");
        let tree = |e: &mut Env, flags: u64| {
            let from = e.put(0, "/a");
            let tree = e.call(OPEN_TREE, [HERE, from, CLONE | flags, 0, 0]);
            assert!(tree >= 0, "{state}: {tree}");
            tree as u64
        };
        let below = |e: &mut Env, dir: u64, name: &str| {
            let name = e.put(0, name);
            e.call(OPENAT, [dir, name, 0, 0, 0])
        };
        let attach = |e: &mut Env, tree: u64| {
            let (none, to) = (e.put(0, ""), e.put(1, "/m"));
            assert_eq!(e.call(MOVE_MOUNT, [tree, none, HERE, to, 4]), 0);
        };
        let detach = |e: &mut Env, at: &str| assert_eq!(e.on(166, at, [2, 0]), 0);
        let mut chrooted = false;
        let fd = match state {
            _ if state.starts_with("out of its mount") => {
                assert_eq!(e.bind("/a/d", "/m"), 0);
                let fd = e.on(OPEN, "/m/f", [0, 0]);
                assert_eq!(e.two(RENAME, "/a/d/f", "/b/f"), 0);
                if state.ends_with("mount, removed") {
                    assert_eq!(e.on(UNLINK, "/b/f", [0, 0]), 0);
                } else if state.ends_with("root is removed") {
                    assert_eq!(e.on(RMDIR_CALL, "/a/d", [0, 0]), 0);
                    e.dirs(&["/a/d"]);
                } else if state.ends_with("name of its root") {
                    assert_eq!(e.on(RMDIR_CALL, "/a/d", [0, 0]), 0);
                    e.dirs(&["/a/d"]);
                    assert_eq!(e.two(RENAME, "/b/f", "/a/d/g"), 0);
                    assert_eq!(e.on(UNLINK, "/a/d/g", [0, 0]), 0);
                } else if state.ends_with("root is renamed") {
                    assert_eq!(e.two(RENAME, "/a/d", "/y/d"), 0);
                }
                fd
            }
            "removed" => {
                let fd = e.on(OPEN, "/a/f", [0, 0]);
                assert_eq!(e.on(UNLINK, "/a/f", [0, 0]), 0);
                fd
            }
            "another has its name" => {
                let fd = e.on(OPEN, "/a/f", [0, 0]);
                assert_eq!(e.on(UNLINK, "/a/f", [0, 0]), 0);
                e.make("/a/f");
                fd
            }
            "renamed unseen" => {
                let fd = e.on(OPEN, "/a/f", [0, 0]);
                in_flight(&mut e, fd, |e| {
                    assert_eq!(e.two(RENAME, "/a/f", "/b/f"), 0);
                    assert_eq!(e.on(UNLINK, "/b/f", [0, 0]), 0);
                })
            }
            "a fifo renamed unseen" => {
                assert_eq!(e.on(MKNOD, "/a/p", [0o010_600, 0]), 0);
                let fd = e.on(OPEN, "/a/p", [2, 0]);
                in_flight(&mut e, fd, |e| {
                    assert_eq!(e.two(RENAME, "/a/p", "/b/p"), 0);
                })
            }
            "a fifo with a link by its old name" => {
                assert_eq!(e.on(MKNOD, "/a/p", [0o010_600, 0]), 0);
                let fd = e.on(OPEN, "/a/p", [2, 0]);
                in_flight(&mut e, fd, |e| {
                    assert_eq!(e.two(RENAME, "/a/p", "/b/p"), 0);
                    assert_eq!(e.two(LINK, "/b/p", "/a/p"), 0);
                })
            }
            "a link by its old name in a new directory" => {
                e.dirs(&["/c"]);
                e.make("/c/f");
                assert_eq!(e.two(LINK, "/c/f", "/b/f"), 0);
                let fd = e.on(OPEN, "/c/f", [0, 0]);
                assert_eq!(e.on(UNLINK, "/c/f", [0, 0]), 0);
                assert_eq!(e.on(RMDIR_CALL, "/c", [0, 0]), 0);
                assert_eq!(e.two(RENAME, "/b", "/c"), 0);
                assert_eq!(e.two(RENAME, "/a", "/b"), 0);
                assert_eq!(e.two(RENAME, "/c", "/a"), 0);
                fd
            }
            "moved in the namespace before" => {
                assert_eq!(e.mount("/x/m", 0), 0);
                e.make("/x/m/f");
                let fd = e.on(OPEN, "/x/m/f", [0, 0]);
                let (mut stays, _) = e.fork();
                assert_eq!(e.call(272, NEW_MOUNTS), 0);
                stays.mount_from("/x/m", "/y/n", MOVE);
                fd
            }
            "covered" => {
                let fd = e.on(OPEN, "/a/f", [0, 0]);
                assert_eq!(e.bind("/b", "/a"), 0);
                fd
            }
            "covered by the same file" => {
                assert_eq!(e.two(LINK, "/a/f", "/b/f"), 0);
                let fd = e.on(OPEN, "/a/f", [0, 0]);
                assert_eq!(e.bind("/b", "/a"), 0);
                fd
            }
            "a covered fifo" => {
                assert_eq!(e.mount("/m", 0), 0);
                assert_eq!(e.on(MKNOD, "/m/f", [0o010_600, 0]), 0);
                let fd = e.on(OPEN, "/m/f", [2, 0]);
                assert_eq!(e.mount("/m", 0), 0);
                e.make("/m/f");
                fd
            }
            "a tree attached" => {
                let tree = tree(&mut e, 0);
                attach(&mut e, tree);
                tree as i64
            }
            "a file by a tree attached" => {
                let tree = tree(&mut e, 0);
                let fd = below(&mut e, tree, "f");
                attach(&mut e, tree);
                fd
            }
            "a tree" => {
                let tree = tree(&mut e, 0);
                below(&mut e, tree, "d/f")
            }
            "a mount in a tree" => {
                assert_eq!(e.mount("/a/sub", 0), 0);
                e.make("/a/sub/f");
                let tree = tree(&mut e, RECURSIVE);
                below(&mut e, tree, "sub/f")
            }
            "a tree of the namespace before" => {
                let tree = tree(&mut e, 0);
                let fd = below(&mut e, tree, "d/f");
                assert_eq!(e.call(272, NEW_MOUNTS), 0);
                fd
            }
            "moved" => {
                assert_eq!(e.bind("/a", "/x/m"), 0);
                let fd = e.on(OPEN, "/x/m/f", [0, 0]);
                e.mount_from("/x/m", "/y/n", MOVE);
                fd
            }
            "moved to where a link has the name" => {
                assert_eq!(e.mount("/x/m", 0), 0);
                e.dirs(&["/x/m/d", "/x/m/m", "/x/m/m/d"]);
                e.make("/x/m/d/f");
                assert_eq!(e.two(LINK, "/x/m/d/f", "/x/m/m/d/f"), 0);
                let fd = e.on(OPEN, "/x/m/d/f", [0, 0]);
                e.mount_from("/x/m", "/y/n", MOVE);
                fd
            }
            "moved in a new namespace" => {
                assert_eq!(e.mount("/m", 0), 0);
                e.make("/m/f");
                let fd = e.on(OPEN, "/m/f", [0, 0]);
                assert_eq!(e.call(272, NEW_MOUNTS), 0);
                e.mount_from("/m", "/y/n", MOVE);
                fd
            }
            "in a namespace that ended" => {
                assert_eq!(e.call(272, NEW_MOUNTS), 0);
                assert_eq!(e.mount("/m", 0), 0);
                e.make("/m/f");
                let fd = e.on(OPEN, "/m/f", [0, 0]);
                assert_eq!(e.call(272, NEW_MOUNTS), 0);
                fd
            }
            "another mount has the place" => {
                assert_eq!(e.bind("/a", "/m"), 0);
                let fd = e.on(OPEN, "/m/f", [0, 0]);
                e.mount_from("/m", "/y/n", MOVE);
                assert_eq!(e.bind("/a", "/m"), 0);
                fd
            }
            "unmounted" | "unmounted but in use" => {
                assert_eq!(e.bind("/a", "/m"), 0);
                let fd = e.on(OPEN, "/m/d/f", [0, 0]);
                if state == "unmounted but in use" {
                    assert_eq!(e.on(CHDIR, "/m/d", [0, 0]), 0);
                }
                detach(&mut e, "/m");
                fd
            }
            "a process with a root and a link" => {
                e.dirs(&["/a/b"]);
                e.make("/a/b/f");
                assert_eq!(e.two(SYMLINK, "/b", "/a/link"), 0);
                chrooted = true;
                0
            }
            "a link and two names" => {
                assert_eq!(e.two(LINK, "/a/f", "/b/f"), 0);
                assert_eq!(e.two(SYMLINK, "/a", "/link"), 0);
                e.on(OPEN, "/link/f", [0, 0])
            }
            "a device after pivot_root" => {
                let fd = e.on(OPEN, "/dev/null", [0, 0]);
                assert_eq!(e.mount("/m", 0), 0);
                e.dirs(&["/m/dev", "/m/old", "/m/proc"]);
                assert_eq!(e.bind("/proc", "/m/proc"), 0);
                assert_eq!(e.two(155, "/m", "/m/old"), 0); // pivot_root
                fd
            }
            "a device in a mount moved" => {
                assert_eq!(e.bind("/dev", "/x/m"), 0);
                let fd = e.on(OPEN, "/x/m/null", [0, 0]);
                e.mount_from("/x/m", "/y/n", MOVE);
                fd
            }
            "a covered file of proc" => {
                let fd = e.on(OPEN, "/proc/version", [0, 0]);
                e.new_mount("proc", "/proc", "");
                fd
            }
            "a queue removed" | "a queue made again" => {
                let fd = e.on(OPEN, "/dev/mqueue/q", [0o102, 0o600]);
                assert_eq!(e.on(UNLINK, "/dev/mqueue/q", [0, 0]), 0);
                if state == "a queue made again" {
                    assert!(e.on(OPEN, "/dev/mqueue/q", [0o102, 0o600]) >= 0);
                }
                fd
            }
            _ => {
                assert_eq!(e.bind("/proc/self/ns/net", "/a/f"), 0);
                e.on(OPEN, "/a/f", [0, 0])
            }
        };
        assert!(fd >= 0, "{state}: {fd}");
        let got = if chrooted {
            e.restrict_by_link(WHOLE, &[]);
            let pid = e.call(39, [0; 5]); // getpid
            let (mut child, _) = e.fork();
            assert_eq!(e.on(161, "/a", [0, 0]), 0); // chroot
            // One to a path alone needs no rule.
            let fd = e.on(OPEN, "/link/f", [O_PATH, 0]);
            assert!(fd >= 0, "{state}: {fd}");
            child.open(&format!("/proc/{pid}/fd/{fd}"), 0)
        } else {
            let all = WHOLE | 1 << 3;
            let of = |rule: &str| if rule.ends_with("/f") { WHOLE } else { all };
            let ruled = rule.map(|rule| (rule, of(rule)));
            let link = [("/proc/self/fd", all)];
            let rules: Vec<_> = ruled.into_iter().chain(link).collect();
            e.restrict(&[(all, &rules)]);
            e.relink(fd, 0)
        };
        let alone = by_the_link_alone(|| e.relink(fd, 0)).min(0);
        let allowed = if left.contains(&state) {
            alone == 0
        } else {
            allowed
        };
        if got.min(0) != if allowed { 0 } else { EACCES } {
            wrong.push(format!("{state}, {rule:?}: {got}"));
        }
    }
    assert_eq!(wrong, [""; 0]);
}

/// For a file whose name was removed, and whose directories were, the link alone
/// is asked for, as before.
#[test]
fn a_file_that_was_removed_is_asked_for_by_its_link_alone() {
    for rule in ["/a/d", "/a", "/", "/b"] {
        for parents in [0, 1, 2] {
            let mut e = Env::new();
            e.dirs(&["/a", "/a/d", "/b"]);
            e.make("/a/d/f");
            let fd = e.on(OPEN, "/a/d/f", [0, 0]);
            let ruleset = e.ruleset(&[READ]);
            for rule in [rule, "/proc"] {
                assert_eq!(e.beneath(ruleset, rule, READ), 0);
            }
            assert_eq!(e.on(UNLINK, "/a/d/f", [0, 0]), 0);
            for dir in &["/a/d", "/a"][..parents] {
                assert_eq!(e.on(RMDIR_CALL, dir, [0, 0]), 0);
            }
            e.enforce(ruleset);
            let alone = by_the_link_alone(|| e.relink(fd, 0)).min(0);
            let got = e.relink(fd, 0).min(0);
            assert_eq!(got, alone, "rule on {rule}, {parents} removed");
        }
    }
}

/// For a file whose directory was renamed, or removed and made again, with a
/// name of the file there or none, the link alone is asked for, as before.
#[test]
fn a_file_whose_directory_left_is_asked_for_by_its_link_alone() {
    const NO_NAME: u64 = 0o20_200_002; // O_TMPFILE | O_RDWR
    let again = ["/a/d", "/a", "/", "/b"];
    let out = ["/b/d", "/b", "/m", "/a", "/", "/y"];
    for named in [true, false] {
        for (moved, rules) in [(false, &again[..]), (true, &out[..])] {
            for &rule in rules {
                let mut e = Env::new();
                e.dirs(&["/a", "/a/d", "/b", "/m", "/y"]);
                e.make("/a/d/f");
                assert_eq!(e.bind("/a", "/m"), 0);
                let dir = if moved { "/m/d" } else { "/a/d" };
                let fd = if named {
                    e.on(OPEN, &format!("{dir}/f"), [0, 0])
                } else {
                    e.on(OPEN, dir, [NO_NAME, 0o600])
                };
                assert!(fd >= 0, "{fd}");
                if moved {
                    assert_eq!(e.two(RENAME, "/a/d", "/b/d"), 0);
                } else {
                    assert_eq!(e.on(UNLINK, "/a/d/f", [0, 0]), 0);
                    assert_eq!(e.on(RMDIR_CALL, "/a/d", [0, 0]), 0);
                    e.dirs(&["/a/d"]);
                }
                let ruleset = e.ruleset(&[READ]);
                for rule in [rule, "/proc"] {
                    assert_eq!(e.beneath(ruleset, rule, READ), 0);
                }
                e.enforce(ruleset);
                let alone = by_the_link_alone(|| e.relink(fd, 0)).min(0);
                let got = e.relink(fd, 0).min(0);
                assert_eq!(got, alone, "named {named}, moved {moved}, rule on {rule}");
            }
        }
    }
}

/// The check of a file by a link uses no mount that covers it: one marked to expire
/// still does.
#[test]
fn a_check_of_a_covered_file_is_no_use_of_what_covers_it() {
    const MKNOD: u64 = 133;
    const UMOUNT: u64 = 166;
    const EXPIRE: u64 = 4;
    for kind in [0o010_600, 0o100_600] {
        let mut e = Env::new();
        e.dirs(&["/a"]);
        assert_eq!(e.on(MKNOD, "/a/f", [kind, 0]), 0);
        let fd = e.on(OPEN, "/a/f", [2, 0]);
        let (mut free, _) = e.fork();
        assert_eq!(free.mount("/a", 0), 0);
        assert_eq!(free.on(UMOUNT, "/a", [EXPIRE, 0]), -11);
        e.restrict_by_link(READ, &[]);
        assert_eq!(e.relink(fd, 0), EACCES);
        assert_eq!(free.on(UMOUNT, "/a", [EXPIRE, 0]), 0, "{kind:o}");
    }
}

/// A `truncate` by a link asks for its file too, also once the mount of that is
/// moved and another is in its place.
#[test]
fn a_truncate_by_a_link_asks_for_its_file_on_a_moved_mount() {
    for moved in [false, true] {
        for (rules, expected) in [(&[][..], EACCES), (&[("/a", WHOLE)], 0)] {
            let mut e = Env::new();
            e.dirs(&["/a", "/m", "/n"]);
            e.make("/a/f");
            assert_eq!(e.bind("/a", "/m"), 0);
            let fd = e.on(OPEN, "/m/f", [2, 0]);
            if moved {
                e.mount_from("/m", "/n", 0x2000);
                assert_eq!(e.bind("/a", "/m"), 0);
            }
            e.restrict_by_link(WHOLE, rules);
            let got = e.on(TRUNCATE_CALL, &format!("/proc/self/fd/{fd}"), [0, 0]);
            assert_eq!(got, expected, "moved {moved}, rules {rules:?}");
        }
    }
}

impl Env {
    /// `renameat2` with `RENAME_EXCHANGE`.
    fn exchange(&mut self, a: &str, b: &str) -> i64 {
        let (a, b) = (self.put(0, a), self.put(1, b));
        self.call(316, [FDCWD, a, FDCWD, b, 2])
    }
}

/// A rename that takes the root of a tree of mounts in no namespace out of
/// what that shows ends, with the tree as it was.
#[test]
fn a_rename_of_what_a_detached_tree_shows_ends() {
    let mut e = Env::new();
    e.dirs(&["/dir", "/dir/src", "/to"]);
    assert_eq!(e.bind("/dir/src", "/to"), 0);
    let src = e.put(0, "/dir/src");
    // open_tree(OPEN_TREE_CLONE)
    let tree = e.call(428, [FDCWD, src, 1, 0, 0]);
    assert!(tree >= 0, "{tree}");
    assert_eq!(e.two(RENAME, "/dir/src", "/dir/away"), 0);
    e.make("/dir/away/f");
    assert_eq!(e.open("/to/f", 0), 0);
}

/// Whatever became of the mounts of a namespace, a file is below the directories
/// of its own mount and those above where that mount is now, and a rule elsewhere
/// does not reach it. Only once a rename took what a mount is on out of what shows
/// it is the link alone asked for in that namespace, as before, for every rule
/// and every file.
#[test]
fn a_file_is_below_its_mount_wherever_the_mounts_went() {
    const OPEN_TREE: u64 = 428;
    const MOVE_MOUNT: u64 = 429;
    const UMOUNT: u64 = 166;
    const MOVE: u64 = 0x2000;
    const RECURSIVE_BIND: u64 = 0x5000;
    const READ_ONLY_AGAIN: u64 = 0x1021; // MS_REMOUNT | MS_BIND | MS_RDONLY
    let tree = |e: &mut Env, of: &str| {
        let of = e.put(0, of);
        let tree = e.call(OPEN_TREE, [FDCWD, of, 1, 0, 0]);
        assert!(tree >= 0, "{tree}");
        tree as u64
    };
    let attach = |e: &mut Env, tree: u64, at: &str, flags: u64| {
        let (empty, at) = (e.put(0, ""), e.put(1, at));
        e.call(MOVE_MOUNT, [tree, empty, FDCWD, at, 4 | flags])
    };
    // Whether it leaves the link alone to ask for, and whether it brings the
    // second file below /z.
    let ways = [
        ("nothing", false, false),
        ("a mount read-only", false, false),
        ("a mount added", false, false),
        ("a recursive copy", false, false),
        ("moved", false, false),
        ("moved beneath", false, false),
        ("a tree attached", false, false),
        ("unmounted", false, false),
        ("what a mount is on renamed", false, true),
        ("what a mount is on exchanged", false, false),
        ("a root renamed", false, false),
        ("a root exchanged", false, false),
        ("what a mount is on out of what shows it", true, false),
        (
            "out of what shows it, then another by the name",
            true,
            false,
        ),
        ("moved, then the namespace copied", false, false),
        (
            "out of what shows it, then the namespace copied",
            true,
            false,
        ),
        ("renamed, then a recursive copy", false, true),
        ("renamed, then moved beneath", false, true),
    ];
    let rules = [
        "/", "/a", "/a/d", "/m", "/x", "/x/p", "/b", "/y", "/o", "/z",
    ];
    let mut wrong = Vec::new();
    for (way, alone, below_z) in ways {
        for rule in rules {
            let mut e = Env::new();
            e.dirs(&["/a", "/a/d", "/a/d/s", "/b", "/m", "/x", "/x/p"]);
            e.dirs(&["/y", "/o", "/z", "/q"]);
            e.make("/a/d/f");
            assert_eq!(e.bind("/a", "/m"), 0);
            e.new_mount("tmpfs", "/x/p", "");
            e.make("/x/p/g");
            e.new_mount("tmpfs", "/q", "");
            let mut files = vec![e.on(OPEN, "/m/d/f", [0, 0]), e.on(OPEN, "/x/p/g", [0, 0])];
            let ruleset = e.ruleset(&[READ]);
            for rule in [rule, "/proc"] {
                assert_eq!(e.beneath(ruleset, rule, READ), 0);
            }
            let below = |e: &mut Env| e.two(RENAME, "/x", "/z/x");
            match way {
                "nothing" => {}
                "a mount read-only" => e.mount_from("/m", "/m", READ_ONLY_AGAIN),
                "a mount added" => e.new_mount("tmpfs", "/y", ""),
                "a recursive copy" => e.mount_from("/x", "/y", RECURSIVE_BIND),
                "moved" => e.mount_from("/q", "/y", MOVE),
                "moved beneath" => {
                    let tree = tree(&mut e, "/q");
                    assert_eq!(attach(&mut e, tree, "/x/p", 0x200), 0);
                }
                "a tree attached" => {
                    let tree = tree(&mut e, "/q");
                    assert_eq!(attach(&mut e, tree, "/y", 0), 0);
                }
                "unmounted" => assert_eq!(e.on(UMOUNT, "/q", [0, 0]), 0),
                "what a mount is on renamed" => assert_eq!(below(&mut e), 0),
                "what a mount is on exchanged" => assert_eq!(e.exchange("/x", "/o"), 0),
                "a root renamed" => assert_eq!(e.two(RENAME, "/a", "/z/a"), 0),
                "a root exchanged" => assert_eq!(e.exchange("/a", "/o"), 0),
                "what a mount is on out of what shows it" => {
                    e.new_mount("tmpfs", "/m/d/s", "");
                    assert_eq!(e.two(RENAME, "/a/d", "/b/d"), 0);
                }
                "out of what shows it, then another by the name" => {
                    e.new_mount("tmpfs", "/m/d/s", "");
                    assert_eq!(e.two(RENAME, "/a/d", "/b/d"), 0);
                    // The mark of the namespace stays: a file opened after it, in
                    // a directory made where the other was, is asked for alike.
                    e.dirs(&["/a/d"]);
                    e.make("/a/d/f");
                    files = vec![e.on(OPEN, "/m/d/f", [0, 0]), e.on(OPEN, "/x/p/g", [0, 0])];
                }
                "moved, then the namespace copied" => {
                    e.mount_from("/q", "/y", MOVE);
                    assert_eq!(e.call(272, NEW_MOUNTS), 0);
                    // On the copies of the mounts.
                    files = vec![e.on(OPEN, "/m/d/f", [0, 0]), e.on(OPEN, "/x/p/g", [0, 0])];
                }
                "out of what shows it, then the namespace copied" => {
                    e.new_mount("tmpfs", "/m/d/s", "");
                    assert_eq!(e.two(RENAME, "/a/d", "/b/d"), 0);
                    // The copy of the namespace has its mark.
                    assert_eq!(e.call(272, NEW_MOUNTS), 0);
                    e.dirs(&["/a/d"]);
                    e.make("/a/d/f");
                    files = vec![e.on(OPEN, "/m/d/f", [0, 0]), e.on(OPEN, "/x/p/g", [0, 0])];
                }
                "renamed, then a recursive copy" => {
                    assert_eq!(below(&mut e), 0);
                    e.mount_from("/z", "/y", RECURSIVE_BIND);
                    files.push(e.on(OPEN, "/y/x/p/g", [0, 0]));
                }
                _ => {
                    assert_eq!(below(&mut e), 0);
                    let tree = tree(&mut e, "/q");
                    assert_eq!(attach(&mut e, tree, "/z/x/p", 0x200), 0);
                    files.push(e.on(OPEN, "/z/x/p/g", [0, 0]));
                }
            }
            e.enforce(ruleset);
            for (i, fd) in files.into_iter().enumerate() {
                assert!(fd >= 0, "{way}: {fd}");
                let by_link = by_the_link_alone(|| e.relink(fd, 0)).min(0);
                assert_eq!(by_link, 0, "{way}, rule on {rule}");
                let got = e.relink(fd, 0).min(0);
                // The first file is below /a, the root of its mount, which the
                // rule on /m names too; the others below /x and its mount there.
                let reached = match i {
                    0 => ["/", "/a", "/a/d", "/m"].contains(&rule),
                    _ => ["/", "/x", "/x/p"].contains(&rule) || (below_z && rule == "/z"),
                };
                let allowed = alone || reached;
                if got != if allowed { 0 } else { EACCES } {
                    wrong.push(format!("{way}, rule on {rule}, file {i}: {got}"));
                }
            }
        }
    }
    assert_eq!(wrong, [""; 0]);
}

/// The `exe` link is asked for its program, and those of `map_files` for the
/// file of the mapping: a rule on `/proc` alone opens none of them.
#[test]
fn the_links_of_a_programs_mappings_are_asked_for_their_files() {
    const MMAP: u64 = 9;
    const LINK: &str = "/proc/self/map_files/70000000-70001000";
    for (rule, allowed) in PLACES {
        let mut e = Env::new();
        e.dirs(&["/a", "/b"]);
        e.make("/a/prog");
        e.make("/a/f");
        e.k.set_executable(b"/a/prog");
        let fd = e.on(OPEN, "/a/f", [2, 0]);
        assert_eq!(e.call(FTRUNCATE, [fd as u64, 0x1000, 0, 0, 0]), 0);
        let at = e.call(MMAP, [0x7000_0000, 0x1000, 1, 0x11, fd as u64]);
        assert_eq!(at, 0x7000_0000);
        e.restrict_by_link(READ, &[(rule, READ)]);
        assert_eq!(e.relink(fd, 0).min(0), allowed, "rule on {rule}");
        assert_eq!(e.open(LINK, 0).min(0), allowed, "rule on {rule}");
        let program = if rule == "/a/f" { EACCES } else { allowed };
        let got = e.open("/proc/self/exe", 0).min(0);
        assert_eq!(got, program, "rule on {rule}");
    }
}

/// A `truncate` by a link to an open file asks for that file, where it is by
/// now, and not for the link; for the link alone once no name is left of the
/// file, and for nothing of a file in no hierarchy.
#[test]
fn a_truncate_by_a_link_asks_for_its_file() {
    const MMAP: u64 = 9;
    const MEMFD: u64 = 319;
    for links in [false, true] {
        for (rule, allowed) in PLACES {
            for state in ["there", "moved", "removed"] {
                let mut e = Env::new();
                e.dirs(&["/a", "/b"]);
                e.make("/a/f");
                let fd = e.on(OPEN, "/a/f", [2, 0]);
                assert_eq!(e.call(FTRUNCATE, [fd as u64, 0x1000, 0, 0, 0]), 0);
                let at = e.call(MMAP, [0x7000_0000, 0x1000, 1, 0x11, fd as u64]);
                assert_eq!(at, 0x7000_0000);
                let memory = e.on(MEMFD, "m", [0, 0]);
                let ruleset = e.ruleset(&[TRUNCATE]);
                assert_eq!(e.beneath(ruleset, rule, TRUNCATE), 0);
                if links {
                    assert_eq!(e.beneath(ruleset, "/proc", TRUNCATE), 0);
                }
                let through = links || ["/", "/proc"].contains(&rule);
                let expected = match state {
                    "there" => allowed,
                    "moved" => {
                        assert_eq!(e.two(RENAME, "/a/f", "/b/f"), 0);
                        match rule {
                            "/a" => EACCES,
                            "/b" => 0,
                            _ => allowed,
                        }
                    }
                    _ => {
                        assert_eq!(e.on(UNLINK, "/a/f", [0, 0]), 0);
                        if through { 0 } else { EACCES }
                    }
                };
                e.enforce(ruleset);
                for link in [
                    format!("/proc/self/fd/{fd}"),
                    format!("/proc/thread-self/fd/{fd}"),
                    "/proc/self/map_files/70000000-70001000".to_owned(),
                ] {
                    let got = e.on(TRUNCATE_CALL, &link, [1, 0]);
                    let what = format!("{link}, {state}, rule on {rule}, links {links}");
                    assert_eq!(got, expected, "{what}");
                }
                let link = format!("/proc/self/fd/{memory}");
                assert_eq!(e.on(TRUNCATE_CALL, &link, [1, 0]), 0);
            }
        }
    }
}

/// So does one by the link of the current directory or the root, and one of a
/// directory's descriptor.
#[test]
fn an_open_by_a_directorys_link_asks_for_the_directory() {
    const READ_DIR: u64 = 1 << 3;
    const CHDIR: u64 = 80;
    for (rule, allowed) in PLACES {
        if rule == "/a/f" {
            continue;
        }
        let mut e = Env::new();
        for dir in ["/a", "/b"] {
            assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        }
        let fd = e.on(OPEN, "/a", [O_PATH, 0]);
        assert_eq!(e.on(CHDIR, "/a", [0, 0]), 0);
        e.restrict_by_link(READ_DIR, &[(rule, READ_DIR)]);
        let by_fd = format!("/proc/self/fd/{fd}");
        for link in ["/proc/self/cwd", "/proc/thread-self/cwd", &by_fd] {
            assert_eq!(e.open(link, 0).min(0), allowed, "{link}, rule on {rule}");
            assert_eq!(e.open(link, 1), -21, "{link}, rule on {rule}");
        }
        let root = if rule == "/" { 0 } else { EACCES };
        assert_eq!(e.open("/proc/self/root", 0).min(0), root, "rule on {rule}");
    }
}

/// An open by a symbolic link that goes on past a link of a process's directory
/// asks for the file it comes to, and one that makes the file for the directory
/// of that.
#[test]
fn an_open_past_a_link_of_proc_asks_for_where_it_comes_to() {
    const CHDIR: u64 = 80;
    const CREAT: u64 = 0o100;
    let all = READ | WRITE | TRUNCATE | MKFILE;
    for (rule, allowed) in PLACES {
        for to in ["/proc/self/cwd/", "/proc/self/fd/3/", "/proc/self/root/a/"] {
            let mut e = Env::new();
            e.dirs(&["/a", "/b"]);
            e.make("/a/f");
            assert_eq!(e.on(OPEN, "/a", [O_PATH, 0]), 3);
            assert_eq!(e.on(CHDIR, "/a", [0, 0]), 0);
            for (name, link) in [("f", "/b/there"), ("new", "/b/none")] {
                assert_eq!(e.two(SYMLINK, &format!("{to}{name}"), link), 0);
            }
            let rights = if rule == "/a/f" { all & !MKFILE } else { all };
            e.restrict(&[(all, &[(rule, rights)])]);
            for flags in [0, 1, 2, 0o1001, 2 | CREAT] {
                let got = e.open("/b/there", flags).min(0);
                assert_eq!(got, allowed, "{to}, rule on {rule}, {flags:o}");
            }
            assert_eq!(e.open("/b/none", 2), ENOENT, "{to}, rule on {rule}");
            let made = if rule == "/a/f" { EACCES } else { allowed };
            let got = e.open("/b/none", 2 | CREAT).min(0);
            assert_eq!(got, made, "{to}, rule on {rule}");
        }
    }
}

/// What a link leads to that has the name of the removed current directory now
/// needs a rule of its own.
#[test]
fn a_link_with_the_name_of_the_removed_current_directory_needs_a_rule_there() {
    const READ_DIR: u64 = 1 << 3;
    // Whichever of the two is on a mount of its own.
    let mounts = [(false, false), (true, false), (false, true), (true, true)];
    for (to, (own, others)) in ["/secret", "/secret/f"]
        .into_iter()
        .flat_map(|to| mounts.map(|m| (to, m)))
    {
        let mut e = Env::new();
        e.dirs(&["/src", "/src/d", "/ok", "/real", "/secret"]);
        if own {
            assert_eq!(e.bind("/src", "/ok"), 0);
        } else {
            assert_eq!(e.on(MKDIR, "/ok/d", [0o755, 0]), 0);
        }
        if others {
            e.make("/real/f");
            assert_eq!(e.bind("/real", "/secret"), 0);
        } else {
            e.make("/secret/f");
        }
        assert_eq!(e.on(CHDIR, "/ok/d", [0, 0]), 0);
        assert_eq!(e.on(RMDIR_CALL, "/ok/d", [0, 0]), 0);
        assert_eq!(e.two(SYMLINK, to, "/ok/d"), 0);
        // A child with a rule there gets to it.
        let (mut child, _) = e.fork();
        child.restrict_by_link(WHOLE | READ_DIR, &[("/secret", WHOLE | READ_DIR)]);
        assert_eq!(child.open("/proc/self/cwd", 0), 0, "{to}, {own}, {others}");
        e.restrict_by_link(WHOLE | READ_DIR, &[("/ok", WHOLE | READ_DIR)]);
        for flags in [0, 2, 0o1000] {
            let got = e.open("/proc/self/cwd", flags);
            assert!(got < 0, "{to}, {own}, {others}, {flags:o}: {got}");
        }
    }
}

/// The link of a working directory that was removed leads to what has its name
/// by now (on Linux to the removed directory itself: limitations.md).
#[test]
fn the_link_of_a_removed_working_directory_leads_to_what_has_its_name() {
    let mut e = Env::new();
    e.dirs(&["/a", "/a/d"]);
    assert_eq!(e.on(CHDIR, "/a/d", [0, 0]), 0);
    assert_eq!(e.on(RMDIR_CALL, "/a/d", [0, 0]), 0);
    // Nothing has the name.
    assert_eq!(e.open("/proc/self/cwd", 0), -2);
    e.dirs(&["/a/d"]);
    e.make("/a/d/f");
    assert!(e.open("/proc/self/cwd", 0) >= 0);
    assert!(e.open("/proc/self/cwd/f", 0) >= 0);
}

/// What an open refuses of the file itself comes before
/// Landlock: a read-only mount and a directory to empty.
#[test]
fn an_open_by_a_link_is_refused_for_its_file_first() {
    const EROFS: i64 = -30;
    const EISDIR: i64 = -21;
    const REMOUNT_BIND_RO: u64 = 0x1021;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/ro", [0o755, 0]), 0);
    assert_eq!(e.bind("/ro", "/ro"), 0);
    e.make("/ro/f");
    assert_eq!(e.mount("/ro", REMOUNT_BIND_RO), 0);
    let file = e.on(OPEN, "/ro/f", [0, 0]);
    let directory = e.on(OPEN, "/ro", [O_PATH, 0]);
    assert_eq!(e.on(CHDIR, "/ro", [0, 0]), 0);
    e.restrict_by_link(WHOLE | 1 << 3, &[]);
    let link = |fd: i64| format!("/proc/self/fd/{fd}");
    for flags in [1, 2, 0o1000, 0o1001] {
        assert_eq!(e.open(&link(file), flags), EROFS, "{flags:o}");
        for path in [&link(directory), "/proc/self/cwd"] {
            assert_eq!(e.open(path, flags), EISDIR, "{path}, {flags:o}");
        }
    }
}

/// An open to write a running program is `ETXTBSY` before Landlock is asked, and
/// one to read that empties it is once Landlock lets it be read.
#[test]
fn a_running_program_is_refused_in_order() {
    const ETXTBSY: i64 = -26;
    for (rights, emptied) in [(0, EACCES), (READ, ETXTBSY)] {
        let mut e = Env::new();
        e.make("/prog");
        e.k.set_executable(b"/prog");
        let fd = e.on(OPEN, "/prog", [0, 0]);
        let rules: &[(&str, u64)] = &[("/prog", rights)];
        e.restrict_by_link(WHOLE, if rights == 0 { &[] } else { rules });
        for path in [&format!("/proc/self/fd/{fd}"), "/proc/self/exe"] {
            for (flags, error) in [(1, ETXTBSY), (0o1001, ETXTBSY), (0o1000, emptied)] {
                assert_eq!(e.open(path, flags), error, "{path}, {flags:o}, {rights}");
            }
        }
    }
}

/// `O_PATH` asks nothing of the current directory, which an open to read is
/// refused.
#[test]
fn an_o_path_open_of_the_current_directory_asks_nothing() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/a", [0o755, 0]), 0);
    assert_eq!(e.on(CHDIR, "/a", [0, 0]), 0);
    e.restrict_by_link(WHOLE | 1 << 3, &[]);
    assert_eq!(e.open("/proc/self/cwd", 0), EACCES);
    assert!(e.open("/proc/self/cwd", O_PATH) >= 0);
}

/// The current directory by a path that a symbolic link is on by now is asked
/// for where that leads.
#[test]
fn a_link_on_the_way_to_the_current_directory_is_followed() {
    const READ_DIR: u64 = 1 << 3;
    for (rule, allowed) in [("/ok", EACCES), ("/secret", 0)] {
        let mut e = Env::new();
        for dir in ["/ok", "/ok/d", "/ok/d/e", "/secret", "/secret/e"] {
            assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        }
        assert_eq!(e.on(CHDIR, "/ok/d/e", [0, 0]), 0);
        assert_eq!(e.on(RMDIR_CALL, "/ok/d/e", [0, 0]), 0);
        assert_eq!(e.on(RMDIR_CALL, "/ok/d", [0, 0]), 0);
        assert_eq!(e.two(SYMLINK, "/secret", "/ok/d"), 0);
        e.restrict_by_link(READ_DIR, &[(rule, READ_DIR)]);
        let got = e.open("/proc/self/cwd", 0).min(0);
        assert_eq!(got, allowed, "rule on {rule}");
    }
}

/// An open that Landlock refuses for a link's file is told to nobody.
#[test]
fn an_open_by_a_link_that_is_refused_tells_no_watch() {
    const INOTIFY_INIT1: u64 = 294;
    const INOTIFY_ADD_WATCH: u64 = 254;
    const NONBLOCK: u64 = 0o4000;
    const EAGAIN: i64 = -11;
    for by_name in [false, true] {
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/a", [0o755, 0]), 0);
        e.make("/a/f");
        let fd = e.on(OPEN, "/a/f", [O_PATH, 0]);
        assert_eq!(e.on(CHDIR, "/a", [0, 0]), 0);
        let watch = e.call(INOTIFY_INIT1, [NONBLOCK, 0, 0, 0, 0]) as u64;
        for path in ["/a", "/a/f"] {
            let path = e.put(1, path);
            // IN_OPEN
            assert!(e.call(INOTIFY_ADD_WATCH, [watch, path, 0x20, 0, 0]) > 0);
        }
        let rule = if by_name { "/a" } else { "/dev" };
        e.restrict_by_link(WHOLE | 1 << 3, &[(rule, WHOLE | 1 << 3)]);
        for link in ["/proc/self/cwd", &format!("/proc/self/fd/{fd}")] {
            let refused = if by_name { 0 } else { EACCES };
            assert_eq!(e.open(link, 0).min(0), refused, "{link}");
            let buffer = e.put(9, &" ".repeat(64));
            let got = e.call(0, [watch, buffer, 64, 0, 0]);
            assert_eq!(got > 0, by_name, "{link}: {got}");
            assert!(got > 0 || got == EAGAIN, "{link}: {got}");
        }
    }
}

/// For a current directory that a rename took out of the mount it was entered
/// on, the link alone is asked for, as before.
#[test]
fn a_current_directory_out_of_its_mount_is_asked_for_by_its_link_alone() {
    const READ_DIR: u64 = 1 << 3;
    for rule in ["/m", "/b", "/", "/a"] {
        let mut e = Env::new();
        e.dirs(&["/a", "/a/d", "/a/d/s", "/b", "/m"]);
        assert_eq!(e.bind("/a/d", "/m"), 0);
        assert_eq!(e.on(CHDIR, "/m/s", [0, 0]), 0);
        let ruleset = e.ruleset(&[READ_DIR]);
        for place in [rule, "/proc"] {
            assert_eq!(e.beneath(ruleset, place, READ_DIR), 0);
        }
        assert_eq!(e.two(RENAME, "/a/d/s", "/b/s"), 0);
        e.enforce(ruleset);
        let alone = by_the_link_alone(|| e.open("/proc/self/cwd", 0)).min(0);
        let got = e.open("/proc/self/cwd", 0).min(0);
        assert_eq!(got, alone, "rule on {rule}");
    }
}

/// Where a mount covers the current directory, the open is asked for what it comes
/// to.
#[test]
fn a_directory_that_covers_the_current_one_is_checked_itself() {
    const READ_DIR: u64 = 1 << 3;
    for (rule, allowed) in [("/m/d", 0), ("/a/d", EACCES)] {
        let mut e = Env::new();
        e.dirs(&["/a", "/a/d", "/m"]);
        assert_eq!(e.bind("/a", "/m"), 0);
        assert_eq!(e.on(CHDIR, "/m/d", [0, 0]), 0);
        assert_eq!(e.mount("/m", 0), 0);
        e.dirs(&["/m/d"]);
        e.restrict_by_link(READ_DIR, &[(rule, READ_DIR)]);
        let got = e.open("/proc/self/cwd", 0).min(0);
        assert_eq!(got, allowed, "rule on {rule}");
    }
}

/// The current directory in a mount of the kernel's files is below where that
/// mount is.
#[test]
fn a_current_directory_of_the_kernels_is_below_its_mount() {
    const READ_DIR: u64 = 1 << 3;
    for (rule, allowed) in [("/jail", 0), ("/jail/dev", 0), ("/", 0), ("/b", EACCES)] {
        for (from, dir) in [("/dev", "/jail/dev"), ("/dev", "/jail/dev/pts")] {
            let mut e = Env::new();
            e.dirs(&["/jail", "/jail/dev", "/b"]);
            e.mount_from(from, "/jail/dev", 0x5000);
            assert_eq!(e.on(CHDIR, dir, [0, 0]), 0);
            e.restrict_by_link(READ_DIR, &[(rule, READ_DIR)]);
            let got = e.open("/proc/self/cwd", 0).min(0);
            assert_eq!(got, allowed, "{dir}, rule on {rule}");
        }
    }
}

/// The mount of a task's working directory or root is told only with the
/// directory it was read with.
#[test]
fn a_tasks_mount_is_told_with_its_directory_alone() {
    let mut e = Env::new();
    e.dirs(&["/a", "/a/d", "/m"]);
    assert_eq!(e.bind("/a", "/m"), 0);
    assert_eq!(e.on(CHDIR, "/m/d", [0, 0]), 0);
    let view = e.k.files.view();
    let on = view.on_mount_at(false, b"/m/d");
    assert!(on.is_some());
    // Not for a directory that the task has left by then.
    assert_eq!(view.on_mount_at(false, b"/a/d"), None);
    assert_eq!(e.on(CHDIR, "/a/d", [0, 0]), 0);
    assert_eq!(view.on_mount_at(false, b"/m/d"), None);
    let other = view.on_mount_at(false, b"/a/d");
    assert!(other.is_some() && other != on, "{other:?}, {on:?}");
    assert!(view.on_mount_at(true, b"/").is_some());
    assert_eq!(view.on_mount_at(true, b"/a"), None);
}

/// A file the kernel makes, opened by its name below a bind mount or in a proc
/// file system made elsewhere, is below where that mount is and what is above
/// it there.
#[test]
fn a_file_of_the_kernels_by_its_name_is_below_where_its_mount_is() {
    const A: i64 = EACCES;
    // Under a rule on /dev, /proc, /tmp, /tmp/p, /b and on what was bound, or
    // on / for a proc file system made there.
    let cases = [
        ("", "/tmp/p/version", [A, A, 0, 0, A, 0]),
        ("", "/tmp/p/sys/kernel/ostype", [A, A, 0, 0, A, 0]),
        ("/dev/pts", "/tmp/p/0", [A, A, 0, 0, A, 0]),
        ("/dev", "/tmp/p/null", [0, A, 0, 0, A, 0]),
        ("/dev", "/tmp/p/pts/0", [0, A, 0, 0, A, 0]),
        ("/proc", "/tmp/p/version", [A, 0, 0, 0, A, 0]),
        ("/proc", "/tmp/p/sys/kernel/ostype", [A, 0, 0, 0, A, 0]),
        ("/proc/sys", "/tmp/p/kernel/ostype", [A, A, 0, 0, A, 0]),
    ];
    for (from, file, allowed) in cases {
        let last = if from.is_empty() { "/" } else { from };
        let rules = ["/dev", "/proc", "/tmp", "/tmp/p", "/b", last];
        for (rule, allowed) in rules.into_iter().zip(allowed) {
            let mut e = Env::new();
            e.dirs(&["/tmp/p", "/b"]);
            master_of(&mut e, "/dev/ptmx");
            if from.is_empty() {
                let words = ["none", "/tmp/p", "proc"];
                let [none, at, kind] = [0, 1, 2].map(|i| e.put(i, words[i as usize]));
                assert_eq!(e.call(165, [none, at, kind, 0, 0]), 0); // mount
            } else {
                e.mount_from(from, "/tmp/p", 0x5000);
            }
            let handled = READ | WRITE;
            e.restrict(&[(handled, &[(rule, handled)])]);
            let got = e.on(OPEN, file, [NOCTTY, 0]).min(0);
            assert_eq!(got, allowed, "{from}, {file}, rule on {rule}");
        }
    }
}
