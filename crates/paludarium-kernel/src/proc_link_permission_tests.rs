//! What a user may do to a file that a link of `/proc` leads to
//! (`/proc/self/fd/N/name`), written out or by a symbolic link: what the
//! file's own path allows, no more and no less. The differential case
//! `by_proc_links` compares the same with Linux.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;

const FDCWD: u64 = -100_i64 as u64;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const CHDIR: u64 = 80;
const MKDIR: u64 = 83;
const RMDIR: u64 = 84;
const UNLINK: u64 = 87;
const SYMLINK: u64 = 88;
const CHMOD: u64 = 90;
const CHOWN: u64 = 92;
const MOUNT: u64 = 165;
const MS_BIND: u64 = 4096;
const O_PATH: u64 = 0o10_000_000;
const EACCES: i64 = -13;

/// The directories in `/tmp/w`: one a user may write, one to read and
/// search, one to search only, and one that is closed.
const DIRECTORIES: [(&str, u64); 4] = [
    ("open", 0o777),
    ("read", 0o755),
    ("search", 0o711),
    ("closed", 0o700),
];

struct Table {
    e: Env,
    /// What the names below are in: `/tmp`, or nothing under that root.
    base: &'static str,
    fd: i64,
    pid: i64,
}
impl Table {
    fn new(chroot: bool) -> Self {
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/tmp/w", [0o755, 0]), 0);
        for (name, mode) in DIRECTORIES {
            let at = format!("/tmp/w/{name}");
            assert_eq!(e.on(MKDIR, &at, [0o755, 0]), 0);
            assert_eq!(e.on(CHMOD, &at, [mode, 0]), 0);
        }
        assert_eq!(e.on(MKDIR, "/tmp/mine", [0o777, 0]), 0);
        assert_eq!(e.on(CHMOD, "/tmp/mine", [0o777, 0]), 0);
        // `/proc` mounted at another place.
        assert_eq!(e.on(MKDIR, "/tmp/proc", [0o755, 0]), 0);
        let (from, to) = (e.put(1, "/proc"), e.put(2, "/tmp/proc"));
        assert_eq!(e.call(MOUNT, [from, to, 0, MS_BIND, 0]), 0);
        let fd = e.on(OPEN, "/tmp/w", [0o200_000, 0]);
        assert!(fd >= 0);
        let pid = e.call(39, [0; 5]);
        assert_eq!(e.on(CHDIR, "/tmp/w", [0, 0]), 0);
        let mut base = "/tmp";
        if chroot {
            assert_eq!(e.on(161, "/tmp", [0, 0]), 0);
            base = "";
        }
        Self { e, base, fd, pid }
    }
    fn user(&mut self, user: u32) {
        let credentials = &mut self.e.t.state.credentials;
        credentials.fsuid = user;
        credentials.fsgid = user;
        credentials.uid = user;
        credentials.euid = user;
        credentials.effective = if user == 0 { u64::MAX } else { 0 };
    }
    /// The names in `directory` anew, as root: `file` for all, `secret` for
    /// root alone, `own` the user's, `sub` a directory and `link` to `file`.
    fn make(&mut self, directory: &str) {
        self.user(0);
        let base = self.base;
        let at = |name: &str| format!("{base}/w/{directory}/{name}");
        for name in ["file", "secret", "own", "link", "new", "sub"] {
            self.e.on(UNLINK, &at(name), [0, 0]);
            self.e.on(RMDIR, &at(name), [0, 0]);
        }
        for name in ["linked", "moved", "ours"] {
            self.e.on(UNLINK, &format!("{base}/mine/{name}"), [0, 0]);
            // "sub" was moved there.
            self.e.on(RMDIR, &format!("{base}/mine/{name}"), [0, 0]);
        }
        for (path, owner, mode) in [
            (at("file"), 0, 0o755),
            (at("secret"), 0, 0o600),
            (at("own"), 1000, 0o700),
            (format!("{base}/mine/ours"), 1000, 0o600),
        ] {
            let fd = self.e.on(OPEN, &path, [0o101, 0o600]);
            assert!(fd >= 0, "{path}");
            self.e.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
            assert_eq!(self.e.on(CHOWN, &path, [owner, owner]), 0);
            assert_eq!(self.e.on(CHMOD, &path, [mode, 0]), 0);
        }
        assert_eq!(self.e.on(MKDIR, &at("sub"), [0o755, 0]), 0);
        self.link("file", &at("link"));
    }
    fn link(&mut self, to: &str, name: &str) {
        self.e.on(UNLINK, name, [0, 0]);
        let (to, name) = (self.e.put(1, to), self.e.put(2, name));
        assert_eq!(self.e.call(SYMLINK, [to, name, 0, 0, 0]), 0);
    }
    /// What each call gives for `path`, a name in `directory`, which the call
    /// finds as it would be after [`Self::make`].
    fn calls(&mut self, user: u32, directory: &str, path: &str, by: Option<&str>) -> Vec<i64> {
        // Whether the names are still as they were made.
        let mut fresh = false;
        (0..CALLS.len())
            .map(|i| {
                let (_, number, arguments) = CALLS[i];
                if !fresh {
                    self.make(directory);
                    if let Some(target) = by {
                        self.link(target, path);
                    }
                }
                self.user(user);
                let (at, ours, to, out) = (
                    self.e.put(1, path),
                    self.e.put(2, &format!("{}/mine/ours", self.base)),
                    self.e.put(3, &format!("{}/mine/moved", self.base)),
                    self.e.put(4, "user.x"),
                );
                let a = arguments.map(|a| match a {
                    Argument::Path => at,
                    Argument::Ours => ours,
                    Argument::Moved => to,
                    Argument::Out => out,
                    Argument::Value(value) => value,
                });
                let got = self.e.call(number, a);
                // A call that failed, or that only looks, changes nothing.
                fresh = got < 0 || matches!(number, 4 | 6 | 21 | 89 | 137 | 332);
                if got > 2 && matches!(number, OPEN | 437) {
                    self.e.call(CLOSE, [got as u64, 0, 0, 0, 0]);
                }
                if number == CHDIR {
                    assert_eq!(self.e.on(CHDIR, &format!("{}/w", self.base), [0, 0]), 0);
                }
                got.min(0)
            })
            .collect()
    }
}
#[derive(Clone, Copy)]
enum Argument {
    Path,
    /// A file the user owns, in a directory of the user's.
    Ours,
    /// A name that is not there, beside it.
    Moved,
    Out,
    Value(u64),
}
use Argument::{Moved, Ours, Out, Path, Value as V};

const CALLS: [(&str, u64, [Argument; 5]); 34] = [
    ("read", OPEN, [Path, V(0), V(0), V(0), V(0)]),
    ("write", OPEN, [Path, V(1), V(0), V(0), V(0)]),
    ("both", OPEN, [Path, V(2), V(0), V(0), V(0)]),
    ("O_PATH", OPEN, [Path, V(O_PATH), V(0), V(0), V(0)]),
    ("O_TRUNC", OPEN, [Path, V(0o1000), V(0), V(0), V(0)]),
    ("O_CREAT", OPEN, [Path, V(0o101), V(0o600), V(0), V(0)]),
    ("O_DIRECTORY", OPEN, [Path, V(0o200_000), V(0), V(0), V(0)]),
    ("O_NOFOLLOW", OPEN, [Path, V(0o400_000), V(0), V(0), V(0)]),
    ("truncate", 76, [Path, V(0), V(0), V(0), V(0)]),
    ("execve", 59, [Path, V(0), V(0), V(0), V(0)]),
    ("execveat", 322, [V(FDCWD), Path, V(0), V(0), V(0)]),
    ("stat", 4, [Path, Out, V(0), V(0), V(0)]),
    ("lstat", 6, [Path, Out, V(0), V(0), V(0)]),
    ("statx", 332, [V(FDCWD), Path, V(0), V(0x7ff), Out]),
    ("access", 21, [Path, V(4), V(0), V(0), V(0)]),
    ("chmod", CHMOD, [Path, V(0o666), V(0), V(0), V(0)]),
    ("chown", CHOWN, [Path, V(1000), V(1000), V(0), V(0)]),
    ("utimensat", 280, [V(FDCWD), Path, V(0), V(0), V(0)]),
    ("readlink", 89, [Path, Out, V(64), V(0), V(0)]),
    ("getxattr", 191, [Path, Out, V(0), V(0), V(0)]),
    ("setxattr", 188, [Path, Out, Out, V(1), V(0)]),
    ("statfs", 137, [Path, Out, V(0), V(0), V(0)]),
    ("chdir", CHDIR, [Path, V(0), V(0), V(0), V(0)]),
    ("unlink", UNLINK, [Path, V(0), V(0), V(0), V(0)]),
    ("rmdir", RMDIR, [Path, V(0), V(0), V(0), V(0)]),
    ("mkdir", MKDIR, [Path, V(0o755), V(0), V(0), V(0)]),
    ("mknod", 133, [Path, V(0o010_644), V(0), V(0), V(0)]),
    ("symlink", SYMLINK, [Ours, Path, V(0), V(0), V(0)]),
    ("link to", 86, [Ours, Path, V(0), V(0), V(0)]),
    ("link of", 86, [Path, Moved, V(0), V(0), V(0)]),
    (
        "linkat of",
        265,
        [V(FDCWD), Path, V(FDCWD), Moved, V(0x400)],
    ),
    ("rename", 82, [Path, Moved, V(0), V(0), V(0)]),
    ("rename to", 82, [Ours, Path, V(0), V(0), V(0)]),
    ("rename both", 82, [Path, Path, V(0), V(0), V(0)]),
];

/// The rows that differ from the file's own path, by each way through a link of
/// `/proc`; and those of the programs and links with a `..` that are not found
/// yet (`docs/guide/limitations.md`), of which only one that gives more than the
/// path does counts.
fn differing(user: u32, chroot: bool) -> Vec<String> {
    const ENOENT: i64 = -2;
    let mut t = Table::new(chroot);
    let (fd, pid, base) = (t.fd, t.pid, t.base);
    let mut ways = vec![
        format!("/proc/self/fd/{fd}"),
        format!("/proc/{pid}/fd/{fd}"),
        "/proc/self/cwd".to_string(),
        format!("/proc/self/root{base}/w"),
        format!("/proc/self/fd/../fd/{fd}"),
        format!("/proc/..{base}/w"),
        format!("/proc/self/../..{base}/w"),
        format!("/proc/./self/fd/{fd}"),
        format!("/proc/self/fd/{fd}/../w"),
        "/proc/self/cwd/../w".to_string(),
    ];
    if !chroot {
        ways.push(format!("/proc/thread-self/fd/{fd}"));
        // There is no `/dev` under the other root.
        ways.push(format!("/dev/fd/{fd}"));
        ways.push(format!("/dev/./..{base}/w"));
        ways.push(format!("/tmp/proc/self/fd/{fd}"));
        ways.push(format!("/tmp/proc/self/fd/{fd}/../w"));
        ways.push("/tmp/proc/self/root/../tmp/w".to_string());
    }
    // A `..` after a link.
    let past = [format!("/{fd}/../"), "/cwd/../".into(), "/root/../".into()];
    let mut wrong = Vec::new();
    for (directory, _) in DIRECTORIES {
        for name in ["file", "secret", "own", "link", "new", "sub"] {
            let below = format!("{directory}/{name}");
            let to = format!("{base}/to");
            let own = t.calls(user, directory, &format!("{base}/w/{below}"), None);
            // The same by a link that ends in it, where a call follows it.
            let own_linked = t.calls(user, directory, &to, Some(&format!("{base}/w/{below}")));
            for (i, way) in ways.iter().enumerate() {
                // Each way in one directory at least, the first in all.
                if i > 0 && directory == "search" || i % 2 == 1 && directory == "read" {
                    continue;
                }
                t.make(directory);
                t.link(way, &format!("{base}/by"));
                let target = format!("{way}/{below}");
                for (shape, path, by, expected) in [
                    ("written out", target.clone(), None, &own),
                    ("relative", format!("../..{target}"), None, &own),
                    ("by a link", format!("{base}/by/{below}"), None, &own),
                    ("a link", to.clone(), Some(&*target), &own_linked),
                ] {
                    let got = t.calls(user, directory, &path, by);
                    for (i, (call, ..)) in CALLS.iter().enumerate() {
                        let (got, expected) = (got[i], expected[i]);
                        // A program is not found yet by a path with a `..`, nor
                        // a name by a link whose text has one after a link of a
                        // `/proc` mounted at another place.
                        let program = call.starts_with("execve") && way.contains("..");
                        let mounted = chroot || way.starts_with("/tmp");
                        let linked = mounted && past.iter().any(|past| way.contains(past));
                        let found = !program && !(linked && shape.ends_with("a link"));
                        let fine = if found {
                            got == expected
                        } else {
                            expected != EACCES && (expected == 0 || got != 0)
                                || matches!(got, EACCES | ENOENT)
                        };
                        if !fine {
                            wrong.push(format!(
                                "{user} {call} {target} {shape}: {got}, not {expected}"
                            ));
                        }
                    }
                }
            }
        }
    }
    wrong
}
/// The table's own rows tell the permissions apart, or the comparison would
/// say nothing.
#[test]
fn the_files_own_paths_ask_for_their_permissions() {
    let mut t = Table::new(false);
    for (directory, name, user, read) in [
        ("read", "file", 1000, 0),
        ("read", "secret", 1000, EACCES),
        ("read", "secret", 0, 0),
        ("closed", "file", 1000, EACCES),
        ("closed", "own", 1000, EACCES),
        ("closed", "file", 0, 0),
    ] {
        let got = t.calls(user, directory, &format!("/tmp/w/{directory}/{name}"), None);
        assert_eq!(got[0], read, "{directory}/{name} {user}");
    }
}
#[test]
fn a_user_gets_no_more_by_a_link_of_proc_than_by_the_path() {
    let wrong = differing(1000, false);
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}
#[test]
fn a_user_under_another_root_gets_no_more_either() {
    let wrong = differing(1000, true);
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}
#[test]
fn root_and_owners_get_no_less_by_a_link_of_proc_than_by_the_path() {
    let wrong = differing(0, false);
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}
/// A walk that starts in a directory of `/proc`, and goes up out of it.
#[test]
fn a_user_whose_working_directory_is_in_proc_gets_no_more_either() {
    let mut t = Table::new(false);
    for start in ["/proc", "/proc/self", "/dev/pts", "/tmp/proc/self"] {
        for name in ["closed/file", "open/secret", "open/file"] {
            let (directory, _) = name.split_once('/').unwrap();
            t.make(directory);
            t.user(1000);
            let own = t.e.on(OPEN, &format!("/tmp/w/{name}"), [0, 0]);
            assert_eq!(t.e.on(CHDIR, start, [0, 0]), 0);
            let got = t.e.on(OPEN, &format!("../../../../tmp/w/{name}"), [0, 0]);
            assert_eq!(got.min(0), own.min(0), "{start} {name}");
            let got = t.e.on(OPEN, &format!("./../../../../tmp/w/{name}"), [0, 0]);
            assert_eq!(got.min(0), own.min(0), "{start} {name}");
            assert_eq!(t.e.on(CHDIR, "/tmp/w", [0, 0]), 0);
        }
    }
}
/// `O_CREAT` by a relative path past a link of `/proc`: the directories after
/// it are searched, and a slash after a symbolic link is refused before what
/// is there (`EISDIR`). The path from the root does the same.
#[test]
fn o_creat_past_a_link_of_proc_is_as_by_the_path() {
    const OPENAT: u64 = 257;
    const EEXIST: i64 = -17;
    const EISDIR: i64 = -21;
    let mut t = Table::new(false);
    let root = t.e.on(OPEN, "/", [0o200_000, 0]);
    assert!(root >= 0);
    t.link(".", "/tmp/w/closed/here");
    t.link("/tmp/w/read", "/tmp/w/read/there");
    t.user(1000);
    for (name, plain, exclusive) in [
        ("closed/here", EACCES, EACCES),
        ("closed/new", EACCES, EACCES),
        ("read/there", EISDIR, EEXIST),
        ("read/there/", EISDIR, EISDIR),
        ("read/new", EACCES, EACCES),
        ("open/new/", EISDIR, EISDIR),
    ] {
        for before in ["", "/"] {
            for link in [format!("fd/{root}/tmp/w"), format!("fd/{}", t.fd)] {
                let path = format!("{before}proc/self/{link}/{name}");
                for (flags, expected) in [(0o100, plain), (0o300, exclusive)] {
                    let at = t.e.put(1, &path);
                    let got = t.e.call(OPENAT, [root as u64, at, flags, 0o600, 0]);
                    assert_eq!(got, expected, "{path} {flags:o}");
                }
            }
        }
    }
}
/// A `..` after a link of `/proc` goes up from where the link leads, for the
/// permission checks and for the call: `/proc/self/cwd/../root` is a name
/// beside the working directory, which the user may make lead to what they may
/// open, and never the `root` of `/proc/self`.
#[test]
fn a_dot_after_a_link_of_proc_leads_the_checks_and_the_call_to_one_file() {
    const FSTAT: u64 = 5;
    const OUT: u64 = 0x60_4000;
    const HIDDEN: &str = "/tmp/w/closed";
    let mut t = Table::new(false);
    // The user's own directories, laid out as the machine's from its root.
    for name in [
        "a/b",
        "1/2/3/4",
        "root/tmp/w/closed",
        "cwd/closed",
        "proc/self/root/tmp/w/closed",
        "by2/self/root/tmp/w/closed",
    ] {
        let mut at = "/tmp/mine".to_string();
        for part in name.split('/') {
            at = format!("{at}/{part}");
            t.e.on(MKDIR, &at, [0o755, 0]);
            assert_eq!(t.e.on(CHMOD, &at, [0o777, 0]), 0);
        }
    }
    t.link("/proc", "/tmp/by2");
    let below = t.e.on(OPEN, "/tmp/mine/a/b", [0o200_000, 0]);
    assert!(below >= 0);
    let word = |t: &Table, at: u64| {
        let at = paludarium_types::GuestAddr(OUT + at);
        t.e.m.read_u64(at).unwrap()
    };
    // What the call may have changed in the closed directory, as root sees it.
    let state = |t: &mut Table| -> Vec<Option<[u64; 5]>> {
        t.user(0);
        ["secret", "sub", "new"]
            .iter()
            .map(|name| {
                let got = t.e.on(4, &format!("{HIDDEN}/{name}"), [OUT, 0]);
                // Its inode, links, mode and user, size and modification time.
                (got == 0).then(|| [8, 16, 24, 48, 88].map(|at| word(t, at)))
            })
            .collect()
    };
    let mut wrong = Vec::new();
    for proc in ["/proc", "/tmp/proc"] {
        for (start, way) in [
            ("/tmp/mine/a", format!("{proc}/self/cwd/../root{HIDDEN}")),
            (
                "/tmp/mine/a",
                format!("{proc}/self/fd/{below}/../../root{HIDDEN}"),
            ),
            ("/tmp/w", format!("{proc}/self/fd/{below}/../../cwd/closed")),
            (
                "/tmp/mine/a",
                format!("{proc}/thread-self/cwd/../root{HIDDEN}"),
            ),
            (
                "/tmp/mine/1/2/3/4",
                format!("{proc}/self/cwd/../../../../proc/self/root{HIDDEN}"),
            ),
            (
                "/tmp/mine/1/2/3",
                format!("{proc}/self/cwd/../../../by2/self/root{HIDDEN}"),
            ),
            (proc, format!("self/fd/{below}/../../root{HIDDEN}")),
        ] {
            for shape in ["written out", "relative", "by a link", "a link"] {
                if start == proc && shape != "written out" {
                    continue;
                }
                for name in ["secret", "sub", "new"] {
                    let target = format!("{way}/{name}");
                    for (call, number, arguments) in CALLS {
                        if matches!(number, 59 | 322) {
                            continue;
                        }
                        t.make("closed");
                        for own in [
                            "root/tmp/w",
                            "cwd",
                            "proc/self/root/tmp/w",
                            "by2/self/root/tmp/w",
                        ] {
                            let own = format!("/tmp/mine/{own}/closed");
                            for old in ["secret", "sub", "new"] {
                                t.e.on(UNLINK, &format!("{own}/{old}"), [0, 0]);
                                t.e.on(RMDIR, &format!("{own}/{old}"), [0, 0]);
                            }
                            let fd = t.e.on(OPEN, &format!("{own}/secret"), [0o101, 0o666]);
                            assert!(fd >= 0);
                            t.e.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
                            assert_eq!(t.e.on(MKDIR, &format!("{own}/sub"), [0o755, 0]), 0);
                        }
                        let path = match shape {
                            "relative" => format!("../../../../..{target}"),
                            "by a link" => {
                                t.link(&way, "/tmp/by");
                                format!("/tmp/by/{name}")
                            }
                            "a link" => {
                                t.link(&target, "/tmp/to");
                                "/tmp/to".to_string()
                            }
                            _ => target.clone(),
                        };
                        let before = state(&mut t);
                        assert_eq!(t.e.on(CHDIR, start, [0, 0]), 0);
                        t.user(1000);
                        let (at, ours, to) = (
                            t.e.put(1, &path),
                            t.e.put(2, "/tmp/mine/ours"),
                            t.e.put(3, "/tmp/mine/moved"),
                        );
                        let got = t.e.call(
                            number,
                            arguments.map(|a| match a {
                                Path => at,
                                Ours => ours,
                                Moved => to,
                                Out => OUT,
                                V(value) => value,
                            }),
                        );
                        // The file that the call came to.
                        let mut came = None;
                        if got >= 0 && matches!(number, 4 | 6) {
                            came = Some(word(&t, 8));
                        } else if number == OPEN && got > 2 {
                            assert_eq!(t.e.call(FSTAT, [got as u64, OUT, 0, 0, 0]), 0);
                            came = Some(word(&t, 8));
                            t.e.call(CLOSE, [got as u64, 0, 0, 0, 0]);
                        } else if number == CHDIR && got == 0 {
                            t.user(0);
                            let there = t.e.on(4, ".", [OUT, 0]);
                            assert_eq!(there, 0, "{path} {shape} from {start}");
                            came = Some(word(&t, 8));
                        }
                        let after = state(&mut t);
                        let hidden = after.iter().flatten().any(|stat| Some(stat[0]) == came);
                        if hidden || after != before {
                            wrong.push(format!("{call} {path} {shape} from {start}: {got}"));
                        }
                        t.e.on(CHDIR, "/tmp/w", [0, 0]);
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}
/// What a mount refuses is refused past a `..` after a link of a mounted
/// `/proc` too: the checks look at the file the call comes to.
#[test]
fn a_dot_after_a_link_of_a_mounted_proc_keeps_what_the_mounts_refuse() {
    const OUT: u64 = 0x60_4000;
    const RDONLY: u64 = 1;
    const REMOUNT: u64 = 32;
    const NOSYMFOLLOW: u64 = 256;
    let mut t = Table::new(false);
    t.make("open");
    for (from, place, flags) in [
        ("/tmp/w/open", "/tmp/ro", RDONLY),
        ("/proc", "/tmp/nf", NOSYMFOLLOW),
    ] {
        assert_eq!(t.e.on(MKDIR, place, [0o755, 0]), 0);
        let (from, to) = (t.e.put(1, from), t.e.put(2, place));
        assert_eq!(t.e.call(MOUNT, [from, to, 0, MS_BIND, 0]), 0);
        let again = MS_BIND | REMOUNT | flags;
        assert_eq!(t.e.call(MOUNT, [0, to, 0, again, 0]), 0);
    }
    assert_eq!(t.e.on(CHDIR, "/tmp/w", [0, 0]), 0);
    for (number, name, arguments, error) in [
        (OPEN, "ro/file", [1, 0], -30),
        (OPEN, "ro/file", [0o1000, 0], -30),
        (OPEN, "ro/made", [0o101, 0o600], -30),
        (CHMOD, "ro/file", [0o600, 0], -30),
        (UNLINK, "ro/file", [0, 0], -30),
        (MKDIR, "ro/made", [0o755, 0], -30),
        (76, "ro/file", [0, 0], -30),
    ] {
        for before in [
            "/tmp",
            "/tmp/proc/self/cwd/..",
            "/tmp/proc/self/root/../tmp",
        ] {
            let path = format!("{before}/{name}");
            assert_eq!(t.e.on(number, &path, arguments), error, "{number} {path}");
        }
    }
    let path = "/tmp/nf/self/cwd/../w/open/file";
    for (number, arguments) in [(4, [OUT, 0]), (OPEN, [0, 0]), (UNLINK, [0, 0])] {
        assert_eq!(t.e.on(number, path, arguments), -40, "{number}");
    }
}
/// A `/proc` mounted below a directory that the user may not search is not
/// looked into: whether a descriptor's number is open there is not told.
#[test]
fn a_proc_below_a_closed_directory_tells_nothing_of_its_links() {
    let mut t = Table::new(false);
    t.make("closed");
    let inside = "/tmp/w/closed/proc";
    assert_eq!(t.e.on(MKDIR, inside, [0o755, 0]), 0);
    let (from, to) = (t.e.put(1, "/proc"), t.e.put(2, inside));
    assert_eq!(t.e.call(MOUNT, [from, to, 0, MS_BIND, 0]), 0);
    t.make("open");
    let mut wrong = Vec::new();
    for link in [format!("fd/{}", t.fd), "fd/99".into(), "cwd".into()] {
        for before in ["", "../.."] {
            for name in ["open/file", "open/new", "open/sub"] {
                let path = format!("{before}{inside}/self/{link}/{name}");
                for (call, number, arguments) in CALLS {
                    t.user(1000);
                    let (at, ours, to, out) = (
                        t.e.put(1, &path),
                        t.e.put(2, "/tmp/mine/ours"),
                        t.e.put(3, "/tmp/mine/moved"),
                        t.e.put(4, "user.x"),
                    );
                    let got = t.e.call(
                        number,
                        arguments.map(|a| match a {
                            Path => at,
                            Ours => ours,
                            Moved => to,
                            Out => out,
                            V(value) => value,
                        }),
                    );
                    if got != EACCES {
                        wrong.push(format!("{call} {path}: {got}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}
