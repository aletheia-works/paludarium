//! Names looked up from a directory that something was mounted on since: they
//! are that directory's own, and a step back to it is on the cover. The
//! expected results are Linux 7.4's.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const OUT: u64 = 0x60_4000;
const CWD: u64 = -100i64 as u64;
const CREAT: u64 = 0o100;
const EXCL: u64 = 0o200;
const DIRECTORY: u64 = 0o200_000;
const ENOENT: i64 = -2;
const EXDEV: i64 = -18;

fn mount(e: &mut Env, from: &str, at: &str) {
    let (source, at) = (e.put(0, from), e.put(1, at));
    let done = if from.is_empty() {
        let kind = e.put(2, "tmpfs");
        e.call(165, [kind, at, kind, 0, 0])
    } else {
        e.call(165, [source, at, 0, 4096, 0])
    };
    assert_eq!(done, 0);
}
fn open(e: &mut Env, dir: u64, path: &str, flags: u64) -> i64 {
    let path = e.put(0, path);
    e.call(257, [dir, path, flags, 0o644, 0])
}
fn make(e: &mut Env, path: &str, text: &str) {
    let fd = open(e, CWD, path, CREAT | 1) as u64;
    let data = e.put(3, text);
    let len = text.len() as u64;
    assert_eq!(e.call(1, [fd, data, len, 0, 0]), len as i64, "{path}");
    assert_eq!(e.call(3, [fd, 0, 0, 0, 0]), 0);
}
fn on(e: &mut Env, call: u64, path: &str) -> i64 {
    let path = e.put(0, path);
    e.call(call, [path, 0o755, 0, 0, 0])
}
fn size(e: &mut Env, dir: u64, path: &str) -> i64 {
    let path = e.put(0, path);
    match e.call(262, [dir, path, OUT, 0, 0]) {
        0 => e.m.read_u64(GuestAddr(OUT + 48)).unwrap() as i64,
        error => error,
    }
}
fn opened_size(e: &mut Env, dir: u64, path: &str) -> i64 {
    let fd = open(e, dir, path, 0);
    if fd < 0 {
        return fd;
    }
    let empty = e.put(0, "");
    assert_eq!(e.call(262, [fd as u64, empty, OUT, 0x1000, 0]), 0);
    assert_eq!(e.call(3, [fd as u64, 0, 0, 0, 0]), 0);
    e.m.read_u64(GuestAddr(OUT + 48)).unwrap() as i64
}
/// `/tmp/t/dir` with a `name` of 3 bytes and `own`, open and the working
/// directory, and since covered by one with a `name` of 5 bytes and `cover`.
fn covered(bind: bool) -> (Env, u64) {
    let (mut e, fd) = uncovered();
    if bind {
        mount(&mut e, "/tmp/t/other", "/tmp/t/dir");
    } else {
        mount(&mut e, "", "/tmp/t/dir");
        make(&mut e, "/tmp/t/dir/name", "cover");
        make(&mut e, "/tmp/t/dir/cover", "");
        assert_eq!(on(&mut e, 83, "/tmp/t/dir/sub"), 0);
        make(&mut e, "/tmp/t/dir/sub/name", "cover");
    }
    (e, fd)
}
/// [`covered`] before anything is mounted there.
fn uncovered() -> (Env, u64) {
    let mut e = Env::new();
    assert_eq!(on(&mut e, 83, "/tmp/t"), 0);
    mount(&mut e, "", "/tmp/t");
    let fill = |e: &mut Env, at: &str, text: &str, only: &str| {
        for dir in [at, &format!("{at}/sub")] {
            assert_eq!(on(e, 83, dir), 0);
            make(e, &format!("{dir}/name"), text);
            make(e, &format!("{dir}/{only}"), "");
        }
    };
    fill(&mut e, "/tmp/t/dir", "own", "own");
    fill(&mut e, "/tmp/t/other", "cover", "cover");
    let fd = open(&mut e, CWD, "/tmp/t/dir", DIRECTORY) as u64;
    assert_eq!(on(&mut e, 80, "/tmp/t/dir"), 0);
    (e, fd)
}
fn each(mut check: impl FnMut(&mut Env, u64, &str)) {
    for bind in [false, true] {
        for cwd in [false, true] {
            let (mut e, fd) = covered(bind);
            let what = format!("bind {bind}, cwd {cwd}");
            check(&mut e, if cwd { CWD } else { fd }, &what);
        }
    }
}

#[test]
fn a_name_is_looked_up_in_the_covered_directory() {
    each(|e, dir, what| {
        for look in [size, opened_size] {
            assert_eq!(look(e, dir, "name"), 3, "{what}");
            assert_eq!(look(e, dir, "./name"), 3, "{what}");
            assert_eq!(look(e, dir, "sub/name"), 3, "{what}");
            assert_eq!(look(e, dir, "sub/./../sub/name"), 5, "{what}");
            assert_eq!(look(e, dir, "sub/../name"), 5, "{what}");
            assert_eq!(look(e, dir, "../dir/name"), 5, "{what}");
            assert_eq!(look(e, dir, "/tmp/t/dir/name"), 5, "{what}");
            assert_eq!(look(e, dir, "own"), 0, "{what}");
            assert_eq!(look(e, dir, "cover"), ENOENT, "{what}");
        }
        // `.` is that directory too, and what is opened from there.
        let own = open(e, dir, ".", DIRECTORY) as u64;
        assert_eq!(size(e, own, "own"), 0, "{what}");
        let sub = open(e, dir, "sub", DIRECTORY) as u64;
        assert_eq!(size(e, sub, "name"), 3, "{what}");
        assert_eq!(size(e, sub, "../name"), 5, "{what}");
        let above = open(e, dir, "..", DIRECTORY) as u64;
        assert_eq!(size(e, above, "dir/name"), 5, "{what}");
    });
}

/// What covers the directory comes and goes between lookups from it, on it, on
/// a directory above it and in a new namespace.
#[test]
fn each_lookup_starts_below_what_covers_the_directory_then() {
    let unmount = |e: &mut Env, at: &str| {
        let path = e.put(0, at);
        assert_eq!(e.call(166, [path, 0, 0, 0, 0]), 0, "{at}");
    };
    each(|e, dir, what| {
        assert_eq!(size(e, dir, "name"), 3, "{what}");
        unmount(e, "/tmp/t/dir");
        for round in 0..3 {
            for _ in 0..2 {
                assert_eq!(size(e, dir, "name"), 3, "{what}, {round}, clear");
                assert_eq!(size(e, dir, "sub/../name"), 3, "{what}, {round}, clear");
            }
            let at = ["/tmp/t/dir", "/tmp/t", "/tmp/t/dir"][round];
            mount(e, "", at);
            for _ in 0..2 {
                assert_eq!(size(e, dir, "name"), 3, "{what}, {round}, covered");
                if at == "/tmp/t/dir" {
                    assert_eq!(size(e, dir, "sub/../name"), ENOENT, "{what}, {round}");
                }
            }
            if round == 2 && dir == CWD {
                assert_eq!(e.call(272, [0x2_0000, 0, 0, 0, 0]), 0, "{what}");
                assert_eq!(size(e, dir, "name"), 3, "{what}, copied");
                assert_eq!(size(e, dir, "sub/../name"), ENOENT, "{what}, copied");
            }
            unmount(e, at);
        }
        assert_eq!(size(e, dir, "sub/../name"), 3, "{what}");
    });
}

#[test]
fn a_change_is_made_in_the_covered_directory() {
    each(|e, dir, what| {
        let new = open(e, dir, "new", CREAT | EXCL | 1);
        assert!(new >= 0, "{what}: {new}");
        assert_eq!(size(e, dir, "new"), 0, "{what}");
        assert_eq!(size(e, CWD, "/tmp/t/dir/new"), ENOENT, "{what}");
        let (a, b) = (e.put(0, "name"), e.put(1, "moved"));
        assert_eq!(e.call(264, [dir, a, dir, b, 0]), 0, "{what}");
        assert_eq!(size(e, dir, "moved"), 3, "{what}");
        let (a, b) = (e.put(0, "moved"), e.put(1, "linked"));
        assert_eq!(e.call(265, [dir, a, dir, b, 0]), 0, "{what}");
        let a = e.put(0, "moved");
        assert_eq!(e.call(263, [dir, a, 0, 0, 0]), 0, "{what}");
        assert_eq!(size(e, dir, "linked"), 3, "{what}");
        let a = e.put(0, "made");
        assert_eq!(e.call(258, [dir, a, 0o755, 0, 0]), 0, "{what}");
        let (a, b) = (e.put(0, "linked"), e.put(1, "link"));
        assert_eq!(e.call(266, [a, dir, b, 0, 0]), 0, "{what}");
        assert_eq!(opened_size(e, dir, "link"), 3, "{what}");
        for name in ["moved", "linked", "made", "link"] {
            let path = format!("/tmp/t/dir/{name}");
            assert_eq!(size(e, CWD, &path), ENOENT, "{what}, {name}");
        }
        assert_eq!(size(e, CWD, "/tmp/t/dir/name"), 5, "{what}");
    });
}

#[test]
fn a_working_directory_stays_below_what_covers_it() {
    for bind in [false, true] {
        let (mut e, _) = covered(bind);
        assert_eq!(on(&mut e, 80, "."), 0);
        assert_eq!(size(&mut e, CWD, "own"), 0);
        assert_eq!(on(&mut e, 80, "sub"), 0);
        assert_eq!(size(&mut e, CWD, "name"), 3);
        assert_eq!(e.call(79, [OUT, 256, 0, 0, 0]), 15);
        let mut shown = [0; 14];
        e.m.read(GuestAddr(OUT), &mut shown).unwrap();
        assert_eq!(&shown, b"/tmp/t/dir/sub");
        assert_eq!(on(&mut e, 80, ".."), 0);
        assert_eq!(size(&mut e, CWD, "name"), 5);
    }
}

#[test]
fn a_walk_that_crosses_no_mount_goes_by_the_covered_directory() {
    each(|e, dir, what| {
        for (path, there) in [("name", 3), ("sub/name", 3), ("sub/../name", EXDEV)] {
            e.m.write_u64(GuestAddr(OUT), 0).unwrap();
            e.m.write_u64(GuestAddr(OUT + 8), 0).unwrap();
            e.m.write_u64(GuestAddr(OUT + 16), 1).unwrap();
            let name = e.put(0, path);
            let fd = e.call(437, [dir, name, OUT, 24, 0]);
            let found = if fd < 0 { fd } else { size_of(e, fd as u64) };
            assert_eq!(found, there, "{what}, {path}");
        }
    });
}
fn size_of(e: &mut Env, fd: u64) -> i64 {
    assert_eq!(e.call(5, [fd, OUT, 0, 0, 0]), 0);
    e.m.read_u64(GuestAddr(OUT + 48)).unwrap() as i64
}

#[test]
fn the_links_of_proc_lead_to_the_covered_directory() {
    for bind in [false, true] {
        let (mut e, fd) = covered(bind);
        let own = open(&mut e, CWD, "/proc/self/cwd", DIRECTORY) as u64;
        assert_eq!(size(&mut e, own, "name"), 3);
        for link in ["cwd".into(), format!("fd/{fd}"), format!("fd/{own}")] {
            let at = |name: &str| format!("/proc/self/{link}/{name}");
            assert_eq!(size(&mut e, CWD, &at("name")), 3, "{link}");
            assert_eq!(size(&mut e, CWD, &at("sub/name")), 3, "{link}");
            assert_eq!(size(&mut e, CWD, &at("cover")), ENOENT, "{link}");
            assert_eq!(size(&mut e, CWD, &at("../dir/name")), 5, "{link}");
        }
    }
}

/// A mount by `.` goes on top of what covers the directory, and an unmount
/// takes that; `mount` by a name in it is in the covered one.
#[test]
fn mounts_by_a_covered_directory() {
    for bind in [false, true] {
        let (mut e, _) = covered(bind);
        mount(&mut e, "", "sub");
        assert_eq!(size(&mut e, CWD, "sub/name"), ENOENT);
        assert_eq!(size(&mut e, CWD, "/tmp/t/dir/sub/name"), 5);
        assert_eq!(on(&mut e, 80, "/"), 0);
        assert_eq!(size(&mut e, CWD, "/tmp/t/dir/name"), 5);
        let (mut e, _) = covered(bind);
        mount(&mut e, "", ".");
        assert_eq!(size(&mut e, CWD, "name"), 3);
        assert_eq!(size(&mut e, CWD, "/tmp/t/dir/name"), ENOENT);
        for there in [5, 3] {
            let dot = e.put(0, ".");
            assert_eq!(e.call(166, [dot, 0, 0, 0, 0]), 0);
            assert_eq!(size(&mut e, CWD, "/tmp/t/dir/name"), there);
        }
    }
}

/// Calls that take the directory itself are on its mount, not on the cover.
#[test]
fn the_covered_directory_itself() {
    for bind in [false, true] {
        let (mut e, fd) = covered(bind);
        let mount_of = |e: &mut Env, dir: u64, path: &str| {
            let path = e.put(0, path);
            assert_eq!(e.call(332, [dir, path, 0x1000, 0x1000, OUT]), 0);
            e.m.read_u64(GuestAddr(OUT + 144)).unwrap()
        };
        let own = mount_of(&mut e, fd, "");
        assert_eq!(mount_of(&mut e, CWD, ""), own);
        assert_eq!(mount_of(&mut e, CWD, "name"), own);
        assert_ne!(mount_of(&mut e, CWD, "/tmp/t/dir"), own);
        // A file made there without a name gets one there.
        for (dir, name) in [(CWD, "first"), (fd, "second")] {
            let unnamed = open(&mut e, dir, ".", 0o20_200_002) as u64;
            let (empty, new) = (e.put(0, ""), e.put(1, name));
            assert_eq!(e.call(265, [unnamed, empty, dir, new, 0x1000]), 0);
            assert_eq!(size(&mut e, dir, name), 0);
            assert_eq!(size(&mut e, CWD, &format!("/tmp/t/dir/{name}")), ENOENT);
        }
        // A handle is opened on the mount that the directory given is on.
        for (dir, found) in [(CWD, 3), (fd, 3)] {
            let (name, handle) = (e.put(0, "name"), OUT + 0x200);
            e.m.write_u64(GuestAddr(handle), 128).unwrap();
            assert_eq!(e.call(303, [dir, name, handle, OUT + 0x300, 0]), 0);
            let file = e.call(304, [dir, handle, 0, 0, 0]) as u64;
            let shown = size(&mut e, CWD, &format!("/proc/self/fd/{file}"));
            assert_eq!(shown, found);
        }
        // `..` at the root of the walk stays there, on what covers it.
        let (to, link) = (e.put(0, "/name"), e.put(1, "/tmp/t/dir/back"));
        assert_eq!(e.call(88, [to, link, 0, 0, 0]), 0);
        let how = e.put(1, "");
        for (at, value) in [0, 0, 0x10].into_iter().enumerate() {
            e.m.write_u64(GuestAddr(how + at as u64 * 8), value)
                .unwrap();
        }
        for (path, found) in [
            ("name", 3),
            ("../name", 5),
            ("sub/../../name", 5),
            ("/name", 3),
            ("../../sub/../../name", 5),
            ("../back", 3),
        ] {
            let name = path;
            let path = e.put(0, path);
            let file = e.call(437, [fd, path, how, 24, 0]) as u64;
            let shown = size(&mut e, CWD, &format!("/proc/self/fd/{file}"));
            assert_eq!(shown, found, "{name}");
        }
    }
}

/// A working directory in a mount that is moved beneath another stays in it.
#[test]
fn a_working_directory_moved_beneath_a_mount() {
    let (mut e, _) = covered(false);
    assert_eq!(on(&mut e, 83, "/tmp/t/third"), 0);
    make(&mut e, "/tmp/t/third/name", "of the third");
    let third = e.put(0, "/tmp/t/third");
    let tree = e.call(428, [CWD, third, 1, 0, 0]) as u64;
    assert_eq!(e.call(81, [tree, 0, 0, 0, 0]), 0);
    let (empty, dir) = (e.put(0, ""), e.put(1, "/tmp/t/dir"));
    assert_eq!(e.call(429, [tree, empty, CWD, dir, 0x204]), 0);
    assert_eq!(size(&mut e, CWD, "name"), 12);
    assert_eq!(size(&mut e, CWD, "/tmp/t/dir/name"), 5);
}

/// The text of the link `path`, or its error.
fn link(e: &mut Env, path: &str) -> String {
    let path = e.put(0, path);
    let length = e.call(89, [path, OUT, 512, 0, 0]);
    text(e, length)
}
/// What a call that gave `length` left at [`OUT`].
fn text(e: &mut Env, length: i64) -> String {
    let mut text = vec![0; length.max(0) as usize];
    e.m.read(GuestAddr(OUT), &mut text).unwrap();
    format!("{length} {}", String::from_utf8_lossy(&text))
}
/// The inotify events there are now, but for the numbers of their watches.
fn events(e: &mut Env, fd: u64) -> String {
    let length = e.call(0, [fd, OUT, 0x800, 0, 0]);
    let mut left = vec![0; length.max(0) as usize];
    e.m.read(GuestAddr(OUT), &mut left).unwrap();
    let (mut left, mut told) = (&left[..], String::new());
    while !left.is_empty() {
        let word = |at: usize| u32::from_le_bytes(left[at..at + 4].try_into().unwrap());
        let end = 16 + word(12) as usize;
        let name = String::from_utf8_lossy(&left[16..end]).replace('\0', "");
        told += &format!("{}:{:x}:{name} ", word(0), word(4));
        left = &left[end..];
    }
    told
}

type Probe = fn(&mut Env, u64) -> String;
/// Calls that show, compare or measure a path, which a cover on the working
/// directory changes nothing of.
const PROBES: &[(&str, Probe)] = &[
    ("the names of descriptors", |e, _| {
        let mut told = String::new();
        for (path, flags) in [
            ("name", 2),
            ("sub/name", 0),
            ("sub", DIRECTORY),
            (".", DIRECTORY),
        ] {
            let fd = open(e, CWD, path, flags);
            told += &link(e, &format!("/proc/self/fd/{fd}"));
            told += &link(e, &format!("/proc/1/fd/{fd}"));
        }
        told
    }),
    ("a name that moves and goes", |e, dir| {
        let fd = open(e, CWD, "name", 0);
        let below = open(e, CWD, "sub/name", 0);
        let mut told = String::new();
        for (from, to) in [("name", "moved"), ("sub", "other")] {
            let (from, to) = (e.put(0, from), e.put(1, to));
            told += &format!("{} ", e.call(264, [dir, from, dir, to, 0]));
        }
        told += &link(e, &format!("/proc/self/fd/{fd}"));
        told += &link(e, &format!("/proc/self/fd/{below}"));
        told += &format!("{} ", on(e, 87, "moved"));
        told + &link(e, &format!("/proc/self/fd/{fd}"))
    }),
    ("a working directory that is renamed", |e, dir| {
        assert_eq!(on(e, 80, "sub"), 0);
        let (from, to) = (e.put(0, "sub"), e.put(1, "other"));
        let done = e.call(264, [dir, from, dir, to, 0]);
        let found = size(e, CWD, "name");
        let length = e.call(79, [OUT, 256, 0, 0, 0]);
        format!("{done} {found} {}", text(e, length))
    }),
    ("the working directory and its links", |e, _| {
        let mut told = String::new();
        for path in [".", "/proc/self/cwd", "/proc/1/cwd", "/proc/1/task/1/cwd"] {
            let path = e.put(0, path);
            assert_eq!(e.call(4, [path, OUT, 0, 0, 0]), 0);
            let device = e.m.read_u64(GuestAddr(OUT)).unwrap();
            let inode = e.m.read_u64(GuestAddr(OUT + 8)).unwrap();
            told += &format!("{device}:{inode} ");
        }
        told + &link(e, "/proc/self/cwd") + &link(e, "/proc/1/cwd")
    }),
    ("a root there", |e, _| {
        let done = on(e, 161, ".");
        let length = e.call(79, [OUT, 256, 0, 0, 0]);
        format!("{done} {}", text(e, length))
    }),
    ("a root there, by the links", |e, _| {
        let own = open(e, CWD, "/proc/self", DIRECTORY) as u64;
        let done = on(e, 161, ".");
        let root = e.put(0, "root");
        let length = e.call(267, [own, root, OUT, 256, 0]);
        format!("{done} {}", text(e, length))
    }),
    ("a root there in a new namespace", |e, _| {
        let done = on(e, 161, ".");
        let own = e.call(272, [0x2_0000, 0, 0, 0, 0]);
        // By such a root they are the cover's.
        let found = ["/sub", "sub"].map(|path| size(e, CWD, path) >= 0);
        format!("{done} {own} {found:?}")
    }),
    ("a path as long as may be", |e, dir| {
        let mut told = String::new();
        for length in [4070, 4080, 4083] {
            let mut path = b"./".repeat((length - 4) / 2);
            path.resize(length - 4, b'/');
            path.extend_from_slice(b"name\0");
            let at = 0x60_8000;
            e.m.write(GuestAddr(at), &path).unwrap();
            for dir in [CWD, dir] {
                told += &format!("{} ", e.call(262, [dir, at, OUT, 0, 0]));
            }
        }
        told
    }),
    ("the events of inotify", |e, _| {
        let fd = e.call(294, [0o4000, 0, 0, 0, 0]) as u64;
        for path in ["..", ".", "sub", "name"] {
            let path = e.put(0, path);
            assert!(e.call(254, [fd, path, 0xfff, 0, 0]) > 0);
        }
        assert_eq!(on(e, 90, "."), 0);
        assert_eq!(on(e, 90, "sub"), 0);
        make(e, "new", "x");
        let (from, to) = (e.put(0, "new"), e.put(1, "sub/new"));
        assert_eq!(e.call(82, [from, to, 0, 0, 0]), 0);
        assert_eq!(on(e, 87, "name"), 0);
        events(e, fd)
    }),
    ("a rule of Landlock on a directory above", |e, _| {
        let above = open(e, CWD, "/tmp/t", 0o10_000_000 | DIRECTORY) as u64;
        // READ_FILE and MAKE_REG, both handled and allowed below `/tmp/t`.
        e.m.write_u64(GuestAddr(OUT), 0x14).unwrap();
        let rules = e.call(444, [OUT, 8, 0, 0, 0]) as u64;
        e.m.write_u64(GuestAddr(OUT), 0x14).unwrap();
        e.m.write_u64(GuestAddr(OUT + 8), above).unwrap();
        let added = e.call(445, [rules, 1, OUT, 0, 0]);
        assert_eq!(e.call(157, [38, 1, 0, 0, 0]), 0);
        let held = e.call(446, [rules, 0, 0, 0, 0]);
        let mut told = format!("{added} {held} ");
        for (path, flags) in [
            ("name", 0),
            ("sub/name", 0),
            ("new", CREAT),
            ("sub/new", CREAT),
        ] {
            told += &format!("{} ", open(e, CWD, path, flags).min(0));
        }
        told
    }),
    ("the name of a mapping", |e, _| {
        let fd = open(e, CWD, "name", 0) as u64;
        let at = e.call6(9, [0, 4096, 1, 2, fd, 0]);
        assert!(at > 0);
        let maps = open(e, CWD, "/proc/self/maps", 0) as u64;
        let length = e.call(0, [maps, OUT, 0x4000, 0, 0]);
        let maps = text(e, length);
        let line = maps.lines().find(|line| line.contains("name"));
        line.and_then(|line| line.split(' ').next_back())
            .unwrap_or("none")
            .into()
    }),
    ("the mount of a descriptor", |e, _| {
        let fd = open(e, CWD, "name", 0) as u64;
        for (at, word) in [32 | fd << 32, 0, 2, 0].into_iter().enumerate() {
            e.m.write_u64(GuestAddr(OUT + at as u64 * 8), word).unwrap();
        }
        // STATMOUNT_BY_FD.
        let done = e.call(457, [OUT, OUT + 0x100, 0x400, 1, 0]);
        format!("{done}")
    }),
];

#[test]
fn a_cover_changes_no_path_that_is_shown_compared_or_measured() {
    let mut wrong = Vec::new();
    for (what, probe) in PROBES {
        let (mut e, fd) = uncovered();
        let expected = probe(&mut e, fd);
        for bind in [false, true] {
            let (mut e, fd) = covered(bind);
            let found = probe(&mut e, fd);
            if found != expected {
                wrong.push(format!("{what}, bind {bind}:\n {expected}\n {found}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
