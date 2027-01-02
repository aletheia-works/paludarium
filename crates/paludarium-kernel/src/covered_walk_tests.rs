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

/// The names `getdents64` lists in the directory `fd`, in order.
fn listed(e: &mut Env, fd: u64) -> Vec<String> {
    let length = e.call(217, [fd, OUT, 0x800, 0, 0]);
    let mut left = vec![0; length.max(0) as usize];
    e.m.read(GuestAddr(OUT), &mut left).unwrap();
    let mut names = Vec::new();
    let mut left = &left[..];
    while !left.is_empty() {
        let end = usize::from(u16::from_le_bytes([left[16], left[17]]));
        let name = left[19..end].split(|&b| b == 0).next().unwrap();
        names.push(String::from_utf8_lossy(name).into_owned());
        left = &left[end..];
    }
    names.sort();
    names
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
    ("a working directory that is renamed", |e, dir| {
        assert_eq!(on(e, 80, "sub"), 0);
        let (from, to) = (e.put(0, "sub"), e.put(1, "other"));
        let done = e.call(264, [dir, from, dir, to, 0]);
        let found = size(e, CWD, "name");
        let length = e.call(79, [OUT, 256, 0, 0, 0]);
        format!("{done} {found} {}", text(e, length))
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
    ("the names in a directory", |e, dir| {
        let mut told = String::new();
        for path in [".", "sub"] {
            let fd = open(e, dir, path, DIRECTORY) as u64;
            told += &format!("{:?} ", listed(e, fd));
        }
        told
    }),
    ("a directory entered by its descriptor", |e, dir| {
        let sub = open(e, dir, "sub/.", DIRECTORY) as u64;
        assert_eq!(on(e, 80, "/"), 0);
        let mut told = String::new();
        for fd in [dir, sub] {
            assert_eq!(e.call(81, [fd, 0, 0, 0, 0]), 0);
            told += &format!("{} {} ", size(e, CWD, "own"), size(e, CWD, "name"));
        }
        told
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

/// The two sides of the cover on `/tmp/t/dir`, as a directory and a name in it
/// are given.
const SIDES: [&str; 2] = ["", "/tmp/t/dir/"];

/// Watches of the directory and of what covers it hear of their own names.
#[test]
fn a_change_on_one_side_of_a_cover_is_told_there() {
    for bind in [false, true] {
        for (side, at) in SIDES.into_iter().enumerate() {
            let (mut e, _) = covered(bind);
            let fd = e.call(294, [0o4000, 0, 0, 0, 0]) as u64;
            for (n, path) in [".", "/tmp/t/dir"].into_iter().enumerate() {
                let path = e.put(0, path);
                assert_eq!(e.call(254, [fd, path, 0xfff, 0, 0]), n as i64 + 1);
            }
            make(&mut e, &format!("{at}new"), "x");
            let (from, to) = (format!("{at}new"), format!("{at}moved"));
            let (from, to) = (e.put(0, &from), e.put(1, &to));
            assert_eq!(e.call(82, [from, to, 0, 0, 0]), 0);
            assert_eq!(on(&mut e, 90, &format!("{at}moved")), 0);
            assert_eq!(on(&mut e, 87, &format!("{at}moved")), 0);
            let own = side + 1;
            let expected: String = [
                "100:new",
                "20:new",
                "2:new",
                "8:new",
                "40:new",
                "80:moved",
                "4:moved",
                "200:moved",
            ]
            .map(|event| format!("{own}:{event} "))
            .concat();
            assert_eq!(events(&mut e, fd), expected, "bind {bind}, {at:?}");
        }
    }
}

/// A working directory below a cover goes with a rename there, and with none on
/// the cover.
#[test]
fn a_working_directory_below_a_cover_moves_with_its_own_name() {
    for bind in [false, true] {
        let (mut e, dir) = covered(bind);
        assert_eq!(on(&mut e, 80, "sub"), 0);
        let cwd = |e: &mut Env| {
            let length = e.call(79, [OUT, 256, 0, 0, 0]);
            text(e, length)
        };
        let (from, to) = (e.put(0, "/tmp/t/dir/sub"), e.put(1, "/tmp/t/dir/on-top"));
        assert_eq!(e.call(82, [from, to, 0, 0, 0]), 0);
        assert_eq!(cwd(&mut e), "15 /tmp/t/dir/sub\0");
        assert_eq!(size(&mut e, CWD, "name"), 3);
        let (from, to) = (e.put(0, "sub"), e.put(1, "below"));
        assert_eq!(e.call(264, [dir, from, dir, to, 0]), 0);
        assert_eq!(cwd(&mut e), "17 /tmp/t/dir/below\0");
        assert_eq!(size(&mut e, CWD, "name"), 3);
        assert_eq!(size(&mut e, CWD, "../name"), 5);
    }
}

/// A rule on a directory holds for what is in it and below, whatever covers the
/// directory: that of the covered one not for the files of the cover, that of
/// a directory above for both.
#[test]
fn a_rule_of_landlock_is_of_one_side_of_a_cover() {
    const PATH: u64 = 0o10_000_000;
    let targets = ["name", "sub/name", "../other/name", "/tmp/t/dir/name"];
    for bind in [false, true] {
        for (rule, allowed) in [
            ("..", [true, true, true, true]),
            (".", [true, true, false, false]),
            ("sub", [false, true, false, false]),
            ("name", [true, false, false, false]),
            ("../other", [false, false, true, bind]),
            ("/tmp/t/dir", [false, false, bind, true]),
        ] {
            let (mut e, _) = covered(bind);
            let at = open(&mut e, CWD, rule, PATH) as u64;
            // READ_FILE.
            e.m.write_u64(GuestAddr(OUT), 4).unwrap();
            let rules = e.call(444, [OUT, 8, 0, 0, 0]) as u64;
            e.m.write_u64(GuestAddr(OUT + 8), at).unwrap();
            assert_eq!(e.call(445, [rules, 1, OUT, 0, 0]), 0, "{rule}");
            assert_eq!(e.call(157, [38, 1, 0, 0, 0]), 0);
            assert_eq!(e.call(446, [rules, 0, 0, 0, 0]), 0);
            let opened = targets.map(|path| open(&mut e, CWD, path, 0).min(0));
            let expected = allowed.map(|allowed| if allowed { 0 } else { -13 });
            assert_eq!(opened, expected, "bind {bind}, a rule on {rule}");
        }
    }
}

/// The directories on the way to a name are searched below the cover, by the
/// modes they have there.
#[test]
fn a_walk_from_a_covered_directory_is_allowed_by_the_modes_below() {
    for bind in [false, true] {
        for (closed, expected) in [("sub", -13), ("/tmp/t/dir/sub", 3)] {
            let (mut e, fd) = covered(bind);
            let path = e.put(0, closed);
            assert_eq!(e.call(90, [path, 0, 0, 0, 0]), 0);
            assert_eq!(e.call(105, [1000, 0, 0, 0, 0]), 0);
            let allowed = if expected < 0 { expected } else { 0 };
            for (dir, path) in [
                (CWD, "sub/name".to_owned()),
                (fd, "sub/name".into()),
                // And past a link of `/proc` to it.
                (CWD, "/proc/self/cwd/sub/name".into()),
                (CWD, format!("/proc/self/fd/{fd}/sub/name")),
            ] {
                let what = format!("bind {bind}, {closed} closed, {path} from {dir}");
                assert_eq!(size(&mut e, dir, &path), expected, "{what}");
                assert_eq!(opened_size(&mut e, dir, &path), expected, "{what}");
                let name = e.put(0, &path);
                assert_eq!(e.call(269, [dir, name, 4, 0, 0]), allowed, "{what}");
            }
            // `..` back to the directory comes to the cover: one of the two is closed.
            for path in ["sub/../sub/name", "/proc/self/cwd/sub/../sub/name"] {
                assert_eq!(
                    size(&mut e, CWD, path),
                    -13,
                    "bind {bind}, {closed} closed, {path}"
                );
            }
            for dir in [CWD, fd] {
                let what = format!("bind {bind}, {closed} closed, from {dir}");
                assert_eq!(on(&mut e, 80, "sub").min(0), allowed.min(0), "{what}");
                assert_eq!(on(&mut e, 80, "/tmp/t/dir"), 0, "{what}");
                assert_eq!(e.call(81, [fd, 0, 0, 0, 0]), 0, "{what}");
            }
        }
    }
}

/// What runs by a name there is the covered file, so the rules on its own
/// directory count.
#[test]
fn a_program_below_a_cover_runs_by_the_rules_of_its_own_directory() {
    const ENOEXEC: i64 = -8;
    for bind in [false, true] {
        for (rule, expected) in [("..", ENOEXEC), (".", ENOEXEC), ("/tmp/t/dir", -13)] {
            let (mut e, _) = covered(bind);
            // Both sides may run, so that only the rules tell them apart.
            for path in ["name", "/tmp/t/dir/name"] {
                assert_eq!(on(&mut e, 90, path), 0);
            }
            let at = open(&mut e, CWD, rule, 0o10_000_000) as u64;
            // EXECUTE and READ_FILE.
            e.m.write_u64(GuestAddr(OUT), 5).unwrap();
            let rules = e.call(444, [OUT, 8, 0, 0, 0]) as u64;
            e.m.write_u64(GuestAddr(OUT + 8), at).unwrap();
            assert_eq!(e.call(445, [rules, 1, OUT, 0, 0]), 0, "{rule}");
            assert_eq!(e.call(157, [38, 1, 0, 0, 0]), 0);
            assert_eq!(e.call(446, [rules, 0, 0, 0, 0]), 0);
            let path = e.put(0, "name");
            let ran = e.call(322, [CWD, path, 0, 0, 0]);
            assert_eq!(ran, expected, "bind {bind}, a rule on {rule}");
        }
    }
}

/// A child of `e`, and its number.
fn forked(e: &mut Env) -> (Env, i64) {
    let pid = e.call(57, [0; 5]);
    assert!(pid > 0, "{pid}");
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    (Env { k, t, m }, pid)
}

/// The root is on its mount as well: absolute paths start in it, below a mount
/// made on it since, and so do the links of `/proc` to it and to the working
/// directory, this process's and another's.
#[test]
fn a_root_and_the_links_to_it_stay_below_a_later_mount() {
    for bind in [false, true] {
        let (mut e, fd) = uncovered();
        for dir in ["proc", "down"] {
            assert_eq!(on(&mut e, 83, &format!("/tmp/t/dir/{dir}")), 0);
        }
        mount(&mut e, "/proc", "/tmp/t/dir/proc");
        let (mut child, pid) = forked(&mut e);
        assert_eq!(on(&mut child, 161, "/tmp/t/dir"), 0);
        mount(&mut e, if bind { "/tmp/t/other" } else { "" }, "/tmp/t/dir");
        let own = [
            "/name",
            "/sub/name",
            "name",
            "/proc/self/root/name",
            "/proc/self/root/sub/name",
            "/proc/self/cwd/name",
            "/proc/self/cwd/sub/name",
        ];
        for path in own {
            assert_eq!(size(&mut child, CWD, path), 3, "bind {bind}, {path}");
            assert_eq!(opened_size(&mut child, CWD, path), 3, "{path}");
        }
        // `..` at the root stays there, on top of what is mounted on it.
        let on_top = if bind { 5 } else { ENOENT };
        assert_eq!(size(&mut child, CWD, "/../name"), on_top, "bind {bind}");
        let links = [
            format!("/proc/{pid}/root/name"),
            format!("/proc/{pid}/root/sub/name"),
            format!("/proc/{pid}/cwd/name"),
            "/proc/self/cwd/name".into(),
            format!("/proc/self/fd/{fd}/name"),
        ];
        for path in links {
            assert_eq!(size(&mut e, CWD, &path), 3, "bind {bind}, {path}");
            assert_eq!(opened_size(&mut e, CWD, &path), 3, "{path}");
        }
        // And by the directory that the link itself opens.
        for link in [format!("/proc/{pid}/root"), "/proc/self/cwd".into()] {
            let led = open(&mut e, CWD, &link, DIRECTORY) as u64;
            assert_eq!(size(&mut e, led, "name"), 3, "bind {bind}, {link}");
            assert_eq!(on(&mut e, 80, &link), 0);
            assert_eq!(size(&mut e, CWD, "name"), 3, "bind {bind}, {link}");
        }
    }
}

/// A rename, a link and an exchange between two covered directories, and with a
/// name given from the root, are of the directories' own files: `EXDEV` where
/// those are on two mounts.
#[test]
fn two_names_from_covered_directories_are_their_own() {
    const EXDEV: i64 = -18;
    for bind in [false, true] {
        let (mut e, dir) = covered(bind);
        let other = open(&mut e, CWD, "/tmp/t/other", DIRECTORY) as u64;
        mount(&mut e, "", "/tmp/t/other");
        let mut two = |call: u64, from: (u64, &str), to: (u64, &str), flags: u64| {
            let (old, new) = (e.put(0, from.1), e.put(1, to.1));
            e.call(call, [from.0, old, to.0, new, flags])
        };
        assert_eq!(two(264, (dir, "own"), (other, "moved"), 0), 0);
        assert_eq!(two(264, (other, "moved"), (CWD, "sub/moved"), 0), 0);
        assert_eq!(two(265, (CWD, "sub/moved"), (other, "linked"), 0), 0);
        // RENAME_EXCHANGE.
        assert_eq!(two(316, (dir, "name"), (other, "name"), 2), 0);
        assert_eq!(two(264, (dir, "sub"), (other, "below"), 0), 0);
        assert_eq!(two(264, (dir, "name"), (CWD, "/tmp/t/dir/new"), 0), EXDEV);
        assert_eq!(two(265, (dir, "name"), (CWD, "/tmp/t/other/new"), 0), EXDEV);
        assert_eq!(two(264, (dir, "name"), (CWD, "/tmp/t/new"), 0), 0);
        assert_eq!(two(264, (dir, "none"), (other, "new"), 0), ENOENT);
        assert_eq!(size(&mut e, CWD, "/tmp/t/new"), 5);
        assert_eq!(size(&mut e, other, "name"), 3);
        assert_eq!(size(&mut e, other, "below/moved"), 0);
        assert_eq!(size(&mut e, other, "linked"), 0);
    }
}

/// A directory that a rename took out of the root of its mount and another brought
/// back is on that mount again, entered by `fchdir` while it was out too, and as the
/// root, made that before it left or while it was out: the next rename moves it where that mount shows it.
#[test]
fn a_directory_that_came_back_to_its_mount_goes_on_there() {
    fn stands(e: &mut Env) -> String {
        let length = e.call(79, [OUT, 256, 0, 0, 0]);
        let mut text = vec![0; usize::try_from(length).unwrap()];
        e.m.read(GuestAddr(OUT), &mut text).unwrap();
        String::from_utf8(text).unwrap()
    }
    for (enters_out, rooted) in [(false, ""), (true, ""), (false, "in"), (false, "out")] {
        let as_root = !rooted.is_empty();
        let mut e = Env::new();
        for path in ["/tmp/t", "/tmp/t/dir", "/tmp/t/alias", "/tmp/t/other"] {
            assert_eq!(on(&mut e, 83, path), 0);
        }
        mount(&mut e, "/tmp/t/dir", "/tmp/t/alias");
        assert_eq!(on(&mut e, 83, "/tmp/t/dir/sub"), 0);
        make(&mut e, "/tmp/t/dir/sub/name", "abc");
        let base = open(&mut e, CWD, "/tmp/t", DIRECTORY) as u64;
        let rename = |e: &mut Env, from: &str, to: &str| {
            let (from, to) = (e.put(0, from), e.put(1, to));
            assert_eq!(e.call(264, [base, from, base, to, 0]), 0);
        };
        assert_eq!(on(&mut e, 80, "/tmp/t/alias/sub"), 0);
        if rooted == "in" {
            assert_eq!(on(&mut e, 161, "."), 0);
        }
        rename(&mut e, "dir/sub", "other/sub");
        if rooted == "out" {
            assert_eq!(on(&mut e, 161, "."), 0);
        }
        let out = if as_root { "/\0" } else { "(unreachable)/\0" };
        assert_eq!(stands(&mut e), out);
        if enters_out {
            let here = open(&mut e, CWD, ".", DIRECTORY) as u64;
            assert_eq!(e.call(81, [base, 0, 0, 0, 0]), 0);
            assert_eq!(e.call(81, [here, 0, 0, 0, 0]), 0);
            assert_eq!(stands(&mut e), "(unreachable)/\0");
        }
        rename(&mut e, "other/sub", "other/moved");
        rename(&mut e, "other/moved", "dir/back");
        rename(&mut e, "dir/back", "dir/home");
        let told = format!("{enters_out} {rooted}");
        let at = if as_root {
            "/\0"
        } else {
            "/tmp/t/alias/home\0"
        };
        assert_eq!(stands(&mut e), at, "{told}");
        assert_eq!(size(&mut e, CWD, "name"), 3, "{told}");
        assert_eq!(
            size(&mut e, CWD, if as_root { "/name" } else { "../home/name" }),
            3
        );
        rename(&mut e, "dir/home", "other/out");
        assert_eq!(size(&mut e, CWD, "name"), 3, "{told}");
        // At the root it stays.
        assert_eq!(size(&mut e, CWD, "..") == ENOENT, !as_root, "{told}");
    }
}

/// A name below a cover is on the mount below it, also where both show the same
/// directory and so the same files: `statx` gives the mount's ID, by the working
/// directory, by its descriptor and past a link of `/proc`.
#[test]
fn a_name_below_a_cover_is_on_the_mount_below() {
    fn on_mount(e: &mut Env, dir: u64, path: &str) -> u64 {
        let path = e.put(0, path);
        // AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW, STATX_MNT_ID.
        assert_eq!(e.call(332, [dir, path, 0x1100, 0x1000, OUT]), 0);
        e.m.read_u64(GuestAddr(OUT + 144)).unwrap()
    }
    for at in ["/tmp/t", "/dev/t"] {
        let mut e = Env::new();
        let dir = format!("{at}/dir");
        for path in [at, &dir, &format!("{dir}/sub")] {
            assert_eq!(on(&mut e, 83, path), 0);
        }
        make(&mut e, &format!("{dir}/name"), "name");
        assert_eq!(on(&mut e, 80, &dir), 0);
        let fd = open(&mut e, CWD, ".", DIRECTORY) as u64;
        let below = on_mount(&mut e, CWD, &dir);
        mount(&mut e, &dir, &dir);
        let cover = on_mount(&mut e, CWD, &dir);
        assert_ne!(below, cover, "{at}");
        for (path, expected) in [
            ("", below),
            (".", below),
            ("sub", below),
            ("name", below),
            ("..", below),
            ("sub/..", cover),
            ("sub/../name", cover),
            ("../dir/name", cover),
        ] {
            let by_link = format!("/proc/self/fd/{fd}/{path}");
            for (dir, path) in [(CWD, path), (fd, path), (CWD, &by_link)] {
                assert_eq!(
                    on_mount(&mut e, dir, path),
                    expected,
                    "{at}: {path} from {dir}"
                );
            }
        }
    }
}

/// A mount in the directory from before is covered with it: names are looked up
/// in it from its own descriptor and from it as the working directory, though
/// nothing is mounted at its path on the cover.
#[test]
fn a_mount_in_a_covered_directory_is_covered_with_it() {
    for bind in [false, true] {
        let (mut e, dir) = uncovered();
        mount(&mut e, "", "/tmp/t/dir/sub");
        make(&mut e, "/tmp/t/dir/sub/inside", "in");
        let inner = open(&mut e, CWD, "/tmp/t/dir/sub", DIRECTORY) as u64;
        let from = if bind { "/tmp/t/other" } else { "" };
        mount(&mut e, from, "/tmp/t/dir");
        assert_eq!(size(&mut e, dir, "sub/inside"), 2, "{bind}");
        assert_eq!(size(&mut e, inner, "inside"), 2, "{bind}");
        assert_eq!(opened_size(&mut e, inner, "inside"), 2, "{bind}");
        assert_eq!(size(&mut e, inner, "name"), ENOENT, "{bind}");
        assert_eq!(e.call(81, [inner, 0, 0, 0, 0]), 0);
        assert_eq!(size(&mut e, CWD, "inside"), 2, "{bind}");
        assert_eq!(size(&mut e, CWD, "../sub/inside"), ENOENT, "{bind}");
        let empty = e.put(0, "");
        assert_eq!(e.call(262, [CWD, empty, OUT, 0x1000, 0]), 0);
        make(&mut e, "made", "here");
        assert_eq!(size(&mut e, dir, "sub/made"), 4, "{bind}");
    }
}

/// A walk with `RESOLVE_*` flags is in the covered directory too, and comes to the
/// cover by a `..` back to it alone, which is another mount.
#[test]
fn a_restricted_walk_from_a_covered_directory_is_in_it() {
    const EXDEV: i64 = -18;
    const ELOOP: i64 = -40;
    for bind in [false, true] {
        let (mut e, fd) = covered(bind);
        assert_eq!(e.two(88, "sub/name", "to"), 0);
        let by_link = format!("/proc/self/fd/{fd}/name");
        // Of each path: no flag, NO_XDEV, NO_MAGICLINKS, NO_SYMLINKS, BENEATH, IN_ROOT.
        for (path, expected) in [
            ("name", [3; 6]),
            ("./sub/name", [3; 6]),
            ("own", [0; 6]),
            ("cover", [ENOENT; 6]),
            ("to", [3, 3, 3, ELOOP, 3, 3]),
            ("sub/../name", [5, EXDEV, 5, 5, 5, 5]),
            ("../dir/name", [5, EXDEV, 5, 5, EXDEV, ENOENT]),
            ("/tmp/t/dir/name", [5, EXDEV, 5, 5, EXDEV, ENOENT]),
            (&by_link, [3, EXDEV, ELOOP, ELOOP, EXDEV, ENOENT]),
        ] {
            for dir in [CWD, fd] {
                let got = [0, 1, 2, 4, 8, 16].map(|resolve| {
                    for (at, word) in [(OUT, 0), (OUT + 8, 0), (OUT + 16, resolve)] {
                        e.m.write_u64(GuestAddr(at), word).unwrap();
                    }
                    let at = e.put(0, path);
                    let got = e.call(437, [dir, at, OUT, 24, 0]);
                    if got < 0 {
                        return got;
                    }
                    let empty = e.put(0, "");
                    assert_eq!(e.call(262, [got as u64, empty, OUT, 0x1000, 0]), 0);
                    assert_eq!(e.call(3, [got as u64, 0, 0, 0, 0]), 0);
                    e.m.read_u64(GuestAddr(OUT + 48)).unwrap() as i64
                });
                assert_eq!(got, expected, "bind {bind}, {path} from {dir}");
            }
        }
    }
}

/// With `RESOLVE_NO_XDEV` an absolute link leaves the mount even where it is not
/// left, unless the walk asked for its root before.
#[test]
fn an_absolute_link_leaves_a_walk_that_knows_no_root() {
    let mut e = Env::new();
    assert_eq!(on(&mut e, 83, "/tmp/d"), 0);
    make(&mut e, "/tmp/name", "own");
    assert_eq!(e.two(88, "/tmp/name", "/tmp/link"), 0);
    assert_eq!(e.two(88, "../link", "/tmp/d/up"), 0);
    assert_eq!(on(&mut e, 80, "/tmp"), 0);
    for (path, resolve, expected) in [
        ("link", 1, -18),
        ("./link", 1, -18),
        ("link", 0, 0),
        ("d/../link", 1, 0),
        ("d/up", 1, 0),
        ("/tmp/link", 1, 0),
    ] {
        for (at, word) in [(OUT, 0), (OUT + 8, 0), (OUT + 16, resolve)] {
            e.m.write_u64(GuestAddr(at), word).unwrap();
        }
        let at = e.put(0, path);
        let got = e.call(437, [CWD, at, OUT, 24, 0]).min(0);
        assert_eq!(got, expected, "{path} {resolve}");
    }
}
