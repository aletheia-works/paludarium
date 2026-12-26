//! Which attributes a descriptor's file takes, by the kind of file it is and
//! by who asks: every pair of `attribute_kinds.txt`, whose answers are Linux
//! 7.4's.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

/// A line for each caller and kind of file. A name of [`NAMES`] has the
/// answers of `fgetxattr`, `fremovexattr` and `fsetxattr`; the last column
/// those of `fchmod` to the mode it has, of `fchown` to no one, to the owner
/// it has and to another, and of `futimens` to now and to a time.
const ANSWERS: &str = include_str!("attribute_kinds.txt");
const NAMES: [&str; 10] = [
    "user.t",
    "trusted.t",
    "security.t",
    "system.t",
    "other.t",
    "plain",
    "user.",
    "trusted.",
    "security.",
    "system.",
];
const OUT: u64 = 0x60_4000;
const NOBODY: u32 = 65534;

/// A descriptor of `kind`, made by the caller.
fn descriptor(e: &mut Env, kind: &str) -> u64 {
    let word = |e: &Env, at: u64, value: u32| {
        e.m.write(GuestAddr(OUT + at), &value.to_le_bytes())
            .unwrap();
    };
    let fd = match kind {
        "file" => e.on(2, "/tmp/m/f", [2, 0]),
        "proc" => e.on(2, "/proc", [0, 0]),
        "proc file" => e.on(2, "/proc/uptime", [0, 0]),
        "sysctl" => e.on(2, "/proc/sys/kernel/ostype", [0, 0]),
        "task fd" => e.on(2, "/proc/self/fd", [0, 0]),
        "namespace" => e.on(2, "/proc/self/ns/uts", [0, 0]),
        "pts" => e.on(2, "/dev/pts", [0, 0]),
        "queue" => {
            for (at, value) in [(0, 0), (8, 1), (16, 8), (24, 0)] {
                word(e, at, value);
                word(e, at + 4, 0);
            }
            let name = e.put(0, "attributes");
            let fd = e.call(240, [name, 0o102, 0o644, OUT, 0]);
            assert_eq!(e.on(241, "attributes", [0, 0]), 0);
            fd
        }
        "pipe" | "socket" => {
            let made = if kind == "pipe" {
                e.call(293, [OUT, 0, 0, 0, 0])
            } else {
                e.call(53, [1, 1, 0, OUT, 0])
            };
            assert_eq!(made, 0, "{kind}");
            let mut fd = [0; 4];
            e.m.read(GuestAddr(OUT), &mut fd).unwrap();
            i64::from(u32::from_le_bytes(fd))
        }
        "memfd" => e.on(319, "attributes", [0, 0]),
        "huge memfd" => e.on(319, "attributes", [4, 0]),
        "eventfd" => e.call(290, [0; 5]),
        "epoll" => e.call(291, [0; 5]),
        "timerfd" => e.call(283, [1, 0, 0, 0, 0]),
        "inotify" => e.call(294, [0; 5]),
        "pidfd" => e.call(434, [1, 0, 0, 0, 0]),
        "signalfd" => {
            word(e, 0, 1 << 9);
            word(e, 4, 0);
            e.call(289, [u64::MAX, OUT, 8, 0, 0])
        }
        "io_uring" => {
            e.m.write(GuestAddr(OUT), &[0; 120]).unwrap();
            e.call(425, [1, OUT, 0, 0, 0])
        }
        "fanotify" => e.call(300, [0; 5]),
        "userfaultfd" => e.call(323, [1, 0, 0, 0, 0]),
        "secret" => e.call(447, [0; 5]),
        "fscontext" => e.on(430, "tmpfs", [0, 0]),
        _ => panic!("no {kind}"),
    };
    assert!(fd >= 0, "{kind}: {fd}");
    fd as u64
}

/// The answers, in the form of [`ANSWERS`].
fn answers(e: &mut Env, fd: u64) -> String {
    let mut line = String::new();
    for name in NAMES {
        let (name, value) = (e.put(6, name), e.put(7, "abc"));
        let got = e.call(193, [fd, name, OUT, 64, 0]);
        let dropped = e.call(199, [fd, name, 0, 0, 0]);
        let set = e.call(190, [fd, name, value, 3, 0]);
        if set == 0 {
            assert_eq!(e.call(199, [fd, name, 0, 0, 0]), 0);
        }
        line += &format!("{got}/{dropped}/{set} ");
    }
    assert_eq!(e.call(5, [fd, OUT, 0, 0, 0]), 0);
    let mut status = [0; 12];
    e.m.read(GuestAddr(OUT + 24), &mut status).unwrap();
    let word = |at: usize| u32::from_le_bytes(status[at..at + 4].try_into().unwrap());
    let (mode, uid, gid) = (word(0) & 0o7777, word(4), word(8));
    let none = u64::from(u32::MAX);
    let mut change = |n, a: [u64; 4]| e.call(n, [a[0], a[1], a[2], a[3], 0]);
    let mode = change(91, [fd, mode.into(), 0, 0]);
    let nothing = change(93, [fd, none, none, 0]);
    let same = change(93, [fd, uid.into(), gid.into(), 0]);
    let other = change(93, [fd, 1, 2, 0]);
    if other == 0 {
        assert_eq!(change(93, [fd, uid.into(), gid.into(), 0]), 0);
    }
    let now = change(280, [fd, 0, 0, 0]);
    let given: Vec<u8> = [5u64, 6, 7, 8]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    e.m.write(GuestAddr(OUT), &given).unwrap();
    let given = e.call(280, [fd, 0, OUT, 0, 0]);
    line + &format!("{mode}/{nothing}/{same}/{other}/{now}/{given}")
}

#[test]
fn every_kind_of_file_answers_as_linux_does() {
    let mut wrong = Vec::new();
    for line in ANSWERS.lines().filter(|line| !line.starts_with('#')) {
        let (who, rest) = line.split_once(": ").unwrap();
        let (kind, expected) = rest.split_once(": ").unwrap();
        let mut e = Env::new();
        if who == "nobody" {
            assert_eq!(e.on(90, "/tmp/m/f", [0o666, 0]), 0);
            // By the calls, after which its own `/proc` files are root's.
            let nobody = u64::from(NOBODY);
            for call in [119, 117] {
                assert_eq!(e.call(call, [nobody, nobody, nobody, 0, 0]), 0);
            }
        }
        let fd = descriptor(&mut e, kind);
        let got = answers(&mut e, fd);
        if got != expected {
            wrong.push(format!("{who}: {kind}:\n  Linux {expected}\n  here  {got}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A queue's file has no attributes by its path either.
#[test]
fn a_queue_has_no_attributes_by_its_path() {
    let mut e = Env::new();
    let fd = descriptor(&mut e, "queue");
    for (at, value) in [(0, 0), (8, 1), (16, 8), (24, 0)] {
        e.m.write(GuestAddr(OUT + at), &u64::to_le_bytes(value))
            .unwrap();
    }
    let name = e.put(0, "named");
    assert!(e.call(240, [name, 0o102, 0o644, OUT, 0]) > 0);
    for name in ["user.t", "trusted.t"] {
        let (name, value) = (e.put(6, name), e.put(7, "abc"));
        assert_eq!(e.call(193, [fd, name, OUT, 64, 0]), -95);
        for path in ["/dev/mqueue/named", "/dev/mqueue"] {
            let path = e.put(5, path);
            assert_eq!(e.call(191, [path, name, OUT, 64, 0]), -95);
            assert_eq!(e.call(197, [path, name, 0, 0, 0]), -95);
            assert_eq!(e.call(188, [path, name, value, 3, 0]), -95);
        }
    }
}

/// `futimens` tells of a descriptor it cannot use before a time that is none.
#[test]
fn a_descriptor_that_is_not_open_comes_before_a_time_that_is_none() {
    let mut e = Env::new();
    let fd = e.on(2, "/tmp/m/f", [0, 0]) as u64;
    let named = e.on(2, "/tmp/m/f", [0o10_000_000, 0]) as u64;
    let bad: Vec<u8> = [0u64, 1_000_000_000, 0, 0]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    e.m.write(GuestAddr(OUT), &bad).unwrap();
    for (fd, answer) in [(fd, -22), (named, -9), (99, -9)] {
        assert_eq!(e.call(280, [fd, 0, OUT, 0, 0]), answer);
    }
    // By a path too: after its flags and a file that is not there.
    let link = format!("/proc/self/fd/{fd}");
    for (path, flags, answer) in [
        ("/tmp/m/f", 0, -22),
        ("/tmp/m/absent", 0, -2),
        ("/tmp/m/absent", 0x100, -2),
        ("/tmp/m/absent", 1, -22),
        ("/tmp/m/f/x", 0, -20),
        ("/proc/uptime", 0, -22),
        ("/proc/absent", 0, -2),
        ("/dev/null", 0, -22),
        (&link, 0, -22),
        (&link, 0x100, -22),
        ("/proc/self/fd/99", 0, -2),
        ("", 0, -2),
        ("", 0x1000, -22),
    ] {
        let at = e.put(1, path);
        e.m.write(GuestAddr(OUT), &bad).unwrap();
        let got = e.call(280, [-100i64 as u64, at, OUT, flags, 0]);
        assert_eq!(got, answer, "{path} {flags:#x}");
    }
}
