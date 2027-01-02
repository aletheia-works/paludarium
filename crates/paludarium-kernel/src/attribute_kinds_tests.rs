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

/// An empty path from the working directory changes its times, as
/// `fchownat` its owner.
#[test]
fn an_empty_path_from_the_working_directory_is_that_directory() {
    let mut e = Env::new();
    assert_eq!(e.on(80, "/tmp/m", [0, 0]), 0);
    let times: Vec<u8> = [1u64, 5, 1_000_000_002, 6]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    e.m.write(GuestAddr(OUT), &times).unwrap();
    let empty = e.put(1, "");
    let cwd = -100i64 as u64;
    assert_eq!(e.call(280, [cwd, empty, OUT, 0x1000, 0]), 0);
    assert_eq!(e.on(4, "/tmp/m", [OUT + 0x100, 0]), 0);
    let mut mtime = [0; 16];
    e.m.read(GuestAddr(OUT + 0x100 + 88), &mut mtime).unwrap();
    assert_eq!(mtime, times[16..]);
    // Only its owner gives a time, and only one who may write sets now.
    assert_eq!(e.on(90, "/tmp/m", [0o755, 0]), 0);
    assert_eq!(e.call(105, [NOBODY.into(), 0, 0, 0, 0]), 0);
    let empty = e.put(1, "");
    assert_eq!(e.call(280, [cwd, empty, OUT, 0x1000, 0]), -1);
    assert_eq!(e.call(280, [cwd, empty, 0, 0x1000, 0]), -13);
}
/// `cwd` and `root` of a process lead to a directory whose file system has
/// attributes, though they are not reached by the link yet: none is changed.
#[test]
fn the_links_of_a_process_to_a_directory_are_not_procfs_s() {
    let mut e = Env::new();
    assert_eq!(e.on(80, "/tmp/m", [0, 0]), 0);
    let get = |e: &mut Env, path: &str, name: &str| {
        let (path, name) = (e.put(0, path), e.put(1, name));
        e.call(191, [path, name, OUT, 8, 0])
    };
    for link in ["/proc/self/cwd", "/proc/thread-self/cwd", "/proc/self/root"] {
        for (name, answer) in [
            ("user.t", -61),
            ("trusted.t", -61),
            ("user.", -22),
            ("other.t", -95),
        ] {
            assert_eq!(get(&mut e, link, name), answer, "{link} {name}");
        }
    }
    let (path, name) = (e.put(0, "/proc/self/cwd"), e.put(1, "user.t"));
    assert_eq!(e.call(188, [path, name, name, 3, 0]), -95);
    assert_eq!(get(&mut e, "/tmp/m", "user.t"), -61);
}
/// A setting's file asks the network namespace it was opened in, by its
/// link too.
#[test]
fn an_open_setting_keeps_who_may_write_it() {
    let mut e = Env::new();
    assert_eq!(e.call(272, [0x4000_0000, 0, 0, 0, 0]), 0);
    let fd = e.on(2, "/proc/sys/net/ipv4/ip_forward", [0, 0]);
    assert!(fd >= 0, "{fd}");
    let directory = e.on(2, "/proc/sys/net/ipv4", [0, 0]);
    assert!(directory >= 0, "{directory}");
    // The open files alone do not keep their network namespace.
    assert!(e.on(2, "/proc/self/ns/net", [0, 0]) >= 0);
    assert_eq!(e.call(105, [NOBODY.into(), 0, 0, 0, 0]), 0);
    // PR_SET_DUMPABLE, for its own `uid_map`.
    assert_eq!(e.call(157, [4, 1, 0, 0, 0]), 0);
    assert_eq!(e.call(272, [0x5000_0000, 0, 0, 0, 0]), 0);
    let link = format!("/proc/self/fd/{fd}");
    let (path, name) = (e.put(0, &link), e.put(1, "plain"));
    let fd = fd as u64;
    assert_eq!(e.call(190, [fd, name, name, 3, 0]), -13);
    assert_eq!(e.call(188, [path, name, name, 3, 0]), -13);
    assert_eq!(e.call(280, [fd, 0, 0, 0, 0]), -13);
    let cwd = -100i64 as u64;
    assert_eq!(e.call(280, [cwd, path, 0, 0, 0]), -13);
    // Nor is the caller its owner once it is root in its own namespace.
    let map = e.on(2, "/proc/self/uid_map", [1, 0]) as u64;
    let text = e.put(2, "0 65534 1");
    assert_eq!(e.call(1, [map, text, 9, 0, 0]), 9);
    let times: Vec<u8> = [1u64, 5, 2, 6]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    e.m.write(GuestAddr(OUT), &times).unwrap();
    let path = e.put(0, &link);
    let of_directory = e.put(1, &format!("/proc/self/fd/{directory}"));
    let directory = directory as u64;
    for [fd, path] in [[fd, 0], [cwd, path], [directory, 0], [cwd, of_directory]] {
        assert_eq!(e.call(280, [fd, path, 0, 0, 0]), -13);
        assert_eq!(e.call(280, [fd, path, OUT, 0, 0]), -1);
    }
    assert_eq!(e.call(76, [path, 0, 0, 0, 0]), -13);
}

/// Who may write a setting of `/proc/sys` does not go by capabilities, for a
/// new time and size as for an open.
#[test]
fn a_setting_asks_its_own_rule_whatever_the_capabilities() {
    let mut e = Env::new();
    assert_eq!(e.call(272, [0x4000_0000, 0, 0, 0, 0]), 0);
    let path = "/proc/sys/net/ipv4/ip_forward";
    let fd = e.on(2, path, [0, 0]);
    assert!(fd >= 0, "{fd}");
    // PR_SET_KEEPCAPS, then CAP_DAC_OVERRIDE alone.
    assert_eq!(e.call(157, [8, 1, 0, 0, 0]), 0);
    assert_eq!(e.call(105, [NOBODY.into(), 0, 0, 0, 0]), 0);
    let given: Vec<u8> = [0x2008_0522u32, 0, 2, 2, 0, 0, 0, 0]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    e.m.write(GuestAddr(OUT), &given).unwrap();
    assert_eq!(e.call(126, [OUT, OUT + 8, 0, 0, 0]), 0);
    let (name, link) = (e.put(0, path), e.put(1, &format!("/proc/self/fd/{fd}")));
    let cwd = -100i64 as u64;
    assert_eq!(e.call(280, [fd as u64, 0, 0, 0, 0]), -13);
    for path in [name, link] {
        assert_eq!(e.call(280, [cwd, path, 0, 0, 0]), -13);
        assert_eq!(e.call(76, [path, 0, 0, 0, 0]), -13);
        assert_eq!(e.call(2, [path, 1, 0, 0, 0]), -13);
    }
    // The mode of any other file lets it.
    let other = e.put(0, "/proc/uptime");
    assert_eq!(e.call(280, [cwd, other, 0, 0, 0]), 0);
}

/// Sends `body` to rtnetlink as a message of the type and flags `kind`.
fn link_message(e: &mut Env, kind: u32, body: &[u32]) {
    let netlink = e.call(41, [16, 3, 0, 0, 0]) as u64;
    let size = 16 + 4 * body.len() as u32;
    let bytes: Vec<u8> = [size, kind, 1, 0]
        .iter()
        .chain(body)
        .flat_map(|v| v.to_le_bytes())
        .collect();
    e.m.write(GuestAddr(OUT), &bytes).unwrap();
    let sent = e.call(1, [netlink, OUT, size.into(), 0, 0]);
    assert_eq!(sent, i64::from(size));
}

/// Makes a veth `va` whose other end is `vb`, and opens two of its settings
/// and their directories. Their indexes are `index` and the one after it.
fn a_veth_and_its_settings(e: &mut Env, index: u32) -> [u64; 4] {
    // RTM_NEWLINK of `va`, a veth whose other end is `vb`.
    let (va, vb) = (0x6176, 0x6276);
    let name = 3 << 16 | 7;
    #[rustfmt::skip]
    let made = [
        0, index, 0, 0, name, va, 18 << 16 | 48, 1 << 16 | 9, 0x6874_6576, 0,
        2 << 16 | 32, 1 << 16 | 28, 0, index + 1, 0, 0, name, vb,
    ];
    link_message(e, 0x0601_0010, &made);
    [
        "/proc/sys/net/ipv4/conf/va/forwarding",
        "/proc/sys/net/ipv4/neigh/va/app_solicit",
        "/proc/sys/net/ipv4/conf/va",
        "/proc/sys/net/ipv4/neigh/va",
    ]
    .map(|path| {
        let fd = e.on(2, path, [0, 0]);
        assert!(fd >= 0, "{path}: {fd}");
        fd as u64
    })
}

/// The settings of a network device go with it: who may write one is asked in
/// vain, and only its owner still sets its time.
#[test]
fn an_open_setting_of_a_removed_device_is_not_there() {
    let mut e = Env::new();
    assert_eq!(e.call(272, [0x4000_0000, 0, 0, 0, 0]), 0);
    let fds = a_veth_and_its_settings(&mut e, 1000);
    let given: Vec<u8> = [1u64, 5, 2, 6]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    // RTM_DELLINK of `va`.
    link_message(&mut e, 0x0001_0011, &[0, 1000, 0, 0]);
    let cwd = -100i64 as u64;
    for fd in fds {
        assert_eq!(e.call(280, [fd, 0, 0, 0, 0]), 0);
        let link = e.put(0, &format!("/proc/self/fd/{fd}"));
        assert_eq!(e.call(280, [cwd, link, 0, 0, 0]), 0);
        e.m.write(GuestAddr(OUT), &given).unwrap();
        assert_eq!(e.call(280, [fd, 0, OUT, 0, 0]), 0);
        assert_eq!(e.call(280, [cwd, link, OUT, 0, 0]), 0);
    }
    // None of it is of the next device of that name.
    for fd in a_veth_and_its_settings(&mut e, 1002) {
        assert_eq!(e.call(5, [fd, OUT, 0, 0, 0]), 0);
        let mut mtime = [0; 8];
        e.m.read(GuestAddr(OUT + 88), &mut mtime).unwrap();
        assert_ne!(u64::from_le_bytes(mtime), 2);
    }
    assert_eq!(e.call(105, [NOBODY.into(), 0, 0, 0, 0]), 0);
    e.m.write(GuestAddr(OUT), &given).unwrap();
    for fd in fds {
        assert_eq!(e.call(280, [fd, 0, 0, 0, 0]), -2);
        let link = e.put(0, &format!("/proc/self/fd/{fd}"));
        assert_eq!(e.call(280, [cwd, link, 0, 0, 0]), -2);
        // `truncate` asks what kind of file it is first.
        let size = if fd == fds[2] || fd == fds[3] {
            -21
        } else {
            -2
        };
        assert_eq!(e.call(76, [link, 0, 0, 0, 0]), size);
        // `faccessat2` with AT_EMPTY_PATH.
        let empty = e.put(0, "");
        assert_eq!(e.call(439, [fd, empty, 4, 0x1000, 0]), -2);
        assert_eq!(e.call(280, [fd, 0, OUT, 0, 0]), -1);
    }
}

/// `/dev`, `/dev/pts` and a terminal take a mode, an owner and a time by a
/// descriptor as by their path, and each way shows it.
#[test]
fn directories_of_devices_and_terminals_change_by_a_descriptor() {
    let mut e = Env::new();
    let master = e.on(2, "/dev/ptmx", [2, 0]) as u64;
    e.m.write(GuestAddr(OUT), &0u32.to_le_bytes()).unwrap();
    assert_eq!(e.call(16, [master, 0x4004_5431, OUT, 0, 0]), 0);
    for (path, flags, inode) in [
        ("/dev", 0, None),
        ("/dev/pts", 0, Some(1)),
        ("/dev/pts/0", 2, Some(3)),
    ] {
        let fd = e.on(2, path, [flags, 0]) as u64;
        // Inode, mode, owner, group and modification time.
        let status = |e: &mut Env, named: bool| {
            let answer = if named {
                e.on(4, path, [OUT, 0])
            } else {
                e.call(5, [fd, OUT, 0, 0, 0])
            };
            assert_eq!(answer, 0, "{path}");
            let mut b = [0; 104];
            e.m.read(GuestAddr(OUT), &mut b).unwrap();
            let long = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
            let word = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
            (
                long(8),
                word(24) & 0o7777,
                word(28),
                word(32),
                long(88),
                long(96),
            )
        };
        let first = status(&mut e, true).0;
        assert!(inode.is_none_or(|inode| inode == first), "{path}: {first}");
        for (by_name, seconds) in [(false, 7u64), (true, 9)] {
            let given: Vec<u8> = [5, 6, seconds, 8u64]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect();
            let mode = 0o700 + seconds;
            let changed = if by_name {
                let name = e.put(0, path);
                e.m.write(GuestAddr(OUT), &given).unwrap();
                [
                    e.call(90, [name, mode, 0, 0, 0]),
                    e.call(92, [name, seconds, 2, 0, 0]),
                    e.call(280, [-100i64 as u64, name, OUT, 0, 0]),
                ]
            } else {
                e.m.write(GuestAddr(OUT), &given).unwrap();
                [
                    e.call(91, [fd, mode, 0, 0, 0]),
                    e.call(93, [fd, seconds, 2, 0, 0]),
                    e.call(280, [fd, 0, OUT, 0, 0]),
                ]
            };
            assert_eq!(changed, [0; 3], "{path}");
            for named in [false, true] {
                assert_eq!(
                    status(&mut e, named),
                    (first, mode as u32, seconds as u32, 2, seconds, 8),
                    "{path}, by its name: {by_name}, shown by it: {named}"
                );
            }
        }
    }
}

/// The attributes of the kernel's own files stay with the file, whichever
/// way it is reached.
#[test]
fn the_kernels_own_files_keep_attributes() {
    let mut e = Env::new();
    let value = |e: &mut Env, by: [u64; 2], name: &str| {
        let name = e.put(6, name);
        e.call(by[0], [by[1], name, OUT, 64, 0])
    };
    for (path, spaces) in [
        ("/dev/null", &["trusted.t", "security.t"][..]),
        ("/dev/full", &["trusted.t"]),
        ("/dev/ptmx", &["trusted.t"]),
        ("/dev", &["user.t", "trusted.t", "security.t"]),
        ("/sys", &["trusted.t", "security.t"]),
        ("/sys/devices/system/cpu/online", &["trusted.t"]),
    ] {
        let fd = e.on(2, path, [0, 0]) as u64;
        for name in spaces {
            let (n, v) = (e.put(6, name), e.put(7, "abc"));
            assert_eq!(value(&mut e, [193, fd], name), -61, "{path} {name}");
            assert_eq!(e.call(190, [fd, n, v, 3, 0]), 0, "{path} {name}");
            let by_path = e.put(0, path);
            assert_eq!(value(&mut e, [191, by_path], name), 3, "{path} {name}");
            assert_eq!(value(&mut e, [193, fd], name), 3, "{path} {name}");
            assert_eq!(e.call(197, [by_path, n, 0, 0, 0]), 0, "{path} {name}");
            assert_eq!(value(&mut e, [193, fd], name), -61, "{path} {name}");
        }
    }
    // `/sys` gives a `user.*` name as missing, but takes none.
    let fd = e.on(2, "/sys", [0, 0]) as u64;
    let (n, v) = (e.put(6, "user.t"), e.put(7, "abc"));
    assert_eq!(value(&mut e, [193, fd], "user.t"), -61);
    for flags in [0, 1, 2] {
        assert_eq!(e.call(190, [fd, n, v, 3, flags]), -95);
    }
    assert_eq!(e.call(199, [fd, n, 0, 0, 0]), -95);
    // A FIFO's open end has those of its node.
    assert_eq!(e.on(133, "/tmp/m/fifo", [0o010_600, 0]), 0);
    let fd = e.on(2, "/tmp/m/fifo", [2, 0]) as u64;
    let (n, v) = (e.put(6, "trusted.t"), e.put(7, "abc"));
    assert_eq!(e.call(190, [fd, n, v, 3, 0]), 0);
    let by_path = e.put(0, "/tmp/m/fifo");
    assert_eq!(value(&mut e, [191, by_path], "trusted.t"), 3);
}

/// Those of a process stay with the process: each of its pidfds shows them, an
/// `O_PATH` one by its link too, also once it has been reaped, and a pidfd of
/// another process has none of them.
#[test]
fn a_process_keeps_the_attributes_of_its_pidfds() {
    let mut e = Env::new();
    let child = e.call(57, [0; 5]) as u64;
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let mut other = Env { k, t, m };
    let pidfd = |e: &mut Env, pid: u64| e.call(434, [pid, 0, 0, 0, 0]) as u64;
    let own = e.call(39, [0; 5]) as u64;
    let (one, two, mine) = (
        pidfd(&mut e, child),
        pidfd(&mut e, child),
        pidfd(&mut e, own),
    );
    let link = e.put(0, &format!("/proc/self/fd/{one}"));
    let path_only = e.call(2, [link, 0o10_000_000, 0, 0, 0]);
    assert!(path_only >= 0, "{path_only}");
    let (name, value) = (e.put(6, "trusted.t"), e.put(7, "abc"));
    let shown = |e: &mut Env, fd: u64| e.call(193, [fd, name, OUT, 64, 0]);
    // Linux master's answer for a process never given one: 7.0 gives 0.
    let link = e.put(0, &format!("/proc/self/fd/{path_only}"));
    assert_eq!(shown(&mut e, one), -61);
    assert_eq!(e.call(191, [link, name, OUT, 64, 0]), -61);
    assert_eq!(e.call(190, [one, name, value, 3, 0]), 0);
    for reaped in [false, true] {
        if reaped {
            other.k.finish_thread(&mut other.t, &other.m);
            other.k.complete_process(crate::ExitStatus::Exited(0));
            // WNOHANG: a child that has not ended fails here, not waits.
            assert_eq!(e.call(61, [child, 0, 1, 0, 0]), child as i64);
        }
        assert_eq!(shown(&mut e, one), 3, "reaped: {reaped}");
        assert_eq!(shown(&mut e, two), 3, "reaped: {reaped}");
        assert_eq!(shown(&mut e, mine), -61, "reaped: {reaped}");
        let link = e.put(0, &format!("/proc/self/fd/{path_only}"));
        assert_eq!(e.call(191, [link, name, OUT, 64, 0]), 3, "reaped: {reaped}");
        assert_eq!(
            e.call(188, [link, name, value, 3, 0]),
            0,
            "reaped: {reaped}"
        );
        // The descriptor itself takes no such call.
        assert_eq!(shown(&mut e, path_only as u64), -9);
    }
}

/// `/dev`, `/dev/pts` and a terminal take a mode, an owner and a time by an
/// `O_PATH` descriptor and an empty path too.
#[test]
fn directories_of_devices_change_by_an_empty_path() {
    let mut e = Env::new();
    let master = e.on(2, "/dev/ptmx", [2, 0]) as u64;
    e.m.write(GuestAddr(OUT), &0u32.to_le_bytes()).unwrap();
    assert_eq!(e.call(16, [master, 0x4004_5431, OUT, 0, 0]), 0);
    for path in [
        "/dev",
        "/dev/pts",
        "/dev/null",
        "/dev/ptmx",
        "/dev/tty",
        "/dev/pts/0",
    ] {
        let fd = e.on(2, path, [0o10_000_000, 0]) as u64;
        let given: Vec<u8> = [5u64, 6, 7, 8]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        e.m.write(GuestAddr(OUT), &given).unwrap();
        let empty = e.put(0, "");
        let changed = [
            e.call(452, [fd, empty, 0o711, 0x1000, 0]),
            e.call(260, [fd, empty, 1, 2, 0x1000]),
            e.call(280, [fd, empty, OUT, 0x1000, 0]),
        ];
        assert_eq!(changed, [0; 3], "{path}");
        for named in [true, false] {
            let answer = if named {
                e.on(4, path, [OUT, 0])
            } else {
                e.call(5, [fd, OUT, 0, 0, 0])
            };
            assert_eq!(answer, 0, "{path}");
            let mut b = [0; 104];
            e.m.read(GuestAddr(OUT), &mut b).unwrap();
            let word = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
            assert_eq!(
                [word(24) & 0o7777, word(28), word(32), word(88)],
                [0o711, 1, 2, 7],
                "{path}, by its name: {named}"
            );
        }
    }
}

/// A change of owner takes the file capabilities of an open FIFO, which its
/// node has. `write` and `pwrite64` of a file of `/sys` leave them, and
/// a truncation takes them, with the memory they counted for.
#[test]
fn file_capabilities_go_with_a_change_of_owner_or_size() {
    let mut e = Env::new();
    let meter = std::sync::Arc::new(paludarium_mmu::MemoryMeter::new(1 << 30));
    e.k.count_sockets(std::sync::Arc::clone(&meter));
    let all_free = || {
        let free = meter.take(1 << 30);
        if free {
            meter.give(1 << 30);
        }
        free
    };
    let gives = |e: &mut Env, fd: u64| {
        let value: Vec<u8> = [0x0200_0000u32, 1, 0, 0, 0]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        e.m.write(GuestAddr(OUT), &value).unwrap();
        let name = e.put(6, "security.capability");
        assert_eq!(e.call(190, [fd, name, OUT, 20, 0]), 0);
    };
    let has = |e: &mut Env, fd: u64| {
        let name = e.put(6, "security.capability");
        e.call(193, [fd, name, OUT, 64, 0])
    };
    assert_eq!(e.on(133, "/tmp/m/fifo", [0o010_600, 0]), 0);
    let fifo = e.on(2, "/tmp/m/fifo", [2, 0]) as u64;
    gives(&mut e, fifo);
    assert_eq!(e.call(93, [fifo, 0, 0, 0, 0]), 0);
    assert_eq!(has(&mut e, fifo), -61);
    let path = "/sys/kernel/time/aux_clocks/0/aux_clock_enable";
    let file = e.on(2, path, [1, 0]) as u64;
    let text = e.put(7, "0");
    for call in [1, 18] {
        gives(&mut e, file);
        assert_eq!(e.call(call, [file, text, 1, 0, 0]), 1);
        assert_eq!(has(&mut e, file), 20, "call {call}");
    }
    for by_name in [true, false] {
        gives(&mut e, file);
        let cut = if by_name {
            e.on(76, path, [0, 0])
        } else {
            e.call(77, [file, 0, 0, 0, 0])
        };
        assert_eq!(cut, 0);
        assert_eq!(has(&mut e, file), -61, "by its name: {by_name}");
    }
    gives(&mut e, file);
    // Another attribute keeps the count of the file.
    let (name, value) = (e.put(6, "trusted.t"), e.put(7, "abc"));
    assert_eq!(e.call(190, [file, name, value, 3, 0]), 0);
    assert!(e.on(2, path, [0o1001, 0]) >= 0);
    assert_eq!(has(&mut e, file), -61);
    // 128 bytes besides the name and the value.
    assert!(!all_free());
    assert!(meter.take((1 << 30) - 140));
    meter.give((1 << 30) - 140);
    let name = e.put(6, "trusted.t");
    assert_eq!(e.call(199, [file, name, 0, 0, 0]), 0);
    assert!(all_free());
}

/// The slave of an open `O_PATH` descriptor keeps what was changed after its
/// terminal has gone, and takes more; its number is free all the same.
#[test]
fn a_descriptor_of_a_slave_keeps_its_inode() {
    let mut e = Env::new();
    let master = e.on(2, "/dev/ptmx", [2, 0]) as u64;
    e.m.write(GuestAddr(OUT), &0u32.to_le_bytes()).unwrap();
    assert_eq!(e.call(16, [master, 0x4004_5431, OUT, 0, 0]), 0);
    let fd = e.on(2, "/dev/pts/0", [0o10_000_000, 0]) as u64;
    let chmod = |e: &mut Env, mode| {
        let empty = e.put(0, "");
        e.call(452, [fd, empty, mode, 0x1000, 0])
    };
    let mode = |e: &mut Env| {
        assert_eq!(e.call(5, [fd, OUT, 0, 0, 0]), 0);
        let mut b = [0; 12];
        e.m.read(GuestAddr(OUT + 16), &mut b).unwrap();
        // No name is left of it.
        assert_eq!(b[..8], [0; 8]);
        u32::from_le_bytes(b[8..].try_into().unwrap())
    };
    assert_eq!(chmod(&mut e, 0o600), 0);
    assert_eq!(e.call(3, [master, 0, 0, 0, 0]), 0);
    assert_eq!(mode(&mut e), 0o020_600);
    // The next terminal takes the number, and is another.
    let next = e.on(2, "/dev/ptmx", [2, 0]) as u64;
    assert_eq!(e.call(16, [next, 0x8004_5430, OUT, 0, 0]), 0);
    let mut number = [1; 4];
    e.m.read(GuestAddr(OUT), &mut number).unwrap();
    assert_eq!(number, [0; 4]);
    assert_eq!(chmod(&mut e, 0o640), 0);
    assert_eq!(mode(&mut e), 0o020_640);
    assert_eq!(e.on(4, "/dev/pts/0", [OUT, 0]), 0);
    let mut b = [0; 4];
    e.m.read(GuestAddr(OUT + 24), &mut b).unwrap();
    assert_eq!(u32::from_le_bytes(b), 0o020_620);
}

/// A socket has the names and the limits of a socket through the link of an
/// `O_PATH` descriptor of it too.
#[test]
fn a_socket_by_the_link_of_an_o_path_descriptor_is_one() {
    let mut e = Env::new();
    let socket = e.call(41, [1, 1, 0, 0, 0]) as u64;
    let link = e.put(0, &format!("/proc/self/fd/{socket}"));
    let fd = e.call(2, [link, 0o10_000_000, 0, 0, 0]);
    assert!(fd >= 0, "{fd}");
    let link = e.put(0, &format!("/proc/self/fd/{fd}"));
    let value = e.put(7, "abc");
    let trusted = e.put(6, "trusted.t");
    assert_eq!(e.call(188, [link, trusted, value, 3, 0]), -95);
    for n in 0..129 {
        let name = e.put(6, &format!("user.{n}"));
        let set = e.call(188, [link, name, value, 3, 0]);
        assert_eq!(set, if n < 128 { 0 } else { -28 }, "{n}");
    }
}

/// An open file of `/proc/sysvipc` keeps the IPC namespace of an open setting
/// as attached shared memory does, and `listns` leaves out one that only
/// either keeps.
#[test]
fn an_open_table_keeps_the_namespace_of_an_open_setting() {
    const NEWIPC: u64 = 0x0800_0000;
    let mut e = Env::new();
    let listed = |e: &mut Env| {
        // `struct ns_id_req`: its size, none before, IPC namespaces.
        let words = [32u64, 0, NEWIPC, 0];
        let request: Vec<u8> = words.iter().flat_map(|v| v.to_le_bytes()).collect();
        e.m.write(GuestAddr(OUT), &request).unwrap();
        e.call(470, [OUT, OUT + 64, 16, 0, 0])
    };
    let before = listed(&mut e);
    assert!(before >= 1, "{before}");
    // An `O_PATH` one keeps nothing.
    for table in ["shm", "msg", "sem"] {
        assert_eq!(e.call(272, [NEWIPC, 0, 0, 0, 0]), 0);
        let table = format!("/proc/sysvipc/{table}");
        let table = e.on(2, &table, [0o10_000_000, 0]) as u64;
        let setting = e.on(2, "/proc/sys/kernel/shmmax", [2, 0]) as u64;
        assert_eq!(e.call(272, [NEWIPC, 0, 0, 0, 0]), 0);
        assert_eq!(e.call(17, [setting, OUT, 32, 0, 0]), -2);
        assert_eq!(e.call(3, [table, 0, 0, 0, 0]), 0);
    }
    // Attached memory.
    assert_eq!(e.call(272, [NEWIPC, 0, 0, 0, 0]), 0);
    let id = e.call(29, [0, 4096, 0o600, 0, 0]) as u64;
    assert!(e.call(30, [id, 0, 0, 0, 0]) > 0);
    assert_eq!(e.call(272, [NEWIPC, 0, 0, 0, 0]), 0);
    assert_eq!(listed(&mut e), before + 1);
    for table in ["shm", "msg", "sem"] {
        assert_eq!(e.call(272, [NEWIPC, 0, 0, 0, 0]), 0);
        assert_eq!(listed(&mut e), before + 1);
        let table = e.on(2, &format!("/proc/sysvipc/{table}"), [0, 0]) as u64;
        let setting = e.on(2, "/proc/sys/kernel/shmmax", [2, 0]) as u64;
        assert_eq!(e.call(272, [NEWIPC, 0, 0, 0, 0]), 0);
        // The caller's own alone.
        assert_eq!(listed(&mut e), before + 1);
        assert!(e.call(17, [setting, OUT, 32, 0, 0]) > 0);
        assert_eq!(e.call(3, [table, 0, 0, 0, 0]), 0);
        assert_eq!(e.call(17, [setting, OUT, 32, 0, 0]), -2);
    }
}

/// An open `*_next_id` setting asks for a capability over the user namespace
/// that owns its IPC namespace, not over the first one, also once only an open
/// table keeps that: the write of root in either is taken, and one by a user
/// without any capability is refused.
#[test]
fn a_kept_setting_refuses_who_has_no_capability_over_its_owner() {
    const NEWUSER: u64 = 0x1000_0000;
    const NEWIPC: u64 = 0x0800_0000;
    let mut e = Env::new();
    let own = e.on(2, "/proc/self/ns/ipc", [0, 0]) as u64;
    let child = e.call(57, [0; 5]) as u64;
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let mut other = Env { k, t, m };
    let first = other.on(2, "/proc/sys/kernel/shm_next_id", [2, 0]) as u64;
    assert_eq!(other.call(272, [NEWUSER | NEWIPC, 0, 0, 0, 0]), 0);
    // Capable in its own user namespace alone.
    let nested = other.on(2, "/proc/sys/kernel/shm_next_id", [2, 0]) as u64;
    let text = other.put(7, "8192");
    assert_eq!(other.call(1, [nested, text, 4, 0, 0]), 4);
    assert_eq!(other.call(1, [first, text, 4, 0, 0]), -1);
    let pidfd = e.call(434, [child, 0, 0, 0, 0]) as u64;
    assert_eq!(e.call(308, [pidfd, NEWIPC, 0, 0, 0]), 0);
    let table = e.on(2, "/proc/sysvipc/msg", [0, 0]) as u64;
    let setting = e.on(2, "/proc/sys/kernel/shm_next_id", [2, 0]) as u64;
    assert_eq!(e.call(308, [own, NEWIPC, 0, 0, 0]), 0);
    other.k.finish_thread(&mut other.t, &other.m);
    other.k.complete_process(crate::ExitStatus::Exited(0));
    // WNOHANG.
    assert_eq!(e.call(61, [child, 0, 1, 0, 0]), child as i64);
    drop(other);
    assert_eq!(e.call(3, [pidfd, 0, 0, 0, 0]), 0);
    let text = e.put(7, "8192");
    assert_eq!(e.call(1, [setting, text, 4, 0, 0]), 4);
    assert_eq!(e.call(117, [1000, 1000, 1000, 0, 0]), 0);
    assert_eq!(e.call(1, [setting, text, 4, 0, 0]), -1);
    assert_eq!(e.call(3, [table, 0, 0, 0, 0]), 0);
    assert_eq!(e.call(1, [setting, text, 4, 0, 0]), -2);
}

/// A segment of shared memory that is attached keeps the IPC namespace of an
/// open setting, which goes once it is detached.
#[test]
fn attached_shared_memory_keeps_the_namespace_of_an_open_setting() {
    const NEWIPC: u64 = 0x0800_0000;
    let mut e = Env::new();
    assert_eq!(e.call(272, [NEWIPC, 0, 0, 0, 0]), 0);
    let id = e.call(29, [0, 4096, 0o600, 0, 0]) as u64;
    let at = e.call(30, [id, 0, 0, 0, 0]);
    assert!(at > 0, "{at}");
    let paths = ["/proc/sys/kernel/shmmax", "/proc/sys/fs/mqueue/msg_max"];
    let fds = paths.map(|path| e.on(2, path, [2, 0]) as u64);
    assert_eq!(e.call(272, [NEWIPC, 0, 0, 0, 0]), 0);
    for detached in [false, true] {
        if detached {
            assert_eq!(e.call(67, [at as u64, 0, 0, 0, 0]), 0);
        }
        for (fd, path) in fds.into_iter().zip(paths) {
            let read = e.call(17, [fd, OUT, 32, 0, 0]);
            assert_eq!(read == -2, detached, "{path}: {read}");
            let text = e.put(7, "8192");
            let written = e.call(1, [fd, text, 4, 0, 0]);
            assert_eq!(written, if detached { -2 } else { 4 }, "{path}");
        }
    }
}

/// An open setting or directory of a device that lives on is of the network
/// namespace it was opened in, wherever the caller is by now.
#[test]
fn an_open_setting_is_there_from_another_network_namespace() {
    let mut e = Env::new();
    assert_eq!(e.call(272, [0x4000_0000, 0, 0, 0, 0]), 0);
    let fds = a_veth_and_its_settings(&mut e, 1000);
    // Its namespace lives on with this.
    assert!(e.on(2, "/proc/self/ns/net", [0, 0]) >= 0);
    assert_eq!(e.call(272, [0x4000_0000, 0, 0, 0, 0]), 0);
    assert_eq!(e.on(2, "/proc/sys/net/ipv4/conf/va", [0, 0]), -2);
    let given: Vec<u8> = [1u64, 5, 2, 6]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let cwd = -100i64 as u64;
    for who in [0, NOBODY] {
        assert_eq!(e.call(105, [who.into(), 0, 0, 0, 0]), 0);
        for fd in fds {
            let (empty, name) = (e.put(0, ""), e.put(1, "user.t"));
            let link = e.put(2, &format!("/proc/self/fd/{fd}"));
            // `faccessat2` with AT_EMPTY_PATH.
            for (mode, answer) in [(0, 0), (4, 0), (2, -13)] {
                if who != 0 || fd == fds[2] || fd == fds[3] {
                    assert_eq!(e.call(439, [fd, empty, mode, 0x1000, 0]), answer);
                    assert_eq!(e.call(21, [link, mode, 0, 0, 0]), answer);
                }
            }
            assert_eq!(e.call(193, [fd, name, 0, 0, 0]), -95);
            assert_eq!(e.call(191, [link, name, 0, 0, 0]), -95);
            let now = if who == 0 { 0 } else { -13 };
            assert_eq!(e.call(280, [fd, 0, 0, 0, 0]), now);
            assert_eq!(e.call(280, [cwd, link, 0, 0, 0]), now);
            let size = match fds.iter().position(|&n| n == fd) {
                Some(0 | 1) => now,
                _ => -21,
            };
            assert_eq!(e.call(76, [link, 0, 0, 0, 0]), size);
            e.m.write(GuestAddr(OUT), &given).unwrap();
            let set = if who == 0 { 0 } else { -1 };
            assert_eq!(e.call(280, [fd, 0, OUT, 0, 0]), set);
            assert_eq!(e.call(5, [fd, OUT, 0, 0, 0]), 0);
            let mut mtime = [0; 8];
            e.m.read(GuestAddr(OUT + 88), &mut mtime).unwrap();
            assert_eq!(u64::from_le_bytes(mtime), 2);
        }
    }
}

/// The directories in `/proc/sys/net` go with the network namespace they were
/// opened in once nothing keeps it, but not `/proc/sys/net` itself.
#[test]
fn a_directory_of_an_ended_network_namespace_is_not_there() {
    let mut e = Env::new();
    assert_eq!(e.call(272, [0x4000_0000, 0, 0, 0, 0]), 0);
    let mut opened = |path| {
        let fd = e.on(2, path, [0, 0]);
        assert!(fd >= 0, "{path}: {fd}");
        fd as u64
    };
    let (net, ipv4) = (opened("/proc/sys/net"), opened("/proc/sys/net/ipv4"));
    assert_eq!(e.call(272, [0x4000_0000, 0, 0, 0, 0]), 0);
    let given: Vec<u8> = [1u64, 5, 2, 6]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    for who in [0, NOBODY] {
        assert_eq!(e.call(105, [who.into(), 0, 0, 0, 0]), 0);
        let empty = e.put(0, "");
        let mut asked = |fd| [0, 4].map(|mode| e.call(439, [fd, empty, mode, 0x1000, 0]));
        assert_eq!(asked(net), [0, 0]);
        assert_eq!(asked(ipv4), [-2, -2]);
        let now = if who == 0 { [0, 0] } else { [-13, -2] };
        assert_eq!([net, ipv4].map(|fd| e.call(280, [fd, 0, 0, 0, 0])), now);
        e.m.write(GuestAddr(OUT), &given).unwrap();
        let set = if who == 0 { 0 } else { -1 };
        assert_eq!(e.call(280, [net, 0, OUT, 0, 0]), set);
        assert_eq!(e.call(5, [net, OUT, 0, 0, 0]), 0);
        let mut mtime = [0; 8];
        e.m.read(GuestAddr(OUT + 88), &mut mtime).unwrap();
        assert_eq!(u64::from_le_bytes(mtime), 2);
    }
}

/// Which calls change the modification time of a file that is in memory
/// (`shmem_setattr`, `shmem_fallocate`), and that of its directory.
#[test]
fn a_call_that_leaves_the_size_changes_the_time_as_on_tmpfs() {
    let mut e = Env::new();
    assert_eq!(e.on(83, "/tmp/d", [0o755, 0]), 0);
    let file = e.on(2, "/tmp/d/f", [0o102, 0o644]) as u64;
    let mut changed = |call: u64, rest: [u64; 3]| {
        let given: Vec<u8> = [1u64, 5, 2, 6]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        for name in ["/tmp/d", "/tmp/d/f"] {
            let name = e.put(0, name);
            e.m.write(GuestAddr(OUT), &given).unwrap();
            assert_eq!(e.call(280, [-100i64 as u64, name, OUT, 0, 0]), 0);
        }
        let name = e.put(0, "/tmp/d/f");
        let other = e.put(1, "/tmp/d/g");
        let result = match call {
            76 => e.call(76, [name, rest[0], 0, 0, 0]),
            86 => e.call(86, [name, other, 0, 0, 0]),
            _ => e.call(call, [file, rest[0], rest[1], rest[2], 0]),
        };
        assert_eq!(result, 0, "call {call}");
        ["/tmp/d", "/tmp/d/f"].map(|name| {
            assert_eq!(e.on(4, name, [OUT, 0]), 0);
            let mut mtime = [0; 8];
            e.m.read(GuestAddr(OUT + 88), &mut mtime).unwrap();
            u64::from_le_bytes(mtime) != 2
        })
    };
    let (of_file, of_directory, neither) = ([false, true], [true, false], [false; 2]);
    assert_eq!(changed(77, [0; 3]), of_file);
    assert_eq!(changed(76, [0; 3]), neither);
    assert_eq!(changed(76, [100, 0, 0]), of_file);
    assert_eq!(changed(76, [100, 0, 0]), neither);
    for mode in [0, 1, 0, 3] {
        assert_eq!(changed(285, [mode, 0, 50]), of_file, "mode {mode}");
    }
    assert_eq!(changed(285, [0, 0, 50]), of_file);
    assert_eq!(changed(76, [100, 0, 0]), of_file);
    assert_eq!(changed(86, [0; 3]), of_directory);
}
