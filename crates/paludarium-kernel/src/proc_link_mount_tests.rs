//! A change of one of the kernel's own files by a link of `/proc/<pid>/fd`:
//! the mount it was opened on says whether it may be changed.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const OUT: u64 = 0x60_4000;

const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const MKDIR: u64 = 83;
const MOUNT: u64 = 165;
const MS_BIND: u64 = 4096;
const FDCWD: u64 = -100_i64 as u64;

/// Each change of the file at `path`: chmod, chown, a new time, truncate,
/// setxattr, removexattr, an open to write, `access` to write, and an open to
/// read that empties.
fn changes(e: &mut Env, path: &str) -> [i64; 9] {
    let (name, value) = (e.put(6, "trusted.t"), e.put(7, "v"));
    let at = e.put(0, path);
    let answers = [
        e.call(90, [at, 0o644, 0, 0, 0]),
        e.call(92, [at, 0, 0, 0, 0]),
        e.call(280, [FDCWD, at, 0, 0, 0]),
        e.call(76, [at, 0, 0, 0, 0]),
        e.call(188, [at, name, value, 1, 0]),
        e.call(197, [at, name, 0, 0, 0]),
        e.call(OPEN, [at, 1, 0, 0, 0]),
        e.call(21, [at, 2, 0, 0, 0]),
        e.call(OPEN, [at, 0o1000, 0, 0, 0]),
    ];
    for open in [answers[6], answers[8]] {
        if open >= 0 {
            e.call(CLOSE, [open as u64, 0, 0, 0, 0]);
        }
    }
    answers.map(|answer| answer.min(0))
}

/// Mounts the file system `kind` on `/tmp/r`, over what is there.
fn mount(e: &mut Env, kind: &str, read_only: bool) {
    // By way of another place, as one is not mounted twice in a row at one.
    let from = e.put(3, "/tmp/s");
    e.on(MKDIR, "/tmp/s", [0o755, 0]);
    let name = e.put(4, if kind == "devpts" { "/dev/pts" } else { kind });
    // No other devpts is mounted here.
    let flags = if kind == "devpts" { MS_BIND } else { 0 };
    assert_eq!(e.call(MOUNT, [name, from, name, flags, 0]), 0, "{kind}");
    let at = e.put(5, "/tmp/r");
    assert_eq!(e.call(MOUNT, [from, at, 0, MS_BIND, 0]), 0, "{kind}");
    // MNT_DETACH.
    assert_eq!(e.call(166, [from, 2, 0, 0, 0]), 0, "{kind}");
    // MS_REMOUNT | MS_BIND, of this mount alone.
    let flags = 0x1020 | u64::from(read_only);
    assert_eq!(e.call(MOUNT, [0, at, 0, flags, 0]), 0, "{kind}");
}

/// What the link of the caller's descriptor and that of another process's give
/// is what the path gave, also once another mount shows the path. sysfs is a
/// file system of names here, which finds a file by its name and inode, so
/// that a mount over it is asked by some calls.
#[test]
fn a_link_of_a_descriptor_asks_the_mount_it_was_opened_on() {
    let mut differ = Vec::new();
    for (kind, file) in [
        ("proc", ""),
        ("proc", "version"),
        ("proc", "sys/kernel/threads-max"),
        ("proc", "sys/kernel"),
        ("proc", "1/comm"),
        ("proc", "1/fd"),
        ("proc", "1/net/dev"),
        ("proc", "1/mounts"),
        ("devtmpfs", "null"),
        ("devtmpfs", ""),
        ("devpts", "ptmx"),
        ("devpts", ""),
        ("sysfs", "devices/system/cpu/online"),
        ("sysfs", ""),
    ] {
        for (read_only, covered) in [(false, false), (false, true), (true, false), (true, true)] {
            // A file of sysfs is asked by the mount over it in some calls.
            if covered && kind == "sysfs" && !file.is_empty() {
                continue;
            }
            let mut e = Env::new();
            assert_eq!(e.on(MKDIR, "/tmp/r", [0o755, 0]), 0);
            mount(&mut e, kind, read_only);
            let path = format!("/tmp/r/{file}");
            let by_path = changes(&mut e, &path);
            let fd = e.on(OPEN, &path, [0, 0]);
            assert!(fd >= 0, "{kind} {file}: {fd}");
            if covered {
                mount(&mut e, kind, !read_only);
            }
            let own = changes(&mut e, &format!("/proc/self/fd/{fd}"));
            let pid = e.call(57, [0; 5]);
            assert!(pid > 0, "{pid}");
            let (mut k, t) = e.k.take_child().unwrap();
            let m = k.take_spawn_memory().unwrap();
            let _child = Env { k, t, m };
            assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
            let other = changes(&mut e, &format!("/proc/{pid}/fd/{fd}"));
            // The answers are not only alike: a read-only mount refuses.
            if read_only && file == "version" {
                assert_eq!(own, [-30, -30, -30, -30, -30, -30, -30, -30, -30]);
            }
            if own != by_path || other != by_path {
                differ.push(format!(
                    "{kind} {file}, read-only: {read_only}, covered: {covered}\n  \
                     path  {by_path:?}\n  own   {own:?}\n  other {other:?}"
                ));
            }
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// An open by the link on a read-only mount tells first who may write a
/// setting, as by its path, and takes access mode 3, which writes nothing.
#[test]
fn an_open_by_a_link_on_a_read_only_mount_asks_as_by_the_path() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/r", [0o755, 0]), 0);
    mount(&mut e, "proc", true);
    for (file, flags, answer) in [
        // No one may write it (`EACCES`), which the mount comes after.
        ("sys/kernel/ostype", 1, -13),
        ("sys/kernel/ostype", 2, -13),
        ("sys/kernel/threads-max", 1, -30),
        ("version", 1, -30),
    ] {
        let path = format!("/tmp/r/{file}");
        let by_path = e.open(&path, flags);
        let fd = e.on(OPEN, &path, [0, 0]);
        assert!(fd >= 0, "{file}: {fd}");
        let by_link = e.open(&format!("/proc/self/fd/{fd}"), flags);
        assert_eq!((by_path, by_link), (answer, answer), "{file} {flags}");
        // Access mode 3 by the link, as before this mount was asked.
        // A setting no one may write refuses that too.
        let third = if file.ends_with("ostype") { -13 } else { 0 };
        assert_eq!(e.open(&format!("/proc/self/fd/{fd}"), 3), third, "{file}");
        assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
    }
}

/// `truncate` by the link goes by the path, as before, for the root of a proc
/// file system, a message queue and an `fdinfo` file; and the attributes of
/// `/dev/mqueue/` are asked as those of `/dev/mqueue`.
#[test]
fn what_a_link_leaves_to_the_path_is_as_by_the_path() {
    let mut e = Env::new();
    let link = |fd: i64| format!("/proc/self/fd/{fd}");
    // O_CREAT | O_RDWR.
    let queue = e.on(OPEN, "/dev/mqueue/q", [0o102, 0o600]);
    assert!(queue >= 0, "{queue}");
    assert_eq!(e.on(87, "/dev/mqueue/q", [0, 0]), 0);
    // No false success: nothing stores the size by this link.
    assert_eq!(e.on(76, &link(queue), [100, 0]), -2);
    let info = e.on(OPEN, "/proc/self/fdinfo/0", [0, 0]);
    assert!(info >= 0, "{info}");
    let by_path = e.on(76, "/proc/self/fdinfo/0", [0, 0]);
    assert_eq!(e.on(76, &link(info), [0, 0]), by_path);
    let root = e.on(OPEN, "/proc", [0, 0]);
    assert_eq!(e.on(76, &link(root), [0, 0]), -21);
    let name = e.put(6, "user.x");
    for (opened, bare) in [
        ("/dev/mqueue", "user.x"),
        ("/dev/mqueue/", "user.x"),
        ("/dev/mqueue/", "user."),
    ] {
        let fd = e.on(OPEN, opened, [0, 0]);
        assert!(fd >= 0, "{opened}: {fd}");
        let name = if bare == "user.x" {
            name
        } else {
            e.put(7, bare)
        };
        let at = e.put(0, &link(fd));
        // getxattr: EOPNOTSUPP.
        assert_eq!(e.call(191, [at, name, OUT, 16, 0]), -95, "{opened} {bare}");
    }
}

/// A new time of an open file of `/proc/net` is that file's: `fstat` shows
/// it, and the name in the namespace does not.
#[test]
fn a_time_given_an_open_net_file_stays_with_it() {
    let mut e = Env::new();
    let mtime = |e: &Env| {
        let mut stat = [0; 144];
        e.m.read(GuestAddr(OUT), &mut stat).unwrap();
        i64::from_le_bytes(stat[88..96].try_into().unwrap())
    };
    assert_eq!(e.on(4, "/proc/net/dev", [OUT, 0]), 0);
    let before = mtime(&e);
    let fd = e.on(OPEN, "/proc/net/dev", [0, 0]);
    assert!(fd >= 0, "{fd}");
    // Both times: 77 seconds.
    let times = [77_i64, 0, 77, 0].map(i64::to_le_bytes).concat();
    e.m.write(GuestAddr(OUT + 0x200), &times).unwrap();
    let at = e.put(0, &format!("/proc/self/fd/{fd}"));
    assert_eq!(e.call(280, [FDCWD, at, OUT + 0x200, 0, 0]), 0);
    assert_eq!(e.call(5, [fd as u64, OUT, 0, 0, 0]), 0);
    assert_eq!(mtime(&e), 77);
    assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
    assert_eq!(e.on(4, "/proc/net/dev", [OUT, 0]), 0);
    assert_eq!(mtime(&e), before);
}

/// A directory of `/sys` opened on a read-only mount that is detached since is
/// asked by its descriptor's link as its path was, but for the opens to write
/// (`limitations.md`).
#[test]
fn a_detached_sys_directory_is_asked_by_its_link() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/r", [0o755, 0]), 0);
    mount(&mut e, "sysfs", true);
    let by_path = changes(&mut e, "/tmp/r/");
    let fd = e.on(OPEN, "/tmp/r/", [0, 0]);
    assert!(fd >= 0, "{fd}");
    // MNT_DETACH.
    let at = e.put(5, "/tmp/r");
    assert_eq!(e.call(166, [at, 2, 0, 0, 0]), 0);
    let own = changes(&mut e, &format!("/proc/self/fd/{fd}"));
    assert_eq!(by_path, [-30, -30, -30, -21, -30, -30, -21, -30, -21]);
    assert_eq!(own[..6], by_path[..6]);
    assert_eq!(own[7], by_path[7]);
}

/// The same once a file system of another kind covers it; one of its own kind
/// leaves the opens to write as they were by the path
/// ([`a_link_of_a_descriptor_asks_the_mount_it_was_opened_on`]).
#[test]
fn a_sys_directory_below_another_file_system_is_asked_by_its_link() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/r", [0o755, 0]), 0);
    mount(&mut e, "sysfs", true);
    let by_path = changes(&mut e, "/tmp/r/");
    let fd = e.on(OPEN, "/tmp/r/", [0, 0]);
    assert!(fd >= 0, "{fd}");
    assert_eq!(e.mount("/tmp/r", 0), 0);
    let own = changes(&mut e, &format!("/proc/self/fd/{fd}"));
    assert_eq!(own[..6], by_path[..6]);
    assert_eq!(own[7], by_path[7]);
}
