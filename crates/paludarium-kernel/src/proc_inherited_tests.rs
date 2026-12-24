//! Descriptors of `/proc/self`, of `/proc/thread-self` and of `/proc/net`:
//! they stay the opener's in another process, and their directories tell of
//! its task as it is now. The expected results are Linux 7.4's.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use paludarium_types::{ExitStatus, GuestAddr};

const OUT: u64 = 0x60_4000;
const ROOM: u64 = 0x1000;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const STAT: u64 = 4;
const FSTAT: u64 = 5;
const LSTAT: u64 = 6;
const DUP: u64 = 32;
const CLONE: u64 = 56;
const FORK: u64 = 57;
const WAIT4: u64 = 61;
const GETCWD: u64 = 79;
const FCHDIR: u64 = 81;
const PREAD: u64 = 17;
const READLINK: u64 = 89;
const GETDENTS64: u64 = 217;
const OPENAT: u64 = 257;
const FSTATAT: u64 = 262;
const LINK_ITSELF: u64 = 0o10_400_000;

fn child(e: &mut Env) -> (Env, i64) {
    let pid = e.call(FORK, [0; 5]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    (Env { k, t, m }, pid)
}
fn open(e: &mut Env, path: &str, flags: u64) -> u64 {
    let fd = e.on(OPEN, path, [flags, 0]);
    assert!(fd >= 0, "{path}: {fd}");
    fd as u64
}
fn text(e: &Env, length: i64) -> String {
    assert!(length >= 0, "{length}");
    let mut bytes = vec![0; length as usize];
    e.m.read(GuestAddr(OUT), &mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}
fn link(e: &mut Env, fd: u64) -> String {
    let length = e.on(READLINK, &format!("/proc/self/fd/{fd}"), [OUT, ROOM]);
    text(e, length)
}
/// The number the `stat` at `name` from `fd` starts with.
fn whose(e: &mut Env, fd: u64, name: &str) -> i64 {
    let name = e.put(0, name);
    let file = e.call(OPENAT, [fd, name, 0, 0, 0]);
    if file < 0 {
        return file;
    }
    let read = e.call(PREAD, [file as u64, OUT, 64, 0, 0]);
    e.call(CLOSE, [file as u64, 0, 0, 0, 0]);
    let read = text(e, read);
    read.split(' ').next().unwrap().parse().unwrap()
}
fn size(e: &mut Env, fd: u64) -> i64 {
    assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
    e.m.read_u64(GuestAddr(OUT + 48)).unwrap() as i64
}

#[test]
fn a_childs_descriptor_of_self_is_its_parents() {
    let mut e = Env::new();
    let held: Vec<_> = [
        ("/proc/self", "/proc/1", "stat"),
        ("/proc/thread-self", "/proc/1/task/1", "stat"),
        ("/proc/self/fd", "/proc/1/fd", "../stat"),
        ("/proc/self/task", "/proc/1/task", "1/stat"),
        ("/proc/self/ns", "/proc/1/ns", "../stat"),
        ("/proc/net", "/proc/1/net", "../stat"),
        ("/proc/self/net", "/proc/1/net", "../stat"),
    ]
    .into_iter()
    .map(|(path, place, stat)| (path, place, stat, open(&mut e, path, 0)))
    .collect();
    let (mut other, pid) = child(&mut e);
    assert_ne!(pid, 1);
    for of in [&mut e, &mut other] {
        for &(path, place, stat, fd) in &held {
            assert_eq!(link(of, fd), place, "{path}");
            assert_eq!(whose(of, fd, stat), 1, "{path}");
            // Its link opened again.
            let again = open(of, &format!("/proc/self/fd/{fd}"), 0);
            assert_eq!(whose(of, again, stat), 1, "{path}");
            assert_eq!(of.call(CLOSE, [again, 0, 0, 0, 0]), 0);
            assert_eq!(of.call(FCHDIR, [fd, 0, 0, 0, 0]), 0, "{path}");
            let length = of.call(GETCWD, [OUT, ROOM, 0, 0, 0]);
            assert_eq!(text(of, length - 1), place, "{path}");
        }
    }
    // The child's own, and its own by way of its parent's.
    let own = open(&mut other, "/proc/self", 0);
    assert_eq!(whose(&mut other, own, "stat"), pid);
    assert_eq!(whose(&mut other, held[0].3, "../self/stat"), pid);
}
#[test]
fn a_childs_descriptor_of_a_file_of_self_is_its_parents() {
    let mut e = Env::new();
    let held: Vec<_> = [
        ("/proc/self/stat", "/proc/1/stat"),
        ("/proc/thread-self/stat", "/proc/1/task/1/stat"),
        ("/proc/net/dev", "/proc/1/net/dev"),
        ("/proc/mounts", "/proc/1/mounts"),
    ]
    .into_iter()
    .map(|(path, place)| (path, place, open(&mut e, path, 0)))
    .collect();
    let (mut other, _) = child(&mut e);
    for (path, place, fd) in held {
        assert_eq!(link(&mut other, fd), place, "{path}");
    }
    let stat = open(&mut e, "/proc/self/stat", 0);
    let (mut other, _) = child(&mut e);
    let again = format!("/proc/self/fd/{stat}");
    assert_eq!(whose(&mut other, 0, &again), 1);
}
/// A link at the top of `/proc` opened itself is that link, whoever has it;
/// one in a process's directory is the opener's.
#[test]
fn a_link_opened_itself_keeps_its_name() {
    let mut e = Env::new();
    let held: Vec<_> = [
        ("/proc/self", "/proc/self"),
        ("/proc/thread-self", "/proc/thread-self"),
        ("/proc/net", "/proc/net"),
        ("/proc/mounts", "/proc/mounts"),
        ("/proc/self/cwd", "/proc/1/cwd"),
        ("/proc/thread-self/cwd", "/proc/1/task/1/cwd"),
    ]
    .into_iter()
    .map(|(path, place)| (path, place, open(&mut e, path, LINK_ITSELF)))
    .collect();
    let (mut other, _) = child(&mut e);
    for (path, place, fd) in held {
        assert_eq!(link(&mut e, fd), place, "{path}");
        assert_eq!(link(&mut other, fd), place, "{path}");
    }
}
#[test]
fn an_open_fd_directory_counts_its_tasks_descriptors_at_each_fstat() {
    let mut e = Env::new();
    let (own, thread) = (
        open(&mut e, "/proc/self/fd", 0),
        open(&mut e, "/proc/thread-self/fd", 0),
    );
    let first = size(&mut e, own);
    assert!(first >= 2, "{first}");
    assert_eq!(e.on(STAT, "/proc/self/fd", [OUT, 0]), 0);
    assert_eq!(e.m.read_u64(GuestAddr(OUT + 48)).unwrap() as i64, first);
    let more = e.call(DUP, [own, 0, 0, 0, 0]) as u64;
    assert_eq!(size(&mut e, own), first + 1);
    assert_eq!(size(&mut e, thread), first + 1);
    let (mut other, _) = child(&mut e);
    assert_eq!(other.call(CLOSE, [more, 0, 0, 0, 0]), 0);
    assert_eq!(size(&mut other, own), first + 1);
    assert_eq!(e.call(CLOSE, [more, 0, 0, 0, 0]), 0);
    assert_eq!(size(&mut other, own), first);
}
/// Runs `opens` in a process that shares the caller's table, and ends it.
fn opened_by_the_ended<T>(e: &mut Env, opens: impl FnOnce(&mut Env) -> T) -> (i64, T) {
    const SHARED: u64 = 0x400 | 17;
    let pid = e.call(CLONE, [SHARED, 0, 0, 0, 0]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let mut other = Env { k, t, m };
    let opened = opens(&mut other);
    other.k.finish_thread(&mut other.t, &other.m);
    other.k.complete_process(ExitStatus::Exited(0));
    assert_eq!(e.call(WAIT4, [pid as u64, 0, 0, 0, 0]), pid);
    (pid, opened)
}
/// What a link in `fd` to a file of an ended process names, and what an open
/// by it gives: an error, or `0` and what a read of that gives.
#[test]
fn a_link_to_a_file_of_an_ended_process_leads_to_it_still() {
    let mut e = Env::new();
    // The path, its place in the ended process's directory, the open's
    // result and a read's (`-21` for a directory).
    let rows = [
        ("/proc/self", " (deleted)", -3, 0),
        ("/proc/thread-self", "/task/E (deleted)", 0, -21),
        ("/proc/self/fd", "/fd", 0, -21),
        ("/proc/self/fdinfo", "/fdinfo", -3, 0),
        ("/proc/self/task", "/task", -3, 0),
        ("/proc/self/ns", "/ns", 0, -21),
        ("/proc/net", "/net", 0, -21),
        ("/proc/self/stat", "/stat", 0, -3),
        ("/proc/self/status", "/status", 0, -3),
        ("/proc/thread-self/stat", "/task/E/stat", 0, -3),
        ("/proc/net/dev", "/net/dev", 0, 64),
        ("/proc/mounts", "/mounts", -22, 0),
    ];
    let (pid, held) =
        opened_by_the_ended(&mut e, |other| rows.map(|(path, ..)| open(other, path, 0)));
    let named = |place: &str| format!("/proc/{pid}{}", place.replace('E', &pid.to_string()));
    for ((path, place, opened, read), fd) in rows.into_iter().zip(held) {
        assert_eq!(link(&mut e, fd), named(place), "{path}");
        let again = e.on(OPEN, &format!("/proc/self/fd/{fd}"), [0, 0]);
        assert_eq!(again.min(0), opened, "{path}");
        if again >= 0 {
            let got = e.call(PREAD, [again as u64, OUT, 64, 0, 0]);
            assert_eq!(got, read, "{path}");
        }
    }
    // A lookup of a name there takes the file out of the dentry cache, but
    // not one that the directory itself refuses.
    assert_eq!(whose(&mut e, held[0], "stat"), -3);
    assert_eq!(link(&mut e, held[7]), named("/stat"));
    assert_eq!(whose(&mut e, held[1], "stat"), -2);
    assert_eq!(link(&mut e, held[9]), named("/task/E/stat (deleted)"));
    assert_eq!(link(&mut e, held[8]), named("/status"));
}
/// A process that shares the table opens them, and ends.
#[test]
fn a_directory_of_an_ended_process_is_not_the_readers() {
    let mut e = Env::new();
    let (_, [own, fd, net]) = opened_by_the_ended(&mut e, |other| {
        let held = ["/proc/self", "/proc/self/fd", "/proc/net"].map(|path| open(other, path, 0));
        assert_eq!(whose(other, held[0], "stat"), i64::from(other.t.tid));
        held
    });
    let inode = |e: &Env| e.m.read_u64(GuestAddr(OUT + 8)).unwrap();
    assert_eq!(e.call(FSTAT, [net, OUT, 0, 0, 0]), 0);
    let number = inode(&e);
    assert_eq!(whose(&mut e, own, "stat"), -3);
    assert_eq!(e.call(FSTAT, [own, OUT, 0, 0, 0]), 0);
    assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), -2);
    let mut listing = |fd| e.call(GETDENTS64, [fd, OUT, ROOM, 0, 0]);
    assert_eq!((listing(own), listing(net)), (-2, -22));
    let dot = e.put(0, ".");
    assert_eq!(e.call(FSTATAT, [net, dot, OUT, 0, 0]), 0);
    assert_eq!(inode(&e), number);
}
/// A sysctl's number may be a namespace's, whose file is on nsfs.
#[test]
fn a_namespaces_file_is_on_another_device_than_proc() {
    let mut e = Env::new();
    let mut device = |call, path: &str| {
        assert_eq!(e.on(call, path, [OUT, 0]), 0, "{path}");
        e.m.read_u64(GuestAddr(OUT)).unwrap()
    };
    let proc = device(STAT, "/proc");
    assert_eq!(device(STAT, "/proc/sys/kernel/ostype"), proc);
    for name in ["cgroup", "ipc", "mnt", "net", "pid", "time", "user", "uts"] {
        let path = format!("/proc/self/ns/{name}");
        assert_eq!(device(LSTAT, &path), proc, "{name}");
        assert_ne!(device(STAT, &path), proc, "{name}");
    }
}
