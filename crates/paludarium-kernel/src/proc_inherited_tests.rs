//! Descriptors of `/proc/self`, of `/proc/thread-self` and of `/proc/net`:
//! they stay the opener's in another process, and their directories tell of
//! its task as it is now. The expected results are Linux 7.4's.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use paludarium_types::{ExitStatus, GuestAddr};

const OUT: u64 = 0x60_4000;
const ROOM: u64 = 0x1000;
const ACCESS: u64 = 21;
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
const MKDIR: u64 = 83;
const SYMLINK: u64 = 88;
const CHMOD: u64 = 90;
const FCHMOD: u64 = 91;
const CHOWN: u64 = 92;
const FCHOWN: u64 = 93;
const SETRESUID: u64 = 117;
const PRCTL: u64 = 157;
const MOUNT: u64 = 165;
const PATH_ONLY: u64 = 0o10_000_000;
const LSEEK: u64 = 8;
const PREAD: u64 = 17;
const READLINK: u64 = 89;
const GETDENTS64: u64 = 217;
const OPENAT: u64 = 257;
const FSTATAT: u64 = 262;
const UTIMENSAT: u64 = 280;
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
        ("/proc//thread-self/stat", "/proc/1/task/1/stat"),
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
/// A process that shares the caller's table, and its number.
fn sharing(e: &mut Env) -> (Env, i64) {
    const SHARED: u64 = 0x400 | 17;
    let pid = e.call(CLONE, [SHARED, 0, 0, 0, 0]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    (Env { k, t, m }, pid)
}
fn end(other: &mut Env) {
    other.k.finish_thread(&mut other.t, &other.m);
    other.k.complete_process(ExitStatus::Exited(0));
}
/// Runs `opens` in a process that shares the caller's table, and ends it.
fn opened_by_the_ended<T>(e: &mut Env, opens: impl FnOnce(&mut Env) -> T) -> (i64, T) {
    let (mut other, pid) = sharing(e);
    let opened = opens(&mut other);
    end(&mut other);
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
        ("/proc/thread-self/pagemap", "/task/E/pagemap", -3, 0),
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
    // One opened again is the same file, and is unlinked with it.
    let again = open(&mut e, &format!("/proc/self/fd/{}", held[9]), 0);
    assert_eq!(link(&mut e, again), named("/task/E/stat"));
    // A lookup of a name there takes the file out of the dentry cache, but
    // not one that the directory itself refuses.
    assert_eq!(whose(&mut e, held[0], "stat"), -3);
    assert_eq!(link(&mut e, held[7]), named("/stat"));
    assert_eq!(whose(&mut e, held[1], "stat"), -2);
    assert_eq!(link(&mut e, held[9]), named("/task/E/stat (deleted)"));
    assert_eq!(link(&mut e, held[8]), named("/status"));
    assert_eq!(link(&mut e, again), named("/task/E/stat (deleted)"));
    let later = open(&mut e, &format!("/proc/self/fd/{again}"), 0);
    assert_eq!(link(&mut e, later), named("/task/E/stat (deleted)"));
    assert_eq!(whose(&mut e, held[1], "pagemap"), -2);
    assert_eq!(link(&mut e, held[12]), named("/task/E/pagemap (deleted)"));
}
/// A file of `net` is its network namespace's, whatever its task has left.
#[test]
fn a_file_of_net_opens_again_as_the_same_inode() {
    let mut e = Env::new();
    let ([dev, snmp], pid) = {
        let mut other = sharing(&mut e);
        let held = ["/proc/net/dev", "/proc/net/snmp"].map(|path| open(&mut other.0, path, 0));
        end(&mut other.0);
        (held, other.1)
    };
    // A zombie has left its namespaces.
    let zombies = open(&mut e, &format!("/proc/self/fd/{dev}"), 0);
    assert_eq!(e.call(PREAD, [zombies, OUT, 64, 0, 0]), 64);
    assert_eq!(e.call(WAIT4, [pid as u64, 0, 0, 0, 0]), pid);
    let by = |fd| format!("/proc/self/fd/{fd}");
    let place = open(&mut e, &by(dev), PATH_ONLY);
    let read = open(&mut e, &by(place), 0);
    assert_eq!(e.call(PREAD, [read, OUT, 64, 0, 0]), 64);
    // `net/dev` has no open to write, and `net/snmp` has.
    for fd in [dev, place, read] {
        assert_eq!(e.on(OPEN, &by(fd), [1, 0]), -13);
    }
    assert!(e.on(OPEN, &by(snmp), [1, 0]) >= 0);
    assert_eq!(e.call(FCHMOD, [read, 0o640, 0, 0, 0]), 0);
    assert_eq!(e.call(FSTAT, [dev, OUT, 0, 0, 0]), 0);
    assert_eq!(e.m.read_u64(GuestAddr(OUT + 24)).unwrap() as u32, 0o100_640);
}
/// `O_PATH` takes only the place of a zombie's file that no longer opens.
#[test]
fn a_zombies_file_that_does_not_open_has_a_place() {
    let mut e = Env::new();
    let (mut other, pid) = sharing(&mut e);
    let rows = [("mounts", -22), ("pagemap", -3), ("mem", -3)];
    let held = rows.map(|(name, _)| open(&mut other, &format!("/proc/self/{name}"), 0));
    end(&mut other);
    for ((name, refused), fd) in rows.into_iter().zip(held) {
        for by in [format!("/proc/{pid}/{name}"), format!("/proc/self/fd/{fd}")] {
            assert_eq!(e.on(OPEN, &by, [0, 0]), refused, "{by}");
            let place = open(&mut e, &by, PATH_ONLY);
            assert_eq!(link(&mut e, place), format!("/proc/{pid}/{name}"));
            assert_eq!(e.call(FSTAT, [place, OUT, 0, 0, 0]), 0);
            let number = e.m.read_u64(GuestAddr(OUT + 8)).unwrap();
            assert_eq!(e.on(STAT, &format!("/proc/{pid}/{name}"), [OUT, 0]), 0);
            assert_eq!(e.m.read_u64(GuestAddr(OUT + 8)).unwrap(), number);
            let again = format!("/proc/self/fd/{place}");
            assert_eq!(e.on(OPEN, &again, [0, 0]), refused, "{by}");
        }
    }
}
/// Its owner is the one its last lookup found, not its open.
#[test]
fn a_directory_of_an_ended_process_opens_for_its_last_owner() {
    let mut e = Env::new();
    let become_user = |e: &mut Env| {
        assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
        assert_eq!(e.call(PRCTL, [4, 1, 0, 0, 0]), 0);
    };
    let (_, [looked_up, not]) = opened_by_the_ended(&mut e, |other| {
        let held = ["/proc/self/fd", "/proc/thread-self/fd"].map(|path| open(other, path, 0));
        become_user(other);
        assert_eq!(other.on(STAT, "/proc/self/fd", [OUT, 0]), 0);
        held
    });
    become_user(&mut e);
    assert!(e.on(OPEN, &format!("/proc/self/fd/{looked_up}"), [0, 0]) >= 0);
    assert_eq!(e.on(OPEN, &format!("/proc/self/fd/{not}"), [0, 0]), -13);
}
#[test]
fn a_directory_of_an_ended_process_stays_on_its_mount() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    let (kind, at) = (e.put(4, "proc"), e.put(5, "/tmp/p"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    let (_, fd) = opened_by_the_ended(&mut e, |other| open(other, "/tmp/p/thread-self", 0));
    let mut inode = |fd| {
        assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
        e.m.read_u64(GuestAddr(OUT + 8)).unwrap()
    };
    let number = inode(fd);
    let again = open(&mut e, &format!("/proc/self/fd/{fd}"), 0);
    assert_eq!(e.call(FSTAT, [again, OUT, 0, 0, 0]), 0);
    assert_eq!(e.m.read_u64(GuestAddr(OUT + 8)).unwrap(), number);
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
/// A lookup from a thread's directory marks the file of its own mount, by
/// whichever mount the link is read.
#[test]
fn a_lookup_unlinks_the_file_of_its_own_mount() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    let (kind, at) = (e.put(4, "proc"), e.put(5, "/tmp/p"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    let paths = ["/tmp/p/thread-self", "/tmp/p/thread-self/stat"];
    let more = ["/tmp/p/thread-self/fd", "/proc/thread-self/stat"];
    let (pid, held) = opened_by_the_ended(&mut e, |other| {
        [paths, more].map(|two| two.map(|path| open(other, path, 0)))
    });
    let [[thread, stat], [fds, other_stat]] = held;
    let names = |e: &mut Env, fd| {
        let own = link(e, fd);
        let length = e.on(READLINK, &format!("/tmp/p/self/fd/{fd}"), [OUT, ROOM]);
        assert_eq!(text(e, length), own);
        own
    };
    let below = format!("{pid}/task/{pid}");
    assert_eq!(names(&mut e, stat), format!("/tmp/p/{below}/stat"));
    assert_eq!(names(&mut e, fds), format!("/tmp/p/{below}/fd"));
    for name in ["stat", "fd"] {
        assert_eq!(whose(&mut e, thread, name), -2);
    }
    assert_eq!(
        names(&mut e, stat),
        format!("/tmp/p/{below}/stat (deleted)")
    );
    assert_eq!(names(&mut e, fds), format!("/tmp/p/{below}/fd (deleted)"));
    assert_eq!(names(&mut e, other_stat), format!("/proc/{below}/stat"));
}
#[test]
fn an_ended_processs_file_opened_again_answers_by_its_kind() {
    let mut e = Env::new();
    let rows = [
        ("status", -3, -22),
        ("comm", -3, -3),
        ("clear_refs", -22, -3),
        ("loginuid", -3, -1),
        ("timens_offsets", -3, -22),
    ];
    let (_, held) = opened_by_the_ended(&mut e, |other| {
        rows.map(|(name, ..)| open(other, &format!("/proc/self/{name}"), 0))
    });
    for ((name, read, write), fd) in rows.into_iter().zip(held) {
        let by = format!("/proc/self/fd/{fd}");
        let again = open(&mut e, &by, 0);
        assert_eq!(e.call(PREAD, [again, OUT, 1, 0, 0]), read, "{name}");
        let again = open(&mut e, &by, 1);
        let one = e.put(3, "1");
        assert_eq!(e.call(1, [again, one, 1, 0, 0]), write, "{name}");
    }
}
/// A file with a read of its own looks for its task for a read of no bytes
/// too; `children` of no task has none, whenever it was opened.
#[test]
fn a_read_of_no_bytes_asks_for_the_ended_process_by_the_kind_of_file() {
    let mut e = Env::new();
    let rows = [
        ("self/cmdline", -3, -3),
        ("self/oom_adj", -3, -3),
        ("self/oom_score_adj", -3, -3),
        ("self/coredump_filter", -3, -3),
        ("self/loginuid", -3, -3),
        ("self/sessionid", -3, -3),
        ("self/status", 0, -3),
        ("thread-self/children", 0, 0),
    ];
    let (_, held) = opened_by_the_ended(&mut e, |other| {
        rows.map(|(name, ..)| {
            let fd = open(other, &format!("/proc/{name}"), 0);
            assert_eq!(other.call(0, [fd, OUT, 0, 0, 0]), 0, "{name}");
            fd
        })
    });
    for ((name, none, one), fd) in rows.into_iter().zip(held) {
        let again = open(&mut e, &format!("/proc/self/fd/{fd}"), 0);
        for fd in [fd, again] {
            assert_eq!(e.call(0, [fd, OUT, 0, 0, 0]), none, "{name}");
            assert_eq!(e.call(0, [fd, OUT, 1, 0, 0]), one, "{name}");
        }
    }
}
/// These ask for their task before their mode, whoever opens them.
#[test]
fn an_ended_tasks_fdinfo_and_threads_comm_do_not_open() {
    let mut e = Env::new();
    let paths = ["/proc/self/fdinfo/0", "/proc/thread-self/comm"];
    let (_, held) = opened_by_the_ended(&mut e, |other| paths.map(|path| open(other, path, 0)));
    for user in [0, 1000] {
        assert_eq!(e.call(SETRESUID, [user, user, user, 0, 0]), 0);
        assert_eq!(e.call(PRCTL, [4, 1, 0, 0, 0]), 0);
        for fd in held {
            let by = format!("/proc/self/fd/{fd}");
            for flags in [0, 1] {
                assert_eq!(e.on(OPEN, &by, [flags, 0]), -3, "{user} {flags}");
            }
            // They are no directory first.
            assert_eq!(e.on(OPEN, &by, [0o200000, 0]), -20, "{user}");
            open(&mut e, &by, PATH_ONLY);
        }
    }
}
/// A directory of an ended thread opened again has the inode of the first,
/// which may close before a lookup unlinks it or after.
#[test]
fn an_ended_threads_directory_opened_again_is_unlinked_as_the_first() {
    const CLOSE: u64 = 3;
    let mut e = Env::new();
    let paths = [
        "/proc/thread-self",
        "/proc/thread-self/fd",
        "/proc/thread-self/ns",
    ];
    let (pid, [thread, fds, ns]) =
        opened_by_the_ended(&mut e, |other| paths.map(|path| open(other, path, 0)));
    let again = |e: &mut Env, fd| {
        let new = open(e, &format!("/proc/self/fd/{fd}"), 0);
        assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
        new
    };
    let below = format!("/proc/{pid}/task/{pid}");
    // Closed before the lookup, then after it.
    let fds = again(&mut e, fds);
    assert_eq!(link(&mut e, fds), format!("{below}/fd"));
    for name in ["fd", "ns"] {
        assert_eq!(whose(&mut e, thread, name), -2);
    }
    let ns = again(&mut e, ns);
    for (fd, name) in [(fds, "fd"), (ns, "ns")] {
        assert_eq!(link(&mut e, fd), format!("{below}/{name} (deleted)"));
    }
}
/// The listing of `net` through a `proc` mount of a PID namespace of its own
/// numbers its files as `stat` does there, also for one that inherited it.
#[test]
fn a_listing_of_net_is_of_the_mount_it_was_opened_through() {
    const UNSHARE: u64 = 272;
    const NEWPID: u64 = 0x2000_0000;
    const NEWNET: u64 = 0x4000_0000;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    assert_eq!(e.call(UNSHARE, [NEWPID, 0, 0, 0, 0]), 0);
    let (mut inner, _) = child(&mut e);
    assert_eq!(inner.call(UNSHARE, [NEWNET, 0, 0, 0, 0]), 0);
    let (kind, at) = (inner.put(4, "proc"), inner.put(5, "/tmp/p"));
    assert_eq!(inner.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    let net = open(&mut inner, "/tmp/p/net", 0);
    let (mut heir, _) = child(&mut inner);
    assert_eq!(heir.call(UNSHARE, [NEWNET, 0, 0, 0, 0]), 0);
    let mut numbers = Vec::new();
    for e in [&mut inner, &mut heir] {
        assert_eq!(e.call(LSEEK, [net, 0, 0, 0, 0]), 0);
        let length = e.call(GETDENTS64, [net, OUT, ROOM, 0, 0]);
        assert!(length > 0, "{length}");
        let mut listed = vec![0; length as usize];
        e.m.read(GuestAddr(OUT), &mut listed).unwrap();
        let mut at = 0;
        while at < listed.len() {
            let size = usize::from(u16::from_le_bytes([listed[at + 16], listed[at + 17]]));
            let name = listed[at + 19..at + size]
                .split(|&b| b == 0)
                .next()
                .unwrap();
            let name = std::str::from_utf8(name).unwrap().to_owned();
            let inode = u64::from_le_bytes(listed[at..at + 8].try_into().unwrap());
            at += size;
            if name == ".." {
                continue;
            }
            let path = e.put(0, &name);
            assert_eq!(e.call(FSTATAT, [net, path, OUT, 0, 0]), 0, "{name}");
            assert_eq!(e.m.read_u64(GuestAddr(OUT + 8)).unwrap(), inode, "{name}");
            numbers.push((name, inode));
        }
    }
    let (first, second) = numbers.split_at(numbers.len() / 2);
    assert_eq!(first, second);
}
/// The owner, group and modification time in seconds that `fstat` shows.
fn shown(e: &mut Env, fd: u64) -> (u32, u32, u64) {
    assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
    let long = |at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
    ((long(24) >> 32) as u32, long(32) as u32, long(88))
}
/// An open file of a task answers from its own inode, whatever way it is
/// changed and whether or not the task is still there.
#[test]
fn a_change_of_a_tasks_open_file_is_of_its_inode() {
    const OBJECTS: [(&str, u64); 11] = [
        ("", 0),
        ("/ns", 0),
        ("/fd", 0),
        ("/fdinfo", 0),
        ("/stat", 0),
        ("/maps", 0),
        ("/pagemap", 0),
        ("/mem", 0),
        ("/environ", PATH_ONLY),
        ("/cwd", LINK_ITSELF),
        ("/ns/net", LINK_ITSELF),
    ];
    for ended in [false, true] {
        for (name, flags) in OBJECTS {
            let mut e = Env::new();
            let path = format!("/proc/thread-self{name}");
            let fd = match ended {
                false => open(&mut e, &path, flags),
                true => opened_by_the_ended(&mut e, |other| open(other, &path, flags)).1,
            };
            let by_link = format!("/proc/self/fd/{fd}");
            let (link, times) = (e.put(6, &by_link), e.put(7, ""));
            for (at, value) in [1, 0, 2, 0].into_iter().enumerate() {
                let at = GuestAddr(times + 8 * at as u64);
                e.m.write_u64(at, value).unwrap();
            }
            let what = format!("{path} {ended}");
            let refused = if flags == LINK_ITSELF { -95 } else { -1 };
            assert_eq!(e.on(CHMOD, &by_link, [0o700, 0]), refused, "{what}");
            // The directory of a process or a thread is immutable, and like
            // its `ns` shows its task's owner, not its inode's.
            let result = if name.is_empty() { -1 } else { 0 };
            // `fstat` of an `fd` counts for a task that is there.
            let counted = !ended || name != "/fd";
            let owner = |uid, gid| match name {
                "" | "/ns" => (0, 0),
                _ => (uid, gid),
            };
            let same = u64::from(u32::MAX);
            assert_eq!(e.on(CHOWN, &by_link, [12, 34]), result, "{what}");
            assert_eq!(e.on(CHOWN, &by_link, [same, 56]), result, "{what}");
            assert_eq!(e.on(CHOWN, &by_link, [same, same]), 0, "{what}");
            if counted {
                let (uid, gid, _) = shown(&mut e, fd);
                assert_eq!((uid, gid), owner(12, 56), "{what}");
            }
            let at_cwd = -100_i64 as u64;
            let changed = e.call(UTIMENSAT, [at_cwd, link, times, 0, 0]);
            assert_eq!(changed, result, "{what}");
            if flags == 0 {
                assert_eq!(e.call(FCHOWN, [fd, 78, 90, 0, 0]), result, "{what}");
                let changed = e.call(UTIMENSAT, [fd, 0, times, 0, 0]);
                assert_eq!(changed, result, "{what}");
                if counted {
                    let (uid, gid, _) = shown(&mut e, fd);
                    assert_eq!((uid, gid), owner(78, 90), "{what}");
                }
            }
            if counted {
                let seconds = shown(&mut e, fd).2;
                assert_eq!(seconds, if name.is_empty() { 0 } else { 2 }, "{what}");
            }
            if !ended {
                // An open by the link looks no name up.
                let place = open(&mut e, &by_link, PATH_ONLY);
                let (uid, gid, _) = shown(&mut e, place);
                let last = if flags == 0 { (78, 90) } else { (12, 56) };
                assert_eq!((uid, gid), owner(last.0, last.1), "{what}");
                // A lookup of its name gives it its task's owner again.
                assert_eq!(e.on(LSTAT, &path, [OUT, 0]), 0, "{what}");
                let (uid, gid, _) = shown(&mut e, fd);
                assert_eq!((uid, gid), (0, 0), "{what}");
            }
        }
    }
}
#[test]
fn an_ended_undumpable_users_ns_is_roots() {
    let mut e = Env::new();
    let paths = ["/proc/self", "/proc/thread-self", "/proc/self/ns"];
    let (_, held) = opened_by_the_ended(&mut e, |other| {
        assert_eq!(other.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
        assert_eq!(other.call(PRCTL, [4, 1, 0, 0, 0]), 0);
        let held = paths.map(|path| open(other, path, 0));
        assert_eq!(shown(other, held[2]).0, 1000);
        held
    });
    for (path, fd) in paths.into_iter().zip(held) {
        let place = open(&mut e, &format!("/proc/self/fd/{fd}"), PATH_ONLY);
        assert_eq!(shown(&mut e, fd).0, 0, "{path}");
        assert_eq!(shown(&mut e, place).0, 0, "{path}");
    }
}
#[test]
fn a_lookup_unlinks_an_ended_tasks_link_too() {
    let mut e = Env::new();
    let (pid, [above, cwd]) = opened_by_the_ended(&mut e, |other| {
        let above = open(other, "/proc/thread-self", 0);
        [above, open(other, "/proc/thread-self/cwd", LINK_ITSELF)]
    });
    let name = format!("/proc/{pid}/task/{pid}/cwd");
    assert_eq!(link(&mut e, cwd), name);
    assert_eq!(whose(&mut e, above, "cwd"), -2);
    assert_eq!(link(&mut e, cwd), format!("{name} (deleted)"));
}
/// `..` after a symbolic link is the parent of where it leads, with two
/// slashes on the way too.
#[test]
fn two_slashes_do_not_take_a_link_out_of_the_way() {
    let mut e = Env::new();
    for path in ["/tmp/a", "/tmp/b", "/tmp/b/child"] {
        assert_eq!(e.on(MKDIR, path, [0o755, 0]), 0, "{path}");
    }
    let (to, at) = (e.put(4, "../b/child"), e.put(5, "/tmp/a/link"));
    assert_eq!(e.call(SYMLINK, [to, at, 0, 0, 0]), 0);
    for path in ["/tmp/a/link/..", "/tmp/a//link/..", "//tmp/a/link/../"] {
        let fd = open(&mut e, path, 0);
        assert_eq!(link(&mut e, fd), "/tmp/b", "{path}");
        let child = e.put(0, "child");
        assert_eq!(e.call(FSTATAT, [fd, child, OUT, 0, 0]), 0, "{path}");
        let length = e.call(GETDENTS64, [fd, OUT, ROOM, 0, 0]);
        let mut listed = vec![0; length as usize];
        e.m.read(GuestAddr(OUT), &mut listed).unwrap();
        assert!(listed.windows(6).any(|name| name == b"child\0"), "{path}");
    }
}
/// A lookup of an open file of a zombie, and its `ns`, give it the user the
/// process had.
#[test]
fn a_zombies_files_are_its_users() {
    let mut e = Env::new();
    let (mut other, pid) = sharing(&mut e);
    assert_eq!(other.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
    assert_eq!(other.call(PRCTL, [4, 1, 0, 0, 0]), 0);
    let names = ["fd", "ns", "task", "stat", "environ"];
    let held = names.map(|name| open(&mut other, &format!("/proc/self/{name}"), 0));
    end(&mut other);
    for (name, fd) in names.into_iter().zip(held) {
        assert_eq!(shown(&mut e, fd).0, 1000, "{name}");
        let looked_up = e.on(LSTAT, &format!("/proc/{pid}/{name}"), [OUT, 0]);
        assert_eq!(looked_up, 0, "{name}");
        assert_eq!(shown(&mut e, fd).0, 1000, "{name}");
        let place = open(&mut e, &format!("/proc/self/fd/{fd}"), PATH_ONLY);
        assert_eq!(shown(&mut e, place).0, 1000, "{name}");
    }
}
/// The owner the inode has decides who opens it again, the first time as the
/// second, and an open again, refused or not, gives it no other.
#[test]
fn an_open_again_goes_by_the_owner_the_inode_has() {
    let user = |of: &mut Env, id| {
        assert_eq!(of.call(SETRESUID, [id, id, id, 0, 0]), 0);
        assert_eq!(of.call(PRCTL, [4, 1, 0, 0, 0]), 0);
    };
    for changed in ["the task's", "the file's", "looked up"] {
        let mut e = Env::new();
        let (mut other, pid) = sharing(&mut e);
        let files = [("fd", 0), ("comm", 1), ("oom_score_adj", 1)];
        let held = files.map(|(name, _)| open(&mut other, &format!("/proc/self/{name}"), 0));
        match changed {
            "the file's" => {
                for fd in held {
                    assert_eq!(e.call(FCHOWN, [fd, 1000, 1000, 0, 0]), 0);
                }
            }
            _ => user(&mut other, 1000),
        }
        if changed == "looked up" {
            for (name, _) in files {
                assert_eq!(e.on(LSTAT, &format!("/proc/{pid}/{name}"), [OUT, 0]), 0);
            }
        }
        user(&mut e, 1000);
        let owner = if changed == "the task's" { 0 } else { 1000 };
        for ((name, flags), fd) in files.into_iter().zip(held) {
            for time in 0..2 {
                let again = e.on(OPEN, &format!("/proc/self/fd/{fd}"), [flags, 0]);
                assert_eq!(
                    again >= 0,
                    owner == 1000,
                    "{changed} {name} {time}: {again}"
                );
                assert_eq!(shown(&mut e, fd).0, owner, "{changed} {name} {time}");
            }
        }
    }
}
/// `access` asks everything of the real user, and of the effective one with
/// `AT_EACCESS`: what the mode of a task's `fd` lets, and who may look in its
/// `fdinfo`, by name and by a descriptor's link.
#[test]
fn access_asks_a_tasks_directories_of_the_real_user() {
    const FACCESSAT2: u64 = 439;
    const AT_EACCESS: u64 = 0x200;
    for (real, effective) in [(0, 1000), (1000, 0)] {
        let mut e = Env::new();
        let (mut other, pid) = sharing(&mut e);
        let held = open(&mut other, "/proc/self/fdinfo", 0);
        assert_eq!(e.call(SETRESUID, [real, effective, 0, 0, 0]), 0);
        for path in [
            format!("/proc/{pid}/fdinfo"),
            format!("/proc/{pid}/fdinfo/0"),
            format!("/proc/{pid}/fd/0"),
            format!("/proc/self/fd/{held}"),
        ] {
            for (flags, user) in [(0, real), (AT_EACCESS, effective)] {
                let name = e.put(0, &path);
                let there = e.call(FACCESSAT2, [-100i64 as u64, name, 0, flags, 0]);
                let expected = if user == 0 { 0 } else { -13 };
                assert_eq!(there, expected, "{path} {real}/{effective} {flags:#x}");
            }
        }
        // A descriptor that is not open is not found, by who may look in `fd`.
        let missing = e.put(0, &format!("/proc/{pid}/fd/99"));
        for (flags, user) in [(0, real), (AT_EACCESS, effective)] {
            let there = e.call(FACCESSAT2, [-100i64 as u64, missing, 0, flags, 0]);
            assert_eq!(there, if user == 0 { -2 } else { -13 });
        }
    }
}
/// `fdinfo/<n>` is made at each read, of the file its number is then: this
/// process's and another's that shares the table.
#[test]
fn an_fdinfo_held_open_tells_of_its_number_as_it_is() {
    const CLOSE: u64 = 3;
    let mut e = Env::new();
    let shown = open(&mut e, "/proc/version", 0);
    let path = format!("/proc/self/fdinfo/{shown}");
    let own = open(&mut e, &path, 0);
    let (mut other, pid) = sharing(&mut e);
    let others = open(&mut other, &path, 0);
    let read = |e: &mut Env, fd| {
        let length = e.call(PREAD, [fd, OUT, ROOM, 0, 0]);
        if length < 0 {
            return Err(length);
        }
        let text = text(e, length);
        let mut lines = text.lines().take(2).map(str::to_owned);
        Ok((lines.next().unwrap(), lines.next().unwrap()))
    };
    let of = |pos: &str, flags: &str| Ok((format!("pos:\t{pos}"), format!("flags:\t{flags}")));
    assert_eq!(e.call(LSEEK, [shown, 7, 0, 0, 0]), 7);
    for fd in [own, others] {
        assert_eq!(read(&mut e, fd), of("7", "0100000"));
    }
    assert_eq!(e.call(CLOSE, [shown, 0, 0, 0, 0]), 0);
    // Its file is there still for an open by the link to it, and has its
    // name until a lookup finds the number closed.
    let reopens = |e: &mut Env, fd, end: &str| {
        let again = open(e, &format!("/proc/self/fd/{fd}"), 0);
        for fd in [fd, again] {
            assert!(link(e, fd).ends_with(end), "{fd}");
        }
        assert_eq!(e.call(CLOSE, [again, 0, 0, 0, 0]), 0);
    };
    let name = format!("fdinfo/{shown}");
    let gone = format!("{name} (deleted)");
    for (fd, by) in [(own, "self".to_owned()), (others, pid.to_string())] {
        assert_eq!(read(&mut e, fd), Err(-2));
        reopens(&mut e, fd, &name);
        assert_eq!(e.on(OPEN, &format!("/proc/{by}/{name}"), [0, 0]), -2);
        reopens(&mut e, fd, &gone);
    }
    assert_eq!(open(&mut e, "/dev/null", 1), shown);
    let new = open(&mut e, &path, 0);
    reopens(&mut e, new, &name);
    for fd in [own, others] {
        assert_eq!(read(&mut e, fd), of("0", "0100001"));
        reopens(&mut e, fd, &gone);
    }
    end(&mut other);
    assert_eq!(read(&mut e, others), Err(-2));
    assert_eq!(e.call(WAIT4, [pid as u64, 0, 0, 0, 0]), pid);
    assert_eq!(read(&mut e, others), Err(-2));
    assert_eq!(read(&mut e, own), of("0", "0100001"));
}
/// `access` goes by the mount of the file a link of `/proc` leads to, not by
/// `/proc`'s: whether it runs anything (`X_OK` of a regular file) and
/// whether it is read-only (`W_OK`).
#[test]
fn access_goes_by_the_mount_a_link_leads_to() {
    const MMAP: u64 = 9;
    const CHDIR: u64 = 80;
    const FACCESSAT2: u64 = 439;
    const AT_EMPTY_PATH: u64 = 0x1000;
    const REMOUNT: u64 = 0x1020;
    let mut e = Env::new();
    assert_eq!(e.on(CHMOD, "/tmp/m/f", [0o755, 0]), 0);
    assert_eq!(e.on(CHDIR, "/tmp/m", [0, 0]), 0);
    e.k.set_executable(b"/tmp/m/f");
    let held = open(&mut e, "/tmp/m/f", 0);
    let mapped = e.call6(MMAP, [0, 0x1000, 1, 1, held, 0]);
    assert!(mapped > 0, "{mapped}");
    let (_other, pid) = child(&mut e);
    for (flags, runs, writes) in [(0, 0, 0), (8, -13, 0), (1, 0, -30), (9, -13, -30)] {
        assert_eq!(e.mount("/tmp/m", REMOUNT | flags), 0);
        for of in ["self".to_owned(), pid.to_string()] {
            for (name, regular) in [
                (format!("fd/{held}"), true),
                (format!("map_files/{mapped:x}-{:x}", mapped + 0x1000), true),
            ] {
                let path = format!("/proc/{of}/{name}");
                let runs = if regular { runs } else { 0 };
                assert_eq!(e.on(ACCESS, &path, [1, 0]), runs, "{path} {flags}");
                assert_eq!(e.on(ACCESS, &path, [2, 0]), writes, "{path} {flags}");
                assert_eq!(e.on(ACCESS, &path, [4, 0]), 0, "{path} {flags}");
            }
        }
        let empty = e.put(0, "");
        for (mode, answer) in [(1, runs), (2, writes)] {
            let there = e.call(FACCESSAT2, [held, empty, mode, AT_EMPTY_PATH, 0]);
            assert_eq!(there, answer, "{mode} {flags}");
        }
    }
    // A read-only file system refuses to be written before a mode does.
    assert_eq!(e.mount("/tmp/m", 0x21), 0);
    assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
    assert_eq!(e.call(PRCTL, [4, 1, 0, 0, 0]), 0);
    for path in ["/tmp/m/f".to_owned(), format!("/proc/self/fd/{held}")] {
        assert_eq!(e.on(ACCESS, &path, [3, 0]), -30, "{path}");
    }
}
/// The mount asked is the one the file was opened on, where its path names
/// another by now: a mount put on it since, and the same place in another
/// mount namespace.
#[test]
fn access_goes_by_that_mount_below_another_and_in_another_namespace() {
    const CHDIR: u64 = 80;
    const UMOUNT2: u64 = 166;
    const UNSHARE: u64 = 272;
    const REMOUNT: u64 = 0x1020;
    let mut e = Env::new();
    assert_eq!(e.on(CHDIR, "/tmp/m", [0, 0]), 0);
    let held = open(&mut e, "/tmp/m/f", 0);
    let links = |of: &str, fd: u64| [format!("/proc/{of}/fd/{fd}")];
    let writes = |e: &mut Env, paths: &[String], answer: i64| {
        for path in paths {
            assert_eq!(e.on(ACCESS, path, [2, 0]), answer, "{path}");
        }
    };
    // Below a read-only file system, and read-only below one that is not.
    for (below, above, answers) in [(0, 1, (0, -30)), (1, 0, (-30, 0))] {
        assert_eq!(e.mount("/tmp/m", REMOUNT | below), 0);
        assert_eq!(e.mount("/tmp/m", above), 0);
        writes(&mut e, &links("self", held), answers.0);
        writes(&mut e, &["/tmp/m".to_owned()], answers.1);
        assert_eq!(e.on(UMOUNT2, "/tmp/m", [0, 0]), 0);
    }
    assert_eq!(e.mount("/tmp/m", REMOUNT), 0);
    // Read-only in another's mount namespace alone, then here alone.
    let (mut other, pid) = child(&mut e);
    assert_eq!(other.call(UNSHARE, [0x2_0000, 0, 0, 0, 0]), 0);
    let theirs = open(&mut other, "/tmp/m/f", 0);
    for (here, there, answers) in [(0, 1, (0, -30)), (1, 0, (-30, 0))] {
        assert_eq!(e.mount("/tmp/m", REMOUNT | here), 0);
        assert_eq!(other.mount("/tmp/m", REMOUNT | there), 0);
        writes(&mut e, &links("self", held), answers.0);
        writes(&mut e, &links(&pid.to_string(), theirs), answers.1);
    }
}
/// A mapping of a memfd, or of shared memory of no name, is on no mount of a
/// namespace: a read-only root does not refuse to write it, and the mount of
/// `/proc`, which runs nothing, does not refuse to run it.
#[test]
fn access_by_a_memfds_mapping_asks_no_mount() {
    const MMAP: u64 = 9;
    const FTRUNCATE: u64 = 77;
    const MEMFD_CREATE: u64 = 319;
    const MEMFD_SECRET: u64 = 447;
    let mut e = Env::new();
    let name = e.put(0, "x");
    let memfd = e.call(MEMFD_CREATE, [name, 0, 0, 0, 0]);
    assert!(memfd >= 0, "{memfd}");
    assert_eq!(e.call(FTRUNCATE, [memfd as u64, 0x1000, 0, 0, 0]), 0);
    let mapped = e.call6(MMAP, [0, 0x1000, 3, 1, memfd as u64, 0]);
    assert!(mapped > 0, "{mapped}");
    let path = format!("/proc/self/map_files/{mapped:x}-{:x}", mapped + 0x1000);
    assert_eq!(e.on(ACCESS, &path, [2, 0]), 0);
    // It may be run if its mode says so, whatever the mount of `/proc` runs.
    assert_eq!(e.on(ACCESS, &path, [1, 0]), 0);
    assert_eq!(e.call(FCHMOD, [memfd as u64, 0o666, 0, 0, 0]), 0);
    assert_eq!(e.on(ACCESS, &path, [1, 0]), -13);
    assert_eq!(e.call(FCHMOD, [memfd as u64, 0o777, 0, 0, 0]), 0);
    assert_eq!(e.on(ACCESS, &path, [1, 0]), 0);
    // So may shared memory of no name, which shows a file anyone may run.
    let shared = e.call6(MMAP, [0, 0x1000, 3, 0x21, u64::MAX, 0]);
    assert!(shared > 0, "{shared}");
    let unnamed = format!("/proc/self/map_files/{shared:x}-{:x}", shared + 0x1000);
    assert_eq!(e.on(ACCESS, &unnamed, [3, 0]), 0);
    // By the mode it has now, which a change through the link gave it.
    let opened = open(&mut e, &unnamed, 2);
    assert_eq!(e.call(FCHMOD, [opened, 0o600, 0, 0, 0]), 0);
    assert_eq!(e.on(ACCESS, &unnamed, [1, 0]), -13);
    assert_eq!(e.call(FCHMOD, [opened, 0o777, 0, 0, 0]), 0);
    // A `memfd_secret` file's file system runs nothing: as before.
    let secret = e.call(MEMFD_SECRET, [0, 0, 0, 0, 0]);
    assert!(secret >= 0, "{secret}");
    assert_eq!(e.call(FTRUNCATE, [secret as u64, 0x1000, 0, 0, 0]), 0);
    assert_eq!(e.call(FCHMOD, [secret as u64, 0o700, 0, 0, 0]), 0);
    let kept = e.call6(MMAP, [0, 0x1000, 3, 1, secret as u64, 0]);
    assert!(kept > 0, "{kept}");
    let kept = format!("/proc/self/map_files/{kept:x}-{:x}", kept + 0x1000);
    assert_eq!(e.on(ACCESS, &kept, [1, 0]), -13);
    assert_eq!(e.mount("/", 0x21), 0);
    assert_eq!(e.on(ACCESS, "/tmp", [2, 0]), -30);
    assert_eq!(e.on(ACCESS, &path, [2, 0]), 0);
    assert_eq!(e.on(ACCESS, &unnamed, [3, 0]), 0);
}
/// An `fdinfo` held open and read again shows each change at once, as one
/// opened now does: whatever of its number, the description and the file's own
/// kind changed, nothing of an earlier read is left.
#[test]
fn a_read_again_of_an_fdinfo_shows_each_change() {
    const READ: u64 = 0;
    const WRITE: u64 = 1;
    const DUP2: u64 = 33;
    const FCNTL: u64 = 72;
    const FLOCK: u64 = 73;
    const EPOLL_CTL: u64 = 233;
    const INOTIFY_ADD_WATCH: u64 = 254;
    const TIMERFD_SETTIME: u64 = 286;
    const SIGNALFD4: u64 = 289;
    const SCRATCH: u64 = OUT + 0x1000;
    const SHOWN: u64 = 50;
    let mut e = Env::new();
    let put = |e: &Env, words: &[u64]| {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        e.m.write(GuestAddr(SCRATCH), &bytes).unwrap();
        SCRATCH
    };
    let first = open(&mut e, "/tmp/m/f", 0);
    assert_eq!(e.call(DUP2, [first, SHOWN, 0, 0, 0]), SHOWN as i64);
    let path = format!("/proc/self/fdinfo/{SHOWN}");
    let held = open(&mut e, &path, 0);
    // What is there now, by both; the time a timer has left goes on.
    let now = |e: &mut Env| {
        let fresh = open(e, &path, 0);
        let [by_held, by_fresh] = [held, fresh].map(|fd| {
            let length = e.call(PREAD, [fd, OUT, ROOM, 0, 0]);
            let text = text(e, length);
            let lines = text.lines().filter(|line| !line.starts_with("it_value"));
            lines.map(|line| format!("{line}\n")).collect::<String>()
        });
        assert_eq!(e.call(CLOSE, [fresh, 0, 0, 0, 0]), 0);
        assert_eq!(by_held, by_fresh);
        by_held
    };
    let mut before = now(&mut e);
    let mut changed = |e: &mut Env, what: &str, result: i64| {
        assert!(result >= 0, "{what}: {result}");
        let after = now(e);
        assert_ne!(after, before, "{what}");
        before = after;
    };
    let done = e.call(LSEEK, [SHOWN, 7, 0, 0, 0]);
    changed(&mut e, "the position", done);
    let done = e.call(LSEEK, [first, 9, 0, 0, 0]);
    changed(&mut e, "the position by a dup", done);
    let done = e.call(FCNTL, [SHOWN, 4, 0o4000, 0, 0]);
    changed(&mut e, "F_SETFL", done);
    let done = e.call(FCNTL, [SHOWN, 2, 1, 0, 0]);
    changed(&mut e, "F_SETFD", done);
    for (what, kind) in [("LOCK_SH", 1), ("LOCK_EX", 2), ("LOCK_UN", 8)] {
        let done = e.call(FLOCK, [SHOWN, kind, 0, 0, 0]);
        changed(&mut e, what, done);
    }
    // F_SETLK and F_OFD_SETLK of a read lock, then none (F_UNLCK).
    for (what, command) in [("F_SETLK", 6), ("F_OFD_SETLK", 37)] {
        for kind in [0, 2] {
            let lock = put(&e, &[kind, 1, 5, 0]);
            let done = e.call(FCNTL, [SHOWN, command, lock, 0, 0]);
            changed(&mut e, what, done);
        }
    }
    for kind in [0, 2] {
        let done = e.call(FCNTL, [SHOWN, 1024, kind, 0, 0]);
        changed(&mut e, "F_SETLEASE", done);
    }
    // Other files under the number: the same file opened again, and those
    // of each kind that has lines of its own, which change.
    let mut under = |e: &mut Env, what: &str, fd: i64| {
        assert!(fd >= 0, "{what}: {fd}");
        let done = e.call(DUP2, [fd as u64, SHOWN, 0, 0, 0]);
        changed(e, what, done);
        assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
        match what {
            "an eventfd" => {
                let more = put(e, &[3]);
                let done = e.call(WRITE, [SHOWN, more, 8, 0, 0]);
                changed(e, "its count", done);
            }
            "a timerfd" => {
                let time = put(e, &[5, 0, 1000, 0]);
                let done = e.call(TIMERFD_SETTIME, [SHOWN, 0, time, 0, 0]);
                changed(e, "its interval", done);
            }
            "a signalfd" => {
                let mask = put(e, &[0x800]);
                let done = e.call(SIGNALFD4, [SHOWN, mask, 8, 0, 0]);
                changed(e, "its mask", done);
            }
            "an epoll" => {
                let event = put(e, &[1, 0]);
                let done = e.call(EPOLL_CTL, [SHOWN, 1, 60, event, 0]);
                changed(e, "its interest", done);
                let event = put(e, &[4, 0]);
                let done = e.call(EPOLL_CTL, [SHOWN, 3, 60, event, 0]);
                changed(e, "its events", done);
            }
            "an inotify" => {
                let name = e.put(0, "/tmp/m/d");
                let done = e.call(INOTIFY_ADD_WATCH, [SHOWN, name, 2, 0, 0]);
                changed(e, "its watch", done);
            }
            _ => {}
        }
    };
    let watched = e.call(290, [1, 0, 0, 0, 0]);
    assert_eq!(e.call(DUP2, [watched as u64, 60, 0, 0, 0]), 60);
    let again = open(&mut e, "/tmp/m/f", 1) as i64;
    under(&mut e, "the file again", again);
    let other = open(&mut e, "/tmp/m/d/g", 1) as i64;
    under(&mut e, "another file", other);
    let made = e.call(290, [1, 0, 0, 0, 0]);
    under(&mut e, "an eventfd", made);
    let made = e.call(283, [1, 0, 0, 0, 0]);
    under(&mut e, "a timerfd", made);
    let mask = put(&e, &[0x200]);
    let made = e.call(SIGNALFD4, [u64::MAX, mask, 8, 0, 0]);
    under(&mut e, "a signalfd", made);
    let made = e.call(291, [0; 5]);
    under(&mut e, "an epoll", made);
    let made = e.call(294, [0; 5]);
    under(&mut e, "an inotify", made);
    // Itself under the number: where it is as the text is made.
    assert_eq!(e.call(DUP2, [held, SHOWN, 0, 0, 0]), SHOWN as i64);
    let pos = |e: &mut Env, length: i64| text(e, length).lines().next().unwrap().to_string();
    let length = e.call(READ, [held, OUT, ROOM, 0, 0]);
    assert_eq!(pos(&mut e, length), "pos:\t0");
    let again = e.call(PREAD, [held, OUT, ROOM, 0, 0]);
    assert_eq!(pos(&mut e, again), format!("pos:\t{length}"));
    assert_eq!(e.call(LSEEK, [held, 0, 1, 0, 0]), length);
    assert_eq!(e.call(CLOSE, [SHOWN, 0, 0, 0, 0]), 0);
    assert_eq!(e.call(PREAD, [held, OUT, ROOM, 0, 0]), -2);
}
/// An `fdinfo` whose number was closed, and found so, has another inode when
/// the number is used again: by name, in a listing and for an open file.
#[test]
fn a_number_used_again_has_another_inode() {
    let mut e = Env::new();
    let inode = |e: &mut Env, call, at: u64| {
        assert_eq!(e.call(call, [at, OUT, 0, 0, 0]), 0);
        e.m.read_u64(GuestAddr(OUT + 8)).unwrap()
    };
    let shown = open(&mut e, "/tmp/m/f", 0);
    let path = format!("/proc/self/fdinfo/{shown}");
    let listed = |e: &mut Env| {
        let directory = open(e, "/proc/self/fdinfo", 0);
        let length = e.call(GETDENTS64, [directory, OUT, ROOM, 0, 0]);
        assert!(length > 0, "{length}");
        let mut bytes = vec![0; length as usize];
        e.m.read(GuestAddr(OUT), &mut bytes).unwrap();
        assert_eq!(e.call(CLOSE, [directory, 0, 0, 0, 0]), 0);
        let mut left = &bytes[..];
        while !left.is_empty() {
            let size = usize::from(u16::from_le_bytes([left[16], left[17]]));
            let name = left[19..size].split(|&b| b == 0).next().unwrap();
            if name == shown.to_string().as_bytes() {
                return u64::from_le_bytes(left[..8].try_into().unwrap());
            }
            left = &left[size..];
        }
        panic!("not listed");
    };
    let mut seen = Vec::new();
    let mut held = Vec::new();
    for _ in 0..3 {
        let fd = open(&mut e, &path, 0);
        let own = inode(&mut e, FSTAT, fd);
        assert!(!seen.contains(&own), "{own} again");
        let name = e.put(0, &path);
        assert_eq!(inode(&mut e, STAT, name), own);
        assert_eq!(listed(&mut e), own);
        seen.push(own);
        held.push(fd);
        assert_eq!(e.call(CLOSE, [shown, 0, 0, 0, 0]), 0);
        assert_eq!(e.on(STAT, &path, [OUT, 0]), -2);
        assert_eq!(open(&mut e, "/tmp/m/f", 0), shown);
        // The open files keep theirs.
        for (&fd, &own) in held.iter().zip(&seen) {
            assert_eq!(inode(&mut e, FSTAT, fd), own);
        }
    }
}
/// `/proc/self/fd` and `fdinfo` are the first thread's: a thread with a
/// table of its own finds there what that one has open, and its own in
/// `/proc/thread-self`.
#[test]
fn a_thread_with_its_own_table_finds_the_first_ones_in_self() {
    const UNSHARE: u64 = 272;
    let mut e = Env::new();
    let first = open(&mut e, "/tmp/m/f", 0);
    assert!(e.call(CLONE, [0x1_0f00, 0, 0, 0, 0]) > 0);
    let (k, t) = e.k.take_child().unwrap();
    let m = std::sync::Arc::clone(&e.m);
    let mut thread = Env { k, t, m };
    assert_eq!(thread.call(UNSHARE, [0x400, 0, 0, 0, 0]), 0);
    assert_eq!(thread.call(CLOSE, [first, 0, 0, 0, 0]), 0);
    let own = open(&mut thread, "/dev/null", 0);
    let own = thread.call(DUP, [own, 0, 0, 0, 0]) as u64;
    assert_ne!(own, first);
    for (directory, n, there) in [
        ("self", first, true),
        ("self", own, false),
        ("thread-self", own, true),
    ] {
        let expected = if there { 0 } else { -2 };
        let info = format!("/proc/{directory}/fdinfo/{n}");
        let link = format!("/proc/{directory}/fd/{n}");
        assert_eq!(thread.on(STAT, &info, [OUT, 0]), expected, "{info}");
        assert_eq!(thread.on(LSTAT, &link, [OUT, 0]), expected, "{link}");
        for (path, flags) in [(&info, 0), (&info, PATH_ONLY), (&link, 0)] {
            let fd = thread.on(OPEN, path, [flags, 0]);
            assert_eq!(fd >= 0, there, "{path} {flags:#o}: {fd}");
            if there {
                assert_eq!(thread.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
            } else {
                assert_eq!(fd, -2, "{path} {flags:#o}");
            }
        }
    }
}
/// An `fdinfo` of a closed number of another process is not found with
/// `O_PATH` either.
#[test]
fn another_ones_missing_fdinfo_is_not_found_by_o_path() {
    let mut e = Env::new();
    let (_other, pid) = child(&mut e);
    for flags in [0, PATH_ONLY] {
        for path in ["self".to_owned(), pid.to_string()] {
            let missing = format!("/proc/{path}/fdinfo/99");
            assert_eq!(e.on(OPEN, &missing, [flags, 0]), -2, "{missing} {flags:#o}");
        }
    }
}
/// A process of the number of the one an open file was of is not its task:
/// it does not open again by its link.
#[test]
fn an_open_again_is_not_of_the_next_one_of_the_number() {
    const CLONE3: u64 = 435;
    for flags in [0, PATH_ONLY] {
        let mut e = Env::new();
        let (mut other, pid) = sharing(&mut e);
        let held = open(&mut e, &format!("/proc/{pid}/fdinfo/0"), flags);
        end(&mut other);
        assert_eq!(e.call(WAIT4, [pid as u64, 0, 0, 0, 0]), pid);
        // struct clone_args, then `set_tid`'s one number.
        let mut words = [0u64; 12];
        (words[0], words[4], words[8], words[9]) = (0x400, 17, OUT + 88, 1);
        words[11] = pid as u64;
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        e.m.write(GuestAddr(OUT), &bytes).unwrap();
        assert_eq!(e.call(CLONE3, [OUT, 88, 0, 0, 0]), pid);
        let link = format!("/proc/self/fd/{held}");
        assert_eq!(e.on(OPEN, &link, [0, 0]), -3, "{flags:#o}");
        open(&mut e, &format!("/proc/{pid}/fdinfo/0"), 0);
    }
}
/// A reaped process whose number a group or a session still has is gone for
/// its files as any other is: they open no more by their links, and what is
/// open reads nothing.
#[test]
fn a_reaped_one_whose_number_is_a_groups_is_gone() {
    const READ: u64 = 0;
    const SETPGID: u64 = 109;
    const SETSID: u64 = 112;
    for of in ["nothing", "a group", "a session"] {
        let mut e = Env::new();
        let (mut other, pid) = sharing(&mut e);
        let number = pid as u64;
        let left = match of {
            "a group" => {
                assert_eq!(e.call(SETPGID, [number, number, 0, 0, 0]), 0);
                let (left, second) = sharing(&mut e);
                assert_eq!(e.call(SETPGID, [second as u64, number, 0, 0, 0]), 0);
                Some(left)
            }
            "a session" => {
                assert_eq!(other.call(SETSID, [0; 5]), pid);
                let (mut left, _) = sharing(&mut other);
                assert_eq!(left.call(SETPGID, [0; 5]), 0);
                Some(left)
            }
            _ => None,
        };
        let held = ["fdinfo/0", "comm", "environ", "fd"]
            .map(|name| open(&mut e, &format!("/proc/{pid}/{name}"), 0));
        end(&mut other);
        assert_eq!(e.call(WAIT4, [number, 0, 0, 0, 0]), pid);
        assert_eq!(e.k.processes.task_ref(pid as u32).is_free(), left.is_none());
        let [info, comm, environ, directory] = held;
        for fd in [info, environ] {
            let link = format!("/proc/self/fd/{fd}");
            assert_eq!(e.on(OPEN, &link, [0, 0]), -3, "{of} {fd}");
        }
        assert_eq!(e.call(READ, [info, OUT, 64, 0, 0]), -2, "{of}");
        assert_eq!(e.call(READ, [comm, OUT, 64, 0, 0]), -3, "{of}");
        assert_eq!(e.call(GETDENTS64, [directory, OUT, ROOM, 0, 0]), -2, "{of}");
    }
}
/// What tells a name that came back from the one before goes with its mount.
#[test]
fn a_mount_that_is_gone_leaves_no_count_of_its_names() {
    const UMOUNT2: u64 = 166;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    let shown = open(&mut e, "/tmp/m/f", 0);
    let path = format!("/tmp/p/self/fdinfo/{shown}");
    let inode = |e: &mut Env| {
        assert_eq!(e.on(STAT, &path, [OUT, 0]), 0);
        e.m.read_u64(GuestAddr(OUT + 8)).unwrap()
    };
    let mut first = None;
    for round in 0..8 {
        let (kind, at) = (e.put(4, "proc"), e.put(5, "/tmp/p"));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
        let before = inode(&mut e);
        // None is another mount's, though its device may have the number.
        assert_eq!(*first.get_or_insert(before), before, "{round}");
        let held = open(&mut e, &path, 0);
        assert_eq!(e.call(CLOSE, [shown, 0, 0, 0, 0]), 0);
        assert_eq!(e.on(STAT, &path, [OUT, 0]), -2);
        assert_eq!(open(&mut e, "/tmp/m/f", 0), shown);
        assert_ne!(inode(&mut e), before, "{round}");
        assert_eq!(e.k.processes.proc_owners().kept(), 1, "{round}");
        assert_eq!(e.call(CLOSE, [held, 0, 0, 0, 0]), 0);
        assert_eq!(e.on(UMOUNT2, "/tmp/p", [0, 0]), 0);
    }
}
/// The maps of a process read as empty once it is a zombie, and as `ESRCH`
/// once it was reaped; past its end one reads nothing.
#[test]
fn maps_are_gone_with_their_task() {
    const READ: u64 = 0;
    for file in ["maps", "smaps", "numa_maps", "smaps_rollup"] {
        for late in [false, true] {
            let mut e = Env::new();
            let (mut other, pid) = child(&mut e);
            let path = format!("/proc/{pid}/{file}");
            if late {
                end(&mut other);
                if file == "smaps_rollup" {
                    assert_eq!(e.on(OPEN, &path, [0, 0]), -3);
                    continue;
                }
            }
            let (held, ended) = (open(&mut e, &path, 0), open(&mut e, &path, 0));
            let mut other = Some(other);
            let read = |e: &mut Env, fd| e.call(READ, [fd, OUT, ROOM, 0, 0]);
            // Read just as far as its text goes, and not told of its end.
            let full = open(&mut e, &path, 0);
            let length = e.call(PREAD, [full, OUT, ROOM, 0, 0]) as u64;
            let filled = e.call(READ, [full, OUT, length, 0, 0]) as u64;
            assert_eq!(filled, length);
            while read(&mut e, ended) > 0 {}
            if !late {
                end(other.as_mut().unwrap());
            }
            // Its memory goes with it.
            drop(other.take());
            let empty = if file == "smaps_rollup" { -3 } else { 0 };
            assert_eq!(e.call(PREAD, [held, OUT, ROOM, 0, 0]), empty, "{file}");
            assert_eq!(read(&mut e, held), empty, "{file} {late}");
            assert_eq!(e.call(WAIT4, [pid as u64, 0, 0, 0, 0]), pid);
            let from = open(&mut e, "/proc/self/maps", 0);
            assert!(read(&mut e, from) > 0);
            assert_eq!(e.call(PREAD, [held, OUT, ROOM, 0, 0]), -3, "{file} {late}");
            // The gate area of `numa_maps`, which has no text, was left.
            if !late {
                let gives = if file == "numa_maps" { -3 } else { 0 };
                assert_eq!(read(&mut e, full), gives, "{file}");
            }
            // Nothing is left past its end, unless it never had any.
            if !late {
                assert_eq!(read(&mut e, ended), 0, "{file}");
            }
            assert_eq!(e.call(LSEEK, [ended, 0, 0, 0, 0]), 0, "{file} {late}");
            assert_eq!(read(&mut e, ended), -3, "{file} {late}");
        }
    }
}
/// A file whose read is not `seq_file`'s is made again for a read that goes on
/// too, and the others give what they have made.
#[test]
fn a_read_that_goes_on_after_the_end_of_the_task() {
    const READ: u64 = 0;
    let rows = [
        ("cmdline", -3),
        ("coredump_filter", -3),
        ("loginuid", -3),
        ("oom_adj", -3),
        ("oom_score_adj", -3),
        ("sessionid", -3),
        ("stat", 1),
        ("status", 1),
        ("limits", 1),
    ];
    let mut e = Env::new();
    let (mut other, pid) = child(&mut e);
    let held = rows.map(|(name, _)| open(&mut e, &format!("/proc/{pid}/{name}"), 0));
    for fd in held {
        e.call(READ, [fd, OUT, 1, 0, 0]);
    }
    let offsets = open(&mut e, &format!("/proc/{pid}/timens_offsets"), 0);
    assert!(e.call(PREAD, [offsets, OUT, 64, 0, 0]) > 0);
    end(&mut other);
    assert_eq!(e.call(PREAD, [offsets, OUT, 64, 0, 0]), 0);
    assert_eq!(e.call(WAIT4, [pid as u64, 0, 0, 0, 0]), pid);
    assert_eq!(e.call(PREAD, [offsets, OUT, 64, 0, 0]), -3);
    for ((name, gives), fd) in rows.into_iter().zip(held) {
        assert_eq!(e.call(READ, [fd, OUT, 1, 0, 0]), gives, "{name}");
    }
}
/// `st_nlink` of a process's directories counts those in them, a `task`'s its
/// threads.
#[test]
fn a_tasks_directories_count_the_ones_in_them() {
    let links = |e: &mut Env, call, of: u64| {
        assert_eq!(e.call(call, [of, OUT, 0, 0, 0]), 0);
        e.m.read_u64(GuestAddr(OUT + 16)).unwrap()
    };
    let mut e = Env::new();
    let (mut other, pid) = child(&mut e);
    let rows = |of: String, all: u64| {
        [
            (of.clone(), 8),
            (format!("{of}/task"), all),
            (format!("{of}/fd"), 2),
            (format!("{of}/fdinfo"), 2),
            (format!("{of}/ns"), 2),
        ]
    };
    let mut held = Vec::new();
    let own = [
        ("/proc/thread-self".into(), 6),
        ("/proc/self/task/1".into(), 6),
    ];
    let another = [(format!("/proc/{pid}/task/{pid}"), 6)];
    let all = rows("/proc/self".into(), 3);
    for (path, count) in all
        .into_iter()
        .chain(rows(format!("/proc/{pid}"), 3))
        .chain(own)
        .chain(another)
    {
        let at = e.put(0, &path);
        assert_eq!(links(&mut e, STAT, at), count, "{path}");
        let fd = open(&mut e, &path, 0);
        assert_eq!(links(&mut e, FSTAT, fd), count, "{path}");
        held.push((path, count, fd));
    }
    end(&mut other);
    assert_eq!(e.call(WAIT4, [pid as u64, 0, 0, 0, 0]), pid);
    for (path, count, fd) in held {
        if path.ends_with("/fd") && path.contains(&pid.to_string()) {
            continue;
        }
        let gone = path == format!("/proc/{pid}/task");
        let count = if gone { 2 } else { count };
        assert_eq!(links(&mut e, FSTAT, fd), count, "{path}, held");
    }
}
/// An open with `O_NOFOLLOW` of a link, one of a process's directory too, is
/// `ELOOP`, or `ENOTDIR` where it asks for a directory, and with `O_PATH` the link
/// itself. Whether the caller may look at the process is asked where a link is
/// followed: only the directories of descriptors, which others may not search, ask
/// it of a name. `ns` is searched by all and read by its owner.
#[test]
fn a_link_that_an_open_does_not_follow_asks_for_no_look_at_its_process() {
    const NOFOLLOW: u64 = 0o400_000;
    const DIRECTORY: u64 = 0o200_000;
    const OK: i64 = 0;
    const ENOENT: i64 = -2;
    const EACCES: i64 = -13;
    const ENOTDIR: i64 = -20;
    const ELOOP: i64 = -40;
    let not_followed = [ELOOP, ENOTDIR, OK, OK];
    let refused = [ELOOP, ENOTDIR, OK, EACCES];
    for (user, links, descriptors, held) in [
        (0, not_followed, not_followed, [OK, ENOTDIR, OK, OK]),
        (1000, refused, [EACCES; 4], [EACCES; 4]),
    ] {
        let mut e = Env::new();
        e.make("/tmp/file");
        let (to, at) = (e.put(4, "/tmp/file"), e.put(5, "/tmp/link"));
        assert_eq!(e.call(SYMLINK, [to, at, 0, 0, 0]), 0);
        let fd = open(&mut e, "/tmp/file", 0);
        let (mut other, _) = sharing(&mut e);
        let pid = e.call(39, [0; 5]);
        if user != 0 {
            assert_eq!(other.call(SETRESUID, [user, user, user, 0, 0]), 0);
        }
        let of = format!("/proc/{pid}");
        let directory = match user {
            0 => [OK; 4],
            _ => [EACCES, EACCES, OK, EACCES],
        };
        for (path, wanted) in [
            ("/tmp/link".to_owned(), not_followed),
            ("/proc/self".to_owned(), not_followed),
            ("/dev/fd".to_owned(), not_followed),
            (format!("{of}/cwd"), links),
            (format!("{of}/root"), links),
            (format!("{of}/ns/uts"), links),
            (format!("{of}/ns/none"), [ENOENT; 4]),
            (format!("{of}/fd/{fd}"), descriptors),
            (format!("{of}/fdinfo/{fd}"), held),
            (format!("{of}/ns"), directory),
            (format!("{of}/fd"), directory),
        ] {
            let flags = [NOFOLLOW, NOFOLLOW | DIRECTORY, LINK_ITSELF, 0];
            let got = flags.map(|flags| other.on(OPEN, &path, [flags, 0]).min(0));
            assert_eq!(got, wanted, "{path} as {user}");
            // To read the link itself is to look at its process.
            if wanted == links && path.starts_with(&of) {
                let itself = open(&mut other, &path, LINK_ITSELF);
                let name = other.put(6, "");
                let read = other.call(267, [itself, name, OUT, ROOM, 0]);
                assert_eq!(read.min(0), wanted[3], "{path} as {user}");
            }
        }
    }
}
