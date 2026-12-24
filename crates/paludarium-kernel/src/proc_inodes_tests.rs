//! The inode numbers of `/proc`'s files through system calls. The expected
//! results are Linux 7.4's.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const OUT: u64 = 0x60_4000;
const ROOM: u64 = 0x1000;
const READ: u64 = 0;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const STAT: u64 = 4;
const FSTAT: u64 = 5;
const LSTAT: u64 = 6;
const MKDIR: u64 = 83;
const MOUNT: u64 = 165;
const GETDENTS64: u64 = 217;
const WATCH: u64 = 254;
const INOTIFY: u64 = 294;
const PATH_ONLY: u64 = 0o10_000_000;

fn written(e: &Env) -> u64 {
    e.m.read_u64(GuestAddr(OUT + 8)).unwrap()
}
fn number(e: &mut Env, call: u64, path: &str) -> u64 {
    assert_eq!(e.on(call, path, [OUT, 0]), 0, "{path}");
    written(e)
}
/// The number of the file at `path`, opened with `flags`.
fn opened(e: &mut Env, path: &str, flags: u64) -> u64 {
    let fd = e.on(OPEN, path, [flags, 0]);
    assert!(fd >= 0, "{path}: {fd}");
    assert_eq!(e.call(FSTAT, [fd as u64, OUT, 0, 0, 0]), 0);
    let number = written(e);
    assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
    number
}
/// The names in `directory` with the numbers its listing gives.
fn listed(e: &mut Env, directory: &str) -> Vec<(String, u64)> {
    let fd = e.on(OPEN, directory, [0, 0]) as u64;
    let mut found = Vec::new();
    loop {
        let length = e.call(GETDENTS64, [fd, OUT, ROOM, 0, 0]);
        assert!(length >= 0, "{directory}: {length}");
        if length == 0 {
            break;
        }
        let mut bytes = vec![0; length as usize];
        e.m.read(GuestAddr(OUT), &mut bytes).unwrap();
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let size = usize::from(u16::from_le_bytes([rest[16], rest[17]]));
            let name: Vec<u8> = rest[19..].iter().copied().take_while(|&b| b != 0).collect();
            let inode = u64::from_le_bytes(rest[..8].try_into().unwrap());
            found.push((String::from_utf8(name).unwrap(), inode));
            rest = &rest[size..];
        }
    }
    assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
    found
}

#[test]
fn a_listing_gives_the_numbers_stat_does_and_no_two_files_one() {
    let mut e = Env::new();
    let mut all: Vec<(u64, String)> = Vec::new();
    for (directory, above) in [
        ("/proc", "/proc"),
        ("/proc/sysvipc", "/proc"),
        ("/proc/sys", "/proc"),
        ("/proc/sys/kernel", "/proc/sys"),
        ("/proc/self", "/proc"),
        ("/proc/self/fd", "/proc/1"),
        ("/proc/self/fdinfo", "/proc/1"),
        ("/proc/self/ns", "/proc/1"),
        ("/proc/self/task", "/proc/1"),
        ("/proc/net", "/proc/1"),
        ("/proc/thread-self", "/proc/1/task"),
        ("/proc/1/task/1/fd", "/proc/thread-self"),
    ] {
        for (name, inode) in listed(&mut e, directory) {
            let path = match &name[..] {
                "." => directory.to_owned(),
                ".." => above.to_owned(),
                _ => format!("{directory}/{name}"),
            };
            // The descriptor the listing itself is of, and what is not there
            // without a network.
            if e.on(LSTAT, &path, [OUT, 0]) != 0 {
                continue;
            }
            let call = if name.starts_with('.') { STAT } else { LSTAT };
            assert_eq!(number(&mut e, call, &path), inode, "{path}");
            assert_ne!(inode, 0, "{path}");
            if !name.starts_with('.') {
                all.push((inode, path));
            }
        }
    }
    assert!(all.len() > 150, "{}", all.len());
    all.sort();
    for two in all.windows(2) {
        assert_ne!(two[0].0, two[1].0, "{two:?}");
    }
    assert_eq!(number(&mut e, STAT, "/proc"), 1);
}
#[test]
fn an_open_file_has_the_number_of_its_path() {
    let mut e = Env::new();
    let mut paths: Vec<String> = Vec::new();
    for directory in [
        "/proc",
        "/proc/sysvipc",
        "/proc/sys",
        "/proc/self",
        "/proc/net",
    ] {
        for (name, _) in listed(&mut e, directory) {
            // `clear_refs` opens for writing alone.
            if !name.starts_with('.') && name != "clear_refs" {
                paths.push(format!("{directory}/{name}"));
            }
        }
    }
    paths.extend(["/proc", "/proc/sys/kernel/ostype", "/proc/self/fdinfo/0"].map(String::from));
    let mut looked = 0;
    for path in &paths {
        if e.on(STAT, path, [OUT, 0]) != 0 {
            continue;
        }
        let inode = written(&e);
        assert_eq!(opened(&mut e, path, PATH_ONLY), inode, "{path}");
        let fd = e.on(OPEN, path, [0, 0]);
        if fd >= 0 {
            assert_eq!(e.call(FSTAT, [fd as u64, OUT, 0, 0, 0]), 0);
            assert_eq!(written(&e), inode, "{path}");
            assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
            looked += 1;
        }
    }
    assert!(looked > 80, "{looked}");
}
#[test]
fn another_proc_file_system_has_its_own_of_processes_and_sysctls() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    let (kind, at) = (e.put(4, "proc"), e.put(5, "/tmp/p"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    for (name, same) in [
        ("", true),
        ("/loadavg", true),
        ("/sysvipc", true),
        ("/net/dev", true),
        ("/self/ns/uts", true),
        ("/self", false),
        ("/self/stat", false),
        ("/self/fd", false),
        ("/sys/kernel/ostype", false),
    ] {
        let first = number(&mut e, STAT, &format!("/proc{name}"));
        let path = format!("/tmp/p{name}");
        let second = number(&mut e, STAT, &path);
        assert_eq!(first == second, same, "{name}");
        assert_eq!(opened(&mut e, &path, 0), second, "{name}");
    }
    let stat = number(&mut e, STAT, "/tmp/p/self/stat");
    let names = listed(&mut e, "/tmp/p/self");
    assert!(names.contains(&("stat".into(), stat)));
}
#[test]
fn a_watch_of_one_file_is_not_told_of_another() {
    let mut e = Env::new();
    let fd = e.call(INOTIFY, [0o4000, 0, 0, 0, 0]) as u64;
    let mut watch = |path: &str| {
        let path = e.put(0, path);
        e.call(WATCH, [fd, path, 1, 0, 0])
    };
    let (first, second) = (watch("/proc/loadavg"), watch("/proc/version"));
    assert!(first > 0 && second > 0 && first != second);
    let read = |e: &mut Env, path: &str| {
        let file = e.on(OPEN, path, [0, 0]) as u64;
        assert!(e.call(READ, [file, OUT, 8, 0, 0]) > 0, "{path}");
    };
    read(&mut e, "/proc/uptime");
    assert_eq!(e.call(READ, [fd, OUT, ROOM, 0, 0]), -11);
    read(&mut e, "/proc/version");
    assert_eq!(e.call(READ, [fd, OUT, ROOM, 0, 0]), 16);
    let mut told = [0; 4];
    e.m.read(GuestAddr(OUT), &mut told).unwrap();
    assert_eq!(i64::from(i32::from_le_bytes(told)), second);
}
/// A working directory entered by way of `self` is the process's that walked
/// there, under its number.
#[test]
fn a_working_directory_through_self_is_the_walkers() {
    const CHDIR: u64 = 80;
    const GETCWD: u64 = 79;
    let mut e = Env::new();
    for (path, place) in [
        ("/proc/self", "/proc/1"),
        ("/proc/self/", "/proc/1"),
        ("/proc/self/fd", "/proc/1/fd"),
        ("/proc/thread-self", "/proc/1/task/1"),
    ] {
        assert_eq!(e.on(CHDIR, path, [0, 0]), 0, "{path}");
        let length = e.call(GETCWD, [OUT, ROOM, 0, 0, 0]);
        let mut at = vec![0; length as usize - 1];
        e.m.read(GuestAddr(OUT), &mut at).unwrap();
        assert_eq!(String::from_utf8(at).unwrap(), place, "{path}");
        assert_eq!(number(&mut e, STAT, "."), number(&mut e, STAT, place));
    }
}
#[test]
fn a_link_not_followed_has_its_own_number() {
    let mut e = Env::new();
    for link in ["/proc/self", "/proc/thread-self", "/proc/net"] {
        let own = number(&mut e, LSTAT, link);
        let leads_to = number(&mut e, STAT, link);
        assert_ne!(own, leads_to, "{link}");
        // A slash follows it.
        assert_eq!(number(&mut e, LSTAT, &format!("{link}/")), leads_to);
    }
}
/// `fstat` of a descriptor of a link itself is `lstat` of its path, whole.
#[test]
fn a_link_opened_itself_has_the_status_of_its_path() {
    const LINK: u64 = PATH_ONLY | 0o400_000;
    let mut e = Env::new();
    assert_eq!(e.on(OPEN, "/tmp/m/f", [0, 0]), 3);
    for link in [
        "/proc/self",
        "/proc/thread-self",
        "/proc/net",
        "/proc/mounts",
        "/proc/self/fd/3",
        "/proc/self/exe",
        "/proc/self/cwd",
        "/proc/self/root",
        "/proc/self/ns/net",
        "/proc/thread-self/cwd",
        "/proc/thread-self/fd/3",
        "/proc/1/task/1/ns/uts",
    ] {
        let whole = |e: &Env| {
            let mut stat = vec![0; 144];
            e.m.read(GuestAddr(OUT), &mut stat).unwrap();
            stat
        };
        assert_ne!(number(&mut e, LSTAT, link), 0, "{link}");
        let by_path = whole(&e);
        opened(&mut e, link, LINK);
        assert_eq!(whole(&e), by_path, "{link}");
    }
}
/// The directories of a thread by each way to them: a descriptor, its `.`
/// and the path have one number, which the first two keep once the thread
/// has ended, and no two ways share one.
#[test]
fn an_ended_threads_directories_keep_their_numbers() {
    const CLONE: u64 = 56;
    const THREAD: u64 = 0x50f00;
    const FSTATAT: u64 = 262;
    let mut e = Env::new();
    let tid = e.call(CLONE, [THREAD, 0, 0, 0, 0]);
    let (mut other, mut thread) = e.k.take_child().unwrap();
    let dot = |e: &mut Env, fd: u64| {
        let path = e.put(0, ".");
        let done = e.call(FSTATAT, [fd, path, OUT, 0, 0]);
        (done, written(e))
    };
    let mut held = Vec::new();
    for way in [
        format!("/proc/{tid}"),
        format!("/proc/1/task/{tid}"),
        format!("/proc/{tid}/task/{tid}"),
    ] {
        for below in ["", "/ns", "/fd"] {
            let path = format!("{way}{below}");
            let own = number(&mut e, LSTAT, &path);
            let fd = e.on(OPEN, &path, [0, 0]) as u64;
            assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0, "{path}");
            assert_eq!(written(&e), own, "{path}");
            assert_eq!(dot(&mut e, fd), (0, own), "{path}");
            assert_eq!(listed(&mut e, &path)[0].1, own, "{path}");
            assert!(held.iter().all(|(_, _, seen)| *seen != own), "{path}");
            held.push((path, fd, own));
        }
    }
    other.finish_thread(&mut thread, &e.m);
    drop(other);
    let mut answered = 0;
    for (path, fd, own) in held {
        if e.call(FSTAT, [fd, OUT, 0, 0, 0]) == 0 {
            assert_eq!(written(&e), own, "{path}");
        }
        let (done, inode) = dot(&mut e, fd);
        if done == 0 {
            assert_eq!(inode, own, "{path}: .");
            answered += 1;
        }
    }
    assert!(answered >= 3, "{answered}");
}
