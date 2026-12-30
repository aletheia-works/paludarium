//! What keeps a mount in use (`EBUSY` for `umount2`), and what keeps it or its
//! whole file system from becoming read-only. The expected results are Linux
//! 7.4's.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use crate::own_mount_tests::start_up;
use paludarium_host::HostFs as _;
use paludarium_types::Errno;
use paludarium_vfs::{FileSystem as _, NamespacedFs, mount_flags};
use std::sync::{Arc, Mutex};

const WRITE: u64 = 1;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const MMAP: u64 = 9;
const MUNMAP: u64 = 11;
const CHDIR: u64 = 80;
const RENAME: u64 = 82;
const MKDIR: u64 = 83;
const RMDIR: u64 = 84;
const LINK: u64 = 86;
const UNLINK: u64 = 87;
const SYMLINK: u64 = 88;
const MKNOD: u64 = 133;
const PIVOT_ROOT: u64 = 155;
const CHROOT: u64 = 161;
const MOUNT: u64 = 165;
const UMOUNT2: u64 = 166;
const UNSHARE: u64 = 272;
const OPENAT2: u64 = 437;
const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const MNT_DETACH: u64 = 2;
const O_PATH: u64 = 0o10000000;
const O_NOFOLLOW: u64 = 0o400000;
const O_NONBLOCK: u64 = 0o4000;
const O_TMPFILE: u64 = 0o20200000;
const EBUSY: i64 = -16;
const EROFS: i64 = -30;

fn opened(e: &mut Env, path: &str, flags: u64) -> u64 {
    let fd = e.on(OPEN, path, [flags, 0o600]);
    u64::try_from(fd).unwrap_or_else(|_| panic!("{path} {flags:o}: {fd}"))
}
fn close(e: &mut Env, fd: u64) {
    assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
}
/// A remount of `at` read-only: of the mount, or with `whole` of its file
/// system.
fn read_only(e: &mut Env, at: &str, whole: bool) -> i64 {
    let at = e.put(1, at);
    let only = if whole { 0 } else { MS_BIND };
    e.call(MOUNT, [0, at, 0, MS_REMOUNT | MS_RDONLY | only, 0])
}

type Remount = fn(&NamespacedFs, u64) -> Result<(), Errno>;
/// Another thread's remount that comes once an open found the mount writable,
/// and before it holds write access to it, is through first: the open is
/// `EROFS`, and has not emptied the file.
#[test]
fn an_open_is_refused_by_a_remount_that_comes_before_it_counts() {
    let ways: [(&str, Remount); 3] = [
        ("bind", |fs, id| {
            fs.reconfigure_mount(id, mount_flags::READONLY)
        }),
        ("attributes", |fs, id| {
            fs.set_attributes(id, false, 0, mount_flags::READONLY, None)
        }),
        ("whole", |fs, id| {
            fs.reconfigure(id, true, Some(0), None, &mut |_| Ok(None))
        }),
    ];
    for (way, remount) in ways {
        for flags in [1u64, 0o1001, 0o1000] {
            for again in [false, true] {
                for memory in [true, false] {
                    let label = format!("{way} {flags:o} {again} {memory}");
                    let (mut e, _folder) = start_up("counted");
                    let (at, file) = if memory {
                        ("/tmp/m", "/tmp/m/f")
                    } else {
                        ("/data", "/data/f")
                    };
                    if memory {
                        for dir in ["/tmp", "/tmp/m"] {
                            e.on(MKDIR, dir, [0o755, 0]);
                        }
                        assert_eq!(e.mount("/tmp/m", 0), 0);
                    }
                    let fd = opened(&mut e, file, 0o102);
                    let bytes = e.put(1, "bytes");
                    assert_eq!(e.call(WRITE, [fd, bytes, 5, 0, 0]), 5);
                    close(&mut e, fd);
                    let link = opened(&mut e, file, 0);
                    let named = format!("/proc/self/fd/{link}");
                    let ns = e.k.files.namespaced();
                    let id = ns.mount_id(at.as_bytes());
                    let done = Arc::new(Mutex::new(None));
                    let tell = Arc::clone(&done);
                    crate::page_cache::BEFORE_WRITER.with(|before| {
                        *before.borrow_mut() = Some(Box::new(move || {
                            let other = std::thread::spawn(move || remount(&ns, id));
                            *tell.lock().unwrap() = Some(other.join().unwrap());
                        }));
                    });
                    let got = e.on(OPEN, if again { &named } else { file }, [flags, 0]);
                    assert_eq!(*done.lock().unwrap(), Some(Ok(())), "{label}");
                    assert_eq!(got, EROFS, "{label}");
                    let stat = e.k.files.descriptor(link).unwrap().file.stat().unwrap();
                    assert_eq!(stat.size, 5, "{label}");
                }
            }
        }
    }
}

/// A file of a file system that has no name left is in use as long as anything
/// holds it, however that is, and keeps the file system, not a mount of it, from
/// becoming read-only.
#[test]
fn a_removed_file_in_use_keeps_its_file_system_writable() {
    const PRIVATE: u64 = 2;
    // How it is held, and whether it counts.
    let ways = [
        ("nothing", false),
        ("read", true),
        ("path", true),
        ("mapped", true),
        ("unmapped", false),
        ("another name", false),
        ("renamed over", true),
        ("folder", true),
        ("cwd", true),
        ("fifo", true),
        ("link", true),
        ("unnamed", true),
        ("named since", false),
    ];
    let mut wrong = Vec::new();
    for (way, counts) in ways {
        for whole in [false, true] {
            let mut e = Env::new();
            assert_eq!(e.on(MKDIR, "/tmp/a", [0o755, 0]), 0);
            assert_eq!(e.mount("/tmp/a", 0), 0);
            assert_eq!(e.on(MKNOD, "/tmp/a/f", [0o100644, 0]), 0);
            assert_eq!(e.on(MKNOD, "/tmp/a/fifo", [0o010644, 0]), 0);
            assert_eq!(e.on(MKDIR, "/tmp/a/d", [0o755, 0]), 0);
            assert_eq!(e.two(SYMLINK, "f", "/tmp/a/l"), 0);
            let file = "/tmp/a/f";
            let fd = match way {
                "nothing" | "cwd" => None,
                "path" => Some(opened(&mut e, file, O_PATH)),
                "folder" => Some(opened(&mut e, "/tmp/a/d", 0)),
                "fifo" => Some(opened(&mut e, "/tmp/a/fifo", O_NONBLOCK)),
                "link" => Some(opened(&mut e, "/tmp/a/l", O_PATH | O_NOFOLLOW)),
                "unnamed" | "named since" => {
                    let made = opened(&mut e, "/tmp/a", 2 | O_TMPFILE);
                    let link = format!("/proc/self/fd/{made}");
                    let again = opened(&mut e, &link, 0);
                    if way == "named since" {
                        let (from, to) = (e.put(0, &link), e.put(1, "/tmp/a/new"));
                        let here = (-100i64) as u64;
                        assert_eq!(e.call(265, [here, from, here, to, 0x400]), 0);
                    }
                    close(&mut e, made);
                    Some(again)
                }
                _ => Some(opened(&mut e, file, 0)),
            };
            let mut map = 0;
            match way {
                "mapped" | "unmapped" => {
                    map = e.call(MMAP, [0, 4096, 1, PRIVATE, fd.unwrap()]);
                    assert!(map > 0);
                    if way == "unmapped" {
                        assert_eq!(e.call(MUNMAP, [map as u64, 4096, 0, 0, 0]), 0);
                    }
                }
                "another name" => assert_eq!(e.two(LINK, file, "/tmp/a/g"), 0),
                "renamed over" => {
                    assert_eq!(e.on(MKNOD, "/tmp/a/g", [0o100644, 0]), 0);
                    assert_eq!(e.two(RENAME, "/tmp/a/g", file), 0);
                }
                "cwd" => assert_eq!(e.on(CHDIR, "/tmp/a/d", [0, 0]), 0),
                _ => {}
            }
            let closed = matches!(way, "mapped" | "unmapped");
            if closed {
                close(&mut e, fd.unwrap());
            }
            let gone = match way {
                "folder" | "cwd" => e.on(RMDIR, "/tmp/a/d", [0, 0]),
                "fifo" => e.on(UNLINK, "/tmp/a/fifo", [0, 0]),
                "link" => e.on(UNLINK, "/tmp/a/l", [0, 0]),
                "unnamed" | "named since" | "renamed over" => 0,
                _ => e.on(UNLINK, file, [0, 0]),
            };
            assert_eq!(gone, 0, "{way}");
            let got = read_only(&mut e, "/tmp/a", whole);
            let expected = if whole && counts { EBUSY } else { 0 };
            if got != expected {
                wrong.push(format!("{way} {whole}: {got}"));
            }
            match way {
                "mapped" => assert_eq!(e.call(MUNMAP, [map as u64, 4096, 0, 0, 0]), 0),
                "cwd" => assert_eq!(e.on(CHDIR, "/", [0, 0]), 0),
                _ => {}
            }
            if let Some(fd) = fd.filter(|_| !closed) {
                close(&mut e, fd);
            }
            assert_eq!(read_only(&mut e, "/tmp/a", whole), 0, "{way} {whole}");
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// After `pivot_root`, what a process opened on the old root keeps that in use,
/// whenever it was opened.
#[test]
fn a_file_keeps_a_mount_from_start_up_in_use() {
    let ways = [
        ("/kept", 0),
        ("/kept", O_PATH),
        ("/kept", 1),
        ("/", 0),
        ("/to", O_PATH | O_NOFOLLOW),
        ("/fifo", O_NONBLOCK),
    ];
    let mut wrong = Vec::new();
    for (path, flags) in ways {
        // Before the tmpfs is there, once it is, and by its new name.
        for when in 0..3 {
            let mut e = Env::new();
            assert_eq!(e.on(MKNOD, "/kept", [0o100644, 0]), 0);
            assert_eq!(e.on(MKNOD, "/fifo", [0o010644, 0]), 0);
            assert_eq!(e.two(SYMLINK, "/kept", "/to"), 0);
            assert_eq!(e.on(MKDIR, "/n", [0o755, 0]), 0);
            let mut fd = None;
            if when == 0 {
                fd = Some(opened(&mut e, path, flags));
            }
            assert_eq!(e.mount("/n", 0), 0);
            if when == 1 {
                fd = Some(opened(&mut e, path, flags));
            }
            for dir in ["/n/old", "/n/proc"] {
                assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
            }
            assert_eq!(e.two(PIVOT_ROOT, "/n", "/n/old"), 0);
            assert_eq!(e.on(CHDIR, "/", [0, 0]), 0);
            if when == 2 {
                fd = Some(opened(&mut e, &format!("/old{path}"), flags));
            }
            // All that is on the mount, the last one first.
            let lines = e.k.files.namespaced().mounts();
            for line in lines.iter().rev() {
                let at = std::str::from_utf8(&line.path).unwrap().to_owned();
                if at.starts_with("/old/") {
                    assert_eq!(e.on(UMOUNT2, &at, [MNT_DETACH, 0]), 0, "{at}");
                }
            }
            let got = e.on(UMOUNT2, "/old", [0, 0]);
            if got != EBUSY {
                wrong.push(format!("{path} {flags:o} {when}: {got}"));
                continue;
            }
            close(&mut e, fd.unwrap());
            assert_eq!(e.on(UMOUNT2, "/old", [0, 0]), 0, "{path} {flags:o} {when}");
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// `openat2` with `RESOLVE_*` flags, from a descriptor of a bind mount of `/proc`.
#[test]
fn a_scoped_open_keeps_the_bind_mount_of_proc_it_is_on() {
    const NO_XDEV: u64 = 1;
    const NO_MAGICLINKS: u64 = 2;
    const BENEATH: u64 = 8;
    const IN_ROOT: u64 = 16;
    let mut wrong = Vec::new();
    for (chroot, cwd) in [(false, false), (true, false), (false, true), (true, true)] {
        for resolve in [0, NO_XDEV, NO_MAGICLINKS, BENEATH, IN_ROOT] {
            for (source, name, kept) in [
                ("/proc", "uptime", true),
                ("/proc", "self/stat", true),
                ("/proc", "self/../uptime", true),
                ("/proc", "self", true),
                ("/proc/self", "stat", true),
                ("/proc/self", "fd/../stat", true),
                ("/proc", "../f", false),
            ] {
                if !kept && matches!(resolve, NO_XDEV | BENEATH | IN_ROOT) {
                    continue;
                }
                let label = format!("{chroot} {cwd} {resolve} {source} {name}");
                let mut e = Env::new();
                for dir in ["/tmp/r", "/tmp/r/p"] {
                    assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
                }
                assert_eq!(e.on(MKNOD, "/tmp/r/f", [0o100644, 0]), 0);
                assert_eq!(e.on(MKNOD, "/f", [0o100644, 0]), 0);
                let mut at = "/tmp/r/p";
                assert_eq!(e.bind(source, at), 0);
                if chroot {
                    assert_eq!(e.on(CHROOT, "/tmp/r", [0, 0]), 0);
                    at = "/p";
                }
                let mut dir = opened(&mut e, at, 0);
                if cwd {
                    assert_eq!(e.on(CHDIR, at, [0, 0]), 0);
                    close(&mut e, dir);
                    dir = (-100i64) as u64;
                }
                let path = e.put(0, name);
                let how = e.put(3, "");
                for (i, word) in [0u64, 0, resolve].into_iter().enumerate() {
                    let to = paludarium_types::GuestAddr(how + 8 * i as u64);
                    e.m.write(to, &word.to_le_bytes()).unwrap();
                }
                let fd = e.call(OPENAT2, [dir, path, how, 24, 0]);
                assert!(fd >= 0, "{label}: {fd}");
                if cwd {
                    assert_eq!(e.on(CHDIR, "/", [0, 0]), 0);
                } else {
                    close(&mut e, dir);
                }
                let got = e.on(UMOUNT2, at, [0, 0]);
                if got != if kept { EBUSY } else { 0 } {
                    wrong.push(format!("{label}: {got}"));
                }
                close(&mut e, fd as u64);
                if got == EBUSY {
                    assert_eq!(e.on(UMOUNT2, at, [0, 0]), 0, "{label}");
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A file of `/proc` open for writing keeps the mount it was opened through, a
/// bind mount or the one from start-up, writable, however it was opened again.
#[test]
fn a_file_of_proc_open_for_writing_keeps_its_bind_mount_writable() {
    // The flags it is opened with, and then by its descriptor's link.
    for (flags, again, busy) in [
        (0, None, false),
        (1, None, true),
        (2, None, true),
        (O_PATH, None, false),
        (1, Some(0), false),
        (0, Some(1), true),
        (O_PATH, Some(2), true),
    ] {
        for at in ["/tmp/p", "/proc"] {
            let label = format!("{at} {flags:o} {again:?}");
            let comm = format!("{at}/self/comm");
            let mut e = Env::new();
            if at != "/proc" {
                assert_eq!(e.on(MKDIR, at, [0o755, 0]), 0);
                assert_eq!(e.bind("/proc", at), 0);
            }
            let mut fd = opened(&mut e, &comm, flags);
            if let Some(flags) = again {
                let link = opened(&mut e, &format!("/proc/self/fd/{fd}"), flags);
                close(&mut e, fd);
                fd = link;
            }
            let expected = if busy { EBUSY } else { 0 };
            assert_eq!(read_only(&mut e, at, false), expected, "{label}");
            close(&mut e, fd);
            assert_eq!(read_only(&mut e, at, false), 0, "{label}");
            assert_eq!(e.on(OPEN, &comm, [1, 0]), EROFS, "{label}");
        }
    }
}

/// An open of a queue by its path on a read-only bind mount of `/dev/mqueue`
/// makes none and empties none, and one that asks for neither is let through.
#[test]
fn a_queue_is_neither_made_nor_emptied_on_a_read_only_mount() {
    const CREAT: u64 = 0o100;
    const EXCL: u64 = 0o200;
    const TRUNC: u64 = 0o1000;
    let mut wrong = Vec::new();
    let at = "/tmp/q";
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, at, [0o755, 0]), 0);
    assert_eq!(e.bind("/dev/mqueue", at), 0);
    let (there, new) = (format!("{at}/there"), format!("{at}/new"));
    let fd = opened(&mut e, &there, CREAT);
    assert_eq!(read_only(&mut e, at, false), 0);
    let stat = e.k.files.descriptor(fd).unwrap().file.stat().unwrap();
    let before = stat.size;
    let link = format!("/proc/self/fd/{fd}");
    for (path, flags, expected) in [
        (&new, CREAT, EROFS),
        (&new, CREAT | 1, EROFS),
        (&new, CREAT | EXCL, EROFS),
        (&new, 1, -2),
        (&there, 0, 0),
        (&there, CREAT, 0),
        (&there, CREAT | EXCL, -17),
        (&there, 1, EROFS),
        (&there, CREAT | 2, EROFS),
        (&there, TRUNC, EROFS),
        (&there, TRUNC | 1, EROFS),
        (&format!("{there}/"), 1, -20),
        (&format!("{there}/."), TRUNC, -20),
        (&link, 0, 0),
        (&link, 1, EROFS),
        (&link, TRUNC, EROFS),
    ] {
        let got = e.on(OPEN, path, [flags, 0o600]);
        if got.min(0) != expected {
            wrong.push(format!("{path} {flags:o}: {got}, not {expected}"));
        }
        if got >= 0 {
            close(&mut e, u64::try_from(got).unwrap());
        }
        let stat = e.k.files.descriptor(fd).unwrap().file.stat().unwrap();
        if stat.size != before {
            wrong.push(format!("{path} {flags:o}: emptied"));
        }
    }
    let at = e.put(1, at);
    assert_eq!(e.call(MOUNT, [0, at, 0, MS_REMOUNT | MS_BIND, 0]), 0);
    if e.on(OPEN, &new, [0, 0]) != -2 {
        wrong.push(format!("{new} was made"));
    }
    assert_eq!(wrong, [""; 0]);
}

/// What another process does to a queue's name while an open of it is under way
/// lets the open neither make nor empty one on a read-only mount.
#[test]
fn a_queue_whose_name_changes_is_neither_made_nor_emptied_read_only() {
    const FORK: u64 = 57;
    const MQ_OPEN: u64 = 240;
    const MQ_UNLINK: u64 = 241;
    const TRUNC: u64 = 0o1000;
    for (flags, there, expected) in [
        (0o100, true, EROFS),
        (0o100 | O_NONBLOCK, true, EROFS),
        (0o300, true, -17),
        (0, true, -2),
        (TRUNC, false, -2),
        (TRUNC | 1, false, -2),
        (0o100 | TRUNC, false, EROFS),
    ] {
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/tmp/q", [0o755, 0]), 0);
        assert_eq!(e.bind("/dev/mqueue", "/tmp/q"), 0);
        assert!(e.call(FORK, [0; 5]) > 0);
        let (mut k, t) = e.k.take_child().unwrap();
        let m = k.take_spawn_memory().unwrap();
        let mut other = Env { k, t, m };
        if there {
            let fd = opened(&mut e, "/tmp/q/name", 0o100);
            close(&mut e, fd);
        }
        assert_eq!(read_only(&mut e, "/tmp/q", false), 0);
        let change = move || {
            let name = other.put(0, "name");
            let done = if there {
                other.call(MQ_UNLINK, [name, 0, 0, 0, 0])
            } else {
                other.call(MQ_OPEN, [name, 0o102, 0o600, 0, 0])
            };
            assert!(done >= 0, "{done}");
        };
        crate::page_cache::BEFORE_WRITER.with(|before| {
            *before.borrow_mut() = Some(Box::new(change));
        });
        let got = e.on(OPEN, "/tmp/q/name", [flags, 0o600]);
        assert_eq!(got, expected, "{flags:o} {there}");
        let left = crate::page_cache::BEFORE_WRITER.with(|before| before.borrow_mut().take());
        if left.is_none() {
            // The change came in between: nothing was made since.
            assert_eq!(e.stat("/dev/mqueue/name"), -2, "{flags:o} {there}");
        }
    }
}

/// An open that empties a queue keeps the mount writable until its description
/// does, whichever way it came to the queue.
#[test]
fn a_queue_emptied_keeps_its_mount_writable_until_it_is_open() {
    const TRUNC: u64 = 0o1000;
    for (way, at) in [
        ("path", "/tmp/q"),
        ("descriptor", "/tmp/q"),
        ("link", "/dev/mqueue"),
    ] {
        for late in [false, true] {
            let label = format!("{way} {late}");
            let mut e = Env::new();
            assert_eq!(e.on(MKDIR, "/tmp/q", [0o755, 0]), 0);
            assert_eq!(e.bind("/dev/mqueue", "/tmp/q"), 0);
            let fd = opened(&mut e, "/tmp/q/name", 0o100);
            assert_eq!(e.two(SYMLINK, "/dev/mqueue/name", "/tmp/link"), 0);
            let path = match way {
                "path" => "/tmp/q/name".to_owned(),
                "link" => "/tmp/link".to_owned(),
                _ => format!("/proc/self/fd/{fd}"),
            };
            let ns = e.k.files.namespaced();
            let id = ns.mount_id(at.as_bytes());
            let done = Arc::new(Mutex::new(None));
            let tell = Arc::clone(&done);
            let remount = move || {
                let remount = move || ns.reconfigure_mount(id, mount_flags::READONLY);
                *tell.lock().unwrap() = Some(std::thread::spawn(remount).join().unwrap());
            };
            crate::page_cache::BEFORE_WRITER.with(|before| {
                *before.borrow_mut() = Some(if late && way != "descriptor" {
                    Box::new(move || {
                        crate::page_cache::BEFORE_WRITER
                            .with(|before| *before.borrow_mut() = Some(Box::new(remount)));
                    })
                } else {
                    Box::new(remount)
                });
            });
            let again = opened(&mut e, &path, TRUNC | 1);
            assert_eq!(*done.lock().unwrap(), Some(Err(Errno(16))), "{label}");
            let stat = e.k.files.descriptor(again).unwrap().file.stat().unwrap();
            assert_eq!(stat.size, 0, "{label}");
        }
    }
}

/// `mq_open` and `mq_unlink` go by the queues' filesystem, whatever mounts
/// show it: a read-only mount alone changes nothing for them.
#[test]
fn queues_by_name_ask_whether_their_file_system_is_read_only() {
    const MQ_OPEN: u64 = 240;
    const MQ_UNLINK: u64 = 241;
    const EROFS: i64 = -30;
    const FCHMOD: u64 = 91;
    for whole in [false, true] {
        let refused = |error: i64| if whole { error } else { 0 };
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/tmp/q", [0o755, 0]), 0);
        assert_eq!(e.bind("/dev/mqueue", "/tmp/q"), 0);
        for name in ["there", "gone"] {
            let fd = e.on(MQ_OPEN, name, [0o102, 0o600]);
            close(&mut e, u64::try_from(fd).unwrap());
        }
        let before = e.on(MQ_OPEN, "there", [0, 0]);
        assert_eq!(read_only(&mut e, "/tmp/q", whole), 0, "{whole}");
        for (name, flags, wanted) in [
            ("there", 0, 0),
            ("there", 1, refused(EROFS)),
            ("there", 2, refused(EROFS)),
            ("there", 0o100, 0),
            ("there", 0o102, refused(EROFS)),
            ("there", 0o302, -17),
            ("there", 3, -22),
            ("new", 2, -2),
            ("new", 0o100, refused(EROFS)),
            ("n/w", 0o100, -13),
        ] {
            let fd = e.on(MQ_OPEN, name, [flags, 0o600]);
            assert_eq!(fd.min(0), wanted, "{whole} {name} {flags:o}");
            if fd >= 0 {
                close(&mut e, fd as u64);
            }
        }
        for (name, wanted) in [
            ("gone", refused(EROFS)),
            ("none", if whole { EROFS } else { -2 }),
        ] {
            assert_eq!(e.on(MQ_UNLINK, name, [0, 0]), wanted, "{whole} {name}");
        }
        let before = u64::try_from(before).unwrap();
        let changed = e.call(FCHMOD, [before, 0o640, 0, 0, 0]);
        assert_eq!(changed, refused(EROFS), "{whole}");
    }
}

/// A queue that `mq_open` gave for writing keeps its filesystem writable, and
/// no mount of it in use; so does the call while it makes one.
#[test]
fn a_queue_open_by_name_for_writing_keeps_its_file_system_writable() {
    const MQ_OPEN: u64 = 240;
    const UMOUNT2: u64 = 166;
    const EBUSY: i64 = -16;
    for (flags, wanted) in [(0o100, 0), (0o101, EBUSY), (0o102, EBUSY)] {
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/tmp/q", [0o755, 0]), 0);
        assert_eq!(e.bind("/dev/mqueue", "/tmp/q"), 0);
        assert_eq!(e.on(MKDIR, "/tmp/other", [0o755, 0]), 0);
        assert_eq!(e.bind("/dev/mqueue", "/tmp/other"), 0);
        let ns = e.k.files.namespaced();
        let id = ns.mount_id(b"/tmp/q");
        let done = Arc::new(Mutex::new(None));
        let tell = Arc::clone(&done);
        crate::page_cache::BEFORE_WRITER.with(|before| {
            *before.borrow_mut() = Some(Box::new(move || {
                let remount = move || ns.reconfigure(id, true, Some(0), None, &mut |_| Ok(None));
                *tell.lock().unwrap() = Some(std::thread::spawn(remount).join().unwrap());
            }));
        });
        let fd = u64::try_from(e.on(MQ_OPEN, "name", [flags, 0o600])).unwrap();
        assert_eq!(*done.lock().unwrap(), Some(Err(Errno(16))), "{flags:o}");
        assert_eq!(read_only(&mut e, "/tmp/q", true), wanted, "{flags:o}");
        if wanted != 0 {
            assert_eq!(read_only(&mut e, "/tmp/q", false), 0, "{flags:o}");
        }
        assert_eq!(e.on(UMOUNT2, "/tmp/q", [0, 0]), 0, "{flags:o}");
        close(&mut e, fd);
        assert_eq!(read_only(&mut e, "/tmp/other", true), 0, "{flags:o}");
    }
}

/// Another thread's remount that comes once an open of a file of `/proc` found
/// the mount writable is through first, and the open is `EROFS`.
#[test]
fn an_open_of_proc_is_refused_by_a_remount_that_comes_before_it_counts() {
    for at in ["/proc", "/tmp/p"] {
        for again in [false, true] {
            let label = format!("{at} {again}");
            let mut e = Env::new();
            if at != "/proc" {
                assert_eq!(e.on(MKDIR, at, [0o755, 0]), 0);
                assert_eq!(e.bind("/proc", at), 0);
            }
            let comm = format!("{at}/self/comm");
            let link = opened(&mut e, &comm, 0);
            let named = format!("/proc/self/fd/{link}");
            let ns = e.k.files.namespaced();
            let id = ns.mount_id(at.as_bytes());
            let done = Arc::new(Mutex::new(None));
            let tell = Arc::clone(&done);
            crate::page_cache::BEFORE_WRITER.with(|before| {
                *before.borrow_mut() = Some(Box::new(move || {
                    let remount = move || ns.reconfigure_mount(id, mount_flags::READONLY);
                    *tell.lock().unwrap() = Some(std::thread::spawn(remount).join().unwrap());
                }));
            });
            let got = e.on(OPEN, if again { &named } else { &comm }, [1, 0]);
            assert_eq!(*done.lock().unwrap(), Some(Ok(())), "{label}");
            assert_eq!(got, EROFS, "{label}");
        }
    }
}

/// A file of `/proc` open for writing is on the mount that its walk came to: one
/// opened again by a descriptor's link, or below a folder, on the mount of the
/// first, also once the process has a mount namespace of its own; one opened by
/// a path on that namespace's copy. A mount that covers `/proc` since takes
/// nothing from it.
#[test]
fn a_file_of_proc_open_for_writing_is_on_the_mount_its_walk_came_to() {
    const OPENAT: u64 = 257;
    const CLONE_NEWNS: u64 = 0x2_0000;
    const AT_FDCWD: u64 = (-100i64) as u64;
    let ro = |ns: &NamespacedFs, id| match ns.reconfigure_mount(id, mount_flags::READONLY) {
        Err(Errno(16)) => true,
        got => {
            assert_eq!(got, Ok(()));
            ns.reconfigure_mount(id, 0).unwrap();
            false
        }
    };
    // What is opened before, how again, and whether it counts on the old mount.
    let ways = [
        ("self/comm", 0, "link", true),
        ("self/comm", O_PATH, "link", true),
        ("self/comm", 1, "link", true),
        (".", 0o200000, "folder", true),
        (".", O_PATH, "folder", true),
        (".", 0o200000, "folder/", true),
        (".", 0o200000, "folder, no xdev", true),
        (".", 0o200000, "folder, no magic links", true),
        (".", O_PATH, "path", false),
        (".", O_PATH, "cwd", false),
        (".", O_PATH, "cwd, no magic links", false),
    ];
    let mut wrong = Vec::new();
    for at in ["/proc", "/tmp/p"] {
        for (first, flags, how, old) in ways {
            for covered in [false, true] {
                let label = format!("{at} {first} {flags:o} {how} {covered}");
                let mut e = Env::new();
                assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
                assert_eq!(e.bind("/proc", "/tmp/p"), 0);
                let before = e.k.files.namespaced();
                let id = before.mount_id(at.as_bytes());
                let first = opened(&mut e, &format!("{at}/{first}"), flags);
                if how.starts_with("cwd") {
                    assert_eq!(e.on(CHDIR, at, [0, 0]), 0);
                }
                assert_eq!(e.call(UNSHARE, [CLONE_NEWNS, 0, 0, 0, 0]), 0);
                let after = e.k.files.namespaced();
                let copy = after.mount_id(at.as_bytes());
                assert_ne!(copy, id);
                let dir = if how.starts_with("folder") {
                    first
                } else {
                    AT_FDCWD
                };
                let path = match how {
                    "link" => format!("/proc/self/fd/{first}"),
                    "path" => format!("{at}/self/comm"),
                    "folder/" => "self/../self/comm".into(),
                    _ => "self/comm".into(),
                };
                let path = e.put(0, &path);
                let resolve = match how.split_once(", ") {
                    Some((_, "no xdev")) => 1u64,
                    Some(_) => 2,
                    None => 0,
                };
                let fd = if resolve == 0 {
                    e.call(OPENAT, [dir, path, 1, 0, 0])
                } else {
                    let how = e.put(3, "");
                    for (i, word) in [1, 0, resolve].into_iter().enumerate() {
                        let to = paludarium_types::GuestAddr(how + 8 * i as u64);
                        e.m.write(to, &word.to_le_bytes()).unwrap();
                    }
                    e.call(OPENAT2, [dir, path, how, 24, 0])
                };
                assert!(fd >= 0, "{label}: {fd}");
                close(&mut e, first);
                if covered {
                    let (at, kind) = (e.put(0, at), e.put(1, "proc"));
                    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
                }
                let got = (ro(&before, id), ro(&after, copy));
                if got != (old, !old) {
                    wrong.push(format!("{label}: old {}, own {}", got.0, got.1));
                }
                close(&mut e, fd as u64);
                assert_eq!(
                    (ro(&before, id), ro(&after, copy)),
                    (false, false),
                    "{label}"
                );
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A FIFO's open end holds the FIFO its lookup found, though the name went or
/// is another's by the time the other end is there.
#[test]
fn a_fifo_opened_holds_the_one_its_name_led_to() {
    for replaced in [false, true] {
        let mut e = Env::new();
        assert_eq!(e.mount("/tmp/m", 0), 0);
        for name in ["/tmp/m/f", "/tmp/m/g"] {
            assert_eq!(e.on(MKNOD, name, [0o010644, 0]), 0);
        }
        let ns = e.k.files.namespaced();
        crate::page_cache::BEFORE_WRITER.with(|before| {
            *before.borrow_mut() = Some(Box::new(move || {
                if replaced {
                    ns.rename(b"/tmp/m/g", b"/tmp/m/f").unwrap();
                } else {
                    ns.unlink(b"/tmp/m/f", false).unwrap();
                }
            }));
        });
        let fd = opened(&mut e, "/tmp/m/f", 2);
        assert_eq!(e.on(UMOUNT2, "/tmp/m", [0, 0]), EBUSY, "{replaced}");
        assert_eq!(read_only(&mut e, "/tmp/m", true), EBUSY, "{replaced}");
        close(&mut e, fd);
        assert_eq!(read_only(&mut e, "/tmp/m", true), 0, "{replaced}");
    }
}

/// A remount beside an open that makes a file: one before the file is made has
/// the open refused, with no file left; one after it is `EBUSY`. Linux may let
/// one in between too, and leaves the file then: of 5168 opens that 7.4 refused
/// 1788 did, but none that only read.
#[test]
fn an_open_refused_by_a_remount_leaves_no_new_file() {
    const O_CREAT: u64 = 0o100;
    const O_EXCL: u64 = 0o200;
    type Hook = Box<dyn FnOnce()>;
    fn at_writer(run: Hook) {
        crate::page_cache::BEFORE_WRITER.with(|before| *before.borrow_mut() = Some(run));
    }
    for memory in [true, false] {
        for flags in [O_CREAT, O_CREAT | 1, O_CREAT | O_EXCL | 2, O_CREAT | 0o1001] {
            for there in [false, true] {
                for late in [false, true] {
                    // One that only reads takes no access of its own.
                    let reads = flags & 3 == 0;
                    if late && reads {
                        continue;
                    }
                    let label = format!("{memory} {flags:o} {there} {late}");
                    let (mut e, _folder) = start_up("making");
                    let at = if memory { "/tmp/m" } else { "/data" };
                    if memory {
                        for dir in ["/tmp", "/tmp/m"] {
                            e.on(MKDIR, dir, [0o755, 0]);
                        }
                        assert_eq!(e.mount(at, 0), 0);
                    }
                    let file = format!("{at}/new");
                    if there {
                        assert_eq!(e.on(MKNOD, &file, [0o100644, 0]), 0);
                    }
                    let ns = e.k.files.namespaced();
                    let id = ns.mount_id(at.as_bytes());
                    let done = Arc::new(Mutex::new(None));
                    let tell = Arc::clone(&done);
                    let remount: Hook = Box::new(move || {
                        let remount = move || ns.reconfigure_mount(id, mount_flags::READONLY);
                        *tell.lock().unwrap() = Some(std::thread::spawn(remount).join().unwrap());
                    });
                    at_writer(if late {
                        Box::new(move || at_writer(remount))
                    } else {
                        remount
                    });
                    let got = e.on(OPEN, &file, [flags, 0o600]);
                    crate::page_cache::BEFORE_WRITER.with(|before| before.borrow_mut().take());
                    let found =
                        e.k.files
                            .fs()
                            .whole()
                            .metadata(file.as_bytes(), false)
                            .is_ok();
                    let done = *done.lock().unwrap();
                    if there && flags & O_EXCL != 0 {
                        assert_eq!(got, -17, "{label}");
                    } else if late {
                        assert_eq!(done, Some(Err(Errno(16))), "{label}");
                        assert!(got >= 0, "{label}: {got}");
                        assert!(found, "{label}");
                    } else {
                        assert_eq!(done, Some(Ok(())), "{label}");
                        if there && reads {
                            assert!(got >= 0, "{label}: {got}");
                        } else {
                            assert_eq!(got, EROFS, "{label}");
                        }
                        assert_eq!(found, there, "{label}");
                    }
                }
            }
        }
    }
}

/// An open that finds no descriptor free leaves the next call as it was: a path
/// in `/proc` leads to what is mounted there.
#[test]
fn an_open_without_a_free_descriptor_leaves_the_next_call_alone() {
    const PRLIMIT64: u64 = 302;
    const NOFILE: u64 = 7;
    let mut e = Env::new();
    let (at, kind) = (e.put(0, "/tmp/p"), e.put(1, "proc"));
    e.on(MKDIR, "/tmp/p", [0o755, 0]);
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    let dir = opened(&mut e, "/tmp/p", 0o200000);
    let limit = e.put(3, "");
    let set = |e: &mut Env, files: u64| {
        for i in 0..2 {
            let to = paludarium_types::GuestAddr(limit + 8 * i);
            e.m.write(to, &files.to_le_bytes()).unwrap();
        }
        assert_eq!(e.call(PRLIMIT64, [0, NOFILE, limit, 0, 0]), 0);
    };
    set(&mut e, dir + 1);
    let (path, how) = (e.put(0, "uptime"), e.put(2, ""));
    for (i, word) in [0u64, 0, 2].into_iter().enumerate() {
        let to = paludarium_types::GuestAddr(how + 8 * i as u64);
        e.m.write(to, &word.to_le_bytes()).unwrap();
    }
    assert_eq!(e.call(OPENAT2, [dir, path, how, 24, 0]), -24);
    assert!(!crate::proc_mounts::own_paths());
}

/// An open that may make a file gives `EISDIR` for a directory that is there on
/// a read-only mount, from start-up or not.
#[test]
fn a_directory_there_is_not_made_on_a_read_only_mount() {
    const CREAT: u64 = 0o100;
    let (mut e, _folder) = start_up("directory-made");
    assert_eq!(e.on(MKDIR, "/m", [0o755, 0]), 0);
    let (at, kind) = (e.put(0, "/m"), e.put(1, "tmpfs"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    for mount in ["/data", "/m"] {
        let directory = format!("{mount}/d");
        assert_eq!(e.on(MKDIR, &directory, [0o755, 0]), 0);
        assert_eq!(read_only(&mut e, mount, false), 0);
        for flags in [CREAT, CREAT | 1] {
            let got = e.on(OPEN, &directory, [flags, 0o600]);
            assert_eq!(got, -21, "{mount} {flags:o}");
        }
    }
}

/// An open to write of a file of `/proc` goes by one mount, the one its walk
/// ends on: that alone tells whether it may write, and that alone stays
/// writable then, whichever way the open came and whichever other mounts of the
/// file system are read-only or covered.
#[test]
fn one_mount_tells_whether_an_open_may_write_and_counts_it() {
    const OPENAT: u64 = 257;
    const CLONE_NEWNS: u64 = 0x2_0000;
    const CWD: &str = "";
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum On {
        /// The mount that the first descriptor is on.
        First,
        /// The one at its place in the caller's namespace.
        Place,
        /// The caller's `/proc`.
        Proc,
    }
    use On::{First, Place, Proc};
    // What is opened before, the name then, the `RESOLVE_*` flags, and the
    // mount it ends on.
    let ways = [
        // Of the folder.
        (".", "self/comm", 0, First),
        (".", "./self//comm", 0, First),
        (".", "self/../self/comm", 0, First),
        (".", "thread-self/comm", 0, First),
        (".", "self/task/../comm", 0, First),
        (".", "self/comm", 1, First),
        (".", "self/comm", 2, First),
        (".", "self/comm", 8, First),
        (".", "self/comm", 16, First),
        (".", "/self/comm", 16, First),
        (".", "../self/comm", 16, First),
        (".", "/../self/../self/comm", 16, First),
        // Of one below the mount's root.
        ("self", "comm", 0, First),
        ("self", "../self/comm", 0, First),
        ("self", "/comm", 16, First),
        ("self", "../comm", 16, First),
        ("self/task", "../../self/comm", 0, First),
        // By a link of a process's directory to another mount.
        (".", "self/root/proc/self/comm", 0, Proc),
        ("self", "root/proc/self/comm", 0, Proc),
        // By a descriptor's link.
        ("self/comm", "/proc/self/fd/N", 0, First),
        // By a path, whatever the folder is.
        (".", "/proc/self/comm", 0, Proc),
        (".", "AT/self/comm", 0, Place),
        (CWD, "/proc/self/comm", 0, Proc),
        (CWD, "AT/self/comm", 0, Place),
        (CWD, "AT/self/comm", 2, Place),
        // After `chroot`.
        (CWD, "/self/comm", 0, Place),
    ];
    let mut wrong = Vec::new();
    for at in ["/proc", "/tmp/p"] {
        for (first, name, resolve, on) in ways {
            // No walk goes on past such a link in a bind mount yet.
            if at != "/proc" && name.contains("root/") {
                continue;
            }
            // Which mounts are read-only when it is opened, one bit for each.
            for case in 0..(2 * 2 * 8) {
                let (own, covered, only) = (case & 1 != 0, case & 2 != 0, case >> 2);
                // What covers the place is what a path finds there.
                if covered && on != First {
                    continue;
                }
                // A walk from a covered folder of the caller's namespace goes on in
                // what covers it yet (limitations.md), but for a scoped one or
                // the like in a bind mount.
                let known = resolve == 0 || at == "/proc";
                if covered && !own && known && first != "self/comm" {
                    continue;
                }
                let label =
                    format!("{at} {first} {name} {resolve} own {own} covered {covered} {only:b}");
                let mut e = Env::new();
                assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
                assert_eq!(e.bind("/proc", "/tmp/p"), 0);
                let before = e.k.files.namespaced();
                let id = before.mount_id(at.as_bytes());
                let fd = (first != CWD).then(|| {
                    let folder = if first.ends_with("comm") { 0 } else { 0o200000 };
                    opened(&mut e, &format!("{at}/{first}"), folder)
                });
                if own {
                    assert_eq!(e.call(UNSHARE, [CLONE_NEWNS, 0, 0, 0, 0]), 0);
                }
                let after = e.k.files.namespaced();
                let mounts = [
                    (&before, id),
                    (&after, after.mount_id(at.as_bytes())),
                    (&after, after.mount_id(b"/proc")),
                ];
                let on = mounts[on as usize].1;
                if name == "/self/comm" && first == CWD {
                    assert_eq!(e.on(CHROOT, at, [0, 0]), 0);
                }
                if covered {
                    let (at, kind) = (e.put(0, at), e.put(1, "proc"));
                    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
                }
                let mut shut = Vec::new();
                for (bit, (ns, id)) in mounts.iter().enumerate() {
                    if only & 1 << bit != 0 {
                        ns.reconfigure_mount(*id, mount_flags::READONLY).unwrap();
                        shut.push(*id);
                    }
                }
                let name = name.replace("AT", at);
                let name = name.replace('N', &fd.unwrap_or_default().to_string());
                let path = e.put(0, &name);
                let dir = fd.unwrap_or((-100i64) as u64);
                let got = if resolve == 0 {
                    e.call(OPENAT, [dir, path, 1, 0, 0])
                } else {
                    let how = e.put(3, "");
                    for (i, word) in [1u64, 0, resolve].into_iter().enumerate() {
                        let to = paludarium_types::GuestAddr(how + 8 * i as u64);
                        e.m.write(to, &word.to_le_bytes()).unwrap();
                    }
                    e.call(OPENAT2, [dir, path, how, 24, 0])
                };
                if shut.contains(&on) {
                    if got != EROFS {
                        wrong.push(format!("{label}: {got}, not EROFS"));
                    }
                    continue;
                }
                if got < 0 {
                    wrong.push(format!("{label}: {got}"));
                    continue;
                }
                for (ns, id) in mounts {
                    let busy = ns.reconfigure_mount(id, mount_flags::READONLY).is_err();
                    if busy != (id == on) {
                        wrong.push(format!("{label}: mount {id} busy {busy}, on {on}"));
                    }
                }
            }
        }
    }
    let shown = &wrong[..wrong.len().min(40)];
    assert!(wrong.is_empty(), "{} wrong: {shown:#?}", wrong.len());
}

/// An open that may make a file on a read-only mount answers as on a writable
/// one, but for a name it would make there (`EROFS`): on a host's folder and
/// on a tmpfs.
#[test]
fn a_read_only_mount_refuses_only_what_a_writable_one_makes() {
    const CREAT: u64 = 0o100;
    let (mut e, _folder) = start_up("same-walk");
    assert_eq!(e.on(MKDIR, "/m", [0o755, 0]), 0);
    let (at, kind) = (e.put(0, "/m"), e.put(1, "tmpfs"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    let long = "l".repeat(200);
    let longer = "l".repeat(256);
    for mount in ["/data", "/m"] {
        let fd = opened(&mut e, &format!("{mount}/file"), CREAT);
        close(&mut e, fd);
        assert_eq!(e.on(MKDIR, &format!("{mount}/d"), [0o755, 0]), 0);
        let mut links: Vec<_> = [
            ("loop", "loop"),
            ("to-new", "new"),
            ("to-absent", "absent/new"),
            ("to-slash", "new/"),
            ("to-file", "file"),
            ("to-file-slash", "file/"),
            ("to-longer-slash", &format!("{longer}/")[1..]),
            ("n0", "new"),
            ("d0", "d"),
            ("d/leaf", "new"),
        ]
        .map(|(name, text)| (name.to_owned(), text.to_owned()))
        .into();
        for i in 1..41 {
            links.push((format!("n{i}"), format!("n{}", i - 1)));
            links.push((format!("d{i}"), format!("d{}", i - 1)));
        }
        for (name, text) in links {
            let (text, name) = (e.put(0, &text), e.put(2, &format!("{mount}/{name}")));
            assert_eq!(e.call(SYMLINK, [text, name, 0, 0, 0]), 0);
        }
        let names = [
            "new",
            "new/",
            "./new",
            "d/../new",
            "file",
            "file/",
            "file/new",
            "file/new/",
            "d",
            "d/",
            "absent/new",
            "absent/new/",
            "absent/../new",
            "loop",
            "loop/",
            "loop/new",
            "to-new",
            "to-new/",
            "to-absent",
            "to-slash",
            "to-file",
            "to-file/",
            "to-file-slash",
            "to-longer-slash",
            "n39",
            "n40",
            "n39/",
            "n40/",
            "d39/new",
            "d40/new",
            "d40/new/",
            "d38/leaf",
            "d39/leaf",
            "d40/leaf",
        ]
        .map(str::to_owned)
        .into_iter()
        .chain([
            long.clone(),
            longer.clone(),
            format!("{long}/"),
            format!("{longer}/"),
            format!("absent/{longer}"),
        ]);
        // `O_EXCL`, `O_NOFOLLOW`, both.
        let ways = [0, 0o200, 0o400000, 0o400200];
        let cases: Vec<_> = names.flat_map(|n| ways.map(|w| (n.clone(), w))).collect();
        let open = |e: &mut Env, (name, way): &(String, u64)| {
            let fd = e.on(OPEN, &format!("{mount}/{name}"), [CREAT | way, 0o600]);
            if let Ok(fd) = u64::try_from(fd) {
                close(e, fd);
            }
            fd.min(0)
        };
        let mut wanted = Vec::new();
        for case in &cases {
            let error = open(&mut e, case);
            let mut new = false;
            for name in ["new", "d/new", &long] {
                new |= e.on(UNLINK, &format!("{mount}/{name}"), [0, 0]) == 0;
            }
            assert!(!new || error == 0, "{mount} {case:?}");
            wanted.push(if new { -30 } else { error });
        }
        assert!(wanted.iter().filter(|&&error| error == -30).count() > 20);
        assert_eq!(read_only(&mut e, mount, false), 0);
        let mut wrong = Vec::new();
        for (case, wanted) in cases.iter().zip(wanted) {
            let got = open(&mut e, case);
            if got != wanted {
                wrong.push((&case.0[..case.0.len().min(20)], case.1, got, wanted));
            }
        }
        assert!(wrong.is_empty(), "{mount}: {} {wrong:?}", wrong.len());
    }
}

/// A walk from a folder of another mount namespace that goes onto a mount on
/// that one is not on the folder's mount.
#[test]
fn a_walk_onto_a_child_mount_leaves_the_folders_mount() {
    const OPENAT: u64 = 257;
    const CLONE_NEWNS: u64 = 0x2_0000;
    for (name, flags) in [("pts/ptmx", O_PATH), ("pts", O_PATH), ("pts/.", 0o200000)] {
        let mut e = Env::new();
        let before = e.k.files.namespaced();
        let folder = opened(&mut e, "/dev", 0o200000);
        assert_eq!(e.call(UNSHARE, [CLONE_NEWNS, 0, 0, 0, 0]), 0);
        let after = e.k.files.namespaced();
        let path = e.put(0, name);
        let fd = e.call(OPENAT, [folder, path, flags, 0, 0]);
        let fd = u32::try_from(fd).unwrap();
        let on = e.k.files.descriptor(u64::from(fd)).unwrap().keeps.unwrap();
        assert_ne!(on.unique(), before.mount_unique(b"/dev").unwrap(), "{name}");
        assert_eq!(
            on.unique(),
            after.mount_unique(b"/dev/pts").unwrap(),
            "{name}"
        );
    }
    // Back from there it is on the folder's again.
    for (name, on_folder) in [
        ("null", true),
        ("pts/../null", true),
        ("shm/../null", true),
        ("pts/../pts", false),
        ("shm", false),
    ] {
        let mut e = Env::new();
        let dev = e.k.files.namespaced().mount_unique(b"/dev").unwrap();
        let folder = opened(&mut e, "/dev", 0o200000);
        assert_eq!(e.call(UNSHARE, [CLONE_NEWNS, 0, 0, 0, 0]), 0);
        let path = e.put(0, name);
        let fd = u32::try_from(e.call(OPENAT, [folder, path, O_PATH, 0, 0])).unwrap();
        let on = e.k.files.descriptor(u64::from(fd)).unwrap().keeps;
        let on = on.is_some_and(|on| on.unique() == dev);
        assert_eq!(on, on_folder, "{name}");
    }
}

/// Which opens a read-only mount refuses, by the way to a file and its kind: one
/// that writes or empties a file of a file system (`EROFS`), and no other. None
/// that is refused changes the file.
#[test]
fn a_read_only_mount_refuses_the_opens_that_change_a_file() {
    const CREAT: u64 = 0o100;
    const EXCL: u64 = 0o200;
    const TRUNC: u64 = 0o1000;
    let (mut e, _folder) = start_up("ways");
    for dir in ["/m", "/proc-too", "/queues"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    assert_eq!(e.mount("/m", 0), 0);
    assert_eq!(e.bind("/proc", "/proc-too"), 0);
    assert_eq!(e.bind("/dev/mqueue", "/queues"), 0);
    let targets = [
        ("/m", "/m/file"),
        ("/data", "/data/file"),
        ("/m", "/m/fifo"),
        ("/proc-too", "/proc-too/sys/kernel/hostname"),
        ("/queues", "/queues/queue"),
    ];
    let mut wrong = Vec::new();
    for (i, (mount, path)) in targets.into_iter().enumerate() {
        let fifo = path.ends_with("fifo");
        if fifo {
            assert_eq!(e.on(MKNOD, path, [0o010644, 0]), 0);
        } else if !path.starts_with("/proc") {
            let fd = opened(&mut e, path, 2 | CREAT);
            if !path.starts_with("/queues") {
                let bytes = e.put(1, "bytes");
                assert_eq!(e.call(WRITE, [fd, bytes, 5, 0, 0]), 5);
            }
            close(&mut e, fd);
        }
        let held = opened(&mut e, path, if fifo { 2 } else { 0 });
        let name = format!("/link{i}");
        assert_eq!(e.two(SYMLINK, path, &name), 0);
        let size = |e: &Env| {
            e.k.files
                .descriptor(held)
                .unwrap()
                .file
                .stat()
                .unwrap()
                .size
        };
        let before = size(&e);
        assert_eq!(read_only(&mut e, mount, false), 0);
        for way in [path, &name, &format!("/proc/self/fd/{held}")] {
            for more in [
                0,
                CREAT,
                TRUNC,
                CREAT | TRUNC,
                CREAT | EXCL,
                CREAT | EXCL | TRUNC,
            ] {
                for access in 0..3 {
                    let flags = access | more | O_NONBLOCK;
                    let expected = if more & EXCL != 0 {
                        -17
                    } else if !fifo && (access != 0 || more & TRUNC != 0) {
                        EROFS
                    } else {
                        0
                    };
                    let got = e.on(OPEN, way, [flags, 0o600]);
                    if got.min(0) != expected {
                        wrong.push(format!("{way} ({path}) {flags:o}: {got}, not {expected}"));
                    }
                    if let Ok(fd) = u64::try_from(got) {
                        close(&mut e, fd);
                    }
                    if size(&e) != before {
                        wrong.push(format!("{way} ({path}) {flags:o}: changed"));
                    }
                }
            }
        }
        let at = e.put(1, mount);
        assert_eq!(e.call(MOUNT, [0, at, 0, MS_REMOUNT | MS_BIND, 0]), 0);
        close(&mut e, held);
    }
    assert_eq!(wrong, [""; 0]);
}

/// A file made elsewhere after an open looked for it, and after the mount became
/// read-only, is not emptied by that open.
#[test]
fn a_file_made_meanwhile_is_not_emptied_on_a_read_only_mount() {
    for flags in [0o1100, 0o1101] {
        let mut e = Env::new();
        for dir in ["/tmp/a", "/tmp/b"] {
            assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        }
        assert_eq!(e.mount("/tmp/a", 0), 0);
        assert_eq!(e.bind("/tmp/a", "/tmp/b"), 0);
        let ns = e.k.files.namespaced();
        crate::page_cache::BEFORE_WRITER.with(|before| {
            *before.borrow_mut() = Some(Box::new(move || {
                let id = ns.mount_id(b"/tmp/b");
                ns.reconfigure_mount(id, mount_flags::READONLY).unwrap();
                let file = ns.open(b"/tmp/a/f", 0o101, 0o600).unwrap();
                file.write(b"bytes").unwrap();
            }));
        });
        assert_eq!(e.on(OPEN, "/tmp/b/f", [flags, 0o600]), EROFS, "{flags:o}");
        let fd = opened(&mut e, "/tmp/a/f", 0);
        let stat = e.k.files.descriptor(fd).unwrap().file.stat().unwrap();
        assert_eq!(stat.size, 5, "{flags:o}");
    }
}

/// A mount that is read-only already stays so when asked again, with a file
/// still open for writing on it from when its file system alone was not.
#[test]
fn a_read_only_mount_is_made_read_only_again_with_a_writer() {
    const MOUNT_SETATTR: u64 = 442;
    let mut e = Env::new();
    e.on(MKDIR, "/tmp/m", [0o755, 0]);
    assert_eq!(e.mount("/tmp/m", 0), 0);
    let fd = opened(&mut e, "/tmp/m/f", 0o101);
    assert_eq!(read_only(&mut e, "/tmp/m", false), EBUSY);
    // The flag is the mount's, and the option its file system's.
    let (at, options) = (e.put(1, "/tmp/m"), e.put(2, "rw"));
    assert_eq!(
        e.call(MOUNT, [0, at, 0, MS_REMOUNT | MS_RDONLY, options]),
        0
    );
    assert_eq!(read_only(&mut e, "/tmp/m", false), 0);
    let (at, attributes) = (e.put(1, "/tmp/m"), e.put(2, ""));
    for (i, word) in [1u64, 0, 0, 0].into_iter().enumerate() {
        let to = paludarium_types::GuestAddr(attributes + 8 * i as u64);
        e.m.write(to, &word.to_le_bytes()).unwrap();
    }
    let here = (-100i64) as u64;
    assert_eq!(e.call(MOUNT_SETATTR, [here, at, 0, attributes, 32]), 0);
    close(&mut e, fd);
}

/// The root that a `chroot` holds is the new namespace's after an `unshare`, so
/// that the old one's mount is not in use by it.
#[test]
fn a_root_held_moves_to_the_copy_of_its_mount() {
    const CLONE_NEWNS: u64 = 0x20000;
    let mut e = Env::new();
    assert_eq!(e.on(CHROOT, "/", [0, 0]), 0);
    let first = e.k.files.root_keeps();
    assert!(first.is_some());
    assert_eq!(e.call(UNSHARE, [CLONE_NEWNS, 0, 0, 0, 0]), 0);
    let now = e.k.files.namespaced().held_mount(b"/", true).unwrap();
    assert_ne!(e.k.files.root_keeps(), first);
    assert_eq!(e.k.files.root_keeps(), Some(now.pin().unique()));
}

/// An open from a folder of one proc file system that walks into another looks
/// its file up in that one.
#[test]
fn an_open_out_of_a_proc_folder_is_in_the_file_system_it_comes_to() {
    const OPENAT: u64 = 257;
    let mut e = Env::new();
    for (at, options) in [("/tmp/b", "subset=pid"), ("/tmp/c", "")] {
        assert_eq!(e.on(MKDIR, at, [0o755, 0]), 0);
        let (at, kind, options) = (e.put(0, at), e.put(1, "proc"), e.put(2, options));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, options]), 0);
    }
    let folder = opened(&mut e, "/tmp/b", 0o200000);
    let name = e.put(0, "../c/uptime");
    for flags in [O_PATH, 0] {
        assert!(
            e.call(OPENAT, [folder, name, flags, 0, 0]) >= 0,
            "{flags:o}"
        );
    }
}

/// `/dev/fd` leads to a folder of the proc file system mounted on `/proc`, which
/// an open of it keeps in use.
#[test]
fn an_open_of_dev_fd_keeps_the_mount_it_leads_to_in_use() {
    for path in [
        "/proc/self/fd",
        "/dev/fd",
        "/dev/fd/",
        "/dev/fd/.",
        "/dev/fd/..",
    ] {
        let mut e = Env::new();
        let (at, kind) = (e.put(0, "/proc"), e.put(1, "proc"));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
        let fd = opened(&mut e, path, 0o200000);
        assert_eq!(e.on(UMOUNT2, "/proc", [0, 0]), EBUSY, "{path}");
        close(&mut e, fd);
        assert_eq!(e.on(UMOUNT2, "/proc", [0, 0]), 0, "{path}");
    }
}

/// `/dev/fd` below the root of `chroot` leads to the `/proc` there, not to the
/// one outside.
#[test]
fn an_open_of_dev_fd_below_a_new_root_keeps_the_proc_there() {
    let mut e = Env::new();
    for dir in ["/tmp/j", "/tmp/j/dev", "/tmp/j/proc"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    assert_eq!(e.bind("/dev", "/tmp/j/dev"), 0);
    for place in ["/proc", "/tmp/j/proc"] {
        let (at, kind) = (e.put(0, place), e.put(1, "proc"));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0, "{place}");
    }
    let outside = opened(&mut e, "/", O_PATH);
    assert_eq!(e.on(CHROOT, "/tmp/j", [0, 0]), 0);
    let fd = opened(&mut e, "/dev/fd", 0o200000);
    const FCHDIR: u64 = 81;
    assert_eq!(e.call(FCHDIR, [outside, 0, 0, 0, 0]), 0);
    assert_eq!(e.on(CHROOT, ".", [0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "/proc", [0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "/tmp/j/proc", [0, 0]), EBUSY);
    close(&mut e, fd);
    assert_eq!(e.on(UMOUNT2, "/tmp/j/proc", [0, 0]), 0);
}

/// `/dev/fd` keeps the `/proc` from start-up in use too, and a name after its
/// dots is on that mount.
#[test]
fn an_open_of_dev_fd_is_on_the_proc_from_start_up() {
    for path in ["/proc/self/fd", "/dev/fd", "/dev/fd/."] {
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/tmp/n", [0o755, 0]), 0);
        assert_eq!(e.mount("/tmp/n", 0), 0);
        assert_eq!(e.on(MKDIR, "/tmp/n/old", [0o755, 0]), 0);
        let fd = opened(&mut e, path, 0o200000);
        let old = e.put(1, "/tmp/n/old");
        assert_eq!(e.on(PIVOT_ROOT, "/tmp/n", [old, 0]), 0);
        assert_eq!(e.on(CHDIR, "/", [0, 0]), 0);
        assert_eq!(e.on(UMOUNT2, "/old/proc", [0, 0]), EBUSY, "{path}");
        close(&mut e, fd);
        assert_eq!(e.on(UMOUNT2, "/old/proc", [0, 0]), 0, "{path}");
    }
    for mounted in [false, true] {
        let mut e = Env::new();
        if mounted {
            let (at, kind) = (e.put(0, "/proc"), e.put(1, "proc"));
            assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
        }
        let fd = opened(&mut e, "/dev/fd/../comm", 1);
        assert_eq!(read_only(&mut e, "/proc", false), EBUSY, "{mounted}");
        close(&mut e, fd);
        assert_eq!(read_only(&mut e, "/proc", false), 0, "{mounted}");
        assert_eq!(e.on(OPEN, "/dev/fd/../comm", [1, 0]), EROFS, "{mounted}");
    }
}

/// A path that leaves `/proc` by `..` is on the mount it comes to.
#[test]
fn an_open_that_leaves_proc_is_not_on_its_mount() {
    const FSTATFS: u64 = 138;
    const FLAGS: u64 = 80;
    for mounted in [false, true] {
        let mut e = Env::new();
        if mounted {
            let (at, kind) = (e.put(0, "/proc"), e.put(1, "proc"));
            assert_eq!(e.call(MOUNT, [kind, at, kind, 2, 0]), 0);
        }
        let mut flags_of = |path: &str| {
            let fd = opened(&mut e, path, 0o200000);
            let at = e.put(4, "");
            assert_eq!(e.call(FSTATFS, [fd, at, 0, 0, 0]), 0);
            let mut flags = [0; 8];
            let from = paludarium_types::GuestAddr(at + FLAGS);
            e.m.read(from, &mut flags).unwrap();
            close(&mut e, fd);
            u64::from_le_bytes(flags)
        };
        assert_eq!(flags_of("/proc/.."), flags_of("/"), "{mounted}");
        assert_ne!(flags_of("/proc"), flags_of("/"), "{mounted}");
        let fd = opened(&mut e, "/proc/../dev/shm/f", 0o101);
        assert_eq!(read_only(&mut e, "/proc", false), 0, "{mounted}");
        close(&mut e, fd);
        for flags in [1, 0o1000, 0o1101] {
            let fd = opened(&mut e, "/proc/../dev/shm/f", flags);
            close(&mut e, fd);
        }
    }
}

/// The link itself that a name in `/dev/fd` is keeps the `/proc` it is in in
/// use, and no mount that shows `/dev`.
#[test]
fn a_link_opened_by_dev_fd_is_on_the_mount_of_proc() {
    const O_NOFOLLOW: u64 = 0o400000;
    for path in ["/dev/fd/0", "/tmp/d/fd/0", "/proc/self/fd/0"] {
        let mut e = Env::new();
        let (at, kind) = (e.put(0, "/proc"), e.put(1, "proc"));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
        assert_eq!(e.on(MKDIR, "/tmp/d", [0o755, 0]), 0);
        assert_eq!(e.bind("/dev", "/tmp/d"), 0);
        let fd = opened(&mut e, path, O_PATH | O_NOFOLLOW);
        assert_eq!(e.on(UMOUNT2, "/tmp/d", [0, 0]), 0, "{path}");
        assert_eq!(e.on(UMOUNT2, "/proc", [0, 0]), EBUSY, "{path}");
        close(&mut e, fd);
        assert_eq!(e.on(UMOUNT2, "/proc", [0, 0]), 0, "{path}");
    }
}

/// The terminal that `TIOCGPTPEER` opens keeps the mount of its devpts in use,
/// as one opened by its name does.
#[test]
fn a_terminal_of_its_master_keeps_its_mount_in_use() {
    const IOCTL: u64 = 16;
    const TIOCSPTLCK: u64 = 0x4004_5431;
    const TIOCGPTPEER: u64 = 0x5441;
    const RDWR_NOCTTY: u64 = 0o402;
    for by_name in [false, true] {
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
        assert_eq!(e.bind("/dev/pts", "/tmp/p"), 0);
        let master = opened(&mut e, "/tmp/p/ptmx", RDWR_NOCTTY);
        let zero = e.put(1, "\0\0\0");
        assert_eq!(e.call(IOCTL, [master, TIOCSPTLCK, zero, 0, 0]), 0);
        let slave = if by_name {
            opened(&mut e, "/tmp/p/0", RDWR_NOCTTY)
        } else {
            u64::try_from(e.call(IOCTL, [master, TIOCGPTPEER, RDWR_NOCTTY, 0, 0])).unwrap()
        };
        close(&mut e, master);
        assert_eq!(e.on(UMOUNT2, "/tmp/p", [0, 0]), EBUSY, "{by_name}");
        close(&mut e, slave);
        assert_eq!(e.on(UMOUNT2, "/tmp/p", [0, 0]), 0, "{by_name}");
    }
}

/// That terminal is on the mount of its master, not on what is at the place of
/// that now: another mount there, one on the terminal's own name, or the copy
/// in another namespace.
#[test]
fn a_terminal_of_its_master_keeps_no_other_mount_in_use() {
    const IOCTL: u64 = 16;
    const UNSHARE: u64 = 272;
    const TIOCSPTLCK: u64 = 0x4004_5431;
    const TIOCGPTPEER: u64 = 0x5441;
    const RDWR_NOCTTY: u64 = 0o402;
    for since in ["above", "name", "namespace"] {
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
        let file = opened(&mut e, "/tmp/f", 0o101);
        close(&mut e, file);
        assert_eq!(e.bind("/dev/pts", "/tmp/p"), 0);
        let master = opened(&mut e, "/tmp/p/ptmx", RDWR_NOCTTY);
        let zero = e.put(1, "\0\0\0");
        assert_eq!(e.call(IOCTL, [master, TIOCSPTLCK, zero, 0, 0]), 0);
        let other = match since {
            "above" => {
                assert_eq!(e.bind("/dev/pts", "/tmp/p"), 0);
                "/tmp/p"
            }
            "name" => {
                assert_eq!(e.bind("/tmp/f", "/tmp/p/0"), 0);
                "/tmp/p/0"
            }
            _ => {
                assert_eq!(e.call(UNSHARE, [0x20000, 0, 0, 0, 0]), 0);
                "/tmp/p"
            }
        };
        let slave = e.call(IOCTL, [master, TIOCGPTPEER, RDWR_NOCTTY, 0, 0]);
        let slave = u64::try_from(slave).unwrap();
        // Before the master's close, which takes the terminal's name.
        assert_eq!(e.on(UMOUNT2, other, [0, 0]), 0, "{since}");
        close(&mut e, master);
        if since != "namespace" {
            assert_eq!(e.on(UMOUNT2, "/tmp/p", [0, 0]), EBUSY, "{since}");
            close(&mut e, slave);
            assert_eq!(e.on(UMOUNT2, "/tmp/p", [0, 0]), 0, "{since}");
        }
    }
}
