//! What a call's paths start from is read once: whatever another thread or
//! an earlier request of the same `io_uring_enter` does, a call checks the
//! file that it then uses.
#![allow(clippy::unwrap_used, clippy::panic)]
use super::Files;
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError};

const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const FSTAT: u64 = 5;
const MMAP: u64 = 9;
const MKDIR: u64 = 83;
const CHDIR: u64 = 80;
const CHMOD: u64 = 90;
const CHOWN: u64 = 92;
const OPENAT: u64 = 257;
const O_DIRECTORY: u64 = 0o200_000;
const FDCWD: u64 = -100i64 as u64;
const AREA: u64 = 0x4000;

/// `/tmp/a` and `/tmp/b`, which anyone writes, each with a file `name`, the
/// second's for root alone, and descriptors of the two.
fn two_directories() -> (Env, [u64; 2]) {
    let mut e = Env::new();
    let made = [("/tmp/a", 0o644), ("/tmp/b", 0o600)].map(|(at, mode)| {
        assert_eq!(e.on(MKDIR, at, [0o755, 0]), 0);
        assert_eq!(e.on(CHMOD, at, [0o777, 0]), 0);
        let name = format!("{at}/name");
        e.make(&name);
        assert_eq!(e.on(CHMOD, &name, [mode, 0]), 0);
        let fd = e.on(OPEN, at, [O_DIRECTORY, 0]);
        assert!(fd >= 0, "{at}: {fd}");
        fd as u64
    });
    (e, made)
}
fn user(e: &mut Env) {
    let credentials = &mut e.t.state.credentials;
    credentials.fsuid = 1000;
    credentials.fsgid = 1000;
    credentials.uid = 1000;
    credentials.euid = 1000;
    credentials.effective = 0;
}
fn inode(e: &mut Env, fd: u64) -> u64 {
    // `Env::put`'s first slot is where the names are.
    let at = e.put(0, "") + AREA;
    assert_eq!(e.call(FSTAT, [fd, at, 0, 0, 0]), 0);
    let mut inode = [0; 8];
    e.m.read(GuestAddr(at + 8), &mut inode).unwrap();
    u64::from_le_bytes(inode)
}
/// Descriptor `number` of `files` becomes `other`'s open file, as another
/// thread's `dup2` makes it.
fn renumber(files: &Files, number: u64, other: &super::Descriptor) {
    let mut fds = files.fds.lock().unwrap_or_else(PoisonError::into_inner);
    fds.insert(number as u32, other.clone());
}

#[test]
fn a_call_keeps_the_start_that_it_read_first() {
    let (mut e, [a, b]) = two_directories();
    assert_eq!(e.on(CHDIR, "/tmp/a", [0, 0]), 0);
    let mut other = e.k.files.for_clone(true, true).unwrap();
    let files = &mut e.k.files;
    let (first, second) = (files.descriptor(a).unwrap(), files.descriptor(b).unwrap());
    let path = |files: &Files, dir| files.path(dir, b"name".to_vec()).unwrap();

    files.call_begins();
    assert_eq!(path(files, FDCWD), b"/tmp/a/name");
    assert_eq!(path(files, a), b"/tmp/a/name");
    other.set_current_directory(b"/tmp/b").unwrap();
    renumber(&other, a, &second);
    assert_eq!(path(files, FDCWD), b"/tmp/a/name");
    assert_eq!(files.cwd_path().unwrap(), b"/tmp/a");
    assert_eq!(path(files, a), b"/tmp/a/name");
    // A request that the call runs starts afresh, and the call goes on.
    let aside = files.request_begins();
    assert_eq!(path(files, FDCWD), b"/tmp/b/name");
    assert_eq!(path(files, a), b"/tmp/b/name");
    files.request_ends(aside);
    assert_eq!(path(files, FDCWD), b"/tmp/a/name");
    assert_eq!(path(files, a), b"/tmp/a/name");
    // Its own change it sees.
    files.set_current_directory(b"/tmp/m").unwrap();
    assert_eq!(path(files, FDCWD), b"/tmp/m/name");
    files.call_ends();

    assert_eq!(path(files, a), b"/tmp/b/name");
    renumber(files, a, &first);
    assert_eq!(path(files, a), b"/tmp/a/name");
}
/// A reader of another task's working directory is not one that shares it.
#[test]
fn a_reader_of_the_directories_does_not_share_them() {
    let e = two_directories().0;
    let files = &e.k.files;
    let view = files.view();
    let reading = (
        view.fs_struct.upgrade().unwrap(),
        view.fs_holds.upgrade().unwrap(),
        view.entering.upgrade().unwrap(),
        view.umask.upgrade().unwrap(),
        view.fs(),
    );
    assert!(!files.shares_fs());
    drop(reading);
    let shared = files.for_clone(true, true).unwrap();
    assert!(files.shares_fs() && shared.shares_fs());
    let own = files.for_clone(true, false).unwrap();
    assert!(!own.shares_fs());
    drop(shared);
    assert!(!files.shares_fs());
}
#[test]
fn a_call_keeps_its_root() {
    let mut e = two_directories().0;
    let other = e.k.files.for_clone(true, true).unwrap();
    let files = &mut e.k.files;
    let path = |files: &Files| files.path(FDCWD, b"/name".to_vec()).unwrap();
    files.call_begins();
    assert_eq!(path(files), b"/name");
    other
        .set_root_back(super::Route::from_root("/tmp/b"), false)
        .unwrap();
    assert_eq!(
        (path(files).into_shown(), files.root()),
        (b"/name".to_vec(), b"/".to_vec())
    );
    files.call_ends();
    assert_eq!(path(files), b"/tmp/b/name");
}
#[test]
fn no_call_keeps_a_file_open_that_its_path_started_from() {
    let (mut e, [a, _]) = two_directories();
    let held = Arc::downgrade(&e.k.files.descriptor(a).unwrap().file);
    let name = e.put(0, "name");
    let fd = e.call(OPENAT, [a, name, 0, 0, 0]);
    assert!(fd >= 0, "{fd}");
    assert_eq!(e.call(CLOSE, [a, 0, 0, 0, 0]), 0);
    assert!(held.upgrade().is_none());
}
/// A user's opens while another thread changes what they start from, again
/// and again: none ever gets the file that is root's.
#[test]
fn an_open_never_checks_one_file_and_opens_another() {
    let (mut e, [a, b]) = two_directories();
    let secret = e.on(OPEN, "/tmp/b/name", [0, 0]) as u64;
    let secret = inode(&mut e, secret);
    let moving = e.on(OPEN, "/tmp/a", [O_DIRECTORY, 0]) as u64;
    let mut other = e.k.files.for_clone(true, true).unwrap();
    let places = [a, b].map(|fd| e.k.files.descriptor(fd).unwrap());
    user(&mut e);
    let over = AtomicBool::new(false);
    let mut opened = 0;
    std::thread::scope(|threads| {
        let over = &over;
        threads.spawn(move || {
            while !over.load(Ordering::Relaxed) {
                for (at, place) in [&b"/tmp/b"[..], b"/tmp/a"].into_iter().zip([1, 0]) {
                    other.set_current_directory(at).unwrap();
                    renumber(&other, moving, &places[place]);
                }
            }
        });
        let mut got = Vec::new();
        for turn in 0..2000 {
            let (dir, name) = match turn % 4 {
                0 => (FDCWD, "name".to_string()),
                1 => (moving, "name".to_string()),
                2 => (FDCWD, format!("/proc/self/fd/{moving}/name")),
                _ => (FDCWD, "/proc/self/cwd/name".to_string()),
            };
            let at = e.put(0, &name);
            let fd = e.call(OPENAT, [dir, at, 0, 0, 0]);
            if fd >= 0 {
                opened += 1;
                if inode(&mut e, fd as u64) == secret {
                    got.push(name);
                }
                e.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
            }
        }
        over.store(true, Ordering::Relaxed);
        got.sort();
        got.dedup();
        assert!(got.is_empty(), "{got:?}");
    });
    assert!(opened > 0);
}
/// Requests of one `io_uring_enter`, each a call of its own: a name that one
/// opened leads elsewhere once the next moved the directory it goes up from.
#[test]
fn a_request_looks_its_path_up_anew_after_the_one_before() {
    for (as_user, expected) in [(false, None), (true, Some(-13))] {
        let (mut e, _) = two_directories();
        assert_eq!(e.on(MKDIR, "/tmp/proc", [0o755, 0]), 0);
        assert_eq!(e.bind("/proc", "/tmp/proc"), 0);
        assert_eq!(e.on(MKDIR, "/tmp/a/d", [0o755, 0]), 0);
        assert_eq!(e.on(CHOWN, "/tmp/a/d", [1000, 1000]), 0);
        let of_b = e.on(OPEN, "/tmp/b/name", [0, 0]) as u64;
        let of_b = inode(&mut e, of_b);
        let fd = e.on(OPEN, "/tmp/a/d", [O_DIRECTORY, 0]);
        assert!(fd >= 0);
        if as_user {
            user(&mut e);
        }
        let way = e.put(3, &format!("/tmp/proc/self/fd/{fd}/../name"));
        let (from, to) = (e.put(4, "/tmp/a/d"), e.put(5, "/tmp/b/d"));
        let results = ring(
            &mut e,
            &[(18, way, 0, 0), (35, from, to, -100), (18, way, 0, 0)],
        );
        assert!(results[0] >= 0 && results[1] == 0, "{results:?}");
        match expected {
            Some(error) => assert_eq!(results[2], error),
            None => {
                assert!(results[2] >= 0, "{results:?}");
                assert_eq!(inode(&mut e, results[2] as u64), of_b);
            }
        }
    }
}
/// An open's name is copied as the request is taken, before a descriptor is
/// looked for: what is wrong with it comes before a full table.
#[test]
fn a_request_tells_of_its_name_before_a_full_table() {
    // Each alone, as one refused as it is taken ends the submission.
    for (name, expected) in [
        (None, -14),
        (Some("a".repeat(4100)), -36),
        (Some("/tmp/a/name".into()), -24),
        (Some("/tmp/absent/name".into()), -24),
    ] {
        let mut e = two_directories().0;
        let next = e.on(OPEN, "/tmp/a/name", [0, 0]) as u64;
        assert_eq!(e.call(CLOSE, [next, 0, 0, 0, 0]), 0);
        let at = name.map_or(1, |name| {
            let at = e.put(0, "") + 0x6000;
            e.m.write(GuestAddr(at), &[name.as_bytes(), &[0]].concat())
                .unwrap();
            at
        });
        // Room for the ring alone.
        let limit = e.put(5, "");
        let both = [(next + 1).to_le_bytes(); 2].concat();
        e.m.write(GuestAddr(limit), &both).unwrap();
        assert_eq!(e.call(160, [7, limit, 0, 0, 0]), 0);
        assert_eq!(ring(&mut e, &[(18, at, 0, 0)]), [expected]);
    }
}
/// The working directory and the mount it is on, of one moment, while another
/// thread's `pivot_root` moves both.
#[test]
fn a_call_reads_the_working_directory_with_its_own_mount() {
    let mut e = two_directories().0;
    // On neither of the two is the other's path.
    for at in ["/tmp/a", "/tmp/b"] {
        let (source, at, kind) = (e.put(0, "m"), e.put(1, at), e.put(2, "tmpfs"));
        assert_eq!(e.call(165, [source, at, kind, 0, 0]), 0);
    }
    // On its mount from the start, as one on the root's stays there.
    assert_eq!(e.on(CHDIR, "/tmp/b", [0, 0]), 0);
    let other = e.k.files.for_clone(true, true).unwrap();
    let files = &mut e.k.files;
    let machine = files.machine_fs();
    let places = [&b"/tmp/b"[..], b"/tmp/a"].map(|at| (at.to_vec(), machine.mount_unique(at)));
    assert_ne!(places[0].1, places[1].1);
    let relocate = |files: &Files, at: usize| {
        let _moving = files.caches.moving_paths();
        let pivot = super::Relocation::Pivot;
        files
            .view()
            .relocate(&files.caches, b"/".to_vec(), &places[at].0, pivot);
    };
    let over = AtomicBool::new(false);
    std::thread::scope(|threads| {
        let (over, relocate) = (&over, &relocate);
        threads.spawn(move || {
            while !over.load(Ordering::Relaxed) {
                relocate(&other, 1);
                relocate(&other, 0);
            }
        });
        let mut mixed = 0;
        for _ in 0..20_000 {
            files.call_begins();
            let (cwd, on) = files.cwd_place().unwrap();
            mixed += usize::from(!places.contains(&(cwd.into_shown(), on)));
        }
        over.store(true, Ordering::Relaxed);
        assert_eq!(mixed, 0);
    });
    files.call_ends();
}
/// What adds a mount or copies a tree of mounts waits while a rename holds the
/// paths, and is done once that lets go. (A copy of a namespace's mounts waits
/// in any case: its task copies its directories, and comes to see through the
/// copy, under the same lock.)
#[test]
fn what_adds_or_copies_mounts_waits_for_a_rename() {
    const MOUNT: u64 = 165;
    const OPEN_TREE: u64 = 428;
    const BIND: u64 = 4096;
    let ways = ["a new mount", "a bind mount", "a copy of a tree"];
    let mut early = Vec::new();
    for way in ways {
        let mut e = two_directories().0;
        let caches = Arc::clone(&e.k.files.caches);
        let (from, to, kind) = (e.put(0, "/tmp/a"), e.put(1, "/tmp/b"), e.put(2, "tmpfs"));
        let done = AtomicBool::new(false);
        std::thread::scope(|threads| {
            let moving = caches.moving_paths();
            let (e, done) = (&mut e, &done);
            threads.spawn(move || {
                let result = match way {
                    "a new mount" => e.call(MOUNT, [from, to, kind, 0, 0]),
                    "a bind mount" => e.call(MOUNT, [from, to, 0, BIND, 0]),
                    _ => e.call(OPEN_TREE, [FDCWD, from, 1, 0, 0]).min(0),
                };
                done.store(true, Ordering::SeqCst);
                assert_eq!(result, 0, "{way}");
            });
            std::thread::sleep(std::time::Duration::from_millis(100));
            if done.load(Ordering::SeqCst) {
                early.push(way);
            }
            drop(moving);
        });
        assert!(done.load(Ordering::SeqCst), "{way}");
    }
    assert_eq!(early, [""; 0]);
}
/// A move of a mount ends, with the old magic number in its flags as without:
/// it takes the paths once.
#[test]
fn a_move_of_a_mount_ends_with_the_old_magic_too() {
    const MOUNT: u64 = 165;
    const MOVE: u64 = 8192;
    for magic in [0, 0xc0ed_0000] {
        let mut e = two_directories().0;
        let (from, to, kind) = (e.put(0, "/tmp/a"), e.put(1, "/tmp/b"), e.put(2, "tmpfs"));
        assert_eq!(e.call(MOUNT, [from, from, kind, 0, 0]), 0);
        let (sent, got) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sent.send(e.call(MOUNT, [from, to, 0, magic | MOVE, 0]));
        });
        let limit = std::time::Duration::from_secs(30);
        assert_eq!(got.recv_timeout(limit), Ok(0), "{magic:#x}");
    }
}
/// Mounts are added, copied and taken away while the paths are held again and
/// again, as renames hold them: each call ends, as none takes the paths twice.
#[test]
fn mounts_change_while_the_paths_are_held_again_and_again() {
    const MOUNT: u64 = 165;
    const UMOUNT: u64 = 166;
    const UNSHARE: u64 = 272;
    const OPEN_TREE: u64 = 428;
    let mut e = two_directories().0;
    let caches = Arc::clone(&e.k.files.caches);
    let (from, to, kind) = (e.put(0, "/tmp/a"), e.put(1, "/tmp/b"), e.put(2, "tmpfs"));
    let over = AtomicBool::new(false);
    std::thread::scope(|threads| {
        let (over, caches) = (&over, &caches);
        threads.spawn(move || {
            while !over.load(Ordering::Relaxed) {
                drop(caches.moving_paths());
                std::thread::yield_now();
            }
        });
        for round in 0..300 {
            let flags = if round % 2 == 0 { 4096 } else { 0 };
            assert_eq!(e.call(MOUNT, [from, to, kind, flags, 0]), 0);
            let tree = e.call(OPEN_TREE, [FDCWD, to, 1, 0, 0]);
            assert!(tree >= 0, "{tree}");
            assert_eq!(e.call(CLOSE, [tree as u64, 0, 0, 0, 0]), 0);
            assert_eq!(e.call(UMOUNT, [to, 0, 0, 0, 0]), 0);
            if round % 30 == 0 {
                assert_eq!(e.call(UNSHARE, [0x2_0000, 0, 0, 0, 0]), 0);
            }
        }
        over.store(true, Ordering::Relaxed);
    });
}
/// The results of requests given in one `io_uring_enter`, in order, each its
/// operation, `addr`, `addr2` and `len`, from the working directory.
fn ring(e: &mut Env, requests: &[(u8, u64, u64, i32)]) -> Vec<i32> {
    let params = e.put(0, "") + AREA;
    e.m.write(GuestAddr(params), &[0; 120]).unwrap();
    let fd = e.call(425, [4, params, 0, 0, 0]);
    assert!(fd >= 0, "{fd}");
    let word = |e: &Env, at: u64| {
        let mut word = [0; 4];
        e.m.read(GuestAddr(at), &mut word).unwrap();
        u32::from_le_bytes(word)
    };
    let array = u64::from(word(e, params + 64));
    let rings = e.call6(MMAP, [0, array + 16, 3, 1, fd as u64, 0]) as u64;
    let entries = e.call6(MMAP, [0, 4096, 3, 1, fd as u64, 0x1000_0000]) as u64;
    for (i, &(operation, addr, addr2, len)) in requests.iter().enumerate() {
        let mut entry = [0; 64];
        entry[0] = operation;
        // Linked, so that they run in order.
        entry[1] = if i + 1 < requests.len() { 4 } else { 0 };
        entry[4..8].copy_from_slice(&(-100i32).to_le_bytes());
        entry[8..16].copy_from_slice(&addr2.to_le_bytes());
        entry[16..24].copy_from_slice(&addr.to_le_bytes());
        entry[24..28].copy_from_slice(&len.to_le_bytes());
        entry[32] = i as u8;
        let i = i as u64;
        e.m.write(GuestAddr(entries + 64 * i), &entry).unwrap();
        e.m.write(GuestAddr(rings + array + 4 * i), &(i as u32).to_le_bytes())
            .unwrap();
    }
    let count = requests.len() as u32;
    e.m.write(GuestAddr(rings + 4), &count.to_le_bytes())
        .unwrap();
    let count = u64::from(count);
    assert_eq!(e.call(426, [fd as u64, count, count, 1, 0]), count as i64);
    let mut results = vec![0; requests.len()];
    for i in 0..count {
        let at = rings + 64 + 16 * i;
        results[word(e, at) as usize] = word(e, at + 8) as i32;
    }
    results
}

/// A file the kernel makes is found from where a path starts, below what covers
/// that directory since: in a bind mount of `/proc`, and in `/proc` itself, which
/// shows a walk none of its names. The path alone leads into the cover.
#[test]
fn a_file_the_kernel_makes_is_found_from_the_start() {
    use paludarium_vfs::Route;
    const MOUNT: u64 = 165;
    const MS_BIND: u64 = 4096;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    let mount = |e: &mut Env, from: &str, at: &str, kind: &str, flags: u64| {
        let (from, at, kind) = (e.put(0, from), e.put(1, at), e.put(2, kind));
        assert_eq!(e.call(MOUNT, [from, at, kind, flags, 0]), 0);
    };
    mount(&mut e, "/proc", "/tmp/p", "", MS_BIND);
    let root = e.k.files.root_place();
    for at in ["/tmp/p", "/proc"] {
        let text = Route::from_root(at);
        let held = e.k.files.fs().held_there(&text).unwrap();
        let on = held.unique();
        let start = Route::on(held, text.shown().to_vec());
        // Another proc file system, which alone may go on `/proc`.
        mount(&mut e, "proc", at, "proc", 0);
        let files = &e.k.files;
        let namespaced = files.namespaced();
        for name in [&b"uptime"[..], b"sys/kernel/ostype"] {
            let found =
                |p: &Route| super::generated_mount_at(&namespaced, &root, &p.join(name)).unwrap();
            let file = [b"/proc/", name].concat();
            assert_eq!(found(&start).file, file, "{at}");
            assert_eq!(found(&text).file, file, "{at}");
            assert_eq!(found(&start).unique, on, "{at}");
            assert_ne!(found(&text).unique, on, "{at}");
        }
    }
    // By way of `self` too, where the path alone names what covers it.
    let text = Route::from_root("/tmp/q");
    assert_eq!(e.on(MKDIR, "/tmp/q", [0o755, 0]), 0);
    mount(&mut e, "proc", "/tmp/q", "proc", 0);
    let held = e.k.files.fs().held_there(&text).unwrap();
    let start = Route::on(held, text.shown().to_vec());
    mount(&mut e, "/dev", "/tmp/q", "", MS_BIND);
    for name in [&b"uptime"[..], b"self/status", b"thread-self/status"] {
        let (file, place) = (e.k.files)
            .through_generated(&start.join(name), true)
            .unwrap();
        assert_eq!(file.shown(), [b"/proc/", name].concat());
        assert_eq!(place, start.join(name).shown());
    }
}
