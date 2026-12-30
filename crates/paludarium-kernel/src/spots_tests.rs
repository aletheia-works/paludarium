//! Where an open file is in its file system, whatever its names and mounts do
//! ([`crate::page_cache::Spot`]).
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;

const OPEN: u64 = 2;
const FORK: u64 = 57;
const RENAME: u64 = 82;
const MKDIR: u64 = 83;
const RMDIR: u64 = 84;
const LINK: u64 = 86;
const UNLINK: u64 = 87;
const READLINK: u64 = 89;
const SYMLINK: u64 = 88;
const MKNOD: u64 = 133;
const PIVOT_ROOT: u64 = 155;
const MOUNT: u64 = 165;
const UMOUNT2: u64 = 166;
const UNSHARE: u64 = 272;
const OPENAT: u64 = 257;
const RENAMEAT2: u64 = 316;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MNT_DETACH: u64 = 2;
const MNT_EXPIRE: u64 = 4;
const EAGAIN: i64 = -11;
const CLONE_NEWNS: u64 = 0x2_0000;
const RENAME_EXCHANGE: u64 = 2;
const O_NONBLOCK: u64 = 0o4000;
const O_NOFOLLOW: u64 = 0o400_000;
const O_PATH: u64 = 0o10_000_000;
const O_TMPFILE: u64 = 0o20_200_000;
const REGULAR: u64 = 0o100_644;
const FIFO: u64 = 0o010_644;
const DIRECTORY: u64 = 0o040_755;

/// One thing done to the names or the mounts.
#[derive(Clone, Copy, Debug)]
enum Step {
    Rename(&'static str, &'static str),
    Exchange(&'static str, &'static str),
    Remove(&'static str),
    RemoveDirectory(&'static str),
    Directory(&'static str),
    /// Another file of the same kind.
    Make(&'static str),
    Link(&'static str, &'static str),
    Bind(&'static str, &'static str),
    Move(&'static str, &'static str),
    Tmpfs(&'static str),
    Detach(&'static str),
    /// A mount namespace of its own.
    Unshare,
    Pivot(&'static str, &'static str),
}
use Step::{
    Bind, Detach, Directory, Exchange, Link, Make, Move, Pivot, Remove, RemoveDirectory, Rename,
    Tmpfs, Unshare,
};
fn take(e: &mut Env, step: Step, kind: u64) {
    let here = (-100i64) as u64;
    let done = match step {
        Rename(from, to) | Exchange(from, to) | Link(from, to) => {
            let (from, to) = (e.put(0, from), e.put(1, to));
            match step {
                Rename(..) => e.call(RENAME, [from, to, 0, 0, 0]),
                Link(..) => e.call(LINK, [from, to, 0, 0, 0]),
                _ => e.call(RENAMEAT2, [here, from, here, to, RENAME_EXCHANGE]),
            }
        }
        Remove(at) => e.on(UNLINK, at, [0, 0]),
        RemoveDirectory(at) => e.on(RMDIR, at, [0, 0]),
        Directory(at) => e.on(MKDIR, at, [0o755, 0]),
        Make(at) => make(e, at, kind),
        Bind(from, at) | Move(from, at) => {
            let how = if matches!(step, Bind(..)) {
                MS_BIND
            } else {
                MS_MOVE
            };
            let (from, at) = (e.put(0, from), e.put(1, at));
            e.call(MOUNT, [from, at, 0, how, 0])
        }
        Tmpfs(at) => e.mount(at, 0),
        Detach(at) => e.on(UMOUNT2, at, [MNT_DETACH, 0]),
        Unshare => e.call(UNSHARE, [CLONE_NEWNS, 0, 0, 0, 0]),
        Pivot(new, old) => {
            let (new, old) = (e.put(0, new), e.put(1, old));
            e.call(PIVOT_ROOT, [new, old, 0, 0, 0])
        }
    };
    assert_eq!(done, 0, "{step:?}");
}
fn make(e: &mut Env, at: &str, kind: u64) -> i64 {
    if kind == DIRECTORY {
        return e.on(MKDIR, at, [0o755, 0]);
    }
    e.on(MKNOD, at, [kind, 0])
}
/// A tmpfs on `/tmp/a` with `/d/e/f` of `kind`, and an empty `/tmp/b`.
fn made(kind: u64) -> Env {
    let mut e = Env::new();
    for at in ["/tmp/a", "/tmp/b"] {
        take(&mut e, Directory(at), 0);
    }
    take(&mut e, Tmpfs("/tmp/a"), 0);
    for at in ["/tmp/a/d", "/tmp/a/d/e"] {
        take(&mut e, Directory(at), 0);
    }
    take(&mut e, Make("/tmp/a/d/e/f"), kind);
    e
}
/// Where the one open file is, its name gone or not, and how many directories
/// above it are.
fn spot(e: &Env) -> Option<(String, bool, usize)> {
    let spots = e.k.files.caches.spots();
    let [spot] = &spots[..] else {
        panic!("{} files are open", spots.len());
    };
    let (at, unnamed, gone) = spot.clone()?;
    Some((String::from_utf8(at).unwrap(), unnamed, gone))
}

#[test]
fn an_open_file_is_where_its_own_name_is() {
    const F: &str = "/tmp/a/d/e/f";
    const G: &str = "/tmp/a/d/e/g";
    const E: &str = "/tmp/a/d/e";
    type Row = (&'static str, &'static [Step], &'static str, bool, usize);
    let rows: &[Row] = &[
        ("nothing", &[], "/d/e/f", false, 0),
        ("renamed", &[Rename(F, "/tmp/a/g")], "/g", false, 0),
        ("its directory", &[Rename(E, "/tmp/a/x")], "/x/f", false, 0),
        (
            "one above",
            &[Rename("/tmp/a/d", "/tmp/a/y")],
            "/y/e/f",
            false,
            0,
        ),
        ("removed", &[Remove(F)], "/d/e/f", true, 0),
        (
            "removed, and its directory renamed",
            &[Remove(F), Rename(E, "/tmp/a/x")],
            "/x/f",
            true,
            0,
        ),
        (
            "removed, and another of its name renamed",
            &[Remove(F), Make(F), Rename(F, "/tmp/a/g")],
            "/d/e/f",
            true,
            0,
        ),
        (
            "removed, and another of its name removed",
            &[Remove(F), Make(F), Remove(F)],
            "/d/e/f",
            true,
            0,
        ),
        (
            "removed with its directory",
            &[Remove(F), RemoveDirectory(E)],
            "/d/e/f",
            true,
            1,
        ),
        (
            "removed with two directories",
            &[Remove(F), RemoveDirectory(E), RemoveDirectory("/tmp/a/d")],
            "/d/e/f",
            true,
            2,
        ),
        (
            "removed with its directory, and another of that name renamed",
            &[
                Remove(F),
                RemoveDirectory(E),
                Directory(E),
                Rename(E, "/tmp/a/x"),
                Rename("/tmp/a/d", "/tmp/a/y"),
            ],
            "/y/e/f",
            true,
            1,
        ),
        (
            "removed, and a directory replaced its own",
            &[Remove(F), Directory("/tmp/a/x"), Rename("/tmp/a/x", E)],
            "/d/e/f",
            true,
            1,
        ),
        ("replaced", &[Make(G), Rename(G, F)], "/d/e/f", true, 0),
        (
            "replaced, and the other renamed",
            &[Make(G), Rename(G, F), Rename(F, "/tmp/a/g")],
            "/d/e/f",
            true,
            0,
        ),
        (
            "replaces another",
            &[Make(G), Rename(F, G)],
            "/d/e/g",
            false,
            0,
        ),
        (
            "exchanged",
            &[Make("/tmp/a/g"), Exchange(F, "/tmp/a/g")],
            "/g",
            false,
            0,
        ),
        (
            "exchanged by the other",
            &[Make("/tmp/a/g"), Exchange("/tmp/a/g", F)],
            "/g",
            false,
            0,
        ),
        (
            "by another mount",
            &[Bind("/tmp/a/d", "/tmp/b"), Rename("/tmp/b/e/f", "/tmp/b/g")],
            "/d/g",
            false,
            0,
        ),
        (
            "removed by another mount",
            &[Bind("/tmp/a/d", "/tmp/b"), Remove("/tmp/b/e/f")],
            "/d/e/f",
            true,
            0,
        ),
        (
            "covered, and renamed by another mount",
            &[
                Bind("/tmp/a/d", "/tmp/b"),
                Tmpfs("/tmp/a"),
                Rename("/tmp/b/e/f", "/tmp/b/g"),
            ],
            "/d/g",
            false,
            0,
        ),
        (
            "its mount moved, and renamed there",
            &[Move("/tmp/a", "/tmp/b"), Rename("/tmp/b/d/e", "/tmp/b/x")],
            "/x/f",
            false,
            0,
        ),
        (
            "its mount moved, and one renamed where it was",
            &[
                Move("/tmp/a", "/tmp/b"),
                Directory("/tmp/a/d"),
                Rename("/tmp/a/d", "/tmp/a/x"),
            ],
            "/d/e/f",
            false,
            0,
        ),
        (
            "its mount detached, and renamed by another",
            &[
                Bind("/tmp/a", "/tmp/b"),
                Detach("/tmp/a"),
                Rename("/tmp/b/d/e/f", "/tmp/b/g"),
            ],
            "/g",
            false,
            0,
        ),
        (
            "its mount detached, and removed by another",
            &[
                Bind("/tmp/a", "/tmp/b"),
                Detach("/tmp/a"),
                Remove("/tmp/b/d/e/f"),
            ],
            "/d/e/f",
            true,
            0,
        ),
        (
            "in a new namespace",
            &[Unshare, Rename(E, "/tmp/a/x")],
            "/x/f",
            false,
            0,
        ),
        (
            "in a new root",
            &[
                Directory("/tmp/a/old"),
                Pivot("/tmp/a", "/tmp/a/old"),
                Rename("/d/e", "/x"),
            ],
            "/x/f",
            false,
            0,
        ),
    ];
    for kind in [REGULAR, FIFO, DIRECTORY] {
        for &(what, steps, at, unnamed, gone) in rows {
            // A directory has one name, goes by `rmdir`, and is replaced by one.
            let steps = steps.iter().map(|&step| match step {
                Remove(at) if kind == DIRECTORY => RemoveDirectory(at),
                step => step,
            });
            let mut e = made(kind);
            assert!(e.on(OPEN, F, [O_NONBLOCK, 0]) >= 0, "{kind:o}");
            for step in steps {
                take(&mut e, step, kind);
            }
            let expected = Some((at.to_owned(), unnamed, gone));
            assert_eq!(spot(&e), expected, "{kind:o} {what}");
        }
    }
}

/// A hard link is another name, whichever has the first one's text later.
#[test]
fn an_open_file_is_not_where_its_other_names_are() {
    for kind in [REGULAR, FIFO] {
        let mut e = made(kind);
        let (f, g) = ("/tmp/a/d/e/f", "/tmp/a/g");
        assert!(e.on(OPEN, f, [O_NONBLOCK, 0]) >= 0);
        take(&mut e, Link(f, g), kind);
        take(&mut e, Rename(g, "/tmp/a/h"), kind);
        assert_eq!(spot(&e), Some(("/d/e/f".into(), false, 0)), "{kind:o}");
        // One name of a file to another does nothing.
        take(&mut e, Rename(f, "/tmp/a/h"), kind);
        assert_eq!(spot(&e), Some(("/d/e/f".into(), false, 0)), "{kind:o}");
        take(&mut e, Remove(f), kind);
        take(&mut e, Rename("/tmp/a/h", f), kind);
        take(&mut e, Rename(f, g), kind);
        assert_eq!(spot(&e), Some(("/d/e/f".into(), true, 0)), "{kind:o}");
    }
}

/// Another process's renames count, in a mount namespace of its own too.
#[test]
fn an_open_file_goes_where_another_process_takes_it() {
    for (kind, apart) in [
        (REGULAR, false),
        (REGULAR, true),
        (FIFO, false),
        (FIFO, true),
    ] {
        let mut e = made(kind);
        assert!(e.call(FORK, [0; 5]) > 0);
        let (mut k, t) = e.k.take_child().unwrap();
        let m = k.take_spawn_memory().unwrap();
        let mut other = Env { k, t, m };
        if apart {
            take(&mut other, Unshare, kind);
        }
        assert!(e.on(OPEN, "/tmp/a/d/e/f", [O_NONBLOCK, 0]) >= 0);
        take(&mut other, Rename("/tmp/a/d", "/tmp/a/y"), kind);
        assert_eq!(
            spot(&e),
            Some(("/y/e/f".into(), false, 0)),
            "{kind:o} {apart}"
        );
        take(&mut other, Remove("/tmp/a/y/e/f"), kind);
        assert_eq!(
            spot(&e),
            Some(("/y/e/f".into(), true, 0)),
            "{kind:o} {apart}"
        );
    }
}

#[test]
fn a_file_opened_by_a_link_is_where_that_leads() {
    let mut e = made(REGULAR);
    let (to, at) = (e.put(0, "d/e"), e.put(1, "/tmp/a/l"));
    assert_eq!(e.call(SYMLINK, [to, at, 0, 0, 0]), 0);
    assert!(e.on(OPEN, "/tmp/a/l/f", [0, 0]) >= 0);
    take(&mut e, Remove("/tmp/a/l"), REGULAR);
    take(&mut e, Rename("/tmp/a/d/e", "/tmp/a/x"), REGULAR);
    assert_eq!(spot(&e), Some(("/x/f".into(), false, 0)));
}

/// A removed file opened again by its descriptor's link shares the place of the
/// first open, which a change takes once.
#[test]
fn two_descriptions_of_one_place_move_once() {
    const E: &str = "/tmp/a/d/e";
    for (steps, at, gone) in [
        (&[RemoveDirectory(E)][..], "/d/e/f", 1),
        (&[Directory("/tmp/a/x"), Exchange(E, "/tmp/a/x")], "/x/f", 0),
    ] {
        let mut e = made(REGULAR);
        let fd = e.on(OPEN, "/tmp/a/d/e/f", [0, 0]);
        take(&mut e, Remove("/tmp/a/d/e/f"), REGULAR);
        assert!(e.on(OPEN, &format!("/proc/self/fd/{fd}"), [0, 0]) > fd);
        for &step in steps {
            take(&mut e, step, REGULAR);
        }
        assert_eq!(spot(&e), Some((at.into(), true, gone)), "{steps:?}");
    }
}

/// That also where a mount covers what led there since, or took the link with it.
#[test]
fn a_file_opened_by_a_link_is_where_that_led_before_a_mount() {
    let links = [("/tmp/a/l", "d/e"), ("/tmp/b/l", "/tmp/a/d/e")];
    for how in [
        "tmpfs", "proc", "sysfs", "devtmpfs", "bind", "unmount", "move", "expire",
    ] {
        let mut e = made(REGULAR);
        take(&mut e, Tmpfs("/tmp/b"), 0);
        take(&mut e, Directory("/tmp/c"), 0);
        let (at, to) = links[usize::from(matches!(how, "unmount" | "move" | "expire"))];
        let (to, link) = (e.put(0, to), e.put(1, at));
        assert_eq!(e.call(SYMLINK, [to, link, 0, 0, 0]), 0);
        assert!(e.on(OPEN, &format!("{at}/f"), [0, 0]) >= 0);
        match how {
            "bind" => take(&mut e, Bind("/tmp/b", "/tmp/a"), 0),
            "move" => take(&mut e, Move("/tmp/b", "/tmp/c"), 0),
            "unmount" => assert_eq!(e.on(UMOUNT2, "/tmp/b", [0, 0]), 0),
            "expire" => {
                assert_eq!(e.on(UMOUNT2, "/tmp/b", [MNT_EXPIRE, 0]), EAGAIN);
                assert_eq!(e.on(UMOUNT2, "/tmp/b", [MNT_EXPIRE, 0]), 0);
            }
            _ => {
                let (kind, at) = (e.put(0, how), e.put(1, "/tmp/a"));
                assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0, "{how}");
            }
        }
        assert_eq!(spot(&e), Some(("/d/e/f".into(), false, 0)), "{how}");
    }
}

/// The looking up before a mount is no use of the mounts it goes through: one
/// marked by `MNT_EXPIRE` goes at the next try, also with a file opened since the
/// mark whose path is still to look up.
#[test]
fn looking_the_places_up_leaves_an_expiry_mark() {
    let mut e = made(REGULAR);
    take(&mut e, Tmpfs("/tmp/b"), 0);
    take(&mut e, Directory("/tmp/c"), 0);
    let (to, at) = (e.put(0, "/tmp/a/d/e"), e.put(1, "/tmp/b/l"));
    assert_eq!(e.call(SYMLINK, [to, at, 0, 0, 0]), 0);
    let dir = e.on(OPEN, "/tmp/a", [0, 0]);
    assert!(dir >= 0);
    assert_eq!(e.on(UMOUNT2, "/tmp/b", [MNT_EXPIRE, 0]), EAGAIN);
    // No walk of this open ends on the marked mount.
    let (dir, link) = (dir as u64, e.put(0, "../b/l/f"));
    assert!(e.call(OPENAT, [dir, link, 0, 0, 0]) >= 0);
    take(&mut e, Tmpfs("/tmp/c"), 0);
    assert_eq!(e.on(UMOUNT2, "/tmp/b", [MNT_EXPIRE, 0]), 0);
}

/// What `/proc/self/fd/<fd>` reads.
fn name(e: &mut Env, fd: i64) -> String {
    let out = e.put(3, "");
    let length = e.on(READLINK, &format!("/proc/self/fd/{fd}"), [out, 0x100]);
    let mut text = vec![0; usize::try_from(length).unwrap()];
    e.m.read(paludarium_types::GuestAddr(out), &mut text)
        .unwrap();
    String::from_utf8(text).unwrap()
}

/// A file that a rename took out of the mount it was opened through is at it
/// again once under that mount's root, by where the rename took it and not by
/// the mount it is on itself, which may be another below.
#[test]
fn a_file_on_a_mount_below_is_back_with_the_directory_above() {
    for (below, out, back) in [
        (Tmpfs("/tmp/b/x/sub"), "/", "/tmp/b/x/sub"),
        (Bind("/tmp/a/d/z", "/tmp/b/x/sub"), "/", "/tmp/b/x/sub"),
    ] {
        let mut e = made(REGULAR);
        for at in ["/tmp/a/d/x", "/tmp/a/d/x/sub", "/tmp/a/d/z"] {
            take(&mut e, Directory(at), 0);
        }
        take(&mut e, Bind("/tmp/a/d", "/tmp/b"), 0);
        take(&mut e, below, 0);
        let fd = e.on(OPEN, "/tmp/b/x/sub", [0, 0]);
        assert!(fd >= 0);
        take(&mut e, Rename("/tmp/a/d/x", "/tmp/a/y"), 0);
        assert_eq!(name(&mut e, fd), out, "{below:?}");
        take(&mut e, Rename("/tmp/a/y", "/tmp/a/d/x"), 0);
        assert_eq!(name(&mut e, fd), back, "{below:?}");
    }
}

/// A removed file out of its mount stays out when the mount's root comes to the
/// name of a directory it was in, which is gone.
#[test]
fn a_removed_file_is_not_back_under_a_new_directory_of_the_name() {
    let mut e = made(REGULAR);
    take(&mut e, Directory("/tmp/a/r"), 0);
    take(&mut e, Make("/tmp/a/r/f"), REGULAR);
    take(&mut e, Bind("/tmp/a/r", "/tmp/b"), 0);
    let fd = e.on(OPEN, "/tmp/b/f", [0, 0]);
    assert!(fd >= 0);
    for step in [
        Directory("/tmp/a/o"),
        Rename("/tmp/a/r/f", "/tmp/a/o/f"),
        Remove("/tmp/a/o/f"),
        Make("/tmp/a/o/f"),
        Rename("/tmp/a/o/f", "/tmp/a/z"),
        RemoveDirectory("/tmp/a/o"),
        Rename("/tmp/a/r", "/tmp/a/o"),
    ] {
        take(&mut e, step, REGULAR);
    }
    assert_eq!(name(&mut e, fd), "/ (deleted)");
}

/// A symbolic link opened itself is not where it leads.
#[test]
fn an_open_link_is_not_where_it_leads() {
    let mut e = made(REGULAR);
    let (to, at) = (e.put(0, "d/e/f"), e.put(1, "/tmp/a/l"));
    assert_eq!(e.call(SYMLINK, [to, at, 0, 0, 0]), 0);
    assert!(e.on(OPEN, "/tmp/a/l", [O_PATH | O_NOFOLLOW, 0]) >= 0);
    take(&mut e, Rename("/tmp/a/d/e/f", "/tmp/a/g"), REGULAR);
    assert_eq!(spot(&e), None);
}

#[test]
fn a_file_made_without_a_name_is_in_its_directory() {
    let mut e = made(REGULAR);
    assert!(e.on(OPEN, "/tmp/a/d/e", [O_TMPFILE | 2, 0o600]) >= 0);
    take(&mut e, Rename("/tmp/a/d/e", "/tmp/a/x"), REGULAR);
    let (at, unnamed, gone) = spot(&e).unwrap();
    assert!(at.starts_with("/x/#"), "{at}");
    assert_eq!((unnamed, gone), (true, 0));
}

/// One made without a name stays in that directory also once this is gone and
/// another has its name, or it is renamed out of the mount it was opened by.
#[test]
fn a_file_made_without_a_name_stays_in_the_directory_it_was_made_in() {
    const E: &str = "/tmp/a/d/e";
    let again = [RemoveDirectory(E), Directory(E), Rename(E, "/tmp/a/x")];
    let above = Rename("/tmp/a/d", "/tmp/a/y");
    let out = Rename(E, "/tmp/a/x");
    let rows: [(&str, &[Step], &str, usize); 4] = [
        (E, &again[..1], "/d/e/#", 1),
        (E, &again, "/d/e/#", 1),
        (E, &[again[0], again[1], again[2], above], "/y/e/#", 1),
        ("/tmp/b/e", &[out, Directory(E)], "/x/#", 0),
    ];
    for (by, steps, place, removed) in rows {
        let mut e = made(REGULAR);
        take(&mut e, Remove("/tmp/a/d/e/f"), REGULAR);
        take(&mut e, Bind("/tmp/a/d", "/tmp/b"), 0);
        assert!(e.on(OPEN, by, [O_TMPFILE | 2, 0o600]) >= 0);
        for &step in steps {
            take(&mut e, step, REGULAR);
        }
        let (at, unnamed, gone) = spot(&e).unwrap();
        assert!(at.starts_with(place), "{steps:?}: {at}");
        assert_eq!((unnamed, gone), (true, removed), "{steps:?}");
    }
}

/// A file from start-up, before any mount was made, and after.
#[test]
fn a_file_of_the_first_mount_is_in_its_file_system() {
    let mut e = Env::new();
    for at in ["/tmp/d", "/tmp/b"] {
        take(&mut e, Directory(at), 0);
    }
    take(&mut e, Make("/tmp/d/f"), REGULAR);
    assert!(e.on(OPEN, "/tmp/d/f", [0, 0]) >= 0);
    take(&mut e, Bind("/tmp/d", "/tmp/b"), 0);
    take(&mut e, Tmpfs("/tmp/d"), 0);
    take(&mut e, Rename("/tmp/b/f", "/tmp/b/g"), 0);
    assert_eq!(spot(&e), Some(("/tmp/d/g".into(), false, 0)));
}

/// A description tells the mount its file was opened on and, once a change of
/// names has looked at it, the path those changes left, with how many of its
/// last names are gone: for a file and for a FIFO.
#[test]
fn a_description_tells_its_mount_and_its_place() {
    use crate::page_cache::Dentry;
    for kind in [REGULAR, FIFO] {
        let mut e = made(kind);
        let fd = e.on(OPEN, "/tmp/a/d/e/f", [O_NONBLOCK, 0]);
        assert!(fd >= 0, "{kind:o}");
        let told = |e: &Env| {
            let place = e.k.files.descriptor(fd as u64).unwrap().file.mount_place();
            let place = place.unwrap().downcast::<Dentry>().unwrap();
            let at =
                (place.at()).map(|(at, gone)| (String::from_utf8_lossy(at.path()).into(), gone));
            (place.mount.unique(), at)
        };
        // Nothing has looked the place up yet.
        let (on, at): (u64, Option<(String, usize)>) = told(&e);
        assert_eq!(at, None, "{kind:o}");
        take(&mut e, Rename("/tmp/a/d", "/tmp/a/y"), 0);
        assert_eq!(told(&e), (on, Some(("/y/e/f".into(), 0))), "{kind:o}");
        // The mount is the same one wherever it is, and the path says nothing of it.
        take(&mut e, Move("/tmp/a", "/tmp/b"), 0);
        assert_eq!(told(&e), (on, Some(("/y/e/f".into(), 0))), "{kind:o}");
        take(&mut e, Remove("/tmp/b/y/e/f"), 0);
        assert_eq!(told(&e), (on, Some(("/y/e/f".into(), 1))), "{kind:o}");
    }
    // A file opened by `O_PATH` tells it too.
    let mut e = made(REGULAR);
    let fd = e.on(OPEN, "/tmp/a/d/e/f", [O_PATH, 0]);
    assert!(fd >= 0);
    let place = e.k.files.descriptor(fd as u64).unwrap().file.mount_place();
    assert!(place.is_some_and(|place| place.is::<Dentry>()));
}

/// The mount of a task's working directory or root is told only with the
/// directory it was read with.
#[test]
fn a_tasks_mount_is_told_with_its_directory_alone() {
    const CHDIR: u64 = 80;
    let mut e = made(REGULAR);
    take(&mut e, Bind("/tmp/a", "/tmp/b"), 0);
    assert_eq!(e.on(CHDIR, "/tmp/b/d", [0, 0]), 0);
    let view = e.k.files.view();
    let on = view.on_mount_at(false, b"/tmp/b/d");
    assert!(on.is_some());
    // Not for a directory that the task has left by then.
    assert_eq!(view.on_mount_at(false, b"/tmp/a/d"), None);
    assert_eq!(e.on(CHDIR, "/tmp/a/d", [0, 0]), 0);
    assert_eq!(view.on_mount_at(false, b"/tmp/b/d"), None);
    let other = view.on_mount_at(false, b"/tmp/a/d");
    assert!(other.is_some() && other != on, "{other:?}, {on:?}");
    assert!(view.on_mount_at(true, b"/").is_some());
    assert_eq!(view.on_mount_at(true, b"/tmp"), None);
}
