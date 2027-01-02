//! A directory that something was mounted on since: a walk from it goes by its
//! path and finds what covers it (`docs/guide/limitations.md`), and
//! [`crate::files::Files::start_lost`] tells so. Each case of a directory
//! compares what it says with the `name` that a lookup from there finds.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const OUT: u64 = 0x60_4000;
const CWD: u64 = -100i64 as u64;
const CREAT: u64 = 0o100;
const DIRECTORY: u64 = 0o200_000;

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
/// `/tmp/t/dir` with a `name` of 3 bytes and `own`, open and the working
/// directory, and since covered by one with a `name` of 5 bytes and `cover`.
fn covered(bind: bool) -> (Env, u64) {
    let (mut e, fd) = uncovered();
    cover(&mut e, bind);
    (e, fd)
}
/// Covers the directory of [`uncovered`].
fn cover(e: &mut Env, bind: bool) {
    if bind {
        mount(e, "/tmp/t/other", "/tmp/t/dir");
    } else {
        mount(e, "", "/tmp/t/dir");
        make(e, "/tmp/t/dir/name", "cover");
        make(e, "/tmp/t/dir/cover", "");
        assert_eq!(on(e, 83, "/tmp/t/dir/sub"), 0);
        make(e, "/tmp/t/dir/sub/name", "cover");
    }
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

/// What `start_lost` says of `dir`, and the size of the `name` found from it:
/// 3 bytes in the directory itself, 5 in what covers it.
fn told(e: &mut Env, dir: u64) -> (bool, i64) {
    (e.k.files.start_lost(dir), size(e, dir, "name"))
}

#[test]
fn a_covered_start_of_a_walk_is_told() {
    // Nothing covers the directory.
    let (mut e, fd) = uncovered();
    assert_eq!(
        (told(&mut e, fd), told(&mut e, CWD)),
        ((false, 3), (false, 3))
    );
    // A directory the kernel makes, no descriptor, and a file that is none.
    let proc = open(&mut e, CWD, "/proc/self", DIRECTORY);
    assert!(proc >= 0 && !e.k.files.start_lost(proc as u64) && !e.k.files.start_lost(999));
    let file = open(&mut e, CWD, "/tmp/t/dir/name", 0);
    mount(&mut e, "", "/tmp/t/dir");
    assert!(file >= 0 && !e.k.files.start_lost(file as u64));
    // A mount on it, of either kind: the walk finds the cover's.
    for bind in [false, true] {
        let (mut e, fd) = covered(bind);
        assert_eq!(
            (told(&mut e, fd), told(&mut e, CWD)),
            ((false, 3), (false, 3)),
            "{bind}"
        );
    }
    // A mount on a directory above it.
    let (mut e, _) = uncovered();
    let sub = open(&mut e, CWD, "/tmp/t/dir/sub", DIRECTORY) as u64;
    assert_eq!(on(&mut e, 80, "/tmp/t/dir/sub"), 0);
    mount(&mut e, "/tmp/t/other", "/tmp/t/dir");
    assert_eq!(
        (told(&mut e, sub), told(&mut e, CWD)),
        ((false, 3), (false, 3))
    );
    // One opened by a `.` at its end, or through a link.
    let (mut e, _) = uncovered();
    let (to, link) = (e.put(0, "dir"), e.put(1, "/tmp/t/link"));
    assert_eq!(e.call(88, [to, link, 0, 0, 0]), 0);
    let plain = open(&mut e, CWD, "/tmp/t/dir/sub/.", DIRECTORY) as u64;
    let by_link = open(&mut e, CWD, "/tmp/t/link/sub", DIRECTORY) as u64;
    mount(&mut e, "/tmp/t/other", "/tmp/t/dir");
    assert_eq!(
        (told(&mut e, plain), told(&mut e, by_link)),
        ((false, 3), (false, 3))
    );
    // One opened by a `..`: its path leads to the cover as the others' do.
    let (mut e, _) = uncovered();
    let back = open(&mut e, CWD, "/tmp/t/dir/sub/..", DIRECTORY) as u64;
    mount(&mut e, "/tmp/t/other", "/tmp/t/dir");
    assert_eq!(told(&mut e, back), (false, 3));
    // A cover that is moved away covers no more, and one moved there does.
    let (mut e, fd) = covered(false);
    assert_eq!(on(&mut e, 83, "/tmp/t/away"), 0);
    let (from, to) = (e.put(0, "/tmp/t/dir"), e.put(1, "/tmp/t/away"));
    assert_eq!(e.call(165, [from, to, 0, 8192, 0]), 0);
    // The working directory's path goes with the mount that was on it.
    assert_eq!(
        (told(&mut e, fd), told(&mut e, CWD)),
        ((false, 3), (false, 3))
    );
    let (from, to) = (e.put(0, "/tmp/t/away"), e.put(1, "/tmp/t/dir"));
    assert_eq!(e.call(165, [from, to, 0, 8192, 0]), 0);
    assert_eq!(
        (told(&mut e, fd), told(&mut e, CWD)),
        ((false, 3), (false, 3))
    );
    // A mount made in another mount namespace, whose mounts are others:
    // the working directory is on the copy of its own, the descriptor on none here.
    let (mut e, fd) = uncovered();
    assert_eq!(e.call(272, [0x2_0000, 0, 0, 0, 0]), 0);
    mount(&mut e, "/tmp/t/other", "/tmp/t/dir");
    assert_eq!(
        (told(&mut e, fd), told(&mut e, CWD)),
        ((true, 5), (false, 3))
    );
    // A bind of the directory on itself shows the same files.
    let (mut e, fd) = uncovered();
    mount(&mut e, "/tmp/t/dir", "/tmp/t/dir");
    assert_eq!(
        (told(&mut e, fd), told(&mut e, CWD)),
        ((false, 3), (false, 3))
    );
    // One that left the mount it was opened through, by a rename, and has
    // a mount on its new path.
    let (mut e, _) = uncovered();
    for dir in ["/tmp/t/a", "/tmp/t/b", "/tmp/t/a/in"] {
        assert_eq!(on(&mut e, 83, dir), 0);
    }
    make(&mut e, "/tmp/t/a/in/name", "own");
    mount(&mut e, "/tmp/t/a", "/tmp/t/b");
    let out = open(&mut e, CWD, "/tmp/t/b/in", DIRECTORY) as u64;
    let (from, to) = (e.put(0, "/tmp/t/a/in"), e.put(1, "/tmp/t/out"));
    assert_eq!(e.call(82, [from, to, 0, 0, 0]), 0);
    let before = told(&mut e, out);
    mount(&mut e, "/tmp/t/other", "/tmp/t/out");
    assert_eq!((before, told(&mut e, out)), ((false, 3), (true, 5)));
    // A mount beside it covers nothing of it.
    let (mut e, fd) = uncovered();
    mount(&mut e, "", "/tmp/t/other");
    assert_eq!(
        (told(&mut e, fd), told(&mut e, CWD)),
        ((false, 3), (false, 3))
    );
    // Once the mount is gone, nothing covers it.
    let (mut e, fd) = covered(true);
    let at = e.put(0, "/tmp/t/dir");
    assert_eq!(e.call(166, [at, 2, 0, 0, 0]), 0);
    assert_eq!(
        (told(&mut e, fd), told(&mut e, CWD)),
        ((false, 3), (false, 3))
    );
}

/// A working directory and a descriptor whose mount was taken off while
/// they held it: a name is still found from them, on that mount, though the
/// path from the root leads there no more. That is no lost start.
#[test]
fn a_start_that_left_its_mount_is_not_told_as_lost() {
    let (mut e, fd) = uncovered();
    let at = e.put(0, "/tmp/t");
    assert_eq!(e.call(166, [at, 2, 0, 0, 0]), 0);
    assert_eq!(size(&mut e, CWD, "/tmp/t/dir/name"), -2);
    assert_eq!(
        (told(&mut e, fd), told(&mut e, CWD)),
        ((false, 3), (false, 3))
    );
}

/// A step up from below a cover is the same through the kernel's own layers
/// over the file system as in it: into the cover from inside the directory,
/// and from the directory to the one that holds it.
#[test]
fn a_step_up_from_below_a_cover_is_told_through_the_page_cache() {
    use paludarium_vfs::Route;
    for bind in [false, true] {
        let (mut e, _fd) = uncovered();
        let dir = Route::from_root("/tmp/t/dir");
        let held = e.k.files.fs().held_there(&dir).unwrap();
        cover(&mut e, bind);
        let fs = e.k.files.fs();
        let below = Route::on(held, b"/tmp/t/dir".to_vec());
        let size = |at: &Route| fs.metadata(&at.join(b"name"), true).map(|stat| stat.size);
        assert_eq!(size(&below), Ok(3), "bind {bind}");
        let top = fs.up(&below.join(b"sub")).unwrap();
        assert_eq!((top.shown(), size(&top)), (&b"/tmp/t/dir"[..], Ok(5)));
        let above = fs.up(&below).unwrap();
        assert_eq!(above.shown(), b"/tmp/t");
        // On its mount, not the path from the root.
        assert_eq!(Some(&above), fs.holder(&below).as_ref());
        assert_ne!(above, Route::from_root("/tmp/t"));
        assert_eq!(size(&above.join(b"dir")), Ok(5), "bind {bind}");
        let dots = fs.normalized(&below.join(b"sub/../name")).unwrap();
        assert_eq!(fs.metadata(&dots, true).map(|stat| stat.size), Ok(5));
    }
}

/// The walk of the permissions from a directory it is handed with its mount
/// looks names up below what covers that, steps up into the cover and above
/// it on that mount, and from the same path alone finds what main finds.
#[test]
fn the_walk_of_the_permissions_steps_up_on_the_mount_it_started_on() {
    use crate::permissions::walk_on;
    use paludarium_vfs::Route;
    for bind in [false, true] {
        let (mut e, _fd) = uncovered();
        let dir = Route::from_root("/tmp/t/dir");
        let held = e.k.files.fs().held_there(&dir).unwrap();
        cover(&mut e, bind);
        let below = Route::on(held, b"/tmp/t/dir".to_vec());
        let creds = crate::credentials::Credentials::default();
        let size = |e: &Env, start: &Route, raw: &[u8]| {
            let found = walk_on(&e.k.files, &creds, start.clone(), raw, true, false, false);
            found.unwrap().file.map(|stat| stat.size)
        };
        let names: [&[u8]; 7] = [
            b"name",
            b"sub/name",
            b"./sub/./name",
            b"sub/../name",
            b"../dir/name",
            b"sub/../../dir/sub/name",
            b"../../t/dir/name",
        ];
        let sizes = |e: &Env, start: &Route| names.map(|raw| size(e, start, raw));
        // By the path alone, all on top, as on main.
        assert_eq!(sizes(&e, &dir), [Some(5); 7], "bind {bind}");
        let own = [
            Some(3),
            Some(3),
            Some(3),
            Some(5),
            Some(5),
            Some(5),
            Some(5),
        ];
        assert_eq!(sizes(&e, &below), own, "bind {bind}");
        // A mount above since, on the directory that holds the mount the
        // walk started on, hides the path, not the way up to that mount.
        mount(&mut e, "", "/tmp");
        assert_eq!(sizes(&e, &dir), [None; 7], "bind {bind}");
        let own = [Some(3), Some(3), Some(3), Some(5), Some(5), Some(5), None];
        assert_eq!(sizes(&e, &below), own, "bind {bind}");
    }
}

/// A path that a check resolves by hand from a directory it is handed with
/// its mount comes to the places the walk of the permissions does, and from
/// the same path alone to what main finds.
#[test]
fn a_path_resolved_by_hand_steps_up_on_the_mount_it_started_on() {
    use crate::files::looked_up_at;
    use paludarium_vfs::Route;
    for bind in [false, true] {
        let (mut e, _fd) = uncovered();
        let dir = Route::from_root("/tmp/t/dir");
        let held = e.k.files.fs().held_there(&dir).unwrap();
        cover(&mut e, bind);
        let below = Route::on(held, b"/tmp/t/dir".to_vec());
        let size = |e: &Env, start: &Route, raw: &[u8]| {
            let files = &e.k.files;
            let found = looked_up_at(files, &start.clone().followed_by(b"/").followed_by(raw))?;
            files.fs().metadata(&found, true).ok().map(|stat| stat.size)
        };
        let names: [&[u8]; 7] = [
            b"name",
            b"sub/name",
            b"./sub/./name",
            b"sub/../name",
            b"../dir/name",
            b"sub/../../dir/sub/name",
            b"../../t/dir/name",
        ];
        let sizes = |e: &Env, start: &Route| names.map(|raw| size(e, start, raw));
        // By the path alone, all on top, as on main.
        assert_eq!(sizes(&e, &dir), [Some(5); 7], "bind {bind}");
        let own = [
            Some(3),
            Some(3),
            Some(3),
            Some(5),
            Some(5),
            Some(5),
            Some(5),
        ];
        assert_eq!(sizes(&e, &below), own, "bind {bind}");
        // A mount above since hides the path, not the way up to the mount
        // the walk started on.
        mount(&mut e, "", "/tmp");
        assert_eq!(sizes(&e, &dir), [None; 7], "bind {bind}");
        let own = [Some(3), Some(3), Some(3), Some(5), Some(5), Some(5), None];
        assert_eq!(sizes(&e, &below), own, "bind {bind}");
    }
}

/// The walk of the permissions stays at the root of the process, also where
/// it is handed that directory with its mount, below what covers it: a `..`
/// there goes on into the cover, as each step of a lookup does.
#[test]
fn the_walk_of_the_permissions_stays_at_a_root_it_started_below() {
    use crate::permissions::walk_on;
    use paludarium_vfs::Route;
    const CHROOT: u64 = 161;
    for bind in [false, true] {
        let (mut e, _fd) = uncovered();
        let dir = Route::from_root("/tmp/t/dir");
        let held = e.k.files.fs().held_there(&dir).unwrap();
        cover(&mut e, bind);
        assert_eq!(on(&mut e, CHROOT, "/tmp/t/dir"), 0);
        let below = Route::on(held, b"/tmp/t/dir".to_vec());
        let creds = crate::credentials::Credentials::default();
        for (start, size) in [(&dir, 5), (&below, 3)] {
            for raw in [
                &b"name"[..],
                b"../name",
                b"sub/../../name",
                b"../../../name",
            ] {
                let found = walk_on(&e.k.files, &creds, start.clone(), raw, true, false, false);
                let found = found.unwrap().file.map(|stat| stat.size);
                let what = String::from_utf8_lossy(raw);
                // A step up at the root, or to it from inside, comes into
                // its cover.
                let size = if raw == b"name" { size } else { 5 };
                assert_eq!(found, Some(size), "bind {bind}, {what}");
            }
        }
    }
}

/// What is missing on the way to a directory is told from the directory the
/// walk started in, on its mount: not by what covers that since, nor by the
/// names to it, which a mount above may hide.
#[test]
fn what_is_missing_on_the_way_is_told_from_the_start() {
    use crate::permissions::missing_on_the_way;
    use paludarium_types::Errno;
    const ENOENT: Errno = Errno::ENOENT;
    const ENOTDIR: Errno = Errno::ENOTDIR;
    use paludarium_vfs::Route;
    for bind in [false, true] {
        let (mut e, _fd) = uncovered();
        // Directories of one side each.
        assert_eq!(on(&mut e, 83, "/tmp/t/dir/below"), 0);
        assert_eq!(on(&mut e, 83, "/tmp/t/other/above"), 0);
        let dir = Route::from_root("/tmp/t/dir");
        let held = e.k.files.fs().held_there(&dir).unwrap();
        cover(&mut e, bind);
        if !bind {
            assert_eq!(on(&mut e, 83, "/tmp/t/dir/above"), 0);
        }
        let below = Route::on(held, b"/tmp/t/dir".to_vec());
        let told = |e: &Env, start: &Route| {
            [
                "",
                "/",
                "/sub",
                "/below",
                "/above",
                "/sub/gone/x",
                "/own/x",
                "/cover/x",
            ]
            .map(|rest| missing_on_the_way(&e.k.files, &start.clone().followed_by(rest.as_bytes())))
        };
        // By the path alone: of the cover, as on main.
        let of_cover = [
            Ok(()),
            Ok(()),
            Ok(()),
            Err(ENOENT),
            Ok(()),
            Err(ENOENT),
            Err(ENOENT),
            Err(ENOTDIR),
        ];
        assert_eq!(told(&e, &dir), of_cover, "bind {bind}");
        let own = [
            Ok(()),
            Ok(()),
            Ok(()),
            Ok(()),
            Err(ENOENT),
            Err(ENOENT),
            Err(ENOTDIR),
            Err(ENOENT),
        ];
        assert_eq!(told(&e, &below), own, "bind {bind}");
        // A mount above since hides the path, not the directory.
        mount(&mut e, "", "/tmp");
        assert_eq!(told(&e, &dir), [Err(ENOENT); 8], "bind {bind}");
        assert_eq!(told(&e, &below), own, "bind {bind}");
    }
}

/// So is what is missing from a start that is the root, whose path ends in
/// its slash.
#[test]
fn what_is_missing_from_a_covered_root_is_told_below_the_cover() {
    use crate::permissions::missing_on_the_way;
    use paludarium_types::Errno;
    use paludarium_vfs::Route;
    let (mut e, _fd) = uncovered();
    let held = e.k.files.fs().held_there(&Route::from_root("/")).unwrap();
    mount(&mut e, "", "/");
    let root = Route::on(held, b"/".to_vec());
    let told =
        |rest: &str| missing_on_the_way(&e.k.files, &root.clone().followed_by(rest.as_bytes()));
    assert_eq!(
        [told(""), told("tmp"), told("gone/x")],
        [Ok(()), Ok(()), Err(Errno::ENOENT)]
    );
}

/// A path resolved by hand stays at the root of the process, and where it
/// started in that directory, below what covers it, a `..` goes on into the
/// cover: the answers of the walk of the permissions.
#[test]
fn a_path_resolved_by_hand_stays_at_a_root_it_started_below() {
    use crate::files::looked_up_at;
    use paludarium_vfs::Route;
    const CHROOT: u64 = 161;
    for bind in [false, true] {
        let (mut e, _fd) = uncovered();
        let dir = Route::from_root("/tmp/t/dir");
        let held = e.k.files.fs().held_there(&dir).unwrap();
        cover(&mut e, bind);
        assert_eq!(on(&mut e, CHROOT, "/tmp/t/dir"), 0);
        let below = Route::on(held, b"/tmp/t/dir".to_vec());
        for (start, size) in [(&dir, 5), (&below, 3)] {
            for raw in ["name", "../name", "sub/../../name", "../../../name"] {
                let files = &e.k.files;
                let way = start.clone().followed_by(b"/").followed_by(raw.as_bytes());
                let found = looked_up_at(files, &way).unwrap();
                let found = files.fs().metadata(&found, true).map(|stat| stat.size);
                let size = if raw == "name" { size } else { 5 };
                assert_eq!(found, Ok(size), "bind {bind}, {raw}");
            }
        }
    }
}

/// The walk of the permissions stays at a root of the process that is one of
/// `/proc`'s directories, also where it is handed that with its mount: it does
/// not search `/proc`, which the caller may not.
#[test]
fn the_walk_of_the_permissions_stays_at_a_root_in_proc() {
    use crate::permissions::walk_on;
    use paludarium_vfs::Route;
    const CHMOD: u64 = 90;
    const CHROOT: u64 = 161;
    const SETRESUID: u64 = 117;
    let mut e = Env::new();
    let dir = Route::from_root("/proc/sysvipc");
    let held = e.k.files.fs().held_there(&dir).unwrap();
    let below = Route::on(held, b"/proc/sysvipc".to_vec());
    let path = e.put(0, "/proc");
    assert_eq!(e.call(CHMOD, [path, 0o700, 0, 0, 0]), 0);
    let walked = |e: &Env, start: &Route| {
        let creds = &e.t.state.credentials;
        walk_on(
            &e.k.files,
            creds,
            start.clone(),
            b"../msg",
            true,
            false,
            false,
        )
        .map(|_| ())
    };
    assert_eq!(on(&mut e, CHROOT, "/proc/sysvipc"), 0);
    assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
    assert_eq!([walked(&e, &dir), walked(&e, &below)], [Ok(()); 2]);
}

/// Whether a program's set-ID bits and capabilities count is told by the mount
/// that its path, kept with its start, leads to: by its flags, and by the user
/// namespace that owns its file system.
#[test]
fn whether_a_program_may_set_ids_is_told_from_the_start() {
    use crate::processes::may_suid;
    use paludarium_vfs::Route;
    const UNSHARE: u64 = 272;
    const NEWUSER_NEWNS: u64 = 0x1002_0000;
    const NOSUID: u64 = 2;
    let tmpfs = |e: &mut Env, flags: u64| {
        let (kind, at) = (e.put(2, "tmpfs"), e.put(1, "/tmp/t/dir"));
        assert_eq!(e.call(165, [kind, at, kind, flags, 0]), 0);
        make(e, "/tmp/t/dir/name", "cover");
    };
    // By the path alone, and from the directory the last mount covers.
    let told = |e: &Env, creds: &crate::credentials::Credentials, below: &Route| {
        let name = |from: &Route| may_suid(&e.k.files, creds, &from.join(b"name"));
        (name(&Route::from_root("/tmp/t/dir")), name(below))
    };
    let below = |e: &Env| {
        let held = e.k.files.fs().held_there(&Route::from_root("/tmp/t/dir"));
        Route::on(held.unwrap(), b"/tmp/t/dir".to_vec())
    };

    // `nosuid` over a mount that allows them, and under one.
    let (mut e, _fd) = uncovered();
    let creds = e.t.state.credentials.clone();
    let first = below(&e);
    tmpfs(&mut e, NOSUID);
    assert_eq!(told(&e, &creds, &first), (false, true));
    let second = below(&e);
    tmpfs(&mut e, 0);
    assert_eq!(told(&e, &creds, &second), (true, false));

    // A file system of a user namespace that the caller is not in, over one
    // of the first and under one of it.
    let (mut e, _fd) = uncovered();
    let outside = e.t.state.credentials.clone();
    assert_eq!(e.call(UNSHARE, [NEWUSER_NEWNS, 0, 0, 0, 0]), 0);
    let inside = e.t.state.credentials.clone();
    let first = below(&e);
    tmpfs(&mut e, 0);
    assert_eq!(told(&e, &outside, &first), (false, true));
    assert_eq!(told(&e, &inside, &first), (true, true));
    let second = below(&e);
    mount(&mut e, "/tmp/t/other", "/tmp/t/dir");
    assert_eq!(told(&e, &outside, &second), (true, false));
    assert_eq!(told(&e, &inside, &second), (true, true));
}

/// Makes the directory at `place` the root, as `chroot` does once it has found
/// and checked it.
fn enter(e: &mut Env, place: &paludarium_vfs::Route) -> Result<u64, paludarium_types::Errno> {
    let (k, t) = (&mut *e.k, &mut e.t);
    k.files.call_begins();
    let mut c = crate::syscalls::Context {
        number: CHROOT,
        tid: t.tid,
        host: &*k.host,
        shared_host: &k.host,
        files: &mut k.files,
        process: &mut t.state,
        cpu: &mut t.cpu,
        mem: &e.m,
        cancellation: &k.cancellation,
        inbox: &k.inbox,
        group: &k.group,
        processes: &k.processes,
    };
    let entered = crate::files::enter_root(&mut c, place, None);
    k.files.call_ends();
    entered
}
const CHROOT: u64 = 161;
const ENOENT: i64 = -2;
fn link(e: &mut Env, target: &str, at: &str) {
    let (target, at) = (e.put(0, target), e.put(1, at));
    assert_eq!(e.call(88, [target, at, 0, 0, 0]), 0);
}
/// [`uncovered`], with links to absolute paths and a directory that the cover
/// has not.
fn uncovered_with_links() -> Env {
    let (mut e, _fd) = uncovered();
    assert_eq!(on(&mut e, 83, "/tmp/t/dir/only"), 0);
    make(&mut e, "/tmp/t/dir/only/name", "only");
    link(&mut e, "/name", "/tmp/t/dir/link");
    link(&mut e, "/../name", "/tmp/t/dir/up");
    link(&mut e, "/sub", "/tmp/t/dir/to_sub");
    e
}

/// A root that is handed with the start of its walk is the directory found from
/// there, on its mount: its absolute paths and links start in that one, below
/// what covers it, and a `..` at it goes on into the cover. By the path alone
/// it is what the path leads to.
#[test]
fn a_root_is_the_directory_found_from_the_start_it_is_handed_with() {
    use paludarium_types::Errno;
    use paludarium_vfs::Route;
    let names = [
        "/name",
        "//./name",
        "/sub/name",
        "/link",
        "/own",
        "/cover",
        "/sub/../name",
        "/../name",
        "/up",
        "/to_sub/../../name",
    ];
    for (bind, above) in [(false, false), (true, false), (false, true), (true, true)] {
        let what = format!("bind {bind}, above {above}");
        let covered = || {
            let mut e = uncovered_with_links();
            let dir = Route::from_root("/tmp/t/dir");
            let held = e.k.files.fs().held_there(&dir).unwrap();
            cover(&mut e, bind);
            if above {
                mount(&mut e, "", "/tmp");
            }
            (e, dir, held)
        };
        // By the path alone, as on main.
        let (mut e, dir, held) = covered();
        let text = enter(&mut e, &dir);
        if above {
            assert_eq!(text, Err(Errno::ENOENT), "{what}");
            assert_eq!(e.k.files.root(), b"/", "{what}");
        } else {
            assert_eq!(text, Ok(0), "{what}");
            assert!(!e.k.files.root_place().keeps_start(), "{what}");
            assert_ne!(e.k.files.root_keeps(), Some(held.unique()), "{what}");
            let sizes = names.map(|name| size(&mut e, CWD, name));
            let top = [5, 5, 5, ENOENT, ENOENT, 0, 5, 5, ENOENT, ENOENT];
            assert_eq!(sizes, top, "{what}");
        }
        let only = dir.join(b"only");
        assert_eq!(enter(&mut covered().0, &only), Err(Errno::ENOENT), "{what}");

        // From the start.
        let (mut e, _, held) = covered();
        let below = Route::on(held.clone(), dir.shown().to_vec());
        assert_eq!(enter(&mut e, &below), Ok(0), "{what}");
        assert_eq!(e.k.files.root(), b"/tmp/t/dir", "{what}");
        assert_eq!(e.k.files.root_place(), below, "{what}");
        // The file system of the process tells it, through the page cache.
        assert_eq!(e.k.files.fs().root_place(), below, "{what}");
        assert_eq!(e.k.files.root_keeps(), Some(held.unique()), "{what}");
        let on = e.k.files.view().on_mount_at(true, b"/tmp/t/dir");
        assert_eq!(on, Some(held.unique()), "{what}");
        let sizes = names.map(|name| size(&mut e, CWD, name));
        let own = [3, 3, 3, 3, 0, ENOENT, 5, 5, 5, 5];
        assert_eq!(sizes, own, "{what}");
        // A path that a check resolves by hand comes to the same files.
        let resolved = ["link", "up"].map(|name| {
            let files = &e.k.files;
            let found = crate::files::looked_up_at(files, &below.join(name.as_bytes()));
            let found = files.fs().metadata(&found.unwrap(), true);
            found.map(|stat| stat.size)
        });
        assert_eq!(resolved, [Ok(3), Ok(5)], "{what}");

        // A directory below the start, which the cover has not.
        let (mut e, _, held) = covered();
        let only = Route::on(held, dir.shown().to_vec()).join(b"only");
        assert_eq!(enter(&mut e, &only), Ok(0), "{what}");
        assert_eq!(e.k.files.root(), b"/tmp/t/dir/only", "{what}");
        let sizes = ["/name", "/../name", "/own"].map(|name| size(&mut e, CWD, name));
        assert_eq!(sizes, [4, 4, ENOENT], "{what}");
    }
}

/// It stays that directory when something is mounted on it or on one above it
/// later.
#[test]
fn a_root_entered_from_a_start_stays_below_a_later_mount() {
    use paludarium_vfs::Route;
    for at in ["/tmp/t/dir/only", "/tmp/t/dir", "/tmp"] {
        let mut e = uncovered_with_links();
        let tmpfs = Route::from_root("/tmp/t");
        let held = e.k.files.fs().held_there(&tmpfs).unwrap();
        let only = Route::on(held.clone(), tmpfs.into_shown()).join(b"dir/only");
        assert_eq!(enter(&mut e, &only), Ok(0));
        assert_eq!(size(&mut e, CWD, "/name"), 4);
        let there = e.k.files.namespaced();
        there.bind(b"/tmp/t/other", at.as_bytes(), false).unwrap();
        assert_eq!(size(&mut e, CWD, "/name"), 4, "{at}");
        let now = Route::on(held, only.into_shown());
        assert_eq!(e.k.files.root_place(), now, "{at}");
    }
}

/// What a caller may do on the way from such a root is asked of the
/// directories that the walk goes by, not of those of the cover.
#[test]
fn the_permissions_on_the_way_from_a_root_are_of_the_directory_it_was_found_as() {
    use paludarium_vfs::Route;
    const CHMOD: u64 = 90;
    const LCHOWN: u64 = 94;
    const EACCES: i64 = -13;
    for from_start in [false, true] {
        let mut e = uncovered_with_links();
        link(&mut e, "/sub/name", "/tmp/t/dir/to_name");
        // A directory that anyone writes, with another user's link.
        assert_eq!(on(&mut e, 83, "/tmp/t/dir/shared"), 0);
        link(&mut e, "/name", "/tmp/t/dir/shared/theirs");
        link(&mut e, "/shared/theirs", "/tmp/t/dir/to_theirs");
        let theirs = e.put(0, "/tmp/t/dir/shared/theirs");
        assert_eq!(e.call(LCHOWN, [theirs, 1001, 1001, 0, 0]), 0);
        let shared = e.put(0, "/tmp/t/dir/shared");
        assert_eq!(e.call(CHMOD, [shared, 0o1777, 0, 0, 0]), 0);
        let dir = Route::from_root("/tmp/t/dir");
        let held = e.k.files.fs().held_there(&dir).unwrap();
        cover(&mut e, false);
        link(&mut e, "/sub/name", "/tmp/t/dir/to_name");
        let sub = e.put(0, "/tmp/t/dir/sub");
        assert_eq!(e.call(CHMOD, [sub, 0o700, 0, 0, 0]), 0);
        let place = match from_start {
            true => Route::on(held, dir.into_shown()),
            false => dir,
        };
        assert_eq!(enter(&mut e, &place), Ok(0));
        let files = &e.k.files;
        let links = &files.protected_symlinks;
        links.store(1, std::sync::atomic::Ordering::SeqCst);
        let credentials = &mut e.t.state.credentials;
        (credentials.fsuid, credentials.euid, credentials.uid) = (1000, 1000, 1000);
        credentials.effective = 0;
        let found = ["/sub/name", "/to_name", "/to_theirs"].map(|name| {
            let fd = open(&mut e, CWD, name, 0);
            fd.min(0)
        });
        let expected = match from_start {
            true => [0, 0, EACCES],
            false => [EACCES, EACCES, ENOENT],
        };
        assert_eq!(found, expected, "from the start: {from_start}");
    }
}

/// The root of all, covered since, is the one below the cover by its path, and
/// the cover from a start there.
#[test]
fn a_root_on_the_cover_of_the_root_of_all_is_told_by_its_start() {
    use paludarium_vfs::Route;
    let covered = || {
        let (mut e, _fd) = uncovered();
        let root = Route::from_root("/");
        let held = e.k.files.fs().held_there(&root).unwrap();
        mount(&mut e, "/tmp/t/other", "/");
        let below = Route::on(held, b"/".to_vec());
        let top = e.k.files.fs().up(&below).unwrap();
        (e, [root, below, top])
    };
    for (i, sizes) in [[ENOENT, 3], [ENOENT, 3], [5, ENOENT]]
        .into_iter()
        .enumerate()
    {
        let (mut e, places) = covered();
        assert_eq!(enter(&mut e, &places[i]), Ok(0), "{i}");
        let files = &e.k.files;
        assert_eq!(files.root(), b"/", "{i}");
        assert_eq!(files.root_place(), places[i], "{i}");
        // The topmost there is the namespace's own.
        assert_eq!(files.chrooted(), i == 1, "{i}");
        let names = ["/name", "/tmp/t/dir/name"];
        assert_eq!(names.map(|name| size(&mut e, CWD, name)), sizes, "{i}");
        // A new mount namespace has it on the copy of its mount.
        assert_eq!(e.call(272, [0x2_0000, 0, 0, 0, 0]), 0);
        let now = e.k.files.root_place();
        assert_eq!(now.keeps_start(), i > 0, "{i}");
        assert_eq!(now == places[i], i == 0, "{i}");
        assert_eq!(names.map(|name| size(&mut e, CWD, name)), sizes, "{i}");
    }
}

/// A root that is handed by its path alone is what that leads to, whatever the
/// path looks like, in a root too; a path that leads nowhere changes none.
#[test]
fn a_root_by_its_path_alone_is_what_that_leads_to() {
    use paludarium_types::Errno;
    use paludarium_vfs::Route;
    const NOENT: Errno = Errno::ENOENT;
    let (root, dir) = (&b"/"[..], &b"/tmp/t/dir"[..]);
    for inside in [false, true] {
        let was = if inside { dir } else { root };
        for (path, entered, now) in [
            ("", Ok(0), root),
            ("/", Ok(0), root),
            ("//", Ok(0), root),
            ("tmp/t", Ok(0), b"/tmp/t"),
            ("/tmp/t/dir", Ok(0), dir),
            ("/tmp/t/dir/", Ok(0), dir),
            ("/tmp//t/./dir/sub/..", Ok(0), dir),
            ("/tmp/t/gone", Err(NOENT), was),
            ("/proc/sys", Ok(0), b"/proc/sys"),
            ("gone", Err(NOENT), was),
        ] {
            let (mut e, _fd) = uncovered();
            if inside {
                assert_eq!(on(&mut e, CHROOT, "/tmp/t/dir"), 0);
            }
            let what = format!("{path:?}, inside {inside}");
            assert_eq!(enter(&mut e, &Route::from_root(path)), entered, "{what}");
            let files = &e.k.files;
            assert_eq!(files.root(), now, "{what}");
            assert!(!files.root_place().keeps_start(), "{what}");
            assert_eq!(files.chrooted(), now != root, "{what}");
            let there = files.namespaced();
            let on = paludarium_vfs::FileSystem::mount_unique(&*there, now);
            assert_eq!(files.view().on_mount_at(true, now), on, "{what}");
            let kept = (entered.is_ok() || inside).then_some(on).flatten();
            assert_eq!(files.root_keeps(), kept, "{what}");
        }
    }
}

/// A process whose root is `/tmp/t/dir/only`, found from the tmpfs at `/tmp/t`
/// and covered since, and whose working directory is `/`; and that tmpfs.
fn below_a_cover() -> (Env, paludarium_vfs::HeldMount) {
    use paludarium_vfs::Route;
    let mut e = uncovered_with_links();
    assert_eq!(on(&mut e, 80, "/"), 0);
    let tmpfs = Route::from_root("/tmp/t");
    let held = e.k.files.fs().held_there(&tmpfs).unwrap();
    let only = Route::on(held.clone(), tmpfs.into_shown()).join(b"dir/only");
    assert_eq!(enter(&mut e, &only), Ok(0));
    let there = e.k.files.namespaced();
    there
        .bind(b"/tmp/t/other", b"/tmp/t/dir/only", false)
        .unwrap();
    assert_eq!(size(&mut e, CWD, "/name"), 4);
    (e, held)
}
/// The root of `e` is at `path` on `held`, and is still the one below the cover.
fn is_below(e: &mut Env, held: &paludarium_vfs::HeldMount, path: &str) {
    let place = paludarium_vfs::Route::on(held.clone(), path.as_bytes().to_vec());
    assert_eq!(e.k.files.root_place(), place, "{path}");
    assert_eq!(e.k.files.root_keeps(), Some(held.unique()), "{path}");
    let on = e.k.files.view().on_mount_at(true, path.as_bytes());
    assert_eq!(on, Some(held.unique()), "{path}");
    assert_eq!(size(e, CWD, "/name"), 4, "{path}");
}

/// A root that was found from a start stays that directory on its mount when a
/// rename moves it, with a mount on it too.
#[test]
fn a_root_from_a_start_goes_along_with_a_rename() {
    const RENAME: u64 = 82;
    let (mut e, held) = below_a_cover();
    let (from, to) = (e.put(0, "tmp/t/dir"), e.put(1, "tmp/t/went"));
    assert_eq!(e.call(RENAME, [from, to, 0, 0, 0]), 0);
    is_below(&mut e, &held, "/tmp/t/went/only");
}

/// Nor does a move of its mount, or one of the mount that is on, take it off
/// that; and one whose mount is detached is still on it.
#[test]
fn a_root_from_a_start_stays_on_a_mount_that_moves_or_is_detached() {
    const MOUNT: u64 = 165;
    const MS_MOVE: u64 = 8192;
    const UMOUNT: u64 = 166;
    const MNT_DETACH: u64 = 2;
    let (mut e, held) = below_a_cover();
    assert_eq!(on(&mut e, 83, "tmp/u"), 0);
    let (from, to) = (e.put(0, "tmp/t"), e.put(1, "tmp/u"));
    assert_eq!(e.call(MOUNT, [from, to, 0, MS_MOVE, 0]), 0);
    is_below(&mut e, &held, "/tmp/u/dir/only");

    let at = e.put(0, "tmp/u");
    assert_eq!(e.call(UMOUNT, [at, MNT_DETACH, 0, 0, 0]), 0);
    let path = String::from_utf8(e.k.files.root()).unwrap();
    is_below(&mut e, &held, &path);
}

/// A new mount namespace has it on the copy of its mount, below the copy of what
/// covers it.
#[test]
fn a_root_from_a_start_is_on_the_copy_of_its_mount() {
    const UNSHARE: u64 = 272;
    let (mut e, held) = below_a_cover();
    assert_eq!(e.call(UNSHARE, [0x2_0000, 0, 0, 0, 0]), 0);
    assert_eq!(e.k.files.root(), b"/tmp/t/dir/only");
    let place = e.k.files.root_place();
    let copy = e.k.files.view().on_mount_at(true, place.shown()).unwrap();
    assert_ne!(copy, held.unique());
    assert!(place.keeps_start());
    assert_eq!(e.k.files.root_keeps(), Some(copy));
    assert_eq!(size(&mut e, CWD, "/name"), 4);
}

/// `pivot_root` by another process leaves it on its mount, and puts one that is
/// the old root, by a start too, on the new one.
#[test]
fn a_pivot_leaves_a_root_from_a_start_on_its_mount() {
    use paludarium_vfs::Route;
    const PIVOT_ROOT: u64 = 155;
    for old_root in [false, true] {
        let mut e = uncovered_with_links();
        assert_eq!(on(&mut e, 80, "/"), 0);
        assert_eq!(on(&mut e, 83, "/tmp/n"), 0);
        mount(&mut e, "", "/tmp/n");
        assert_eq!(on(&mut e, 83, "/tmp/n/old"), 0);
        make(&mut e, "/tmp/n/name", "the new root");
        assert!(e.call(57, [0; 5]) > 0);
        let (mut k, t) = e.k.take_child().unwrap();
        let m = k.take_spawn_memory().unwrap();
        let mut child = Env { k, t, m };
        let (at, name) = if old_root {
            ("/", "")
        } else {
            ("/tmp/t", "dir/only")
        };
        let at = Route::from_root(at);
        let held = child.k.files.fs().held_there(&at).unwrap();
        let mut root = Route::on(held.clone(), at.into_shown());
        if !old_root {
            root = root.join(name.as_bytes());
        }
        assert_eq!(enter(&mut child, &root), Ok(0));
        let (new, put) = (e.put(0, "/tmp/n"), e.put(1, "/tmp/n/old"));
        assert_eq!(e.call(PIVOT_ROOT, [new, put, 0, 0, 0]), 0);
        if old_root {
            assert!(!child.k.files.root_place().keeps_start());
            assert_eq!(size(&mut child, CWD, "/name"), 12);
        } else {
            is_below(&mut child, &held, "/old/tmp/t/dir/only");
        }
    }
}
