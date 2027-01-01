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
            ((true, 5), (true, 5)),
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
        ((true, 5), (true, 5))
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
        ((true, 5), (true, 5))
    );
    // One opened by a `..`: its path leads to the cover as the others' do.
    let (mut e, _) = uncovered();
    let back = open(&mut e, CWD, "/tmp/t/dir/sub/..", DIRECTORY) as u64;
    mount(&mut e, "/tmp/t/other", "/tmp/t/dir");
    assert_eq!(told(&mut e, back), (true, 5));
    // A cover that is moved away covers no more, and one moved there does.
    let (mut e, fd) = covered(false);
    assert_eq!(on(&mut e, 83, "/tmp/t/away"), 0);
    let (from, to) = (e.put(0, "/tmp/t/dir"), e.put(1, "/tmp/t/away"));
    assert_eq!(e.call(165, [from, to, 0, 8192, 0]), 0);
    // The working directory's path goes with the mount that was on it.
    assert_eq!(
        (told(&mut e, fd), told(&mut e, CWD)),
        ((false, 3), (true, 5))
    );
    let (from, to) = (e.put(0, "/tmp/t/away"), e.put(1, "/tmp/t/dir"));
    assert_eq!(e.call(165, [from, to, 0, 8192, 0]), 0);
    assert_eq!(
        (told(&mut e, fd), told(&mut e, CWD)),
        ((true, 5), (true, 5))
    );
    // A mount made in another mount namespace, whose mounts are others.
    let (mut e, fd) = uncovered();
    assert_eq!(e.call(272, [0x2_0000, 0, 0, 0, 0]), 0);
    mount(&mut e, "/tmp/t/other", "/tmp/t/dir");
    assert_eq!(
        (told(&mut e, fd), told(&mut e, CWD)),
        ((true, 5), (true, 5))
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
