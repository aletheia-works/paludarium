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
