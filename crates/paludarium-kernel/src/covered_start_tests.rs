//! A directory that something was mounted on since: a walk from it goes by its
//! path and finds what covers it (`docs/guide/limitations.md`), and
//! [`crate::files::Files::start_lost`] tells so.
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
    if bind {
        mount(&mut e, "/tmp/t/other", "/tmp/t/dir");
    } else {
        mount(&mut e, "", "/tmp/t/dir");
        make(&mut e, "/tmp/t/dir/name", "cover");
        make(&mut e, "/tmp/t/dir/cover", "");
        assert_eq!(on(&mut e, 83, "/tmp/t/dir/sub"), 0);
        make(&mut e, "/tmp/t/dir/sub/name", "cover");
    }
    (e, fd)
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
    // A file that is on no mount, and no descriptor.
    let proc = open(&mut e, CWD, "/proc/self", DIRECTORY) as u64;
    assert!(!e.k.files.start_lost(proc) && !e.k.files.start_lost(999));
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
