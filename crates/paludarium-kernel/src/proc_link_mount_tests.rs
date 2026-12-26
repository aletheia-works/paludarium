//! A change of one of the kernel's own files by a link of `/proc/<pid>/fd`:
//! the mount it was opened on says whether it may be changed.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;

const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const MKDIR: u64 = 83;
const MOUNT: u64 = 165;
const MS_BIND: u64 = 4096;
const FDCWD: u64 = -100_i64 as u64;

/// Each change of the file at `path`: chmod, chown, a new time, truncate,
/// setxattr, removexattr, an open to write, `access` to write, and an open to
/// read that empties.
fn changes(e: &mut Env, path: &str) -> [i64; 9] {
    let (name, value) = (e.put(6, "trusted.t"), e.put(7, "v"));
    let at = e.put(0, path);
    let answers = [
        e.call(90, [at, 0o644, 0, 0, 0]),
        e.call(92, [at, 0, 0, 0, 0]),
        e.call(280, [FDCWD, at, 0, 0, 0]),
        e.call(76, [at, 0, 0, 0, 0]),
        e.call(188, [at, name, value, 1, 0]),
        e.call(197, [at, name, 0, 0, 0]),
        e.call(OPEN, [at, 1, 0, 0, 0]),
        e.call(21, [at, 2, 0, 0, 0]),
        e.call(OPEN, [at, 0o1000, 0, 0, 0]),
    ];
    for open in [answers[6], answers[8]] {
        if open >= 0 {
            e.call(CLOSE, [open as u64, 0, 0, 0, 0]);
        }
    }
    answers.map(|answer| answer.min(0))
}

/// Mounts the file system `kind` on `/tmp/r`, over what is there.
fn mount(e: &mut Env, kind: &str, read_only: bool) {
    // By way of another place, as one is not mounted twice in a row at one.
    let from = e.put(3, "/tmp/s");
    e.on(MKDIR, "/tmp/s", [0o755, 0]);
    let name = e.put(4, if kind == "devpts" { "/dev/pts" } else { kind });
    // No other devpts is mounted here.
    let flags = if kind == "devpts" { MS_BIND } else { 0 };
    assert_eq!(e.call(MOUNT, [name, from, name, flags, 0]), 0, "{kind}");
    let at = e.put(5, "/tmp/r");
    assert_eq!(e.call(MOUNT, [from, at, 0, MS_BIND, 0]), 0, "{kind}");
    // MNT_DETACH.
    assert_eq!(e.call(166, [from, 2, 0, 0, 0]), 0, "{kind}");
    // MS_REMOUNT | MS_BIND, of this mount alone.
    let flags = 0x1020 | u64::from(read_only);
    assert_eq!(e.call(MOUNT, [0, at, 0, flags, 0]), 0, "{kind}");
}

/// What the link of the caller's descriptor and that of another process's give
/// is what the path gave, also once another mount shows the path. sysfs is a
/// file system of names here, which finds a file by its name and inode, so
/// that a mount over it is asked by some calls.
#[test]
fn a_link_of_a_descriptor_asks_the_mount_it_was_opened_on() {
    let mut differ = Vec::new();
    for (kind, file) in [
        ("proc", ""),
        ("proc", "version"),
        ("proc", "sys/kernel/threads-max"),
        ("proc", "sys/kernel"),
        ("proc", "1/comm"),
        ("proc", "1/fd"),
        ("proc", "1/net/dev"),
        ("proc", "1/mounts"),
        ("devtmpfs", "null"),
        ("devtmpfs", ""),
        ("devpts", "ptmx"),
        ("devpts", ""),
        ("sysfs", "devices/system/cpu/online"),
        ("sysfs", ""),
    ] {
        for (read_only, covered) in [(false, false), (false, true), (true, false), (true, true)] {
            if covered && kind == "sysfs" {
                continue;
            }
            let mut e = Env::new();
            assert_eq!(e.on(MKDIR, "/tmp/r", [0o755, 0]), 0);
            mount(&mut e, kind, read_only);
            let path = format!("/tmp/r/{file}");
            let by_path = changes(&mut e, &path);
            let fd = e.on(OPEN, &path, [0, 0]);
            assert!(fd >= 0, "{kind} {file}: {fd}");
            if covered {
                mount(&mut e, kind, !read_only);
            }
            let own = changes(&mut e, &format!("/proc/self/fd/{fd}"));
            let pid = e.call(57, [0; 5]);
            assert!(pid > 0, "{pid}");
            let (mut k, t) = e.k.take_child().unwrap();
            let m = k.take_spawn_memory().unwrap();
            let _child = Env { k, t, m };
            assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
            let other = changes(&mut e, &format!("/proc/{pid}/fd/{fd}"));
            if own != by_path || other != by_path {
                differ.push(format!(
                    "{kind} {file}, read-only: {read_only}, covered: {covered}\n  \
                     path  {by_path:?}\n  own   {own:?}\n  other {other:?}"
                ));
            }
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}
