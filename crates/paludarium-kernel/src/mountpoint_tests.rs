//! Files that a mount in another namespace is on, removed or replaced: the
//! mount goes, and what a process there holds on it stays usable. The
//! expected results are Linux 7.4's.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const OUT: u64 = 0x60_4000;
const READ: u64 = 0;
const WRITE: u64 = 1;
const OPEN: u64 = 2;
const LSEEK: u64 = 8;
const FORK: u64 = 57;
const GETCWD: u64 = 79;
const CHDIR: u64 = 80;
const RENAME: u64 = 82;
const READLINK: u64 = 89;
const UMOUNT2: u64 = 166;
const MKDIR: u64 = 83;
const RMDIR: u64 = 84;
const LINK: u64 = 86;
const UNLINK: u64 = 87;
const UNSHARE: u64 = 272;
const NEWNS: u64 = 0x2_0000;
const ENOENT: i64 = -2;
const EBUSY: i64 = -16;
const EINVAL: i64 = -22;

/// A child of `e` in a mount namespace of its own.
fn elsewhere(e: &mut Env) -> Env {
    assert!(e.call(FORK, [0; 5]) > 0);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let mut child = Env { k, t, m };
    assert_eq!(child.call(UNSHARE, [NEWNS, 0, 0, 0, 0]), 0);
    child
}
fn text(e: &Env, length: i64) -> Vec<u8> {
    let mut bytes = vec![0; usize::try_from(length).unwrap()];
    e.m.read(GuestAddr(OUT), &mut bytes).unwrap();
    bytes
}

/// A child with a tmpfs on `/tmp/d`, in it with the file `held` open: the
/// descriptor.
fn holding(e: &mut Env) -> (Env, u64) {
    assert_eq!(e.on(MKDIR, "/tmp/d", [0o755, 0]), 0);
    let mut child = elsewhere(e);
    assert_eq!(child.mount("/tmp/d", 0), 0);
    let fd = child.on(OPEN, "/tmp/d/held", [0o102, 0o644]);
    assert!(fd >= 0, "{fd}");
    assert_eq!(child.on(CHDIR, "/tmp/d", [0, 0]), 0);
    (child, fd as u64)
}
/// What the link of `fd` in `/proc/self/fd` reads.
fn named(e: &mut Env, fd: u64) -> Vec<u8> {
    let length = e.on(READLINK, &format!("/proc/self/fd/{fd}"), [OUT, 256]);
    text(e, length)
}
/// The file and the working directory still work, on no path.
fn still_works(child: &mut Env, fd: u64) {
    let data = child.put(3, "kept");
    assert_eq!(child.call(WRITE, [fd, data, 4, 0, 0]), 4);
    assert_eq!(child.call(LSEEK, [fd, 0, 0, 0, 0]), 0);
    assert_eq!(child.call(READ, [fd, OUT, 16, 0, 0]), 4);
    assert_eq!(text(child, 4), b"kept");
    let length = child.call(GETCWD, [OUT, 256, 0, 0, 0]);
    assert_eq!(text(child, length), b"(unreachable)/\0");
    assert_eq!(child.stat("held"), 0);
    child.make("new");
    assert_eq!(child.on(MKDIR, "in", [0o755, 0]), 0);
    assert_eq!(child.two(RENAME, "new", "in/new"), 0);
    assert_eq!(child.stat("in/new"), 0);
    // Its mount is in no namespace, and has no path.
    assert_eq!(named(child, fd), b"/held");
    assert_eq!(child.on(UMOUNT2, ".", [2, 0]), EINVAL);
    assert_eq!(child.mount("in", 0), ENOENT);
    assert_eq!(child.two(RENAME, "held", "in/held"), 0);
    assert_eq!(named(child, fd), b"/in/held");
    assert_eq!(child.on(UNLINK, "in/held", [0, 0]), 0);
    assert_eq!(named(child, fd), b"/in/held (deleted)");
}

#[test]
fn what_is_held_on_a_mount_stays_once_its_directory_is_removed_elsewhere() {
    let mut e = Env::new();
    let (mut child, fd) = holding(&mut e);
    assert_eq!(e.on(RMDIR, "/tmp/d", [0, 0]), 0);
    assert_eq!(child.stat("/tmp/d"), ENOENT);
    still_works(&mut child, fd);
}
#[test]
fn what_is_held_on_a_mount_stays_once_its_directory_is_replaced_elsewhere() {
    let mut e = Env::new();
    let (mut child, fd) = holding(&mut e);
    assert_eq!(e.on(MKDIR, "/tmp/n", [0o755, 0]), 0);
    assert_eq!(e.two(RENAME, "/tmp/n", "/tmp/d"), 0);
    // The directory now there is the one renamed, with nothing on it.
    assert_eq!(child.stat("/tmp/d"), 0);
    assert_eq!(child.stat("/tmp/d/held"), ENOENT);
    still_works(&mut child, fd);
}
/// The same once the program's own `umount2` takes the mount, with a file
/// under it, opened before the mount, still at its path.
#[test]
fn what_is_held_on_a_mount_stays_once_it_is_detached() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/d", [0o755, 0]), 0);
    let under = e.on(OPEN, "/tmp/d/held", [0o102, 0o644]) as u64;
    assert_eq!(e.mount("/tmp/d", 0), 0);
    let fd = e.on(OPEN, "/tmp/d/held", [0o102, 0o644]) as u64;
    assert_eq!(e.on(CHDIR, "/tmp/d", [0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "/tmp/d", [2, 0]), 0);
    assert_eq!(named(&mut e, under), b"/tmp/d/held");
    still_works(&mut e, fd);
    assert_eq!(e.two(RENAME, "/tmp/d", "/tmp/moved"), 0);
    assert_eq!(named(&mut e, under), b"/tmp/moved/held");
}
/// A mount follows a rename of the directory it is on, and one on a file
/// stays through a rename onto another name of that file.
#[test]
fn a_mount_elsewhere_stays_on_a_file_that_is_not_removed() {
    let mut e = Env::new();
    let (mut child, _) = holding(&mut e);
    e.make("/tmp/f");
    assert_eq!(e.two(LINK, "/tmp/f", "/tmp/l"), 0);
    assert_eq!(child.bind("/tmp/d/held", "/tmp/f"), 0);
    assert_eq!(child.on(UNLINK, "/tmp/f", [0, 0]), EBUSY);
    assert_eq!(e.two(RENAME, "/tmp/l", "/tmp/f"), 0);
    assert_eq!(child.on(UNLINK, "/tmp/f", [0, 0]), EBUSY);
    assert_eq!(e.two(RENAME, "/tmp/d", "/tmp/moved"), 0);
    assert_eq!(child.stat("/tmp/moved/held"), 0);
    let length = child.call(GETCWD, [OUT, 256, 0, 0, 0]);
    assert_eq!(text(&child, length), b"/tmp/moved\0");
    assert_eq!(e.on(RMDIR, "/tmp/moved", [0, 0]), 0);
    assert_eq!(e.on(UNLINK, "/tmp/f", [0, 0]), 0);
    assert_eq!(child.stat("/tmp/f"), ENOENT);
    assert_eq!(child.stat("/tmp/moved"), ENOENT);
}
