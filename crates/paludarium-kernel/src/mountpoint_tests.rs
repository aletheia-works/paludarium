//! Files that a mount in another namespace is on, removed or replaced: the
//! mount goes, and what a process there holds on it stays usable. The
//! expected results are Linux 7.4's.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use paludarium_types::{Errno, GuestAddr};

const OUT: u64 = 0x60_4000;
const READ: u64 = 0;
const WRITE: u64 = 1;
const OPEN: u64 = 2;
const LSEEK: u64 = 8;
const FORK: u64 = 57;
const GETCWD: u64 = 79;
const CHDIR: u64 = 80;
const RENAME: u64 = 82;
const SYMLINK: u64 = 88;
const GETPID: u64 = 39;
const READLINK: u64 = 89;
const PIVOT_ROOT: u64 = 155;
const UMOUNT2: u64 = 166;
const MKDIR: u64 = 83;
const RMDIR: u64 = 84;
const LINK: u64 = 86;
const UNLINK: u64 = 87;
const MMAP: u64 = 9;
const FCHDIR: u64 = 81;
const MOUNT: u64 = 165;
const UNSHARE: u64 = 272;
const SETNS: u64 = 308;
const OPEN_TREE: u64 = 428;
const MOVE_MOUNT: u64 = 429;
const FDCWD: u64 = (-100i64) as u64;
const NEWNS: u64 = 0x2_0000;
const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const MS_SHARED: u64 = 1 << 20;
const EBUSY: i64 = -16;
const EINVAL: i64 = -22;
const ENOTDIR: i64 = -20;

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
    // A file opened there since is named from the mount's root too.
    let new = child.on(OPEN, "new", [2, 0]) as u64;
    assert_eq!(named(child, new), b"/new");
    assert!(child.call6(MMAP, [0, 4096, 1, 1, new, 0]) > 0);
    let maps = child.on(OPEN, "/proc/self/maps", [0, 0]) as u64;
    let length = child.call(READ, [maps, OUT, 0x800, 0, 0]);
    let maps = String::from_utf8(text(child, length)).unwrap();
    assert!(maps.contains(" /new\n"), "{maps}");
    assert_eq!(child.on(MKDIR, "in", [0o755, 0]), 0);
    assert_eq!(child.two(RENAME, "new", "in/new"), 0);
    assert_eq!(child.stat("in/new"), 0);
    // Its mount is in no namespace, and has no path.
    assert_eq!(named(child, fd), b"/held");
    assert_eq!(child.on(UMOUNT2, ".", [2, 0]), EINVAL);
    let (from, to) = (child.put(0, "."), child.put(1, "/tmp/m/d"));
    let moved = child.call(MOVE_MOUNT, [FDCWD, from, FDCWD, to, 0]);
    assert_eq!(moved, EINVAL);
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
/// A mount on the one whose directory is removed elsewhere is alone too, as
/// in Linux master, which the kernel of the comparisons may be older than.
#[test]
fn a_mount_below_one_whose_directory_is_removed_is_apart_from_it() {
    let mut e = Env::new();
    let (mut child, _) = holding(&mut e);
    assert_eq!(child.on(MKDIR, "in", [0o755, 0]), 0);
    assert_eq!(child.mount("/tmp/d/in", 0), 0);
    let fd = child.on(OPEN, "in/x", [0o102, 0o644]) as u64;
    assert_eq!(e.on(RMDIR, "/tmp/d", [0, 0]), 0);
    assert_eq!(named(&mut child, fd), b"/x");
    assert_eq!(child.stat("in"), 0);
    assert_eq!(child.stat("in/x"), ENOENT);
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
    let (mut child, fd) = holding(&mut e);
    e.make("/tmp/f");
    assert_eq!(e.two(LINK, "/tmp/f", "/tmp/l"), 0);
    assert_eq!(child.bind("/tmp/d/held", "/tmp/f"), 0);
    assert_eq!(child.on(UNLINK, "/tmp/f", [0, 0]), EBUSY);
    assert_eq!(e.two(RENAME, "/tmp/l", "/tmp/f"), 0);
    assert_eq!(child.on(UNLINK, "/tmp/f", [0, 0]), EBUSY);
    assert_eq!(e.two(RENAME, "/tmp/d", "/tmp/moved"), 0);
    assert_eq!(child.stat("/tmp/moved/held"), 0);
    assert_eq!(named(&mut child, fd), b"/tmp/moved/held");
    let length = child.call(GETCWD, [OUT, 256, 0, 0, 0]);
    assert_eq!(text(&child, length), b"/tmp/moved\0");
    assert_eq!(e.on(RMDIR, "/tmp/moved", [0, 0]), 0);
    assert_eq!(e.on(UNLINK, "/tmp/f", [0, 0]), 0);
    assert_eq!(child.stat("/tmp/f"), ENOENT);
    assert_eq!(child.stat("/tmp/moved"), ENOENT);
}
/// An unmount that propagates leaves what is held on the mounts it takes in
/// other namespaces usable too.
#[test]
fn what_is_held_on_a_mount_stays_once_an_unmount_propagates() {
    let mut e = Env::new();
    let at = e.put(1, "/tmp/m");
    assert_eq!(e.call(MOUNT, [0, at, 0, MS_SHARED, 0]), 0);
    let mut child = elsewhere(&mut e);
    assert_eq!(e.mount("/tmp/m/d", 0), 0);
    let fd = child.on(OPEN, "/tmp/m/d/held", [0o102, 0o644]) as u64;
    assert_eq!(child.on(CHDIR, "/tmp/m/d", [0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "/tmp/m/d", [2, 0]), 0);
    assert_eq!(child.stat("/tmp/m/d/held"), ENOENT);
    still_works(&mut child, fd);
}
/// A working directory on a mount in a tree `open_tree` copied stays once
/// the directory the mount is on is removed.
#[test]
fn a_working_directory_stays_on_a_mount_of_a_copied_tree() {
    let mut e = Env::new();
    let at = e.put(0, "/tmp/m");
    // OPEN_TREE_CLONE | AT_RECURSIVE
    let tree = e.call(OPEN_TREE, [FDCWD, at, 0x8001, 0, 0]);
    assert!(tree >= 0, "{tree}");
    assert_eq!(e.call(FCHDIR, [tree as u64, 0, 0, 0, 0]), 0);
    assert_eq!(e.on(CHDIR, "in", [0, 0]), 0);
    assert_eq!(e.stat("f"), 0);
    assert_eq!(e.on(UMOUNT2, "/tmp/m/in", [2, 0]), 0);
    assert_eq!(e.on(RMDIR, "/tmp/m/in", [0, 0]), 0);
    assert_eq!(e.stat("f"), 0);
    let fd = e.on(OPEN, "f", [2, 0]) as u64;
    assert_eq!(named(&mut e, fd), b"/f");
}
/// The name of the file open as `fd` as Linux's `d_path` gives it, which no
/// `/proc` is left to show.
fn named_by_place(e: &Env, fd: u64) -> Vec<u8> {
    let open = e.k.files.descriptor(fd).unwrap();
    open.file.dentry_path().unwrap().0
}
/// `MNT_DETACH` of the namespace's root names what is open from the root of
/// the mount each file is on.
#[test]
fn a_detached_root_names_its_files_from_their_mounts() {
    let mut e = Env::new();
    let at = e.put(0, "/tmp/m");
    // OPEN_TREE_NAMESPACE | AT_RECURSIVE
    let made = e.call(OPEN_TREE, [FDCWD, at, 0x8002, 0, 0]);
    assert!(made >= 0, "{made}");
    assert_eq!(e.call(SETNS, [made as u64, NEWNS, 0, 0, 0]), 0);
    let top = e.on(OPEN, "/f", [2, 0]) as u64;
    let below = e.on(OPEN, "/in/f", [2, 0]) as u64;
    assert_eq!(named_by_place(&e, below), b"/in/f");
    assert_eq!(e.on(UMOUNT2, "/", [2, 0]), 0);
    assert_eq!(named_by_place(&e, top), b"/f");
    assert_eq!(named_by_place(&e, below), b"/f");
}
/// The mount `umount2` found at the root goes, and what is on it is named
/// so, though a `pivot_root` put another there before it was taken away.
#[test]
fn a_root_that_pivot_root_moved_is_the_one_detached() {
    let mut e = Env::new();
    let at = e.put(0, "/tmp/m");
    // OPEN_TREE_NAMESPACE | AT_RECURSIVE
    let made = e.call(OPEN_TREE, [FDCWD, at, 0x8002, 0, 0]);
    assert!(made >= 0, "{made}");
    assert_eq!(e.call(SETNS, [made as u64, NEWNS, 0, 0, 0]), 0);
    assert_eq!(e.on(MKDIR, "/n", [0o755, 0]), 0);
    assert_eq!(e.mount("/n", 0), 0);
    assert_eq!(e.on(MKDIR, "/n/old", [0o755, 0]), 0);
    e.make("/n/g");
    let at = |e: &Env, path: &[u8]| e.k.files.namespaced().umount_target(path).unwrap();
    let (found, other) = (at(&e, b"/"), at(&e, b"/n"));
    assert!(found.namespace_root);
    assert_eq!(e.two(PIVOT_ROOT, "/n", "/n/old"), 0);
    let new = e.on(OPEN, "/g", [2, 0]) as u64;
    let below = e.on(OPEN, "/old/in/f", [2, 0]) as u64;
    // Without MNT_DETACH it is busy, as any mount that is in use.
    assert_eq!(e.k.files.take_away(found.id, false), Err(Errno(16)));
    assert_eq!(named_by_place(&e, below), b"/old/in/f");
    let taken = e.k.files.take_away(found.id, true);
    assert!(taken.is_ok(), "{taken:?}");
    let root = at(&e, b"/");
    assert!(root.namespace_root && root.id == other.id);
    assert_eq!(e.stat("/g"), 0);
    assert_eq!(e.stat("/old/in/f"), ENOENT);
    assert_eq!(named_by_place(&e, below), b"/f");
    assert_eq!(named_by_place(&e, new), b"/g");
}
/// The other way round: the mount `umount2` found is the root by the time it
/// is taken away. It goes as the root does, which leaves the nullfs.
#[test]
fn a_mount_that_pivot_root_made_the_root_is_detached_as_the_root() {
    let mut e = Env::new();
    let at = e.put(0, "/tmp/m");
    // OPEN_TREE_NAMESPACE | AT_RECURSIVE
    let made = e.call(OPEN_TREE, [FDCWD, at, 0x8002, 0, 0]);
    assert!(made >= 0, "{made}");
    assert_eq!(e.call(SETNS, [made as u64, NEWNS, 0, 0, 0]), 0);
    assert_eq!(e.on(MKDIR, "/n", [0o755, 0]), 0);
    assert_eq!(e.mount("/n", 0), 0);
    assert_eq!(e.on(MKDIR, "/n/old", [0o755, 0]), 0);
    let at = |e: &Env, path: &[u8]| e.k.files.namespaced().umount_target(path).unwrap();
    let found = at(&e, b"/n");
    assert!(!found.namespace_root);
    assert_eq!(e.two(PIVOT_ROOT, "/n", "/n/old"), 0);
    let taken = e.k.files.take_away(found.id, true);
    assert!(taken.is_ok(), "{taken:?}");
    let root = at(&e, b"/");
    assert!(root.namespace_root && root.id != found.id);
    assert_eq!(root.kind, "nullfs");
    // It is gone, so a second time finds nothing.
    assert_eq!(e.k.files.take_away(found.id, true), Err(Errno::EINVAL));
}
/// A program that runs from a file under a mount made since keeps its name
/// once that mount is detached.
#[test]
fn what_runs_from_under_a_detached_mount_keeps_its_name() {
    let mut e = Env::new();
    let files = &e.k.files;
    let (fs, whole) = (files.fs(), files.namespaced());
    let place = files
        .caches
        .keep_place(fs.whole(), &whole, (0, 0), b"/tmp/m/d/g");
    assert_eq!(e.mount("/tmp/m/d", 0), 0);
    e.make("/tmp/m/d/g");
    assert_eq!(e.on(UMOUNT2, "/tmp/m/d", [2, 0]), 0);
    let name = crate::page_cache::Place::name(&place);
    assert_eq!(name, (b"/tmp/m/d/g".to_vec(), false));
}
/// A rename onto a directory with a mount elsewhere takes that one away on
/// each mount that shares it, and leaves the one that moves there.
#[test]
fn a_mount_a_rename_moves_onto_another_stays_on_each_that_shares_it() {
    let mut e = Env::new();
    for dir in ["/tmp/s", "/tmp/p", "/tmp/s/from", "/tmp/s/onto"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    let mut child = elsewhere(&mut e);
    assert_eq!(child.bind("/tmp/s", "/tmp/s"), 0);
    let at = child.put(1, "/tmp/s");
    assert_eq!(child.call(MOUNT, [0, at, 0, MS_SHARED, 0]), 0);
    assert_eq!(child.bind("/tmp/s", "/tmp/p"), 0);
    assert_eq!(child.mount("/tmp/s/from", 0), 0);
    child.make("/tmp/s/from/x");
    assert_eq!(child.mount("/tmp/s/onto", 0), 0);
    assert_eq!(e.two(RENAME, "/tmp/s/from", "/tmp/s/onto"), 0);
    assert_eq!(child.stat("/tmp/s/onto/x"), 0);
    assert_eq!(child.stat("/tmp/p/onto/x"), 0);
}

const CLOSE: u64 = 3;
const FSTAT: u64 = 5;
const MNT_DETACH: u64 = 2;

/// Mounts a new proc file system on `/tmp/d`: its device number.
fn proc_on(e: &mut Env) -> u64 {
    let (kind, dir) = (e.put(4, "proc"), e.put(5, "/tmp/d"));
    assert_eq!(e.call(165, [kind, dir, kind, 0, 0]), 0);
    assert_eq!(e.call(4, [dir, OUT, 0, 0, 0]), 0);
    e.m.read_u64(GuestAddr(OUT)).unwrap()
}
/// The open file `fd` of a proc file system still reads, on its device.
fn proc_works(e: &mut Env, fd: u64, device: u64) {
    assert_eq!(e.call(LSEEK, [fd, 0, 0, 0, 0]), 0);
    let length = e.call(READ, [fd, OUT, 64, 0, 0]);
    // The name of a process of no program is empty.
    assert!(length > 0, "{length}");
    assert_eq!(text(e, length).last(), Some(&b'\n'));
    assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
    assert_eq!(e.m.read_u64(GuestAddr(OUT)).unwrap(), device);
}
/// A file open on a proc mount taken away with `MNT_DETACH` works, and the
/// device number is free once it is closed.
#[test]
fn a_file_open_on_a_detached_proc_mount_works_and_keeps_its_number() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/d", [0o755, 0]), 0);
    let mut child = elsewhere(&mut e);
    let device = proc_on(&mut child);
    let fd = child.on(OPEN, "/tmp/d/self/comm", [0, 0]) as u64;
    assert_eq!(child.on(UMOUNT2, "/tmp/d", [0, 0]), EBUSY);
    assert_eq!(child.on(UMOUNT2, "/tmp/d", [MNT_DETACH, 0]), 0);
    proc_works(&mut child, fd, device);
    assert_ne!(proc_on(&mut child), device);
    assert_eq!(child.on(UMOUNT2, "/tmp/d", [0, 0]), 0);
    assert_eq!(child.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
    assert_eq!(proc_on(&mut child), device);
}
/// The file open on it does not keep the directory below from its removal
/// in another namespace, which takes the mount away.
#[test]
fn a_file_open_on_a_proc_mount_does_not_keep_its_directory_elsewhere() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/d", [0o755, 0]), 0);
    let mut child = elsewhere(&mut e);
    let device = proc_on(&mut child);
    let fd = child.on(OPEN, "/tmp/d/self/comm", [0, 0]) as u64;
    assert_eq!(e.on(RMDIR, "/tmp/d", [0, 0]), 0);
    assert_eq!(child.stat("/tmp/d"), ENOENT);
    proc_works(&mut child, fd, device);
    assert_eq!(e.on(MKDIR, "/tmp/d", [0o755, 0]), 0);
    assert_ne!(proc_on(&mut child), device);
    assert_eq!(child.on(UMOUNT2, "/tmp/d", [0, 0]), 0);
    assert_eq!(child.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
    assert_eq!(proc_on(&mut child), device);
}

/// The directory `/tmp/d` with a proc file system on it: its device.
fn on_proc(e: &mut Env) -> u64 {
    assert_eq!(e.on(MKDIR, "/tmp/d", [0o755, 0]), 0);
    proc_on(e)
}
/// A file that a link in a proc file system leads to is on another mount,
/// so it does not keep that of the link; the link itself is on it.
#[test]
fn a_file_a_link_in_proc_leads_to_does_not_keep_the_links_mount() {
    let mut e = Env::new();
    on_proc(&mut e);
    assert_eq!(e.on(CHDIR, "/tmp", [0, 0]), 0);
    let file = e.on(OPEN, "/tmp/f", [0o102, 0o644]);
    assert!(file >= 0, "{file}");
    let linked = format!("/tmp/d/self/fd/{file}");
    for link in [
        "/tmp/d/self/ns/mnt",
        "/tmp/d/self/cwd",
        "/tmp/d/self/root",
        &linked,
    ] {
        let fd = e.on(OPEN, link, [0, 0]);
        assert!(fd >= 0, "{link}: {fd}");
        assert_eq!(e.on(UMOUNT2, "/tmp/d", [0, 0]), 0, "{link}");
        assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
        proc_on(&mut e);
    }
    let fd = e.on(OPEN, "/tmp/d/self/ns/mnt", [0o10_400_000, 0]);
    assert!(fd >= 0, "{fd}");
    assert_eq!(e.on(UMOUNT2, "/tmp/d", [0, 0]), EBUSY);
}
/// A file opened again by its descriptor, by the link in `/proc/self/fd` or
/// an empty path, keeps the mount of the first one once that is closed.
#[test]
fn a_proc_file_opened_again_keeps_its_mount() {
    const OPENAT: u64 = 257;
    const O_EMPTYPATH: u64 = 1 << 26;
    for by_link in [true, false] {
        let mut e = Env::new();
        let device = on_proc(&mut e);
        let first = e.on(OPEN, "/tmp/d/self/comm", [0, 0]) as u64;
        let again = if by_link {
            e.on(OPEN, &format!("/proc/self/fd/{first}"), [0, 0])
        } else {
            let empty = e.put(4, "");
            e.call(OPENAT, [first, empty, O_EMPTYPATH, 0, 0])
        };
        assert!(again >= 0, "{by_link}: {again}");
        let again = again as u64;
        assert_eq!(e.call(CLOSE, [first, 0, 0, 0, 0]), 0);
        assert_eq!(e.on(UMOUNT2, "/tmp/d", [0, 0]), EBUSY, "{by_link}");
        assert_eq!(e.on(UMOUNT2, "/tmp/d", [MNT_DETACH, 0]), 0);
        proc_works(&mut e, again, device);
        assert_ne!(proc_on(&mut e), device);
        assert_eq!(e.on(UMOUNT2, "/tmp/d", [0, 0]), 0);
        assert_eq!(e.call(CLOSE, [again, 0, 0, 0, 0]), 0);
        assert_eq!(proc_on(&mut e), device);
    }
}
/// An open again that fails keeps nothing of the first descriptor's.
#[test]
fn a_failed_open_again_does_not_keep_the_mount() {
    const O_DIRECT: u64 = 0o40_000;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/d", [0o755, 0]), 0);
    for (name, flags, again, error) in [
        ("self/ns/mnt", 0o10_400_000, 0, -40),
        ("self/ns/mnt", 0o10_400_000, 0o200_000, -20),
        ("self/comm", 0, 0o200_000, -20),
        ("self/comm", 0, O_DIRECT, EINVAL),
    ] {
        proc_on(&mut e);
        let fd = e.on(OPEN, &format!("/tmp/d/{name}"), [flags, 0]);
        assert!(fd >= 0, "{name}: {fd}");
        let link = format!("/proc/self/fd/{fd}");
        assert_eq!(e.on(OPEN, &link, [again, 0]), error, "{name} {again:o}");
        assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
        assert_eq!(e.on(UMOUNT2, "/tmp/d", [0, 0]), 0, "{name} {again:o}");
    }
}
/// A file opened before a mount covered its directory keeps its name when
/// a rename or a removal elsewhere changes the file the covering mount
/// shows at that path, with a mount there or not; one on the covering mount
/// or on a mount at the renamed directory has the new name.
#[test]
fn a_file_under_a_covering_mount_keeps_its_name() {
    let mut failed = Vec::new();
    for mounted in [false, true] {
        let mut e = Env::new();
        for dir in ["/tmp/view", "/tmp/view/old", "/tmp/src", "/tmp/src/old"] {
            assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        }
        e.make("/tmp/src/old/f");
        e.make("/tmp/src/g");
        let mut child = elsewhere(&mut e);
        let mut made = |path: &str| {
            let fd = child.on(OPEN, path, [0o102, 0o644]);
            assert!(fd >= 0, "{path}: {fd}");
            fd as u64
        };
        let under = [made("/tmp/view/old/f"), made("/tmp/view/g")];
        assert_eq!(child.bind("/tmp/src", "/tmp/view"), 0);
        if mounted {
            assert_eq!(child.mount("/tmp/view/old", 0), 0);
        }
        let over = child.on(OPEN, "/tmp/view/old/f", [0o102, 0o644]) as u64;
        assert_eq!(e.two(RENAME, "/tmp/src/old", "/tmp/src/new"), 0);
        assert_eq!(e.on(UNLINK, "/tmp/src/g", [0, 0]), 0);
        for (fd, name) in [
            (under[0], "/tmp/view/old/f"),
            (under[1], "/tmp/view/g"),
            (over, "/tmp/view/new/f"),
        ] {
            // As `/proc/self/maps` has it.
            let open = child.k.files.descriptor(fd).unwrap();
            let (found, unlinked) = open.file.dentry_path().unwrap();
            let found = String::from_utf8(found).unwrap();
            if found != name || unlinked {
                failed.push(format!(
                    "mounted {mounted}: {name} is {found}, unlinked {unlinked}"
                ));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
/// Nor does a file opened with only the mounts from start-up take the name
/// of one on a mount since put over it, once `pivot_root` made those from
/// start-up movable.
#[test]
fn a_file_from_start_up_keeps_its_name_after_a_pivot() {
    let mut failed = Vec::new();
    for pivots in [false, true] {
        let mut e = Env::new();
        for dir in ["/tmp/d", "/tmp/n"] {
            assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        }
        let mut child = elsewhere(&mut e);
        let under = child.on(OPEN, "/tmp/d/f", [0o102, 0o644]) as u64;
        assert_eq!(child.mount("/tmp/d", 0), 0);
        child.make("/tmp/d/f");
        child.make("/tmp/d/g");
        let on = child.on(OPEN, "/tmp/d/g", [0, 0]) as u64;
        let mut other = elsewhere(&mut child);
        // Which hides the first from its own namespace's paths.
        assert_eq!(child.mount("/tmp/d", 0), 0);
        // There and back, as an open file keeps the path it was opened at.
        if pivots {
            assert_eq!(child.mount("/tmp/n", 0), 0);
            assert_eq!(child.on(MKDIR, "/tmp/n/old", [0o755, 0]), 0);
            assert_eq!(child.two(PIVOT_ROOT, "/tmp/n", "/tmp/n/old"), 0);
            assert_eq!(child.two(PIVOT_ROOT, "/old", "/old/tmp/n"), 0);
        }
        assert_eq!(other.on(UNLINK, "/tmp/d/f", [0, 0]), 0);
        assert_eq!(other.on(UNLINK, "/tmp/d/g", [0, 0]), 0);
        for (fd, name, gone) in [(under, "f", false), (on, "g", true)] {
            let open = child.k.files.descriptor(fd).unwrap();
            let (found, unlinked) = open.file.dentry_path().unwrap();
            let found = String::from_utf8(found).unwrap();
            if found != format!("/tmp/d/{name}") || unlinked != gone {
                failed.push(format!(
                    "pivots {pivots}: {name} is {found}, unlinked {unlinked}"
                ));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

const DETACH: u64 = 2;
const NOFOLLOW: u64 = 8;

/// `umount2` follows a process's `cwd` and `root` links to the mount they
/// lead to, unless `UMOUNT_NOFOLLOW` has it take the link itself.
#[test]
fn umount_follows_the_links_of_proc() {
    let mut e = Env::new();
    let link = e.two(SYMLINK, "/proc/self/cwd", "/tmp/link");
    assert_eq!(link, 0);
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    let (at, proc) = (e.put(1, "/tmp/p"), e.put(2, "proc"));
    assert_eq!(e.call(MOUNT, [proc, at, proc, 0, 0]), 0);
    let paths = [
        "/proc/self/cwd",
        "/proc/thread-self/cwd",
        "/tmp/link",
        "/tmp/p/self/cwd",
    ];
    for path in paths {
        assert_eq!(e.mount("/tmp/m/d", 0), 0, "{path}");
        assert_eq!(e.on(CHDIR, "/tmp/m/d", [0, 0]), 0);
        assert_eq!(e.on(UMOUNT2, path, [NOFOLLOW | DETACH, 0]), EINVAL);
        assert_eq!(e.on(UMOUNT2, path, [0, 0]), EBUSY, "{path}");
        assert_eq!(e.on(UMOUNT2, path, [DETACH, 0]), 0, "{path}");
        assert_eq!(e.on(UMOUNT2, path, [DETACH, 0]), EINVAL, "{path}");
        assert_eq!(e.on(CHDIR, "/", [0, 0]), 0);
    }
    // Mounted on once it was entered, the mount is not in use.
    assert_eq!(e.on(CHDIR, "/tmp/m/d", [0, 0]), 0);
    let at = e.put(1, "/proc/self/cwd");
    let tmpfs = e.put(2, "tmpfs");
    assert_eq!(e.call(MOUNT, [tmpfs, at, tmpfs, 0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "/proc/self/cwd", [0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "/proc/self/cwd", [0, 0]), EINVAL);
}
/// `mount` follows such a link in its source too, the last name or not.
#[test]
fn mount_follows_the_links_of_proc_in_its_source() {
    const MS_MOVE: u64 = 0x2000;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/to", [0o755, 0]), 0);
    assert_eq!(e.on(CHDIR, "/tmp/m", [0, 0]), 0);
    for (source, file) in [("/proc/self/cwd", "d/g"), ("/proc/self/cwd/d", "g")] {
        assert_eq!(e.bind(source, "/tmp/to"), 0, "{source}");
        assert_eq!(e.stat(&format!("/tmp/to/{file}")), 0, "{source}");
        assert_eq!(e.on(UMOUNT2, "/tmp/to", [0, 0]), 0, "{source}");
    }
    assert_eq!(e.mount("/tmp/m/d", 0), 0);
    e.make("/tmp/m/d/moved");
    let (from, to) = (e.put(0, "/proc/self/cwd/d"), e.put(1, "/tmp/to"));
    assert_eq!(e.call(MOUNT, [from, to, 0, MS_MOVE, 0]), 0);
    assert_eq!(e.stat("/tmp/to/moved"), 0);
}
/// A link that leads into another mount namespace names no mount of this
/// one, though one is at the same path here.
#[test]
fn a_link_into_another_mount_namespace_unmounts_nothing_here() {
    let mut e = Env::new();
    assert_eq!(e.mount("/tmp/m/d", 0), 0);
    e.make("/tmp/m/d/here");
    let mut child = elsewhere(&mut e);
    assert_eq!(child.on(CHDIR, "/tmp/m/d", [0, 0]), 0);
    let pid = child.call(GETPID, [0; 5]);
    for link in ["cwd", "cwd/.", "root/tmp/m/d"] {
        let path = format!("/proc/{pid}/{link}");
        assert_eq!(e.on(UMOUNT2, &path, [DETACH, 0]), EINVAL, "{link}");
        assert_eq!(e.bind(&path, "/tmp"), EINVAL, "{link}");
        assert_eq!(e.stat("/tmp/m/d/here"), 0, "{link}");
    }
    // So does a descriptor from before this process had its own.
    let fd = e.on(OPEN, "/tmp/m/d", [0, 0]);
    assert_eq!(e.call(UNSHARE, [NEWNS, 0, 0, 0, 0]), 0);
    for link in ["", "/."] {
        let path = format!("/proc/self/fd/{fd}{link}");
        assert_eq!(e.on(UMOUNT2, &path, [DETACH, 0]), EINVAL, "{link}");
        assert_eq!(e.bind(&path, "/tmp"), EINVAL, "{link}");
        assert_eq!(e.stat("/tmp/m/d/here"), 0, "{link}");
    }
}
/// Neither does a link that leads to one of those, nor what the kernel
/// generates past it.
#[test]
fn a_link_to_a_link_into_another_mount_namespace_changes_nothing_here() {
    let mut e = Env::new();
    assert_eq!(e.mount("/tmp/m/d", 0), 0);
    e.make("/tmp/m/d/here");
    let mut child = elsewhere(&mut e);
    assert_eq!(child.on(CHDIR, "/tmp/m/d", [0, 0]), 0);
    let pid = child.call(GETPID, [0; 5]);
    assert_eq!(e.two(SYMLINK, &format!("/proc/{pid}"), "/tmp/pid"), 0);
    assert_eq!(e.two(SYMLINK, &format!("/proc/{pid}/cwd"), "/tmp/cwd"), 0);
    let paths = ["/tmp/pid/cwd", "/tmp/pid/cwd/.", "/tmp/cwd", "/tmp/cwd/"];
    let made = ["proc", "proc/self", "proc/version", "dev/null"];
    let made = made.map(|name| format!("/proc/{pid}/root/{name}"));
    for path in paths.into_iter().chain(made.iter().map(String::as_str)) {
        assert_eq!(e.on(UMOUNT2, path, [DETACH, 0]), EINVAL, "{path}");
        assert_eq!(e.bind(path, "/tmp"), EINVAL, "{path}");
        assert_eq!(e.stat("/tmp/m/d/here"), 0, "{path}");
    }
    // `/proc/self` is the caller's own, and so is where its link leads.
    let own = format!("/proc/{pid}/root/proc/self/cwd");
    assert_eq!(e.on(CHDIR, "/tmp/m/d", [0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, &own, [DETACH, 0]), 0);
    assert_eq!(e.stat("/tmp/m/d/here"), ENOENT);
}
/// A mount that is unmounted and only held is no source of a copy.
#[test]
fn a_held_mount_that_is_unmounted_is_not_copied() {
    let mut e = Env::new();
    assert_eq!(e.mount("/tmp/m/d", 0), 0);
    assert_eq!(e.on(CHDIR, "/tmp/m/d", [0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "/proc/self/cwd", [DETACH, 0]), 0);
    for path in [".", "/proc/self/cwd", "/proc/self/cwd/."] {
        assert_eq!(e.bind(path, "/tmp"), EINVAL, "{path}");
        let at = e.put(0, path);
        // OPEN_TREE_CLONE
        assert_eq!(e.call(OPEN_TREE, [FDCWD, at, 1, 0, 0]), EINVAL, "{path}");
    }
}
/// The walk to such a link needs the right to search each directory on it.
#[test]
fn a_link_of_proc_past_a_directory_not_to_be_searched_is_refused() {
    const CHMOD: u64 = 90;
    const EACCES: i64 = -13;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    assert_eq!(e.on(MKDIR, "/tmp/p/proc", [0o755, 0]), 0);
    let (at, proc) = (e.put(1, "/tmp/p/proc"), e.put(2, "proc"));
    assert_eq!(e.call(MOUNT, [proc, at, proc, 0, 0]), 0);
    assert_eq!(e.on(CHMOD, "/tmp/p", [0, 0]), 0);
    assert_eq!(e.mount("/tmp/m/d", 0), 0);
    assert_eq!(e.on(CHDIR, "/tmp/m/d", [0, 0]), 0);
    e.t.state.credentials.effective &= !0b110; // CAP_DAC_*
    for link in ["cwd", "cwd/.", "root"] {
        let path = format!("/tmp/p/proc/self/{link}");
        assert_eq!(e.on(UMOUNT2, &path, [DETACH, 0]), EACCES, "{link}");
        assert_eq!(e.bind(&path, "/tmp"), EACCES, "{link}");
    }
}
/// The `root` link of a process under a root of its own, by a path that
/// starts outside of it: a plain `umount2` makes the root's file system
/// read-only, and `MNT_DETACH` takes its mount away.
#[test]
fn umount_by_the_root_link_from_outside_the_root() {
    const CHROOT: u64 = 161;
    const EROFS: i64 = -30;
    let mut e = Env::new();
    assert_eq!(e.mount("/tmp/m/d", 0), 0);
    assert_eq!(e.on(CHDIR, "/proc/self", [0, 0]), 0);
    assert_eq!(e.on(CHROOT, "/tmp/m/d", [0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "root", [NOFOLLOW, 0]), EINVAL);
    assert_eq!(e.on(UMOUNT2, "root", [0, 0]), 0);
    assert_eq!(e.on(MKDIR, "/new", [0o755, 0]), EROFS);
    assert_eq!(e.on(UMOUNT2, "root", [DETACH, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "root", [DETACH, 0]), EINVAL);
}
/// The links of the process's own directory by a relative path, where that
/// is the working directory by its `self` link or by its thread's.
#[test]
fn umount_by_a_link_from_the_process_directory() {
    let mut wrong = Vec::new();
    for directory in ["/proc/self", "/proc/thread-self", "/proc/self/task"] {
        let mut e = Env::new();
        assert_eq!(e.mount("/tmp/m/d", 0), 0);
        let fd = e.on(OPEN, "/tmp/m/d", [0, 0]);
        assert!(fd >= 0, "{fd}");
        assert_eq!(e.on(CHDIR, directory, [0, 0]), 0);
        let up = if directory.ends_with("task") {
            "../"
        } else {
            ""
        };
        let link = format!("{up}fd/{fd}");
        let nofollow = e.on(UMOUNT2, &link, [NOFOLLOW, 0]);
        let detached = e.on(UMOUNT2, &link, [DETACH, 0]);
        let again = e.on(UMOUNT2, &link, [DETACH, 0]);
        if (nofollow, detached, again) != (EINVAL, 0, EINVAL) {
            wrong.push((directory, nofollow, detached, again));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}
/// A symbolic link to a bind mount whose source is removed takes a mount
/// itself, unless `move_mount` is told to follow it (`MOVE_MOUNT_T_SYMLINKS`).
#[test]
fn a_link_to_a_removed_root_takes_a_moved_mount() {
    const FOLLOW: u64 = 0x10;
    let mut e = Env::new();
    for path in ["/tmp/src", "/tmp/to", "/tmp/f"] {
        e.make(path);
    }
    assert_eq!(e.on(MKDIR, "/tmp/d", [0o755, 0]), 0);
    assert_eq!(e.two(88, "to", "/tmp/link"), 0); // symlink
    for (from, to) in [
        ("/tmp/f", "/tmp/f"),
        ("/tmp/d", "/tmp/d"),
        ("/tmp/src", "/tmp/to"),
    ] {
        let (from, to) = (e.put(0, from), e.put(1, to));
        assert_eq!(e.call(165, [from, to, 0, 4096, 0]), 0);
    }
    assert_eq!(e.on(UNLINK, "/tmp/src", [0, 0]), 0);
    let mut moved = |from: &str, flags| {
        let (from, to) = (e.put(0, from), e.put(1, "/tmp/link"));
        e.call(MOVE_MOUNT, [FDCWD, from, FDCWD, to, flags])
    };
    assert_eq!(moved("/tmp/d", FOLLOW), EINVAL);
    assert_eq!(moved("/tmp/f", FOLLOW), ENOENT);
    assert_eq!(moved("/tmp/d", 0), EINVAL);
    assert_eq!(moved("/tmp/f", 0), 0);
}
/// The `exe` link of a process whose program no path names any more leads to
/// a file still: it is no mount's root, for the calls that change one, holds
/// no names, and neither takes a mount nor is bound.
#[test]
fn a_removed_program_is_no_mounts_root() {
    const PIVOT_ROOT: u64 = 155;
    const MOVE_MOUNT: u64 = 429;
    const FSPICK: u64 = 433;
    const MOUNT_SETATTR: u64 = 442;
    const HERE: u64 = (-100i64) as u64;
    const ATTRIBUTES: u64 = 0x60_7000;
    const EXE: &str = "/proc/self/exe";
    let mut e = Env::new();
    assert_eq!(e.k.group.program().followed(), None);
    let read_only = [1u64, 0, 0, 0].map(u64::to_le_bytes).concat();
    e.m.write(GuestAddr(ATTRIBUTES), &read_only).unwrap();
    let mut got = vec![
        ("umount", e.on(UMOUNT2, EXE, [DETACH, 0])),
        ("nofollow", e.on(UMOUNT2, EXE, [NOFOLLOW, 0])),
        ("name in it", e.on(UMOUNT2, "/proc/self/exe/x", [0, 0])),
        ("slash", e.on(UMOUNT2, "/proc/self/exe/", [0, 0])),
        ("pivot_root", e.two(PIVOT_ROOT, EXE, EXE)),
    ];
    let mut mount = |name, from: &str, to: &str, flags| {
        let (from, to) = (e.put(0, from), e.put(1, to));
        got.push((name, e.call(165, [from, to, 0, flags, 0])));
    };
    mount("remount", "none", EXE, 32);
    mount("remount bind", "none", EXE, 32 | 4096 | 1);
    mount("private", "none", EXE, 1 << 18);
    mount("move", EXE, "/tmp/m", 8192);
    mount("bind", EXE, "/tmp/m", 4096);
    mount("on it", "/tmp/m", EXE, 4096);
    let (exe, to) = (e.put(0, EXE), e.put(1, "/tmp/m"));
    let calls = [
        ("move_mount", MOVE_MOUNT, [HERE, exe, HERE, to, 1]),
        (
            "mount_setattr",
            MOUNT_SETATTR,
            [HERE, exe, 0, ATTRIBUTES, 32],
        ),
        ("fspick", FSPICK, [HERE, exe, 0, 0, 0]),
    ];
    for (name, call, arguments) in calls {
        got.push((name, e.call(call, arguments)));
    }
    let namespace = e.call(OPEN_TREE, [HERE, exe, 2, 0, 0]);
    got.push(("name in it", namespace));
    let wrong: Vec<_> = got
        .into_iter()
        .filter(|&(name, result)| {
            result
                != match name {
                    "name in it" | "slash" | "pivot_root" => -20,
                    "bind" | "on it" => -2,
                    _ => EINVAL,
                }
        })
        .collect();
    assert!(wrong.is_empty(), "{wrong:?}");
}
/// A proc file system in the root of a process with its own: its links lead
/// to the mounts there, by an absolute path as by any.
#[test]
fn mounts_are_named_by_the_links_of_proc_under_a_root() {
    const CHROOT: u64 = 161;
    let mut wrong = Vec::new();
    for path in [
        "/proc/self/cwd",
        "/proc/self/cwd/.",
        "/proc/thread-self/cwd",
        "/link",
    ] {
        let mut e = Env::new();
        for dir in ["/tmp/r", "/tmp/r/proc", "/tmp/r/mnt", "/tmp/r/to"] {
            assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        }
        let (at, proc) = (e.put(1, "/tmp/r/proc"), e.put(2, "proc"));
        assert_eq!(e.call(MOUNT, [proc, at, proc, 0, 0]), 0);
        assert_eq!(e.on(CHROOT, "/tmp/r", [0, 0]), 0);
        assert_eq!(e.two(SYMLINK, "/proc/self/cwd", "/link"), 0);
        assert_eq!(e.mount("/mnt", 0), 0);
        assert_eq!(e.on(CHDIR, "/mnt", [0, 0]), 0);
        let got = [
            e.bind(path, "/to"),
            e.on(UMOUNT2, path, [DETACH, 0]),
            e.on(UMOUNT2, path, [DETACH, 0]),
        ];
        if got != [0, 0, EINVAL] {
            wrong.push((path, got));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}
/// So do those of a proc file system `mount` made, from a directory in it.
#[test]
fn umount_by_a_link_from_a_directory_of_a_mounted_proc() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    let (at, proc) = (e.put(1, "/tmp/p"), e.put(2, "proc"));
    assert_eq!(e.call(MOUNT, [proc, at, proc, 0, 0]), 0);
    assert_eq!(e.mount("/tmp/m/d", 0), 0);
    let fd = e.on(OPEN, "/tmp/m/d", [0, 0]);
    assert_eq!(e.on(CHDIR, "/tmp/p/self", [0, 0]), 0);
    let link = format!("fd/{fd}");
    assert_eq!(e.on(UMOUNT2, &link, [NOFOLLOW, 0]), EINVAL);
    assert_eq!(e.on(UMOUNT2, &link, [DETACH, 0]), 0);
    assert_eq!(e.on(UMOUNT2, &link, [DETACH, 0]), EINVAL);
}
/// What a symbolic link past a link of `/proc` names with a slash at its end
/// is a directory.
#[test]
fn a_slash_in_a_links_text_asks_for_a_directory() {
    let mut e = Env::new();
    for name in ["f", "to"] {
        e.make(&format!("/tmp/m/{name}"));
    }
    for (target, link) in [("f/", "file"), ("file", "through"), ("d/", "directory")] {
        assert_eq!(e.two(SYMLINK, target, &format!("/tmp/m/{link}")), 0);
    }
    assert_eq!(e.on(MKDIR, "/tmp/onto", [0o755, 0]), 0);
    assert_eq!(e.on(CHDIR, "/tmp/m", [0, 0]), 0);
    assert_eq!(e.bind("/proc/self/cwd/file", "/tmp/m/to"), ENOTDIR);
    assert_eq!(e.bind("/proc/self/cwd/through", "/tmp/m/to"), ENOTDIR);
    assert_eq!(e.on(UMOUNT2, "/proc/self/cwd/file", [DETACH, 0]), ENOTDIR);
    assert_eq!(e.bind("/proc/self/cwd/directory", "/tmp/onto"), 0);
}
/// Past a link of `/proc`, `.` and `..` in another process's directory of
/// descriptors need the right to look in it, as its names do.
#[test]
fn dots_in_the_descriptors_of_another_process_are_asked_for() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/to", [0o755, 0]), 0);
    let mut child = elsewhere(&mut e);
    let directory = format!("/proc/{}", child.call(GETPID, [0; 5]));
    assert_eq!(e.on(CHDIR, &directory, [0, 0]), 0);
    // Another user's, without CAP_DAC_* and CAP_SYS_PTRACE.
    let own = &mut e.t.state.credentials;
    (own.uid, own.euid, own.suid, own.fsuid) = (1234, 1234, 1234, 1234);
    own.effective &= !(0b110 | 1 << 19);
    own.permitted &= !(0b110 | 1 << 19);
    let mut wrong = Vec::new();
    for (name, result) in [
        ("fd/.", -13),
        ("fd/..", -13),
        ("fdinfo/.", -13),
        ("ns/.", EINVAL),
    ] {
        let path = format!("/proc/self/cwd/{name}");
        let got = e.on(UMOUNT2, &path, [NOFOLLOW, 0]);
        if got != result {
            wrong.push((name, got));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}
/// `pivot_root` asks for directories before it asks whose they are, and
/// whether the new root is on the root's mount before whose `put_old` is.
#[test]
fn pivot_root_to_files_of_another_mount_namespace() {
    let mut e = Env::new();
    e.make("/tmp/m/f");
    let (f, d) = (
        e.on(OPEN, "/tmp/m/f", [0, 0]),
        e.on(OPEN, "/tmp/m/d", [0, 0]),
    );
    assert_eq!(e.call(UNSHARE, [NEWNS, 0, 0, 0, 0]), 0);
    let [f, d] = [f, d].map(|fd| format!("/proc/self/fd/{fd}"));
    assert_eq!(e.two(PIVOT_ROOT, &f, &f), ENOTDIR);
    assert_eq!(e.two(PIVOT_ROOT, "/", &f), ENOTDIR);
    assert_eq!(e.two(PIVOT_ROOT, &d, &d), EINVAL);
    assert_eq!(e.two(PIVOT_ROOT, "/", &d), EBUSY);
}
/// What is asked before the mounts are looked at comes before what is wrong
/// with one of another namespace: that both paths are there, the right to
/// mount, Landlock, and that `put_old` is on no shared mount.
#[test]
fn pivot_root_asks_for_the_rights_before_whose_mounts_they_are() {
    let mut e = Env::new();
    let private = e.on(OPEN, "/tmp/m", [0, 0]);
    assert_eq!(e.mount("/tmp/m/d", 0), 0);
    let at = e.put(1, "/tmp/m/d");
    assert_eq!(e.call(MOUNT, [0, at, 0, MS_SHARED, 0]), 0);
    let shared = e.on(OPEN, "/tmp/m/d", [0, 0]);
    assert_eq!(e.call(UNSHARE, [NEWNS, 0, 0, 0, 0]), 0);
    let [private, shared] = [private, shared].map(|fd| format!("/proc/self/fd/{fd}"));
    let rows = [
        ("/", &private[..], EBUSY, EPERM),
        ("/", &shared, EINVAL, EPERM),
        (&private, &private, EINVAL, EPERM),
        (&private, "/none", ENOENT, ENOENT),
        ("/none", &private, ENOENT, ENOENT),
    ];
    for (new, put_old, free, _) in rows {
        assert_eq!(e.two(PIVOT_ROOT, new, put_old), free, "{new} {put_old}");
    }
    let own = e.t.state.credentials.clone();
    e.t.state.credentials.effective &= !(1 << 21); // CAP_SYS_ADMIN
    for (new, put_old, _, refused) in rows {
        assert_eq!(e.two(PIVOT_ROOT, new, put_old), refused, "{new} {put_old}");
    }
    e.t.state.credentials = own;
    let handled = e.put(1, "\u{1}\0\0\0\0\0\0\0"); // LANDLOCK_ACCESS_FS_EXECUTE
    let ruleset = e.call(444, [handled, 8, 0, 0, 0]);
    assert_eq!(e.call(446, [ruleset as u64, 0, 0, 0, 0]), 0);
    for (new, put_old, _, refused) in rows {
        assert_eq!(e.two(PIVOT_ROOT, new, put_old), refused, "{new} {put_old}");
    }
}
