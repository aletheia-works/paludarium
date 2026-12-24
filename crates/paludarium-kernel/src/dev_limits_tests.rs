//! The limits of `/dev`'s devtmpfs, a tmpfs with the size and inodes one has
//! by default: what counts against them, and what a remount or a new mount
//! makes of them. The expected results are Linux 7.4's.
//!
//! No differential test compares them: a limit set on a native run is the
//! whole machine's, whose other programs make files there, and what `/dev`
//! starts with follows the machine's memory.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;
use std::sync::Arc;

const DATA: u64 = 0x60_0000;
const OUT: u64 = DATA + 0x4000;
const PAGE: u64 = 4096;
const WRITE: u64 = 1;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const MKDIR: u64 = 83;
const LINK: u64 = 86;
const UNLINK: u64 = 87;
const SYMLINK: u64 = 88;
const MKNOD: u64 = 133;
const STATFS: u64 = 137;
const FSTATFS: u64 = 138;
const MOUNT: u64 = 165;
const MS_REMOUNT: u64 = 32;
const CREATE: u64 = 0o102;

const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;

/// The blocks of a file system, those free, its inodes and those free.
type Counts = [u64; 4];
fn counts(e: &Env) -> Counts {
    [16, 24, 40, 48].map(|at| e.m.read_u64(GuestAddr(OUT + at)).unwrap())
}
fn statfs(e: &mut Env, path: &str) -> Counts {
    assert_eq!(e.on(STATFS, path, [OUT, 0]), 0, "{path}");
    counts(e)
}
fn remount(e: &mut Env, data: &str) -> i64 {
    let (at, data) = (e.put(1, "/dev"), e.put(2, data));
    e.call(MOUNT, [0, at, 0, MS_REMOUNT, data])
}
fn devtmpfs(e: &mut Env, at: &str, data: &str) -> i64 {
    let (at, kind, data) = (e.put(1, at), e.put(2, "devtmpfs"), e.put(3, data));
    e.call(MOUNT, [kind, at, kind, 0, data])
}
fn made(e: &mut Env, path: &str) -> u64 {
    let fd = e.on(OPEN, path, [CREATE, 0o644]);
    assert!(fd >= 0, "{path}: {fd}");
    fd as u64
}
/// The devtmpfs's options in mountinfo, as its mount at `at` shows them.
fn options(e: &Env, at: &str) -> String {
    let mounts = e.k.files.fs().mounts();
    mounts
        .iter()
        .find(|m| m.path == at.as_bytes())
        .unwrap()
        .super_options
        .clone()
}

/// `/dev` has a tmpfs's limits; each file, directory, link and name of a
/// file with more than one takes an inode, and each page written a block.
#[test]
fn the_files_of_dev_count_against_its_limits() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/new", [0o755, 0]), 0);
    let (at, kind) = (e.put(1, "/tmp/new"), e.put(2, "tmpfs"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    let new = statfs(&mut e, "/tmp/new");
    let [blocks, free, files, files_free] = statfs(&mut e, "/dev");
    assert_eq!([blocks, free, files], [new[0], new[0], new[2]]);
    assert!(blocks > 0 && files > files_free);
    let used = |e: &mut Env| {
        let now = statfs(e, "/dev");
        assert_eq!([now[0], now[2]], [blocks, files]);
        (now[0] - now[1], files_free - now[3])
    };
    let fd = made(&mut e, "/dev/file");
    assert_eq!(used(&mut e), (0, 1));
    assert_eq!(e.call(WRITE, [fd, DATA, PAGE + 1, 0, 0]), PAGE as i64 + 1);
    assert_eq!(used(&mut e), (2, 1));
    let [file, other, link] = [(0, "/dev/file"), (1, "/dev/other"), (2, "/dev/link")]
        .map(|(slot, path)| e.put(slot, path));
    assert_eq!(e.call(LINK, [file, other, 0, 0, 0]), 0);
    assert_eq!(used(&mut e), (2, 2));
    assert_eq!(e.call(SYMLINK, [file, link, 0, 0, 0]), 0);
    assert_eq!(used(&mut e), (2, 3));
    assert_eq!(e.on(MKDIR, "/dev/directory", [0o755, 0]), 0);
    assert_eq!(used(&mut e), (2, 4));
    // Every file of it tells the same, by its path and by a descriptor.
    let whole = statfs(&mut e, "/dev");
    for path in ["/dev/null", "/dev/file", "/dev/directory", "/dev/link"] {
        assert_eq!(statfs(&mut e, path), whole, "{path}");
    }
    let null = e.on(OPEN, "/dev/null", [0, 0]) as u64;
    for held in [fd, null] {
        assert_eq!(e.call(FSTATFS, [held, OUT, 0, 0, 0]), 0);
        assert_eq!(counts(&e), whole);
    }
    for path in ["/dev/file", "/dev/other", "/dev/link"] {
        assert_eq!(e.on(UNLINK, path, [0, 0]), 0, "{path}");
    }
    // A file with no name left is still one of it.
    let whole = statfs(&mut e, "/dev");
    assert_eq!(e.call(FSTATFS, [fd, OUT, 0, 0, 0]), 0);
    assert_eq!(counts(&e), whole);
    assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
    assert_eq!(used(&mut e), (0, 1));
}

/// `/dev/pts` is a devpts, which has no limits, by a descriptor too.
#[test]
fn dev_pts_is_no_part_of_devs_file_system() {
    const DEVPTS: u64 = 0x1cd1;
    let mut e = Env::new();
    let fd = e.on(OPEN, "/dev/pts", [0o200_000, 0]) as u64;
    assert_eq!(statfs(&mut e, "/dev/pts"), [0; 4]);
    assert_eq!(e.m.read_u64(GuestAddr(OUT)).unwrap(), DEVPTS);
    e.m.write(GuestAddr(OUT), &[0xff; 64]).unwrap();
    assert_eq!(e.call(FSTATFS, [fd, OUT, 0, 0, 0]), 0);
    assert_eq!(counts(&e), [0; 4]);
    assert_eq!(e.m.read_u64(GuestAddr(OUT)).unwrap(), DEVPTS);
}

/// A remount changes the size and inodes, no lower than what is used, and
/// not once there is none; a file past them is `ENOSPC`.
#[test]
fn a_remount_limits_dev() {
    let mut e = Env::new();
    assert_eq!(options(&e, "/dev"), ",mode=755,inode64");
    assert_eq!(remount(&mut e, "size=4k"), 0);
    assert_eq!(options(&e, "/dev"), ",size=4k,mode=755,inode64");
    let fd = made(&mut e, "/dev/file");
    assert_eq!(e.call(WRITE, [fd, DATA, PAGE, 0, 0]), PAGE as i64);
    assert_eq!(e.call(WRITE, [fd, DATA, PAGE, 0, 0]), ENOSPC);
    assert_eq!(remount(&mut e, "size=8k"), 0);
    assert_eq!(e.call(WRITE, [fd, DATA, PAGE, 0, 0]), PAGE as i64);
    assert_eq!(remount(&mut e, "size=4k"), EINVAL);
    let [blocks, free, files, files_free] = statfs(&mut e, "/dev");
    assert_eq!([blocks, free], [2, 0]);

    let used = files - files_free;
    assert_eq!(remount(&mut e, &format!("nr_inodes={}", used - 1)), EINVAL);
    assert_eq!(remount(&mut e, &format!("nr_inodes={used}")), 0);
    assert_eq!(e.on(OPEN, "/dev/more", [CREATE, 0o644]), ENOSPC);
    assert_eq!(e.on(MKDIR, "/dev/more", [0o755, 0]), ENOSPC);
    assert_eq!(e.on(MKNOD, "/dev/more", [0o010_644, 0]), ENOSPC);
    for call in [LINK, SYMLINK] {
        let (file, more) = (e.put(0, "/dev/file"), e.put(1, "/dev/more"));
        assert_eq!(e.call(call, [file, more, 0, 0, 0]), ENOSPC, "{call}");
    }

    assert_eq!(remount(&mut e, "size=0,nr_inodes=0"), 0);
    assert_eq!(options(&e, "/dev"), ",size=0k,nr_inodes=0,mode=755,inode64");
    assert_eq!(statfs(&mut e, "/dev"), [0; 4]);
    assert_eq!(statfs(&mut e, "/dev/file"), [0; 4]);
    assert_eq!(remount(&mut e, "size=1m"), EINVAL);
    assert_eq!(remount(&mut e, "nr_inodes=5000"), EINVAL);
    let more = made(&mut e, "/dev/more");
    assert_eq!(e.call(WRITE, [more, DATA, PAGE, 0, 0]), PAGE as i64);
}

/// A new mount of devtmpfs with a limit limits the one superblock, which
/// `/dev` shows too.
#[test]
fn a_new_devtmpfs_limits_dev() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/d", [0o755, 0]), 0);
    assert_eq!(devtmpfs(&mut e, "/tmp/d", "size=1m,nr_inodes=5000"), 0);
    let dev = statfs(&mut e, "/dev");
    assert_eq!([dev[0], dev[1], dev[2]], [256, 256, 5000]);
    for path in ["/tmp/d", "/tmp/d/null"] {
        assert_eq!(statfs(&mut e, path), dev, "{path}");
    }
    for at in ["/dev", "/tmp/d"] {
        assert_eq!(
            options(&e, at),
            ",size=1024k,nr_inodes=5000,mode=755,inode64"
        );
    }
}

/// A bind mount of `/dev`, or of a file in it, shows the superblock's options
/// as they are now.
#[test]
fn a_bind_of_dev_shows_its_options() {
    const MS_BIND: u64 = 4096;
    let mut e = Env::new();
    for (from, at) in [("/dev", "/tmp/dev"), ("/dev/null", "/tmp/null")] {
        if from == "/dev" {
            assert_eq!(e.on(MKDIR, at, [0o755, 0]), 0);
        } else {
            let _ = made(&mut e, at);
        }
        let (from, to) = (e.put(1, from), e.put(2, at));
        assert_eq!(e.call(MOUNT, [from, to, 0, MS_BIND, 0]), 0);
    }
    for (data, shown) in [
        ("", ",mode=755,inode64"),
        ("size=1m", ",size=1024k,mode=755,inode64"),
    ] {
        assert_eq!(remount(&mut e, data), 0);
        for at in ["/dev", "/tmp/dev", "/tmp/null"] {
            assert_eq!(options(&e, at), shown, "{at}");
        }
    }
}

/// A shared mapping takes a block of `/dev` for a hole as it is touched, and
/// cannot be touched where there is none left; `huge=` goes for its files.
#[test]
fn a_mapping_of_a_file_of_dev_takes_its_blocks() {
    const FTRUNCATE: u64 = 77;
    let mut e = Env::new();
    assert_eq!(remount(&mut e, "size=4k"), 0);
    let fd = made(&mut e, "/dev/file");
    assert_eq!(e.call(FTRUNCATE, [fd, 2 * PAGE, 0, 0, 0]), 0);
    let file = Arc::clone(&e.k.files.descriptor(fd).unwrap().file);
    assert!(file.shmem_pages() && !file.huge_placement());
    let at = e.call6(9, [0, 2 * PAGE, 3, 1, fd, 0]) as u64;
    assert_eq!(statfs(&mut e, "/dev")[1], 1);
    e.m.write(GuestAddr(at), &[1]).unwrap();
    assert_eq!(statfs(&mut e, "/dev")[1], 0);
    assert!(e.m.write(GuestAddr(at + PAGE), &[1]).is_err());
    assert_eq!(remount(&mut e, "huge=always"), 0);
    assert!(file.huge_placement());
}

/// `fstatfs` of a file that has no name left gives the counts of the file
/// system it is on, whatever its path was: `/dev/shm` and another tmpfs are
/// not `/dev`'s, nor is a file in a bind mount of the root's.
#[test]
fn a_removed_file_is_still_on_its_file_system() {
    const MS_BIND: u64 = 4096;
    let mut e = Env::new();
    assert_eq!(remount(&mut e, "size=1m,nr_inodes=5000"), 0);
    let (at, kind, data) = (e.put(1, "/dev/shm"), e.put(2, "tmpfs"), e.put(3, "size=2m"));
    assert_eq!(e.call(MOUNT, [0, at, 0, MS_REMOUNT, data]), 0);
    for (at, data) in [("/tmp/small", "size=3m"), ("/dev/small", "size=4m")] {
        assert_eq!(e.on(MKDIR, at, [0o755, 0]), 0);
        let (at, data) = (e.put(1, at), e.put(3, data));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, data]), 0);
    }
    for (from, at) in [("/tmp", "/dev/tmp"), ("/dev", "/tmp/dev")] {
        assert_eq!(e.on(MKDIR, at, [0o755, 0]), 0);
        let (from, at) = (e.put(1, from), e.put(2, at));
        assert_eq!(e.call(MOUNT, [from, at, 0, MS_BIND, 0]), 0);
    }
    for (dir, blocks) in [
        ("/dev", Some(256)),
        ("/tmp/dev", Some(256)),
        ("/dev/shm", Some(512)),
        ("/tmp/small", Some(768)),
        ("/dev/small", Some(1024)),
        ("/tmp", None),
        ("/dev/tmp", None),
    ] {
        let path = format!("{dir}/gone");
        let fd = made(&mut e, &path);
        assert_eq!(e.on(UNLINK, &path, [0, 0]), 0, "{path}");
        let whole = statfs(&mut e, dir);
        assert_eq!(e.call(FSTATFS, [fd, OUT, 0, 0, 0]), 0);
        assert_eq!(counts(&e), whole, "{path}");
        if let Some(blocks) = blocks {
            assert_eq!(whole[0], blocks, "{path}");
        }
        assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
    }
}
