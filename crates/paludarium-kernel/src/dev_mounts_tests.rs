//! Mounts of `/dev` away from where the kernel has it: what is on `pts`,
//! `shm` and `mqueue` there, and what its `ptmx` opens. The expected
//! results are Linux 7.4's.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const DATA: u64 = 0x60_0000;
const FDCWD: u64 = -100_i64 as u64;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const IOCTL: u64 = 16;
const RENAME: u64 = 82;
const MKDIR: u64 = 83;
const RMDIR: u64 = 84;
const READLINK: u64 = 89;
const MOUNT: u64 = 165;
const UMOUNT2: u64 = 166;
const GETDENTS64: u64 = 217;
const OPENAT: u64 = 257;
const OPEN_TREE: u64 = 428;
const MOVE_MOUNT: u64 = 429;
const MS_BIND: u64 = 4096;
const MS_REC: u64 = 16384;
const DETACH: u64 = 2;
const RDWR_NOCTTY: u64 = 0o402;
const TIOCSPTLCK: u64 = 0x4004_5431;
const TIOCGPTPEER: u64 = 0x5441;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EBUSY: i64 = -16;
const ENODEV: i64 = -19;

const OUT: u64 = DATA + 0x4000;

fn made() -> Env {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/d", [0o755, 0]), 0);
    e
}
fn bound(e: &mut Env, from: &str, at: &str, flags: u64) -> i64 {
    let (from, at) = (e.put(0, from), e.put(1, at));
    e.call(MOUNT, [from, at, 0, MS_BIND | flags, 0])
}
fn devtmpfs(e: &mut Env, at: &str) -> i64 {
    let (none, at, kind) = (e.put(0, "none"), e.put(1, at), e.put(2, "devtmpfs"));
    e.call(MOUNT, [none, at, kind, 0, 0])
}
fn unmounted(e: &mut Env, at: &str) -> i64 {
    e.on(UMOUNT2, at, [DETACH, 0])
}
/// The device and mode of `path`.
fn device_and_mode(e: &mut Env, path: &str) -> (u64, u32) {
    assert_eq!(e.stat(path), 0, "{path}");
    let word = |at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
    (word(0), word(24) as u32)
}
/// The names in the directory `path`.
fn names(e: &mut Env, path: &str) -> Vec<String> {
    let fd = e.on(OPEN, path, [0o200_000, 0]);
    assert!(fd >= 0, "{path}: {fd}");
    let mut names = Vec::new();
    loop {
        let n = e.call(GETDENTS64, [fd as u64, OUT, 0x1000, 0, 0]);
        assert!(n >= 0, "{path}: {n}");
        if n == 0 {
            break;
        }
        let mut bytes = vec![0; n as usize];
        e.m.read(GuestAddr(OUT), &mut bytes).unwrap();
        let mut at = 0;
        while at < bytes.len() {
            let size = usize::from(u16::from_le_bytes([bytes[at + 16], bytes[at + 17]]));
            let name = &bytes[at + 19..at + size];
            let end = name.iter().position(|&b| b == 0).unwrap();
            names.push(String::from_utf8(name[..end].to_vec()).unwrap());
            at += size;
        }
    }
    e.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
    names.retain(|name| name != "." && name != "..");
    names.sort();
    names
}
/// The open of `path` as a `ptmx`, and the directory its slave's
/// descriptor names.
fn opened(e: &mut Env, path: &str) -> Result<String, i64> {
    let fd = e.on(OPEN, path, [RDWR_NOCTTY, 0]);
    peer(e, fd)
}
fn peer(e: &mut Env, fd: i64) -> Result<String, i64> {
    if fd < 0 {
        return Err(fd);
    }
    let zero = e.put(3, "\0\0\0");
    assert_eq!(e.call(IOCTL, [fd as u64, TIOCSPTLCK, zero, 0, 0]), 0);
    let slave = e.call(IOCTL, [fd as u64, TIOCGPTPEER, RDWR_NOCTTY, 0, 0]);
    let mut out = Err(slave);
    if slave >= 0 {
        let link = e.put(0, &format!("/proc/self/fd/{slave}"));
        let n = e.call(READLINK, [link, OUT, 256, 0, 0]);
        let mut name = vec![0; usize::try_from(n).unwrap()];
        e.m.read(GuestAddr(OUT), &mut name).unwrap();
        let name = String::from_utf8(name).unwrap();
        out = Ok(name.rsplit_once('/').unwrap().0.to_owned());
        e.call(CLOSE, [slave as u64, 0, 0, 0, 0]);
    }
    e.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
    out
}
/// `dir` shows devtmpfs with nothing on `pts`, `shm` and `mqueue`: empty
/// directories of its own, and a `ptmx` with no devpts beside it.
fn is_bare(e: &mut Env, dir: &str) {
    let (device, _) = device_and_mode(e, dir);
    for name in ["pts", "shm", "mqueue"] {
        let path = format!("{dir}/{name}");
        assert_eq!(device_and_mode(e, &path), (device, 0o40_755), "{path}");
        assert_eq!(names(e, &path), [""; 0], "{path}");
    }
    assert_eq!(opened(e, &format!("{dir}/pts/ptmx")), Err(ENOENT), "{dir}");
    assert_eq!(opened(e, &format!("{dir}/ptmx")), Err(ENODEV), "{dir}");
    assert_eq!(e.stat(&format!("{dir}/null")), 0);
}
/// `dir` shows `/dev` with its mounts.
fn is_whole(e: &mut Env, dir: &str) {
    for (name, mode) in [("pts", 0o40_755), ("shm", 0o41_777), ("mqueue", 0o41_777)] {
        let own = device_and_mode(e, &format!("/dev/{name}"));
        assert_eq!(own.1, mode, "{name}");
        assert_eq!(device_and_mode(e, &format!("{dir}/{name}")), own, "{name}");
    }
    for ptmx in ["ptmx", "pts/ptmx"] {
        assert_eq!(
            opened(e, &format!("{dir}/{ptmx}")),
            Ok(format!("{dir}/pts"))
        );
    }
    assert_eq!(e.stat(&format!("{dir}/shm/here")), 0);
}

/// A bind of `/dev` without `MS_REC`, and a new devtmpfs, have none of the
/// mounts on it.
#[test]
fn another_mount_of_dev_alone_shows_its_empty_mount_points() {
    let mut e = made();
    e.make("/dev/shm/here");
    assert_eq!(bound(&mut e, "/dev", "/tmp/d", 0), 0);
    is_bare(&mut e, "/tmp/d");
    // The names in them are devtmpfs's own, which its other mounts show and
    // the mounts on the kernel's own `/dev` cover.
    assert_eq!(e.on(MKDIR, "/tmp/d/shm/x", [0o755, 0]), 0);
    assert_eq!(e.stat("/dev/shm/x"), ENOENT);
    assert_eq!(unmounted(&mut e, "/tmp/d"), 0);
    assert_eq!(devtmpfs(&mut e, "/tmp/d"), 0);
    assert_eq!(names(&mut e, "/tmp/d/shm"), ["x"]);
    assert_eq!(e.on(RMDIR, "/tmp/d/shm/x", [0, 0]), 0);
    // The kernel's own names stay there, as in `/dev`.
    for (from, to) in [("null", "new"), ("shm/../null", "new"), ("zero", "null")] {
        let (from, to) = (format!("/tmp/d/{from}"), format!("/tmp/d/{to}"));
        assert_eq!(e.two(RENAME, &from, &to), EPERM, "{from} {to}");
    }
    is_bare(&mut e, "/tmp/d");
    // The kernel's own is as it was.
    assert_eq!(opened(&mut e, "/dev/ptmx"), Ok("/dev/pts".to_owned()));
    assert_eq!(e.stat("/dev/shm/here"), 0);
}

/// `ptmx` finds the devpts on `pts` beside it, in its own mount.
#[test]
fn ptmx_opens_a_terminal_of_the_devpts_beside_it() {
    let mut e = made();
    assert_eq!(bound(&mut e, "/dev", "/tmp/d", 0), 0);
    assert_eq!(bound(&mut e, "/dev/pts", "/tmp/d/pts", 0), 0);
    for ptmx in ["/tmp/d/ptmx", "/tmp/d/pts/ptmx"] {
        assert_eq!(opened(&mut e, ptmx), Ok("/tmp/d/pts".to_owned()), "{ptmx}");
    }
    // The master's slave is looked for as its `TIOCGPTPEER` is made.
    let master = e.on(OPEN, "/tmp/d/ptmx", [RDWR_NOCTTY, 0]);
    assert_eq!(unmounted(&mut e, "/tmp/d/pts"), 0);
    assert_eq!(peer(&mut e, master), Err(ENODEV));
    assert_eq!(opened(&mut e, "/tmp/d/ptmx"), Err(ENODEV));
    // Another file system there is no devpts, nor is a part of one.
    assert_eq!(e.mount("/tmp/d/pts", 0), 0);
    assert_eq!(opened(&mut e, "/tmp/d/ptmx"), Err(ENODEV));
}

/// A mount of `/dev/ptmx` alone has nothing beside it (`ENOENT`), whatever
/// is beside the file it is on; one of devpts's own opens.
#[test]
fn a_mount_of_ptmx_alone_has_no_pts_beside_it() {
    let mut e = made();
    e.make("/tmp/d/ptmx");
    assert_eq!(e.on(MKDIR, "/tmp/d/pts", [0o755, 0]), 0);
    assert_eq!(bound(&mut e, "/dev/ptmx", "/tmp/d/ptmx", 0), 0);
    assert_eq!(opened(&mut e, "/tmp/d/ptmx"), Err(ENOENT));
    assert_eq!(bound(&mut e, "/dev/pts", "/tmp/d/pts", 0), 0);
    assert_eq!(opened(&mut e, "/tmp/d/ptmx"), Err(ENOENT));
    assert_eq!(unmounted(&mut e, "/tmp/d/ptmx"), 0);
    assert_eq!(bound(&mut e, "/dev/pts/ptmx", "/tmp/d/ptmx", 0), 0);
    assert_eq!(opened(&mut e, "/tmp/d/ptmx"), Ok("/tmp/d/pts".to_owned()));
}

/// With `MS_REC` the mounts on `/dev` come along, each to be unmounted
/// there alone.
#[test]
fn a_recursive_bind_of_dev_takes_its_mounts_along() {
    let mut e = made();
    e.make("/dev/shm/here");
    assert_eq!(bound(&mut e, "/dev", "/tmp/d", MS_REC), 0);
    is_whole(&mut e, "/tmp/d");
    assert_eq!(e.on(UMOUNT2, "/tmp/d", [0, 0]), EBUSY);
    assert_eq!(e.on(UMOUNT2, "/tmp/d/pts", [0, 0]), 0);
    assert_eq!(opened(&mut e, "/tmp/d/ptmx"), Err(ENODEV));
    assert_eq!(opened(&mut e, "/tmp/d/pts/ptmx"), Err(ENOENT));
    assert_eq!(e.stat("/tmp/d/shm/here"), 0);
    // A bind of the bind takes what is on that one.
    assert_eq!(e.on(MKDIR, "/tmp/e", [0o755, 0]), 0);
    assert_eq!(bound(&mut e, "/tmp/d", "/tmp/e", MS_REC), 0);
    assert_eq!(e.stat("/tmp/e/shm/here"), 0);
    assert_eq!(opened(&mut e, "/tmp/e/ptmx"), Err(ENODEV));
    assert_eq!(opened(&mut e, "/dev/ptmx"), Ok("/dev/pts".to_owned()));
}

/// A bind of `/dev` on a shared mount is on its peers too, with the mounts
/// below it when they came along, and leaves them with it.
#[test]
fn a_bind_of_dev_on_a_shared_mount_spreads_to_its_peers() {
    const MS_SHARED: u64 = 1 << 20;
    let mut e = made();
    e.make("/dev/shm/here");
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    assert_eq!(e.mount("/tmp/d", 0), 0);
    let d = e.put(0, "/tmp/d");
    assert_eq!(e.call(MOUNT, [0, d, 0, MS_SHARED, 0]), 0);
    assert_eq!(bound(&mut e, "/tmp/d", "/tmp/p", 0), 0);
    assert_eq!(e.on(MKDIR, "/tmp/d/dev", [0o755, 0]), 0);
    for recursive in [0, MS_REC] {
        assert_eq!(bound(&mut e, "/dev", "/tmp/d/dev", recursive), 0);
        for dir in ["/tmp/d/dev", "/tmp/p/dev"] {
            if recursive == 0 {
                is_bare(&mut e, dir);
            } else {
                is_whole(&mut e, dir);
            }
        }
        assert_eq!(unmounted(&mut e, "/tmp/d/dev"), 0);
        for dir in ["/tmp/d/dev", "/tmp/p/dev"] {
            assert_eq!(names(&mut e, dir), [""; 0], "{dir}");
        }
    }
}

/// `open_tree`'s copy has the mounts with `AT_RECURSIVE`, before and after
/// `move_mount` attaches it.
#[test]
fn open_trees_copy_of_dev_has_its_mounts_with_at_recursive() {
    let mut e = made();
    e.make("/dev/shm/here");
    for recursive in [false, true] {
        let dev = e.put(0, "/dev");
        let flags = 1 | if recursive { 0x8000 } else { 0 };
        let tree = e.call(OPEN_TREE, [FDCWD, dev, flags, 0, 0]);
        assert!(tree >= 0, "{tree}");
        for (name, alone) in [("ptmx", ENODEV), ("pts/ptmx", ENOENT)] {
            let name = e.put(0, name);
            let fd = e.call(OPENAT, [tree as u64, name, RDWR_NOCTTY, 0, 0]);
            if recursive {
                assert!(fd >= 0, "{fd}");
                e.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
            } else {
                assert_eq!(fd, alone);
            }
        }
        let (empty, at) = (e.put(0, ""), e.put(1, "/tmp/d"));
        assert_eq!(e.call(MOVE_MOUNT, [tree as u64, empty, FDCWD, at, 4]), 0);
        if recursive {
            is_whole(&mut e, "/tmp/d");
        } else {
            is_bare(&mut e, "/tmp/d");
        }
        assert_eq!(unmounted(&mut e, "/tmp/d"), 0);
        e.call(CLOSE, [tree as u64, 0, 0, 0, 0]);
    }
}

/// `/dev/shm` without its tmpfs is devtmpfs's empty directory, which `/dev`
/// lists as before.
#[test]
fn dev_shm_unmounted_is_devtmpfss_directory() {
    let mut e = made();
    let listed = names(&mut e, "/dev");
    for name in ["mqueue", "null", "ptmx", "pts", "shm"] {
        assert!(listed.iter().any(|n| n == name), "{name} in {listed:?}");
    }
    e.make("/dev/shm/here");
    let (device, _) = device_and_mode(&mut e, "/dev");
    assert_eq!(unmounted(&mut e, "/dev/shm"), 0);
    assert_eq!(device_and_mode(&mut e, "/dev/shm"), (device, 0o40_755));
    assert_eq!(names(&mut e, "/dev/shm"), [""; 0]);
    assert_eq!(names(&mut e, "/dev"), listed);
}

/// A directory of devtmpfs's that something is mounted on in this
/// namespace is in use by every mount that shows it (`is_local_mountpoint`),
/// one with nothing on it is not.
#[test]
fn a_mount_point_of_dev_stays_by_its_other_mounts_too() {
    let mut e = made();
    assert_eq!(bound(&mut e, "/dev", "/tmp/d", 0), 0);
    for name in ["pts", "shm", "mqueue"] {
        let path = format!("/tmp/d/{name}");
        assert_eq!(e.on(RMDIR, &path, [0, 0]), EBUSY, "{path}");
        assert_eq!(e.two(RENAME, &path, "/tmp/d/other"), EBUSY, "{path}");
    }
    assert_eq!(unmounted(&mut e, "/dev/shm"), 0);
    assert_eq!(e.on(RMDIR, "/tmp/d/shm", [0, 0]), 0);
    assert_eq!(e.stat("/dev/shm"), ENOENT);
    assert_eq!(e.on(MKDIR, "/dev/shm", [0o755, 0]), 0);
    assert_eq!(e.stat("/tmp/d/shm"), 0);
}

/// `/dev` has a tmpfs directory's size and link count, by each mount of it
/// and each way to its `stat`.
#[test]
fn dev_counts_its_names_and_directories() {
    const FSTAT: u64 = 5;
    const LSTAT: u64 = 6;
    const LINK: u64 = 86;
    const STATX: u64 = 332;
    const UNLINK: u64 = 87;
    fn counted(e: &mut Env, fd: u64) -> (u64, u64) {
        let [first, second] = ["/dev", "/tmp/d"].map(|path| {
            assert_eq!(e.stat(path), 0);
            let word = |at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
            let by_path = (word(48), word(16));
            assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
            let word = |at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
            assert_eq!((word(48), word(16)), by_path, "{path}");
            assert_eq!(e.on(LSTAT, path, [OUT, 0]), 0);
            let word = |at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
            assert_eq!((word(48), word(16)), by_path, "lstat {path}");
            let at = e.put(0, path);
            // AT_SYMLINK_NOFOLLOW; `stx_size` and `stx_nlink`.
            assert_eq!(e.call(STATX, [FDCWD, at, 0x100, 0x7ff, OUT]), 0);
            let word = |at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
            let by_statx = (word(40), u64::from(word(16) as u32));
            assert_eq!(by_statx, by_path, "statx {path}");
            by_path
        });
        assert_eq!(first, second);
        first
    }
    let mut e = made();
    assert_eq!(devtmpfs(&mut e, "/tmp/d"), 0);
    let fd = e.on(OPEN, "/dev", [0o200_000, 0]) as u64;
    // With `pts`, `shm` and `mqueue`.
    let size = 40 + 20 * names(&mut e, "/dev").len() as u64;
    assert_eq!(counted(&mut e, fd), (size, 5));
    e.make("/dev/file");
    assert_eq!(counted(&mut e, fd), (size + 20, 5));
    assert_eq!(e.on(MKDIR, "/tmp/d/dir", [0o755, 0]), 0);
    assert_eq!(counted(&mut e, fd), (size + 40, 6));
    assert_eq!(e.two(LINK, "/dev/file", "/dev/link"), 0);
    assert_eq!(e.two(RENAME, "/dev/link", "/dev/a-longer-name"), 0);
    assert_eq!(counted(&mut e, fd), (size + 60, 6));
    assert_eq!(e.two(RENAME, "/dev/a-longer-name", "/dev/dir/in"), 0);
    assert_eq!(e.on(UNLINK, "/dev/file", [0, 0]), 0);
    assert_eq!(counted(&mut e, fd), (size + 20, 6));
}

/// The names in `/dev`, and its links' targets, take no blocks
/// (`st_blocks`), as a tmpfs's do not.
#[test]
fn dev_and_its_links_take_no_blocks() {
    const FSTAT: u64 = 5;
    const LSTAT: u64 = 6;
    const STATX: u64 = 332;
    let mut e = made();
    let word = |e: &Env, at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
    let fd = e.on(OPEN, "/dev", [0o200_000, 0]) as u64;
    assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
    assert!(word(&e, 48) > 40);
    assert_eq!(word(&e, 64), 0);
    for path in ["/dev", "/dev/fd", "/dev/pts", "/dev/shm"] {
        assert_eq!(e.on(LSTAT, path, [OUT, 0]), 0);
        assert_eq!(word(&e, 64), 0, "{path}");
        let at = e.put(0, path);
        // AT_SYMLINK_NOFOLLOW; `stx_blocks`.
        assert_eq!(e.call(STATX, [FDCWD, at, 0x100, 0x7ff, OUT]), 0);
        assert_eq!(word(&e, 48), 0, "{path}");
    }
}

/// The working directory by an empty path (`AT_EMPTY_PATH` with
/// `AT_FDCWD`) has what `stat` of `.` gives, in each mount of `/dev`.
#[test]
fn an_empty_path_counts_the_names_of_dev_too() {
    const CHDIR: u64 = 80;
    const NEWFSTATAT: u64 = 262;
    const STATX: u64 = 332;
    const EMPTY_PATH: u64 = 0x1000;
    let mut e = made();
    assert_eq!(devtmpfs(&mut e, "/tmp/d"), 0);
    for (at, dir) in [("/dev", "/dev/one"), ("/tmp/d", "/tmp/d/two")] {
        assert_eq!(e.on(CHDIR, at, [0, 0]), 0);
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        assert_eq!(e.stat("."), 0);
        let word = |e: &Env, at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
        let (links, mode, size) = (word(&e, 16), word(&e, 24) as u32, word(&e, 48));
        assert!(size >= 40 + 20 * 4, "{at}: {size}");
        let empty = e.put(0, "");
        assert_eq!(e.call(NEWFSTATAT, [FDCWD, empty, OUT, EMPTY_PATH, 0]), 0);
        let by_fstatat = (word(&e, 16), word(&e, 24) as u32, word(&e, 48));
        assert_eq!(by_fstatat, (links, mode, size), "{at}");
        assert_eq!(e.call(STATX, [FDCWD, empty, EMPTY_PATH, 0x7ff, OUT]), 0);
        // `stx_nlink`, `stx_mode` and `stx_size`.
        let by_statx = (
            u64::from(word(&e, 16) as u32),
            u32::from((word(&e, 24) >> 32) as u16),
            word(&e, 40),
        );
        assert_eq!(by_statx, (links, mode, size), "{at}");
    }
}

/// A working directory that is an ordinary `/dev`, of a tmpfs that
/// `pivot_root` made the root, has its own status by an empty path, and
/// not that of the kernel's `/dev`.
#[test]
fn an_empty_path_keeps_to_an_ordinary_dev() {
    const FORK: u64 = 57;
    const CHDIR: u64 = 80;
    const UNSHARE: u64 = 272;
    const NEWNS: u64 = 0x2_0000;
    const PIVOT_ROOT: u64 = 155;
    const NEWFSTATAT: u64 = 262;
    const STATX: u64 = 332;
    const EMPTY_PATH: u64 = 0x1000;
    let mut e = made();
    let (none, at, kind) = (e.put(0, "none"), e.put(1, "/tmp/d"), e.put(2, "tmpfs"));
    assert_eq!(e.call(MOUNT, [none, at, kind, 0, 0]), 0);
    for dir in ["/tmp/d/dev", "/tmp/d/dev/one", "/tmp/d/old"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0, "{dir}");
    }
    assert_eq!(e.on(CHDIR, "/tmp/d/dev", [0, 0]), 0);
    // The device, inode, links and size, then those `statx` gives.
    let counted = |e: &mut Env| {
        let word = |e: &Env, at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
        let empty = e.put(0, "");
        assert_eq!(e.call(NEWFSTATAT, [FDCWD, empty, OUT, EMPTY_PATH, 0]), 0);
        let by_fstatat = [0, 8, 16, 48].map(|at| word(e, at));
        assert_eq!(e.call(STATX, [FDCWD, empty, EMPTY_PATH, 0x7ff, OUT]), 0);
        let by_statx = [word(e, 32), u64::from(word(e, 16) as u32), word(e, 40)];
        assert_eq!(by_statx, by_fstatat[1..]);
        by_fstatat
    };
    let before = counted(&mut e);
    assert_eq!(before[2..], [3, 60]);
    // In a mount namespace of the child's own, whose root the tmpfs becomes.
    assert!(e.call(FORK, [0; 5]) > 0);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let mut child = Env { k, t, m };
    assert_eq!(child.call(UNSHARE, [NEWNS, 0, 0, 0, 0]), 0);
    assert_eq!(child.two(PIVOT_ROOT, "/tmp/d", "/tmp/d/old"), 0);
    assert_eq!(counted(&mut child), before);
    // Removed by its other path, it is still not the kernel's own.
    for dir in ["/tmp/d/dev/one", "/tmp/d/dev"] {
        assert_eq!(e.on(RMDIR, dir, [0, 0]), 0, "{dir}");
    }
    let empty = child.put(0, "");
    let by_fstatat = child.call(NEWFSTATAT, [FDCWD, empty, OUT, EMPTY_PATH, 0]);
    let by_statx = child.call(STATX, [FDCWD, empty, EMPTY_PATH, 0x7ff, OUT]);
    assert_eq!([by_fstatat, by_statx], [-2, -2]);
}

/// A working directory in `/proc` or `/sys` has by an empty path what `stat`
/// of `.` gives, where no file system here holds the directory too.
#[test]
fn an_empty_path_finds_the_directories_of_proc() {
    const CHDIR: u64 = 80;
    const NEWFSTATAT: u64 = 262;
    const STATX: u64 = 332;
    const EMPTY_PATH: u64 = 0x1000;
    let mut e = made();
    for dir in [
        "/proc",
        "/proc/sys",
        "/proc/sys/kernel",
        "/proc/self",
        "/proc/self/fd",
        "/sys",
        "/sys/kernel",
    ] {
        assert_eq!(e.on(CHDIR, dir, [0, 0]), 0, "{dir}");
        assert_eq!(e.stat("."), 0, "{dir}");
        // The device, inode, links and mode.
        let word = |e: &Env, at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
        let by_name = [word(&e, 0), word(&e, 8), word(&e, 16), word(&e, 24)];
        let empty = e.put(0, "");
        assert_eq!(e.call(NEWFSTATAT, [FDCWD, empty, OUT, EMPTY_PATH, 0]), 0);
        let by_fstatat = [word(&e, 0), word(&e, 8), word(&e, 16), word(&e, 24)];
        assert_eq!(by_fstatat, by_name, "{dir}");
        assert_eq!(e.call(STATX, [FDCWD, empty, EMPTY_PATH, 0x7ff, OUT]), 0);
        let by_statx = [word(&e, 32), u64::from(word(&e, 16) as u32)];
        assert_eq!(by_statx, by_name[1..3], "{dir}");
    }
}

/// The same of a mount on such a `/dev`, of sysfs or another of devtmpfs:
/// what it shows there, and not what the kernel's `/dev` has.
#[test]
fn an_empty_path_keeps_to_a_mount_on_dev() {
    const CHDIR: u64 = 80;
    const PIVOT_ROOT: u64 = 155;
    const NEWFSTATAT: u64 = 262;
    const STATX: u64 = 332;
    const EMPTY_PATH: u64 = 0x1000;
    for (kind, at) in [
        ("sysfs", "/dev"),
        ("devtmpfs", "/dev"),
        ("devtmpfs", "/dev/pts"),
        ("devtmpfs", "/dev/shm"),
        ("devtmpfs", "/dev/mqueue"),
    ] {
        let mut e = made();
        for (kind, at) in [("tmpfs", "/tmp/d"), (kind, "/tmp/d/dev")] {
            let (none, at, kind) = (e.put(0, "none"), e.put(1, at), e.put(2, kind));
            assert_eq!(e.call(MOUNT, [none, at, kind, 0, 0]), 0);
            for dir in ["/tmp/d/dev", "/tmp/d/old"] {
                e.on(MKDIR, dir, [0o755, 0]);
            }
        }
        assert_eq!(e.on(CHDIR, &format!("/tmp/d{at}"), [0, 0]), 0);
        // The device, inode and links, then what `statx` gives of them.
        let status = |e: &mut Env| {
            let word = |e: &Env, at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
            let empty = e.put(0, "");
            assert_eq!(e.call(NEWFSTATAT, [FDCWD, empty, OUT, EMPTY_PATH, 0]), 0);
            let by_fstatat = [0, 8, 16].map(|at| word(e, at));
            assert_eq!(e.call(STATX, [FDCWD, empty, EMPTY_PATH, 0x7ff, OUT]), 0);
            let by_statx = [word(e, 32), u64::from(word(e, 16) as u32)];
            assert_eq!(by_statx, by_fstatat[1..]);
            by_fstatat
        };
        let before = status(&mut e);
        assert_eq!(e.two(PIVOT_ROOT, "/tmp/d", "/tmp/d/old"), 0);
        assert_eq!(status(&mut e), before, "{kind} {at}");
    }
}

/// `/dev` and what is in it, the kernel's own and another mount's, have as the
/// working directory by an empty path what `.` gives, though the file system
/// below has a directory of that name.
#[test]
fn an_empty_path_in_dev_is_what_the_mount_shows() {
    const CHDIR: u64 = 80;
    const NEWFSTATAT: u64 = 262;
    const STATX: u64 = 332;
    let mut e = made();
    assert_eq!(devtmpfs(&mut e, "/tmp/d"), 0);
    for top in ["/dev", "/tmp/d"] {
        for name in ["", "/pts", "/shm", "/mqueue"] {
            let at = format!("{top}{name}");
            assert_eq!(e.on(CHDIR, &at, [0, 0]), 0, "{at}");
            let [dot, empty] = [(".", 0), ("", 0x1000)].map(|(path, flags)| {
                let path = e.put(0, path);
                assert_eq!(e.call(NEWFSTATAT, [FDCWD, path, OUT, flags, 0]), 0);
                // The device, inode, links, mode and size.
                let stat = [0, 8, 16, 24, 48].map(|at| e.m.read_u64(GuestAddr(OUT + at)).unwrap());
                assert_eq!(e.call(STATX, [FDCWD, path, flags, 0x7ff, OUT]), 0);
                (stat, e.m.read_u64(GuestAddr(OUT + 32)).unwrap())
            });
            assert_eq!(empty, dot, "{at}");
            assert_eq!(dot.1, dot.0[1], "{at}");
        }
    }
}

/// A working directory of the kernel's files keeps its status by an empty
/// path when a mount is put on top of the one it is on, as it stays on that
/// one.
#[test]
fn an_empty_path_keeps_to_the_mount_the_directory_is_on() {
    const UNSHARE: u64 = 272;
    const CHDIR: u64 = 80;
    const NEWFSTATAT: u64 = 262;
    const STATX: u64 = 332;
    const EMPTY_PATH: u64 = 0x1000;
    let mut failed = Vec::new();
    for (top, dir) in [
        ("/proc", "/proc"),
        ("/proc", "/proc/sys"),
        ("/proc", "/proc/sys/kernel"),
        ("/proc", "/proc/self"),
        ("/tmp/d", "/tmp/d"),
        ("/tmp/p", "/tmp/p"),
        ("/tmp/p", "/tmp/p/sys"),
    ] {
        for (kind, options) in [("tmpfs", ""), ("proc", "subset=pid"), ("devtmpfs", "")] {
            // The kernel's own `/proc` takes no other kind, and a devtmpfs
            // none of the same on it (EBUSY).
            if top == "/proc" && kind != "proc" || top == "/tmp/d" && kind == "devtmpfs" {
                continue;
            }
            let mut e = made();
            assert_eq!(devtmpfs(&mut e, "/tmp/d"), 0);
            assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
            let mount = |e: &mut Env, at: &str, kind: &str, options: &str| {
                let (none, at) = (e.put(0, "none"), e.put(1, at));
                let (kind, options) = (e.put(2, kind), e.put(3, options));
                assert_eq!(e.call(MOUNT, [none, at, kind, 0, options]), 0);
            };
            mount(&mut e, "/tmp/p", "proc", "");
            assert_eq!(e.on(CHDIR, dir, [0, 0]), 0, "{dir}");
            // The device, inode, links and mode, then what `statx` gives.
            let status = |e: &mut Env| {
                let word = |e: &Env, at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
                let empty = e.put(0, "");
                let one = e.call(NEWFSTATAT, [FDCWD, empty, OUT, EMPTY_PATH, 0]);
                let by_fstatat = [0, 8, 16, 24].map(|at| word(e, at));
                let two = e.call(STATX, [FDCWD, empty, EMPTY_PATH, 0x7ff, OUT]);
                let by_statx = [16, 24, 32, 136].map(|at| word(e, at));
                (one, by_fstatat, two, by_statx)
            };
            let before = status(&mut e);
            assert_eq!((before.0, before.2), (0, 0), "{dir}");
            mount(&mut e, top, kind, options);
            for step in ["", " and in a copy of the namespace"] {
                if !step.is_empty() {
                    assert_eq!(e.call(UNSHARE, [0x2_0000, 0, 0, 0, 0]), 0);
                }
                let after = status(&mut e);
                if after != before {
                    failed.push(format!(
                        "{dir} under {kind} on {top}{step}: {before:x?} {after:x?}"
                    ));
                }
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
/// The working directory's own mount is the one in use, not one put on top
/// of it: the top one is unmounted without `MNT_DETACH`, in a copy of the
/// namespace too.
#[test]
fn a_mount_over_the_working_directory_is_not_in_use() {
    const UNSHARE: u64 = 272;
    const CHDIR: u64 = 80;
    let mut failed = Vec::new();
    for below in ["proc", "devtmpfs", "tmpfs"] {
        for copied in [false, true] {
            let mut e = made();
            let mount = |e: &mut Env, kind: &str| {
                let (none, at, kind) = (e.put(0, "none"), e.put(1, "/tmp/d"), e.put(2, kind));
                assert_eq!(e.call(MOUNT, [none, at, kind, 0, 0]), 0);
            };
            mount(&mut e, below);
            assert_eq!(e.on(CHDIR, "/tmp/d", [0, 0]), 0);
            mount(&mut e, "tmpfs");
            if copied {
                assert_eq!(e.call(UNSHARE, [0x2_0000, 0, 0, 0, 0]), 0);
            }
            let top = e.on(UMOUNT2, "/tmp/d", [0, 0]);
            let own = e.on(UMOUNT2, "/tmp/d", [0, 0]);
            if (top, own) != (0, EBUSY) {
                failed.push(format!("{below}, copied {copied}: {top} {own}"));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
/// The working directory and its mount are read together, while another
/// thread that shares them changes directory.
#[test]
fn the_working_directory_is_read_with_its_mount() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const CHDIR: u64 = 80;
    let mut e = made();
    let mut place = |at: &str| {
        assert_eq!(e.on(CHDIR, at, [0, 0]), 0);
        e.k.files.cwd_place().unwrap()
    };
    let places = [place("/dev"), place("/dev/pts")];
    assert_ne!(places[0].1, places[1].1);
    let mut other = e.k.files.for_clone(true, true).unwrap();
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                for (path, _) in &places {
                    other.set_current_directory(path).unwrap();
                }
            }
        });
        let torn = (0..200_000)
            .map(|_| e.k.files.cwd_place().unwrap())
            .find(|place| !places.contains(place));
        done.store(true, Ordering::Relaxed);
        assert_eq!(torn, None);
    });
}
/// A copy of the file-system state has the working directory with the file
/// it holds, while another thread that shares them changes directory.
#[test]
fn the_working_directory_is_copied_with_its_hold() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const CHDIR: u64 = 80;
    let mut e = made();
    assert_eq!(e.on(MKDIR, "/tmp/other", [0o755, 0]), 0);
    let mut state = |at: &str| {
        assert_eq!(e.on(CHDIR, at, [0, 0]), 0);
        (e.k.files.cwd_path().unwrap(), e.k.files.held_home())
    };
    let states = [state("/tmp/d"), state("/tmp/other")];
    assert_ne!(states[0].1, states[1].1);
    let mut other = e.k.files.for_clone(true, true).unwrap();
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                for (path, _) in &states {
                    other.set_current_directory(path).unwrap();
                }
            }
        });
        let torn = (0..50_000)
            .map(|_| e.k.files.for_clone(true, false).unwrap())
            .map(|copy| (copy.cwd_path().unwrap(), copy.held_home()))
            .find(|state| !states.contains(state));
        done.store(true, Ordering::Relaxed);
        assert_eq!(torn, None);
    });
}
/// `openat2` of the directory `path` from `from` with the `RESOLVE` flags
/// `resolve`: the working directory's path once it is that one.
fn way(e: &mut Env, from: u64, path: &str, resolve: u64) -> Result<String, i64> {
    const GETCWD: u64 = 79;
    const FCHDIR: u64 = 81;
    const OPENAT2: u64 = 437;
    const PATH: u64 = 0o10_000_000;
    for (i, word) in [PATH, 0, resolve].into_iter().enumerate() {
        e.m.write_u64(GuestAddr(OUT + i as u64 * 8), word).unwrap();
    }
    let path = e.put(0, path);
    let fd = e.call(OPENAT2, [from, path, OUT, 24, 0]);
    if fd < 0 {
        return Err(fd);
    }
    assert_eq!(e.call(FCHDIR, [fd as u64, 0, 0, 0, 0]), 0);
    e.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
    let n = e.call(GETCWD, [OUT, 256, 0, 0, 0]);
    let mut name = vec![0; usize::try_from(n - 1).unwrap()];
    e.m.read(GuestAddr(OUT), &mut name).unwrap();
    Ok(String::from_utf8(name).unwrap())
}
/// By `openat2`, a `..` at the root of a bind mount of a directory that the
/// kernel makes goes on above the place it is mounted at, and is refused with
/// `RESOLVE_NO_XDEV`; in a process whose root is the mount's, it stays there.
#[test]
fn openat2_goes_up_from_a_bind_mount_to_where_it_is_mounted() {
    const FCHDIR: u64 = 81;
    const CHROOT: u64 = 161;
    const EXDEV: i64 = -18;
    // None, RESOLVE_NO_XDEV, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS
    const FLAGS: [u64; 4] = [0, 1, 2, 4];
    let mut wrong = Vec::new();
    for (from, below) in [
        ("/dev/pts", None),
        ("/dev", Some("pts")),
        ("/proc/sys/kernel", Some("random")),
        ("/proc", Some("sys")),
    ] {
        let mut e = made();
        assert_eq!(e.on(MKDIR, "/tmp/d/x", [0o755, 0]), 0);
        assert_eq!(bound(&mut e, from, "/tmp/d/x", 0), 0);
        let fd = e.on(OPEN, "/tmp/d/x", [0o200_000, 0]);
        assert!(fd >= 0, "{from}: {fd}");
        let mut walks = vec![
            (fd, ".", "/tmp/d/x", false),
            (fd, "..", "/tmp/d", true),
            (fd, "../x", "/tmp/d/x", true),
            (fd, "../../d", "/tmp/d", true),
            (fd, "../../..", "/", true),
        ];
        if let Some(below) = below {
            let fd = e.on(OPEN, &format!("/tmp/d/x/{below}"), [0o200_000, 0]);
            assert!(fd >= 0, "{from}: {fd}");
            walks.push((fd, "..", "/tmp/d/x", false));
            walks.push((fd, "../..", "/tmp/d", true));
        }
        for (dir, path, to, leaves) in walks {
            for flag in FLAGS {
                let expected = match flag {
                    1 if leaves => Err(EXDEV),
                    _ => Ok(to.to_owned()),
                };
                for at in [dir as u64, FDCWD] {
                    assert_eq!(e.call(FCHDIR, [dir as u64, 0, 0, 0, 0]), 0);
                    let got = way(&mut e, at, path, flag);
                    if got != expected {
                        wrong.push(format!(
                            "{from}, {at}, {path}, {flag}: {got:?}, not {expected:?}"
                        ));
                    }
                }
            }
        }
        assert_eq!(e.on(CHROOT, "/tmp/d/x", [0, 0]), 0);
        for path in ["..", "../.."] {
            for flag in FLAGS {
                let got = way(&mut e, fd as u64, path, flag);
                if got.as_deref() != Ok("/") {
                    wrong.push(format!("{from}, its root, {path}, {flag}: {got:?}, not /"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
