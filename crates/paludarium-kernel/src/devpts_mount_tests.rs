//! Mounts of type devpts: each is a devpts of its own, with its own
//! terminals and numbers. The expected results are Linux 7.4's where the
//! `devpts_instances` differential test has the same rows; a test says so
//! where its results are not compared there.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;
use std::sync::Arc;

const DATA: u64 = 0x60_0000;
const OUT: u64 = DATA + 0x4000;
const READ: u64 = 0;
const WRITE: u64 = 1;
const CAPSET: u64 = 126;
const FSOPEN: u64 = 430;
const FSCONFIG: u64 = 431;
const FSMOUNT: u64 = 432;
const MS_REMOUNT: u64 = 32;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const FSTAT: u64 = 5;
const SETRESUID: u64 = 117;
const SETFSGID: u64 = 123;
const GETDENTS64: u64 = 217;
const UNSHARE: u64 = 272;
const FORK: u64 = 57;
const SETNS: u64 = 308;
const OPEN_TREE: u64 = 428;
const MOVE_MOUNT: u64 = 429;
const PRLIMIT64: u64 = 302;
const IOCTL: u64 = 16;
const GETCWD: u64 = 79;
const FCHDIR: u64 = 81;
const MKDIR: u64 = 83;
const READLINK: u64 = 89;
const CHMOD: u64 = 90;
const MOUNT: u64 = 165;
const UMOUNT2: u64 = 166;
const OPENAT: u64 = 257;
const MS_BIND: u64 = 4096;
const MNT_DETACH: u64 = 2;
const RDWR_NOCTTY: u64 = 0o402;
const DIRECTORY: u64 = 0o200_000;
const TIOCGPTN: u64 = 0x8004_5430;
const TIOCSPTLCK: u64 = 0x4004_5431;
const TIOCGPTPEER: u64 = 0x5441;
const TIOCCONS: u64 = 0x541d;
const O_PATH: u64 = 0o10_000_000;
const CLONE_NEWNS: u64 = 0x2_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EACCES: i64 = -13;
const ENODEV: i64 = -19;
const EBUSY: i64 = -16;
const ENOTDIR: i64 = -20;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;

fn devpts(e: &mut Env, at: &str, data: &str) -> i64 {
    e.on(MKDIR, at, [0o755, 0]);
    let (source, at, kind, data) = (
        e.put(0, "devpts"),
        e.put(1, at),
        e.put(2, "devpts"),
        e.put(3, data),
    );
    e.call(MOUNT, [source, at, kind, 0, data])
}
fn text(e: &mut Env, n: i64) -> String {
    assert!(n >= 0, "{n}");
    let mut bytes = vec![0; n as usize];
    e.m.read(GuestAddr(OUT), &mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}
fn file(e: &mut Env, path: &str) -> String {
    let fd = e.on(OPEN, path, [0, 0]);
    assert!(fd >= 0);
    let mut all = String::new();
    loop {
        let n = e.call(READ, [fd as u64, OUT, 0x1000, 0, 0]);
        if n <= 0 {
            break;
        }
        all += &text(e, n);
    }
    close(e, fd);
    all
}
/// The root, the place and the options of the last mount on `at`.
fn shown(e: &mut Env, at: &str) -> String {
    let all = file(e, "/proc/self/mountinfo");
    let line = all
        .lines()
        .rfind(|line| line.split(' ').nth(4) == Some(at))
        .unwrap();
    let field = |n| line.split(' ').nth(n).unwrap();
    let tail: Vec<&str> = line.rsplit(' ').take(3).collect();
    format!(
        "{} {} {} {} {}",
        field(3),
        field(5),
        tail[2],
        tail[1],
        tail[0]
    )
}
/// The mode, inode and device number of `path`.
fn node(e: &mut Env, path: &str) -> (u32, u64, u64) {
    assert_eq!(e.stat(path), 0, "{path}");
    let word = |at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
    (word(24) as u32, word(8), word(40))
}
fn device(e: &mut Env, path: &str) -> u64 {
    assert_eq!(e.stat(path), 0, "{path}");
    e.m.read_u64(GuestAddr(OUT)).unwrap()
}
fn master(e: &mut Env, ptmx: &str) -> i64 {
    let fd = e.on(OPEN, ptmx, [RDWR_NOCTTY, 0]);
    if fd >= 0 {
        let zero = e.put(4, "\0\0\0");
        assert_eq!(e.call(IOCTL, [fd as u64, TIOCSPTLCK, zero, 0, 0]), 0);
    }
    fd
}
fn number(e: &mut Env, fd: i64) -> u32 {
    assert_eq!(e.call(IOCTL, [fd as u64, TIOCGPTN, OUT, 0, 0]), 0);
    e.m.read_u64(GuestAddr(OUT)).unwrap() as u32
}
fn link(e: &mut Env, path: &str) -> String {
    let n = e.on(READLINK, path, [OUT, 0x1000]);
    text(e, n)
}
/// The name of the slave `TIOCGPTPEER` of the master `fd` opens.
fn peer(e: &mut Env, fd: i64) -> String {
    let peer = e.call(IOCTL, [fd as u64, TIOCGPTPEER, RDWR_NOCTTY, 0, 0]);
    assert!(peer >= 0, "{peer}");
    let name = link(e, &format!("/proc/self/fd/{peer}"));
    close(e, peer);
    name
}
fn close(e: &mut Env, fd: i64) {
    assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
}

#[test]
fn each_mount_of_devpts_has_terminals_and_numbers_of_its_own() {
    let mut e = Env::new();
    let own = master(&mut e, "/dev/ptmx");
    assert_eq!(number(&mut e, own), 0);
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    assert_eq!(devpts(&mut e, "/b", "newinstance"), 0);
    assert_eq!(
        shown(&mut e, "/a"),
        "/ rw,relatime devpts devpts rw,mode=600,ptmxmode=000"
    );
    assert_eq!(node(&mut e, "/a").0, 0o040_755);
    assert_eq!(node(&mut e, "/a").1, 1);
    assert_eq!(node(&mut e, "/a/ptmx"), (0o020_000, 2, 0x502));
    assert_ne!(device(&mut e, "/a"), device(&mut e, "/b"));
    assert_ne!(device(&mut e, "/a"), device(&mut e, "/dev/pts"));
    assert_eq!(e.stat("/a/0"), ENOENT);
    // Numbers from 0 in each, and one that is free again is the next.
    let (a0, a1, b0) = (
        master(&mut e, "/a/ptmx"),
        master(&mut e, "/a/ptmx"),
        master(&mut e, "/b/ptmx"),
    );
    assert_eq!(
        [number(&mut e, a0), number(&mut e, a1), number(&mut e, b0)],
        [0, 1, 0]
    );
    assert_eq!(node(&mut e, "/a/0"), (0o020_600, 3, 0x8800));
    assert_eq!(node(&mut e, "/b/0"), (0o020_600, 3, 0x8800));
    assert_eq!(e.stat("/b/1"), ENOENT);
    assert_eq!(e.stat("/dev/pts/1"), ENOENT);
    assert_eq!(peer(&mut e, a1), "/a/1");
    assert_eq!(peer(&mut e, b0), "/b/0");
    assert_eq!(peer(&mut e, own), "/dev/pts/0");
    assert_eq!(link(&mut e, &format!("/proc/self/fd/{a0}")), "/a/ptmx");
    close(&mut e, a0);
    let again = master(&mut e, "/a/ptmx");
    assert_eq!(number(&mut e, again), 0);
    // A bind of one shows the same terminals.
    e.on(MKDIR, "/c", [0o755, 0]);
    let (from, to) = (e.put(0, "/a"), e.put(1, "/c"));
    assert_eq!(e.call(MOUNT, [from, to, 0, MS_BIND, 0]), 0);
    assert_eq!(e.stat("/c/1"), 0);
    let c2 = master(&mut e, "/c/ptmx");
    assert_eq!(number(&mut e, c2), 2);
    assert_eq!(peer(&mut e, c2), "/c/2");
    assert_eq!(e.stat("/a/2"), 0);
    // A directory of it leads to its own files, by a descriptor and as the
    // working directory.
    let dir = e.on(OPEN, "/b", [DIRECTORY, 0]);
    assert_eq!(link(&mut e, &format!("/proc/self/fd/{dir}")), "/b");
    let name = e.put(0, "0");
    let slave = e.call(OPENAT, [dir as u64, name, RDWR_NOCTTY, 0, 0]);
    assert_eq!(link(&mut e, &format!("/proc/self/fd/{slave}")), "/b/0");
    let name = e.put(0, "1");
    assert_eq!(
        e.call(OPENAT, [dir as u64, name, RDWR_NOCTTY, 0, 0]),
        ENOENT
    );
    assert_eq!(e.call(FCHDIR, [dir as u64, 0, 0, 0, 0]), 0);
    let n = e.call(GETCWD, [OUT, 0x1000, 0, 0, 0]);
    assert_eq!(text(&mut e, n), "/b\0");
    assert_eq!(link(&mut e, "/proc/self/cwd"), "/b");
    assert_eq!(e.stat("0"), 0);
    assert_eq!(e.stat("1"), ENOENT);
    // Above it is the directory it is mounted in.
    let above = (node(&mut e, ".."), device(&mut e, ".."));
    assert_eq!(above, (node(&mut e, "/"), device(&mut e, "/")));
    assert_eq!(e.stat("../b/0"), 0);
    assert_eq!(e.stat("../a/1"), 0);
    close(&mut e, slave);
    close(&mut e, dir);
}

#[test]
fn a_devpts_in_use_is_busy_and_lives_on_detached() {
    let mut e = Env::new();
    assert_eq!(devpts(&mut e, "/b", ""), 0);
    let b0 = master(&mut e, "/b/ptmx");
    let at = e.put(1, "/b");
    assert_eq!(e.call(UMOUNT2, [at, 0, 0, 0, 0]), EBUSY);
    assert_eq!(e.call(UMOUNT2, [at, MNT_DETACH, 0, 0, 0]), 0);
    assert_eq!(e.stat("/b/0"), ENOENT);
    assert_eq!(number(&mut e, b0), 0);
    // It is still on its devpts, from whose root its slave is named, as it is
    // itself.
    assert_eq!(peer(&mut e, b0), "/0");
    assert_eq!(link(&mut e, &format!("/proc/self/fd/{b0}")), "/ptmx");
    // A new one there is another: the old one's terminal is not in it, and
    // the old master does not take its slave from it.
    assert_eq!(devpts(&mut e, "/b", ""), 0);
    assert_eq!(e.stat("/b/0"), ENOENT);
    let new = master(&mut e, "/b/ptmx");
    assert_eq!(number(&mut e, new), 0);
    assert_eq!(e.stat("/b/0"), 0);
    assert_eq!(peer(&mut e, b0), "/0");
    assert_eq!(peer(&mut e, new), "/b/0");
    close(&mut e, new);
    close(&mut e, b0);
    assert_eq!(e.call(UMOUNT2, [at, 0, 0, 0, 0]), 0);
}

#[test]
fn a_new_devpts_takes_its_options() {
    let mut e = Env::new();
    assert_eq!(
        devpts(
            &mut e,
            "/d",
            "newinstance,mode=600,ptmxmode=666,gid=5,max=2"
        ),
        0
    );
    assert_eq!(
        shown(&mut e, "/d"),
        "/ rw,relatime devpts devpts rw,gid=5,mode=600,ptmxmode=666,max=2"
    );
    assert_eq!(node(&mut e, "/d/ptmx").0, 0o020_666);
    let (first, second) = (master(&mut e, "/d/ptmx"), master(&mut e, "/d/ptmx"));
    assert!(first >= 0 && second >= 0);
    assert_eq!(master(&mut e, "/d/ptmx"), ENOSPC);
    for bad in [
        "max=0",
        "max=-1",
        "bogus",
        "mode=9",
        "gid=x",
        "newinstance=1",
    ] {
        assert_eq!(devpts(&mut e, "/e", bad), EINVAL, "{bad}");
    }
    assert_eq!(e.on(CHMOD, "/d/ptmx", [0o600, 0]), 0);
    assert_eq!(node(&mut e, "/d/ptmx").0, 0o020_600);
    assert_eq!(node(&mut e, "/dev/pts/ptmx").0, 0o020_000);
    let made = e.on(OPEN, "/file", [0o101, 0o644]);
    close(&mut e, made);
    let (source, at, kind) = (e.put(0, "devpts"), e.put(1, "/file"), e.put(2, "devpts"));
    assert_eq!(e.call(MOUNT, [source, at, kind, 0, 0]), ENOTDIR);
    let at = e.put(1, "/none");
    assert_eq!(e.call(MOUNT, [source, at, kind, 0, 0]), ENOENT);
}

/// `st_dev` of the open file `fd`.
fn held_device(e: &mut Env, fd: i64) -> u64 {
    assert_eq!(e.call(FSTAT, [fd as u64, OUT, 0, 0, 0]), 0);
    e.m.read_u64(GuestAddr(OUT)).unwrap()
}
/// The owner and the group of `path`.
fn owner(e: &mut Env, path: &str) -> (u32, u32) {
    assert_eq!(e.stat(path), 0, "{path}");
    let word = |at| e.m.read_u64(GuestAddr(OUT + at)).unwrap();
    ((word(24) >> 32) as u32, word(32) as u32)
}

#[test]
fn a_file_open_in_a_new_devpts_is_on_its_device() {
    let mut e = Env::new();
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    let (its, machines) = (device(&mut e, "/a"), device(&mut e, "/dev/pts"));
    assert_ne!(its, machines);
    let a0 = master(&mut e, "/a/ptmx");
    let slave = e.on(OPEN, "/a/0", [RDWR_NOCTTY, 0]);
    let by_master = e.call(IOCTL, [a0 as u64, TIOCGPTPEER, RDWR_NOCTTY, 0, 0]);
    let directory = e.on(OPEN, "/a", [DIRECTORY, 0]);
    let path = e.on(OPEN, "/a/0", [O_PATH, 0]);
    for fd in [a0, slave, by_master, directory, path] {
        assert!(fd >= 0, "{fd}");
        assert_eq!(held_device(&mut e, fd), its, "{fd}");
    }
    // So too the slave a master of `/dev`'s kind of `ptmx` opens, which is
    // on no mount of the devpts.
    e.on(MKDIR, "/n", [0o755, 0]);
    let (source, at, kind) = (e.put(0, "none"), e.put(1, "/n"), e.put(2, "devtmpfs"));
    assert_eq!(e.call(MOUNT, [source, at, kind, 0, 0]), 0);
    assert_eq!(devpts(&mut e, "/n/pts", ""), 0);
    let beside = master(&mut e, "/n/ptmx");
    let found = e.call(IOCTL, [beside as u64, TIOCGPTPEER, RDWR_NOCTTY, 0, 0]);
    assert!(found >= 0, "{found}");
    let theirs = device(&mut e, "/n/pts");
    assert_ne!(theirs, its);
    assert_eq!(held_device(&mut e, found), theirs);
    // With another devpts on `pts` by now, the master finds none that is
    // its own (`ENODEV`, as Linux 7.4).
    assert_eq!(devpts(&mut e, "/n/pts", ""), 0);
    let lost = e.call(IOCTL, [beside as u64, TIOCGPTPEER, RDWR_NOCTTY, 0, 0]);
    assert_eq!(lost, ENODEV);
    // The slave keeps its devpts, and is on its device, with its master
    // closed and no mount of it left.
    close(&mut e, beside);
    let at = e.put(1, "/n/pts");
    assert_eq!(e.call(UMOUNT2, [at, 0, 0, 0, 0]), 0);
    assert_eq!(e.call(UMOUNT2, [at, MNT_DETACH, 0, 0, 0]), 0);
    assert_eq!(held_device(&mut e, found), theirs);
}

#[test]
fn a_new_devpts_keeps_its_device_and_shows_its_names_while_a_directory_of_it_is_open() {
    let mut e = Env::new();
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    let its = device(&mut e, "/a");
    let directory = e.on(OPEN, "/a", [DIRECTORY, 0]);
    let at = e.put(1, "/a");
    assert_eq!(e.call(UMOUNT2, [at, MNT_DETACH, 0, 0, 0]), 0);
    // No other file system takes its device meanwhile.
    for place in ["/b", "/c"] {
        assert_eq!(devpts(&mut e, place, ""), 0);
        assert_ne!(device(&mut e, place), its);
    }
    assert_eq!(held_device(&mut e, directory), its);
    assert!(e.call(GETDENTS64, [directory as u64, OUT, 0x1000, 0, 0]) > 0);
    // A walk from it finds the names of its own, `ptmx` and then a terminal.
    let by = |e: &mut Env, name: &str, flags: u64| {
        let name = e.put(2, name);
        e.call(OPENAT, [directory as u64, name, flags, 0, 0])
    };
    assert_eq!(by(&mut e, "0", O_PATH), ENOENT);
    let a0 = by(&mut e, "ptmx", RDWR_NOCTTY);
    assert!(a0 >= 0, "{a0}");
    // Also with another devpts mounted there by now.
    assert_eq!(devpts(&mut e, "/a", "ptmxmode=666"), 0);
    let other = [master(&mut e, "/a/ptmx"), master(&mut e, "/a/ptmx")];
    for (name, shown) in [("ptmx", "/ptmx"), ("0", "/0")] {
        let fd = by(&mut e, name, O_PATH);
        assert_eq!(link(&mut e, &format!("/proc/self/fd/{fd}")), shown);
        assert_eq!(held_device(&mut e, fd), its);
        close(&mut e, fd);
    }
    assert_eq!(by(&mut e, "1", O_PATH), ENOENT);
    assert_eq!(e.stat("/a/1"), 0);
    let through = format!("/proc/self/fd/{directory}/0");
    assert_eq!(e.stat(&through), 0);
    assert_eq!(link(&mut e, &format!("/proc/self/fd/{directory}")), "/");
    close(&mut e, a0);
    assert_eq!(by(&mut e, "0", O_PATH), ENOENT);
    for fd in other {
        close(&mut e, fd);
    }
}

/// Not compared with Linux: `kernel.pty.max` and `kernel.pty.reserve` are
/// as its documentation has them.
#[test]
fn the_pairs_of_every_devpts_count_together() {
    let mut e = Env::new();
    let limits = e.put(0, "");
    e.m.write(GuestAddr(limits), &[8192u64.to_le_bytes(); 2].concat())
        .unwrap();
    assert_eq!(e.call(PRLIMIT64, [0, 7, limits, 0, 0]), 0);
    // One mounted from another mount namespace leaves 1024 of the 4096.
    assert_eq!(e.call(UNSHARE, [CLONE_NEWNS, 0, 0, 0, 0]), 0);
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    for n in 0..3072 {
        let fd = e.on(OPEN, "/a/ptmx", [RDWR_NOCTTY, 0]);
        assert!(fd >= 0, "{n}: {fd}");
    }
    assert_eq!(e.on(OPEN, "/a/ptmx", [RDWR_NOCTTY, 0]), ENOSPC);
    // The machine's own takes them, and no more than all together.
    for n in 3072..4096 {
        let fd = e.on(OPEN, "/dev/ptmx", [RDWR_NOCTTY, 0]);
        assert!(fd >= 0, "{n}: {fd}");
    }
    assert_eq!(e.on(OPEN, "/dev/ptmx", [RDWR_NOCTTY, 0]), ENOSPC);
    // A pair that goes leaves room for one of any of them.
    close(&mut e, 3);
    let fd = e.on(OPEN, "/dev/ptmx", [RDWR_NOCTTY, 0]);
    assert!(fd >= 0, "{fd}");
}

/// The `source=x` row and the group of `ptmx` are compared with Linux 7.4
/// in the guest; a group with `ptmxmode=060` is not.
#[test]
fn the_ptmx_of_a_new_devpts_is_its_mounters() {
    let mut e = Env::new();
    e.on(MKDIR, "/a", [0o755, 0]);
    e.call(SETFSGID, [7, 0, 0, 0, 0]);
    assert_eq!(devpts(&mut e, "/a", "ptmxmode=060"), 0);
    e.call(SETFSGID, [0, 0, 0, 0, 0]);
    assert_eq!(owner(&mut e, "/a/ptmx"), (0, 7));
    assert_eq!(owner(&mut e, "/a"), (0, 0));
    // The source the call names is the one it has: another is a second.
    assert_eq!(devpts(&mut e, "/b", "source=x"), EINVAL);
}

/// Compared with Linux 7.4 in the guest, but for `fchdir`.
#[test]
fn a_walk_from_a_devpts_asks_to_search_its_root() {
    let mut e = Env::new();
    assert_eq!(devpts(&mut e, "/a", "ptmxmode=666"), 0);
    let a0 = master(&mut e, "/a/ptmx");
    assert_eq!(e.on(CHMOD, "/a", [0o700, 0]), 0);
    let directory = e.on(OPEN, "/a", [O_PATH, 0]);
    assert!(directory >= 0);
    assert_eq!(e.call(SETRESUID, [1000, 1000, 1000, 0, 0]), 0);
    for name in ["ptmx", "0", "./ptmx"] {
        let name = e.put(2, name);
        let fd = e.call(OPENAT, [directory as u64, name, O_PATH, 0, 0]);
        assert_eq!(fd, EACCES);
    }
    assert_eq!(e.call(FCHDIR, [directory as u64, 0, 0, 0, 0]), EACCES);
    let _ = a0;
}

/// Not compared with Linux: the guest leaves the machine's console alone.
#[test]
fn the_console_is_given_back_by_a_terminal_of_any_devpts() {
    let mut e = Env::new();
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    let a0 = master(&mut e, "/a/ptmx");
    let slave = e.on(OPEN, "/a/0", [RDWR_NOCTTY, 0]);
    assert_eq!(e.call(IOCTL, [slave as u64, TIOCCONS, 0, 0, 0]), 0);
    let own = master(&mut e, "/dev/ptmx");
    let name = format!("/dev/pts/{}", number(&mut e, own));
    let other = e.on(OPEN, &name, [RDWR_NOCTTY, 0]);
    assert_eq!(e.call(IOCTL, [other as u64, TIOCCONS, 0, 0, 0]), EBUSY);
    // Its master closed, the terminal hangs up and the console is free.
    close(&mut e, a0);
    assert_eq!(e.call(IOCTL, [other as u64, TIOCCONS, 0, 0, 0]), 0);
    // And the number the slave held is.
    close(&mut e, slave);
    let again = master(&mut e, "/a/ptmx");
    assert_eq!(number(&mut e, again), 0);
}

/// Writes `text` to the caller's own `/proc/self/<file>`.
fn map(e: &mut Env, file: &str, text: &str) {
    let fd = e.on(OPEN, &format!("/proc/self/{file}"), [1, 0]);
    assert!(fd >= 0, "{file}: {fd}");
    let at = e.put(5, text);
    let wrote = e.call(WRITE, [fd as u64, at, text.len() as u64, 0, 0]);
    assert_eq!(wrote, text.len() as i64, "{file}");
    close(e, fd);
}
/// A user namespace and a mount namespace of the caller's own, where it is
/// root.
fn own_namespaces(e: &mut Env) {
    let both = CLONE_NEWUSER | CLONE_NEWNS;
    assert_eq!(e.call(UNSHARE, [both, 0, 0, 0, 0]), 0);
    map(e, "uid_map", "0 0 1");
    map(e, "setgroups", "deny");
    map(e, "gid_map", "0 0 1");
}
/// Leaves the caller no capability.
fn drop_capabilities(e: &mut Env) {
    let header = e.put(4, "");
    let words: Vec<u8> = [0x2008_0522u32, 0]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    e.m.write(GuestAddr(header), &words).unwrap();
    e.m.write(GuestAddr(OUT), &[0; 24]).unwrap();
    assert_eq!(e.call(CAPSET, [header, OUT, 0, 0, 0]), 0);
}
fn remount(e: &mut Env, at: &str, data: &str) -> i64 {
    let (none, at, data) = (e.put(0, ""), e.put(1, at), e.put(3, data));
    e.call(MOUNT, [none, at, none, MS_REMOUNT, data])
}

/// What a user namespace does not let its root do with a devpts, as before
/// one could be mounted in it: mount one without a mount namespace of its
/// own or without CAP_SYS_ADMIN there, name an ID it does not map, or
/// remount or unmount one its parent mounted. The two `EPERM` of `mount`
/// come from the check of the mount namespace, which answers before that of
/// the caller's own user namespace for every caller here
/// ([`mount_of_a_devpts_asks_the_callers_own_user_namespace`] has a caller
/// that passes the first). Not compared with Linux here; the guest has the rows of a
/// user namespace with no mount namespace of its own, of IDs and of the
/// parent's devpts, where a runner lets it make a user namespace.
#[test]
fn a_user_namespace_is_refused_what_is_not_its_own() {
    // No mount namespace of its own.
    let mut e = Env::new();
    e.on(MKDIR, "/a", [0o755, 0]);
    assert_eq!(e.call(UNSHARE, [CLONE_NEWUSER, 0, 0, 0, 0]), 0);
    assert_eq!(devpts(&mut e, "/a", ""), EPERM);
    // No CAP_SYS_ADMIN in its own.
    let mut e = Env::new();
    e.on(MKDIR, "/a", [0o755, 0]);
    own_namespaces(&mut e);
    drop_capabilities(&mut e);
    assert_eq!(devpts(&mut e, "/a", ""), EPERM);
    // An ID the namespace does not map.
    let mut e = Env::new();
    e.on(MKDIR, "/a", [0o755, 0]);
    own_namespaces(&mut e);
    assert_eq!(devpts(&mut e, "/a", "uid=5"), EINVAL);
    assert_eq!(devpts(&mut e, "/a", "gid=5"), EINVAL);
    // One its parent mounted.
    let mut e = Env::new();
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    own_namespaces(&mut e);
    assert_eq!(remount(&mut e, "/a", "mode=600"), EPERM);
    let at = e.put(1, "/a");
    assert_eq!(e.call(UMOUNT2, [at, 0, 0, 0, 0]), EINVAL);
    assert_eq!(e.call(UMOUNT2, [at, MNT_DETACH, 0, 0, 0]), EINVAL);
}

/// `mount` of a devpts asks for `CAP_SYS_ADMIN` in the caller's own user
/// namespace, besides the one over its mount namespace: a caller that
/// entered, by `setns`, the mount namespace of a user namespace its user
/// made has the second by being that namespace's owner, and is refused once
/// it has no capability of its own. Not compared with Linux.
#[test]
fn mount_of_a_devpts_asks_the_callers_own_user_namespace() {
    let mut e = Env::new();
    e.on(MKDIR, "/a", [0o755, 0]);
    let pid = e.call(FORK, [0; 5]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let mut child = Env { k, t, m };
    own_namespaces(&mut child);
    let there = e.on(OPEN, &format!("/proc/{pid}/ns/mnt"), [0, 0]);
    assert!(there >= 0, "{there}");
    assert_eq!(e.call(SETNS, [there as u64, CLONE_NEWNS, 0, 0, 0]), 0);
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    let at = e.put(1, "/a");
    assert_eq!(e.call(UMOUNT2, [at, 0, 0, 0, 0]), 0);
    drop_capabilities(&mut e);
    assert_eq!(devpts(&mut e, "/a", ""), EPERM);
}

/// The root of a user namespace mounts a devpts in a mount namespace of its
/// own, and remounts and unmounts it.
#[test]
fn a_devpts_is_mounted_in_a_user_namespace_of_the_callers_own() {
    let mut e = Env::new();
    e.on(MKDIR, "/a", [0o755, 0]);
    own_namespaces(&mut e);
    assert_eq!(devpts(&mut e, "/a", "uid=0,mode=620"), 0);
    let a0 = master(&mut e, "/a/ptmx");
    assert_eq!(number(&mut e, a0), 0);
    assert_eq!(remount(&mut e, "/a", "mode=600"), 0);
    close(&mut e, a0);
    let at = e.put(1, "/a");
    assert_eq!(e.call(UMOUNT2, [at, 0, 0, 0, 0]), 0);
}

/// `fsopen` makes a devpts as `mount` does: its parameters are the options
/// of a `mount`, and `fsmount` gives its mount, which is one of its own.
/// No guest row compares `TIOCGPTPEER` before `move_mount`, `statmount` by a
/// descriptor, or `max=0` and `ptmxmode=666` given by `fsconfig`.
#[test]
fn fsopen_makes_a_devpts() {
    let mut e = Env::new();
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    e.on(MKDIR, "/b", [0o755, 0]);
    let kind = e.put(0, "devpts");
    let context = e.call(FSOPEN, [kind, 0, 0, 0, 0]);
    assert!(context >= 0, "{context}");
    let set = |e: &mut Env, key: &str, value: &str| {
        let (key, value) = (e.put(1, key), e.put(2, value));
        e.call(FSCONFIG, [context as u64, 1, key, value, 0])
    };
    assert_eq!(set(&mut e, "mode", "640"), 0);
    assert_eq!(set(&mut e, "ptmxmode", "666"), 0);
    assert_eq!(set(&mut e, "bogus", "1"), EINVAL);
    assert_eq!(set(&mut e, "max", "0"), EINVAL);
    assert_eq!(set(&mut e, "source", "named"), 0);
    assert_eq!(set(&mut e, "source", "again"), EINVAL);
    // Not before the superblock is made.
    assert_eq!(e.call(FSMOUNT, [context as u64, 0, 0, 0, 0]), EINVAL);
    assert_eq!(e.call(FSCONFIG, [context as u64, 6, 0, 0, 0]), 0);
    assert_eq!(set(&mut e, "mode", "600"), EBUSY);
    let mount = e.call(FSMOUNT, [context as u64, 0, 0, 0, 0]);
    assert!(mount >= 0, "{mount}");
    assert_eq!(e.call(FSMOUNT, [context as u64, 0, 0, 0, 0]), EBUSY);
    // Its `ptmx` opens before the mount has a place.
    let ptmx = e.put(1, "ptmx");
    let b0 = e.call(OPENAT, [mount as u64, ptmx, RDWR_NOCTTY, 0, 0]);
    assert!(b0 >= 0, "{b0}");
    let zero = e.put(4, "\0\0\0");
    assert_eq!(e.call(IOCTL, [b0 as u64, TIOCSPTLCK, zero, 0, 0]), 0);
    // Its terminal opens while the mount has no place.
    let early = e.call(IOCTL, [b0 as u64, TIOCGPTPEER, RDWR_NOCTTY, 0, 0]);
    assert!(early >= 0, "{early}");
    close(&mut e, early);
    // Its mount is none `statmount` finds by a descriptor until then.
    assert_eq!(described(&mut e, b0).0, ENOENT);
    let at_fdcwd = (-100i64) as u64;
    let (empty, to) = (e.put(1, ""), e.put(2, "/b"));
    assert_eq!(
        e.call(MOVE_MOUNT, [mount as u64, empty, at_fdcwd, to, 4]),
        0
    );
    let a0 = master(&mut e, "/a/ptmx");
    assert_eq!((number(&mut e, a0), number(&mut e, b0)), (0, 0));
    // A master opened before the mount had a place opens its terminal
    // where the mount is now.
    assert_eq!(peer(&mut e, b0), "/b/0");
    assert_eq!(described(&mut e, b0).0, 0);
    assert_ne!(device(&mut e, "/a/ptmx"), device(&mut e, "/b/ptmx"));
    assert_eq!(node(&mut e, "/b/ptmx").0 & 0o7777, 0o666);
    assert_eq!(node(&mut e, "/b/0").0 & 0o7777, 0o640);
    assert!(
        shown(&mut e, "/b").contains(" named "),
        "{}",
        shown(&mut e, "/b")
    );
    assert!(
        shown(&mut e, "/b").contains("mode=640"),
        "{}",
        shown(&mut e, "/b")
    );
}

/// A context is of the user namespace of the caller of `fsopen`: one who
/// has since left for a user namespace of its own makes nothing with it.
#[test]
fn a_context_is_of_the_user_namespace_it_was_opened_in() {
    let mut e = Env::new();
    let kind = e.put(0, "devpts");
    let context = e.call(FSOPEN, [kind, 0, 0, 0, 0]);
    assert!(context >= 0, "{context}");
    own_namespaces(&mut e);
    assert_eq!(e.call(FSCONFIG, [context as u64, 6, 0, 0, 0]), EPERM);
}

/// `FSCONFIG_CMD_CREATE` of a devpts asks for CAP_SYS_ADMIN itself: a
/// caller that had it for `fsopen` and has none since makes nothing. Not
/// compared with Linux.
#[test]
fn a_context_asks_for_the_capability_when_it_makes_a_devpts() {
    for own in [false, true] {
        let mut e = Env::new();
        if own {
            own_namespaces(&mut e);
        }
        let kind = e.put(0, "devpts");
        let context = e.call(FSOPEN, [kind, 0, 0, 0, 0]);
        assert!(context >= 0, "{context}");
        drop_capabilities(&mut e);
        let made = e.call(FSCONFIG, [context as u64, 6, 0, 0, 0]);
        assert_eq!(made, EPERM, "{own}");
    }
}

/// Not compared with Linux, which attaches such a mount too.
#[test]
fn a_mount_of_one_file_of_a_devpts_is_a_place_of_it() {
    let mut e = Env::new();
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    let made = e.on(OPEN, "/x", [0o101, 0o600]);
    assert!(made >= 0, "{made}");
    let from = e.put(0, "/a/ptmx");
    let at_fdcwd = (-100i64) as u64;
    let tree = e.call(OPEN_TREE, [at_fdcwd, from, 1, 0, 0]);
    assert!(tree >= 0, "{tree}");
    let (empty, to) = (e.put(1, ""), e.put(2, "/x"));
    assert_eq!(e.call(MOVE_MOUNT, [tree as u64, empty, at_fdcwd, to, 4]), 0);
    let x0 = master(&mut e, "/x");
    assert_eq!(number(&mut e, x0), 0);
    assert_eq!(e.stat("/a/0"), 0);
}

/// A device on a mount that is `nodev` opens for nobody: not by its name,
/// and not by the link of a descriptor that is open on it, while the mount
/// is there and once it is detached (the guest `kept-mount-flags`).
#[test]
fn a_device_on_a_nodev_mount_opens_by_no_link_of_a_descriptor() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/p", [0o755, 0]), 0);
    assert_eq!(e.bind("/dev/pts", "/p"), 0);
    let (none, at) = (e.put(0, ""), e.put(1, "/p"));
    // `MS_REMOUNT | MS_BIND | MS_NODEV`.
    assert_eq!(e.call(MOUNT, [none, at, none, 32 | 4096 | 4, 0]), 0);
    let held = e.on(OPEN, "/p/ptmx", [O_PATH, 0]);
    assert!(held >= 0, "{held}");
    assert_eq!(e.on(OPEN, "/p/ptmx", [RDWR_NOCTTY, 0]), EACCES);
    let link = format!("/proc/self/fd/{held}");
    assert_eq!(e.on(OPEN, &link, [RDWR_NOCTTY, 0]), EACCES);
    let at = e.put(1, "/p");
    assert_eq!(e.call(UMOUNT2, [at, MNT_DETACH, 0, 0, 0]), 0);
    assert_eq!(e.on(OPEN, &link, [RDWR_NOCTTY, 0]), EACCES);
}

/// What `statmount` by the descriptor `fd` (`STATMOUNT_BY_FD`) gives, and
/// the ID of the mount it describes.
fn described(e: &mut Env, fd: i64) -> (i64, u64) {
    // `struct mnt_id_req`: its size, the descriptor, `STATMOUNT_MNT_BASIC`.
    let words: Vec<u8> = [32u64 | (fd as u64) << 32, 0, 2, 0]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let request = e.put(4, "");
    e.m.write(GuestAddr(request), &words).unwrap();
    let r = e.call(457, [request, OUT, 4096, 1, 0]);
    (r, e.m.read_u64(GuestAddr(OUT + 40)).unwrap())
}

/// `statmount` by a descriptor (`STATMOUNT_BY_FD`) of a file or a directory
/// of a devpts `mount` or `fsopen` made describes the mount the file is on, and is
/// `ENOENT` once that mount is detached, where Linux 7.4 still describes it
/// (`limitations.md`). No guest row compares it.
#[test]
fn statmount_by_a_descriptor_of_a_new_devpts() {
    let mut e = Env::new();
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    let by = |e: &mut Env, path: &str, flags: u64| {
        let fd = e.on(OPEN, path, [flags, 0]);
        assert!(fd >= 0, "{path}: {fd}");
        (fd, described(e, fd))
    };
    let (_, machines) = by(&mut e, "/dev/pts/ptmx", O_PATH);
    assert_eq!(machines.0, 0);
    let (dir, own) = by(&mut e, "/a", DIRECTORY);
    assert_eq!(own.0, 0);
    assert_ne!(own.1, machines.1);
    assert_eq!(by(&mut e, "/a/ptmx", O_PATH).1, own);
    let linked = format!("/proc/self/fd/{dir}/ptmx");
    assert_eq!(by(&mut e, &linked, O_PATH).1, own);
    let at = e.put(1, "/a");
    assert_eq!(e.call(UMOUNT2, [at, MNT_DETACH, 0, 0, 0]), 0);
    assert_eq!(described(&mut e, dir).0, ENOENT);
    // The link of its directory still leads into it.
    assert!(e.on(OPEN, &linked, [O_PATH, 0]) >= 0);
}

/// A master opened through the link of a directory's descriptor. In the
/// machine's own devpts it is as it was before a devpts could be mounted
/// (its `umount2` is the emulator's answer, not compared with Linux);
/// in one `mount` made its slave opens where that devpts is mounted.
#[test]
fn a_master_opened_through_a_directory_link() {
    let mut e = Env::new();
    let own = e.on(OPEN, "/dev/pts", [DIRECTORY, 0]);
    let m = master(&mut e, &format!("/proc/self/fd/{own}/ptmx"));
    assert!(m >= 0, "{m}");
    let n = number(&mut e, m);
    assert_eq!(peer(&mut e, m), format!("/dev/pts/{n}"));
    let at = e.put(1, "/dev/pts");
    assert_eq!(e.call(UMOUNT2, [at, 0, 0, 0, 0]), EINVAL);
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    let dir = e.on(OPEN, "/a", [DIRECTORY, 0]);
    let m = master(&mut e, &format!("/proc/self/fd/{dir}/ptmx"));
    assert!(m >= 0, "{m}");
    assert_eq!(number(&mut e, m), 0);
    assert_eq!(peer(&mut e, m), "/a/0");
}

#[test]
fn what_all_devpts_share_goes_with_the_machine() {
    let mut e = Env::new();
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    let a0 = master(&mut e, "/a/ptmx");
    let slave = e.on(OPEN, "/a/0", [RDWR_NOCTTY, 0]);
    // As `TIOCCONS` leaves it when the master's close goes between its
    // look at the terminal and its note of the file: nothing takes the
    // console back from the slave.
    let file = Arc::clone(&e.k.files.descriptor(slave as u64).unwrap().file);
    assert_eq!(e.call(CLOSE, [a0 as u64, 0, 0, 0, 0]), 0);
    e.k.files.devpts.console_left_to(file);
    let shared = e.k.files.devpts.shared_by_all();
    assert!(shared.upgrade().is_some());
    drop(e);
    assert!(shared.upgrade().is_none());
}

/// A devpts has no name it does not have itself, nor one below such a name
/// (`d/g`), whatever else is mounted.
#[test]
fn a_devpts_has_no_names_but_its_own() {
    let mut e = Env::new();
    let at = e.put(1, "/a");
    for _ in 0..39 {
        assert_eq!(devpts(&mut e, "/a", ""), 0);
        assert_eq!(e.call(UMOUNT2, [at, 0, 0, 0, 0]), 0);
    }
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    let dir = e.on(OPEN, "/a", [DIRECTORY, 0]);
    let at_fdcwd = (-100i64) as u64;
    for _ in 0..60 {
        let from = e.put(0, "/tmp/m");
        let tree = e.call(OPEN_TREE, [at_fdcwd, from, 1, 0, 0]);
        assert!(tree >= 0, "{tree}");
    }
    for name in ["d/g", "f", "d"] {
        let found = e.on(OPEN, &format!("/proc/self/fd/{dir}/{name}"), [O_PATH, 0]);
        assert_eq!(found, ENOENT, "{name}");
    }
}

/// A file of the machine's own devpts opened through the link of a
/// directory's descriptor is on its device and reads as its name, as before
/// a devpts could be mounted
/// ([`a_file_opened_through_a_directory_link_in_a_new_devpts`] has one a
/// `mount` made). Not compared with Linux.
#[test]
fn a_file_of_the_machines_devpts_opened_through_a_directory_link() {
    let mut e = Env::new();
    let dir = e.on(OPEN, "/dev/pts", [DIRECTORY, 0]);
    let m = master(&mut e, "/dev/pts/ptmx");
    let n = number(&mut e, m);
    let on = device(&mut e, "/dev/pts/ptmx");
    for (name, flags) in [
        ("ptmx", O_PATH),
        (&n.to_string()[..], O_PATH),
        (".", DIRECTORY),
    ] {
        let fd = e.on(OPEN, &format!("/proc/self/fd/{dir}/{name}"), [flags, 0]);
        assert!(fd >= 0, "{name}: {fd}");
        assert_eq!(e.call(FSTAT, [fd as u64, OUT, 0, 0, 0]), 0);
        assert_eq!(e.m.read_u64(GuestAddr(OUT)).unwrap(), on, "{name}");
        let shown = link(&mut e, &format!("/proc/self/fd/{fd}"));
        let named = if name == "." {
            "/dev/pts".to_owned()
        } else {
            format!("/dev/pts/{name}")
        };
        assert_eq!(shown, named);
    }
    let at = e.put(1, "/dev/pts");
    assert_eq!(e.call(UMOUNT2, [at, 0, 0, 0, 0]), EINVAL);
}

/// A file opened through the link of a directory's descriptor
/// (`/proc/self/fd/N/name`) in a devpts `mount` or `fsopen` made is where an `openat`
/// from that descriptor finds it: on the devpts's own device, named by the
/// place the devpts is mounted at, and keeping that mount in use.
#[test]
fn a_file_opened_through_a_directory_link_in_a_new_devpts() {
    let mut e = Env::new();
    assert_eq!(devpts(&mut e, "/a", ""), 0);
    let dir = e.on(OPEN, "/a", [DIRECTORY, 0]);
    let (own, machines) = (device(&mut e, "/a/ptmx"), device(&mut e, "/dev/pts/ptmx"));
    assert_ne!(own, machines);
    let m = master(&mut e, &format!("/proc/self/fd/{dir}/ptmx"));
    assert!(m >= 0, "{m}");
    assert_eq!(number(&mut e, m), 0);
    assert_eq!(peer(&mut e, m), "/a/0");
    for (name, flags, named) in [
        ("ptmx", RDWR_NOCTTY, "/a/ptmx"),
        ("0", RDWR_NOCTTY, "/a/0"),
        (".", DIRECTORY, "/a"),
        ("ptmx", O_PATH, "/a/ptmx"),
        ("0", O_PATH, "/a/0"),
    ] {
        let fd = e.on(OPEN, &format!("/proc/self/fd/{dir}/{name}"), [flags, 0]);
        assert!(fd >= 0, "{name}: {fd}");
        assert_eq!(held_device(&mut e, fd), own, "{name} {flags:o}");
        let shown = link(&mut e, &format!("/proc/self/fd/{fd}"));
        assert_eq!(shown, named, "{name} {flags:o}");
        close(&mut e, fd);
    }
    // One such file alone keeps the mount in use.
    close(&mut e, m);
    let only = e.on(OPEN, &format!("/proc/self/fd/{dir}/ptmx"), [O_PATH, 0]);
    assert!(only >= 0, "{only}");
    close(&mut e, dir);
    let at = e.put(1, "/a");
    assert_eq!(e.call(UMOUNT2, [at, 0, 0, 0, 0]), EBUSY);
    close(&mut e, only);
    assert_eq!(e.call(UMOUNT2, [at, 0, 0, 0, 0]), 0);
}
