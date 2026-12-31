//! Mounts of type devpts: each is a devpts of its own, with its own
//! terminals and numbers. The expected results are Linux 7.4's, which the
//! `devpts_instances` differential test compares too.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const DATA: u64 = 0x60_0000;
const OUT: u64 = DATA + 0x4000;
const READ: u64 = 0;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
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

const ENOENT: i64 = -2;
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
    assert_eq!(peer(&mut e, b0), "/0");
    // A new one there is another: the old one's terminal is not in it.
    assert_eq!(devpts(&mut e, "/b", ""), 0);
    assert_eq!(e.stat("/b/0"), ENOENT);
    let new = master(&mut e, "/b/ptmx");
    assert_eq!(number(&mut e, new), 0);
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
