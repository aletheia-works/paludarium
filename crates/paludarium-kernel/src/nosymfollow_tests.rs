//! Mounts with `nosymfollow`: no walk follows a symbolic link that is on
//! one (`pick_link`'s `ELOOP`), whatever the link leads to.
#![allow(clippy::unwrap_used, clippy::panic)]
use super::*;
use paludarium_mmu::{MappingKind, Prot};
use paludarium_types::GuestAddr;

const DATA: u64 = 0x60_0000;
const SIZE: u64 = 0x1_0000;
const FDCWD: u64 = -100_i64 as u64;

const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const STAT: u64 = 4;
const LSTAT: u64 = 6;
const ACCESS: u64 = 21;
const SOCKET: u64 = 41;
const CONNECT: u64 = 42;
const BIND: u64 = 49;
const CHDIR: u64 = 80;
const RENAME: u64 = 82;
const MKDIR: u64 = 83;
const UNLINK: u64 = 87;
const SYMLINK: u64 = 88;
const READLINK: u64 = 89;
const STATFS: u64 = 137;
const CHROOT: u64 = 161;
const MOUNT: u64 = 165;
const OPENAT: u64 = 257;
const NEWFSTATAT: u64 = 262;
const LINKAT: u64 = 265;
const READLINKAT: u64 = 267;
const UTIMENSAT: u64 = 280;
const STATX: u64 = 332;
/// `AT_SYMLINK_NOFOLLOW`.
const NOFOLLOW: u64 = 0x100;
const UNSHARE: u64 = 272;
const FSOPEN: u64 = 430;
const FSCONFIG: u64 = 431;
const FSMOUNT: u64 = 432;
const MOVE_MOUNT: u64 = 429;
const OPENAT2: u64 = 437;
const MOUNT_SETATTR: u64 = 442;

const MS_REMOUNT: u64 = 32;
const NOSYMFOLLOW: u64 = 256;
const MS_BIND: u64 = 4096;
const ATTR_NOSYMFOLLOW: u64 = 0x0020_0000;
const AT_RECURSIVE: u64 = 0x8000;

const O_PATH_NOFOLLOW: u64 = 0o10_400_000;
const O_NOFOLLOW: u64 = 0o400_000;

const ENOENT: i64 = -2;
const EEXIST: i64 = -17;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EINVAL: i64 = -22;
const ELOOP: i64 = -40;

pub(super) struct Env {
    pub(super) k: Box<Kernel>,
    pub(super) t: Thread,
    pub(super) m: Arc<AddressSpace>,
}

impl Env {
    /// `/tmp/m`, a tmpfs with a file `f`, a directory `d` with `g`, the
    /// links `l` to `f`, `ld` to `d`, `none` to a name that is not there
    /// and `proc` to `/proc/self`, and a tmpfs on `in` with a link of its
    /// own; `/tmp/out` leads to `/tmp/m/f`.
    pub(super) fn new() -> Self {
        let mut e = Self::bare();
        assert_eq!(e.on(MKDIR, "/tmp/m", [0o755, 0]), 0);
        assert_eq!(e.mount("/tmp/m", 0), 0);
        e.make("/tmp/m/f");
        assert_eq!(e.on(MKDIR, "/tmp/m/d", [0o755, 0]), 0);
        e.make("/tmp/m/d/g");
        for (target, at) in [
            ("f", "/tmp/m/l"),
            ("d", "/tmp/m/ld"),
            ("missing", "/tmp/m/none"),
            ("/proc/self", "/tmp/m/proc"),
            ("/tmp/m/f", "/tmp/out"),
        ] {
            assert_eq!(e.two(SYMLINK, target, at), 0);
        }
        assert_eq!(e.on(MKDIR, "/tmp/m/in", [0o755, 0]), 0);
        assert_eq!(e.mount("/tmp/m/in", 0), 0);
        e.make("/tmp/m/in/f");
        assert_eq!(e.two(SYMLINK, "f", "/tmp/m/in/l"), 0);
        e
    }
    /// A machine as it starts, with no mount made since.
    pub(super) fn bare() -> Self {
        let k = Box::new(Kernel::new(Arc::new(
            paludarium_host::testing::RecordingHost::new(),
        )));
        k.enter_thread(1);
        let t = Thread::new(
            1,
            CpuState::new(GuestAddr(0x40_0000), GuestAddr(DATA + SIZE)),
        );
        let m = Arc::new(AddressSpace::new());
        m.map_shared(
            Some(GuestAddr(DATA)),
            SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        Self { k, t, m }
    }
    /// The same, with `/tmp/m` remounted `nosymfollow` (`MS_BIND` too).
    pub(super) fn flagged() -> Self {
        let mut e = Self::new();
        assert_eq!(e.mount("/tmp/m", MS_REMOUNT | MS_BIND | NOSYMFOLLOW), 0);
        e
    }
    /// A call's result, or `-errno`.
    pub(super) fn call(&mut self, n: u64, a: [u64; 5]) -> i64 {
        self.call6(n, [a[0], a[1], a[2], a[3], a[4], 0])
    }
    pub(super) fn call6(&mut self, n: u64, a: [u64; 6]) -> i64 {
        let t = &mut self.t;
        t.cpu.gpr[reg::RAX] = n;
        t.cpu.gpr[reg::RDI] = a[0];
        t.cpu.gpr[reg::RSI] = a[1];
        t.cpu.gpr[reg::RDX] = a[2];
        t.cpu.gpr[reg::R10] = a[3];
        t.cpu.gpr[reg::R8] = a[4];
        t.cpu.gpr[reg::R9] = a[5];
        self.k
            .handle(t, &self.m, ExitReason::Syscall { rip: t.cpu.rip });
        t.cpu.gpr[reg::RAX] as i64
    }
    /// `text` at `slot`, 0 after it.
    pub(super) fn put(&self, slot: u64, text: &str) -> u64 {
        let at = DATA + slot * 0x100;
        self.m
            .write(GuestAddr(at), &[text.as_bytes(), &[0]].concat())
            .unwrap();
        at
    }
    /// Call `n` of `path`, then `rest`.
    pub(super) fn on(&mut self, n: u64, path: &str, rest: [u64; 2]) -> i64 {
        let path = self.put(0, path);
        self.call(n, [path, rest[0], rest[1], 0, 0])
    }
    pub(super) fn two(&mut self, n: u64, a: &str, b: &str) -> i64 {
        let (a, b) = (self.put(0, a), self.put(1, b));
        self.call(n, [a, b, 0, 0, 0])
    }
    pub(super) fn open(&mut self, path: &str, flags: u64) -> i64 {
        let fd = self.on(OPEN, path, [flags, 0o644]);
        if fd >= 0 {
            self.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
            return 0;
        }
        fd
    }
    pub(super) fn make(&mut self, path: &str) {
        assert_eq!(self.open(path, 0o101), 0, "{path}");
    }
    pub(super) fn stat(&mut self, path: &str) -> i64 {
        self.on(STAT, path, [DATA + 0x4000, 0])
    }
    pub(super) fn mount(&mut self, at: &str, flags: u64) -> i64 {
        let (none, at, kind) = (self.put(0, "none"), self.put(1, at), self.put(2, "tmpfs"));
        self.call(MOUNT, [none, at, kind, flags, 0])
    }
    pub(super) fn bind(&mut self, from: &str, at: &str) -> i64 {
        let (from, at) = (self.put(0, from), self.put(1, at));
        self.call(MOUNT, [from, at, 0, MS_BIND, 0])
    }
    pub(super) fn setattr(&mut self, at: &str, flags: u64, set: u64, clear: u64) -> i64 {
        let at = self.put(0, at);
        for (i, word) in [set, clear, 0, 0].into_iter().enumerate() {
            let place = GuestAddr(DATA + 0x5000 + i as u64 * 8);
            self.m.write(place, &word.to_le_bytes()).unwrap();
        }
        self.call(MOUNT_SETATTR, [FDCWD, at, flags, DATA + 0x5000, 32])
    }
    pub(super) fn openat2(&mut self, path: &str, flags: u64, resolve: u64) -> i64 {
        let path = self.put(0, path);
        for (i, word) in [flags, 0, resolve].into_iter().enumerate() {
            let place = GuestAddr(DATA + 0x5000 + i as u64 * 8);
            self.m.write(place, &word.to_le_bytes()).unwrap();
        }
        let fd = self.call(OPENAT2, [FDCWD, path, DATA + 0x5000, 24, 0]);
        fd.min(0)
    }
    /// `bind` or `connect` of a new datagram socket to `path`.
    pub(super) fn socket(&mut self, n: u64, path: &str) -> i64 {
        let fd = self.call(SOCKET, [1, 2, 0, 0, 0]);
        assert!(fd >= 0);
        let mut address = vec![1, 0];
        address.extend_from_slice(path.as_bytes());
        address.push(0);
        self.m.write(GuestAddr(DATA + 0x5000), &address).unwrap();
        self.call(n, [fd as u64, DATA + 0x5000, address.len() as u64, 0, 0])
    }
}

/// The link's own mount decides, not the mount it leads to nor one the walk
/// passes, for a link on the way and for the last one alike.
#[test]
fn a_link_on_a_nosymfollow_mount_is_not_followed() {
    let mut e = Env::flagged();
    for path in [
        "/tmp/m/l",
        "/tmp/m/ld",
        "/tmp/m/ld/",
        "/tmp/m/ld/g",
        "/tmp/m/ld/..",
        "/tmp/m/ld/../f",
        "/tmp/m/none",
        "/tmp/m/proc",
        "/tmp/m/proc/stat",
    ] {
        assert_eq!(e.stat(path), ELOOP, "stat {path}");
        assert_eq!(e.open(path, 0), ELOOP, "open {path}");
    }
    for path in [
        "/tmp/m/f",
        "/tmp/m/d/../f",
        "/tmp/out",
        "/tmp/m/in/l",
        "/tmp/m/d/g",
    ] {
        assert_eq!(e.stat(path), 0, "stat {path}");
        assert_eq!(e.open(path, 0), 0, "open {path}");
    }
    assert_eq!(e.open("/tmp/m/none", 0o101), ELOOP);
    assert_eq!(e.open("/tmp/m/l", 0o301), EEXIST);
    for path in ["/tmp/m/ld", "/tmp/m/ld/."] {
        assert_eq!(e.on(CHDIR, path, [0, 0]), ELOOP, "chdir {path}");
        assert_eq!(e.on(CHROOT, path, [0, 0]), ELOOP, "chroot {path}");
    }
    // From a working directory on it as well.
    assert_eq!(e.on(CHDIR, "/tmp/m", [0, 0]), 0);
    assert_eq!(e.stat("l"), ELOOP);
    assert_eq!(e.stat("ld/g"), ELOOP);
    assert_eq!(e.stat("f"), 0);
}

/// What does not follow the link still finds it.
#[test]
fn a_link_on_a_nosymfollow_mount_itself_is_found() {
    let mut e = Env::flagged();
    let out = DATA + 0x4000;
    assert_eq!(e.on(LSTAT, "/tmp/m/l", [out, 0]), 0);
    assert_eq!(e.on(LSTAT, "/tmp/m/ld/", [out, 0]), ELOOP);
    assert_eq!(e.on(LSTAT, "/tmp/m/ld/g", [out, 0]), ELOOP);
    assert_eq!(e.on(READLINK, "/tmp/m/l", [out, 64]), 1);
    assert_eq!(e.open("/tmp/m/l", O_PATH_NOFOLLOW), 0);
    assert_eq!(e.open("/tmp/m/l", O_NOFOLLOW), ELOOP);
    assert_eq!(e.two(RENAME, "/tmp/m/l", "/tmp/m/l2"), 0);
    assert_eq!(e.on(UNLINK, "/tmp/m/l2", [0, 0]), 0);
    assert_eq!(e.two(SYMLINK, "f", "/tmp/m/l"), 0);
    assert_eq!(e.two(SYMLINK, "f", "/tmp/m/l"), EEXIST);
    assert_eq!(e.on(MKDIR, "/tmp/m/ld", [0o755, 0]), EEXIST);
    assert_eq!(e.on(MKDIR, "/tmp/m/ld/new", [0o755, 0]), ELOOP);
    assert_eq!(e.on(UNLINK, "/tmp/m/ld/", [0, 0]), ENOTDIR);
    assert_eq!(e.on(UNLINK, "/tmp/m/ld/g", [0, 0]), ELOOP);
    // A hard link to it, and through it.
    let (old, new) = (e.put(0, "/tmp/m/l"), e.put(1, "/tmp/m/hard"));
    assert_eq!(e.call(LINKAT, [FDCWD, old, FDCWD, new, 0x400]), ELOOP);
    assert_eq!(e.call(LINKAT, [FDCWD, old, FDCWD, new, 0]), 0);
}

#[test]
fn openat2_and_sockets_on_a_nosymfollow_mount() {
    const NO_MAGICLINKS: u64 = 2;
    const NO_SYMLINKS: u64 = 4;
    const BENEATH: u64 = 8;
    const IN_ROOT: u64 = 16;
    let mut e = Env::flagged();
    for resolve in [0, NO_MAGICLINKS, NO_SYMLINKS, IN_ROOT] {
        assert_eq!(e.openat2("/tmp/m/l", 0, resolve), ELOOP, "{resolve}");
        assert_eq!(e.openat2("/tmp/m/ld/g", 0, resolve), ELOOP, "{resolve}");
        assert_eq!(e.openat2("/tmp/m/f", 0, resolve), 0, "{resolve}");
        let path = O_PATH_NOFOLLOW;
        assert_eq!(e.openat2("/tmp/m/l", path, resolve), 0, "{resolve}");
    }
    // The absolute link is not read, so it does not leave (`EXDEV`).
    assert_eq!(e.on(CHDIR, "/tmp/m", [0, 0]), 0);
    assert_eq!(e.openat2("proc", 0, BENEATH), ELOOP);
    assert_eq!(e.openat2("f", 0, BENEATH), 0);

    assert_eq!(e.socket(BIND, "/tmp/m/s"), 0);
    assert_eq!(e.two(SYMLINK, "s", "/tmp/m/ls"), 0);
    assert_eq!(e.socket(CONNECT, "/tmp/m/s"), 0);
    assert_eq!(e.socket(CONNECT, "/tmp/m/ls"), ELOOP);
    assert_eq!(e.socket(BIND, "/tmp/m/ls"), -98);
}

/// A magic link is on `/proc`'s mount, so it is followed, and reaches a
/// file opened before the flag. A directory opened through a link then is
/// still where its descriptor leads.
#[test]
fn magic_links_to_a_nosymfollow_mount_are_followed() {
    let mut e = Env::new();
    let fd = e.on(OPEN, "/tmp/m/ld/g", [0, 0]);
    assert!(fd >= 0);
    let dir = e.on(OPEN, "/tmp/m/ld", [0, 0]);
    assert!(dir >= 0);
    assert_eq!(e.mount("/tmp/m", MS_REMOUNT | MS_BIND | NOSYMFOLLOW), 0);
    assert_eq!(e.stat("/tmp/m/ld/g"), ELOOP);
    assert_eq!(e.open(&format!("/proc/self/fd/{fd}"), 0), 0);
    assert_eq!(e.open(&format!("/proc/self/fd/{dir}/g"), 0), 0);
    let (g, out) = (e.put(0, "g"), DATA + 0x4000);
    assert_eq!(e.call(OPENAT, [dir as u64, g, 0, 0, 0]), dir + 1);
    assert_eq!(e.call(NEWFSTATAT, [dir as u64, g, out, 0, 0]), 0);
    // Its name is where the walk ended.
    let name = format!("/proc/self/fd/{fd}");
    assert_eq!(e.on(READLINK, &name, [out, 64]), 10);
    let mut text = [0; 10];
    e.m.read(GuestAddr(out), &mut text).unwrap();
    assert_eq!(&text, b"/tmp/m/d/g");
}

#[test]
fn every_way_to_set_nosymfollow() {
    let shown = |e: &mut Env, at: &str| {
        let out = DATA + 0x4000;
        assert_eq!(e.on(STATFS, at, [out, 0]), 0);
        let mut flags = [0; 8];
        e.m.read(GuestAddr(out + 80), &mut flags).unwrap();
        u64::from_le_bytes(flags) & 0x2000 != 0
    };
    let mut e = Env::new();
    assert_eq!(e.stat("/tmp/m/l"), 0);
    assert!(!shown(&mut e, "/tmp/m"));
    // A superblock's remount sets it, and one without it clears it.
    assert_eq!(e.mount("/tmp/m", MS_REMOUNT | NOSYMFOLLOW), 0);
    assert_eq!(e.stat("/tmp/m/l"), ELOOP);
    assert!(shown(&mut e, "/tmp/m"));
    assert_eq!(e.mount("/tmp/m", MS_REMOUNT), 0);
    assert_eq!(e.stat("/tmp/m/l"), 0);
    // mount_setattr, alone and of the mounts below.
    assert_eq!(e.setattr("/tmp/m", 0, ATTR_NOSYMFOLLOW, 0), 0);
    assert_eq!(e.stat("/tmp/m/l"), ELOOP);
    assert_eq!(e.stat("/tmp/m/in/l"), 0);
    assert_eq!(e.setattr("/tmp/m", AT_RECURSIVE, ATTR_NOSYMFOLLOW, 0), 0);
    assert_eq!(e.stat("/tmp/m/in/l"), ELOOP);
    // A bind mount takes the flags of the mount it copies, and is
    // remounted apart from it.
    assert_eq!(e.on(MKDIR, "/tmp/b", [0o755, 0]), 0);
    assert_eq!(e.bind("/tmp/m/d", "/tmp/b"), 0);
    assert!(shown(&mut e, "/tmp/b"));
    assert_eq!(e.two(SYMLINK, "g", "/tmp/b/lg"), 0);
    assert_eq!(e.stat("/tmp/b/lg"), ELOOP);
    assert_eq!(e.mount("/tmp/b", MS_REMOUNT | MS_BIND), 0);
    assert_eq!(e.stat("/tmp/b/lg"), 0);
    assert_eq!(e.stat("/tmp/m/d/lg"), ELOOP);
    // A copy of the namespace keeps it. It is no locked flag, so a less
    // privileged namespace may clear it.
    assert_eq!(e.call(UNSHARE, [0x1002_0000, 0, 0, 0, 0]), 0);
    assert_eq!(e.stat("/tmp/m/l"), ELOOP);
    assert_eq!(e.setattr("/tmp/m", 0, 0, ATTR_NOSYMFOLLOW), 0);
    assert_eq!(e.stat("/tmp/m/l"), 0);
}

#[test]
fn new_mounts_and_the_root_take_nosymfollow() {
    let mut e = Env::new();
    // mount and fsmount of a new tmpfs.
    assert_eq!(e.on(MKDIR, "/tmp/n", [0o755, 0]), 0);
    assert_eq!(e.mount("/tmp/n", NOSYMFOLLOW), 0);
    assert_eq!(e.two(SYMLINK, "/tmp/m/f", "/tmp/n/l"), 0);
    assert_eq!(e.stat("/tmp/n/l"), ELOOP);
    let kind = e.put(0, "tmpfs");
    let context = e.call(FSOPEN, [kind, 0, 0, 0, 0]) as u64;
    assert_eq!(e.call(FSCONFIG, [context, 6, 0, 0, 0]), 0);
    let made = e.call(FSMOUNT, [context, 0, ATTR_NOSYMFOLLOW, 0, 0]);
    assert!(made >= 0, "{made}");
    let (empty, at) = (e.put(0, ""), e.put(1, "/tmp/n"));
    assert_eq!(e.call(MOVE_MOUNT, [made as u64, empty, FDCWD, at, 4]), 0);
    assert_eq!(e.two(SYMLINK, "/tmp/m/f", "/tmp/n/l"), 0);
    assert_eq!(e.stat("/tmp/n/l"), ELOOP);
    // A tree with the kernel's own files takes it too.
    assert_eq!(e.setattr("/", AT_RECURSIVE, ATTR_NOSYMFOLLOW, 0), 0);
    assert_eq!(e.stat("/tmp/out"), ELOOP);
    assert_eq!(e.stat("/proc/self"), ELOOP);
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    assert_eq!(e.bind("/proc", "/tmp/p"), 0);
    let flags = MS_REMOUNT | MS_BIND | NOSYMFOLLOW;
    assert_eq!(e.mount("/tmp/p", flags), 0);
    assert_eq!(e.stat("/tmp/p/self"), ELOOP);
    assert_eq!(e.stat("/proc/self"), 0);
    assert_eq!(e.mount("/tmp/m/d", flags), EINVAL);
    // The root from start-up, where every call went straight through.
    let mut e = Env::new();
    assert_eq!(e.mount("/", flags), 0);
    assert_eq!(e.stat("/tmp/out"), ELOOP);
    assert_eq!(e.open("/tmp/out", 0), ELOOP);
    assert_eq!(e.stat("/tmp/m/l"), 0);
    assert_eq!(e.stat("/tmp/missing"), ENOENT);
}

/// Linux mounts the files the kernel makes `nosymfollow` too, and a walk
/// follows none of their links there, the magic links of `/proc` as well:
/// its own `/proc` and `/dev` remounted, a bind mount of them, a new proc
/// file system, and a link elsewhere that leads there.
#[test]
fn links_the_kernel_makes_on_a_nosymfollow_mount() {
    let flags = MS_REMOUNT | MS_BIND | NOSYMFOLLOW;
    let out = DATA + 0x4000;
    let mut e = Env::new();
    let fd = e.on(OPEN, "/tmp/m/f", [0, 0]);
    assert!(fd >= 0);
    assert_eq!(e.mount("/proc", flags), 0);
    let descriptor = format!("/proc/self/fd/{fd}");
    // A link itself is found, and one on the way is not followed.
    for (path, itself) in [
        ("/proc/self", 0),
        ("/proc/self/status", ELOOP),
        ("/proc/thread-self/stat", ELOOP),
        ("/proc/self/exe", ELOOP),
        ("/proc/self/cwd", ELOOP),
        ("/proc/self/cwd/.", ELOOP),
        // `..` comes after the link before it is followed.
        ("/proc/self/../self", ELOOP),
        ("/proc/self/cwd/..", ELOOP),
        ("/proc/1/root/..", ELOOP),
        (&descriptor, ELOOP),
        ("/proc/self/root/tmp", ELOOP),
        ("/proc/1/root", 0),
        ("/proc/mounts", 0),
        ("/proc/net", 0),
        ("/tmp/m/proc", 0),
    ] {
        assert_eq!(e.stat(path), ELOOP, "stat {path}");
        assert_eq!(e.open(path, 0), ELOOP, "open {path}");
        assert_eq!(e.on(ACCESS, path, [0, 0]), ELOOP, "access {path}");
        assert_eq!(e.on(CHDIR, path, [0, 0]), ELOOP, "chdir {path}");
        assert_eq!(e.on(LSTAT, path, [out, 0]), itself, "lstat {path}");
        assert_eq!(e.open(path, O_PATH_NOFOLLOW), itself, "O_PATH {path}");
        let read = e.on(READLINK, path, [out, 64]);
        assert_eq!(read.min(0), itself, "readlink {path}");
    }
    assert_eq!(e.stat("/proc/1/status"), 0);
    // The other calls that follow the last link.
    for (name, n, rest) in [
        ("truncate", 76, [0, 0]),
        ("chmod", 90, [0o755, 0]),
        ("chown", 92, [0, 0]),
        ("statfs", 137, [out, 0]),
        ("chroot", 161, [0, 0]),
        ("listxattr", 194, [out, 64]),
        ("utimes", 235, [0, 0]),
    ] {
        for path in ["/proc/self", "/proc/self/status"] {
            assert_eq!(e.on(n, path, rest), ELOOP, "{name} {path}");
        }
    }
    // The calls that take a directory and flags: the last link is
    // followed without `AT_SYMLINK_NOFOLLOW`, and found itself with it.
    for (path, itself) in [("/proc/self", 0), ("/proc/self/status", ELOOP)] {
        let at = e.put(0, path);
        assert_eq!(
            e.call(STATX, [FDCWD, at, 0, 0x7ff, out]),
            ELOOP,
            "statx {path}"
        );
        assert_eq!(
            e.call(STATX, [FDCWD, at, NOFOLLOW, 0x7ff, out]),
            itself,
            "statx {path}"
        );
        assert_eq!(
            e.call(UTIMENSAT, [FDCWD, at, 0, 0, 0]),
            ELOOP,
            "utimensat {path}"
        );
        let read = e.call(READLINKAT, [FDCWD, at, out, 64, 0]);
        assert_eq!(read.min(0), itself, "readlinkat {path}");
    }
    // A name made, removed or renamed through such a link is not reached.
    assert_eq!(e.on(MKDIR, "/proc/self/cwd/tmp/n", [0o755, 0]), ELOOP);
    assert_eq!(e.on(UNLINK, "/proc/self/cwd/tmp/m/f", [0, 0]), ELOOP);
    let (from, to) = (e.put(0, "/proc/self/cwd/tmp/m/f"), e.put(1, "/tmp/m/g"));
    assert_eq!(e.call(RENAME, [from, to, 0, 0, 0]), ELOOP);
    assert_eq!(e.on(STAT, "/tmp/m/f", [out, 0]), 0);
    assert_eq!(e.mount("/proc", MS_REMOUNT | MS_BIND), 0);
    assert_eq!(e.stat("/proc/self"), 0);

    // Its own `/dev`: a device is reached, and a link there is not followed.
    assert_eq!(e.mount("/dev", flags), 0);
    for (path, stat, itself) in [
        ("/dev/null", 0, 0),
        ("/dev/stdin", ELOOP, 0),
        ("/dev/fd", ELOOP, 0),
        ("/dev/fd/", ELOOP, ELOOP),
        ("/dev/fd/1", ELOOP, ELOOP),
    ] {
        assert_eq!(e.stat(path), stat, "stat {path}");
        assert_eq!(e.on(LSTAT, path, [out, 0]), itself, "lstat {path}");
    }

    // A bind mount of `/proc` set apart, and a new proc file system.
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    assert_eq!(e.bind("/proc", "/tmp/p"), 0);
    assert_eq!(e.setattr("/tmp/p", 0, ATTR_NOSYMFOLLOW, 0), 0);
    assert_eq!(e.stat("/tmp/p/self"), ELOOP);
    assert_eq!(e.on(LSTAT, "/tmp/p/self", [out, 0]), 0);
    assert_eq!(e.stat("/proc/self/status"), 0);
    assert_eq!(e.on(MKDIR, "/tmp/q", [0o755, 0]), 0);
    let (none, at, kind) = (e.put(0, "none"), e.put(1, "/tmp/q"), e.put(2, "proc"));
    assert_eq!(e.call(MOUNT, [none, at, kind, NOSYMFOLLOW, 0]), 0);
    assert_eq!(e.stat("/tmp/q/self"), ELOOP);
    assert_eq!(e.stat("/tmp/q/self/status"), ELOOP);
    assert_eq!(e.on(LSTAT, "/tmp/q/self", [out, 0]), 0);
    assert_eq!(e.stat("/tmp/q/1/status"), 0);
    // A new devtmpfs.
    assert_eq!(e.on(MKDIR, "/tmp/d", [0o755, 0]), 0);
    let (none, at, kind) = (e.put(0, "none"), e.put(1, "/tmp/d"), e.put(2, "devtmpfs"));
    assert_eq!(e.call(MOUNT, [none, at, kind, NOSYMFOLLOW, 0]), 0);
    assert_eq!(e.stat("/tmp/d/null"), 0);
    assert_eq!(e.stat("/tmp/d/stdin"), ELOOP);
    assert_eq!(e.on(LSTAT, "/tmp/d/stdin", [out, 0]), 0);
    assert_eq!(e.stat("/tmp/d/fd/1"), ELOOP);
}

/// A trailing slash decides for a name to make before a link there is
/// followed, with the flag or without it: no file is made (`EISDIR`,
/// `open_last_lookups`), and a directory finds the link (`EEXIST`,
/// `filename_create`).
#[test]
fn a_trailing_slash_on_a_name_to_make_comes_before_the_link() {
    let mut e = Env::new();
    for flags in [0, NOSYMFOLLOW] {
        assert_eq!(e.mount("/tmp/m", MS_REMOUNT | MS_BIND | flags), 0);
        for name in ["/tmp/m/ld/", "/tmp/m/none/", "/tmp/m/new/", "/tmp/m/d/"] {
            for create in [0o100, 0o102, 0o300] {
                assert_eq!(e.open(name, create), EISDIR, "{name} {create:o} {flags}");
            }
        }
        assert_eq!(e.open("/tmp/m/gone/new/", 0o100), ENOENT);
        assert_eq!(e.on(MKDIR, "/tmp/m/ld/", [0o755, 0]), EEXIST);
        assert_eq!(e.on(MKDIR, "/tmp/m/none//", [0o755, 0]), EEXIST);
        // Without `O_CREAT` the link is followed.
        assert_eq!(e.open("/tmp/m/ld/", 0), if flags == 0 { 0 } else { ELOOP });
    }
    assert_eq!(e.stat("/tmp/m/new"), ENOENT);
    assert_eq!(e.on(MKDIR, "/tmp/m/new//", [0o755, 0]), 0);
    assert_eq!(e.stat("/tmp/m/new"), 0);
}
