//! The requests of a namespace file ([`crate::nsfs`]) through `ioctl`, one
//! thread going into the namespaces it makes.
#![allow(clippy::unwrap_used, clippy::panic)]
use super::*;
use paludarium_mmu::{MappingKind, Prot};
use paludarium_types::GuestAddr;

const DATA: u64 = 0x60_0000;
const SIZE: u64 = 0x1_0000;
/// Where a request's argument is.
const ARG: u64 = DATA + 0x1000;

const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const FSTAT: u64 = 5;
const IOCTL: u64 = 16;
const FCNTL: u64 = 72;
const SETRESUID: u64 = 117;
const MOUNT: u64 = 165;
const UNSHARE: u64 = 272;
const PRLIMIT: u64 = 302;
const SETNS: u64 = 308;

const NEWNS: u64 = 0x2_0000;
const NEWUSER: u64 = 0x1000_0000;
const NEWPID: u64 = 0x2000_0000;

const USERNS: u64 = 0xb701;
const PARENT: u64 = 0xb702;
const NSTYPE: u64 = 0xb703;
const OWNER_UID: u64 = 0xb704;
const MNTNS_ID: u64 = 0x8008_b705;
const INFO: u64 = 0x8010_b70a;
const NEXT: u64 = 0x8010_b70b;
const PREV: u64 = 0x8010_b70c;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EMFILE: i64 = -24;
const ENOTTY: i64 = -25;

struct Env {
    k: Box<Kernel>,
    t: Thread,
    m: Arc<AddressSpace>,
}

impl Env {
    fn new() -> Self {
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
    /// A call's result, or `-errno`.
    fn call(&mut self, n: u64, a: [u64; 4]) -> i64 {
        let t = &mut self.t;
        t.cpu.gpr[reg::RAX] = n;
        t.cpu.gpr[reg::RDI] = a[0];
        t.cpu.gpr[reg::RSI] = a[1];
        t.cpu.gpr[reg::RDX] = a[2];
        t.cpu.gpr[reg::R10] = a[3];
        t.cpu.gpr[reg::R8] = 0;
        t.cpu.gpr[reg::R9] = 0;
        self.k
            .handle(t, &self.m, ExitReason::Syscall { rip: t.cpu.rip });
        t.cpu.gpr[reg::RAX] as i64
    }
    fn put(&self, at: u64, bytes: &[u8]) {
        self.m.write(GuestAddr(at), bytes).unwrap();
    }
    fn u32(&self, at: u64) -> u32 {
        let mut out = [0; 4];
        self.m.read(GuestAddr(at), &mut out).unwrap();
        u32::from_le_bytes(out)
    }
    fn u64(&self, at: u64) -> u64 {
        let mut out = [0; 8];
        self.m.read(GuestAddr(at), &mut out).unwrap();
        u64::from_le_bytes(out)
    }
    fn ok(&mut self, n: u64, a: [u64; 4]) {
        assert_eq!(self.call(n, a), 0);
    }
    /// A descriptor of the thread's namespace `kind`.
    fn own(&mut self, kind: &str) -> u64 {
        self.put(DATA, format!("/proc/self/ns/{kind}\0").as_bytes());
        let fd = self.call(OPEN, [DATA, 0, 0, 0]);
        assert!(fd >= 0, "{kind}: {fd}");
        fd as u64
    }
    fn ioctl(&mut self, fd: u64, request: u64) -> i64 {
        self.call(IOCTL, [fd, request, ARG, 0])
    }
    /// The inode of the descriptor that request gives, closed again.
    fn gives(&mut self, fd: u64, request: u64) -> Result<u64, i64> {
        let got = self.ioctl(fd, request);
        if got < 0 {
            return Err(got);
        }
        // Close-on-exec, and open for reading.
        assert_eq!(self.call(FCNTL, [got as u64, 1, 0, 0]), 1);
        assert_eq!(self.call(FCNTL, [got as u64, 3, 0, 0]) & 3, 0);
        let inode = self.inode(got as u64);
        self.ok(CLOSE, [got as u64, 0, 0, 0]);
        Ok(inode)
    }
    fn inode(&mut self, fd: u64) -> u64 {
        self.ok(FSTAT, [fd, DATA + 0x2000, 0, 0]);
        self.u64(DATA + 0x2008)
    }
    /// The mounts and ID that `NS_MNT_GET_INFO` gives.
    fn info(&mut self, fd: u64) -> (u32, u64) {
        assert_eq!(self.ioctl(fd, INFO), 0);
        assert_eq!(self.u32(ARG), 16);
        (self.u32(ARG + 4), self.u64(ARG + 8))
    }
}

#[test]
fn a_namespace_file_tells_its_type_owner_and_parent() {
    let mut e = Env::new();
    for (kind, flag) in [
        ("cgroup", 0x200_0000),
        ("ipc", 0x800_0000),
        ("mnt", 0x2_0000),
        ("net", 0x4000_0000),
        ("pid", 0x2000_0000),
        ("pid_for_children", 0x2000_0000),
        ("time", 0x80),
        ("user", 0x1000_0000),
        ("uts", 0x400_0000),
    ] {
        let fd = e.own(kind);
        assert_eq!(e.ioctl(fd, NSTYPE), flag, "{kind}");
        e.ok(CLOSE, [fd, 0, 0, 0]);
    }
    let user = e.own("user");
    let first_user = e.inode(user);
    let (uts, pid) = (e.own("uts"), e.own("pid"));
    assert_eq!(e.gives(uts, USERNS), Ok(first_user));
    assert_eq!(e.gives(uts, PARENT), Err(EINVAL));
    // The first user and PID namespaces are in none.
    assert_eq!(e.gives(user, USERNS), Err(EPERM));
    assert_eq!(e.gives(user, PARENT), Err(EPERM));
    assert_eq!(e.gives(pid, PARENT), Err(EPERM));
    assert_eq!(e.gives(pid, USERNS), Ok(first_user));
    assert_eq!(e.ioctl(uts, OWNER_UID), EINVAL);
    assert_eq!(e.ioctl(user, OWNER_UID), 0);
    assert_eq!(e.u32(ARG), 0);
    assert_eq!(e.call(IOCTL, [user, OWNER_UID, 8, 0]), EFAULT);

    // In a user namespace that user 1000 makes, with a PID namespace its
    // children would be in.
    let first_pid = e.inode(pid);
    e.ok(SETRESUID, [1000, 1000, 1000, 0]);
    e.ok(UNSHARE, [NEWUSER | NEWPID, 0, 0, 0]);
    let inner = e.own("user");
    // No path opens the PID namespace before its first task is there.
    let namespace = Arc::clone(&e.k.group.namespaces(1).pid_for_children);
    let file = Arc::new(crate::namespaces::NamespaceFile::new(namespace, 0));
    let children = u64::from(e.k.files.install(file, false, 1024).unwrap());
    let inner_user = e.inode(inner);
    assert_ne!(inner_user, first_user);
    // Its owner and those of what the first owns are out of sight.
    assert_eq!(e.gives(inner, USERNS), Err(EPERM));
    assert_eq!(e.gives(inner, PARENT), Err(EPERM));
    assert_eq!(e.gives(uts, USERNS), Err(EPERM));
    assert_eq!(e.gives(children, USERNS), Ok(inner_user));
    // The thread itself is still in the first PID namespace.
    assert_eq!(e.gives(children, PARENT), Ok(first_pid));
    // No map yet: the overflow ID.
    assert_eq!(e.ioctl(inner, OWNER_UID), 0);
    assert_eq!(e.u32(ARG), 65534);
}

#[test]
fn a_user_namespace_shows_its_owner_to_one_above_it() {
    let mut e = Env::new();
    let first = e.own("user");
    let first_user = e.inode(first);
    e.ok(UNSHARE, [NEWUSER, 0, 0, 0]);
    let middle = e.own("user");
    let middle_user = e.inode(middle);
    e.put(DATA, b"/proc/self/uid_map\0");
    let map = e.call(OPEN, [DATA, 1, 0, 0]) as u64;
    e.put(DATA, b"5 0 1\0");
    assert_eq!(e.call(1, [map, DATA, 5, 0]), 5);
    // The owner of this one is the first's user 0, shown as 5 here.
    assert_eq!(e.ioctl(middle, OWNER_UID), 0);
    assert_eq!(e.u32(ARG), 5);
    assert_eq!(e.gives(middle, PARENT), Err(EPERM));
    assert_ne!(first_user, middle_user);
}

#[test]
fn a_mount_namespace_tells_its_id_and_mounts() {
    let mut e = Env::new();
    let (first, uts) = (e.own("mnt"), e.own("uts"));
    let (mounts, id) = e.info(first);
    assert_eq!(id, 8);
    assert_eq!(e.ioctl(first, MNTNS_ID), 0);
    assert_eq!(e.u64(ARG), id);
    assert_eq!(e.ioctl(uts, MNTNS_ID), EINVAL);
    assert_eq!(e.ioctl(uts, INFO), EINVAL);
    assert_eq!(e.call(IOCTL, [first, MNTNS_ID, 0, 0]), EFAULT);
    assert_eq!(e.call(IOCTL, [first, INFO, 0, 0]), EINVAL);
    assert_eq!(e.call(IOCTL, [first, INFO, 8, 0]), EFAULT);
    // A larger struct is filled as far as this one goes, a smaller one or
    // another direction is no request.
    e.put(ARG, &[0xff; 24]);
    assert_eq!(e.ioctl(first, 0x8018_b70a), 0);
    assert_eq!(e.u32(ARG), 16);
    assert_eq!(e.u64(ARG + 16), u64::MAX);
    assert_eq!(e.ioctl(first, 0x800f_b70a), ENOTTY);
    assert_eq!(e.ioctl(first, 0xc010_b70a), ENOTTY);
    assert_eq!(e.ioctl(first, 0x8008_b70d), ENOTTY);
    assert_eq!(e.ioctl(first, 0x8004_b706), ENOTTY);

    e.ok(UNSHARE, [NEWNS, 0, 0, 0]);
    let second = e.own("mnt");
    let (copied, second_id) = e.info(second);
    assert_eq!((copied, second_id > id), (mounts, true));
    // A mount is counted in its own namespace alone.
    e.put(DATA, b"tmpfs\0");
    e.put(DATA + 16, b"/tmp\0");
    assert_eq!(e.call(MOUNT, [DATA, DATA + 16, DATA, 0]), 0);
    assert_eq!(e.info(second), (mounts + 1, second_id));
    assert_eq!(e.info(first), (mounts, id));
}

#[test]
fn mount_namespaces_lead_to_their_neighbours_by_id() {
    let mut e = Env::new();
    let first = e.own("mnt");
    assert_eq!(e.gives(first, NEXT), Err(ENOENT));
    assert_eq!(e.gives(first, PREV), Err(ENOENT));
    e.ok(UNSHARE, [NEWNS, 0, 0, 0]);
    let second = e.own("mnt");
    e.ok(UNSHARE, [NEWNS, 0, 0, 0]);
    let third = e.own("mnt");
    let inodes = [first, second, third].map(|fd| e.inode(fd));
    let (_, second_id) = e.info(second);
    assert_eq!(e.gives(first, NEXT), Ok(inodes[1]));
    assert_eq!(e.u64(ARG + 8), second_id);
    assert_eq!(e.gives(second, NEXT), Ok(inodes[2]));
    assert_eq!(e.gives(third, NEXT), Err(ENOENT));
    assert_eq!(e.gives(third, PREV), Ok(inodes[1]));
    assert_eq!(e.gives(second, PREV), Ok(inodes[0]));
    // One that ended is passed over.
    e.ok(CLOSE, [second, 0, 0, 0]);
    assert_eq!(e.gives(first, NEXT), Ok(inodes[2]));

    // The struct is asked for, and no descriptor is left without it.
    let free = e.own("uts");
    e.ok(CLOSE, [free, 0, 0, 0]);
    assert_eq!(e.call(IOCTL, [first, NEXT, 0, 0]), EFAULT);
    assert_eq!(e.own("uts"), free);
    assert_eq!(e.gives(free, NEXT), Err(EINVAL));
    // RLIMIT_NOFILE of as many as are open: before the struct.
    e.put(DATA, &(free + 1).to_le_bytes());
    e.put(DATA + 8, &(free + 1).to_le_bytes());
    assert_eq!(e.call(PRLIMIT, [0, 7, DATA, 0]), 0);
    assert_eq!(e.call(IOCTL, [first, NEXT, 0, 0]), EMFILE);

    // Without CAP_SYS_ADMIN, whatever the kind of namespace.
    e.ok(SETNS, [first, 0, 0, 0]);
    e.ok(SETRESUID, [1000, 1000, 1000, 0]);
    assert_eq!(e.gives(first, NEXT), Err(EPERM));
    assert_eq!(e.gives(free, PREV), Err(EPERM));
    assert_eq!(e.info(first).1, 8);
}
