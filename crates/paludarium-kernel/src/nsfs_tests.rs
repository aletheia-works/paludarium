//! The requests of a namespace file ([`crate::nsfs`]) and those of a pidfd
//! that open one ([`crate::pidfs`]) through `ioctl`.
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
const FORK: u64 = 57;
const WAIT4: u64 = 61;
const FCNTL: u64 = 72;
const SETRESUID: u64 = 117;
const PRCTL: u64 = 157;
const MOUNT: u64 = 165;
const UNSHARE: u64 = 272;
const PRLIMIT: u64 = 302;
const SETNS: u64 = 308;
const PIDFD_OPEN: u64 = 434;
const LISTNS: u64 = 470;

const NEWNS: u64 = 0x2_0000;
const NEWUTS: u64 = 0x400_0000;
const NEWUSER: u64 = 0x1000_0000;
const NEWPID: u64 = 0x2000_0000;

const USERNS: u64 = 0xb701;
const PARENT: u64 = 0xb702;
const NSTYPE: u64 = 0xb703;
const OWNER_UID: u64 = 0xb704;
const MNTNS_ID: u64 = 0x8008_b705;
const NS_ID: u64 = 0x8008_b70d;
const PID_FROM: u64 = 0x8004_b706;
const TGID_FROM: u64 = 0x8004_b707;
const PID_IN: u64 = 0x8004_b708;
const TGID_IN: u64 = 0x8004_b709;
const INFO: u64 = 0x8010_b70a;
const NEXT: u64 = 0x8010_b70b;
const PREV: u64 = 0x8010_b70c;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const ESRCH: i64 = -3;
const EACCES: i64 = -13;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const EMFILE: i64 = -24;
const ENOTTY: i64 = -25;
const EREMOTE: i64 = -66;

/// The requests that open a namespace of a pidfd's task, by its entry in
/// `/proc/<pid>/ns`.
const OF_TASK: [(&str, u64); 10] = [
    ("cgroup", 0xff01),
    ("ipc", 0xff02),
    ("mnt", 0xff03),
    ("net", 0xff04),
    ("pid", 0xff05),
    ("pid_for_children", 0xff06),
    ("time", 0xff07),
    ("time_for_children", 0xff08),
    ("user", 0xff09),
    ("uts", 0xff0a),
];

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
        self.call_of_five(n, [a[0], a[1], a[2], a[3], 0])
    }
    fn call_of_five(&mut self, n: u64, a: [u64; 5]) -> i64 {
        let t = &mut self.t;
        t.cpu.gpr[reg::RAX] = n;
        t.cpu.gpr[reg::RDI] = a[0];
        t.cpu.gpr[reg::RSI] = a[1];
        t.cpu.gpr[reg::RDX] = a[2];
        t.cpu.gpr[reg::R10] = a[3];
        t.cpu.gpr[reg::R8] = a[4];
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
        self.of("self", kind)
    }
    /// A descriptor of namespace `kind` of the task `who` in `/proc`.
    fn of(&mut self, who: &str, kind: &str) -> u64 {
        self.put(DATA, format!("/proc/{who}/ns/{kind}\0").as_bytes());
        let fd = self.call(OPEN, [DATA, 0, 0, 0]);
        assert!(fd >= 0, "{kind}: {fd}");
        fd as u64
    }
    /// A child, and the number the caller's PID namespace gives it.
    fn fork(&mut self) -> (Env, u64) {
        let number = self.call(FORK, [0; 4]);
        assert!(number > 0, "{number}");
        let (mut k, t) = self.k.take_child().unwrap();
        let m = k.take_spawn_memory().unwrap();
        (Env { k, t, m }, number as u64)
    }
    /// Ends the process, which its parent then waits for.
    fn exit(&mut self) {
        self.k.finish_thread(&mut self.t, &self.m);
        self.k
            .complete_process(paludarium_types::ExitStatus::Exited(0));
    }
    fn reap(&mut self, child: u64) {
        assert_eq!(self.call(WAIT4, [child, 0, 0, 0]), child as i64);
    }
    /// A request whose argument is the number `arg`.
    fn asks(&mut self, fd: u64, request: u64, arg: i64) -> i64 {
        self.call(IOCTL, [fd, request, arg as u64, 0])
    }
    /// The inode of the namespace that `request` opens of a pidfd's task.
    fn opens(&mut self, pidfd: u64, request: u64) -> Result<u64, i64> {
        let got = self.asks(pidfd, request, 0);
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
    // Another size is no NS_GET_ID either.
    assert_eq!(e.ioctl(first, 0x8004_b70d), ENOTTY);
    assert_eq!(e.ioctl(first, 0x8008_b706), ENOTTY);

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

#[test]
fn a_pid_namespace_turns_numbers_of_its_tasks_to_and_from_the_caller_s() {
    let mut e = Env::new();
    let (first, uts) = (e.own("pid"), e.own("uts"));
    for request in [PID_FROM, TGID_FROM, PID_IN, TGID_IN] {
        assert_eq!(e.asks(uts, request, 1), EINVAL);
        // In the caller's own namespace a number stays as it is.
        assert_eq!(e.asks(first, request, 1), 1);
        for none in [0, -1, 2, 1 << 30] {
            assert_eq!(e.asks(first, request, none), ESRCH, "{request:#x} {none}");
        }
    }
    e.ok(UNSHARE, [NEWPID, 0, 0, 0]);
    let (mut init, init_id) = e.fork();
    let (mut child, number) = init.fork();
    assert_eq!(number, 2);
    let child_id = i64::from(child.t.tid);
    let inner = e.of(&init_id.to_string(), "pid");
    for (from, into) in [(PID_FROM, PID_IN), (TGID_FROM, TGID_IN)] {
        for (inside, outside) in [(1, init_id as i64), (2, child_id)] {
            assert_eq!(e.asks(inner, from, inside), outside);
            assert_eq!(e.asks(inner, into, outside), inside);
            // The argument is an `int`.
            assert_eq!(e.asks(inner, from, inside | 1 << 32), outside);
        }
        // The caller is not in the inner namespace.
        assert_eq!(e.asks(inner, into, 1), ESRCH);
        assert_eq!(e.asks(inner, from, 3), ESRCH);
        // Nor is it seen from there, by the descriptor of the outer one.
        assert_eq!(init.asks(first, from, 1), ESRCH);
        assert_eq!(init.asks(first, from, child_id), 2);
        assert_eq!(init.asks(first, into, 2), child_id);
    }
    // A zombie has its number until it is reaped.
    child.exit();
    assert_eq!(e.asks(inner, TGID_FROM, 2), child_id);
    init.reap(2);
    assert_eq!(e.asks(inner, PID_FROM, 2), ESRCH);
    assert_eq!(e.asks(inner, PID_IN, child_id), ESRCH);
}

#[test]
fn a_pidfd_opens_the_namespaces_of_its_task() {
    let mut e = Env::new();
    let (mut child, id) = e.fork();
    child.ok(UNSHARE, [NEWUTS, 0, 0, 0]);
    let pidfd = e.call(PIDFD_OPEN, [id, 0, 0, 0]) as u64;
    for (kind, request) in OF_TASK {
        let link = e.of(&id.to_string(), kind);
        let want = e.inode(link);
        e.ok(CLOSE, [link, 0, 0, 0]);
        assert_eq!(e.opens(pidfd, request), Ok(want), "{kind}");
        assert_eq!(e.asks(pidfd, request, 1), EINVAL, "{kind}");
        let own = e.own(kind);
        assert_eq!(e.inode(own) == want, kind != "uts", "{kind}");
        // A namespace's file takes none of them.
        assert_eq!(e.asks(own, request, 0), ENOTTY, "{kind}");
        e.ok(CLOSE, [own, 0, 0, 0]);
    }
    for request in [0xff00, 0xff0c, 0x8004_ff01] {
        assert_eq!(e.asks(pidfd, request, 0), ENOTTY);
    }
    // The PID namespace of its children before the first of them, which the
    // link in /proc leads to as well (since Linux's a3bdc23ba8ea).
    let before = e.opens(pidfd, 0xff06);
    child.ok(UNSHARE, [NEWPID, 0, 0, 0]);
    let link = e.of(&id.to_string(), "pid_for_children");
    let want = e.inode(link);
    e.ok(CLOSE, [link, 0, 0, 0]);
    let after = e.opens(pidfd, 0xff06);
    assert_eq!(after, Ok(want));
    assert_ne!(after, before);

    // A zombie has none, its PID and user ones neither, and one reaped is
    // not there, whatever the argument.
    child.exit();
    for (kind, request) in OF_TASK {
        assert_eq!(e.opens(pidfd, request), Err(ESRCH), "{kind}");
        assert_eq!(e.asks(pidfd, request, 1), EINVAL, "{kind}");
    }
    e.reap(id);
    assert_eq!(e.asks(pidfd, 0xff0a, 0), ESRCH);
    assert_eq!(e.asks(pidfd, 0xff0a, 1), ESRCH);
}

#[test]
fn a_pidfd_opens_namespaces_for_one_who_may_read_its_task() {
    let mut e = Env::new();
    let (mut root, root_id) = e.fork();
    let (mut other, other_id) = e.fork();
    other.ok(SETRESUID, [1000, 1000, 1000, 0]);
    e.ok(SETRESUID, [1000, 1000, 1000, 0]);
    let own = e.call(PIDFD_OPEN, [1, 0, 0, 0]) as u64;
    let root_fd = e.call(PIDFD_OPEN, [root_id, 0, 0, 0]) as u64;
    let other_fd = e.call(PIDFD_OPEN, [other_id, 0, 0, 0]) as u64;
    // Its own process always, though a change of IDs left it undumpable.
    assert!(e.opens(own, 0xff0a).is_ok());
    assert_eq!(e.opens(root_fd, 0xff0a), Err(EACCES));
    assert_eq!(e.asks(root_fd, 0xff0a, 1), EINVAL);
    // One of the same IDs if it is dumpable (`PR_SET_DUMPABLE`).
    assert_eq!(e.opens(other_fd, 0xff0a), Err(EACCES));
    other.ok(PRCTL, [4, 1, 0, 0]);
    assert!(e.opens(other_fd, 0xff0a).is_ok());
    other.ok(PRCTL, [4, 0, 0, 0]);
    assert_eq!(e.opens(other_fd, 0xff0a), Err(EACCES));
    // Who may read a zombie is asked before whether it has any left. That it
    // was not dumpable outlives its memory, as since Linux's 6b1c66c9
    // (7.2); the differential test leaves that one out.
    let (mut open, open_id) = e.fork();
    open.ok(PRCTL, [4, 1, 0, 0]);
    let open_fd = e.call(PIDFD_OPEN, [open_id, 0, 0, 0]) as u64;
    root.exit();
    other.exit();
    open.exit();
    assert_eq!(e.opens(root_fd, 0xff0a), Err(EACCES));
    assert_eq!(e.opens(other_fd, 0xff0a), Err(EACCES));
    assert_eq!(e.opens(open_fd, 0xff0a), Err(ESRCH));
    e.reap(root_id);
    assert_eq!(e.opens(root_fd, 0xff0a), Err(ESRCH));
}

#[test]
fn a_pidfd_opens_no_namespace_of_a_task_outside_the_caller_s_pid_namespace() {
    let mut e = Env::new();
    let outer = e.call(PIDFD_OPEN, [1, 0, 0, 0]) as u64;
    let (mut sibling, sibling_id) = e.fork();
    let gone = e.call(PIDFD_OPEN, [sibling_id, 0, 0, 0]) as u64;
    e.ok(UNSHARE, [NEWPID, 0, 0, 0]);
    let (mut init, init_id) = e.fork();
    let own = init.call(PIDFD_OPEN, [1, 0, 0, 0]) as u64;
    let inner = e.call(PIDFD_OPEN, [init_id, 0, 0, 0]) as u64;
    for (kind, request) in OF_TASK {
        // The argument is asked before, and who may read the task after.
        assert_eq!(init.opens(outer, request), Err(EREMOTE), "{kind}");
        assert_eq!(init.asks(outer, request, 1), EINVAL, "{kind}");
        assert!(init.opens(own, request).is_ok(), "{kind}");
        // From above, a task further down is seen.
        assert!(e.opens(inner, request).is_ok(), "{kind}");
    }
    sibling.exit();
    assert_eq!(init.opens(gone, 0xff0a), Err(EREMOTE));
    init.ok(SETRESUID, [1000, 1000, 1000, 0]);
    assert_eq!(init.opens(outer, 0xff0a), Err(EREMOTE));
    // One that is reaped is not there, wherever it was.
    e.reap(sibling_id);
    assert_eq!(init.opens(gone, 0xff0a), Err(ESRCH));
}

/// `listns` after ID `last`, of `kinds`, of those user namespace `owner`
/// owns: its result and the IDs it gave.
fn listed(e: &mut Env, last: u64, kinds: u64, owner: u64, room: u64) -> (i64, Vec<u64>) {
    let ids = DATA + 0x2000;
    let words = [32, last, kinds, owner];
    let request: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    e.put(ARG, &request);
    let n = e.call(LISTNS, [ARG, ids, room, 0]);
    let found = (0..n.max(0) as u64).map(|i| e.u64(ids + i * 8)).collect();
    (n, found)
}

#[test]
fn listns_gives_the_ids_of_the_namespaces_there_are() {
    const ALL: u64 = u64::MAX;
    let mut e = Env::new();
    let id = |e: &mut Env, kind: &str| {
        let fd = e.own(kind);
        assert_eq!(e.ioctl(fd, NS_ID), 0);
        e.u64(ARG)
    };
    // The first ones, which have Linux's IDs; the user one is nobody's.
    let first: Vec<u64> = (1..=8).collect();
    assert_eq!(listed(&mut e, 0, 0, 0, 100), (8, first));
    assert_eq!(
        ["ipc", "uts", "user", "pid", "cgroup", "time", "net", "mnt"].map(|k| id(&mut e, k)),
        [1, 2, 3, 4, 5, 6, 7, 8]
    );
    let owned = (7, vec![1, 2, 4, 5, 6, 7, 8]);
    assert_eq!(listed(&mut e, 0, 0, 3, 100), owned);
    assert_eq!(listed(&mut e, 0, 0, ALL, 100), owned);
    // After one, of some kinds, and no more than there is room for.
    assert_eq!(listed(&mut e, 5, 0, 0, 2), (2, vec![6, 7]));
    assert_eq!(listed(&mut e, 0, NEWUTS | NEWPID, 0, 9), (2, vec![2, 4]));
    assert_eq!(listed(&mut e, 0, 0, 0, 0), (0, vec![]));
    // New ones go at the end, whatever their kind.
    e.ok(UNSHARE, [NEWUTS | NEWNS, 0, 0, 0]);
    let (uts, mnt) = (id(&mut e, "uts"), id(&mut e, "mnt"));
    assert!(uts > 8 && mnt > 8 && uts != mnt);
    let mut both = vec![uts, mnt];
    both.sort_unstable();
    assert_eq!(listed(&mut e, 8, 0, 0, 100), (2, both));
    assert_eq!(listed(&mut e, 2, NEWUTS, 0, 100), (1, vec![uts]));
    // None after the one named, of the one kind asked for or of all.
    assert_eq!(listed(&mut e, uts, NEWUTS, 0, 100).0, ENOENT);
    assert_eq!(listed(&mut e, u64::MAX, 0, 0, 100).0, ENOENT);
    assert_eq!(listed(&mut e, 4, NEWPID | NEWUSER, 0, 100), (0, vec![]));
    // A user namespace there is not, and what is in a new one.
    assert_eq!(listed(&mut e, 0, 0, 4, 100).0, EINVAL);
    e.ok(UNSHARE, [NEWUSER | NEWPID, 0, 0, 0]);
    let user = id(&mut e, "user");
    // No longer root over the machine, it sees only its own.
    assert_eq!(listed(&mut e, 0, 0, 0, 100).0, 8);
    assert_eq!(listed(&mut e, 0, NEWUTS, 0, 100), (1, vec![uts]));
    assert_eq!(listed(&mut e, 0, NEWUSER, 0, 100), (1, vec![user]));
    // The PID namespace its children take is not its own.
    assert_eq!(listed(&mut e, 0, 0, ALL, 100), (0, vec![]));
}

/// A user namespace is told of while a task is in it or a file of its link
/// is open, and while one it owns is: not for as long as something keeps it.
#[test]
fn listns_tells_of_a_user_namespace_that_something_shows() {
    let mut e = Env::new();
    let (mut child, pid) = e.fork();
    child.ok(UNSHARE, [NEWUSER | NEWUTS, 0, 0, 0]);
    let id = |e: &mut Env, kind: &str| {
        let fd = e.of(&pid.to_string(), kind);
        assert_eq!(e.ioctl(fd, NS_ID), 0);
        (fd, e.u64(ARG))
    };
    let (of_uts, uts) = id(&mut e, "uts");
    let (of_user, user) = id(&mut e, "user");
    e.ok(CLOSE, [of_user, 0, 0, 0]);
    let mut both = vec![user, uts];
    both.sort_unstable();
    assert_eq!(listed(&mut e, 8, 0, 0, 100), (2, both.clone()));
    // The file of the one it owns shows the user namespace too.
    child.exit();
    e.reap(pid);
    // What the test has of the ended child's thread is in it too.
    drop(child);
    assert_eq!(listed(&mut e, 8, 0, 0, 100), (2, both));
    assert_eq!(listed(&mut e, 0, NEWUTS, user, 100), (1, vec![uts]));
    e.ok(CLOSE, [of_uts, 0, 0, 0]);
    assert_eq!(listed(&mut e, 8, 0, 0, 100).0, ENOENT);
    // One that is only kept is left out, until something shows it.
    let kept = crate::namespaces::Namespace::new_user(
        &Arc::default(),
        crate::users::first(),
        0xF000_3000,
        &crate::credentials::Credentials::default(),
        crate::users::Most::UNLIMITED,
    )
    .unwrap();
    let first = Arc::clone(crate::users::first());
    let told = |all: Vec<Arc<crate::namespaces::Namespace>>| -> Vec<u64> {
        {
            let shown = crate::nsfs::shown(&all);
            crate::nsfs::told(all, shown)
        }
        .iter()
        .map(|ns| ns.id())
        .collect()
    };
    let all = vec![Arc::clone(&first), Arc::clone(&kept)];
    assert_eq!(told(all.clone()), [first.id()]);
    let shown = crate::namespaces::Entered::new(Arc::clone(&kept));
    assert_eq!(told(all.clone()), [first.id(), kept.id()]);
    drop(shown);
    assert_eq!(told(all), [first.id()]);
}

/// One who may not see a namespace is not given its ID, but as in Linux still
/// learns from the error that it is there: what is looked up is looked up
/// among all of them.
#[test]
fn listns_looks_among_all_namespaces_for_one_who_sees_its_own_only() {
    let mut e = Env::new();
    let own = e.own("uts");
    e.ok(UNSHARE, [NEWUTS, 0, 0, 0]);
    let other = e.own("uts");
    assert_eq!(e.ioctl(other, NS_ID), 0);
    let hidden = e.u64(ARG);
    e.ok(SETNS, [own, 0, 0, 0]);
    e.ok(SETRESUID, [1000, 1000, 1000, 0]);
    assert_eq!(listed(&mut e, 0, NEWUTS, 0, 100), (1, vec![2]));
    // The hidden one is after the first, and none is after it.
    assert_eq!(listed(&mut e, 2, NEWUTS, 0, 100), (0, vec![]));
    assert_eq!(listed(&mut e, hidden, NEWUTS, 0, 100).0, ENOENT);
    // An owner there is, of which only its own are listed, and one not.
    assert_eq!(listed(&mut e, 0, NEWUTS, 3, 100), (1, vec![2]));
    assert_eq!(listed(&mut e, 0, NEWUTS, hidden, 100).0, EINVAL);
}

#[test]
fn listns_checks_its_arguments_in_linux_s_order() {
    let mut e = Env::new();
    let ids = DATA + 0x2000;
    let put = |e: &Env, size: u32, spare: u32, kinds: u64| {
        e.put(ARG, &[0; 64]);
        e.put(ARG, &size.to_le_bytes());
        e.put(ARG + 4, &spare.to_le_bytes());
        e.put(ARG + 16, &kinds.to_le_bytes());
    };
    put(&e, 32, 0, 0);
    assert_eq!(e.call(LISTNS, [0, 0, u64::MAX, 1]), EINVAL);
    assert_eq!(e.call(LISTNS, [0, u64::MAX, 1_000_001, 0]), -75);
    assert_eq!(e.call(LISTNS, [0, u64::MAX, 1, 0]), EFAULT);
    assert_eq!(e.call(LISTNS, [0, ids, 1, 0]), EFAULT);
    assert_eq!(e.call(LISTNS, [ARG, 8, 1, 0]), EFAULT);
    for (size, spare, kinds, result) in [
        (4097, 0, 0, -7),
        (31, 0, 0, EINVAL),
        (40, 0, 0, 8),
        (32, 1, 1, EINVAL),
        (32, 0, 1, -95),
        // The second spare word is not looked at.
        (32, 0, 1 << 32, 8),
    ] {
        put(&e, size, spare, kinds);
        assert_eq!(
            e.call(LISTNS, [ARG, ids, 100, 0]),
            result,
            "{size} {spare} {kinds}"
        );
    }
    put(&e, 40, 0, 0);
    e.put(ARG + 32, &[1]);
    assert_eq!(e.call(LISTNS, [ARG, ids, 100, 0]), -7);
}

/// `/proc`'s root has a link for each process of the machine, one of another
/// PID namespace and one not yet waited for too, whichever namespace the
/// mount shows, by each way to name that root and each call.
#[test]
fn the_links_of_procs_root_count_the_machines_processes() {
    const CHDIR: u64 = 80;
    const MKDIR: u64 = 83;
    const CHROOT: u64 = 161;
    const UMOUNT2: u64 = 166;
    const NEWFSTATAT: u64 = 262;
    const STATX: u64 = 332;
    const OPEN_TREE: u64 = 428;
    const BIND: u64 = 0x1000;
    const DETACH: u64 = 2;
    const O_PATH: u64 = 0o1000_0000;
    const EMPTY_PATH: u64 = 0x1000;
    const CWD: u64 = -100i64 as u64;
    let mut e = Env::new();
    let (proc, dir, kind) = (DATA, DATA + 64, DATA + 128);
    e.put(proc, b"/proc\0");
    e.put(kind, b"proc\0");
    for (at, source, flags) in [("/p", kind, 0), ("/bound", proc, BIND), ("/gone", kind, 0)] {
        e.put(dir, format!("{at}\0").as_bytes());
        e.ok(MKDIR, [dir, 0o755, 0, 0]);
        e.ok(MOUNT, [source, dir, kind, flags]);
    }
    let gone = e.call(OPEN, [dir, 0, 0, 0]) as u64;
    e.ok(UMOUNT2, [dir, DETACH, 0, 0]);
    let open = e.call(OPEN, [proc, 0, 0, 0]) as u64;
    let named = e.call(OPEN, [proc, O_PATH, 0, 0]) as u64;
    // `OPEN_TREE_CLONE`: a mount that is nowhere.
    let cloned = e.call(OPEN_TREE, [CWD, proc, 1, 0]);
    assert!(cloned >= 0, "{cloned}");
    let cloned = cloned as u64;
    e.ok(CHDIR, [proc, 0, 0, 0]);
    // A process with /proc as its root.
    let (mut inside, rooted) = e.fork();
    inside.ok(CHROOT, [proc, 0, 0, 0]);

    let ways = [
        (CWD, "/proc".to_owned()),
        (CWD, "/proc/.".to_owned()),
        (CWD, "/p".to_owned()),
        (CWD, "/bound".to_owned()),
        (CWD, ".".to_owned()),
        (CWD, String::new()),
        (open, String::new()),
        (named, String::new()),
        (gone, String::new()),
        (cloned, String::new()),
        (cloned, ".".to_owned()),
        (CWD, format!("/proc/self/fd/{open}")),
        (CWD, format!("/proc/self/fd/{named}")),
        (CWD, format!("/proc/self/fd/{gone}")),
        (CWD, "/proc/self/cwd".to_owned()),
        (CWD, "/proc/thread-self/cwd".to_owned()),
        (CWD, "/p/self/cwd".to_owned()),
        (CWD, format!("/proc/{rooted}/cwd")),
        (CWD, format!("/proc/{rooted}/root")),
    ];
    let links = |e: &mut Env, expected: u64| {
        let mut wrong = Vec::new();
        for (at, path) in &ways {
            e.put(DATA, format!("{path}\0").as_bytes());
            let got = e.call(NEWFSTATAT, [*at, DATA, ARG, EMPTY_PATH]);
            wrong.push((got, e.u64(ARG + 16), *at, path, "newfstatat"));
            let got = e.call_of_five(STATX, [*at, DATA, EMPTY_PATH, 0x7ff, ARG]);
            wrong.push((got, e.u32(ARG + 16).into(), *at, path, "statx"));
            if !path.is_empty() {
                let got = e.call(4, [DATA, ARG, 0, 0]);
                wrong.push((got, e.u64(ARG + 16), *at, path, "stat"));
            } else if *at != CWD {
                let got = e.call(FSTAT, [*at, ARG, 0, 0]);
                wrong.push((got, e.u64(ARG + 16), *at, path, "fstat"));
            }
        }
        wrong.retain(|&(got, links, ..)| (got, links) != (0, expected));
        assert!(wrong.is_empty(), "not {expected}: {wrong:#?}");
    };
    // `.`, `..`, `sys`, `sysvipc`, this process and the one inside.
    links(&mut e, 6);
    let (mut child, number) = e.fork();
    links(&mut e, 7);
    // The caller's next children are of a new PID namespace.
    child.ok(UNSHARE, [NEWPID, 0, 0, 0]);
    let (mut inner, first) = child.fork();
    links(&mut e, 8);
    inner.exit();
    links(&mut e, 8);
    child.reap(first);
    links(&mut e, 7);
    child.exit();
    links(&mut e, 7);
    e.reap(number);
    links(&mut e, 6);
}
