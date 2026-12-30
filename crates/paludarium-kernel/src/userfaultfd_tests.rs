//! The userfaultfd calls ([`crate::userfaultfd`]) through the kernel's
//! dispatch.
use super::*;
use paludarium_host::testing::RecordingHost;
use paludarium_mmu::{MappingKind, Prot, Userfault, UserfaultReason};
use paludarium_types::{Errno, GuestAddr};

const DATA: u64 = 0x10_0000;
const ARG: u64 = DATA + 0x8000;
const SRC: u64 = DATA + 0x9000;
const AREA: u64 = 0x40_0000;
const PAGE: u64 = 4096;
const USERFAULTFD: u64 = 323;

const API: u64 = 0xc018_aa3f;
const REGISTER: u64 = 0xc020_aa00;
const UNREGISTER: u64 = 0x8010_aa01;
const WAKE: u64 = 0x8010_aa02;
const COPY: u64 = 0xc028_aa03;
const ZEROPAGE: u64 = 0xc020_aa04;
const WRITEPROTECT: u64 = 0xc018_aa06;
const POISON: u64 = 0xc020_aa08;
const MOVE: u64 = 0xc028_aa05;
const CONTINUE: u64 = 0xc020_aa07;
const RWPROTECT: u64 = 0xc018_aa09;
const SET_MODE: u64 = 0x4010_aa0a;

const NONBLOCK: u64 = 0o4000;
const SIGBUS: u64 = 1 << 7;
const THREAD_ID: u64 = 1 << 8;
const EXACT_ADDRESS: u64 = 1 << 11;
const FEATURE_POISON: u64 = 1 << 14;
const WP_UNPOPULATED: u64 = 1 << 13;
const WP_ASYNC: u64 = 1 << 15;
const FEATURE_RWP: u64 = 1 << 17;
const RWP_ASYNC: u64 = 1 << 18;
const EVENT_FORK: u64 = 1 << 1;
const EVENT_REMAP: u64 = 1 << 2;
const EVENT_REMOVE: u64 = 1 << 3;
const EVENT_UNMAP: u64 = 1 << 6;

struct Fixture {
    kernel: Kernel,
    thread: Thread,
    mem: AddressSpace,
}

fn fixture() -> Fixture {
    let host = Arc::new(RecordingHost::new());
    let kernel = Kernel::new(host);
    let mut mem = AddressSpace::new();
    mem.map(
        Some(GuestAddr(DATA)),
        0x10000,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    mem.map(
        Some(GuestAddr(AREA)),
        8 * PAGE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    mem.set_initial_break(GuestAddr(0x20_0000));
    let thread = Thread {
        tid: 1,
        state: ThreadState {
            pid: 1,
            ..ThreadState::default()
        },
        cpu: CpuState::default(),
    };
    Fixture {
        kernel,
        thread,
        mem,
    }
}

fn errno(e: Errno) -> u64 {
    e.to_syscall_return()
}

impl Fixture {
    fn ret(&mut self, number: u64, args: &[u64]) -> u64 {
        self.thread.cpu.gpr[reg::RAX] = number;
        let regs = [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8, reg::R9];
        for (r, v) in regs.iter().zip(args) {
            self.thread.cpu.gpr[*r] = *v;
        }
        let reason = ExitReason::Syscall {
            rip: GuestAddr(0x1000),
        };
        assert_eq!(
            self.kernel.handle(&mut self.thread, &self.mem, reason),
            Next::Resume
        );
        self.thread.cpu.gpr[reg::RAX]
    }
    /// An ioctl of `fd` with the words `words` at [`ARG`]; the words after.
    fn ioctl(&mut self, fd: u64, cmd: u64, words: &[u64]) -> (u64, Vec<u64>) {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        self.mem.write(GuestAddr(ARG), &bytes).unwrap();
        let ret = self.ret(16, &[fd, cmd, ARG]);
        let mut out = vec![0; bytes.len()];
        self.mem.read(GuestAddr(ARG), &mut out).unwrap();
        (
            ret,
            out.as_chunks::<8>()
                .0
                .iter()
                .map(|c| u64::from_le_bytes(*c))
                .collect(),
        )
    }
    /// A userfaultfd that took `features`.
    fn ready(&mut self, flags: u64, features: u64) -> u64 {
        let fd = self.ret(USERFAULTFD, &[flags]);
        assert!((fd as i64) >= 0, "{fd:#x}");
        assert_eq!(self.ioctl(fd, API, &[0xaa, features, 0]).0, 0);
        fd
    }
    fn register(&mut self, fd: u64, start: u64, len: u64) -> u64 {
        self.ioctl(fd, REGISTER, &[start, len, 1, 0]).0
    }
    fn userfault(&self, addr: u64) -> Option<Userfault> {
        self.mem
            .mappings()
            .find(|m| m.start.0 <= addr && addr < m.end())
            .and_then(|m| m.userfault)
    }
    fn fault(&mut self, addr: u64, write: bool) -> Next {
        let reason = ExitReason::PageFault {
            rip: GuestAddr(0x1234),
            addr: GuestAddr(addr),
            write,
            fetch: false,
            mapped: true,
            present: false,
        };
        self.kernel.handle(&mut self.thread, &self.mem, reason)
    }
    fn fdinfo(&mut self, fd: u64) -> String {
        let path = format!("/proc/self/fdinfo/{fd}\0");
        self.mem.write(GuestAddr(DATA), path.as_bytes()).unwrap();
        let file = self.ret(2, &[DATA, 0, 0]);
        let n = self.ret(0, &[file, DATA + 0x100, 0x400]);
        assert_eq!(self.ret(3, &[file]), 0);
        let mut bytes = vec![0; n as usize];
        self.mem.read(GuestAddr(DATA + 0x100), &mut bytes).unwrap();
        String::from_utf8(bytes).unwrap()
    }
}

#[test]
fn userfaultfd_checks_its_flags_and_who_asks() {
    let mut f = fixture();
    assert_eq!(f.ret(USERFAULTFD, &[0x10]), errno(Errno::EINVAL));
    let fd = f.ret(USERFAULTFD, &[0o2000000 | NONBLOCK]);
    assert!((fd as i64) >= 0);
    assert_eq!(f.ret(72, &[fd, 3]), NONBLOCK);
    assert_eq!(f.ret(72, &[fd, 1]), 1);
    // Without CAP_SYS_PTRACE only a userfaultfd of user faults is made,
    // whose flags are checked after.
    assert_eq!(f.ret(117, &[1000, 1000, 1000]), 0);
    assert_eq!(f.ret(USERFAULTFD, &[0x10]), errno(Errno::EPERM));
    assert_eq!(f.ret(USERFAULTFD, &[1 | 0x10]), errno(Errno::EINVAL));
    let user = f.ret(USERFAULTFD, &[1]);
    assert!((user as i64) >= 0);
    // UFFD_FEATURE_EVENT_FORK needs CAP_SYS_PTRACE too.
    assert_eq!(
        f.ioctl(user, API, &[0xaa, 1 << 1, 0]),
        (errno(Errno::EPERM), vec![0, 0, 0])
    );
}

#[test]
fn dev_userfaultfd_makes_contexts_for_whoever_may_open_it() {
    const OPEN: u64 = 2;
    const READ: u64 = 0;
    const WRITE: u64 = 1;
    const FSTAT: u64 = 5;
    const IOCTL: u64 = 16;
    const IOC_NEW: u64 = 0xaa00;
    let mut f = fixture();
    let open = |f: &mut Fixture, path: &[u8], flags: u64| {
        f.mem
            .write(GuestAddr(DATA), &[path, b"\0"].concat())
            .unwrap();
        f.ret(OPEN, &[DATA, flags, 0])
    };
    let dev = open(&mut f, b"/dev/userfaultfd", 2);
    assert!((dev as i64) >= 0, "{dev:#x}");
    // A root character device of mode 0600, a misc one (major 10).
    assert_eq!(f.ret(FSTAT, &[dev, DATA + 0x200]), 0);
    let mut stat = [0u8; 48];
    f.mem.read(GuestAddr(DATA + 0x200), &mut stat).unwrap();
    let mode = u32::from_le_bytes(stat[24..28].try_into().unwrap());
    let rdev = u64::from_le_bytes(stat[40..48].try_into().unwrap());
    assert_eq!((mode, rdev >> 8), (0o020_600, 10));
    // Its ioctl makes a context of the flags it is given, and no other.
    let made = f.ret(IOCTL, &[dev, IOC_NEW, 0o2000000 | NONBLOCK]);
    assert!((made as i64) >= 0, "{made:#x}");
    assert_eq!(f.ret(72, &[made, 3]), NONBLOCK);
    assert_eq!(f.ret(72, &[made, 1]), 1);
    assert_eq!(f.ioctl(made, API, &[0xaa, 0, 0]).0, 0);
    assert_eq!(f.ret(IOCTL, &[dev, IOC_NEW, 0x10]), errno(Errno::EINVAL));
    assert_eq!(f.ret(IOCTL, &[dev, 0xaa01, 0]), errno(Errno::EINVAL));
    assert_eq!(f.ret(READ, &[dev, DATA + 0x200, 8]), errno(Errno::EINVAL));
    assert_eq!(f.ret(WRITE, &[dev, DATA + 0x200, 8]), errno(Errno::EINVAL));
    // vm.unprivileged_userfaultfd: 0 at first, root's to set to 0 or 1.
    let sysctl = b"/proc/sys/vm/unprivileged_userfaultfd";
    let file = open(&mut f, sysctl, 0);
    assert_eq!(f.ret(READ, &[file, DATA + 0x200, 8]), 2);
    let mut text = [0u8; 2];
    f.mem.read(GuestAddr(DATA + 0x200), &mut text).unwrap();
    assert_eq!(&text, b"0\n");
    let file = open(&mut f, sysctl, 1);
    f.mem.write(GuestAddr(DATA + 0x200), b"2\n").unwrap();
    assert_eq!(f.ret(WRITE, &[file, DATA + 0x200, 2]), errno(Errno::EINVAL));
    f.mem.write(GuestAddr(DATA + 0x200), b"1\n").unwrap();
    assert_eq!(f.ret(WRITE, &[file, DATA + 0x200, 2]), 2);
    // Set, it lets a user without CAP_SYS_PTRACE take the kernel's faults
    // too; the device and the sysctl stay root's to open.
    assert_eq!(f.ret(117, &[1000, 1000, 1000]), 0);
    let user = f.ret(USERFAULTFD, &[0]);
    assert!((user as i64) >= 0, "{user:#x}");
    assert_eq!(open(&mut f, b"/dev/userfaultfd", 2), errno(Errno::EACCES));
    assert_eq!(open(&mut f, sysctl, 1), errno(Errno::EACCES));
    // What root opened still makes contexts.
    let again = f.ret(IOCTL, &[dev, IOC_NEW, 0]);
    assert!((again as i64) >= 0, "{again:#x}");
}

#[test]
fn uffdio_api_takes_the_features_once() {
    let mut f = fixture();
    let fd = f.ret(USERFAULTFD, &[NONBLOCK]);
    // Nothing but UFFDIO_API before it.
    assert_eq!(f.register(fd, AREA, PAGE), errno(Errno::EINVAL));
    assert_eq!(f.ret(0, &[fd, ARG, 32]), errno(Errno::EINVAL));
    assert_eq!(
        f.ioctl(fd, API, &[0xab, 0, 7]),
        (errno(Errno::EINVAL), vec![0, 0, 0])
    );
    assert_eq!(
        f.ioctl(fd, API, &[0xaa, 1 << 30, 7]),
        (errno(Errno::EINVAL), vec![0, 0, 0])
    );
    assert_eq!(f.ret(16, &[fd, API, 0]), errno(Errno::EFAULT));
    let (ret, out) = f.ioctl(fd, API, &[0xaa, SIGBUS | THREAD_ID, 0]);
    assert_eq!(ret, 0);
    assert_eq!(out, vec![0xaa, 0x7_ffff, 1 << 63 | 1 << 10 | 3]);
    assert_eq!(
        f.ioctl(fd, API, &[0xaa, 0, 0]),
        (errno(Errno::EINVAL), vec![0, 0, 0])
    );
    assert_eq!(f.ioctl(fd, 0xc018_aa3e, &[0, 0, 0]).0, errno(Errno::EINVAL));
    assert!(
        f.fdinfo(fd)
            .ends_with("pending:\t0\ntotal:\t0\nAPI:\taa:80000180:80000000000007ff\n")
    );
    // Read, write and seek of the file.
    assert_eq!(f.ret(0, &[fd, ARG, 32]), errno(Errno::EAGAIN));
    assert_eq!(f.ret(0, &[fd, ARG, 31]), errno(Errno::EINVAL));
    assert_eq!(f.ret(1, &[fd, ARG, 32]), errno(Errno::EBADF));
    assert_eq!(f.ret(8, &[fd, 10, 0]), 0);
    let link = format!("/proc/self/fd/{fd}\0");
    f.mem.write(GuestAddr(DATA), link.as_bytes()).unwrap();
    let n = f.ret(89, &[DATA, DATA + 0x100, 64]);
    let mut target = vec![0; n as usize];
    f.mem.read(GuestAddr(DATA + 0x100), &mut target).unwrap();
    assert_eq!(target, b"anon_inode:[userfaultfd]");
    // An anonymous inode of its own (`anon_inode_create_getfile`): another
    // userfaultfd has another, neither 0, and both are the maker's.
    let other = f.ready(0, 0);
    let inode = |f: &mut Fixture, fd: u64| {
        assert_eq!(f.ret(5, &[fd, ARG, 0]), 0);
        let mut mode = [0; 4];
        f.mem.read(GuestAddr(ARG + 24), &mut mode).unwrap();
        assert_eq!(u32::from_le_bytes(mode), 0o600);
        f.mem.read_u64(GuestAddr(ARG + 8)).unwrap()
    };
    let (one, two) = (inode(&mut f, fd), inode(&mut f, other));
    assert!(one != 0 && two != 0 && one != two, "{one} {two}");
}

#[test]
fn uffdio_register_checks_the_range_and_its_vmas() {
    let mut f = fixture();
    let fd = f.ready(0, 0);
    let einval = errno(Errno::EINVAL);
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, PAGE, 0, 0]).0, einval);
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, PAGE, 8, 0]).0, einval);
    // The minor mode is not offered.
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, PAGE, 4, 0]).0, einval);
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA + 1, PAGE, 1, 0]).0, einval);
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, PAGE + 1, 1, 0]).0, einval);
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, 0, 1, 0]).0, einval);
    assert_eq!(f.ioctl(fd, REGISTER, &[0x1000, PAGE, 1, 0]).0, einval);
    assert_eq!(f.ioctl(fd, REGISTER, &[1 << 47, PAGE, 1, 0]).0, einval);
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, !0xfff, 1, 0]).0, einval);
    assert_eq!(f.ioctl(fd, REGISTER, &[0x4000_0000, PAGE, 1, 0]).0, einval);
    assert_eq!(f.ret(16, &[fd, REGISTER, 0]), errno(Errno::EFAULT));
    let (ret, out) = f.ioctl(fd, REGISTER, &[AREA + PAGE, 2 * PAGE, 1, 0]);
    assert_eq!((ret, out[3]), (0, 0x13c));
    assert!(f.userfault(AREA).is_none());
    assert_eq!(f.userfault(AREA + PAGE).map(|u| u.modes), Some(1));
    assert!(f.userfault(AREA + 3 * PAGE).is_none());
    // `um` in smaps, and a VMA of its own.
    let view = f.mem.view();
    let vma = view.vma_from(AREA + PAGE).unwrap();
    assert_eq!((vma.start, vma.end), (AREA + PAGE, AREA + 3 * PAGE));
    assert_ne!(vma.flags & paludarium_mmu::vm::UFFD_MISSING, 0);
    assert_eq!(f.register(fd, AREA + PAGE, 2 * PAGE), 0);
    // Another userfaultfd's range is busy, and not its to unregister.
    let other = f.ready(0, 0);
    assert_eq!(f.register(other, AREA, 2 * PAGE), errno(Errno(16)));
    assert_eq!(f.ioctl(other, UNREGISTER, &[AREA + PAGE, PAGE]).0, einval);
    assert_eq!(f.register(other, AREA + 4 * PAGE, PAGE), 0);
    assert!(f.userfault(AREA + 4 * PAGE).is_some());
    // Closing it takes its registration away.
    assert_eq!(f.ret(3, &[other]), 0);
    assert!(f.userfault(AREA + 4 * PAGE).is_none());
    assert_eq!(f.ioctl(fd, UNREGISTER, &[AREA + 1, PAGE]).0, einval);
    assert_eq!(f.ioctl(fd, UNREGISTER, &[0x4000_0000, PAGE]).0, einval);
    assert_eq!(f.ret(16, &[fd, UNREGISTER, 0]), errno(Errno::EFAULT));
    assert_eq!(f.ioctl(fd, UNREGISTER, &[AREA, 8 * PAGE]).0, 0);
    assert!(f.userfault(AREA + PAGE).is_none());
    let vma = view.vma_from(AREA).unwrap();
    assert_eq!((vma.start, vma.end), (AREA, AREA + 8 * PAGE));
}

#[test]
fn uffdio_copy_and_zeropage_fill_missing_pages() {
    let mut f = fixture();
    let fd = f.ready(0, 0);
    assert_eq!(f.register(fd, AREA + PAGE, 3 * PAGE), 0);
    f.mem.write(GuestAddr(SRC), &[b'c'; PAGE as usize]).unwrap();
    let einval = errno(Errno::EINVAL);
    assert_eq!(f.ioctl(fd, COPY, &[AREA + PAGE, SRC, PAGE, 4, 0]).0, einval);
    assert_eq!(
        f.ioctl(fd, COPY, &[AREA + PAGE + 8, SRC, PAGE, 0, 0]).0,
        einval
    );
    assert_eq!(
        f.ioctl(fd, COPY, &[AREA + PAGE, SRC, PAGE + 1, 0, 0]).0,
        einval
    );
    assert_eq!(f.ret(16, &[fd, COPY, 0]), errno(Errno::EFAULT));
    // UFFDIO_COPY_MODE_WP needs a range registered for it.
    assert_eq!(
        f.ioctl(fd, COPY, &[AREA + PAGE, SRC, PAGE, 2, 0]),
        (einval, vec![AREA + PAGE, SRC, PAGE, 2, einval])
    );
    let enoent = errno(Errno::ENOENT);
    assert_eq!(f.ioctl(fd, COPY, &[AREA, SRC, PAGE, 0, 0]).0, enoent);
    assert_eq!(
        f.ioctl(fd, COPY, &[AREA + 3 * PAGE, SRC, 2 * PAGE, 0, 0]).1[4],
        enoent
    );
    assert_eq!(
        f.ioctl(fd, COPY, &[AREA + PAGE, 0x4000_0000, PAGE, 0, 0]).1[4],
        errno(Errno::EFAULT)
    );
    assert_eq!(
        f.ioctl(fd, COPY, &[AREA + PAGE, SRC + 1, PAGE, 0, 0]),
        (0, vec![AREA + PAGE, SRC + 1, PAGE, 0, PAGE])
    );
    let mut byte = [0];
    f.mem.read(GuestAddr(AREA + PAGE), &mut byte).unwrap();
    assert_eq!(byte, [b'c']);
    let eexist = errno(Errno::EEXIST);
    assert_eq!(
        f.ioctl(fd, COPY, &[AREA + PAGE, SRC, PAGE, 0, 0]).1[4],
        eexist
    );
    assert_eq!(f.ioctl(fd, ZEROPAGE, &[AREA + PAGE, PAGE, 2, 0]).0, einval);
    assert_eq!(f.ret(16, &[fd, ZEROPAGE, 0]), errno(Errno::EFAULT));
    assert_eq!(
        f.ioctl(fd, ZEROPAGE, &[AREA + 3 * PAGE, PAGE, 0, 0]),
        (0, vec![AREA + 3 * PAGE, PAGE, 0, PAGE])
    );
    assert_eq!(
        f.mem.page_state(GuestAddr(AREA + 3 * PAGE)),
        Some(paludarium_mmu::PageState::Zero)
    );
    // Stopped short: EAGAIN, with what it filled.
    assert_eq!(
        f.ioctl(fd, COPY, &[AREA + 2 * PAGE, SRC, 2 * PAGE, 1, 0]),
        (
            errno(Errno::EAGAIN),
            vec![AREA + 2 * PAGE, SRC, 2 * PAGE, 1, PAGE]
        )
    );
    assert_eq!(
        f.ioctl(fd, ZEROPAGE, &[AREA + PAGE, PAGE, 0, 0]).1[3],
        eexist
    );
    assert_eq!(f.ioctl(fd, WAKE, &[AREA, 0]).0, einval);
    assert_eq!(f.ioctl(fd, WAKE, &[AREA, PAGE]).0, 0);
    assert_eq!(f.ret(16, &[fd, WAKE, 0]), errno(Errno::EFAULT));
}

#[test]
fn a_fault_on_a_missing_page_waits_or_raises_sigbus() {
    let mut f = fixture();
    let fd = f.ready(NONBLOCK, SIGBUS | EXACT_ADDRESS);
    assert_eq!(f.register(fd, AREA, PAGE), 0);
    assert_eq!(
        f.mem.userfault_at(GuestAddr(AREA + 5)),
        f.userfault(AREA).map(|u| u.context)
    );
    // A system call's copy there is EFAULT.
    assert_eq!(f.ret(0, &[fd, AREA, 32]), errno(Errno::EAGAIN));
    assert_eq!(f.ret(1, &[1, AREA, 1]), errno(Errno::EFAULT));
    assert_eq!(
        f.fault(AREA + 5, true),
        Next::Exit(ExitStatus::Signaled(signal::SIGBUS))
    );
    // A write the protection refuses is SIGSEGV, not a wait.
    let mut f = fixture();
    let fd = f.ready(0, 0);
    assert_eq!(f.register(fd, AREA, PAGE), 0);
    assert_eq!(f.ret(10, &[AREA, PAGE, 1]), 0);
    assert_eq!(
        f.fault(AREA, true),
        Next::Exit(ExitStatus::Signaled(signal::SIGSEGV))
    );
    // A pending signal ends the wait at once, and takes its fault away;
    // the signal is delivered, here its default action.
    let mut f = fixture();
    let fd = f.ready(NONBLOCK, THREAD_ID);
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    let context = crate::userfaultfd::find(f.userfault(AREA).unwrap().context).unwrap();
    crate::signals::queue(
        &mut f.thread.state,
        crate::signals::PendingSignal::user(10, 0),
    );
    assert_eq!(
        f.fault(AREA + PAGE + 9, false),
        Next::Exit(ExitStatus::Signaled(10))
    );
    assert_eq!(crate::userfaultfd::tests::counts(&context), (0, 0));
    // Closing the file takes the registration away.
    let mut f = fixture();
    let fd = f.ready(0, 0);
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    assert!(f.mem.userfault_at(GuestAddr(AREA + PAGE)).is_some());
    assert_eq!(f.ret(3, &[fd]), 0);
    assert!(f.mem.userfault_at(GuestAddr(AREA + PAGE)).is_none());
}

fn readiness(f: &Fixture, fd: u64) -> u32 {
    f.kernel
        .files
        .descriptor(fd)
        .unwrap()
        .file
        .readiness()
        .unwrap()
        .0
}

#[test]
fn a_read_takes_the_faults_in_turn() {
    let mut f = fixture();
    let fd = f.ready(NONBLOCK, THREAD_ID);
    assert_eq!(f.register(fd, AREA, 4 * PAGE), 0);
    let id = f.userfault(AREA).unwrap().context;
    let context = crate::userfaultfd::find(id).unwrap();
    for (n, address) in [(0, AREA), (1, AREA + PAGE), (0, AREA + 2 * PAGE)] {
        crate::userfaultfd::tests::queue(&context, address, n, 7);
    }
    assert_ne!(readiness(&f, fd) & 1, 0);
    assert!(f.fdinfo(fd).contains("pending:\t3\ntotal:\t3\n"));
    // A read of more than one message takes both, a short one none.
    assert_eq!(f.ret(0, &[fd, ARG, 40]), 32);
    let mut message = [0u8; 32];
    f.mem.read(GuestAddr(ARG), &mut message).unwrap();
    assert_eq!(message[0], 0x12);
    assert_eq!(
        u64::from_le_bytes(message[16..24].try_into().unwrap()),
        AREA
    );
    assert_eq!(u32::from_le_bytes(message[24..28].try_into().unwrap()), 7);
    assert!(f.fdinfo(fd).contains("pending:\t2\ntotal:\t3\n"));
    // One that cannot be copied out is lost.
    assert_eq!(f.ret(0, &[fd, 0x4000_0000, 32]), errno(Errno::EFAULT));
    assert!(f.fdinfo(fd).contains("pending:\t1\ntotal:\t3\n"));
    // readv takes them as read does.
    let iov = [ARG + 0x100, 64u64];
    let bytes: Vec<u8> = iov.iter().flat_map(|w| w.to_le_bytes()).collect();
    f.mem.write(GuestAddr(ARG + 0x80), &bytes).unwrap();
    assert_eq!(f.ret(19, &[fd, ARG + 0x80, 1]), 32);
    assert!(f.fdinfo(fd).contains("pending:\t0\ntotal:\t3\n"));
    assert_eq!(readiness(&f, fd) & 1, 0);
    assert_eq!(f.ret(19, &[fd, ARG + 0x80, 1]), errno(Errno::EAGAIN));
    // UFFDIO_UNREGISTER ends the waits of the range.
    assert_eq!(f.ioctl(fd, UNREGISTER, &[AREA + PAGE, PAGE]).0, 0);
    assert!(f.fdinfo(fd).contains("pending:\t0\ntotal:\t2\n"));
    assert_eq!(f.ioctl(fd, WAKE, &[AREA, PAGE]).0, 0);
    assert!(f.fdinfo(fd).contains("pending:\t0\ntotal:\t1\n"));
    // A file that blocks polls POLLERR, as one before UFFDIO_API.
    assert_eq!(f.ret(72, &[fd, 4, 0]), 0);
    assert_eq!(readiness(&f, fd), 8);
    // Closing it ends the last.
    assert_eq!(f.ret(3, &[fd]), 0);
    assert_eq!(crate::userfaultfd::tests::counts(&context), (0, 0));
}

#[test]
fn a_child_and_a_moved_mapping_leave_the_registration() {
    let mut f = fixture();
    let fd = f.ready(0, 0);
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    let child = f.mem.fork().unwrap();
    assert!(child.userfault_at(GuestAddr(AREA)).is_none());
    assert!(f.mem.userfault_at(GuestAddr(AREA)).is_some());
    // mremap moves it without its registration (MREMAP_MAYMOVE).
    assert_eq!(f.ret(25, &[AREA, 2 * PAGE, 4 * PAGE, 1, 0]) & 0xfff, 0);
    assert!(f.mem.mappings().all(|m| m.userfault.is_none()));
    // Nor the write protection of its pages, which a child does not get
    // either.
    let mut f = fixture();
    let fd = f.ready(0, 0);
    f.mem.write(GuestAddr(AREA), b"a").unwrap();
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, 2 * PAGE, 2, 0]).0, 0);
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[AREA, PAGE, 1]).0, 0);
    let child = f.mem.fork().unwrap();
    child.write(GuestAddr(AREA), b"b").unwrap();
    assert!(f.mem.write(GuestAddr(AREA), b"b").is_err());
    let moved = f.ret(25, &[AREA, 2 * PAGE, 4 * PAGE, 1, 0]);
    assert_ne!(moved, AREA);
    f.mem.write(GuestAddr(moved), b"c").unwrap();
}

#[test]
fn a_write_to_a_write_protected_page_faults_until_the_protection_ends() {
    let mut f = fixture();
    let fd = f.ready(NONBLOCK, 0);
    // The minor mode is refused, the write-protect mode reports
    // UFFDIO_WRITEPROTECT.
    assert_eq!(
        f.ioctl(fd, REGISTER, &[AREA, PAGE, 4, 0]).0,
        errno(Errno::EINVAL)
    );
    assert_eq!(
        f.ioctl(fd, WRITEPROTECT, &[AREA, PAGE, 1]).0,
        errno(Errno::ENOENT)
    );
    f.mem.write(GuestAddr(AREA), b"a").unwrap();
    let (ret, out) = f.ioctl(fd, REGISTER, &[AREA, 2 * PAGE, 3, 0]);
    assert_eq!((ret, out[3]), (0, 0x17c));
    assert_eq!(
        f.userfault(AREA).map(|u| u.modes),
        Some(Userfault::MISSING | Userfault::WP)
    );
    // The modes and the range are checked, and protecting does not take
    // DONTWAKE.
    for (words, error) in [
        ([AREA, PAGE, 4], Errno::EINVAL),
        ([AREA, PAGE, 3], Errno::EINVAL),
        ([AREA + 1, PAGE, 1], Errno::EINVAL),
        ([AREA, 0, 1], Errno::EINVAL),
        ([AREA, 3 * PAGE, 1], Errno::ENOENT),
    ] {
        assert_eq!(f.ioctl(fd, WRITEPROTECT, &words).0, errno(error));
    }
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[AREA, 2 * PAGE, 1]).0, 0);
    // A system call's write there is EFAULT, its read is not.
    assert_eq!(f.ret(1, &[1, AREA, 1]), 1);
    assert_eq!(f.ret(0, &[fd, AREA, 32]), errno(Errno::EAGAIN));
    // A write faults with the WP flag; the message waits for a read, which
    // a signal does not take away here, as the wait ends at once.
    let id = f.userfault(AREA).unwrap().context;
    let context = crate::userfaultfd::find(id).unwrap();
    crate::signals::queue(
        &mut f.thread.state,
        crate::signals::PendingSignal::user(10, 0),
    );
    let reason = ExitReason::PageFault {
        rip: GuestAddr(0x1234),
        addr: GuestAddr(AREA + 9),
        write: true,
        fetch: false,
        mapped: true,
        present: true,
    };
    assert_eq!(
        f.kernel.handle(&mut f.thread, &f.mem, reason),
        Next::Exit(ExitStatus::Signaled(10))
    );
    assert_eq!(crate::userfaultfd::tests::counts(&context), (0, 0));
    // UFFDIO_WRITEPROTECT that ends the protection wakes the range, unless
    // DONTWAKE.
    let mut f = fixture();
    let fd = f.ready(NONBLOCK, 0);
    f.mem.write(GuestAddr(AREA), b"a").unwrap();
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, PAGE, 2, 0]).0, 0);
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[AREA, PAGE, 1]).0, 0);
    let context = crate::userfaultfd::find(f.userfault(AREA).unwrap().context).unwrap();
    crate::userfaultfd::tests::queue(&context, AREA, 3, 0);
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[AREA, PAGE, 2]).0, 0);
    assert_eq!(crate::userfaultfd::tests::counts(&context), (1, 1));
    f.mem.write(GuestAddr(AREA), b"b").unwrap();
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[AREA, PAGE, 0]).0, 0);
    assert_eq!(crate::userfaultfd::tests::counts(&context), (0, 0));
    // A copy may protect the page it fills; with SIGBUS the write raises it.
    let mut f = fixture();
    let fd = f.ready(0, SIGBUS);
    assert_eq!(
        f.ioctl(fd, COPY, &[AREA, SRC, PAGE, 2, 0]).0,
        errno(Errno::ENOENT)
    );
    assert_eq!(f.register(fd, AREA, PAGE), 0);
    assert_eq!(
        f.ioctl(fd, COPY, &[AREA, SRC, PAGE, 2, 0]).0,
        errno(Errno::EINVAL)
    );
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, PAGE, 3, 0]).0, 0);
    assert_eq!(
        f.ioctl(fd, COPY, &[AREA, SRC, PAGE, 2, 0]),
        (0, vec![AREA, SRC, PAGE, 2, PAGE])
    );
    let mut byte = [0];
    f.mem.read(GuestAddr(AREA), &mut byte).unwrap();
    assert!(f.mem.write(GuestAddr(AREA), b"c").is_err());
    let reason = ExitReason::PageFault {
        rip: GuestAddr(0x1234),
        addr: GuestAddr(AREA),
        write: true,
        fetch: false,
        mapped: true,
        present: true,
    };
    assert_eq!(
        f.kernel.handle(&mut f.thread, &f.mem, reason),
        Next::Exit(ExitStatus::Signaled(signal::SIGBUS))
    );
    // Unregistering ends the protection.
    let mut f = fixture();
    let fd = f.ready(0, 0);
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, PAGE, 2, 0]).0, 0);
    f.mem.write(GuestAddr(AREA), b"d").unwrap();
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[AREA, PAGE, 1]).0, 0);
    assert!(f.mem.write(GuestAddr(AREA), b"e").is_err());
    assert_eq!(f.ioctl(fd, UNREGISTER, &[AREA, PAGE]).0, 0);
    f.mem.write(GuestAddr(AREA), b"e").unwrap();
}

/// Where a `userfaultfd` follows Linux master and the CI runners' Linux 7.0
/// differs, so that no differential case has these.
#[test]
fn a_change_of_the_modes_ends_the_waits_and_a_refused_one_changes_nothing() {
    // A registration with fewer modes takes the others away, and ends the
    // waits in its range; one with more ends none.
    let mut f = fixture();
    let fd = f.ready(NONBLOCK, 0);
    let modes = |f: &Fixture, page: u64| f.userfault(AREA + page * PAGE).map(|u| u.modes);
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, 3 * PAGE, 3, 0]).0, 0);
    let context = crate::userfaultfd::find(f.userfault(AREA).unwrap().context).unwrap();
    for page in 0..3 {
        crate::userfaultfd::tests::queue(&context, AREA + page * PAGE, 0, 0);
    }
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, 3 * PAGE, 3, 0]).0, 0);
    assert_eq!(crate::userfaultfd::tests::counts(&context), (3, 3));
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, 2 * PAGE, 2, 0]).0, 0);
    assert_eq!(
        [0, 1, 2].map(|page| modes(&f, page)),
        [
            Some(Userfault::WP),
            Some(Userfault::WP),
            Some(Userfault::MISSING | Userfault::WP)
        ]
    );
    assert_eq!(crate::userfaultfd::tests::counts(&context), (1, 1));
    // A page that has none is no fault any more.
    assert!(f.mem.write(GuestAddr(AREA), b"a").is_ok());
    crate::userfaultfd::tests::queue(&context, AREA, 3, 0);
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, PAGE, 3, 0]).0, 0);
    assert_eq!(crate::userfaultfd::tests::counts(&context), (2, 2));
    // One without the write-protect mode is refused for the whole range,
    // which then must be unregistered first.
    assert_eq!(
        f.ioctl(fd, REGISTER, &[AREA, 4 * PAGE, 1, 0]).0,
        errno(Errno(16))
    );
    assert_eq!(modes(&f, 2), Some(Userfault::MISSING | Userfault::WP));
    assert_eq!(modes(&f, 3), None);
    assert_eq!(crate::userfaultfd::tests::counts(&context), (2, 2));
    // Unregistering ends the waits of a range registered for write
    // protection alone too.
    crate::userfaultfd::tests::queue(&context, AREA + PAGE, 3, 0);
    assert_eq!(f.ioctl(fd, UNREGISTER, &[AREA + PAGE, PAGE]).0, 0);
    assert_eq!(crate::userfaultfd::tests::counts(&context), (2, 2));

    // UFFDIO_WRITEPROTECT over a VMA that is not registered for write
    // protection changes none of those before it.
    let mut f = fixture();
    let fd = f.ready(NONBLOCK, 0);
    f.mem.write(GuestAddr(AREA), b"a").unwrap();
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, PAGE, 2, 0]).0, 0);
    let past = |mode| [AREA, 2 * PAGE, mode];
    let enoent = errno(Errno::ENOENT);
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &past(1)).0, enoent);
    assert!(f.mem.write(GuestAddr(AREA), b"b").is_ok());
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[AREA, PAGE, 1]).0, 0);
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &past(0)).0, enoent);
    assert!(f.mem.write(GuestAddr(AREA), b"c").is_err());

    // Memory below `vm.mmap_min_addr` is registered as any other.
    let low = 0x1000;
    assert!(low < f.mem.min_addr());
    f.mem
        .map(
            Some(GuestAddr(low)),
            PAGE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    assert_eq!(f.register(fd, low, PAGE), 0);
    assert_eq!(f.ioctl(fd, COPY, &[low, SRC, PAGE, 0, 0]).0, 0);
    assert_eq!(f.ioctl(fd, UNREGISTER, &[low, PAGE]).0, 0);
}

#[test]
fn uffdio_poison_poisons_pages_that_have_none() {
    let mut f = fixture();
    let fd = f.ready(0, FEATURE_POISON);
    // A range no userfaultfd registered.
    assert_eq!(
        f.ioctl(fd, POISON, &[AREA, PAGE, 0, 0]),
        (
            errno(Errno::ENOENT),
            vec![AREA, PAGE, 0, errno(Errno::ENOENT)]
        )
    );
    f.mem.write(GuestAddr(AREA + PAGE), b"x").unwrap();
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    // DONTWAKE is the only mode, and the range is whole pages.
    assert_eq!(
        f.ioctl(fd, POISON, &[AREA, PAGE, 2, 0]).0,
        errno(Errno::EINVAL)
    );
    assert_eq!(
        f.ioctl(fd, POISON, &[AREA + 1, PAGE, 0, 0]).0,
        errno(Errno::EINVAL)
    );
    // It stops at a page that has an entry, short of the range.
    assert_eq!(
        f.ioctl(fd, POISON, &[AREA, 2 * PAGE, 0, 0]),
        (errno(Errno::EAGAIN), vec![AREA, 2 * PAGE, 0, PAGE])
    );
    // A zero page does not replace the poison.
    assert_eq!(
        f.ioctl(fd, ZEROPAGE, &[AREA, PAGE, 0, 0]).1[3],
        errno(Errno::EEXIST)
    );
    // A system call's copy is EFAULT, MADV_POPULATE_READ EHWPOISON.
    assert_eq!(f.ret(1, &[1, AREA, 1]), errno(Errno::EFAULT));
    assert_eq!(f.ret(28, &[AREA, PAGE, 22]), errno(Errno(133)));
    // An access raises SIGBUS with BUS_MCEERR_AR and the page's shift.
    let act = DATA + 0x200;
    let words: Vec<u8> = [0x5000u64, 0x0400_0004, 0x5100, 0]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    f.mem.write(GuestAddr(act), &words).unwrap();
    assert_eq!(f.ret(13, &[7, act, 0, 8]), 0);
    f.thread.cpu.gpr[reg::RSP] = DATA + 0x6000;
    let reason = ExitReason::BusError {
        rip: GuestAddr(0x1234),
        addr: GuestAddr(AREA + 5),
        write: false,
        fetch: false,
        present: false,
        poison: true,
    };
    assert_eq!(f.kernel.handle(&mut f.thread, &f.mem, reason), Next::Resume);
    let mut info = [0u8; 32];
    f.mem
        .read(GuestAddr(f.thread.cpu.gpr[reg::RSI]), &mut info)
        .unwrap();
    assert_eq!(info[0..4], 7u32.to_le_bytes());
    assert_eq!(info[8..12], 4u32.to_le_bytes());
    assert_eq!(info[16..24], (AREA + 5).to_le_bytes());
    assert_eq!(info[24..26], 12u16.to_le_bytes());
    // The poison outlasts the registration; MADV_DONTNEED ends it.
    assert_eq!(f.ioctl(fd, UNREGISTER, &[AREA, 2 * PAGE]).0, 0);
    assert!(f.mem.read(GuestAddr(AREA), &mut [0]).unwrap_err().poison);
    assert_eq!(f.ret(28, &[AREA, PAGE, 4]), 0);
    f.mem.read(GuestAddr(AREA), &mut [0]).unwrap();
    // A copy replaces the poison (the read left a page to discard first).
    assert_eq!(f.ret(28, &[AREA, PAGE, 4]), 0);
    assert_eq!(f.register(fd, AREA, PAGE), 0);
    assert_eq!(f.ioctl(fd, POISON, &[AREA, PAGE, 0, 0]).0, 0);
    f.mem.write(GuestAddr(SRC), b"q").unwrap();
    assert_eq!(f.ioctl(fd, COPY, &[AREA, SRC, PAGE, 0, 0]).1[4], PAGE);
    let mut byte = [0];
    f.mem.read(GuestAddr(AREA), &mut byte).unwrap();
    assert_eq!(byte, *b"q");
}

#[test]
fn uffdio_move_moves_private_anonymous_pages_into_a_registered_range() {
    let mut f = fixture();
    let fd = f.ready(0, 0);
    assert_eq!(f.register(fd, AREA, 4 * PAGE), 0);
    let src = AREA + 4 * PAGE;
    f.mem.write(GuestAddr(src), b"x").unwrap();
    f.mem.write(GuestAddr(src + PAGE), b"y").unwrap();
    let einval = errno(Errno::EINVAL);
    // Modes it knows, and whole pages.
    assert_eq!(f.ioctl(fd, MOVE, &[AREA, src, PAGE, 4, 0]).0, einval);
    assert_eq!(f.ioctl(fd, MOVE, &[AREA, src + 1, PAGE, 0, 0]).0, einval);
    assert_eq!(f.ioctl(fd, MOVE, &[AREA, src, 0, 0, 0]).0, einval);
    // A start in no VMA is ENOENT; a destination not registered EINVAL.
    assert_eq!(
        f.ioctl(fd, MOVE, &[AREA, 0x30_0000, PAGE, 0, 0]).1[4],
        errno(Errno::ENOENT)
    );
    assert_eq!(
        f.ioctl(fd, MOVE, &[src + 2 * PAGE, src, PAGE, 0, 0]).1[4],
        einval
    );
    // A page moves, with its contents, and the source has none.
    assert_eq!(
        f.ioctl(fd, MOVE, &[AREA, src, PAGE, 0, 0]),
        (0, vec![AREA, src, PAGE, 0, PAGE])
    );
    let mut byte = [0];
    f.mem.read(GuestAddr(AREA), &mut byte).unwrap();
    assert_eq!(byte, *b"x");
    // A destination page that has one is EEXIST, a source page with none
    // ENOENT, unless holes are allowed, which count as moved.
    assert_eq!(
        f.ioctl(fd, MOVE, &[AREA, src + PAGE, PAGE, 0, 0]).1[4],
        errno(Errno::EEXIST)
    );
    assert_eq!(
        f.ioctl(fd, MOVE, &[AREA + PAGE, src, PAGE, 0, 0]).1[4],
        errno(Errno::ENOENT)
    );
    assert_eq!(
        f.ioctl(fd, MOVE, &[AREA + PAGE, src, 2 * PAGE, 2, 0]),
        (0, vec![AREA + PAGE, src, 2 * PAGE, 2, 2 * PAGE])
    );
    f.mem.read(GuestAddr(AREA + 2 * PAGE), &mut byte).unwrap();
    assert_eq!(byte, *b"y");
    // A range past its VMA is EINVAL, written back as well.
    f.mem.write(GuestAddr(src + 2 * PAGE), b"z").unwrap();
    assert_eq!(
        f.ioctl(fd, MOVE, &[AREA + 3 * PAGE, src + 2 * PAGE, 2 * PAGE, 0, 0]),
        (
            einval,
            vec![AREA + 3 * PAGE, src + 2 * PAGE, 2 * PAGE, 0, einval]
        )
    );
    // A move that stops short is EAGAIN, with the bytes it moved.
    f.mem.write(GuestAddr(src), b"v").unwrap();
    f.mem.write(GuestAddr(src + PAGE), b"w").unwrap();
    assert_eq!(
        f.ioctl(fd, MOVE, &[AREA + PAGE, src, 2 * PAGE, 1, 0]),
        (
            errno(Errno::EAGAIN),
            vec![AREA + PAGE, src, 2 * PAGE, 1, PAGE]
        )
    );
    f.mem.read(GuestAddr(AREA + PAGE), &mut byte).unwrap();
    assert_eq!(byte, *b"v");
    // Both VMAs need the same protection.
    f.mem
        .protect(GuestAddr(src + 2 * PAGE), PAGE, Prot::READ)
        .unwrap();
    assert_eq!(
        f.ioctl(fd, MOVE, &[AREA + 3 * PAGE, src + 2 * PAGE, PAGE, 0, 0])
            .1[4],
        einval
    );
}

#[test]
fn uffdio_continue_maps_a_memfd_page_registered_for_minor_faults() {
    let mut f = fixture();
    let fd = f.ready(0, 0);
    // A memfd of two pages, the second written, mapped shared.
    f.mem.write(GuestAddr(DATA), b"uffd\0").unwrap();
    let file = f.ret(319, &[DATA, 0]);
    assert!((file as i64) >= 0, "{file:#x}");
    assert_eq!(f.ret(77, &[file, 2 * PAGE]), 0);
    f.mem.write(GuestAddr(SRC), b"m").unwrap();
    assert_eq!(f.ret(18, &[file, SRC, 1, PAGE]), 1);
    let at = f.ret(9, &[0, 3 * PAGE, 3, 1, file, 0]);
    assert!((at as i64) > 0, "{at:#x}");
    // The minor mode, which adds UFFDIO_CONTINUE to the ioctls.
    let (ret, out) = f.ioctl(fd, REGISTER, &[at, 3 * PAGE, 4, 0]);
    assert_eq!((ret, out[3]), (0, 0x1bc));
    let einval = errno(Errno::EINVAL);
    assert_eq!(f.ioctl(fd, CONTINUE, &[at, PAGE, 4, 0]).0, einval);
    // A write-protecting continue needs the range registered for it.
    assert_eq!(f.ioctl(fd, CONTINUE, &[at + PAGE, PAGE, 2, 0]).1[3], einval);
    // A hole is EFAULT, and so is a page past the file's end, which
    // Linux 7.0 gives EINVAL. A fill there is ENOMEM, before its source is
    // looked at, where 7.0 gives EFAULT.
    for (cmd, words) in [
        (COPY, vec![at + 2 * PAGE, 0, PAGE, 0, 0]),
        (ZEROPAGE, vec![at + 2 * PAGE, PAGE, 0, 0]),
    ] {
        let (ret, out) = f.ioctl(fd, cmd, &words);
        let enomem = errno(Errno::ENOMEM);
        assert_eq!((ret, out[words.len() - 1]), (enomem, enomem));
    }
    assert_eq!(
        f.ioctl(fd, CONTINUE, &[at, PAGE, 0, 0]).1[3],
        errno(Errno::EFAULT)
    );
    assert_eq!(
        f.ioctl(fd, CONTINUE, &[at + 2 * PAGE, PAGE, 0, 0]).1[3],
        errno(Errno::EFAULT)
    );
    assert_eq!(
        f.ioctl(fd, CONTINUE, &[at + PAGE, PAGE, 0, 0]),
        (0, vec![at + PAGE, PAGE, 0, PAGE])
    );
    let mut byte = [0];
    f.mem.read(GuestAddr(at + PAGE), &mut byte).unwrap();
    assert_eq!(byte, *b"m");
    assert_eq!(
        f.ioctl(fd, CONTINUE, &[at + PAGE, PAGE, 0, 0]).1[3],
        errno(Errno::EEXIST)
    );
}

/// A `UFFDIO_ZEROPAGE` past a shmem file's end is `ENOMEM` in a shared
/// mapping, where Linux 7.0 gives `EFAULT`, and `EFAULT` in a private one.
#[test]
fn uffdio_zeropage_past_a_file_s_end_is_enomem_in_a_shared_mapping() {
    let mut f = fixture();
    let fd = f.ready(0, 0);
    f.mem.write(GuestAddr(DATA), b"uffd\0").unwrap();
    let file = f.ret(319, &[DATA, 0]);
    assert!((file as i64) >= 0, "{file:#x}");
    assert_eq!(f.ret(77, &[file, PAGE]), 0);
    for (flags, error) in [(1, Errno::ENOMEM), (2, Errno::EFAULT)] {
        let at = f.ret(9, &[0, 2 * PAGE, 3, flags, file, 0]);
        assert!((at as i64) > 0, "{at:#x}");
        assert_eq!(f.register(fd, at, 2 * PAGE), 0);
        let (ret, out) = f.ioctl(fd, ZEROPAGE, &[at + PAGE, PAGE, 0, 0]);
        assert_eq!((ret, out[3]), (errno(error), errno(error)), "{flags}");
        assert_eq!(f.ioctl(fd, ZEROPAGE, &[at, PAGE, 0, 0]).0, 0, "{flags}");
    }
}

/// A `UFFDIO_ZEROPAGE` in a private mapping of a shmem file maps the zero
/// page, as in private anonymous memory: `pagemap` shows the same entry,
/// `smaps` no resident page, and a poison there is `EEXIST`.
#[test]
fn uffdio_zeropage_maps_the_zero_page_in_a_private_shmem_mapping() {
    let mut f = fixture();
    let fd = f.ready(0, FEATURE_POISON);
    f.mem.write(GuestAddr(DATA), b"uffd\0").unwrap();
    let file = f.ret(319, &[DATA, 0]);
    assert_eq!(f.ret(77, &[file, 2 * PAGE]), 0);
    let poisoned = f.ret(9, &[0, PAGE, 3, 2, file, PAGE]);
    assert_eq!(f.register(fd, poisoned, PAGE), 0);
    assert_eq!(f.ioctl(fd, POISON, &[poisoned, PAGE, 0, 0]).0, 0);
    assert_eq!(
        f.ioctl(fd, ZEROPAGE, &[poisoned, PAGE, 0, 0]).1[3],
        errno(Errno::EEXIST)
    );
    let shmem = f.ret(9, &[0, PAGE, 3, 2, file, 0]);
    let anonymous = f.ret(9, &[0, PAGE, 3, 0x22, u64::MAX, 0]);
    for at in [shmem, anonymous] {
        assert!((at as i64) > 0, "{at:#x}");
        assert_eq!(f.register(fd, at, PAGE), 0);
        assert_eq!(f.ioctl(fd, ZEROPAGE, &[at, PAGE, 0, 0]).0, 0);
    }
    let view = f.mem.view();
    assert_eq!(view.pagemap(shmem, 1), view.pagemap(anonymous, 1));
    assert_eq!(view.usage(shmem, shmem + PAGE).unwrap().resident, 0);
    // A write then makes a page of its own, of zeros.
    drop(view);
    f.mem.write(GuestAddr(shmem + 1), b"z").unwrap();
    let mut bytes = [1; 2];
    f.mem.read(GuestAddr(shmem), &mut bytes).unwrap();
    assert_eq!(bytes, *b"\0z");
}

#[test]
fn a_guard_install_stops_at_a_shmem_marker_its_zap_keeps() {
    let mut f = fixture();
    let fd = f.ready(NONBLOCK, 0);
    f.mem.write(GuestAddr(DATA), b"uffd\0").unwrap();
    let file = f.ret(319, &[DATA, 0]);
    assert_eq!(f.ret(77, &[file, 3 * PAGE]), 0);
    let at = f.ret(9, &[0, 3 * PAGE, 3, 1, file, 0]);
    assert!((at as i64) > 0, "{at:#x}");
    assert_eq!(f.ioctl(fd, REGISTER, &[at, 3 * PAGE, 2, 0]).0, 0);
    // The second page has an entry, the third none; both are protected.
    f.mem.write(GuestAddr(at + PAGE), b"w").unwrap();
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[at + PAGE, 2 * PAGE, 1]).0, 0);
    // The first page takes a guard; the zap leaves a marker for the
    // protected entry, and the install stops there, to be restarted.
    assert_eq!(
        f.mem.guard(GuestAddr(at), at + 3 * PAGE, true),
        Err(paludarium_mmu::GUARD_RESTART)
    );
    assert!(f.mem.has_guards(GuestAddr(at), at + PAGE));
    assert!(!f.mem.has_guards(GuestAddr(at + PAGE), at + 3 * PAGE));
    let pagemap = f.mem.view().pagemap(at, 3).unwrap();
    let (present, uffd_wp) = (1 << 63, 1 << 57);
    assert_eq!(
        pagemap.iter().map(|e| e & uffd_wp != 0).collect::<Vec<_>>(),
        [false, true, true]
    );
    assert!(pagemap.iter().all(|e| e & present == 0), "{pagemap:x?}");
    // Its contents stay in the file.
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[at + PAGE, 2 * PAGE, 0]).0, 0);
    let mut byte = [0];
    f.mem.read(GuestAddr(at + PAGE), &mut byte).unwrap();
    assert_eq!(byte, *b"w");
    // With no marker left, the install takes the rest.
    assert_eq!(f.mem.guard(GuestAddr(at), at + 3 * PAGE, true), Ok(()));
    assert!(f.mem.has_guards(GuestAddr(at + 2 * PAGE), at + 3 * PAGE));
}

#[test]
fn wp_unpopulated_protects_the_pages_that_have_none() {
    let mut f = fixture();
    let protected = |f: &Fixture, addr: u64| {
        f.mem
            .userfault_for(GuestAddr(addr), true, false)
            .map(|(_, reason)| reason)
    };
    // Without the feature, a page with no entry is not protected.
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, 2 * PAGE, 2, 0]).0, 0);
    assert_eq!(f.userfault(AREA).map(|u| u.modes), Some(Userfault::WP));
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[AREA, 2 * PAGE, 1]).0, 0);
    assert_eq!(protected(&f, AREA), None);
    assert_eq!(f.ret(3, &[fd]), 0);
    // With it, the registration has it, and the protection marks them.
    let fd = f.ready(NONBLOCK, WP_UNPOPULATED);
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, 2 * PAGE, 2, 0]).0, 0);
    assert_eq!(
        f.userfault(AREA).map(|u| u.modes),
        Some(Userfault::WP | Userfault::WP_UNPOPULATED)
    );
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[AREA, 2 * PAGE, 1]).0, 0);
    assert_eq!(protected(&f, AREA + PAGE), Some(UserfaultReason::Protected));
    assert!(f.mem.write(GuestAddr(AREA + PAGE), b"a").is_err());
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[AREA, 2 * PAGE, 0]).0, 0);
    f.mem.write(GuestAddr(AREA), b"a").unwrap();
}

/// Memory core mm does not back itself, as an AIO ring, is not registered
/// even so (Linux master's `vma_is_mm_backed`; 7.0 registers it).
#[test]
fn wp_async_takes_no_special_mapping() {
    let mut f = fixture();
    f.mem.write_u64(GuestAddr(SRC), 0).unwrap();
    assert_eq!(f.ret(206, &[1, SRC]), 0); // io_setup
    let ring = f.mem.read_u64(GuestAddr(SRC)).unwrap();
    let fd = f.ready(NONBLOCK, WP_ASYNC);
    assert_eq!(
        f.ioctl(fd, REGISTER, &[ring, PAGE, 2, 0]).0,
        errno(Errno::EINVAL)
    );
}

#[test]
fn wp_async_clears_the_protection_a_write_meets() {
    let mut f = fixture();
    // It brings WP_UNPOPULATED, which the context then has.
    let fd = f.ready(NONBLOCK, WP_ASYNC);
    assert!(
        f.fdinfo(fd)
            .ends_with("API:\taa:8000a000:80000000000007ff\n")
    );
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, 2 * PAGE, 2, 0]).0, 0);
    assert_eq!(
        f.userfault(AREA).map(|u| u.modes),
        Some(Userfault::WP | Userfault::WP_UNPOPULATED | Userfault::WP_ASYNC)
    );
    f.mem.write(GuestAddr(AREA), b"a").unwrap();
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[AREA, 2 * PAGE, 1]).0, 0);
    assert!(f.mem.check_write(GuestAddr(AREA), 1).is_ok());
    // A write to the page with an entry, and to the one with a marker,
    // goes on, and nothing waits.
    f.mem.write(GuestAddr(AREA), b"b").unwrap();
    f.mem.write(GuestAddr(AREA + PAGE), b"c").unwrap();
    assert_eq!(f.mem.userfault_for(GuestAddr(AREA), true, false), None);
    assert_eq!(f.ret(0, &[fd, ARG, 32]), errno(Errno::EAGAIN));
    let mut bytes = [0; 1];
    f.mem.read(GuestAddr(AREA + PAGE), &mut bytes).unwrap();
    assert_eq!(bytes, *b"c");
    // The missing mode with it takes private anonymous memory as before.
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, 2 * PAGE, 3, 0]).0, 0);
}

/// The event, first word and second word of a message.
fn event_of(message: &[u8; 32]) -> (u8, u64, u64, u64) {
    let word = |at: usize| u64::from_le_bytes(message[at..at + 8].try_into().unwrap());
    (message[0], word(8), word(16), word(24))
}

#[test]
fn an_event_is_read_after_the_faults_and_holds_the_changes_back() {
    use crate::userfaultfd::tests::{changing, queue, queue_events, unmap_events};
    let mut f = fixture();
    let fd = f.ready(NONBLOCK, EVENT_UNMAP | EVENT_REMOVE | EVENT_REMAP);
    assert!(f.fdinfo(fd).contains("API:\taa:8000004c:"));
    // Two ranges of one context make one event of the whole unmap.
    assert_eq!(f.register(fd, AREA, PAGE), 0);
    assert_eq!(f.register(fd, AREA + 2 * PAGE, PAGE), 0);
    let context = crate::userfaultfd::find(f.userfault(AREA).unwrap().context).unwrap();
    let (events, messages) = unmap_events(&f.mem.view(), AREA, AREA + 4 * PAGE);
    assert_eq!(messages.len(), 1);
    assert_eq!(event_of(&messages[0]), (0x16, AREA, AREA + 4 * PAGE, 0));
    assert!(changing(&context));
    // Dropped undelivered, as when the unmap fails, it counts no more.
    drop(events);
    assert!(!changing(&context));
    let (events, _) = unmap_events(&f.mem.view(), AREA, AREA + PAGE);
    let queued = queue_events(events);
    queue(&context, AREA + PAGE, 0, 0);
    assert_ne!(readiness(&f, fd) & 1, 0);
    // Until it is read, the fills, moves and changes of protection are
    // EAGAIN, which the fills and moves write to their last field.
    let again = errno(Errno::EAGAIN);
    let (ret, out) = f.ioctl(fd, COPY, &[AREA, SRC, PAGE, 0, 0]);
    assert_eq!((ret, out[4]), (again, again));
    for cmd in [ZEROPAGE, POISON, CONTINUE] {
        let (ret, out) = f.ioctl(fd, cmd, &[AREA, PAGE, 0, 0]);
        assert_eq!((ret, out[3]), (again, again), "{cmd:#x}");
    }
    let (ret, out) = f.ioctl(fd, MOVE, &[AREA, SRC, PAGE, 0, 0]);
    assert_eq!((ret, out[4]), (again, again));
    assert_eq!(f.ioctl(fd, WRITEPROTECT, &[AREA, PAGE, 0]).0, again);
    // A read takes the fault first, then the event, whose thread goes on.
    assert_eq!(f.ret(0, &[fd, ARG, 64]), 64);
    let mut bytes = [0u8; 64];
    f.mem.read(GuestAddr(ARG), &mut bytes).unwrap();
    let (first, second) = bytes.split_at(32);
    assert_eq!(event_of(first.try_into().unwrap()).0, 0x12);
    assert_eq!(
        event_of(second.try_into().unwrap()),
        (0x16, AREA, AREA + PAGE, 0)
    );
    assert!(queued[0].read());
    assert_eq!(readiness(&f, fd) & 1, 0);
    for queued in queued {
        queued.finish();
    }
    let (ret, out) = f.ioctl(fd, COPY, &[AREA, SRC, PAGE, 0, 0]);
    assert_eq!((ret, out[4]), (0, PAGE));
    // A context without the feature is told nothing.
    let other = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(other, AREA + 4 * PAGE, PAGE), 0);
    let (_, messages) = unmap_events(&f.mem.view(), AREA + 4 * PAGE, AREA + 5 * PAGE);
    assert!(messages.is_empty());
}

#[test]
fn the_changes_wait_until_their_events_are_read() {
    use crate::userfaultfd::tests::{changing, reader};
    let mut f = fixture();
    let fd = f.ready(NONBLOCK, EVENT_UNMAP | EVENT_REMOVE | EVENT_REMAP);
    assert_eq!(f.register(fd, AREA, 4 * PAGE), 0);
    let id = f.userfault(AREA).unwrap().context;
    let context = crate::userfaultfd::find(id).unwrap();
    // A move keeps the registration, and tells of the move, then of the
    // range it left.
    const TO: u64 = 0x60_0000;
    let handler = reader(Arc::clone(&context), 2);
    assert_eq!(f.ret(25, &[AREA, 2 * PAGE, 2 * PAGE, 3, TO]), TO);
    let messages = handler.join().unwrap();
    assert_eq!(event_of(&messages[0]), (0x14, AREA, TO, 2 * PAGE));
    assert_eq!(event_of(&messages[1]), (0x16, AREA, AREA + 2 * PAGE, 0));
    assert_eq!(f.userfault(TO).map(|u| u.context), Some(id));
    assert!(!changing(&context));
    // A discard tells of the range before it drops the pages.
    let handler = reader(Arc::clone(&context), 1);
    assert_eq!(f.ret(28, &[TO, 2 * PAGE, 4]), 0);
    assert_eq!(
        event_of(&handler.join().unwrap()[0]),
        (0x15, TO, TO + 2 * PAGE, 0)
    );
    // A fixed mapping over it unmaps it.
    let handler = reader(Arc::clone(&context), 1);
    assert_eq!(f.ret(9, &[TO, PAGE, 3, 0x32, u64::MAX, 0]), TO);
    assert_eq!(
        event_of(&handler.join().unwrap()[0]),
        (0x16, TO, TO + PAGE, 0)
    );
    // So does munmap, of the whole range it was given.
    let handler = reader(Arc::clone(&context), 1);
    assert_eq!(f.ret(11, &[AREA + PAGE, 4 * PAGE]), 0);
    assert_eq!(
        event_of(&handler.join().unwrap()[0]),
        (0x16, AREA + PAGE, AREA + 5 * PAGE, 0)
    );
    assert!(!changing(&context));
}

/// A `munmap` that fails tells nobody of it and holds no change back, as
/// Linux master's `userfaultfd_unmap_abort`; Linux 7.0 tells of it.
#[test]
fn a_refused_unmap_makes_no_event() {
    let mut f = fixture();
    let fd = f.ready(NONBLOCK, EVENT_UNMAP);
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    let context = crate::userfaultfd::find(f.userfault(AREA).unwrap().context).unwrap();
    assert_eq!(f.ret(462, &[AREA + PAGE, PAGE, 0]), 0);
    assert_eq!(f.ret(11, &[AREA, 2 * PAGE]), errno(Errno::EPERM));
    assert!(!crate::userfaultfd::tests::changing(&context));
    assert_eq!(readiness(&f, fd) & 1, 0);
    let (ret, out) = f.ioctl(fd, COPY, &[AREA, SRC, PAGE, 0, 0]);
    assert_eq!((ret, out[4]), (0, PAGE));
}

#[test]
fn a_fork_hands_the_child_a_context_of_its_own() {
    use crate::userfaultfd::tests::{children, queue_events, reader};
    let mut f = fixture();
    let fd = f.ready(NONBLOCK, EVENT_FORK);
    let other = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    assert_eq!(f.register(other, AREA + 4 * PAGE, PAGE), 0);
    let id = f.userfault(AREA).unwrap().context;
    let context = crate::userfaultfd::find(id).unwrap();
    // fork waits for the event, whose new context the child's
    // registrations moved to; the other context's go.
    let handler = reader(Arc::clone(&context), 1);
    let pid = f.ret(57, &[]);
    assert!((pid as i64) > 0, "{pid:#x}");
    let message = handler.join().unwrap()[0];
    let (event, new, _, _) = event_of(&message);
    assert_eq!(event, 0x13);
    assert_ne!(new, id);
    let child = f.kernel.pending_child.take().unwrap().0;
    let memory = child.spawn_memory.clone().unwrap();
    let registered = |addr: u64| {
        memory
            .mappings()
            .find(|m| m.start.0 <= addr && addr < m.end())
            .and_then(|m| m.userfault)
            .map(|u| u.context)
    };
    assert_eq!(registered(AREA), Some(new));
    assert_eq!(registered(AREA + 4 * PAGE), None);
    assert_eq!(f.userfault(AREA).map(|u| u.context), Some(id));
    // A read hands the child's context over as a file of its own, with the
    // features of the old, whose close takes the child's mappings out.
    let copy = f.mem.fork().unwrap();
    let mut events = crate::userfaultfd::Events::default();
    crate::userfaultfd::fork(&copy.view(), &mut events);
    let made = children(&events);
    assert_eq!(made.len(), 1);
    let queued = queue_events(events);
    assert_eq!(f.ret(0, &[fd, ARG, 32]), 32);
    let mut bytes = [0u8; 32];
    f.mem.read(GuestAddr(ARG), &mut bytes).unwrap();
    assert_eq!(bytes[0], 0x13);
    let handed = u64::from(u32::from_le_bytes(bytes[8..12].try_into().unwrap()));
    assert!(queued[0].read());
    assert!(f.fdinfo(handed).contains("API:\taa:80000002:"));
    let in_copy = |addr: u64| {
        copy.mappings()
            .find(|m| m.start.0 <= addr && addr < m.end())
            .and_then(|m| m.userfault)
            .map(|u| u.context)
    };
    assert_eq!(in_copy(AREA), Some(made[0]));
    assert_eq!(f.ret(3, &[handed]), 0);
    assert_eq!(in_copy(AREA), None);
    for queued in queued {
        queued.finish();
    }
}

const PAGEMAP_SCAN: u64 = 0xc060_6610;
const VEC: u64 = DATA + 0x1000;
const IS_WRITTEN: u64 = 1 << 1;
const IS_PRESENT: u64 = 1 << 3;
const IS_ACCESSED: u64 = 1 << 9;
const IS_GUARD: u64 = 1 << 8;

impl Fixture {
    /// `/proc/self/pagemap`, opened for reading.
    fn pagemap(&mut self) -> u64 {
        self.mem
            .write(GuestAddr(DATA), b"/proc/self/pagemap\0")
            .unwrap();
        let fd = self.ret(2, &[DATA, 0, 0]);
        assert!((fd as i64) >= 0, "{fd:#x}");
        fd
    }
    /// `PAGEMAP_SCAN` of the 8 pages at [`AREA`] for 4 regions at [`VEC`]
    /// with `flags` and the masks; its result, `walk_end` and the regions.
    fn scan(&mut self, fd: u64, flags: u64, required: u64, returned: u64) -> (u64, u64, Vec<u64>) {
        let words = [
            96,
            flags,
            AREA,
            AREA + 8 * PAGE,
            0,
            VEC,
            4,
            0,
            0,
            required,
            0,
            returned,
        ];
        let (ret, out) = self.ioctl(fd, PAGEMAP_SCAN, &words);
        let mut regions = vec![0; 4 * 24];
        self.mem.read(GuestAddr(VEC), &mut regions).unwrap();
        self.mem.write(GuestAddr(VEC), &[0; 4 * 24]).unwrap();
        let regions = regions
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c))
            .take(ret.min(4) as usize * 3)
            .collect();
        (ret, out[4], regions)
    }
}

#[test]
fn pagemap_scan_checks_its_request_and_reports_regions() {
    let mut f = fixture();
    let pm = f.pagemap();
    f.mem.write(GuestAddr(AREA), b"a").unwrap();
    let end = AREA + 8 * PAGE;
    assert_eq!(
        f.scan(pm, 0, IS_PRESENT, IS_PRESENT | IS_GUARD),
        (1, end, vec![AREA, AREA + PAGE, IS_PRESENT])
    );
    // Outside a VMA registered for write protection no page is written, as
    // since Linux's 338964881982; in 7.0 each of these is.
    assert_eq!(
        f.scan(pm, 0, IS_WRITTEN, IS_WRITTEN | IS_PRESENT),
        (0, end, vec![])
    );
    let einval = errno(Errno::EINVAL);
    assert_eq!(f.scan(pm, 4, 0, 0).0, einval);
    // `PAGE_IS_ACCESSED` is a category, which 7.0 does not know, that no
    // page has outside a VMA registered for read-write protection; the next
    // bit is none.
    assert_eq!(f.scan(pm, 0, IS_ACCESSED, 0), (0, end, vec![]));
    assert_eq!(f.scan(pm, 0, IS_ACCESSED << 1, 0).0, einval);
    let base = [96, 0, AREA, end, 0, VEC, 4, 0, 0, 0, 0, 0];
    let with = |i: usize, value: u64| {
        let mut words = base;
        words[i] = value;
        words
    };
    assert_eq!(f.ioctl(pm, PAGEMAP_SCAN, &with(0, 88)).0, einval);
    assert_eq!(f.ioctl(pm, PAGEMAP_SCAN, &with(2, AREA + 1)).0, einval);
    assert_eq!(f.ioctl(pm, PAGEMAP_SCAN, &with(5, 0)).0, einval);
    let efault = errno(Errno::EFAULT);
    assert_eq!(f.ioctl(pm, PAGEMAP_SCAN, &with(3, AREA - PAGE)).0, efault);
    assert_eq!(
        f.ioctl(pm, PAGEMAP_SCAN, &with(5, 0u64.wrapping_sub(4096)))
            .0,
        efault
    );
    // Any other request is `ENOTTY`, as since Linux's bfc1d9724c78 (7.0:
    // `EINVAL`).
    assert_eq!(f.ioctl(pm, PAGEMAP_SCAN + 1, &base).0, errno(Errno::ENOTTY));
    // A pagemap of a space that is gone is `ESRCH` before the request is
    // read, and `walk_end` stays, as since Linux's 4fb975471717 (7.0 finds no
    // pages).
    let gone = AddressSpace::new();
    let file = Arc::new(crate::proc::PagemapFile::open(
        gone.view(),
        0,
        Arc::default(),
    ));
    drop(gone);
    let fd = u64::from(f.kernel.files.install(file, false, 1024).unwrap());
    assert_eq!(
        f.ioctl(fd, PAGEMAP_SCAN, &base),
        (errno(Errno(3)), base.to_vec())
    );
    assert_eq!(f.ret(16, &[fd, PAGEMAP_SCAN, 8]), errno(Errno(3)));

    // With WP_ASYNC, the written pages, which it can protect.
    let ufd = f.ready(NONBLOCK, WP_ASYNC | WP_UNPOPULATED);
    assert_eq!(f.ioctl(ufd, REGISTER, &[AREA, 8 * PAGE, 2, 0]).0, 0);
    assert_eq!(f.ioctl(ufd, WRITEPROTECT, &[AREA, 8 * PAGE, 1]).0, 0);
    assert_eq!(f.scan(pm, 0, IS_WRITTEN, IS_WRITTEN), (0, end, vec![]));
    f.mem.write(GuestAddr(AREA + 2 * PAGE), b"b").unwrap();
    f.mem.write(GuestAddr(AREA + 5 * PAGE), b"c").unwrap();
    let written = vec![
        AREA + 2 * PAGE,
        AREA + 3 * PAGE,
        IS_WRITTEN,
        AREA + 5 * PAGE,
        AREA + 6 * PAGE,
        IS_WRITTEN,
    ];
    assert_eq!(f.scan(pm, 3, IS_WRITTEN, IS_WRITTEN), (2, end, written));
    assert_eq!(f.scan(pm, 0, IS_WRITTEN, IS_WRITTEN), (0, end, vec![]));
    // A VMA it may not protect stops `PM_SCAN_CHECK_WPASYNC`.
    assert_eq!(f.ioctl(ufd, UNREGISTER, &[AREA + 4 * PAGE, PAGE]).0, 0);
    assert_eq!(f.scan(pm, 2, IS_WRITTEN, IS_WRITTEN).0, errno(Errno::EPERM));
}

/// A system call's own copy to a registered page that has none waits for
/// the page as an instruction does (`handle_userfault` from a kernel
/// fault), with no lock of the space held: another thread of the process
/// maps and writes memory of the same space while it waits, and then fills
/// the page; the copy goes on. A `UFFD_USER_MODE_ONLY` context takes no
/// such fault (`EFAULT`).
#[test]
fn a_system_call_s_copy_waits_for_the_page_with_the_space_unlocked() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const READ: u64 = 0;
    const WRITE: u64 = 1;
    const MMAP: u64 = 9;
    const IOCTL: u64 = 16;
    const CLONE: u64 = 56;
    const PIPE2: u64 = 293;
    // CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
    // CLONE_SYSVSEM.
    const THREAD: u64 = 0x50f00;
    let mut f = fixture();
    // As the runtime wires it: a signal sets the token the thread's waits
    // end on.
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, PAGE), 0);
    assert_eq!(f.ret(PIPE2, &[ARG, 0]), 0);
    let mut fds = [0u8; 8];
    f.mem.read(GuestAddr(ARG), &mut fds).unwrap();
    let (reader, writer) = (
        u64::from(u32::from_le_bytes(fds[..4].try_into().unwrap())),
        u64::from(u32::from_le_bytes(fds[4..].try_into().unwrap())),
    );
    f.mem.write(GuestAddr(SRC), b"hello").unwrap();
    assert_eq!(f.ret(WRITE, &[writer, SRC, 5]), 5);
    // SIGUSR1 has a handler: a signal that is not fatal.
    const RT_SIGACTION: u64 = 13;
    const TGKILL: u64 = 234;
    let action: Vec<u8> = [0x40_1000u64, 0x0400_0000, 0x40_1000, 0]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    f.mem.write(GuestAddr(DATA + 0x4000), &action).unwrap();
    assert_eq!(f.ret(RT_SIGACTION, &[10, DATA + 0x4000, 0, 8]), 0);
    // A stack for its frame once the read has returned.
    f.thread.cpu.gpr[reg::RSP] = DATA + 0x3f00;
    let main_tid = u64::from(f.thread.tid);
    let pid = u64::from(f.thread.state.pid);
    let child = f.ret(CLONE, &[THREAD, DATA + 0x7000, 0, 0, 0]);
    assert!((child as i64) > 0, "{child:#x}");
    let (mut kernel, mut thread) = f.kernel.take_child().unwrap();
    let done = AtomicBool::new(false);
    let (main_kernel, main_thread, mem) = (&mut f.kernel, &mut f.thread, &f.mem);
    std::thread::scope(|scope| {
        // Fails the test rather than hanging it if the copy never ends.
        scope.spawn(|| {
            for _ in 0..300 {
                if done.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            eprintln!("the copy never ended: a lock was held while it waited");
            std::process::abort();
        });
        scope.spawn(move || {
            let mut call = |number: u64, args: &[u64]| {
                thread.cpu.gpr[reg::RAX] = number;
                let regs = [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8, reg::R9];
                for (r, v) in regs.iter().zip(args) {
                    thread.cpu.gpr[*r] = *v;
                }
                let reason = ExitReason::Syscall {
                    rip: GuestAddr(0x1000),
                };
                kernel.handle(&mut thread, mem, reason);
                thread.cpu.gpr[reg::RAX]
            };
            // Once the copy's fault is queued, the context reads it.
            let message = DATA + 0x6000;
            while call(READ, &[fd, message, 32]) as i64 == -11 {
                std::thread::yield_now();
            }
            // A signal that is not fatal leaves the copy waiting.
            assert_eq!(call(TGKILL, &[pid, main_tid, 10]), 0);
            std::thread::sleep(std::time::Duration::from_millis(50));
            // Memory of the same space, mapped and written meanwhile.
            let more = call(MMAP, &[0, PAGE, 3, 0x22, u64::MAX, 0]);
            assert!((more as i64) > 0, "{more:#x}");
            mem.write(GuestAddr(more), b"x").unwrap();
            // UFFDIO_COPY of a page of zeros but "fill" into the page.
            mem.write(GuestAddr(SRC + 0x100), b"fill").unwrap();
            let copy = DATA + 0x5000;
            let words: Vec<u8> = [AREA, SRC, PAGE, 0, 0]
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect();
            mem.write(GuestAddr(copy), &words).unwrap();
            assert_eq!(call(IOCTL, &[fd, COPY, copy]), 0);
        });
        // The read copies into the registered page: it waits for the fill.
        main_thread.cpu.gpr[reg::RAX] = READ;
        main_thread.cpu.gpr[reg::RDI] = reader;
        main_thread.cpu.gpr[reg::RSI] = AREA;
        main_thread.cpu.gpr[reg::RDX] = 5;
        let reason = ExitReason::Syscall {
            rip: GuestAddr(0x1000),
        };
        main_kernel.handle(main_thread, mem, reason);
        done.store(true, Ordering::SeqCst);
        // It returned whole (the frame keeps its 5), and only then the
        // signal ran its handler.
        assert_eq!(main_thread.cpu.rip, GuestAddr(0x40_1000));
        // `rt_sigframe`: `pretcode`, then the `ucontext`, whose
        // `uc_mcontext` starts 40 bytes in and holds `rax` 104 bytes in.
        let frame = main_thread.cpu.gpr[reg::RSP];
        assert_eq!(mem.read_u64(GuestAddr(frame + 8 + 40 + 104)).unwrap(), 5);
    });
    let mut got = [0u8; 5];
    f.mem.read(GuestAddr(AREA), &mut got).unwrap();
    assert_eq!(&got, b"hello");
    // A context of user faults alone leaves the copy EFAULT.
    let user = f.ret(USERFAULTFD, &[1 | NONBLOCK]);
    assert_eq!(f.ioctl(user, API, &[0xaa, 0, 0]).0, 0);
    assert_eq!(f.register(user, AREA + PAGE, PAGE), 0);
    assert_eq!(f.ret(WRITE, &[writer, SRC, 5]), 5);
    assert_eq!(f.ret(READ, &[reader, AREA + PAGE, 5]), errno(Errno::EFAULT));
}

#[test]
fn a_copy_under_ppoll_s_temporary_mask_ends_for_a_fatal_signal_it_unblocks() {
    use std::sync::atomic::{AtomicBool, Ordering};
    const READ: u64 = 0;
    const IOCTL: u64 = 16;
    const RT_SIGPROCMASK: u64 = 14;
    const CLONE: u64 = 56;
    const TGKILL: u64 = 234;
    const PPOLL: u64 = 271;
    const THREAD: u64 = 0x50f00;
    const SIGTERM: u64 = 15;
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, PAGE), 0);
    // SIGTERM is blocked, but ppoll's mask lets it in.
    f.mem
        .write(
            GuestAddr(DATA + 0x4000),
            &(1u64 << (SIGTERM - 1)).to_le_bytes(),
        )
        .unwrap();
    assert_eq!(f.ret(RT_SIGPROCMASK, &[0, DATA + 0x4000, 0, 8]), 0);
    // Its masks are told from here on, as a program's are.
    f.kernel.checkpoint(&mut f.thread, &f.mem);
    f.mem.write(GuestAddr(DATA + 0x4100), &[0u8; 24]).unwrap();
    let main_tid = u64::from(f.thread.tid);
    let pid = u64::from(f.thread.state.pid);
    let child = f.ret(CLONE, &[THREAD, DATA + 0x7000, 0, 0, 0]);
    assert!((child as i64) > 0, "{child:#x}");
    let (mut kernel, mut thread) = f.kernel.take_child().unwrap();
    let done = AtomicBool::new(false);
    let (main_kernel, main_thread) = (&mut f.kernel, &mut f.thread);
    let (mem, done) = (&f.mem, &done);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..300 {
                if done.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            eprintln!("the copy never ended");
            std::process::abort();
        });
        scope.spawn(move || {
            let mut call = |number: u64, args: &[u64]| {
                thread.cpu.gpr[reg::RAX] = number;
                let regs = [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8, reg::R9];
                for (r, v) in regs.iter().zip(args) {
                    thread.cpu.gpr[*r] = *v;
                }
                let reason = ExitReason::Syscall {
                    rip: GuestAddr(0x1000),
                };
                kernel.handle(&mut thread, mem, reason);
                thread.cpu.gpr[reg::RAX]
            };
            let message = DATA + 0x6000;
            while call(READ, &[fd, message, 32]) as i64 == -11 {
                std::thread::yield_now();
            }
            assert_eq!(call(TGKILL, &[pid, main_tid, SIGTERM]), 0);
            // The page stays empty until the copy has ended, however late its
            // thread runs: it asks whether the page was filled first.
            for _ in 0..1000 {
                if done.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            // Entries of fd -1, which poll passes over, as the copy waited on.
            mem.write(GuestAddr(SRC), &[0xff; PAGE as usize]).unwrap();
            let copy = DATA + 0x5000;
            let words: Vec<u8> = [AREA, SRC, PAGE, 0, 0]
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect();
            mem.write(GuestAddr(copy), &words).unwrap();
            call(IOCTL, &[fd, COPY, copy]);
        });
        // ppoll's copy of its entries from the registered page waits, with
        // ppoll's own mask, under which SIGTERM, with no handler, is fatal.
        let regs = [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8];
        let args = [AREA, 1, DATA + 0x4100, DATA + 0x4100, 8];
        main_thread.cpu.gpr[reg::RAX] = PPOLL;
        for (r, v) in regs.iter().zip(args) {
            main_thread.cpu.gpr[*r] = v;
        }
        let reason = ExitReason::Syscall {
            rip: GuestAddr(0x1000),
        };
        main_kernel.handle(main_thread, mem, reason);
        done.store(true, Ordering::SeqCst);
        // The copy failed rather than poll the filled page's entries.
        assert_eq!(main_thread.cpu.gpr[reg::RAX], errno(Errno::EFAULT));
    });
}

/// What a handler thread calls system calls with.
type Call<'a> = &'a mut dyn FnMut(u64, &[u64]) -> u64;

const READ: u64 = 0;
const CLOSE: u64 = 3;
const IOCTL: u64 = 16;
const MADVISE: u64 = 28;
const MLOCK: u64 = 149;
const FUTEX: u64 = 202;
const PROCESS_VM_READV: u64 = 310;
const PROCESS_VM_WRITEV: u64 = 311;

/// The result of the system call `number` made while `server` runs as
/// another thread of the process, once the call's fault on `fd` is read.
fn served(
    f: &mut Fixture,
    fd: u64,
    number: u64,
    args: &[u64],
    server: impl FnOnce(Call<'_>, &AddressSpace, u64) + Send,
) -> u64 {
    let main = |kernel: &mut Kernel, thread: &mut Thread, mem: &AddressSpace| {
        thread.cpu.gpr[reg::RAX] = number;
        let regs = [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8, reg::R9];
        for (r, v) in regs.iter().zip(args) {
            thread.cpu.gpr[*r] = *v;
        }
        let reason = ExitReason::Syscall {
            rip: GuestAddr(0x1000),
        };
        kernel.handle(thread, mem, reason);
        thread.cpu.gpr[reg::RAX]
    };
    served_by(f, fd, main, server)
}

/// [`served`], for what `main` does as the main thread.
fn served_by<T>(
    f: &mut Fixture,
    fd: u64,
    main: impl FnOnce(&mut Kernel, &mut Thread, &AddressSpace) -> T,
    server: impl FnOnce(Call<'_>, &AddressSpace, u64) + Send,
) -> T {
    use std::sync::atomic::{AtomicBool, Ordering};
    const THREAD: u64 = 0x50f00;
    let child = f.ret(56, &[THREAD, DATA + 0x7000, 0, 0, 0]);
    assert!((child as i64) > 0, "{child:#x}");
    let (mut kernel, mut thread) = f.kernel.take_child().unwrap();
    let done = AtomicBool::new(false);
    let (main_kernel, main_thread, mem) = (&mut f.kernel, &mut f.thread, &f.mem);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..300 {
                if done.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            eprintln!("the served access never ended");
            std::process::abort();
        });
        let server = scope.spawn(move || {
            let mut call = |number: u64, args: &[u64]| {
                thread.cpu.gpr[reg::RAX] = number;
                let regs = [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8, reg::R9];
                for (r, v) in regs.iter().zip(args) {
                    thread.cpu.gpr[*r] = *v;
                }
                let reason = ExitReason::Syscall {
                    rip: GuestAddr(0x1000),
                };
                kernel.handle(&mut thread, mem, reason);
                thread.cpu.gpr[reg::RAX]
            };
            let message = DATA + 0x6000;
            let read = loop {
                let read = call(READ, &[fd, message, 32]) as i64;
                if read != -11 {
                    break read;
                }
                std::thread::yield_now();
            };
            assert_eq!(read, 32);
            let address = mem.read_u64(GuestAddr(message + 16)).unwrap();
            server(&mut call, mem, address);
        });
        let ret = main(main_kernel, main_thread, mem);
        server.join().unwrap();
        done.store(true, Ordering::SeqCst);
        ret
    })
}

/// Fills the page `address` names with the one at [`SRC`], as a handler.
fn fill(call: Call<'_>, mem: &AddressSpace, fd: u64, address: u64) {
    let copy = DATA + 0x5000;
    let words: Vec<u8> = [address & !(PAGE - 1), SRC, PAGE, 0, 0]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    mem.write(GuestAddr(copy), &words).unwrap();
    assert_eq!(call(IOCTL, &[fd, COPY, copy]), 0);
}

/// `get_user_pages` waits for a `userfaultfd` where it may drop the space's
/// lock (`FOLL_UNLOCKABLE`): `process_vm_rw`'s, whose pages fault in before
/// any of the buffer is copied, `MADV_POPULATE_READ`'s and `_WRITE`'s, and
/// `mlock`'s.
#[test]
fn get_user_pages_waits_for_a_userfaultfd() {
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, 8 * PAGE), 0);
    f.mem.write(GuestAddr(SRC), b"filled").unwrap();
    let (local, remote) = (DATA + 0x4000, DATA + 0x4100);
    let iovec = |f: &Fixture, at: u64, base: u64, len: u64| {
        f.mem.write(GuestAddr(at), &base.to_le_bytes()).unwrap();
        f.mem.write(GuestAddr(at + 8), &len.to_le_bytes()).unwrap();
    };
    let pid = u64::from(f.thread.state.pid);
    // A read of the second page's first bytes.
    iovec(&f, local, DATA + 0x4200, 6);
    iovec(&f, remote, AREA + PAGE, 6);
    let vm = [pid, local, 1, remote, 1, 0];
    let n = served(&mut f, fd, PROCESS_VM_READV, &vm, |call, mem, address| {
        assert_eq!(address, AREA + PAGE);
        fill(call, mem, fd, address);
    });
    assert_eq!(n, 6);
    let mut got = [0; 6];
    f.mem.read(GuestAddr(DATA + 0x4200), &mut got).unwrap();
    assert_eq!(&got, b"filled");
    // A write to the third page, before any of which its fault is taken.
    f.mem.write(GuestAddr(DATA + 0x4200), b"over").unwrap();
    iovec(&f, local, DATA + 0x4200, 4);
    iovec(&f, remote, AREA + 2 * PAGE, 4);
    let n = served(&mut f, fd, PROCESS_VM_WRITEV, &vm, |call, mem, address| {
        assert_eq!(address, AREA + 2 * PAGE);
        fill(call, mem, fd, address);
    });
    assert_eq!(n, 4);
    f.mem.read(GuestAddr(AREA + 2 * PAGE), &mut got).unwrap();
    assert_eq!(&got, b"overed");
    // The whole buffer's pages are faulted in, whatever room is left.
    iovec(&f, remote, AREA + 2 * PAGE, 2 * PAGE);
    let n = served(&mut f, fd, PROCESS_VM_READV, &vm, |call, mem, address| {
        assert_eq!(address, AREA + 3 * PAGE);
        fill(call, mem, fd, address);
    });
    assert_eq!(n, 4);
    for (page, number, args) in [
        (4, MADVISE, [AREA + 4 * PAGE, PAGE, 22]),
        (5, MADVISE, [AREA + 5 * PAGE, PAGE, 23]),
        (6, MLOCK, [AREA + 6 * PAGE, PAGE, 0]),
    ] {
        let ret = served(&mut f, fd, number, &args, |call, mem, address| {
            assert_eq!(address, AREA + page * PAGE);
            fill(call, mem, fd, address);
        });
        assert_eq!(ret, 0, "{page}");
        f.mem.read(GuestAddr(AREA + page * PAGE), &mut got).unwrap();
        assert_eq!(&got, b"filled");
    }
    // A mapping taken away while it waits is ENOMEM to MADV_POPULATE.
    let args = [AREA + 7 * PAGE, PAGE, 22];
    let ret = served(&mut f, fd, MADVISE, &args, |call, mem, _| {
        assert_eq!(call(11, &[AREA + 7 * PAGE, PAGE]), 0);
        for (at, word) in [(0, AREA + 7 * PAGE), (8, PAGE)] {
            mem.write_u64(GuestAddr(DATA + 0x5000 + at), word).unwrap();
        }
        assert_eq!(call(IOCTL, &[fd, WAKE, DATA + 0x5000]), 0);
    });
    assert_eq!(ret, errno(Errno::ENOMEM));
}

/// A `UFFDIO_COPY` whose source waits looks at its destination again: one
/// that has become other memory is `EAGAIN`, as Linux master's
/// `mfill_retry_state_changed` finds it, where Linux 7.0 fills it; one
/// mapped afresh as it was is filled.
#[test]
fn a_copy_finds_its_destination_changed_while_its_source_waited() {
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    let words = DATA + 0x5400;
    f.mem.write(GuestAddr(SRC), b"filled").unwrap();
    for (n, flags, expected) in [(0, 0x31, errno(Errno::EAGAIN)), (1, 0x32, 0)] {
        let (from, to) = (AREA + n * PAGE, AREA + (4 + n) * PAGE);
        assert_eq!(f.register(fd, from, PAGE), 0);
        assert_eq!(f.register(fd, to, PAGE), 0);
        for (i, word) in [to, from, PAGE, 0, 0].into_iter().enumerate() {
            let at = words + 8 * i as u64;
            f.mem.write_u64(GuestAddr(at), word).unwrap();
        }
        let args = [fd, COPY, words];
        let ret = served(&mut f, fd, IOCTL, &args, |call, mem, address| {
            assert_eq!(address, from);
            assert_eq!(call(9, &[to, PAGE, 3, flags, u64::MAX, 0]), to);
            for (i, word) in [to, PAGE, 1, 0].into_iter().enumerate() {
                let at = DATA + 0x5000 + 8 * i as u64;
                mem.write_u64(GuestAddr(at), word).unwrap();
            }
            assert_eq!(call(IOCTL, &[fd, REGISTER, DATA + 0x5000]), 0);
            fill(call, mem, fd, address);
        });
        let done = f.mem.read_u64(GuestAddr(words + 32)).unwrap();
        let filled = if expected == 0 { PAGE } else { expected };
        assert_eq!((ret, done), (expected, filled), "{flags:#x}");
    }
}

/// A `UFFDIO_COPY` whose source waits fills a mapping of its file made
/// again meanwhile through the same open file, by another descriptor too,
/// and is `EAGAIN` for one of the same file through another open.
#[test]
fn a_copy_tells_the_open_file_its_destination_maps() {
    const FTRUNCATE: u64 = 77;
    const MEMFD_CREATE: u64 = 319;
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    let words = DATA + 0x5400;
    f.mem.write(GuestAddr(SRC), b"filled").unwrap();
    f.mem.write(GuestAddr(DATA + 0x4000), b"file\0").unwrap();
    let file = f.ret(MEMFD_CREATE, &[DATA + 0x4000, 0]);
    assert_eq!(f.ret(FTRUNCATE, &[file, 16 * PAGE]), 0);
    let link = format!("/proc/self/fd/{file}\0");
    f.mem
        .write(GuestAddr(DATA + 0x4000), link.as_bytes())
        .unwrap();
    let again = f.ret(2, &[DATA + 0x4000, 2, 0]);
    let copied = f.ret(32, &[file]);
    let eagain = errno(Errno::EAGAIN);
    // Shared mappings, then private ones.
    let mut n = 0;
    for flags in [0x11, 0x12] {
        for (by, expected) in [(file, 0), (copied, 0), (again, eagain)] {
            let (from, to, offset) = (AREA + n * PAGE, AREA + (6 + n) * PAGE, n * PAGE);
            n += 1;
            assert_eq!(f.ret(9, &[to, PAGE, 3, flags, file, offset]), to);
            assert_eq!(f.register(fd, from, PAGE), 0);
            assert_eq!(f.register(fd, to, PAGE), 0);
            for (i, word) in [to, from, PAGE, 0, 0].into_iter().enumerate() {
                let at = words + 8 * i as u64;
                f.mem.write_u64(GuestAddr(at), word).unwrap();
            }
            let args = [fd, COPY, words];
            let ret = served(&mut f, fd, IOCTL, &args, |call, mem, address| {
                assert_eq!(address, from);
                assert_eq!(call(9, &[to, PAGE, 3, flags, by, offset]), to);
                for (i, word) in [to, PAGE, 1, 0].into_iter().enumerate() {
                    let at = DATA + 0x5000 + 8 * i as u64;
                    mem.write_u64(GuestAddr(at), word).unwrap();
                }
                assert_eq!(call(IOCTL, &[fd, REGISTER, DATA + 0x5000]), 0);
                fill(call, mem, fd, address);
            });
            assert_eq!(ret, expected, "flags {flags:#x} by {by} of {file}");
        }
    }
}

/// An access through `get_user_pages` that keeps the space's lock fails on a
/// page a `userfaultfd` should fill: `/proc/<pid>/mem`'s (`EIO`), which
/// leaves the page missing, and `mprotect`'s population, whose error is
/// ignored. One that may drop it fails where the context takes no kernel
/// fault: `mlock` with `ENOMEM`, and the others with `EFAULT`.
#[test]
fn get_user_pages_fails_where_a_userfaultfd_may_not_be_waited_for() {
    const OPEN: u64 = 2;
    const PREAD: u64 = 17;
    const PWRITE: u64 = 18;
    let mut f = fixture();
    let fd = f.ready(1 | NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, 8 * PAGE), 0);
    let path = DATA + 0x4000;
    f.mem.write(GuestAddr(path), b"/proc/self/mem\0").unwrap();
    let memory = f.ret(OPEN, &[path, 2, 0]);
    assert!((memory as i64) >= 0, "{memory:#x}");
    let eio = errno(Errno::EIO);
    assert_eq!(f.ret(PREAD, &[memory, DATA + 0x4100, 4, AREA]), eio);
    assert_eq!(f.ret(PWRITE, &[memory, DATA + 0x4100, 4, AREA]), eio);
    assert_eq!(f.mem.resident(GuestAddr(AREA)), Some(false));
    for (at, value) in [(0, DATA + 0x4100), (8, 4), (16, AREA), (24, 4)] {
        f.mem
            .write_u64(GuestAddr(DATA + 0x4200 + at), value)
            .unwrap();
    }
    let pid = u64::from(f.thread.state.pid);
    let vm = [pid, DATA + 0x4200, 1, DATA + 0x4210, 1, 0];
    let efault = errno(Errno::EFAULT);
    assert_eq!(f.ret(PROCESS_VM_READV, &vm), efault);
    assert_eq!(f.ret(PROCESS_VM_WRITEV, &vm), efault);
    assert_eq!(f.ret(MADVISE, &[AREA, PAGE, 22]), efault);
    assert_eq!(f.ret(MADVISE, &[AREA, PAGE, 23]), efault);
    assert_eq!(f.ret(MLOCK, &[AREA, PAGE]), errno(Errno::ENOMEM));
    assert_eq!(f.mem.resident(GuestAddr(AREA)), Some(false));
    // A forced write meets write protection too.
    let wp = f.ready(1 | NONBLOCK, 0);
    assert_eq!(f.ioctl(fd, UNREGISTER, &[AREA, 8 * PAGE]).0, 0);
    f.mem.write(GuestAddr(AREA), b"here").unwrap();
    assert_eq!(f.ioctl(wp, REGISTER, &[AREA, PAGE, 2, 0]).0, 0);
    assert_eq!(f.ioctl(wp, WRITEPROTECT, &[AREA, PAGE, 1]).0, 0);
    assert_eq!(f.ret(PREAD, &[memory, DATA + 0x4100, 4, AREA]), 4);
    assert_eq!(f.ret(PWRITE, &[memory, DATA + 0x4100, 4, AREA]), eio);
    assert_eq!(f.ioctl(wp, WRITEPROTECT, &[AREA, PAGE, 0]).0, 0);
    assert_eq!(f.ret(PWRITE, &[memory, DATA + 0x4100, 4, AREA]), 4);
}

/// A write to a file that has none, or whose own refuses every call, does not
/// look at the memory, nor does an append at what is past the largest size: the
/// first fault a `userfaultfd` hears of is of the
/// write to a pipe after them.
#[test]
fn a_write_that_a_file_refuses_leaves_the_memory_alone() {
    const PIPE2: u64 = 293;
    const WRITE: u64 = 1;
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let words = |f: &Fixture, words: &[u32]| {
        for (n, word) in words.iter().enumerate() {
            let at = GuestAddr(DATA + 0x4000 + 4 * n as u64);
            f.mem.write(at, &word.to_le_bytes()).unwrap();
        }
        DATA + 0x4000
    };
    let map = words(&f, &[2, 4, 4, 1]);
    let map = f.ret(321, &[0, map, 128]);
    let handled = words(&f, &[1, 0, 0, 0]);
    let ruleset = f.ret(444, &[handled, 8, 0]);
    let pid = u64::from(f.thread.state.pid);
    let kinds = [
        map,
        ruleset,
        f.ret(291, &[0]),
        f.ret(283, &[1, 0]),
        f.ret(434, &[pid, 0]),
    ];
    // Two bytes short of the largest size, and a vector of those two and one
    // more in the area.
    f.mem.write(GuestAddr(DATA + 0x4000), b"/end\0").unwrap();
    let end = f.ret(2, &[DATA + 0x4000, 0o2102, 0o600]);
    assert_eq!(f.ret(77, &[end, i64::MAX as u64 - 2]), 0);
    for (n, word) in [DATA, 2, AREA, 1].into_iter().enumerate() {
        let at = GuestAddr(DATA + 0x4000 + 8 * n as u64);
        f.mem.write(at, &word.to_le_bytes()).unwrap();
    }
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    assert_eq!(f.ret(PIPE2, &[ARG, 0]), 0);
    let writer = f.mem.read_u64(GuestAddr(ARG)).unwrap() >> 32;
    let first = std::sync::atomic::AtomicU64::new(0);
    let main = |kernel: &mut Kernel, thread: &mut Thread, mem: &AddressSpace| {
        let mut results = Vec::new();
        let writev = (20, end, DATA + 0x4000, 2);
        for (call, file, at, count) in kinds.iter().map(|&k| (WRITE, k, AREA, 8)).chain([
            writev,
            writev,
            (WRITE, writer, AREA + PAGE, 8),
        ]) {
            thread.cpu.gpr[reg::RAX] = call;
            thread.cpu.gpr[reg::RDI] = file;
            thread.cpu.gpr[reg::RSI] = at;
            thread.cpu.gpr[reg::RDX] = count;
            let reason = ExitReason::Syscall {
                rip: GuestAddr(0x1000),
            };
            kernel.handle(thread, mem, reason);
            results.push(thread.cpu.gpr[reg::RAX]);
        }
        results
    };
    let results = served_by(&mut f, fd, main, |call, mem, address| {
        first.store(address, std::sync::atomic::Ordering::SeqCst);
        // Both, so that the call goes on wherever the fault is.
        for page in [AREA, AREA + PAGE] {
            fill(call, mem, fd, page);
        }
    });
    assert_eq!(first.into_inner(), AREA + PAGE);
    let none = errno(Errno::EINVAL);
    // The first append took the position to the last one, which the second's
    // end would pass.
    assert_eq!(results, [none, none, none, none, none, 2, none, 8]);
}

/// A send that its socket refuses leaves its memory alone, whatever the kind
/// of socket and the call: the first page asked for is that of the last send,
/// which has room.
#[test]
fn a_send_that_its_socket_refuses_leaves_the_memory_alone() {
    let mut f = fixture();
    let host = Arc::new(RecordingHost::new());
    f.kernel = Kernel::new(host).with_network(crate::NetworkPolicy::new());
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    // SIGPIPE ignored.
    f.mem.write_u64(GuestAddr(DATA + 0x4000), 1).unwrap();
    assert_eq!(f.ret(13, &[13, DATA + 0x4000, 0, 8]), 0);
    let ends = |f: &mut Fixture, kind: u64| {
        assert_eq!(f.ret(53, &[1, kind | NONBLOCK, 0, ARG]), 0);
        let both = f.mem.read_u64(GuestAddr(ARG)).unwrap();
        (both & 0xffff_ffff, both >> 32)
    };
    let (again, pipe) = (errno(Errno::EAGAIN), errno(Errno::EPIPE));
    // Not connected: TCP, UDP.
    let mut sends = vec![
        (f.ret(41, &[2, 1 | NONBLOCK, 0]), pipe),
        (f.ret(41, &[2, 2 | NONBLOCK, 0]), errno(Errno(89))),
    ];
    for kind in [1, 2, 5] {
        let (full, _) = ends(&mut f, kind);
        assert!((0..100_000).any(|_| f.ret(1, &[full, DATA, 0x800]) == again));
        let (shut, _) = ends(&mut f, kind);
        assert_eq!(f.ret(48, &[shut, 1]), 0);
        sends.extend([(full, again), (shut, pipe)]);
    }
    // The other end closed with a message unread, one of no bytes too, which
    // resets nothing.
    for (len, gives) in [(1, errno(Errno(104))), (0, pipe)] {
        for _ in 0..3 {
            let (own, peer) = ends(&mut f, 5);
            assert_eq!(f.ret(1, &[own, DATA, len]), len);
            assert_eq!(f.ret(3, &[peer]), 0);
            sends.push((own, gives));
        }
    }
    let resets = sends.len() - 6;
    let (open, _) = ends(&mut f, 1);
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    let (vector, header) = (DATA + 0x4100, DATA + 0x4200);
    f.mem.write_u64(GuestAddr(vector), AREA).unwrap();
    f.mem.write_u64(GuestAddr(vector + 8), 4).unwrap();
    f.mem.write_u64(GuestAddr(header + 16), vector).unwrap();
    f.mem.write_u64(GuestAddr(header + 24), 1).unwrap();
    // write, sendto, sendmsg; a reset is given once, so each has its own.
    let calls = [(1, AREA, 4), (44, AREA, 4), (46, header, 0)];
    let mut all = Vec::new();
    for (n, &(own, gives)) in sends.iter().enumerate() {
        for (m, &(number, at, len)) in calls.iter().enumerate() {
            if n < resets || (n - resets) % 3 == m {
                all.push((number, own, at, len, gives));
            }
        }
    }
    all.push((1, open, AREA + PAGE, 4, 4));
    let first = std::sync::atomic::AtomicU64::new(0);
    let main = |kernel: &mut Kernel, thread: &mut Thread, mem: &AddressSpace| {
        let mut results = Vec::new();
        for &(number, own, at, len, _) in &all {
            thread.cpu.gpr[reg::RAX] = number;
            let regs = [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8, reg::R9];
            for (r, v) in regs.iter().zip([own, at, len, 0, 0, 0]) {
                thread.cpu.gpr[*r] = v;
            }
            let reason = ExitReason::Syscall {
                rip: GuestAddr(0x1000),
            };
            kernel.handle(thread, mem, reason);
            results.push(thread.cpu.gpr[reg::RAX]);
        }
        results
    };
    let results = served_by(&mut f, fd, main, |call, mem, address| {
        first.store(address, std::sync::atomic::Ordering::SeqCst);
        // Both, so that a send goes on wherever the fault is.
        for page in [AREA, AREA + PAGE] {
            fill(call, mem, fd, page);
        }
    });
    let gives: Vec<u64> = all.iter().map(|send| send.4).collect();
    assert_eq!(results, gives);
    assert_eq!(first.into_inner(), AREA + PAGE);
}

/// What a stream's send has ready goes, and then what a `userfaultfd` had to
/// fill, by one nonblocking call; what a corked UDP socket has waiting stays
/// as a send to it looks at its socket first.
#[test]
fn a_send_goes_on_with_a_page_that_was_missing() {
    // The most one part of an AF_UNIX stream's send holds.
    const PART: u64 = 4096 - 320 + 32 * 1024;
    let mut f = fixture();
    let host = Arc::new(RecordingHost::new());
    f.kernel = Kernel::new(host).with_network(crate::NetworkPolicy::new());
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    assert_eq!(f.ret(53, &[1, 1 | NONBLOCK, 0, ARG]), 0);
    let stream = f.mem.read_u64(GuestAddr(ARG)).unwrap() & 0xffff_ffff;
    let name = DATA + 0x4100;
    let mut address = [0; 16];
    address[0] = 2;
    address[4..8].copy_from_slice(&[127, 0, 0, 1]);
    f.mem.write(GuestAddr(name), &address).unwrap();
    f.mem.write_u64(GuestAddr(name + 0x20), 16).unwrap();
    let reader = f.ret(41, &[2, 2 | NONBLOCK, 0]);
    assert_eq!(f.ret(49, &[reader, name, 16]), 0);
    assert_eq!(f.ret(51, &[reader, name, name + 0x20]), 0);
    let udp = f.ret(41, &[2, 2 | NONBLOCK, 0]);
    assert_eq!(f.ret(42, &[udp, name, 16]), 0);
    // Three bytes wait for more (MSG_MORE).
    assert_eq!(f.ret(44, &[udp, DATA, 3, 0x8000, 0, 0]), 3);

    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    let vector = DATA + 0x4200;
    for (n, word) in [DATA, PART, AREA, 4].into_iter().enumerate() {
        let at = GuestAddr(vector + 8 * n as u64);
        f.mem.write_u64(at, word).unwrap();
    }
    let main = |kernel: &mut Kernel, thread: &mut Thread, mem: &AddressSpace| {
        // The second asks for the page if the first did not.
        [(20, vector, 2), (1, AREA, 4)].map(|(number, from, length)| {
            thread.cpu.gpr[reg::RAX] = number;
            thread.cpu.gpr[reg::RDI] = stream;
            thread.cpu.gpr[reg::RSI] = from;
            thread.cpu.gpr[reg::RDX] = length;
            let reason = ExitReason::Syscall {
                rip: GuestAddr(0x1000),
            };
            kernel.handle(thread, mem, reason);
            thread.cpu.gpr[reg::RAX]
        })
    };
    let sent = served_by(&mut f, fd, main, |call, mem, at| {
        fill(call, mem, fd, at);
    });
    assert_eq!(sent, [PART + 4, 4]);
    let sent = served(&mut f, fd, 1, &[udp, AREA + PAGE, 4], |call, mem, at| {
        fill(call, mem, fd, at);
    });
    assert_eq!(sent, 4);
    assert_eq!(f.ret(45, &[reader, DATA, 64, 0, 0, 0]), 7);
}

/// A write to the original stdout keeps its file when another thread closes the
/// descriptor while its memory waits.
#[test]
fn a_write_to_the_original_output_outlives_its_descriptor() {
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    let result = served(&mut f, fd, 1, &[1, AREA, 4], |call, _, _| {
        assert_eq!(call(CLOSE, &[1]), 0);
        assert_eq!(call(11, &[AREA, 2 * PAGE]), 0);
        // The wait ends with its context.
        assert_eq!(call(CLOSE, &[fd]), 0);
    });
    assert_eq!(result, errno(Errno::EFAULT));
}

/// An append by `RWF_APPEND` moves the position, which `fdinfo` shows, only
/// once its memory is there.
#[test]
fn an_append_that_waits_leaves_the_position_alone() {
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    let (vector, shown) = (DATA + 0x4000, DATA + 0x4100);
    f.mem.write(GuestAddr(DATA), b"/appended\0").unwrap();
    let file = f.ret(2, &[DATA, 0o102, 0o600]);
    assert_eq!(f.ret(1, &[file, DATA, 9]), 9);
    assert_eq!(f.ret(8, &[file, 1, 0]), 1);
    f.mem.write_u64(GuestAddr(vector), AREA).unwrap();
    f.mem.write_u64(GuestAddr(vector + 8), 2).unwrap();
    let path = format!("/proc/self/fdinfo/{file}\0");
    f.mem.write(GuestAddr(shown), path.as_bytes()).unwrap();
    let mut position = [0; 7];
    let seen = &mut position;
    let args = [file, vector, 1, u64::MAX, 0, 0x10];
    let result = served(&mut f, fd, 328, &args, move |call, mem, address| {
        let info = call(2, &[shown, 0, 0]);
        assert_eq!(call(READ, &[info, shown, 7]), 7);
        mem.read(GuestAddr(shown), seen).unwrap();
        fill(call, mem, fd, address);
    });
    assert_eq!((result, &position), (2, b"pos:\t1\n"));
    assert_eq!(f.ret(8, &[file, 0, 1]), 11);
}

/// `writev` holds its file's write lock from before its memory waits, as
/// `write` does, so that nothing moves the end that cuts an append.
#[test]
fn a_vector_waits_with_its_files_write_lock_held() {
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    f.mem.write(GuestAddr(DATA), b"/held\0").unwrap();
    let file = f.ret(2, &[DATA, 0o2102, 0o600]);
    for (n, word) in [AREA, 3].into_iter().enumerate() {
        let at = GuestAddr(DATA + 8 * n as u64);
        f.mem.write_u64(at, word).unwrap();
    }
    let lock = f.kernel.files.descriptor(file).unwrap().file.write_lock();
    let lock = lock.unwrap();
    let held = std::sync::atomic::AtomicBool::new(false);
    let result = served(&mut f, fd, 20, &[file, DATA, 1], |call, mem, address| {
        held.store(
            lock.try_lock().is_err(),
            std::sync::atomic::Ordering::SeqCst,
        );
        fill(call, mem, fd, address);
    });
    assert_eq!((result, held.into_inner()), (3, true));
}

/// A write that `RLIMIT_FSIZE` cuts leaves alone the memory it does not take,
/// so that nothing waits for it with the file's write lock held: `writev`, and
/// an aio write.
#[test]
fn a_write_cut_by_the_size_limit_leaves_the_rest_alone() {
    const PIPE2: u64 = 293;
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let (path, vector, context) = (DATA + 0x4000, DATA + 0x4100, DATA + 0x4200);
    let (block, limit) = (DATA + 0x4300, DATA + 0x4400);
    let words = |f: &Fixture, at: u64, words: &[u64]| {
        for (n, &word) in words.iter().enumerate() {
            let at = GuestAddr(at + 8 * n as u64);
            f.mem.write_u64(at, word).unwrap();
        }
    };
    f.mem.write(GuestAddr(path), b"/cut\0").unwrap();
    let file = f.ret(2, &[path, 0o2102, 0o600]);
    f.mem.write(GuestAddr(path), b"/aio\0").unwrap();
    let other = f.ret(2, &[path, 0o2102, 0o600]);
    words(&f, vector, &[DATA, 2, AREA, 1]);
    words(&f, limit, &[2, u64::MAX]);
    assert_eq!(f.ret(160, &[1, limit]), 0);
    words(&f, context, &[0, block]);
    assert_eq!(f.ret(206, &[4, context]), 0);
    let aio = f.mem.read_u64(GuestAddr(context)).unwrap();
    // IOCB_CMD_PWRITEV of the vector.
    words(&f, block, &[0, 0, 8 | other << 32, vector, 2, 0, 0, 0]);
    assert_eq!(f.ret(PIPE2, &[ARG, 0]), 0);
    let writer = f.mem.read_u64(GuestAddr(ARG)).unwrap() >> 32;
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    let first = std::sync::atomic::AtomicU64::new(0);
    let main = |kernel: &mut Kernel, thread: &mut Thread, mem: &AddressSpace| {
        [
            [20, file, vector, 2, 0, 0],
            [209, aio, 1, context + 8, 0, 0],
            [208, aio, 1, 1, block, 0],
            [1, writer, AREA + PAGE, 8, 0, 0],
        ]
        .map(|call| {
            let regs = [reg::RAX, reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8];
            for (r, v) in regs.into_iter().zip(call) {
                thread.cpu.gpr[r] = v;
            }
            let reason = ExitReason::Syscall {
                rip: GuestAddr(0x1000),
            };
            kernel.handle(thread, mem, reason);
            thread.cpu.gpr[reg::RAX]
        })
    };
    let results = served_by(&mut f, fd, main, |call, mem, address| {
        first.store(address, std::sync::atomic::Ordering::SeqCst);
        for page in [AREA, AREA + PAGE] {
            fill(call, mem, fd, page);
        }
    });
    assert_eq!(first.into_inner(), AREA + PAGE);
    assert_eq!(results, [2, 1, 1, 8]);
    assert_eq!(f.mem.read_u64(GuestAddr(block + 16)).unwrap(), 2);
}

/// A copy that waits goes on once the context is closed, as its page is no
/// longer registered (`VM_FAULT_RETRY`): it reads zeros.
#[test]
fn a_copy_goes_on_when_its_userfaultfd_is_closed() {
    const PIPE2: u64 = 293;
    const WRITE: u64 = 1;
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, PAGE), 0);
    assert_eq!(f.ret(PIPE2, &[ARG, 0]), 0);
    let writer = f.mem.read_u64(GuestAddr(ARG)).unwrap() >> 32;
    let n = served(&mut f, fd, WRITE, &[writer, AREA, 5], |call, _, _| {
        assert_eq!(call(CLOSE, &[fd]), 0);
    });
    assert_eq!(n, 5);
    assert_eq!(f.userfault(AREA), None);
}

/// A futex word in a registered page is waited for with the queues free, as
/// Linux drops the bucket's lock before `get_user`: the thread that fills
/// the page wakes another word meanwhile. A shared word's key waits too
/// (`get_user_pages_fast`), and `FUTEX_WAKE_OP` of a private word does not
/// (`fault_in_user_writeable`): `EFAULT`.
#[test]
fn a_futex_word_is_waited_for_with_the_queues_free() {
    const WAKE: u64 = 1;
    const WAIT_PRIVATE: u64 = 128;
    const WAKE_PRIVATE: u64 = 129;
    const CMP_REQUEUE_PRIVATE: u64 = 132;
    const WAKE_OP_PRIVATE: u64 = 133;
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, 8 * PAGE), 0);
    let word = DATA + 0x4000;
    let eagain = errno(Errno::EAGAIN);
    for (page, args, expected) in [
        (0, [AREA, WAIT_PRIVATE, 7, 0, 0, 0], eagain),
        (1, [AREA + PAGE, CMP_REQUEUE_PRIVATE, 1, 1, word, 7], eagain),
        (2, [AREA + 2 * PAGE, WAKE, 1, 0, 0, 0], 0),
    ] {
        let ret = served(&mut f, fd, FUTEX, &args, |call, mem, address| {
            assert_eq!(address, AREA + page * PAGE);
            assert_eq!(call(FUTEX, &[word, WAKE_PRIVATE, 1, 0, 0, 0]), 0);
            fill(call, mem, fd, address);
        });
        assert_eq!(ret, expected, "{page}");
    }
    let op = [word, WAKE_OP_PRIVATE, 1, 1, AREA + 3 * PAGE, 0];
    assert_eq!(f.ret(FUTEX, &op), errno(Errno::EFAULT));
    assert_eq!(f.mem.resident(GuestAddr(AREA + 3 * PAGE)), Some(false));
}

/// A pin of pages (`pin_user_pages_fast` with `FOLL_LONGTERM`) waits for a
/// `userfaultfd` with the space unlocked and the pages before the fault
/// pinned, which it holds though their addresses are mapped anew meanwhile;
/// it fails where the context takes no kernel fault.
#[test]
fn a_pin_waits_for_a_userfaultfd_with_its_earlier_pages_pinned() {
    const DONTNEED: u64 = 4;
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    f.mem.write(GuestAddr(AREA), b"first").unwrap();
    assert_eq!(f.register(fd, AREA + PAGE, PAGE), 0);
    f.mem.write(GuestAddr(SRC), b"filled").unwrap();
    let pin = |kernel: &mut Kernel, thread: &mut Thread, mem: &AddressSpace| {
        let copies = Arc::new(userfaultfd::KernelCopies {
            group: Arc::clone(&kernel.group),
            tid: thread.tid,
            hub: Arc::clone(&kernel.files.readiness),
            host: Arc::clone(&kernel.host),
            inbox: Arc::clone(&kernel.inbox),
            processes: Arc::clone(&kernel.processes),
            pid: kernel.process.pid,
        });
        let _faults = KernelFaults::enter(&thread.state);
        let _copies = KernelCopies::install(copies, 0, (false, false));
        mem.pin(GuestAddr(AREA), 3 * PAGE as usize)
    };
    let pinned = served_by(&mut f, fd, pin, |call, mem, address| {
        assert_eq!(address, AREA + PAGE);
        assert_eq!(call(MADVISE, &[AREA, PAGE, DONTNEED]), 0);
        mem.write(GuestAddr(AREA), b"again").unwrap();
        fill(call, mem, fd, address);
    })
    .unwrap();
    let mut got = [0; 6];
    pinned.read(0, &mut got[..5]);
    assert_eq!(&got[..5], b"first");
    pinned.read(PAGE as usize, &mut got);
    assert_eq!(&got, b"filled");
    pinned.write(PAGE as usize, b"p");
    f.mem.read(GuestAddr(AREA + PAGE), &mut got).unwrap();
    assert_eq!(&got, b"pilled");
    drop(pinned);
    assert_eq!(f.ret(MADVISE, &[AREA + PAGE, PAGE, DONTNEED]), 0);
    assert_eq!(f.ret(CLOSE, &[fd]), 0);
    let user = f.ready(1 | NONBLOCK, 0);
    assert_eq!(f.register(user, AREA + PAGE, PAGE), 0);
    let refused = pin(&mut f.kernel, &mut f.thread, &f.mem);
    assert_eq!(refused.err(), Some(Errno::EFAULT));
    assert_eq!(f.mem.resident(GuestAddr(AREA + PAGE)), Some(false));
}

/// A `vmsplice` from a pipe holds it as it copies (`pipe_lock`), so a read
/// meanwhile takes the bytes after, none of them twice.
#[test]
fn a_read_waits_for_a_vmsplice_of_its_pipe_that_waits() {
    const PIPE2: u64 = 293;
    const WRITE: u64 = 1;
    const VMSPLICE: u64 = 278;
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, PAGE), 0);
    assert_eq!(f.ret(PIPE2, &[ARG, 0]), 0);
    let fds = f.mem.read_u64(GuestAddr(ARG)).unwrap();
    let (reader, writer) = (fds & 0xffff_ffff, fds >> 32);
    f.mem.write(GuestAddr(DATA + 0x4000), b"abcdef").unwrap();
    assert_eq!(f.ret(WRITE, &[writer, DATA + 0x4000, 6]), 6);
    f.mem.write_u64(GuestAddr(DATA + 0x4100), AREA).unwrap();
    f.mem.write_u64(GuestAddr(DATA + 0x4108), 3).unwrap();
    let file = f.kernel.files.descriptor(reader).unwrap().file;
    let mut read = None;
    let args = [reader, DATA + 0x4100, 1, 0];
    let n = served(&mut f, fd, VMSPLICE, &args, |call, mem, address| {
        let other = std::thread::spawn(move || {
            let mut bytes = [0; 8];
            let n = file.read(&mut bytes).unwrap();
            bytes[..n].to_vec()
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!other.is_finished());
        fill(call, mem, fd, address);
        read = Some(other);
    });
    assert_eq!(n, 3);
    let mut got = [0; 3];
    f.mem.read(GuestAddr(AREA), &mut got).unwrap();
    assert_eq!(&got, b"abc");
    assert_eq!(read.unwrap().join().unwrap(), b"def");
    // A pipe's buffer that cannot all be written stays in the pipe.
    assert_eq!(f.ret(WRITE, &[writer, DATA + 0x4000, 6]), 6);
    f.mem
        .write_u64(GuestAddr(DATA + 0x4100), DATA + 0x4200)
        .unwrap();
    for (at, word) in [(0x4110, 8), (0x4118, 3)] {
        f.mem.write_u64(GuestAddr(DATA + at), word).unwrap();
    }
    let args = [reader, DATA + 0x4100, 2, 0];
    assert_eq!(f.ret(VMSPLICE, &args), errno(Errno::EFAULT));
    assert_eq!(f.ret(READ, &[reader, DATA + 0x4200, 8]), 6);
}

/// Its `FIONREAD`, `F_GETPIPE_SZ` and the last close of its other end wait
/// for what holds a pipe, and a poll does not.
#[test]
fn what_looks_at_a_held_pipe_waits_and_a_poll_does_not() {
    const PIPE2: u64 = 293;
    const VMSPLICE: u64 = 278;
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, PAGE), 0);
    assert_eq!(f.ret(PIPE2, &[ARG, 0]), 0);
    let fds = f.mem.read_u64(GuestAddr(ARG)).unwrap();
    let (reader, writer) = (fds & 0xffff_ffff, fds >> 32);
    f.mem.write(GuestAddr(DATA + 0x4000), b"abcdef").unwrap();
    assert_eq!(f.ret(1, &[writer, DATA + 0x4000, 6]), 6);
    f.mem.write_u64(GuestAddr(DATA + 0x4100), AREA).unwrap();
    f.mem.write_u64(GuestAddr(DATA + 0x4108), 3).unwrap();
    let file = f.kernel.files.descriptor(reader).unwrap().file;
    let mut other = f.kernel.files.fds.lock().unwrap();
    let last = other.remove(&(writer as u32)).unwrap().file;
    drop(other);
    let again = last.reopen(1).unwrap();
    let mut waiting = Vec::new();
    let args = [reader, DATA + 0x4100, 1, 0];
    let n = served(&mut f, fd, VMSPLICE, &args, |call, mem, address| {
        let end = Arc::clone(&file);
        waiting.push(std::thread::spawn(move || {
            crate::sockets::queued(&end, false).unwrap().unwrap() as u64
        }));
        let end = Arc::clone(&file);
        waiting.push(std::thread::spawn(move || {
            crate::sockets::pipe(&end).unwrap().size()
        }));
        waiting.push(std::thread::spawn(move || {
            crate::sockets::closing(&last);
            drop(last);
            0
        }));
        let write = Arc::clone(&again);
        // A write of nothing does not.
        assert_eq!(write.write(b""), Ok(0));
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(waiting.iter().all(|thread| !thread.is_finished()));
        assert_ne!(file.readiness().unwrap().0 & 1, 0);
        // One of several descriptors of a description is not its close.
        crate::sockets::closing(&file);
        fill(call, mem, fd, address);
    });
    assert_eq!(n, 3);
    let got: Vec<u64> = waiting.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(got, [3, 65536, 0]);
}

/// A read of a pipe copies its bytes out, and a write copies its bytes in,
/// with the pipe held (`anon_pipe_read`, `anon_pipe_write`): another read or
/// write waits for theirs, and what cannot be copied stays where it is.
#[test]
fn a_pipe_s_reads_and_writes_copy_with_it_held() {
    const PIPE2: u64 = 293;
    const WRITE: u64 = 1;
    const READV: u64 = 19;
    const WRITEV: u64 = 20;
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, 2 * PAGE), 0);
    assert_eq!(f.ret(PIPE2, &[ARG, 0]), 0);
    let fds = f.mem.read_u64(GuestAddr(ARG)).unwrap();
    let (reader, writer) = (fds & 0xffff_ffff, fds >> 32);
    f.mem.write(GuestAddr(DATA + 0x4000), b"abcdef").unwrap();
    f.mem.write(GuestAddr(SRC), b"in the page").unwrap();
    assert_eq!(f.ret(WRITE, &[writer, DATA + 0x4000, 6]), 6);
    let [out, input] = [reader, writer].map(|n| f.kernel.files.descriptor(n).unwrap().file);
    let mut other = None;
    let n = served(
        &mut f,
        fd,
        READ,
        &[reader, AREA, 3],
        |call, mem, address| {
            let thread = std::thread::spawn(move || {
                let mut bytes = [0; 8];
                let n = out.read(&mut bytes).unwrap();
                bytes[..n].to_vec()
            });
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(!thread.is_finished());
            fill(call, mem, fd, address);
            other = Some(thread);
        },
    );
    assert_eq!(n, 3);
    assert_eq!(other.unwrap().join().unwrap(), b"def");
    let mut got = [0; 6];
    f.mem.read(GuestAddr(AREA), &mut got).unwrap();
    assert_eq!(&got, b"abcthe");
    let mut other = None;
    let n = served(
        &mut f,
        fd,
        WRITE,
        &[writer, AREA + PAGE, 11],
        |call, mem, address| {
            let thread = std::thread::spawn(move || input.write(b"!"));
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(!thread.is_finished());
            fill(call, mem, fd, address);
            other = Some(thread);
        },
    );
    assert_eq!(n, 11);
    assert_eq!(other.unwrap().join().unwrap(), Ok(1));
    assert_eq!(f.ret(READ, &[reader, DATA + 0x4200, 64]), 12);
    f.mem.read(GuestAddr(DATA + 0x4200), &mut got).unwrap();
    assert_eq!(&got, b"in the");
    // Only what is copied needs its buffer: a bad one past the bytes there
    // is no matter, and one in their way leaves the pipe's buffer.
    assert_eq!(f.ret(WRITE, &[writer, DATA + 0x4000, 6]), 6);
    for (at, word) in [
        (0x4100, DATA + 0x4200),
        (0x4108, 3),
        (0x4110, 8),
        (0x4118, 64),
    ] {
        f.mem.write_u64(GuestAddr(DATA + at), word).unwrap();
    }
    let vector = DATA + 0x4100;
    assert_eq!(f.ret(READV, &[reader, vector, 2]), errno(Errno::EFAULT));
    f.mem.write_u64(GuestAddr(DATA + 0x4108), 6).unwrap();
    assert_eq!(f.ret(READV, &[reader, vector, 2]), 6);
    // A write ends with the pages copied before one that cannot be.
    for (at, word) in [(0x4108, 4096), (0x4118, 100)] {
        f.mem.write_u64(GuestAddr(DATA + at), word).unwrap();
    }
    assert_eq!(f.ret(WRITEV, &[writer, vector, 2]), 4096);
    f.mem.write_u64(GuestAddr(DATA + 0x4108), 100).unwrap();
    assert_eq!(f.ret(WRITEV, &[writer, vector, 2]), errno(Errno::EFAULT));
    assert_eq!(f.ret(READ, &[reader, DATA + 0x2000, 8192]), 4096);
    assert_eq!(f.ret(WRITE, &[writer, 8, 0]), 0);
    assert_eq!(f.ret(READ, &[reader, 8, 0]), 0);
}

/// The frame of a signal waits for a `userfaultfd`, as the copies of
/// `setup_rt_frame` do, and grows a mapping that grows down.
#[test]
fn a_signal_s_frame_waits_for_a_userfaultfd() {
    const SIGACTION: u64 = 13;
    const KILL: u64 = 62;
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.register(fd, AREA, 8 * PAGE), 0);
    for (at, word) in [(0, 0x7000u64), (8, 0x0400_0000), (16, 0x7100), (24, 0)] {
        f.mem
            .write_u64(GuestAddr(DATA + 0x4000 + at), word)
            .unwrap();
    }
    assert_eq!(f.ret(SIGACTION, &[10, DATA + 0x4000, 0, 8]), 0);
    // Delivered by the checkpoint below, not by a system call before it.
    f.thread.state.signal_mask = 1 << 9;
    assert_eq!(f.ret(KILL, &[1, 10]), 0);
    f.thread.cpu.gpr[reg::RSP] = AREA + 8 * PAGE;
    let checkpoint = |kernel: &mut Kernel, thread: &mut Thread, mem: &AddressSpace| {
        thread.state.signal_mask = 0;
        kernel.checkpoint(thread, mem)
    };
    let mut filled = 0;
    let next = served_by(&mut f, fd, checkpoint, |call, mem, address| {
        assert!((AREA..AREA + 8 * PAGE).contains(&address));
        filled = address & !(PAGE - 1);
        fill(call, mem, fd, address);
        // The frame may reach into another page.
        let message = DATA + 0x6000;
        for _ in 0..100 {
            if call(READ, &[fd, message, 32]) == 32 {
                let address = mem.read_u64(GuestAddr(message + 16)).unwrap();
                fill(call, mem, fd, address);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    });
    assert_eq!(next, Next::Resume);
    assert_eq!(f.thread.cpu.rip, GuestAddr(0x7000));
    assert_eq!(f.mem.resident(GuestAddr(filled)), Some(true));
}

/// What a thread's `rseq` area needs on the way back to the program waits
/// too (`rseq_slowpath_update_usr`), with the thread off its CPU meanwhile.
#[test]
fn an_rseq_area_waits_for_a_userfaultfd_off_the_cpu() {
    const RSEQ: u64 = 334;
    const DONTNEED: u64 = 4;
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.ready(NONBLOCK, 0);
    assert_eq!(f.ret(RSEQ, &[AREA, 32, 0, 0x5305_3053]), 0);
    assert_eq!(f.kernel.enter_cpu(&mut f.thread, &f.mem), Next::Resume);
    let runner = Arc::clone(&f.kernel.seat.as_ref().unwrap().runner);
    assert!(runner.running.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(f.ret(MADVISE, &[AREA, PAGE, DONTNEED]), 0);
    assert_eq!(f.register(fd, AREA, PAGE), 0);
    f.thread.state.rseq_notify = true;
    let enter = |kernel: &mut Kernel, thread: &mut Thread, mem: &AddressSpace| {
        kernel.enter_cpu(thread, mem)
    };
    let seen = Arc::clone(&runner);
    let next = served_by(&mut f, fd, enter, |call, mem, address| {
        assert_eq!(address & !(PAGE - 1), AREA);
        assert!(!seen.running.load(std::sync::atomic::Ordering::SeqCst));
        fill(call, mem, fd, address);
    });
    assert_eq!(next, Next::Resume);
    assert!(runner.running.load(std::sync::atomic::Ordering::SeqCst));
    let mut area = [0; 8];
    f.mem.read(GuestAddr(AREA), &mut area).unwrap();
    let cpu = f.thread.state.on_cpu.unwrap().cpu;
    assert_eq!(area[..4], cpu.to_le_bytes());
    assert_eq!(area[4..], cpu.to_le_bytes());
}

/// `/proc/<pid>/mem` and `ptrace` expand a stack for their accesses
/// (`__access_remote_vm`), within the caller's `RLIMIT_STACK`.
#[test]
fn a_forced_access_below_a_mapping_that_grows_down_grows_it() {
    const OPEN: u64 = 2;
    const MMAP: u64 = 9;
    const PREAD: u64 = 17;
    const PWRITE: u64 = 18;
    let mut f = fixture();
    let at = 0x6000_0000;
    // MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS | MAP_GROWSDOWN.
    assert_eq!(f.ret(MMAP, &[at, PAGE, 3, 0x132, u64::MAX, 0]), at);
    let path = DATA + 0x4000;
    f.mem.write(GuestAddr(path), b"/proc/self/mem\0").unwrap();
    let memory = f.ret(OPEN, &[path, 2, 0]);
    assert!((memory as i64) >= 0, "{memory:#x}");
    let buf = DATA + 0x4100;
    assert_eq!(f.ret(PREAD, &[memory, buf, 4, at - PAGE + 8]), 4);
    let grown = |f: &Fixture| f.mem.vma_at(GuestAddr(at)).unwrap().0;
    assert_eq!(grown(&f), GuestAddr(at - PAGE));
    // Across two pages below it.
    assert_eq!(f.ret(PWRITE, &[memory, buf, 4, at - 2 * PAGE - 2]), 4);
    assert_eq!(grown(&f), GuestAddr(at - 3 * PAGE));
    // Farther than RLIMIT_STACK lets it.
    let far = at - (1 << 30);
    assert_eq!(f.ret(PREAD, &[memory, buf, 4, far]), errno(Errno::EIO));
    assert_eq!(grown(&f), GuestAddr(at - 3 * PAGE));
}

/// A shared futex word on a read-only anonymous page, written or not, is
/// `EFAULT`, and one in a read-only private mapping of a file is the
/// file's, as a shared mapping's is (`get_futex_key`).
#[test]
fn a_read_only_page_holds_a_shared_futex_only_of_a_file() {
    const MMAP: u64 = 9;
    const MPROTECT: u64 = 10;
    const MEMFD: u64 = 319;
    const TRUNCATE: u64 = 77;
    const WAIT: u64 = 0;
    const WAKE: u64 = 1;
    let mut f = fixture();
    let (efault, eagain) = (errno(Errno::EFAULT), errno(Errno::EAGAIN));
    f.mem.write(GuestAddr(AREA), &[1]).unwrap();
    assert_eq!(f.ret(MPROTECT, &[AREA, 2 * PAGE, 1]), 0);
    for word in [AREA, AREA + PAGE] {
        assert_eq!(f.ret(FUTEX, &[word, WAIT, 7, 0]), efault);
        assert_eq!(f.ret(FUTEX, &[word, WAKE, 1]), efault);
        assert_eq!(f.ret(FUTEX, &[word, WAIT | 128, 7, 0]), eagain);
        assert_eq!(f.ret(FUTEX, &[word, WAKE | 128, 1]), 0);
    }
    f.mem.write(GuestAddr(DATA), b"word\0").unwrap();
    let fd = f.ret(MEMFD, &[DATA, 0]);
    assert_eq!(f.ret(TRUNCATE, &[fd, PAGE]), 0);
    let private = f.ret(MMAP, &[0, PAGE, 1, 2, fd, 0]);
    let shared = f.ret(MMAP, &[0, PAGE, 3, 1, fd, 0]);
    assert_eq!(f.ret(FUTEX, &[private, WAIT, 7, 0]), eagain);
    assert_eq!(f.ret(FUTEX, &[private, WAKE, 1]), 0);
    let word = GuestAddr(private);
    f.mem.read(word, &mut [0]).unwrap();
    assert_eq!(
        f.mem.cache_offset(word),
        f.mem.shared_offset(GuestAddr(shared))
    );
}

/// The modes and the features of the read-write mode, which Linux 7.0 does
/// not have: `UFFD_FEATURE_RWP_ASYNC` needs `UFFD_FEATURE_RWP`
/// (`EINVAL`, with zeros written back), and the read-write mode needs it.
#[test]
fn the_read_write_mode_needs_its_feature() {
    let mut f = fixture();
    let einval = errno(Errno::EINVAL);
    let fd = f.ret(USERFAULTFD, &[NONBLOCK]);
    assert_eq!(
        f.ioctl(fd, API, &[0xaa, RWP_ASYNC, 0]),
        (einval, vec![0, 0, 0])
    );
    assert_eq!(f.ioctl(fd, API, &[0xaa, 0, 0]).0, 0);
    assert_eq!(f.ioctl(fd, REGISTER, &[AREA, PAGE, 8, 0]).0, einval);
    let both = f.ret(USERFAULTFD, &[NONBLOCK]);
    assert_eq!(
        f.ioctl(both, API, &[0xaa, FEATURE_RWP | RWP_ASYNC, 0]),
        (0, vec![0xaa, 0x7_ffff, 1 << 63 | 1 << 10 | 3])
    );
    assert!(f.fdinfo(both).contains("API:\taa:80060000:"));
    let fd = f.ready(NONBLOCK, FEATURE_RWP);
    f.mem.write(GuestAddr(AREA), b"a").unwrap();
    for (mode, ioctls) in [(10, None), (16, None), (8, Some(0x33c)), (9, Some(0x33c))] {
        let (ret, out) = f.ioctl(fd, REGISTER, &[AREA, PAGE, mode, 0]);
        assert_eq!(ret, if ioctls.is_some() { 0 } else { einval }, "{mode}");
        if let Some(ioctls) = ioctls {
            assert_eq!(out[3], ioctls, "{mode}");
        }
    }
    // The ranges and the modes of UFFDIO_RWPROTECT.
    for (words, error) in [
        ([AREA, PAGE, 4], Errno::EINVAL),
        ([AREA, PAGE, 3], Errno::EINVAL),
        ([AREA + 1, PAGE, 1], Errno::EINVAL),
        ([AREA, 0, 1], Errno::EINVAL),
        ([AREA, 2 * PAGE, 1], Errno::ENOENT),
        ([AREA + 4 * PAGE, PAGE, 0], Errno::ENOENT),
    ] {
        assert_eq!(f.ioctl(fd, RWPROTECT, &words).0, errno(error));
    }
    assert_eq!(f.ret(IOCTL, &[fd, RWPROTECT, 0]), errno(Errno::EFAULT));
    assert_eq!(
        f.ioctl(fd, WRITEPROTECT, &[AREA, PAGE, 1]).0,
        errno(Errno::ENOENT)
    );
    // `ur` in smaps, and bit 57 in pagemap.
    assert!(f.smaps_flags(AREA).contains(" ur"));
    assert_eq!(f.ioctl(fd, RWPROTECT, &[AREA, PAGE, 1]).0, 0);
    assert_eq!(f.mem.view().pagemap(AREA, 1).unwrap()[0] >> 57 & 1, 1);
}

impl Fixture {
    /// The `VmFlags` line of the mapping that starts at `start`.
    fn smaps_flags(&mut self, start: u64) -> String {
        self.mem
            .write(GuestAddr(DATA), b"/proc/self/smaps\0")
            .unwrap();
        let file = self.ret(2, &[DATA, 0, 0]);
        let mut text = Vec::new();
        loop {
            let n = self.ret(0, &[file, DATA + 0x1000, 0x1000]);
            assert!((n as i64) >= 0, "{n:#x}");
            if n == 0 {
                break;
            }
            let mut bytes = vec![0; n as usize];
            self.mem.read(GuestAddr(DATA + 0x1000), &mut bytes).unwrap();
            text.extend(bytes);
        }
        assert_eq!(self.ret(3, &[file]), 0);
        String::from_utf8(text)
            .unwrap()
            .lines()
            .skip_while(|line| !line.starts_with(&format!("{start:08x}-")))
            .find(|line| line.starts_with("VmFlags:"))
            .unwrap()
            .to_owned()
    }
    /// A userfaultfd with `flags` and `features`, whose range is the first
    /// four pages of [`AREA`], each written and protected from any access.
    fn rw_protected(&mut self, flags: u64, features: u64) -> u64 {
        let fd = self.ready(flags, FEATURE_RWP | features);
        for page in 0..4 {
            self.mem
                .write(GuestAddr(AREA + page * PAGE), b"kept")
                .unwrap();
        }
        assert_eq!(self.ioctl(fd, REGISTER, &[AREA, 4 * PAGE, 8, 0]).0, 0);
        assert_eq!(self.ioctl(fd, RWPROTECT, &[AREA, 4 * PAGE, 1]).0, 0);
        fd
    }
}

/// Ends the protection of the page `address` names, as a handler.
fn unprotect(call: Call<'_>, mem: &AddressSpace, fd: u64, address: u64) {
    let at = DATA + 0x5000;
    for (i, word) in [address & !(PAGE - 1), PAGE, 0].into_iter().enumerate() {
        mem.write_u64(GuestAddr(at + 8 * i as u64), word).unwrap();
    }
    assert_eq!(call(IOCTL, &[fd, RWPROTECT, at]), 0);
}

#[test]
fn an_instruction_s_access_to_a_protected_page_waits_with_its_flag() {
    for (write, fetch, flags) in [(false, false, 8), (true, false, 9), (false, true, 8)] {
        let mut f = fixture();
        f.kernel.cancellation = f.kernel.inbox.wake_token();
        let fd = f.rw_protected(NONBLOCK, 0);
        // To be fetched from; the protection stays.
        assert_eq!(f.ret(10, &[AREA, 4 * PAGE, 7]), 0);
        let next = served_by(
            &mut f,
            fd,
            |kernel, thread, mem| {
                let reason = ExitReason::PageFault {
                    rip: GuestAddr(0x1234),
                    addr: GuestAddr(AREA + 9),
                    write,
                    fetch,
                    mapped: true,
                    present: false,
                };
                let next = kernel.handle(thread, mem, reason);
                assert_eq!(thread.cpu.rip, GuestAddr(0x1234));
                next
            },
            |call, mem, address| {
                assert_eq!(address, AREA);
                let message = GuestAddr(DATA + 0x6008);
                assert_eq!(mem.read_u64(message).unwrap(), flags);
                unprotect(call, mem, fd, address);
            },
        );
        assert_eq!(next, Next::Resume);
        assert_eq!(f.mem.userfault_for(GuestAddr(AREA), write, fetch), None);
        assert!(f.mem.read_u64(GuestAddr(AREA + PAGE)).is_err());
    }
}

/// With `UFFD_FEATURE_SIGBUS` the access raises it, and one the mapping
/// itself refuses is SIGSEGV first.
#[test]
fn an_access_to_a_protected_page_raises_sigbus_or_its_mapping_s_sigsegv() {
    let mut f = fixture();
    f.rw_protected(0, SIGBUS);
    assert_eq!(
        f.fault(AREA, false),
        Next::Exit(ExitStatus::Signaled(signal::SIGBUS))
    );
    let mut f = fixture();
    f.rw_protected(0, SIGBUS);
    assert_eq!(f.ret(10, &[AREA, PAGE, 0]), 0);
    assert_eq!(
        f.fault(AREA, false),
        Next::Exit(ExitStatus::Signaled(signal::SIGSEGV))
    );
}

#[test]
fn a_system_call_waits_for_a_page_protected_from_any_access() {
    let mut f = fixture();
    f.kernel.cancellation = f.kernel.inbox.wake_token();
    let fd = f.rw_protected(NONBLOCK, 0);
    assert_eq!(f.ret(293, &[ARG, 0]), 0);
    let fds = f.mem.read_u64(GuestAddr(ARG)).unwrap();
    let (reader, writer) = (fds & 0xffff_ffff, fds >> 32);
    // A write(2) from a protected page, and a read(2) into one.
    for (number, args) in [(1, [writer, AREA, 4]), (READ, [reader, AREA + PAGE, 4])] {
        let n = served(&mut f, fd, number, &args, |call, mem, address| {
            assert_eq!(address, args[1]);
            unprotect(call, mem, fd, address);
        });
        assert_eq!(n, 4);
    }
    // `get_user_pages`, for reading whatever the protection says.
    for (page, number, args) in [
        (2, MADVISE, [AREA + 2 * PAGE, PAGE, 22]),
        (3, MLOCK, [AREA + 3 * PAGE, PAGE, 0]),
    ] {
        let ret = served(&mut f, fd, number, &args, |call, mem, address| {
            assert_eq!(address, AREA + page * PAGE);
            unprotect(call, mem, fd, address);
        });
        assert_eq!(ret, 0, "{page}");
    }
    let mut got = [0; 4];
    f.mem.read(GuestAddr(AREA + PAGE), &mut got).unwrap();
    assert_eq!(&got, b"kept");
}

#[test]
fn what_cannot_wait_fails_on_a_page_protected_from_any_access() {
    let mut f = fixture();
    let fd = f.rw_protected(1 | NONBLOCK, 0);
    let path = DATA + 0x4000;
    f.mem.write(GuestAddr(path), b"/proc/self/mem\0").unwrap();
    let memory = f.ret(2, &[path, 2, 0]);
    let eio = errno(Errno::EIO);
    assert_eq!(f.ret(17, &[memory, DATA + 0x4100, 4, AREA]), eio);
    assert_eq!(f.ret(18, &[memory, DATA + 0x4100, 4, AREA]), eio);
    assert_eq!(f.ret(1, &[1, AREA, 1]), errno(Errno::EFAULT));
    assert_eq!(f.ret(MLOCK, &[AREA, PAGE]), errno(Errno::ENOMEM));
    assert_eq!(f.ioctl(fd, UNREGISTER, &[AREA, PAGE]).0, 0);
    assert_eq!(f.ret(17, &[memory, DATA + 0x4100, 4, AREA]), 4);
    // Closing the file ends the protection of the rest.
    assert!(f.mem.read_u64(GuestAddr(AREA + PAGE)).is_err());
    assert_eq!(f.ret(3, &[fd]), 0);
    assert!(f.mem.read_u64(GuestAddr(AREA + PAGE)).is_ok());
}

#[test]
fn the_end_of_the_read_write_protection_wakes_its_range_unless_told_not_to() {
    let mut f = fixture();
    let fd = f.rw_protected(NONBLOCK, 0);
    let context = crate::userfaultfd::find(f.userfault(AREA).unwrap().context).unwrap();
    crate::userfaultfd::tests::queue(&context, AREA, 8, 0);
    assert_eq!(f.ioctl(fd, RWPROTECT, &[AREA, PAGE, 2]).0, 0);
    assert_eq!(crate::userfaultfd::tests::counts(&context), (1, 1));
    assert_eq!(f.ioctl(fd, RWPROTECT, &[AREA, PAGE, 0]).0, 0);
    assert_eq!(crate::userfaultfd::tests::counts(&context), (0, 0));
}

/// `MADV_REMOVE` frees a shared page, whose entry and protection go.
#[test]
fn a_hole_madv_remove_makes_ends_the_read_write_protection() {
    let mut f = fixture();
    let at = f.ret(9, &[0, 2 * PAGE, 3, 0x21, u64::MAX, 0]);
    assert!((at as i64) > 0, "{at:#x}");
    f.mem.write(GuestAddr(at), b"a").unwrap();
    f.mem.write(GuestAddr(at + PAGE), b"b").unwrap();
    let fd = f.ready(NONBLOCK, FEATURE_RWP);
    assert_eq!(f.ioctl(fd, REGISTER, &[at, 2 * PAGE, 8, 0]).0, 0);
    assert_eq!(f.ioctl(fd, RWPROTECT, &[at, 2 * PAGE, 1]).0, 0);
    assert!(f.mem.read_u64(GuestAddr(at)).is_err());
    assert_eq!(f.ret(MADVISE, &[at, PAGE, 9]), 0);
    assert_eq!(f.mem.read_u64(GuestAddr(at)), Ok(0));
    assert!(f.mem.read_u64(GuestAddr(at + PAGE)).is_err());
}

/// `UFFDIO_SET_MODE` (`userfaultfd_set_mode`): read whole (`EFAULT`), no
/// feature both turned on and off and none but `UFFD_FEATURE_RWP_ASYNC`
/// (`EINVAL`), which only a context with `UFFD_FEATURE_RWP` turns on
/// (`EINVAL`); then the context has it, or not, as its accesses find.
#[test]
fn set_mode_turns_rwp_async_on_and_off() {
    let mut f = fixture();
    let einval = errno(Errno::EINVAL);
    let fd = f.ret(USERFAULTFD, &[NONBLOCK]);
    assert_eq!(f.ioctl(fd, SET_MODE, &[0, 0]).0, einval);
    assert_eq!(f.ioctl(fd, API, &[0xaa, 0, 0]).0, 0);
    assert_eq!(f.ioctl(fd, SET_MODE, &[RWP_ASYNC, 0]).0, einval);
    // Turning off what is not on is no change, with or without the feature.
    assert_eq!(f.ioctl(fd, SET_MODE, &[0, RWP_ASYNC]).0, 0);
    assert_eq!(f.ioctl(fd, SET_MODE, &[0, 0]).0, 0);
    let fd = f.rw_protected(NONBLOCK, SIGBUS);
    for words in [
        [RWP_ASYNC, RWP_ASYNC],
        [WP_ASYNC, 0],
        [0, WP_ASYNC],
        [RWP_ASYNC | 1, 0],
        [FEATURE_RWP, 0],
    ] {
        assert_eq!(f.ioctl(fd, SET_MODE, &words).0, einval, "{words:?}");
    }
    assert_eq!(f.ret(IOCTL, &[fd, SET_MODE, 0]), errno(Errno::EFAULT));
    assert_eq!(f.ioctl(fd, SET_MODE, &[RWP_ASYNC, 0]).0, 0);
    assert!(f.fdinfo(fd).contains("API:\taa:80060080:"));
    assert_eq!(f.fault(AREA, false), Next::Resume);
    assert_eq!(
        f.mem.read_u64(GuestAddr(AREA)).map(|w| w as u32),
        Ok(0x7470_656b)
    );
    assert_eq!(f.ioctl(fd, SET_MODE, &[0, RWP_ASYNC]).0, 0);
    assert!(f.fdinfo(fd).contains("API:\taa:80020080:"));
    assert_eq!(
        f.fault(AREA + PAGE, false),
        Next::Exit(ExitStatus::Signaled(signal::SIGBUS))
    );
}

/// Turning `UFFD_FEATURE_RWP_ASYNC` on ends every wait of the context, whose
/// accesses then end their pages' protection.
#[test]
fn set_mode_wakes_the_waits_it_ends() {
    let mut f = fixture();
    let fd = f.rw_protected(NONBLOCK, 0);
    let context = crate::userfaultfd::find(f.userfault(AREA).unwrap().context).unwrap();
    crate::userfaultfd::tests::queue(&context, AREA, 8, 0);
    crate::userfaultfd::tests::queue(&context, AREA + PAGE, 8, 0);
    assert_eq!(f.ioctl(fd, SET_MODE, &[0, RWP_ASYNC]).0, 0);
    assert_eq!(crate::userfaultfd::tests::counts(&context), (2, 2));
    assert_eq!(f.ioctl(fd, SET_MODE, &[RWP_ASYNC, 0]).0, 0);
    assert_eq!(crate::userfaultfd::tests::counts(&context), (0, 0));
}

/// With `UFFD_FEATURE_RWP_ASYNC` an access, an instruction's or the
/// kernel's, ends the protection of its page and goes on, as
/// `do_uffd_rwp` does before any wait: with no message, no SIGBUS, and for
/// a context of user faults alone too.
#[test]
fn with_rwp_async_an_access_goes_on() {
    for features in [RWP_ASYNC, RWP_ASYNC | SIGBUS] {
        let mut f = fixture();
        let fd = f.rw_protected(1 | NONBLOCK, features);
        assert_eq!(f.fault(AREA + 9, true), Next::Resume);
        assert_eq!(f.thread.cpu.rip, GuestAddr(0x1234));
        f.mem.write(GuestAddr(AREA + 9), b"w").unwrap();
        assert_eq!(f.ret(0, &[fd, ARG, 32]), errno(Errno::EAGAIN));
        // `/proc/self/mem` and `write(2)` from another page.
        let path = DATA + 0x4000;
        f.mem.write(GuestAddr(path), b"/proc/self/mem\0").unwrap();
        let memory = f.ret(2, &[path, 2, 0]);
        assert_eq!(f.ret(17, &[memory, DATA + 0x4100, 4, AREA + PAGE]), 4);
        assert_eq!(f.ret(1, &[1, AREA + 2 * PAGE, 4]), 4);
        let entries = f.mem.view().pagemap(AREA, 4).unwrap();
        let bits: Vec<u64> = entries.iter().map(|e| e >> 57 & 1).collect();
        assert_eq!(bits, vec![0, 0, 0, 1], "{features:#x}");
    }
}
