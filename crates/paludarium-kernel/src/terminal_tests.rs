use super::*;
use paludarium_cpu::{CpuState, reg};
use paludarium_host::testing::RecordingHost;
use paludarium_mmu::{AddressSpace, MappingKind, Prot};
use paludarium_types::ExitReason;
const DATA: u64 = 0x10_0000;
struct Fixture {
    host: Arc<RecordingHost>,
    kernel: Kernel,
    thread: Thread,
    mem: AddressSpace,
}
fn fixture() -> Fixture {
    let host = Arc::new(RecordingHost::new());
    let kernel = Kernel::new(host.clone());
    let mut mem = AddressSpace::new();
    mem.map(
        Some(GuestAddr(DATA)),
        0x2000,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    Fixture {
        host,
        kernel,
        thread: Thread {
            tid: 1,
            state: ThreadState {
                pid: 1,
                ..ThreadState::default()
            },
            cpu: CpuState::default(),
        },
        mem,
    }
}
impl Fixture {
    fn ret(&mut self, n: u64, args: &[u64]) -> u64 {
        self.thread.cpu.gpr[reg::RAX] = n;
        for (r, v) in [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8, reg::R9]
            .iter()
            .zip(args)
        {
            self.thread.cpu.gpr[*r] = *v;
        }
        assert_eq!(
            self.kernel.handle(
                &mut self.thread,
                &self.mem,
                ExitReason::Syscall {
                    rip: GuestAddr(0x1000)
                }
            ),
            Next::Resume
        );
        self.thread.cpu.gpr[reg::RAX]
    }
}
use paludarium_host::{StreamId, TerminalInfo};
use paludarium_types::{Errno, GuestAddr};
fn tty() -> TerminalInfo {
    TerminalInfo::new(Default::default(), 101, 37, 7, 9)
}
#[test]
fn winsize_guest_layout() {
    let mut f = fixture();
    f.host.set_terminal_info(StreamId::Stdin, Some(tty()));
    assert_eq!(f.ret(16, &[0, 0x5413, DATA]), 0);
    let mut b = [0; 8];
    f.mem.read(GuestAddr(DATA), &mut b).unwrap();
    assert_eq!(b, [37, 0, 101, 0, 7, 0, 9, 0]);
}
#[test]
fn tcgets_guest_layout() {
    let mut f = fixture();
    let mut info = tty();
    info.attributes.input_flags = 0x12345678;
    info.attributes.control_chars[18] = 91;
    f.host.set_terminal_info(StreamId::Stderr, Some(info));
    assert_eq!(f.ret(16, &[2, 0x5401, DATA]), 0);
    let mut b = [0; 37];
    f.mem.read(GuestAddr(DATA), &mut b).unwrap();
    assert_eq!(&b[..4], &[0x78, 0x56, 0x34, 0x12]);
    assert_eq!(&b[17..36], &info.attributes.control_chars);
    assert_eq!(b[36], 0);
}
#[test]
fn unknown_request_and_nonterminal_precede_pointer() {
    let mut f = fixture();
    assert_eq!(
        f.ret(16, &[0, 0x5413, 1]),
        Errno::ENOTTY.to_syscall_return()
    );
    f.host.set_terminal_info(StreamId::Stdin, Some(tty()));
    assert_eq!(
        f.ret(16, &[0, 0xdeadbeef, 1]),
        Errno::ENOTTY.to_syscall_return()
    );
}
#[test]
fn invalid_and_closed_fd() {
    let mut f = fixture();
    assert_eq!(
        f.ret(16, &[999, 0x5413, DATA]),
        Errno::EBADF.to_syscall_return()
    );
    assert_eq!(f.ret(3, &[0]), 0);
    assert_eq!(
        f.ret(16, &[0, 0x5413, DATA]),
        Errno::EBADF.to_syscall_return()
    );
}
#[test]
fn bad_pointer_and_boundary() {
    let mut f = fixture();
    f.host.set_terminal_info(StreamId::Stdin, Some(tty()));
    assert_eq!(
        f.ret(16, &[0, 0x5401, 1]),
        Errno::EFAULT.to_syscall_return()
    );
    assert_eq!(
        f.ret(16, &[0, 0x5413, DATA + 0x2000 - 7]),
        Errno::EFAULT.to_syscall_return()
    );
}
#[test]
fn duplicate_resolves_original_stream() {
    let mut f = fixture();
    f.host.set_terminal_info(StreamId::Stdin, Some(tty()));
    let dup = f.ret(32, &[0]);
    assert_eq!(dup, 3);
    assert_eq!(f.ret(16, &[dup, 0x5413, DATA]), 0);
    assert_eq!(
        f.ret(16, &[1, 0x5413, DATA]),
        Errno::ENOTTY.to_syscall_return()
    );
}
#[test]
fn regular_file_is_not_terminal() {
    let mut f = fixture();
    f.mem.write(GuestAddr(DATA), b"/regular\0").unwrap();
    let fd = f.ret(2, &[DATA, 66, 0o600]);
    assert_eq!(fd, 3);
    f.kernel = f.kernel.with_terminal_size(80, 24);
    assert_eq!(
        f.ret(16, &[fd, 0x5401, DATA]),
        Errno::ENOTTY.to_syscall_return()
    );
}
#[test]
fn explicit_size_overrides_host() {
    let mut f = fixture();
    f.host.set_terminal_info(StreamId::Stdin, Some(tty()));
    f.kernel = f.kernel.with_terminal_size(120, 40);
    assert_eq!(f.ret(16, &[0, 0x5413, DATA]), 0);
    let mut b = [0; 8];
    f.mem.read(GuestAddr(DATA), &mut b).unwrap();
    assert_eq!(b, [40, 0, 120, 0, 7, 0, 9, 0]);
    assert_eq!(f.ret(16, &[1, 0x5401, DATA]), 0);
}
fn errno(e: Errno) -> u64 {
    e.to_syscall_return()
}
/// `fstat`'s type and size of standard stream `fd`, as `struct stat` has
/// them.
fn kind_and_size(f: &mut Fixture, fd: u64) -> (u32, u64) {
    assert_eq!(f.ret(5, &[fd, DATA]), 0);
    let mut b = [0; 144];
    f.mem.read(GuestAddr(DATA), &mut b).unwrap();
    let mode = u32::from_le_bytes(b[24..28].try_into().unwrap());
    (
        mode & 0o170_000,
        u64::from_le_bytes(b[48..56].try_into().unwrap()),
    )
}
/// The guest sees what the host has behind each standard stream, as Linux
/// shows the file a shell's redirect opened: a regular file's type and size,
/// a terminal as a character device, and a pipe where the host cannot tell
/// (WebAssembly's streams, or the differential harness's).
#[test]
fn standard_streams_show_what_the_host_has_behind_them() {
    let mut f = fixture();
    f.host.push_stdin(b"hello");
    f.host.make_regular(StreamId::Stdin);
    f.host.set_terminal_info(StreamId::Stderr, Some(tty()));
    assert_eq!(kind_and_size(&mut f, 0), (0o100_000, 5));
    assert_eq!(kind_and_size(&mut f, 1), (0o010_000, 0));
    assert_eq!(kind_and_size(&mut f, 2).0, 0o020_000);
}
/// A regular file behind standard input or output has a position, as on
/// Linux: `lseek` moves it and finds it, `pread64` and `pwrite64` leave it,
/// and reads and writes go on from it. A pipe and a terminal have none
/// (`ESPIPE`).
#[test]
fn a_regular_file_behind_a_standard_stream_has_a_position() {
    let espipe = errno(Errno::ESPIPE);
    let mut f = fixture();
    f.host.push_stdin(b"hello");
    f.host.make_regular(StreamId::Stdin);
    f.host.make_regular(StreamId::Stdout);
    f.host.set_terminal_info(StreamId::Stderr, Some(tty()));
    assert_eq!(f.ret(0, &[0, DATA, 2]), 2);
    assert_eq!(f.ret(8, &[0, 0, 1]), 2);
    assert_eq!(f.ret(17, &[0, DATA, 3, 1]), 3);
    let mut got = [0; 3];
    f.mem.read(GuestAddr(DATA), &mut got).unwrap();
    assert_eq!(&got, b"ell");
    assert_eq!(f.ret(8, &[0, 1, 0]), 1);
    assert_eq!(f.ret(0, &[0, DATA, 16]), 4);
    f.mem.write(GuestAddr(DATA), b"abcdef").unwrap();
    assert_eq!(f.ret(1, &[1, DATA, 6]), 6);
    assert_eq!(f.ret(8, &[1, 2, 0]), 2);
    assert_eq!(f.ret(1, &[1, DATA, 1]), 1);
    assert_eq!(f.ret(18, &[1, DATA + 1, 1, 5]), 1);
    assert_eq!(f.ret(8, &[1, 0, 1]), 3);
    assert_eq!(f.host.stdout(), b"abadeb");
    assert_eq!(f.ret(8, &[2, 0, 1]), espipe);
    assert_eq!(f.ret(17, &[2, DATA, 1, 0]), espipe);
    let mut f = fixture();
    assert_eq!(f.ret(8, &[0, 0, 1]), espipe);
    assert_eq!(f.ret(18, &[1, DATA, 1, 0]), espipe);
}
/// The host's `/dev/null` behind a standard stream is at 0 wherever it is
/// sought to, which the host is not asked for. A file that `dup2` puts under
/// its number, and a stream that is a file, have positions of their own.
#[test]
fn a_null_device_behind_a_standard_stream_stays_at_0() {
    let mut f = fixture();
    f.host.make_null(StreamId::Stdin);
    f.host.make_regular(StreamId::Stdout);
    for (offset, whence) in [
        (0, 1),
        (7, 0),
        (7, 1),
        (0, 2),
        (9, 3),
        (9, 4),
        (u64::MAX, 0),
    ] {
        assert_eq!(f.ret(8, &[0, offset, whence]), 0, "{offset} by {whence}");
    }
    assert_eq!(f.ret(8, &[0, 0, 5]), errno(Errno::EINVAL));
    f.mem.write(GuestAddr(DATA), b"abcdef").unwrap();
    assert_eq!(f.ret(1, &[1, DATA, 6]), 6);
    assert_eq!(f.ret(33, &[0, 5]), 5);
    assert_eq!(f.ret(33, &[1, 0]), 0);
    assert_eq!(f.ret(8, &[0, 0, 1]), 6);
    assert_eq!(f.ret(8, &[5, 0, 1]), 0);
    assert_eq!(f.ret(33, &[5, 0]), 0);
    assert_eq!(f.ret(8, &[0, 0, 1]), 0);
}
/// `lseek` looks up the descriptor, then the whence, and only then whether
/// the file can be sought in.
#[test]
fn a_whence_there_is_none_of_is_refused_for_every_file() {
    let mut f = fixture();
    f.host.make_regular(StreamId::Stdout);
    f.host.make_null(StreamId::Stderr);
    f.mem.write(GuestAddr(DATA), b"/dev/null\0").unwrap();
    let null = f.ret(2, &[DATA, 2]);
    let made = [
        ("a pipe", 0, errno(Errno::ESPIPE)),
        ("a file", 1, 0),
        ("the host's null", 2, 0),
        ("the guest's null", null, 0),
        ("eventfd", f.ret(290, &[0, 0]), 0),
        ("epoll", f.ret(291, &[0]), 0),
        ("timerfd", f.ret(283, &[1, 0]), 0),
        ("inotify", f.ret(294, &[0]), 0),
        ("closed", 700, errno(Errno::EBADF)),
    ];
    for (name, fd, by_current) in made {
        let refused = if name == "closed" {
            Errno::EBADF
        } else {
            Errno::EINVAL
        };
        assert_eq!(f.ret(8, &[fd, 0, 1]), by_current, "{name}");
        // Only the lower half of the register counts.
        assert_eq!(f.ret(8, &[fd, 0, 1 << 32 | 1]), by_current, "{name}");
        for whence in [5, 6, 255, 0xffff_ffff, 1 << 32 | 5] {
            assert_eq!(
                f.ret(8, &[fd, 0, whence]),
                errno(refused),
                "{name} by {whence}"
            );
        }
        // An eventfd and its like have no offset to read at all the same.
        if ["eventfd", "epoll", "timerfd", "inotify"].contains(&name) {
            assert_eq!(f.ret(8, &[fd, 7, 0]), 0, "{name}");
            assert_eq!(f.ret(17, &[fd, DATA, 8, 0]), errno(Errno::ESPIPE), "{name}");
        }
    }
}
/// Only a regular file behind a standard stream has a position lock, as
/// Linux gives `FMODE_ATOMIC_POS` to regular files and directories alone.
#[test]
fn only_a_regular_file_behind_a_standard_stream_has_a_position_lock() {
    let f = fixture();
    f.host.make_regular(StreamId::Stdout);
    f.host.set_terminal_info(StreamId::Stderr, Some(tty()));
    let has = |fd| {
        f.kernel
            .files
            .descriptor(fd)
            .unwrap()
            .file
            .position_lock()
            .is_some()
    };
    assert_eq!([has(0), has(1), has(2)], [false, true, false]);
}
/// A guest given a terminal (WebAssembly's `tty`) sees every standard stream
/// as a character device with no position, as a pseudo-terminal's is on
/// Linux, even where the host has a regular file behind one.
#[test]
fn a_given_terminal_is_a_character_device() {
    let mut f = fixture();
    f.host.make_regular(StreamId::Stdout);
    f.kernel = f.kernel.with_terminal_size(120, 40);
    for fd in 0..3 {
        assert_eq!(kind_and_size(&mut f, fd), (0o020_000, 0));
        assert_eq!(f.ret(8, &[fd, 0, 1]), errno(Errno::ESPIPE));
    }
    let has = f
        .kernel
        .files
        .descriptor(1)
        .unwrap()
        .file
        .position_lock()
        .is_some();
    assert!(!has);
}
/// A `write` to standard output that is a regular file waits for the
/// position lock another holds, as Linux's `fdget_pos`: its pieces go out
/// at one position, with no `lseek` between them.
#[test]
fn a_write_to_a_regular_standard_output_waits_for_the_position_lock() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let mut f = fixture();
    f.host.make_regular(StreamId::Stdout);
    let file = f.kernel.files.descriptor(1).unwrap().file;
    let done = Arc::new(AtomicBool::new(false));
    let (holding, held) = std::sync::mpsc::channel();
    let holder = {
        let (file, done) = (Arc::clone(&file), Arc::clone(&done));
        std::thread::spawn(move || {
            let _held = file.position_lock().unwrap().lock().unwrap();
            holding.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(100));
            done.store(true, SeqCst);
        })
    };
    held.recv().unwrap();
    f.mem.write(GuestAddr(DATA), b"x").unwrap();
    assert_eq!(f.ret(1, &[1, DATA, 1]), 1);
    assert!(done.load(SeqCst), "the write did not wait for the lock");
    holder.join().unwrap();
}
/// A terminal given after a stream was first looked at still makes it a
/// character device, with a terminal's mode (`crw--w----`), whatever the
/// host has behind it.
#[test]
fn a_terminal_given_later_is_still_a_character_device() {
    let mut f = fixture();
    f.host.make_regular(StreamId::Stdout);
    assert_eq!(kind_and_size(&mut f, 1).0, 0o100_000);
    f.kernel = f.kernel.with_terminal_size(120, 40);
    assert_eq!(f.ret(5, &[1, DATA]), 0);
    let mut mode = [0; 4];
    f.mem.read(GuestAddr(DATA + 24), &mut mode).unwrap();
    assert_eq!(u32::from_le_bytes(mode), 0o020_620);
    assert_eq!(f.ret(8, &[1, 0, 1]), errno(Errno::ESPIPE));
}
/// `splice` takes an offset for a regular file behind a standard stream and
/// leaves the stream's position, as Linux does for any file with one; a
/// terminal has no position (`EINVAL`), and a pipe takes no offset
/// (`ESPIPE`).
#[test]
fn splice_takes_an_offset_for_a_regular_file_behind_a_standard_stream() {
    const FDS: u64 = DATA + 0x100;
    const OFFSET: u64 = DATA + 0x200;
    let mut f = fixture();
    f.host.push_stdin(b"hello");
    f.host.make_regular(StreamId::Stdin);
    f.host.make_regular(StreamId::Stdout);
    f.host.set_terminal_info(StreamId::Stderr, Some(tty()));
    assert_eq!(f.ret(293, &[FDS, 0]), 0);
    let mut fds = [0; 8];
    f.mem.read(GuestAddr(FDS), &mut fds).unwrap();
    let read_end = u64::from(u32::from_le_bytes(fds[..4].try_into().unwrap()));
    let write_end = u64::from(u32::from_le_bytes(fds[4..].try_into().unwrap()));
    f.mem.write_u64(GuestAddr(OFFSET), 1).unwrap();
    assert_eq!(f.ret(275, &[0, OFFSET, write_end, 0, 3, 0]), 3);
    assert_eq!(f.mem.read_u64(GuestAddr(OFFSET)).unwrap(), 4);
    assert_eq!(f.ret(8, &[0, 0, 1]), 0);
    f.mem.write_u64(GuestAddr(OFFSET), 2).unwrap();
    assert_eq!(f.ret(275, &[read_end, 0, 1, OFFSET, 3, 0]), 3);
    assert_eq!(f.mem.read_u64(GuestAddr(OFFSET)).unwrap(), 5);
    assert_eq!(f.ret(8, &[1, 0, 1]), 0);
    assert_eq!(f.host.stdout(), b"\0\0ell");
    assert_eq!(
        f.ret(275, &[read_end, 0, 2, OFFSET, 1, 0]),
        errno(Errno::EINVAL)
    );
    let mut f = fixture();
    assert_eq!(f.ret(293, &[FDS, 0]), 0);
    f.mem.write_u64(GuestAddr(OFFSET), 0).unwrap();
    let mut fds = [0; 4];
    f.mem.read(GuestAddr(FDS), &mut fds).unwrap();
    let read_end = u64::from(u32::from_le_bytes(fds));
    assert_eq!(
        f.ret(275, &[read_end, 0, 1, OFFSET, 1, 0]),
        errno(Errno::ESPIPE)
    );
}
