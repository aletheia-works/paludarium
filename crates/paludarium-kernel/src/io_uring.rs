//! io_uring, as Linux 7.0's (`io_uring/`), the kernel the differential tests
//! run on, with the changes of Linux master its runners have, and with these
//! operations:
//! `IORING_OP_NOP`, `IORING_OP_EPOLL_CTL` (the one libuv batches its
//! `epoll_ctl` calls with) and `_EPOLL_WAIT`, the file transfers
//! `IORING_OP_READ`, `_READ_MULTISHOT`, `_WRITE`, `_READV`, `_WRITEV` and `_FSYNC`,
//! `IORING_OP_FILES_UPDATE`,
//! `IORING_OP_PROVIDE_BUFFERS` and `_REMOVE_BUFFERS`,
//! `IORING_OP_ASYNC_CANCEL` ([`cancel`]), the timeouts `IORING_OP_TIMEOUT`,
//! `_TIMEOUT_REMOVE` and `_LINK_TIMEOUT` ([`timeout`]), the polls
//! `IORING_OP_POLL_ADD` and `_POLL_REMOVE` ([`poll`]), the file requests
//! `IORING_OP_OPENAT`, `_OPENAT2`, `_CLOSE`, `_STATX`, `_FALLOCATE`,
//! `_FADVISE`, `_MADVISE`, `_RENAMEAT`, `_UNLINKAT`, `_MKDIRAT`,
//! `_SYMLINKAT`, `_LINKAT`, `_FTRUNCATE`, `_PIPE`, `_SYNC_FILE_RANGE`, the
//! xattr requests and `_FIXED_FD_INSTALL` ([`fs`]), and the socket
//! requests `IORING_OP_SHUTDOWN`, `_SOCKET`, `_BIND`, `_LISTEN`, `_ACCEPT`,
//! `_CONNECT`, `_SEND`, `_RECV`, `_SENDMSG`, `_RECVMSG`, `_SEND_ZC` and
//! `_SENDMSG_ZC`, with multishot accepts and receives ([`net`]),
//! `IORING_OP_MSG_RING` ([`msg_ring`]), `IORING_OP_SPLICE` and `_TEE`
//! ([`splice`]), the futex requests `IORING_OP_FUTEX_WAIT`,
//! `_FUTEX_WAKE` and `_FUTEX_WAITV` ([`futex`]), and `IORING_OP_WAITID`
//! ([`waitid`]). The
//! others answer
//! `EOPNOTSUPP`, as on a Linux built without them, and
//! `IORING_REGISTER_PROBE` says so. `IORING_REGISTER_BUFFERS` registers
//! the buffers `IORING_OP_READ_FIXED`, `_WRITE_FIXED`, `_READV_FIXED` and
//! `_WRITEV_FIXED` transfer with,
//! `IORING_REGISTER_FILES` (or `_FILES2`, with tags) the files a request
//! with `IOSQE_FIXED_FILE` names by their index, and
//! `IORING_REGISTER_PBUF_RING` a ring of the buffers a read or a receive
//! with `IOSQE_BUFFER_SELECT` chooses from, as it does from provided ones. A
//! ring set up with `IORING_SETUP_R_DISABLED` takes no requests until
//! `IORING_REGISTER_ENABLE_RINGS`, `IORING_REGISTER_RESTRICTIONS` (while it
//! is disabled) limits the requests and registrations it takes after, and
//! `IORING_REGISTER_PERSONALITY` keeps credentials a request with
//! `personality` runs with ([`register`]). The registered files, their
//! updates and their allocation range are checked as Linux master's
//! `io_uring/rsrc.c`, `register.c` and `filetable.c` check them, the
//! provided buffers and their rings as its `kbuf.c` does, and a NOP's flags
//! as the `nop.c` of Linux 7.0, the kernel the differential tests run on,
//! takes them (with master's `IOSQE_FIXED_FILE`).
//!
//! The rings are pages the kernel shares with the mappings of the ring's
//! descriptor ([`SharedPages`]). A request runs when `io_uring_enter` takes
//! it from the submission queue, and its completion goes in at the end of
//! the submission, or as task work ([`Deferred`]): an `IORING_NOP_TW`, a
//! link's next request and the rest of a failed link run after the
//! submission's completions, when the thread returns to its program, waits
//! or takes a signal, or with `IORING_SETUP_DEFER_TASKRUN` when it waits on
//! the ring, as Linux master's `tw.c` runs them. A transfer that would wait
//! for its file waits ([`arm`]), and goes on as task work of its submitter
//! once a call of any thread or process made the file ready
//! ([`complete_ready`]), waking the submitter's wait as a signal would.
//! `poll` and `epoll` watch the ring's descriptor as `io_uring_poll`
//! answers. The
//! setup flags that need a kernel thread, polled I/O or another layout of
//! the rings give `EINVAL`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use paludarium_host::{FileHandle, FileStat};
use paludarium_mmu::{PageSource, Pinned, SharedPages};
use paludarium_types::{Errno, GuestAddr};

use crate::syscalls::{Context, Outcome, err, ok};

mod bpf_filter;
mod clone;
mod cmd;
mod copy_range;
mod fs;
mod futex;
mod msg_ring;
mod napi;
mod net;
mod poll;
mod query;
mod region;
mod register;
mod resize;
mod waitid;
mod workers;

pub(crate) use register::Restrictions;
pub(crate) use workers::worker_events;
mod splice;
mod timeout;

/// The most submission queue entries, and completion queue entries.
const MAX_ENTRIES: u32 = 32768;
const MAX_CQ_ENTRIES: u32 = 2 * MAX_ENTRIES;

const SETUP_CQSIZE: u32 = 1 << 3;
const SETUP_CLAMP: u32 = 1 << 4;
const SETUP_R_DISABLED: u32 = 1 << 6;
const SETUP_SUBMIT_ALL: u32 = 1 << 7;
const SETUP_COOP_TASKRUN: u32 = 1 << 8;
const SETUP_TASKRUN_FLAG: u32 = 1 << 9;
/// `IORING_SETUP_SQE128`: every submission queue entry is 128 bytes.
const SETUP_SQE128: u32 = 1 << 10;
/// `IORING_SETUP_CQE32`: every completion queue entry is 32 bytes.
const SETUP_CQE32: u32 = 1 << 11;
const SETUP_SINGLE_ISSUER: u32 = 1 << 12;
const SETUP_DEFER_TASKRUN: u32 = 1 << 13;
/// `IORING_SETUP_NO_MMAP`: the queues are the program's memory, at the
/// `user_addr` of each queue's offsets.
const SETUP_NO_MMAP: u32 = 1 << 14;
/// `IORING_SETUP_REGISTERED_FD_ONLY`: the ring has no descriptor, only a
/// slot among the thread's registered rings.
const SETUP_REGISTERED_FD_ONLY: u32 = 1 << 15;
const SETUP_NO_SQARRAY: u32 = 1 << 16;
/// `IORING_SETUP_CQE_MIXED`: a completion is 16 bytes, or 32 bytes in two
/// entries with `IORING_CQE_F_32`.
const SETUP_CQE_MIXED: u32 = 1 << 18;
/// `IORING_SETUP_SQE_MIXED`: an entry is 64 bytes, but a 128-byte
/// operation's takes two.
const SETUP_SQE_MIXED: u32 = 1 << 19;
/// `IORING_SETUP_SQ_REWIND`: each submission starts at the first entry
/// again, and the queue's head and tail are not used.
const SETUP_SQ_REWIND: u32 = 1 << 20;
/// Every flag Linux 7.0 knows: `IORING_SETUP_IOPOLL` to `_SQ_REWIND`.
const SETUP_KNOWN: u32 = (1 << 21) - 1;
/// The flags implemented. `IOPOLL`, `SQPOLL`, `SQ_AFF`, `ATTACH_WQ` and
/// `HYBRID_IOPOLL` are not.
const SETUP_IMPLEMENTED: u32 = SETUP_CQSIZE
    | SETUP_CLAMP
    | SETUP_R_DISABLED
    | SETUP_SUBMIT_ALL
    | SETUP_COOP_TASKRUN
    | SETUP_TASKRUN_FLAG
    | SETUP_SQE128
    | SETUP_CQE32
    | SETUP_SINGLE_ISSUER
    | SETUP_DEFER_TASKRUN
    | SETUP_NO_SQARRAY
    | SETUP_CQE_MIXED
    | SETUP_SQE_MIXED
    | SETUP_SQ_REWIND
    | SETUP_NO_MMAP
    | SETUP_REGISTERED_FD_ONLY;
/// The features Linux master reports, `IORING_FEAT_SINGLE_MMAP` to
/// `_REGBUF_TYPES`, which Linux 7.0 lacks.
const FEATURES: u32 = (1 << 19) - 1;

const ENTER_GETEVENTS: u32 = 1 << 0;
const ENTER_EXT_ARG: u32 = 1 << 3;
const ENTER_REGISTERED_RING: u32 = 1 << 4;
const ENTER_ABS_TIMER: u32 = 1 << 5;
const ENTER_EXT_ARG_REG: u32 = 1 << 6;
/// `IORING_ENTER_GETEVENTS` to `_NO_IOWAIT`, Linux 7.0's. A wait counts as
/// no I/O wait anyway, so `_NO_IOWAIT` changes nothing.
const ENTER_KNOWN: u32 = (1 << 8) - 1;
/// How many ring descriptors a task may register.
const RINGFD_REG_MAX: u32 = 16;

/// `struct io_rings`: the queues' heads and tails, then the rest, and the
/// completion queue entries from the next cache line.
const SQ_HEAD: u64 = 0;
const SQ_TAIL: u64 = 4;
const CQ_HEAD: u64 = 8;
const CQ_TAIL: u64 = 12;
const SQ_RING_MASK: u64 = 16;
const CQ_RING_MASK: u64 = 20;
const SQ_RING_ENTRIES: u64 = 24;
const CQ_RING_ENTRIES: u64 = 28;
const SQ_DROPPED: u64 = 32;
const SQ_FLAGS: u64 = 36;
const CQ_FLAGS: u64 = 40;
const CQ_OVERFLOW: u64 = 44;
const CQES: u64 = 64;
/// `IORING_SQ_CQ_OVERFLOW`: completions wait in the kernel for room.
const SQ_CQ_OVERFLOW: u32 = 1 << 1;
/// `IORING_SQ_TASKRUN`: with `IORING_SETUP_TASKRUN_FLAG`, task work of the
/// ring waits to run.
const SQ_TASKRUN: u32 = 1 << 2;
/// `IO_LOCAL_TW_DEFAULT_MAX`: the task work an `IORING_SETUP_DEFER_TASKRUN`
/// ring runs at once, unless a wait wants more completions.
const LOCAL_TW_DEFAULT_MAX: u32 = 20;

const SQE_BYTES: u64 = 64;
const CQE_BYTES: u64 = 16;

/// The size of each submission queue entry of a ring of setup `flags`:
/// 128 bytes with `IORING_SETUP_SQE128`.
fn sqe_bytes(flags: u32) -> u64 {
    if flags & SETUP_SQE128 != 0 {
        2 * SQE_BYTES
    } else {
        SQE_BYTES
    }
}

/// The size of each completion queue entry of a ring of setup `flags`:
/// 32 bytes with `IORING_SETUP_CQE32`.
fn cqe_bytes(flags: u32) -> u64 {
    if flags & SETUP_CQE32 != 0 {
        2 * CQE_BYTES
    } else {
        CQE_BYTES
    }
}

/// Where `mmap` finds the rings: `IORING_OFF_SQ_RING` and `_CQ_RING` the
/// rings, `IORING_OFF_SQES` the entries, chosen by these bits of the offset.
const OFF_MMAP_MASK: u64 = 0xf800_0000;
const OFF_CQ_RING: u64 = 0x0800_0000;
const OFF_SQES: u64 = 0x1000_0000;

const OP_NOP: u8 = 0;
const OP_READV: u8 = 1;
const OP_WRITEV: u8 = 2;
const OP_FSYNC: u8 = 3;
const OP_READ_FIXED: u8 = 4;
const OP_WRITE_FIXED: u8 = 5;
const OP_ASYNC_CANCEL: u8 = 14;
const OP_FILES_UPDATE: u8 = 20;
const OP_READ: u8 = 22;
const OP_WRITE: u8 = 23;
const OP_EPOLL_CTL: u8 = 29;
const OP_PROVIDE_BUFFERS: u8 = 31;
const OP_REMOVE_BUFFERS: u8 = 32;
/// `IORING_OP_READ_MULTISHOT`.
const OP_READ_MULTISHOT: u8 = 49;
const OP_EPOLL_WAIT: u8 = 59;
const OP_READV_FIXED: u8 = 60;
const OP_WRITEV_FIXED: u8 = 61;
/// The operations implemented.
const OPS: [u8; 45] = [
    OP_NOP,
    OP_NOP128,
    OP_READV,
    OP_WRITEV,
    OP_FSYNC,
    OP_READ_FIXED,
    OP_WRITE_FIXED,
    OP_ASYNC_CANCEL,
    OP_FILES_UPDATE,
    OP_READ,
    OP_READ_MULTISHOT,
    OP_WRITE,
    OP_EPOLL_CTL,
    OP_PROVIDE_BUFFERS,
    OP_REMOVE_BUFFERS,
    OP_EPOLL_WAIT,
    OP_READV_FIXED,
    OP_WRITEV_FIXED,
    net::OP_ACCEPT,
    net::OP_CONNECT,
    net::OP_SEND,
    net::OP_RECV,
    net::OP_SENDMSG,
    net::OP_RECVMSG,
    net::OP_SEND_ZC,
    net::OP_SENDMSG_ZC,
    net::OP_SHUTDOWN,
    net::OP_SOCKET,
    net::OP_BIND,
    net::OP_LISTEN,
    msg_ring::OP_MSG_RING,
    timeout::OP_TIMEOUT,
    timeout::OP_TIMEOUT_REMOVE,
    timeout::OP_LINK_TIMEOUT,
    poll::OP_POLL_ADD,
    poll::OP_POLL_REMOVE,
    splice::OP_SPLICE,
    splice::OP_TEE,
    copy_range::OP_COPY_FILE_RANGE,
    futex::OP_FUTEX_WAIT,
    futex::OP_FUTEX_WAKE,
    futex::OP_FUTEX_WAITV,
    waitid::OP_WAITID,
    cmd::OP_URING_CMD,
    OP_URING_CMD128,
];
/// Whether operation `opcode` runs.
fn supported(opcode: u8) -> bool {
    OPS.contains(&opcode) || fs::OPS.contains(&opcode)
}
/// `IORING_OP_NOP128`: `IORING_OP_NOP` in a 128-byte entry.
const OP_NOP128: u8 = 63;
/// `IORING_OP_URING_CMD128`: `IORING_OP_URING_CMD` ([`cmd`]) in a 128-byte
/// entry, as `IORING_OP_NOP128` takes one.
const OP_URING_CMD128: u8 = 64;
/// `IORING_OP_LAST` of Linux master, after `IORING_OP_COPY_FILE_RANGE`.
const OP_LAST: u8 = 66;
/// `KMALLOC_MAX_SIZE` on x86-64: the most `kmalloc` gives at once, 4 MiB
/// (`MAX_PAGE_ORDER` 10).
const MAX_KMALLOC: u64 = 4 << 20;

/// `IOSQE_*`: what every operation takes, then what only some do.
const IOSQE_FIXED_FILE: u8 = 1 << 0;
const IOSQE_IO_DRAIN: u8 = 1 << 1;
const IOSQE_IO_LINK: u8 = 1 << 2;
const IOSQE_IO_HARDLINK: u8 = 1 << 3;
const IOSQE_ASYNC: u8 = 1 << 4;
const IOSQE_BUFFER_SELECT: u8 = 1 << 5;
const IOSQE_CQE_SKIP_SUCCESS: u8 = 1 << 6;
const SQE_COMMON_FLAGS: u8 = 1 | IOSQE_IO_LINK | IOSQE_IO_HARDLINK | IOSQE_ASYNC;
const SQE_VALID_FLAGS: u8 =
    SQE_COMMON_FLAGS | IOSQE_BUFFER_SELECT | IOSQE_IO_DRAIN | IOSQE_CQE_SKIP_SUCCESS;
const LINK_FLAGS: u8 = IOSQE_IO_LINK | IOSQE_IO_HARDLINK;
/// `IORING_NOP_INJECT_RESULT`: the NOP completes with its `len`.
const NOP_INJECT_RESULT: u32 = 1;
/// `IORING_NOP_FILE`: the NOP looks for the file of its `fd`, registered
/// with `IORING_NOP_FIXED_FILE`.
const NOP_FILE: u32 = 1 << 1;
const NOP_FIXED_FILE: u32 = 1 << 2;
/// `IORING_NOP_FIXED_BUFFER`: the NOP looks for registered buffer
/// `buf_index`.
const NOP_FIXED_BUFFER: u32 = 1 << 3;
/// `IORING_NOP_TW`: the NOP completes as task work.
const NOP_TW: u32 = 1 << 4;
/// `IORING_NOP_CQE32`: the NOP fills a 32-byte completion, which only an
/// `IORING_SETUP_CQE32` or `_CQE_MIXED` ring has.
const NOP_CQE32: u32 = 1 << 5;
/// Linux 7.0's `NOP_FLAGS`: `IORING_NOP_INJECT_RESULT` to `_CQE32`, with
/// `IORING_NOP_TW` (completing as task work).
const NOP_FLAGS: u32 = (1 << 6) - 1;
/// `IORING_ASYNC_CANCEL_*`: what an `IORING_OP_ASYNC_CANCEL` or
/// `IORING_REGISTER_SYNC_CANCEL` looks for. Every request that matches,
/// not only the first; any request; one of a file, `fd` registered with
/// `_FD_FIXED`; one of a `user_data` (without `_FD` or `_OP`, too); one of
/// an operation.
const CANCEL_ALL: u32 = 1 << 0;
const CANCEL_FD: u32 = 1 << 1;
const CANCEL_ANY: u32 = 1 << 2;
const CANCEL_FD_FIXED: u32 = 1 << 3;
const CANCEL_USERDATA: u32 = 1 << 4;
const CANCEL_OP: u32 = 1 << 5;
/// `CANCEL_FLAGS`, every flag a cancellation takes.
const CANCEL_FLAGS: u32 = (1 << 6) - 1;
/// `IORING_FSYNC_DATASYNC`, the only flag of `IORING_OP_FSYNC`.
const FSYNC_DATASYNC: u32 = 1;
/// `IORING_RW_ATTR_FLAG_PI`, the only attribute of a read or write.
const RW_ATTR_FLAG_PI: u64 = 1;
/// `RWF_HIPRI`, polled I/O, which only an `IORING_SETUP_IOPOLL` ring does.
const RWF_HIPRI: u32 = 1;
/// `RWF_NOWAIT`: the request may not wait.
const RWF_NOWAIT: u32 = 8;

const REGISTER_BUFFERS: u64 = 0;
const UNREGISTER_BUFFERS: u64 = 1;
const REGISTER_BUFFERS2: u64 = 15;
const REGISTER_BUFFERS_UPDATE: u64 = 16;
const REGISTER_FILES: u64 = 2;
const UNREGISTER_FILES: u64 = 3;
const REGISTER_FILES_UPDATE: u64 = 6;
const REGISTER_FILES2: u64 = 13;
const REGISTER_FILES_UPDATE2: u64 = 14;
const REGISTER_PROBE: u64 = 8;
const REGISTER_PBUF_RING: u64 = 22;
const UNREGISTER_PBUF_RING: u64 = 23;
const REGISTER_SYNC_CANCEL: u64 = 24;
const REGISTER_RING_FDS: u64 = 20;
const UNREGISTER_RING_FDS: u64 = 21;
const REGISTER_FILE_ALLOC_RANGE: u64 = 25;
const REGISTER_PBUF_STATUS: u64 = 26;
const REGISTER_SEND_MSG_RING: u64 = 31;
const REGISTER_EVENTFD: u64 = 4;
const UNREGISTER_EVENTFD: u64 = 5;
const REGISTER_EVENTFD_ASYNC: u64 = 7;
/// `IORING_CQ_EVENTFD_DISABLED`, which the program sets in `cq_flags`.
const CQ_EVENTFD_DISABLED: u32 = 1;
/// `IOU_PBUF_RING_MMAP`: the kernel gives the ring's pages, which the
/// ring's descriptor maps at `IORING_OFF_PBUF_RING`.
const PBUF_RING_MMAP: u16 = 1;
/// `IOU_PBUF_RING_INC`: a buffer is used up a part at a time.
const PBUF_RING_INC: u16 = 2;
const OFF_PBUF_RING: u64 = 0x8000_0000;
const OFF_PBUF_SHIFT: u64 = 16;
/// `MAX_BIDS_PER_BGID`: a buffer's ID is 16 bits of a completion.
const MAX_BIDS_PER_BGID: u64 = 1 << 16;
/// `IORING_CQE_F_MORE`: the request posts more completions.
const CQE_F_MORE: u32 = 1 << 1;
/// `IORING_CQE_F_SKIP`: an empty completion that fills the last entry of
/// an `IORING_SETUP_CQE_MIXED` queue, before a 32-byte one at its start.
const CQE_F_SKIP: u32 = 1 << 5;
/// `IORING_CQE_F_32`: a 32-byte completion of an `IORING_SETUP_CQE_MIXED`
/// queue, in two entries.
const CQE_F_32: u32 = 1 << 15;
/// `IORING_CQE_F_NOTIF`: a zero-copy send's notification.
const CQE_F_NOTIF: u32 = 1 << 3;
const CQE_F_BUFFER: u32 = 1;
const CQE_F_BUF_MORE: u32 = 1 << 4;
const CQE_BUFFER_SHIFT: u32 = 16;
/// `IORING_RSRC_REGISTER_SPARSE`: an `IORING_REGISTER_FILES2` with no
/// descriptors, its slots all empty.
const RSRC_REGISTER_SPARSE: u32 = 1;
/// `IORING_MAX_FIXED_FILES`.
const MAX_FIXED_FILES: u32 = 1 << 20;
/// `IORING_REGISTER_FILES_SKIP`: an update leaves the slot as it is.
const FILES_SKIP: i32 = -2;
/// `IORING_FILE_INDEX_ALLOC`: an `IORING_OP_FILES_UPDATE` that puts each
/// file in a free slot and gives back where.
const FILE_INDEX_ALLOC: u32 = u32::MAX;
/// `IORING_MAX_REG_BUFFERS`.
const MAX_REG_BUFFERS: u64 = 1 << 14;
/// The largest buffer one may register (`io_validate_user_buf_range`),
/// 1 TiB.
const MAX_BUFFER: u64 = 1 << 40;
/// The most pages `io_pin_pages` pins at once: an array of their pointers
/// has at most `INT_MAX` bytes.
const MAX_PINNED_PAGES: u64 = i32::MAX as u64 / 8;
/// `IORING_RSRC_UPDATE_EXTENDED`: a buffer update reads `struct
/// io_uring_regbuf_desc`s ([`read_description`]) and not `iovec`s.
const RSRC_UPDATE_EXTENDED: u32 = 1 << 1;
/// The size of `struct io_uring_regbuf_desc`.
const REGBUF_DESC_SIZE: u64 = 80;
/// `CAP_IPC_LOCK`, which spares a ring's buffers from RLIMIT_MEMLOCK.
const CAP_IPC_LOCK: u64 = 1 << 14;
/// `IORING_REGISTER_LAST` of Linux 7.0, after `_BPF_FILTER`.
const REGISTER_LAST: u64 = 38;
const REGISTER_USE_REGISTERED_RING: u64 = 1 << 31;
/// `IO_URING_OP_SUPPORTED`.
const OP_SUPPORTED: u16 = 1;

const ETIME: Errno = Errno(62);
const ECANCELED: Errno = Errno(125);
const ENOTSOCK: Errno = Errno(88);
const EALREADY: Errno = Errno(114);
const EOPNOTSUPP: Errno = Errno(95);
const EEXIST: Errno = Errno(17);
const ENOBUFS: Errno = Errno(105);
const ENXIO: Errno = Errno(6);
const EBUSY: Errno = Errno(16);
const EOVERFLOW: Errno = Errno(75);
const ENFILE: Errno = Errno(23);
const E2BIG: Errno = Errno(7);

/// The pages of a ring, which a mapping cannot reach past: a page past
/// them raises `SIGBUS`, as Linux inserts only the ring's pages.
struct RingPages {
    size: u64,
    /// The ring's inode, once a descriptor of the ring maps them.
    inode: Option<FileStat>,
    /// [`Ring::open`] of the ring a mapping shows, which stays open as long
    /// as the mapping does.
    _open: Option<workers::Open>,
}
/// The `stat` of the ring whose pages a mapping's `source` is, whose inode
/// is its own.
pub(crate) fn mapped_stat(source: &(dyn std::any::Any + Send + Sync)) -> Option<FileStat> {
    source.downcast_ref::<RingPages>()?.inode
}

impl PageSource for RingPages {
    fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        buf.fill(0);
        Ok(buf.len())
    }
    /// Linux's `io_region_mmap` makes the rings `VM_DONTEXPAND`.
    fn fixed(&self) -> bool {
        true
    }
    /// `io_region_mmap` adds `VM_DONTEXPAND`, and `vm_insert_pages`
    /// `VM_MIXEDMAP`; the ring's anonymous inode runs nothing.
    fn vma_flags(&self, flags: u64) -> u64 {
        use paludarium_mmu::vm;
        (flags | vm::DONTEXPAND | vm::MIXEDMAP) & !vm::MAYEXEC
    }
    fn size(&self) -> Option<u64> {
        Some(self.size)
    }
    fn linked(&self) -> bool {
        false
    }
    fn as_any(&self) -> Option<&(dyn std::any::Any + Send + Sync)> {
        Some(self)
    }
    /// The anonymous inode's name, as `/proc/<pid>/maps` gives it.
    fn name(&self) -> Option<Vec<u8>> {
        Some(b"anon_inode:[io_uring]".to_vec())
    }
    /// The device and inode the ring's descriptor's `fstat` gives.
    fn identity(&self) -> (u64, u64) {
        self.inode.map_or((0, 0), |stat| {
            (crate::files::Internal::AnonInodes.device(), stat.inode)
        })
    }
}

/// A ring's queues: their sizes, `struct io_rings` with the submission
/// queue's array after the completion queue entries unless
/// `IORING_SETUP_NO_SQARRAY`, and the submission queue entries. Their
/// pages charge no RLIMIT_MEMLOCK, as on the test runners' kernel and
/// Linux master (b59cabf9b4ac); Linux 7.0.14 charged them.
struct Queues {
    sq_entries: u32,
    cq_entries: u32,
    rings: RingMemory,
    sq_array: Option<u64>,
    sqes: RingMemory,
}

/// A ring and what the kernel keeps of it.
pub(crate) struct Ring {
    flags: u32,
    /// Its queues, which `IORING_REGISTER_RESIZE_RINGS` replaces
    /// ([`resize`]).
    queues: std::sync::RwLock<Arc<Queues>>,
    /// The address space that made it (`ctx->mm_account`).
    mm: u64,
    /// The thread that made it, or that enabled it, with
    /// `IORING_SETUP_SINGLE_ISSUER`: the only one that may submit and
    /// register, and wait with `IORING_SETUP_DEFER_TASKRUN`; kept as the
    /// task, not its ID, which another thread may have once it is gone.
    submitter: std::sync::OnceLock<crate::processes::TaskRef>,
    /// `IORING_SETUP_R_DISABLED`, until it is enabled.
    disabled: std::sync::atomic::AtomicBool,
    /// `IORING_REGISTER_CLOCK` gave `CLOCK_BOOTTIME` (`ctx->clockid`), which
    /// its waits then measure their time on.
    boottime: std::sync::atomic::AtomicBool,
    restrictions: Mutex<register::Restrictions>,
    /// Its registrations are restricted by its task's restrictions
    /// (`IO_RING_F_RESTRICT_INHERITED`), which hold while it is disabled.
    inherited: bool,
    personalities: Mutex<register::Personalities>,
    /// Held across a submission, as Linux's `uring_lock`: threads that
    /// submit at once take entries one after another, never the same ones.
    submitting: Mutex<()>,
    state: Mutex<State>,
    /// How many of its requests live (`ctx->nr_req_allocated`): taken
    /// from the queue and not yet gone ([`Live`]).
    live: Arc<std::sync::atomic::AtomicUsize>,
    /// Who its registered buffers charge (`ctx->user`): the user that made
    /// it, unless it had `CAP_IPC_LOCK`.
    charged: Option<(Arc<crate::memfd::SecretPages>, u32)>,
    /// The registered buffers, once `IORING_REGISTER_BUFFERS` registered
    /// them (`ctx->buf_table`).
    buffers: Mutex<Option<Buffers>>,
    /// The registered files, once `IORING_REGISTER_FILES` registered them
    /// (`ctx->file_table`).
    files: Mutex<Option<Files>>,
    /// The buffer groups, by ID (`ctx->io_bl_xa`).
    buffer_lists: Mutex<std::collections::BTreeMap<u16, BufferList>>,
    /// Its region, once `IORING_REGISTER_MEM_REGION` registered it
    /// (`ctx->param_region`).
    param_region: Mutex<Option<Arc<region::ParamRegion>>>,
    /// Its busy-poll settings (`IORING_REGISTER_NAPI`).
    napi: Mutex<napi::Napi>,
    /// The task work of an `IORING_SETUP_DEFER_TASKRUN` ring, which only
    /// its waits run (`ctx->work_list`).
    local: Mutex<VecDeque<Deferred>>,
    /// The requests that wait for their files, which a cancellation finds
    /// (`ctx->cancel_table`), and the bits of its hash.
    cancels: Mutex<Cancels>,
    hash_bits: u32,
    /// The timeouts that wait.
    timeouts: Mutex<timeout::Timeouts>,
    /// The futex waits that wait ([`futex`]).
    futexes: Mutex<futex::Waits>,
    /// The waitid requests that wait ([`waitid`]).
    waitids: Mutex<waitid::Waits>,
    /// The readiness hub of the thread that made it, which a completion
    /// tells (`io_poll_wq_wake`), and how many times one went in: its
    /// descriptor's input generation for `poll` and `epoll`.
    hub: Arc<crate::events::ReadinessHub>,
    posted: std::sync::atomic::AtomicU64,
    /// The eventfd `IORING_REGISTER_EVENTFD` registered (`ctx->io_ev_fd`).
    eventfd: Mutex<Option<RingEventfd>>,
    /// Which ring it is, for the threads' contexts that name it.
    id: u64,
    /// What goes with it and its last mapping, and with that what its
    /// threads' workers have.
    open: workers::Open,
    /// Its threads' io-wqs' limits ([`workers`]).
    workers: Mutex<workers::RingWorkers>,
    /// Its own anonymous inode's status (`anon_inode_create_getfile`).
    stat: FileStat,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
}

/// An eventfd a ring tells of its completions (`struct io_ev_fd`).
struct RingEventfd {
    counter: Arc<dyn FileHandle>,
    /// `IORING_REGISTER_EVENTFD_ASYNC`: only completions an io-wq worker
    /// posts on Linux count ([`Runner`]).
    asynchronous: bool,
    /// The completion queue's tail when it was last told
    /// (`last_cq_tail`): it is told only of new completions.
    last_tail: u32,
}

/// A thread's task work for its rings without
/// `IORING_SETUP_DEFER_TASKRUN` (`tctx->task_list`), in order, which its
/// [`crate::SignalInbox`] keeps: it runs as the thread returns to its
/// program, which every such ring tells it to (`TWA_SIGNAL`, or
/// `TWA_SIGNAL_NO_IPI` with `IORING_SETUP_COOP_TASKRUN`, which only spares a
/// thread running its program an interrupt), and as any of its rings waits.
/// Work another thread or process adds, as a request that waited for its
/// file goes on, ends the thread's interruptible wait as a signal would
/// (`TIF_NOTIFY_SIGNAL`). A new thread has none of its maker's.
#[derive(Default)]
pub(crate) struct TaskWork {
    queue: VecDeque<(std::sync::Weak<dyn FileHandle>, Deferred)>,
    /// The thread exited (`PF_EXITING`): work added from then on runs at
    /// once as Linux's `io_fallback_tw` runs it ([`run_terminated`]).
    exited: bool,
    /// The thread's io_uring context (`current->io_uring`), which making a
    /// ring, submitting to one or registering a ring descriptor gives it,
    /// neither `fork` nor `clone` copies, and `execve` takes away.
    context: Option<workers::TaskContext>,
    /// The rings it registered (`tctx->registered_rings`,
    /// `IORING_REGISTER_RING_FDS`), which `io_uring_enter` and
    /// `io_uring_register` find by index with `IORING_ENTER_REGISTERED_RING`
    /// and `IORING_REGISTER_USE_REGISTERED_RING`; `execve` and the thread's
    /// exit let go of them (`io_uring_unreg_ringfd`).
    rings: [Option<Arc<dyn FileHandle>>; RINGFD_REG_MAX as usize],
}

impl TaskWork {
    pub(crate) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

/// The requests of every ring that wait for their file to be ready
/// (`io_arm_poll_handler`), in the order they began to.
#[derive(Default)]
pub(crate) struct Polls {
    armed: Mutex<Vec<Armed>>,
    count: std::sync::atomic::AtomicUsize,
    /// Task work that came for a thread that exited, which runs once no
    /// ring's lock is held (`io_fallback_tw` queuing it for a worker): at
    /// the next [`complete_ready`], which every call's checkpoint, every
    /// wait and every thread's exit runs, so before the call that queued it
    /// returns. Work of a ring another thread holds stays for that thread to
    /// run once it lets go ([`run_fallback`]).
    fallback: Mutex<Vec<(std::sync::Weak<dyn FileHandle>, Deferred)>>,
    /// Every ring, which a thread's `execve` or exit looks through for its
    /// requests (`tctx->xa`).
    rings: Mutex<Vec<std::sync::Weak<dyn FileHandle>>>,
    /// A ring may have a timer armed ([`timeout`]).
    timers: std::sync::atomic::AtomicBool,
    /// A ring may have a futex wait that waits ([`futex`]).
    futexes: std::sync::atomic::AtomicBool,
    /// A ring may have a waitid request that waits ([`waitid`]).
    waitids: std::sync::atomic::AtomicBool,
}

/// A request that waits for its file (`struct async_poll`): the ring, the
/// thread that submitted it, whose task work it goes on as, and that
/// thread's readiness hub, the file and the events it waits for, the
/// request and the rest of its link, and the registered files it holds.
struct Armed {
    /// Its entry in the ring's [`Cancels`].
    id: u64,
    /// The ring, which a request does not keep open: once the ring's last
    /// descriptor and mapping go, its requests go too
    /// (`io_ring_ctx_wait_and_kill`).
    ring: std::sync::Weak<dyn FileHandle>,
    inbox: Arc<crate::SignalInbox>,
    hub: Arc<crate::events::ReadinessHub>,
    polled: Arc<dyn FileHandle>,
    mask: u32,
    /// The error reports of its file it has seen, when it waits for the
    /// next ([`Waits::edge`]).
    edge: Option<u64>,
    /// The readiness hub's count as it last ran, when it is past
    /// [`APOLL_MAX_RETRY`]: it goes on once anything changed since, not
    /// because its file is ready.
    blocked: Option<u32>,
    chain: Vec<Request>,
    held: Vec<Arc<Node>>,
    /// How an `IORING_OP_POLL_ADD` waits; nothing for a request that runs
    /// again once its file is ready.
    watch: Option<poll::Watch>,
}

impl Armed {
    /// Whether it goes on now: one past its polls once anything changed, else
    /// as [`goes_on`] says.
    fn goes_on(&self) -> bool {
        match self.blocked {
            Some(seen) => self.hub.token.value() != seen,
            None => goes_on(&self.polled, self.mask, self.edge),
        }
    }
    fn is(&self, ring: &Ring, id: u64) -> bool {
        self.id == id && std::ptr::addr_eq(self.ring.as_ptr(), std::ptr::from_ref(ring))
    }
    /// Its task work runs on its own, and sees that it was cancelled.
    fn queued(&self) -> bool {
        self.watch.as_ref().is_some_and(poll::Watch::queued)
    }
}

/// Task work: what is left of a request, or of its link, until it runs.
enum Deferred {
    /// `io_req_task_complete`: an `IORING_NOP_TW` that ran, or a timeout
    /// that did not expire, its completion, the registered files it holds,
    /// the rest of its link, and whether it failed.
    Complete {
        done: Done,
        held: Vec<Arc<Node>>,
        rest: Vec<Request>,
        flags: u8,
        failed: bool,
    },
    /// `io_req_task_submit`: a link's next request runs, and the rest wait
    /// for it; or a request whose file became ready runs again
    /// (`io_poll_task_func`), with the registered files it held.
    Submit(Vec<Request>, Vec<Arc<Node>>),
    /// `io_poll_task_func`: a request whose file became ready, or that a
    /// cancellation took from its wait ([`cancel`]), leaves the ring's
    /// [`Cancels`], and runs again or fails with `ECANCELED`, with the
    /// registered files it held.
    Poll {
        id: u64,
        chain: Vec<Request>,
        held: Vec<Arc<Node>>,
    },
    /// `io_poll_task_func`: a poll that waits no more ([`poll::finished`]).
    Polled(Box<Armed>),
    /// `io_poll_task_func`: a multishot poll that waits on has events
    /// ([`poll::more`]).
    PollMore { id: u64 },
    /// `io_req_tw_fail_links`: the rest of a link that failed completes,
    /// each with the error it failed to prepare with or `ECANCELED`, and
    /// none posts with `REQ_F_SKIP_LINK_CQES`.
    Fail { chain: Vec<Request>, skip: bool },
    /// `io_timeout_complete`: a timeout that expired, and its link.
    Timeout(Vec<Request>),
    /// `io_req_task_link_timeout`: a linked timeout that expired, and the
    /// `user_data` of the request it is for.
    LinkTimeout { request: Request, head: u64 },
    /// `io_msg_tw_complete`: a message from another ring's
    /// `IORING_OP_MSG_RING` posts its completion (`io_add_aux_cqe`).
    Post {
        user_data: u64,
        res: i32,
        flags: u32,
    },
    /// `io_waitid_cb`: a waitid request whose child changed looks again
    /// ([`waitid::run`]).
    Waitid(u64),
    /// `io_req_task_cancel`: a link `IOSQE_IO_DRAIN` held back fails with
    /// `ECANCELED` ([`cancel_held_back`]).
    Cancelled(Vec<Request>),
}

/// The requests of a ring that wait for their files (`ctx->cancel_table`),
/// in the order they began to, from then until their task work runs
/// (`io_poll_task_func`), and the number of the last cancellation
/// (`ctx->cancel_seq`).
#[derive(Default)]
struct Cancels {
    hashed: Vec<Hashed>,
    seq: u32,
    next: u64,
}

/// A request in [`Cancels`]: what a cancellation matches it by, whether one
/// did, and the number of the last that matched it
/// (`req->work.cancel_seq`), which the same one does not again.
struct Hashed {
    id: u64,
    /// The [`crate::SignalInbox`] of the thread that submitted it
    /// (`req->tctx`), which its `execve` or its process's exit cancels it
    /// for.
    inbox: usize,
    user_data: u64,
    opcode: u8,
    file: usize,
    /// Its file is a ring, taken by its descriptor (`REQ_F_INFLIGHT`,
    /// `io_file_get_normal`), or its link has a tracked request
    /// ([`tracked`]), which the exit of its thread alone cancels it for
    /// too.
    tracked: bool,
    cancelled: bool,
    seq: Option<u32>,
}

/// What an `IORING_OP_ASYNC_CANCEL` or `IORING_REGISTER_SYNC_CANCEL` looks
/// for (`struct io_cancel_data`): the `user_data`, the flags, the descriptor
/// of `IORING_ASYNC_CANCEL_FD` and the operation of `_OP`.
#[derive(Clone, Copy)]
struct CancelKey {
    user_data: u64,
    flags: u32,
    fd: i32,
    opcode: u8,
}

/// A completion on its way into the queue, as Linux writes it: its first
/// 16 bytes, then the 16 more it writes, if any, and whether it takes two
/// entries of a queue of 16-byte ones.
#[derive(Clone, Copy)]
struct Cqe {
    user_data: u64,
    res: i32,
    flags: u32,
    extra: Option<[u64; 2]>,
    wide: bool,
}

impl Cqe {
    /// A request's completion (`io_fill_cqe_req`), which writes the other
    /// 16 bytes of a 32-byte entry: its own, or zeros.
    fn request(ring_flags: u32, done: &Done) -> Self {
        let wide = done.flags & CQE_F_32 != 0;
        Cqe {
            user_data: done.user_data,
            res: done.res,
            flags: done.flags,
            extra: (wide || ring_flags & SETUP_CQE32 != 0).then(|| done.extra.unwrap_or_default()),
            wide,
        }
    }

    /// Another completion (`io_fill_cqe_aux`), which zeros the other 16
    /// bytes of a 32-byte entry (Linux master's f11a16c82001).
    fn aux(ring_flags: u32, user_data: u64, res: i32, flags: u32) -> Self {
        let wide = flags & CQE_F_32 != 0;
        Cqe {
            user_data,
            res,
            flags,
            extra: (wide || ring_flags & SETUP_CQE32 != 0).then_some([0; 2]),
            wide,
        }
    }

    /// The completion kept in the kernel while the queue is full
    /// (`io_alloc_ocqe`), which copies 32 bytes, zeros past what it had, in
    /// a 32-byte entry or with `IORING_CQE_F_32`, but takes two entries
    /// only for the latter in a queue of 16-byte ones
    /// (`__io_cqring_overflow_flush`).
    fn overflowed(self, ring_flags: u32) -> Self {
        let big = ring_flags & SETUP_CQE32 != 0;
        let wide = self.flags & CQE_F_32 != 0;
        Cqe {
            extra: (wide || big).then(|| self.extra.unwrap_or_default()),
            wide: wide && !big,
            ..self
        }
    }
}

/// A request that completed in a batch: its completion, whether it posts
/// one, and the task work its link goes on with.
struct Done {
    user_data: u64,
    res: i32,
    flags: u32,
    post: bool,
    /// The other 16 bytes of a 32-byte completion (`req->big_cqe`), which
    /// only `IORING_NOP_CQE32` fills here.
    extra: Option<[u64; 2]>,
    /// Its linked timeout ([`Request::ltimeout`]), which is over with it
    /// (`io_disarm_next`).
    ltimeout: Option<u64>,
    /// A worker completes it on Linux, or with `IORING_SETUP_DEFER_TASKRUN`
    /// adds it to the ring's task work ([`Runner`]).
    worker: bool,
    next: Vec<Deferred>,
}

/// Who runs, on Linux, the request that this thread runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Runner {
    /// The thread itself, or it runs none.
    Thread,
    /// An io-wq worker (`io_wq_current_is_worker`): an eventfd of
    /// `IORING_REGISTER_EVENTFD_ASYNC` counts only what one posts.
    Worker,
    /// A worker that did not find the request's file, and leaves the thread
    /// to complete it.
    Unfound,
}

thread_local! {
    static RUNNER: std::cell::Cell<Runner> = const { std::cell::Cell::new(Runner::Thread) };
}

impl Runner {
    /// The thread runs a request as this until what it gives is dropped.
    fn enter(self) -> Runs {
        Runs(RUNNER.replace(self))
    }
}

/// While it lives, the thread runs a request ([`Runner::enter`]).
struct Runs(Runner);

impl Drop for Runs {
    fn drop(&mut self) {
        RUNNER.set(self.0);
    }
}

/// A buffer group (`struct io_buffer_list`): the buffers
/// `IORING_OP_PROVIDE_BUFFERS` gave, first first, or a ring of them that
/// `IORING_REGISTER_PBUF_RING` registered. A group of provided buffers
/// stays once they are all used.
enum BufferList {
    Provided(VecDeque<Provided>),
    Ring(BufferRing),
}

/// A provided buffer (`struct io_buffer`).
#[derive(Clone, Copy)]
struct Provided {
    addr: u64,
    len: u32,
    bid: u16,
}

/// A ring of buffers the program fills (`struct io_uring_buf_ring`): its
/// tail is the last 2 bytes of the first entry, and the kernel keeps the
/// head.
struct BufferRing {
    memory: RingMemory,
    mask: u16,
    head: u16,
    incremental: bool,
    /// The fewest bytes an incremental buffer keeps (`min_left`, 1 for
    /// none given): one with fewer left is used up.
    min_left: u32,
}

/// Where a ring's queue, or a ring of buffers, is: pages the kernel gave,
/// of a size (a ring of buffers' with `IOU_PBUF_RING_MMAP`), or the
/// program's pages (a queue's with `IORING_SETUP_NO_MMAP`), which the ring
/// pinned as it took them (`io_region_pin_pages`) and uses whatever is
/// mapped there later, unmapped too.
enum RingMemory {
    Kernel(SharedPages, u64),
    User(Pinned),
}

impl RingMemory {
    fn load(&self, at: u64, bytes: &mut [u8]) {
        match self {
            RingMemory::Kernel(pages, _) => pages.load(at, bytes),
            RingMemory::User(pinned) => pinned.read(at as usize, bytes),
        }
    }

    fn store(&self, at: u64, bytes: &[u8]) {
        match self {
            RingMemory::Kernel(pages, _) => pages.store(at, bytes),
            RingMemory::User(pinned) => pinned.write(at as usize, bytes),
        }
    }

    fn store_u32(&self, at: u64, value: u32) {
        self.store(at, &value.to_le_bytes());
    }
}

impl BufferRing {
    /// The tail the program moved to.
    fn tail(&self) -> u16 {
        let mut tail = [0; 2];
        self.memory.load(14, &mut tail);
        u16::from_le_bytes(tail)
    }

    /// The entry at `index` (`io_ring_head_to_buf`): its address, length
    /// and buffer ID.
    fn entry(&self, index: u16) -> (u64, u32, u16) {
        let mut entry = [0; 16];
        self.memory
            .load(16 * u64::from(index & self.mask), &mut entry);
        (
            u64_at(&entry, 0),
            u32_at(&entry, 8),
            u16::from_le_bytes([entry[12], entry[13]]),
        )
    }

    /// Uses `len` bytes of one buffer (`io_kbuf_commit`), and says whether
    /// that buffer is used up: a whole one moves the head, and with
    /// `IOU_PBUF_RING_INC` the bytes come off the buffer's start
    /// (`io_kbuf_inc_commit`), a buffer used up, or with fewer bytes left
    /// than the ring's `min_left`, moving the head; no bytes, or a buffer of
    /// none, leaves it.
    fn commit(&mut self, mut len: u32) -> bool {
        if !self.incremental {
            self.head = self.head.wrapping_add(1);
            return true;
        }
        if len == 0 {
            return false;
        }
        while len != 0 {
            let (addr, buf_len, _) = self.entry(self.head);
            let at = 16 * u64::from(self.head & self.mask);
            let this_len = len.min(buf_len);
            let left = buf_len - this_len;
            if left >= self.min_left || this_len == 0 {
                self.memory
                    .store(at, &addr.wrapping_add(u64::from(this_len)).to_le_bytes());
                self.memory.store_u32(at + 8, left);
                return false;
            }
            self.memory.store_u32(at + 8, 0);
            self.head = self.head.wrapping_add(1);
            len -= this_len;
        }
        true
    }
}

/// A buffer a read selected: its group and ID, the bytes it reads to,
/// and, for one of a ring, whether it was used already (a file that cannot
/// be polled) and whether that left some of it.
#[derive(Clone, Copy)]
struct Chosen {
    bgid: u16,
    bid: u16,
    addr: u64,
    len: u32,
    /// The provided buffer's whole length, which it has again if it goes
    /// back to its group.
    size: u32,
    ring: bool,
    /// Whether its ring has `IOU_PBUF_RING_INC`.
    incremental: bool,
    committed: bool,
    more: bool,
}

impl Chosen {
    /// Whether a receive that filled it in part may wait for the rest, as
    /// Linux master has it since 8444de681a17: not one of a ring with
    /// `IOU_PBUF_RING_INC` that is not used yet, whose rest the ring would
    /// hand out again meanwhile.
    fn can_wait(&self) -> bool {
        self.committed || !self.incremental
    }

    /// The completion's flags of a message's receive that chose a buffer at
    /// address 0, which Linux takes for none (`ENOBUFS`) but names: a
    /// provided one is gone, and a ring's stays at its head. `None` for any
    /// other address. (A read ends as any that fails: [`give_back`].)
    fn refused(&self) -> Option<u32> {
        let more = if self.more { CQE_F_BUF_MORE } else { 0 };
        (self.addr == 0).then_some(CQE_F_BUFFER | u32::from(self.bid) << CQE_BUFFER_SHIFT | more)
    }
}

/// A registered file (`struct io_rsrc_node`), held while a slot or a
/// request of the running submission has it, and the tag
/// `IORING_REGISTER_FILES2` or `_FILES_UPDATE2` gave it: once nothing
/// holds it, a tag that is not 0 is the `user_data` of a completion of 0
/// ([`Ring::put_nodes`]).
struct Node {
    held: Held,
    tag: u64,
}

/// What a [`Node`] holds: a registered file, or a registered buffer,
/// which the nodes `IORING_REGISTER_CLONE_BUFFERS` made share ([`clone`]).
enum Held {
    File(crate::files::Descriptor),
    Buffer(Arc<RegisteredBuffer>),
}

impl Node {
    fn file(&self) -> Option<&crate::files::Descriptor> {
        match &self.held {
            Held::File(file) => Some(file),
            Held::Buffer(_) => None,
        }
    }
    fn buffer(&self) -> Option<&RegisteredBuffer> {
        match &self.held {
            Held::Buffer(buffer) => Some(buffer.as_ref()),
            Held::File(_) => None,
        }
    }
}

/// A registered buffer (`struct io_mapped_ubuf`): its address and length,
/// its pages, pinned (`io_pin_pages`), and the pages of RLIMIT_MEMLOCK it
/// charges, which it gives back once nothing holds it (`io_buffer_unmap`).
struct RegisteredBuffer {
    base: u64,
    len: u64,
    pages: Arc<paludarium_mmu::Pinned>,
    charged: Option<(Arc<crate::memfd::SecretPages>, u32)>,
    count: u64,
    /// Its pages on the registering address space's `pinned_vm`, as
    /// `io_account_mem` adds them to `ctx->mm_account`'s.
    _pinned: crate::perf::PinnedPages,
}

impl Drop for RegisteredBuffer {
    fn drop(&mut self) {
        if let Some((pages, user)) = &self.charged {
            pages.release(*user, self.count);
        }
    }
}

/// A ring's registered files: the slots of its `count` that hold an open
/// file, each held as its descriptor was, and where
/// `IORING_FILE_INDEX_ALLOC` looks for a free one (`file_alloc_start` to
/// `file_alloc_end`, from the table's `alloc_hint`).
struct Files {
    count: u32,
    slots: std::collections::BTreeMap<u32, Arc<Node>>,
    alloc: (u32, u32),
    hint: u32,
}

impl Files {
    /// Empties `slot` (`io_reset_rsrc_node`), giving what it held; the
    /// next free one is looked for from there (`io_file_bitmap_clear`).
    fn clear(&mut self, slot: u32) -> Option<Arc<Node>> {
        let held = self.slots.remove(&slot);
        if held.is_some() {
            self.hint = slot;
        }
        held
    }

    /// Puts `file` in the empty `slot`; the next free one is looked for
    /// past it (`io_file_bitmap_set`).
    fn set(&mut self, slot: u32, file: crate::files::Descriptor, tag: u64) {
        self.slots.insert(
            slot,
            Arc::new(Node {
                held: Held::File(file),
                tag,
            }),
        );
        self.hint = slot + 1;
    }

    /// A free slot in the allocation range, as `io_file_bitmap_get`
    /// finds one: from the hint to the range's end, then from its start
    /// to the hint, else `ENFILE`.
    fn free(&mut self) -> Result<u32, Errno> {
        let (start, end) = self.alloc;
        if self.hint < start || self.hint >= end {
            self.hint = start;
        }
        let mut last = end;
        loop {
            if let Some(slot) = (self.hint..last).find(|slot| !self.slots.contains_key(slot)) {
                return Ok(slot);
            }
            if self.hint == start {
                return Err(ENFILE);
            }
            last = self.hint;
            self.hint = start;
        }
    }
}

/// The part of a registered buffer a request moves
/// ([`Ring::registered`]).
struct Registered {
    pages: Arc<paludarium_mmu::Pinned>,
    /// Each piece's offset into the pages, and its length.
    pieces: Vec<(u64, usize)>,
}

/// A ring's registered buffers (`ctx->buf_table`): each slot's buffer, or
/// none for a slot registered empty. A request holds the buffer it moves
/// while it runs (`io_req_assign_buf_node`).
struct Buffers {
    slots: Vec<Option<Arc<Node>>>,
}

#[derive(Default)]
struct State {
    /// The submission queue's head the kernel moved to, which it writes to
    /// the ring after each submission.
    sq_head: u32,
    /// The completion queue's tail, which only the kernel moves.
    cq_tail: u32,
    /// Completions that found the queue full (`IORING_FEAT_NODROP`), in
    /// order: they go in as the program makes room.
    overflow: VecDeque<Cqe>,
    /// A request asked to skip its completion: `IOSQE_IO_DRAIN` is
    /// `EOPNOTSUPP` from then on.
    drain_disabled: bool,
    /// A request with `IOSQE_IO_DRAIN` came (`ctx->drain_active`): every
    /// link from then on is held back ([`hold_back`]), until one without
    /// it finds nothing held back and nothing else to wait for, or a
    /// submission starts with nothing left to wait for
    /// ([`Ring::end_drain`]).
    drain_active: bool,
    /// A request in the middle of a link had `IOSQE_IO_DRAIN`
    /// (`ctx->drain_next`): its link's first request drains, and so does
    /// the first request after the link.
    drain_next: bool,
    /// The links held back, in the order they came (`ctx->defer_list`).
    held_back: VecDeque<HeldBack>,
    /// While a submission runs, the completions of its requests, which
    /// Linux posts once it has issued them all (`compl_reqs`,
    /// `io_submit_flush_completions`); a registered file's tag goes in at
    /// once (`io_post_aux_cqe`).
    deferred: Option<Vec<Done>>,
    /// While [`Ring::end`] posts a batch's completions, which tell the
    /// eventfd once, at its end, as one `io_commit_cqring_flush` does.
    ending: bool,
    /// The registered files the requests of the running submission found,
    /// in order, which they hold until their completions are posted
    /// (`io_free_batch_list`).
    held: Vec<Arc<Node>>,
    /// Registered files and buffers no slot holds any more that a request
    /// still does: one of the running batch, or one that waits for its
    /// file ([`arm`]). Each posts its tag once nothing holds it, at the
    /// end of the batch it is let go of in ([`Ring::end`]).
    retired: Vec<Arc<Node>>,
}

/// A request taken from the submission queue and prepared.
struct Request {
    user_data: u64,
    opcode: u8,
    flags: u8,
    /// What it fails with if its preparation failed.
    failed: Option<Errno>,
    /// The timeout linked to it, once it was issued (`REQ_F_LINK_TIMEOUT`).
    ltimeout: Option<u64>,
    /// Its personality, or the credentials it was handed to an io-wq
    /// worker with, which it runs with (`REQ_F_CREDS`).
    credentials: Option<Arc<dyn register::Personality>>,
    /// A zero-copy send's notification, once its preparation made it
    /// (`zc->notif`): its `user_data` and its result.
    notif: Option<(u64, i32)>,
    /// How many times it waited for its file since it last posted a
    /// completion ([`APOLL_MAX_RETRY`]).
    polls: u8,
    /// Linux hands it to an io-wq worker whatever its operation: it was
    /// prepared while `IOSQE_IO_DRAIN` was in force, is the first of a link
    /// that drains or that a submission leaves open, or goes on in a link
    /// whose request before it a worker completed ([`forces_async`]).
    forced: bool,
    work: Work,
    _live: Live,
}

/// Counts a request among its ring's live requests ([`Ring::live`]) for as
/// long as it lives.
struct Live(Arc<std::sync::atomic::AtomicUsize>);

impl Live {
    fn new(count: &Arc<std::sync::atomic::AtomicUsize>) -> Self {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Self(Arc::clone(count))
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A link `IOSQE_IO_DRAIN` holds back (`struct io_defer_entry`), and the
/// thread that submitted it, whose task work it goes on as, and that
/// thread's readiness hub.
struct HeldBack {
    chain: Vec<Request>,
    inbox: Arc<crate::SignalInbox>,
    hub: Arc<crate::events::ReadinessHub>,
}

enum Work {
    /// `IORING_OP_NOP`: its result, and the registered or other file
    /// (`IORING_NOP_FILE`) and registered buffer
    /// (`IORING_NOP_FIXED_BUFFER`) it looks for.
    Nop {
        result: i32,
        file: Option<(i32, bool)>,
        buffer: Option<u16>,
        tw: bool,
        /// With `IORING_NOP_CQE32`, the completion's other 16 bytes.
        extra: Option<[u64; 2]>,
    },
    EpollCtl {
        epfd: i32,
        op: i32,
        fd: i32,
        event: (u32, u64),
    },
    /// `IORING_OP_EPOLL_WAIT`: the epoll of `fd`, and where at most `max`
    /// of its events go; then the file it found before it waited for it.
    EpollWait {
        fd: i32,
        fixed: bool,
        at: u64,
        max: i32,
        found: Option<crate::files::Descriptor>,
    },
    Transfer(Box<Transfer>),
    /// A socket request ([`net`]).
    Net(Box<net::Net>),
    /// `IORING_OP_TIMEOUT` and `_LINK_TIMEOUT` ([`timeout`]).
    Timeout(Box<timeout::Timeout>),
    /// `IORING_OP_TIMEOUT_REMOVE`.
    TimeoutRemove(Box<timeout::Remove>),
    /// A file request ([`fs`]).
    Fs(Box<fs::Fs>),
    /// `IORING_OP_MSG_RING`.
    Msg(Box<msg_ring::Msg>),
    /// `IORING_OP_SPLICE` and `_TEE` ([`splice`]).
    Splice(Box<splice::Splice>),
    /// `IORING_OP_COPY_FILE_RANGE` ([`copy_range`]).
    CopyRange(Box<copy_range::Copy>),
    /// `IORING_OP_POLL_ADD` ([`poll`]).
    Poll(Box<poll::Poll>),
    /// `IORING_OP_POLL_REMOVE`.
    PollRemove(Box<poll::Remove>),
    /// `IORING_OP_FUTEX_WAIT`, `_FUTEX_WAKE` and `_FUTEX_WAITV` ([`futex`]).
    Futex(Box<futex::Futex>),
    /// `IORING_OP_WAITID` ([`waitid`]).
    Waitid(Box<waitid::Wait>),
    /// `IORING_OP_URING_CMD` and `_URING_CMD128` ([`cmd`]).
    Cmd(Box<cmd::Cmd>),
    /// `IORING_OP_ASYNC_CANCEL`: what it looks for, and whether its `fd` is
    /// a registered one (`IOSQE_FIXED_FILE`).
    Cancel {
        key: CancelKey,
        fixed: bool,
    },
    Fsync {
        fd: i32,
        fixed: bool,
    },
    /// `IORING_OP_FILES_UPDATE`: the `count` descriptors at `addr` go in
    /// the registered files from `offset`, or each in a free slot.
    FilesUpdate {
        offset: u32,
        addr: u64,
        count: u32,
    },
    /// `IORING_OP_PROVIDE_BUFFERS`: `count` buffers of `len` bytes from
    /// `addr`, with the IDs from `bid`, go in group `bgid`; or
    /// `IORING_OP_REMOVE_BUFFERS`: `count` of its buffers go.
    Buffers {
        provide: bool,
        count: u32,
        addr: u64,
        len: u32,
        bgid: u16,
        bid: u16,
    },
    None,
}

/// An `IORING_OP_READ`, `_WRITE`, `_READV`, `_WRITEV`, or one of their
/// registered forms: the entry's fields, then what its preparation found.
struct Transfer {
    fd: i32,
    /// `IOSQE_FIXED_FILE`: `fd` indexes the registered files.
    fixed: bool,
    write: bool,
    vectored: bool,
    /// `IORING_OP_READ_FIXED` or `_WRITE_FIXED`, or with `vectored`
    /// `_READV_FIXED` or `_WRITEV_FIXED`: the buffers are within the
    /// registered one of index `buf_index`.
    registered: bool,
    buf_index: u16,
    /// `IOSQE_BUFFER_SELECT`: a buffer of group `buf_index` is chosen at
    /// issue.
    select: bool,
    /// `IORING_OP_READ_MULTISHOT`: it reads to a buffer of its group each
    /// time its file has data, posting each read with `IORING_CQE_F_MORE`.
    multishot: bool,
    offset: u64,
    addr: u64,
    len: u32,
    rw_flags: u32,
    ioprio: u16,
    attr_ptr: u64,
    attr_type_mask: u64,
    /// The buffers, as `io_import_rw_buffer` imported them; for a vector
    /// in a registered buffer, its entries as they were read, a length past
    /// `MAX_RW_COUNT` cut to one past it.
    segments: Vec<(u64, usize)>,
    /// For a vector in a registered buffer, the most pieces of pages its
    /// entries may take, from their whole lengths ([`within_vector`]).
    page_pieces: u64,
    /// Protection information came with it (`REQ_F_HAS_METADATA`), which
    /// no file here takes.
    metadata: bool,
    /// The provided buffer it chose before it waited for its file, which it
    /// reads to as it goes on.
    kept: Option<Chosen>,
    /// The file it found before it waited for it, and the registered buffer
    /// (`req->file`, `req->buf_node`): it goes on with them, whatever its
    /// descriptor or slots hold by then.
    found: Option<(crate::files::Descriptor, Option<Arc<Node>>)>,
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    bytes
        .get(at..at + 2)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u16::from_le_bytes)
}

fn int_at(bytes: &[u8], at: usize) -> i32 {
    u32_at(bytes, at) as i32
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    bytes
        .get(at..at + 8)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

impl Queues {
    fn load_u32(&self, at: u64) -> u32 {
        let mut bytes = [0; 4];
        self.rings.load(at, &mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn store_u32(&self, at: u64, value: u32) {
        self.rings.store_u32(at, value);
    }
}

impl Ring {
    /// Its queues as they are now.
    fn queues(&self) -> Arc<Queues> {
        Arc::clone(&self.queues.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn load_u32(&self, at: u64) -> u32 {
        self.queues().load_u32(at)
    }

    fn store_u32(&self, at: u64, value: u32) {
        self.queues().store_u32(at, value);
    }
    /// Its lock, held across a submission or a run of its task work.
    fn submitting(&self) -> std::sync::MutexGuard<'_, ()> {
        self.submitting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
    /// [`Self::submitting`], if no one holds it.
    fn try_submitting(&self) -> Option<std::sync::MutexGuard<'_, ()>> {
        match self.submitting.try_lock() {
            Ok(guard) => Some(guard),
            Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps a request's completion for the end of the running batch
    /// ([`State::deferred`]).
    fn complete(&self, done: Done) {
        let mut state = self.state();
        match &mut state.deferred {
            Some(deferred) => deferred.push(done),
            None => {
                if done.post {
                    self.post(&mut state, Cqe::request(self.flags, &done));
                }
            }
        }
    }

    /// Sets or clears `IORING_SQ_TASKRUN`, with `IORING_SETUP_TASKRUN_FLAG`.
    fn mark_taskrun(&self, set: bool) {
        if self.flags & SETUP_TASKRUN_FLAG == 0 {
            return;
        }
        let flags = self.load_u32(SQ_FLAGS);
        let marked = if set {
            flags | SQ_TASKRUN
        } else {
            flags & !SQ_TASKRUN
        };
        if marked != flags {
            self.store_u32(SQ_FLAGS, marked);
        }
    }

    /// Lets go of registered files and buffers no slot holds
    /// (`io_put_rsrc_node`): one a request holds, of the running submission
    /// or one that waits for its file, waits for that request's completion
    /// ([`State::retired`]), and the others post their tags now, in order.
    fn put_nodes(&self, gone: impl IntoIterator<Item = Arc<Node>>) {
        let mut state = self.state();
        for node in gone {
            if Arc::strong_count(&node) > 1 {
                state.retired.push(node);
            } else if node.tag != 0 {
                self.post(&mut state, Cqe::aux(self.flags, node.tag, 0, 0));
            }
        }
    }

    /// Starts a batch, a submission or a run of task work, whose
    /// completions wait for its end.
    fn begin(&self) {
        self.state().deferred = Some(Vec::new());
    }

    /// Ends a batch (`io_submit_flush_completions`): its completions go in,
    /// in order, then its requests go (`io_free_batch_list`): the task work
    /// their links go on with, which it gives, and the files they held,
    /// posting the tags of those no slot holds as each request lets go of
    /// them.
    fn end(&self) -> Vec<Deferred> {
        let mut state = self.state();
        let done = state.deferred.take().unwrap_or_default();
        state.ending = true;
        // A worker tells of each completion that finds room, or with
        // `IORING_SETUP_DEFER_TASKRUN` of the first task work of a list.
        let mut by_workers = 0;
        for done in &done {
            if done.post {
                self.post(&mut state, Cqe::request(self.flags, done));
            }
            if done.worker {
                if self.flags & SETUP_DEFER_TASKRUN != 0 {
                    by_workers = 1;
                } else if done.post && state.overflow.is_empty() {
                    by_workers += 1;
                }
            }
        }
        let mut next = Vec::new();
        for done in done {
            next.extend(done.ltimeout.and_then(|id| timeout::disarm(self, id)));
            next.extend(done.next);
        }
        for node in std::mem::take(&mut state.held) {
            if let Some(at) = state.retired.iter().position(|r| Arc::ptr_eq(r, &node))
                && Arc::strong_count(&node) == 2
            {
                let retired = state.retired.remove(at);
                if retired.tag != 0 {
                    self.post(&mut state, Cqe::aux(self.flags, retired.tag, 0, 0));
                }
            }
        }
        // What nothing holds now posts its tag; what a request that waits
        // for its file holds waits on, for the batch its completion ends.
        for retired in std::mem::take(&mut state.retired) {
            if Arc::strong_count(&retired) > 1 {
                state.retired.push(retired);
            } else if retired.tag != 0 {
                self.post(&mut state, Cqe::aux(self.flags, retired.tag, 0, 0));
            }
        }
        state.ending = false;
        self.tell_eventfd(Some(state.cq_tail));
        if by_workers > 0 {
            let _runs = Runner::Worker.enter();
            for _ in 0..by_workers {
                self.tell_eventfd(None);
            }
        }
        next
    }

    /// Lets go of the links held back that may go on now
    /// (`io_queue_deferred`), in order: the first once no other request
    /// of the ring lives, and each after it at once while neither it nor
    /// one before it drains; one that drains waits for every request
    /// before it, those let go of now too, to be gone.
    fn release(&self, state: &mut State) -> Vec<HeldBack> {
        let mut released = Vec::new();
        let mut drains = false;
        while let Some(front) = state.held_back.front() {
            drains |= front.chain[0].flags & IOSQE_IO_DRAIN != 0;
            let held: usize = state.held_back.iter().map(|h| h.chain.len()).sum();
            let others = self.live.load(std::sync::atomic::Ordering::SeqCst) != held;
            if (drains || released.is_empty()) && others {
                break;
            }
            released.extend(state.held_back.pop_front());
        }
        released
    }

    /// Ends a drain that is over as a submission of the thread of `inbox`
    /// starts: nothing is held back, no request of the ring lives and none
    /// waits as task work to complete, before which nothing submitted later
    /// may. What a submission with a
    /// drain adds after it goes to a worker still, though the drain has
    /// nothing to wait for; what the next one adds does not.
    fn end_drain(&self, inbox: &crate::SignalInbox) {
        if local_pending(self) || !inbox.task_work().is_empty() {
            return;
        }
        let mut state = self.state();
        if state.drain_active
            && state.held_back.is_empty()
            && self.live.load(std::sync::atomic::Ordering::SeqCst) == 0
        {
            state.drain_active = false;
        }
    }

    /// Tells the registered eventfd (`io_eventfd_signal`), unless the
    /// program set `IORING_CQ_EVENTFD_DISABLED`, or it was registered with
    /// `IORING_REGISTER_EVENTFD_ASYNC` and no worker posts ([`Runner`]).
    /// With the completion queue's tail,
    /// only if it moved since it was last told; without, as task work
    /// starts the list of an `IORING_SETUP_DEFER_TASKRUN` ring, always.
    fn tell_eventfd(&self, tail: Option<u32>) {
        let mut eventfd = self.eventfd.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(eventfd) = eventfd.as_mut() else {
            return;
        };
        if eventfd.asynchronous && RUNNER.get() == Runner::Thread
            || self.load_u32(CQ_FLAGS) & CQ_EVENTFD_DISABLED != 0
        {
            return;
        }
        if let Some(tail) = tail {
            if tail == eventfd.last_tail {
                return;
            }
            eventfd.last_tail = tail;
        }
        if let Some(counter) = eventfd
            .counter
            .as_any()
            .and_then(|v| v.downcast_ref::<crate::events::EventCounter>())
        {
            counter.signal();
        }
    }

    /// Puts a completion in the queue, or keeps it while the queue is full
    /// or completions wait already, which keeps them in order.
    fn post(&self, state: &mut State, cqe: Cqe) {
        let tail = state.cq_tail;
        if state.overflow.is_empty() && self.fill(state, &cqe) {
            self.moved(state);
            return;
        }
        state.overflow.push_back(cqe.overflowed(self.flags));
        if !self.flush(state) {
            if state.cq_tail != tail {
                self.moved(state);
            }
            self.posted();
        }
    }

    /// Posts a completion now, to the overflow if the queue is full
    /// (`io_post_aux_cqe`).
    fn post_now(&self, user_data: u64, res: i32, flags: u32) {
        let mut state = self.state();
        self.post(&mut state, Cqe::aux(self.flags, user_data, res, flags));
    }

    /// Posts a completion a request still goes on after
    /// (`io_req_post_cqe`), unless the queue is full or completions wait.
    fn post_aux(&self, user_data: u64, res: i32, flags: u32) -> bool {
        let mut state = self.state();
        if !state.overflow.is_empty() {
            return false;
        }
        let tail = state.cq_tail;
        let posted = self.fill(&mut state, &Cqe::aux(self.flags, user_data, res, flags));
        if state.cq_tail != tail {
            self.moved(&mut state);
        }
        posted
    }

    /// Posts a 32-byte completion a request still goes on after
    /// (`io_req_post_cqe32`), unless the queue is full or completions wait,
    /// with the batch's completions after it.
    fn post_aux32(&self, user_data: u64, res: i32, flags: u32, extra: [u64; 2]) -> bool {
        let mut state = self.state();
        if !state.overflow.is_empty() {
            return false;
        }
        let tail = state.cq_tail;
        let cqe = Cqe {
            user_data,
            res,
            flags,
            extra: Some(extra),
            wide: flags & CQE_F_32 != 0,
        };
        let posted = self.fill(&mut state, &cqe);
        if state.cq_tail != tail {
            self.moved(&mut state);
        }
        posted
    }

    /// Tells those that poll the ring's descriptor of a completion
    /// (`io_commit_cqring_flush` waking `ctx->poll_wq`).
    fn posted(&self) {
        self.posted
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.hub.changed();
    }

    /// Finds room for a completion (`io_get_cqe_overflow` and
    /// `io_cqe_cache_refill`): where it goes, and moves the tail past it, or
    /// none if the queue has no room. A 32-byte one in a mixed queue takes
    /// two entries, which do not wrap: when only the last one is left before
    /// the end, an empty `IORING_CQE_F_SKIP` one fills it, if there is room
    /// for all three (Linux master's 4f3c75125533). In an
    /// `IORING_SETUP_CQE32` queue every completion takes one entry.
    fn room(&self, state: &mut State, wide: bool) -> Option<u64> {
        let queues = self.queues();
        let entries = queues.cq_entries;
        let head = queues.load_u32(CQ_HEAD);
        let free = entries - state.cq_tail.wrapping_sub(head).min(entries);
        let takes = 1 + u32::from(wide && self.flags & SETUP_CQE_MIXED != 0);
        let mut off = state.cq_tail & (entries - 1);
        let skipped = u32::from(off + takes > entries);
        if free < skipped + takes {
            return None;
        }
        if skipped != 0 {
            let mut skip = [0; CQE_BYTES as usize];
            skip[12..].copy_from_slice(&CQE_F_SKIP.to_le_bytes());
            queues.rings.store(CQES + u64::from(off) * CQE_BYTES, &skip);
            off = 0;
        }
        state.cq_tail = state.cq_tail.wrapping_add(skipped + takes);
        Some(CQES + u64::from(off) * cqe_bytes(self.flags))
    }

    /// Writes a completion into the queue, if it has room ([`Ring::room`]).
    fn fill(&self, state: &mut State, cqe: &Cqe) -> bool {
        let Some(at) = self.room(state, cqe.wide) else {
            return false;
        };
        let mut bytes = [0; 2 * CQE_BYTES as usize];
        bytes[..8].copy_from_slice(&cqe.user_data.to_le_bytes());
        bytes[8..12].copy_from_slice(&cqe.res.to_le_bytes());
        bytes[12..16].copy_from_slice(&cqe.flags.to_le_bytes());
        let len = match cqe.extra {
            Some([extra1, extra2]) => {
                bytes[16..24].copy_from_slice(&extra1.to_le_bytes());
                bytes[24..].copy_from_slice(&extra2.to_le_bytes());
                bytes.len()
            }
            None => CQE_BYTES as usize,
        };
        self.queues().rings.store(at, &bytes[..len]);
        true
    }

    /// Publishes the tail the completions moved, and tells those that wait
    /// for them.
    fn moved(&self, state: &mut State) {
        self.store_u32(CQ_TAIL, state.cq_tail);
        self.posted();
        if !state.ending {
            self.tell_eventfd(Some(state.cq_tail));
        }
        self.mark_overflow(state);
    }

    /// Sets `IORING_SQ_CQ_OVERFLOW` while completions wait in the kernel.
    fn mark_overflow(&self, state: &State) {
        let flags = self.load_u32(SQ_FLAGS);
        let waiting = if state.overflow.is_empty() {
            flags & !SQ_CQ_OVERFLOW
        } else {
            flags | SQ_CQ_OVERFLOW
        };
        if waiting != flags {
            self.store_u32(SQ_FLAGS, waiting);
        }
    }

    /// Moves the completions waiting in the kernel into the room the
    /// program made (`__io_cqring_overflow_flush`), and says whether any
    /// still wait in `sq_flags`, and whether it moved any.
    fn flush(&self, state: &mut State) -> bool {
        let tail = state.cq_tail;
        let mut moved = false;
        while let Some(&cqe) = state.overflow.front()
            && self.fill(state, &cqe)
        {
            state.overflow.pop_front();
            moved = true;
        }
        if state.cq_tail != tail {
            self.moved(state);
        } else {
            self.mark_overflow(state);
        }
        moved
    }

    /// How many completions the program has not consumed.
    fn completions(&self) -> u32 {
        self.load_u32(CQ_TAIL).wrapping_sub(self.load_u32(CQ_HEAD))
    }

    /// Linux's `io_init_req` and the operation's `prep`: the checks of the
    /// entry, then its operation's own.
    ///
    /// `too_wide` is a 128-byte operation that has no room ([`submit`]);
    /// `head` is the first request of the link it joins, if any.
    fn prepare(
        &self,
        state: &mut State,
        sqe: &[u8],
        too_wide: bool,
        head: Option<&mut Request>,
    ) -> Request {
        let opcode = sqe[0];
        let flags = sqe[1];
        let in_link = head.is_some();
        let mut request = Request {
            user_data: u64_at(sqe, 32),
            opcode,
            flags,
            failed: None,
            ltimeout: None,
            credentials: None,
            notif: None,
            polls: 0,
            forced: false,
            work: Work::None,
            _live: Live::new(&self.live),
        };
        let fail = |mut request: Request, e: Errno| {
            request.failed = Some(e);
            request
        };
        if opcode >= OP_LAST || too_wide {
            return fail(request, Errno::EINVAL);
        }
        if flags & !SQE_COMMON_FLAGS != 0 {
            if flags & !SQE_VALID_FLAGS != 0 {
                return fail(request, Errno::EINVAL);
            }
            // Only the reads, sends and receives, but no `IORING_OP_SENDMSG`,
            // and the commands select a buffer (`buffer_select`).
            if flags & IOSQE_BUFFER_SELECT != 0
                && !matches!(
                    opcode,
                    OP_READ
                        | OP_READ_MULTISHOT
                        | OP_READV
                        | net::OP_SEND
                        | net::OP_RECV
                        | net::OP_RECVMSG
                        | cmd::OP_URING_CMD
                        | OP_URING_CMD128
                )
            {
                return fail(request, EOPNOTSUPP);
            }
            if flags & IOSQE_CQE_SKIP_SUCCESS != 0 {
                state.drain_disabled = true;
            }
            if flags & IOSQE_IO_DRAIN != 0 {
                if state.drain_disabled {
                    return fail(request, EOPNOTSUPP);
                }
                // In the middle of a link, the link drains as a whole, and
                // so does what comes after it.
                state.drain_active = true;
                if let Some(head) = head {
                    head.flags |= IOSQE_IO_DRAIN;
                    head.forced = true;
                    state.drain_next = true;
                }
            }
        }
        if !self.allows_request(opcode, flags) {
            return fail(request, Errno::EACCES);
        }
        // The first request after a link that drained drains too.
        if state.drain_next && !in_link {
            state.drain_next = false;
            state.drain_active = true;
            request.flags |= IOSQE_IO_DRAIN;
        }
        request.forced = state.drain_active;
        let transfer = matches!(
            opcode,
            OP_READ
                | OP_READ_MULTISHOT
                | OP_WRITE
                | OP_READV
                | OP_WRITEV
                | OP_READ_FIXED
                | OP_WRITE_FIXED
                | OP_READV_FIXED
                | OP_WRITEV_FIXED
        );
        // Only the transfers take a priority, and an accept, a send and a
        // receive their flags there (`ioprio`).
        let takes_ioprio = transfer
            || matches!(
                opcode,
                net::OP_ACCEPT
                    | net::OP_SEND
                    | net::OP_RECV
                    | net::OP_SENDMSG
                    | net::OP_RECVMSG
                    | net::OP_SEND_ZC
                    | net::OP_SENDMSG_ZC
            );
        if supported(opcode) && !takes_ioprio && u16::from_le_bytes([sqe[2], sqe[3]]) != 0 {
            return fail(request, Errno::EINVAL);
        }
        let personality = u16::from_le_bytes([sqe[42], sqe[43]]);
        if personality != 0 {
            request.credentials = self.personality(personality);
            if request.credentials.is_none() {
                return fail(request, Errno::EINVAL);
            }
        }
        let int_at = |at: usize| int_at(sqe, at);
        let fixed = flags & IOSQE_FIXED_FILE != 0;
        // `io_read_mshot_prep`: provided buffers only, and no `addr` or
        // `len` (`EINVAL`).
        if opcode == OP_READ_MULTISHOT
            && (flags & IOSQE_BUFFER_SELECT == 0 || u64_at(sqe, 16) != 0 || u32_at(sqe, 24) != 0)
        {
            return fail(request, Errno::EINVAL);
        }
        request.work = match opcode {
            _ if transfer => Work::Transfer(Box::new(Transfer {
                fd: int_at(4),
                fixed,
                write: matches!(
                    opcode,
                    OP_WRITE | OP_WRITEV | OP_WRITE_FIXED | OP_WRITEV_FIXED
                ),
                vectored: matches!(
                    opcode,
                    OP_READV | OP_WRITEV | OP_READV_FIXED | OP_WRITEV_FIXED
                ),
                registered: matches!(
                    opcode,
                    OP_READ_FIXED | OP_WRITE_FIXED | OP_READV_FIXED | OP_WRITEV_FIXED
                ),
                buf_index: u16::from_le_bytes([sqe[40], sqe[41]]),
                select: flags & IOSQE_BUFFER_SELECT != 0,
                multishot: opcode == OP_READ_MULTISHOT,
                offset: u64_at(sqe, 8),
                addr: u64_at(sqe, 16),
                len: u32_at(sqe, 24),
                rw_flags: u32_at(sqe, 28),
                ioprio: u16::from_le_bytes([sqe[2], sqe[3]]),
                attr_ptr: u64_at(sqe, 48),
                attr_type_mask: u64_at(sqe, 56),
                segments: Vec::new(),
                page_pieces: 0,
                metadata: false,
                kept: None,
                found: None,
            })),
            OP_FSYNC => {
                // `io_fsync_prep`.
                if u64_at(sqe, 16) != 0
                    || u16::from_le_bytes([sqe[40], sqe[41]]) != 0
                    || int_at(44) != 0
                    || u32_at(sqe, 28) & !FSYNC_DATASYNC != 0
                    || (u64_at(sqe, 8) as i64) < 0
                {
                    return fail(request, Errno::EINVAL);
                }
                Work::Fsync {
                    fd: int_at(4),
                    fixed,
                }
            }
            OP_FILES_UPDATE => {
                // `io_files_update_prep`.
                if fixed || u32_at(sqe, 28) != 0 || int_at(44) != 0 || u32_at(sqe, 24) == 0 {
                    return fail(request, Errno::EINVAL);
                }
                Work::FilesUpdate {
                    offset: u64_at(sqe, 8) as u32,
                    addr: u64_at(sqe, 16),
                    count: u32_at(sqe, 24),
                }
            }
            OP_PROVIDE_BUFFERS | OP_REMOVE_BUFFERS => {
                match prepare_buffers(opcode == OP_PROVIDE_BUFFERS, sqe) {
                    Ok(work) => work,
                    Err(e) => return fail(request, e),
                }
            }
            OP_NOP | OP_NOP128 => {
                // `io_nop_prep`: a 32-byte completion needs a ring that has
                // them, and carries `off` and `addr`.
                let nop_flags = u32_at(sqe, 28);
                let has = |flag: u32| nop_flags & flag != 0;
                if nop_flags & !NOP_FLAGS != 0
                    || has(NOP_CQE32) && self.flags & (SETUP_CQE32 | SETUP_CQE_MIXED) == 0
                {
                    return fail(request, Errno::EINVAL);
                }
                Work::Nop {
                    result: if has(NOP_INJECT_RESULT) {
                        int_at(24)
                    } else {
                        0
                    },
                    // `IOSQE_FIXED_FILE` names a registered one too.
                    file: has(NOP_FILE).then(|| (int_at(4), fixed || has(NOP_FIXED_FILE))),
                    buffer: has(NOP_FIXED_BUFFER).then(|| u16::from_le_bytes([sqe[40], sqe[41]])),
                    tw: has(NOP_TW),
                    extra: has(NOP_CQE32).then(|| [u64_at(sqe, 8), u64_at(sqe, 16)]),
                }
            }
            OP_ASYNC_CANCEL => {
                // `io_async_cancel_prep`, as Linux master has it:
                // `IORING_ASYNC_CANCEL_ANY` matches any file and operation,
                // and `_OP` takes none past `IORING_OP_LAST` (85a58309c0d5).
                let cancel_flags = u32_at(sqe, 28);
                let op = u32_at(sqe, 24);
                if u64_at(sqe, 8) != 0
                    || int_at(44) != 0
                    || cancel_flags & !CANCEL_FLAGS != 0
                    || cancel_flags & CANCEL_ANY != 0 && cancel_flags & (CANCEL_FD | CANCEL_OP) != 0
                    || cancel_flags & CANCEL_OP != 0 && op >= u32::from(OP_LAST)
                {
                    return fail(request, Errno::EINVAL);
                }
                Work::Cancel {
                    key: CancelKey {
                        user_data: u64_at(sqe, 16),
                        flags: cancel_flags,
                        fd: int_at(4),
                        opcode: op as u8,
                    },
                    fixed,
                }
            }
            OP_EPOLL_CTL => {
                if u16::from_le_bytes([sqe[40], sqe[41]]) != 0 || int_at(44) != 0 {
                    return fail(request, Errno::EINVAL);
                }
                Work::EpollCtl {
                    epfd: int_at(4),
                    op: int_at(24),
                    fd: u64_at(sqe, 8) as i32,
                    event: (0, 0),
                }
            }
            // `io_epoll_wait_prep`.
            OP_EPOLL_WAIT => {
                if u64_at(sqe, 8) != 0
                    || u32_at(sqe, 28) != 0
                    || u16::from_le_bytes([sqe[40], sqe[41]]) != 0
                    || int_at(44) != 0
                {
                    return fail(request, Errno::EINVAL);
                }
                Work::EpollWait {
                    fd: int_at(4),
                    fixed,
                    at: u64_at(sqe, 16),
                    max: int_at(24),
                    found: None,
                }
            }
            net::OP_SHUTDOWN
            | net::OP_SOCKET
            | net::OP_BIND
            | net::OP_LISTEN
            | net::OP_ACCEPT
            | net::OP_CONNECT
            | net::OP_SEND
            | net::OP_RECV
            | net::OP_SENDMSG
            | net::OP_RECVMSG => match net::prepare(opcode, flags, sqe) {
                Ok(work) => work,
                Err(e) => return fail(request, e),
            },
            futex::OP_FUTEX_WAIT | futex::OP_FUTEX_WAKE | futex::OP_FUTEX_WAITV => {
                match futex::prepare(opcode, sqe) {
                    Ok(work) => work,
                    Err(e) => return fail(request, e),
                }
            }
            waitid::OP_WAITID => match waitid::prepare(sqe) {
                Ok(work) => work,
                Err(e) => return fail(request, e),
            },
            // `io_send_zc_prep`: no `__pad2[0]` or `IOSQE_CQE_SKIP_SUCCESS`,
            // before the notification is made, which any later failure posts
            // too.
            net::OP_SEND_ZC | net::OP_SENDMSG_ZC => {
                if u64_at(sqe, 56) != 0 || flags & IOSQE_CQE_SKIP_SUCCESS != 0 {
                    return fail(request, Errno::EINVAL);
                }
                request.notif = Some(net::notification(sqe));
                match net::prepare(opcode, flags, sqe) {
                    Ok(work) => work,
                    Err(e) => return fail(request, e),
                }
            }
            timeout::OP_TIMEOUT | timeout::OP_TIMEOUT_REMOVE | timeout::OP_LINK_TIMEOUT => {
                match timeout::prepare(opcode, fixed, sqe) {
                    Ok(work) => work,
                    Err(e) => return fail(request, e),
                }
            }
            _ if fs::OPS.contains(&opcode) => match fs::prepare(opcode, flags, sqe) {
                Ok(work) => work,
                Err(e) => return fail(request, e),
            },
            msg_ring::OP_MSG_RING => match msg_ring::prepare(sqe) {
                Ok(work) => work,
                Err(e) => return fail(request, e),
            },
            splice::OP_SPLICE | splice::OP_TEE => match splice::prepare(opcode, flags, sqe) {
                Ok(work) => work,
                Err(e) => return fail(request, e),
            },
            copy_range::OP_COPY_FILE_RANGE => match copy_range::prepare(flags, sqe) {
                Ok(work) => work,
                Err(e) => return fail(request, e),
            },
            poll::OP_POLL_ADD | poll::OP_POLL_REMOVE => {
                match poll::prepare(opcode, flags, fixed, sqe) {
                    Ok(work) => work,
                    Err(e) => return fail(request, e),
                }
            }
            cmd::OP_URING_CMD | OP_URING_CMD128 => match cmd::prepare(flags, sqe) {
                Ok(work) => work,
                Err(e) => return fail(request, e),
            },
            _ => return fail(request, EOPNOTSUPP),
        };
        request
    }
}

/// Linux's `io_provide_buffers_prep` and `io_remove_buffers_prep`. The
/// count is the entry's `fd`, a negative one as large.
///
/// - Providing: `rw_flags` or `splice_fd_in` set is `EINVAL`, a count of
///   0 or past `MAX_BIDS_PER_BGID` `E2BIG`, a length of 0 `EINVAL`, buffers
///   that wrap `EOVERFLOW`, or leave the user half `EFAULT`, a first ID
///   past 16 bits `E2BIG`, and IDs that would be `EINVAL`.
/// - Removing: any of `rw_flags`, `addr`, `len`, `off` or `splice_fd_in`
///   set, or a count of 0 or past `MAX_BIDS_PER_BGID`, is `EINVAL`.
fn prepare_buffers(provide: bool, sqe: &[u8]) -> Result<Work, Errno> {
    let count = i64::from(u32_at(sqe, 4) as i32) as u64;
    let (offset, addr, len) = (u64_at(sqe, 8), u64_at(sqe, 16), u32_at(sqe, 24));
    let bgid = u16::from_le_bytes([sqe[40], sqe[41]]);
    let unused = u32_at(sqe, 28) != 0 || u32_at(sqe, 44) != 0;
    if !provide {
        if unused || addr != 0 || len != 0 || offset != 0 {
            return Err(Errno::EINVAL);
        }
        if count == 0 || count > MAX_BIDS_PER_BGID {
            return Err(Errno::EINVAL);
        }
    } else {
        if unused {
            return Err(Errno::EINVAL);
        }
        if count == 0 || count > MAX_BIDS_PER_BGID {
            return Err(E2BIG);
        }
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let size = u64::from(len) * count;
        if addr.checked_add(size).is_none() {
            return Err(EOVERFLOW);
        }
        crate::sockets::access_ok_u64(addr, size)?;
        if offset > u64::from(u16::MAX) {
            return Err(E2BIG);
        }
        if offset + count > MAX_BIDS_PER_BGID {
            return Err(Errno::EINVAL);
        }
    }
    Ok(Work::Buffers {
        provide,
        count: count as u32,
        addr,
        len,
        bgid,
        bid: offset as u16,
    })
}

/// The rest of a request's `prep`, which reads the caller's memory: the
/// event of an `IORING_OP_EPOLL_CTL` that has one (`EFAULT`), and a
/// transfer's priority, attributes and buffers ([`prepare_transfer`]). Its
/// error fails the request.
fn prepare_memory(c: &Context<'_>, ring: &Ring, request: &mut Request, addr: u64) {
    let result = match &mut request.work {
        Work::EpollCtl { op, event, .. } if *op != 2 => {
            let mut bytes = [0; 12];
            c.mem
                .read(GuestAddr(addr), &mut bytes)
                .map(|()| *event = crate::epoll::event_from(&bytes))
                .map_err(|_| Errno::EFAULT)
        }
        Work::Transfer(transfer) => prepare_transfer(c, transfer),
        Work::Net(net) => net::prepare_memory(c, net),
        Work::Fs(fs) => fs::prepare_memory(c, fs),
        Work::Timeout(timeout) => timeout::prepare_memory(c, ring, timeout),
        Work::TimeoutRemove(remove) => timeout::prepare_update(c, remove),
        Work::Futex(futex) => futex::prepare_memory(c, futex),
        _ => Ok(()),
    };
    if let Err(e) = result {
        request.failed = Some(e);
    }
}

/// Linux's `io_prep_rw` and `io_prep_rwv`: the priority
/// (`ioprio_check_cap`), the attributes (only protection information,
/// whose `struct io_uring_attr_pi` is read, `EFAULT`, with its reserved
/// field zero, `EINVAL`, and its buffer in the user half, `EFAULT`), then
/// the buffer (`import_ubuf`: the length cut to `MAX_RW_COUNT`, in the
/// user half, `EFAULT`) or vector (`__import_iovec`: `EINVAL`, `EFAULT`).
/// A request that selects a buffer imports none, but a vectored one must
/// have one vector (`EINVAL`) that can be read (`EFAULT`), and one in a
/// registered buffer is looked for at issue (`io_prep_read_fixed`); a
/// vector in one is only read (`io_prep_reg_iovec`): more entries than
/// `kmalloc` gives room for at once (4 MiB of them) are `ENOMEM`, then as
/// [`crate::files::iovec_entries`] reads them.
///
/// The attributes are Linux 6.14's, which the kernel the differential
/// tests run on has; Linux 6.12 does not look at those fields.
fn prepare_transfer(c: &Context<'_>, transfer: &mut Transfer) -> Result<(), Errno> {
    if transfer.ioprio != 0 {
        let caller = c.process.credentials.task_ids();
        crate::scheduling::check_ioprio(
            i32::from(transfer.ioprio),
            caller.capable(crate::credentials::CAP_SYS_NICE)
                || c.process.credentials.may_administer(),
        )?;
    }
    match transfer.attr_type_mask {
        0 => {}
        RW_ATTR_FLAG_PI => {
            let mut pi = [0; 32];
            c.mem
                .read(GuestAddr(transfer.attr_ptr), &mut pi)
                .map_err(|_| Errno::EFAULT)?;
            if u64_at(&pi, 24) != 0 {
                return Err(Errno::EINVAL);
            }
            let len = u64::from(u32_at(&pi, 4)).min(crate::files::MAX_RW_COUNT as u64);
            crate::sockets::access_ok_u64(u64_at(&pi, 8), len)?;
            transfer.metadata = true;
        }
        _ => return Err(Errno::EINVAL),
    }
    if transfer.registered {
        if transfer.vectored {
            if u64::from(transfer.len) * 16 > MAX_KMALLOC {
                return Err(Errno::ENOMEM);
            }
            (transfer.segments, transfer.page_pieces) =
                registered_entries(c, transfer.addr, u64::from(transfer.len))?;
        }
        return Ok(());
    }
    if transfer.select {
        if transfer.vectored {
            if transfer.len != 1 {
                return Err(Errno::EINVAL);
            }
            let mut iovec = [0; 16];
            c.mem
                .read(GuestAddr(transfer.addr), &mut iovec)
                .map_err(|_| Errno::EFAULT)?;
            // The vector's length is the most to read, cut to 32 bits as
            // `io_iov_buffer_select_prep` stores it in `struct io_rw`'s `len`.
            transfer.len = u64_at(&iovec, 8) as u32;
        }
        return Ok(());
    }
    transfer.segments = if transfer.vectored {
        crate::files::iovecs_checked(c.mem, transfer.addr, u64::from(transfer.len), |_, _| Ok(()))?
    } else {
        let len = u64::from(transfer.len).min(crate::files::MAX_RW_COUNT as u64);
        crate::sockets::access_ok_u64(transfer.addr, len)?;
        vec![(transfer.addr, len as usize)]
    };
    Ok(())
}

/// The `count` iovecs at `at` of a vector in a registered buffer
/// ([`crate::files::iovec_entries`]), each cut to one byte more than any
/// may have, and the pieces of pages they may take
/// (`io_estimate_bvec_size`: two more than the 4 KiB pages of each).
fn registered_entries(
    c: &Context<'_>,
    at: u64,
    count: u64,
) -> Result<(Vec<(u64, usize)>, u64), Errno> {
    let entries = crate::files::iovec_entries(c.mem, at, count)?;
    let page_pieces = entries.iter().fold(0u64, |pieces, &(_, len)| {
        pieces.saturating_add((len >> 12) + 2)
    });
    let most = crate::files::MAX_RW_COUNT as u64 + 1;
    let entries = entries
        .into_iter()
        .map(|(base, len)| (base, len.min(most) as usize))
        .collect();
    Ok((entries, page_pieces))
}

/// The file of a request, as `io_assign_file` finds it at issue: with
/// `IOSQE_FIXED_FILE` the registered one of index `fd` (`EBADF` for an
/// empty or missing slot, `io_file_get_fixed`), otherwise the descriptor
/// `fget` finds (`EBADF` for none, or an `O_PATH` one).
fn file_of(
    c: &Context<'_>,
    ring: &Ring,
    fd: i32,
    fixed: bool,
) -> Result<crate::files::Descriptor, Errno> {
    if fixed {
        let node = ring
            .files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|files| files.slots.get(&(fd as u32)).cloned())
            .ok_or(Errno::EBADF)?;
        let file = node.file().cloned().ok_or(Errno::EBADF)?;
        let mut state = ring.state();
        if state.deferred.is_some() {
            state.held.push(node);
        }
        return Ok(file);
    }
    fget(c, fd)
}

/// The file a request works on, as [`file_of`] finds it. A worker that finds
/// none leaves the thread to complete the request.
fn own_file(
    c: &Context<'_>,
    ring: &Ring,
    fd: i32,
    fixed: bool,
) -> Result<crate::files::Descriptor, Errno> {
    let found = file_of(c, ring, fd, fixed);
    if found.is_err() && RUNNER.get() == Runner::Worker {
        RUNNER.set(Runner::Unfound);
    }
    found
}

/// The open file of descriptor `fd`, as `fget` finds it: `EBADF` for none,
/// or an `O_PATH` one.
fn fget(c: &Context<'_>, fd: i32) -> Result<crate::files::Descriptor, Errno> {
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    let d = c.files.descriptor(fd as u64)?;
    if d.file.flags() & 0o10000000 != 0 {
        return Err(Errno::EBADF);
    }
    Ok(d)
}

/// Whether `d` is a ring, which none may register (`io_is_uring_fops`).
fn is_ring(d: &crate::files::Descriptor) -> bool {
    is_ring_file(&d.file)
}

/// Whether `file` is a ring (`io_is_uring_fops`).
fn is_ring_file(file: &Arc<dyn FileHandle>) -> bool {
    file.as_any().is_some_and(|v| v.is::<Ring>())
}

/// Linux's `io_read` and `io_write`, run inline, and the completion's
/// flags: the file, then the registered buffer of `IORING_OP_READ_FIXED`
/// and `_WRITE_FIXED` ([`Ring::registered`]), or a buffer a read selects
/// ([`select`]), whose length is cut to `MAX_RW_COUNT` and which must be
/// in the user half (`EFAULT`, `import_ubuf`), then the rest ([`issue`]).
/// The selected buffer goes as [`give_back`] says.
/// A transfer's result and completion flags, for one that would wait what
/// it waits for ([`arm`]), and the bytes it asked for (`req->cqe.res`, the
/// length of its buffers as imported).
type Transferred = (Result<u64, Errno>, u32, Option<Waits>, u64);

/// What a transfer that would wait waits for: its file's events, with the
/// provided buffer it chose, which it keeps (`REQ_F_BUFFER_SELECTED`).
struct Waits {
    file: Arc<dyn FileHandle>,
    mask: u32,
    kept: Option<Chosen>,
    found: (crate::files::Descriptor, Option<Arc<Node>>),
    /// The error reports of its file it has seen, when it goes on only
    /// after the next, as an edge-triggered (`EPOLLET`) poll that has run
    /// waits for the next wake-up: a socket's ([`crate::inet::InetSocket::error_reports`]).
    edge: Option<u64>,
}

fn transfer(c: &mut Context<'_>, ring: &Ring, transfer: &Transfer) -> Transferred {
    let (opened, buffer) = match &transfer.found {
        Some((opened, buffer)) => (opened.clone(), buffer.clone()),
        None => match file_of(c, ring, transfer.fd, transfer.fixed) {
            Ok(opened) => (opened, None),
            Err(e) => return (Err(e), 0, None, 0),
        },
    };
    let buffer = if transfer.registered {
        buffer.or_else(|| ring.buffer_node(transfer.buf_index))
    } else {
        None
    };
    let asked = |segments: &[(u64, usize)]| segments.iter().map(|&(_, len)| len as u64).sum();
    let waits = |result: &Result<u64, Errno>, kept: Option<Chosen>| {
        waits_for(transfer, &opened.file, result).then(|| Waits {
            file: Arc::clone(&opened.file),
            mask: poll_for(if transfer.write {
                POLL_OUT_EVENTS
            } else {
                POLL_IN_EVENTS
            }),
            kept,
            found: (opened.clone(), buffer.clone()),
            edge: None,
        })
    };
    if transfer.registered {
        let within = buffer.as_ref().ok_or(Errno::EFAULT).and_then(|node| {
            if transfer.vectored {
                within_vector(node, &transfer.segments, transfer.page_pieces)
            } else {
                within(node, transfer.addr, transfer.len)
            }
        });
        let wanted = within.as_ref().map_or(0, |within| asked(&within.pieces));
        let result = within.and_then(|within| {
            let memory = crate::files::Memory::Pinned {
                pages: &within.pages,
                pieces: &within.pieces,
            };
            issue(c, transfer, &opened, memory)
        });
        let poll = waits(&result, None);
        return (result, 0, poll, wanted);
    }
    if !transfer.select {
        let result = issue(
            c,
            transfer,
            &opened,
            crate::files::Memory::Guest(&transfer.segments),
        );
        let poll = waits(&result, None);
        return (result, 0, poll, asked(&transfer.segments));
    }
    let pollable = !crate::files::aio_positioned(&opened.file);
    // `io_read_mshot`: only a file that can be polled (`EBADFD`).
    if transfer.multishot && !(pollable && opened.file.readiness().is_ok()) {
        return (Err(register::EBADFD), 0, None, 0);
    }
    let chosen = match transfer.kept {
        Some(kept) => kept,
        None => match select(ring, transfer.buf_index, transfer.len, pollable) {
            Ok(chosen) => chosen,
            Err(e) => return (Err(e), 0, None, 0),
        },
    };
    let len = u64::from(chosen.len).min(crate::files::MAX_RW_COUNT as u64);
    let result = if chosen.addr == 0 {
        Err(ENOBUFS)
    } else {
        crate::sockets::access_ok_u64(chosen.addr, len).and_then(|()| {
            let segment = [(chosen.addr, len as usize)];
            issue(c, transfer, &opened, crate::files::Memory::Guest(&segment))
        })
    };
    // A multishot read gives its buffer back when it waits, finds the end
    // or fails (`io_kbuf_recycle`), and chooses one again as it goes on.
    // After each read it waits for its file again (`IOU_RETRY`), which
    // reads at once if the file is still ready.
    if transfer.multishot {
        if !matches!(result, Ok(n) if n > 0) {
            net::recycle(ring, &chosen);
            return (result, 0, waits(&result, None), len);
        }
        let flags = give_back(ring, &chosen, &result);
        let rearm = Waits {
            file: Arc::clone(&opened.file),
            mask: poll_for(POLL_IN_EVENTS),
            kept: None,
            found: (opened.clone(), buffer.clone()),
            edge: None,
        };
        return (result, flags, Some(rearm), len);
    }
    // A read that waits keeps a provided buffer; a ring's stays at the
    // ring's head (`io_kbuf_recycle`, as a file that can be polled uses it
    // only once its read is done) and is chosen again as the read goes on.
    if let Some(poll) = waits(&result, (!chosen.ring).then_some(chosen)) {
        return (result, 0, Some(poll), len);
    }
    let flags = give_back(ring, &chosen, &result);
    (result, flags, None, len)
}

/// `APOLL_MAX_RETRY`: how many times a request waits for its file to be
/// ready. A file can be ready for another request and not for this one, as
/// an eventfd with room for a smaller number, a socket whose destination's
/// queue is full, or one with no data past `SO_PEEK_OFF`. Past them, Linux has
/// an io-wq worker run it blocking.
const APOLL_MAX_RETRY: u8 = 128;
const POLL_RDNORM: u32 = 0x40;
const POLL_WRNORM: u32 = 0x100;
/// `POLLIN | POLLPRI | POLLRDNORM | POLLERR`, what a read waits for
/// (`io_arm_poll_handler`: urgent data is an event for a reader).
const POLL_IN_EVENTS: u32 = 0x1 | 0x2 | 0x40 | 0x8;
/// `POLLOUT | POLLWRNORM | POLLERR`, what a write waits for.
const POLL_OUT_EVENTS: u32 = 0x4 | 0x100 | 0x8;

/// The events that wake what waits for `events`: these, an error, a hangup
/// and a closed file always, and `POLLRDHUP` where it waits to read, as in
/// Linux master.
fn poll_for(events: u32) -> u32 {
    const POLLRDBAND: u32 = 0x80;
    const FAILED: u32 = 0x8 | 0x10 | 0x20;
    const POLLRDHUP: u32 = 0x2000;
    let reads = events & (crate::events::IN | POLL_RDNORM | POLLRDBAND) != 0;
    events | FAILED | (u32::from(reads) * POLLRDHUP)
}

/// Whether a transfer that gave `result` waits for its file
/// (`io_queue_async` arming a poll): `EAGAIN` from a file that can be
/// polled, such as a pipe, a socket, an eventfd or a pseudo-terminal, unless
/// it asked for `RWF_NOWAIT` (`REQ_F_NOWAIT`). `O_NONBLOCK` does not stop
/// it: it makes any file `REQ_F_SUPPORT_NOWAIT` (`io_file_get_flags`), so
/// `io_rw_init_file` never sets `REQ_F_NOWAIT` for it.
fn waits_for(transfer: &Transfer, file: &Arc<dyn FileHandle>, result: &Result<u64, Errno>) -> bool {
    *result == Err(Errno::EAGAIN)
        && transfer.rw_flags & RWF_NOWAIT == 0
        && !crate::files::aio_positioned(file)
        && file.readiness().is_ok()
}

/// Whether a transfer of `file` waits before it is tried, as Linux's
/// `io_file_supports_nowait` makes one of a file without `FMODE_NOWAIT`
/// that can be polled: a pseudo-terminal, an epoll instance, a ring or a
/// pidfd is polled for `EPOLLIN`, or `EPOLLOUT` to write, and waits without
/// it. Then it runs as its read or write does: a terminal's moves bytes,
/// and the others', which have neither, fail with `EINVAL` only once the
/// file is ready. A poll that reports only `IO_POLL_UNMASK` bits, as a
/// master's whose slave closed or a reaped process's pidfd, wakes the
/// request's poll each time it is armed until its `APOLL_MAX_RETRY` tries
/// are spent and io-wq issues it blocking, so it goes on too. `O_NONBLOCK`
/// makes any file `REQ_F_SUPPORT_NOWAIT` (`io_file_get_flags`), which skips
/// the poll: a terminal's own `EAGAIN` makes it wait just the same, and the
/// others fail at once.
fn polled_first(file: &Arc<dyn FileHandle>, write: bool) -> bool {
    if file.flags() & crate::events::NONBLOCK != 0 {
        return false;
    }
    let polled = crate::pty::is_terminal(file)
        || file.as_any().is_some_and(|any| {
            any.is::<crate::epoll::EpollInstance>()
                || any.is::<Ring>()
                || any.is::<crate::processes::PidFd>()
        });
    let wanted = poll_for(if write {
        crate::events::OUT
    } else {
        crate::events::IN
    });
    polled && file.readiness().is_ok_and(|(mask, ..)| mask & wanted == 0)
}

/// The rest of `io_read` and `io_write`: `io_rw_init_file` (the access
/// mode, `EBADF`; the flags, `kiocb_set_rw_flags`; polled I/O, `EINVAL` on
/// a ring without `IORING_SETUP_IOPOLL`; protection information, `EINVAL`),
/// then the transfer of `segments` ([`crate::files::ring_transfer`]). Once
/// the file's own read or write ran, its watches hear of it as
/// `io_req_io_end` tells them: `IN_ACCESS` for a read that did not fail,
/// `IN_MODIFY` for any write, no bytes too.
fn issue(
    c: &mut Context<'_>,
    transfer: &Transfer,
    opened: &crate::files::Descriptor,
    memory: crate::files::Memory<'_>,
) -> Result<u64, Errno> {
    let file = &opened.file;
    if !(if transfer.write {
        file.opened_to_write()
    } else {
        file.opened_to_read()
    }) {
        return Err(Errno::EBADF);
    }
    let flags = crate::files::kiocb_rw_flags(file, transfer.rw_flags)?;
    if flags & RWF_HIPRI != 0 || transfer.metadata {
        return Err(Errno::EINVAL);
    }
    if polled_first(file, transfer.write) {
        return Err(Errno::EAGAIN);
    }
    let given = (transfer.addr, transfer.len as usize);
    let result = crate::files::ring_transfer(
        c,
        file,
        transfer.write,
        (memory, given),
        transfer.offset,
        flags,
    )?;
    // A write that would wait waits for its file ([`arm`]), and its watches
    // hear of it only once it ends; one that asked for `RWF_NOWAIT`, or
    // whose file cannot be polled, ends at once, and they hear of it.
    let waited = waits_for(transfer, file, &result);
    if transfer.write && !waited {
        crate::files::notify_open(c, opened, crate::inotify::MODIFY);
    } else if result.is_ok() {
        crate::files::notify_open(c, opened, crate::inotify::ACCESS);
    }
    result
}

/// The buffer of group `bgid` a read of `len` bytes (0 for any) reads to,
/// as `io_buffer_select` chooses it: none, or a group with none left, is
/// `ENOBUFS`. The read is of `len` bytes at most, or the whole buffer.
///
/// - Provided buffers: the first goes from the group
///   (`io_provided_buffer_select`).
/// - A ring: the entry at its head, unless the tail is there
///   (`io_ring_buffer_select`). A file that cannot be polled uses it at once
///   (`io_should_commit`), all the bytes the read may take; one that can
///   uses it once the read is done. One outside the user half is
///   `ENOBUFS`, as Linux master has it, and stays at the head.
///
/// The caller refuses one at address 0 with `ENOBUFS`.
fn select(ring: &Ring, bgid: u16, len: u32, pollable: bool) -> Result<Chosen, Errno> {
    let mut lists = ring
        .buffer_lists
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let cut = |size: u32| if len == 0 || len > size { size } else { len };
    match lists.get_mut(&bgid) {
        None => Err(ENOBUFS),
        Some(BufferList::Provided(list)) => {
            let buffer = list.pop_front().ok_or(ENOBUFS)?;
            Ok(Chosen {
                bgid,
                bid: buffer.bid,
                addr: buffer.addr,
                len: cut(buffer.len),
                size: buffer.len,
                ring: false,
                incremental: false,
                committed: true,
                more: false,
            })
        }
        Some(BufferList::Ring(buffers)) => {
            if buffers.tail() == buffers.head {
                return Err(ENOBUFS);
            }
            let (addr, size, bid) = buffers.entry(buffers.head);
            if crate::sockets::access_ok_u64(addr, u64::from(cut(size))).is_err() {
                return Err(ENOBUFS);
            }
            let mut chosen = Chosen {
                bgid,
                bid,
                addr,
                len: cut(size),
                size,
                ring: true,
                incremental: buffers.incremental,
                committed: false,
                more: false,
            };
            if !pollable {
                chosen.more = !buffers.commit(chosen.len);
                chosen.committed = true;
            }
            Ok(chosen)
        }
    }
}

/// The buffers a send with `IOSQE_BUFFER_SELECT` sends from
/// (`io_buffers_select`), which it keeps until it completes: the first's
/// ID, their bytes, whether a ring's last was left in part
/// (`REQ_F_BUF_MORE`) and whether the group has none left
/// (`REQ_F_BL_EMPTY`). A receive with `MSG_WAITALL` that waits for the rest
/// keeps the buffers it received to in part as one too, with whether one
/// was cut short (`IORING_RECV_PARTIAL_MAP`).
pub(super) struct Picked {
    pub(super) bid: u16,
    pub(super) pieces: Vec<(u64, usize)>,
    pub(super) more: bool,
    pub(super) emptied: bool,
    pub(super) cut: bool,
}

impl Picked {
    /// The completion's flags (`io_put_kbufs`): `IORING_CQE_F_BUFFER` and
    /// the first buffer's ID, and `IORING_CQE_F_BUF_MORE` for a ring's left
    /// in part.
    pub(super) fn flags(&self) -> u32 {
        let flags = CQE_F_BUFFER | u32::from(self.bid) << CQE_BUFFER_SHIFT;
        if self.more {
            flags | CQE_F_BUF_MORE
        } else {
            flags
        }
    }
}

/// The buffers of group `bgid` a send of `len` bytes (0 for any) takes, as
/// Linux master's `io_buffers_select` has them: no group is `ENOENT`, and
/// one with none left `ENOBUFS`. A provided buffer is cut to `len`; a
/// ring's are as [`BufferRing::take_for_send`] takes them.
pub(super) fn select_send(ring: &Ring, bgid: u16, len: u32, bundle: bool) -> Result<Picked, Errno> {
    let mut lists = ring
        .buffer_lists
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    match lists.get_mut(&bgid) {
        None => Err(Errno::ENOENT),
        Some(BufferList::Provided(list)) => {
            let buffer = list.pop_front().ok_or(ENOBUFS)?;
            let size = if len == 0 {
                buffer.len
            } else {
                len.min(buffer.len)
            };
            Ok(Picked {
                bid: buffer.bid,
                pieces: vec![(buffer.addr, size as usize)],
                more: false,
                emptied: list.is_empty(),
                cut: false,
            })
        }
        Some(BufferList::Ring(buffers)) => buffers.take_for_send(len, bundle),
    }
}

impl BufferRing {
    /// The buffers a send of up to `want` bytes (0 for any, and no more
    /// than `MAX_RW_COUNT`) takes from the head, which are used at once, as
    /// Linux master's `io_ring_buffers_peek` and `io_kbuf_commit` take them
    /// ([`BufferRing::peek`]). A send takes one, a bundle up to 256.
    fn take_for_send(&mut self, want: u32, bundle: bool) -> Result<Picked, Errno> {
        let budget = if want == 0 { i32::MAX as u32 } else { want };
        let peeked = self.peek(budget, if bundle { 256 } else { 1 })?;
        let used: u32 = peeked.pieces.iter().map(|&(_, len)| len as u32).sum();
        let more = if self.incremental {
            !self.commit(used)
        } else {
            self.head = self.head.wrapping_add(peeked.pieces.len() as u16);
            false
        };
        Ok(Picked {
            bid: peeked.bid,
            pieces: peeked.pieces,
            more,
            emptied: peeked.emptied,
            cut: false,
        })
    }

    /// The buffers from the head that up to `budget` bytes (no more than
    /// `MAX_RW_COUNT`) would take, at most `most` of them and as many as
    /// that budget needs at the first's length, none of them used yet. None
    /// ready, or a first of no bytes, is `ENOBUFS`, and one outside the user
    /// half `EFAULT`. Each gives what is left of the budget at most, its
    /// entry as it was. A ring with `IOU_PBUF_RING_INC` can give part of a
    /// buffer, as its bytes come off it as they are used. In another ring,
    /// a buffer that the budget cuts short (`cut`) stays only if it is the
    /// first, and is left out otherwise. The group counts as emptied when
    /// every buffer ready was taken.
    fn peek(&mut self, budget: u32, most: u32) -> Result<Peeked, Errno> {
        let ready = self.tail().wrapping_sub(self.head);
        if ready == 0 {
            return Err(ENOBUFS);
        }
        let (_, first_len, bid) = self.entry(self.head);
        if first_len == 0 {
            return Err(ENOBUFS);
        }
        let budget = budget.min(crate::files::MAX_RW_COUNT as u32);
        let most = u32::from(ready)
            .min(1024)
            .min(most)
            .min(budget.div_ceil(first_len));
        let mut pieces = Vec::new();
        let mut left = budget;
        let mut cut = false;
        for offset in 0..most as u16 {
            let index = self.head.wrapping_add(offset);
            let (addr, size, _) = self.entry(index);
            let part = size.min(left);
            if part < size && !self.incremental {
                cut = true;
                if !pieces.is_empty() {
                    break;
                }
            }
            crate::sockets::access_ok_u64(addr, u64::from(part))?;
            pieces.push((addr, part as usize));
            left -= part;
            if left == 0 {
                break;
            }
        }
        let emptied = pieces.len() as u16 == ready;
        Ok(Peeked {
            bid,
            pieces,
            emptied,
            cut,
        })
    }

    /// Uses what a receive filled of the `count` buffers it took from the
    /// head, `len` bytes (`io_kbuf_commit`): the head moves past them, or
    /// with `IOU_PBUF_RING_INC` the bytes come off them. Whether the last
    /// is used up.
    fn commit_received(&mut self, len: u32, count: u16) -> bool {
        if self.incremental {
            return self.commit(len);
        }
        self.head = self.head.wrapping_add(count);
        true
    }
}

/// Buffers looked at from a ring's head, not yet used ([`BufferRing::peek`]).
struct Peeked {
    bid: u16,
    pieces: Vec<(u64, usize)>,
    emptied: bool,
    cut: bool,
}

/// The buffers a receive with `IORING_RECVSEND_BUNDLE` and
/// `IOSQE_BUFFER_SELECT` receives to (`io_buffers_peek`): the first's ID,
/// their bytes, the provided buffer it took, which goes back if nothing
/// comes, whether the group has none left (`REQ_F_BL_EMPTY`) and whether
/// one was cut short or left out for it (`IORING_RECV_PARTIAL_MAP`).
pub(super) struct Received {
    bgid: u16,
    pub(super) bid: u16,
    pub(super) pieces: Vec<(u64, usize)>,
    provided: Option<Chosen>,
    /// Whether its ring has `IOU_PBUF_RING_INC`.
    incremental: bool,
    pub(super) emptied: bool,
    pub(super) cut: bool,
}

impl Received {
    /// [`Chosen::can_wait`] for a bundle: of a ring's buffers, only a
    /// single one the ring uses whole.
    pub(super) fn can_wait(&self) -> bool {
        self.provided.is_some() || !self.incremental && self.pieces.len() == 1
    }

    /// Whether its group has none left once its buffers were used
    /// ([`put_received`]), as Linux master looks again: a ring with
    /// `IOU_PBUF_RING_INC` whose last one is left in part has that one.
    pub(super) fn emptied(&self, ring: &Ring) -> bool {
        if !self.emptied || self.provided.is_some() {
            return self.emptied;
        }
        let lists = ring
            .buffer_lists
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match lists.get(&self.bgid) {
            Some(BufferList::Ring(buffers)) => buffers.tail() == buffers.head,
            _ => true,
        }
    }

    /// The completion's flags of a bundle that received before and found
    /// the stream's end as it tried for these buffers: a ring's stay, one
    /// with `IOU_PBUF_RING_INC` counting as left in part, and a provided
    /// one is gone (`io_kbuf_drop_legacy`), as Linux gives none back once
    /// some bytes came.
    pub(super) fn unused(&self) -> u32 {
        if self.incremental { CQE_F_BUF_MORE } else { 0 }
    }
}

/// `io_buffers_peek` for a receive's bundle of up to `max` bytes (0 for any
/// one buffer): no group is `ENOENT`; a ring gives as many buffers as
/// [`BufferRing::peek`] does, but only one when `max` is 0, and a group of
/// provided buffers one, cut to `max`, as `io_provided_buffer_select` does.
pub(super) fn select_receive(ring: &Ring, bgid: u16, max: u32) -> Result<Received, Errno> {
    let mut lists = ring
        .buffer_lists
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    match lists.get_mut(&bgid) {
        None => Err(Errno::ENOENT),
        Some(BufferList::Provided(list)) => {
            let buffer = list.pop_front().ok_or(ENOBUFS)?;
            let len = if max == 0 || max > buffer.len {
                buffer.len
            } else {
                max
            };
            Ok(Received {
                bgid,
                bid: buffer.bid,
                pieces: vec![(buffer.addr, len as usize)],
                provided: Some(Chosen {
                    bgid,
                    bid: buffer.bid,
                    addr: buffer.addr,
                    len,
                    size: buffer.len,
                    ring: false,
                    incremental: false,
                    committed: true,
                    more: false,
                }),
                incremental: false,
                emptied: list.is_empty(),
                cut: false,
            })
        }
        Some(BufferList::Ring(buffers)) => {
            let budget = if max == 0 { i32::MAX as u32 } else { max };
            let peeked = buffers.peek(budget, if max == 0 { 1 } else { 256 })?;
            Ok(Received {
                bgid,
                bid: peeked.bid,
                pieces: peeked.pieces,
                provided: None,
                incremental: buffers.incremental,
                emptied: peeked.emptied,
                cut: peeked.cut,
            })
        }
    }
}

/// What a bundle receive's buffers become once it filled `len` bytes of
/// them, and its completion's flags (`io_put_kbufs` with
/// `io_bundle_nbufs`): with none, a provided buffer goes back to its group
/// and a ring's stay as they were (`io_kbuf_recycle`), with no flags.
/// Otherwise the buffers it filled any of are used, and the completion has
/// `IORING_CQE_F_BUFFER` with the first's ID, and `IORING_CQE_F_BUF_MORE`
/// when some of a ring's last is left.
pub(super) fn put_received(ring: &Ring, received: &Received, len: u64) -> u32 {
    if len == 0 {
        if let Some(chosen) = &received.provided {
            net::recycle(ring, chosen);
        }
        return 0;
    }
    let flags = CQE_F_BUFFER | u32::from(received.bid) << CQE_BUFFER_SHIFT;
    if received.provided.is_some() {
        return flags;
    }
    let mut left = len;
    let mut count = 0u16;
    for &(_, size) in &received.pieces {
        if left == 0 {
            break;
        }
        left = left.saturating_sub(size as u64);
        count += 1;
    }
    let mut lists = ring
        .buffer_lists
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    match lists.get_mut(&received.bgid) {
        Some(BufferList::Ring(buffers)) => {
            if buffers.commit_received(len as u32, count) {
                flags
            } else {
                flags | CQE_F_BUF_MORE
            }
        }
        _ => flags,
    }
}

/// What becomes of a selected buffer once its read ended, and the
/// completion's flags, as `io_put_kbuf` and `io_kbuf_recycle` leave them:
/// a provided buffer is used, and so is a ring's that was used at
/// selection, or that a read that did not fail used now (its bytes, with
/// `IOU_PBUF_RING_INC`); their completion has `IORING_CQE_F_BUFFER` and the
/// ID, and `IORING_CQE_F_BUF_MORE` for a buffer some of which is left. A
/// ring's buffer whose read failed before it was used stays in the ring.
/// (A read that waits for its file gives nothing back: [`transfer`].)
fn give_back(ring: &Ring, chosen: &Chosen, result: &Result<u64, Errno>) -> u32 {
    let flags = CQE_F_BUFFER | u32::from(chosen.bid) << CQE_BUFFER_SHIFT;
    let more = |more: bool| if more { CQE_F_BUF_MORE } else { 0 };
    if !chosen.ring {
        return flags;
    }
    if chosen.committed {
        return flags | more(chosen.more);
    }
    let Ok(count) = result else {
        return 0;
    };
    let mut lists = ring
        .buffer_lists
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    match lists.get_mut(&chosen.bgid) {
        Some(BufferList::Ring(buffers)) => flags | more(!buffers.commit(*count as u32)),
        _ => flags,
    }
}

/// [`run_in_call`] with the request a call of its own to its paths: what
/// another request of the same `io_uring_enter` read is not known to it.
fn run(c: &mut Context<'_>, ring: &Ring, work: &mut Work) -> (i32, u32, bool, Option<Waits>) {
    let aside = c.files.request_begins();
    let ran = run_in_call(c, ring, work);
    c.files.request_ends(aside);
    ran
}
/// Runs a request and gives its result, its completion's flags and
/// whether it failed (`req_set_fail`), which a negative result does, or
/// what a transfer that would wait waits for.
fn run_in_call(
    c: &mut Context<'_>,
    ring: &Ring,
    work: &mut Work,
) -> (i32, u32, bool, Option<Waits>) {
    let result = |r: Result<u64, Errno>| r.map_or_else(|e| -e.0, |v| v as i32);
    match work {
        Work::Net(net) => return net::run(c, ring, net),
        Work::Splice(splice) => return splice::run(c, ring, splice),
        Work::CopyRange(copy) => {
            let (result, failed) = copy_range::run(c, ring, copy);
            return (result, 0, failed, None);
        }
        Work::Cmd(cmd) => return cmd::run(c, ring, cmd),
        &mut Work::EpollWait {
            fd,
            fixed,
            at,
            max,
            ref found,
        } => return epoll_wait(c, ring, (fd, fixed, found), at, max),
        Work::Fs(fs) => {
            let res = fs::run(c, ring, fs);
            return (res, 0, res < 0, None);
        }
        Work::Msg(msg) => {
            let (res, failed) = msg_ring::run(c, ring, msg);
            return (res, 0, failed, None);
        }
        Work::Futex(futex) => {
            let (res, failed) = futex::wake(c, futex);
            return (res, 0, failed, None);
        }
        // `io_fsync`: `vfs_fsync_range`, `EINVAL` for a file without
        // `fsync`; nothing is cached, so the range and `IORING_FSYNC_DATASYNC`
        // change nothing.
        &mut Work::Fsync { fd, fixed } => {
            let found = own_file(c, ring, fd, fixed);
            let res = result(found.and_then(|found| found.file.sync().map(|()| 0)));
            return (res, 0, res < 0, None);
        }
        Work::Transfer(work) => {
            // A transfer of fewer bytes than it asked for fails its link too
            // (`__io_complete_rw_common`), though its result is the count.
            let (r, flags, waits, asked) = transfer(c, ring, work);
            let short = r.as_ref().is_ok_and(|&count| count != asked);
            let res = result(r);
            return (res, flags, res < 0 || short, waits);
        }
        // `io_nop`, as Linux master has it and 7.0.11's stable release
        // (e97ff8b62d46, which the runners' 7.0 kernels carry): a file it
        // does not find is `EBADF`, then a registered buffer `EFAULT`, even
        // with an injected result, else its result.
        &mut Work::Nop {
            result,
            file,
            buffer,
            ..
        } => {
            let res = if file.is_some_and(|(fd, fixed)| file_of(c, ring, fd, fixed).is_err()) {
                -Errno::EBADF.0
            } else if buffer.is_some_and(|index| !ring.has_buffer(index)) {
                -Errno::EFAULT.0
            } else {
                result
            };
            return (res, 0, res < 0, None);
        }
        _ => {}
    }
    let res = match &*work {
        &Work::EpollCtl {
            epfd,
            op,
            fd,
            event,
        } => {
            let as_arg = |v: i32| i64::from(v) as u64;
            match crate::epoll::control(c, as_arg(epfd), as_arg(op), as_arg(fd), |_| Ok(event)) {
                Ok(()) => 0,
                Err(e) => -e.0,
            }
        }
        // `io_async_cancel`: the file of `IORING_ASYNC_CANCEL_FD`, which
        // `EBADF` fails without, then the requests.
        &Work::Cancel { key, fixed } => result((|| {
            let file = if key.flags & CANCEL_FD != 0 {
                let fixed = fixed || key.flags & CANCEL_FD_FIXED != 0;
                Some(file_identity(&file_of(c, ring, key.fd, fixed)?.file))
            } else {
                None
            };
            cancel(c, ring, &key, file)
        })()),
        &Work::FilesUpdate {
            offset,
            addr,
            count,
        } => result(if offset == FILE_INDEX_ALLOC {
            update_files_anywhere(c, ring, addr, count)
        } else {
            update_files(c, ring, offset, addr, count, 0)
        }),
        Work::TimeoutRemove(remove) => result(timeout::remove(c, ring, remove)),
        &Work::Buffers {
            provide,
            count,
            addr,
            len,
            bgid,
            bid,
        } => result(manage_buffers(ring, provide, count, addr, len, bgid, bid)),
        Work::Fs(_)
        | Work::Msg(_)
        | Work::Splice(_)
        | Work::CopyRange(_)
        | Work::Cmd(_)
        | Work::EpollWait { .. }
        | Work::Fsync { .. }
        | Work::Transfer(_)
        | Work::Net(_)
        | Work::Timeout(_)
        | Work::Poll(_)
        | Work::PollRemove(_)
        | Work::Futex(_)
        | Work::Waitid(_)
        | Work::Nop { .. }
        | Work::None => 0,
    };
    (res, 0, res < 0, None)
}

/// `IORING_OP_PROVIDE_BUFFERS` and `_REMOVE_BUFFERS`, as Linux's
/// `io_manage_buffers_legacy`: removing from a group there is not is
/// `ENOENT` (providing makes it), and from a ring `EINVAL`. Removing takes
/// up to `count` buffers from the group's start and gives how many it
/// took; providing adds them at its end, stopping at 65536 in a group,
/// which is `EOVERFLOW` if it added none (`io_add_buffers`).
fn manage_buffers(
    ring: &Ring,
    provide: bool,
    count: u32,
    addr: u64,
    len: u32,
    bgid: u16,
    bid: u16,
) -> Result<u64, Errno> {
    use std::collections::btree_map::Entry;
    let mut lists = ring
        .buffer_lists
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let list = match lists.entry(bgid) {
        Entry::Occupied(list) => list.into_mut(),
        Entry::Vacant(_) if !provide => return Err(Errno::ENOENT),
        Entry::Vacant(list) => list.insert(BufferList::Provided(VecDeque::new())),
    };
    let BufferList::Provided(list) = list else {
        return Err(Errno::EINVAL);
    };
    if !provide {
        let taken = (count as usize).min(list.len());
        list.drain(..taken);
        return Ok(taken as u64);
    }
    let mut at = addr;
    for index in 0..count {
        if list.len() as u64 == MAX_BIDS_PER_BGID {
            return if index == 0 { Err(EOVERFLOW) } else { Ok(0) };
        }
        list.push_back(Provided {
            addr: at,
            len: len.min(crate::files::MAX_RW_COUNT as u32),
            bid: bid.wrapping_add(index as u16),
        });
        at = at.wrapping_add(u64::from(len));
    }
    Ok(0)
}

/// Completes a chain of linked requests, as Linux runs a link once it is
/// whole. One that failed to prepare fails the chain
/// (`io_queue_sqe_fallback`): its first request completes with its error, or
/// `ECANCELED`, and the rest as task work ([`Deferred::Fail`]). Otherwise
/// the first runs ([`issue_link`]).
fn complete(c: &mut Context<'_>, file: &Arc<dyn FileHandle>, ring: &Ring, mut chain: Vec<Request>) {
    if chain.is_empty() {
        return;
    }
    if chain.iter().any(|r| r.failed.is_some()) {
        let head = chain.remove(0);
        let skip = head.flags & IOSQE_CQE_SKIP_SUCCESS != 0;
        let mut next = Vec::new();
        // Its linked timeout is over with it (`REQ_F_ARM_LTIMEOUT`).
        if has_link_timeout(&chain) {
            next.push(timeout::canceled(chain.remove(0)));
        }
        if !chain.is_empty() {
            next.push(Deferred::Fail { chain, skip });
        }
        let done = Done {
            user_data: head.user_data,
            res: -head.failed.unwrap_or(ECANCELED).0,
            flags: 0,
            post: true,
            extra: None,
            ltimeout: None,
            worker: false,
            next,
        };
        ring.complete(notify(done, &head, true));
        return;
    }
    if ring.state().drain_active {
        hold_back(c, file, ring, chain);
        return;
    }
    issue_link(c, file, ring, chain, Vec::new());
}

/// Holds a link back while `IOSQE_IO_DRAIN` is in force (`io_drain_req`):
/// it keeps the thread's credentials of now ([`keep_credentials`]) and
/// goes last among the links held back, then those that may go on do
/// ([`Ring::release`]). Once a link without the flag finds none held back
/// any more, draining ends.
fn hold_back(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    ring: &Ring,
    mut chain: Vec<Request>,
) {
    let drains = chain[0].flags & IOSQE_IO_DRAIN != 0;
    if let Some((request, rest)) = chain.split_first_mut() {
        keep_credentials(c, request, rest);
    }
    let released = {
        let mut state = ring.state();
        state.held_back.push_back(HeldBack {
            chain,
            inbox: Arc::clone(c.inbox),
            hub: Arc::clone(&c.files.readiness),
        });
        let released = ring.release(&mut state);
        if !drains && state.held_back.is_empty() {
            state.drain_active = false;
        }
        released
    };
    go_on(&c.processes.io_uring, file, ring, Some(c.inbox), released);
}

/// Adds the task work the links let go of go on with
/// (`io_req_task_queue`), each as task work of the thread that submitted
/// it, which another thread's work wakes.
fn go_on(
    polls: &Polls,
    file: &Arc<dyn FileHandle>,
    ring: &Ring,
    own: Option<&Arc<crate::SignalInbox>>,
    released: Vec<HeldBack>,
) {
    for held in released {
        let hub = (!own.is_some_and(|own| Arc::ptr_eq(own, &held.inbox))).then_some(&*held.hub);
        add_work(
            polls,
            file,
            ring,
            &held.inbox,
            hub,
            Deferred::Submit(held.chain, Vec::new()),
        );
    }
}

/// `io_cancel_defer_files`, as the thread `inbox` belongs to ends as `end`
/// says: on each ring, the links held back up to the last of the thread's
/// that end cancels, those of other threads before it too, fail with
/// `ECANCELED` as task work of the threads that submitted them.
fn cancel_held_back(polls: &Polls, inbox: &Arc<crate::SignalInbox>, end: End) {
    for file in live_rings(polls) {
        let Ok(ring) = downcast(&file) else {
            continue;
        };
        let cut: Vec<HeldBack> = {
            let mut state = ring.state();
            let Some(last) = state
                .held_back
                .iter()
                .rposition(|held| Arc::ptr_eq(&held.inbox, inbox) && end.cancels(&held.chain))
            else {
                continue;
            };
            state.held_back.drain(..=last).collect()
        };
        for held in cut {
            let hub = (!Arc::ptr_eq(&held.inbox, inbox)).then_some(&*held.hub);
            add_work(
                polls,
                &file,
                ring,
                &held.inbox,
                hub,
                Deferred::Cancelled(held.chain),
            );
        }
    }
}

/// Whether the request before `chain` in its link has a linked timeout
/// (`REQ_F_ARM_LTIMEOUT`).
fn has_link_timeout(chain: &[Request]) -> bool {
    chain
        .first()
        .is_some_and(|r| r.opcode == timeout::OP_LINK_TIMEOUT && r.failed.is_none())
}

/// Whether Linux master hands `request` to an io-wq worker as it is issued
/// (`REQ_F_FORCE_ASYNC`, `io_queue_iowq`): with `IOSQE_ASYNC`, as
/// `IOSQE_IO_DRAIN` or its link makes it ([`Request::forced`]), or as its
/// operation's `prep` asks.
fn forces_async(request: &Request) -> bool {
    request.flags & IOSQE_ASYNC != 0 || request.forced || prep_forces_async(request)
}

/// Whether `request`'s operation's `prep` hands it to io-wq
/// (`REQ_F_FORCE_ASYNC`), as Linux master's does.
fn prep_forces_async(request: &Request) -> bool {
    matches!(
        request.opcode,
        OP_FSYNC
            | splice::OP_SPLICE
            | splice::OP_TEE
            | copy_range::OP_COPY_FILE_RANGE
            | net::OP_SHUTDOWN
    ) || match &request.work {
        Work::Fs(fs) => fs::forces_async(request.opcode, fs),
        Work::Net(net) => net.forces_async(),
        _ => false,
    }
}

/// `io_prep_async_link`: a request handed to an io-wq worker, and the rest
/// of its link, keep the thread's credentials of then, unless they have a
/// personality or kept some already, and run with them, as a personality.
fn keep_credentials(c: &Context<'_>, request: &mut Request, chain: &mut [Request]) {
    let mut now: Option<Arc<dyn register::Personality>> = None;
    for r in std::iter::once(request).chain(chain.iter_mut()) {
        if r.credentials.is_none() {
            let now = now.get_or_insert_with(|| register::current(c));
            r.credentials = Some(Arc::clone(now));
        }
    }
}

/// Runs the first request of a link (`io_issue_sqe`): its completion goes
/// in the batch, or for an `IORING_NOP_TW` in task work with the
/// registered files it found; a transfer that would wait waits for its
/// file ([`arm`]). `held` is what it held as it waited.
fn issue_link(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    ring: &Ring,
    mut chain: Vec<Request>,
    held: Vec<Arc<Node>>,
) {
    // Before it runs: a change after that, it may not have seen.
    let ticket = c.files.readiness.token.value();
    // What it held as it waited, it holds still if it waits again.
    let mark = {
        let mut state = ring.state();
        let mark = state.held.len();
        state.held.extend(held);
        mark
    };
    let mut request = chain.remove(0);
    let worker = forces_async(&request);
    // A worker only has a multishot request wait for its file, and the thread
    // goes on with it.
    let (multishot, waited) = match &request.work {
        Work::Net(net) => (net.multishot(), net.found.is_some()),
        Work::Transfer(transfer) => (transfer.multishot, transfer.found.is_some()),
        _ => (false, false),
    };
    // Whether a worker is still to add it to the thread's task work.
    let mut adds = worker && ring.flags & SETUP_DEFER_TASKRUN != 0 && !(multishot && waited);
    let runs = worker && !multishot;
    let _runs = runs.then(|| Runner::Worker.enter());
    if worker {
        keep_credentials(c, &mut request, &mut chain);
        worker_events(c);
    }
    // Its linked timeout starts as it is issued (`__io_prep_linked_timeout`).
    if has_link_timeout(&chain) {
        let link = chain.remove(0);
        request.ltimeout = timeout::arm_link(c, ring, link, request.user_data);
    }
    if matches!(request.work, Work::Timeout(_)) {
        chain.insert(0, request);
        timeout::arm(c, ring, chain);
        return;
    }
    // What a request that need not wait completes with.
    let mut settled = None;
    if matches!(request.work, Work::Poll(_)) {
        chain.insert(0, request);
        let held = {
            let mut state = ring.state();
            let at = mark.min(state.held.len());
            state.held.split_off(at)
        };
        let Some((back, res)) = poll::add(c, file, ring, chain, held) else {
            return;
        };
        chain = back;
        request = chain.remove(0);
        settled = Some(res.map_or_else(|e| -e.0, |events| events as i32));
    }
    if matches!(&request.work, Work::Futex(futex) if futex.waits()) {
        chain.insert(0, request);
        let held = {
            let mut state = ring.state();
            let at = mark.min(state.held.len());
            state.held.split_off(at)
        };
        let Some((back, e)) = futex::wait(c, ring, chain, held) else {
            return;
        };
        chain = back;
        request = chain.remove(0);
        settled = Some(-e.0);
    }
    // `io_waitid` completes at once, or waits for a child.
    let looked = match &request.work {
        Work::Waitid(wait) => Some(waitid::look(c, wait)),
        _ => None,
    };
    if let Some(waitid::Looked::Waits(waitid, ticket)) = looked {
        chain.insert(0, request);
        let held = {
            let mut state = ring.state();
            let at = mark.min(state.held.len());
            state.held.split_off(at)
        };
        waitid::arm(c, ring, (waitid, ticket), chain, held);
        return;
    }
    let mut mark = mark;
    let split_held = |mark: usize| {
        let mut state = ring.state();
        let at = mark.min(state.held.len());
        state.held.split_off(at)
    };
    if let Some(waitid::Looked::Done(res)) = looked {
        settled = Some(res);
    }
    let mut end = if let Some(res) = settled {
        (res, 0, res < 0, None)
    } else {
        loop {
            // `io_issue_sqe` takes its personality for as long as it runs
            // (`override_creds`).
            let own = request.credentials.as_ref().map(|lent| {
                let credentials = lent.credentials().clone();
                (
                    std::mem::replace(&mut c.process.credentials, credentials),
                    c.files.opener.lent.replace(lent.keyrings().clone()),
                )
            });
            let done = match &mut request.work {
                Work::PollRemove(remove) => {
                    let res =
                        poll::remove(c, file, ring, remove).map_or_else(|e| -e.0, |v| v as i32);
                    (res, 0, res < 0, None)
                }
                work => run(c, ring, work),
            };
            if let Some((credentials, lent)) = own {
                c.process.credentials = credentials;
                c.files.opener.lent = lent;
            }
            // A socket's `SOCKET_URING_OP_TX_TIMESTAMP` posts the stamps it
            // took, or ends with the one it cannot post.
            if let Work::Cmd(cmd) = &mut request.work
                && let Some(ended) = cmd::post_stamps(ring, request.user_data, cmd)
            {
                break ended;
            }
            let goes_on = match &mut request.work {
                Work::Net(net) => done.3.is_none() && net.goes_on(done.0),
                // `io_read_mshot`: a read of some bytes posts, then waits for
                // its file again.
                Work::Transfer(transfer) => transfer.multishot && done.0 > 0,
                _ => false,
            };
            if let (res, flags, _, ref then) = done
                && goes_on
            {
                // The completions of the batch go first (`io_req_post_cqe`),
                // and what it holds goes on with it.
                let held = split_held(mark);
                flush_batch(c, file, ring);
                ring.begin();
                if std::mem::take(&mut adds) {
                    let _runs = Runner::Worker.enter();
                    ring.tell_eventfd(None);
                }
                let posted = ring.post_aux(request.user_data, res, flags | CQE_F_MORE);
                request.polls = 0;
                let mut state = ring.state();
                mark = state.held.len();
                state.held.extend(held);
                drop(state);
                if posted {
                    if let Work::Net(net) = &mut request.work {
                        net.posted(flags);
                    }
                    if then.is_none() {
                        continue;
                    }
                    // `IOU_RETRY` from the inline issue: it waits for its file.
                    break (0, 0, false, done.3);
                }
                // A completion it cannot post ends it with that one.
                break (res, flags, res < 0, None);
            }
            break done;
        }
    };
    if let Some(waits) = &end.3 {
        request.polls = request.polls.saturating_add(1);
        // Run blocking, some do not wait even so: a read or a write of a
        // nonblocking file, and what `Net::never_waits` says.
        if request.polls >= APOLL_MAX_RETRY {
            let nonblocking = waits.file.flags() & crate::events::NONBLOCK != 0;
            match &request.work {
                Work::Net(net) if net.never_waits(&waits.file) => {
                    end = (net::failed(net, Errno::EAGAIN), net::kept(net), true, None);
                }
                Work::Transfer(transfer)
                    if nonblocking && !transfer.multishot && waits.kept.is_none() =>
                {
                    end = (-Errno::EAGAIN.0, 0, true, None);
                }
                _ => {}
            }
        }
    }
    let (res, flags, failed, waits) = end;
    if let Some(waits) = waits {
        match &mut request.work {
            Work::Transfer(transfer) => {
                transfer.kept = waits.kept;
                transfer.found = Some(waits.found.clone());
            }
            Work::Net(net) => {
                net.polled = true;
                net.found = Some(waits.found.0.clone());
            }
            Work::EpollWait { found, .. } => *found = Some(waits.found.0.clone()),
            _ => {}
        }
        chain.insert(0, request);
        let held = split_held(mark);
        arm(c, file, ring, (waits, ticket), chain, held);
        return;
    }
    // `io_req_set_res32`: in a mixed queue, a 32-byte completion says so.
    let extra = match request.work {
        Work::Nop { extra, .. } => extra,
        _ => None,
    };
    let mut done = Done {
        user_data: request.user_data,
        res,
        flags: if extra.is_some() && ring.flags & SETUP_CQE_MIXED != 0 {
            flags | CQE_F_32
        } else {
            flags
        },
        post: true,
        extra,
        ltimeout: request.ltimeout,
        worker: false,
        next: Vec::new(),
    };
    if matches!(request.work, Work::Nop { tw: true, .. }) {
        let held = split_held(mark);
        queue(
            c,
            file,
            ring,
            Deferred::Complete {
                done,
                held,
                rest: chain,
                flags: request.flags,
                failed,
            },
        );
        return;
    }
    // A worker completes it and goes on with its link, but with
    // `IORING_SETUP_DEFER_TASKRUN` only adds it to the thread's task work.
    if ring.flags & SETUP_DEFER_TASKRUN != 0 {
        done.worker = adds;
    } else if runs && !left_to_thread(&request, res) {
        done.worker = true;
        if let Some(next) = chain.first_mut() {
            next.forced = true;
        }
    }
    ring.complete(notify(
        finish(done, request.flags, failed, chain),
        &request,
        true,
    ));
}

/// Whether the io-wq worker that ran `request`, which ends with `res`, leaves
/// the thread to complete it: one that drains, one whose own file it did not
/// find or that is no socket (but for an accept or a connect), a command its
/// file has not, a read or a write that fails, and a poll that fails or that
/// finds none to remove.
fn left_to_thread(request: &Request, res: i32) -> bool {
    request.flags & IOSQE_IO_DRAIN != 0
        || RUNNER.get() == Runner::Unfound
        || res < 0
            && match request.work {
                Work::Transfer(_) | Work::Poll(_) | Work::PollRemove(_) => true,
                Work::Net(ref net) => res == -ENOTSOCK.0 && !net.connects(),
                Work::Cmd(_) => res == -EOPNOTSUPP.0,
                _ => false,
            }
}

/// Makes a request wait for its file (`io_arm_poll_handler`), holding the
/// file and the registered files it found: it goes on as task work once
/// the file is ready ([`complete_ready`]), at once if it is now
/// (`IO_APOLL_READY`). The file is looked at again once the request is
/// among those that wait, so one that became ready in between, which
/// another thread's [`complete_ready`] could not see, goes on too, as Linux
/// arms under the wait queue's lock. One past [`APOLL_MAX_RETRY`] waits for
/// any change since the hub's count was `ticket`, as it last ran.
fn arm(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    ring: &Ring,
    (waits, ticket): (Waits, u32),
    chain: Vec<Request>,
    held: Vec<Arc<Node>>,
) {
    // A wait for an edge is no try of the file: it goes on only as one comes.
    let spent = chain[0].polls >= APOLL_MAX_RETRY && waits.edge.is_none();
    let blocked = spent.then_some(ticket);
    if blocked.is_none() && goes_on(&waits.file, waits.mask, waits.edge) {
        queue(c, file, ring, Deferred::Submit(chain, held));
        return;
    }
    let polls = &c.processes.io_uring;
    // Its own file (`req->file`), by which a cancellation finds it.
    let id = ring.hash(&chain, &waits.found.0.file, c.inbox);
    let armed = Armed {
        id,
        ring: Arc::downgrade(file),
        inbox: Arc::clone(c.inbox),
        hub: Arc::clone(&c.files.readiness),
        polled: waits.file,
        mask: waits.mask,
        edge: waits.edge,
        blocked,
        chain,
        held,
        watch: None,
    };
    let again = {
        let mut list = polls.armed.lock().unwrap_or_else(PoisonError::into_inner);
        list.push(armed);
        polls
            .count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        list.last().is_some_and(Armed::goes_on)
    };
    if again {
        wake(polls);
    }
}

/// Whether `file` has any of the events of `mask` (`vfs_poll`).
fn ready(file: &Arc<dyn FileHandle>, mask: u32) -> bool {
    crate::aio::polled(file).0 & mask != 0
}

/// Whether a request that waits for `file`'s events of `mask` goes on:
/// they are there, and, for one that waits for an edge, an error was
/// reported since it last ran (`edge`).
fn goes_on(file: &Arc<dyn FileHandle>, mask: u32, edge: Option<u64>) -> bool {
    ready(file, mask)
        && edge.is_none_or(|seen| crate::inet::of(file).is_some_and(|s| s.error_reports() != seen))
}

/// The requests that waited for files that are now ready go on, each as
/// task work of the thread that submitted it (`io_poll_wake` queuing
/// `io_poll_task_func`), which wakes that thread's wait as a signal would
/// ([`crate::SignalInbox::notify_signal`]).
///
/// The timeouts that are due expire first.
pub(crate) fn complete_ready(polls: &Polls, host: &dyn paludarium_host::Host) {
    timeout::expire(polls, host);
    wake(polls);
    futex::complete_woken(polls);
    waitid::changed(polls);
    run_fallback(polls);
}

/// Runs [`Polls::fallback`], but leaves the work of a ring whose lock is
/// held, as Linux's worker waits for it (`io_fallback_req_func`, master's
/// `io_tctx_fallback_work`) and no other task does: its holder may wait for a
/// page that this thread is to fill. The holder runs it after it lets go:
/// each holder then comes here, or to [`complete_ready`] at the end of its
/// call or as it waits. The work of a ring that closed is dropped, and with
/// it the files its requests hold: no one sees its completions.
fn run_fallback(polls: &Polls) {
    let queue = || {
        polls
            .fallback
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    };
    loop {
        let work = std::mem::take(&mut *queue());
        let (mut busy, mut ran) = (Vec::new(), false);
        for (weak, work) in work {
            let Some(file) = weak.upgrade() else {
                continue;
            };
            let Ok(ring) = downcast(&file) else {
                continue;
            };
            match ring.try_submitting() {
                Some(_submitting) => {
                    run_terminated(polls, &file, ring, work);
                    ran = true;
                }
                None => busy.push((weak, work)),
            }
        }
        let held: Vec<_> = busy.iter().filter_map(|(weak, _)| weak.upgrade()).collect();
        // Before what came meanwhile.
        queue().splice(0..0, busy);
        // A holder that let go before the work was back may not have seen it.
        let free = held
            .iter()
            .any(|file| downcast(file).is_ok_and(|ring| ring.try_submitting().is_some()));
        if !ran && !free {
            return;
        }
    }
}

/// Moves the requests whose files are ready to task work, as
/// [`complete_ready`] does, without running [`Polls::fallback`]: [`arm`]
/// calls it holding its ring's lock, which that work may need. What it
/// leaves there runs at the next [`complete_ready`], which the checkpoint
/// after the call that armed the request runs before the call returns.
fn wake(polls: &Polls) {
    if polls.count.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        return;
    }
    // The requests that go on, and the multishot polls that have events, by
    // where their task work goes.
    let mut woken = Vec::new();
    {
        let mut armed = polls.armed.lock().unwrap_or_else(PoisonError::into_inner);
        let mut waiting = Vec::with_capacity(armed.len());
        for mut a in std::mem::take(&mut *armed) {
            // A ring that closed lets go of its requests and the files they
            // hold here, at the checkpoint of the `close` (or `munmap`) that
            // let go of it last, before that call returns.
            if a.ring.strong_count() == 0 {
                continue;
            }
            let ring = std::sync::Weak::clone(&a.ring);
            match poll::look(&mut a) {
                poll::Look::Waits => waiting.push(a),
                poll::Look::More => {
                    let work = Deferred::PollMore { id: a.id };
                    woken.push((ring, Arc::clone(&a.inbox), Arc::clone(&a.hub), work));
                    waiting.push(a);
                }
                poll::Look::Goes => {
                    let (inbox, hub) = (Arc::clone(&a.inbox), Arc::clone(&a.hub));
                    let work = if a.watch.is_some() {
                        Deferred::Polled(Box::new(a))
                    } else {
                        Deferred::Poll {
                            id: a.id,
                            chain: a.chain,
                            held: a.held,
                        }
                    };
                    woken.push((ring, inbox, hub, work));
                }
            }
        }
        *armed = waiting;
        polls
            .count
            .store(armed.len(), std::sync::atomic::Ordering::SeqCst);
    }
    for (ring, inbox, hub, work) in woken {
        if let Some(file) = ring.upgrade()
            && let Ok(ring) = downcast(&file)
        {
            add_work(polls, &file, ring, &inbox, Some(&hub), work);
        }
    }
}

/// [`complete_ready`] as a call waits.
pub(crate) fn progress(c: &Context<'_>) {
    complete_ready(&c.processes.io_uring, c.host);
}

/// When the next timeout expires, which ends a call's wait to run it.
pub(crate) fn next_deadline(c: &Context<'_>) -> Option<u64> {
    timeout::next_deadline(&c.processes.io_uring, c.host)
}

/// How a thread ends, which decides the requests it submitted that
/// `io_uring_cancel_generic` cancels.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// It calls `execve` (`cancel_all`): all of them.
    Exec,
    /// Its whole process exits (`SIGNAL_GROUP_EXIT`): all but the timeouts,
    /// which expire as they would (`IO_CANCEL_KEEP_TIMEOUTS`). Linux 7.0
    /// cancels what [`End::Alone`] does.
    Group,
    /// It exits alone: the links with a tracked request (`REQ_F_INFLIGHT`),
    /// one that waits for a ring it took by its descriptor
    /// ([`Hashed::tracked`]) or for a futex on a private word.
    Alone,
}

impl End {
    /// Whether it cancels the link `chain`, submitted by the thread
    /// (`io_match_task_safe`).
    fn cancels(self, chain: &[Request]) -> bool {
        self != End::Alone || tracked(chain)
    }
}

/// Whether a futex wait on a private word is in the link `chain`: its
/// preparation tracks it (`io_req_track_inflight`), wherever it is there.
fn tracked(chain: &[Request]) -> bool {
    let tracks = |r: &Request| matches!(&r.work, Work::Futex(futex) if futex.tracked());
    chain.iter().any(|r| r.failed.is_none() && tracks(r))
}

impl Deferred {
    /// Whether a tracked request ([`tracked`]) is to go on with it. One of
    /// the ring's [`Cancels`] counts there.
    fn tracked(&self) -> bool {
        match self {
            Deferred::Submit(chain, _)
            | Deferred::Poll { chain, .. }
            | Deferred::Complete { rest: chain, .. }
            | Deferred::Fail { chain, .. }
            | Deferred::Timeout(chain)
            | Deferred::Cancelled(chain) => tracked(chain),
            _ => false,
        }
    }
}

/// Whether the thread `inbox` belongs to has a tracked request in flight
/// (`tctx->inflight_tracked`).
fn tracked_left(polls: &Polls, inbox: &Arc<crate::SignalInbox>) -> bool {
    let owner = Arc::as_ptr(inbox) as usize;
    if inbox.task_work().queue.iter().any(|(_, w)| w.tracked()) {
        return true;
    }
    live_rings(polls).iter().any(|file| {
        let Ok(ring) = downcast(file) else {
            return false;
        };
        let hashed = |h: &Hashed| h.inbox == owner && h.tracked;
        let held = |h: &HeldBack| Arc::ptr_eq(&h.inbox, inbox) && tracked(&h.chain);
        let cancels = || ring.cancels.lock().unwrap_or_else(PoisonError::into_inner);
        let local = || ring.local.lock().unwrap_or_else(PoisonError::into_inner);
        cancels().hashed.iter().any(hashed)
            || ring.state().held_back.iter().any(held)
            || ring.flags & SETUP_DEFER_TASKRUN != 0 && local().iter().any(Deferred::tracked)
            || futex::tracked_left(ring, inbox)
            || waitid::tracked_left(ring, inbox)
            || timeout::tracked_left(ring, inbox)
    })
}

/// `io_poll_remove_all`: cancels the requests the thread `inbox` belongs to
/// submitted that wait for their files, those that `end` cancels: each
/// leaves its wait and fails with `ECANCELED` as its task work runs
/// ([`Deferred::Poll`]).
fn cancel_task(polls: &Polls, inbox: &Arc<crate::SignalInbox>, end: End) {
    // Every such request of the thread in a ring's cancel table is cancelled,
    // one whose file became ready too: its task work, queued already, fails
    // it.
    let owner = Arc::as_ptr(inbox) as usize;
    let mut found = Vec::new();
    for file in live_rings(polls) {
        if let Ok(ring) = downcast(&file) {
            let mut cancels = ring.cancels.lock().unwrap_or_else(PoisonError::into_inner);
            let matched = |h: &&mut Hashed| h.inbox == owner && (end != End::Alone || h.tracked);
            for hashed in cancels.hashed.iter_mut().filter(matched) {
                hashed.cancelled = true;
                found.push((std::ptr::from_ref(ring).cast::<()>(), hashed.id));
            }
        }
    }
    let cancelled: Vec<Armed> = {
        let mut armed = polls.armed.lock().unwrap_or_else(PoisonError::into_inner);
        let (cancelled, kept) = std::mem::take(&mut *armed).into_iter().partition(|a| {
            let ring = a.ring.as_ptr().cast::<()>();
            Arc::ptr_eq(&a.inbox, inbox) && !a.queued() && found.contains(&(ring, a.id))
        });
        *armed = kept;
        polls
            .count
            .store(armed.len(), std::sync::atomic::Ordering::SeqCst);
        cancelled
    };
    for armed in cancelled {
        let Some(file) = armed.ring.upgrade() else {
            continue;
        };
        let Ok(ring) = downcast(&file) else {
            continue;
        };
        add_work(
            polls,
            &file,
            ring,
            inbox,
            None,
            Deferred::Poll {
                id: armed.id,
                chain: armed.chain,
                held: armed.held,
            },
        );
    }
}

/// The rings still open, dropping those that closed.
fn live_rings(polls: &Polls) -> Vec<Arc<dyn FileHandle>> {
    let mut rings = polls.rings.lock().unwrap_or_else(PoisonError::into_inner);
    rings.retain(|r| r.strong_count() != 0);
    rings.iter().filter_map(std::sync::Weak::upgrade).collect()
}

/// The thread calls `execve` (`io_uring_task_cancel`, before the new image
/// replaces its memory): [`cancel_requests`], after which its io_uring
/// context goes (`__io_uring_free`).
pub(crate) fn exec_task(c: &mut Context<'_>) {
    cancel_requests(c, End::Exec);
    c.inbox.task_work().context = None;
}

/// The thread exits (`io_uring_files_cancel`, before `PF_EXITING`), with
/// its whole process if `group`: [`cancel_requests`].
pub(crate) fn exit_cancel(c: &mut Context<'_>, group: bool) {
    cancel_requests(c, if group { End::Group } else { End::Alone });
}

/// `io_uring_cancel_generic`, as the thread ends as `end` says, while it
/// still runs: the task work of the `IORING_SETUP_DEFER_TASKRUN` rings the
/// thread submits to runs (`io_run_local_work`), the requests it submitted
/// that wait are cancelled, its own task work runs, and so on until none is
/// due, for what runs may start the next request of its link. A
/// thread that exits alone stops once it has no tracked request. Its
/// registered ring descriptors go first (`__io_uring_cancel`'s
/// `io_uring_unreg_ringfd`). A zero-copy send's notification is never waited
/// for here.
fn cancel_requests(c: &mut Context<'_>, end: End) {
    unregister_all_rings(c.inbox);
    let own: Vec<Arc<dyn FileHandle>> = live_rings(&c.processes.io_uring)
        .into_iter()
        .filter(|file| {
            downcast(file).is_ok_and(|ring| {
                ring.flags & SETUP_DEFER_TASKRUN != 0
                    && ring.submitter.get() == Some(&c.processes.task_ref(c.tid))
            })
        })
        .collect();
    while end != End::Alone || tracked_left(&c.processes.io_uring, c.inbox) {
        for file in &own {
            if let Ok(ring) = downcast(file)
                && local_pending(ring)
            {
                run_local(c, file, ring, u32::MAX, u32::MAX);
            }
        }
        cancel_waiting(c, end);
        // What was cancelled fails as task work. With none due, nothing was
        // left to cancel, and nothing new began to wait.
        let due = task_work_due(c.inbox);
        if due {
            run_task_work(c);
        }
        if !due && !own.iter().any(|f| downcast(f).is_ok_and(local_pending)) {
            break;
        }
    }
}

/// Cancels what the thread submitted that waits now, of each kind, as far as
/// `end` goes; its task work or its rings' then has each fail.
fn cancel_waiting(c: &Context<'_>, end: End) {
    let polls = &c.processes.io_uring;
    cancel_held_back(polls, c.inbox, end);
    cancel_task(polls, c.inbox, end);
    waitid::kill(c, end);
    futex::kill(polls, c.inbox, end);
    timeout::kill(polls, c.inbox, end);
}

/// The thread `inbox` belongs to exits (`do_exit`, `PF_EXITING`), after
/// [`exit_cancel`]: the task work it still has runs as an exiting task's
/// does ([`run_terminated`]), as will any added later, so the requests an
/// exit alone leaves waiting fail once their files are ready; its timeouts
/// expire as they would. Here the thread waits for a ring another holds, as
/// Linux's `exit_task_work` takes `uring_lock` in the thread that exits: no
/// worker runs this work.
pub(crate) fn exit_task(polls: &Polls, inbox: &Arc<crate::SignalInbox>) {
    let work = {
        let mut task_work = inbox.task_work();
        task_work.exited = true;
        std::mem::take(&mut task_work.queue)
    };
    inbox.clear_notify_if_idle();
    for (file, work) in work {
        if let Some(file) = file.upgrade()
            && let Ok(ring) = downcast(&file)
        {
            let _submitting = ring.submitting();
            run_terminated(polls, &file, ring, work);
        }
    }
}

/// Runs task work as a thread that exits, or a ring that closes, runs it,
/// and as Linux's `io_fallback_tw` runs what comes for a thread that has
/// exited (`io_should_terminate_tw`): a request that waited for its file
/// fails with `ECANCELED` (`io_poll_check_events`), a link's next request
/// or one that found its file ready with `EFAULT` (`io_req_task_submit`),
/// and the rest completes as it would. What it leaves runs so too. The
/// ring's lock is held.
fn run_terminated(polls: &Polls, file: &Arc<dyn FileHandle>, ring: &Ring, work: Deferred) {
    let mut pending = vec![work];
    while !pending.is_empty() {
        ring.begin();
        for work in pending {
            match work {
                Deferred::Submit(chain, held) => {
                    ring.state().held.extend(held);
                    fail_request(ring, chain, Errno::EFAULT);
                }
                Deferred::Poll { id, chain, held } => {
                    ring.state().held.extend(held);
                    ring.unhash(id);
                    fail_request(ring, chain, ECANCELED);
                }
                Deferred::Polled(armed) => {
                    ring.unhash(armed.id);
                    poll::cancelled(ring, *armed);
                }
                Deferred::PollMore { id } => poll::end(polls, ring, id),
                Deferred::Complete {
                    done,
                    held,
                    rest,
                    flags,
                    failed,
                } => {
                    ring.state().held.extend(held);
                    ring.complete(finish(done, flags, failed, rest));
                }
                Deferred::Fail { chain, skip } => fail_rest(ring, chain, skip),
                Deferred::Timeout(chain) => timeout::complete_expired(ring, chain),
                Deferred::LinkTimeout { request, head } => {
                    timeout::run_link(None, ring, &request, head);
                }
                Deferred::Post {
                    user_data,
                    res,
                    flags,
                } => ring.post_now(user_data, res, flags),
                Deferred::Waitid(id) => {
                    if let Some(Deferred::Complete {
                        done,
                        held,
                        rest,
                        flags,
                        failed,
                    }) = waitid::run_exited(ring, id)
                    {
                        ring.state().held.extend(held);
                        ring.complete(finish(done, flags, failed, rest));
                    }
                }
                Deferred::Cancelled(chain) => fail_request(ring, chain, ECANCELED),
            }
        }
        pending = ring.end();
        let released = ring.release(&mut ring.state());
        go_on(polls, file, ring, None, released);
    }
}

/// `io_req_defer_failed`: the first request of `chain` fails with `e`,
/// using a provided buffer it kept, or a send the buffers it selected
/// (`io_put_kbuf`), and so does its link. A
/// socket's gives what it moved instead ([`net::failed`]).
fn fail_request(ring: &Ring, mut chain: Vec<Request>, e: Errno) {
    let request = chain.remove(0);
    let flags = match &request.work {
        Work::Transfer(transfer) => transfer.kept.map_or(0, |kept| {
            CQE_F_BUFFER | u32::from(kept.bid) << CQE_BUFFER_SHIFT
        }),
        Work::Net(net) => net::kept(net),
        _ => 0,
    };
    let res = match &request.work {
        Work::Net(net) => net::failed(net, e),
        _ => -e.0,
    };
    let done = Done {
        user_data: request.user_data,
        res,
        flags,
        post: true,
        extra: None,
        ltimeout: request.ltimeout,
        worker: false,
        next: Vec::new(),
    };
    ring.complete(notify(
        finish(done, request.flags, true, chain),
        &request,
        true,
    ));
}

/// `io_req_tw_fail_links`: the rest of a link that failed.
fn fail_rest(ring: &Ring, chain: Vec<Request>, skip: bool) {
    for request in chain {
        let done = Done {
            user_data: request.user_data,
            res: -request.failed.unwrap_or(ECANCELED).0,
            flags: 0,
            post: !skip,
            extra: None,
            ltimeout: None,
            worker: false,
            next: Vec::new(),
        };
        ring.complete(notify(done, &request, false));
    }
}

/// A zero-copy send's completion once its notification was made: it says
/// more comes (`IORING_CQE_F_MORE`, as `io_send_zc` and `io_sendrecv_fail`
/// set it), but for one of the rest of a failed link (`io_fail_links`).
/// The notification posts after it as task work, even when its own
/// completion is skipped: before the rest of its link goes on if its send
/// ended (`io_notif_flush` in `io_send_zc`), else after, as the request is
/// freed (`io_send_zc_cleanup` after `io_queue_next`).
fn notify(mut done: Done, request: &Request, more: bool) -> Done {
    let Some((user_data, res)) = request.notif else {
        return done;
    };
    if more {
        done.flags |= CQE_F_MORE;
    }
    // A request of its own, which completes in its batch
    // (`io_req_task_complete`), and holds the registered buffer sent.
    let held = match &request.work {
        Work::Net(net) => net.buffer().into_iter().collect(),
        _ => Vec::new(),
    };
    let dropped = matches!(&request.work, Work::Net(net) if net.dropped());
    let post = Deferred::Complete {
        done: Done {
            user_data,
            res: if dropped { 0 } else { res },
            flags: CQE_F_NOTIF,
            post: true,
            extra: None,
            ltimeout: None,
            worker: false,
            next: Vec::new(),
        },
        held,
        rest: Vec::new(),
        flags: 0,
        failed: false,
    };
    if matches!(&request.work, Work::Net(net) if net.flushed()) {
        done.next.insert(0, post);
    } else {
        done.next.push(post);
    }
    done
}

/// The identity of an open file, which a cancellation with
/// `IORING_ASYNC_CANCEL_FD` matches requests by (`req->file`).
fn file_identity(file: &Arc<dyn FileHandle>) -> usize {
    Arc::as_ptr(file).cast::<()>() as usize
}

/// `hash_long`: the bucket of `ctx->cancel_table` a `user_data` is in.
fn bucket(user_data: u64, bits: u32) -> u64 {
    user_data.wrapping_mul(0x61c8_8646_80b5_83eb) >> (64 - bits)
}

impl Ring {
    /// Puts a request that waits for `file` in the ring's [`Cancels`]
    /// (`io_poll_req_insert`), with the rest of its link, and gives its
    /// entry.
    fn hash(
        &self,
        chain: &[Request],
        file: &Arc<dyn FileHandle>,
        inbox: &Arc<crate::SignalInbox>,
    ) -> u64 {
        let mut cancels = self.cancels.lock().unwrap_or_else(PoisonError::into_inner);
        let id = cancels.next;
        cancels.next += 1;
        cancels.hashed.push(Hashed {
            id,
            inbox: Arc::as_ptr(inbox) as usize,
            user_data: chain[0].user_data,
            opcode: chain[0].opcode,
            file: file_identity(file),
            tracked: is_ring_file(file) || tracked(chain),
            cancelled: false,
            seq: None,
        });
        id
    }

    /// Takes a request's entry from the ring's [`Cancels`] as its task work
    /// runs, and says whether a cancellation found it.
    fn unhash(&self, id: u64) -> bool {
        let mut cancels = self.cancels.lock().unwrap_or_else(PoisonError::into_inner);
        cancels
            .hashed
            .iter()
            .position(|h| h.id == id)
            .is_some_and(|at| cancels.hashed.remove(at).cancelled)
    }

    /// Whether a cancellation found a request whose task work is to run.
    fn is_cancelled(&self, id: u64) -> bool {
        let cancels = self.cancels.lock().unwrap_or_else(PoisonError::into_inner);
        cancels.hashed.iter().any(|h| h.id == id && h.cancelled)
    }

    /// `io_poll_find`: the latest `IORING_OP_POLL_ADD` of `user_data`.
    fn find_poll(&self, user_data: u64) -> Option<u64> {
        let cancels = self.cancels.lock().unwrap_or_else(PoisonError::into_inner);
        let found = |h: &&Hashed| h.opcode == poll::OP_POLL_ADD && h.user_data == user_data;
        cancels.hashed.iter().rev().find(found).map(|h| h.id)
    }
}

/// Whether `hashed` is what `key` looks for (`io_cancel_req_match`): any
/// request with `IORING_ASYNC_CANCEL_ANY`, else one of its file, operation
/// and `user_data` (that alone without the others, or with
/// `IORING_ASYNC_CANCEL_USERDATA`). With `IORING_ASYNC_CANCEL_ALL` or
/// `_ANY`, a request cancellation `seq` matched already does not match again
/// (`io_cancel_match_sequence`).
fn cancel_matches(hashed: &mut Hashed, key: &CancelKey, file: Option<usize>, seq: u32) -> bool {
    if key.flags & CANCEL_ANY == 0 {
        let by_data = key.flags & CANCEL_USERDATA != 0 || key.flags & (CANCEL_FD | CANCEL_OP) == 0;
        if key.flags & CANCEL_FD != 0 && file != Some(hashed.file)
            || key.flags & CANCEL_OP != 0 && hashed.opcode != key.opcode
            || by_data && hashed.user_data != key.user_data
        {
            return false;
        }
        if key.flags & CANCEL_ALL == 0 {
            return true;
        }
    }
    if hashed.seq == Some(seq) {
        return false;
    }
    hashed.seq = Some(seq);
    true
}

/// Linux's `__io_async_cancel`, which `IORING_OP_ASYNC_CANCEL` and
/// `IORING_REGISTER_SYNC_CANCEL` run: the requests of the ring that wait
/// for their files, then the waitid requests, then the futex waits, then
/// the timeouts, are the ones it can find (no request runs in a worker,
/// which it would look for first). With `IORING_ASYNC_CANCEL_ALL` or
/// `_ANY` it cancels every one that matches and gives how many (Linux
/// master's 21ddbb14f7c3 counts each waitid request and futex wait too);
/// else the first, giving 0, or 1 for a waitid request or a futex wait
/// (`io_cancel_remove`'s count), or `ENOENT` for none.
fn cancel(
    c: &Context<'_>,
    ring: &Ring,
    key: &CancelKey,
    file: Option<usize>,
) -> Result<u64, Errno> {
    let all = key.flags & (CANCEL_ALL | CANCEL_ANY) != 0;
    let seq = {
        let mut cancels = ring.cancels.lock().unwrap_or_else(PoisonError::into_inner);
        cancels.seq = cancels.seq.wrapping_add(1);
        cancels.seq
    };
    if !all {
        return try_cancel(c, ring, key, file, seq).map(|(_, res)| res);
    }
    let mut count = 0;
    while let Ok((found, _)) = try_cancel(c, ring, key, file, seq) {
        count += found;
    }
    Ok(count)
}

/// `io_try_cancel`: a request that waits for its file, else a waitid
/// request, else a futex wait, else a timeout. It gives how many
/// `__io_async_cancel` counts for `IORING_ASYNC_CANCEL_ALL`, and what it
/// gives for one: `io_cancel_remove`'s count for the waitid requests or
/// futex waits, and 0 for the others.
fn try_cancel(
    c: &Context<'_>,
    ring: &Ring,
    key: &CancelKey,
    file: Option<usize>,
    seq: u32,
) -> Result<(u64, u64), Errno> {
    match cancel_polls(c, ring, key, file, seq) {
        Err(Errno::ENOENT) => {}
        result => return result.map(|found| (found.max(1), 0)),
    }
    match waitid::cancel_one(c, ring, key, file, seq) {
        Err(Errno::ENOENT) => {}
        result => return result.map(|found| (found, found)),
    }
    match futex::cancel_one(c, ring, key, file, seq) {
        Err(Errno::ENOENT) => {}
        result => return result.map(|found| (found, found)),
    }
    timeout::cancel_one(c, ring, key, seq).map(|found| (found.max(1), 0))
}

/// Linux's `io_poll_cancel`: marks the requests that match `key` cancelled,
/// in the order of `ctx->cancel_table` (by the bucket of their
/// `user_data`, the latest first in each), every one with
/// `IORING_ASYNC_CANCEL_ALL` or `_ANY`, else the first, and gives how many,
/// or `ENOENT` for none. Each that still waits for its file stops, and its
/// task work fails it ([`Deferred::Poll`], `io_poll_cancel_req`); one whose
/// file became ready already fails as its task work runs.
fn cancel_polls(
    c: &Context<'_>,
    ring: &Ring,
    key: &CancelKey,
    file: Option<usize>,
    seq: u32,
) -> Result<u64, Errno> {
    let all = key.flags & (CANCEL_ALL | CANCEL_ANY) != 0;
    let found: Vec<u64> = {
        let mut cancels = ring.cancels.lock().unwrap_or_else(PoisonError::into_inner);
        let mut order: Vec<usize> = (0..cancels.hashed.len()).collect();
        order.sort_by_key(|&at| {
            (
                bucket(cancels.hashed[at].user_data, ring.hash_bits),
                std::cmp::Reverse(at),
            )
        });
        let mut found = Vec::new();
        for at in order {
            let hashed = &mut cancels.hashed[at];
            if cancel_matches(hashed, key, file, seq) {
                hashed.cancelled = true;
                found.push(hashed.id);
                if !all {
                    break;
                }
            }
        }
        found
    };
    if found.is_empty() {
        return Err(Errno::ENOENT);
    }
    // Their task work goes in the order they were found.
    let stopped: Vec<Armed> = {
        let polls = &c.processes.io_uring;
        let mut armed = polls.armed.lock().unwrap_or_else(PoisonError::into_inner);
        let (mut stopped, waiting): (Vec<Armed>, Vec<Armed>) = std::mem::take(&mut *armed)
            .into_iter()
            .partition(|a| found.contains(&a.id) && a.is(ring, a.id) && !a.queued());
        *armed = waiting;
        polls
            .count
            .store(armed.len(), std::sync::atomic::Ordering::SeqCst);
        stopped.sort_by_key(|a| found.iter().position(|&id| id == a.id));
        stopped
    };
    for armed in stopped {
        let Some(file) = armed.ring.upgrade() else {
            continue;
        };
        let other = !std::ptr::eq(Arc::as_ptr(&armed.inbox), Arc::as_ptr(c.inbox));
        add_work(
            &c.processes.io_uring,
            &file,
            ring,
            &armed.inbox,
            other.then_some(&*armed.hub),
            Deferred::Poll {
                id: armed.id,
                chain: armed.chain,
                held: armed.held,
            },
        );
    }
    Ok(found.len() as u64)
}

/// `IORING_REGISTER_SYNC_CANCEL` (`io_sync_cancel`): `struct
/// io_uring_sync_cancel_reg` at `arg` (`EFAULT`), whose flags must be
/// known and padding zero (`EINVAL`), and whose descriptor must be open
/// (`EBADF`), registered with `IORING_ASYNC_CANCEL_FD_FIXED`. It gives what
/// the cancellation found: how many with `IORING_ASYNC_CANCEL_ALL` or
/// `_ANY`, else 0 or `ENOENT`. No request is ever running where it cannot
/// be cancelled at once, so it never waits, and its timeout is unused.
fn sync_cancel(c: &mut Context<'_>, ring: &Ring, arg: u64) -> Result<u64, Errno> {
    let mut sc = [0u8; 64];
    c.mem
        .read(GuestAddr(arg), &mut sc)
        .map_err(|_| Errno::EFAULT)?;
    let key = CancelKey {
        user_data: u64_at(&sc, 0),
        fd: u32_at(&sc, 8) as i32,
        flags: u32_at(&sc, 12),
        opcode: sc[32],
    };
    if key.flags & !CANCEL_FLAGS != 0 || sc[33..].iter().any(|&b| b != 0) {
        return Err(Errno::EINVAL);
    }
    let file = if key.flags & CANCEL_FD != 0 {
        let fixed = key.flags & CANCEL_FD_FIXED != 0;
        let file = if fixed {
            ring.files
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .and_then(|files| {
                    files
                        .slots
                        .get(&(key.fd as u32))
                        .and_then(|n| n.file().map(|d| Arc::clone(&d.file)))
                })
                .ok_or(Errno::EBADF)?
        } else {
            fget(c, key.fd)?.file
        };
        Some(file_identity(&file))
    } else {
        None
    };
    cancel(c, ring, &key, file)
}

/// What a request's completion does, after its flags: one that failed posts
/// even with `IOSQE_CQE_SKIP_SUCCESS` (`req_set_fail`), and so ends its soft
/// link, whose rest posts nothing if it had the flag
/// (`REQ_F_SKIP_LINK_CQES`); otherwise the link's next request runs
/// (`io_req_find_next`).
fn finish(mut done: Done, flags: u8, failed: bool, rest: Vec<Request>) -> Done {
    let skip = flags & IOSQE_CQE_SKIP_SUCCESS != 0;
    done.post = failed || !skip;
    if rest.is_empty() {
        return done;
    }
    done.next.push(if failed && flags & IOSQE_IO_HARDLINK == 0 {
        Deferred::Fail { chain: rest, skip }
    } else {
        Deferred::Submit(rest, Vec::new())
    });
    done
}

/// Runs a piece of task work in the ring's open batch.
fn run_deferred(c: &mut Context<'_>, file: &Arc<dyn FileHandle>, ring: &Ring, work: Deferred) {
    match work {
        Deferred::Complete {
            done,
            held,
            rest,
            flags,
            failed,
        } => {
            ring.state().held.extend(held);
            ring.complete(finish(done, flags, failed, rest));
        }
        Deferred::Submit(chain, held) => {
            issue_link(c, file, ring, chain, held);
        }
        Deferred::Poll { id, chain, held } => {
            if ring.unhash(id) {
                ring.state().held.extend(held);
                fail_request(ring, chain, ECANCELED);
            } else {
                issue_link(c, file, ring, chain, held);
            }
        }
        Deferred::Polled(armed) => poll::finished(c, file, ring, *armed),
        Deferred::PollMore { id } => poll::more(c, file, ring, id),
        Deferred::Fail { chain, skip } => fail_rest(ring, chain, skip),
        Deferred::Timeout(chain) => timeout::run_expired(c, file, ring, chain),
        Deferred::LinkTimeout { request, head } => {
            timeout::run_link(Some(c), ring, &request, head);
        }
        Deferred::Post {
            user_data,
            res,
            flags,
        } => ring.post_now(user_data, res, flags),
        Deferred::Waitid(id) => {
            if let Some(work) = waitid::run(c, ring, id) {
                run_deferred(c, file, ring, work);
            }
        }
        Deferred::Cancelled(chain) => fail_request(ring, chain, ECANCELED),
    }
}

/// Adds task work (`io_req_task_work_add`) of the running thread.
fn queue(c: &mut Context<'_>, file: &Arc<dyn FileHandle>, ring: &Ring, work: Deferred) {
    add_work(&c.processes.io_uring, file, ring, c.inbox, None, work);
}

/// Adds task work to the ring's own list with `IORING_SETUP_DEFER_TASKRUN`
/// (`io_req_local_work_add`), else to the list of the thread `inbox`
/// belongs to (`io_req_normal_work_add`), which it tells to run it
/// (`task_work_add`). The work that starts a list sets `IORING_SQ_TASKRUN`.
/// Work another thread adds (`hub`, that of the thread the work is for)
/// wakes the thread's waits.
fn add_work(
    polls: &Polls,
    file: &Arc<dyn FileHandle>,
    ring: &Ring,
    inbox: &crate::SignalInbox,
    hub: Option<&crate::events::ReadinessHub>,
    work: Deferred,
) {
    if ring.flags & SETUP_DEFER_TASKRUN != 0 {
        let first = {
            let mut local = ring.local.lock().unwrap_or_else(PoisonError::into_inner);
            local.push_back(work);
            local.len() == 1
        };
        if first {
            ring.mark_taskrun(true);
            ring.tell_eventfd(None);
        }
        if let Some(hub) = hub {
            hub.changed();
        }
        return;
    }
    // The flag is set under the list's lock, so a run that empties the list
    // after this push clears it after it is set. A thread that exited runs
    // nothing more: the work runs at once (`io_fallback_tw`).
    let first = {
        let mut task_work = inbox.task_work();
        if task_work.exited {
            polls
                .fallback
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((Arc::downgrade(file), work));
            return;
        }
        task_work.queue.push_back((Arc::downgrade(file), work));
        inbox.notify_signal(hub.is_some());
        task_work.queue.len() == 1
    };
    if first {
        ring.mark_taskrun(true);
    }
    if let Some(hub) = hub {
        hub.changed();
    }
}

/// Ends a ring's batch and adds the task work its requests' links go on
/// with.
fn flush_batch(c: &mut Context<'_>, file: &Arc<dyn FileHandle>, ring: &Ring) {
    let next = ring.end();
    timeout::flush(&c.processes.io_uring, file, ring, Some(c.inbox));
    for work in next {
        queue(c, file, ring, work);
    }
    // Then the links held back that its requests were the last to hold up.
    let released = ring.release(&mut ring.state());
    go_on(&c.processes.io_uring, file, ring, Some(c.inbox), released);
}

/// Whether the thread has task work to run as it returns to its program
/// (`TIF_NOTIFY_SIGNAL`).
pub(crate) fn task_work_due(inbox: &crate::SignalInbox) -> bool {
    inbox.notified() || !inbox.task_work().is_empty()
}

/// Runs the thread's task work (`tctx_task_work_run`) in order, a batch for
/// each ring in turn, whose end clears `IORING_SQ_TASKRUN`
/// (`ctx_flush_and_put`), until none is left, then clears
/// `TIF_NOTIFY_SIGNAL`.
pub(crate) fn run_task_work(c: &mut Context<'_>) {
    let mut current: Option<Arc<dyn FileHandle>> = None;
    loop {
        let next = c.inbox.task_work().queue.pop_front();
        // The work of a ring that closed goes with it.
        let next = match next {
            Some((file, work)) => match file.upgrade() {
                Some(file) => Some((file, work)),
                None => continue,
            },
            None => None,
        };
        let Some((file, work)) = next else {
            match current.take() {
                Some(file) => {
                    end_task_work(c, &file);
                    continue;
                }
                None if c.inbox.clear_notify_if_idle() => break,
                None => continue,
            }
        };
        if !current
            .as_ref()
            .is_some_and(|f| std::ptr::addr_eq(Arc::as_ptr(f), Arc::as_ptr(&file)))
        {
            if let Some(previous) = current.take() {
                end_task_work(c, &previous);
            }
            if let Ok(ring) = downcast(&file) {
                ring.begin();
            }
            current = Some(Arc::clone(&file));
        }
        if let Ok(ring) = downcast(&file) {
            let _submitting = ring.submitting();
            run_deferred(c, &file, ring, work);
        }
    }
    run_fallback(&c.processes.io_uring);
}

fn end_task_work(c: &mut Context<'_>, file: &Arc<dyn FileHandle>) {
    if let Ok(ring) = downcast(file) {
        ring.mark_taskrun(false);
        let _submitting = ring.submitting();
        flush_batch(c, file, ring);
    }
}

/// Whether an `IORING_SETUP_DEFER_TASKRUN` ring has task work.
fn local_pending(ring: &Ring) -> bool {
    !ring
        .local
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_empty()
}

/// Linux's `__io_run_local_work`: runs up to `max_events` of the ring's own
/// task work at a time, and again while some is left and fewer than
/// `min_events` ran, ending the batch between; what it leaves sets
/// `IORING_SQ_TASKRUN` again.
fn run_local(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    ring: &Ring,
    min_events: u32,
    max_events: u32,
) {
    let carry_on = |events: u32, min: i64| {
        if !local_pending(ring) {
            return false;
        }
        if i64::from(events) < min {
            return true;
        }
        ring.mark_taskrun(true);
        false
    };
    let _submitting = ring.submitting();
    ring.mark_taskrun(false);
    let mut min = i64::from(min_events);
    let mut ran = 0;
    let mut open = false;
    loop {
        min -= i64::from(ran);
        if !open {
            ring.begin();
            open = true;
        }
        ran = 0;
        while ran < max_events {
            let Some(work) = ring
                .local
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()
            else {
                break;
            };
            run_deferred(c, file, ring, work);
            ran += 1;
        }
        if carry_on(ran, min) {
            continue;
        }
        flush_batch(c, file, ring);
        open = false;
        if !carry_on(ran, min) {
            return;
        }
    }
}

/// Linux's `io_submit_sqes`: takes up to `wanted` entries from the
/// submission queue and gives how many it took. One that fails to prepare
/// outside a link ends the submission (after it) unless
/// `IORING_SETUP_SUBMIT_ALL`; an index past the entries in the queue's
/// array is dropped and ends it before it. With `IORING_SETUP_SQ_REWIND`
/// it takes them from the first entry, however many the tail says wait, and
/// leaves the head in the ring's memory alone (`io_commit_sqring`).
fn submit(c: &mut Context<'_>, file: &Arc<dyn FileHandle>, ring: &Ring, wanted: u32) -> u32 {
    // The ring's lock is held, which a resize takes too.
    let queues = ring.queues();
    let mask = queues.sq_entries - 1;
    let rewind = ring.flags & SETUP_SQ_REWIND != 0;
    let (mut head, available) = {
        let state = ring.state();
        let waiting = if rewind {
            queues.sq_entries
        } else {
            queues.load_u32(SQ_TAIL).wrapping_sub(state.sq_head)
        };
        (state.sq_head, waiting.min(queues.sq_entries))
    };
    let total = wanted.min(available);
    let mut left = total;
    ring.end_drain(c.inbox);
    ring.begin();
    let mut chain: Vec<Request> = Vec::new();
    while left > 0 {
        let mut index = head & mask;
        head = head.wrapping_add(1);
        if let Some(array) = queues.sq_array {
            index = queues.load_u32(array + 4 * u64::from(index));
            if index >= queues.sq_entries {
                let dropped = queues.load_u32(SQ_DROPPED);
                queues.store_u32(SQ_DROPPED, dropped.wrapping_add(1));
                break;
            }
        }
        let mut sqe = [0; SQE_BYTES as usize];
        queues
            .sqes
            .load(u64::from(index) * sqe_bytes(ring.flags), &mut sqe);
        // A 128-byte operation (`is_128`) in a ring of 64-byte entries
        // takes this one and the next, with `IORING_SETUP_SQE_MIXED`, if
        // the submission has it and it does not wrap; else it is `EINVAL`
        // (`io_init_req`). As there, the entry the array names must not be
        // the last, and the operation skips the next slot of the array,
        // whichever entry that slot names.
        let mut too_wide = false;
        if matches!(sqe[0], OP_NOP128 | OP_URING_CMD128) && ring.flags & SETUP_SQE128 == 0 {
            if ring.flags & SETUP_SQE_MIXED == 0 || left < 2 || index >= queues.sq_entries - 1 {
                too_wide = true;
            } else {
                head = head.wrapping_add(1);
                left -= 1;
            }
        }
        let mut request = ring.prepare(&mut ring.state(), &sqe, too_wide, chain.first_mut());
        // `io_init_req` hands every request to io-wq while a drain is in
        // force (`REQ_F_FORCE_ASYNC`), which its BPF filters see.
        let draining = ring.state().drain_active;
        if request.failed.is_none() {
            prepare_memory(c, ring, &mut request, u64_at(&sqe, 16));
        }
        // A linked timeout is for the request before it in a link, and no
        // other linked timeout (`io_link_timeout_prep`).
        if request.failed.is_none()
            && request.opcode == timeout::OP_LINK_TIMEOUT
            && chain
                .last()
                .is_none_or(|last| last.opcode == timeout::OP_LINK_TIMEOUT)
        {
            request.failed = Some(Errno::EINVAL);
        }
        // Then the ring's BPF filters (`io_submit_sqe`).
        if request.failed.is_none()
            && let Err(e) = ring.filters().run(&bpf_filter::Seen {
                user_data: request.user_data,
                opcode: request.opcode,
                flags: request.flags,
                forced_async: draining || prep_forces_async(&request),
                work: Some(&request.work),
            })
        {
            request.failed = Some(e);
        }
        let failed = request.failed.is_some();
        let linked = request.flags & LINK_FLAGS != 0;
        chain.push(request);
        left -= 1;
        if !linked {
            complete(c, file, ring, std::mem::take(&mut chain));
            if failed && ring.flags & SETUP_SUBMIT_ALL == 0 {
                break;
            }
        }
    }
    // A link the submission left open runs as it is, by a worker.
    if let Some(first) = chain.first_mut() {
        first.forced = true;
        complete(c, file, ring, chain);
    }
    flush_batch(c, file, ring);
    // A ring that rewinds keeps 0, the head it started with.
    if !rewind {
        ring.state().sq_head = head;
        ring.store_u32(SQ_HEAD, head);
    }
    total - left
}

/// The ring `fd` names, as `io_uring_register_get_file` finds it: with
/// `registered`, the thread's registered ring of that index, which a thread
/// without an io_uring context or an index past the table is `EINVAL`, and
/// an empty one `EBADF`; else the ring of descriptor `fd` ([`ring_of`]).
fn ring_file(c: &Context<'_>, fd: u64, registered: bool) -> Result<Arc<dyn FileHandle>, Errno> {
    if !registered {
        return ring_of(c, fd);
    }
    let task = c.inbox.task_work();
    if task.context.is_none() || fd as u32 >= RINGFD_REG_MAX {
        return Err(Errno::EINVAL);
    }
    task.rings[fd as u32 as usize].clone().ok_or(Errno::EBADF)
}

/// Gives the running thread an io_uring context for `ring`
/// (`__io_uring_add_tctx_node`, [`workers::add_task`]).
fn give_context(c: &Context<'_>, ring: &Ring) {
    workers::add_task(c, ring);
}

/// `IORING_REGISTER_RING_FDS`, as Linux's `io_ringfd_register`: 1 to 16
/// `struct io_uring_rsrc_update`s at `arg` (`EINVAL`), each in turn read
/// (`EFAULT`) with no reserved field (`EINVAL`): the ring of descriptor
/// `data` (`EBADF`, or `EOPNOTSUPP` for another file) goes in the slot
/// `offset` names, or the first free one for `u32::MAX` (`EINVAL` past the
/// table, `EBUSY` for none free), and the update is written back with the
/// slot as its `offset` (`EFAULT` after what fits, which lets go of the
/// slot). It gives how many it registered, or the
/// first one's error.
fn register_ring_fds(c: &Context<'_>, ring: &Ring, arg: u64, count: u32) -> Result<u64, Errno> {
    if count == 0 || count > RINGFD_REG_MAX {
        return Err(Errno::EINVAL);
    }
    give_context(c, ring);
    let mut done = 0;
    let failed = (|| -> Result<(), Errno> {
        while done < count {
            let at = GuestAddr(arg.wrapping_add(16 * u64::from(done)));
            let mut update = [0u8; 16];
            c.mem.read(at, &mut update).map_err(|_| Errno::EFAULT)?;
            let (offset, data) = (u32_at(&update, 0), u64_at(&update, 8));
            if u32_at(&update, 4) != 0 {
                return Err(Errno::EINVAL);
            }
            let (start, end) = match offset {
                u32::MAX => (0, RINGFD_REG_MAX),
                offset if offset >= RINGFD_REG_MAX => return Err(Errno::EINVAL),
                offset => (offset, offset + 1),
            };
            let d = fget(c, data as u32 as i32)?;
            if !is_ring(&d) {
                return Err(EOPNOTSUPP);
            }
            let slot = add_registered(c, d.file, start, end)?;
            // The whole update goes back with the slot as its offset, by
            // `copy_to_user`: what fits before a fault is written.
            update[..4].copy_from_slice(&slot.to_le_bytes());
            if c.copy_out(at.0, &update) < update.len() {
                c.inbox.task_work().rings[slot as usize] = None;
                return Err(Errno::EFAULT);
            }
            done += 1;
        }
        Ok(())
    })();
    match failed {
        Err(e) if done == 0 => Err(e),
        _ => Ok(u64::from(done)),
    }
}

/// `IORING_UNREGISTER_RING_FDS`, as Linux's `io_ringfd_unregister`: 1 to 16
/// `struct io_uring_rsrc_update`s (`EINVAL`); nothing for a thread without
/// an io_uring context; each read in turn (`EFAULT`), with no reserved
/// field, no `data` and a slot in the table (`EINVAL`), empties its slot.
/// It gives how many it took, or the first one's error.
fn unregister_ring_fds(c: &Context<'_>, arg: u64, count: u32) -> Result<u64, Errno> {
    if count == 0 || count > RINGFD_REG_MAX {
        return Err(Errno::EINVAL);
    }
    if c.inbox.task_work().context.is_none() {
        return Ok(0);
    }
    let mut done = 0;
    let failed = (|| -> Result<(), Errno> {
        while done < count {
            let mut update = [0u8; 16];
            c.mem
                .read(
                    GuestAddr(arg.wrapping_add(16 * u64::from(done))),
                    &mut update,
                )
                .map_err(|_| Errno::EFAULT)?;
            let offset = u32_at(&update, 0);
            if u32_at(&update, 4) != 0 || u64_at(&update, 8) != 0 || offset >= RINGFD_REG_MAX {
                return Err(Errno::EINVAL);
            }
            c.inbox.task_work().rings[offset as usize] = None;
            done += 1;
        }
        Ok(())
    })();
    match failed {
        Err(e) if done == 0 => Err(e),
        _ => Ok(u64::from(done)),
    }
}

/// Lets go of the thread's registered rings (`io_uring_unreg_ringfd`), as
/// it calls `execve` or exits.
fn unregister_all_rings(inbox: &crate::SignalInbox) {
    let rings = std::mem::take(&mut inbox.task_work().rings);
    drop(rings);
}

/// The ring behind descriptor `fd`: `EBADF` without one (or for `O_PATH`),
/// `EOPNOTSUPP` for another file.
fn ring_of(c: &Context<'_>, fd: u64) -> Result<Arc<dyn FileHandle>, Errno> {
    let d = c.files.descriptor(fd)?;
    if d.file.flags() & 0o10000000 != 0 {
        return Err(Errno::EBADF);
    }
    if !d.file.as_any().is_some_and(|v| v.is::<Ring>()) {
        return Err(EOPNOTSUPP);
    }
    Ok(d.file)
}

#[cfg(test)]
pub(crate) fn hold(file: &Arc<dyn FileHandle>) -> std::sync::MutexGuard<'_, ()> {
    downcast(file).unwrap().submitting()
}

fn downcast(file: &Arc<dyn FileHandle>) -> Result<&Ring, Errno> {
    file.as_any()
        .and_then(|v| v.downcast_ref::<Ring>())
        .ok_or(EOPNOTSUPP)
}

/// `io_uring_setup(entries, params)`.
pub(crate) fn sys_setup(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    match setup(c, a[0] as u32, a[1]) {
        Ok(fd) => ok(u64::from(fd)),
        Err(e) => err(e),
    }
}

fn setup(c: &mut Context<'_>, entries: u32, params: u64) -> Result<u32, Errno> {
    let mut p = [0u8; 120];
    c.mem
        .read(GuestAddr(params), &mut p)
        .map_err(|_| Errno::EFAULT)?;
    if p[28..40].iter().any(|&b| b != 0) {
        return Err(Errno::EINVAL);
    }
    let flags = u32_at(&p, 8);
    if flags & !SETUP_KNOWN != 0 || flags & !SETUP_IMPLEMENTED != 0 {
        return Err(Errno::EINVAL);
    }
    let (sq_entries, cq_entries) = fill_params(flags, entries, u32_at(&p, 4))?;
    // The queue's entries are taken in order, without its array.
    if flags & SETUP_SQ_REWIND != 0 && flags & SETUP_NO_SQARRAY == 0 {
        return Err(Errno::EINVAL);
    }
    // Queues of the kernel's could not be mapped without a descriptor.
    if flags & SETUP_REGISTERED_FD_ONLY != 0 && flags & SETUP_NO_MMAP == 0 {
        return Err(Errno::EINVAL);
    }
    if flags & SETUP_COOP_TASKRUN == 0
        && flags & SETUP_TASKRUN_FLAG != 0
        && flags & SETUP_DEFER_TASKRUN == 0
    {
        return Err(Errno::EINVAL);
    }
    if flags & SETUP_DEFER_TASKRUN != 0 && flags & SETUP_SINGLE_ISSUER == 0 {
        return Err(Errno::EINVAL);
    }
    // A queue of large entries does not also mix sizes
    // (`io_uring_sanitise_params`).
    let both = |a: u32, b: u32| flags & (a | b) == a | b;
    if both(SETUP_CQE32, SETUP_CQE_MIXED) || both(SETUP_SQE128, SETUP_SQE_MIXED) {
        return Err(Errno::EINVAL);
    }
    let layout = Layout::new(flags, sq_entries, cq_entries)?;
    // `io_allocate_scq_urings`. Of the program's memory only
    // `struct io_rings` before the completions is cleared.
    let rings = layout.rings(c, &p)?;
    let sqes = layout.sqes(c, &p)?;
    rings.store(0, &[0; CQES as usize]);
    layout.store_sizes(&rings);
    let queues = layout.queues(rings, sqes);
    let ring = Ring {
        status: Default::default(),
        stat: crate::files::own_anonymous_inode(&c.process.credentials),
        flags,
        queues: std::sync::RwLock::new(Arc::new(queues)),
        mm: c.mem.id(),
        submitter: if flags & (SETUP_SINGLE_ISSUER | SETUP_R_DISABLED) == SETUP_SINGLE_ISSUER {
            c.processes.task_ref(c.tid).into()
        } else {
            std::sync::OnceLock::new()
        },
        disabled: (flags & SETUP_R_DISABLED != 0).into(),
        boottime: false.into(),
        restrictions: Mutex::new(register::of_task(c)),
        inherited: register::of_task(c).restricts_registrations(),
        personalities: Mutex::default(),
        submitting: Mutex::default(),
        state: Mutex::default(),
        live: Arc::default(),
        charged: (!c.process.credentials.capable(CAP_IPC_LOCK)).then(|| {
            (
                Arc::clone(&c.processes.secret_pages),
                c.process.credentials.uid,
            )
        }),
        buffers: Mutex::default(),
        files: Mutex::default(),
        buffer_lists: Mutex::default(),
        param_region: Mutex::default(),
        napi: Mutex::default(),
        local: Mutex::default(),
        cancels: Mutex::default(),
        timeouts: Mutex::default(),
        futexes: Mutex::default(),
        waitids: Mutex::default(),
        // `io_ring_ctx_alloc`: `ilog2(cq_entries) - 5`, from 1 to 8.
        hash_bits: cq_entries.ilog2().saturating_sub(5).clamp(1, 8),
        hub: Arc::clone(&c.files.readiness),
        posted: std::sync::atomic::AtomicU64::new(0),
        eventfd: Mutex::default(),
        id: {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        },
        open: workers::Open::default(),
        workers: Mutex::default(),
    };
    layout.fill_offsets(&mut p);
    put(&mut p, 20, FEATURES);
    // `copy_to_user`: what fits before a fault is written.
    if c.copy_out(params, &p) < p.len() {
        return Err(Errno::EFAULT);
    }
    let file: Arc<dyn FileHandle> = Arc::new(ring);
    c.processes
        .io_uring
        .rings
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(Arc::downgrade(&file));
    // `io_uring_create` gives its thread a context, then a descriptor.
    give_context(c, downcast(&file)?);
    if flags & SETUP_REGISTERED_FD_ONLY != 0 {
        return add_registered(c, file, 0, RINGFD_REG_MAX);
    }
    c.files.install(file, true, c.group.nofile())
}

/// `io_ring_add_registered_file`: puts `file` in the first free slot of the
/// thread's registered rings from `start` to `end` (`EBUSY` for none).
fn add_registered(
    c: &Context<'_>,
    file: Arc<dyn FileHandle>,
    start: u32,
    end: u32,
) -> Result<u32, Errno> {
    let mut task = c.inbox.task_work();
    let slot = (start..end)
        .find(|&slot| task.rings[slot as usize].is_none())
        .ok_or(EBUSY)?;
    task.rings[slot as usize] = Some(file);
    Ok(slot)
}

/// `io_uring_fill_params`: the submission queue's entries, `entries` (1,
/// `EINVAL`) up to `IORING_MAX_ENTRIES` (`EINVAL`, unless
/// `IORING_SETUP_CLAMP` lowers it), to the next power of two; and the
/// completion queue's, twice as many or, with `IORING_SETUP_CQSIZE`,
/// `cq` (1, `EINVAL`) up to `IORING_MAX_CQ_ENTRIES` (likewise) to the next
/// power of two, which may not be fewer (`EINVAL`).
fn fill_params(flags: u32, entries: u32, cq: u32) -> Result<(u32, u32), Errno> {
    if entries == 0 {
        return Err(Errno::EINVAL);
    }
    let entries = if entries > MAX_ENTRIES {
        if flags & SETUP_CLAMP == 0 {
            return Err(Errno::EINVAL);
        }
        MAX_ENTRIES
    } else {
        entries
    };
    let sq_entries = entries.next_power_of_two();
    let cq_entries = if flags & SETUP_CQSIZE != 0 {
        let mut cq = cq;
        if cq == 0 {
            return Err(Errno::EINVAL);
        }
        if cq > MAX_CQ_ENTRIES {
            if flags & SETUP_CLAMP == 0 {
                return Err(Errno::EINVAL);
            }
            cq = MAX_CQ_ENTRIES;
        }
        let cq = cq.next_power_of_two();
        if cq < sq_entries {
            return Err(Errno::EINVAL);
        }
        cq
    } else {
        2 * sq_entries
    };
    Ok((sq_entries, cq_entries))
}

/// Where `struct io_uring_params` has the `user_addr` of its
/// `struct io_sqring_offsets` and of its `struct io_cqring_offsets`.
const SQ_USER_ADDR: usize = 72;
const CQ_USER_ADDR: usize = 112;

/// Where a ring's queues are (`rings_size`), of its flags.
struct Layout {
    flags: u32,
    sq_entries: u32,
    cq_entries: u32,
    sq_array: Option<u64>,
    rings_len: u64,
    sqes_len: u64,
}

impl Layout {
    fn new(flags: u32, sq_entries: u32, cq_entries: u32) -> Result<Self, Errno> {
        // A mixed queue has room for a large entry's two.
        if flags & SETUP_CQE_MIXED != 0 && cq_entries < 2
            || flags & SETUP_SQE_MIXED != 0 && sq_entries < 2
        {
            return Err(Errno::EOVERFLOW);
        }
        // The completion queue entries end on a cache line, and the
        // submission queue's array follows them. With 32-byte entries,
        // Linux doubles the size of the whole `struct io_rings`, its head
        // too.
        let cqes_end = ((CQES + u64::from(cq_entries) * CQE_BYTES)
            * (cqe_bytes(flags) / CQE_BYTES))
            .next_multiple_of(64);
        let sq_array = (flags & SETUP_NO_SQARRAY == 0).then_some(cqes_end);
        Ok(Self {
            flags,
            sq_entries,
            cq_entries,
            sq_array,
            rings_len: cqes_end + sq_array.map_or(0, |_| 4 * u64::from(sq_entries)),
            sqes_len: u64::from(sq_entries) * sqe_bytes(flags),
        })
    }

    /// The memory of `struct io_rings` and the submission queue's array,
    /// with `IORING_SETUP_NO_MMAP` the program's at the `user_addr` of the
    /// parameters' `struct io_cqring_offsets`.
    fn rings(&self, c: &Context<'_>, p: &[u8; 120]) -> Result<RingMemory, Errno> {
        self.memory(c, self.rings_len, u64_at(p, CQ_USER_ADDR))
    }

    /// The memory of the submission queue entries, with
    /// `IORING_SETUP_NO_MMAP` the program's at the `user_addr` of the
    /// parameters' `struct io_sqring_offsets`.
    fn sqes(&self, c: &Context<'_>, p: &[u8; 120]) -> Result<RingMemory, Errno> {
        self.memory(c, self.sqes_len, u64_at(p, SQ_USER_ADDR))
    }

    /// `io_create_region` for a queue of `len` bytes: the kernel's zeroed
    /// pages, or the program's at `user_addr`, which must be given
    /// (`EFAULT`) and a whole page's (`EINVAL`), end below 2⁶⁴
    /// (`EOVERFLOW`), and can be pinned for writing (`EFAULT`).
    fn memory(&self, c: &Context<'_>, len: u64, user_addr: u64) -> Result<RingMemory, Errno> {
        let size = len.next_multiple_of(4096);
        if self.flags & SETUP_NO_MMAP == 0 {
            return Ok(RingMemory::Kernel(ring_pages(c, size)?, size));
        }
        if user_addr == 0 {
            return Err(Errno::EFAULT);
        }
        if !user_addr.is_multiple_of(4096) {
            return Err(Errno::EINVAL);
        }
        if user_addr.checked_add(size).is_none() {
            return Err(EOVERFLOW);
        }
        Ok(RingMemory::User(
            c.mem.pin(GuestAddr(user_addr), size as usize)?,
        ))
    }

    /// Writes the queues' sizes in `struct io_rings`.
    fn store_sizes(&self, rings: &RingMemory) {
        rings.store_u32(SQ_RING_MASK, self.sq_entries - 1);
        rings.store_u32(CQ_RING_MASK, self.cq_entries - 1);
        rings.store_u32(SQ_RING_ENTRIES, self.sq_entries);
        rings.store_u32(CQ_RING_ENTRIES, self.cq_entries);
    }

    /// The queues in `rings` and `sqes`.
    fn queues(&self, rings: RingMemory, sqes: RingMemory) -> Queues {
        Queues {
            sq_entries: self.sq_entries,
            cq_entries: self.cq_entries,
            rings,
            sq_array: self.sq_array,
            sqes,
        }
    }

    /// Writes the sizes and the offsets into `struct io_uring_params`, as
    /// `io_prepare_config` gives them: the offsets of
    /// `struct io_sqring_offsets` from byte 40, the array's only with one,
    /// and of `struct io_cqring_offsets` from byte 80. Their `user_addr`s
    /// stay only with `IORING_SETUP_NO_MMAP`.
    fn fill_offsets(&self, p: &mut [u8; 120]) {
        put(p, 0, self.sq_entries);
        put(p, 4, self.cq_entries);
        let sq_off = [
            SQ_HEAD,
            SQ_TAIL,
            SQ_RING_MASK,
            SQ_RING_ENTRIES,
            SQ_FLAGS,
            SQ_DROPPED,
        ];
        for (i, off) in sq_off.iter().enumerate() {
            put(p, 40 + 4 * i, *off as u32);
        }
        if let Some(array) = self.sq_array {
            put(p, 64, array as u32);
        }
        put(p, 68, 0);
        let cq_off = [
            CQ_HEAD,
            CQ_TAIL,
            CQ_RING_MASK,
            CQ_RING_ENTRIES,
            CQ_OVERFLOW,
            CQES,
            CQ_FLAGS,
        ];
        for (i, off) in cq_off.iter().enumerate() {
            put(p, 80 + 4 * i, *off as u32);
        }
        put(p, 108, 0);
        if self.flags & SETUP_NO_MMAP == 0 {
            p[SQ_USER_ADDR..SQ_USER_ADDR + 8].fill(0);
            p[CQ_USER_ADDR..CQ_USER_ADDR + 8].fill(0);
        }
    }
}

/// Writes `value` at byte `at` of `p`.
fn put(p: &mut [u8], at: usize, value: u32) {
    p[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// Zeroed pages the kernel gives for `len` bytes, which a mapping of the
/// ring's descriptor shares; a page past them raises `SIGBUS`.
fn ring_pages(c: &Context<'_>, len: u64) -> Result<SharedPages, Errno> {
    let size = len.next_multiple_of(4096);
    let pages = SharedPages::new().with_source(Arc::new(RingPages {
        size,
        inode: None,
        _open: None,
    }));
    let meter = c.mem.memory_meter();
    for key in (0..size).step_by(4096) {
        pages.fill(key, &[], meter.as_ref())?;
    }
    Ok(pages)
}

/// `io_uring_enter(fd, to_submit, min_complete, flags, argp, argsz)`: the
/// submission, then the wait for completions with `IORING_ENTER_GETEVENTS`,
/// which a submission that took fewer entries than asked skips. It gives
/// how many entries it took, or the wait's result if it took none.
pub(crate) fn sys_enter(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    match enter(c, a) {
        Ok(n) => ok(n),
        Err(e) => err(e),
    }
}

fn enter(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let (to_submit, min_complete, flags) = (a[1] as u32, a[2] as u32, a[3] as u32);
    if flags & !ENTER_KNOWN != 0 {
        return Err(Errno::EINVAL);
    }
    let file = ring_file(c, a[0], flags & ENTER_REGISTERED_RING != 0)?;
    let ring = downcast(&file)?;
    if ring.disabled() {
        return Err(register::EBADFD);
    }
    let mut submitted = 0;
    if to_submit != 0 {
        // `__io_uring_add_tctx_node_from_submit`: the submitter, then the
        // context, though no entry may be there to take.
        if ring.others(c.processes.task_ref(c.tid)) {
            return Err(EEXIST);
        }
        give_context(c, ring);
        {
            let _submitting = ring.submitting();
            ring.flush(&mut ring.state());
            submitted = submit(c, &file, ring, to_submit);
        }
        if submitted != to_submit {
            return Ok(u64::from(submitted));
        }
        // `io_run_local_work_locked`, before the wait.
        if flags & ENTER_GETEVENTS != 0
            && ring.flags & SETUP_DEFER_TASKRUN != 0
            && local_pending(ring)
            && !crate::events::out_of_memory(c)
        {
            run_local(
                c,
                &file,
                ring,
                at_least(min_complete),
                LOCAL_TW_DEFAULT_MAX.max(at_least(min_complete)),
            );
        }
    }
    if flags & ENTER_GETEVENTS != 0 {
        let waited = wait(
            c,
            &file,
            ring,
            (min_complete as i32).min(ring.queues().cq_entries as i32) as u32,
            flags,
            a[4],
            a[5],
        );
        if submitted == 0 {
            return waited.map(|()| 0);
        }
    }
    Ok(u64::from(submitted))
}

/// The completions `min_complete` asks for, an `int` of which a negative one
/// asks for none.
fn at_least(min_complete: u32) -> u32 {
    (min_complete as i32).max(0) as u32
}

/// Linux's `struct ext_arg`: what a wait for completions is given
/// (`io_get_ext_arg`).
struct WaitArg {
    sigmask: u64,
    sigsz: u64,
    /// The least time to wait for all the completions, in nanoseconds
    /// (`min_wait_usec`).
    min_time: u64,
    /// The timeout, a `ktime_t`.
    timeout: Option<i64>,
}

fn wait_arg(
    c: &Context<'_>,
    ring: &Ring,
    flags: u32,
    argp: u64,
    argsz: u64,
) -> Result<WaitArg, Errno> {
    if flags & ENTER_EXT_ARG == 0 {
        return Ok(WaitArg {
            sigmask: argp,
            sigsz: argsz,
            min_time: 0,
            timeout: None,
        });
    }
    // The argument is the offset of a `struct io_uring_reg_wait` in the
    // ring's wait region.
    if flags & ENTER_EXT_ARG_REG != 0 {
        if argsz != region::REG_WAIT_SIZE {
            return Err(Errno::EINVAL);
        }
        let (sigmask, sigsz, min_time, timeout) = region::wait_arg(ring, argp)?;
        return Ok(WaitArg {
            sigmask,
            sigsz,
            min_time,
            timeout,
        });
    }
    // struct io_uring_getevents_arg.
    if argsz != 24 {
        return Err(Errno::EINVAL);
    }
    let mut arg = [0; 24];
    c.mem
        .read(GuestAddr(argp), &mut arg)
        .map_err(|_| Errno::EFAULT)?;
    let ts = u64_at(&arg, 16);
    let timeout = if ts == 0 {
        None
    } else {
        let mut timespec = [0; 16];
        c.mem
            .read(GuestAddr(ts), &mut timespec)
            .map_err(|_| Errno::EFAULT)?;
        let (sec, nsec) = (u64_at(&timespec, 0) as i64, u64_at(&timespec, 8) as i64);
        // `timespec64_to_ktime`.
        Some(sec.saturating_mul(1_000_000_000).saturating_add(nsec))
    };
    Ok(WaitArg {
        sigmask: u64_at(&arg, 0),
        sigsz: u64::from(u32_at(&arg, 8)),
        min_time: u64::from(u32_at(&arg, 12)) * 1000,
        timeout,
    })
}

/// Linux's `io_cqring_wait`: it runs the ring's own task work and the
/// thread's, then is done once the program has `min` completions to
/// consume, else it waits, with the signal mask it was given, for a signal
/// (`EINTR`) or the timeout (`ETIME`), running task work that comes. An
/// `IORING_OP_TIMEOUT` done as it waits ends it too, and once the
/// `min_wait_usec` passed, so does any completion. Completions in the
/// queue by then make it succeed whatever ended the wait.
fn wait(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    ring: &Ring,
    min: u32,
    flags: u32,
    argp: u64,
    argsz: u64,
) -> Result<(), Errno> {
    // A request the memory limit had no room for ends its process, which
    // runs no other and waits for none.
    if crate::events::out_of_memory(c) {
        return Err(Errno(4)); // EINTR
    }
    let arg = wait_arg(c, ring, flags, argp, argsz)?;
    if ring.flags & SETUP_DEFER_TASKRUN != 0 && ring.others(c.processes.task_ref(c.tid)) {
        return Err(EEXIST);
    }
    if local_pending(ring) {
        let min = at_least(min);
        run_local(c, file, ring, min, LOCAL_TW_DEFAULT_MAX.max(min));
    }
    if task_work_due(c.inbox) {
        run_task_work(c);
    }
    {
        let mut state = ring.state();
        ring.flush(&mut state);
    }
    if ring.completions() >= min {
        return Ok(());
    }
    // So may one of those that ran just now.
    if crate::events::out_of_memory(c) {
        return Err(Errno(4));
    }
    let first = ring.load_u32(CQ_TAIL);
    // The queue's tail it waits for, and how much task work of the ring's
    // own it runs at a time meanwhile, as many completions as it lacks.
    let mut target = ring.load_u32(CQ_HEAD).wrapping_add(min);
    let mut wanted = target.wrapping_sub(first);
    let timeouts = timeout::done(ring);
    // The times are on the ring's clock (`io_get_time`), which a boot-time
    // ring's suspension of the host moves on, so that a wait it overlaps
    // ends as the host resumes.
    let clock = if ring.boottime.load(std::sync::atomic::Ordering::Relaxed) {
        paludarium_host::ClockId::Boottime
    } else {
        paludarium_host::ClockId::Monotonic
    };
    let start = c.host.clock(clock)? as i64;
    // `KTIME_MAX` is no timeout.
    let deadline = arg
        .timeout
        .map(|time| {
            if flags & ENTER_ABS_TIMER == 0 {
                time.wrapping_add(start)
            } else if time < 0 {
                time
            } else {
                // An absolute time is on the ring's clock as the caller's
                // time namespace reads it, as in Linux master.
                let id = if clock == paludarium_host::ClockId::Boottime {
                    7
                } else {
                    1
                };
                let offsets = crate::syscalls::time_offsets(c);
                crate::namespaces::host_time(offsets, id, time as u64) as i64
            }
        })
        .filter(|end| *end != i64::MAX);
    let mut least = (arg.min_time != 0).then(|| start.saturating_add(arg.min_time as i64));
    let old_mask = c.process.signal_mask;
    if arg.sigmask != 0 {
        if arg.sigsz != 8 {
            return Err(Errno::EINVAL);
        }
        c.process.signal_mask = c
            .mem
            .read_u64(GuestAddr(arg.sigmask))
            .map_err(|_| Errno::EFAULT)?
            & !((1 << 8) | (1 << 18));
        crate::userfaultfd::mask_changed(c.process.signal_mask);
        // Sends from now see the mask (`set_current_blocked`).
        c.group.settle_mask(c.process);
        c.process.wait_own_mask = Some((c.process.signal_mask, old_mask));
    }
    // Whether it is to sleep anew, rather than sleeps on.
    let mut fresh = true;
    let mut ran = false;
    let result = loop {
        // Or one that ran as it waited.
        if crate::events::out_of_memory(c) {
            break Err(Errno(4));
        }
        let ticket = c.files.readiness.token.value();
        crate::signalfd::waiting(c);
        if run_waiting(c, file, ring, wanted) {
            (fresh, ran) = (true, true);
            // It woke for that work, and sleeps again.
            paludarium_host::switches::over();
            wanted = target.wrapping_sub(ring.load_u32(CQ_TAIL));
            continue;
        }
        // `io_should_wake`. A timeout of another thread's counts once that
        // thread posts its completion, which is what wakes Linux's wait.
        let tail = ring.load_u32(CQ_TAIL);
        if tail.wrapping_sub(target) as i32 >= 0
            || (timeout::done(ring) != timeouts && (ran || tail != first))
        {
            break Ok(());
        }
        let (now, mono) = match (
            c.host.clock(clock),
            c.host.clock(paludarium_host::ClockId::Monotonic),
        ) {
            (Ok(now), Ok(mono)) => (now as i64, mono as i64),
            (Err(e), _) | (_, Err(e)) => break Err(e),
        };
        // Linux master looks at the timeout before it arms the timer of
        // either time, which then is the only one there is.
        if (fresh || least.is_none()) && deadline.is_some_and(|end| now >= end) {
            break Err(ETIME);
        }
        if least.is_some_and(|least| now >= least) {
            // `io_cqring_min_timer_wakeup`, which compares the time itself
            // with the timeout's end.
            if deadline.is_none_or(|end| arg.min_time as i64 >= end)
                || tail != first
                || ring.completions() != 0
            {
                break Err(ETIME);
            }
            least = None;
            target = first.wrapping_add(1);
            continue;
        }
        // Task work that comes as it waits runs here, and ends no wait
        // (`io_cqring_wait_schedule` checks `task_sigpending`). The wait
        // runs on the monotonic clock and looks again within 10 ms.
        let end = least
            .or(deadline)
            .map(|end| end.saturating_sub(now).saturating_add(mono).max(0) as u64);
        if let Err(e) = crate::events::wait_for(c, ticket, end, false) {
            break Err(e);
        }
        fresh = false;
    };
    // Whatever else ends it, it runs the work that came.
    if !crate::events::out_of_memory(c) {
        run_waiting(c, file, ring, wanted);
    }
    if arg.sigmask != 0
        && result == Err(Errno(4))
        && crate::signals::next_pending(c.process, true).is_some()
    {
        // The handler's frame saves the mask from before the call, as
        // Linux's `restore_saved_sigmask_unless` keeps the one given.
        c.process.wait_restore_mask = Some(old_mask);
    } else {
        c.process.signal_mask = old_mask;
        crate::userfaultfd::mask_changed(c.process.signal_mask);
    }
    if ring.completions() != 0 {
        return Ok(());
    }
    result
}

/// Runs the ring's own task work, `wanted` of it at a time, and the
/// thread's, if there is any, and moves completions without room to the
/// queue.
fn run_waiting(c: &mut Context<'_>, file: &Arc<dyn FileHandle>, ring: &Ring, wanted: u32) -> bool {
    let (local, task) = (local_pending(ring), task_work_due(c.inbox));
    if local {
        run_local(c, file, ring, wanted, wanted);
    }
    if task {
        run_task_work(c);
    }
    ring.flush(&mut ring.state());
    local || task
}

/// `io_uring_register(fd, opcode, arg, nr_args)`: only
/// `IORING_REGISTER_PROBE`, the buffers' and the files' registrations, the
/// files' tagged registrations, updates and allocation range, the rings of
/// buffers' registrations and status, `IORING_REGISTER_SYNC_CANCEL`, the
/// ring descriptors' registrations, the personalities, the restrictions
/// and BPF filters, `IORING_REGISTER_ENABLE_RINGS`, the io-wq's CPU mask and limits,
/// `IORING_REGISTER_CLOCK`, `IORING_REGISTER_CLONE_BUFFERS`,
/// `IORING_REGISTER_RESIZE_RINGS`, `IORING_REGISTER_MEM_REGION`,
/// `IORING_REGISTER_QUERY` and the busy-poll settings
/// (`IORING_REGISTER_NAPI` and `IORING_UNREGISTER_NAPI`), and without a
/// ring `IORING_REGISTER_SEND_MSG_RING`; every other operation gives
/// `EINVAL`.
pub(crate) fn sys_register(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    match register(c, a) {
        Ok(n) => ok(n),
        Err(e) => err(e),
    }
}

fn register(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let opcode = a[1] & 0xffff_ffff;
    let registered = opcode & REGISTER_USE_REGISTERED_RING != 0;
    let opcode = opcode & !REGISTER_USE_REGISTERED_RING;
    if opcode >= REGISTER_LAST {
        return Err(Errno::EINVAL);
    }
    // Descriptor -1 names no ring (`io_uring_register_blind`).
    if a[0] as u32 == u32::MAX {
        register::task_allows(c, opcode)?;
        return match opcode {
            register::REGISTER_RESTRICTIONS => {
                register::register_task_restrictions(c, a[2], a[3] as u32)
            }
            bpf_filter::REGISTER_BPF_FILTER => register::register_task_filter(c, a[2], a[3] as u32),
            REGISTER_SEND_MSG_RING => msg_ring::register_send(c, a[2], a[3] as u32),
            query::REGISTER_QUERY => query::query(c, a[2], a[3] as u32),
            _ => Err(Errno::EINVAL),
        };
    }
    let file = ring_file(c, a[0], registered)?;
    let ring = downcast(&file)?;
    if ring.others(c.processes.task_ref(c.tid)) {
        return Err(EEXIST);
    }
    if !ring.allows_registration(opcode) {
        return Err(Errno::EACCES);
    }
    let done = run_registration(c, ring, opcode, a);
    // A tag it posted counts for the timeouts (`io_post_aux_cqe`).
    timeout::flush(&c.processes.io_uring, &file, ring, Some(c.inbox));
    done
}

fn run_registration(
    c: &mut Context<'_>,
    ring: &Ring,
    opcode: u64,
    a: [u64; 6],
) -> Result<u64, Errno> {
    match opcode {
        // `__io_uring_register`: no argument, or more than 256 entries.
        REGISTER_PROBE if a[2] == 0 || a[3] as u32 > 256 => Err(Errno::EINVAL),
        REGISTER_PROBE => probe(c, a),
        register::REGISTER_PERSONALITY | register::REGISTER_ENABLE_RINGS
            if a[2] != 0 || a[3] as u32 != 0 =>
        {
            Err(Errno::EINVAL)
        }
        register::REGISTER_PERSONALITY => register::register_personality(c, ring),
        register::UNREGISTER_PERSONALITY if a[2] != 0 => Err(Errno::EINVAL),
        register::UNREGISTER_PERSONALITY => register::unregister_personality(ring, a[3] as u32),
        register::REGISTER_ENABLE_RINGS => register::enable_rings(c, ring),
        register::REGISTER_RESTRICTIONS => {
            register::register_restrictions(c, ring, a[2], a[3] as u32)
        }
        bpf_filter::REGISTER_BPF_FILTER if a[3] as u32 != 1 => Err(Errno::EINVAL),
        bpf_filter::REGISTER_BPF_FILTER => register::register_filter(c, ring, a[2]),
        REGISTER_BUFFERS if a[2] == 0 => Err(Errno::EFAULT),
        REGISTER_BUFFERS => register_buffers(c, ring, a[2], a[3] as u32, 0),
        REGISTER_BUFFERS2 => register_buffers2(c, ring, a[2], a[3] as u32),
        REGISTER_BUFFERS_UPDATE => register_buffers_update(c, ring, a[2], a[3] as u32),
        UNREGISTER_BUFFERS if a[2] != 0 || a[3] as u32 != 0 => Err(Errno::EINVAL),
        UNREGISTER_BUFFERS => {
            let gone = ring
                .buffers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .ok_or(ENXIO)?;
            // `io_rsrc_data_free` lets go of the last slot first.
            ring.put_nodes(gone.slots.into_iter().rev().flatten());
            Ok(0)
        }
        REGISTER_FILES if a[2] == 0 => Err(Errno::EFAULT),
        REGISTER_FILES => register_files(c, ring, a[2], a[3] as u32, 0),
        REGISTER_FILES2 => register_files2(c, ring, a[2], a[3] as u32),
        UNREGISTER_FILES if a[2] != 0 || a[3] as u32 != 0 => Err(Errno::EINVAL),
        UNREGISTER_FILES => {
            let gone = ring
                .files
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .ok_or(ENXIO)?;
            // `io_rsrc_data_free` lets go of the last slot first.
            ring.put_nodes(gone.slots.into_values().rev());
            Ok(0)
        }
        REGISTER_FILES_UPDATE => register_files_update(c, ring, a[2], a[3] as u32),
        REGISTER_FILES_UPDATE2 => register_files_update2(c, ring, a[2], a[3] as u32),
        REGISTER_FILE_ALLOC_RANGE if a[2] == 0 || a[3] as u32 != 0 => Err(Errno::EINVAL),
        REGISTER_FILE_ALLOC_RANGE => file_alloc_range(c, ring, a[2]),
        REGISTER_PBUF_RING | UNREGISTER_PBUF_RING | REGISTER_PBUF_STATUS
            if a[2] == 0 || a[3] as u32 != 1 =>
        {
            Err(Errno::EINVAL)
        }
        REGISTER_PBUF_RING => register_pbuf_ring(c, ring, a[2]),
        UNREGISTER_PBUF_RING => unregister_pbuf_ring(c, ring, a[2]),
        REGISTER_PBUF_STATUS => pbuf_status(c, ring, a[2]),
        REGISTER_SYNC_CANCEL if a[2] == 0 || a[3] as u32 != 1 => Err(Errno::EINVAL),
        REGISTER_SYNC_CANCEL => sync_cancel(c, ring, a[2]),
        REGISTER_RING_FDS => register_ring_fds(c, ring, a[2], a[3] as u32),
        clone::REGISTER_CLONE_BUFFERS
        | resize::REGISTER_RESIZE_RINGS
        | region::REGISTER_MEM_REGION
            if a[2] == 0 || a[3] as u32 != 1 =>
        {
            Err(Errno::EINVAL)
        }
        clone::REGISTER_CLONE_BUFFERS => clone::clone_buffers(c, ring, a[2]),
        resize::REGISTER_RESIZE_RINGS => resize::resize_rings(c, ring, a[2]),
        region::REGISTER_MEM_REGION => region::register_mem_region(c, ring, a[2]),
        query::REGISTER_QUERY => query::query(c, a[2], a[3] as u32),
        napi::REGISTER_NAPI if a[2] == 0 || a[3] as u32 != 1 => Err(Errno::EINVAL),
        napi::REGISTER_NAPI => napi::register(c, ring, a[2]),
        napi::UNREGISTER_NAPI if a[3] as u32 != 1 => Err(Errno::EINVAL),
        napi::UNREGISTER_NAPI => napi::unregister(c, ring, a[2]),
        workers::REGISTER_IOWQ_AFF if a[2] == 0 || a[3] as u32 == 0 => Err(Errno::EINVAL),
        workers::REGISTER_IOWQ_AFF => workers::register_affinity(c, a[2], a[3] as u32),
        workers::UNREGISTER_IOWQ_AFF if a[2] != 0 || a[3] as u32 != 0 => Err(Errno::EINVAL),
        workers::UNREGISTER_IOWQ_AFF => workers::unregister_affinity(c),
        workers::REGISTER_IOWQ_MAX_WORKERS if a[2] == 0 || a[3] as u32 != 2 => Err(Errno::EINVAL),
        workers::REGISTER_IOWQ_MAX_WORKERS => workers::register_max_workers(c, ring, a[2]),
        workers::REGISTER_CLOCK if a[2] == 0 || a[3] as u32 != 0 => Err(Errno::EINVAL),
        workers::REGISTER_CLOCK => workers::register_clock(c, ring, a[2]),
        REGISTER_EVENTFD | REGISTER_EVENTFD_ASYNC if a[3] as u32 != 1 => Err(Errno::EINVAL),
        REGISTER_EVENTFD => register_eventfd(c, ring, a[2], false),
        REGISTER_EVENTFD_ASYNC => register_eventfd(c, ring, a[2], true),
        UNREGISTER_EVENTFD if a[2] != 0 || a[3] as u32 != 0 => Err(Errno::EINVAL),
        UNREGISTER_EVENTFD => ring
            .eventfd
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .map(|_| 0)
            .ok_or(ENXIO),
        UNREGISTER_RING_FDS => unregister_ring_fds(c, a[2], a[3] as u32),
        _ => Err(Errno::EINVAL),
    }
}

/// `IORING_REGISTER_EVENTFD` and `_ASYNC` (`io_eventfd_register`): none
/// registered yet (`EBUSY`), then the descriptor at `arg` (`EFAULT`), which
/// `fdget` finds (`EBADF`) and is an eventfd (`EINVAL`). It is told of the
/// completions posted from then on.
fn register_eventfd(
    c: &Context<'_>,
    ring: &Ring,
    arg: u64,
    asynchronous: bool,
) -> Result<u64, Errno> {
    // The state first, as a completion takes them.
    let state = ring.state();
    let mut eventfd = ring.eventfd.lock().unwrap_or_else(PoisonError::into_inner);
    if eventfd.is_some() {
        return Err(EBUSY);
    }
    let d = fget(c, read_fd(c, arg)?)?;
    if d.file
        .as_any()
        .and_then(|v| v.downcast_ref::<crate::events::EventCounter>())
        .is_none()
    {
        return Err(Errno::EINVAL);
    }
    *eventfd = Some(RingEventfd {
        counter: d.file,
        asynchronous,
        last_tail: state.cq_tail,
    });
    Ok(0)
}

/// Reads the descriptor number at `addr` (`EFAULT`).
fn read_fd(c: &Context<'_>, addr: u64) -> Result<i32, Errno> {
    let mut fd = [0; 4];
    c.mem
        .read(GuestAddr(addr), &mut fd)
        .map_err(|_| Errno::EFAULT)?;
    Ok(i32::from_le_bytes(fd))
}

/// `IORING_REGISTER_FILES`, as Linux's `io_sqe_files_register` once the
/// dispatcher found an argument (`EFAULT` for none, before all else): none
/// registered yet (`EBUSY`), 1 (`EINVAL`) to `IORING_MAX_FIXED_FILES` and
/// RLIMIT_NOFILE of them (`EMFILE`), then each tag at `tags` if there are
/// tags and each descriptor at `arg` in turn (`EFAULT`): -1, or every one
/// with no `arg`, leaves its slot empty, which a tag may not have
/// (`EINVAL`), and one `fget` does not find, or a ring, is `EBADF`. A
/// failure registers none of them, and posts no tag. The table is the
/// allocation range of `IORING_FILE_INDEX_ALLOC`.
fn register_files(
    c: &mut Context<'_>,
    ring: &Ring,
    arg: u64,
    count: u32,
    tags: u64,
) -> Result<u64, Errno> {
    let mut registered = ring.files.lock().unwrap_or_else(PoisonError::into_inner);
    if registered.is_some() {
        return Err(EBUSY);
    }
    if count == 0 {
        return Err(Errno::EINVAL);
    }
    if count > MAX_FIXED_FILES || u64::from(count) > c.processes.soft_limit(c.process.pid, 7) {
        return Err(Errno::EMFILE);
    }
    let mut files = Files {
        count,
        slots: std::collections::BTreeMap::new(),
        alloc: (0, count),
        hint: 0,
    };
    for index in 0..count {
        let tag = read_tag(c, tags, index)?;
        let fd = if arg == 0 {
            -1
        } else {
            read_fd(c, arg.wrapping_add(4 * u64::from(index)))?
        };
        if fd == -1 {
            if tag != 0 {
                return Err(Errno::EINVAL);
            }
            continue;
        }
        let d = fget(c, fd)?;
        if is_ring(&d) {
            return Err(Errno::EBADF);
        }
        files.slots.insert(
            index,
            Arc::new(Node {
                held: Held::File(d),
                tag,
            }),
        );
    }
    *registered = Some(files);
    Ok(0)
}

/// The tag at index `index` of `tags` (`EFAULT`), or 0 with no tags.
fn read_tag(c: &Context<'_>, tags: u64, index: u32) -> Result<u64, Errno> {
    if tags == 0 {
        return Ok(0);
    }
    let mut tag = [0; 8];
    c.mem
        .read(GuestAddr(tags.wrapping_add(8 * u64::from(index))), &mut tag)
        .map_err(|_| Errno::EFAULT)?;
    Ok(u64::from_le_bytes(tag))
}

/// `IORING_REGISTER_FILES2`, as Linux's `io_register_rsrc`: `size` is
/// that of a `struct io_uring_rsrc_register` (`EINVAL`), which is read
/// (`EFAULT`) and must have a count, no reserved field and no flag but
/// `IORING_RSRC_REGISTER_SPARSE`, which takes no descriptors (`EINVAL`);
/// then as [`register_files`] with its tags.
fn register_files2(c: &mut Context<'_>, ring: &Ring, arg: u64, size: u32) -> Result<u64, Errno> {
    if size != 32 {
        return Err(Errno::EINVAL);
    }
    let mut rr = [0; 32];
    c.mem
        .read(GuestAddr(arg), &mut rr)
        .map_err(|_| Errno::EFAULT)?;
    let (count, flags, data) = (u32_at(&rr, 0), u32_at(&rr, 4), u64_at(&rr, 16));
    if count == 0
        || u64_at(&rr, 8) != 0
        || flags & !RSRC_REGISTER_SPARSE != 0
        || flags & RSRC_REGISTER_SPARSE != 0 && data != 0
    {
        return Err(Errno::EINVAL);
    }
    register_files(c, ring, data, count, u64_at(&rr, 24))
}

/// `IORING_REGISTER_FILES_UPDATE2`, as `io_register_rsrc_update`: `size`
/// is that of a `struct io_uring_rsrc_update2` (`EINVAL`), which is read
/// (`EFAULT`) and must have a count and no reserved field (`EINVAL`); then
/// as [`update_files`] with its tags.
fn register_files_update2(
    c: &mut Context<'_>,
    ring: &Ring,
    arg: u64,
    size: u32,
) -> Result<u64, Errno> {
    if size != 32 {
        return Err(Errno::EINVAL);
    }
    let mut up = [0; 32];
    c.mem
        .read(GuestAddr(arg), &mut up)
        .map_err(|_| Errno::EFAULT)?;
    let count = u32_at(&up, 24);
    if count == 0 || u32_at(&up, 4) != 0 || u32_at(&up, 28) != 0 {
        return Err(Errno::EINVAL);
    }
    update_files(
        c,
        ring,
        u32_at(&up, 0),
        u64_at(&up, 8),
        count,
        u64_at(&up, 16),
    )
}

/// `IORING_REGISTER_FILES_UPDATE`, as `io_register_files_update`: `count`
/// slots (`EINVAL` for none) from a `struct io_uring_rsrc_update`
/// (`EFAULT`) whose reserved field is 0 (`EINVAL`).
fn register_files_update(
    c: &mut Context<'_>,
    ring: &Ring,
    arg: u64,
    count: u32,
) -> Result<u64, Errno> {
    if count == 0 {
        return Err(Errno::EINVAL);
    }
    let mut update = [0; 16];
    c.mem
        .read(GuestAddr(arg), &mut update)
        .map_err(|_| Errno::EFAULT)?;
    if u32_at(&update, 4) != 0 {
        return Err(Errno::EINVAL);
    }
    update_files(c, ring, u32_at(&update, 0), u64_at(&update, 8), count, 0)
}

/// Linux's `__io_sqe_files_update`, after `__io_register_rsrc_update`:
/// slots `offset` on must not wrap (`EOVERFLOW`), files must be registered
/// (`ENXIO`) and the slots within them (`EINVAL`). Each tag at `tags` if
/// there are tags and each descriptor at `fds` in turn (`EFAULT`) then
/// empties its slot and puts its file there with the tag, but
/// `IORING_REGISTER_FILES_SKIP` leaves the slot be and -1 leaves it empty,
/// which a tag may not go with (`EINVAL`); one `fget` does not find, or a
/// ring, is `EBADF` and leaves the slot's file there. The files the slots
/// let go of post their tags ([`Ring::put_nodes`]). It gives how many it
/// went through, or the error if none.
fn update_files(
    c: &mut Context<'_>,
    ring: &Ring,
    offset: u32,
    fds: u64,
    count: u32,
    tags: u64,
) -> Result<u64, Errno> {
    let end = offset.checked_add(count).ok_or(EOVERFLOW)?;
    let mut gone = Vec::new();
    let mut registered = ring.files.lock().unwrap_or_else(PoisonError::into_inner);
    let files = registered.as_mut().ok_or(ENXIO)?;
    if end > files.count {
        return Err(Errno::EINVAL);
    }
    let mut done = 0;
    let mut error = Errno::EINVAL;
    while done < count {
        let read = read_tag(c, tags, done)
            .and_then(|tag| Ok((tag, read_fd(c, fds.wrapping_add(4 * u64::from(done)))?)));
        let (tag, fd) = match read {
            Ok((tag, fd)) if tag != 0 && (fd == FILES_SKIP || fd == -1) => {
                error = Errno::EINVAL;
                break;
            }
            Ok(read) => read,
            Err(e) => {
                error = e;
                break;
            }
        };
        if fd != FILES_SKIP {
            let slot = offset + done;
            let file = match (fd != -1).then(|| fget(c, fd)).transpose() {
                Ok(Some(d)) if is_ring(&d) => {
                    error = Errno::EBADF;
                    break;
                }
                Ok(file) => file,
                Err(e) => {
                    error = e;
                    break;
                }
            };
            gone.extend(files.clear(slot));
            if let Some(file) = file {
                files.set(slot, file, tag);
            }
        }
        done += 1;
    }
    drop(registered);
    ring.put_nodes(gone);
    if done > 0 {
        Ok(u64::from(done))
    } else {
        Err(error)
    }
}

/// `IORING_OP_FILES_UPDATE` with `IORING_FILE_INDEX_ALLOC`, as
/// `io_files_update_with_index_alloc`: files must be registered (`ENXIO`);
/// each descriptor at `fds` in turn (`EFAULT`) that `fget` finds (`EBADF`)
/// goes in a free slot ([`Files::free`], `ENFILE`) unless it is a ring
/// (`EBADF`), and the slot's index is written over it (`EFAULT`, which
/// empties the slot again). It gives how many went in, or the error if
/// none.
fn update_files_anywhere(
    c: &mut Context<'_>,
    ring: &Ring,
    fds: u64,
    count: u32,
) -> Result<u64, Errno> {
    let mut gone = Vec::new();
    let mut registered = ring.files.lock().unwrap_or_else(PoisonError::into_inner);
    let files = registered.as_mut().ok_or(ENXIO)?;
    let mut done = 0;
    let mut error = Errno::EINVAL;
    while done < count {
        let at = fds.wrapping_add(4 * u64::from(done));
        let installed = read_fd(c, at).and_then(|fd| {
            let d = fget(c, fd)?;
            let slot = files.free()?;
            if is_ring(&d) {
                return Err(Errno::EBADF);
            }
            files.set(slot, d, 0);
            if c.mem.write(GuestAddr(at), &slot.to_le_bytes()).is_err() {
                gone.extend(files.clear(slot));
                return Err(Errno::EFAULT);
            }
            Ok(())
        });
        if let Err(e) = installed {
            error = e;
            break;
        }
        done += 1;
    }
    drop(registered);
    ring.put_nodes(gone);
    if done > 0 {
        Ok(u64::from(done))
    } else {
        Err(error)
    }
}

/// `IORING_REGISTER_FILE_ALLOC_RANGE`, as `io_register_file_alloc_range`
/// once the dispatcher found an argument and no count (`EINVAL`): a
/// `struct io_uring_file_index_range` (`EFAULT`) whose end does not wrap
/// (`EOVERFLOW`), with its reserved field 0 and its end within the
/// registered files (`EINVAL`), is where `IORING_FILE_INDEX_ALLOC` looks
/// from now on.
fn file_alloc_range(c: &mut Context<'_>, ring: &Ring, arg: u64) -> Result<u64, Errno> {
    let mut range = [0; 16];
    c.mem
        .read(GuestAddr(arg), &mut range)
        .map_err(|_| Errno::EFAULT)?;
    let (off, len) = (u32_at(&range, 0), u32_at(&range, 4));
    let end = off.checked_add(len).ok_or(EOVERFLOW)?;
    let mut registered = ring.files.lock().unwrap_or_else(PoisonError::into_inner);
    let count = registered.as_ref().map_or(0, |files| files.count);
    if u64_at(&range, 8) != 0 || end > count {
        return Err(Errno::EINVAL);
    }
    if let Some(files) = registered.as_mut() {
        files.alloc = (off, end);
        files.hint = off;
    }
    Ok(0)
}

/// The `iovec` at `at` (`EFAULT`), as `iovec_from_user` takes one: a
/// negative length is `EINVAL`.
fn read_iovec(c: &Context<'_>, at: u64) -> Result<(u64, u64), Errno> {
    let mut iovec = [0; 16];
    c.mem
        .read(GuestAddr(at), &mut iovec)
        .map_err(|_| Errno::EFAULT)?;
    let (base, len) = (u64_at(&iovec, 0), u64_at(&iovec, 8));
    if (len as i64) < 0 {
        return Err(Errno::EINVAL);
    }
    Ok((base, len))
}

/// What to put in a slot of registered buffers (`enum
/// io_uring_regbuf_type`).
#[derive(Clone, Copy)]
enum BufferDescription {
    /// `IO_REGBUF_TYPE_EMPTY`: nothing.
    Empty,
    /// `IO_REGBUF_TYPE_UADDR`: the program's memory, its address and length.
    Memory(u64, u64),
}

/// What an `iovec` describes: a null one an empty slot, if it has no length
/// (`EFAULT`).
fn described((base, len): (u64, u64)) -> Result<BufferDescription, Errno> {
    match (base, len) {
        (0, 0) => Ok(BufferDescription::Empty),
        (0, _) => Err(Errno::EFAULT),
        _ => Ok(BufferDescription::Memory(base, len)),
    }
}

/// The `struct io_uring_regbuf_desc` at `at` (`EFAULT`): a type there is, no
/// flags and nothing reserved (`EINVAL`). A DMA buffer
/// (`IO_REGBUF_TYPE_DMABUF`) is `EOPNOTSUPP`, as from a kernel without
/// `CONFIG_DMA_SHARED_BUFFER`; the others have neither of its descriptors
/// (`EINVAL`), and an empty one neither address nor size (`EFAULT`).
fn read_description(c: &Context<'_>, at: u64) -> Result<BufferDescription, Errno> {
    const EMPTY: u32 = 0;
    const MEMORY: u32 = 1;
    const DMABUF: u32 = 2;
    let mut desc = [0; REGBUF_DESC_SIZE as usize];
    c.mem
        .read(GuestAddr(at), &mut desc)
        .map_err(|_| Errno::EFAULT)?;
    let (kind, flags, size, addr) = (
        u32_at(&desc, 0),
        u32_at(&desc, 4),
        u64_at(&desc, 8),
        u64_at(&desc, 16),
    );
    if kind > DMABUF || flags != 0 || desc[32..].iter().any(|&b| b != 0) {
        return Err(Errno::EINVAL);
    }
    if kind == DMABUF {
        return Err(EOPNOTSUPP);
    }
    if u64_at(&desc, 24) != 0 {
        return Err(Errno::EINVAL);
    }
    match kind {
        EMPTY if addr != 0 || size != 0 => Err(Errno::EFAULT),
        MEMORY => Ok(BufferDescription::Memory(addr, size)),
        _ => Ok(BufferDescription::Empty),
    }
}

/// A buffer as `io_sqe_buffer_register` registers one, tagged `tag`:
///
/// - An empty slot may not have a tag (`EINVAL`).
/// - No length is `EFAULT`, more than 1 TiB `EINVAL`, and an end past the
///   address space `EOVERFLOW` (`io_validate_user_buf_range`), as are 2²⁸
///   pages or more.
/// - Its pages are pinned for writing (`io_pin_pages`). The long-term pin
///   refuses (`EFAULT`) a page not mapped or not writable, and a shared
///   mapping of a disk file, of a `memfd_secret` or of a perf event's ring.
/// - They charge the ring's user, within RLIMIT_MEMLOCK (`ENOMEM`), unless
///   the ring's maker had `CAP_IPC_LOCK` (`io_buffer_account_pin`).
fn buffer_node(
    c: &Context<'_>,
    ring: &Ring,
    description: BufferDescription,
    tag: u64,
) -> Result<Option<Arc<Node>>, Errno> {
    let BufferDescription::Memory(base, len) = description else {
        return if tag == 0 {
            Ok(None)
        } else {
            Err(Errno::EINVAL)
        };
    };
    if len == 0 {
        return Err(Errno::EFAULT);
    }
    if len > MAX_BUFFER {
        return Err(Errno::EINVAL);
    }
    // The end, page-aligned, must not wrap, as `io_pin_pages` checks
    // again for the end of the last page.
    if base.checked_add(len.next_multiple_of(4096)).is_none()
        || base.checked_add(len + 4095).is_none()
    {
        return Err(EOVERFLOW);
    }
    let count = (base % 4096 + len).div_ceil(4096);
    if count > MAX_PINNED_PAGES {
        return Err(EOVERFLOW);
    }
    // More than the host can address is never all mapped.
    let size = usize::try_from(len).map_err(|_| Errno::EFAULT)?;
    let pinned = c.mem.pin(GuestAddr(base), size).map_err(|e| {
        if e == EOVERFLOW {
            EOVERFLOW
        } else {
            Errno::EFAULT
        }
    })?;
    let limit = c.processes.soft_limit(c.process.pid, 8) >> 12;
    if let Some((charged, user)) = &ring.charged
        && !charged.charge(*user, count, limit)
    {
        return Err(Errno::ENOMEM);
    }
    Ok(Some(Arc::new(Node {
        held: Held::Buffer(Arc::new(RegisteredBuffer {
            base,
            len,
            pages: Arc::new(pinned),
            charged: ring.charged.clone(),
            count,
            _pinned: c.processes.perf_events.pin(c.mem.id(), count),
        })),
        tag,
    })))
}

/// `IORING_REGISTER_BUFFERS`, and `_BUFFERS2` with `tags`, as Linux's
/// `io_sqe_buffers_register`: none registered yet (`EBUSY`), 1 to
/// `IORING_MAX_REG_BUFFERS` of them (`EINVAL`), then each `iovec` in turn
/// ([`read_iovec`]; with no `iovec`s, as `_BUFFERS2` may ask, every slot
/// empty), its tag (`EFAULT`), and the buffer ([`buffer_node`]). A
/// failure registers none of them, and posts no tag.
fn register_buffers(
    c: &mut Context<'_>,
    ring: &Ring,
    arg: u64,
    count: u32,
    tags: u64,
) -> Result<u64, Errno> {
    let mut registered = ring.buffers.lock().unwrap_or_else(PoisonError::into_inner);
    if registered.is_some() {
        return Err(EBUSY);
    }
    if count == 0 || u64::from(count) > MAX_REG_BUFFERS {
        return Err(Errno::EINVAL);
    }
    let mut buffers = Buffers {
        slots: Vec::with_capacity(count as usize),
    };
    for index in 0..count {
        let iovec = if arg == 0 {
            (0, 0)
        } else {
            read_iovec(c, arg + 16 * u64::from(index))?
        };
        let tag = read_tag(c, tags, index)?;
        buffers
            .slots
            .push(buffer_node(c, ring, described(iovec)?, tag)?);
    }
    *registered = Some(buffers);
    Ok(0)
}

/// `IORING_REGISTER_BUFFERS2`, as Linux's `io_register_rsrc`: `size` is
/// that of a `struct io_uring_rsrc_register` (`EINVAL`), which is read
/// (`EFAULT`) and must have a count, no reserved field and no flag but
/// `IORING_RSRC_REGISTER_SPARSE`, which takes no `iovec`s (`EINVAL`); then
/// as [`register_buffers`] with its tags.
fn register_buffers2(c: &mut Context<'_>, ring: &Ring, arg: u64, size: u32) -> Result<u64, Errno> {
    if size != 32 {
        return Err(Errno::EINVAL);
    }
    let mut rr = [0; 32];
    c.mem
        .read(GuestAddr(arg), &mut rr)
        .map_err(|_| Errno::EFAULT)?;
    let (count, flags, data) = (u32_at(&rr, 0), u32_at(&rr, 4), u64_at(&rr, 16));
    if count == 0
        || u64_at(&rr, 8) != 0
        || flags & !RSRC_REGISTER_SPARSE != 0
        || flags & RSRC_REGISTER_SPARSE != 0 && data != 0
    {
        return Err(Errno::EINVAL);
    }
    register_buffers(c, ring, data, count, u64_at(&rr, 24))
}

/// `IORING_REGISTER_BUFFERS_UPDATE`, as Linux master's
/// `io_register_rsrc_update` and `__io_sqe_buffers_update`: `size` is that
/// of a `struct io_uring_rsrc_update2` (`EINVAL`), which is read (`EFAULT`)
/// and must have a count and no reserved field (`EINVAL`); an offset and
/// count that wrap are `EOVERFLOW`, no buffers `ENXIO`, and slots past the
/// last, or a flag but `IORING_RSRC_UPDATE_EXTENDED`, `EINVAL`. Then each
/// slot in turn: its tag (`EFAULT`), its `iovec` ([`read_iovec`]) or with
/// that flag its [`read_description`], and the buffer ([`buffer_node`]), an
/// empty one emptying it. What the slot held goes, and its tag posts once
/// nothing holds it ([`Ring::put_nodes`]). It gives how many it updated,
/// or the error of the first if none.
fn register_buffers_update(
    c: &mut Context<'_>,
    ring: &Ring,
    arg: u64,
    size: u32,
) -> Result<u64, Errno> {
    if size != 32 {
        return Err(Errno::EINVAL);
    }
    let mut up = [0; 32];
    c.mem
        .read(GuestAddr(arg), &mut up)
        .map_err(|_| Errno::EFAULT)?;
    let (offset, data, tags, count) = (
        u32_at(&up, 0),
        u64_at(&up, 8),
        u64_at(&up, 16),
        u32_at(&up, 24),
    );
    let flags = u32_at(&up, 4);
    if count == 0 || u32_at(&up, 28) != 0 {
        return Err(Errno::EINVAL);
    }
    offset.checked_add(count).ok_or(EOVERFLOW)?;
    let mut registered = ring.buffers.lock().unwrap_or_else(PoisonError::into_inner);
    let buffers = registered.as_mut().ok_or(ENXIO)?;
    if (offset + count) as usize > buffers.slots.len() || flags & !RSRC_UPDATE_EXTENDED != 0 {
        return Err(Errno::EINVAL);
    }
    let mut done = 0;
    let mut gone = Vec::new();
    let failed = (|| -> Result<(), Errno> {
        while done < count {
            let tag = read_tag(c, tags, done)?;
            let at = |size: u64| data.wrapping_add(size * u64::from(done));
            let description = if flags & RSRC_UPDATE_EXTENDED != 0 {
                read_description(c, at(REGBUF_DESC_SIZE))?
            } else {
                described(read_iovec(c, at(16))?)?
            };
            let node = buffer_node(c, ring, description, tag)?;
            let slot = &mut buffers.slots[(offset + done) as usize];
            gone.extend(std::mem::replace(slot, node));
            done += 1;
        }
        Ok(())
    })();
    drop(registered);
    ring.put_nodes(gone);
    match failed {
        Err(e) if done == 0 => Err(e),
        _ => Ok(u64::from(done)),
    }
}

/// `IORING_REGISTER_PBUF_RING`, as Linux's `io_register_pbuf_ring` reads
/// `struct io_uring_buf_reg` (`EFAULT`): reserved bytes set, an unknown
/// flag, a `min_left` without `IOU_PBUF_RING_INC`, or a count of entries not
/// a power of two below 65536, is `EINVAL`; a group of buffers, or a ring,
/// there already is `EEXIST`, though an empty group goes. Then its pages, as
/// `io_create_region` makes them: without `IOU_PBUF_RING_MMAP` the ring is
/// at `ring_addr`, which must be set (`EFAULT`), on a page (`EINVAL`) and
/// not wrap (`EOVERFLOW`), and its pages are pinned for writing
/// (`io_pin_pages`, [`paludarium_mmu::AddressSpace::pin`], `EFAULT`), so the
/// ring stays once the program unmaps them; with it, the address is not
/// looked at and the kernel gives zeroed pages. They charge no
/// RLIMIT_MEMLOCK, as in Linux master (cde56daf4b93). The pages are pinned
/// with the groups unlocked, as a fault there may wait for a thread that
/// fills it, and the group is looked for again before the ring goes in.
fn register_pbuf_ring(c: &mut Context<'_>, ring: &Ring, arg: u64) -> Result<u64, Errno> {
    let mut reg = [0; 40];
    c.mem
        .read(GuestAddr(arg), &mut reg)
        .map_err(|_| Errno::EFAULT)?;
    let ring_addr = u64_at(&reg, 0);
    let entries = u32_at(&reg, 8);
    let bgid = u16::from_le_bytes([reg[12], reg[13]]);
    let flags = u16::from_le_bytes([reg[14], reg[15]]);
    let min_left = u32_at(&reg, 16);
    if reg[20..].iter().any(|&b| b != 0)
        || flags & !(PBUF_RING_MMAP | PBUF_RING_INC) != 0
        || flags & PBUF_RING_INC == 0 && min_left != 0
        || !entries.is_power_of_two()
        || entries >= 65536
    {
        return Err(Errno::EINVAL);
    }
    let taken = |lists: &std::collections::BTreeMap<u16, BufferList>| match lists.get(&bgid) {
        Some(BufferList::Provided(list)) => !list.is_empty(),
        Some(BufferList::Ring(_)) => true,
        None => false,
    };
    if taken(
        &ring
            .buffer_lists
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
    ) {
        return Err(EEXIST);
    }
    let size = (16 * u64::from(entries)).next_multiple_of(4096);
    let user_addr = if flags & PBUF_RING_MMAP == 0 {
        if ring_addr == 0 {
            return Err(Errno::EFAULT);
        }
        ring_addr
    } else {
        0
    };
    if user_addr % 4096 != 0 {
        return Err(Errno::EINVAL);
    }
    if user_addr.checked_add(size).is_none() {
        return Err(EOVERFLOW);
    }
    let memory = if user_addr != 0 {
        RingMemory::User(c.mem.pin(GuestAddr(user_addr), size as usize)?)
    } else {
        RingMemory::Kernel(ring_pages(c, size)?, size)
    };
    let buffers = BufferRing {
        memory,
        mask: (entries - 1) as u16,
        head: 0,
        incremental: flags & PBUF_RING_INC != 0,
        min_left: min_left.max(1),
    };
    let mut lists = ring
        .buffer_lists
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if taken(&lists) {
        return Err(EEXIST);
    }
    lists.insert(bgid, BufferList::Ring(buffers));
    Ok(0)
}

/// `IORING_UNREGISTER_PBUF_RING`, as Linux's `io_unregister_pbuf_ring`
/// reads `struct io_uring_buf_reg` (`EFAULT`): reserved bytes or flags set
/// are `EINVAL`, no group `ENOENT`, and provided buffers `EINVAL`.
fn unregister_pbuf_ring(c: &mut Context<'_>, ring: &Ring, arg: u64) -> Result<u64, Errno> {
    let mut reg = [0; 40];
    c.mem
        .read(GuestAddr(arg), &mut reg)
        .map_err(|_| Errno::EFAULT)?;
    if reg[14..].iter().any(|&b| b != 0) {
        return Err(Errno::EINVAL);
    }
    let bgid = u16::from_le_bytes([reg[12], reg[13]]);
    let gone = {
        let mut lists = ring
            .buffer_lists
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match lists.get(&bgid) {
            None => return Err(Errno::ENOENT),
            Some(BufferList::Provided(_)) => return Err(Errno::EINVAL),
            Some(BufferList::Ring(_)) => lists.remove(&bgid),
        }
    };
    drop(gone);
    Ok(0)
}

/// `IORING_REGISTER_PBUF_STATUS`, as Linux's `io_register_pbuf_status`:
/// `struct io_uring_buf_status` is read (`EFAULT`), reserved bytes set are
/// `EINVAL`, no group `ENOENT`, provided buffers `EINVAL`; then the ring's
/// head is written in it (`EFAULT`).
fn pbuf_status(c: &mut Context<'_>, ring: &Ring, arg: u64) -> Result<u64, Errno> {
    let mut status = [0; 40];
    c.mem
        .read(GuestAddr(arg), &mut status)
        .map_err(|_| Errno::EFAULT)?;
    if status[8..].iter().any(|&b| b != 0) {
        return Err(Errno::EINVAL);
    }
    let head = {
        let lists = ring
            .buffer_lists
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match u16::try_from(u32_at(&status, 0))
            .ok()
            .and_then(|bgid| lists.get(&bgid))
        {
            None => return Err(Errno::ENOENT),
            Some(BufferList::Provided(_)) => return Err(Errno::EINVAL),
            Some(BufferList::Ring(buffers)) => buffers.head,
        }
    };
    status[4..8].copy_from_slice(&u32::from(head).to_le_bytes());
    // `copy_to_user`: what fits before a fault is written.
    if c.copy_out(arg, &status) < status.len() {
        return Err(Errno::EFAULT);
    }
    Ok(0)
}

impl Ring {
    /// Whether registered buffer `index` is there (`io_find_buf_node`).
    fn has_buffer(&self, index: u16) -> bool {
        self.buffer_node(index).is_some()
    }

    /// The buffer of slot `index`, which the running request holds from
    /// now on (`io_find_buf_node`, `io_req_assign_buf_node`).
    fn buffer_node(&self, index: u16) -> Option<Arc<Node>> {
        let node = self.buffer_slot(index)?;
        let mut state = self.state();
        if state.deferred.is_some() {
            state.held.push(Arc::clone(&node));
        }
        Some(node)
    }

    /// The registered buffer of slot `index`, for what holds it itself.
    fn buffer_slot(&self, index: u16) -> Option<Arc<Node>> {
        self.buffers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|buffers| buffers.slots.get(usize::from(index)).cloned().flatten())
    }
}

/// The `len` bytes at `addr` of the registered buffer `node`, as
/// `io_import_reg_buf` finds them: a range that wraps or leaves the buffer,
/// or more than `MAX_RW_COUNT`, is `EFAULT` (`validate_fixed_range`).
fn within(node: &Node, addr: u64, len: u32) -> Result<Registered, Errno> {
    let buffer = node.buffer().ok_or(Errno::EFAULT)?;
    let (base, size, pages) = (buffer.base, buffer.len, Arc::clone(&buffer.pages));
    let end = addr.checked_add(u64::from(len)).ok_or(Errno::EFAULT)?;
    if addr < base || end > base + size || len as usize > crate::files::MAX_RW_COUNT {
        return Err(Errno::EFAULT);
    }
    Ok(Registered {
        pages,
        pieces: vec![(addr - base, len as usize)],
    })
}

/// The pieces of the registered buffer `node` that a vector's entries name,
/// in order, as `io_import_reg_vec` finds them. Before any entry is looked
/// at, room is made for the pieces of pages they may take (`page_pieces`,
/// 16 bytes each): more than `INT_MAX` of them are `EOVERFLOW`, and more
/// than `kmalloc` gives at once `ENOMEM`. Then each entry is found as
/// [`within`] finds one, but one of no bytes is `EFAULT` too, and more than
/// `MAX_RW_COUNT` in all is `EINVAL`.
fn within_vector(
    node: &Node,
    entries: &[(u64, usize)],
    page_pieces: u64,
) -> Result<Registered, Errno> {
    if page_pieces > i32::MAX as u64 {
        return Err(EOVERFLOW);
    }
    if page_pieces * 16 > MAX_KMALLOC {
        return Err(Errno::ENOMEM);
    }
    let mut pieces = Vec::with_capacity(entries.len());
    let mut pages = None;
    for &(addr, len) in entries {
        let len = u32::try_from(len).map_err(|_| Errno::EFAULT)?;
        let mut piece = within(node, addr, len)?;
        if len == 0 {
            return Err(Errno::EFAULT);
        }
        pieces.append(&mut piece.pieces);
        pages = Some(piece.pages);
    }
    if pieces.iter().map(|&(_, len)| len as u64).sum::<u64>() > crate::files::MAX_RW_COUNT as u64 {
        return Err(Errno::EINVAL);
    }
    let pages = match pages {
        Some(pages) => pages,
        None => Arc::clone(&node.buffer().ok_or(Errno::EFAULT)?.pages),
    };
    Ok(Registered { pages, pieces })
}

/// `io_epoll_wait`: the file (`EBADF`), then the events as
/// [`crate::epoll::send_events`] takes them; with none ready it waits for
/// the epoll to be readable (`pollin`) and looks again. A negative result
/// fails its link.
fn epoll_wait(
    c: &mut Context<'_>,
    ring: &Ring,
    (fd, fixed, found): (i32, bool, &Option<crate::files::Descriptor>),
    at: u64,
    max: i32,
) -> (i32, u32, bool, Option<Waits>) {
    let opened = match found {
        Some(opened) => opened.clone(),
        None => match own_file(c, ring, fd, fixed) {
            Ok(opened) => opened,
            Err(e) => return (-e.0, 0, true, None),
        },
    };
    match crate::epoll::send_events(c, &opened.file, at, max) {
        Ok(Some(count)) => (count as i32, 0, false, None),
        Err(e) => (-e.0, 0, true, None),
        Ok(None) => (
            0,
            0,
            false,
            Some(Waits {
                file: Arc::clone(&opened.file),
                mask: poll_for(POLL_IN_EVENTS),
                kept: None,
                found: (opened, None),
                edge: None,
            }),
        ),
    }
}

/// `IORING_REGISTER_PROBE`: what each operation is, and whether it runs.
fn probe(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    // struct io_uring_probe: last_op, ops_len, then 14 reserved bytes, then
    // an io_uring_probe_op of 8 bytes for each operation.
    let count = (a[3] as u32).min(u32::from(OP_LAST));
    let size = 16 + 8 * count as usize;
    let mut probe = vec![0; size];
    c.mem
        .read(GuestAddr(a[2]), &mut probe)
        .map_err(|_| Errno::EFAULT)?;
    if probe.iter().any(|&b| b != 0) {
        return Err(Errno::EINVAL);
    }
    probe[0] = OP_LAST - 1;
    probe[1] = count as u8;
    for op in 0..count as usize {
        probe[16 + 8 * op] = op as u8;
        if supported(op as u8) {
            probe[16 + 8 * op + 2..16 + 8 * op + 4].copy_from_slice(&OP_SUPPORTED.to_le_bytes());
        }
    }
    // `copy_to_user`: what fits before a fault is written.
    if c.copy_out(a[2], &probe) < probe.len() {
        return Err(Errno::EFAULT);
    }
    Ok(0)
}

/// What a mapping of a ring descriptor shows: the pages of a region, and
/// the length it must hold, if it must hold them all.
pub(crate) struct Region {
    pages: SharedPages,
    whole: Option<u64>,
}

/// What `mmap` of a ring descriptor shows (`None` for another file), as
/// Linux's `io_uring_get_unmapped_area` looks before the mapping is placed:
/// no address may be asked for (`EINVAL`), and the offset's region picks
/// the rings, the entries, or the ring of buffers of a group
/// (`IORING_OFF_PBUF_RING`, the group's ID from bit 16 of the offset)
/// or the ring's region (`IORING_MAP_OFF_PARAM_REGION`) whose pages the
/// kernel gave (another gives `EINVAL`, as in Linux master).
/// The mapping keeps the keyrings of the credentials that opened the ring,
/// as its `vm_file` keeps `f_cred`.
pub(crate) fn region(
    d: &crate::files::Descriptor,
    addr: u64,
    offset: u64,
) -> Option<Result<Region, Errno>> {
    let ring = d.file.as_any()?.downcast_ref::<Ring>()?;
    if addr != 0 {
        return Some(Err(Errno::EINVAL));
    }
    let (pages, whole) = match offset & OFF_MMAP_MASK {
        0 | OFF_CQ_RING => match &ring.queues().rings {
            RingMemory::Kernel(pages, _) => (pages.clone(), None),
            RingMemory::User(_) => return Some(Err(Errno::EINVAL)),
        },
        OFF_SQES => match &ring.queues().sqes {
            RingMemory::Kernel(pages, size) => (pages.clone(), Some(*size)),
            RingMemory::User(_) => return Some(Err(Errno::EINVAL)),
        },
        OFF_PBUF_RING => {
            // The ID is an `unsigned int` there.
            let id = ((offset & !OFF_MMAP_MASK) >> OFF_PBUF_SHIFT) as u32;
            let lists = ring
                .buffer_lists
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match u16::try_from(id).ok().and_then(|bgid| lists.get(&bgid)) {
                Some(BufferList::Ring(BufferRing {
                    memory: RingMemory::Kernel(pages, size),
                    ..
                })) => (pages.clone(), Some(*size)),
                _ => return Some(Err(Errno::EINVAL)),
            }
        }
        region::MAP_OFF_PARAM_REGION => {
            match region::of(ring).and_then(|region| region.mappable()) {
                Some((pages, size)) => (pages, Some(size)),
                None => return Some(Err(Errno::EINVAL)),
            }
        }
        _ => return Some(Err(Errno::EINVAL)),
    };
    let pages = match &d.opener {
        Some(keyrings) => pages.with_owner(Arc::new(keyrings.clone())),
        None => pages,
    };
    // The mapping's file is the ring's.
    let size = pages.source().and_then(|source| source.size());
    let pages = match size {
        Some(size) => pages.with_source(Arc::new(RingPages {
            size,
            inode: Some(ring.stat),
            _open: Some(ring.open.clone()),
        })),
        None => pages,
    };
    Some(Ok(Region { pages, whole }))
}

/// `mmap` of a ring descriptor's `region`, as Linux's `io_uring_mmap`: the
/// mapping shows from the start of the region however far into it the
/// offset is. A mapping of the rings shows what fits, and past the rings a
/// page raises `SIGBUS`; one of the entries, of a ring of buffers or of
/// the ring's region must hold them all (`EFAULT`).
/// A private mapping, which `charge` charges if it may write, shows the
/// kernel's pages until it writes one, which then becomes its own copy: Linux
/// inserts the same pages in either (`vm_insert_pages`), and a write to a
/// private one copies the page it hits.
pub(crate) fn mmap(
    c: &mut Context<'_>,
    region: &Region,
    placement: paludarium_mmu::Placement,
    len: u64,
    prot: paludarium_mmu::Prot,
    (shared, charge): (bool, Option<paludarium_mmu::Charge>),
) -> Result<u64, Errno> {
    let len = len.checked_next_multiple_of(4096).ok_or(Errno::ENOMEM)?;
    if region
        .whole
        .is_some_and(|size| len < size.next_multiple_of(4096))
    {
        return Err(Errno::EFAULT);
    }
    let backing = if shared {
        paludarium_mmu::Backing::Shared {
            pages: &region.pages,
            offset: 0,
            writes: paludarium_mmu::SharedWrites::Allowed,
        }
    } else {
        paludarium_mmu::Backing::Cache {
            pages: &region.pages,
            offset: 0,
        }
    };
    let at = c.mem.map_charged(
        placement,
        len,
        prot,
        paludarium_mmu::MappingKind::File,
        backing,
        charge,
    )?;
    c.group.numa().forget(at.0, len);
    Ok(at.0)
}

impl FileHandle for Ring {
    fn operations(&self) -> paludarium_host::Operations {
        paludarium_host::Operations::Neither
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    /// A ring wakes its waiters only as completions go in, for input
    /// (`io_commit_cqring_flush` waking `ctx->poll_wq` with `EPOLLIN`).
    fn keyed_wakeups(&self) -> bool {
        true
    }
    /// `io_uring_poll`: writable while the submission queue has room,
    /// readable while completions wait in the queue or the kernel, or an
    /// `IORING_SETUP_DEFER_TASKRUN` ring has task work. Only a completion
    /// wakes a poll ([`Ring::posted`], with `EPOLLIN`), so the output
    /// generation never moves.
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        let mut mask = 0;
        let queues = self.queues();
        if queues
            .load_u32(SQ_TAIL)
            .wrapping_sub(queues.load_u32(SQ_HEAD))
            != queues.sq_entries
        {
            mask |= crate::events::OUT | POLL_WRNORM;
        }
        if self.completions() != 0 || !self.state().overflow.is_empty() || local_pending(self) {
            mask |= crate::events::IN | POLL_RDNORM;
        }
        Ok((
            mask,
            self.posted.load(std::sync::atomic::Ordering::SeqCst),
            1,
        ))
    }
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(Errno::ESPIPE)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(self.stat)
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Ok(())
    }
    fn flags(&self) -> u32 {
        self.status.of(2)
    }
    /// `F_SETFL`, as Linux's `setfl`.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}
