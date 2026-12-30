//! io_uring's socket requests, as Linux's `io_uring/net.c`
//! has them: `IORING_OP_SHUTDOWN`, `_SOCKET`, `_BIND`, `_LISTEN`,
//! `_ACCEPT`, `_CONNECT`, `_SEND`, `_RECV`, `_SENDMSG`, `_RECVMSG`,
//! `_SEND_ZC` and `_SENDMSG_ZC`.
//!
//! The preparation checks are Linux 7.0's, which the differential tests
//! run on. A request is issued as Linux issues it inline, nonblocking
//! (`IO_URING_F_NONBLOCK`): one that would wait waits for its socket
//! ([`super::arm`]) and is issued again once the socket is ready, unless
//! it asked not to (`REQ_F_NOWAIT`), when it completes with `EAGAIN`.

use std::sync::Arc;

use paludarium_host::FileHandle;
use paludarium_types::{Errno, GuestAddr};

use super::{
    Chosen, POLL_IN_EVENTS, POLL_OUT_EVENTS, Picked, Ring, Waits, Work, file_of, give_back, int_at,
    poll_for, select, u16_at, u32_at, u64_at,
};
use crate::files::Descriptor;
use crate::sockets::MessageHeader;
use crate::syscalls::Context;

pub(super) const OP_SENDMSG: u8 = 9;
pub(super) const OP_RECVMSG: u8 = 10;
pub(super) const OP_ACCEPT: u8 = 13;
pub(super) const OP_CONNECT: u8 = 16;
pub(super) const OP_SEND: u8 = 26;
pub(super) const OP_RECV: u8 = 27;
pub(super) const OP_SHUTDOWN: u8 = 34;
pub(super) const OP_SOCKET: u8 = 45;
pub(super) const OP_SEND_ZC: u8 = 47;
pub(super) const OP_SENDMSG_ZC: u8 = 48;
pub(super) const OP_BIND: u8 = 56;
pub(super) const OP_LISTEN: u8 = 57;

/// `IORING_RECVSEND_*`, `IORING_RECV_MULTISHOT` and `IORING_SEND_*`, a send
/// or receive's flags in its `ioprio`.
const RECVSEND_POLL_FIRST: u16 = 1 << 0;
const RECV_MULTISHOT: u16 = 1 << 1;
const RECVSEND_FIXED_BUF: u16 = 1 << 2;
const SEND_ZC_REPORT_USAGE: u16 = 1 << 3;
const RECVSEND_BUNDLE: u16 = 1 << 4;
const SEND_VECTORIZED: u16 = 1 << 5;
/// Linux master's `SENDMSG_FLAGS` and `RECVMSG_FLAGS`. Linux 7.0 has no
/// `IORING_RECVSEND_FIXED_BUF` in either (57ed21fad402).
const SENDMSG_FLAGS: u16 =
    RECVSEND_POLL_FIRST | RECVSEND_BUNDLE | SEND_VECTORIZED | RECVSEND_FIXED_BUF;
const RECVMSG_FLAGS: u16 =
    RECVSEND_POLL_FIRST | RECV_MULTISHOT | RECVSEND_BUNDLE | RECVSEND_FIXED_BUF;
/// `IO_ZC_FLAGS_VALID`, a zero-copy send's flags.
const ZC_FLAGS: u16 =
    RECVSEND_POLL_FIRST | RECVSEND_FIXED_BUF | SEND_ZC_REPORT_USAGE | SEND_VECTORIZED;
/// `IORING_NOTIF_USAGE_ZC_COPIED`: the notification's result when the
/// bytes were copied, or none were sent.
const NOTIF_USAGE_ZC_COPIED: i32 = i32::MIN;
/// `IORING_ACCEPT_*`, an accept's flags in its `ioprio`.
const ACCEPT_MULTISHOT: u16 = 1 << 0;
const ACCEPT_DONTWAIT: u16 = 1 << 1;
const ACCEPT_POLL_FIRST: u16 = 1 << 2;
const ACCEPT_FLAGS: u16 = ACCEPT_MULTISHOT | ACCEPT_DONTWAIT | ACCEPT_POLL_FIRST;
/// `IORING_CQE_F_SOCK_NONEMPTY`: more waits to be read or accepted.
const CQE_F_SOCK_NONEMPTY: u32 = 1 << 2;
/// `IORING_FILE_INDEX_ALLOC`: a free registered slot.
const FILE_INDEX_ALLOC: u32 = u32::MAX;

const MSG_CTRUNC: u32 = 0x8;
const MSG_TRUNC: u32 = 0x20;
const MSG_DONTWAIT: u32 = 0x40;
const MSG_WAITALL: u32 = 0x100;
const MSG_ERRQUEUE: u32 = 0x2000;
const MSG_MORE: u32 = 0x8000;
const MSG_NOSIGNAL: u32 = 0x4000;
const MSG_CMSG_COMPAT: u32 = 0x8000_0000;
/// `struct io_uring_recvmsg_out`: the lengths of the name, the control and
/// the message, and its flags.
const RECVMSG_OUT: u64 = 16;
const EOVERFLOW: Errno = Errno(75);
const EMSGSIZE: Errno = Errno(90);
const SOCK_NONBLOCK: u32 = 0o4000;
const SOCK_CLOEXEC: u32 = 0o2_000_000;
/// `O_NONBLOCK` of a file's flags.
const O_NONBLOCK: u32 = 0o4000;
const POLLIN: u32 = 0x1;
const POLLERR: u32 = 0x8;
const EBADFD: Errno = Errno(77);
const ECONNABORTED: Errno = Errno(103);
const EISCONN: Errno = Errno(106);
const EINPROGRESS: Errno = Errno(115);

/// A socket request, as prepared, and what it found as it went on.
pub(super) struct Net {
    /// The socket's descriptor, or registered slot with `fixed`.
    fd: i32,
    fixed: bool,
    op: Op,
    /// It waited for its socket once (`REQ_F_POLLED`).
    pub(super) polled: bool,
    /// The file it found before it waited, which it goes on with
    /// (`req->file`).
    pub(super) found: Option<crate::files::Descriptor>,
    /// Whether it posts a completion and goes on (`REQ_F_APOLL_MULTISHOT`),
    /// and for a receive that may take no more than so many bytes in all
    /// (`IORING_RECV_MSHOT_LIM`), how many are left.
    multishot: bool,
    limit: Option<u32>,
    /// A multishot request that posted while its socket had nothing more,
    /// as far as it knew, which waits for its socket before it goes on
    /// (`IOU_RETRY`).
    wait: bool,
    /// A multishot receive of messages: the name's and the control's room
    /// its `msghdr` gives, which each buffer starts with after a
    /// `struct io_uring_recvmsg_out` (`io_recvmsg_mshot_prep`).
    layout: Option<(u32, u64)>,
    /// A multishot receive of messages that found the end, which posts its
    /// last completion (`io_recvmsg_multishot`'s `finished`).
    ended: bool,
}

impl Net {
    /// Whether its `prep` hands it to an io-wq worker
    /// (`REQ_F_FORCE_ASYNC`), as Linux master's does for a bind that makes a
    /// file (ccd25890f7, not in 7.0): one to an AF_UNIX path.
    pub(super) fn forces_async(&self) -> bool {
        matches!(self.op, Op::Bind { path: true, .. })
    }

    /// Whether it is a shutdown, or a send or receive that posts nothing but
    /// its own completion.
    pub(super) fn moves_once(&self) -> bool {
        match self.op {
            Op::Shutdown { .. } => true,
            Op::Transfer { bundle, zc, .. } => !bundle && !zc && !self.multishot,
            _ => false,
        }
    }

    /// The registered buffer a zero-copy send found, which its notification
    /// holds until it posts, whatever its slot has by then.
    pub(super) fn buffer(&self) -> Option<Arc<super::Node>> {
        match &self.op {
            Op::Transfer {
                registered: Some(registered),
                ..
            } => registered.found.as_ref().map(|(node, _)| Arc::clone(node)),
            _ => None,
        }
    }

    /// Whether it ends with `EAGAIN` where a blocking call on `file` would
    /// wait: a receive from the error queue (`MSG_ERRQUEUE`), and an accept
    /// on a nonblocking socket, whose flag `io_accept` heeds and a send or a
    /// receive does not.
    pub(super) fn never_waits(&self, file: &Arc<dyn FileHandle>) -> bool {
        !self.multishot
            && match self.op {
                Op::Transfer {
                    send: false,
                    msg_flags,
                    ..
                } => msg_flags & MSG_ERRQUEUE != 0,
                Op::Accept { .. } => file.flags() & O_NONBLOCK != 0,
                _ => false,
            }
    }

    /// Whether a zero-copy send ended with its packet made and not sent,
    /// which its notification reports as no copy (`io_tx_ubuf_complete`).
    pub(super) fn dropped(&self) -> bool {
        matches!(self.op, Op::Transfer { dropped: true, .. })
    }

    /// Whether a zero-copy send's notification went with its send's end,
    /// before the rest of its link goes on, or goes as the request is
    /// freed, after it.
    pub(super) fn flushed(&self) -> bool {
        matches!(self.op, Op::Transfer { flushed: true, .. })
    }

    /// Whether it goes on after `res`, which it posts: an accept after any
    /// connection, a receive after any bytes but the last it may take.
    pub(super) fn goes_on(&mut self, res: i32) -> bool {
        if let Op::Transfer {
            send: true,
            bundle: true,
            ref mut next,
            ..
        } = self.op
        {
            return std::mem::take(next);
        }
        if !self.multishot || self.ended {
            return false;
        }
        if matches!(self.op, Op::Accept { .. }) {
            return res >= 0;
        }
        if res > 0
            && let Some(limit) = &mut self.limit
        {
            *limit = limit.saturating_sub(res as u32);
        }
        res > 0 && self.limit != Some(0)
    }

    /// After a completion posted with `flags`, whether it goes on at once,
    /// as `io_accept` and `io_recv_finish` do while their socket has more
    /// or does not say; else it waits for its socket. Linux requeues a
    /// receive after `MULTISHOT_MAX_RETRY` tries in a row, which gives
    /// other task work a turn; here it goes on.
    pub(super) fn posted(&mut self, flags: u32) {
        // `io_mshot_prep_retry`: a bundle sends again at once, all its
        // buffer sent (`sr->len` is 0), and selects anew.
        if let Op::Transfer {
            send: true,
            bundle: true,
            ref mut len,
            ref mut done,
            ref mut vector,
            ref mut picked,
            ..
        } = self.op
        {
            (*len, *done) = (0, 0);
            if let Some(vector) = vector {
                vector.clear();
            }
            *picked = None;
            return;
        }
        let Some(file) = self.found.as_ref().map(|found| Arc::clone(&found.file)) else {
            return;
        };
        // `io_mshot_prep_retry`: each completion starts anew.
        if let Op::Transfer {
            send: false,
            bundle: true,
            ref mut done,
            ref mut retried,
            ..
        } = self.op
        {
            *done = 0;
            *retried = None;
        }
        let unknown = match self.op {
            // Only TCP tells whether more connections wait (`is_empty`).
            Op::Accept { .. } => crate::inet::of(&file).is_none(),
            _ => crate::sockets::inq_hint(&file).is_none(),
        };
        self.wait = flags & CQE_F_SOCK_NONEMPTY == 0 && !unknown;
    }
}

enum Op {
    /// `how`, as `shutdown` takes it.
    Shutdown { how: u32 },
    /// The address and its length, as `bind` takes them; the preparation
    /// reads the address ([`prepare_memory`]) and finds whether it names an
    /// AF_UNIX path, which [`forces_async`] hands to io-wq.
    Bind { addr: u64, len: u64, path: bool },
    /// The backlog, as `listen` takes it.
    Listen { backlog: u32 },
    Socket {
        domain: i32,
        kind: u32,
        protocol: u32,
        slot: u32,
    },
    Accept {
        addr: u64,
        addrlen: u64,
        flags: u32,
        iou: u16,
        slot: u32,
    },
    /// The address its preparation read, and how far it got: in progress
    /// once it gave `EINPROGRESS`, and whether it saw `ECONNABORTED`; and
    /// the buffers a new socket started with when it was first issued.
    Connect {
        addr: u64,
        len: u64,
        raw: Vec<u8>,
        in_progress: bool,
        seen_aborted: bool,
        buffers: Option<[i32; 2]>,
    },
    /// A send or a receive (`struct io_sr_msg`): the buffer as it is left
    /// to go, the flags, the address a send goes to, the group a receive
    /// selects from, and the bytes done before it waited (`done_io`).
    Transfer {
        send: bool,
        buf: u64,
        len: u32,
        msg_flags: u32,
        flags: u16,
        to: Option<(u64, u16)>,
        group: Option<u16>,
        done: u64,
        /// The `msghdr` of an `IORING_OP_SENDMSG` or `_RECVMSG`, at `buf`.
        message: Option<Box<MessageHeader>>,
        /// `IORING_RECVSEND_BUNDLE`, and for a send whether it goes on
        /// after the completion it posts (`io_send_finish`).
        bundle: bool,
        next: bool,
        /// The buffers of a send with `IORING_SEND_VECTORIZED`, as they are
        /// left to go.
        vector: Option<Vec<(u64, usize)>>,
        /// The buffers a send selected, as they are left to go, which it
        /// keeps until it completes, or those a receive with `MSG_WAITALL`
        /// filled in part, as they are left to fill, which it keeps while it
        /// waits for the rest.
        picked: Option<Picked>,
        /// What its socket last said it has left to read (`msg_inq`), which
        /// a receive's bundle takes buffers for when it asks for no length.
        inq: Option<u32>,
        /// A receive's bundle that tried again and waited: the flags of its
        /// first buffers, which its completion keeps (`req->cqe.flags` with
        /// `IORING_RECV_RETRY`), so it does not try again.
        retried: Option<u32>,
        /// An `IORING_OP_SEND_ZC` or `_SENDMSG_ZC`, which only a socket that
        /// can send without copying takes (`SOCK_SUPPORT_ZC`), and whether
        /// its send ended, which flushes its notification then
        /// (`io_notif_flush` in `io_send_zc`) rather than as it is freed.
        zc: bool,
        flushed: bool,
        /// Whether the packet was made and let go of unsent, [`PACKET_PIECES`]
        /// not being enough.
        dropped: bool,
        /// The registered buffer of a request with
        /// `IORING_RECVSEND_FIXED_BUF`.
        registered: Option<RegisteredBuffer>,
    },
}

/// The registered buffer a send sends from or a receive fills
/// (`REQ_F_IMPORT_BUFFER`).
struct RegisteredBuffer {
    /// The entry's `buf_index`.
    index: u16,
    /// The pieces of pages its message's iovecs may take
    /// ([`super::within_vector`]).
    page_pieces: u64,
    /// The buffer, once it was found, which a zero-copy send's notification
    /// holds (`notif->buf_node`) and the request itself otherwise, and its
    /// pages.
    found: Option<(Arc<super::Node>, Arc<paludarium_mmu::Pinned>)>,
}

impl RegisteredBuffer {
    /// The buffer of slot `index`, not looked for yet.
    fn of(index: u16) -> Self {
        Self {
            index,
            page_pieces: 0,
            found: None,
        }
    }
}

/// An `IORING_OP_SOCKET`'s domain, type and protocol, for a BPF filter
/// (`io_socket_bpf_populate`): the type without `SOCK_CLOEXEC` and
/// `SOCK_NONBLOCK`, as Linux master gives it (e66907c3ba22; 7.0 leaves
/// them in).
pub(super) fn socket_args(net: &Net) -> Option<[u32; 3]> {
    /// `SOCK_TYPE_MASK`.
    const TYPE_MASK: u32 = 0xf;
    match net.op {
        Op::Socket {
            domain,
            kind,
            protocol,
            ..
        } => Some([domain as u32, kind & TYPE_MASK, protocol]),
        _ => None,
    }
}

/// An `IORING_OP_CONNECT`'s destination for a BPF filter, as Linux master
/// gives it (`io_connect_bpf_populate`, 899bea8248ce, not in 7.0): the
/// family, zero-extended, once the address is long enough to hold it;
/// then for IPv4 (16 bytes) the port and address, and for IPv6 (24 bytes,
/// `SIN6_LEN_RFC2133`, since aa5d5f8e5023) the port and the 16 bytes of the
/// address, as they are in the address, in network order. Whatever it does
/// not hold stays zero.
pub(super) fn connect_args(net: &Net) -> Option<[u8; 24]> {
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 10;
    let Op::Connect { raw, .. } = &net.op else {
        return None;
    };
    let mut args = [0; 24];
    let Some(family) = crate::inet::family_of(raw) else {
        return Some(args);
    };
    args[..4].copy_from_slice(&u32::from(family).to_le_bytes());
    let address = match family {
        AF_INET if raw.len() >= 16 => 4..8,
        AF_INET6 if raw.len() >= 24 => 8..24,
        _ => return Some(args),
    };
    args[4..6].copy_from_slice(&raw[2..4]);
    args[8..8 + address.len()].copy_from_slice(&raw[address]);
    Some(args)
}

/// Prepares a socket request from its entry (`io_shutdown_prep`,
/// `io_socket_prep`, `io_accept_prep`, `io_connect_prep` and
/// `io_sendmsg_prep` or `io_recvmsg_prep` with `io_send_setup`), but for
/// what it reads of the caller's memory ([`prepare_memory`]).
pub(super) fn prepare(opcode: u8, sqe_flags: u8, sqe: &[u8]) -> Result<Work, Errno> {
    let fixed = sqe_flags & super::IOSQE_FIXED_FILE != 0;
    let select = sqe_flags & super::IOSQE_BUFFER_SELECT != 0;
    let (off, addr, len, rw_flags) = (
        u64_at(sqe, 8),
        u64_at(sqe, 16),
        u32_at(sqe, 24),
        u32_at(sqe, 28),
    );
    let (ioprio, buf_index, file_index) = (u16_at(sqe, 2), u16_at(sqe, 40), u32_at(sqe, 44));
    let (mut multishot, mut limit) = (false, None);
    let op = match opcode {
        OP_SHUTDOWN => {
            if off != 0 || addr != 0 || rw_flags != 0 || buf_index != 0 || file_index != 0 {
                return Err(Errno::EINVAL);
            }
            Op::Shutdown { how: len }
        }
        // `io_bind_prep`: the address's length is in `addr2`.
        OP_BIND => {
            if len != 0 || buf_index != 0 || rw_flags != 0 || file_index != 0 {
                return Err(Errno::EINVAL);
            }
            Op::Bind {
                addr,
                len: off,
                path: false,
            }
        }
        // `io_listen_prep`.
        OP_LISTEN => {
            if addr != 0 || buf_index != 0 || rw_flags != 0 || file_index != 0 || off != 0 {
                return Err(Errno::EINVAL);
            }
            Op::Listen { backlog: len }
        }
        OP_SOCKET => {
            if addr != 0 || rw_flags != 0 || buf_index != 0 {
                return Err(Errno::EINVAL);
            }
            let kind = off as u32;
            let flags = kind & !0xf;
            if file_index != 0 && flags & SOCK_CLOEXEC != 0 {
                return Err(Errno::EINVAL);
            }
            if flags & !(SOCK_CLOEXEC | SOCK_NONBLOCK) != 0 {
                return Err(Errno::EINVAL);
            }
            Op::Socket {
                domain: int_at(sqe, 4),
                kind,
                protocol: len,
                slot: file_index,
            }
        }
        OP_ACCEPT => {
            if len != 0 || buf_index != 0 {
                return Err(Errno::EINVAL);
            }
            if ioprio & !ACCEPT_FLAGS != 0 {
                return Err(Errno::EINVAL);
            }
            if file_index != 0
                && (rw_flags & SOCK_CLOEXEC != 0
                    || ioprio & ACCEPT_MULTISHOT != 0 && file_index != FILE_INDEX_ALLOC)
            {
                return Err(Errno::EINVAL);
            }
            if rw_flags & !(SOCK_CLOEXEC | SOCK_NONBLOCK) != 0 {
                return Err(Errno::EINVAL);
            }
            multishot = ioprio & ACCEPT_MULTISHOT != 0;
            Op::Accept {
                addr,
                addrlen: off,
                flags: rw_flags,
                iou: ioprio,
                slot: file_index,
            }
        }
        OP_CONNECT => {
            if len != 0 || buf_index != 0 || rw_flags != 0 || file_index != 0 {
                return Err(Errno::EINVAL);
            }
            Op::Connect {
                addr,
                len: off,
                raw: Vec::new(),
                in_progress: false,
                seen_aborted: false,
                buffers: None,
            }
        }
        OP_SEND | OP_RECV | OP_SENDMSG | OP_RECVMSG => {
            let send = matches!(opcode, OP_SEND | OP_SENDMSG);
            let message = matches!(opcode, OP_SENDMSG | OP_RECVMSG);
            // `io_recvmsg_prep` takes no address.
            if !send && off != 0 {
                return Err(Errno::EINVAL);
            }
            if (len as i32) < 0 {
                return Err(Errno::EINVAL);
            }
            if ioprio & !if send { SENDMSG_FLAGS } else { RECVMSG_FLAGS } != 0 {
                return Err(Errno::EINVAL);
            }
            // Only a plain send or receive of one range takes a registered
            // buffer.
            let registered = ioprio & RECVSEND_FIXED_BUF != 0;
            let several = if send {
                SEND_VECTORIZED
            } else {
                RECV_MULTISHOT
            };
            if registered && (message || select || ioprio & (RECVSEND_BUNDLE | several) != 0) {
                return Err(Errno::EINVAL);
            }
            let bundle = ioprio & RECVSEND_BUNDLE != 0;
            let mut msg_flags = if send {
                rw_flags | MSG_NOSIGNAL
            } else {
                rw_flags
            };
            // A bundle sends all it has (`MSG_WAITALL`), but no message.
            if bundle && send {
                if message {
                    return Err(Errno::EINVAL);
                }
                msg_flags |= MSG_WAITALL;
            }
            if !send && ioprio & RECV_MULTISHOT != 0 {
                if !select || msg_flags & MSG_WAITALL != 0 {
                    return Err(Errno::EINVAL);
                }
                // A message's limit is its buffers'.
                if message && file_index != 0 {
                    return Err(Errno::EINVAL);
                }
                multishot = true;
                limit = (file_index != 0).then_some(file_index);
            } else if !send && file_index != 0 {
                // Only a multishot receive takes `optlen`.
                return Err(Errno::EINVAL);
            }
            // `IORING_OP_RECVMSG` takes no bundle.
            if !send && bundle && message {
                return Err(Errno::EINVAL);
            }
            // A message's iovecs are vectored anyway, and a send that
            // selects its buffers takes no others.
            let vectored = ioprio & SEND_VECTORIZED != 0 && !message && !select;
            // `__pad3[0]`, and what a message has none of.
            if send && !message && u16_at(sqe, 46) != 0
                || send && message && (off != 0 || file_index != 0)
            {
                return Err(Errno::EINVAL);
            }
            Op::Transfer {
                send,
                buf: addr,
                len,
                msg_flags,
                flags: ioprio,
                to: (send && off != 0).then(|| (off, u16_at(sqe, 44))),
                group: select.then_some(buf_index),
                done: 0,
                message: message.then(Box::default),
                bundle,
                next: false,
                vector: vectored.then(Vec::new),
                picked: None,
                inq: None,
                retried: None,
                zc: false,
                flushed: false,
                dropped: false,
                registered: registered.then(|| RegisteredBuffer::of(buf_index)),
            }
        }
        // The rest of `io_send_zc_prep`, after the notification: the flags,
        // then `io_send_setup`'s `__pad3[0]`, or for a message no `addr2`
        // or `file_index`. Its `len` is not checked.
        OP_SEND_ZC | OP_SENDMSG_ZC => {
            let message = opcode == OP_SENDMSG_ZC;
            if ioprio & !ZC_FLAGS != 0 {
                return Err(Errno::EINVAL);
            }
            if !message && u16_at(sqe, 46) != 0 || message && (off != 0 || file_index != 0) {
                return Err(Errno::EINVAL);
            }
            Op::Transfer {
                send: true,
                buf: addr,
                len,
                msg_flags: rw_flags | MSG_NOSIGNAL,
                flags: ioprio,
                to: (!message && off != 0).then(|| (off, u16_at(sqe, 44))),
                group: None,
                done: 0,
                message: message.then(Box::default),
                bundle: false,
                next: false,
                vector: (ioprio & SEND_VECTORIZED != 0 && !message).then(Vec::new),
                picked: None,
                inq: None,
                retried: None,
                zc: true,
                flushed: false,
                dropped: false,
                registered: (ioprio & RECVSEND_FIXED_BUF != 0)
                    .then(|| RegisteredBuffer::of(buf_index)),
            }
        }
        _ => return Err(super::EOPNOTSUPP),
    };
    Ok(Work::Net(Box::new(Net {
        fd: int_at(sqe, 4),
        fixed,
        op,
        polled: false,
        found: None,
        multishot,
        limit,
        wait: false,
        layout: None,
        ended: false,
    })))
}

/// What a socket request's preparation reads of the caller's memory: a
/// bind's, a connect's or a send's address (`move_addr_to_kernel`: longer than 128
/// bytes or negative is `EINVAL`, one that cannot be read `EFAULT`), then
/// a buffer that must be in the user half (`import_ubuf`, `EFAULT`), cut
/// to `MAX_RW_COUNT`.
pub(super) fn prepare_memory(c: &Context<'_>, net: &mut Net) -> Result<(), Errno> {
    match &mut net.op {
        Op::Connect { addr, len, raw, .. } => {
            *raw = crate::inet::read_raw(c, *addr, *len)?;
        }
        // `bind`, as it issues, reads them again (a limitation: Linux uses
        // these bytes).
        Op::Bind { addr, len, path } => {
            let raw = crate::inet::read_raw(c, *addr, *len)?;
            // `io_bind_file_create`: a name past `sun_family` that does not
            // start with a zero byte makes a file.
            *path = raw.len() > 2 && raw[..2] == [1, 0] && raw[2] != 0;
        }
        &mut Op::Transfer {
            ref mut len,
            buf,
            to,
            group,
            send,
            ref mut message,
            ref mut vector,
            ref mut registered,
            ..
        } => {
            if let (Some(message), Some(registered)) = (&mut *message, &mut *registered) {
                (**message, registered.page_pieces) = read_registered_message(c, buf)?;
                return Ok(());
            }
            if let Some(message) = message {
                **message = read_message(c, buf, send, group.is_some())?;
                *len = message.iov.first().map_or(0, |&(_, len)| len as u32);
                if net.multishot {
                    net.layout = Some(layout(c, buf)?);
                }
                return Ok(());
            }
            if let Some((at, to_len)) = to {
                crate::inet::read_raw(c, at, u64::from(to_len))?;
            }
            // `io_send_setup`: a registered buffer is looked for as it is
            // sent, for the range or for the `len` iovecs at `buf`, which are
            // read now.
            if let Some(registered) = registered {
                if let Some(vector) = vector {
                    (*vector, registered.page_pieces) =
                        super::registered_entries(c, buf, u64::from(*len))?;
                }
                return Ok(());
            }
            // `io_net_import_vec`: `len` iovecs at `buf`.
            if let Some(vector) = vector {
                *vector = crate::files::iovecs_checked(c.mem, buf, u64::from(*len), |_, _| Ok(()))?;
                return Ok(());
            }
            *len = (*len).min(crate::files::MAX_RW_COUNT as u32);
            if group.is_none() {
                crate::sockets::access_ok_u64(buf, u64::from(*len))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// What the preparation of a message of a registered buffer's pieces reads:
/// the `msghdr` and the address as [`read_message`] does, then the iovecs,
/// whose buffers are looked at only as it is sent (`io_prep_reg_iovec`),
/// and the pieces of pages they may take.
fn read_registered_message(c: &Context<'_>, at: u64) -> Result<(MessageHeader, u64), Errno> {
    let mut header = read_message_name(c, at, true, false)?;
    let [vector, count] = crate::syscalls::read_words::<2>(c.mem, at + 16)?;
    let (entries, page_pieces) = super::registered_entries(c, vector, count)?;
    header.iov = entries;
    Ok((header, page_pieces))
}

/// Finds a send's or a receive's registered buffer, once, and what it moves
/// of it, as offsets into its pages: `addr` and `len`, or the iovecs its
/// message or its `vector` has. The request holds the buffer until it
/// completes, but for a zero-copy send (`zc`), whose notification does.
fn import_registered(
    ring: &Ring,
    zc: bool,
    registered: &mut RegisteredBuffer,
    (buf, len): (u64, u32),
    message: Option<&mut MessageHeader>,
    vector: &mut Option<Vec<(u64, usize)>>,
) -> Result<(), Errno> {
    if registered.found.is_some() {
        return Ok(());
    }
    let node = if zc {
        ring.buffer_slot(registered.index)
    } else {
        ring.buffer_node(registered.index)
    };
    let node = node.ok_or(Errno::EFAULT)?;
    let found = match (message, &mut *vector) {
        (Some(message), _) => {
            let found = super::within_vector(&node, &message.iov, registered.page_pieces)?;
            message.iov = found.pieces;
            message.pinned = Some(Arc::clone(&found.pages));
            found.pages
        }
        (None, Some(vector)) => {
            let found = super::within_vector(&node, vector, registered.page_pieces)?;
            *vector = found.pieces;
            found.pages
        }
        (None, None) => {
            let found = super::within(&node, buf, len)?;
            *vector = Some(found.pieces);
            found.pages
        }
    };
    registered.found = Some((node, found));
    Ok(())
}

/// The pieces of pages a packet holds (`MAX_SKB_FRAGS`).
const PACKET_PIECES: usize = 17;

/// Whether a datagram of `buffers` takes more than [`PACKET_PIECES`] to go
/// without copying: each buffer one for each page it is in. In the caller's
/// memory, one that goes on in the page where the one before ended shares
/// its piece, but not once the packet has them all
/// (`zerocopy_fill_skb_from_iter`); those of a registered buffer at `base`,
/// as offsets in it, never do (`io_sg_from_iter`).
///
/// Linux takes memory of larger pages (`compound_head`) in fewer, where a
/// buffer goes on from one to the next.
fn past_packet(buffers: &[(u64, usize)], base: Option<u64>) -> bool {
    let (mut taken, mut end) = (0, None);
    for &(at, len) in buffers.iter().filter(|&&(_, len)| len != 0) {
        if taken == PACKET_PIECES {
            return true;
        }
        let at = at.wrapping_add(base.unwrap_or(0));
        let start = (at & 0xfff) as usize;
        taken += start.saturating_add(len).div_ceil(0x1000);
        if base.is_none() && start != 0 && end == Some(at) {
            taken -= 1;
        }
        if taken > PACKET_PIECES {
            return true;
        }
        end = Some(at.wrapping_add(len as u64));
    }
    false
}

/// The notification of a zero-copy send whose entry is `sqe`
/// (`io_send_zc_prep`). Its `user_data` is the entry's `addr3`, or the
/// send's own when that is 0. Its result is 0, or with
/// `IORING_SEND_ZC_REPORT_USAGE`, and no
/// other flag it does not know, `IORING_NOTIF_USAGE_ZC_COPIED`, as every
/// send here copies its bytes, as Linux does over loopback and veth
/// (`skb_orphan_frags_rx`), and a send of none was not zero-copy either.
pub(super) fn notification(sqe: &[u8]) -> (u64, i32) {
    let user_data = match u64_at(sqe, 48) {
        0 => u64_at(sqe, 32),
        own => own,
    };
    let ioprio = u16_at(sqe, 2);
    let res = if ioprio & !ZC_FLAGS == 0 && ioprio & SEND_ZC_REPORT_USAGE != 0 {
        NOTIF_USAGE_ZC_COPIED
    } else {
        0
    };
    (user_data, res)
}

/// What a message's preparation reads (`io_msg_copy_hdr`): the `msghdr`
/// (`EFAULT`, `EINVAL`, `EMSGSIZE`), a send's address
/// (`move_addr_to_kernel`, `EFAULT`), and the iovecs (`__import_iovec`); of
/// a receive that selects a buffer, which has one at most (`EINVAL`), the
/// length alone.
fn read_message(
    c: &Context<'_>,
    at: u64,
    send: bool,
    selects: bool,
) -> Result<MessageHeader, Errno> {
    let mut header = read_message_name(c, at, send, !selects)?;
    if selects {
        let [vector, count] = crate::syscalls::read_words::<2>(c.mem, at + 16)?;
        if count > 1 {
            return Err(Errno::EINVAL);
        }
        let len = match count {
            0 => 0,
            _ => crate::syscalls::read_words::<2>(c.mem, vector)?[1],
        };
        header.iov = vec![(0, len as u32 as usize)];
    }
    Ok(header)
}

/// The `msghdr` at `at` and, for a send, its address, with its iovecs if
/// `vectors`.
fn read_message_name(
    c: &Context<'_>,
    at: u64,
    send: bool,
    vectors: bool,
) -> Result<MessageHeader, Errno> {
    let header = crate::sockets::message_header_with(c, at, false, vectors)?;
    if send && let Some((name, len)) = header.name {
        let mut address = vec![0; len];
        c.mem
            .read(GuestAddr(name), &mut address)
            .map_err(|_| Errno::EFAULT)?;
    }
    Ok(header)
}

/// The name's and the control's room in each buffer of a multishot receive
/// of the `msghdr` at `at`, as `io_recvmsg_mshot_prep` takes them: a
/// negative `msg_namelen`, or a header longer than an `int`, is
/// `EOVERFLOW`.
fn layout(c: &Context<'_>, at: u64) -> Result<(u32, u64), Errno> {
    let mut raw = [0; 4];
    c.mem
        .read(GuestAddr(at + 8), &mut raw)
        .map_err(|_| Errno::EFAULT)?;
    let name = i32::from_le_bytes(raw);
    let [control] = crate::syscalls::read_words::<1>(c.mem, at + 40)?;
    let name = u32::try_from(name).map_err(|_| EOVERFLOW)?;
    let whole = (RECVMSG_OUT + u64::from(name)).checked_add(control);
    if whole.is_none_or(|whole| whole > i32::MAX as u64) {
        return Err(EOVERFLOW);
    }
    Ok((name, control))
}

/// What issuing a request came to: a result with its completion's flags
/// and whether it failed (`req_set_fail`), or a wait for the socket's
/// events `mask` (`IOU_RETRY`).
enum Issued {
    Done(i32, u32, bool),
    Again(u32),
}

/// Issues a socket request (`io_issue_sqe`): its result, its completion's
/// flags, whether it failed, or what it waits for.
pub(super) fn run(
    c: &mut Context<'_>,
    ring: &Ring,
    net: &mut Net,
) -> (i32, u32, bool, Option<Waits>) {
    if let Op::Socket {
        domain,
        kind,
        protocol,
        slot,
    } = net.op
    {
        let res = socket(c, ring, domain, kind, protocol, slot);
        return (res, 0, res < 0, None);
    }
    let opened = match net.found.clone() {
        Some(opened) => opened,
        None => match file_of(c, ring, net.fd, net.fixed) {
            Ok(opened) => opened,
            Err(e) => return (-e.0, 0, true, None),
        },
    };
    if net.multishot {
        net.found = Some(opened.clone());
    }
    let file = Arc::clone(&opened.file);
    let nowait = match &net.op {
        Op::Accept { iou, .. } => iou & ACCEPT_DONTWAIT != 0,
        Op::Transfer { msg_flags, .. } => msg_flags & MSG_DONTWAIT != 0,
        _ => false,
    };
    if std::mem::take(&mut net.wait) {
        // `IOU_RETRY`: it waits for its socket, as one that waited before.
        let mask = match net.op {
            Op::Transfer { msg_flags, .. } if msg_flags & MSG_ERRQUEUE != 0 => {
                POLL_IN_EVENTS & !POLLIN
            }
            _ => POLL_IN_EVENTS,
        };
        return (
            0,
            0,
            false,
            Some(Waits {
                file,
                mask: poll_for(mask),
                kept: None,
                found: (opened, None),
                edge: None,
            }),
        );
    }
    let issued = match &mut net.op {
        Op::Shutdown { how } => {
            let res = to_res(crate::sockets::route_file(
                c,
                48,
                [0, u64::from(*how), 0, 0, 0, 0],
                &file,
            ));
            Issued::Done(res, 0, false)
        }
        // `io_bind` and `io_listen`: no socket is `ENOTSOCK`, then the call.
        &mut Op::Bind { addr, len, .. } => Issued::Done(
            to_res(crate::sockets::route_file(
                c,
                49,
                [0, addr, len, 0, 0, 0],
                &file,
            )),
            0,
            false,
        ),
        &mut Op::Listen { backlog } => {
            let backlog = i64::from(backlog as i32) as u64;
            Issued::Done(
                to_res(crate::sockets::route_file(
                    c,
                    50,
                    [0, backlog, 0, 0, 0, 0],
                    &file,
                )),
                0,
                false,
            )
        }
        Op::Accept { .. } => accept(c, ring, net.polled, &net.op, &file),
        Op::Connect { .. } => connect(c, &mut net.op, &file),
        Op::Transfer { .. } => match net.layout {
            Some(layout) => {
                let (issued, ended) = receive_messages(c, ring, net.polled, &net.op, layout, &file);
                net.ended = ended;
                issued
            }
            None if matches!(
                net.op,
                Op::Transfer {
                    send: false,
                    bundle: true,
                    group: Some(_),
                    ..
                }
            ) =>
            {
                let shot = net.multishot.then_some(net.limit);
                let (issued, ended) = receive_bundle(c, ring, net.polled, &mut net.op, shot, &file);
                net.ended = ended && net.multishot;
                issued
            }
            None => transfer(c, ring, net.polled, &mut net.op, &file),
        },
        Op::Socket { .. } => unreachable!(),
    };
    match issued {
        Issued::Done(res, flags, failed) => (res, flags, failed || res < 0, None),
        // `io_queue_async`: one that asked not to wait fails.
        Issued::Again(_) if nowait => (failed(net, Errno::EAGAIN), kept(net), true, None),
        Issued::Again(mask) => (
            0,
            0,
            false,
            Some(Waits {
                file,
                mask: poll_for(mask),
                kept: None,
                found: (opened, None),
                edge: None,
            }),
        ),
    }
}

/// `io_sendrecv_fail`: what a request that fails with `e` gives: the bytes a
/// send or a receive moved before it waited, if it moved any.
pub(super) fn failed(net: &Net, e: Errno) -> i32 {
    match net.op {
        Op::Transfer { done, .. } if done != 0 => done as i32,
        _ => -e.0,
    }
}

/// The completion's flags of a send that fails with the buffers it
/// selected, which it used (`io_put_kbuf`).
pub(super) fn kept(net: &Net) -> u32 {
    match &net.op {
        Op::Transfer {
            picked: Some(picked),
            ..
        } => picked.flags(),
        _ => 0,
    }
}

fn to_res(result: Result<u64, Errno>) -> i32 {
    result.map_or_else(|e| -e.0, |v| v as i32)
}

/// `io_socket`: a descriptor first (`EMFILE`), then the socket, which goes
/// at that descriptor or in registered slot `slot` (one past its index,
/// or a free one with `IORING_FILE_INDEX_ALLOC`).
///
/// The socket is made as the `socket` call makes it, at the lowest free
/// descriptor, from which one for a registered slot goes there: with no
/// descriptor free, that is `EMFILE` too, where Linux needs none.
fn socket(
    c: &mut Context<'_>,
    ring: &Ring,
    domain: i32,
    kind: u32,
    protocol: u32,
    slot: u32,
) -> i32 {
    let a = [
        domain as i64 as u64,
        u64::from(kind),
        u64::from(protocol),
        0,
        0,
        0,
    ];
    if slot == 0 {
        // The lowest free descriptor, which the socket then takes.
        match c.files.reserve(c.group.nofile()) {
            Ok(fd) => c.files.unreserve(fd),
            Err(e) => return -e.0,
        }
    }
    let socket = match crate::sockets::make(c, a) {
        Ok(socket) => socket,
        Err(e) => return -e.0,
    };
    if slot != 0 {
        return install_fixed(
            ring,
            c.files.stamped(Descriptor::unnamed(socket, false)),
            slot,
        );
    }
    to_res(
        c.files
            .install(socket, kind & SOCK_CLOEXEC != 0, c.group.nofile())
            .map(u64::from),
    )
}

/// `io_fixed_fd_install`: `opened` goes in registered slot `slot` (one past
/// its index), emptying it, or in a free one with
/// `IORING_FILE_INDEX_ALLOC`, whose index it gives: with no free slot, or
/// no registered files, that is `ENFILE`; otherwise no registered files
/// are `ENXIO` and a slot past them `EINVAL`. A ring is `EBADF`, and so is
/// a file opened with `O_PATH`, as in Linux master (e49d11587879). The file
/// is let go of on an error.
pub(super) fn install_fixed(ring: &Ring, opened: Descriptor, slot: u32) -> i32 {
    let mut registered = ring
        .files
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let alloc = slot == FILE_INDEX_ALLOC;
    let index = if alloc {
        match registered.as_mut().map(super::Files::free) {
            Some(Ok(index)) => index,
            Some(Err(e)) => return -e.0,
            None => return -super::ENFILE.0,
        }
    } else {
        slot - 1
    };
    if opened.file.as_any().is_some_and(|v| v.is::<Ring>())
        || opened.file.flags() & crate::files::O_PATH != 0
    {
        return -Errno::EBADF.0;
    }
    let Some(files) = registered.as_mut() else {
        return -super::ENXIO.0;
    };
    if index >= files.count {
        return -Errno::EINVAL.0;
    }
    let gone = files.clear(index);
    files.set(index, opened, 0);
    drop(registered);
    ring.put_nodes(gone);
    if alloc { index as i32 } else { 0 }
}

/// `io_accept`: with `IORING_ACCEPT_POLL_FIRST` it waits for a connection
/// first; then a descriptor (`EMFILE`), then the connection
/// ([`crate::sockets::accept_file`]), which goes at that descriptor or in
/// a registered slot ([`install_fixed`]). None waiting, it waits, unless
/// `IORING_ACCEPT_DONTWAIT` (`EAGAIN`). TCP tells whether more wait
/// (`IORING_CQE_F_SOCK_NONEMPTY`), even when the slot fails.
fn accept(
    c: &mut Context<'_>,
    ring: &Ring,
    polled: bool,
    op: &Op,
    file: &Arc<dyn FileHandle>,
) -> Issued {
    let &Op::Accept {
        addr,
        addrlen,
        flags,
        iou,
        slot,
    } = op
    else {
        unreachable!()
    };
    if !polled && iou & ACCEPT_POLL_FIRST != 0 {
        return Issued::Again(POLL_IN_EVENTS);
    }
    let fd = if slot == 0 {
        match c.files.reserve(c.group.nofile()) {
            Ok(fd) => Some(fd),
            Err(e) => return Issued::Done(-e.0, 0, true),
        }
    } else {
        None
    };
    match crate::sockets::accept_file(c, file, addr, addrlen, u64::from(flags), true) {
        Err(e) => {
            if let Some(fd) = fd {
                c.files.unreserve(fd);
            }
            if e == Errno::EAGAIN && iou & ACCEPT_DONTWAIT == 0 {
                return Issued::Again(POLL_IN_EVENTS);
            }
            Issued::Done(-e.0, 0, true)
        }
        Ok((child, more)) => {
            let cflags = if more { CQE_F_SOCK_NONEMPTY } else { 0 };
            let res = match fd {
                Some(fd) => {
                    let cloexec = flags & SOCK_CLOEXEC != 0;
                    c.files
                        .fill(fd, crate::files::Descriptor::unnamed(child, cloexec));
                    fd as i32
                }
                None => install_fixed(
                    ring,
                    c.files.stamped(Descriptor::unnamed(child, false)),
                    slot,
                ),
            };
            Issued::Done(res, cflags, res < 0)
        }
    }
}

/// `io_connect`: once in progress, a socket with an error completes with
/// it (`sock_error`); otherwise it connects without waiting, and waits for
/// the socket to be writable while the connection is in progress
/// (`EINPROGRESS`), on `EAGAIN`, or on its first `ECONNABORTED`. As Linux
/// master, `EAGAIN` from a socket that is nonblocking itself (an AF_UNIX
/// listener's full backlog) completes. Once in progress, `EISCONN` (or
/// `EBADFD`) completes with the socket's error.
fn connect(c: &mut Context<'_>, op: &mut Op, file: &Arc<dyn FileHandle>) -> Issued {
    let Op::Connect {
        addr,
        len,
        raw,
        in_progress,
        seen_aborted,
        buffers,
    } = op
    else {
        unreachable!()
    };
    let buffers = *buffers.get_or_insert_with(|| c.files.readiness.buffers.defaults());
    let sock_error = || {
        let res = crate::sockets::take_error(file);
        Issued::Done(res, 0, res < 0)
    };
    if *in_progress && crate::aio::polled(file).0 & POLLERR != 0 {
        return sock_error();
    }
    let result = crate::sockets::connect_file(c, file, raw, *addr, *len, true, buffers);
    match result {
        Err(EINPROGRESS) => {
            *in_progress = true;
            return Issued::Again(POLL_OUT_EVENTS);
        }
        Err(ECONNABORTED) => {
            if !*seen_aborted {
                *seen_aborted = true;
                return Issued::Again(POLL_OUT_EVENTS);
            }
        }
        Err(Errno::EAGAIN) if file.flags() & O_NONBLOCK == 0 => {
            return Issued::Again(POLL_OUT_EVENTS);
        }
        Err(EISCONN | EBADFD) if *in_progress => {
            return sock_error();
        }
        _ => {}
    }
    let res = to_res(result);
    Issued::Done(res, 0, res < 0)
}

/// `io_send` and `io_recv`: with `IORING_RECVSEND_POLL_FIRST` it waits for
/// the socket first; then it sends or receives without waiting
/// (`MSG_DONTWAIT`) at most once (`sendto`, `recvfrom`), and waits for the
/// socket on `EAGAIN`. With `MSG_WAITALL`, a stream or sequenced-packet
/// socket that moved fewer bytes than were left waits to move the rest
/// (`io_net_retry`, `done_io`); any other short transfer fails, and so does
/// a receive whose message or ancillary data was cut. A receive
/// may select a provided buffer first (`ENOBUFS`), which goes back to its
/// group when the receive waits or moved nothing (`io_kbuf_recycle`, as
/// Linux master has it), and tells whether more waits to be read
/// ([`crate::sockets::inq_hint`]). One with `MSG_WAITALL` that filled some
/// of it uses it then, a ring's leaving the head (`io_net_kbuf_recyle`),
/// and waits to fill the rest, keeping it; its completion names it. One of
/// a ring with `IOU_PBUF_RING_INC` ends short instead, as Linux master has
/// it since 8444de681a17 (`io_net_kbuf_can_retry`). A message longer than
/// the buffer uses the bytes it filled, whatever length `MSG_TRUNC` tells.
///
/// A send checks for a socket first (`ENOTSOCK`), and so does a receive,
/// as Linux master has it (Linux 7.0 waits first with
/// `IORING_RECVSEND_POLL_FIRST`).
fn transfer(
    c: &mut Context<'_>,
    ring: &Ring,
    polled: bool,
    op: &mut Op,
    file: &Arc<dyn FileHandle>,
) -> Issued {
    let Op::Transfer {
        send,
        buf,
        len,
        msg_flags,
        flags,
        to,
        group,
        done,
        message,
        bundle,
        next,
        vector,
        picked,
        zc,
        flushed,
        dropped,
        registered,
        ..
    } = op
    else {
        unreachable!()
    };
    let send = *send;
    let mask = if send {
        POLL_OUT_EVENTS
    } else if *msg_flags & MSG_ERRQUEUE != 0 {
        // `REQ_F_CLEAR_POLLIN`.
        POLL_IN_EVENTS & !POLLIN
    } else {
        POLL_IN_EVENTS
    };
    if !crate::sockets::is_socket(file) {
        return Issued::Done(-Errno(88).0, 0, true);
    }
    // Only TCP and UDP send without copying (`SOCK_SUPPORT_ZC`).
    if *zc && crate::inet::of(file).is_none() {
        return Issued::Done(-super::EOPNOTSUPP.0, 0, true);
    }
    if !polled && *flags & RECVSEND_POLL_FIRST != 0 {
        return Issued::Again(mask);
    }
    if let Some(registered) = &mut *registered
        && let Err(e) = import_registered(
            ring,
            *zc,
            registered,
            (*buf, *len),
            message.as_deref_mut(),
            vector,
        )
    {
        return Issued::Done(-e.0, 0, true);
    }
    let pinned = registered
        .as_ref()
        .and_then(|registered| registered.found.as_ref())
        .map(|(_, pages)| Arc::clone(pages));
    let call_flags = *msg_flags | MSG_DONTWAIT;
    // A receive that waits for the rest of its buffer keeps it.
    let chosen = match *group {
        Some(bgid) if !send && picked.is_none() => match select(ring, bgid, *len, true) {
            Ok(chosen) => Some(chosen),
            Err(e) => return Issued::Done(-e.0, 0, true),
        },
        _ => None,
    };
    // A send selects its buffers once, and keeps them while it waits
    // (`io_do_buffer_select`).
    if send
        && let Some(bgid) = *group
        && picked.is_none()
    {
        match super::select_send(ring, bgid, *len, *bundle) {
            Ok(chosen) => *picked = Some(chosen),
            Err(e) => return Issued::Done(-e.0, 0, true),
        }
    }
    if let Some((chosen, flags)) = chosen.as_ref().and_then(|c| Some((c, c.refused()?))) {
        // Only a plain receive gives it back.
        let flags = if message.is_some() {
            flags
        } else {
            recycle(ring, chosen);
            0
        };
        return Issued::Done(-super::ENOBUFS.0, flags, true);
    }
    let pieces = match (&*picked, &*vector) {
        (Some(picked), _) => Some(picked.pieces.clone()),
        (None, Some(vector)) => Some(vector.clone()),
        _ => None,
    };
    let (at, count) = match (&chosen, &pieces) {
        (Some(chosen), _) => (
            chosen.addr,
            chosen.len.min(crate::files::MAX_RW_COUNT as u32),
        ),
        (None, Some(pieces)) if pieces.len() == 1 && pinned.is_none() => {
            (pieces[0].0, pieces[0].1 as u32)
        }
        _ => (*buf, *len),
    };
    // A send of several buffers goes as a message of them, and so does one
    // of a registered buffer, whose pages the message has.
    let several = pieces.filter(|pieces| pieces.len() != 1 || pinned.is_some());
    if let Some(message) = message
        && chosen.is_some()
    {
        message.iov = vec![(at, count as usize)];
    }
    let total = match (&*message, &several) {
        (Some(message), _) => message.iov.iter().map(|&(_, len)| len as u64).sum(),
        (None, Some(pieces)) => pieces.iter().map(|&(_, len)| len as u64).sum(),
        (None, None) => u64::from(count),
    };
    let whole = *msg_flags & MSG_WAITALL != 0;
    // A receive with ancillary data is not gone on with.
    let wanted = match message {
        Some(message) if !send && message.control_len != 0 => 0,
        _ if whole => total,
        _ => 0,
    };
    // Whether a message was cut, which fails a receive of the whole:
    // `MSG_TRUNC` has it tell its length.
    let lengths = whole && !send && message.is_none() && !crate::sockets::is_byte_stream(file);
    let asked = if lengths {
        call_flags | MSG_TRUNC
    } else {
        call_flags
    };
    let mut cut = false;
    // A datagram's packet holds so many pieces of pages. One range of at
    // most 65507 bytes never has more.
    let past_packet = *zc && !crate::sockets::is_stream(file) && {
        let pieces = match (&*message, &several) {
            (Some(message), _) => message.iov.as_slice(),
            (None, Some(pieces)) => pieces,
            (None, None) => &[],
        };
        let found = registered.as_ref().and_then(|r| r.found.as_ref());
        let base = found.and_then(|(node, _)| node.buffer()).map(|b| b.base);
        past_packet(pieces, base)
    };
    crate::sockets::refused_for_pieces();
    let result = if let Some(message) = message {
        message.past_packet = past_packet;
        let a = [0, *buf, u64::from(asked), 0, 0, 0];
        let result = crate::sockets::with_header(*buf, message, || {
            crate::sockets::route_file(c, if send { 46 } else { 47 }, a, file)
        });
        if whole && !send && result.is_ok() {
            let mut flags = [0; 4];
            cut = c
                .mem
                .read(GuestAddr(buf.wrapping_add(48)), &mut flags)
                .is_ok()
                && u32::from_le_bytes(flags) & (MSG_TRUNC | MSG_CTRUNC) != 0;
        }
        result
    } else if let Some(pieces) = several {
        // A send of several buffers, or either of a registered one.
        let name = to.filter(|&(_, len)| len != 0);
        let name = name.map(|(at, len)| (at, usize::from(len)));
        let mut header = MessageHeader::of_send(name, pieces);
        header.pinned = pinned;
        header.past_packet = past_packet;
        let a = [0, *buf, u64::from(asked), 0, 0, 0];
        let number = if send { 46 } else { 47 };
        let (result, _) = crate::sockets::with_shadow_header(*buf, &header, 0, || {
            crate::sockets::route_file(c, number, a, file)
        });
        result
    } else {
        let (to_at, to_len) = to.map_or((0, 0), |(at, len)| (at, u64::from(len)));
        let a = [0, at, u64::from(count), u64::from(asked), to_at, to_len];
        crate::sockets::route_file(c, if send { 44 } else { 45 }, a, file)
    };
    let result = match result {
        Ok(n) if lengths && n > total => {
            cut = true;
            let told = *msg_flags & MSG_TRUNC != 0;
            Ok(if told { n } else { total })
        }
        result => result,
    };
    let inq = if send || result.is_err() {
        None
    } else {
        crate::sockets::inq_hint(file)
    };
    let mut failed = false;
    if result.as_ref().map_or(true, |&n| n < wanted) {
        match result {
            Err(Errno::EAGAIN) => {
                if let Some(chosen) = &chosen {
                    recycle(ring, chosen);
                }
                // `unix_dgram_sendmsg` takes the data before it finds the
                // receiver's queue full, and nothing takes it back
                // (`io_write` does, `iov_iter_restore`): what goes as it
                // tries again is empty.
                let datagram =
                    crate::sockets::endpoint(file).is_some() && !crate::sockets::is_stream(file);
                if send && datagram && !crate::sockets::out_of_room(file) {
                    match (message, picked, vector) {
                        (Some(message), ..) => message.iov.clear(),
                        (None, Some(picked), _) => picked.pieces.clear(),
                        (None, None, Some(vector)) => vector.clear(),
                        (None, None, None) => *len = 0,
                    }
                }
                return Issued::Again(mask);
            }
            Ok(n)
                if n > 0
                    && crate::sockets::is_stream(file)
                    && chosen.as_ref().is_none_or(Chosen::can_wait) =>
            {
                // A selected buffer is used now, and kept as it is left.
                if let Some(chosen) = &chosen {
                    give_back(ring, chosen, &Ok(n));
                    *picked = Some(Picked {
                        bid: chosen.bid,
                        pieces: vec![(at, count as usize)],
                        more: false,
                        emptied: false,
                        cut: false,
                    });
                }
                if let (Some(_), Some(picked)) = (&message, &mut *picked) {
                    advance(&mut picked.pieces, n);
                }
                match (message, picked, vector) {
                    (Some(message), ..) => go_on(message, n, send),
                    (None, Some(picked), _) => advance(&mut picked.pieces, n),
                    (None, None, Some(vector)) => advance(vector, n),
                    (None, None, None) => {
                        *buf = buf.wrapping_add(n);
                        *len -= n as u32;
                    }
                }
                *done += n;
                return Issued::Again(mask);
            }
            _ => failed = true,
        }
    } else if cut {
        failed = true;
    }
    *flushed = *zc;
    // A packet that was made and freed unsent counts as one not copied, as
    // one the socket refused for its pieces; data that cannot be read is
    // found as it goes in one, unless the datagram is copied as more may be
    // added to it.
    let refused = crate::sockets::refused_for_pieces();
    *dropped = match result {
        Err(EMSGSIZE) => refused,
        Err(Errno::EFAULT) => {
            *zc && *done == 0 && (crate::sockets::is_stream(file) || *msg_flags & MSG_MORE == 0)
        }
        _ => false,
    };
    let res = match result {
        Ok(n) => (n + *done) as i32,
        Err(_) if *done != 0 => *done as i32,
        Err(e) => -e.0,
    };
    let mut cflags = 0;
    if let Some(chosen) = &chosen {
        if res <= 0 {
            recycle(ring, chosen);
        } else {
            let filled = (res as u64).min(u64::from(count));
            cflags |= give_back(ring, chosen, &Ok(filled));
        }
    }
    if let Some(picked) = &*picked {
        cflags |= picked.flags();
    }
    // `io_send_finish`: a bundle posts what it sent and goes on, unless it
    // sent nothing, took its group's last buffers or waited.
    if *bundle {
        *next = res > 0 && !picked.as_ref().is_some_and(|picked| picked.emptied) && !polled;
    }
    if inq.is_some_and(|inq| inq > 0) {
        cflags |= CQE_F_SOCK_NONEMPTY;
    }
    Issued::Done(res, cflags, failed)
}

/// `io_recv` with `IORING_RECVSEND_BUNDLE` and a selected buffer, and
/// whether that ends a multishot one, as the group's last buffers
/// ([`super::Received::emptied`]), the stream's end and an error do. Each
/// try takes buffers for its length, or what the
/// socket said it has (`msg_inq`) when it asks for none, no more than a
/// multishot receive has left ([`super::select_receive`]), receives to
/// them, and uses the ones it filled ([`super::put_received`]). Once, if
/// it filled them all, the socket has more and the first was not cut, it
/// tries again for that much and adds it to the same completion, which
/// names the first buffer, and has `IORING_CQE_F_BUF_MORE` as the last try
/// left its last one. What it may take in all counts down with each try
/// (`mshot_total_len`): `shot` is what a multishot one has left, if it has
/// such a limit. Nothing to read gives the buffers back and
/// waits, keeping what it received, and, after it tried again, the first
/// buffers' flags, so that it does not try again.
///
/// With `MSG_WAITALL` a try that fills fewer bytes than its buffers have
/// fails, but on a stream or sequenced-packet socket it uses them then and
/// waits to fill the rest, keeping them, as [`transfer`] does. Several
/// buffers of a ring, or one of a ring with `IOU_PBUF_RING_INC`, end short
/// instead ([`super::Received::can_wait`]). A message cut fails it too.
fn receive_bundle(
    c: &mut Context<'_>,
    ring: &Ring,
    polled: bool,
    op: &mut Op,
    shot: Option<Option<u32>>,
    file: &Arc<dyn FileHandle>,
) -> (Issued, bool) {
    let Op::Transfer {
        len,
        msg_flags,
        flags,
        group: Some(bgid),
        done,
        picked,
        inq,
        retried: kept,
        ..
    } = op
    else {
        unreachable!()
    };
    let mask = if *msg_flags & MSG_ERRQUEUE != 0 {
        POLL_IN_EVENTS & !POLLIN
    } else {
        POLL_IN_EVENTS
    };
    if !crate::sockets::is_socket(file) {
        return (Issued::Done(-Errno(88).0, 0, true), false);
    }
    if !polled && *flags & RECVSEND_POLL_FIRST != 0 {
        return (Issued::Again(mask), false);
    }
    let whole = *msg_flags & MSG_WAITALL != 0;
    // Whether a message was cut: `MSG_TRUNC` has it tell its length.
    let lengths = whole && !crate::sockets::is_byte_stream(file);
    let asked = u64::from(*msg_flags | MSG_DONTWAIT | if lengths { MSG_TRUNC } else { 0 });
    let mut want = if kept.is_some() {
        inq.unwrap_or(0)
    } else {
        *len
    };
    let mut cflags = kept.or_else(|| picked.as_ref().map(Picked::flags));
    let mut retried = kept.is_some();
    let left = |done: u64| {
        shot.flatten()
            .map(|limit| u64::from(limit).saturating_sub(done) as u32)
    };
    loop {
        // What it waited to fill the rest of, or new buffers.
        let held = picked.take();
        let received = match &held {
            Some(_) => None,
            None => {
                let mut max = if want != 0 {
                    want
                } else {
                    inq.filter(|&inq| inq > 1).unwrap_or(0)
                };
                if let Some(left) = left(*done).filter(|&left| left != 0) {
                    max = if max == 0 { left } else { max.min(left) };
                }
                match super::select_receive(ring, *bgid, max) {
                    Ok(received) => Some(received),
                    Err(e) => {
                        *inq = None;
                        let res = if *done != 0 { *done as i32 } else { -e.0 };
                        return (Issued::Done(res, cflags.unwrap_or(0), true), true);
                    }
                }
            }
        };
        let pieces = match (&held, &received) {
            (Some(held), _) => held.pieces.clone(),
            (None, Some(received)) => received.pieces.clone(),
            (None, None) => unreachable!(),
        };
        let room: u64 = pieces.iter().map(|&(_, size)| size as u64).sum();
        let result = if let [(at, size)] = pieces[..] {
            let a = [0, at, size as u64, asked, 0, 0];
            crate::sockets::route_file(c, 45, a, file)
        } else {
            let header = MessageHeader::of_send(None, pieces.clone());
            let a = [0, 0, asked, 0, 0, 0];
            crate::sockets::with_shadow_header(0, &header, 0, || {
                crate::sockets::route_file(c, 47, a, file)
            })
            .0
        };
        *inq = match result {
            Ok(_) => crate::sockets::inq_hint(file).map(|n| n.min(u32::MAX as usize) as u32),
            Err(_) => None,
        };
        let told = match result {
            Ok(n) => n,
            Err(e) => {
                // New buffers go back, unless it fails after it received;
                // kept ones stay kept.
                match &received {
                    Some(received) if e == Errno::EAGAIN || *done == 0 => {
                        super::put_received(ring, received, 0);
                    }
                    Some(_) => {}
                    None => *picked = held,
                }
                if e == Errno::EAGAIN {
                    if retried {
                        *kept = cflags;
                    }
                    return (Issued::Again(mask), false);
                }
                let res = if *done != 0 { *done as i32 } else { -e.0 };
                return (Issued::Done(res, cflags.unwrap_or(0), true), true);
            }
        };
        // A message longer than the buffers fills them, and is cut; its
        // whole length counts only when the caller asked for it.
        let cut = lengths && told > room;
        let n = if *msg_flags & MSG_TRUNC != 0 {
            told
        } else {
            told.min(room)
        };
        let short = whole && n < room;
        // `io_net_retry`: one that filled its buffers in part waits for the
        // rest, keeping them.
        let waits = short
            && n > 0
            && crate::sockets::is_stream(file)
            && received.as_ref().is_none_or(super::Received::can_wait);
        let these = match &received {
            Some(received) if n == 0 && *done != 0 => received.unused(),
            Some(received) => super::put_received(ring, received, n.min(room)),
            None => held.as_ref().map_or(0, Picked::flags),
        };
        // The first try's buffer, and whether the last left some.
        let flags = match cflags {
            Some(first) => first & !super::CQE_F_BUF_MORE | these & super::CQE_F_BUF_MORE,
            None => these,
        };
        let emptied = held.as_ref().map_or_else(
            || {
                let received = received.as_ref();
                received.is_some_and(|received| received.emptied(ring))
            },
            |held| held.emptied,
        );
        let partial = held.as_ref().map_or_else(
            || received.as_ref().is_some_and(|received| received.cut),
            |held| held.cut,
        );
        if waits {
            let mut left = pieces;
            advance(&mut left, n);
            let bid = match (&held, &received) {
                (Some(held), _) => held.bid,
                (None, Some(received)) => received.bid,
                (None, None) => unreachable!(),
            };
            *picked = Some(Picked {
                bid,
                pieces: left,
                more: false,
                emptied,
                cut: partial,
            });
            *done += n;
            if retried {
                *kept = Some(flags & !super::CQE_F_BUF_MORE);
            }
            return (Issued::Again(mask), false);
        }
        *done += n;
        let failed = short || cut;
        if emptied {
            let res = *done as i32;
            return (Issued::Done(res, flags | nonempty(*inq), failed), true);
        }
        // `IORING_RECV_MSHOT_CAP`: a multishot receive that took its length.
        let capped = shot.is_some() && *len != 0 && *done >= u64::from(*len);
        // `IORING_RECV_MSHOT_DONE`: one that took all it may.
        let over = left(*done) == Some(0);
        let more = inq.is_some_and(|inq| inq > 1);
        // TCP skips the bytes with `MSG_TRUNC`, and fills nothing.
        let full = n == room && (*msg_flags & MSG_TRUNC == 0 || crate::inet::of(file).is_none());
        if !retried && !partial && !capped && !over && more && n > 0 && full {
            retried = true;
            cflags = Some(flags & !super::CQE_F_BUF_MORE);
            want = inq.unwrap_or(0);
            continue;
        }
        let res = *done as i32;
        return (Issued::Done(res, flags | nonempty(*inq), failed), n == 0);
    }
}

/// `IORING_CQE_F_SOCK_NONEMPTY` for a socket that has more to read.
fn nonempty(inq: Option<u32>) -> u32 {
    if inq.is_some_and(|inq| inq > 0) {
        CQE_F_SOCK_NONEMPTY
    } else {
        0
    }
}

/// A multishot receive of a message (`io_recvmsg` with
/// `io_recvmsg_prep_multishot` and `io_recvmsg_multishot`), and whether it
/// ended: the buffer it selects (`ENOBUFS`) has its name, its control and
/// its bytes after a `struct io_uring_recvmsg_out` (`EFAULT` for a buffer
/// shorter than all but the bytes), which tells their lengths, the
/// message's whole one, and its flags. The caller's `msghdr` is not
/// written. Its result is the buffer's bytes used; the end of the stream
/// (no bytes) or an error ends it.
fn receive_messages(
    c: &mut Context<'_>,
    ring: &Ring,
    polled: bool,
    op: &Op,
    (name_room, control_len): (u32, u64),
    file: &Arc<dyn FileHandle>,
) -> (Issued, bool) {
    let &Op::Transfer {
        buf,
        len,
        msg_flags,
        flags,
        group: Some(bgid),
        ..
    } = op
    else {
        unreachable!()
    };
    let mask = if msg_flags & MSG_ERRQUEUE != 0 {
        POLL_IN_EVENTS & !POLLIN
    } else {
        POLL_IN_EVENTS
    };
    if !crate::sockets::is_socket(file) {
        return (Issued::Done(-Errno(88).0, 0, true), true);
    }
    if !polled && flags & RECVSEND_POLL_FIRST != 0 {
        return (Issued::Again(mask), false);
    }
    let chosen = match select(ring, bgid, len, true) {
        Ok(chosen) => chosen,
        Err(e) => return (Issued::Done(-e.0, 0, true), true),
    };
    if let Some(flags) = chosen.refused() {
        return (Issued::Done(-super::ENOBUFS.0, flags, true), true);
    }
    let room = u64::from(chosen.len.min(crate::files::MAX_RW_COUNT as u32));
    let head = RECVMSG_OUT + u64::from(name_room) + control_len;
    if room < head {
        recycle(ring, &chosen);
        return (Issued::Done(-Errno::EFAULT.0, 0, true), true);
    }
    let name = chosen.addr + RECVMSG_OUT;
    let control = name + u64::from(name_room);
    let payload = room - head;
    let header = MessageHeader::of_buffer(
        name,
        name_room as usize,
        (control + control_len, payload as usize),
        if control_len == 0 { 0 } else { control },
        control_len,
    );
    let a = [0, buf, u64::from(msg_flags | MSG_DONTWAIT), 0, 0, 0];
    let (result, raw) = crate::sockets::with_shadow_header(buf, &header, name_room, || {
        crate::sockets::route_file(c, 47, a, file)
    });
    let written = result.and_then(|n| {
        let word = |at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap_or_default());
        let out = [
            if name_room == 0 { 0 } else { word(8) },
            word(40),
            n as u32,
            word(48) & !MSG_CMSG_COMPAT,
        ];
        let bytes: Vec<u8> = out.iter().flat_map(|v| v.to_le_bytes()).collect();
        c.mem
            .write(GuestAddr(chosen.addr), &bytes)
            .map_err(|_| Errno::EFAULT)?;
        Ok(n)
    });
    let n = match written {
        Ok(n) => n,
        Err(e) => {
            recycle(ring, &chosen);
            if e == Errno::EAGAIN {
                return (Issued::Again(mask), false);
            }
            return (Issued::Done(-e.0, 0, true), true);
        }
    };
    let res = head + n.min(payload);
    let mut cflags = give_back(ring, &chosen, &Ok(res));
    if crate::sockets::inq_hint(file).is_some_and(|inq| inq > 0) {
        cflags |= CQE_F_SOCK_NONEMPTY;
    }
    (Issued::Done(res as i32, cflags, false), n == 0)
}

/// What is left of a message after `n` bytes of it, a send's without its
/// ancillary data, which went, and a receive's without its name, which
/// the first part filled in: as in Linux master since bbdf19889585, the
/// tries after leave `msg_name` and `msg_namelen` alone.
fn go_on(message: &mut MessageHeader, n: u64, send: bool) {
    advance(&mut message.iov, n);
    if send {
        (message.control, message.control_len) = (0, 0);
    } else {
        (message.name, message.has_name) = (None, false);
    }
}

/// What is left of `pieces` once `n` bytes of them went.
fn advance(pieces: &mut Vec<(u64, usize)>, n: u64) {
    let mut n = n as usize;
    pieces.retain_mut(|(base, len)| {
        let here = n.min(*len);
        *base = base.wrapping_add(here as u64);
        *len -= here;
        n -= here;
        *len != 0
    });
}

/// `io_kbuf_recycle`: a provided buffer goes back to the front of its
/// group, whole; a ring's, which a socket's receive uses only once it is
/// done, stays at the ring's head.
pub(super) fn recycle(ring: &Ring, chosen: &Chosen) {
    if chosen.ring {
        return;
    }
    let mut lists = ring
        .buffer_lists
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(super::BufferList::Provided(list)) = lists.get_mut(&chosen.bgid) {
        list.push_front(super::Provided {
            addr: chosen.addr,
            len: chosen.size,
            bid: chosen.bid,
        });
    }
}
