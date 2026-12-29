//! `IORING_OP_MSG_RING`, as Linux 7.0's `io_uring/msg_ring.c` behaves: a
//! request that posts a completion to another ring (`IORING_MSG_DATA`) or
//! gives it one of this ring's registered files (`IORING_MSG_SEND_FD`), and
//! `IORING_REGISTER_SEND_MSG_RING`, the data message without a ring of its
//! own (`io_uring_sync_msg_ring`).
//!
//! A message to a ring with `IORING_SETUP_DEFER_TASKRUN` goes to that ring's
//! own task work (`task_complete`): its completion is posted once the ring
//! runs its work. A file sent to such a ring goes in at once here, where
//! Linux installs it as task work of the ring's submitter, which is the same
//! for a thread that sends to its own other ring.

use std::sync::Arc;

use paludarium_types::Errno;

use super::register::EBADFD;
use super::{
    CQE_F_32, Deferred, Ring, SETUP_CQE_MIXED, SETUP_CQE32, SETUP_DEFER_TASKRUN, Work, add_work,
    downcast, own_file, u16_at, u32_at, u64_at,
};
use crate::syscalls::Context;
use paludarium_host::FileHandle;

pub(super) const OP_MSG_RING: u8 = 40;
const MSG_DATA: u64 = 0;
const MSG_SEND_FD: u64 = 1;
/// `IORING_MSG_RING_CQE_SKIP`: a sent file posts no completion to the
/// target.
const CQE_SKIP: u32 = 1 << 0;
/// `IORING_MSG_RING_FLAGS_PASS`: the target's completion takes the flags in
/// `file_index`.
const FLAGS_PASS: u32 = 1 << 1;

/// A message, as `__io_msg_ring_prep` reads it from its entry.
pub(super) struct Msg {
    /// The target ring's descriptor, or registered slot with `fixed`.
    fd: i32,
    fixed: bool,
    /// The target's completion's `user_data` (`off`) and result (`len`).
    user_data: u64,
    len: u32,
    /// `IORING_MSG_DATA` or `IORING_MSG_SEND_FD` (`addr`).
    cmd: u64,
    /// The registered slot of the file to send (`addr3`).
    src: u32,
    /// The target's slot for it, one past its index or
    /// `IORING_FILE_INDEX_ALLOC`; or the completion's flags with
    /// `IORING_MSG_RING_FLAGS_PASS` (`file_index`).
    dst: u32,
    flags: u32,
}

/// `__io_msg_ring_prep`: no `buf_index` or personality, and only its two
/// flags (`EINVAL`).
fn read(sqe: &[u8]) -> Result<Msg, Errno> {
    if u16_at(sqe, 40) != 0 || u16_at(sqe, 42) != 0 {
        return Err(Errno::EINVAL);
    }
    let flags = u32_at(sqe, 28);
    if flags & !(CQE_SKIP | FLAGS_PASS) != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(Msg {
        fd: u32_at(sqe, 4) as i32,
        fixed: sqe[1] & super::IOSQE_FIXED_FILE != 0,
        user_data: u64_at(sqe, 8),
        len: u32_at(sqe, 24),
        cmd: u64_at(sqe, 16),
        src: u64_at(sqe, 48) as u32,
        dst: u32_at(sqe, 44),
        flags,
    })
}

pub(super) fn prepare(sqe: &[u8]) -> Result<Work, Errno> {
    Ok(Work::Msg(Box::new(read(sqe)?)))
}

/// `io_msg_ring`: a target file that is no ring is `EBADFD`; then the
/// message. It gives the result, and whether it fails its link, as any
/// error does.
pub(super) fn run(c: &mut Context<'_>, ring: &Ring, msg: &Msg) -> (i32, bool) {
    let found = match own_file(c, ring, msg.fd, msg.fixed) {
        Ok(found) => found,
        Err(e) => return (-e.0, true),
    };
    let done = match downcast(&found.file) {
        Err(_) => Err(EBADFD),
        Ok(target) => match msg.cmd {
            MSG_DATA => data(c, &found.file, target, msg),
            MSG_SEND_FD => send_fd(c, ring, &found.file, target, msg),
            _ => Err(Errno::EINVAL),
        },
    };
    match done {
        Ok(res) => (res as i32, false),
        Err(e) => (-e.0, true),
    }
}

/// `__io_msg_ring_data`: no source slot, and only `IORING_MSG_RING_FLAGS_PASS`
/// (`EINVAL`), without which no `file_index`; a target not enabled yet is
/// `EBADFD`, and passing `IORING_CQE_F_32` to one without 32-byte completions
/// `EINVAL` (Linux master's 15cd3ccf9b17). The completion goes to the target's own task work with
/// `IORING_SETUP_DEFER_TASKRUN`, else in at once, to its overflow if its
/// queue is full (`io_post_aux_cqe`).
fn data(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    target: &Ring,
    msg: &Msg,
) -> Result<u64, Errno> {
    if msg.src != 0 || msg.flags & !FLAGS_PASS != 0 {
        return Err(Errno::EINVAL);
    }
    if msg.flags & FLAGS_PASS == 0 && msg.dst != 0 {
        return Err(Errno::EINVAL);
    }
    if target.disabled.load(std::sync::atomic::Ordering::Acquire) {
        return Err(EBADFD);
    }
    let flags = if msg.flags & FLAGS_PASS != 0 {
        msg.dst
    } else {
        0
    };
    if flags & CQE_F_32 != 0 && target.flags & (SETUP_CQE32 | SETUP_CQE_MIXED) == 0 {
        return Err(Errno::EINVAL);
    }
    let (user_data, res) = (msg.user_data, msg.len as i32);
    if target.flags & SETUP_DEFER_TASKRUN != 0 {
        let work = Deferred::Post {
            user_data,
            res,
            flags,
        };
        add_work(
            &c.processes.io_uring,
            file,
            target,
            c.inbox,
            Some(&target.hub),
            work,
        );
    } else {
        post(c, file, target, user_data, res, flags);
    }
    Ok(0)
}

/// `io_msg_send_fd`: no `len` and not to its own ring (`EINVAL`), a target
/// not enabled yet is `EBADFD`, then this ring's registered file at the
/// source slot (`EBADF` for none), which goes in the target's registered
/// files as an open does (`__io_fixed_fd_install`), and unless
/// `IORING_MSG_RING_CQE_SKIP` a completion there with the result.
fn send_fd(
    c: &mut Context<'_>,
    ring: &Ring,
    file: &Arc<dyn FileHandle>,
    target: &Ring,
    msg: &Msg,
) -> Result<u64, Errno> {
    if msg.len != 0 || std::ptr::eq(ring, target) {
        return Err(Errno::EINVAL);
    }
    if target.disabled.load(std::sync::atomic::Ordering::Acquire) {
        return Err(EBADFD);
    }
    let sent = ring
        .files
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .and_then(|files| files.slots.get(&msg.src).cloned())
        .and_then(|node| node.file().cloned())
        .ok_or(Errno::EBADF)?;
    let res = super::net::install_fixed(target, sent, msg.dst);
    if res < 0 {
        return Err(Errno(-res));
    }
    if msg.flags & CQE_SKIP == 0 {
        post(c, file, target, msg.user_data, res, 0);
    }
    Ok(res as u64)
}

/// Posts a completion to `target` (`io_post_aux_cqe`), which counts for its
/// timeouts.
fn post(
    c: &Context<'_>,
    file: &Arc<dyn FileHandle>,
    target: &Ring,
    user_data: u64,
    res: i32,
    flags: u32,
) {
    target.post_now(user_data, res, flags);
    super::timeout::flush(&c.processes.io_uring, file, target, None);
}

/// `IORING_REGISTER_SEND_MSG_RING` (`io_uring_register_send_msg_ring`): an
/// argument and one entry (`EINVAL`), read whole (`EFAULT`), with no flags
/// and of `IORING_OP_MSG_RING` (`EINVAL`), which `__io_msg_ring_prep`
/// checks and which must be `IORING_MSG_DATA` (`EINVAL`); then its
/// descriptor (`EBADF`), a ring (`EBADFD`), and the data message.
pub(super) fn register_send(c: &mut Context<'_>, arg: u64, count: u32) -> Result<u64, Errno> {
    if arg == 0 || count != 1 {
        return Err(Errno::EINVAL);
    }
    let mut sqe = [0u8; 64];
    c.mem
        .read(paludarium_types::GuestAddr(arg), &mut sqe)
        .map_err(|_| Errno::EFAULT)?;
    if sqe[1] != 0 || sqe[0] != OP_MSG_RING {
        return Err(Errno::EINVAL);
    }
    super::register::check_blind(c, &sqe)?;
    let msg = read(&sqe)?;
    if msg.cmd != MSG_DATA {
        return Err(Errno::EINVAL);
    }
    if msg.fd < 0 {
        return Err(Errno::EBADF);
    }
    let found = c.files.descriptor(msg.fd as u64)?;
    if found.file.flags() & 0o10000000 != 0 {
        return Err(Errno::EBADF);
    }
    let target = downcast(&found.file).map_err(|_| EBADFD)?;
    data(c, &found.file, target, &msg)
}
