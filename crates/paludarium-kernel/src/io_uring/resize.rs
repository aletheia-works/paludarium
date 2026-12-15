//! `IORING_REGISTER_RESIZE_RINGS`, as Linux 7.0's
//! `io_register_resize_rings` has it: new queues of the sizes asked for,
//! which take the entries the old ones hold.

use std::sync::{Arc, PoisonError};

use paludarium_types::{Errno, GuestAddr};

use super::{
    CQ_FLAGS, CQ_HEAD, CQ_OVERFLOW, CQ_TAIL, CQES, EOVERFLOW, Layout, Ring, SETUP_CLAMP,
    SETUP_CQE_MIXED, SETUP_CQE32, SETUP_CQSIZE, SETUP_DEFER_TASKRUN, SETUP_NO_MMAP,
    SETUP_NO_SQARRAY, SETUP_SQE_MIXED, SETUP_SQE128, SQ_DROPPED, SQ_FLAGS, SQ_HEAD, SQ_TAIL,
    SQ_TASKRUN, cqe_bytes, fill_params, put, sqe_bytes, u32_at,
};
use crate::syscalls::Context;

pub(super) const REGISTER_RESIZE_RINGS: u64 = 33;

/// The flags a resize takes (`RESIZE_FLAGS`).
const RESIZE_FLAGS: u32 = SETUP_CQSIZE | SETUP_CLAMP;
/// The ring's flags its new queues keep (`COPY_FLAGS`).
const COPY_FLAGS: u32 = SETUP_NO_SQARRAY
    | SETUP_SQE128
    | SETUP_CQE32
    | SETUP_NO_MMAP
    | SETUP_CQE_MIXED
    | SETUP_SQE_MIXED;
/// `IORING_SQ_NEED_WAKEUP`.
const SQ_NEED_WAKEUP: u32 = 1;

/// `IORING_REGISTER_RESIZE_RINGS` with `struct io_uring_params` at `arg`:
/// only a ring with `IORING_SETUP_DEFER_TASKRUN` (`EINVAL`), then the
/// parameters (`EFAULT`), whose flags may only be `IORING_SETUP_CQSIZE` and
/// `_CLAMP` (`EINVAL`). The ring's flags of its queues' layout join them,
/// and the sizes are checked as setup checks them.
///
/// - The parameters go back as setup gives them, with the flags joined
///   (`EFAULT`). The new queues charge no RLIMIT_MEMLOCK, as on the test
///   runners' kernel and Linux master (b59cabf9b4ac). Those of a ring with
///   `IORING_SETUP_NO_MMAP` are the program's memory at the parameters'
///   `user_addr`s, checked as setup checks them: the rings' before the
///   parameters go back, with the new sizes written there, the entries'
///   after. Nothing else there is cleared.
/// - Then the queues' heads and tails, from the ring's memory, move over
///   with the entries between them, each to the slot its index takes in
///   the new queue, if they fit (`EOVERFLOW`, which keeps the old queues).
///   As Linux 7.0 does, the submission queue's array is not looked at, nor
///   written, nor a 32-byte completion of a mixed queue kept whole. The
///   count between head and tail wraps, so a head past its tail is
///   `EOVERFLOW` unless the indices wrapped past 2³² with few entries
///   between them: then, as 7.0 copies only while an index is below the
///   tail, no entry moves, but the head and tail do.
/// - The dropped and overflow counts and both flags move over, and
///   `IORING_SQ_TASKRUN` and `_NEED_WAKEUP` are set.
///
/// A mapping of the old queues keeps their pages, which no longer change;
/// a new one maps the new queues.
pub(super) fn resize_rings(c: &mut Context<'_>, ring: &Ring, arg: u64) -> Result<u64, Errno> {
    if ring.flags & SETUP_DEFER_TASKRUN == 0 {
        return Err(Errno::EINVAL);
    }
    let mut p = [0u8; 120];
    c.mem
        .read(GuestAddr(arg), &mut p)
        .map_err(|_| Errno::EFAULT)?;
    let flags = u32_at(&p, 8);
    if flags & !RESIZE_FLAGS != 0 {
        return Err(Errno::EINVAL);
    }
    let flags = flags | ring.flags & COPY_FLAGS;
    let (sq_entries, cq_entries) = fill_params(flags, u32_at(&p, 0), u32_at(&p, 4))?;
    let layout = Layout::new(flags, sq_entries, cq_entries)?;
    put(&mut p, 8, flags);
    let rings = layout.rings(c, &p)?;
    layout.store_sizes(&rings);
    layout.fill_offsets(&mut p);
    // `copy_to_user`: what fits before a fault is written.
    if c.copy_out(arg, &p) < p.len() {
        return Err(Errno::EFAULT);
    }
    let sqes = layout.sqes(c, &p)?;
    let new = layout.queues(rings, sqes);

    let _submitting = ring.submitting();
    let _state = ring.state();
    let mut queues = ring.queues.write().unwrap_or_else(PoisonError::into_inner);
    let old = Arc::clone(&queues);
    let move_entries = |head_at: u64,
                        tail_at: u64,
                        (old_entries, new_entries): (u32, u32),
                        copy: &dyn Fn(u32, u32)|
     -> Result<(), Errno> {
        let tail = old.load_u32(tail_at);
        let head = old.load_u32(head_at);
        if tail.wrapping_sub(head) > new_entries {
            return Err(EOVERFLOW);
        }
        for i in head..tail {
            copy(i & (old_entries - 1), i & (new_entries - 1));
        }
        new.store_u32(head_at, head);
        new.store_u32(tail_at, tail);
        Ok(())
    };
    let sqe = sqe_bytes(ring.flags);
    move_entries(
        SQ_HEAD,
        SQ_TAIL,
        (old.sq_entries, sq_entries),
        &|from, to| {
            let mut bytes = vec![0; sqe as usize];
            old.sqes.load(u64::from(from) * sqe, &mut bytes);
            new.sqes.store(u64::from(to) * sqe, &bytes);
        },
    )?;
    let cqe = cqe_bytes(ring.flags);
    move_entries(
        CQ_HEAD,
        CQ_TAIL,
        (old.cq_entries, cq_entries),
        &|from, to| {
            let mut bytes = vec![0; cqe as usize];
            old.rings.load(CQES + u64::from(from) * cqe, &mut bytes);
            new.rings.store(CQES + u64::from(to) * cqe, &bytes);
        },
    )?;
    for at in [SQ_DROPPED, SQ_FLAGS, CQ_FLAGS, CQ_OVERFLOW] {
        new.store_u32(at, old.load_u32(at));
    }
    new.store_u32(
        SQ_FLAGS,
        new.load_u32(SQ_FLAGS) | SQ_TASKRUN | SQ_NEED_WAKEUP,
    );
    *queues = Arc::new(new);
    Ok(0)
}
