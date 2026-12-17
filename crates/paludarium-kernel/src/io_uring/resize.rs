//! `IORING_REGISTER_RESIZE_RINGS`, as Linux master's
//! `io_register_resize_rings` has it: new queues of the sizes asked for,
//! which take the entries the old ones hold.

use std::sync::{Arc, PoisonError};

use paludarium_types::{Errno, GuestAddr};

use super::{
    CQ_FLAGS, CQ_HEAD, CQ_OVERFLOW, CQ_TAIL, CQE_F_32, CQES, EOVERFLOW, Layout, OP_NOP128,
    OP_URING_CMD128, Queues, Ring, SETUP_CLAMP, SETUP_CQE_MIXED, SETUP_CQE32, SETUP_CQSIZE,
    SETUP_DEFER_TASKRUN, SETUP_NO_MMAP, SETUP_NO_SQARRAY, SETUP_SQE_MIXED, SETUP_SQE128,
    SQ_DROPPED, SQ_FLAGS, SQ_HEAD, SQ_TAIL, SQ_TASKRUN, cqe_bytes, fill_params, put, sqe_bytes,
    u32_at,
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
///   the new queue ([`move_submissions`], [`move_completions`]), if they
///   fit (`EOVERFLOW`, which keeps the old queues). The count between head
///   and tail wraps past 2³², so a head past its tail does not fit.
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
    move_submissions(ring.flags, &old, &new)?;
    move_completions(ring.flags, &old, &new)?;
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

/// The head and tail at `head_at` and `tail_at` of the old queue, whose
/// entries between them must fit in `entries` (`EOVERFLOW`).
fn pending(old: &Queues, head_at: u64, tail_at: u64, entries: u32) -> Result<(u32, u32), Errno> {
    let (head, tail) = (old.load_u32(head_at), old.load_u32(tail_at));
    if tail.wrapping_sub(head) > entries {
        return Err(EOVERFLOW);
    }
    Ok((head, tail))
}

/// Moves the entries waiting to be submitted, each to the slot of its index,
/// which the new array then names.
///
/// - The old array says where an entry is. One it has past the queue's end
///   moves nothing, and the new array has an index past every queue's, so
///   that it is dropped as it would have been.
/// - In a queue with `IORING_SETUP_SQE_MIXED`, the second half of a 128-byte
///   operation is the entry after its first, whichever entry the array
///   names next, as a submission takes it. If the first half would be the
///   new queue's last entry, the two do not fit (`EOVERFLOW`).
fn move_submissions(flags: u32, old: &Queues, new: &Queues) -> Result<(), Errno> {
    let (head, tail) = pending(old, SQ_HEAD, SQ_TAIL, new.sq_entries)?;
    let size = sqe_bytes(flags);
    let name = |slot: u32, entry: u32| {
        if let Some(array) = new.sq_array {
            new.store_u32(array + 4 * u64::from(slot), entry);
        }
    };
    let mut bytes = vec![0; size as usize];
    let mut index = head;
    while index != tail {
        let slot = index & (new.sq_entries - 1);
        let mut entry = index & (old.sq_entries - 1);
        if let Some(array) = old.sq_array {
            entry = old.load_u32(array + 4 * u64::from(entry));
        }
        if entry >= old.sq_entries {
            name(slot, u32::MAX);
            index = index.wrapping_add(1);
            continue;
        }
        old.sqes.load(u64::from(entry) * size, &mut bytes);
        let large = flags & SETUP_SQE_MIXED != 0
            && matches!(bytes[0], OP_NOP128 | OP_URING_CMD128)
            && entry + 1 < old.sq_entries
            && index.wrapping_add(1) != tail;
        if large && slot + 1 == new.sq_entries {
            return Err(EOVERFLOW);
        }
        for half in 0..1 + u32::from(large) {
            if half != 0 {
                old.sqes.load(u64::from(entry + half) * size, &mut bytes);
            }
            new.sqes.store(u64::from(slot + half) * size, &bytes);
            name(slot + half, slot + half);
            index = index.wrapping_add(1);
        }
    }
    new.store_u32(SQ_HEAD, head);
    new.store_u32(SQ_TAIL, tail);
    Ok(())
}

/// Moves the completions the program has not consumed, each to the slot of
/// its index. One of 32 bytes in a queue with `IORING_SETUP_CQE_MIXED` stays
/// whole: if it would start at the new queue's last entry, it does not fit
/// (`EOVERFLOW`).
fn move_completions(flags: u32, old: &Queues, new: &Queues) -> Result<(), Errno> {
    let (head, tail) = pending(old, CQ_HEAD, CQ_TAIL, new.cq_entries)?;
    let size = cqe_bytes(flags);
    let mut bytes = vec![0; size as usize];
    // Whether the entry before was the first half of a 32-byte completion.
    let mut half = false;
    let mut index = head;
    while index != tail {
        let slot = index & (new.cq_entries - 1);
        let from = u64::from(index & (old.cq_entries - 1));
        old.rings.load(CQES + from * size, &mut bytes);
        half = !half && flags & SETUP_CQE_MIXED != 0 && u32_at(&bytes, 12) & CQE_F_32 != 0;
        if half && slot + 1 == new.cq_entries {
            return Err(EOVERFLOW);
        }
        new.rings.store(CQES + u64::from(slot) * size, &bytes);
        index = index.wrapping_add(1);
    }
    new.store_u32(CQ_HEAD, head);
    new.store_u32(CQ_TAIL, tail);
    Ok(())
}
