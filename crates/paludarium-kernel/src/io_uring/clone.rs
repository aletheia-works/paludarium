//! `IORING_REGISTER_CLONE_BUFFERS`, as Linux 7.0's
//! `io_register_clone_buffers` has it: a ring takes another's registered
//! buffers, which both then hold.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use paludarium_types::{Errno, GuestAddr};

use super::{
    Buffers, EBUSY, ENXIO, EOVERFLOW, Held, MAX_REG_BUFFERS, Node, Ring, downcast, ring_file,
    u32_at,
};
use crate::syscalls::Context;

pub(super) const REGISTER_CLONE_BUFFERS: u64 = 30;

/// `IORING_REGISTER_SRC_REGISTERED`: `src_fd` is the index of a ring
/// descriptor the thread registered.
const SRC_REGISTERED: u32 = 1;
/// `IORING_REGISTER_DST_REPLACE`: the ring's own buffers may be replaced.
const DST_REPLACE: u32 = 2;

/// `IORING_REGISTER_CLONE_BUFFERS` with `struct io_uring_clone_buffers` at
/// `arg` (`EFAULT`):
///
/// - Its flags may only be `IORING_REGISTER_SRC_REGISTERED` and
///   `_DST_REPLACE` (`EINVAL`); without the latter the ring may have no
///   buffers (`EBUSY`); the padding must be zero (`EINVAL`).
/// - The source ring is found as `io_uring_register` finds one
///   ([`ring_file`]), and if it has a single submitter, it is the running
///   thread (`EEXIST`).
/// - Both rings must charge the same user, or none, and be made by the
///   same address space (`EINVAL`). Offsets need a count (`EINVAL`), the
///   source must have buffers (`ENXIO`), and the count, or all of them,
///   from `src_off` must be among them (`EINVAL`, or `EOVERFLOW` past their
///   end), and end by `dst_off` no further than `IORING_MAX_REG_BUFFERS`
///   (`EOVERFLOW` past `u32`, else `EINVAL`).
///
/// The ring's table then takes the source's buffers from `dst_off`, each
/// in a new node with no tag, and keeps its own before and after them.
/// Its old table goes with `IORING_REGISTER_DST_REPLACE`: those it replaced
/// let go, from the last, and post their tags. Nothing is charged again.
pub(super) fn clone_buffers(c: &mut Context<'_>, ring: &Ring, arg: u64) -> Result<u64, Errno> {
    let mut buf = [0u8; 32];
    c.mem
        .read(GuestAddr(arg), &mut buf)
        .map_err(|_| Errno::EFAULT)?;
    let (src_fd, flags) = (u32_at(&buf, 0), u32_at(&buf, 4));
    let (src_off, dst_off, nr) = (u32_at(&buf, 8), u32_at(&buf, 12), u32_at(&buf, 16));
    if flags & !(SRC_REGISTERED | DST_REPLACE) != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & DST_REPLACE == 0 && count(&lock(&ring.buffers)) != 0 {
        return Err(EBUSY);
    }
    if buf[20..].iter().any(|&b| b != 0) {
        return Err(Errno::EINVAL);
    }
    let file = ring_file(c, u64::from(src_fd), flags & SRC_REGISTERED != 0)?;
    let src = downcast(&file)?;
    let same = std::ptr::eq(src, ring);
    if !same && src.others(c.processes.task_ref(c.tid)) {
        return Err(super::EEXIST);
    }
    // Both tables are held, in the order of the rings' addresses
    // (`lock_two_rings`).
    let (mut dst, src_table) = if same {
        (lock(&ring.buffers), None)
    } else if (ring as *const Ring) < (src as *const Ring) {
        let dst = lock(&ring.buffers);
        (dst, Some(lock(&src.buffers)))
    } else {
        let src_table = lock(&src.buffers);
        (lock(&ring.buffers), Some(src_table))
    };
    let user = |ring: &Ring| ring.charged.as_ref().map(|(_, user)| *user);
    if user(ring) != user(src) || ring.mm != src.mm {
        return Err(Errno::EINVAL);
    }
    if nr == 0 && (dst_off != 0 || src_off != 0) {
        return Err(Errno::EINVAL);
    }
    let old = count(&dst);
    if old != 0 && flags & DST_REPLACE == 0 {
        return Err(EBUSY);
    }
    let source: &[Option<Arc<Node>>] = match &src_table {
        Some(table) => table.as_ref().map_or(&[], |b| &b.slots),
        None => dst.as_ref().map_or(&[], |b| &b.slots),
    };
    let nbufs = source.len() as u32;
    if nbufs == 0 {
        return Err(ENXIO);
    }
    let nr = if nr == 0 { nbufs } else { nr };
    if nr > nbufs || u64::from(nr) > MAX_REG_BUFFERS {
        return Err(Errno::EINVAL);
    }
    if u64::from(nr) + u64::from(src_off) > u64::from(nbufs) {
        return Err(EOVERFLOW);
    }
    let end = nr.checked_add(dst_off).ok_or(EOVERFLOW)?;
    if u64::from(end) > MAX_REG_BUFFERS {
        return Err(Errno::EINVAL);
    }
    let mut slots: Vec<Option<Arc<Node>>> = vec![None; end.max(old) as usize];
    let mine: &[Option<Arc<Node>>] = dst.as_ref().map_or(&[], |b| &b.slots);
    for i in (0..dst_off.min(old)).chain(end..old) {
        slots[i as usize] = mine[i as usize].clone();
    }
    for i in 0..nr {
        slots[(dst_off + i) as usize] =
            source[(src_off + i) as usize]
                .as_ref()
                .and_then(|node| match &node.held {
                    Held::Buffer(buffer) => Some(Arc::new(Node {
                        held: Held::Buffer(Arc::clone(buffer)),
                        tag: 0,
                    })),
                    Held::File(_) => None,
                });
    }
    // The old table goes (`io_rsrc_data_free`, from its last slot): only
    // the slots replaced let go of their nodes.
    let gone: Vec<Arc<Node>> = mine[dst_off.min(old) as usize..end.min(old) as usize]
        .iter()
        .rev()
        .flatten()
        .cloned()
        .collect();
    *dst = Some(Buffers { slots });
    drop(src_table);
    drop(dst);
    ring.put_nodes(gone);
    Ok(0)
}

fn lock(buffers: &Mutex<Option<Buffers>>) -> MutexGuard<'_, Option<Buffers>> {
    buffers.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How many slots a table has (`buf_table.nr`).
fn count(buffers: &Option<Buffers>) -> u32 {
    buffers.as_ref().map_or(0, |b| b.slots.len() as u32)
}
