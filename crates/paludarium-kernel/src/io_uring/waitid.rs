//! io_uring's `IORING_OP_WAITID`, as Linux master's `io_uring/waitid.c` has it.
//!
//! A request is a `waitid` (`len` the `idtype`, `fd` the `id`,
//! `file_index` the options and `addr2` the siginfo, without a rusage) that
//! gives 0 for an event. It looks once as it is issued (`__do_wait`). If no
//! child has an event yet, and it may sleep, it waits. A checkpoint that
//! finds a child changed since then has it look again, as task work of the
//! thread that submitted it (`io_waitid_wait`, `io_waitid_cb`). That look
//! completes it, or leaves it waiting again.
//!
//! Linux 7.0, the kernel of the test runners, differs in three points. A
//! nonblocking pidfd with no event gives 0 there, and `EAGAIN` as the call
//! does since c82621eb2c9a. The siginfo of a wait that reports no child is
//! zeros: 7.0 copies what the request's storage held before, which master
//! clears (93d93f5f8da7). Task work that comes after its thread exited fails
//! with `ECANCELED`, without a siginfo (14572de82e50): 7.0 runs it in a
//! kernel worker.

use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard, PoisonError};

use paludarium_types::Errno;

use super::{
    CancelKey, Deferred, Done, ECANCELED, End, Hashed, Node, Polls, Request, Ring, Work, add_work,
    cancel_matches, downcast, fail_request, int_at, live_rings, tracked, u16_at, u32_at, u64_at,
};
use crate::processes::{Found, Processes, Waitid};
use crate::syscalls::Context;

pub(super) const OP_WAITID: u8 = 50;

/// A waitid request (`struct io_waitid`): `waitid`'s arguments.
pub(super) struct Wait {
    which: i32,
    id: i32,
    options: u32,
    infop: u64,
}

/// A ring's waitid requests that wait (`ctx->waitid_list`), in the order
/// they began, and the number the next one gets.
#[derive(Default)]
pub(super) struct Waits {
    list: Vec<Waiting>,
    next: u64,
}

/// A waitid request that waits: the thread that submitted it, the wait,
/// the count of child changes it last looked at, and the request with the
/// rest of its link.
struct Waiting {
    id: u64,
    hashed: Hashed,
    inbox: Arc<crate::SignalInbox>,
    hub: Arc<crate::events::ReadinessHub>,
    processes: Arc<Processes>,
    ticket: u32,
    waitid: Waitid,
    infop: u64,
    /// A child changed, and its task work is queued to look again
    /// (`io_waitid_wait` took a reference): a cancellation does not take it.
    queued: bool,
    /// A cancellation found it queued (`IO_WAITID_CANCEL_FLAG`): its look
    /// does not wait again, but fails with `ECANCELED`.
    cancel: bool,
    chain: Vec<Request>,
    held: Vec<Arc<Node>>,
}

impl Waiting {
    /// The task work that completes it with `res`, failing its link for an
    /// error (`req_set_fail`).
    fn complete(self, res: i32) -> Deferred {
        let Self {
            mut chain, held, ..
        } = self;
        let request = chain.remove(0);
        Deferred::Complete {
            done: Done {
                user_data: request.user_data,
                res,
                flags: 0,
                post: true,
                extra: None,
                ltimeout: request.ltimeout,
                next: Vec::new(),
            },
            held,
            rest: chain,
            flags: request.flags,
            failed: res < 0,
        }
    }
}

impl Ring {
    fn waitid_waits(&self) -> MutexGuard<'_, Waits> {
        self.waitids.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `io_waitid_prep`: `addr`, `buf_index`, `addr3` and `waitid_flags` are 0
/// (`EINVAL`); the rest waits for the issue to be checked.
pub(super) fn prepare(sqe: &[u8]) -> Result<Work, Errno> {
    if u64_at(sqe, 16) != 0 || u16_at(sqe, 40) != 0 || u64_at(sqe, 48) != 0 || u32_at(sqe, 28) != 0
    {
        return Err(Errno::EINVAL);
    }
    Ok(Work::Waitid(Box::new(Wait {
        which: u32_at(sqe, 24) as i32,
        id: int_at(sqe, 4),
        options: u32_at(sqe, 44),
        infop: u64_at(sqe, 8),
    })))
}

/// What the issue of a waitid request came to.
pub(super) enum Looked {
    /// It completes with this.
    Done(i32),
    /// It waits, from this count of child changes on.
    Waits(Waitid, u32),
}

/// `io_waitid`: `kernel_waitid_prepare`'s checks fail it without a siginfo.
/// Else it looks once. An event, `ECHILD`, or no event with `WNOHANG` or a
/// nonblocking pidfd (`EAGAIN`) completes it as [`finish`] does. Else it
/// waits.
pub(super) fn look(c: &Context<'_>, wait: &Wait) -> Looked {
    let space = c.group.namespaces(c.tid).pid.clone();
    let waitid = match Waitid::prepare(
        (c.processes, c.files),
        (c.process.pid, c.tid),
        space,
        (wait.which, wait.id, wait.options),
    ) {
        Ok(waitid) => waitid,
        Err(e) => return Looked::Done(-e.0),
    };
    let ticket = c.processes.changed().value();
    let found = waitid.reap(c.processes);
    if matches!(found, Ok(None)) && !waitid.nohang() {
        return Looked::Waits(waitid, ticket);
    }
    let found = match found {
        Ok(None) if waitid.nonblocking() => Err(Errno::EAGAIN),
        found => found,
    };
    Looked::Done(finish(c, wait.infop, &found))
}

/// `io_waitid_finish`: 0 for an event, or what the wait failed with, after
/// the siginfo is written at `infop`, unless that is 0 ([`write_siginfo`],
/// `EFAULT` if it faults).
///
/// [`write_siginfo`]: crate::processes::write_siginfo
fn finish(c: &Context<'_>, infop: u64, found: &Result<Option<Found>, Errno>) -> i32 {
    let res = match found {
        Ok(_) => 0,
        Err(e) => -e.0,
    };
    if infop == 0 {
        return res;
    }
    let event = found.as_ref().ok().and_then(Option::as_ref);
    match crate::processes::write_siginfo(c.mem, infop, event, &c.process.credentials) {
        Ok(()) => res,
        Err(e) => -e.0,
    }
}

/// The first request of `chain` waits from `ticket` on, holding `held`,
/// until a child changes ([`changed`]) or it is cancelled.
pub(super) fn arm(
    c: &Context<'_>,
    ring: &Ring,
    (waitid, ticket): (Waitid, u32),
    chain: Vec<Request>,
    held: Vec<Arc<Node>>,
) {
    let request = &chain[0];
    let Work::Waitid(wait) = &request.work else {
        ring.state().held.extend(held);
        fail_request(ring, chain, Errno::EINVAL);
        return;
    };
    let hashed = Hashed {
        id: 0,
        inbox: 0,
        user_data: request.user_data,
        opcode: request.opcode,
        file: 0,
        tracked: false,
        cancelled: false,
        seq: None,
    };
    let infop = wait.infop;
    {
        let mut waits = ring.waitid_waits();
        let id = waits.next;
        waits.next += 1;
        waits.list.push(Waiting {
            id,
            hashed,
            inbox: Arc::clone(c.inbox),
            hub: Arc::clone(&c.files.readiness),
            processes: Arc::clone(c.processes),
            ticket,
            waitid,
            infop,
            queued: false,
            cancel: false,
            chain,
            held,
        });
    }
    let polls = &c.processes.io_uring;
    polls.waitids.store(true, Ordering::SeqCst);
    // A child may have changed since the look, from a thread whose
    // checkpoint did not see the wait yet.
    changed(polls);
}

/// The waitid requests that wait, once a child changed since they looked
/// and a look would find an event or fail (`pid_child_should_wake`), look
/// again as task work of the thread that submitted each (`io_waitid_wait`
/// queuing `io_waitid_cb`). Linux's wake queues it as the child changes;
/// this runs at each checkpoint, and before a cancellation looks.
pub(super) fn changed(polls: &Polls) {
    if !polls.waitids.swap(false, Ordering::SeqCst) {
        return;
    }
    for file in live_rings(polls) {
        let Ok(ring) = downcast(&file) else {
            continue;
        };
        // Those a child changed for, looked at without the ring's lock.
        let changed: Vec<(u64, Waitid, Arc<Processes>, u32)> = {
            let waits = ring.waitid_waits();
            if waits.list.iter().any(|w| !w.queued) {
                polls.waitids.store(true, Ordering::SeqCst);
            }
            waits
                .list
                .iter()
                .filter(|w| !w.queued && w.processes.changed().value() != w.ticket)
                .map(|w| {
                    let now = w.processes.changed().value();
                    (w.id, w.waitid.clone(), Arc::clone(&w.processes), now)
                })
                .collect()
        };
        let looked: Vec<(u64, bool, u32)> = changed
            .into_iter()
            .map(|(id, waitid, processes, now)| (id, waitid.ready(&processes), now))
            .collect();
        let woken: Vec<_> = {
            let mut waits = ring.waitid_waits();
            looked
                .into_iter()
                .filter_map(|(id, ready, now)| {
                    let w = waits.list.iter_mut().find(|w| w.id == id && !w.queued)?;
                    if !ready {
                        w.ticket = now;
                        return None;
                    }
                    w.queued = true;
                    Some((w.id, Arc::clone(&w.inbox), Arc::clone(&w.hub)))
                })
                .collect()
        };
        for (id, inbox, hub) in woken {
            add_work(polls, &file, ring, &inbox, Some(&hub), Deferred::Waitid(id));
        }
    }
}

/// Takes the request `id` from its ring's list.
fn take(ring: &Ring, id: u64) -> Option<Waiting> {
    let mut waits = ring.waitid_waits();
    let at = waits.list.iter().position(|w| w.id == id)?;
    Some(waits.list.remove(at))
}

/// `io_waitid_cb`: the request `id` looks again. An event or an error
/// completes it ([`finish`]). Else one that a cancellation found queued
/// fails with `ECANCELED`, and the rest wait again.
pub(super) fn run(c: &mut Context<'_>, ring: &Ring, id: u64) -> Option<Deferred> {
    let mut waiting = take(ring, id)?;
    let ticket = c.processes.changed().value();
    let found = waiting.waitid.reap(c.processes);
    if matches!(found, Ok(None)) && !waiting.cancel {
        waiting.ticket = ticket;
        waiting.queued = false;
        ring.waitid_waits().list.push(waiting);
        let polls = &c.processes.io_uring;
        polls.waitids.store(true, Ordering::SeqCst);
        changed(polls);
        return None;
    }
    let found = match found {
        Ok(None) => Err(ECANCELED),
        found => found,
    };
    let res = finish(c, waiting.infop, &found);
    Some(waiting.complete(res))
}

/// The task work of request `id` came after its thread exited: it fails
/// with `ECANCELED` and writes no siginfo, as master's `io_waitid_cb` has
/// it for a cancelled task work.
pub(super) fn run_exited(ring: &Ring, id: u64) -> Option<Deferred> {
    take(ring, id).map(|waiting| waiting.complete(-ECANCELED.0))
}

/// `__io_waitid_cancel` of one that waits: it leaves its ring, writes the
/// siginfo of no child into the memory of the thread that cancels it, and
/// fails with `ECANCELED` whatever the write gives
/// (`io_req_queue_tw_complete`).
fn cancelled(c: &Context<'_>, waiting: Waiting) -> Deferred {
    finish(c, waiting.infop, &Err(ECANCELED));
    waiting.complete(-ECANCELED.0)
}

/// `io_waitid_cancel`: the waitid requests that match `key`, the latest
/// first, every one with `IORING_ASYNC_CANCEL_ALL` else the first, are
/// cancelled and fail with `ECANCELED` as task work, giving how many
/// (`io_cancel_remove`'s count), or `ENOENT` for none. One whose look is
/// queued is not, though it matched: that look fails it instead of waiting
/// again.
pub(super) fn cancel_one(
    c: &Context<'_>,
    ring: &Ring,
    key: &CancelKey,
    file: Option<usize>,
    seq: u32,
) -> Result<u64, Errno> {
    // A child that changed already queued its look, as Linux's wake would
    // have.
    changed(&c.processes.io_uring);
    let cancelled_waits: Vec<Waiting> = {
        let mut waits = ring.waitid_waits();
        let mut taken = Vec::new();
        for at in (0..waits.list.len()).rev() {
            if !cancel_matches(&mut waits.list[at].hashed, key, file, seq) {
                continue;
            }
            if waits.list[at].queued {
                waits.list[at].cancel = true;
            } else {
                taken.push(waits.list.remove(at));
            }
            if key.flags & super::CANCEL_ALL == 0 {
                break;
            }
        }
        taken
    };
    if cancelled_waits.is_empty() {
        return Err(Errno::ENOENT);
    }
    let polls = &c.processes.io_uring;
    let Some(file) = live_rings(polls)
        .into_iter()
        .find(|file| downcast(file).is_ok_and(|r| std::ptr::eq(r, ring)))
    else {
        return Err(Errno::ENOENT);
    };
    let count = cancelled_waits.len() as u64;
    for waiting in cancelled_waits {
        let other = !Arc::ptr_eq(c.inbox, &waiting.inbox);
        let (inbox, hub) = (Arc::clone(&waiting.inbox), Arc::clone(&waiting.hub));
        let work = cancelled(c, waiting);
        add_work(polls, &file, ring, &inbox, other.then_some(&*hub), work);
    }
    Ok(count)
}

/// Whether a waitid request of the thread of `inbox` has a tracked request in its
/// link.
pub(super) fn tracked_left(ring: &Ring, inbox: &Arc<crate::SignalInbox>) -> bool {
    let left = |w: &Waiting| Arc::ptr_eq(&w.inbox, inbox) && tracked(&w.chain);
    ring.waitid_waits().list.iter().any(left)
}

/// `io_waitid_remove_all`, as the thread of the context ends as `end` says:
/// its waitid requests that end cancels leave their rings and fail with
/// `ECANCELED`, and those whose look is queued fail as it runs. It gives
/// whether it found one.
pub(super) fn kill(c: &Context<'_>, end: End) -> bool {
    let mut found = false;
    let polls = &c.processes.io_uring;
    changed(polls);
    for file in live_rings(polls) {
        let Ok(ring) = downcast(&file) else {
            continue;
        };
        let killed: Vec<Waiting> = {
            let mut waits = ring.waitid_waits();
            let mut killed = Vec::new();
            for at in (0..waits.list.len()).rev() {
                let waiting = &mut waits.list[at];
                if !Arc::ptr_eq(&waiting.inbox, c.inbox) || !end.cancels(&waiting.chain) {
                    continue;
                }
                if waiting.queued {
                    found |= !std::mem::replace(&mut waiting.cancel, true);
                } else {
                    found = true;
                    killed.push(waits.list.remove(at));
                }
            }
            killed
        };
        for waiting in killed {
            let work = cancelled(c, waiting);
            add_work(polls, &file, ring, c.inbox, None, work);
        }
    }
    found
}
