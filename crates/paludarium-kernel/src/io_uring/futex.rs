//! io_uring's futex requests, as Linux master's `io_uring/futex.c` has them:
//! `IORING_OP_FUTEX_WAIT`, `_FUTEX_WAKE` and `_FUTEX_WAITV`.
//!
//! A wait queues its waiters as the `futex2` calls do ([`crate::futex`]).
//! Once a wake took one, the wait goes on as task work of the thread that
//! submitted it, at the checkpoints that let the requests that wait for
//! their files go on ([`super::complete_ready`]), as Linux's wake function
//! adds that task work.
//!
//! Linux 7.0, the kernel of the test runners, differs in three points: a
//! cancelled wait does not fail its link (it does since 9a7cbe50dd95), a
//! lone thread's exit cancels all its waits (since 4d327bbd1cd2 only those
//! on a private word), and a wake that finds another word of a vector
//! already woken counts that word and leaves it queued, so the vector gives
//! the first word woken (since 7faaa6812aba that word leaves its queue, and
//! the vector gives the last).

use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard, PoisonError};

use paludarium_types::Errno;

use super::{
    CancelKey, Deferred, Done, ECANCELED, End, Hashed, Node, Polls, Request, Ring, Work, add_work,
    cancel_matches, downcast, fail_request, int_at, live_rings, tracked, u16_at, u32_at, u64_at,
};
use crate::futex::{Futexes, Waiter, Word};
use crate::syscalls::Context;

pub(super) const OP_FUTEX_WAIT: u8 = 51;
pub(super) const OP_FUTEX_WAKE: u8 = 52;
pub(super) const OP_FUTEX_WAITV: u8 = 53;

/// A waiter's state once a wake took it ([`crate::futex`]).
const WOKEN: u32 = 1;
/// The state [`Futexes::finish`] leaves a waiter in that no wake took.
const UNQUEUED: u32 = 3;

/// A futex request (`struct io_futex`): the word of a wait or a wake, with
/// its value (a wake's count) and mask; or the list of `_FUTEX_WAITV` and
/// how many words it has, which its preparation reads.
pub(super) enum Futex {
    Word {
        word: Word,
        wake: bool,
    },
    Vector {
        list: u64,
        count: u32,
        words: Vec<Word>,
    },
}

impl Futex {
    /// It waits, as a wake does not.
    pub(super) fn waits(&self) -> bool {
        !matches!(self, Self::Word { wake: true, .. })
    }

    /// It waits on a private word (`io_futex_prep_private`), so that the
    /// exit of its thread alone cancels it (`REQ_F_INFLIGHT`).
    pub(super) fn tracked(&self) -> bool {
        match self {
            Self::Word { word, wake } => !wake && word.private,
            Self::Vector { words, .. } => words.iter().any(|word| word.private),
        }
    }
}

/// A ring's futex waits that no wake or cancellation ended yet
/// (`ctx->futex_list`), in the order they began.
#[derive(Default)]
pub(super) struct Waits {
    list: Vec<Waiting>,
}

/// A futex wait that waits: the thread that submitted it, its waiters, one
/// a word, and the request with the rest of its link.
struct Waiting {
    hashed: Hashed,
    inbox: Arc<crate::SignalInbox>,
    hub: Arc<crate::events::ReadinessHub>,
    futexes: Futexes,
    waiters: Vec<Arc<Waiter>>,
    vector: bool,
    chain: Vec<Request>,
    held: Vec<Arc<Node>>,
}

impl Waiting {
    /// Whether a wake took one of its waiters.
    fn woken(&self) -> bool {
        self.waiters
            .iter()
            .any(|w| w.state.load(Ordering::SeqCst) == WOKEN)
    }

    /// Takes its waiters from their queues, as `futex_unqueue_multiple`
    /// does, giving the index of the last one that a wake took already, if
    /// one did.
    fn unqueue(&self) -> Option<usize> {
        let mut woken = None;
        for (index, waiter) in self.waiters.iter().enumerate() {
            if self.futexes.finish(waiter, UNQUEUED) == WOKEN {
                woken = Some(index);
            }
        }
        woken
    }

    /// `__io_futex_cancel`: a wait that no wake took leaves its queues and
    /// is cancelled; one that a wake took is not, and completes as it would.
    fn cancel(&self) -> bool {
        // A vector is taken by its first wake (`io_futexv_claim`), and a
        // word by its own.
        !(self.vector && self.woken()) && self.unqueue().is_none()
    }

    /// The task work that completes it with `res`, failing its link if it
    /// was cancelled (`__io_futex_cancel`'s `req_set_fail`).
    fn complete(mut self, res: i32) -> Deferred {
        let mut chain = std::mem::take(&mut self.chain);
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
            held: std::mem::take(&mut self.held),
            rest: chain,
            flags: request.flags,
            failed: res < 0,
        }
    }
}

impl Drop for Waiting {
    /// A wait that goes, with its ring or completed, leaves its queues.
    fn drop(&mut self) {
        self.unqueue();
    }
}

impl Ring {
    fn futex_waits(&self) -> MutexGuard<'_, Waits> {
        self.futexes.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// futex2's flags (`FUTEX2_VALID_MASK`, `futex_flags_valid`) and a value
/// that fits a 32-bit word (`futex_validate_input`), as
/// [`crate::threads`] takes them.
fn word(flags: u32, addr: u64, value: u64, mask: u64) -> Result<Word, Errno> {
    let (private, numa) = crate::threads::futex2_flags(flags)?;
    if value >> 32 != 0 || mask >> 32 != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(Word {
        addr,
        private,
        numa,
        value: value as u32,
        mask: mask as u32,
    })
}

/// `io_futex_prep` and `io_futexv_prep`, but for the list the latter reads
/// ([`prepare_memory`]): `addr` is the word or the list, `addr2` a value or
/// count, `addr3` a mask and `fd` futex2's flags, and the fields they do
/// not use are 0 (`EINVAL`). A vector has from 1 to `FUTEX_WAITV_MAX` words
/// in `len` (`EINVAL`).
pub(super) fn prepare(opcode: u8, sqe: &[u8]) -> Result<Work, Errno> {
    let (flags, addr, addr2, addr3, len) = (
        u32_at(sqe, 4),
        u64_at(sqe, 16),
        u64_at(sqe, 8),
        u64_at(sqe, 48),
        u32_at(sqe, 24),
    );
    let unused = u32_at(sqe, 28) != 0 || u16_at(sqe, 40) != 0 || int_at(sqe, 44) != 0;
    if opcode == OP_FUTEX_WAITV {
        if unused || flags != 0 || addr2 != 0 || addr3 != 0 {
            return Err(Errno::EINVAL);
        }
        if len == 0 || u64::from(len) > crate::threads::FUTEX_WAITV_MAX {
            return Err(Errno::EINVAL);
        }
        return Ok(Work::Futex(Box::new(Futex::Vector {
            list: addr,
            count: len,
            words: Vec::new(),
        })));
    }
    if unused || len != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(Work::Futex(Box::new(Futex::Word {
        word: word(flags, addr, addr2, addr3)?,
        wake: opcode == OP_FUTEX_WAKE,
    })))
}

/// `io_futexv_prep` reads its list (`futex_parse_waitv`): each `struct
/// futex_waitv` as `futex_waitv` reads it.
pub(super) fn prepare_memory(c: &Context<'_>, futex: &mut Futex) -> Result<(), Errno> {
    if let Futex::Vector { list, count, words } = futex {
        *words = crate::threads::futex_words(c.mem, *list, u64::from(*count))?;
    }
    Ok(())
}

/// `io_futex_wake`: futex2's wake, which wakes none for a count of 0
/// (`FLAGS_STRICT`).
pub(super) fn wake(c: &Context<'_>, futex: &Futex) -> (i32, bool) {
    let Futex::Word { word, wake: true } = futex else {
        return (-Errno::EINVAL.0, true);
    };
    let woke = c.group.futexes.wake_word(
        c.mem,
        word.addr,
        word.private,
        word.numa,
        word.value as i32,
        word.mask,
        true,
    );
    match woke {
        Ok(count) => (count as i32, false),
        Err(e) => (-e.0, true),
    }
}

/// `io_futex_wait` and `io_futexv_wait`: the first request of `chain`
/// queues its waiters as the `futex2` calls do, a wait for no bits being
/// `EINVAL`, and fails with what they fail with. Else it waits with them,
/// holding `held`, until a wake takes one ([`complete_woken`]) or it is
/// cancelled.
pub(super) fn wait(c: &mut Context<'_>, ring: &Ring, chain: Vec<Request>, held: Vec<Arc<Node>>) {
    let request = &chain[0];
    let Work::Futex(futex) = &request.work else {
        return;
    };
    let (words, vector) = match &**futex {
        Futex::Word { word, .. } => (std::slice::from_ref(word), false),
        Futex::Vector { words, .. } => (words.as_slice(), true),
    };
    let queued = if !vector && words[0].mask == 0 {
        Err(Errno::EINVAL)
    } else {
        c.group.futexes.register_all(c.mem, words)
    };
    let waiters = match queued {
        Ok(waiters) => waiters,
        Err(e) => {
            ring.state().held.extend(held);
            fail_request(ring, chain, e);
            return;
        }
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
    ring.futex_waits().list.push(Waiting {
        hashed,
        inbox: Arc::clone(c.inbox),
        hub: Arc::clone(&c.files.readiness),
        futexes: c.group.futexes.clone(),
        waiters,
        vector,
        chain,
        held,
    });
    let polls = &c.processes.io_uring;
    polls.futexes.store(true, Ordering::SeqCst);
    // A wake may have come since the waiters were queued, from a thread
    // whose checkpoint did not see the wait yet.
    complete_woken(polls);
}

/// The futex waits that a wake took go on, each as task work of the thread
/// that submitted it (`io_futex_wake_fn`, `io_futex_wakev_fn`): a wait
/// completes with 0, and a vector with the index of the word it was woken
/// by, its other words leaving their queues then (`io_futexv_complete`).
pub(super) fn complete_woken(polls: &Polls) {
    if !polls.futexes.swap(false, Ordering::SeqCst) {
        return;
    }
    for file in live_rings(polls) {
        let Ok(ring) = downcast(&file) else {
            continue;
        };
        let woken: Vec<Waiting> = {
            let mut waits = ring.futex_waits();
            let (woken, waiting) = std::mem::take(&mut waits.list)
                .into_iter()
                .partition(Waiting::woken);
            waits.list = waiting;
            if !waits.list.is_empty() {
                polls.futexes.store(true, Ordering::SeqCst);
            }
            woken
        };
        for waiting in woken {
            let res = if waiting.vector {
                waiting.unqueue().map_or(0, |index| index as i32)
            } else {
                0
            };
            let (inbox, hub) = (Arc::clone(&waiting.inbox), Arc::clone(&waiting.hub));
            add_work(
                polls,
                &file,
                ring,
                &inbox,
                Some(&hub),
                waiting.complete(res),
            );
        }
    }
}

/// `io_futex_cancel`: the futex waits that match `key`, the latest first,
/// every one with `IORING_ASYNC_CANCEL_ALL` else the first, are cancelled
/// and fail with `ECANCELED` as task work, giving how many, or `ENOENT` for
/// none. One that a wake took is not, though it matched.
pub(super) fn cancel_one(
    c: &Context<'_>,
    ring: &Ring,
    key: &CancelKey,
    file: Option<usize>,
    seq: u32,
) -> Result<u64, Errno> {
    let cancelled: Vec<Waiting> = {
        let mut waits = ring.futex_waits();
        let mut cancelled = Vec::new();
        for at in (0..waits.list.len()).rev() {
            if !cancel_matches(&mut waits.list[at].hashed, key, file, seq) {
                continue;
            }
            if waits.list[at].cancel() {
                cancelled.push(waits.list.remove(at));
            }
            if key.flags & super::CANCEL_ALL == 0 {
                break;
            }
        }
        cancelled
    };
    if cancelled.is_empty() {
        return Err(Errno::ENOENT);
    }
    let polls = &c.processes.io_uring;
    let Some(file) = live_rings(polls)
        .into_iter()
        .find(|file| downcast(file).is_ok_and(|r| std::ptr::eq(r, ring)))
    else {
        return Err(Errno::ENOENT);
    };
    let count = cancelled.len() as u64;
    for waiting in cancelled {
        let other = !Arc::ptr_eq(c.inbox, &waiting.inbox);
        let (inbox, hub) = (Arc::clone(&waiting.inbox), Arc::clone(&waiting.hub));
        add_work(
            polls,
            &file,
            ring,
            &inbox,
            other.then_some(&*hub),
            waiting.complete(-ECANCELED.0),
        );
    }
    Ok(count)
}

/// Whether a futex wait of the thread of `inbox` has a tracked request in its
/// link.
pub(super) fn tracked_left(ring: &Ring, inbox: &Arc<crate::SignalInbox>) -> bool {
    let left = |w: &Waiting| Arc::ptr_eq(&w.inbox, inbox) && tracked(&w.chain);
    ring.futex_waits().list.iter().any(left)
}

/// `io_futex_remove_all`, as the thread of `inbox` ends as `end` says: its
/// futex waits that end cancels leave their rings, and those no wake took
/// fail with `ECANCELED`. It gives whether it found one.
pub(super) fn kill(polls: &Polls, inbox: &Arc<crate::SignalInbox>, end: End) -> bool {
    let mut found = false;
    for file in live_rings(polls) {
        let Ok(ring) = downcast(&file) else {
            continue;
        };
        let killed: Vec<Waiting> = {
            let mut waits = ring.futex_waits();
            let (killed, kept) = std::mem::take(&mut waits.list)
                .into_iter()
                .partition(|waiting| {
                    Arc::ptr_eq(&waiting.inbox, inbox) && end.cancels(&waiting.chain)
                });
            waits.list = kept;
            killed
        };
        found |= !killed.is_empty();
        for waiting in killed {
            // One a wake took completes as its task work would.
            let work = if waiting.cancel() {
                waiting.complete(-ECANCELED.0)
            } else {
                let res = if waiting.vector {
                    waiting.unqueue().map_or(0, |index| index as i32)
                } else {
                    0
                };
                waiting.complete(res)
            };
            add_work(polls, &file, ring, inbox, None, work);
        }
    }
    found
}
