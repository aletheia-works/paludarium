//! How many namespaces of each kind a user may have
//! (`/proc/sys/user/max_*_namespaces`).
//!
//! A namespace counts for the user that made it, in the user namespace that
//! owns it, and from there up to the first one, at each step for the user
//! that made the namespace below. Each of those user namespaces has a limit
//! of its own for each kind, which bounds each of its users apart: one at
//! its limit anywhere on the way refuses the new namespace (`ENOSPC`), and
//! then it counts nowhere.
//!
//! A machine keeps its counts in one [`Ledger`], and whatever keeps a
//! namespace there holds its [`Counted`], which takes it off the counts
//! once the last hold goes:
//!
//! - the namespace itself, which the tasks in it, a descriptor of its file
//!   in `/proc/<pid>/ns` and the namespaces made in it hold. A task lets go
//!   of all but its PID and user namespaces as it ends, and of those as it
//!   is reaped;
//! - a network namespace's sockets, through its network
//!   ([`crate::inet::Network`]);
//! - the mapped segments of an IPC namespace ([`crate::shm`]);
//! - a detached mount tree (`fsmount`, `open_tree` with `OPEN_TREE_CLONE`),
//!   which counts as a mount namespace until it is attached or goes.
use crate::namespaces::{Kind, Namespace};
use paludarium_types::Errno;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The most a limit may be, which a new user namespace's are at first.
pub(crate) const MOST: u64 = i32::MAX as u64;
/// The first user namespace's limits at first: half the threads that Linux
/// lets a machine of the memory `sysinfo` reports have, which is as many as
/// have their kernel stacks (16 KiB each) in an eighth of it.
const FIRST: u64 = crate::syscalls::SYSINFO_RAM / (8 * (16 << 10)) / 2;

/// The limits of one user namespace, by [`Kind`].
#[derive(Debug)]
pub(crate) struct Limits([AtomicU64; 8]);
impl Limits {
    fn all(limit: u64) -> Self {
        Self(std::array::from_fn(|_| AtomicU64::new(limit)))
    }
    fn of(&self, kind: Kind) -> &AtomicU64 {
        &self.0[kind as usize]
    }
}
impl Default for Limits {
    fn default() -> Self {
        Self::all(MOST)
    }
}

/// Whom a namespace counts for: a user, by kernel ID, in the user namespace
/// of an ID ([`Namespace::id`]).
type User = (u64, u32);

/// A machine's namespaces, counted, and the limits of its first user
/// namespace, which every machine shares and so keeps none itself.
#[derive(Debug)]
pub(crate) struct Ledger {
    first: Limits,
    counts: Mutex<BTreeMap<(User, Kind), u64>>,
}
impl Default for Ledger {
    fn default() -> Self {
        Self {
            first: Limits::all(FIRST),
            counts: Mutex::default(),
        }
    }
}
impl Ledger {
    fn counts(&self) -> MutexGuard<'_, BTreeMap<(User, Kind), u64>> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// How many namespaces of `kind` each user of user namespace `user` may
    /// have.
    pub(crate) fn limit<'a>(&'a self, user: &'a Namespace, kind: Kind) -> &'a AtomicU64 {
        if user.is_first_user() {
            self.first.of(kind)
        } else {
            user.users.limits.of(kind)
        }
    }
    /// Counts a new namespace of `kind` that user namespace `owner` is to
    /// own and kernel user `maker` makes, or refuses it (`ENOSPC`).
    pub(crate) fn count(
        self: &Arc<Self>,
        kind: Kind,
        owner: &Arc<Namespace>,
        maker: u32,
    ) -> Result<Arc<Counted>, Errno> {
        let mut counts = self.counts();
        let mut users = Vec::new();
        let (mut at, mut user) = (&**owner, maker);
        loop {
            let place = (at.id(), user);
            let there = counts.get(&(place, kind)).copied().unwrap_or(0);
            if there >= self.limit(at, kind).load(Ordering::SeqCst) {
                return Err(Errno(28)); // ENOSPC
            }
            users.push(place);
            let Some(parent) = at.users.parent() else {
                break;
            };
            user = at.users.owner();
            at = parent;
        }
        for &place in &users {
            *counts.entry((place, kind)).or_default() += 1;
        }
        drop(counts);
        Ok(Arc::new(Counted {
            ledger: Arc::clone(self),
            kind,
            users,
            _owner: Arc::clone(owner),
        }))
    }
    /// How many namespaces of `kind` count for kernel user `user` of user
    /// namespace `at`.
    #[cfg(test)]
    pub(crate) fn counted(&self, kind: Kind, at: &Namespace, user: u32) -> u64 {
        let place = (at.id(), user);
        self.counts().get(&(place, kind)).copied().unwrap_or(0)
    }
}

/// A namespace's place in the counts, which its last hold gives back.
pub(crate) struct Counted {
    ledger: Arc<Ledger>,
    kind: Kind,
    users: Vec<User>,
    /// The user namespace it counts in, which stays, and counts itself, as
    /// long.
    _owner: Arc<Namespace>,
}
impl std::fmt::Debug for Counted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Counted({:?}, {:?})", self.kind, self.users)
    }
}
impl Drop for Counted {
    fn drop(&mut self) {
        let mut counts = self.ledger.counts();
        for &place in &self.users {
            if let Some(count) = counts.get_mut(&(place, self.kind)) {
                *count -= 1;
                if *count == 0 {
                    counts.remove(&(place, self.kind));
                }
            }
        }
    }
}
