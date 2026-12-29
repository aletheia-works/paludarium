//! How many namespaces of each kind, and how many inotify and fanotify
//! files and marks, a user may have (`/proc/sys/user`).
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
//! - what an IPC namespace has ([`crate::namespaces::IpcSpace`]), which its
//!   attached shared memory and the open files of `/proc/sysvipc` hold too;
//! - a detached mount tree (`fsmount`, `open_tree` with `OPEN_TREE_CLONE`),
//!   which counts as a mount namespace until it is attached or goes.
//!
//! An inotify instance and a fanotify group count the same way, for the
//! user that made them in its own user namespace, and their watches and
//! marks for that user too, whoever adds them. Each holds its [`Counted`]
//! itself. The first user namespace's limits on them are also in
//! `/proc/sys/fs/inotify` and `/proc/sys/fs/fanotify`.
use crate::namespaces::{Kind, Namespace};
use paludarium_types::Errno;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The most a limit may be, which a new user namespace's are at first.
pub(crate) const MOST: u64 = i32::MAX as u64;
/// Half the threads that Linux lets a machine with `ram` bytes of memory
/// have, which is as many as have their kernel stacks (16 KiB each) in an
/// eighth of it. The first user namespace's limits on namespaces start
/// there, and so do the first process's `RLIMIT_NPROC` and
/// `RLIMIT_SIGPENDING`.
pub(crate) const fn half_the_threads(ram: u64) -> u64 {
    ram / (8 * (16 << 10)) / 2
}
/// The first user namespace's limits on namespaces at first.
const FIRST: u64 = half_the_threads(crate::syscalls::SYSINFO_RAM);

/// What a user has a limited number of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Item {
    InotifyInstance,
    InotifyWatch,
    FanotifyGroup,
    FanotifyMark,
    Namespace(Kind),
}
impl From<Kind> for Item {
    fn from(kind: Kind) -> Self {
        Self::Namespace(kind)
    }
}

/// The limits of one user namespace, by [`Item`].
#[derive(Debug)]
pub(crate) struct Limits {
    namespaces: [AtomicU64; 8],
    instances: AtomicU64,
    watches: AtomicU64,
    groups: AtomicU64,
    marks: AtomicU64,
}
impl Limits {
    /// The first user namespace's.
    fn first() -> Self {
        Self {
            namespaces: std::array::from_fn(|_| AtomicU64::new(FIRST)),
            instances: AtomicU64::new(crate::inotify::MAX_INSTANCES),
            watches: AtomicU64::new(crate::inotify::MAX_WATCHES),
            groups: AtomicU64::new(crate::fanotify::MAX_GROUPS),
            marks: AtomicU64::new(crate::fanotify::MAX_MARKS),
        }
    }
    fn of(&self, item: Item) -> &AtomicU64 {
        match item {
            Item::Namespace(kind) => &self.namespaces[kind as usize],
            Item::InotifyInstance => &self.instances,
            Item::InotifyWatch => &self.watches,
            Item::FanotifyGroup => &self.groups,
            Item::FanotifyMark => &self.marks,
        }
    }
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            namespaces: std::array::from_fn(|_| AtomicU64::new(MOST)),
            instances: AtomicU64::new(MOST),
            watches: AtomicU64::new(MOST),
            groups: AtomicU64::new(MOST),
            marks: AtomicU64::new(MOST),
        }
    }
}

/// Whom an item counts for: a user, by kernel ID, in the user namespace
/// of an ID ([`Namespace::id`]).
type User = (u64, u32);

/// What a machine's users have, counted, and the limits of its first user
/// namespace, which every machine shares and so keeps none itself.
#[derive(Debug)]
pub(crate) struct Ledger {
    first: Limits,
    counts: Mutex<BTreeMap<(User, Item), u64>>,
}
impl Default for Ledger {
    fn default() -> Self {
        Self {
            first: Limits::first(),
            counts: Mutex::default(),
        }
    }
}
impl Ledger {
    fn counts(&self) -> MutexGuard<'_, BTreeMap<(User, Item), u64>> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// How many of `item` each user of user namespace `user` may have.
    pub(crate) fn limit<'a>(&'a self, user: &'a Namespace, item: Item) -> &'a AtomicU64 {
        if user.is_first_user() {
            self.first.of(item)
        } else {
            user.users.limits.of(item)
        }
    }
    /// Counts a new `item` that kernel user `maker` makes in user namespace
    /// `owner`, which is to own a namespace, or refuses it (`ENOSPC`).
    pub(crate) fn count(
        self: &Arc<Self>,
        item: impl Into<Item>,
        owner: &Arc<Namespace>,
        maker: u32,
    ) -> Result<Arc<Counted>, Errno> {
        let mut steps = Vec::new();
        let (mut at, mut user) = (&**owner, maker);
        loop {
            let limits = (!at.is_first_user()).then(|| Arc::clone(&at.users.limits));
            steps.push(Step {
                place: (at.id(), user),
                limits,
            });
            let Some(parent) = at.users.parent() else {
                break;
            };
            user = at.users.owner();
            at = parent;
        }
        self.count_at(item.into(), steps, owner.counted())
    }
    /// Counts a new `item` at each of `steps`, or refuses it (`ENOSPC`).
    fn count_at(
        self: &Arc<Self>,
        item: Item,
        steps: Vec<Step>,
        owner: Option<Arc<Counted>>,
    ) -> Result<Arc<Counted>, Errno> {
        let mut counts = self.counts();
        for step in &steps {
            let there = counts.get(&(step.place, item)).copied().unwrap_or(0);
            let limits = step.limits.as_deref().unwrap_or(&self.first);
            if there >= limits.of(item).load(Ordering::SeqCst) {
                return Err(Errno(28)); // ENOSPC
            }
        }
        for step in &steps {
            *counts.entry((step.place, item)).or_default() += 1;
        }
        drop(counts);
        Ok(Arc::new(Counted {
            ledger: Arc::clone(self),
            item,
            steps,
            owner,
        }))
    }
    /// How many of `item` count for kernel user `user` of user namespace
    /// `at`.
    #[cfg(test)]
    pub(crate) fn counted(&self, item: impl Into<Item>, at: &Namespace, user: u32) -> u64 {
        let place = (at.id(), user);
        self.counts()
            .get(&(place, item.into()))
            .copied()
            .unwrap_or(0)
    }
}

/// Whom an item counts for in one user namespace, and that namespace's
/// limits: none for the first one, whose limits the [`Ledger`] has.
#[derive(Clone)]
struct Step {
    place: User,
    limits: Option<Arc<Limits>>,
}

/// An item's place in the counts, which its last hold gives back.
pub(crate) struct Counted {
    ledger: Arc<Ledger>,
    item: Item,
    /// From the user namespace it counts in up to the first one.
    steps: Vec<Step>,
    /// The place of the user namespace it counts in, which goes on counting
    /// as long, though it may be there no more: `listns` leaves out one that
    /// only this is left of, as Linux does (its active reference count).
    owner: Option<Arc<Counted>>,
}
impl Counted {
    /// Counts an `item` for the same user as this one: a watch or mark of
    /// the file this one is of.
    pub(crate) fn another(&self, item: Item) -> Result<Arc<Self>, Errno> {
        self.ledger
            .count_at(item, self.steps.clone(), self.owner.clone())
    }
    /// Whether the first user namespace is what it counts in.
    pub(crate) fn is_of_the_first(&self) -> bool {
        self.steps.len() == 1
    }
    /// What [`Namespace::grants`] says for the user namespace it counts in,
    /// which may be there no more.
    pub(crate) fn owner_grants(
        &self,
        own: &Namespace,
        euid: u32,
        effective: u64,
        cap: u64,
    ) -> bool {
        // A step's user made the namespace of the step before.
        self.steps
            .iter()
            .position(|step| step.place.0 == own.id())
            .is_some_and(|at| effective & cap == cap || at > 0 && self.steps[at].place.1 == euid)
    }
}
impl std::fmt::Debug for Counted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let users: Vec<_> = self.steps.iter().map(|step| step.place).collect();
        write!(f, "Counted({:?}, {users:?})", self.item)
    }
}
impl Drop for Counted {
    fn drop(&mut self) {
        let mut counts = self.ledger.counts();
        for &Step { place, .. } in &self.steps {
            if let Some(count) = counts.get_mut(&(place, self.item)) {
                *count -= 1;
                if *count == 0 {
                    counts.remove(&(place, self.item));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    /// What Linux 7.4 gave in a virtual machine of 1 to 12 GiB: `MemTotal`
    /// (KiB) and the limits on processes, pending signals and namespaces,
    /// all alike. Linux counts the memory free as it boots, some 10 MiB less
    /// than `MemTotal` there, which is 38 of them.
    #[test]
    fn half_the_threads_follow_the_memory_as_linux_counts_them() {
        for (kib, limit) in [
            (973_552, 3764),
            (2_004_212, 7790),
            (3_999_220, 15_583),
            (8_121_836, 31_687),
            (12_238_316, 47_767),
        ] {
            assert_eq!(super::half_the_threads(kib << 10) - 38, limit, "{kib} KiB");
        }
        assert_eq!(super::FIRST, 16_384);
    }
}
