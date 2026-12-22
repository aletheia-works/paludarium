//! `RLIMIT_NPROC`: how many tasks each user has, and what a user at its
//! limit may not do.
//!
//! A task counts for its real user from the clone that made it: a thread
//! until it ends, a process until it is reaped. In a user namespace it also
//! counts for the namespace's owner in the parent, and so on up, and each of
//! those counts has a most of its own, set as the namespace was made.
//!
//! A change of the real user never fails for the limit. It marks the task
//! instead, whose next exec then fails if its user is still past the limit.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use paludarium_types::Errno;

/// `RLIMIT_NPROC`'s number.
pub(crate) const RLIMIT_NPROC: usize = 6;

/// A user namespace, by its inode, and a kernel user ID.
pub(crate) type User = (u32, u32);

/// Whom a task counts for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Place {
    /// Its real user in its user namespace, which `RLIMIT_NPROC` limits.
    pub(crate) user: User,
    /// The owner of each user namespace it is in, from the inside out, and
    /// the most tasks that count may have.
    pub(crate) owners: Vec<(User, u64)>,
}

impl Place {
    fn users(&self) -> impl Iterator<Item = User> + '_ {
        std::iter::once(self.user).chain(self.owners.iter().map(|&(user, _)| user))
    }
}

/// The tasks of each user of the machine; a user with none has no entry.
#[derive(Debug, Default)]
pub(crate) struct Counts(Mutex<BTreeMap<User, u64>>);

type Table<'a> = MutexGuard<'a, BTreeMap<User, u64>>;

fn add(table: &mut Table<'_>, place: &Place) {
    for user in place.users() {
        *table.entry(user).or_default() += 1;
    }
}

fn remove(table: &mut Table<'_>, place: &Place) {
    for user in place.users() {
        if let Some(count) = table.get_mut(&user) {
            *count -= 1;
            if *count == 0 {
                table.remove(&user);
            }
        }
    }
}

/// Whether a count of `place` is past its most, `limit` being the user's.
fn over(table: &Table<'_>, place: &Place, limit: u64) -> bool {
    let past = |user: &User, most| table.get(user).is_some_and(|&count| count > most);
    past(&place.user, limit) || place.owners.iter().any(|(user, most)| past(user, *most))
}

impl Counts {
    fn lock(&self) -> Table<'_> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Counts the first task, which no limit stops.
    pub(crate) fn first(self: &Arc<Self>, place: Place) -> Charge {
        add(&mut self.lock(), &place);
        Charge {
            counts: Arc::clone(self),
            place: Mutex::new(place),
            exceeded: AtomicBool::new(false),
        }
    }
    /// The tasks counted for `user`.
    #[cfg(test)]
    pub(crate) fn of(&self, user: User) -> u64 {
        self.lock().get(&user).copied().unwrap_or_default()
    }
    /// Whether no task counts for anyone.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }
}

/// One task's part in the counts, given back when dropped.
#[derive(Debug)]
pub(crate) struct Charge {
    counts: Arc<Counts>,
    place: Mutex<Place>,
    /// The task's real user changed to one past the limit, and no exec or
    /// clone has gone through since.
    exceeded: AtomicBool,
}

impl Charge {
    /// The counts it is a part of.
    #[cfg(test)]
    pub(crate) fn counts(&self) -> Arc<Counts> {
        Arc::clone(&self.counts)
    }
    fn place(&self) -> MutexGuard<'_, Place> {
        self.place.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Counts a task that this one makes, in `place`: `EAGAIN`, with nothing
    /// counted, when that takes a count past its most; `limit` is none for a
    /// maker no limit stops. The new task is marked as its maker was, whose own mark goes.
    pub(crate) fn make(&self, place: Place, limit: Option<u64>) -> Result<Charge, Errno> {
        {
            let mut table = self.counts.lock();
            add(&mut table, &place);
            if limit.is_some_and(|limit| over(&table, &place, limit)) {
                remove(&mut table, &place);
                return Err(Errno::EAGAIN);
            }
        }
        Ok(Charge {
            counts: Arc::clone(&self.counts),
            place: Mutex::new(place),
            exceeded: AtomicBool::new(self.exceeded.swap(false, Ordering::Relaxed)),
        })
    }
    /// Counts the task in `new` from here on. When its user is another one,
    /// that user's tasks without this one decide the mark; `root` is never
    /// marked.
    pub(crate) fn change_user(&self, new: Place, limit: u64, root: bool) {
        let mut place = self.place();
        let mut table = self.counts.lock();
        if new.user != place.user {
            let exceeded = !root && over(&table, &new, limit);
            self.exceeded.store(exceeded, Ordering::Relaxed);
        }
        Self::shift(&mut table, &mut place, new);
    }
    /// Counts the task in `new`, a place in another user namespace, and
    /// leaves the mark.
    pub(crate) fn enter(&self, new: Place) {
        let mut place = self.place();
        let mut table = self.counts.lock();
        Self::shift(&mut table, &mut place, new);
    }
    fn shift(table: &mut Table<'_>, place: &mut Place, new: Place) {
        add(table, &new);
        remove(table, place);
        *place = new;
    }
    /// What exec asks before anything else: `EAGAIN` for a marked task whose
    /// user is still past `limit`, whoever it is; otherwise the mark goes,
    /// even if the exec then fails.
    pub(crate) fn exec(&self, limit: impl FnOnce() -> u64) -> Result<(), Errno> {
        // Most tasks are not marked, and take no lock.
        if self.exceeded.load(Ordering::Relaxed) {
            let limit = limit();
            // A task's place is locked before the table.
            let place = self.place();
            if over(&self.counts.lock(), &place, limit) {
                return Err(Errno::EAGAIN);
            }
            self.exceeded.store(false, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// A thread's own way to the [`Charge`] that counts it, which its process or
/// its thread keeps: nothing in a state that no clone made.
#[derive(Clone, Debug, Default)]
pub(crate) struct Counted(Option<Weak<Charge>>);

impl Counted {
    pub(crate) fn new(charge: &Arc<Charge>) -> Self {
        Self(Some(Arc::downgrade(charge)))
    }
    pub(crate) fn get(&self) -> Option<Arc<Charge>> {
        self.0.as_ref()?.upgrade()
    }
    /// This one, or `first` when there is nothing here.
    pub(crate) fn or<'a>(&'a self, first: &'a Self) -> &'a Self {
        if self.0.is_some() { self } else { first }
    }
}
impl PartialEq for Counted {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => a.ptr_eq(b),
            (a, b) => a.is_none() && b.is_none(),
        }
    }
}
impl Eq for Counted {}

impl Drop for Charge {
    fn drop(&mut self) {
        let place = self.place.get_mut().unwrap_or_else(PoisonError::into_inner);
        remove(&mut self.counts.lock(), place);
    }
}

#[cfg(test)]
#[path = "nproc_tests.rs"]
mod tests;
