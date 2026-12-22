//! `RLIMIT_NPROC`: how many tasks each user has, and what a user at its
//! limit may not do; and how many signals are queued for each, which
//! [`crate::sigpending`] limits.
//!
//! A task counts for its real user from the clone that made it: a thread
//! until it ends, a process until it is reaped. In a user namespace it also
//! counts for the namespace's owner in the parent, and so on up, and each of
//! those counts has a most of its own, set as the namespace was made.
//!
//! A change of the real user never fails for the limit. It marks the task
//! instead, whose next exec then fails if its user is still past the limit.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use paludarium_types::Errno;

use crate::users::Most;

/// `RLIMIT_NPROC`'s number.
pub(crate) const RLIMIT_NPROC: usize = 6;

/// A user namespace, by its inode, and a kernel user ID.
pub(crate) type User = (u32, u32);

/// Whom a task, or a signal queued for it, counts for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Place {
    /// Its real user in its user namespace, which its own limits hold for.
    pub(crate) user: User,
    /// The owner of each user namespace it is in, from the inside out, and
    /// the most those counts may have.
    pub(crate) owners: Vec<(User, Most)>,
}

impl Place {
    fn users(&self) -> impl Iterator<Item = User> + '_ {
        std::iter::once(self.user).chain(self.owners.iter().map(|&(user, _)| user))
    }
}

/// The tasks of each user of the machine, of whom one with none has no
/// entry, and the count of the signals queued for each, which the tasks and
/// the signals that count there keep.
#[derive(Debug, Default)]
pub(crate) struct Counts {
    tasks: Mutex<BTreeMap<User, u64>>,
    signals: Mutex<BTreeMap<User, Weak<AtomicU64>>>,
}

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
    past(&place.user, limit)
        || place
            .owners
            .iter()
            .any(|(user, most)| past(user, most.tasks))
}

/// The counts of queued signals that one [`Place`] adds to: its user's, then
/// each owner's with the most it may have.
#[derive(Debug)]
struct Queues(Vec<(Arc<AtomicU64>, u64)>);

impl Queues {
    /// Counts one more: not, with nothing counted, when that takes a count
    /// past its most, `limit` being the user's. With no `limit` it counts
    /// whatever there is.
    fn add(&self, limit: Option<u64>) -> bool {
        for (at, (count, most)) in self.0.iter().enumerate() {
            let before = count.fetch_add(1, Ordering::Relaxed);
            let most = if at == 0 {
                limit
            } else {
                limit.and(Some(*most))
            };
            if most.is_some_and(|most| before >= most) {
                Self::take(&self.0[..=at]);
                return false;
            }
        }
        true
    }
    fn take(counts: &[(Arc<AtomicU64>, u64)]) {
        for (count, _) in counts {
            count.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Counts {
    fn lock(&self) -> Table<'_> {
        self.tasks.lock().unwrap_or_else(PoisonError::into_inner)
    }
    fn queues(&self, place: &Place) -> Queues {
        let mut table = self.signals.lock().unwrap_or_else(PoisonError::into_inner);
        let mut count = |user| {
            table.get(&user).and_then(Weak::upgrade).unwrap_or_else(|| {
                table.retain(|_, count| count.strong_count() != 0);
                let count = Arc::default();
                table.insert(user, Arc::downgrade(&count));
                count
            })
        };
        let mut queues = vec![(count(place.user), u64::MAX)];
        queues.extend(
            place
                .owners
                .iter()
                .map(|&(user, most)| (count(user), most.signals)),
        );
        Queues(queues)
    }
    /// Counts the first task, which no limit stops.
    pub(crate) fn first(self: &Arc<Self>, place: Place) -> Charge {
        add(&mut self.lock(), &place);
        Charge {
            counts: Arc::clone(self),
            place: Mutex::new(Placed {
                place,
                queues: None,
            }),
            exceeded: AtomicBool::new(false),
        }
    }
    /// The tasks counted for `user`.
    #[cfg(test)]
    pub(crate) fn of(&self, user: User) -> u64 {
        self.lock().get(&user).copied().unwrap_or_default()
    }
    /// The signals queued for `user`.
    #[cfg(test)]
    pub(crate) fn signals_of(&self, user: User) -> u64 {
        let table = self.signals.lock().unwrap_or_else(PoisonError::into_inner);
        let count = table.get(&user).and_then(Weak::upgrade);
        count.map_or(0, |count| count.load(Ordering::Relaxed))
    }
    /// Whether nothing counts for anyone.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        let table = self.signals.lock().unwrap_or_else(PoisonError::into_inner);
        let mut queued = table.values().filter_map(Weak::upgrade);
        self.lock().is_empty() && queued.all(|count| count.load(Ordering::Relaxed) == 0)
    }
}

/// Where a task counts, and the counts of the signals queued there once one
/// was.
#[derive(Debug)]
struct Placed {
    place: Place,
    queues: Option<Arc<Queues>>,
}

/// One task's part in the counts, given back when dropped.
#[derive(Debug)]
pub(crate) struct Charge {
    counts: Arc<Counts>,
    place: Mutex<Placed>,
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
    fn place(&self) -> MutexGuard<'_, Placed> {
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
            place: Mutex::new(Placed {
                place,
                queues: None,
            }),
            exceeded: AtomicBool::new(self.exceeded.swap(false, Ordering::Relaxed)),
        })
    }
    /// Counts the task in `new` from here on. When its user is another one,
    /// that user's tasks without this one decide the mark; `root` is never
    /// marked.
    pub(crate) fn change_user(&self, new: Place, limit: u64, root: bool) {
        let mut place = self.place();
        let mut table = self.counts.lock();
        if new.user != place.place.user {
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
    fn shift(table: &mut Table<'_>, place: &mut Placed, new: Place) {
        add(table, &new);
        remove(table, &place.place);
        *place = Placed {
            place: new,
            queues: None,
        };
    }
    fn queues(&self) -> Arc<Queues> {
        let mut placed = self.place();
        let Placed { place, queues } = &mut *placed;
        Arc::clone(queues.get_or_insert_with(|| Arc::new(self.counts.queues(place))))
    }
    /// The signals queued for the task's user.
    pub(crate) fn signals(&self) -> u64 {
        self.queues().0[0].0.load(Ordering::Relaxed)
    }
    /// Counts a signal queued for the task, whose user it stays with; none,
    /// with nothing counted, when that takes a count past its most. With no
    /// `limit` it counts whatever there is.
    pub(crate) fn queue_signal(&self, limit: Option<u64>) -> Option<Arc<SignalCharge>> {
        let queues = self.queues();
        queues.add(limit).then(|| Arc::new(SignalCharge(queues)))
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
            if over(&self.counts.lock(), &place.place, limit) {
                return Err(Errno::EAGAIN);
            }
            self.exceeded.store(false, Ordering::Relaxed);
        }
        Ok(())
    }
}

/// One queued signal's, or one timer's, part in the counts, given back when
/// dropped.
#[derive(Debug)]
pub(crate) struct SignalCharge(Arc<Queues>);

impl Drop for SignalCharge {
    fn drop(&mut self) {
        Queues::take(&self.0.0);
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
        remove(&mut self.counts.lock(), &place.place);
    }
}

#[cfg(test)]
#[path = "nproc_tests.rs"]
mod tests;
