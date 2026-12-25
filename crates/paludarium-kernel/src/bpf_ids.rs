//! The IDs of BPF objects, by which `bpf(2)` finds one that no descriptor
//! of the caller's leads to. Each kind of object has its own.
use paludarium_types::Errno;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

const ENOSPC: Errno = Errno(28);

/// The last ID there is: they go from 1 up to `INT_MAX`, less 1.
pub(crate) const LAST: u32 = i32::MAX as u32 - 1;

/// The machine's objects of one kind, while something holds them.
pub(crate) struct Ids<T>(Mutex<Table<T>>);

struct Table<T> {
    /// Where the next search for a free ID starts.
    next: u32,
    objects: BTreeMap<u32, Weak<T>>,
}

impl<T> Default for Ids<T> {
    fn default() -> Self {
        Self(Mutex::new(Table {
            next: 1,
            objects: BTreeMap::new(),
        }))
    }
}

impl<T> Ids<T> {
    fn table(&self) -> MutexGuard<'_, Table<T>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The object that `make` makes for the ID it is given: the first free
    /// one after the last that was given out, around to 1 (`ENOSPC` with
    /// none free).
    pub(crate) fn publish(&self, make: impl FnOnce(u32) -> T) -> Result<Arc<T>, Errno> {
        let mut table = self.table();
        let start = table.next;
        let id = (start..=LAST)
            .chain(1..start)
            .find(|id| !table.objects.contains_key(id))
            .ok_or(ENOSPC)?;
        let object = Arc::new(make(id));
        table.objects.insert(id, Arc::downgrade(&object));
        table.next = id + 1;
        Ok(object)
    }

    /// The first ID in use from `id` on.
    pub(crate) fn next_from(&self, id: u32) -> Option<u32> {
        self.table().objects.range(id..).next().map(|(&id, _)| id)
    }

    /// The object of `id`, while it is there.
    pub(crate) fn find(&self, id: u32) -> Option<Arc<T>> {
        self.table().objects.get(&id).and_then(Weak::upgrade)
    }

    /// Frees the ID of an object whose last holder is letting go of it.
    pub(crate) fn free(&self, id: u32) {
        let mut table = self.table();
        if table
            .objects
            .get(&id)
            .is_some_and(|o| o.strong_count() == 0)
        {
            table.objects.remove(&id);
        }
    }

    /// Has the next search start at `id`.
    #[cfg(test)]
    pub(crate) fn start_at(&self, id: u32) {
        self.table().next = id;
    }
}
