//! The size of an address space's own futex hash, which
//! `prctl(PR_FUTEX_HASH)` reads and sets (Linux's `mm->futex.phash`). The
//! futexes here are told apart by their keys, not by buckets
//! ([`crate::futex`]), so the size changes nothing else: only what the
//! prctl answers, and when.
use std::sync::{Arc, Mutex, PoisonError};

use paludarium_types::Errno;

/// The hash an address space has, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Hash {
    /// Its buckets: 0 for the machine's hash, which the address space
    /// then keeps for good.
    slots: u32,
    /// Whether the prctl chose it, which threads made later do not grow.
    chosen: bool,
}

/// The hash of one address space, which every task that shares the
/// address space shares (`CLONE_VM`). A new address space, of a fork or an
/// exec, starts with none.
#[derive(Debug, Default)]
pub(crate) struct SpaceHash(Mutex<Option<Hash>>);

impl SpaceHash {
    fn hash(&self) -> Option<Hash> {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `PR_FUTEX_HASH_GET_SLOTS`: the buckets of the address space's own
    /// hash, or 0 while it uses the machine's.
    pub(crate) fn slots(&self) -> u32 {
        self.hash().map_or(0, |hash| hash.slots)
    }

    /// `PR_FUTEX_HASH_SET_SLOTS`: a hash of `slots` buckets, a power of
    /// two from 2, or 0 for the machine's (`EINVAL` for another number).
    /// Once it uses the machine's, no other is taken (`EBUSY`).
    pub(crate) fn choose(&self, slots: u32) -> Result<(), Errno> {
        if slots == 1 || !(slots == 0 || slots.is_power_of_two()) {
            return Err(Errno::EINVAL);
        }
        let mut hash = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*hash, Some(Hash { slots: 0, .. })) {
            return Err(Errno(16)); // EBUSY
        }
        *hash = Some(Hash {
            slots,
            chosen: true,
        });
        Ok(())
    }

    /// A task that will share the address space is made, by a process with
    /// `threads` threads on a machine with `cpus` CPUs: a hash not chosen
    /// grows to four buckets for each of those threads that a CPU could
    /// run at once, a power of two from 16. (Linux also keeps it within
    /// the machine's hash, 256 buckets for each CPU, which four for each
    /// CPU never reach.)
    pub(crate) fn grow(&self, threads: usize, cpus: usize) {
        let wanted = (4 * threads.min(cpus)).next_power_of_two().max(16);
        let wanted = u32::try_from(wanted).unwrap_or(u32::MAX);
        let mut hash = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match *hash {
            Some(Hash { chosen: true, .. }) => {}
            Some(Hash { slots, .. }) if slots >= wanted => {}
            _ => {
                *hash = Some(Hash {
                    slots: wanted,
                    chosen: false,
                });
            }
        }
    }
}

/// What a thread group keeps: its address space's hash, which a process
/// made with `CLONE_VM` takes too.
#[derive(Debug, Default)]
pub(crate) struct Slot(Mutex<Arc<SpaceHash>>);

impl Slot {
    pub(crate) fn get(&self) -> Arc<SpaceHash> {
        Arc::clone(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
    pub(crate) fn set(&self, hash: Arc<SpaceHash>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = hash;
    }
    /// A new address space (`execve`): no hash of its own.
    pub(crate) fn renew(&self) {
        self.set(Arc::default());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chosen_size_is_a_power_of_two_and_the_machine_hash_is_for_good() {
        let hash = SpaceHash::default();
        assert_eq!(hash.slots(), 0);
        for slots in [1, 3, 6, u32::MAX] {
            assert_eq!(hash.choose(slots), Err(Errno::EINVAL));
        }
        assert_eq!(hash.slots(), 0);
        for slots in [2, 4, 16, 1 << 16] {
            assert_eq!(hash.choose(slots), Ok(()));
            assert_eq!(hash.slots(), slots);
        }
        // A chosen size stays as threads are made.
        hash.grow(64, 64);
        assert_eq!(hash.slots(), 1 << 16);
        assert_eq!(hash.choose(0), Ok(()));
        assert_eq!(hash.slots(), 0);
        // The number is looked at before the machine's hash is.
        assert_eq!(hash.choose(6), Err(Errno::EINVAL));
        assert_eq!(hash.choose(32), Err(Errno(16)));
        assert_eq!(hash.choose(0), Err(Errno(16)));
        hash.grow(64, 64);
        assert_eq!(hash.slots(), 0);
    }

    #[test]
    fn threads_grow_a_hash_to_four_buckets_for_each_that_can_run() {
        let hash = SpaceHash::default();
        // The first thread: one thread made it.
        hash.grow(1, 4);
        assert_eq!(hash.slots(), 16);
        hash.grow(8, 4);
        assert_eq!(hash.slots(), 16);
        // With more CPUs, five threads want 20 buckets: 32.
        hash.grow(5, 8);
        assert_eq!(hash.slots(), 32);
        // It never shrinks.
        hash.grow(1, 8);
        assert_eq!(hash.slots(), 32);
        // Only as many threads as there are CPUs count.
        let one = SpaceHash::default();
        one.grow(1000, 1);
        assert_eq!(one.slots(), 16);
        let wide = SpaceHash::default();
        wide.grow(1000, 64);
        assert_eq!(wide.slots(), 256);
    }
}
