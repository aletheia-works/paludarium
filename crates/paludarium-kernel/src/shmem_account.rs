//! The overcommit charge of the pages that the files of a tmpfs mount, of
//! `/dev/shm` and of a memfd take as they are written, faulted in or
//! allocated: Linux's `shmem_acct_blocks`, which charges each page of a
//! `VM_NORESERVE` shmem file (every one but shared anonymous memory and
//! System V shared memory, charged whole as they are made) to
//! `vm_committed_as`, and `shmem_unacct_blocks`, which gives it back as the
//! page is freed. Both go to the machine's
//! [`crate::processes::Processes::shmem_charges`], so that `Committed_AS`
//! and a strict overcommit count them. A strict overcommit does not refuse
//! such a page itself, as Linux's `security_vm_enough_memory_mm` would:
//! what is left is counted over every address space, and a fault takes
//! its page in while its own space is held.
use paludarium_mmu::ShmemCharges;
use std::sync::Arc;

/// The [`paludarium_vfs::Account`] of a shmem file system, whose pages go
/// to the machine's charges.
pub(crate) struct ShmemBlocks(ShmemCharges);

impl ShmemBlocks {
    /// An account whose pages go to `charges`.
    pub(crate) fn new(charges: &ShmemCharges) -> Arc<Self> {
        Arc::new(Self(charges.clone()))
    }
}

impl paludarium_vfs::Account for ShmemBlocks {
    fn charge(&self, pages: u64) {
        self.0.add(pages);
    }
    fn uncharge(&self, pages: u64) {
        self.0.sub(pages);
    }
}
