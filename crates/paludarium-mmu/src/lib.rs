//! Software MMU for paludarium.
//!
//! A guest address space is a two-level page table of 4 KiB pages: a sparse
//! directory (one entry per 512 pages) pointing at dense tables of 512 page
//! entries. Every access goes through checked guest addresses; a missing
//! page or a protection violation returns a [`Fault`] and never panics.
//!
//! Page contents are atomic words so that `read`/`write` work through a
//! shared reference without `unsafe` (the CPU writes guest memory while the
//! address space is shared, and later units add threads). Page entries are
//! created lazily on the first write, so the cost of a mapping does not
//! depend on its size.
#![forbid(unsafe_code)]

mod space_lock;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use std::sync::{
    Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockReadGuard,
    RwLockWriteGuard, Weak,
};

use paludarium_types::{Errno, GuestAddr, PAGE_SIZE, USER_ADDRESS_LIMIT};
use space_lock::{SpaceGuard, SpaceMutex};

/// Number of page entries in one lower-level page table.
pub const ENTRIES_PER_TABLE: u64 = 512;
/// The pages a read fault maps around itself from a file's page cache
/// (Linux's default `fault_around_bytes`, 64 KiB).
const FAULT_AROUND_PAGES: u64 = 16;

/// `vm.mmap_min_addr` at first (`CONFIG_DEFAULT_MMAP_MIN_ADDR` of Debian,
/// Ubuntu and the CI runners): no mapping without a fixed address goes
/// below it, nor a fixed one without `CAP_SYS_RAWIO`.
pub const MMAP_MIN_ADDR: u64 = 0x10000;

/// A machine's `vm.mmap_min_addr`, which each of its address spaces looks
/// at as it places a mapping, moves one or grows a stack, and its sysctl
/// sets ([`AddressSpace::with_min_addr`]).
pub type MinAddr = Arc<AtomicU64>;

/// `vm.max_map_count` at first (`DEFAULT_MAX_MAP_COUNT`): `USHRT_MAX` less
/// the margin an ELF core keeps (`MAPCOUNT_ELF_CORE_MARGIN`).
pub const DEFAULT_MAX_MAP_COUNT: i32 = u16::MAX as i32 - 5;

/// A machine's `vm.max_map_count`, how many VMAs each of its address spaces
/// may have, which its sysctl sets ([`AddressSpace::with_max_map_count`]).
pub type MaxMapCount = Arc<AtomicI32>;

/// What overcommit lets memory charged to it take, as Linux's
/// `__vm_enough_memory` decides by `vm.overcommit_memory`: anything (1,
/// `OVERCOMMIT_ALWAYS`); no one request of more pages than the machine's
/// memory and swap (0, `OVERCOMMIT_GUESS`); or, kept strictly (2,
/// `OVERCOMMIT_NEVER`), only while the pages charged stay below the commit
/// limit less the reserves, of which `room` pages are left.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Overcommit {
    #[default]
    Always,
    Guess {
        pages: u64,
    },
    Never {
        room: i64,
    },
}

impl Overcommit {
    /// Whether a charge of `pages` is allowed, which then takes them from
    /// what a strict overcommit leaves, as a charge that succeeds stays
    /// counted in `vm_committed_as`. A strict one refuses even no pages
    /// once nothing is left, as Linux's does.
    pub fn take(&mut self, pages: u64) -> bool {
        match self {
            Self::Always => true,
            Self::Guess { pages: total } => pages <= *total,
            Self::Never { room } => {
                let pages = i64::try_from(pages).unwrap_or(i64::MAX);
                if pages < *room {
                    *room -= pages;
                    true
                } else {
                    false
                }
            }
        }
    }
}

/// What a new mapping charges against overcommit ([`AddressSpace::map_charged`]):
/// private memory that may be written charges its pages less those of the
/// charged mappings it replaces (`__mmap_setup`); shared anonymous memory
/// charges all of them, as its file does (`shmem_acct_size`), and keeps
/// them in `charges` while the memory lives.
#[derive(Clone, Debug)]
pub enum Charge {
    Private(Overcommit),
    Shared {
        overcommit: Overcommit,
        charges: ShmemCharges,
    },
}

/// The pages a machine's shmem files charge against overcommit for as long
/// as they live, which Linux counts in `vm_committed_as`: what
/// `shmem_acct_size` charges as a file is made, given back by
/// `shmem_unacct_size` as its inode is evicted
/// ([`SharedPages::charged`]), and what `shmem_acct_blocks` charges page by
/// page for the files that were not charged whole ([`Self::add`]).
#[derive(Clone, Debug, Default)]
pub struct ShmemCharges(Arc<AtomicU64>);

impl ShmemCharges {
    /// The pages charged now.
    #[must_use]
    pub fn pages(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
    /// Charges `pages` more: those a shmem file takes one by one as it is
    /// written (`shmem_acct_blocks`).
    pub fn add(&self, pages: u64) {
        self.0.fetch_add(pages, Ordering::Relaxed);
    }
    /// Gives back `pages` of those [`Self::add`] charged
    /// (`shmem_unacct_blocks`).
    pub fn sub(&self, pages: u64) {
        let _ = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |now| {
                Some(now.saturating_sub(pages))
            });
    }
}

/// The pages one shmem file charges, given back when the last clone of its
/// [`SharedPages`] goes.
#[derive(Debug)]
struct ShmemCharge {
    pages: u64,
    charges: ShmemCharges,
}

impl Drop for ShmemCharge {
    fn drop(&mut self) {
        self.charges.0.fetch_sub(self.pages, Ordering::Relaxed);
    }
}
/// Where `MAP_32BIT` looks for room, from the lowest address up
/// (`find_start_end`, without its random start).
const LOW_AREA: std::ops::Range<u64> = 0x4000_0000..0x8000_0000;
/// Linux's default `stack_guard_gap`, 256 pages: a mapping that grows down
/// does not grow within it of the mapping below, and no new mapping is placed
/// within it below one (`vm_start_gap`).
pub const STACK_GUARD_GAP: u64 = 256 * PAGE_SIZE;

/// Default top of the region searched for mappings without a fixed address.
pub const DEFAULT_MMAP_TOP: u64 = 0x7fff_0000_0000;

const PAGE_BYTES: usize = 4096;

/// Page protection, using the Linux `PROT_*` bit values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Prot(u8);

impl Prot {
    pub const NONE: Prot = Prot(0);
    pub const READ: Prot = Prot(1);
    pub const WRITE: Prot = Prot(2);
    pub const EXEC: Prot = Prot(4);
    pub const READ_WRITE: Prot = Prot(3);
    pub const READ_EXEC: Prot = Prot(5);

    /// Builds a protection from `PROT_*` bits; unknown bits are rejected.
    #[must_use]
    pub fn from_bits(bits: u64) -> Option<Prot> {
        if bits & !7 != 0 {
            return None;
        }
        u8::try_from(bits).ok().map(Prot)
    }

    /// The `PROT_*` bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether every bit of `other` is set.
    #[must_use]
    pub const fn contains(self, other: Prot) -> bool {
        self.0 & other.0 == other.0
    }

    /// Union of two protections.
    #[must_use]
    pub const fn union(self, other: Prot) -> Prot {
        Prot(self.0 | other.0)
    }

    /// x86 pages are readable whenever they are mapped with any access.
    const fn allows_read(self) -> bool {
        self.0 != 0
    }
}

/// What a mapping was created for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MappingKind {
    ElfSegment,
    Anonymous,
    Stack,
    Heap,
    /// A file mapped by `mmap`: the pages of the file's page cache
    /// ([`SharedPages`]), which a private mapping copies on its first write
    /// to each.
    File,
}

/// Why [`AddressSpaceData::split_plan`] refuses a change, and where the
/// first of its two splits is when Linux makes that one before it refuses
/// the second.
struct SplitRefused {
    errno: Errno,
    first: Option<u64>,
}

/// A contiguous, page-aligned region of the address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub start: GuestAddr,
    pub length: u64,
    pub prot: Prot,
    pub kind: MappingKind,
    /// Linux's `anon_vma`, which the Linux VMA it was part of was given when
    /// a page of it was first written: it keeps it through splits and
    /// `mremap`, and one of its own replaces it in a `fork`ed child. VMAs of
    /// two do not merge, and a core dump writes a private mapping whole for
    /// it.
    pub anon_vma: Option<AnonVma>,
    /// How far, with wrapping, the page offset Linux gives private
    /// anonymous memory (`vm_pgoff`, where it was first) is from its
    /// address: what `mremap` moved it by once it had an `anon_vma`. VMAs
    /// merge only where it is the same.
    pub moved: u64,
    /// The Linux VMA that holds it starts here, apart from the one just
    /// below though the two are alike: a `fork`ed child's VMAs, which
    /// `dup_mmap` copies one for one, and what `MREMAP_DONTUNMAP` moves next
    /// to the place it left, which Linux master's `copy_vma` does not merge
    /// with it. A change Linux merges VMAs after ends it
    /// ([`AddressSpaceData::merged`]).
    pub kept_apart: bool,
    /// `mseal` sealed it (Linux's `VM_SEALED`): it is not unmapped, moved,
    /// resized or given another protection (EPERM), and its anonymous
    /// read-only pages are not discarded.
    pub sealed: bool,
    /// `MADV_DONTFORK` (Linux's `VM_DONTCOPY`): a `fork`ed child does not
    /// get it.
    pub dont_fork: bool,
    /// `MADV_WIPEONFORK` (Linux's `VM_WIPEONFORK`): a `fork`ed child gets it
    /// with none of its pages, as new zero-filled memory.
    pub wipe_on_fork: bool,
    /// `MADV_DONTDUMP` (Linux's `VM_DONTDUMP`): a core dump holds none of it.
    pub dont_dump: bool,
    /// `mmap` made it with `MAP_DROPPABLE` (Linux's `VM_DROPPABLE`), which
    /// gives it [`Self::no_reserve`], [`Self::wipe_on_fork`] and
    /// [`Self::dont_dump`] for good: `MADV_KEEPONFORK` and `MADV_DODUMP`
    /// refuse it, `mlock` leaves it as it is, KSM ignores it and no
    /// `userfaultfd` registers it. Linux may drop its pages under memory
    /// pressure, which never comes here.
    pub droppable: bool,
    /// `MADV_GUARD_INSTALL` put guards in its Linux VMA (`VM_MAYBE_GUARD`),
    /// which stays when they go, does not stop a merge, and makes `fork`
    /// copy the VMA's page tables.
    pub maybe_guard: bool,
    /// `mlock` locked it (Linux's `VM_LOCKED`), and with `MLOCK_ONFAULT`
    /// brings in only the pages something touches (`VM_LOCKONFAULT`).
    pub locked: Option<Lock>,
    /// Its memory is charged against overcommit (Linux's `VM_ACCOUNT`):
    /// private memory that was writable, unless `MAP_NORESERVE`.
    pub account: bool,
    /// `MAP_NORESERVE` made it (Linux's `VM_NORESERVE`).
    pub no_reserve: bool,
    /// `MADV_SEQUENTIAL` or `MADV_RANDOM` (`VM_SEQ_READ`, `VM_RAND_READ`).
    pub read_hint: Option<ReadHint>,
    /// `MADV_HUGEPAGE` or `MADV_NOHUGEPAGE`, which `MAP_STACK` gives too
    /// (`VM_HUGEPAGE`, `VM_NOHUGEPAGE`).
    pub huge_pages: Option<bool>,
    /// `MADV_MERGEABLE` or `PR_SET_MEMORY_MERGE` (KSM's `VM_MERGEABLE`).
    pub mergeable: bool,
    /// It grows down (Linux's `VM_GROWSDOWN`): the main stack, and a
    /// mapping `mmap` made with `MAP_GROWSDOWN`. An access to an unmapped
    /// page below it extends it ([`AddressSpace::grow_down`]), and no
    /// mapping is placed within [`STACK_GUARD_GAP`] below it.
    pub grows_down: bool,
    /// A `userfaultfd` registered it (Linux's `vm_userfaultfd_ctx` and
    /// `VM_UFFD_*`), which a `fork`ed child and a move by `mremap` keep
    /// only with [`Userfault::EVENT_FORK`] and [`Userfault::EVENT_REMAP`],
    /// as Linux's with `UFFD_FEATURE_EVENT_FORK` and
    /// `UFFD_FEATURE_EVENT_REMAP`.
    pub userfault: Option<Userfault>,
    /// A file on a mount that runs nothing (`noexec`) backs it, so it may
    /// never be executable: Linux's `do_mmap` clears its `VM_MAYEXEC`, and
    /// `mprotect` then refuses `PROT_EXEC` (`EACCES`).
    pub no_exec: bool,
    /// Linux's `VM_SOFTDIRTY`: every new VMA but the initial stack has it
    /// until `clear_refs` clears it, a merge gives it to the whole merged
    /// VMA (`VMA_STICKY_FLAGS`), and `pagemap` shows each of its pages
    /// soft-dirty ([`AddressSpaceData::spread_soft_dirty`]).
    pub soft_dirty: bool,
    /// The name `prctl(PR_SET_VMA_ANON_NAME)` gave its anonymous memory
    /// (Linux's `anon_vma_name`), which `/proc/<pid>/maps` shows as
    /// `[anon:<name>]` and which splits, `fork` and `mremap` keep.
    pub anon_name: Option<AnonName>,
}

/// The `anon_vma` of a Linux VMA ([`Mapping::anon_vma`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnonVma {
    id: u64,
    /// The VMA came by `fork` (`vma_is_fork_child`: its `anon_vma_chain`
    /// also has its parent's), or was split from one that did: it does not
    /// merge with one that has no `anon_vma`, and gives its own to none.
    forked: bool,
}

impl AnonVma {
    /// One no VMA of any address space has.
    fn fresh(forked: bool) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        AnonVma {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            forked,
        }
    }
    /// Linux v7.0's `is_mergeable_anon_vma` of two VMAs: those of one, of
    /// none, or of one and none unless the one came by `fork`.
    fn mergeable(a: Option<Self>, b: Option<Self>) -> bool {
        match (a, b) {
            (None, None) => true,
            (Some(one), None) | (None, Some(one)) => !one.forked,
            (Some(a), Some(b)) => a.id == b.id,
        }
    }
}

/// A name `prctl(PR_SET_VMA_ANON_NAME)` gave anonymous memory
/// ([`Mapping::anon_name`]): its slot in its address space's names
/// ([`AnonNames`]), so that a mapping stays `Copy` and two mappings of one
/// name compare equal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AnonName(u32);

/// The names an address space's mappings were given ([`AnonName`]), each
/// once: copied to a `fork`ed child, and gone with the space. A name no
/// mapping holds any more is let go as the table grows, its slot taken
/// again.
#[derive(Clone, Debug, Default)]
struct AnonNames {
    by_id: Vec<Option<Arc<[u8]>>>,
    ids: std::collections::HashMap<Arc<[u8]>, u32>,
}

impl AnonNames {
    /// The id `name` has, if it has one.
    fn known(&self, name: &[u8]) -> Option<AnonName> {
        self.ids.get(name).map(|&id| AnonName(id))
    }
    /// The id of `name`, given its own slot if it has none, after the
    /// names none of `live()` holds are let go once the table has grown to
    /// a power of two of 64 or more. `live` runs only then.
    fn intern(
        &mut self,
        name: &[u8],
        live: impl FnOnce() -> std::collections::HashSet<AnonName>,
    ) -> AnonName {
        if let Some(id) = self.known(name) {
            return id;
        }
        if self.by_id.len() >= 64 && self.by_id.len().is_power_of_two() {
            let live = live();
            for (id, slot) in self.by_id.iter_mut().enumerate() {
                let id = AnonName(u32::try_from(id).unwrap_or(u32::MAX));
                if !live.contains(&id)
                    && let Some(gone) = slot.take()
                {
                    self.ids.remove(&gone);
                }
            }
        }
        let name: Arc<[u8]> = Arc::from(name);
        let id = match self.by_id.iter().position(Option::is_none) {
            Some(free) => {
                self.by_id[free] = Some(Arc::clone(&name));
                free
            }
            None => {
                self.by_id.push(Some(Arc::clone(&name)));
                self.by_id.len() - 1
            }
        };
        let id = u32::try_from(id).unwrap_or(u32::MAX);
        self.ids.insert(name, id);
        AnonName(id)
    }
    /// The bytes of the name `id` is, if it is one of the names here.
    fn bytes(&self, id: AnonName) -> Option<Arc<[u8]>> {
        self.by_id.get(id.0 as usize).cloned().flatten()
    }
}

/// What `UFFDIO_REGISTER` ([`AddressSpaceData::userfault_register`]) or
/// `UFFDIO_UNREGISTER` ([`AddressSpaceData::userfault_unregister`]) did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reregistered {
    /// The parts whose waits end: those that lost a mode or their
    /// registration, and the one an unregistering stopped at, as Linux wakes
    /// its waits before it changes the VMA. The one a registering stopped at
    /// is not among them.
    pub woken: Vec<(u64, u64)>,
    /// `ENOMEM` when a VMA would have split past `vm.max_map_count`: the
    /// ones before it are changed, it kept its registration but lost its
    /// pages' write protection to an unregistering, and the rest are as they
    /// were.
    pub refused: Option<Errno>,
}

/// What a fill of a registered range goes to, which a copy whose source
/// had to be waited for compares with what it finds then, as Linux's
/// `mfill_retry_state_changed` does: the modes, whether the memory is
/// shared, and the file, the open file and the offset the mapping shows, if
/// any.
#[derive(Clone)]
pub struct FillTarget {
    /// The modes the range is registered with ([`Userfault::modes`]), of
    /// [`Userfault::MISSING`], [`Userfault::WP`], [`Userfault::MINOR`] and
    /// [`Userfault::RWP`].
    pub modes: u8,
    shared: bool,
    file: Option<(Option<u64>, u64)>,
    /// What tells its open file ([`PageSource::open_file`]), kept so that
    /// no later open can be taken for it.
    source: Option<Arc<dyn PageSource>>,
}

impl PartialEq for FillTarget {
    fn eq(&self, other: &Self) -> bool {
        let open = |target: &Self| target.source.as_ref().map(|s| s.open_file());
        (self.modes, self.shared, self.file) == (other.modes, other.shared, other.file)
            && open(self) == open(other)
    }
}

/// The `userfaultfd` a mapping reports its faults to, and why
/// ([`Mapping::userfault`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Userfault {
    /// The kernel's number for the `userfaultfd`.
    pub context: u64,
    /// The modes, as `UFFDIO_REGISTER` numbers them:
    /// [`Userfault::MISSING`], [`Userfault::WP`], [`Userfault::MINOR`] and
    /// [`Userfault::RWP`]; and those the `userfaultfd`'s features give:
    /// [`Userfault::WP_UNPOPULATED`], [`Userfault::WP_ASYNC`],
    /// [`Userfault::EVENT_FORK`] and [`Userfault::EVENT_REMAP`].
    pub modes: u8,
}

impl Userfault {
    /// `UFFDIO_REGISTER_MODE_MISSING` (`VM_UFFD_MISSING`): an access to a
    /// page that has none faults to the `userfaultfd`.
    pub const MISSING: u8 = 1;
    /// `UFFDIO_REGISTER_MODE_WP` (`VM_UFFD_WP`): a write to a page
    /// `UFFDIO_WRITEPROTECT` protected faults to the `userfaultfd`.
    pub const WP: u8 = 2;
    /// `UFFDIO_REGISTER_MODE_MINOR` (`VM_UFFD_MINOR`): an access to a page
    /// of shmem that its page cache has but the mapping has no entry for
    /// faults to the `userfaultfd`, which `UFFDIO_CONTINUE` maps it for.
    pub const MINOR: u8 = 4;
    /// `UFFDIO_REGISTER_MODE_RWP` (`VM_UFFD_RWP`, not in Linux 7.0): any
    /// access to a page `UFFDIO_RWPROTECT` protected faults to the
    /// `userfaultfd`. Never with [`Userfault::WP`].
    pub const RWP: u8 = 8;
    /// The modes whose protection a page's entry keeps (Linux's
    /// `userfaultfd_protected`), of which a mapping has one at most.
    const PROTECTS: u8 = Userfault::WP | Userfault::RWP;
    /// Not a mode of `UFFDIO_REGISTER`: the `userfaultfd` took
    /// `UFFD_FEATURE_WP_UNPOPULATED`, so `UFFDIO_WRITEPROTECT` protects the
    /// pages of private anonymous memory that have no entry too, with
    /// markers, as Linux's `userfaultfd_wp_use_markers` has it. Shmem's
    /// get markers either way.
    pub const WP_UNPOPULATED: u8 = 1 << 6;
    /// Not a mode of `UFFDIO_REGISTER`: the `userfaultfd` took
    /// `UFFD_FEATURE_WP_ASYNC`, so a write to a page `UFFDIO_WRITEPROTECT`
    /// protected does not fault to it: the write clears the protection
    /// and goes on, as Linux's `do_wp_page` clears `_PAGE_UFFD_WP` when
    /// `userfaultfd_wp_async`. With [`Userfault::WP`] alone, any memory
    /// may be registered (`vma_can_userfault`).
    pub const WP_ASYNC: u8 = 1 << 7;
    /// Not a mode of `UFFDIO_REGISTER`: the `userfaultfd` took
    /// `UFFD_FEATURE_EVENT_FORK`, so a `fork`ed child keeps the
    /// registration, which the kernel moves to the child's own
    /// `userfaultfd` ([`AddressSpaceData::userfault_renumber`]), and the
    /// write protection of its pages (`dup_userfaultfd`, and
    /// `copy_present_pte` with `userfaultfd_wp(dst_vma)`).
    pub const EVENT_FORK: u8 = 1 << 5;
    /// Not a mode of `UFFDIO_REGISTER`: the `userfaultfd` took
    /// `UFFD_FEATURE_EVENT_REMAP`, so a mapping `mremap` moves keeps the
    /// registration and the write protection of its pages
    /// (`mremap_userfaultfd_prep`, and `move_ptes`).
    pub const EVENT_REMAP: u8 = 1 << 4;
}

/// Why an access waits for a `userfaultfd` ([`AddressSpace::userfault_for`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserfaultReason {
    /// The page has none ([`Userfault::MISSING`]).
    Missing,
    /// Shmem's page cache has the page, and the mapping no entry for it
    /// ([`Userfault::MINOR`]).
    Minor,
    /// A write to a page `UFFDIO_WRITEPROTECT` protected ([`Userfault::WP`]).
    Protected,
    /// An access to a page `UFFDIO_RWPROTECT` protected
    /// ([`Userfault::RWP`]).
    Accessed,
}

/// How a mapping is read ([`Mapping::read_hint`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadHint {
    Sequential,
    Random,
}

/// What an install of guards that has to start again gives
/// ([`AddressSpaceData::guard`]): Linux's `ERESTARTNOINTR`, which the
/// system call turns into a restart, and never the guest's error.
pub const GUARD_RESTART: Errno = Errno(513);

/// The page faults that the calling host thread's accesses take, which
/// count to its guest thread as they are taken, as Linux's
/// `mm_account_fault` counts them to `current` (`perf`'s `page-faults`).
/// They are those of `mm_account_fault` with the registers of an access: a
/// read or fetch of a page that had no entry yet (Linux maps the zero page
/// or the file's), and a write to a page with no frame of its own yet (its
/// first write, the copy of a page-cache page of a private mapping or of a
/// frame `fork` shared). An access through `get_user_pages` is not among
/// them, as it passes no registers and so no `perf` event: a core dump's,
/// `ptrace`'s and a lock's population's, with `FOLL_FORCE`, and those
/// made in [`through_gup`] (`process_vm_readv`'s, `MADV_POPULATE_READ`'s,
/// a population's writes), without. Their faults are kept apart
/// ([`Sink::forced`]), for the thread's `min_flt` alone.
///
/// The kernel [`bind`]s the host thread to its guest thread's [`Sink`]
/// as it starts to run it, before its first instruction, and says when it
/// works for it ([`set_kernel`]); a host thread no guest thread is bound to
/// keeps its faults itself, for [`take`] and [`take_forced`] or for the
/// first [`bind`].
pub mod faults {
    use core::cell::{Cell, RefCell};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Where a guest thread's faults count: the minor ones of its own code
    /// (`user`) and of the kernel's accesses for it (`kernel`), those
    /// through `get_user_pages` (`forced`), which are no `perf` event, and
    /// the major ones (`major`): a kernel access's fault that a
    /// `userfaultfd` had it try again.
    pub trait Sink: Send + Sync {
        fn user(&self) -> &AtomicU64;
        fn kernel(&self) -> &AtomicU64;
        fn forced(&self) -> &AtomicU64;
        fn major(&self) -> &AtomicU64;
        /// A kernel access's fault `at` that ends in an error
        /// ([`resolve`]): `page-faults` alone counts it.
        fn unfinished(&self, at: At) {
            let _ = at;
        }
        /// A fault that made its count `nth`, of the kernel's accesses or
        /// the thread's own code's, a `major` one or not, `at`, which is
        /// told where [`trace_addresses`] asked for it.
        fn fault(&self, kernel: bool, major: bool, nth: u64, at: At) {
            let _ = (kernel, major, nth, at);
        }
    }

    /// Where a fault was, and whether the page was there before it, as it
    /// is for a write to one that is to be copied.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct At {
        pub addr: u64,
        pub present: bool,
    }

    /// Whether the sinks are told the faults' addresses.
    static ADDRESSES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// From now on every [`Sink`] of the process is told its faults'
    /// addresses ([`Sink::fault`]).
    pub fn trace_addresses() {
        ADDRESSES.store(true, Ordering::SeqCst);
    }
    /// Whether [`trace_addresses`] asked for them.
    pub fn addresses_traced() -> bool {
        ADDRESSES.load(Ordering::Relaxed)
    }

    std::thread_local! {
        static TAKEN: Cell<u64> = const { Cell::new(0) };
        static FORCED: Cell<u64> = const { Cell::new(0) };
        static SINK: RefCell<Option<Arc<dyn Sink>>> = const { RefCell::new(None) };
        static KERNEL: Cell<bool> = const { Cell::new(false) };
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static GUP: Cell<Gup> = const { Cell::new(Gup::No) };
        static NOTED: Cell<bool> = const { Cell::new(false) };
        static DISABLED: Cell<bool> = const { Cell::new(false) };
        static RETRIED: Cell<Option<(u64, bool)>> = const { Cell::new(None) };
        static PENDING: Cell<Option<Pending>> = const { Cell::new(None) };
        static RESOLVER: RefCell<Option<Arc<dyn Resolver>>> = const { RefCell::new(None) };
    }

    /// Whether an access goes through `get_user_pages`, and how.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Gup {
        /// It is a copy, whose fault the CPU takes.
        No,
        /// Its fault may drop the space's lock and try again
        /// (`FAULT_FLAG_ALLOW_RETRY`): `FOLL_UNLOCKABLE`, as `process_vm_rw`,
        /// `mm_populate`, `MADV_POPULATE` and `pin_user_pages_fast` have it.
        Unlockable,
        /// Its fault may not: `ptrace`'s, a core dump's, `mprotect`'s.
        Locked,
    }

    /// What a kernel access to user memory that faults may do before it
    /// fails: for a copy (`gup` false), what an instruction's fault may, as
    /// Linux's `do_user_addr_fault` serves the kernel's faults so, which is
    /// to grow a mapping that grows down ([`Self::grow`], asked first) or to
    /// wait for a `userfaultfd` to fill the page; for one through
    /// `get_user_pages`, only the wait, as `gup_vma_lookup` expands no
    /// stack. `space` is the one it accesses, which is not the thread's own
    /// for `process_vm_readv`'s. It is asked with no lock of the space held.
    pub trait Resolver: Send + Sync {
        /// Waits for a `userfaultfd` to serve the fault, and says whether
        /// the access may be tried again (`VM_FAULT_RETRY`).
        fn resolve(&self, space: &super::MemoryView, addr: u64, write: bool, gup: bool) -> bool;
        /// Serves the fault without a wait, for an access through
        /// `get_user_pages` that may not drop the space's lock, as Linux's
        /// `do_uffd_rwp` ends a page's protection for any access when the
        /// `userfaultfd` has `UFFD_FEATURE_RWP_ASYNC`; whether the access
        /// may be tried again. None by default.
        fn serve(&self, _space: &super::MemoryView, _addr: u64, _write: bool) -> bool {
            false
        }
        /// Grows the mapping of `space` above `addr` down to it, as Linux's
        /// `expand_stack` does for the calling thread; whether it did.
        fn grow(&self, space: &super::MemoryView, addr: u64) -> bool;
    }

    /// Resolves the calling host thread's kernel accesses that fault with
    /// `resolver` from now on (none for `None`); returns what it had.
    pub fn set_resolver(resolver: Option<Arc<dyn Resolver>>) -> Option<Arc<dyn Resolver>> {
        RESOLVER.with(|r| std::mem::replace(&mut *r.borrow_mut(), resolver))
    }

    /// Whether the faults of the calling host thread's guest code are
    /// refused from now on: an access that would take one fails, with a
    /// [`super::Fault`] of a mapped page, and leaves the page as it was,
    /// each time it is made, until [`super::AddressSpace::touch`] brings
    /// the page in. So a fault stops the thread at its instruction, where a
    /// `perf` event samples it.
    pub fn arm(armed: bool) {
        ARMED.with(|a| a.set(armed));
    }
    /// The fault that refuses the access the calling host thread makes `at`
    /// a page it is about to take one of, a `write`, a `fetch` or a read, if
    /// it does. Out of the way of the accesses that take none.
    #[cold]
    #[inline(never)]
    pub(crate) fn refused(at: At, write: bool, fetch: bool) -> Option<super::Fault> {
        let armed = ARMED.with(Cell::get);
        if !armed || KERNEL.with(Cell::get) || GUP.with(Cell::get) != Gup::No {
            return None;
        }
        Some(super::Fault {
            addr: super::GuestAddr(at.addr),
            write,
            fetch,
            mapped: true,
            present: at.present,
            bus: false,
            poison: false,
        })
    }

    /// Runs `f` with the calling host thread's faults not resolved, as
    /// Linux's `pagefault_disable` has an access fail at once that would
    /// wait: for one made under a lock another thread may need meanwhile.
    /// Its faults that fail are not counted either ([`unfinished`]).
    pub fn unresolved<T>(f: impl FnOnce() -> T) -> T {
        struct Restore(Option<Arc<dyn Resolver>>);
        impl Drop for Restore {
            fn drop(&mut self) {
                set_resolver(self.0.take());
            }
        }
        let _restore = Restore(set_resolver(None));
        uncounted(f)
    }

    /// Runs `f` with the calling host thread's faults that fail not
    /// counted ([`unfinished`]): for an access with faults disabled, and for
    /// the emulator's own checks of a range ([`super::AddressSpace::check_read`]),
    /// which Linux makes with no access, so that no fault counts until the
    /// copy that follows faults.
    pub(crate) fn uncounted<T>(f: impl FnOnce() -> T) -> T {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                DISABLED.with(|d| d.set(self.0));
            }
        }
        let _restore = Restore(DISABLED.with(|d| d.replace(true)));
        f()
    }

    /// Whether the kernel's access to the space `space` views that took
    /// `fault` may be tried again, as the calling host thread's resolver
    /// says; an instruction's access and a bus error are not resolved here,
    /// and one through `get_user_pages` that may not drop the lock
    /// ([`through_gup_locked`]) only where it waits for nothing
    /// ([`Resolver::serve`]).
    /// `scope` is the access's, which keeps the record of its retries
    /// ([`retry_scope`]) from the first fault it resolves.
    pub(crate) fn resolve(
        space: impl FnOnce() -> super::MemoryView,
        fault: &super::Fault,
        scope: &mut Option<RetryScope>,
    ) -> bool {
        let page = (fault.addr.0 & !(super::PAGE_SIZE - 1), fault.write);
        // What is pending is this access's once it has its scope, which
        // hides another's. A fault elsewhere: the retry of the one before
        // got past it.
        let pending = |page_is: fn(&(u64, bool), &(u64, bool)) -> bool| {
            PENDING
                .with(Cell::get)
                .is_some_and(|pending| page_is(&pending.page, &page))
        };
        if scope.is_some() && pending(|a, b| a != b) {
            count_pending();
        }
        let retried = resolve_once(space, fault, scope);
        // The retry fails: Linux's `mm_account_fault` counts no fault that
        // ends in an error, and `fault_signal_pending` none that a fatal
        // signal ends.
        if !retried && scope.is_some() && pending(|a, b| a == b) {
            PENDING.with(Cell::take);
        }
        if !retried {
            unfinished(fault);
        }
        retried
    }

    /// Linux's `TASK_SIZE_MAX`: `access_ok` refuses a kernel access past
    /// it before it could fault.
    const USER_END: u64 = (1 << 47) - super::PAGE_SIZE;

    /// A kernel access's `fault` is not resolved, and the access fails, as
    /// with `EFAULT`: Linux's `do_user_addr_fault` counted it in
    /// `page-faults` as it started, and `mm_account_fault` counts no error
    /// in `min_flt` or `minor-faults`. Not so for an access with faults
    /// disabled ([`unresolved`]: `faulthandler_disabled`), a check of a
    /// range ([`uncounted`]), one through `get_user_pages`, which takes no
    /// fault of the CPU, or one past user space.
    fn unfinished(fault: &super::Fault) {
        let gup = GUP.with(Cell::get);
        if !KERNEL.with(Cell::get)
            || gup != Gup::No
            || DISABLED.with(Cell::get)
            || fault.fetch
            || fault.addr.0 >= USER_END
        {
            return;
        }
        SINK.with(|sink| {
            // A kernel access is made for a bound thread
            // (`KernelFaults::enter`).
            if let Some(counts) = sink.borrow().as_ref() {
                counts.unfinished(At {
                    addr: fault.addr.0,
                    present: fault.present,
                });
            }
        });
    }

    fn resolve_once(
        space: impl FnOnce() -> super::MemoryView,
        fault: &super::Fault,
        scope: &mut Option<RetryScope>,
    ) -> bool {
        let gup = GUP.with(Cell::get);
        if !KERNEL.with(Cell::get) || fault.bus || fault.fetch {
            return false;
        }
        if gup == Gup::Locked {
            return RESOLVER
                .with(|r| r.borrow().clone())
                .is_some_and(|resolver| resolver.serve(&space(), fault.addr.0, fault.write));
        }
        scope.get_or_insert_with(retry_scope);
        // Taken out first, so that what it does may itself access memory.
        let Some(resolver) = RESOLVER.with(|r| r.borrow().clone()) else {
            return false;
        };
        let space = space();
        // The stack grows within the fault (`lock_mm_and_find_vma`), which
        // is then minor.
        if gup == Gup::No && resolver.grow(&space, fault.addr.0) {
            return true;
        }
        let retried = resolver.resolve(&space, fault.addr.0, fault.write, gup != Gup::No);
        if retried && gup == Gup::No {
            retry_major(fault);
        }
        retried
    }

    /// A retried fault of a kernel access, not counted yet: its page, a
    /// write or not, and where it was.
    #[derive(Clone, Copy)]
    struct Pending {
        page: (u64, bool),
        at: At,
    }

    /// A kernel access's fault is tried again, as a `userfaultfd` lets it:
    /// a kernel-mode fault does not run under the VMA's lock first, so
    /// Linux's `do_user_addr_fault` retries it with `FAULT_FLAG_TRIED`, and
    /// `mm_account_fault` counts it once, as a major one, when the retry
    /// completes, whether it brings the page in or finds it there. So it is
    /// counted when the retry gets past the page ([`count_pending`]): the
    /// access ends ([`RetryScope`]) or faults elsewhere, or the retry's own
    /// fault brings the page in ([`count`]). A second wait of the same fault
    /// adds nothing, and one that fails ([`resolve`]), as for a fatal
    /// signal, takes it back.
    fn retry_major(fault: &super::Fault) {
        let retried = (fault.addr.0 & !(super::PAGE_SIZE - 1), fault.write);
        if RETRIED.with(|r| r.replace(Some(retried))) == Some(retried) {
            return;
        }
        NOTED.with(|noted| noted.set(true));
        PENDING.with(|pending| {
            pending.set(Some(Pending {
                page: retried,
                at: At {
                    addr: fault.addr.0,
                    present: fault.present,
                },
            }));
        });
    }

    /// Counts the pending retried fault ([`retry_major`]), if there is
    /// one, as a major fault.
    fn count_pending() {
        let Some(Pending { at, .. }) = PENDING.with(Cell::take) else {
            return;
        };
        SINK.with(|sink| {
            // A kernel access is made for a bound thread
            // (`KernelFaults::enter`).
            if let Some(counts) = sink.borrow().as_ref() {
                let nth = counts
                    .major()
                    .fetch_add(1, Ordering::SeqCst)
                    .wrapping_add(1);
                if ADDRESSES.load(Ordering::Relaxed) {
                    counts.fault(true, true, nth, at);
                }
            }
        });
    }

    /// Grows a mapping of the space `space` views down to `addr`, as the
    /// calling host thread's resolver can; whether it grew.
    pub(crate) fn grow(space: &super::MemoryView, addr: u64) -> bool {
        let resolver = RESOLVER.with(|r| r.borrow().clone());
        KERNEL.with(Cell::get) && resolver.is_some_and(|resolver| resolver.grow(space, addr))
    }

    /// Serves the fault of a forced access (`ptrace`'s, `/proc/<pid>/mem`'s)
    /// at `addr`, a `write` or not, where nothing need be waited for, as the
    /// calling host thread's resolver can ([`Resolver::serve`]); whether
    /// the access may be tried again.
    pub(crate) fn serve(space: &super::MemoryView, addr: u64, write: bool) -> bool {
        let resolver = RESOLVER.with(|r| r.borrow().clone());
        KERNEL.with(Cell::get)
            && resolver.is_some_and(|resolver| resolver.serve(space, addr, write))
    }

    /// Adds a fault to the bound sink's count `forced` or not; `false`
    /// when the host thread is not bound. It was `at` there.
    fn add(forced: bool, at: At) -> bool {
        SINK.with(|sink| {
            let sink = sink.borrow();
            let Some(counts) = sink.as_ref() else {
                return false;
            };
            let kernel = KERNEL.with(Cell::get);
            let field = if forced {
                counts.forced()
            } else if kernel {
                counts.kernel()
            } else {
                counts.user()
            };
            let nth = field.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
            if !forced && ADDRESSES.load(Ordering::Relaxed) {
                counts.fault(kernel, false, nth, at);
            }
            true
        })
    }

    /// Hides the record of a retried fault ([`retry_major`]) that an
    /// access outside this one left, and puts it back when this one, which
    /// holds what this returns, ends: so the record is only of the retries
    /// of one access, and a later access that faults on the page again
    /// counts its own fault.
    ///
    /// When the access ends, a retried fault of its that is still pending
    /// ([`retry_major`]) has not failed: the retry got past the page, and
    /// it is counted then.
    fn retry_scope() -> RetryScope {
        RetryScope(RETRIED.with(Cell::take), PENDING.with(Cell::take))
    }
    pub(crate) struct RetryScope(Option<(u64, bool)>, Option<Pending>);
    impl Drop for RetryScope {
        fn drop(&mut self) {
            count_pending();
            RETRIED.with(|r| r.set(self.0.take()));
            PENDING.with(|p| p.set(self.1.take()));
        }
    }

    /// Counts a fault of a `write` or a read `at`, unless it is the retry
    /// of a kernel access's fault, which brings the page in and completes:
    /// that counts as the major one it is ([`retry_major`]).
    pub(crate) fn count(at: At, write: bool) {
        NOTED.with(|noted| noted.set(true));
        if let Some(retried) = RETRIED.with(Cell::take)
            && retried == (at.addr & !(super::PAGE_SIZE - 1), write)
            && KERNEL.with(Cell::get)
        {
            count_pending();
            return;
        }
        if GUP.with(Cell::get) != Gup::No {
            count_forced();
        } else if !add(false, at) {
            TAKEN.with(|taken| taken.set(taken.get().wrapping_add(1)));
        }
    }

    /// What `f` gives, and whether a fault was counted ([`count`]) while it
    /// ran.
    pub(crate) fn noted<T>(f: impl FnOnce() -> T) -> (T, bool) {
        let was = NOTED.with(|noted| noted.replace(false));
        let result = f();
        let counted = NOTED.with(|noted| noted.replace(was));
        (result, counted)
    }

    pub(crate) fn count_forced() {
        if !add(true, At::default()) {
            FORCED.with(|forced| forced.set(forced.get().wrapping_add(1)));
        }
    }

    /// Counts the calling host thread's faults to `counts` from now on, and
    /// adds those it took while it was not bound.
    pub fn bind(counts: Arc<dyn Sink>) {
        let bound = SINK.with(|sink| {
            sink.borrow()
                .as_ref()
                .is_some_and(|bound| core::ptr::addr_eq(Arc::as_ptr(bound), Arc::as_ptr(&counts)))
        });
        if bound {
            return;
        }
        let field = if KERNEL.with(Cell::get) {
            counts.kernel()
        } else {
            counts.user()
        };
        field.fetch_add(take(), Ordering::SeqCst);
        counts.forced().fetch_add(take_forced(), Ordering::SeqCst);
        SINK.with(|sink| *sink.borrow_mut() = Some(counts));
    }

    /// Runs `f` with the calling host thread's faults counted to `counts`,
    /// then to what it was bound to before (or to nothing): work the kernel
    /// does there as another guest thread, whose faults Linux counts to
    /// that task, as the dumping thread's for a core another thread
    /// writes.
    pub fn counted_to<T>(counts: Arc<dyn Sink>, f: impl FnOnce() -> T) -> T {
        struct Restore(Option<Arc<dyn Sink>>);
        impl Drop for Restore {
            fn drop(&mut self) {
                SINK.with(|sink| *sink.borrow_mut() = self.0.take());
            }
        }
        let _restore = Restore(SINK.with(|sink| sink.borrow_mut().replace(counts)));
        f()
    }

    /// Counts no more of the calling host thread's faults to the guest
    /// thread it was bound to, as that thread is done there.
    pub fn unbind() {
        SINK.with(|sink| sink.borrow_mut().take());
        arm(false);
    }

    /// Runs `f` with the calling host thread's accesses its guest code's,
    /// and their faults taken, not refused.
    pub(crate) fn taken_as_own<T>(f: impl FnOnce() -> T) -> T {
        struct Restore(bool, bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                set_kernel(self.0);
                arm(self.1);
            }
        }
        let _restore = Restore(set_kernel(false), ARMED.with(|a| a.replace(false)));
        f()
    }

    /// Whether the calling host thread's accesses are the kernel's from now
    /// on (a system call's, a signal frame's), or its guest code's; returns
    /// what it was.
    pub fn set_kernel(kernel: bool) -> bool {
        // What a retried fault left ([`retry_major`]) ends with the work it
        // was of.
        RETRIED.with(|r| r.set(None));
        PENDING.with(|p| p.set(None));
        KERNEL.with(|was| was.replace(kernel))
    }

    /// Runs `f` with the calling host thread's accesses made through
    /// `get_user_pages` without `FOLL_FORCE`: they keep the permission
    /// checks of a read or a write, but `handle_mm_fault` is passed no
    /// registers, so their faults count to the task's `min_flt` with no
    /// `perf` event ([`Sink::forced`], [`take_forced`]), as Linux's
    /// `mm_account_fault` counts them. A fault may drop the space's lock
    /// and try again (`FOLL_UNLOCKABLE`), so it waits for a `userfaultfd`.
    pub fn through_gup<T>(f: impl FnOnce() -> T) -> T {
        through(Gup::Unlockable, f)
    }

    /// [`through_gup`], with the space's lock kept: a page that a
    /// `userfaultfd` should fill fails (`handle_userfault` without
    /// `FAULT_FLAG_ALLOW_RETRY`), as for `mprotect`'s population.
    pub fn through_gup_locked<T>(f: impl FnOnce() -> T) -> T {
        through(Gup::Locked, f)
    }

    fn through<T>(how: Gup, f: impl FnOnce() -> T) -> T {
        struct Restore(Gup);
        impl Drop for Restore {
            fn drop(&mut self) {
                GUP.with(|gup| gup.set(self.0));
            }
        }
        let _restore = Restore(GUP.with(|gup| gup.replace(how)));
        f()
    }

    /// The faults taken while the calling host thread was not bound, since
    /// the last call.
    #[must_use]
    pub fn take() -> u64 {
        TAKEN.with(|taken| taken.replace(0))
    }

    /// The faults that reads and writes through `get_user_pages` took
    /// while the calling host thread was not bound, since the last call: a
    /// read of a page that had no entry (a core dump's, `PTRACE_PEEKDATA`'s,
    /// a lock's population's) and a forced write that needs a frame of its
    /// own (`PTRACE_POKEDATA`'s), and every fault of an access in
    /// [`through_gup`]. Linux's `mm_account_fault` adds them to
    /// the calling task's `min_flt` with no `perf` event.
    #[must_use]
    pub fn take_forced() -> u64 {
        FORCED.with(|forced| forced.replace(0))
    }
}

/// The bits of Linux's `vm_flags` that `/proc/<pid>/smaps` shows
/// ([`Vma::flags`]), as `include/linux/mm.h` numbers them.
pub mod vm {
    pub const READ: u64 = 1 << 0;
    pub const WRITE: u64 = 1 << 1;
    pub const EXEC: u64 = 1 << 2;
    pub const SHARED: u64 = 1 << 3;
    pub const MAYREAD: u64 = 1 << 4;
    pub const MAYWRITE: u64 = 1 << 5;
    pub const MAYEXEC: u64 = 1 << 6;
    pub const MAYSHARE: u64 = 1 << 7;
    pub const GROWSDOWN: u64 = 1 << 8;
    pub const PFNMAP: u64 = 1 << 10;
    pub const MAYBE_GUARD: u64 = 1 << 11;
    pub const LOCKED: u64 = 1 << 13;
    pub const IO: u64 = 1 << 14;
    pub const SEQ_READ: u64 = 1 << 15;
    pub const RAND_READ: u64 = 1 << 16;
    pub const DONTCOPY: u64 = 1 << 17;
    pub const DONTEXPAND: u64 = 1 << 18;
    pub const LOCKONFAULT: u64 = 1 << 19;
    pub const ACCOUNT: u64 = 1 << 20;
    pub const NORESERVE: u64 = 1 << 21;
    pub const HUGETLB: u64 = 1 << 22;
    pub const WIPEONFORK: u64 = 1 << 25;
    pub const DONTDUMP: u64 = 1 << 26;
    pub const UFFD_MISSING: u64 = 1 << 9;
    pub const UFFD_WP: u64 = 1 << 12;
    /// `VM_UFFD_MINOR`, which `smaps` names `ui`.
    pub const UFFD_MINOR: u64 = 1 << 41;
    pub const SOFTDIRTY: u64 = 1 << 27;
    pub const MIXEDMAP: u64 = 1 << 28;
    pub const HUGEPAGE: u64 = 1 << 29;
    pub const NOHUGEPAGE: u64 = 1 << 30;
    pub const MERGEABLE: u64 = 1 << 31;
    /// `VM_DROPPABLE`, which `smaps` names `dp`.
    pub const DROPPABLE: u64 = 1 << 40;
    pub const SEALED: u64 = 1 << 42;
    /// `VM_UFFD_RWP`, which `smaps` names `ur`.
    pub const UFFD_RWP: u64 = 1 << 43;
}

/// How a mapping is locked ([`Mapping::locked`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lock {
    /// Every page is brought in (`VM_LOCKED`).
    Populated,
    /// Pages are brought in as they are touched (`VM_LOCKONFAULT`).
    OnFault,
}

/// The `madvise` advice that sets or clears a flag of the VMAs of a range
/// ([`AddressSpace::advise_flags`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlagAdvice {
    DontFork,
    DoFork,
    WipeOnFork,
    KeepOnFork,
    DontDump,
    DoDump,
    /// `MADV_NORMAL`, `MADV_SEQUENTIAL` and `MADV_RANDOM`.
    Read(Option<ReadHint>),
    /// `MADV_HUGEPAGE` (`true`) and `MADV_NOHUGEPAGE`.
    HugePages(bool),
    /// `MADV_MERGEABLE` (`true`) and `MADV_UNMERGEABLE`.
    Mergeable(bool),
}

/// What the file of a shared mapping lets it do (Linux's `VM_SHARED` and
/// `VM_MAYWRITE`, which `do_mmap` and a memfd's seals clear).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedWrites {
    /// The file is open for writing: `mprotect` may make the mapping
    /// writable.
    Allowed,
    /// The file is open for writing but sealed against it: the mapping
    /// is `VM_SHARED` but may not become writable.
    Sealed,
    /// The file is open only for reading: neither.
    ReadOnly,
}

/// The bits of a `/proc/<pid>/pagemap` entry, as Linux's `fs/proc/task_mmu.c`
/// numbers them.
pub mod pagemap {
    /// Bit 55: the page or its VMA is soft-dirty.
    pub const SOFT_DIRTY: u64 = 1 << 55;
    /// Bit 56: the page is mapped only here.
    pub const EXCLUSIVE: u64 = 1 << 56;
    /// Bit 57: `userfaultfd` write-protects it.
    pub const UFFD_WP: u64 = 1 << 57;
    /// Bit 58: a guard region's page (`MADV_GUARD_INSTALL`).
    pub const GUARD_REGION: u64 = 1 << 58;
    /// Bit 61: a file's page or shared memory's.
    pub const FILE: u64 = 1 << 61;
    /// Bit 62: a swap entry, which a guard marker also is.
    pub const SWAP: u64 = 1 << 62;
    /// Bit 63: the page is present.
    pub const PRESENT: u64 = 1 << 63;
}

/// The categories of a page that `PAGEMAP_SCAN` matches and reports
/// ([`Scan`]), as Linux's `include/uapi/linux/fs.h` numbers them.
pub mod scan {
    /// Its VMA may be write-protected by the scan: registered for
    /// `UFFDIO_REGISTER_MODE_WP` with `UFFD_FEATURE_WP_ASYNC`, and either
    /// not anonymous or with `UFFD_FEATURE_WP_UNPOPULATED`.
    pub const WPALLOWED: u64 = 1 << 0;
    /// The page is not write-protected: an empty entry, or a present page
    /// or marker without uffd-wp; where there is no page table, only in a
    /// VMA registered for write protection.
    pub const WRITTEN: u64 = 1 << 1;
    /// A file's page or shared memory's.
    pub const FILE: u64 = 1 << 2;
    /// The page is present.
    pub const PRESENT: u64 = 1 << 3;
    /// A swap entry: a guard, poison or uffd-wp marker.
    pub const SWAPPED: u64 = 1 << 4;
    /// The zero page.
    pub const PFNZERO: u64 = 1 << 5;
    /// A huge page, which there are none of.
    pub const HUGE: u64 = 1 << 6;
    /// The page or its VMA is soft-dirty.
    pub const SOFT_DIRTY: u64 = 1 << 7;
    /// A guard region's page.
    pub const GUARD: u64 = 1 << 8;
    /// The page is not protected from any access (`UFFDIO_RWPROTECT`), so
    /// was accessed since its protection, if it had one: a present page or
    /// a marker in a VMA registered for read-write protection
    /// (`UFFDIO_REGISTER_MODE_RWP`, not in Linux 7.0), as Linux master's
    /// `pagemap_page_category` gives it.
    pub const ACCESSED: u64 = 1 << 9;
    /// Every category a request may name (Linux's `PM_SCAN_CATEGORIES`).
    pub const ALL: u64 = (1 << 10) - 1;
}

/// A `PAGEMAP_SCAN` request as Linux's `do_pagemap_scan` keeps it through
/// its walks ([`AddressSpaceData::pagemap_scan`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scan {
    /// Where the scan ends, page-aligned.
    pub end: u64,
    /// `PM_SCAN_WP_MATCHING`: write-protect the pages it matches.
    pub write_protect: bool,
    /// `PM_SCAN_CHECK_WPASYNC`: stop at a VMA it may not write-protect.
    pub check_wp_async: bool,
    /// `category_inverted`: the categories that match when a page lacks them.
    pub inverted: u64,
    /// `category_mask`: the categories a page must all have.
    pub required: u64,
    /// `category_anyof_mask`: the categories a page must have one of, if any.
    pub any_of: u64,
    /// `return_mask`: the categories a region reports.
    pub returned: u64,
    /// `max_pages`: how many pages it may report at most.
    pub max_pages: u64,
    /// How many pages it reported so far.
    pub found: u64,
    /// `walk_end`: where a walk stopped for want of room, or 0.
    pub walk_end: u64,
}

impl Scan {
    /// Whether a page of `categories` matches (`pagemap_scan_is_interesting_page`).
    fn matches(&self, categories: u64) -> bool {
        let categories = categories ^ self.inverted;
        categories & self.required == self.required
            && (self.any_of == 0 || categories & self.any_of != 0)
    }
    /// Whether a VMA of `categories` is walked (`pagemap_scan_is_interesting_vma`).
    fn matches_vma(&self, categories: u64) -> bool {
        let required = self.required & scan::WPALLOWED;
        (categories ^ self.inverted) & required == required
    }
}

/// Why a walk of [`AddressSpaceData::pagemap_scan`] stopped early.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanStop {
    /// Its regions or its pages ran out (`ENOSPC`), at [`Scan::walk_end`].
    Full,
    /// `PM_SCAN_CHECK_WPASYNC` met a VMA it may not write-protect (`EPERM`).
    Refused,
}

/// What one walk of [`AddressSpaceData::pagemap_scan`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScanWalk {
    /// The regions it reports: start, end and categories.
    pub regions: Vec<[u64; 3]>,
    /// Why it stopped before the end, if it did.
    pub stop: Option<ScanStop>,
}

/// The bytes of address space one page table maps (Linux's `PMD_SIZE`).
const BLOCK_SIZE: u64 = ENTRIES_PER_TABLE * PAGE_SIZE;

/// How a mapping would hold a large folio around a page it faults in
/// ([`PageSource::admit`]), as `thp_vma_suitable_orders` and
/// `vma_thp_disabled` look at the VMA.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HugeFit {
    /// The largest order, up to a PMD's 9, whose aligned extent around the
    /// page lies in the mapping at file offsets aligned as its addresses
    /// are; 0 for none.
    pub order: u8,
    /// `MADV_HUGEPAGE` (`true`) or `MADV_NOHUGEPAGE` on the mapping.
    pub advised: Option<bool>,
}

/// Adds `[from, to)` to `ranges`, joining it to the last one it continues.
fn add_range(ranges: &mut Vec<(u64, u64)>, from: u64, to: u64) {
    match ranges.last_mut() {
        Some((_, end)) if *end == from => *end = to,
        _ => ranges.push((from, to)),
    }
}

/// The regions a walk reports, as Linux's bounce buffer holds them: at most
/// `capacity`, or none kept without one.
struct ScanOutput {
    regions: Vec<[u64; 3]>,
    capacity: Option<usize>,
}

impl ScanOutput {
    /// Reports `[addr, *end)` with `categories` (`pagemap_scan_output`): as
    /// many of its pages as `max_pages` leaves room for, in the last region
    /// if it continues it, else in a new one if there is room; `*end` is
    /// moved back to what was reported.
    fn output(
        &mut self,
        scan: &mut Scan,
        categories: u64,
        addr: u64,
        end: &mut u64,
    ) -> Result<(), ScanStop> {
        let Some(capacity) = self.capacity else {
            return Ok(());
        };
        let categories = categories & scan.returned;
        let mut pages = (*end - addr) / PAGE_SIZE;
        let mut result = Ok(());
        if scan
            .found
            .checked_add(pages)
            .is_none_or(|total| total > scan.max_pages)
        {
            let excess = scan.found.wrapping_add(pages).wrapping_sub(scan.max_pages);
            *end = end.saturating_sub(excess.saturating_mul(PAGE_SIZE));
            pages = pages.saturating_sub(excess);
            result = Err(ScanStop::Full);
        }
        if !self.push(categories, addr, *end, capacity) {
            *end = addr;
            pages = 0;
            result = Err(ScanStop::Full);
        }
        scan.found += pages;
        if result.is_err() {
            scan.walk_end = *end;
        }
        result
    }
    /// `pagemap_scan_push_range`.
    fn push(&mut self, categories: u64, addr: u64, end: u64, capacity: usize) -> bool {
        let count = self.regions.len();
        let Some(last) = self.regions.last_mut() else {
            self.regions.push([addr, end, categories]);
            return true;
        };
        if addr == last[1] && categories == last[2] {
            last[1] = end;
            return true;
        }
        if last[1] != 0 {
            if count >= capacity {
                return false;
            }
            self.regions.push([addr, end, categories]);
        } else {
            *last = [addr, end, categories];
        }
        true
    }
}

/// What a page table holds for a mapped page, as Linux's `folio_walk`
/// finds it for `move_pages` ([`AddressSpace::page_state`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageState {
    /// Nothing touched the page since it was mapped or discarded: no page.
    Absent,
    /// Only read, in private anonymous memory: Linux's shared zero page.
    Zero,
    /// A page of its own, a file's, or shared memory's.
    Present,
}

/// What a core dump needs to know of the Linux VMA at an address
/// ([`AddressSpace::core_state`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoreState {
    /// A page of the VMA was written ([`Mapping::anon_vma`]).
    pub written: bool,
    /// The VMA is a shared mapping.
    pub shared: bool,
    /// The VMA is a shared mapping of a file that a name links
    /// ([`PageSource::linked`]); a shared anonymous one maps none.
    pub linked: bool,
    /// Where in its file a file mapping starts.
    pub file_offset: Option<u64>,
    /// The file of a file mapping has an execute bit in its mode now
    /// ([`PageSource::executable`]): a core then holds its first page for
    /// the ELF headers bit without looking for the ELF magic.
    pub executable: bool,
}

/// The file a mapping maps ([`AddressSpace::mapped_file`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MappedFile {
    /// Its path ([`PageSource::name`]).
    pub name: Option<Vec<u8>>,
    /// Whether it has a file of its own: shared anonymous memory has none,
    /// where Linux gives it one of no name.
    pub source: bool,
    /// Where the mapping's address lies in it.
    pub offset: u64,
}

/// One shared mapping of an address space, as
/// [`AddressSpace::shared_fragments`] lists them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedFragment {
    pub start: u64,
    pub end: u64,
    /// Where `start` lies in the shared memory (a file's offset).
    pub offset: u64,
    /// The open file it maps ([`PageSource::open_file`]), or 0 for none.
    pub open_file: usize,
    /// It maps secret memory ([`PageSource::secret`]).
    pub secret: bool,
}

/// A Linux VMA as `/proc/<pid>/maps` shows it ([`MemoryView::vma_from`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vma {
    pub start: u64,
    pub end: u64,
    pub prot: Prot,
    /// The mapping is shared (Linux's `VM_MAYSHARE`).
    pub shared: bool,
    /// Where in its file the VMA starts, or 0 without a file.
    pub offset: u64,
    /// Its file, if it has one: shared anonymous memory has one with no
    /// [`MappedFile::source`], as Linux gives it a file of no name.
    pub file: Option<MappedFile>,
    /// The device and inode of its file.
    pub identity: (u64, u64),
    /// It lies across the break's range (Linux's `vma_is_initial_heap`).
    pub heap: bool,
    /// Linux's `vm_flags` of it ([`vm`]).
    pub flags: u64,
    /// The name `prctl(PR_SET_VMA_ANON_NAME)` gave it
    /// ([`Mapping::anon_name`]).
    pub anon_name: Option<Arc<[u8]>>,
}

/// What a VMA's pages hold, as Linux's `smaps_account` counts them, in
/// pages ([`MemoryView::usage`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Pages with an entry of their own (`Rss`); a page of private memory
    /// only read shows Linux's zero page, which is not counted.
    pub resident: u64,
    /// Those accessed since they were mapped or `clear_refs` cleared them
    /// (`Referenced`).
    pub referenced: u64,
    /// Those that more than one page table entry maps, in any process
    /// (`Shared_*`), and of them the dirty ones.
    pub shared_clean: u64,
    pub shared_dirty: u64,
    /// The rest (`Private_*`).
    pub private_clean: u64,
    pub private_dirty: u64,
    /// The pages of private memory, not a file's (`Anonymous`).
    pub anonymous: u64,
    /// Those of the rest that shmem holds, of shared memory of no file, a
    /// shmem file or System V shared memory (Linux's `PageSwapBacked`), as
    /// `mm_counter` counts them in `MM_SHMEMPAGES`.
    pub shmem: u64,
    /// Each page's size divided by how many entries map it, in bytes
    /// shifted left by [`Usage::PSS_SHIFT`], as Linux's `mss->pss` sums it
    /// (`Pss`), and that of the dirty pages (`Pss_Dirty`).
    pub pss: u64,
    pub pss_dirty: u64,
    /// [`Usage::pss`] split by what each page is, as `smaps_account` sums
    /// it for `smaps_rollup`: anonymous (`Pss_Anon`), shmem's, a page of
    /// shared memory of no file, a shmem file or System V shared memory
    /// (Linux's `PageSwapBacked`, `Pss_Shmem`), or another file's
    /// (`Pss_File`).
    pub pss_anon: u64,
    pub pss_file: u64,
    pub pss_shmem: u64,
    /// The most page table entries that map one of its pages, in any
    /// process (`numa_maps`' `mapmax`, Linux's `folio_precise_page_mapcount`).
    pub mapcount_max: u64,
    /// The anonymous pages `MADV_FREE` made lazily freeable and that no
    /// write dirtied since (`LazyFree`); they count as clean.
    pub lazyfree: u64,
}

/// The VMAs whose pages `clear_refs` 1, 2 and 3 make unreferenced
/// ([`MemoryView::clear_referenced`]): all, those with no file
/// (`CLEAR_REFS_ANON`) or those with one (`CLEAR_REFS_MAPPED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Referenced {
    All,
    Anonymous,
    File,
}

impl Usage {
    /// The fixed point of [`Usage::pss`], Linux's `PSS_SHIFT`.
    pub const PSS_SHIFT: u32 = 12;
}

impl Mapping {
    /// A `fork`ed child keeps its registration for write or read-write
    /// protection ([`Userfault::EVENT_FORK`]) and gets its page tables, unless
    /// `MADV_DONTFORK` or `MADV_WIPEONFORK` leaves the child none.
    fn keeps_protection_on_fork(&self) -> bool {
        self.userfault.is_some_and(|u| {
            u.modes & Userfault::EVENT_FORK != 0 && u.modes & Userfault::PROTECTS != 0
        }) && !self.dont_fork
            && !self.wipe_on_fork
    }
    /// Exclusive end address.
    #[must_use]
    pub const fn end(&self) -> u64 {
        self.start.0 + self.length
    }
    /// The lowest address a new mapping may end at below it: its start, or
    /// [`STACK_GUARD_GAP`] lower for one that grows down (Linux's
    /// `vm_start_gap`, 0 where that wraps).
    #[must_use]
    pub const fn start_gap(&self) -> u64 {
        if self.grows_down {
            self.start.0.saturating_sub(STACK_GUARD_GAP)
        } else {
            self.start.0
        }
    }
}

/// A failed guest memory access: the faulting address and whether it was a
/// write. Becomes SIGSEGV for the guest, or SIGBUS when `bus` is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub addr: GuestAddr,
    pub write: bool,
    /// The failed access was instruction fetch.
    pub fetch: bool,
    /// The address belonged to a guest mapping at the time of the fault.
    pub mapped: bool,
    /// The software page entry was resident and accessible in user mode.
    pub present: bool,
    /// The page of a file mapping lies wholly past the end of its file,
    /// where Linux raises SIGBUS.
    pub bus: bool,
    /// The page is poisoned (`UFFDIO_POISON`, Linux's `PTE_MARKER_POISONED`):
    /// Linux's `handle_pte_marker` gives `VM_FAULT_HWPOISON`, SIGBUS with
    /// `BUS_MCEERR_AR`, and a system call's copy `EFAULT`. `bus` is set too.
    pub poison: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
    Fetch,
    /// Loader writes into read-only segments while preparing the image.
    Setup,
    /// A core dump reads any mapped page, as Linux's `get_dump_page` does
    /// with `FOLL_FORCE`.
    Dump,
    /// `ptrace` writes with `FOLL_FORCE`: any page of a private mapping,
    /// whose copy-on-write it breaks, and a shared one only where it may be
    /// written (`check_vma_flags`).
    ForceWrite,
}

impl Access {
    fn permitted(self, prot: Prot) -> bool {
        match self {
            Access::Read => prot.allows_read(),
            Access::Write => prot.contains(Prot::WRITE),
            Access::Fetch => prot.contains(Prot::EXEC),
            Access::Setup | Access::Dump | Access::ForceWrite => true,
        }
    }

    fn is_write(self) -> bool {
        matches!(self, Access::Write | Access::Setup | Access::ForceWrite)
    }
}

/// The guest memory of a session, as a cgroup's `memory.current` against
/// its `memory.max`: a page frame counts from its first write until the last
/// address space holding it lets it go, once however many share it; and so
/// do the bytes the kernel holds for the guest elsewhere ([`Self::take`]).
#[derive(Debug)]
pub struct MemoryMeter {
    max: u64,
    used: AtomicU64,
}

impl MemoryMeter {
    /// A meter allowing `max` bytes.
    #[must_use]
    pub const fn new(max: u64) -> Self {
        MemoryMeter {
            max,
            used: AtomicU64::new(0),
        }
    }

    /// The bytes it allows.
    #[must_use]
    pub const fn max(&self) -> u64 {
        self.max
    }

    /// The bytes held now.
    #[must_use]
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::SeqCst)
    }

    fn charge(&self) -> bool {
        self.take(PAGE_SIZE)
    }

    /// Counts `bytes` more, unless they do not fit; whether they did.
    #[must_use]
    pub fn take(&self, bytes: u64) -> bool {
        self.used
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                used.checked_add(bytes).filter(|&used| used <= self.max)
            })
            .is_ok()
    }

    /// Counts `bytes` more, past the limit if need be: those that only move
    /// from where they counted before.
    pub fn take_past(&self, bytes: u64) {
        self.used.fetch_add(bytes, Ordering::SeqCst);
    }

    /// Counts `bytes` no more.
    pub fn give(&self, bytes: u64) {
        self.used.fetch_sub(bytes, Ordering::SeqCst);
    }
}

/// The bytes of one page frame ([`FrameData`]), charged to the meter while
/// the page tables or shared memory hold them: a thread's [`Tlb`] holds only
/// the bytes, so the frames of a page that is gone leave the meter at once,
/// though a thread that has not run since may still hold their bytes.
struct FrameBytes {
    data: Arc<FrameData>,
    meter: Option<Arc<MemoryMeter>>,
}

impl std::ops::Deref for FrameBytes {
    type Target = FrameData;
    fn deref(&self) -> &FrameData {
        &self.data
    }
}

/// The contents of a page frame.
///
/// The words are read with `Acquire` and written with `Release` (a piece of
/// a word with an `AcqRel` read-modify-write), which keeps the orders x86
/// keeps between a thread's accesses (TSO): load to load, load to store and
/// store to store. Only a store followed by a load may be reordered, as on
/// x86. They are what orders the accesses of a thread's TLB, which take no
/// lock ([`ThreadTlb`]). On an x86-64 host they cost nothing.
///
/// Threads of one space (`CLONE_VM`) share a private page's frame, and may
/// write other bytes of one word at once, so a piece of a word is always
/// written with a read-modify-write of the word, which keeps the others'.
/// A locked instruction within one word is one too ([`Self::update`]).
struct FrameData {
    /// The bytes as little-endian words, so that an aligned word of a guest
    /// takes one atomic access, where each byte would take its own.
    words: Box<[AtomicU64]>,
    /// A guest store changed the bytes since [`SharedPages::write_back`]
    /// last took them.
    dirty: AtomicBool,
    /// How many writes of more than one word have started and finished, so
    /// that an aligned 16-byte read sees one of them whole, as it does on an
    /// x86-64 CPU ([`Self::read_16`]). They are a ticket lock as well, which
    /// such writes take one at a time ([`Self::write_with`]).
    spanning_started: AtomicU64,
    spanning_finished: AtomicU64,
}

impl FrameBytes {
    /// A frame of `bytes`, or `None` when the meter has no room for it.
    fn new(
        meter: Option<&Arc<MemoryMeter>>,
        words: impl FnOnce() -> Box<[AtomicU64]>,
    ) -> Option<Self> {
        if meter.is_some_and(|meter| !meter.charge()) {
            return None;
        }
        Some(FrameBytes {
            data: Arc::new(FrameData {
                words: words(),
                dirty: AtomicBool::new(false),
                spanning_started: AtomicU64::new(0),
                spanning_finished: AtomicU64::new(0),
            }),
            meter: meter.cloned(),
        })
    }
}

/// The bytes in one word of a frame.
const WORD_BYTES: usize = 8;

/// The bits of a value of `size` bytes, 1 to 8.
#[inline]
const fn value_mask(size: usize) -> u64 {
    u64::MAX >> (64 - 8 * size)
}

/// How many of `len` bytes at `offset` come before the first whole word: the
/// rest of the word they start in, unless they start at one.
#[inline]
const fn word_head(offset: usize, len: usize) -> usize {
    let rest = offset.wrapping_neg() % WORD_BYTES;
    if rest < len { rest } else { len }
}

/// The words of a page that starts with `bytes` and is otherwise zero.
fn page_words(bytes: &[u8]) -> Box<[AtomicU64]> {
    (0..PAGE_BYTES / WORD_BYTES)
        .map(|word| {
            let mut value = [0; WORD_BYTES];
            if let Some(piece) = bytes.get(word * WORD_BYTES..) {
                let n = piece.len().min(WORD_BYTES);
                value[..n].copy_from_slice(&piece[..n]);
            }
            AtomicU64::new(u64::from_le_bytes(value))
        })
        .collect()
}

impl FrameData {
    /// Copies the bytes from `offset`, which must stay inside the page, to
    /// `buf`.
    #[inline]
    fn read(&self, offset: usize, buf: &mut [u8]) {
        if let Ok(value) = <&mut [u8; 16]>::try_from(&mut *buf)
            && offset.is_multiple_of(16)
        {
            *value = self.read_16(offset).to_le_bytes();
            return;
        }
        self.read_words(offset, buf);
    }

    /// The aligned 16 bytes at `offset` as no write of more than one word
    /// leaves them halfway, though a load takes no lock: an x86-64 CPU reads
    /// them in one access (`MOVDQA`, `MOVAPS` and the like), so a thread
    /// sees a `CMPXCHG16B` or a 16-byte store of another one whole. The two
    /// words are read again while such a write may have come between them.
    #[inline]
    fn read_16(&self, offset: usize) -> u128 {
        let words = &self.words[offset / WORD_BYTES..][..2];
        let mut spins = 0u32;
        loop {
            // Each write adds to `spanning_started` before its stores, which
            // release it, and to `spanning_finished` after them. A word read
            // from a write therefore shows the write started, and the same
            // count of both shows that no write had started and not finished.
            let finished = self.spanning_finished.load(Ordering::Acquire);
            let started = self.spanning_started.load(Ordering::Relaxed);
            if started == finished {
                let low = words[0].load(Ordering::Acquire);
                let high = words[1].load(Ordering::Acquire);
                if self.spanning_started.load(Ordering::Relaxed) == started {
                    return u128::from(high) << 64 | u128::from(low);
                }
            }
            // Writes may be queued for their turn as well as under way.
            spins += 1;
            if spins < 64 {
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
    }

    /// [`Self::read`] a word at a time, each word as one access.
    #[inline]
    fn read_words(&self, offset: usize, buf: &mut [u8]) {
        // Whole words apart from the pieces around them, as most of a page is
        // whole words, which take one move each.
        let (head, left) = buf.split_at_mut(word_head(offset, buf.len()));
        self.read_piece(offset, head);
        let mut at = offset + head.len();
        let (whole, tail) = left.as_chunks_mut::<WORD_BYTES>();
        for bytes in whole {
            *bytes = self.words[at / WORD_BYTES]
                .load(Ordering::Acquire)
                .to_le_bytes();
            at += WORD_BYTES;
        }
        self.read_piece(at, tail);
    }

    /// Copies the bytes from `offset`, which lie in one word, to `buf`.
    #[inline]
    fn read_piece(&self, offset: usize, buf: &mut [u8]) {
        if buf.is_empty() {
            return;
        }
        let word = self.words[offset / WORD_BYTES].load(Ordering::Acquire);
        let mut word = word >> (8 * (offset % WORD_BYTES));
        for byte in buf {
            *byte = word as u8;
            word >>= 8;
        }
    }

    /// Copies `data` to the bytes from `offset`, which must stay inside the
    /// page. A piece of a word leaves the other bytes as another thread may
    /// be writing them.
    fn write(&self, offset: usize, data: &[u8]) {
        self.write_with(offset, data, |word, kept, value| {
            let _ = word.try_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                Some(old & kept | value)
            });
        });
    }

    /// Writes `value`, which lies in one word, as [`Self::write`] does.
    #[inline]
    fn write_value(&self, offset: usize, size: usize, value: u64) {
        let word = &self.words[offset / WORD_BYTES];
        if size == WORD_BYTES {
            word.store(value, Ordering::Release);
        } else {
            let shift = 8 * (offset % WORD_BYTES);
            let mask = value_mask(size) << shift;
            let _ = word.try_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                Some(old & !mask | value << shift & mask)
            });
        }
    }

    /// A locked instruction on the `size` bytes at `offset`, which lie in
    /// one word: one compare-and-swap of the word, so that it is atomic
    /// against every other access to it, with a lock or without. A failed
    /// compare writes the old value back, as `CMPXCHG` does.
    fn update(&self, offset: usize, size: usize, operation: AtomicOp) -> AtomicResult {
        let word = &self.words[offset / WORD_BYTES];
        let shift = 8 * (offset % WORD_BYTES);
        let mask = value_mask(size);
        let mut result = AtomicResult {
            old: 0,
            exchanged: false,
        };
        let _ = word.try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
            let old = u128::from(current >> shift & mask);
            let (new, exchanged) = operation.apply(old, u128::from(mask));
            result = AtomicResult { old, exchanged };
            // `apply` masks `new` to `size` bytes, of which 8 are the most.
            let new = u64::try_from(new).unwrap_or(0);
            Some(current & !(mask << shift) | new << shift)
        });
        result
    }

    #[inline]
    fn write_with(&self, offset: usize, data: &[u8], piece: impl Fn(&AtomicU64, u64, u64)) {
        // A write within one word is one access already ([`Self::read_16`]).
        if offset % WORD_BYTES + data.len() <= WORD_BYTES {
            self.write_words(offset, data, piece);
            return;
        }
        // One at a time, in the order they start: a store takes no lock, and
        // two that wrote their words in turn could leave the low one of one
        // and the high one of the other, which neither wrote. On x86-64 an
        // aligned 16-byte store is whole against the other stores too.
        let ticket = self.spanning_started.fetch_add(1, Ordering::Relaxed);
        let mut spins = 0u32;
        // `Acquire`: the writes before this one come before its words.
        while self.spanning_finished.load(Ordering::Acquire) != ticket {
            spins += 1;
            if spins < 64 {
                std::hint::spin_loop();
            } else {
                std::thread::yield_now();
            }
        }
        // Finished when it ends however it does, so that a panic in the
        // middle leaves no read or later write waiting for it.
        let _finished = SpanningWrite {
            finished: &self.spanning_finished,
            ticket,
        };
        self.write_words(offset, data, piece);
    }

    #[inline]
    fn write_words(&self, offset: usize, data: &[u8], piece: impl Fn(&AtomicU64, u64, u64)) {
        // Before each piece but the first, so that a test can come between.
        #[cfg(test)]
        let stall = |at: usize| {
            if at > offset
                && let Some(stall) = WORD_STALL.get()
            {
                std::thread::sleep(stall);
            }
        };
        let part = |at: usize, bytes: &[u8]| {
            if bytes.is_empty() {
                return;
            }
            #[cfg(test)]
            stall(at);
            let shift = 8 * (at % WORD_BYTES);
            let value = bytes
                .iter()
                .rev()
                .fold(0, |value, byte| value << 8 | u64::from(*byte));
            piece(
                &self.words[at / WORD_BYTES],
                !(value_mask(bytes.len()) << shift),
                value << shift,
            );
        };
        // As [`Self::read_words`] does.
        let (head, left) = data.split_at(word_head(offset, data.len()));
        part(offset, head);
        let mut at = offset + head.len();
        let (whole, tail) = left.as_chunks::<WORD_BYTES>();
        for bytes in whole {
            #[cfg(test)]
            stall(at);
            self.words[at / WORD_BYTES].store(u64::from_le_bytes(*bytes), Ordering::Release);
            at += WORD_BYTES;
        }
        part(at, tail);
    }
}

/// The turn of a write of more than one word ([`FrameBytes::read_16`]),
/// which ends when it drops: the next write's turn comes.
struct SpanningWrite<'a> {
    finished: &'a AtomicU64,
    ticket: u64,
}

impl Drop for SpanningWrite<'_> {
    #[inline]
    fn drop(&mut self) {
        self.finished.store(self.ticket + 1, Ordering::Release);
    }
}

impl Drop for FrameBytes {
    fn drop(&mut self) {
        if let Some(meter) = &self.meter {
            meter.used.fetch_sub(PAGE_SIZE, Ordering::SeqCst);
        }
    }
}

/// Page-aligned ranges of an address space, from start to end, kept merged:
/// the guard, poison and uffd-wp markers of its page tables.
#[derive(Clone, Debug, Default)]
struct PageRanges(BTreeMap<u64, u64>);

impl PageRanges {
    /// Whether `page` lies in one of the ranges.
    fn contains(&self, page: u64) -> bool {
        self.0
            .range(..=page)
            .next_back()
            .is_some_and(|(_, &end)| page < end)
    }

    /// Whether `[start, end)` meets one of the ranges.
    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.0
            .range(..end)
            .next_back()
            .is_some_and(|(_, &e)| e > start)
    }

    /// Adds `[start, end)`, merging it with the ranges it touches.
    fn add(&mut self, mut start: u64, mut end: u64) {
        if let Some((&before, &before_end)) = self.0.range(..=start).next_back()
            && before_end >= start
        {
            start = before;
            end = end.max(before_end);
        }
        let touched: Vec<(u64, u64)> = self.0.range(start..=end).map(|(&s, &e)| (s, e)).collect();
        for (s, e) in touched {
            self.0.remove(&s);
            end = end.max(e);
        }
        self.0.insert(start, end);
    }

    /// The parts of `[start, end)` that are in.
    fn within(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        if end <= start {
            return Vec::new();
        }
        let first = self
            .0
            .range(..start)
            .next_back()
            .filter(|&(_, &e)| e > start)
            .map_or(start, |(&s, _)| s);
        self.0
            .range(first..end)
            .map(|(&s, &e)| (s.max(start), e.min(end)))
            .collect()
    }

    /// Takes `[start, end)` out, and gives the parts of it that were in.
    fn clear(&mut self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let mut cleared = Vec::new();
        if end <= start || self.0.is_empty() {
            return cleared;
        }
        let first = self
            .0
            .range(..start)
            .next_back()
            .filter(|&(_, &e)| e > start)
            .map_or(start, |(&s, _)| s);
        let overlapping: Vec<(u64, u64)> =
            self.0.range(first..end).map(|(&s, &e)| (s, e)).collect();
        for (s, e) in overlapping {
            self.0.remove(&s);
            if s < start {
                self.0.insert(s, start);
            }
            if e > end {
                self.0.insert(end, e);
            }
            cleared.push((s.max(start), e.min(end)));
        }
        cleared
    }
}

/// What `userfaultfd`s protect a page from, in one byte: an access to a page
/// without marks, as nearly every page is, looks at nothing more than that.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Marks(u8);

impl Marks {
    /// `UFFDIO_WRITEPROTECT` protected it (Linux's `_PAGE_UFFD_WP`): a
    /// write faults to the `userfaultfd` its mapping is registered with for
    /// [`Userfault::WP`].
    const WP: Marks = Marks(1);
    /// `UFFDIO_RWPROTECT` protected it (Linux's `_PAGE_UFFD` on a
    /// `PROT_NONE` entry of a `VM_UFFD_RWP` VMA): any access faults to the
    /// `userfaultfd` its mapping is registered with for [`Userfault::RWP`].
    const RWP: Marks = Marks(4);
    const NONE: Marks = Marks(0);

    /// `mark` if `on`, else none.
    fn when(on: bool, mark: Marks) -> Marks {
        if on { mark } else { Marks::NONE }
    }
    fn has(self, mark: Marks) -> bool {
        self.0 & mark.0 != 0
    }
    fn add(&mut self, mark: Marks) {
        self.0 |= mark.0;
    }
    fn remove(&mut self, mark: Marks) {
        self.0 &= !mark.0;
    }
    /// What is left of `prot` for an access: no write with [`Self::WP`]
    /// alone, and nothing with [`Self::RWP`].
    fn limit(self, prot: Prot) -> Prot {
        if self == Marks::NONE {
            prot
        } else if self.has(Marks::RWP) {
            Prot::NONE
        } else if self.has(Marks::WP) {
            Prot(prot.0 & !Prot::WRITE.0)
        } else {
            prot
        }
    }
    /// Whether they let a write through.
    fn lets_write(self) -> bool {
        self.limit(Prot::WRITE) == Prot::WRITE
    }
}

/// One populated page: its protection and its contents. The contents are
/// allocated on the first write; until then the page reads as zeros.
struct Page {
    prot: Prot,
    frame: Mapped,
    /// The page belongs to a file mapping, which may end before it.
    file: bool,
    /// The first write to the page copies its frame first: the frame is
    /// the file's page-cache page, which a private mapping shows, or one
    /// that `fork` shares between the spaces until either writes it.
    cow: bool,
    /// The frame is the file's page-cache page.
    cache: bool,
    /// The frame holds what was read from the file of a segment backed
    /// without a page cache ([`AddressSpaceData::back_with_file`], as the
    /// loader backs the vDSO's and `[vvar]`'s pages; a program's segments
    /// have a page cache), and no write changed it since: Linux's entry
    /// still maps the page-cache page, so the page is the file's, not
    /// anonymous, until the first write copies it. Such an entry is
    /// [`Self::cow`] too, so that write comes to the fault path.
    pristine: bool,
    /// How many times the file had shrunk ([`PageSource::shrinks`]) when
    /// a private mapping copied the page.
    shrinks: u64,
    /// What `userfaultfd`s protect it from.
    marks: Marks,
    /// Linux's `_PAGE_SOFT_DIRTY`: written since `clear_refs` cleared it,
    /// which write-protects the entry so that the next write sets it
    /// (`clear_soft_dirty`). An entry made in a mapping with `VM_SOFTDIRTY`
    /// has it from the start, as `pagemap` cannot tell the two apart.
    soft_dirty: bool,
    /// Linux's `_PAGE_ACCESSED`: accessed since `clear_refs` cleared it
    /// ([`AddressSpaceData::clear_referenced`]). A new entry has it, as
    /// x86's `vm_page_prot` does, and an access under the locks sets it
    /// ([`Self::touch`]), so every entry a [`ThreadTlb`] copies has it and
    /// an access through one has nothing to set.
    young: AtomicBool,
    /// `MADV_FREE` made the entry clean and its page lazily freeable
    /// (`clear_young_dirty_ptes`, `folio_mark_lazyfree`): the page is not
    /// dirty and counts as `LazyFree` until its next write, which takes the
    /// locks to end it ([`Self::cached_access`]). Without memory pressure
    /// its contents stay.
    lazy: bool,
}

impl Page {
    /// Marks the entry accessed. Loads first, so that an access to an entry
    /// that has the bit writes nothing other threads read.
    fn touch(&self) {
        if !self.young.load(Ordering::Relaxed) {
            self.young.store(true, Ordering::Relaxed);
        }
    }

    /// The same entry for a `fork`ed child, showing the same frame: not
    /// accessed yet, as `__copy_present_ptes` makes it (`pte_mkold`).
    fn share(&self) -> Self {
        Page {
            prot: self.prot,
            frame: self.frame.clone(),
            file: self.file,
            cow: self.cow,
            cache: self.cache,
            pristine: self.pristine,
            shrinks: self.shrinks,
            marks: self.marks,
            soft_dirty: self.soft_dirty,
            young: AtomicBool::new(false),
            lazy: self.lazy,
        }
    }

    /// What an access may do: what its protection allows, but a write
    /// while `UFFDIO_WRITEPROTECT` protects it, as Linux's
    /// `pte_mkuffd_wp` makes the entry read-only, and nothing while
    /// `UFFDIO_RWPROTECT` does (`PAGE_NONE`). A [`ThreadTlb`] gets no more
    /// than this, so that no access passes the protection there.
    fn access(&self) -> Prot {
        self.marks.limit(self.prot)
    }

    /// What a [`ThreadTlb`] may do with it without the locks: what an
    /// access may, but a write while it is not soft-dirty, as
    /// `clear_soft_dirty` write-protects it, which takes the locks to set
    /// the bit ([`AddressSpaceData::prepare_write`]) and so is no fault.
    fn cached_access(&self) -> Prot {
        let access = self.access();
        if self.soft_dirty && !self.lazy {
            access
        } else {
            Prot(access.0 & !Prot::WRITE.0)
        }
    }
}

/// A frame with a copy of the contents of `frame`, which has none if `frame`
/// has none; `None` when the meter has no room for them.
fn copied(frame: &Frame, meter: Option<&Arc<MemoryMeter>>) -> Option<Frame> {
    let copy = Arc::new(frame.successor());
    if let Some(bytes) = frame.get() {
        let bytes = FrameBytes::new(meter, || {
            bytes
                .words
                .iter()
                .map(|word| AtomicU64::new(word.load(Ordering::Acquire)))
                .collect()
        })?;
        let _ = copy.set(bytes);
    }
    Some(copy)
}

/// The contents of `frame`, allocated as zeros now if need be, and whether
/// this call gave them; `None` when the meter has no room for them.
fn allocated<'a>(
    frame: &'a Frame,
    meter: Option<&Arc<MemoryMeter>>,
) -> Option<(&'a FrameBytes, bool)> {
    let mut gave = false;
    if frame.get().is_none() {
        let bytes = FrameBytes::new(meter, || page_words(&[]))?;
        // A racing write to a shared frame may set it first: then this one
        // is dropped, and its charge with it.
        gave = frame.set(bytes).is_ok();
    }
    frame.get().map(|bytes| (bytes, gave))
}

/// Lower level of the page table: 512 consecutive pages. Entries are populated lazily, on the first write to a page
/// of a mapping, so mapping a huge region costs nothing until it is used
/// (a guest `brk`/`mmap` of terabytes must not exhaust host memory).
struct PageTable {
    pages: Vec<Option<Page>>,
}

impl PageTable {
    fn new() -> Self {
        PageTable {
            pages: (0..ENTRIES_PER_TABLE).map(|_| None).collect(),
        }
    }

    fn is_empty(&self) -> bool {
        self.pages.iter().all(Option::is_none)
    }
}

/// The upper level: a sparse map from directory index to page table.
type Directory = BTreeMap<u64, PageTable>;

type Frame = Arc<FrameCell>;

/// The contents of a page, which its entry, the [`ThreadTlb`]s that hold
/// it and a [`SharedPages`] share, and whether an instruction was fetched
/// from it.
#[derive(Default)]
struct FrameCell {
    bytes: OnceLock<FrameBytes>,
    /// An instruction was fetched from the page: from then on a store to it
    /// while it is executable bumps the code generation, as decoded
    /// instructions of the page may be cached. A store to code nothing
    /// fetched leaves the generation, so that one to data on a page that is
    /// also executable (the heap of SBCL, of a JIT) does not make every
    /// decoded instruction stale. Set under the space's locks after the
    /// epoch moved on ([`AddressSpaceData::mark_fetched`]), and never
    /// cleared: a page that holds data again costs decodes, not
    /// correctness. The [`TlbEntry`]s of the page share it, as they hold
    /// the bytes and not the cell ([`TlbFrame`]).
    fetched: Arc<AtomicBool>,
    /// How many page entries show the page, in every space: Linux's
    /// precise map count of the page, which a [`Mapped`] keeps. The page
    /// cache, a [`SharedPages`] and a [`TlbEntry`] hold the frame without
    /// mapping it, as Linux's page-cache reference does not count.
    maps: AtomicU32,
    /// How many [`PinnedFrame`]s hold the page (Linux's `FOLL_PIN`
    /// references): `fork` copies a pinned private page for the child at
    /// once, so that the page stays the parent's own
    /// (`page_needs_cow_for_dma`).
    pins: AtomicU32,
}

/// The frame a page entry shows, counted in its [`FrameCell::maps`] for as
/// long as the entry shows it: making, copying and dropping the entry, or
/// giving it another frame, keep the count.
struct Mapped(Frame);

impl Mapped {
    fn new(frame: Frame) -> Self {
        frame.maps.fetch_add(1, Ordering::Relaxed);
        Mapped(frame)
    }
    /// How many page entries show the frame.
    fn maps(&self) -> u32 {
        self.0.maps.load(Ordering::Relaxed)
    }
}

impl Clone for Mapped {
    fn clone(&self) -> Self {
        Mapped::new(Arc::clone(&self.0))
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        self.0.maps.fetch_sub(1, Ordering::Relaxed);
    }
}

impl std::ops::Deref for Mapped {
    type Target = Frame;
    fn deref(&self) -> &Frame {
        &self.0
    }
}

/// A page [`AddressSpace::pin`] holds, as Linux's `pin_user_pages` with
/// `FOLL_LONGTERM` holds one: its contents, whatever maps the address now,
/// for as long as it lives. A store through it changes the page as the
/// device's DMA does, without its entry: the code that a space may have
/// decoded from it goes stale, as any store to fetched or shared memory
/// makes it.
pub struct PinnedFrame {
    frame: Frame,
    /// What a store moves on of the shared memory or page cache the page is
    /// of. The memory itself, and with it the file it is of, does not live
    /// for a pin.
    shared: Option<SharedStores>,
    /// What the memory's file keeps for a pin ([`PageSource::pinned`]).
    _kept: Option<Arc<dyn std::any::Any + Send + Sync>>,
    /// The counters of the space that pinned it, for a private page.
    code: Arc<CodeCounters>,
}

impl PinnedFrame {
    fn new(frame: Frame, shared: Option<&SharedPages>, code: Arc<CodeCounters>) -> Self {
        frame.pins.fetch_add(1, Ordering::Relaxed);
        PinnedFrame {
            frame,
            shared: shared.map(SharedPages::stores),
            _kept: shared.and_then(|pages| pages.source.as_ref()?.pinned()),
            code,
        }
    }
}

impl Drop for PinnedFrame {
    fn drop(&mut self) {
        self.frame.pins.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The pages of `[addr, addr + len)` that [`AddressSpace::pin`] pinned, and
/// where the range starts in the first.
pub struct Pinned {
    frames: Vec<PinnedFrame>,
    offset: usize,
    len: usize,
}

impl Pinned {
    /// The length of the range.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }
    /// Whether the range is empty, which a pin never is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// The pieces of `[at, at + len)` of the range, clamped to it: the
    /// page, the offset in it and the length.
    fn pieces(&self, at: usize, len: usize) -> impl Iterator<Item = (&PinnedFrame, usize, usize)> {
        let end = at.saturating_add(len).min(self.len);
        let mut done = at.min(end);
        std::iter::from_fn(move || {
            if done >= end {
                return None;
            }
            let from = self.offset + done;
            let within = from % PAGE_BYTES;
            let piece = (PAGE_BYTES - within).min(end - done);
            done += piece;
            Some((&self.frames[from / PAGE_BYTES], within, piece))
        })
    }
    /// Copies `buf.len()` bytes from offset `at` of the range; past its end
    /// they are left as they are.
    pub fn read(&self, at: usize, buf: &mut [u8]) {
        let mut done = 0;
        for (frame, within, piece) in self.pieces(at, buf.len()) {
            match frame.frame.get() {
                Some(bytes) => bytes.read(within, &mut buf[done..done + piece]),
                None => buf[done..done + piece].fill(0),
            }
            done += piece;
        }
    }
    /// Stores `data` at offset `at` of the range, up to its end.
    pub fn write(&self, at: usize, data: &[u8]) {
        let mut done = 0;
        let mut fetched = false;
        let mut shared: Vec<&SharedStores> = Vec::new();
        for (frame, within, piece) in self.pieces(at, data.len()) {
            if let Some(bytes) = frame.frame.get() {
                bytes.write(within, &data[done..done + piece]);
                // A shared page becomes dirty, for write-back, as a store
                // through a mapping makes it ([`AddressSpace::wrote`]).
                if frame.shared.is_some() {
                    bytes.dirty.store(true, Ordering::Release);
                }
            }
            done += piece;
            match &frame.shared {
                Some(stores) if !shared.iter().any(|seen| seen.is(stores)) => shared.push(stores),
                Some(_) => {}
                None => fetched |= frame.frame.fetched(),
            }
        }
        // After the bytes, as in `AddressSpaceData::store`.
        if fetched && let Some(frame) = self.frames.first() {
            frame.code.generation.fetch_add(1, Ordering::Release);
        }
        for stores in shared {
            stores.changed();
        }
    }
}

impl FrameCell {
    #[inline]
    fn get(&self) -> Option<&FrameBytes> {
        self.bytes.get()
    }
    fn set(&self, bytes: FrameBytes) -> Result<(), FrameBytes> {
        self.bytes.set(bytes)
    }
    /// Whether an instruction was fetched from the page. `Acquire`: a
    /// fetch that sees it set sees every store that did not see it
    /// ([`AddressSpaceData::mark_fetched`]).
    #[inline]
    fn fetched(&self) -> bool {
        self.fetched.load(Ordering::Acquire)
    }
    /// A cell without contents that keeps this one's mark, for a frame that
    /// takes the place of this one: an instruction decoded from this one
    /// is as stale after a store to that one.
    fn successor(&self) -> Self {
        FrameCell {
            bytes: OnceLock::new(),
            fetched: Arc::new(AtomicBool::new(self.fetched())),
            maps: AtomicU32::new(0),
            pins: AtomicU32::new(0),
        }
    }
}

/// Where [`AddressSpace::map_backed`] puts a mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// At this address, in place of what is mapped there (`MAP_FIXED`).
    Replacing(GuestAddr),
    /// At this address, which must be free (`MAP_FIXED_NOREPLACE`).
    Exactly(GuestAddr),
    /// At the hint if it is free, else wherever there is room.
    Near(Option<GuestAddr>),
    /// As `Near`, but where there is room the mapping is placed `offset`
    /// past a multiple of `size` (a power of two), as Linux's
    /// `shmem_get_unmapped_area` places a mapping of a file that may have
    /// huge folios: unless it is shorter than `size`, starts at an
    /// offset into its first `size` and ends within the second, or is
    /// placed so already. Without room for `size` more it goes where
    /// `Near` would.
    Aligned {
        hint: Option<GuestAddr>,
        size: u64,
        offset: u64,
    },
    /// Where Linux's `__thp_get_unmapped_area` puts memory that may take
    /// transparent huge pages, private anonymous memory of whole 2 MiB
    /// (with no hint, `offset` 0) and a private mapping of `/dev/zero`: in
    /// an area 2 MiB longer, at the boundary its `offset` agrees with, the
    /// boundary above the start in the top-down layout when that start is
    /// one; at the hint if the longer area fits there. Without a whole
    /// 2 MiB past its first boundary, or room for the longer area, it goes
    /// where `Near` would.
    Thp {
        hint: Option<GuestAddr>,
        offset: u64,
    },
    /// In the first 2 GiB, where `fit` places it (`MAP_32BIT`): at the hint
    /// if it ends there by 2 GiB, else from 1 GiB up, in either layout.
    Low { hint: Option<GuestAddr>, fit: Fit },
}

/// How [`Placement::Low`] places a mapping in its area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fit {
    /// As [`Placement::Near`].
    Near,
    /// As [`Placement::Aligned`].
    Aligned { size: u64, offset: u64 },
    /// As [`Placement::Thp`].
    Thp { offset: u64 },
}

/// What a mapping [`AddressSpace::map_backed`] makes shows.
#[derive(Clone, Copy)]
pub enum Backing<'a> {
    /// Its own zero-filled pages.
    None,
    /// Zero-filled pages that `fork` shares (`MAP_SHARED | MAP_ANONYMOUS`),
    /// as [`AddressSpace::mark_shared`] makes them; the writes are those
    /// of the file mapped, `/dev/zero` open only for reading making them
    /// [`SharedWrites::ReadOnly`]. The mapping and its copies keep the
    /// owner, if there is one, alive ([`SharedPages::with_owner`]).
    SharedAnonymous(
        SharedWrites,
        Option<&'a Arc<dyn std::any::Any + Send + Sync>>,
    ),
    /// `pages` from key `offset` on ([`AddressSpace::share_pages`]).
    Shared {
        pages: &'a SharedPages,
        offset: u64,
        writes: SharedWrites,
    },
    /// The page cache `pages` from `offset`, until a page is written
    /// ([`AddressSpace::back_with_cache`]).
    Cache { pages: &'a SharedPages, offset: u64 },
}

/// Memory that every mapping of it shows, in every address space: shared
/// anonymous memory, or the page cache of a file, whose frames are keyed by
/// their offset in the file. The page cache's owner (a kernel object that
/// writes it back) lives as long as a mapping or a clone of it does.
#[derive(Clone)]
pub struct SharedPages {
    /// Tells this memory from any other, as the inode of the file Linux
    /// gives shared anonymous memory does.
    id: u64,
    frames: Arc<Mutex<BTreeMap<u64, Frame>>>,
    /// Bumped by every store to the frames, before and after it: one
    /// through a mapping, and those of the kernel ([`Self::store`],
    /// [`Self::zero`]).
    generation: Arc<AtomicU64>,
    /// The code generations of the spaces that may run code from the
    /// frames ([`Self::watch`]), which every bump of `generation` bumps too.
    watchers: Arc<Watchers>,
    /// How many times a truncation or a hole freed each page, by key
    /// ([`Self::frees`]), once [`RWP_REGISTERED`].
    freed: Arc<Mutex<BTreeMap<u64, u64>>>,
    /// Held only to keep the owner alive.
    _owner: Option<Arc<dyn std::any::Any + Send + Sync>>,
    /// The file of a page cache, which a page without contents is read
    /// from and whose end a mapping cannot reach past.
    source: Option<Arc<dyn PageSource>>,
    /// What the memory charges against overcommit while it lives
    /// ([`Self::charged`]).
    _charge: Option<Arc<ShmemCharge>>,
    /// What the kernel keeps of the memory's file ([`Self::file`]).
    file: Arc<OnceLock<Arc<dyn std::any::Any + Send + Sync>>>,
    /// Where the memory ends, once its file can be made shorter
    /// ([`Self::end_at`]).
    end: Arc<OnceLock<MemoryEnd>>,
}

/// Where shared memory ends, and every space that looked at the
/// end. What its threads remember of the pages ([`AddressSpaceData::remember`])
/// has no end to check on each access: once the memory is shorter, their
/// epochs move on ([`SharedPages::shortened`]).
struct MemoryEnd {
    size: Arc<FileSize>,
    spaces: Mutex<Vec<Weak<Mutex<AddressSpaceData>>>>,
}

impl MemoryEnd {
    /// The size now, for `space`, whose lock the caller holds until it is
    /// done with what it does within that size: `space` is here before the
    /// size is read, so a shortening either is seen or waits for the lock.
    fn size_for(&self, space: &Weak<Mutex<AddressSpaceData>>) -> u64 {
        let mut spaces = self.spaces.lock().unwrap_or_else(PoisonError::into_inner);
        if !spaces.iter().any(|known| known.ptr_eq(space)) {
            spaces.retain(|known| known.strong_count() > 0);
            spaces.push(space.clone());
        }
        drop(spaces);
        self.size.get()
    }
}

/// Whether any memory was given an end of its own ([`SharedPages::end_at`]):
/// only then does an access to shared memory look for one.
static ENDED: AtomicBool = AtomicBool::new(false);

/// Whether a `userfaultfd` ever registered memory for read-write protection
/// ([`Userfault::RWP`]): only then does anything ask [`SharedPages::frees`].
static RWP_REGISTERED: AtomicBool = AtomicBool::new(false);

static USERFAULT_REGISTERED: AtomicBool = AtomicBool::new(false);

/// Whether a `userfaultfd` ever registered memory: only then does an access
/// to memory wait for one.
#[must_use]
pub fn userfault_ever_registered() -> bool {
    USERFAULT_REGISTERED.load(Ordering::SeqCst)
}

impl Default for SharedPages {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedPages {
    /// Memory without frames yet.
    #[must_use]
    pub fn new() -> Self {
        Self::with_frames(BTreeMap::new())
    }
    fn with_frames(frames: BTreeMap<u64, Frame>) -> Self {
        SharedPages {
            id: NEXT_SHARED_PAGES_ID.fetch_add(1, Ordering::Relaxed),
            frames: Arc::new(Mutex::new(frames)),
            generation: Arc::default(),
            watchers: Arc::default(),
            freed: Arc::default(),
            _owner: None,
            source: None,
            _charge: None,
            file: Arc::default(),
            end: Arc::default(),
        }
    }
    /// Lets the memory end at `size`, which may change from now on: an
    /// access to a page wholly past it is a bus error, as one past the end
    /// of a file. Whether this call gave the end, after which each space
    /// that may map the memory needs an [`AddressSpace::barrier`], as what
    /// its threads remember of the pages has no end to check. Memory with a
    /// source ends where that does too.
    pub fn end_at(&self, size: Arc<FileSize>) -> bool {
        let spaces = Mutex::default();
        let gave = self.end.set(MemoryEnd { size, spaces }).is_ok();
        ENDED.store(true, Ordering::SeqCst);
        gave
    }
    /// The size [`Self::end_at`] gave is smaller now: once this returns, no
    /// thread of any space reaches a page past it, and no store to one is
    /// under way. The caller holds no space's lock.
    pub fn shortened(&self) {
        let Some(end) = self.end.get() else {
            return;
        };
        // The list's lock goes before a space's is taken: an access takes
        // them the other way around ([`MemoryEnd::size_for`]). A space that
        // joins the list from then on reads the size after that, so the new
        // one.
        let spaces: Vec<_> = {
            let spaces = end.spaces.lock().unwrap_or_else(PoisonError::into_inner);
            spaces.iter().filter_map(Weak::upgrade).collect()
        };
        for space in spaces {
            // The lock waits for the stores that take it, and moving the
            // epoch on for those that do not.
            lock_data(&space).code.bump_epoch();
        }
    }
    /// What the kernel keeps of the file the memory is, which every clone
    /// shares: set once, for memory whose file can be opened again (shared
    /// anonymous memory, a System V segment). It must not hold the memory,
    /// which holds it.
    #[must_use]
    pub fn file(&self) -> &OnceLock<Arc<dyn std::any::Any + Send + Sync>> {
        &self.file
    }
    /// The same memory by itself, as its file holds it: keeping no owner
    /// alive and with no source.
    #[must_use]
    pub fn alone(&self) -> Self {
        SharedPages {
            _owner: None,
            source: None,
            ..self.clone()
        }
    }
    /// The keys in `[start, end)` whose pages have contents, in order.
    #[must_use]
    pub fn keys_in(&self, start: u64, end: u64) -> Vec<u64> {
        if end <= start {
            return Vec::new();
        }
        self.lock()
            .range(start..end)
            .filter(|(_, frame)| frame.get().is_some())
            .map(|(&key, _)| key)
            .collect()
    }
    /// The same memory, charging `pages` to `charges` until the last of its
    /// clones goes, as a shmem file's charge lasts until its inode is
    /// evicted. Memory is charged once, as it is made.
    #[must_use]
    pub fn charged(&self, charges: &ShmemCharges, pages: u64) -> Self {
        charges.0.fetch_add(pages, Ordering::Relaxed);
        SharedPages {
            _charge: Some(Arc::new(ShmemCharge {
                pages,
                charges: charges.clone(),
            })),
            ..self.clone()
        }
    }
    /// The same memory, keeping `owner` alive while the clone lives.
    #[must_use]
    pub fn with_owner(&self, owner: Arc<dyn std::any::Any + Send + Sync>) -> Self {
        SharedPages {
            _owner: Some(owner),
            ..self.clone()
        }
    }
    /// The file of a page cache, if these pages are one.
    #[must_use]
    pub fn source(&self) -> Option<&Arc<dyn PageSource>> {
        self.source.as_ref()
    }
    /// The same memory, read from `source` where a page has no contents and
    /// ending where the file does.
    #[must_use]
    pub fn with_source(&self, source: Arc<dyn PageSource>) -> Self {
        SharedPages {
            source: Some(source),
            ..self.clone()
        }
    }
    /// Tells this memory from any other: its clones share it.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }
    /// How many of its pages have contents (Linux's resident pages of a
    /// shared memory file).
    #[must_use]
    pub fn resident(&self) -> u64 {
        self.lock()
            .values()
            .filter(|frame| frame.get().is_some())
            .count() as u64
    }
    /// Changes whenever the contents may have changed.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    /// Bumps the generation, and the code generation of every space that
    /// watches the frames, after a store to them (and, for one through a
    /// mapping, before it too).
    fn changed(&self) {
        self.stores().changed();
    }
    /// What a store moves on, for a [`Tlb`] to hold.
    fn stores(&self) -> SharedStores {
        SharedStores {
            generation: Arc::clone(&self.generation),
            watchers: Arc::clone(&self.watchers),
        }
    }
    /// Makes every later store to the frames bump `code`'s generation, as a
    /// space that may run code from them needs.
    ///
    /// A store whose bump after it found no watcher comes before the
    /// [`Watchers::add`] in the single order of `SeqCst` operations, and so
    /// does that bump. The load of the generation after the `add` therefore
    /// reads it, and synchronizes with it: the stored bytes are visible to
    /// every fetch the space makes afterwards, which caches them under a
    /// generation read later still.
    fn watch(&self, code: &Arc<CodeCounters>) {
        self.watchers.add(code);
        self.generation.load(Ordering::SeqCst);
    }
    fn lock(&self) -> MutexGuard<'_, BTreeMap<u64, Frame>> {
        self.frames.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// The frames whose page starts in `[start, end)`, by key.
    fn frames_in(&self, start: u64, end: u64) -> Vec<(u64, Frame)> {
        let first = start - start % PAGE_SIZE;
        self.lock()
            .range(first..end)
            .map(|(&key, frame)| (key, frame.clone()))
            .collect()
    }
    /// Whether the memory has a page at `key`, with contents or none yet,
    /// as a page is in Linux's page cache once something touched it.
    fn has(&self, key: u64) -> bool {
        self.lock().contains_key(&key)
    }
    /// Whether the page at `key` has contents.
    #[must_use]
    pub fn contains(&self, key: u64) -> bool {
        self.lock()
            .get(&key)
            .is_some_and(|frame| frame.get().is_some())
    }
    /// Gives the page at `key` the contents `bytes` (zeros after them)
    /// unless it has some already; `ENOMEM` when the meter has no room.
    pub fn fill(
        &self,
        key: u64,
        bytes: &[u8],
        meter: Option<&Arc<MemoryMeter>>,
    ) -> Result<(), Errno> {
        let frame = self.lock().entry(key).or_default().clone();
        if frame.get().is_some() {
            return Ok(());
        }
        let contents = FrameBytes::new(meter, || page_words(bytes)).ok_or(Errno::ENOMEM)?;
        let _ = frame.set(contents);
        Ok(())
    }
    /// Stores `data` at offset `at` of the memory, as a write to the file
    /// does to its page cache. Pages without contents are left alone: a
    /// mapping reads them from the file when it first touches them. The pages
    /// do not become dirty.
    pub fn store(&self, at: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut done = 0;
        while done < data.len() {
            let offset = at + done as u64;
            let key = offset - offset % PAGE_SIZE;
            let within = page_offset(offset);
            let piece = (PAGE_BYTES - within).min(data.len() - done);
            let frame = self.lock().get(&key).cloned();
            if let Some(bytes) = frame.as_ref().and_then(|frame| frame.get()) {
                bytes.write(within, &data[done..done + piece]);
            }
            done += piece;
        }
        // After the bytes, as in `AddressSpaceData::store`.
        self.changed();
    }
    /// Copies the bytes from offset `at` of the memory to `buf`, as the
    /// kernel reads memory it shares with the mappings of it (an io_uring
    /// ring). Pages without contents read as zeros.
    pub fn load(&self, at: u64, buf: &mut [u8]) {
        let mut done = 0;
        while done < buf.len() {
            let offset = at + done as u64;
            let key = offset - offset % PAGE_SIZE;
            let within = page_offset(offset);
            let piece = (PAGE_BYTES - within).min(buf.len() - done);
            let frame = self.lock().get(&key).cloned();
            match frame.as_ref().and_then(|frame| frame.get()) {
                Some(bytes) => bytes.read(within, &mut buf[done..done + piece]),
                None => buf[done..done + piece].fill(0),
            }
            done += piece;
        }
    }
    /// Changes the `size` bytes at offset `at`, which lie in one word, to
    /// what `change` makes of them, in one compare-and-swap of the word, as
    /// the kernel changes memory a mapping writes without it (a BPF map's
    /// value under `BPF_ATOMIC`); `change` runs again whenever another
    /// access came between. Gives the bytes it changed, little-endian. A page
    /// without contents is left alone and reads as zeros, as for
    /// [`Self::store`].
    pub fn update(&self, at: u64, size: usize, mut change: impl FnMut(u64) -> u64) -> u64 {
        let key = at - at % PAGE_SIZE;
        let within = page_offset(at);
        let frame = self.lock().get(&key).cloned();
        let Some(bytes) = frame.as_ref().and_then(|frame| frame.get()) else {
            return 0;
        };
        let word = &bytes.words[within / WORD_BYTES];
        let shift = 8 * (within % WORD_BYTES);
        let mask = value_mask(size);
        let mut old = 0;
        let _ = word.try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
            old = current >> shift & mask;
            Some(current & !(mask << shift) | (change(old) & mask) << shift)
        });
        // After the bytes, as in `Self::store`.
        self.changed();
        old
    }
    /// Zeros `[start, end)` of the memory, as truncating or punching a hole
    /// in the file does to its page cache. The pages do not become dirty.
    pub fn zero(&self, start: u64, end: u64) {
        if end <= start {
            return;
        }
        for (key, frame) in self.frames_in(start, end) {
            if let Some(bytes) = frame.get() {
                let from = usize::try_from(start.saturating_sub(key)).unwrap_or(PAGE_BYTES);
                let to = usize::try_from(end - key).map_or(PAGE_BYTES, |n| n.min(PAGE_BYTES));
                let zeros = [0; PAGE_BYTES];
                if let Some(zeros) = zeros.get(..to.saturating_sub(from)) {
                    bytes.write(from, zeros);
                }
            }
        }
        if RWP_REGISTERED.load(Ordering::SeqCst) {
            self.count_frees(start, end);
        }
        self.changed();
    }
    /// Counts the whole pages of `[start, end)` as freed, for
    /// [`Self::frees`].
    fn count_frees(&self, start: u64, end: u64) {
        let mut freed = self.freed.lock().unwrap_or_else(PoisonError::into_inner);
        for (key, _) in self.frames_in(start, end) {
            if key >= start && end - key >= PAGE_SIZE {
                let count = freed.entry(key).or_default();
                *count = count.wrapping_add(1);
            }
        }
    }
    /// How many times a truncation or a hole freed the page at `key`: Linux
    /// drops the entries that map it then, where an entry here stays and
    /// shows the zeros.
    fn frees(&self, key: u64) -> u64 {
        let freed = self.freed.lock().unwrap_or_else(PoisonError::into_inner);
        freed.get(&key).copied().unwrap_or_default()
    }
    /// [`Self::frees`] of every page freed, by key.
    fn all_frees(&self) -> BTreeMap<u64, u64> {
        self.freed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    /// Hands each page a guest store changed since the last call to
    /// `write`, with its key, and marks it clean. A page whose `write`
    /// fails stays dirty, and the error ends the call.
    pub fn write_back(
        &self,
        mut write: impl FnMut(u64, &[u8]) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let frames = self.frames_in(0, u64::MAX);
        let mut page = vec![0; PAGE_BYTES];
        for (key, frame) in frames {
            let Some(bytes) = frame.get() else {
                continue;
            };
            if !bytes.dirty.swap(false, Ordering::Acquire) {
                continue;
            }
            bytes.read(0, &mut page);
            if let Err(error) = write(key, &page) {
                bytes.dirty.store(true, Ordering::Release);
                return Err(error);
            }
        }
        Ok(())
    }
}

/// The size of a transparent huge page, and its alignment.
const HUGE_PAGE: u64 = 2 << 20;

/// How an extent of `MADV_COLLAPSE` failed: Linux's `madvise_collapse`
/// goes on to the next extent after some results, and stops at the
/// others.
enum Collapse {
    GoOn(Errno),
    Stop(Errno),
}

#[derive(Clone)]
struct SharedMapping {
    end: u64,
    /// Frames are keyed by `page + shift` (wrapping): the offset from where
    /// shared anonymous memory was made (as in the file Linux gives it), or
    /// the file offset for a file's page cache, and moved by `mremap`, so
    /// every process sharing the frames still finds the same ones wherever
    /// it has the mapping now.
    shift: u64,
    pages: SharedPages,
    /// `mprotect` may make the mapping writable (Linux's `VM_MAYWRITE`).
    may_write: bool,
    /// Its file is open for writing (Linux's `VM_SHARED`, which shared
    /// anonymous memory has too).
    vm_shared: bool,
}

/// A file's size and how many times it has shrunk, which a [`PageSource`]
/// whose size changes keeps here ([`PageSource::file_size`]), so that a
/// thread's TLB can check the end of the file while holding only this, not
/// the file: holding the file would keep it open, and System V shared
/// memory, for one, counts its attachments by who holds them.
#[derive(Debug, Default)]
pub struct FileSize {
    size: AtomicU64,
    shrinks: AtomicU64,
}

impl FileSize {
    #[must_use]
    pub fn new(size: u64) -> Self {
        FileSize {
            size: AtomicU64::new(size),
            shrinks: AtomicU64::new(0),
        }
    }
    /// The size now.
    #[must_use]
    pub fn get(&self) -> u64 {
        self.size.load(Ordering::SeqCst)
    }
    /// How many times the file has shrunk.
    #[must_use]
    pub fn shrinks(&self) -> u64 {
        self.shrinks.load(Ordering::SeqCst)
    }
    /// Makes the size at least `size`, as a write past the end does.
    pub fn grow_to(&self, size: u64) {
        self.size.fetch_max(size, Ordering::SeqCst);
    }
    /// Sets the size, and says whether it shrank. A shrink is counted with
    /// [`Self::count_shrink`] once the bytes past the new end read as zeros,
    /// so that whoever reads the new count sees both ([`PageSource::shrinks`]).
    pub fn set(&self, size: u64) -> bool {
        size < self.size.swap(size, Ordering::SeqCst)
    }
    /// Counts a shrink [`Self::set`] made, and gives the new count.
    pub fn count_shrink(&self) -> u64 {
        self.shrinks.fetch_add(1, Ordering::SeqCst) + 1
    }
}

/// The file of a file mapping, read at an offset: a page that has no
/// contents yet is read from it, and a private mapping without the file's
/// page cache reads the pages given back with `MADV_DONTNEED` from it again,
/// as Linux faults them in from the file once their private copies are gone.
pub trait PageSource: Send + Sync {
    /// Reads from `offset`, filling `buf` unless the file ends first, and
    /// returns how much it read.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno>;
    /// The file's size now: a page of a file mapping wholly past it raises
    /// SIGBUS. `None` puts no end to the mapping.
    fn size(&self) -> Option<u64> {
        None
    }
    /// How many times the file has shrunk. A shrink is counted after
    /// [`Self::size`] gives the new size and the page cache reads as zeros
    /// past it, so that whoever reads the new count sees both: a page past
    /// the end as past it, and no bytes from before the shrink there.
    fn shrinks(&self) -> u64 {
        0
    }
    /// Where the file keeps its size and shrinks, which [`Self::size`] and
    /// [`Self::shrinks`] give: a thread's TLB holds the pages of a file
    /// mapping that has an end only if the source gives it. A source whose
    /// [`Self::size`] is `None` has no end, and needs none.
    fn file_size(&self) -> Option<Arc<FileSize>> {
        None
    }
    /// The smallest size the file shrank to after it had shrunk `count`
    /// times, or `None` if it has not shrunk since.
    fn shrunk_since(&self, count: u64) -> Option<u64> {
        let _ = count;
        None
    }
    /// Whether a name links the file: a core holds a shared mapping of one
    /// that none does (Linux's `i_nlink`), as of a memfd.
    fn linked(&self) -> bool {
        true
    }
    /// Whether the file's mode has an execute bit now (Linux's
    /// `i_mode & 0111`), as a core asks of a private mapping's first page.
    fn executable(&self) -> bool {
        false
    }
    /// The file's path, as a core's `NT_FILE` note names it (Linux's
    /// `file_path`), or `None` if it has none to give.
    fn name(&self) -> Option<Vec<u8>> {
        None
    }
    /// The device and inode `stat` gives the file, which
    /// `/proc/<pid>/maps` shows.
    fn identity(&self) -> (u64, u64) {
        (0, 0)
    }
    /// Whether a shared futex on a page of the file is told apart by the
    /// file ([`Self::identity`]) and its offset in it, as Linux keys a page
    /// of a file's page cache by its inode: a regular file's, which every
    /// mapping of it shows until a private one writes the page.
    fn futex_file(&self) -> bool {
        false
    }
    /// What tells the open file behind this mapping from another (Linux's
    /// `vm_file`), which mappings must share to merge, or 0 if nothing does.
    fn open_file(&self) -> usize {
        0
    }
    /// Whether two VMAs of a shared mapping of the file may be one. Linux
    /// never merges those of a file whose VMAs have a `close` operation, as
    /// System V shared memory's count its attachments: each shared mapping
    /// of such a file is then a VMA of its own, which `mprotect` splits
    /// where it changes the protection of part of it.
    fn merges(&self) -> bool {
        true
    }
    /// Whether the page at `offset` may come into the file's memory, which
    /// an access to it asks each time, through a shared mapping or a
    /// private one of a shmem file that still shows the file's page:
    /// `false` makes the access a bus error (`SIGBUS`), as secretmem's
    /// fault past `RLIMIT_MEMLOCK` is and shmem's past its mount's size.
    /// `fit` is how the mapping would hold a large folio around it, which
    /// a tmpfs mount's `huge=` may bring the page in with.
    fn admit(&self, offset: u64, fit: HugeFit) -> bool {
        let _ = (offset, fit);
        true
    }
    /// Whether the memory's VMAs are fixed mappings that core mm does not
    /// back (Linux's `VM_DONTEXPAND`, as the rings of AIO and `io_uring`
    /// are): they take no guard regions.
    fn fixed(&self) -> bool {
        false
    }
    /// Whether `mremap` may move `length` bytes of a mapping of this
    /// memory to a new place (the VMA's `vm_ops->mremap`). The ring of AIO
    /// moves only whole (`aio_ring_mremap`).
    fn moves(&self, length: u64) -> bool {
        let _ = length;
        true
    }
    /// Whether the memory's file finds the place of its mappings itself
    /// (`f_op->get_unmapped_area`), where neither shmem's nor a disk file
    /// system's: an `mremap` moves such a mapping alone.
    fn places(&self) -> bool {
        false
    }
    /// Whether the memory is the vDSO's code, whose place the space keeps
    /// ([`AddressSpace::vdso`]) as an `mremap` moves it.
    fn vdso(&self) -> bool {
        false
    }
    /// Whether every process of the machine maps the same pages of this
    /// memory, as on Linux the vDSO's code and data: `smaps` counts a page
    /// of it as shared, and the process's share of it rounds to nothing.
    fn shared_by_machine(&self) -> bool {
        false
    }
    /// Whether this is the memory of `[vvar]`, whose page 0 a process that
    /// enters a time namespace takes from that namespace
    /// ([`AddressSpaceData::join_time_namespace`]).
    fn time_data(&self) -> bool {
        false
    }
    /// Whether a fault on a page of this memory brings the next page of the
    /// VMA in with it, as Linux's `vvar_fault` maps the machine's time data
    /// with a time namespace's own page.
    fn brings_next(&self) -> bool {
        false
    }
    /// Whether a VMA of this memory may be split (the VMA's
    /// `vm_ops->may_split`): a perf event's ring buffer's and the vDSO's
    /// (`special_mapping_split`) may not, so that an `munmap`, `mprotect`, `mremap`, `madvise` or `mseal` that would
    /// split it is `EINVAL`.
    fn splits(&self) -> bool {
        true
    }
    /// The size of the pages a VMA of this memory maps (Linux's
    /// `vma_kernel_pagesize`): more than 4 KiB for hugetlbfs's, whose VMAs
    /// are split, remapped and dropped only on their boundaries.
    fn page_size(&self) -> u64 {
        PAGE_SIZE
    }
    /// Whether a write to the page at `offset` makes it writable (the
    /// VMA's `vm_ops->pfn_mkwrite`): `false` makes the write a bus error
    /// (`SIGBUS`), as of a perf event's ring buffer's data pages.
    fn writable(&self, offset: u64) -> bool {
        let _ = offset;
        true
    }
    /// Whether an access from outside the process (Linux's `FOLL_REMOTE`)
    /// brings a page of a private mapping of this memory in: not so for the
    /// vDSO's data, whose fault refuses `FAULT_FLAG_REMOTE`, so that such an
    /// access reaches only the pages that are there.
    fn faults_remotely(&self) -> bool {
        true
    }
    /// What a pin of one of the pages keeps alive after the mapping: a page
    /// cache, whose file does not have the pinned page's bytes until the cache
    /// writes them back. It is not the open file, which a pin does not hold.
    fn pinned(&self) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        None
    }
    /// Whether the memory is a `memfd_secret` file's (Linux's
    /// `vma_is_secretmem`), whose pages the kernel may not reach: `get_user_pages`
    /// refuses them.
    fn secret(&self) -> bool {
        false
    }
    /// Whether the file is shmem's, a tmpfs file or a memfd (Linux's
    /// `vma_is_shmem`), whose mappings a `userfaultfd` registers.
    fn shmem(&self) -> bool {
        false
    }
    /// Whether a mapping of the file that `mremap` moves goes at a 2 MiB
    /// boundary, as one of a file of a tmpfs mount with `huge=` does
    /// (`shmem_get_unmapped_area`, [`Placement::Aligned`]).
    fn huge_placement(&self) -> bool {
        false
    }
    /// Whether the file's memory is shmem's (Linux's `shmem_file`), which
    /// `MADV_COLLAPSE` takes: that of a [`Self::shmem`] file, and of System V
    /// shared memory, whose VMAs are not shmem's.
    fn shmem_file(&self) -> bool {
        self.shmem()
    }
    /// Allocates `[offset, offset+len)` of the file, as `MADV_COLLAPSE`
    /// charges the holes it fills to a shmem file (`shmem_charge`) and a
    /// `userfaultfd` the page it fills (`shmem_mfill_atomic_pte`), or
    /// fails (`ENOSPC` past a tmpfs mount's size).
    fn allocate(&self, offset: u64, len: u64) -> Result<(), Errno> {
        let _ = (offset, len);
        Ok(())
    }
    /// Gives back what [`Self::allocate`] took for a `userfaultfd` fill
    /// that then failed (`shmem_mfill_filemap_remove`).
    fn release(&self, offset: u64, len: u64) {
        let _ = (offset, len);
    }
    /// Whether the file holds the page at `offset`, written or allocated,
    /// as shmem's page cache has a folio there (`filemap_get_entry`);
    /// `true` when it cannot tell.
    fn holds(&self, offset: u64) -> bool {
        let _ = offset;
        true
    }
    /// Whether the file keeps the page at `offset` dirty itself, whatever
    /// wrote it: shmem's folio of a page that was written or allocated, which
    /// no write-back cleans.
    fn stays_dirty(&self, offset: u64) -> bool {
        let _ = offset;
        false
    }
    /// The `vm_flags` ([`vm`]) of a VMA of this memory, from those of a
    /// mapping of an ordinary file: a file's `mmap` may add its own, and one
    /// on a file system that runs nothing (`SB_I_NOEXEC`, as Linux's pseudo
    /// file systems are) has no `VM_MAYEXEC`.
    fn vma_flags(&self, flags: u64) -> u64 {
        flags
    }
    /// The source itself, for the kernel to tell its kinds apart.
    fn as_any(&self) -> Option<&(dyn std::any::Any + Send + Sync)> {
        None
    }
    /// A VMA of a shared mapping of the file came to be, by a split, a
    /// `fork` or a move by `mremap`, as Linux's `vm_ops->open` is told;
    /// `by` is the actor of the thread that did it ([`set_current_actor`]).
    fn opened(&self, by: &Actor) {
        let _ = by;
    }
    /// A VMA of a shared mapping of the file went, by an unmap or the end
    /// of its space, as Linux's `vm_ops->close` is told.
    fn closed(&self, by: &Actor) {
        let _ = by;
    }
}

/// Who acts for the kernel, as Linux's `current` in a VMA's `open` and
/// `close`: the files of shared mappings are told it
/// ([`PageSource::opened`], [`PageSource::closed`]).
pub type Actor = dyn std::any::Any + Send + Sync;

thread_local! {
    /// The actor of the task this thread runs ([`set_current_actor`]).
    static CURRENT_ACTOR: RefCell<Option<Arc<Actor>>> = const { RefCell::new(None) };
}

/// Says who acts on any space from this thread from now on, as Linux's
/// `current` is the task a CPU runs: what it maps, unmaps, splits or
/// forks, and a space whose last holder it lets go of (`exit_mmap`), tells
/// the files of the shared mappings it is. With none, they are told
/// nothing.
pub fn set_current_actor(actor: Option<Arc<Actor>>) {
    CURRENT_ACTOR.with(|current| *current.borrow_mut() = actor);
}

/// Runs `f` with no actor on this thread, so that what it opens and closes
/// is told no one.
fn untold<R>(f: impl FnOnce() -> R) -> R {
    let actor = CURRENT_ACTOR.with(|current| current.borrow_mut().take());
    let result = f();
    CURRENT_ACTOR.with(|current| *current.borrow_mut() = actor);
    result
}

/// Tells the file of `shared`, if it has one, that one of its VMAs opened
/// or closed, when this thread has an actor.
fn tell(shared: &SharedMapping, opened: bool) {
    let Some(source) = shared.pages.source.as_ref() else {
        return;
    };
    // The actor is taken out before the file is told, so that what the
    // file does cannot find this borrowed.
    let Some(actor) = CURRENT_ACTOR.with(|current| current.borrow().clone()) else {
        return;
    };
    if opened {
        source.opened(actor.as_ref());
    } else {
        source.closed(actor.as_ref());
    }
}
/// The shared memory `MADV_REMOVE` frees in one VMA of its range
/// ([`AddressSpace::removals`]): `len` bytes of `pages` from `offset`, the
/// offset in its file for a file's page cache.
#[derive(Clone)]
pub struct Removal {
    pub pages: SharedPages,
    pub offset: u64,
    pub len: u64,
}
/// The file behind `[start, end)` of a private file mapping: the page at
/// `page` holds the file from `page + shift` (wrapping), so that a move by
/// `mremap` only changes the shift.
#[derive(Clone)]
struct FileBacking {
    end: u64,
    shift: u64,
    source: Arc<dyn PageSource>,
    /// The file's page cache, whose pages the mapping shows until it writes
    /// them; without it, as for an ELF segment, the mapping has its own copy.
    cache: Option<SharedPages>,
}

/// Where `mremap` may put a mapping ([`AddressSpace::remap`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Remap {
    /// `MREMAP_MAYMOVE`: move the mapping when it cannot grow in place.
    pub may_move: bool,
    /// `MREMAP_FIXED`: move the mapping to exactly `new_addr`.
    pub fixed: bool,
    /// `MREMAP_DONTUNMAP`: leave the old range mapped. A private one is
    /// emptied, as its pages moved; a shared one keeps showing them.
    pub keep_old: bool,
    /// The target with `fixed`, or a hint with `keep_old` alone.
    pub new_addr: GuestAddr,
    /// Whether the move may go below `vm.mmap_min_addr` (`cap_mmap_addr`).
    pub low: bool,
    /// What overcommit lets a charged mapping that grows or moves charge
    /// ([`AddressSpaceData::remap_locking`]).
    pub overcommit: Overcommit,
}

/// How many pages the [`Tlb`] remembers. An entry holds the bytes of its
/// frame, not its charge to the meter ([`TlbFrame`]), so more of them keep
/// no more guest memory.
const TLB_ENTRIES: usize = 1024;

/// A populated page, as the page table held it: an access that stays inside
/// it needs only its protection checked, as [`AddressSpaceData::check`]
/// would, and, for a page of a file mapping, its file ([`FileEnd`]).
struct TlbEntry {
    page: u64,
    prot: Prot,
    frame: TlbFrame,
    cow: bool,
    file: Option<FileEnd>,
    /// The page's mark that an instruction was fetched from it
    /// ([`FrameCell::fetched`]).
    fetched: Arc<AtomicBool>,
    /// The bookkeeping of the shared mapping's memory the page shows, whose
    /// generation a store moves on, as under the locks.
    shared: Option<SharedStores>,
}

/// What an access through a [`Tlb`] to a page of a file mapping checks
/// first, since the file can change without the space's lock, by
/// `ftruncate` from anywhere: that the page is not wholly past the end of
/// the file, which raises SIGBUS ([`AddressSpaceData::check`]), and, for a
/// copy of the page's own, that the file has not shrunk since the entry
/// was made, after which the copy may have to go
/// ([`AddressSpaceData::refresh`]). Otherwise the access takes the locks,
/// which do both.
///
/// Each access checks both itself, so it does not matter in which order a
/// truncation changes them. An access that saw neither change comes before
/// the truncation, like one already under way when it ran. A store of that
/// kind may still land after the truncation returns, but where it lands
/// gives the same result as a store just before it. A copy that the
/// truncation leaves wholly past the end is never seen again, as the next
/// access under the locks replaces it, so the store goes with it. A copy
/// that it leaves within the file stays, with the store in it.
struct FileEnd {
    size: Arc<FileSize>,
    /// The page's offset in the file.
    offset: u64,
    /// How many times the file had shrunk ([`PageSource::shrinks`]) when the
    /// copy was made or last checked, or `None` for a page that shows the
    /// file's page cache, which no shrink replaces.
    shrinks: Option<u64>,
}

impl FileEnd {
    /// Whether an access through the entry may go ahead without the locks.
    #[inline]
    fn holds(&self) -> bool {
        self.shrinks
            .is_none_or(|shrinks| self.size.shrinks() == shrinks)
            && self.offset < self.size.get().div_ceil(PAGE_SIZE) * PAGE_SIZE
    }
}

/// The frame a store through a [`Tlb`] writes, whether its page is
/// executable, and the shared mapping's memory it shows, if any.
struct StoreTarget<'a> {
    frame: &'a FrameData,
    code: bool,
    shared: Option<&'a SharedStores>,
}

/// What a store to [`SharedPages`] moves on, without the frames, the
/// source or the owner, which a thread's TLB and a pin must not keep alive.
struct SharedStores {
    generation: Arc<AtomicU64>,
    watchers: Arc<Watchers>,
}

impl SharedStores {
    /// Whether both are of the same memory.
    fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.generation, &other.generation)
    }
    /// [`SharedPages::changed`].
    fn changed(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.watchers.changed();
    }
}

/// The frame of a [`TlbEntry`]: its bytes, which keep no charge to the
/// meter alive ([`FrameBytes`]), or, before it has any, the frame itself, as
/// another space that shares it may give it bytes without this one's lock.
enum TlbFrame {
    Bytes(Arc<FrameData>),
    Empty(Frame),
}

impl TlbFrame {
    fn of(frame: &Frame) -> Self {
        match frame.get() {
            Some(bytes) => TlbFrame::Bytes(Arc::clone(&bytes.data)),
            None => TlbFrame::Empty(Arc::clone(frame)),
        }
    }
    /// The bytes, or `None` while the page reads as zeros.
    #[inline]
    fn get(&self) -> Option<&FrameData> {
        match self {
            TlbFrame::Bytes(data) => Some(data),
            TlbFrame::Empty(frame) => frame.get().map(|bytes| &*bytes.data),
        }
    }
}

/// The pages the latest accesses used, so that the next ones skip the page
/// table, the mappings and the locks of the directory. It is emptied before
/// anything can change a page entry or a mapping: when the directory is
/// locked for writing, and whenever the space is borrowed mutably. Each host
/// thread has one, which it uses without a lock ([`ThreadTlb`]).
struct Tlb {
    entries: Box<[Option<TlbEntry>]>,
    /// Which entries are set, one bit each, so that emptying touches only
    /// those.
    used: [u64; TLB_ENTRIES / 64],
    /// What compiled code reads of the entries ([`JitSlot`]), one slot for
    /// each.
    jit: Box<[JitSlot]>,
}

impl Default for Tlb {
    fn default() -> Self {
        Tlb {
            entries: std::iter::repeat_with(|| None).take(TLB_ENTRIES).collect(),
            used: [0; TLB_ENTRIES / 64],
            jit: std::iter::repeat_with(JitSlot::default)
                .take(TLB_ENTRIES)
                .collect(),
        }
    }
}

/// What compiled code reads of one [`TlbEntry`] to load or store a value
/// that lies in one word of its page without calling into the MMU, as
/// [`AddressSpace::read_value`] and [`AddressSpace::write_value`] would
/// through the TLB. A slot holds only while `epoch` is the space's epoch,
/// which compiled code compares on each access: it holds the entry of the
/// same index of [`Tlb::entries`], which is emptied, and its slot with it,
/// before that entry changes or goes.
///
/// `read` and `write` are the page an access may read or write this way,
/// or [`NO_PAGE`]. Only an entry whose frame has its bytes, and that has
/// no file to check ([`FileEnd`]), may be read: `words` is where the words
/// of those bytes are, kept by the entry. One may be written only when
/// [`AddressSpace::write_value`] would write it through the TLB: its
/// protection, which is what [`Page::cached_access`] gives, so with no
/// write while `UFFDIO_WRITEPROTECT` protects the page or its soft-dirty
/// bit is clear, allows writing, it is no copy on write, and it shows no
/// shared mapping. It must also not be executable code that an instruction
/// was fetched from ([`FrameCell::fetched`]), so that a store never changes
/// code that may be decoded: such a store bumps the code generation. Data on
/// a page that is also executable, as the heap of SBCL, is written through
/// the slot until a fetch from the page marks it, which moves the epoch on
/// first ([`AddressSpaceData::mark_fetched`]).
///
/// A store says it is under way in [`ThreadTlb::storing`], and reads the
/// epoch again, as [`AddressSpace::write_value`] does.
#[repr(C)]
#[derive(Default)]
pub struct JitSlot {
    /// The epoch the slot was filled at, or 0, which no space has.
    epoch: AtomicU64,
    read: AtomicU64,
    write: AtomicU64,
    words: AtomicU64,
}

/// The page of an empty [`JitSlot`]: no page starts there.
pub const NO_PAGE: u64 = 1;

/// The slots of a thread whose TLB cannot be had: none holds.
static NO_JIT_SLOTS: [JitSlot; TLB_ENTRIES] = [const {
    JitSlot {
        epoch: AtomicU64::new(0),
        read: AtomicU64::new(NO_PAGE),
        write: AtomicU64::new(NO_PAGE),
        words: AtomicU64::new(0),
    }
}; TLB_ENTRIES];

/// The [`JitAccess::storing`] of [`NO_JIT_SLOTS`], which no store reaches.
static NO_STORING: AtomicU64 = AtomicU64::new(NOT_STORING);

/// Where compiled code finds what it reads to load and store through a
/// thread's [`JitSlot`]s ([`AddressSpace::jit_access`]), as addresses in
/// this process. Each is valid while the space lives and the thread that
/// asked for them runs (until [`end_thread`]), and only on that thread.
#[derive(Clone, Copy, Debug)]
pub struct JitAccess {
    /// The first of [`JIT_SLOTS`] [`JitSlot`]s: the slot of a page is its
    /// page number modulo [`JIT_SLOTS`].
    pub slots: u64,
    /// The thread's [`ThreadTlb::storing`], an `AtomicU64`.
    pub storing: u64,
    /// The space's epoch ([`CodeCounters::epoch`]), an `AtomicU64`.
    pub epoch: u64,
}

/// How many [`JitSlot`]s a thread has.
pub const JIT_SLOTS: u64 = TLB_ENTRIES as u64;

/// Where the fields of a [`JitSlot`] are, in bytes, and its size.
pub const JIT_SLOT_EPOCH: i32 = std::mem::offset_of!(JitSlot, epoch) as i32;
pub const JIT_SLOT_READ: i32 = std::mem::offset_of!(JitSlot, read) as i32;
pub const JIT_SLOT_WRITE: i32 = std::mem::offset_of!(JitSlot, write) as i32;
pub const JIT_SLOT_WORDS: i32 = std::mem::offset_of!(JitSlot, words) as i32;
pub const JIT_SLOT_BYTES: u64 = std::mem::size_of::<JitSlot>() as u64;

fn address_of(atomic: &AtomicU64) -> u64 {
    std::ptr::from_ref(atomic).addr() as u64
}

impl JitSlot {
    fn clear(&self) {
        self.epoch.store(0, Ordering::Relaxed);
        self.read.store(NO_PAGE, Ordering::Relaxed);
        self.write.store(NO_PAGE, Ordering::Relaxed);
    }

    /// Fills the slot from `entry` at `epoch`.
    fn fill(&self, entry: &TlbEntry, epoch: u64) {
        let (read, write, words) = match (&entry.frame, &entry.file) {
            (TlbFrame::Bytes(data), None) => {
                let read = entry.prot.allows_read().then_some(entry.page);
                // `Relaxed`, as in `AddressSpace::writable`: a page marked
                // fetched since this entry was remembered moved the epoch
                // on first, so the slot no longer holds.
                let code = entry.prot.contains(Prot::EXEC) && entry.fetched.load(Ordering::Relaxed);
                let write = (entry.prot.contains(Prot::WRITE)
                    && !code
                    && !entry.cow
                    && entry.shared.is_none())
                .then_some(entry.page);
                (read, write, data.words.as_ptr().addr() as u64)
            }
            _ => (None, None, 0),
        };
        self.words.store(words, Ordering::Relaxed);
        self.read.store(read.unwrap_or(NO_PAGE), Ordering::Relaxed);
        self.write
            .store(write.unwrap_or(NO_PAGE), Ordering::Relaxed);
        self.epoch.store(epoch, Ordering::Relaxed);
    }
}

impl Tlb {
    #[inline]
    fn slot(page: u64) -> usize {
        // The remainder is below TLB_ENTRIES, so it always fits in usize.
        usize::try_from((page / PAGE_SIZE) % TLB_ENTRIES as u64).unwrap_or(0)
    }

    #[inline]
    fn get(&self, page: u64) -> Option<&TlbEntry> {
        self.entries[Self::slot(page)]
            .as_ref()
            .filter(|entry| entry.page == page && entry.file.as_ref().is_none_or(FileEnd::holds))
    }

    fn insert(&mut self, entry: TlbEntry) {
        let slot = Self::slot(entry.page);
        self.jit[slot].clear();
        self.entries[slot] = Some(entry);
        self.used[slot / 64] |= 1 << (slot % 64);
    }

    /// Moves the [`JitSlot`]s filled at `old` on to `new`, when the entries
    /// they were filled from stay valid at `new`.
    fn restamp_jit(&self, old: u64, new: u64) {
        for (word, &used) in self.used.iter().enumerate() {
            let mut used = used;
            while used != 0 {
                let slot = word * 64 + used.trailing_zeros() as usize;
                let _ = self.jit[slot].epoch.compare_exchange(
                    old,
                    new,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
                used &= used - 1;
            }
        }
    }

    /// Drops the entry of `page`, if it holds one.
    fn forget(&mut self, page: u64) {
        let slot = Self::slot(page);
        if self.entries[slot].as_ref().is_some_and(|e| e.page == page) {
            self.jit[slot].clear();
            self.entries[slot] = None;
        }
    }

    fn flush(&mut self) {
        for (word, used) in self.used.iter_mut().enumerate() {
            while *used != 0 {
                let slot = word * 64 + used.trailing_zeros() as usize;
                self.jit[slot].clear();
                self.entries[slot] = None;
                *used &= *used - 1;
            }
        }
    }

    /// Fills the [`JitSlot`] of `page` at `epoch`, which the entries are
    /// valid at, when the TLB holds the page.
    fn fill_jit(&self, page: u64, epoch: u64) {
        let slot = Self::slot(page);
        if let Some(entry) = self.entries[slot].as_ref().filter(|e| e.page == page) {
            self.jit[slot].fill(entry, epoch);
        }
    }
}

/// The [`Tlb`] of one host thread, which runs one guest thread, for the
/// loads, stores, fetches and locked instructions that take no lock. Its
/// entries are those of the space whose epoch ([`CodeCounters::epoch`]) it
/// holds, and only while that space keeps the epoch: each access compares
/// the two, and empties the TLB when they differ. An entry holds the bytes
/// of its frame ([`TlbFrame`]), so they stay as long as an entry of another
/// thread shows them, until that thread's next access, though the meter no
/// longer counts them.
///
/// A load that read the epoch before another thread changed it may still
/// use the page it showed, as an x86 load already under way when another
/// processor changes the mapping does. But anything that happens after the
/// change and that this thread sees, the epoch's `Acquire` makes this thread
/// see the new epoch with.
///
/// A store may not land after the change, as Linux's TLB shootdown makes
/// sure: after `fork` or `mprotect` returns, no other thread of the space
/// writes through the page it had. So a store says which epoch it is under
/// in [`Self::storing`] while it is under way, and [`CodeCounters::bump_epoch`]
/// waits until no store is under the old one.
struct ThreadTlb {
    epoch: u64,
    tlb: Tlb,
    /// The epoch a store through this TLB is under, or [`NOT_STORING`].
    storing: Arc<AtomicU64>,
}

impl ThreadTlb {
    fn new() -> Self {
        let storing = Arc::new(AtomicU64::new(NOT_STORING));
        STORES
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::clone(&storing));
        ThreadTlb {
            // No space has epoch 0 (`NEXT_EPOCH` starts at 1).
            epoch: 0,
            tlb: Tlb::default(),
            storing,
        }
    }

    /// What [`end_thread`] leaves in the place of a thread's TLB, which
    /// nothing uses: it owns no memory of its own.
    fn gone() -> Self {
        static STORING: LazyLock<Arc<AtomicU64>> =
            LazyLock::new(|| Arc::new(AtomicU64::new(NOT_STORING)));
        ThreadTlb {
            epoch: 0,
            tlb: Tlb {
                entries: Box::default(),
                used: [0; TLB_ENTRIES / 64],
                jit: Box::default(),
            },
            storing: Arc::clone(&STORING),
        }
    }
}

impl Drop for ThreadTlb {
    fn drop(&mut self) {
        STORES
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|storing| !Arc::ptr_eq(storing, &self.storing));
    }
}

thread_local! {
    static THREAD_TLB: RefCell<ThreadTlb> = RefCell::new(ThreadTlb::new());
}

/// Lets go of all this crate keeps for the calling host thread, as the
/// thread's end does where the destructors of its thread-locals run. They do
/// not in WebAssembly, where each execution on a Worker has thread-locals of
/// its own.
///
/// The thread has no TLB from then on: it stays in use for good, so each
/// access there takes the locks, as one made while the TLB is in use does,
/// and compiled code gets slots that hold nothing. So no access has to check
/// for a TLB that is gone.
pub fn end_thread() {
    set_current_actor(None);
    faults::unbind();
    drop(faults::set_resolver(None));
    let ended = THREAD_TLB.with(|cell| {
        let mut thread = cell.try_borrow_mut().ok()?;
        let ended = std::mem::replace(&mut *thread, ThreadTlb::gone());
        std::mem::forget(thread);
        Some(ended)
    });
    // Out of the closure, as the last of a space's pages may go with it.
    drop(ended);
}

/// What [`ThreadTlb::storing`] holds while no store is under way: no space
/// has epoch 0.
const NOT_STORING: u64 = 0;

/// The [`ThreadTlb::storing`] of every host thread that has a TLB. Every
/// [`CodeCounters::bump_epoch`] reads it, so they share it.
static STORES: RwLock<Vec<Arc<AtomicU64>>> = RwLock::new(Vec::new());

#[cfg(test)]
thread_local! {
    /// How long a write of more than one word by this thread waits between
    /// the words, so that a test can come between them.
    static WORD_STALL: std::cell::Cell<Option<std::time::Duration>> =
        const { std::cell::Cell::new(None) };
    /// How long a store through this thread's TLB waits while it is under
    /// way, so that a test can show the store was waited for.
    static STORE_STALL: std::cell::Cell<Option<std::time::Duration>> =
        const { std::cell::Cell::new(None) };
}

/// The next epoch of any space: the values are unique in the process, so
/// that a space made where a dropped one was never takes the entries a
/// thread's TLB holds for that one.
static NEXT_EPOCH: AtomicU64 = AtomicU64::new(1);

static NEXT_ADDRESS_SPACE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_SHARED_PAGES_ID: AtomicU64 = AtomicU64::new(1);

/// Where the code generations of spaces start, each far from the others,
/// so that a value means one space's code ([`AddressSpaceData::code_generation`]).
/// The starts wrap after 2^24 spaces, and a space that is bumped 2^40 times
/// reaches the next one's. Nothing depends on it in the emulator: each
/// thread's decode cache serves one space, and is emptied when `execve`
/// replaces it (paludarium-runtime's `workers`). It keeps a cache that
/// someone does move to another space from finding its old entries.
static NEXT_CODE_GENERATION: AtomicU64 = AtomicU64::new(0);
const CODE_GENERATIONS_PER_SPACE: u64 = 1 << 40;

/// The counters of a space that [`AddressSpace::code_generation_cached`]
/// and the loads through a [`ThreadTlb`] read without the locks.
struct CodeCounters {
    /// Bumped whenever executable memory that was fetched from changes, or a
    /// mapping that may run code or is to ([`AddressSpaceData::code_changed`]),
    /// and by every store to the shared mappings and page caches the space
    /// may run code from (which it [`SharedPages::watch`]es);
    /// lets the CPU cache decoded instructions safely (see
    /// [`AddressSpaceData::code_generation`]).
    generation: AtomicU64,
    /// Bumped whenever the space is borrowed mutably, which may change its
    /// shared mappings and page caches, and the protection of their pages.
    layout: AtomicU64,
    /// One more than the layout at which the space last watched every
    /// shared mapping and page cache it may run code from, or 0 before it
    /// first did.
    watched: AtomicU64,
    /// Set to a new value of [`NEXT_EPOCH`] before a page entry or a
    /// mapping changes, which empties the [`ThreadTlb`]s at their next
    /// access.
    epoch: AtomicU64,
}

impl Default for CodeCounters {
    fn default() -> Self {
        let start = NEXT_CODE_GENERATION.fetch_add(CODE_GENERATIONS_PER_SPACE, Ordering::Relaxed);
        CodeCounters {
            generation: AtomicU64::new(start),
            layout: AtomicU64::new(0),
            watched: AtomicU64::new(0),
            epoch: AtomicU64::new(NEXT_EPOCH.fetch_add(1, Ordering::Relaxed)),
        }
    }
}

impl CodeCounters {
    /// Moves the epoch on, before a page entry or a mapping changes, and
    /// waits until no store of another thread is under the old epoch: from
    /// then on the old entries take no more writes. This thread's own TLB is
    /// emptied at once, so that the frames it holds go now; the other
    /// threads' go at their next access.
    fn bump_epoch(&self) {
        self.move_epoch(false, None);
    }

    /// [`Self::bump_epoch`] when no page entry or mapping changes, only what
    /// a store reads from the frames ([`AddressSpaceData::mark_fetched`]):
    /// this thread's own TLB keeps its entries, which stay as valid, and
    /// moves to the new epoch with them, as its own later stores see what
    /// it did before. Only the other threads' TLBs are emptied.
    fn bump_epoch_keeping_own(&self) {
        self.move_epoch(true, None);
    }

    /// [`Self::bump_epoch`] before only the entries of the pages from
    /// `first` to `last` change, as a copy-on-write's do: this thread's own
    /// TLB forgets those pages and keeps the others, which stay as valid, as
    /// Linux's `do_wp_page` flushes the one page's entry. The other threads'
    /// TLBs are emptied.
    fn bump_epoch_changing(&self, first: u64, last: u64) {
        self.move_epoch(false, Some((first, last)));
    }

    fn move_epoch(&self, keep_own: bool, changing: Option<(u64, u64)>) {
        let new = NEXT_EPOCH.fetch_add(1, Ordering::Relaxed);
        let old = self.epoch.swap(new, Ordering::SeqCst);
        THREAD_TLB.with(|cell| {
            if let Ok(mut thread) = cell.try_borrow_mut() {
                // Entries at `old` were filled after the last change. Every
                // fill (`remember`) and every change of an entry or a mapping
                // runs under the space's `Mutex` ([`AddressSpace::locked`]),
                // held from a change's move of the epoch until the change is
                // done, and a change moves the epoch first. So no fill comes
                // between another thread's move and its change, and no change
                // came between their fill and this move.
                if (keep_own || changing.is_some()) && thread.epoch == old {
                    thread.epoch = new;
                    if let Some((first, last)) = changing {
                        // Stops at `last` without stepping past it, which the
                        // last page of the address space would overflow.
                        let mut page = first;
                        loop {
                            thread.tlb.forget(page);
                            if page >= last {
                                break;
                            }
                            page += PAGE_SIZE;
                        }
                        // The slots of the entries it keeps stay as valid.
                        thread.tlb.restamp_jit(old, new);
                    }
                } else {
                    thread.tlb.flush();
                }
            }
        });
        // Each store sets its `storing` and then reads the epoch again, both
        // `SeqCst`, as this swap and these loads are: either it reads the new
        // epoch, and stores nothing, or this sees it under the old one. A store
        // takes no lock while it is under way, but one that spans words waits
        // for those to the same page ahead of it (`FrameBytes::write_with`),
        // so the wait is as long as that queue, usually one store.
        let stores = STORES.read().unwrap_or_else(PoisonError::into_inner);
        for storing in stores.iter() {
            let mut spins = 0u32;
            while storing.load(Ordering::SeqCst) == old {
                spins += 1;
                if spins < 64 {
                    std::hint::spin_loop();
                } else {
                    // Its host thread may have been preempted mid-store.
                    std::thread::yield_now();
                }
            }
        }
    }
}

/// The spaces that watch a [`SharedPages`]: once one does, every store to
/// the frames bumps their code generations.
#[derive(Default)]
struct Watchers {
    /// Whether `spaces` has ever had one, so that stores to memory no space
    /// runs code from take no lock.
    any: AtomicBool,
    spaces: Mutex<Vec<Weak<CodeCounters>>>,
}

impl Watchers {
    fn spaces(&self) -> MutexGuard<'_, Vec<Weak<CodeCounters>>> {
        self.spaces.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Bumps the watching spaces' code generations. A store that finds no
    /// space here is seen by one that adds itself later
    /// ([`SharedPages::watch`]).
    /// Once every watching space is gone, stores take no lock again.
    fn changed(&self) {
        if !self.any.load(Ordering::SeqCst) {
            return;
        }
        let mut spaces = self.spaces();
        spaces.retain(|space| match space.upgrade() {
            Some(space) => {
                space.generation.fetch_add(1, Ordering::SeqCst);
                true
            }
            None => false,
        });
        if spaces.is_empty() {
            // Under the lock, so that an `add` either comes after and sets
            // it again, or came before and kept `spaces` from being empty.
            self.any.store(false, Ordering::SeqCst);
        }
    }
    fn add(&self, code: &Arc<CodeCounters>) {
        let mut spaces = self.spaces();
        spaces.retain(|space| space.strong_count() > 0);
        if !spaces
            .iter()
            .any(|space| std::ptr::eq(space.as_ptr(), Arc::as_ptr(code)))
        {
            spaces.push(Arc::downgrade(code));
        }
        drop(spaces);
        self.any.store(true, Ordering::SeqCst);
    }
}

/// One process's guest address space.
///
/// `mappings` is the source of truth for what is mapped and with which
/// protection; the two-level page table caches populated pages and holds
/// their contents.
struct AddressSpaceData {
    id: u64,
    /// The data itself, as its [`AddressSpace`] holds it ([`MemoryEnd`]).
    this: Weak<Mutex<AddressSpaceData>>,
    directory: RwLock<Directory>,
    /// The code generation and the layout ([`CodeCounters`]), shared with
    /// the [`AddressSpace`] so that it can read them without the locks.
    code: Arc<CodeCounters>,
    mappings: BTreeMap<u64, Mapping>,
    /// Where the change under way kept the first of two splits it was
    /// refused ([`Self::split_room`]): the [`Self::merged`] that ends the
    /// change leaves that VMA apart, as Linux merges nothing after the
    /// refusal. One place is enough: a change runs under the address space's
    /// lock and is refused at most once, so it keeps at most one split.
    kept_split: Option<u64>,
    initial_break: GuestAddr,
    current_break: GuestAddr,
    mmap_top: u64,
    /// Where mappings without a fixed address start, upward, in Linux's
    /// legacy layout (`ADDR_COMPAT_LAYOUT`); else they go down from
    /// `mmap_top`.
    bottom_up: Option<u64>,
    shared: BTreeMap<u64, SharedMapping>,
    /// The files of private file mappings, by range ([`FileBacking`]).
    backing: BTreeMap<u64, FileBacking>,
    /// The guard regions `MADV_GUARD_INSTALL` put in, from start to end:
    /// Linux's guard PTE markers, a property of the page tables and not of
    /// the VMAs, so they neither split nor stop a merge. An access to one
    /// faults as one to no mapping would.
    guards: PageRanges,
    /// The pages `UFFDIO_WRITEPROTECT` protected that have no entry:
    /// Linux's uffd-wp PTE markers ([`Self::userfault_mark`]). Only a page
    /// without an entry has a marker that counts, and the entry an access
    /// or a fault makes for it is write-protected. Whatever drops an entry
    /// of a mapping that is not anonymous memory leaves a marker for a
    /// protected one (`zap_install_uffd_wp_if_needed`); a discard of
    /// anonymous memory, an unmap, an `mremap` and the end of a
    /// registration drop them, and a `fork` child has none
    /// (`copy_pte_marker` without `UFFD_FEATURE_EVENT_FORK`).
    uffd_markers: PageRanges,
    /// The pages `UFFDIO_POISON` poisoned: Linux's poison PTE markers,
    /// which, like the guards, belong to the page tables. A discard drops
    /// them (`zap_nonpresent_ptes`, `madvise_free_pte_range`), as an unmap
    /// does; they move with `mremap`, and a `fork` child of private memory
    /// gets them (`copy_nonpresent_pte`).
    poisons: PageRanges,
    /// How a new mapping is locked: `mlockall` with `MCL_FUTURE` (Linux's
    /// `def_flags`), which neither `fork` nor `exec` keeps.
    future_lock: Option<Lock>,
    /// The names its mappings were given ([`AnonNames`]).
    anon_names: AnonNames,
    /// What the frames are charged to; shared with the spaces forked from
    /// this one and the ones its exec starts.
    meter: Option<Arc<MemoryMeter>>,
    /// The machine's `vm.mmap_min_addr`; shared as the meter is.
    min_addr: MinAddr,
    /// The machine's `vm.max_map_count`; shared as the meter is.
    max_map_count: MaxMapCount,
    /// A write found no room under the meter since the last
    /// [`AddressSpace::take_out_of_memory`], which reads it without the
    /// locks, as [`AddressSpace::is_out_of_memory`] does.
    out_of_memory: Arc<AtomicBool>,
    /// How many pages it holds, Linux's `get_mm_rss`: the entries
    /// [`Self::counts`] takes, kept as they change, which a store without
    /// the write lock may raise ([`Self::store_with`]).
    resident: AtomicU64,
    /// The most pages it was found to hold, Linux's `hiwater_rss`: noted
    /// before each drop of page entries ([`Self::forget_resident`]), as
    /// `update_hiwater_rss` is before a zap, so that with the pages held
    /// now it is the peak.
    peak_resident: u64,
    /// The most pages its mappings were found to take, Linux's
    /// `hiwater_vm`: noted before an unmap takes some away
    /// ([`Self::note_peak_size`]), as `vms_complete_munmap_vmas` calls
    /// `update_hiwater_vm`, so that with the pages mapped now it is the
    /// peak.
    peak_size: u64,
    /// The core dump filter bits of the space (Linux's `MMF_DUMP_*` in
    /// `mm->flags`, which `/proc/<pid>/coredump_filter` shows): a fork's
    /// copy and an `execve`'s new space keep them.
    dump_filter: u32,
    /// What `PR_SET_THP_DISABLE` set (Linux's `MMF_DISABLE_THP_*`), which a
    /// fork's copy and an `execve`'s new space keep too.
    thp_disable: ThpDisable,
    /// `PR_SET_MEMORY_MERGE` turned KSM on for every mapping KSM may merge
    /// (Linux's `MMF_VM_MERGE_ANY`), which a fork's copy and an `execve`'s
    /// new space keep too: each new one `mmap` or `brk` makes is
    /// `VM_MERGEABLE` ([`Self::set_merge_any`]).
    merge_any: bool,
    /// For each page of shared memory or of a file's page cache that
    /// `UFFDIO_RWPROTECT` protected ([`Marks::RWP`]), by address, how many
    /// times the memory had freed it ([`SharedPages::frees`]) then: a
    /// different count now means the page went, and its protection with it
    /// ([`Self::rwp_gone`]). It is here, not in the [`Page`], so that no
    /// entry grows for what nearly none has; it follows the marks, as
    /// entries move or go.
    rwp_frees: Mutex<BTreeMap<u64, u64>>,
    /// Where the vDSO's code starts (Linux's `mm->context.vdso`): set when
    /// it is mapped, moved by an `mremap` of it (`vdso_mremap`), copied by
    /// a fork and left as it was by an `munmap`. Linux's
    /// `vdso_futex_robust_unlock_update_ips` finds the robust unlock
    /// functions from it.
    vdso: Option<u64>,
}

impl Drop for AddressSpaceData {
    /// The space ends, and each VMA of a shared mapping with it, as Linux's
    /// `exit_mmap` closes them.
    fn drop(&mut self) {
        for shared in self.shared.values() {
            tell(shared, false);
        }
        // A debug build checks the count of the pages held once more.
        if cfg!(debug_assertions) && !std::thread::panicking() {
            let _ = self.resident_pages();
        }
    }
}

impl Default for AddressSpaceData {
    fn default() -> Self {
        Self::new()
    }
}

/// `EBUSY`, which [`Errno`] does not name.
const EBUSY: Errno = Errno(16);

fn page_index(addr: u64) -> (u64, usize) {
    let page = addr / PAGE_SIZE;
    let dir = page / ENTRIES_PER_TABLE;
    // The remainder is below 512, so it always fits in usize.
    let slot = usize::try_from(page % ENTRIES_PER_TABLE).unwrap_or(0);
    (dir, slot)
}

fn page_offset(addr: u64) -> usize {
    usize::try_from(addr % PAGE_SIZE).unwrap_or(0)
}

/// Validates a page-aligned range and returns its exclusive end.
fn checked_range(addr: GuestAddr, len: u64) -> Result<u64, Errno> {
    if addr.page_offset() != 0 || len == 0 {
        return Err(Errno::EINVAL);
    }
    let len = GuestAddr(len).page_align_up().ok_or(Errno::ENOMEM)?.0;
    let end = addr.0.checked_add(len).ok_or(Errno::ENOMEM)?;
    if end > USER_ADDRESS_LIMIT {
        return Err(Errno::ENOMEM);
    }
    Ok(end)
}

fn lookup(directory: &Directory, addr: u64) -> Option<&Page> {
    let (dir, slot) = page_index(addr);
    directory
        .get(&dir)
        .and_then(|table| table.pages.get(slot))
        .and_then(Option::as_ref)
}

/// Splits `[addr, addr+len)` at page boundaries: (page address, offset in
/// the page, range in the buffer).
fn chunks(
    addr: GuestAddr,
    len: usize,
) -> impl Iterator<Item = (u64, usize, core::ops::Range<usize>)> {
    let mut done = 0usize;
    core::iter::from_fn(move || {
        if done >= len {
            return None;
        }
        let at = u64::try_from(done)
            .ok()
            .and_then(|d| addr.0.checked_add(d))?;
        let offset = page_offset(at);
        let chunk = (PAGE_BYTES - offset).min(len - done);
        let item = (at - at % PAGE_SIZE, offset, done..done + chunk);
        done += chunk;
        Some(item)
    })
}

impl AddressSpaceData {
    /// Creates an empty address space.
    #[must_use]
    pub fn new() -> Self {
        AddressSpaceData {
            this: Weak::new(),
            id: NEXT_ADDRESS_SPACE_ID.fetch_add(1, Ordering::Relaxed),
            directory: RwLock::new(BTreeMap::new()),
            shared: BTreeMap::new(),
            backing: BTreeMap::new(),
            guards: PageRanges::default(),
            poisons: PageRanges::default(),
            uffd_markers: PageRanges::default(),
            kept_split: None,
            future_lock: None,
            anon_names: AnonNames::default(),
            code: Arc::default(),
            mappings: BTreeMap::new(),
            initial_break: GuestAddr(0),
            current_break: GuestAddr(0),
            mmap_top: DEFAULT_MMAP_TOP,
            bottom_up: None,
            meter: None,
            min_addr: Arc::new(AtomicU64::new(MMAP_MIN_ADDR)),
            max_map_count: Arc::new(AtomicI32::new(DEFAULT_MAX_MAP_COUNT)),
            out_of_memory: Arc::default(),
            resident: AtomicU64::new(0),
            peak_resident: 0,
            peak_size: 0,
            dump_filter: DEFAULT_DUMP_FILTER,
            rwp_frees: Mutex::default(),
            thp_disable: ThpDisable::No,
            merge_any: false,
            vdso: None,
        }
    }

    /// Identifier of this address space.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// A counter that changes whenever executable memory that an instruction
    /// was fetched from is written ([`FrameCell::fetched`]) or the mappings
    /// that may run code change (map, unmap, protect), including a store by any space
    /// or the kernel to a shared mapping or page cache that this space maps
    /// executable. Decoded instructions cached under one value stay valid
    /// while the value is unchanged. Values of different spaces differ too,
    /// up to the bound of [`CODE_GENERATIONS_PER_SPACE`].
    #[must_use]
    pub fn code_generation(&self) -> u64 {
        let layout = self.code.layout.load(Ordering::Acquire);
        if self.code.watched.load(Ordering::Acquire) != layout.wrapping_add(1) {
            self.watch_code_sources();
            self.code
                .watched
                .store(layout.wrapping_add(1), Ordering::Release);
        }
        self.code.generation.load(Ordering::SeqCst)
    }

    /// Watches every shared mapping and page cache that has a page this
    /// space may run code from, so that their stores bump its generation.
    /// A shared mapping or page cache stays watched once it was, even when
    /// its pages are no longer executable: that costs decodes, not
    /// correctness.
    fn watch_code_sources(&self) {
        let shared = self
            .shared
            .iter()
            .map(|(&start, shared)| (start, shared.end, Some(&shared.pages)));
        let caches = self
            .backing
            .iter()
            .map(|(&start, backing)| (start, backing.end, backing.cache.as_ref()));
        for (start, end, pages) in shared.chain(caches) {
            if let Some(pages) = pages
                && self.executable(start, end)
            {
                pages.watch(&self.code);
            }
        }
    }

    /// Whether a mapping that overlaps `[start, end)` is executable.
    fn executable(&self, start: u64, end: u64) -> bool {
        // Mappings never overlap, so their ends rise with their starts.
        self.mappings
            .range(..end)
            .rev()
            .take_while(|(_, mapping)| mapping.end() > start)
            .any(|(_, mapping)| mapping.prot.contains(Prot::EXEC))
    }

    /// Whether `get_user_pages` refuses the page, as Linux's
    /// `check_vma_flags` does with `-EFAULT`: a mapping of no pages
    /// (`VM_IO | VM_PFNMAP`, a `perf` ring's) or a `memfd_secret` file's
    /// (`vma_is_secretmem`), with `FOLL_FORCE` or not.
    fn gup_refused(&self, page: u64) -> bool {
        self.shared_at(page)
            .and_then(|shared| shared.pages.source.as_ref())
            .is_some_and(|source| {
                source.secret() || source.vma_flags(0) & (vm::IO | vm::PFNMAP) != 0
            })
            || self.special_backing(page).is_some()
    }
    /// Whether an access from outside the process is refused the page: one
    /// [`Self::gup_refused`] refuses, a page not there of memory that no
    /// remote fault brings in ([`PageSource::faults_remotely`]), and with
    /// `write` one of a special mapping without `VM_MAYWRITE`, which is no
    /// `is_cow_mapping` for `FOLL_FORCE` (`check_vma_flags`).
    fn remote_refused(&self, page: u64, write: bool) -> bool {
        self.gup_refused(page)
            || self.private_special(page).is_some_and(|source| {
                write && source.vma_flags(vm::MAYWRITE) & vm::MAYWRITE == 0
                    || !source.faults_remotely() && lookup(&self.read_directory(), page).is_none()
            })
    }
    /// The source of a private mapping at `page` that core mm does not back
    /// with pages of its own (`VM_IO | VM_PFNMAP`), as the vDSO's clocks,
    /// Linux's `[vvar_vclock]`, is a special mapping: its accesses ask the source
    /// to [`PageSource::admit`] each page, and `get_user_pages`, `madvise`
    /// and `mremap` treat it as they treat a perf ring.
    fn special_backing(&self, page: u64) -> Option<(&Arc<dyn PageSource>, u64)> {
        let backing = self.backing_at(page)?;
        (backing.cache.is_none() && backing.source.vma_flags(0) & (vm::IO | vm::PFNMAP) != 0)
            .then(|| (&backing.source, page.wrapping_add(backing.shift)))
    }
    /// Whether a page of `[start, end)` is one `get_user_pages` refuses
    /// ([`Self::gup_refused`]): the shared mappings that overlap it, as
    /// they never overlap each other.
    fn gup_refused_in(&self, start: u64, end: u64) -> bool {
        self.shared
            .range(..end)
            .rev()
            .take_while(|(_, shared)| shared.end > start)
            .any(|(&from, _)| self.gup_refused(from.max(start)))
    }
    /// Pins the page at `page` for writing, for [`AddressSpace::pin`]: `None`
    /// where `check_vma_flags` refuses it, which a mapping of no pages or of
    /// a `memfd_secret` file is, and a shared mapping of a file whose pages
    /// are written back (`writable_file_mapping_allowed`), which shared
    /// memory, a memfd and tmpfs are not. The page faults in to be written,
    /// which breaks its copy-on-write and gives it its own contents.
    fn pin_page(&mut self, page: u64) -> Option<Result<PinnedFrame, Fault>> {
        let written_back = self
            .shared_at(page)
            .and_then(|shared| shared.pages.source.as_ref())
            .is_some_and(|source| !source.shmem_file());
        if written_back || self.gup_refused(page) {
            return None;
        }
        match self.prepare_write(GuestAddr(page), 1, Access::Write) {
            Ok(true) => self.mark_written(GuestAddr(page), 1),
            Ok(false) => {}
            Err(fault) => return Some(Err(fault)),
        }
        let frame = Arc::clone(&lookup(&self.read_directory(), page)?.frame);
        let shared = self.shared_at(page).map(|shared| &shared.pages);
        Some(Ok(PinnedFrame::new(frame, shared, Arc::clone(&self.code))))
    }
    fn shared_at(&self, page: u64) -> Option<&SharedMapping> {
        self.shared
            .range(..=page)
            .next_back()
            .map(|(_, mapping)| mapping)
            .filter(|mapping| page < mapping.end)
    }
    fn backing_at(&self, page: u64) -> Option<&FileBacking> {
        self.backing
            .range(..=page)
            .next_back()
            .map(|(_, backing)| backing)
            .filter(|backing| page < backing.end)
    }
    /// Records that the private file mapping `[addr, addr+len)` was copied
    /// from `source` at `offset` ([`PageSource`]).
    pub fn back_with_file(
        &mut self,
        addr: GuestAddr,
        len: u64,
        source: Arc<dyn PageSource>,
        offset: u64,
    ) -> Result<(), Errno> {
        self.back(addr, len, source, None, offset)
    }
    /// Shared memory is not charged as a private mapping is
    /// (`accountable_mapping`).
    fn unaccount(&mut self, start: u64, end: u64) {
        for (_, mapping) in self.mappings.range_mut(start..end) {
            mapping.account = false;
        }
    }
    /// Marks a newly created mapping as Linux MAP_SHARED, independently of VM sharing,
    /// with `writes` (`VM_SHARED` and `VM_MAYWRITE`, which `do_mmap` clears
    /// for a file open only for reading).
    /// Its file charges `charge`'s pages to its charges while it lives, and
    /// the mapping keeps `owner` alive.
    fn mark_shared(
        &mut self,
        addr: GuestAddr,
        len: u64,
        charge: Option<(ShmemCharges, u64)>,
        writes: SharedWrites,
        owner: Option<&Arc<dyn std::any::Any + Send + Sync>>,
    ) -> Result<(), Errno> {
        let end = checked_range(addr, len)?;
        if !self
            .mappings
            .values()
            .any(|mapping| mapping.start.0 == addr.0 && mapping.end() == end)
        {
            return Err(Errno::EINVAL);
        }
        let frames = self
            .read_directory()
            .iter()
            .flat_map(|(&index, table)| {
                table
                    .pages
                    .iter()
                    .enumerate()
                    .filter_map(move |(slot, page)| {
                        page.as_ref().map(|page| {
                            (
                                (index * ENTRIES_PER_TABLE + slot as u64) * PAGE_SIZE,
                                Arc::clone(&page.frame),
                            )
                        })
                    })
            })
            .filter(|(page, _)| *page >= addr.0 && *page < end)
            .map(|(page, frame)| (page - addr.0, frame))
            .collect();
        let mut pages = SharedPages::with_frames(frames);
        if let Some((charges, charged)) = charge {
            pages = pages.charged(&charges, charged);
        }
        if let Some(owner) = owner {
            pages = pages.with_owner(Arc::clone(owner));
        }
        self.shared.insert(
            addr.0,
            SharedMapping {
                end,
                shift: 0u64.wrapping_sub(addr.0),
                pages,
                may_write: writes == SharedWrites::Allowed,
                vm_shared: writes != SharedWrites::ReadOnly,
            },
        );
        self.unaccount(addr.0, end);
        self.settle_merge_any(addr.0, end);
        Ok(())
    }
    /// Makes the newly created mapping `[addr, addr+len)` show `pages` from
    /// key `offset` on, a file's page cache from that file offset, as a
    /// Linux `MAP_SHARED` mapping of the file; `writes` says whether
    /// `mprotect` may make it writable.
    fn share_pages(
        &mut self,
        addr: GuestAddr,
        len: u64,
        pages: &SharedPages,
        offset: u64,
        writes: SharedWrites,
    ) -> Result<(), Errno> {
        let end = checked_range(addr, len)?;
        if !self
            .mappings
            .values()
            .any(|mapping| mapping.start.0 == addr.0 && mapping.end() == end)
        {
            return Err(Errno::EINVAL);
        }
        self.clear_populated(addr.0, end);
        self.code_changed(addr.0, end);
        // Linux's `mmap_region` does not lock a VMA `vma_supports_mlock`
        // refuses, as the rings of AIO and `io_uring` are.
        if pages.source().is_some_and(|source| source.fixed()) {
            for (_, mapping) in self.mappings.range_mut(addr.0..end) {
                mapping.locked = None;
            }
        }
        self.shared.insert(
            addr.0,
            SharedMapping {
                end,
                shift: offset.wrapping_sub(addr.0),
                pages: pages.clone(),
                may_write: writes == SharedWrites::Allowed,
                vm_shared: writes != SharedWrites::ReadOnly,
            },
        );
        self.unaccount(addr.0, end);
        self.settle_merge_any(addr.0, end);
        Ok(())
    }
    /// Maps `[start, start+len)` again to show the shared memory it shows
    /// from key `offset` on, as Linux's `remap_file_pages` does with a
    /// `MAP_SHARED | MAP_FIXED` `mmap` of the VMA's file: the mapping at
    /// `start` must be shared and its file open for writing (`VM_SHARED`,
    /// which a file open only for reading does not give), and the range must lie in it and in
    /// mappings after it with no hole, of the same memory and protection
    /// (`EINVAL`). Only then is `offset` taken, which is `mmap`'s error when
    /// the file cannot reach it. The new mapping keeps that protection.
    fn remap_shared_pages(
        &mut self,
        start: u64,
        len: u64,
        offset: Result<u64, Errno>,
    ) -> Result<(), Errno> {
        let end = start.checked_add(len).ok_or(Errno::EINVAL)?;
        let first = *self.mapping_at(start).ok_or(Errno::EINVAL)?;
        let shared = self
            .shared_at(start)
            .filter(|shared| shared.vm_shared)
            .ok_or(Errno::EINVAL)?;
        let pages = shared.pages.clone();
        let writes = if shared.may_write {
            SharedWrites::Allowed
        } else {
            SharedWrites::Sealed
        };
        let mut last = first;
        while last.end() < end {
            let next = *self.mappings.get(&last.end()).ok_or(Errno::EINVAL)?;
            let same = self.shared_at(next.start.0).is_some_and(|shared| {
                shared.vm_shared && Arc::ptr_eq(&shared.pages.frames, &pages.frames)
            });
            if !same || next.prot != first.prot || next.kind != first.kind {
                return Err(Errno::EINVAL);
            }
            last = next;
        }
        let offset = offset?;
        self.unmap(GuestAddr(start), len)?;
        self.map(Some(GuestAddr(start)), len, first.prot, first.kind)?;
        self.share_pages(GuestAddr(start), len, &pages, offset, writes)
    }
    /// Makes the private file mapping `[addr, addr+len)` show the page
    /// cache `pages` of the file from `offset`, which must have its file
    /// ([`SharedPages::with_source`]): a page reads the cache until the
    /// mapping writes it, which copies it, as a Linux `MAP_PRIVATE`
    /// mapping does.
    pub fn back_with_cache(
        &mut self,
        addr: GuestAddr,
        len: u64,
        pages: &SharedPages,
        offset: u64,
    ) -> Result<(), Errno> {
        let source = pages.source.clone().ok_or(Errno::EINVAL)?;
        self.back(addr, len, source, Some(pages.clone()), offset)
    }
    /// The `[vvar]` of a process that enters another time namespace
    /// ([`PageSource::time_data`]), as Linux's `vdso_join_timens` zaps it:
    /// its pages lose their entries, and its page 0 shows from then on
    /// `page`, the namespace's own page (a page cache with its file,
    /// [`SharedPages::with_source`]), or `machine`, the first namespace's,
    /// which is the machine's.
    pub fn join_time_namespace(
        &mut self,
        page: Option<&SharedPages>,
        machine: &Arc<dyn PageSource>,
    ) -> Result<(), Errno> {
        let areas: Vec<(u64, u64, u64)> = self
            .backing
            .iter()
            .filter(|(_, backing)| backing.source.time_data())
            .map(|(&at, backing)| (at, backing.end, backing.shift))
            .collect();
        let mut first_pages = Vec::new();
        for (at, end, shift) in areas {
            // Where the backing's offset 0 is, if it has it still.
            let first = 0u64.wrapping_sub(shift);
            if (at..end).contains(&first) {
                first_pages.push(first);
            }
            self.discard(GuestAddr(at), end - at)?;
        }
        for first in first_pages {
            match page {
                Some(page) => self.back_with_cache(GuestAddr(first), PAGE_SIZE, page, 0)?,
                None => self.back_with_file(GuestAddr(first), PAGE_SIZE, Arc::clone(machine), 0)?,
            }
        }
        Ok(())
    }
    fn back(
        &mut self,
        addr: GuestAddr,
        len: u64,
        source: Arc<dyn PageSource>,
        cache: Option<SharedPages>,
        offset: u64,
    ) -> Result<(), Errno> {
        let end = checked_range(addr, len)?;
        self.unback(addr.0, end);
        self.backing.insert(
            addr.0,
            FileBacking {
                end,
                shift: offset.wrapping_sub(addr.0),
                source,
                cache,
            },
        );
        self.settle_merge_any(addr.0, end);
        Ok(())
    }
    /// Whether KSM may merge the pages of `m` (Linux's `ksm_compatible`):
    /// not shared memory, memory core mm does not back ([`Self::special`]),
    /// hugetlbfs's, or droppable memory. Its start is enough to look at, as
    /// a mapping's memory is attached for the whole of it and a split
    /// copies it with the mapping.
    fn ksm_compatible(&self, m: &Mapping) -> bool {
        let at = m.start.0;
        self.shared_at(at).is_none()
            && !m.droppable
            && !self.special(at)
            && self.page_size_at(at) == PAGE_SIZE
    }
    /// Takes `VM_MERGEABLE` from the new mappings in `[start, end)` that
    /// KSM may not merge ([`Self::ksm_compatible`]), once they have their
    /// memory: [`Self::map`] gave it to them all under
    /// [`Self::merge_any`].
    fn settle_merge_any(&mut self, start: u64, end: u64) {
        let refused: Vec<u64> = self
            .mappings
            .range(start..end)
            .filter(|(_, m)| m.mergeable && !self.ksm_compatible(m))
            .map(|(&at, _)| at)
            .collect();
        for at in refused {
            if let Some(m) = self.mappings.get_mut(&at) {
                m.mergeable = false;
            }
        }
    }
    /// `PR_SET_MEMORY_MERGE`, as Linux's `ksm_enable_merge_any` and
    /// `ksm_disable_merge_any`: turning it on makes every mapping KSM may
    /// merge `VM_MERGEABLE`, and turning it off takes the flag from every
    /// mapping, `MADV_MERGEABLE`'s too. Asking for what is already so
    /// changes nothing, so a mapping `MADV_UNMERGEABLE` cleared stays so.
    fn set_merge_any(&mut self, on: bool) {
        if on == self.merge_any {
            return;
        }
        self.merge_any = on;
        let starts: Vec<u64> = self.mappings.keys().copied().collect();
        for at in starts {
            let Some(&m) = self.mappings.get(&at) else {
                continue;
            };
            let mergeable = on && (m.mergeable || self.ksm_compatible(&m));
            if let Some(m) = self.mappings.get_mut(&at) {
                m.mergeable = mergeable;
            }
        }
    }
    /// Forgets the files of `[start, end)`, keeping the rest of each range.
    fn unback(&mut self, start: u64, end: u64) {
        let affected: Vec<_> = self
            .backing
            .range(..end)
            .filter(|(_, backing)| backing.end > start)
            .map(|(&at, backing)| (at, backing.clone()))
            .collect();
        for (at, backing) in affected {
            self.backing.remove(&at);
            if at < start {
                self.backing.insert(
                    at,
                    FileBacking {
                        end: start,
                        ..backing.clone()
                    },
                );
            }
            if backing.end > end {
                self.backing.insert(end, backing);
            }
        }
    }
    /// Reads the file of every page of `[start, end)` backed without a page
    /// cache into it, from emptied pages: what lies past the end of the file
    /// stays zero. A read that fails leaves the rest zero too, where Linux
    /// would raise SIGBUS on the access. A page backed by a page cache shows
    /// it again on its own.
    fn refill(&mut self, start: u64, end: u64) {
        let ranges: Vec<_> = self
            .backing
            .range(..end)
            .filter(|(_, backing)| backing.end > start && backing.cache.is_none())
            .map(|(&at, backing)| (at.max(start), backing.end.min(end), backing.clone()))
            .collect();
        let mut buf = vec![0; PAGE_BYTES];
        for (from, to, backing) in ranges {
            let mut at = from;
            while at < to {
                let want = usize::try_from(to - at).map_or(PAGE_BYTES, |n| n.min(PAGE_BYTES));
                let read = backing
                    .source
                    .read_at(at.wrapping_add(backing.shift), &mut buf[..want]);
                let Ok(n @ 1..) = read else {
                    break;
                };
                // No fault: Linux reads the page in as it is touched again.
                if self
                    .write_with(GuestAddr(at), &buf[..n], Access::Setup)
                    .is_err()
                {
                    break;
                }
                at += n as u64;
            }
        }
    }
    fn page(&self, page: u64, prot: Prot) -> Page {
        let shared = self
            .shared_at(page)
            .map(|mapping| (&mapping.pages, mapping.shift));
        let cache = || {
            self.backing_at(page)
                .and_then(|backing| Some((backing.cache.as_ref()?, backing.shift)))
        };
        let frame = shared.or_else(cache).map(|(pages, shift)| {
            pages
                .lock()
                .entry(page.wrapping_add(shift))
                .or_default()
                .clone()
        });
        // A segment's page is read from its file as it is touched.
        let pristine = shared.is_none() && cache().is_none() && self.segment_with_file(page);
        Page {
            prot,
            frame: Mapped::new(frame.unwrap_or_default()),
            file: self
                .mapping_at(page)
                .is_some_and(|m| m.kind == MappingKind::File),
            cow: shared.is_none() && cache().is_some() || pristine,
            cache: shared.is_none() && cache().is_some(),
            pristine,
            // Made now, so no shrink so far can leave it past the end.
            shrinks: self.file_at(page).map_or(0, |(source, _)| source.shrinks()),
            marks: Marks::NONE,
            soft_dirty: self.mapping_at(page).is_some_and(|m| m.soft_dirty),
            young: AtomicBool::new(true),
            lazy: false,
        }
    }
    /// A new entry for `page`, with its file read into it if need be.
    fn fresh(&self, page: u64, prot: Prot) -> Page {
        let new = self.page(page, prot);
        self.fill_from_file(page, &new);
        new
    }
    /// Whether `entry`, a private copy of the file mapping page at `page`,
    /// may be one that a truncation of its file since has left wholly past
    /// the end of the file ([`Self::refresh`]).
    fn may_be_truncated(&self, page: u64, entry: &Page) -> bool {
        entry.file
            && !entry.cache
            && self
                .file_at(page)
                .is_some_and(|(source, _)| source.shrinks() != entry.shrinks)
    }
    /// Brings the entry of the mapped page at `page` up to date before an
    /// access: a page without one gets one, and a private copy of a page
    /// that a truncation of its file has since left wholly past the end of
    /// the file shows the file again, as Linux drops such copies even when
    /// the file grows again. With `write`, a page-cache page of a private
    /// mapping, or a frame `fork` shared, becomes a copy of its own; `false`
    /// when the meter has no room for it.
    fn refresh(&self, entry: &mut Option<Page>, page: u64, prot: Prot, write: bool) -> bool {
        let was = entry.as_ref().is_some_and(|p| self.counts(page, p));
        let done = self.refresh_entry(entry, page, prot, write);
        let is = entry.as_ref().is_some_and(|p| self.counts(page, p));
        self.recount_flag(was, is);
        done
    }
    /// [`Self::refresh`], but for the pages held.
    fn refresh_entry(&self, entry: &mut Option<Page>, page: u64, prot: Prot, write: bool) -> bool {
        match entry {
            None => {
                // A uffd-wp marker's page gets a write-protected entry
                // (`vmf_orig_pte_uffd_wp`).
                let mut new = self.fresh(page, prot);
                new.marks = Marks::when(self.uffd_marked(page), Marks::WP);
                *entry = Some(new);
            }
            Some(p) if self.may_be_truncated(page, p) => {
                let Some((source, offset)) = self.file_at(page) else {
                    return true;
                };
                let count = source.shrinks();
                let past = source
                    .shrunk_since(p.shrinks)
                    .is_some_and(|size| offset >= size.div_ceil(PAGE_SIZE) * PAGE_SIZE);
                if past {
                    let fetched = p.frame.fetched();
                    // The zap leaves a uffd-wp marker for a protected entry
                    // (`zap_install_uffd_wp_if_needed`).
                    let mut new = self.fresh(page, p.prot);
                    new.marks = Marks::when(p.marks.has(Marks::WP), Marks::WP);
                    if p.marks.has(Marks::RWP) {
                        let mut counts = self
                            .rwp_frees
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        counts.remove(&page);
                    }
                    *entry = Some(new);
                    if fetched {
                        // The page shows other bytes than the instructions
                        // decoded from it.
                        self.code.generation.fetch_add(1, Ordering::Release);
                    }
                } else {
                    p.shrinks = count;
                }
            }
            Some(_) => {}
        }
        let Some(p) = entry.as_mut() else {
            return true;
        };
        // A copy of a page-cache page records the shrinks counted before it
        // copies: a truncation counts a shrink only once the bytes past the
        // new end read as zeros, so a copy that took the bytes from before
        // it records an older count, and goes if the page is past the end.
        let shrinks = (write && p.cow && p.cache)
            .then(|| self.file_at(page).map_or(0, |(source, _)| source.shrinks()));
        // A forked frame that no other space holds any more is this one's
        // own: the space holds its lock, so no other can take it meanwhile.
        // This counts every holder of the cell, not only the entries that map
        // it ([`FrameCell::maps`]): a `TlbFrame::Empty` of the other space
        // holds the cell too, and a write into it would show there, so the
        // copy is made unless this entry is the cell's only holder.
        if write && p.cow && (p.cache || Arc::strong_count(&p.frame) > 1) {
            let Some(frame) = copied(&p.frame, self.meter.as_ref()) else {
                self.out_of_memory.store(true, Ordering::SeqCst);
                return false;
            };
            p.frame = Mapped::new(frame);
        }
        if write && p.cow {
            p.cow = false;
            p.pristine = false;
            if p.cache {
                p.cache = false;
                p.shrinks = shrinks.unwrap_or_default();
            }
        }
        true
    }
    /// The file and the offset in it of the file mapping page at `page`.
    fn file_at(&self, page: u64) -> Option<(&Arc<dyn PageSource>, u64)> {
        match self.shared_at(page) {
            Some(shared) => shared
                .pages
                .source
                .as_ref()
                .map(|source| (source, page.wrapping_add(shared.shift))),
            None => self
                .backing_at(page)
                .map(|backing| (&backing.source, page.wrapping_add(backing.shift))),
        }
    }
    /// What `mincore` says of the page at `page`: `None` if it is not mapped,
    /// or whether it is in memory. A private page is once something touched
    /// it, shared anonymous memory once anything of it was, and a file's page
    /// when it is within the file, as what a guest reads or writes stays in
    /// Linux's page cache.
    fn resident(&self, page: u64) -> Option<bool> {
        self.mapping_at(page)?;
        if let Some((source, offset)) = self.file_at(page) {
            return Some(source.size().is_none_or(|size| offset < size));
        }
        if self.past_memory_end(page) {
            return Some(false);
        }
        if lookup(&self.read_directory(), page).is_some() {
            return Some(true);
        }
        Some(
            self.shared_at(page)
                .is_some_and(|shared| shared.pages.contains(page.wrapping_add(shared.shift))),
        )
    }
    /// What the pages of `[start, end)` hold ([`Usage`]), as Linux's
    /// `smaps_pte_entry` finds them. A page of private memory that has a
    /// frame of its own is anonymous, and dirty, as Linux's is once written;
    /// a page of a segment is its file's until it is written ([`Page::cache`],
    /// or [`Page::pristine`] without a page cache). The page cache's pages are dirty when a store
    /// changed them since they were written back, by any mapping, and a shmem
    /// file's for good ([`PageSource::stays_dirty`]). A page that more than one
    /// entry maps ([`FrameCell::maps`]) is shared, and counts in `pss` for
    /// its share, as `smaps_account` takes the precise map count; a page of
    /// memory the whole machine shares ([`PageSource::shared_by_machine`])
    /// is shared, with no share.
    fn usage(&self, start: u64, end: u64) -> Usage {
        let mut usage = Usage::default();
        if end <= start {
            return usage;
        }
        let directory = self.read_directory();
        let (first, last) = (
            start / PAGE_SIZE / ENTRIES_PER_TABLE,
            (end - 1) / PAGE_SIZE / ENTRIES_PER_TABLE,
        );
        for (&dir, table) in directory.range(first..=last) {
            for (slot, entry) in table.pages.iter().enumerate() {
                let page = (dir * ENTRIES_PER_TABLE + slot as u64) * PAGE_SIZE;
                let Some(entry) = entry.as_ref().filter(|_| page >= start && page < end) else {
                    continue;
                };
                let shared = self.shared_at(page).is_some();
                let bytes = entry.frame.get();
                // Only read, private memory shows the zero page.
                if bytes.is_none() && !entry.file && !shared {
                    continue;
                }
                let written = self.mapping_at(page).is_some_and(|m| m.anon_vma.is_some());
                let anonymous =
                    !shared && !entry.cache && !entry.pristine && (!entry.file || written);
                let dirty = if anonymous {
                    !entry.lazy
                } else {
                    (shared || entry.cache)
                        && (bytes.is_some_and(|b| b.dirty.load(Ordering::Acquire))
                            || self
                                .file_at(page)
                                .is_some_and(|(source, offset)| source.stays_dirty(offset)))
                };
                usage.lazyfree += u64::from(anonymous && entry.lazy);
                usage.resident += 1;
                usage.referenced += u64::from(entry.young.load(Ordering::Relaxed));
                usage.anonymous += u64::from(anonymous);
                let maps = u64::from(entry.frame.maps().max(1));
                usage.mapcount_max = usage.mapcount_max.max(maps);
                // A page a write copied is the process's own.
                let machine = !shared
                    && !anonymous
                    && self
                        .backing_at(page)
                        .is_some_and(|backing| backing.source.shared_by_machine());
                let pss = if machine {
                    0
                } else {
                    (PAGE_SIZE << Usage::PSS_SHIFT) / maps
                };
                usage.pss += pss;
                if dirty {
                    usage.pss_dirty += pss;
                }
                let swap_backed = match self.shared_at(page) {
                    Some(shared) => shared.pages.source.as_ref().is_none_or(|s| s.shmem_file()),
                    None => self
                        .backing_at(page)
                        .is_some_and(|backing| backing.source.shmem_file()),
                };
                if anonymous {
                    usage.pss_anon += pss;
                } else if swap_backed {
                    usage.shmem += 1;
                    usage.pss_shmem += pss;
                } else {
                    usage.pss_file += pss;
                }
                match (maps >= 2 || machine, dirty) {
                    (true, false) => usage.shared_clean += 1,
                    (true, true) => usage.shared_dirty += 1,
                    (false, false) => usage.private_clean += 1,
                    (false, true) => usage.private_dirty += 1,
                }
            }
        }
        usage
    }
    /// What the page table holds for the page at `page` ([`PageState`]):
    /// `None` if it is not mapped. Any access gives a page its entry; a
    /// private anonymous one without contents was only read.
    fn page_state(&self, page: u64) -> Option<PageState> {
        self.mapping_at(page)?;
        let directory = self.read_directory();
        let Some(entry) = lookup(&directory, page) else {
            return Some(PageState::Absent);
        };
        if entry.frame.get().is_none() && !entry.file && self.shared_at(page).is_none() {
            return Some(PageState::Zero);
        }
        Some(PageState::Present)
    }
    /// The `/proc/<pid>/pagemap` entries of the `count` pages from `start`
    /// ([`pagemap`]), as Linux's `pagemap_pte_hole` and
    /// `pte_to_pagemap_entry` make them, without the frame number (bits 0 to
    /// 54), which only a reader with `CAP_SYS_ADMIN` sees.
    ///
    /// A page outside every mapping is 0. One in a mapping is soft-dirty
    /// when its mapping has `VM_SOFTDIRTY` or its entry `_PAGE_SOFT_DIRTY`
    /// ([`Mapping::soft_dirty`]); a guard region's page is also a swap entry with the
    /// guard bit, as is a poisoned page without it and one with a uffd-wp
    /// marker with the `userfaultfd` bit, and one any access gave an entry
    /// is present. The zero page
    /// that a read of private anonymous memory shows is only that. Any other
    /// is a file's or shared memory's, unless it is anonymous as `usage`
    /// counts it, and mapped exclusively when no other entry, here or in
    /// another space, shows its frame ([`FrameCell::maps`]), as Linux's
    /// `__folio_page_mapped_exclusively` takes a precise map count of 1.
    fn pagemap(&self, start: u64, count: u64) -> Vec<u64> {
        let directory = self.read_directory();
        (0..count)
            .map(|i| self.pagemap_entry(&directory, start + i * PAGE_SIZE).0)
            .collect()
    }
    /// The [`Self::pagemap`] entry of the page at `page`, and whether it
    /// shows the zero page.
    fn pagemap_entry(&self, directory: &Directory, page: u64) -> (u64, bool) {
        let Some(mapping) = self.mapping_at(page) else {
            return (0, false);
        };
        let mut entry = if mapping.soft_dirty {
            pagemap::SOFT_DIRTY
        } else {
            0
        };
        if self.guarded(page) {
            return (entry | pagemap::SWAP | pagemap::GUARD_REGION, false);
        }
        let Some(pte) = lookup(directory, page) else {
            // A poison or a uffd-wp marker is a swap entry too.
            if self.uffd_markers.contains(page) {
                return (entry | pagemap::SWAP | pagemap::UFFD_WP, false);
            }
            if self.poisoned(page) {
                return (entry | pagemap::SWAP, false);
            }
            return (entry, false);
        };
        entry |= pagemap::PRESENT;
        if pte.soft_dirty {
            entry |= pagemap::SOFT_DIRTY;
        }
        if pte.marks.has(Marks::WP) || (pte.marks.has(Marks::RWP) && !self.rwp_gone(page, pte)) {
            entry |= pagemap::UFFD_WP;
        }
        let shared = self.shared_at(page).is_some();
        if pte.frame.get().is_none() && !pte.file && !shared {
            return (entry, true);
        }
        if shared || pte.cache || pte.pristine || (pte.file && mapping.anon_vma.is_none()) {
            entry |= pagemap::FILE;
        }
        // A page the whole machine shares, as `smaps` counts it ([`Self::usage`]),
        // is not the process's alone; one a write copied is.
        let anonymous =
            !shared && !pte.cache && !pte.pristine && (!pte.file || mapping.anon_vma.is_some());
        let machine = !shared
            && !anonymous
            && self
                .backing_at(page)
                .is_some_and(|backing| backing.source.shared_by_machine());
        if pte.frame.maps() == 1 && !machine {
            entry |= pagemap::EXCLUSIVE;
        }
        (entry, false)
    }
    /// The categories of the page at `page`, as Linux master's
    /// `pagemap_page_category` gives them, its VMA's aside: in a VMA
    /// registered for write protection (`wp`) an empty entry is written, and
    /// so are a present page and a marker unless write-protected (only there
    /// since Linux's 338964881982; in any VMA before); in one registered for
    /// read-write protection (`rwp`), a present page and a marker are
    /// accessed unless protected, and an empty entry is neither; a present
    /// page is a file's as [`Self::pagemap`] says, and a guard marker is a
    /// guard's.
    fn scan_category(&self, directory: &Directory, page: u64, wp: bool, rwp: bool) -> u64 {
        let written = if wp { scan::WRITTEN } else { 0 };
        let (entry, zero) = self.pagemap_entry(directory, page);
        let mut categories = 0;
        if entry & (pagemap::PRESENT | pagemap::SWAP) == 0 {
            return written;
        }
        if entry & pagemap::UFFD_WP == 0 {
            categories |= written;
            if rwp {
                categories |= scan::ACCESSED;
            }
        }
        if entry & pagemap::SOFT_DIRTY != 0 {
            categories |= scan::SOFT_DIRTY;
        }
        if entry & pagemap::PRESENT != 0 {
            categories |= scan::PRESENT;
            if entry & pagemap::FILE != 0 {
                categories |= scan::FILE;
            }
            if zero {
                categories |= scan::PFNZERO;
            }
        } else {
            categories |= scan::SWAPPED;
            if entry & pagemap::GUARD_REGION != 0 {
                categories |= scan::GUARD;
            }
        }
        categories
    }
    /// Whether the 2 MiB block of `page` would have a page table in Linux:
    /// one of its pages has an entry or a marker.
    fn scan_has_table(&self, directory: &Directory, page: u64) -> bool {
        let block = page / BLOCK_SIZE;
        let (start, end) = (block * BLOCK_SIZE, (block + 1) * BLOCK_SIZE);
        directory.contains_key(&block)
            || self.uffd_markers.overlaps(start, end)
            || self.guards.overlaps(start, end)
            || self.poisons.overlaps(start, end)
    }
    /// One walk of `PAGEMAP_SCAN` from `start` to [`Scan::end`], as Linux
    /// master's `walk_page_range` with `pagemap_scan_ops` makes it: the
    /// regions it reports, at most `capacity` of them (`None`: no buffer),
    /// and the ranges whose pages it write-protects, which
    /// [`MemoryView::pagemap_scan`] then protects.
    ///
    /// VMA by VMA (`pagemap_scan_test_walk`), one that may not be
    /// write-protected stops it with [`Scan::check_wp_async`] and is
    /// passed over with [`Scan::write_protect`]; one that does not match
    /// [`Scan::matches_vma`] is passed over. Then each page of it that
    /// [`Scan::matches`] with its VMA's categories is reported, and, with
    /// [`Scan::write_protect`], protected if written. A 2 MiB block with
    /// no entry and no marker is Linux's hole with no page table
    /// (`pagemap_scan_pte_hole`), which is empty, so written in a VMA
    /// registered for write protection. Without a buffer,
    /// [`Scan::write_protect`] protects every page not yet protected in a
    /// block that has a page table, matching or not, as the fast path of
    /// `pagemap_scan_pmd_entry` does.
    pub fn pagemap_scan(
        &self,
        start: u64,
        scan: &mut Scan,
        capacity: Option<usize>,
    ) -> (ScanWalk, Vec<(u64, u64)>) {
        let mut output = ScanOutput {
            regions: vec![[0; 3]],
            capacity,
        };
        let mut protect: Vec<(u64, u64)> = Vec::new();
        let directory = self.read_directory();
        let mut stop = None;
        'walk: for m in self.mappings_in(start, scan.end) {
            let (from, to) = (m.start.0.max(start), m.end().min(scan.end));
            let modes = m.userfault.map_or(0, |u| u.modes);
            let wp = modes & Userfault::WP != 0;
            let rwp = modes & Userfault::RWP != 0;
            // `userfaultfd_wp_async` and `userfaultfd_wp_use_markers`.
            let allowed = self.wp_async(from)
                && (!self.anonymous_at(from) || modes & Userfault::WP_UNPOPULATED != 0);
            if !allowed {
                if scan.check_wp_async {
                    stop = Some(ScanStop::Refused);
                    break;
                }
                if scan.write_protect {
                    continue;
                }
            }
            let mut vma = 0;
            if allowed {
                vma |= scan::WPALLOWED;
            }
            if m.soft_dirty {
                vma |= scan::SOFT_DIRTY;
            }
            if !scan.matches_vma(vma) {
                continue;
            }
            let mut block = from;
            while block < to {
                let block_end = ((block / BLOCK_SIZE + 1) * BLOCK_SIZE).min(to);
                if !self.scan_has_table(&directory, block) {
                    // `pagemap_scan_pte_hole`: in a VMA registered for
                    // write protection, written.
                    let categories = vma | if wp { scan::WRITTEN } else { 0 };
                    if scan.matches(categories) {
                        let mut end = block_end;
                        let result = output.output(scan, categories, block, &mut end);
                        if end != block && scan.write_protect {
                            add_range(&mut protect, block, end);
                        }
                        if result.is_err() {
                            stop = result.err();
                            break 'walk;
                        }
                    }
                    block = block_end;
                    continue;
                }
                let mut page = block;
                while page < block_end {
                    let next_page = page + PAGE_SIZE;
                    if scan.write_protect && capacity.is_none() {
                        // The fast path: every page not yet protected.
                        if self.pagemap_entry(&directory, page).0 & pagemap::UFFD_WP == 0 {
                            add_range(&mut protect, page, next_page);
                        }
                        page = next_page;
                        continue;
                    }
                    let categories = vma | self.scan_category(&directory, page, wp, rwp);
                    if scan.matches(categories) {
                        let mut next = next_page;
                        let result = output.output(scan, categories, page, &mut next);
                        if next == page {
                            stop = result.err();
                            break 'walk;
                        }
                        if scan.write_protect && categories & scan::WRITTEN != 0 {
                            add_range(&mut protect, page, next_page);
                        }
                    }
                    page = next_page;
                }
                block = block_end;
            }
        }
        let mut regions = output.regions;
        if regions.last().is_some_and(|r| r[0] == r[1]) {
            regions.pop();
        }
        (ScanWalk { regions, stop }, protect)
    }
    /// Whether the file mapping page at `page` lies wholly past the end of
    /// its file, or one of shared memory past the end it was given.
    fn past_file_end(&self, page: u64) -> bool {
        self.file_at(page).is_some_and(|(source, offset)| {
            source
                .size()
                .is_some_and(|size| offset >= size.div_ceil(PAGE_SIZE) * PAGE_SIZE)
        }) || self.past_memory_end(page)
    }
    /// The end the shared memory at `page` was given
    /// ([`SharedPages::end_at`]), and the page's offset in it.
    fn memory_end(&self, page: u64) -> Option<(&MemoryEnd, u64)> {
        if !ENDED.load(Ordering::SeqCst) {
            return None;
        }
        let shared = self.shared_at(page)?;
        let end = shared.pages.end.get()?;
        Some((end, page.wrapping_add(shared.shift)))
    }
    /// Whether the page of shared memory at `page` lies wholly past the end
    /// it was given.
    fn past_memory_end(&self, page: u64) -> bool {
        self.memory_end(page).is_some_and(|(end, offset)| {
            offset >= end.size_for(&self.this).div_ceil(PAGE_SIZE) * PAGE_SIZE
        })
    }
    /// Reads its file into the new file mapping page `entry` at `page`, which
    /// has no contents yet: one past the end of the file when the mapping
    /// was made, one `mremap` added, or one `MADV_DONTNEED` dropped, a
    /// loaded program's segment's too. What lies past the end stays zero.
    fn fill_from_file(&self, page: u64, entry: &Page) {
        if !self.try_fill_from_file(page, entry) {
            self.out_of_memory.store(true, Ordering::SeqCst);
        }
    }
    /// [`Self::fill_from_file`], but `false` when the meter has no room for
    /// the bytes, which are then not read.
    fn try_fill_from_file(&self, page: u64, entry: &Page) -> bool {
        if !(entry.file || self.segment_with_file(page)) || entry.frame.get().is_some() {
            return true;
        }
        let Some((source, offset)) = self.file_at(page) else {
            return true;
        };
        let mut buf = vec![0; PAGE_BYTES];
        let Ok(n @ 1..) = source.read_at(offset, &mut buf) else {
            return true;
        };
        let bytes = FrameBytes::new(self.meter.as_ref(), || {
            page_words(&buf[..n.min(PAGE_BYTES)])
        });
        match bytes {
            // A racing fill of a shared frame may set it first.
            Some(bytes) => {
                let _ = entry.frame.set(bytes);
                true
            }
            None => false,
        }
    }
    /// After a read fault on `page`, which had no entry (an access's, or a
    /// read through `get_user_pages`: a core dump's, `ptrace`'s), gives
    /// entries to the pages around it that its file's page cache holds, as
    /// Linux's
    /// `do_fault_around` maps them with `filemap_map_pages`: up to
    /// [`FAULT_AROUND_PAGES`] pages from `page`'s aligned block, or from the
    /// VMA's start if that is later, within the VMA and the page table. A
    /// page is left out that has an entry or a marker (a uffd-wp marker, a
    /// guard region, poison: `filemap_map_pages` maps only a `pte_none`
    /// entry), lies past the end of the file, or is one that the file does
    /// not hold, as a hole of a memfd; and so is a page the meter has no
    /// room for, as nothing faults for it. Nothing is mapped around in a
    /// VMA that `userfaultfd` watches for writes, accesses or minor faults
    /// (`uffd_disable_fault_around`), nor in one whose memory has no
    /// `map_pages`: anonymous private memory, System V shared memory
    /// ([`PageSource::merges`], as `shm_vm_ops` has neither `map_pages` nor
    /// merging), secret memory and the vDSO's special mappings
    /// ([`Self::private_special`]). A loaded program's segment is mapped
    /// around as a file's private mapping is. Like `mincore` here, every page of
    /// a file within its size is taken to be in the page cache.
    fn fault_around(&self, directory: &mut Directory, page: u64) {
        let watched = Userfault::PROTECTS | Userfault::MINOR;
        if self
            .mapping_at(page)
            .is_none_or(|m| m.userfault.is_some_and(|u| u.modes & watched != 0))
        {
            return;
        }
        let Some((start, end)) = self.region_at(page) else {
            return;
        };
        let index = page / PAGE_SIZE % ENTRIES_PER_TABLE;
        let table = page - index * PAGE_SIZE;
        let into_vma = (page - start) / PAGE_SIZE;
        let from = (index & !(FAULT_AROUND_PAGES - 1)).max(index - index.min(into_vma));
        let to = (from + FAULT_AROUND_PAGES)
            .min(ENTRIES_PER_TABLE)
            .min(index + (end - page) / PAGE_SIZE);
        for around in (from..to).map(|i| table + i * PAGE_SIZE) {
            if around == page || !self.in_page_cache(around) {
                continue;
            }
            let Some(prot) = self.mapping_at(around).map(|m| m.prot) else {
                continue;
            };
            let (dir, slot) = page_index(around);
            let table = directory.entry(dir).or_insert_with(PageTable::new);
            let Some(entry) = table.pages.get_mut(slot).filter(|entry| entry.is_none()) else {
                continue;
            };
            // A page of the file whose bytes could not be read is not up
            // to date in the cache, which `filemap_map_pages` leaves out.
            let new = self.page(around, prot);
            if !self.try_fill_from_file(around, &new)
                || (new.file || self.segment_with_file(around)) && new.frame.get().is_none()
            {
                continue;
            }
            self.recount(around, None, Some(&new));
            *entry = Some(new);
        }
    }
    /// After a fault on `page`, which had no entry, gives one to the next
    /// page of the same VMA too where its memory brings it in
    /// ([`PageSource::brings_next`]) and it has none, as Linux's
    /// `vvar_fault` maps the machine's time data with a time namespace's
    /// page.
    fn bring_next(&self, directory: &mut Directory, page: u64) {
        if !self
            .backing_at(page)
            .is_some_and(|backing| backing.source.brings_next())
        {
            return;
        }
        let next = page + PAGE_SIZE;
        let Some(prot) = self
            .mapping_at(next)
            .filter(|m| m.start.0 <= page)
            .map(|m| m.prot)
        else {
            return;
        };
        let (dir, slot) = page_index(next);
        let table = directory.entry(dir).or_insert_with(PageTable::new);
        let Some(entry) = table.pages.get_mut(slot).filter(|entry| entry.is_none()) else {
            return;
        };
        let new = self.page(next, prot);
        if !self.try_fill_from_file(next, &new) {
            return;
        }
        self.recount(next, None, Some(&new));
        *entry = Some(new);
    }
    /// Whether `page` lies in a loaded program's segment that keeps its file
    /// to read its pages from ([`Self::back_with_file`]), as they are first
    /// touched or once `MADV_DONTNEED` dropped them.
    fn segment_with_file(&self, page: u64) -> bool {
        self.mapping_at(page)
            .is_some_and(|m| m.kind == MappingKind::ElfSegment)
            && self.backing_at(page).is_some()
    }
    /// Whether the page cache of the memory mapped at `page` holds that
    /// page, for [`Self::fault_around`]; `false` for memory that has no
    /// `map_pages`, and for a page with a marker.
    fn in_page_cache(&self, page: u64) -> bool {
        if self.uffd_marked(page) || self.guarded(page) || self.poisoned(page) {
            return false;
        }
        let shared = self.shared_at(page);
        match self.file_at(page) {
            Some((source, offset)) => {
                (shared.is_some()
                    || self.segment_with_file(page)
                    || self
                        .mapping_at(page)
                        .is_some_and(|m| m.kind == MappingKind::File))
                    && !source.secret()
                    && source.merges()
                    && self.private_special(page).is_none()
                    && source.size().is_none_or(|size| offset < size)
                    && source.holds(offset)
            }
            // Shared memory of no file is shmem's, whose page cache holds
            // the pages any of its mappings touched.
            None => shared.is_some_and(|shared| {
                shared.pages.source.is_none() && shared.pages.has(page.wrapping_add(shared.shift))
            }),
        }
    }
    /// The space for a child `fork` makes: it shares every frame, a private
    /// one until either space writes it, as Linux shares the pages. A pinned
    /// private page is copied for the child at once, and with no room under
    /// the meter for that copy the fork fails (`ENOMEM`, as
    /// `copy_present_page`), leaving the pinned page the parent's own.
    fn fork(&mut self) -> Result<Self, Errno> {
        let mut copy = Self::new();
        copy.meter = self.meter.clone();
        copy.min_addr = Arc::clone(&self.min_addr);
        copy.max_map_count = Arc::clone(&self.max_map_count);
        copy.mappings = self.mappings.clone();
        // Each Linux VMA is copied as it is: what the child's lost locks and
        // registrations make alike stays apart.
        let mut below: Option<&Mapping> = None;
        for m in self.mappings.values() {
            if below.is_some_and(|b| b.end() == m.start.0 && !self.mergeable(b, m))
                && let Some(child) = copy.mappings.get_mut(&m.start.0)
            {
                child.kept_apart = true;
            }
            below = Some(m);
        }
        copy.anon_names = self.anon_names.clone();
        copy.dump_filter = self.dump_filter;
        copy.thp_disable = self.thp_disable;
        copy.merge_any = self.merge_any;
        copy.shared = self.shared.clone();
        copy.backing = self.backing.clone();
        // Linux's `VM_COPY_ON_FORK` has `VM_MAYBE_GUARD`: the child gets the
        // guard markers with the page tables.
        copy.guards = self.guards.clone();
        // The poison markers of private memory, which a fill gave an
        // `anon_vma`, are copied with its page tables (`vma_needs_copy`);
        // shared memory's are copied only with `VM_MAYBE_GUARD`.
        copy.poisons = self.poisons.clone();
        // A mapping whose `userfaultfd` the child keeps for write protection
        // has its page tables copied (`VM_UFFD_WP` in `VM_COPY_ON_FORK`),
        // with their uffd-wp bits and markers (`copy_pte_marker`); not one
        // that `MADV_DONTFORK` or `MADV_WIPEONFORK` leaves the child empty.
        let kept_protection: BTreeMap<u64, u64> = self
            .mappings
            .values()
            .filter(|m| m.keeps_protection_on_fork())
            .map(|m| (m.start.0, m.end()))
            .collect();
        for (&start, &end) in &kept_protection {
            for (from, to) in self.uffd_markers.within(start, end) {
                copy.uffd_markers.add(from, to);
            }
        }
        // So are the counts of the pages it protects from any access.
        let counts = self
            .rwp_frees
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        let kept_counts = kept_protection
            .iter()
            .flat_map(|(&start, &end)| counts.range(start..end))
            .map(|(&page, &count)| (page, count))
            .collect();
        copy.rwp_frees = Mutex::new(kept_counts);
        for m in self.mappings.values() {
            if self.shared_at(m.start.0).is_some()
                && !m.maybe_guard
                && !m.keeps_protection_on_fork()
            {
                copy.poisons.clear(m.start.0, m.end());
            }
        }
        copy.initial_break = self.initial_break;
        copy.current_break = self.current_break;
        copy.mmap_top = self.mmap_top;
        copy.bottom_up = self.bottom_up;
        // The child's vDSO is where the parent's is (`dup_mm` copies
        // `mm->context` and `mm->futex`).
        copy.vdso = self.vdso;
        let mut directory = BTreeMap::new();
        let shared = &self.shared;
        let left_out = |mappings: &BTreeMap<u64, Mapping>, page: u64| {
            mappings
                .range(..=page)
                .next_back()
                .is_some_and(|(_, m)| page < m.end() && (m.dont_fork || m.wipe_on_fork))
        };
        let own = self
            .directory
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        for (&index, table) in own.iter_mut() {
            let mut cloned = PageTable::new();
            for (slot, page) in table.pages.iter_mut().enumerate() {
                if let Some(page) = page {
                    let address = (index * ENTRIES_PER_TABLE + slot as u64) * PAGE_SIZE;
                    // Not copied at all (`dup_mmap`), so that it neither
                    // needs room nor becomes copy-on-write.
                    if left_out(&self.mappings, address) {
                        continue;
                    }
                    let is_shared = shared
                        .range(..=address)
                        .next_back()
                        .is_some_and(|(_, mapping)| address < mapping.end);
                    // Shared memory and a page-cache page stay as they are. A
                    // private page with contents is copied by the first write
                    // in either space; one without contents gets a frame of
                    // its own in the child, so that neither space's first
                    // write fills the other's.
                    // Its entry is write-protected, or protected from any
                    // access, only if the child's mapping stays registered
                    // for it (`__copy_present_ptes`).
                    let mut child = page.share();
                    let kept = kept_protection
                        .range(..=address)
                        .next_back()
                        .is_some_and(|(_, &end)| address < end);
                    if !kept {
                        child.marks.remove(Marks::WP);
                        child.marks.remove(Marks::RWP);
                    }
                    // A pinned page stays the parent's own, and the child gets
                    // a copy now (`page_needs_cow_for_dma`).
                    let pinned =
                        !is_shared && !page.cache && page.frame.pins.load(Ordering::Relaxed) != 0;
                    if pinned {
                        let Some(frame) = copied(&page.frame, self.meter.as_ref()) else {
                            // `dup_mmap` closes the VMAs it opened, up to the
                            // one it could not copy, as the child's space does
                            // when it goes.
                            copy.shared.retain(|&start, _| {
                                start <= address && !left_out(&self.mappings, start)
                            });
                            for shared in copy.shared.values() {
                                tell(shared, true);
                            }
                            return Err(Errno::ENOMEM);
                        };
                        child.frame = Mapped::new(frame);
                        child.cow = false;
                        child.pristine = false;
                        // A new entry (`copy_present_page`).
                        child.touch();
                    } else if !is_shared && !page.cache {
                        if page.frame.get().is_some() {
                            page.cow = true;
                            child.cow = true;
                        } else {
                            // Keeping the mark, as a copy does
                            // ([`FrameCell::successor`]).
                            child.frame = Mapped::new(Arc::new(page.frame.successor()));
                        }
                    }
                    cloned.pages[slot] = Some(child);
                }
            }
            directory.insert(index, cloned);
        }
        *copy
            .directory
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner) = directory;
        copy.drop_refaultable_pages();
        copy.fork_anon_vmas();
        copy.resident = AtomicU64::new(copy.resident_walk());
        // A child's VMAs are not locked (`dup_mmap` clears `VMA_LOCKED_MASK`).
        // Nor registered with a `userfaultfd` (`dup_userfaultfd`), unless it
        // took `UFFD_FEATURE_EVENT_FORK`.
        for mapping in copy.mappings.values_mut() {
            mapping.locked = None;
            if !mapping
                .userfault
                .is_some_and(|u| u.modes & Userfault::EVENT_FORK != 0)
            {
                mapping.userfault = None;
            }
        }
        // MADV_DONTFORK leaves the child a hole; MADV_WIPEONFORK leaves it
        // the mapping with no page and no `anon_vma`, as Linux's `dup_mmap`
        // neither copies the one nor the other's page tables.
        let advised: Vec<Mapping> = copy
            .mappings
            .values()
            .filter(|m| m.dont_fork || m.wipe_on_fork)
            .copied()
            .collect();
        for m in advised {
            if m.dont_fork {
                // `dup_mmap` skips it: the child's VMA never opened, so it
                // does not close either.
                untold(|| copy.remove(m.start.0, m.end()));
            } else {
                copy.clear_populated(m.start.0, m.end());
                copy.clear_guards(m.start.0, m.end());
                copy.poisons.clear(m.start.0, m.end());
                copy.code_changed(m.start.0, m.end());
                if let Some(child) = copy.mappings.get_mut(&m.start.0) {
                    child.anon_vma = None;
                }
            }
        }
        // Each VMA the child gets is opened by the parent (`dup_mmap`), as
        // the thread that forks.
        for shared in copy.shared.values() {
            tell(shared, true);
        }
        // The child's peaks are what it holds and maps (`dup_mm`).
        copy.peak_resident = copy.resident_pages();
        copy.peak_size = copy.size_pages();
        Ok(copy)
    }

    fn bump_code_generation(&mut self) {
        self.code.generation.fetch_add(1, Ordering::Release);
    }

    /// Moves the code generation on for a change of what `[start, end)`
    /// shows, if code may run from a page of it ([`Self::executable`]).
    /// Nothing decoded came from any other page: one is fetched from only
    /// while it may run, and losing that moves the generation on. Programs
    /// map, unmap and protect data all the time, and after each move every
    /// thread decodes its code again.
    ///
    /// Five places change a range from which nothing can have been decoded
    /// yet, so no guest shows a difference without them. They move the
    /// generation all the same, as the rule is then one for every change:
    /// - a forked child's areas advised `MADV_WIPEONFORK` and the entries
    ///   [`Self::drop_refaultable_pages`] drops: a child has a generation of
    ///   its own, and its thread starts with nothing decoded;
    /// - [`Self::grow_down`] and `mremap` growing in place: nothing was
    ///   mapped in what they add, and a mapping unmapped there moved the
    ///   generation when it went;
    /// - [`Self::share_pages`]: it fills a mapping that [`Self::map`] just
    ///   made, which moved the generation. Only another thread that ran the
    ///   new mapping between the two calls would have decoded its zeros.
    fn code_changed(&mut self, start: u64, end: u64) {
        if self.executable(start, end) {
            self.bump_code_generation();
        }
    }

    /// Gives each Linux VMA of a forked child that has an `anon_vma` one of
    /// its own (`anon_vma_fork`), which the VMAs that shared one in the
    /// parent do not share.
    fn fork_anon_vmas(&mut self) {
        let mut at = self.mappings.keys().next().copied();
        while let Some(start) = at {
            let Some((first, last)) = self.region_at(start) else {
                break;
            };
            let mut own = None;
            for (_, m) in self.mappings.range_mut(first..last) {
                if m.anon_vma.is_some() {
                    m.anon_vma = Some(*own.get_or_insert_with(|| AnonVma::fresh(true)));
                }
            }
            at = self.mappings.range(last..).next().map(|(&s, _)| s);
        }
    }

    /// Drops the page entries of a forked child that Linux's `fork` does not
    /// copy (`vma_needs_copy`): those of a VMA with no `anon_vma`
    /// ([`Mapping::anon_vma`]), no guards (`VM_MAYBE_GUARD`), no
    /// registration for protection the child keeps (`VM_UFFD_WP`,
    /// `VM_UFFD_RWP`) and none of `VM_PFNMAP` and `VM_MIXEDMAP` (as
    /// `[vvar]`'s), which a fault fills again. Such an entry is one of
    /// shared memory, a page of a page cache (a file mapping's or an ELF
    /// segment's, [`Self::back_with_cache`]), which the child's fault maps
    /// again from the cache, or one with no contents of private anonymous
    /// memory. An entry with contents of its own stays.
    fn drop_refaultable_pages(&mut self) {
        let mut regions = Vec::new();
        let mut at = self.mappings.keys().next().copied();
        while let Some(start) = at {
            let Some((first, last)) = self.region_at(start) else {
                break;
            };
            let copies = self.mappings.range(first..last).any(|(_, m)| {
                m.anon_vma.is_some() || m.maybe_guard || m.keeps_protection_on_fork()
            }) || self.backing_at(first).is_some_and(|backing| {
                backing.source.vma_flags(0) & (vm::PFNMAP | vm::MIXEDMAP) != 0
            });
            if !copies {
                regions.push((first, last, self.shared_at(first).is_some()));
            }
            at = self.mappings.range(last..).next().map(|(&s, _)| s);
        }
        if regions.is_empty() {
            return;
        }
        let code = regions
            .iter()
            .any(|&(first, last, _)| self.executable(first, last));
        for (first, last, shared) in regions {
            self.for_populated(first, last, |entry| {
                let refaults = entry
                    .as_ref()
                    .is_some_and(|p| shared || p.cache || (p.frame.get().is_none() && !p.file));
                if refaults {
                    *entry = None;
                }
            });
        }
        if code {
            self.bump_code_generation();
        }
    }

    /// The mappings in address order.
    pub fn mappings(&self) -> impl Iterator<Item = &Mapping> {
        self.mappings.values()
    }

    /// Sets the top of the region used for mappings without a fixed address.
    pub fn set_mmap_top(&mut self, top: GuestAddr) {
        self.mmap_top = top.page_align_down().0.min(USER_ADDRESS_LIMIT);
    }
    /// Places mappings without a fixed address upward from `base`, as
    /// Linux's legacy layout does, or (`None`) down from the top.
    pub fn set_bottom_up(&mut self, base: Option<GuestAddr>) {
        self.bottom_up = base.map(|base| base.page_align_down().0);
    }
    /// Where mappings without a fixed address start, upward, if they do.
    #[must_use]
    pub fn bottom_up(&self) -> Option<u64> {
        self.bottom_up
    }

    fn read_directory(&self) -> RwLockReadGuard<'_, Directory> {
        self.directory
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The directory, locked for writing: the epoch is moved on first for
    /// the [`ThreadTlb`]s, as the entries they copy may change.
    fn write_directory(&self) -> RwLockWriteGuard<'_, Directory> {
        self.code.bump_epoch();
        self.directory
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// [`Self::write_directory`] to change only the entries of the pages
    /// from `first` to `last` ([`CodeCounters::bump_epoch_changing`]).
    fn write_directory_changing(&self, first: u64, last: u64) -> RwLockWriteGuard<'_, Directory> {
        self.code.bump_epoch_changing(first, last);
        self.directory
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The mapping that contains `addr`.
    fn mapping_at(&self, addr: u64) -> Option<&Mapping> {
        self.mappings
            .range(..=addr)
            .next_back()
            .map(|(_, m)| m)
            .filter(|m| m.end() > addr)
    }

    fn prot_at(&self, directory: &Directory, addr: u64) -> Option<Prot> {
        lookup(directory, addr)
            .map(Page::access)
            .or_else(|| self.mapping_at(addr).map(|m| m.prot))
    }

    /// What [`Self::check`] holds an access to the page at `page` to, whose
    /// entry `p` has marks; `None` for one that faults whatever it may
    /// override.
    #[cold]
    fn marked_prot(&self, page: u64, p: &Page, access: Access) -> Option<Prot> {
        // With `WP_ASYNC`, a write to a write-protected page clears the
        // protection ([`Self::refresh`]), as `do_wp_page` does: the
        // entry's own protection decides. So does one whose mapping is no
        // longer registered for write protection, as `userfaultfd_pte_wp`
        // needs the VMA's `VM_UFFD_WP`, and `do_wp_page` reuses the page.
        let passes = access.is_write()
            && p.marks.has(Marks::WP)
            && (self.wp_async(page) || !self.wp_registered(page));
        // Linux's entry went with the file's page, and the mark with it.
        if passes || self.rwp_gone(page, p) {
            return Some(p.prot);
        }
        // Any access through `get_user_pages` faults on a page
        // `UFFDIO_RWPROTECT` protected too, whatever it may override
        // (`gup_can_follow_protnone`), but in a mapping with no access,
        // where `FOLL_FORCE` passes.
        if matches!(access, Access::Dump | Access::ForceWrite) && self.rwp_waits(page, p) {
            return None;
        }
        Some(p.access())
    }

    /// Checks that `[addr, addr+len)` may be accessed as `access`, else the
    /// fault at its first address that may not. With
    /// `creating`, the caller gives a page without an entry one next, so a
    /// page its memory has to take in is asked for then
    /// ([`PageSource::admit`]); a first look under the read lock, which
    /// gives no entry, does not ask, or a `userfaultfd` registered for
    /// minor faults would find the page it took in and wait for it.
    fn check(
        &self,
        directory: &Directory,
        addr: GuestAddr,
        len: usize,
        access: Access,
        creating: bool,
    ) -> Result<(), Fault> {
        let fault = |at: u64| Fault {
            addr: GuestAddr(at),
            write: access.is_write(),
            fetch: access == Access::Fetch,
            mapped: self.mapping_at(at).is_some(),
            present: lookup(directory, at).is_some()
                && self.prot_at(directory, at) != Some(Prot::NONE),
            bus: false,
            poison: false,
        };
        let wide = u64::try_from(len).map_err(|_| fault(addr.0))?;
        addr.0.checked_add(wide).ok_or_else(|| fault(addr.0))?;
        for (page, offset, _) in chunks(addr, len) {
            let at = page + offset as u64;
            if at >= USER_ADDRESS_LIMIT {
                return Err(fault(at));
            }
            // Linux's `handle_pte_marker` gives `VM_FAULT_SIGSEGV` for a
            // guard marker, which x86 reports as `SEGV_MAPERR` on a page
            // that is not present, and which GUP (a system call's copy, a
            // core dump) takes as `EFAULT`; an access that the mapping does
            // not permit is found first (`access_error`), for which a fetch
            // is a read. The loader and the refill of a discarded file page
            // are not accesses.
            if access != Access::Setup && self.guarded(page) {
                let asks = match access {
                    Access::Fetch => Access::Read,
                    other => other,
                };
                return Err(Fault {
                    mapped: self
                        .mapping_at(page)
                        .is_some_and(|m| !asks.permitted(m.prot)),
                    present: false,
                    ..fault(at)
                });
            }
            let prot = match lookup(directory, page) {
                Some(p) if p.marks == Marks::NONE => Some(p.prot),
                Some(p) => self.marked_prot(page, p, access),
                None => self.mapping_at(page).map(|m| m.prot),
            };
            match prot {
                Some(prot) if access.permitted(prot) => {
                    if access == Access::ForceWrite
                        && !prot.contains(Prot::WRITE)
                        && self.shared_at(page).is_some()
                    {
                        return Err(fault(at));
                    }
                }
                _ => return Err(fault(at)),
            }
            // A poisoned page, past the protection check `access_error`
            // makes first: `handle_pte_marker` gives `VM_FAULT_HWPOISON`,
            // ahead of any `userfaultfd`.
            if access != Access::Setup && self.poisoned(page) {
                return Err(Fault {
                    mapped: true,
                    present: false,
                    bus: true,
                    poison: true,
                    ..fault(at)
                });
            }
            // A page a `userfaultfd` waits for (`handle_userfault`): the
            // kernel takes the fault of an instruction; a system call's
            // copy goes to the thread's resolver first ([`faults::resolve`],
            // with the space unlocked), which waits, and is `EFAULT` only
            // when it does not (`UFFD_USER_MODE_ONLY`, `UFFD_FEATURE_SIGBUS`,
            // a fatal signal). One through `get_user_pages` goes there if it
            // may drop the lock, a population's included, and fails if not
            // (`ptrace`'s, a core dump's).
            if access != Access::Setup && self.userfault_waits(directory, page).is_some() {
                return Err(Fault {
                    mapped: true,
                    present: false,
                    ..fault(at)
                });
            }
            // A loaded program's segment too, whose file may be cut short,
            // as Linux maps it whole from the file (`elf_map`): a page past
            // the end is never filled, so it has no entry.
            let file = lookup(directory, page).map_or_else(
                || {
                    self.mapping_at(page)
                        .is_some_and(|m| m.kind == MappingKind::File)
                        || self.segment_with_file(page)
                },
                |p| p.file,
            );
            if file && self.past_file_end(page) || self.past_memory_end(page) {
                return Err(Fault {
                    bus: true,
                    ..fault(at)
                });
            }
            // A page its memory refuses to take in is a bus error; asked
            // only of a page within its file, so that one past the end is
            // never charged.
            if access != Access::Setup
                && (creating || lookup(directory, page).is_some())
                && let Some((source, offset)) = self.admitting(directory, page)
                && !source.admit(offset, self.huge_fit(page, offset))
            {
                return Err(Fault {
                    bus: true,
                    ..fault(at)
                });
            }
            // A write to a page its memory keeps read-only is a bus error
            // (`vm_ops->pfn_mkwrite`), as to a perf ring buffer's data.
            if access == Access::Write
                && let Some(shared) = self.shared_at(page)
                && shared
                    .pages
                    .source()
                    .is_some_and(|source| !source.writable(page.wrapping_add(shared.shift)))
            {
                return Err(Fault {
                    bus: true,
                    ..fault(at)
                });
            }
            // A write to a page with a uffd-wp marker, which the kernel
            // takes to its `userfaultfd` ([`Self::userfault_for`]); with
            // `WP_ASYNC` the page faults in without the protection. A forced
            // write meets an entry's protection here too, as
            // `can_follow_write_pte` never overrides it.
            let protected = match lookup(directory, page) {
                Some(p) => {
                    access == Access::ForceWrite
                        && p.marks.has(Marks::WP)
                        && self.wp_registered(page)
                }
                None => {
                    matches!(access, Access::Write | Access::ForceWrite) && self.uffd_marked(page)
                }
            };
            if protected && !self.wp_async(page) {
                return Err(Fault {
                    mapped: true,
                    present: false,
                    ..fault(at)
                });
            }
        }
        Ok(())
    }

    /// How the mapping of `page`, at file offset `offset`, would hold a
    /// large folio around it ([`HugeFit`]).
    fn huge_fit(&self, page: u64, offset: u64) -> HugeFit {
        let Some(m) = self.mapping_at(page) else {
            return HugeFit::default();
        };
        let order = (1..=9u8)
            .rev()
            .find(|&order| {
                let size = PAGE_SIZE << order;
                let start = page & !(size - 1);
                offset.wrapping_sub(page).is_multiple_of(size)
                    && start >= m.start.0
                    && start + size <= m.end()
            })
            .unwrap_or(0);
        HugeFit {
            order,
            advised: m.huge_pages,
        }
    }

    /// The memory an access to the page at `page` asks to take the page in
    /// ([`PageSource::admit`]), and the page's offset in it: a shared
    /// mapping's, a private special mapping's ([`Self::special_backing`]),
    /// or the shmem page cache a private mapping shows where it has no copy
    /// of its own, as Linux's `shmem_fault` brings the page into the file
    /// for a private mapping's read and copy-on-write faults too.
    fn admitting(&self, directory: &Directory, page: u64) -> Option<(&Arc<dyn PageSource>, u64)> {
        if let Some(shared) = self.shared_at(page) {
            return shared
                .pages
                .source
                .as_ref()
                .map(|source| (source, page.wrapping_add(shared.shift)));
        }
        if let Some(special) = self.special_backing(page) {
            return Some(special);
        }
        let backing = self.backing_at(page)?;
        (backing.cache.is_some()
            && backing.source.shmem()
            && lookup(directory, page).is_none_or(|p| p.cache))
        .then(|| (&backing.source, page.wrapping_add(backing.shift)))
    }

    /// Remembers the page at `page` in this thread's [`ThreadTlb`] when an
    /// access to it needs only its protection checked, its file if it has
    /// one ([`FileEnd`]), and, for a shared page, the memory whose
    /// bookkeeping a store does ([`AddressSpace::wrote`]): it is populated,
    /// and up to date with its file's shrinks.
    fn remember(&self, directory: &Directory, page: u64) {
        let Some(p) = lookup(directory, page) else {
            return;
        };
        // An access through the copy made below marks nothing.
        p.touch();
        if self.may_be_truncated(page, p) {
            return;
        }
        let shared = self.shared_at(page).map(|mapping| mapping.pages.stores());
        // A page its memory keeps read-only ([`PageSource::writable`]) is
        // remembered for reads alone, so that each write goes to `check`.
        let read_only = self.shared_at(page).is_some_and(|mapping| {
            mapping
                .pages
                .source()
                .is_some_and(|source| !source.writable(page.wrapping_add(mapping.shift)))
        });
        let mut prot = p.cached_access();
        if read_only {
            prot = Prot(prot.0 & !Prot::WRITE.0);
        }
        // A file mapping without a file, or whose file has no end, has no end
        // to check, as in `check`. One whose file does not say where it keeps
        // its size stays out.
        let file = match p.file.then(|| self.file_at(page)).flatten() {
            Some((source, offset)) if source.size().is_some() => {
                let Some(size) = source.file_size() else {
                    return;
                };
                Some(FileEnd {
                    size,
                    offset,
                    shrinks: (!p.cache).then_some(p.shrinks),
                })
            }
            // The end is not checked again: a shortening makes the threads
            // forget the page ([`MemoryEnd`]).
            _ if self.past_memory_end(page) => return,
            _ => None,
        };
        // The lock is held, so the epoch is the one the entry is valid at.
        let epoch = self.code.epoch.load(Ordering::Acquire);
        THREAD_TLB.with(|cell| {
            let Ok(mut thread) = cell.try_borrow_mut() else {
                return;
            };
            if thread.epoch != epoch {
                thread.tlb.flush();
                thread.epoch = epoch;
            }
            thread.tlb.insert(TlbEntry {
                page,
                prot,
                frame: TlbFrame::of(&p.frame),
                fetched: Arc::clone(&p.frame.fetched),
                cow: p.cow,
                file,
                shared,
            });
        });
    }

    /// The page of `[addr, addr+len)` when the access lies inside one page;
    /// `None` for an empty access or one that crosses pages.
    fn single_page(addr: GuestAddr, len: usize) -> Option<u64> {
        let offset = page_offset(addr.0);
        (len > 0 && offset + len <= PAGE_BYTES).then(|| addr.0 - offset as u64)
    }

    /// Copies `[addr, addr+buf.len())` out of its populated pages; a page
    /// without contents reads as zeros.
    fn copy_out(directory: &Directory, addr: GuestAddr, buf: &mut [u8]) {
        for (page, offset, range) in chunks(addr, buf.len()) {
            let dst = &mut buf[range];
            let entry = lookup(directory, page).inspect(|p| p.touch());
            match entry.and_then(|p| p.frame.get()) {
                Some(frame) => frame.read(offset, dst),
                None => dst.fill(0),
            }
        }
    }

    fn read_with(&self, addr: GuestAddr, buf: &mut [u8], access: Access) -> Result<(), Fault> {
        let ready = |directory: &Directory, page: u64| {
            lookup(directory, page).is_some_and(|p| !self.may_be_truncated(page, p))
        };
        {
            let directory = self.read_directory();
            self.check(&directory, addr, buf.len(), access, false)?;
            if chunks(addr, buf.len()).all(|(page, _, _)| ready(&directory, page)) {
                if access == Access::Fetch {
                    self.mark_fetched(&directory, addr, buf.len());
                }
                Self::copy_out(&directory, addr, buf);
                if let Some(page) = Self::single_page(addr, buf.len()) {
                    self.remember(&directory, page);
                }
                return Ok(());
            }
        }
        let mut directory = self.write_directory();
        self.check(&directory, addr, buf.len(), access, true)?;
        // A successful lazy read installs the logical zero-page entry without
        // allocating its byte frame, matching subsequent Linux fault metadata.
        for (page, offset, _) in chunks(addr, buf.len()) {
            if ready(&directory, page) {
                continue;
            }
            if let Some(prot) = self.mapping_at(page).map(|m| m.prot) {
                let (dir, slot) = page_index(page);
                let table = directory.entry(dir).or_insert_with(PageTable::new);
                if let Some(entry) = table.pages.get_mut(slot) {
                    let missing = entry.is_none();
                    if missing && matches!(access, Access::Read | Access::Fetch) {
                        let at = faults::At {
                            addr: page + offset as u64,
                            present: false,
                        };
                        if let Some(fault) = faults::refused(at, false, access == Access::Fetch) {
                            return Err(fault);
                        }
                        faults::count(at, false);
                    } else if missing && access == Access::Dump {
                        faults::count_forced();
                    }
                    self.drop_gone_rwp(entry, page);
                    self.refresh(entry, page, prot, false);
                    // A core dump's or `ptrace`'s read faults in through
                    // `get_user_pages`, whose `handle_mm_fault` maps around
                    // as an access does. A lock's population reads here too,
                    // but every page of its own VMA (`mlock` splits it), so
                    // what this maps it would have anyway; Linux writes a
                    // private writable one (`FOLL_WRITE`, `do_cow_fault`),
                    // which maps nothing around.
                    if missing && matches!(access, Access::Read | Access::Fetch | Access::Dump) {
                        self.fault_around(&mut directory, page);
                    }
                    if missing {
                        self.bring_next(&mut directory, page);
                    }
                }
            }
        }
        // Again, as a truncation may have come between the check and the
        // refresh: a page it left past the end of the file is a bus error.
        self.check(&directory, addr, buf.len(), access, true)?;
        if access == Access::Fetch {
            self.mark_fetched(&directory, addr, buf.len());
        }
        Self::copy_out(&directory, addr, buf);
        if let Some(page) = Self::single_page(addr, buf.len()) {
            self.remember(&directory, page);
        }
        Ok(())
    }

    /// Marks the pages of `[addr, addr+len)` fetched from ([`FrameCell`]),
    /// before a fetch reads them under the locks, so that a later store to
    /// them bumps the code generation.
    ///
    /// The epoch moves on before the first mark: that waits for each store
    /// under way through another thread's [`ThreadTlb`], which may not have
    /// seen the mark, and makes the bytes it stored visible to this fetch
    /// ([`CodeCounters::bump_epoch_keeping_own`]). Every later store of
    /// another thread either takes the locks or goes through an entry
    /// remembered under them after the mark was set, and so sees it; this
    /// thread's own TLB keeps its entries, and its stores come after the
    /// mark in its own order. A fetch without the locks uses a page only
    /// once it is marked, and its `Acquire` load of the mark makes the bytes
    /// of every store that missed the mark visible to it as well. Either the
    /// store sees the mark, and bumps the generation after its bytes, or the
    /// fetch sees the bytes.
    fn mark_fetched(&self, directory: &Directory, addr: GuestAddr, len: usize) {
        let mut waited = false;
        for (page, _, _) in chunks(addr, len) {
            let Some(p) = lookup(directory, page) else {
                continue;
            };
            if p.frame.fetched() {
                continue;
            }
            if !waited {
                self.code.bump_epoch_keeping_own();
                waited = true;
            }
            p.frame.fetched.store(true, Ordering::Release);
        }
    }

    /// The fault of a write to `page` that the meter has no room for, which
    /// marks the space out of memory.
    fn out_of_room(&self, page: u64) -> Fault {
        self.out_of_memory.store(true, Ordering::SeqCst);
        Fault {
            addr: GuestAddr(page),
            write: true,
            fetch: false,
            mapped: true,
            present: false,
            bus: false,
            poison: false,
        }
    }

    /// Writes `buf`, which [`Self::check`] allowed, into populated pages. A
    /// page the meter has no room for faults, and marks the space out of
    /// memory.
    fn store(&self, directory: &Directory, addr: GuestAddr, buf: &[u8]) -> Result<(), Fault> {
        self.store_with(directory, addr, buf.len(), |frame, offset, range| {
            frame.write(offset, &buf[range]);
        })
    }

    /// [`Self::store`] of `len` bytes, which `write` writes into each frame,
    /// at its offset, from that range of them.
    fn store_with(
        &self,
        directory: &Directory,
        addr: GuestAddr,
        len: usize,
        mut write: impl FnMut(&FrameBytes, usize, core::ops::Range<usize>),
    ) -> Result<(), Fault> {
        for (page, offset, range) in chunks(addr, len) {
            if let Some(p) = lookup(directory, page) {
                p.touch();
                if let Some(mapping) = self.shared_at(page) {
                    mapping.pages.changed();
                }
                let Some(frame) = self.frame_for_write(page, p) else {
                    return Err(self.out_of_room(page));
                };
                write(frame, offset, range);
                // Under the locks, which every mark is set under: `Relaxed`.
                if p.prot.contains(Prot::EXEC) && p.frame.fetched.load(Ordering::Relaxed) {
                    // Code that was fetched may have changed: decoded
                    // instructions are stale. After the bytes: a fetch that
                    // reads the new generation (Acquire) then reads the new
                    // bytes too, with or without the lock.
                    self.code.generation.fetch_add(1, Ordering::Release);
                }
                frame.dirty.store(true, Ordering::Release);
                // Again once the page is dirty, so that a write-back that ran
                // between the bumps sees the generation change after it.
                if let Some(mapping) = self.shared_at(page) {
                    mapping.pages.changed();
                }
            }
        }
        Ok(())
    }

    /// Writes `buf` at `addr`; `true` when a page took its first write,
    /// or the copy of a frame it shared.
    fn write_with(&self, addr: GuestAddr, buf: &[u8], access: Access) -> Result<bool, Fault> {
        let first = self.prepare_write(addr, buf.len(), access)?;
        self.store(&self.read_directory(), addr, buf)?;
        Ok(first)
    }

    /// Checks that `[addr, addr+len)` may be written, and gives each page
    /// it touches a frame of its own to write: populates the pages it
    /// touches for the first time, and copies the page-cache pages of a
    /// private mapping and the frames `fork` shares. `true` when a page took
    /// its first write, or the copy of a frame it shared.
    fn prepare_write(&self, addr: GuestAddr, len: usize, access: Access) -> Result<bool, Fault> {
        let copies_only;
        {
            let directory = self.read_directory();
            self.check(&directory, addr, len, access, false)?;
            let ready = |page: u64| {
                lookup(&directory, page).is_some_and(|p| {
                    !p.cow
                        && p.marks.lets_write()
                        && p.soft_dirty
                        && !p.lazy
                        && p.frame.get().is_some()
                        && !self.may_be_truncated(page, p)
                })
            };
            if chunks(addr, len).all(|(page, _, _)| ready(page)) {
                if let Some(page) = Self::single_page(addr, len) {
                    self.remember(&directory, page);
                }
                return Ok(false);
            }
            // A page that only waits for its copy: the copy changes its own
            // entry and nothing else, so this thread's TLB keeps the others.
            let copy_only = |page: u64| {
                lookup(&directory, page).is_some_and(|p| {
                    p.cow
                        && p.marks.lets_write()
                        && p.soft_dirty
                        && !p.lazy
                        && p.frame.get().is_some()
                        && !self.may_be_truncated(page, p)
                })
            };
            copies_only =
                len > 0 && chunks(addr, len).all(|(page, _, _)| ready(page) || copy_only(page));
        }
        let mut directory = if copies_only {
            let first = addr.0 & !(PAGE_SIZE - 1);
            let last = (addr.0 + len as u64 - 1) & !(PAGE_SIZE - 1);
            self.write_directory_changing(first, last)
        } else {
            self.write_directory()
        };
        self.check(&directory, addr, len, access, true)?;
        for (page, offset, _) in chunks(addr, len) {
            let Some(prot) = self.mapping_at(page).map(|m| m.prot) else {
                return Err(Fault {
                    addr: GuestAddr(page),
                    write: true,
                    fetch: false,
                    mapped: false,
                    present: false,
                    bus: false,
                    poison: false,
                });
            };
            let (dir, slot) = page_index(page);
            let table = directory.entry(dir).or_insert_with(PageTable::new);
            if matches!(access, Access::Write | Access::ForceWrite)
                && table.pages.get(slot).is_some_and(|entry| {
                    entry
                        .as_ref()
                        .is_none_or(|p| p.cow || !p.soft_dirty || p.frame.get().is_none())
                })
            {
                if access == Access::Write {
                    let present = table.pages.get(slot).is_some_and(Option::is_some);
                    let at = faults::At {
                        addr: page + offset as u64,
                        present,
                    };
                    if let Some(fault) = faults::refused(at, true, false) {
                        return Err(fault);
                    }
                    faults::count(at, true);
                } else {
                    faults::count_forced();
                }
            }
            // A write with `WP_ASYNC` clears the protection; the loader's and
            // a refill's are not writes. An entry loses it first, as Linux's
            // `do_wp_page` clears `_PAGE_UFFD_WP` before it copies the page,
            // which may fail; a marker's page only once its entry has room,
            // as a failed `do_anonymous_page` leaves the marker.
            let unprotect = access != Access::Setup && self.wp_async(page);
            if unprotect && let Some(Some(p)) = table.pages.get_mut(slot) {
                p.marks.remove(Marks::WP);
            }
            if let Some(entry) = table.pages.get_mut(slot) {
                self.drop_gone_rwp(entry, page);
            }
            // No entry keeps the mark where its mapping is not registered
            // for it, as on Linux master, whose `userfaultfd_clear_ptes`,
            // `__copy_present_ptes` and `move_ptes` take it off.
            debug_assert!(
                self.wp_registered(page)
                    || !matches!(table.pages.get(slot), Some(Some(p)) if p.marks.has(Marks::WP)),
                "a write-protected entry at {page:#x} without its registration"
            );
            if let Some(entry) = table.pages.get_mut(slot)
                && !self.refresh(entry, page, prot, true)
            {
                return Err(Fault {
                    addr: GuestAddr(page),
                    write: true,
                    fetch: false,
                    mapped: true,
                    present: false,
                    bus: false,
                    poison: false,
                });
            }
            // A write's entry is dirty (`pte_mkdirty`, which sets
            // `_PAGE_SOFT_DIRTY` on x86). The loader's and a refill's are
            // not writes: a page `MADV_DONTNEED` refilled has no entry on
            // Linux, and is only as soft-dirty as its VMA.
            if access != Access::Setup
                && let Some(Some(p)) = table.pages.get_mut(slot)
            {
                p.soft_dirty = true;
                // And no longer lazily freeable (`pte_mkdirty`).
                p.lazy = false;
            }
            if let Some(p) = lookup(&directory, page)
                && self.frame_for_write(page, p).is_none()
            {
                return Err(self.out_of_room(page));
            }
            if unprotect
                && let Some(Some(p)) = directory
                    .get_mut(&dir)
                    .and_then(|table| table.pages.get_mut(slot))
            {
                p.marks.remove(Marks::WP);
            }
        }
        // Again, as a truncation may have come between the check and the
        // refresh, which read the shrinks after it: a page it left past the
        // end of the file must not take the write, in a copy that records
        // the shrink and so would stay.
        self.check(&directory, addr, len, access, true)?;
        if let Some(page) = Self::single_page(addr, len) {
            self.remember(&directory, page);
        }
        Ok(true)
    }

    /// A locked instruction on the `size` bytes at `addr`, which lie in one
    /// word of a page [`Self::prepare_write`] prepared: one compare-and-swap
    /// of the word ([`FrameBytes::update`]).
    fn update(
        &self,
        addr: GuestAddr,
        size: usize,
        operation: AtomicOp,
    ) -> Result<AtomicResult, Fault> {
        let mut result = None;
        self.store_with(&self.read_directory(), addr, size, |frame, offset, _| {
            result = Some(frame.update(offset, size, operation));
        })?;
        result.ok_or(Fault {
            addr,
            write: true,
            fetch: false,
            mapped: false,
            present: false,
            bus: false,
            poison: false,
        })
    }

    /// Marks the mappings in `[addr, addr+len)` as of a file on a `noexec`
    /// mount ([`Mapping::no_exec`]).
    pub fn set_no_exec(&mut self, addr: GuestAddr, len: u64) {
        let end = addr.0.saturating_add(len);
        for (_, m) in self.mappings.range_mut(addr.0..end) {
            m.no_exec = true;
        }
    }
    /// Whether [`Self::mark_written`] would give a mapping in `[addr,
    /// addr+len)` an `anon_vma`: a borrow that changes nothing need not
    /// empty the TLBs ([`AddressSpaceGuard`]'s `deref_mut`).
    fn needs_anon_vma(&self, addr: GuestAddr, len: u64) -> bool {
        let end = addr.0.saturating_add(len);
        let mut at = addr.0;
        while at < end {
            let Some(m) = self.mapping_at(at) else {
                at = self
                    .mappings
                    .range(at..end)
                    .next()
                    .map_or(end, |(&start, _)| start);
                continue;
            };
            if self.shared_at(m.start.0).is_none()
                && let Some((first, last)) = self.region_at(m.start.0)
                && self
                    .mappings
                    .range(first..last)
                    .any(|(_, m)| m.anon_vma.is_none())
            {
                return true;
            }
            at = m.end();
        }
        false
    }
    /// Marks the private mappings `[addr, addr+len)` touches written, each
    /// with the whole Linux VMA it is part of, which takes an `anon_vma` if
    /// it has none ([`Mapping::anon_vma`]).
    pub fn mark_written(&mut self, addr: GuestAddr, len: u64) {
        let end = addr.0.saturating_add(len);
        let mut at = addr.0;
        while at < end {
            let Some(m) = self.mapping_at(at).copied() else {
                at = self
                    .mappings
                    .range(at..end)
                    .next()
                    .map_or(end, |(&start, _)| start);
                continue;
            };
            if self.shared_at(m.start.0).is_none()
                && let Some((first, last)) = self.region_at(m.start.0)
            {
                self.prepare_anon_vma(first, last);
            }
            at = m.end();
        }
    }

    /// Gives the Linux VMA `[first, last)` an `anon_vma` if it has none, as
    /// `__anon_vma_prepare` does: that of the VMA after it, or else of the
    /// one before it, if the two could share one (`reusable_anon_vma`,
    /// `anon_vma_compatible`), or else one of its own.
    fn prepare_anon_vma(&mut self, first: u64, last: u64) {
        let held = self
            .mappings
            .range(first..last)
            .find_map(|(_, m)| m.anon_vma);
        let anon_vma = held
            .or_else(|| {
                let (a, b) = (self.mapping_at(last - 1)?, self.mappings.get(&last)?);
                self.shares_anon_vma(a, b).then_some(b.anon_vma)?
            })
            .or_else(|| {
                let a = self.mapping_at(first.checked_sub(1)?)?;
                let b = self.mappings.get(&first)?;
                self.shares_anon_vma(a, b).then_some(a.anon_vma)?
            })
            .unwrap_or_else(|| AnonVma::fresh(false));
        for (_, m) in self.mappings.range_mut(first..last) {
            m.anon_vma.get_or_insert(anon_vma);
        }
    }

    /// Whether adjacent VMAs `a` and `b`, one of which has an `anon_vma`, may
    /// share it, as `anon_vma_compatible` has it: they differ in no more than
    /// their protection, their names and which `userfaultfd` they are
    /// registered with; and it did not come by `fork`.
    fn shares_anon_vma(&self, a: &Mapping, b: &Mapping) -> bool {
        let modes = |m: &Mapping| {
            m.userfault.map_or(0, |u| {
                u.modes & (Userfault::MISSING | Userfault::PROTECTS | Userfault::MINOR)
            })
        };
        let alike = Mapping {
            prot: a.prot,
            anon_name: a.anon_name,
            userfault: a.userfault,
            anon_vma: a.anon_vma,
            ..*b
        };
        a.end() == b.start.0
            && [a, b].iter().all(|m| m.anon_vma.is_none_or(|v| !v.forked))
            && modes(a) == modes(b)
            && self.mergeable(a, &alike)
    }

    /// Gives the pieces of `[start, end)` and the two next to it that a merge
    /// made one Linux VMA the one `anon_vma` that VMA then has
    /// (`dup_anon_vma`): a piece without one takes its neighbour's, the one
    /// before it first, as a VMA that could merge with either of two that
    /// cannot with each other merges with the one before
    /// (`can_vma_merge_right`). Called once a change of mappings that Linux
    /// merges after is done.
    fn merge_anon_vmas(&mut self, start: u64, end: u64) {
        let before = start.saturating_sub(1);
        let mut pieces: Vec<u64> = self
            .mapping_at(before)
            .map(|m| m.start.0)
            .into_iter()
            .collect();
        pieces.extend(self.mappings.range(before..=end).map(|(&s, _)| s));
        pieces.dedup();
        let take = |this: &mut Self, from: u64, to: u64| {
            let (Some(&a), Some(&b)) = (this.mappings.get(&from), this.mappings.get(&to)) else {
                return;
            };
            let (first, second) = if from < to { (a, b) } else { (b, a) };
            if a.anon_vma.is_some()
                && b.anon_vma.is_none()
                && first.end() == second.start.0
                && this.mergeable(&first, &second)
                && let Some((first, last)) = this.region_of_none(to)
            {
                for (_, m) in this.mappings.range_mut(first..last) {
                    m.anon_vma = a.anon_vma;
                }
            }
        };
        for pair in pieces.windows(2) {
            take(self, pair[0], pair[1]);
        }
        for pair in pieces.windows(2).rev() {
            take(self, pair[1], pair[0]);
        }
    }

    /// The run of pieces around the one at `start`, of one Linux VMA, that
    /// have no `anon_vma`.
    fn region_of_none(&self, start: u64) -> Option<(u64, u64)> {
        let mut first = *self.mappings.get(&start)?;
        let mut last = first;
        while let Some((_, m)) = self.mappings.range(..first.start.0).next_back() {
            if m.end() != first.start.0 || m.anon_vma.is_some() || !self.mergeable(m, &first) {
                break;
            }
            first = *m;
        }
        while let Some(m) = self.mappings.get(&last.end()) {
            if m.anon_vma.is_some() || !self.mergeable(&last, m) {
                break;
            }
            last = *m;
        }
        Some((first.start.0, last.end()))
    }

    /// The core dump's view of the Linux VMA at `addr`: written when any
    /// mapping of it is, as Linux gives a merged VMA the `anon_vma` of the
    /// one that had it. [`CoreState::linked`] and [`CoreState::executable`]
    /// are left false: the file mapped there, returned with it, tells them
    /// once the lock is released.
    fn core_state(&self, addr: u64) -> (CoreState, Option<Arc<dyn PageSource>>) {
        let written = self.region_at(addr).is_some_and(|(first, last)| {
            self.mappings
                .range(first..last)
                .any(|(_, m)| m.anon_vma.is_some())
        });
        let shared = self.shared_at(addr).is_some();
        let file = self.file_at(addr);
        let state = CoreState {
            written,
            shared,
            linked: false,
            file_offset: file.map(|(_, offset)| offset),
            executable: false,
        };
        (state, file.map(|(source, _)| Arc::clone(source)))
    }

    /// The file of the mapping at `addr` and the offset of `addr` in it:
    /// a file mapping's own, or none ([`MappedFile::source`]) for shared
    /// anonymous memory, whose offset counts from where it was made.
    fn mapped_file(&self, addr: u64) -> Option<(Option<Arc<dyn PageSource>>, u64)> {
        if let Some((source, offset)) = self.file_at(addr) {
            return Some((Some(Arc::clone(source)), offset));
        }
        self.shared_at(addr)
            .map(|shared| (None, addr.wrapping_add(shared.shift)))
    }

    /// The first VMA that ends after `addr`, and the file to ask about it
    /// with no lock held.
    fn vma_from(&self, addr: u64) -> Option<(Vma, Option<Arc<dyn PageSource>>)> {
        let mapping = self
            .mapping_at(addr)
            .or_else(|| self.mappings.range(addr..).next().map(|(_, m)| m))?;
        let (start, end) = self.region_at(mapping.start.0)?;
        let found = self.mapped_file(start);
        let (offset, source) = match found.as_ref() {
            Some((source, offset)) => (*offset, source.clone()),
            None => (0, None),
        };
        let vma = Vma {
            start,
            end,
            prot: mapping.prot,
            shared: self.shared_at(start).is_some(),
            offset,
            file: found.map(|(source, offset)| MappedFile {
                name: None,
                source: source.is_some(),
                offset,
            }),
            identity: (0, self.shared_at(start).map_or(0, |shared| shared.pages.id)),
            heap: start < self.current_break.0 && end > self.initial_break.0,
            flags: self.vma_flags(start, end),
            anon_name: mapping.anon_name.and_then(|id| self.anon_names.bytes(id)),
        };
        Some((vma, source))
    }

    /// Linux's `vm_flags` of the VMA `[start, end)` ([`vm`]), but for what
    /// its file adds ([`PageSource::vma_flags`]). Its mappings agree on all
    /// but the sticky flags, which any of them gives it (`VMA_STICKY_FLAGS`):
    /// `VM_MAYBE_GUARD`, and `VM_SOFTDIRTY` ([`Mapping::soft_dirty`]).
    fn vma_flags(&self, start: u64, end: u64) -> u64 {
        let pieces: Vec<&Mapping> = self.mappings.range(start..end).map(|(_, m)| m).collect();
        let Some(&&m) = pieces.first() else {
            return 0;
        };
        let bit = |on: bool, flag: u64| if on { flag } else { 0 };
        let mut flags = u64::from(m.prot.bits()) | vm::MAYREAD | bit(!m.no_exec, vm::MAYEXEC);
        match self.shared_at(start) {
            Some(shared) => {
                flags |= vm::MAYSHARE
                    | bit(shared.vm_shared, vm::SHARED)
                    | bit(shared.may_write, vm::MAYWRITE);
            }
            None => flags |= vm::MAYWRITE | bit(m.account, vm::ACCOUNT),
        }
        flags |= bit(m.grows_down, vm::GROWSDOWN)
            | bit(m.locked.is_some(), vm::LOCKED)
            | bit(m.locked == Some(Lock::OnFault), vm::LOCKONFAULT)
            | bit(m.read_hint == Some(ReadHint::Sequential), vm::SEQ_READ)
            | bit(m.read_hint == Some(ReadHint::Random), vm::RAND_READ)
            | bit(m.dont_fork, vm::DONTCOPY)
            | bit(m.no_reserve, vm::NORESERVE)
            | bit(m.wipe_on_fork, vm::WIPEONFORK)
            | bit(m.dont_dump, vm::DONTDUMP)
            | bit(m.droppable, vm::DROPPABLE)
            | bit(m.huge_pages == Some(true), vm::HUGEPAGE)
            | bit(m.huge_pages == Some(false), vm::NOHUGEPAGE)
            | bit(m.mergeable, vm::MERGEABLE)
            | bit(m.sealed, vm::SEALED)
            | bit(
                m.userfault
                    .is_some_and(|u| u.modes & Userfault::MISSING != 0),
                vm::UFFD_MISSING,
            )
            | bit(
                m.userfault.is_some_and(|u| u.modes & Userfault::WP != 0),
                vm::UFFD_WP,
            )
            | bit(
                m.userfault.is_some_and(|u| u.modes & Userfault::MINOR != 0),
                vm::UFFD_MINOR,
            )
            | bit(
                m.userfault.is_some_and(|u| u.modes & Userfault::RWP != 0),
                vm::UFFD_RWP,
            );
        for piece in pieces {
            flags |= bit(piece.maybe_guard, vm::MAYBE_GUARD) | bit(piece.soft_dirty, vm::SOFTDIRTY);
        }
        flags
    }

    /// Reads guest memory (any mapped page is readable on x86).
    pub fn read(&self, addr: GuestAddr, buf: &mut [u8]) -> Result<(), Fault> {
        self.read_with(addr, buf, Access::Read)
    }

    /// Reads the bytes an instruction then writes, as x86-64 reads the
    /// destination of an instruction that reads and writes it: the pages
    /// are made ready for the write first ([`Self::prepare_write`]), so
    /// that a page that is not there takes one fault, a write. `true` when
    /// a page took its first write.
    fn read_for_write(&self, addr: GuestAddr, buf: &mut [u8]) -> Result<bool, Fault> {
        let first = self.prepare_write(addr, buf.len(), Access::Write)?;
        self.read_with(addr, buf, Access::Read)?;
        Ok(first)
    }

    /// Reads guest memory whatever its protection, as `get_user_pages`
    /// with `FOLL_FORCE` does (a lock's population).
    pub fn read_for_dump(&self, addr: GuestAddr, buf: &mut [u8]) -> Result<(), Fault> {
        self.read_with(addr, buf, Access::Dump)
    }

    /// Reads guest memory for a core dump, as Linux's `get_dump_page`
    /// does with `FOLL_DUMP`: as [`Self::read_for_dump`], except that a
    /// page of anonymous private memory that has no entry reads as zeros
    /// and takes no fault, as `no_page_table` leaves it a hole in the file
    /// rather than fault it in. `buf` lies in one page.
    pub fn read_for_core(&self, addr: GuestAddr, buf: &mut [u8]) -> Result<(), Fault> {
        let page = addr.0 & !(PAGE_SIZE - 1);
        let hole = self.mapping_at(page).is_some()
            && self.shared_at(page).is_none()
            && self.backing_at(page).is_none()
            && lookup(&self.read_directory(), page).is_none();
        if hole {
            buf.fill(0);
            return Ok(());
        }
        self.read_for_dump(addr, buf)
    }

    /// Fetches instruction bytes; requires `PROT_EXEC`.
    pub fn fetch(&self, addr: GuestAddr, buf: &mut [u8]) -> Result<(), Fault> {
        self.read_with(addr, buf, Access::Fetch)
    }

    /// Fetches as many instruction bytes as are executable starting at
    /// `addr`, up to `buf.len()`. Returns the number of bytes fetched, or the
    /// fault when not even the first byte is executable.
    pub fn fetch_partial(&self, addr: GuestAddr, buf: &mut [u8]) -> Result<usize, Fault> {
        let mut len = buf.len();
        while len > 0 {
            match self.fetch(addr, &mut buf[..len]) {
                Ok(()) => return Ok(len),
                Err(fault) if fault.addr.0 > addr.0 => {
                    len = usize::try_from(fault.addr.0 - addr.0).unwrap_or(0);
                }
                Err(fault) => return Err(fault),
            }
        }
        Ok(0)
    }

    /// Writes ignoring page protection (pages must be mapped), as tests and
    /// benchmarks set memory up; the loader leaves a program's pages to
    /// come in from its file as they are touched. Each page it gives a frame
    /// counts a fault through `get_user_pages` ([`faults::take_forced`]).
    pub fn write_initial(&self, addr: GuestAddr, buf: &[u8]) -> Result<(), Fault> {
        let fresh = {
            let directory = self.read_directory();
            chunks(addr, buf.len())
                .filter(|&(page, _, _)| {
                    lookup(&directory, page).is_none_or(|p| p.frame.get().is_none())
                })
                .count()
        };
        self.write_with(addr, buf, Access::Setup)?;
        for _ in 0..fresh {
            faults::count_forced();
        }
        Ok(())
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        // The mapping that starts last before `end` is the only candidate,
        // because mappings never overlap each other.
        self.mappings
            .range(..end)
            .next_back()
            .is_some_and(|(_, m)| m.end() > start)
    }

    /// The lowest address from `from`, a multiple of `align` (a power of
    /// two), with `len` free bytes below TASK_SIZE.
    fn lowest_gap(&self, from: u64, len: u64, align: u64) -> Option<u64> {
        self.lowest_gap_below(USER_ADDRESS_LIMIT - PAGE_SIZE, from, len, align)
    }
    /// [`Self::lowest_gap`] that ends by `limit`.
    fn lowest_gap_below(&self, limit: u64, from: u64, len: u64, align: u64) -> Option<u64> {
        let mut start = from.checked_next_multiple_of(align)?;
        for (_, m) in self.mappings.range(..limit) {
            if m.end() <= start {
                continue;
            }
            if m.start_gap() >= start.checked_add(len)? {
                break;
            }
            start = m.end().checked_next_multiple_of(align)?;
        }
        (start.checked_add(len)? <= limit).then_some(start)
    }
    /// Where a mapping of `len` bytes with no hint goes `offset` past a
    /// multiple of `size` ([`Placement::Aligned`]): the free area
    /// [`Self::find_free`] gives, or one found for `size` less a page more
    /// and moved up to the offset (`shmem_get_unmapped_area`). `None`
    /// where the ordinary choice has no room either.
    fn aligned_area(&self, len: u64, size: u64, offset: u64, low: bool) -> Option<u64> {
        let len = GuestAddr(len).page_align_up()?.0;
        let addr = self.free_area(len, low)?;
        if len < size
            || (offset != 0 && offset.saturating_add(len) < 2 * size)
            || addr & (size - 1) == offset
        {
            return Some(addr);
        }
        let Some(inflated) = len
            .checked_add(size - PAGE_SIZE)
            .and_then(|wide| self.free_area(wide, low))
        else {
            return Some(addr);
        };
        let within = inflated & (size - 1);
        let mut at = inflated - within + offset;
        if within > offset {
            at += size;
        }
        Some(
            if at > (USER_ADDRESS_LIMIT - PAGE_SIZE).saturating_sub(len) {
                addr
            } else {
                at
            },
        )
    }
    /// Where memory that may take transparent huge pages goes
    /// ([`Placement::Thp`], Linux's `__thp_get_unmapped_area`): `None`
    /// where it goes as any other would.
    fn thp_area(&self, len: u64, hint: Option<u64>, offset: u64, low: bool) -> Option<u64> {
        let size = BLOCK_SIZE;
        let len = GuestAddr(len).page_align_up()?.0;
        let end = offset.checked_add(len)?;
        let first = offset.checked_next_multiple_of(size)?;
        if end <= first || end - first < size {
            return None;
        }
        let padded = len.checked_add(size)?;
        offset.checked_add(padded)?;
        let limit = if low {
            LOW_AREA.end
        } else {
            USER_ADDRESS_LIMIT - PAGE_SIZE
        };
        let free_at = |at: u64| {
            at >= self.min_addr()
                && at.checked_add(padded).is_some_and(|stop| stop <= limit)
                && !self.overlaps(at, at + padded)
                // Linux looks for the longer area's guard gap too.
                && self
                    .mappings
                    .range(at..)
                    .next()
                    .is_none_or(|(_, m)| at + padded <= m.start_gap())
        };
        let found = match hint {
            Some(hint) if free_at(hint) => return Some(hint),
            _ => self.free_area(padded, low)?,
        };
        let below = offset.wrapping_sub(found) & (size - 1);
        Some(if self.bottom_up.is_none() && below == 0 {
            found + size
        } else {
            found + below
        })
    }
    /// Where a mapping of `len` bytes goes by `placement`, with nothing
    /// changed (`get_unmapped_area`): a fixed one at its address, which must
    /// lie in user space (`ENOMEM`), and with [`Placement::Exactly`] be free
    /// (`EEXIST`); any other at its hint when that is free, else where its
    /// fit finds room (`ENOMEM` when none).
    fn place(&self, placement: Placement, len: u64) -> Result<u64, Errno> {
        let (hint, fit, low) = match placement {
            Placement::Replacing(at) => {
                checked_range(at, len)?;
                return Ok(at.0);
            }
            Placement::Exactly(at) => {
                let end = checked_range(at, len)?;
                if self.overlaps(at.0, end) {
                    return Err(Errno::EEXIST);
                }
                return Ok(at.0);
            }
            Placement::Aligned { hint, size, offset } => {
                (hint, Fit::Aligned { size, offset }, false)
            }
            Placement::Thp { hint, offset } => (hint, Fit::Thp { offset }, false),
            Placement::Low { hint, fit } => (hint, fit, true),
            Placement::Near(hint) => (hint, Fit::Near, false),
        };
        // A hint within the guard gap below a mapping that grows down is
        // not taken (`vm_start_gap`).
        let hint = hint.filter(|hint| {
            (!low || hint.0.saturating_add(len) <= LOW_AREA.end)
                && self
                    .mappings
                    .range(hint.0..)
                    .next()
                    .is_none_or(|(_, m)| hint.0.saturating_add(len) <= m.start_gap())
        });
        let thp = match fit {
            Fit::Thp { offset } => self.thp_area(len, hint.map(|hint| hint.0), offset, low),
            Fit::Near | Fit::Aligned { .. } => None,
        };
        if let Some(at) = thp {
            return Ok(at);
        }
        if let Some(hint) = hint
            && checked_range(hint, len).is_ok_and(|end| !self.overlaps(hint.0, end))
        {
            return Ok(hint.0);
        }
        let at = match fit {
            Fit::Aligned { size, offset } => self.aligned_area(len, size, offset, low),
            Fit::Near | Fit::Thp { .. } if low => {
                let len = GuestAddr(len).page_align_up();
                len.and_then(|len| self.free_area(len.0, true))
            }
            Fit::Near | Fit::Thp { .. } => None,
        };
        let at = match at {
            Some(at) => at,
            None if low => return Err(Errno::ENOMEM),
            None => {
                let rounded = GuestAddr(len).page_align_up().ok_or(Errno::ENOMEM)?.0;
                if rounded == 0 {
                    return Err(Errno::EINVAL);
                }
                self.find_free(rounded).ok_or(Errno::ENOMEM)?
            }
        };
        // What was found must lie in user space, as the mapping must.
        checked_range(GuestAddr(at), len)?;
        Ok(at)
    }
    /// Where `len` bytes with no hint go: in the first 2 GiB with `low`
    /// (`MAP_32BIT`), else where [`Self::find_free`] puts them.
    fn free_area(&self, len: u64, low: bool) -> Option<u64> {
        if low {
            let from = LOW_AREA.start.max(self.min_addr());
            self.lowest_gap_below(LOW_AREA.end, from, len, PAGE_SIZE)
        } else {
            self.find_free(len)
        }
    }
    /// The machine's `vm.mmap_min_addr` now.
    fn min_addr(&self) -> u64 {
        self.min_addr.load(Ordering::SeqCst)
    }
    fn find_free(&self, len: u64) -> Option<u64> {
        // Never below `vm.mmap_min_addr`, as `unmapped_area` raises its
        // low limit to it.
        if let Some(base) = self.bottom_up {
            return self.lowest_gap(base.max(self.min_addr()), len, PAGE_SIZE);
        }
        let mut end = self.mmap_top;
        for (_, m) in self.mappings.range(..self.mmap_top).rev() {
            if m.end() <= end && end - m.end() >= len {
                break;
            }
            end = end.min(m.start_gap());
        }
        let start = end.checked_sub(len)?;
        (start >= self.min_addr()).then_some(start)
    }

    /// Applies `f` to every populated page entry in `[start, end)`. Only the
    /// page tables that exist are visited, so huge ranges are cheap.
    fn for_populated(&mut self, start: u64, end: u64, mut f: impl FnMut(&mut Option<Page>)) {
        self.for_populated_at(start, end, |_, entry| f(entry));
    }

    /// [`Self::for_populated`], with each entry's page.
    fn for_populated_at(
        &mut self,
        start: u64,
        end: u64,
        mut f: impl FnMut(u64, &mut Option<Page>),
    ) {
        if end <= start {
            return;
        }
        let first_dir = start / PAGE_SIZE / ENTRIES_PER_TABLE;
        let last_dir = (end - 1) / PAGE_SIZE / ENTRIES_PER_TABLE;
        let directory = self
            .directory
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        let mut emptied = Vec::new();
        for (&dir, table) in directory.range_mut(first_dir..=last_dir) {
            for (slot, entry) in table.pages.iter_mut().enumerate() {
                let page = (dir * ENTRIES_PER_TABLE + slot as u64) * PAGE_SIZE;
                if page >= start && page < end && entry.is_some() {
                    f(page, entry);
                }
            }
            if table.is_empty() {
                emptied.push(dir);
            }
        }
        for dir in emptied {
            directory.remove(&dir);
        }
    }

    /// Drops every page entry in `[start, end)` ([`Self::forget_resident`]).
    fn clear_populated(&mut self, start: u64, end: u64) {
        self.forget_resident(start, end);
        self.for_populated(start, end, |entry| *entry = None);
        self.take_rwp_frees(start, end);
    }

    /// Before the page entries of `[start, end)` go: notes the pages held
    /// as the peak if they are more ([`Self::peak_resident`]), as Linux's
    /// `update_hiwater_rss` does before `unmap_vmas` and
    /// `zap_page_range_single` take pages out, and takes those of the range
    /// from them. It costs the range's page tables, not the space's.
    fn forget_resident(&mut self, start: u64, end: u64) {
        let held = self.resident_pages();
        self.peak_resident = self.peak_resident.max(held);
        let gone = self.resident_in(start, end);
        self.resident.fetch_sub(gone, Ordering::Relaxed);
    }

    /// The contents of the entry `p` of the page at `page` to write,
    /// allocated now if need be; `None` when the meter has no room for
    /// them. A private page that showed the zero page holds one now.
    fn frame_for_write<'a>(&self, page: u64, p: &'a Page) -> Option<&'a FrameBytes> {
        let (bytes, gave) = allocated(&p.frame, self.meter.as_ref())?;
        if gave && !p.file && self.shared_at(page).is_none() {
            self.resident.fetch_add(1, Ordering::Relaxed);
        }
        Some(bytes)
    }

    /// Whether the entry of the page at `page` holds the page, as Linux's
    /// `get_mm_rss` counts it and [`Self::usage`] shows it: one with
    /// contents, a file's, or shared memory's. Only read, private memory
    /// shows the zero page.
    fn counts(&self, page: u64, entry: &Page) -> bool {
        entry.frame.get().is_some() || entry.file || self.shared_at(page).is_some()
    }

    /// Adds the change of an entry at `page` from `before` to `after` to
    /// the pages held.
    fn recount(&self, page: u64, before: Option<&Page>, after: Option<&Page>) {
        self.recount_flag(
            before.is_some_and(|entry| self.counts(page, entry)),
            after.is_some_and(|entry| self.counts(page, entry)),
        );
    }

    /// Adds an entry that held its page (`was`) and holds it now (`is`) to
    /// the pages held.
    fn recount_flag(&self, was: bool, is: bool) {
        match (was, is) {
            (false, true) => {
                self.resident.fetch_add(1, Ordering::Relaxed);
            }
            (true, false) => {
                self.resident.fetch_sub(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// How many entries of `[start, end)` hold their page ([`Self::counts`]).
    fn resident_in(&self, start: u64, end: u64) -> u64 {
        if end <= start {
            return 0;
        }
        let directory = self.read_directory();
        let mut count = 0;
        let range =
            start / PAGE_SIZE / ENTRIES_PER_TABLE..=(end - 1) / PAGE_SIZE / ENTRIES_PER_TABLE;
        for (&dir, table) in directory.range(range) {
            for (slot, entry) in table.pages.iter().enumerate() {
                let page = (dir * ENTRIES_PER_TABLE + slot as u64) * PAGE_SIZE;
                if let Some(entry) = entry.as_ref().filter(|_| page >= start && page < end) {
                    count += u64::from(self.counts(page, entry));
                }
            }
        }
        count
    }

    /// [`Self::resident_in`] of the whole space.
    fn resident_walk(&self) -> u64 {
        self.resident_in(0, u64::MAX)
    }

    /// How many pages it holds ([`Self::resident`]). A debug build checks
    /// the count against every entry.
    fn resident_pages(&self) -> u64 {
        let held = self.resident.load(Ordering::Relaxed);
        debug_assert_eq!(held, self.resident_walk(), "resident pages");
        held
    }

    /// The peak of the pages it held, as `/proc/<pid>/status`'s `VmHWM`
    /// shows it: Linux's `get_mm_hiwater_rss`, the larger of the peak
    /// noted and the pages held now, which are both.
    fn peak_resident(&self) -> (u64, u64) {
        let now = self.resident_pages();
        (self.peak_resident.max(now), now)
    }

    /// `clear_refs` 5 (`CLEAR_REFS_MM_HIWATER_RSS`): the peak becomes the
    /// pages held now (`reset_mm_hiwater_rss`).
    fn reset_peak_resident(&mut self) {
        self.peak_resident = self.resident_pages();
    }

    /// Maps zero-filled pages. With `Some(addr)` the region must be free
    /// (`EEXIST` otherwise); with `None` a free region is chosen below the
    /// mmap top. `len` is rounded up to whole pages. Pages are populated
    /// lazily, so the cost does not depend on `len`.
    pub fn map(
        &mut self,
        addr: Option<GuestAddr>,
        len: u64,
        prot: Prot,
        kind: MappingKind,
    ) -> Result<GuestAddr, Errno> {
        let start = match addr {
            Some(a) => a.0,
            None => {
                let rounded = GuestAddr(len).page_align_up().ok_or(Errno::ENOMEM)?.0;
                if rounded == 0 {
                    return Err(Errno::EINVAL);
                }
                self.find_free(rounded).ok_or(Errno::ENOMEM)?
            }
        };
        let end = checked_range(GuestAddr(start), len)?;
        if self.overlaps(start, end) {
            return Err(Errno::EEXIST);
        }
        // Nothing was mapped here, so this alone tells.
        if prot.contains(Prot::EXEC) {
            self.bump_code_generation();
        }
        self.mappings.insert(
            start,
            Mapping {
                start: GuestAddr(start),
                length: end - start,
                prot,
                kind,
                anon_vma: None,
                moved: 0,
                kept_apart: false,
                sealed: false,
                dont_fork: false,
                wipe_on_fork: false,
                dont_dump: false,
                droppable: false,
                maybe_guard: false,
                locked: self.future_lock,
                account: prot.contains(Prot::WRITE),
                no_reserve: false,
                read_hint: None,
                huge_pages: None,
                // `ksm_vma_flags` of `mmap_region` and `do_brk_flags`: the
                // stack `execve` makes is no mapping of theirs. What KSM
                // may not merge loses it as the mapping gets its memory
                // ([`Self::settle_merge_any`]).
                mergeable: self.merge_any && kind != MappingKind::Stack,
                grows_down: kind == MappingKind::Stack,
                userfault: None,
                no_exec: false,
                soft_dirty: kind != MappingKind::Stack,
                anon_name: None,
            },
        );
        Ok(GuestAddr(start))
    }

    /// Splits the shared mapping across `at` in two when its memory's VMAs
    /// never merge ([`PageSource::merges`]) and its protection is not
    /// `prot`, as Linux's `mprotect` splits a VMA whose flags it changes.
    fn split_unmergeable_shared(&mut self, at: u64, prot: Prot) {
        let Some((&start, shared)) = self.shared.range(..at).next_back() else {
            return;
        };
        if shared.end <= at
            || shared.pages.source.as_ref().is_none_or(|s| s.merges())
            || self.mapping_at(at).is_none_or(|m| m.prot == prot)
        {
            return;
        }
        self.split_shared(start, at);
    }
    /// Splits the shared mapping across `at` when its memory's VMAs never
    /// merge ([`PageSource::merges`]) and the mappings on either side of
    /// `at` now differ, as Linux splits a VMA when `madvise`, `mlock`,
    /// `mseal` or a `userfaultfd` changes the flags of part of it
    /// (`vma_modify`).
    fn split_unmergeable_shared_where_changed(&mut self, at: u64) {
        let Some((&start, shared)) = self.shared.range(..at).next_back() else {
            return;
        };
        if shared.end <= at || shared.pages.source.as_ref().is_none_or(|s| s.merges()) {
            return;
        }
        let before = at.checked_sub(1).and_then(|last| self.mapping_at(last));
        let (Some(&before), Some(&after)) = (before, self.mapping_at(at)) else {
            return;
        };
        if !self.mergeable(&before, &after) {
            self.split_shared(start, at);
        }
    }
    /// Splits the shared mapping from `start` in two at `at`, the new VMA
    /// opened as Linux's `__split_vma` opens it.
    fn split_shared(&mut self, start: u64, at: u64) {
        let Some(shared) = self.shared.get_mut(&start) else {
            return;
        };
        let tail = shared.clone();
        shared.end = at;
        tell(&tail, true);
        self.shared.insert(at, tail);
    }
    /// The shared mappings, by address.
    fn shared_fragments(&self) -> Vec<SharedFragment> {
        self.shared
            .iter()
            .map(|(&start, shared)| SharedFragment {
                start,
                end: shared.end,
                offset: start.wrapping_add(shared.shift),
                open_file: shared.pages.source.as_ref().map_or(0, |s| s.open_file()),
                secret: shared.pages.source.as_ref().is_some_and(|s| s.secret()),
            })
            .collect()
    }
    /// Splits mappings so that `at` is a mapping boundary.
    fn split_at(&mut self, at: u64) {
        let Some((&start, &m)) = self.mappings.range(..at).next_back() else {
            return;
        };
        if m.end() <= at || start == at {
            return;
        }
        let head = Mapping {
            length: at - start,
            ..m
        };
        let tail = Mapping {
            start: GuestAddr(at),
            length: m.end() - at,
            kept_apart: false,
            ..m
        };
        self.mappings.insert(start, head);
        self.mappings.insert(at, tail);
    }
    /// Whether a split at `at` falls inside a VMA, not at its ends, of
    /// memory that may not be split ([`PageSource::splits`]), where Linux's
    /// `__split_vma` fails (`EINVAL`).
    fn refuses_split(&self, at: u64) -> bool {
        self.shared
            .range(..at)
            .next_back()
            .is_some_and(|(_, shared)| {
                at < shared.end
                    && shared.pages.source().is_some_and(|source| {
                        !source.splits() || !at.is_multiple_of(source.page_size())
                    })
            })
            || self
                .backing
                .range(..at)
                .next_back()
                .is_some_and(|(_, backing)| {
                    at < backing.end
                        && (backing.cache.is_none() && !backing.source.splits()
                            || !at.is_multiple_of(backing.source.page_size()))
                })
    }
    /// The size of the pages the VMA at `addr` maps ([`PageSource::page_size`]).
    fn page_size_at(&self, addr: u64) -> u64 {
        self.shared_at(addr)
            .and_then(|shared| shared.pages.source())
            .or_else(|| self.backing_at(addr).map(|backing| &backing.source))
            .map_or(PAGE_SIZE, |source| source.page_size())
    }
    /// Whether the VMA at `addr` is one of Linux's `VM_SPECIAL`, memory core
    /// mm does not back: a fixed mapping ([`PageSource::fixed`]) or one of
    /// `VM_IO`, `VM_PFNMAP` or `VM_MIXEDMAP`.
    fn special(&self, addr: u64) -> bool {
        self.shared_at(addr)
            .and_then(|shared| shared.pages.source())
            .is_some_and(|source| {
                source.fixed() || source.vma_flags(0) & (vm::IO | vm::PFNMAP | vm::MIXEDMAP) != 0
            })
            || self.private_special(addr).is_some()
    }
    /// The source of a private mapping at `addr` that is one of Linux's
    /// `VM_SPECIAL` ([`Self::special`]), as the vDSO and its data are
    /// special mappings: fixed ([`PageSource::fixed`], `VM_DONTEXPAND`) or
    /// of no pages of its own ([`Self::special_backing`]).
    fn private_special(&self, addr: u64) -> Option<&Arc<dyn PageSource>> {
        let backing = self.backing_at(addr)?;
        ((backing.cache.is_none() || backing.source.page_size() != PAGE_SIZE)
            && (backing.source.fixed() || backing.source.vma_flags(0) & (vm::IO | vm::PFNMAP) != 0))
            .then_some(&backing.source)
    }
    /// Whether the VMA at `addr` is a `VM_PFNMAP` one, whose pages
    /// `MADV_DONTNEED` may not drop (`madvise_dontneed_free_valid_vma`).
    fn pfn_mapped(&self, addr: u64) -> bool {
        self.shared_at(addr)
            .and_then(|shared| shared.pages.source())
            .is_some_and(|source| source.vma_flags(0) & vm::PFNMAP != 0)
            || self.special_backing(addr).is_some()
    }
    /// The first mapping of `[addr, end)` whose pages `MADV_DONTNEED` may
    /// not drop: a `VM_PFNMAP` one, or with `locked` a locked one too.
    pub fn first_undiscardable(&self, addr: u64, end: u64, locked: bool) -> Option<Mapping> {
        self.mappings.range(..end).map(|(_, m)| *m).find(|m| {
            m.end() > addr
                && ((locked && m.locked.is_some())
                    || self.pfn_mapped(m.start.0)
                    || !addr
                        .max(m.start.0)
                        .is_multiple_of(self.page_size_at(m.start.0)))
        })
    }

    /// Unmaps `[addr, addr+len)`. Unmapped holes inside the range are fine;
    /// a hole in one VMA of a space with `vm.max_map_count` VMAs is ENOMEM,
    /// and before that a sealed mapping in it EPERM, and nothing is unmapped
    /// (`vms_gather_munmap_vmas`).
    pub fn unmap(&mut self, addr: GuestAddr, len: u64) -> Result<(), Errno> {
        self.unmap_refused(addr, len)?;
        self.unmap_counted(addr, len)
    }

    /// What [`Self::unmap`] of `[addr, addr+len)` would refuse, with
    /// nothing changed: a fixed `mmap` asks this before its charge against
    /// overcommit, as Linux gathers what it unmaps first
    /// (`vms_gather_munmap_vmas`) and puts it back when the charge fails.
    fn unmap_refused(&self, addr: GuestAddr, len: u64) -> Result<(), Errno> {
        let end = checked_range(addr, len)?;
        // A hole in one VMA leaves two of it, which `vm.max_map_count` must
        // leave room for first (`vms_gather_munmap_vmas`).
        if self
            .region_at(addr.0)
            .is_some_and(|(start, last)| start < addr.0 && end < last)
            && self.vmas_at_least(self.max_map_count())
        {
            return Err(Errno::ENOMEM);
        }
        self.unmap_checks(addr.0, end)
    }

    /// VMA by VMA, a sealed one is `EPERM` and one that may not be split
    /// where the range ends in it `EINVAL`.
    fn unmap_checks(&self, start: u64, end: u64) -> Result<(), Errno> {
        for m in self.mappings_in(start, end) {
            if m.sealed {
                return Err(Errno::EPERM);
            }
            if self.splits_refused(&m, start, end) {
                return Err(Errno::EINVAL);
            }
        }
        Ok(())
    }

    /// [`Self::unmap`] past the check of `vm.max_map_count`, which a move by
    /// `mremap` asked for before it began ([`Self::remap`]).
    fn unmap_counted(&mut self, addr: GuestAddr, len: u64) -> Result<(), Errno> {
        let end = checked_range(addr, len)?;
        self.unmap_checks(addr.0, end)?;
        self.note_peak_size(addr.0, end);
        self.remove(addr.0, end);
        Ok(())
    }

    /// The pages of `[start, end)` charged against overcommit
    /// ([`Mapping::account`]): what a fixed mapping that replaces them
    /// no longer charges again (`vms->nr_accounted`).
    fn charged_pages_in(&self, start: u64, end: u64) -> u64 {
        self.mappings_in(start, end)
            .iter()
            .filter(|m| m.account && self.shared_at(m.start.0).is_none())
            .map(|m| (m.end().min(end) - m.start.0.max(start)) / PAGE_SIZE)
            .sum()
    }

    /// How many pages its mappings take (Linux's `total_vm`).
    fn size_pages(&self) -> u64 {
        self.mappings.values().map(|m| m.length / PAGE_SIZE).sum()
    }

    /// Before an unmap of `[start, end)`: notes the pages mapped as the
    /// peak if they are more, when the range has any mapped, as
    /// `vms_complete_munmap_vmas` calls `update_hiwater_vm` before the
    /// pages it unmaps are taken away. A fixed mapping counts its own pages
    /// only after that (`__mmap_complete`), so it notes the peak as an
    /// unmap does.
    fn note_peak_size(&mut self, start: u64, end: u64) {
        if self.mappings_in(start, end).is_empty() {
            return;
        }
        self.peak_size = self.peak_size.max(self.size_pages());
    }

    /// The peak of the pages its mappings took and the pages they take
    /// now, as `/proc/<pid>/status`'s `VmPeak` and `VmSize` show them:
    /// Linux's `get_mm_hiwater_vm` and `total_vm`.
    fn peak_size(&self) -> (u64, u64) {
        let now = self.size_pages();
        (self.peak_size.max(now), now)
    }

    /// Whether `[start, end)` ends in `m` where its memory may not be split
    /// ([`Self::refuses_split`]). The VMA is the shared mapping's, which
    /// `refuses_split` looks at: `m` may be a part of it, as the mappings
    /// split where nothing about them changed.
    fn splits_refused(&self, m: &Mapping, start: u64, end: u64) -> bool {
        let within = |at: u64| m.start.0 <= at && at <= m.end();
        (within(start) && self.refuses_split(start)) || (within(end) && self.refuses_split(end))
    }

    /// Takes `[addr, end)` out of the space, its mappings, memory and pages,
    /// sealed or not.
    fn remove(&mut self, addr: u64, end: u64) {
        // While its shared memory is there, which its entries count by.
        self.forget_resident(addr, end);
        self.clear_guards(addr, end);
        self.poisons.clear(addr, end);
        self.uffd_markers.clear(addr, end);
        let addr = GuestAddr(addr);
        let affected: Vec<_> = self
            .shared
            .iter()
            .filter(|(start, mapping)| **start < end && mapping.end > addr.0)
            .map(|(&start, mapping)| (start, mapping.clone()))
            .collect();
        for (start, mapping) in affected {
            self.shared.remove(&start);
            // What is left of a VMA unmapped in part is split from it
            // (`__split_vma` opens the new one), and the part unmapped is
            // closed.
            if start < addr.0 || mapping.end > end {
                tell(&mapping, true);
            }
            tell(&mapping, false);
            if start < addr.0 {
                self.shared.insert(
                    start,
                    SharedMapping {
                        end: addr.0,
                        ..mapping.clone()
                    },
                );
            }
            if mapping.end > end {
                self.shared.insert(end, mapping);
            }
        }
        self.unback(addr.0, end);
        self.split_at(addr.0);
        self.split_at(end);
        let doomed: Vec<u64> = self
            .mappings
            .range(addr.0..end)
            .map(|(&start, _)| start)
            .collect();
        let code = self.executable(addr.0, end);
        for start in doomed {
            self.mappings.remove(&start);
        }
        self.for_populated(addr.0, end, |entry| *entry = None);
        self.take_rwp_frees(addr.0, end);
        if code {
            self.bump_code_generation();
        }
    }

    /// Whether two mappings would be one Linux VMA when adjacent: the same
    /// protection, kind and seal, and both the same shared memory, or both private
    /// and of no file or of the same file at contiguous offsets, as Linux's
    /// `vma_merge` asks for the same `vm_file` and following `vm_pgoff`.
    fn mergeable(&self, a: &Mapping, b: &Mapping) -> bool {
        self.alike(a, b) && !b.kept_apart
    }

    /// Whether `a` and the mapping `b` just above it would merge once a
    /// change Linux merges VMAs after reaches them: [`Self::mergeable`],
    /// whether or not something kept them apart until then.
    fn alike(&self, a: &Mapping, b: &Mapping) -> bool {
        a.prot == b.prot
            && a.kind == b.kind
            && a.sealed == b.sealed
            && a.dont_fork == b.dont_fork
            && a.wipe_on_fork == b.wipe_on_fork
            && a.dont_dump == b.dont_dump
            && a.droppable == b.droppable
            && a.locked == b.locked
            && a.account == b.account
            && a.no_reserve == b.no_reserve
            && a.read_hint == b.read_hint
            && a.huge_pages == b.huge_pages
            && a.mergeable == b.mergeable
            && a.grows_down == b.grows_down
            && a.userfault == b.userfault
            && a.no_exec == b.no_exec
            && a.anon_name == b.anon_name
            && a.moved == b.moved
            && AnonVma::mergeable(a.anon_vma, b.anon_vma)
            && match (self.shared_at(a.start.0), self.shared_at(b.start.0)) {
                (None, None) => match (self.backing_at(a.start.0), self.backing_at(b.start.0)) {
                    (None, None) => true,
                    (Some(x), Some(y)) => {
                        let opened = x.source.open_file();
                        x.shift == y.shift
                            && (Arc::ptr_eq(&x.source, &y.source)
                                || opened != 0 && opened == y.source.open_file())
                    }
                    _ => false,
                },
                (Some(x), Some(y)) => {
                    Arc::ptr_eq(&x.pages.frames, &y.pages.frames)
                        && x.shift == y.shift
                        && (x.end == y.end || x.pages.source.as_ref().is_none_or(|s| s.merges()))
                }
                _ => false,
            }
    }

    /// Whether `m`, one of `pieces` as they were before a change of them
    /// began, is of one Linux VMA with the piece just below it.
    fn joins_piece_below(&self, pieces: &[Mapping], m: &Mapping) -> bool {
        pieces
            .iter()
            .find(|p| p.end() == m.start.0)
            .is_some_and(|below| self.mergeable(below, m))
    }

    /// Adds `[from, to)` to `ranges`, as part of the last one when that ends
    /// at `from` and `joins` says it is of the same Linux VMA: Linux goes
    /// over VMAs, of which a mapping here may be a piece.
    fn add_range(ranges: &mut Vec<(u64, u64)>, from: u64, to: u64, joins: bool) {
        match ranges.last_mut() {
            Some(last) if joins && last.1 == from => last.1 = to,
            _ => ranges.push((from, to)),
        }
    }

    /// Keeps the mapping that starts at `start` apart from the one below
    /// ([`Mapping::kept_apart`]).
    fn keep_apart(&mut self, start: u64) {
        if let Some(m) = self.mappings.get_mut(&start) {
            m.kept_apart = true;
        }
    }

    /// Ends a change of the mappings in `[start, end)` that Linux merges VMAs
    /// after, and the VMAs that a change kept apart there.
    fn merged(&mut self, start: u64, end: u64) {
        let kept = self.kept_split.take();
        for (&at, m) in self.mappings.range_mut(start..=end) {
            m.kept_apart &= kept == Some(at);
        }
        self.merge_anon_vmas(start, end);
        self.spread_soft_dirty(start, end);
    }

    /// Gives `VM_SOFTDIRTY` to every mapping of a Linux VMA that holds or
    /// borders `[start, end)` when one of them has it, as a merge gives the
    /// merged VMA the sticky flags of each (`VMA_STICKY_FLAGS`), which it
    /// keeps when it is split again; called once a change of mappings that
    /// Linux merges after is done.
    fn spread_soft_dirty(&mut self, start: u64, end: u64) {
        let before = start.saturating_sub(1);
        let mut starts: Vec<u64> = self
            .mapping_at(before)
            .map(|m| m.start.0)
            .into_iter()
            .collect();
        starts.extend(self.mappings.range(before..=end).map(|(&s, _)| s));
        let mut done = 0;
        for at in starts {
            if at < done {
                continue;
            }
            let Some((first, last)) = self.region_at(at) else {
                continue;
            };
            done = last;
            if self.mappings.range(first..last).any(|(_, m)| m.soft_dirty) {
                for (_, m) in self.mappings.range_mut(first..last) {
                    m.soft_dirty = true;
                }
            }
        }
    }

    /// `clear_refs` 4 (`CLEAR_REFS_SOFT_DIRTY`), as Linux's
    /// `clear_refs_write` and `clear_soft_dirty` make it: every mapping
    /// loses `VM_SOFTDIRTY`, and every page entry its soft-dirty bit, which
    /// write-protects it until its next write sets the bit again
    /// ([`Page::cached_access`]).
    fn clear_soft_dirty(&mut self) {
        for mapping in self.mappings.values_mut() {
            mapping.soft_dirty = false;
        }
        let directory = self
            .directory
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        for table in directory.values_mut() {
            for page in table.pages.iter_mut().flatten() {
                page.soft_dirty = false;
            }
        }
    }

    /// `MADV_COLD` of `[start, end)` (Linux's
    /// `madvise_cold_or_pageout_pte_range` without pageout): each page one
    /// entry maps is made old, so its next access marks it again; a page
    /// other entries map too is left (`folio_mapcount` above its pages).
    fn advise_cold(&mut self, start: u64, end: u64) {
        self.each_entry(start, end, |entry, _| {
            if entry.frame.maps() <= 1 {
                entry.young.store(false, Ordering::Relaxed);
            }
        });
        self.code_changed(start, end);
    }
    /// `MADV_FREE` of `[start, end)`, a private anonymous range (Linux's
    /// `madvise_free_pte_range`): each page with contents is made old,
    /// clean and lazily freeable ([`Page::lazy`]), one a `fork` shares too,
    /// as Linux leaves only a folio marked dirty or in the swap cache,
    /// which an anonymous one here never is; the zero page has none to free.
    fn advise_free(&mut self, start: u64, end: u64) {
        self.each_entry(start, end, |entry, has_bytes| {
            if !has_bytes {
                return;
            }
            entry.young.store(false, Ordering::Relaxed);
            entry.lazy = true;
        });
        self.code_changed(start, end);
    }
    /// Runs `f` on each page entry of `[start, end)`, with whether its frame
    /// has contents.
    fn each_entry(&mut self, start: u64, end: u64, mut f: impl FnMut(&mut Page, bool)) {
        let directory = self
            .directory
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        if end <= start {
            return;
        }
        let (first, last) = (
            start / PAGE_SIZE / ENTRIES_PER_TABLE,
            (end - 1) / PAGE_SIZE / ENTRIES_PER_TABLE,
        );
        for (&dir, table) in directory.range_mut(first..=last) {
            for (slot, entry) in table.pages.iter_mut().enumerate() {
                let page = (dir * ENTRIES_PER_TABLE + slot as u64) * PAGE_SIZE;
                if let Some(entry) = entry.as_mut().filter(|_| page >= start && page < end) {
                    let has_bytes = entry.frame.get().is_some();
                    f(entry, has_bytes);
                }
            }
        }
    }
    /// `clear_refs` 1 to 3, as Linux's `clear_refs_pte_range` clears the
    /// accessed bit of every page entry of the VMAs `which` takes. The next
    /// access to each page sets it again ([`Page::touch`]): the epoch, which
    /// the mutable borrow moves on, empties the [`ThreadTlb`]s, and the code
    /// generation has instructions fetched again before they run.
    fn clear_referenced(&mut self, which: Referenced) {
        let directory = self.read_directory();
        for (&dir, table) in directory.iter() {
            for (slot, entry) in table.pages.iter().enumerate() {
                let Some(entry) = entry else {
                    continue;
                };
                let page = (dir * ENTRIES_PER_TABLE + slot as u64) * PAGE_SIZE;
                let takes = match which {
                    Referenced::All => true,
                    Referenced::Anonymous => !self.has_file(page),
                    Referenced::File => self.has_file(page),
                };
                // A `VM_PFNMAP` one is left (`clear_refs_test_walk`).
                if takes && !self.pfn_mapped(page) {
                    entry.young.store(false, Ordering::Relaxed);
                }
            }
        }
        // After the bits: a fetch that reads the new generation sets them.
        self.code.generation.fetch_add(1, Ordering::Release);
    }

    /// Whether the VMA of `page` has a file (Linux's `vm_file`): a loaded
    /// program's segments, a file's mappings and shared memory, which is
    /// shmem's, but no special mapping, as the vDSO.
    fn has_file(&self, page: u64) -> bool {
        self.shared_at(page).is_some()
            || self.private_special(page).is_none()
                && (self.backing_at(page).is_some()
                    || self.mapping_at(page).is_some_and(|m| {
                        matches!(m.kind, MappingKind::File | MappingKind::ElfSegment)
                    }))
    }

    /// The machine's `vm.max_map_count` now.
    fn max_map_count(&self) -> i64 {
        i64::from(self.max_map_count.load(Ordering::SeqCst))
    }

    /// How many Linux VMAs its mappings make ([`Self::region_at`]): one for
    /// each mapping that does not merge with the one just below it.
    fn vma_count(&self) -> u64 {
        let mut count = 0;
        let mut below: Option<&Mapping> = None;
        for m in self.mappings.values() {
            if !below.is_some_and(|b| b.end() == m.start.0 && self.mergeable(b, m)) {
                count += 1;
            }
            below = Some(m);
        }
        count
    }

    /// Whether it has `n` VMAs or more. They are never more than its
    /// mappings, which are counted first so that a space far below
    /// `vm.max_map_count` is not walked.
    fn vmas_at_least(&self, n: i64) -> bool {
        i64::try_from(self.mappings.len()).is_ok_and(|len| len >= n)
            && i64::try_from(self.vma_count()).is_ok_and(|count| count >= n)
    }

    /// The `[start, end)` of the Linux VMA holding `addr`: the mapping there
    /// and the adjacent ones Linux would have merged with it.
    fn region_at(&self, addr: u64) -> Option<(u64, u64)> {
        let mut first = *self.mapping_at(addr)?;
        let mut last = first;
        while let Some((_, m)) = self.mappings.range(..first.start.0).next_back() {
            if m.end() != first.start.0 || !self.mergeable(m, &first) {
                break;
            }
            first = *m;
        }
        while let Some(m) = self.mappings.get(&last.end()) {
            if !self.mergeable(&last, m) {
                break;
            }
            last = *m;
        }
        Some((first.start.0, last.end()))
    }

    /// Takes the populated page entries of `[start, end)` with their
    /// addresses; with `keep` the entries stay and the pages are shared.
    fn take_pages(&mut self, start: u64, end: u64, keep: bool) -> Vec<(u64, Page)> {
        let mut pages = Vec::new();
        if end <= start {
            return pages;
        }
        if !keep {
            let gone = self.resident_in(start, end);
            self.resident.fetch_sub(gone, Ordering::Relaxed);
        }
        let directory = self
            .directory
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        let (first, last) = (
            start / PAGE_SIZE / ENTRIES_PER_TABLE,
            (end - 1) / PAGE_SIZE / ENTRIES_PER_TABLE,
        );
        for (&dir, table) in directory.range_mut(first..=last) {
            for (slot, entry) in table.pages.iter_mut().enumerate() {
                let page = (dir * ENTRIES_PER_TABLE + slot as u64) * PAGE_SIZE;
                if page < start || page >= end {
                    continue;
                }
                let taken = if keep {
                    entry.as_ref().map(Page::share)
                } else {
                    entry.take()
                };
                if let Some(taken) = taken {
                    pages.push((page, taken));
                }
            }
        }
        directory.retain(|_, table| !table.is_empty());
        pages
    }

    /// Moves `[old, old+old_len)` to a free `[to, to+new_len)`, carrying
    /// its pages (and its shared memory, under a new frame key shift).
    fn move_region(&mut self, old: u64, old_len: u64, to: u64, new_len: u64, keep_old: bool) {
        let Some(&mapping) = self.mapping_at(old) else {
            return;
        };
        let shared = self.shared_at(old).cloned();
        let backing = self.backing_at(old).cloned();
        // A locked VMA is split first (`needs_pre_split`).
        let whole = mapping.locked.is_some() || self.region_at(old) == Some((old, old + old_len));
        let anonymous = shared.is_none() && backing.is_none();
        // `copy_vma`: anonymous memory no page of which was written takes its
        // page offset from its new address, and any other keeps its own.
        let moved = if mapping.anon_vma.is_some() && shared.is_none() && backing.is_none() {
            mapping.moved.wrapping_add(old).wrapping_sub(to)
        } else {
            0
        };
        let pages = self.take_pages(old, old + old_len, keep_old && shared.is_some());
        // The counts of the protected pages go with their entries, and stay
        // with the old ones too where those stay.
        let counts = if keep_old && shared.is_some() {
            let counts = self
                .rwp_frees
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner);
            counts
                .range(old..old + old_len)
                .map(|(&page, &count)| (page, count))
                .collect()
        } else {
            self.take_rwp_frees(old, old + old_len)
        };
        // The guard markers move with the page tables, and leave the old
        // range even when `MREMAP_DONTUNMAP` keeps it.
        let guards = self.clear_guards(old, old + old_len);
        let poisons = self.poisons.clear(old, old + old_len);
        // The moved VMA keeps its `userfaultfd` only if it took
        // `UFFD_FEATURE_EVENT_REMAP`; else its uffd-wp markers go, and its
        // pages' protection (`move_ptes`).
        let userfault = mapping
            .userfault
            .filter(|u| u.modes & Userfault::EVENT_REMAP != 0);
        let markers = self.uffd_markers.clear(old, old + old_len);
        // MREMAP_DONTUNMAP leaves the old range unlocked (`VMA_LOCKED_MASK`).
        if keep_old {
            self.split_at(old);
            self.split_at(old + old_len);
            for (_, m) in self.mappings.range_mut(old..old + old_len) {
                m.locked = None;
                // A whole VMA is left without its `anon_vma`, and takes
                // its page offset from its address again, as no page of it
                // is written (`dontunmap_complete`).
                if whole {
                    m.anon_vma = None;
                    if anonymous {
                        m.moved = 0;
                    }
                }
            }
        }
        if !keep_old && old_len > 0 {
            // `remap` moves pages of one VMA only, whose mapping at `old` it
            // found not sealed, and sealed mappings make VMAs of their own:
            // nothing here is sealed. Nor is it a part of memory that may not
            // be split ([`PageSource::splits`]): `remap` refused that before
            // the move with `MREMAP_FIXED` or `MREMAP_DONTUNMAP`, and the move
            // without either only grows, which such memory, a fixed mapping,
            // does not (`EFAULT`). So the unmap cannot fail.
            // `move_vma` keeps the peak it had before: the moved pages
            // counted twice for a moment are not a peak.
            let peak = self.peak_size;
            let unmapped = self.unmap_counted(GuestAddr(old), old_len);
            debug_assert!(unmapped.is_ok(), "{unmapped:?}");
            self.peak_size = peak;
        }
        if let Some(backing) = backing {
            self.backing.insert(
                to,
                FileBacking {
                    end: to + new_len,
                    shift: backing.shift.wrapping_add(old).wrapping_sub(to),
                    ..backing
                },
            );
            // MREMAP_DONTUNMAP left the old range empty: it reads its file.
            if keep_old && shared.is_none() {
                self.refill(old, old + old_len);
            }
        }
        if let Some(shared) = shared {
            let moved = SharedMapping {
                end: to + new_len,
                shift: shared.shift.wrapping_add(old).wrapping_sub(to),
                ..shared
            };
            // The VMA at its new place is a copy, opened (`copy_vma`).
            tell(&moved, true);
            self.shared.insert(to, moved);
        }
        self.mappings.insert(
            to,
            Mapping {
                start: GuestAddr(to),
                length: new_len,
                userfault,
                moved,
                ..mapping
            },
        );
        if userfault.is_some() {
            for (start, end) in markers {
                self.uffd_markers.add(start - old + to, end - old + to);
            }
        }
        let directory = self
            .directory
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        for (page, mut entry) in pages {
            // Its pages are soft-dirty (`move_soft_dirty_pte`), and stay
            // protected only with its `userfaultfd`.
            if userfault.is_none() {
                entry.marks.remove(Marks::WP);
                entry.marks.remove(Marks::RWP);
            }
            entry.soft_dirty = true;
            let (dir, slot) = page_index(page - old + to);
            directory.entry(dir).or_insert_with(PageTable::new).pages[slot] = Some(entry);
        }
        self.take_rwp_frees(to, to + new_len);
        if userfault.is_some() {
            let moved = counts
                .into_iter()
                .map(|(page, count)| (page - old + to, count));
            self.rwp_frees
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(moved);
        }
        let moved = self.resident_in(to, to + new_len);
        self.resident.fetch_add(moved, Ordering::Relaxed);
        for (start, end) in guards {
            self.add_guards(start - old + to, end - old + to);
        }
        for (start, end) in poisons {
            self.poisons.add(start - old + to, end - old + to);
        }
        // For both ranges: `remove` told of what the new one held before.
        if mapping.prot.contains(Prot::EXEC) {
            self.bump_code_generation();
        }
    }

    /// `mremap`, with Linux's checks in Linux's order: resizes the mapping
    /// at `addr`, growing it in place when the pages after it are free, else
    /// moving it as `how` allows. A range that grows, or moves but for
    /// `MREMAP_FIXED` with its own length ([`Self::pieces`]), must lie in one
    /// Linux VMA (`EFAULT`). A file mapping grows over more of its file,
    /// whose pages it reads on first touch. The caller may have `lock_limit` pages locked
    /// (RLIMIT_MEMLOCK, `u64::MAX` with `CAP_IPC_LOCK`): a locked VMA that
    /// grows or moves to another length takes the difference under it
    /// (`mlock_future_ok`, `EAGAIN`), once the VMA was found fit to remap
    /// and before the new range is looked at (`check_prep_vma`). `moves`
    /// takes from where to where, and how much, each of several VMAs moved,
    /// those before one that fails too, and nothing when it is one alone.
    pub fn remap_locking(
        &mut self,
        addr: GuestAddr,
        old_len: u64,
        new_len: u64,
        how: Remap,
        lock_limit: u64,
        moves: &mut Vec<(u64, u64, u64)>,
    ) -> Result<GuestAddr, Errno> {
        // PAGE_ALIGN wraps: a length in the last page becomes 0.
        let align = |len: u64| len.wrapping_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let (old_len, new_len) = (align(old_len), align(new_len));
        if addr.page_offset() != 0 || new_len == 0 || new_len > USER_ADDRESS_LIMIT {
            return Err(Errno::EINVAL);
        }
        // MREMAP_FIXED and MREMAP_DONTUNMAP both name a new address: the
        // target, or a hint for DONTUNMAP alone.
        let new_addr = (how.fixed || how.keep_old).then_some(how.new_addr.0);
        if let Some(to) = new_addr
            && (to > USER_ADDRESS_LIMIT - new_len
                || to % PAGE_SIZE != 0
                || !how.may_move
                || (how.keep_old && old_len != new_len)
                || (to < addr.0.wrapping_add(old_len) && addr.0 < to + new_len))
        {
            return Err(Errno::EINVAL);
        }
        // Room for the VMAs the call may make, asked before the VMA is
        // looked up and whether it moves or not
        // (`check_map_count_against_split_early`): for 2 by the unmaps of a
        // shrink and of a fixed target and 2 by the move, and for one more
        // with `MREMAP_DONTUNMAP`, which splits a locked VMA first. Nothing
        // before the move makes more than those 2, so `prep_move_vma`'s own
        // check never refuses after it. Linux 7.0 asks only a call that
        // names a new address, or a move.
        let room = if how.keep_old { 5 } else { 4 };
        if self.vmas_at_least(self.max_map_count() - room + 1) {
            return Err(Errno::ENOMEM);
        }
        let pieces = self.pieces(addr.0, old_len, new_len, &how);
        if pieces.is_empty() {
            let at = self.remap_one(addr, (old_len, new_len), how, lock_limit)?;
            self.moved(addr.0, at.0, (old_len, new_len), how.keep_old);
            return Ok(at);
        }
        for (i, &(from, len)) in pieces.iter().enumerate() {
            if !self.moves_with_others(from) {
                return Err(Errno::EFAULT);
            }
            let to = GuestAddr(how.new_addr.0 + (from - addr.0));
            // The first had its room above, where more is asked for than in
            // `prep_move_vma`, which asks it for each of the others once its
            // target is free.
            let (locked, sealed) = self
                .mapping_at(from)
                .map_or((false, false), |m| (m.locked.is_some(), m.sealed));
            let room = if how.keep_old && locked { 3 } else { 2 };
            if i > 0 && !sealed && self.vmas_at_least(self.max_map_count() - room + 1) {
                self.unmap(to, len)?;
                return Err(Errno::ENOMEM);
            }
            let how = Remap {
                new_addr: to,
                ..how
            };
            self.remap_one(GuestAddr(from), (len, len), how, lock_limit)?;
            self.moved(from, to.0, (len, len), how.keep_old);
            moves.push((from, to.0, len));
        }
        Ok(how.new_addr)
    }

    /// The VMAs, as their start and length within `[addr, addr + old_len)`,
    /// that an `mremap` moves one after another, each as far from the new
    /// address as it is from `addr`, with the gaps between and after them
    /// left as they are (`remap_move`): with `MREMAP_FIXED` and the length
    /// kept, where the VMA at `addr` ends before the range does. None for
    /// any other, which is of that one VMA.
    #[must_use]
    pub fn pieces(&self, addr: u64, old_len: u64, new_len: u64, how: &Remap) -> Vec<(u64, u64)> {
        let end = addr.saturating_add(old_len);
        let first = self.region_at(addr).map(|(_, end)| end);
        if !how.fixed || old_len != new_len || first.is_none_or(|first| first >= end) {
            return Vec::new();
        }
        let mut pieces = Vec::new();
        let mut at = addr;
        while at < end {
            let Some((_, stop)) = self.region_at(at) else {
                match self.mappings.range(at..end).next() {
                    Some((&next, _)) => at = next,
                    None => break,
                }
                continue;
            };
            let stop = stop.min(end);
            pieces.push((at, stop - at));
            at = stop;
        }
        pieces
    }

    /// Whether the VMA at `addr` may be one of several that an `mremap`
    /// moves (`vma_multi_allowed`): not one that a `userfaultfd` has, nor
    /// one whose file places its mappings itself.
    fn moves_with_others(&self, addr: u64) -> bool {
        self.mapping_at(addr).is_some_and(|m| m.userfault.is_none())
            && !self.shared_at(addr).is_some_and(|shared| {
                let source = shared.pages.source();
                source.is_some_and(|source| source.places())
            })
    }

    /// Ends the move of a range, whose lengths before and after `len` gives,
    /// from `from` to `to`.
    fn moved(&mut self, from: u64, to: u64, len: (u64, u64), keep_old: bool) {
        self.merged(to, to.saturating_add(len.1));
        // `copy_vma` does not merge what `MREMAP_DONTUNMAP` moves with
        // the VMA it leaves (Linux master, since its 838bb60dc215).
        if keep_old {
            if from.saturating_add(len.0) == to {
                self.keep_apart(to);
            }
            if to.saturating_add(len.1) == from {
                self.keep_apart(from);
            }
        }
    }

    /// [`Self::remap_locking`] of a range in the one VMA at `addr`, whose
    /// lengths are whole pages and whose arguments have been checked.
    fn remap_one(
        &mut self,
        addr: GuestAddr,
        (old_len, new_len): (u64, u64),
        how: Remap,
        lock_limit: u64,
    ) -> Result<GuestAddr, Errno> {
        let new_addr = (how.fixed || how.keep_old).then_some(how.new_addr.0);
        // A sealed VMA is not remapped (`check_prep_vma`).
        if self.mapping_at(addr.0).ok_or(Errno::EFAULT)?.sealed {
            return Err(Errno::EPERM);
        }
        // Whole huge pages, which are not grown (`align_hugetlb`).
        let page_size = self.page_size_at(addr.0);
        let (old_len, new_len) = if page_size == PAGE_SIZE {
            (old_len, new_len)
        } else {
            let align = |len: u64| len.checked_next_multiple_of(page_size);
            match (align(old_len), align(new_len)) {
                (Some(old), Some(new))
                    if new <= old && (addr.0 | how.new_addr.0).is_multiple_of(page_size) =>
                {
                    (old, new)
                }
                _ => return Err(Errno::EINVAL),
            }
        };
        if new_addr.is_none() && new_len <= old_len {
            if new_len < old_len {
                self.unmap(GuestAddr(addr.0 + new_len), old_len - new_len)?;
            }
            return Ok(addr);
        }
        let shared = self.shared_at(addr.0).is_some();
        if old_len == 0 && !shared {
            return Err(Errno::EINVAL);
        }
        // A fixed mapping (the rings of AIO and `io_uring`) neither stays
        // behind a move (`check_prep_vma`)...
        let source = self
            .shared_at(addr.0)
            .and_then(|shared| shared.pages.source().cloned())
            .or_else(|| self.private_special(addr.0).cloned());
        let fixed = source.as_ref().is_some_and(|source| source.fixed());
        if how.keep_old && fixed {
            return Err(Errno::EINVAL);
        }
        // Where a move goes: for a file that may have huge folios, shared
        // or private, at the 2 MiB boundary its offset at `addr` agrees
        // with, as `vrm_set_new_addr` asks the file
        // (`shmem_get_unmapped_area`).
        let huge = self
            .shared_at(addr.0)
            .and_then(|shared| {
                shared
                    .pages
                    .source()
                    .map(|source| (source.clone(), shared.shift))
            })
            .or_else(|| {
                self.backing_at(addr.0)
                    .map(|backing| (backing.source.clone(), backing.shift))
            })
            .filter(|(source, _)| source.huge_placement())
            .map(|(_, shift)| addr.0.wrapping_add(shift) & (BLOCK_SIZE - 1));
        // Private anonymous memory moved without a hint to a length of
        // whole 2 MiB goes where transparent huge pages fit it
        // (`__get_unmapped_area`'s `thp_get_unmapped_area_vmflags`).
        let anonymous = self.shared_at(addr.0).is_none() && self.backing_at(addr.0).is_none();
        let free_for = |data: &Self, len: u64, hinted: bool| match huge {
            Some(offset) => data.aligned_area(len, BLOCK_SIZE, offset, false),
            None if anonymous && !hinted && len.is_multiple_of(BLOCK_SIZE) => data
                .thp_area(len, None, 0, false)
                .or_else(|| data.find_free(len)),
            None => data.find_free(len),
        };
        // A shrink may cross the end of the VMA: only what stays must not.
        let kept = old_len.min(new_len);
        let (_, region_end) = self.region_at(addr.0).ok_or(Errno::EFAULT)?;
        if kept > region_end - addr.0 {
            return Err(Errno::EFAULT);
        }
        // ...nor grows.
        if new_len > old_len && fixed {
            return Err(Errno::EFAULT);
        }
        // Only what grows asks room: Linux takes a shrink's length as the
        // old one there and is done before it asks.
        let delta = new_len.saturating_sub(old_len) / PAGE_SIZE;
        if delta > 0
            && self.mapping_at(addr.0).is_some_and(|m| m.locked.is_some())
            && delta.saturating_add(self.locked_pages()) > lock_limit
        {
            return Err(Errno::EAGAIN);
        }
        // What the memory's own `mremap` refuses comes once the target is
        // free and what a shrink drops is gone, as Linux's `move_vma` asks
        // it after moving the pages, and moves them back.
        let moves = |length: u64| source.as_ref().is_none_or(|source| source.moves(length));
        // A move or growth of charged memory charges against overcommit
        // (`vrm_calc_charge`), refused with `ENOMEM`.
        let charged = self
            .mapping_at(addr.0)
            .is_some_and(|m| m.account && self.shared_at(addr.0).is_none());
        let mut overcommit = how.overcommit;
        let mut charge = |pages: u64| {
            if !charged || overcommit.take(pages) {
                Ok(())
            } else {
                Err(Errno::ENOMEM)
            }
        };
        let old_end = addr.0 + old_len;
        if let Some(hint) = new_addr {
            let to = if how.fixed {
                self.unmap(GuestAddr(hint), new_len)?;
                hint
            } else if hint != 0 && !self.overlaps(hint, hint + new_len) {
                hint
            } else {
                free_for(self, new_len, hint != 0).ok_or(Errno::ENOMEM)?
            };
            if old_len > new_len {
                self.unmap(GuestAddr(addr.0 + new_len), old_len - new_len)?;
            }
            // `security_mmap_addr`, as `vrm_set_new_addr` asks it: the
            // target is unmapped and the source shrunk by then.
            if to < self.min_addr() && !how.low {
                return Err(Errno::EPERM);
            }
            // Moving a part of memory that may not be split
            // (`prep_move_vma`).
            if self.refuses_split(addr.0) || self.refuses_split(addr.0 + kept) {
                return Err(Errno::EINVAL);
            }
            // `MREMAP_DONTUNMAP` charges the whole new range, any other
            // move what it grows by (`vrm_calc_charge`): none once it
            // shrank, where Linux 7.0 charges what the shrink dropped.
            charge(if how.keep_old {
                new_len / PAGE_SIZE
            } else {
                new_len.saturating_sub(old_len) / PAGE_SIZE
            })?;
            if !moves(new_len) {
                return Err(Errno::EINVAL);
            }
            self.move_region(addr.0, kept, to, new_len, how.keep_old);
            self.moved_special(source.as_deref(), to);
            return Ok(GuestAddr(to));
        }
        let new_end = addr
            .0
            .checked_add(new_len)
            .filter(|&end| end <= USER_ADDRESS_LIMIT);
        if old_len > 0
            && old_end == region_end
            && let Some(new_end) = new_end
            && !self.overlaps(old_end, new_end)
        {
            charge(delta)?;
            let last = *self.mapping_at(old_end - 1).ok_or(Errno::EFAULT)?;
            self.mappings.insert(
                old_end,
                Mapping {
                    start: GuestAddr(old_end),
                    length: new_end - old_end,
                    ..last
                },
            );
            if let Some((_, entry)) = self.shared.range_mut(..old_end).next_back()
                && entry.end == old_end
            {
                entry.end = new_end;
            }
            // A grown file mapping reads the file further on.
            if let Some((_, entry)) = self.backing.range_mut(..old_end).next_back()
                && entry.end == old_end
            {
                entry.end = new_end;
            }
            self.code_changed(old_end, new_end);
            return Ok(addr);
        }
        if !how.may_move {
            return Err(Errno::ENOMEM);
        }
        let to = free_for(self, new_len, false).ok_or(Errno::ENOMEM)?;
        charge(delta)?;
        if !moves(new_len) {
            return Err(Errno::EINVAL);
        }
        self.move_region(addr.0, old_len, to, new_len, false);
        self.moved_special(source.as_deref(), to);
        Ok(GuestAddr(to))
    }

    /// What the memory `source` of a VMA moved to `to` keeps of it (its
    /// `vm_special_mapping`'s `mremap`): the vDSO's new place.
    fn moved_special(&mut self, source: Option<&dyn PageSource>, to: u64) {
        if source.is_some_and(|source| source.vdso()) {
            self.vdso = Some(to);
        }
    }

    /// `mseal(addr, len)` of a range that every page of which is mapped
    /// (else ENOMEM, and nothing is sealed): its mappings are split at its
    /// ends and sealed, as Linux's `mseal_range` seals its VMAs.
    pub fn seal(&mut self, addr: GuestAddr, len: u64) -> Result<(), Errno> {
        let end = checked_range(addr, len)?;
        if !self.covers(addr, len)? {
            return Err(Errno::ENOMEM);
        }
        // VMA by VMA (`mseal_apply`): one not yet sealed that would split
        // past `vm.max_map_count` is `ENOMEM`, and one that may not be split
        // where the range ends in it `EINVAL`, after those before.
        let starts: Vec<u64> = self
            .mappings_in(addr.0, end)
            .iter()
            .map(|m| m.start.0)
            .collect();
        for start in starts {
            let Some(&m) = self.mappings.get(&start) else {
                continue;
            };
            if m.sealed {
                continue;
            }
            let (from, to) = (start.max(addr.0), m.end().min(end));
            self.split_room(addr.0, end, from, |m| Mapping { sealed: true, ..*m })?;
            if self.splits_refused(&m, addr.0, end) {
                return Err(Errno::EINVAL);
            }
            self.split_at(from);
            self.split_at(to);
            for (_, m) in self.mappings.range_mut(from..to) {
                m.sealed = true;
            }
            self.split_unmergeable_shared_where_changed(from);
            self.split_unmergeable_shared_where_changed(to);
        }
        Ok(())
    }

    /// What `MADV_REMOVE` of `[addr, end)` frees, VMA by VMA as Linux's
    /// `madvise_walk_vmas` goes, as Linux's `madvise_remove` checks each:
    /// memory of no file is `EINVAL`, and a VMA that is not shared or may
    /// not be written (`VM_MAYWRITE`) `EACCES`; the walk stops at the first
    /// of those. Whether the range has a hole, which is `ENOMEM` after the
    /// rest, comes with them.
    fn removals(&self, addr: u64, end: u64) -> (Vec<Result<Removal, Errno>>, bool) {
        let mut found = Vec::new();
        let mut covered = addr;
        let mut hole = false;
        for (&start, m) in self.mappings.range(..end).filter(|(_, m)| m.end() > addr) {
            hole |= start > covered;
            covered = covered.max(m.end());
            let (from, to) = (start.max(addr), m.end().min(end));
            let removal = match self.shared_at(start) {
                Some(shared) if shared.may_write => Ok(Removal {
                    pages: shared.pages.clone(),
                    offset: from.wrapping_add(shared.shift),
                    len: to - from,
                }),
                Some(_) => Err(Errno::EACCES),
                None if matches!(m.kind, MappingKind::File | MappingKind::ElfSegment)
                    || self.backing_at(start).is_some() =>
                {
                    Err(Errno::EACCES)
                }
                None => Err(Errno::EINVAL),
            };
            let failed = removal.is_err();
            found.push(removal);
            if failed {
                return (found, false);
            }
        }
        (found, hole || covered < end)
    }

    /// `madvise` of `advice` over `[addr, end)`, as Linux's
    /// `madvise_walk_vmas` changes the flags of its VMAs in turn: a VMA that
    /// may not take the advice ends it with `EINVAL`, after those before
    /// it; a hole in the range is `ENOMEM` once the rest has it. Only
    /// private anonymous memory takes `MADV_WIPEONFORK` (Linux's VMA of no
    /// file and not shared), memory core mm does not back takes no
    /// `MADV_DOFORK` or `MADV_DODUMP`, droppable memory no `MADV_KEEPONFORK`
    /// or `MADV_DODUMP`, and a VMA whose flags change but may not be split
    /// is taken whole or not at all.
    pub fn advise_flags(&mut self, addr: u64, end: u64, advice: FlagAdvice) -> Result<(), Errno> {
        let starts: Vec<u64> = self
            .mappings
            .range(..end)
            .filter(|(_, m)| m.end() > addr)
            .map(|(&start, _)| start)
            .collect();
        let mut covered = addr;
        let mut hole = false;
        for start in starts {
            let Some(&m) = self.mappings.get(&start) else {
                continue;
            };
            hole |= m.start.0 > covered;
            covered = covered.max(m.end());
            // A loaded program's segments have a file (Linux's `vm_file`).
            if advice == FlagAdvice::WipeOnFork
                && (matches!(m.kind, MappingKind::File | MappingKind::ElfSegment)
                    || self.shared_at(start).is_some()
                    || self.backing_at(start).is_some())
            {
                return Err(Errno::EINVAL);
            }
            // Memory core mm does not back is neither copied into a child
            // nor dumped again (`VM_SPECIAL` in Linux 7.0, not
            // `vma_is_mm_backed` in master: the same for every memory here),
            // but for hugetlbfs's, which may be dumped.
            let huge = self.page_size_at(start) != PAGE_SIZE;
            if (advice == FlagAdvice::DoFork || advice == FlagAdvice::DoDump && !huge)
                && self.special(start)
            {
                return Err(Errno::EINVAL);
            }
            // Droppable memory is wiped in a child and never dumped, for
            // good.
            if matches!(advice, FlagAdvice::KeepOnFork | FlagAdvice::DoDump) && m.droppable {
                return Err(Errno::EINVAL);
            }
            // One that is never dumped keeps its flags.
            if advice == FlagAdvice::DontDump
                && self
                    .private_special(start)
                    .is_some_and(|source| source.vma_flags(0) & vm::DONTDUMP != 0)
            {
                continue;
            }
            let ksm = self.ksm_compatible(&m);
            let advise = |m: &mut Mapping| match advice {
                FlagAdvice::DontFork => m.dont_fork = true,
                FlagAdvice::DoFork => m.dont_fork = false,
                FlagAdvice::WipeOnFork => m.wipe_on_fork = true,
                FlagAdvice::KeepOnFork => m.wipe_on_fork = false,
                FlagAdvice::DontDump => m.dont_dump = true,
                FlagAdvice::DoDump => m.dont_dump = false,
                FlagAdvice::Read(hint) => m.read_hint = hint,
                FlagAdvice::HugePages(huge) => m.huge_pages = Some(huge),
                // KSM leaves what it may not merge as it is
                // ([`Self::ksm_compatible`]).
                FlagAdvice::Mergeable(on) => m.mergeable = on && (m.mergeable || ksm),
            };
            let (from, to) = (start.max(addr), m.end().min(end));
            // A VMA whose flags change is split, unless its memory may not
            // be (`madvise_update_vma`).
            let mut advised = m;
            advise(&mut advised);
            // A split past `vm.max_map_count` is `EAGAIN`, as
            // `madvise_vma_behavior` gives every `ENOMEM` of its VMA's.
            self.split_room(addr, end, from, |m| {
                let mut m = *m;
                advise(&mut m);
                m
            })
            .map_err(Self::advice_error)?;
            if advised != m && self.splits_refused(&m, addr, end) {
                return Err(Errno::EINVAL);
            }
            self.split_at(from);
            self.split_at(to);
            for (_, m) in self.mappings.range_mut(from..to) {
                advise(m);
            }
            self.split_unmergeable_shared_where_changed(from);
            self.split_unmergeable_shared_where_changed(to);
        }
        if hole || covered < end {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        }
    }

    /// `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME)` of `[addr, end)`, as
    /// Linux's `madvise_set_anon_name` walks its VMAs in turn: each takes
    /// `name` (none clears it), split where the range starts and ends
    /// within it, which keeps every other state of it (its lock, its
    /// `userfaultfd`); one with a file but shared anonymous memory ends it
    /// with `EBADF` (`vma_is_anon_shmem`), after those before it, and one
    /// that may not be split there with `EINVAL`; a special mapping has no
    /// file (it takes the name, and shows its own); a hole in
    /// the range is `ENOMEM` once the rest has it.
    pub fn set_anon_name(&mut self, addr: u64, end: u64, name: Option<&[u8]>) -> Result<(), Errno> {
        // The name's id, taken only once a mapping is to hold it: a call
        // that names nothing (EBADF, ENOMEM first) leaves no new name.
        let mut id = name.and_then(|name| self.anon_names.known(name));
        let starts: Vec<u64> = self
            .mappings
            .range(..end)
            .filter(|(_, m)| m.end() > addr)
            .map(|(&start, _)| start)
            .collect();
        let mut covered = addr;
        let mut hole = false;
        for start in starts {
            let Some(&m) = self.mappings.get(&start) else {
                continue;
            };
            hole |= m.start.0 > covered;
            covered = covered.max(m.end());
            // Only anonymous memory is named: a loaded program's segments
            // and a file's mappings have a file (`vm_file`), and so has shared
            // memory of a file, where shared anonymous memory's is shmem's.
            let file = self.private_special(start).is_none()
                && (matches!(m.kind, MappingKind::File | MappingKind::ElfSegment)
                    || self.backing_at(start).is_some())
                || self
                    .shared_at(start)
                    .is_some_and(|shared| shared.pages.source.is_some());
            if file {
                return Err(Errno::EBADF);
            }
            if m.anon_name == id && (name.is_none() || id.is_some()) {
                continue;
            }
            // A split past `vm.max_map_count` is `EAGAIN`, as
            // `madvise_vma_behavior` gives every `ENOMEM` of its VMA's. A
            // name not yet given any mapping differs from every one.
            let named = id.or(name.map(|_| AnonName(u32::MAX)));
            self.split_room(addr, end, start.max(addr), |m| Mapping {
                anon_name: named,
                ..*m
            })
            .map_err(Self::advice_error)?;
            if self.splits_refused(&m, addr, end) {
                return Err(Errno::EINVAL);
            }
            if let Some(name) = name
                && id.is_none()
            {
                let mappings = &self.mappings;
                id = Some(self.anon_names.intern(name, || {
                    mappings.values().filter_map(|m| m.anon_name).collect()
                }));
            }
            let (from, to) = (start.max(addr), m.end().min(end));
            self.split_at(from);
            self.split_at(to);
            for (_, m) in self.mappings.range_mut(from..to) {
                m.anon_name = id;
            }
        }
        if hole || covered < end {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        }
    }

    /// The mappings that overlap `[start, end)`.
    fn mappings_in(&self, start: u64, end: u64) -> Vec<Mapping> {
        // From the one that holds `start`, or the first after it: those
        // wholly below, which may be many, are not looked at.
        let from = self
            .mappings
            .range(..=start)
            .next_back()
            .map_or(start, |(&at, _)| at);
        self.mappings
            .range(from..end)
            .filter(|(_, m)| m.end() > start)
            .map(|(_, m)| *m)
            .collect()
    }

    /// Whether a `userfaultfd` may register `m` with `modes`, as Linux's
    /// `vma_can_userfault` allows anonymous memory and shmem: private
    /// memory of no file; shared memory of none (`MAP_SHARED |
    /// MAP_ANONYMOUS`), which Linux keeps in shmem; and a shared or private
    /// mapping of a shmem file ([`PageSource::shmem`]: a memfd), not
    /// System V shared memory, whose VMAs are not shmem's. Only shmem takes
    /// [`Userfault::WP`]. With [`Userfault::WP_ASYNC`], [`Userfault::WP`]
    /// alone takes any memory, as `vma_can_userfault` allows any memory
    /// type when `wp_async` and `VM_UFFD_WP` is the only mode.
    /// Memory core mm does not back itself (`vma_is_mm_backed`: a special
    /// mapping, but not hugetlb's) and droppable memory take none, before
    /// all else.
    fn userfault_capable(&self, m: &Mapping, modes: u8) -> bool {
        let start = m.start.0;
        if m.droppable || (self.special(start) && self.page_size_at(start) == PAGE_SIZE) {
            return false;
        }
        let kinds = Userfault::MISSING | Userfault::PROTECTS | Userfault::MINOR;
        if modes & Userfault::WP_ASYNC != 0 && modes & kinds == Userfault::WP {
            return true;
        }
        if self.shmem_at(m.start.0) {
            return true;
        }
        modes & Userfault::MINOR == 0
            && self.shared_at(m.start.0).is_none()
            && self.backing_at(m.start.0).is_none()
            && matches!(
                m.kind,
                MappingKind::Anonymous | MappingKind::Stack | MappingKind::Heap
            )
    }

    /// Whether the mapping at `page` is shmem's (Linux's `vma_is_shmem`):
    /// shared memory of no file, or a shared or private mapping of a shmem
    /// file ([`PageSource::shmem`]).
    fn shmem_at(&self, page: u64) -> bool {
        match self.shared_at(page) {
            Some(shared) => shared.pages.source.as_ref().is_none_or(|s| s.shmem()),
            None => self.backing_at(page).is_some_and(|backing| {
                backing.source.shmem()
                    && self
                        .mapping_at(page)
                        .is_some_and(|m| m.kind == MappingKind::File)
            }),
        }
    }

    /// Whether shmem's page cache has the page at `page` of a mapping of
    /// its file (`filemap_get_entry` finds a folio): a mapping of it
    /// brought the page in, or the file holds it ([`PageSource::holds`]).
    fn shmem_holds(&self, page: u64) -> bool {
        self.cache_at(page)
            .is_some_and(|(pages, shift)| pages.has(page.wrapping_add(shift)))
            || self
                .file_at(page)
                .is_some_and(|(source, offset)| source.holds(offset))
    }

    /// Whether `page`, if it has no entry, is write-protected: it has a
    /// uffd-wp marker ([`Self::uffd_markers`]), of a mapping registered for
    /// [`Userfault::WP`], as Linux's `pte_marker_handle_uffd_wp` clears a
    /// marker left over from a registration that ended.
    fn uffd_marked(&self, page: u64) -> bool {
        self.uffd_markers.contains(page)
            && self
                .mapping_at(page)
                .and_then(|m| m.userfault)
                .is_some_and(|u| u.modes & Userfault::WP != 0)
    }

    /// Whether the mapping at `page` is registered for [`Userfault::WP`]
    /// (Linux's `VM_UFFD_WP`), without which an entry's mark protects
    /// nothing.
    fn wp_registered(&self, page: u64) -> bool {
        self.mapping_at(page)
            .and_then(|m| m.userfault)
            .is_some_and(|u| u.modes & Userfault::WP != 0)
    }

    /// Whether an access to the page at `page`, whose entry is `p`, waits
    /// for the `userfaultfd`: `UFFDIO_RWPROTECT` protected it, its mapping
    /// lets some access through (`vma_is_accessible`), and the page is
    /// still the file's ([`Self::rwp_gone`]).
    fn rwp_waits(&self, page: u64, p: &Page) -> bool {
        p.marks.has(Marks::RWP)
            && !self.rwp_gone(page, p)
            && self.mapping_at(page).is_some_and(|m| m.prot != Prot::NONE)
    }

    /// Whether the file let go of the page that the entry `p` at `page`
    /// shows since `UFFDIO_RWPROTECT` protected it, by a truncation or a
    /// hole punched: Linux drops the entry then, and the protection with it,
    /// as there is no marker for it. A private copy goes with a truncation
    /// alone (`unmap_mapping_range`'s `even_cows`).
    fn rwp_gone(&self, page: u64, p: &Page) -> bool {
        p.marks.has(Marks::RWP)
            && if p.cache || self.shared_at(page).is_some() {
                self.cache_at(page).is_some_and(|(pages, shift)| {
                    pages.frees(page.wrapping_add(shift)) != self.rwp_frees_at(page)
                })
            } else {
                self.file_at(page).is_some_and(|(source, offset)| {
                    source
                        .shrunk_since(p.shrinks)
                        .is_some_and(|size| offset >= size.div_ceil(PAGE_SIZE) * PAGE_SIZE)
                })
            }
    }

    /// The memory of the shared mapping or the page cache of the file's
    /// mapping at `page`, with what to add to an address there for its key.
    fn cache_at(&self, page: u64) -> Option<(&SharedPages, u64)> {
        match self.shared_at(page) {
            Some(shared) => Some((&shared.pages, shared.shift)),
            None => self
                .backing_at(page)
                .and_then(|backing| Some((backing.cache.as_ref()?, backing.shift))),
        }
    }

    /// [`Self::rwp_frees`] of the page at `page`.
    fn rwp_frees_at(&self, page: u64) -> u64 {
        let counts = self
            .rwp_frees
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        counts.get(&page).copied().unwrap_or_default()
    }

    /// Takes the pages of `[start, end)` out of [`Self::rwp_frees`], as their
    /// entries go or lose [`Marks::RWP`], and gives what they had.
    fn take_rwp_frees(&mut self, start: u64, end: u64) -> BTreeMap<u64, u64> {
        let counts = self
            .rwp_frees
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        if counts.is_empty() {
            return BTreeMap::new();
        }
        let mut taken = counts.split_off(&start);
        counts.append(&mut taken.split_off(&end));
        taken
    }

    /// Takes the protection of [`Self::rwp_gone`] off an entry. An entry
    /// with no [`Marks::RWP`], as nearly every one is, costs no more than
    /// the test of its byte of marks.
    #[inline(always)]
    fn drop_gone_rwp(&self, entry: &mut Option<Page>, page: u64) {
        if let Some(p) = entry
            && p.marks.has(Marks::RWP)
        {
            self.drop_gone_rwp_marked(p, page);
        }
    }

    /// [`Self::drop_gone_rwp`] for an entry with [`Marks::RWP`].
    #[cold]
    fn drop_gone_rwp_marked(&self, p: &mut Page, page: u64) {
        if self.rwp_gone(page, p) {
            p.marks.remove(Marks::RWP);
            let mut counts = self
                .rwp_frees
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            counts.remove(&page);
        }
    }

    /// Whether a write to the page at `page`, if `UFFDIO_WRITEPROTECT`
    /// protected it, clears the protection rather than faulting: its
    /// mapping is registered for [`Userfault::WP`] by a `userfaultfd` with
    /// [`Userfault::WP_ASYNC`] (Linux's `userfaultfd_wp_async`).
    fn wp_async(&self, page: u64) -> bool {
        self.mapping_at(page)
            .and_then(|m| m.userfault)
            .is_some_and(|u| {
                u.modes & (Userfault::WP | Userfault::WP_ASYNC)
                    == Userfault::WP | Userfault::WP_ASYNC
            })
    }

    /// Whether the mapping at `page` is anonymous memory as Linux's
    /// `vma_is_anonymous` has it: private memory of no file, whose discard
    /// drops its uffd-wp markers.
    fn anonymous_at(&self, page: u64) -> bool {
        self.shared_at(page).is_none()
            && self.backing_at(page).is_none()
            && self.mapping_at(page).is_some_and(|m| {
                matches!(
                    m.kind,
                    MappingKind::Anonymous | MappingKind::Stack | MappingKind::Heap
                )
            })
    }

    /// Leaves a uffd-wp marker on each page of `[start, end)` whose entry
    /// is write-protected, before the entries go, as Linux's
    /// `zap_install_uffd_wp_if_needed` does for memory that is not
    /// anonymous, and none on one whose entry is not (a write with
    /// [`Userfault::WP_ASYNC`] cleared it); anonymous memory loses its
    /// markers.
    fn keep_uffd_markers(&mut self, start: u64, end: u64) {
        if self.anonymous_at(start) {
            self.uffd_markers.clear(start, end);
            return;
        }
        let mut protected = Vec::new();
        let mut unprotected = Vec::new();
        {
            let directory = self.read_directory();
            for (&dir, table) in directory.range(
                start / PAGE_SIZE / ENTRIES_PER_TABLE
                    ..=end.saturating_sub(1) / PAGE_SIZE / ENTRIES_PER_TABLE,
            ) {
                for (slot, entry) in table.pages.iter().enumerate() {
                    let page = (dir * ENTRIES_PER_TABLE + slot as u64) * PAGE_SIZE;
                    if page < start || page >= end {
                        continue;
                    }
                    match entry {
                        Some(p) if p.marks.has(Marks::WP) => protected.push(page),
                        Some(_) => unprotected.push(page),
                        None => {}
                    }
                }
            }
        }
        for page in protected {
            self.uffd_markers.add(page, page + PAGE_SIZE);
        }
        for page in unprotected {
            self.uffd_markers.clear(page, page + PAGE_SIZE);
        }
    }

    /// The `userfaultfd` an access to `page` waits for, and why: a missing
    /// page ([`Self::userfault_missing`]), or one of shmem that the
    /// mapping registered for minor faults has no entry for, though the
    /// page cache has it, as `shmem_get_folio_gfp` finds the folio and
    /// `userfaultfd_minor`, past the end of the file first.
    fn userfault_waits(&self, directory: &Directory, page: u64) -> Option<(u64, UserfaultReason)> {
        if let Some(context) = self.userfault_missing(directory, page) {
            return Some((context, UserfaultReason::Missing));
        }
        let registration = self
            .mapping_at(page)?
            .userfault
            .filter(|u| u.modes & Userfault::MINOR != 0)?;
        if lookup(directory, page).is_some()
            || self.poisoned(page)
            || self.past_file_end(page)
            || !self.shmem_holds(page)
        {
            return None;
        }
        Some((registration.context, UserfaultReason::Minor))
    }

    /// The `userfaultfd` an access to `page` waits for: the page is of a
    /// mapping registered for missing pages, and has none, as Linux's
    /// `do_anonymous_page` and `shmem_get_folio_gfp` find it: private
    /// memory nothing touched since it was mapped or discarded, or shared
    /// memory with no page there in any mapping of it.
    fn userfault_missing(&self, directory: &Directory, page: u64) -> Option<u64> {
        let registration = self
            .mapping_at(page)?
            .userfault
            .filter(|u| u.modes & Userfault::MISSING != 0)?;
        if lookup(directory, page).is_some() || self.poisoned(page) {
            return None;
        }
        // A file's page past its end is SIGBUS first, as
        // `shmem_get_folio_gfp` gives `EINVAL` before it waits.
        if self.past_file_end(page) || self.shmem_holds(page) {
            return None;
        }
        Some(registration.context)
    }

    /// The `userfaultfd` an access to the page at `addr` waits for
    /// ([`Self::userfault_waits`]).
    pub fn userfault_at(&self, addr: GuestAddr) -> Option<u64> {
        let page = addr.page_align_down().0;
        self.userfault_waits(&self.read_directory(), page)
            .map(|(context, _)| context)
    }

    /// The `userfaultfd` a failed access to `addr` (a write with `write`,
    /// a fetch with `fetch`) waits for, and whether for a write-protected
    /// page: a write the mapping's protection permits to a page
    /// `UFFDIO_WRITEPROTECT` protected, as Linux's `do_wp_page` finds
    /// `userfaultfd_pte_wp`; an access it permits to a page
    /// `UFFDIO_RWPROTECT` protected (`do_uffd_rwp`); else an access the
    /// page's protection permits, of a page with no guard, that
    /// [`Self::userfault_at`] waits for. Any other is the CPU's fault, as Linux's `do_user_addr_fault` sends
    /// SIGSEGV for an `access_error` before it handles the fault.
    pub fn userfault_for(
        &self,
        addr: GuestAddr,
        write: bool,
        fetch: bool,
    ) -> Option<(u64, UserfaultReason)> {
        let page = addr.page_align_down().0;
        let access = if fetch {
            Access::Fetch
        } else if write {
            Access::Write
        } else {
            Access::Read
        };
        let directory = self.read_directory();
        if self.guarded(page) {
            return None;
        }
        if access == Access::Write
            && let Some(mapping) = self.mapping_at(page)
            && let Some(registration) = mapping.userfault
            && registration.modes & Userfault::WP != 0
            && registration.modes & Userfault::WP_ASYNC == 0
            && mapping.prot.contains(Prot::WRITE)
            && lookup(&directory, page).is_some_and(|p| p.marks.has(Marks::WP))
        {
            return Some((registration.context, UserfaultReason::Protected));
        }
        let entry = lookup(&directory, page);
        if let Some(mapping) = self.mapping_at(page)
            && let Some(registration) = mapping.userfault
            && access.permitted(mapping.prot)
            && entry.is_some_and(|p| self.rwp_waits(page, p))
        {
            return Some((registration.context, UserfaultReason::Accessed));
        }
        if !self
            .prot_at(&directory, page)
            .is_some_and(|prot| access.permitted(prot))
        {
            return None;
        }
        // A page with a uffd-wp marker faults in as a missing one does
        // (`handle_pte_marker`, `do_pte_missing`), and its new entry is
        // write-protected: the write faults again, to the `userfaultfd`
        // ([`AddressSpace::userfault_for`] makes the entry).
        self.userfault_waits(&directory, page).or_else(|| {
            let registration = self.mapping_at(page)?.userfault?;
            (access == Access::Write
                && registration.modes & Userfault::WP_ASYNC == 0
                && lookup(&directory, page).is_none()
                && self.uffd_marked(page)
                && !self.past_file_end(page))
            .then_some((registration.context, UserfaultReason::Protected))
        })
    }

    /// Makes the write-protected entry of a page with a uffd-wp marker,
    /// which a write to it faults in first ([`Self::userfault_for`]), as
    /// Linux's `do_anonymous_page` and `set_pte_range` make it with
    /// `pte_mkuffd_wp`.
    fn userfault_fault_in(&mut self, addr: GuestAddr) {
        let page = addr.page_align_down().0;
        let Some(prot) = self.mapping_at(page).map(|m| m.prot) else {
            return;
        };
        if lookup(&self.read_directory(), page).is_some() || !self.uffd_marked(page) {
            return;
        }
        let mut entry = self.fresh(page, prot);
        entry.marks = Marks::WP;
        self.recount(page, None, Some(&entry));
        let (dir, slot) = page_index(page);
        self.write_directory()
            .entry(dir)
            .or_insert_with(PageTable::new)
            .pages[slot] = Some(entry);
    }

    /// Ends the read-write protection of the page at `addr`, as Linux's
    /// `do_uffd_rwp` restores its entry for an access when the
    /// `userfaultfd` has `UFFD_FEATURE_RWP_ASYNC`. No instruction decoded
    /// from the page needs to be dropped, as it may run again.
    pub fn userfault_rwp_end(&mut self, addr: GuestAddr) {
        let page = addr.page_align_down().0;
        // No [`ThreadTlb`] keeps the entry as it was.
        self.code.bump_epoch();
        self.for_populated_at(page, page + PAGE_SIZE, |_, entry| {
            if let Some(p) = entry {
                p.marks.remove(Marks::RWP);
            }
        });
        self.take_rwp_frees(page, page + PAGE_SIZE);
    }

    /// Sets or clears the write protection of the pages of `[start, end)`,
    /// or clears their read-write protection, as Linux's `uffd_wp_range`
    /// changes the entries: those that have one and, with `markers`, those that have none, which get a uffd-wp
    /// marker unless they have a guard or a poison marker
    /// (`change_pte_range`). The end of the protection drops the markers.
    /// The space's epoch has moved on, so no [`ThreadTlb`] keeps an entry
    /// from before.
    fn userfault_mark(&mut self, start: u64, end: u64, protect: bool, markers: bool) {
        self.for_populated(start, end, |entry| {
            if let Some(page) = entry {
                page.marks = Marks::when(protect, Marks::WP);
            }
        });
        self.take_rwp_frees(start, end);
        if !protect {
            self.uffd_markers.clear(start, end);
        } else if markers {
            self.uffd_markers.add(start, end);
            let taken: Vec<(u64, u64)> = self
                .guards
                .within(start, end)
                .into_iter()
                .chain(self.poisons.within(start, end))
                .collect();
            for (from, to) in taken {
                self.uffd_markers.clear(from, to);
            }
        }
    }

    /// `UFFDIO_REGISTER` of `[start, end)` for the `userfaultfd` `context`
    /// with `modes`, as Linux's `userfaultfd_register`: the range must
    /// overlap a VMA (`EINVAL`), and each VMA it overlaps in turn must be
    /// one a `userfaultfd` may register with them (`EINVAL`), one that may
    /// become writable (`EPERM`, Linux's `VM_MAYWRITE`) and one that no other
    /// `userfaultfd` registered, nor this one for a [`Userfault::WP`] or
    /// [`Userfault::RWP`] that `modes` lacks, which only an unregistering
    /// takes away (`EBUSY`). Then the part of each in the range takes the modes in place of its own,
    /// unless they are the same, and the waits of one that loses a mode end.
    /// One that would split past `vm.max_map_count` ends it, after those
    /// before it ([`Reregistered::refused`]).
    pub fn userfault_register(
        &mut self,
        start: u64,
        end: u64,
        context: u64,
        modes: u8,
    ) -> Result<Reregistered, Errno> {
        let pieces = self.mappings_in(start, end);
        if pieces.is_empty() {
            return Err(Errno::EINVAL);
        }
        for m in &pieces {
            // Read-write protection is refused where `mprotect` forbids every
            // access already; one that comes later leaves the registration.
            if !self.userfault_capable(m, modes)
                || (modes & Userfault::RWP != 0 && m.prot == Prot::NONE)
            {
                return Err(Errno::EINVAL);
            }
            if self
                .shared_at(m.start.0)
                .is_some_and(|shared| !shared.may_write)
            {
                return Err(Errno::EPERM);
            }
            if m.userfault.is_some_and(|u| {
                u.context != context || u.modes & Userfault::PROTECTS & !modes != 0
            }) {
                return Err(EBUSY);
            }
        }
        if modes & Userfault::RWP != 0 {
            RWP_REGISTERED.store(true, Ordering::SeqCst);
        }
        USERFAULT_REGISTERED.store(true, Ordering::SeqCst);
        let registration = Userfault { context, modes };
        let mut done = Reregistered::default();
        for &m in &pieces {
            if m.userfault == Some(registration) {
                continue;
            }
            let (from, to) = (m.start.0.max(start), m.end().min(end));
            if let Err(e) = self.split_room(start, end, from, |m| Mapping {
                userfault: Some(registration),
                ..*m
            }) {
                done.refused = Some(e);
                break;
            }
            if m.userfault.is_some_and(|u| u.modes & !modes != 0) {
                let joins = self.joins_piece_below(&pieces, &m);
                Self::add_range(&mut done.woken, from, to, joins);
            }
            self.split_at(from);
            self.split_at(to);
            for (_, piece) in self.mappings.range_mut(from..to) {
                piece.userfault = Some(registration);
            }
            self.split_unmergeable_shared_where_changed(from);
            self.split_unmergeable_shared_where_changed(to);
        }
        Ok(done)
    }

    /// `UFFDIO_UNREGISTER` of `[start, end)` for the `userfaultfd`
    /// `context`, as Linux's `userfaultfd_unregister`: the range must
    /// overlap a VMA, and none it overlaps may be another `userfaultfd`'s
    /// or one no `userfaultfd` may register (`EINVAL`). Then the parts of
    /// them in the range leave it, their waits end whatever their modes
    /// (Linux 7.0 ends only those of [`Userfault::MISSING`]), and their
    /// pages lose their write protection (`userfaultfd_clear_vma`). One that
    /// would split past `vm.max_map_count` ends it, after those before it
    /// ([`Reregistered::refused`]).
    pub fn userfault_unregister(
        &mut self,
        start: u64,
        end: u64,
        context: u64,
    ) -> Result<Reregistered, Errno> {
        let pieces = self.mappings_in(start, end);
        if pieces.is_empty() {
            return Err(Errno::EINVAL);
        }
        if pieces.iter().any(|m| {
            m.userfault.is_some_and(|u| u.context != context)
                || !self.userfault_capable(m, m.userfault.map_or(0, |u| u.modes))
        }) {
            return Err(Errno::EINVAL);
        }
        let mut ended = Vec::new();
        for &m in &pieces {
            if m.userfault.is_none() {
                continue;
            }
            let (from, to) = (m.start.0.max(start), m.end().min(end));
            let joins = self.joins_piece_below(&pieces, &m);
            Self::add_range(&mut ended, from, to, joins);
            self.userfault_mark(from, to, false, false);
            // One that would split past `vm.max_map_count` ends it with
            // `ENOMEM`, its pages' protection already gone, after those
            // before it (`userfaultfd_clear_vma`).
            if let Err(e) = self.split_room(start, end, from, |m| Mapping {
                userfault: None,
                ..*m
            }) {
                return Ok(Reregistered {
                    woken: ended,
                    refused: Some(e),
                });
            }
            self.split_at(from);
            self.split_at(to);
            for (_, piece) in self.mappings.range_mut(from..to) {
                piece.userfault = None;
            }
            self.split_unmergeable_shared_where_changed(from);
            self.split_unmergeable_shared_where_changed(to);
        }
        Ok(Reregistered {
            woken: ended,
            refused: None,
        })
    }

    /// Takes every mapping out of the `userfaultfd` `context`, and their
    /// pages' write protection, as Linux's `userfaultfd_release_all` does
    /// as its file is closed.
    pub fn userfault_release(&mut self, context: u64) {
        let ranges: Vec<(u64, u64)> = self
            .mappings
            .values()
            .filter(|m| m.userfault.is_some_and(|u| u.context == context))
            .map(|m| (m.start.0, m.end()))
            .collect();
        for (start, end) in ranges {
            self.userfault_mark(start, end, false, false);
            if let Some(m) = self.mappings.get_mut(&start) {
                m.userfault = None;
            }
        }
    }

    /// The registered parts of `[start, end)`, in order, each with its
    /// registration, as the events of a `userfaultfd` look for the VMAs of
    /// a range that have a context (`vma->vm_userfaultfd_ctx`).
    #[must_use]
    pub fn userfault_registrations(&self, start: u64, end: u64) -> Vec<(u64, u64, Userfault)> {
        self.mappings
            .values()
            .filter(|m| m.start.0 < end && m.end() > start)
            .filter_map(|m| {
                let userfault = m.userfault?;
                Some((m.start.0.max(start), m.end().min(end), userfault))
            })
            .collect()
    }

    /// Moves the mappings the `userfaultfd` `from` registered to `to`, as
    /// a `fork`ed child's VMAs take the context `dup_userfaultfd` made.
    pub fn userfault_renumber(&mut self, from: u64, to: u64) {
        for m in self.mappings.values_mut() {
            if let Some(userfault) = &mut m.userfault
                && userfault.context == from
            {
                userfault.context = to;
            }
        }
    }

    /// `UFFDIO_WRITEPROTECT` of `[start, end)` (`protect`, or the end of the
    /// protection), as Linux's `mwriteprotect_range`: VMA by VMA in the
    /// range, each of which must be registered for [`Userfault::WP`]
    /// (`ENOENT`, before any changes; Linux 7.0 has changed those before
    /// it), as must one at least.
    pub fn userfault_write_protect(
        &mut self,
        start: u64,
        end: u64,
        protect: bool,
    ) -> Result<(), Errno> {
        let pieces = self.mappings_in(start, end);
        if pieces.is_empty() {
            return Err(Errno::ENOENT);
        }
        if pieces
            .iter()
            .any(|m| !m.userfault.is_some_and(|u| u.modes & Userfault::WP != 0))
        {
            return Err(Errno::ENOENT);
        }
        for m in pieces {
            // Linux's `userfaultfd_wp_use_markers`: memory that is not
            // anonymous always, anonymous memory with `WP_UNPOPULATED`.
            let markers = !self.anonymous_at(m.start.0)
                || m.userfault
                    .is_some_and(|u| u.modes & Userfault::WP_UNPOPULATED != 0);
            self.userfault_mark(m.start.0.max(start), m.end().min(end), protect, markers);
        }
        Ok(())
    }

    /// `UFFDIO_RWPROTECT` of `[start, end)` (`protect`, or the end of the
    /// protection), as Linux's `mrwprotect_range`: each VMA in the range, one
    /// at least, must be registered for [`Userfault::RWP`] (`ENOENT`, before
    /// any changes). It protects the pages that have an entry, and leaves no
    /// marker for the others.
    pub fn userfault_rw_protect(
        &mut self,
        start: u64,
        end: u64,
        protect: bool,
    ) -> Result<(), Errno> {
        let pieces = self.mappings_in(start, end);
        if pieces.is_empty()
            || pieces
                .iter()
                .any(|m| !m.userfault.is_some_and(|u| u.modes & Userfault::RWP != 0))
        {
            return Err(Errno::ENOENT);
        }
        for m in pieces {
            let (from, to) = (m.start.0.max(start), m.end().min(end));
            let (shift, frees) = self.cache_at(m.start.0).map_or_else(
                || (0, BTreeMap::new()),
                |(pages, shift)| (shift, pages.all_frees()),
            );
            let cached = self.cache_at(m.start.0).is_some();
            let mut counts = BTreeMap::new();
            self.for_populated_at(from, to, |at, entry| {
                if let Some(page) = entry {
                    if protect {
                        page.marks.add(Marks::RWP);
                        if cached {
                            let key = at.wrapping_add(shift);
                            counts.insert(at, frees.get(&key).copied().unwrap_or_default());
                        }
                    } else {
                        page.marks.remove(Marks::RWP);
                    }
                }
            });
            self.take_rwp_frees(from, to);
            self.rwp_frees
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .append(&mut counts);
        }
        // No instruction decoded from the pages runs past the protection.
        self.bump_code_generation();
        Ok(())
    }

    /// Whether a fill at `start` must first mark the private mapping there
    /// written, as Linux's `find_vma_and_prepare_anon` gives it an
    /// `anon_vma` ([`Self::userfault_prepare_fill`]).
    pub fn userfault_fill_unprepared(&self, start: u64) -> bool {
        self.mapping_at(start)
            .is_some_and(|m| m.anon_vma.is_none() && self.shared_at(start).is_none())
    }

    /// Marks the private mapping at `start` written, with the Linux VMA it
    /// is part of, as a fill there does first.
    pub fn userfault_prepare_fill(&mut self, start: u64) {
        if self.userfault_fill_unprepared(start) {
            self.mark_written(GuestAddr(start), 1);
        }
    }

    /// The mapping at `start` of a fill of `[start, end)`, as Linux's
    /// `uffd_mfill_lock` and `mfill_atomic` check it: the range lies in one
    /// VMA, which a `userfaultfd` registered (`ENOENT`, Linux's
    /// `validate_dst_vma`), and which is memory a `userfaultfd` fills
    /// (`EINVAL`).
    pub fn userfault_target(&self, start: u64, end: u64) -> Result<Mapping, Errno> {
        let (_, last) = self.region_at(start).ok_or(Errno::ENOENT)?;
        let mapping = *self.mapping_at(start).ok_or(Errno::ENOENT)?;
        if end > last || mapping.userfault.is_none() {
            return Err(Errno::ENOENT);
        }
        if !self.userfault_capable(&mapping, 0) {
            return Err(Errno::EINVAL);
        }
        Ok(mapping)
    }

    /// What a fill of `[start, end)` goes to, once
    /// [`Self::userfault_target`] lets it.
    pub fn userfault_fill_target(&self, start: u64, end: u64) -> Result<FillTarget, Errno> {
        let mapping = self.userfault_target(start, end)?;
        let first = self.region_at(start).map_or(start, |(first, _)| first);
        let shared = self.shared_at(start);
        let file = match shared {
            Some(shared) => Some((Some(shared.pages.id), first.wrapping_add(shared.shift))),
            None => self.backing_at(start).map(|backing| {
                (
                    backing.cache.as_ref().map(|pages| pages.id),
                    first.wrapping_add(backing.shift),
                )
            }),
        };
        let source = match shared {
            Some(shared) => shared.pages.source.clone(),
            None => self.backing_at(start).map(|b| Arc::clone(&b.source)),
        };
        let kinds = Userfault::MISSING | Userfault::PROTECTS | Userfault::MINOR;
        Ok(FillTarget {
            modes: mapping.userfault.map_or(0, |u| u.modes & kinds),
            shared: shared.is_some(),
            file,
            source,
        })
    }

    /// Whether a fill at `page` finds no memory for a page of shared shmem,
    /// as the page lies past the file's end (`shmem_mfill_folio_alloc`):
    /// `ENOMEM`, before a copy's source is looked at, where Linux 7.0 gives
    /// `EFAULT` after it.
    pub fn userfault_fill_past_end(&self, page: u64) -> bool {
        self.shared_at(page).is_some() && self.past_file_end(page)
    }

    /// One page of a `UFFDIO_COPY` (`bytes`) or a `UFFDIO_ZEROPAGE` (`None`)
    /// of `[start, end)`, at `page`, as Linux's `mfill_atomic`: the range
    /// must lie in one VMA, which a `userfaultfd` registered (`ENOENT`); a
    /// page that has one already is `EEXIST`, and contents the meter has no
    /// room for `ENOMEM`. A copy replaces a poison marker, as
    /// `mfill_atomic_install_pte` takes the markers `pte_is_uffd_marker`
    /// names; a zero page does not (`mfill_atomic_pte_zeropage` takes only
    /// none). A private page of zeros is Linux's zero page; a shared one is a
    /// page of shmem. With `protect` (`UFFDIO_COPY_MODE_WP`) the page is
    /// write-protected.
    ///
    /// A page of a shmem file's mapping past the file's end is `EFAULT`
    /// (`mfill_file_over_size`), ahead of `EEXIST`; a shared mapping's is
    /// looked for first ([`Self::userfault_fill_past_end`]). A shared one that the
    /// file's page cache has is `EEXIST` (`shmem_add_to_page_cache`); then
    /// the page is charged to the file's mount, `ENOMEM` when that is full,
    /// before the entry is looked at, a guard's included, as Linux master's
    /// `__mfill_atomic_pte` adds the page to the file before
    /// `mfill_atomic_install_pte` (7.0 charged before the page cache too).
    /// The new page is the file's, written back to it. In a private mapping
    /// a copy gets a page of its own, as Linux fills a hole of a
    /// `MAP_PRIVATE` shmem mapping with anonymous memory, whatever the file
    /// has there, and a zero fill maps the zero page, as in private
    /// anonymous memory.
    pub fn userfault_fill(
        &mut self,
        start: u64,
        end: u64,
        page: u64,
        bytes: Option<&[u8]>,
        protect: bool,
    ) -> Result<(), Errno> {
        let mapping = self.userfault_target(start, end)?;
        let prot = self.mapping_at(page).map_or(mapping.prot, |m| m.prot);
        if self.past_file_end(page) {
            return Err(Errno::EFAULT);
        }
        let file = self.file_at(page).is_some();
        let mut directory = self.write_directory();
        let shared = self.shared_at(page);
        // A guard marker is an entry too, and so is a poison or a uffd-wp
        // marker to a zero page of any private mapping, a shmem file's too
        // (`mfill_atomic_pte_zeropage` takes only none); a copy, and a
        // shared mapping's zero fill, take them
        // (`mfill_atomic_install_pte`).
        let poisoned = self.poisoned(page);
        let marked = self.uffd_markers.contains(page);
        // Private memory, of a file too, takes the zero page
        // (`mfill_atomic_pte_zeropage`, which Linux uses for every VMA that
        // is not `VM_SHARED`).
        let zero_page = bytes.is_none() && shared.is_none();
        // A shared file's page needs its bytes, zeros too: one without
        // would be read from the file. They come first, as `__mfill_atomic_pte`
        // allocates the folio before it adds the page to the file, so that
        // nothing is charged to the mount for a page that cannot be had.
        let contents = match bytes {
            Some(bytes) => Some(
                FrameBytes::new(self.meter.as_ref(), || page_words(bytes)).ok_or(Errno::ENOMEM)?,
            ),
            None if file && !zero_page => Some(
                FrameBytes::new(self.meter.as_ref(), || page_words(&[])).ok_or(Errno::ENOMEM)?,
            ),
            None => None,
        };
        if shared.is_some_and(|shared| shared.pages.has(page.wrapping_add(shared.shift)))
            || (file && shared.is_some() && self.shmem_holds(page))
        {
            return Err(Errno::EEXIST);
        }
        // A shmem file's page is charged to its mount next, `ENOMEM` when
        // that is full (`shmem_mfill_filemap_add`).
        let charged = match shared {
            Some(shared) if file => shared
                .pages
                .source
                .as_ref()
                .filter(|source| source.shmem())
                .map(|source| (source, page.wrapping_add(shared.shift))),
            _ => None,
        };
        if let Some((source, offset)) = charged
            && source.allocate(offset, PAGE_SIZE).is_err()
        {
            return Err(Errno::ENOMEM);
        }
        if lookup(&directory, page).is_some()
            || self.guarded(page)
            || (poisoned && zero_page)
            || (marked && zero_page)
        {
            if let Some((source, offset)) = charged {
                source.release(offset, PAGE_SIZE);
            }
            return Err(Errno::EEXIST);
        }
        let mut entry = self.page(page, prot);
        if file && shared.is_none() {
            // The zero page is no page of the file's either.
            entry = Page {
                frame: Mapped::new(Frame::default()),
                file: !zero_page,
                cow: false,
                cache: false,
                pristine: false,
                ..entry
            };
        }
        entry.marks = Marks::when(protect, Marks::WP);
        // `mfill_atomic_install_pte` makes a dirty entry; the zero page
        // of private memory (`mfill_atomic_pte_zeropage`) is not.
        entry.soft_dirty |= bytes.is_some() || shared.is_some();
        if let Some(contents) = contents {
            // The file's page goes back to the file.
            if file && shared.is_some() {
                contents.data.dirty.store(true, Ordering::Release);
            }
            let _ = entry.frame.set(contents);
        }
        self.recount(page, None, Some(&entry));
        let (dir, slot) = page_index(page);
        directory.entry(dir).or_insert_with(PageTable::new).pages[slot] = Some(entry);
        if let Some(shared) = shared {
            shared.pages.changed();
        }
        drop(directory);
        if poisoned {
            self.poisons.clear(page, page + PAGE_SIZE);
        }
        // The new entry takes the marker's place, protected only by the
        // fill's mode.
        self.uffd_markers.clear(page, page + PAGE_SIZE);
        Ok(())
    }

    /// One page of a `UFFDIO_POISON` of `[start, end)`, at `page`, as
    /// Linux's `mfill_atomic_pte_poison`: the range is checked as a fill's
    /// ([`Self::userfault_target`]), and a page with an entry or a marker,
    /// even one whose shared memory has it but this mapping has not yet
    /// faulted it in, is `EEXIST`: only the entry is looked at, and a
    /// uffd-wp marker is one. A page of a file's mapping past the file's end
    /// is `EFAULT` first.
    pub fn userfault_poison(&mut self, start: u64, end: u64, page: u64) -> Result<(), Errno> {
        self.userfault_target(start, end)?;
        if self.past_file_end(page) {
            return Err(Errno::EFAULT);
        }
        if lookup(&self.read_directory(), page).is_some()
            || self.guarded(page)
            || self.poisoned(page)
            || self.uffd_markers.contains(page)
        {
            return Err(Errno::EEXIST);
        }
        self.poisons.add(page, page + PAGE_SIZE);
        Ok(())
    }

    /// One page of a `UFFDIO_CONTINUE` of `[start, end)`, at `page`, as
    /// Linux's `mfill_atomic_pte_continue`: the range is checked as a
    /// fill's ([`Self::userfault_target`]) and must be shmem's (`EINVAL`);
    /// a page the page cache does not have or past the file's end is
    /// `EFAULT` (Linux 7.0 gives `EINVAL` past the end), and one
    /// the mapping has an entry or a guard for `EEXIST`. The mapping then
    /// shows the page cache's page, a private one until it writes it,
    /// write-protected with `protect` (`UFFDIO_CONTINUE_MODE_WP`), and a
    /// poison or a uffd-wp marker goes, as `mfill_atomic_install_pte` takes
    /// them.
    pub fn userfault_continue(
        &mut self,
        start: u64,
        end: u64,
        page: u64,
        protect: bool,
    ) -> Result<(), Errno> {
        let mapping = self.userfault_target(start, end)?;
        if !self.shmem_at(page) {
            return Err(Errno::EINVAL);
        }
        if self.past_file_end(page) || !self.shmem_holds(page) {
            return Err(Errno::EFAULT);
        }
        let prot = self.mapping_at(page).map_or(mapping.prot, |m| m.prot);
        let mut directory = self.write_directory();
        if lookup(&directory, page).is_some() || self.guarded(page) {
            return Err(Errno::EEXIST);
        }
        let mut entry = self.page(page, prot);
        self.fill_from_file(page, &entry);
        entry.marks = Marks::when(protect, Marks::WP);
        // A dirty entry (`mfill_atomic_install_pte`).
        entry.soft_dirty = true;
        self.recount(page, None, Some(&entry));
        let (dir, slot) = page_index(page);
        directory.entry(dir).or_insert_with(PageTable::new).pages[slot] = Some(entry);
        drop(directory);
        self.poisons.clear(page, page + PAGE_SIZE);
        self.uffd_markers.clear(page, page + PAGE_SIZE);
        Ok(())
    }

    /// The checks of a `UFFDIO_MOVE` of `len` bytes from `src` to `dst`
    /// for the `userfaultfd` numbered `context`, as Linux's
    /// `uffd_move_lock`, `move_pages` and `validate_move_areas` make them:
    /// each start lies in a VMA (`ENOENT`); neither VMA is shared, and each
    /// holds its whole range (`EINVAL`); the two have the same protection,
    /// which lets writes, and are both locked or neither; the destination is
    /// registered with the context, and both are anonymous memory
    /// (`EINVAL`).
    fn userfault_move_check(
        &self,
        dst: u64,
        src: u64,
        len: u64,
        context: u64,
    ) -> Result<(Mapping, Mapping), Errno> {
        let (dst_start, dst_end) = self.region_at(dst).ok_or(Errno::ENOENT)?;
        let (_, src_end) = if (dst_start..dst_end).contains(&src) {
            (dst_start, dst_end)
        } else {
            self.region_at(src).ok_or(Errno::ENOENT)?
        };
        let dst_mapping = *self.mapping_at(dst).ok_or(Errno::ENOENT)?;
        let src_mapping = *self.mapping_at(src).ok_or(Errno::ENOENT)?;
        let vm_shared = |page| self.shared_at(page).is_some_and(|s| s.vm_shared);
        if vm_shared(src) || src + len > src_end || vm_shared(dst) || dst + len > dst_end {
            return Err(Errno::EINVAL);
        }
        let anonymous = |m: &Mapping| {
            self.shared_at(m.start.0).is_none()
                && self.backing_at(m.start.0).is_none()
                && matches!(
                    m.kind,
                    MappingKind::Anonymous | MappingKind::Stack | MappingKind::Heap
                )
        };
        if src_mapping.prot != dst_mapping.prot
            || src_mapping.locked.is_some() != dst_mapping.locked.is_some()
            || !src_mapping.prot.contains(Prot::WRITE)
            || dst_mapping.userfault.is_none_or(|u| u.context != context)
            || !anonymous(&src_mapping)
            || !anonymous(&dst_mapping)
        {
            return Err(Errno::EINVAL);
        }
        Ok((dst_mapping, src_mapping))
    }

    /// `UFFDIO_MOVE` of `len` bytes from `src` to `dst` (page-aligned, the
    /// ranges checked) for the `userfaultfd` numbered `context`, with
    /// `holes` (`UFFDIO_MOVE_MODE_ALLOW_SRC_HOLES`), as Linux's
    /// `move_pages` and `move_pages_ptes` have it: after
    /// [`Self::userfault_move_check`], page by page, a destination page with
    /// an entry or a marker is `EEXIST`; a source page with none is
    /// `ENOENT`, or counts as moved with `holes` (and so does one whose page
    /// table, the 2 MiB around it, nothing touched, which is `ENOENT` before
    /// the destination is looked at without `holes`); a source marker
    /// (poison, a guard) is `EFAULT`; and a page `fork` shares is `EBUSY`
    /// (`PageAnonExclusive`). The zero page moves as the zero page; any
    /// other page takes the destination's protection, writable and no
    /// longer write-protected, and the source has none. The bytes moved,
    /// and the error that stopped it short.
    pub fn userfault_move(
        &mut self,
        dst: u64,
        src: u64,
        len: u64,
        context: u64,
        holes: bool,
    ) -> (u64, Option<Errno>) {
        // Linux gives the destination VMA its `anon_vma` first.
        self.userfault_prepare_fill(dst);
        let (dst_mapping, _) = match self.userfault_move_check(dst, src, len, context) {
            Ok(mappings) => mappings,
            Err(e) => return (0, Some(e)),
        };
        // A page that comes to a range registered for it is protected from
        // any access (`move_present_ptes`, `move_zeropage_pte`).
        let rwp = dst_mapping
            .userfault
            .is_some_and(|u| u.modes & Userfault::RWP != 0);
        let mut moved = 0;
        let mut error = None;
        let mut changed = false;
        while moved < len {
            let (from, to) = (src + moved, dst + moved);
            let mut directory = self.write_directory();
            // A uffd-wp marker counts on a page with no entry only.
            let markers = |directory: &Directory, page| {
                self.guarded(page)
                    || self.poisoned(page)
                    || (self.uffd_markers.contains(page) && lookup(directory, page).is_none())
            };
            let table = directory.contains_key(&page_index(from).0) || markers(&directory, from);
            if !table && !holes {
                error = Some(Errno::ENOENT);
                break;
            }
            if lookup(&directory, to).is_some() || markers(&directory, to) {
                error = Some(Errno::EEXIST);
                break;
            }
            if markers(&directory, from) {
                error = Some(Errno::EFAULT);
                break;
            }
            let (dir, slot) = page_index(from);
            let Some(entry) = lookup(&directory, from) else {
                if !holes {
                    error = Some(Errno::ENOENT);
                    break;
                }
                moved += PAGE_SIZE;
                continue;
            };
            let zero = entry.frame.get().is_none() && !entry.file;
            if !zero && entry.cow {
                error = Some(EBUSY);
                break;
            }
            let taken = directory
                .get_mut(&dir)
                .and_then(|table| table.pages[slot].take());
            self.recount(from, taken.as_ref(), None);
            let entry = match taken {
                // Soft-dirty, so that the move shows (`move_present_ptes`).
                Some(entry) if !zero => Page {
                    prot: dst_mapping.prot,
                    marks: Marks::when(rwp, Marks::RWP),
                    soft_dirty: true,
                    young: AtomicBool::new(true),
                    lazy: false,
                    ..entry
                },
                _ => Page {
                    marks: Marks::when(rwp, Marks::RWP),
                    ..self.page(to, dst_mapping.prot)
                },
            };
            self.recount(to, None, Some(&entry));
            let (dir, slot) = page_index(to);
            directory.entry(dir).or_insert_with(PageTable::new).pages[slot] = Some(entry);
            drop(directory);
            // The source's entry goes with its protection (`move_ptes`).
            self.uffd_markers.clear(from, from + PAGE_SIZE);
            changed = true;
            moved += PAGE_SIZE;
        }
        if changed && (self.executable(src, src + len) || self.executable(dst, dst + len)) {
            self.bump_code_generation();
        }
        (moved, error)
    }

    /// Locks or unlocks `[addr, end)` (`lock`), as Linux's
    /// `apply_vma_lock_flags`: VMA by VMA from the one at `addr`, which must
    /// exist, to a hole (`ENOMEM` once the VMAs before it took the new
    /// state). A VMA that cannot be locked (`vma_supports_mlock`: the rings
    /// of AIO and `io_uring`) keeps its state.
    pub fn lock(&mut self, addr: u64, end: u64, lock: Option<Lock>) -> Result<(), Errno> {
        if end <= addr {
            return Ok(());
        }
        if self.mapping_at(addr).is_none() {
            return Err(Errno::ENOMEM);
        }
        let mut at = addr;
        while at < end {
            let Some(&m) = self.mapping_at(at) else {
                return Err(Errno::ENOMEM);
            };
            let to = m.end().min(end);
            if !self.refuses_lock(at) {
                self.split_room(addr, end, at, |m| Mapping { locked: lock, ..*m })?;
                self.split_at(at);
                self.split_at(to);
                for (_, mapping) in self.mappings.range_mut(at..to) {
                    mapping.locked = lock;
                }
                self.split_unmergeable_shared_where_changed(at);
                self.split_unmergeable_shared_where_changed(to);
            }
            at = to;
        }
        Ok(())
    }

    /// Locks the new mapping `[addr, end)` as `mmap` with `MAP_LOCKED` does
    /// (`__mmap_complete`): only a VMA `vma_supports_mlock` refuses, the
    /// rings of AIO and `io_uring`, stays unlocked. Secret memory is locked
    /// here, as only `mlock_fixup` passes it over.
    pub fn lock_new(&mut self, addr: u64, end: u64, lock: Lock) {
        if self.special(addr) {
            return;
        }
        self.split_at(addr);
        self.split_at(end);
        for (_, mapping) in self.mappings.range_mut(addr..end) {
            mapping.locked = Some(lock);
        }
        self.split_unmergeable_shared_where_changed(addr);
        self.split_unmergeable_shared_where_changed(end);
    }

    /// Linux's `expand_downwards` for an access at `addr` that no mapping
    /// holds: the mapping above it, when it grows down, takes the pages from
    /// `addr`'s down, so that the access can be made again. It does not when
    /// `addr` is below `vm.mmap_min_addr` (`EPERM`), when a mapping below that
    /// does not grow down and can be accessed ends less than
    /// [`STACK_GUARD_GAP`] under `addr`, when the VMA would then be larger
    /// than `stack_limit` (`RLIMIT_STACK`), when it is locked and its new
    /// pages would take the locked ones past `lock_limit` pages, or when
    /// it is charged against overcommit (`VM_ACCOUNT`) and `overcommit` does
    /// not allow its new pages, the last test (`acct_stack_growth`, as
    /// master weighs them: v7.0 weighs those of any VMA).
    /// Whether it grew: an address something already maps is not grown to.
    fn grow_down(
        &mut self,
        addr: u64,
        stack_limit: u64,
        lock_limit: u64,
        mut overcommit: Overcommit,
    ) -> bool {
        let addr = addr & !(PAGE_SIZE - 1);
        if self.mapping_at(addr).is_some() {
            return false;
        }
        let Some((_, &next)) = self.mappings.range(addr..).next() else {
            return false;
        };
        if !next.grows_down || addr < self.min_addr() {
            return false;
        }
        if let Some((_, prev)) = self.mappings.range(..addr).next_back()
            && !prev.grows_down
            && prev.prot != Prot::NONE
            && addr - prev.end() < STACK_GUARD_GAP
        {
            return false;
        }
        let Some((_, end)) = self.region_at(next.start.0) else {
            return false;
        };
        let grow = (next.start.0 - addr) / PAGE_SIZE;
        if end - addr > stack_limit
            || next.locked.is_some() && self.locked_pages().saturating_add(grow) > lock_limit
            || next.account && !overcommit.take(grow)
        {
            return false;
        }
        if next.prot.contains(Prot::EXEC) {
            self.bump_code_generation();
        }
        self.mappings.remove(&next.start.0);
        self.mappings.insert(
            addr,
            Mapping {
                start: GuestAddr(addr),
                length: next.end() - addr,
                ..next
            },
        );
        true
    }
    /// Makes the new mappings in `[addr, end)` `MAP_DROPPABLE`'s
    /// ([`Mapping::droppable`]): `do_mmap` adds `VM_NORESERVE`,
    /// `VM_WIPEONFORK` and `VM_DONTDUMP` to `VM_DROPPABLE`, so no
    /// overcommit charge either. Nor does `mlockall`'s `MCL_FUTURE` lock it,
    /// as Linux master's `__mmap_new_vma` gives back the lock only to a VMA
    /// `vma_supports_mlock` takes, as the CI runners' kernels do (v7.0's
    /// source keeps the lock).
    pub fn drop_new(&mut self, addr: u64, end: u64) {
        for (_, mapping) in self.mappings.range_mut(addr..end) {
            mapping.droppable = true;
            mapping.locked = None;
            mapping.no_reserve = true;
            mapping.account = false;
            mapping.wipe_on_fork = true;
            mapping.dont_dump = true;
            mapping.mergeable = false;
        }
    }
    /// Gives the new mappings in `[addr, end)` `MAP_GROWSDOWN`'s
    /// `VM_GROWSDOWN`.
    pub fn grow_new_down(&mut self, addr: u64, end: u64) {
        for (_, mapping) in self.mappings.range_mut(addr..end) {
            mapping.grows_down = true;
        }
    }
    /// Gives the new mapping `[addr, end)` the flags of `mmap`'s
    /// `MAP_NORESERVE` (`VM_NORESERVE`, which takes the mapping out of
    /// overcommit's charge) and `MAP_STACK` (`VM_NOHUGEPAGE`).
    pub fn flag_new(&mut self, addr: u64, end: u64, no_reserve: bool, no_huge_pages: bool) {
        for (_, mapping) in self.mappings.range_mut(addr..end) {
            if no_reserve {
                mapping.no_reserve = true;
                mapping.account = false;
            }
            if no_huge_pages {
                mapping.huge_pages = Some(false);
            }
        }
    }
    /// Whether the mapping at `addr` cannot be locked: memory core mm does
    /// not back ([`Self::special`]: the rings of AIO, `io_uring` and perf
    /// events, Linux's `VM_SPECIAL` and `vma_supports_mlock`), and secret
    /// and droppable memory, which `mlock_fixup` leaves as it is.
    fn refuses_lock(&self, addr: u64) -> bool {
        self.special(addr)
            || self.mapping_at(addr).is_some_and(|m| m.droppable)
            || self
                .shared_at(addr)
                .and_then(|shared| shared.pages.source())
                .is_some_and(|source| source.secret())
    }

    /// `mlockall` and `munlockall`: new mappings take `future`, and with
    /// `current` every mapping takes it; `None` leaves them as they are
    /// (`mlockall` with `MCL_FUTURE` alone).
    pub fn lock_all(&mut self, current: Option<Option<Lock>>, future: Option<Lock>) {
        self.future_lock = future;
        let Some(current) = current else {
            return;
        };
        let starts: Vec<u64> = self.mappings.keys().copied().collect();
        for start in starts {
            if !self.refuses_lock(start)
                && let Some(mapping) = self.mappings.get_mut(&start)
            {
                mapping.locked = current;
            }
        }
    }

    /// The first mapping of `[addr, end)` that is locked.
    pub fn first_locked(&self, addr: u64, end: u64) -> Option<Mapping> {
        self.mappings
            .range(..end)
            .map(|(_, m)| *m)
            .find(|m| m.end() > addr && m.locked.is_some())
    }

    /// The first mapping of `[addr, end)` whose pages `MADV_COLD` and
    /// `MADV_PAGEOUT` do not take: a locked, `VM_PFNMAP` or hugetlbfs one
    /// (`can_madv_lru_vma`).
    pub fn first_off_lru(&self, addr: u64, end: u64) -> Option<Mapping> {
        self.mappings.range(..end).map(|(_, m)| *m).find(|m| {
            m.end() > addr
                && (m.locked.is_some()
                    || self.pfn_mapped(m.start.0)
                    || self.page_size_at(m.start.0) != PAGE_SIZE)
        })
    }

    /// Whether the mapping at `addr` refuses to have its pages discarded
    /// ([`Self::refuses_discard`]).
    pub fn refuses_discard_at(&self, addr: u64) -> bool {
        self.mapping_at(addr)
            .is_some_and(|m| self.refuses_discard(m))
    }

    /// How many pages are locked (Linux's `locked_vm`).
    pub fn locked_pages(&self) -> u64 {
        self.mappings
            .values()
            .filter(|m| m.locked.is_some())
            .map(|m| m.length / PAGE_SIZE)
            .sum()
    }

    /// How many pages of `[addr, end)` are locked
    /// (`count_mm_mlocked_page_nr`).
    pub fn locked_pages_in(&self, addr: u64, end: u64) -> u64 {
        self.mappings
            .values()
            .filter(|m| m.locked.is_some() && m.start.0 < end && m.end() > addr)
            .map(|m| (m.end().min(end) - m.start.0.max(addr)) / PAGE_SIZE)
            .sum()
    }

    /// How a new mapping is locked ([`Self::lock_all`]).
    pub fn future_lock(&self) -> Option<Lock> {
        self.future_lock
    }

    /// `MADV_GUARD_INSTALL` (with `install`) or `MADV_GUARD_REMOVE` of
    /// `[addr, end)`, VMA by VMA as Linux's `madvise_walk_vmas`, up to the
    /// first that refuses: a sealed one whose pages may not be discarded
    /// installs none (`EPERM`, `can_madvise_modify`), and the rings of AIO
    /// and `io_uring`, huge pages and the vDSO's data take neither
    /// (`EINVAL`), as Linux's `is_valid_guard_vma` refuses a VMA that is not
    /// `vma_is_mm_backed` (`VM_DONTEXPAND`) or is hugetlbfs's. An install drops the pages of the range, as
    /// Linux's `zap_vma_range` does, but keeps the guards already there,
    /// and gives private anonymous memory its `anon_vma`
    /// ([`Mapping::anon_vma`]). A hole gives `ENOMEM` once the rest is done.
    /// An install that meets a uffd-wp marker its zap keeps ends with
    /// [`GUARD_RESTART`] at that VMA ([`Self::install_guards`]).
    pub fn guard(&mut self, addr: u64, end: u64, install: bool) -> Result<(), Errno> {
        let fragments: Vec<Mapping> = self
            .mappings
            .range(..end)
            .filter(|(_, m)| m.end() > addr)
            .map(|(_, m)| *m)
            .collect();
        let mut covered = addr;
        let mut hole = false;
        for m in fragments {
            hole |= m.start.0 > covered;
            covered = covered.max(m.end());
            if install && self.refuses_discard(&m) {
                return Err(Errno::EPERM);
            }
            let fixed = self
                .shared_at(m.start.0)
                .and_then(|shared| shared.pages.source())
                .or_else(|| self.private_special(m.start.0))
                .is_some_and(|source| source.fixed());
            if fixed {
                return Err(Errno::EINVAL);
            }
            let (from, to) = (m.start.0.max(addr), m.end().min(end));
            if install {
                if !self.install_guards(&m, from, to) {
                    return Err(GUARD_RESTART);
                }
            } else {
                self.clear_guards(from, to);
            }
        }
        if hole || covered < end {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        }
    }

    /// Puts guards on `[from, to)` of the mapping `m`: drops its pages as
    /// [`Self::discard`] would, and its entries of shared memory, which
    /// keeps its contents. Whether all of it took them: as Linux's
    /// `madvise_guard_install` walks the range, the zap between its tries
    /// keeps a uffd-wp marker of memory that is not anonymous, and leaves
    /// one for a write-protected entry (`zap_install_uffd_wp_if_needed`),
    /// which `guard_install_pte_entry` takes for a page and stops at: the
    /// pages before the first marker take guards, the rest are dropped, and
    /// the call restarts (`restart_syscall`).
    fn install_guards(&mut self, m: &Mapping, from: u64, to: u64) -> bool {
        let shared = self.shared_at(from).is_some();
        let file = matches!(m.kind, MappingKind::ElfSegment | MappingKind::File);
        // As in `discard`: a file mapping without its file has nothing to
        // read its pages from again, and keeps them.
        if shared || !file || self.backing_at(from).is_some() {
            self.keep_uffd_markers(from, to);
            self.clear_populated(from, to);
            self.refill(from, to);
        }
        let marked = self
            .uffd_markers
            .within(from, to)
            .into_iter()
            .flat_map(|(start, end)| (start..end).step_by(PAGE_SIZE as usize))
            .find(|&page| !self.guarded(page));
        // The zap before the markers go in takes any poison marker away.
        self.poisons.clear(from, to);
        let to = marked.unwrap_or(to);
        if !shared && !file {
            self.mark_written(GuestAddr(from), to - from);
        }
        if let Some((first, last)) = self.region_at(from) {
            for (_, mapping) in self.mappings.range_mut(first..last) {
                mapping.maybe_guard = true;
            }
        }
        self.add_guards(from, to);
        self.code_changed(from, to);
        marked.is_none()
    }

    /// Whether the page at `page` is a guard page.
    fn guarded(&self, page: u64) -> bool {
        self.guards.contains(page)
    }

    /// Adds `[start, end)` to the guards, merging it with those it touches.
    fn add_guards(&mut self, start: u64, end: u64) {
        self.guards.add(start, end);
    }

    /// Takes `[start, end)` out of the guards, and gives the parts of it
    /// that were guards.
    fn clear_guards(&mut self, start: u64, end: u64) -> Vec<(u64, u64)> {
        self.guards.clear(start, end)
    }

    /// Whether `[start, end)` has a guard page.
    fn has_guards(&self, start: u64, end: u64) -> bool {
        self.guards.overlaps(start, end)
    }

    /// Whether the page at `page` is poisoned (`UFFDIO_POISON`).
    fn poisoned(&self, page: u64) -> bool {
        self.poisons.contains(page)
    }

    /// `MADV_COLLAPSE` of `[addr, end)`, as Linux's `madvise_walk_vmas`
    /// calls `madvise_collapse` with each VMA's part of it: the first VMA
    /// that refuses ends it with its error, and a hole is `ENOMEM` once the
    /// walk is done ([`Self::collapse_vma`]).
    pub fn collapse(&mut self, addr: u64, end: u64) -> Result<(), Errno> {
        let mut at = addr;
        let mut hole = false;
        while at < end {
            let next = self
                .mapping_at(at)
                .or_else(|| self.mappings.range(at..).next().map(|(_, m)| m))
                .map(|m| m.start.0.max(at))
                .filter(|&start| start < end);
            let Some(start) = next else {
                hole = true;
                break;
            };
            hole |= start > at;
            let Some((vma_start, vma_end)) = self.region_at(start) else {
                break;
            };
            self.collapse_vma(vma_start, vma_end, start, vma_end.min(end))?;
            at = vma_end;
        }
        if hole { Err(Errno::ENOMEM) } else { Ok(()) }
    }

    /// Linux's `madvise_collapse` of `[start, end)` in the VMA
    /// `[vma_start, vma_end)`: the VMA must be one that may hold a
    /// transparent huge page (`thp_vma_allowable_order` with
    /// `TVA_FORCED_COLLAPSE`, `EINVAL`): without `MADV_NOHUGEPAGE` or a
    /// `PR_SET_THP_DISABLE` of the whole space ([`ThpDisable`]), with
    /// room for an aligned 2 MiB extent, and either private anonymous
    /// memory with an `anon_vma` (a page of it was written,
    /// [`Mapping::anon_vma`]) or a mapping of shmem's page cache
    /// ([`Self::collapse_shmem_vma`]). A regular file's mapping is refused
    /// here, which Linux takes by rules that changed after v6.12 and by the
    /// state of the host's page cache.
    /// Then each whole aligned extent of the range is collapsed
    /// ([`Self::collapse_extent`]): `EBUSY` ends it at once; the failures
    /// Linux goes on past (`EINVAL` here) are the result once the others
    /// are done; a range with no whole extent succeeds.
    fn collapse_vma(
        &mut self,
        vma_start: u64,
        vma_end: u64,
        start: u64,
        end: u64,
    ) -> Result<(), Errno> {
        let Some(&mapping) = self.mapping_at(vma_start) else {
            return Err(Errno::EINVAL);
        };
        let anonymous = matches!(
            mapping.kind,
            MappingKind::Anonymous | MappingKind::Stack | MappingKind::Heap
        ) && self.shared_at(vma_start).is_none()
            && self.backing_at(vma_start).is_none();
        let room = vma_end >= HUGE_PAGE && (vma_end - HUGE_PAGE) & !(HUGE_PAGE - 1) >= vma_start;
        // `vma_thp_disabled`: a forced collapse is advice enough for a
        // space that disabled them only where not advised.
        if mapping.huge_pages == Some(false) || self.thp_disable == ThpDisable::Completely || !room
        {
            return Err(Errno::EINVAL);
        }
        if !anonymous {
            return self.collapse_shmem_vma(&mapping, vma_start, start, end);
        }
        let written = self
            .mappings
            .range(vma_start..vma_end)
            .any(|(_, m)| m.anon_vma.is_some());
        if !written {
            return Err(Errno::EINVAL);
        }
        let first = start.next_multiple_of(HUGE_PAGE);
        let last = end & !(HUGE_PAGE - 1);
        let mut failed = None;
        let mut extent = first;
        while extent < last {
            match self.collapse_extent(extent, extent + HUGE_PAGE, mapping.userfault.is_some()) {
                Ok(()) => {}
                Err(e) if e == Errno::EINVAL => failed = Some(e),
                Err(e) => return Err(e),
            }
            extent += HUGE_PAGE;
        }
        failed.map_or(Ok(()), Err)
    }

    /// The page cache the mapping at `page` shows, if it is shmem's
    /// (Linux's `shmem_file`): that of shared memory of no file, or of a
    /// shared or private mapping of a file whose memory is shmem's
    /// ([`PageSource::shmem_file`]); with the shift from an address of the
    /// mapping to the page's key, its offset in the file.
    fn shmem_cache_at(&self, page: u64) -> Option<(&SharedPages, u64)> {
        match self.shared_at(page) {
            Some(shared) => shared
                .pages
                .source
                .as_ref()
                .is_none_or(|source| source.shmem_file() && !source.fixed())
                .then_some((&shared.pages, shared.shift)),
            None => {
                let backing = self.backing_at(page)?;
                let file = self
                    .mapping_at(page)
                    .is_some_and(|m| m.kind == MappingKind::File);
                if !file || !backing.source.shmem_file() || backing.source.fixed() {
                    return None;
                }
                Some((backing.cache.as_ref()?, backing.shift))
            }
        }
    }

    /// Whether shmem's page cache holds the page at `page` of a mapping of
    /// it, as `collapse_file` finds a folio there: one a mapping touched,
    /// or one the file holds ([`PageSource::holds`]). A file whose memory
    /// is shmem's but whose VMAs are not (System V shared memory's) has
    /// only the pages its mappings touched.
    fn collapse_holds(&self, pages: &SharedPages, shift: u64, page: u64) -> bool {
        pages.has(page.wrapping_add(shift))
            || self
                .file_at(page)
                .is_some_and(|(source, offset)| source.shmem() && source.holds(offset))
    }

    /// `MADV_COLLAPSE` of `[start, end)` in a VMA of shmem's page cache,
    /// from `vma_start`: Linux's `shmem_allowable_huge_orders` takes any
    /// (the mount's `huge=` option and sysfs are ignored for a forced
    /// collapse), so long as its addresses and its file offsets are aligned
    /// to each other (`thp_vma_suitable_order`), else `EINVAL`. Each whole
    /// aligned extent is then collapsed ([`Self::collapse_shmem_extent`]):
    /// some failures end it at once, the others are the result once the
    /// rest are done.
    fn collapse_shmem_vma(
        &mut self,
        mapping: &Mapping,
        vma_start: u64,
        start: u64,
        end: u64,
    ) -> Result<(), Errno> {
        let Some((_, shift)) = self.shmem_cache_at(vma_start) else {
            return Err(Errno::EINVAL);
        };
        if shift % HUGE_PAGE != 0 {
            return Err(Errno::EINVAL);
        }
        let modes = mapping.userfault.map_or(0, |u| u.modes);
        let first = start.next_multiple_of(HUGE_PAGE);
        let last = end & !(HUGE_PAGE - 1);
        let mut failed = None;
        let mut extent = first;
        while extent < last {
            match self.collapse_shmem_extent(extent, extent + HUGE_PAGE, modes) {
                Ok(()) => {}
                Err(Collapse::GoOn(e)) => failed = Some(e),
                Err(Collapse::Stop(e)) => return Err(e),
            }
            extent += HUGE_PAGE;
        }
        failed.map_or(Ok(()), Err)
    }

    /// One aligned 2 MiB extent of shmem's page cache, as Linux's
    /// `collapse_file` makes it one huge folio and
    /// `try_collapse_pte_mapped_thp` maps that into the caller:
    /// - an extent the page cache holds no page of was truncated
    ///   (`SCAN_TRUNCATED`), which ends the collapse with `EINVAL`;
    /// - holes in it, with a VMA a `userfaultfd` registered for missing
    ///   pages, are `EBUSY` (`SCAN_EXCEED_NONE_PTE`), which ends it too;
    /// - otherwise every page within the file comes into the page cache,
    ///   zeros in a hole, as a read of the mapping brings it in, and the
    ///   holes are charged to the file ([`PageSource::allocate`]), which
    ///   ends it with `EINVAL` where they do not fit (`SCAN_FAIL`);
    /// - the mapping fails then if a `userfaultfd` protects the VMA for
    ///   writes (`SCAN_PTE_UFFD`) or a page has a marker
    ///   (`SCAN_PTE_NON_PRESENT`), which the collapse goes on past, or if a
    ///   private mapping has its own copy of a page (`SCAN_FAIL`), which
    ///   ends it.
    ///
    /// The huge folio itself is not kept: its 512 pages stay ordinary ones.
    fn collapse_shmem_extent(&mut self, start: u64, end: u64, modes: u8) -> Result<(), Collapse> {
        let Some((pages, shift)) = self.shmem_cache_at(start) else {
            return Err(Collapse::Stop(Errno::EINVAL));
        };
        let pages = pages.clone();
        let within = |s: &Self, page: u64| !s.past_file_end(page);
        let mut any = false;
        let mut holes = false;
        let mut page = start;
        while page < end {
            if within(self, page) {
                if self.collapse_holds(&pages, shift, page) {
                    any = true;
                } else {
                    holes = true;
                }
            }
            page += PAGE_SIZE;
        }
        if !any {
            return Err(Collapse::Stop(Errno::EINVAL));
        }
        if holes && modes & Userfault::MISSING != 0 {
            return Err(Collapse::Stop(Errno(16))); // EBUSY
        }
        if holes && let Some((source, offset)) = self.file_at(start) {
            let len = source.size().map_or(end - start, |size| {
                size.saturating_sub(offset).min(end - start)
            });
            if source.allocate(offset, len).is_err() {
                return Err(Collapse::Stop(Errno::EINVAL));
            }
        }
        let marked = |s: &Self, page: u64| {
            s.uffd_markers.contains(page) || s.guarded(page) || s.poisoned(page)
        };
        let mut page = start;
        while page < end {
            if within(self, page) && !marked(self, page) {
                let mut byte = [0];
                let _ = self.read_with(GuestAddr(page), &mut byte, Access::Setup);
            }
            page += PAGE_SIZE;
        }
        if modes & Userfault::PROTECTS != 0 {
            return Err(Collapse::GoOn(Errno::EINVAL));
        }
        let private = self.shared_at(start).is_none();
        let directory = self.read_directory();
        let mut page = start;
        while page < end {
            if marked(self, page) {
                return Err(Collapse::GoOn(Errno::EINVAL));
            }
            if private && lookup(&directory, page).is_some_and(|pte| !pte.cache) {
                return Err(Collapse::Stop(Errno::EINVAL));
            }
            page += PAGE_SIZE;
        }
        Ok(())
    }

    /// One aligned 2 MiB extent of `MADV_COLLAPSE`, as Linux's
    /// `collapse_single_pmd` scans its page table and collapses it: with no
    /// page table, which here is no page entry or marker in the extent
    /// (`SCAN_NO_PTE_TABLE`), a uffd-wp marker or entry (`SCAN_PTE_UFFD`),
    /// or another marker, a guard or a poison (`SCAN_PTE_NON_PRESENT`), it
    /// fails with `EINVAL`; in a VMA a `userfaultfd` has registered (`armed`)
    /// an empty page or the zero page is `EBUSY` (`SCAN_EXCEED_NONE_PTE`, no
    /// empty entry being allowed there). Otherwise the extent becomes one
    /// huge page, which holds every page of it: each page gets a frame of its
    /// own, zeros where it had none, so that `mincore` and the resident
    /// counts see the 2 MiB a native collapse makes resident. The huge page
    /// itself is not kept: its 512 pages stay ordinary ones.
    fn collapse_extent(&mut self, start: u64, end: u64, armed: bool) -> Result<(), Errno> {
        let directory = self.read_directory();
        let mut table = false;
        let mut marker = false;
        let mut empty = false;
        let mut page = start;
        while page < end {
            if self.uffd_markers.contains(page) {
                return Err(Errno::EINVAL);
            }
            if self.guarded(page) || self.poisoned(page) {
                table = true;
                marker = true;
            } else if let Some(pte) = lookup(&directory, page) {
                table = true;
                if pte.marks.has(Marks::WP) || pte.marks.has(Marks::RWP) {
                    return Err(Errno::EINVAL);
                }
                empty |= pte.frame.get().is_none() && !pte.file && self.shared_at(page).is_none();
            } else {
                empty = true;
            }
            page += PAGE_SIZE;
        }
        drop(directory);
        if !table {
            return Err(Errno::EINVAL);
        }
        if armed && empty {
            return Err(Errno(16)); // EBUSY
        }
        if marker {
            return Err(Errno::EINVAL);
        }
        let mut page = start;
        while page < end {
            let mut byte = [0];
            if self
                .read_with(GuestAddr(page), &mut byte, Access::Setup)
                .is_ok()
            {
                let _ = self.write_with(GuestAddr(page), &byte, Access::ForceWrite);
            }
            page += PAGE_SIZE;
        }
        Ok(())
    }

    /// Poisons the page at `page` as Linux's `memory_failure` does a page
    /// `MADV_HWPOISON` names, once the caller has brought it in by reading
    /// it (`get_user_pages_fast`): a page of the space's own, private and
    /// anonymous as `pagemap` counts it, loses its contents and its entry
    /// to a poison marker, which an access then faults on with SIGBUS
    /// (`BUS_MCEERR_AR`) until a discard or an unmap drops it. The zero page
    /// is a kernel page `memory_failure` ignores (`EBUSY`). A file's or
    /// shared memory's page is refused (`EIO`): Linux poisons the page
    /// cache's page itself, for every mapping and the file, which the
    /// emulator does not. Only this space's entry goes, where Linux unmaps
    /// a page `fork` shares from every space.
    pub fn hw_poison(&mut self, page: u64) -> Result<(), Errno> {
        const EBUSY: Errno = Errno(16);
        let Some(&mapping) = self.mapping_at(page) else {
            return Err(Errno::EFAULT);
        };
        let directory = self.read_directory();
        let Some(pte) = lookup(&directory, page) else {
            return Err(EBUSY);
        };
        let shared = self.shared_at(page).is_some();
        if pte.frame.get().is_none() && !pte.file && !shared {
            return Err(EBUSY);
        }
        if shared || pte.cache || pte.pristine || (pte.file && mapping.anon_vma.is_none()) {
            return Err(Errno::EIO);
        }
        drop(directory);
        self.code_changed(page, page + PAGE_SIZE);
        self.clear_populated(page, page + PAGE_SIZE);
        self.poisons.add(page, page + PAGE_SIZE);
        Ok(())
    }

    /// Drops the poison of `[addr, addr+len)`, as `MADV_FREE` drops the
    /// poison markers of the private anonymous memory it frees
    /// (`madvise_free_pte_range`).
    pub fn clear_poisons(&mut self, addr: GuestAddr, len: u64) {
        if let Ok(end) = checked_range(addr, len) {
            self.poisons.clear(addr.0, end);
        }
    }

    /// Whether `m`, sealed, refuses to have its pages discarded
    /// (`can_madvise_modify`): private anonymous memory that may not be
    /// written, whose contents a discard would lose.
    fn refuses_discard(&self, m: &Mapping) -> bool {
        m.sealed
            && !m.prot.contains(Prot::WRITE)
            && !matches!(m.kind, MappingKind::ElfSegment | MappingKind::File)
            && self.shared_at(m.start.0).is_none()
    }

    /// Whether every page of `[addr, addr+len)` is mapped (`msync`).
    pub fn covers(&self, addr: GuestAddr, len: u64) -> Result<bool, Errno> {
        let end = checked_range(addr, len)?;
        let mut covered = addr.0;
        for (_, m) in self.mappings.range(..end) {
            if m.end() <= covered {
                continue;
            }
            if m.start.0 > covered {
                return Ok(false);
            }
            covered = m.end();
        }
        Ok(covered >= end)
    }

    /// Changes the protection of `[addr, addr+len)`; every page must be
    /// mapped (`ENOMEM` otherwise, as on Linux), and a VMA is not split past
    /// `vm.max_map_count` ([`Self::protect_splits`]).
    pub fn protect(&mut self, addr: GuestAddr, len: u64, prot: Prot) -> Result<(), Errno> {
        self.protect_charged(addr, len, prot, Overcommit::Always)
    }

    /// [`Self::protect`] with what `overcommit` lets the private memory
    /// that becomes writable charge ([`Self::protect_charge`]).
    pub fn protect_charged(
        &mut self,
        addr: GuestAddr,
        len: u64,
        prot: Prot,
        overcommit: Overcommit,
    ) -> Result<(), Errno> {
        let end = checked_range(addr, len)?;
        // The mappings must cover the range without holes. Those wholly
        // below it are not looked at, as there may be many.
        let mut covered = addr.0;
        let mut denied = None;
        let mut unsplit = false;
        let from = self
            .mappings
            .range(..=addr.0)
            .next_back()
            .map_or(addr.0, |(&start, _)| start);
        for (_, m) in self.mappings.range(from..end) {
            if m.end() <= covered {
                continue;
            }
            if m.start.0 > covered {
                break;
            }
            // One of a file on a `noexec` mount never runs
            // (`VM_MAYEXEC`).
            if prot.contains(Prot::EXEC) && m.no_exec {
                denied = Some(Errno::EACCES);
                break;
            }
            // A shared mapping of a file, /dev/zero's included, may become
            // writable only when its file was open for writing
            // (`VM_MAYWRITE`).
            if prot.contains(Prot::WRITE)
                && self
                    .shared_at(m.start.0)
                    .is_some_and(|shared| !shared.may_write)
            {
                denied = Some(Errno::EACCES);
                break;
            }
            // A special mapping its memory keeps from being written, as
            // the vDSO's data, Linux's `[vvar]`, has no `VM_MAYWRITE`.
            if prot.contains(Prot::WRITE)
                && self
                    .private_special(m.start.0)
                    .is_some_and(|source| source.vma_flags(vm::MAYWRITE) & vm::MAYWRITE == 0)
            {
                denied = Some(Errno::EACCES);
                break;
            }
            // A sealed one keeps its protection, even the same one
            // (`mprotect_fixup`).
            if m.sealed {
                denied = Some(Errno::EPERM);
                break;
            }
            // One that may not be split takes a new protection whole
            // (`vma_modify_flags`), or keeps its own.
            if m.prot != prot && self.splits_refused(m, addr.0, end) {
                unsplit = true;
                break;
            }
            covered = m.end();
        }
        // What that one gives, once those before it have their protection:
        // a split asks for room (`ENOMEM`) before whether it may be made.
        let (whole, refused_at) = (end, covered);
        let unsplit = |space: &Self| {
            unsplit.then(|| {
                space
                    .split_plan(addr.0, whole, refused_at, |m| space.protected(m, prot))
                    .err()
                    .map_or(Errno::EINVAL, |refused| refused.errno)
            })
        };
        if covered == addr.0 {
            return Err(denied.or_else(|| unsplit(self)).unwrap_or(Errno::ENOMEM));
        }
        // Linux applies the mapped prefix before reporting a later hole or
        // a mapping that refuses the protection.
        let incomplete = covered < end;
        let end = end.min(covered);
        if let Some(refused) = self.protect_charge(addr.0, end, prot, overcommit) {
            // The VMAs before the one refused have their protection. The
            // loop above let every one of them through, so only a split
            // that `vm.max_map_count` refuses can stop that, which is
            // `ENOMEM` too, as Linux's is for an earlier VMA.
            if refused > addr.0 {
                self.protect(addr, refused - addr.0, prot)?;
            }
            return Err(Errno::ENOMEM);
        }
        self.protect_splits(addr.0, end, prot)?;
        self.split_unmergeable_shared(addr.0, prot);
        self.split_unmergeable_shared(end, prot);
        self.split_at(addr.0);
        self.split_at(end);
        // For code that may no longer run, and for memory that now may.
        if prot.contains(Prot::EXEC) || self.executable(addr.0, end) {
            self.bump_code_generation();
        }
        let protected: Vec<Mapping> = self
            .mappings
            .range(addr.0..end)
            .map(|(_, m)| self.protected(m, prot))
            .collect();
        for ((_, m), protected) in self.mappings.range_mut(addr.0..end).zip(protected) {
            *m = protected;
        }
        self.for_populated(addr.0, end, |entry| {
            if let Some(page) = entry {
                page.prot = prot;
            }
        });
        if let Some(e) = denied.or_else(|| unsplit(self)) {
            Err(e)
        } else if incomplete {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        }
    }

    /// Where a protection `prot` of `[start, end)`, all of it mapped, is
    /// refused by overcommit: the start of the first VMA whose private
    /// memory that becomes writable charges pages that `overcommit` does
    /// not allow, as Linux's `mprotect_fixup` charges VMA by VMA before it
    /// splits one, having changed those before it.
    fn protect_charge(
        &self,
        start: u64,
        end: u64,
        prot: Prot,
        mut overcommit: Overcommit,
    ) -> Option<u64> {
        if overcommit == Overcommit::Always || !prot.contains(Prot::WRITE) {
            return None;
        }
        let mut at = start;
        while at < end {
            let (_, region_end) = self.region_at(at)?;
            let stop = region_end.min(end);
            let pages: u64 = self
                .mappings_in(at, stop)
                .iter()
                .filter(|m| !m.account && self.protected(m, prot).account)
                .map(|m| (m.end().min(stop) - m.start.0.max(at)) / PAGE_SIZE)
                .sum();
            if pages > 0 && !overcommit.take(pages) {
                return Some(at);
            }
            at = stop;
        }
        None
    }

    /// `m` with the protection `prot`, as Linux's `mprotect_fixup` gives it:
    /// private memory that becomes writable is charged, and anonymous memory
    /// that stops being writable before any page of its VMA was written
    /// (it has no `anon_vma`) gives back its charge.
    fn protected(&self, m: &Mapping, prot: Prot) -> Mapping {
        let start = m.start.0;
        let shared = self.shared_at(start).is_some();
        let anonymous = matches!(
            m.kind,
            MappingKind::Anonymous | MappingKind::Stack | MappingKind::Heap
        ) && self.backing_at(start).is_none()
            && !self.core_state(start).0.written;
        let mut m = *m;
        m.prot = prot;
        if prot.contains(Prot::WRITE) {
            m.account |= !shared && !m.no_reserve;
        } else if anonymous && !shared {
            m.account = false;
        }
        m
    }

    /// Refuses a protection `prot` of `[start, end)`, all of it mapped, that
    /// would split a VMA past `vm.max_map_count` (`ENOMEM`), as Linux's
    /// `vma_modify` splits a VMA it neither merges with a neighbour nor
    /// changes whole, and `split_vma` refuses that when the space has as
    /// many VMAs as the limit. The first VMA is split where the range starts
    /// in it, unless the range takes its end and that part then merges with
    /// the next VMA; the last where the range ends in it, unless the range
    /// takes its start and that part then merges with the one before, as
    /// changed. A VMA that already has `prot` is left as it is. When only the
    /// last VMA's split is refused, Linux has changed the VMAs before it,
    /// and so is this done here; when both splits are of one VMA, Linux keeps
    /// the first, of two parts that are alike, which the mappings here cannot
    /// tell from one VMA.
    fn protect_splits(&mut self, start: u64, end: u64, prot: Prot) -> Result<(), Errno> {
        let max = self.max_map_count();
        // Each split adds one VMA: none is refused far below the limit.
        if !self.vmas_at_least(max - 1) {
            return Ok(());
        }
        let (Some((first, first_end)), Some((last, last_end))) =
            (self.region_at(start), self.region_at(end - 1))
        else {
            return Ok(());
        };
        let changes = |at: u64| self.mapping_at(at).is_some_and(|m| m.prot != prot);
        let merges_next = || {
            let tail = self
                .mappings
                .range(..first_end)
                .next_back()
                .map(|(_, m)| *m);
            match (tail, self.mappings.get(&first_end)) {
                (Some(tail), Some(next)) => self.alike(&self.protected(&tail, prot), next),
                _ => false,
            }
        };
        let split_first = first < start && changes(first) && !(end >= first_end && merges_next());
        let count = i64::try_from(self.vma_count()).unwrap_or(i64::MAX);
        if split_first && count >= max {
            return Err(Errno::ENOMEM);
        }
        let merges_prev = || {
            let prev = self.mappings.range(..last).next_back().map(|(_, m)| *m);
            let (Some(prev), Some(head)) = (prev, self.mapping_at(last)) else {
                return false;
            };
            let prev = if last > start {
                self.protected(&prev, prot)
            } else {
                prev
            };
            prev.end() == last && self.alike(&prev, &self.protected(head, prot))
        };
        let split_last = last_end > end && changes(last) && !(last >= start && merges_prev());
        if !split_last {
            return Ok(());
        }
        let count = if last > start {
            self.protect(GuestAddr(start), last - start, prot)?;
            i64::try_from(self.vma_count()).unwrap_or(i64::MAX)
        } else {
            count + i64::from(split_first)
        };
        if count >= max {
            // Within one VMA, Linux made the first split before it was
            // refused the second, and keeps it.
            if split_first && last <= start {
                self.split_at(start);
                self.keep_apart(start);
                self.kept_split = Some(start);
                self.split_unmergeable_shared_where_changed(start);
            }
            return Err(Errno::ENOMEM);
        }
        Ok(())
    }

    /// What `madvise` and an anonymous name give where [`Self::split_room`]
    /// refuses: `madvise_vma_behavior` makes `ENOMEM` `EAGAIN`.
    fn advice_error(refused: Errno) -> Errno {
        if refused == Errno::ENOMEM {
            Errno::EAGAIN
        } else {
            refused
        }
    }

    /// Refuses a change of the part of `[start, end)` in the Linux VMA at
    /// `at` (`ENOMEM`, before anything of that VMA changes) when the splits
    /// it takes would pass `vm.max_map_count`, as Linux's `vma_modify`
    /// splits a VMA it neither merges with a neighbour nor changes whole,
    /// and `split_vma` refuses a split when the space has as many VMAs as
    /// the limit. `change` is what the change makes of a mapping: a VMA it
    /// leaves as it is takes no split. The VMA is split where the range
    /// starts in it, unless the range takes its end and that part then
    /// merges with the next VMA, and where the range ends in it, unless the
    /// range takes its start and that part then merges with the one before,
    /// as the callers change the VMAs in order. When only the second of two
    /// splits is refused, Linux keeps the first, of two parts that are
    /// alike: [`Self::split_room`] makes it, kept apart
    /// ([`Mapping::kept_apart`]). Linux asks for the room of each split
    /// before whether the memory may be split there (`__split_vma`), so a
    /// first split that has room and may not be made is `EINVAL` before the
    /// second asks; any other that may not be made is the caller's to
    /// refuse, once this is `Ok`.
    fn split_room(
        &mut self,
        start: u64,
        end: u64,
        at: u64,
        change: impl Fn(&Mapping) -> Mapping,
    ) -> Result<(), Errno> {
        self.split_plan(start, end, at, change).map_err(|refused| {
            if let Some(first) = refused.first {
                self.split_at(first);
                self.keep_apart(first);
                self.kept_split = Some(first);
                self.split_unmergeable_shared_where_changed(first);
            }
            refused.errno
        })
    }

    /// What [`Self::split_room`] finds, changing nothing: why the change is
    /// refused, and where the first split Linux keeps then is.
    fn split_plan(
        &self,
        start: u64,
        end: u64,
        at: u64,
        change: impl Fn(&Mapping) -> Mapping,
    ) -> Result<(), SplitRefused> {
        let max = self.max_map_count();
        // A change splits a VMA twice at most: none is refused far below the
        // limit.
        if !self.vmas_at_least(max - 1) {
            return Ok(());
        }
        let Some((first, last)) = self.region_at(at) else {
            return Ok(());
        };
        let (from, to) = (first.max(start), last.min(end));
        let Some(&head) = self.mapping_at(from) else {
            return Ok(());
        };
        if change(&head) == head {
            return Ok(());
        }
        let merges_next = || {
            let tail = self.mappings.range(..last).next_back().map(|(_, m)| *m);
            match (tail, self.mappings.get(&last)) {
                (Some(tail), Some(next)) => self.alike(&change(&tail), next),
                _ => false,
            }
        };
        let merges_prev = || {
            let prev = self.mappings.range(..first).next_back().map(|(_, m)| *m);
            match (prev, self.mapping_at(first)) {
                (Some(prev), Some(head)) => prev.end() == first && self.alike(&prev, &change(head)),
                _ => false,
            }
        };
        let splits_first = first < from && !(to == last && merges_next());
        let splits =
            i64::from(splits_first) + i64::from(to < last && !(from == first && merges_prev()));
        let count = i64::try_from(self.vma_count()).unwrap_or(i64::MAX);
        if splits > 0 && count + splits > max {
            if splits_first && count < max && self.refuses_split(from) {
                return Err(SplitRefused {
                    errno: Errno::EINVAL,
                    first: None,
                });
            }
            // Room for the first of two splits: Linux makes it.
            let first = (splits == 2 && count < max).then_some(from);
            return Err(SplitRefused {
                errno: Errno::ENOMEM,
                first,
            });
        }
        Ok(())
    }

    /// Drops the contents of the private pages in `[addr, addr+len)`
    /// (`MADV_DONTNEED`) with their entries, as Linux's `zap_pte_range`
    /// does: anonymous ones read as zeros again, and those of a file
    /// mapping or an ELF segment read their file again
    /// ([`Self::back_with_file`]) at their next access, as Linux faults
    /// them in from the file. The ones without a recorded file keep theirs,
    /// as there is nothing to read again. Shared pages keep their contents,
    /// as their memory outlives the mapping, and lose their entries, which
    /// an access makes again from the shared memory: shmem's, System V
    /// shared memory's and a file's alike, as Linux's `zap_pte_range`
    /// clears every entry and the page cache keeps the pages. A
    /// write-protected entry of memory that is not anonymous leaves a
    /// uffd-wp marker ([`Self::keep_uffd_markers`]).
    /// Applies the mapped parts and returns `ENOMEM` when the range has a
    /// hole, as Linux does.
    pub fn discard(&mut self, addr: GuestAddr, len: u64) -> Result<(), Errno> {
        let end = checked_range(addr, len)?;
        let mut covered = addr.0;
        let mut hole = false;
        let mut private = Vec::new();
        let mut poisoned = Vec::new();
        let mut shared = Vec::new();
        let mut sealed = false;
        for (_, m) in self.mappings.range(..end) {
            if m.end() <= addr.0 {
                continue;
            }
            // Linux discards VMA by VMA, and stops at a sealed one.
            if self.refuses_discard(m) {
                sealed = true;
                break;
            }
            hole |= m.start.0 > covered;
            covered = m.end();
            let start = m.start.0.max(addr.0);
            // Every page table entry goes, poison markers too
            // (`zap_nonpresent_ptes` with no `zap_details`), shared or not.
            poisoned.push((start, m.end().min(end)));
            // A shared mapping's entries go too, the shared memory keeping
            // its pages: an access faults them in again, as a minor fault
            // where shmem's mapping is registered for one.
            if self.shared_at(start).is_some() {
                shared.push((start, m.end().min(end)));
            }
            // An ELF segment or a file mapping without its file keeps its
            // contents: there is nothing to read it from again.
            let backed = matches!(m.kind, MappingKind::ElfSegment | MappingKind::File)
                && self.backing_at(start).is_some();
            if (backed || !matches!(m.kind, MappingKind::ElfSegment | MappingKind::File))
                && self.shared_at(start).is_none()
            {
                private.push((start, m.end().min(end)));
            }
        }
        hole |= !sealed && covered < end;
        for (start, end) in poisoned {
            self.poisons.clear(start, end);
        }
        let discarded = || private.iter().chain(&shared);
        if discarded().any(|&(start, end)| self.executable(start, end)) {
            self.bump_code_generation();
        }
        for (start, end) in shared {
            self.keep_uffd_markers(start, end);
            self.clear_populated(start, end);
        }
        for (start, end) in private {
            self.keep_uffd_markers(start, end);
            self.clear_populated(start, end);
        }
        if sealed {
            Err(Errno::EPERM)
        } else if hole {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        }
    }

    /// Whether `[addr, addr+len)` is all private anonymous memory, as
    /// `MADV_FREE` requires: `EINVAL` for a shared page, an ELF segment
    /// or a file mapping (file-backed on Linux), else `ENOMEM` for a hole.
    pub fn check_private_anonymous(&self, addr: GuestAddr, len: u64) -> Result<(), Errno> {
        let end = checked_range(addr, len)?;
        let mut covered = addr.0;
        let mut hole = false;
        for (_, m) in self.mappings.range(..end) {
            if m.end() <= addr.0 {
                continue;
            }
            hole |= m.start.0 > covered;
            covered = m.end();
            if self.refuses_discard(m) {
                return Err(Errno::EPERM);
            }
            if matches!(m.kind, MappingKind::ElfSegment | MappingKind::File)
                || self.shared_at(m.start.0.max(addr.0)).is_some()
            {
                return Err(Errno::EINVAL);
            }
        }
        if hole || covered < end {
            Err(Errno::ENOMEM)
        } else {
            Ok(())
        }
    }

    /// Sets the initial program break (end of the last loaded segment,
    /// page-aligned). Called once by the loader.
    pub fn set_initial_break(&mut self, addr: GuestAddr) {
        let aligned = addr.page_align_up().unwrap_or(addr);
        self.initial_break = aligned;
        self.current_break = aligned;
    }

    /// The initial program break.
    #[must_use]
    pub fn initial_break(&self) -> GuestAddr {
        self.initial_break
    }

    /// The current program break.
    #[must_use]
    pub fn current_break(&self) -> GuestAddr {
        self.current_break
    }

    /// `brk` semantics: requests below the initial break, or that
    /// would overlap another mapping, leave the break unchanged. Returns the
    /// resulting break.
    pub fn set_break(&mut self, addr: GuestAddr) -> GuestAddr {
        if addr < self.initial_break {
            return self.current_break;
        }
        let Some(new_top) = addr.page_align_up() else {
            return self.current_break;
        };
        let Some(old_top) = self.current_break.page_align_up() else {
            return self.current_break;
        };
        if new_top.0 > USER_ADDRESS_LIMIT {
            return self.current_break;
        }
        if new_top > old_top {
            if self
                .map(
                    Some(old_top),
                    new_top.0 - old_top.0,
                    Prot::READ_WRITE,
                    MappingKind::Heap,
                )
                .is_err()
            {
                return self.current_break;
            }
        } else if new_top < old_top && self.unmap(new_top, old_top.0 - new_top.0).is_err() {
            return self.current_break;
        }
        self.current_break = addr;
        addr
    }
}

/// Width of an indivisible integer memory operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicWidth {
    W8,
    W16,
    W32,
    W64,
    W128,
}
impl AtomicWidth {
    const fn bytes(self) -> usize {
        match self {
            Self::W8 => 1,
            Self::W16 => 2,
            Self::W32 => 4,
            Self::W64 => 8,
            Self::W128 => 16,
        }
    }
}
/// Closed set of updates: no caller-controlled callback runs under the lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtomicOp {
    Exchange(u128),
    CompareExchange { expected: u128, replacement: u128 },
    Add(u128),
    Sub(u128),
    And(u128),
    Or(u128),
    Xor(u128),
    Not,
    Neg,
}
impl AtomicOp {
    /// The value it leaves in place of `old`, masked to `mask`, and whether
    /// it exchanged.
    fn apply(self, old: u128, mask: u128) -> (u128, bool) {
        let (new, exchanged) = match self {
            AtomicOp::Exchange(value) => (value, true),
            AtomicOp::CompareExchange {
                expected,
                replacement,
            } => {
                if old == expected & mask {
                    (replacement, true)
                } else {
                    (old, false)
                }
            }
            AtomicOp::Add(value) => (old.wrapping_add(value), true),
            AtomicOp::Sub(value) => (old.wrapping_sub(value), true),
            AtomicOp::And(value) => (old & value, true),
            AtomicOp::Or(value) => (old | value, true),
            AtomicOp::Xor(value) => (old ^ value, true),
            AtomicOp::Not => (!old, true),
            AtomicOp::Neg => (old.wrapping_neg(), true),
        };
        (new & mask, exchanged)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtomicResult {
    pub old: u128,
    pub exchanged: bool,
}

/// A shared address space. A load, a store, a fetch or a locked instruction
/// within one word, on a page this thread's TLB holds, takes no lock. Every
/// other memory and mapping operation takes the space's lock and the
/// session's serialization lock. The private data implementation never calls
/// back through this public wrapper (no reentry).
pub struct AddressSpace {
    data: Arc<Mutex<AddressSpaceData>>,
    /// The data's `code`, for [`Self::code_generation_cached`].
    code: Arc<CodeCounters>,
    serialization: Arc<SpaceMutex>,
    /// The data's `out_of_memory`, so that every checkpoint can read it
    /// without taking the session-wide serialization lock.
    out_of_memory: Arc<AtomicBool>,
    /// [`Self::ends_out_of_memory`] was called.
    ended_out_of_memory: AtomicBool,
    /// The kernel's `membarrier` registrations for this space, as Linux's
    /// `mm->membarrier_state`: a fork's copy keeps it, a new space (exec)
    /// has none.
    membarrier: AtomicU32,
    /// The space's local descriptor table, as Linux's `mm->context.ldt`:
    /// the 8-byte descriptors `modify_ldt` wrote, as many as the highest
    /// entry written; a fork's copy keeps it, a new space (exec) has none.
    ldt: Mutex<Vec<u64>>,
}

/// An address space's VMAs for as long as a thread uses it, as Linux's
/// `/proc/<pid>/maps` holds the `mm` it was opened on: it keeps no memory
/// alive, and shows nothing once the space is gone.
#[derive(Clone)]
pub struct MemoryView {
    data: Weak<Mutex<AddressSpaceData>>,
    serialization: Arc<SpaceMutex>,
}

/// What [`MemoryView::vma_with_source`] finds of one moment: a VMA, its file
/// and the shared memory it shows.
pub type MappedNow = (Vma, Option<Arc<dyn PageSource>>, Option<SharedPages>);

impl MemoryView {
    /// What tells the address space apart from every other while it lives,
    /// as Linux's `kcmp` compares `mm` pointers.
    #[must_use]
    pub fn identity(&self) -> usize {
        self.data.as_ptr() as *const () as usize
    }
    /// [`AddressSpace::id`] of the space, while it lives.
    #[must_use]
    pub fn id(&self) -> Option<u64> {
        self.with_data(AddressSpaceData::id)
    }
    /// Whether this is a view of `space`, while it lives.
    #[must_use]
    pub fn is_of(&self, space: &AddressSpace) -> bool {
        std::ptr::eq(self.data.as_ptr(), Arc::as_ptr(&space.data))
    }
    /// [`AddressSpace::dump_filter`] of the space, while it lives.
    #[must_use]
    pub fn dump_filter(&self) -> Option<u32> {
        let data = self.data.upgrade()?;
        let _serialization = self.serialization.lock();
        Some(lock_data(&data).dump_filter)
    }
    /// [`AddressSpace::set_dump_filter`] of the space; false once it is
    /// gone.
    pub fn set_dump_filter(&self, bits: u32) -> bool {
        let Some(data) = self.data.upgrade() else {
            return false;
        };
        let _serialization = self.serialization.lock();
        lock_data(&data).dump_filter = bits & DUMP_FILTER_MASK;
        true
    }
    /// [`AddressSpace::thp_disable`] of the space, while it lives.
    #[must_use]
    pub fn thp_disable(&self) -> Option<ThpDisable> {
        let data = self.data.upgrade()?;
        let _serialization = self.serialization.lock();
        Some(lock_data(&data).thp_disable)
    }
    /// [`AddressSpace::merge_any`] of the space, while it lives.
    #[must_use]
    pub fn merge_any(&self) -> Option<bool> {
        let data = self.data.upgrade()?;
        let _serialization = self.serialization.lock();
        Some(lock_data(&data).merge_any)
    }
    /// Whether there is a VMA at `addr` or after it: whether
    /// [`Self::vma_from`] would find one, without looking it up.
    #[must_use]
    pub fn any_from(&self, addr: u64) -> bool {
        let Some(data) = self.data.upgrade() else {
            return false;
        };
        let _serialization = self.serialization.lock();
        let space = lock_data(&data);
        space.mapping_at(addr).is_some() || space.mappings.range(addr..).next().is_some()
    }
    /// The first VMA that ends after `addr`, if the space still lives and
    /// has one.
    #[must_use]
    pub fn vma_from(&self, addr: u64) -> Option<Vma> {
        let data = self.data.upgrade()?;
        let (mut vma, source) = {
            let _serialization = self.serialization.lock();
            data.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .vma_from(addr)?
        };
        // Asked with the lock released: the file's own state may take time.
        if let (Some(file), Some(source)) = (vma.file.as_mut(), source) {
            file.name = source.name();
            vma.identity = source.identity();
            vma.flags = source.vma_flags(vma.flags);
        }
        Some(vma)
    }
    /// Runs `f` on the space, if it still lives, under its locks, for a
    /// change, as [`AddressSpace`]'s own guard does.
    fn with_guard<T>(&self, f: impl FnOnce(&mut AddressSpaceGuard<'_>) -> T) -> Option<T> {
        let data = self.data.upgrade()?;
        let serialization = self.serialization.lock();
        let mut guard = AddressSpaceGuard {
            data: lock_data(&data),
            _serialization: serialization,
        };
        Some(f(&mut guard))
    }
    /// [`AddressSpace::grow_down`], if the space still lives.
    pub fn grow_down(
        &self,
        addr: GuestAddr,
        stack_limit: u64,
        lock_limit: u64,
        overcommit: Overcommit,
    ) -> bool {
        self.with_guard(|data| data.grow_down(addr.0, stack_limit, lock_limit, overcommit))
            .unwrap_or(false)
    }
    /// [`AddressSpace::userfault_for`], if the space still lives.
    #[must_use]
    pub fn userfault_for(
        &self,
        addr: GuestAddr,
        write: bool,
        fetch: bool,
    ) -> Option<(u64, UserfaultReason)> {
        self.with_guard(|data| {
            let found = data.userfault_for(addr, write, fetch);
            if matches!(found, Some((_, UserfaultReason::Protected))) {
                data.userfault_fault_in(addr);
            }
            found
        })
        .flatten()
    }
    /// [`Self::vma_from`] with the file of that VMA ([`Self::vma_source`])
    /// and the shared memory it shows at its start
    /// ([`Self::shared_pages`]), all of one moment: another thread may map
    /// another file there between two looks.
    #[must_use]
    pub fn vma_with_source(&self, addr: u64) -> Option<MappedNow> {
        let data = self.data.upgrade()?;
        let (mut vma, source, shared) = {
            let _serialization = self.serialization.lock();
            let space = data.lock().unwrap_or_else(PoisonError::into_inner);
            let (vma, source) = space.vma_from(addr)?;
            let shared = space
                .shared_at(vma.start)
                .map(|shared| shared.pages.alone());
            (vma, source, shared)
        };
        // Asked with the lock released: the file's own state may take time.
        if let (Some(file), Some(source)) = (vma.file.as_mut(), source.as_ref()) {
            file.name = source.name();
            vma.identity = source.identity();
            vma.flags = source.vma_flags(vma.flags);
        }
        let source = source.filter(|_| vma.file.as_ref().is_some_and(|file| file.source));
        Some((vma, source, shared))
    }
    /// The file of the VMA [`Self::vma_from`] gives for `addr` (Linux's
    /// `vm_file`), for reading it as perf's `build_id_parse_nofault` does;
    /// `None` for a VMA of no file of its own.
    #[must_use]
    pub fn vma_source(&self, addr: u64) -> Option<Arc<dyn PageSource>> {
        let data = self.data.upgrade()?;
        let _serialization = self.serialization.lock();
        let (vma, source) = data
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .vma_from(addr)?;
        vma.file.filter(|file| file.source).and(source)
    }
    /// [`AddressSpace::barrier`] of the space, if it is still there.
    pub fn barrier(&self) {
        self.with_data(|data| data.code.bump_epoch());
    }
    /// The shared memory a mapping shows at `addr` ([`SharedPages::alone`]),
    /// if a shared mapping holds it.
    #[must_use]
    pub fn shared_pages(&self, addr: u64) -> Option<SharedPages> {
        self.with_data(|data| data.shared_at(addr).map(|shared| shared.pages.alone()))?
    }
    /// Runs `f` on the space, if it still lives, under its locks.
    fn with_data<T>(&self, f: impl FnOnce(&AddressSpaceData) -> T) -> Option<T> {
        let data = self.data.upgrade()?;
        let _serialization = self.serialization.lock();
        let data = data.lock().unwrap_or_else(PoisonError::into_inner);
        Some(f(&data))
    }
    /// Reads the space's memory, as another process's `/proc/<pid>/cmdline`
    /// does: false once the space is gone or where a page is not mapped.
    #[must_use]
    pub fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
        self.with_data(|data| data.read(GuestAddr(addr), buf).is_ok())
            .unwrap_or(false)
    }
    /// Copies the space's memory at `addr` into `buf`, as Linux's
    /// `process_vm_readv` pins another task's pages: page by page, up to the
    /// first page that is not mapped with `PROT_READ` (`VM_READ`, which
    /// `PROT_WRITE` or `PROT_EXEC` alone does not give), that
    /// `get_user_pages` refuses (a `perf` ring's, a `memfd_secret` file's),
    /// or that does not read.
    /// Its faults are through `get_user_pages` ([`faults::through_gup`]).
    /// How many bytes were copied, or `None` once the space is gone.
    #[must_use]
    pub fn read_pages(&self, addr: u64, buf: &mut [u8]) -> Option<usize> {
        faults::through_gup(|| {
            let mut copied = 0;
            for (page, offset, range) in chunks(GuestAddr(addr), buf.len()) {
                let at = GuestAddr(page + offset as u64);
                let read = self.retried(|data| {
                    let readable = data
                        .mapping_at(page)
                        .is_some_and(|m| m.prot.contains(Prot::READ));
                    (readable && !data.remote_refused(page, false))
                        .then(|| data.read(at, &mut buf[range.clone()]))
                })?;
                if !read {
                    break;
                }
                copied = range.end;
            }
            Some(copied)
        })
    }
    /// Runs `f`, an access through `get_user_pages` to one page, until it
    /// succeeds or its fault is not resolved ([`faults::Resolver`]), with
    /// the space unlocked between: whether it succeeded, not so where it is
    /// refused (`None`). `None` once the space is gone.
    fn retried(
        &self,
        mut f: impl FnMut(&mut AddressSpaceGuard<'_>) -> Option<Result<(), Fault>>,
    ) -> Option<bool> {
        let mut retry = None;
        loop {
            match self.with_guard(&mut f)? {
                Some(Ok(())) => return Some(true),
                Some(Err(fault)) if faults::resolve(|| self.clone(), &fault, &mut retry) => {}
                _ => return Some(false),
            }
        }
    }
    /// Faults the `pages` pages from the one at `page` in, to be read or
    /// with `write` written, as Linux's `pin_user_pages_remote` does for
    /// `process_vm_rw`: how many were, up to the first that
    /// [`Self::read_pages`] or [`Self::write_pages`] would stop at. `None`
    /// once the space is gone.
    #[must_use]
    pub fn fault_in_pages(&self, page: u64, pages: u64, write: bool) -> Option<u64> {
        faults::through_gup(|| {
            for n in 0..pages {
                let Some(page) = page.checked_add(n * PAGE_SIZE) else {
                    return Some(n);
                };
                let at = GuestAddr(page);
                let done = self.retried(|data| {
                    if data.remote_refused(page, write) {
                        return None;
                    }
                    if write {
                        return Some(data.prepare_write(at, 1, Access::Write).map(|first| {
                            if first {
                                data.mark_written(at, 1);
                            }
                        }));
                    }
                    data.mapping_at(page)
                        .is_some_and(|m| m.prot.contains(Prot::READ))
                        .then(|| data.read(at, &mut [0]))
                })?;
                if !done {
                    return Some(n);
                }
            }
            Some(pages)
        })
    }
    /// Copies `buf` into the space at `addr`, as Linux's
    /// `process_vm_writev` pins another task's pages for writing: page by
    /// page, up to the first page that may not be written or that
    /// `get_user_pages` refuses (a `perf` ring's, a `memfd_secret` file's).
    /// Its faults are through `get_user_pages` ([`faults::through_gup`]). How many bytes
    /// were copied, or `None` once the space is gone.
    #[must_use]
    pub fn write_pages(&self, addr: u64, buf: &[u8]) -> Option<usize> {
        faults::through_gup(|| {
            let mut copied = 0;
            for (page, offset, range) in chunks(GuestAddr(addr), buf.len()) {
                let at = GuestAddr(page + offset as u64);
                let written = self.retried(|data| {
                    if data.remote_refused(page, true) {
                        return None;
                    }
                    let written = data.write_with(at, &buf[range.clone()], Access::Write);
                    Some(written.map(|first| {
                        if first {
                            data.mark_written(at, range.len() as u64);
                        }
                    }))
                })?;
                if !written {
                    break;
                }
                copied = range.end;
            }
            Some(copied)
        })
    }
    /// Copies the space's memory at `addr` into `buf` as `ptrace` reads it
    /// (Linux's `access_remote_vm` with `FOLL_FORCE`): page by page, any
    /// mapped page whatever its protection, up to the first that is not
    /// mapped and that no mapping grows down to for the calling thread
    /// (`expand_stack`), is a guard, or that `get_user_pages` refuses (a
    /// `perf` ring's, a `memfd_secret` file's: `access_remote_vm` then
    /// copies nothing, as neither has `vm_ops->access`). How many bytes
    /// were copied, or `None` once the space is gone.
    #[must_use]
    pub fn read_forced(&self, addr: u64, buf: &mut [u8]) -> Option<usize> {
        let mut copied = 0;
        for (page, offset, range) in chunks(GuestAddr(addr), buf.len()) {
            let at = GuestAddr(page + offset as u64);
            let read = self.forced(page, (at, false), |data| {
                data.read_with(at, &mut buf[range.clone()], Access::Dump)
                    .is_ok()
            })?;
            if !read {
                break;
            }
            copied = range.end;
        }
        Some(copied)
    }
    /// Runs `f`, a forced access to the page at `page` by its byte at `at`, a
    /// write with `write`, once the page is mapped, as `__access_remote_vm`
    /// expands a stack for it, and again once a fault that waits for
    /// nothing is served ([`faults::serve`]), as `faultin_page` retries;
    /// whether it succeeded, not so for a page `get_user_pages` refuses or
    /// one not mapped. `None` once the space is gone.
    fn forced(
        &self,
        page: u64,
        (at, write): (GuestAddr, bool),
        mut f: impl FnMut(&mut AddressSpaceGuard<'_>) -> bool,
    ) -> Option<bool> {
        loop {
            let done = self.with_guard(|data| {
                data.mapping_at(page)?;
                Some(!data.remote_refused(page, write) && f(data))
            })?;
            match done {
                Some(false) if faults::serve(self, at.0, write) => {}
                Some(done) => return Some(done),
                None if faults::grow(self, at.0) => {}
                None => return Some(false),
            }
        }
    }
    /// Copies `buf` into the space at `addr` as `ptrace` writes it (Linux's
    /// `access_remote_vm` with `FOLL_FORCE | FOLL_WRITE`): page by page, a
    /// private page whatever its protection, which gets a copy of its own,
    /// and a shared one only if it may be written. The store moves the code
    /// generation on as any store does, so a breakpoint written into code
    /// is seen. What is not mapped, and a page `get_user_pages` refuses, is
    /// as in [`Self::read_forced`]. How many bytes were copied, or `None`
    /// once the space is gone.
    #[must_use]
    pub fn write_forced(&self, addr: u64, buf: &[u8]) -> Option<usize> {
        let mut copied = 0;
        for (page, offset, range) in chunks(GuestAddr(addr), buf.len()) {
            let at = GuestAddr(page + offset as u64);
            let written = self.forced(page, (at, true), |data| {
                match data.write_with(at, &buf[range.clone()], Access::ForceWrite) {
                    Ok(first) => {
                        if first {
                            data.mark_written(at, range.len() as u64);
                        }
                        true
                    }
                    Err(_) => false,
                }
            })?;
            if !written {
                break;
            }
            copied = range.end;
        }
        Some(copied)
    }
    /// The space's mappings, or `None` once it is gone.
    #[must_use]
    pub fn mappings(&self) -> Option<Vec<Mapping>> {
        self.with_data(|data| data.mappings().copied().collect())
    }
    /// What the page table holds for the page at `addr` ([`PageState`]):
    /// `None` if it is not mapped or the space is gone.
    #[must_use]
    pub fn page_state(&self, addr: u64) -> Option<PageState> {
        self.with_data(|data| data.page_state(GuestAddr(addr).page_align_down().0))
            .flatten()
    }
    /// See [`AddressSpaceData::clear_soft_dirty`]; `false` once the space
    /// is gone.
    pub fn clear_soft_dirty(&self) -> bool {
        self.with_data_mut(AddressSpaceData::clear_soft_dirty)
            .is_some()
    }
    /// See [`AddressSpaceData::clear_referenced`]; `false` once the space
    /// is gone.
    pub fn clear_referenced(&self, which: Referenced) -> bool {
        self.with_data_mut(|data| data.clear_referenced(which))
            .is_some()
    }
    /// The peak of the pages the space held and the pages it holds now
    /// ([`AddressSpaceData::peak_resident`]), or `None` once it is gone.
    #[must_use]
    pub fn resident_pages(&self) -> Option<(u64, u64)> {
        self.with_data(AddressSpaceData::peak_resident)
    }
    /// The peak of the pages the space's mappings took and the pages they
    /// take now ([`AddressSpaceData::peak_size`]), or `None` once it is
    /// gone.
    #[must_use]
    pub fn size_pages(&self) -> Option<(u64, u64)> {
        self.with_data(AddressSpaceData::peak_size)
    }
    /// See [`AddressSpaceData::reset_peak_resident`]; `false` once the
    /// space is gone.
    pub fn reset_peak_resident(&self) -> bool {
        self.with_data_mut(AddressSpaceData::reset_peak_resident)
            .is_some()
    }
    /// The `/proc/<pid>/pagemap` entries of the `count` pages from the page
    /// at `start` ([`pagemap`]), or `None` once the space is gone.
    #[must_use]
    pub fn pagemap(&self, start: u64, count: u64) -> Option<Vec<u64>> {
        self.with_data(|data| data.pagemap(start, count))
    }
    /// One walk of `PAGEMAP_SCAN` ([`AddressSpaceData::pagemap_scan`]),
    /// which write-protects the pages it says to as `UFFDIO_WRITEPROTECT`
    /// does, with uffd-wp markers on the pages that have no entry; `None`
    /// once the space is gone.
    pub fn pagemap_scan(
        &self,
        start: u64,
        scan: &mut Scan,
        capacity: Option<usize>,
    ) -> Option<ScanWalk> {
        if !scan.write_protect {
            return self.with_data(|data| data.pagemap_scan(start, scan, capacity).0);
        }
        self.with_data_mut(|data| {
            let (walk, protect) = data.pagemap_scan(start, scan, capacity);
            for (from, to) in protect {
                data.userfault_mark(from, to, true, true);
            }
            walk
        })
    }
    /// What the pages of `[start, end)` hold ([`Usage`]), or `None` once
    /// the space is gone.
    #[must_use]
    pub fn usage(&self, start: u64, end: u64) -> Option<Usage> {
        self.with_data(|data| data.usage(start, end))
    }
    /// How many pages are locked (Linux's `locked_vm`), or `None` once the
    /// space is gone.
    #[must_use]
    pub fn locked_pages(&self) -> Option<u64> {
        self.with_data(AddressSpaceData::locked_pages)
    }
    /// Runs `f` on the space's data to change it, as
    /// [`AddressSpaceGuard`]'s mutable borrow does, if the space still
    /// lives.
    fn with_data_mut<T>(&self, f: impl FnOnce(&mut AddressSpaceData) -> T) -> Option<T> {
        let data = self.data.upgrade()?;
        let _serialization = self.serialization.lock();
        let mut data = data.lock().unwrap_or_else(PoisonError::into_inner);
        data.code.bump_epoch();
        data.code.layout.fetch_add(1, Ordering::Release);
        Some(f(&mut data))
    }
    /// See [`AddressSpaceData::userfault_register`]; `ENOMEM` once the
    /// space is gone, as Linux's `mmget_not_zero` fails.
    pub fn userfault_register(
        &self,
        start: u64,
        end: u64,
        context: u64,
        modes: u8,
    ) -> Result<Reregistered, Errno> {
        self.with_data_mut(|data| {
            let result = data.userfault_register(start, end, context, modes);
            data.merged(start, end);
            result
        })
        .unwrap_or(Err(Errno::ENOMEM))
    }
    /// See [`AddressSpaceData::userfault_unregister`]; `ENOMEM` once the
    /// space is gone.
    pub fn userfault_unregister(
        &self,
        start: u64,
        end: u64,
        context: u64,
    ) -> Result<Reregistered, Errno> {
        self.with_data_mut(|data| {
            let result = data.userfault_unregister(start, end, context);
            data.merged(start, end);
            result
        })
        .unwrap_or(Err(Errno::ENOMEM))
    }
    /// See [`AddressSpaceData::userfault_release`].
    pub fn userfault_release(&self, context: u64) {
        self.with_data_mut(|data| {
            data.userfault_release(context);
            data.merged(0, USER_ADDRESS_LIMIT);
        });
    }
    /// See [`AddressSpaceData::userfault_registrations`]; none once the
    /// space is gone.
    #[must_use]
    pub fn userfault_registrations(&self, start: u64, end: u64) -> Vec<(u64, u64, Userfault)> {
        self.with_data(|data| data.userfault_registrations(start, end))
            .unwrap_or_default()
    }
    /// See [`AddressSpaceData::userfault_renumber`].
    pub fn userfault_renumber(&self, from: u64, to: u64) {
        self.with_data_mut(|data| data.userfault_renumber(from, to));
    }
    /// Whether the space still lives, as Linux's `mmget_not_zero` asks.
    #[must_use]
    pub fn lives(&self) -> bool {
        self.data.strong_count() > 0
    }
    /// See [`AddressSpaceData::userfault_prepare_fill`].
    pub fn userfault_prepare_fill(&self, start: u64) {
        if self
            .with_data(|data| data.userfault_fill_unprepared(start))
            .unwrap_or(false)
        {
            self.with_data_mut(|data| data.userfault_prepare_fill(start));
        }
    }
    /// See [`AddressSpaceData::userfault_fill`]; `ESRCH` once the space is
    /// gone.
    pub fn userfault_fill(
        &self,
        start: u64,
        end: u64,
        page: u64,
        bytes: Option<&[u8]>,
        protect: bool,
    ) -> Result<(), Errno> {
        self.with_data_mut(|data| data.userfault_fill(start, end, page, bytes, protect))
            .unwrap_or(Err(Errno(3))) // ESRCH
    }
    /// See [`AddressSpaceData::collapse`]; `ESRCH` once the space is gone.
    pub fn collapse(&self, addr: u64, end: u64) -> Result<(), Errno> {
        self.with_data_mut(|data| data.collapse(addr, end))
            .unwrap_or(Err(Errno(3))) // ESRCH
    }
    /// See [`AddressSpaceData::userfault_poison`]; `ESRCH` once the space
    /// is gone.
    pub fn userfault_poison(&self, start: u64, end: u64, page: u64) -> Result<(), Errno> {
        self.with_data_mut(|data| data.userfault_poison(start, end, page))
            .unwrap_or(Err(Errno(3))) // ESRCH
    }
    /// See [`AddressSpaceData::userfault_continue`]; `ESRCH` once the space
    /// is gone.
    pub fn userfault_continue(
        &self,
        start: u64,
        end: u64,
        page: u64,
        protect: bool,
    ) -> Result<(), Errno> {
        self.with_data_mut(|data| data.userfault_continue(start, end, page, protect))
            .unwrap_or(Err(Errno(3))) // ESRCH
    }
    /// See [`AddressSpaceData::userfault_move`]; `ESRCH` once the space is
    /// gone.
    pub fn userfault_move(
        &self,
        dst: u64,
        src: u64,
        len: u64,
        context: u64,
        holes: bool,
    ) -> (u64, Option<Errno>) {
        self.with_data_mut(|data| data.userfault_move(dst, src, len, context, holes))
            .unwrap_or((0, Some(Errno(3)))) // ESRCH
    }
    /// See [`AddressSpaceData::userfault_write_protect`]; `ESRCH` once the
    /// space is gone, as Linux's `mmget_not_zero` fails.
    pub fn userfault_write_protect(
        &self,
        start: u64,
        end: u64,
        protect: bool,
    ) -> Result<(), Errno> {
        self.with_data_mut(|data| data.userfault_write_protect(start, end, protect))
            .unwrap_or(Err(Errno(3))) // ESRCH
    }
    /// See [`AddressSpaceData::userfault_rw_protect`]; `ESRCH` once the
    /// space is gone.
    pub fn userfault_rw_protect(&self, start: u64, end: u64, protect: bool) -> Result<(), Errno> {
        self.with_data_mut(|data| data.userfault_rw_protect(start, end, protect))
            .unwrap_or(Err(Errno(3))) // ESRCH
    }
    /// See [`AddressSpaceData::userfault_rwp_end`], if the space still
    /// lives.
    pub fn userfault_rwp_end(&self, addr: GuestAddr) {
        self.with_data_mut(|data| data.userfault_rwp_end(addr));
    }
    /// See [`AddressSpaceData::userfault_target`]: the modes the mapping
    /// was registered with; `ESRCH` once the space is gone.
    pub fn userfault_target(&self, start: u64, end: u64) -> Result<u8, Errno> {
        self.with_data(|data| {
            data.userfault_target(start, end)
                .map(|m| m.userfault.map_or(0, |u| u.modes))
        })
        .unwrap_or(Err(Errno(3))) // ESRCH
    }
    /// See [`AddressSpaceData::userfault_fill_target`]; `ESRCH` once the
    /// space is gone.
    pub fn userfault_fill_target(&self, start: u64, end: u64) -> Result<FillTarget, Errno> {
        self.with_data(|data| data.userfault_fill_target(start, end))
            .unwrap_or(Err(Errno(3))) // ESRCH
    }
    /// See [`AddressSpaceData::userfault_fill_past_end`].
    #[must_use]
    pub fn userfault_fill_past_end(&self, page: u64) -> bool {
        self.with_data(|data| data.userfault_fill_past_end(page))
            .unwrap_or(false)
    }
    /// See [`AddressSpaceData::userfault_at`].
    #[must_use]
    pub fn userfault_at(&self, addr: u64) -> Option<u64> {
        self.with_data(|data| data.userfault_at(GuestAddr(addr)))
            .flatten()
    }
    /// The total length of the space's mappings and its initial break, or
    /// `None` once it is gone.
    #[must_use]
    pub fn size_and_break(&self) -> Option<(u64, u64)> {
        self.with_data(|data| {
            (
                data.mappings().map(|m| m.length).sum(),
                data.initial_break().0,
            )
        })
    }
}

/// Owned instruction bytes and their epoch, captured under one MMU lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeSnapshot {
    pub address_space: u64,
    pub generation: u64,
    pub bytes: Vec<u8>,
}

/// Locks a space's data, which nobody waits for: once the space is set up,
/// it is only locked with the serialization lock held.
fn lock_data(data: &Mutex<AddressSpaceData>) -> MutexGuard<'_, AddressSpaceData> {
    data.lock().unwrap_or_else(PoisonError::into_inner)
}

struct AddressSpaceGuard<'a> {
    data: MutexGuard<'a, AddressSpaceData>,
    _serialization: SpaceGuard<'a>,
}
impl std::ops::Deref for AddressSpaceGuard<'_> {
    type Target = AddressSpaceData;
    fn deref(&self) -> &Self::Target {
        &self.data
    }
}
impl std::ops::DerefMut for AddressSpaceGuard<'_> {
    /// Empties the [`ThreadTlb`]s first, by the epoch, and moves the layout
    /// on ([`CodeCounters`]): a mutable borrow may change the mappings, the
    /// page entries the TLBs copy, and the shared mappings and page caches.
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.data.code.bump_epoch();
        self.data.code.layout.fetch_add(1, Ordering::Release);
        &mut self.data
    }
}

#[cfg(test)]
mod code_generation_tests;
#[cfg(test)]
mod processes_tests;

#[cfg(test)]
mod jit_tests;
#[cfg(test)]
mod jit_tlb_tests;
#[cfg(test)]
mod threads_tests;
#[cfg(test)]
mod tlb_tests;
#[cfg(test)]
mod uffd_rwp_tests;
/// The number of core dump filter bits (Linux's `MMF_DUMP_FILTER_BITS`):
/// anonymous private and shared, file-backed private and shared, ELF
/// headers, hugetlb private and shared, and DAX private and shared.
pub const DUMP_FILTER_BITS: u32 = 9;
const DUMP_FILTER_MASK: u32 = (1 << DUMP_FILTER_BITS) - 1;
/// The filter a space starts with (`MMF_DUMP_FILTER_DEFAULT` with
/// `CONFIG_CORE_DUMP_DEFAULT_ELF_HEADERS`, as the CI runners' kernels have
/// it): anonymous private and shared memory, ELF headers and hugetlb
/// private memory.
pub const DEFAULT_DUMP_FILTER: u32 = 0x33;
/// Whether a space disabled transparent huge pages with
/// `PR_SET_THP_DISABLE` (Linux's `MMF_DISABLE_THP_COMPLETELY` and
/// `MMF_DISABLE_THP_EXCEPT_ADVISED`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThpDisable {
    #[default]
    No,
    /// For every VMA: `MADV_COLLAPSE` too is refused.
    Completely,
    /// Only where `MADV_HUGEPAGE` did not ask for them
    /// (`PR_THP_DISABLE_EXCEPT_ADVISED`).
    ExceptAdvised,
}
impl Default for AddressSpace {
    fn default() -> Self {
        Self::new()
    }
}
impl AddressSpace {
    #[must_use]
    pub fn new() -> Self {
        Self::with_data(AddressSpaceData::new(), Arc::default())
    }
    fn with_data(mut data: AddressSpaceData, serialization: Arc<SpaceMutex>) -> Self {
        Self {
            out_of_memory: Arc::clone(&data.out_of_memory),
            code: Arc::clone(&data.code),
            data: Arc::new_cyclic(|this| {
                data.this = Weak::clone(this);
                Mutex::new(data)
            }),
            serialization,
            ended_out_of_memory: AtomicBool::new(false),
            membarrier: AtomicU32::new(0),
            ldt: Mutex::new(Vec::new()),
        }
    }
    fn locked(&self) -> AddressSpaceGuard<'_> {
        let serialization = self.serialization.lock();
        AddressSpaceGuard {
            data: lock_data(&self.data),
            _serialization: serialization,
        }
    }
    /// Charges this space's frames to `meter`, and the frames of the spaces
    /// forked from it.
    #[must_use]
    pub fn with_memory_meter(self, meter: Arc<MemoryMeter>) -> Self {
        self.data
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .meter = Some(meter);
        self
    }
    /// Looks at `min_addr` as the machine's `vm.mmap_min_addr`, and so do
    /// the spaces forked from it.
    #[must_use]
    pub fn with_min_addr(self, min_addr: MinAddr) -> Self {
        self.data
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .min_addr = min_addr;
        self
    }
    /// The machine's `vm.mmap_min_addr` now, below which nothing is placed
    /// without a fixed address (`mmap_min_addr`).
    #[must_use]
    pub fn min_addr(&self) -> u64 {
        self.locked().min_addr()
    }
    /// Looks at `max_map_count` as the machine's `vm.max_map_count`, and so
    /// do the spaces forked from it.
    #[must_use]
    pub fn with_max_map_count(self, max_map_count: MaxMapCount) -> Self {
        self.data
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .max_map_count = max_map_count;
        self
    }
    /// Whether it has more VMAs than `vm.max_map_count`, so that no new
    /// mapping is made (`ENOMEM`), as `do_mmap` and `do_brk_flags` refuse
    /// one whatever it would merge with.
    #[must_use]
    pub fn too_many_maps(&self) -> bool {
        let data = self.locked();
        data.vmas_at_least(data.max_map_count() + 1)
    }
    /// How many VMAs it has, as `/proc/<pid>/maps` lists them (Linux's
    /// `map_count`).
    #[must_use]
    pub fn map_count(&self) -> u64 {
        self.locked().vma_count()
    }
    /// The meter this space's frames are charged to.
    #[must_use]
    pub fn memory_meter(&self) -> Option<Arc<MemoryMeter>> {
        self.locked().meter.clone()
    }
    /// Whether a write found no room under the meter since the last call.
    pub fn take_out_of_memory(&self) -> bool {
        self.out_of_memory.swap(false, Ordering::SeqCst)
    }
    /// Whether a write found no room under the meter, or what a program that
    /// runs here needed elsewhere did ([`Self::set_out_of_memory`]), and
    /// [`Self::take_out_of_memory`] did not take that since. Every process
    /// that runs in this space, now or later, ends then.
    #[must_use]
    pub fn is_out_of_memory(&self) -> bool {
        self.out_of_memory.load(Ordering::SeqCst)
    }
    /// Makes [`Self::is_out_of_memory`] true.
    pub fn set_out_of_memory(&self) {
        self.out_of_memory.store(true, Ordering::SeqCst);
    }
    /// Whether this is the first call, for the first process that finds it
    /// [`Self::is_out_of_memory`] to end the others that run here: one of
    /// them that starts only then finds it so itself.
    pub fn ends_out_of_memory(&self) -> bool {
        !self.ended_out_of_memory.swap(true, Ordering::SeqCst)
    }
    /// Private pages are shared until either space writes them, which
    /// copies them; MAP_SHARED pages stay shared. A shared serialization lock
    /// keeps cross-process memory operations indivisible.
    ///
    /// # Errors
    ///
    /// `ENOMEM` when the meter has no room for the copy of a pinned page
    /// ([`Self::pin`]), which the child gets at once.
    pub fn fork(&self) -> Result<Self, Errno> {
        let child = Self::with_data(self.locked().fork()?, self.serialization.clone());
        // Linux's dup_mm copies the mm whole, membarrier_state with it.
        child
            .membarrier
            .store(self.membarrier.load(Ordering::SeqCst), Ordering::SeqCst);
        // ldt_dup_context copies the parent's LDT.
        child
            .ldt()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone_from(&self.ldt.lock().unwrap_or_else(PoisonError::into_inner));
        Ok(child)
    }
    /// Marks a newly created mapping as Linux MAP_SHARED, independently of VM sharing.
    pub fn mark_shared(&self, addr: GuestAddr, len: u64) -> Result<(), Errno> {
        self.locked()
            .mark_shared(addr, len, None, SharedWrites::Allowed, None)
    }
    /// Makes the newly created mapping `[addr, addr+len)` show `pages` from
    /// key `offset` on, a file's page cache from that file offset, as a
    /// Linux `MAP_SHARED` mapping of the file; `writes` says whether
    /// `mprotect` may make it writable.
    pub fn share_pages(
        &self,
        addr: GuestAddr,
        len: u64,
        pages: &SharedPages,
        offset: u64,
        writes: SharedWrites,
    ) -> Result<(), Errno> {
        self.locked().share_pages(addr, len, pages, offset, writes)
    }
    /// See [`AddressSpaceData::remap_shared_pages`], under one hold of the
    /// locks, as Linux's `remap_file_pages` holds its `mmap_lock` for writing.
    pub fn remap_shared_pages(
        &self,
        start: GuestAddr,
        len: u64,
        offset: Result<u64, Errno>,
    ) -> Result<(), Errno> {
        self.locked().remap_shared_pages(start.0, len, offset)
    }
    /// Where a mapping of `len` bytes would go by `placement` now, with
    /// nothing changed ([`AddressSpaceData::place`]): `mmap` finds this
    /// before it looks at what it may lock and at its file, as Linux's
    /// `do_mmap` calls `get_unmapped_area` first. The mapping itself finds
    /// its place again as it is made.
    pub fn place(&self, placement: Placement, len: u64) -> Result<GuestAddr, Errno> {
        self.locked().place(placement, len).map(GuestAddr)
    }
    /// Maps `len` bytes where `placement` says and attaches `backing` to
    /// them, under one hold of the locks, as Linux's `mmap` does under its
    /// `mmap_lock`: no other thread sees the mapping before it shows what it
    /// maps, nor maps the range in between. When the backing cannot be
    /// attached, the new mapping goes, and what it replaced stays gone.
    pub fn map_backed(
        &self,
        placement: Placement,
        len: u64,
        prot: Prot,
        kind: MappingKind,
        backing: Backing<'_>,
    ) -> Result<GuestAddr, Errno> {
        self.map_charged(placement, len, prot, kind, backing, None)
    }
    /// [`Self::map_backed`] of memory that `charge` charges against
    /// overcommit, which refuses it (`ENOMEM`) before anything changes: a
    /// fixed mapping once what it replaces could be unmapped, as Linux
    /// charges in `__mmap_setup` after `vms_gather_munmap_vmas`, and
    /// shared anonymous memory as its file is made (`shmem_zero_setup`).
    pub fn map_charged(
        &self,
        placement: Placement,
        len: u64,
        prot: Prot,
        kind: MappingKind,
        backing: Backing<'_>,
        charge: Option<Charge>,
    ) -> Result<GuestAddr, Errno> {
        let mut data = self.locked();
        // What shared anonymous memory's file charges while it lives.
        let mut shmem = None;
        if let Some(charge) = charge {
            let pages = GuestAddr(len)
                .page_align_up()
                .map_or(u64::MAX, |len| len.0 / PAGE_SIZE);
            let replaced = match placement {
                Placement::Replacing(at) => {
                    data.unmap_refused(at, len)?;
                    let end = at.0.saturating_add(pages.saturating_mul(PAGE_SIZE));
                    data.charged_pages_in(at.0, end)
                }
                _ => 0,
            };
            let allowed = match charge {
                // `charged` pages, asked for only when there are some.
                Charge::Private(mut overcommit) => {
                    let charged = pages.saturating_sub(replaced);
                    charged == 0 || overcommit.take(charged)
                }
                Charge::Shared {
                    mut overcommit,
                    charges,
                } => {
                    shmem = Some((charges, pages));
                    overcommit.take(pages)
                }
            };
            if !allowed {
                return Err(Errno::ENOMEM);
            }
        }
        let at = data.place(placement, len)?;
        if let Placement::Replacing(_) = placement {
            data.unmap(GuestAddr(at), len)?;
        }
        let at = data.map(Some(GuestAddr(at)), len, prot, kind)?;
        let attached = match backing {
            Backing::None => Ok(()),
            Backing::SharedAnonymous(writes, owner) => {
                data.mark_shared(at, len, shmem, writes, owner)
            }
            Backing::Shared {
                pages,
                offset,
                writes,
            } => data.share_pages(at, len, pages, offset, writes),
            Backing::Cache { pages, offset } => data.back_with_cache(at, len, pages, offset),
        };
        if let Err(error) = attached {
            let _ = data.unmap(at, len);
            return Err(error);
        }
        Ok(at)
    }
    #[must_use]
    pub fn id(&self) -> u64 {
        self.locked().id()
    }
    #[must_use]
    pub fn code_generation(&self) -> u64 {
        self.locked().code_generation()
    }
    /// [`Self::code_generation`], taking the locks only when the space has
    /// been borrowed mutably since it last watched the shared mappings and
    /// page caches it may run code from: those change only then. One load
    /// otherwise, as the interpreter makes before every instruction.
    /// Reading the generation before fetching the instruction keeps a
    /// decoded instruction from outliving a change, as every store to code
    /// that was fetched bumps the generation after it.
    #[must_use]
    #[inline]
    pub fn code_generation_cached(&self) -> u64 {
        let layout = self.code.layout.load(Ordering::Acquire);
        if self.code.watched.load(Ordering::Acquire) != layout.wrapping_add(1) {
            return self.code_generation_locked();
        }
        self.code.generation.load(Ordering::SeqCst)
    }
    #[cold]
    #[inline(never)]
    fn code_generation_locked(&self) -> u64 {
        self.locked().code_generation()
    }
    /// Reads cache identity and generation under the same serialization guard.
    #[must_use]
    pub fn code_epoch(&self) -> (u64, u64) {
        let data = self.locked();
        (data.id(), data.code_generation())
    }
    /// Captures executable bytes without a fetch/generation race. JIT blocks
    /// are bounded to 960 bytes; callers cannot request unbounded allocations.
    pub fn code_snapshot(&self, address: GuestAddr, maximum: usize) -> Result<CodeSnapshot, Fault> {
        let data = self.locked();
        let mut bytes = vec![0; maximum.min(960)];
        let count = data.fetch_partial(address, &mut bytes)?;
        bytes.truncate(count);
        Ok(CodeSnapshot {
            address_space: data.id(),
            generation: data.code_generation(),
            bytes,
        })
    }
    /// Checks the captured epoch and serializes translated execution with all
    /// mapping changes and the writes that take the locks, including another
    /// process's shared writes. A store through a thread's [`ThreadTlb`]
    /// takes no lock, so it may land while the code runs: as the code touches
    /// no guest memory, that is as if it landed just after the check.
    /// The callback must not reenter this AddressSpace: it may only execute
    /// register-only translated code against its private CPU scratch buffer.
    pub fn with_code_epoch<T>(
        &self,
        address_space: u64,
        generation: u64,
        execute: impl FnOnce() -> T,
    ) -> Option<T> {
        let data = self.locked();
        if data.id() != address_space || data.code_generation() != generation {
            return None;
        }
        Some(execute())
    }
    /// Marks `[addr, addr+len)` written, as Linux's write faults do when it
    /// populates a writable private mapping ([`Mapping::anon_vma`]).
    pub fn mark_written(&self, addr: GuestAddr, len: u64) {
        self.locked().mark_written(addr, len);
    }
    /// Marks the mappings in `[addr, addr+len)` as of a file on a `noexec`
    /// mount, which never becomes executable ([`Mapping::no_exec`]).
    pub fn set_no_exec(&self, addr: GuestAddr, len: u64) {
        self.locked().set_no_exec(addr, len);
    }
    /// The start and length of the Linux VMA holding `addr`: the mapping
    /// there and the adjacent ones Linux would have merged with it.
    pub fn vma_at(&self, addr: GuestAddr) -> Option<(GuestAddr, u64)> {
        self.locked()
            .region_at(addr.0)
            .map(|(start, end)| (GuestAddr(start), end - start))
    }
    /// The core dump's view of the Linux VMA at `addr` ([`CoreState`]).
    pub fn core_state(&self, addr: GuestAddr) -> CoreState {
        let (state, file) = self.locked().core_state(addr.0);
        // Asked with the lock released: the file's own state may take time.
        CoreState {
            linked: state.shared && file.as_ref().is_some_and(|source| source.linked()),
            executable: file.is_some_and(|source| source.executable()),
            ..state
        }
    }
    /// What `mincore` says of the page at `addr`: `None` if it is not mapped,
    /// or whether it is in memory.
    #[must_use]
    pub fn resident(&self, addr: GuestAddr) -> Option<bool> {
        self.locked().resident(addr.page_align_down().0)
    }
    /// What the page table holds for the page at `addr`, `None` if it is
    /// not mapped ([`PageState`]).
    #[must_use]
    pub fn page_state(&self, addr: GuestAddr) -> Option<PageState> {
        self.locked().page_state(addr.page_align_down().0)
    }
    /// Where `addr` lies in shared memory, if a shared mapping holds it: the
    /// memory's id and the offset in it. Every mapping of that memory, in
    /// any address space, gives the same pair, as the inode and page index of
    /// Linux's `get_futex_key` do.
    #[must_use]
    pub fn shared_offset(&self, addr: GuestAddr) -> Option<(u64, u64)> {
        self.locked()
            .shared_at(addr.0)
            .map(|shared| (shared.pages.id, addr.0.wrapping_add(shared.shift)))
    }
    /// The file a page at `addr` is of ([`PageSource::futex_file`]), by its
    /// device and inode, and the offset of `addr` in it; `None` for any
    /// other memory. Whether the page is still the file's own, not a
    /// private copy, the caller looks at.
    #[must_use]
    pub fn file_key(&self, addr: GuestAddr) -> Option<((u64, u64), u64)> {
        let data = self.locked();
        let (source, offset) = data.file_at(addr.0)?;
        source.futex_file().then(|| (source.identity(), offset))
    }
    /// The page cache a private mapping of a file shows at `addr`, by the
    /// id and the offset that [`Self::shared_offset`] gives for a shared
    /// mapping of it; `None` for one that has its own copy of the file.
    #[must_use]
    pub fn cache_offset(&self, addr: GuestAddr) -> Option<(u64, u64)> {
        let data = self.locked();
        let backing = data.backing_at(addr.0)?;
        Some((
            backing.cache.as_ref()?.id,
            addr.0.wrapping_add(backing.shift),
        ))
    }
    /// The file the mapping at `addr` maps, for a core's `NT_FILE` note.
    pub fn mapped_file(&self, addr: GuestAddr) -> Option<MappedFile> {
        let (source, offset) = self.locked().mapped_file(addr.0)?;
        // Named with the lock released: the file's own state may take time.
        Some(MappedFile {
            name: source.as_ref().and_then(|source| source.name()),
            source: source.is_some(),
            offset,
        })
    }
    /// A full barrier on every thread of this space, as Linux's
    /// `membarrier` gives: when it returns, each other thread's accesses
    /// before some point during it are seen by this thread, and its accesses
    /// after that point see this thread's before the call. A host fence
    /// alone would not do, as most accesses take no lock. The locks wait for
    /// the accesses that take them, and moving the epoch on waits for the
    /// stores under way without them and sends the next accesses of each
    /// thread to the locks, after this thread's.
    pub fn barrier(&self) {
        std::sync::atomic::fence(Ordering::SeqCst);
        self.locked().code.bump_epoch();
        std::sync::atomic::fence(Ordering::SeqCst);
    }
    /// The core dump filter bits of the space ([`DEFAULT_DUMP_FILTER`] at
    /// first), which an `execve`'s new space takes from the old.
    #[must_use]
    pub fn dump_filter(&self) -> u32 {
        self.locked().dump_filter
    }
    /// Sets the core dump filter bits, the low [`DUMP_FILTER_BITS`].
    pub fn set_dump_filter(&self, bits: u32) {
        self.locked().dump_filter = bits & DUMP_FILTER_MASK;
    }
    /// Where the vDSO's code starts, once it is mapped: kept by a fork and
    /// by an `munmap` of it, moved by an `mremap` of it.
    #[must_use]
    pub fn vdso(&self) -> Option<u64> {
        self.locked().vdso
    }
    /// Notes where the vDSO's code was mapped.
    pub fn set_vdso(&self, at: u64) {
        self.locked().vdso = Some(at);
    }
    /// What `PR_SET_THP_DISABLE` set ([`ThpDisable::No`] at first), which
    /// an `execve`'s new space takes from the old.
    #[must_use]
    pub fn thp_disable(&self) -> ThpDisable {
        self.locked().thp_disable
    }
    pub fn set_thp_disable(&self, value: ThpDisable) {
        self.locked().thp_disable = value;
    }
    /// Whether `PR_SET_MEMORY_MERGE` turned KSM on for every mapping
    /// (`false` at first), which an `execve`'s new space takes from the old.
    #[must_use]
    pub fn merge_any(&self) -> bool {
        self.locked().merge_any
    }
    /// `PR_SET_MEMORY_MERGE` ([`AddressSpaceData::set_merge_any`]).
    pub fn set_merge_any(&self, on: bool) {
        self.locked().set_merge_any(on);
    }
    /// The kernel's `membarrier` state for this space, shared by every
    /// thread that runs in it.
    #[must_use]
    pub fn membarrier_state(&self) -> &AtomicU32 {
        &self.membarrier
    }
    /// The space's local descriptor table, shared by every thread that runs
    /// in it.
    #[must_use]
    pub fn ldt(&self) -> &Mutex<Vec<u64>> {
        &self.ldt
    }
    /// This space's VMAs as `/proc/<pid>/maps` reads them ([`MemoryView`]).
    #[must_use]
    pub fn view(&self) -> MemoryView {
        MemoryView {
            data: Arc::downgrade(&self.data),
            serialization: Arc::clone(&self.serialization),
        }
    }
    /// A consistent mapping snapshot; borrowed entries cannot outlive the lock.
    pub fn mappings(&self) -> impl Iterator<Item = Mapping> {
        self.locked()
            .mappings()
            .copied()
            .collect::<Vec<_>>()
            .into_iter()
    }
    /// The mappings that `[start, end)` reaches into, in address order.
    #[must_use]
    pub fn mappings_in(&self, start: u64, end: u64) -> Vec<Mapping> {
        self.locked().mappings_in(start, end)
    }
    pub fn set_mmap_top(&mut self, top: GuestAddr) {
        self.locked().set_mmap_top(top);
    }
    /// Places mappings without a fixed address upward from `base`, as
    /// Linux's legacy layout does, or (`None`) down from the top.
    pub fn set_bottom_up(&mut self, base: Option<GuestAddr>) {
        self.locked().set_bottom_up(base);
    }
    /// The lowest address from `from`, a multiple of `align` (a power of
    /// two), with `len` free bytes below TASK_SIZE.
    #[must_use]
    pub fn lowest_gap(&self, from: GuestAddr, len: u64, align: u64) -> Option<GuestAddr> {
        self.locked().lowest_gap(from.0, len, align).map(GuestAddr)
    }
    #[must_use]
    pub fn bottom_up(&self) -> Option<u64> {
        self.locked().bottom_up()
    }
    pub fn read(&self, addr: GuestAddr, buf: &mut [u8]) -> Result<(), Fault> {
        let mut retry = None;
        loop {
            if self.read_unlocked(addr, buf, Access::Read) {
                return Ok(());
            }
            // The lock goes before the fault is resolved ([`faults::Resolver`]).
            let result = self.locked().read(addr, buf);
            match result {
                Err(fault) if faults::resolve(|| self.view(), &fault, &mut retry) => {}
                result => return result,
            }
        }
    }
    /// Runs `f` on this thread's [`ThreadTlb`] if it holds this space's
    /// pages; `None` otherwise, which empties it for the locked path to fill.
    #[inline]
    fn with_thread_tlb<T>(&self, f: impl FnOnce(&Tlb) -> Option<T>) -> Option<T> {
        let epoch = self.code.epoch.load(Ordering::Acquire);
        THREAD_TLB.with(|cell| {
            let mut thread = cell.try_borrow_mut().ok()?;
            if thread.epoch != epoch {
                thread.tlb.flush();
                thread.epoch = epoch;
                return None;
            }
            f(&thread.tlb)
        })
    }
    /// Reads `buf`, which lies in one page, through this thread's
    /// [`ThreadTlb`] without a lock; `false` when the TLB does not hold the
    /// page or the access is not permitted there.
    #[inline]
    fn read_unlocked(&self, addr: GuestAddr, buf: &mut [u8], access: Access) -> bool {
        let Some(page) = AddressSpaceData::single_page(addr, buf.len()) else {
            return false;
        };
        self.with_thread_tlb(|tlb| {
            let entry = tlb.get(page).filter(|e| access.permitted(e.prot))?;
            // The first fetch from a page marks it under the locks.
            if access == Access::Fetch && !entry.fetched.load(Ordering::Acquire) {
                return None;
            }
            match entry.frame.get() {
                Some(frame) => frame.read(page_offset(addr.0), buf),
                None => buf.fill(0),
            }
            Some(())
        })
        .is_some()
    }
    /// Reads guest memory whatever its protection, as Linux's core dump
    /// does: a page that is mapped at all reads.
    pub fn read_for_dump(&self, addr: GuestAddr, buf: &mut [u8]) -> Result<(), Fault> {
        self.locked().read_for_dump(addr, buf)
    }
    /// Brings the page at `addr` in by reading it whatever its protection,
    /// as Linux's `populate_vma_page_range` does (`FOLL_FORCE`), through
    /// `get_user_pages` as [`faults::through_gup`] (or, for a call made in
    /// [`faults::through_gup_locked`], that).
    pub fn populate(&self, addr: GuestAddr) -> Result<(), Fault> {
        let mut retry = None;
        loop {
            let result = self.locked().read_for_dump(addr, &mut [0]);
            match result {
                Err(fault) if faults::resolve(|| self.view(), &fault, &mut retry) => {}
                result => return result,
            }
        }
    }
    /// Reads guest memory for a core dump, leaving the holes Linux's
    /// `FOLL_DUMP` leaves ([`AddressSpaceData::read_for_core`]).
    pub fn read_for_core(&self, addr: GuestAddr, buf: &mut [u8]) -> Result<(), Fault> {
        self.locked().read_for_core(addr, buf)
    }
    pub fn write(&self, addr: GuestAddr, buf: &[u8]) -> Result<(), Fault> {
        let mut retry = None;
        loop {
            if self.write_unlocked(addr, buf) {
                return Ok(());
            }
            let result = Self::write_locked(self.locked(), addr, buf);
            match result {
                Err(fault) if faults::resolve(|| self.view(), &fault, &mut retry) => {}
                result => return result,
            }
        }
    }
    /// Runs `f`, which stores, on this thread's [`ThreadTlb`] if it holds
    /// this space's pages, as [`Self::with_thread_tlb`] does, and says
    /// meanwhile that a store is under way ([`ThreadTlb::storing`]).
    #[inline]
    fn storing_through_thread_tlb<T>(&self, f: impl FnOnce(&Tlb) -> Option<T>) -> Option<T> {
        let epoch = self.code.epoch.load(Ordering::Acquire);
        THREAD_TLB.with(|cell| {
            let mut thread = cell.try_borrow_mut().ok()?;
            if thread.epoch != epoch {
                thread.tlb.flush();
                thread.epoch = epoch;
                return None;
            }
            // Read again after saying so, both `SeqCst`: a change that moved
            // the epoch on before this either shows here, or waits for this
            // store to end ([`CodeCounters::bump_epoch`]).
            thread.storing.store(epoch, Ordering::SeqCst);
            let result = if self.code.epoch.load(Ordering::SeqCst) == epoch {
                #[cfg(test)]
                if let Some(stall) = STORE_STALL.get() {
                    std::thread::sleep(stall);
                }
                f(&thread.tlb)
            } else {
                None
            };
            // `Release`: a change that sees the store ended sees its bytes.
            thread.storing.store(NOT_STORING, Ordering::Release);
            result
        })
    }
    /// Writes `buf`, which lies in one page, through this thread's
    /// [`ThreadTlb`] without a lock; `false` when the TLB does not hold the
    /// page, or the page has had no first write or shares its frame with
    /// `fork`, or may not be written.
    #[inline]
    fn write_unlocked(&self, addr: GuestAddr, buf: &[u8]) -> bool {
        let Some(page) = AddressSpaceData::single_page(addr, buf.len()) else {
            return false;
        };
        self.storing_through_thread_tlb(|tlb| {
            let target = Self::writable(tlb, page)?;
            target.frame.write(page_offset(addr.0), buf);
            self.wrote(&target);
            Some(())
        })
        .is_some()
    }
    /// What a store through `tlb` to `page` writes, which [`Self::wrote`]
    /// is given after the bytes; for a shared page, its memory's generation
    /// has moved on before them, as `store_with` does under the locks. A
    /// private page-cache page has `cow` set and is left out: it is copied
    /// under the locks first. `code` says whether the page is executable
    /// code that was fetched ([`FrameCell::fetched`]).
    #[inline]
    fn writable(tlb: &Tlb, page: u64) -> Option<StoreTarget<'_>> {
        let entry = tlb
            .get(page)
            .filter(|e| e.prot.contains(Prot::WRITE) && !e.cow)?;
        let target = StoreTarget {
            frame: entry.frame.get()?,
            // `Relaxed`: a mark set before this entry was remembered, under
            // the locks, is seen; one set since moved the epoch on first,
            // which waits for this store ([`AddressSpaceData::mark_fetched`]).
            code: entry.prot.contains(Prot::EXEC) && entry.fetched.load(Ordering::Relaxed),
            shared: entry.shared.as_ref(),
        };
        if let Some(shared) = target.shared {
            shared.changed();
        }
        Some(target)
    }
    /// After a store through a [`ThreadTlb`], as in `store_with`, after the
    /// bytes: a store to code that was fetched makes the decoded
    /// instructions stale, and a shared page becomes dirty, for write-back,
    /// and moves its memory's generation on again, so that a write-back that
    /// ran between the two bumps sees a change after it. A private page is
    /// never written back, so it need not be marked dirty.
    #[inline]
    fn wrote(&self, target: &StoreTarget<'_>) {
        if target.code {
            self.code.generation.fetch_add(1, Ordering::Release);
        }
        if let Some(shared) = target.shared {
            target.frame.dirty.store(true, Ordering::Release);
            shared.changed();
        }
    }
    /// Writes guest memory, which requires `PROT_WRITE`, through a shared
    /// borrow, so that the epoch stays and the [`ThreadTlb`]s survive, unless
    /// a page took its first write, which marks its mapping written.
    fn write_locked(
        mut data: AddressSpaceGuard<'_>,
        addr: GuestAddr,
        buf: &[u8],
    ) -> Result<(), Fault> {
        if data.write_with(addr, buf, Access::Write)? && data.needs_anon_vma(addr, buf.len() as u64)
        {
            data.mark_written(addr, buf.len() as u64);
        }
        Ok(())
    }
    /// Checks a syscall buffer's read permission before allocating a copy.
    pub fn check_read(&self, addr: GuestAddr, len: usize) -> Result<(), Fault> {
        self.check_access(addr, len, Access::Read, false)
    }
    /// Whether a copy from the bytes would fault nowhere, without serving a
    /// fault: `false` too for a page that a `userfaultfd` still has to fill.
    pub fn readable_now(&self, addr: GuestAddr, len: usize) -> bool {
        let data = self.locked();
        data.check(&data.read_directory(), addr, len, Access::Read, false)
            .is_ok()
    }
    /// Checks a stack allocation's write permission without changing bytes.
    pub fn check_write(&self, addr: GuestAddr, len: usize) -> Result<(), Fault> {
        self.check_access(addr, len, Access::Write, false)
    }
    /// [`Self::check_read`] in place of the first access of a copy from the
    /// bytes, whose failure the system call gives as its own: a fault there
    /// that fails counts as the copy's would, where a check alone counts
    /// none.
    pub fn check_read_as_copy(&self, addr: GuestAddr, len: usize) -> Result<(), Fault> {
        self.check_access(addr, len, Access::Read, true)
    }
    /// [`Self::check_write`] in place of a copy into the bytes that a
    /// system call makes no further: a fault there that fails counts as the
    /// copy's would, where a check alone counts none.
    pub fn check_write_as_copy(&self, addr: GuestAddr, len: usize) -> Result<(), Fault> {
        self.check_access(addr, len, Access::Write, true)
    }
    fn check_access(
        &self,
        addr: GuestAddr,
        len: usize,
        access: Access,
        counted: bool,
    ) -> Result<(), Fault> {
        let mut retry = None;
        loop {
            let result = {
                let data = self.locked();
                data.check(&data.read_directory(), addr, len, access, false)
            };
            let resolve =
                |fault: &Fault, retry: &mut _| faults::resolve(|| self.view(), fault, retry);
            match result {
                // A check is no copy: it counts no fault that fails, but for
                // one in place of a copy.
                Err(fault)
                    if if counted {
                        resolve(&fault, &mut retry)
                    } else {
                        faults::uncounted(|| resolve(&fault, &mut retry))
                    } => {}
                result => return result,
            }
        }
    }
    /// Brings the page at `addr` in for a read, a `write` or a `fetch` of the
    /// calling host thread's guest code, which its fault was refused for
    /// ([`faults::arm`]); whether it could be. The fault counts as the
    /// code's own.
    #[must_use]
    pub fn touch(&self, addr: GuestAddr, write: bool, fetch: bool) -> bool {
        faults::taken_as_own(|| {
            if fetch {
                self.fetch(addr, &mut [0]).is_ok()
            } else if write {
                let mut data = self.locked();
                data.prepare_write(addr, 1, Access::Write)
                    .map(|first| {
                        if first {
                            data.mark_written(addr, 1);
                        }
                    })
                    .is_ok()
            } else {
                self.read(addr, &mut [0]).is_ok()
            }
        })
    }
    /// Brings in the page at `addr` for a fetch of the calling host thread's
    /// guest code that may not run it: Linux handles such a fault as a
    /// read's, and refuses the fetch once the page is there. The fault
    /// counts as the code's own.
    ///
    /// # Errors
    /// The fault of a read there.
    pub fn bring_in(&self, addr: GuestAddr) -> Result<(), Fault> {
        faults::taken_as_own(|| self.read(addr, &mut [0]))
    }
    /// Tries the access of the calling host thread's guest code `addr`
    /// again once a `userfaultfd`'s wait for it has ended, as Linux's
    /// `do_user_addr_fault` retries the fault: the page is brought in if it
    /// is still missing and may be, and the retry counts as a fault of the
    /// code whether it brought anything in or not. As the first try of a
    /// fault of user code runs under the VMA's lock, whose retry is not
    /// `FAULT_FLAG_TRIED`, it is a minor one. Nothing while the page still
    /// waits; the instruction then faults again. It is for a fault of the
    /// guest's code alone: a kernel access's retry is a major fault, which
    /// `faults::resolve` counts.
    pub fn retry_own_fault(&self, addr: GuestAddr, write: bool, fetch: bool) {
        if self.userfault_for(addr, write, fetch).is_some() {
            return;
        }
        let (done, counted) = faults::noted(|| self.touch(addr, write, fetch));
        if done && !counted {
            faults::taken_as_own(|| {
                faults::count(
                    faults::At {
                        addr: addr.0,
                        present: true,
                    },
                    write,
                );
            });
        }
    }
    pub fn fetch(&self, addr: GuestAddr, buf: &mut [u8]) -> Result<(), Fault> {
        self.locked().fetch(addr, buf)
    }
    pub fn fetch_partial(&self, addr: GuestAddr, buf: &mut [u8]) -> Result<usize, Fault> {
        // A write to an executable page that was fetched from moves the code
        // generation on after its bytes, so a fetch here that follows a read
        // of the new generation reads the new bytes, as one under the lock
        // does. A page not fetched from yet is marked under the locks.
        if self.read_unlocked(addr, buf, Access::Fetch) {
            return Ok(buf.len());
        }
        self.locked().fetch_partial(addr, buf)
    }
    pub fn write_initial(&self, addr: GuestAddr, buf: &[u8]) -> Result<(), Fault> {
        self.locked().write_initial(addr, buf)
    }
    pub fn read_u64(&self, addr: GuestAddr) -> Result<u64, Fault> {
        self.read_value(addr, 8)
    }
    pub fn write_u64(&self, addr: GuestAddr, value: u64) -> Result<(), Fault> {
        self.write_value(addr, 8, value)
    }
    /// Where compiled code running on this thread finds what it reads to
    /// load and store through this thread's TLB ([`JitSlot`]).
    #[must_use]
    pub fn jit_access(&self) -> JitAccess {
        let slots = THREAD_TLB.with(|cell| {
            cell.try_borrow().ok().map(|thread| {
                (
                    thread.tlb.jit.as_ptr().addr() as u64,
                    address_of(&thread.storing),
                )
            })
        });
        // A TLB that is in use cannot be had; nothing holds in these slots,
        // so every access takes the calls below.
        let (slots, storing) =
            slots.unwrap_or_else(|| (NO_JIT_SLOTS.as_ptr().addr() as u64, address_of(&NO_STORING)));
        JitAccess {
            slots,
            storing,
            epoch: address_of(&self.code.epoch),
        }
    }
    /// [`Self::read_value`] for compiled code, which then fills the page's
    /// [`JitSlot`], so that the next access reads it there.
    pub fn jit_read_value(&self, addr: GuestAddr, size: usize) -> Result<u64, Fault> {
        let value = self.read_value(addr, size)?;
        self.fill_jit(addr);
        Ok(value)
    }
    /// [`Self::read_value_for_write`] for compiled code, which then fills
    /// the page's [`JitSlot`] as [`Self::jit_read_value`] does.
    pub fn jit_read_value_for_write(&self, addr: GuestAddr, size: usize) -> Result<u64, Fault> {
        let value = self.read_value_for_write(addr, size)?;
        self.fill_jit(addr);
        Ok(value)
    }
    /// [`Self::write_value`] for compiled code, which then fills the page's
    /// [`JitSlot`] as [`Self::jit_read_value`] does.
    pub fn jit_write_value(&self, addr: GuestAddr, size: usize, value: u64) -> Result<(), Fault> {
        self.write_value(addr, size, value)?;
        self.fill_jit(addr);
        Ok(())
    }
    /// Fills the [`JitSlot`] of the page of `addr` when this thread's TLB
    /// holds this space's entry of it.
    fn fill_jit(&self, addr: GuestAddr) {
        let epoch = self.code.epoch.load(Ordering::Acquire);
        let page = addr.0 & !(PAGE_SIZE - 1);
        THREAD_TLB.with(|cell| {
            if let Ok(thread) = cell.try_borrow()
                && thread.epoch == epoch
            {
                thread.tlb.fill_jit(page, epoch);
            }
        });
    }
    /// The epoch and the pages that the [`JitSlot`] of `page` holds for
    /// reads and writes, for tests.
    #[cfg(test)]
    fn jit_slot(&self, page: u64) -> (bool, u64, u64) {
        THREAD_TLB.with(|cell| {
            let thread = cell.borrow();
            let slot = &thread.tlb.jit[Tlb::slot(page)];
            (
                slot.epoch.load(Ordering::Relaxed) == self.code.epoch.load(Ordering::Relaxed),
                slot.read.load(Ordering::Relaxed),
                slot.write.load(Ordering::Relaxed),
            )
        })
    }
    /// The little-endian value of `size` bytes, of which 8 are the most it
    /// takes, as [`Self::read`] gives them, with one atomic access where they
    /// lie in one word.
    #[inline]
    pub fn read_value(&self, addr: GuestAddr, size: usize) -> Result<u64, Fault> {
        if let Some(value) = self.read_value_unlocked(addr, size) {
            return Ok(value);
        }
        let mut bytes = [0; WORD_BYTES];
        self.read(addr, &mut bytes[..size.min(WORD_BYTES)])?;
        Ok(u64::from_le_bytes(bytes))
    }
    /// The value [`Self::read_value`] gives, of the destination of an
    /// instruction that reads and writes it: a page that is not ready to be
    /// written is made so first, so that its fault is the write's
    /// ([`AddressSpaceData::read_for_write`]). Through this thread's
    /// [`ThreadTlb`] without a lock where [`Self::write_value`] would store
    /// without one.
    #[inline]
    pub fn read_value_for_write(&self, addr: GuestAddr, size: usize) -> Result<u64, Fault> {
        let offset = page_offset(addr.0);
        if size != 0 && offset % WORD_BYTES + size <= WORD_BYTES {
            let value = self.with_thread_tlb(|tlb| {
                let entry = tlb
                    .get(addr.0 - offset as u64)
                    .filter(|e| e.prot.contains(Prot::WRITE) && !e.cow)?;
                let word = entry.frame.get()?.words[offset / WORD_BYTES].load(Ordering::Acquire);
                Some(word >> (8 * (offset % WORD_BYTES)) & value_mask(size))
            });
            if let Some(value) = value {
                return Ok(value);
            }
        }
        let mut bytes = [0; WORD_BYTES];
        let buf = &mut bytes[..size.min(WORD_BYTES)];
        let mut retry = None;
        loop {
            let result = {
                let mut data = self.locked();
                data.read_for_write(addr, buf).map(|first| {
                    if first && data.needs_anon_vma(addr, buf.len() as u64) {
                        data.mark_written(addr, buf.len() as u64);
                    }
                })
            };
            match result {
                Ok(()) => return Ok(u64::from_le_bytes(bytes)),
                Err(fault) if faults::resolve(|| self.view(), &fault, &mut retry) => {}
                Err(fault) => return Err(fault),
            }
        }
    }
    /// [`Self::read_unlocked`] of `size` bytes, 1 to 8, that lie in one word.
    #[inline]
    fn read_value_unlocked(&self, addr: GuestAddr, size: usize) -> Option<u64> {
        let offset = page_offset(addr.0);
        let within = offset % WORD_BYTES;
        if size == 0 || within + size > WORD_BYTES {
            return None;
        }
        self.with_thread_tlb(|tlb| {
            let entry = tlb
                .get(addr.0 - offset as u64)
                .filter(|e| e.prot.allows_read())?;
            let Some(frame) = entry.frame.get() else {
                return Some(0);
            };
            let word = frame.words[offset / WORD_BYTES].load(Ordering::Acquire);
            Some(word >> (8 * within) & value_mask(size))
        })
    }
    /// Writes the low `size` bytes of `value`, of which 8 are the most it
    /// takes, as [`Self::write`] does.
    #[inline]
    pub fn write_value(&self, addr: GuestAddr, size: usize, value: u64) -> Result<(), Fault> {
        if self.write_value_unlocked(addr, size, value) {
            return Ok(());
        }
        self.write(addr, &value.to_le_bytes()[..size.min(WORD_BYTES)])
    }
    /// [`Self::write_unlocked`] of `size` bytes, 1 to 8, that lie in one word.
    #[inline]
    fn write_value_unlocked(&self, addr: GuestAddr, size: usize, value: u64) -> bool {
        let offset = page_offset(addr.0);
        if size == 0 || offset % WORD_BYTES + size > WORD_BYTES {
            return false;
        }
        self.storing_through_thread_tlb(|tlb| {
            let target = Self::writable(tlb, addr.0 - offset as u64)?;
            target.frame.write_value(offset, size, value);
            self.wrote(&target);
            Some(())
        })
        .is_some()
    }
    pub fn map(
        &mut self,
        addr: Option<GuestAddr>,
        len: u64,
        prot: Prot,
        kind: MappingKind,
    ) -> Result<GuestAddr, Errno> {
        self.map_shared(addr, len, prot, kind)
    }
    /// Mapping access for host workers sharing an address space (guest threads).
    pub fn map_shared(
        &self,
        addr: Option<GuestAddr>,
        len: u64,
        prot: Prot,
        kind: MappingKind,
    ) -> Result<GuestAddr, Errno> {
        self.locked().map(addr, len, prot, kind)
    }
    /// Ends a new mapping `[addr, end)` that `mmap` made and flagged: it
    /// is soft-dirty, and so is the Linux VMA it merged with
    /// ([`AddressSpaceData::spread_soft_dirty`]).
    pub fn mapped(&self, addr: GuestAddr, end: u64) {
        self.locked().merged(addr.0, end);
    }
    pub fn unmap(&mut self, addr: GuestAddr, len: u64) -> Result<(), Errno> {
        self.unmap_shared(addr, len)
    }
    pub fn unmap_shared(&self, addr: GuestAddr, len: u64) -> Result<(), Errno> {
        self.locked().unmap(addr, len)
    }
    /// See [`AddressSpaceData::seal`].
    pub fn seal_shared(&self, addr: GuestAddr, len: u64) -> Result<(), Errno> {
        let mut data = self.locked();
        let result = data.seal(addr, len);
        data.merged(addr.0, addr.0.saturating_add(len));
        result
    }
    /// See [`AddressSpaceData::removals`]: the memory to free, which the
    /// kernel frees with the lock released, as its file may take time.
    #[must_use]
    pub fn removals(&self, addr: GuestAddr, end: u64) -> (Vec<Result<Removal, Errno>>, bool) {
        self.locked().removals(addr.0, end)
    }
    /// See [`AddressSpaceData::userfault_at`].
    #[must_use]
    pub fn userfault_at(&self, addr: GuestAddr) -> Option<u64> {
        self.locked().userfault_at(addr)
    }
    /// See [`AddressSpaceData::userfault_for`].
    #[must_use]
    pub fn userfault_for(
        &self,
        addr: GuestAddr,
        write: bool,
        fetch: bool,
    ) -> Option<(u64, UserfaultReason)> {
        let mut data = self.locked();
        let found = data.userfault_for(addr, write, fetch);
        if matches!(found, Some((_, UserfaultReason::Protected))) {
            data.userfault_fault_in(addr);
        }
        found
    }
    /// See [`AddressSpaceData::set_anon_name`].
    pub fn set_anon_name(
        &self,
        addr: GuestAddr,
        end: u64,
        name: Option<&[u8]>,
    ) -> Result<(), Errno> {
        let mut data = self.locked();
        let result = data.set_anon_name(addr.0, end, name);
        data.merged(addr.0, end);
        result
    }
    /// See [`AddressSpaceData::advise_flags`].
    pub fn advise_flags(&self, addr: GuestAddr, end: u64, advice: FlagAdvice) -> Result<(), Errno> {
        let mut data = self.locked();
        let result = data.advise_flags(addr.0, end, advice);
        data.merged(addr.0, end);
        result
    }
    /// See [`AddressSpaceData::lock`].
    pub fn lock(&self, addr: GuestAddr, end: u64, lock: Option<Lock>) -> Result<(), Errno> {
        let mut data = self.locked();
        let result = data.lock(addr.0, end, lock);
        data.merged(addr.0, end);
        result
    }
    /// See [`AddressSpaceData::lock_new`].
    pub fn lock_new(&self, addr: GuestAddr, end: u64, lock: Lock) {
        self.locked().lock_new(addr.0, end, lock);
    }
    /// See [`AddressSpaceData::grow_new_down`].
    pub fn grow_new_down(&self, addr: GuestAddr, end: u64) {
        self.locked().grow_new_down(addr.0, end);
    }
    /// Extends the mapping above `addr` down to it when it grows down and
    /// may, as Linux's page fault does (see [`AddressSpaceData::grow_down`]):
    /// whether it grew.
    pub fn grow_down(
        &self,
        addr: GuestAddr,
        stack_limit: u64,
        lock_limit: u64,
        overcommit: Overcommit,
    ) -> bool {
        self.locked()
            .grow_down(addr.0, stack_limit, lock_limit, overcommit)
    }
    /// See [`AddressSpaceData::drop_new`].
    pub fn drop_new(&self, addr: GuestAddr, end: u64) {
        self.locked().drop_new(addr.0, end);
    }
    /// See [`AddressSpaceData::flag_new`].
    pub fn flag_new(&self, addr: GuestAddr, end: u64, no_reserve: bool, no_huge_pages: bool) {
        self.locked()
            .flag_new(addr.0, end, no_reserve, no_huge_pages);
    }
    /// See [`AddressSpaceData::lock_all`].
    pub fn lock_all(&self, current: Option<Option<Lock>>, future: Option<Lock>) {
        let mut data = self.locked();
        data.lock_all(current, future);
        data.merged(0, USER_ADDRESS_LIMIT);
    }
    /// See [`AddressSpaceData::first_locked`].
    pub fn first_locked(&self, addr: GuestAddr, end: u64) -> Option<Mapping> {
        self.locked().first_locked(addr.0, end)
    }
    /// See [`AddressSpaceData::first_off_lru`].
    pub fn first_off_lru(&self, addr: GuestAddr, end: u64) -> Option<Mapping> {
        self.locked().first_off_lru(addr.0, end)
    }
    /// See [`AddressSpaceData::first_undiscardable`].
    pub fn first_undiscardable(&self, addr: GuestAddr, end: u64, locked: bool) -> Option<Mapping> {
        self.locked().first_undiscardable(addr.0, end, locked)
    }
    /// See [`AddressSpaceData::refuses_discard_at`].
    pub fn refuses_discard_at(&self, addr: GuestAddr) -> bool {
        self.locked().refuses_discard_at(addr.0)
    }
    /// See [`AddressSpaceData::locked_pages`].
    pub fn locked_pages(&self) -> u64 {
        self.locked().locked_pages()
    }
    /// See [`AddressSpaceData::peak_resident`].
    #[must_use]
    pub fn resident_pages(&self) -> (u64, u64) {
        self.locked().peak_resident()
    }
    /// See [`AddressSpaceData::peak_size`].
    #[must_use]
    pub fn size_pages(&self) -> (u64, u64) {
        self.locked().peak_size()
    }
    /// See [`AddressSpaceData::locked_pages_in`].
    pub fn locked_pages_in(&self, addr: GuestAddr, end: u64) -> u64 {
        self.locked().locked_pages_in(addr.0, end)
    }
    /// See [`AddressSpaceData::future_lock`].
    pub fn future_lock(&self) -> Option<Lock> {
        self.locked().future_lock()
    }
    /// See [`AddressSpaceData::guard`].
    pub fn guard(&self, addr: GuestAddr, end: u64, install: bool) -> Result<(), Errno> {
        let mut data = self.locked();
        let result = data.guard(addr.0, end, install);
        data.merged(addr.0, end);
        result
    }
    /// Whether `[addr, end)` has a guard page (`MADV_GUARD_INSTALL`), where
    /// Linux's `mlock` fails to fault a page in.
    pub fn has_guards(&self, addr: GuestAddr, end: u64) -> bool {
        self.locked().has_guards(addr.0, end)
    }
    pub fn protect(&mut self, addr: GuestAddr, len: u64, prot: Prot) -> Result<(), Errno> {
        self.protect_shared(addr, len, prot)
    }
    /// Whether `get_user_pages` refuses a page of `[start, end)`
    /// (`check_vma_flags`): one of a mapping of no pages (`VM_IO |
    /// VM_PFNMAP`, a `perf` ring's) or of a `memfd_secret` file.
    #[must_use]
    pub fn refuses_gup(&self, start: u64, end: u64) -> bool {
        self.locked().gup_refused_in(start, end)
    }
    /// Pins the pages of `[addr, addr + len)` for writing, as Linux's
    /// `pin_user_pages` with `FOLL_WRITE | FOLL_LONGTERM` does
    /// (`check_vma_flags`, `writable_file_mapping_allowed`): `EFAULT` for a
    /// page not mapped or not writable, of a mapping of no pages or of a
    /// `memfd_secret` file, or of a shared mapping of a file whose pages are
    /// written back (a disk file's, not shared memory, a memfd or tmpfs);
    /// `EINVAL` for none and `EOVERFLOW` for a range past the end. The
    /// pages fault in to be written, which breaks their copy-on-write, one
    /// after another: one whose fault a `userfaultfd` takes is waited for
    /// with the space unlocked (`gup_fast_fallback` passes
    /// `FOLL_UNLOCKABLE`) and those before it pinned. So it is called with
    /// no lock a filling thread may need.
    pub fn pin(&self, addr: GuestAddr, len: usize) -> Result<Pinned, Errno> {
        /// Linux's `TASK_SIZE_MAX`.
        const USER_END: u64 = (1 << 47) - PAGE_SIZE;
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let end = addr.0.checked_add(len as u64).ok_or(Errno::EOVERFLOW)?;
        if end > USER_END {
            return Err(Errno::EFAULT);
        }
        let mut pages = chunks(addr, len).map(|(page, _, _)| page).peekable();
        let mut frames = Vec::new();
        faults::through_gup(|| {
            let mut retry = None;
            while let Some(&first) = pages.peek() {
                let mut space = self.locked();
                let mut page = first;
                let fault = loop {
                    match space.pin_page(page).ok_or(Errno::EFAULT)? {
                        Ok(frame) => frames.push(frame),
                        Err(fault) => break Some(fault),
                    }
                    pages.next();
                    match pages.peek() {
                        Some(&next) => page = next,
                        None => break None,
                    }
                };
                drop(space);
                if fault.is_some_and(|fault| !faults::resolve(|| self.view(), &fault, &mut retry)) {
                    return Err(Errno::EFAULT);
                }
            }
            Ok(())
        })?;
        Ok(Pinned {
            frames,
            offset: page_offset(addr.0),
            len,
        })
    }
    /// The shared mappings of the space, by address.
    #[must_use]
    pub fn shared_fragments(&self) -> Vec<SharedFragment> {
        self.locked().shared_fragments()
    }
    /// See [`AddressSpaceData::discard`].
    pub fn discard_shared(&self, addr: GuestAddr, len: u64) -> Result<(), Errno> {
        self.locked().discard(addr, len)
    }
    /// See [`AddressSpaceData::collapse`].
    pub fn collapse(&self, addr: GuestAddr, end: u64) -> Result<(), Errno> {
        self.locked().collapse(addr.0, end)
    }
    /// See [`AddressSpaceData::hw_poison`].
    pub fn hw_poison(&self, addr: GuestAddr) -> Result<(), Errno> {
        self.locked().hw_poison(addr.page_align_down().0)
    }
    /// See [`AddressSpaceData::clear_poisons`].
    pub fn clear_poisons(&self, addr: GuestAddr, len: u64) {
        self.locked().clear_poisons(addr, len);
    }
    /// See [`AddressSpaceData::advise_cold`].
    pub fn advise_cold(&self, addr: GuestAddr, end: u64) {
        self.locked().advise_cold(addr.0, end);
    }
    /// See [`AddressSpaceData::advise_free`].
    pub fn advise_free(&self, addr: GuestAddr, end: u64) {
        self.locked().advise_free(addr.0, end);
    }
    /// See [`AddressSpaceData::back_with_file`].
    pub fn back_with_file(
        &self,
        addr: GuestAddr,
        len: u64,
        source: Arc<dyn PageSource>,
        offset: u64,
    ) -> Result<(), Errno> {
        self.locked().back_with_file(addr, len, source, offset)
    }
    /// See [`AddressSpaceData::back_with_cache`].
    pub fn back_with_cache(
        &self,
        addr: GuestAddr,
        len: u64,
        pages: &SharedPages,
        offset: u64,
    ) -> Result<(), Errno> {
        self.locked().back_with_cache(addr, len, pages, offset)
    }
    /// See [`AddressSpaceData::join_time_namespace`].
    pub fn join_time_namespace(
        &self,
        page: Option<&SharedPages>,
        machine: &Arc<dyn PageSource>,
    ) -> Result<(), Errno> {
        self.locked().join_time_namespace(page, machine)
    }
    /// See [`AddressSpaceData::check_private_anonymous`].
    pub fn check_private_anonymous(&self, addr: GuestAddr, len: u64) -> Result<(), Errno> {
        self.locked().check_private_anonymous(addr, len)
    }
    /// See [`AddressSpaceData::remap_locking`], with no limit on what may
    /// be locked.
    pub fn remap_shared(
        &self,
        addr: GuestAddr,
        old_len: u64,
        new_len: u64,
        how: Remap,
    ) -> Result<GuestAddr, Errno> {
        self.remap_locking(addr, old_len, new_len, how, u64::MAX, &mut Vec::new())
    }
    /// See [`AddressSpaceData::remap_locking`].
    pub fn remap_locking(
        &self,
        addr: GuestAddr,
        old_len: u64,
        new_len: u64,
        how: Remap,
        lock_limit: u64,
        moves: &mut Vec<(u64, u64, u64)>,
    ) -> Result<GuestAddr, Errno> {
        let mut data = self.locked();
        data.remap_locking(addr, old_len, new_len, how, lock_limit, moves)
    }
    /// See [`AddressSpaceData::pieces`], for lengths of whole pages.
    #[must_use]
    pub fn remap_pieces(
        &self,
        addr: GuestAddr,
        old_len: u64,
        new_len: u64,
        how: &Remap,
    ) -> Vec<(u64, u64)> {
        self.locked().pieces(addr.0, old_len, new_len, how)
    }
    /// See [`AddressSpaceData::covers`].
    pub fn covers(&self, addr: GuestAddr, len: u64) -> Result<bool, Errno> {
        self.locked().covers(addr, len)
    }
    pub fn protect_shared(&self, addr: GuestAddr, len: u64, prot: Prot) -> Result<(), Errno> {
        self.protect_charged(addr, len, prot, Overcommit::Always)
    }
    /// See [`AddressSpaceData::protect_charged`].
    pub fn protect_charged(
        &self,
        addr: GuestAddr,
        len: u64,
        prot: Prot,
        overcommit: Overcommit,
    ) -> Result<(), Errno> {
        let mut data = self.locked();
        let result = data.protect_charged(addr, len, prot, overcommit);
        data.merged(addr.0, addr.0.saturating_add(len));
        result
    }
    pub fn set_initial_break(&mut self, addr: GuestAddr) {
        self.locked().set_initial_break(addr);
    }
    #[must_use]
    pub fn initial_break(&self) -> GuestAddr {
        self.locked().initial_break()
    }
    #[must_use]
    pub fn current_break(&self) -> GuestAddr {
        self.locked().current_break()
    }
    pub fn set_break(&mut self, addr: GuestAddr) -> GuestAddr {
        self.set_break_shared(addr)
    }
    /// Adjusts the shared process break under the memory/mapping lock;
    /// a heap it grows is soft-dirty, as `do_brk_flags` makes it.
    pub fn set_break_shared(&self, addr: GuestAddr) -> GuestAddr {
        let mut data = self.locked();
        let before = data.current_break().0;
        let after = data.set_break(addr);
        if after.0 > before {
            data.merged(before, after.0);
        }
        after
    }
    /// A locked instruction: one update of the bytes, atomic against every
    /// other access to them, that needs write access to them even when its
    /// compare fails. Within one word it is one compare-and-swap of the
    /// word ([`FrameBytes::update`]), through this thread's [`ThreadTlb`]
    /// without a lock when it holds the page.
    pub fn atomic(
        &self,
        addr: GuestAddr,
        width: AtomicWidth,
        operation: AtomicOp,
    ) -> Result<AtomicResult, Fault> {
        let size = width.bytes();
        let mut retry = None;
        let result = loop {
            let result = if page_offset(addr.0) % WORD_BYTES + size <= WORD_BYTES {
                match self.atomic_unlocked(addr, size, operation) {
                    Some(result) => Ok(result),
                    None => self.atomic_locked(addr, size, operation),
                }
            } else {
                self.atomic_spanning(addr, size, operation)
            };
            match result {
                Ok(result) => break result,
                Err(fault) if faults::resolve(|| self.view(), &fault, &mut retry) => {}
                Err(fault) => return Err(fault),
            }
        };
        // A locked instruction is a full fence. Earlier loads and stores
        // already come before its store, which releases them. But an
        // `Acquire` load after it may pass it on Arm, and Go's scheduler, for
        // one, depends on it not.
        std::sync::atomic::fence(Ordering::SeqCst);
        Ok(result)
    }
    /// [`Self::atomic`] within one word under the locks: not a read and then
    /// a write, as a store or a locked instruction of another thread, which
    /// takes none, could come between them.
    fn atomic_locked(
        &self,
        addr: GuestAddr,
        size: usize,
        operation: AtomicOp,
    ) -> Result<AtomicResult, Fault> {
        let mut data = self.locked();
        let first = data.prepare_write(addr, size, Access::Write)?;
        let result = data.update(addr, size, operation)?;
        if first {
            data.mark_written(addr, size as u64);
        }
        Ok(result)
    }
    /// [`Self::atomic`] within one word through this thread's [`ThreadTlb`];
    /// `None` when [`Self::write_unlocked`] would take the locks.
    #[inline]
    fn atomic_unlocked(
        &self,
        addr: GuestAddr,
        size: usize,
        operation: AtomicOp,
    ) -> Option<AtomicResult> {
        let offset = page_offset(addr.0);
        self.storing_through_thread_tlb(|tlb| {
            let target = Self::writable(tlb, addr.0 - offset as u64)?;
            let result = target.frame.update(offset, size, operation);
            self.wrote(&target);
            Some(result)
        })
    }
    /// [`Self::atomic`] on bytes in more than one word, which no one
    /// compare-and-swap covers: a split lock, or `CMPXCHG16B`. Under the
    /// locks, it moves the epoch on first, which waits for the stores under
    /// way without a lock and sends the next ones to the locks, and then
    /// reads and writes the bytes. A load that takes no lock may still see
    /// one word of the write before the other, except an aligned 16-byte
    /// one ([`FrameBytes::read`]).
    fn atomic_spanning(
        &self,
        addr: GuestAddr,
        size: usize,
        operation: AtomicOp,
    ) -> Result<AtomicResult, Fault> {
        let mut data = self.locked();
        // Made ready for the write first, so that a page that is not there
        // takes one fault, a write, and one that faults leaves the TLBs:
        // nothing that takes no lock changes a protection.
        if data.prepare_write(addr, size, Access::Write)? {
            data.mark_written(addr, size as u64);
        }
        data.code.bump_epoch();
        let mut bytes = [0u8; 16];
        data.read(addr, &mut bytes[..size])?;
        let old = u128::from_le_bytes(bytes);
        let mask = if size == 16 {
            u128::MAX
        } else {
            (1u128 << (size * 8)) - 1
        };
        let (new, exchanged) = operation.apply(old, mask);
        Self::write_locked(data, addr, &new.to_le_bytes()[..size])?;
        Ok(AtomicResult { old, exchanged })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_of(bytes: &[u8]) -> FrameBytes {
        FrameBytes::new(None, || page_words(bytes)).unwrap()
    }

    #[test]
    fn a_frame_reads_and_writes_any_bytes_of_its_words() {
        let start: Vec<u8> = (0..=255).cycle().take(PAGE_BYTES).collect();
        let frame = frame_of(&start);
        for offset in 0..20 {
            for len in 0..20 {
                let mut buf = vec![0; len];
                frame.read(offset, &mut buf);
                assert_eq!(buf, start[offset..offset + len], "{offset}+{len}");
            }
        }
        for offset in 0..20 {
            for len in 0..20 {
                let frame = frame_of(&start);
                frame.write(offset, &vec![0xee; len]);
                let mut expected = start.clone();
                expected[offset..offset + len].fill(0xee);
                let mut page = vec![0; PAGE_BYTES];
                frame.read(0, &mut page);
                assert_eq!(page, expected, "{offset}+{len}");
                if len > 0 && offset % WORD_BYTES + len <= WORD_BYTES {
                    let frame = frame_of(&start);
                    frame.write_value(offset, len, 0xeeee_eeee_eeee_eeee);
                    frame.read(0, &mut page);
                    assert_eq!(page, expected, "value {offset}+{len}");
                }
            }
        }
    }

    #[test]
    fn a_locked_instruction_in_a_word_leaves_its_other_bytes() {
        let frame = frame_of(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let result = frame.update(2, 2, AtomicOp::Add(0x0101));
        assert_eq!(
            result,
            AtomicResult {
                old: 0x0403,
                exchanged: true
            }
        );
        let failed = frame.update(
            4,
            4,
            AtomicOp::CompareExchange {
                expected: 0,
                replacement: 9,
            },
        );
        assert_eq!(
            failed,
            AtomicResult {
                old: 0x0807_0605,
                exchanged: false
            }
        );
        frame.update(7, 1, AtomicOp::Neg);
        let mut word = [0; WORD_BYTES];
        frame.read(0, &mut word);
        assert_eq!(word, [1, 2, 4, 5, 5, 6, 7, 0xf8]);
    }

    #[test]
    fn a_frame_reaches_the_end_of_its_page_and_starts_short_of_it() {
        let frame = frame_of(&[1, 2, 3]);
        let mut buf = [9; 5];
        frame.read(0, &mut buf);
        assert_eq!(buf, [1, 2, 3, 0, 0]);
        frame.write(PAGE_BYTES - 3, &[7, 8, 9]);
        frame.read(PAGE_BYTES - 5, &mut buf);
        assert_eq!(buf, [0, 0, 7, 8, 9]);
    }

    #[test]
    fn threads_writing_bytes_of_one_word_keep_each_others() {
        let frame = Arc::new(frame_of(&[]));
        std::thread::scope(|scope| {
            for byte in 0..WORD_BYTES {
                let frame = Arc::clone(&frame);
                scope.spawn(move || {
                    for round in 0..20_000u32 {
                        frame.write(byte, &[(round % 251) as u8 + 1]);
                    }
                    frame.write(byte, &[byte as u8 + 1]);
                });
            }
        });
        let mut word = [0; WORD_BYTES];
        frame.read(0, &mut word);
        assert_eq!(word, [1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn a_frame_keeps_the_order_of_the_bytes_it_copies() {
        // Every start and end within a word, with none to many whole words
        // between them, up to the page's last byte.
        let start: Vec<u8> = (0..PAGE_BYTES).map(|i| (i % 251) as u8).collect();
        let data: Vec<u8> = (0..PAGE_BYTES).map(|i| (i % 241) as u8 ^ 0xff).collect();
        for offset in (0..17).chain(PAGE_BYTES - 40..=PAGE_BYTES) {
            let longest = PAGE_BYTES - offset;
            for len in (0..42)
                .chain(longest.saturating_sub(17)..=longest)
                .filter(|&len| len <= longest)
            {
                let frame = frame_of(&start);
                let mut read = vec![0; len];
                frame.read(offset, &mut read);
                assert_eq!(read, start[offset..offset + len], "read {offset}+{len}");
                frame.write(offset, &data[..len]);
                let mut expected = start.clone();
                expected[offset..offset + len].copy_from_slice(&data[..len]);
                let mut page = vec![0; PAGE_BYTES];
                frame.read(0, &mut page);
                assert_eq!(page, expected, "write {offset}+{len}");
            }
        }
    }

    #[test]
    fn an_aligned_word_is_written_whole_though_another_thread_reads_it() {
        let frame = Arc::new(frame_of(&[]));
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let mut word = [0; WORD_BYTES];
                    frame.read(8, &mut word);
                    assert!(
                        word == [0; WORD_BYTES] || word == [0xff; WORD_BYTES],
                        "{word:?}"
                    );
                }
            });
            for round in 0..200_000 {
                frame.write(8, &[if round % 2 == 0 { 0xff } else { 0 }; WORD_BYTES]);
            }
            done.store(true, Ordering::Relaxed);
        });
    }

    #[test]
    fn aligned_16_bytes_are_read_whole_though_another_thread_writes_them() {
        let frame = Arc::new(frame_of(&[]));
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    let mut value = [0; 16];
                    frame.read(16, &mut value);
                    assert!(value == [0; 16] || value == [0xff; 16], "{value:?}");
                }
            });
            for round in 0..200_000 {
                frame.write(16, &[if round % 2 == 0 { 0xff } else { 0 }; 16]);
            }
            done.store(true, Ordering::Relaxed);
        });
    }

    #[test]
    fn a_write_that_panics_partway_leaves_reads_and_writes_free_to_go_on() {
        let frame = Arc::new(frame_of(&[]));
        // Past the page's end: the first word is written, then the index
        // panics, between the write's start and its end.
        let past = Arc::clone(&frame);
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            past.write(PAGE_BYTES - 4, &[0xee; 16]);
        }));
        assert!(unwound.is_err());
        let (done, finished) = std::sync::mpsc::channel();
        let reader = Arc::clone(&frame);
        std::thread::spawn(move || {
            let mut value = [0xff; 16];
            reader.read(0, &mut value);
            let _ = done.send(value);
        });
        let value = finished
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the read waits for a write that is gone");
        assert_eq!(value, [0; 16]);
        // And a later write of more than one word gets its turn.
        let writer = Arc::clone(&frame);
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            writer.write(16, &[0x55; 16]);
            let _ = done.send(());
        });
        finished
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the write waits for one that is gone");
    }

    #[test]
    fn writes_of_several_words_from_two_threads_leave_one_of_them_whole() {
        // Two whole words, the pieces of two, and a whole word between two
        // pieces.
        for (offset, len) in [(16, 16), (20, 8), (20, 16)] {
            let frame = frame_of(&[]);
            std::thread::scope(|scope| {
                let slow = scope.spawn(|| {
                    WORD_STALL.set(Some(std::time::Duration::from_millis(100)));
                    frame.write(offset, &vec![0xaa; len]);
                });
                // While the slow write waits between its pieces, unless it
                // waits for this one first.
                std::thread::sleep(std::time::Duration::from_millis(30));
                frame.write(offset, &vec![0x55; len]);
                slow.join().unwrap();
            });
            let mut value = vec![0; len];
            frame.read(offset, &mut value);
            assert!(
                value == vec![0xaa; len] || value == vec![0x55; len],
                "{offset}+{len}: {value:x?}"
            );
        }
    }

    #[test]
    fn values_read_and_write_as_their_bytes_do_at_any_offset() {
        let space = space_with(0x10000, 2 * PAGE_SIZE, Prot::READ_WRITE);
        let start: Vec<u8> = (1..=255).cycle().take(2 * PAGE_BYTES).collect();
        space.write(GuestAddr(0x10000), &start).unwrap();
        // Twice each: the first takes the page table's path, the next the Tlb's.
        for at in (0..24).chain(PAGE_BYTES - 12..PAGE_BYTES + 4) {
            let addr = GuestAddr(0x10000 + at as u64);
            for size in 1..=8 {
                let mut bytes = [0; 8];
                bytes[..size].copy_from_slice(&start[at..at + size]);
                let expected = u64::from_le_bytes(bytes);
                assert_eq!(space.read_value(addr, size), Ok(expected), "{at}+{size}");
                assert_eq!(space.read_value(addr, size), Ok(expected), "{at}+{size}");
                space.write_value(addr, size, !0).unwrap();
                space.write_value(addr, size, !0).unwrap();
                let mut after = vec![0; 2 * PAGE_BYTES];
                space.read(GuestAddr(0x10000), &mut after).unwrap();
                let mut wanted = start.clone();
                wanted[at..at + size].fill(0xff);
                assert_eq!(after, wanted, "{at}+{size}");
                // Only the low bytes of the value count.
                space
                    .write_value(addr, size, expected | !value_mask(size))
                    .unwrap();
                space.read(GuestAddr(0x10000), &mut after).unwrap();
                assert_eq!(after, start, "{at}+{size}");
            }
        }
        assert_eq!(space.read_value(GuestAddr(0x10000), 0), Ok(0));
        space.write_value(GuestAddr(0x10000), 0, !0).unwrap();
        assert_eq!(space.read_value(GuestAddr(0x10000), 1), Ok(1));
        // More than a value holds takes the 8 bytes it can.
        let eight = space.read_value(GuestAddr(0x10000), 8);
        assert_eq!(space.read_value(GuestAddr(0x10000), 9), eight);
        space.write_value(GuestAddr(0x10000), 9, 5).unwrap();
        assert_eq!(space.read_value(GuestAddr(0x10000), 8), Ok(5));
        assert_eq!(space.read_value(GuestAddr(0x10008), 1), Ok(9));
    }

    #[test]
    fn values_fault_as_their_bytes_do() {
        let space = space_with(0x10000, PAGE_SIZE, Prot::READ);
        // Past the mapping, whichever way the word lies.
        let past = space.read_value(GuestAddr(0x10ffc), 8).unwrap_err();
        assert_eq!(past.addr, GuestAddr(0x11000));
        assert_eq!(space.read_value(GuestAddr(0x10000), 8), Ok(0));
        // Reading put the page in the Tlb, which still refuses a write.
        let refused = space.write_value(GuestAddr(0x10000), 8, 1).unwrap_err();
        assert!(refused.write);
        assert_eq!(space.read_value(GuestAddr(0x10000), 8), Ok(0));
    }

    #[test]
    fn a_value_written_to_code_makes_decoded_instructions_stale() {
        let space = space_with(0x10000, PAGE_SIZE, Prot::READ_WRITE.union(Prot::EXEC));
        space.write_u64(GuestAddr(0x10000), 1).unwrap();
        space.fetch(GuestAddr(0x10000), &mut [0]).unwrap();
        // Twice, so that the second goes through the Tlb.
        space.write_value(GuestAddr(0x10000), 8, 2).unwrap();
        let before = space.code_generation();
        space.write_value(GuestAddr(0x10000), 4, 3).unwrap();
        assert_ne!(space.code_generation(), before);
    }

    fn space_with(addr: u64, len: u64, prot: Prot) -> AddressSpace {
        let mut space = AddressSpace::new();
        space
            .map(Some(GuestAddr(addr)), len, prot, MappingKind::Anonymous)
            .unwrap();
        space
    }

    #[test]
    fn write_then_read_across_page_boundary() {
        let space = space_with(0x10000, 2 * PAGE_SIZE, Prot::READ_WRITE);
        let data: Vec<u8> = (0..32).collect();
        space.write(GuestAddr(0x10ff0), &data).unwrap();
        let mut back = vec![0u8; 32];
        space.read(GuestAddr(0x10ff0), &mut back).unwrap();
        assert_eq!(back, data);
        // Untouched memory reads as zero.
        assert_eq!(space.read_u64(GuestAddr(0x10000)).unwrap(), 0);
    }

    #[test]
    fn unmapped_access_faults_with_address() {
        let space = space_with(0x10000, PAGE_SIZE, Prot::READ_WRITE);
        let mut buf = [0u8; 16];
        let err = space.read(GuestAddr(0x10ff8), &mut buf).unwrap_err();
        assert_eq!(
            err,
            Fault {
                addr: GuestAddr(0x11000),
                write: false,
                fetch: false,
                mapped: false,
                present: false,
                bus: false,
                poison: false,
            }
        );
        let err = space.write(GuestAddr(0x5000), &buf).unwrap_err();
        assert_eq!(
            err,
            Fault {
                addr: GuestAddr(0x5000),
                write: true,
                fetch: false,
                mapped: false,
                present: false,
                bus: false,
                poison: false,
            }
        );
        // Addresses beyond the user range and overflowing ranges fault too.
        assert!(space.read(GuestAddr(u64::MAX - 3), &mut buf).is_err());
        assert!(space.read(GuestAddr(USER_ADDRESS_LIMIT), &mut buf).is_err());
    }

    #[test]
    fn protection_is_enforced() {
        let space = space_with(0x20000, PAGE_SIZE, Prot::READ);
        let mut buf = [0u8; 4];
        assert!(space.read(GuestAddr(0x20000), &mut buf).is_ok());
        assert!(space.write(GuestAddr(0x20000), &buf).is_err());
        assert!(space.fetch(GuestAddr(0x20000), &mut buf).is_err());
        // The loader may still fill it.
        space
            .write_initial(GuestAddr(0x20000), &[1, 2, 3, 4])
            .unwrap();
        space.read(GuestAddr(0x20000), &mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3, 4]);
    }

    #[test]
    fn a_core_dump_reads_a_page_whatever_its_protection() {
        let mut space = space_with(0x20000, PAGE_SIZE, Prot::READ_WRITE);
        space.write(GuestAddr(0x20000), &[1, 2, 3, 4]).unwrap();
        space
            .protect(GuestAddr(0x20000), PAGE_SIZE, Prot::NONE)
            .unwrap();
        let mut buf = [0u8; 4];
        assert!(space.read(GuestAddr(0x20000), &mut buf).is_err());
        space.read_for_dump(GuestAddr(0x20000), &mut buf).unwrap();
        assert_eq!(buf, [1, 2, 3, 4]);
        // An address mapped not at all still faults.
        assert!(space.read_for_dump(GuestAddr(0x30000), &mut buf).is_err());
    }

    #[test]
    fn a_core_dump_reads_an_unreadable_file_page_from_the_file() {
        let mut space = AddressSpace::new();
        let at = space
            .map(None, PAGE_SIZE, Prot::NONE, MappingKind::File)
            .unwrap();
        let pages = SharedPages::new().with_source(Arc::new(Pattern(PAGE_SIZE)));
        space.back_with_cache(at, PAGE_SIZE, &pages, 0).unwrap();
        let mut buf = [0u8; 4];
        space
            .read_for_dump(GuestAddr(at.0 + 300), &mut buf)
            .unwrap();
        assert_eq!(buf, [300, 301, 302, 303].map(pattern));
    }

    #[test]
    fn a_pin_holds_its_pages_past_unmap_and_protect() {
        let mut space = AddressSpace::new();
        let at = space
            .map(
                None,
                2 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        space.write(GuestAddr(at.0 + 4090), b"abcdefgh").unwrap();
        let pinned = space.pin(GuestAddr(at.0 + 4090), 8).unwrap();
        assert_eq!(pinned.len(), 8);
        let mut buf = [0u8; 8];
        pinned.read(0, &mut buf);
        assert_eq!(&buf, b"abcdefgh");
        // A store through it shows through the mapping, across both pages.
        pinned.write(4, b"WXYZ");
        assert_eq!(byte(&space, at.0 + 4095), b'X');
        assert_eq!(byte(&space, at.0 + 4096), b'Y');
        // A read-only mapping or none at all leaves the pinned pages.
        space.protect(at, 2 * PAGE_SIZE, Prot::READ).unwrap();
        pinned.write(0, b"1");
        assert_eq!(byte(&space, at.0 + 4090), b'1');
        space.unmap(at, 2 * PAGE_SIZE).unwrap();
        pinned.write(1, b"2");
        pinned.read(0, &mut buf);
        assert_eq!(&buf, b"12cdWXYZ");
        let again = space
            .map(
                Some(at),
                2 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        assert_eq!(byte(&space, again.0 + 4090), 0);
        // Past its end it reads and writes nothing.
        pinned.write(7, b"89");
        pinned.read(6, &mut buf[..4]);
        assert_eq!(&buf[..4], b"Y8cd");
    }

    #[test]
    fn a_pin_refuses_what_long_term_pins_refuse() {
        let mut space = AddressSpace::new();
        let read_only = space
            .map(None, PAGE_SIZE, Prot::READ, MappingKind::Anonymous)
            .unwrap();
        let none = space
            .map(None, PAGE_SIZE, Prot::NONE, MappingKind::Anonymous)
            .unwrap();
        for (at, len) in [(read_only.0, 1), (none.0, 1), (0x7000_0000, 1)] {
            assert_eq!(space.pin(GuestAddr(at), len).err(), Some(Errno::EFAULT));
        }
        assert_eq!(space.pin(read_only, 0).err(), Some(Errno::EINVAL));
        // A shared mapping of a file whose pages are written back.
        let disk = space
            .map_shared(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        let pages = SharedPages::new().with_source(Arc::new(Pattern(PAGE_SIZE)));
        space
            .share_pages(disk, PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
            .unwrap();
        assert_eq!(space.pin(disk, 8).err(), Some(Errno::EFAULT));
        // Its private mapping copies the page, and pins the copy.
        let private = space
            .map(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        space
            .back_with_cache(private, PAGE_SIZE, &pages, 0)
            .unwrap();
        let pinned = space.pin(private, 8).unwrap();
        pinned.write(0, b"!");
        assert_eq!(byte(&space, private.0), b'!');
        let mut cached = [0u8; 1];
        pages.load(0, &mut cached);
        assert_eq!(cached[0], pattern(0));
        // Shared memory is pinned, and its other mappings see the store.
        let shared = space
            .map_shared(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        space.pin(shared, PAGE_BYTES).unwrap().write(9, b"s");
        assert_eq!(byte(&space, shared.0 + 9), b's');
    }

    #[test]
    fn a_pin_faults_its_pages_in_one_after_another() {
        let mut space = AddressSpace::new();
        let at = space
            .map(
                None,
                2 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        // The second page refused, the first is in all the same, written
        // (`anon_vma_prepare`) and let go of.
        space
            .protect_shared(GuestAddr(at.0 + PAGE_SIZE), PAGE_SIZE, Prot::READ)
            .unwrap();
        let _ = faults::take_forced();
        assert!(!space.core_state(at).written);
        assert_eq!(space.pin(at, PAGE_BYTES + 1).err(), Some(Errno::EFAULT));
        assert_eq!(faults::take_forced(), 1);
        assert!(space.core_state(at).written);
        assert_eq!(space.resident(at), Some(true));
        let data = space.locked();
        let pins =
            lookup(&data.read_directory(), at.0).map(|p| p.frame.pins.load(Ordering::SeqCst));
        assert_eq!(pins, Some(0));
        drop(data);
        // A range past the user addresses faults nothing in.
        let top = GuestAddr((1 << 47) - PAGE_SIZE);
        assert_eq!(space.pin(top, 1).err(), Some(Errno::EFAULT));
        assert_eq!(
            space.pin(GuestAddr(u64::MAX), 1).err(),
            Some(Errno::EOVERFLOW)
        );
    }

    #[test]
    fn a_pin_of_a_shmem_mapping_dirties_its_page_cache() {
        struct Shmem;
        impl PageSource for Shmem {
            fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
                buf.fill(0);
                Ok(buf.len())
            }
            fn shmem(&self) -> bool {
                true
            }
        }
        let space = AddressSpace::new();
        let at = space
            .map_shared(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        let pages = SharedPages::new().with_source(Arc::new(Shmem));
        space
            .share_pages(at, PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
            .unwrap();
        let pinned = space.pin(at, 8).unwrap();
        // The pin's fault wrote nothing yet: written back already, clean.
        pages.write_back(|_, _| Ok(())).unwrap();
        pinned.write(0, b"shm!");
        let mut cached = [0u8; 4];
        pages.load(0, &mut cached);
        assert_eq!(&cached, b"shm!");
        // The store is written back to the file.
        let mut written = Vec::new();
        pages
            .write_back(|offset, bytes| {
                written.push((offset, bytes[..4].to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(written, [(0, b"shm!".to_vec())]);
    }

    /// Shared memory given an end is a bus error past it, for a page this
    /// thread remembered before, in a fork too, and zeros once it grows.
    #[test]
    fn shared_memory_given_an_end_is_a_bus_error_past_it() {
        let space = AddressSpace::new();
        let at = space
            .map_shared(
                None,
                2 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        let pages = SharedPages::new();
        space
            .share_pages(at, 2 * PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
            .unwrap();
        let last = GuestAddr(at.0 + PAGE_SIZE);
        for _ in 0..2 {
            space.write_u64(last, 7).unwrap();
            assert_eq!(space.read_u64(last).unwrap(), 7);
        }
        let child = space.fork().unwrap();
        let size = Arc::new(FileSize::new(2 * PAGE_SIZE));
        assert!(pages.end_at(Arc::clone(&size)));
        assert!(!pages.end_at(Arc::clone(&size)));
        for space in [&space, &child] {
            space.barrier();
            assert_eq!(space.read_u64(last).unwrap(), 7);
        }
        size.set(1);
        pages.shortened();
        pages.zero(1, u64::MAX);
        for space in [&space, &child] {
            assert_eq!(space.read_u64(at).unwrap(), 0);
            assert!(space.read_u64(last).unwrap_err().bus);
            assert!(space.write_u64(last, 1).unwrap_err().bus);
        }
        size.set(2 * PAGE_SIZE);
        for space in [&space, &child] {
            assert_eq!(space.read_u64(last).unwrap(), 0);
        }
    }

    /// Making shared memory shorter waits for a space's lock without holding
    /// the list of the spaces, which a thread that has that lock takes on an
    /// access to such a page. A space whose first access comes then, which is
    /// not among those waited for, finds the new end.
    #[test]
    fn making_shared_memory_shorter_holds_no_list_as_it_waits_for_a_space() {
        let pages = SharedPages::new();
        let size = Arc::new(FileSize::new(PAGE_SIZE));
        pages.end_at(Arc::clone(&size));
        let [(space, at), (late, late_at)] = [(); 2].map(|()| {
            let space = AddressSpace::new();
            let at = space
                .map_shared(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
                .unwrap();
            space
                .share_pages(at, PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
                .unwrap();
            (space, at)
        });
        space.write_u64(at, 7).unwrap();
        assert!(size.set(0));
        let end = pages.end.get().unwrap();
        let held = lock_data(&space.data);
        let before = Arc::strong_count(&space.data);
        std::thread::scope(|scope| {
            scope.spawn(|| pages.shortened());
            let by = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let until = |done: &dyn Fn() -> bool| {
                while !done() && std::time::Instant::now() < by {
                    std::thread::yield_now();
                }
                done()
            };
            // The other thread has found the space, whose lock is held here.
            let found = until(&|| Arc::strong_count(&space.data) > before);
            let free = until(&|| end.spaces.try_lock().is_ok());
            // Only with the list free, or this would wait for good.
            let late = free.then(|| late.write_u64(late_at, 8));
            drop(held);
            assert!(found);
            assert!(free, "the list is held");
            assert!(late.unwrap().is_err(), "past the new end");
        });
        assert!(space.write_u64(at, 9).is_err());
    }

    /// Threads of two spaces that keep reading and writing shared memory,
    /// the second thread of the space that maps it and one of a fork: once
    /// the memory is shorter, no store of theirs lands past its end, and
    /// their next access is a bus error.
    #[test]
    fn no_thread_or_fork_reaches_shared_memory_made_shorter() {
        for round in 0..50 {
            let space = AddressSpace::new();
            let at = space
                .map_shared(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
                .unwrap();
            let pages = SharedPages::new();
            space
                .share_pages(at, PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
                .unwrap();
            space.write_u64(at, 1).unwrap();
            let child = space.fork().unwrap();
            let size = Arc::new(FileSize::new(PAGE_SIZE));
            pages.end_at(Arc::clone(&size));
            space.barrier();
            child.barrier();
            let ready = std::sync::Barrier::new(4);
            std::thread::scope(|scope| {
                for (n, space) in [&space, &space, &child].into_iter().enumerate() {
                    let ready = &ready;
                    scope.spawn(move || {
                        // Words of their own, over both a load and a store.
                        let at = GuestAddr(at.0 + 8 * n as u64);
                        space.write_u64(at, 7).unwrap();
                        ready.wait();
                        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
                        while space.read_u64(at).is_ok() && space.write_u64(at, 7).is_ok() {
                            let late = std::time::Instant::now() > end;
                            assert!(!late, "{round} {n}: not told");
                        }
                        assert!(space.read_u64(at).unwrap_err().bus, "{round} {n}");
                        assert!(space.write_u64(at, 7).unwrap_err().bus, "{round} {n}");
                    });
                }
                ready.wait();
                for _ in 0..round * 20 {
                    std::hint::spin_loop();
                }
                size.set(0);
                pages.shortened();
                pages.zero(0, u64::MAX);
                for _ in 0..100 {
                    let mut bytes = [1; 24];
                    pages.load(0, &mut bytes);
                    assert_eq!(bytes, [0; 24], "{round}");
                }
            });
        }
    }

    #[test]
    fn fork_copies_a_pinned_page_for_the_child() {
        let mut space = AddressSpace::new();
        let at = space
            .map(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        space.write(at, b"p").unwrap();
        let pinned = space.pin(at, 1).unwrap();
        let child = space.fork().unwrap();
        // The parent's page stays the pinned one: its stores and the pin's
        // meet, and the child's copy sees neither.
        space.write(at, b"q").unwrap();
        let mut buf = [0u8; 1];
        pinned.read(0, &mut buf);
        assert_eq!(&buf, b"q");
        pinned.write(0, b"r");
        assert_eq!(byte(&space, at.0), b'r');
        assert_eq!(byte(&child, at.0), b'p');
        child.write(at, b"c").unwrap();
        pinned.read(0, &mut buf);
        assert_eq!(&buf, b"r");
        // Once let go of, a fork shares the page until either writes it.
        drop(pinned);
        let later = space.fork().unwrap();
        assert_eq!(byte(&later, at.0), b'r');
        later.write(at, b"l").unwrap();
        assert_eq!(byte(&space, at.0), b'r');
    }

    #[test]
    fn fork_fails_when_a_pinned_page_has_no_room_for_its_copy() {
        // Room for the one page written, none for the child's copy.
        let meter = Arc::new(MemoryMeter::new(PAGE_SIZE));
        let mut space = AddressSpace::new().with_memory_meter(Arc::clone(&meter));
        let at = space
            .map(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        space.write(at, b"p").unwrap();
        let pinned = space.pin(at, 1).unwrap();
        assert!(matches!(space.fork(), Err(Errno::ENOMEM)));
        // The pinned page is still the parent's own, not shared copy-on-write:
        // the parent's store and the pin's meet.
        space.write(at, b"q").unwrap();
        let mut buf = [0u8; 1];
        pinned.read(0, &mut buf);
        assert_eq!(&buf, b"q");
        pinned.write(0, b"r");
        assert_eq!(byte(&space, at.0), b'r');
        // Once let go of, the fork shares the page and needs no room.
        drop(pinned);
        let child = space.fork().unwrap();
        assert_eq!(byte(&child, at.0), b'r');
    }

    #[test]
    fn get_user_pages_refuses_a_ring_of_no_pages_and_a_secret_file() {
        /// A `perf` ring's pages (`VM_IO | VM_PFNMAP`) or a `memfd_secret`
        /// file's.
        struct Refused(bool);
        impl PageSource for Refused {
            fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
                buf.fill(7);
                Ok(buf.len())
            }
            fn secret(&self) -> bool {
                self.0
            }
            fn vma_flags(&self, flags: u64) -> u64 {
                if self.0 {
                    flags
                } else {
                    flags | vm::IO | vm::PFNMAP
                }
            }
        }
        for secret in [false, true] {
            let space = AddressSpace::new();
            let at = space
                .map_shared(None, 2 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
                .unwrap();
            let pages = SharedPages::new().with_source(Arc::new(Refused(secret)));
            space
                .share_pages(at, 2 * PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
                .unwrap();
            // The space's own accesses reach it, as the task's do.
            assert_eq!(byte(&space, at.0 + 1), 7);
            assert!(space.refuses_gup(at.0 + PAGE_SIZE, at.0 + 2 * PAGE_SIZE));
            // A range that only ends in it is refused too.
            assert!(space.refuses_gup(at.0 - PAGE_SIZE, at.0 + 1));
            assert!(!space.refuses_gup(at.0 - PAGE_SIZE, at.0));
            let view = space.view();
            let mut buf = [0u8; 8];
            // `process_vm_readv` and `process_vm_writev` pin nothing of it;
            // `ptrace`'s `FOLL_FORCE` does not get past it either.
            assert_eq!(view.read_pages(at.0, &mut buf), Some(0));
            assert_eq!(view.write_pages(at.0, &buf), Some(0));
            assert_eq!(view.read_forced(at.0, &mut buf), Some(0));
            assert_eq!(view.write_forced(at.0, &buf), Some(0));
        }
        // Anonymous shared memory is no such mapping.
        let space = AddressSpace::new();
        let at = space
            .map_shared(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        assert!(!space.refuses_gup(at.0, at.0 + PAGE_SIZE));
        assert_eq!(space.view().read_pages(at.0, &mut [0u8; 8]), Some(8));
    }

    #[test]
    fn shared_anonymous_memory_stays_charged_while_a_mapping_lives() {
        let charges = ShmemCharges::default();
        let mut space = AddressSpace::new();
        let charge = |room: i64| {
            Some(Charge::Shared {
                overcommit: Overcommit::Never { room },
                charges: charges.clone(),
            })
        };
        let map = |room: i64| {
            space.map_charged(
                Placement::Near(None),
                3 * PAGE_SIZE - 1,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
                Backing::SharedAnonymous(SharedWrites::Allowed, None),
                charge(room),
            )
        };
        // Refused, nothing is charged; taken, its whole pages are.
        assert_eq!(map(3), Err(Errno::ENOMEM));
        assert_eq!(charges.pages(), 0);
        let at = map(4).unwrap();
        assert_eq!(charges.pages(), 3);
        // A child's copy keeps the memory, and its charge, alive after the
        // parent's mapping is gone, as both share its file.
        let mut child = space.fork().unwrap();
        space.unmap(at, 3 * PAGE_SIZE).unwrap();
        assert_eq!(charges.pages(), 3);
        child.unmap(at, PAGE_SIZE).unwrap();
        assert_eq!(charges.pages(), 3);
        drop(child);
        assert_eq!(charges.pages(), 0);
        // Memory made apart from a mapping charges as it is made.
        let pages = SharedPages::new().charged(&charges, 5);
        let clone = pages.with_owner(Arc::new(()));
        drop(pages);
        assert_eq!(charges.pages(), 5);
        drop(clone);
        assert_eq!(charges.pages(), 0);
    }

    #[test]
    fn overcommit_charges_writable_private_memory_as_linux_does() {
        let page = |n: u64| GuestAddr(0x10_0000 + n * PAGE_SIZE);
        let space = AddressSpace::new();
        let prot_at = |at: GuestAddr| {
            space
                .mappings()
                .find(|m| m.start.0 <= at.0 && at.0 < m.end())
                .map(|m| m.prot)
        };
        // What one request may take: no more than memory when guessing,
        // and below what is left when strict, which a charge then takes.
        let mut guess = Overcommit::Guess { pages: 4 };
        assert!(guess.take(4) && guess.take(4) && !guess.take(5));
        let mut never = Overcommit::Never { room: 4 };
        assert!(never.take(3) && !never.take(1));
        assert!(!Overcommit::Never { room: 0 }.take(0));
        // Two VMAs of no access, which do not merge as one is a file's.
        space
            .map_shared(
                Some(page(0)),
                2 * PAGE_SIZE,
                Prot::NONE,
                MappingKind::Anonymous,
            )
            .unwrap();
        space
            .map_shared(Some(page(2)), 3 * PAGE_SIZE, Prot::NONE, MappingKind::File)
            .unwrap();
        // Room for the first: it becomes writable, the second does not.
        assert_eq!(
            space.protect_charged(
                page(0),
                5 * PAGE_SIZE,
                Prot::READ_WRITE,
                Overcommit::Never { room: 4 }
            ),
            Err(Errno::ENOMEM)
        );
        assert_eq!(prot_at(page(1)), Some(Prot::READ_WRITE));
        assert_eq!(prot_at(page(2)), Some(Prot::NONE));
        // What is charged already is not charged again.
        space
            .protect_charged(
                page(0),
                5 * PAGE_SIZE,
                Prot::READ_WRITE,
                Overcommit::Never { room: 4 },
            )
            .unwrap();
        // A grown or moved mapping charges what it adds, one that leaves
        // the old range mapped its whole new size, and a shrink that moves
        // nothing (Linux 7.0 charges what it drops).
        let remap = |at: u64, old: u64, new: u64, fixed: Option<u64>, keep_old: bool, room: i64| {
            space.remap_shared(
                page(at),
                old * PAGE_SIZE,
                new * PAGE_SIZE,
                Remap {
                    may_move: true,
                    fixed: fixed.is_some() && !keep_old,
                    keep_old,
                    new_addr: fixed.map_or(GuestAddr(0), page),
                    low: false,
                    overcommit: Overcommit::Never { room },
                },
            )
        };
        assert_eq!(remap(0, 2, 4, None, false, 2), Err(Errno::ENOMEM));
        // It cannot grow in place, and moves.
        let at = (remap(0, 2, 4, None, false, 3).unwrap().0 - page(0).0) / PAGE_SIZE;
        assert_eq!(remap(at, 1, 1, Some(64), true, 1), Err(Errno::ENOMEM));
        assert_eq!(remap(at, 1, 1, Some(64), true, 2), Ok(page(64)));
        assert_eq!(remap(64, 1, 1, Some(80), false, 0), Err(Errno::ENOMEM));
        assert_eq!(remap(at, 3, 1, Some(80), false, 1), Ok(page(80)));
        // Memory no one may write is not charged.
        space
            .map_shared(
                Some(page(96)),
                PAGE_SIZE,
                Prot::READ,
                MappingKind::Anonymous,
            )
            .unwrap();
        assert_eq!(remap(96, 1, 8, None, false, 0), Ok(page(96)));
    }

    #[test]
    fn max_map_count_bounds_splits_holes_and_new_mappings() {
        let max = Arc::new(AtomicI32::new(DEFAULT_MAX_MAP_COUNT));
        let mut space = AddressSpace::new().with_max_map_count(Arc::clone(&max));
        let set = |n: i32| max.store(n, Ordering::SeqCst);
        let page = |n: u64| GuestAddr(0x10_0000 + n * PAGE_SIZE);
        let prot_at = |space: &AddressSpace, at: GuestAddr| {
            space
                .mappings()
                .find(|m| m.start.0 <= at.0 && at.0 < m.end())
                .map(|m| m.prot)
        };
        space
            .map(
                Some(page(0)),
                16 * PAGE_SIZE,
                Prot::NONE,
                MappingKind::Anonymous,
            )
            .unwrap();
        assert_eq!(space.map_count(), 1);
        // A protection in the middle splits twice: room for both.
        set(3);
        space.protect(page(1), PAGE_SIZE, Prot::READ).unwrap();
        assert_eq!(space.map_count(), 3);
        // At the limit the first split is refused, and nothing changes.
        assert_eq!(
            space.protect(page(3), PAGE_SIZE, Prot::READ),
            Err(Errno::ENOMEM)
        );
        assert_eq!(prot_at(&space, page(3)), Some(Prot::NONE));
        // Room for one but not the second: refused too, after the first
        // split, which Linux keeps: two VMAs alike.
        set(4);
        assert_eq!(
            space.protect(page(3), PAGE_SIZE, Prot::READ),
            Err(Errno::ENOMEM)
        );
        assert_eq!(space.map_count(), 4);
        assert_eq!(prot_at(&space, page(3)), Some(Prot::NONE));
        // The same protection again splits nothing, nor does a part that
        // merges with the VMA before it, even at the limit.
        set(3);
        space.protect(page(1), PAGE_SIZE, Prot::READ).unwrap();
        space.protect(page(2), 2 * PAGE_SIZE, Prot::READ).unwrap();
        assert_eq!(space.map_count(), 3);
        assert_eq!(prot_at(&space, page(3)), Some(Prot::READ));
        // A tail that merges with no VMA after it is split from its VMA.
        assert_eq!(
            space.protect(page(12), 4 * PAGE_SIZE, Prot::READ),
            Err(Errno::ENOMEM)
        );
        // The first VMA is split where the range starts in it; the last,
        // whose start then merges with that part, is not.
        set(4);
        space
            .protect(page(3), 5 * PAGE_SIZE, Prot::READ_WRITE)
            .unwrap();
        assert_eq!(space.map_count(), 4);
        assert_eq!(prot_at(&space, page(2)), Some(Prot::READ));
        assert_eq!(prot_at(&space, page(7)), Some(Prot::READ_WRITE));
        assert_eq!(prot_at(&space, page(8)), Some(Prot::NONE));

        // A last VMA that is split past the limit: the VMAs before it have
        // their new protection, as Linux changed them first.
        let mut space = AddressSpace::new().with_max_map_count(Arc::clone(&max));
        space
            .map(
                Some(page(0)),
                4 * PAGE_SIZE,
                Prot::NONE,
                MappingKind::Anonymous,
            )
            .unwrap();
        space
            .map(Some(page(4)), 8 * PAGE_SIZE, Prot::NONE, MappingKind::Heap)
            .unwrap();
        assert_eq!(space.map_count(), 2);
        set(3);
        assert_eq!(
            space.protect(page(2), 6 * PAGE_SIZE, Prot::READ),
            Err(Errno::ENOMEM)
        );
        assert_eq!(space.map_count(), 3);
        assert_eq!(prot_at(&space, page(1)), Some(Prot::NONE));
        assert_eq!(prot_at(&space, page(3)), Some(Prot::READ));
        assert_eq!(prot_at(&space, page(4)), Some(Prot::NONE));

        // A hole in one VMA needs room for its two parts; an unmap at a
        // VMA's end does not.
        assert_eq!(space.unmap(page(6), PAGE_SIZE), Err(Errno::ENOMEM));
        assert_eq!(prot_at(&space, page(6)), Some(Prot::NONE));
        space.unmap(page(10), 2 * PAGE_SIZE).unwrap();
        assert_eq!(space.map_count(), 3);
        set(4);
        space.unmap(page(6), PAGE_SIZE).unwrap();
        assert_eq!(space.map_count(), 4);

        // A new mapping is refused only past the limit.
        assert!(!space.too_many_maps());
        set(3);
        assert!(space.too_many_maps());
        // A fork shares the limit.
        let child = space.fork().unwrap();
        set(4);
        assert!(!child.too_many_maps());

        // Every `mremap` asks for room first, also one that moves nothing:
        // for 4 VMAs, and 5 with `MREMAP_DONTUNMAP`.
        let remap = |fixed: bool, keep_old: bool| Remap {
            may_move: true,
            fixed,
            keep_old,
            new_addr: GuestAddr(if fixed { 0x20_0000 } else { 0 }),
            low: false,
            overcommit: Overcommit::Always,
        };
        let how = |fixed: bool| remap(fixed, false);
        assert_eq!(space.map_count(), 4);
        set(7);
        for (new_len, how) in [
            (PAGE_SIZE, how(false)),
            (2 * PAGE_SIZE, how(false)),
            (PAGE_SIZE, how(true)),
        ] {
            assert_eq!(
                space.remap_shared(page(0), PAGE_SIZE, new_len, how),
                Err(Errno::ENOMEM)
            );
        }
        // After the arguments, before the VMA.
        assert_eq!(
            space.remap_shared(GuestAddr(1), PAGE_SIZE, PAGE_SIZE, how(false)),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            space.remap_shared(page(99), PAGE_SIZE, PAGE_SIZE, how(false)),
            Err(Errno::ENOMEM)
        );
        assert_eq!(prot_at(&space, page(0)), Some(Prot::NONE));
        set(8);
        assert_eq!(
            space.remap_shared(page(99), PAGE_SIZE, PAGE_SIZE, how(false)),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            space.remap_shared(page(0), PAGE_SIZE, PAGE_SIZE, remap(true, true)),
            Err(Errno::ENOMEM)
        );
        assert_eq!(
            space.remap_shared(page(0), PAGE_SIZE, PAGE_SIZE, how(true)),
            Ok(GuestAddr(0x20_0000))
        );
        set(i32::try_from(space.map_count()).unwrap() + 5);
        assert_eq!(
            space.remap_shared(
                GuestAddr(0x20_0000),
                PAGE_SIZE,
                PAGE_SIZE,
                Remap {
                    new_addr: GuestAddr(0x30_0000),
                    ..remap(true, true)
                }
            ),
            Ok(GuestAddr(0x30_0000))
        );
    }

    #[test]
    fn max_map_count_bounds_the_splits_of_advice_names_locks_seals_and_userfaultfd() {
        let max = Arc::new(AtomicI32::new(DEFAULT_MAX_MAP_COUNT));
        let mut space = AddressSpace::new().with_max_map_count(Arc::clone(&max));
        let set = |n: i32| max.store(n, Ordering::SeqCst);
        let page = |n: u64| 0x10_0000 + n * PAGE_SIZE;
        let get = |space: &AddressSpace, n: u64, f: fn(&Mapping) -> bool| {
            space
                .mappings()
                .find(|m| m.start.0 <= page(n) && page(n) < m.end())
                .map(|m| f(&m))
        };
        space
            .map(
                Some(GuestAddr(page(0))),
                16 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        // Advice in the middle of a VMA splits it twice: past the limit it
        // is `EAGAIN`, and nothing changes.
        set(2);
        assert_eq!(
            space.advise_flags(GuestAddr(page(1)), page(2), FlagAdvice::DontFork),
            Err(Errno::EAGAIN)
        );
        assert_eq!(get(&space, 1, |m| m.dont_fork), Some(false));
        set(3);
        space
            .advise_flags(GuestAddr(page(1)), page(2), FlagAdvice::DontFork)
            .unwrap();
        assert_eq!(space.map_count(), 3);
        // A part that merges with the VMA before it splits nothing, even at
        // the limit.
        space
            .advise_flags(GuestAddr(page(2)), page(3), FlagAdvice::DontFork)
            .unwrap();
        assert_eq!(space.map_count(), 3);
        assert_eq!(get(&space, 2, |m| m.dont_fork), Some(true));
        // At the limit, each change in the middle of a VMA is refused:
        // `madvise` and a name with `EAGAIN`, the rest with `ENOMEM`.
        assert_eq!(
            space.advise_flags(GuestAddr(page(5)), page(6), FlagAdvice::DontDump),
            Err(Errno::EAGAIN)
        );
        assert_eq!(
            space.set_anon_name(GuestAddr(page(5)), page(6), Some(b"name")),
            Err(Errno::EAGAIN)
        );
        assert_eq!(
            space.lock(GuestAddr(page(5)), page(6), Some(Lock::Populated)),
            Err(Errno::ENOMEM)
        );
        assert_eq!(
            space.seal_shared(GuestAddr(page(5)), PAGE_SIZE),
            Err(Errno::ENOMEM)
        );
        assert_eq!(
            space
                .view()
                .userfault_register(page(5), page(6), 7, Userfault::MISSING),
            Ok(Reregistered {
                woken: vec![],
                refused: Some(Errno::ENOMEM),
            })
        );
        assert_eq!(space.map_count(), 3);
        assert_eq!(get(&space, 5, |m| m.dont_dump), Some(false));
        assert_eq!(get(&space, 5, |m| m.anon_name.is_some()), Some(false));
        assert_eq!(get(&space, 5, |m| m.locked.is_some()), Some(false));
        assert_eq!(get(&space, 5, |m| m.sealed), Some(false));
        assert_eq!(get(&space, 5, |m| m.userfault.is_some()), Some(false));
        // A whole VMA changes without a split.
        space
            .lock(GuestAddr(page(3)), page(16), Some(Lock::Populated))
            .unwrap();
        assert_eq!(space.map_count(), 3);
        assert_eq!(get(&space, 15, |m| m.locked.is_some()), Some(true));
        // Room for one split but not the second: refused after the first,
        // which Linux keeps: two VMAs alike, until a change joins them.
        set(4);
        assert_eq!(
            space.seal_shared(GuestAddr(page(5)), PAGE_SIZE),
            Err(Errno::ENOMEM)
        );
        assert_eq!(space.map_count(), 4);
        assert_eq!(get(&space, 5, |m| m.sealed), Some(false));
        space.lock(GuestAddr(page(3)), page(16), None).unwrap();
        space
            .lock(GuestAddr(page(3)), page(16), Some(Lock::Populated))
            .unwrap();
        assert_eq!(space.map_count(), 3);
        // A last VMA split past the limit: those before it changed first.
        assert_eq!(
            space.seal_shared(GuestAddr(page(2)), 3 * PAGE_SIZE),
            Err(Errno::ENOMEM)
        );
        assert_eq!(space.map_count(), 4);
        assert_eq!(get(&space, 1, |m| m.sealed), Some(false));
        assert_eq!(get(&space, 2, |m| m.sealed), Some(true));
        assert_eq!(get(&space, 3, |m| m.sealed), Some(false));
        // An unregistration in the middle of a VMA is refused after the
        // waits of its part end, and the VMA stays registered.
        space
            .view()
            .userfault_register(page(3), page(16), 7, Userfault::MISSING)
            .unwrap();
        assert_eq!(space.map_count(), 4);
        assert_eq!(
            space.view().userfault_unregister(page(8), page(9), 7),
            Ok(Reregistered {
                woken: vec![(page(8), page(9))],
                refused: Some(Errno::ENOMEM),
            })
        );
        assert_eq!(get(&space, 8, |m| m.userfault.is_some()), Some(true));
        assert_eq!(
            space.view().userfault_unregister(page(3), page(16), 7),
            Ok(Reregistered {
                woken: vec![(page(3), page(16))],
                refused: None,
            })
        );
        assert_eq!(space.map_count(), 4);
    }

    #[test]
    fn fetch_partial_stops_at_non_executable_page() {
        let mut space = space_with(0x30000, PAGE_SIZE, Prot::READ_EXEC);
        let mut buf = [0u8; 15];
        assert_eq!(space.fetch_partial(GuestAddr(0x30ffa), &mut buf), Ok(6));
        assert!(space.fetch_partial(GuestAddr(0x31000), &mut buf).is_err());
        space
            .protect(GuestAddr(0x30000), PAGE_SIZE, Prot::READ)
            .unwrap();
        assert!(space.fetch_partial(GuestAddr(0x30000), &mut buf).is_err());
    }

    #[test]
    fn map_rejects_overlap_and_bad_arguments() {
        let mut space = space_with(0x40000, 2 * PAGE_SIZE, Prot::READ);
        let anon = MappingKind::Anonymous;
        assert_eq!(
            space.map(Some(GuestAddr(0x41000)), PAGE_SIZE, Prot::READ, anon),
            Err(Errno::EEXIST)
        );
        assert_eq!(
            space.map(Some(GuestAddr(0x40001)), PAGE_SIZE, Prot::READ, anon),
            Err(Errno::EINVAL)
        );
        assert_eq!(space.map(None, 0, Prot::READ, anon), Err(Errno::EINVAL));
        assert_eq!(
            space.map(
                Some(GuestAddr(USER_ADDRESS_LIMIT - PAGE_SIZE)),
                2 * PAGE_SIZE,
                Prot::READ,
                anon
            ),
            Err(Errno::ENOMEM)
        );
        assert!(space.map(None, u64::MAX, Prot::READ, anon).is_err());
    }

    #[test]
    fn map_without_address_picks_free_region_top_down() {
        let mut space = AddressSpace::new();
        space.set_mmap_top(GuestAddr(0x100000));
        let anon = MappingKind::Anonymous;
        let a = space.map(None, 100, Prot::READ_WRITE, anon).unwrap();
        assert_eq!(a, GuestAddr(0xff000));
        let b = space
            .map(None, 2 * PAGE_SIZE, Prot::READ_WRITE, anon)
            .unwrap();
        assert_eq!(b, GuestAddr(0xfd000));
        space.unmap(a, PAGE_SIZE).unwrap();
        let c = space.map(None, PAGE_SIZE, Prot::READ_WRITE, anon).unwrap();
        assert_eq!(c, a);
        assert_eq!(space.mappings().count(), 2);
    }

    #[test]
    fn a_sealed_mapping_refuses_changes_as_mseal_has_it() {
        let mut space = space_with(0x50000, 4 * PAGE_SIZE, Prot::READ_WRITE);
        let at = |n: u64| GuestAddr(0x50000 + n * PAGE_SIZE);
        // A hole is ENOMEM, and seals nothing.
        space.unmap(at(3), PAGE_SIZE).unwrap();
        assert_eq!(space.seal_shared(at(0), 4 * PAGE_SIZE), Err(Errno::ENOMEM));
        assert!(space.mappings().all(|m| !m.sealed));
        space.seal_shared(at(1), PAGE_SIZE).unwrap();
        let sealed: Vec<_> = space.mappings().map(|m| (m.start.0, m.sealed)).collect();
        assert_eq!(
            sealed,
            vec![(at(0).0, false), (at(1).0, true), (at(2).0, false)]
        );
        // mprotect changes what comes before it, then stops.
        assert_eq!(
            space.protect(at(0), 3 * PAGE_SIZE, Prot::READ),
            Err(Errno::EPERM)
        );
        let prots: Vec<_> = space.mappings().map(|m| m.prot).collect();
        assert_eq!(prots, vec![Prot::READ, Prot::READ_WRITE, Prot::READ_WRITE]);
        assert_eq!(
            space.protect(at(1), PAGE_SIZE, Prot::READ_WRITE),
            Err(Errno::EPERM)
        );
        // munmap unmaps nothing; mremap and MAP_FIXED do not touch it.
        assert_eq!(space.unmap(at(0), 3 * PAGE_SIZE), Err(Errno::EPERM));
        assert_eq!(space.mappings().count(), 3);
        let grow = Remap {
            may_move: true,
            fixed: false,
            keep_old: false,
            new_addr: GuestAddr(0),
            low: false,
            overcommit: Overcommit::Always,
        };
        assert_eq!(
            space.remap_shared(at(1), PAGE_SIZE, 2 * PAGE_SIZE, grow),
            Err(Errno::EPERM)
        );
        // Writable, it may be discarded; read-only and anonymous, not.
        space.write_u64(at(1), 7).unwrap();
        space.discard_shared(at(1), PAGE_SIZE).unwrap();
        assert_eq!(space.read_u64(at(1)).unwrap(), 0);
        space.seal_shared(at(0), PAGE_SIZE).unwrap();
        assert_eq!(space.discard_shared(at(0), PAGE_SIZE), Err(Errno::EPERM));
        assert_eq!(
            space.check_private_anonymous(at(0), PAGE_SIZE),
            Err(Errno::EPERM)
        );
        // Sealed and not sealed do not merge: the unsealed page goes alone.
        space.unmap(at(2), PAGE_SIZE).unwrap();
        assert_eq!(space.mappings().count(), 2);
        // A fork keeps the seal.
        let child = space.fork().unwrap();
        assert!(child.mappings().all(|m| m.sealed));
    }

    #[test]
    fn fork_advice_leaves_a_hole_or_new_memory_in_the_child() {
        let space = space_with(0x50000, 4 * PAGE_SIZE, Prot::READ_WRITE);
        let at = |n: u64| GuestAddr(0x50000 + n * PAGE_SIZE);
        let end = |n: u64| 0x50000 + n * PAGE_SIZE;
        for n in 0..4 {
            space.write_u64(at(n), n + 1).unwrap();
        }
        space
            .advise_flags(at(1), end(2), FlagAdvice::DontFork)
            .unwrap();
        space
            .advise_flags(at(2), end(3), FlagAdvice::WipeOnFork)
            .unwrap();
        space
            .advise_flags(at(3), end(4), FlagAdvice::DontDump)
            .unwrap();
        // Each flag splits the VMA, and none merges with another.
        let flags: Vec<_> = space
            .mappings()
            .map(|m| (m.dont_fork, m.wipe_on_fork, m.dont_dump))
            .collect();
        assert_eq!(
            flags,
            vec![
                (false, false, false),
                (true, false, false),
                (false, true, false),
                (false, false, true)
            ]
        );
        assert_eq!(space.vma_at(at(1)), Some((at(1), PAGE_SIZE)));
        let child = space.fork().unwrap();
        assert_eq!(child.read_u64(at(0)).unwrap(), 1);
        assert!(child.read_u64(at(1)).is_err());
        assert_eq!(child.page_state(at(2)), Some(PageState::Absent));
        assert_eq!(child.read_u64(at(2)).unwrap(), 0);
        assert_eq!(child.read_u64(at(3)).unwrap(), 4);
        // The parent keeps its pages; the child keeps MADV_WIPEONFORK and
        // MADV_DONTDUMP, and its wiped mapping has no `anon_vma` yet.
        assert_eq!(space.read_u64(at(2)).unwrap(), 3);
        let kept: Vec<_> = child
            .mappings()
            .map(|m| (m.start.0, m.wipe_on_fork, m.dont_dump, m.anon_vma.is_some()))
            .collect();
        assert_eq!(
            kept,
            vec![
                (at(0).0, false, false, true),
                (at(2).0, true, false, false),
                (at(3).0, false, true, true)
            ]
        );
        // Clearing the flags lets the pieces be one VMA again.
        space
            .advise_flags(at(0), end(4), FlagAdvice::DoFork)
            .unwrap();
        space
            .advise_flags(at(0), end(4), FlagAdvice::KeepOnFork)
            .unwrap();
        space
            .advise_flags(at(0), end(4), FlagAdvice::DoDump)
            .unwrap();
        assert!(
            space
                .mappings()
                .all(|m| !m.dont_fork && !m.wipe_on_fork && !m.dont_dump)
        );
        assert_eq!(space.vma_at(at(2)), Some((at(0), 4 * PAGE_SIZE)));
    }

    #[test]
    fn locks_split_vmas_and_go_where_linux_drops_them() {
        let mut space = space_with(0x50000, 3 * PAGE_SIZE, Prot::READ_WRITE);
        space
            .lock(GuestAddr(0x51000), 0x52000, Some(Lock::Populated))
            .unwrap();
        assert_eq!(
            space.vma_at(GuestAddr(0x51000)),
            Some((GuestAddr(0x51000), PAGE_SIZE))
        );
        assert_eq!(space.locked_pages(), 1);
        // A hole stops it, after the VMAs before took it.
        assert_eq!(
            space.lock(GuestAddr(0x50000), 0x60000, Some(Lock::OnFault)),
            Err(Errno::ENOMEM)
        );
        assert_eq!(space.locked_pages(), 3);
        assert_eq!(
            space.vma_at(GuestAddr(0x50000)),
            Some((GuestAddr(0x50000), 3 * PAGE_SIZE))
        );
        // A child has none.
        assert_eq!(space.fork().unwrap().locked_pages(), 0);
        // MREMAP_DONTUNMAP leaves the old range unlocked, the new locked.
        let how = Remap {
            may_move: true,
            fixed: true,
            keep_old: true,
            new_addr: GuestAddr(0x90000),
            low: false,
            overcommit: Overcommit::Always,
        };
        space
            .remap_shared(GuestAddr(0x50000), 3 * PAGE_SIZE, 3 * PAGE_SIZE, how)
            .unwrap();
        assert!(space.first_locked(GuestAddr(0x50000), 0x53000).is_none());
        assert_eq!(space.locked_pages_in(GuestAddr(0x90000), 0x93000), 3);
        // MCL_FUTURE locks what is mapped next; munlockall none.
        space.lock_all(None, Some(Lock::Populated));
        space
            .map(
                Some(GuestAddr(0xa0000)),
                PAGE_SIZE,
                Prot::READ,
                MappingKind::Anonymous,
            )
            .unwrap();
        assert_eq!(space.locked_pages(), 4);
        space.lock_all(Some(None), None);
        assert_eq!(space.locked_pages(), 0);
    }

    #[test]
    fn a_child_gets_the_page_tables_linux_copies() {
        let mut space = AddressSpace::new();
        let map = |space: &mut AddressSpace, at: u64, prot: Prot| {
            space
                .map(Some(GuestAddr(at)), PAGE_SIZE, prot, MappingKind::Anonymous)
                .unwrap();
        };
        // Written, only read, shared, and shared with guards once.
        map(&mut space, 0x50000, Prot::READ_WRITE);
        map(&mut space, 0x60000, Prot::READ_WRITE);
        map(&mut space, 0x70000, Prot::READ_WRITE);
        map(&mut space, 0x80000, Prot::READ_WRITE);
        for at in [0x70000, 0x80000] {
            space
                .share_pages(
                    GuestAddr(at),
                    PAGE_SIZE,
                    &SharedPages::new(),
                    0,
                    SharedWrites::Allowed,
                )
                .unwrap();
        }
        space.write_u64(GuestAddr(0x50000), 1).unwrap();
        space.mark_written(GuestAddr(0x50000), 8);
        space.read_u64(GuestAddr(0x60000)).unwrap();
        space.write_u64(GuestAddr(0x70000), 3).unwrap();
        space.guard(GuestAddr(0x80000), 0x81000, true).unwrap();
        space.guard(GuestAddr(0x80000), 0x81000, false).unwrap();
        space.write_u64(GuestAddr(0x80000), 4).unwrap();
        assert_eq!(space.page_state(GuestAddr(0x60000)), Some(PageState::Zero));
        let child = space.fork().unwrap();
        let states: Vec<_> = [0x50000, 0x60000, 0x70000, 0x80000]
            .map(|at| child.page_state(GuestAddr(at)))
            .into();
        assert_eq!(
            states,
            vec![
                Some(PageState::Present),
                Some(PageState::Absent),
                Some(PageState::Absent),
                Some(PageState::Present)
            ]
        );
        // What the child lost a fault brings back.
        assert_eq!(child.read_u64(GuestAddr(0x70000)).unwrap(), 3);
        assert_eq!(child.read_u64(GuestAddr(0x60000)).unwrap(), 0);
        assert_eq!(child.read_u64(GuestAddr(0x50000)).unwrap(), 1);
        // The parent keeps its own.
        assert_eq!(
            space.page_state(GuestAddr(0x70000)),
            Some(PageState::Present)
        );
    }

    #[test]
    fn guards_fault_and_follow_the_page_tables() {
        let space = space_with(0x50000, 6 * PAGE_SIZE, Prot::READ_WRITE);
        let at = |n: u64| GuestAddr(0x50000 + n * PAGE_SIZE);
        let end = |n: u64| 0x50000 + n * PAGE_SIZE;
        for n in 0..6 {
            space.write_u64(at(n), n + 1).unwrap();
        }
        space.guard(at(1), end(3), true).unwrap();
        // A guard page faults as no mapping would, for any access, and
        // splits no VMA.
        for n in [1, 2] {
            let fault = space.read_u64(at(n)).unwrap_err();
            assert!(!fault.mapped && !fault.present, "{fault:?}");
            assert!(space.write_u64(at(n), 9).is_err());
            assert!(space.fetch(at(n), &mut [0]).is_err());
        }
        assert_eq!(space.mappings().count(), 1);
        assert!(space.has_guards(at(2), end(3)));
        assert!(!space.has_guards(at(3), end(6)));
        // Installing again keeps them; MADV_DONTNEED leaves them.
        space.guard(at(2), end(4), true).unwrap();
        space.discard_shared(at(0), 6 * PAGE_SIZE).unwrap();
        assert!(space.read_u64(at(3)).is_err());
        assert_eq!(space.read_u64(at(0)).unwrap(), 0);
        // Removing one gives back a page without contents.
        space.guard(at(3), end(4), false).unwrap();
        assert_eq!(space.read_u64(at(3)).unwrap(), 0);
        assert!(space.read_u64(at(2)).is_err());
        // A fork copies them; a wiped mapping drops them in the child.
        let child = space.fork().unwrap();
        assert!(child.read_u64(at(1)).is_err());
        assert_eq!(child.read_u64(at(3)).unwrap(), 0);
        space
            .advise_flags(at(0), end(3), FlagAdvice::WipeOnFork)
            .unwrap();
        let wiped = space.fork().unwrap();
        assert_eq!(wiped.read_u64(at(1)).unwrap(), 0);
        assert!(space.read_u64(at(1)).is_err());
        // mremap moves them with the pages, and DONTUNMAP leaves none.
        let mut moving = space_with(0x80000, 2 * PAGE_SIZE, Prot::READ_WRITE);
        moving.guard(GuestAddr(0x81000), 0x82000, true).unwrap();
        let how = Remap {
            may_move: true,
            fixed: true,
            keep_old: true,
            new_addr: GuestAddr(0x90000),
            low: false,
            overcommit: Overcommit::Always,
        };
        let to = moving
            .remap_shared(GuestAddr(0x80000), 2 * PAGE_SIZE, 2 * PAGE_SIZE, how)
            .unwrap();
        assert_eq!(to, GuestAddr(0x90000));
        assert!(moving.read_u64(GuestAddr(0x91000)).is_err());
        assert_eq!(moving.read_u64(GuestAddr(0x81000)).unwrap(), 0);
        // The old range has no page offset left of where it was: written,
        // moved, written and left by `MREMAP_DONTUNMAP`, it is as a new
        // mapping, which it meets as one VMA. So is the locked part of a VMA,
        // which is split from the rest first.
        let mut left = space_with(0x80000, 2 * PAGE_SIZE, Prot::READ_WRITE);
        left.write(GuestAddr(0x80000), b"a").unwrap();
        let moved = Remap {
            keep_old: false,
            new_addr: GuestAddr(0xa0000),
            ..how
        };
        left.remap_shared(GuestAddr(0x80000), 2 * PAGE_SIZE, 2 * PAGE_SIZE, moved)
            .unwrap();
        left.remap_shared(GuestAddr(0xa0000), 2 * PAGE_SIZE, 2 * PAGE_SIZE, how)
            .unwrap();
        left.map(
            Some(GuestAddr(0xa2000)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        let vma = left.view().vma_from(0xa0000).unwrap();
        assert_eq!((vma.start, vma.end), (0xa0000, 0xa3000));
        for locked in [false, true] {
            let part = space_with(0x80000, 2 * PAGE_SIZE, Prot::READ_WRITE);
            part.write(GuestAddr(0x80000), b"a").unwrap();
            if locked {
                part.lock(GuestAddr(0x80000), 0x82000, Some(Lock::Populated))
                    .unwrap();
            }
            part.remap_shared(GuestAddr(0x80000), PAGE_SIZE, PAGE_SIZE, how)
                .unwrap();
            let at = |at: u64| part.mappings().find(|m| m.end() > at).unwrap();
            assert_eq!(at(0x80000).anon_vma.is_none(), locked);
            assert_eq!(at(0x80000).locked, None);
            assert!(at(0x81000).anon_vma.is_some());
            assert_eq!(at(0x81000).locked.is_some(), locked);
            assert_eq!(at(0x90000).locked.is_some(), locked);
        }
        // munmap takes them out: a new mapping there has none.
        moving.unmap(GuestAddr(0x90000), 2 * PAGE_SIZE).unwrap();
        moving
            .map(
                Some(GuestAddr(0x90000)),
                2 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        assert_eq!(moving.read_u64(GuestAddr(0x91000)).unwrap(), 0);
        // A hole is ENOMEM once the rest has its guards.
        moving.unmap(GuestAddr(0x90000), PAGE_SIZE).unwrap();
        assert_eq!(
            moving.guard(GuestAddr(0x90000), 0x92000, true),
            Err(Errno::ENOMEM)
        );
        assert!(moving.read_u64(GuestAddr(0x91000)).is_err());
    }

    #[test]
    fn flag_advice_stops_at_a_vma_that_refuses_it_and_reports_holes_last() {
        let mut space = space_with(0x50000, 2 * PAGE_SIZE, Prot::READ_WRITE);
        let at = |n: u64| GuestAddr(0x50000 + n * PAGE_SIZE);
        space
            .map(Some(at(3)), PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        // The hole at page 2 is reported after the rest took the advice.
        assert_eq!(
            space.advise_flags(at(0), 0x50000 + 4 * PAGE_SIZE, FlagAdvice::DontDump),
            Err(Errno::ENOMEM)
        );
        assert!(space.mappings().all(|m| m.dont_dump));
        // A file's VMA refuses MADV_WIPEONFORK, after the ones before it.
        assert_eq!(
            space.advise_flags(at(0), 0x50000 + 4 * PAGE_SIZE, FlagAdvice::WipeOnFork),
            Err(Errno::EINVAL)
        );
        let wiped: Vec<_> = space.mappings().map(|m| m.wipe_on_fork).collect();
        assert_eq!(wiped, vec![true, false]);
        // So does a loaded program's segment.
        space
            .map(
                Some(at(8)),
                PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::ElfSegment,
            )
            .unwrap();
        assert_eq!(
            space.advise_flags(at(8), 0x50000 + 9 * PAGE_SIZE, FlagAdvice::WipeOnFork),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn mremap_of_a_range_whose_later_page_is_sealed_moves_nothing() {
        let space = space_with(0x50000, 2 * PAGE_SIZE, Prot::READ_WRITE);
        let at = |n: u64| GuestAddr(0x50000 + n * PAGE_SIZE);
        space.write_u64(at(0), 1).unwrap();
        space.write_u64(at(1), 2).unwrap();
        space.seal_shared(at(1), PAGE_SIZE).unwrap();
        let before: Vec<_> = space.mappings().collect();
        let how = |fixed: bool, to: u64| Remap {
            may_move: true,
            fixed,
            keep_old: false,
            new_addr: GuestAddr(to),
            low: false,
            overcommit: Overcommit::Always,
        };
        // The sealed page is a VMA of its own, so the range runs past the
        // first one (EFAULT, as Linux's `vma_lookup` finds the first).
        assert_eq!(
            space.remap_shared(at(0), 2 * PAGE_SIZE, 4 * PAGE_SIZE, how(false, 0)),
            Err(Errno::EFAULT)
        );
        // A shrink that moves cannot unmap the sealed tail (EPERM).
        assert_eq!(
            space.remap_shared(at(0), 2 * PAGE_SIZE, PAGE_SIZE, how(true, 0x80000)),
            Err(Errno::EPERM)
        );
        // Nothing moved, and nothing was emptied.
        let after: Vec<_> = space.mappings().filter(|m| m.start.0 < 0x60000).collect();
        assert_eq!(after, before);
        assert_eq!(space.read_u64(at(0)).unwrap(), 1);
        assert_eq!(space.read_u64(at(1)).unwrap(), 2);
    }

    #[test]
    fn unmap_splits_mappings() {
        let mut space = space_with(0x50000, 3 * PAGE_SIZE, Prot::READ_WRITE);
        space.unmap(GuestAddr(0x51000), PAGE_SIZE).unwrap();
        let regions: Vec<(u64, u64)> = space.mappings().map(|m| (m.start.0, m.length)).collect();
        assert_eq!(regions, vec![(0x50000, PAGE_SIZE), (0x52000, PAGE_SIZE)]);
        assert!(space.read_u64(GuestAddr(0x51000)).is_err());
        assert_eq!(
            space.unmap(GuestAddr(0x50001), PAGE_SIZE),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            space.protect(GuestAddr(0x50000), 3 * PAGE_SIZE, Prot::READ),
            Err(Errno::ENOMEM)
        );
    }

    #[test]
    fn code_generation_changes_on_code_writes_and_mapping_changes() {
        let mut space = space_with(0x10000, PAGE_SIZE, Prot::READ_EXEC);
        space
            .map(
                Some(GuestAddr(0x20000)),
                PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        let g0 = space.code_generation();
        space.write_u64(GuestAddr(0x20000), 1).unwrap();
        assert_eq!(
            space.code_generation(),
            g0,
            "data writes keep decoded code valid"
        );
        space.fetch(GuestAddr(0x10000), &mut [0]).unwrap();
        space.write_initial(GuestAddr(0x10000), &[0x90]).unwrap();
        let g1 = space.code_generation();
        assert_ne!(g1, g0);
        space
            .protect(GuestAddr(0x20000), PAGE_SIZE, Prot::READ_EXEC)
            .unwrap();
        assert_ne!(space.code_generation(), g1);
    }

    #[test]
    fn huge_mappings_are_populated_lazily() {
        // Found by the mmu_ops fuzz target: a terabyte brk/mmap must not
        // allocate host memory up front.
        let mut space = AddressSpace::new();
        space.set_initial_break(GuestAddr(0x10000));
        let top = space.set_break(GuestAddr(0x100_0000_0000));
        assert_eq!(top, GuestAddr(0x100_0000_0000));
        space.write_u64(GuestAddr(0xff_ffff_fff8), 5).unwrap();
        assert_eq!(space.read_u64(GuestAddr(0xff_ffff_fff8)).unwrap(), 5);
        assert_eq!(space.read_u64(GuestAddr(0x80_0000_0000)).unwrap(), 0);
        let anon = space
            .map(None, 1 << 44, Prot::READ, MappingKind::Anonymous)
            .unwrap();
        assert!(space.write_u64(anon, 1).is_err());
        space.unmap(GuestAddr(0x10000), 0xff_ffff_0000).unwrap();
        assert!(space.read_u64(GuestAddr(0xff_ffff_fff8)).is_err());
    }

    #[test]
    fn an_armed_thread_s_own_faults_are_refused_until_its_page_is_touched() {
        #[derive(Default)]
        struct Counts([AtomicU64; 3], AtomicU64);
        impl faults::Sink for Counts {
            fn user(&self) -> &AtomicU64 {
                &self.0[0]
            }
            fn kernel(&self) -> &AtomicU64 {
                &self.0[1]
            }
            fn forced(&self) -> &AtomicU64 {
                &self.0[2]
            }
            fn major(&self) -> &AtomicU64 {
                &self.1
            }
        }
        let space = AddressSpace::new();
        let counts = Arc::new(Counts::default());
        faults::bind(Arc::clone(&counts) as _);
        let load = || counts.0.each_ref().map(|n| n.load(Ordering::SeqCst));
        let at = space
            .map_shared(
                None,
                8 * PAGE_SIZE,
                Prot::READ_WRITE.union(Prot::EXEC),
                MappingKind::Anonymous,
            )
            .unwrap();
        let page = |n: u64, offset: u64| GuestAddr(at.0 + n * PAGE_SIZE + offset);
        let refused = |fault: Fault, addr: GuestAddr, write: bool| {
            assert!(fault.mapped && !fault.bus && !fault.fetch, "{fault:?}");
            assert_eq!((fault.addr, fault.write), (addr, write));
        };
        faults::arm(true);
        // Each time, with nothing counted and nothing stored; over two
        // pages, one after the other.
        let across = page(0, 4092);
        for _ in 0..2 {
            refused(space.write(across, &[1; 8]).unwrap_err(), across, true);
        }
        assert_eq!((load(), space.resident(page(0, 0))), ([0; 3], Some(false)));
        assert!(space.touch(across, true, false));
        refused(space.write(across, &[1; 8]).unwrap_err(), page(1, 0), true);
        assert!(space.touch(page(1, 0), true, false));
        space.write(across, &[1; 8]).unwrap();
        assert_eq!(load(), [2, 0, 0]);
        // A read, a write of the page it left without a frame, a fetch and
        // a locked access.
        let mut byte = [0];
        refused(
            space.read(page(2, 5), &mut byte).unwrap_err(),
            page(2, 5),
            false,
        );
        assert!(space.touch(page(2, 5), false, false));
        space.read(page(2, 5), &mut byte).unwrap();
        let fault = space.write(page(2, 6), &[1]).unwrap_err();
        assert!(fault.present);
        refused(fault, page(2, 6), true);
        assert!(space.touch(page(2, 6), true, false));
        space.write(page(2, 6), &[1]).unwrap();
        assert!(space.fetch(page(3, 0), &mut byte).unwrap_err().fetch);
        assert!(space.touch(page(3, 0), false, true));
        space.fetch(page(3, 0), &mut byte).unwrap();
        let add = || space.atomic(page(4, 8), AtomicWidth::W8, AtomicOp::Exchange(3));
        refused(add().unwrap_err(), page(4, 8), true);
        assert!(space.touch(page(4, 8), true, false));
        assert_eq!(add().unwrap().old, 0);
        assert_eq!(load(), [6, 0, 0]);
        // What cannot be had is not, and the kernel's accesses are not
        // refused, nor those of a thread no longer armed.
        assert!(!space.touch(page(8, 0), true, false));
        let was = faults::set_kernel(true);
        space.write(page(5, 0), &[1]).unwrap();
        faults::set_kernel(was);
        faults::arm(false);
        space.write(page(6, 0), &[1]).unwrap();
        assert_eq!(load(), [7, 1, 0]);
        faults::arm(true);
        faults::unbind();
        space.write(page(7, 0), &[1]).unwrap();
    }

    #[test]
    fn a_retried_fault_counts_once_as_the_code_s_own() {
        #[derive(Default)]
        struct Counts([AtomicU64; 3], AtomicU64);
        impl faults::Sink for Counts {
            fn user(&self) -> &AtomicU64 {
                &self.0[0]
            }
            fn kernel(&self) -> &AtomicU64 {
                &self.0[1]
            }
            fn forced(&self) -> &AtomicU64 {
                &self.0[2]
            }
            fn major(&self) -> &AtomicU64 {
                &self.1
            }
        }
        let mut space = AddressSpace::new();
        let at = space
            .map(
                None,
                3 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        let page = |n: u64| GuestAddr(at.0 + n * PAGE_SIZE);
        space.write(page(0), &[1]).unwrap();
        let _ = (faults::take(), faults::take_forced());
        space
            .view()
            .userfault_register(page(1).0, page(2).0, 7, Userfault::MISSING)
            .unwrap();
        let counts = Arc::new(Counts::default());
        faults::bind(Arc::clone(&counts) as _);
        let load = || counts.0.each_ref().map(|n| n.load(Ordering::SeqCst));
        // A page that is there, as a fill left it: one, though nothing is
        // brought in; in the kernel's work too, as the code's.
        let was = faults::set_kernel(true);
        space.retry_own_fault(page(0), true, false);
        faults::set_kernel(was);
        assert_eq!(load(), [1, 0, 0]);
        // One still missing waits again, and counts nothing yet.
        space.retry_own_fault(page(1), false, false);
        assert_eq!((load(), space.resident(page(1))), ([1, 0, 0], Some(false)));
        // One no longer registered is brought in, and counts once.
        space.retry_own_fault(page(2), false, false);
        assert_eq!(load(), [2, 0, 0]);
        faults::unbind();
    }

    #[test]
    fn a_kernel_access_a_userfaultfd_had_try_again_takes_one_major_fault() {
        #[derive(Default)]
        struct Counts([AtomicU64; 3], AtomicU64);
        impl faults::Sink for Counts {
            fn user(&self) -> &AtomicU64 {
                &self.0[0]
            }
            fn kernel(&self) -> &AtomicU64 {
                &self.0[1]
            }
            fn forced(&self) -> &AtomicU64 {
                &self.0[2]
            }
            fn major(&self) -> &AtomicU64 {
                &self.1
            }
        }
        /// Serves each fault as `how` says of its page: 0 copies, 1
        /// unregisters, 2 wakes once with nothing done, then copies, 3 wakes
        /// once with nothing done, then fails, as for a fatal signal.
        struct Serve {
            how: AtomicU64,
            woken: AtomicU64,
        }
        impl faults::Resolver for Serve {
            fn resolve(&self, space: &MemoryView, addr: u64, _: bool, _: bool) -> bool {
                let page = addr & !(PAGE_SIZE - 1);
                let how = self.how.load(Ordering::SeqCst);
                if (how == 2 || how == 3) && self.woken.fetch_add(1, Ordering::SeqCst) == 0 {
                    return true;
                }
                if how == 3 {
                    return false;
                }
                if how == 1 {
                    space
                        .userfault_unregister(page, page + PAGE_SIZE, 7)
                        .unwrap();
                } else {
                    let bytes = [7; PAGE_SIZE as usize];
                    space
                        .userfault_fill(page, page + PAGE_SIZE, page, Some(&bytes), false)
                        .unwrap();
                }
                true
            }
            fn grow(&self, _: &MemoryView, _: u64) -> bool {
                false
            }
        }
        let mut space = AddressSpace::new();
        let at = space
            .map(
                None,
                5 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        let page = |n: u64| GuestAddr(at.0 + n * PAGE_SIZE);
        space
            .view()
            .userfault_register(page(0).0, page(4).0, 7, Userfault::MISSING)
            .unwrap();
        let _ = (faults::take(), faults::take_forced());
        let counts = Arc::new(Counts::default());
        faults::bind(Arc::clone(&counts) as _);
        let serve = Arc::new(Serve {
            how: AtomicU64::new(0),
            woken: AtomicU64::new(0),
        });
        let was = faults::set_resolver(Some(Arc::clone(&serve) as _));
        let load = || {
            let [user, kernel, forced] = counts.0.each_ref().map(|n| n.load(Ordering::SeqCst));
            [user, kernel, forced, counts.1.load(Ordering::SeqCst)]
        };
        let kernel = faults::set_kernel(true);
        // A copy fills it: the retry finds it there, and the fault is one
        // major one, not a minor one too.
        space.write(page(0), &[1]).unwrap();
        assert_eq!(load(), [0, 0, 0, 1]);
        // Gone again and written again in the same work: another access,
        // which waits, and takes a major fault of its own.
        space.locked().discard(page(0), PAGE_SIZE).unwrap();
        space.write(page(0), &[1]).unwrap();
        assert_eq!(load(), [0, 0, 0, 2]);
        // The retry brings it in itself, once it is no longer registered.
        serve.how.store(1, Ordering::SeqCst);
        space.write(page(1), &[1]).unwrap();
        assert_eq!(load(), [0, 0, 0, 3]);
        // A wake with nothing done waits again: still one.
        serve.how.store(2, Ordering::SeqCst);
        let mut byte = [0];
        space.read(page(2), &mut byte).unwrap();
        assert_eq!((load(), byte), ([0, 0, 0, 4], [7]));
        // One whose retry waits again and fails takes none, as Linux's
        // `fault_signal_pending` returns before `mm_account_fault`.
        let other = space
            .map(
                None,
                3 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        let other = |n: u64| GuestAddr(other.0 + n * PAGE_SIZE);
        space
            .view()
            .userfault_register(other(0).0, other(3).0, 7, Userfault::MISSING)
            .unwrap();
        serve.how.store(3, Ordering::SeqCst);
        serve.woken.store(0, Ordering::SeqCst);
        assert!(space.read(other(0), &mut byte).is_err());
        assert_eq!(load(), [0, 0, 0, 4]);
        // A copy across two pages that each wait takes a major fault of
        // each, the first counted once the retry gets past it.
        serve.how.store(0, Ordering::SeqCst);
        let mut two = [0; 2];
        space.read(GuestAddr(other(2).0 - 1), &mut two).unwrap();
        assert_eq!((load(), two), ([0, 0, 0, 6], [7, 7]));
        // Through `get_user_pages`, the retry finds the page and counts
        // nothing (`__get_user_pages`).
        faults::through_gup(|| space.write(page(3), &[1])).unwrap();
        assert_eq!(load(), [0, 0, 0, 6]);
        // A later fault of another page is a minor one again.
        space.write(page(4), &[1]).unwrap();
        assert_eq!(load(), [0, 1, 0, 6]);
        faults::set_kernel(kernel);
        faults::set_resolver(was);
        faults::unbind();
    }

    #[test]
    fn a_kernel_access_that_fails_is_an_unfinished_fault() {
        #[derive(Default)]
        struct Counts([AtomicU64; 3], AtomicU64, std::sync::Mutex<Vec<faults::At>>);
        impl faults::Sink for Counts {
            fn user(&self) -> &AtomicU64 {
                &self.0[0]
            }
            fn kernel(&self) -> &AtomicU64 {
                &self.0[1]
            }
            fn forced(&self) -> &AtomicU64 {
                &self.0[2]
            }
            fn major(&self) -> &AtomicU64 {
                &self.1
            }
            fn unfinished(&self, at: faults::At) {
                self.2.lock().unwrap().push(at);
            }
        }
        let mut space = AddressSpace::new();
        let at = space
            .map(None, 2 * PAGE_SIZE, Prot::READ, MappingKind::Anonymous)
            .unwrap();
        space.read(at, &mut [0]).unwrap();
        let gone = GuestAddr(at.0 + PAGE_SIZE);
        space.unmap(gone, PAGE_SIZE).unwrap();
        let _ = (faults::take(), faults::take_forced());
        let counts = Arc::new(Counts::default());
        faults::bind(Arc::clone(&counts) as _);
        let taken = || std::mem::take(&mut *counts.2.lock().unwrap());
        let kernel = faults::set_kernel(true);
        // Not mapped, and not writable: each counts once, at its address.
        assert!(space.write(GuestAddr(gone.0 + 8), &[1]).is_err());
        assert!(space.write(at, &[1]).is_err());
        assert_eq!(
            taken(),
            [
                faults::At {
                    addr: gone.0 + 8,
                    present: false
                },
                faults::At {
                    addr: at.0,
                    present: true
                }
            ]
        );
        // Past user space, through `get_user_pages`, with faults disabled,
        // and in the thread's own code, nothing.
        assert!(
            space
                .read(GuestAddr((1 << 47) - PAGE_SIZE), &mut [0])
                .is_err()
        );
        assert!(faults::through_gup(|| space.write(gone, &[1])).is_err());
        assert!(faults::unresolved(|| space.read(gone, &mut [0])).is_err());
        // Nor a check of a range, which Linux makes with no access.
        assert!(space.check_write(gone, 1).is_err());
        assert!(space.check_read(gone, 1).is_err());
        assert!(space.check_write(at, 1).is_err());
        faults::set_kernel(false);
        assert!(space.read(gone, &mut [0]).is_err());
        faults::set_kernel(true);
        assert_eq!(taken(), []);
        // Faults are counted again once the disabled access is done.
        assert!(space.read(gone, &mut [0]).is_err());
        assert_eq!(taken().len(), 1);
        // No minor or major fault for any of them.
        let counted = counts.0.each_ref().map(|n| n.load(Ordering::SeqCst));
        assert_eq!((counted, counts.1.load(Ordering::SeqCst)), ([0, 0, 0], 0));
        faults::set_kernel(kernel);
        faults::unbind();
    }

    #[test]
    fn the_destination_of_a_read_and_a_write_takes_one_fault_a_write() {
        #[derive(Default)]
        struct Counts([AtomicU64; 3], AtomicU64);
        impl faults::Sink for Counts {
            fn user(&self) -> &AtomicU64 {
                &self.0[0]
            }
            fn kernel(&self) -> &AtomicU64 {
                &self.0[1]
            }
            fn forced(&self) -> &AtomicU64 {
                &self.0[2]
            }
            fn major(&self) -> &AtomicU64 {
                &self.1
            }
        }
        let mut space = AddressSpace::new();
        let counts = Arc::new(Counts::default());
        faults::bind(Arc::clone(&counts) as _);
        let user = || counts.0[0].load(Ordering::SeqCst);
        let at = space
            .map(
                None,
                8 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        let page = |n: u64, offset: u64| GuestAddr(at.0 + n * PAGE_SIZE + offset);
        // One fault, which leaves the page ready for the write: the store
        // after it takes none, and the next read goes through the TLB.
        assert_eq!(space.read_value_for_write(page(0, 8), 4), Ok(0));
        assert_eq!(user(), 1);
        space.write_value(page(0, 8), 4, 0x1234_5678).unwrap();
        assert_eq!(space.read_value_for_write(page(0, 8), 4), Ok(0x1234_5678));
        assert_eq!(space.jit_read_value_for_write(page(0, 9), 2), Ok(0x3456));
        assert_eq!(user(), 1);
        // A page read first is written with a fault of its own, as Linux's
        // zero page is replaced, and one over two pages takes one each.
        space.read(page(1, 0), &mut [0]).unwrap();
        assert_eq!(user(), 2);
        assert_eq!(space.read_value_for_write(page(1, 0), 8), Ok(0));
        assert_eq!(user(), 3);
        assert_eq!(space.read_value_for_write(page(2, 4092), 8), Ok(0));
        assert_eq!(user(), 5);
        // Its fault is a write's where nothing may be written, or read.
        space.protect(page(4, 0), PAGE_SIZE, Prot::READ).unwrap();
        let fault = space.read_value_for_write(page(4, 0), 1).unwrap_err();
        assert!(fault.write && fault.mapped, "{fault:?}");
        space.protect(page(4, 0), PAGE_SIZE, Prot::NONE).unwrap();
        let fault = space.read_value_for_write(page(4, 0), 1).unwrap_err();
        assert!(fault.write && fault.mapped, "{fault:?}");
        // An armed thread's is refused as a write, each time, with nothing
        // counted, until the kernel brings the page in.
        faults::arm(true);
        for _ in 0..2 {
            let fault = space.read_value_for_write(page(5, 0), 8).unwrap_err();
            assert!(fault.write && fault.mapped && !fault.present, "{fault:?}");
        }
        assert_eq!(user(), 5);
        assert!(space.touch(page(5, 0), true, false));
        assert_eq!(space.read_value_for_write(page(5, 0), 8), Ok(0));
        assert_eq!(user(), 6);
        faults::arm(false);
        // A locked instruction over two words does the same.
        space.protect(page(7, 0), PAGE_SIZE, Prot::READ).unwrap();
        let exchange = |at| {
            space.atomic(
                at,
                AtomicWidth::W128,
                AtomicOp::CompareExchange {
                    expected: 1,
                    replacement: 2,
                },
            )
        };
        assert!(!exchange(page(6, 16)).unwrap().exchanged);
        assert_eq!(user(), 7);
        assert!(exchange(page(7, 0)).unwrap_err().write);
        faults::unbind();
    }

    #[test]
    fn a_bound_thread_counts_its_faults_as_they_are_taken() {
        #[derive(Default)]
        struct Counts([AtomicU64; 3], AtomicU64);
        impl faults::Sink for Counts {
            fn user(&self) -> &AtomicU64 {
                &self.0[0]
            }
            fn kernel(&self) -> &AtomicU64 {
                &self.0[1]
            }
            fn forced(&self) -> &AtomicU64 {
                &self.0[2]
            }
            fn major(&self) -> &AtomicU64 {
                &self.1
            }
        }
        let load = |counts: &Counts| counts.0.each_ref().map(|n| n.load(Ordering::SeqCst));
        let mut space = AddressSpace::new();
        let anon = space
            .map(
                None,
                6 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        let _ = (faults::take(), faults::take_forced());
        // One taken before it is bound counts at the binding.
        space.write_u64(anon, 1).unwrap();
        let counts = Arc::new(Counts::default());
        faults::bind(Arc::clone(&counts) as _);
        assert_eq!(load(&counts), [1, 0, 0]);
        // Then each as it is taken, the kernel's apart.
        space.write_u64(GuestAddr(anon.0 + PAGE_SIZE), 1).unwrap();
        assert_eq!(load(&counts), [2, 0, 0]);
        let was = faults::set_kernel(true);
        space
            .write_u64(GuestAddr(anon.0 + 2 * PAGE_SIZE), 1)
            .unwrap();
        faults::set_kernel(was);
        assert_eq!(load(&counts), [2, 1, 0]);
        // Work done there as another thread counts to that one, and then
        // to this one again.
        let other = Arc::new(Counts::default());
        faults::counted_to(Arc::clone(&other) as _, || {
            space
                .write_u64(GuestAddr(anon.0 + 5 * PAGE_SIZE), 1)
                .unwrap();
        });
        assert_eq!((load(&counts), load(&other)), ([2, 1, 0], [1, 0, 0]));
        // The loader's fill counts one through `get_user_pages` for each
        // page it gives a frame, and none for one that has its own.
        space
            .write_initial(GuestAddr(anon.0 + 2 * PAGE_SIZE), &[1; 2 * PAGE_BYTES])
            .unwrap();
        assert_eq!(load(&counts), [2, 1, 1]);
        // Once unbound, its faults wait in the host thread again.
        faults::unbind();
        space
            .write_u64(GuestAddr(anon.0 + 4 * PAGE_SIZE), 1)
            .unwrap();
        assert_eq!(load(&counts), [2, 1, 1]);
        assert_eq!((faults::take(), faults::take_forced()), (1, 0));
    }

    #[test]
    fn faults_are_counted_where_linux_accounts_them() {
        let mut space = AddressSpace::new();
        let anon = space
            .map(
                None,
                2 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        let _ = faults::take();
        // A first write faults, and nothing after it on the page does.
        space.write_u64(anon, 1).unwrap();
        space.write_u64(anon, 2).unwrap();
        assert_eq!(space.read_u64(anon).unwrap(), 2);
        assert_eq!(faults::take(), 1);
        // A first read maps the zero page, and a write after it faults again.
        let next = GuestAddr(anon.0 + PAGE_SIZE);
        assert_eq!(space.read_u64(next).unwrap(), 0);
        assert_eq!(space.read_u64(next).unwrap(), 0);
        assert_eq!(faults::take(), 1);
        space.write_u64(next, 3).unwrap();
        assert_eq!(faults::take(), 1);
        // After a fork, the first write of each space to a page it shares
        // faults, the last one's too, which keeps the frame.
        let child = space.fork().unwrap();
        child.write_u64(anon, 4).unwrap();
        space.write_u64(anon, 5).unwrap();
        space.write_u64(anon, 6).unwrap();
        assert_eq!(faults::take(), 2);
        // After `clear_refs` 4, the first write to each page faults, as its
        // entry is write-protected, and a second one does not.
        assert!(space.view().clear_soft_dirty());
        space.write_u64(anon, 7).unwrap();
        space.write_u64(next, 8).unwrap();
        space.write_u64(anon, 9).unwrap();
        space.write_u64(next, 10).unwrap();
        assert_eq!(faults::take(), 2);
        // A core dump's reads count none.
        let fresh = space
            .map(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        let mut word = [0; 8];
        space.read_for_dump(fresh, &mut word).unwrap();
        assert_eq!(faults::take(), 0);
    }

    #[test]
    fn break_grows_shrinks_and_never_goes_below_initial() {
        let mut space = AddressSpace::new();
        space.set_initial_break(GuestAddr(0x60123));
        assert_eq!(space.initial_break(), GuestAddr(0x61000));
        assert_eq!(space.set_break(GuestAddr(0x1000)), GuestAddr(0x61000));
        assert_eq!(space.set_break(GuestAddr(0x63010)), GuestAddr(0x63010));
        space.write_u64(GuestAddr(0x63000), 7).unwrap();
        assert_eq!(space.set_break(GuestAddr(0x62000)), GuestAddr(0x62000));
        assert!(space.read_u64(GuestAddr(0x63000)).is_err());
        // Growing into another mapping leaves the break unchanged.
        space
            .map(
                Some(GuestAddr(0x70000)),
                PAGE_SIZE,
                Prot::READ,
                MappingKind::Anonymous,
            )
            .unwrap();
        assert_eq!(space.set_break(GuestAddr(0x80000)), GuestAddr(0x62000));
        assert_eq!(space.current_break(), GuestAddr(0x62000));
    }

    #[test]
    fn discard_zeroes_private_pages_and_keeps_shared_and_elf_ones() {
        let space = space_with(0x10000, 2 * PAGE_SIZE, Prot::READ);
        space.write_initial(GuestAddr(0x10008), &[7]).unwrap();
        space.write_initial(GuestAddr(0x11008), &[8]).unwrap();
        space.discard_shared(GuestAddr(0x10000), PAGE_SIZE).unwrap();
        assert_eq!(space.read_u64(GuestAddr(0x10008)).unwrap(), 0);
        assert_eq!(space.read_u64(GuestAddr(0x11008)).unwrap(), 8);
        // The mapping and its protection stay.
        assert!(space.write_u64(GuestAddr(0x10008), 1).is_err());

        let shared = space
            .map_shared(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        space.mark_shared(shared, PAGE_SIZE).unwrap();
        space.write_u64(shared, 9).unwrap();
        let elf = space
            .map_shared(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::ElfSegment)
            .unwrap();
        space.write_u64(elf, 10).unwrap();
        space.discard_shared(shared, PAGE_SIZE).unwrap();
        space.discard_shared(elf, PAGE_SIZE).unwrap();
        assert_eq!(space.read_u64(shared).unwrap(), 9);
        assert_eq!(space.read_u64(elf).unwrap(), 10);
    }

    /// A file of `len` bytes, each its offset modulo 251.
    struct Pattern(u64);
    impl PageSource for Pattern {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
            let n = usize::try_from(self.0.saturating_sub(offset))
                .map_or(buf.len(), |n| n.min(buf.len()));
            for (i, b) in buf[..n].iter_mut().enumerate() {
                *b = ((offset + i as u64) % 251) as u8;
            }
            Ok(n)
        }
    }

    #[test]
    fn a_segments_pages_are_its_files_until_each_is_written() {
        let source: Arc<dyn PageSource> = Arc::new(Pattern(4 * PAGE_SIZE));
        let mut space = AddressSpace::new();
        let base = GuestAddr(0x4000_0000);
        space
            .map(
                Some(base),
                4 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::ElfSegment,
            )
            .unwrap();
        space
            .back_with_file(base, 4 * PAGE_SIZE, source, 0)
            .unwrap();
        let mut byte = [0u8; 1];
        space
            .read(GuestAddr(base.0 + PAGE_SIZE + 7), &mut byte)
            .unwrap();
        assert_eq!(byte[0], ((PAGE_SIZE + 7) % 251) as u8);
        let state = |space: &AddressSpace| {
            let view = space.view();
            let usage = view.usage(base.0, base.0 + 4 * PAGE_SIZE).unwrap();
            let files: Vec<bool> = view
                .pagemap(base.0, 4)
                .unwrap()
                .iter()
                .map(|&entry| entry & pagemap::FILE != 0)
                .collect();
            (usage.resident, usage.anonymous, files)
        };
        // Read from the file as it is touched, with the pages around it:
        // all the file's, none anonymous.
        assert_eq!(state(&space), (4, 0, vec![true; 4]));
        // A write makes that page alone anonymous, with what it held.
        space
            .write(GuestAddr(base.0 + 2 * PAGE_SIZE), b"x")
            .unwrap();
        assert_eq!(state(&space), (4, 1, vec![true, true, false, true]));
        space
            .read(GuestAddr(base.0 + 2 * PAGE_SIZE + 1), &mut byte)
            .unwrap();
        assert_eq!(byte[0], ((2 * PAGE_SIZE + 1) % 251) as u8);
        // A forked child sees the same; a write there makes its own copy.
        let child = space.fork().unwrap();
        assert_eq!(state(&child), (4, 1, vec![true, true, false, true]));
        child.write(GuestAddr(base.0), b"y").unwrap();
        assert_eq!(state(&child), (4, 2, vec![false, true, false, true]));
        assert_eq!(state(&space), (4, 1, vec![true, true, false, true]));
        space.read(base, &mut byte).unwrap();
        assert_eq!(byte[0], 0);
    }

    /// Memory as a perf event's ring buffer is: zero-filled, `VM_PFNMAP` and
    /// `VM_IO`, never split, and its pages after the first read-only.
    struct Ring;
    impl PageSource for Ring {
        fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
            buf.fill(0);
            Ok(buf.len())
        }
        fn fixed(&self) -> bool {
            true
        }
        fn vma_flags(&self, flags: u64) -> u64 {
            flags | vm::PFNMAP | vm::IO | vm::DONTEXPAND
        }
        fn splits(&self) -> bool {
            false
        }
        fn writable(&self, offset: u64) -> bool {
            offset == 0
        }
    }

    /// A private special mapping, as the vDSO is one.
    struct Special;
    impl PageSource for Special {
        fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
            buf.fill(7);
            Ok(buf.len())
        }
        fn size(&self) -> Option<u64> {
            Some(2 * PAGE_SIZE)
        }
        fn name(&self) -> Option<Vec<u8>> {
            Some(b"[special]".to_vec())
        }
        fn fixed(&self) -> bool {
            true
        }
        fn splits(&self) -> bool {
            false
        }
    }

    #[test]
    fn a_private_special_mapping_is_not_split_either() {
        let mut space = AddressSpace::new();
        let len = 2 * PAGE_SIZE;
        let at = GuestAddr(0x10_0000);
        let other = GuestAddr(at.0 + len);
        for start in [at, other] {
            space
                .map(Some(start), len, Prot::READ_EXEC, MappingKind::ElfSegment)
                .unwrap();
            space
                .back_with_file(start, len, Arc::new(Special), 0)
                .unwrap();
        }
        let mid = GuestAddr(at.0 + PAGE_SIZE);
        let whole = |space: &AddressSpace| {
            let vma = space.view().vma_from(at.0).unwrap();
            (vma.start, vma.end) == (at.0, other.0)
        };
        assert_eq!(space.unmap_shared(at, PAGE_SIZE), Err(Errno::EINVAL));
        assert_eq!(space.unmap_shared(mid, len), Err(Errno::EINVAL));
        assert_eq!(
            space.protect_shared(mid, PAGE_SIZE, Prot::READ),
            Err(Errno::EINVAL)
        );
        assert_eq!(space.seal_shared(at, PAGE_SIZE), Err(Errno::EINVAL));
        assert_eq!(
            space.advise_flags(at, mid.0, FlagAdvice::DontDump),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            space.set_anon_name(at, mid.0, Some(b"name")),
            Err(Errno::EINVAL)
        );
        assert_eq!(space.protect_shared(at, PAGE_SIZE, Prot::READ_EXEC), Ok(()));
        assert!(whole(&space));
        // It has no file, so it takes a name and shows its own.
        assert_eq!(space.set_anon_name(at, other.0, Some(b"name")), Ok(()));
        assert!(whole(&space));
        let vma = space.view().vma_from(at.0).unwrap();
        assert_eq!(vma.file.unwrap().name.as_deref(), Some(&b"[special]"[..]));
        // The whole of two goes.
        space.unmap_shared(at, 2 * len).unwrap();
        assert!(space.view().vma_from(at.0).is_none());
    }

    /// What a change of `[at, end)` gives: `madvise`, an anonymous name,
    /// `mseal` and `mprotect`, each refused.
    fn refused_changes(space: &mut AddressSpace, at: u64, end: u64) -> [Result<(), Errno>; 4] {
        let start = GuestAddr(at);
        [
            space.advise_flags(start, end, FlagAdvice::DontDump),
            space.set_anon_name(start, end, Some(b"name")),
            space.seal_shared(start, end - at),
            space.protect(start, end - at, Prot::READ),
        ]
    }

    #[test]
    fn max_map_count_is_asked_before_each_split_of_memory_that_may_not_be_split() {
        let max = Arc::new(AtomicI32::new(DEFAULT_MAX_MAP_COUNT));
        let mut space = AddressSpace::new().with_max_map_count(Arc::clone(&max));
        let set = |n: i32| max.store(n, Ordering::SeqCst);
        let page = |n: u64| 0x10_0000 + n * PAGE_SIZE;
        space
            .map(
                Some(GuestAddr(page(4))),
                3 * PAGE_SIZE,
                Prot::READ_EXEC,
                MappingKind::ElfSegment,
            )
            .unwrap();
        space
            .back_with_file(GuestAddr(page(4)), 3 * PAGE_SIZE, Arc::new(Special), 0)
            .unwrap();
        assert_eq!(space.map_count(), 1);
        // A change of its middle page splits it twice. With room for both
        // splits, and for the first alone, the first one asks whether the
        // memory may be split: `EINVAL`.
        for room in [3, 2] {
            set(room);
            assert_eq!(
                refused_changes(&mut space, page(5), page(6)),
                [Err(Errno::EINVAL); 4],
                "{room}"
            );
        }
        // At the limit, the room for the first one is asked for before.
        set(1);
        assert_eq!(
            refused_changes(&mut space, page(5), page(6)),
            [
                Err(Errno::EAGAIN),
                Err(Errno::EAGAIN),
                Err(Errno::ENOMEM),
                Err(Errno::ENOMEM)
            ]
        );
        assert_eq!(space.map_count(), 1);
        // A protection that splits the VMA before it takes the last room:
        // that one has it, and the next is refused for room.
        set(3);
        space
            .map(
                Some(GuestAddr(page(2))),
                2 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        assert_eq!(
            space.protect(GuestAddr(page(3)), 2 * PAGE_SIZE, Prot::READ),
            Err(Errno::ENOMEM)
        );
        assert_eq!(space.map_count(), 3);
        // With room left after it, the memory may not be split.
        set(4);
        assert_eq!(
            space.protect(GuestAddr(page(3)), 2 * PAGE_SIZE, Prot::READ),
            Err(Errno::EINVAL)
        );
        assert_eq!(space.map_count(), 3);
    }

    #[test]
    fn memory_that_may_not_be_split_changes_whole_or_not_at_all() {
        let space = AddressSpace::new();
        let pages = SharedPages::new().with_source(Arc::new(Ring));
        let len = 4 * PAGE_SIZE;
        let at = space
            .map_shared(None, len, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        space
            .share_pages(at, len, &pages, 0, SharedWrites::Allowed)
            .unwrap();
        let mid = GuestAddr(at.0 + PAGE_SIZE);
        let end = at.0 + len;
        // A part that would not change takes the call first, which leaves
        // the VMA whole for those after.
        assert_eq!(
            space.protect_shared(at, PAGE_SIZE, Prot::READ_WRITE),
            Ok(())
        );
        // The first page takes a write; another's is a bus error, and it
        // reads as it was, though a read remembered it first.
        space.write(at, b"x").unwrap();
        let mut first = [0];
        space.read(mid, &mut first).unwrap();
        let fault = space.write(mid, b"x").unwrap_err();
        assert!(fault.bus && fault.write);
        let mut b = [1];
        space.read(mid, &mut b).unwrap();
        assert_eq!(b, [0]);
        // A change of a part is EINVAL, and leaves the VMA whole.
        assert_eq!(space.unmap_shared(mid, PAGE_SIZE), Err(Errno::EINVAL));
        assert_eq!(
            space.protect_shared(at, PAGE_SIZE, Prot::READ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            space.advise_flags(mid, end, FlagAdvice::DontDump),
            Err(Errno::EINVAL)
        );
        assert_eq!(space.seal_shared(mid, PAGE_SIZE), Err(Errno::EINVAL));
        let stay = Remap {
            may_move: false,
            fixed: false,
            keep_old: false,
            new_addr: GuestAddr(0),
            low: false,
            overcommit: Overcommit::Always,
        };
        assert_eq!(
            space.remap_shared(at, len, 2 * PAGE_SIZE, stay),
            Err(Errno::EINVAL)
        );
        let away = Remap {
            may_move: true,
            fixed: true,
            keep_old: false,
            new_addr: GuestAddr(end + 16 * PAGE_SIZE),
            low: false,
            overcommit: Overcommit::Always,
        };
        assert_eq!(
            space.remap_shared(mid, PAGE_SIZE, PAGE_SIZE, away),
            Err(Errno::EINVAL)
        );
        let vma = space.view().vma_from(at.0).unwrap();
        assert_eq!((vma.start, vma.end), (at.0, end));
        // A part that would not change splits nothing.
        assert_eq!(
            space.protect_shared(at, PAGE_SIZE, Prot::READ_WRITE),
            Ok(())
        );
        space.advise_flags(at, end, FlagAdvice::DontDump).unwrap();
        assert_eq!(space.advise_flags(mid, end, FlagAdvice::DontDump), Ok(()));
        // Memory core mm does not back is not copied into a child nor
        // dumped again, and its pages are not dropped.
        for advice in [FlagAdvice::DoFork, FlagAdvice::DoDump] {
            assert_eq!(space.advise_flags(at, end, advice), Err(Errno::EINVAL));
        }
        assert!(space.first_undiscardable(at, end, false).is_some());
        // The whole takes any of them.
        space.protect_shared(at, len, Prot::READ).unwrap();
        space.unmap_shared(at, len).unwrap();
        assert!(
            space
                .view()
                .vma_from(at.0)
                .is_none_or(|vma| vma.start >= end)
        );
    }

    /// A file whose size can change, each byte its offset modulo 251.
    struct Resizable(Arc<AtomicU64>);
    impl PageSource for Resizable {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
            Pattern(self.0.load(Ordering::SeqCst)).read_at(offset, buf)
        }
        fn size(&self) -> Option<u64> {
            Some(self.0.load(Ordering::SeqCst))
        }
    }
    fn pattern(offset: u64) -> u8 {
        (offset % 251) as u8
    }

    #[test]
    fn a_read_for_a_dump_or_a_tracer_maps_the_pages_around_it_too() {
        let source: Arc<dyn PageSource> =
            Arc::new(Resizable(Arc::new(AtomicU64::new(32 * PAGE_SIZE))));
        let mut space = AddressSpace::new();
        let base = GuestAddr(0x4000_0000);
        let file = space
            .map(Some(base), 32 * PAGE_SIZE, Prot::NONE, MappingKind::File)
            .unwrap();
        space
            .back_with_file(file, 32 * PAGE_SIZE, Arc::clone(&source), 0)
            .unwrap();
        let _ = faults::take();
        let _ = faults::take_forced();
        // Whatever the protection, as `FOLL_FORCE` reads, and counting the
        // fault apart, with no `perf` event.
        let mut byte = [0u8];
        space
            .read_for_dump(GuestAddr(base.0 + 20 * PAGE_SIZE + 3), &mut byte)
            .unwrap();
        assert_eq!(byte[0], pattern(20 * PAGE_SIZE + 3));
        assert_eq!((faults::take(), faults::take_forced()), (0, 1));
        assert_eq!(space.resident_pages().1, 16);
        let forced = space.view().read_forced(base.0 + 2 * PAGE_SIZE, &mut byte);
        assert_eq!(forced, Some(1));
        assert_eq!(space.resident_pages().1, 32);
        assert_eq!((faults::take(), faults::take_forced()), (0, 1));
        // A page that has its entry, as fault-around gave it, takes none.
        let again = space.view().read_forced(base.0 + 3 * PAGE_SIZE, &mut byte);
        assert_eq!(again, Some(1));
        assert_eq!((faults::take(), faults::take_forced()), (0, 0));
    }

    #[test]
    fn a_core_dump_leaves_untouched_anonymous_memory_a_hole_with_no_fault() {
        let mut space = AddressSpace::new();
        let base = GuestAddr(0x4000_0000);
        space
            .map(
                Some(base),
                2 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        space.write(base, &[5]).unwrap();
        let _ = faults::take();
        let _ = faults::take_forced();
        let mut byte = [9u8];
        space
            .read_for_core(GuestAddr(base.0 + PAGE_SIZE), &mut byte)
            .unwrap();
        assert_eq!(byte[0], 0);
        assert_eq!((faults::take(), faults::take_forced()), (0, 0));
        assert_eq!(space.resident_pages().1, 1);
        // A page it holds reads as it is.
        space.read_for_core(base, &mut byte).unwrap();
        assert_eq!(byte[0], 5);
        // `ptrace`'s read faults the hole in, as `access_remote_vm` has no
        // `FOLL_DUMP`.
        assert_eq!(
            space.view().read_forced(base.0 + PAGE_SIZE, &mut byte),
            Some(1)
        );
        assert_eq!((faults::take(), faults::take_forced()), (0, 1));
    }

    #[test]
    fn a_forced_write_counts_a_fault_apart_when_the_page_needs_a_frame() {
        let mut space = AddressSpace::new();
        let base = GuestAddr(0x4000_0000);
        space
            .map(
                Some(base),
                2 * PAGE_SIZE,
                Prot::READ,
                MappingKind::Anonymous,
            )
            .unwrap();
        let _ = faults::take();
        let _ = faults::take_forced();
        assert_eq!(space.view().write_forced(base.0, &[7]), Some(1));
        assert_eq!((faults::take(), faults::take_forced()), (0, 1));
        // Its frame is its own now.
        assert_eq!(space.view().write_forced(base.0 + 1, &[8]), Some(1));
        assert_eq!((faults::take(), faults::take_forced()), (0, 0));
    }

    #[test]
    fn pinned_pages_count_their_faults_apart_with_their_protection_checked() {
        let mut space = AddressSpace::new();
        let base = GuestAddr(0x4000_0000);
        space
            .map(
                Some(base),
                3 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        let _ = faults::take();
        let _ = faults::take_forced();
        let view = space.view();
        // `process_vm_readv`'s read of an untouched page, and
        // `process_vm_writev`'s write of another: through
        // `get_user_pages`, with no `perf` event.
        let mut byte = [9u8];
        assert_eq!(view.read_pages(base.0, &mut byte), Some(1));
        assert_eq!(byte, [0]);
        assert_eq!((faults::take(), faults::take_forced()), (0, 1));
        assert_eq!(view.write_pages(base.0 + PAGE_SIZE, &[7]), Some(1));
        assert_eq!((faults::take(), faults::take_forced()), (0, 1));
        // The zero page read in still takes a write fault for a frame.
        assert_eq!(view.write_pages(base.0, &[7]), Some(1));
        assert_eq!((faults::take(), faults::take_forced()), (0, 1));
        // An access outside the scope is the thread's own again.
        space
            .write_u64(GuestAddr(base.0 + 2 * PAGE_SIZE), 1)
            .unwrap();
        assert_eq!((faults::take(), faults::take_forced()), (1, 0));
        // And the scope checks protection as a plain access does (no
        // `FOLL_FORCE`): a read-only page is not written.
        space
            .protect(GuestAddr(base.0 + 2 * PAGE_SIZE), PAGE_SIZE, Prot::READ)
            .unwrap();
        assert_eq!(view.write_pages(base.0 + 2 * PAGE_SIZE, &[1]), Some(0));
        assert!(
            faults::through_gup(|| space.write(GuestAddr(base.0 + 2 * PAGE_SIZE), &[1])).is_err()
        );
        assert_eq!((faults::take(), faults::take_forced()), (0, 0));
    }

    #[test]
    fn a_read_fault_maps_the_pages_around_it_that_the_file_holds() {
        let size = Arc::new(AtomicU64::new(20 * PAGE_SIZE + 100));
        let source: Arc<dyn PageSource> = Arc::new(Resizable(Arc::clone(&size)));
        let mut space = AddressSpace::new();
        // A page table's first page, 40 pages, of a file of 21 pages.
        let base = GuestAddr(0x4000_0000);
        let file = space
            .map(Some(base), 40 * PAGE_SIZE, Prot::READ, MappingKind::File)
            .unwrap();
        space
            .back_with_file(file, 40 * PAGE_SIZE, Arc::clone(&source), 0)
            .unwrap();
        let resident = |space: &AddressSpace| space.resident_pages().1;
        let read = |space: &AddressSpace, page: u64| byte(space, base.0 + page * PAGE_SIZE + 1);
        // The aligned block of 16 pages around the fault.
        assert_eq!(read(&space, 5), pattern(5 * PAGE_SIZE + 1));
        assert_eq!(resident(&space), 16);
        assert_eq!(read(&space, 15), pattern(15 * PAGE_SIZE + 1));
        assert_eq!(resident(&space), 16);
        // The next block up to the end of the file: pages 16 to 20.
        assert_eq!(read(&space, 17), pattern(17 * PAGE_SIZE + 1));
        assert_eq!(resident(&space), 21);
        // A VMA that starts inside a block takes 16 pages from its start;
        // private memory takes none.
        let later = space
            .map(
                Some(GuestAddr(0x4020_0000 + 3 * PAGE_SIZE)),
                20 * PAGE_SIZE,
                Prot::READ,
                MappingKind::File,
            )
            .unwrap();
        space
            .back_with_file(later, 20 * PAGE_SIZE, Arc::clone(&source), 0)
            .unwrap();
        let anonymous = space
            .map(
                Some(GuestAddr(0x4040_0000)),
                16 * PAGE_SIZE,
                Prot::READ,
                MappingKind::Anonymous,
            )
            .unwrap();
        byte(&space, later.0 + PAGE_SIZE);
        assert_eq!(resident(&space), 21 + 16);
        byte(&space, anonymous.0);
        assert_eq!(resident(&space), 21 + 16);
        // Each page around holds its own part of the file.
        assert_eq!(
            byte(&space, later.0 + 15 * PAGE_SIZE + 9),
            pattern(15 * PAGE_SIZE + 9)
        );
        assert_eq!(resident(&space), 21 + 16);
    }

    #[test]
    fn a_discard_leaves_a_segments_pages_to_be_read_from_its_file_at_an_access() {
        let source: Arc<dyn PageSource> = Arc::new(Pattern(20 * PAGE_SIZE));
        let mut space = AddressSpace::new();
        // A loaded program's segment of 20 pages, made whole at load before
        // its file is recorded.
        let base = GuestAddr(0x4000_0000);
        let segment = space
            .map(
                Some(base),
                20 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::ElfSegment,
            )
            .unwrap();
        let image: Vec<u8> = (0..20 * PAGE_SIZE).map(pattern).collect();
        space.write_initial(segment, &image).unwrap();
        space
            .back_with_file(segment, 20 * PAGE_SIZE, Arc::clone(&source), 0)
            .unwrap();
        space
            .write(GuestAddr(base.0 + 3 * PAGE_SIZE + 1), b"x")
            .unwrap();
        let resident = |space: &AddressSpace| space.resident_pages().1;
        assert_eq!(resident(&space), 20);
        space.discard_shared(segment, 20 * PAGE_SIZE).unwrap();
        // No entry is left until an access, as Linux's zap leaves none.
        assert_eq!(resident(&space), 0);
        let view = space.view();
        assert!(
            view.pagemap(base.0, 20)
                .unwrap()
                .iter()
                .all(|&entry| entry & pagemap::PRESENT == 0)
        );
        // A read fault reads the file again, the write gone, and maps the
        // aligned block of 16 pages around it.
        assert_eq!(
            byte(&space, base.0 + 3 * PAGE_SIZE + 1),
            pattern(3 * PAGE_SIZE + 1)
        );
        assert_eq!(resident(&space), 16);
        assert_eq!(
            byte(&space, base.0 + 15 * PAGE_SIZE),
            pattern(15 * PAGE_SIZE)
        );
        // A write fault reads the file into its page alone.
        space
            .write(GuestAddr(base.0 + 17 * PAGE_SIZE), b"y")
            .unwrap();
        assert_eq!(resident(&space), 17);
        assert_eq!(
            byte(&space, base.0 + 17 * PAGE_SIZE + 1),
            pattern(17 * PAGE_SIZE + 1)
        );
    }

    #[test]
    fn a_private_file_mapping_shows_the_page_cache_until_it_writes() {
        let file: Arc<dyn PageSource> = Arc::new(Pattern(2 * PAGE_SIZE));
        let pages = SharedPages::new().with_source(Arc::clone(&file));
        let parent = AddressSpace::new();
        let at = parent
            .map_shared(
                None,
                2 * PAGE_SIZE,
                Prot::READ_WRITE.union(Prot::EXEC),
                MappingKind::File,
            )
            .unwrap();
        parent
            .back_with_cache(at, 2 * PAGE_SIZE, &pages, 0)
            .unwrap();
        assert_eq!(byte(&parent, at.0 + 3), 3);
        let child = parent.fork().unwrap();
        // The cache's changes show in both, and change the code.
        let code = parent.code_generation();
        pages.store(3, b"c");
        assert_ne!(parent.code_generation(), code);
        assert_eq!(byte(&parent, at.0 + 3), b'c');
        assert_eq!(byte(&child, at.0 + 3), b'c');
        // A write copies the page for the space that made it alone.
        child.write(GuestAddr(at.0 + 4), b"w").unwrap();
        pages.store(3, b"d");
        assert_eq!(byte(&child, at.0 + 3), b'c');
        assert_eq!(byte(&child, at.0 + 4), b'w');
        assert_eq!(byte(&parent, at.0 + 3), b'd');
        assert_eq!(byte(&parent, at.0 + 4), 4);
        assert_eq!(byte(&child, at.0 + PAGE_SIZE), pattern(PAGE_SIZE));
        let mut written = Vec::new();
        pages
            .write_back(|key, _| {
                written.push(key);
                Ok(())
            })
            .unwrap();
        assert!(written.is_empty(), "the cache stays clean");
    }

    /// How many of the `count` pages from `at` are referenced.
    fn referenced(space: &AddressSpace, at: GuestAddr, count: u64) -> u64 {
        space
            .view()
            .usage(at.0, at.0 + count * PAGE_SIZE)
            .unwrap()
            .referenced
    }

    #[test]
    fn a_page_is_referenced_until_clear_refs_and_again_at_its_next_access() {
        let mut space = AddressSpace::new();
        let at = space
            .map(
                None,
                8 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        let page = |n: u64| GuestAddr(at.0 + n * PAGE_SIZE);
        for n in 0..8 {
            // Twice: the second goes through this thread's TLB.
            space.write_u64(page(n), n).unwrap();
            space.write_u64(page(n), n).unwrap();
        }
        assert_eq!(referenced(&space, at, 8), 8);
        assert!(space.view().clear_referenced(Referenced::All));
        assert_eq!(referenced(&space, at, 8), 0);
        let _ = faults::take();
        // Each kind of access marks its page, once.
        space.read_u64(page(0)).unwrap();
        assert_eq!(referenced(&space, at, 1), 1);
        space.write_u64(page(1), 1).unwrap();
        space
            .atomic(page(2), AtomicWidth::W64, AtomicOp::Add(1))
            .unwrap();
        space.read_u64(GuestAddr(page(4).0 - 4)).unwrap();
        space.write_u64(GuestAddr(page(6).0 - 4), 5).unwrap();
        assert_eq!(referenced(&space, at, 8), 7);
        assert_eq!(referenced(&space, page(7), 1), 0);
        // Setting the bit is no fault.
        assert_eq!(faults::take(), 0);
        // Compiled code's slots are emptied too.
        space.jit_read_value(page(7), 8).unwrap();
        assert_eq!(referenced(&space, at, 8), 8);
        assert!(space.view().clear_referenced(Referenced::All));
        assert!(!space.jit_slot(page(7).0).0);
        // What is written stays.
        assert_eq!(space.read_u64(page(7)), Ok(7));
        // The kernel's accesses through `get_user_pages` count (`FOLL_TOUCH`).
        assert_eq!(space.view().read_pages(page(0).0, &mut [0; 8]), Some(8));
        assert_eq!(referenced(&space, at, 8), 2);
    }

    #[test]
    fn clear_refs_takes_the_pages_with_a_file_or_those_without() {
        let mut space = AddressSpace::new();
        let anonymous = space
            .map(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        let shared = space
            .map(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        space.mark_shared(shared, PAGE_SIZE).unwrap();
        let touch = || {
            space.write_u64(anonymous, 1).unwrap();
            space.write_u64(shared, 1).unwrap();
        };
        let both = || {
            (
                referenced(&space, anonymous, 1),
                referenced(&space, shared, 1),
            )
        };
        touch();
        assert!(space.view().clear_referenced(Referenced::Anonymous));
        assert_eq!(both(), (0, 1));
        touch();
        assert!(space.view().clear_referenced(Referenced::File));
        assert_eq!(both(), (1, 0));
    }

    #[test]
    fn a_forked_child_has_referenced_no_page_yet() {
        let mut space = AddressSpace::new();
        let at = space
            .map(
                None,
                2 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        space.write_u64(at, 1).unwrap();
        space.write_u64(GuestAddr(at.0 + PAGE_SIZE), 1).unwrap();
        let child = space.fork().unwrap();
        assert_eq!(referenced(&space, at, 2), 2);
        assert_eq!(referenced(&child, at, 2), 0);
        child.read_u64(at).unwrap();
        child.write_u64(GuestAddr(at.0 + PAGE_SIZE), 2).unwrap();
        assert_eq!(referenced(&child, at, 2), 2);
    }

    #[test]
    fn a_fetch_after_clear_refs_marks_its_page_whatever_is_decoded() {
        let mut space = AddressSpace::new();
        let at = space
            .map(
                None,
                PAGE_SIZE,
                Prot::from_bits(7).unwrap(),
                MappingKind::Anonymous,
            )
            .unwrap();
        space.write_u64(at, 1).unwrap();
        assert_eq!(space.fetch_partial(at, &mut [0; 8]), Ok(8));
        assert_eq!(space.fetch_partial(at, &mut [0; 8]), Ok(8));
        let generation = space.code_generation();
        assert!(space.view().clear_referenced(Referenced::All));
        assert_ne!(space.code_generation(), generation);
        assert_eq!(referenced(&space, at, 1), 0);
        assert_eq!(space.fetch_partial(at, &mut [0; 8]), Ok(8));
        assert_eq!(referenced(&space, at, 1), 1);
    }

    #[test]
    fn a_page_is_exclusive_while_one_entry_maps_it() {
        let exclusive = |space: &AddressSpace, at: u64| {
            space.view().pagemap(at, 1).unwrap()[0] & pagemap::EXCLUSIVE != 0
        };
        let space = AddressSpace::new();
        let at = space
            .map_shared(
                None,
                2 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        space.write(at, b"x").unwrap();
        assert!(exclusive(&space, at.0));
        // fork maps it twice until either space writes its own copy.
        let child = space.fork().unwrap();
        assert!(!exclusive(&space, at.0));
        assert!(!exclusive(&child, at.0));
        child.write(at, b"y").unwrap();
        assert!(exclusive(&space, at.0));
        assert!(exclusive(&child, at.0));
        // A space that goes unmaps its pages.
        let other = space.fork().unwrap();
        assert!(!exclusive(&space, at.0));
        drop(other);
        assert!(exclusive(&space, at.0));
        // So does munmap.
        let mut other = space.fork().unwrap();
        other.unmap(at, PAGE_SIZE).unwrap();
        assert!(exclusive(&space, at.0));
    }

    #[test]
    fn the_peak_of_resident_pages_stays_until_clear_refs_resets_it() {
        let mut space = AddressSpace::new();
        let at = space
            .map(
                None,
                8 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        // A page only read is the zero page, which is not resident.
        let mut byte = [0];
        space.read(at, &mut byte).unwrap();
        assert_eq!(space.resident_pages(), (0, 0));
        for page in 0..8 {
            space
                .write(GuestAddr(at.0 + page * PAGE_SIZE), b"x")
                .unwrap();
        }
        assert_eq!(space.resident_pages(), (8, 8));
        space
            .unmap(GuestAddr(at.0 + 4 * PAGE_SIZE), 4 * PAGE_SIZE)
            .unwrap();
        assert_eq!(space.resident_pages(), (8, 4));
        // clear_refs 5 makes the peak what is resident now.
        assert!(space.view().reset_peak_resident());
        assert_eq!(space.resident_pages(), (4, 4));
        space.discard_shared(at, 2 * PAGE_SIZE).unwrap();
        assert_eq!(space.resident_pages(), (4, 2));
        // A child's peak is what it holds at the fork (`dup_mm`).
        let child = space.fork().unwrap();
        assert_eq!(child.resident_pages(), (2, 2));
        // The view agrees, and has nothing once the space is gone.
        let view = space.view();
        assert_eq!(view.resident_pages(), Some((4, 2)));
        drop(space);
        assert_eq!(view.resident_pages(), None);
        assert!(!view.reset_peak_resident());
    }

    #[test]
    fn the_peak_of_the_size_is_noted_where_linux_notes_hiwater_vm() {
        let page = |n: u64| n * PAGE_SIZE;
        let anon = MappingKind::Anonymous;
        let mut space = AddressSpace::new();
        let at = space.map(None, page(8), Prot::READ_WRITE, anon).unwrap();
        assert_eq!(space.size_pages(), (8, 8));
        // An unmap notes the size before it as the peak.
        space.unmap(GuestAddr(at.0 + page(4)), page(4)).unwrap();
        assert_eq!(space.size_pages(), (8, 4));
        // One of nothing mapped notes nothing.
        space.unmap(GuestAddr(at.0 + page(4)), page(4)).unwrap();
        let big = space.map(None, page(16), Prot::READ_WRITE, anon).unwrap();
        assert_eq!(space.size_pages(), (20, 20));
        // A fixed mapping notes the peak as an unmap does, before its own
        // pages count (`__mmap_complete`).
        space
            .map_backed(
                Placement::Replacing(big),
                page(2),
                Prot::READ_WRITE,
                anon,
                Backing::None,
            )
            .unwrap();
        assert_eq!(space.size_pages(), (20, 20));
        // A move by mremap leaves the peak as it was (`move_vma`).
        space.map(None, page(8), Prot::READ_WRITE, anon).unwrap();
        let how = Remap {
            may_move: true,
            fixed: false,
            keep_old: false,
            new_addr: GuestAddr(0),
            low: false,
            overcommit: Overcommit::Always,
        };
        let to = space
            .remap_shared(GuestAddr(big.0 + page(2)), page(2), page(3), how)
            .unwrap();
        assert_ne!(to, GuestAddr(big.0 + page(2)));
        assert_eq!(space.size_pages(), (29, 29));
        // A shrink unmaps the rest, and notes the peak.
        space.remap_shared(to, page(3), page(1), how).unwrap();
        assert_eq!(space.size_pages(), (29, 27));
        // A child's peak is its size (`dup_mm`).
        let child = space.fork().unwrap();
        assert_eq!(child.size_pages(), (27, 27));
        let view = space.view();
        assert_eq!(view.size_pages(), Some((29, 27)));
        drop(space);
        assert_eq!(view.size_pages(), None);
    }

    #[test]
    fn a_refill_after_a_discard_is_no_write_for_soft_dirty() {
        let size = Arc::new(AtomicU64::new(2 * PAGE_SIZE));
        let file: Arc<dyn PageSource> = Arc::new(Resizable(size));
        let space = AddressSpace::new();
        let at = space
            .map_shared(None, 2 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        space
            .back_with_file(at, 2 * PAGE_SIZE, Arc::clone(&file), 0)
            .unwrap();
        space.write(at, b"x").unwrap();
        assert!(space.view().clear_soft_dirty());
        space.discard_shared(at, PAGE_SIZE).unwrap();
        let dirty = |space: &AddressSpace| {
            space.view().pagemap(at.0, 1).unwrap()[0] & pagemap::SOFT_DIRTY != 0
        };
        assert!(!dirty(&space));
        assert_eq!(byte(&space, at.0), 0);
        space.write(at, b"y").unwrap();
        assert!(dirty(&space));
    }

    #[test]
    fn a_file_mapping_ends_with_its_file_and_reads_it_on_first_touch() {
        let size = Arc::new(AtomicU64::new(PAGE_SIZE + 10));
        let file: Arc<dyn PageSource> = Arc::new(Resizable(Arc::clone(&size)));
        let private = AddressSpace::new();
        let at = private
            .map_shared(None, 3 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        private
            .back_with_file(at, 3 * PAGE_SIZE, Arc::clone(&file), 0)
            .unwrap();
        let shared = AddressSpace::new();
        let pages = SharedPages::new().with_source(Arc::clone(&file));
        let other = shared
            .map_shared(None, 3 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        shared
            .share_pages(other, 3 * PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
            .unwrap();
        let mut b = [0];
        for (space, at) in [(&private, at), (&shared, other)] {
            size.store(PAGE_SIZE + 10, Ordering::SeqCst);
            // Untouched pages are read from the file, the last one in part.
            assert_eq!(byte(space, at.0 + 7), 7);
            assert_eq!(byte(space, at.0 + PAGE_SIZE + 9), pattern(PAGE_SIZE + 9));
            assert_eq!(byte(space, at.0 + PAGE_SIZE + 10), 0);
            // A page wholly past the end is a bus error, also for a write.
            let past = GuestAddr(at.0 + 2 * PAGE_SIZE);
            let fault = space.read(past, &mut b).unwrap_err();
            assert!(fault.bus && fault.mapped && !fault.write);
            assert!(space.write(past, b"x").unwrap_err().bus);
            // Grown, the file shows there; shrunk, even a page read before
            // is past the end.
            size.store(3 * PAGE_SIZE, Ordering::SeqCst);
            assert_eq!(byte(space, past.0 + 1), pattern(2 * PAGE_SIZE + 1));
            size.store(PAGE_SIZE, Ordering::SeqCst);
            assert!(
                space
                    .read(GuestAddr(at.0 + PAGE_SIZE), &mut b)
                    .unwrap_err()
                    .bus
            );
            assert_eq!(byte(space, at.0 + 7), 7);
            // A mapping that mremap grows reads the file further on.
            size.store(4 * PAGE_SIZE, Ordering::SeqCst);
            let grown = space
                .remap_shared(at, 3 * PAGE_SIZE, 4 * PAGE_SIZE, MOVE)
                .unwrap();
            assert_eq!(grown, at, "grown in place");
            // So does one it moves to grow, with a mapping in the way.
            size.store(6 * PAGE_SIZE, Ordering::SeqCst);
            let after = GuestAddr(grown.0 + 4 * PAGE_SIZE);
            space
                .map_shared(Some(after), PAGE_SIZE, Prot::READ, MappingKind::Anonymous)
                .unwrap();
            let moved = space
                .remap_shared(grown, 4 * PAGE_SIZE, 6 * PAGE_SIZE, MOVE)
                .unwrap();
            assert_ne!(moved, grown, "moved to grow");
            assert_eq!(byte(space, moved.0 + 7), 7);
            assert_eq!(
                byte(space, moved.0 + 5 * PAGE_SIZE + 3),
                pattern(5 * PAGE_SIZE + 3)
            );
            size.store(5 * PAGE_SIZE, Ordering::SeqCst);
            assert!(
                space
                    .read(GuestAddr(moved.0 + 5 * PAGE_SIZE), &mut b)
                    .unwrap_err()
                    .bus
            );
            size.store(4 * PAGE_SIZE, Ordering::SeqCst);
            let grown = moved;
            assert_eq!(
                byte(space, grown.0 + 3 * PAGE_SIZE + 2),
                pattern(3 * PAGE_SIZE + 2)
            );
        }
        // Anonymous memory has no end.
        let anonymous = private
            .map_shared(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        assert_eq!(byte(&private, anonymous.0), 0);
    }

    #[test]
    fn discard_reads_a_private_file_mapping_from_its_file_again() {
        let space = AddressSpace::new();
        let file = space
            .map_shared(None, 3 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        // The mapping starts at file offset 4096, and the file ends 100
        // bytes into its third page.
        let source: Arc<dyn PageSource> = Arc::new(Pattern(3 * PAGE_SIZE + 100));
        space
            .back_with_file(file, 3 * PAGE_SIZE, Arc::clone(&source), PAGE_SIZE)
            .unwrap();
        let at = |page: u64, offset: u64| GuestAddr(file.0 + page * PAGE_SIZE + offset);
        for (page, offset) in [(0, 0), (1, 7), (2, 99), (2, 100)] {
            space.write(at(page, offset), &[0xee]).unwrap();
        }
        // Only the second page: the others keep what was written.
        space.discard_shared(at(1, 0), PAGE_SIZE).unwrap();
        assert_eq!(byte(&space, at(1, 7).0), ((2 * PAGE_SIZE + 7) % 251) as u8);
        assert_eq!(byte(&space, at(0, 0).0), 0xee);
        space.discard_shared(file, 3 * PAGE_SIZE).unwrap();
        assert_eq!(byte(&space, at(0, 0).0), (PAGE_SIZE % 251) as u8);
        assert_eq!(
            byte(&space, at(2, 99).0),
            ((3 * PAGE_SIZE + 99) % 251) as u8
        );
        assert_eq!(byte(&space, at(2, 100).0), 0); // past the end of the file
        // A fork, and a move by mremap, keep the file at the same offsets.
        let child = space.fork().unwrap();
        space.write(at(0, 1), &[0xee]).unwrap();
        let fixed = Remap {
            fixed: true,
            new_addr: GuestAddr(0x4000_0000),
            low: false,
            ..MOVE
        };
        let moved = space
            .remap_shared(file, 3 * PAGE_SIZE, 3 * PAGE_SIZE, fixed)
            .unwrap();
        assert_ne!(moved, file);
        space.discard_shared(moved, PAGE_SIZE).unwrap();
        assert_eq!(byte(&space, moved.0 + 1), ((PAGE_SIZE + 1) % 251) as u8);
        child.write(at(1, 3), &[0xee]).unwrap();
        child.discard_shared(at(1, 0), PAGE_SIZE).unwrap();
        assert_eq!(byte(&child, at(1, 3).0), ((2 * PAGE_SIZE + 3) % 251) as u8);
        // Unmapping the middle page forgets only its file.
        space
            .unmap_shared(GuestAddr(moved.0 + PAGE_SIZE), PAGE_SIZE)
            .unwrap();
        space
            .write(GuestAddr(moved.0 + 2 * PAGE_SIZE), &[0xee])
            .unwrap();
        space
            .discard_shared(GuestAddr(moved.0 + 2 * PAGE_SIZE), PAGE_SIZE)
            .unwrap();
        assert_eq!(
            byte(&space, moved.0 + 2 * PAGE_SIZE),
            ((3 * PAGE_SIZE) % 251) as u8
        );
    }

    #[test]
    fn discard_applies_the_mapped_part_of_a_range_with_a_hole() {
        let space = space_with(0x10000, PAGE_SIZE, Prot::READ_WRITE);
        space.write_u64(GuestAddr(0x10000), 1).unwrap();
        assert_eq!(
            space.discard_shared(GuestAddr(0x10000), 2 * PAGE_SIZE),
            Err(Errno::ENOMEM)
        );
        assert_eq!(space.read_u64(GuestAddr(0x10000)).unwrap(), 0);
        assert_eq!(
            space.discard_shared(GuestAddr(0xf000), 2 * PAGE_SIZE),
            Err(Errno::ENOMEM)
        );
    }

    fn byte(space: &AddressSpace, addr: u64) -> u8 {
        let mut b = [0];
        space.read(GuestAddr(addr), &mut b).unwrap();
        b[0]
    }

    const MOVE: Remap = Remap {
        may_move: true,
        fixed: false,
        keep_old: false,
        new_addr: GuestAddr(0),
        low: false,
        overcommit: Overcommit::Always,
    };

    #[test]
    fn remap_grows_in_place_shrinks_and_moves_with_contents() {
        let space = space_with(0x10000, PAGE_SIZE, Prot::READ_WRITE);
        space.write(GuestAddr(0x10000), &[7]).unwrap();
        // The pages after it are free: it grows in place.
        assert_eq!(
            space.remap_shared(GuestAddr(0x10000), 4096, 3 * 4096, Remap::default()),
            Ok(GuestAddr(0x10000))
        );
        space.write(GuestAddr(0x12000), &[8]).unwrap();
        space
            .map_shared(
                Some(GuestAddr(0x13000)),
                4096,
                Prot::READ,
                MappingKind::Anonymous,
            )
            .unwrap();
        // Blocked by the next mapping: only a move can grow it.
        assert_eq!(
            space.remap_shared(GuestAddr(0x10000), 3 * 4096, 4 * 4096, Remap::default()),
            Err(Errno::ENOMEM)
        );
        let moved = space
            .remap_shared(GuestAddr(0x10000), 3 * 4096, 4 * 4096, MOVE)
            .unwrap();
        assert_ne!(moved, GuestAddr(0x10000));
        assert_eq!(
            (byte(&space, moved.0), byte(&space, moved.0 + 0x2000)),
            (7, 8)
        );
        assert!(space.read(GuestAddr(0x10000), &mut [0]).is_err());
        assert_eq!(
            space.remap_shared(moved, 4 * 4096, 4096, Remap::default()),
            Ok(moved)
        );
        assert!(space.read(GuestAddr(moved.0 + 4096), &mut [0]).is_err());
    }

    #[test]
    fn remap_rejects_ranges_outside_one_region() {
        let space = space_with(0x10000, 2 * PAGE_SIZE, Prot::READ_WRITE);
        let at = GuestAddr(0x10000);
        assert_eq!(
            space.remap_shared(GuestAddr(0x10001), 4096, 4096, MOVE),
            Err(Errno::EINVAL)
        );
        assert_eq!(space.remap_shared(at, 4096, 0, MOVE), Err(Errno::EINVAL));
        assert_eq!(
            space.remap_shared(GuestAddr(0x40000), 4096, 8192, MOVE),
            Err(Errno::EFAULT)
        );
        // Growing or moving needs the whole old range in one VMA; a shrink
        // may cross its end, as only what stays must not.
        let grow = |old, new| space.remap_shared(at, old, new, Remap::default());
        assert_eq!(grow(3 * 4096, 4 * 4096), Err(Errno::EFAULT));
        // Old length 0 duplicates only shared memory.
        assert_eq!(space.remap_shared(at, 0, 4096, MOVE), Err(Errno::EINVAL));
        // A protection change splits the mapping; the parts are separate VMAs.
        space
            .protect_shared(GuestAddr(0x11000), 4096, Prot::READ)
            .unwrap();
        assert_eq!(grow(8192, 3 * 4096), Err(Errno::EFAULT));
        // Splits Linux would have merged again stay one region.
        space
            .protect_shared(GuestAddr(0x11000), 4096, Prot::READ_WRITE)
            .unwrap();
        assert_eq!(grow(8192, 3 * 4096), Ok(at));
        assert_eq!(space.remap_shared(at, 5 * 4096, 4096, MOVE), Ok(at));
        assert!(space.read(GuestAddr(0x11000), &mut [0]).is_err());
        let fixed = Remap {
            fixed: true,
            new_addr: GuestAddr(0x10800),
            low: false,
            ..MOVE
        };
        assert_eq!(
            space.remap_shared(at, 4096, 4096, fixed),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn remap_fixed_replaces_the_target_and_dontunmap_empties_the_old_range() {
        let space = space_with(0x10000, PAGE_SIZE, Prot::READ_WRITE);
        space.write(GuestAddr(0x10000), &[5]).unwrap();
        space
            .map_shared(
                Some(GuestAddr(0x20000)),
                2 * 4096,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        space.write(GuestAddr(0x21000), &[6]).unwrap();
        let fixed = Remap {
            fixed: true,
            keep_old: true,
            new_addr: GuestAddr(0x20000),
            low: false,
            ..MOVE
        };
        assert_eq!(
            space.remap_shared(GuestAddr(0x10000), 4096, 4096, fixed),
            Ok(GuestAddr(0x20000))
        );
        // The pages moved; the old range is still mapped, but empty.
        assert_eq!(byte(&space, 0x20000), 5);
        assert_eq!(byte(&space, 0x10000), 0);
        // Only the target's length was replaced.
        assert_eq!(byte(&space, 0x21000), 6);
    }

    #[test]
    fn remap_keeps_shared_memory_shared_after_fork_and_on_duplicates() {
        let space = space_with(0x10000, PAGE_SIZE, Prot::READ_WRITE);
        space.mark_shared(GuestAddr(0x10000), 4096).unwrap();
        let child = space.fork().unwrap();
        let moved = space
            .remap_shared(
                GuestAddr(0x10000),
                4096,
                2 * 4096,
                Remap {
                    fixed: true,
                    new_addr: GuestAddr(0x30000),
                    low: false,
                    ..MOVE
                },
            )
            .unwrap();
        // A page neither process had written yet is still the same memory.
        child.write(GuestAddr(0x10000), &[9]).unwrap();
        assert_eq!(byte(&space, moved.0), 9);
        space.write(GuestAddr(moved.0), &[10]).unwrap();
        assert_eq!(byte(&child, 0x10000), 10);
        // Old length 0 maps the same shared memory a second time.
        let duplicate = space.remap_shared(moved, 0, 4096, MOVE).unwrap();
        assert_ne!(duplicate, moved);
        space.write(duplicate, &[11]).unwrap();
        assert_eq!(byte(&child, 0x10000), 11);
        assert_eq!(byte(&space, moved.0), 11);
    }

    #[test]
    fn shared_pages_are_one_memory_across_mappings_and_forks() {
        let pages = SharedPages::new();
        pages.fill(0x3000, b"file", None).unwrap();
        pages.fill(0x3000, b"kept", None).unwrap(); // has contents already
        let space = AddressSpace::new();
        let at = space
            .map_shared(None, 2 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        // The mapping shows the pages from key 0x2000 on.
        space
            .share_pages(at, 2 * PAGE_SIZE, &pages, 0x2000, SharedWrites::Allowed)
            .unwrap();
        assert_eq!(byte(&space, at.0 + PAGE_SIZE), b'f');
        let child = space.fork().unwrap();
        child.write(GuestAddr(at.0 + PAGE_SIZE + 1), b"I").unwrap();
        assert_eq!(byte(&space, at.0 + PAGE_SIZE + 1), b'I');
        // Only stores make pages dirty, and taking them makes them clean.
        let mut taken = Vec::new();
        pages
            .write_back(|key, page| {
                taken.push((key, page[..4].to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(taken, [(0x3000, b"fIle".to_vec())]);
        pages.write_back(|_, _| panic!("nothing is dirty")).unwrap();
        // A store to the file reaches the frames, and so does a zeroing.
        pages.store(0x3002, b"LE");
        assert_eq!(byte(&child, at.0 + PAGE_SIZE + 3), b'E');
        pages.zero(0x3003, u64::MAX);
        assert_eq!(byte(&child, at.0 + PAGE_SIZE + 3), 0);
        assert_eq!(byte(&child, at.0 + PAGE_SIZE + 2), b'L');
        // A page without contents is left for the file to fill.
        pages.store(0x8000, b"x");
        assert!(!pages.contains(0x8000));
        pages.store(0x2000, b"y");
        assert_eq!(byte(&space, at.0), 0);
        // A failed write-back leaves the page dirty.
        space.write(at, b"z").unwrap();
        assert_eq!(pages.write_back(|_, _| Err(Errno::EIO)), Err(Errno::EIO));
        let mut keys = Vec::new();
        pages
            .write_back(|key, _| {
                keys.push(key);
                Ok(())
            })
            .unwrap();
        assert_eq!(keys, [0x2000]);
    }

    #[test]
    fn a_shared_file_mapping_becomes_writable_only_when_it_may() {
        let space = AddressSpace::new();
        let pages = SharedPages::new();
        for may_write in [true, false] {
            let at = space
                .map_shared(None, PAGE_SIZE, Prot::READ, MappingKind::File)
                .unwrap();
            let writes = if may_write {
                SharedWrites::Allowed
            } else {
                SharedWrites::Sealed
            };
            space.share_pages(at, PAGE_SIZE, &pages, 0, writes).unwrap();
            let result = space.protect_shared(at, PAGE_SIZE, Prot::READ_WRITE);
            assert_eq!(
                result,
                if may_write {
                    Ok(())
                } else {
                    Err(Errno::EACCES)
                }
            );
        }
        // Only a whole new mapping can be shared.
        let at = space
            .map_shared(None, 2 * PAGE_SIZE, Prot::READ, MappingKind::File)
            .unwrap();
        assert_eq!(
            space.share_pages(at, PAGE_SIZE, &pages, 0, SharedWrites::Allowed),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn remap_grows_a_file_mapping_and_covers_finds_holes() {
        let space = AddressSpace::new();
        space
            .map_shared(
                Some(GuestAddr(0x10000)),
                4096,
                Prot::READ,
                MappingKind::File,
            )
            .unwrap();
        assert_eq!(
            space.remap_shared(GuestAddr(0x10000), 4096, 8192, MOVE),
            Ok(GuestAddr(0x10000))
        );
        assert!(
            space
                .remap_shared(GuestAddr(0x10000), 8192, 4096, MOVE)
                .is_ok()
        );
        assert!(
            space
                .remap_shared(GuestAddr(0x10000), 4096, 4096, MOVE)
                .is_ok()
        );
        let space = space_with(0x10000, PAGE_SIZE, Prot::READ);
        space
            .map_shared(
                Some(GuestAddr(0x12000)),
                4096,
                Prot::READ,
                MappingKind::Anonymous,
            )
            .unwrap();
        assert_eq!(space.covers(GuestAddr(0x10000), 4096), Ok(true));
        assert_eq!(space.covers(GuestAddr(0x10000), 3 * 4096), Ok(false));
        assert_eq!(space.covers(GuestAddr(0x11000), 4096), Ok(false));
    }

    #[test]
    fn a_vma_is_written_once_a_page_of_it_is() {
        let written = |space: &AddressSpace, at: u64| space.core_state(GuestAddr(at)).written;
        let space = space_with(0x10000, 4 * PAGE_SIZE, Prot::READ_WRITE);
        let mut byte = [0u8];
        space.read(GuestAddr(0x11000), &mut byte).unwrap();
        assert!(!written(&space, 0x10000), "reading writes nothing");
        space.write_initial(GuestAddr(0x10000), &[1]).unwrap();
        assert!(
            !written(&space, 0x10000),
            "the loader's writes are not the process's"
        );
        space.write(GuestAddr(0x13000), &[1]).unwrap();
        assert!(written(&space, 0x10000), "the whole VMA");
        // A split keeps it in both parts, as Linux keeps the anon_vma.
        space
            .protect_shared(GuestAddr(0x10000), PAGE_SIZE, Prot::READ)
            .unwrap();
        assert!(written(&space, 0x10000) && written(&space, 0x13000));
        // So does fork.
        assert!(written(&space.fork().unwrap(), 0x10000));
        // A new mapping that merges with a written VMA is part of it; one
        // that does not stays unwritten.
        space
            .map_shared(
                Some(GuestAddr(0x14000)),
                PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        assert!(written(&space, 0x14000));
        space
            .map_shared(
                Some(GuestAddr(0x16000)),
                PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        assert!(!written(&space, 0x16000));
        // A shared mapping is not marked.
        space
            .map_shared(
                Some(GuestAddr(0x20000)),
                PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        space.mark_shared(GuestAddr(0x20000), PAGE_SIZE).unwrap();
        space.write(GuestAddr(0x20000), &[1]).unwrap();
        assert!(!written(&space, 0x20000) && space.core_state(GuestAddr(0x20000)).shared);
        space.mark_written(GuestAddr(0x16000), PAGE_SIZE);
        assert!(written(&space, 0x16000));
    }

    #[test]
    fn a_vma_spans_the_adjacent_mappings_linux_merges() {
        let mut space = AddressSpace::new();
        for (at, prot) in [
            (0x10000, Prot::READ_WRITE),
            (0x11000, Prot::READ_WRITE),
            (0x12000, Prot::READ),
        ] {
            space
                .map(Some(GuestAddr(at)), PAGE_SIZE, prot, MappingKind::Anonymous)
                .unwrap();
        }
        let whole = Some((GuestAddr(0x10000), 2 * PAGE_SIZE));
        assert_eq!(space.vma_at(GuestAddr(0x10000)), whole);
        assert_eq!(space.vma_at(GuestAddr(0x11000)), whole);
        // Another protection is another VMA.
        assert_eq!(
            space.vma_at(GuestAddr(0x12000)),
            Some((GuestAddr(0x12000), PAGE_SIZE))
        );
        assert_eq!(space.vma_at(GuestAddr(0x13000)), None);
    }

    #[test]
    fn adjacent_private_file_mappings_are_one_vma_only_of_one_file_in_order() {
        let written = |space: &AddressSpace, at: u64| space.core_state(GuestAddr(at)).written;
        let one: Arc<dyn PageSource> = Arc::new(Pattern(8 * PAGE_SIZE));
        let other: Arc<dyn PageSource> = Arc::new(Pattern(8 * PAGE_SIZE));
        let space = AddressSpace::new();
        // At 0x10000 page 0 of `one`; after it page 1 of `one` (the same
        // VMA), page 3 of `one` (not in order) and page 4 of `other`.
        for (at, source, offset) in [
            (0x10000, &one, 0),
            (0x11000, &one, PAGE_SIZE),
            (0x12000, &one, 3 * PAGE_SIZE),
            (0x13000, &other, 4 * PAGE_SIZE),
        ] {
            space
                .map_shared(
                    Some(GuestAddr(at)),
                    PAGE_SIZE,
                    Prot::READ_WRITE,
                    MappingKind::File,
                )
                .unwrap();
            space
                .back_with_file(GuestAddr(at), PAGE_SIZE, Arc::clone(source), offset)
                .unwrap();
        }
        space.write(GuestAddr(0x10000), &[1]).unwrap();
        assert!(written(&space, 0x10000) && written(&space, 0x11000));
        assert!(!written(&space, 0x12000) && !written(&space, 0x13000));
        space.write(GuestAddr(0x12000), &[1]).unwrap();
        assert!(!written(&space, 0x13000));
    }

    /// A file that no name links, as a memfd or one unlinked since.
    struct Unlinked;
    impl PageSource for Unlinked {
        fn read_at(&self, _: u64, _: &mut [u8]) -> Result<usize, Errno> {
            Ok(0)
        }
        fn linked(&self) -> bool {
            false
        }
    }

    #[test]
    fn a_shared_mapping_is_linked_only_by_a_file_with_a_name() {
        let mut space = AddressSpace::new();
        let map = |space: &mut AddressSpace, source: Option<Arc<dyn PageSource>>| {
            let kind = if source.is_some() {
                MappingKind::File
            } else {
                MappingKind::Anonymous
            };
            let at = space.map_shared(None, PAGE_SIZE, Prot::READ, kind).unwrap();
            match source {
                Some(source) => {
                    let pages = SharedPages::new().with_source(source);
                    space
                        .share_pages(at, PAGE_SIZE, &pages, 0, SharedWrites::ReadOnly)
                        .unwrap();
                }
                None => space.mark_shared(at, PAGE_SIZE).unwrap(),
            }
            space.core_state(at)
        };
        let named = map(&mut space, Some(Arc::new(Pattern(PAGE_SIZE))));
        assert!(named.shared && named.linked);
        let unlinked = map(&mut space, Some(Arc::new(Unlinked)));
        assert!(unlinked.shared && !unlinked.linked);
        let anonymous = map(&mut space, None);
        assert!(anonymous.shared && !anonymous.linked);
        // A private file mapping is not shared, and so not linked either.
        let private = space
            .map(None, PAGE_SIZE, Prot::READ, MappingKind::File)
            .unwrap();
        let pages = SharedPages::new().with_source(Arc::new(Pattern(PAGE_SIZE)));
        space
            .back_with_cache(private, PAGE_SIZE, &pages, 0)
            .unwrap();
        assert!(!space.core_state(private).linked);
    }

    #[test]
    fn a_mapping_names_its_file_and_where_it_lies_in_it() {
        struct Named;
        impl PageSource for Named {
            fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
                Ok(buf.len())
            }
            fn name(&self) -> Option<Vec<u8>> {
                Some(b"/data".to_vec())
            }
        }
        let mut space = AddressSpace::new();
        let file = space
            .map(None, 2 * PAGE_SIZE, Prot::READ, MappingKind::File)
            .unwrap();
        space
            .back_with_file(file, 2 * PAGE_SIZE, Arc::new(Named), 3 * PAGE_SIZE)
            .unwrap();
        let found = space.mapped_file(GuestAddr(file.0 + PAGE_SIZE)).unwrap();
        assert_eq!(found.name.as_deref(), Some(&b"/data"[..]));
        assert!(found.source);
        assert_eq!(found.offset, 4 * PAGE_SIZE);
        // Shared anonymous memory counts from where it was made, through a
        // move, and keeps its contents.
        let shared = space
            .map_shared(
                None,
                2 * PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        space.mark_shared(shared, 2 * PAGE_SIZE).unwrap();
        space.write(GuestAddr(shared.0 + PAGE_SIZE), &[7]).unwrap();
        let moved = space
            .remap_shared(
                shared,
                2 * PAGE_SIZE,
                2 * PAGE_SIZE,
                Remap {
                    may_move: true,
                    fixed: true,
                    new_addr: GuestAddr(shared.0 - 16 * PAGE_SIZE),
                    low: false,
                    ..Remap::default()
                },
            )
            .unwrap();
        let found = space.mapped_file(GuestAddr(moved.0 + PAGE_SIZE)).unwrap();
        assert_eq!(
            (found.name, found.source, found.offset),
            (None, false, PAGE_SIZE)
        );
        let mut byte = [0];
        space
            .read(GuestAddr(moved.0 + PAGE_SIZE), &mut byte)
            .unwrap();
        assert_eq!(byte, [7]);
        let private = space
            .map(None, PAGE_SIZE, Prot::READ, MappingKind::Anonymous)
            .unwrap();
        assert_eq!(space.mapped_file(private), None);
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod instructions_tests;
