//! `bpf`, for its maps, as Linux's `kernel/bpf/syscall.c`, `arraymap.c`,
//! `hashtab.c`, `bpf_lru_list.c`, `lpm_trie.c`, `queue_stack_maps.c`,
//! `bloom_filter.c` and `map_in_map.c` have them: `BPF_MAP_CREATE` of
//! `BPF_MAP_TYPE_ARRAY`, `BPF_MAP_TYPE_HASH`, `BPF_MAP_TYPE_LRU_HASH`,
//! `BPF_MAP_TYPE_LPM_TRIE` ([`crate::bpf_trie`]), `BPF_MAP_TYPE_QUEUE`,
//! `BPF_MAP_TYPE_STACK`, `BPF_MAP_TYPE_BLOOM_FILTER`,
//! `BPF_MAP_TYPE_ARRAY_OF_MAPS` and `BPF_MAP_TYPE_HASH_OF_MAPS`,
//! their elements (`LOOKUP`, `UPDATE`, `DELETE`,
//! `GET_NEXT_KEY`, `LOOKUP_AND_DELETE`), `BPF_MAP_FREEZE`, the batch
//! commands, `BPF_OBJ_GET_INFO_BY_FD` (a program's in
//! [`crate::bpf_prog::info`]), the map IDs (`BPF_MAP_GET_NEXT_ID`,
//! `BPF_MAP_GET_FD_BY_ID`), the program IDs (`BPF_PROG_GET_NEXT_ID`, and
//! `BPF_PROG_GET_FD_BY_ID` in [`crate::bpf_prog::fd_by_id`]),
//! `BPF_PROG_BIND_MAP`, the descriptor's fdinfo
//! and `mmap` of a mappable array ([`mmap`]), with the checks
//! every command makes first (`bpf_check_uarg_tail_zero`, `CHECK_ATTR`)
//! and the machine's `kernel.unprivileged_bpf_disabled`, which starts at
//! Linux's default 2 and root may write ([`crate::sysctl::Machine`]).
//!
//! The checks and their order follow Linux master, where the x86-64 test
//! machines' kernel (Ubuntu's Linux 7.0) differs too: where
//! `BPF_F_RDONLY` with `BPF_F_WRONLY` is refused, and the memory a map
//! takes (fdinfo's `memlock`, and the `ENOMEM` of one larger than the
//! machine's memory), counted with master's x86-64 structure sizes: see
//! [`HASH_HEADER`] and [`HASH_ELEMENT`] for those 7.0 has otherwise, which
//! the unit tests alone check.
//!
//! `BPF_PROG_LOAD` loads socket filters, which its verifier checks
//! ([`crate::bpf_prog`], [`crate::bpf_verifier`]). A command Linux has that is not here
//! (the other program commands, BTF, links, pins and the rest) is
//! `ENOSYS`; one Linux does not have is `EINVAL`, as there. Map
//! types Linux has that are not here are `EINVAL`, as on a kernel built
//! without them (`bpf_map_types` holds no ops for them).
use crate::bpf_log::{Log, Place, Refusal};
use crate::bpf_trie::{self, Trie};
use crate::bpf_verifier::{MAP_MEMBERS_END, MAP_SIZE, map_member_offset};
use crate::syscalls::{Context, Outcome};
use paludarium_host::{FileHandle, FileStat};
use paludarium_mmu::SharedPages;
use paludarium_types::{Errno, GuestAddr, PAGE_SIZE};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

/// `sizeof(union bpf_attr)` in Linux master.
const ATTR_SIZE: usize = 168;
/// `kernel.unprivileged_bpf_disabled`: Linux's default with
/// `CONFIG_BPF_UNPRIV_DEFAULT_OFF`, which is on by default, and what the
/// machine's starts with ([`crate::sysctl::Machine`]).
pub(crate) const UNPRIVILEGED_DISABLED: i32 = 2;

const CAP_SYS_ADMIN: u64 = 1 << 21;
const CAP_BPF: u64 = 1 << 39;
const E2BIG: Errno = Errno(7);
const ENOMEM: Errno = Errno(12);
const EBUSY: Errno = Errno(16);
const ENOSPC: Errno = Errno(28);
const EOPNOTSUPP: Errno = Errno(95);
const EBADFD: Errno = Errno(77);
/// The kernel's own `ENOTSUPP`, which reaches user space as it is.
const ENOTSUPP: Errno = Errno(524);
const O_RDONLY: u32 = 0;
const O_WRONLY: u32 = 1;
const O_RDWR: u32 = 2;

mod cmd {
    pub const MAP_CREATE: u32 = 0;
    pub const MAP_LOOKUP_ELEM: u32 = 1;
    pub const MAP_UPDATE_ELEM: u32 = 2;
    pub const MAP_DELETE_ELEM: u32 = 3;
    pub const MAP_GET_NEXT_KEY: u32 = 4;
    pub const PROG_LOAD: u32 = 5;
    pub const OBJ_PIN: u32 = 6;
    pub const OBJ_GET: u32 = 7;
    pub const PROG_TEST_RUN: u32 = 10;
    pub const PROG_GET_NEXT_ID: u32 = 11;
    pub const MAP_GET_NEXT_ID: u32 = 12;
    pub const PROG_GET_FD_BY_ID: u32 = 13;
    pub const MAP_GET_FD_BY_ID: u32 = 14;
    pub const OBJ_GET_INFO_BY_FD: u32 = 15;
    pub const MAP_LOOKUP_AND_DELETE_ELEM: u32 = 21;
    pub const MAP_FREEZE: u32 = 22;
    pub const MAP_LOOKUP_BATCH: u32 = 24;
    pub const MAP_LOOKUP_AND_DELETE_BATCH: u32 = 25;
    pub const MAP_UPDATE_BATCH: u32 = 26;
    pub const MAP_DELETE_BATCH: u32 = 27;
    pub const PROG_BIND_MAP: u32 = 35;
    /// `__MAX_BPF_CMD` in Linux master, after `BPF_PROG_STREAM_OPEN` (39):
    /// a number below it is a command Linux has (`ENOSYS` when it is not
    /// here), and one past it `__sys_bpf`'s `EINVAL`.
    pub const MAX: u32 = 40;
    /// Master's flag beside a command: attributes common to every one.
    pub const COMMON_ATTRS: u32 = 1 << 16;
}

pub(crate) const TYPE_HASH: u32 = 1;
pub(crate) const TYPE_ARRAY: u32 = 2;
pub(crate) const TYPE_LRU_HASH: u32 = 9;
pub(crate) const TYPE_LPM_TRIE: u32 = 11;
pub(crate) const TYPE_ARRAY_OF_MAPS: u32 = 12;
pub(crate) const TYPE_HASH_OF_MAPS: u32 = 13;
pub(crate) const TYPE_QUEUE: u32 = 22;
pub(crate) const TYPE_STACK: u32 = 23;
pub(crate) const TYPE_BLOOM_FILTER: u32 = 30;
/// `__MAX_BPF_MAP_TYPE` in Linux master, after `BPF_MAP_TYPE_RHASH` (35).
const TYPE_MAX: u32 = 36;
/// `BPF_MAP_TYPE_STRUCT_OPS`, the one `btf_vmlinux_value_type_id` is for.
const TYPE_STRUCT_OPS: u32 = 26;
/// The types `map_extra` is for: bloom filters, arenas and resizable hashes.
const TYPES_WITH_EXTRA: [u32; 3] = [30, 33, 37];

pub(crate) mod flag {
    pub const NO_PREALLOC: u32 = 1 << 0;
    pub const NO_COMMON_LRU: u32 = 1 << 1;
    pub const NUMA_NODE: u32 = 1 << 2;
    pub const RDONLY: u32 = 1 << 3;
    pub const WRONLY: u32 = 1 << 4;
    pub const ZERO_SEED: u32 = 1 << 6;
    pub const RDONLY_PROG: u32 = 1 << 7;
    pub const WRONLY_PROG: u32 = 1 << 8;
    pub const MMAPABLE: u32 = 1 << 10;
    pub const PRESERVE_ELEMS: u32 = 1 << 11;
    pub const INNER_MAP: u32 = 1 << 12;
    pub const TOKEN_FD: u32 = 1 << 16;
    pub const ACCESS: u32 = RDONLY | RDONLY_PROG | WRONLY | WRONLY_PROG;
    pub const ARRAY: u32 = NUMA_NODE | MMAPABLE | ACCESS | PRESERVE_ELEMS | INNER_MAP;
    pub const HASH: u32 = NO_PREALLOC | NO_COMMON_LRU | NUMA_NODE | ACCESS | ZERO_SEED;
    pub const QUEUE_STACK: u32 = NUMA_NODE | ACCESS;
    pub const BLOOM: u32 = NUMA_NODE | ZERO_SEED | ACCESS;
    pub const LPM: u32 = NO_PREALLOC | NUMA_NODE | ACCESS;
}

/// The element flags: `BPF_ANY`, `BPF_NOEXIST`, `BPF_EXIST`, `BPF_F_LOCK`,
/// `BPF_F_CPU` and `BPF_F_ALL_CPUS`.
pub(crate) const NOEXIST: u64 = 1;
pub(crate) const EXIST: u64 = 2;
pub(crate) const F_LOCK: u64 = 4;
const F_CPU: u64 = 8;
const F_ALL_CPUS: u64 = 16;

pub(crate) fn word(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}
pub(crate) fn half(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .and_then(|b| b.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `bpf_capable`: `CAP_BPF` or `CAP_SYS_ADMIN`.
fn bpf_capable(c: &Context<'_>) -> bool {
    let credentials = &c.process.credentials;
    credentials.capable(CAP_BPF) || credentials.capable(CAP_SYS_ADMIN)
}

/// A value that a program's lookup points at: the map and the program
/// share it, so that what either writes the other reads, until the element
/// it is in goes (an array's never do; a hash's and an LRU hash's are new
/// with each update, as Linux takes a new element for one).
type Cell = Arc<Mutex<Box<[u8]>>>;

fn cell(value: Vec<u8>) -> Cell {
    Arc::new(Mutex::new(value.into_boxed_slice()))
}

fn copy(cell: &Cell) -> Vec<u8> {
    lock(cell).to_vec()
}

/// An array's values.
enum Values {
    /// By index: those never written or pointed at are zeros.
    Cells(BTreeMap<u32, Cell>),
    /// A mappable array's (`BPF_F_MMAPABLE`), one each `round_up(value_size,
    /// 8)` bytes from the start of the pages its mappings show, as Linux's
    /// `array->value` is page-aligned for `array_map_mmap`. A page no one
    /// has written or touched has no contents yet, and reads as zeros.
    Pages(Pages),
}

/// A mappable array's pages, by no particular type: with the pages' own
/// type in the map, the compiler's check that a perf event's file may be
/// shared between threads (`EventFile: Sync`) goes past its recursion
/// limit.
#[derive(Clone)]
struct Pages(Arc<dyn AsPages>);

trait AsPages: Send + Sync {
    fn get(&self) -> &SharedPages;
}

impl AsPages for SharedPages {
    fn get(&self) -> &SharedPages {
        self
    }
}

impl Pages {
    fn new() -> Self {
        Self(Arc::new(SharedPages::new()))
    }
}

impl std::ops::Deref for Pages {
    type Target = SharedPages;
    fn deref(&self) -> &SharedPages {
        self.0.get()
    }
}

impl Values {
    /// Stores `bytes` at `at` of a mappable array's pages, giving them
    /// contents first ([`SharedPages::store`] leaves alone a page without).
    fn store(pages: &SharedPages, at: u64, bytes: &[u8]) {
        let end = at + bytes.len() as u64;
        for key in (at - at % PAGE_SIZE..end).step_by(PAGE_SIZE as usize) {
            // Without a meter, filling a page cannot fail.
            let _ = pages.fill(key, &[], None);
        }
        pages.store(at, bytes);
    }
}

/// The elements of a map.
enum Elements {
    /// An array's.
    Array(Values),
    /// A hash's, by key.
    Hash(BTreeMap<Vec<u8>, Cell>),
    /// An LRU hash's, with the lists that choose which goes when it is
    /// full.
    Lru(Box<Lru>),
    /// A longest-prefix-match trie's, by prefix.
    Trie(Box<Trie<Cell>>),
    /// A queue's or a stack's, oldest first.
    Queue(std::collections::VecDeque<Vec<u8>>),
    /// A bloom filter's bits.
    Bloom(Bloom),
    /// The maps an array of maps (by its 4-byte key, each below
    /// `max_entries`) or a hash of maps holds, each kept as long as it is
    /// there.
    Maps(BTreeMap<Vec<u8>, Arc<Map>>),
}

/// A bloom filter's bit array, as Linux's `bloom_filter.c` has it: up to
/// 2^32 bits, of which only those set are kept.
pub(crate) struct Bloom {
    /// `bitset_mask`: the bits, less one, a power of two.
    mask: u32,
    /// `hash_seed`: random, or 0 with `BPF_F_ZERO_SEED`.
    seed: u32,
    /// `nr_hash_funcs`: `map_extra`'s low four bits, or 5 for 0.
    hashes: u32,
    set: std::collections::BTreeSet<u32>,
}

impl Bloom {
    /// The bits `bloom_map_alloc` gives a filter: `max_entries` times the
    /// hashes, times 7 / 5 (about 1 / ln 2), at least 64 and rounded up to
    /// a power of two; 2^32 where that passes 2^31 or overflows 32 bits.
    fn mask(max_entries: u32, hashes: u32) -> u32 {
        match max_entries
            .checked_mul(hashes)
            .and_then(|bits| (bits / 5).checked_mul(7))
        {
            Some(bits) if bits <= 1 << 31 => bits.max(64).next_power_of_two() - 1,
            _ => u32::MAX,
        }
    }
    /// `hash`: lookup3 of a value's 32-bit words if it has whole ones, else
    /// of its bytes, with the seed and the hash's index, masked: the value's
    /// bit for each hash.
    fn bits<'a>(&'a self, value: &'a [u8]) -> impl Iterator<Item = u32> + 'a {
        let words: Option<Vec<u32>> = value.len().is_multiple_of(4).then(|| {
            value
                .as_chunks::<4>()
                .0
                .iter()
                .map(|w| u32::from_le_bytes(*w))
                .collect()
        });
        (0..self.hashes).map(move |index| {
            let initval = self.seed.wrapping_add(index);
            let h = match &words {
                Some(words) => hash_words(words, initval),
                None => hash_bytes(value, initval),
            };
            h & self.mask
        })
    }
    /// `bloom_map_push_elem`: sets each hash's bit.
    fn push(&mut self, value: &[u8]) {
        let bits: Vec<u32> = self.bits(value).collect();
        self.set.extend(bits);
    }
    /// `bloom_map_peek_elem`: whether every hash's bit is set (`ENOENT`).
    fn peek(&self, value: &[u8]) -> Result<(), Errno> {
        if self.bits(value).all(|bit| self.set.contains(&bit)) {
            Ok(())
        } else {
            Err(Errno::ENOENT)
        }
    }
}

/// Bob Jenkins' public-domain lookup3 hash (Linux's `jhash`), of `blocks`
/// of three little-endian words that hold `bytes` bytes, the last one's
/// missing words zero. Its three words start at 0xdeadbeef plus the length
/// in bytes and `seed`; each block is added in and mixed, the last with
/// the final mix, and the hash is the third word: the start itself when
/// there are no blocks.
fn lookup3(blocks: impl IntoIterator<Item = [u32; 3]>, bytes: usize, seed: u32) -> u32 {
    let start = 0xdead_beef_u32
        .wrapping_add(bytes as u32)
        .wrapping_add(seed);
    let mut words = [start; 3];
    let mut blocks = blocks.into_iter().peekable();
    while let Some(block) = blocks.next() {
        for (word, add) in words.iter_mut().zip(block) {
            *word = word.wrapping_add(add);
        }
        if blocks.peek().is_some() {
            // Six turns, each taking one word from the one before it,
            // folding that one in rotated, and adding the one after it
            // into that one.
            for (step, turn) in [4, 6, 8, 16, 19, 4].into_iter().enumerate() {
                let (into, by, next) = (step % 3, (step + 2) % 3, (step + 1) % 3);
                words[into] = words[into].wrapping_sub(words[by]) ^ words[by].rotate_left(turn);
                words[by] = words[by].wrapping_add(words[next]);
            }
        } else {
            // Seven turns, each turning one word by the one before it.
            for (step, turn) in [14, 11, 25, 16, 4, 14, 24].into_iter().enumerate() {
                let (into, by) = ((step + 2) % 3, (step + 1) % 3);
                words[into] ^= words[by];
                words[into] = words[into].wrapping_sub(words[by].rotate_left(turn));
            }
        }
    }
    words[2]
}

/// lookup3 of `key`'s bytes (Linux's `jhash`).
fn hash_bytes(key: &[u8], seed: u32) -> u32 {
    let blocks = key.chunks(12).map(|chunk| {
        let mut block = [0; 12];
        block[..chunk.len()].copy_from_slice(chunk);
        let (words, _) = block.as_chunks::<4>();
        [0, 1, 2].map(|i| u32::from_le_bytes(words[i]))
    });
    lookup3(blocks, key.len(), seed)
}

/// lookup3 of `key`'s 32-bit words (Linux's `jhash2`), the same as of
/// their little-endian bytes.
fn hash_words(key: &[u32], seed: u32) -> u32 {
    let blocks = key.chunks(3).map(|chunk| {
        let mut block = [0; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        block
    });
    lookup3(blocks, key.len() * 4, seed)
}

/// A key and its value.
type Pair = (Vec<u8>, Vec<u8>);

/// A map: Linux's `struct bpf_map`.
pub(crate) struct Map {
    kind: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    flags: u32,
    /// `map_extra`, which only the types `TYPES_WITH_EXTRA` names may have.
    extra: u64,
    /// The NUMA node it was asked to be on, [`NO_NODE`] for any.
    node: i32,
    name: [u8; 16],
    id: u32,
    /// The table that holds the ID, which gives it back when the map goes.
    ids: Arc<Ids>,
    /// `num_possible_cpus()`, which a hash's spare elements count.
    cpus: u64,
    frozen: AtomicBool,
    /// The VMAs of its mappings that may write (`writecnt`'s), which a
    /// freeze waits for none of; its lock is Linux's `freeze_mutex`, under
    /// which a freeze and a mapping that writes see each other.
    writable_mappings: Mutex<u64>,
    /// The `excl_prog_hash` it was made with, if any (`excl_prog_sha`): only
    /// the program of that SHA-256 may use it, and it is no map's inner map.
    exclusive: Option<[u8; 32]>,
    /// The SHA-256 of an array's values when it was last asked for
    /// ([`Map::hash`]), 0 before, which a program may read (`sha`).
    sha: Mutex<[u8; 32]>,
    /// `bypass_spec_v1`, which an array has from a creator with
    /// `CAP_PERFMON`: a program's lookup in it has no index mask.
    bypass_spec: bool,
    /// A map of maps' `inner_map_meta`: what the maps it holds are like.
    inner: Option<Template>,
    elements: Mutex<Elements>,
}

/// `inner_map_meta`, as `bpf_map_meta_alloc` copies it from the map whose
/// descriptor `inner_map_fd` is.
#[derive(Clone, Copy, Debug)]
struct Template {
    kind: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    flags: u32,
    /// An array's `bypass_spec_v1`, which only an array's meta copies.
    bypass_spec: bool,
}

impl Template {
    fn of(map: &Map) -> Self {
        Self {
            kind: map.kind,
            key_size: map.key_size,
            value_size: map.value_size,
            max_entries: map.max_entries,
            flags: map.flags,
            bypass_spec: map.bypass_spec && map.kind == TYPE_ARRAY,
        }
    }
    /// The template type's `map_meta_equal`: `bpf_map_meta_equal`'s type,
    /// sizes and flags (there is no BTF to compare), and for an array
    /// (`array_map_meta_equal`) its entries too, unless the template has
    /// `BPF_F_INNER_MAP`.
    fn fits(&self, map: &Map) -> bool {
        let same = Self::of(map);
        self.kind == same.kind
            && self.key_size == same.key_size
            && self.value_size == same.value_size
            && self.flags == same.flags
            && (self.kind != TYPE_ARRAY
                || self.flags & flag::INNER_MAP != 0
                || self.max_entries == same.max_entries)
    }
}

/// The machine's maps by ID: Linux's `map_idr`.
#[derive(Default)]
pub(crate) struct Ids {
    table: Mutex<IdTable>,
}

#[derive(Default)]
struct IdTable {
    /// Where the next search starts (`idr_next`).
    next: u32,
    maps: BTreeMap<u32, Weak<Map>>,
}

/// The IDs `bpf_map_alloc_id` hands out: 1 up to `INT_MAX`, less 1.
const LAST_ID: u32 = i32::MAX as u32 - 1;

impl Ids {
    /// `bpf_map_alloc_id`: `idr_alloc_cyclic` from 1 to `INT_MAX`, the
    /// first free ID from where the last search ended, around to 1
    /// (`ENOSPC` with none free); the map made with it is published.
    fn publish(self: &Arc<Self>, make: impl FnOnce(u32) -> Map) -> Result<Arc<Map>, Errno> {
        let mut table = lock(&self.table);
        // Past the last ID the search starts again at 1.
        let start = table.next.max(1);
        let id = (start..=LAST_ID)
            .chain(1..start)
            .find(|id| !table.maps.contains_key(id))
            .ok_or(ENOSPC)?;
        let map = Arc::new(make(id));
        table.maps.insert(id, Arc::downgrade(&map));
        table.next = id + 1;
        Ok(map)
    }

    /// `idr_get_next`: the first ID from `id` on.
    fn next_from(&self, id: u32) -> Option<u32> {
        lock(&self.table).maps.range(id..).next().map(|(&id, _)| id)
    }

    /// `idr_find` and `__bpf_map_inc_not_zero`: the map of `id`, while it
    /// is there.
    fn find(&self, id: u32) -> Option<Arc<Map>> {
        lock(&self.table).maps.get(&id).and_then(Weak::upgrade)
    }
}

impl Drop for Map {
    /// `bpf_map_free_id`, as the last reference goes.
    fn drop(&mut self) {
        let mut table = lock(&self.ids.table);
        if table
            .maps
            .get(&self.id)
            .is_some_and(|map| map.strong_count() == 0)
        {
            table.maps.remove(&self.id);
        }
    }
}

/// The open file: Linux's `bpf-map`.
pub(crate) struct MapFile {
    map: Arc<Map>,
    /// `O_RDONLY`, `O_WRONLY` or `O_RDWR`, from `BPF_F_RDONLY` and
    /// `BPF_F_WRONLY`.
    access: u32,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
}

fn of(file: &Arc<dyn FileHandle>) -> Option<&MapFile> {
    file.as_any()?.downcast_ref::<MapFile>()
}

pub(crate) fn sys_bpf(c: &mut Context<'_>, a: [u64; 6]) -> Outcome {
    Outcome::Return(
        dispatch(c, a[0] as u32, a[1], a[2] as u32, a[3], a[4] as u32)
            .unwrap_or_else(Errno::to_syscall_return),
    )
}

/// A structure of a call of which this kernel knows the first `N` bytes,
/// however many of it the caller has: those it does not have are 0.
struct Given<const N: usize> {
    bytes: [u8; N],
    at: u64,
    size: usize,
}

impl<const N: usize> Given<N> {
    /// The one of `size` bytes at `at`. A caller may have a newer, longer
    /// one as long as it asks for nothing new in it: more than a page, or a
    /// byte past `N` that is not 0, is `E2BIG`. That comes before the
    /// `EFAULT` of the bytes that are known.
    fn read(c: &Context<'_>, at: u64, size: u32) -> Result<Self, Errno> {
        let size = size as usize;
        if size > PAGE_SIZE as usize {
            return Err(E2BIG);
        }
        let mut held = vec![0; size];
        let (known, newer) = held.split_at_mut(size.min(N));
        let read = |offset: usize, part: &mut [u8]| {
            let from = GuestAddr(at.wrapping_add(offset as u64));
            c.mem.read(from, part).map_err(|_| Errno::EFAULT)
        };
        if !newer.is_empty() {
            read(N, newer)?;
        }
        if newer.iter().any(|&b| b != 0) {
            return Err(E2BIG);
        }
        read(0, known)?;
        let mut bytes = [0; N];
        bytes[..known.len()].copy_from_slice(known);
        Ok(Given { bytes, at, size })
    }

    /// The address of the caller's 4-byte member at `offset`, if it has it.
    fn member(&self, offset: usize) -> Option<u64> {
        (offset + 4 <= self.size).then(|| self.at.wrapping_add(offset as u64))
    }
}

/// `struct bpf_common_attr`'s size without the padding at its end.
const COMMON_SIZE: usize = 20;

/// The places for a log that a call names: in the program's own attributes,
/// which only `BPF_PROG_LOAD` has, and in master's `struct bpf_common_attr`.
fn own_log(attr: &Given<ATTR_SIZE>) -> Place {
    Place {
        level: half(&attr.bytes, 24),
        size: half(&attr.bytes, 28),
        buf: word(&attr.bytes, 32),
        length_at: attr.member(140),
    }
}
fn common_log(common: &Given<COMMON_SIZE>) -> Place {
    Place {
        buf: word(&common.bytes, 0),
        size: half(&common.bytes, 8),
        level: half(&common.bytes, 12),
        length_at: common.member(16),
    }
}

/// `bpf(command, at, size)`, and the attributes common to every command at
/// `common_at`, of `common_size` bytes, where the command has master's
/// `BPF_COMMON_ATTRS`. What is wrong with either structure comes before the
/// command, the union's first. Linux 7.0 has no such flag, so a number with
/// it is no command there.
fn dispatch(
    c: &mut Context<'_>,
    command: u32,
    at: u64,
    size: u32,
    common_at: u64,
    common_size: u32,
) -> Result<u64, Errno> {
    let given = Given::<ATTR_SIZE>::read(c, at, size)?;
    let shared = if command & cmd::COMMON_ATTRS != 0 {
        common_log(&Given::read(c, common_at, common_size)?)
    } else {
        Place::default()
    };
    let attr = given.bytes;
    let command = command & !cmd::COMMON_ATTRS;
    match command {
        cmd::MAP_CREATE => create(c, &attr, &Log::among(&[shared])?),
        cmd::MAP_LOOKUP_ELEM => lookup(c, &attr),
        cmd::MAP_UPDATE_ELEM => update(c, &attr),
        cmd::MAP_DELETE_ELEM => delete(c, &attr),
        cmd::MAP_GET_NEXT_KEY => next_key(c, &attr),
        cmd::PROG_LOAD => {
            let log = Log::among(&[own_log(&given), shared])?;
            crate::bpf_prog::load(c, &attr, &log)
        }
        cmd::OBJ_PIN | cmd::OBJ_GET => {
            // BPF_OBJ_LAST_FIELD is path_fd.
            check_attr(&attr, 20)?;
            let object = if command == cmd::OBJ_PIN {
                crate::bpf_fs::pin
            } else {
                crate::bpf_fs::get
            };
            object(
                c,
                word(&attr, 0),
                half(&attr, 8),
                half(&attr, 12),
                half(&attr, 16),
            )
        }
        cmd::PROG_TEST_RUN => crate::bpf_test_run::test_run(c, &attr, at),
        cmd::MAP_LOOKUP_AND_DELETE_ELEM => lookup_and_delete(c, &attr),
        cmd::MAP_FREEZE => freeze(c, &attr),
        cmd::MAP_LOOKUP_BATCH
        | cmd::MAP_LOOKUP_AND_DELETE_BATCH
        | cmd::MAP_UPDATE_BATCH
        | cmd::MAP_DELETE_BATCH => batch(c, &attr, at, command),
        cmd::PROG_GET_NEXT_ID => next_id(c, &attr, at, |c, id| c.processes.bpf_progs.next_from(id)),
        cmd::MAP_GET_NEXT_ID => next_id(c, &attr, at, |c, id| c.processes.bpf_maps.next_from(id)),
        cmd::PROG_GET_FD_BY_ID => crate::bpf_prog::fd_by_id(c, &attr),
        cmd::MAP_GET_FD_BY_ID => fd_by_id(c, &attr),
        cmd::OBJ_GET_INFO_BY_FD => info(c, &attr, at),
        cmd::PROG_BIND_MAP => bind_map(c, &attr),
        command if command < cmd::MAX => Err(Errno::ENOSYS),
        _ => Err(Errno::EINVAL),
    }
}

/// `BPF_PROG_BIND_MAP`: the map of `map_fd` joins the program of
/// `prog_fd`'s maps (`bpf_prog_bind_map`), which keep it while the program
/// is there; one already among them stays as it is. `flags` must be 0
/// (`EINVAL`); the program's descriptor is checked before the map's, each
/// `EBADF` for no descriptor and `EINVAL` for another file.
fn bind_map(c: &mut Context<'_>, attr: &[u8]) -> Result<u64, Errno> {
    // BPF_PROG_BIND_MAP_LAST_FIELD is prog_bind_map.flags.
    check_attr(attr, 12)?;
    if half(attr, 8) != 0 {
        return Err(Errno::EINVAL);
    }
    let program = crate::bpf_prog::program(c, half(attr, 0))?;
    let (map, _, _) = map_of(c, half(attr, 4))?;
    program.bind(map);
    Ok(0)
}

/// `CHECK_ATTR`: the bytes past the command's last field are 0.
pub(crate) fn check_attr(attr: &[u8], end: usize) -> Result<(), Errno> {
    if attr[end..].iter().any(|&b| b != 0) {
        Err(Errno::EINVAL)
    } else {
        Ok(())
    }
}

/// `bpf_obj_name_cpy`: letters, digits, `_` and `.`, ending in a NUL
/// within the field (`EINVAL`).
pub(crate) fn name(field: &[u8]) -> Result<[u8; 16], Errno> {
    let mut name = [0; 16];
    let end = field.iter().position(|&b| b == 0).ok_or(Errno::EINVAL)?;
    if !field[..end]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
    {
        return Err(Errno::EINVAL);
    }
    name[..end].copy_from_slice(&field[..end]);
    Ok(name)
}

/// What a descriptor that must be one kind of BPF object is, for one that
/// is not: `EBADF` for no descriptor, `EINVAL` for another file
/// (`bpf_token_get_from_fd`, `btf_get_by_fd`).
fn not_an_object(c: &Context<'_>, fd: u32) -> Errno {
    match c.files.descriptor(u64::from(fd)) {
        Ok(_) => Errno::EINVAL,
        Err(e) => e,
    }
}

/// What `BPF_MAP_CREATE` asks for, as far as it says what the map holds.
/// `flags` are without `BPF_F_TOKEN_FD`.
#[derive(Clone, Copy)]
struct Wanted {
    kind: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    flags: u32,
    extra: u64,
    node: i32,
}

impl Wanted {
    /// Whether programs are kept to one way of access at most.
    fn one_program_access(&self) -> bool {
        let both = flag::RDONLY_PROG | flag::WRONLY_PROG;
        self.flags & both != both
    }
}

/// `BPF_MAP_CREATE`: says what is wrong with the attributes in `log`, whose
/// own error comes first, and only then gives the map an ID and a
/// descriptor. The access the flags ask of the descriptor is looked at in
/// between, so both ways at once are refused in silence (the test machines'
/// Linux 7.0 refuses them before the NUMA node and the type).
fn create(c: &mut Context<'_>, attr: &[u8], log: &Log) -> Result<u64, Errno> {
    let built = build(c, attr);
    let text = built.as_ref().err().map_or("", |r| &r.text).to_owned();
    let mut map = log.leave(c, &text, built.map_err(|r| r.errno))?;
    let access = file_access(map.flags)?;
    // The access is the descriptor's, not the map's.
    map.flags &= !(flag::RDONLY | flag::WRONLY);
    let ids = Arc::clone(&c.processes.bpf_maps);
    let map = ids.publish(|id| {
        map.id = id;
        map
    })?;
    new_fd(c, map, access)
}

/// `NUMA_NO_NODE`: any node's memory will do.
const NO_NODE: i32 = -1;

/// The NUMA node a map is asked to be on. `numa_node` counts only with
/// `BPF_F_NUMA_NODE`, and may say [`NO_NODE`] even then.
fn node_of(attr: &[u8]) -> i32 {
    if half(attr, 16) & flag::NUMA_NODE == 0 {
        return NO_NODE;
    }
    half(attr, 24).cast_signed()
}

/// The first thing wrong with the attributes of a map whatever its type
/// holds, as the log says it. All are `EINVAL`.
fn misfit(attr: &[u8]) -> Option<&'static str> {
    let kind = half(attr, 0);
    let (key_type, value_type, kernel_type) = (half(attr, 52), half(attr, 56), half(attr, 60));
    let faults = [
        // Past excl_prog_hash_size, the command's last member.
        (check_attr(attr, 92).is_err(), "Invalid attr.\n"),
        (
            kernel_type != 0 && kind != TYPE_STRUCT_OPS,
            "btf_vmlinux_value_type_id can only be used with struct_ops maps.\n",
        ),
        (
            kernel_type != 0 && (key_type, value_type) != (0, 0),
            "btf_vmlinux_value_type_id is mutually exclusive with btf_key_type_id and \
             btf_value_type_id.\n",
        ),
        (
            kernel_type == 0 && key_type != 0 && value_type == 0,
            "Invalid btf_value_type_id.\n",
        ),
        (
            word(attr, 64) != 0 && !TYPES_WITH_EXTRA.contains(&kind),
            "Invalid map_extra.\n",
        ),
        // There is one NUMA node, 0.
        (
            !matches!(node_of(attr), NO_NODE | 0),
            "Invalid numa_node.\n",
        ),
        (kind >= TYPE_MAX, "Invalid map_type.\n"),
    ];
    faults
        .into_iter()
        .find_map(|(wrong, text)| wrong.then_some(text))
}

/// A map of the attributes, with no ID yet, and the flags as asked for.
fn build(c: &mut Context<'_>, attr: &[u8]) -> Result<Map, Refusal> {
    if let Some(text) = misfit(attr) {
        return Err(Refusal::new(Errno::EINVAL, text));
    }
    let flags = half(attr, 16);
    let wanted = Wanted {
        kind: half(attr, 0),
        key_size: half(attr, 4),
        value_size: half(attr, 8),
        max_entries: half(attr, 12),
        flags: flags & !flag::TOKEN_FD,
        extra: word(attr, 64),
        node: node_of(attr),
    };
    fits_type(c, wanted)?;
    // A map offloaded to a device needs one that takes it: none does.
    if half(attr, 44) != 0 {
        return Err(Errno::EINVAL.into());
    }
    if flags & flag::TOKEN_FD != 0 {
        // No file is a BPF token.
        let errno = not_an_object(c, half(attr, 76));
        return Err(Refusal::new(errno, "Invalid map_token_fd.\n"));
    }
    let mut map = empty(c, wanted, half(attr, 20))?;
    // What the map is called and who may use it, once there is room for it.
    map.name = name(&attr[28..44]).map_err(|errno| Refusal::new(errno, "Invalid map_name.\n"))?;
    if attr[52..64].iter().any(|&b| b != 0) {
        // Types of its key and value, and no file is BTF.
        let errno = not_an_object(c, half(attr, 48));
        return Err(Refusal::new(errno, "Invalid btf_fd.\n"));
    }
    map.exclusive = match (word(attr, 80), half(attr, 88)) {
        (0, 0) => None,
        (0, _) => return Err(Refusal::new(Errno::EINVAL, BAD_HASH_SIZE)),
        (at, 32) => {
            let mut hash = [0; 32];
            c.mem
                .read(GuestAddr(at), &mut hash)
                .map_err(|_| Errno::EFAULT)?;
            Some(hash)
        }
        _ => return Err(Refusal::new(Errno::EINVAL, BAD_HASH_SIZE)),
    };
    Ok(map)
}

const BAD_HASH_SIZE: &str = "Invalid excl_prog_hash_size.\n";

/// Whether the map's type takes such sizes and flags.
fn fits_type(c: &Context<'_>, wanted: Wanted) -> Result<(), Errno> {
    let Wanted {
        kind,
        key_size,
        value_size,
        max_entries,
        flags,
        node,
        ..
    } = wanted;
    // The map type's `map_alloc_check`.
    match kind {
        TYPE_ARRAY | TYPE_ARRAY_OF_MAPS => {
            // fd_array_map_alloc_check: a value is a descriptor, and a
            // program reads or writes it either way.
            if kind == TYPE_ARRAY_OF_MAPS
                && (value_size != 4 || flags & (flag::RDONLY_PROG | flag::WRONLY_PROG) != 0)
            {
                return Err(Errno::EINVAL);
            }
            if max_entries == 0
                || key_size != 4
                || value_size == 0
                || flags & !flag::ARRAY != 0
                || !wanted.one_program_access()
            {
                return Err(Errno::EINVAL);
            }
            // Only an array is mapped or made an inner map's template.
            if kind != TYPE_ARRAY && flags & (flag::MMAPABLE | flag::INNER_MAP) != 0 {
                return Err(Errno::EINVAL);
            }
            if flags & flag::PRESERVE_ELEMS != 0 {
                return Err(Errno::EINVAL);
            }
            if value_size > i32::MAX as u32 {
                return Err(E2BIG);
            }
        }
        TYPE_HASH | TYPE_LRU_HASH | TYPE_HASH_OF_MAPS => {
            // fd_htab_map_alloc_check: a value is a descriptor.
            if kind == TYPE_HASH_OF_MAPS && value_size != 4 {
                return Err(Errno::EINVAL);
            }
            let lru = kind == TYPE_LRU_HASH;
            if flags & flag::ZERO_SEED != 0 && !c.process.credentials.capable(CAP_SYS_ADMIN) {
                return Err(Errno::EPERM);
            }
            if flags & !flag::HASH != 0 || !wanted.one_program_access() {
                return Err(Errno::EINVAL);
            }
            // BPF_F_NO_COMMON_LRU is for LRU maps only.
            if !lru && flags & flag::NO_COMMON_LRU != 0 {
                return Err(Errno::EINVAL);
            }
            // An LRU hash is always preallocated.
            if lru && flags & flag::NO_PREALLOC != 0 {
                return Err(ENOTSUPP);
            }
            // Lists of their own for each CPU are on no one NUMA node.
            if flags & flag::NO_COMMON_LRU != 0 && node != NO_NODE {
                return Err(Errno::EINVAL);
            }
            if max_entries == 0 || key_size == 0 || value_size == 0 {
                return Err(Errno::EINVAL);
            }
            // KMALLOC_MAX_SIZE, 4 MiB with SLUB on x86-64, less the largest
            // element's header, an LRU hash's, whatever the type.
            if u64::from(key_size) + u64::from(value_size) >= (1 << 22) - LRU_ELEMENT {
                return Err(E2BIG);
            }
        }
        // queue_stack_map_alloc_check, as Linux master has it, with its
        // check that the elements fit in 32 bits (7.0 does not check it).
        TYPE_QUEUE | TYPE_STACK => {
            if max_entries == 0
                || key_size != 0
                || value_size == 0
                || flags & !flag::QUEUE_STACK != 0
                || !wanted.one_program_access()
            {
                return Err(Errno::EINVAL);
            }
            if value_size > 1 << 22 || max_entries >= u32::MAX / value_size {
                return Err(E2BIG);
            }
        }
        // bloom_map_alloc_check; the rest it checks once allowed.
        TYPE_BLOOM_FILTER => {
            if value_size > 1 << 22 {
                return Err(E2BIG);
            }
        }
        // A trie has no `map_alloc_check`: `trie_alloc` checks it below.
        TYPE_LPM_TRIE => {}
        // No ops for it here.
        _ => return Err(Errno::EINVAL),
    }
    Ok(())
}

/// The map itself, with nothing in it and no name, where the caller may
/// make one of its type and the machine has room for it. `inner_fd` is the
/// template of the maps it holds, if it holds maps.
fn empty(c: &mut Context<'_>, wanted: Wanted, inner_fd: u32) -> Result<Map, Errno> {
    let Wanted {
        kind,
        key_size,
        value_size,
        max_entries,
        flags,
        extra: map_extra,
        node,
    } = wanted;
    if c.processes.sysctls.unprivileged_bpf_disabled() != 0 && !bpf_capable(c) {
        return Err(Errno::EPERM);
    }
    // The privileged map types, which need CAP_BPF even where any user
    // may make maps.
    if matches!(
        kind,
        TYPE_LRU_HASH | TYPE_LPM_TRIE | TYPE_QUEUE | TYPE_STACK | TYPE_BLOOM_FILTER
    ) && !bpf_capable(c)
    {
        return Err(Errno::EPERM);
    }
    // array_of_map_alloc and htab_of_map_alloc: the template of the maps
    // it holds, before the array or hash itself.
    let inner = if matches!(kind, TYPE_ARRAY_OF_MAPS | TYPE_HASH_OF_MAPS) {
        Some(template(c, inner_fd)?)
    } else {
        None
    };
    // array_map_alloc: without `bpf_bypass_spec_v1` (CAP_PERFMON) the
    // array is rounded up to a power of two, which may overflow.
    let bypass_spec = {
        let credentials = &c.process.credentials;
        credentials.capable(1 << 38) || credentials.capable(CAP_SYS_ADMIN)
    };
    if matches!(kind, TYPE_ARRAY | TYPE_ARRAY_OF_MAPS)
        && !bypass_spec
        && max_entries.checked_next_power_of_two().is_none()
    {
        return Err(E2BIG);
    }
    // bloom_map_alloc: no key, a value, entries, its flags, and the
    // number of hashes in map_extra's low four bits.
    if kind == TYPE_BLOOM_FILTER
        && (key_size != 0
            || value_size == 0
            || max_entries == 0
            || flags & !flag::BLOOM != 0
            || !wanted.one_program_access()
            || map_extra & !0xf != 0)
    {
        return Err(Errno::EINVAL);
    }
    // trie_alloc: entries, `BPF_F_NO_PREALLOC` (which it must have), its
    // flags, a key of a prefix length and 1 to 256 bytes, and a value of 1
    // byte up to what one `kmalloc` holds with the node and its data.
    if kind == TYPE_LPM_TRIE
        && (max_entries == 0
            || flags & flag::NO_PREALLOC == 0
            || flags & !flag::LPM != 0
            || !wanted.one_program_access()
            || !(LPM_KEY_MIN..=LPM_KEY_MAX).contains(&key_size)
            || value_size == 0
            || value_size > LPM_VALUE_MAX)
    {
        return Err(Errno::EINVAL);
    }
    let cpus = c.host.cpu_count().clamp(1, 8192) as u64;
    let max_entries = entries(kind, max_entries, flags, cpus);
    allocate(
        kind,
        value_size,
        key_size,
        max_entries,
        flags,
        bypass_spec,
        cpus,
    )?;
    if kind == TYPE_BLOOM_FILTER {
        area(bloom_size(max_entries, map_extra))?;
    }
    let mut seed = [0; 4];
    if kind == TYPE_BLOOM_FILTER && flags & flag::ZERO_SEED == 0 {
        c.host.random_bytes(&mut seed).map_err(|_| ENOMEM)?;
    }
    Ok(Map {
        kind,
        key_size,
        value_size,
        max_entries,
        flags,
        extra: map_extra,
        node,
        name: [0; 16],
        id: 0,
        ids: Arc::clone(&c.processes.bpf_maps),
        cpus,
        frozen: AtomicBool::new(false),
        writable_mappings: Mutex::new(0),
        exclusive: None,
        sha: Mutex::new([0; 32]),
        bypass_spec: bypass_spec && matches!(kind, TYPE_ARRAY | TYPE_ARRAY_OF_MAPS),
        inner,
        elements: Mutex::new(if kind == TYPE_BLOOM_FILTER {
            Elements::Bloom(bloom(max_entries, map_extra, u32::from_le_bytes(seed)))
        } else {
            elements(kind, key_size, max_entries, flags, cpus)
        }),
    })
}

/// A new bloom filter's bits, none set.
fn bloom(max_entries: u32, extra: u64, seed: u32) -> Bloom {
    let hashes = match extra as u32 & 0xf {
        0 => 5,
        n => n,
    };
    Bloom {
        mask: Bloom::mask(max_entries, hashes),
        seed,
        hashes,
        set: std::collections::BTreeSet::new(),
    }
}

/// `sizeof(struct bpf_bloom_filter)` on x86-64, as Linux master has it: its
/// `struct bpf_map` ([`MAP_SIZE`]), `bitset_mask`,
/// `hash_seed` and `nr_hash_funcs`, rounded up to the bit array's 8-byte
/// words.
const BLOOM_HEADER: u64 = (MAP_SIZE + 12).next_multiple_of(8);

/// A bloom filter's header and bit array in whole 8-byte words, as
/// `bloom_map_alloc` makes it and `bloom_map_mem_usage` counts it.
fn bloom_size(max_entries: u32, extra: u64) -> u64 {
    let filter = bloom(max_entries, extra, 0);
    BLOOM_HEADER + (u64::from(filter.mask) + 1).div_ceil(64) * 8
}

/// A new map's elements: none.
fn elements(kind: u32, key_size: u32, max_entries: u32, flags: u32, cpus: u64) -> Elements {
    match kind {
        TYPE_ARRAY if flags & flag::MMAPABLE != 0 => Elements::Array(Values::Pages(Pages::new())),
        TYPE_ARRAY => Elements::Array(Values::Cells(BTreeMap::new())),
        TYPE_ARRAY_OF_MAPS | TYPE_HASH_OF_MAPS => Elements::Maps(BTreeMap::new()),
        TYPE_LPM_TRIE => Elements::Trie(Box::new(Trie::new(key_size, max_entries))),
        TYPE_QUEUE | TYPE_STACK => Elements::Queue(std::collections::VecDeque::new()),
        TYPE_LRU_HASH => Elements::Lru(Box::new(Lru::new(
            max_entries,
            cpus,
            flags & flag::NO_COMMON_LRU != 0,
        ))),
        _ => Elements::Hash(BTreeMap::new()),
    }
}

/// The entries a map has: an LRU hash with lists for each CPU gives each
/// as many, rounded up to a multiple of the CPUs (down where that would
/// not fit), as `htab_map_alloc` makes it.
fn entries(kind: u32, max_entries: u32, flags: u32, cpus: u64) -> u32 {
    if kind != TYPE_LRU_HASH || flags & flag::NO_COMMON_LRU == 0 {
        return max_entries;
    }
    let cpus = cpus as u32;
    match max_entries.checked_next_multiple_of(cpus) {
        Some(up) => up,
        None => max_entries - max_entries % cpus,
    }
}

/// `bpf_map_new_fd`: a descriptor of the map, close-on-exec.
fn new_fd(c: &mut Context<'_>, map: Arc<Map>, access: u32) -> Result<u64, Errno> {
    c.files
        .install(
            Arc::new(MapFile {
                map,
                access,
                status: Default::default(),
            }),
            true,
            c.group.nofile(),
        )
        .map(u64::from)
}

/// `bpf_map_meta_alloc`: the template of the map of `fd` (`EBADF` for no
/// descriptor, `EINVAL` for one of no map), which is no map of maps
/// (`EINVAL`: one level alone) and not exclusive to a program
/// (`ENOTSUPP`); every other type here has a `map_meta_equal`.
///
/// The exclusive map's `ENOTSUPP`, here and in [`inner_of`], is Linux
/// master's; the test machines' Linux 7.0 takes one.
fn template(c: &Context<'_>, fd: u32) -> Result<Template, Errno> {
    let (map, _, _) = map_of(c, fd)?;
    if map.inner.is_some() {
        return Err(Errno::EINVAL);
    }
    if map.exclusive.is_some() {
        return Err(ENOTSUPP);
    }
    Ok(Template::of(&map))
}

/// `bpf_map_fd_get_ptr`: the map of the descriptor in `value`, which must
/// fit the template (`EINVAL`).
fn inner_of(c: &Context<'_>, template: &Template, value: &[u8]) -> Result<Arc<Map>, Errno> {
    let (map, _, _) = map_of(c, index(value))?;
    if map.exclusive.is_some() {
        return Err(ENOTSUPP);
    }
    if !template.fits(&map) {
        return Err(Errno::EINVAL);
    }
    Ok(map)
}

/// `BPF_MAP_UPDATE_ELEM` of a value, from the syscall or a batch: a map of
/// maps takes the map of a descriptor, the others the bytes.
fn update_value(
    c: &Context<'_>,
    map: &Map,
    key: &[u8],
    value: Vec<u8>,
    flags: u64,
) -> Result<(), Errno> {
    let Some(template) = &map.inner else {
        return map.set(key, value, flags);
    };
    if map.kind == TYPE_ARRAY_OF_MAPS {
        // bpf_fd_array_map_update_elem: `BPF_ANY` alone, and an index in
        // range, before the descriptor.
        if flags != 0 {
            return Err(Errno::EINVAL);
        }
        if index(key) >= map.max_entries {
            return Err(E2BIG);
        }
        let inner = inner_of(c, template, &value)?;
        return map.hold(key, inner, flags);
    }
    // bpf_fd_htab_map_update_elem: the descriptor, then the flags.
    let inner = inner_of(c, template, &value)?;
    if flags > EXIST {
        return Err(Errno::EINVAL);
    }
    map.hold(key, inner, flags)
}

/// `sizeof(struct bpf_array)` before the values on x86-64, 304 bytes in
/// Linux master: its `struct bpf_map` ([`MAP_SIZE`]), `elem_size`,
/// `index_mask` and `aux`. The test machines' kernel, Ubuntu's Linux 7.0,
/// has 312.
const ARRAY_HEADER: u64 = MAP_SIZE + 16;
/// `sizeof(struct bpf_htab)` on x86-64, as Linux master has it since
/// 1cd28b5354ab, without the per-CPU counter (7.0's is 896). It is the number
/// v7.4-rc7 counts, with this [`MAP_SIZE`], not one worked out from it, so a change
/// there stops the build until it is measured again.
const HASH_HEADER: u64 = 832;
const _: () = assert!(
    MAP_SIZE == 288,
    "HASH_HEADER was checked with this MAP_SIZE: check sizeof(struct bpf_htab) again"
);
/// What an element has before its key on x86-64, as Linux master has it: its
/// links alone, with its hash too if the key is longer than a word, and an
/// LRU hash's with its node of the lists as well (26c9dc906692,
/// 0d0421c96f67). 7.0 gives every element the last.
const HASH_ELEMENT: u64 = 16;
const HASHED_ELEMENT: u64 = 24;
const LRU_ELEMENT: u64 = 48;
/// `sizeof(struct bucket)`.
const BUCKET: u64 = 16;
/// `sizeof(struct llist_node)` and `sizeof(struct htab_elem *)`.
const POINTER: u64 = 8;
/// `totalram_pages()`: the memory `sysinfo` reports, in pages.
const RAM_PAGES: u64 = crate::syscalls::SYSINFO_RAM / PAGE_SIZE;

/// A trie's key: the prefix length and 1 to `LPM_DATA_SIZE_MAX` (256)
/// bytes.
const LPM_KEY_MIN: u32 = bpf_trie::PREFIX as u32 + 1;
const LPM_KEY_MAX: u32 = bpf_trie::PREFIX as u32 + 256;
/// `sizeof(struct lpm_trie_node)` on x86-64, before its data: two child
/// pointers, the prefix length and the flags; the same in Linux 7.0 and
/// master.
const LPM_NODE: u64 = 24;
/// `LPM_VAL_SIZE_MAX`: `KMALLOC_MAX_SIZE` (4 MiB with SLUB on x86-64) less
/// the most data and the node.
const LPM_VALUE_MAX: u32 = (1 << 22) - 256 - LPM_NODE as u32;

/// `sizeof(struct bpf_queue_stack)` on x86-64, as Linux master has it: its
/// `struct bpf_map` ([`MAP_SIZE`]), its lock, `head`, `tail` and `size`.
const QUEUE_HEADER: u64 = MAP_SIZE + 16;

/// A queue's or stack's header and its `max_entries + 1` slots, as
/// `queue_stack_map_alloc` makes them and `queue_stack_map_mem_usage`
/// counts them.
fn queue_size(max_entries: u32, value_size: u32) -> u64 {
    QUEUE_HEADER + (u64::from(max_entries) + 1) * u64::from(value_size)
}

/// `bpf_map_area_alloc`: `vmalloc` takes no more pages than the machine
/// has (`ENOMEM`). The memory is not taken here until it is written.
fn area(size: u64) -> Result<(), Errno> {
    if size / PAGE_SIZE > RAM_PAGES {
        Err(ENOMEM)
    } else {
        Ok(())
    }
}

/// `round_up(size, 8)`, the room a key or value takes.
fn round8(size: u32) -> u64 {
    u64::from(size).next_multiple_of(8)
}

/// A hash's buckets: `roundup_pow_of_two(max_entries)`.
fn buckets(max_entries: u32) -> u64 {
    u64::from(max_entries).next_power_of_two()
}

/// The room an element of a hash of type `kind` takes.
fn hash_element(kind: u32, key_size: u32, value_size: u32) -> u64 {
    let header = match kind {
        TYPE_LRU_HASH => LRU_ELEMENT,
        _ if key_size > 8 => HASHED_ELEMENT,
        _ => HASH_ELEMENT,
    };
    header + round8(key_size) + round8(value_size)
}

/// An array's header and values, as `array_map_alloc` sizes them and
/// `array_map_mem_usage` counts them: a mappable one page-aligned.
fn array_size(entries: u64, value_size: u32, flags: u32) -> u64 {
    let values = entries * round8(value_size);
    if flags & flag::MMAPABLE != 0 {
        ARRAY_HEADER.next_multiple_of(PAGE_SIZE) + values.next_multiple_of(PAGE_SIZE)
    } else {
        ARRAY_HEADER + values
    }
}

/// The map type's `map_alloc`, for what it takes from the machine's memory:
/// an array all its values (rounded up to a power of two of them without
/// `bpf_bypass_spec_v1`), a hash its buckets (more than 2^31 entries, or
/// buckets past `U32_MAX` bytes, `E2BIG`) and, preallocated, every element
/// and one spare a CPU (an LRU hash none).
fn allocate(
    kind: u32,
    value_size: u32,
    key_size: u32,
    max_entries: u32,
    flags: u32,
    bypass_spec: bool,
    cpus: u64,
) -> Result<(), Errno> {
    if matches!(kind, TYPE_QUEUE | TYPE_STACK) {
        return area(queue_size(max_entries, value_size));
    }
    // A trie takes its nodes as elements come, and only its header first.
    if kind == TYPE_LPM_TRIE {
        return Ok(());
    }
    // A bloom filter is its bit array alone, which `create` sizes from
    // `map_extra`: no buckets or elements, and no limit of 2^31 entries.
    if kind == TYPE_BLOOM_FILTER {
        return Ok(());
    }
    if matches!(kind, TYPE_ARRAY | TYPE_ARRAY_OF_MAPS) {
        let entries = if bypass_spec {
            u64::from(max_entries)
        } else {
            buckets(max_entries)
        };
        return area(array_size(entries, value_size, flags));
    }
    if max_entries > 1 << 31 {
        return Err(E2BIG);
    }
    let buckets = buckets(max_entries);
    if buckets > u64::from(u32::MAX) / BUCKET {
        return Err(E2BIG);
    }
    area(buckets * BUCKET)?;
    if flags & flag::NO_PREALLOC == 0 {
        // An LRU hash and a hash of maps have no spare elements
        // (`htab_has_extra_elems`).
        let spares = if matches!(kind, TYPE_LRU_HASH | TYPE_HASH_OF_MAPS) {
            0
        } else {
            cpus
        };
        area(hash_element(kind, key_size, value_size) * (u64::from(max_entries) + spares))?;
    }
    Ok(())
}

/// `BPF_MAP_GET_NEXT_ID` and `BPF_PROG_GET_NEXT_ID`: the first ID past
/// `start_id` that `next_from` finds from an ID on (`bpf_obj_get_next_id`),
/// for `CAP_SYS_ADMIN` alone.
fn next_id(
    c: &mut Context<'_>,
    attr: &[u8],
    at: u64,
    next_from: fn(&Context<'_>, u32) -> Option<u32>,
) -> Result<u64, Errno> {
    let start = half(attr, 0);
    // BPF_OBJ_GET_NEXT_ID_LAST_FIELD is next_id.
    check_attr(attr, 8)?;
    if start >= i32::MAX as u32 {
        return Err(Errno::EINVAL);
    }
    if !c.process.credentials.capable(CAP_SYS_ADMIN) {
        return Err(Errno::EPERM);
    }
    let next = next_from(c, start + 1).ok_or(Errno::ENOENT)?;
    write(c, at.wrapping_add(4), &next.to_le_bytes())?;
    Ok(0)
}

/// `BPF_MAP_GET_FD_BY_ID`: a new descriptor of the map with `map_id`, open
/// as `open_flags` asks (`bpf_map_get_fd_by_id`), for `CAP_SYS_ADMIN`
/// alone.
fn fd_by_id(c: &mut Context<'_>, attr: &[u8]) -> Result<u64, Errno> {
    let (id, open_flags) = (half(attr, 0), half(attr, 8));
    // BPF_MAP_GET_FD_BY_ID_LAST_FIELD is open_flags.
    check_attr(attr, 12)?;
    if open_flags & !(flag::RDONLY | flag::WRONLY) != 0 {
        return Err(Errno::EINVAL);
    }
    if !c.process.credentials.capable(CAP_SYS_ADMIN) {
        return Err(Errno::EPERM);
    }
    let access = file_access(open_flags)?;
    let map = c.processes.bpf_maps.find(id).ok_or(Errno::ENOENT)?;
    new_fd(c, map, access)
}

/// `bpf_get_file_flag`: the access `BPF_F_RDONLY` and `BPF_F_WRONLY` ask
/// for, not both (`EINVAL`).
pub(crate) fn file_access(flags: u32) -> Result<u32, Errno> {
    match (flags & flag::RDONLY != 0, flags & flag::WRONLY != 0) {
        (true, true) => Err(Errno::EINVAL),
        (true, false) => Ok(O_RDONLY),
        (false, true) => Ok(O_WRONLY),
        (false, false) => Ok(O_RDWR),
    }
}

/// The map of descriptor `fd`, whatever its access, or its program, as a
/// pin holds it (`bpf_fd_probe_obj`); `None` for no descriptor or one of
/// neither.
pub(crate) fn pinnable(c: &Context<'_>, fd: u32) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
    if let Ok((map, _, _)) = map_of(c, fd) {
        return Some(map);
    }
    Some(crate::bpf_prog::program(c, fd).ok()?)
}

/// A new descriptor of the pinned `map` with `access` (`bpf_map_new_fd`).
pub(crate) fn map_fd(c: &mut Context<'_>, map: Arc<Map>, access: u32) -> Result<u64, Errno> {
    new_fd(c, map, access)
}

/// `__bpf_map_get`: `EBADF` for no descriptor, `EINVAL` for one that is
/// no map; with whether it may be read and written (`map_get_sys_perms`:
/// a frozen map is not written through any).
fn map_of(c: &Context<'_>, fd: u32) -> Result<(Arc<Map>, bool, bool), Errno> {
    let file = c.files.descriptor(u64::from(fd))?.file;
    let map_file = of(&file).ok_or(Errno::EINVAL)?;
    let map = Arc::clone(&map_file.map);
    let readable = map_file.access != O_WRONLY;
    let writable = map_file.access != O_RDONLY && !map.frozen.load(Ordering::SeqCst);
    Ok((map, readable, writable))
}

/// `__bpf_map_get` for a program's BPF_LD_IMM64: the map of `fd` (`EBADF`
/// for no descriptor, `EINVAL` for one of no map), whatever the
/// descriptor's mode, with what the verifier needs of it.
pub(crate) fn program_map(
    c: &Context<'_>,
    fd: u32,
) -> Result<(Arc<Map>, crate::bpf_verifier::MapShape), Errno> {
    let (map, _, _) = map_of(c, fd)?;
    let shape = crate::bpf_verifier::MapShape {
        id: map.id,
        kind: map.kind,
        key_size: map.key_size,
        value_size: map.value_size,
        max_entries: map.max_entries,
        flags: map.flags,
        exclusive: map.exclusive,
        bypass_spec: map.bypass_spec,
        inner: map.inner.map(|t| crate::bpf_verifier::InnerShape {
            kind: t.kind,
            key_size: t.key_size,
            value_size: t.value_size,
            max_entries: t.max_entries,
            flags: t.flags,
            bypass_spec: t.bypass_spec,
        }),
    };
    Ok((map, shape))
}

/// `bpf_map_check_op_flags`: flags in the low half past `allowed`, a lock
/// no map here has, a high half without `BPF_F_CPU`, and the CPU flags of
/// a map that is not per CPU are `EINVAL`.
fn check_op_flags(flags: u64, allowed: u64) -> Result<(), Errno> {
    if flags as u32 as u64 & !allowed != 0
        || flags & F_LOCK != 0
        || flags & F_CPU == 0 && flags >> 32 != 0
        || flags & (F_CPU | F_ALL_CPUS) != 0
    {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// The address of element `i` of `size` bytes from `base`, wrapping as a
/// guest's pointer may: an address that wraps is not mapped, so its copy is
/// `EFAULT`.
fn element(base: u64, i: u64, size: u64) -> u64 {
    base.wrapping_add(i.wrapping_mul(size))
}

/// `len` bytes of the caller's memory at `at`, `EFAULT` for any that cannot
/// be read; the range is checked before anything is allocated for it, so
/// that a large size with no memory behind it costs nothing.
fn read_bytes(c: &Context<'_>, at: u64, len: u32) -> Result<Vec<u8>, Errno> {
    let len = len as usize;
    c.copy_checked(at, len, false)?;
    let mut bytes = vec![0; len];
    c.mem
        .read(GuestAddr(at), &mut bytes)
        .map_err(|_| Errno::EFAULT)?;
    Ok(bytes)
}

/// `__bpf_copy_key`'s copy of a key (`EFAULT` for one that cannot be
/// read); a caller that takes no key for a null pointer checks for it. A
/// map without keys (a queue's or stack's) takes only a null one
/// (`EINVAL`).
fn read_key(c: &Context<'_>, map: &Map, at: u64) -> Result<Vec<u8>, Errno> {
    if map.key_size == 0 {
        return if at == 0 {
            Ok(Vec::new())
        } else {
            Err(Errno::EINVAL)
        };
    }
    read_bytes(c, at, map.key_size)
}

fn read_value(c: &Context<'_>, map: &Map, at: u64) -> Result<Vec<u8>, Errno> {
    read_bytes(c, at, map.value_size)
}

fn index(key: &[u8]) -> u32 {
    u32::from_le_bytes(key[..4].try_into().unwrap_or([0; 4]))
}

impl Map {
    /// Its ID (`map->id`).
    pub(crate) fn id(&self) -> u32 {
        self.id
    }
    fn elements(&self) -> MutexGuard<'_, Elements> {
        lock(&self.elements)
    }
    /// Where a mappable array's `i`th value starts in its pages
    /// (`array->elem_size` apart).
    fn value_at(&self, i: u32) -> u64 {
        u64::from(i) * round8(self.value_size)
    }
    /// A hash or an LRU hash, which share their batch and delete commands.
    fn hashed(&self) -> bool {
        matches!(self.kind, TYPE_HASH | TYPE_LRU_HASH)
    }
    /// Whether it holds `key`: `ENOENT` for an index past an array's end
    /// and a key a hash does not hold.
    fn holds(&self, key: &[u8]) -> Result<(), Errno> {
        let held = match &*self.elements() {
            Elements::Array(_) => index(key) < self.max_entries,
            Elements::Hash(values) => values.contains_key(key),
            Elements::Lru(lru) => lru.table.contains_key(key),
            Elements::Trie(trie) => trie.lookup(key).is_some(),
            Elements::Queue(values) => !values.is_empty(),
            Elements::Bloom(_) => true,
            Elements::Maps(maps) => maps.contains_key(key),
        };
        if held { Ok(()) } else { Err(Errno::ENOENT) }
    }
    /// `map_lookup_elem` of the map's type: `ENOENT` for none.
    fn get(&self, key: &[u8]) -> Result<Vec<u8>, Errno> {
        match &*self.elements() {
            Elements::Array(values) => {
                let i = index(key);
                if i >= self.max_entries {
                    return Err(Errno::ENOENT);
                }
                Ok(match values {
                    Values::Cells(values) => values
                        .get(&i)
                        .map_or_else(|| vec![0; self.value_size as usize], copy),
                    Values::Pages(pages) => {
                        let mut value = vec![0; self.value_size as usize];
                        pages.load(self.value_at(i), &mut value);
                        value
                    }
                })
            }
            Elements::Hash(values) => values.get(key).map(copy).ok_or(Errno::ENOENT),
            // As `htab_lru_map_lookup_elem_sys`, which leaves the
            // reference alone.
            Elements::Lru(lru) => lru.get(key).map(copy).ok_or(Errno::ENOENT),
            // `trie_lookup_elem`: the longest prefix that holds the key.
            Elements::Trie(trie) => trie.lookup(key).map(copy).ok_or(Errno::ENOENT),
            // `map_peek_elem`: a queue's oldest, a stack's newest.
            Elements::Queue(values) => if self.kind == TYPE_QUEUE {
                values.front()
            } else {
                values.back()
            }
            .cloned()
            .ok_or(Errno::ENOENT),
            // A bloom filter is looked up by its value, not a key.
            Elements::Bloom(_) => Err(Errno::EINVAL),
            // `bpf_map_fd_sys_lookup_elem`: the ID of the map it holds.
            Elements::Maps(maps) => maps
                .get(key)
                .map(|map| map.id.to_le_bytes().to_vec())
                .ok_or(Errno::ENOENT),
        }
    }
    /// `map_pop_elem`: a queue's oldest or a stack's newest, taken out.
    fn pop(&self) -> Result<Vec<u8>, Errno> {
        let mut elements = self.elements();
        let Elements::Queue(values) = &mut *elements else {
            return Err(ENOTSUPP);
        };
        if self.kind == TYPE_QUEUE {
            values.pop_front()
        } else {
            values.pop_back()
        }
        .ok_or(Errno::ENOENT)
    }
    /// `map_update_elem` of the map's type, from the syscall or a program:
    /// `BPF_F_LOCK`, which the syscall refuses first, is `EINVAL` where
    /// each type finds that the map has no spin lock (none here has).
    fn set(&self, key: &[u8], value: Vec<u8>, flags: u64) -> Result<(), Errno> {
        let mode = flags & !F_LOCK;
        if mode > EXIST {
            return Err(Errno::EINVAL);
        }
        let locked = flags & F_LOCK != 0;
        match &mut *self.elements() {
            // `array_map_update_elem` writes the element in place.
            Elements::Array(values) => {
                let i = index(key);
                if i >= self.max_entries {
                    return Err(E2BIG);
                }
                if mode == NOEXIST {
                    return Err(Errno::EEXIST);
                }
                if locked {
                    return Err(Errno::EINVAL);
                }
                match values {
                    Values::Cells(values) => match values.get(&i) {
                        Some(held) => lock(held).copy_from_slice(&value),
                        None => {
                            values.insert(i, cell(value));
                        }
                    },
                    Values::Pages(pages) => Values::store(pages, self.value_at(i), &value),
                }
            }
            Elements::Hash(values) => {
                if locked {
                    return Err(Errno::EINVAL);
                }
                let present = values.contains_key(key);
                if present && mode == NOEXIST {
                    return Err(Errno::EEXIST);
                }
                if !present && mode == EXIST {
                    return Err(Errno::ENOENT);
                }
                if !present && values.len() >= self.max_entries as usize {
                    return Err(E2BIG);
                }
                values.insert(key.to_vec(), cell(value));
            }
            // `htab_lru_map_update_elem` takes no flag past `BPF_EXIST`.
            Elements::Lru(lru) => {
                if locked {
                    return Err(Errno::EINVAL);
                }
                lru.update(key, cell(value), mode)?;
            }
            // `trie_update_elem` takes no flag past `BPF_EXIST`, so
            // `BPF_F_LOCK` is `EINVAL` there first.
            Elements::Trie(trie) => trie.update(key, cell(value), flags)?,
            // `queue_stack_map_push_elem`: `BPF_EXIST` makes room in a full
            // one by giving up the oldest; `BPF_NOEXIST` is not for it.
            Elements::Queue(values) => {
                if mode == NOEXIST || locked {
                    return Err(Errno::EINVAL);
                }
                if values.len() >= self.max_entries as usize {
                    if mode != EXIST {
                        return Err(E2BIG);
                    }
                    values.pop_front();
                }
                values.push_back(value);
            }
            // `bloom_map_push_elem`: `BPF_ANY` alone.
            Elements::Bloom(bloom) => {
                if flags != 0 {
                    return Err(Errno::EINVAL);
                }
                bloom.push(&value);
            }
            // A map of maps takes maps, which [`update_value`] finds from
            // their descriptors; a program cannot update one.
            Elements::Maps(_) => return Err(Errno::EINVAL),
        }
        Ok(())
    }
    /// Puts `inner` at `key` of a map of maps, in place of the map there:
    /// a hash's flags are checked as `htab_map_update_elem_in_place`
    /// checks them, and it holds no more than `max_entries` (`E2BIG`).
    fn hold(&self, key: &[u8], inner: Arc<Map>, mode: u64) -> Result<(), Errno> {
        let mut elements = self.elements();
        let Elements::Maps(maps) = &mut *elements else {
            return Err(Errno::EINVAL);
        };
        if self.kind == TYPE_HASH_OF_MAPS {
            let present = maps.contains_key(key);
            if present && mode == NOEXIST {
                return Err(Errno::EEXIST);
            }
            if !present && mode == EXIST {
                return Err(Errno::ENOENT);
            }
            if !present && maps.len() >= self.max_entries as usize {
                return Err(E2BIG);
            }
        }
        let old = maps.insert(key.to_vec(), inner);
        // The map given up goes once the lock is let go.
        drop(elements);
        drop(old);
        Ok(())
    }
    /// `map_delete_elem`: an array's elements cannot be (`EINVAL`).
    fn remove(&self, key: &[u8]) -> Result<Vec<u8>, Errno> {
        match &mut *self.elements() {
            Elements::Array(_) => Err(Errno::EINVAL),
            Elements::Hash(values) => values
                .remove(key)
                .map(|value| copy(&value))
                .ok_or(Errno::ENOENT),
            Elements::Lru(lru) => lru.delete(key),
            Elements::Trie(trie) => trie.delete(key).map(|value| copy(&value)),
            Elements::Queue(_) => Err(Errno::EINVAL),
            Elements::Bloom(_) => Err(EOPNOTSUPP),
            // `fd_array_map_delete_elem` (an index past the end is `E2BIG`)
            // and `htab_map_delete_elem`.
            Elements::Maps(maps) => {
                if self.kind == TYPE_ARRAY_OF_MAPS && index(key) >= self.max_entries {
                    return Err(E2BIG);
                }
                maps.remove(key)
                    .map(|map| map.id.to_le_bytes().to_vec())
                    .ok_or(Errno::ENOENT)
            }
        }
    }
    /// `map_get_next_key`: the first key after `key`, or the first of all
    /// for none, or (in a hash and a trie) for a key it does not hold;
    /// `ENOENT` past the last.
    fn next(&self, key: Option<&[u8]>) -> Result<Vec<u8>, Errno> {
        match &*self.elements() {
            Elements::Maps(maps) if self.kind == TYPE_HASH_OF_MAPS => next_in(maps, key),
            // `bpf_array_get_next_key`, whatever the indexes hold.
            Elements::Array(_) | Elements::Maps(_) => {
                let i = key.map_or(u32::MAX, index);
                if i >= self.max_entries {
                    return Ok(0u32.to_le_bytes().to_vec());
                }
                if i == self.max_entries - 1 {
                    return Err(Errno::ENOENT);
                }
                Ok((i + 1).to_le_bytes().to_vec())
            }
            Elements::Lru(lru) => next_in(&lru.table, key),
            Elements::Hash(values) => next_in(values, key),
            Elements::Trie(trie) => trie.next(key),
            Elements::Queue(_) => Err(Errno::EINVAL),
            Elements::Bloom(_) => Err(EOPNOTSUPP),
        }
    }
    /// The keys and values it holds: a hash's and an LRU hash's by key, a
    /// trie's in the order of its next keys.
    #[cfg(test)]
    fn held(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        match &*self.elements() {
            Elements::Hash(values) => values.iter().map(|(k, v)| (k.clone(), copy(v))).collect(),
            Elements::Lru(lru) => lru
                .table
                .keys()
                .filter_map(|k| Some((k.clone(), copy(lru.get(k)?))))
                .collect(),
            Elements::Trie(trie) => trie.held().into_iter().map(|(k, v)| (k, copy(v))).collect(),
            Elements::Maps(maps) => maps
                .iter()
                .map(|(k, map)| (k.clone(), map.id.to_le_bytes().to_vec()))
                .collect(),
            Elements::Array(_) | Elements::Queue(_) | Elements::Bloom(_) => Vec::new(),
        }
    }
    /// The elements from the `start`th, up to `max` of them, by key, taken
    /// out with `delete`, and how many are left: all under one lock, as
    /// Linux deletes them under the bucket's, so that no other thread takes
    /// one between.
    fn take(&self, start: usize, max: usize, delete: bool) -> (Vec<Pair>, usize) {
        let mut elements = self.elements();
        let chosen: Vec<Vec<u8>> = match &*elements {
            Elements::Hash(values) => values.keys().skip(start).take(max).cloned().collect(),
            Elements::Lru(lru) => lru.table.keys().skip(start).take(max).cloned().collect(),
            Elements::Maps(maps) => maps.keys().skip(start).take(max).cloned().collect(),
            Elements::Array(_) | Elements::Trie(_) | Elements::Queue(_) | Elements::Bloom(_) => {
                Vec::new()
            }
        };
        let mut given_up = Vec::new();
        let mut taken = Vec::with_capacity(chosen.len());
        for key in chosen {
            let value = match &mut *elements {
                Elements::Hash(values) if delete => values.remove(&key).map(|value| copy(&value)),
                Elements::Hash(values) => values.get(&key).map(copy),
                Elements::Lru(lru) if delete => lru.delete(&key).ok(),
                Elements::Lru(lru) => lru.get(&key).map(copy),
                Elements::Maps(maps) if delete => maps.remove(&key).map(|map| {
                    let id = map.id.to_le_bytes().to_vec();
                    given_up.push(map);
                    id
                }),
                Elements::Maps(maps) => maps.get(&key).map(|map| map.id.to_le_bytes().to_vec()),
                Elements::Array(_)
                | Elements::Trie(_)
                | Elements::Queue(_)
                | Elements::Bloom(_) => None,
            };
            if let Some(value) = value {
                taken.push((key, value));
            }
        }
        let left = match &*elements {
            Elements::Hash(values) => values.len(),
            Elements::Lru(lru) => lru.table.len(),
            Elements::Maps(maps) => maps.len(),
            Elements::Array(_) | Elements::Trie(_) | Elements::Queue(_) | Elements::Bloom(_) => 0,
        };
        drop(elements);
        drop(given_up);
        (taken, left)
    }
    /// How many keys it holds.
    fn len(&self) -> usize {
        match &*self.elements() {
            Elements::Hash(values) => values.len(),
            Elements::Lru(lru) => lru.table.len(),
            Elements::Trie(trie) => trie.len() as usize,
            Elements::Maps(maps) if self.kind == TYPE_HASH_OF_MAPS => maps.len(),
            Elements::Array(_) | Elements::Maps(_) | Elements::Queue(_) | Elements::Bloom(_) => 0,
        }
    }
    /// The memory it takes, as `bpf_map_memory_usage` counts it: an array's
    /// header and values, a hash's header, buckets and elements, all of
    /// them and one spare a CPU with a pointer to it when preallocated (an
    /// LRU hash's all of them alone), or those it holds with a list node
    /// each when not.
    fn memory(&self) -> u64 {
        if matches!(self.kind, TYPE_ARRAY | TYPE_ARRAY_OF_MAPS) {
            return array_size(u64::from(self.max_entries), self.value_size, self.flags);
        }
        if matches!(self.kind, TYPE_QUEUE | TYPE_STACK) {
            return queue_size(self.max_entries, self.value_size);
        }
        if self.kind == TYPE_BLOOM_FILTER {
            return bloom_size(self.max_entries, self.extra);
        }
        // `trie_mem_usage`: its elements' nodes, with their data and value,
        // and nothing for its header or intermediate nodes.
        if self.kind == TYPE_LPM_TRIE {
            let node = LPM_NODE + u64::from(self.key_size) - bpf_trie::PREFIX as u64;
            return (node + u64::from(self.value_size)) * self.len() as u64;
        }
        let element = hash_element(self.kind, self.key_size, self.value_size);
        let table = HASH_HEADER + BUCKET * buckets(self.max_entries);
        if self.kind == TYPE_LRU_HASH {
            table + element * u64::from(self.max_entries)
        } else if self.flags & flag::NO_PREALLOC == 0 {
            // A hash of maps has no spare elements, but the pointers to
            // them are counted all the same.
            let spares = if self.kind == TYPE_HASH_OF_MAPS {
                0
            } else {
                self.cpus
            };
            table + element * (u64::from(self.max_entries) + spares) + POINTER * self.cpus
        } else {
            table + (element + POINTER) * self.len() as u64
        }
    }
}

/// A value a program's `bpf_map_lookup_elem` points at, which it reads and
/// writes in place; the verifier keeps its accesses within the value, and
/// one outside it is `EFAULT`.
pub(crate) struct ValueRef(Value);

/// Where a [`ValueRef`]'s value is.
enum Value {
    /// The element's own bytes.
    Cell(Cell),
    /// `len` bytes at `at` of a mappable array's pages, which its mappings
    /// read and write too.
    Page { pages: Pages, at: u64, len: usize },
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "BPF programs use it once they run")
)]
impl ValueRef {
    /// The `out.len()` bytes from `off`.
    pub(crate) fn read(&self, off: usize, out: &mut [u8]) -> Result<(), Errno> {
        match &self.0 {
            Value::Cell(cell) => {
                let value = lock(cell);
                let bytes = off
                    .checked_add(out.len())
                    .and_then(|end| value.get(off..end))
                    .ok_or(Errno::EFAULT)?;
                out.copy_from_slice(bytes);
            }
            Value::Page { pages, at, len } => {
                Self::within(off, out.len(), *len)?;
                pages.load(at + off as u64, out);
            }
        }
        Ok(())
    }
    /// `bytes` written from `off`.
    pub(crate) fn write(&self, off: usize, bytes: &[u8]) -> Result<(), Errno> {
        match &self.0 {
            Value::Cell(cell) => {
                let mut value = lock(cell);
                let place = off
                    .checked_add(bytes.len())
                    .and_then(|end| value.get_mut(off..end))
                    .ok_or(Errno::EFAULT)?;
                place.copy_from_slice(bytes);
            }
            Value::Page { pages, at, len } => {
                Self::within(off, bytes.len(), *len)?;
                Values::store(pages, at + off as u64, bytes);
            }
        }
        Ok(())
    }
    /// The `len` bytes from `off` changed by `change` in one hold of the
    /// value, as a `BPF_ATOMIC` changes them: no other reader or writer of
    /// the value comes between. Gives what was there. In a mappable array's
    /// pages, which its mappings write without the map, that is a
    /// compare-and-swap of the word, so `change` may run again until it
    /// lands; it is called with 4 or 8 aligned bytes there.
    pub(crate) fn update(
        &self,
        off: usize,
        len: usize,
        mut change: impl FnMut(&[u8]) -> Vec<u8>,
    ) -> Result<Vec<u8>, Errno> {
        match &self.0 {
            Value::Cell(cell) => {
                let mut value = lock(cell);
                let place = off
                    .checked_add(len)
                    .and_then(|end| value.get_mut(off..end))
                    .ok_or(Errno::EFAULT)?;
                let before = place.to_vec();
                place.copy_from_slice(&change(&before));
                Ok(before)
            }
            Value::Page {
                pages,
                at,
                len: size,
            } => {
                Self::within(off, len, *size)?;
                let at = at + off as u64;
                if !matches!(len, 4 | 8) || !at.is_multiple_of(len as u64) {
                    return Err(Errno::EFAULT);
                }
                // Without a meter, filling the page cannot fail.
                let _ = pages.fill(at - at % PAGE_SIZE, &[], None);
                let old = pages.update(at, len, |old| {
                    let new = change(&old.to_le_bytes()[..len]);
                    let mut word = [0; 8];
                    word[..len].copy_from_slice(&new[..len]);
                    u64::from_le_bytes(word)
                });
                Ok(old.to_le_bytes()[..len].to_vec())
            }
        }
    }
    /// `EFAULT` unless `size` bytes from `off` are within `len`.
    fn within(off: usize, size: usize, len: usize) -> Result<(), Errno> {
        match off.checked_add(size) {
            Some(end) if end <= len => Ok(()),
            _ => Err(Errno::EFAULT),
        }
    }
    /// The value's size, the map's `value_size`.
    pub(crate) fn len(&self) -> usize {
        match &self.0 {
            Value::Cell(cell) => lock(cell).len(),
            Value::Page { len, .. } => *len,
        }
    }
    /// Whether both are the same element's value.
    pub(crate) fn same(&self, other: &ValueRef) -> bool {
        match (&self.0, &other.0) {
            (Value::Cell(a), Value::Cell(b)) => Arc::ptr_eq(a, b),
            (
                Value::Page {
                    pages: a, at: i, ..
                },
                Value::Page {
                    pages: b, at: j, ..
                },
            ) => a.id() == b.id() && i == j,
            _ => false,
        }
    }
}

/// What the verifier needs to know of a map.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "BPF programs use it once they run")
)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Meta {
    pub(crate) kind: u32,
    pub(crate) key_size: u32,
    pub(crate) value_size: u32,
    pub(crate) max_entries: u32,
    pub(crate) flags: u32,
    /// `BPF_MAP_FREEZE`: a frozen map with `BPF_F_RDONLY_PROG` is one whose
    /// values the verifier may take as constants.
    pub(crate) frozen: bool,
}

/// The map operations a program's helpers call, as each type's
/// `bpf_map_ops` does them; the verifier lets a program call only those its
/// map's type has (`check_map_func_compatibility`), and those it has not
/// are `EINVAL` here. The verifier also makes every key and value the
/// map's size; one that is not is `EFAULT` (none for a lookup), so that a
/// mistake there fails the call rather than the emulator.
impl Map {
    pub(crate) fn meta(&self) -> Meta {
        Meta {
            kind: self.kind,
            key_size: self.key_size,
            value_size: self.value_size,
            max_entries: self.max_entries,
            flags: self.flags,
            frozen: self.frozen.load(Ordering::SeqCst),
        }
    }
    /// `bpf_map_lookup_elem`: the value itself, which the program writes in
    /// place, or none (a null pointer). An array's elements are all there,
    /// so an index in range always has one; an LRU hash's lookup sets the
    /// element's reference, which the syscall's does not.
    pub(crate) fn prog_lookup(&self, key: &[u8]) -> Option<ValueRef> {
        sized(key, self.key_size).ok()?;
        let mut elements = self.elements();
        let value = match &mut *elements {
            Elements::Array(values) => {
                let i = index(key);
                if i >= self.max_entries {
                    return None;
                }
                match values {
                    Values::Cells(values) => Arc::clone(
                        values
                            .entry(i)
                            .or_insert_with(|| cell(vec![0; self.value_size as usize])),
                    ),
                    Values::Pages(pages) => {
                        return Some(ValueRef(Value::Page {
                            pages: pages.clone(),
                            at: self.value_at(i),
                            len: self.value_size as usize,
                        }));
                    }
                }
            }
            Elements::Hash(values) => Arc::clone(values.get(key)?),
            Elements::Lru(lru) => Arc::clone(lru.reference(key)?),
            Elements::Trie(trie) => Arc::clone(trie.lookup(key)?),
            // `queue_stack_map_lookup_elem` is null; a bloom filter's is
            // `ERR_PTR(-EINVAL)`, which the verifier never lets a program
            // reach.
            Elements::Queue(_) | Elements::Bloom(_) => return None,
            // A map of maps' lookup gives a map, not a value:
            // [`Map::prog_inner`].
            Elements::Maps(_) => return None,
        };
        Some(ValueRef(Value::Cell(value)))
    }
    /// The numbers of the map's `struct bpf_map` that a program may read
    /// (`check_ptr_to_map_access`), up to the end of its name, laid out as
    /// the verifier describes it: the type, the sizes, `max_entries`,
    /// `map_extra`, the flags it keeps (`bpf_map_flags_retain_permanent`),
    /// the ID, `numa_node` ([`NO_NODE`], or 0, the only node, where the
    /// map asked for it) and the name, after the SHA-256 that was last
    /// asked for. No map has BTF; the pointers, which the verifier lets no
    /// program load, are 0.
    pub(crate) fn prog_struct(&self) -> [u8; MAP_MEMBERS_END] {
        let mut out = [0; MAP_MEMBERS_END];
        let mut put = |name: &str, bytes: &[u8]| {
            let at = map_member_offset(name);
            out[at..at + bytes.len()].copy_from_slice(bytes);
        };
        put("sha", &*lock(&self.sha));
        put("map_type", &self.kind.to_le_bytes());
        put("key_size", &self.key_size.to_le_bytes());
        put("value_size", &self.value_size.to_le_bytes());
        put("max_entries", &self.max_entries.to_le_bytes());
        put("map_extra", &self.extra.to_le_bytes());
        put("map_flags", &self.flags.to_le_bytes());
        put("id", &self.id.to_le_bytes());
        put("numa_node", &self.node.to_le_bytes());
        put("name", &self.name);
        out
    }
    /// The SHA-256 of an array's values, which programs read from then on
    /// too: every value, written or not, in the room it takes (`elem_size`,
    /// a multiple of 8), so with the bytes after it, which are 0 unless a
    /// mapping wrote them. A frozen array's values may still change, as
    /// programs write them, so it is taken anew each time. `None` for the
    /// other types, which have no `map_get_hash`.
    fn hash(&self) -> Option<[u8; 32]> {
        let room = round8(self.value_size);
        let size = u64::from(self.max_entries) * room;
        let mut hash = crate::sha256::Sha256::new();
        // The map's lock is held for the list of the values alone: an array
        // may have gigabytes of them.
        let (cells, pages) = match &*self.elements() {
            Elements::Array(Values::Cells(cells)) => (Some(cells.clone()), None),
            Elements::Array(Values::Pages(pages)) => (None, Some(pages.clone())),
            _ => return None,
        };
        if let Some(cells) = cells {
            let mut done = 0;
            for (i, cell) in cells {
                let at = self.value_at(i);
                hash.zeros(at - done);
                hash.update(&copy(&cell));
                done = at + u64::from(self.value_size);
            }
            hash.zeros(size - done);
        }
        if let Some(pages) = pages {
            let mut page = [0; PAGE_SIZE as usize];
            for at in (0..size).step_by(page.len()) {
                let some = (size - at).min(PAGE_SIZE) as usize;
                pages.load(at, &mut page[..some]);
                hash.update(&page[..some]);
            }
        }
        let sha = hash.finish();
        *lock(&self.sha) = sha;
        Some(sha)
    }
    /// `array_of_map_lookup_elem` and `htab_of_map_lookup_elem`: the map at
    /// `key` of a map of maps, or none (a null pointer).
    pub(crate) fn prog_inner(&self, key: &[u8]) -> Option<Arc<Map>> {
        sized(key, self.key_size).ok()?;
        match &*self.elements() {
            Elements::Maps(maps) => maps.get(key).cloned(),
            _ => None,
        }
    }
    /// `bpf_map_update_elem`: as the syscall's, but a queue's, a stack's
    /// and a bloom filter's are `EINVAL`, for their push is a helper of its
    /// own.
    pub(crate) fn prog_update(&self, key: &[u8], value: &[u8], flags: u64) -> Result<(), Errno> {
        if matches!(self.kind, TYPE_QUEUE | TYPE_STACK | TYPE_BLOOM_FILTER) {
            return Err(Errno::EINVAL);
        }
        sized(key, self.key_size)?;
        sized(value, self.value_size)?;
        self.set(key, value.to_vec(), flags)
    }
    /// `bpf_map_delete_elem`: an array's, a queue's and a stack's are
    /// `EINVAL`, a bloom filter's `EOPNOTSUPP`; a map of maps' only its
    /// lookup is for programs.
    pub(crate) fn prog_delete(&self, key: &[u8]) -> Result<(), Errno> {
        if self.inner.is_some() {
            return Err(Errno::EINVAL);
        }
        sized(key, self.key_size)?;
        self.remove(key).map(drop)
    }
    /// `bpf_map_push_elem`: a queue's, a stack's or a bloom filter's.
    pub(crate) fn push(&self, value: &[u8], flags: u64) -> Result<(), Errno> {
        if !matches!(self.kind, TYPE_QUEUE | TYPE_STACK | TYPE_BLOOM_FILTER) {
            return Err(Errno::EINVAL);
        }
        sized(value, self.value_size)?;
        self.set(&[], value.to_vec(), flags)
    }
    /// `bpf_map_pop_elem`: a queue's oldest or a stack's newest, taken out
    /// into `out`, which is zeros with `ENOENT` for none; a bloom filter's
    /// is `EOPNOTSUPP`.
    pub(crate) fn pop_into(&self, out: &mut [u8]) -> Result<(), Errno> {
        sized(out, self.value_size)?;
        match self.kind {
            TYPE_QUEUE | TYPE_STACK => Self::give(self.pop(), out),
            TYPE_BLOOM_FILTER => Err(EOPNOTSUPP),
            _ => Err(Errno::EINVAL),
        }
    }
    /// `bpf_map_peek_elem`: a queue's oldest or a stack's newest, left in,
    /// into `value` (zeros with `ENOENT` for none); for a bloom filter,
    /// whether `value` may be in it (`ENOENT` for one that is not).
    pub(crate) fn peek(&self, value: &mut [u8]) -> Result<(), Errno> {
        sized(value, self.value_size)?;
        match &*self.elements() {
            Elements::Bloom(bloom) => bloom.peek(value),
            Elements::Queue(values) => {
                let held = if self.kind == TYPE_QUEUE {
                    values.front()
                } else {
                    values.back()
                }
                .cloned()
                .ok_or(Errno::ENOENT);
                Self::give(held, value)
            }
            _ => Err(Errno::EINVAL),
        }
    }
    /// The value `__queue_map_get` and `__stack_map_get` copy out, or the
    /// zeros they leave for none.
    fn give(value: Result<Vec<u8>, Errno>, out: &mut [u8]) -> Result<(), Errno> {
        match value {
            Ok(value) if value.len() == out.len() => {
                out.copy_from_slice(&value);
                Ok(())
            }
            Ok(_) => Err(Errno::EFAULT),
            Err(e) => {
                out.fill(0);
                Err(e)
            }
        }
    }
}

/// `EFAULT` for a key or value that is not `size` bytes.
fn sized(bytes: &[u8], size: u32) -> Result<(), Errno> {
    if bytes.len() == size as usize {
        Ok(())
    } else {
        Err(Errno::EFAULT)
    }
}

/// `bpf_map_get` for a program's `BPF_PSEUDO_MAP_FD`: the map of `fd`,
/// whichever way the descriptor was opened; `EBADF` for no descriptor,
/// `EINVAL` for one that is no map.
#[expect(dead_code, reason = "the verifier calls it once programs load")]
pub(crate) fn map_from_fd(c: &Context<'_>, fd: u32) -> Result<Arc<Map>, Errno> {
    map_of(c, fd).map(|(map, _, _)| map)
}

/// `htab_map_get_next_key`, in the order of the keys: the first after
/// `key`, or the first of all for none or a key it does not hold; `ENOENT`
/// past the last.
fn next_in<V>(table: &BTreeMap<Vec<u8>, V>, key: Option<&[u8]>) -> Result<Vec<u8>, Errno> {
    let next = match key.filter(|key| table.contains_key(*key)) {
        Some(key) => table
            .range::<[u8], _>((std::ops::Bound::Excluded(key), std::ops::Bound::Unbounded))
            .next(),
        None => table.iter().next(),
    };
    next.map(|(key, _)| key.clone()).ok_or(Errno::ENOENT)
}

pub(crate) fn write(c: &Context<'_>, at: u64, bytes: &[u8]) -> Result<(), Errno> {
    c.mem.write(GuestAddr(at), bytes).map_err(|_| Errno::EFAULT)
}

/// A `copy_to_user`: the bytes up to the page that faults are written, and
/// then it is `EFAULT`. (`write` is a `put_user`, whole or not at all.)
pub(crate) fn copy_partly(c: &Context<'_>, at: u64, bytes: &[u8]) -> Result<(), Errno> {
    if c.copy_out(at, bytes) < bytes.len() {
        return Err(Errno::EFAULT);
    }
    Ok(())
}

/// `BPF_MAP_LOOKUP_ELEM`, as Linux's `map_lookup_elem`.
fn lookup(c: &mut Context<'_>, attr: &[u8]) -> Result<u64, Errno> {
    check_attr(attr, 32)?;
    let (map, readable, _) = map_of(c, half(attr, 0))?;
    if !readable {
        return Err(Errno::EPERM);
    }
    check_op_flags(word(attr, 24), F_LOCK | F_CPU)?;
    let key = read_key(c, &map, word(attr, 8))?;
    if map.kind == TYPE_BLOOM_FILTER {
        // The value is read, not written: whether it may be in the filter.
        let value = read_value(c, &map, word(attr, 16))?;
        let Elements::Bloom(bloom) = &*map.elements() else {
            return Err(Errno::EINVAL);
        };
        return bloom.peek(&value).map(|()| 0);
    }
    copy_value(c, &map, &key, word(attr, 16))?;
    Ok(0)
}

/// Writes the value `key` holds at `at`: `ENOENT` for none, then the bytes
/// up to the page that faults and `EFAULT`, as `map_lookup_elem`'s
/// `copy_to_user`. A first byte that cannot be written is `EFAULT` before
/// the value is made, as nothing of it would be written, so that a large
/// array element that was never written costs nothing to refuse; past
/// `holds`, making it fails for no map that comes here.
fn copy_value(c: &Context<'_>, map: &Map, key: &[u8], at: u64) -> Result<(), Errno> {
    map.holds(key)?;
    if map.value_size > 0 {
        c.copy_checked(at, 1, true)?;
    }
    let value = map.get(key)?;
    copy_partly(c, at, &value)
}

/// `BPF_MAP_UPDATE_ELEM`, as Linux's `map_update_elem`.
fn update(c: &mut Context<'_>, attr: &[u8]) -> Result<u64, Errno> {
    check_attr(attr, 32)?;
    let (map, _, writable) = map_of(c, half(attr, 0))?;
    if !writable {
        return Err(Errno::EPERM);
    }
    let flags = word(attr, 24);
    check_op_flags(flags, !0)?;
    let key = read_key(c, &map, word(attr, 8))?;
    let value = read_value(c, &map, word(attr, 16))?;
    update_value(c, &map, &key, value, flags)?;
    Ok(0)
}

/// `BPF_MAP_DELETE_ELEM`, as Linux's `map_delete_elem`.
fn delete(c: &mut Context<'_>, attr: &[u8]) -> Result<u64, Errno> {
    check_attr(attr, 16)?;
    let (map, _, writable) = map_of(c, half(attr, 0))?;
    if !writable {
        return Err(Errno::EPERM);
    }
    let key = read_key(c, &map, word(attr, 8))?;
    map.remove(&key).map(|_| 0)
}

/// `BPF_MAP_GET_NEXT_KEY`, as Linux's `map_get_next_key`.
fn next_key(c: &mut Context<'_>, attr: &[u8]) -> Result<u64, Errno> {
    check_attr(attr, 24)?;
    let (map, readable, _) = map_of(c, half(attr, 0))?;
    if !readable {
        return Err(Errno::EPERM);
    }
    let key = match word(attr, 8) {
        0 => None,
        at => Some(read_key(c, &map, at)?),
    };
    let next = map.next(key.as_deref())?;
    copy_partly(c, word(attr, 16), &next)?;
    Ok(0)
}

/// `BPF_MAP_LOOKUP_AND_DELETE_ELEM`, as Linux's
/// `map_lookup_and_delete_elem`: an array has no such operation
/// (`ENOTSUPP`).
fn lookup_and_delete(c: &mut Context<'_>, attr: &[u8]) -> Result<u64, Errno> {
    check_attr(attr, 32)?;
    let flags = word(attr, 24);
    if flags & !F_LOCK != 0 {
        return Err(Errno::EINVAL);
    }
    let (map, readable, writable) = map_of(c, half(attr, 0))?;
    if !readable || !writable {
        return Err(Errno::EPERM);
    }
    if flags & F_LOCK != 0 {
        return Err(Errno::EINVAL);
    }
    let key = read_key(c, &map, word(attr, 8))?;
    let value = if matches!(map.kind, TYPE_QUEUE | TYPE_STACK) {
        map.pop()?
    } else if map.hashed() {
        map.remove(&key)?
    } else {
        return Err(ENOTSUPP);
    };
    copy_partly(c, word(attr, 16), &value)?;
    Ok(0)
}

/// `BPF_MAP_FREEZE`, as Linux's `map_freeze`: a frozen map is not written
/// through any descriptor, so a second freeze is `EPERM`; `EBUSY` is for
/// one that finds it frozen after that check, and for one with a mapping
/// that may write (`bpf_map_write_active`), checked first.
fn freeze(c: &mut Context<'_>, attr: &[u8]) -> Result<u64, Errno> {
    check_attr(attr, 4)?;
    let (map, _, writable) = map_of(c, half(attr, 0))?;
    if !writable {
        return Err(Errno::EPERM);
    }
    let writable_mappings = lock(&map.writable_mappings);
    if *writable_mappings != 0 || map.frozen.swap(true, Ordering::SeqCst) {
        return Err(EBUSY);
    }
    Ok(0)
}

/// The batch commands, as Linux's `bpf_map_do_batch`: the access they
/// need, then the map type's operation (`ENOTSUPP` for one it lacks: an
/// array and an array of maps delete nothing).
fn batch(c: &mut Context<'_>, attr: &[u8], at: u64, command: u32) -> Result<u64, Errno> {
    check_attr(attr, 56)?;
    let reads = matches!(
        command,
        cmd::MAP_LOOKUP_BATCH | cmd::MAP_LOOKUP_AND_DELETE_BATCH
    );
    let writes = command != cmd::MAP_LOOKUP_BATCH;
    let (map, readable, writable) = map_of(c, half(attr, 36))?;
    if reads && !readable || writes && !writable {
        return Err(Errno::EPERM);
    }
    // A hash of maps' batches are a hash's (`BATCH_OPS(htab)`).
    let hash = map.hashed() || map.kind == TYPE_HASH_OF_MAPS;
    // A queue, a stack and a bloom filter have no batch operations.
    if matches!(map.kind, TYPE_QUEUE | TYPE_STACK | TYPE_BLOOM_FILTER) {
        return Err(ENOTSUPP);
    }
    match command {
        cmd::MAP_LOOKUP_BATCH if hash => hash_lookup_batch(c, &map, attr, at, false),
        cmd::MAP_LOOKUP_AND_DELETE_BATCH if hash => hash_lookup_batch(c, &map, attr, at, true),
        cmd::MAP_LOOKUP_BATCH => array_lookup_batch(c, &map, attr, at),
        cmd::MAP_UPDATE_BATCH => update_batch(c, &map, attr, at),
        // A trie's deletes are `generic_map_delete_batch`, as a hash's.
        cmd::MAP_DELETE_BATCH if hash || map.kind == TYPE_LPM_TRIE => {
            delete_batch(c, &map, attr, at)
        }
        _ => Err(ENOTSUPP),
    }
}

/// Where a batch's count is: what it did goes back there.
const COUNT: u64 = 32;

fn put_count(c: &Context<'_>, at: u64, count: u32) -> Result<(), Errno> {
    write(c, at.wrapping_add(COUNT), &count.to_le_bytes())
}

/// `generic_map_update_batch`.
fn update_batch(c: &Context<'_>, map: &Map, attr: &[u8], at: u64) -> Result<u64, Errno> {
    let flags = word(attr, 40);
    check_op_flags(flags, F_LOCK | F_CPU | F_ALL_CPUS)?;
    let max = half(attr, 32);
    if max == 0 {
        return Ok(0);
    }
    put_count(c, at, 0)?;
    let (keys, values) = (word(attr, 16), word(attr, 24));
    let (key_size, value_size) = (u64::from(map.key_size), u64::from(map.value_size));
    let mut done = 0;
    let mut result = Ok(0);
    while done < max {
        let i = u64::from(done);
        let step = read_key(c, map, element(keys, i, key_size))
            .and_then(|key| Ok((key, read_value(c, map, element(values, i, value_size))?)))
            .and_then(|(key, value)| update_value(c, map, &key, value, flags));
        if let Err(e) = step {
            result = Err(e);
            break;
        }
        done += 1;
    }
    put_count(c, at, done)?;
    result
}

/// `generic_map_delete_batch`.
fn delete_batch(c: &Context<'_>, map: &Map, attr: &[u8], at: u64) -> Result<u64, Errno> {
    let flags = word(attr, 40);
    if flags & !F_LOCK != 0 || flags & F_LOCK != 0 {
        return Err(Errno::EINVAL);
    }
    let max = half(attr, 32);
    if max == 0 {
        return Ok(0);
    }
    put_count(c, at, 0)?;
    let keys = word(attr, 16);
    let mut done = 0;
    let mut result = Ok(0);
    while done < max {
        let step = read_key(
            c,
            map,
            element(keys, u64::from(done), u64::from(map.key_size)),
        )
        .and_then(|key| map.remove(&key));
        if let Err(e) = step {
            result = Err(e);
            break;
        }
        done += 1;
    }
    put_count(c, at, done)?;
    result
}

/// `generic_map_lookup_batch`, an array's, an array of maps' and a trie's:
/// the elements after the key at `in_batch` (from the first for none),
/// passing over the keys that hold none (an array of maps' empty indexes),
/// and the last key it came to given back at `out_batch`; `ENOENT` once
/// they run out.
fn array_lookup_batch(c: &Context<'_>, map: &Map, attr: &[u8], at: u64) -> Result<u64, Errno> {
    check_op_flags(word(attr, 40), F_LOCK | F_CPU)?;
    let max = half(attr, 32);
    if max == 0 {
        return Ok(0);
    }
    put_count(c, at, 0)?;
    let (in_batch, out_batch, keys, values) =
        (word(attr, 0), word(attr, 8), word(attr, 16), word(attr, 24));
    let mut previous = match in_batch {
        0 => None,
        at => Some(read_key(c, map, at)?),
    };
    let (key_size, value_size) = (u64::from(map.key_size), u64::from(map.value_size));
    let mut done = 0;
    let mut result = Ok(0);
    while done < max {
        let key = match map.next(previous.as_deref()) {
            Ok(key) => key,
            Err(e) => {
                result = Err(e);
                break;
            }
        };
        match map.holds(&key) {
            Ok(()) => {}
            Err(Errno::ENOENT) => {
                previous = Some(key);
                continue;
            }
            Err(e) => return Err(e),
        }
        // The value is taken first, then the key and the value copied out.
        let value = map.get(&key)?;
        copy_partly(c, element(keys, u64::from(done), key_size), &key)?;
        copy_partly(c, element(values, u64::from(done), value_size), &value)?;
        done += 1;
        previous = Some(key);
    }
    put_count(c, at, done)?;
    if done > 0
        && let Some(last) = &previous
    {
        copy_partly(c, out_batch, last)?;
    }
    result
}

/// `__htab_map_lookup_and_delete_batch`, of a hash whose every element is
/// a bucket of its own, in the order of its keys: `in_batch` and
/// `out_batch` hold where the batch starts as a `u32`, and one at or past
/// `roundup_pow_of_two(max_entries)` buckets, or a batch that finds no
/// element left, is `ENOENT`.
fn hash_lookup_batch(
    c: &Context<'_>,
    map: &Map,
    attr: &[u8],
    at: u64,
    delete: bool,
) -> Result<u64, Errno> {
    check_op_flags(word(attr, 40), F_LOCK)?;
    if word(attr, 48) != 0 {
        return Err(Errno::EINVAL);
    }
    let max = half(attr, 32);
    if max == 0 {
        return Ok(0);
    }
    put_count(c, at, 0)?;
    let (in_batch, out_batch, keys, values) =
        (word(attr, 0), word(attr, 8), word(attr, 16), word(attr, 24));
    let mut start = 0u32;
    if in_batch != 0 {
        let mut b = [0; 4];
        c.mem
            .read(GuestAddr(in_batch), &mut b)
            .map_err(|_| Errno::EFAULT)?;
        start = u32::from_le_bytes(b);
    }
    let buckets = map
        .max_entries
        .checked_next_power_of_two()
        .unwrap_or(u32::MAX);
    if start >= buckets {
        return Err(Errno::ENOENT);
    }
    let (taken, left) = map.take(start as usize, max as usize, delete);
    let (key_size, value_size) = (u64::from(map.key_size), u64::from(map.value_size));
    for (i, (key, value)) in taken.iter().enumerate() {
        copy_partly(c, element(keys, i as u64, key_size), key)?;
        copy_partly(c, element(values, i as u64, value_size), value)?;
    }
    let done = taken.len() as u32;
    let next = if delete {
        start
    } else {
        start.saturating_add(done)
    };
    let remaining = left as u32 > next;
    // A hash gives back where the next batch starts before the count.
    copy_partly(c, out_batch, &next.to_le_bytes())?;
    put_count(c, at, done)?;
    if done == 0 || !remaining && done < max {
        return Err(Errno::ENOENT);
    }
    Ok(0)
}

/// `BPF_OBJ_GET_INFO_BY_FD` of a map, as Linux's `bpf_map_get_info_by_fd`,
/// and of a program ([`crate::bpf_prog::info`]): no descriptor is
/// `EBADFD`, one of neither `EINVAL`; bytes past
/// `struct bpf_map_info` that are not 0, or more than a page, are `E2BIG`;
/// of the caller's structure only `hash` and `hash_size` are read, each
/// when the length takes it whole, as master does since 458575e1f2dd (7.0
/// reads all of it in), and what the map has goes back, 0 where it has
/// nothing, with the length.
///
/// `hash` asks for an array's SHA-256 ([`Map::hash`]), of 32 bytes
/// (`hash_size`; another type or size is `EINVAL`, and so is a size without
/// `hash`), once the array is frozen (`EPERM`). It is written before the
/// rest, so nothing else is where it cannot be (`EFAULT`).
fn info(c: &mut Context<'_>, attr: &[u8], at: u64) -> Result<u64, Errno> {
    /// `offsetofend(struct bpf_map_info, hash_size)`, and its size.
    const KNOWN: usize = 100;
    const SIZE: usize = 104;
    check_attr(attr, 16)?;
    let file = c
        .files
        .descriptor(u64::from(half(attr, 0)))
        .map_err(|_| EBADFD)?
        .file;
    if let Some(program) = crate::bpf_prog::of_file(&file) {
        return crate::bpf_prog::info(c, &program, attr, at);
    }
    let map = Arc::clone(&of(&file).ok_or(Errno::EINVAL)?.map);
    let (len, uinfo) = (half(attr, 4) as usize, word(attr, 8));
    tail_zero(c, uinfo, KNOWN, len)?;
    let len = len.min(SIZE);
    let mut info = [0u8; SIZE];
    for field in [88..96, 96..100] {
        if len >= field.end {
            let from = GuestAddr(uinfo.wrapping_add(field.start as u64));
            c.mem
                .read(from, &mut info[field])
                .map_err(|_| Errno::EFAULT)?;
        }
    }
    let (hash, hash_size) = (word(&info, 88), half(&info, 96));
    let fields = [
        map.kind,
        map.id,
        map.key_size,
        map.value_size,
        map.max_entries,
        map.flags,
    ];
    for (i, field) in fields.iter().enumerate() {
        info[i * 4..i * 4 + 4].copy_from_slice(&field.to_le_bytes());
    }
    info[24..40].copy_from_slice(&map.name);
    info[80..88].copy_from_slice(&map.extra.to_le_bytes());
    if hash != 0 {
        if map.kind != TYPE_ARRAY || hash_size != 32 {
            return Err(Errno::EINVAL);
        }
        if !map.frozen.load(Ordering::SeqCst) {
            return Err(Errno::EPERM);
        }
        let sha = map.hash().ok_or(Errno::EINVAL)?;
        copy_partly(c, hash, &sha)?;
    } else if hash_size != 0 {
        return Err(Errno::EINVAL);
    }
    copy_partly(c, uinfo, &info[..len])?;
    write(c, at.wrapping_add(4), &(len as u32).to_le_bytes())?;
    Ok(0)
}

/// `bpf_check_uarg_tail_zero`: a structure of `len` bytes at `at` that
/// the kernel knows `known` bytes of has only 0 past them (`E2BIG`, as for
/// more than a page; `EFAULT` where they cannot be read).
pub(crate) fn tail_zero(c: &Context<'_>, at: u64, known: usize, len: usize) -> Result<(), Errno> {
    if len > PAGE_SIZE as usize {
        return Err(E2BIG);
    }
    if len > known {
        let mut tail = vec![0; len - known];
        c.mem
            .read(GuestAddr(at.wrapping_add(known as u64)), &mut tail)
            .map_err(|_| Errno::EFAULT)?;
        if tail.iter().any(|&b| b != 0) {
            return Err(E2BIG);
        }
    }
    Ok(())
}

/// What `/proc/self/fdinfo` adds for a map, as Linux's
/// `bpf_map_show_fdinfo`. The kernel's `%#x` writes 0 as `0x0`, unlike C's.
pub(crate) fn fdinfo(file: &Arc<dyn FileHandle>) -> Option<Vec<u8>> {
    let map = &of(file)?.map;
    Some(
        format!(
            "map_type:\t{}\nkey_size:\t{}\nvalue_size:\t{}\nmax_entries:\t{}\nmap_flags:\t{:#x}\nmap_extra:\t{:#x}\nmemlock:\t{}\nmap_id:\t{}\nfrozen:\t{}\n",
            map.kind,
            map.key_size,
            map.value_size,
            map.max_entries,
            map.flags,
            map.extra,
            map.memory(),
            map.id,
            u8::from(map.frozen.load(Ordering::SeqCst))
        )
        .into_bytes(),
    )
}

/// Whether `file` is a map's, which `mmap` maps with [`mmap`]: its
/// anonymous inode's file system runs nothing (`SB_I_NOEXEC`).
pub(crate) fn is_map(file: &dyn FileHandle) -> bool {
    file.as_any().is_some_and(|v| v.is::<MapFile>())
}

/// `mmap` of a map's file at `placement`, once `do_mmap`'s checks of the
/// file have passed, as Linux's `bpf_map_mmap` and `array_map_mmap`: a type
/// that has no `map_mmap`, every one here but an array, is `ENOTSUPP`; the
/// mapping must be shared, which a file open only for reading cannot be
/// (`do_mmap` takes `VM_SHARED` from it), else `EINVAL`; one that writes
/// may not be of a frozen map (`EPERM`) or of one programs only read
/// (`BPF_F_RDONLY_PROG`, `EACCES`); the array must be mappable
/// (`BPF_F_MMAPABLE`), and the mapping may not reach past its values,
/// rounded up to a page (`EINVAL`).
///
/// The mapping shows the values themselves, which the system calls and
/// programs read and write. Its VMA is `VM_DONTEXPAND | VM_DONTDUMP |
/// VM_MIXEDMAP` without `VM_MAYEXEC`, and one that does not write without
/// `VM_MAYWRITE`, so that it never does. Each VMA that may write counts
/// for the map while it lasts ([`Map::writable_mappings`]).
pub(crate) fn mmap(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    placement: paludarium_mmu::Placement,
    len: u64,
    prot: paludarium_mmu::Prot,
    shared: bool,
    offset: u64,
) -> Result<GuestAddr, Errno> {
    let opened = of(file).ok_or(Errno::ENODEV)?;
    let map = &opened.map;
    if map.kind != TYPE_ARRAY {
        return Err(ENOTSUPP);
    }
    if !shared || opened.access != O_RDWR {
        return Err(Errno::EINVAL);
    }
    let writes = prot.contains(paludarium_mmu::Prot::WRITE);
    let mut writable_mappings = lock(&map.writable_mappings);
    if writes {
        if map.frozen.load(Ordering::SeqCst) {
            return Err(Errno::EPERM);
        }
        if map.flags & flag::RDONLY_PROG != 0 {
            return Err(Errno::EACCES);
        }
    }
    let size = (u64::from(map.max_entries) * round8(map.value_size)).next_multiple_of(PAGE_SIZE);
    let end = len
        .checked_next_multiple_of(PAGE_SIZE)
        .and_then(|len| offset.checked_add(len));
    let pages = match &*map.elements() {
        Elements::Array(Values::Pages(pages)) if end.is_some_and(|end| end <= size) => pages
            .with_source(Arc::new(Mapped {
                map: Arc::clone(map),
                size,
                writes,
            })),
        _ => return Err(Errno::EINVAL),
    };
    if writes {
        *writable_mappings += 1;
    }
    drop(writable_mappings);
    let mapped = c.mem.map_backed(
        placement,
        len,
        prot,
        paludarium_mmu::MappingKind::File,
        paludarium_mmu::Backing::Shared {
            pages: &pages,
            offset,
            writes: if writes {
                paludarium_mmu::SharedWrites::Allowed
            } else {
                paludarium_mmu::SharedWrites::Sealed
            },
        },
    );
    match mapped {
        Ok(at) => {
            let span = len.next_multiple_of(PAGE_SIZE);
            let dont_dump =
                c.mem
                    .advise_flags(at, at.0 + span, paludarium_mmu::FlagAdvice::DontDump);
            if let Err(e) = dont_dump {
                // The mapping goes again: the unmap tells its source the VMA
                // closed (`PageSource::closed`, `Mapped::closed`), so that a
                // failed call leaves nothing counted.
                let _ = c.mem.unmap_shared(at, span);
                return Err(e);
            }
            Ok(at)
        }
        Err(e) => {
            if writes {
                *lock(&map.writable_mappings) -= 1;
            }
            Err(e)
        }
    }
}

/// The file of a mapping of a map's values: what pages of them have no
/// contents yet read as zeros, and nothing lies past them (a page there
/// raises `SIGBUS`). It keeps the map while a VMA of it lasts, as the VMA's
/// file does on Linux.
struct Mapped {
    map: Arc<Map>,
    /// The values' size, rounded up to a page.
    size: u64,
    /// Whether its VMAs may write, and so count for the map
    /// (`bpf_map_mmap_open` and `bpf_map_mmap_close`).
    writes: bool,
}

impl paludarium_mmu::PageSource for Mapped {
    fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        buf.fill(0);
        Ok(buf.len())
    }
    fn size(&self) -> Option<u64> {
        Some(self.size)
    }
    fn linked(&self) -> bool {
        false
    }
    /// The anonymous inode's name, as `/proc/<pid>/maps` gives it.
    fn name(&self) -> Option<Vec<u8>> {
        Some(b"anon_inode:bpf-map".to_vec())
    }
    /// The device and inode the map's descriptor's `fstat` gives.
    fn identity(&self) -> (u64, u64) {
        (
            crate::files::Internal::AnonInodes.device(),
            crate::files::anon_inode(),
        )
    }
    /// The VMAs have a `close` operation, which keeps Linux from merging
    /// them.
    fn merges(&self) -> bool {
        false
    }
    /// `VM_DONTEXPAND`.
    fn fixed(&self) -> bool {
        true
    }
    fn vma_flags(&self, flags: u64) -> u64 {
        use paludarium_mmu::vm;
        (flags | vm::DONTEXPAND | vm::MIXEDMAP) & !vm::MAYEXEC
    }
    fn opened(&self, _: &paludarium_mmu::Actor) {
        if self.writes {
            *lock(&self.map.writable_mappings) += 1;
        }
    }
    fn closed(&self, _: &paludarium_mmu::Actor) {
        if self.writes {
            *lock(&self.map.writable_mappings) -= 1;
        }
    }
}

impl FileHandle for MapFile {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    /// `bpf_dummy_read`.
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    /// `bpf_dummy_write`.
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Ok(0)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(crate::files::anon_inode_stat())
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.status.of(self.access)
    }
    /// `F_SETFL`, as Linux's `setfl`.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}

/// The lists an LRU hash's element can be on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum List {
    /// Keys in use, the more recently used ones.
    Active,
    /// Keys in use, the ones evicted first.
    Inactive,
    /// Elements holding no key.
    Free,
    /// Free elements the CPU has taken in a batch.
    LocalFree,
    /// Elements the CPU has given keys since it last took a batch.
    Pending,
}

const LISTS: usize = 5;

/// The elements of an LRU hash and its lists, for the one CPU every
/// command here runs on (a test on Linux pins itself to one). A list is
/// in order from its front, where elements are put, to its back, where
/// they are taken from: each element on it has a stamp, smaller than
/// every other's when it is put at the front.
///
/// The data structure is this file's own; the steps that choose a key to
/// evict are Linux's, kept as they were, because which key goes is what a
/// program sees (the tests fix it with digests of long traces, and the
/// differential tests compare it with Linux). Its documentation
/// (`map_hash.rst`, "LRU hash eviction") and the commit that brought the
/// lists (3a08c2fd7634) describe the steps: a key is put on the CPU's
/// pending list; a program's lookup sets its reference. When the CPU's
/// free batch is empty, the pending keys go to the active list
/// (referenced) or the inactive one, the lists are rotated, and a batch of
/// `target_free` is taken from the free list, or failing that, shrunk off
/// the inactive list's back. A per-CPU LRU (`BPF_F_NO_COMMON_LRU`) has no
/// batches: an element is taken from the free list and put on the
/// inactive one, and an empty free list is shrunk by
/// [`PER_CPU_FREE_TARGET`].
struct Lru {
    /// Each list's elements by stamp.
    lists: [BTreeMap<i64, usize>; LISTS],
    /// Each element's list and stamp on it.
    on: Vec<(List, i64)>,
    /// The next front's stamp.
    front: i64,
    /// The reference bit, which a program's lookup and replacing a key
    /// set.
    referenced: Vec<bool>,
    keys: Vec<Vec<u8>>,
    /// Each element's value, while it holds a key.
    values: Vec<Option<Cell>>,
    /// The hash table: which element holds each key.
    table: BTreeMap<Vec<u8>, usize>,
    /// Where the inactive list's next rotation starts: an element on it,
    /// or `None`, before its front.
    cursor: Option<usize>,
    /// How many free elements a shrinking makes: a common LRU's batch size
    /// (`target_free`), or a per-CPU one's [`PER_CPU_FREE_TARGET`]; and
    /// how many elements one rotation or shrinking looks at.
    target_free: usize,
    scans: usize,
    per_cpu: bool,
}

/// How many elements a common LRU's rotation looks at, and the most a
/// batch takes.
const COMMON_SCANS: usize = 128;
/// How many a per-CPU LRU's looks at.
const PER_CPU_SCANS: usize = 4;
/// How many elements a per-CPU LRU frees when its free list is empty, 4
/// as its scans are, but a number of its own.
const PER_CPU_FREE_TARGET: usize = 4;

impl Lru {
    /// Every element free, the last one first. A common LRU has all of
    /// them and batches of half a CPU's share, from 1 to 128; a per-CPU
    /// one has this CPU's share.
    fn new(max_entries: u32, cpus: u64, per_cpu: bool) -> Lru {
        let share = (u64::from(max_entries) / cpus.max(1)) as usize;
        let elements = if per_cpu { share } else { max_entries as usize };
        let mut lru = Lru {
            lists: Default::default(),
            on: vec![(List::Free, 0); elements],
            front: 0,
            referenced: vec![false; elements],
            keys: vec![Vec::new(); elements],
            values: vec![None; elements],
            table: BTreeMap::new(),
            cursor: None,
            target_free: if per_cpu {
                PER_CPU_FREE_TARGET
            } else {
                (share / 2).clamp(1, COMMON_SCANS)
            },
            scans: if per_cpu { PER_CPU_SCANS } else { COMMON_SCANS },
            per_cpu,
        };
        for i in 0..elements {
            lru.on[i] = (List::Free, i64::MAX);
            lru.put(i, List::Free);
        }
        lru
    }

    fn list(&self, list: List) -> &BTreeMap<i64, usize> {
        &self.lists[list as usize]
    }

    fn len(&self, list: List) -> usize {
        self.list(list).len()
    }

    /// The element at a list's front or back.
    fn front_of(&self, list: List) -> Option<usize> {
        self.list(list).values().next().copied()
    }

    fn back_of(&self, list: List) -> Option<usize> {
        self.list(list).values().next_back().copied()
    }

    /// The element next to `i` on its list, towards the front or the back.
    fn before(&self, i: usize) -> Option<usize> {
        let (list, stamp) = self.on[i];
        self.list(list).range(..stamp).next_back().map(|(_, &e)| e)
    }

    fn after(&self, i: usize) -> Option<usize> {
        let (list, stamp) = self.on[i];
        self.list(list).range(stamp + 1..).next().map(|(_, &e)| e)
    }

    /// `i` put at the front of `list`, off the list it was on. Taking the
    /// element the inactive list's next rotation starts at moves that
    /// start one towards the front.
    fn put(&mut self, i: usize, list: List) {
        if self.cursor == Some(i) {
            self.cursor = self.before(i);
        }
        let (old, stamp) = self.on[i];
        self.lists[old as usize].remove(&stamp);
        self.front -= 1;
        self.on[i] = (list, self.front);
        self.lists[list as usize].insert(self.front, i);
    }

    /// `i` put at the front of `list`, its reference cleared.
    fn refile(&mut self, i: usize, list: List) {
        self.referenced[i] = false;
        self.put(i, list);
    }

    /// Takes the element's key out of the table, if it still holds it.
    fn take_out(&mut self, i: usize) -> bool {
        if self.table.get(&self.keys[i]) == Some(&i) {
            self.table.remove(&self.keys[i]);
            // Its value is no longer the map's: a program that still
            // points at it is its only holder.
            self.values[i] = None;
            true
        } else {
            false
        }
    }

    /// The active list, when the inactive one has fewer: from its back,
    /// up to a rotation's elements, the referenced ones back to its front
    /// and the rest to the inactive list's, all unreferenced.
    fn rotate_active(&mut self) {
        let mut scan = Vec::new();
        let mut at = self.back_of(List::Active);
        while let Some(i) = at {
            if scan.len() == self.scans {
                break;
            }
            scan.push(i);
            at = self.before(i);
        }
        for i in scan {
            let to = if self.referenced[i] {
                List::Active
            } else {
                List::Inactive
            };
            self.refile(i, to);
        }
    }

    /// The inactive list in a circle, from the start the last rotation
    /// left, towards the front and on from the back, up to a rotation's
    /// elements, ending after the one past the start: the referenced ones
    /// go to the active list's front. The next starts before the last one
    /// looked at.
    fn rotate_inactive(&mut self) {
        if self.len(List::Inactive) == 0 {
            return;
        }
        // The circle's next after an element, and before one, past the
        // place before the front (`None`).
        let circle_after = |lru: &Lru, at: Option<usize>| match at {
            Some(i) => lru.after(i),
            None => lru.front_of(List::Inactive),
        };
        let stop = circle_after(self, self.cursor).or_else(|| self.front_of(List::Inactive));
        let mut at = self.cursor;
        let mut start = None;
        let mut looked = 0;
        while looked < self.scans {
            let Some(i) = at else {
                at = self.back_of(List::Inactive);
                continue;
            };
            start = self.before(i);
            if self.referenced[i] {
                self.refile(i, List::Active);
            }
            if Some(i) == stop {
                break;
            }
            at = start;
            looked += 1;
        }
        self.cursor = start;
    }

    fn rotate(&mut self) {
        if self.len(List::Inactive) < self.len(List::Active) {
            self.rotate_active();
        }
        self.rotate_inactive();
    }

    /// Up to `want` keys evicted onto `to`: from the inactive list's back,
    /// within a rotation's elements, a referenced one going back to the
    /// active list. If none goes, the first key from the back of the
    /// inactive list, or if it is empty of the active one, is evicted
    /// whatever its reference.
    fn shrink(&mut self, want: usize, to: List) {
        let (mut at, mut looked, mut evicted) = (self.back_of(List::Inactive), 0, 0);
        while let Some(i) = at {
            let next = self.before(i);
            if self.referenced[i] {
                self.refile(i, List::Active);
            } else if self.take_out(i) {
                self.put(i, to);
                evicted += 1;
                if evicted == want {
                    break;
                }
            }
            looked += 1;
            if looked == self.scans {
                break;
            }
            at = next;
        }
        if evicted > 0 {
            return;
        }
        let from = if self.len(List::Inactive) > 0 {
            List::Inactive
        } else {
            List::Active
        };
        let mut at = self.back_of(from);
        while let Some(i) = at {
            let next = self.before(i);
            if self.take_out(i) {
                self.put(i, to);
                return;
            }
            at = next;
        }
    }

    /// A batch for the CPU: the pending keys onto the lists, oldest first,
    /// a rotation, then free elements from the free list's front, and
    /// what it lacks shrunk off.
    fn take_batch(&mut self) {
        while let Some(i) = self.back_of(List::Pending) {
            let to = if self.referenced[i] {
                List::Active
            } else {
                List::Inactive
            };
            self.refile(i, to);
        }
        self.rotate();
        let mut taken = 0;
        while taken < self.target_free
            && let Some(i) = self.front_of(List::Free)
        {
            self.put(i, List::LocalFree);
            taken += 1;
        }
        if taken < self.target_free {
            self.shrink(self.target_free - taken, List::LocalFree);
        }
    }

    /// With no free element anywhere: the oldest pending key, an
    /// unreferenced one first, whose element is taken back.
    fn steal_pending(&mut self) -> Option<usize> {
        for any in [false, true] {
            let mut at = self.back_of(List::Pending);
            while let Some(i) = at {
                if (any || !self.referenced[i]) && self.take_out(i) {
                    return Some(i);
                }
                at = self.before(i);
            }
        }
        None
    }

    /// An element for a new key, which may evict another.
    fn take_free(&mut self) -> Option<usize> {
        if self.per_cpu {
            self.rotate();
            if self.len(List::Free) == 0 {
                self.shrink(self.target_free, List::Free);
            }
            let i = self.front_of(List::Free)?;
            self.refile(i, List::Inactive);
            return Some(i);
        }
        if self.len(List::LocalFree) == 0 {
            self.take_batch();
        }
        let i = match self.front_of(List::LocalFree) {
            Some(i) => i,
            // Every other CPU's lists are empty: the pending ones are
            // the only keys left to take.
            None => self.steal_pending()?,
        };
        self.refile(i, List::Pending);
        Some(i)
    }

    /// An element given back: a pending one to the CPU's free batch, any
    /// other to the free list.
    fn give_back(&mut self, i: usize) {
        // A free element holds no value: not one a refused update put
        // there, nor a replaced key's old one.
        self.values[i] = None;
        if !self.per_cpu && self.on[i].0 == List::Pending {
            self.refile(i, List::LocalFree);
        } else {
            self.refile(i, List::Free);
        }
    }

    /// An update: an element is taken first, then the flags are checked; a
    /// key replaced is referenced in its new element.
    fn update(&mut self, key: &[u8], value: Cell, mode: u64) -> Result<(), Errno> {
        let i = self.take_free().ok_or(ENOMEM)?;
        self.keys[i] = key.to_vec();
        self.values[i] = Some(value);
        let old = self.table.get(key).copied();
        let refused = match (old, mode) {
            (Some(_), NOEXIST) => Some(Errno::EEXIST),
            (None, EXIST) => Some(Errno::ENOENT),
            _ => None,
        };
        if let Some(e) = refused {
            self.give_back(i);
            return Err(e);
        }
        self.table.insert(key.to_vec(), i);
        if let Some(old) = old {
            self.referenced[i] = true;
            self.give_back(old);
        }
        Ok(())
    }

    fn delete(&mut self, key: &[u8]) -> Result<Vec<u8>, Errno> {
        let i = self.table.remove(key).ok_or(Errno::ENOENT)?;
        let value = self.values[i].take().map(|value| copy(&value));
        self.give_back(i);
        Ok(value.unwrap_or_default())
    }

    fn get(&self, key: &[u8]) -> Option<&Cell> {
        self.table.get(key).and_then(|&i| self.values[i].as_ref())
    }

    /// A program's lookup, which references the key.
    fn reference(&mut self, key: &[u8]) -> Option<&Cell> {
        let &i = self.table.get(key)?;
        self.referenced[i] = true;
        self.values[i].as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(kind: u32, max_entries: u32) -> Map {
        shaped(kind, max_entries, 8, 0, &Arc::default(), 1)
    }

    fn shaped(
        kind: u32,
        max_entries: u32,
        value_size: u32,
        flags: u32,
        ids: &Arc<Ids>,
        id: u32,
    ) -> Map {
        Map {
            kind,
            key_size: 4,
            value_size,
            max_entries,
            flags,
            extra: 0,
            node: if flags & flag::NUMA_NODE == 0 {
                NO_NODE
            } else {
                0
            },
            name: [0; 16],
            id,
            ids: Arc::clone(ids),
            cpus: 2,
            frozen: AtomicBool::new(false),
            writable_mappings: Mutex::new(0),
            exclusive: None,
            sha: Mutex::new([0; 32]),
            bypass_spec: false,
            inner: None,
            elements: Mutex::new(elements(kind, 4, max_entries, flags, 2)),
        }
    }

    #[test]
    fn a_program_reads_the_numbers_of_a_map_s_own_struct() {
        use crate::bpf_interp::{Packet, Program, run, tests::Quiet};
        use crate::bpf_verifier::Insn;
        let mut m = shaped(TYPE_ARRAY, 3, 8, flag::NUMA_NODE, &Arc::default(), 9);
        m.name[..3].copy_from_slice(b"abc");
        let maps = [Arc::new(m)];
        let loads = std::collections::BTreeMap::from([(0, (0, None))]);
        let i = |code, dst, src, off, imm| Insn {
            code,
            dst,
            src,
            off,
            imm,
        };
        // R0 = *(width *)(map + offset of `member`).
        let read = |member: &str, code: u8| {
            let off = map_member_offset(member) as i16;
            let insns = [
                i(0x18, 1, 1, 0, 0),
                i(0, 0, 0, 0, 0),
                i(code, 0, 1, off, 0),
                i(0x95, 0, 0, 0, 0),
            ];
            let program = Program {
                insns: &insns,
                maps: &maps,
                loads: &loads,
            };
            run(&program, &Packet::message(&[], 0), &mut Quiet).expect("ran")
        };
        let w = 0x61;
        assert_eq!(read("map_type", w), u64::from(TYPE_ARRAY));
        assert_eq!(read("key_size", w), 4);
        assert_eq!(read("value_size", w), 8);
        assert_eq!(read("max_entries", w), 3);
        assert_eq!(read("map_flags", w), u64::from(flag::NUMA_NODE));
        assert_eq!(read("id", w), 9);
        assert_eq!(read("numa_node", w), 0);
        assert_eq!(read("sha", 0x79), 0);
        assert_eq!(read("name", 0x79), u64::from_le_bytes(*b"abc\0\0\0\0\0"));
        // NUMA_NO_NODE without BPF_F_NUMA_NODE.
        let fields = map(TYPE_HASH, 2).prog_struct();
        let at = map_member_offset("numa_node");
        assert_eq!(fields[at..at + 4], (-1i32).to_le_bytes());
        // And with it, as the map asked: the flag is still the map's.
        let mut any = shaped(TYPE_HASH, 2, 8, flag::NUMA_NODE, &Arc::default(), 1);
        any.node = NO_NODE;
        let fields = any.prog_struct();
        assert_eq!(fields[at..at + 4], (-1i32).to_le_bytes());
        let at = map_member_offset("map_flags");
        assert_eq!(fields[at..at + 4], flag::NUMA_NODE.to_le_bytes());
    }

    /// bpf-prog-map-hash's rows of the values: each takes a multiple of 8
    /// bytes and counts with the bytes after it, written or not.
    #[test]
    fn an_arrays_hash_is_of_every_value_in_the_room_it_takes() {
        use crate::sha256::sha256;
        for flags in [0, flag::MMAPABLE] {
            for size in [1u32, 4, 5, 8, 12, 4095, 5000] {
                let room = size.next_multiple_of(8) as usize;
                let m = shaped(TYPE_ARRAY, 3, size, flags, &Arc::default(), 1);
                let mut whole = vec![0; 3 * room];
                assert_eq!(m.hash(), Some(sha256(&whole)), "{size} unwritten");
                let value: Vec<u8> = (0..size).map(|i| (i * 7 + 3) as u8).collect();
                for i in [0usize, 2] {
                    m.set(&(i as u32).to_le_bytes(), value.clone(), 0).unwrap();
                    whole[i * room..][..size as usize].copy_from_slice(&value);
                }
                assert_eq!(m.hash(), Some(sha256(&whole)), "{size} written");
                // The struct a program reads starts with the last one.
                assert_eq!(m.prog_struct()[..32], sha256(&whole));
            }
        }
        // What a mapping wrote after a value counts, and what it wrote after
        // the last one does not.
        let m = shaped(TYPE_ARRAY, 3, 5, flag::MMAPABLE, &Arc::default(), 1);
        let pages = match &*m.elements() {
            Elements::Array(Values::Pages(pages)) => pages.clone(),
            _ => unreachable!(),
        };
        pages.fill(0, &[], None).unwrap();
        pages.store(24, &[1]);
        assert_eq!(m.hash(), Some(sha256(&[0; 24])));
        pages.store(7, &[1]);
        let mut whole = [0; 24];
        whole[7] = 1;
        assert_eq!(m.hash(), Some(sha256(&whole)));
        // The other types have none.
        for kind in [TYPE_HASH, TYPE_LRU_HASH, TYPE_QUEUE, TYPE_STACK] {
            assert_eq!(map(kind, 2).hash(), None, "{kind}");
        }
    }

    #[test]
    fn an_arrays_elements_are_there_from_the_start() {
        let m = map(TYPE_ARRAY, 3);
        assert_eq!(m.get(&1u32.to_le_bytes()), Ok(vec![0; 8]));
        assert_eq!(m.get(&3u32.to_le_bytes()), Err(Errno::ENOENT));
        assert_eq!(m.set(&3u32.to_le_bytes(), vec![1; 8], 0), Err(E2BIG));
        assert_eq!(
            m.set(&1u32.to_le_bytes(), vec![1; 8], NOEXIST),
            Err(Errno::EEXIST)
        );
        assert_eq!(
            m.set(&1u32.to_le_bytes(), vec![1; 8], 3),
            Err(Errno::EINVAL)
        );
        m.set(&1u32.to_le_bytes(), vec![1; 8], EXIST).unwrap();
        assert_eq!(m.get(&1u32.to_le_bytes()), Ok(vec![1; 8]));
        assert_eq!(m.remove(&1u32.to_le_bytes()), Err(Errno::EINVAL));
        assert_eq!(m.next(None), Ok(0u32.to_le_bytes().to_vec()));
        assert_eq!(
            m.next(Some(&7u32.to_le_bytes())),
            Ok(0u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            m.next(Some(&1u32.to_le_bytes())),
            Ok(2u32.to_le_bytes().to_vec())
        );
        assert_eq!(m.next(Some(&2u32.to_le_bytes())), Err(Errno::ENOENT));
    }

    #[test]
    fn a_hash_holds_what_was_put_in_up_to_its_size() {
        let m = map(TYPE_HASH, 2);
        let k = |i: u32| i.to_le_bytes();
        assert_eq!(m.get(&k(1)), Err(Errno::ENOENT));
        assert_eq!(m.set(&k(1), vec![1; 8], EXIST), Err(Errno::ENOENT));
        m.set(&k(1), vec![1; 8], NOEXIST).unwrap();
        assert_eq!(m.set(&k(1), vec![2; 8], NOEXIST), Err(Errno::EEXIST));
        m.set(&k(2), vec![2; 8], 0).unwrap();
        assert_eq!(m.set(&k(3), vec![3; 8], 0), Err(E2BIG));
        // Replacing one needs no room.
        m.set(&k(2), vec![4; 8], 0).unwrap();
        assert_eq!(m.next(None), Ok(k(1).to_vec()));
        assert_eq!(m.next(Some(&k(9))), Ok(k(1).to_vec()));
        assert_eq!(m.next(Some(&k(1))), Ok(k(2).to_vec()));
        assert_eq!(m.next(Some(&k(2))), Err(Errno::ENOENT));
        assert_eq!(m.remove(&k(1)), Ok(vec![1; 8]));
        assert_eq!(m.remove(&k(1)), Err(Errno::ENOENT));
    }

    #[test]
    fn ids_go_round_from_where_the_last_ended_and_come_back_as_maps_go() {
        let ids = Arc::new(Ids::default());
        let make = |id| shaped(TYPE_ARRAY, 1, 8, 0, &ids, id);
        let first = ids.publish(make).unwrap();
        let second = ids.publish(make).unwrap();
        assert_eq!((first.id, second.id), (1, 2));
        assert_eq!(ids.next_from(0), Some(1));
        assert_eq!(ids.next_from(2), Some(2));
        assert_eq!(ids.next_from(3), None);
        drop(first);
        assert!(ids.find(1).is_none());
        assert_eq!(ids.next_from(0), Some(2));
        // An ID is not taken again until they have gone round.
        assert_eq!(ids.publish(make).unwrap().id, 3);
        lock(&ids.table).next = LAST_ID;
        let last = ids.publish(make).unwrap();
        assert_eq!(last.id, LAST_ID);
        // The last one freed is not taken again before the others.
        drop(last);
        assert_eq!(ids.publish(make).unwrap().id, 1);
        assert!(Arc::ptr_eq(&ids.find(2).unwrap(), &second));
    }

    #[test]
    fn memory_is_what_linux_counts_on_x86_64() {
        let ids = Arc::default();
        let array = |entries, value, flags| shaped(TYPE_ARRAY, entries, value, flags, &ids, 1);
        assert_eq!(array(1, 8, 0).memory(), 312);
        assert_eq!(array(10, 3, 0).memory(), 304 + 80);
        assert_eq!(array(10, 24, flag::MMAPABLE).memory(), 8192);
        let hash = |entries, flags| shaped(TYPE_HASH, entries, 8, flags, &ids, 1);
        // 3 entries take 4 buckets; elements are 16 + 8 + 8 bytes. The
        // differential tests do not compare a hash's: 7.0 has a header of
        // 896 bytes and elements of 48 + 8 + 8.
        assert_eq!(hash(3, 0).memory(), 832 + 64 + 32 * 5 + 16);
        let sparse = hash(3, flag::NO_PREALLOC);
        assert_eq!(sparse.memory(), 832 + 64);
        sparse.set(&1u32.to_le_bytes(), vec![0; 8], 0).unwrap();
        assert_eq!(sparse.memory(), 832 + 64 + 40);
        sparse.set(&2u32.to_le_bytes(), vec![0; 8], 0).unwrap();
        assert_eq!(sparse.memory(), 832 + 64 + 2 * 40);
        sparse.remove(&1u32.to_le_bytes()).unwrap();
        assert_eq!(sparse.memory(), 832 + 64 + 40);
        // A key longer than a word has its hash beside it.
        assert_eq!(hash_element(TYPE_HASH, 8, 3), 16 + 8 + 8);
        assert_eq!(hash_element(TYPE_HASH, 9, 3), 24 + 16 + 8);
        assert_eq!(hash_element(TYPE_LRU_HASH, 4, 3), 48 + 8 + 8);
        assert_eq!(hash_element(TYPE_LRU_HASH, 9, 3), 48 + 16 + 8);
    }

    /// The amounts v7.4-rc7 gave for the maps of bpf-memory, bpf-lru,
    /// bpf-queue, bpf-bloom and bpf-maps, in a run of the differential tests
    /// on that kernel. The test machines' 7.0 gives others, so the guest's
    /// rows have only how they grow.
    #[test]
    fn memory_is_what_linux_7_4_rc7_gave() {
        let ids = Arc::default();
        let made = |kind, entries, value, flags| shaped(kind, entries, value, flags, &ids, 1);
        for (entries, value, flags, bytes) in [
            (1, 8, 0, 312),
            (1000, 8, 0, 8304),
            (3, 1, 0, 328),
            (10, 24, flag::MMAPABLE, 8192),
            (3, 4097, flag::MMAPABLE, 20480),
        ] {
            assert_eq!(made(TYPE_ARRAY, entries, value, flags).memory(), bytes);
        }
        let hash = made(TYPE_HASH, 4, 8, flag::NO_PREALLOC);
        assert_eq!(hash.memory(), 896);
        for key in 0..3u32 {
            hash.set(&key.to_le_bytes(), vec![0; 8], 0).unwrap();
        }
        assert_eq!(hash.memory(), 1016);
        hash.remove(&1u32.to_le_bytes()).unwrap();
        assert_eq!(hash.memory(), 976);
        let filled = |entries| made(TYPE_HASH, entries, 8, 0).memory();
        assert_eq!(filled(100) - filled(1), 5200);
        assert_eq!(made(TYPE_LRU_HASH, 4, 8, 0).memory(), 1152);
        for kind in [TYPE_QUEUE, TYPE_STACK] {
            assert_eq!(made(kind, 3, 8, 0).memory(), 336);
        }
        for (entries, extra, bytes) in [
            (1, 0, 312),
            (100, 0, 432),
            (1000, 3, 1328),
            (50, 1, 320),
            (5000, 15, 16688),
        ] {
            assert_eq!(bloom_size(entries, extra), bytes);
        }
    }

    #[test]
    fn maps_larger_than_the_machine_are_enomem() {
        assert_eq!(
            allocate(TYPE_ARRAY, 1 << 30, 4, 1 << 20, 0, true, 2),
            Err(ENOMEM)
        );
        assert_eq!(allocate(TYPE_ARRAY, 8, 4, 1 << 20, 0, true, 2), Ok(()));
        // Without bypass_spec_v1 the entries are rounded up first.
        assert_eq!(
            allocate(TYPE_ARRAY, 1 << 10, 4, (1 << 22) + 1, 0, true, 2),
            Ok(())
        );
        assert_eq!(
            allocate(TYPE_ARRAY, 1 << 10, 4, (1 << 22) + 1, 0, false, 2),
            Err(ENOMEM)
        );
        assert_eq!(
            allocate(TYPE_HASH, 1 << 21, 4, 1 << 20, 0, true, 2),
            Err(ENOMEM)
        );
        assert_eq!(
            allocate(TYPE_HASH, 1 << 21, 4, 1 << 20, flag::NO_PREALLOC, true, 2),
            Ok(())
        );
        assert_eq!(
            allocate(TYPE_HASH, 8, 4, (1 << 27) + 1, 0, true, 2),
            Err(E2BIG)
        );
        assert_eq!(allocate(TYPE_HASH, 8, 4, u32::MAX, 0, true, 2), Err(E2BIG));
    }

    fn held_keys(m: &Map) -> Vec<u32> {
        m.held().iter().map(|(k, _)| index(k)).collect()
    }

    #[test]
    fn a_programs_lookup_points_at_the_value_itself() {
        let k = |i: u32| i.to_le_bytes();
        // An array's element is written in place, by either side, and is
        // there before anything was written to it.
        let array = map(TYPE_ARRAY, 2);
        let value = array.prog_lookup(&k(1)).unwrap();
        assert_eq!(value.len(), 8);
        value.write(2, &[7, 7]).unwrap();
        assert_eq!(array.get(&k(1)), Ok(vec![0, 0, 7, 7, 0, 0, 0, 0]));
        array.set(&k(1), vec![1; 8], 0).unwrap();
        let mut out = [0; 4];
        value.read(4, &mut out).unwrap();
        assert_eq!(out, [1; 4]);
        assert_eq!(value.read(6, &mut out), Err(Errno::EFAULT));
        assert_eq!(value.write(usize::MAX, &[0]), Err(Errno::EFAULT));
        assert!(array.prog_lookup(&k(2)).is_none());
        assert_eq!(array.prog_delete(&k(1)), Err(Errno::EINVAL));
        // A hash's update is a new element: what pointed at the old one no
        // longer reaches the map.
        let hash = map(TYPE_HASH, 2);
        assert!(hash.prog_lookup(&k(1)).is_none());
        hash.prog_update(&k(1), &[1; 8], NOEXIST).unwrap();
        let old = hash.prog_lookup(&k(1)).unwrap();
        old.write(0, &[5]).unwrap();
        assert_eq!(hash.get(&k(1)), Ok(vec![5, 1, 1, 1, 1, 1, 1, 1]));
        hash.prog_update(&k(1), &[2; 8], EXIST).unwrap();
        old.write(0, &[6]).unwrap();
        assert_eq!(hash.get(&k(1)), Ok(vec![2; 8]));
        assert_eq!(hash.prog_delete(&k(1)), Ok(()));
        assert_eq!(hash.prog_delete(&k(1)), Err(Errno::ENOENT));
        assert!(hash.prog_lookup(&k(1)).is_none());
    }

    #[test]
    fn a_programs_update_takes_the_flags_each_type_takes() {
        let k = 0u32.to_le_bytes();
        // `BPF_F_LOCK` with no spin lock, where each type checks it.
        let array = map(TYPE_ARRAY, 1);
        assert_eq!(array.prog_update(&k, &[0; 8], F_LOCK), Err(Errno::EINVAL));
        assert_eq!(
            array.prog_update(&1u32.to_le_bytes(), &[0; 8], F_LOCK),
            Err(E2BIG)
        );
        assert_eq!(
            array.prog_update(&k, &[0; 8], F_LOCK | NOEXIST),
            Err(Errno::EEXIST)
        );
        assert_eq!(array.prog_update(&k, &[0; 8], 1 << 32), Err(Errno::EINVAL));
        for kind in [TYPE_HASH, TYPE_LRU_HASH] {
            let hash = map(kind, 2);
            assert_eq!(
                hash.prog_update(&k, &[0; 8], F_LOCK | NOEXIST),
                Err(Errno::EINVAL)
            );
            assert_eq!(hash.len(), 0);
        }
        // A queue, a stack and a bloom filter are pushed, not updated.
        for kind in [TYPE_QUEUE, TYPE_STACK, TYPE_BLOOM_FILTER] {
            let m = map(kind, 2);
            assert_eq!(m.prog_update(&[], &[0; 8], 0), Err(Errno::EINVAL));
            assert!(m.prog_lookup(&[]).is_none());
        }
        let queue = map(TYPE_QUEUE, 1);
        assert_eq!(queue.push(&[0; 8], F_LOCK), Err(Errno::EINVAL));
        assert_eq!(queue.push(&[0; 8], F_LOCK | EXIST), Err(Errno::EINVAL));
        assert_eq!(map(TYPE_HASH, 1).push(&[0; 8], 0), Err(Errno::EINVAL));
        // A key or value of another size fails the call, and nothing more.
        let array = map(TYPE_ARRAY, 1);
        assert_eq!(array.prog_update(&k, &[0; 9], 0), Err(Errno::EFAULT));
        assert_eq!(array.prog_update(&[0; 3], &[0; 8], 0), Err(Errno::EFAULT));
        assert!(array.prog_lookup(&[0; 3]).is_none());
        let hash = map(TYPE_HASH, 1);
        assert_eq!(hash.prog_update(&k, &[0; 7], 0), Err(Errno::EFAULT));
        assert_eq!(hash.prog_delete(&[0; 5]), Err(Errno::EFAULT));
        assert_eq!(hash.len(), 0);
        assert_eq!(queue.push(&[0; 4], 0), Err(Errno::EFAULT));
        assert_eq!(queue.peek(&mut [0; 4]), Err(Errno::EFAULT));
        assert_eq!(queue.pop_into(&mut [0; 4]), Err(Errno::EFAULT));
    }

    #[test]
    fn a_programs_pop_and_peek_leave_zeros_for_none() {
        let queue = map(TYPE_QUEUE, 2);
        let stack = map(TYPE_STACK, 2);
        for m in [&queue, &stack] {
            m.push(&[1; 8], 0).unwrap();
            m.push(&[2; 8], 0).unwrap();
            assert_eq!(m.push(&[3; 8], 0), Err(E2BIG));
        }
        let mut out = [9; 8];
        queue.peek(&mut out).unwrap();
        assert_eq!(out, [1; 8]);
        stack.peek(&mut out).unwrap();
        assert_eq!(out, [2; 8]);
        queue.pop_into(&mut out).unwrap();
        assert_eq!(out, [1; 8]);
        queue.pop_into(&mut out).unwrap();
        assert_eq!(out, [2; 8]);
        out = [9; 8];
        assert_eq!(queue.pop_into(&mut out), Err(Errno::ENOENT));
        assert_eq!(out, [0; 8]);
        out = [9; 8];
        assert_eq!(queue.peek(&mut out), Err(Errno::ENOENT));
        assert_eq!(out, [0; 8]);
        // A bloom filter's peek reads the value it asks about.
        // (`create` makes its bits from `map_extra` and the seed.)
        let mut filter = map(TYPE_BLOOM_FILTER, 100);
        filter.key_size = 0;
        *filter.elements() = Elements::Bloom(bloom(100, 0, 0));
        filter.push(&[4; 8], 0).unwrap();
        assert_eq!(filter.push(&[4; 8], EXIST), Err(Errno::EINVAL));
        let mut asked = [4; 8];
        assert_eq!(filter.peek(&mut asked), Ok(()));
        assert_eq!(asked, [4; 8]);
        assert_eq!(filter.pop_into(&mut asked), Err(EOPNOTSUPP));
        assert_eq!(filter.prog_delete(&[]), Err(EOPNOTSUPP));
        assert!(filter.prog_lookup(&[]).is_none());
        // Types without them, which the verifier never lets through.
        let array = map(TYPE_ARRAY, 1);
        assert_eq!(array.pop_into(&mut out), Err(Errno::EINVAL));
        assert_eq!(array.peek(&mut out), Err(Errno::EINVAL));
    }

    #[test]
    fn a_programs_lookup_references_an_lru_element_and_the_syscalls_does_not() {
        let k = |i: u32| i.to_le_bytes();
        let fill = || {
            let m = map(TYPE_LRU_HASH, 4);
            for i in 1..=5 {
                m.set(&k(i), vec![i as u8; 8], 0).unwrap();
            }
            assert_eq!(held_keys(&m), [2, 3, 4, 5]);
            m
        };
        let by_program = fill();
        assert!(by_program.prog_lookup(&k(2)).is_some());
        by_program.set(&k(6), vec![6; 8], 0).unwrap();
        assert_eq!(held_keys(&by_program), [2, 4, 5, 6]);
        // No element without a key keeps a value, however it lost its key.
        assert_eq!(
            by_program.set(&k(6), vec![0; 8], NOEXIST),
            Err(Errno::EEXIST)
        );
        by_program.set(&k(2), vec![9; 8], 0).unwrap();
        let first = held_keys(&by_program)[0];
        by_program.remove(&k(first)).unwrap();
        {
            let elements = by_program.elements();
            let Elements::Lru(lru) = &*elements else {
                unreachable!()
            };
            let keyed: std::collections::BTreeSet<usize> = lru.table.values().copied().collect();
            for (i, value) in lru.values.iter().enumerate() {
                assert_eq!(value.is_some(), keyed.contains(&i), "element {i}");
            }
        }
        let by_syscall = fill();
        assert_eq!(by_syscall.get(&k(2)), Ok(vec![2; 8]));
        by_syscall.set(&k(6), vec![6; 8], 0).unwrap();
        assert_eq!(held_keys(&by_syscall), [3, 4, 5, 6]);
    }

    /// A trie of IPv4 prefixes with 4-byte values.
    fn trie(max_entries: u32) -> Map {
        let mut trie = shaped(
            TYPE_LPM_TRIE,
            max_entries,
            4,
            flag::NO_PREALLOC,
            &Arc::default(),
            1,
        );
        trie.key_size = 8;
        *trie.elements() = elements(TYPE_LPM_TRIE, 8, max_entries, trie.flags, 2);
        trie
    }

    fn prefix(address: [u8; 4], length: u32) -> Vec<u8> {
        let mut key = length.to_le_bytes().to_vec();
        key.extend_from_slice(&address);
        key
    }

    #[test]
    fn a_tries_memory_is_its_elements_nodes_alone() {
        let trie = trie(4);
        assert_eq!(trie.memory(), 0);
        trie.set(&prefix([10, 0, 0, 0], 24), vec![1; 4], 0).unwrap();
        trie.set(&prefix([10, 0, 1, 0], 24), vec![2; 4], 0).unwrap();
        // Two nodes of 24 bytes, 4 of data and 4 of value; the
        // intermediate node between them is not counted.
        assert_eq!(trie.memory(), 64);
        assert_eq!(
            trie.set(&prefix([10, 0, 0, 0], 24), vec![3; 4], F_LOCK),
            Err(Errno::EINVAL)
        );
        trie.remove(&prefix([10, 0, 0, 0], 24)).unwrap();
        assert_eq!(trie.memory(), 32);
    }

    #[test]
    fn a_programs_lookup_in_a_trie_points_at_the_longest_prefixs_value() {
        let trie = trie(4);
        trie.prog_update(&prefix([10, 0, 0, 0], 8), &[1; 4], 0)
            .unwrap();
        let held = trie.prog_lookup(&prefix([10, 1, 2, 3], 32)).unwrap();
        held.write(0, &[7; 4]).unwrap();
        assert_eq!(trie.get(&prefix([10, 0, 0, 0], 8)), Ok(vec![7; 4]));
        assert!(trie.prog_lookup(&prefix([11, 0, 0, 0], 32)).is_none());
        // A replaced element is a new one: what the program points at
        // stays the old value.
        trie.prog_update(&prefix([10, 0, 0, 0], 8), &[2; 4], EXIST)
            .unwrap();
        let mut old = [0; 4];
        held.read(0, &mut old).unwrap();
        assert_eq!(old, [7; 4]);
        assert_eq!(trie.prog_delete(&prefix([10, 0, 0, 0], 8)), Ok(()));
        assert_eq!(
            trie.prog_delete(&prefix([10, 0, 0, 0], 8)),
            Err(Errno::ENOENT)
        );
        assert_eq!(
            trie.prog_update(&prefix([10, 0, 0, 0], 8), &[1; 3], 0),
            Err(Errno::EFAULT)
        );
    }

    #[test]
    fn meta_is_what_the_map_was_made_with() {
        let m = shaped(TYPE_HASH, 3, 16, flag::RDONLY_PROG, &Arc::default(), 1);
        m.frozen.store(true, Ordering::SeqCst);
        let Meta {
            kind,
            key_size,
            value_size,
            max_entries,
            flags,
            frozen,
        } = m.meta();
        assert_eq!(
            (kind, key_size, value_size, max_entries, flags, frozen),
            (TYPE_HASH, 4, 16, 3, flag::RDONLY_PROG, true)
        );
    }

    #[test]
    fn a_full_lru_hash_gives_up_its_oldest_key() {
        // Two CPUs: a target of one free element at a time.
        let m = map(TYPE_LRU_HASH, 4);
        let k = |i: u32| i.to_le_bytes();
        for i in 1..=5 {
            m.set(&k(i), vec![i as u8; 8], 0).unwrap();
        }
        assert_eq!(held_keys(&m), [2, 3, 4, 5]);
        // The oldest is taken out for the new element before a key is
        // replaced, even the very key replaced.
        m.set(&k(2), vec![9; 8], 0).unwrap();
        assert_eq!(held_keys(&m), [2, 3, 4, 5]);
        m.set(&k(6), vec![6; 8], 0).unwrap();
        assert_eq!(held_keys(&m), [2, 4, 5, 6]);
        // A refused update still takes an element, and so the oldest key.
        assert_eq!(m.set(&k(6), vec![0; 8], NOEXIST), Err(Errno::EEXIST));
        assert_eq!(held_keys(&m), [2, 5, 6]);
        assert_eq!(m.set(&k(9), vec![0; 8], EXIST), Err(Errno::ENOENT));
        assert_eq!(m.get(&k(6)), Ok(vec![6; 8]));
        // What is deleted is free again, and nothing else goes.
        assert_eq!(m.remove(&k(5)), Ok(vec![5; 8]));
        assert_eq!(m.remove(&k(5)), Err(Errno::ENOENT));
        m.set(&k(7), vec![7; 8], 0).unwrap();
        m.set(&k(8), vec![8; 8], 0).unwrap();
        assert_eq!(m.len(), 4);
        assert_eq!(m.next(None), Ok(k(held_keys(&m)[0]).to_vec()));
    }

    #[test]
    fn a_replaced_key_is_referenced_and_outlives_older_ones() {
        let m = map(TYPE_LRU_HASH, 4);
        let k = |i: u32| i.to_le_bytes();
        for i in 1..=4 {
            m.set(&k(i), vec![0; 8], 0).unwrap();
        }
        // Replacing 4 takes 1 out and references 4's new element.
        m.set(&k(4), vec![1; 8], 0).unwrap();
        assert_eq!(held_keys(&m), [2, 3, 4]);
        for i in 5..=7 {
            m.set(&k(i), vec![0; 8], 0).unwrap();
        }
        assert!(held_keys(&m).contains(&4), "{:?}", held_keys(&m));
    }

    #[test]
    fn lists_of_each_cpus_own_hold_its_share() {
        // Two CPUs, so 3 entries are 4, two for this CPU.
        assert_eq!(entries(TYPE_LRU_HASH, 3, flag::NO_COMMON_LRU, 2), 4);
        assert_eq!(
            entries(TYPE_LRU_HASH, u32::MAX, flag::NO_COMMON_LRU, 2),
            u32::MAX - 1
        );
        assert_eq!(entries(TYPE_LRU_HASH, 3, 0, 2), 3);
        let m = shaped(TYPE_LRU_HASH, 4, 8, flag::NO_COMMON_LRU, &Arc::default(), 1);
        let k = |i: u32| i.to_le_bytes();
        // Full, it frees up to four at once: both of its own go.
        m.set(&k(1), vec![0; 8], 0).unwrap();
        m.set(&k(2), vec![0; 8], 0).unwrap();
        assert_eq!(held_keys(&m), [1, 2]);
        m.set(&k(3), vec![0; 8], 0).unwrap();
        assert_eq!(held_keys(&m), [3]);
    }

    #[test]
    fn an_lru_hash_counts_its_elements_without_spares() {
        let ids = Arc::default();
        let m = shaped(TYPE_LRU_HASH, 3, 8, 0, &ids, 1);
        assert_eq!(m.memory(), 832 + 64 + 64 * 3);
        assert_eq!(allocate(TYPE_LRU_HASH, 8, 4, 3, 0, true, 2), Ok(()));
        assert_eq!(
            allocate(TYPE_LRU_HASH, 1 << 21, 4, 1 << 20, 0, true, 2),
            Err(ENOMEM)
        );
    }

    fn queue(kind: u32, max_entries: u32) -> Map {
        let mut m = shaped(kind, max_entries, 8, 0, &Arc::default(), 1);
        m.key_size = 0;
        m
    }

    #[test]
    fn a_queue_gives_its_oldest_and_a_stack_its_newest() {
        for (kind, first) in [(TYPE_QUEUE, 1u8), (TYPE_STACK, 2)] {
            let m = queue(kind, 2);
            assert_eq!(m.get(&[]), Err(Errno::ENOENT));
            assert_eq!(m.pop(), Err(Errno::ENOENT));
            m.set(&[], vec![1; 8], 0).unwrap();
            m.set(&[], vec![2; 8], 0).unwrap();
            assert_eq!(m.set(&[], vec![3; 8], 0), Err(E2BIG));
            assert_eq!(m.set(&[], vec![3; 8], NOEXIST), Err(Errno::EINVAL));
            assert_eq!(m.get(&[]), Ok(vec![first; 8]));
            assert_eq!(m.pop(), Ok(vec![first; 8]));
            assert_eq!(m.remove(&[]), Err(Errno::EINVAL));
            assert_eq!(m.next(None), Err(Errno::EINVAL));
        }
        // BPF_EXIST makes room by giving up the oldest, for a stack too.
        let m = queue(TYPE_STACK, 2);
        for i in 1..=3 {
            m.set(&[], vec![i; 8], EXIST).unwrap();
        }
        assert_eq!(m.pop(), Ok(vec![3; 8]));
        assert_eq!(m.pop(), Ok(vec![2; 8]));
        assert_eq!(m.pop(), Err(Errno::ENOENT));
    }

    #[test]
    fn a_queue_takes_its_header_and_one_slot_more_than_its_entries() {
        assert_eq!(queue(TYPE_QUEUE, 3).memory(), 304 + 4 * 8);
        assert_eq!(
            allocate(TYPE_QUEUE, 1 << 22, 0, 1 << 11, 0, true, 2),
            Err(ENOMEM)
        );
        assert_eq!(allocate(TYPE_STACK, 8, 0, 1 << 20, 0, true, 2), Ok(()));
    }

    #[test]
    fn the_bloom_hash_is_lookup3() {
        // Bob Jenkins' own check values for lookup3's hashlittle.
        let text = b"Four score and seven years ago";
        assert_eq!(hash_bytes(text, 0), 0x1777_0551);
        assert_eq!(hash_bytes(text, 1), 0xcd62_8161);
        assert_eq!(hash_bytes(b"", 0), 0xdead_beef);
        // The hash of whole words is the hash of their bytes, at every length
        // around the 12-byte blocks.
        for len in [4, 8, 12, 16, 24, 28] {
            let bytes: Vec<u8> = (0..len as u8).map(|b| b.wrapping_mul(37)).collect();
            let words: Vec<u32> = bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|w| u32::from_le_bytes(*w))
                .collect();
            assert_eq!(hash_words(&words, 7), hash_bytes(&bytes, 7), "{len}");
        }
    }

    #[test]
    fn the_bloom_hashes_keep_their_outputs() {
        // A digest of the hashes of bytes and of words at every length
        // through four 12-byte blocks, under seeds that reach every bit.
        let (bytes_hash, words_hash) = (hash_bytes, hash_words);
        let seeds = [0, 1, 2, 7, 0x8000_0000, 0xdead_beef, 0x2152_4111, u32::MAX];
        let data: Vec<u8> = (0..52u32)
            .map(|i| (i.wrapping_mul(0x9e37_79b9) >> 24) as u8 ^ (i as u8))
            .collect();
        let mut digest = 0xcbf2_9ce4_8422_2325u64;
        let mut fold = |h: u32| {
            for b in h.to_le_bytes() {
                digest ^= u64::from(b);
                digest = digest.wrapping_mul(0x0100_0000_01b3);
            }
        };
        for &seed in &seeds {
            for len in 0..=data.len() {
                fold(bytes_hash(&data[..len], seed));
                fold(bytes_hash(&[0xff; 52][..len], seed));
            }
            let words: Vec<u32> = data
                .as_chunks::<4>()
                .0
                .iter()
                .map(|w| u32::from_le_bytes(*w))
                .collect();
            for len in 0..=words.len() {
                fold(words_hash(&words[..len], seed));
                fold(words_hash(&[u32::MAX; 13][..len], seed));
            }
        }
        assert_eq!(digest, 0xdb2c_84f0_d263_4cfc);
    }

    #[test]
    fn a_bloom_filter_knows_what_was_pushed() {
        assert_eq!(Bloom::mask(1, 5), 63);
        assert_eq!(Bloom::mask(100, 5), 1023);
        assert_eq!(Bloom::mask(u32::MAX, 5), u32::MAX);
        assert_eq!(Bloom::mask(1 << 28, 15), u32::MAX);
        assert_eq!(bloom_size(1, 0), 304 + 8);
        assert_eq!(bloom_size(u32::MAX, 0), 304 + (1 << 29));
        // No buckets or elements, so no limit of 2^31 entries: the largest
        // is the 2^32-bit filter, 512 MiB, which the machine has.
        assert_eq!(
            allocate(TYPE_BLOOM_FILTER, 1 << 22, 0, u32::MAX, 0, true, 2),
            Ok(())
        );
        assert_eq!(area(bloom_size(u32::MAX, 15)), Ok(()));
        let mut b = bloom(100, 0, 0);
        assert_eq!(b.hashes, 5);
        assert_eq!(bloom(100, 3, 0).hashes, 3);
        for v in 0u32..20 {
            b.push(&v.to_le_bytes());
        }
        for v in 0u32..20 {
            assert_eq!(b.peek(&v.to_le_bytes()), Ok(()));
        }
        // Most of what was never pushed is not there.
        let absent = (1000u32..1100)
            .filter(|v| b.peek(&v.to_le_bytes()).is_err())
            .count();
        assert!(absent > 90, "{absent}");
        // A value of bytes that are not whole words takes the hash of bytes.
        b.push(b"abc");
        assert_eq!(b.peek(b"abc"), Ok(()));
    }

    #[test]
    fn names_take_letters_digits_underscores_and_dots() {
        assert!(name(b"map_1.x\0\0\0\0\0\0\0\0\0").is_ok());
        assert_eq!(name(b"map-1\0\0\0\0\0\0\0\0\0\0\0"), Err(Errno::EINVAL));
        assert_eq!(name(b"0123456789abcdef"), Err(Errno::EINVAL));
    }

    /// A map of maps of `kind` whose template is `template`'s.
    fn maps(kind: u32, max_entries: u32, flags: u32, template: &Map) -> Map {
        let mut map = shaped(kind, max_entries, 4, flags, &Arc::default(), 9);
        map.inner = Some(Template::of(template));
        map
    }

    #[test]
    fn an_array_template_takes_arrays_of_its_entries_unless_it_is_an_inner_map() {
        let ids = Arc::default();
        let template = Template::of(&shaped(TYPE_ARRAY, 4, 8, 0, &ids, 1));
        assert!(template.fits(&shaped(TYPE_ARRAY, 4, 8, 0, &ids, 2)));
        assert!(!template.fits(&shaped(TYPE_ARRAY, 5, 8, 0, &ids, 3)));
        assert!(!template.fits(&shaped(TYPE_ARRAY, 4, 16, 0, &ids, 4)));
        assert!(!template.fits(&shaped(TYPE_ARRAY, 4, 8, flag::MMAPABLE, &ids, 5)));
        assert!(!template.fits(&shaped(TYPE_HASH, 4, 8, 0, &ids, 6)));
        let any = Template::of(&shaped(TYPE_ARRAY, 4, 8, flag::INNER_MAP, &ids, 7));
        assert!(any.fits(&shaped(TYPE_ARRAY, 9, 8, flag::INNER_MAP, &ids, 8)));
        assert!(!any.fits(&shaped(TYPE_ARRAY, 9, 8, 0, &ids, 10)));
        // Any other type's template compares no entries.
        let hash = Template::of(&shaped(TYPE_HASH, 4, 8, 0, &ids, 11));
        assert!(hash.fits(&shaped(TYPE_HASH, 9, 8, 0, &ids, 12)));
    }

    #[test]
    fn a_hash_of_maps_holds_maps_by_key_and_gives_their_ids() {
        let ids: Arc<Ids> = Arc::default();
        let inner = Arc::new(shaped(TYPE_HASH, 4, 8, 0, &ids, 21));
        let other = Arc::new(shaped(TYPE_HASH, 4, 8, 0, &ids, 22));
        let hash = maps(TYPE_HASH_OF_MAPS, 1, 0, &inner);
        let key = 5u32.to_le_bytes();
        hash.hold(&key, Arc::clone(&inner), NOEXIST).unwrap();
        assert_eq!(hash.get(&key), Ok(21u32.to_le_bytes().to_vec()));
        assert_eq!(
            hash.hold(&key, Arc::clone(&other), NOEXIST),
            Err(Errno::EEXIST)
        );
        assert_eq!(
            hash.hold(&6u32.to_le_bytes(), Arc::clone(&other), 0),
            Err(E2BIG)
        );
        assert_eq!(
            hash.hold(&6u32.to_le_bytes(), Arc::clone(&other), EXIST),
            Err(Errno::ENOENT)
        );
        // Full, it still replaces the map a key holds, and lets the old go.
        hash.hold(&key, Arc::clone(&other), EXIST).unwrap();
        assert_eq!(Arc::strong_count(&inner), 1);
        assert_eq!(hash.next(None), Ok(key.to_vec()));
        assert_eq!(hash.remove(&key), Ok(22u32.to_le_bytes().to_vec()));
        assert_eq!(Arc::strong_count(&other), 1);
        assert_eq!(hash.remove(&key), Err(Errno::ENOENT));
        // A program looks maps up, and updates none.
        assert_eq!(hash.prog_update(&key, &[0; 4], 0), Err(Errno::EINVAL));
        assert_eq!(hash.prog_delete(&key), Err(Errno::EINVAL));
    }

    #[test]
    fn an_array_of_maps_deletes_by_index_and_its_next_keys_are_an_arrays() {
        let ids: Arc<Ids> = Arc::default();
        let inner = Arc::new(shaped(TYPE_ARRAY, 4, 8, 0, &ids, 31));
        let array = maps(TYPE_ARRAY_OF_MAPS, 3, 0, &inner);
        let one = 1u32.to_le_bytes();
        assert_eq!(array.holds(&one), Err(Errno::ENOENT));
        array.hold(&one, Arc::clone(&inner), 0).unwrap();
        assert_eq!(array.get(&one), Ok(31u32.to_le_bytes().to_vec()));
        assert_eq!(array.prog_inner(&one).map(|map| map.id), Some(31));
        assert!(array.prog_lookup(&one).is_none());
        assert_eq!(array.next(None), Ok(0u32.to_le_bytes().to_vec()));
        assert_eq!(array.next(Some(&one)), Ok(2u32.to_le_bytes().to_vec()));
        assert_eq!(array.next(Some(&2u32.to_le_bytes())), Err(Errno::ENOENT));
        assert_eq!(array.remove(&3u32.to_le_bytes()), Err(E2BIG));
        assert_eq!(array.remove(&one), Ok(31u32.to_le_bytes().to_vec()));
        assert_eq!(array.remove(&one), Err(Errno::ENOENT));
        assert_eq!(array.memory(), ARRAY_HEADER + 3 * 8);
    }

    #[test]
    fn a_preallocated_hash_of_maps_counts_no_spare_elements() {
        let ids: Arc<Ids> = Arc::default();
        let inner = shaped(TYPE_HASH, 4, 8, 0, &ids, 41);
        let hash = maps(TYPE_HASH_OF_MAPS, 4, 0, &inner);
        let element = HASH_ELEMENT + 8 + 8;
        assert_eq!(
            hash.memory(),
            HASH_HEADER + BUCKET * 4 + element * 4 + POINTER * 2
        );
        let lazy = maps(TYPE_HASH_OF_MAPS, 4, flag::NO_PREALLOC, &inner);
        lazy.hold(&[1; 4], Arc::new(shaped(TYPE_HASH, 4, 8, 0, &ids, 42)), 0)
            .unwrap();
        assert_eq!(lazy.memory(), HASH_HEADER + BUCKET * 4 + element + POINTER);
    }

    #[test]
    fn a_mappable_arrays_values_are_in_its_pages_each_round8_apart() {
        let m = shaped(TYPE_ARRAY, 300, 12, flag::MMAPABLE, &Arc::default(), 1);
        let pages = match &*m.elements() {
            Elements::Array(Values::Pages(pages)) => pages.clone(),
            _ => panic!("a mappable array keeps its values in pages"),
        };
        let value: Vec<u8> = (1..=12).collect();
        m.set(&1u32.to_le_bytes(), value.clone(), 0).unwrap();
        let mut seen = [0; 16];
        pages.load(16, &mut seen);
        assert_eq!(&seen[..12], value.as_slice());
        assert_eq!(&seen[12..], &[0; 4]);
        // The last value is on the second page, which had no contents.
        m.set(&299u32.to_le_bytes(), vec![9; 12], 0).unwrap();
        pages.load(299 * 16, &mut seen);
        assert_eq!(&seen[..12], &[9; 12]);
        // What the mapping writes, a lookup gives.
        pages.fill(0, &[], None).unwrap();
        pages.store(32, b"abcdefghijkl");
        assert_eq!(m.get(&2u32.to_le_bytes()).unwrap(), b"abcdefghijkl");
        assert_eq!(m.get(&300u32.to_le_bytes()), Err(Errno::ENOENT));
    }

    #[test]
    fn an_atomic_on_a_mappable_arrays_value_is_one_against_its_mappings_writes() {
        let m = shaped(TYPE_ARRAY, 4, 16, flag::MMAPABLE, &Arc::default(), 1);
        let pages = match &*m.elements() {
            Elements::Array(Values::Pages(pages)) => pages.clone(),
            _ => panic!("a mappable array keeps its values in pages"),
        };
        let value = Arc::new(m.prog_lookup(&1u32.to_le_bytes()).unwrap());
        let add = |old: &[u8]| {
            let mut word = [0; 8];
            word[..old.len()].copy_from_slice(old);
            u64::from_le_bytes(word).wrapping_add(1).to_le_bytes()[..old.len()].to_vec()
        };
        // Four adders of each size on the value's two words, while a mapping
        // writes the 4 bytes beside the 32-bit counter in the same word (of
        // a page the mapping has touched).
        pages.fill(0, &[], None).unwrap();
        std::thread::scope(|s| {
            for _ in 0..4 {
                let value = Arc::clone(&value);
                s.spawn(move || {
                    for _ in 0..1000 {
                        value.update(0, 4, add).unwrap();
                        value.update(8, 8, add).unwrap();
                    }
                });
            }
            let pages = pages.clone();
            s.spawn(move || {
                for i in 0..1000u32 {
                    pages.store(16 + 4, &i.to_le_bytes());
                }
            });
        });
        let mut seen = [0; 16];
        value.read(0, &mut seen).unwrap();
        assert_eq!(seen[..4], 4000u32.to_le_bytes());
        assert_eq!(seen[4..8], 999u32.to_le_bytes());
        assert_eq!(seen[8..], 4000u64.to_le_bytes());
        // What it gives is what was there, and only aligned words change.
        assert_eq!(value.update(0, 4, add).unwrap(), 4000u32.to_le_bytes());
        assert_eq!(value.update(2, 4, add), Err(Errno::EFAULT));
        assert_eq!(value.update(12, 8, add), Err(Errno::EFAULT));
    }

    #[test]
    fn a_programs_lookup_in_a_mappable_array_points_into_its_pages() {
        let m = shaped(TYPE_ARRAY, 4, 12, flag::MMAPABLE, &Arc::default(), 1);
        let value = m.prog_lookup(&3u32.to_le_bytes()).unwrap();
        assert_eq!(value.len(), 12);
        value.write(4, &[7, 8]).unwrap();
        assert_eq!(value.write(11, &[0; 2]), Err(Errno::EFAULT));
        assert_eq!(m.get(&3u32.to_le_bytes()).unwrap()[4..6], [7, 8]);
        m.set(&3u32.to_le_bytes(), vec![5; 12], 0).unwrap();
        let mut out = [0; 2];
        value.read(10, &mut out).unwrap();
        assert_eq!(out, [5, 5]);
        assert_eq!(value.read(11, &mut out), Err(Errno::EFAULT));
        assert!(value.same(&m.prog_lookup(&3u32.to_le_bytes()).unwrap()));
        assert!(!value.same(&m.prog_lookup(&2u32.to_le_bytes()).unwrap()));
        assert!(m.prog_lookup(&4u32.to_le_bytes()).is_none());
    }

    /// The keys an LRU hash holds after each of many operations, as a
    /// digest: fixed before the lists were written again, so that the
    /// rewrite evicts as before.
    fn lru_trace(max_entries: u32, cpus: u64, per_cpu: bool, seed: u64) -> u64 {
        let mut lru = Lru::new(max_entries, cpus, per_cpu);
        let mut rng = seed | 1;
        let mut next = move || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mut digest: u64 = 0xcbf2_9ce4_8422_2325;
        let mut mix = |bytes: &[u8]| {
            for &b in bytes {
                digest = (digest ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
            }
        };
        let span = u64::from(max_entries) * 2 + 2;
        for _ in 0..4000 {
            let r = next();
            let key = ((r >> 8) % span).to_le_bytes().to_vec();
            let outcome = match r % 8 {
                0..=3 => {
                    let mode = [0, 0, NOEXIST, EXIST][(r >> 40) as usize % 4];
                    lru.update(&key, cell(vec![1]), mode).map(|()| 0)
                }
                4 => lru.delete(&key).map(|_| 1),
                5 | 6 => Ok(u8::from(lru.reference(&key).is_some())),
                _ => Ok(2 + u8::from(lru.get(&key).is_some())),
            };
            mix(&[match outcome {
                Ok(v) => v,
                Err(e) => 100 + e.0 as u8,
            }]);
            for k in lru.table.keys() {
                mix(k);
            }
            mix(&[0xff]);
        }
        digest
    }

    #[test]
    fn an_lru_hash_evicts_as_it_did() {
        let cases: [(u32, u64, bool, [u64; 2]); 8] = [
            (4, 1, false, [0x7af4_c27f_c587_7783, 0xffd6_d081_36fa_692a]),
            (8, 1, false, [0x13e8_2637_29c0_21ef, 0xa2e5_3fc6_2208_77db]),
            (16, 2, false, [0x1665_7061_8f84_7841, 0x873b_02a7_f346_b468]),
            (
                300,
                1,
                false,
                [0xc5ac_61ab_0698_8eea, 0x899a_69ab_d5d4_bc65],
            ),
            (3, 1, true, [0x21f3_5ed3_567b_25ed, 0x673e_3a94_c3a4_f51a]),
            (8, 2, true, [0x1b5b_e125_5ff1_c5c1, 0x6d66_5a63_af48_a1ac]),
            (16, 4, true, [0x1129_162a_23c3_e4e3, 0x4bb7_a439_2a5f_db47]),
            (40, 1, true, [0x754e_4fc3_89d0_642c, 0x5663_e938_674d_4378]),
        ];
        for (max_entries, cpus, per_cpu, expected) in cases {
            for (seed, want) in [1, 2].into_iter().zip(expected) {
                assert_eq!(
                    lru_trace(max_entries, cpus, per_cpu, seed * 0x9e37_79b9),
                    want,
                    "{max_entries} entries, {cpus} CPUs, per CPU {per_cpu}, seed {seed}"
                );
            }
        }
    }
}
