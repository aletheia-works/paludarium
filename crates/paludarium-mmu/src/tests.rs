use super::*;
fn memory(pages: u64) -> AddressSpace {
    let m = AddressSpace::new();
    m.map_shared(
        Some(GuestAddr(0x10000)),
        pages * PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    m
}
#[test]
fn atomic_width_wraps_without_touching_neighbors() {
    let m = memory(1);
    m.write(GuestAddr(0x10000), &[7, 255, 9]).unwrap();
    assert_eq!(
        m.atomic(GuestAddr(0x10001), AtomicWidth::W8, AtomicOp::Add(1))
            .unwrap()
            .old,
        255
    );
    let mut b = [0; 3];
    m.read(GuestAddr(0x10000), &mut b).unwrap();
    assert_eq!(b, [7, 0, 9]);
}
#[test]
fn failed_cmpxchg_requires_write_permission() {
    let m = memory(1);
    m.write_u64(GuestAddr(0x10000), 7).unwrap();
    m.protect_shared(GuestAddr(0x10000), PAGE_SIZE, Prot::READ)
        .unwrap();
    assert_eq!(
        m.atomic(
            GuestAddr(0x10000),
            AtomicWidth::W64,
            AtomicOp::CompareExchange {
                expected: 0,
                replacement: 9
            }
        ),
        Err(Fault {
            addr: GuestAddr(0x10000),
            write: true,
            fetch: false,
            mapped: true,
            present: true,
            bus: false,
            poison: false,
        })
    );
    assert_eq!(m.read_u64(GuestAddr(0x10000)).unwrap(), 7);
}
#[test]
fn cross_page_fault_has_no_partial_write() {
    let m = memory(1);
    m.write(GuestAddr(0x10ffc), &[1, 2, 3, 4]).unwrap();
    assert_eq!(
        m.atomic(GuestAddr(0x10ffc), AtomicWidth::W64, AtomicOp::Exchange(0)),
        Err(Fault {
            addr: GuestAddr(0x11000),
            write: true,
            fetch: false,
            mapped: false,
            present: false,
            bus: false,
            poison: false,
        })
    );
    let mut b = [0; 4];
    m.read(GuestAddr(0x10ffc), &mut b).unwrap();
    assert_eq!(b, [1, 2, 3, 4]);
}
#[test]
fn unaligned_cross_page_128bit_exchange() {
    let m = memory(2);
    let address = GuestAddr(0x10ff9);
    let value = 0x112233445566778899aabbccddeeff00;
    assert_eq!(
        m.atomic(address, AtomicWidth::W128, AtomicOp::Exchange(value))
            .unwrap()
            .old,
        0
    );
    assert_eq!(
        m.atomic(address, AtomicWidth::W128, AtomicOp::Exchange(0))
            .unwrap()
            .old,
        value
    );
}
#[test]
fn compare_exchange_returns_old_and_success() {
    let m = memory(1);
    let a = GuestAddr(0x10000);
    assert_eq!(
        m.atomic(
            a,
            AtomicWidth::W32,
            AtomicOp::CompareExchange {
                expected: 0,
                replacement: 7
            }
        )
        .unwrap(),
        AtomicResult {
            old: 0,
            exchanged: true
        }
    );
    assert_eq!(
        m.atomic(
            a,
            AtomicWidth::W32,
            AtomicOp::CompareExchange {
                expected: 0,
                replacement: 9
            }
        )
        .unwrap(),
        AtomicResult {
            old: 7,
            exchanged: false
        }
    );
    assert_eq!(m.read_u64(a).unwrap(), 7);
}
#[test]
fn atomic_operations_share_normal_memory_view() {
    let m = memory(1);
    let a = GuestAddr(0x10000);
    m.write_u64(a, 0xff).unwrap();
    for op in [
        AtomicOp::And(0xf),
        AtomicOp::Or(0x10),
        AtomicOp::Xor(3),
        AtomicOp::Sub(1),
        AtomicOp::Not,
        AtomicOp::Neg,
    ] {
        m.atomic(a, AtomicWidth::W64, op).unwrap();
    }
    assert_eq!(m.read_u64(a).unwrap(), 0x1c);
}
#[test]
fn mapping_mutation_and_fetch_use_same_view() {
    let m = memory(1);
    let a = GuestAddr(0x10000);
    m.protect_shared(a, PAGE_SIZE, Prot::READ_EXEC.union(Prot::WRITE))
        .unwrap();
    m.fetch(a, &mut [0]).unwrap();
    let generation = m.code_generation();
    m.atomic(a, AtomicWidth::W8, AtomicOp::Exchange(0x90))
        .unwrap();
    assert!(m.code_generation() > generation);
    let mut b = [0];
    m.fetch(a, &mut b).unwrap();
    assert_eq!(b, [0x90]);
    m.unmap_shared(a, PAGE_SIZE).unwrap();
    assert!(m.fetch(a, &mut b).is_err());
}
#[test]
fn all_bytes_permissions_preflight_before_128_update() {
    let m = memory(2);
    let a = GuestAddr(0x10ff8);
    m.write(a, &[0xa5; 16]).unwrap();
    m.protect_shared(GuestAddr(0x11000), PAGE_SIZE, Prot::READ)
        .unwrap();
    assert!(
        m.atomic(a, AtomicWidth::W128, AtomicOp::Exchange(0))
            .is_err()
    );
    let mut b = [0; 16];
    m.read(a, &mut b).unwrap();
    assert_eq!(b, [0xa5; 16]);
}
#[test]
fn stack_write_probe_preserves_bytes_and_observes_protection() {
    let m = memory(1);
    m.write_u64(GuestAddr(0x10000), 0x123456789abcdef0).unwrap();
    m.check_write(GuestAddr(0x10000), 8).unwrap();
    assert_eq!(m.read_u64(GuestAddr(0x10000)).unwrap(), 0x123456789abcdef0);
    m.protect_shared(GuestAddr(0x10000), PAGE_SIZE, Prot::READ)
        .unwrap();
    assert!(m.check_write(GuestAddr(0x10000), 1).is_err());
    assert!(m.check_write(GuestAddr(0xffff), 1).is_err());
    assert_eq!(m.read_u64(GuestAddr(0x10000)).unwrap(), 0x123456789abcdef0);
}

#[test]
fn a_replacing_map_takes_the_place_of_what_was_mapped() {
    let m = memory(2);
    let a = GuestAddr(0x10000);
    m.write_u64(a, 7).unwrap();
    m.write_u64(GuestAddr(0x10000 + PAGE_SIZE), 8).unwrap();
    let generation = m.code_generation();
    let map =
        |at, prot, backing| m.map_backed(at, PAGE_SIZE, prot, MappingKind::Anonymous, backing);
    assert_eq!(
        map(Placement::Replacing(a), Prot::READ_EXEC, Backing::None),
        Ok(a)
    );
    // The page is new, zero and executable; the next one stays as it was.
    assert_eq!(m.read_u64(a).unwrap(), 0);
    assert!(m.write_u64(a, 1).is_err());
    m.fetch(a, &mut [0]).unwrap();
    assert_eq!(m.read_u64(GuestAddr(0x10000 + PAGE_SIZE)).unwrap(), 8);
    assert_ne!(m.code_generation(), generation);
    // Where nothing was mapped, it maps; a bad range maps nothing.
    let free = GuestAddr(0x40000);
    assert_eq!(
        map(Placement::Replacing(free), Prot::READ, Backing::None),
        Ok(free)
    );
    assert_eq!(
        map(
            Placement::Replacing(GuestAddr(0x40001)),
            Prot::READ,
            Backing::None
        ),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        map(Placement::Exactly(free), Prot::READ, Backing::None),
        Err(Errno::EEXIST)
    );
}
#[test]
fn a_backed_map_shows_its_backing_or_nothing() {
    let m = memory(1);
    let a = GuestAddr(0x10000);
    let pages = SharedPages::new();
    pages.fill(0, &[0x5a], None).unwrap();
    let backing = Backing::Shared {
        pages: &pages,
        offset: 0,
        writes: SharedWrites::Allowed,
    };
    assert_eq!(
        m.map_backed(
            Placement::Replacing(a),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::File,
            backing
        ),
        Ok(a)
    );
    assert_eq!(m.read_value(a, 1), Ok(0x5a));
    // A page cache without its file cannot back a private mapping: the new
    // mapping goes, and the one it replaced stays gone.
    let cache = Backing::Cache {
        pages: &pages,
        offset: 0,
    };
    assert_eq!(
        m.map_backed(
            Placement::Replacing(a),
            PAGE_SIZE,
            Prot::READ,
            MappingKind::File,
            cache
        ),
        Err(Errno::EINVAL)
    );
    assert!(!m.read(a, &mut [0]).unwrap_err().mapped);
    // Placed anywhere, it lands where there is room.
    let anywhere = m
        .map_backed(
            Placement::Near(None),
            PAGE_SIZE,
            Prot::READ,
            MappingKind::File,
            backing,
        )
        .unwrap();
    assert_eq!(m.read_value(anywhere, 1), Ok(0x5a));
}

mod signals_time_tests {
    use super::*;
    include!("signals_time_tests.rs");
}
#[test]
fn another_task_copies_page_by_page_as_linux_pins() {
    let mut m = AddressSpace::new();
    for (at, prot) in [
        (0x10000, Prot::READ_WRITE),
        (0x11000, Prot::READ),
        (0x12000, Prot::WRITE),
    ] {
        m.map(Some(GuestAddr(at)), PAGE_SIZE, prot, MappingKind::Anonymous)
            .unwrap();
    }
    m.write(GuestAddr(0x10ffc), b"abcd").unwrap();
    let view = m.view();
    let mut buf = [0; 16];
    // Up to the write-only page, which has no VM_READ.
    assert_eq!(view.read_pages(0x10ffc, &mut buf[..8]), Some(8));
    assert_eq!(&buf[..4], b"abcd");
    assert_eq!(view.read_pages(0x11ffc, &mut buf), Some(4));
    assert_eq!(view.read_pages(0x12000, &mut buf), Some(0));
    // Up to the read-only page; the write-only one takes bytes.
    assert_eq!(view.write_pages(0x10ff8, b"12345678"), Some(8));
    assert_eq!(view.write_pages(0x10ffc, b"wxyz1234"), Some(4));
    assert_eq!(view.write_pages(0x12000, b"wo"), Some(2));
    assert_eq!(view.write_pages(0x13000, b"no"), Some(0));
    m.read(GuestAddr(0x10ff8), &mut buf[..8]).unwrap();
    assert_eq!(&buf[..8], b"1234wxyz");
    drop(m);
    assert_eq!(view.read_pages(0x10000, &mut buf), None);
    assert_eq!(view.write_pages(0x10000, b"x"), None);
}
#[test]
fn page_state_tells_untouched_read_and_written_pages_apart() {
    let mut m = AddressSpace::new();
    m.map(
        Some(GuestAddr(0x20000)),
        3 * PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    m.map_backed(
        Placement::Exactly(GuestAddr(0x30000)),
        2 * PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
        Backing::SharedAnonymous(SharedWrites::Allowed, None),
    )
    .unwrap();
    m.write(GuestAddr(0x20000), &[1]).unwrap();
    let mut byte = [0u8];
    m.read(GuestAddr(0x21000), &mut byte).unwrap();
    m.read(GuestAddr(0x30000), &mut byte).unwrap();
    let states = |space: &AddressSpace| {
        [0x20000, 0x21fff, 0x22000, 0x30000, 0x31000, 0x40000]
            .map(|addr| space.page_state(GuestAddr(addr)))
    };
    let expected = [
        Some(PageState::Present),
        Some(PageState::Zero),
        Some(PageState::Absent),
        Some(PageState::Present),
        Some(PageState::Absent),
        None,
    ];
    assert_eq!(states(&m), expected);
    assert_eq!(m.view().page_state(0x21000), Some(PageState::Zero));
    // A child of fork shares the written page and the zero page, as
    // Linux copies the page table of a VMA with an anon_vma.
    assert_eq!(states(&m.fork().unwrap())[..3], expected[..3]);
    // Discarded, a written page has none again.
    m.discard_shared(GuestAddr(0x20000), PAGE_SIZE).unwrap();
    assert_eq!(m.page_state(GuestAddr(0x20000)), Some(PageState::Absent));
}

#[test]
fn vma_flags_follow_linux_vm_flags() {
    let mut m = AddressSpace::new();
    let flags = |m: &AddressSpace, at: u64| m.view().vma_from(at).unwrap().flags;
    let vmas = |m: &AddressSpace, from: u64, to: u64| {
        let mut count = 0;
        let mut at = from;
        while let Some(vma) = m.view().vma_from(at).filter(|v| v.start < to) {
            count += 1;
            at = vma.end;
        }
        count
    };
    let base = vm::MAYREAD | vm::MAYWRITE | vm::MAYEXEC | vm::SOFTDIRTY;
    let rw = vm::READ | vm::WRITE;
    // Private memory that may be written is charged.
    let at = m
        .map(
            Some(GuestAddr(0x10000)),
            3 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap()
        .0;
    assert_eq!(flags(&m, at), base | rw | vm::ACCOUNT);
    // Advice splits a VMA off and merges it again once the flags agree.
    let middle = at + PAGE_SIZE;
    let advise = |m: &AddressSpace, advice| {
        m.advise_flags(GuestAddr(middle), middle + PAGE_SIZE, advice)
            .unwrap();
    };
    advise(&m, FlagAdvice::Read(Some(ReadHint::Random)));
    assert_eq!(flags(&m, middle), base | rw | vm::ACCOUNT | vm::RAND_READ);
    assert_eq!(vmas(&m, at, at + 3 * PAGE_SIZE), 3);
    advise(&m, FlagAdvice::Read(None));
    assert_eq!(vmas(&m, at, at + 3 * PAGE_SIZE), 1);
    advise(&m, FlagAdvice::HugePages(false));
    advise(&m, FlagAdvice::Mergeable(true));
    assert_eq!(
        flags(&m, middle),
        base | rw | vm::ACCOUNT | vm::NOHUGEPAGE | vm::MERGEABLE
    );
    // Never written, anonymous memory gives its charge back as it stops
    // being writable; written, it keeps it.
    let fresh = m
        .map(
            Some(GuestAddr(0x20000)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    m.protect(fresh, PAGE_SIZE, Prot::READ).unwrap();
    assert_eq!(flags(&m, fresh.0), base | vm::READ);
    m.protect(fresh, PAGE_SIZE, Prot::READ_WRITE).unwrap();
    m.write(fresh, b"x").unwrap();
    m.protect(fresh, PAGE_SIZE, Prot::READ).unwrap();
    assert_eq!(flags(&m, fresh.0), base | vm::READ | vm::ACCOUNT);
    // MAP_NORESERVE takes it out of the charge; MAP_STACK keeps huge pages
    // away.
    let new = m
        .map(
            Some(GuestAddr(0x30000)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    m.flag_new(new, new.0 + PAGE_SIZE, true, true);
    assert_eq!(flags(&m, new.0), base | rw | vm::NORESERVE | vm::NOHUGEPAGE);
    // Shared memory is not charged, and its file decides what it may do.
    let pages = SharedPages::new();
    for (writes, extra) in [
        (SharedWrites::Allowed, vm::SHARED | vm::MAYWRITE),
        (SharedWrites::Sealed, vm::SHARED),
        (SharedWrites::ReadOnly, 0),
    ] {
        let at = m
            .map(None, PAGE_SIZE, Prot::READ, MappingKind::File)
            .unwrap();
        m.share_pages(at, PAGE_SIZE, &pages, 0, writes).unwrap();
        let expected = vm::READ | vm::MAYREAD | vm::MAYEXEC | vm::MAYSHARE | vm::SOFTDIRTY | extra;
        assert_eq!(flags(&m, at.0), expected, "{writes:?}");
        // A sealed file still lets remap_file_pages map it again.
        assert_eq!(
            m.remap_shared_pages(at, PAGE_SIZE, Ok(0)).is_ok(),
            writes != SharedWrites::ReadOnly,
            "{writes:?}"
        );
    }
    // The initial stack is not soft-dirty.
    let stack = m
        .map(
            Some(GuestAddr(0x7000_0000)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Stack,
        )
        .unwrap();
    assert_eq!(
        flags(&m, stack.0),
        base & !vm::SOFTDIRTY | rw | vm::GROWSDOWN | vm::ACCOUNT
    );
}

#[test]
fn usage_counts_pages_as_linux_smaps_does() {
    let mut m = AddressSpace::new();
    let at = m
        .map(
            Some(GuestAddr(0x10000)),
            4 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    let mut byte = [0];
    m.read(at, &mut byte).unwrap();
    m.write(GuestAddr(at.0 + PAGE_SIZE), b"x").unwrap();
    m.write(GuestAddr(at.0 + 2 * PAGE_SIZE), b"x").unwrap();
    let usage = |m: &AddressSpace| m.view().usage(at.0, at.0 + 4 * PAGE_SIZE).unwrap();
    // The page only read shows the zero page, which is not counted.
    let written = usage(&m);
    assert_eq!(
        (written.resident, written.anonymous, written.private_dirty),
        (2, 2, 2)
    );
    // After a fork the pages are shared until either writes them.
    let child = m.fork().unwrap();
    let shared = usage(&child);
    assert_eq!(
        (shared.resident, shared.shared_dirty, shared.private_dirty),
        (2, 2, 0)
    );
    // Shared memory's pages are not anonymous, and dirty once written.
    let s = m
        .map(
            Some(GuestAddr(0x40000)),
            2 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    m.mark_shared(s, 2 * PAGE_SIZE).unwrap();
    m.write(s, b"x").unwrap();
    let pages = m.view().usage(s.0, s.0 + 2 * PAGE_SIZE).unwrap();
    assert_eq!(
        (pages.resident, pages.anonymous, pages.private_dirty),
        (1, 0, 1)
    );
}

#[test]
fn a_mapping_that_grows_down_grows_as_linux_expand_downwards_does() {
    let m = AddressSpace::new();
    let top = 0x4000_0000;
    let at = m
        .map_backed(
            Placement::Exactly(GuestAddr(top)),
            2 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
            Backing::None,
        )
        .unwrap();
    // Not before it is marked.
    assert!(!m.grow_down(GuestAddr(top - 1), u64::MAX, u64::MAX, Overcommit::Always));
    m.grow_new_down(at, top + 2 * PAGE_SIZE);
    let start = |m: &AddressSpace| m.vma_at(GuestAddr(top)).unwrap().0.0;
    // An access anywhere below takes the pages from its own up.
    assert!(m.grow_down(
        GuestAddr(top - 3 * PAGE_SIZE + 5),
        u64::MAX,
        u64::MAX,
        Overcommit::Always
    ));
    assert_eq!(start(&m), top - 3 * PAGE_SIZE);
    m.write(GuestAddr(top - 3 * PAGE_SIZE), &[7]).unwrap();
    assert!(m.view().vma_from(top).unwrap().flags & vm::GROWSDOWN != 0);
    // Within it, nothing grows, a guard page included.
    assert!(!m.grow_down(
        GuestAddr(top - PAGE_SIZE),
        u64::MAX,
        u64::MAX,
        Overcommit::Always
    ));
    m.guard(GuestAddr(top - PAGE_SIZE), top, true).unwrap();
    assert!(!m.grow_down(
        GuestAddr(top - PAGE_SIZE),
        u64::MAX,
        u64::MAX,
        Overcommit::Always
    ));
    m.guard(GuestAddr(top - PAGE_SIZE), top, false).unwrap();
    // RLIMIT_STACK bounds the whole VMA, 5 pages here.
    let low = top - 3 * PAGE_SIZE;
    assert!(!m.grow_down(
        GuestAddr(low - 2 * PAGE_SIZE),
        6 * PAGE_SIZE,
        u64::MAX,
        Overcommit::Always
    ));
    assert!(m.grow_down(
        GuestAddr(low - PAGE_SIZE),
        6 * PAGE_SIZE,
        u64::MAX,
        Overcommit::Always
    ));
    let low = low - PAGE_SIZE;
    // A mapping below that can be accessed keeps the guard gap free.
    let other = low - STACK_GUARD_GAP - PAGE_SIZE;
    m.map_shared(
        Some(GuestAddr(other)),
        PAGE_SIZE,
        Prot::READ,
        MappingKind::Anonymous,
    )
    .unwrap();
    assert!(!m.grow_down(
        GuestAddr(low - PAGE_SIZE),
        u64::MAX,
        u64::MAX,
        Overcommit::Always
    ));
    m.protect_shared(GuestAddr(other), PAGE_SIZE, Prot::NONE)
        .unwrap();
    assert!(m.grow_down(
        GuestAddr(low - PAGE_SIZE),
        u64::MAX,
        u64::MAX,
        Overcommit::Always
    ));
    // A hint in the gap is not taken, and the search leaves the gap free.
    let gap_start = low - PAGE_SIZE - STACK_GUARD_GAP;
    let hinted = m
        .map_backed(
            Placement::Near(Some(GuestAddr(low - 3 * PAGE_SIZE))),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
            Backing::None,
        )
        .unwrap();
    assert!(hinted.0 + PAGE_SIZE <= gap_start || hinted.0 >= top + 2 * PAGE_SIZE);
    m.unmap_shared(hinted, PAGE_SIZE).unwrap();
    m.unmap_shared(GuestAddr(other), PAGE_SIZE).unwrap();
    let mut space = AddressSpace::new();
    space.set_mmap_top(GuestAddr(top + 2 * PAGE_SIZE));
    let at = space
        .map(
            Some(GuestAddr(top)),
            2 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    space.grow_new_down(at, top + 2 * PAGE_SIZE);
    let found = space
        .map(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
        .unwrap();
    assert_eq!(found.0, top - STACK_GUARD_GAP - PAGE_SIZE);
    // Nor below the lowest address a mapping may have.
    let mut low = AddressSpace::new();
    low.map(
        Some(GuestAddr(MMAP_MIN_ADDR)),
        PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Stack,
    )
    .unwrap();
    assert!(!low.grow_down(
        GuestAddr(MMAP_MIN_ADDR - 1),
        u64::MAX,
        u64::MAX,
        Overcommit::Always
    ));
}

#[test]
fn spaces_follow_their_machine_s_mmap_min_addr() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    let min = Arc::new(AtomicU64::new(MMAP_MIN_ADDR));
    let mut space = AddressSpace::new().with_min_addr(Arc::clone(&min));
    assert_eq!(space.min_addr(), MMAP_MIN_ADDR);
    space
        .map(
            Some(GuestAddr(MMAP_MIN_ADDR)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Stack,
        )
        .unwrap();
    assert!(!space.grow_down(
        GuestAddr(MMAP_MIN_ADDR - 1),
        u64::MAX,
        u64::MAX,
        Overcommit::Always
    ));
    // Lowered, a stack grows below the old bound, in the space and in its
    // fork, which shares the value.
    min.store(PAGE_SIZE, Ordering::SeqCst);
    let fork = space.fork().unwrap();
    assert_eq!(fork.min_addr(), PAGE_SIZE);
    assert!(space.grow_down(
        GuestAddr(MMAP_MIN_ADDR - 1),
        u64::MAX,
        u64::MAX,
        Overcommit::Always
    ));
    assert!(!space.grow_down(
        GuestAddr(PAGE_SIZE - 1),
        u64::MAX,
        u64::MAX,
        Overcommit::Always
    ));
    // Raised, nothing without a fixed address goes below it, from the
    // bottom up or in the first 2 GiB (`MAP_32BIT`).
    min.store(0x5000_0000, Ordering::SeqCst);
    space.set_bottom_up(Some(GuestAddr(0x1000_0000)));
    let found = space
        .map(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
        .unwrap();
    assert_eq!(found.0, 0x5000_0000);
    // Another space keeps its own.
    assert_eq!(AddressSpace::new().min_addr(), MMAP_MIN_ADDR);
}

#[test]
fn a_charged_mapping_grows_down_only_by_what_overcommit_allows() {
    let m = AddressSpace::new();
    let top = 0x4000_0000;
    let at = m
        .map_shared(
            Some(GuestAddr(top)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    m.grow_new_down(at, top + PAGE_SIZE);
    // Two new pages, which a strict overcommit with room for two refuses,
    // as its room must stay above what it takes.
    let low = top - 2 * PAGE_SIZE;
    assert!(!m.grow_down(
        GuestAddr(low),
        u64::MAX,
        u64::MAX,
        Overcommit::Never { room: 2 }
    ));
    assert!(!m.grow_down(
        GuestAddr(low),
        u64::MAX,
        u64::MAX,
        Overcommit::Guess { pages: 1 }
    ));
    assert_eq!(m.vma_at(GuestAddr(top)).unwrap().0.0, top);
    assert!(m.grow_down(
        GuestAddr(low),
        u64::MAX,
        u64::MAX,
        Overcommit::Never { room: 3 }
    ));
    assert_eq!(m.vma_at(GuestAddr(top)).unwrap().0.0, low);
    // One `MAP_NORESERVE` takes out of the charge is not weighed, as
    // master's `acct_stack_growth` weighs only a charged one.
    let other = 0x3000_0000;
    let at = m
        .map_shared(
            Some(GuestAddr(other)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    m.grow_new_down(at, other + PAGE_SIZE);
    m.flag_new(at, other + PAGE_SIZE, true, false);
    assert!(m.grow_down(
        GuestAddr(other - PAGE_SIZE),
        u64::MAX,
        u64::MAX,
        Overcommit::Never { room: 0 }
    ));
}

#[test]
fn a_locked_mapping_grows_down_within_the_lock_limit() {
    let m = AddressSpace::new();
    let top = 0x4000_0000;
    let at = m
        .map_shared(
            Some(GuestAddr(top)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    m.grow_new_down(at, top + PAGE_SIZE);
    m.lock(at, top + PAGE_SIZE, Some(Lock::OnFault)).unwrap();
    assert!(!m.grow_down(GuestAddr(top - PAGE_SIZE), u64::MAX, 1, Overcommit::Always));
    assert!(m.grow_down(GuestAddr(top - PAGE_SIZE), u64::MAX, 2, Overcommit::Always));
    assert_eq!(m.locked_pages(), 2);
}

#[test]
fn a_userfaultfd_registration_faults_on_missing_pages_only() {
    let m = AddressSpace::new();
    let s = m
        .map_shared(
            Some(GuestAddr(0x40000)),
            2 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    m.mark_shared(s, 2 * PAGE_SIZE).unwrap();
    let child = m.fork().unwrap();
    // A page the child's mapping of the memory has is no missing page.
    child.write(GuestAddr(s.0 + PAGE_SIZE), b"k").unwrap();
    let view = m.view();
    assert_eq!(
        view.userfault_register(s.0, s.0 + 2 * PAGE_SIZE, 7, 1),
        Ok(Reregistered::default())
    );
    let missing = m.read(s, &mut [0]).unwrap_err();
    assert!(missing.mapped && !missing.present && !missing.write);
    assert_eq!(m.userfault_at(s), Some(7));
    assert_eq!(view.userfault_at(s.0 + 5), Some(7));
    // An access the protection refuses is the CPU's fault.
    assert_eq!(
        m.userfault_for(s, true, false),
        Some((7, UserfaultReason::Missing))
    );
    assert_eq!(m.userfault_for(s, false, true), None);
    // A guarded page is neither a fault nor a page to fill.
    m.guard(GuestAddr(s.0), s.0 + PAGE_SIZE, true).unwrap();
    assert_eq!(m.userfault_for(s, false, false), None);
    assert_eq!(
        view.userfault_fill(s.0, s.0 + PAGE_SIZE, s.0, None, false),
        Err(Errno::EEXIST)
    );
    m.guard(GuestAddr(s.0), s.0 + PAGE_SIZE, false).unwrap();
    let mut byte = [0];
    m.read(GuestAddr(s.0 + PAGE_SIZE), &mut byte).unwrap();
    assert_eq!(byte, [b'k']);
    assert_eq!(view.userfault_target(s.0, s.0 + 2 * PAGE_SIZE), Ok(1));
    assert_eq!(
        view.userfault_fill(s.0, s.0 + PAGE_SIZE, s.0 + PAGE_SIZE, None, false),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        view.userfault_fill(s.0, s.0 + PAGE_SIZE, s.0, Some(b"h"), false),
        Ok(())
    );
    m.read(s, &mut byte).unwrap();
    assert_eq!(byte, [b'h']);
    // The child sees the page the fill gave the memory.
    child.read(s, &mut byte).unwrap();
    assert_eq!(byte, [b'h']);
    // The registration is the space's own, and goes with release.
    assert!(child.userfault_at(s).is_none());
    view.userfault_release(7);
    assert!(m.mappings().all(|mapping| mapping.userfault.is_none()));
    // A space that is gone takes none.
    let gone = AddressSpace::new().view();
    assert!(!gone.lives());
    assert_eq!(
        gone.userfault_register(s.0, s.0 + PAGE_SIZE, 7, 1),
        Err(Errno::ENOMEM)
    );
    assert_eq!(
        gone.userfault_unregister(s.0, s.0 + PAGE_SIZE, 7),
        Err(Errno::ENOMEM)
    );
    assert_eq!(
        gone.userfault_fill(s.0, s.0 + PAGE_SIZE, s.0, None, false),
        Err(Errno(3))
    );
    assert_eq!(gone.userfault_target(s.0, s.0 + PAGE_SIZE), Err(Errno(3)));
    assert!(gone.userfault_at(s.0).is_none());
}

#[test]
fn a_userfaultfd_write_protection_faults_on_writes_while_registered() {
    let mut m = AddressSpace::new();
    let a = m
        .map(
            Some(GuestAddr(0x80000)),
            3 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    m.write(a, b"a").unwrap();
    let view = m.view();
    // Neither minor faults nor write protection of shared memory are taken.
    assert_eq!(
        view.userfault_register(a.0, a.0 + PAGE_SIZE, 7, Userfault::MINOR),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        view.userfault_write_protect(a.0, a.0 + PAGE_SIZE, true),
        Err(Errno::ENOENT)
    );
    assert_eq!(
        view.userfault_register(a.0, a.0 + 2 * PAGE_SIZE, 7, Userfault::WP),
        Ok(Reregistered::default())
    );
    assert_eq!(
        view.userfault_write_protect(a.0, a.0 + 3 * PAGE_SIZE, true),
        Err(Errno::ENOENT)
    );
    // The VMA before the one not registered was left as it was.
    m.write(a, b"a").unwrap();
    // Only the page with an entry is protected.
    view.userfault_write_protect(a.0, a.0 + 2 * PAGE_SIZE, true)
        .unwrap();
    let page = GuestAddr(a.0 + PAGE_SIZE);
    m.write(page, b"x").unwrap();
    assert_eq!(
        view.userfault_target(a.0, a.0 + PAGE_SIZE),
        Ok(Userfault::WP)
    );
    let mut byte = [0];
    m.read(a, &mut byte).unwrap();
    let fault = m.write(a, b"c").unwrap_err();
    assert!(fault.mapped && fault.present && fault.write);
    assert_eq!(
        m.userfault_for(a, true, false),
        Some((7, UserfaultReason::Protected))
    );
    assert_eq!(m.userfault_for(a, false, false), None);
    // Read before the write: the thread's TLB entry is read-only too.
    view.userfault_write_protect(page.0, page.0 + PAGE_SIZE, true)
        .unwrap();
    m.read(page, &mut byte).unwrap();
    assert!(m.write(page, b"y").is_err());
    // A protection that refuses writes is the CPU's fault; giving writes
    // back keeps the page protected.
    m.protect(a, PAGE_SIZE, Prot::READ).unwrap();
    assert_eq!(m.userfault_for(a, true, false), None);
    m.protect(a, PAGE_SIZE, Prot::READ_WRITE).unwrap();
    assert!(m.write(a, b"d").is_err());
    // A child's mapping is not registered, nor its pages protected.
    let child = m.fork().unwrap();
    child.write(a, b"e").unwrap();
    m.read(a, &mut byte).unwrap();
    assert_eq!(byte, [b'a']);
    assert_eq!(
        view.userfault_write_protect(a.0, a.0 + PAGE_SIZE, false),
        Ok(())
    );
    m.write(a, b"f").unwrap();
    child.read(a, &mut byte).unwrap();
    assert_eq!(byte, [b'e']);
    // A fill may protect its page.
    view.userfault_prepare_fill(a.0);
    m.discard_shared(page, PAGE_SIZE).unwrap();
    assert_eq!(
        view.userfault_fill(page.0, page.0 + PAGE_SIZE, page.0, Some(b"g"), true),
        Ok(())
    );
    assert!(m.write(page, b"h").is_err());
    // Unregistering ends the protection.
    view.userfault_unregister(a.0, a.0 + 2 * PAGE_SIZE, 7)
        .unwrap();
    m.write(page, b"i").unwrap();
    assert!(m.mappings().all(|mapping| mapping.userfault.is_none()));
    // A registration it has the modes of already keeps the protection.
    view.userfault_register(a.0, a.0 + PAGE_SIZE, 7, Userfault::WP | Userfault::MISSING)
        .unwrap();
    view.userfault_write_protect(a.0, a.0 + PAGE_SIZE, true)
        .unwrap();
    view.userfault_register(a.0, a.0 + PAGE_SIZE, 7, Userfault::WP | Userfault::MISSING)
        .unwrap();
    assert!(m.write(a, b"j").is_err());
    // One without it is refused, and changes nothing.
    assert_eq!(
        view.userfault_register(a.0, a.0 + PAGE_SIZE, 7, Userfault::MISSING),
        Err(Errno(16))
    );
    assert!(m.write(a, b"j").is_err());
    // One without another mode takes that away, and its waits end.
    assert_eq!(
        view.userfault_register(a.0, a.0 + PAGE_SIZE, 7, Userfault::WP),
        Ok(Reregistered {
            woken: vec![(a.0, a.0 + PAGE_SIZE)],
            refused: None,
        })
    );
    assert!(m.write(a, b"j").is_err());
    // The release ends the protection.
    view.userfault_release(7);
    m.write(a, b"k").unwrap();
    // Shared memory takes write protection too.
    let s = m
        .map_shared(
            Some(GuestAddr(0x100000)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    m.mark_shared(s, PAGE_SIZE).unwrap();
    assert_eq!(
        view.userfault_register(s.0, s.0 + PAGE_SIZE, 7, Userfault::WP),
        Ok(Reregistered::default())
    );
    let gone = AddressSpace::new().view();
    assert_eq!(
        gone.userfault_write_protect(a.0, a.0 + PAGE_SIZE, true),
        Err(Errno(3))
    );
}
#[test]
fn a_userfaultfd_poison_raises_a_bus_error_until_a_discard() {
    let mut m = AddressSpace::new();
    let a = m
        .map(
            Some(GuestAddr(0x90000)),
            3 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    let page = |n: u64| GuestAddr(a.0 + n * PAGE_SIZE);
    m.write(page(1), b"a").unwrap();
    let view = m.view();
    // Only a registered range is poisoned.
    assert_eq!(
        view.userfault_poison(a.0, a.0 + PAGE_SIZE, a.0),
        Err(Errno::ENOENT)
    );
    view.userfault_register(a.0, a.0 + 3 * PAGE_SIZE, 7, Userfault::MISSING)
        .unwrap();
    view.userfault_prepare_fill(a.0);
    assert_eq!(view.userfault_poison(a.0, a.0 + PAGE_SIZE, a.0), Ok(()));
    // A page with an entry or poison already is `EEXIST`, for a zero page
    // too; a copy replaces the poison.
    assert_eq!(
        view.userfault_poison(a.0, a.0 + 2 * PAGE_SIZE, page(1).0),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        view.userfault_poison(a.0, a.0 + PAGE_SIZE, a.0),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        view.userfault_fill(a.0, a.0 + PAGE_SIZE, a.0, None, false),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        view.userfault_poison(a.0, a.0 + 3 * PAGE_SIZE, page(2).0),
        Ok(())
    );
    let copied = [b'c'; PAGE_SIZE as usize];
    assert_eq!(
        view.userfault_fill(page(2).0, page(3).0, page(2).0, Some(&copied), false),
        Ok(())
    );
    let mut byte = [0];
    m.read(GuestAddr(page(2).0 + 7), &mut byte).unwrap();
    assert_eq!(byte, [b'c']);
    assert_eq!(
        view.userfault_fill(page(2).0, page(3).0, page(2).0, Some(&copied), false),
        Err(Errno::EEXIST)
    );
    // Every access is the poison's bus error, not the userfaultfd's wait.
    for fault in [
        m.read(a, &mut [0]).unwrap_err(),
        m.write(GuestAddr(a.0 + 9), b"b").unwrap_err(),
    ] {
        assert!(fault.poison && fault.bus && fault.mapped && !fault.present);
    }
    assert_eq!(m.userfault_at(a), None);
    // An access the protection refuses is the CPU's fault before it.
    m.protect(a, PAGE_SIZE, Prot::READ).unwrap();
    let refused = m.write(a, b"c").unwrap_err();
    assert!(!refused.poison && !refused.bus);
    m.protect(a, PAGE_SIZE, Prot::READ_WRITE).unwrap();
    // The poison outlasts the registration, and a child of private memory
    // has it too.
    view.userfault_unregister(a.0, a.0 + 3 * PAGE_SIZE, 7)
        .unwrap();
    assert!(m.read(a, &mut [0]).unwrap_err().poison);
    let child = m.fork().unwrap();
    assert!(child.read(a, &mut [0]).unwrap_err().poison);
    // It moves with the pages.
    let moved = m
        .remap_shared(
            a,
            2 * PAGE_SIZE,
            2 * PAGE_SIZE,
            Remap {
                may_move: true,
                fixed: true,
                keep_old: false,
                new_addr: GuestAddr(0xa0000),
                low: false,
                overcommit: Overcommit::Always,
            },
        )
        .unwrap();
    assert!(m.read(moved, &mut [0]).unwrap_err().poison);
    m.read(GuestAddr(moved.0 + PAGE_SIZE), &mut byte).unwrap();
    assert_eq!(byte, [b'a']);
    // A guard replaces it, and removing the guard leaves an empty page.
    m.guard(moved, moved.0 + PAGE_SIZE, true).unwrap();
    assert!(!m.read(moved, &mut [0]).unwrap_err().poison);
    m.guard(moved, moved.0 + PAGE_SIZE, false).unwrap();
    m.read(moved, &mut byte).unwrap();
    assert_eq!(byte, [0]);
    // A discard ends it, as an unmap does; so does `MADV_FREE`'s.
    assert!(child.read(a, &mut [0]).unwrap_err().poison);
    child.discard_shared(a, PAGE_SIZE).unwrap();
    child.read(a, &mut byte).unwrap();
    assert_eq!(byte, [0]);
    m.discard_shared(moved, PAGE_SIZE).unwrap();
    m.read(moved, &mut byte).unwrap();
    assert_eq!(byte, [0]);
    child.unmap_shared(a, PAGE_SIZE).unwrap();
    child
        .map_shared(Some(a), PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
        .unwrap();
    child.read(a, &mut byte).unwrap();
    assert_eq!(byte, [0]);
    // Shared memory is poisoned in this mapping only, and a child's mapping
    // of it does not have the poison.
    let s = m
        .map_shared(
            Some(GuestAddr(0xb0000)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    m.mark_shared(s, PAGE_SIZE).unwrap();
    let sharer = m.fork().unwrap();
    sharer.write(s, b"s").unwrap();
    view.userfault_register(s.0, s.0 + PAGE_SIZE, 7, Userfault::MISSING)
        .unwrap();
    assert_eq!(view.userfault_poison(s.0, s.0 + PAGE_SIZE, s.0), Ok(()));
    assert!(m.read(s, &mut [0]).unwrap_err().poison);
    sharer.read(s, &mut byte).unwrap();
    assert_eq!(byte, [b's']);
    let other = m.fork().unwrap();
    other.read(s, &mut byte).unwrap();
    assert_eq!(byte, [b's']);
    m.clear_poisons(s, PAGE_SIZE);
    m.read(s, &mut byte).unwrap();
    assert_eq!(byte, [b's']);
    // A space that is gone takes none.
    let gone = AddressSpace::new().view();
    assert_eq!(
        gone.userfault_poison(a.0, a.0 + PAGE_SIZE, a.0),
        Err(Errno(3))
    );
}

#[test]
fn a_userfaultfd_move_moves_exclusive_pages_and_refuses_markers() {
    let mut m = AddressSpace::new();
    let dst = m
        .map(
            Some(GuestAddr(0x90000)),
            4 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap()
        .0;
    let src = m
        .map(
            Some(GuestAddr(0xa0000)),
            4 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap()
        .0;
    let view = m.view();
    view.userfault_register(
        dst,
        dst + 4 * PAGE_SIZE,
        7,
        Userfault::MISSING | Userfault::WP,
    )
    .unwrap();
    // Another context's range is EINVAL.
    m.write(GuestAddr(src), b"s").unwrap();
    assert_eq!(
        view.userfault_move(dst, src, PAGE_SIZE, 8, false),
        (0, Some(Errno::EINVAL))
    );
    // A page `fork` shares is EBUSY until a write gives it its own.
    let child = m.fork().unwrap();
    assert_eq!(
        view.userfault_move(dst, src, PAGE_SIZE, 7, false),
        (0, Some(Errno(16))) // EBUSY
    );
    m.write(GuestAddr(src + 1), b"t").unwrap();
    assert_eq!(
        view.userfault_move(dst, src, PAGE_SIZE, 7, false),
        (PAGE_SIZE, None)
    );
    let mut bytes = [0; 2];
    m.read(GuestAddr(dst), &mut bytes).unwrap();
    assert_eq!(&bytes, b"st");
    assert_eq!(m.page_state(GuestAddr(src)), Some(PageState::Absent));
    child.read(GuestAddr(src), &mut bytes).unwrap();
    assert_eq!(&bytes, b"s\0");
    // The zero page moves as the zero page.
    m.read(GuestAddr(src + PAGE_SIZE), &mut bytes).unwrap();
    assert_eq!(
        view.userfault_move(dst + PAGE_SIZE, src + PAGE_SIZE, PAGE_SIZE, 7, false),
        (PAGE_SIZE, None)
    );
    assert_eq!(
        m.page_state(GuestAddr(dst + PAGE_SIZE)),
        Some(PageState::Zero)
    );
    // A marker at the destination is EEXIST, at the source EFAULT.
    view.userfault_poison(dst, dst + 4 * PAGE_SIZE, dst + 2 * PAGE_SIZE)
        .unwrap();
    m.write(GuestAddr(src + 2 * PAGE_SIZE), b"u").unwrap();
    assert_eq!(
        view.userfault_move(
            dst + 2 * PAGE_SIZE,
            src + 2 * PAGE_SIZE,
            PAGE_SIZE,
            7,
            false
        ),
        (0, Some(Errno::EEXIST))
    );
    m.guard(GuestAddr(src + 3 * PAGE_SIZE), src + 4 * PAGE_SIZE, true)
        .unwrap();
    assert_eq!(
        view.userfault_move(dst + 3 * PAGE_SIZE, src + 3 * PAGE_SIZE, PAGE_SIZE, 7, true),
        (0, Some(Errno::EFAULT))
    );
    // A moved page is writable, and no longer write-protected.
    m.write(GuestAddr(dst), b"w").unwrap();
    view.userfault_register(src, src + 4 * PAGE_SIZE, 7, Userfault::WP)
        .unwrap();
    view.userfault_write_protect(src + 2 * PAGE_SIZE, src + 3 * PAGE_SIZE, true)
        .unwrap();
    assert_eq!(
        view.userfault_move(
            dst + 3 * PAGE_SIZE,
            src + 2 * PAGE_SIZE,
            PAGE_SIZE,
            7,
            false
        ),
        (PAGE_SIZE, None)
    );
    m.write(GuestAddr(dst + 3 * PAGE_SIZE + 1), b"v").unwrap();
    m.read(GuestAddr(dst + 3 * PAGE_SIZE), &mut bytes).unwrap();
    assert_eq!(&bytes, b"uv");
}

/// A shmem file of `size` bytes that holds the pages in `held`.
struct Shmem {
    size: u64,
    held: Vec<u64>,
    shmem: bool,
}

impl PageSource for Shmem {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let n = buf
            .len()
            .min(usize::try_from(self.size.saturating_sub(offset)).unwrap_or(0));
        buf[..n].fill(b'f');
        Ok(n)
    }
    fn size(&self) -> Option<u64> {
        Some(self.size)
    }
    fn shmem(&self) -> bool {
        self.shmem
    }
    fn holds(&self, offset: u64) -> bool {
        self.held.contains(&(offset / PAGE_SIZE))
    }
}

#[test]
fn usage_splits_pss_by_what_each_page_is_as_smaps_account_does() {
    let mut m = AddressSpace::new();
    let view = m.view();
    let pss_split = |at: u64, pages: u64| {
        let usage = view.usage(at, at + pages * PAGE_SIZE).unwrap();
        assert_eq!(usage.pss, usage.pss_anon + usage.pss_file + usage.pss_shmem);
        (usage.pss_anon, usage.pss_file, usage.pss_shmem)
    };
    let page = PAGE_SIZE << Usage::PSS_SHIFT;
    // A written page of private memory is anonymous.
    let anonymous = m
        .map(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
        .unwrap();
    m.write(anonymous, b"x").unwrap();
    assert_eq!(pss_split(anonymous.0, 1), (page, 0, 0));
    // Shared memory of no file is shmem's.
    let shared = m
        .map(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
        .unwrap();
    m.mark_shared(shared, PAGE_SIZE).unwrap();
    m.write(shared, b"x").unwrap();
    assert_eq!(pss_split(shared.0, 1), (0, 0, page));
    // A shared mapping of a file: shmem's for a shmem file, the file's
    // otherwise.
    for (shmem, split) in [(true, (0, 0, page)), (false, (0, page, 0))] {
        let source: Arc<dyn PageSource> = Arc::new(Shmem {
            size: PAGE_SIZE,
            held: vec![0],
            shmem,
        });
        let pages = SharedPages::new().with_source(source);
        let at = m
            .map_shared(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        m.share_pages(at, PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
            .unwrap();
        m.read(at, &mut [0]).unwrap();
        assert_eq!(pss_split(at.0, 1), split, "shmem {shmem}");
    }
}

/// A shmem file of which the pages `dirty` were written by other ways than a
/// mapping.
struct KeptDirty {
    shmem: bool,
    dirty: u64,
}

impl PageSource for KeptDirty {
    fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        buf.fill(0);
        Ok(buf.len())
    }
    fn size(&self) -> Option<u64> {
        Some(4 * PAGE_SIZE)
    }
    fn shmem(&self) -> bool {
        self.shmem
    }
    fn stays_dirty(&self, offset: u64) -> bool {
        self.shmem && offset == self.dirty * PAGE_SIZE
    }
}

/// `smaps_account` takes a page for dirty by its folio: one that the file keeps
/// dirty, and one that a store of any mapping changed, in a private mapping
/// that shows it too.
#[test]
fn a_page_of_a_file_is_dirty_in_every_mapping_that_shows_it() {
    for shmem in [true, false] {
        let mut m = AddressSpace::new();
        let source: Arc<dyn PageSource> = Arc::new(KeptDirty { shmem, dirty: 2 });
        let pages = SharedPages::new().with_source(Arc::clone(&source));
        let size = 4 * PAGE_SIZE;
        let shared = m
            .map_shared(None, size, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        m.share_pages(shared, size, &pages, 0, SharedWrites::Allowed)
            .unwrap();
        m.write(GuestAddr(shared.0 + PAGE_SIZE), b"x").unwrap();
        let own = m
            .map(None, size, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        m.back_with_cache(own, size, &pages, 0).unwrap();
        for at in [shared, own] {
            for page in 0..4 {
                let at = GuestAddr(at.0 + page * PAGE_SIZE);
                m.read(at, &mut [0]).unwrap();
            }
        }
        let dirty = || {
            [shared, own].map(|at| {
                [0, 1, 2, 3].map(|page| {
                    let at = at.0 + page * PAGE_SIZE;
                    let usage = m.view().usage(at, at + PAGE_SIZE).unwrap();
                    assert_eq!(usage.shared_clean + usage.shared_dirty, 1);
                    usage.shared_dirty
                })
            })
        };
        let kept = u64::from(shmem);
        assert_eq!(dirty(), [[0, 1, kept, 0]; 2], "shmem {shmem}");
        pages.write_back(|_, _| Ok(())).unwrap();
        assert_eq!(dirty(), [[0, 0, kept, 0]; 2], "shmem {shmem}");
    }
}

/// Shared memory of no file has a page in shmem's page cache once any mapping
/// touched it, a read too, and a fault beside it maps that page.
#[test]
fn a_fault_maps_a_page_around_it_that_was_only_read() {
    let m = AddressSpace::new();
    let pages = SharedPages::new();
    let size = 4 * PAGE_SIZE;
    let [first, second] = [0x10_0000, 0x20_0000].map(|at| {
        let at = m
            .map_shared(
                Some(GuestAddr(at)),
                size,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        m.share_pages(at, size, &pages, 0, SharedWrites::Allowed)
            .unwrap();
        at
    });
    m.read(first, &mut [0]).unwrap();
    m.read(GuestAddr(second.0 + PAGE_SIZE), &mut [0]).unwrap();
    let resident = |at: GuestAddr| m.view().usage(at.0, at.0 + size).unwrap().resident;
    assert_eq!((resident(first), resident(second)), (1, 2));
}

/// Memory that every process of the machine maps, as the vDSO's.
struct Vdso;

impl PageSource for Vdso {
    fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        buf.fill(0x90);
        Ok(buf.len())
    }
    fn size(&self) -> Option<u64> {
        Some(PAGE_SIZE)
    }
    fn shared_by_machine(&self) -> bool {
        true
    }
}

/// A touched page of the vDSO is shared and clean with no `Pss`, as on
/// Linux, where every process of the machine maps the same page.
#[test]
fn a_vdso_page_is_shared_by_the_whole_machine() {
    let mut m = AddressSpace::new();
    let at = m
        .map(
            Some(GuestAddr(0x10000)),
            PAGE_SIZE,
            Prot::READ_EXEC,
            MappingKind::ElfSegment,
        )
        .unwrap();
    m.back_with_file(at, PAGE_SIZE, Arc::new(Vdso), 0).unwrap();
    m.read(at, &mut [0]).unwrap();
    let usage = m.view().usage(at.0, at.0 + PAGE_SIZE).unwrap();
    assert_eq!(
        (
            usage.resident,
            usage.shared_clean,
            usage.private_clean,
            usage.pss,
            usage.pss_file
        ),
        (1, 1, 0, 0, 0)
    );
}

/// A page of the vDSO a write copied is the process's own anonymous page,
/// as on Linux, not the machine's.
#[test]
fn a_written_vdso_page_is_the_process_s_own() {
    let mut m = AddressSpace::new();
    let at = m
        .map(
            Some(GuestAddr(0x10000)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::ElfSegment,
        )
        .unwrap();
    m.back_with_file(at, PAGE_SIZE, Arc::new(Vdso), 0).unwrap();
    m.read(at, &mut [0]).unwrap();
    m.write(at, b"x").unwrap();
    let usage = m.view().usage(at.0, at.0 + PAGE_SIZE).unwrap();
    let page = PAGE_SIZE << Usage::PSS_SHIFT;
    assert_eq!(
        (
            usage.anonymous,
            usage.shared_clean,
            usage.private_dirty,
            usage.pss,
            usage.pss_anon
        ),
        (1, 0, 1, page, page)
    );
}

#[test]
fn a_userfaultfd_registers_shmem_files_and_waits_for_their_holes() {
    let file = |shmem| -> Arc<dyn PageSource> {
        Arc::new(Shmem {
            size: 2 * PAGE_SIZE,
            held: vec![1],
            shmem,
        })
    };
    let m = AddressSpace::new();
    let view = m.view();
    let map = |source: &Arc<dyn PageSource>| {
        let pages = SharedPages::new().with_source(Arc::clone(source));
        let at = m
            .map_shared(None, 3 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        m.share_pages(at, 3 * PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
            .unwrap();
        (at.0, pages)
    };
    // A file that is not shmem's is not registered; shmem is, for write
    // protection too.
    let (other, _) = map(&file(false));
    assert_eq!(
        view.userfault_register(other, other + PAGE_SIZE, 7, Userfault::MISSING),
        Err(Errno::EINVAL)
    );
    let (at, pages) = map(&file(true));
    assert_eq!(
        view.userfault_register(at, at + PAGE_SIZE, 7, Userfault::WP),
        Ok(Reregistered::default())
    );
    view.userfault_unregister(at, at + PAGE_SIZE, 7).unwrap();
    view.userfault_register(at, at + 3 * PAGE_SIZE, 7, Userfault::MISSING)
        .unwrap();
    // A hole waits; a page the file holds does not, nor one past its end,
    // which is a bus error.
    assert_eq!(m.userfault_at(GuestAddr(at)), Some(7));
    assert_eq!(m.userfault_at(GuestAddr(at + PAGE_SIZE)), None);
    assert_eq!(m.userfault_at(GuestAddr(at + 2 * PAGE_SIZE)), None);
    assert!(
        m.read(GuestAddr(at + 2 * PAGE_SIZE), &mut [0])
            .unwrap_err()
            .bus
    );
    let bytes = [b'c'; PAGE_SIZE as usize];
    let end = at + 3 * PAGE_SIZE;
    assert_eq!(
        view.userfault_fill(at, end, at + 2 * PAGE_SIZE, Some(&bytes), false),
        Err(Errno::EFAULT)
    );
    assert_eq!(
        view.userfault_poison(at, end, at + 2 * PAGE_SIZE),
        Err(Errno::EFAULT)
    );
    assert_eq!(
        view.userfault_fill(at, end, at + PAGE_SIZE, Some(&bytes), false),
        Err(Errno::EEXIST)
    );
    // A fill of the hole is the file's, for write-back.
    assert_eq!(
        view.userfault_fill(at, end, at, Some(&bytes), false),
        Ok(())
    );
    let mut written = Vec::new();
    pages
        .write_back(|key, page| {
            written.push((key, page[0]));
            Ok(())
        })
        .unwrap();
    assert_eq!(written, [(0, b'c')]);
    // A private mapping's fill is its own: the cache keeps its hole.
    let private_pages = SharedPages::new().with_source(file(true));
    let private = m
        .map_shared(None, 2 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.back_with_cache(private, 2 * PAGE_SIZE, &private_pages, 0)
        .unwrap();
    let private = private.0;
    view.userfault_register(private, private + 2 * PAGE_SIZE, 7, Userfault::MISSING)
        .unwrap();
    assert_eq!(m.userfault_at(GuestAddr(private)), Some(7));
    let end = private + 2 * PAGE_SIZE;
    assert_eq!(
        view.userfault_fill(private, end, private, None, false),
        Ok(())
    );
    assert!(!private_pages.contains(0));
    let mut b = [1];
    m.read(GuestAddr(private + 3), &mut b).unwrap();
    assert_eq!(b, [0]);
    m.read(GuestAddr(private + PAGE_SIZE), &mut b).unwrap();
    assert_eq!(b, *b"f");
}

#[test]
fn a_userfaultfd_minor_fault_waits_for_uffdio_continue() {
    let source: Arc<dyn PageSource> = Arc::new(Shmem {
        size: 3 * PAGE_SIZE,
        held: vec![1],
        shmem: true,
    });
    let m = AddressSpace::new();
    let view = m.view();
    let pages = SharedPages::new().with_source(Arc::clone(&source));
    let at = m
        .map_shared(None, 4 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.share_pages(at, 4 * PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    let at = at.0;
    let anon = m
        .map_shared(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
        .unwrap()
        .0;
    // Only shmem takes the minor mode, with write protection too.
    assert_eq!(
        view.userfault_register(anon, anon + PAGE_SIZE, 7, Userfault::MINOR),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        view.userfault_register(at, at + 4 * PAGE_SIZE, 7, Userfault::MINOR | Userfault::WP),
        Ok(Reregistered::default())
    );
    view.userfault_unregister(at, at + 4 * PAGE_SIZE, 7)
        .unwrap();
    view.userfault_register(at, at + 4 * PAGE_SIZE, 7, Userfault::MINOR)
        .unwrap();
    view.userfault_register(anon, anon + PAGE_SIZE, 7, Userfault::MISSING)
        .unwrap();
    // A page the file holds waits; a hole is brought in, as the mode is not
    // for missing pages.
    let page = |n: u64| at + n * PAGE_SIZE;
    assert_eq!(
        m.userfault_for(GuestAddr(page(1)), false, false),
        Some((7, UserfaultReason::Minor))
    );
    assert!(!m.read(GuestAddr(page(1)), &mut [0]).unwrap_err().present);
    assert_eq!(m.userfault_for(GuestAddr(page(2)), false, false), None);
    let end = at + 4 * PAGE_SIZE;
    // `UFFDIO_CONTINUE`: shmem only, the page within the file, in the page
    // cache, and not mapped yet.
    assert_eq!(
        view.userfault_continue(anon, anon + PAGE_SIZE, anon, false),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        view.userfault_continue(at, end, page(3), false),
        Err(Errno::EFAULT)
    );
    assert_eq!(
        view.userfault_continue(at, end, page(2), false),
        Err(Errno::EFAULT)
    );
    assert_eq!(view.userfault_continue(at, end, page(1), false), Ok(()));
    assert_eq!(
        view.userfault_continue(at, end, page(1), false),
        Err(Errno::EEXIST)
    );
    let mut byte = [0];
    m.read(GuestAddr(page(1) + 3), &mut byte).unwrap();
    assert_eq!(byte, *b"f");
    // Once a mapping brought a hole in, the page cache has it.
    m.read(GuestAddr(page(0)), &mut byte).unwrap();
    assert_eq!(
        view.userfault_continue(at, end, page(0), false),
        Err(Errno::EEXIST)
    );
    // A discard drops the entries, and the pages wait again; a
    // `UFFDIO_CONTINUE` with the write-protect mode protects its page.
    m.discard_shared(GuestAddr(at), 4 * PAGE_SIZE).unwrap();
    assert_eq!(
        m.userfault_for(GuestAddr(page(1)), false, false),
        Some((7, UserfaultReason::Minor))
    );
    view.userfault_register(at, end, 7, Userfault::MINOR | Userfault::WP)
        .unwrap();
    assert_eq!(view.userfault_continue(at, end, page(1), true), Ok(()));
    assert!(m.write(GuestAddr(page(1)), b"g").is_err());
    assert_eq!(
        m.userfault_for(GuestAddr(page(1)), true, false),
        Some((7, UserfaultReason::Protected))
    );
    // With the missing mode too, a hole is a missing page.
    let all = Userfault::MISSING | Userfault::MINOR | Userfault::WP;
    view.userfault_register(at, end, 7, all).unwrap();
    assert_eq!(
        m.userfault_for(GuestAddr(page(2)), true, false),
        Some((7, UserfaultReason::Missing))
    );
}

#[test]
fn uffdio_writeprotect_marks_the_pages_of_shmem_that_have_no_entry() {
    let source: Arc<dyn PageSource> = Arc::new(Shmem {
        size: 4 * PAGE_SIZE,
        held: vec![],
        shmem: true,
    });
    let m = AddressSpace::new();
    let view = m.view();
    let pages = SharedPages::new().with_source(Arc::clone(&source));
    let at = m
        .map_shared(None, 4 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.share_pages(at, 4 * PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    let at = at.0;
    let end = at + 4 * PAGE_SIZE;
    let page = |n: u64| GuestAddr(at + n * PAGE_SIZE);
    let state = |n: u64| {
        view.pagemap(page(n).0, 1).unwrap()[0]
            & (pagemap::PRESENT | pagemap::SWAP | pagemap::UFFD_WP)
    };
    view.userfault_register(at, end, 7, Userfault::WP).unwrap();
    m.write(page(1), b"a").unwrap();
    view.userfault_write_protect(at, end, true).unwrap();
    // A page with no entry has a marker: a write to it faults to the
    // `userfaultfd`, which makes its entry, write-protected, first.
    assert_eq!(state(0), pagemap::SWAP | pagemap::UFFD_WP);
    let fault = m.write(page(0), b"b").unwrap_err();
    assert!(fault.mapped && !fault.present && fault.write);
    assert_eq!(
        m.userfault_for(page(0), true, false),
        Some((7, UserfaultReason::Protected))
    );
    assert_eq!(state(0), pagemap::PRESENT | pagemap::UFFD_WP);
    assert!(m.write(page(0), b"b").unwrap_err().present);
    // A read makes a write-protected entry too.
    let mut b = [0];
    m.read(page(2), &mut b).unwrap();
    assert_eq!(state(2), pagemap::PRESENT | pagemap::UFFD_WP);
    assert!(m.write(page(2), b"c").is_err());
    assert_eq!(m.userfault_for(page(2), false, false), None);
    // A discard drops shmem's entries and leaves markers for the
    // protected ones; the page cache keeps the contents.
    m.discard_shared(GuestAddr(at), 4 * PAGE_SIZE).unwrap();
    assert_eq!(state(1), pagemap::SWAP | pagemap::UFFD_WP);
    m.read(page(1), &mut b).unwrap();
    assert_eq!(b, *b"a");
    assert!(m.write(page(1), b"d").is_err());
    // The end of the protection drops the markers.
    view.userfault_write_protect(at, end, false).unwrap();
    assert_eq!(state(3), 0);
    m.write(page(3), b"e").unwrap();
    m.write(page(1), b"f").unwrap();
    m.discard_shared(GuestAddr(at), 4 * PAGE_SIZE).unwrap();
    m.write(page(1), b"g").unwrap();
    // A fill takes a marker's place, protected only by its mode.
    view.userfault_write_protect(at, end, true).unwrap();
    m.discard_shared(GuestAddr(at), 4 * PAGE_SIZE).unwrap();
    assert_eq!(state(1), pagemap::SWAP | pagemap::UFFD_WP);
    assert_eq!(
        view.userfault_poison(at, end, page(1).0),
        Err(Errno::EEXIST)
    );
    // A page the page cache has is a shmem fill's `EEXIST`; a hole's
    // marker gives way.
    assert_eq!(
        view.userfault_fill(at, end, page(1).0, None, false),
        Err(Errno::EEXIST)
    );
    view.userfault_unregister(at, end, 7).unwrap();
    assert_eq!(state(1), 0);
}

#[test]
fn uffdio_writeprotect_marks_unpopulated_anonymous_pages_with_wp_unpopulated() {
    let mut m = AddressSpace::new();
    let view = m.view();
    let at = m
        .map(
            None,
            3 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap()
        .0;
    let end = at + 3 * PAGE_SIZE;
    let page = |n: u64| GuestAddr(at + n * PAGE_SIZE);
    // Without `WP_UNPOPULATED` a page with no entry is not protected.
    view.userfault_register(at, end, 7, Userfault::WP).unwrap();
    view.userfault_write_protect(at, end, true).unwrap();
    m.write(page(0), b"a").unwrap();
    view.userfault_register(at, end, 7, Userfault::WP | Userfault::WP_UNPOPULATED)
        .unwrap();
    view.userfault_write_protect(at, end, true).unwrap();
    assert!(m.write(page(0), b"b").is_err());
    assert!(m.write(page(1), b"b").is_err());
    assert_eq!(
        m.userfault_for(page(1), true, false),
        Some((7, UserfaultReason::Protected))
    );
    // A zero page or a poison does not replace a marker; a copy does.
    view.userfault_prepare_fill(at);
    assert_eq!(
        view.userfault_fill(at, end, page(2).0, None, false),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        view.userfault_poison(at, end, page(2).0),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        view.userfault_fill(at, end, page(2).0, Some(b"c"), false),
        Ok(())
    );
    m.write(page(2), b"d").unwrap();
    // A discard of anonymous memory drops the protection, markers too.
    m.discard_shared(page(1), 2 * PAGE_SIZE).unwrap();
    m.write(page(1), b"e").unwrap();
    m.write(page(2), b"e").unwrap();
    // A child has no markers.
    m.discard_shared(page(1), 2 * PAGE_SIZE).unwrap();
    view.userfault_write_protect(at, end, true).unwrap();
    let child = m.fork().unwrap();
    child.write(page(1), b"f").unwrap();
    assert!(m.write(page(1), b"g").is_err());
}

#[test]
fn wp_async_writes_clear_the_protection_of_any_memory() {
    let source: Arc<dyn PageSource> = Arc::new(Shmem {
        size: 4 * PAGE_SIZE,
        held: vec![],
        shmem: false,
    });
    let mut m = AddressSpace::new();
    let view = m.view();
    let at = m
        .map(None, 4 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.back_with_file(at, 4 * PAGE_SIZE, source, 0).unwrap();
    let at = at.0;
    let end = at + 4 * PAGE_SIZE;
    let page = |n: u64| GuestAddr(at + n * PAGE_SIZE);
    let state = |n: u64| {
        view.pagemap(page(n).0, 1).unwrap()[0]
            & (pagemap::PRESENT | pagemap::SWAP | pagemap::UFFD_WP)
    };
    let modes = Userfault::WP | Userfault::WP_UNPOPULATED;
    // A private mapping of a file takes write protection only with
    // `WP_ASYNC`, and then no other mode.
    assert_eq!(
        view.userfault_register(at, end, 7, modes),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        view.userfault_register(at, end, 7, modes | Userfault::MISSING | Userfault::WP_ASYNC),
        Err(Errno::EINVAL)
    );
    view.userfault_register(at, end, 7, modes | Userfault::WP_ASYNC)
        .unwrap();
    let mut b = [0];
    m.read(page(0), &mut b).unwrap();
    view.userfault_write_protect(at, end, true).unwrap();
    assert_eq!(state(0), pagemap::PRESENT | pagemap::UFFD_WP);
    assert_eq!(state(1), pagemap::SWAP | pagemap::UFFD_WP);
    // A write goes on, to an entry or to a marker's page, and clears the
    // protection; nothing waits.
    m.write(page(0), b"a").unwrap();
    m.write(page(1), b"b").unwrap();
    assert_eq!(m.userfault_for(page(0), true, false), None);
    assert_eq!(state(0), pagemap::PRESENT);
    assert_eq!(state(1), pagemap::PRESENT);
    m.read(page(0), &mut b).unwrap();
    assert_eq!(b, *b"a");
    // A read keeps it.
    m.read(page(2), &mut b).unwrap();
    assert_eq!(b, *b"f");
    assert_eq!(state(2), pagemap::PRESENT | pagemap::UFFD_WP);
    // A discard drops every entry and keeps the protection of the
    // protected pages only, as markers (`zap_install_uffd_wp_if_needed`).
    // An access reads the file again.
    m.discard_shared(GuestAddr(at), 4 * PAGE_SIZE).unwrap();
    assert_eq!(state(0), 0);
    assert_eq!(state(1), 0);
    assert_eq!(state(2), pagemap::SWAP | pagemap::UFFD_WP);
    assert_eq!(state(3), pagemap::SWAP | pagemap::UFFD_WP);
    m.read(page(0), &mut b).unwrap();
    assert_eq!(b, *b"f");
    assert_eq!(state(0), pagemap::PRESENT);
    m.read(page(3), &mut b).unwrap();
    assert_eq!(state(3), pagemap::PRESENT | pagemap::UFFD_WP);
    m.write(page(2), b"c").unwrap();
    assert_eq!(state(2), pagemap::PRESENT);
    // A fill is not for a file's memory.
    assert_eq!(view.userfault_target(at, end).err(), Some(Errno::EINVAL));
    view.userfault_unregister(at, end, 7).unwrap();
    assert_eq!(state(3), pagemap::PRESENT);
}

#[test]
fn wp_async_writes_clear_the_protection_of_anonymous_memory() {
    let mut m = AddressSpace::new();
    let view = m.view();
    let at = m
        .map(
            None,
            2 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap()
        .0;
    let end = at + 2 * PAGE_SIZE;
    let page = |n: u64| GuestAddr(at + n * PAGE_SIZE);
    let state = |n: u64| {
        view.pagemap(page(n).0, 1).unwrap()[0]
            & (pagemap::PRESENT | pagemap::SWAP | pagemap::UFFD_WP)
    };
    let modes = Userfault::WP | Userfault::WP_UNPOPULATED | Userfault::WP_ASYNC;
    view.userfault_register(at, end, 7, modes).unwrap();
    m.write(page(0), b"a").unwrap();
    view.userfault_write_protect(at, end, true).unwrap();
    assert_eq!(state(0), pagemap::PRESENT | pagemap::UFFD_WP);
    assert_eq!(state(1), pagemap::SWAP | pagemap::UFFD_WP);
    m.write(page(0), b"b").unwrap();
    m.write(page(1), b"c").unwrap();
    assert_eq!(state(0), pagemap::PRESENT);
    assert_eq!(state(1), pagemap::PRESENT);
    // A discard of anonymous memory drops the markers.
    view.userfault_write_protect(at, end, true).unwrap();
    m.discard_shared(GuestAddr(at), 2 * PAGE_SIZE).unwrap();
    assert_eq!(state(0), 0);
}

#[test]
fn a_wp_async_write_with_no_room_keeps_a_markers_protection_only() {
    let meter = Arc::new(MemoryMeter::new(PAGE_SIZE));
    let mut m = AddressSpace::new().with_memory_meter(Arc::clone(&meter));
    let view = m.view();
    let at = m
        .map(
            None,
            3 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap()
        .0;
    let end = at + 3 * PAGE_SIZE;
    let page = |n: u64| GuestAddr(at + n * PAGE_SIZE);
    let wp = |n: u64| view.pagemap(page(n).0, 1).unwrap()[0] & pagemap::UFFD_WP != 0;
    let modes = Userfault::WP | Userfault::WP_UNPOPULATED | Userfault::WP_ASYNC;
    view.userfault_register(at, end, 7, modes).unwrap();
    m.write(page(0), b"a").unwrap();
    let mut b = [0];
    m.read(page(2), &mut b).unwrap();
    view.userfault_write_protect(at, end, true).unwrap();
    // The meter is full: a marker's page stays protected, as Linux makes
    // no entry; the zero page loses it, as `do_wp_page` clears it before
    // the copy fails.
    assert!(m.write(page(1), b"b").is_err());
    assert!(wp(1));
    assert!(m.write(page(2), b"c").is_err());
    assert!(!wp(2));
    m.write(page(0), b"d").unwrap();
    assert!(!wp(0));
}

/// A file whose VMAs never merge, as System V shared memory's, which counts
/// the VMAs opened and closed and who did it.
#[derive(Default)]
struct Counted {
    told: Mutex<Vec<(bool, u32)>>,
}

impl PageSource for Counted {
    fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        buf.fill(0);
        Ok(buf.len())
    }
    fn merges(&self) -> bool {
        false
    }
    fn opened(&self, by: &Actor) {
        self.told
            .lock()
            .unwrap()
            .push((true, *by.downcast_ref::<u32>().unwrap()));
    }
    fn closed(&self, by: &Actor) {
        self.told
            .lock()
            .unwrap()
            .push((false, *by.downcast_ref::<u32>().unwrap()));
    }
}

#[test]
fn the_vmas_of_a_file_that_never_merges_open_and_close_as_linux_s_do() {
    let file = Arc::new(Counted::default());
    let told = || std::mem::take(&mut *file.told.lock().unwrap());
    let m = AddressSpace::new();
    let pages = SharedPages::new().with_source(file.clone());
    let at = m
        .map_shared(None, 6 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
        .unwrap()
        .0;
    let page = |n: u64| GuestAddr(at + n * PAGE_SIZE);
    m.share_pages(page(0), 6 * PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    drop(pages);
    // A thread with no actor tells nothing.
    m.protect_shared(page(5), PAGE_SIZE, Prot::READ).unwrap();
    assert_eq!(told(), []);
    set_current_actor(Some(Arc::new(1u32)));
    // A split opens the new VMA; an unmap of a whole VMA closes it, and
    // one of part splits it and closes the part.
    m.protect_shared(page(4), PAGE_SIZE, Prot::READ).unwrap();
    assert_eq!(told(), [(true, 1)]);
    m.unmap_shared(page(5), PAGE_SIZE).unwrap();
    assert_eq!(told(), [(false, 1)]);
    m.unmap_shared(page(3), PAGE_SIZE).unwrap();
    assert_eq!(told(), [(true, 1), (false, 1)]);
    // mlock and madvise split where they change the flags, and not where
    // they leave them, nor at the end of a VMA.
    m.lock(page(0), page(1).0, Some(Lock::OnFault)).unwrap();
    assert_eq!(told(), [(true, 1)]);
    m.lock(page(0), page(1).0, Some(Lock::OnFault)).unwrap();
    m.advise_flags(page(1), page(3).0, FlagAdvice::DontDump)
        .unwrap();
    assert_eq!(told(), []);
    m.advise_flags(page(2), page(3).0, FlagAdvice::DoDump)
        .unwrap();
    assert_eq!(told(), [(true, 1)]);
    let pieces = |m: &AddressSpace| m.shared_fragments().len();
    assert_eq!(pieces(&m), 4);
    // A move by mremap closes the old VMA and opens its copy.
    let moved = m
        .remap_shared(
            page(4),
            PAGE_SIZE,
            PAGE_SIZE,
            Remap {
                may_move: true,
                fixed: true,
                new_addr: page(16),
                ..Remap::default()
            },
        )
        .unwrap();
    assert_eq!(moved, page(16));
    assert_eq!(told(), [(false, 1), (true, 1)]);
    // A fork opens the child's VMAs as the parent; the child's space then
    // closes them as whoever lets go of it last.
    let child = m.fork().unwrap();
    assert_eq!(told(), [(true, 1); 4]);
    set_current_actor(Some(Arc::new(2u32)));
    drop(child);
    assert_eq!(told(), [(false, 2); 4]);
    // Tasks that share one space (`CLONE_VM`) each tell as themselves, and
    // only the last of them to let go of it closes what is left
    // (`exit_mmap`).
    let m = Arc::new(m);
    let other = Arc::clone(&m);
    m.unmap_shared(page(0), PAGE_SIZE).unwrap();
    assert_eq!(told(), [(false, 2)]);
    set_current_actor(Some(Arc::new(1u32)));
    drop(m);
    assert_eq!(told(), []);
    set_current_actor(Some(Arc::new(3u32)));
    drop(other);
    assert_eq!(told(), [(false, 3); 3]);
    set_current_actor(None);
}

#[test]
fn a_protection_refused_its_second_split_opens_the_vma_of_the_first() {
    use std::sync::atomic::{AtomicI32, Ordering};
    let file = Arc::new(Counted::default());
    let told = || std::mem::take(&mut *file.told.lock().unwrap());
    let max = Arc::new(AtomicI32::new(DEFAULT_MAX_MAP_COUNT));
    let m = AddressSpace::new().with_max_map_count(Arc::clone(&max));
    let pages = SharedPages::new().with_source(file.clone());
    let at = m
        .map_shared(None, 3 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
        .unwrap()
        .0;
    let page = |n: u64| GuestAddr(at + n * PAGE_SIZE);
    m.share_pages(page(0), 3 * PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    drop(pages);
    set_current_actor(Some(Arc::new(1u32)));
    // Room for one split: the protection of the middle page is refused its
    // second, after the first, which Linux keeps and opens as it opens the
    // new VMA of any split (`__split_vma`).
    let count = i32::try_from(m.map_count()).unwrap();
    max.store(count + 1, Ordering::SeqCst);
    assert_eq!(
        m.protect_shared(page(1), PAGE_SIZE, Prot::READ),
        Err(Errno::ENOMEM)
    );
    assert_eq!(told(), [(true, 1)]);
    assert_eq!(m.shared_fragments().len(), 2);
    // Each of the two VMAs closes on its own.
    max.store(DEFAULT_MAX_MAP_COUNT, Ordering::SeqCst);
    m.unmap_shared(page(0), 3 * PAGE_SIZE).unwrap();
    assert_eq!(told(), [(false, 1); 2]);
    set_current_actor(None);
}

#[test]
fn a_fork_that_fails_closes_the_vmas_it_opened() {
    let file = Arc::new(Counted::default());
    let told = || std::mem::take(&mut *file.told.lock().unwrap());
    let meter = Arc::new(MemoryMeter::new(PAGE_SIZE));
    let mut m = AddressSpace::new().with_memory_meter(Arc::clone(&meter));
    // The private page is between three shared mappings, one of which
    // MADV_DONTFORK leaves out.
    let shared = [0x10000, 0x20000, 0x40000].map(GuestAddr);
    for at in shared {
        m.map_shared(Some(at), PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        let pages = SharedPages::new().with_source(file.clone());
        m.share_pages(at, PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
            .unwrap();
    }
    m.advise_flags(shared[0], 0x11000, FlagAdvice::DontFork)
        .unwrap();
    let at = m
        .map(
            Some(GuestAddr(0x30000)),
            PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    m.write(at, b"p").unwrap();
    set_current_actor(Some(Arc::new(1u32)));
    told();
    let pinned = m.pin(at, 1).unwrap();
    assert!(matches!(m.fork(), Err(Errno::ENOMEM)));
    // Only the mapping before the one that failed was opened (`dup_mmap`).
    assert_eq!(told(), [(true, 1), (false, 1)]);
    assert_eq!(meter.used(), PAGE_SIZE);
    drop(pinned);
    drop(m.fork().unwrap());
    assert_eq!(told(), [(true, 1), (true, 1), (false, 1), (false, 1)]);
    set_current_actor(None);
}

#[test]
fn cold_makes_pages_old_and_free_makes_them_clean_and_lazy_until_written() {
    let mut m = AddressSpace::new();
    let at = m
        .map(
            Some(GuestAddr(0x10000)),
            0x4000,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    for page in 0..3u64 {
        m.write(GuestAddr(at.0 + page * 0x1000), b"x").unwrap();
    }
    // The fourth page is only read: the zero page, which neither touches.
    let mut byte = [0];
    m.read(GuestAddr(at.0 + 0x3000), &mut byte).unwrap();
    let end = at.0 + 0x4000;
    let usage = |m: &AddressSpace| m.view().usage(at.0, end).unwrap();
    assert_eq!(usage(&m).referenced, 3);
    m.advise_cold(at, end);
    let cold = usage(&m);
    assert_eq!(
        (cold.referenced, cold.private_dirty, cold.lazyfree),
        (0, 3, 0)
    );
    // An access marks a page again.
    m.read(at, &mut byte).unwrap();
    assert_eq!(usage(&m).referenced, 1);
    m.advise_free(at, end);
    let free = usage(&m);
    assert_eq!(
        (
            free.referenced,
            free.private_dirty,
            free.private_clean,
            free.lazyfree
        ),
        (0, 0, 3, 3)
    );
    assert_eq!(free.anonymous, 3);
    // The contents stay; a write dirties its page again, which is lazy no
    // more.
    m.read(GuestAddr(at.0 + 0x1000), &mut byte).unwrap();
    assert_eq!(byte, *b"x");
    m.write(GuestAddr(at.0 + 0x2000), b"y").unwrap();
    let written = usage(&m);
    assert_eq!(
        (
            written.private_dirty,
            written.private_clean,
            written.lazyfree
        ),
        (1, 2, 2)
    );
    // A page a fork shares is made lazy too, but MADV_COLD leaves it.
    let child = m.fork().unwrap();
    m.read(at, &mut byte).unwrap();
    m.advise_cold(at, end);
    // All three were accessed since the last MADV_FREE, and stay so.
    assert_eq!(usage(&m).referenced, 3);
    m.advise_free(at, end);
    let shared = usage(&m);
    assert_eq!(
        (
            shared.shared_dirty,
            shared.shared_clean,
            shared.lazyfree,
            shared.referenced
        ),
        (0, 3, 3, 0)
    );
    drop(child);
}

#[test]
fn a_fork_leaves_out_a_pinned_page_the_child_does_not_get() {
    for advice in [FlagAdvice::DontFork, FlagAdvice::WipeOnFork] {
        // Room for the one page written: `dup_mmap` copies no page of a
        // mapping the child does not get or gets empty.
        let meter = Arc::new(MemoryMeter::new(PAGE_SIZE));
        let mut m = AddressSpace::new().with_memory_meter(Arc::clone(&meter));
        let at = m
            .map(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
            .unwrap();
        m.write(at, b"p").unwrap();
        m.advise_flags(at, at.0 + PAGE_SIZE, advice).unwrap();
        let pinned = m.pin(at, 1).unwrap();
        let child = m.fork().unwrap();
        assert_eq!(meter.used(), PAGE_SIZE);
        assert_eq!(child.resident_pages(), (0, 0));
        // The parent's page is still the pinned one.
        m.write(at, b"q").unwrap();
        let mut buf = [0u8; 1];
        pinned.read(0, &mut buf);
        assert_eq!(&buf, b"q");
        assert_eq!(meter.used(), PAGE_SIZE);
    }
}

#[test]
fn droppable_memory_is_wiped_in_a_child_and_never_dumped_for_good() {
    let mut m = AddressSpace::new();
    let at = m
        .map(
            None,
            2 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    let end = at.0 + 2 * PAGE_SIZE;
    m.drop_new(at, end);
    m.write(at, b"d").unwrap();
    let mapping = m.mappings().find(|m| m.start == at).unwrap();
    assert!(mapping.droppable && mapping.no_reserve && mapping.wipe_on_fork && mapping.dont_dump);
    // Not charged against overcommit, as `VM_NORESERVE` makes it.
    assert!(!mapping.account);
    for advice in [FlagAdvice::KeepOnFork, FlagAdvice::DoDump] {
        assert_eq!(m.advise_flags(at, end, advice), Err(Errno::EINVAL));
    }
    // `mlock` leaves it as it is, and a child gets none of its pages.
    m.lock(at, end, Some(Lock::Populated)).unwrap();
    let mapping = m.mappings().find(|m| m.start == at).unwrap();
    assert_eq!((mapping.locked, mapping.length), (None, 2 * PAGE_SIZE));
    let child = m.fork().unwrap();
    assert_eq!(child.resident_pages(), (0, 0));
}

#[test]
fn a_child_and_a_moved_mapping_keep_the_registrations_whose_events_they_give() {
    const WP: u64 = 1 << 57;
    let mut m = AddressSpace::new();
    let a = m
        .map(
            Some(GuestAddr(0x80000)),
            4 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    let view = m.view();
    let modes = Userfault::WP | Userfault::WP_UNPOPULATED;
    // The first two pages for a context with fork's event, the next for one
    // without; the first page has an entry, the second a marker.
    view.userfault_register(a.0, a.0 + 2 * PAGE_SIZE, 7, modes | Userfault::EVENT_FORK)
        .unwrap();
    view.userfault_register(a.0 + 2 * PAGE_SIZE, a.0 + 3 * PAGE_SIZE, 8, modes)
        .unwrap();
    m.write(a, b"a").unwrap();
    m.write(GuestAddr(a.0 + 2 * PAGE_SIZE), b"b").unwrap();
    view.userfault_write_protect(a.0, a.0 + 3 * PAGE_SIZE, true)
        .unwrap();
    assert_eq!(
        view.userfault_registrations(a.0 + PAGE_SIZE, a.0 + 4 * PAGE_SIZE)
            .iter()
            .map(|&(s, e, u)| (s - a.0, e - a.0, u.context))
            .collect::<Vec<_>>(),
        [
            (PAGE_SIZE, 2 * PAGE_SIZE, 7),
            (2 * PAGE_SIZE, 3 * PAGE_SIZE, 8)
        ]
    );
    let child = m.fork().unwrap();
    let in_child = child.view();
    let registered = |space: &AddressSpace, addr: GuestAddr| {
        space
            .mappings()
            .find(|m| m.start.0 <= addr.0 && addr.0 < m.end())
            .and_then(|m| m.userfault)
            .map(|u| u.context)
    };
    // The child keeps the one registration, its entry's protection and the
    // marker; the other's go.
    let flags = |space: &MemoryView| -> Vec<bool> {
        space
            .pagemap(a.0, 3)
            .unwrap()
            .iter()
            .map(|e| e & WP != 0)
            .collect()
    };
    assert_eq!(flags(&in_child), [true, true, false]);
    assert_eq!(flags(&view), [true, true, true]);
    assert_eq!(registered(&child, a), Some(7));
    assert_eq!(registered(&child, GuestAddr(a.0 + 2 * PAGE_SIZE)), None);
    assert_eq!(
        child.userfault_for(a, true, false),
        Some((7, UserfaultReason::Protected))
    );
    child.write(GuestAddr(a.0 + 2 * PAGE_SIZE), b"c").unwrap();
    // The kernel moves it to the child's own context.
    in_child.userfault_renumber(7, 9);
    assert_eq!(
        child.userfault_for(a, true, false),
        Some((9, UserfaultReason::Protected))
    );
    assert_eq!(registered(&m, a), Some(7));
    // A move keeps a registration with the remap event, with its pages'
    // protection and markers; one without leaves its context.
    let moved = m
        .remap_shared(
            a,
            2 * PAGE_SIZE,
            2 * PAGE_SIZE,
            Remap {
                may_move: true,
                fixed: true,
                keep_old: false,
                new_addr: GuestAddr(0xa0000),
                low: false,
                overcommit: Overcommit::Always,
            },
        )
        .unwrap();
    assert_eq!(registered(&m, moved), None);
    let pagemap = view.pagemap(moved.0, 2).unwrap();
    assert!(pagemap.iter().all(|e| e & WP == 0));
    view.userfault_register(
        moved.0,
        moved.0 + 2 * PAGE_SIZE,
        7,
        modes | Userfault::EVENT_REMAP,
    )
    .unwrap();
    m.write(moved, b"d").unwrap();
    view.userfault_write_protect(moved.0, moved.0 + 2 * PAGE_SIZE, true)
        .unwrap();
    let back = m
        .remap_shared(
            moved,
            2 * PAGE_SIZE,
            2 * PAGE_SIZE,
            Remap {
                may_move: true,
                fixed: true,
                keep_old: false,
                new_addr: a,
                low: false,
                overcommit: Overcommit::Always,
            },
        )
        .unwrap();
    assert_eq!(back, a);
    assert_eq!(registered(&m, a), Some(7));
    assert_eq!(flags(&view)[..2], [true, true]);
    assert_eq!(
        m.userfault_for(a, true, false),
        Some((7, UserfaultReason::Protected))
    );
}

/// One `PAGEMAP_SCAN` walk of `[start, end)` for at most `capacity`
/// regions, with the request `ask` makes.
fn scan_walk(
    view: &MemoryView,
    start: u64,
    end: u64,
    capacity: Option<usize>,
    ask: impl FnOnce(&mut Scan),
) -> (ScanWalk, Scan) {
    let mut request = Scan {
        end,
        max_pages: u64::MAX,
        ..Scan::default()
    };
    ask(&mut request);
    let walk = view.pagemap_scan(start, &mut request, capacity).unwrap();
    (walk, request)
}

#[test]
fn pagemap_scan_reports_the_pages_of_each_category_as_regions() {
    let mut m = AddressSpace::new();
    let view = m.view();
    let at = m
        .map(
            None,
            5 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap()
        .0;
    let end = at + 5 * PAGE_SIZE;
    let page = |n: u64| at + n * PAGE_SIZE;
    m.write(GuestAddr(page(0)), b"a").unwrap();
    m.write(GuestAddr(page(1)), b"b").unwrap();
    let mut b = [0];
    m.read(GuestAddr(page(2)), &mut b).unwrap();
    m.guard(GuestAddr(page(4)), page(5), true).unwrap();
    let kinds = scan::PRESENT | scan::FILE | scan::PFNZERO | scan::SWAPPED | scan::GUARD;
    let any = |s: &mut Scan| {
        s.any_of = scan::PRESENT | scan::SWAPPED;
        s.returned = kinds;
    };
    let (walk, _) = scan_walk(&view, at, end, Some(8), any);
    assert_eq!(
        walk.regions,
        [
            [page(0), page(2), scan::PRESENT],
            [page(2), page(3), scan::PRESENT | scan::PFNZERO],
            [page(4), page(5), scan::SWAPPED | scan::GUARD],
        ]
    );
    assert_eq!(walk.stop, None);
    // Outside a VMA registered for write protection no page is written, as
    // since Linux's 338964881982 (in 7.0 every page here is), and categories
    // it does not return join regions. None is accessed.
    let (walk, _) = scan_walk(&view, at, end, Some(8), |s| {
        s.returned = scan::WRITTEN | scan::ACCESSED | scan::PRESENT;
    });
    assert_eq!(
        walk.regions,
        [[page(0), page(3), scan::PRESENT], [page(3), page(5), 0]]
    );
    // One region of room: the walk stops where the next would start.
    let (walk, request) = scan_walk(&view, at, end, Some(1), any);
    assert_eq!(walk.regions, [[page(0), page(2), scan::PRESENT]]);
    assert_eq!(
        (walk.stop, request.walk_end),
        (Some(ScanStop::Full), page(2))
    );
    // A page limit cuts a region short, and stops at the next page that
    // matches.
    let (walk, request) = scan_walk(&view, at, end, Some(8), |s| {
        s.required = scan::PRESENT;
        s.returned = scan::PRESENT;
        s.max_pages = 1;
    });
    assert_eq!(walk.regions, [[page(0), page(1), scan::PRESENT]]);
    assert_eq!(
        (walk.stop, request.walk_end, request.found),
        (Some(ScanStop::Full), page(1), 1)
    );
    // Inverted: the pages that are not present.
    let (walk, _) = scan_walk(&view, at, end, Some(8), |s| {
        s.inverted = scan::PRESENT;
        s.required = scan::PRESENT;
        s.returned = kinds;
    });
    assert_eq!(
        walk.regions,
        [
            [page(3), page(4), 0],
            [page(4), page(5), scan::SWAPPED | scan::GUARD]
        ]
    );
    // Nothing may be write-protected: passed over, or refused.
    let (walk, _) = scan_walk(&view, at, end, Some(8), |s| s.write_protect = true);
    assert_eq!(walk, ScanWalk::default());
    let (walk, _) = scan_walk(&view, at, end, Some(8), |s| s.check_wp_async = true);
    assert_eq!(walk.stop, Some(ScanStop::Refused));
}

#[test]
fn pagemap_scan_write_protects_the_written_pages_for_wp_async() {
    let mut m = AddressSpace::new();
    let view = m.view();
    let at = m
        .map(
            None,
            4 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap()
        .0;
    let end = at + 4 * PAGE_SIZE;
    let page = |n: u64| at + n * PAGE_SIZE;
    let wp = |n: u64| view.pagemap(page(n), 1).unwrap()[0] & pagemap::UFFD_WP != 0;
    m.write(GuestAddr(page(0)), b"a").unwrap();
    // Without markers for the pages with no entry, it may not.
    view.userfault_register(at, end, 7, Userfault::WP | Userfault::WP_ASYNC)
        .unwrap();
    let (walk, _) = scan_walk(&view, at, end, Some(8), |s| s.check_wp_async = true);
    assert_eq!(walk.stop, Some(ScanStop::Refused));
    // Not write-protected, an empty page is written as well.
    let written = |s: &mut Scan| {
        s.required = scan::WRITTEN;
        s.returned = scan::WRITTEN;
    };
    let (walk, _) = scan_walk(&view, at, end, Some(8), written);
    assert_eq!(walk.regions, [[page(0), page(4), scan::WRITTEN]]);
    view.userfault_register(
        at,
        end,
        7,
        Userfault::WP | Userfault::WP_ASYNC | Userfault::WP_UNPOPULATED,
    )
    .unwrap();
    view.userfault_write_protect(at, end, true).unwrap();
    let (walk, _) = scan_walk(&view, at, end, Some(8), written);
    assert_eq!(walk, ScanWalk::default());
    m.write(GuestAddr(page(0)), b"b").unwrap();
    m.write(GuestAddr(page(2)), b"c").unwrap();
    let (walk, _) = scan_walk(&view, at, end, Some(8), |s| {
        s.returned = scan::WPALLOWED | scan::WRITTEN | scan::PRESENT | scan::SWAPPED;
    });
    let both = scan::WPALLOWED | scan::WRITTEN | scan::PRESENT;
    assert_eq!(
        walk.regions,
        [
            [page(0), page(1), both],
            [page(1), page(2), scan::WPALLOWED | scan::SWAPPED],
            [page(2), page(3), both],
            [page(3), page(4), scan::WPALLOWED | scan::SWAPPED],
        ]
    );
    // It protects what it reports, and only that.
    let (walk, _) = scan_walk(&view, at, end, Some(8), |s| {
        written(s);
        s.write_protect = true;
        s.check_wp_async = true;
    });
    assert_eq!(
        walk.regions,
        [
            [page(0), page(1), scan::WRITTEN],
            [page(2), page(3), scan::WRITTEN]
        ]
    );
    assert!(wp(0) && wp(2));
    m.write(GuestAddr(page(1)), b"d").unwrap();
    m.write(GuestAddr(page(3)), b"e").unwrap();
    let (walk, request) = scan_walk(&view, at, end, Some(1), |s| {
        written(s);
        s.write_protect = true;
    });
    assert_eq!(walk.regions, [[page(1), page(2), scan::WRITTEN]]);
    assert_eq!(request.walk_end, page(3));
    assert!(wp(1) && !wp(3));
    // Without a buffer, every page of a page table.
    m.write(GuestAddr(page(0)), b"f").unwrap();
    let (walk, _) = scan_walk(&view, at, end, None, |s| {
        s.required = scan::PRESENT | scan::FILE;
        s.write_protect = true;
    });
    assert_eq!(walk, ScanWalk::default());
    assert!((0..4).all(wp));
    // A write still clears the protection of what it protected.
    m.write(GuestAddr(page(3)), b"g").unwrap();
    assert!(!wp(3));
}

#[test]
fn a_discard_drops_the_entries_of_any_shared_mapping_and_keeps_its_pages() {
    // A shared mapping of a file that is not shmem's, as a disk file or
    // System V shared memory is.
    let source: Arc<dyn PageSource> = Arc::new(Shmem {
        size: 3 * PAGE_SIZE,
        held: vec![],
        shmem: false,
    });
    let m = AddressSpace::new();
    let view = m.view();
    let pages = SharedPages::new().with_source(Arc::clone(&source));
    let at = m
        .map_shared(None, 3 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.share_pages(at, 3 * PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    let at = at.0;
    let end = at + 3 * PAGE_SIZE;
    let page = |n: u64| GuestAddr(at + n * PAGE_SIZE);
    let state = |n: u64| {
        view.pagemap(page(n).0, 1).unwrap()[0]
            & (pagemap::PRESENT | pagemap::SWAP | pagemap::UFFD_WP)
    };
    m.write(page(0), b"a").unwrap();
    m.write(page(1), b"b").unwrap();
    let mut b = [0];
    m.read(page(2), &mut b).unwrap();
    assert_eq!(state(0), pagemap::PRESENT);
    let resident = view.usage(at, end).unwrap();
    m.discard_shared(GuestAddr(at), 3 * PAGE_SIZE).unwrap();
    // The entries go, as Linux's zap clears them; the pages stay.
    assert!((0..3).all(|n| state(n) == 0));
    assert_ne!(view.usage(at, end).unwrap(), resident);
    m.read(page(0), &mut b).unwrap();
    assert_eq!(b, *b"a");
    assert_eq!(state(0), pagemap::PRESENT);
    m.read(page(1), &mut b).unwrap();
    assert_eq!(b, *b"b");
    // With write protection, a protected entry leaves a marker, which a
    // write with `WP_ASYNC` clears.
    view.userfault_register(at, end, 7, Userfault::WP | Userfault::WP_ASYNC)
        .unwrap();
    view.userfault_write_protect(at, end, true).unwrap();
    m.write(page(1), b"c").unwrap();
    m.discard_shared(GuestAddr(at), 3 * PAGE_SIZE).unwrap();
    assert_eq!(state(0), pagemap::SWAP | pagemap::UFFD_WP);
    assert_eq!(state(1), 0);
    m.write(page(0), b"d").unwrap();
    assert_eq!(state(0), pagemap::PRESENT);
    m.read(page(1), &mut b).unwrap();
    assert_eq!(b, *b"c");
}

/// A tmpfs file of `size` bytes with room for `room` pages, which takes in
/// each page an access asks it to until it is full.
struct Tmpfs {
    size: u64,
    room: usize,
    shmem: bool,
    held: Mutex<std::collections::BTreeSet<u64>>,
    asked: AtomicU64,
    fits: Mutex<Vec<crate::HugeFit>>,
}

impl Tmpfs {
    fn new(size: u64, room: usize, shmem: bool) -> Arc<Self> {
        Arc::new(Tmpfs {
            size,
            room,
            shmem,
            held: Mutex::default(),
            asked: AtomicU64::new(0),
            fits: Mutex::default(),
        })
    }
    fn held(&self) -> Vec<u64> {
        self.held.lock().unwrap().iter().copied().collect()
    }
}

impl PageSource for Tmpfs {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let n = buf
            .len()
            .min(usize::try_from(self.size.saturating_sub(offset)).unwrap_or(0));
        buf[..n].fill(0);
        Ok(n)
    }
    fn size(&self) -> Option<u64> {
        Some(self.size)
    }
    fn shmem(&self) -> bool {
        self.shmem
    }
    fn holds(&self, offset: u64) -> bool {
        self.held.lock().unwrap().contains(&(offset / PAGE_SIZE))
    }
    fn admit(&self, offset: u64, fit: crate::HugeFit) -> bool {
        self.asked.fetch_add(1, Ordering::Relaxed);
        self.fits.lock().unwrap().push(fit);
        let mut held = self.held.lock().unwrap();
        held.len() < self.room && held.insert(offset / PAGE_SIZE)
            || held.contains(&(offset / PAGE_SIZE))
    }
    fn allocate(&self, offset: u64, _len: u64) -> Result<(), Errno> {
        let mut held = self.held.lock().unwrap();
        if held.len() < self.room && held.insert(offset / PAGE_SIZE) {
            Ok(())
        } else {
            Err(Errno(28))
        }
    }
    fn release(&self, offset: u64, _len: u64) {
        self.held.lock().unwrap().remove(&(offset / PAGE_SIZE));
    }
}

#[test]
fn a_fault_tells_the_file_how_its_mapping_would_hold_a_large_folio() {
    let m = AddressSpace::new();
    let mut byte = [0];
    let huge = 2 << 20;
    let file = Tmpfs::new(4 * huge, 8, true);
    let pages = SharedPages::new().with_source(file.clone());
    // 64 KiB at a 2 MiB boundary, at offset 0: a 16-page extent fits.
    let base = GuestAddr(0x4000_0000);
    let at = m
        .map_shared(Some(base), 64 << 10, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.share_pages(at, 64 << 10, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    m.read(GuestAddr(at.0 + PAGE_SIZE), &mut byte).unwrap();
    // A page off the boundary, at offset 0: none does.
    let off = GuestAddr(base.0 + huge + PAGE_SIZE);
    m.map_shared(Some(off), huge, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.share_pages(off, huge, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    m.read(off, &mut byte).unwrap();
    let fits = file.fits.lock().unwrap().clone();
    assert_eq!(fits.first().map(|fit| fit.order), Some(4));
    assert_eq!(fits.last().map(|fit| fit.order), Some(0));
}

#[test]
fn a_fill_of_a_shmem_page_its_file_has_no_room_for_is_enomem() {
    let m = AddressSpace::new();
    let file = Tmpfs::new(2 * PAGE_SIZE, 1, true);
    let pages = SharedPages::new().with_source(file.clone());
    let at = m
        .map_shared(None, 2 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.share_pages(at, 2 * PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    let view = m.view();
    view.userfault_register(at.0, at.0 + 2 * PAGE_SIZE, 7, Userfault::MISSING)
        .unwrap();
    let end = at.0 + 2 * PAGE_SIZE;
    assert_eq!(
        view.userfault_fill(at.0, end, at.0, Some(b"a"), false),
        Ok(())
    );
    assert_eq!(
        view.userfault_fill(at.0, end, at.0 + PAGE_SIZE, Some(b"b"), false),
        Err(Errno::ENOMEM)
    );
    assert_eq!(file.held(), [0]);
}

#[test]
fn a_fill_over_a_guard_of_a_full_shmem_file_is_enomem_and_one_cached_is_eexist() {
    let m = AddressSpace::new();
    let len = 3 * PAGE_SIZE;
    // The file has room for one page, which the first fill takes.
    let file = Tmpfs::new(len, 1, true);
    let pages = SharedPages::new().with_source(file.clone());
    let at = m
        .map_shared(None, len, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.share_pages(at, len, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    let view = m.view();
    let end = at.0 + len;
    view.userfault_register(at.0, end, 7, Userfault::MISSING)
        .unwrap();
    assert_eq!(
        view.userfault_fill(at.0, end, at.0, Some(b"a"), false),
        Ok(())
    );
    let guarded = at.0 + PAGE_SIZE;
    m.guard(GuestAddr(guarded), guarded + PAGE_SIZE, true)
        .unwrap();
    // Linux charges the page to the mount before it looks at the entry
    // (`shmem_mfill_filemap_add`, then `mfill_atomic_install_pte`): the
    // guard is not reached.
    for bytes in [Some(&b"b"[..]), None] {
        assert_eq!(
            view.userfault_fill(at.0, end, guarded, bytes, false),
            Err(Errno::ENOMEM)
        );
    }
    // A page the file's page cache has is `EEXIST` before the charge
    // (`shmem_add_to_page_cache`), as in master; Linux 7.0 charged first.
    assert_eq!(
        view.userfault_fill(at.0, end, at.0, Some(b"c"), false),
        Err(Errno::EEXIST)
    );
    assert_eq!(file.held(), [0]);
    // With room, the guard is `EEXIST`, and the page charged for it is
    // given back (`shmem_mfill_filemap_remove`).
    let file = Tmpfs::new(len, 2, true);
    let pages = SharedPages::new().with_source(file.clone());
    let at = m
        .map_shared(None, len, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.share_pages(at, len, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    let view = m.view();
    let end = at.0 + len;
    view.userfault_register(at.0, end, 7, Userfault::MISSING)
        .unwrap();
    m.guard(GuestAddr(at.0), at.0 + PAGE_SIZE, true).unwrap();
    for bytes in [Some(&b"b"[..]), None] {
        assert_eq!(
            view.userfault_fill(at.0, end, at.0, bytes, false),
            Err(Errno::EEXIST)
        );
    }
    assert_eq!(file.held(), [] as [u64; 0]);
}

#[test]
fn a_shmem_fill_without_memory_for_its_page_charges_nothing_to_the_file() {
    // Memory for one page, which the first fill takes.
    let meter = Arc::new(MemoryMeter::new(PAGE_SIZE));
    let m = AddressSpace::new().with_memory_meter(Arc::clone(&meter));
    let len = 2 * PAGE_SIZE;
    let file = Tmpfs::new(len, 2, true);
    let pages = SharedPages::new().with_source(file.clone());
    let at = m
        .map_shared(None, len, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.share_pages(at, len, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    let view = m.view();
    let end = at.0 + len;
    view.userfault_register(at.0, end, 7, Userfault::MISSING)
        .unwrap();
    assert_eq!(
        view.userfault_fill(at.0, end, at.0, Some(b"a"), false),
        Ok(())
    );
    // Linux allocates the folio before it adds the page to the file
    // (`__mfill_atomic_pte`): the file keeps its hole, and the mount
    // nothing for it.
    let second = at.0 + PAGE_SIZE;
    for bytes in [Some(&b"b"[..]), None] {
        assert_eq!(
            view.userfault_fill(at.0, end, second, bytes, false),
            Err(Errno::ENOMEM)
        );
        assert_eq!(file.held(), [0]);
    }
}

#[test]
fn faults_bring_shmem_pages_into_their_file_or_are_bus_errors() {
    let m = AddressSpace::new();
    let mut byte = [0];
    // Shared: a read fault and a write fault each bring a page into the
    // file, and one the file has no room for is a bus error.
    let file = Tmpfs::new(4 * PAGE_SIZE, 2, true);
    let source: Arc<dyn PageSource> = file.clone();
    let pages = SharedPages::new().with_source(source);
    let at = m
        .map_shared(None, 4 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.share_pages(at, 4 * PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    m.read(at, &mut byte).unwrap();
    m.write(GuestAddr(at.0 + PAGE_SIZE), &[1]).unwrap();
    assert_eq!(file.held(), [0, 1]);
    let fault = m
        .read(GuestAddr(at.0 + 2 * PAGE_SIZE), &mut byte)
        .unwrap_err();
    assert!(fault.bus);
    let fault = m.write(GuestAddr(at.0 + 3 * PAGE_SIZE), &[1]).unwrap_err();
    assert!(fault.bus);
    // Private: a read and a copy-on-write fault bring the file's page in
    // too; a page with a copy of its own asks nothing more.
    let file = Tmpfs::new(4 * PAGE_SIZE, 2, true);
    let cache = SharedPages::new().with_source(file.clone());
    let at = m
        .map_shared(None, 4 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.back_with_cache(at, 4 * PAGE_SIZE, &cache, 0).unwrap();
    m.read(at, &mut byte).unwrap();
    m.write(GuestAddr(at.0 + PAGE_SIZE), &[1]).unwrap();
    assert_eq!(file.held(), [0, 1]);
    file.held.lock().unwrap().remove(&1);
    let asked = file.asked.load(Ordering::Relaxed);
    m.write(GuestAddr(at.0 + PAGE_SIZE + 1), &[2]).unwrap();
    m.read(GuestAddr(at.0 + PAGE_SIZE), &mut byte).unwrap();
    assert_eq!(byte, [1]);
    assert_eq!(file.asked.load(Ordering::Relaxed), asked);
    assert_eq!(file.held(), [0]);
    // A hole of a mapping a userfaultfd registered for minor faults comes
    // in at once, as Linux allocates it, without waiting for the page it
    // took in.
    let file = Tmpfs::new(2 * PAGE_SIZE, 2, true);
    let source: Arc<dyn PageSource> = file.clone();
    let pages = SharedPages::new().with_source(source);
    let at = m
        .map_shared(None, 2 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.share_pages(at, 2 * PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    m.view()
        .userfault_register(at.0, at.0 + 2 * PAGE_SIZE, 7, Userfault::MINOR)
        .unwrap();
    m.read(GuestAddr(at.0 + PAGE_SIZE), &mut byte).unwrap();
    assert_eq!(file.held(), [1]);
    // A private mapping of a file that is not shmem's asks nothing.
    let file = Tmpfs::new(4 * PAGE_SIZE, 0, false);
    let cache = SharedPages::new().with_source(file.clone());
    let at = m
        .map_shared(None, 4 * PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.back_with_cache(at, 4 * PAGE_SIZE, &cache, 0).unwrap();
    m.read(at, &mut byte).unwrap();
    m.write(GuestAddr(at.0 + PAGE_SIZE), &[1]).unwrap();
    assert_eq!(file.asked.load(Ordering::Relaxed), 0);
}

#[test]
fn collapse_takes_shmem_page_caches_an_aligned_extent_at_a_time() {
    const AT: u64 = 0x4000_0000;
    const HUGE: u64 = 2 << 20;
    let m = AddressSpace::new();
    let view = m.view();
    let shared = |at: u64, pages: &SharedPages, offset: u64| {
        let kind = if pages.source().is_some() {
            MappingKind::File
        } else {
            MappingKind::Anonymous
        };
        let _ = m.unmap_shared(GuestAddr(at), 2 * HUGE);
        m.map_shared(Some(GuestAddr(at)), 2 * HUGE, Prot::READ_WRITE, kind)
            .unwrap();
        m.share_pages(
            GuestAddr(at),
            2 * HUGE,
            pages,
            offset,
            SharedWrites::Allowed,
        )
        .unwrap();
    };
    let einval = Err(Errno::EINVAL);
    // Shared memory of no file: an extent of it nothing touched was
    // truncated, which ends the collapse; one touched becomes whole.
    let memory = SharedPages::new();
    shared(AT, &memory, 0);
    assert_eq!(m.collapse(GuestAddr(AT), AT + 2 * HUGE), einval);
    m.write(GuestAddr(AT + 3 * PAGE_SIZE), &[7]).unwrap();
    assert_eq!(m.collapse(GuestAddr(AT), AT + 2 * HUGE), einval);
    assert!((0..HUGE / PAGE_SIZE).all(|i| memory.has(i * PAGE_SIZE)));
    assert!(!memory.has(HUGE));
    assert_eq!(m.collapse(GuestAddr(AT), AT + HUGE), Ok(()));
    let mut byte = [0];
    m.read(GuestAddr(AT + 3 * PAGE_SIZE), &mut byte).unwrap();
    assert_eq!(byte, [7]);
    // A shmem file holding a page, mapped out of step with its offsets
    // and then in step; a file that is not shmem's is refused.
    let file = |shmem| -> SharedPages {
        SharedPages::new().with_source(Arc::new(Shmem {
            size: 2 * HUGE,
            held: vec![5],
            shmem,
        }))
    };
    let memfd = file(true);
    shared(AT, &memfd, PAGE_SIZE);
    assert_eq!(m.collapse(GuestAddr(AT), AT + HUGE), einval);
    shared(AT, &memfd, 0);
    assert_eq!(m.collapse(GuestAddr(AT), AT + HUGE), Ok(()));
    assert!((0..HUGE / PAGE_SIZE).all(|i| memfd.has(i * PAGE_SIZE)));
    assert_eq!(m.collapse(GuestAddr(AT + HUGE), AT + 2 * HUGE), einval);
    shared(AT, &file(false), 0);
    m.write(GuestAddr(AT), &[1]).unwrap();
    assert_eq!(m.collapse(GuestAddr(AT), AT + HUGE), einval);
    // A private mapping of the shmem file: an extent it only reads maps,
    // one with a page of its own does not.
    let cache = file(true);
    m.unmap_shared(GuestAddr(AT), 2 * HUGE).unwrap();
    m.map_shared(
        Some(GuestAddr(AT)),
        2 * HUGE,
        Prot::READ_WRITE,
        MappingKind::File,
    )
    .unwrap();
    m.back_with_cache(GuestAddr(AT), 2 * HUGE, &cache, 0)
        .unwrap();
    m.read(GuestAddr(AT), &mut byte).unwrap();
    assert_eq!(byte, [b'f']);
    assert_eq!(m.collapse(GuestAddr(AT), AT + HUGE), Ok(()));
    m.write(GuestAddr(AT + HUGE + PAGE_SIZE), &[1]).unwrap();
    assert_eq!(m.collapse(GuestAddr(AT + HUGE), AT + 2 * HUGE), einval);
    // Holes, in a VMA a userfaultfd registered for missing pages.
    let armed = SharedPages::new();
    shared(AT, &armed, 0);
    m.write(GuestAddr(AT), &[1]).unwrap();
    view.userfault_register(AT, AT + HUGE, 7, Userfault::MISSING)
        .unwrap();
    assert_eq!(m.collapse(GuestAddr(AT), AT + HUGE), Err(Errno(16)));
    assert!(!armed.has(PAGE_SIZE));
}

#[test]
fn an_aligned_placement_puts_a_mapping_at_its_offset_past_a_boundary() {
    const HUGE: u64 = 2 << 20;
    let place = |m: &AddressSpace, hint: Option<GuestAddr>, len: u64, offset: u64| {
        m.map_backed(
            Placement::Aligned {
                hint,
                size: HUGE,
                offset,
            },
            len,
            Prot::READ,
            MappingKind::Anonymous,
            Backing::None,
        )
        .unwrap()
        .0
    };
    for bottom_up in [false, true] {
        let mut m = AddressSpace::new();
        if bottom_up {
            m.set_bottom_up(Some(GuestAddr(0x1000_1000)));
        }
        // A page off a boundary first, so that the ordinary choice is not
        // aligned.
        m.map_shared(None, PAGE_SIZE, Prot::READ, MappingKind::Anonymous)
            .unwrap();
        assert_eq!(place(&m, None, 2 * HUGE, 0) % HUGE, 0, "{bottom_up}");
        assert_eq!(
            place(&m, None, 2 * HUGE, PAGE_SIZE) % HUGE,
            PAGE_SIZE,
            "{bottom_up}"
        );
        // Shorter than the size, or ending within the second at an
        // offset: where `Near` would put it.
        let near = |m: &mut AddressSpace, len: u64| {
            let at = m
                .map_backed(
                    Placement::Near(None),
                    len,
                    Prot::READ,
                    MappingKind::Anonymous,
                    Backing::None,
                )
                .unwrap();
            m.unmap(at, len).unwrap();
            at.0
        };
        let expected = near(&mut m, HUGE / 2);
        assert_eq!(place(&m, None, HUGE / 2, 0), expected, "{bottom_up}");
        let expected = near(&mut m, HUGE);
        assert_eq!(place(&m, None, HUGE, PAGE_SIZE), expected, "{bottom_up}");
        // A free hint is taken as it is.
        let hint = GuestAddr(0x2000_3000);
        assert_eq!(place(&m, Some(hint), 2 * HUGE, 0), hint.0, "{bottom_up}");
    }
}

#[test]
fn a_name_splits_its_vmas_and_keeps_their_lock_and_userfaultfd() {
    // Private anonymous memory: six pages, two of them locked and one
    // registered with a userfaultfd.
    let mut mem = AddressSpace::new();
    let base = mem
        .map(
            None,
            6 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    let page = |n: u64| base.0 + n * PAGE_SIZE;
    mem.lock(GuestAddr(page(2)), page(4), Some(Lock::Populated))
        .unwrap();
    mem.view()
        .userfault_register(page(4), page(5), 7, 1)
        .unwrap();
    mem.set_anon_name(GuestAddr(page(1)), page(5), Some(b"heap-of-x"))
        .unwrap();
    let at = |mem: &AddressSpace, n: u64| {
        mem.mappings()
            .find(|m| m.start.0 <= page(n) && page(n) < m.end())
            .unwrap()
    };
    let named = |mem: &AddressSpace, n: u64| {
        mem.view()
            .vma_from(page(n))
            .unwrap()
            .anon_name
            .map(|name| name.to_vec())
    };
    let x = Some(b"heap-of-x".to_vec());
    // Named from page 1 to 5, each piece with the state it had.
    assert_eq!(named(&mem, 0), None);
    assert_eq!((named(&mem, 1), at(&mem, 1).locked), (x.clone(), None));
    assert_eq!(
        (named(&mem, 2), at(&mem, 2).locked),
        (x.clone(), Some(Lock::Populated))
    );
    assert_eq!(at(&mem, 3).locked, Some(Lock::Populated));
    assert_eq!(named(&mem, 4), x);
    assert!(at(&mem, 4).userfault.is_some());
    assert_eq!(named(&mem, 5), None);
    // Pieces of one name hold one id.
    assert_eq!(at(&mem, 1).anon_name, at(&mem, 2).anon_name);
    // A fork keeps it; clearing it gives the VMAs back their merge.
    let child = mem.fork().unwrap();
    assert_eq!(named(&child, 1), x);
    mem.set_anon_name(GuestAddr(page(1)), page(2), None)
        .unwrap();
    assert_eq!(named(&mem, 1), None);
    assert_eq!(mem.view().vma_from(page(0)).unwrap().end, page(2));
    // A hole is ENOMEM once what is mapped is named.
    assert_eq!(
        mem.set_anon_name(GuestAddr(page(5)), page(7), Some(b"heap-of-x")),
        Err(Errno::ENOMEM)
    );
    assert_eq!(named(&mem, 5), x);
    assert_eq!(named(&child, 1), x);
}

#[test]
fn names_no_mapping_holds_are_let_go_as_the_table_grows() {
    let mut mem = AddressSpace::new();
    let at = mem
        .map(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
        .unwrap();
    // A name a counter changes: each replaces the last, and the table
    // takes back the slots of those no mapping holds.
    for n in 0..1000 {
        mem.set_anon_name(at, at.0 + PAGE_SIZE, Some(format!("n{n}").as_bytes()))
            .unwrap();
    }
    assert_eq!(
        mem.view().vma_from(at.0).unwrap().anon_name.as_deref(),
        Some(&b"n999"[..])
    );
    let id = mem
        .mappings()
        .find(|m| m.start == at)
        .unwrap()
        .anon_name
        .unwrap();
    assert!(id.0 < 128, "{id:?}");
}

#[test]
fn only_anonymous_memory_takes_a_name() {
    let mut mem = AddressSpace::new();
    let file = mem
        .map(None, PAGE_SIZE, Prot::READ, MappingKind::File)
        .unwrap();
    assert_eq!(
        mem.set_anon_name(file, file.0 + PAGE_SIZE, Some(b"f")),
        Err(Errno::EBADF)
    );
    // The refused call left no name: the next one takes the first slot.
    let anon = mem
        .map(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
        .unwrap();
    mem.set_anon_name(anon, anon.0 + PAGE_SIZE, Some(b"a"))
        .unwrap();
    let id = mem.mappings().find(|m| m.start == anon).unwrap().anon_name;
    assert_eq!(id, Some(AnonName(0)));
    let shared = mem
        .map_shared(None, PAGE_SIZE, Prot::READ_WRITE, MappingKind::Anonymous)
        .unwrap();
    mem.set_anon_name(shared, shared.0 + PAGE_SIZE, Some(b"s"))
        .unwrap();
    assert_eq!(
        mem.view().vma_from(shared.0).unwrap().anon_name.as_deref(),
        Some(&b"s"[..])
    );
}

/// A file of a tmpfs mount with `huge=`, whose mappings `mremap` moves to a
/// 2 MiB boundary.
struct HugeFile(u64);

impl PageSource for HugeFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let n = buf
            .len()
            .min(usize::try_from(self.0.saturating_sub(offset)).unwrap_or(0));
        buf[..n].fill(0);
        Ok(n)
    }
    fn size(&self) -> Option<u64> {
        Some(self.0)
    }
    fn huge_placement(&self) -> bool {
        true
    }
}

#[test]
fn a_moved_mapping_of_a_huge_file_goes_at_its_offset_past_a_boundary() {
    const HUGE: u64 = 2 << 20;
    let m = AddressSpace::new();
    let file: Arc<dyn PageSource> = Arc::new(HugeFile(8 * HUGE));
    let pages = SharedPages::new().with_source(file.clone());
    let cache = SharedPages::new().with_source(file);
    let moved = |at: GuestAddr, len: u64| {
        m.remap_shared(
            at,
            len,
            len,
            Remap {
                may_move: true,
                fixed: false,
                keep_old: true,
                new_addr: GuestAddr(0),
                low: false,
                overcommit: Overcommit::Always,
            },
        )
        .unwrap()
        .0
    };
    // Shared, at offset 0 and at one page in.
    let at = m
        .map_shared(None, 2 * HUGE, Prot::READ, MappingKind::File)
        .unwrap();
    m.share_pages(at, 2 * HUGE, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    assert_eq!(moved(at, 2 * HUGE) % HUGE, 0);
    let at = m
        .map_shared(None, 2 * HUGE, Prot::READ, MappingKind::File)
        .unwrap();
    m.share_pages(at, 2 * HUGE, &pages, PAGE_SIZE, SharedWrites::Allowed)
        .unwrap();
    assert_eq!(moved(at, 2 * HUGE) % HUGE, PAGE_SIZE);
    // Private, which the file's page cache backs.
    let at = m
        .map_shared(None, 2 * HUGE, Prot::READ, MappingKind::File)
        .unwrap();
    m.back_with_cache(at, 2 * HUGE, &cache, 0).unwrap();
    assert_eq!(moved(at, 2 * HUGE) % HUGE, 0);
    // A grow that has to move, the old mapping gone.
    let at = m
        .map_shared(None, 2 * HUGE, Prot::READ, MappingKind::File)
        .unwrap();
    m.share_pages(at, 2 * HUGE, &pages, PAGE_SIZE, SharedWrites::Allowed)
        .unwrap();
    m.map_shared(
        Some(GuestAddr(at.0 + 2 * HUGE)),
        PAGE_SIZE,
        Prot::NONE,
        MappingKind::Anonymous,
    )
    .ok();
    let grown = m
        .remap_shared(
            at,
            2 * HUGE,
            3 * HUGE,
            Remap {
                may_move: true,
                fixed: false,
                keep_old: false,
                new_addr: GuestAddr(0),
                low: false,
                overcommit: Overcommit::Always,
            },
        )
        .unwrap();
    assert_ne!(grown, at);
    assert_eq!(grown.0 % HUGE, PAGE_SIZE);
}

/// The VMAs of `mem` in `[start, end)`, as pages from `start`.
fn vmas(mem: &AddressSpace, start: u64, end: u64) -> Vec<(u64, u64)> {
    let view = mem.view();
    let mut found = Vec::new();
    let mut at = start;
    while let Some(vma) = view.vma_from(at).filter(|v| v.start < end) {
        found.push((
            vma.start.saturating_sub(start) / PAGE_SIZE,
            (vma.end.min(end) - start) / PAGE_SIZE,
        ));
        at = vma.end;
    }
    found
}
/// Private anonymous memory at `at`, of `pages` pages.
fn private(mem: &mut AddressSpace, at: u64, pages: u64) {
    mem.map(
        Some(GuestAddr(at)),
        pages * PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    mem.mapped(GuestAddr(at), at + pages * PAGE_SIZE);
}
/// Locks, or unlocks, the page at `at`, populating a locked one.
fn lock_page(mem: &mut AddressSpace, at: u64, lock: bool) {
    let held = lock.then_some(Lock::Populated);
    mem.lock(GuestAddr(at), at + PAGE_SIZE, held).unwrap();
    if lock {
        mem.mark_written(GuestAddr(at), PAGE_SIZE);
    }
}

#[test]
fn a_page_written_while_apart_merges_with_neighbours_that_were_not() {
    let mut mem = AddressSpace::new();
    let at = 0x10_0000;
    private(&mut mem, at, 4);
    lock_page(&mut mem, at + 2 * PAGE_SIZE, true);
    let end = at + 4 * PAGE_SIZE;
    assert_eq!(vmas(&mem, at, end), [(0, 2), (2, 3), (3, 4)]);
    lock_page(&mut mem, at + 2 * PAGE_SIZE, false);
    assert_eq!(vmas(&mem, at, end), [(0, 4)]);
    // Now of one VMA, all of it has that VMA's `anon_vma`.
    assert!(mem.mappings().all(|m| m.anon_vma.is_some()));
}

#[test]
fn vmas_of_two_anon_vmas_stay_apart_and_one_of_none_goes_with_the_first() {
    let mut mem = AddressSpace::new();
    let at = 0x10_0000;
    let end = at + 4 * PAGE_SIZE;
    private(&mut mem, at, 4);
    // Page 2 is written apart, then page 0: two `anon_vma`s, as a locked
    // page's VMA shares none with an unlocked one.
    lock_page(&mut mem, at + 2 * PAGE_SIZE, true);
    mem.write_u64(GuestAddr(at), 1).unwrap();
    lock_page(&mut mem, at + 2 * PAGE_SIZE, false);
    assert_eq!(vmas(&mem, at, end), [(0, 2), (2, 4)]);

    // Between two of them, one of none merges with the one before it.
    let mut mem = AddressSpace::new();
    private(&mut mem, at, 3);
    let page = |n: u64| GuestAddr(at + n * PAGE_SIZE);
    mem.lock(page(1), at + 2 * PAGE_SIZE, Some(Lock::OnFault))
        .unwrap();
    mem.write_u64(page(0), 1).unwrap();
    mem.write_u64(page(2), 1).unwrap();
    mem.lock(page(1), at + 2 * PAGE_SIZE, None).unwrap();
    assert_eq!(vmas(&mem, at, at + 3 * PAGE_SIZE), [(0, 2), (2, 3)]);
}

#[test]
fn a_vma_takes_the_anon_vma_of_a_neighbour_that_differs_in_protection_alone() {
    let mut mem = AddressSpace::new();
    let at = 0x10_0000;
    let page = |n: u64| GuestAddr(at + n * PAGE_SIZE);
    private(&mut mem, at, 3);
    mem.protect(page(1), PAGE_SIZE, Prot::READ_WRITE.union(Prot::EXEC))
        .unwrap();
    mem.write_u64(page(2), 1).unwrap();
    mem.write_u64(page(0), 1).unwrap();
    // Page 1 takes the one after it, which page 0 could not take.
    mem.write_u64(page(1), 1).unwrap();
    let held: Vec<_> = mem.mappings().map(|m| m.anon_vma.unwrap()).collect();
    assert_eq!(held[1], held[2]);
    assert_ne!(held[0], held[1]);
    mem.protect(page(1), PAGE_SIZE, Prot::READ_WRITE).unwrap();
    assert_eq!(vmas(&mem, at, at + 3 * PAGE_SIZE), [(0, 1), (1, 3)]);
}

#[test]
fn a_forked_child_s_vmas_have_anon_vmas_of_their_own() {
    let mut mem = AddressSpace::new();
    let at = 0x10_0000;
    let end = at + 4 * PAGE_SIZE;
    let page = |n: u64| GuestAddr(at + n * PAGE_SIZE);
    private(&mut mem, at, 4);
    // One `anon_vma` for all four, then three VMAs of it.
    mem.write_u64(page(0), 1).unwrap();
    mem.protect(page(2), PAGE_SIZE, Prot::READ).unwrap();
    let mut child = mem.fork().unwrap();
    mem.protect(page(2), PAGE_SIZE, Prot::READ_WRITE).unwrap();
    assert_eq!(vmas(&mem, at, end), [(0, 4)]);
    child.protect(page(2), PAGE_SIZE, Prot::READ_WRITE).unwrap();
    assert_eq!(vmas(&child, at, end), [(0, 2), (2, 3), (3, 4)]);
    // Nor does new memory merge with one that came by fork.
    private(&mut child, end, 1);
    assert_eq!(vmas(&child, at, end + PAGE_SIZE).len(), 4);
    private(&mut mem, end, 1);
    assert_eq!(vmas(&mem, at, end + PAGE_SIZE), [(0, 5)]);
}

#[test]
fn memory_moved_once_written_keeps_its_page_offset() {
    let at = 0x10_0000;
    let to = 0x20_0000;
    for written in [false, true] {
        let mut mem = AddressSpace::new();
        private(&mut mem, to, 1);
        private(&mut mem, at, 1);
        if written {
            mem.write_u64(GuestAddr(at), 1).unwrap();
        }
        let how = Remap {
            may_move: true,
            fixed: true,
            keep_old: false,
            new_addr: GuestAddr(to + PAGE_SIZE),
            low: false,
            overcommit: Overcommit::Always,
        };
        mem.remap_shared(GuestAddr(at), PAGE_SIZE, PAGE_SIZE, how)
            .unwrap();
        let merged = vmas(&mem, to, to + 2 * PAGE_SIZE).len() == 1;
        assert_eq!(merged, !written);
    }
}

#[test]
fn a_low_placement_stays_in_the_first_2_gib_in_either_layout() {
    const HUGE: u64 = 2 << 20;
    const GIB: u64 = 1 << 30;
    let place = |m: &AddressSpace, hint: Option<u64>, len: u64, fit: Fit| {
        let hint = hint.map(GuestAddr);
        m.map_backed(
            Placement::Low { hint, fit },
            len,
            Prot::READ,
            MappingKind::Anonymous,
            Backing::None,
        )
        .map(|at| at.0)
    };
    for bottom_up in [false, true] {
        let mut m = AddressSpace::new();
        if bottom_up {
            m.set_bottom_up(Some(GuestAddr(0x1000_1000)));
        }
        // From 1 GiB up.
        assert_eq!(place(&m, None, PAGE_SIZE, Fit::Near), Ok(GIB));
        assert_eq!(place(&m, None, 1, Fit::Near), Ok(GIB + PAGE_SIZE));
        // At a hint that ends by 2 GiB, below 1 GiB too.
        let last = 2 * GIB - PAGE_SIZE;
        for hint in [GIB / 2, last] {
            assert_eq!(place(&m, Some(hint), PAGE_SIZE, Fit::Near), Ok(hint));
        }
        // Not one in use, past 2 GiB or over it.
        let mut next = GIB + 2 * PAGE_SIZE;
        for (hint, len) in [(GIB, 1), (8 * GIB, 1), (last - PAGE_SIZE, 3 * PAGE_SIZE)] {
            assert_eq!(place(&m, Some(hint), len, Fit::Near), Ok(next), "{hint:#x}");
            next += len.next_multiple_of(PAGE_SIZE);
        }
        // Aligned in the same area: the THP rule's 2 MiB more on an aligned
        // start only in the top-down layout, which the search itself is not.
        let thp = Fit::Thp { offset: 0 };
        assert_eq!(place(&m, None, HUGE, thp), Ok(GIB + HUGE));
        let aligned = Fit::Aligned {
            size: HUGE,
            offset: PAGE_SIZE,
        };
        let at = place(&m, None, 2 * HUGE, aligned).unwrap();
        assert_eq!(at % HUGE, PAGE_SIZE);
        assert!(at > GIB && at < 2 * GIB);
        // Nothing above when it is full.
        for fit in [Fit::Near, thp, aligned] {
            assert_eq!(place(&m, None, GIB, fit), Err(Errno::ENOMEM));
            assert_eq!(place(&m, None, 4 * GIB, fit), Err(Errno::ENOMEM));
        }
        assert!(place(&m, None, u64::MAX, Fit::Near).is_err());
    }
    // The boundary above an aligned start, in the top-down layout only.
    for (bottom_up, at) in [(false, GIB + HUGE), (true, GIB)] {
        let mut m = AddressSpace::new();
        if bottom_up {
            m.set_bottom_up(Some(GuestAddr(0x1000_1000)));
        }
        assert_eq!(place(&m, None, HUGE, Fit::Thp { offset: 0 }), Ok(at));
        // A hint whose padded area ends at 2 GiB, not one a page higher.
        let hint = 2 * GIB - 2 * HUGE;
        let thp = Fit::Thp { offset: 0 };
        let moved = place(&m, Some(hint), HUGE + PAGE_SIZE, thp).unwrap();
        assert_ne!(moved, hint, "{bottom_up}");
        assert_eq!(moved % HUGE, 0);
        let hint = hint - PAGE_SIZE;
        assert_eq!(place(&m, Some(hint), HUGE + PAGE_SIZE, thp), Ok(hint));
    }
}

#[test]
fn a_thp_placement_pads_by_2_mib_and_keeps_top_down_mappings_together() {
    const HUGE: u64 = 2 << 20;
    let place = |m: &AddressSpace, hint: Option<GuestAddr>, len: u64, offset: u64| {
        m.map_backed(
            Placement::Thp { hint, offset },
            len,
            Prot::READ,
            MappingKind::Anonymous,
            Backing::None,
        )
        .unwrap()
        .0
    };
    for bottom_up in [false, true] {
        let mut m = AddressSpace::new();
        if bottom_up {
            m.set_bottom_up(Some(GuestAddr(0x1000_1000)));
        }
        m.map_shared(None, PAGE_SIZE, Prot::READ, MappingKind::Anonymous)
            .unwrap();
        let a = place(&m, None, 2 * HUGE, 0);
        assert_eq!(a % HUGE, 0, "{bottom_up}");
        let b = place(&m, None, 2 * HUGE, 0);
        assert_eq!(b % HUGE, 0, "{bottom_up}");
        if !bottom_up {
            // The boundary above the padded area's aligned start: right
            // below the one before.
            assert_eq!(b + 2 * HUGE, a);
        }
        // An offset into the extent: that far past a boundary.
        assert_eq!(
            place(&m, None, 3 * HUGE, PAGE_SIZE) % HUGE,
            PAGE_SIZE,
            "{bottom_up}"
        );
        // Less than a whole extent past the first boundary: as `Near`.
        let short = place(&m, None, HUGE + PAGE_SIZE, PAGE_SIZE);
        assert_ne!(short, 0);
        // A hint with room for the padded area is taken.
        let hint = GuestAddr(0x2000_3000);
        assert_eq!(place(&m, Some(hint), 2 * HUGE, 0), hint.0, "{bottom_up}");
        // Not one whose padded area reaches into the guard gap below a
        // mapping that grows down, though the mapping itself would not.
        let top = 0x4000_0000;
        let stack = m
            .map_backed(
                Placement::Exactly(GuestAddr(top)),
                PAGE_SIZE,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
                Backing::None,
            )
            .unwrap();
        m.grow_new_down(stack, top + PAGE_SIZE);
        let hint = GuestAddr(top - 3 * HUGE);
        assert_ne!(place(&m, Some(hint), 2 * HUGE, 0), hint.0, "{bottom_up}");
        // With the padded area ending where the gap starts, it is taken.
        let hint = GuestAddr(top - 3 * HUGE - STACK_GUARD_GAP);
        assert_eq!(place(&m, Some(hint), 2 * HUGE, 0), hint.0, "{bottom_up}");
    }
}

#[test]
fn a_forked_child_keeps_the_vmas_its_lost_locks_make_alike() {
    let m = AddressSpace::new();
    let at = m
        .map_shared(
            Some(GuestAddr(0x40000)),
            3 * PAGE_SIZE,
            Prot::READ,
            MappingKind::Anonymous,
        )
        .unwrap();
    m.lock(
        GuestAddr(at.0 + PAGE_SIZE),
        at.0 + 2 * PAGE_SIZE,
        Some(Lock::Populated),
    )
    .unwrap();
    assert_eq!(m.map_count(), 3);
    // `dup_mmap` copies each VMA and clears its lock, merging none.
    let mut child = m.fork().unwrap();
    assert_eq!(child.map_count(), 3);
    // A change Linux merges after joins them again.
    child.protect(at, 3 * PAGE_SIZE, Prot::NONE).unwrap();
    assert_eq!(child.map_count(), 1);
}

#[test]
fn mremap_dontunmap_keeps_the_place_it_left_apart_from_the_moved_vma() {
    let mut m = AddressSpace::new();
    let at = m
        .map_shared(
            Some(GuestAddr(0x40000)),
            2 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
    let to = m
        .remap_shared(
            at,
            PAGE_SIZE,
            PAGE_SIZE,
            Remap {
                may_move: true,
                fixed: true,
                keep_old: true,
                new_addr: GuestAddr(at.0 + PAGE_SIZE),
                low: false,
                overcommit: Overcommit::Always,
            },
        )
        .unwrap();
    assert_eq!(to.0, at.0 + PAGE_SIZE);
    // Linux master's `copy_vma` refuses to merge the copy with its source
    // (since its 838bb60dc215); 7.0 merges them.
    assert_eq!(m.map_count(), 2);
    m.protect(at, 2 * PAGE_SIZE, Prot::READ).unwrap();
    assert_eq!(m.map_count(), 1);
}

/// What an `mremap` of several mappings gives, and the moves it made: from
/// where, to where and how long.
type Moved = (Result<GuestAddr, Errno>, Vec<(u64, u64, u64)>);
/// An `mremap` of several VMAs with a gap among them to page 8, which
/// moves each as far as the others (`remap_move`).
fn several_to_page_8(m: &AddressSpace) -> Moved {
    let page = |n: u64| GuestAddr(0x40000 + n * PAGE_SIZE);
    let mut moves = Vec::new();
    let how = Remap {
        may_move: true,
        fixed: true,
        keep_old: false,
        new_addr: page(8),
        low: false,
        overcommit: Overcommit::Always,
    };
    let length = 5 * PAGE_SIZE;
    let got = m.remap_locking(page(0), length, length, how, u64::MAX, &mut moves);
    let moves = moves
        .into_iter()
        .map(|(from, to, len)| {
            let page = |at: u64| (at - 0x40000) / PAGE_SIZE;
            (page(from), page(to), len / PAGE_SIZE)
        })
        .collect();
    (got, moves)
}

/// Pages 0 and 1 of one protection, 2 of another, a gap, and 4.
fn two_one_gap_one(m: &AddressSpace) {
    for (at, pages, prot) in [
        (0, 2, Prot::READ_WRITE),
        (2, 1, Prot::READ),
        (4, 1, Prot::READ_WRITE),
    ] {
        let at = GuestAddr(0x40000 + at * PAGE_SIZE);
        m.map_shared(Some(at), pages * PAGE_SIZE, prot, MappingKind::Anonymous)
            .unwrap();
    }
}

#[test]
fn mremap_moves_several_vmas_and_leaves_what_is_between_their_new_places() {
    let page = |n: u64| GuestAddr(0x40000 + n * PAGE_SIZE);
    let m = AddressSpace::new();
    two_one_gap_one(&m);
    m.write(page(1), &[1]).unwrap();
    m.write(page(4), &[4]).unwrap();
    m.map_shared(
        Some(page(8)),
        5 * PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    m.write(page(11), &[11]).unwrap();
    let (got, moves) = several_to_page_8(&m);
    assert_eq!(got, Ok(page(8)));
    assert_eq!(moves, [(0, 8, 2), (2, 10, 1), (4, 12, 1)]);
    let read = |n: u64| {
        let mut b = [0];
        m.read(page(n), &mut b).ok().map(|()| b[0])
    };
    assert_eq!([0, 2, 4].map(read), [None; 3]);
    assert_eq!([8, 9, 10, 11, 12].map(read), [0, 1, 0, 11, 4].map(Some));
    assert_eq!(
        m.mappings()
            .find(|found| found.start == page(10))
            .unwrap()
            .prot,
        Prot::READ
    );
}

#[test]
fn mremap_of_several_vmas_stops_at_one_that_refuses() {
    let page = |n: u64| GuestAddr(0x40000 + n * PAGE_SIZE);
    // A sealed one after the first, then one of a `userfaultfd` and one
    // whose file places its mappings, which no other may move with.
    let m = AddressSpace::new();
    two_one_gap_one(&m);
    m.seal_shared(page(2), PAGE_SIZE).unwrap();
    assert_eq!(several_to_page_8(&m), (Err(Errno::EPERM), vec![(0, 8, 2)]));
    struct Places;
    impl PageSource for Places {
        fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
            buf.fill(0);
            Ok(buf.len())
        }
        fn places(&self) -> bool {
            true
        }
    }
    let m = AddressSpace::new();
    two_one_gap_one(&m);
    let pages = SharedPages::new().with_source(Arc::new(Places));
    m.share_pages(page(4), PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    let before = vec![(0, 8, 2), (2, 10, 1)];
    assert_eq!(several_to_page_8(&m), (Err(Errno::EFAULT), before));
    // Alone it moves, and a range that starts in a gap has no first.
    let alone = Remap {
        may_move: true,
        fixed: true,
        keep_old: false,
        new_addr: page(20),
        low: false,
        overcommit: Overcommit::Always,
    };
    assert_eq!(
        m.remap_shared(page(4), PAGE_SIZE, PAGE_SIZE, alone),
        Ok(page(20))
    );
    assert_eq!(several_to_page_8(&m), (Err(Errno::EFAULT), vec![]));
}

/// A file of its one byte throughout, which counts its reads.
struct Filled(u8, std::sync::atomic::AtomicUsize);

impl PageSource for Filled {
    fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        buf.fill(self.0);
        Ok(buf.len())
    }
}

#[test]
fn a_forked_child_maps_the_segment_pages_nothing_wrote_from_their_cache() {
    let m = AddressSpace::new();
    let at = m
        .map_shared(None, 2 * PAGE_SIZE, Prot::READ, MappingKind::ElfSegment)
        .unwrap();
    let file = Arc::new(Filled(0x5a, std::sync::atomic::AtomicUsize::new(0)));
    let source: Arc<dyn PageSource> = file.clone();
    // As the loader backs a segment: with a page cache of its own.
    m.back_with_cache(
        at,
        2 * PAGE_SIZE,
        &SharedPages::new().with_source(source),
        0,
    )
    .unwrap();
    let reads = || file.1.load(std::sync::atomic::Ordering::SeqCst);
    let present =
        |space: &AddressSpace| space.view().pagemap(at.0, 1).unwrap()[0] & pagemap::PRESENT;
    let mut byte = [0];
    m.read(at, &mut byte).unwrap();
    assert_eq!(present(&m), pagemap::PRESENT);
    let read = reads();
    assert!(read > 0);
    // Linux copies no page table of a VMA without an `anon_vma`: the child
    // has no entry, and its first access maps the cache's page, which the
    // file is not read for again.
    let child = m.fork().unwrap();
    assert_eq!(present(&child), 0);
    assert_eq!(present(&m), pagemap::PRESENT);
    child.read(at, &mut byte).unwrap();
    assert_eq!(byte, [0x5a]);
    assert_eq!(present(&child), pagemap::PRESENT);
    assert_eq!(reads(), read);
}

#[test]
fn a_mapping_s_place_is_found_with_nothing_changed() {
    let mut m = AddressSpace::new();
    let at = m
        .map(None, PAGE_SIZE, Prot::READ, MappingKind::Anonymous)
        .unwrap();
    // A fixed range in use: refused without `MAP_FIXED_NOREPLACE`'s
    // replacing, taken with it.
    assert_eq!(
        m.place(Placement::Exactly(at), PAGE_SIZE),
        Err(Errno::EEXIST)
    );
    assert_eq!(m.place(Placement::Replacing(at), PAGE_SIZE), Ok(at));
    // Outside user space, or with no room, there is no place: a page in
    // the middle of the space leaves no gap of 127 TiB.
    m.map(
        Some(GuestAddr(0x4000_0000_0000)),
        PAGE_SIZE,
        Prot::READ,
        MappingKind::Anonymous,
    )
    .unwrap();
    assert_eq!(
        m.place(
            Placement::Replacing(GuestAddr(0u64.wrapping_sub(2 * PAGE_SIZE))),
            PAGE_SIZE
        ),
        Err(Errno::ENOMEM)
    );
    assert_eq!(
        m.place(Placement::Near(None), 0x7ff0_0000_0000),
        Err(Errno::ENOMEM)
    );
    // Where it finds room is where the mapping then goes.
    let next = m.place(Placement::Near(None), PAGE_SIZE).unwrap();
    assert_eq!(m.mappings().count(), 2);
    let mapped = m
        .map(None, PAGE_SIZE, Prot::READ, MappingKind::Anonymous)
        .unwrap();
    assert_eq!(mapped, next);
}

#[test]
fn mremap_asks_room_for_what_a_locked_vma_adds_after_the_vma_s_own_checks() {
    let mut m = AddressSpace::new();
    let (a, b, to) = (
        GuestAddr(0x10_0000),
        GuestAddr(0x20_0000),
        GuestAddr(0x30_0000),
    );
    for (at, pages) in [(a, 2), (b, 1)] {
        m.map(
            Some(at),
            pages * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        m.lock(at, at.0 + pages * PAGE_SIZE, Some(Lock::Populated))
            .unwrap();
    }
    // Three pages locked, as many as the limit lets.
    let limit = 3;
    let may_move = Remap {
        may_move: true,
        ..Remap::default()
    };
    let move_to = Remap {
        fixed: true,
        new_addr: to,
        ..may_move
    };
    // Growing adds a page.
    assert_eq!(
        m.remap_locking(
            b,
            PAGE_SIZE,
            2 * PAGE_SIZE,
            may_move,
            limit,
            &mut Vec::new()
        ),
        Err(Errno::EAGAIN)
    );
    // A range past the VMA's end is refused first.
    assert_eq!(
        m.remap_locking(
            a,
            3 * PAGE_SIZE,
            4 * PAGE_SIZE,
            may_move,
            limit,
            &mut Vec::new()
        ),
        Err(Errno::EFAULT)
    );
    // A move to a shorter length asks none.
    assert_eq!(
        m.remap_locking(a, 2 * PAGE_SIZE, PAGE_SIZE, move_to, limit, &mut Vec::new()),
        Ok(to)
    );
    // One of the same length adds nothing.
    assert_eq!(
        m.remap_locking(b, PAGE_SIZE, PAGE_SIZE, move_to, limit, &mut Vec::new()),
        Ok(to)
    );
    // A sealed VMA is refused as sealed first.
    m.seal_shared(to, PAGE_SIZE).unwrap();
    assert_eq!(
        m.remap_locking(
            to,
            PAGE_SIZE,
            2 * PAGE_SIZE,
            may_move,
            limit,
            &mut Vec::new()
        ),
        Err(Errno::EPERM)
    );
    // A VMA that is not locked asks none.
    let free = GuestAddr(0x40_0000);
    m.map(
        Some(free),
        PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    assert_eq!(
        m.remap_locking(free, PAGE_SIZE, 2 * PAGE_SIZE, may_move, 0, &mut Vec::new()),
        Ok(free)
    );
}
