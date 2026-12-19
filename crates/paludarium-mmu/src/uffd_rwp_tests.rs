//! `userfaultfd`'s read-write protection ([`Userfault::RWP`]), which Linux
//! 7.0 does not have, and where write protection ([`Userfault::WP`]) ends.
use super::*;

const AT: u64 = 0x8_0000;
const UFFD_BIT: u64 = 1 << 57;

/// `pages` pages of private anonymous memory at [`AT`], each written, and
/// registered for read-write protection with context 7.
fn space(pages: u64, prot: Prot) -> (AddressSpace, MemoryView) {
    let m = AddressSpace::new();
    m.map_shared(
        Some(GuestAddr(AT)),
        pages * PAGE_SIZE,
        prot,
        MappingKind::Anonymous,
    )
    .unwrap();
    for page in 0..pages {
        m.write(GuestAddr(at(page)), &[b'a' + page as u8]).unwrap();
    }
    let view = m.view();
    assert_eq!(
        view.userfault_register(AT, at(pages), 7, Userfault::RWP),
        Ok(Reregistered::default())
    );
    (m, view)
}
fn at(page: u64) -> u64 {
    AT + page * PAGE_SIZE
}
fn read(m: &AddressSpace, page: u64) -> Result<u8, Fault> {
    let mut byte = [0];
    m.read(GuestAddr(at(page)), &mut byte).map(|()| byte[0])
}
fn write(m: &AddressSpace, page: u64) -> Result<(), Fault> {
    m.write(GuestAddr(at(page)), b"w")
}
const WAITS: Option<(u64, UserfaultReason)> = Some((7, UserfaultReason::Accessed));

#[test]
fn any_access_to_a_protected_page_faults_until_the_protection_ends() {
    let (m, view) = space(3, Prot::from_bits(7).unwrap());
    // The thread's TLB holds the page before it is protected.
    assert_eq!(read(&m, 0), Ok(b'a'));
    assert_eq!(read(&m, 0), Ok(b'a'));
    view.userfault_rw_protect(at(0), at(1), true).unwrap();
    for _ in 0..2 {
        // The fault is that of a `PROT_NONE` entry.
        let fault = read(&m, 0).unwrap_err();
        assert!(fault.mapped && !fault.write, "{fault:?}");
        assert!(write(&m, 0).unwrap_err().write);
        assert!(m.fetch(GuestAddr(at(0)), &mut [0]).is_err());
    }
    for (write, fetch) in [(false, false), (true, false), (false, true)] {
        assert_eq!(m.userfault_for(GuestAddr(at(0)), write, fetch), WAITS);
        assert_eq!(m.userfault_for(GuestAddr(at(1)), write, fetch), None);
    }
    assert_eq!(read(&m, 1), Ok(b'b'));
    // It stays resident, and `pagemap` says it is protected.
    assert_eq!(m.resident(GuestAddr(at(0))), Some(true));
    let entries = view.pagemap(AT, 2).unwrap();
    assert_eq!(
        (entries[0] & UFFD_BIT, entries[1] & UFFD_BIT),
        (UFFD_BIT, 0)
    );
    // An access over both pages stops at the protected one.
    assert!(m.read(GuestAddr(at(1) - 4), &mut [0; 8]).is_err());
    view.userfault_rw_protect(at(0), at(1), false).unwrap();
    assert_eq!(read(&m, 0), Ok(b'a'));
    write(&m, 0).unwrap();
    m.fetch(GuestAddr(at(0)), &mut [0]).unwrap();
    assert_eq!(m.userfault_for(GuestAddr(at(0)), false, false), None);
}

#[test]
fn a_protection_is_of_the_pages_that_have_an_entry() {
    let (m, view) = space(2, Prot::READ_WRITE);
    m.discard_shared(GuestAddr(at(0)), PAGE_SIZE).unwrap();
    view.userfault_rw_protect(at(0), at(2), true).unwrap();
    assert_eq!(read(&m, 0), Ok(0));
    assert!(read(&m, 1).is_err());
    // A discard takes the entry and its protection, and leaves no marker.
    m.discard_shared(GuestAddr(at(1)), PAGE_SIZE).unwrap();
    assert_eq!(view.pagemap(at(1), 1).unwrap()[0] & (UFFD_BIT | 3 << 62), 0);
    assert_eq!(read(&m, 1), Ok(0));
}

#[test]
fn a_protection_needs_the_whole_range_registered_for_it() {
    let (m, view) = space(2, Prot::READ_WRITE);
    let enoent = Err(Errno::ENOENT);
    m.map_shared(
        Some(GuestAddr(at(2))),
        PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    assert_eq!(view.userfault_rw_protect(at(0), at(3), true), enoent);
    assert_eq!(read(&m, 0), Ok(b'a'));
    assert_eq!(view.userfault_rw_protect(at(8), at(9), true), enoent);
    assert_eq!(view.userfault_write_protect(at(0), at(1), true), enoent);
    view.userfault_register(at(2), at(3), 7, Userfault::WP)
        .unwrap();
    assert_eq!(view.userfault_rw_protect(at(2), at(3), true), enoent);
    let gone = AddressSpace::new().view();
    assert_eq!(gone.userfault_rw_protect(at(0), at(1), true), Err(Errno(3)));
}

#[test]
fn a_registration_for_it_checks_the_mapping_and_keeps_the_mode() {
    let (m, view) = space(2, Prot::READ_WRITE);
    // A registration without the mode would lose the protection.
    for modes in [Userfault::MISSING, Userfault::WP] {
        assert_eq!(
            view.userfault_register(at(0), at(1), 7, modes),
            Err(Errno(16)) // EBUSY
        );
    }
    view.userfault_rw_protect(at(0), at(2), true).unwrap();
    view.userfault_register(at(0), at(1), 7, Userfault::RWP | Userfault::MISSING)
        .unwrap();
    assert_eq!(m.userfault_for(GuestAddr(at(0)), false, false), WAITS);
    // Unregistering, and the release, give the pages back.
    view.userfault_unregister(at(0), at(1), 7).unwrap();
    assert_eq!(read(&m, 0), Ok(b'a'));
    assert!(read(&m, 1).is_err());
    view.userfault_release(7);
    assert_eq!(read(&m, 1), Ok(b'b'));
    // One with no access cannot be registered for it, but for others.
    m.protect_shared(GuestAddr(at(0)), PAGE_SIZE, Prot::NONE)
        .unwrap();
    assert_eq!(
        view.userfault_register(at(0), at(1), 7, Userfault::RWP),
        Err(Errno::EINVAL)
    );
    view.userfault_register(at(0), at(1), 7, Userfault::WP)
        .unwrap();
}

#[test]
fn a_mapping_s_own_protection_is_looked_at_first_and_keeps_the_mark() {
    let (m, view) = space(1, Prot::READ_WRITE);
    view.userfault_rw_protect(at(0), at(1), true).unwrap();
    let addr = GuestAddr(at(0));
    m.protect_shared(addr, PAGE_SIZE, Prot::READ).unwrap();
    assert_eq!(m.userfault_for(addr, true, false), None);
    assert_eq!(m.userfault_for(addr, false, false), WAITS);
    assert!(read(&m, 0).is_err());
    m.protect_shared(addr, PAGE_SIZE, Prot::NONE).unwrap();
    assert_eq!(m.userfault_for(addr, false, false), None);
    // What overrides the protection passes one with no access at all.
    let mut byte = [0];
    assert_eq!(view.read_forced(at(0), &mut byte), Some(1));
    assert_eq!(byte, *b"a");
    m.protect_shared(addr, PAGE_SIZE, Prot::READ_WRITE).unwrap();
    assert!(read(&m, 0).is_err());
    assert_eq!(m.userfault_for(addr, true, false), WAITS);
}

#[test]
fn an_access_that_overrides_the_protection_meets_it() {
    let (m, view) = space(1, Prot::READ_WRITE);
    view.userfault_rw_protect(at(0), at(1), true).unwrap();
    let mut byte = [0];
    assert_eq!(view.read_forced(at(0), &mut byte), Some(0));
    assert_eq!(view.write_forced(at(0), b"x"), Some(0));
    assert!(m.populate(GuestAddr(at(0))).is_err());
    view.userfault_rw_protect(at(0), at(1), false).unwrap();
    assert_eq!(view.read_forced(at(0), &mut byte), Some(1));
    assert_eq!(byte, *b"a");
    assert_eq!(view.write_forced(at(0), b"x"), Some(1));
    assert_eq!(read(&m, 0), Ok(b'x'));
}

#[test]
fn a_child_keeps_the_protection_with_fork_s_event_alone() {
    let (m, view) = space(2, Prot::READ_WRITE);
    view.userfault_register(at(0), at(1), 7, Userfault::RWP | Userfault::EVENT_FORK)
        .unwrap();
    view.userfault_rw_protect(at(0), at(2), true).unwrap();
    let child = m.fork().unwrap();
    assert_eq!(child.userfault_for(GuestAddr(at(0)), false, false), WAITS);
    assert!(read(&child, 0).is_err());
    assert_eq!(read(&child, 1), Ok(b'b'));
    write(&child, 1).unwrap();
    assert!(read(&m, 0).is_err() && read(&m, 1).is_err());
    view.userfault_rw_protect(at(0), at(2), false).unwrap();
    assert_eq!((read(&m, 0), read(&m, 1)), (Ok(b'a'), Ok(b'b')));
}

#[test]
fn a_moved_mapping_keeps_the_protection_with_mremap_s_event_alone() {
    for (event, kept) in [(0, false), (Userfault::EVENT_REMAP, true)] {
        let (m, view) = space(1, Prot::READ_WRITE);
        view.userfault_register(at(0), at(1), 7, Userfault::RWP | event)
            .unwrap();
        view.userfault_rw_protect(at(0), at(1), true).unwrap();
        let moved = m
            .remap_shared(
                GuestAddr(at(0)),
                PAGE_SIZE,
                PAGE_SIZE,
                Remap {
                    may_move: true,
                    fixed: true,
                    keep_old: false,
                    new_addr: GuestAddr(at(8)),
                    low: false,
                    overcommit: Overcommit::Always,
                },
            )
            .unwrap();
        assert_eq!(moved.0, at(8));
        assert_eq!(read(&m, 8).is_err(), kept);
        assert_eq!(
            m.userfault_for(moved, false, false),
            if kept { WAITS } else { None }
        );
    }
}

#[test]
fn a_page_uffdio_move_brings_to_a_registered_range_is_protected() {
    let (m, view) = space(2, Prot::READ_WRITE);
    m.discard_shared(GuestAddr(at(0)), 2 * PAGE_SIZE).unwrap();
    let src = at(8);
    m.map_shared(
        Some(GuestAddr(src)),
        2 * PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    write(&m, 8).unwrap();
    // The zero page.
    assert_eq!(read(&m, 9), Ok(0));
    assert_eq!(
        view.userfault_move(at(0), src, 2 * PAGE_SIZE, 7, false),
        (2 * PAGE_SIZE, None)
    );
    assert!(read(&m, 0).is_err() && read(&m, 1).is_err());
    view.userfault_rw_protect(at(0), at(2), false).unwrap();
    assert_eq!((read(&m, 0), read(&m, 1)), (Ok(b'w'), Ok(0)));
    write(&m, 1).unwrap();
}

/// A shmem file, whose shrink goes to nothing.
struct Holed(FileSize);
impl PageSource for Holed {
    fn read_at(&self, _: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        buf.fill(0);
        Ok(buf.len())
    }
    fn size(&self) -> Option<u64> {
        Some(self.0.get())
    }
    fn shrinks(&self) -> u64 {
        self.0.shrinks()
    }
    fn shrunk_since(&self, count: u64) -> Option<u64> {
        (self.0.shrinks() > count).then_some(0)
    }
    fn shmem(&self) -> bool {
        true
    }
}

/// A hole and a truncation drop Linux's entries, and the protection with
/// them, also once the file has the pages again; but a hole leaves a private
/// mapping's own copies, and a part of a page is only zeroed.
#[test]
fn a_protection_goes_with_the_file_s_page() {
    for private in [false, true] {
        let file = Arc::new(Holed(FileSize::new(4 * PAGE_SIZE)));
        let source: Arc<dyn PageSource> = file.clone();
        let pages = SharedPages::new().with_source(source);
        let m = AddressSpace::new();
        let view = m.view();
        let len = 4 * PAGE_SIZE;
        let addr = GuestAddr(AT);
        m.map_shared(Some(addr), len, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        if private {
            m.back_with_cache(addr, len, &pages, 0).unwrap();
        } else {
            m.share_pages(addr, len, &pages, 0, SharedWrites::Allowed)
                .unwrap();
        }
        for page in 0..4 {
            assert_eq!(read(&m, page), Ok(0));
        }
        write(&m, 3).unwrap();
        view.userfault_register(at(0), at(4), 7, Userfault::RWP)
            .unwrap();
        let protected = |expected: [bool; 4]| {
            assert_eq!(
                [0, 1, 2, 3].map(|page| read(&m, page).is_err()),
                expected,
                "private: {private}"
            );
            assert_eq!(
                [0, 1, 2, 3]
                    .map(|page| { m.userfault_for(GuestAddr(at(page)), true, false) == WAITS }),
                expected
            );
        };
        view.userfault_rw_protect(at(0), at(4), true).unwrap();
        protected([true; 4]);
        // A hole of the second page, a part of the third and the last.
        pages.zero(PAGE_SIZE, 2 * PAGE_SIZE + 8);
        pages.zero(3 * PAGE_SIZE, 4 * PAGE_SIZE);
        protected([true, false, true, private]);
        // Protected again, and the file filled again.
        view.userfault_rw_protect(at(0), at(4), true).unwrap();
        protected([true; 4]);
        pages.zero(PAGE_SIZE, 2 * PAGE_SIZE);
        pages.store(PAGE_SIZE, b"again");
        protected([true, false, true, true]);
        assert_eq!(read(&m, 1), Ok(b'a'));
        // Truncated to nothing, and grown again.
        file.0.set(0);
        pages.zero(0, u64::MAX);
        file.0.count_shrink();
        file.0.grow_to(len);
        protected([false; 4]);
        assert_eq!(read(&m, 3), Ok(0));
        assert_eq!(view.pagemap(at(1), 1).unwrap()[0] & UFFD_BIT, 0);
        view.userfault_rw_protect(at(0), at(4), true).unwrap();
        protected([true; 4]);
    }
}

/// The protection goes with the file's page however many times the file
/// let go of it, also 65536 times with no access between: no count of them
/// comes round to the one taken when the page was protected.
#[test]
fn a_protection_goes_with_the_file_s_page_however_often_it_went() {
    for private in [false, true] {
        let file = Arc::new(Holed(FileSize::new(PAGE_SIZE)));
        let source: Arc<dyn PageSource> = file.clone();
        let pages = SharedPages::new().with_source(source);
        let m = AddressSpace::new();
        let view = m.view();
        let addr = GuestAddr(AT);
        m.map_shared(Some(addr), PAGE_SIZE, Prot::READ_WRITE, MappingKind::File)
            .unwrap();
        if private {
            m.back_with_cache(addr, PAGE_SIZE, &pages, 0).unwrap();
        } else {
            m.share_pages(addr, PAGE_SIZE, &pages, 0, SharedWrites::Allowed)
                .unwrap();
        }
        assert_eq!(read(&m, 0), Ok(0));
        view.userfault_register(at(0), at(1), 7, Userfault::RWP)
            .unwrap();
        view.userfault_rw_protect(at(0), at(1), true).unwrap();
        for _ in 0..1 << 16 {
            pages.zero(0, PAGE_SIZE);
        }
        assert_eq!(read(&m, 0), Ok(0), "private: {private}");
        assert_eq!(m.userfault_for(addr, false, false), None);
    }
}

/// Whether the counts of the space ([`AddressSpaceData::rwp_frees`]) are
/// those of its entries of shared memory or a page cache with
/// [`Marks::RWP`], each, and of no others.
fn counts_follow_marks(m: &AddressSpace) -> bool {
    let data = m.data.lock().unwrap();
    let counted: Vec<u64> = data.rwp_frees.lock().unwrap().keys().copied().collect();
    let directory = data.directory.read().unwrap();
    let mut marked = Vec::new();
    for (&dir, table) in directory.iter() {
        for (slot, entry) in table.pages.iter().enumerate() {
            let page = (dir * ENTRIES_PER_TABLE + slot as u64) * PAGE_SIZE;
            if entry.as_ref().is_some_and(|p| p.marks.has(Marks::RWP))
                && data.cache_at(page).is_some()
            {
                marked.push(page);
            }
        }
    }
    counted == marked
}

/// The count taken when a page was protected goes with its entry: to a
/// `fork`ed child, to where `mremap` moves it, through a split of its
/// mapping, and away with it.
#[test]
fn a_protected_page_s_count_goes_with_its_entry() {
    let file = Arc::new(Holed(FileSize::new(2 * PAGE_SIZE)));
    let source: Arc<dyn PageSource> = file.clone();
    let pages = SharedPages::new().with_source(source);
    let m = AddressSpace::new();
    let view = m.view();
    let (addr, len) = (GuestAddr(AT), 2 * PAGE_SIZE);
    m.map_shared(Some(addr), len, Prot::READ_WRITE, MappingKind::File)
        .unwrap();
    m.share_pages(addr, len, &pages, 0, SharedWrites::Allowed)
        .unwrap();
    assert_eq!((read(&m, 0), read(&m, 1)), (Ok(0), Ok(0)));
    let events = Userfault::RWP | Userfault::EVENT_FORK | Userfault::EVENT_REMAP;
    view.userfault_register(at(0), at(2), 7, events).unwrap();
    // The first page was freed once before the protection: a count that is
    // not lost reads as no free since.
    pages.zero(0, PAGE_SIZE);
    view.userfault_rw_protect(at(0), at(2), true).unwrap();
    assert!(counts_follow_marks(&m));
    // A split of the mapping.
    m.protect_shared(addr, PAGE_SIZE, Prot::READ).unwrap();
    m.protect_shared(addr, PAGE_SIZE, Prot::READ_WRITE).unwrap();
    assert!(counts_follow_marks(&m));
    assert!(read(&m, 0).is_err() && read(&m, 1).is_err());
    // A child.
    let child = m.fork().unwrap();
    assert!(counts_follow_marks(&child));
    assert!(read(&child, 0).is_err() && read(&child, 1).is_err());
    // A move.
    let moved = m
        .remap_shared(
            addr,
            len,
            len,
            Remap {
                may_move: true,
                fixed: true,
                keep_old: false,
                new_addr: GuestAddr(at(8)),
                low: false,
                overcommit: Overcommit::Always,
            },
        )
        .unwrap();
    assert_eq!(moved.0, at(8));
    assert!(counts_follow_marks(&m));
    assert!(read(&m, 8).is_err() && read(&m, 9).is_err());
    // The file lets go of the first page: it is no longer protected
    // anywhere, and the second still is.
    pages.zero(0, PAGE_SIZE);
    assert_eq!((read(&m, 8), read(&child, 0)), (Ok(0), Ok(0)));
    assert!(read(&m, 9).is_err() && read(&child, 1).is_err());
    assert!(counts_follow_marks(&m) && counts_follow_marks(&child));
    // An unmap takes the counts away.
    m.unmap_shared(moved, len).unwrap();
    child.unmap_shared(addr, PAGE_SIZE).unwrap();
    assert!(counts_follow_marks(&m) && counts_follow_marks(&child));
    assert!(m.data.lock().unwrap().rwp_frees.lock().unwrap().is_empty());
    assert_eq!(
        child.data.lock().unwrap().rwp_frees.lock().unwrap().len(),
        1
    );
    // The end of the registration ends the protection, and the count.
    child.view().userfault_unregister(at(1), at(2), 7).unwrap();
    assert!(read(&child, 1).is_ok() && counts_follow_marks(&child));
    assert!(
        child
            .data
            .lock()
            .unwrap()
            .rwp_frees
            .lock()
            .unwrap()
            .is_empty()
    );
}

/// A page whose protection went with the file's page is as one that never
/// had any: whatever comes to both has the same outcome, also where nothing
/// writes to them, which leaves the mark on the entry.
#[test]
fn a_page_the_file_let_go_of_is_as_one_never_protected() {
    for private in [false, true] {
        let file = Arc::new(Holed(FileSize::new(2 * PAGE_SIZE)));
        let source: Arc<dyn PageSource> = file.clone();
        let pages = SharedPages::new().with_source(source);
        let m = AddressSpace::new();
        let view = m.view();
        let (addr, len) = (GuestAddr(AT), 2 * PAGE_SIZE);
        let all = Prot::from_bits(7).unwrap();
        m.map_shared(Some(addr), len, all, MappingKind::File)
            .unwrap();
        if private {
            m.back_with_cache(addr, len, &pages, 0).unwrap();
        } else {
            m.share_pages(addr, len, &pages, 0, SharedWrites::Allowed)
                .unwrap();
        }
        view.userfault_register(at(0), at(2), 7, Userfault::RWP)
            .unwrap();
        // Reads through the locks and the TLB, a fetch, and a forced read,
        // each twice: what both pages show.
        let shown = |expected: u8| {
            for page in [0, 1, 0, 1] {
                let case = format!("private: {private}, page {page}");
                let addr = GuestAddr(at(page));
                let (mut fetched, mut forced) = ([0], [0]);
                assert_eq!(read(&m, page), Ok(expected), "{case}");
                assert_eq!(read(&m, page), Ok(expected), "{case}");
                m.fetch(addr, &mut fetched).unwrap();
                assert_eq!(view.read_forced(addr.0, &mut forced), Some(1), "{case}");
                assert_eq!((fetched, forced), ([expected], [expected]), "{case}");
                for (write, fetch) in [(false, false), (true, false), (false, true)] {
                    assert_eq!(m.userfault_for(addr, write, fetch), None, "{case}");
                }
            }
            let bits = view.pagemap(AT, 2).unwrap();
            assert_eq!([bits[0] & UFFD_BIT, bits[1] & UFFD_BIT], [0; 2]);
        };
        // The second page is protected, and both go.
        let protect = || {
            view.userfault_rw_protect(at(1), at(2), true).unwrap();
            assert!(read(&m, 0).is_ok() && read(&m, 1).is_err());
        };
        shown(0);
        protect();
        pages.zero(0, len);
        shown(0);
        // The file has other bytes, which nothing but the file wrote.
        for page in 0..2 {
            pages.store(page * PAGE_SIZE, b"f");
        }
        shown(b'f');
        // A write to each, and the protection again.
        (0..2).for_each(|page| write(&m, page).unwrap());
        shown(b'w');
        protect();
        view.userfault_rw_protect(at(1), at(2), false).unwrap();
        shown(b'w');
        protect();
        file.0.set(0);
        pages.zero(0, u64::MAX);
        file.0.count_shrink();
        file.0.grow_to(len);
        shown(0);
    }
}

/// The pages of `m` whose entry is still write-protected
/// ([`Marks::WP`]) where no mapping is registered for it.
fn write_protected_alone(m: &AddressSpace) -> Vec<u64> {
    let data = m.data.lock().unwrap();
    let directory = data.directory.read().unwrap();
    let mut alone = Vec::new();
    for (&dir, table) in directory.iter() {
        for (slot, entry) in table.pages.iter().enumerate() {
            let page = (dir * ENTRIES_PER_TABLE + slot as u64) * PAGE_SIZE;
            if entry.as_ref().is_some_and(|p| p.marks.has(Marks::WP)) && !data.wp_registered(page) {
                alone.push(page);
            }
        }
    }
    alone
}

/// Linux master takes `_PAGE_UFFD_WP` off every entry of a range that
/// stops being registered for write protection: as it is unregistered or
/// its `userfaultfd` closed (`userfaultfd_clear_ptes`), in a child that
/// `fork` copies it to without the event (`__copy_present_ptes`), and where
/// `mremap` moves it without the event (`move_ptes`). So no entry keeps the
/// mark without the registration, and a write never finds one (Linux 7.0's
/// `wp_page_reuse` of such an entry has nothing to reuse).
#[test]
fn no_entry_keeps_write_protection_without_its_registration() {
    let protected = || {
        let m = AddressSpace::new();
        m.map_shared(
            Some(GuestAddr(AT)),
            2 * PAGE_SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        m.write(GuestAddr(at(0)), b"a").unwrap();
        m.write(GuestAddr(at(1)), b"b").unwrap();
        let view = m.view();
        view.userfault_register(AT, at(2), 7, Userfault::WP)
            .unwrap();
        view.userfault_write_protect(AT, at(2), true).unwrap();
        assert!(write(&m, 0).is_err());
        assert_eq!(write_protected_alone(&m), Vec::<u64>::new());
        (m, view)
    };

    let (m, view) = protected();
    assert_eq!(
        view.userfault_register(AT, at(2), 7, Userfault::MISSING),
        Err(EBUSY)
    );
    assert_eq!(write_protected_alone(&m), Vec::<u64>::new());
    assert!(write(&m, 0).is_err());
    view.userfault_unregister(at(0), at(1), 7).unwrap();
    assert_eq!(write_protected_alone(&m), Vec::<u64>::new());
    write(&m, 0).unwrap();
    assert!(write(&m, 1).is_err());

    let (m, view) = protected();
    view.userfault_release(7);
    assert_eq!(write_protected_alone(&m), Vec::<u64>::new());
    write(&m, 1).unwrap();

    let (m, _view) = protected();
    let child = m.fork().unwrap();
    assert_eq!(write_protected_alone(&child), Vec::<u64>::new());
    write(&child, 0).unwrap();

    let (m, _view) = protected();
    let moved = m
        .remap_shared(
            GuestAddr(at(0)),
            PAGE_SIZE,
            PAGE_SIZE,
            Remap {
                may_move: true,
                fixed: true,
                keep_old: false,
                new_addr: GuestAddr(at(8)),
                low: false,
                overcommit: Overcommit::Always,
            },
        )
        .unwrap();
    assert_eq!(write_protected_alone(&m), Vec::<u64>::new());
    m.write(moved, b"w").unwrap();

    // A new mapping over a page, as `MAP_FIXED` makes, and one where an
    // `munmap` left a hole, start with no entries (`unmap_region`).
    let (m, _view) = protected();
    m.map_backed(
        Placement::Replacing(GuestAddr(at(0))),
        PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
        Backing::None,
    )
    .unwrap();
    m.unmap_shared(GuestAddr(at(1)), PAGE_SIZE).unwrap();
    m.map_shared(
        Some(GuestAddr(at(1))),
        PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    assert_eq!(write_protected_alone(&m), Vec::<u64>::new());
    write(&m, 0).unwrap();
    write(&m, 1).unwrap();
}

/// Whether `pagemap` says the page at `page` is protected.
fn protected_bit(view: &MemoryView, page: u64) -> bool {
    view.pagemap(at(page), 1).unwrap()[0] & UFFD_BIT != 0
}

/// `UFFD_FEATURE_RWP_ASYNC`'s end of one page's protection, which the
/// kernel makes for an access instead of a wait.
#[test]
fn an_asynchronous_access_ends_its_page_s_protection_alone() {
    let (m, view) = space(3, Prot::READ_WRITE);
    view.userfault_rw_protect(AT, at(3), true).unwrap();
    assert!(read(&m, 0).is_err());
    view.userfault_rwp_end(GuestAddr(at(0) + 9));
    assert_eq!(read(&m, 0), Ok(b'a'));
    assert_eq!(m.userfault_for(GuestAddr(at(0)), false, false), None);
    assert!(!protected_bit(&view, 0));
    assert!(protected_bit(&view, 1));
    assert!(write(&m, 1).is_err());
    assert_eq!(m.userfault_for(GuestAddr(at(1)), true, false), WAITS);
    assert!(counts_follow_marks(&m));
    // Once the space is gone there is nothing to end.
    AddressSpace::new().view().userfault_rwp_end(GuestAddr(AT));
}

#[test]
fn pagemap_scan_finds_the_pages_accessed_since_their_protection() {
    let (m, view) = space(3, Prot::READ_WRITE);
    m.map_shared(
        Some(GuestAddr(at(3))),
        2 * PAGE_SIZE,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    m.write(GuestAddr(at(3)), b"d").unwrap();
    view.userfault_rw_protect(AT, at(3), true).unwrap();
    view.userfault_rw_protect(at(1), at(2), false).unwrap();
    m.discard_shared(GuestAddr(at(2)), PAGE_SIZE).unwrap();
    let mut request = Scan {
        end: at(5),
        any_of: scan::PRESENT | scan::ACCESSED,
        returned: scan::ACCESSED | scan::PRESENT,
        max_pages: u64::MAX,
        ..Scan::default()
    };
    let walk = view.pagemap_scan(AT, &mut request, Some(8)).unwrap();
    // Page 0 is protected, page 1 accessed, page 2 has no entry, and the
    // pages of the other mapping, not registered, are never accessed.
    assert_eq!(
        walk.regions,
        vec![
            [at(0), at(1), scan::PRESENT],
            [at(1), at(2), scan::PRESENT | scan::ACCESSED],
            [at(3), at(4), scan::PRESENT],
        ]
    );
    // Inverted, as a scan for the pages not accessed asks.
    let mut request = Scan {
        end: at(3),
        inverted: scan::ACCESSED,
        required: scan::ACCESSED | scan::PRESENT,
        returned: scan::ACCESSED,
        max_pages: u64::MAX,
        ..Scan::default()
    };
    let walk = view.pagemap_scan(AT, &mut request, Some(8)).unwrap();
    assert_eq!(walk.regions, vec![[at(0), at(1), 0]]);
}
