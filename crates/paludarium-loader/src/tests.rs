use super::*;
use paludarium_vfs::{GuestFile, MemFs};

struct Seg {
    kind: u32,
    flags: u32,
    vaddr: u64,
    data: Vec<u8>,
    memsz: u64,
}

fn load_seg(flags: u32, vaddr: u64, data: &[u8], memsz: u64) -> Seg {
    Seg {
        kind: elf::PT_LOAD,
        flags,
        vaddr,
        data: data.to_vec(),
        memsz,
    }
}

/// Builds a minimal ELF64 file: header, program headers, then segment data
/// each at a page-aligned file offset.
fn build_elf(kind: u16, entry: u64, segs: &[Seg]) -> Vec<u8> {
    let phnum = u16::try_from(segs.len()).unwrap();
    let mut out = vec![0u8; 64];
    out[..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[6] = 1;
    out[16..18].copy_from_slice(&kind.to_le_bytes());
    out[18..20].copy_from_slice(&elf::EM_X86_64.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..32].copy_from_slice(&entry.to_le_bytes());
    out[32..40].copy_from_slice(&64u64.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[54..56].copy_from_slice(&56u16.to_le_bytes());
    out[56..58].copy_from_slice(&phnum.to_le_bytes());
    let mut offsets = Vec::new();
    let mut next = 0x1000u64;
    for s in segs {
        offsets.push(next + (s.vaddr % 0x1000));
        next += 0x1000 * (1 + s.data.len() as u64 / 0x1000) + 0x1000;
    }
    for (s, &off) in segs.iter().zip(&offsets) {
        let mut ph = [0u8; 56];
        ph[0..4].copy_from_slice(&s.kind.to_le_bytes());
        ph[4..8].copy_from_slice(&s.flags.to_le_bytes());
        ph[8..16].copy_from_slice(&off.to_le_bytes());
        ph[16..24].copy_from_slice(&s.vaddr.to_le_bytes());
        ph[32..40].copy_from_slice(&(s.data.len() as u64).to_le_bytes());
        ph[40..48].copy_from_slice(&s.memsz.to_le_bytes());
        out.extend_from_slice(&ph);
    }
    for (s, &off) in segs.iter().zip(&offsets) {
        let off = usize::try_from(off).unwrap();
        if out.len() < off {
            out.resize(off, 0);
        }
        out.extend_from_slice(&s.data);
    }
    out
}

fn start<'a>(argv: &'a [Vec<u8>], envp: &'a [Vec<u8>]) -> StartInfo<'a> {
    StartInfo {
        argv,
        envp,
        execfn: b"/prog",
        random: [7; 16],
        ids: [1, 2, 3, 4],
        secure: true,
        program: None,
        map_low: false,
        stack_limit: STACK_SIZE,
    }
}

fn simple_exec() -> Vec<u8> {
    build_elf(
        elf::ET_EXEC,
        0x401000,
        &[
            load_seg(elf::PF_R | elf::PF_X, 0x401000, &[0xf4; 16], 16),
            load_seg(elf::PF_R | elf::PF_W, 0x403010, &[1, 2, 3], 0x2000),
        ],
    )
}

#[test]
fn loads_exec_segments_with_permissions_and_bss() {
    let mut mem = AddressSpace::new();
    let image = load_bytes(&simple_exec(), &start(&[b"prog".to_vec()], &[]), &mut mem).unwrap();
    assert_eq!(image.entry_point, GuestAddr(0x401000));
    assert_eq!(image.load_base, GuestAddr(0));
    let mut code = [0u8; 16];
    mem.fetch(GuestAddr(0x401000), &mut code).unwrap();
    assert_eq!(code, [0xf4; 16]);
    assert!(mem.write(GuestAddr(0x401000), &[0]).is_err());
    let mut data = [9u8; 5];
    mem.read(GuestAddr(0x403010), &mut data).unwrap();
    assert_eq!(data, [1, 2, 3, 0, 0]);
    // Break = end of the last segment rounded up to a page.
    assert_eq!(image.initial_break, GuestAddr(0x406000));
    assert_eq!(mem.current_break(), GuestAddr(0x406000));
}

#[test]
fn a_segment_of_bss_alone_may_name_an_offset_past_the_end_of_the_file() {
    let mut elf = build_elf(
        elf::ET_EXEC,
        0x401000,
        &[
            load_seg(elf::PF_R | elf::PF_X, 0x401000, &[0xf4; 16], 16),
            load_seg(elf::PF_R | elf::PF_W, 0x410000, &[], 0x2000),
        ],
    );
    // The second program header's p_offset, as GNU ld 2.46 aligns it.
    let past = elf.len() as u64 + 0x10000;
    elf[64 + 56 + 8..64 + 56 + 16].copy_from_slice(&past.to_le_bytes());
    let mut mem = AddressSpace::new();
    load_bytes(&elf, &start(&[b"prog".to_vec()], &[]), &mut mem).unwrap();
    let mut bss = [9u8; 4];
    mem.read(GuestAddr(0x410000), &mut bss).unwrap();
    assert_eq!(bss, [0; 4]);
    assert!(
        !load_bytes(&elf, &start(&[], &[]), &mut AddressSpace::new())
            .unwrap()
            .fails
    );
    // One that does take a file byte from there loads too, as Linux maps it,
    // but its bss starts in a page past the end, which `padzero` cannot
    // clear in a writable segment: the exec then fails (SIGSEGV).
    elf[64 + 56 + 32..64 + 56 + 40].copy_from_slice(&1u64.to_le_bytes());
    let mut mem = AddressSpace::new();
    let image = load_bytes(&elf, &start(&[], &[]), &mut mem).unwrap();
    assert!(image.fails);
    assert!(mem.read(GuestAddr(0x410000), &mut bss).unwrap_err().bus);
}

#[test]
fn a_forked_child_maps_the_segment_pages_nothing_wrote_from_the_parent_s_cache() {
    use paludarium_mmu::pagemap;
    let mut mem = AddressSpace::new();
    load_bytes(&simple_exec(), &start(&[b"prog".to_vec()], &[]), &mut mem).unwrap();
    let text = GuestAddr(0x401000);
    let state = |mem: &AddressSpace| {
        mem.view().pagemap(text.0, 1).unwrap()[0] & (pagemap::PRESENT | pagemap::EXCLUSIVE)
    };
    let mut code = [0u8; 2];
    mem.fetch(text, &mut code).unwrap();
    assert_eq!(state(&mem) & pagemap::PRESENT, pagemap::PRESENT);
    // Linux copies no page table of a VMA without an `anon_vma`: the child
    // has no entry until it touches the page, which then maps the page the
    // parent has, the file's page-cache page, in both.
    let child = mem.fork().unwrap();
    assert_eq!(state(&child), 0);
    let mut again = [0u8; 2];
    child.fetch(text, &mut again).unwrap();
    assert_eq!(again, code);
    assert_eq!(state(&child), pagemap::PRESENT);
}

/// The simple program of three pages: text in the first, at 0x401000, and a
/// writable page of data with bss, at 0x403000, from offset 0x2000.
fn three_pages(data_flags: u32) -> Vec<u8> {
    build_elf(
        elf::ET_EXEC,
        0x401000,
        &[
            load_seg(elf::PF_R | elf::PF_X, 0x401000, &[0xf4; 0x1800], 0x1800),
            load_seg(data_flags, 0x404010, &[5; 16], 0x2000),
        ],
    )
}

#[test]
fn a_file_cut_short_maps_as_linux_maps_it() {
    let full = three_pages(elf::PF_R | elf::PF_W);
    let data_at = 0x4010;
    assert_eq!(full.len(), data_at + 16);
    let load = |bytes: &[u8]| {
        let mut mem = AddressSpace::new();
        let image = load_bytes(bytes, &start(&[], &[]), &mut mem).unwrap();
        (mem, image.fails)
    };
    // Cut within the data's page: what is left reads as it was, the rest
    // of the page as zero, and the bss is cleared.
    let (mem, fails) = load(&full[..data_at + 8]);
    assert!(!fails);
    let mut data = [9u8; 20];
    mem.read(GuestAddr(0x404010), &mut data).unwrap();
    assert_eq!(data[..8], [5; 8]);
    assert_eq!(data[8..], [0; 12]);
    // Cut before the data's page: its writable bss cannot be cleared.
    let (_, fails) = load(&full[..0x4000]);
    assert!(fails);
    // With the data read-only, that is no failure: the text's second page
    // is past the end too, and raises SIGBUS when touched, while its first
    // page still holds the code.
    let read_only = three_pages(elf::PF_R);
    let (mem, fails) = load(&read_only[..0x2000]);
    assert!(!fails);
    let mut code = [0u8; 4];
    mem.fetch(GuestAddr(0x401000), &mut code).unwrap();
    assert_eq!(code, [0xf4; 4]);
    let fault = mem.fetch(GuestAddr(0x402000), &mut code).unwrap_err();
    assert!(fault.bus && fault.fetch);
    assert!(mem.read(GuestAddr(0x404010), &mut code).unwrap_err().bus);
    // The program headers past the end are no program.
    assert!(matches!(
        load_bytes(&full[..64 + 56], &start(&[], &[]), &mut AddressSpace::new()),
        Err(LoadError::Malformed(_))
    ));
}

#[test]
fn madv_dontneed_reads_the_data_segment_again_and_zeroes_its_bss() {
    let mut mem = AddressSpace::new();
    load_bytes(&simple_exec(), &start(&[b"prog".to_vec()], &[]), &mut mem).unwrap();
    // The data page (file data at 0x403010) and two bss pages after it.
    mem.write(GuestAddr(0x403010), &[7, 7, 7, 7]).unwrap();
    mem.write(GuestAddr(0x404000), &[8]).unwrap();
    mem.discard_shared(GuestAddr(0x403000), 0x2000).unwrap();
    let mut data = [9u8; 4];
    mem.read(GuestAddr(0x403010), &mut data).unwrap();
    assert_eq!(data, [1, 2, 3, 0]);
    let mut bss = [9u8];
    mem.read(GuestAddr(0x404000), &mut bss).unwrap();
    assert_eq!(bss, [0]);
    // The bss is anonymous memory, as on Linux, so MADV_FREE takes it; the
    // pages that hold file data are a file mapping, which it refuses.
    assert_eq!(
        mem.check_private_anonymous(GuestAddr(0x404000), 0x1000),
        Ok(())
    );
    assert_eq!(
        mem.check_private_anonymous(GuestAddr(0x403000), 0x1000),
        Err(Errno::EINVAL)
    );
    // A read-only segment that mprotect made writable and that was written
    // reads the executable again too.
    mem.protect_shared(
        GuestAddr(0x401000),
        0x1000,
        Prot::READ_WRITE.union(Prot::EXEC),
    )
    .unwrap();
    mem.write(GuestAddr(0x401000), &[0x90, 0x90]).unwrap();
    mem.discard_shared(GuestAddr(0x401000), 0x1000).unwrap();
    let mut code = [0u8; 2];
    mem.fetch(GuestAddr(0x401000), &mut code).unwrap();
    assert_eq!(code, [0xf4; 2]);
}

#[test]
fn segments_map_the_executable_by_its_path_at_their_file_offsets() {
    let mut fs = MemFs::new();
    fs.add_file(GuestFile::new("/prog", simple_exec())).unwrap();
    let mut mem = AddressSpace::new();
    load(&fs, b"/./prog", &start(&[], &[]), &mut mem).unwrap();
    let file = |at: u64| mem.mapped_file(GuestAddr(at));
    let code = file(0x401000).unwrap();
    assert_eq!(code.name.as_deref(), Some(&b"/prog"[..]));
    assert_eq!(code.offset, 0x1000);
    // The data's page starts its page of the file, and the bss past it is
    // anonymous memory.
    assert_eq!(file(0x403000).unwrap().offset, 0x3000);
    assert_eq!(file(0x404000), None);
    // An image from memory has no path.
    let mut mem = AddressSpace::new();
    load_bytes(&simple_exec(), &start(&[], &[]), &mut mem).unwrap();
    assert_eq!(mem.mapped_file(GuestAddr(0x401000)).unwrap().name, None);
    // A `Named` keep names them as it is asked, each time.
    let deleted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = Arc::clone(&deleted);
    let keep: Keep = Arc::new(Named {
        name: Arc::new(move || {
            Some(if seen.load(std::sync::atomic::Ordering::SeqCst) {
                b"/real (deleted)".to_vec()
            } else {
                b"/real".to_vec()
            })
        }),
        keep: None,
    });
    let mut mem = AddressSpace::new();
    let named = StartInfo {
        program: Some(&keep),
        ..start(&[], &[])
    };
    load(&fs, b"/prog", &named, &mut mem).unwrap();
    let name = |mem: &AddressSpace| mem.view().vma_from(0x401000).unwrap().file.unwrap().name;
    assert_eq!(name(&mem).as_deref(), Some(&b"/real"[..]));
    deleted.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(name(&mem).as_deref(), Some(&b"/real (deleted)"[..]));
}

#[test]
fn segments_keep_only_the_part_of_the_executable_they_load() {
    let mut file = crate::testing::tiny_exec(&[0x90; 32], b"data");
    let loaded = file.len();
    // Sections that no segment loads, such as debug information, follow.
    file.extend(std::iter::repeat_n(0xdb, 3 * PAGE_SIZE as usize));
    let info = elf::parse(&file).unwrap();
    let (span, at) = loaded_span(&file, &info);
    // The span ends with the page that the last data ends in, as the file
    // pages of a mapping do: the pages after it are left out.
    assert!(!span.is_empty());
    assert_eq!(at + span.len(), loaded.next_multiple_of(PAGE_SIZE as usize));
    assert!(at + span.len() < file.len());
}

#[test]
fn static_pie_is_placed_at_fixed_base() {
    let bytes = build_elf(
        elf::ET_DYN,
        0x1000,
        &[load_seg(elf::PF_R | elf::PF_X, 0x1000, &[0x90; 8], 8)],
    );
    let mut mem = AddressSpace::new();
    let image = load_bytes(&bytes, &start(&[], &[]), &mut mem).unwrap();
    assert_eq!(image.load_base, GuestAddr(STATIC_PIE_BASE));
    assert_eq!(image.entry_point, GuestAddr(STATIC_PIE_BASE + 0x1000));
    assert!(
        mem.fetch(GuestAddr(STATIC_PIE_BASE + 0x1000), &mut [0u8; 8])
            .is_ok()
    );
}

fn aux_value(mem: &AddressSpace, mut at: u64, key: u64) -> Option<u64> {
    loop {
        let k = mem.read_u64(GuestAddr(at)).ok()?;
        let v = mem.read_u64(GuestAddr(at + 8)).ok()?;
        if k == key {
            return Some(v);
        }
        if k == auxv::AT_NULL {
            return None;
        }
        at += 16;
    }
}

fn read_c_string(mem: &AddressSpace, at: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    let mut p = at;
    loop {
        mem.read(GuestAddr(p), &mut b).unwrap();
        if b[0] == 0 {
            return out;
        }
        out.push(b[0]);
        p += 1;
    }
}

#[test]
fn initial_stack_has_linux_layout() {
    let argv = [b"prog".to_vec(), b"arg one".to_vec()];
    let envp = [b"A=1".to_vec()];
    let mut mem = AddressSpace::new();
    let image = load_bytes(&simple_exec(), &start(&argv, &envp), &mut mem).unwrap();
    let sp = image.initial_stack_pointer.0;
    assert_eq!(sp % 16, 0);
    assert_eq!(mem.read_u64(GuestAddr(sp)).unwrap(), 2);
    let arg1 = mem.read_u64(GuestAddr(sp + 16)).unwrap();
    assert_eq!(read_c_string(&mem, arg1), b"arg one");
    assert_eq!(mem.read_u64(GuestAddr(sp + 24)).unwrap(), 0);
    let env0 = mem.read_u64(GuestAddr(sp + 32)).unwrap();
    assert_eq!(read_c_string(&mem, env0), b"A=1");
    assert_eq!(mem.read_u64(GuestAddr(sp + 40)).unwrap(), 0);
    let aux = sp + 48;
    // The vDSO comes first (`ARCH_DLINFO`).
    assert_eq!(mem.read_u64(GuestAddr(aux)).unwrap(), auxv::AT_SYSINFO_EHDR);
    let vdso = mem.read_u64(GuestAddr(aux + 8)).unwrap();
    assert_eq!(vdso, image.vdso);
    let mut magic = [0; 4];
    mem.read(GuestAddr(vdso), &mut magic).unwrap();
    assert_eq!(&magic, b"\x7fELF");
    assert_eq!(aux_value(&mem, aux, auxv::AT_PAGESZ), Some(4096));
    assert_eq!(aux_value(&mem, aux, auxv::AT_ENTRY), Some(0x401000));
    assert_eq!(aux_value(&mem, aux, auxv::AT_PHNUM), Some(2));
    // The IDs and the secure flag are those the exec gives.
    for (key, value) in [
        (auxv::AT_UID, 1),
        (auxv::AT_EUID, 2),
        (auxv::AT_GID, 3),
        (auxv::AT_EGID, 4),
        (auxv::AT_SECURE, 1),
    ] {
        assert_eq!(aux_value(&mem, aux, key), Some(value));
    }
    let random = aux_value(&mem, aux, auxv::AT_RANDOM).unwrap();
    let mut r = [0u8; 16];
    mem.read(GuestAddr(random), &mut r).unwrap();
    assert_eq!(r, [7; 16]);
    let execfn = aux_value(&mem, aux, auxv::AT_EXECFN).unwrap();
    assert_eq!(read_c_string(&mem, execfn), b"/prog");
}

/// `[vvar]`, `[vvar_vclock]` and `[vdso]` are three VMAs, one after the
/// other, right below the interpreter's.
#[test]
fn the_vdso_and_its_data_lie_together_below_the_interpreter() {
    let fs = files(&[
        ("/prog", asks_for(elf::ET_EXEC, 0x401000, b"/ld\0")),
        ("/ld", linker()),
    ]);
    let mut mem = AddressSpace::new();
    let image = load_with(&fs, b"/prog", &start(&[], &[]), &mut mem, &mut |name| {
        Ok((name.to_vec().into(), None))
    })
    .unwrap();
    let vvar = image.vdso - 6 * PAGE_SIZE;
    let mut at = vvar;
    for (name, pages, prot) in [
        (b"[vvar]".as_slice(), 4, Prot::READ),
        (b"[vvar_vclock]", 2, Prot::READ),
        (b"[vdso]", 3, Prot::READ_EXEC),
    ] {
        let vma = mem.view().vma_from(at).unwrap();
        assert_eq!((vma.start, vma.end), (at, at + pages * PAGE_SIZE));
        assert_eq!((vma.prot, vma.shared, vma.identity), (prot, false, (0, 0)));
        assert_eq!(vma.file.unwrap().name.as_deref(), Some(name));
        at = vma.end;
    }
    // The interpreter's first segment is at 0x1000.
    assert_eq!(at, image.interpreter_base + 0x1000);
}

/// A touched page of `[vvar]` or `[vdso]` is shared by the whole machine,
/// as every process on Linux maps the same pages: `Shared_Clean`, with no
/// `Pss`, and not exclusive in `/proc/<pid>/pagemap` (bit 56).
#[test]
fn the_vdso_s_pages_are_shared_by_the_whole_machine() {
    let fs = files(&[
        ("/prog", asks_for(elf::ET_EXEC, 0x401000, b"/ld\0")),
        ("/ld", linker()),
    ]);
    let mut mem = AddressSpace::new();
    let image = load_with(&fs, b"/prog", &start(&[], &[]), &mut mem, &mut |name| {
        Ok((name.to_vec().into(), None))
    })
    .unwrap();
    let vvar = image.vdso - 6 * PAGE_SIZE;
    for at in [vvar, vvar + 2 * PAGE_SIZE, image.vdso] {
        mem.read(GuestAddr(at), &mut [0]).unwrap();
        let usage = mem.view().usage(at, at + PAGE_SIZE).unwrap();
        assert_eq!(
            (
                usage.resident,
                usage.shared_clean,
                usage.private_clean,
                usage.pss
            ),
            (1, 1, 0, 0),
            "{at:#x}"
        );
        let entry = mem.view().pagemap(at, 1).unwrap()[0];
        assert_eq!(entry >> 56 & 1, 0, "{at:#x}");
    }
}

/// `[vvar]` is of pages as Linux master's (`VM_MIXEDMAP`; `VM_IO |
/// VM_PFNMAP` in 7.0): each reads, `MADV_DONTNEED` drops them, and an
/// access from outside reaches one that is there, as a remote fault brings
/// none in (`vvar_fault`), but never writes one. `[vvar_vclock]` is of
/// none, as before.
#[test]
fn the_vdso_s_data_is_of_pages_that_only_the_process_brings_in() {
    use paludarium_mmu::vm;
    let fs = files(&[
        ("/prog", asks_for(elf::ET_EXEC, 0x401000, b"/ld\0")),
        ("/ld", linker()),
    ]);
    let mut mem = AddressSpace::new();
    let image = load_with(&fs, b"/prog", &start(&[], &[]), &mut mem, &mut |name| {
        Ok((name.to_vec().into(), None))
    })
    .unwrap();
    let view = mem.view();
    let (vvar, vclock) = (image.vdso - 6 * PAGE_SIZE, image.vdso - 2 * PAGE_SIZE);
    let special = vm::IO | vm::PFNMAP | vm::MIXEDMAP | vm::DONTEXPAND | vm::DONTDUMP;
    let flags = |at| view.vma_from(at).unwrap().flags & special;
    assert_eq!(
        flags(vvar),
        vm::MIXEDMAP | vm::DONTEXPAND | vm::DONTDUMP,
        "[vvar]"
    );
    assert_eq!(
        flags(vclock),
        vm::IO | vm::PFNMAP | vm::DONTEXPAND | vm::DONTDUMP,
        "[vvar_vclock]"
    );
    // Each page comes in alone, as a special mapping has no `map_pages`.
    for page in 0..4 {
        let at = vvar + page * PAGE_SIZE;
        let mut byte = [1];
        assert_eq!(view.read_forced(at, &mut byte), Some(0), "{page}");
        assert_eq!(view.read_pages(at, &mut byte), Some(0), "{page}");
        assert_eq!(view.fault_in_pages(at, 1, false), Some(0), "{page}");
        mem.read(GuestAddr(at), &mut byte).unwrap();
        assert_eq!(byte, [0]);
        assert_eq!(view.read_forced(at, &mut byte), Some(1), "{page}");
        assert_eq!(view.read_pages(at, &mut byte), Some(1), "{page}");
        assert_eq!(view.fault_in_pages(at, 1, false), Some(1), "{page}");
        assert_eq!(view.write_forced(at, &byte), Some(0), "{page}");
        assert_eq!(view.write_pages(at, &byte), Some(0), "{page}");
    }
    assert_eq!(mem.first_undiscardable(GuestAddr(vvar), vclock, true), None);
    mem.discard_shared(GuestAddr(vvar), 4 * PAGE_SIZE).unwrap();
    assert_eq!(view.read_forced(vvar, &mut [0]), Some(0));
    for page in 0..2 {
        let at = vclock + page * PAGE_SIZE;
        assert!(mem.read(GuestAddr(at), &mut [0]).unwrap_err().bus);
        assert_eq!(view.read_forced(at, &mut [0]), Some(0));
    }
    // The image's pages come in from outside too.
    let resident = mem.resident_pages().1;
    assert_eq!(view.read_forced(image.vdso, &mut [0]), Some(1));
    assert_eq!(mem.resident_pages().1, resident + 1);
}

#[test]
fn rejects_invalid_headers() {
    let mut mem = AddressSpace::new();
    let s = start(&[], &[]);
    assert!(matches!(
        load_bytes(b"not an elf", &s, &mut mem),
        Err(LoadError::Malformed(_))
    ));
    let mut wrong_class = simple_exec();
    wrong_class[4] = 1;
    assert!(matches!(
        load_bytes(&wrong_class, &s, &mut mem),
        Err(LoadError::Malformed(_))
    ));
    let mut wrong_machine = simple_exec();
    wrong_machine[18] = 3;
    assert!(matches!(
        load_bytes(&wrong_machine, &s, &mut mem),
        Err(LoadError::Malformed(_))
    ));
    let mut relocatable = simple_exec();
    relocatable[16] = 1;
    assert!(matches!(
        load_bytes(&relocatable, &s, &mut mem),
        Err(LoadError::Malformed(_))
    ));
}

/// A program of `kind` that asks for the interpreter `path`, bytes and all.
fn asks_for(kind: u16, entry: u64, path: &[u8]) -> Vec<u8> {
    build_elf(
        kind,
        entry,
        &[
            Seg {
                kind: elf::PT_INTERP,
                flags: 4,
                vaddr: 0x400000,
                data: path.to_vec(),
                memsz: path.len() as u64,
            },
            load_seg(elf::PF_R | elf::PF_X, 0x401000, &[0xf4; 16], 16),
        ],
    )
}
fn linker() -> Vec<u8> {
    build_elf(
        elf::ET_DYN,
        0x1000,
        &[load_seg(elf::PF_R | elf::PF_X, 0x1000, &[0x90; 16], 16)],
    )
}
fn files(entries: &[(&str, Vec<u8>)]) -> MemFs {
    let mut fs = MemFs::new();
    for (name, bytes) in entries {
        fs.add_file(GuestFile::new(*name, bytes.clone())).unwrap();
    }
    fs
}
#[test]
fn a_program_starts_in_its_interpreter_and_the_auxiliary_vector_says_so() {
    let fs = files(&[
        ("/prog", asks_for(elf::ET_EXEC, 0x401000, b"/ld\0")),
        ("/ld", linker()),
    ]);
    let mut mem = AddressSpace::new();
    let image = load(&fs, b"/prog", &start(&[], &[]), &mut mem).unwrap();
    let at = image.interpreter_base;
    assert_ne!(at, 0);
    assert!(at.is_multiple_of(PAGE_SIZE));
    assert!(at < paludarium_mmu::DEFAULT_MMAP_TOP);
    assert_eq!(image.entry_point, GuestAddr(at + 0x1000));
    assert_eq!(image.program_entry, GuestAddr(0x401000));
    // Its bytes are there, and the program's too.
    let mut byte = [0];
    mem.read(GuestAddr(at + 0x1000), &mut byte).unwrap();
    assert_eq!(byte, [0x90]);
    mem.read(GuestAddr(0x401000), &mut byte).unwrap();
    assert_eq!(byte, [0xf4]);
    // The break follows the program.
    assert_eq!(image.initial_break, GuestAddr(0x402000));
    // After argc and the two empty lists.
    let aux = image.initial_stack_pointer.0 + 24;
    assert_eq!(aux_value(&mem, aux, auxv::AT_BASE), Some(at));
    assert_eq!(aux_value(&mem, aux, auxv::AT_ENTRY), Some(0x401000));
}
#[test]
fn what_an_interpreter_check_keeps_lasts_as_long_as_the_interpreter_is_mapped() {
    let fs = files(&[
        ("/prog", asks_for(elf::ET_EXEC, 0x401000, b"/ld\0")),
        ("/ld", linker()),
    ]);
    let keep: Keep = Arc::new(());
    let kept = || Arc::strong_count(&keep) - 1;
    let mut mem = AddressSpace::new();
    let image = load_with(&fs, b"/prog", &start(&[], &[]), &mut mem, &mut |name| {
        Ok((name.to_vec().into(), Some(Arc::clone(&keep))))
    })
    .unwrap();
    assert_ne!(kept(), 0);
    // A fork's copy of the mappings keeps it too; the program's own
    // segments never did.
    let forked = mem.fork();
    mem.unmap(GuestAddr(0x401000), PAGE_SIZE).unwrap();
    let interpreter = GuestAddr(image.interpreter_base + 0x1000);
    mem.unmap(interpreter, PAGE_SIZE).unwrap();
    assert_ne!(kept(), 0);
    drop(forked);
    assert_eq!(kept(), 0);
}
#[test]
fn a_program_with_no_interpreter_has_no_base_and_starts_at_its_entry() {
    let fs = files(&[("/prog", simple_exec())]);
    let mut mem = AddressSpace::new();
    let image = load(&fs, b"/prog", &start(&[], &[]), &mut mem).unwrap();
    assert_eq!(image.interpreter_base, 0);
    assert_eq!(image.entry_point, image.program_entry);
}
#[test]
fn an_interpreter_path_and_file_are_checked_as_linux_does() {
    let try_load = |program: Vec<u8>, ld: &[u8]| {
        let fs = files(&[("/prog", program), ("/ld", ld.to_vec())]);
        load(&fs, b"/prog", &start(&[], &[]), &mut AddressSpace::new()).err()
    };
    let exec = |path: &[u8]| asks_for(elf::ET_EXEC, 0x401000, path);
    let linker = linker();
    let refused = |error| Some(LoadError::Interpreter(error));
    // The path: at least 2 bytes, ending in a zero; an inner zero ends it.
    assert!(matches!(
        try_load(exec(b"\0"), &linker),
        Some(LoadError::Malformed(_))
    ));
    assert!(matches!(
        try_load(exec(b"/ld"), &linker),
        Some(LoadError::Malformed(_))
    ));
    assert_eq!(try_load(exec(b"/ld\0xx\0"), &linker), None);
    assert_eq!(try_load(exec(b"/none\0"), &linker), refused(Errno::ENOENT));
    // The file: too short to read, or no x86-64 program.
    assert_eq!(try_load(exec(b"/ld\0"), b"short"), refused(Errno(5)));
    assert_eq!(try_load(exec(b"/ld\0"), &[b'#'; 200]), refused(Errno(80)));
    // A check that refuses comes before the file is read.
    let fs = files(&[("/prog", exec(b"/ld\0")), ("/ld", linker.clone())]);
    let mut mem = AddressSpace::new();
    assert_eq!(
        load_with(&fs, b"/prog", &start(&[], &[]), &mut mem, &mut |name| {
            assert_eq!(name, b"/ld");
            Err(Errno::EACCES)
        }),
        Err(LoadError::Interpreter(Errno::EACCES))
    );
    assert_eq!(mem.mappings().count(), 0, "nothing was mapped");
}
#[test]
fn a_position_dependent_interpreter_stays_where_it_says() {
    let ld = build_elf(
        elf::ET_EXEC,
        0x70_0000,
        &[load_seg(elf::PF_R | elf::PF_X, 0x70_0000, &[0x90; 16], 16)],
    );
    let fs = files(&[
        ("/prog", asks_for(elf::ET_EXEC, 0x401000, b"/ld\0")),
        ("/ld", ld),
    ]);
    let mut mem = AddressSpace::new();
    let image = load(&fs, b"/prog", &start(&[], &[]), &mut mem).unwrap();
    assert_eq!(image.entry_point, GuestAddr(0x70_0000));
}
#[test]
fn rejects_interpreter_and_bad_segments() {
    let mut mem = AddressSpace::new();
    let s = start(&[], &[]);
    let interp = build_elf(
        elf::ET_EXEC,
        0x401000,
        &[
            Seg {
                kind: elf::PT_INTERP,
                flags: 4,
                vaddr: 0x400000,
                data: b"/lib/ld\0".to_vec(),
                memsz: 8,
            },
            load_seg(elf::PF_R, 0x401000, &[0], 1),
        ],
    );
    // Bytes in memory have no file system to find an interpreter in.
    assert_eq!(
        load_bytes(&interp, &s, &mut mem),
        Err(LoadError::Interpreter(Errno::ENOENT))
    );
    let bad_size = build_elf(
        elf::ET_EXEC,
        0,
        &[load_seg(elf::PF_R, 0x401000, &[0; 8], 4)],
    );
    assert!(matches!(
        load_bytes(&bad_size, &s, &mut mem),
        Err(LoadError::Malformed(_))
    ));
    // A segment below mmap_min_addr is not mapped and the image fails, as
    // past exec's point of no return; with CAP_SYS_RAWIO, or a lower
    // mmap_min_addr, it is mapped.
    let low = build_elf(
        elf::ET_EXEC,
        0,
        &[
            load_seg(elf::PF_R, 0x1000, &[0; 8], 8),
            load_seg(elf::PF_R, 0x401000, &[0; 8], 8),
        ],
    );
    let mut refused = AddressSpace::new();
    assert!(load_bytes(&low, &s, &mut refused).unwrap().fails);
    // Neither it nor the segments after it are mapped.
    assert!(refused.vma_at(GuestAddr(0x1000)).is_none());
    assert!(refused.vma_at(GuestAddr(0x401000)).is_none());
    let rawio = StartInfo {
        map_low: true,
        ..start(&[], &[])
    };
    let mut mapped = AddressSpace::new();
    assert!(!load_bytes(&low, &rawio, &mut mapped).unwrap().fails);
    assert!(mapped.vma_at(GuestAddr(0x1000)).is_some());
    let mut lowered = AddressSpace::new()
        .with_min_addr(std::sync::Arc::new(std::sync::atomic::AtomicU64::new(4096)));
    assert!(!load_bytes(&low, &s, &mut lowered).unwrap().fails);
    let overlapping = build_elf(
        elf::ET_EXEC,
        0,
        &[
            load_seg(elf::PF_R, 0x401000, &[0; 8], 8),
            load_seg(elf::PF_R, 0x401800, &[0; 8], 8),
        ],
    );
    assert_eq!(
        load_bytes(&overlapping, &s, &mut AddressSpace::new()),
        Err(LoadError::Malformed("overlapping segments"))
    );
}

#[test]
fn rejects_images_larger_than_four_gib() {
    // R-01: a crafted ELF must not make the host allocate unbounded memory.
    let huge = build_elf(
        elf::ET_EXEC,
        0,
        &[
            load_seg(elf::PF_R, 0x401000, &[0], 3 << 30),
            load_seg(elf::PF_R, 0x10_0000_0000, &[0], 2 << 30),
        ],
    );
    assert_eq!(
        load_bytes(&huge, &start(&[], &[]), &mut AddressSpace::new()),
        Err(LoadError::TooLarge)
    );
}

#[test]
fn truncated_files_never_panic() {
    let bytes = simple_exec();
    for len in 0..bytes.len() {
        let _ = load_bytes(&bytes[..len], &start(&[], &[]), &mut AddressSpace::new());
    }
}

/// `bprm_stack_limits`: a quarter of `RLIMIT_STACK` within 6 MiB and no
/// less than 128 KiB, less the pointers, one argument counted at least.
#[test]
fn the_argument_limit_follows_the_stack_limit() {
    assert_eq!(argument_limit(8 << 20, 2, 3), Some((2 << 20) - 40));
    assert_eq!(argument_limit(u64::MAX, 1, 0), Some((6 << 20) - 8));
    assert_eq!(argument_limit(0, 0, 0), Some((128 << 10) - 8));
    assert_eq!(argument_limit(0, 0, (128 << 10) / 8 - 2), Some(8));
    assert_eq!(argument_limit(0, 0, (128 << 10) / 8 - 1), None);
    assert_eq!(argument_limit(0, u64::MAX, 1), None);
}

#[test]
fn loads_from_the_file_system_and_limits_arguments() {
    let mut fs = MemFs::new();
    fs.add_file(GuestFile::new("/prog", simple_exec())).unwrap();
    let s = start(&[], &[]);
    assert!(load(&fs, b"/prog", &s, &mut AddressSpace::new()).is_ok());
    assert_eq!(
        load(&fs, b"/missing", &s, &mut AddressSpace::new()),
        Err(LoadError::NotFound)
    );
    let big = vec![vec![b'x'; usize::try_from(MAX_ARG_BYTES).unwrap()]];
    assert_eq!(
        load(&fs, b"/prog", &start(&big, &[]), &mut AddressSpace::new()),
        Err(LoadError::TooLarge)
    );
    let err: Error = LoadError::Interpreter(Errno::ENOENT).into();
    assert_eq!(err.kind, ErrorKind::InvalidProgram);
}

/// The `load_elf` fuzz input that found an overflow in `file_pages`: a
/// writable segment whose file offset sits in its page differently from its
/// address, and starts before that much of the file.
#[test]
fn a_misplaced_writable_segment_loads_or_fails_without_overflow() {
    let data: &[u8] = &[
        6, 122, 129, 192, 37, 171, 64, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130,
        130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130,
        130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130,
        130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 130, 145, 145, 64, 6, 122,
        91, 153, 129, 0, 0,
    ];
    let mut file = crate::testing::tiny_exec(&[0x90; 32], b"data");
    for patch in data[1..].as_chunks::<3>().0 {
        let at = usize::from(u16::from_le_bytes([patch[0], patch[1]])) % file.len();
        file[at] = patch[2];
    }
    let mut mem = AddressSpace::new();
    let _ = load_bytes(&file, &start(&[b"prog".to_vec()], &[]), &mut mem);
}

#[test]
fn the_code_and_data_ranges_are_load_elf_binarys() {
    let header = |flags, vaddr, filesz| elf::ProgramHeader {
        kind: elf::PT_LOAD,
        flags,
        offset: 0,
        vaddr,
        filesz,
        memsz: filesz + 0x100,
        align: 0x1000,
    };
    let info = elf::ElfInfo {
        kind: 2,
        entry: 0,
        phoff: 0,
        phnum: 3,
        headers: vec![
            header(elf::PF_R, 0x40_0000, 0x200),
            header(elf::PF_R | elf::PF_X, 0x40_1000, 0x300),
            header(elf::PF_R | elf::PF_W, 0x40_3000, 0x40),
        ],
    };
    // Code: the executable segments; data: the highest start and end of
    // any, in the file (`p_filesz`), moved by the base.
    assert_eq!(code_range(&info, 0x1000), (0x40_2000, 0x40_2300));
    assert_eq!(data_range(&info, 0x1000), (0x40_4000, 0x40_4040));
    let none = elf::ElfInfo {
        headers: Vec::new(),
        ..info
    };
    assert_eq!(data_range(&none, 7), (7, 7));
}

/// The stack's mapping is the pages that hold the strings and 128 KiB more,
/// within `RLIMIT_STACK`, as Linux's `setup_arg_pages` expands it; it holds
/// all that is pushed below the strings.
#[test]
fn the_stack_mapping_takes_the_strings_and_128_kib() {
    let stack = |start: &StartInfo<'_>| {
        let mut mem = AddressSpace::new();
        let image = load_bytes(&simple_exec(), start, &mut mem).unwrap();
        let (vma, len) = mem.vma_at(GuestAddr(STACK_TOP - 1)).unwrap();
        assert_eq!(vma.0 + len, STACK_TOP);
        assert!(image.initial_stack_pointer.0 >= vma.0);
        len / PAGE_SIZE
    };
    let argv = [b"prog".to_vec()];
    assert_eq!(stack(&start(&argv, &[])), 1 + 32);
    // Strings over two pages from a word under the top take three.
    let env = [vec![b'e'; 8200]];
    assert_eq!(stack(&start(&argv, &env)), 3 + 32);
    // A smaller limit takes from the 128 KiB, but never the strings' pages.
    let low = StartInfo {
        stack_limit: 16 * PAGE_SIZE + 100,
        ..start(&argv, &env)
    };
    assert_eq!(stack(&low), 16);
    let lowest = StartInfo {
        stack_limit: PAGE_SIZE,
        ..start(&argv, &env)
    };
    assert_eq!(stack(&lowest), 3);
}

/// The robust futex unlock functions of Linux master's vDSO (since
/// a2274cc009; 7.0 has none): their code swaps the word, then, at the
/// critical section's start, jumps past the clearing of the pending
/// operation unless the swap worked; the section ends at the `ret`.
#[test]
fn the_vdso_has_the_robust_unlock_functions_of_linux_master() {
    let image = vdso::image();
    let has = |name: &[u8]| image.windows(name.len()).any(|w| w == name);
    assert!(has(b"\0__vdso_futex_robust_list64_try_unlock\0"));
    assert!(has(b"\0__vdso_futex_robust_list32_try_unlock\0"));
    // No name without the prefix, as Linux's linker script gives none.
    assert!(!has(b"\0futex_robust_list64_try_unlock\0"));
    let swap = [0x89, 0xf0, 0x31, 0xc9, 0xf0, 0x0f, 0xb1, 0x0f];
    let code =
        |from: u64, to: u64| &image[usize::try_from(from).unwrap()..usize::try_from(to).unwrap()];
    for (start, end, list32) in vdso::ROBUST_UNLOCK_SECTIONS {
        assert_eq!(code(start - 8, start), swap);
        let clear: &[u8] = if list32 {
            &[0x75, 0x02, 0x89, 0x0a, 0xc3]
        } else {
            &[0x75, 0x03, 0x48, 0x89, 0x0a, 0xc3]
        };
        assert_eq!(code(start, end + 1), clear);
    }
}

/// Where the vDSO is, as Linux's `mm->context.vdso`: set as it is mapped,
/// kept by a fork, moved by a whole `mremap` of it, and left as it was by
/// one that would split it (`EINVAL`) or grow it (`EFAULT`) and by an
/// `munmap`.
#[test]
fn the_space_keeps_where_its_vdso_is() {
    use paludarium_mmu::Remap;
    let fs = files(&[
        ("/prog", asks_for(elf::ET_EXEC, 0x401000, b"/ld\0")),
        ("/ld", linker()),
    ]);
    let mut mem = AddressSpace::new();
    let image = load_with(&fs, b"/prog", &start(&[], &[]), &mut mem, &mut |name| {
        Ok((name.to_vec().into(), None))
    })
    .unwrap();
    assert_eq!(mem.vdso(), Some(image.vdso));
    assert_eq!(mem.fork().unwrap().vdso(), Some(image.vdso));
    let to = 0x6000_0000;
    let remap = |mem: &AddressSpace, old: u64, new: u64| {
        mem.remap_shared(
            GuestAddr(image.vdso),
            old * PAGE_SIZE,
            new * PAGE_SIZE,
            Remap {
                may_move: true,
                fixed: true,
                new_addr: GuestAddr(to),
                ..Remap::default()
            },
        )
    };
    assert_eq!(remap(&mem, 1, 1), Err(Errno::EINVAL));
    assert_eq!(remap(&mem, 3, 4), Err(Errno::EFAULT));
    assert_eq!(mem.vdso(), Some(image.vdso));
    assert_eq!(remap(&mem, 3, 3), Ok(GuestAddr(to)));
    assert_eq!(mem.vdso(), Some(to));
    mem.unmap(GuestAddr(to), 3 * PAGE_SIZE).unwrap();
    assert_eq!(mem.vdso(), Some(to));
}
/// A segment of a program read from a file is the file's for a shared
/// futex, the same in every process that runs it; one read from no file
/// is the process's own.
#[test]
fn a_segment_is_the_files_for_a_futex_only_when_read_from_one() {
    let fs = files(&[("/prog", simple_exec())]);
    let loaded = || {
        let mut mem = AddressSpace::new();
        load_with(&fs, b"/prog", &start(&[], &[]), &mut mem, &mut |name| {
            Ok((name.to_vec().into(), None))
        })
        .unwrap();
        mem
    };
    let (one, other) = (loaded(), loaded());
    let key = one.file_key(GuestAddr(0x401008));
    assert!(key.is_some_and(|((_, inode), _)| inode != 0));
    assert_eq!(other.file_key(GuestAddr(0x401008)), key);
    let mut bare = AddressSpace::new();
    load_bytes(&simple_exec(), &start(&[b"prog".to_vec()], &[]), &mut bare).unwrap();
    assert_eq!(bare.file_key(GuestAddr(0x401008)), None);
}
