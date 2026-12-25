//! How a [`DecodeCache`] keeps blocks and grows.
use super::*;

/// Three addresses in the same slot at every size up to [`MAX_ENTRIES`]: one
/// more than that slot and the one beside it hold.
const FIRST: u64 = 0;
const SECOND: u64 = 1 << 40;
const THIRD: u64 = 1 << 41;
/// The `i`th address of the three in turn, so that each finds the other two.
fn turn(i: u64) -> u64 {
    [FIRST, SECOND, THIRD][(i % 3) as usize]
}

fn nop(rip: u64) -> Instruction {
    paludarium_decoder::decode(&[0x90], GuestAddr(rip)).unwrap()
}

/// Appends the block of a lone `nop` at `rip`.
fn lone(code: &mut Code, rip: u64) -> Result<(), ExitReason> {
    code.push(nop(rip));
    Ok(())
}

/// Decodes that each find the other two addresses in their slots, until
/// they make up a window. The first two after the room for instructions is
/// emptied find an empty slot instead.
fn collide(cache: &mut DecodeCache) {
    let start = cache.growth.window_start;
    let mut i = 0;
    while cache.growth.window_start == start {
        let rip = turn(i);
        cache.put(rip, 1, nop(rip));
        i += 1;
    }
}

#[test]
fn the_addresses_share_a_slot_at_every_size() {
    let mut mask = INITIAL_ENTRIES as u64 - 1;
    while mask < MAX_ENTRIES as u64 {
        for other in [SECOND, THIRD] {
            assert_eq!(
                DecodeCache::slot_in(mask, FIRST),
                DecodeCache::slot_in(mask, other)
            );
        }
        mask = mask * 2 + 1;
    }
}

#[test]
fn frequent_collisions_double_the_cache_and_keep_its_entries() {
    if MAX_ENTRIES == INITIAL_ENTRIES {
        return;
    }
    let mut cache = DecodeCache::new();
    cache.lookup();
    collide(&mut cache);
    let other = 4096;
    cache.put(other, 1, nop(other));
    assert_eq!(cache.slots.len(), INITIAL_ENTRIES);
    cache.lookup();
    assert_eq!(cache.slots.len(), INITIAL_ENTRIES * 2);
    assert_eq!(cache.mask, INITIAL_ENTRIES as u64 * 2 - 1);
    let found = |rip| cache.get_with_hint(rip, 1).map(|(_, i, _)| i);
    assert_eq!(found(other), Some(nop(other)));
    let of_three = [FIRST, SECOND, THIRD].map(|rip| found(rip) == Some(nop(rip)));
    assert_eq!(of_three.iter().filter(|&&kept| kept).count(), 2);
}

#[test]
fn two_blocks_of_one_slot_both_stay() {
    let mut cache = DecodeCache::new();
    let decodes = std::cell::Cell::new(0);
    let mut look = |rip, generation| {
        let block = cache.block(rip, generation, |code| {
            decodes.set(decodes.get() + 1);
            lone(code, rip)
        });
        let instructions = cache.code.instructions[block.unwrap()].to_vec();
        assert_eq!(instructions, vec![nop(rip)]);
        // Where the JIT and the growing of blocks look for it.
        let slot = cache.slots[cache.slot(rip)];
        assert!(slot.holds(rip, generation));
        decodes.get()
    };
    for _ in 0..3 {
        assert!(look(FIRST, 1) <= 2);
        assert_eq!(look(SECOND, 1), 2);
    }
    // The one used longer ago makes room for a third.
    assert_eq!(look(THIRD, 1), 3);
    assert_eq!(look(SECOND, 1), 3);
    assert_eq!(look(FIRST, 1), 4);
    // A block of another generation is never found, in either slot.
    assert_eq!(look(SECOND, 2), 5);
    assert_eq!(look(FIRST, 2), 6);
    assert_eq!(look(SECOND, 2), 6);
}

/// The cost profile counts a block found in the slot beside its own as a
/// hit, not as a collision.
#[cfg(feature = "cost-profile")]
#[test]
fn the_cost_profile_counts_a_block_beside_its_slot_as_a_hit() {
    use jit_cost::Counter;
    let mut cache = DecodeCache::new();
    cache.block(FIRST, 1, |code| lone(code, FIRST)).unwrap();
    cache.block(SECOND, 1, |code| lone(code, SECOND)).unwrap();
    assert!(matches!(cache.slot_counter(SECOND, 1), Counter::DecodedHit));
    assert!(matches!(cache.slot_counter(FIRST, 1), Counter::DecodedHit));
    assert!(matches!(
        cache.slot_counter(THIRD, 1),
        Counter::DecodeSlotRipCollision
    ));
    assert!(matches!(
        cache.slot_counter(FIRST, 2),
        Counter::DecodeSlotEpochStale
    ));
}

#[test]
fn a_block_keeps_its_compiled_code_when_it_changes_slots() {
    let mut cache = DecodeCache::new();
    let code: std::sync::Arc<dyn compile::CompiledBlock> = std::sync::Arc::new(Stub);
    cache.compiled = vec![code];
    cache.put(FIRST, 1, nop(FIRST));
    let slot = cache.slot(FIRST);
    cache.slots[slot].compiled = 1;
    cache.put(SECOND, 1, nop(SECOND));
    assert_eq!(cache.slots[slot].compiled, 0);
    assert!(cache.block(FIRST, 1, |code| lone(code, FIRST)).is_ok());
    assert_eq!(cache.slots[slot].compiled, 1);
    assert_eq!(cache.slots[slot ^ 1].compiled, 0);
}

/// Whether nothing of what `cache` held is left.
fn is_empty(cache: &DecodeCache) -> bool {
    cache.is_empty()
        && cache.growth.lookups == 0
        && cache.growth.collisions == 0
        && !cache.growth.pending
}

#[test]
fn a_cache_started_again_is_empty_in_the_same_room() {
    let mut cache = DecodeCache::new();
    let room = |cache: &DecodeCache| {
        let code = &cache.code;
        let instructions = code.instructions.as_ptr();
        (cache.slots.as_ptr(), code.decoded.as_ptr(), instructions)
    };
    let at = room(&cache);
    // Blocks in a slot and beside it, of two generations and of a full room.
    for generation in 1..3 {
        for rip in [FIRST, SECOND, THIRD] {
            cache
                .block(rip, generation, |code| lone(code, rip))
                .unwrap();
        }
        for i in 0..INITIAL_ENTRIES as u64 * 3 / 4 {
            let rip = 0x40_0000 + i * 37;
            cache
                .block(rip, generation, |code| lone(code, rip))
                .unwrap();
        }
    }
    let slot = cache.slot(FIRST);
    cache.put(FIRST, 2, nop(FIRST));
    cache.compiled = vec![std::sync::Arc::new(Stub)];
    cache.slots[slot].compiled = 1;
    cache.compiled_at.insert(FIRST);
    assert_eq!(cache.slots.len(), INITIAL_ENTRIES);
    cache.restart();
    assert!(is_empty(&cache));
    assert_eq!(room(&cache), at);
    // The same address and generation, as another space's may be.
    let block = cache.block(FIRST, 2, |code| lone(code, FIRST)).unwrap();
    assert_eq!(block, 0..1);
    assert_eq!(cache.slots[slot].compiled, 0);
    assert!(!cache.slots[slot].hot);
}

#[test]
fn a_cache_that_grew_starts_again_as_small_as_a_new_one() {
    if MAX_ENTRIES == INITIAL_ENTRIES {
        return;
    }
    let mut cache = DecodeCache::new();
    cache.lookup();
    collide(&mut cache);
    cache.lookup();
    assert_eq!(cache.slots.len(), INITIAL_ENTRIES * 2);
    cache.restart();
    assert!(is_empty(&cache));
    assert_eq!(cache.slots.len(), INITIAL_ENTRIES);
    assert_eq!(cache.mask, INITIAL_ENTRIES as u64 - 1);
    assert_eq!(cache.code.instructions.capacity(), INITIAL_ENTRIES);
}

#[test]
fn growing_keeps_both_blocks_of_every_slot() {
    if MAX_ENTRIES == INITIAL_ENTRIES {
        return;
    }
    let mut cache = DecodeCache::new();
    // Blocks of the same and of neighbouring slots, which part or stay
    // together when the cache doubles.
    let size = INITIAL_ENTRIES as u64;
    let rips: Vec<u64> = (0..100)
        .step_by(2)
        .flat_map(|rip| {
            [
                rip,
                if rip % 4 == 0 {
                    rip + size
                } else {
                    rip + SECOND
                },
            ]
        })
        .collect();
    for &rip in &rips {
        cache.put(rip, 1, nop(rip));
    }
    cache.grow();
    for &rip in &rips {
        let found = cache.get_with_hint(rip, 1).map(|(_, i, _)| i);
        assert_eq!(found, Some(nop(rip)), "{rip:#x}");
    }
}

#[test]
fn rare_collisions_leave_the_cache_as_it_is() {
    let mut cache = DecodeCache::new();
    for i in 0..=Growth::window(INITIAL_ENTRIES) + 2 {
        for _ in 0..GROWTH_RATIO {
            cache.lookup();
        }
        let rip = turn(i);
        cache.put(rip, 1, nop(rip));
    }
    cache.lookup();
    assert_eq!(cache.slots.len(), INITIAL_ENTRIES);
}

#[test]
fn decodes_after_a_code_change_do_not_count() {
    let mut cache = DecodeCache::new();
    cache.lookup();
    for generation in 0..=Growth::window(INITIAL_ENTRIES) {
        cache.put(FIRST, generation, nop(FIRST));
    }
    cache.lookup();
    assert_eq!(cache.slots.len(), INITIAL_ENTRIES);
}

#[test]
fn other_addresses_left_from_before_a_code_change_do_not_count() {
    let mut cache = DecodeCache::new();
    cache.lookup();
    // Each decode finds the other address in its slot, decoded under the
    // generation before.
    for generation in 0..=Growth::window(INITIAL_ENTRIES) {
        let rip = if generation % 2 == 0 { FIRST } else { SECOND };
        cache.put(rip, generation, nop(rip));
    }
    cache.lookup();
    assert_eq!(cache.slots.len(), INITIAL_ENTRIES);
    let mut cache = DecodeCache::new();
    for generation in 0..=Growth::window(INITIAL_ENTRIES) + 1 {
        let rip = if generation % 2 == 0 { FIRST } else { SECOND };
        assert!(cache.block(rip, generation, |code| lone(code, rip)).is_ok());
    }
    assert_eq!(cache.slots.len(), INITIAL_ENTRIES);
}

#[test]
fn the_cache_grows_no_further_than_its_limit() {
    let mut cache = DecodeCache::new();
    while cache.slots.len() < MAX_ENTRIES {
        cache.lookup();
        collide(&mut cache);
        cache.lookup();
    }
    assert_eq!(cache.slots.len(), MAX_ENTRIES);
    collide(&mut cache);
    cache.lookup();
    assert_eq!(cache.slots.len(), MAX_ENTRIES);
}

#[test]
fn the_interpreter_grows_the_cache_it_misses() {
    if MAX_ENTRIES == INITIAL_ENTRIES {
        return;
    }
    let mut cache = DecodeCache::new();
    let decodes = std::cell::Cell::new(0);
    // Each lookup but the first two takes the place of one of the other two
    // addresses, until they make up a window, and one more grows the cache.
    let mut lookups = 0;
    while cache.slots.len() == INITIAL_ENTRIES {
        let rip = turn(lookups);
        lookups += 1;
        let block = cache.block(rip, 1, |code| {
            decodes.set(decodes.get() + 1);
            lone(code, rip)
        });
        let block = block.map(|b| cache.code.instructions[b].to_vec());
        assert_eq!(block, Ok(vec![nop(rip)]));
    }
    assert!(lookups > Growth::window(INITIAL_ENTRIES));
    // A quarter of the slots: before, it took 65536 at every size.
    assert!(lookups < 2 * Growth::window(INITIAL_ENTRIES) + 2);
    assert_eq!(decodes.get(), lookups);
    assert_eq!(cache.slots.len(), INITIAL_ENTRIES * 2);
}

#[test]
fn what_every_run_reads_fits_in_a_cache_line() {
    assert!(size_of::<Decoded>() <= 64, "{}", size_of::<Decoded>());
}

#[test]
fn a_full_cache_drops_the_code_of_earlier_generations() {
    let mut cache = DecodeCache::new();
    // A thousand blocks, decoded again and again: the room fills with
    // their earlier copies.
    let mut rip = 0;
    while cache.code.len() + MAX_BLOCK <= cache.slots.len() {
        cache.put(rip % 1000, 1, nop(rip % 1000));
        rip += 1;
    }
    cache.put(0, 2, nop(0));
    assert_eq!(cache.code.len(), 1);
    assert_eq!(cache.slots.len(), INITIAL_ENTRIES);
    assert!(cache.get_with_hint(1, 1).is_none());
    assert!(cache.get_with_hint(0, 2).is_some());
}

#[test]
fn a_cache_full_of_current_code_doubles_and_keeps_it() {
    let mut cache = DecodeCache::new();
    // These addresses take a slot each, so every block stays.
    for rip in 0..INITIAL_ENTRIES as u64 {
        cache.put(rip, 1, nop(rip));
    }
    let kept = (0..INITIAL_ENTRIES as u64)
        .filter(|&rip| cache.get_with_hint(rip, 1).is_some())
        .count();
    if MAX_ENTRIES == INITIAL_ENTRIES {
        // No room to grow: everything was dropped once, then refilled.
        assert!(kept < INITIAL_ENTRIES);
    } else {
        assert_eq!(kept, INITIAL_ENTRIES);
        assert_eq!(cache.slots.len(), INITIAL_ENTRIES * 2);
    }
    assert!(cache.code.len() <= cache.slots.len());
}

/// Compiled code that runs nothing.
struct Stub;

impl compile::CompiledBlock for Stub {
    fn run(&self, _: &mut CpuState, _: &AddressSpace, _: u64) -> usize {
        0
    }

    fn len(&self) -> usize {
        1
    }
}

#[test]
fn a_full_cache_keeps_the_blocks_of_the_current_generation() {
    let mut cache = DecodeCache::new();
    // Copies of a thousand blocks of generation 1 fill the room, but for
    // ten blocks of generation 2 and one more.
    let mut rip = 0;
    while cache.code.len() + MAX_BLOCK + 10 <= cache.slots.len() {
        cache.put(rip % 1000, 1, nop(rip % 1000));
        rip += 1;
    }
    let current: Vec<u64> = (5000..5010).collect();
    for &rip in &current {
        cache.put(rip, 2, nop(rip));
    }
    // One of each generation has compiled code.
    let old: std::sync::Arc<dyn compile::CompiledBlock> = std::sync::Arc::new(Stub);
    let new: std::sync::Arc<dyn compile::CompiledBlock> = std::sync::Arc::new(Stub);
    cache.compiled = vec![old, new.clone()];
    let slot = cache.slot(1);
    cache.slots[slot].compiled = 1;
    let slot = cache.slot(5003);
    cache.slots[slot].compiled = 2;
    assert_eq!(cache.code.len() + MAX_BLOCK, cache.slots.len() + 1);
    cache.put(6000, 2, nop(6000));
    assert_eq!(cache.slots.len(), INITIAL_ENTRIES);
    assert_eq!(cache.code.len(), current.len() + 1);
    for &rip in current.iter().chain(&[6000]) {
        let found = cache.get_with_hint(rip, 2).map(|(_, i, _)| i);
        assert_eq!(found, Some(nop(rip)), "{rip}");
    }
    assert!(cache.get_with_hint(1, 1).is_none());
    assert_eq!(cache.compiled.len(), 1);
    assert!(std::sync::Arc::ptr_eq(&cache.compiled[0], &new));
    assert_eq!(cache.slots[cache.slot(5003)].compiled, 1);
    assert_eq!(cache.slots[cache.slot(5004)].compiled, 0);
}

#[test]
fn a_full_cache_mostly_of_current_code_at_its_limit_drops_it() {
    let mut cache = DecodeCache::new();
    while cache.slots.len() < MAX_ENTRIES {
        cache.grow();
    }
    // More than half the room holds blocks of the current generation, each
    // in a slot of its own; the rest, copies of one block from before.
    let half = cache.slots.len() as u64 / 2;
    for rip in 0..=half {
        cache.put(rip, 2, nop(rip));
    }
    while cache.code.len() + MAX_BLOCK <= cache.slots.len() {
        cache.put(half + 1, 1, nop(half + 1));
    }
    cache.put(half + 2, 2, nop(half + 2));
    assert_eq!(cache.slots.len(), MAX_ENTRIES);
    assert_eq!(cache.code.len(), 1);
    assert!(cache.get_with_hint(0, 2).is_none());
    assert!(cache.get_with_hint(half + 2, 2).is_some());
}

mod blocks {
    use super::super::*;
    use paludarium_mmu::{MappingKind, Prot};

    const CODE: u64 = 0x40_0000;

    /// Memory with `code` at [`CODE`], on a page that can be written and
    /// executed, followed by one that can only be written.
    fn memory(code: &[u8], at: u64) -> AddressSpace {
        let mut mem = AddressSpace::new();
        mem.map(
            Some(GuestAddr(CODE)),
            0x1000,
            Prot::from_bits(7).unwrap(),
            MappingKind::Anonymous,
        )
        .unwrap();
        mem.map(
            Some(GuestAddr(CODE + 0x1000)),
            0x1000,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        mem.write(GuestAddr(at), code).unwrap();
        mem
    }

    /// Runs `budget` instructions from `at` through blocks, and one by one
    /// with nothing cached, from two copies of the code; both must end
    /// alike. Returns the state, the exit and the lookups the cache made.
    fn run_both(code: &[u8], at: u64, budget: u64) -> (CpuState, ExitReason, u64) {
        let cached_mem = memory(code, at);
        let mut cache = DecodeCache::new();
        let mut cached = CpuState::new(GuestAddr(at), GuestAddr(0));
        let exit = run_cached(&mut cached, &cached_mem, budget, &mut cache);
        let mem = memory(code, at);
        let mut expected = CpuState::new(GuestAddr(at), GuestAddr(0));
        let mut expected_exit = ExitReason::BudgetExhausted { rip: GuestAddr(0) };
        for _ in 0..budget {
            if let Err(reason) = step(&mut expected, &mem) {
                expected_exit = reason;
                break;
            }
            expected_exit = ExitReason::BudgetExhausted { rip: expected.rip };
        }
        assert_eq!(cached, expected);
        assert_eq!(exit, expected_exit);
        (cached, exit, cache.growth.lookups)
    }

    #[test]
    fn falling_through_a_block_needs_no_lookup() {
        // Five `nop`s and a `jmp` back to the first.
        let code = [0x90, 0x90, 0x90, 0x90, 0x90, 0xeb, 0xf9];
        let (_, _, lookups) = run_both(&code, CODE, 60);
        assert_eq!(lookups, 10);
        let (state, exit, lookups) = run_both(&code, CODE, 3);
        assert_eq!(state.rip, GuestAddr(CODE + 3));
        assert_eq!(exit, ExitReason::BudgetExhausted { rip: state.rip });
        assert_eq!(lookups, 1);
    }

    #[test]
    fn a_store_into_the_running_block_is_seen() {
        // mov byte [rip + 1], 2; mov eax, 1 (made `mov eax, 2`); hlt
        let code = [0xc6, 0x05, 1, 0, 0, 0, 2, 0xb8, 1, 0, 0, 0, 0xf4];
        let (state, exit, _) = run_both(&code, CODE, 10);
        assert_eq!(state.gpr[reg::RAX], 2);
        assert!(matches!(exit, ExitReason::Halt { .. }));
    }

    #[test]
    fn an_instruction_that_cannot_be_decoded_stops_only_when_reached() {
        // xor eax, eax; je +1; (invalid); hlt
        let taken = [0x31, 0xc0, 0x74, 0x01, 0x06, 0xf4];
        let (_, exit, _) = run_both(&taken, CODE, 10);
        assert_eq!(
            exit,
            ExitReason::Halt {
                rip: GuestAddr(CODE + 5)
            }
        );
        // or eax, 1; je +1; (invalid); hlt
        let not_taken = [0x83, 0xc8, 0x01, 0x74, 0x01, 0x06, 0xf4];
        let (_, exit, _) = run_both(&not_taken, CODE, 10);
        assert!(matches!(
            exit,
            ExitReason::InvalidOpcode { rip, .. } if rip == GuestAddr(CODE + 5)
        ));
    }

    #[test]
    fn an_instruction_that_runs_off_the_executable_page_faults_when_reached() {
        // nop; nop; mov eax, 1 across the end of the executable page
        let at = CODE + 0x1000 - 4;
        let (_, exit, _) = run_both(&[0x90, 0x90, 0xb8, 1, 0, 0, 0], at, 10);
        assert!(matches!(
            exit,
            ExitReason::PageFault { rip, addr, fetch: true, .. }
                if rip == GuestAddr(at + 2) && addr == GuestAddr(CODE + 0x1000)
        ));
    }

    #[test]
    fn a_decoded_block_is_fetched_again_once_its_page_is_protected_from_any_access() {
        // inc eax; jmp to it
        let mem = memory(&[0xff, 0xc0, 0xeb, 0xfc], CODE);
        let mut cache = DecodeCache::new();
        let mut state = CpuState::new(GuestAddr(CODE), GuestAddr(0));
        run_cached(&mut state, &mem, 10, &mut cache);
        assert_eq!(state.gpr[reg::RAX], 5);
        let view = mem.view();
        let end = CODE + 0x1000;
        view.userfault_register(CODE, end, 7, paludarium_mmu::Userfault::RWP)
            .unwrap();
        view.userfault_rw_protect(CODE, end, true).unwrap();
        let fetch = |exit| {
            matches!(exit, ExitReason::PageFault { rip, addr, fetch: true, mapped: true, .. }
                if rip == GuestAddr(CODE) && addr == rip)
        };
        assert!(fetch(run_cached(&mut state, &mem, 10, &mut cache)));
        assert!(fetch(step(&mut state, &mem).unwrap_err()));
        assert_eq!(state.gpr[reg::RAX], 5);
        view.userfault_rw_protect(CODE, end, false).unwrap();
        run_cached(&mut state, &mem, 10, &mut cache);
        assert_eq!(state.gpr[reg::RAX], 10);
    }

    #[test]
    fn a_block_grows_only_by_what_runs() {
        // nop; nop; je +1; (invalid); hlt, from a state where je is taken
        let code = [0x90, 0x90, 0x74, 0x01, 0x06, 0xf4];
        let mem = memory(&code, CODE);
        let mut cache = DecodeCache::new();
        let mut state = CpuState::new(GuestAddr(CODE), GuestAddr(0));
        state.rflags |= flag::ZF;
        let exit = run_cached(&mut state, &mem, 10, &mut cache);
        assert_eq!(
            exit,
            ExitReason::Halt {
                rip: GuestAddr(CODE + 5)
            }
        );
        let s = cache.slots[cache.slot(CODE)];
        // Three instructions in the first block, the `hlt` in its own: the
        // invalid one was never decoded.
        assert_eq!(s.len, 3);
        assert_eq!(cache.code.len(), 4);
    }

    #[test]
    fn a_block_ends_after_a_jump_and_at_its_limit() {
        // nop ... nop; jmp back to the first
        let mut code = vec![0x90; MAX_BLOCK + 8];
        code.extend_from_slice(&[0xeb, (-(MAX_BLOCK as i8 + 10)) as u8]);
        let (_, _, lookups) = run_both(&code, CODE, 3 * (MAX_BLOCK as u64 + 9));
        // Each round: the block at the first `nop`, then the one of the
        // rest; the first round decodes them.
        assert_eq!(lookups, 6);
        let mem = memory(&code, CODE);
        let mut cache = DecodeCache::new();
        let mut state = CpuState::new(GuestAddr(CODE), GuestAddr(0));
        run_cached(&mut state, &mem, 2 * (MAX_BLOCK as u64 + 9), &mut cache);
        assert_eq!(cache.slots[cache.slot(CODE)].len as usize, MAX_BLOCK);
        let rest = CODE + MAX_BLOCK as u64;
        assert_eq!(cache.slots[cache.slot(rest)].len, 9);
        assert_eq!(cache.code.len(), MAX_BLOCK + 9);
    }

    /// Counts the blocks it is offered and compiles each to code that runs
    /// nothing, so that the interpreter runs them.
    struct Counting {
        offered: std::sync::atomic::AtomicUsize,
    }

    struct Nothing;

    impl compile::CompiledBlock for Nothing {
        fn run(&self, _: &mut CpuState, _: &AddressSpace, _: u64) -> usize {
            0
        }

        fn len(&self) -> usize {
            0
        }
    }

    impl compile::Compiler for Counting {
        fn threshold(&self) -> u16 {
            50
        }

        fn compile(
            &self,
            _: &[compile::Form],
        ) -> Option<std::sync::Arc<dyn compile::CompiledBlock>> {
            self.offered
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(std::sync::Arc::new(Nothing))
        }
    }

    /// The round of `inc rax; jmp` back to it, one entry of its block each,
    /// in which the block is offered to `compiler`.
    fn offered_in(
        state: &mut CpuState,
        mem: &AddressSpace,
        cache: &mut DecodeCache,
        compiler: &Counting,
    ) -> usize {
        let before = compiler.offered.load(std::sync::atomic::Ordering::Relaxed);
        for round in 1..=100 {
            compile::run_compiled(state, mem, 2, cache, compiler);
            if compiler.offered.load(std::sync::atomic::Ordering::Relaxed) > before {
                return round;
            }
        }
        panic!("not offered in 100 rounds");
    }

    #[test]
    fn a_block_compiled_before_is_compiled_again_on_its_second_entry() {
        // inc rax; jmp to it
        let mut mem = memory(&[0x48, 0xff, 0xc0, 0xeb, 0xfb], CODE);
        let compiler = Counting { offered: 0.into() };
        let mut cache = DecodeCache::new();
        let mut state = CpuState::new(GuestAddr(CODE), GuestAddr(0));
        assert_eq!(offered_in(&mut state, &mem, &mut cache, &compiler), 50);
        // A mapping change moves the generation, so the block is decoded
        // again.
        let generation = mem.code_generation();
        mem.protect(GuestAddr(CODE), 0x1000, Prot::from_bits(7).unwrap())
            .unwrap();
        mem.protect(GuestAddr(CODE + 0x1000), 0x1000, Prot::READ)
            .unwrap();
        assert_ne!(mem.code_generation(), generation);
        assert_eq!(offered_in(&mut state, &mem, &mut cache, &compiler), 2);
        // Emptied by a new cache, nothing is known of it.
        let mut cache = DecodeCache::new();
        assert_eq!(offered_in(&mut state, &mem, &mut cache, &compiler), 50);
        assert_eq!(state.gpr[reg::RAX], 102);
    }

    /// Records the address and length of each block it is offered, compiled
    /// to code that steps through it, and how many instructions each run of
    /// that code ran.
    #[derive(Default)]
    struct Stepping {
        offered: std::sync::Mutex<Vec<(u64, usize)>>,
        ran: std::sync::Arc<std::sync::Mutex<Vec<usize>>>,
    }

    struct Steps(
        Vec<compile::Form>,
        std::sync::Arc<std::sync::Mutex<Vec<usize>>>,
    );

    impl compile::CompiledBlock for Steps {
        /// Stops, as compiled code must, after a branch out of the block and
        /// after an instruction that moved the code generation.
        fn run(&self, state: &mut CpuState, mem: &AddressSpace, generation: u64) -> usize {
            let mut ran = self.0.len();
            for (n, form) in self.0.iter().enumerate() {
                step(state, mem).unwrap();
                if state.rip.0 != form.next || mem.code_generation_cached() != generation {
                    ran = n + 1;
                    break;
                }
            }
            self.1.lock().unwrap().push(ran);
            ran
        }

        fn len(&self) -> usize {
            self.0.len()
        }
    }

    impl compile::Compiler for Stepping {
        fn threshold(&self) -> u16 {
            1
        }

        fn compile(
            &self,
            forms: &[compile::Form],
        ) -> Option<std::sync::Arc<dyn compile::CompiledBlock>> {
            let mut offered = self.offered.lock().unwrap();
            offered.push((forms[0].rip - CODE, forms.len()));
            Some(std::sync::Arc::new(Steps(forms.to_vec(), self.ran.clone())))
        }
    }

    /// Compiled code with no end and a budget that never runs out stops at
    /// the next block once another thread asks.
    #[test]
    fn a_stop_from_another_thread_ends_compiled_code_at_the_next_block() {
        // inc rax; jmp to it
        let mem = memory(&[0x48, 0xff, 0xc0, 0xeb, 0xfb], CODE);
        let compiler = Stepping::default();
        let mut cache = DecodeCache::new();
        let mut state = CpuState::new(GuestAddr(CODE), GuestAddr(0));
        let stop = std::sync::atomic::AtomicBool::new(false);
        let reason = std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(20));
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
            });
            compile::run_compiled_until(&mut state, &mem, u64::MAX, &mut cache, &compiler, &stop)
        });
        assert_eq!(
            reason,
            ExitReason::BudgetExhausted {
                rip: GuestAddr(CODE)
            }
        );
        // It ran compiled code before it stopped.
        assert!(!compiler.ran.lock().unwrap().is_empty());
        assert!(state.gpr[reg::RAX] > 0);
    }

    #[test]
    fn threshold_1_compiles_an_instruction_first_and_then_its_whole_block() {
        // inc rax; inc rcx; je to the next; dec rdx; jmp to the start
        let code = [
            0x48, 0xff, 0xc0, 0x48, 0xff, 0xc1, 0x74, 0x00, 0x48, 0xff, 0xca, 0xeb, 0xf3,
        ];
        let mem = memory(&code, CODE);
        let compiler = Stepping::default();
        let mut cache = DecodeCache::new();
        let mut state = CpuState::new(GuestAddr(CODE), GuestAddr(0));
        compile::run_compiled(&mut state, &mem, 50, &mut cache, &compiler);
        assert_eq!(state.gpr[reg::RAX], 10);
        assert_eq!(state.rip.0, CODE);
        let offered = compiler.offered.into_inner().unwrap();
        assert_eq!(offered, [(0, 1), (3, 1), (6, 1), (8, 1), (11, 1), (0, 5)]);
    }

    #[test]
    fn compiled_code_that_rewrites_its_block_stops_and_the_block_is_decoded_again() {
        // mov [rbx], rax; mov eax, 1; jmp to the start
        let code = [0x48, 0x89, 0x03, 0xb8, 1, 0, 0, 0, 0xeb, 0xf6];
        let mem = memory(&code, CODE);
        let compiler = Stepping::default();
        let mut cache = DecodeCache::new();
        let mut state = CpuState::new(GuestAddr(CODE), GuestAddr(0));
        // Stores to the data page leave the code as it is, and the block
        // is compiled whole.
        state.gpr[reg::RBX] = CODE + 0x1000;
        compile::run_compiled(&mut state, &mem, 4 * 3, &mut cache, &compiler);
        assert_eq!(compiler.offered.lock().unwrap().last(), Some(&(0, 3)));
        assert_eq!(compiler.ran.lock().unwrap().last(), Some(&3));
        assert_eq!((state.rip.0, state.gpr[reg::RAX]), (CODE, 1));
        // The store now makes `mov eax, 1` into `mov eax, 2`, and keeps the
        // `jmp` after it.
        state.gpr[reg::RBX] = CODE + 4;
        state.gpr[reg::RAX] = 0xf6eb_0000_0002;
        let generation = mem.code_generation();
        compiler.ran.lock().unwrap().clear();
        compile::run_compiled(&mut state, &mem, 3, &mut cache, &compiler);
        // The compiled code stopped after the store, and the instruction
        // after it ran as it now is, from a block decoded again.
        assert_eq!(compiler.ran.lock().unwrap().first(), Some(&1));
        assert_ne!(mem.code_generation(), generation);
        assert_eq!((state.rip.0, state.gpr[reg::RAX]), (CODE, 2));
        let s = cache.slots[cache.slot(CODE + 3)];
        assert_eq!((s.rip, s.generation), (CODE + 3, mem.code_generation()));
        assert_eq!(cache.code.instructions[s.start as usize].rip.0, CODE + 3);
    }

    #[test]
    fn a_whole_block_has_at_most_the_greatest_length() {
        let mem = memory(&[0x90; 0x100], CODE);
        let compiler = Stepping::default();
        let mut cache = DecodeCache::new();
        for _ in 0..3 {
            let mut state = CpuState::new(GuestAddr(CODE), GuestAddr(0));
            compile::run_compiled(&mut state, &mem, 1, &mut cache, &compiler);
        }
        let offered = compiler.offered.into_inner().unwrap();
        assert_eq!(offered, [(0, 1), (0, 32)]);
        // The first instruction, decoded alone, and the whole block's copy.
        assert_eq!(cache.code.len(), 33);
    }

    #[test]
    fn a_whole_block_is_decoded_only_within_the_page_it_is_in() {
        let mut mem = memory(&[0x90; 0x1000], CODE);
        mem.protect(GuestAddr(CODE + 0x1000), 0x1000, Prot::READ)
            .unwrap();
        let compiler = Stepping::default();
        let mut cache = DecodeCache::new();
        for _ in 0..3 {
            let mut state = CpuState::new(GuestAddr(CODE + 0xfe0), GuestAddr(0));
            compile::run_compiled(&mut state, &mem, 1, &mut cache, &compiler);
            assert_eq!(state.rip.0, CODE + 0xfe1);
        }
        // The last of them starts 15 bytes, the longest an instruction can
        // be, before the end of the page.
        let offered = compiler.offered.into_inner().unwrap();
        assert_eq!(offered, [(0xfe0, 1), (0xfe0, 0xff1 - 0xfe0 + 1)]);
    }
}
