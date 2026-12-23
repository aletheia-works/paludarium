//! Blocks compiled to host code.
//!
//! [`run_compiled`] runs like [`crate::run_cached`], and also counts how
//! often each block of the [`DecodeCache`] is entered. When a block has
//! been entered [`Compiler::threshold`] times, the forms ([`Fast`]) of its
//! first instructions are offered to a [`Compiler`]. Its [`CompiledBlock`]
//! then runs them whenever the block is entered again, while the code
//! generation the block was decoded under lasts. An instruction the
//! compiled code does not run (an instruction without a form, one whose
//! form fails, the instructions after a load or store that saw the code
//! change) runs in the interpreter as before. A block decoded again at an
//! address whose block was compiled before is offered on its second entry
//! instead: it was hot once, and the [`Compiler`] may still hold its code.

use std::sync::Arc;

use paludarium_mmu::AddressSpace;
use paludarium_types::{ExitReason, PAGE_SIZE};

pub use crate::exec::{Address, Alu, Bit, Count, Fast, REP_CHUNK, Shift, Source, Unary};
use crate::{
    Code, CpuState, DecodeCache, MAX_BLOCK, MAX_COMPILED, MAX_COMPILED_AT, NOT_COMPILED,
    decode_block, ends_block, execute_decoded, fetch_and_decode, fetch_for_state,
};

/// An instruction offered to a [`Compiler`]: its address, the address of
/// the instruction after it in memory, and its form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Form {
    pub rip: u64,
    pub next: u64,
    pub fast: Fast,
}

/// The host code of a block's first instructions.
pub trait CompiledBlock: Send + Sync {
    /// Runs the instructions from the first one, exactly as the
    /// interpreter runs their forms, and returns how many ran, with
    /// `state.rip` at the instruction after the last that ran. It stops
    /// before an instruction whose form would fail, changing nothing for
    /// it, so that the interpreter runs it again and reports the fault; it
    /// stops after a branch that leaves the instructions, and after a load
    /// or store through `mem` after which
    /// [`AddressSpace::code_generation_cached`] is not `generation`. A load
    /// or store that touches a page's bytes itself, which the native JIT's
    /// do where the MMU allows, never moves the generation; one that
    /// another thread moves meanwhile shows after it returns.
    fn run(&self, state: &mut CpuState, mem: &AddressSpace, generation: u64) -> usize;

    /// The number of instructions it holds; [`CompiledBlock::run`] runs
    /// at most this many.
    fn len(&self) -> usize;

    /// Whether it holds none.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Makes [`CompiledBlock`]s.
pub trait Compiler: Send + Sync {
    /// How many times a block is entered before it is compiled. With 1, the
    /// first entry compiles the instruction the block starts with, all that
    /// is decoded of it by then, and the second the whole block: the tests
    /// then run both what each instruction does alone and what it does after
    /// others of its block.
    fn threshold(&self) -> u16;

    /// The host code of `forms`, the first instructions of a block, which
    /// follow each other in memory; `None` turns the block down until it
    /// is decoded again.
    fn compile(&self, forms: &[Form]) -> Option<Arc<dyn CompiledBlock>>;
}

impl DecodeCache {
    /// The compiled code of the block in `slot`, compiling it with
    /// `compiler` when it has been entered often enough: on its second
    /// entry if a block at its address was compiled before (`Slot::hot`).
    /// It is lent, not cloned: an entry then costs no count of the
    /// [`Arc`]'s references, and nothing drops the code while it runs, as
    /// running it reaches only the CPU state and the memory.
    fn compiled(
        &mut self,
        slot: usize,
        compiler: &dyn Compiler,
        decode_on: impl FnOnce(&mut Code, usize),
    ) -> Option<&dyn CompiledBlock> {
        let s = &mut self.slots[slot];
        match s.compiled {
            NOT_COMPILED => return None,
            0 => {}
            n => return self.compiled.get(n as usize - 1).map(|c| &**c),
        }
        s.runs = s.runs.saturating_add(1);
        if s.runs < compiler.threshold() && !(s.hot && s.runs >= 2) {
            return None;
        }
        if compiler.threshold() == 1 {
            let whole = s.runs > 1 && self.grow_whole(slot, decode_on);
            let compiled = self.compile(slot, compiler);
            let s = &mut self.slots[slot];
            if !whole && s.compiled != NOT_COMPILED {
                // The next entry compiles the block again, whole.
                s.compiled = 0;
            }
            return compiled.map(|n| &*self.compiled[n]);
        }
        self.compile(slot, compiler).map(|n| &*self.compiled[n])
    }

    /// Makes the block in `slot` as long as it can be, with the instructions
    /// after its last that `decode_on` appends to it, until it has the length
    /// given. False when there is no room for a block of the greatest length
    /// now: the block's instructions then stay where they are.
    #[cold]
    #[inline(never)]
    fn grow_whole(&mut self, slot: usize, decode_on: impl FnOnce(&mut Code, usize)) -> bool {
        let range = self.slots[slot].range();
        let start = self.code.len();
        if start + MAX_BLOCK > self.slots.len() {
            return false;
        }
        for i in range {
            let instruction = self.code.instructions[i];
            self.code.push(instruction);
        }
        decode_on(&mut self.code, start + MAX_BLOCK);
        debug_assert!(self.code.len() <= start + MAX_BLOCK);
        let s = &mut self.slots[slot];
        s.start = u32::try_from(start).unwrap_or(u32::MAX);
        s.len = u8::try_from(self.code.len() - start).unwrap_or(u8::MAX);
        true
    }

    /// Compiles the block in `slot`, and returns where in
    /// [`Self::compiled`] its code is.
    #[cold]
    #[inline(never)]
    fn compile(&mut self, slot: usize, compiler: &dyn Compiler) -> Option<usize> {
        let range = self.slots[slot].range();
        let forms: Vec<Form> = range
            .map(|i| (self.code.decoded[i], self.code.instructions[i].rip.0))
            .take_while(|(d, _)| !matches!(d.fast, Fast::None))
            .map(|(d, rip)| Form {
                rip,
                next: d.next,
                fast: d.fast,
            })
            .collect();
        let compiled = if forms.is_empty() {
            None
        } else {
            compiler.compile(&forms)
        };
        let Some(compiled) = compiled else {
            self.slots[slot].compiled = NOT_COMPILED;
            return None;
        };
        if self.compiled.len() >= MAX_COMPILED {
            self.compiled.clear();
            for s in &mut self.slots {
                if s.compiled != NOT_COMPILED {
                    s.compiled = 0;
                    s.runs = 0;
                }
            }
        }
        self.compiled.push(compiled);
        self.slots[slot].compiled = u32::try_from(self.compiled.len()).unwrap_or(NOT_COMPILED);
        if self.compiled_at.len() >= MAX_COMPILED_AT {
            self.compiled_at.clear();
        }
        self.compiled_at.insert(self.slots[slot].rip);
        Some(self.compiled.len() - 1)
    }
}

/// Appends to `code` the instructions that follow its last in memory, up to
/// the end of its block and until it holds `most`. It stays in the page of that instruction, which was
/// fetched from already, so that it touches nothing the guest could notice.
fn decode_ahead(state: &mut CpuState, mem: &AddressSpace, code: &mut Code, most: usize) {
    let rip = state.rip;
    while let Some(last) = code.instructions.last()
        && !ends_block(last)
        && code.len() < most
    {
        let next = last.next_rip();
        // An instruction has at most 15 bytes.
        if last.rip.0 / PAGE_SIZE != (next.0 + 14) / PAGE_SIZE {
            break;
        }
        state.rip = next;
        match fetch_and_decode(state, mem) {
            Ok(instruction) => code.push(instruction),
            Err(_) => break,
        }
    }
    state.rip = rip;
}

/// [`crate::run_cached`], running the blocks that `compiler` compiles.
pub fn run_compiled(
    state: &mut CpuState,
    mem: &AddressSpace,
    budget: u64,
    cache: &mut DecodeCache,
    compiler: &dyn Compiler,
) -> ExitReason {
    run_compiled_until(state, mem, budget, cache, compiler, &crate::NEVER)
}

/// [`run_compiled`] that also ends, as if its budget were used up, at the
/// first block it is to look up once another thread has set `stop`.
// A function of its own: inlined, the loop's machine code, and its speed,
// changes with what else the caller does between runs.
#[inline(never)]
pub fn run_compiled_until(
    state: &mut CpuState,
    mem: &AddressSpace,
    budget: u64,
    cache: &mut DecodeCache,
    compiler: &dyn Compiler,
    stop: &core::sync::atomic::AtomicBool,
) -> ExitReason {
    let mut left = budget;
    while left > 0 {
        if stop.load(core::sync::atomic::Ordering::Relaxed) {
            break;
        }
        let generation = mem.code_generation_cached();
        let rip = state.rip.0;
        let block = match cache.block(rip, generation, |code| decode_block(state, mem, code)) {
            Ok(block) => block,
            Err(reason) => return reason,
        };
        let (mut i, mut end) = (block.start, block.end);
        if state.repeat_continuation.is_none()
            && let Some(compiled) = cache.compiled(cache.slot(rip), compiler, |code, most| {
                decode_ahead(state, mem, code, most);
            })
            && left >= compiled.len() as u64
        {
            let ran = compiled.run(state, mem, generation);
            left -= ran as u64;
            i += ran;
            // The interpreter goes on in the block only from the
            // instruction after the last that ran, of the same generation.
            if ran > 0
                && (left == 0
                    || i >= end
                    || state.rip != cache.code.instructions[i].rip
                    || mem.code_generation_cached() != generation)
            {
                continue;
            }
        }
        loop {
            let decoded = &cache.code.decoded[i];
            let next = decoded.next;
            if let Err(reason) = execute_decoded(state, mem, decoded, &cache.code.instructions[i]) {
                if crate::unfinished(state, &reason) {
                    left -= 1;
                    break;
                }
                return reason;
            }
            left -= 1;
            i += 1;
            if left == 0 || state.rip.0 != next || mem.code_generation_cached() != generation {
                break;
            }
            if i == end {
                match cache.extend(rip, end, generation, || fetch_for_state(state, mem)) {
                    Ok(true) => end += 1,
                    Ok(false) => break,
                    Err(reason) => return reason,
                }
            }
        }
    }
    ExitReason::BudgetExhausted { rip: state.rip }
}
