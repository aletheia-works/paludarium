//! The registers master forgets where paths may meet: those whose value no
//! way on from there reads. An explanation then names an uninitialized
//! value as the one before the next write to such a register.
//!
//! Found from master's explanations (the call trials of 2026-12-22, run on
//! 7.4), not from its code: a register is forgotten where a function called
//! begins, after a call of a function or of a helper, at a conditional
//! jump and where a jump lands, and nowhere else; the program is read as
//! it is with the jumps decided beforehand rewritten ([`super::constant`]).
use super::{Insn, REGS, alu, class, func, helper_params, jmp, mode};

/// A bit for each register.
pub(super) type Mask = u16;

const ALL: Mask = (1 << REGS) - 1;

/// The source register of a call of a function of the program.
const PSEUDO_CALL: u8 = 1;

fn bit(reg: u8) -> Mask {
    1 << reg
}

/// R1 up to the `n`th argument's register.
fn arguments(n: u8) -> Mask {
    (1 << (n + 1)) - 2
}

/// The register an atomic operation gives a value, if it does: a
/// load-acquire its destination, one that fetches the old value its
/// source, and a compare and exchange R0.
pub(super) fn atomic_target(insn: Insn) -> Option<u8> {
    const LOAD_ACQUIRE: i32 = 0x100;
    const STORE_RELEASE: i32 = 0x110;
    const COMPARE_EXCHANGE: i32 = 0xf1;
    const FETCH: i32 = 1;
    match insn.imm {
        LOAD_ACQUIRE => Some(insn.dst),
        STORE_RELEASE => None,
        COMPARE_EXCHANGE => Some(0),
        op => (op & FETCH != 0).then_some(insn.src),
    }
}

/// What `insn` reads, and what it writes without reading. What a function
/// called reads is [`read_from`]'s to add.
fn reads_and_writes(insn: Insn) -> (Mask, Mask) {
    let (dst, src) = (bit(insn.dst), bit(insn.src));
    let operand = if insn.x() { src } else { 0 };
    match insn.class() {
        class::ALU | class::ALU64 if insn.op() == alu::MOV => (operand, dst),
        class::ALU | class::ALU64 if matches!(insn.op(), alu::NEG | alu::END) => (dst, 0),
        class::ALU | class::ALU64 => (dst | operand, 0),
        class::LD if insn.ldimm64() => (0, dst),
        // Its second half.
        class::LD if insn.code == 0 => (0, 0),
        // BPF_LD_ABS and BPF_LD_IND keep every register.
        class::LD => (ALL, 0),
        class::LDX => (src, dst),
        class::ST => (dst, 0),
        class::STX if insn.mode() == mode::ATOMIC => {
            let target = atomic_target(insn).map_or(0, bit);
            match insn.imm {
                0x100 => (src, target),
                0xf1 => (dst | src | bit(0), 0),
                _ => (dst | src, target & !(dst | src)),
            }
        }
        class::STX => (dst | src, 0),
        _ => match insn.op() {
            jmp::JA => (0, 0),
            jmp::EXIT => (bit(0), 0),
            jmp::CALL => {
                let n = match insn.imm {
                    _ if insn.src == PSEUDO_CALL => 0,
                    _ if insn.src != 0 => 5,
                    func::MAP_PUSH_ELEM => 3,
                    func::MAP_POP_ELEM | func::MAP_PEEK_ELEM => 2,
                    id => helper_params(id).unwrap_or(5),
                };
                (arguments(n), arguments(5) | bit(0))
            }
            _ => (dst | operand, 0),
        },
    }
}

/// Whether the instruction at `i` goes on to the one after it in its
/// function, and where it jumps.
pub(super) fn next(insns: &[Insn], i: usize) -> (bool, Option<usize>) {
    let insn = insns[i];
    if !insn.jumps() || insn.op() == jmp::CALL {
        return (true, None);
    }
    let target = usize::try_from(i as i64 + insn.jump() + 1).ok();
    match insn.op() {
        jmp::EXIT => (false, None),
        jmp::JA => (false, target),
        _ => (true, target),
    }
}

/// What those the instruction at `i` leads to read, by `read`.
pub(super) fn after<M>(insns: &[Insn], read: &[M], i: usize) -> M
where
    M: Copy + Default + std::ops::BitOr<Output = M>,
{
    let (on, target) = next(insns, i);
    let at = |to: usize| read.get(to).copied().unwrap_or_default();
    let on = if on { at(i + 1) } else { M::default() };
    on | target.map_or(M::default(), at)
}

/// Where the function begins that the instruction at `i` calls.
fn called(insns: &[Insn], i: usize) -> Option<usize> {
    let insn = insns[i];
    (insn.jumps() && insn.op() == jmp::CALL && insn.src == PSEUDO_CALL)
        .then(|| usize::try_from(i as i64 + i64::from(insn.imm) + 1).ok())
        .flatten()
        .filter(|&to| to < insns.len())
}

/// What the instruction at `i` and those after it read, of what `read`
/// has of them. A call of a function reads the arguments that the function
/// reads, itself or through those it calls: found from master's traces
/// (the call register trial of 2026-12-23, run on 7.4).
fn read_from(insns: &[Insn], read: &[Mask], i: usize) -> Mask {
    let (reads, writes) = reads_and_writes(insns[i]);
    let taken = called(insns, i).map_or(0, |to| read[to] & arguments(5));
    reads | taken | after(insns, read, i) & !writes
}

/// The jumps of a program by where they land: those to `to` are
/// `from[first[to]..first[to + 1]]`.
pub(super) struct Landings {
    first: Vec<u32>,
    from: Vec<u32>,
}

impl Landings {
    pub(super) fn new(insns: &[Insn]) -> Landings {
        Landings::of(insns.len(), |i| next(insns, i).1)
    }

    /// The same of the calls of functions, by where those begin.
    pub(super) fn of_calls(insns: &[Insn]) -> Landings {
        Landings::of(insns.len(), |i| called(insns, i))
    }

    fn of(len: usize, target: impl Fn(usize) -> Option<usize>) -> Landings {
        let jumps = || {
            (0..len).filter_map(|i| {
                let to = target(i)?;
                (to < len).then_some((i, to))
            })
        };
        // Where each one's end, then, as each jump is put before the
        // last, where they begin.
        let mut first = vec![0u32; len + 1];
        for (_, to) in jumps() {
            first[to] += 1;
        }
        let mut end = 0;
        for at in &mut first {
            end += *at;
            *at = end;
        }
        let mut from = vec![0; end as usize];
        for (i, to) in jumps() {
            first[to] -= 1;
            from[first[to] as usize] = i as u32;
        }
        Landings { first, from }
    }

    pub(super) fn at(&self, to: usize) -> &[u32] {
        &self.from[self.first[to] as usize..self.first[to + 1] as usize]
    }
}

/// The registers read from each instruction on, and how many times an
/// instruction was looked at to find them.
///
/// That is linear in the program, however its jumps go: one is looked at
/// once, once more if it jumps back or calls back, and then only when one
/// of the at most two it leads to, or the function it calls and the one
/// after it, reads more, which each does at most once a register:
/// `2 + 2 * REGS` times at most. None waits twice, so what waits is no
/// longer than the program.
pub(super) fn reads(insns: &[Insn], landings: &Landings) -> (Vec<Mask>, usize) {
    let calls = Landings::of_calls(insns);
    solve(insns, landings, Some(&calls), 0, |read, i| {
        read_from(insns, read, i)
    })
}

/// The least that `read_from` gives for each instruction from what it
/// gives for those it leads to, `nothing` at first, and how many times it
/// was asked: once each, once more for a jump back or a call of a function
/// before it, and then at most twice for each bit of an `M`. `calls` are
/// those of functions, where what `read_from` gives for one depends on
/// where the function begins.
pub(super) fn solve<M: Copy + PartialEq>(
    insns: &[Insn],
    landings: &Landings,
    calls: Option<&Landings>,
    nothing: M,
    read_from: impl Fn(&[M], usize) -> M,
) -> (Vec<M>, usize) {
    // A BPF_LD_IMM64's second half reads and writes nothing here, so what
    // is before it is read through it.
    let mut read = vec![nothing; insns.len()];
    let mut work: Vec<u32> = Vec::new();
    let mut waits = vec![false; insns.len()];
    let calls_of = |i: usize| calls.map_or(&[][..], |calls| calls.at(i));
    // Instructions come after those they lead to but where a jump goes
    // back or a function called is before its caller, so one pass from the
    // end finds all else.
    for i in (0..insns.len()).rev() {
        read[i] = read_from(&read, i);
        let back = next(insns, i).1.is_some_and(|to| to <= i);
        let after = calls_of(i).iter().filter(|&&call| call as usize > i);
        for &again in back.then_some(i as u32).iter().chain(after) {
            if !std::mem::replace(&mut waits[again as usize], true) {
                work.push(again);
            }
        }
    }
    let mut looked = insns.len();
    while let Some(i) = work.pop() {
        let i = i as usize;
        waits[i] = false;
        looked += 1;
        let now = read_from(&read, i);
        if now == read[i] {
            continue;
        }
        read[i] = now;
        let before = i.checked_sub(1).filter(|&b| next(insns, b).0);
        let before = before.map(|b| b as u32);
        for from in before.iter().chain(landings.at(i)).chain(calls_of(i)) {
            if !std::mem::replace(&mut waits[*from as usize], true) {
                work.push(*from);
            }
        }
    }
    (read, looked)
}

/// For each instruction, the registers forgotten before it: none where no
/// paths may meet. `starts` are where the functions begin, the main
/// program's first, where nothing is.
pub(super) fn forgotten(insns: &[Insn], meets: &[bool]) -> Vec<Mask> {
    let landings = Landings::new(insns);
    let (mut read, _) = reads(insns, &landings);
    for (i, mask) in read.iter_mut().enumerate() {
        *mask = if meets[i] { ALL & !*mask } else { 0 };
    }
    read
}

/// Whether the instruction at `i` comes after a call.
pub(super) fn after_call(insns: &[Insn], i: usize) -> bool {
    i > 0 && insns[i - 1].jumps() && insns[i - 1].op() == jmp::CALL
}

/// Where paths may meet, as far as master forgets there what nothing reads:
/// `given` is the program as it was given, for a jump decided beforehand
/// ([`super::constant`]) still counts, and so does where it would land.
pub(super) fn meets(given: &[Insn], starts: &[usize]) -> Vec<bool> {
    let landings = Landings::new(given);
    (0..given.len())
        .map(|i| meet(given, starts, &landings, i))
        .collect()
}

/// Whether paths may meet before the instruction at `i`.
fn meet(insns: &[Insn], starts: &[usize], landings: &Landings, i: usize) -> bool {
    let after_call = after_call(insns, i);
    // A BPF_JA has nothing forgotten that is not where it lands.
    after_call
        || next(insns, i).1.is_some()
        || !landings.at(i).is_empty()
        || i > 0 && starts.binary_search(&i).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Insn {
        Insn {
            code,
            dst,
            src,
            off,
            imm,
        }
    }

    /// A 32-bit `BPF_JA` from `i` to `to`.
    fn goto(i: usize, to: usize) -> Insn {
        insn(0x06, 0, 0, 0, (to as i64 - i as i64 - 1) as i32)
    }

    /// The worst program found: `len` instructions, nearly all a chain of
    /// jumps back, each to the one before it, that ends in a fan of ten
    /// ways after it, each reading another register. The chain is looked
    /// at before the ways, and then again for each one's register alone.
    pub(in super::super) fn chain_back(len: usize) -> Vec<Insn> {
        const WAYS: usize = 10;
        let ways = len - 4 * WAYS;
        let mut p = vec![goto(0, ways - 1), insn(0xbf, 1, 10, 0, 0)];
        // The fan, the main program's end, and from it to the ways.
        for _ in 0..WAYS {
            p.push(insn(0x1d, 1, 1, WAYS as i16 + 1, 0));
        }
        p.push(insn(0xb7, 0, 0, 0, 0));
        p.push(insn(0x95, 0, 0, 0, 0));
        for way in 0..WAYS {
            p.push(goto(p.len(), ways + 4 * way + 3));
        }
        p.push(goto(p.len(), 1));
        while p.len() < ways {
            p.push(goto(p.len(), p.len() - 1));
        }
        for reg in 0..WAYS as u8 {
            // Reads the register and ends; then the way back to that.
            p.push(insn(0x55, reg, 0, 0, 1));
            p.push(insn(0xb7, 0, 0, 0, 0));
            p.push(insn(0x95, 0, 0, 0, 0));
            p.push(goto(p.len(), p.len() - 3));
        }
        p
    }

    fn check(insns: &[Insn]) -> f64 {
        let (read, looked) = reads(insns, &Landings::new(insns));
        // Nothing is left to find.
        for i in 0..insns.len() {
            assert_eq!(read[i], read_from(insns, &read, i), "{i}");
        }
        assert!(looked <= (2 + 2 * REGS) * insns.len(), "{looked}");
        looked as f64 / insns.len() as f64
    }

    /// What a function reads through one it calls is found wherever that
    /// one is, before it too.
    #[test]
    fn a_call_reads_what_a_function_before_its_caller_reads() {
        let (mov, exit) = (insn(0xb7, 0, 0, 0, 0), insn(0x95, 0, 0, 0, 0));
        let call = |off: i32| insn(0x85, 0, 1, 0, off);
        // The program calls the function at 5, which calls the one at 3.
        let p = [
            call(4),
            mov,
            exit,
            insn(0xbf, 0, 1, 0, 0),
            exit,
            call(-3),
            exit,
        ];
        check(&p);
        assert_eq!(reads(&p, &Landings::new(&p)).0[0], bit(1));
        // Through one more, the last first.
        let p = [
            call(6),
            mov,
            exit,
            insn(0xbf, 0, 3, 0, 0),
            exit,
            call(-3),
            exit,
            call(-3),
            exit,
        ];
        check(&p);
        assert_eq!(reads(&p, &Landings::new(&p)).0[0], bit(3));
    }

    /// However a program's jumps go, an instruction is looked at a bounded
    /// number of times, so that a guest cannot make the pass slow.
    #[test]
    fn the_work_is_linear_in_the_program() {
        let (small, large) = (check(&chain_back(5_000)), check(&chain_back(50_000)));
        assert!(small > 9.0 && large < small + 1.0, "{small} {large}");
        // Programs of random jumps, loops among them, and random reads.
        let mut seed = 1u64;
        let mut random = |n: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) as usize % n
        };
        for _ in 0..50 {
            let len = 2_000;
            let p: Vec<Insn> = (0..len)
                .map(|i| {
                    let reg = random(10) as u8;
                    let off = (random(len) as i64 - i as i64 - 1) as i16;
                    match random(5) {
                        0 => insn(0x15, reg, 0, off, 1),
                        1 => insn(0x05, 0, 0, off, 0),
                        2 => insn(0xb7, reg, 0, 0, 0),
                        3 => insn(0x85, 0, 1, 0, i32::from(off)),
                        _ => insn(0x07, reg, 0, 0, 1),
                    }
                })
                .collect();
            check(&p);
        }
    }
}
