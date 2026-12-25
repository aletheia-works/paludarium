//! The conditional jumps master decides before it walks a program, from
//! the numbers that its instructions put in registers alone. Each one it
//! decides becomes a `BPF_JA`: one that always goes to its target jumps
//! there, one that never does jumps by 0. The walk then sees a plain
//! jump, so the explanation of a refusal lists it as `goto` and its causal
//! path has no branch event for it.
//!
//! What master follows was found from its explanations (the reach trials
//! of 2026-12-20, run on 7.4.0-rc7), not from its code:
//! - a register is known after a 64-bit or 32-bit move of a number, a
//!   copy of a known register, with its sign extended or not, a 64-bit `BPF_LD_IMM64` of a number, and
//!   an add, subtract or and of a number, in 64 or 32 bits;
//! - an and of two known registers is known, and an and with 0 is 0 even
//!   where the other side is not known;
//! - nothing else makes a register known: no other operation (an add or a
//!   subtract of a register among them), no load, no value learned at a
//!   branch;
//! - every call leaves R0 to R5 unknown and keeps R6 to R9; a function
//!   begins with no register known, its arguments included;
//! - where two ways meet, a register is known only if both agree, and the
//!   ways around a loop meet too;
//! - a jump is decided only on registers whose known values have their
//!   upper 32 bits clear, whether it compares 64 or 32 bits.
use super::{Insn, X, alu, class, jmp};

/// What the pass knows of a register.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    Known(u64),
    Unknown,
}

use Value::{Known, Unknown};

/// The registers at an instruction, R0 to R10.
type Regs = [Value; super::REGS];

impl Value {
    fn meet(self, other: Value) -> Value {
        if self == other { self } else { Unknown }
    }

    /// The value, if a jump may be decided on it.
    fn narrow(self) -> Option<u64> {
        match self {
            Known(v) if v >> 32 == 0 => Some(v),
            _ => None,
        }
    }
}

/// The numbers known at each instruction.
pub(super) struct Numbers(Vec<Option<Regs>>);

impl Numbers {
    pub(super) fn new(insns: &[Insn], starts: &[usize]) -> Numbers {
        Numbers(known(insns, starts))
    }

    /// What `reg` is at the instruction `i`, if that is known and has no
    /// bit above the low 32.
    pub(super) fn at(&self, i: usize, reg: usize) -> Option<u32> {
        let v = self.0.get(i)?.as_ref()?[reg].narrow()?;
        u32::try_from(v).ok()
    }
}

/// The program with each conditional jump master decides beforehand
/// written as a `BPF_JA`, or `None` where it decides none. `starts` are
/// where the functions begin; the instructions have passed the checks of
/// their structure, so every jump lands in the program.
pub(super) fn wire(insns: &[Insn], starts: &[usize]) -> Option<Vec<Insn>> {
    let regs = known(insns, starts);
    let mut out: Option<Vec<Insn>> = None;
    for (i, insn) in insns.iter().enumerate() {
        let Some(at) = &regs[i] else { continue };
        if !conditional(*insn) {
            continue;
        }
        if let Some(taken) = decide(*insn, at) {
            let ja = Insn {
                code: class::JMP | jmp::JA,
                dst: 0,
                src: 0,
                off: if taken { insn.off } else { 0 },
                imm: 0,
            };
            out.get_or_insert_with(|| insns.to_vec())[i] = ja;
        }
    }
    out
}

/// A jump with a condition that the pass may decide.
fn conditional(insn: Insn) -> bool {
    matches!(insn.class(), class::JMP | class::JMP32) && jmp::CONDITIONS.contains(&insn.op())
}

/// The registers at each instruction a way from a function's start
/// reaches, `None` at the others (a `BPF_LD_IMM64`'s second half among
/// them).
fn known(insns: &[Insn], starts: &[usize]) -> Vec<Option<Regs>> {
    let mut at: Vec<Option<Regs>> = vec![None; insns.len()];
    let mut work = Vec::new();
    for &s in starts {
        at[s] = Some([Unknown; super::REGS]);
        work.push(s);
    }
    while let Some(i) = work.pop() {
        let Some(regs) = at[i] else { continue };
        let (after, next) = step(insns, i, regs);
        for to in next.into_iter().flatten() {
            let met = match at[to] {
                None => after,
                Some(old) => std::array::from_fn(|r| old[r].meet(after[r])),
            };
            if at[to] != Some(met) {
                at[to] = Some(met);
                work.push(to);
            }
        }
    }
    at
}

/// The registers after the instruction at `i`, and where it goes on.
fn step(insns: &[Insn], i: usize, mut regs: Regs) -> (Regs, [Option<usize>; 2]) {
    let insn = insns[i];
    let dst = usize::from(insn.dst);
    let src = usize::from(insn.src);
    let next = Some(i + 1);
    match insn.class() {
        class::ALU | class::ALU64 => {
            regs[dst] = alu_value(insn, regs[dst], regs[src]);
            (regs, [next, None])
        }
        class::LD if insn.ldimm64() => {
            regs[dst] = if insn.src == 0 {
                let high = insns[i + 1].imm as u32;
                Known(u64::from(high) << 32 | u64::from(insn.imm as u32))
            } else {
                Unknown
            };
            (regs, [Some(i + 2), None])
        }
        class::LD => {
            // BPF_LD_ABS and BPF_LD_IND, which call into the kernel.
            regs[..6].fill(Unknown);
            (regs, [next, None])
        }
        class::LDX => {
            regs[dst] = Unknown;
            (regs, [next, None])
        }
        class::ST => (regs, [next, None]),
        class::STX => {
            // The register an atomic writes, if any: a fetch's source,
            // R0 for a compare-and-exchange, a load-acquire's
            // destination.
            if let Some((r, _)) = super::def32(insn) {
                regs[usize::from(r)] = Unknown;
            }
            (regs, [next, None])
        }
        _ => {
            let target = (i as i64 + insn.jump() + 1) as usize;
            match insn.op() {
                jmp::EXIT => (regs, [None, None]),
                jmp::CALL if insn.class() == class::JMP => {
                    regs[..6].fill(Unknown);
                    (regs, [next, None])
                }
                jmp::JA => (regs, [Some(target), None]),
                _ => (regs, [next, Some(target)]),
            }
        }
    }
}

/// What a register holds after an `BPF_ALU` or `BPF_ALU64` instruction,
/// from what it and the source register held.
fn alu_value(insn: Insn, dst: Value, src: Value) -> Value {
    let wide = insn.class() == class::ALU64;
    let operand = if insn.x() {
        src
    } else if wide {
        Known(i64::from(insn.imm) as u64)
    } else {
        Known(u64::from(insn.imm as u32))
    };
    let fit = |v: u64| if wide { v } else { u64::from(v as u32) };
    let value = match (insn.op(), insn.off) {
        (alu::MOV, 0) => match operand {
            Known(v) => Known(fit(v)),
            Unknown => Unknown,
        },
        (alu::MOV, 8 | 16 | 32) if insn.x() => match operand {
            Known(v) => {
                let above = 64 - u32::from(insn.off.unsigned_abs());
                Known(fit(((v << above) as i64 >> above) as u64))
            }
            Unknown => Unknown,
        },
        (alu::AND, _) if operand == Known(0) || dst == Known(0) => Known(0),
        (alu::AND, _) => match (dst, operand) {
            (Known(a), Known(b)) => Known(fit(a & b)),
            _ => Unknown,
        },
        (alu::ADD | alu::SUB, _) if !insn.x() => match (dst, operand) {
            (Known(a), Known(b)) if insn.op() == alu::ADD => Known(fit(a.wrapping_add(b))),
            (Known(a), Known(b)) => Known(fit(a.wrapping_sub(b))),
            _ => Unknown,
        },
        _ => Unknown,
    };
    // BPF_END reads its own width from imm and the source bit; it is
    // never known.
    if insn.op() == alu::END {
        Unknown
    } else {
        value
    }
}

/// Whether a conditional jump goes to its target, where the registers it
/// compares are known.
fn decide(insn: Insn, regs: &Regs) -> Option<bool> {
    let a = regs[usize::from(insn.dst)].narrow()?;
    let b = if insn.code & X != 0 {
        regs[usize::from(insn.src)].narrow()?
    } else {
        i64::from(insn.imm) as u64
    };
    let (a, b, sa, sb) = if insn.class() == class::JMP32 {
        let (a, b) = (a as u32, b as u32);
        (
            u64::from(a),
            u64::from(b),
            i64::from(a as i32),
            i64::from(b as i32),
        )
    } else {
        (a, b, a as i64, b as i64)
    };
    Some(match insn.op() {
        jmp::JEQ => a == b,
        jmp::JNE => a != b,
        jmp::JGT => a > b,
        jmp::JGE => a >= b,
        jmp::JLT => a < b,
        jmp::JLE => a <= b,
        jmp::JSGT => sa > sb,
        jmp::JSGE => sa >= sb,
        jmp::JSLT => sa < sb,
        jmp::JSLE => sa <= sb,
        _ => a & b != 0, // jmp::JSET
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn i(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Insn {
        Insn {
            code,
            dst,
            src,
            off,
            imm,
        }
    }
    fn mov(dst: u8, imm: i32) -> Insn {
        i(0xb7, dst, 0, 0, imm)
    }
    fn add(dst: u8, imm: i32) -> Insn {
        i(0x07, dst, 0, 0, imm)
    }
    fn alu(code: u8, dst: u8, imm: i32) -> Insn {
        i(code, dst, 0, 0, imm)
    }
    fn reg(code: u8, dst: u8, src: u8) -> Insn {
        i(code, dst, src, 0, 0)
    }
    fn helper() -> Insn {
        i(0x85, 0, 0, 0, 7)
    }
    fn local(off: i32) -> Insn {
        i(0x85, 0, 1, 0, off)
    }
    fn exit() -> Insn {
        i(0x95, 0, 0, 0, 0)
    }
    fn ld64(dst: u8, v: u64) -> [Insn; 2] {
        [
            i(0x18, dst, 0, 0, v as i32),
            i(0, 0, 0, 0, (v >> 32) as i32),
        ]
    }
    /// The end of each trial's program: a jump over the read through R1,
    /// a number, that is refused.
    fn tail(r: u8, imm: i32) -> [Insn; 4] {
        [
            i(0x15, r, 0, 1, imm),
            mov(9, 0),
            i(0x61, 0, 1, 0, 0),
            exit(),
        ]
    }
    /// For each conditional jump in order: the offset of the plain jump
    /// it became, or `None` where it stays.
    fn decided(insns: &[Insn]) -> Vec<Option<i16>> {
        let insns = insns.to_vec();
        let mut starts = Vec::new();
        super::super::add_subprogs(&insns, &[], &mut starts).unwrap();
        let wired = wire(&insns, &starts).unwrap_or_else(|| insns.clone());
        std::iter::zip(&insns, &wired)
            .filter(|(old, _)| conditional(**old))
            .map(|(old, new)| (old != new).then_some(new.off))
            .collect()
    }

    /// A row: its name, its program, and what each jump became.
    type Row = (&'static str, Vec<Insn>, Vec<Option<i16>>);

    /// The rows of master's explanations in the three reach trials of
    /// 2026-12-20: whether each jump was listed as `goto`, and by how far.
    #[test]
    fn the_jumps_master_decided_before_the_walk() {
        let r1: &[Insn] = &[mov(1, 0)];
        let s = Some(1);
        let z = Some(0);
        let rows: &[Row] = &[
            (
                "add",
                [r1, &[mov(2, 1), add(2, 2)], &tail(2, 3)].concat(),
                vec![s],
            ),
            (
                "sub",
                [r1, &[mov(2, 5), alu(0x17, 2, 2)], &tail(2, 3)].concat(),
                vec![s],
            ),
            (
                "and",
                [r1, &[mov(2, 7), alu(0x57, 2, 3)], &tail(2, 3)].concat(),
                vec![s],
            ),
            (
                "add -2",
                [r1, &[mov(2, 5), add(2, -2)], &tail(2, 3)].concat(),
                vec![s],
            ),
            (
                "two adds",
                [r1, &[mov(2, 1), add(2, 1), add(2, 1)], &tail(2, 3)].concat(),
                vec![s],
            ),
            (
                "lsh",
                [r1, &[mov(2, 1), alu(0x67, 2, 4)], &tail(2, 16)].concat(),
                vec![None],
            ),
            (
                "mul",
                [r1, &[mov(2, 3), alu(0x27, 2, 4)], &tail(2, 12)].concat(),
                vec![None],
            ),
            (
                "neg",
                [r1, &[mov(2, 5), alu(0x87, 2, 0)], &tail(2, -5)].concat(),
                vec![None],
            ),
            (
                "or",
                [r1, &[mov(2, 4), alu(0x47, 2, 1)], &tail(2, 5)].concat(),
                vec![None],
            ),
            (
                "xor",
                [r1, &[mov(2, 6), alu(0xa7, 2, 3)], &tail(2, 5)].concat(),
                vec![None],
            ),
            (
                "rsh",
                [r1, &[mov(2, 16), alu(0x77, 2, 2)], &tail(2, 4)].concat(),
                vec![None],
            ),
            (
                "arsh",
                [r1, &[mov(2, -16), alu(0xc7, 2, 2)], &tail(2, -4)].concat(),
                vec![None],
            ),
            (
                "div",
                [r1, &[mov(2, 12), alu(0x37, 2, 4)], &tail(2, 3)].concat(),
                vec![None],
            ),
            (
                "mod",
                [r1, &[mov(2, 14), alu(0x97, 2, 4)], &tail(2, 2)].concat(),
                vec![None],
            ),
            (
                "bswap",
                [r1, &[mov(2, 1), alu(0xdc, 2, 16)], &tail(2, 256)].concat(),
                vec![None],
            ),
            (
                "copy",
                [r1, &[mov(3, 6), reg(0xbf, 2, 3)], &tail(2, 6)].concat(),
                vec![s],
            ),
            (
                "add reg",
                [r1, &[mov(2, 1), mov(3, 2), reg(0x0f, 2, 3)], &tail(2, 3)].concat(),
                vec![None],
            ),
            (
                "sub reg",
                [r1, &[mov(2, 10), mov(3, 4), reg(0x1f, 2, 3)], &tail(2, 6)].concat(),
                vec![None],
            ),
            (
                "and reg",
                [r1, &[mov(2, 7), mov(3, 3), reg(0x5f, 2, 3)], &tail(2, 3)].concat(),
                vec![s],
            ),
            (
                "movsx",
                [r1, &[mov(3, 255), i(0xbf, 2, 3, 8, 0)], &tail(2, -1)].concat(),
                vec![None],
            ),
            // Trial 13 of 2026-12-23.
            (
                "movsx of 5",
                [r1, &[mov(3, 5), i(0xbf, 2, 3, 8, 0)], &tail(2, 5)].concat(),
                vec![s],
            ),
            (
                "movsx of 5, 32 bits",
                [r1, &[mov(3, 5), i(0xbf, 2, 3, 32, 0)], &tail(2, 5)].concat(),
                vec![s],
            ),
            (
                "movsx cuts to 8 bits",
                [r1, &[mov(3, 261), i(0xbf, 2, 3, 8, 0)], &tail(2, 5)].concat(),
                vec![s],
            ),
            (
                "movsx32 of 5",
                [r1, &[mov(3, 5), i(0xbc, 2, 3, 16, 0)], &tail(2, 5)].concat(),
                vec![s],
            ),
            (
                "movsx32 of a negative",
                [r1, &[mov(3, 255), i(0xbc, 2, 3, 8, 0)], &tail(2, 0)].concat(),
                vec![z],
            ),
            (
                "mov32 -1",
                [r1, &[alu(0xb4, 2, -1)], &tail(2, -1)].concat(),
                vec![z],
            ),
            (
                "add32",
                [r1, &[mov(2, 1), alu(0x04, 2, 2)], &tail(2, 3)].concat(),
                vec![s],
            ),
            (
                "add32 wraps",
                [r1, &[alu(0xb4, 2, -1), alu(0x04, 2, 1)], &tail(2, 0)].concat(),
                vec![s],
            ),
            (
                "and32",
                [r1, &[mov(2, -1), alu(0x54, 2, 3)], &tail(2, 3)].concat(),
                vec![s],
            ),
            (
                "mov32 reg",
                [r1, &[mov(3, -1), reg(0xbc, 2, 3)], &tail(2, -1)].concat(),
                vec![z],
            ),
            ("ld64", [r1, &ld64(2, 9), &tail(2, 9)].concat(), vec![s]),
            // The upper 32 bits.
            (
                "add past 32 bits",
                [r1, &[alu(0xb4, 2, -1), add(2, 1)], &tail(2, 0)].concat(),
                vec![None],
            ),
            (
                "64-bit -1",
                [r1, &[mov(2, -1)], &tail(2, -1)].concat(),
                vec![None],
            ),
            (
                "0x80000000",
                [r1, &[mov(2, 0x7fff_ffff), add(2, 1)], &tail(2, 0)].concat(),
                vec![z],
            ),
            (
                "0x40000000 twice",
                [r1, &[mov(2, 0x4000_0000), add(2, 0x4000_0000)], &tail(2, 0)].concat(),
                vec![z],
            ),
            (
                "ld64 wide",
                [r1, &ld64(2, 1 << 32), &tail(2, 0)].concat(),
                vec![None],
            ),
            (
                "its low half",
                [
                    r1,
                    &ld64(2, (1 << 32) | 5),
                    &[i(0x16, 2, 0, 1, 5), mov(9, 0), i(0x61, 0, 1, 0, 0), exit()],
                ]
                .concat(),
                vec![None],
            ),
            (
                "-5 plus 10",
                [r1, &[mov(2, -5), add(2, 10)], &tail(2, 5)].concat(),
                vec![s],
            ),
            (
                "0xffffffff and 3",
                [r1, &[alu(0xb4, 2, -1), alu(0x57, 2, 3)], &tail(2, 3)].concat(),
                vec![s],
            ),
            (
                "0xffffffff copied",
                [r1, &[alu(0xb4, 3, -1), reg(0xbf, 2, 3)], &tail(2, 0)].concat(),
                vec![z],
            ),
            (
                "0xffffffff minus 1",
                [r1, &[alu(0xb4, 2, -1), alu(0x17, 2, 1)], &tail(2, 0)].concat(),
                vec![z],
            ),
            (
                "0xffffffff plus 0",
                [r1, &[alu(0xb4, 2, -1), add(2, 0)], &tail(2, 0)].concat(),
                vec![z],
            ),
            // What else makes a register unknown.
            (
                "helper over R2",
                [&[mov(2, 1), helper()], r1, &tail(2, 1)].concat(),
                vec![None],
            ),
            (
                "helper keeps R6",
                [&[mov(6, 1), helper()], r1, &tail(6, 1)].concat(),
                vec![s],
            ),
            (
                "the stack",
                [
                    r1,
                    &[mov(2, 1), i(0x7b, 10, 2, -8, 0), i(0x79, 2, 10, -8, 0)],
                    &tail(2, 1),
                ]
                .concat(),
                vec![None],
            ),
            (
                "an and with 0",
                [
                    &[helper()],
                    r1,
                    &[reg(0xbf, 2, 0), alu(0x57, 2, 0)],
                    &tail(2, 0),
                ]
                .concat(),
                vec![s],
            ),
            (
                "a load-acquire",
                [r1, &[mov(2, 1), i(0xdb, 2, 10, -8, 0x100)], &tail(2, 1)].concat(),
                vec![None],
            ),
            (
                "an atomic add keeps its source",
                [r1, &[mov(2, 1), i(0xdb, 10, 2, -8, 0x00)], &tail(2, 1)].concat(),
                vec![s],
            ),
            (
                "a fetching add",
                [r1, &[mov(2, 1), i(0xdb, 10, 2, -8, 0x01)], &tail(2, 1)].concat(),
                vec![None],
            ),
            (
                "a compare-and-exchange",
                [
                    r1,
                    &[mov(0, 1), mov(2, 1), i(0xdb, 10, 2, -8, 0xf1)],
                    &tail(0, 1),
                ]
                .concat(),
                vec![None],
            ),
            (
                "a store-release",
                [r1, &[mov(2, 1), i(0xdb, 10, 2, -8, 0x110)], &tail(2, 1)].concat(),
                vec![s],
            ),
            (
                "a pointer",
                [r1, &[reg(0xbf, 2, 10)], &tail(2, 0)].concat(),
                vec![None],
            ),
            (
                "learned at a branch",
                [
                    &[helper()],
                    r1,
                    &[reg(0xbf, 2, 0), i(0x55, 2, 0, 2, 5)],
                    &tail(2, 5),
                ]
                .concat(),
                vec![None, None],
            ),
            (
                "after a loop",
                [
                    r1,
                    &[mov(2, 0), add(2, 1), i(0x55, 2, 0, -2, 3)],
                    &tail(2, 3),
                ]
                .concat(),
                vec![None, None],
            ),
            (
                "one way only",
                [
                    &[helper()],
                    r1,
                    &[mov(2, 1), i(0x15, 0, 0, 1, 0), mov(2, 2)],
                    &tail(2, 1),
                ]
                .concat(),
                vec![None, None],
            ),
            (
                "both ways alike",
                [
                    &[helper()],
                    r1,
                    &[mov(2, 1), i(0x15, 0, 0, 1, 0), mov(2, 1)],
                    &tail(2, 1),
                ]
                .concat(),
                vec![None, s],
            ),
            // The other kinds of jump, on R2 = 5.
            (
                "jgt",
                [
                    r1,
                    &[mov(2, 5), i(0x25, 2, 0, 1, 3)],
                    &[mov(9, 0), i(0x61, 0, 1, 0, 0), exit()],
                ]
                .concat(),
                vec![s],
            ),
            (
                "jsge",
                [
                    r1,
                    &[mov(2, 5), i(0x75, 2, 0, 1, 7)],
                    &[mov(9, 0), i(0x61, 0, 1, 0, 0), exit()],
                ]
                .concat(),
                vec![z],
            ),
            (
                "jset",
                [
                    r1,
                    &[mov(2, 5), i(0x45, 2, 0, 1, 4)],
                    &[mov(9, 0), i(0x61, 0, 1, 0, 0), exit()],
                ]
                .concat(),
                vec![s],
            ),
            (
                "jlt32",
                [
                    r1,
                    &[mov(2, 5), i(0xa6, 2, 0, 1, 9)],
                    &[mov(9, 0), i(0x61, 0, 1, 0, 0), exit()],
                ]
                .concat(),
                vec![s],
            ),
            (
                "jne",
                [
                    r1,
                    &[mov(2, 5), i(0x55, 2, 0, 1, 5)],
                    &[mov(9, 0), i(0x61, 0, 1, 0, 0), exit()],
                ]
                .concat(),
                vec![z],
            ),
            // Functions.
            (
                "a function keeps R6",
                [
                    &[mov(6, 1), local(5)],
                    r1,
                    &tail(6, 1),
                    &[mov(0, 0), exit()],
                ]
                .concat(),
                vec![s],
            ),
            (
                "its own R6",
                [
                    &[mov(6, 1), local(5)],
                    r1,
                    &tail(6, 1),
                    &[mov(6, 2), mov(0, 0), exit()],
                ]
                .concat(),
                vec![s],
            ),
            (
                "inside a function",
                [
                    &[mov(6, 1), local(2), mov(0, 0), exit()],
                    r1,
                    &[mov(2, 4)],
                    &tail(2, 4),
                ]
                .concat(),
                vec![s],
            ),
            (
                "a function's result",
                [&[local(5)], r1, &tail(0, 7), &[mov(0, 7), exit()]].concat(),
                vec![None],
            ),
            (
                "an argument",
                [&[mov(3, 4), local(2), mov(0, 0), exit()], r1, &tail(3, 4)].concat(),
                vec![None],
            ),
        ];
        for (name, insns, want) in rows {
            assert_eq!(&decided(insns), want, "{name}");
        }
    }
}
