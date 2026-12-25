//! The explanation Linux master's verifier writes after the line that says
//! why it refuses a program, at log level 1 (since 5ad746166341): its kind
//! and problem, the reason, where it is with the instructions around it,
//! and what to do. Here for the refusals of the program's shape, of what a
//! program may not use, and of some of a path's registers and memory, with
//! what the path did before (its causes, from
//! `bpf_verifier::history`); the others have none yet
//! (`docs/guide/limitations.md`).
//!
//! The instructions are written as master's log writes them (`(code)`
//! and then the operation, as `r1 += 8` or `if w2 s> 0x3 goto pc+1`),
//! from what the instruction is, decoded first into the [`Shape`] each
//! kind of line has.

use crate::bpf_lines::Source;
use crate::bpf_verifier::{Insn, helper_name};

/// Columns a paragraph's lines are cut to, with their indent.
const WIDTH: usize = 100;
/// The instructions written before and after the one a report is about.
const AROUND: usize = 2;
/// The most causes written: past it, the first and last halves.
const CAUSES: usize = 64;

/// What the verifier refused, for its explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Report {
    /// Its kind, which the heading names.
    pub(crate) kind: Kind,
    /// The problem, in the heading with its first letter in capitals.
    pub(crate) problem: String,
    /// Why, a paragraph.
    pub(crate) reason: String,
    /// The instruction it is at.
    pub(crate) at: usize,
    /// What the mark under it says, after "error: ".
    pub(crate) mark: String,
    /// What to do, a paragraph.
    pub(crate) suggestion: String,
    /// What the path did before that led to it, oldest first, for the
    /// refusals of a path's registers and memory; none for the others,
    /// which have no such part.
    pub(crate) causes: Option<Vec<Cause>>,
    /// How many of the path's oldest events are not kept, of every
    /// register, which the causal path says at its end.
    pub(crate) lost: usize,
    /// What is explained before this one, and how many bytes of the
    /// refusal's line are about that: the log has the two in turn.
    pub(crate) first: Option<(usize, Box<Report>)>,
}

/// One thing a path did that led to a refusal: the instruction, and what
/// the mark under it says (as "update: R1 changed from ... to ...").
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Cause {
    pub(crate) at: usize,
    pub(crate) mark: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Structure,
    Policy,
    RegisterType,
    Memory,
    Call,
}

impl Report {
    /// A refusal of the program's shape: the problem is also the mark.
    pub(crate) fn structure(
        at: usize,
        problem: &str,
        reason: String,
        suggestion: &'static str,
    ) -> Report {
        Report {
            kind: Kind::Structure,
            problem: problem.into(),
            reason,
            at,
            mark: problem.into(),
            suggestion: suggestion.into(),
            causes: None,
            lost: 0,
            first: None,
        }
    }

    /// Something the program may not do or use (`operation`), and why not.
    pub(crate) fn policy(
        at: usize,
        operation: &str,
        why: &str,
        suggestion: &'static str,
    ) -> Report {
        Report {
            kind: Kind::Policy,
            problem: "operation is not allowed".into(),
            reason: format!("The {operation} is not allowed: {why}."),
            at,
            mark: format!("policy check failed for {operation}"),
            suggestion: suggestion.into(),
            causes: None,
            lost: 0,
            first: None,
        }
    }

    /// The text the log gets after the reason's line, of a character for
    /// each byte.
    pub(crate) fn text(&self, insns: &[Insn], source: &Source) -> String {
        let kind = match self.kind {
            Kind::Structure => "Program Structure",
            Kind::Policy => "Policy",
            Kind::RegisterType => "Register Type Safety",
            Kind::Memory => "Memory Safety",
            Kind::Call => "Call Type Safety",
        };
        let mut problem = self.problem.chars();
        let capital: String = problem
            .next()
            .map(|c| c.to_ascii_uppercase())
            .into_iter()
            .collect();
        let mut out = format!(
            "\nVerification failed: {kind}: {capital}{}\n",
            problem.as_str()
        );
        out += "\nReason:\n";
        out += &wrapped("  ", "  ", &self.reason);
        out += "\nAt:\n";
        out += &place(insns, source, self.at, &format!("error: {}", self.mark));
        if let Some(causes) = &self.causes {
            out += "\nCausal path:\n";
            if causes.is_empty() {
                out += "  no retained diagnostic events on this path\n";
            }
            // Past [`CAUSES`], the first and last halves, and how many
            // between them are left out; each part after an empty line.
            let left_out = causes.len().saturating_sub(CAUSES);
            let (first, last) = if left_out > 0 {
                causes.split_at(CAUSES / 2)
            } else {
                (&causes[..], &causes[causes.len()..])
            };
            let last = &last[left_out..];
            let mut parts: Vec<String> = first
                .iter()
                .map(|cause| place(insns, source, cause.at, &cause.mark))
                .collect();
            if left_out > 0 {
                parts.push(format!(
                    "  {left_out} intermediate causal-history events omitted\n"
                ));
            }
            parts.extend(
                last.iter()
                    .map(|cause| place(insns, source, cause.at, &cause.mark)),
            );
            out += &parts.join("\n");
            // Right after the last event, with no empty line.
            if self.lost > 0 {
                let s = if self.lost == 1 { "" } else { "s" };
                out += &format!(
                    "  {} older causal-history event{s} not retained because diagnostic event \
                     storage reached capacity\n",
                    self.lost
                );
            }
        }
        out += "\nSuggestion:\n";
        out += &wrapped("  ", "  ", &self.suggestion);
        out += "\n";
        out
    }
}

/// Where the instruction at `at` is, with what `mark` says under it, and
/// the instructions around it.
fn place(insns: &[Insn], source: &Source, at: usize, mark: &str) -> String {
    source.place(at, |under| {
        // Without a line of the source, as for one with a number of 1 digit.
        let (digits, indent) = under.unwrap_or((0, 0));
        let margin = " ".repeat(if under.is_some() { digits + 7 } else { 7 });
        let within = " ".repeat(indent);
        wrapped(
            &format!("{margin}| {within}^-- "),
            &format!("{margin}| {within}    "),
            mark,
        )
    }) + &around(insns, at)
}

/// The instructions [`AROUND`] slots before and after `at`, with it
/// marked: a `BPF_LD_IMM64`'s second half takes a slot and writes no line.
fn around(insns: &[Insn], at: usize) -> String {
    let mut out = "  Instruction context:\n".to_owned();
    let digits = insns.len().saturating_sub(1).to_string().len();
    for i in at.saturating_sub(AROUND)..=at + AROUND {
        if let Some(line) = line(insns, i) {
            let marker = if i == at { ">>> " } else { "    " };
            out += &format!("  {marker}{i:>digits$} | {line}\n");
        }
    }
    out
}

/// `text` in lines of at most [`WIDTH`] columns with their prefix, the
/// first's `first`: each cut at its last space, unless a word is longer
/// than a line, and the spaces where it was cut left out.
fn wrapped(first: &str, next: &str, text: &str) -> String {
    let mut out = String::new();
    let mut prefix = first;
    let mut rest = text.as_bytes();
    while !rest.is_empty() {
        let room = WIDTH.saturating_sub(prefix.len()).max(1);
        let mut len = 0;
        let mut space = None;
        while len < rest.len() && rest[len] != b'\n' && len < room {
            if rest[len] == b' ' {
                space = Some(len);
            }
            len += 1;
        }
        if len < rest.len()
            && !matches!(rest[len], b'\n' | b' ')
            && let Some(space) = space.filter(|&s| s > 0)
        {
            len = space;
        }
        out += prefix;
        out += &String::from_utf8_lossy(&rest[..len]);
        out += "\n";
        rest = &rest[len..];
        while let [b' ', more @ ..] = rest {
            rest = more;
        }
        if let [b'\n', more @ ..] = rest {
            rest = more;
        }
        prefix = next;
    }
    out
}

/// Instruction `i` as the log writes it, or none for one past the
/// program, the half after a `BPF_LD_IMM64` (an instruction after one with
/// its code, whatever it is), and a `BPF_LD_IMM64` with no half after it.
pub(crate) fn line(insns: &[Insn], i: usize) -> Option<String> {
    let insn = *insns.get(i)?;
    if i > 0 && insns[i - 1].code == LD_IMM64 {
        return None;
    }
    let next = insns.get(i + 1).copied();
    if insn.code == LD_IMM64 && next.is_none() {
        return None;
    }
    Some(match Shape::of(insn, next) {
        Shape::Unknown { what } => format!("BUG_{what}{:02x}", insn.code),
        shape => format!("({:02x}) {shape}", insn.code),
    })
}

const LD_IMM64: u8 = 0x18;

/// The kinds of line, with what each one writes.
enum Shape {
    /// `dst op= src` or `dst op= imm`, 32 bits (`w`) or 64 (`r`).
    Arithmetic {
        wide: bool,
        dst: u8,
        op: Option<&'static str>,
        operand: Operand,
    },
    Negate {
        wide: bool,
        dst: u8,
    },
    /// A byte swap: `be16`, `le32` or, of 64-bit code, `bswap64`.
    Swap {
        dst: u8,
        how: &'static str,
        bits: i32,
    },
    AddressSpaceCast {
        dst: u8,
        src: u8,
        imm: i32,
    },
    PerCpuAddress {
        dst: u8,
        src: u8,
    },
    Store {
        size: &'static str,
        dst: u8,
        off: i16,
        value: StoreValue,
    },
    Atomic {
        probe: bool,
        size: u8,
        dst: u8,
        src: u8,
        off: i16,
        imm: i32,
    },
    NoSpec,
    Load {
        dst: u8,
        size: &'static str,
        src: u8,
        off: i16,
    },
    Packet {
        size: &'static str,
        index: Option<u8>,
        imm: i32,
    },
    Immediate {
        dst: u8,
        value: u64,
    },
    Call {
        name: String,
        imm: i32,
    },
    CallFunction {
        imm: i32,
    },
    CallRegister {
        dst: u8,
    },
    /// `goto`, `gotol`, `may_goto` and `unwind_goto`, with how far.
    Jump {
        word: &'static str,
        by: i32,
    },
    JumpRegister {
        dst: u8,
    },
    Exit {
        unwind: bool,
    },
    Branch {
        wide: bool,
        dst: u8,
        op: Option<&'static str>,
        operand: Operand,
        off: i16,
    },
    /// An instruction of no known form: `BUG_` and what it is.
    Unknown {
        what: &'static str,
    },
}

enum Operand {
    Register { cast: &'static str, src: u8 },
    Constant(i32),
}

enum StoreValue {
    Register(u8),
    Constant(i32),
}

/// The width of a load or store, as its size bits give it.
fn unsigned(code: u8) -> &'static str {
    ["u32", "u16", "u8", "u64"][usize::from(code >> 3 & 3)]
}

fn alu_op(op: u8) -> Option<&'static str> {
    let ops = [
        "+=", "-=", "*=", "/=", "|=", "&=", "<<=", ">>=", "neg", "%=", "^=", "=", "s>>=", "endian",
    ];
    ops.get(usize::from(op >> 4)).copied()
}

fn jump_op(op: u8) -> Option<&'static str> {
    let ops = [
        "jmp", "==", ">", ">=", "&", "!=", "s>", "s>=", "call", "exit", "<", "<=", "s<", "s<=",
    ];
    ops.get(usize::from(op >> 4)).copied()
}

impl Shape {
    fn of(insn: Insn, next: Option<Insn>) -> Shape {
        let Insn {
            code,
            dst,
            src,
            off,
            imm,
        } = insn;
        let class = code & 7;
        let op = code & 0xf0;
        let from_register = code & 8 != 0;
        let mode = code & 0xe0;
        match class {
            // BPF_ALU and BPF_ALU64.
            4 | 7 => {
                let wide = class == 7;
                if op == 0xd0 {
                    return match (wide, from_register) {
                        (true, _) => Shape::Swap {
                            dst,
                            how: "bswap",
                            bits: imm,
                        },
                        (false, true) => Shape::Swap {
                            dst,
                            how: "be",
                            bits: imm,
                        },
                        (false, false) => Shape::Swap {
                            dst,
                            how: "le",
                            bits: imm,
                        },
                    };
                }
                if op == 0x80 {
                    return Shape::Negate { wide, dst };
                }
                if code == 0xbf && off == 1 {
                    return Shape::AddressSpaceCast { dst, src, imm };
                }
                if code == 0xbf && off == -1 {
                    return Shape::PerCpuAddress { dst, src };
                }
                let signed = matches!(op, 0x30 | 0x90) && off == 1;
                let op_text = match (signed, op) {
                    (true, 0x30) => Some("s/="),
                    (true, _) => Some("s%="),
                    _ => alu_op(op),
                };
                let operand = if from_register {
                    let cast = match (op, off) {
                        (0xb0, 8) => "(s8)",
                        (0xb0, 16) => "(s16)",
                        (0xb0, 32) => "(s32)",
                        _ => "",
                    };
                    Operand::Register { cast, src }
                } else {
                    Operand::Constant(imm)
                };
                Shape::Arithmetic {
                    wide,
                    dst,
                    op: op_text,
                    operand,
                }
            }
            // BPF_STX.
            3 => match mode {
                0x60 => Shape::Store {
                    size: unsigned(code),
                    dst,
                    off,
                    value: StoreValue::Register(src),
                },
                0xc0 | 0xe0 if ATOMICS.contains(&imm) => Shape::Atomic {
                    probe: mode == 0xe0,
                    size: code,
                    dst,
                    src,
                    off,
                    imm,
                },
                _ => Shape::Unknown { what: "" },
            },
            // BPF_ST.
            2 => match mode {
                0x60 => Shape::Store {
                    size: unsigned(code),
                    dst,
                    off,
                    value: StoreValue::Constant(imm),
                },
                0xc0 => Shape::NoSpec,
                _ => Shape::Unknown { what: "st_" },
            },
            // BPF_LDX: BPF_MEM, and BPF_MEMSX but of 64 bits.
            1 => match (mode, code & 0x18) {
                (0x60, _) => Shape::Load {
                    dst,
                    size: unsigned(code),
                    src,
                    off,
                },
                (0x80, 0x18) => Shape::Unknown { what: "ldx_" },
                (0x80, size) => Shape::Load {
                    dst,
                    size: ["s32", "s16", "s8"][usize::from(size >> 3)],
                    src,
                    off,
                },
                _ => Shape::Unknown { what: "ldx_" },
            },
            // BPF_LD.
            0 => match mode {
                0x20 => Shape::Packet {
                    size: unsigned(code),
                    index: None,
                    imm,
                },
                0x40 => Shape::Packet {
                    size: unsigned(code),
                    index: Some(src),
                    imm,
                },
                0x00 if code & 0x18 == 0x18 => {
                    let high = next.map_or(0, |n| n.imm as u32);
                    Shape::Immediate {
                        dst,
                        value: u64::from(high) << 32 | u64::from(imm as u32),
                    }
                }
                _ => Shape::Unknown { what: "ld_" },
            },
            // BPF_JMP and BPF_JMP32.
            _ => {
                let wide = class == 5;
                if op == 0x80 {
                    return if from_register {
                        Shape::CallRegister { dst }
                    } else if src == 1 {
                        Shape::CallFunction { imm }
                    } else {
                        let name = match src {
                            0 => helper_name(imm).map(|n| format!("bpf_{n}")),
                            // A kfunc's name is in the kernel's BTF, which
                            // there is none of.
                            2 => Some("<error>".to_owned()),
                            _ => None,
                        };
                        Shape::Call {
                            name: name.unwrap_or_else(|| "unknown".into()),
                            imm,
                        }
                    };
                }
                match (code, src) {
                    (0x05, _) => {
                        return Shape::Jump {
                            word: "goto",
                            by: off.into(),
                        };
                    }
                    (0x0d, _) => return Shape::JumpRegister { dst },
                    (0xe5, 0) => {
                        return Shape::Jump {
                            word: "may_goto",
                            by: off.into(),
                        };
                    }
                    (0xe5, 1) => {
                        return Shape::Jump {
                            word: "unwind_goto",
                            by: off.into(),
                        };
                    }
                    (0x06, _) => {
                        return Shape::Jump {
                            word: "gotol",
                            by: imm,
                        };
                    }
                    (0x95, _) => return Shape::Exit { unwind: src == 1 },
                    _ => {}
                }
                let operand = if from_register {
                    Operand::Register { cast: "", src }
                } else {
                    Operand::Constant(imm)
                };
                Shape::Branch {
                    wide,
                    dst,
                    op: jump_op(op),
                    operand,
                    off,
                }
            }
        }
    }
}

/// `r` for 64 bits, `w` for 32.
fn reg(wide: bool) -> char {
    if wide { 'r' } else { 'w' }
}

/// What a NULL string is written as.
fn or_null(s: Option<&'static str>) -> &'static str {
    s.unwrap_or("(null)")
}

impl std::fmt::Display for Shape {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Shape::Arithmetic {
                wide,
                dst,
                op,
                ref operand,
            } => {
                write!(f, "{}{dst} {} ", reg(wide), or_null(op))?;
                match *operand {
                    Operand::Register { cast, src } => write!(f, "{cast}{}{src}", reg(wide)),
                    Operand::Constant(imm) => write!(f, "{imm}"),
                }
            }
            Shape::Negate { wide, dst } => write!(f, "{0}{dst} = -{0}{dst}", reg(wide)),
            Shape::Swap { dst, how, bits } => write!(f, "r{dst} = {how}{bits} r{dst}"),
            Shape::AddressSpaceCast { dst, src, imm } => write!(
                f,
                "r{dst} = addr_space_cast(r{src}, {}, {})",
                (imm as u32) >> 16,
                imm as u16
            ),
            Shape::PerCpuAddress { dst, src } => write!(f, "r{dst} = &(void __percpu *)(r{src})"),
            Shape::Store {
                size,
                dst,
                off,
                ref value,
            } => {
                write!(f, "*({size} *)(r{dst} {off:+}) = ")?;
                match *value {
                    StoreValue::Register(src) => write!(f, "r{src}"),
                    StoreValue::Constant(imm) => write!(f, "{imm}"),
                }
            }
            Shape::Atomic {
                probe,
                size,
                dst,
                src,
                off,
                imm,
            } => atomic(f, probe, size, dst, src, off, imm),
            Shape::NoSpec => f.write_str("nospec"),
            Shape::Load {
                dst,
                size,
                src,
                off,
            } => write!(f, "r{dst} = *({size} *)(r{src} {off:+})"),
            Shape::Packet {
                size,
                index: None,
                imm,
            } => write!(f, "r0 = *({size} *)skb[{imm}]"),
            Shape::Packet {
                size,
                index: Some(src),
                imm,
            } => {
                write!(f, "r0 = *({size} *)skb[r{src} + {imm}]")
            }
            Shape::Immediate { dst, value } => write!(f, "r{dst} = {value:#x}"),
            Shape::Call { ref name, imm } => write!(f, "call {name}#{imm}"),
            Shape::CallFunction { imm } => write!(f, "call pc{imm:+}"),
            Shape::CallRegister { dst } => write!(f, "callx r{dst}"),
            Shape::Jump { word, by } => write!(f, "{word} pc{by:+}"),
            Shape::JumpRegister { dst } => write!(f, "gotox r{dst}"),
            Shape::Exit { unwind } => f.write_str(if unwind { "unwind_exit" } else { "exit" }),
            Shape::Branch {
                wide,
                dst,
                op,
                ref operand,
                off,
            } => {
                write!(f, "if {}{dst} {} ", reg(wide), or_null(op))?;
                match *operand {
                    Operand::Register { src, .. } => write!(f, "{}{src}", reg(wide))?,
                    Operand::Constant(imm) => write!(f, "{:#x}", imm as u32)?,
                }
                write!(f, " goto pc{off:+}")
            }
            // Written by `line`, with no code before it.
            Shape::Unknown { .. } => Ok(()),
        }
    }
}

/// An atomic operation, by its `imm`: one whose old value is not kept
/// (`lock`), one that fetches it, an exchange, a compare-and-exchange, a
/// load-acquire and a store-release; of no other `imm`, `BUG_`.
fn atomic(
    f: &mut std::fmt::Formatter<'_>,
    probe: bool,
    code: u8,
    dst: u8,
    src: u8,
    off: i16,
    imm: i32,
) -> std::fmt::Result {
    let size = unsigned(code);
    let bits = if code & 0x18 == 0x18 { "64" } else { "" };
    let probe = if probe { "probe " } else { "" };
    let named = |op: i32| match op {
        0x00 => Some("add"),
        0x50 => Some("and"),
        0x40 => Some("or"),
        0xa0 => Some("xor"),
        _ => None,
    };
    match imm {
        0x00 | 0x50 | 0x40 | 0xa0 => write!(
            f,
            "{probe}lock *({size} *)(r{dst} {off:+}) {} r{src}",
            or_null(alu_op(imm as u8))
        ),
        0x01 | 0x51 | 0x41 | 0xa1 => write!(
            f,
            "{probe}r{src} = atomic{bits}_fetch_{}(({size} *)(r{dst} {off:+}), r{src})",
            or_null(named(imm & !1))
        ),
        0xf1 => write!(
            f,
            "{probe}r0 = atomic{bits}_cmpxchg(({size} *)(r{dst} {off:+}), r0, r{src})"
        ),
        0xe1 => write!(
            f,
            "{probe}r{src} = atomic{bits}_xchg(({size} *)(r{dst} {off:+}), r{src})"
        ),
        0x100 => write!(
            f,
            "{probe}r{dst} = load_acquire(({size} *)(r{src} {off:+}))"
        ),
        0x110 => write!(
            f,
            "{probe}store_release(({size} *)(r{dst} {off:+}), r{src})"
        ),
        _ => unreachable!("Shape::of keeps the others BUG_"),
    }
}

/// The `imm` of each atomic operation a line is written for.
const ATOMICS: [i32; 12] = [
    0x00, 0x50, 0x40, 0xa0, 0x01, 0x51, 0x41, 0xa1, 0xf1, 0xe1, 0x100, 0x110,
];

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

    /// One instruction alone, as its line.
    fn one(insn: Insn) -> String {
        line(&[insn, i(0x95, 0, 0, 0, 0)], 0).unwrap()
    }

    /// Each kind of line, by the instruction that gives it.
    #[test]
    fn each_instruction_is_written_as_master_writes_it() {
        let rows = [
            // Arithmetic, 64 and 32 bits, of a constant and a register.
            (i(0x07, 1, 0, 0, 8), "(07) r1 += 8"),
            (i(0x04, 1, 0, 0, -8), "(04) w1 += -8"),
            (i(0x1f, 2, 3, 0, 0), "(1f) r2 -= r3"),
            (i(0x2c, 2, 3, 0, 0), "(2c) w2 *= w3"),
            (i(0x37, 0, 0, 0, 2), "(37) r0 /= 2"),
            (i(0x37, 0, 0, 1, 2), "(37) r0 s/= 2"),
            (i(0x9f, 0, 4, 1, 0), "(9f) r0 s%= r4"),
            (i(0x97, 0, 0, 0, 3), "(97) r0 %= 3"),
            (i(0x47, 0, 0, 0, 1), "(47) r0 |= 1"),
            (i(0x57, 0, 0, 0, 7), "(57) r0 &= 7"),
            (i(0x67, 0, 0, 0, 1), "(67) r0 <<= 1"),
            (i(0x77, 0, 0, 0, 1), "(77) r0 >>= 1"),
            (i(0xa7, 0, 0, 0, 1), "(a7) r0 ^= 1"),
            (i(0xc7, 0, 0, 0, 1), "(c7) r0 s>>= 1"),
            (i(0xb7, 0, 0, 0, 0), "(b7) r0 = 0"),
            (i(0xbf, 6, 1, 0, 0), "(bf) r6 = r1"),
            (i(0xbc, 6, 1, 0, 0), "(bc) w6 = w1"),
            (i(0xbf, 6, 1, 8, 0), "(bf) r6 = (s8)r1"),
            (i(0xbc, 6, 1, 16, 0), "(bc) w6 = (s16)w1"),
            (i(0xbf, 6, 1, 32, 0), "(bf) r6 = (s32)r1"),
            (
                i(0xbf, 6, 1, 1, 0x10002),
                "(bf) r6 = addr_space_cast(r1, 1, 2)",
            ),
            (i(0xbf, 6, 1, -1, 0), "(bf) r6 = &(void __percpu *)(r1)"),
            (i(0x87, 3, 0, 0, 0), "(87) r3 = -r3"),
            (i(0x84, 3, 0, 0, 0), "(84) w3 = -w3"),
            (i(0xd4, 3, 0, 0, 16), "(d4) r3 = le16 r3"),
            (i(0xdc, 3, 0, 0, 32), "(dc) r3 = be32 r3"),
            (i(0xd7, 3, 0, 0, 64), "(d7) r3 = bswap64 r3"),
            // Codes with no operator: the string is NULL.
            (i(0xe7, 0, 0, 0, 1), "(e7) r0 (null) 1"),
            (i(0xfc, 0, 1, 0, 0), "(fc) w0 (null) w1"),
            // Stores, of a register and a constant; the offset's sign.
            (i(0x7b, 10, 1, -8, 0), "(7b) *(u64 *)(r10 -8) = r1"),
            (i(0x63, 10, 1, 0, 0), "(63) *(u32 *)(r10 +0) = r1"),
            (i(0x6b, 2, 1, 4, 0), "(6b) *(u16 *)(r2 +4) = r1"),
            (i(0x72, 10, 0, -1, -3), "(72) *(u8 *)(r10 -1) = -3"),
            (i(0xc2, 0, 0, 0, 0), "(c2) nospec"),
            (i(0x82, 0, 0, 0, 0), "BUG_st_82"),
            (i(0x23, 0, 0, 0, 0), "BUG_23"),
            // Atomics.
            (i(0xdb, 10, 1, -8, 0x00), "(db) lock *(u64 *)(r10 -8) += r1"),
            (i(0xc3, 10, 1, -8, 0x50), "(c3) lock *(u32 *)(r10 -8) &= r1"),
            (i(0xc3, 10, 1, -8, 0x40), "(c3) lock *(u32 *)(r10 -8) |= r1"),
            (i(0xc3, 10, 1, -8, 0xa0), "(c3) lock *(u32 *)(r10 -8) ^= r1"),
            (
                i(0xdb, 10, 2, -8, 0x01),
                "(db) r2 = atomic64_fetch_add((u64 *)(r10 -8), r2)",
            ),
            (
                i(0xc3, 10, 2, -8, 0xa1),
                "(c3) r2 = atomic_fetch_xor((u32 *)(r10 -8), r2)",
            ),
            (
                i(0xdb, 10, 2, -8, 0xf1),
                "(db) r0 = atomic64_cmpxchg((u64 *)(r10 -8), r0, r2)",
            ),
            (
                i(0xc3, 10, 2, -8, 0xe1),
                "(c3) r2 = atomic_xchg((u32 *)(r10 -8), r2)",
            ),
            (
                i(0xd3, 2, 10, -8, 0x100),
                "(d3) r2 = load_acquire((u8 *)(r10 -8))",
            ),
            (
                i(0xdb, 10, 2, -8, 0x110),
                "(db) store_release((u64 *)(r10 -8), r2)",
            ),
            (
                i(0xfb, 10, 1, -8, 0x00),
                "(fb) probe lock *(u64 *)(r10 -8) += r1",
            ),
            (i(0xdb, 10, 1, -8, 0x02), "BUG_db"),
            // Loads, sign-extending too.
            (i(0x61, 0, 1, 0, 0), "(61) r0 = *(u32 *)(r1 +0)"),
            (i(0x79, 0, 10, -16, 0), "(79) r0 = *(u64 *)(r10 -16)"),
            (i(0x91, 0, 10, -1, 0), "(91) r0 = *(s8 *)(r10 -1)"),
            (i(0x89, 0, 10, -2, 0), "(89) r0 = *(s16 *)(r10 -2)"),
            (i(0x81, 0, 10, -4, 0), "(81) r0 = *(s32 *)(r10 -4)"),
            (i(0x99, 0, 10, -8, 0), "BUG_ldx_99"),
            (i(0x21, 0, 10, 0, 0), "BUG_ldx_21"),
            // Packet loads.
            (i(0x30, 0, 0, 0, 12), "(30) r0 = *(u8 *)skb[12]"),
            (i(0x28, 0, 0, 0, -1), "(28) r0 = *(u16 *)skb[-1]"),
            (i(0x40, 0, 7, 0, 3), "(40) r0 = *(u32 *)skb[r7 + 3]"),
            (i(0x00, 0, 0, 0, 0), "BUG_ld_00"),
            // Calls.
            (i(0x85, 0, 0, 0, 1), "(85) call bpf_map_lookup_elem#1"),
            (i(0x85, 0, 0, 0, 0), "(85) call bpf_unspec#0"),
            (i(0x85, 0, 0, 0, 212), "(85) call unknown#212"),
            (i(0x85, 0, 0, 0, -1), "(85) call unknown#-1"),
            (i(0x85, 0, 3, 0, 1), "(85) call unknown#1"),
            (i(0x85, 0, 1, 0, 3), "(85) call pc+3"),
            (i(0x85, 0, 1, 0, -4), "(85) call pc-4"),
            (i(0x8d, 2, 0, 0, 0), "(8d) callx r2"),
            (i(0x86, 0, 0, 0, 7), "(86) call bpf_get_prandom_u32#7"),
            // Jumps.
            (i(0x05, 0, 0, 2, 0), "(05) goto pc+2"),
            (i(0x05, 0, 0, -1, 0), "(05) goto pc-1"),
            (i(0x05, 0, 0, 0, 0), "(05) goto pc+0"),
            (i(0x06, 0, 0, 0, -3), "(06) gotol pc-3"),
            (i(0x0d, 4, 0, 0, 0), "(0d) gotox r4"),
            (i(0xe5, 0, 0, 1, 0), "(e5) may_goto pc+1"),
            (i(0xe5, 0, 1, 1, 0), "(e5) unwind_goto pc+1"),
            (i(0xe5, 0, 2, 1, 0), "(e5) if r0 (null) 0x0 goto pc+1"),
            (i(0x95, 0, 0, 0, 0), "(95) exit"),
            (i(0x95, 0, 1, 0, 0), "(95) unwind_exit"),
            (i(0x96, 0, 0, 0, 0), "(96) if w0 exit 0x0 goto pc+0"),
            (i(0x15, 1, 0, 2, 0), "(15) if r1 == 0x0 goto pc+2"),
            (i(0x16, 1, 0, -2, -2), "(16) if w1 == 0xfffffffe goto pc-2"),
            (i(0x1d, 1, 2, 1, 0), "(1d) if r1 == r2 goto pc+1"),
            (i(0x25, 1, 0, 1, 9), "(25) if r1 > 0x9 goto pc+1"),
            (i(0x35, 1, 0, 1, 9), "(35) if r1 >= 0x9 goto pc+1"),
            (i(0x45, 1, 0, 1, 9), "(45) if r1 & 0x9 goto pc+1"),
            (i(0x55, 1, 0, 1, 9), "(55) if r1 != 0x9 goto pc+1"),
            (i(0x65, 1, 0, 1, 9), "(65) if r1 s> 0x9 goto pc+1"),
            (i(0x75, 1, 0, 1, 9), "(75) if r1 s>= 0x9 goto pc+1"),
            (i(0xa5, 1, 0, 1, 9), "(a5) if r1 < 0x9 goto pc+1"),
            (i(0xb5, 1, 0, 1, 9), "(b5) if r1 <= 0x9 goto pc+1"),
            (i(0xc6, 1, 0, 1, 9), "(c6) if w1 s< 0x9 goto pc+1"),
            (i(0xde, 1, 2, 1, 0), "(de) if w1 s<= w2 goto pc+1"),
            (i(0x0e, 1, 2, 1, 0), "(0e) if w1 jmp w2 goto pc+1"),
            (i(0xf5, 1, 0, 1, 0), "(f5) if r1 (null) 0x0 goto pc+1"),
        ];
        for (insn, text) in rows {
            assert_eq!(one(insn), text, "{insn:?}");
        }
    }

    /// A `BPF_LD_IMM64` is one line of its two halves; the half after it,
    /// or any instruction after one with its code, has none, nor has one
    /// with no half after it, nor one past the program.
    #[test]
    fn a_wide_load_is_one_line() {
        let p = [
            i(0x18, 1, 0, 0, -1),
            i(0, 0, 0, 0, 0x1234),
            i(0x18, 2, 1, 0, 5),
            i(0, 0, 0, 0, 0),
            i(0x95, 0, 0, 0, 0),
            i(0x18, 3, 0, 0, 1),
        ];
        assert_eq!(line(&p, 0).as_deref(), Some("(18) r1 = 0x1234ffffffff"));
        assert_eq!(line(&p, 1), None);
        // A map's: its number, as the loader may see pointers.
        assert_eq!(line(&p, 2).as_deref(), Some("(18) r2 = 0x5"));
        assert_eq!(line(&p, 3), None);
        assert_eq!(line(&p, 4).as_deref(), Some("(95) exit"));
        assert_eq!(line(&p, 5), None);
        assert_eq!(line(&p, 6), None);
        let zero = [i(0x18, 0, 0, 0, 0), i(0, 0, 0, 0, 0), i(0x95, 0, 0, 0, 0)];
        assert_eq!(line(&zero, 0).as_deref(), Some("(18) r0 = 0x0"));
    }

    /// Paragraphs are cut at the last space before column 100, with the
    /// spaces where they are cut left out, and a word longer than a line
    /// is cut where the line ends.
    #[test]
    fn paragraphs_are_cut_at_spaces() {
        let words = "word ".repeat(30);
        let cut = wrapped("  ", "  ", words.trim_end());
        let lines: Vec<&str> = cut.lines().collect();
        assert_eq!(lines[0], format!("  {}", "word ".repeat(18) + "word"));
        assert_eq!(lines[1], format!("  {}", "word ".repeat(10) + "word"));
        assert_eq!(lines.len(), 2);
        let long = "x".repeat(120);
        assert_eq!(
            wrapped("  ", "> ", &long),
            format!("  {}\n> {}\n", "x".repeat(98), "x".repeat(22))
        );
        assert_eq!(wrapped("  ", "  ", "a\nb"), "  a\n  b\n");
    }
}
