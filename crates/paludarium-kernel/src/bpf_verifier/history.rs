//! What master's explanation of a refused path names: what the path did to
//! its registers and which way it went at each branch, and what the
//! refusal was about. Written from master's output at log level 1, not
//! from how master keeps it.

use super::unread::{Mask, atomic_target};
use super::{Insn, Ptr, REGS, Reg, Scalar, alu, class, helper_name, jmp, mode};
use crate::bpf_explain::{Cause, Kind, Report};
use std::hash::{Hash, Hasher};
use std::rc::Rc;

/// The most events of a path, of every register, that master keeps for an
/// explanation: past it, the oldest are left out.
const KEPT: usize = 441_505;

/// What a path did, newest first. It is no part of the path's state: two
/// states that differ only in it are the same, to the memo too.
#[derive(Clone, Default)]
pub(super) struct History(Option<Rc<Happened>>);

pub(super) struct Happened {
    at: usize,
    what: Event,
    /// How many events the path has had, this one too; where a function
    /// began is none.
    count: usize,
    before: History,
}

#[derive(Clone, Copy)]
pub(super) enum Event {
    /// A register's value became one described otherwise, from what.
    Update {
        reg: u8,
        old: Reg,
        new: Reg,
        from: From,
    },
    /// A helper's call left a caller-saved register unreadable.
    Invalidated { reg: u8, old: Reg },
    /// The way a conditional jump went: to its target, or on.
    Branch { taken: bool },
    /// A function began, called from the frame below: a mark for the walk
    /// back, not counted among the events kept.
    Entered,
    /// A function returned to the frame below, whose R0 became this.
    Returned(Reg),
}

/// What a register's new value came from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum From {
    /// A move of another register's.
    Copy(u8),
    /// Something that does not read the old one: a constant, a load, a
    /// call's result.
    Fresh,
    /// An operation on the old one.
    Changed,
}

/// Which registers, a bit for each, master has forgotten the value of
/// since the current frame last wrote them ([`super::unread`]): it names an
/// uninitialized value as the one before the next write. No part of the
/// path's state.
#[derive(Clone, Copy, Default)]
pub(super) struct Forgotten(pub(super) Mask);

impl PartialEq for Forgotten {
    fn eq(&self, _: &Forgotten) -> bool {
        true
    }
}

impl Eq for Forgotten {}

impl Hash for Forgotten {
    fn hash<H: Hasher>(&self, _: &mut H) {}
}

impl PartialEq for History {
    fn eq(&self, _: &History) -> bool {
        true
    }
}

impl Eq for History {}

impl Hash for History {
    fn hash<H: Hasher>(&self, _: &mut H) {}
}

impl Drop for History {
    // One at a time, so that a long path's history needs no deep stack.
    fn drop(&mut self) {
        let mut next = self.0.take();
        while let Some(node) = next {
            next = match Rc::try_unwrap(node) {
                Ok(mut happened) => happened.before.0.take(),
                Err(_) => None,
            };
        }
    }
}

impl History {
    pub(super) fn push(&mut self, at: usize, what: Event) {
        let before = std::mem::take(self);
        let count = before.count() + usize::from(!matches!(what, Event::Entered));
        *self = History(Some(Rc::new(Happened {
            at,
            what,
            count,
            before,
        })));
    }

    /// How many events the path has had.
    fn count(&self) -> usize {
        self.0.as_ref().map_or(0, |h| h.count)
    }

    /// How many of the path's oldest events are not kept.
    fn lost(&self) -> usize {
        self.count().saturating_sub(KEPT)
    }

    fn newest_first(&self) -> impl Iterator<Item = &Happened> {
        std::iter::successors(self.0.as_deref(), |h| h.before.0.as_deref())
    }

    /// What instruction `at` did to the registers, from `before` to `now`:
    /// a helper's call or a `BPF_LD_ABS` that left one unreadable
    /// invalidated it; the register it gives a value is updated, even to
    /// the value it held; and so is another it describes otherwise.
    pub(super) fn record(
        &mut self,
        at: usize,
        insn: Insn,
        before: &[Reg; REGS],
        now: &[Reg; REGS],
        forgotten: &mut Forgotten,
    ) {
        let given = gives(insn);
        for reg in 0..REGS {
            let (old, new) = (before[reg], now[reg]);
            let reg = reg as u8;
            let given = given.filter(|&(to, _)| to == reg);
            if old == new && given.is_none() {
                continue;
            }
            let bit = 1 << reg;
            let old = if insn.ldimm64() || fetches(insn) && given.is_some() {
                // Described as writing over any value.
                super::UNKNOWN
            } else if forgotten.0 & bit != 0 {
                Reg::NotInit
            } else {
                old
            };
            forgotten.0 &= !bit;
            if new == Reg::NotInit {
                if old != Reg::NotInit {
                    self.push(at, Event::Invalidated { reg, old });
                }
            } else if given.is_some() || describe(old) != describe(new) {
                let from = given.map_or(From::Changed, |(_, from)| from);
                self.push(
                    at,
                    Event::Update {
                        reg,
                        old,
                        new,
                        from,
                    },
                );
            }
        }
    }

    /// What led to a refusal about register `reg`, oldest first: walked
    /// back, every branch the path took, in the functions called too, and
    /// what happened to `reg`, whose history goes on from a move in the
    /// register it copied and from a function's result in its R0, and ends
    /// at a value that did not read the one before it, where the function
    /// began, or at the oldest event kept.
    fn causes(&self, reg: u8) -> Vec<Cause> {
        let mut tracked = reg;
        let mut causes: Vec<Cause> = Vec::new();
        let mut ended = false;
        let lost = self.lost();
        // How many calls further in than the function whose register is
        // walked.
        let mut inside = 0usize;
        for happened in self.newest_first() {
            if ended || happened.count <= lost {
                break;
            }
            let mark = match happened.what {
                Event::Branch { taken: true } => {
                    "branch: took the true branch of this conditional, goto followed".to_owned()
                }
                Event::Branch { taken: false } => {
                    "branch: took the false branch of this conditional, goto not followed"
                        .to_owned()
                }
                Event::Update {
                    reg,
                    old,
                    new,
                    from,
                } if inside == 0 && reg == tracked => {
                    match from {
                        From::Copy(source) => tracked = source,
                        From::Fresh => ended = true,
                        From::Changed => {}
                    }
                    format!(
                        "update: R{reg} changed from {} to {}",
                        describe(old),
                        describe(new)
                    )
                }
                Event::Invalidated { reg, old } if inside == 0 && reg == tracked => format!(
                    "invalidated: R{reg}: call invalidated this caller-saved register; previous \
                     value was {}",
                    describe(old)
                ),
                // The function's own R0 is walked on.
                Event::Returned(value) if inside == 0 && tracked == 0 => format!(
                    "update: R0 changed from {} to {}",
                    describe(Reg::NotInit),
                    describe(value)
                ),
                Event::Returned(_) => {
                    inside += 1;
                    continue;
                }
                Event::Entered if inside == 0 => break,
                Event::Entered => {
                    inside -= 1;
                    continue;
                }
                _ => continue,
            };
            causes.push(Cause {
                at: happened.at,
                mark,
            });
        }
        causes.reverse();
        causes
    }

    /// Whether a helper's call, or a function that returned nothing, left
    /// `reg` of the current frame unreadable on this path.
    fn invalidated(&self, reg: u8) -> bool {
        let mut inside = 0usize;
        for happened in self.newest_first() {
            match happened.what {
                Event::Entered if inside == 0 => break,
                Event::Entered => inside -= 1,
                Event::Returned(value) if inside == 0 && reg == 0 => return value == Reg::NotInit,
                Event::Returned(_) => inside += 1,
                Event::Invalidated { reg: r, .. } if inside == 0 && r == reg => return true,
                Event::Update { reg: r, .. } if inside == 0 && r == reg => return false,
                _ => {}
            }
        }
        false
    }
}

/// The register `insn` gives a value without reading the one before it,
/// and from what: a move of a register is a copy (a sign-extending one
/// too); a move of a constant, a load, a fetch of an atomic operation and
/// the result of a helper or of a `BPF_LD_ABS` read none.
fn gives(insn: Insn) -> Option<(u8, From)> {
    match insn.class() {
        // The second half of a 64-bit constant.
        class::LD if insn.code == 0 => None,
        class::ALU | class::ALU64 if insn.op() == alu::MOV => {
            let from = if insn.x() {
                From::Copy(insn.src)
            } else {
                From::Fresh
            };
            Some((insn.dst, from))
        }
        class::LD if !insn.ldimm64() => Some((0, From::Fresh)),
        class::LD | class::LDX => Some((insn.dst, From::Fresh)),
        class::STX if insn.mode() == mode::ATOMIC => {
            atomic_target(insn).map(|reg| (reg, From::Fresh))
        }
        class::JMP if insn.op() == jmp::CALL => Some((0, From::Fresh)),
        _ => None,
    }
}

/// Whether `insn` is an atomic operation that fetches the old value from
/// memory it writes, unlike a load-acquire.
fn fetches(insn: Insn) -> bool {
    insn.class() == class::STX && insn.imm & 1 != 0 && insn.mode() == mode::ATOMIC
}

/// What a pointer is, as the reasons name it.
fn noun(ptr: Ptr) -> &'static str {
    match ptr {
        Ptr::Ctx(_) => "a context pointer",
        Ptr::Stack(..) => "a stack pointer",
        Ptr::Value(..) => "a map value pointer",
        Ptr::MaybeNull(map, _) if map & super::MAP_OF_MAPS == 0 => "a nullable map value pointer",
        // Master has no words for a map's.
        Ptr::Map(_) | Ptr::MaybeNull(..) => ptr.name(),
    }
}

/// A register's value, as the explanation names it.
pub(super) fn describe(reg: Reg) -> String {
    match reg {
        Reg::NotInit => "uninitialized value".into(),
        Reg::Scalar(v, _) => match v.known() {
            Some(v) => format!("integer scalar value {}", v as i64),
            None if v.signed() == (i64::MIN, i64::MAX)
                && v.bounds().1 == u64::MAX
                && v.bounds().0 == 0 =>
            {
                "integer scalar with unknown value".into()
            }
            None => format!("integer scalar with {}", ranges(v)),
        },
        Reg::Ptr(p, base) => match p {
            Ptr::Ctx(var) => format!("context pointer {}", at(base, var)),
            Ptr::Stack(_, var) => format!("stack pointer {}", at(base, var)),
            Ptr::Value(_, var) => format!("map value {}", at(base, var)),
            Ptr::MaybeNull(map, _) if map & super::MAP_OF_MAPS == 0 => {
                format!("nullable map value {}", at(base, super::FIXED))
            }
            Ptr::Map(_) | Ptr::MaybeNull(..) => "map pointer".into(),
        },
    }
}

/// A scalar's signed and unsigned ranges, the ends of 64 bits by name.
fn ranges(v: Scalar) -> String {
    let (smin, smax) = v.signed();
    let (umin, umax, _) = v.bounds();
    let signed = |x: i64| match x {
        i64::MIN => "S64_MIN".to_owned(),
        i64::MAX => "S64_MAX".to_owned(),
        x => x.to_string(),
    };
    let unsigned = |x: u64| match x {
        u64::MAX => "U64_MAX".to_owned(),
        x => x.to_string(),
    };
    format!(
        "signed range [{}, {}], unsigned range [{}, {}]",
        signed(smin),
        signed(smax),
        unsigned(umin),
        unsigned(umax)
    )
}

/// Where a pointer is: at a known offset, or at one it does not know.
fn at(base: i32, var: Scalar) -> String {
    match var.known() {
        Some(v) => format!("at offset {}", i64::from(base).wrapping_add(v as i64)),
        None => format!("with variable offset: {}", variable(var, ", ")),
    }
}

/// A variable offset's known bits, unknown ones and ranges, the parts
/// separated by `sep`.
fn variable(var: Scalar, sep: &str) -> String {
    let (known, unknown) = var.bits();
    format!(
        "known bits {known:#x}, unknown mask {unknown:#x}{sep}{}",
        ranges(var)
    )
}

/// What a refusal of a path's registers or memory was about.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum About {
    /// A register read before it was written, or after a call left it
    /// unreadable.
    Unreadable(u8),
    /// A scalar read through as a pointer.
    Deref(u8),
    /// A helper's argument of the wrong type: what it is and what the
    /// argument takes.
    Argument {
        reg: u8,
        got: &'static str,
        takes: &'static str,
        suggestion: &'static str,
    },
    /// A helper's argument that may be NULL where it may not.
    Null(u8),
    /// An access of `bytes` through `reg` past a map value's `size`: at its
    /// least offset (`least`) or its greatest (`most`), the pointer being
    /// at `var` and the access `off` past it.
    Bounds {
        reg: u8,
        size: i64,
        bytes: i64,
        var: Scalar,
        off: i64,
        least: bool,
        bound: i64,
    },
    /// Arithmetic on a pointer of a kind that takes none.
    Arithmetic { reg: u8, kind: &'static str },
    /// A pointer that may be NULL read through.
    NullDeref { reg: u8, ptr: Ptr },
    /// Arithmetic on a pointer that may be NULL.
    BeforeNullCheck { reg: u8, kind: &'static str },
    /// 32-bit arithmetic on a pointer.
    Narrow { reg: u8, ptr: Ptr },
    /// A pointer in `ptr` subtracted from the number in `number`.
    FromNumber { ptr: u8, number: u8 },
    /// A subtraction from a stack pointer.
    FromStack(u8),
    /// A number too far, or that may be, added to or taken from the pointer
    /// in the register.
    FarNumber(u8),
    /// The pointer in `from` that a number moved too far, into `reg`.
    FarPointer { from: u8, reg: u8, ptr: Ptr },
    /// The context read through, or passed for it, `off` from its start.
    Moved { reg: u8, off: i64 },
}

/// The greatest offset a pointer may have, as the explanations give it.
const FARTHEST: i64 = super::MAX_VAR_OFF;

const ORDINALS: [&str; 5] = ["first", "second", "third", "fourth", "fifth"];

impl About {
    /// The explanation of a refusal at instruction `at`, on a path whose
    /// history is `history`.
    pub(super) fn report(&self, history: &History, insns: &[Insn], at: usize) -> Report {
        let helper = || {
            let id = insns[at].imm;
            helper_name(id).map_or_else(|| format!("helper {id}"), |name| format!("bpf_{name}"))
        };
        let argument = |reg: u8| {
            ORDINALS
                .get(usize::from(reg).wrapping_sub(1))
                .copied()
                .unwrap_or("unknown")
        };
        let (kind, problem, reason, mark, suggestion, reg): (_, _, _, _, String, _) = match *self {
            About::Unreadable(reg) => {
                let (reason, suggestion) = if history.invalidated(reg) {
                    (
                        format!(
                            "R{reg} is not readable here. A previous operation invalidated this \
                             register, so the verifier cannot use it as an input."
                        ),
                        "Avoid using the register after it is invalidated, or initialize it \
                         again before this instruction."
                            .to_owned(),
                    )
                } else {
                    (
                        format!(
                            "R{reg} has never been initialized on this path, so the verifier \
                             cannot use it as an input."
                        ),
                        format!("Initialize R{reg} on every path before this instruction."),
                    )
                };
                (
                    Kind::RegisterType,
                    "unreadable register",
                    reason,
                    format!("R{reg} is not readable"),
                    suggestion,
                    reg,
                )
            }
            About::Deref(reg) => (
                Kind::RegisterType,
                "invalid dereference",
                format!("R{reg} is an integer scalar here, not a pointer to memory."),
                format!("invalid dereference of R{reg} (an integer scalar)"),
                "Preserve a pointer-valued register where needed, or reload and revalidate the \
                 pointer after scalar arithmetic, helper calls, or other operations that can \
                 invalidate it."
                    .to_owned(),
                reg,
            ),
            About::Argument {
                reg,
                got,
                takes,
                suggestion,
            } => (
                Kind::Call,
                "invalid call argument",
                format!(
                    "The {} argument (R{reg}) to {} does not satisfy the verifier contract: it \
                     has type {got}, but this argument accepts {takes}.",
                    argument(reg),
                    helper()
                ),
                format!(
                    "invalid {} argument (R{reg}) for {}",
                    argument(reg),
                    helper()
                ),
                suggestion.to_owned(),
                reg,
            ),
            About::Null(reg) => (
                Kind::Call,
                "invalid call argument",
                format!(
                    "The {} argument (R{reg}) to {} does not satisfy the verifier contract: the \
                     pointer may be NULL, but this call requires a non-NULL pointer.",
                    argument(reg),
                    helper()
                ),
                format!(
                    "invalid {} argument (R{reg}) for {}",
                    argument(reg),
                    helper()
                ),
                "Add a NULL check and make the call only on the non-NULL path.".to_owned(),
                reg,
            ),
            About::Bounds {
                reg,
                size,
                bytes,
                var,
                off,
                least,
                bound,
            } => {
                let bound = if least {
                    format!(
                        "the minimal bound for a memory access is {bound} and is outside of the \
                         object of size {size}"
                    )
                } else {
                    format!(
                        "the maximal bound for a memory access is {}: start {bound} + \
                         access_size {bytes}, beyond object_size {size}",
                        bound.wrapping_add(bytes)
                    )
                };
                let offset = match var.known() {
                    Some(v) => format!("constant {}", off.wrapping_add(v as i64)),
                    None => format!("variable: {}", variable(var, "; ")),
                };
                (
                    Kind::Memory,
                    "access outside bounds",
                    format!(
                        "The verifier cannot prove offset + access_size <= object_size. Here, \
                         {bound}. R{reg} is map_value; offset is {offset}; access_size is \
                         {bytes}; object_size is {size}."
                    ),
                    "access may be outside object bounds".to_owned(),
                    "Add or adjust a bounds check that proves offset + access_size stays within \
                     the object."
                        .to_owned(),
                    reg,
                )
            }
            About::Arithmetic { reg, kind } => (
                Kind::RegisterType,
                "pointer arithmetic is not allowed",
                format!("R{reg} holds {kind}. This pointer kind does not allow offset arithmetic."),
                "pointer arithmetic is not allowed".to_owned(),
                "Do not change this pointer's offset; use it only in operations accepted for its \
                 kind."
                    .to_owned(),
                reg,
            ),
            About::NullDeref { reg, ptr } => (
                Kind::RegisterType,
                "invalid dereference",
                format!(
                    "R{reg} may be NULL here ({}). The program could dereference NULL on this \
                     path, so the verifier cannot prove this access is safe.",
                    noun(ptr)
                ),
                format!("invalid dereference of R{reg} ({})", noun(ptr)),
                "Add a NULL check before the access and dereference the pointer only on the \
                 non-NULL path."
                    .to_owned(),
                reg,
            ),
            About::BeforeNullCheck { reg, kind } => (
                Kind::RegisterType,
                "pointer arithmetic before NULL check",
                format!(
                    "R{reg} may be NULL ({kind}). Pointer arithmetic is allowed only after the \
                     program proves the pointer is non-NULL on this path."
                ),
                "pointer arithmetic before NULL check".to_owned(),
                "Make sure that a NULL check precedes any arithmetic performed on the pointer."
                    .to_owned(),
                reg,
            ),
            About::Narrow { reg, ptr } => (
                Kind::RegisterType,
                "32-bit pointer arithmetic",
                format!(
                    "R{reg} holds {}. 32-bit ALU operations on pointers discard pointer \
                     tracking, so the verifier cannot keep the result as a safe pointer.",
                    noun(ptr)
                ),
                "32-bit pointer arithmetic".to_owned(),
                "Use a 64-bit ALU instruction with an allowed, bounded scalar offset.".to_owned(),
                reg,
            ),
            About::FromNumber { ptr, number } => (
                Kind::RegisterType,
                "pointer subtracted from scalar",
                format!(
                    "This operation subtracts pointer register R{ptr} from scalar register \
                     R{number}. The verifier only tracks pointer-minus-scalar arithmetic for \
                     allowed pointer types."
                ),
                "pointer subtracted from scalar".to_owned(),
                "Keep the pointer as the base; only add or subtract bounded scalars when \
                 permitted."
                    .to_owned(),
                ptr,
            ),
            About::FromStack(reg) => (
                Kind::RegisterType,
                "subtraction from stack pointer",
                format!(
                    "R{reg} is a stack pointer. The verifier does not allow BPF_SUB to move \
                     stack pointers."
                ),
                "subtraction from stack pointer".to_owned(),
                "Use addition from R10 to form stack addresses within the tracked stack frame."
                    .to_owned(),
                reg,
            ),
            About::FarNumber(reg) => (
                Kind::RegisterType,
                "pointer offset is not safe",
                format!(
                    "The scalar offset used with R{reg} is unbounded or outside the verifier's \
                     safe pointer-offset range [-{FARTHEST}, {FARTHEST}]."
                ),
                "pointer offset is not safe".to_owned(),
                "Clamp or bounds-check the scalar offset before applying it to the pointer."
                    .to_owned(),
                reg,
            ),
            About::FarPointer { from, reg, ptr } => (
                Kind::RegisterType,
                "pointer offset is not safe",
                format!(
                    "After this arithmetic, R{reg} would be outside the verifier's safe offset \
                     range [-{FARTHEST}, {FARTHEST}] for {}.",
                    noun(ptr)
                ),
                "pointer offset is not safe".to_owned(),
                "Tighten the scalar bounds before the arithmetic so the resulting pointer \
                 remains within the allowed range."
                    .to_owned(),
                from,
            ),
            About::Moved { reg, off } => (
                Kind::RegisterType,
                "invalid dereference",
                format!(
                    "R{reg} has offset {off} here, but this pointer type must be dereferenced in \
                     its original form."
                ),
                // Master's words.
                "dereference requires the original a context pointer pointer".to_owned(),
                "Preserve the original pointer in another register, or use only offsets this \
                 pointer type permits before dereferencing it."
                    .to_owned(),
                reg,
            ),
        };
        Report {
            kind,
            problem: problem.into(),
            reason,
            at,
            mark,
            suggestion,
            causes: Some(history.causes(reg)),
            lost: history.lost(),
        }
    }
}
