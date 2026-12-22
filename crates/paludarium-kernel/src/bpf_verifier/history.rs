//! What master's explanation of a refused path names: what the path did to
//! its registers and which way it went at each branch, and what the
//! refusal was about. Written from master's output at log level 1, not
//! from how master keeps it.

use super::{Insn, Ptr, REGS, Reg, Scalar, helper_name};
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
    /// began or returned is none.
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
    /// A function returned to the frame below: a mark, as `Entered`.
    Returned,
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

/// What each register of the current frame was last given by one of its
/// instructions, since the frame began or since its last call; at the
/// first instruction, the program's registers on entry. Master names it as
/// the value before a write that does not read the register, and an
/// uninitialized value where there is none. No part of the path's state.
#[derive(Clone)]
pub(super) struct Written(pub(super) [Reg; REGS]);

impl Default for Written {
    fn default() -> Written {
        Written([Reg::NotInit; REGS])
    }
}

impl PartialEq for Written {
    fn eq(&self, _: &Written) -> bool {
        true
    }
}

impl Eq for Written {}

impl Hash for Written {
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
        let mark = matches!(what, Event::Entered | Event::Returned);
        let count = before.count() + usize::from(!mark);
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
    /// a helper's call (`call`) that left one unreadable invalidated it,
    /// and any other change of what a register is described as is an
    /// update, a copy where `insn` moved it from another register.
    pub(super) fn record(
        &mut self,
        at: usize,
        insn: Insn,
        call: bool,
        before: &[Reg; REGS],
        now: &[Reg; REGS],
        written: &mut Written,
    ) {
        for reg in 0..REGS {
            let (old, new) = (before[reg], now[reg]);
            if old == new {
                continue;
            }
            let reg = reg as u8;
            if call && new == Reg::NotInit {
                if old != Reg::NotInit {
                    self.push(at, Event::Invalidated { reg, old });
                }
                continue;
            }
            let from = from(insn, reg, call);
            // A BPF_LD_IMM64 is described as writing over any value, and
            // another write that does not read the register over what the
            // frame last gave it.
            let old = if insn.ldimm64() {
                super::UNKNOWN
            } else if call || from == From::Changed {
                old
            } else {
                written.0[usize::from(reg)]
            };
            written.0[usize::from(reg)] = new;
            if describe(old) != describe(new) {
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
    /// back, every branch the path took and what happened to `reg`, whose
    /// history goes on from a move in the register it copied, and ends at
    /// a value that did not read the one before it, or at the oldest event
    /// kept.
    fn causes(&self, reg: u8) -> Vec<Cause> {
        let mut tracked = reg;
        let mut causes: Vec<Cause> = Vec::new();
        let mut ended = false;
        let lost = self.lost();
        for happened in self.this_frame() {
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
                } if reg == tracked => {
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
                Event::Invalidated { reg, old } if reg == tracked => format!(
                    "invalidated: R{reg}: call invalidated this caller-saved register; previous \
                     value was {}",
                    describe(old)
                ),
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

    /// What the current frame did, newest first: from the newest event
    /// back to where its function began, leaving out what the functions it
    /// called did.
    fn this_frame(&self) -> impl Iterator<Item = &Happened> {
        let mut depth = 0usize;
        self.newest_first()
            .map_while(move |happened| match happened.what {
                Event::Returned => {
                    depth += 1;
                    Some(None)
                }
                Event::Entered if depth == 0 => None,
                Event::Entered => {
                    depth -= 1;
                    Some(None)
                }
                _ if depth > 0 => Some(None),
                _ => Some(Some(happened)),
            })
            .flatten()
    }

    /// Whether a helper's call left `reg` unreadable on this path.
    fn invalidated(&self, reg: u8) -> bool {
        self.this_frame()
            .find_map(|h| match h.what {
                Event::Invalidated { reg: r, .. } if r == reg => Some(true),
                Event::Update { reg: r, .. } if r == reg => Some(false),
                _ => None,
            })
            .unwrap_or(false)
    }
}

/// What instruction `insn` made register `reg`'s value from: a move of a
/// register is a copy; a move of a constant, a load, an atomic operation's
/// fetch (into its source register, or R0 for a compare and exchange) and a
/// call's result read no value before. A sign-extending move
/// (`BPF_MOVSX`) is taken as a copy too, which master's output has not
/// been seen to confirm.
fn from(insn: Insn, reg: u8, call: bool) -> From {
    const ALU: u8 = 0x04;
    const LDX: u8 = 0x01;
    const STX: u8 = 0x03;
    const ALU64: u8 = 0x07;
    const MOV: u8 = 0xb0;
    const ATOMIC: u8 = 0xc0;
    const X: u8 = 0x08;
    let class = insn.code & 0x07;
    let fetch = class == STX && insn.code & 0xe0 == ATOMIC;
    if call || insn.ldimm64() || class == LDX || fetch {
        From::Fresh
    } else if matches!(class, ALU | ALU64) && insn.code & 0xf0 == MOV && insn.dst == reg {
        if insn.code & X != 0 {
            From::Copy(insn.src)
        } else {
            From::Fresh
        }
    } else {
        From::Changed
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
            Ptr::Map(_) => "map pointer".into(),
            Ptr::Value(_, var) => format!("map value {}", at(base, var)),
            Ptr::MaybeNull(map, _) if map & super::MAP_OF_MAPS != 0 => {
                "nullable map pointer".into()
            }
            Ptr::MaybeNull(..) => format!("nullable map value {}", at(base, super::FIXED)),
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
}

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
