//! What master's explanation of a refused path names: what the path did to
//! its registers and which way it went at each branch, and what the
//! refusal was about. Written from master's output at log level 1, not
//! from how master keeps it.

use super::unread::{self, Mask, atomic_target};
use super::unread_slots::{MapSizes, Program, Turn};
use super::{Insn, Ptr, REGS, Reg, Scalar, alu, class, helper_name, jmp, mode};
use crate::bpf_explain::{Cause, Kind, Report};
use std::collections::{HashMap, HashSet};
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
    /// A helper's or a function's call left a caller-saved register
    /// unreadable.
    Invalidated { reg: u8, old: Reg },
    /// The way a conditional jump went: to its target, or on.
    Branch { taken: bool },
    /// A function began, called from the frame below: a mark for the walk
    /// back, not counted among the events kept.
    Entered,
    /// A function returned to the frame below, whose R0 became this.
    Returned(Reg),
    /// A slot of a frame's stack was written: the value it held at its low
    /// end, if one, the one it holds now, and what that came from.
    Slot {
        slot: Slot,
        old: Option<Reg>,
        new: Option<Reg>,
        from: From,
    },
    /// A store at an offset the verifier does not know, which may have
    /// written any byte of a frame's from the least to before the end.
    Somewhere { frame: u8, least: i16, end: i16 },
}

/// A stack slot: the frame, and which of its slots from the top.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) struct Slot {
    pub(super) frame: u8,
    pub(super) index: u8,
}

impl Slot {
    /// The offset of its low end below the frame pointer.
    fn below(self) -> i64 {
        8 * (i64::from(self.index) + 1)
    }
}

/// What an instruction did to the stacks.
#[derive(Clone, Default)]
pub(super) struct Touched {
    /// The slot it read at a known offset.
    pub(super) read: Option<Slot>,
    /// Each it wrote, with the value held before.
    pub(super) written: Vec<(Slot, Option<Reg>)>,
    /// The bytes it wrote or may have, by frame, for the trace.
    /// Each with whether the trace lists its slots.
    pub(super) bytes: Vec<(u8, i64, i64, bool)>,
    /// The lowest byte it read or may have, for the trace.
    pub(super) loaded: Vec<(u8, i64)>,
    /// The bytes of a frame it wrote some of.
    pub(super) somewhere: Option<(u8, i64, i64)>,
}

impl Touched {
    pub(super) fn clear(&mut self) {
        self.read = None;
        self.written.clear();
        self.bytes.clear();
        self.loaded.clear();
        self.somewhere = None;
    }
    /// Keeps what `slot` held before the instruction's first write to it.
    pub(super) fn write(&mut self, slot: Slot, held: Option<Reg>) {
        if !self.written.iter().any(|&(s, _)| s == slot) {
            self.written.push((slot, held));
        }
    }
}

/// What a register's new value came from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum From {
    /// A move of another register's.
    Copy(u8),
    /// A load from a stack slot.
    Slot(Slot),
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

    /// The function call at `at`, whose caller had `before`: the arguments
    /// that the function reads are invalidated, and it begins. Those it
    /// does not read, which are `unread`, master has forgotten by then, and
    /// R0, which is no argument, always.
    pub(super) fn called(&mut self, at: usize, before: &[Reg; REGS], unread: Forgotten) {
        for reg in 1..=5u8 {
            let old = before[usize::from(reg)];
            if old != Reg::NotInit && unread.0 & 1 << reg == 0 {
                self.push(at, Event::Invalidated { reg, old });
            }
        }
        self.push(at, Event::Entered);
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
        read: Option<Slot>,
    ) {
        let given = gives(insn).map(|(to, from)| match (from, read) {
            (From::Fresh, Some(slot)) => (to, From::Slot(slot)),
            _ => (to, from),
        });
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

    /// What instruction `at` wrote of the stacks, after what it did to the
    /// registers; `held` gives what a slot holds now.
    pub(super) fn record_stack(
        &mut self,
        at: usize,
        insn: Insn,
        touched: &Touched,
        held: impl Fn(Slot) -> Option<Reg>,
    ) {
        let from = match insn.class() {
            class::STX => From::Copy(insn.src),
            _ => From::Fresh,
        };
        for &(slot, old) in &touched.written {
            let new = held(slot);
            if old.is_some() || new.is_some() {
                let what = Event::Slot {
                    slot,
                    old,
                    new,
                    from,
                };
                self.push(at, what);
            }
        }
        if let Some((frame, least, end)) = touched.somewhere {
            let (least, end) = (least as i16, end as i16);
            self.push(at, Event::Somewhere { frame, least, end });
        }
    }

    /// The writes to `slot` before which master had forgotten what it held,
    /// by their count: the path is gone along again, from the first
    /// instruction to the last thing it did, `events` being all it did. If
    /// some were left out, which way it went is not known: none.
    fn forgotten(program: &mut Program, events: &[&Happened], slot: Slot) -> HashSet<usize> {
        let insns = program.insns;
        let mut found = HashSet::new();
        let Some(mut along) = program.along(slot.frame, -slot.below()) else {
            return found;
        };
        let mut events = events.iter().peekable();
        while events.peek().is_some() && along.at < insns.len() && program.arrive(&mut along) {
            let at = along.at;
            let (on, target) = unread::next(insns, at);
            let to = |way: Option<usize>| Turn::To(way.unwrap_or(at + 1));
            let mut turn = to(target.filter(|_| !on));
            while let Some(happened) = events.next_if(|h| h.at == at) {
                turn = match happened.what {
                    Event::Slot { slot: s, .. } if s == slot => {
                        if along.forgotten {
                            found.insert(happened.count);
                        }
                        along.forgotten = false;
                        continue;
                    }
                    Event::Branch { taken } => to(target.filter(|_| taken)),
                    Event::Entered => {
                        Turn::Into((at as i64 + i64::from(insns[at].imm) + 1) as usize)
                    }
                    Event::Returned(_) => Turn::Back,
                    _ => continue,
                };
                // The last an instruction did.
                break;
            }
            if !along.go(&turn) {
                break;
            }
        }
        found
    }

    /// What led to a refusal about register `reg`, oldest first: walked
    /// back, every branch the path took, in the functions called too, and
    /// what happened to `reg`, whose history goes on from a move in the
    /// register it copied, from a load in the stack slot it read, from
    /// there in the register stored, and from a function's result in its
    /// R0, and ends at a value that did not read the one before it, at
    /// its first event in the function whose it is, or at the oldest event
    /// kept: the branches before that are left out. Where nothing happened
    /// to it in that function, the branches before the call are named too,
    /// and nothing else of the callers.
    fn causes(&self, reg: u8, path: &Path) -> Vec<Cause> {
        #[derive(Clone, Copy, PartialEq)]
        enum Tracked {
            Reg(u8, u8),
            Slot(Slot),
        }
        let mut frame = path.frame;
        let mut tracked = Tracked::Reg(frame, reg);
        let mut causes: Vec<Cause> = Vec::new();
        let mut ended = false;
        // How many causes there were with the last one of what is followed,
        // and whether the walk has left the function that began without one
        // for its callers: there only the branches count.
        let mut found = 0;
        let mut outside = false;
        let lost = self.lost();
        // What is only asked for a slot: the whole path, and the writes to
        // each slot come by whose value before is forgotten.
        let mut asked = None;
        let mut forgotten: HashMap<Slot, HashSet<usize>> = HashMap::new();
        for happened in self.newest_first() {
            if ended || happened.count <= lost {
                break;
            }
            let branch = matches!(happened.what, Event::Branch { .. });
            if outside && !branch {
                continue;
            }
            let mark = match happened.what {
                // Both its ways are one.
                Event::Branch { .. } if path.insns[happened.at].jump() == 0 => continue,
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
                } if tracked == Tracked::Reg(frame, reg) => {
                    match from {
                        From::Copy(source) => tracked = Tracked::Reg(frame, source),
                        From::Slot(slot) => tracked = Tracked::Slot(slot),
                        From::Fresh => ended = true,
                        From::Changed => {}
                    }
                    format!(
                        "update: R{reg} changed from {} to {}",
                        describe(old),
                        describe(new)
                    )
                }
                Event::Invalidated { reg, old } if tracked == Tracked::Reg(frame, reg) => format!(
                    "invalidated: R{reg}: call invalidated this caller-saved register; previous \
                     value was {}",
                    describe(old)
                ),
                Event::Slot {
                    slot,
                    old,
                    new,
                    from,
                } if tracked == Tracked::Slot(slot) => {
                    let old = old.filter(|_| {
                        // The walk forgets numbers itself, so one it held stays.
                        if lost > 0 || matches!(old, Some(Reg::Scalar(..))) {
                            return true;
                        }
                        let (program, events) = asked.get_or_insert_with(|| {
                            let mut events: Vec<&Happened> = self.newest_first().collect();
                            events.reverse();
                            let program =
                                Program::new(path.insns, path.starts, path.meets, path.map_sizes);
                            (program, events)
                        });
                        !forgotten
                            .entry(slot)
                            .or_insert_with(|| History::forgotten(program, events, slot))
                            .contains(&happened.count)
                    });
                    let below = slot.below();
                    let mark = match (old, new) {
                        (_, Some(new)) => format!(
                            "spilled: stack slot fp-{below} changed from {} to {}",
                            describe(old.unwrap_or(Reg::NotInit)),
                            describe(new)
                        ),
                        (Some(old), None) => format!(
                            "invalidated: stack slot fp-{below}: a later stack write overwrote \
                             this spilled value; previous value was {}",
                            describe(old)
                        ),
                        (None, None) => continue,
                    };
                    match from {
                        From::Copy(source) => tracked = Tracked::Reg(frame, source),
                        _ => ended = true,
                    }
                    mark
                }
                Event::Somewhere {
                    frame: of,
                    least,
                    end,
                } if matches!(tracked, Tracked::Slot(slot) if slot.frame == of
                    && i64::from(least) < 8 - slot.below()
                    && i64::from(end) > -slot.below()) =>
                {
                    format!(
                        "invalidated: variable-offset stack write may affect bytes fp-{} through \
                         fp-{}",
                        -least,
                        1 - end
                    )
                }
                Event::Returned(value) => {
                    let its = tracked == Tracked::Reg(frame, 0);
                    frame += 1;
                    if !its {
                        continue;
                    }
                    // The function's own R0 is walked on.
                    tracked = Tracked::Reg(frame, 0);
                    format!(
                        "update: R0 changed from {} to {}",
                        describe(Reg::NotInit),
                        describe(value)
                    )
                }
                Event::Entered => {
                    let (Tracked::Reg(of, _) | Tracked::Slot(Slot { frame: of, .. })) = tracked;
                    if of == frame && found > 0 {
                        break;
                    }
                    outside = of == frame;
                    frame -= 1;
                    continue;
                }
                _ => continue,
            };
            causes.push(Cause {
                at: happened.at,
                mark,
            });
            if !branch {
                found = causes.len();
            }
        }
        if found > 0 {
            // The branches before its first event are no cause.
            causes.truncate(found);
        }
        causes.reverse();
        causes
    }

    /// Whether a helper's call, or a function that returned nothing, left
    /// `reg` of the current frame unreadable on this path. `None` where no
    /// kept event tells and some were left out.
    fn invalidated(&self, reg: u8) -> Option<bool> {
        let lost = self.lost();
        let mut inside = 0usize;
        for happened in self.newest_first() {
            if happened.count <= lost {
                break;
            }
            match happened.what {
                Event::Entered if inside == 0 => break,
                Event::Entered => inside -= 1,
                Event::Returned(value) if inside == 0 && reg == 0 => {
                    return Some(value == Reg::NotInit);
                }
                Event::Returned(_) => inside += 1,
                Event::Invalidated { reg: r, .. } if inside == 0 && r == reg => return Some(true),
                Event::Update { reg: r, .. } if inside == 0 && r == reg => return Some(false),
                _ => {}
            }
        }
        // Master asks only whether events were left out, though the function
        // began after them.
        (lost == 0).then_some(false)
    }
}

/// Where a refused path went, for its explanation.
pub(super) struct Path<'a> {
    pub(super) insns: &'a [Insn],
    /// Where each function starts, the main program's first.
    pub(super) starts: &'a [usize],
    /// Where paths may meet ([`super::unread::meets`]).
    pub(super) meets: &'a [bool],
    /// The size of a value of the map a BPF_LD_IMM64 names, by where it is.
    pub(super) map_sizes: &'a dyn Fn(Option<usize>) -> MapSizes,
    /// The instruction refused, and the frame it ran in.
    pub(super) at: usize,
    pub(super) frame: u8,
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
            Ptr::Value(_, var, _) => format!("map value {}", at(base, var)),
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

/// Which bound of an access is out of an object, and where it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Past {
    /// The least offset of a pointer that may be below the object.
    Negative(i64),
    /// The least offset of the access.
    Least(i64),
    /// The greatest offset of a pointer that may be too far.
    Unbounded(u64),
    /// The greatest offset of the access.
    Most(i64),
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
    /// A helper's argument, the size of some memory, that may not be one.
    Size { reg: u8, not: NoSize },
    /// A helper's argument that points to no memory of the size in the
    /// register `size`. Where master explains the memory's own refusal
    /// first, as many bytes of the log's line are about that.
    Memory {
        reg: u8,
        size: u8,
        first: Option<(usize, Box<About>)>,
    },
    /// An access of `bytes` through `reg` past a map value's `size`, the
    /// pointer being at `var` and the access `off` past it.
    Bounds {
        reg: u8,
        size: i64,
        bytes: i64,
        var: Scalar,
        off: i64,
        past: Past,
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

/// Why a register does not hold the size of some memory.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NoSize {
    /// It may be 0.
    Zero,
    /// It may be negative: its least value.
    Negative(i64),
    /// It may be more than any memory: its greatest value.
    Large(u64),
}

/// What to do about an argument of a type its helper does not take.
pub(super) const TAKEN_TYPES: &str =
    "Pass a value with one of the accepted pointer or scalar types for this call.";

/// What to do about a size out of its bounds.
const BOUND_SIZE: &str = "Constrain the memory size to a non-negative value smaller than \
                          BPF_MAX_VAR_SIZ before this call.";

/// The greatest offset a pointer may have, as the explanations give it.
const FARTHEST: i64 = super::MAX_VAR_OFF;

const ORDINALS: [&str; 5] = ["first", "second", "third", "fourth", "fifth"];

impl About {
    /// The explanation of a refusal at the end of `path`, whose history is
    /// `history`.
    pub(super) fn report(&self, history: &History, path: &Path) -> Report {
        let (insns, at) = (path.insns, path.at);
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
        // What is wrong with the argument in `reg`, and what to do.
        let call = |reg: u8, why: String, suggestion: &str| {
            let (which, to) = (argument(reg), helper());
            (
                Kind::Call,
                "invalid call argument",
                format!(
                    "The {which} argument (R{reg}) to {to} does not satisfy the verifier \
                     contract: {why}"
                ),
                format!("invalid {which} argument (R{reg}) for {to}"),
                suggestion.to_owned(),
                reg,
            )
        };
        let (kind, problem, reason, mark, suggestion, reg): (_, _, _, _, String, _) = match *self {
            About::Unreadable(reg) => {
                let (reason, suggestion) = match history.invalidated(reg) {
                    Some(true) => (
                        format!(
                            "R{reg} is not readable here. A previous operation invalidated this \
                             register, so the verifier cannot use it as an input."
                        ),
                        "Avoid using the register after it is invalidated, or initialize it \
                         again before this instruction."
                            .to_owned(),
                    ),
                    Some(false) => (
                        format!(
                            "R{reg} has never been initialized on this path, so the verifier \
                             cannot use it as an input."
                        ),
                        format!("Initialize R{reg} on every path before this instruction."),
                    ),
                    // What it held before the kept events is not known.
                    None => (
                        format!(
                            "R{reg} is not readable here. It may never have been initialized, or \
                             an earlier operation may have invalidated it."
                        ),
                        "Initialize the register on every path, or initialize it again after any \
                         operation that invalidates it."
                            .to_owned(),
                    ),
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
            } => call(
                reg,
                format!("it has type {got}, but this argument accepts {takes}."),
                suggestion,
            ),
            About::Null(reg) => call(
                reg,
                "the pointer may be NULL, but this call requires a non-NULL pointer.".to_owned(),
                "Add a NULL check and make the call only on the non-NULL path.",
            ),
            About::Size {
                reg,
                not: NoSize::Zero,
            } => call(
                reg,
                format!(
                    "the memory size in R{reg} may be zero, but the function requires a non-zero \
                     size."
                ),
                "Ensure the memory size is non-zero before this call.",
            ),
            About::Size {
                reg,
                not: NoSize::Negative(least),
            } => call(
                reg,
                format!(
                    "the memory size in R{reg} may be negative because its signed minimum is \
                     {least}."
                ),
                BOUND_SIZE,
            ),
            About::Size {
                reg,
                not: NoSize::Large(most),
            } => call(
                reg,
                format!(
                    "the memory size in R{reg} may reach {most} bytes, but variable memory \
                     accesses must stay below {} bytes.",
                    super::MAX_VAR_SIZE
                ),
                BOUND_SIZE,
            ),
            About::Memory { reg, size, .. } => call(
                reg,
                format!(
                    "it is the memory pointer in a memory/length pair with R{size}, but R{reg} \
                     does not provide a verifier-accessible range of the requested length."
                ),
                "Pass a stack, map, context, or other verifier-known memory pointer, and keep the \
                 paired length within that object.",
            ),
            About::Bounds {
                reg,
                size,
                bytes,
                var,
                off,
                past,
            } => {
                let bound = match past {
                    Past::Negative(bound) => {
                        format!(
                            "the minimal bound for a memory access is a negative value: {bound}"
                        )
                    }
                    Past::Least(bound) => format!(
                        "the minimal bound for a memory access is {bound} and is outside of the \
                         object of size {size}"
                    ),
                    Past::Unbounded(bound) => format!(
                        "the maximal bound for a memory access is {bound} and exceeds maximum \
                         allowed offset of {FARTHEST}"
                    ),
                    Past::Most(bound) => format!(
                        "the maximal bound for a memory access is {}: start {bound} + \
                         access_size {bytes}, beyond object_size {size}",
                        bound.wrapping_add(bytes)
                    ),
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
            causes: Some(history.causes(reg, path)),
            lost: history.lost(),
            first: match self {
                About::Memory {
                    first: Some((bytes, about)),
                    ..
                } => Some((*bytes, Box::new(about.report(history, path)))),
                _ => None,
            },
        }
    }
}
