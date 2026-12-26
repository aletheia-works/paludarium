//! What the log has of the walk at level 1: each instruction of the path,
//! and what it did to the registers and the current frame's stack. Where a
//! path ends and another goes on from a branch, the text goes back to that
//! branch, so a refusal has its own path alone.
//!
//! Found from master's logs (the trace trials of 2026-12-23, run on 7.4),
//! not from its code. A register or half a slot that no way on reads is
//! left out from where paths may meet ([`super::unread`]).
use super::history::Touched;
use super::unread::{self, Landings, Mask, atomic_target};
use super::unread_slots::{self, Program, Reads};
use super::walk::Kept;
use super::{
    Add, Caller, FP, INNER, Insn, Link, MapShape, Ptr, REGS, Reg, Scalar, Slot, Stack, State,
    UNUM_MAX_DECIMAL, alu, class, jmp, known_value, mode, moved_by, shape_of, slot_byte,
};
use crate::bpf_lines::{Line, Lines};
use std::collections::HashMap;
use std::fmt::Write;
use std::hash::{Hash, Hasher};

/// Where the text goes. A trace may be far longer than what its reader has
/// room for, so none of it is kept here.
pub(crate) trait Sink {
    fn write(&mut self, text: &[u8]);
    /// Takes back the text from `at`, counted in bytes from the start.
    fn back_to(&mut self, at: u64);
}

/// A place in the text, and how far into its line that is.
#[derive(Clone, Copy, Default, Debug)]
pub(super) struct Mark {
    at: u64,
    column: usize,
}

struct Written<'a> {
    sink: &'a mut dyn Sink,
    end: Mark,
}

impl Written<'_> {
    fn push(&mut self, text: &str) {
        self.sink.write(text.as_bytes());
        self.end.at += text.len() as u64;
        self.end.column = match text.rfind('\n') {
            Some(last) => text.len() - last - 1,
            None => self.end.column + text.len(),
        };
    }

    /// A line of a character for each byte, which may be any.
    fn push_line(&mut self, line: &str) {
        let bytes: Vec<u8> = line.chars().map(|c| c as u8).collect();
        self.sink.write(&bytes);
        self.end = Mark {
            at: self.end.at + bytes.len() as u64,
            column: 0,
        };
    }
}

/// What the next instruction's line begins with.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
enum Next {
    /// The whole state, on a line of its own or going on from a branch's.
    #[default]
    Whole,
    /// What the last instruction read or wrote, after it.
    Changed,
    /// Nothing: the line before is ended.
    Ended,
}

/// A frame's: the registers left out, and the kind of each byte of each
/// slot from the frame pointer down, the highest first.
#[derive(Clone, Default, Debug)]
struct Frame {
    hidden: Mask,
    slots: Vec<[u8; 8]>,
}

const NEVER: u8 = b'?';
const MISC: u8 = b'm';
const ZERO: u8 = b'0';
const UNREAD: u8 = b'p';
const SPILL: u8 = b'r';

/// The least instructions, and jumps among them, between two states master
/// keeps, by its `total_states`.
const KEPT_INSNS: u32 = 8;
const KEPT_JUMPS: u32 = 2;

/// What a path has for its trace, which is no part of what it is.
#[derive(Clone, Default, Debug)]
pub(super) struct Shown {
    next: Next,
    /// The last instruction shown.
    at: usize,
    regs: Mask,
    slots: Vec<usize>,
    frames: Vec<Frame>,
}

impl PartialEq for Shown {
    fn eq(&self, _: &Shown) -> bool {
        true
    }
}
impl Eq for Shown {}
impl Hash for Shown {
    fn hash<H: Hasher>(&self, _: &mut H) {}
}

/// The trace of a walk.
pub(super) struct Trace<'a> {
    written: Written<'a>,
    program: Program<'a>,
    lines: Option<&'a Lines>,
    /// The line of the source last written. It stays that where the text
    /// goes back, though it may be there no more.
    said: Option<Line>,
    /// The registers forgotten before each instruction.
    forgotten: Vec<Mask>,
    /// Where something is.
    meets: Vec<bool>,
    halves: Reads,
    /// The jumps gone through on every way, calls and exits too.
    jumps: u32,
    /// How many instructions and jumps there were where master last kept
    /// a state.
    kept: (u32, u32),
}

/// R1 to R5, which a function is given, and R6 to R9, which it keeps.
const ARGUMENTS: Mask = 0x3e;
const KEPT: Mask = 0x3c0;

fn bit(reg: impl Into<usize>) -> Mask {
    1 << reg.into()
}

/// The registers an instruction's line shows after it, read or written.
fn operands(insn: Insn) -> Mask {
    let (dst, src) = (bit(insn.dst), bit(insn.src));
    let x = if insn.x() { src } else { 0 };
    match insn.class() {
        class::ALU | class::ALU64 if matches!(insn.op(), alu::NEG | alu::END) => dst,
        class::ALU | class::ALU64 => dst | x,
        class::LD if insn.ldimm64() => dst,
        class::LD => 0x3f | bit(6usize) | if insn.mode() == mode::IND { src } else { 0 },
        class::ST => dst,
        class::STX if insn.mode() == mode::ATOMIC => dst | src | atomic_target(insn).map_or(0, bit),
        class::LDX | class::STX => dst | src,
        _ => match insn.op() {
            jmp::JA => 0,
            jmp::CALL => 0x3f,
            jmp::EXIT => bit(0usize),
            _ => dst | x,
        },
    }
}

impl<'a> Trace<'a> {
    /// `given` is the program before the jumps decided beforehand were
    /// rewritten, which are where paths may meet as they were.
    pub(super) fn new(
        insns: &'a [Insn],
        given: &[Insn],
        meets: &[bool],
        program: Program<'a>,
        (lines, sink): (Option<&'a Lines>, &'a mut dyn Sink),
    ) -> Trace<'a> {
        let mut forgotten = unread::forgotten(insns, meets);
        let landings = Landings::new(insns);
        let (read, _) = unread::reads(insns, &landings);
        let lands = Landings::new(given);
        let called = Landings::of_calls(given);
        let mut meets: Vec<bool> = (0..insns.len())
            .map(|i| {
                // Not before a BPF_JA that nothing lands on and no function
                // called begins with.
                let goes = given[i].jumps() && given[i].op() == jmp::JA;
                let come_to = || !lands.at(i).is_empty() || !called.at(i).is_empty();
                meets[i] && (!goes || come_to() || unread::after_call(insns, i))
            })
            .collect();
        for (i, insn) in insns.iter().enumerate() {
            // Before a function is called, too: what it reads, and what is
            // read after it of what it keeps.
            if insn.class() == class::JMP && insn.op() == jmp::CALL && insn.src != 0 {
                let start = (i as i64 + i64::from(insn.imm) + 1) as usize;
                let given = read.get(start).map_or(ARGUMENTS, |read| read & ARGUMENTS);
                let kept = read.get(i + 1).map_or(0, |read| read & KEPT);
                forgotten[i] = !(given | kept);
                meets[i] = true;
            } else if insn.names_function() {
                // Before a reference to a function: what is read after it.
                forgotten[i] = !read[i];
                meets[i] = true;
            }
            forgotten[i] = if meets[i] { forgotten[i] & !bit(FP) } else { 0 };
        }
        Trace {
            written: Written {
                sink,
                end: Mark::default(),
            },
            program,
            lines,
            said: None,
            forgotten,
            meets,
            halves: Reads::default(),
            jumps: 0,
            kept: (0, 0),
        }
    }

    /// Whether master looks for a state like the path's before the
    /// instruction at `at`, the `processed`-th, and whether it keeps this
    /// one if there is none: at times, by what it went through since it
    /// last did. Only such a state ends another path, whose text is the
    /// shorter for it.
    pub(super) fn kept(&self, at: usize, processed: u32) -> Kept {
        let (then, jumps) = self.kept;
        let enough = processed - then >= KEPT_INSNS && self.jumps - jumps >= KEPT_JUMPS;
        Kept {
            ask: self.meets[at],
            begin: self.meets[at] && enough,
        }
    }

    /// The path ends where another was before it, all of whose ways ended
    /// well.
    pub(super) fn stopped(&mut self, state: &State) {
        if self.written.end.column > 0 {
            let whole = state.shown.next == Next::Whole;
            self.written.push(if whole { " " } else { "\n" });
        }
        let (from, to) = (state.shown.at, state.insn);
        self.written.push(&format!("\nfrom {from} to {to}: safe\n"));
    }

    /// What no way on from `state.insn` reads is left out from here.
    fn forget(&mut self, state: &State, shown: &mut Shown) {
        let at = state.insn;
        let depth = state.callers.len();
        shown.frames.resize_with(depth + 1, Frame::default);
        shown.frames[depth].hidden |= self.forgotten[at];
        if self.meets[at] {
            let calls = state.callers.iter().map(|caller| caller.ret - 1);
            self.halves.within(calls);
            for (f, frame) in shown.frames.iter_mut().enumerate() {
                for (index, kinds) in frame.slots.iter_mut().enumerate() {
                    if kinds.iter().all(|&k| k == NEVER) {
                        continue;
                    }
                    let low = -8 * (index as i64 + 1);
                    let mut read = |high: bool| {
                        let gone = kinds[half(high)].iter().all(|&k| k == UNREAD);
                        !gone && self.read(state, f as u8, low + if high { 4 } else { 0 })
                    };
                    let (low_read, high_read) = (read(false), read(true));
                    // A number known to be 0 stays while any of it is read.
                    let zero = high_read && stack_of(state, f as u8).slot(low).holds_zero();
                    if !low_read && !zero {
                        kinds[half(false)].fill(UNREAD);
                    }
                    if !high_read {
                        kinds[half(true)].fill(UNREAD);
                    }
                }
            }
        }
    }

    /// The path comes to the instruction at `state.insn`.
    pub(super) fn arrive(&mut self, state: &mut State, maps: &[MapShape], processed: u32) {
        let at = state.insn;
        let depth = state.callers.len();
        let mut shown = std::mem::take(&mut state.shown);
        self.forget(state, &mut shown);
        if self.kept(at, processed).begin {
            // An ID one value alone has is no more in a state master keeps.
            self.kept = (processed, self.jumps);
            lone(state, &shown);
        }
        let view = View {
            state,
            shown: &shown,
            maps,
        };
        let line = match shown.next {
            Next::Whole => {
                if self.written.end.column > 0 {
                    // On its own, as master writes it: see `Writer::write`.
                    self.written.push(" ");
                }
                format!("{at}:{}\n", view.frame(depth, !0, None))
            }
            Next::Changed => self.changed(&view),
            Next::Ended => String::new(),
        };
        self.written.push(&line);
        if let Some(lines) = self.lines
            && let Some(line) = lines.of(at)
            && !self.said.is_some_and(|said| lines.alike(said, line))
        {
            self.written.push_line(&lines.traced(line));
            self.said = Some(line);
        }
        let insn = crate::bpf_explain::line(self.program.insns, at).unwrap_or_default();
        self.written.push(&format!("{at}: {insn}"));
        self.jumps += u32::from(self.program.insns[at].jumps());
        shown.at = at;
        shown.next = Next::Ended;
        state.shown = shown;
    }

    /// What the last instruction read or wrote, after it.
    fn changed(&self, view: &View<'_>) -> String {
        let depth = view.state.callers.len();
        let changed = view.frame(depth, view.shown.regs, Some(&view.shown.slots));
        let length = self.written.end.column;
        // At a column of 8k + 6, 3 or more from the text.
        let column = (length + 3).max(38).next_multiple_of(8);
        let column = if column - 2 >= (length + 3).max(38) {
            column - 2
        } else {
            column + 6
        };
        format!("{:1$};{changed}\n", "", column - length)
    }

    /// Whether some way on reads of the 4 bytes at `low` of a frame.
    fn read(&mut self, state: &State, frame: u8, low: i64) -> bool {
        let (block, half) = unread_slots::half(frame, low);
        let ask = || self.program.read(block);
        self.halves.read(block, state.insn, ask) & half != 0
    }

    /// The instruction did its work, and the path goes on in its frame:
    /// `touched` has the bytes of the stacks it wrote or read.
    pub(super) fn done(
        &mut self,
        state: &mut State,
        insn: Insn,
        before: &[Reg; REGS],
        touched: &Touched,
    ) {
        let depth = state.callers.len();
        let mut shown = std::mem::take(&mut state.shown);
        shown.regs = operands(insn);
        shown.frames[depth].hidden &= !shown.regs;
        for reg in 0..REGS {
            if before[reg] != state.regs[reg] {
                shown.regs |= bit(reg);
            }
        }
        shown.slots.clear();
        for &(frame, least) in &touched.loaded {
            if usize::from(frame) == depth {
                shown.slots.push(Stack::index(least));
            }
        }
        for &(frame, least, end, listed) in &touched.bytes {
            let stack = stack_of(state, frame);
            let slots = &mut shown.frames[usize::from(frame)].slots;
            for index in Stack::index(end - 1)..=Stack::index(least) {
                if slots.len() <= index {
                    slots.resize(index + 1, [NEVER; 8]);
                }
                let low = -8 * (index as i64 + 1);
                let now = stack.slot(low);
                for at in low..low + 8 {
                    let byte = slot_byte(at);
                    let kind = &mut slots[index][((-at - 1) % 8) as usize];
                    let spilled = now.spilled() & byte != 0;
                    let zero = now.zeros() & byte != 0;
                    let touched = (least..end).contains(&at);
                    if touched {
                        *kind = match (spilled, zero) {
                            (true, _) => SPILL,
                            (_, true) => ZERO,
                            _ => MISC,
                        };
                    } else if *kind == SPILL && !spilled || *kind == ZERO && !zero {
                        *kind = MISC;
                    }
                }
                if listed && usize::from(frame) == depth {
                    shown.slots.push(index);
                }
            }
        }
        shown.next = if insn.jumps() && insn.op() == jmp::JA {
            self.written.push("\n");
            Next::Ended
        } else {
            Next::Changed
        };
        state.shown = shown;
    }

    /// The way of a branch the jump at the end of the text goes on, or the
    /// other; `before` is the state before it told of any, but of a
    /// lookup's result it may have checked, whose copies are not listed.
    pub(super) fn branched(state: &mut State, jump: Insn, before: &State, taken: bool) {
        let depth = state.callers.len();
        let shown = &mut state.shown;
        shown.next = if taken { Next::Whole } else { Next::Changed };
        shown.regs = operands(jump);
        for reg in 0..REGS {
            if before.regs[reg] != state.regs[reg] {
                shown.regs |= bit(reg);
            }
        }
        // Every copy that what it compared tells of itself is listed,
        // whether or not it knows more by it.
        let compared = [Some(jump.dst), jump.x().then_some(jump.src)];
        let told = compared.map(|r| match r.map(|r| state.regs[usize::from(r)]) {
            Some(Reg::Scalar(_, link)) => link,
            _ => Link::NONE,
        });
        let told = |copy: Link| told.iter().any(|from| from.told(copy));
        for (reg, value) in state.regs.iter().enumerate() {
            if matches!(value, Reg::Scalar(_, copy) if told(*copy)) {
                shown.regs |= bit(reg);
            }
        }
        shown.slots.clear();
        for index in 0..shown.frames[depth].slots.len() {
            let at = -8 * (index as i64 + 1);
            let slot = state.stack.slot(at);
            let copy = match slot {
                Slot::Spill(Reg::Scalar(_, link)) | Slot::Narrow { link, .. } => link,
                _ => Link::NONE,
            };
            if before.stack.slot(at) != slot || told(copy) {
                shown.slots.push(index);
            }
        }
    }

    /// A way that waits at the next instruction for the one gone on.
    pub(super) fn waits(state: &mut State) {
        state.shown.next = Next::Whole;
    }

    /// The way on from a branch, whose line has what it left before any of
    /// it is forgotten.
    pub(super) fn went_on(&mut self, state: &mut State, maps: &[MapShape]) {
        let mut shown = std::mem::take(&mut state.shown);
        let line = self.changed(&View {
            state,
            shown: &shown,
            maps,
        });
        self.written.push(&line);
        shown.next = Next::Ended;
        state.shown = shown;
    }

    /// A function was called.
    pub(super) fn entered(&mut self, state: &mut State, maps: &[MapShape]) {
        let mut shown = std::mem::take(&mut state.shown);
        shown.frames.push(Frame::default());
        shown.next = Next::Whole;
        let depth = state.callers.len();
        shown.frames[depth].hidden = self.forgotten[state.insn];
        let view = View {
            state,
            shown: &shown,
            maps,
        };
        let (caller, callee) = (view.frame(depth - 1, !0, None), view.frame(depth, !0, None));
        self.written
            .push(&format!("\ncaller:\n{caller}\ncallee:\n{callee}\n"));
        state.shown = shown;
    }

    /// The function in the frame of `callee` returned.
    pub(super) fn returned(&mut self, callee: &str, state: &mut State, maps: &[MapShape]) {
        let mut shown = std::mem::take(&mut state.shown);
        shown.frames.pop();
        let depth = state.callers.len();
        shown.frames[depth].hidden &= !bit(0usize);
        shown.next = Next::Ended;
        let view = View {
            state,
            shown: &shown,
            maps,
        };
        let caller = view.frame(depth, !0, None);
        self.written.push(&format!(
            "\nreturning from callee:\n{callee}\nto caller at {}:\n{caller}\n",
            state.insn
        ));
        state.shown = shown;
    }

    /// The current frame, for [`Trace::returned`].
    pub(super) fn frame(state: &State, maps: &[MapShape]) -> String {
        let shown = &state.shown;
        View { state, shown, maps }.frame(state.callers.len(), !0, None)
    }

    /// Where the text goes back to for a branch left here.
    pub(super) fn here(&self) -> Mark {
        self.written.end
    }

    /// The line of an instruction that ends the path, or that is refused, if
    /// it has not ended: a limit may be met before the next one is written.
    pub(super) fn end_line(&mut self) {
        if self.written.end.column > 0 {
            self.written.push("\n");
        }
    }

    pub(super) fn back_to(&mut self, mark: Mark) {
        self.written.sink.back_to(mark.at);
        self.written.end = mark;
    }
}

/// The kinds of a slot's high 4 bytes, or of its low ones.
fn half(high: bool) -> std::ops::Range<usize> {
    if high { 0..4 } else { 4..8 }
}

fn stack_of(state: &State, frame: u8) -> &Stack {
    match state.callers.get(usize::from(frame)) {
        Some(caller) => &caller.stack,
        None => &state.stack,
    }
}

struct View<'s> {
    state: &'s State,
    shown: &'s Shown,
    maps: &'s [MapShape],
}

impl View<'_> {
    /// The registers `regs` of frame `f` that are known and not left out,
    /// and its slots `slots`, or all.
    fn frame(&self, f: usize, regs: Mask, slots: Option<&[usize]>) -> String {
        let (values, stack) = match self.state.callers.get(f) {
            Some(Caller { regs, stack, .. }) => (regs, stack),
            None => (&self.state.regs, &self.state.stack),
        };
        let mut text = String::new();
        if f > 0 {
            let _ = write!(text, " frame{f}:");
        }
        let kept = &self.shown.frames[f];
        for (reg, &value) in values.iter().enumerate() {
            if value != Reg::NotInit && regs & !kept.hidden & bit(reg) != 0 {
                let _ = write!(text, " R{reg}={}", self.value(value, f));
            }
        }
        for (index, kinds) in kept.slots.iter().enumerate() {
            let wanted = slots.is_none_or(|slots| slots.contains(&index));
            let some = kinds.iter().any(|k| !matches!(*k, NEVER | UNREAD));
            if !wanted || !some {
                continue;
            }
            let low = 8 * (index + 1);
            let spill = match stack.slot(-(low as i64)) {
                Slot::Spill(reg) => Some(reg),
                Slot::Narrow { value, link, .. } => Some(Reg::Scalar(value, link)),
                Slot::Bytes(_) => None,
            }
            .filter(|_| kinds[7] == SPILL);
            let _ = write!(text, " fp-{low}=");
            for &kind in kinds {
                match (kind, spill) {
                    (SPILL, Some(_)) => {}
                    (SPILL, None) => text.push(char::from(MISC)),
                    _ => text.push(char::from(kind)),
                }
            }
            if let Some(reg) = spill {
                text.push_str(&self.value(reg, f));
            }
        }
        text
    }

    /// A value as frame `f` has it.
    fn value(&self, reg: Reg, f: usize) -> String {
        let (ptr, base) = match reg {
            Reg::NotInit => return String::new(),
            Reg::Scalar(v, link) => {
                return match v.known() {
                    Some(v) => known_value(v),
                    None => {
                        let mut parts = Vec::new();
                        if link.id != 0 {
                            parts.push(match link.add {
                                Add::None => format!("id={}", link.id),
                                by => format!("id={}{:+}", link.id, by.delta()),
                            });
                        }
                        parts.extend(bounds(v));
                        format!("scalar({})", parts.join(","))
                    }
                };
            }
            Reg::Ptr(ptr, base) => (ptr, base),
        };
        let sizes = |map: u8| {
            let shape = shape_of(self.maps, map);
            format!("ks={},vs={}", shape.key_size, shape.value_size)
        };
        let mut parts = Vec::new();
        match ptr {
            Ptr::Value(_, _, id) if id.0 != 0 => parts.push(format!("id={}", id.0)),
            Ptr::MaybeNull(_, id) => parts.push(format!("id={id}")),
            _ => {}
        }
        let name = match ptr {
            Ptr::Stack(frame, _) if usize::from(frame) != f => format!("fp[{frame}]"),
            Ptr::Map(map) | Ptr::Value(map, ..) => {
                parts.push(sizes(map));
                ptr.name().to_owned()
            }
            Ptr::MaybeNull(map, _) => {
                parts.push(sizes(map & !super::MAP_OF_MAPS | map & INNER));
                ptr.name().to_owned()
            }
            _ => ptr.name().to_owned(),
        };
        let var = moved_by(ptr.variable(), base);
        match (ptr, var.known()) {
            (Ptr::Stack(..), Some(at)) => return format!("{name}{}", known_value(at)),
            (_, Some(0)) => {}
            (_, Some(at)) => parts.push(format!("imm={}", known_value(at))),
            (_, None) => parts.extend(bounds(var)),
        }
        format!("{name}({})", parts.join(","))
    }
}

/// Takes from each ID one value alone has, of those read later.
fn lone(state: &mut State, shown: &Shown) {
    let mut read: HashMap<u32, usize> = HashMap::new();
    for (f, frame) in shown.frames.iter().enumerate() {
        let (regs, stack) = match state.callers.get(f) {
            Some(caller) => (&caller.regs, &caller.stack),
            None => (&state.regs, &state.stack),
        };
        for (reg, value) in regs.iter().enumerate() {
            if let Reg::Scalar(_, link) = value
                && frame.hidden & bit(reg) == 0
            {
                *read.entry(link.id).or_default() += 1;
            }
        }
        for (index, kinds) in frame.slots.iter().enumerate() {
            if kinds[7] == SPILL
                && let Slot::Spill(Reg::Scalar(_, link)) | Slot::Narrow { link, .. } =
                    stack.slot(-8 * (index as i64 + 1))
            {
                *read.entry(link.id).or_default() += 1;
            }
        }
    }
    state.each_link(|link, _| {
        if read.get(&link.id).is_none_or(|&n| n < 2) {
            *link = Link::NONE;
        }
    });
}

/// The bounds of a scalar not known, but those that tell nothing: the least
/// ones of the same value together and so the greatest, and the bits known.
fn bounds(v: Scalar) -> Vec<String> {
    let (smin, smax) = v.signed();
    let (umin, umax, _) = v.bounds();
    let ((smin32, smax32), (umin32, umax32)) = v.low_bounds();
    // Each with the number it is, and how it is written: of 64 bits below 0,
    // it is not the same as one without a sign.
    let signed =
        |name, v: i64, none: i64| (v != none).then(|| (name, i128::from(v), known_value(v as u64)));
    let signed32 = |name, v: i32, none: i32| {
        // A far one below 0 in the hexadecimal of 32 bits.
        let (number, value) = match i16::try_from(v) {
            Ok(v) => (v.into(), v.to_string()),
            Err(_) => ((v as u32).into(), known_value(u64::from(v as u32))),
        };
        (v != none).then_some((name, number, value))
    };
    let unsigned = |name, v: u64, none: u64| {
        let value = if v <= UNUM_MAX_DECIMAL {
            v.to_string()
        } else {
            format!("{v:#x}")
        };
        (v != none).then_some((name, v.into(), value))
    };
    // In the order the log has them, the least and the greatest by turns.
    let pairs = [
        [
            signed("smin", smin, i64::MIN),
            signed("smax", smax, i64::MAX),
        ],
        [unsigned("umin", umin, 0), unsigned("umax", umax, u64::MAX)],
        [
            signed32("smin32", smin32, i32::MIN),
            signed32("smax32", smax32, i32::MAX),
        ],
        [
            unsigned("umin32", umin32.into(), 0),
            unsigned("umax32", umax32.into(), u32::MAX.into()),
        ],
    ];
    let mut told: Vec<(String, usize, i128, String)> = Vec::new();
    for pair in pairs {
        for (end, bound) in pair.into_iter().enumerate() {
            let Some((name, number, value)) = bound else {
                continue;
            };
            let same = |t: &&mut (String, usize, i128, String)| t.1 == end && t.2 == number;
            match told.iter_mut().find(same) {
                Some((names, ..)) => {
                    let _ = write!(names, "={name}");
                }
                None => told.push((name.to_owned(), end, number, value)),
            }
        }
    }
    let mut parts: Vec<String> = told
        .into_iter()
        .map(|(n, _, _, v)| format!("{n}={v}"))
        .collect();
    let (known, unknown) = v.bits();
    if unknown != u64::MAX {
        parts.push(format!("var_off=({known:#x}; {unknown:#x})"));
    }
    if let Some((rest, step)) = v.step() {
        parts.push(format!("step={rest}+{step}"));
    }
    parts
}
