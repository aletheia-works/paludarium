//! Where master forgets what a stack slot held: where paths may meet, if
//! no way on from there reads its low half, as with the registers
//! ([`super::unread`]).
//!
//! Found from master's explanations (the slot trials of 2026-12-22 and
//! 2026-12-23, run on 7.4), not from its code: what an instruction reads
//! or writes of a slot follows from the places its pointer may be at; a
//! function called is asked about for the arguments it is called with; and
//! a slot of a caller is read on after the return too. The walk asks it
//! about the slots that hold a number, for each half, and a refusal about
//! those its explanation comes by. The halves of 512 bytes of a frame are
//! looked at together, a bit for each, so a walk only looks up the bits.
use super::unread::{self, Landings, atomic_target};
use super::{FP, Insn, REGS, alu, atomic, class, constant, func, jmp, mode, size};
use std::collections::HashMap;
use std::rc::Rc;

/// How large a map's keys and values are: of the map a BPF_LD_IMM64 names,
/// for a register that has it since, and else the most any map the program
/// may come by has. Where a map went through a slot or a function is not
/// followed, so what a helper reads is never taken for less than it is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) struct MapSizes {
    pub(super) key: u32,
    pub(super) value: u32,
}

/// The most places a pointer is followed to, as in master.
const PLACES: usize = 4;

/// The most instructions looked at for one explanation or walk, which a program
/// made for it could else make grow with the slots, the calls and the path
/// together. Past it nothing more is taken as forgotten.
pub(super) const EFFORT: usize = 32_000_000;

/// What a register holds, as far as the stacks are concerned.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum At {
    /// Nothing that points into a stack.
    Elsewhere,
    /// The map of the BPF_LD_IMM64 at this instruction.
    Map(u32),
    /// In a frame's stack, at one of these offsets in order, the last
    /// repeated.
    Frame(u8, [i32; PLACES]),
    /// The same, or nothing that points into a stack: it may read those
    /// places, but writes none for certain.
    Perhaps(u8, [i32; PLACES]),
    /// Somewhere in a frame's stack.
    Somewhere(u8),
    /// Anywhere, a stack perhaps.
    Anywhere,
}

impl At {
    fn in_a_stack(self) -> bool {
        !matches!(self, At::Elsewhere | At::Map(_))
    }
    fn frame(self) -> Option<u8> {
        match self {
            At::Frame(frame, _) | At::Perhaps(frame, _) | At::Somewhere(frame) => Some(frame),
            _ => None,
        }
    }
    /// Its places, and whether it is at one of them for certain.
    fn places(self) -> Option<([i32; PLACES], bool)> {
        match self {
            At::Frame(_, places) => Some((places, true)),
            At::Perhaps(_, places) => Some((places, false)),
            _ => None,
        }
    }
    /// What holds for either.
    fn or(self, other: At) -> At {
        let of = |certain: bool| if certain { At::Frame } else { At::Perhaps };
        match (self, other) {
            _ if self == other => self,
            (at, not) | (not, at) if at.in_a_stack() && !not.in_a_stack() => {
                match (at.frame(), at.places()) {
                    (Some(frame), Some((places, _))) => At::Perhaps(frame, places),
                    _ => at,
                }
            }
            (a, b) if a.in_a_stack() => match (a.frame(), b.frame()) {
                (Some(f), Some(g)) if f == g => {
                    let (Some((a, first)), Some((b, second))) = (a.places(), b.places()) else {
                        return At::Somewhere(f);
                    };
                    let mut all: Vec<i32> = a.into_iter().chain(b).collect();
                    all.sort_unstable();
                    all.dedup();
                    match (all.len() <= PLACES, all.last()) {
                        (true, Some(&last)) => of(first && second)(
                            f,
                            std::array::from_fn(|i| *all.get(i).unwrap_or(&last)),
                        ),
                        _ => At::Somewhere(f),
                    }
                }
                _ => At::Anywhere,
            },
            _ => At::Elsewhere,
        }
    }
    fn moved(self, by: i64) -> At {
        // Farther than any access may go.
        let near = |at: i32| (-(1 << 30)..1 << 30).contains(&(i64::from(at) + by));
        match self {
            At::Frame(f, places) if places.iter().all(|&at| near(at)) => {
                At::Frame(f, places.map(|at| (i64::from(at) + by) as i32))
            }
            At::Perhaps(f, places) if places.iter().all(|&at| near(at)) => {
                At::Perhaps(f, places.map(|at| (i64::from(at) + by) as i32))
            }
            _ => self.lost(),
        }
    }
    /// The same pointer moved by a number not known here.
    fn lost(self) -> At {
        match self {
            At::Frame(f, _) | At::Perhaps(f, _) | At::Somewhere(f) => At::Somewhere(f),
            At::Anywhere => At::Anywhere,
            _ => At::Elsewhere,
        }
    }
}

/// Where a frame's slot is: the frame, and the offset in it.
type Place = (u8, i32);

/// The offset that stands for every slot of a frame that has none of its
/// own in `Held::kept`: below any that is in one.
const OTHERS: i32 = i32::MIN;

/// What the registers hold, and the pointers into a stack kept in the
/// function's own frame and those of its callers, by where, in order: a
/// slot that differs from its frame's [`OTHERS`], which keep nothing where
/// they are not named.
#[derive(Clone, PartialEq)]
struct Held {
    regs: [At; REGS],
    kept: Vec<(Place, At)>,
}

impl Held {
    /// What is kept at `at`.
    fn at(&self, at: Place) -> At {
        let find = |at: Place| {
            let i = self.kept.binary_search_by_key(&at, |k| k.0).ok()?;
            Some(self.kept[i].1)
        };
        find(at)
            .or_else(|| find((at.0, OTHERS)))
            .unwrap_or(At::Elsewhere)
    }

    /// Names the slot at `at`, for it to differ from the others.
    fn name(&mut self, at: Place) {
        if let Err(i) = self.kept.binary_search_by_key(&at, |k| k.0) {
            self.kept.insert(i, (at, self.at(at)));
        }
    }

    /// Takes out the names of those that are as the others.
    fn tidy(&mut self) {
        let mut others = (0, At::Elsewhere);
        self.kept.retain(|&((frame, at), held)| {
            if at == OTHERS {
                others = (frame, held);
                return held != At::Elsewhere;
            }
            let others = if others.0 == frame {
                others.1
            } else {
                At::Elsewhere
            };
            held != others
        });
    }

    /// What holds for either: a pointer only one keeps is there perhaps.
    fn or(&self, other: &Held) -> Held {
        let mut kept = Vec::with_capacity(self.kept.len().max(other.kept.len()));
        let (mut a, mut b) = (self.kept.iter().peekable(), other.kept.iter().peekable());
        while let Some(at) = a.peek().into_iter().chain(b.peek()).map(|k| k.0).min() {
            let one = a
                .next_if(|k| k.0 == at)
                .map_or_else(|| self.at(at), |k| k.1);
            let two = b
                .next_if(|k| k.0 == at)
                .map_or_else(|| other.at(at), |k| k.1);
            kept.push((at, one.or(two)));
        }
        let mut held = Held {
            regs: std::array::from_fn(|reg| self.regs[reg].or(other.regs[reg])),
            kept,
        };
        held.tidy();
        held
    }

    /// `bytes` of `value` were written at `to` by the function in `frame`.
    /// Where it is not certain that they were, what was kept is there
    /// perhaps; where the place is not known, each slot of the frame has
    /// `value` perhaps.
    fn put(&mut self, frame: u8, to: At, bytes: i64, value: At) {
        let whole = value.in_a_stack() && bytes == 8;
        let value = if whole { value } else { At::Elsewhere };
        let Some((places, _)) = to.places() else {
            for f in (0..=frame).filter(|&f| to == At::Anywhere || to == At::Somewhere(f)) {
                self.name((f, OTHERS));
                for (_, kept) in self.kept.iter_mut().filter(|k| k.0.0 == f) {
                    *kept = kept.or(value);
                    if to == At::Anywhere {
                        *kept = kept.or(At::Elsewhere);
                    }
                }
            }
            return self.tidy();
        };
        let certain = Held::place(frame, to).is_some();
        let to = to.frame().unwrap_or(frame);
        for (i, &at) in places.iter().enumerate() {
            if places[..i].contains(&at) {
                continue;
            }
            // The slots it is in.
            let end = i64::from(at) + bytes;
            let mut slot = at.div_euclid(8) * 8;
            while i64::from(slot) < end {
                self.name((to, slot));
                slot += 8;
            }
            if whole {
                self.name((to, at));
            }
            for ((f, kept), held) in &mut self.kept {
                if *f == to
                    && *kept != OTHERS
                    && i64::from(*kept) + 8 > i64::from(at)
                    && end > i64::from(*kept)
                {
                    let new = if *kept == at { value } else { At::Elsewhere };
                    *held = if certain { new } else { held.or(new) };
                }
            }
        }
        self.tidy();
    }

    /// The offset in `frame` that `at` is, if one is known.
    fn place(frame: u8, at: At) -> Option<i32> {
        match at {
            At::Frame(f, places) if f == frame && places == [places[0]; PLACES] => Some(places[0]),
            _ => None,
        }
    }

    /// What 8 bytes loaded at `from` are, by the function in `frame`; none
    /// if its places are not known.
    fn loaded(&self, frame: u8, from: At) -> Option<At> {
        let (f, (places, _)) = (from.frame()?, from.places()?);
        let kept = places.iter().map(|&at| self.at((f, at)));
        let all = kept.reduce(At::or)?;
        Some(match Held::place(frame, from) {
            Some(_) => all,
            None => all.or(At::Elsewhere),
        })
    }
}

fn loads_acquired(insn: Insn) -> bool {
    insn.class() == class::STX && insn.mode() == mode::ATOMIC && insn.imm == atomic::LOAD_ACQ
}

/// The bytes `insn` loads or stores.
fn width(insn: Insn) -> i64 {
    match insn.size() {
        size::B => 1,
        size::H => 2,
        size::W => 4,
        _ => 8,
    }
}

/// A function as one call runs it: which, in which frame, with what, and
/// what its callers keep.
type Call = (usize, u8, [At; 5], Vec<(Place, At)>);

/// The halves of the slots of a [`Block`], a bit for each from the highest
/// down: the high half of a slot, then its low one.
pub(super) type Halves = u128;

/// How many halves a block has.
pub(super) const BLOCK: usize = Halves::BITS as usize;

/// 512 bytes of a frame: which frame, and how many such are above it.
pub(super) type Block = (u8, usize);

/// The block of the 4 bytes at `at` of `frame`, and their bit.
pub(super) fn half(frame: u8, at: i64) -> (Block, Halves) {
    let half = (-at / 4 - 1) as usize;
    ((frame, half / BLOCK), 1 << (half % BLOCK))
}

/// The bits from `from` on that are before `to`.
fn between(from: i64, to: i64) -> Halves {
    let below = |bit: i64| match u32::try_from(bit) {
        Ok(bit) => Halves::checked_shl(1, bit).map_or(Halves::MAX, |bit| bit - 1),
        Err(_) if bit < 0 => 0,
        Err(_) => Halves::MAX,
    };
    below(to) & !below(from)
}

/// Bytes an instruction reads or writes: from where on, how far from
/// there, and how many.
type Access = (At, i64, i64);

/// What an instruction does with the stacks.
struct Uses {
    reads: [Access; 2],
    writes: Access,
    call: Option<Call>,
}

/// What a call of a function does with the stacks, whichever block is asked
/// about.
struct Does {
    start: usize,
    landings: Landings,
    /// For each instruction the number of its [`Uses`], or [`NEVER`].
    which: Vec<u32>,
    uses: Vec<Uses>,
    /// The calls it makes, by where.
    calls: HashMap<usize, Call>,
    /// Whether it stores a pointer into a stack.
    keeps: bool,
}

/// The number of none.
const NEVER: u32 = u32::MAX;

/// What is known of a program whichever block is asked about, so that it
/// is found once.
#[derive(Clone)]
pub(super) struct Known {
    /// The numbers known beforehand, which are the lengths a helper is given.
    numbers: Rc<constant::Numbers>,
    /// What each call does, by whether a load from a stack may give a
    /// pointer into one.
    does: HashMap<(Call, bool), Rc<Does>>,
}

impl Known {
    pub(super) fn new(insns: &[Insn], starts: &[usize]) -> Known {
        Known {
            numbers: Rc::new(constant::Numbers::new(insns, starts)),
            does: HashMap::new(),
        }
    }
}

/// What a call of a function does with the block asked about.
struct Ran {
    does: Rc<Does>,
    /// The halves read from each instruction on, before they are written
    /// and before the function returns.
    read: Vec<Halves>,
}

impl Ran {
    fn reads(&self, at: usize) -> Halves {
        let i = at.checked_sub(self.does.start);
        let read = i.and_then(|i| self.read.get(i));
        read.copied().unwrap_or(Halves::MAX)
    }
}

/// A program, for the questions about a refused path of it.
pub(super) struct Program<'a> {
    pub(super) insns: &'a [Insn],
    starts: &'a [usize],
    /// Those of the map the BPF_LD_IMM64 at an instruction names, or the
    /// most of all.
    map_sizes: &'a dyn Fn(Option<usize>) -> MapSizes,
    pub(super) known: Known,
    /// Where paths may meet.
    meets: &'a [bool],
    pub(super) effort: usize,
}

/// One block of one frame asked about.
struct Question<'p, 'a> {
    program: &'p mut Program<'a>,
    block: Block,
    /// Whether a load from a stack may give a pointer into one, as the
    /// program stores one somewhere.
    kept: bool,
    keeps: bool,
    ran: HashMap<Call, Rc<Ran>>,
}

/// What the path did next that matters here: the caller goes along it.
pub(super) enum Turn {
    /// On to the instruction after, or to where the jump lands.
    To(usize),
    /// Into the function called.
    Into(usize),
    Back,
}

/// Where each call of a function reads the block asked about, and what the
/// main program does.
#[derive(Clone)]
pub(super) struct Read {
    ran: HashMap<Call, Rc<Ran>>,
    first: Rc<Ran>,
}

/// What a call the path is in does with a block.
#[derive(Clone)]
enum Here {
    Runs(Rc<Ran>, Halves),
    /// That is not known: all is taken as read.
    Unknown,
}

impl Here {
    fn reads(&self, insn: usize) -> Halves {
        match self {
            Here::Runs(ran, after) => ran.reads(insn) | after,
            Here::Unknown => Halves::MAX,
        }
    }
}

/// How many times [`Reads`] may look for what a call does, which a program
/// made of calls could else make grow with the path. Past it a block is
/// taken as read.
const FOUND: usize = 4_000_000;

/// Where the slots asked about along a walk are read, kept so that an
/// answer at an instruction costs next to nothing: a walk asks it wherever
/// paths may meet.
#[derive(Clone, Default)]
pub(super) struct Reads {
    asked: HashMap<Block, Option<Read>>,
    /// Where the functions the path is in were called.
    calls: Vec<usize>,
    /// For no call, the first of `calls`, the first two and so on: what the
    /// last of them does with each block asked about, and which halves are
    /// read once it returned.
    here: Vec<Vec<(Block, Here)>>,
    found: usize,
}

impl Reads {
    /// The path is in the functions called at `calls`.
    pub(super) fn within(&mut self, calls: impl Iterator<Item = usize>) {
        let mut depth = 0;
        for call in calls {
            if self.calls.get(depth) != Some(&call) {
                self.calls.truncate(depth);
                self.here.truncate(depth + 1);
                self.calls.push(call);
            }
            depth += 1;
        }
        self.calls.truncate(depth);
        self.here.resize_with(depth + 1, Vec::new);
    }

    /// The halves of `block` a way on from `insn` reads, if it was asked
    /// about before.
    pub(super) fn known(&mut self, block: Block, insn: usize) -> Option<Halves> {
        let asked = self.asked.contains_key(&block);
        asked.then(|| self.read(block, insn, || None))
    }

    /// The halves of `block` a way on from `insn` reads, in its frame or in
    /// one it called. `ask` gives where they are read.
    pub(super) fn read(
        &mut self,
        block: Block,
        insn: usize,
        ask: impl FnOnce() -> Option<Read>,
    ) -> Halves {
        let depth = self.calls.len();
        if let Some((_, here)) = self.here[depth].iter().find(|(of, _)| *of == block) {
            return here.reads(insn);
        }
        self.asked.entry(block).or_insert_with(ask);
        self.find(depth, block).reads(insn)
    }

    /// What the last of the first `depth` calls does with `block`.
    fn find(&mut self, depth: usize, block: Block) -> Here {
        if let Some((_, here)) = self.here[depth].iter().find(|(of, _)| *of == block) {
            return here.clone();
        }
        if self.found >= FOUND {
            return Here::Unknown;
        }
        self.found += 1;
        let before = depth.checked_sub(1);
        let before = before.map(|before| (before, self.find(before, block)));
        let here = match (before, &self.asked[&block]) {
            (None, Some(read)) => Here::Runs(read.first.clone(), 0),
            (Some((before, Here::Runs(ran, after))), Some(read)) => {
                let call = self.calls[before];
                let called = ran
                    .does
                    .calls
                    .get(&call)
                    .and_then(|call| read.ran.get(call));
                called.map_or(Here::Unknown, |called| {
                    // Of a frame that is there, read after the return too.
                    let there = before >= usize::from(block.0);
                    let then = if there { ran.reads(call + 1) } else { 0 };
                    Here::Runs(called.clone(), after | then)
                })
            }
            _ => Here::Unknown,
        };
        self.here[depth].push((block, here.clone()));
        here
    }
}

/// Whether the slot asked about is forgotten, along a path.
pub(super) struct Along {
    ran: HashMap<Call, Rc<Ran>>,
    /// Each frame's call, and where its caller goes on.
    frames: Vec<(Rc<Ran>, usize)>,
    frame: usize,
    /// Its bit.
    half: Halves,
    pub(super) at: usize,
    pub(super) forgotten: bool,
}

impl<'a> Program<'a> {
    pub(super) fn new(
        insns: &'a [Insn],
        starts: &'a [usize],
        meets: &'a [bool],
        map_sizes: &'a dyn Fn(Option<usize>) -> MapSizes,
    ) -> Program<'a> {
        let known = Known::new(insns, starts);
        Program::with(insns, starts, meets, map_sizes, known, EFFORT)
    }

    /// The same with what is `known` of it, looking at `effort` instructions
    /// at most.
    pub(super) fn with(
        insns: &'a [Insn],
        starts: &'a [usize],
        meets: &'a [bool],
        map_sizes: &'a dyn Fn(Option<usize>) -> MapSizes,
        known: Known,
        effort: usize,
    ) -> Program<'a> {
        Program {
            insns,
            starts,
            map_sizes,
            known,
            meets,
            effort,
        }
    }

    /// Counts `more` instructions looked at; whether they still may be.
    fn spend(&mut self, more: usize) -> bool {
        self.effort = self.effort.saturating_sub(more);
        self.effort > 0
    }

    /// The path's start, for the slot of `frame` whose low end is at `at`;
    /// none if that takes too long.
    pub(super) fn along(&mut self, frame: u8, at: i64) -> Option<Along> {
        let (block, half) = half(frame, at);
        let Read { ran, first } = self.read(block)?;
        Some(Along {
            ran,
            frames: vec![(first, 0)],
            frame: usize::from(frame),
            half,
            at: 0,
            forgotten: false,
        })
    }

    /// Where `block` is read; none if that takes too long.
    pub(super) fn read(&mut self, block: Block) -> Option<Read> {
        let main = (0, 0, [At::Elsewhere; 5], Vec::new());
        let mut question = Question {
            program: self,
            block,
            kept: false,
            keeps: false,
            ran: HashMap::new(),
        };
        let mut first = question.run(main.clone())?;
        if question.keeps {
            question.kept = true;
            question.ran.clear();
            first = question.run(main)?;
        }
        Some(Read {
            ran: question.ran,
            first,
        })
    }

    /// Comes to the instruction `along` is at; false if that took too long.
    pub(super) fn arrive(&mut self, along: &mut Along) -> bool {
        let at = along.at;
        if self.meets.get(at) == Some(&true) && along.frames.len() > along.frame {
            // In the frame itself, or in one it called: until each returns,
            // and after that.
            let mut read = false;
            let mut from = at;
            for (ran, back) in along.frames[along.frame..].iter().rev() {
                read |= ran.reads(from) & along.half != 0;
                from = *back;
            }
            along.forgotten |= !read;
        }
        self.spend(1)
    }
}

impl Along {
    /// Goes on; false if it is not known where to.
    pub(super) fn go(&mut self, turn: &Turn) -> bool {
        match *turn {
            Turn::To(at) => self.at = at,
            Turn::Into(start) => {
                let call = self
                    .frames
                    .last()
                    .and_then(|(ran, _)| ran.does.calls.get(&self.at));
                let Some(ran) = call.and_then(|call| self.ran.get(call)) else {
                    return false;
                };
                if self.frames.len() == self.frame {
                    self.forgotten = false;
                }
                self.frames.push((ran.clone(), self.at + 1));
                self.at = start;
            }
            Turn::Back => {
                let Some((_, back)) = self.frames.pop() else {
                    return false;
                };
                self.at = back;
            }
        }
        true
    }
}

/// How far down a frame master looks at what is kept in it.
const LOOKED_AT: i64 = 512;

impl Question<'_, '_> {
    /// The halves that `bytes` at `at` of a frame have some of, and those
    /// they have all of.
    fn covers(&self, frame: u8, at: i64, bytes: i64) -> (Halves, Halves) {
        if frame != self.block.0 {
            return (0, 0);
        }
        // Counted from the frame's top down, and from the block's.
        let (first, last) = (-(at + bytes), -at);
        let down = |to: i64| to.div_euclid(4) - (self.block.1 * BLOCK) as i64;
        let up = |to: i64| down(to + 3);
        (
            between(down(first), up(last)),
            between(up(first), down(last)),
        )
    }

    fn reads(&self, (from, off, bytes): Access) -> Halves {
        match from {
            At::Frame(frame, places) | At::Perhaps(frame, places) => {
                let of = |&at: &i32| self.covers(frame, i64::from(at) + off, bytes).0;
                places.iter().map(of).fold(0, |all, some| all | some)
            }
            At::Somewhere(frame) if frame == self.block.0 => Halves::MAX,
            At::Anywhere => Halves::MAX,
            _ => 0,
        }
    }

    fn writes(&self, (to, off, bytes): Access) -> Halves {
        match to {
            At::Frame(frame, places) => {
                let of = |&at: &i32| self.covers(frame, i64::from(at) + off, bytes).1;
                places
                    .iter()
                    .map(of)
                    .fold(Halves::MAX, |all, some| all & some)
            }
            _ => 0,
        }
    }

    fn loaded(&self, from: At) -> At {
        if self.kept && from.in_a_stack() {
            At::Anywhere
        } else {
            At::Elsewhere
        }
    }

    /// What the instruction at `i` leaves in the registers and
    /// the slots.
    fn after(&self, i: usize, frame: u8, held: &mut Held) {
        let insn = self.program.insns[i];
        let bytes = width(insn);
        let off = i64::from(insn.off);
        let (dst, src) = (usize::from(insn.dst), held.regs[usize::from(insn.src)]);
        let to = held.regs[dst].moved(off);
        let loaded = held.loaded(frame, src.moved(off));
        let s = &mut held.regs;
        // The 8 bytes an atomic operation takes from below what master looks
        // at may be a pointer to anywhere.
        let far = |at: At| {
            bytes == 8
                && at.places().is_some_and(|(places, _)| {
                    places.iter().any(|&at| i64::from(at) + off < -LOOKED_AT)
                })
        };
        match insn.class() {
            class::ALU | class::ALU64 => {
                let wide = insn.class() == class::ALU64;
                s[dst] = match insn.op() {
                    alu::MOV if wide && insn.x() && insn.off == 0 => src,
                    alu::MOV => At::Elsewhere,
                    alu::ADD | alu::SUB if wide && !insn.x() => {
                        let by = i64::from(insn.imm);
                        s[dst].moved(if insn.op() == alu::ADD { by } else { -by })
                    }
                    alu::ADD if wide && src.in_a_stack() && s[dst].in_a_stack() => At::Anywhere,
                    alu::ADD if wide && src.in_a_stack() => src.lost(),
                    alu::ADD if wide => s[dst].lost(),
                    alu::SUB if wide && !src.in_a_stack() => s[dst].lost(),
                    _ => At::Elsewhere,
                };
            }
            class::LD if insn.ldimm64() => s[dst] = At::Map(i as u32),
            class::LD if insn.code == 0 => {}
            class::LD => s[..=5].fill(At::Elsewhere),
            _ if insn.class() == class::LDX || loads_acquired(insn) => {
                s[dst] = match loaded {
                    _ if insn.class() == class::STX && far(src) => At::Anywhere,
                    _ if bytes != 8 => At::Elsewhere,
                    Some(known) => known,
                    None => self.loaded(src),
                };
            }
            class::STX if insn.mode() == mode::ATOMIC && insn.imm != atomic::STORE_REL => {
                // What it fetches else is a number: no pointer is taken so.
                let fetched = if far(s[dst]) {
                    At::Anywhere
                } else {
                    At::Elsewhere
                };
                if let Some(reg) = atomic_target(insn) {
                    s[usize::from(reg)] = fetched;
                }
                held.put(frame, to, bytes, At::Elsewhere);
            }
            class::ST | class::STX => {
                let stores = insn.class() == class::STX;
                let value = if stores { src } else { At::Elsewhere };
                held.put(frame, to, bytes, value);
            }
            class::JMP if insn.op() == jmp::CALL => {
                // Given a pointer into this frame, used or not, a function
                // leaves all that is kept there perhaps; a helper changes
                // none of it, even where it writes over it.
                let own = |at: &At| *at == At::Anywhere || at.frame() == Some(frame);
                let given = insn.src != 0 && s[1..=5].iter().any(own);
                s[..=5].fill(At::Elsewhere);
                if given {
                    held.put(frame, At::Somewhere(frame), 0, At::Elsewhere);
                }
            }
            _ => {}
        }
    }

    /// What the instruction at `i` does with the stacks. A function called
    /// writes nothing its caller could tell.
    fn uses(&self, i: usize, s: &[At; REGS], call: Option<Call>) -> Uses {
        const NONE: Access = (At::Elsewhere, 0, 0);
        let insn = self.program.insns[i];
        let bytes = width(insn);
        let (dst, src) = (s[usize::from(insn.dst)], s[usize::from(insn.src)]);
        let off = i64::from(insn.off);
        let (reads, writes) = match insn.class() {
            class::LDX => ([(src, off, bytes), NONE], NONE),
            class::STX if insn.mode() == mode::ATOMIC => match insn.imm {
                atomic::LOAD_ACQ => ([(src, off, bytes), NONE], NONE),
                atomic::STORE_REL => ([NONE; 2], (dst, off, bytes)),
                _ => ([(dst, off, bytes), NONE], NONE),
            },
            class::ST | class::STX => ([NONE; 2], (dst, off, bytes)),
            class::JMP if insn.op() == jmp::CALL && call.is_none() => {
                let named = match s[1] {
                    At::Map(at) => Some(at as usize),
                    _ => None,
                };
                let sizes = (self.program.map_sizes)(named);
                let (key, value) = (i64::from(sizes.key), i64::from(sizes.value));
                let reads = match insn.imm {
                    func::MAP_LOOKUP_ELEM | func::MAP_DELETE_ELEM => [(s[2], 0, key), NONE],
                    func::MAP_UPDATE_ELEM => [(s[2], 0, key), (s[3], 0, value)],
                    func::MAP_PUSH_ELEM => [(s[2], 0, value), NONE],
                    _ => [NONE; 2],
                };
                let writes = match insn.imm {
                    func::SKB_LOAD_BYTES | func::SKB_LOAD_BYTES_RELATIVE => {
                        match self.program.known.numbers.at(i, 4) {
                            Some(bytes) => (s[3], 0, i64::from(bytes)),
                            None => NONE,
                        }
                    }
                    func::MAP_POP_ELEM | func::MAP_PEEK_ELEM if named.is_some() => (s[2], 0, value),
                    _ => NONE,
                };
                (reads, writes)
            }
            _ => ([NONE; 2], NONE),
        };
        Uses {
            reads,
            writes,
            call,
        }
    }

    /// The call of a function at `i`, if it is one.
    fn call(&self, i: usize, frame: u8, held: &Held) -> Option<Call> {
        let insn = self.program.insns[i];
        if insn.class() != class::JMP || insn.op() != jmp::CALL || insn.src == 0 {
            return None;
        }
        let start = (i as i64 + i64::from(insn.imm) + 1) as usize;
        let callee = self.program.starts.binary_search(&start).ok()?;
        let arguments = std::array::from_fn(|n| match held.regs[n + 1] {
            // Alike to the block.
            at if at.in_a_stack() => at,
            _ => At::Elsewhere,
        });
        // Its writes there are not followed: what is kept is there perhaps.
        let kept = held.kept.iter().map(|&(at, a)| (at, a.or(At::Elsewhere)));
        Some((callee, frame + 1, arguments, kept.collect()))
    }

    /// What `call` does with the block; none if that takes too long. The
    /// calls form no circle, which the checks of the structure refuse, and
    /// go no deeper than the frames.
    fn run(&mut self, call: Call) -> Option<Rc<Ran>> {
        if let Some(ran) = self.ran.get(&call) {
            return Some(ran.clone());
        }
        let does = self.does(&call)?;
        self.keeps |= does.keeps;
        let own = &self.program.insns[does.start..][..does.which.len()];
        if !self.program.spend(own.len()) {
            return None;
        }
        let mut uses = Vec::with_capacity(does.uses.len());
        for used in &does.uses {
            let mut reads = self.reads(used.reads[0]) | self.reads(used.reads[1]);
            if let Some(call) = &used.call {
                let ran = self.run(call.clone())?;
                reads |= ran.reads(ran.does.start);
            }
            uses.push((reads, self.writes(used.writes)));
        }
        let (read, looked) = unread::solve(own, &does.landings, None, 0, |read: &[Halves], i| {
            let after = unread::after(own, read, i);
            match uses.get(does.which[i] as usize) {
                Some((reads, writes)) => reads | after & !writes,
                None => after,
            }
        });
        // More than once each only where jumps go back.
        if !self.program.spend(looked - own.len()) {
            return None;
        }
        let ran = Rc::new(Ran { does, read });
        self.ran.insert(call, ran.clone());
        Some(ran)
    }

    /// What `call` does with the stacks; none if that takes too long.
    fn does(&mut self, call: &Call) -> Option<Rc<Does>> {
        let key = (call.clone(), self.kept);
        if let Some(does) = self.program.known.does.get(&key) {
            return Some(does.clone());
        }
        let (f, frame, arguments, kept) = key.0.clone();
        if usize::from(frame) >= super::MAX_CALL_FRAMES {
            return None;
        }
        let insns = self.program.insns;
        let start = self.program.starts[f];
        let end = self
            .program
            .starts
            .get(f + 1)
            .copied()
            .unwrap_or(insns.len());
        let own = &insns[start..end];
        let landings = Landings::new(own);
        if !self.program.spend(8 * own.len()) {
            return None;
        }
        let mut first = [At::Elsewhere; REGS];
        first[1..=5].copy_from_slice(&arguments);
        first[FP] = At::Frame(frame, [0; PLACES]);
        let first = Held { regs: first, kept };
        // What is held where a jump lands, until no way there tells more.
        // `lands` has the number of each in `helds`, which are in the order
        // they are come to, so that a long program's are near each other.
        let mut lands = vec![NEVER; own.len()];
        let mut helds: Vec<Held> = Vec::new();
        let mut work = vec![(0, first)];
        while let Some((mut i, mut s)) = work.pop() {
            while i < own.len() {
                if i == 0 || !landings.at(i).is_empty() {
                    if let Some(known) = helds.get_mut(lands[i] as usize) {
                        s = known.or(&s);
                        if *known == s {
                            break;
                        }
                        *known = s.clone();
                    } else {
                        lands[i] = helds.len() as u32;
                        helds.push(s.clone());
                    }
                }
                if !self.program.spend(1 + s.kept.len()) {
                    return None;
                }
                self.after(start + i, frame, &mut s);
                let (on, target) = unread::next(own, i);
                match target {
                    Some(to) if on => work.push((to, s.clone())),
                    Some(to) => {
                        i = to;
                        continue;
                    }
                    None if on => {}
                    None => break,
                }
                i += 1;
            }
        }
        let mut calls = HashMap::new();
        let mut which = vec![NEVER; own.len()];
        let mut uses = Vec::new();
        let mut keeps = false;
        let mut s = None;
        for i in 0..own.len() {
            if let Some(known) = helds.get(lands[i] as usize) {
                s = Some(known.clone());
            }
            // No path comes here otherwise.
            let Some(now) = &mut s else { continue };
            let to = self.call(start + i, frame, now);
            if let Some(to) = &to {
                calls.insert(start + i, to.clone());
            }
            let used = self.uses(start + i, &now.regs, to);
            let of = |(at, _, _): &Access| at.in_a_stack();
            if used.call.is_some() || used.reads.iter().any(of) || of(&used.writes) {
                which[i] = uses.len() as u32;
                uses.push(used);
            }
            let insn = own[i];
            // An atomic operation keeps no pointer, but for a store-release.
            keeps |= insn.class() == class::STX
                && (insn.mode() != mode::ATOMIC || insn.imm == atomic::STORE_REL)
                && now.regs[usize::from(insn.src)].in_a_stack();
            self.after(start + i, frame, now);
            if !unread::next(own, i).0 {
                s = None;
            }
        }
        let does = Rc::new(Does {
            start,
            landings,
            which,
            uses,
            calls,
            keeps,
        });
        self.program.known.does.insert(key, does.clone());
        Some(does)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_cover_the_halves_they_have_some_or_all_of() {
        let map_sizes = |_| MapSizes { key: 0, value: 0 };
        for block in [0, 1] {
            let mut program = Program::new(&[], &[], &[], &map_sizes);
            let question = Question {
                program: &mut program,
                block: (1, block),
                kept: false,
                keeps: false,
                ran: HashMap::new(),
            };
            for at in -1040..8 {
                for bytes in [0, 1, 2, 4, 5, 8, 13, 600] {
                    let (some, all) = question.covers(1, at, bytes);
                    for i in 0..BLOCK {
                        let low = -4 * (block * BLOCK + i + 1) as i64;
                        assert_eq!(half(1, low), ((1, block), 1 << i));
                        let has = |halves: Halves| halves >> i & 1 != 0;
                        let some_of = at < low + 4 && at + bytes > low;
                        let all_of = at <= low && at + bytes >= low + 4;
                        assert_eq!(
                            (has(some), has(all)),
                            (some_of, all_of),
                            "{at} {bytes} {low}"
                        );
                    }
                    assert_eq!(question.covers(0, at, bytes), (0, 0));
                }
            }
        }
    }
}
