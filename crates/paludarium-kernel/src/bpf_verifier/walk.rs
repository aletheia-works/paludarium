//! The walk of `do_check`: which instruction is checked next, from which
//! state. It goes along every path, one after the other, and leaves what an
//! instruction does to a state to [`Checks::step`].
use super::history::{Event, Forgotten, History, Path};
use super::trace::{Mark, Shown, Sink, Trace};
use super::{
    COMPLEXITY_LIMIT_INSNS, COMPLEXITY_LIMIT_JMP_SEQ, Checked, Checks, Declared, E2BIG, EACCES,
    FIXED, FP, Function, Insn, Learn, Link, MAX_CALL_FRAMES, MAX_STACK, Options, Ptr, REGS, Reg,
    Slot, Stack, State, Step, jmp, links, map_sizes, recursive, refuse, rewrite, spill_bytes,
    unread, unread_slots,
};
use crate::bpf_lines::{Line, Lines};
use std::sync::Arc;

/// The most states [`Memo`] keeps, with those it is walking from.
const MEMO_STATES: usize = 1024;

/// The paths from states walked before, so that a path that reaches one
/// again is not walked again: its instructions are counted as if it were,
/// and it leaves the walk as it did, for what a path does depends on its
/// state alone. As no instruction is walked twice on a path (there are no
/// loops), what is walked from a state ends when the branches pending
/// before it are all that is left. Only where a jump lands, where paths
/// meet, is a state looked for.
///
/// It is the emulator's own: Linux prunes a path whose state an explored
/// one covers, which changes `insn_processed` (fdinfo's `verified_insns`)
/// and how soon the limits are reached, by rules it does not document.
/// Here those stay as they are without pruning: a state is reached again
/// only where it is the same in every respect, and its paths are counted
/// whole, past a limit not at all.
pub(super) struct Memo {
    /// Where a jump lands.
    targets: Vec<bool>,
    /// From each state walked whole: the instructions processed, and the
    /// most branches that were pending at once beyond those before it.
    walked: std::collections::HashMap<State, (Taken, usize)>,
    /// The states being walked from, the latest last: when it began
    /// (what was taken by then), the branches pending then, and the most
    /// since.
    open: Vec<(State, Taken, usize, usize)>,
}

/// Whether a state is looked for among those walked whole, and whether it
/// is to be one of them if not.
#[derive(Clone, Copy)]
pub(super) struct Kept {
    pub(super) ask: bool,
    pub(super) begin: bool,
}

/// The instructions processed, in all and by each function: what it
/// processed itself and while on the chain of calls.
#[derive(Clone, Default)]
pub(super) struct Taken {
    pub(super) processed: u32,
    pub(super) functions: Vec<[u32; 2]>,
}

impl Taken {
    /// An instruction of `state`'s function processed: its own, and one
    /// more of each function on the chain of calls (account_processed_insn,
    /// whose subtotals add up to that, each instruction once).
    fn count(&mut self, state: &State) {
        self.processed += 1;
        self.functions[state.subprog][0] += 1;
        let chain = std::iter::once(state.subprog).chain(state.callers.iter().map(|c| c.subprog));
        for f in chain {
            self.functions[f][1] += 1;
        }
    }

    /// What was taken from `before` to `self`.
    fn since(&self, before: &Taken) -> Taken {
        Taken {
            processed: self.processed - before.processed,
            functions: std::iter::zip(&self.functions, &before.functions)
                .map(|(now, then)| [now[0] - then[0], now[1] - then[1]])
                .collect(),
        }
    }
}

impl Memo {
    fn new(insns: &[Insn]) -> Memo {
        let mut targets = vec![false; insns.len()];
        for (i, insn) in insns.iter().enumerate() {
            if insn.jumps() && !matches!(insn.op(), jmp::CALL | jmp::EXIT) {
                let to = i as i64 + insn.jump() + 1;
                if let Some(t) = usize::try_from(to).ok().and_then(|to| targets.get_mut(to)) {
                    *t = true;
                }
            }
        }
        Memo {
            targets,
            walked: std::collections::HashMap::new(),
            open: Vec::new(),
        }
    }

    /// Whether states are kept where a jump lands: at each of them.
    fn kept(&self, at: usize) -> Kept {
        let lands = self.targets[at];
        Kept {
            ask: lands,
            begin: lands,
        }
    }

    /// The instructions the paths from `state` process, if it was walked
    /// before and they stay within the limits; if not, it begins to be
    /// walked from, while there is room.
    fn reached(
        &mut self,
        state: &State,
        taken: &Taken,
        pending: usize,
        kept: Kept,
    ) -> Option<&Taken> {
        if !kept.ask {
            return None;
        }
        let state = &state.canonical();
        if let Some((count, deepest)) = self.walked.get(state) {
            let deepest = *deepest;
            if taken.processed + count.processed > COMPLEXITY_LIMIT_INSNS
                || pending + deepest > COMPLEXITY_LIMIT_JMP_SEQ
            {
                return None;
            }
            self.pushed(pending + deepest);
            return self.walked.get(state).map(|(count, _)| count);
        }
        if kept.begin && self.walked.len() + self.open.len() < MEMO_STATES {
            self.open
                .push((state.clone(), taken.clone(), pending, pending));
        }
        None
    }

    /// A branch was left for later: `pending` are waiting.
    fn pushed(&mut self, pending: usize) {
        if let Some(open) = self.open.last_mut() {
            open.3 = open.3.max(pending);
        }
    }

    /// A path ended with `pending` branches waiting: the states whose
    /// paths were all walked are kept.
    fn exit(&mut self, taken: &Taken, pending: usize) {
        while let Some((_, _, before, _)) = self.open.last()
            && *before == pending
        {
            let Some((state, began, before, deepest)) = self.open.pop() else {
                break;
            };
            self.pushed(deepest);
            self.walked
                .insert(state, (taken.since(&began), deepest - before));
        }
    }
}

/// The walk of every path, and what was found on it.
#[derive(Clone, Default)]
pub(super) struct Walk {
    pub(super) checks: Checks,
    /// `insn_processed`, and each function's share.
    pub(super) taken: Taken,
    /// The instructions walked, which [`Memo`] keeps below `processed`.
    #[cfg(test)]
    pub(super) walked: u32,
    /// The lines the loader says, in the order of their places.
    pub(super) lines: Option<Arc<Lines>>,
    /// The deepest chain of calls' stack, each function's rounded up to 16
    /// (`max_stack_depth`), once `check_max_stack_depth` has run.
    pub(super) max_depth: u32,
    /// Where each slot asked about is read, and how much more may be
    /// looked at for all of them together: past that, a slot is taken as
    /// read, and keeps what it holds.
    pub(super) slot_reads: unread_slots::Reads,
    pub(super) slot_effort: usize,
    /// What is known of the program, once a slot is asked about.
    pub(super) known: Option<unread_slots::Known>,
    /// Where paths may meet ([`unread::meets`]).
    pub(super) meets: Vec<bool>,
}

impl Walk {
    pub(super) fn records(&self) -> &[Line] {
        self.lines.as_deref().map_or(&[], |lines| &lines.records)
    }

    /// What master forgets of a number a slot holds, where paths may meet
    /// (found by the half-slot trials of 2026-12-24, run on 7.4): all of it
    /// where no way on reads its low 4 bytes, unless it is known to be 0 and
    /// the high ones are read, when it is one of its copies still; and of a
    /// number spilled whole the high 4 bytes, where only those are not
    /// read. A slot whose reads take too long to tell stays as it is.
    // Apart from the walk's loop, whose every step it would slow.
    #[inline(never)]
    fn forget_slots(&mut self, insns: &[Insn], s: &mut State) {
        /// How many slots a block has.
        const SLOTS: usize = unread_slots::BLOCK / 2;
        let (at, last) = (s.insn, s.frame());
        let (starts, meets) = (&self.checks.starts, &self.meets);
        let (loads, maps) = (&self.checks.loads, &self.checks.maps);
        let map_sizes = |at: Option<usize>| map_sizes(loads, maps, at);
        let calls = s.callers.iter().map(|caller| caller.ret - 1);
        self.slot_reads.within(calls);
        for frame in 0..=last {
            let stack = s.stack_of(frame).0;
            for (n, first) in (0..stack.0.len()).step_by(SLOTS).enumerate() {
                let slots = &stack.0[first..stack.0.len().min(first + SLOTS)];
                let block = (frame, n);
                let read = match self.slot_reads.known(block, at) {
                    Some(read) => read,
                    None if !slots.iter().any(Slot::holds_a_number) => continue,
                    None => {
                        let ask = || {
                            let known = self.known.take();
                            let known =
                                known.unwrap_or_else(|| unread_slots::Known::new(insns, starts));
                            let mut program = unread_slots::Program::with(
                                insns,
                                starts,
                                meets,
                                &map_sizes,
                                known,
                                self.slot_effort,
                            );
                            let read = program.read(block);
                            self.slot_effort = program.effort;
                            self.known = Some(program.known);
                            read
                        };
                        self.slot_reads.read(block, at, ask)
                    }
                };
                // Of each slot some of which is not read, two bits: its
                // high half's, then its low one's.
                let mut unread = !read;
                while unread != 0 {
                    let nth = unread.trailing_zeros() as usize / 2;
                    let halves = unread >> (2 * nth) & 3;
                    unread &= !(3 << (2 * nth));
                    let Some(&slot) = stack.0.get(first + nth) else {
                        break;
                    };
                    let (low_read, high_read) = (halves & 2 == 0, halves & 1 == 0);
                    let left = match slot {
                        _ if !slot.holds_a_number() => continue,
                        _ if !low_read && !(high_read && slot.holds_zero()) => {
                            Slot::Bytes(slot.zeros() & !spill_bytes(4))
                        }
                        // Its copies' link goes with it.
                        Slot::Spill(Reg::Scalar(value, link)) if !high_read => Slot::Narrow {
                            value,
                            size: 4,
                            zeros: 0,
                            link,
                        },
                        _ => continue,
                    };
                    *stack.slot_mut(-8 * ((first + nth) as i64 + 1)) = left;
                }
            }
        }
    }

    /// Goes through the paths once more, only to write what they do: what
    /// the text shows of the values follows from what master forgets of
    /// them, which must decide nothing. `went` is how the walk itself went,
    /// from this same start. Where the two do not go alike there is no
    /// trace. `given` is the program before [`super::constant::wire`].
    pub(super) fn trace(
        mut self,
        insns: &[Insn],
        given: &[Insn],
        options: Options,
        sink: &mut dyn Sink,
        went: (&Checked<()>, &Taken),
    ) {
        let (starts, meets) = (self.checks.starts.clone(), self.meets.clone());
        // What each lookup's instruction names, which the walk does not
        // change.
        let (loads, maps) = (self.checks.loads.clone(), self.checks.maps.clone());
        let lines = self.lines.clone();
        let map_sizes = |at: Option<usize>| map_sizes(&loads, &maps, at);
        let program = unread_slots::Program::new(insns, &starts, &meets, &map_sizes);
        let mut trace = Some(Trace::new(
            insns,
            given,
            &meets,
            program,
            (lines.as_deref(), sink),
        ));
        let quiet = Options {
            explain: false,
            ..options
        };
        let result = self.walk(insns, quiet, &mut trace);
        let refused = |result: &Checked<()>| {
            let refused = result.as_ref().err();
            refused.map(|refused| (refused.errno, refused.line.clone()))
        };
        let (known, taken) = went;
        let alike = refused(&result) == refused(known) && self.taken.processed == taken.processed;
        if let Some(mut trace) = trace {
            if alike && result.is_err() {
                trace.end_line();
            } else {
                // What is refused after the walk has no trace either.
                trace.back_to(Mark::default());
            }
        }
    }

    /// `do_check`: every path from the first instruction, the fall-through
    /// first and the jumps' targets after, last pushed first, with their
    /// trace.
    pub(super) fn walk(
        &mut self,
        insns: &[Insn],
        options: Options,
        trace: &mut Option<Trace<'_>>,
    ) -> Checked<()> {
        let mut regs = [Reg::NotInit; REGS];
        regs[1] = Reg::Ptr(Ptr::Ctx(FIXED), 0);
        regs[FP] = Reg::Ptr(Ptr::Stack(0, FIXED), 0);
        let mut state = State {
            insn: 0,
            regs,
            subreg: [None; REGS],
            stack: Stack::default(),
            subprog: 0,
            callers: Vec::new(),
            history: History::default(),
            forgotten: Forgotten::default(),
            shown: Shown::default(),
            ids: 0,
        };
        let mut pending: Vec<(State, Mark)> = Vec::new();
        let mut memo = Memo::new(insns);
        let forgotten = unread::forgotten(insns, &self.meets);
        loop {
            // A state walked before from here: its paths are counted, and
            // left as a path's exit leaves them.
            let kept = match trace {
                Some(trace) => trace.kept(state.insn, self.taken.processed + 1),
                None => memo.kept(state.insn),
            };
            let done = match memo.reached(&state, &self.taken, pending.len(), kept) {
                Some(count) => {
                    self.taken.processed += count.processed;
                    for (now, more) in std::iter::zip(&mut self.taken.functions, &count.functions) {
                        now[0] += more[0];
                        now[1] += more[1];
                    }
                    true
                }
                None => false,
            };
            if done {
                if let Some(trace) = trace {
                    trace.stopped(&state);
                }
                memo.exit(&self.taken, pending.len());
                match pending.pop() {
                    Some((next, mark)) => {
                        if let Some(trace) = trace {
                            trace.back_to(mark);
                        }
                        state = next;
                    }
                    None => return Ok(()),
                }
                continue;
            }
            self.taken.count(&state);
            #[cfg(test)]
            {
                self.walked += 1;
            }
            if self.taken.processed > COMPLEXITY_LIMIT_INSNS {
                return refuse(
                    E2BIG,
                    format!(
                        "BPF program is too large. Processed {} insn",
                        self.taken.processed
                    ),
                );
            }
            let (at, frame) = (state.insn, state.frame());
            state.forgotten.0 |= forgotten[at];
            // A register nothing reads any more is no copy.
            for (reg, value) in state.regs[..FP].iter_mut().enumerate() {
                if let Reg::Scalar(_, link) = value
                    && forgotten[at] & (1 << reg) != 0
                {
                    *link = Link::NONE;
                }
            }
            if self.meets[at] {
                self.forget_slots(insns, &mut state);
            }
            let returning = trace.as_mut().and_then(|trace| {
                trace.arrive(&mut state, &self.checks.maps, self.taken.processed);
                let insn = insns[at];
                let returns = insn.jumps() && insn.op() == jmp::EXIT && frame > 0;
                returns.then(|| Trace::frame(&state, &self.checks.maps))
            });
            let before = state.regs;
            let step = match self.checks.step(insns, &mut state, options) {
                Ok(step) => step,
                Err(mut refused) => {
                    if let Some(about) = refused.about.take().filter(|_| options.explain) {
                        let map_sizes = |at: Option<usize>| {
                            map_sizes(&self.checks.loads, &self.checks.maps, at)
                        };
                        let path = Path {
                            insns,
                            starts: &self.checks.starts,
                            meets: &self.meets,
                            map_sizes: &map_sizes,
                            at,
                            frame,
                        };
                        refused.report = Some(Box::new(about.report(&state.history, &path)));
                    }
                    return Err(refused);
                }
            };
            let step = match step {
                Step::Split(mut other) => {
                    // Its history gets no change: master explains a refusal
                    // on this way without the AND or OR (rows of 2026-12-23).
                    other.insn = at + 1;
                    Trace::waits(&mut other);
                    pending.push((*other, trace.as_ref().map(Trace::here).unwrap_or_default()));
                    memo.pushed(pending.len());
                    few_enough(pending.len())?;
                    Step::Next(at + 1)
                }
                step => step,
            };
            match step {
                Step::Split(_) => {}
                Step::Next(next) => {
                    let insn = insns[at];
                    if state.frame() == frame {
                        let now = state.regs;
                        let read = self.checks.touched.read;
                        state
                            .history
                            .record(at, insn, &before, &now, &mut state.forgotten, read);
                        let mut history = std::mem::take(&mut state.history);
                        history
                            .record_stack(at, insn, &self.checks.touched, |slot| state.held(slot));
                        state.history = history;
                    }
                    if state.frame() > frame {
                        // Nothing but an explanation asks for it.
                        if options.explain {
                            let unread = Forgotten(forgotten[next]);
                            state.history.called(at, &before, unread);
                        }
                    } else if state.frame() < frame {
                        state.history.push(at, Event::Returned(state.regs[0]));
                    }
                    if state.frame() != frame {
                        state.forgotten = Forgotten::default();
                    }
                    state.insn = next;
                    if let Some(trace) = trace {
                        if state.frame() > frame {
                            trace.entered(&mut state, &self.checks.maps);
                        } else if state.frame() < frame {
                            trace.returned(
                                &returning.unwrap_or_default(),
                                &mut state,
                                &self.checks.maps,
                            );
                        } else {
                            trace.done(&mut state, insn, &before, &self.checks.touched);
                        }
                    }
                }
                // It goes one way only, which master names as it names
                // either way of a fork.
                Step::Decided(next, taken) => {
                    state.history.push(at, Event::Branch { taken });
                    state.insn = next;
                    if let Some(trace) = trace {
                        // Copies past those a jump tells are none now, which
                        // is not listed.
                        let now = state.regs;
                        trace.done(&mut state, insns[at], &now, &self.checks.touched);
                        trace.went_on(&mut state, &self.checks.maps);
                    }
                }
                Step::Branch(fall, target, learn) => {
                    let fork = trace.is_some().then(|| state.clone());
                    let mut other = state.clone();
                    other.insn = target;
                    other.history.push(at, Event::Branch { taken: true });
                    state.history.push(at, Event::Branch { taken: false });
                    learn.tell(&mut other, &mut state);
                    // What it told of a lookup's result is not listed, but
                    // in the registers compared.
                    let forks = match (&fork, learn) {
                        (Some(_), Learn::Null(..) | Learn::NotNull(..)) => {
                            Some((other.clone(), state.clone()))
                        }
                        (Some(fork), _) => Some((fork.clone(), fork.clone())),
                        _ => None,
                    };
                    let jump = insns[state.insn];
                    other.sync(jump);
                    state.sync(jump);
                    if let Some((there, here)) = &forks {
                        Trace::branched(&mut other, jump, there, true);
                        Trace::branched(&mut state, jump, here, false);
                    }
                    pending.push((other, trace.as_ref().map(Trace::here).unwrap_or_default()));
                    memo.pushed(pending.len());
                    // Before the jump's line tells anything of it.
                    few_enough(pending.len())?;
                    if let Some(trace) = trace {
                        trace.went_on(&mut state, &self.checks.maps);
                    }
                    state.insn = fall;
                }
                Step::Exit => {
                    memo.exit(&self.taken, pending.len());
                    if let Some(trace) = trace {
                        trace.end_line();
                    }
                    match pending.pop() {
                        Some((next, mark)) => {
                            if let Some(trace) = trace {
                                trace.back_to(mark);
                            }
                            state = next;
                        }
                        None => return Ok(()),
                    }
                }
            }
        }
    }

    /// What the rewrites after the walk depend on.
    pub(super) fn facts<'a>(&'a self, insns: &'a [Insn], options: Options) -> rewrite::Facts<'a> {
        rewrite::Facts {
            insns,
            seen: &self.checks.seen,
            through_ctx: &self.checks.through_ctx,
            lookups: &self.checks.lookups,
            maps: &self.checks.maps,
            zext: &self.checks.zext,
            rnd_hi32: options.rnd_hi32,
        }
    }

    /// What each function found took, the main program's first.
    pub(super) fn functions(&self) -> Vec<Function> {
        std::iter::zip(&self.taken.functions, &self.checks.depth)
            .enumerate()
            .map(|(f, (&[own, total], depth))| Function {
                declared: self.checks.declared.get(f).cloned(),
                own,
                total,
                stack: depth.div_ceil(8) * 8,
            })
            .collect()
    }

    /// The functions left once the stack is checked: one no path came to is
    /// removed with its instructions, before the other rewrites.
    pub(super) fn kept_functions(&self) -> Vec<Function> {
        std::iter::zip(self.functions(), &self.checks.starts)
            .filter(|&(_, &start)| self.checks.seen[start])
            .map(|(function, _)| function)
            .collect()
    }

    /// `check_max_stack_depth`, after the walk: along every chain of calls
    /// and references from the main program, in the instructions' order,
    /// whether or not a path took them, no function comes twice, each one's
    /// stack rounded up to 16 bytes, as Linux does with the JIT on, adds up
    /// to [`MAX_STACK`] bytes at most, and no chain is more than
    /// [`MAX_CALL_FRAMES`] frames deep. A chain is followed only where it
    /// may be refused, so that the first one that is is the one Linux
    /// finds.
    pub(super) fn max_stack_depth(&mut self, insns: &[Insn]) -> Checked<()> {
        let n = self.checks.starts.len();
        let round =
            |f: usize| i64::from((self.checks.depth[f].div_ceil(8) * 8).next_multiple_of(16));
        let links = links(insns, &self.checks.starts);
        // For each function at each frame (1 the main program's), the
        // deepest stack of the chains below it and whether one of them goes
        // past the most frames, as one that is a circle does.
        let mut below = vec![[None::<(i64, bool)>; MAX_CALL_FRAMES + 1]; n];
        fn measure(
            f: usize,
            frame: usize,
            links: &[Vec<(usize, usize)>],
            round: &dyn Fn(usize) -> i64,
            below: &mut [[Option<(i64, bool)>; MAX_CALL_FRAMES + 1]],
        ) -> (i64, bool) {
            if let Some(m) = below[f][frame] {
                return m;
            }
            let mut m = (round(f), false);
            if frame >= MAX_CALL_FRAMES {
                m.1 = !links[f].is_empty();
            } else {
                for &(_, g) in &links[f] {
                    let (depth, deep) = measure(g, frame + 1, links, round, below);
                    m = (m.0.max(round(f) + depth), m.1 || deep);
                }
            }
            below[f][frame] = Some(m);
            m
        }
        // `chain` has the functions down to `f`, each with the stack to its end.
        fn walk(
            f: usize,
            chain: &mut Vec<(usize, i64)>,
            links: &[Vec<(usize, usize)>],
            round: &dyn Fn(usize) -> i64,
            below: &mut [[Option<(i64, bool)>; MAX_CALL_FRAMES + 1]],
            max: &mut i64,
            declared: &[Declared],
        ) -> Checked<()> {
            let depth = chain.last().map_or(0, |&(_, depth)| depth) + round(f);
            chain.push((f, depth));
            let frames = chain.len();
            *max = (*max).max(depth);
            if depth > MAX_STACK {
                return refuse(
                    EACCES,
                    format!("combined stack size of {frames} calls is {depth}. Too large"),
                );
            }
            for &(at, g) in &links[f] {
                if chain.iter().any(|&(f, _)| f == g) {
                    return recursive(at, "call or callback", declared, [f, g]);
                }
                if frames >= MAX_CALL_FRAMES {
                    return refuse(
                        E2BIG,
                        format!("the call stack of {frames} frames is too deep !"),
                    );
                }
                // A chain that cannot fail adds only its deepest stack to
                // the maximum, as Linux's walk of it would.
                let (d, deep) = measure(g, frames + 1, links, round, below);
                if depth + d <= MAX_STACK && !deep {
                    *max = (*max).max(depth + d);
                    continue;
                }
                walk(g, chain, links, round, below, max, declared)?;
            }
            chain.pop();
            Ok(())
        }
        let mut max = 0;
        let chain = &mut Vec::new();
        let declared = &self.checks.declared;
        let result = walk(0, chain, &links, &round, &mut below, &mut max, declared);
        self.max_depth = max as u32;
        result
    }
}

/// Whether the ways left for later are not too many.
fn few_enough(pending: usize) -> Checked<()> {
    if pending > COMPLEXITY_LIMIT_JMP_SEQ {
        return refuse(
            E2BIG,
            format!("The sequence of {pending} jumps is too complex."),
        );
    }
    Ok(())
}
