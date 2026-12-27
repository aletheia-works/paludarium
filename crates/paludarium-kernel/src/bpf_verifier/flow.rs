//! The loops of a program, one in another, and an order to look at its
//! instructions in: what the verifier that Linux has after 7.4 needs before
//! its walk. Nothing calls it yet but its tests, as that verifier is not
//! written.
//!
//! Written from `Documentation/bpf/verifier.rst` of Linux master and from its
//! answers (the trials of 2026-12-26 on the daily build of 2026-12-25,
//! 258de9dd01ca), not from its code. The document asks for a weak topological
//! order: a reverse post order in which each loop is in one piece, so that
//! both ways of a branch come before where they meet, and a loop before what
//! is after it.
//!
//! The loops are found as Havlak found them (Nesting of Reducible and
//! Irreducible Loops, 1997): from the last instruction a walk comes to back
//! to the first, each that a later one leads back to is a header, and its
//! loop is what comes to those later ones without passing it, with a loop
//! found before taken as one.
use super::{Insn, body, class, func, jmp, mode, unread};

/// The most loops one in another: master took 16 and refused 17 in the trials.
pub(super) const MOST_NESTED: u32 = 16;

const NONE: u32 = u32::MAX;

/// A loop, by the instruction each of its trips starts at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Loop {
    pub(super) header: usize,
    /// The header of the loop right around it.
    pub(super) outer: Option<usize>,
    /// How many loops it is in, itself among them.
    pub(super) depth: u32,
    /// The first instruction that leads back to the header.
    pub(super) back: usize,
    /// Whether an instruction of it leads out of it.
    pub(super) exits: bool,
    /// Whether it is entered elsewhere than at its header too, which
    /// [`Flow::order`] cannot put before all of it.
    pub(super) entered_within: bool,
}

/// The first loop in as many others as [`MOST_NESTED`], which master refuses
/// with `E2BIG` and "Too many nested loops at" `back`, also where a loop that
/// nothing leads out of stands before or after it (measured on 2026-12-27).
/// Which of several it names, and which way back, is not measured.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct TooDeep {
    pub(super) header: usize,
    /// The first instruction that leads back to the header.
    pub(super) back: usize,
}

/// How the instructions of a program follow each other. A
/// `BPF_LD_IMM64`'s second half is none of them.
pub(super) struct Flow {
    /// Those a way leads to, each function's together, in the order of
    /// the functions.
    pub(super) order: Vec<u32>,
    /// The loops, each after those it is in.
    pub(super) loops: Vec<Loop>,
    /// For each instruction the header of the innermost loop it is in, its
    /// own if it is one, or [`NONE`].
    innermost: Vec<u32>,
}

/// Where the instructions of a program lead, each in its function: the next
/// one, where it jumps, and for what may end the function by itself, a packet
/// load (`BPF_LD_ABS`, `BPF_LD_IND`) or `bpf_tail_call`, its last exit. In a
/// function without an exit such a one leads to the next alone, so that a
/// loop with no other way out "never exits" (measured on 2026-12-27, on the
/// same build).
struct Ways<'a> {
    insns: &'a [Insn],
    starts: &'a [usize],
    /// The last exit of each function.
    ends: Vec<Option<usize>>,
}

impl<'a> Ways<'a> {
    fn new(insns: &'a [Insn], starts: &'a [usize]) -> Ways<'a> {
        let is_exit = |&i: &usize| insns[i].jumps() && insns[i].op() == jmp::EXIT;
        let last = |f| body(starts, insns.len(), f).rev().find(is_exit);
        Ways {
            insns,
            starts,
            ends: (0..starts.len()).map(last).collect(),
        }
    }

    fn of(&self, i: usize) -> impl Iterator<Item = usize> + use<> {
        let insn = self.insns[i];
        let (on, target) = unread::next(self.insns, i);
        let next = on.then_some(i + if insn.ldimm64() { 2 } else { 1 });
        let packet = insn.class() == class::LD && matches!(insn.mode(), mode::ABS | mode::IND);
        let called = insn.code == class::JMP | jmp::CALL && insn.src == 0;
        let end = (packet || called && insn.imm == func::TAIL_CALL)
            .then(|| self.ends[self.starts.partition_point(|&start| start <= i) - 1])
            .flatten();
        let len = self.insns.len();
        [next, target, end]
            .into_iter()
            .flatten()
            .filter(move |&to| to < len)
    }
}

/// A walk of the functions, down the ways in the order of [`Ways::of`], which
/// is master's by the order its walk has: `nodes` are the
/// instructions as it comes to them, and it is by their places there that
/// the others name one.
struct Walked {
    nodes: Vec<u32>,
    /// Where each instruction is in `nodes`, or [`NONE`].
    place: Vec<u32>,
    /// The last one come to before it turned back from each.
    last: Vec<u32>,
    /// In the order it turned back from them.
    done: Vec<u32>,
    /// How many were done after each function.
    ends: Vec<usize>,
}

impl Walked {
    fn new(ways: &Ways) -> Walked {
        let (insns, starts) = (ways.insns, ways.starts);
        let mut walked = Walked {
            nodes: Vec::with_capacity(insns.len()),
            place: vec![NONE; insns.len()],
            last: Vec::with_capacity(insns.len()),
            done: Vec::with_capacity(insns.len()),
            ends: Vec::with_capacity(starts.len()),
        };
        for &start in starts {
            walked.function(ways, start);
            walked.ends.push(walked.done.len());
        }
        walked
    }

    fn function(&mut self, ways: &Ways, start: usize) {
        if self.place[start] != NONE {
            return;
        }
        let mut open = vec![(self.come_to(start), 0)];
        while let Some((node, taken)) = open.last_mut() {
            let (at, nth) = (*node, *taken);
            *taken += 1;
            match ways.of(self.nodes[at as usize] as usize).nth(nth) {
                Some(to) if self.place[to] == NONE => open.push((self.come_to(to), 0)),
                Some(_) => {}
                None => {
                    self.last[at as usize] = self.nodes.len() as u32 - 1;
                    self.done.push(at);
                    open.pop();
                }
            }
        }
    }

    fn come_to(&mut self, insn: usize) -> u32 {
        let node = self.nodes.len() as u32;
        self.place[insn] = node;
        self.nodes.push(insn as u32);
        self.last.push(node);
        node
    }

    /// Whether the walk came to `node` by way of `from`, or it is that.
    fn below(&self, from: u32, node: u32) -> bool {
        from <= node && node <= self.last[from as usize]
    }
}

/// The loop that `node` was put in last, by its header, or itself:
/// `into` leads there, and is made shorter. Each step counts in `looked`.
fn outermost(into: &mut [u32], mut node: u32, looked: &mut usize) -> u32 {
    while into[node as usize] != node {
        *looked += 1;
        let on = into[into[node as usize] as usize];
        into[node as usize] = on;
        node = on;
    }
    node
}

impl Flow {
    /// `starts` are where the functions begin, each jump staying in its own.
    /// A program whose loops are one in another too often has no other
    /// answer: the work for those would grow with their number.
    pub(super) fn new(insns: &[Insn], starts: &[usize]) -> Result<Flow, TooDeep> {
        Flow::counted(insns, starts).0
    }

    /// The same, and how often it looked at a way from one instruction to
    /// another, or at the loop around one.
    fn counted(insns: &[Insn], starts: &[usize]) -> (Result<Flow, TooDeep>, usize) {
        let ways = Ways::new(insns, starts);
        let mut looked = 0;
        let walked = Walked::new(&ways);
        let nodes = walked.nodes.len();
        // Those that lead to each.
        let from = {
            let mut from = vec![Vec::new(); nodes];
            for (node, &insn) in walked.nodes.iter().enumerate() {
                for to in ways.of(insn as usize) {
                    from[walked.place[to] as usize].push(node as u32);
                }
            }
            from
        };
        // The header of the loop right around each, but for a header its
        // own loop.
        let mut outer = vec![NONE; nodes];
        let mut header = vec![false; nodes];
        // How many loops are one in another from each header inwards.
        let mut height = vec![0u32; nodes];
        let mut entered: Vec<Vec<u32>> = vec![Vec::new(); nodes];
        let mut into: Vec<u32> = (0..nodes as u32).collect();
        for head in (0..nodes as u32).rev() {
            let mut body = Vec::new();
            for &node in &from[head as usize] {
                looked += 1;
                if !walked.below(head, node) {
                    continue;
                }
                header[head as usize] = true;
                let node = outermost(&mut into, node, &mut looked);
                if node != head && outer[node as usize] != head {
                    outer[node as usize] = head;
                    body.push(node);
                }
            }
            if !header[head as usize] {
                continue;
            }
            let (mut at, mut inner) = (0, 0);
            while let Some(&node) = body.get(at) {
                at += 1;
                inner = inner.max(height[node as usize]);
                let within = std::mem::take(&mut entered[node as usize]);
                // What leads back to a header is in its loop.
                let before = from[node as usize]
                    .iter()
                    .filter(|&&before| !walked.below(node, before));
                for &before in before.chain(&within) {
                    looked += 1;
                    let before = outermost(&mut into, before, &mut looked);
                    if !walked.below(head, before) {
                        entered[head as usize].push(before);
                    } else if before != head && outer[before as usize] != head {
                        outer[before as usize] = head;
                        body.push(before);
                    }
                }
                entered[node as usize] = within;
            }
            height[head as usize] = inner + 1;
            // Such a way in is looked at again for each loop around. Once the
            // program is refused for those, one is enough: the loops around
            // may then lack some of their instructions, but each is still
            // found.
            if inner >= MOST_NESTED {
                entered[head as usize].truncate(1);
            }
            for node in body {
                into[node as usize] = head;
            }
        }
        let mut flow = Flow {
            order: order(&walked, &outer, &header),
            loops: Vec::new(),
            innermost: vec![NONE; insns.len()],
        };
        let mut nth = vec![0; nodes];
        for (node, &insn) in walked.nodes.iter().enumerate() {
            let around = outer[node];
            let around = (around != NONE).then(|| nth[around as usize]);
            if header[node] {
                let outer = around.map(|around: usize| flow.loops[around]);
                let depth = outer.map_or(1, |outer| outer.depth + 1);
                let back = from[node].iter().filter(|&&n| walked.below(node as u32, n));
                let back = back.map(|&n| walked.nodes[n as usize]).min();
                let (header, back) = (insn as usize, back.unwrap_or(insn) as usize);
                if depth > MOST_NESTED {
                    return (Err(TooDeep { header, back }), looked);
                }
                nth[node] = flow.loops.len();
                flow.loops.push(Loop {
                    header,
                    outer: outer.map(|outer| outer.header),
                    depth,
                    back,
                    exits: false,
                    entered_within: !entered[node].is_empty(),
                });
                flow.innermost[insn as usize] = insn;
            } else if let Some(around) = around {
                flow.innermost[insn as usize] = flow.loops[around].header as u32;
            }
        }
        looked += flow.find_exits(&ways, &nth, &walked);
        (Ok(flow), looked)
    }

    /// Sets [`Loop::exits`], in [`MOST_NESTED`] steps from each side of a way
    /// at most. How many it took.
    fn find_exits(&mut self, ways: &Ways, nth: &[usize], walked: &Walked) -> usize {
        let mut looked = 0;
        let place = |insn: usize| nth[walked.place[insn] as usize];
        for &insn in &walked.nodes {
            for to in ways.of(insn as usize) {
                let mut left = self.header(insn as usize);
                let mut kept = self.header(to);
                // Up from both to the loop that they share.
                while left != kept {
                    looked += 1;
                    let depth =
                        |header: Option<usize>| header.map_or(0, |h| self.loops[place(h)].depth);
                    let (from, to) = (depth(left), depth(kept));
                    if from >= to
                        && let Some(header) = left
                    {
                        self.loops[place(header)].exits = true;
                        left = self.loops[place(header)].outer;
                    }
                    if to >= from
                        && let Some(header) = kept
                    {
                        kept = self.loops[place(header)].outer;
                    }
                }
            }
        }
        looked
    }

    /// The header of the innermost loop the instruction is in, itself if it
    /// is one.
    pub(super) fn header(&self, insn: usize) -> Option<usize> {
        let header = self.innermost[insn];
        (header != NONE).then_some(header as usize)
    }

    /// The first loop that nothing leads out of, which master refuses with
    /// "loop at insn" [`Loop::header`] "never exits".
    pub(super) fn endless(&self) -> Option<&Loop> {
        self.loops.iter().find(|l| !l.exits)
    }
}

/// The instructions of [`Flow::order`]: in the order opposite to that the
/// walk turned back from them, but those of a loop right after its header.
fn order(walked: &Walked, outer: &[u32], header: &[bool]) -> Vec<u32> {
    let nodes = walked.nodes.len();
    let mut order = Vec::with_capacity(nodes);
    // What is right in each loop, a loop of those by its header.
    let (mut first, mut next) = (vec![NONE; nodes], vec![NONE; nodes]);
    let mut begin = 0;
    for &end in &walked.ends {
        let mut outside = NONE;
        for &node in &walked.done[begin..end] {
            let list = match outer[node as usize] {
                NONE => &mut outside,
                around => &mut first[around as usize],
            };
            next[node as usize] = std::mem::replace(list, node);
        }
        begin = end;
        let mut open = vec![outside];
        while let Some(node) = open.pop() {
            if node == NONE {
                continue;
            }
            order.push(walked.nodes[node as usize]);
            open.push(next[node as usize]);
            if header[node as usize] {
                open.push(first[node as usize]);
            }
        }
    }
    order
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(insns: &[Insn], starts: &[usize]) -> Flow {
        Flow::new(insns, starts).unwrap()
    }

    fn insn(code: u8, dst: u8, off: i16, imm: i32) -> Insn {
        Insn {
            code,
            dst,
            src: 0,
            off,
            imm,
        }
    }
    const MOV: Insn = Insn {
        code: 0xb7,
        dst: 0,
        src: 0,
        off: 0,
        imm: 0,
    };
    const EXIT: Insn = Insn { code: 0x95, ..MOV };
    /// `BPF_LD_ABS` of a byte.
    const PACKET: Insn = Insn { code: 0x30, ..MOV };
    /// `BPF_LD_IND` of a byte.
    const BY_REGISTER: Insn = Insn { code: 0x50, ..MOV };
    /// `if r0 == 0` jumps by `off`, as in the assembler.
    fn jump_if(off: i16) -> Insn {
        insn(0x15, 0, off, 0)
    }
    fn goto(off: i16) -> Insn {
        insn(0x05, 0, off, 0)
    }

    /// The loops by what they are: among the instructions `on`, those that
    /// lead to each other, but not by way of the headers left out, are a
    /// loop, and its header is the first the walk comes to.
    fn by_definition(
        ways: &Ways,
        place: &[u32],
        on: &[usize],
        headers: &mut Vec<usize>,
        found: &mut Vec<(usize, Vec<usize>)>,
    ) {
        let mut left = on.to_vec();
        while let Some(&one) = left.first() {
            let reach = |from: usize| {
                let mut seen = vec![false; ways.insns.len()];
                let mut work = vec![from];
                while let Some(at) = work.pop() {
                    for to in ways.of(at) {
                        if on.contains(&to) && !headers.contains(&to) && !seen[to] {
                            seen[to] = true;
                            work.push(to);
                        }
                    }
                }
                seen
            };
            let from_one = reach(one);
            let together: Vec<usize> = left
                .iter()
                .copied()
                .filter(|&other| from_one[other] && reach(other)[one])
                .collect();
            if together.is_empty() {
                left.retain(|&other| other != one);
                continue;
            }
            left.retain(|other| !together.contains(other));
            let header = *together.iter().min_by_key(|&&i| place[i]).unwrap();
            headers.push(header);
            by_definition(ways, place, &together, headers, found);
            headers.pop();
            found.push((header, together));
        }
    }

    /// Checks what [`Flow`] says of a program against what each word of it
    /// means. Whether it had a loop entered within.
    fn check(insns: &[Insn], starts: &[usize]) -> bool {
        let flow = flow(insns, starts);
        let ways = Ways::new(insns, starts);
        let walked = Walked::new(&ways);
        let reached: Vec<usize> = walked.nodes.iter().map(|&i| i as usize).collect();
        let mut found = Vec::new();
        by_definition(&ways, &walked.place, &reached, &mut Vec::new(), &mut found);
        found.sort_by_key(|&(header, _)| walked.place[header]);
        assert_eq!(
            flow.loops.iter().map(|l| l.header).collect::<Vec<_>>(),
            found.iter().map(|&(header, _)| header).collect::<Vec<_>>(),
            "{insns:?}"
        );
        let mut order: Vec<usize> = flow.order.iter().map(|&i| i as usize).collect();
        let at = |insn: usize| order.iter().position(|&i| i == insn).unwrap();
        for (l, (header, body)) in flow.loops.iter().zip(&found) {
            let around = found.iter().filter(|(_, b)| b.contains(header));
            assert_eq!(l.depth as usize, around.clone().count());
            let outer = around.filter(|(h, _)| h != header);
            let outer = outer.min_by_key(|(_, b)| b.len()).map(|&(h, _)| h);
            assert_eq!(l.outer, outer);
            let leaves = |&i: &usize| ways.of(i).any(|to| !body.contains(&to));
            assert_eq!(l.exits, body.iter().any(leaves), "{insns:?} {l:?}");
            let back = |&&i: &&usize| ways.of(i).any(|to| to == *header);
            assert_eq!(l.back, *body.iter().filter(back).min().unwrap());
            let enters = |&i: &usize| {
                !body.contains(&i) && ways.of(i).any(|to| to != *header && body.contains(&to))
            };
            assert_eq!(
                l.entered_within,
                reached.iter().any(enters),
                "{insns:?} {l:?}"
            );
            // In one piece, its header first.
            let places: Vec<usize> = body.iter().map(|&i| at(i)).collect();
            let first = *places.iter().min().unwrap();
            assert_eq!(first, at(*header));
            assert_eq!(places.iter().max().unwrap() - first + 1, body.len());
        }
        for &i in &reached {
            let inner = found.iter().filter(|(_, b)| b.contains(&i));
            let inner = inner.min_by_key(|(_, b)| b.len()).map(|&(h, _)| h);
            assert_eq!(flow.header(i), inner);
            for to in ways.of(i) {
                // An instruction comes before those it leads to, but where
                // it leads back to a header.
                let right = at(i) < at(to) || found.iter().any(|(h, b)| *h == to && b.contains(&i));
                assert!(right, "{insns:?} {i} {to} {order:?}");
            }
        }
        order.sort_unstable();
        let mut reached = reached;
        reached.sort_unstable();
        assert_eq!(order, reached);
        flow.loops.iter().any(|l| l.entered_within)
    }

    #[test]
    fn a_loop_comes_before_what_is_after_it() {
        // A loop with a way out in its middle, to what is before the
        // rest of the loop in the program.
        let p = [MOV, jump_if(2), MOV, EXIT, MOV, goto(-5)];
        check(&p, &[0]);
        let flow = self::flow(&p, &[0]);
        assert_eq!(flow.order, [0, 1, 4, 5, 2, 3]);
        assert_eq!(flow.header(4), Some(1));
        assert_eq!(flow.header(2), None);
        assert_eq!(flow.endless(), None);
        // One that is walked before what is after it: the order the walk
        // turned back in, reversed, would have that in the middle, 0 1 4 2 3.
        let p = [MOV, jump_if(2), MOV, goto(-3), EXIT];
        assert_eq!(self::flow(&p, &[0]).order, [0, 1, 2, 3, 4]);
        // Both ways of a branch, then where they meet.
        let p = [jump_if(2), MOV, goto(1), MOV, EXIT];
        assert_eq!(self::flow(&p, &[0]).order, [0, 3, 1, 2, 4]);
        // A BPF_LD_IMM64 is one instruction, and each function by itself.
        let wide = [insn(0x18, 0, 0, 0), insn(0, 0, 0, 0)];
        let p = [wide[0], wide[1], EXIT, MOV, jump_if(-2), EXIT];
        let flow = self::flow(&p, &[0, 3]);
        assert_eq!(flow.order, [0, 2, 3, 4, 5]);
        assert_eq!(flow.loops[0].header, 3);
    }

    /// Master's answers of 2026-12-26 (258de9dd01ca): the loop it names, and
    /// that a way out is enough here, whether or not a value takes it.
    #[test]
    fn a_loop_nothing_leads_out_of_is_told_by_its_header() {
        let call = insn(0x85, 0, 0, 7);
        let flow = self::flow(&[call, goto(-2)], &[0]);
        assert_eq!(flow.endless().map(|l| l.header), Some(0));
        // A way out that no value takes is one here.
        let flow = self::flow(&[MOV, MOV, jump_if(-2), EXIT], &[0]);
        assert_eq!(flow.endless(), None);
    }

    /// Master's answers of 2026-12-27, of the same build: a packet load and a
    /// call of another program lead to the function's last exit too, if it has
    /// one, and what the walk comes to in turn.
    #[test]
    fn what_may_end_the_function_leads_to_its_last_exit() {
        let (call, tail) = (insn(0x85, 0, 0, 7), insn(0x85, 0, 0, 12));
        for (one, exits) in [(call, false), (PACKET, true), (tail, true)] {
            let p = [MOV, call, jump_if(2), one, goto(-2), MOV, EXIT];
            check(&p, &[0]);
            let found = flow(&p, &[0]);
            let endless = (!exits).then_some(3);
            assert_eq!(found.endless().map(|l| l.header), endless);
            if exits {
                assert_eq!(found.order, [0, 1, 2, 5, 3, 4, 6]);
            }
            let found = flow(&[MOV, one, goto(-2)], &[0]);
            assert_eq!(found.endless().map(|l| l.header), Some(1));
        }
        // The walk goes to the next instruction before the one jumped to, so
        // the order has the one jumped to first.
        let p = [
            MOV,
            call,
            MOV,
            jump_if(2),
            MOV,
            goto(3),
            PACKET,
            MOV,
            goto(-3),
            EXIT,
        ];
        assert_eq!(flow(&p, &[0]).order, [0, 1, 2, 3, 6, 7, 8, 4, 5, 9]);
        // With two exits, for each of them. The second program tells the last
        // from the first: the walk comes to the loop before the exits.
        for one in [PACKET, BY_REGISTER, tail] {
            let two = [MOV, EXIT, MOV, EXIT];
            let p = [
                &[MOV, call, jump_if(3), jump_if(4), MOV, EXIT, one, goto(-2)],
                &two[2..],
            ]
            .concat();
            let found = flow(&p, &[0]);
            assert_eq!(found.order, [0, 1, 2, 6, 7, 3, 8, 9, 4, 5]);
            assert_eq!(found.endless(), None);
            let p = [
                &[MOV, call, jump_if(3), jump_if(4), one, goto(-2)],
                &two[..],
            ]
            .concat();
            let found = flow(&p, &[0]);
            assert_eq!(found.order, [0, 1, 2, 6, 7, 3, 8, 4, 5, 9]);
            assert_eq!(found.endless(), None);
        }
        // Each function has its own.
        let p = [MOV, EXIT, MOV, PACKET, goto(-2)];
        assert_eq!(flow(&p, &[0, 2]).endless().map(|l| l.header), Some(3));
    }

    /// `n` loops one in another, as the guest that was measured has them.
    fn nested(n: usize) -> Vec<Insn> {
        let call = insn(0x85, 0, 0, 7);
        let mut p = vec![call; n];
        for k in 0..n {
            p.extend([call, jump_if(-4 * k as i16 - 3), MOV]);
        }
        p.push(EXIT);
        p
    }

    /// The same: 16 are taken, and "Too many nested loops at 18" and "at 22".
    #[test]
    fn sixteen_loops_may_be_one_in_another() {
        for n in [15, 16] {
            assert_eq!(flow(&nested(n), &[0]).loops.len(), n);
        }
        for (n, back) in [(17, 18), (18, 22)] {
            let refused = Flow::new(&nested(n), &[0]).err();
            assert_eq!(refused, Some(TooDeep { header: 16, back }));
        }
        check(&nested(4), &[0]);
    }

    #[test]
    fn the_loops_of_random_programs_are_those_the_word_means() {
        let mut seed = 1u64;
        let mut random = |n: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 33) as usize % n
        };
        let mut within = 0;
        for _ in 0..3_000 {
            let len = 3 + random(14);
            // Some with a second function, which no jump goes to or leaves.
            let second = if random(3) == 0 {
                1 + random(len - 2)
            } else {
                len
            };
            let p: Vec<Insn> = (0..len)
                .map(|i| {
                    let (from, to) = if i < second {
                        (0, second)
                    } else {
                        (second, len)
                    };
                    let off = (from + random(to - from)) as i16 - i as i16 - 1;
                    match random(7) {
                        _ if i + 1 == to => EXIT,
                        0..=2 => jump_if(off),
                        3 => goto(off),
                        4 => PACKET,
                        _ => MOV,
                    }
                })
                .collect();
            let starts = [0, second];
            let functions = if second < len { 2 } else { 1 };
            within += usize::from(check(&p, &starts[..functions]));
        }
        assert!(within > 300, "{within}");
    }

    /// `n` loops one in another, however many.
    fn nested_far(n: usize) -> Vec<Insn> {
        let mut p = vec![MOV; n];
        for k in 0..n as i32 {
            p.extend([MOV, jump_if(1), insn(0x06, 0, 0, -5 * k - 4), MOV]);
        }
        p.push(EXIT);
        p
    }

    /// However a program's loops are, a way is looked at a bounded number of
    /// times, so that a guest cannot make the pass slow.
    #[test]
    fn the_work_is_linear_in_the_program() {
        let looked = |p: &[Insn], loops: Result<usize, usize>| {
            let (flow, looked) = Flow::counted(p, &[0]);
            let found = flow.map(|flow| flow.loops.len());
            assert_eq!(found.map_err(|deep| deep.header), loops);
            looked as f64 / p.len() as f64
        };
        let deep = |n| looked(&nested_far(n), Err(16));
        let (small, large) = (deep(2_000), deep(100_000));
        assert!(small > 1.0 && large < small + 0.1, "{small} {large}");
        // All led back to from the innermost, whose instructions are in a loop
        // more each time.
        let from_within = |n: usize| {
            let mut p = vec![MOV; n];
            p.extend(vec![jump_if(-(n as i16) - 1); n]);
            p.push(EXIT);
            looked(&p, Err(16))
        };
        let (small, large) = (from_within(2_000), from_within(30_000));
        assert!(small > 1.0 && large < small + 0.1, "{small} {large}");
        // Ways to all their insides from before the loops, which the walk
        // comes to after them.
        let entered = |n: usize| {
            let mut p = vec![jump_if(n as i16); n + 1];
            p.extend(nested_far(n));
            looked(&p, Err(n + 1 + 16))
        };
        let (small, large) = (entered(2_000), entered(30_000));
        assert!(small > 1.0 && large < small + 0.1, "{small} {large}");
        // As deep as they may be, with many ways into the innermost.
        let shallow = |ways: usize| {
            let loops = nested_far(MOST_NESTED as usize);
            let inside = MOST_NESTED as usize - 1;
            // To the loops, which the walk comes to first, and then to the
            // innermost, past its header.
            let mut p: Vec<Insn> = (0..ways)
                .map(|i| jump_if((ways - i + inside) as i16))
                .collect();
            p.extend(loops);
            looked(&p, Ok(MOST_NESTED as usize))
        };
        let (small, large) = (shallow(1_000), shallow(30_000));
        assert!(large > 16.0 && large < small * 1.1, "{small} {large}");
        // A long loop.
        let mut p = vec![MOV; 999_997];
        p.extend([jump_if(1), insn(0x06, 0, 0, -999_999), EXIT]);
        assert!(looked(&p, Ok(1)) < 3.0);
    }
}
