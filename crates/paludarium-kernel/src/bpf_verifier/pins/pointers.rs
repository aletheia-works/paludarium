//! What the verifier decides where a pointer is moved far, a jump tells the
//! copies of a number, and a function has what only the main program may,
//! pinned in `pointers.txt` as `memory.txt` is.
//!
//! `PALUDARIUM_BLESS=1 cargo test -p paludarium-kernel bpf_verifier::pins`
//! writes the file anew.
use super::memory::{BOTH_WAYS, add, copy, lookup, maps, mov, unknown};
use super::*;

/// The number of programs: three of seven move a pointer, three have copies
/// and one has functions.
const PROGRAMS: usize = 3500;

/// The most a pointer may be moved, and one more.
const FAR: i32 = 1 << 29;

fn exit() -> Insn {
    i(0x95, 0, 0, 0, 0)
}

/// A number within `bits` bits, plus a constant.
fn within(p: &mut Vec<Insn>, rng: &mut Rng, r: u8) {
    p.extend([
        i(0x61, r, 6, 0, 0),
        i(0x57, r, 0, 0, rng.pick(&[0, 1, 4, 7, 8, 15, 255])),
    ]);
    let far = rng.pick(&[0, 0, 0, FAR, FAR / 2, -FAR, -FAR / 2]);
    let near = rng.pick(&[0, 0, 1, -1, -8, 8, -7, 7]);
    p.push(add(r, far + near));
}

/// A pointer of some kind, moved by constants and by numbers that are not
/// known, some of them far, then used or not.
fn far(rng: &mut Rng) -> Vec<Insn> {
    let mut p = vec![copy(6, 1), i(0x62, 10, 0, -4, 0), i(0x7a, 10, 0, -16, 0)];
    match rng.below(16) {
        0..=8 => {
            lookup(&mut p, BOTH_WAYS, -4);
            p.push(copy(9, 0));
        }
        9..=12 => p.extend([copy(9, 10), add(9, -16)]),
        13 | 14 => p.push(copy(9, 6)),
        _ => p.extend([i(0x18, 9, 1, 0, BOTH_WAYS), i(0, 0, 0, 0, 0)]),
    }
    for _ in 0..1 + rng.below(4) {
        let by = match rng.below(8) {
            0..=2 => {
                let far = rng.pick(&[0, FAR, FAR / 2, -FAR, -FAR / 2]);
                p.push(add(9, far + rng.pick(&[0, 1, -1, 4, -4, 8, -8])));
                continue;
            }
            3..=5 => {
                within(&mut p, rng, 8);
                8
            }
            6 => {
                // Any number, what its sign says of it, or its upper bits.
                p.push(i(0x79, 8, 10, -24, 0));
                match rng.below(4) {
                    0 => {}
                    1 => p.extend([i(0x75, 8, 0, 2, rng.pick(&[-1, 0, 8])), mov(0, 0), exit()]),
                    2 => p.extend([i(0xc5, 8, 0, 2, 0), mov(0, 0), exit()]),
                    _ => p.push(i(0x77, 8, 0, 0, rng.pick(&[1, 1, 34, 35]))),
                }
                8
            }
            _ => {
                unknown(&mut p, rng, 8);
                8
            }
        };
        match rng.below(12) {
            // A pointer added to the number.
            0 => p.extend([i(0x0f, by, 9, 0, 0), copy(9, by)]),
            1 => p.push(i(0x1f, by, 9, 0, 0)),
            2 | 3 => p.push(i(0x1f, 9, by, 0, 0)),
            _ => p.push(i(0x0f, 9, by, 0, 0)),
        }
    }
    match rng.below(4) {
        0 => p.push(i(0x71, 3, 9, 0, 0)),
        1 => p.push(i(0x72, 9, 0, 0, 1)),
        _ => {}
    }
    p.extend([mov(0, 0), exit()]);
    p
}

/// A number, copies of it in registers and the stack, some plus constants,
/// then jumps on them, and a read that refuses the program where it is
/// walked.
fn copies(rng: &mut Rng) -> Vec<Insn> {
    let mut p = vec![copy(6, 1), mov(0, 0)];
    p.push(match rng.below(4) {
        0 => i(0x61, 2, 6, 0, 0),
        1 => i(0x79, 2, 10, -8, 0),
        _ => i(0x71, 2, 10, -8, 0),
    });
    let registers: &[u8] = if rng.below(6) == 0 {
        &[3, 4, 5, 7, 8, 9]
    } else {
        &[3, 4, 5]
    };
    let mut spills = Vec::new();
    for &r in registers {
        if rng.below(8) == 0 {
            p.push(mov(r, 50));
            continue;
        }
        let from = rng.pick(&[2, 2, 2, 2, if r == 7 { 5 } else { r - 1 }]);
        p.push(i(
            if rng.below(6) == 0 { 0xbc } else { 0xbf },
            r,
            from,
            0,
            0,
        ));
        if rng.below(2) == 0 {
            let op = rng.pick(&[0x07, 0x07, 0x07, 0x04, 0x04, 0x17, 0x14]);
            p.push(i(op, r, 0, 0, rng.pick(&[0, 1, 5, 5, -5, 100, i32::MAX])));
            if rng.below(8) == 0 {
                p.push(i(op, r, 0, 0, 1));
            }
        }
        if rng.below(4) == 0 {
            let at = -16 - 8 * spills.len() as i16;
            p.push(i(rng.pick(&[0x7b, 0x7b, 0x63]), 10, r, at, 0));
            spills.push(at);
        }
    }
    for _ in 0..=rng.below(2) {
        let r = rng.pick(&[2, 3, 4, 5]);
        let op = jmp::CONDITIONS[rng.below(jmp::CONDITIONS.len())];
        let class = rng.pick(&[class::JMP, class::JMP, class::JMP, class::JMP32]);
        // The program ends on one way of it, and goes on on the other.
        let goes_on = rng.below(2) == 0;
        if rng.below(4) == 0 {
            p.push(i(class | op | X, r, rng.pick(&[2, 3, 4, 5]), 1, 0));
        } else {
            let to = rng.pick(&[0, 1, 5, 50, 95, 100, 105, -1]);
            p.push(i(class | op, r, 0, 1, to));
        }
        if goes_on {
            p.push(i(0x05, 0, 0, 1, 0));
        }
        p.push(exit());
    }
    let last = match spills.last() {
        Some(&at) if rng.below(2) == 0 => {
            p.push(i(0x79, 8, 10, at, 0));
            8
        }
        _ => rng.pick(&[2, 3, 4, *registers.last().unwrap()]),
    };
    let op = rng.pick(&[0x20, 0x30, 0xa0, 0xb0, 0x60, 0xc0, 0x10, 0x50]);
    let to = rng.pick(&[0, 1, 5, 50, 95, 99, 100, 101, 105]);
    p.extend([i(class::JMP | op, last, 0, 1, to), exit()]);
    p.extend([i(0x71, 3, last, 0, 0), exit()]);
    p
}

/// A main program and one or two functions, with a load from the packet, a
/// tail call, a jump out, an end that falls through or a field that should
/// be 0 in any of them.
fn functions(rng: &mut Rng) -> Vec<Insn> {
    let body = |rng: &mut Rng| {
        let mut p = vec![mov(0, 0)];
        for _ in 0..rng.below(3) {
            p.push(match rng.below(7) {
                0 => i(0x30, 0, 0, 0, 0),
                1 => i(0x50, 0, 0, 0, 0),
                2 => i(0x85, 0, 0, 0, func::TAIL_CALL),
                3 => i(0x05, 0, 0, 40, 0),
                4 => i(0xb7, 0, 1, 0, 0),
                _ => mov(0, 1),
            });
        }
        p.push(if rng.below(6) == 0 { mov(0, 2) } else { exit() });
        p
    };
    let main = body(rng);
    let functions: Vec<_> = (0..=rng.below(2)).map(|_| body(rng)).collect();
    // The context's copy, a call of each function, the rest of the main
    // program, then the functions.
    let mut p = vec![copy(6, 1)];
    let mut start = 1 + functions.len() + main.len();
    for f in &functions {
        p.push(i(0x85, 0, 1, 0, (start - p.len() - 1) as i32));
        start += f.len();
    }
    p.extend(main);
    p.extend(functions.concat());
    p
}

/// Program `n`.
fn program(n: usize) -> Vec<Insn> {
    let mut rng = Rng(2 << 32 | n as u64);
    match n % 7 {
        0..=2 => far(&mut rng),
        3..=5 => copies(&mut rng),
        _ => functions(&mut rng),
    }
}

fn decision(n: usize) -> String {
    match check(&program(n), Options::default(), &mut maps) {
        Ok(v) => format!("ok {} {} {}", v.processed, v.max_stack_depth, v.len),
        Err(r) => format!("{} {}", r.errno.0, r.line.replace('\n', " | ")),
    }
}

#[test]
fn pointers_are_decided_as_pinned() {
    let got: String = (0..PROGRAMS)
        .map(|n| format!("{n:04} {}\n", decision(n)))
        .collect();
    // Tests run in the package's directory.
    let path = "src/bpf_verifier/pins/pointers.txt";
    if std::env::var_os("PALUDARIUM_BLESS").is_some() {
        std::fs::write(path, &got).unwrap();
        return;
    }
    let pinned = include_str!("pointers.txt");
    for (n, (got, pinned)) in got.lines().zip(pinned.lines()).enumerate() {
        assert_eq!(got, pinned, "program {n}: {:?}", program(n));
    }
    assert_eq!(got.lines().count(), pinned.lines().count());
}
