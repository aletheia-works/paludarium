//! What the verifier decides of memory in a second corpus, pinned in
//! `memory.txt` as `decisions.txt` is: accesses to a map's value at fixed
//! and variable offsets, keys the stack holds, and the atomic operations,
//! none of which the first corpus has. A program taken gives the
//! instructions processed, the stack it uses and its length as rewritten.
//!
//! `PALUDARIUM_BLESS=1 cargo test -p paludarium-kernel bpf_verifier::pins`
//! writes the file anew.
use super::*;

/// The number of programs: a third of each kind.
const PROGRAMS: usize = 3000;

pub(super) const BOTH_WAYS: i32 = 3;
const READ_ONLY: i32 = 4;
const WRITE_ONLY: i32 = 5;
const HASH: i32 = 6;
const TEMPLATE: i32 = 7;
const WIDE_KEY: i32 = 8;

/// The maps: arrays of 4 elements of 64 bytes, of which a program may read
/// and write, read, or write; a hash; an array that stands for others; and a
/// hash of an 8-byte key.
pub(super) fn maps(fd: i32) -> Result<MapShape, Errno> {
    let (kind, key_size, flags) = match fd {
        BOTH_WAYS => (map_type::ARRAY, 4, 0),
        READ_ONLY => (map_type::ARRAY, 4, F_RDONLY_PROG),
        WRITE_ONLY => (map_type::ARRAY, 4, F_WRONLY_PROG),
        HASH => (map_type::HASH, 4, 0),
        TEMPLATE => (map_type::ARRAY, 4, F_INNER_MAP),
        WIDE_KEY => (map_type::HASH, 8, 0),
        _ => return Err(Errno::EBADF),
    };
    Ok(MapShape {
        id: fd as u32,
        kind,
        key_size,
        value_size: 64,
        max_entries: 4,
        flags,
        exclusive: None,
        bypass_spec: kind == map_type::ARRAY,
        inner: None,
    })
}

/// The widths of an access, as the code has them, and in bytes.
const WIDTHS: [(u8, i16); 4] = [(size::B, 1), (size::H, 2), (size::W, 4), (size::DW, 8)];

const LDX: u8 = 0x61 & !size::DW;
const ST: u8 = 0x62 & !size::DW;
const STX: u8 = 0x63 & !size::DW;
const LDSX: u8 = 0x81 & !size::DW;
const ATOMIC: u8 = 0xc3 & !size::DW;

/// Every atomic operation, and some numbers that are none.
const OPERATIONS: [i32; 19] = [
    atomic::ADD,
    atomic::OR,
    atomic::AND,
    atomic::XOR,
    atomic::ADD | atomic::FETCH,
    atomic::OR | atomic::FETCH,
    atomic::AND | atomic::FETCH,
    atomic::XOR | atomic::FETCH,
    atomic::XCHG,
    atomic::CMPXCHG,
    atomic::LOAD_ACQ,
    atomic::STORE_REL,
    atomic::XCHG & !atomic::FETCH,
    atomic::CMPXCHG & !atomic::FETCH,
    0x02,
    0x60 | atomic::FETCH,
    atomic::LOAD_ACQ | atomic::FETCH,
    atomic::STORE_REL | atomic::ADD | 0x20,
    -1,
];

pub(super) fn mov(dst: u8, imm: i32) -> Insn {
    i(0xb7, dst, 0, 0, imm)
}
pub(super) fn copy(dst: u8, src: u8) -> Insn {
    i(0xbf, dst, src, 0, 0)
}
pub(super) fn add(dst: u8, imm: i32) -> Insn {
    i(0x07, dst, 0, 0, imm)
}

/// R0 is what the map of `fd` has for the key at `at` in the stack.
pub(super) fn lookup(p: &mut Vec<Insn>, fd: i32, at: i32) {
    p.extend([i(0x18, 1, 1, 0, fd), i(0, 0, 0, 0, 0)]);
    p.extend([copy(2, 10), add(2, at), i(0x85, 0, 0, 0, 1)]);
}

/// `r` is a number that is not known, kept within bounds of some kind or
/// of none.
pub(super) fn unknown(p: &mut Vec<Insn>, rng: &mut Rng, r: u8) {
    p.push(i(0x61, r, 6, rng.pick(&CTX_FIELDS), 0));
    let most = rng.pick(&[
        0,
        1,
        3,
        7,
        8,
        15,
        31,
        32,
        55,
        56,
        57,
        63,
        64,
        1 << 20,
        1 << 29,
    ]);
    match rng.below(8) {
        // Its bits.
        0..=2 => p.push(i(0x57, r, 0, 0, most)),
        // Its greatest; past it, the program ends.
        3 | 4 => p.extend([i(0xa5, r, 0, 2, most), mov(0, 0), i(0x95, 0, 0, 0, 0)]),
        // Below 0 too, with a greatest, or both bounds.
        5 => {
            p.extend([i(0x67, r, 0, 0, 32), i(0xc7, r, 0, 0, 32)]);
            p.extend([i(0xc5, r, 0, 2, most), mov(0, 0), i(0x95, 0, 0, 0, 0)]);
            if rng.below(2) == 0 {
                let least = rng.pick(&[-64, -8, -1, 0]);
                p.extend([i(0x75, r, 0, 2, least), mov(0, 0), i(0x95, 0, 0, 0, 0)]);
            }
        }
        // All but the low bits, for the alignment.
        6 => p.push(i(0x57, r, 0, 0, rng.pick(&[0x38, 0x3c, 0x30, 0x7c, -8]))),
        _ => {}
    }
}

/// One access of any kind through `r`.
fn access(rng: &mut Rng, r: u8, off: i16) -> Insn {
    let (width, _) = rng.pick(&WIDTHS);
    match rng.below(7) {
        0..=2 => i(LDX | width, 3, r, off, 0),
        3 => i(ST | width, r, 0, off, rng.pick(&IMMS)),
        4 => i(STX | width, r, 7, off, 0),
        5 if width != size::DW => i(LDSX | width, 3, r, off, 0),
        _ => {
            let op = rng.pick(&OPERATIONS[..12]);
            let (dst, src) = if op == atomic::LOAD_ACQ {
                (3, r)
            } else {
                (r, 7)
            };
            let width = if rng.below(4) == 0 { width } else { size::DW };
            i(ATOMIC | width, dst, src, off, op)
        }
    }
}

/// A map's value, moved by what is known and what is not, then used.
fn value(rng: &mut Rng) -> Vec<Insn> {
    let fd = rng.pick(&[BOTH_WAYS, BOTH_WAYS, READ_ONLY, WRITE_ONLY, HASH]);
    let mut p = vec![copy(6, 1), mov(7, 1), i(0x62, 10, 0, -4, 0)];
    lookup(&mut p, fd, -4);
    if fd == HASH && rng.below(8) != 0 {
        p.extend([i(0x55, 0, 0, 1, 0), i(0x95, 0, 0, 0, 0)]);
    }
    let edges = [-8, -1, 0, 1, 4, 8, 32, 56, 60, 63, 64];
    for _ in 0..rng.below(3) {
        if rng.below(3) == 0 {
            p.push(add(0, rng.pick(&edges)));
        } else {
            let mut number = Vec::new();
            unknown(&mut number, rng, 8);
            p.extend(number);
            let op = if rng.below(6) == 0 { 0x1f } else { 0x0f };
            p.push(i(op, 0, 8, 0, 0));
        }
    }
    for _ in 0..=rng.below(2) {
        let off = if rng.below(2) == 0 {
            0
        } else {
            rng.pick(&edges) as i16
        };
        p.push(access(rng, 0, off));
    }
    p.extend([mov(0, 0), i(0x95, 0, 0, 0, 0)]);
    p
}

/// A key that some stores to three slots of the stack leave, looked up, and
/// the value read without a look whether it is there.
fn key(rng: &mut Rng) -> Vec<Insn> {
    let mut p = vec![copy(6, 1), i(0x61, 7, 1, 0, 0)];
    let at = -8 * (1 + rng.below(2) as i16) + rng.pick(&[0, 0, 0, 0, 4, 4, 4, 4, 1, 2, 6]);
    for _ in 0..=rng.below(3) {
        let (width, bytes) = match rng.below(5) {
            0..=2 => (size::W, 4),
            _ => rng.pick(&WIDTHS),
        };
        // About the key, as a rule, and on its width.
        let to = (at + rng.pick(&[0, 0, 0, 0, -4, 2, 3, 4])) & !(bytes - 1);
        let to = to.clamp(-24, -bytes);
        match rng.below(8) {
            0..=4 => {
                let number = rng.pick(&[0, 0, 0, 1, 3, 4, -1]);
                p.push(i(ST | width, 10, 0, to, number));
            }
            5 => {
                p.push(mov(8, rng.pick(&[0, 0, 2, 3, 4, 256])));
                p.push(i(STX | width, 10, 8, to, 0));
            }
            6 => {
                // A number of which the upper half is not 0.
                let low = rng.below(5) as i32;
                p.extend([i(0x18, 8, 0, 0, low), i(0, 0, 0, 0, 1)]);
                p.push(i(STX | width, 10, 8, to, 0));
            }
            // What is not known, or a pointer, which only a whole slot takes.
            _ if width == size::DW => p.push(i(STX | width, 10, rng.pick(&[7, 10]), to, 0)),
            _ => p.push(i(STX | width, 10, 7, to, 0)),
        }
    }
    let fd = match rng.below(8) {
        0 => rng.pick(&[TEMPLATE, HASH, WIDE_KEY]),
        _ => BOTH_WAYS,
    };
    lookup(&mut p, fd, i32::from(at));
    p.extend([i(0x79, 0, 0, 0, 0), mov(0, 0), i(0x95, 0, 0, 0, 0)]);
    p
}

/// An atomic operation of any number and width, on any kind of memory with
/// any kind of source, then a look at what its registers hold.
fn atomics(rng: &mut Rng) -> Vec<Insn> {
    let mut p = vec![copy(6, 1), i(0x7a, 10, 0, -8, 1), i(0x7a, 10, 0, -16, 0)];
    let fd = rng.pick(&[BOTH_WAYS, READ_ONLY, WRITE_ONLY, HASH]);
    // The memory, in R9.
    let memory = rng.below(13);
    match memory {
        0..=3 => p.push(copy(9, 10)),
        4 => {
            unknown(&mut p, rng, 8);
            p.extend([copy(9, 10), add(9, -16), i(0x0f, 9, 8, 0, 0)]);
        }
        // Whole words of the stack, or past its end.
        12 => {
            p.extend([
                i(0x61, 8, 6, 0, 0),
                i(0x57, 8, 0, 0, rng.pick(&[8, 24, 56])),
            ]);
            p.extend([
                copy(9, 10),
                add(9, rng.pick(&[-16, -32, -64])),
                i(0x0f, 9, 8, 0, 0),
            ]);
        }
        5..=8 => {
            p.push(i(0x62, 10, 0, -4, 0));
            lookup(&mut p, fd, -4);
            if fd == HASH && rng.below(4) != 0 {
                p.extend([i(0x55, 0, 0, 1, 0), i(0x95, 0, 0, 0, 0)]);
            }
            p.push(copy(9, 0));
        }
        9 => p.push(copy(9, 6)),
        10 => p.extend([i(0x18, 9, 1, 0, fd), i(0, 0, 0, 0, 0)]),
        _ => {
            if rng.below(2) == 0 {
                p.push(mov(9, 8));
            }
        }
    }
    // The other number, in R7, and R0 for a comparison.
    match rng.below(6) {
        0..=2 => p.push(mov(7, rng.pick(&IMMS))),
        3 => p.push(i(0x61, 7, 6, 0, 0)),
        4 => p.push(copy(7, rng.pick(&[6, 9, 10]))),
        _ => {}
    }
    match rng.below(4) {
        0 | 1 => p.push(mov(0, rng.pick(&IMMS))),
        2 => p.push(copy(0, 10)),
        _ => {}
    }
    let op = if rng.below(3) == 0 {
        rng.pick(&OPERATIONS)
    } else {
        rng.pick(&OPERATIONS[..12])
    };
    let width = match rng.below(4) {
        0 | 1 => size::DW,
        2 => size::W,
        _ if op >= atomic::LOAD_ACQ || rng.below(8) == 0 => rng.pick(&[size::B, size::H]),
        _ => size::W,
    };
    let off = if memory < 4 {
        rng.pick(&[-8, -8, -16, -4, -12, -24, -512, -520, 0])
    } else {
        rng.pick(&[0, 0, 0, 0, 0, 4, 8, 2, 56, 60, 64, -8])
    };
    let (dst, src) = match op {
        atomic::LOAD_ACQ => (7, 9),
        // Now and then its own source, or the frame's pointer, which
        // nothing is written to.
        _ if rng.below(8) == 0 => (9, rng.pick(&[9, 10])),
        _ => (9, 7),
    };
    p.push(i(ATOMIC | width, dst, src, off, op));
    // A read through the number refuses the program where it is walked: a
    // bound, or the number itself, tells whether it is.
    let seen = rng.pick(&[0, 7, 7, 9]);
    let wide = if rng.below(2) == 0 {
        class::JMP
    } else {
        class::JMP32
    };
    match rng.below(4) {
        0 => p.push(i(class::JMP | 0x20, seen, 0, 1, -1)),
        1 => p.push(i(
            wide | jmp::CONDITIONS[rng.below(jmp::CONDITIONS.len())],
            seen,
            0,
            1,
            1,
        )),
        2 => p.extend([i(0x79, 8, 10, -8, 0), i(wide | 0x10, 8, 0, 1, 1)]),
        _ => p.push(i(wide | 0x50, seen, 0, 1, 1)),
    }
    p.push(i(0x71, 3, seen, 0, 0));
    p.extend([mov(0, 0), i(0x95, 0, 0, 0, 0)]);
    p
}

/// Program `n`, and whether every access is to be aligned.
fn program(n: usize) -> (Vec<Insn>, Options) {
    let mut rng = Rng(1 << 32 | n as u64);
    let options = Options {
        strict_alignment: rng.below(4) == 0,
        ..Options::default()
    };
    let insns = match n % 3 {
        0 => value(&mut rng),
        1 => key(&mut rng),
        _ => atomics(&mut rng),
    };
    (insns, options)
}

fn decision(n: usize) -> String {
    let (insns, options) = program(n);
    match check(&insns, options, &mut maps) {
        Ok(v) => format!("ok {} {} {}", v.processed, v.max_stack_depth, v.len),
        Err(r) => format!("{} {}", r.errno.0, r.line.replace('\n', " | ")),
    }
}

#[test]
fn memory_is_decided_as_pinned() {
    let got: String = (0..PROGRAMS)
        .map(|n| format!("{n:04} {}\n", decision(n)))
        .collect();
    // Tests run in the package's directory.
    let path = "src/bpf_verifier/pins/memory.txt";
    if std::env::var_os("PALUDARIUM_BLESS").is_some() {
        std::fs::write(path, &got).unwrap();
        return;
    }
    let pinned = include_str!("memory.txt");
    for (n, (got, pinned)) in got.lines().zip(pinned.lines()).enumerate() {
        assert_eq!(got, pinned, "program {n}: {:?}", program(n).0);
    }
    assert_eq!(got.lines().count(), pinned.lines().count());
}
