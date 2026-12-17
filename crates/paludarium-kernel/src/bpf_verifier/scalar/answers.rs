//! What every operation, conversion and comparison tells of scalars, pinned
//! in `answers.txt`.
//!
//! The unit tests hold the answers to the truth: no value is left out. How
//! close they are is not told by that, and a program sees it, by what the
//! verifier takes of it, so here they are kept as they are. A line of the
//! file is a question, its width and the digest of its answers about
//! pseudo-random scalars; one with both sides of a comparison has the
//! outcome too.
//!
//! `PALUDARIUM_BLESS=1 cargo test -p paludarium-kernel scalar::answers`
//! writes the file anew.
use super::known_bits::random;
use super::tests::{CONDS, OPS};
use super::*;
use std::fmt::Write as _;
use std::hash::Hash;

/// FNV-1a.
struct Digest(u64);

impl std::hash::Hasher for Digest {
    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3);
        }
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

/// A value near an edge of either width, or near `by`, or small, or any.
fn value(seed: &mut u64, by: u64) -> u64 {
    let near = (random(seed) % 300).wrapping_sub(150);
    let edge = match random(seed) % 8 {
        0 => 0,
        1 => 1 << 63,
        2 => 1 << 31,
        3 => 1 << 32,
        4 => return random(seed) % 70,
        5 => return random(seed),
        _ => by,
    };
    near.wrapping_add(edge)
}

/// A scalar with one to three facts told of it, about values near `by`.
fn scalar(seed: &mut u64, by: u64) -> Scalar {
    let mut s = Scalar::ANY;
    for _ in 0..=random(seed) % 3 {
        let (x, y) = (value(seed, by), value(seed, by));
        match random(seed) % 6 {
            0 => return Scalar::exact(x),
            1 => s.whole = Arc::new(x.min(y), x.max(y)),
            2 => s.whole = Arc::signed_new((x as i64).min(y as i64), (x as i64).max(y as i64)),
            3 => s.half = Arc::new(x, y),
            4 => s.bits = Bits::new(x, 0xff << (random(seed) % 60)),
            _ => s.bits = Bits::new(x, y & random(seed)),
        }
        s = s.settled_or_any();
    }
    s
}

/// The digest of `ask`'s answers about 3,000 pairs of scalars.
fn digest<A: Hash>(part: u64, ask: impl Fn(Scalar, Scalar) -> A) -> u64 {
    use std::hash::Hasher as _;
    let mut digest = Digest(0xcbf2_9ce4_8422_2325);
    let seed = &mut part.clone();
    for _ in 0..3_000 {
        let by = random(seed);
        ask(scalar(seed, by), scalar(seed, by)).hash(&mut digest);
    }
    digest.finish()
}

#[test]
fn the_answers_about_scalars_are_as_pinned() {
    let mut lines = String::new();
    for part in 0..4 {
        for w in [Width::W64, Width::W32] {
            for op in OPS {
                // A shift's amount and a divisor are to be known.
                let by = |b: Scalar| match op {
                    Op::Lsh | Op::Rsh | Op::Arsh => {
                        Scalar::exact(b.bits.known % u64::from(w.bits()))
                    }
                    Op::Div { .. } | Op::Mod { .. } => Scalar::exact(b.bits.known),
                    _ => b,
                };
                let is = digest(part, |a, b| Scalar::binary(op, w, a, by(b)));
                writeln!(lines, "{op:?} {w:?} {is:016x}").unwrap();
            }
            for cond in CONDS {
                let is = digest(part, |a, b| {
                    let way = Scalar::compare(cond, w, a, b);
                    (way as u8, Scalar::holds(cond, w, a, b))
                });
                writeln!(lines, "{cond:?} {w:?} {is:016x}").unwrap();
            }
            for bytes in [1, 2, 4] {
                let is = digest(part, |a, _| a.sign_extended(bytes, w));
                writeln!(lines, "signed {bytes} {w:?} {is:016x}").unwrap();
            }
        }
        for bytes in [1, 2, 4] {
            let is = digest(part, |a, _| a.truncated(bytes));
            let swapped = digest(part, |a, _| a.byte_swapped(16 * bytes, true));
            writeln!(lines, "low {bytes} {is:016x} {swapped:016x}").unwrap();
        }
        for op in [Op::Add, Op::Sub] {
            let is = digest(part, |a, b| Scalar::moved(op, a, b));
            writeln!(lines, "pointer {op:?} {is:016x}").unwrap();
        }
    }
    if std::env::var_os("PALUDARIUM_BLESS").is_some() {
        std::fs::write("src/bpf_verifier/scalar/answers.txt", &lines).unwrap();
        return;
    }
    let pinned = include_str!("answers.txt");
    for (was, is) in pinned.lines().zip(lines.lines()) {
        assert_eq!(is, was);
    }
    assert_eq!(lines.lines().count(), pinned.lines().count());
}
