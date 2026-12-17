//! The arithmetic of known bits, [`Bits`]: held to the truth where every
//! value can be tried, and pinned in `known_bits.txt` where not.
//!
//! A line of the file is an operand of 6 bits, as its known bits and its
//! unknown ones, with the digests of its products with every operand of 6
//! bits, and of the other operations with them; the last lines are of
//! operands of 64 bits. The lines say that a change to the code changes no
//! answer, which a product needs: Linux's is not the closest there is, and
//! a program sees which it is, by what the verifier takes of it.
//!
//! `PALUDARIUM_BLESS=1 cargo test -p paludarium-kernel known_bits` writes
//! the file anew.
use super::*;
use std::fmt::Write as _;

type Operation = (&'static str, fn(Bits, Bits) -> Bits);
/// What an operation does to two values.
type Truth = fn(u64, u64) -> u64;

const MUL: Operation = ("mul", Bits::mul);
/// The operations but the product, each with what it does to two values.
/// All of them give the closest answer there is.
const CLOSEST: [(Operation, Truth); 5] = [
    (("add", Bits::add), u64::wrapping_add),
    (("sub", Bits::sub), u64::wrapping_sub),
    (("and", Bits::and), |a, b| a & b),
    (("or", Bits::or), |a, b| a | b),
    (("xor", Bits::xor), |a, b| a ^ b),
];
/// Those of two descriptions of one value.
const JOINED: [Operation; 2] = [("both", Bits::both), ("either", Bits::either)];

/// Every operand of `bits` bits, the others known to be 0.
fn operands(bits: u32) -> impl Iterator<Item = Bits> + Clone {
    (0..1u64 << (2 * bits))
        .map(move |n| (n >> bits, n & ((1 << bits) - 1)))
        .filter(|(known, unknown)| known & unknown == 0)
        .map(|(known, unknown)| Bits { known, unknown })
}

/// The values an operand below 2^6 may have.
fn values(of: Bits) -> impl Iterator<Item = u64> + Clone {
    (0..64).filter(move |v| v & !of.unknown == of.known)
}

/// What is known of the bits of `values`, if there are any.
fn closest(values: impl Iterator<Item = u64>) -> Option<Bits> {
    let (all, any) = values
        .map(|v| (v, v))
        .reduce(|(all, any), (v, _)| (all & v, any | v))?;
    Some(Bits {
        known: all,
        unknown: all ^ any,
    })
}

#[test]
fn every_operation_but_the_product_gives_the_closest_answer() {
    let pairs = operands(4).flat_map(|a| operands(4).map(move |b| (a, b)));
    for (a, b) in pairs {
        let results = values(a).flat_map(|x| values(b).map(move |y| (x, y)));
        for ((name, op), does) in CLOSEST {
            let want = closest(results.clone().map(|(x, y)| does(x, y)));
            assert_eq!(Some(op(a, b)), want, "{name} of {a:?} and {b:?}");
        }
        let product = a.mul(b);
        for (x, y) in results {
            assert_eq!((x * y) & !product.unknown, product.known, "{a:?} * {b:?}");
        }
        let either = closest(values(a).chain(values(b)));
        assert_eq!(Some(a.either(b)), either, "either {a:?} or {b:?}");
        let both = values(a).filter(|x| values(b).any(|y| *x == y));
        if let Some(both) = closest(both) {
            assert_eq!(a.both(b), both, "both {a:?} and {b:?}");
        }
    }
}

struct Digest(u64);

impl Digest {
    /// FNV-1a, of the answer's two words.
    fn add(&mut self, answer: Bits) {
        for word in [answer.known, answer.unknown] {
            for byte in word.to_le_bytes() {
                self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3);
            }
        }
    }
    fn of(answers: impl Iterator<Item = Bits>) -> u64 {
        let mut digest = Digest(0xcbf2_9ce4_8422_2325);
        answers.for_each(|answer| digest.add(answer));
        digest.0
    }
}

/// splitmix64.
pub(super) fn random(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let z = (*seed ^ (*seed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// An operand of 64 bits: few of them unknown, or many, or a run of them.
fn wide(seed: &mut u64) -> Bits {
    let known = random(seed);
    let unknown = match random(seed) % 4 {
        0 => random(seed) & random(seed) & random(seed),
        1 => random(seed) | random(seed),
        2 => (u64::MAX >> (random(seed) % 64)) << (random(seed) % 64),
        _ => 0,
    };
    Bits::new(known, unknown)
}

#[test]
fn the_answers_are_as_pinned() {
    let others = || CLOSEST.map(|(op, _)| op).into_iter().chain(JOINED);
    let mut lines = String::new();
    for a in operands(6) {
        let products = Digest::of(operands(6).map(|b| a.mul(b)));
        let rest = Digest::of(others().flat_map(|(_, op)| operands(6).map(move |b| op(a, b))));
        let Bits { known, unknown } = a;
        writeln!(
            lines,
            "{known:02x} {unknown:02x} {products:016x} {rest:016x}"
        )
        .unwrap();
    }
    for (name, op) in others().chain([MUL]) {
        for part in 0..8 {
            let mut seed = part;
            let pairs = (0..2500).map(|_| (wide(&mut seed), wide(&mut seed)));
            let digest = Digest::of(pairs.map(|(a, b)| op(a, b)));
            writeln!(lines, "{name} {part} {digest:016x}").unwrap();
        }
    }
    if std::env::var_os("PALUDARIUM_BLESS").is_some() {
        std::fs::write("src/bpf_verifier/scalar/known_bits.txt", &lines).unwrap();
        return;
    }
    let pinned = include_str!("known_bits.txt");
    for (was, is) in pinned.lines().zip(lines.lines()) {
        assert_eq!(is, was);
    }
    assert_eq!(lines.lines().count(), pinned.lines().count());
}
