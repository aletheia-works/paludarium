//! What the verifier knows of a scalar: which of its bits are known, the
//! [`Arc`]s of values it and its low half lie in, and the [`Step`] its
//! values are apart.
//!
//! Linux master keeps the same of a register (Documentation/bpf's verifier
//! page calls the known bits a "tnum"). What is known here is what master
//! knows. It must never be more: every value master's register may hold is one
//! here, so a jump decided here goes the same way there, and a path master
//! walks is walked here. And it is seldom less, as a program master takes
//! should be taken here. So the closest answer is not the aim where
//! master's is another one:
//! - a product's bits are added up in master's order ([`Bits::mul`]);
//! - where two arcs meet in two pieces, the shorter of the two is kept
//!   whole ([`Arc::meet`]);
//! - the facts tell each other what they do in master's order
//!   ([`Scalar::settled`]), which leaves some of it untold.
//!
//! Less is known here in two places where master walks on with more: of a
//! jump that compares a register with itself, and of an `AND` or `OR` of a
//! number that is 0 or -1, which master walks once for each.

#[cfg(test)]
mod answers;
mod arc;
#[cfg(test)]
mod known_bits;
mod step;

use arc::{Arc, HALF, WHOLE};
use step::Step;

/// The width an operation or a comparison works in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Width {
    W32,
    W64,
}

impl Width {
    /// The largest unsigned value.
    fn max(self) -> u64 {
        match self {
            Width::W32 => u64::from(u32::MAX),
            Width::W64 => u64::MAX,
        }
    }
    fn bits(self) -> u32 {
        match self {
            Width::W32 => 32,
            Width::W64 => 64,
        }
    }
    /// `v`'s low bits, read as signed in this width.
    fn signed_of(self, v: u64) -> i64 {
        match self {
            Width::W32 => i64::from(v as u32 as i32),
            Width::W64 => v as i64,
        }
    }
}

/// Bits known and unknown: a bit set in `unknown` may be either; any other
/// is the bit of `known`, whose bits in `unknown` are clear.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
struct Bits {
    known: u64,
    unknown: u64,
}

impl Bits {
    const ANY: Bits = Bits {
        known: 0,
        unknown: u64::MAX,
    };
    fn exact(v: u64) -> Bits {
        Bits {
            known: v,
            unknown: 0,
        }
    }
    fn new(known: u64, unknown: u64) -> Bits {
        Bits {
            known: known & !unknown,
            unknown,
        }
    }
    /// Kept to the low bits of `w`, the others 0.
    fn cut(self, w: Width) -> Bits {
        Bits::new(self.known & w.max(), self.unknown & w.max())
    }
    /// The bits every value of `lo..=hi` shares: those above the highest
    /// bit where the two differ.
    fn spanning(lo: u64, hi: u64) -> Bits {
        let differ = lo ^ hi;
        if differ == 0 {
            return Bits::exact(lo);
        }
        let free = u64::MAX >> differ.leading_zeros();
        Bits::new(lo, free)
    }
    /// What is known where the least and the greatest answer are these, and
    /// each bit in which they differ may be either on its own.
    fn between(least: u64, greatest: u64) -> Bits {
        Bits::new(least, least ^ greatest)
    }
    /// What two descriptions tell of one value: a bit may be 1 if both let
    /// it be 1, and may be 0 if both let it be 0.
    fn both(self, other: Bits) -> Bits {
        let may_be_1 = self.umax() & other.umax();
        let may_be_0 = !self.umin() & !other.umin();
        Bits::new(!may_be_0, may_be_1 & may_be_0)
    }
    /// What is known of a value one of the two describes: a bit is known
    /// where they know it alike.
    fn either(self, other: Bits) -> Bits {
        let alike = !(self.known ^ other.known) & !self.unknown & !other.unknown;
        Bits::new(self.known, !alike)
    }
    /// A sum's bit is known where both operands' are and so is the carry
    /// into it. The more ones the operands have, the more places carry, so
    /// a carry is known if it is the same for the least operands and for
    /// the greatest.
    fn add(self, b: Bits) -> Bits {
        let carries = |x: u64, y: u64| x ^ y ^ x.wrapping_add(y);
        let least = carries(self.umin(), b.umin());
        let greatest = carries(self.umax(), b.umax());
        let unknown = self.unknown | b.unknown | (least ^ greatest);
        Bits::new(self.known.wrapping_add(b.known), unknown)
    }
    /// A difference, as [`Bits::add`] with what is borrowed: the most is by
    /// the least value less the greatest, the least by the greatest less
    /// the least.
    fn sub(self, b: Bits) -> Bits {
        let borrows = |x: u64, y: u64| x ^ y ^ x.wrapping_sub(y);
        let most = borrows(self.umin(), b.umax());
        let least = borrows(self.umax(), b.umin());
        let unknown = self.unknown | b.unknown | (most ^ least);
        Bits::new(self.known.wrapping_sub(b.known), unknown)
    }
    /// A product is the sum of `b` moved to each place where `self` has a
    /// 1; where it may have one, the sum is what is known with that term or
    /// without it. The places are taken from the lowest: the answer is not
    /// the closest there is, another order gives another one, and this is
    /// Linux's.
    fn mul(self, b: Bits) -> Bits {
        let ones = (0..u64::BITS).filter(|&at| self.umax() >> at & 1 != 0);
        ones.fold(Bits::exact(0), |sum, at| {
            let more = sum.add(b.shl(at));
            match self.umin() >> at & 1 {
                0 => sum.either(more),
                _ => more,
            }
        })
    }
    fn and(self, b: Bits) -> Bits {
        Bits::between(self.umin() & b.umin(), self.umax() & b.umax())
    }
    fn or(self, b: Bits) -> Bits {
        Bits::between(self.umin() | b.umin(), self.umax() | b.umax())
    }
    fn xor(self, b: Bits) -> Bits {
        Bits::new(self.known ^ b.known, self.unknown | b.unknown)
    }
    fn shl(self, k: u32) -> Bits {
        Bits::new(self.known << k, self.unknown << k)
    }
    fn shr(self, k: u32) -> Bits {
        Bits::new(self.known >> k, self.unknown >> k)
    }
    /// An arithmetic shift in `w`: the sign bit, known or not, is copied.
    fn sar(self, k: u32, w: Width) -> Bits {
        let wide = |v: u64| w.signed_of(v);
        Bits::new(
            (wide(self.known) >> k) as u64,
            (wide(self.unknown) >> k) as u64,
        )
        .cut(w)
    }
    /// The bits of `op`'s result; of a quotient or a remainder, none.
    /// [`Scalar::binary`] has checked that the amount of a shift is known.
    fn of(op: Op, w: Width, a: Bits, b: Bits) -> Bits {
        let by = b.umin() as u32;
        match op {
            Op::Add => a.add(b),
            Op::Sub => a.sub(b),
            Op::Mul => a.mul(b),
            Op::And => a.and(b),
            Op::Or => a.or(b),
            Op::Xor => a.xor(b),
            Op::Lsh => a.shl(by),
            Op::Rsh => a.shr(by),
            Op::Arsh => a.sar(by, w),
            Op::Div { .. } | Op::Mod { .. } => Bits::ANY,
        }
    }
    /// The value, if every bit is known.
    fn value(self) -> Option<u64> {
        (self.unknown == 0).then_some(self.known)
    }
    /// The upper half's bits, and `low`'s.
    fn with_low(self, low: Bits) -> Bits {
        let upper = !Width::W32.max();
        Bits::new(
            self.known & upper | low.known,
            self.unknown & upper | low.unknown,
        )
    }
    /// Whether no value has both: a bit is known of each, and not alike.
    fn conflict(self, other: Bits) -> bool {
        (self.known ^ other.known) & !self.unknown & !other.unknown != 0
    }
    /// The values between the least and the greatest, read as signed if
    /// any of them may be negative.
    fn arc<const MAX: u64>(self) -> Arc<MAX> {
        let sign = MAX / 2 + 1;
        if self.umax() & sign == 0 {
            Arc::new(self.umin(), self.umax())
        } else {
            let sign = self.unknown & sign;
            Arc::new(self.umin() | sign, self.umax() & !sign)
        }
    }
    /// The least value that is `from` or more.
    fn at_least(self, from: u64) -> Option<u64> {
        let wrong = (from ^ self.known) & !self.unknown;
        if wrong == 0 {
            return Some(from);
        }
        // Down to the highest bit that is wrong `from` can stay, and below
        // it every bit may be as low as it can. If that bit has to be 0, a
        // bit above it goes up in its place, the lowest that can.
        let highest = wrong.ilog2();
        let up = if self.known >> highest & 1 != 0 {
            highest
        } else {
            let free = self.unknown & !from & !(u64::MAX >> (63 - highest));
            if free == 0 {
                return None;
            }
            free.trailing_zeros()
        };
        let below = (1 << up) - 1;
        Some(from & !below | 1 << up | self.known & below)
    }
    /// The only value the bits allow from `least` to `greatest`, where
    /// Linux sees it. It does not where that is `least` and the bits'
    /// greatest; and where `least` is none of theirs and the next above is
    /// their greatest, or there is none, it takes their greatest without
    /// a look at `greatest`. So a register whose facts cannot all hold,
    /// with bits that are a number, is that number, and the jump that
    /// leaves it so is one Linux walks.
    fn only(self, (least, greatest): (u64, u64)) -> Option<u64> {
        let next = |v: u64| v.checked_add(1).and_then(|from| self.at_least(from));
        let alone = |v: u64| next(v).is_some_and(|next| next > greatest);
        match self.at_least(least) {
            Some(v) if v == least => alone(v).then_some(v),
            Some(v) if v < self.umax() => (v <= greatest && alone(v)).then_some(v),
            _ => Some(self.umax()),
        }
    }
    /// The least and greatest values, unsigned.
    fn umin(self) -> u64 {
        self.known
    }
    fn umax(self) -> u64 {
        self.known | self.unknown
    }
}

/// A scalar in a 64-bit register: its known bits, the [`Arc`] of its values
/// and that of its low half's, which may tell more than the other two.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub(super) struct Scalar {
    bits: Bits,
    whole: Arc<WHOLE>,
    half: Arc<HALF>,
    step: Step,
}

/// What is known of the operand of an operation or a comparison, in the
/// width it works in.
#[derive(Clone, Copy)]
struct Operand<const MAX: u64> {
    bits: Bits,
    arc: Arc<MAX>,
}

/// The ways a scalar comparison of two registers can go.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Outcome {
    Always,
    Never,
    Either,
}

impl Scalar {
    /// Any 64-bit value.
    pub(super) const ANY: Scalar = Scalar {
        bits: Bits::ANY,
        whole: Arc::ALL,
        half: Arc::ALL,
        step: Step::ANY,
    };

    /// The value 0, as [`Scalar::exact`] has it.
    pub(super) const ZERO: Scalar = Scalar {
        bits: Bits {
            known: 0,
            unknown: 0,
        },
        whole: Arc::one(0),
        half: Arc::one(0),
        step: Step::ANY,
    };

    /// The value `v`.
    pub(super) fn exact(v: u64) -> Scalar {
        Scalar {
            bits: Bits::exact(v),
            whole: Arc::one(v),
            half: Arc::one(v),
            step: Step::ANY,
        }
    }

    /// The value, if only one is possible.
    pub(super) fn known(self) -> Option<u64> {
        self.bits.value()
    }

    /// The low half's value, if only one is possible.
    pub(super) fn low_known(self) -> Option<u64> {
        self.bits.cut(Width::W32).value()
    }

    /// Whether every value is below `2^bits` (`get_reg_width` at most
    /// `bits`), for `bits` below 64.
    pub(super) fn fits(self, bits: u32) -> bool {
        self.whole.unsigned().1 >> bits == 0
    }

    /// The known bits' values, and the bits not known (a tnum's `value`
    /// and `mask`).
    pub(super) fn bits(self) -> (u64, u64) {
        (self.bits.known, self.bits.unknown)
    }

    /// The least and greatest values, unsigned, and the least signed.
    pub(super) fn bounds(self) -> (u64, u64, i64) {
        let (least, greatest) = self.whole.unsigned();
        (least, greatest, self.whole.signed().0)
    }

    /// Whether the value, or its low half, is known not to be 0 by its
    /// signed bounds: master asks no others.
    pub(super) fn never_zero(self, w: Width) -> bool {
        match w {
            Width::W64 => {
                let (least, greatest) = self.signed();
                least > 0 || greatest < 0
            }
            Width::W32 => {
                let (least, greatest) = self.low_bounds().0;
                least > 0 || greatest < 0
            }
        }
    }

    /// The least and greatest values of the low half, signed and unsigned.
    pub(super) fn low_bounds(self) -> ((i32, i32), (u32, u32)) {
        let ((a, b), (c, d)) = (self.half.signed(), self.half.unsigned());
        ((a as i32, b as i32), (c as u32, d as u32))
    }

    /// The least and greatest values, signed.
    pub(super) fn signed(self) -> (i64, i64) {
        self.whole.signed()
    }

    fn whole_operand(self) -> Operand<WHOLE> {
        Operand {
            bits: self.bits,
            arc: self.whole,
        }
    }
    fn half_operand(self) -> Operand<HALF> {
        Operand {
            bits: self.bits.cut(Width::W32),
            arc: self.half,
        }
    }

    /// A pointer's variable offset `a` moved by an addition or a
    /// subtraction of `b`, in 64 bits, with a low half known only from the
    /// whole, as Linux keeps no 32-bit values of a pointer. `None` for any
    /// other operation.
    pub(super) fn moved(op: Op, a: Scalar, b: Scalar) -> Option<Scalar> {
        if !matches!(op, Op::Add | Op::Sub) {
            return None;
        }
        let bits = Bits::of(op, Width::W64, a.bits, b.bits);
        let whole = Operand::of(op, a.whole_operand(), b.whole_operand(), bits)?;
        Some(
            Scalar {
                bits,
                whole,
                half: Arc::ALL,
                step: if op == Op::Add {
                    Scalar::added(a, b)
                } else {
                    Step::ANY
                },
            }
            .settled_or_any(),
        )
    }

    /// The rest each value leaves and the step it is divided by, if known.
    pub(super) fn step(self) -> Option<(u16, u16)> {
        self.step.known()
    }
    /// The step of a sum of `a` and `b`: of the one not known, moved by
    /// the known one (`b` if both are).
    fn added(a: Scalar, b: Scalar) -> Step {
        match (a.known(), b.known()) {
            (_, Some(by)) => a.step.plus(a.whole.signed(), by),
            (Some(by), None) => b.step.plus(b.whole.signed(), by),
            (None, None) => Step::ANY,
        }
    }

    /// The step of a product of `a` and `b`, known only as that of `a`
    /// times a known `b`.
    fn multiplied(a: Scalar, b: Scalar) -> Step {
        b.known()
            .map_or(Step::ANY, |by| a.step.times(a.whole.signed(), by))
    }

    /// The low half, the upper one 0 (`zext_32_to_64`): what a 32-bit
    /// operation or move leaves.
    pub(super) fn zero_extended(self) -> Scalar {
        self.upper_cleared().settled_or_any()
    }
    fn upper_cleared(self) -> Scalar {
        let (least, greatest) = self.half.unsigned();
        Scalar {
            bits: self.bits.cut(Width::W32),
            whole: Arc::new(least, greatest),
            half: self.half,
            // The values change where any is 2^32 or more, by what the step
            // need not divide.
            step: if self.fits(32) { self.step } else { Step::ANY },
        }
    }

    /// A load of `bytes` of this value (1, 2 or 4), zero-extended: its low
    /// bits, and its values when the bits above do not change across them
    /// (`coerce_reg_to_size`). A load of 4 keeps the low half's values.
    pub(super) fn truncated(self, bytes: u32) -> Scalar {
        let mask = (1u64 << (bytes * 8)) - 1;
        let (least, greatest) = self.whole.unsigned();
        let whole = if least & !mask == greatest & !mask {
            Arc::new(least & mask, greatest & mask)
        } else {
            Arc::new(0, mask)
        };
        Scalar {
            bits: Bits::new(self.bits.known & mask, self.bits.unknown & mask),
            whole,
            half: if bytes == 4 { self.half } else { Arc::ALL },
            step: if self.fits(bytes * 8) {
                self.step
            } else {
                Step::ANY
            },
        }
        .settled_or_any()
    }

    /// A `BPF_END` of `size` bits (16, 32 or 64), as Linux's
    /// `scalar_byte_swap` leaves the register: where the bytes are swapped,
    /// the known bits are swapped within the size (those above it 0) and
    /// the arcs forgotten; a size of 16 or 32 then keeps only those bits
    /// (`coerce_reg_to_size`).
    pub(super) fn byte_swapped(self, size: u32, swap: bool) -> Scalar {
        let mut s = self;
        if swap {
            let bswap = |v: u64| match size {
                16 => u64::from((v as u16).swap_bytes()),
                32 => u64::from((v as u32).swap_bytes()),
                _ => v.swap_bytes(),
            };
            s = Scalar {
                bits: Bits::new(bswap(self.bits.known), bswap(self.bits.unknown)),
                ..Scalar::ANY
            };
        }
        if size < 64 {
            s = s.truncated(size / 8);
        }
        Scalar {
            step: Step::ANY,
            ..s
        }
        .settled_or_any()
    }

    /// The low `bytes` (1, 2 or 4) of this value sign-extended to `w`,
    /// what is above `w` 0, as Linux leaves a register after a
    /// sign-extending move or load. Values that already are what they
    /// extend to stay as they are; those of 64 bits are asked as signed,
    /// those of 32 only as unsigned.
    pub(super) fn sign_extended(self, bytes: u32, w: Width) -> Scalar {
        let limit = 1i64 << (8 * bytes - 1);
        let within = |(least, greatest): (i64, i64)| least >= -limit && greatest < limit;
        match w {
            Width::W64 if within(self.whole.signed()) => self,
            Width::W64 => {
                let Operand { bits, arc } = self.whole_operand().extended(bytes);
                // Where that is all there is to extend to, a low half that
                // fits is the value.
                let kept = bits.unknown == u64::MAX && within(self.half.signed());
                let (least, greatest) = self.half.signed();
                Scalar {
                    bits,
                    whole: if kept {
                        Arc::signed_new(least, greatest)
                    } else {
                        arc
                    },
                    half: if kept { self.half } else { arc.low() },
                    step: Step::ANY,
                }
            }
            Width::W32 if self.fits(8 * bytes - 1) => self.zero_extended(),
            Width::W32 => {
                let Operand { bits, arc } = self.half_operand().extended(bytes);
                Scalar {
                    bits: bits.cut(w),
                    whole: Arc::ALL,
                    half: arc,
                    step: Step::ANY,
                }
                .zero_extended()
            }
        }
    }

    /// What the facts tell of each other, as [`Scalar::settled`], or any
    /// value where they cannot all hold: a path no value takes is walked
    /// all the same.
    fn settled_or_any(self) -> Scalar {
        self.settled().unwrap_or(Scalar::ANY)
    }

    /// What the facts tell of each other, in Linux's order
    /// (`reg_bounds_sync`), as another order may tell more or less: the
    /// values the bits allow; the low half's from the whole's and the
    /// whole's from the low half's (Linux asks this twice, but then the
    /// whole's ends have low halves the half holds, and nothing is left
    /// for the second time); the bits from the values and the step, the
    /// values from the bits again; the whole's of the step, and the low
    /// half's from the whole's. A value found to be the only one forgets
    /// the step, as Linux's does, but not where the step leaves only one.
    /// `None` is facts that cannot all hold, as far as that shows.
    fn settled(self) -> Option<Scalar> {
        let mut bits = self.bits;
        let mut step = self.step;
        let mut arcs = (Some(self.whole), Some(self.half));
        let by_bits =
            |bits: &mut Bits, step: &mut Step, (whole, half): (Option<Arc<_>>, Option<Arc<_>>)| {
                let whole: Option<Arc<_>> = whole.and_then(|arc| arc.meet(bits.arc()));
                if let Some(only) = bits.only(whole.map_or((0, WHOLE), Arc::unsigned)) {
                    *bits = Bits::exact(only);
                    *step = Step::ANY;
                    return (Some(Arc::one(only)), Some(Arc::one(only)));
                }
                let low = bits.cut(Width::W32);
                (whole, half.and_then(|arc| arc.meet(low.arc())))
            };
        arcs = by_bits(&mut bits, &mut step, arcs);
        let half = arcs.0.zip(arcs.1).and_then(|(w, h)| h.meet(w.low()));
        arcs = (arcs.0.zip(half).and_then(|(w, h)| w.with_low(h)), half);
        let span = |(least, greatest)| Bits::spanning(least, greatest);
        if let Some(whole) = arcs.0 {
            bits = bits.both(span(whole.unsigned()));
        }
        if let Some(half) = arcs.1 {
            let low = bits.cut(Width::W32).both(span(half.unsigned()));
            bits = bits.with_low(low);
        }
        // The lowest bits every value of the step has 0 are made so, as
        // Linux does, though a bit known to be 1 there says no value is.
        bits = bits.and(Bits::exact(
            u64::MAX.checked_shl(step.low_zeros()).unwrap_or(0),
        ));
        let (Some(whole), Some(half)) = by_bits(&mut bits, &mut step, arcs) else {
            return None;
        };
        let whole = step.cut(whole)?;
        Some(Scalar {
            bits,
            whole,
            half: half.meet(whole.low())?,
            step,
        })
    }

    /// An operation of this width with a register of facts `b`. `None`
    /// is an operation it does not follow, whose result may be any 64-bit
    /// value: a shift by an amount not known, or not below the width, and
    /// a division by a number not known.
    pub(super) fn binary(op: Op, w: Width, a: Scalar, b: Scalar) -> Option<Scalar> {
        let by = match w {
            Width::W64 => b.known(),
            Width::W32 => b.low_known(),
        };
        match op {
            Op::Lsh | Op::Rsh | Op::Arsh => {
                by.filter(|_| b.whole.unsigned().1 < u64::from(w.bits()))?;
            }
            Op::Div { .. } | Op::Mod { .. } => _ = by?,
            _ => {}
        }
        // BPF's x / 0 is 0.
        if matches!(op, Op::Div { .. }) && by == Some(0) {
            return Some(Scalar::ZERO);
        }
        // What is known of the step is of the 64-bit values, in either
        // width: a sum with a known number, and a product by one or a left
        // shift by a known amount in 64 bits. BPF's x % 0 is x, and a
        // remainder that leaves the dividend as it is forgets the step all
        // the same.
        let step = match op {
            Op::Add => Scalar::added(a, b),
            Op::Mul => Scalar::multiplied(a, b),
            Op::Lsh if w == Width::W64 => {
                by.map_or(Step::ANY, |k| a.step.times(a.whole.signed(), 1 << k))
            }
            _ => Step::ANY,
        };
        let a_kept = |a: Scalar| Scalar {
            step: if by == Some(0) { a.step } else { Step::ANY },
            ..a
        };
        let (bits, whole, half) = match w {
            Width::W64 => {
                let bits = Bits::of(op, w, a.bits, b.bits);
                let Some(whole) = Operand::of(op, a.whole_operand(), b.whole_operand(), bits)
                else {
                    return Some(a_kept(a).settled_or_any());
                };
                // The low half of these is the same operation of the low
                // halves; a right shift's takes bits of the upper one.
                let half = match op {
                    Op::Add | Op::Sub | Op::Mul | Op::And | Op::Or | Op::Xor => true,
                    Op::Lsh => by < Some(32),
                    _ => false,
                };
                let half = half
                    .then(|| {
                        let bits = bits.cut(Width::W32);
                        Operand::of(op, a.half_operand(), b.half_operand(), bits)
                    })
                    .flatten()
                    .unwrap_or(Arc::ALL);
                // `<< 32` keeps the order of the low half's signed values,
                // which become the whole's, as where a compiler extends
                // their sign.
                let whole = if op == Op::Lsh && by == Some(32) {
                    let (least, greatest) = a.half.signed();
                    whole.meet(Arc::signed_new(least << 32, greatest << 32))
                } else {
                    Some(whole)
                };
                (bits, whole.unwrap_or(Arc::ALL), half)
            }
            Width::W32 => {
                let (a_low, b_low) = (a.half_operand(), b.half_operand());
                let bits = Bits::of(op, w, a_low.bits, b_low.bits).cut(w);
                let Some(half) = Operand::of(op, a_low, b_low, bits) else {
                    return Some(a_kept(a).zero_extended());
                };
                // Linux works out the 64-bit values too, and keeps the step
                // where none of those is 2^32 or more.
                let (a_whole, b_whole) = (a.whole_operand(), b.whole_operand());
                let whole = match op {
                    Op::Add => a.whole.plus(b.whole),
                    Op::Mul => a_whole.product(b_whole),
                    _ => Arc::ALL,
                };
                let low = Scalar {
                    bits,
                    whole,
                    half,
                    step,
                };
                return Some(low.zero_extended());
            }
        };
        Some(
            Scalar {
                bits,
                whole,
                half,
                step,
            }
            .settled_or_any(),
        )
    }

    /// How a comparison `a op b` in `w` goes: from what is known of them,
    /// or as the only side on which what it tells of them can hold.
    pub(super) fn compare(cond: Cond, w: Width, a: Scalar, b: Scalar) -> Outcome {
        let seen = match w {
            Width::W64 => {
                // Values whose low halves are apart are too.
                let halves = a.half_operand().apart(b.half_operand());
                match cond {
                    Cond::Eq if halves => Some(false),
                    Cond::Ne if halves => Some(true),
                    _ => a.whole_operand().compare(cond, b.whole_operand()),
                }
            }
            Width::W32 => a.half_operand().compare(cond, b.half_operand()),
        };
        match seen {
            Some(true) => Outcome::Always,
            Some(false) => Outcome::Never,
            None if Scalar::holds(cond.negated(), w, a, b).is_none() => Outcome::Always,
            None if Scalar::holds(cond, w, a, b).is_none() => Outcome::Never,
            None => Outcome::Either,
        }
    }

    /// What a comparison `a op b` in `w` that holds tells of the registers
    /// `a` and `b`: `None` is that it cannot hold. One that does not hold
    /// is passed as its negation. A 32-bit one tells of their low halves,
    /// and what is known of the whole follows ([`Scalar::settled`]).
    ///
    /// An order narrows both, an equality makes the facts of both the
    /// facts of each. `!=`, `BPF_JSET` and its negation tell something
    /// only of a register compared with a known value (`b`, or else `a`).
    pub(super) fn holds(cond: Cond, w: Width, a: Scalar, b: Scalar) -> Option<(Scalar, Scalar)> {
        let known = |s: Scalar| match w {
            Width::W64 => s.known(),
            Width::W32 => s.low_known(),
        };
        let (a, b) = match cond {
            Cond::Ne | Cond::Set | Cond::Clear => match (known(a), known(b)) {
                (_, Some(v)) => (a.knowing(cond, w, v)?, b),
                (Some(v), None) => (a, b.knowing(cond, w, v)?),
                // Not looked into: a BPF_JSET of two registers.
                (None, None) if cond != Cond::Ne => return Some((a, b)),
                (None, None) => (a, b),
            },
            Cond::Eq => {
                let bits = match w {
                    Width::W64 => a.bits.both(b.bits),
                    Width::W32 => a.bits.cut(w).both(b.bits.cut(w)),
                };
                match w {
                    // Linux does not join what it knows of the two low
                    // halves in a 64-bit equality.
                    Width::W64 => {
                        let whole = a.whole.meet(b.whole)?;
                        let each = |s: Scalar| Scalar { bits, whole, ..s };
                        (each(a), each(b))
                    }
                    Width::W32 => {
                        let half = a.half.meet(b.half)?;
                        let each = |s: Scalar| Scalar {
                            bits: s.bits.with_low(bits),
                            half,
                            ..s
                        };
                        (each(a), each(b))
                    }
                }
            }
            Cond::Gt | Cond::Ge | Cond::Sgt | Cond::Sge => {
                return Scalar::holds(cond.turned(), w, b, a).map(|(b, a)| (a, b));
            }
            Cond::Lt | Cond::Le | Cond::Slt | Cond::Sle => match w {
                Width::W64 => {
                    let (x, y) = a.whole.ordered(cond, b.whole)?;
                    (Scalar { whole: x, ..a }, Scalar { whole: y, ..b })
                }
                Width::W32 => {
                    let (x, y) = a.half.ordered(cond, b.half)?;
                    (Scalar { half: x, ..a }, Scalar { half: y, ..b })
                }
            },
        };
        a.settled().zip(b.settled())
    }

    /// What `self cond v` tells of `self`, for `!=`, `BPF_JSET` and its
    /// negation with the known value `v`: the value is not `v`; a bit that
    /// is the only one of `v` is set; none of the bits of `v` is, the arcs
    /// forgotten first and made again from the bits.
    fn knowing(mut self, cond: Cond, w: Width, v: u64) -> Option<Scalar> {
        match (cond, w) {
            (Cond::Ne, Width::W64) => self.whole = self.whole.meet(Arc::without(v))?,
            (Cond::Ne, Width::W32) => self.half = self.half.meet(Arc::without(v))?,
            (Cond::Set, _) if v.is_power_of_two() => {
                self.bits = self.bits.or(Bits::exact(v));
            }
            (Cond::Clear, _) => {
                self = Scalar {
                    bits: self.bits.and(Bits::exact(!v)),
                    ..Scalar::ANY
                };
            }
            _ => {}
        }
        Some(self)
    }
}

impl<const MAX: u64> Arc<MAX> {
    /// What `self cond other` that holds tells of both, for `<` and `<=`,
    /// unsigned and signed: the first is up to the other's greatest, the
    /// other from the least that leaves the first. An end with nothing
    /// beyond it tells nothing.
    fn ordered(self, cond: Cond, other: Self) -> Option<(Self, Self)> {
        let (strict, signed) = match cond {
            Cond::Lt => (1, false),
            Cond::Slt => (1, true),
            Cond::Sle => (0, true),
            _ => (0, false),
        };
        // The circle's ends in this order, and an arc's.
        let ends = |arc: Self| {
            if signed {
                let (least, greatest) = arc.signed();
                (least as u64, greatest as u64)
            } else {
                arc.unsigned()
            }
        };
        let (bottom, top) = ends(Arc::ALL);
        let below = Arc::new(bottom, ends(other).1.wrapping_sub(strict));
        let first = self.meet(below)?;
        let above = Arc::new(ends(first).0.wrapping_add(strict), top);
        Some((first, other.meet(above)?))
    }
}

impl<const MAX: u64> Operand<MAX> {
    /// The values of `op`'s result in this width, of known bits `bits`.
    /// `None` is a remainder that leaves the dividend as it is.
    /// [`Scalar::binary`] has checked that the amount of a shift and a
    /// divisor are known.
    fn of(op: Op, a: Self, b: Self, bits: Bits) -> Option<Arc<MAX>> {
        let ((a_least, a_most), (b_least, b_most)) = (a.arc.unsigned(), b.arc.unsigned());
        let by = b_least;
        Some(match op {
            Op::Add => a.arc.plus(b.arc),
            Op::Sub => a.arc.plus(b.arc.negated()),
            Op::Mul => a.product(b),
            Op::And => Arc::new(bits.umin(), a_most.min(b_most)),
            Op::Or => Arc::new(a_least.max(b_least), bits.umax()),
            Op::Xor => Arc::new(bits.umin(), bits.umax()),
            // Only while the greatest value keeps its top bit below the
            // width's.
            Op::Lsh if a_most <= (MAX / 2 + 1) >> by => Arc::new(a_least << by, a_most << by),
            Op::Lsh => Arc::ALL,
            Op::Rsh => Arc::new(a_least >> by, a_most >> by),
            Op::Arsh => {
                let (least, greatest) = a.arc.signed();
                Arc::signed_new(least >> by, greatest >> by)
            }
            Op::Div { signed: false } => Arc::new(a_least / by, a_most / by),
            Op::Div { signed: true } => a.signed_quotient(Arc::<MAX>::read(by)),
            // BPF's x % 0 is x; a remainder is below the divisor.
            Op::Mod { .. } if by == 0 => return None,
            Op::Mod { signed: false } if a_most < by => return None,
            Op::Mod { signed: false } => Arc::new(0, by - 1),
            Op::Mod { signed: true } => {
                return a.signed_remainder(Arc::<MAX>::read(by));
            }
        })
    }

    /// From the products of the ends, unsigned and signed, where none of
    /// them overflows the width.
    fn product(self, b: Self) -> Arc<MAX> {
        let ((a_least, a_most), (b_least, b_most)) = (self.arc.unsigned(), b.arc.unsigned());
        let unsigned = match a_most.checked_mul(b_most) {
            Some(most) if most <= MAX => Arc::new(a_least * b_least, most),
            _ => Arc::ALL,
        };
        let (bottom, top) = Arc::<MAX>::ALL.signed();
        let ((p, q), (r, s)) = (self.arc.signed(), b.arc.signed());
        let ends = [(p, r), (p, s), (q, r), (q, s)].map(|(x, y)| {
            x.checked_mul(y)
                .filter(|product| (bottom..=top).contains(product))
        });
        let signed = match (ends.iter().min(), ends.iter().max()) {
            (Some(&Some(least)), Some(&Some(greatest))) => Arc::signed_new(least, greatest),
            _ => Arc::ALL,
        };
        unsigned.meet(signed).unwrap_or(Arc::ALL)
    }

    /// By a known number. BPF's least value / -1 is itself; with any other
    /// value beside it the quotients wrap round.
    fn signed_quotient(self, by: i64) -> Arc<MAX> {
        let (least, greatest) = self.arc.signed();
        if by == -1 && least == Arc::<MAX>::ALL.signed().0 {
            return if greatest == least {
                Arc::one(least as u64)
            } else {
                Arc::ALL
            };
        }
        let (x, y) = (least / by, greatest / by);
        Arc::signed_new(x.min(y), x.max(y))
    }

    /// By a known number: of the dividend's sign, and smaller in size than
    /// the divisor. `None` where the dividend is that already.
    fn signed_remainder(self, by: i64) -> Option<Arc<MAX>> {
        let (least, greatest) = self.arc.signed();
        let most = (by.unsigned_abs() - 1) as i64;
        if -most <= least && greatest <= most {
            return None;
        }
        Some(if least >= 0 {
            Arc::signed_new(0, most)
        } else if greatest <= 0 {
            Arc::signed_new(-most, 0)
        } else {
            Arc::signed_new(-most, most)
        })
    }

    /// The low `bytes` sign-extended: a known value stays known; values
    /// whose signed ends share the bits above `bytes`, and whose ends
    /// extend to one sign, become those between these; any others, all the
    /// values there are, and no bit is known.
    fn extended(self, bytes: u32) -> Self {
        let shift = 64 - 8 * bytes;
        let extend = |v: i64| v << shift >> shift;
        if let Some(v) = self.bits.value() {
            let v = extend(v as i64) as u64;
            return Operand {
                bits: Bits::exact(v),
                arc: Arc::one(v),
            };
        }
        let (least, greatest) = self.arc.signed();
        let (x, y) = (extend(least), extend(greatest));
        if least >> (8 * bytes) == greatest >> (8 * bytes) && (x < 0) == (y < 0) {
            let (least, greatest) = (x.min(y), x.max(y));
            return Operand {
                bits: Bits::spanning(least as u64, greatest as u64),
                arc: Arc::signed_new(least, greatest),
            };
        }
        let limit = 1i64 << (8 * bytes - 1);
        Operand {
            bits: Bits::ANY,
            arc: Arc::signed_new(-limit, limit - 1),
        }
    }

    /// Whether the ends, unsigned or signed, say that no value is in both.
    fn apart(self, b: Self) -> bool {
        let ((p, q), (r, s)) = (self.arc.unsigned(), b.arc.unsigned());
        let ((t, u), (v, x)) = (self.arc.signed(), b.arc.signed());
        p > s || q < r || t > x || u < v
    }

    /// Whether `self cond b`, where the bits or the ends tell.
    fn compare(self, cond: Cond, b: Self) -> Option<bool> {
        let decide = |always: bool, never: bool| (always || never).then_some(always);
        let ((a_least, a_most), (b_least, b_most)) = (self.arc.unsigned(), b.arc.unsigned());
        let ((a_low, a_high), (b_low, b_high)) = (self.arc.signed(), b.arc.signed());
        match cond {
            Cond::Eq => {
                let known = self.bits.value().is_some();
                let same = known && self.bits == b.bits;
                decide(same, self.bits.conflict(b.bits) || self.apart(b))
            }
            Cond::Set => {
                let (of, mask) = match (b.bits.value(), self.bits.value()) {
                    (Some(mask), _) => (self.bits, mask),
                    (None, Some(mask)) => (b.bits, mask),
                    (None, None) => return None,
                };
                decide(of.umin() & mask != 0, of.umax() & mask == 0)
            }
            Cond::Gt => decide(a_least > b_most, a_most <= b_least),
            Cond::Ge => decide(a_least >= b_most, a_most < b_least),
            Cond::Sgt => decide(a_low > b_high, a_high <= b_low),
            Cond::Sge => decide(a_low >= b_high, a_high < b_low),
            Cond::Lt | Cond::Le | Cond::Slt | Cond::Sle => b.compare(cond.turned(), self),
            Cond::Ne | Cond::Clear => self.compare(cond.negated(), b).map(|holds| !holds),
        }
    }
}

/// The operations of two scalars followed here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Op {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Lsh,
    Rsh,
    Arsh,
    /// `BPF_DIV`, signed when the instruction's offset is 1.
    Div {
        signed: bool,
    },
    /// `BPF_MOD`, signed when the instruction's offset is 1.
    Mod {
        signed: bool,
    },
}

/// The conditions of a conditional jump.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Cond {
    Eq,
    Ne,
    Set,
    /// `BPF_JSET` that does not hold: no bit of the mask is set.
    Clear,
    Gt,
    Ge,
    Lt,
    Le,
    Sgt,
    Sge,
    Slt,
    Sle,
}

impl Cond {
    /// The condition on the operands the other way round.
    fn turned(self) -> Cond {
        match self {
            Cond::Gt => Cond::Lt,
            Cond::Ge => Cond::Le,
            Cond::Lt => Cond::Gt,
            Cond::Le => Cond::Ge,
            Cond::Sgt => Cond::Slt,
            Cond::Sge => Cond::Sle,
            Cond::Slt => Cond::Sgt,
            Cond::Sle => Cond::Sge,
            Cond::Eq | Cond::Ne | Cond::Set | Cond::Clear => self,
        }
    }
    /// The condition that holds where this one does not.
    pub(super) fn negated(self) -> Cond {
        match self {
            Cond::Eq => Cond::Ne,
            Cond::Ne => Cond::Eq,
            Cond::Set => Cond::Clear,
            Cond::Clear => Cond::Set,
            Cond::Gt => Cond::Le,
            Cond::Ge => Cond::Lt,
            Cond::Lt => Cond::Ge,
            Cond::Le => Cond::Gt,
            Cond::Sgt => Cond::Sle,
            Cond::Sge => Cond::Slt,
            Cond::Slt => Cond::Sge,
            Cond::Sle => Cond::Sgt,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        /// A value near an edge: small, near a sign, near the top.
        fn edgy(&mut self) -> u64 {
            let small = self.next() % 300;
            match self.next() % 6 {
                0 => small,
                1 => u64::MAX - small,
                2 => (1 << 63) + small - 150,
                3 => (1 << 31) + small - 150,
                4 => u64::from(u32::MAX) - small,
                _ => self.next(),
            }
        }
    }

    impl Scalar {
        fn holds_value(self, v: u64) -> bool {
            v & !self.bits.unknown == self.bits.known
                && self.whole.holds(v)
                && self.half.holds(v)
                && self.step.holds(v)
        }
    }

    /// Facts of a random set of values that holds `v`.
    fn around(rng: &mut Rng, v: u64) -> Scalar {
        let other = rng.edgy();
        let (low, low_other) = (v as i32, other as i32);
        let mut s = Scalar::ANY;
        match rng.next() % 7 {
            0 => s = Scalar::exact(v),
            // A step: one of the small ones, which multiplications make,
            // or any.
            6 => {
                let step = match rng.next() % 3 {
                    0 => 1 + rng.next() % 16,
                    1 => 1 << (rng.next() % 16),
                    _ => 1 + rng.next() % u64::from(u16::MAX),
                };
                s.step = Step::of(v, step as u16);
                if rng.next().is_multiple_of(2) {
                    s.whole = Arc::new(v.min(other), v.max(other));
                }
            }
            1 => s.whole = Arc::new(v.min(other), v.max(other)),
            2 => {
                let (v, other) = (v as i64, other as i64);
                s.whole = Arc::signed_new(v.min(other), v.max(other));
            }
            // Round the circle, over both its seams or neither.
            3 => s.whole = Arc::new(v, other),
            4 => {
                let (least, greatest) = (low.min(low_other), low.max(low_other));
                s.half = Arc::signed_new(least.into(), greatest.into());
            }
            _ => s.bits = Bits::new(v, rng.next() & rng.next()),
        }
        let s = s.settled().unwrap();
        assert!(s.holds_value(v), "{s:?} {v:#x}");
        s
    }

    fn concrete(op: Op, w: Width, a: u64, b: u64) -> Option<u64> {
        let (a, b) = (a & w.max(), b & w.max());
        let k = b as u32;
        let r = match op {
            Op::Add => a.wrapping_add(b),
            Op::Sub => a.wrapping_sub(b),
            Op::Mul => a.wrapping_mul(b),
            Op::And => a & b,
            Op::Or => a | b,
            Op::Xor => a ^ b,
            Op::Div { .. } | Op::Mod { .. } if b == 0 => {
                if matches!(op, Op::Div { .. }) {
                    0
                } else {
                    a
                }
            }
            Op::Div { signed: false } => a / b,
            Op::Mod { signed: false } => a % b,
            // BPF's least value / -1 is itself, and its % -1 is 0.
            Op::Div { signed: true } => w.signed_of(a).wrapping_div(w.signed_of(b)) as u64,
            Op::Mod { signed: true } => w.signed_of(a).wrapping_rem(w.signed_of(b)) as u64,
            _ if b >= u64::from(w.bits()) => return None,
            Op::Lsh => a << k,
            Op::Rsh => a >> k,
            Op::Arsh => (w.signed_of(a) >> k) as u64,
        };
        Some(r & w.max())
    }

    pub(super) const OPS: [Op; 13] = [
        Op::Add,
        Op::Sub,
        Op::Mul,
        Op::And,
        Op::Or,
        Op::Xor,
        Op::Lsh,
        Op::Rsh,
        Op::Arsh,
        Op::Div { signed: false },
        Op::Div { signed: true },
        Op::Mod { signed: false },
        Op::Mod { signed: true },
    ];
    pub(super) const CONDS: [Cond; 12] = [
        Cond::Eq,
        Cond::Ne,
        Cond::Set,
        Cond::Gt,
        Cond::Ge,
        Cond::Lt,
        Cond::Le,
        Cond::Sgt,
        Cond::Sge,
        Cond::Slt,
        Cond::Sle,
        Cond::Clear,
    ];

    fn truth(cond: Cond, w: Width, a: u64, b: u64) -> bool {
        let (a, b) = (a & w.max(), b & w.max());
        let (sa, sb) = (w.signed_of(a), w.signed_of(b));
        match cond {
            Cond::Eq => a == b,
            Cond::Ne => a != b,
            Cond::Set => a & b != 0,
            Cond::Clear => a & b == 0,
            Cond::Gt => a > b,
            Cond::Ge => a >= b,
            Cond::Lt => a < b,
            Cond::Le => a <= b,
            Cond::Sgt => sa > sb,
            Cond::Sge => sa >= sb,
            Cond::Slt => sa < sb,
            Cond::Sle => sa <= sb,
        }
    }

    /// A 64-bit left shift by each amount keeps facts, its low half's
    /// intervals included, that hold the value, from an operand whose low
    /// half's intervals a 32-bit jump may have told.
    #[test]
    fn a_left_shift_s_low_half_holds_every_value() {
        let mut rng = Rng(7);
        for _ in 0..4_000 {
            let x = rng.edgy();
            let mut a = around(&mut rng, x);
            a.half = around(&mut rng, x & u64::from(u32::MAX)).half;
            for k in 0..64 {
                let r = Scalar::binary(Op::Lsh, Width::W64, a, Scalar::exact(k)).unwrap();
                assert!(r.holds_value(x << k), "{a:?} << {k} -> {r:?}");
            }
        }
    }

    /// A 64-bit sign extension, a negation as 0 - x and a byte swap keep
    /// facts, the low half's intervals included, that hold the value,
    /// from an operand whose low half's intervals a 32-bit jump may have
    /// told.
    #[test]
    fn a_conversion_s_low_half_holds_every_value() {
        let mut rng = Rng(11);
        for _ in 0..20_000 {
            let x = rng.edgy();
            let mut a = around(&mut rng, x);
            a.half = around(&mut rng, x & u64::from(u32::MAX)).half;
            for bytes in [1, 2, 4] {
                let shift = 64 - 8 * bytes;
                let v = ((x << shift) as i64 >> shift) as u64;
                let r = a.sign_extended(bytes, Width::W64);
                assert!(r.holds_value(v), "{bytes} {a:?} {x:#x} -> {r:?}");
            }
            let neg = Scalar::binary(Op::Sub, Width::W64, Scalar::exact(0), a).unwrap();
            assert!(neg.holds_value(x.wrapping_neg()), "{a:?} {x:#x} -> {neg:?}");
            for size in [16, 32, 64] {
                let v = match size {
                    16 => x & 0xffff,
                    32 => x & 0xffff_ffff,
                    _ => x,
                };
                let r = a.byte_swapped(size, false);
                assert!(r.holds_value(v), "{size} {a:?} {x:#x} -> {r:?}");
            }
        }
    }

    /// Every operation's facts hold its result, a decided comparison goes
    /// that way, and each side's facts hold the values that take it.
    #[test]
    fn the_facts_hold_every_value() {
        let mut rng = Rng(1);
        for _ in 0..40_000 {
            let (x, y) = (rng.edgy(), rng.edgy());
            let (a, b) = (around(&mut rng, x), around(&mut rng, y));
            for w in [Width::W32, Width::W64] {
                for op in OPS {
                    if let (Some(r), Some(v)) = (Scalar::binary(op, w, a, b), concrete(op, w, x, y))
                    {
                        assert!(
                            r.holds_value(v),
                            "{op:?} {w:?} {a:?} {b:?} {x:#x} {y:#x} -> {r:?}"
                        );
                    }
                }
                for cond in CONDS {
                    let t = truth(cond, w, x, y);
                    match Scalar::compare(cond, w, a, b) {
                        Outcome::Always => assert!(t, "{cond:?} {w:?} {a:?} {b:?}"),
                        Outcome::Never => assert!(!t, "{cond:?} {w:?} {a:?} {b:?}"),
                        Outcome::Either => {}
                    }
                    let c = if t { cond } else { cond.negated() };
                    let told = Scalar::holds(c, w, a, b);
                    let (ra, rb) = told.unwrap_or_else(|| {
                        panic!("{c:?} {w:?} {a:?} {b:?} {x:#x} {y:#x} cannot hold")
                    });
                    assert!(
                        ra.holds_value(x) && rb.holds_value(y),
                        "{c:?} {w:?} {a:?} {b:?} {x:#x} {y:#x} -> {ra:?} {rb:?}"
                    );
                }
            }
            assert!(a.zero_extended().holds_value(x & 0xffff_ffff));
            for bytes in [1, 2, 4] {
                let mask = (1u64 << (bytes * 8)) - 1;
                assert!(a.truncated(bytes).holds_value(x & mask));
            }
            let sext = |bytes: u32| {
                let shift = 64 - 8 * bytes;
                ((x << shift) as i64 >> shift) as u64
            };
            for bytes in [1, 2, 4] {
                let r = a.sign_extended(bytes, Width::W64);
                assert!(r.holds_value(sext(bytes)), "{bytes} {a:?} {x:#x} -> {r:?}");
            }
            for bytes in [1, 2] {
                let r = a.sign_extended(bytes, Width::W32);
                let v = sext(bytes) & 0xffff_ffff;
                assert!(r.holds_value(v), "32 {bytes} {a:?} {x:#x} -> {r:?}");
            }
            for size in [16, 32, 64] {
                for swap in [false, true] {
                    let v = match (size, swap) {
                        (16, true) => u64::from((x as u16).swap_bytes()),
                        (32, true) => u64::from((x as u32).swap_bytes()),
                        (_, true) => x.swap_bytes(),
                        (64, false) => x,
                        (_, false) => x & ((1u64 << size) - 1),
                    };
                    let r = a.byte_swapped(size, swap);
                    assert!(r.holds_value(v), "{size} {swap} {a:?} {x:#x} -> {r:?}");
                }
            }
        }
    }

    /// Random programs of three registers, run beside what is known of
    /// them: whatever came before, the facts hold the registers' values,
    /// and the side of a jump they take is one that can be. One slip in
    /// the facts, or a side called impossible that is not, is caught as
    /// soon as a value shows it.
    #[test]
    fn a_program_s_facts_hold_its_values_all_the_way() {
        let mut rng = Rng(3);
        let widths = [Width::W32, Width::W64];
        let mut decided = 0;
        for program in 0..60_000 {
            let mut values = [rng.edgy(), rng.edgy(), rng.edgy()];
            let mut facts = values.map(|_| Scalar::ANY);
            let mut steps = Vec::new();
            for _ in 0..16 {
                let pick = |n: u64, of: usize| (n % of as u64) as usize;
                let (x, y) = (pick(rng.next(), 3), pick(rng.next(), 3));
                let w = widths[pick(rng.next(), 2)];
                // A number near the register's value, or a small one, or
                // another register.
                let (v, s) = match rng.next() % 5 {
                    0 => (values[y], facts[y]),
                    n => {
                        let near = values[x].wrapping_add(rng.next() % 9).wrapping_sub(4);
                        let v = if n < 3 { near } else { rng.next() % 70 };
                        (v, Scalar::exact(v))
                    }
                };
                match rng.next() % 8 {
                    0 => {
                        let bytes = [1, 2, 4][pick(rng.next(), 3)];
                        let shift = 64 - 8 * bytes;
                        if rng.next().is_multiple_of(2) {
                            values[x] = values[x] << shift >> shift;
                            facts[x] = facts[x].truncated(bytes);
                        } else {
                            values[x] = ((values[x] << shift) as i64 >> shift) as u64;
                            facts[x] = facts[x].sign_extended(bytes, Width::W64);
                        }
                        steps.push(format!("{x} cast {bytes}"));
                    }
                    1..=3 => {
                        let op = OPS[pick(rng.next(), OPS.len())];
                        if let Some(value) = concrete(op, w, values[x], v) {
                            let fact = Scalar::binary(op, w, facts[x], s);
                            (values[x], facts[x]) = (value, fact.unwrap_or(Scalar::ANY));
                            steps.push(format!("{x} {op:?} {w:?} {v:#x}"));
                        }
                    }
                    _ => {
                        let cond = CONDS[pick(rng.next(), CONDS.len())];
                        let t = truth(cond, w, values[x], v);
                        let taken = if t { cond } else { cond.negated() };
                        steps.push(format!("{x} {taken:?} {w:?} {v:#x}"));
                        let way = Scalar::compare(cond, w, facts[x], s);
                        let right = if t { Outcome::Always } else { Outcome::Never };
                        assert!(
                            way == right || way == Outcome::Either,
                            "{program} {steps:?} {facts:?}"
                        );
                        decided += u32::from(way == right);
                        let Some((fact, _)) = Scalar::holds(taken, w, facts[x], s) else {
                            panic!("{program} {steps:?} {facts:?}: impossible");
                        };
                        facts[x] = fact;
                    }
                }
                for (fact, value) in facts.iter().zip(values) {
                    assert!(
                        fact.holds_value(value),
                        "{program} {steps:?} {facts:?} {values:x?}"
                    );
                }
            }
        }
        // Enough jumps are decided that a wrong one would show.
        assert!(decided > 50_000, "{decided}");
    }

    #[test]
    fn known_values_stay_known() {
        let (a, b) = (Scalar::exact(12), Scalar::exact(5));
        let at = |op, w| Scalar::binary(op, w, a, b).and_then(Scalar::known);
        assert_eq!(at(Op::Add, Width::W64), Some(17));
        assert_eq!(at(Op::Sub, Width::W64), Some(7));
        assert_eq!(at(Op::And, Width::W32), Some(4));
        assert_eq!(at(Op::Or, Width::W64), Some(13));
        assert_eq!(at(Op::Xor, Width::W64), Some(9));
        assert_eq!(at(Op::Lsh, Width::W64), Some(384));
        assert_eq!(at(Op::Rsh, Width::W64), Some(0));
        let m = Scalar::exact(u64::MAX);
        assert_eq!(
            Scalar::binary(Op::Add, Width::W32, m, Scalar::exact(2)).and_then(Scalar::known),
            Some(1)
        );
    }

    #[test]
    fn the_bounds_a_program_leans_on() {
        let byte = Scalar::ANY.truncated(1);
        assert_eq!((byte.bounds(), byte.signed()), ((0, 255, 0), (0, 255)));
        let masked = Scalar::binary(Op::And, Width::W64, Scalar::ANY, Scalar::exact(7)).unwrap();
        assert_eq!(masked.bounds(), (0, 7, 0));
        assert_eq!(
            Scalar::compare(Cond::Gt, Width::W64, masked, Scalar::exact(7)),
            Outcome::Never
        );
        assert_eq!(
            Scalar::compare(Cond::Le, Width::W64, masked, Scalar::exact(7)),
            Outcome::Always
        );
        let shifted = Scalar::binary(Op::Rsh, Width::W64, Scalar::ANY, Scalar::exact(60)).unwrap();
        assert_eq!(shifted.bounds(), (0, 15, 0));
        // A 32-bit result is below 2^32.
        let low = Scalar::binary(Op::Xor, Width::W32, Scalar::ANY, Scalar::ANY).unwrap();
        assert_eq!(low.bounds(), (0, u64::from(u32::MAX), 0));
        // After `a <= 10`, `a > 20` never holds.
        let word = Scalar::ANY.truncated(4);
        let (le, _) = Scalar::holds(Cond::Le, Width::W64, word, Scalar::exact(10)).unwrap();
        assert_eq!(
            Scalar::compare(Cond::Gt, Width::W64, le, Scalar::exact(20)),
            Outcome::Never
        );
        // A bit known set decides BPF_JSET.
        let odd = Scalar::binary(Op::Or, Width::W64, word, Scalar::exact(1)).unwrap();
        assert_eq!(
            Scalar::compare(Cond::Set, Width::W64, odd, Scalar::exact(1)),
            Outcome::Always
        );
        let even = Scalar::binary(Op::Lsh, Width::W64, word, Scalar::exact(1)).unwrap();
        assert_eq!(
            Scalar::compare(Cond::Set, Width::W64, even, Scalar::exact(1)),
            Outcome::Never
        );
    }
}
