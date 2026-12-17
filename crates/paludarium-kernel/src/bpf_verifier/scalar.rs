//! What the verifier knows of a scalar: which of its bits are known, and
//! the unsigned and signed intervals it lies in.
//!
//! Linux keeps the same kinds of facts of a scalar (Documentation/bpf's
//! verifier page: a "tnum" of known bits and minimum and maximum values,
//! signed and unsigned, of 64 and 32 bits). An operation's known bits are
//! the closest answer there is, but for a product's ([`Bits::mul`]).
//!
//! The rule here is stricter than soundness: what is known here is never
//! more than what Linux knows. A scalar here holds every value Linux's
//! register may hold, so a jump decided here is decided by Linux the same
//! way, and a path walked by Linux is walked here too (with more, perhaps:
//! the gap of the safe direction). So that it holds:
//! - each operation gives Linux's result or less (often nothing at all);
//! - [`Scalar::tidy`] draws only conclusions Linux draws after each
//!   operation, in the order it draws them;
//! - the low half's facts come from the 64-bit ones, as Linux also
//!   derives them, and from what a 32-bit jump or operation told of it,
//!   kept until another operation writes the register or a `BPF_JSET`
//!   that does not hold forgets its intervals ([`Half`]); what such a
//!   jump tells also narrows the register as Linux 7.0 carries it over
//!   ([`Scalar::holds`]).

#[cfg(test)]
mod known_bits;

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
    /// The signed range.
    fn signed(self) -> (i64, i64) {
        match self {
            Width::W32 => (i64::from(i32::MIN), i64::from(i32::MAX)),
            Width::W64 => (i64::MIN, i64::MAX),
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
    /// The least and greatest values, unsigned.
    fn umin(self) -> u64 {
        self.known
    }
    fn umax(self) -> u64 {
        self.known | self.unknown
    }
    /// The least and greatest values, signed in `w`: an unknown sign bit
    /// set for the least, clear for the greatest.
    fn smin(self, w: Width) -> i64 {
        let sign = 1u64 << (w.bits() - 1);
        w.signed_of(self.known | (self.unknown & sign))
    }
    fn smax(self, w: Width) -> i64 {
        let sign = 1u64 << (w.bits() - 1);
        w.signed_of(self.known | (self.unknown & !sign & w.max()))
    }
}

/// What a 32-bit jump told of a register's low half: its unsigned and
/// signed intervals, as Linux keeps a register's 32-bit bounds beside the
/// 64-bit ones. They are kept while the register is copied, spilled and
/// filled whole, or compared in 64 bits (but by a `BPF_JSET` that does not
/// hold, which forgets every interval). An operation that writes it makes
/// them again: a 32-bit one as its result's, a 4-byte load of the value
/// as its low half's, a 64-bit one as [`Scalar::half_of`] has them; any
/// other forgets them, so that only what the 64-bit facts tell is left
/// (see [`Scalar::low`]), as in Linux.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
struct Half {
    umin: u32,
    umax: u32,
    smin: i32,
    smax: i32,
}

impl Half {
    const ANY: Half = Half {
        umin: 0,
        umax: u32::MAX,
        smin: i32::MIN,
        smax: i32::MAX,
    };
    /// The intervals of `low`, a scalar of [`Width::W32`].
    fn of(low: Scalar) -> Half {
        Half {
            umin: low.umin as u32,
            umax: low.umax as u32,
            smin: low.smin as i32,
            smax: low.smax as i32,
        }
    }
}

/// A scalar of some width: its known bits, and intervals unsigned and
/// signed. The facts of a 64-bit register are a `Scalar` of [`Width::W64`];
/// those of its low half come from them and from `half` ([`Scalar::low`]),
/// which is [`Half::ANY`] in a scalar of [`Width::W32`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub(super) struct Scalar {
    bits: Bits,
    umin: u64,
    umax: u64,
    smin: i64,
    smax: i64,
    half: Half,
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
        umin: 0,
        umax: u64::MAX,
        smin: i64::MIN,
        smax: i64::MAX,
        half: Half::ANY,
    };

    /// The value 0, as [`Scalar::exact`] has it.
    pub(super) const ZERO: Scalar = Scalar {
        bits: Bits {
            known: 0,
            unknown: 0,
        },
        umin: 0,
        umax: 0,
        smin: 0,
        smax: 0,
        half: Half::ANY,
    };

    /// Any value of `w`.
    fn any(w: Width) -> Scalar {
        let (smin, smax) = w.signed();
        Scalar {
            bits: Bits::ANY.cut(w),
            umin: 0,
            umax: w.max(),
            smin,
            smax,
            half: Half::ANY,
        }
    }

    /// The value `v` (of `w`'s low bits).
    pub(super) fn exact(v: u64) -> Scalar {
        Scalar::exact_in(v, Width::W64)
    }
    fn exact_in(v: u64, w: Width) -> Scalar {
        let v = v & w.max();
        Scalar {
            bits: Bits::exact(v),
            umin: v,
            umax: v,
            smin: w.signed_of(v),
            smax: w.signed_of(v),
            half: Half::ANY,
        }
    }

    /// The value, if only one is possible.
    pub(super) fn known(self) -> Option<u64> {
        (self.bits.unknown == 0).then_some(self.bits.known)
    }

    /// Whether every value is below `2^bits` (`get_reg_width` at most
    /// `bits`), for `bits` below 64.
    pub(super) fn fits(self, bits: u32) -> bool {
        self.umax >> bits == 0
    }

    /// The known bits' values, and the bits not known (a tnum's `value`
    /// and `mask`).
    pub(super) fn bits(self) -> (u64, u64) {
        (self.bits.known, self.bits.unknown)
    }

    /// The least and greatest values, unsigned, and the least signed.
    pub(super) fn bounds(self) -> (u64, u64, i64) {
        (self.umin, self.umax, self.smin)
    }

    /// The least and greatest values, signed.
    pub(super) fn signed(self) -> (i64, i64) {
        (self.smin, self.smax)
    }

    /// A pointer's variable offset `a` moved by an addition or a
    /// subtraction of `b`, in 64 bits: the facts of the 64-bit operation,
    /// with a low half known only from them, as Linux keeps no 32-bit
    /// intervals of a pointer. `None` for any other operation.
    pub(super) fn moved(op: Op, a: Scalar, b: Scalar) -> Option<Scalar> {
        if !matches!(op, Op::Add | Op::Sub) {
            return None;
        }
        let r = Scalar::op(op, Width::W64, a, b)?;
        Some(Scalar {
            half: Half::ANY,
            ..r
        })
    }

    /// The low half's facts, as a scalar of [`Width::W32`]: its bits, its
    /// unsigned interval when the upper half does not change across the
    /// 64-bit one, the intervals a 32-bit jump told of it ([`Half`]), and
    /// what these tell.
    pub(super) fn low(self) -> Scalar {
        let mut low = Scalar::any(Width::W32);
        low.bits = self.bits.cut(Width::W32);
        if self.umin >> 32 == self.umax >> 32 {
            low.umin = self.umin & 0xffff_ffff;
            low.umax = self.umax & 0xffff_ffff;
        }
        let half = self.half;
        low.umin = low.umin.max(u64::from(half.umin));
        low.umax = low.umax.min(u64::from(half.umax));
        low.smin = low.smin.max(i64::from(half.smin));
        low.smax = low.smax.min(i64::from(half.smax));
        low.tidy(Width::W32)
    }

    /// The low half zero-extended (`zext_32_to_64`): a 32-bit operation's
    /// result, or a 32-bit move, whose low half keeps `low`'s intervals.
    pub(super) fn zero_extended(low: Scalar) -> Scalar {
        Scalar {
            bits: low.bits.cut(Width::W32),
            umin: low.umin,
            umax: low.umax,
            smin: low.umin as i64,
            smax: low.umax as i64,
            half: Half::of(low),
        }
        .tidy(Width::W64)
    }

    /// A load of `bytes` of this value (1, 2 or 4), zero-extended: its low
    /// bits, and its interval when the bits above do not change across it
    /// (`coerce_reg_to_size`). A load of 4 keeps the low half's facts,
    /// [`Half`] too, as its own.
    pub(super) fn truncated(self, bytes: u32) -> Scalar {
        if bytes == 4 {
            return Scalar::zero_extended(self.low());
        }
        let mask = (1u64 << (bytes * 8)) - 1;
        let (umin, umax) = if self.umin & !mask == self.umax & !mask {
            (self.umin & mask, self.umax & mask)
        } else {
            (0, mask)
        };
        Scalar {
            bits: Bits::new(self.bits.known & mask, self.bits.unknown & mask),
            umin,
            umax,
            smin: umin as i64,
            smax: umax as i64,
            half: Half::ANY,
        }
        .tidy(Width::W64)
    }

    /// A `BPF_END` of `size` bits (16, 32 or 64), as Linux's
    /// `scalar_byte_swap` leaves the register: where the bytes are swapped,
    /// the known bits are swapped within the size (those above it 0) and
    /// the intervals forgotten; a size of 16 or 32 then keeps only those
    /// bits (`coerce_reg_to_size`); and the intervals are made again from
    /// what is left. A 64-bit one that swaps nothing leaves it as it was.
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
        s.tidy(Width::W64)
    }

    /// The low `bytes` (1, 2 or 4) of this value of width `w`,
    /// sign-extended to `w`, as Linux leaves a register after a
    /// sign-extending move or load: a known value stays known; a signed
    /// interval whose ends share the bits above `bytes`, and whose ends'
    /// low bytes sign-extend to values of one sign, becomes the interval
    /// of those; anything else is any value of `bytes`' signed range.
    pub(super) fn sign_extended(self, bytes: u32, w: Width) -> Scalar {
        let bits = 8 * bytes;
        let sext = |v: i64| {
            let shift = 64 - bits;
            (v << shift) >> shift
        };
        let unsigned = |v: i64| v as u64 & w.max();
        if let Some(k) = self.known() {
            return Scalar::exact_in(unsigned(sext(k as i64)), w);
        }
        let (lo, hi) = (unsigned(self.smin) >> bits, unsigned(self.smax) >> bits);
        if lo == hi {
            let (a, b) = (sext(self.smin), sext(self.smax));
            let (min, max) = (a.min(b), a.max(b));
            if (min >= 0) == (max >= 0) {
                return Scalar {
                    bits: Bits::spanning(unsigned(min), unsigned(max)),
                    umin: unsigned(min),
                    umax: unsigned(max),
                    smin: min,
                    smax: max,
                    half: Half::ANY,
                }
                .tidy(w);
            }
        }
        let half = 1i64 << (bits - 1);
        Scalar {
            smin: -half,
            smax: half - 1,
            ..Scalar::any(w)
        }
        .tidy(w)
    }

    /// What the facts tell of each other, in this order: the intervals
    /// from the known bits; each interval from the other where the values
    /// do not cross the sign; the known bits from the unsigned interval;
    /// the intervals from the bits again. Facts that cannot all hold leave
    /// any value of `w`: a path no value takes is walked all the same.
    fn tidy(self, w: Width) -> Scalar {
        self.tidied(w).unwrap_or(Scalar::any(w))
    }

    /// [`Scalar::tidy`], or `None` for facts that cannot all hold.
    fn tidied(mut self, w: Width) -> Option<Scalar> {
        let from_bits = |s: &mut Scalar| {
            s.umin = s.umin.max(s.bits.umin());
            s.umax = s.umax.min(s.bits.umax());
            s.smin = s.smin.max(s.bits.smin(w));
            s.smax = s.smax.min(s.bits.smax(w));
        };
        from_bits(&mut self);
        let sign = 1u64 << (w.bits() - 1);
        if self.umin & sign == self.umax & sign {
            self.smin = self.smin.max(w.signed_of(self.umin));
            self.smax = self.smax.min(w.signed_of(self.umax));
        }
        if (self.smin < 0) == (self.smax < 0) {
            self.umin = self.umin.max(self.smin as u64 & w.max());
            self.umax = self.umax.min(self.smax as u64 & w.max());
        }
        self.bits = self.bits.both(Bits::spanning(self.umin, self.umax));
        from_bits(&mut self);
        let empty = self.umin > self.umax
            || self.smin > self.smax
            || self.bits.known & self.bits.unknown != 0;
        (!empty).then_some(self)
    }

    /// An operation of this width with a register of facts `b`. `None`
    /// is an operation it does not follow, whose result may be any 64-bit
    /// value.
    pub(super) fn binary(op: Op, w: Width, a: Scalar, b: Scalar) -> Option<Scalar> {
        // A shift by an amount known, all of whose 64 bits are below the
        // width.
        if matches!(op, Op::Lsh | Op::Rsh | Op::Arsh)
            && b.known().is_none_or(|k| k >= u64::from(w.bits()))
        {
            return None;
        }
        let (a, b) = match w {
            Width::W64 => (a, b),
            Width::W32 => (a.low(), b.low()),
        };
        let r = Scalar::op(op, w, a, b)?;
        Some(match w {
            Width::W64 => Scalar {
                half: Scalar::half_of(op, a, b),
                ..r
            },
            Width::W32 => Scalar::zero_extended(r),
        })
    }

    /// The low half's intervals of a 64-bit operation's result, worked out
    /// in 32 bits beside it as Linux works them out: an addition, a
    /// subtraction, a product, the bitwise operations and a left shift by
    /// less than 32, whose low half is that operation of the operands' low
    /// halves. A right shift's low half takes bits of the upper half, and
    /// a left shift by 32 or more leaves a low half of zeros, which the
    /// 64-bit result's bits already tell. Of these and the others, and
    /// where the result is the operand, the low half comes only from the
    /// 64-bit result.
    fn half_of(op: Op, a: Scalar, b: Scalar) -> Half {
        match op {
            Op::Add | Op::Sub | Op::Mul | Op::And | Op::Or | Op::Xor => {
                Scalar::op(op, Width::W32, a.low(), b.low()).map_or(Half::ANY, Half::of)
            }
            // Scalar::binary has checked that the amount is known.
            Op::Lsh if b.known().is_some_and(|k| k < 32) => {
                Scalar::op(op, Width::W32, a.low(), b.low()).map_or(Half::ANY, Half::of)
            }
            _ => Half::ANY,
        }
    }

    fn op(op: Op, w: Width, a: Scalar, b: Scalar) -> Option<Scalar> {
        let full = Scalar::any(w);
        let (smin_w, smax_w) = w.signed();
        let signed_in = |v: Option<i64>| v.filter(|v| (smin_w..=smax_w).contains(v));
        let unsigned_in = |v: Option<u64>| v.filter(|&v| v <= w.max());
        let mut r = full;
        match op {
            Op::Add => {
                r.bits = a.bits.add(b.bits).cut(w);
                if let (Some(lo), Some(hi)) = (
                    unsigned_in(a.umin.checked_add(b.umin)),
                    unsigned_in(a.umax.checked_add(b.umax)),
                ) {
                    (r.umin, r.umax) = (lo, hi);
                }
                if let (Some(lo), Some(hi)) = (
                    signed_in(a.smin.checked_add(b.smin)),
                    signed_in(a.smax.checked_add(b.smax)),
                ) {
                    (r.smin, r.smax) = (lo, hi);
                }
            }
            Op::Sub => {
                r.bits = a.bits.sub(b.bits).cut(w);
                if a.umin >= b.umax {
                    (r.umin, r.umax) = (a.umin - b.umax, a.umax - b.umin);
                }
                if let (Some(lo), Some(hi)) = (
                    signed_in(a.smin.checked_sub(b.smax)),
                    signed_in(a.smax.checked_sub(b.smin)),
                ) {
                    (r.smin, r.smax) = (lo, hi);
                }
            }
            Op::Mul => {
                // The product's bits, and the ends' products, unsigned
                // and signed, where none of them overflows the width.
                r.bits = a.bits.mul(b.bits).cut(w);
                if let (Some(lo), Some(hi)) = (
                    unsigned_in(a.umin.checked_mul(b.umin)),
                    unsigned_in(a.umax.checked_mul(b.umax)),
                ) {
                    (r.umin, r.umax) = (lo, hi);
                }
                let ends = [
                    a.smin.checked_mul(b.smin),
                    a.smin.checked_mul(b.smax),
                    a.smax.checked_mul(b.smin),
                    a.smax.checked_mul(b.smax),
                ]
                .map(signed_in);
                if let [Some(p), Some(q), Some(s), Some(t)] = ends {
                    (r.smin, r.smax) = (p.min(q).min(s).min(t), p.max(q).max(s).max(t));
                }
            }
            Op::And => {
                r.bits = a.bits.and(b.bits);
                r.umax = a.umax.min(b.umax);
            }
            Op::Or => {
                r.bits = a.bits.or(b.bits);
                r.umin = a.umin.max(b.umin);
            }
            Op::Xor => r.bits = a.bits.xor(b.bits),
            Op::Lsh | Op::Rsh | Op::Arsh => {
                // Scalar::binary has checked the amount.
                let k = b.known()? as u32;
                match op {
                    Op::Lsh => {
                        r.bits = a.bits.shl(k).cut(w);
                        // Only while the greatest value keeps its top bit
                        // below the width's.
                        if a.umax <= 1u64 << (w.bits() - 1 - k) {
                            (r.umin, r.umax) = (a.umin << k, a.umax << k);
                        }
                    }
                    Op::Rsh => {
                        r.bits = a.bits.shr(k);
                        (r.umin, r.umax) = (a.umin >> k, a.umax >> k);
                    }
                    _ => {
                        r.bits = a.bits.sar(k, w);
                        (r.smin, r.smax) = (a.smin >> k, a.smax >> k);
                    }
                }
            }
            Op::Div { signed } | Op::Mod { signed } => {
                // Only by a divisor known (is_safe_to_compute_dst_reg_range).
                let c = b.known()?;
                let div = matches!(op, Op::Div { .. });
                // BPF's x / 0 is 0, and x % 0 is x.
                if c == 0 {
                    return Some(if div { Scalar::exact_in(0, w) } else { a });
                }
                let sc = w.signed_of(c);
                match (div, signed) {
                    // Dividing by a positive number keeps the order of
                    // the ends.
                    (true, false) => (r.umin, r.umax) = (a.umin / c, a.umax / c),
                    // BPF's least value / -1 is itself; with any other
                    // value beside it the quotients wrap round.
                    (true, true) if a.smin == smin_w && sc == -1 => {
                        if a.smax == smin_w {
                            (r.smin, r.smax) = (smin_w, smin_w);
                        }
                    }
                    (true, true) => {
                        let (x, y) = (a.smin / sc, a.smax / sc);
                        (r.smin, r.smax) = (x.min(y), x.max(y));
                    }
                    // A remainder is below the divisor, and an interval
                    // already below it is left as it was.
                    (false, false) => {
                        if a.umax < c {
                            return Some(a);
                        }
                        (r.umin, r.umax) = (0, c - 1);
                    }
                    // A signed remainder takes the dividend's sign, and
                    // is smaller in size than the divisor.
                    (false, true) => {
                        let most = (sc.unsigned_abs() - 1) as i64;
                        if -most <= a.smin && a.smax <= most {
                            return Some(a);
                        }
                        (r.smin, r.smax) = if a.smin >= 0 {
                            (0, a.smax.min(most))
                        } else if a.smax <= 0 {
                            (a.smin.max(-most), 0)
                        } else {
                            (-most, most)
                        };
                    }
                }
            }
        }
        Some(r.tidy(w))
    }

    /// How a comparison `a op b` in `w` goes, from the intervals; and for
    /// `BPF_JSET` of a known `b`, from the bits.
    pub(super) fn compare(cond: Cond, w: Width, a: Scalar, b: Scalar) -> Outcome {
        let (a, b) = match w {
            Width::W64 => (a, b),
            Width::W32 => (a.low(), b.low()),
        };
        let decide = |always: bool, never: bool| {
            if always {
                Outcome::Always
            } else if never {
                Outcome::Never
            } else {
                Outcome::Either
            }
        };
        let apart = a.umin > b.umax || a.umax < b.umin || a.smin > b.smax || a.smax < b.smin;
        let same = a.known().is_some() && a.known() == b.known();
        match cond {
            Cond::Eq => decide(same, apart),
            Cond::Ne => decide(apart, same),
            Cond::Set => match b.known() {
                Some(m) => decide(a.bits.known & m != 0, a.bits.umax() & m == 0),
                None => Outcome::Either,
            },
            Cond::Clear => match Scalar::compare(Cond::Set, Width::W64, a, b) {
                Outcome::Always => Outcome::Never,
                Outcome::Never => Outcome::Always,
                Outcome::Either => Outcome::Either,
            },
            Cond::Gt => decide(a.umin > b.umax, a.umax <= b.umin),
            Cond::Ge => decide(a.umin >= b.umax, a.umax < b.umin),
            Cond::Lt => decide(a.umax < b.umin, a.umin >= b.umax),
            Cond::Le => decide(a.umax <= b.umin, a.umin > b.umax),
            Cond::Sgt => decide(a.smin > b.smax, a.smax <= b.smin),
            Cond::Sge => decide(a.smin >= b.smax, a.smax < b.smin),
            Cond::Slt => decide(a.smax < b.smin, a.smin >= b.smax),
            Cond::Sle => decide(a.smax <= b.smin, a.smin > b.smax),
        }
    }

    /// What a comparison `a op b` in `w` that holds tells of the 64-bit
    /// registers `a` and `b`. A 32-bit one narrows their low halves
    /// ([`Scalar::narrowed`]), and a low half that changed then narrows
    /// its register ([`Scalar::with_low`]); a register whose bits a 32-bit
    /// `BPF_JSET`'s negation clears loses all its intervals first, as
    /// Linux forgets them before it clears the bits.
    pub(super) fn holds(cond: Cond, w: Width, a: Scalar, b: Scalar) -> (Scalar, Scalar) {
        if w == Width::W64 {
            return Scalar::narrowed(cond, w, a, b);
        }
        let (la, lb) = (a.low(), b.low());
        let (na, nb) = Scalar::narrowed(cond, w, la, lb);
        let clears = cond == Cond::Clear;
        let a_cleared = clears && lb.known().is_some();
        let b_cleared = clears && !a_cleared && la.known().is_some();
        // The register keeps what the jump told of its low half, unless
        // the facts cannot all hold, which leave any value.
        let lift = |r: Scalar, old: Scalar, new: Scalar, cleared: bool| {
            let r = if new == old && !cleared {
                Some(r)
            } else {
                r.with_low(new, cleared)
            };
            r.map_or(Scalar::ANY, |r| Scalar {
                half: Half::of(new),
                ..r
            })
        };
        (lift(a, la, na, a_cleared), lift(b, lb, nb, b_cleared))
    }

    /// The register whose low half is narrowed to `low`, as Linux carries
    /// a subregister's facts into the register (`__reg_deduce_mixed_bounds`
    /// of 7.0): the low bits are `low`'s; each end of the intervals, with
    /// its low half moved to `low`'s unsigned end, where that is nearer;
    /// and a register that is a sign-extended 32-bit value (between
    /// `i32::MIN` and `i32::MAX`) whose low half is not negative is that
    /// half's signed interval. Master's circular intervals keep all of
    /// this. With `forget`, the intervals are forgotten first. `None` is
    /// facts that cannot all hold.
    fn with_low(self, low: Scalar, forget: bool) -> Option<Scalar> {
        const LOW: u64 = 0xffff_ffff;
        let mut r = if forget {
            Scalar {
                bits: self.bits,
                ..Scalar::ANY
            }
        } else {
            self
        };
        r.bits = Bits::new(
            (r.bits.known & !LOW) | low.bits.known,
            (r.bits.unknown & !LOW) | low.bits.unknown,
        );
        let (lo, hi) = (low.umin, low.umax);
        r.umin = r.umin.max((r.umin & !LOW) | lo);
        r.umax = r.umax.min((r.umax & !LOW) | hi);
        r.smin = r.smin.max(((r.smin as u64 & !LOW) | lo) as i64);
        r.smax = r.smax.min(((r.smax as u64 & !LOW) | hi) as i64);
        if low.smin >= 0 && r.smin >= i64::from(i32::MIN) && r.smax <= i64::from(i32::MAX) {
            (r.smin, r.smax) = (low.smin, low.smax);
            (r.umin, r.umax) = (low.smin as u64, low.smax as u64);
        }
        r.tidied(Width::W64)
    }

    /// What a comparison `a op b` of scalars of `w` that holds tells of
    /// `a` and `b`: an order narrows both intervals, an equality makes
    /// both the facts of both. A comparison that does not hold is passed
    /// as its negation. `!=`, `BPF_JSET` and its negation tell something
    /// only of a register compared with a known value (`b`, or else `a`):
    /// `!=` moves a bound that is that value off it, a set bit of one bit
    /// alone is known set, and bits that are not set are known clear, the
    /// intervals forgotten first and made again from the bits.
    fn narrowed(cond: Cond, w: Width, a: Scalar, b: Scalar) -> (Scalar, Scalar) {
        if matches!(cond, Cond::Ne | Cond::Set | Cond::Clear) {
            return match (b.known(), a.known()) {
                (Some(v), _) => (a.knowing(cond, w, v), b),
                (None, Some(v)) => (a, b.knowing(cond, w, v)),
                (None, None) => (a, b),
            };
        }
        let (mut a, mut b) = (a, b);
        match cond {
            // Each keeps what it knew of its low half: Linux does not
            // join the two registers' 32-bit bounds in a 64-bit equality.
            Cond::Eq => {
                let both = Scalar {
                    bits: a.bits.both(b.bits),
                    umin: a.umin.max(b.umin),
                    umax: a.umax.min(b.umax),
                    smin: a.smin.max(b.smin),
                    smax: a.smax.min(b.smax),
                    half: Half::ANY,
                };
                (a, b) = (
                    Scalar {
                        half: a.half,
                        ..both
                    },
                    Scalar {
                        half: b.half,
                        ..both
                    },
                );
            }
            Cond::Ne | Cond::Set | Cond::Clear => {}
            // a > b: a is above b's least, b below a's greatest.
            Cond::Gt => {
                a.umin = a.umin.max(b.umin.saturating_add(1));
                b.umax = b.umax.min(a.umax.saturating_sub(1));
            }
            Cond::Ge => {
                a.umin = a.umin.max(b.umin);
                b.umax = b.umax.min(a.umax);
            }
            Cond::Lt => return swap(Scalar::narrowed(Cond::Gt, w, b, a)),
            Cond::Le => return swap(Scalar::narrowed(Cond::Ge, w, b, a)),
            Cond::Sgt => {
                a.smin = a.smin.max(b.smin.saturating_add(1));
                b.smax = b.smax.min(a.smax.saturating_sub(1));
            }
            Cond::Sge => {
                a.smin = a.smin.max(b.smin);
                b.smax = b.smax.min(a.smax);
            }
            Cond::Slt => return swap(Scalar::narrowed(Cond::Sgt, w, b, a)),
            Cond::Sle => return swap(Scalar::narrowed(Cond::Sge, w, b, a)),
        }
        (a.tidy(w), b.tidy(w))
    }
}

impl Scalar {
    /// What `self cond v` tells of `self`, for `!=`, `BPF_JSET` and its
    /// negation with the known value `v`.
    fn knowing(mut self, cond: Cond, w: Width, v: u64) -> Scalar {
        match cond {
            Cond::Ne => {
                if self.umin == v {
                    self.umin = self.umin.wrapping_add(1);
                }
                if self.umax == v {
                    self.umax = self.umax.wrapping_sub(1);
                }
                if self.smin == w.signed_of(v) {
                    self.smin = self.smin.wrapping_add(1);
                }
                if self.smax == w.signed_of(v) {
                    self.smax = self.smax.wrapping_sub(1);
                }
            }
            // One bit alone: that bit is set.
            Cond::Set if v.is_power_of_two() => self.bits = self.bits.or(Bits::exact(v)),
            Cond::Set => return self,
            Cond::Clear => {
                self = Scalar {
                    bits: self.bits.and(Bits::exact(!v)).cut(w),
                    ..Scalar::any(w)
                };
            }
            _ => return self,
        }
        self.tidy(w)
    }
}

fn swap((a, b): (Scalar, Scalar)) -> (Scalar, Scalar) {
    (b, a)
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
        fn holds_value(self, v: u64, w: Width) -> bool {
            let v = v & w.max();
            let half = self.half;
            v & !self.bits.unknown == self.bits.known
                && (self.umin..=self.umax).contains(&v)
                && (self.smin..=self.smax).contains(&w.signed_of(v))
                && (half.umin..=half.umax).contains(&(v as u32))
                && (half.smin..=half.smax).contains(&(v as u32 as i32))
        }
    }

    /// Facts of a random set of values that holds `v`.
    fn around(rng: &mut Rng, v: u64) -> Scalar {
        let other = rng.edgy();
        let (lo, hi) = (v.min(other), v.max(other));
        let mut s = Scalar::ANY;
        match rng.next() % 4 {
            0 => s = Scalar::exact(v),
            1 => (s.umin, s.umax) = (lo, hi),
            2 => {
                let (lo, hi) = ((v as i64).min(other as i64), (v as i64).max(other as i64));
                (s.smin, s.smax) = (lo, hi);
            }
            _ => s.bits = Bits::new(v, rng.next() & rng.next()),
        }
        let s = s.tidy(Width::W64);
        assert!(s.holds_value(v, Width::W64), "{s:?} {v:#x}");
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

    const OPS: [Op; 13] = [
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
    const CONDS: [Cond; 12] = [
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
            a.half = Half::of(around(&mut rng, x & u64::from(u32::MAX)).low());
            for k in 0..64 {
                let r = Scalar::binary(Op::Lsh, Width::W64, a, Scalar::exact(k)).unwrap();
                assert!(r.holds_value(x << k, Width::W64), "{a:?} << {k} -> {r:?}");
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
            a.half = Half::of(around(&mut rng, x & u64::from(u32::MAX)).low());
            for bytes in [1, 2, 4] {
                let shift = 64 - 8 * bytes;
                let v = ((x << shift) as i64 >> shift) as u64;
                let r = a.sign_extended(bytes, Width::W64);
                assert!(
                    r.holds_value(v, Width::W64),
                    "{bytes} {a:?} {x:#x} -> {r:?}"
                );
            }
            let neg = Scalar::binary(Op::Sub, Width::W64, Scalar::exact(0), a).unwrap();
            assert!(
                neg.holds_value(x.wrapping_neg(), Width::W64),
                "{a:?} {x:#x} -> {neg:?}"
            );
            for size in [16, 32, 64] {
                let v = match size {
                    16 => x & 0xffff,
                    32 => x & 0xffff_ffff,
                    _ => x,
                };
                let r = a.byte_swapped(size, false);
                assert!(r.holds_value(v, Width::W64), "{size} {a:?} {x:#x} -> {r:?}");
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
                            r.holds_value(v, Width::W64),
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
                    let (ra, rb) = Scalar::holds(c, w, a, b);
                    assert!(
                        ra.holds_value(x, Width::W64) && rb.holds_value(y, Width::W64),
                        "{c:?} {w:?} {a:?} {b:?} {x:#x} {y:#x} -> {ra:?} {rb:?}"
                    );
                }
            }
            let low = a.low();
            assert!(low.holds_value(x, Width::W32));
            assert!(Scalar::zero_extended(low).holds_value(x & 0xffff_ffff, Width::W64));
            for bytes in [1, 2, 4] {
                let mask = (1u64 << (bytes * 8)) - 1;
                assert!(a.truncated(bytes).holds_value(x & mask, Width::W64));
            }
            let sext = |bytes: u32| {
                let shift = 64 - 8 * bytes;
                ((x << shift) as i64 >> shift) as u64
            };
            for bytes in [1, 2, 4] {
                let r = a.sign_extended(bytes, Width::W64);
                assert!(
                    r.holds_value(sext(bytes), Width::W64),
                    "{bytes} {a:?} {x:#x} -> {r:?}"
                );
            }
            for bytes in [1, 2] {
                let r = a.low().sign_extended(bytes, Width::W32);
                let v = sext(bytes) & 0xffff_ffff;
                assert!(
                    r.holds_value(v, Width::W32),
                    "32 {bytes} {a:?} {x:#x} -> {r:?}"
                );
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
                    assert!(
                        r.holds_value(v, Width::W64),
                        "{size} {swap} {a:?} {x:#x} -> {r:?}"
                    );
                }
            }
        }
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
        assert_eq!(
            (byte.umin, byte.umax, byte.smin, byte.smax),
            (0, 255, 0, 255)
        );
        let masked = Scalar::binary(Op::And, Width::W64, Scalar::ANY, Scalar::exact(7)).unwrap();
        assert_eq!((masked.umin, masked.umax), (0, 7));
        assert_eq!(
            Scalar::compare(Cond::Gt, Width::W64, masked, Scalar::exact(7)),
            Outcome::Never
        );
        assert_eq!(
            Scalar::compare(Cond::Le, Width::W64, masked, Scalar::exact(7)),
            Outcome::Always
        );
        let shifted = Scalar::binary(Op::Rsh, Width::W64, Scalar::ANY, Scalar::exact(60)).unwrap();
        assert_eq!(shifted.umax, 15);
        // A 32-bit result is below 2^32.
        let low = Scalar::binary(Op::Xor, Width::W32, Scalar::ANY, Scalar::ANY).unwrap();
        assert_eq!(low.umax, u64::from(u32::MAX));
        // After `a <= 10`, `a > 20` never holds.
        let word = Scalar::ANY.truncated(4);
        let (le, _) = Scalar::holds(Cond::Le, Width::W64, word, Scalar::exact(10));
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
