//! The values in a row a number may have, on the circle its width makes of
//! them: after the greatest comes 0 again. One [`Arc`] tells what an
//! unsigned and a signed interval would, and stays whole where either of
//! them would have to be given up, as -1..=1 does.
//!
//! Everything here is said of sets of values, and the tests try them all
//! on circles small enough: what an arc leaves out, no value is.

/// The circle of the 64-bit values, by the greatest of them.
pub(super) const WHOLE: u64 = u64::MAX;
/// The circle of the low halves.
pub(super) const HALF: u64 = u32::MAX as u64;

/// `first` and the `more` values after it, of those of 0 to `MAX`, which
/// is a power of 2 less 1. An arc has a value; that there is none is said
/// by having no arc.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub(super) struct Arc<const MAX: u64> {
    first: u64,
    more: u64,
}

impl<const MAX: u64> Arc<MAX> {
    pub(super) const ALL: Self = Arc {
        first: 0,
        more: MAX,
    };
    const SIGN: u64 = MAX / 2 + 1;

    pub(super) const fn one(v: u64) -> Self {
        Arc {
            first: v & MAX,
            more: 0,
        }
    }
    /// From `first` up to `last`, through 0 if it must be. All the values
    /// are one arc, wherever it starts.
    pub(super) fn new(first: u64, last: u64) -> Self {
        let more = last.wrapping_sub(first) & MAX;
        let first = if more == MAX { 0 } else { first & MAX };
        Arc { first, more }
    }
    /// [`Arc::new`] of signed ends.
    pub(super) fn signed_new(first: i64, last: i64) -> Self {
        Arc::new(first as u64, last as u64)
    }
    /// Every value but `v`.
    pub(super) fn without(v: u64) -> Self {
        Arc::new(v.wrapping_add(1), v.wrapping_sub(1))
    }
    fn last(self) -> u64 {
        self.first.wrapping_add(self.more) & MAX
    }
    /// How far above `first` the value `v` is.
    fn above(self, v: u64) -> u64 {
        v.wrapping_sub(self.first) & MAX
    }
    pub(super) fn holds(self, v: u64) -> bool {
        self.above(v) <= self.more
    }
    /// The least and the greatest value.
    pub(super) fn unsigned(self) -> (u64, u64) {
        if self.holds(MAX) && self.holds(0) {
            (0, MAX)
        } else {
            (self.first, self.last())
        }
    }
    /// The same of the values read as signed.
    pub(super) fn signed(self) -> (i64, i64) {
        if self.holds(Self::SIGN - 1) && self.holds(Self::SIGN) {
            (Self::read(Self::SIGN), Self::read(Self::SIGN - 1))
        } else {
            (Self::read(self.first), Self::read(self.last()))
        }
    }
    /// `v` read as signed.
    pub(super) fn read(v: u64) -> i64 {
        if v & Self::SIGN == 0 {
            v as i64
        } else {
            (v | !MAX) as i64
        }
    }
    /// The values in both. Where that is two arcs, as the ends of each lie
    /// in the other, the shorter of the two holds them, as in Linux: of
    /// two as long, the one that starts lower.
    pub(super) fn meet(self, other: Self) -> Option<Self> {
        let from = |arc: Self, other: Self| Arc {
            first: arc.first,
            more: arc.more.min(other.more - other.above(arc.first)),
        };
        match (other.holds(self.first), self.holds(other.first)) {
            (true, true) if self.first != other.first => {
                let order = |arc: &Self| (arc.more, arc.first);
                Some(std::cmp::min_by_key(self, other, order))
            }
            (true, _) => Some(from(self, other)),
            (_, true) => Some(from(other, self)),
            _ => None,
        }
    }
    /// The sums of a value of each.
    pub(super) fn plus(self, other: Self) -> Self {
        match self.more.checked_add(other.more) {
            Some(more) if more < MAX => Arc {
                first: self.first.wrapping_add(other.first) & MAX,
                more,
            },
            _ => Arc::ALL,
        }
    }
    /// The values less than 0 by those here.
    pub(super) fn negated(self) -> Self {
        Arc::new(self.last().wrapping_neg(), self.first.wrapping_neg())
    }
    /// What the low bits of the values here are.
    pub(super) fn low<const LOW: u64>(self) -> Arc<LOW> {
        if self.more >= LOW {
            Arc::ALL
        } else {
            Arc::new(self.first, self.last())
        }
    }
    /// The values here from the first to the last whose low bits are in
    /// `low`.
    pub(super) fn with_low<const LOW: u64>(self, low: Arc<LOW>) -> Option<Self> {
        let last = self.last();
        let skipped = if low.holds(self.first) {
            0
        } else {
            low.first.wrapping_sub(self.first) & LOW
        };
        if skipped > self.more {
            return None;
        }
        let dropped = if low.holds(last) {
            0
        } else {
            last.wrapping_sub(low.last()) & LOW
        };
        Some(Arc {
            first: self.first.wrapping_add(skipped) & MAX,
            more: self.more - skipped - dropped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Circles of 16 values, and of 64 over one of 8.
    const SMALL: u64 = 0xf;
    const OVER: u64 = 0x3f;
    const UNDER: u64 = 0x7;

    fn arcs<const MAX: u64>() -> impl Iterator<Item = Arc<MAX>> + Clone {
        let parts = (0..MAX).flat_map(|more| (0..=MAX).map(move |first| Arc { first, more }));
        parts.chain([Arc::ALL])
    }
    /// The values of an arc, a bit each.
    fn set<const MAX: u64>(arc: Arc<MAX>) -> u64 {
        (0..=arc.more).fold(0, |set, n| set | 1 << ((arc.first + n) & MAX))
    }
    fn values(set: u64) -> impl Iterator<Item = u64> + Clone {
        (0..64).filter(move |v| set >> v & 1 != 0)
    }
    /// How many arcs the values of `of` are, around the circle.
    fn pieces<const MAX: u64>(of: u64) -> usize {
        let starts = values(of).filter(|v| of >> (v.wrapping_sub(1) & MAX) & 1 == 0);
        starts.count()
    }

    #[test]
    fn an_arc_s_ends_are_those_of_its_values() {
        for arc in arcs::<SMALL>() {
            let of = set(arc);
            for v in 0..=SMALL {
                assert_eq!(arc.holds(v), of >> v & 1 != 0, "{arc:?} {v}");
            }
            let ends = (of.trailing_zeros().into(), of.ilog2().into());
            assert_eq!(arc.unsigned(), ends, "{arc:?}");
            let read = || values(of).map(Arc::<SMALL>::read);
            let ends = (read().min().unwrap(), read().max().unwrap());
            assert_eq!(arc.signed(), ends, "{arc:?}");
            assert_eq!(set(Arc::<SMALL>::new(arc.first, arc.last())), of, "{arc:?}");
            let negated = values(of).fold(0, |set, v| set | 1 << (v.wrapping_neg() & SMALL));
            assert_eq!(set(arc.negated()), negated, "{arc:?}");
        }
        for v in 0..=SMALL {
            assert_eq!(set(Arc::<SMALL>::one(v)), 1 << v);
            assert_eq!(set(Arc::<SMALL>::without(v)), 0xffff & !(1 << v));
        }
    }

    #[test]
    fn two_arcs_meet_where_their_values_do() {
        for (a, b) in arcs::<SMALL>().flat_map(|a| arcs::<SMALL>().map(move |b| (a, b))) {
            let shared = set(a) & set(b);
            let met = a.meet(b);
            assert_eq!(met, b.meet(a), "{a:?} {b:?}");
            let met = met.map_or(0, set);
            if pieces::<SMALL>(shared) < 2 {
                assert_eq!(met, shared, "{a:?} {b:?}");
            } else {
                let shorter = if a.more < b.more { a } else { b };
                assert_eq!(shared & !met, 0, "{a:?} {b:?}");
                assert_eq!(met.count_ones(), set(shorter).count_ones(), "{a:?} {b:?}");
            }
            let sums = values(set(a)).flat_map(|x| values(set(b)).map(move |y| (x + y) & SMALL));
            let sums = sums.fold(0, |set, v| set | 1 << v);
            assert_eq!(set(a.plus(b)), sums, "{a:?} {b:?}");
        }
    }

    /// The overlap of circles of two widths, every arc of one with every
    /// arc of the other: no value is left out, and both ends are values.
    #[test]
    fn an_arc_is_cut_to_the_values_its_low_bits_allow() {
        for arc in arcs::<OVER>() {
            let lows = values(set(arc)).fold(0, |set, v| set | 1 << (v & UNDER));
            assert_eq!(set(arc.low::<UNDER>()), lows, "{arc:?}");
            for low in arcs::<UNDER>() {
                let has = |v: u64| set(low) >> (v & UNDER) & 1 != 0;
                let kept = || (0..=arc.more).filter(|n| has(arc.first + n));
                let want = kept().next().map(|from| {
                    let to = kept().next_back().unwrap();
                    ((arc.first + from) & OVER, to - from)
                });
                let got = arc.with_low(low).map(|got| (got.first, got.more));
                assert_eq!(got, want, "{arc:?} {low:?}");
            }
        }
    }
}
