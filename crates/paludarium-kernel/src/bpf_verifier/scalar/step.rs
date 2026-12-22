//! The step a scalar's values are apart: each of them, read as signed,
//! leaves `base` when divided by `step`, as Linux master knows of a
//! register (its `base` and `step`), and 7.0 does not.

use super::arc::{Arc, WHOLE};

/// Values `base + step * k` for any `k`, `base` below `step`. A step of 1
/// is any value.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub(super) struct Step {
    base: u16,
    step: u16,
}

impl Step {
    pub(super) const ANY: Step = Step { base: 0, step: 1 };

    /// The rest each value leaves and what it is divided by, but where that
    /// is any value.
    pub(super) fn known(self) -> Option<(u16, u16)> {
        (self.step > 1).then_some((self.base, self.step))
    }

    /// What `v` leaves when divided by `step`, from 0 up.
    fn rest(v: i64, step: u16) -> u16 {
        v.rem_euclid(i64::from(step)) as u16
    }

    /// The step `step` of `v`.
    #[cfg(test)]
    pub(super) fn of(v: u64, step: u16) -> Step {
        Step {
            base: Step::rest(v as i64, step),
            step,
        }
    }

    #[cfg(test)]
    pub(super) fn holds(self, v: u64) -> bool {
        Step::rest(v as i64, self.step) == self.base
    }

    /// The values of `self`, whose signed ends are `ends`, with `by` added:
    /// the step stays where no sum can pass the least or the greatest
    /// value, as one that does is moved by 2^64, which a step need not
    /// divide.
    pub(super) fn plus(self, (least, greatest): (i64, i64), by: u64) -> Step {
        let by = by as i64;
        if least.checked_add(by).is_none() || greatest.checked_add(by).is_none() {
            return Step::ANY;
        }
        Step {
            base: ((u32::from(self.base) + u32::from(Step::rest(by, self.step)))
                % u32::from(self.step)) as u16,
            step: self.step,
        }
    }

    /// The same of the values times `by`, the step `by` times as long
    /// while it is below 2^16; nothing of a product by 0.
    pub(super) fn times(self, (least, greatest): (i64, i64), by: u64) -> Step {
        let step = u64::from(self.step).checked_mul(by);
        match step.and_then(|step| u16::try_from(step).ok()) {
            Some(step)
                if by != 0
                    && least.checked_mul(by as i64).is_some()
                    && greatest.checked_mul(by as i64).is_some() =>
            {
                Step {
                    base: self.base * by as u16,
                    step,
                }
            }
            _ => Step::ANY,
        }
    }

    /// How many of the lowest bits every value has 0.
    pub(super) fn low_zeros(self) -> u32 {
        if self.base == 0 {
            self.step.trailing_zeros()
        } else {
            self.base.trailing_zeros().min(self.step.trailing_zeros())
        }
    }

    /// The values of `arc` that are of the step: from the least one up to
    /// the greatest, read as signed, where the arc does not pass from the
    /// greatest signed value to the least. `None` is that none is.
    pub(super) fn cut(self, arc: Arc<WHOLE>) -> Option<Arc<WHOLE>> {
        let (least, greatest) = arc.signed();
        let (bottom, top) = Arc::<WHOLE>::ALL.signed();
        if self.step <= 1 || (least, greatest) == (bottom, top) {
            return Some(arc);
        }
        let up = Step::rest(
            i64::from(self.base) - i64::from(Step::rest(least, self.step)),
            self.step,
        );
        if greatest.abs_diff(least) < u64::from(up) {
            return None;
        }
        let down = Step::rest(
            i64::from(Step::rest(greatest, self.step)) - i64::from(self.base),
            self.step,
        );
        Some(Arc::signed_new(
            least + i64::from(up),
            greatest - i64::from(down),
        ))
    }
}
