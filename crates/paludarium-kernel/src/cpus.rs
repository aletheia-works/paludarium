//! The machine's CPUs: those that may be brought up (Linux's
//! `cpu_possible_mask`) and those that run threads (`cpu_online_mask`).
//! They are the host's, all online. Every reader asks for the one Linux
//! asks for at that place.
use paludarium_host::Host;

/// Ubuntu's x86-64 `NR_CPUS`, the most CPUs a machine has.
const NR_CPUS: usize = 8192;

/// A set of CPUs, as the 64-bit words of the mask a program reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Set(Vec<u64>);

impl Set {
    /// The CPUs below `count`.
    pub(crate) fn first(count: usize) -> Self {
        let mut words = vec![u64::MAX; count.div_ceil(64)];
        if !count.is_multiple_of(64)
            && let Some(last) = words.last_mut()
        {
            *last = (1 << (count % 64)) - 1;
        }
        Self(words)
    }
    /// The CPUs whose bits are set in `mask`.
    pub(crate) fn of(mask: Vec<u64>) -> Self {
        Self(mask)
    }
    pub(crate) fn contains(&self, cpu: usize) -> bool {
        self.0
            .get(cpu / 64)
            .is_some_and(|word| word >> (cpu % 64) & 1 != 0)
    }
    /// Its CPUs, from the lowest.
    pub(crate) fn iter(&self) -> impl Iterator<Item = usize> {
        (0..self.0.len() * 64).filter(|&cpu| self.contains(cpu))
    }
    /// Leaves only the CPUs `other` has too.
    pub(crate) fn keep(&mut self, other: &Self) {
        for (index, word) in self.0.iter_mut().enumerate() {
            *word &= other.0.get(index).copied().unwrap_or(0);
        }
    }
    /// Whether every CPU in it is in `mask`.
    pub(crate) fn within(&self, mask: &Self) -> bool {
        self.iter().all(|cpu| mask.contains(cpu))
    }
    /// The mask's words, 64 CPUs in each.
    pub(crate) fn words(&self) -> &[u64] {
        &self.0
    }
    pub(crate) fn into_words(self) -> Vec<u64> {
        self.0
    }
}

/// How many CPUs may be brought up; their numbers are those below it
/// (`nr_cpu_ids`, `num_possible_cpus`).
pub(crate) fn possible(host: &dyn Host) -> usize {
    host.cpu_count().clamp(1, NR_CPUS)
}

/// The size in bytes of a mask of every CPU that may be brought up
/// (`cpumask_size`): whole 64-bit words.
pub(crate) fn mask_size(host: &dyn Host) -> usize {
    possible(host).div_ceil(64) * 8
}

/// The CPUs that are online.
pub(crate) fn online(host: &dyn Host) -> Set {
    Set::first(possible(host))
}

/// How many CPUs are online (`num_online_cpus`).
pub(crate) fn online_count(host: &dyn Host) -> usize {
    possible(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_set_holds_the_cpus_of_its_words() {
        assert_eq!(Set::first(3).words(), [0b111]);
        assert_eq!(Set::first(64).words(), [u64::MAX]);
        assert_eq!(Set::first(65).words(), [u64::MAX, 1]);
        assert_eq!(Set::first(130).iter().count(), 130);
        let set = Set::of(vec![0b1010, 1]);
        assert_eq!(set.iter().collect::<Vec<_>>(), [1, 3, 64]);
        assert!(set.contains(64) && !set.contains(0) && !set.contains(1000));
    }

    #[test]
    fn a_set_keeps_only_what_the_other_has() {
        let mut set = Set::of(vec![0b1110, 1]);
        assert!(!set.within(&Set::first(3)));
        set.keep(&Set::first(3));
        assert_eq!(set.words(), [0b110, 0]);
        assert!(set.within(&Set::first(3)));
        assert!(!Set::first(3).within(&set));
    }
}
