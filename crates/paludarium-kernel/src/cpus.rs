//! The machine's CPUs: those that may be brought up (Linux's
//! `cpu_possible_mask`) and those that run threads (`cpu_online_mask`).
//! They are the host's, all online. Every reader asks for the one Linux
//! asks for at that place.
use paludarium_host::Host;

/// Ubuntu's x86-64 `NR_CPUS`, the most CPUs a machine has.
pub(crate) const NR_CPUS: usize = 8192;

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
    /// Its CPUs as a list of numbers and ranges (`0-3,6`), empty for none.
    pub(crate) fn list(&self) -> String {
        let mut runs: Vec<(usize, usize)> = Vec::new();
        for cpu in self.iter() {
            match runs.last_mut() {
                Some((_, last)) if *last + 1 == cpu => *last = cpu,
                _ => runs.push((cpu, cpu)),
            }
        }
        let runs = runs.into_iter().map(|(first, last)| {
            if first == last {
                first.to_string()
            } else {
                format!("{first}-{last}")
            }
        });
        runs.collect::<Vec<_>>().join(",")
    }
    /// Its mask as text, a hexadecimal digit for each four of `count` CPUs,
    /// in groups of eight digits from the lowest (`3,ffffffff` for 34).
    pub(crate) fn mask(&self, count: usize) -> String {
        let digits = count.div_ceil(4);
        let mut text = String::new();
        for digit in (0..digits).rev() {
            let word = self.0.get(digit / 16).copied().unwrap_or(0);
            let bits = (word >> (digit % 16 * 4)) as u32 & 0xf;
            text.extend(char::from_digit(bits, 16));
            if digit != 0 && digit.is_multiple_of(8) {
                text.push(',');
            }
        }
        text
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

    /// As Linux 7.4 shows the masks of machines of 1, 4, 6, 33 and 70 CPUs.
    #[test]
    fn a_mask_has_a_digit_for_each_four_cpus() {
        for (count, every, second) in [
            (1, "1", "0"),
            (4, "f", "2"),
            (6, "3f", "02"),
            (33, "1,ffffffff", "0,00000002"),
            (70, "3f,ffffffff,ffffffff", "00,00000000,00000002"),
        ] {
            assert_eq!(Set::first(count).mask(count), every);
            let one = if count == 1 { 0 } else { 0b10 };
            assert_eq!(Set::of(vec![one]).mask(count), second);
        }
    }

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
    fn a_set_lists_its_cpus_in_ranges() {
        let list = |words: &[u64]| Set::of(words.to_vec()).list();
        assert_eq!(list(&[]), "");
        assert_eq!(list(&[1]), "0");
        assert_eq!(list(&[0b100_1111]), "0-3,6");
        assert_eq!(list(&[1 << 63 | 0b10, 0b11]), "1,63-65");
        assert_eq!(Set::first(8192).list(), "0-8191");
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
