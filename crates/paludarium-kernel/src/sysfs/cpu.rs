//! `/sys/devices/system/cpu`: which CPUs the machine has, and a directory
//! for each one present.
use crate::cpus::Set;

/// The directory's path, from sysfs's root.
pub(super) const PATH: &[u8] = b"/devices/system/cpu";

/// A file of the directory itself, of mode 0444.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum File {
    Enabled,
    Housekeeping,
    Isolated,
    KernelMax,
    NohzFull,
    Offline,
    Online,
    Possible,
    Preferred,
    Present,
}

/// The files, by name.
pub(super) const FILES: [(&[u8], File); 10] = [
    (b"enabled", File::Enabled),
    (b"housekeeping", File::Housekeeping),
    (b"isolated", File::Isolated),
    (b"kernel_max", File::KernelMax),
    (b"nohz_full", File::NohzFull),
    (b"offline", File::Offline),
    (b"online", File::Online),
    (b"possible", File::Possible),
    (b"preferred", File::Preferred),
    (b"present", File::Present),
];

impl File {
    pub(super) fn named(name: &[u8]) -> Option<Self> {
        FILES
            .iter()
            .find(|(own, _)| *own == name)
            .map(|&(_, file)| file)
    }
    /// What it reads on a machine of `count` CPUs, all of them online: a
    /// list and a newline, or the greatest number a CPU can have. No CPU
    /// is isolated, without a tick or kept for housekeeping, as when the
    /// kernel's command line asks for none.
    pub(super) fn content(self, count: usize) -> Vec<u8> {
        let text = match self {
            Self::Enabled | Self::Online | Self::Possible | Self::Preferred | Self::Present => {
                Set::first(count).list()
            }
            Self::Housekeeping | Self::Isolated | Self::NohzFull | Self::Offline => String::new(),
            Self::KernelMax => (crate::cpus::NR_CPUS - 1).to_string(),
        };
        format!("{text}\n").into_bytes()
    }
}

/// The CPU whose directory is named `name`, of `count`.
pub(super) fn numbered(name: &[u8], count: usize) -> Option<usize> {
    let digits = name.strip_prefix(b"cpu")?;
    let cpu = std::str::from_utf8(digits).ok()?.parse::<usize>().ok()?;
    // Its number as written, with no sign or zero before it.
    (cpu < count && cpu.to_string().as_bytes() == digits).then_some(cpu)
}
