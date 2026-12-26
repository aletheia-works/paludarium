//! The inode numbers of `/proc`'s files, which `stat` gives as `st_ino` and
//! a listing as `d_ino`. As on Linux the root's is 1, no two files of one
//! proc file system share one, and a file keeps its own while it is open:
//! each process, and each thread, has files of its own, those in `net` are
//! their network namespace's, and the system-wide ones the same through
//! every proc file system. The numbers themselves are not Linux's, which
//! hands them out as it makes the files: here they are a hash of what the
//! file is, so that little has to be kept, and two files practically never
//! have the same. A name that went while its file was open and came back has
//! another ([`again`]). Linux gives a process's file and a sysctl another number
//! once nothing uses them and it needs their memory; here they keep it.
use crate::processes::TaskRef;
use std::hash::{Hash, Hasher};

/// The number of the root of every proc file system.
pub(crate) const ROOT: u64 = 1;

/// Mixes what it is given eight bytes at a time, the same on every run.
struct Mix(u64);
impl Mix {
    fn word(&mut self, word: u64) {
        let mixed = (self.0 ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        self.0 = mixed ^ (mixed >> 32);
    }
    /// What was mixed, as [`number`] gives it.
    fn number(&self) -> u64 {
        const TOP: u64 = 1 << 52;
        (self.0 ^ (self.0 >> 52)) & (TOP - 1) | TOP
    }
}
impl Hasher for Mix {
    fn write(&mut self, bytes: &[u8]) {
        let (words, rest) = bytes.as_chunks::<8>();
        for &word in words {
            self.word(u64::from_le_bytes(word));
        }
        if !rest.is_empty() {
            self.word(rest.iter().fold(0, |word, &b| word << 8 | u64::from(b)));
        }
    }
    fn write_u8(&mut self, n: u8) {
        self.word(n.into());
    }
    fn write_u32(&mut self, n: u32) {
        self.word(n.into());
    }
    fn write_u64(&mut self, n: u64) {
        self.word(n);
    }
    // An enum's variant, among others.
    fn write_usize(&mut self, n: usize) {
        self.word(n as u64);
    }
    fn finish(&self) -> u64 {
        self.0
    }
}
/// A number for what `file` is, of 53 bits, which a program that keeps it in
/// a double has whole, and above the 32 bits of a namespace's and a
/// [`sysctl`]'s.
fn number(file: impl Hash) -> u64 {
    let mut hash = Mix(0);
    file.hash(&mut hash);
    hash.number()
}
/// The proc file system the running call came through, by its device; 0 is
/// the kernel's own.
pub(crate) fn view() -> u64 {
    crate::proc_mounts::current().map_or(0, |view| view.device)
}
/// The system-wide file `entry`.
pub(crate) fn system(entry: crate::proc::SystemEntry) -> u64 {
    number((0u8, entry as u8))
}
/// The link or directory `name` at the top of `/proc` that is no process's.
pub(crate) fn top(name: &[u8]) -> u64 {
    number((1u8, name))
}
/// The sysctl or directory `entry`, in the running call's proc file system:
/// of 32 bits, as Linux's, and above the small numbers, one of its own for
/// each `namespace` it is of. A namespace's file may have the same, but is on
/// another device (nsfs).
pub(crate) fn sysctl(entry: crate::sysctl::Entry, namespace: u32) -> u64 {
    const SMALL: u64 = 0x1_0000;
    SMALL + number((2u8, view(), entry, namespace)) % ((1 << 32) - SMALL)
}
/// The directory of process `pid`, or of its thread `tid`, in the running
/// call's proc file system.
pub(crate) fn task(pid: TaskRef, tid: Option<TaskRef>) -> u64 {
    number((3u8, view(), pid, tid))
}
/// The file `name` in the directory numbered `directory`, both a process's:
/// a listing asks it for each of its names.
pub(crate) fn child(directory: u64, name: &[u8]) -> u64 {
    let mut hash = Mix(directory);
    hash.write(name);
    hash.number()
}
/// The file at `path` below the directory [`task`] numbers.
pub(crate) fn of_task((pid, tid, path): (TaskRef, Option<TaskRef>, &[u8])) -> u64 {
    path.split(|&b| b == b'/')
        .filter(|name| !name.is_empty())
        .fold(task(pid, tid), child)
}
/// The directory that holds the file of a process that `dentry` names.
pub(crate) fn above((pid, tid, path): &crate::proc::TaskDentry) -> u64 {
    match path.iter().rposition(|&b| b == b'/') {
        Some(at) => of_task((*pid, *tid, &path[..at])),
        None if !path.is_empty() => task(*pid, *tid),
        None if tid.is_some() => of_task((*pid, None, b"task")),
        None => ROOT,
    }
}
/// The inode a name [`of_task`] gives `number` has once it came back for the
/// `times`th time while its old one was open.
pub(crate) fn again(number: u64, times: u32) -> u64 {
    child(number, &times.to_le_bytes())
}
/// The file `name` in `net`, of the network namespace whose own number is
/// `namespace`.
pub(crate) fn of_net(namespace: u64, name: &[u8]) -> u64 {
    number((4u8, namespace, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc::SystemEntry;

    #[test]
    fn each_file_has_a_number_of_its_own() {
        let task = |id, serial| TaskRef::test(id, serial);
        let numbers = [
            ROOT,
            system(SystemEntry::Loadavg),
            system(SystemEntry::Version),
            top(b"self"),
            top(b"net"),
            of_net(5, b"dev"),
            of_net(6, b"dev"),
            of_net(5, b"tcp"),
            of_task((task(7, 1), None, b"")),
            of_task((task(7, 1), None, b"stat")),
            of_task((task(7, 1), None, b"status")),
            of_task((task(7, 1), None, b"fd/1")),
            of_task((task(7, 1), None, b"fdinfo/1")),
            of_task((task(7, 1), Some(task(7, 1)), b"stat")),
            // Another process, given the same ID.
            of_task((task(7, 2), None, b"stat")),
            of_task((task(8, 1), None, b"stat")),
        ];
        for (i, a) in numbers.iter().enumerate() {
            assert!(!numbers[..i].contains(a), "{i}");
            assert!(*a == ROOT || (1 << 52..1 << 53).contains(a), "{i}");
        }
        assert_eq!(system(SystemEntry::Loadavg), numbers[1]);
        let fds = of_task((task(7, 1), None, b"fd"));
        assert_eq!(child(fds, b"1"), of_task((task(7, 1), None, b"fd/1")));
    }
}
