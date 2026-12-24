//! The counts of `/proc/<pid>/io`, as Linux's `task_io_accounting` keeps
//! them: the bytes the read and write system calls moved (`rchar`,
//! `wchar`) and how many of them ran (`syscr`, `syscw`). The storage counts
//! (`read_bytes`, `write_bytes`, `cancelled_write_bytes`) stay 0, as on a
//! Linux whose files are all in memory: there is no block device.

use crate::syscalls::Context;
use paludarium_host::FileHandle;
use paludarium_types::Errno;
use std::sync::Arc;

/// The counts of a thread, or of a process's threads together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Io {
    pub rchar: u64,
    pub wchar: u64,
    pub syscr: u64,
    pub syscw: u64,
}
impl Io {
    /// `other` added, as `task_io_accounting_add`.
    pub(crate) fn add(&mut self, other: Io) {
        self.rchar = self.rchar.wrapping_add(other.rchar);
        self.wchar = self.wchar.wrapping_add(other.wchar);
        self.syscr = self.syscr.wrapping_add(other.syscr);
        self.syscw = self.syscw.wrapping_add(other.syscw);
    }
}

thread_local! {
    /// The read or write running on this thread looked its descriptor up to
    /// an eventfd ([`looked_up`]).
    static EVENTFD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Notes the file the running read or write looked its descriptor up to,
/// so that [`account`] takes its kind from that lookup rather than from a
/// second one, which another thread's `close` or `dup2` could change.
pub(crate) fn looked_up(file: &Arc<dyn FileHandle>) {
    EVENTFD.set(
        file.as_any()
            .is_some_and(|any| any.is::<crate::events::EventCounter>()),
    );
}

/// Notes that the `EINVAL` of the call that runs comes from the file's own
/// read or write, as an eventfd's does ([`looked_up`]).
pub(crate) fn refused_by_the_file() {
    EVENTFD.set(true);
}

/// Forgets what an earlier call noted ([`looked_up`]), before the next one runs.
pub(crate) fn forget_lookup() {
    EVENTFD.set(false);
}

/// Counts system call `n` with `a`, which returned `ret`, for the calling
/// thread ([`counted`]).
pub(crate) fn account(c: &Context<'_>, n: u64, a: [u64; 6], ret: u64) {
    // An eventfd refuses too small a buffer or too large a value in its own
    // read and write, past every check `vfs_read` and `vfs_write` make.
    let eventfd = EVENTFD.replace(false);
    let in_file = n <= 1 && ret == Errno::EINVAL.to_syscall_return() && eventfd;
    if let Some(io) = counted(n, a, ret, in_file) {
        c.group.account_io(c.tid, io);
    }
}

/// What system call `n` with `a`, which returned `ret`, adds to the counts,
/// as Linux's `vfs_read`, `vfs_write`, `do_readv`, `do_preadv`,
/// `do_sendfile` and `vfs_copy_file_range` add them: the bytes it moved,
/// and the call itself once it reached the file's read or write, failing
/// there or not; `einval_in_file` says that an `EINVAL` came from the
/// file's operation. A call refused before that is not counted: in `read` and
/// `write`, a descriptor that is not open for it (`EBADF`), a file with no
/// such operation or a bad position (`EINVAL`, and `EOVERFLOW` for a count
/// past the last byte of a file of unsigned offsets), or a buffer outside user
/// memory (`EFAULT`, `access_ok`: any other is the copy's, in the file's
/// operation, so it counts); in `pread64` and `pwrite64` also a file with no
/// position (`ESPIPE`); `readv`, `writev`, `preadv` and `pwritev` (and
/// `preadv2` and `pwritev2`) always count, even a bad descriptor, and since
/// Linux's 697f252a941c a negative position too, which 7.0 does not count.
/// `splice`, `tee`, `vmsplice`, sockets' `recv` and `send` families and
/// `io_uring` count nothing, as on Linux.
pub(crate) fn counted(n: u64, a: [u64; 6], ret: u64, einval_in_file: bool) -> Option<Io> {
    let value = ret as i64;
    let error = (-4095..0).contains(&value).then(|| Errno(-value as i32));
    let moved = if value > 0 { value as u64 } else { 0 };
    let refused = |early: &[Errno]| {
        error.is_some_and(|e| early.contains(&e) && !(einval_in_file && e == Errno::EINVAL))
    };
    const EXDEV: Errno = Errno(18);
    const ETXTBSY: Errno = Errno(26);
    const EFBIG: Errno = Errno(27);
    // `vfs_read` and `vfs_write` give EFAULT first only for a buffer outside
    // user memory; a page the copy cannot reach faults in the file's
    // operation, which counts.
    let outside = crate::sockets::access_ok_u64(a[1], a[2]).is_err();
    let before_file = |early: &[Errno]| refused(early) || outside && error == Some(Errno::EFAULT);
    let plain = [Errno::EBADF, Errno::EINVAL, Errno::EOVERFLOW];
    let positioned = [Errno::EBADF, Errno::EINVAL, Errno::EOVERFLOW, Errno::ESPIPE];
    let read = |counts: bool| {
        counts.then_some(Io {
            rchar: moved,
            syscr: 1,
            ..Io::default()
        })
    };
    let write = |counts: bool| {
        counts.then_some(Io {
            wchar: moved,
            syscw: 1,
            ..Io::default()
        })
    };
    let both = |counts: bool| {
        counts.then_some(Io {
            rchar: moved,
            wchar: moved,
            syscr: 1,
            syscw: 1,
        })
    };
    match n {
        0 => read(!before_file(&plain)),
        1 => write(!before_file(&plain)),
        17 => read(!before_file(&positioned)),
        18 => write(!before_file(&positioned)),
        19 | 295 | 327 => read(true),
        20 | 296 | 328 => write(true),
        // `do_sendfile` counts once it has the files and their positions.
        40 => both(!refused(&[
            Errno::EBADF,
            Errno::EINVAL,
            Errno::EFAULT,
            Errno::ESPIPE,
            Errno::EOVERFLOW,
        ])),
        // `vfs_copy_file_range` returns before it counts for nothing to
        // copy and for what `generic_copy_file_checks` refuses.
        326 if value == 0 && a[4] == 0 => None,
        326 => both(!refused(&[
            Errno::EBADF,
            Errno::EINVAL,
            Errno::EFAULT,
            Errno::EISDIR,
            Errno::EOVERFLOW,
            Errno::EPERM,
            EXDEV,
            ETXTBSY,
            EFBIG,
        ])),
        _ => None,
    }
}

/// The text of `/proc/<pid>/io`, as Linux's `do_io_accounting` writes it.
pub(crate) fn render(io: Io) -> Vec<u8> {
    format!(
        "rchar: {}\nwchar: {}\nsyscr: {}\nsyscw: {}\nread_bytes: 0\nwrite_bytes: 0\n\
         cancelled_write_bytes: 0\n",
        io.rchar, io.wchar, io.syscr, io.syscw
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(e: Errno) -> u64 {
        e.to_syscall_return()
    }

    #[test]
    fn the_lookup_notes_an_eventfd_until_forgotten() {
        let eventfd: Arc<dyn FileHandle> =
            Arc::new(crate::events::EventCounter::new(0, 0, Arc::default()).unwrap());
        looked_up(&eventfd);
        assert!(EVENTFD.get());
        forget_lookup();
        assert!(!EVENTFD.get());
        looked_up(&eventfd);
        assert!(EVENTFD.replace(false));
    }

    #[test]
    fn reads_and_writes_count_their_bytes_and_themselves() {
        let read = counted(0, [0; 6], 10, false).unwrap();
        assert_eq!(
            (read.rchar, read.syscr, read.wchar, read.syscw),
            (10, 1, 0, 0)
        );
        let write = counted(20, [0; 6], 7, false).unwrap();
        assert_eq!((write.wchar, write.syscw, write.rchar), (7, 1, 0));
        let both = counted(40, [0; 6], 6, false).unwrap();
        assert_eq!(
            (both.rchar, both.wchar, both.syscr, both.syscw),
            (6, 6, 1, 1)
        );
        // An empty read, and one that failed in the file, still count.
        assert_eq!(counted(0, [0; 6], 0, false).unwrap().syscr, 1);
        assert_eq!(
            counted(0, [0; 6], failed(Errno::EAGAIN), false)
                .unwrap()
                .rchar,
            0
        );
        // A copy that faults in user memory fails in the file's operation.
        let user = [0, 0x60_0000, 8, 0, 0, 0];
        assert_eq!(
            counted(0, user, failed(Errno::EFAULT), false)
                .unwrap()
                .syscr,
            1
        );
        assert_eq!(
            counted(1, user, failed(Errno::EFAULT), false)
                .unwrap()
                .syscw,
            1
        );
        assert_eq!(
            counted(17, user, failed(Errno::EFAULT), false)
                .unwrap()
                .syscr,
            1
        );
        assert_eq!(
            counted(18, user, failed(Errno::EFAULT), false)
                .unwrap()
                .syscw,
            1
        );
        assert_eq!(counted(39, [0; 6], 0, false), None);
        // An eventfd's own EINVAL is the file's.
        let small = [0, 0x60_0000, 4, 0, 0, 0];
        assert_eq!(counted(0, small, failed(Errno::EINVAL), false), None);
        assert_eq!(
            counted(0, small, failed(Errno::EINVAL), true)
                .unwrap()
                .syscr,
            1
        );
        assert_eq!(
            counted(1, small, failed(Errno::EINVAL), true)
                .unwrap()
                .syscw,
            1
        );
    }

    #[test]
    fn calls_refused_before_the_file_do_not_count() {
        assert_eq!(counted(0, [0; 6], failed(Errno::EBADF), false), None);
        // EFAULT only for a buffer outside user memory, as `access_ok`.
        let kernel = [0, (-4096_i64) as u64, 8, 0, 0, 0];
        for n in [0, 1, 17, 18] {
            assert_eq!(counted(n, kernel, failed(Errno::EFAULT), false), None);
        }
        assert_eq!(counted(17, [0; 6], failed(Errno::ESPIPE), false), None);
        // readv counts a bad descriptor; preadv one without a position.
        assert!(counted(19, [0; 6], failed(Errno::EBADF), false).is_some());
        assert!(counted(295, [0; 6], failed(Errno::ESPIPE), false).is_some());
        // A negative position counts there, as since Linux's 697f252a941c, and
        // not in pread64, nor a count past the last byte.
        let negative = [0, 0, 0, (-2_i64) as u64, 0, 0];
        for n in [295, 296, 327, 328] {
            assert!(counted(n, negative, failed(Errno::EINVAL), false).is_some());
        }
        assert_eq!(counted(17, negative, failed(Errno::EINVAL), false), None);
        assert_eq!(counted(0, [0; 6], failed(Errno::EOVERFLOW), false), None);
        assert_eq!(counted(17, negative, failed(Errno::EOVERFLOW), false), None);
        let current = [0, 0, 0, u64::MAX, 0, 0];
        assert!(counted(327, current, 3, false).is_some());
        // copy_file_range of nothing returns before it counts.
        assert_eq!(counted(326, [0; 6], 0, false), None);
        assert!(counted(326, [0, 0, 0, 0, 5, 0], 0, false).is_some());
    }

    #[test]
    fn the_text_is_linuxs() {
        let io = Io {
            rchar: 1,
            wchar: 2,
            syscr: 3,
            syscw: 4,
        };
        assert_eq!(
            render(io),
            b"rchar: 1\nwchar: 2\nsyscr: 3\nsyscw: 4\nread_bytes: 0\nwrite_bytes: 0\n\
              cancelled_write_bytes: 0\n"
        );
    }
}
