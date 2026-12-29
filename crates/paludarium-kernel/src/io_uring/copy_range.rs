//! `IORING_OP_COPY_FILE_RANGE`, which Linux has since 00ec376dcd65: a
//! `copy_file_range` whose offsets are always in the entry, so that no
//! file's position moves. The rules are those a run of Linux master of
//! 2026-12-25 (258de9dd01ca) showed.

use paludarium_types::Errno;

use super::{IOSQE_FIXED_FILE, Ring, Work, file_of, int_at, own_file, u16_at, u32_at, u64_at};
use crate::syscalls::Context;

pub(super) const OP_COPY_FILE_RANGE: u8 = 65;

/// The one flag it takes: `splice_fd_in` is a registered file's index.
const FD_IN_FIXED: u32 = 1 << 31;

/// A copy, each file with whether it is a registered one's index.
pub(super) struct Copy {
    input: (i32, bool),
    out: (i32, bool),
    from: u64,
    to: u64,
    len: u32,
}

/// Reads an entry laid out as `IORING_OP_SPLICE`'s, and refuses what it has
/// no use for, a negative offset as well (`EINVAL`), before any file is
/// looked for.
pub(super) fn prepare(sqe_flags: u8, sqe: &[u8]) -> Result<Work, Errno> {
    let (to, from) = (u64_at(sqe, 8), u64_at(sqe, 16));
    let flags = u32_at(sqe, 28);
    let unused =
        u16_at(sqe, 2) != 0 || u16_at(sqe, 40) != 0 || u64_at(sqe, 48) != 0 || u64_at(sqe, 56) != 0;
    if unused || flags & !FD_IN_FIXED != 0 || (from as i64) < 0 || (to as i64) < 0 {
        return Err(Errno::EINVAL);
    }
    Ok(Work::CopyRange(Box::new(Copy {
        input: (int_at(sqe, 44), flags & FD_IN_FIXED != 0),
        out: (int_at(sqe, 4), sqe_flags & IOSQE_FIXED_FILE != 0),
        from,
        to,
        len: u32_at(sqe, 24),
    })))
}

/// Runs one: its result, and whether it failed, which copying fewer bytes
/// than it asked for is.
pub(super) fn run(c: &mut Context<'_>, ring: &Ring, copy: &Copy) -> (i32, bool) {
    let result = own_file(c, ring, copy.out.0, copy.out.1).and_then(|out| {
        let input = file_of(c, ring, copy.input.0, copy.input.1)?;
        // Cut before its ranges are looked at, as the call's is not.
        let count = u64::from(copy.len).min(crate::files::MAX_RW_COUNT as u64);
        crate::io_accounting::not_reached();
        let copied =
            crate::files::copy_range(c, (&input, copy.from), (&out, copy.to), count, false);
        crate::io_accounting::account_request(c);
        let copied = copied?;
        if copied > 0 {
            // `fsnotify_access(in)`, then `fsnotify_modify(out)`.
            crate::files::notify_open(c, &input, crate::inotify::ACCESS);
            crate::files::notify_open(c, &out, crate::inotify::MODIFY);
        }
        Ok(copied)
    });
    match result {
        Ok(copied) => (copied as i32, copied != u64::from(copy.len)),
        Err(e) => (-e.0, true),
    }
}
