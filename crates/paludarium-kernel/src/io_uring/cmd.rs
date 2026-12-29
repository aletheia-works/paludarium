//! `IORING_OP_URING_CMD` and `_URING_CMD128`, as Linux 7.0 runs them: a
//! command to the request's file, which only a socket takes here
//! (`io_uring_cmd_sock`).
//!
//! A socket's `SOCKET_URING_OP_TX_TIMESTAMP` that cannot post a stamp for
//! a full completion queue ends with `ENOBUFS`, as Linux master does since
//! 3a3d93070c5e, a fix for 7.0, where it waits on and the stamps it put
//! back wait for another.

use std::sync::Arc;

use paludarium_host::FileHandle;
use paludarium_types::Errno;

use super::{
    CQE_F_32, CQE_F_MORE, ENOBUFS, EOPNOTSUPP, IOSQE_BUFFER_SELECT, IOSQE_FIXED_FILE, Ring,
    SETUP_CQE_MIXED, SETUP_CQE32, Waits, Work, int_at, own_file, poll_for, u32_at, u64_at,
};
use crate::inet::TakenStamp;
use crate::syscalls::Context;

pub(super) const OP_URING_CMD: u8 = 46;
const POLLERR: u32 = 0x8;

/// `IORING_URING_CMD_FIXED` and `_MULTISHOT`, the flags a command takes.
const CMD_FIXED: u32 = 1 << 0;
const CMD_MULTISHOT: u32 = 1 << 1;

/// `SOCKET_URING_OP_*`.
const SIOCINQ: u32 = 0;
const SIOCOUTQ: u32 = 1;
const GETSOCKOPT: u32 = 2;
const SETSOCKOPT: u32 = 3;
const TX_TIMESTAMP: u32 = 4;
const GETSOCKNAME: u32 = 5;

const SOL_SOCKET: u32 = 1;

/// `IORING_TIMESTAMP_TYPE_SHIFT`: where a stamp's kind goes in its
/// completion's flags.
const TIMESTAMP_TYPE_SHIFT: u32 = 17;

/// A command, with the entry's fields it reads as it runs.
pub(super) struct Cmd {
    fd: i32,
    fixed: bool,
    op: u32,
    /// `addr`, whose halves are also `level` and `optname`.
    addr: u64,
    len: u32,
    /// `uring_cmd_flags`, which is also `rw_flags`.
    flags: u32,
    /// `optlen`, also `splice_fd_in`.
    optlen: u32,
    /// `optval`, also `addr3`.
    optval: u64,
    /// A `_TX_TIMESTAMP` that waits for its socket's errors, which runs as
    /// they come (`REQ_F_APOLL_MULTISHOT`).
    armed: bool,
    /// The stamps a `_TX_TIMESTAMP` took to post, and its socket.
    taken: Option<(Arc<dyn FileHandle>, Vec<TakenStamp>)>,
}

/// `io_uring_cmd_prep`: `__pad1` set, a flag it does not know, or
/// `IORING_URING_CMD_FIXED` with `_MULTISHOT`, is `EINVAL`; so is
/// `_MULTISHOT` without a selected buffer (`IOSQE_BUFFER_SELECT`), or
/// one without it.
pub(super) fn prepare(flags: u8, sqe: &[u8]) -> Result<Work, Errno> {
    let cmd_flags = u32_at(sqe, 28);
    if u32_at(sqe, 12) != 0
        || cmd_flags & !(CMD_FIXED | CMD_MULTISHOT) != 0
        || cmd_flags & (CMD_FIXED | CMD_MULTISHOT) == CMD_FIXED | CMD_MULTISHOT
        || (cmd_flags & CMD_MULTISHOT != 0) != (flags & IOSQE_BUFFER_SELECT != 0)
    {
        return Err(Errno::EINVAL);
    }
    Ok(Work::Cmd(Box::new(Cmd {
        fd: int_at(sqe, 4),
        fixed: flags & IOSQE_FIXED_FILE != 0,
        op: u32_at(sqe, 8),
        addr: u64_at(sqe, 16),
        len: u32_at(sqe, 24),
        flags: cmd_flags,
        optlen: u32_at(sqe, 44),
        optval: u64_at(sqe, 48),
        armed: false,
        taken: None,
    })))
}

/// Runs a command (`io_uring_cmd`): a file with no commands, which is any
/// file but a socket here, is `EOPNOTSUPP`, and so is a socket command
/// Linux 7.0 does not know.
///
/// - `SOCKET_URING_OP_SIOCINQ` and `_SIOCOUTQ` give what `ioctl`'s
///   `SIOCINQ` and `SIOCOUTQ` give on a TCP or UDP socket, whose protocol
///   answers them (`prot->ioctl`); any other socket's has no answer
///   (`EOPNOTSUPP`).
/// - `_GETSOCKOPT` takes only the socket level (`EOPNOTSUPP`), and gives
///   the length `getsockopt` leaves, which it keeps itself: `optlen` is the
///   room, not where it is.
/// - `_SETSOCKOPT` is `setsockopt` of `level`, `optname`, `optval` and
///   `optlen`.
/// - `_GETSOCKNAME` takes no `len` or flags (`EINVAL`), and
///   gives the socket's name, or its peer's with `optlen` 1 (more is
///   `EINVAL`), into `addr`, with its length at `addr3`, as
///   `getsockname` and `getpeername` do.
/// - `_TX_TIMESTAMP` needs 32-byte completions (`EINVAL`), then waits for
///   its socket's errors ([`timestamps`]).
pub(super) fn run(
    c: &mut Context<'_>,
    ring: &Ring,
    cmd: &mut Cmd,
) -> (i32, u32, bool, Option<Waits>) {
    let found = match own_file(c, ring, cmd.fd, cmd.fixed) {
        Ok(found) => found,
        Err(e) => return (-e.0, 0, true, None),
    };
    if cmd.op == TX_TIMESTAMP && crate::sockets::is_socket(&found.file) {
        return match timestamps(ring, cmd, found) {
            Ok(waits) => (0, 0, false, Some(waits)),
            Err(e) => (-e.0, 0, true, None),
        };
    }
    let res = socket_command(c, cmd, &found.file).unwrap_or_else(|e| -e.0);
    (res, 0, res < 0, None)
}

/// `io_uring_cmd_timestamp`: a socket's `SOCKET_URING_OP_TX_TIMESTAMP`.
/// It first waits for the socket's errors, or goes on at once if it has
/// some (`io_cmd_poll_multishot`). Each time it runs after, it takes the
/// stamps of the error queue that hold no bytes ([`post_stamps`] posts
/// them), and waits for the next error the socket reports, as Linux's
/// edge-triggered poll does: a stamp it leaves does not run it again.
fn timestamps(ring: &Ring, cmd: &mut Cmd, found: crate::files::Descriptor) -> Result<Waits, Errno> {
    if ring.flags & (SETUP_CQE32 | SETUP_CQE_MIXED) == 0 {
        return Err(Errno::EINVAL);
    }
    let file = Arc::clone(&found.file);
    let edge = std::mem::replace(&mut cmd.armed, true).then(|| {
        let socket = crate::inet::of(&file);
        let seen = socket.map_or(0, crate::inet::InetSocket::error_reports);
        let taken = socket.map(crate::inet::InetSocket::take_tx_stamps);
        if let Some(taken) = taken.filter(|taken| !taken.is_empty()) {
            cmd.taken = Some((Arc::clone(&file), taken));
        }
        seen
    });
    Ok(Waits {
        file,
        mask: poll_for(POLLERR),
        kept: None,
        found: (found, None),
        edge,
    })
}

/// `io_process_timestamp_skb`: posts each stamp a `_TX_TIMESTAMP` took as
/// a 32-byte completion that more follow (`IORING_CQE_F_MORE`), of its
/// key, with its kind in the flags, and its time in the other 16 bytes
/// (`struct io_timespec`). One that does not fit goes back to the error
/// queue's head with those after it, and the command ends with `ENOBUFS`
/// (Linux master's 3a3d93070c5e), the completion it gives then.
pub(super) fn post_stamps(
    ring: &Ring,
    user_data: u64,
    cmd: &mut Cmd,
) -> Option<(i32, u32, bool, Option<Waits>)> {
    let (file, taken) = cmd.taken.take()?;
    let socket = crate::inet::of(&file)?;
    let wide = if ring.flags & SETUP_CQE_MIXED != 0 {
        CQE_F_32
    } else {
        0
    };
    let mut left = taken.into_iter();
    while let Some(stamp) = left.next() {
        let (seconds, nanoseconds) = stamp.at();
        let flags = CQE_F_MORE | wide | stamp.kind() << TIMESTAMP_TYPE_SHIFT;
        if !ring.post_aux32(
            user_data,
            stamp.key().cast_signed(),
            flags,
            [seconds, nanoseconds],
        ) {
            socket.put_back(std::iter::once(stamp).chain(left).collect());
            return Some((-ENOBUFS.0, 0, true, None));
        }
        socket.give_up(stamp);
    }
    None
}

fn socket_command(
    c: &mut Context<'_>,
    cmd: &Cmd,
    file: &Arc<dyn FileHandle>,
) -> Result<i32, Errno> {
    if !crate::sockets::is_socket(file) {
        return Err(EOPNOTSUPP);
    }
    let fits = |n: u64| i32::try_from(n).unwrap_or(i32::MAX);
    let (level, optname) = (cmd.addr as u32, (cmd.addr >> 32) as u32);
    match cmd.op {
        SIOCINQ | SIOCOUTQ => {
            let socket = crate::inet::of(file).ok_or(EOPNOTSUPP)?;
            let n = socket.queued(cmd.op == SIOCOUTQ)?;
            Ok(fits(n as u64))
        }
        GETSOCKOPT => {
            if level != SOL_SOCKET {
                return Err(EOPNOTSUPP);
            }
            let a = [0, u64::from(level), u64::from(optname), cmd.optval, 0, 0];
            let (done, len) = crate::sockets::with_option_length(cmd.optlen.cast_signed(), || {
                crate::sockets::route_file(c, 55, a, file)
            });
            done.map(|_| len)
        }
        SETSOCKOPT => {
            let a = [
                0,
                u64::from(level),
                u64::from(optname),
                cmd.optval,
                u64::from(cmd.optlen),
                0,
            ];
            crate::sockets::route_file(c, 54, a, file).map(fits)
        }
        GETSOCKNAME => {
            // Its `ioprio` is 0: no command takes one (`io_init_req`).
            if cmd.len != 0 || cmd.flags != 0 || cmd.optlen > 1 {
                return Err(Errno::EINVAL);
            }
            let number = 51 + u64::from(cmd.optlen);
            crate::sockets::route_file(c, number, [0, cmd.addr, cmd.optval, 0, 0, 0], file)
                .map(fits)
        }
        _ => Err(EOPNOTSUPP),
    }
}
