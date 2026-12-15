//! `IORING_REGISTER_QUERY`, as Linux 7.0 answers it: a chain of
//! `struct io_uring_query_hdr`, each asking what the kernel knows of one
//! subject, with or without a ring.
//!
//! The answers are Linux 7.0's, but for the features, which are Linux
//! master's, as the ring's setup reports them:
//! the opcodes, flags and sizes 7.0 knows, whether or not this emulator
//! takes them (its setup flags and zero-copy receive are in the
//! limitations).

use paludarium_types::{Errno, GuestAddr};

use super::{CQES, ENTER_KNOWN, EOPNOTSUPP, FEATURES, OP_LAST, REGISTER_LAST, SETUP_KNOWN};
use super::{u32_at, u64_at};
use crate::syscalls::Context;

pub(super) const REGISTER_QUERY: u64 = 35;

/// `IO_URING_QUERY_OPCODES`, `_ZCRX` and `_SCQ` (2); 7.0 has no others.
const QUERY_OPCODES: u32 = 0;
const QUERY_ZCRX: u32 = 1;
const QUERIES: u32 = 3;
/// The largest answer, `struct io_uring_query_opcode`: no more of an
/// entry's data is read.
const LARGEST: usize = 48;
/// The entries a chain may have before it is taken for a cycle.
const MAX_ENTRIES: u32 = 1000;
const ERANGE: Errno = Errno(34);
/// `struct io_uring_query_hdr`.
const HEADER: usize = 40;
/// `IOSQE_FIXED_FILE` to `IOSQE_CQE_SKIP_SUCCESS`.
const SQE_FLAGS: u64 = (1 << 7) - 1;
/// x86-64's cache line, which aligns the rings' entries and a zero-copy
/// receive's refill ring.
const CACHE_LINE: u32 = 64;

/// `IORING_REGISTER_QUERY` with the first header at `arg`: no count
/// (`EINVAL`); each header in turn until one's `next_entry` is zero. A
/// header that cannot be read or written, or data that cannot, ends the
/// chain with `EFAULT`; the 1000th header ends it with `ERANGE`, whether or
/// not a next one follows.
pub(super) fn query(c: &mut Context<'_>, arg: u64, count: u32) -> Result<u64, Errno> {
    if count != 0 {
        return Err(Errno::EINVAL);
    }
    let mut at = arg;
    let mut entries = 0;
    while at != 0 {
        at = entry(c, at)?;
        entries += 1;
        if entries >= MAX_ENTRIES {
            return Err(ERANGE);
        }
    }
    Ok(0)
}

/// One header at `at`, which gives the next one's address.
///
/// - An unknown subject's result is `EOPNOTSUPP`. A known one's is
///   `EINVAL` if the header's reserved words or result are not zero or it
///   has no size; else up to the largest answer's bytes of its data must be
///   readable (`EFAULT`), and the result is 0.
/// - The data takes as much of the answer as its size holds, and zeros for
///   the rest of its size: all of it zeros when the result is an error.
/// - The header's result and size, the answer's bytes written, go back.
fn entry(c: &mut Context<'_>, at: u64) -> Result<u64, Errno> {
    let mut header = [0u8; HEADER];
    c.mem
        .read(GuestAddr(at), &mut header)
        .map_err(|_| Errno::EFAULT)?;
    let (next, data) = (u64_at(&header, 0), u64_at(&header, 8));
    let (subject, size) = (u32_at(&header, 16), u32_at(&header, 20));
    let result = if subject >= QUERIES {
        Err(EOPNOTSUPP)
    } else if header[24..].iter().any(|&b| b != 0) || size == 0 {
        Err(Errno::EINVAL)
    } else {
        let mut ignored = [0u8; LARGEST];
        let read = (size as usize).min(LARGEST);
        c.mem
            .read(GuestAddr(data), &mut ignored[..read])
            .map_err(|_| Errno::EFAULT)?;
        Ok(answer(subject))
    };
    let (answer, result) = match result {
        Ok(answer) => (answer, 0),
        Err(e) => (Vec::new(), -e.0),
    };
    let written = answer.len().min(size as usize);
    // `copy_struct_to_user`: the zeros past the answer, then the answer.
    let zeros = u64::from(size) - written as u64;
    if zeros != 0 && !zero(c, data.wrapping_add(written as u64), zeros) {
        return Err(Errno::EFAULT);
    }
    if c.copy_out(data, &answer[..written]) < written {
        return Err(Errno::EFAULT);
    }
    header[20..24].copy_from_slice(&(written as u32).to_le_bytes());
    header[24..28].copy_from_slice(&result.to_le_bytes());
    if c.copy_out(at, &header) < HEADER {
        return Err(Errno::EFAULT);
    }
    Ok(next)
}

/// Writes `len` zero bytes at `at`, as far as it can: whether it wrote
/// them all.
fn zero(c: &Context<'_>, at: u64, len: u64) -> bool {
    const CHUNK: u64 = 1 << 16;
    let zeros = [0u8; CHUNK as usize];
    let mut done = 0;
    while done < len {
        let step = (len - done).min(CHUNK) as usize;
        if c.copy_out(at.wrapping_add(done), &zeros[..step]) < step {
            return false;
        }
        done += step as u64;
    }
    true
}

/// What Linux 7.0 answers of `subject`.
fn answer(subject: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(LARGEST);
    match subject {
        // `struct io_uring_query_opcode`.
        QUERY_OPCODES => {
            out.extend_from_slice(&u32::from(OP_LAST).to_le_bytes());
            out.extend_from_slice(&(REGISTER_LAST as u32).to_le_bytes());
            out.extend_from_slice(&u64::from(FEATURES).to_le_bytes());
            out.extend_from_slice(&u64::from(SETUP_KNOWN).to_le_bytes());
            out.extend_from_slice(&u64::from(ENTER_KNOWN).to_le_bytes());
            out.extend_from_slice(&SQE_FLAGS.to_le_bytes());
            out.extend_from_slice(&QUERIES.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        // `struct io_uring_query_zcrx`: `ZCRX_REG_IMPORT`,
        // `IORING_ZCRX_AREA_DMABUF`, two control operations,
        // `ZCRX_FEATURE_RX_PAGE_SIZE`, and the refill ring's head and tail
        // on a cache line.
        QUERY_ZCRX => {
            out.extend_from_slice(&1u64.to_le_bytes());
            out.extend_from_slice(&1u64.to_le_bytes());
            out.extend_from_slice(&2u32.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&8u32.to_le_bytes());
            out.extend_from_slice(&CACHE_LINE.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
        }
        // `IO_URING_QUERY_SCQ`, `struct io_uring_query_scq`: the rings'
        // header, which the completions follow on the next cache line.
        _ => {
            out.extend_from_slice(&CQES.to_le_bytes());
            out.extend_from_slice(&u64::from(CACHE_LINE).to_le_bytes());
        }
    }
    out
}
