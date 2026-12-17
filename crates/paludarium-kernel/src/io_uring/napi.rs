//! `IORING_REGISTER_NAPI` and `IORING_UNREGISTER_NAPI`, as Linux master
//! takes them: a ring's busy-poll settings and, with static tracking, the NAPI IDs
//! it polls.
//!
//! Nothing here has a NAPI device, so the settings change no wait: they are
//! kept, and given back, as Linux's are (the limitations say so).

use std::collections::BTreeSet;
use std::sync::PoisonError;

use paludarium_types::{Errno, GuestAddr};

use super::{EEXIST, Ring, u32_at};
use crate::syscalls::Context;

pub(super) const REGISTER_NAPI: u64 = 27;
pub(super) const UNREGISTER_NAPI: u64 = 28;

/// `struct io_uring_napi`.
const ARG: usize = 16;
/// `IO_URING_NAPI_REGISTER_OP`, `_STATIC_ADD_ID` and `_STATIC_DEL_ID`.
const REGISTER_OP: u8 = 0;
const STATIC_ADD_ID: u8 = 1;
const STATIC_DEL_ID: u8 = 2;
/// `IO_URING_NAPI_TRACKING_DYNAMIC`, `_STATIC` and `_INACTIVE`.
const DYNAMIC: u32 = 0;
const STATIC: u32 = 1;
const INACTIVE: u32 = 255;
/// The first NAPI ID: those below are CPUs' sender IDs. It is the
/// kernel's `NR_CPUS` + 1, 8192 + 1 on the x86-64 builds of Debian, Ubuntu
/// and Fedora.
const FIRST_ID: u32 = 8192 + 1;
/// The longest a wait may poll, in microseconds: 10 ms.
const MAX_BUSY_POLL: u32 = 10_000;

/// A ring's busy-poll settings (`ctx->napi_*`).
#[derive(Debug)]
pub(super) struct Napi {
    /// How long a wait polls, in microseconds: the system's
    /// `net.core.busy_poll`, 0, until a registration.
    busy_poll: u32,
    prefer: bool,
    tracking: u32,
    /// The IDs static tracking polls (`ctx->napi_list`).
    ids: BTreeSet<u32>,
}

impl Default for Napi {
    fn default() -> Self {
        Self {
            busy_poll: 0,
            prefer: false,
            tracking: INACTIVE,
            ids: BTreeSet::new(),
        }
    }
}

impl Napi {
    /// The settings as `struct io_uring_napi`, with the tracking or none.
    fn settings(&self, tracking: bool) -> [u8; ARG] {
        let mut out = [0u8; ARG];
        out[0..4].copy_from_slice(&self.busy_poll.to_le_bytes());
        out[4] = u8::from(self.prefer);
        if tracking {
            out[8..12].copy_from_slice(&self.tracking.to_le_bytes());
        }
        out
    }
}

impl Ring {
    fn napi(&self) -> std::sync::MutexGuard<'_, Napi> {
        self.napi.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `IORING_REGISTER_NAPI` with its argument at `arg`, which must be
/// readable (`EFAULT`) with its padding and reserved word zero (`EINVAL`).
/// The settings before go back into it first (`EFAULT`), whatever comes
/// next:
///
/// - Registering takes dynamic or static tracking (else `EINVAL`), forgets
///   the IDs, and keeps the busy-poll time, at most 10 ms (Linux master's
///   df8599ee18), and the preference.
/// - Adding or removing an ID needs static tracking (`EINVAL`) and an ID
///   past the CPUs' (`EINVAL`); adding one there is `EEXIST`, removing one
///   not there `ENOENT`.
/// - Any other operation is `EINVAL`.
pub(super) fn register(c: &Context<'_>, ring: &Ring, arg: u64) -> Result<u64, Errno> {
    let mut asked = [0u8; ARG];
    c.mem
        .read(GuestAddr(arg), &mut asked)
        .map_err(|_| Errno::EFAULT)?;
    if asked[6] != 0 || asked[7] != 0 || u32_at(&asked, 12) != 0 {
        return Err(Errno::EINVAL);
    }
    let mut napi = ring.napi();
    let before = napi.settings(true);
    if c.copy_out(arg, &before) < ARG {
        return Err(Errno::EFAULT);
    }
    let param = u32_at(&asked, 8);
    match asked[5] {
        REGISTER_OP => {
            if param != DYNAMIC && param != STATIC {
                return Err(Errno::EINVAL);
            }
            napi.ids.clear();
            napi.tracking = param;
            napi.busy_poll = u32_at(&asked, 0).min(MAX_BUSY_POLL);
            napi.prefer = asked[4] != 0;
            Ok(0)
        }
        STATIC_ADD_ID | STATIC_DEL_ID if napi.tracking != STATIC || param < FIRST_ID => {
            Err(Errno::EINVAL)
        }
        STATIC_ADD_ID if !napi.ids.insert(param) => Err(EEXIST),
        STATIC_DEL_ID if !napi.ids.remove(&param) => Err(Errno::ENOENT),
        STATIC_ADD_ID | STATIC_DEL_ID => Ok(0),
        _ => Err(Errno::EINVAL),
    }
}

/// `IORING_UNREGISTER_NAPI`: the busy-poll time and preference go back
/// into `arg` unless it is 0 (`EFAULT`, the tracking left out), then they
/// are cleared, the static IDs are forgotten and tracking stops.
pub(super) fn unregister(c: &Context<'_>, ring: &Ring, arg: u64) -> Result<u64, Errno> {
    let mut napi = ring.napi();
    if arg != 0 && c.copy_out(arg, &napi.settings(false)) < ARG {
        return Err(Errno::EFAULT);
    }
    *napi = Napi::default();
    Ok(0)
}
