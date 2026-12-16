//! `IORING_REGISTER_MEM_REGION`, as Linux master's `io_register_mem_region`
//! has it: a ring's one region of memory (`ctx->param_region`), the
//! kernel's pages or the program's, which may hold the arguments of its
//! waits (`IORING_ENTER_EXT_ARG_REG`).

use std::sync::{Arc, PoisonError};

use paludarium_mmu::{Pinned, SharedPages};
use paludarium_types::{Errno, GuestAddr};

use super::{E2BIG, EBUSY, EOVERFLOW, MAX_PINNED_PAGES, Ring, ring_pages, u32_at, u64_at};
use crate::syscalls::Context;

pub(super) const REGISTER_MEM_REGION: u64 = 34;
/// `IORING_MAP_OFF_PARAM_REGION`: the offset a ring's descriptor maps the
/// region at, if the kernel gave its pages.
pub(super) const MAP_OFF_PARAM_REGION: u64 = 0x2000_0000;

/// `IORING_MEM_REGION_TYPE_USER`: the region is the program's memory at
/// `user_addr`.
const TYPE_USER: u32 = 1;
/// `IORING_MEM_REGION_REG_WAIT_ARG`: the region holds the arguments of
/// waits.
const REG_WAIT_ARG: u64 = 1;
/// `IORING_REG_WAIT_TS`: a registered wait argument has a timeout.
const REG_WAIT_TS: u32 = 1;
/// The size of `struct io_uring_reg_wait`.
pub(super) const REG_WAIT_SIZE: u64 = 64;
/// The most pages of one allocation (`MAX_PAGE_ORDER`, 10).
const MAX_COMPOUND: u64 = 1 << 10;

/// A ring's region (`struct io_mapped_region`), which it keeps until it
/// goes, with the pages of RLIMIT_MEMLOCK it charges.
pub(super) struct ParamRegion {
    memory: Memory,
    size: u64,
    /// Its bytes are the waits' arguments (`ctx->cq_wait_arg`).
    wait: bool,
    charged: Option<(Arc<crate::memfd::SecretPages>, u32)>,
    /// How many pages it charges.
    count: u64,
}

enum Memory {
    Kernel(SharedPages),
    /// The program's pages, pinned (`io_region_pin_pages`): the region
    /// keeps them whatever is mapped there later.
    User(Pinned),
}

impl Drop for ParamRegion {
    fn drop(&mut self) {
        if let Some((pages, user)) = &self.charged {
            pages.release(*user, self.count);
        }
    }
}

impl ParamRegion {
    fn read(&self, at: u64, buf: &mut [u8]) {
        match &self.memory {
            Memory::Kernel(pages) => pages.load(at, buf),
            Memory::User(pinned) => pinned.read(at as usize, buf),
        }
    }

    /// The pages a mapping at `IORING_MAP_OFF_PARAM_REGION` shows, and how
    /// many bytes it must hold: only the kernel's (`io_region_validate_mmap`).
    pub(super) fn mappable(&self) -> Option<(SharedPages, u64)> {
        match &self.memory {
            Memory::Kernel(pages) => Some((pages.clone(), self.size)),
            Memory::User(_) => None,
        }
    }
}

/// `IORING_REGISTER_MEM_REGION` with `struct io_uring_mem_region_reg` at
/// `arg`:
///
/// - A ring has one region (`EBUSY`). The registration (`EFAULT`), then
///   the `struct io_uring_region_desc` it points to (`EFAULT`), are read;
///   the registration's reserved words must be zero and its flags at most
///   `IORING_MEM_REGION_REG_WAIT_ARG` (`EINVAL`), which only a ring still
///   disabled (`IORING_SETUP_R_DISABLED`) takes (`EINVAL`).
/// - The description's reserved words must be zero, its flags at most
///   `IORING_MEM_REGION_TYPE_USER` (`EINVAL`), which it has if and only if
///   it has an address (`EFAULT`); it needs a size, and no offset nor ID
///   (`EINVAL`), of at most `INT_MAX` pages (`E2BIG`), the size and address
///   whole pages (`EINVAL`) that end by 2⁶⁴ (`EOVERFLOW`).
/// - Its pages charge RLIMIT_MEMLOCK (`ENOMEM`), unless the ring's maker had
///   `CAP_IPC_LOCK`. The program's are pinned for writing
///   ([`paludarium_mmu::AddressSpace::pin`]), and are `EOVERFLOW` from 2²⁸
///   on, where the kernel's, which are new and zero, are `ENOMEM`. The
///   kernel allocates up to 1024 pages as one power of two of them, and
///   charges the pages past the region too if they fit the limit, as Linux
///   master does (f12f0234cc14).
/// - The description goes back, with `IORING_MAP_OFF_PARAM_REGION` as the
///   kernel's pages' offset (`EFAULT`, which frees the region).
///
/// The ring keeps the region until it goes.
pub(super) fn register_mem_region(
    c: &mut Context<'_>,
    ring: &Ring,
    arg: u64,
) -> Result<u64, Errno> {
    if lock(ring).is_some() {
        return Err(EBUSY);
    }
    let mut reg = [0u8; 32];
    c.mem
        .read(GuestAddr(arg), &mut reg)
        .map_err(|_| Errno::EFAULT)?;
    let desc_at = u64_at(&reg, 0);
    let mut desc = [0u8; 64];
    c.mem
        .read(GuestAddr(desc_at), &mut desc)
        .map_err(|_| Errno::EFAULT)?;
    if reg[16..].iter().any(|&b| b != 0) {
        return Err(Errno::EINVAL);
    }
    let flags = u64_at(&reg, 8);
    if flags & !REG_WAIT_ARG != 0 {
        return Err(Errno::EINVAL);
    }
    let wait = flags & REG_WAIT_ARG != 0;
    // So that no thread waits as the region comes.
    if wait && !ring.disabled() {
        return Err(Errno::EINVAL);
    }

    // `io_create_region`.
    let (user_addr, size) = (u64_at(&desc, 0), u64_at(&desc, 8));
    let (desc_flags, id, mmap_offset) = (u32_at(&desc, 16), u32_at(&desc, 20), u64_at(&desc, 24));
    if desc[32..].iter().any(|&b| b != 0) || desc_flags & !TYPE_USER != 0 {
        return Err(Errno::EINVAL);
    }
    if (desc_flags & TYPE_USER != 0) != (user_addr != 0) {
        return Err(Errno::EFAULT);
    }
    if size == 0 || mmap_offset != 0 || id != 0 {
        return Err(Errno::EINVAL);
    }
    let pages = size >> 12;
    if pages > i32::MAX as u64 {
        return Err(E2BIG);
    }
    if (user_addr | size) % 4096 != 0 {
        return Err(Errno::EINVAL);
    }
    if user_addr.checked_add(size).is_none() {
        return Err(EOVERFLOW);
    }
    let limit = c.processes.soft_limit(c.process.pid, 8) >> 12;
    if let Some((charged, user)) = &ring.charged
        && !charged.charge(*user, pages, limit)
    {
        return Err(Errno::ENOMEM);
    }
    // Made now, it gives the charge back if what follows fails.
    let mut region = ParamRegion {
        memory: Memory::Kernel(SharedPages::new()),
        size,
        wait,
        charged: ring.charged.clone(),
        count: pages,
    };
    region.memory = if user_addr != 0 {
        if pages > MAX_PINNED_PAGES {
            return Err(EOVERFLOW);
        }
        // More than the host can address is never all mapped.
        let len = usize::try_from(size).map_err(|_| Errno::EFAULT)?;
        Memory::User(c.mem.pin(GuestAddr(user_addr), len)?)
    } else {
        if pages > MAX_PINNED_PAGES {
            return Err(Errno::ENOMEM);
        }
        let whole = pages.next_power_of_two();
        if whole <= MAX_COMPOUND
            && let Some((charged, user)) = &region.charged
            && charged.charge(*user, whole - pages, limit)
        {
            region.count = whole;
        }
        Memory::Kernel(ring_pages(c, size)?)
    };
    if user_addr == 0 {
        desc[24..32].copy_from_slice(&MAP_OFF_PARAM_REGION.to_le_bytes());
    }
    // `copy_to_user`: what fits before a fault is written.
    if c.copy_out(desc_at, &desc) < desc.len() {
        return Err(Errno::EFAULT);
    }
    let mut slot = lock(ring);
    if slot.is_some() {
        return Err(EBUSY);
    }
    *slot = Some(Arc::new(region));
    Ok(0)
}

fn lock(ring: &Ring) -> std::sync::MutexGuard<'_, Option<Arc<ParamRegion>>> {
    ring.param_region
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The region of `ring`, if it has one.
pub(super) fn of(ring: &Ring) -> Option<Arc<ParamRegion>> {
    lock(ring).clone()
}

/// What `struct io_uring_reg_wait` at offset `at` of the ring's wait
/// region gives a wait, as Linux's `io_get_ext_arg` reads it: the offset
/// must be a multiple of 8 and the struct within the region, which must
/// hold the waits' arguments (`EFAULT`); its flags may only be
/// `IORING_REG_WAIT_TS` (`EINVAL`). It gives the signal mask's address and
/// size, `min_wait_usec` in nanoseconds, and the timeout, if it has one,
/// as a `ktime_t`.
///
/// The struct that ends the region is read at offset 0, as the test
/// runners' kernel reads it, Linux 7.0 and master alike: their
/// `array_index_nospec` bounds the offset by the region's size less the
/// struct's, which only offsets below it pass.
pub(super) fn wait_arg(ring: &Ring, at: u64) -> Result<(u64, u64, u64, Option<i64>), Errno> {
    let region = of(ring).filter(|region| region.wait);
    let size = region.as_ref().map_or(0, |region| region.size);
    if !at.is_multiple_of(8) || at.checked_add(REG_WAIT_SIZE).is_none_or(|end| end > size) {
        return Err(Errno::EFAULT);
    }
    let Some(region) = region else {
        return Err(Errno::EFAULT);
    };
    let at = if at < size - REG_WAIT_SIZE { at } else { 0 };
    let mut w = [0u8; REG_WAIT_SIZE as usize];
    region.read(at, &mut w);
    let flags = u32_at(&w, 20);
    if flags & !REG_WAIT_TS != 0 {
        return Err(Errno::EINVAL);
    }
    let timeout = (flags & REG_WAIT_TS != 0).then(|| {
        let (sec, nsec) = (u64_at(&w, 0) as i64, u64_at(&w, 8) as i64);
        // `timespec64_to_ktime`.
        sec.saturating_mul(1_000_000_000).saturating_add(nsec)
    });
    Ok((
        u64_at(&w, 24),
        u64::from(u32_at(&w, 32)),
        u64::from(u32_at(&w, 16)) * 1000,
        timeout,
    ))
}
