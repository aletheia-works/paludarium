//! Memory of a size that a system call names, or a limit that a guest may
//! raise: `ENOMEM` where the host has none, as Linux's `kvmalloc` fails,
//! where a plain `vec!` would end the emulator. For sizes that are small
//! whatever the guest does, `vec!` stays.
use crate::syscalls::Context;
use paludarium_types::{Errno, GuestAddr};

#[cfg(test)]
thread_local! {
    /// The most bytes [`room`] finds at once, as on a host with no more.
    pub(crate) static MOST: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}

/// An empty list with room for `n`.
pub(crate) fn room<T>(n: usize) -> Result<Vec<T>, Errno> {
    #[cfg(test)]
    let n = if n.saturating_mul(size_of::<T>()) > MOST.get() {
        // More than any host has, so that the same line fails.
        usize::MAX
    } else {
        n
    };
    let mut list = Vec::new();
    list.try_reserve_exact(n).map_err(|_| Errno::ENOMEM)?;
    Ok(list)
}

/// `n` of what `make` gives.
pub(crate) fn filled<T>(n: usize, make: impl FnMut() -> T) -> Result<Vec<T>, Errno> {
    let mut list = room(n)?;
    list.resize_with(n, make);
    Ok(list)
}

/// A copy of `bytes`.
pub(crate) fn copied(bytes: &[u8]) -> Result<Vec<u8>, Errno> {
    let mut copy = room(bytes.len())?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

/// The `len` bytes at `at` of the guest's memory (`EFAULT`), read a piece at
/// a time: the room for all is made first, and at most one piece more of it is
/// written than can be read.
pub(crate) fn read(c: &Context<'_>, at: u64, len: usize) -> Result<Vec<u8>, Errno> {
    const PIECE: usize = 1 << 16;
    let mut bytes = room(len)?;
    while bytes.len() < len {
        let start = bytes.len();
        bytes.resize(len.min(start + PIECE), 0);
        c.mem
            .read(
                GuestAddr(at.wrapping_add(start as u64)),
                &mut bytes[start..],
            )
            .map_err(|_| Errno::EFAULT)?;
    }
    Ok(bytes)
}
