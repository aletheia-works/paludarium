//! Write lifetime hints (`fcntl`'s `F_GET_RW_HINT` and `F_SET_RW_HINT`), as
//! Linux master's `fs/fcntl.c` keeps them: one per inode (`i_write_hint`),
//! so every description of a file, and both ends of a pipe, share it, and
//! a new inode's is `RWH_WRITE_LIFE_NOT_SET` (0). Nothing here writes
//! differently because of it, as nothing in Linux does but a block device
//! that takes the hint.
//!
//! `F_SET_RW_HINT` refuses, in `fcntl_set_rw_hint`'s order, an immutable
//! file (`EPERM`, new in master), a caller that neither owns the file nor
//! has `CAP_FOWNER` over its owner (`EPERM`), an address it cannot read
//! (`EFAULT`) and a hint past `RWH_WRITE_LIFE_EXTREME` (`EINVAL`).
//! `F_GET_RW_HINT` copies the hint out as one `u64`. The per-description
//! `F_GET_FILE_RW_HINT` and `F_SET_FILE_RW_HINT` are gone from Linux, and
//! `fcntl` gives `EINVAL` for them as for any command it does not know.
//!
//! The table keeps a hint by the file's device and inode number, with the
//! machine's page caches. A number can come back for another file: a file
//! system may give a removed file's number to a new one, and a tmpfs
//! mounted again takes a freed device and numbers its files from the start.
//! So a hint goes when a file is made under its number, when its file's last
//! name is removed or a rename replaces it while no description or mapping
//! holds the file, and with its device's superblock. Linux forgets it with
//! the inode; the limitations page says where the two differ.

use crate::files::Descriptor;
use crate::record_locks::Key;
use crate::syscalls::Context;
use paludarium_types::{Errno, GuestAddr};
use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

/// `F_GET_RW_HINT`.
pub(crate) const GET: u64 = 1035;
/// `F_SET_RW_HINT`.
pub(crate) const SET: u64 = 1036;
/// `RWH_WRITE_LIFE_EXTREME`, the greatest hint.
const EXTREME: u64 = 5;

/// The machine's write hints, by file.
#[derive(Default)]
pub(crate) struct WriteHints(Mutex<HashMap<Key, u8>>);

impl WriteHints {
    pub(crate) fn get(&self, key: Key) -> u64 {
        let hints = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        hints.get(&key).copied().map_or(0, u64::from)
    }
    /// No file has a hint: the common case, which spares the file system
    /// calls the hooks below would make.
    pub(crate) fn is_empty(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }
    /// The inode under `key` is gone, or a new one took its number.
    pub(crate) fn forget(&self, key: Key) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
    }
    /// The superblock of `device` is gone, and with it its inodes.
    pub(crate) fn forget_device(&self, device: u64) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|&(known, _), _| known != device);
    }
    pub(crate) fn set(&self, key: Key, hint: u8) {
        let mut hints = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if hint == 0 {
            hints.remove(&key);
        } else {
            hints.insert(key, hint);
        }
    }
}

/// `fcntl`'s `F_GET_RW_HINT` (`cmd` [`GET`]) and `F_SET_RW_HINT` on the
/// file `d` opens, with the hint at `arg`.
pub(crate) fn fcntl(c: &Context<'_>, d: &Descriptor, cmd: u64, arg: u64) -> Result<u64, Errno> {
    let key = crate::record_locks::key(c, d)?;
    let hints = &c.files.caches.write_hints;
    if cmd == GET {
        crate::syscalls::copy_whole(c.mem, arg, &hints.get(key).to_le_bytes())?;
        return Ok(0);
    }
    let stat = d.file.stat()?;
    if crate::files::attributes::immutable(&stat)
        || !crate::permissions::owner_or_capable(&c.process.credentials, &stat)
    {
        return Err(Errno::EPERM);
    }
    let mut bytes = [0; 8];
    c.mem
        .read(GuestAddr(arg), &mut bytes)
        .map_err(|_| Errno::EFAULT)?;
    let hint = u64::from_le_bytes(bytes);
    if hint > EXTREME {
        return Err(Errno::EINVAL);
    }
    hints.set(key, hint as u8);
    Ok(0)
}
