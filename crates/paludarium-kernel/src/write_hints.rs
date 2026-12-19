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
//! holds the file, at the last close of a file that has no name left, and
//! with its device's superblock. Linux forgets it with the inode; the
//! limitations page says where the two differ.

use crate::files::Descriptor;
use crate::record_locks::Key;
use crate::syscalls::Context;
use paludarium_types::{Errno, GuestAddr};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

/// `F_GET_RW_HINT`.
pub(crate) const GET: u64 = 1035;
/// `F_SET_RW_HINT`.
pub(crate) const SET: u64 = 1036;
/// `RWH_WRITE_LIFE_EXTREME`, the greatest hint.
const EXTREME: u64 = 5;

/// The machine's write hints, by file.
#[derive(Default)]
pub(crate) struct WriteHints {
    table: Mutex<Table>,
    /// How many files are in `table`'s `nameless`, which a last close looks
    /// for only while there is one.
    nameless: AtomicUsize,
}

#[derive(Default)]
struct Table {
    hints: HashMap<Key, u8>,
    /// The files that something held when they lost their last name (or
    /// that never had one), whose inodes end, and their hints with them,
    /// at their last close.
    nameless: HashSet<Key>,
}

impl Table {
    fn unmark(&mut self, key: Key, count: &AtomicUsize) {
        if self.nameless.remove(&key) {
            count.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl WriteHints {
    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub(crate) fn get(&self, key: Key) -> u64 {
        self.table().hints.get(&key).copied().map_or(0, u64::from)
    }
    /// No file has a hint: the common case, which spares the file system
    /// calls the hooks below would make.
    pub(crate) fn is_empty(&self) -> bool {
        self.table().hints.is_empty()
    }
    /// The inode under `key` is gone, or a new one took its number.
    pub(crate) fn forget(&self, key: Key) {
        let mut table = self.table();
        table.hints.remove(&key);
        table.unmark(key, &self.nameless);
    }
    /// The superblock of `device` is gone, and with it its inodes.
    pub(crate) fn forget_device(&self, device: u64) {
        let mut table = self.table();
        table.hints.retain(|&(known, _), _| known != device);
        let before = table.nameless.len();
        table.nameless.retain(|&(known, _)| known != device);
        self.nameless
            .fetch_sub(before - table.nameless.len(), Ordering::SeqCst);
    }
    pub(crate) fn set(&self, key: Key, hint: u8) {
        let mut table = self.table();
        if hint == 0 {
            table.hints.remove(&key);
        } else {
            table.hints.insert(key, hint);
        }
    }
    /// The file under `key` has no name left but something may still hold
    /// it: its inode, and its hint, end at its last close ([`Self::closed`]).
    /// Only a file with a hint is kept for that.
    pub(crate) fn nameless(&self, key: Key) {
        let mut table = self.table();
        if table.hints.contains_key(&key) && table.nameless.insert(key) {
            self.nameless.fetch_add(1, Ordering::SeqCst);
        }
    }
    /// The file under `key` has a name again (`linkat` of an `O_TMPFILE`
    /// file): its inode outlives its last close.
    pub(crate) fn named(&self, key: Key) {
        self.table().unmark(key, &self.nameless);
    }
    /// Some file waits for its last close to lose its hint.
    pub(crate) fn ending(&self) -> bool {
        self.nameless.load(Ordering::SeqCst) != 0
    }
    /// The last close of the file under `key`: if it has no name, its
    /// inode ends and its hint goes.
    pub(crate) fn closed(&self, key: Key) {
        let mut table = self.table();
        if table.nameless.contains(&key) {
            table.hints.remove(&key);
            table.unmark(key, &self.nameless);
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
    // A file with no name (removed while open, or made by `O_TMPFILE`)
    // loses its hint with its inode at its last close.
    if hint != 0 && stat.links == 0 {
        hints.nameless(key);
    }
    Ok(0)
}
