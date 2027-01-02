//! The files of shared memory that no descriptor made: shared anonymous
//! memory's, which Linux's `shmem_zero_setup` names `/dev/zero`, and a System
//! V segment's, `/SYSV<key>`. No name leads to either but the link of a
//! mapping in `/proc/<pid>/map_files`, which opens it as any other file: its
//! bytes are the memory's own, which every mapping shows.
use crate::memfd::{HugeMade, Memfd, MemoryFile};
use crate::syscalls::Context;
use paludarium_host::{ClockId, FileHandle, FileStat, Host};
use paludarium_mmu::{FileSize, MemoryMeter, SharedPages};
use paludarium_types::{Errno, GuestAddr, PAGE_SIZE};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

/// The device `/proc/<pid>/maps` shows for them: Linux's internal tmpfs
/// mount, 00:01.
pub(crate) const MAPS_DEVICE: u64 = 1;
const O_APPEND: u32 = 0o2000;
const O_TRUNC: u32 = 0o1000;
const ENXIO: Errno = Errno(6);
const EFBIG: Errno = Errno(27);

/// What shared memory keeps of its file from when it was made
/// ([`SharedPages::file`]), and the file itself once something opens it,
/// which few ever do.
struct Made {
    name: Arc<[u8]>,
    inode: u64,
    /// How long it is, which the memory's mappings look at ([`end`]): a
    /// System V segment's always, others once the file is opened
    /// ([`SharedPages::end_at`]).
    size: Arc<FileSize>,
    owner: (u32, u32),
    at: i128,
    host: Arc<dyn Host>,
    meter: Option<Arc<MemoryMeter>>,
    /// Whether it is on hugetlbfs, where no page has bytes.
    huge: bool,
    file: OnceLock<MemoryFile>,
}

/// The caller made `memory`, whose file has `size` bytes, the path `name`
/// (without ` (deleted)`) and the number `inode`, and is its `fsuid`'s and
/// `fsgid`'s.
pub(crate) fn made(c: &Context<'_>, memory: &SharedPages, name: &[u8], inode: u64, size: u64) {
    keep(c, memory, (name, inode), size, false);
}

/// [`made`], for a System V segment of huge pages.
pub(crate) fn made_huge(c: &Context<'_>, memory: &SharedPages, name: &[u8], inode: u64, size: u64) {
    keep(c, memory, (name, inode), size, true);
}

fn keep(c: &Context<'_>, memory: &SharedPages, (name, inode): (&[u8], u64), size: u64, huge: bool) {
    let credentials = &c.process.credentials;
    let _ = memory.file().set(Arc::new(Made {
        name: name.into(),
        inode,
        size: Arc::new(FileSize::new(size)),
        owner: (credentials.fsuid, credentials.fsgid),
        at: c.host.clock(ClockId::Realtime).map_or(0, i128::from),
        host: Arc::clone(c.shared_host),
        meter: c.mem.memory_meter(),
        huge,
        file: OnceLock::new(),
    }));
}

/// What a mapping of the caller's new shared anonymous memory keeps alive:
/// the keyrings of the credentials its file is made with (`f_cred`). An open
/// of the file through `map_files` has its own opener's, so they are not in
/// [`Made`], which that open keeps too.
pub(crate) fn owner(c: &Context<'_>) -> Arc<dyn std::any::Any + Send + Sync> {
    Arc::new(c.files.opener.keyrings())
}

/// Where the file of `memory` keeps its size, if it is one of these.
pub(crate) fn end(memory: &SharedPages) -> Option<Arc<FileSize>> {
    let made = memory.file().get()?.downcast_ref::<Made>()?;
    Some(Arc::clone(&made.size))
}

/// Lets `memory`, if it is one of these, end where its file does from now on,
/// so that an access past that is a bus error. Nothing reaches past it until
/// its file can be made shorter or a mapping of it goes further than the file.
pub(crate) fn ends(c: &Context<'_>, memory: &SharedPages) {
    if end(memory).is_some_and(|end| memory.end_at(end)) {
        for view in c
            .processes
            .pids()
            .into_iter()
            .filter_map(|pid| c.processes.view(pid))
        {
            view.group.memory_barrier();
        }
    }
}

/// [`ends`], for the memory mapped at `addr` that a mapping of `len` bytes
/// from the offset `from` there, or from `addr`'s own, goes past.
pub(crate) fn reaches(c: &Context<'_>, addr: u64, from: Option<u64>, len: u64) {
    let Some(memory) = c.mem.view().shared_pages(addr) else {
        return;
    };
    let from = from.or_else(|| c.mem.shared_offset(GuestAddr(addr)).map(|(_, at)| at));
    if let (Some(from), Some(size)) = (from, end(&memory))
        && from.saturating_add(len) > size.get()
    {
        ends(c, &memory);
    }
}

/// The file of `memory`, open for reading and writing as its maker has it;
/// `None` for memory that has none of these.
pub(crate) fn file(memory: SharedPages) -> Option<Memfd> {
    let slot = Arc::clone(memory.file().get()?);
    let made = slot.downcast_ref::<Made>()?;
    if made.file.get().is_none() {
        let file = MemoryFile::new(
            &made.host,
            (&made.name, made.inode),
            made.size.get(),
            made.owner,
            made.at,
        )
        .ok()?;
        // Another thread's may be there first.
        let _ = made.file.set(file);
    }
    let file = made.file.get()?;
    if made.huge {
        let segment = HugeMade::Segment(Arc::clone(&made.size), memory.id());
        return file.open_huge(segment).ok();
    }
    file.open(memory, 2).ok()
}

/// An open of such a file: its size, times, owner and the like are those of
/// `file`, an empty file of a tmpfs, and its bytes are in `memory`. A page
/// with no contents is a hole.
pub(crate) struct Contents {
    file: Arc<dyn FileHandle>,
    memory: SharedPages,
    /// Held while bytes go in at the position or the end.
    ends: Mutex<()>,
}

impl Contents {
    /// `file`, just opened with `flags`, over `memory`.
    pub(crate) fn of(
        file: Arc<dyn FileHandle>,
        memory: SharedPages,
        flags: u32,
    ) -> Arc<dyn FileHandle> {
        let contents = Self {
            file,
            memory,
            ends: Mutex::default(),
        };
        if flags & O_TRUNC != 0 {
            contents.resized(0);
        }
        Arc::new(contents)
    }
    /// The file has `size` bytes now: the mappings see its end, and zeros
    /// past it if it grows again.
    fn resized(&self, size: u64) {
        let end = end(&self.memory);
        let shrank = end.as_ref().is_some_and(|end| end.set(size));
        if shrank {
            self.memory.shortened();
        }
        self.memory.zero(size, u64::MAX);
        if let Some(end) = end.filter(|_| shrank) {
            end.count_shrink();
        }
    }
    fn size(&self) -> Result<u64, Errno> {
        Ok(self.file.stat()?.size)
    }
    /// Gives the pages of `[start, end)` contents, up to the first that the
    /// memory has no room for, and says where that is.
    fn fill(&self, start: u64, end: u64) -> Result<u64, Errno> {
        let meter = self
            .memory
            .file()
            .get()
            .and_then(|made| made.downcast_ref::<Made>())
            .and_then(|made| made.meter.clone());
        let mut key = start - start % PAGE_SIZE;
        while key < end {
            if let Err(error) = self.memory.fill(key, &[], meter.as_ref()) {
                return if key > start { Ok(key) } else { Err(error) };
            }
            key += PAGE_SIZE;
        }
        Ok(end)
    }
    fn write_from(&self, start: u64, buf: &[u8]) -> Result<usize, Errno> {
        if buf.is_empty() {
            return Ok(0);
        }
        let end = start
            .checked_add(buf.len() as u64)
            .filter(|&end| end <= i64::MAX as u64)
            .ok_or(EFBIG)?;
        let end = self.fill(start, end)?;
        let count = (end - start) as usize;
        self.memory.store(start, &buf[..count]);
        // Either makes the time it was last written now.
        self.file.truncate(self.size()?.max(end))?;
        if let Some(size) = self::end(&self.memory) {
            size.grow_to(end);
        }
        Ok(count)
    }
}

impl FileHandle for Contents {
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if !self.opened_to_read() {
            return Err(Errno::EBADF);
        }
        let _ends = self.ends.lock().unwrap_or_else(PoisonError::into_inner);
        let count = self.read_at(self.file.seek(0, 1)?, buf)?;
        self.file.seek(count as i64, 1)?;
        Ok(count)
    }
    fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        if !self.opened_to_write() {
            return Err(Errno::EBADF);
        }
        let _ends = self.ends.lock().unwrap_or_else(PoisonError::into_inner);
        let start = if self.flags() & O_APPEND != 0 {
            self.size()?
        } else {
            self.file.seek(0, 1)?
        };
        let count = self.write_from(start, buf)?;
        self.file.seek((start + count as u64) as i64, 0)?;
        Ok(count)
    }
    /// `SEEK_DATA` and `SEEK_HOLE` find pages with contents and without, as
    /// `shmem_file_llseek` does.
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        if !matches!(whence, 3 | 4) {
            return self.file.seek(offset, whence);
        }
        let size = self.size()?;
        let start = u64::try_from(offset)
            .ok()
            .filter(|&start| start < size)
            .ok_or(ENXIO)?;
        let keys = self.memory.keys_in(start - start % PAGE_SIZE, size);
        let found = if whence == 3 {
            keys.first().ok_or(ENXIO)?.max(&start).to_owned()
        } else {
            let mut hole = start - start % PAGE_SIZE;
            for key in keys {
                if key != hole {
                    break;
                }
                hole += PAGE_SIZE;
            }
            hole.max(start).min(size)
        };
        self.file.seek(found as i64, 0)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(FileStat {
            blocks: Some(self.memory.resident() * (PAGE_SIZE / 512)),
            ..self.file.stat()?
        })
    }
    fn truncate(&self, size: u64) -> Result<(), Errno> {
        self.file.truncate(size)?;
        self.resized(size);
        Ok(())
    }
    fn flock(&self, op: u32) -> Result<(), Errno> {
        self.file.flock(op)
    }
    fn flags(&self) -> u32 {
        self.file.flags()
    }
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.file.set_flags(flags)
    }
    fn with_xattrs(&self, f: &mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno> {
        self.file.with_xattrs(f)
    }
    fn with_attributes(&self, f: &mut dyn FnMut(&mut u32)) -> Result<(), Errno> {
        self.file.with_attributes(f)
    }
    fn cached_pages(&self, first: u64, last: u64) -> u64 {
        let start = first.saturating_mul(PAGE_SIZE);
        let end = last.saturating_add(1).saturating_mul(PAGE_SIZE);
        self.memory.keys_in(start, end).len() as u64
    }
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.file.set_mode(mode)
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        self.file.set_owner(uid, gid)
    }
    fn set_times(&self, atime: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        self.file.set_times(atime, mtime)
    }
    fn sync(&self) -> Result<(), Errno> {
        Ok(())
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let room = self.size()?.saturating_sub(offset);
        let count = usize::try_from(room).map_or(buf.len(), |room| room.min(buf.len()));
        self.memory.load(offset, &mut buf[..count]);
        Ok(count)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        if self.flags() & O_APPEND == 0 {
            return self.write_at_unappended(offset, buf);
        }
        let _ends = self.ends.lock().unwrap_or_else(PoisonError::into_inner);
        self.write_from(self.size()?, buf)
    }
    fn write_at_unappended(&self, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        if !self.opened_to_write() {
            return Err(Errno::EBADF);
        }
        self.write_from(offset, buf)
    }
    /// What a mapping stored is in the memory already.
    fn write_back(&self, _: u64, _: &[u8]) -> Result<(), Errno> {
        Ok(())
    }
    fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.memory.zero(offset, offset.saturating_add(len));
        // The time it was last written.
        self.file.truncate(self.size()?)
    }
    fn allocate(&self, offset: u64, len: u64) -> Result<(), Errno> {
        let end = offset.saturating_add(len);
        if self.fill(offset, end)? < end {
            return Err(Errno(28)); // ENOSPC
        }
        Ok(())
    }
}
