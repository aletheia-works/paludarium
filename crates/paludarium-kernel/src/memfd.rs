//! `memfd_create` and file seals. A memfd is the one file of its own
//! in-memory filesystem, which nothing else can reach, so it shows no links;
//! it is wrapped so that its seals (`F_ADD_SEALS`, `F_GET_SEALS`) restrict
//! writes, resizes and mode changes as Linux's tmpfs does. Opening it again
//! through `/proc/self/fd` gives a new handle on the same file and seals.
use crate::syscalls::Context;
use paludarium_host::{FileHandle, FileStat, HostFs};
use paludarium_mmu::SharedPages;
use paludarium_types::{Errno, GuestAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

const MFD_CLOEXEC: u32 = 0x01;
const MFD_ALLOW_SEALING: u32 = 0x02;
const MFD_HUGETLB: u32 = 0x04;
const MFD_NOEXEC_SEAL: u32 = 0x08;
const MFD_EXEC: u32 = 0x10;
/// The huge page size a `MFD_HUGETLB` call may encode in bits 26 to 31.
const MFD_HUGE_SIZES: u32 = 0x3f << 26;
/// NAME_MAX less the `memfd:` prefix Linux puts before the name.
const NAME_MAX: usize = 249;

pub(crate) const F_SEAL_SEAL: u32 = 0x01;
pub(crate) const F_SEAL_SHRINK: u32 = 0x02;
pub(crate) const F_SEAL_GROW: u32 = 0x04;
pub(crate) const F_SEAL_WRITE: u32 = 0x08;
pub(crate) const F_SEAL_FUTURE_WRITE: u32 = 0x10;
/// What `generic_perform_write` asks tmpfs's `write_begin` for at a time, the
/// largest folio of x86-64: 2 MiB, as Linux master lets every shmem file have
/// large folios (eb92d97f7e). In 7.0 it is a page.
const WRITE_PIECE: u64 = 2 << 20;
pub(crate) const F_SEAL_EXEC: u32 = 0x20;
/// Memfds share a device of their own, as Linux's live on its internal
/// tmpfs mount.
pub(crate) const DEVICE: u64 = crate::files::Internal::Shmem.device();
/// `memfd_secret` files are on secretmem's own mount.
pub(crate) const SECRET_DEVICE: u64 = crate::files::Internal::Secretmem.device();
/// `MFD_HUGETLB` files are on hugetlbfs's own mount.
pub(crate) const HUGE_DEVICE: u64 = crate::files::Internal::Hugetlbfs.device();
/// hugetlbfs's `statfs` type, `HUGETLBFS_MAGIC`.
pub(crate) const HUGETLBFS_MAGIC: u64 = 0x9584_58f6;
/// The device of `memfd`'s file system: [`SECRET_DEVICE`] for a
/// `memfd_secret` file, [`HUGE_DEVICE`] for a `MFD_HUGETLB` one, else
/// [`DEVICE`].
pub(crate) fn device(memfd: &Memfd) -> u64 {
    if memfd.secret {
        SECRET_DEVICE
    } else if memfd.huge.is_some() {
        HUGE_DEVICE
    } else {
        DEVICE
    }
}
/// Where a memfd's file lives in its own filesystem.
const PATH: &[u8] = b"/memfd";
/// The file system of a memfd's own, whose files take their times from the
/// realtime clock, as those of the kernel's own tmpfs mount do.
fn own_file_system(c: &Context<'_>) -> paludarium_vfs::MemFs {
    let host = Arc::clone(c.shared_host);
    paludarium_vfs::MemFs::with_clock(Arc::new(move || {
        host.clock(paludarium_host::ClockId::Realtime)
    }))
}

pub(crate) struct Memfd {
    file: Arc<dyn FileHandle>,
    fs: Arc<paludarium_vfs::MemFs>,
    inode: u64,
    seals: Arc<AtomicU32>,
    /// Held while seals are added and while a shared mapping is made, so
    /// that a mapping that may write and `F_SEAL_WRITE` cannot pass each
    /// other, as Linux's inode lock and `i_mmap_writable` keep them apart.
    sealing: Arc<Mutex<()>>,
    /// Held for each write, which it keeps whole against the others
    /// (Linux's `i_rwsem`): every description of the file shares it.
    writing: Arc<Mutex<()>>,
    /// This description's `f_pos_lock` ([`FileHandle::position_lock`]).
    position: Mutex<()>,
    name: Arc<[u8]>,
    /// A `memfd_secret` file ([`memfd_secret`]): no reads or writes, a
    /// size set once, shared mappings only, and its own name.
    secret: bool,
    /// What a secret file's pages charge its creator ([`SecretCharge`]).
    charge: Option<Arc<SecretCharge>>,
    /// For a `MFD_HUGETLB` file, a hugetlbfs file of an empty pool: how
    /// many of its mappings may write it, which `F_SEAL_WRITE` waits for.
    /// It has no `write_iter`, a size of whole huge pages, and no page to
    /// allocate or fault in.
    huge: Option<Arc<AtomicUsize>>,
    /// For the file of shared memory that no `memfd_create` made
    /// ([`crate::shared_memory`]), the memory, which its bytes are.
    memory: Option<SharedPages>,
    /// For the file of huge pages that no `memfd_create` made
    /// ([`MemoryFile::open_huge`]), what it has of its own.
    huge_made: Option<HugeMade>,
}
/// The file of huge pages that `mmap` or `shmget` made.
#[derive(Clone)]
pub(crate) enum HugeMade {
    Anonymous,
    /// A System V segment's, whose mappings reserve no page, as `shmget` did
    /// for them (`S_PRIVATE`): where the segment keeps its size, and the
    /// memory's own number, as its inode's may be another segment's too.
    Segment(Arc<paludarium_mmu::FileSize>, u64),
}
/// The file of shared memory, which its mappings' links in `map_files` open:
/// a file of the kernel's own tmpfs as a memfd is, and sealed against seals
/// as every such file not made to take them. The memory's bytes are the
/// file's, so what is here is the rest of it.
pub(crate) struct MemoryFile {
    fs: Arc<paludarium_vfs::MemFs>,
    writing: Arc<Mutex<()>>,
    name: Arc<[u8]>,
    inode: u64,
}
impl MemoryFile {
    /// One of `size` bytes, made at `made` by `owner` (a user and a group),
    /// named `name` (` (deleted)` left out) and numbered `inode`.
    pub(crate) fn new(
        host: &Arc<dyn paludarium_host::Host>,
        (name, inode): (&[u8], u64),
        size: u64,
        (uid, gid): (u32, u32),
        made: i128,
    ) -> Result<Self, Errno> {
        let clock = Arc::clone(host);
        let fs = paludarium_vfs::MemFs::with_clock(Arc::new(move || {
            clock.clock(paludarium_host::ClockId::Realtime)
        }));
        let file = fs.open(PATH, 0o102, 0o777)?;
        file.set_owner(Some(uid), Some(gid))?;
        file.truncate(size)?;
        file.set_times(None, Some(made))?;
        Ok(Self {
            fs: Arc::new(fs),
            writing: Arc::default(),
            name: name.into(),
            inode,
        })
    }
    /// An open of it over its `memory`, with `flags`.
    pub(crate) fn open(&self, memory: SharedPages, flags: u32) -> Result<Memfd, Errno> {
        Ok(Memfd {
            file: opened(&self.fs, Some(&memory), flags)?,
            fs: Arc::clone(&self.fs),
            inode: self.inode,
            seals: Arc::new(AtomicU32::new(F_SEAL_SEAL)),
            sealing: Arc::default(),
            writing: Arc::clone(&self.writing),
            position: Mutex::default(),
            name: Arc::clone(&self.name),
            secret: false,
            charge: None,
            huge: None,
            memory: Some(memory),
            huge_made: None,
        })
    }
    /// An open of it, on hugetlbfs, for reading and writing.
    pub(crate) fn open_huge(&self, made: HugeMade) -> Result<Memfd, Errno> {
        Ok(Memfd {
            file: opened(&self.fs, None, 2)?,
            fs: Arc::clone(&self.fs),
            inode: self.inode,
            seals: Arc::new(AtomicU32::new(F_SEAL_SEAL)),
            sealing: Arc::default(),
            writing: Arc::clone(&self.writing),
            position: Mutex::default(),
            name: Arc::clone(&self.name),
            secret: false,
            charge: None,
            huge: Some(Arc::default()),
            memory: None,
            huge_made: Some(made),
        })
    }
}
/// The file of `fs` opened with `flags`, its bytes in `memory` if they are
/// there.
fn opened(
    fs: &paludarium_vfs::MemFs,
    memory: Option<&SharedPages>,
    flags: u32,
) -> Result<Arc<dyn FileHandle>, Errno> {
    let file = fs.open(PATH, flags & !0o300 | 0o100000, 0)?;
    Ok(match memory {
        Some(memory) => crate::shared_memory::Contents::of(file, memory.clone(), flags),
        None => file,
    })
}
/// secretmem's `statfs` type, `SECRETMEM_MAGIC`.
pub(crate) const SECRETMEM_MAGIC: u64 = 0x5345_434d;
impl Memfd {
    /// Whether it is a `memfd_secret` file.
    pub(crate) fn is_secret(&self) -> bool {
        self.secret
    }
    /// Whether it is a `MFD_HUGETLB` file, on hugetlbfs.
    pub(crate) fn is_huge(&self) -> bool {
        self.huge.is_some()
    }
    /// Counts a mapping of a `MFD_HUGETLB` file that may write it until
    /// what is returned is dropped, as Linux's `i_mmap_writable` does.
    pub(crate) fn writable_mapping(&self) -> Option<WritableMapping> {
        self.huge.as_ref().map(|count| {
            count.fetch_add(1, Ordering::SeqCst);
            WritableMapping(Arc::clone(count))
        })
    }
    /// Whether a mapping of a `MFD_HUGETLB` file may write it.
    pub(crate) fn huge_mapped_writable(&self) -> bool {
        self.huge
            .as_ref()
            .is_some_and(|count| count.load(Ordering::SeqCst) != 0)
    }
    /// A mapping of a `MFD_HUGETLB` file that may write raises its size to
    /// `end` (`hugetlbfs_file_mmap_prepare`), whatever its seals.
    pub(crate) fn extend_to(&self, end: u64) -> Result<(), Errno> {
        if self.file.stat()?.size < end {
            self.resize(end)?;
        }
        Ok(())
    }
    /// Its file has `size` bytes now, and so does the segment of huge pages
    /// it is.
    fn resize(&self, size: u64) -> Result<(), Errno> {
        self.file.truncate(size)?;
        if let Some(HugeMade::Segment(end, _)) = &self.huge_made {
            end.set(size);
        }
        Ok(())
    }
    /// The name `/proc/self/maps` shows for a mapping of it: its path, which
    /// a secret file shows ` (deleted)` though it has a link, as every
    /// pseudo file's `simple_dname` does.
    pub(crate) fn mapped_name(&self) -> Vec<u8> {
        if self.secret {
            self.link_target()
        } else {
            self.path()
        }
    }
    /// What `/proc/self/fd` shows for it: `/memfd:<name> (deleted)`.
    pub(crate) fn link_target(&self) -> Vec<u8> {
        [&self.path()[..], b" (deleted)"].concat()
    }
    /// What tells its page cache from any other file's: its device and
    /// inode, or for shared memory's file, whose inode number may be another
    /// file's too (a System V segment's is its ID, in each IPC namespace),
    /// the memory.
    pub(crate) fn key(&self) -> (u64, u64) {
        match (&self.memory, &self.huge_made) {
            (Some(memory), _) => (u64::MAX, memory.id()),
            (_, Some(HugeMade::Segment(_, id))) => (u64::MAX, *id),
            _ => (device(self), self.inode),
        }
    }
    /// For shared memory's file, the memory, with the device and inode its
    /// mappings show in `/proc/<pid>/maps`.
    pub(crate) fn memory(&self) -> Option<(SharedPages, (u64, u64))> {
        let memory = self.memory.clone()?;
        Some((memory, (crate::shared_memory::MAPS_DEVICE, self.inode)))
    }
    /// Whether it is the file of a System V segment or of shared anonymous
    /// memory, whose mappings may have been made by an open of their own.
    pub(crate) fn is_shared_memory(&self) -> bool {
        self.memory.is_some() || self.is_huge_segment()
    }
    /// Whether it is the file of a System V segment of huge pages.
    pub(crate) fn is_huge_segment(&self) -> bool {
        matches!(self.huge_made, Some(HugeMade::Segment(..)))
    }
    /// Its path, `/memfd:<name>`, which no name links, or that of memory no
    /// `memfd_create` made (`/dev/zero`, `/SYSV<key>`, `/anon_hugepage`).
    pub(crate) fn path(&self) -> Vec<u8> {
        if self.memory.is_some() || self.huge_made.is_some() {
            return self.name.to_vec();
        }
        if self.secret {
            return b"/secretmem".to_vec();
        }
        [b"/memfd:", &self.name[..]].concat()
    }
    /// A new handle on the same file, as opening `/proc/self/fd/<n>` gives:
    /// with the new access mode and flags (`O_CREAT` and `O_EXCL` do nothing
    /// to an existing file). `O_TRUNC` empties it whatever the access mode,
    /// as Linux's open does, unless `F_SEAL_SHRINK` keeps a non-empty file.
    /// A secret file's inode has no open of its own (`no_open`, `ENXIO`).
    pub(crate) fn reopen(&self, flags: u32) -> Result<Arc<Self>, Errno> {
        if self.secret {
            return Err(Errno(6)); // ENXIO
        }
        if flags & 0o1000 != 0 && self.seals() & F_SEAL_SHRINK != 0 && self.file.stat()?.size > 0 {
            return Err(Errno::EPERM);
        }
        let file = opened(&self.fs, self.memory.as_ref(), flags)?;
        if flags & 0o1000 != 0
            && let Some(HugeMade::Segment(end, _)) = &self.huge_made
        {
            end.set(0);
        }
        Ok(Arc::new(Self {
            file,
            fs: Arc::clone(&self.fs),
            inode: self.inode,
            seals: Arc::clone(&self.seals),
            sealing: Arc::clone(&self.sealing),
            writing: Arc::clone(&self.writing),
            position: Mutex::default(),
            name: Arc::clone(&self.name),
            secret: false,
            charge: None,
            huge: self.huge.clone(),
            memory: self.memory.clone(),
            huge_made: self.huge_made.clone(),
        }))
    }
    pub(crate) fn seals(&self) -> u32 {
        self.seals.load(Ordering::SeqCst)
    }
    /// Keeps seals from being added while a shared mapping is made.
    pub(crate) fn lock_seals(&self) -> MutexGuard<'_, ()> {
        self.sealing.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// `F_ADD_SEALS` through a descriptor open for writing or not, in the
    /// order of Linux's memfd_add_seals. `F_SEAL_EXEC` on a file with an
    /// execute bit also seals writes and the size, so that it stays W^X.
    /// Then sealing writes is refused (`EBUSY`) while a shared mapping that
    /// may write shows the file, which `mapped_writable` tells with no
    /// mapping being made meanwhile.
    pub(crate) fn add_seals(
        &self,
        writable: bool,
        seals: u32,
        mapped_writable: impl FnOnce() -> bool,
    ) -> Result<(), Errno> {
        if !writable {
            return Err(Errno::EPERM);
        }
        if seals & !0x3f != 0 {
            return Err(Errno::EINVAL);
        }
        let _sealing = self.lock_seals();
        let current = self.seals();
        if current & F_SEAL_SEAL != 0 {
            return Err(Errno::EPERM);
        }
        let mut seals = seals;
        if seals & F_SEAL_EXEC != 0 && self.file.stat()?.mode & 0o111 != 0 {
            seals |= F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;
        }
        if seals & F_SEAL_WRITE != 0 && current & F_SEAL_WRITE == 0 && mapped_writable() {
            return Err(Errno(16)); // EBUSY
        }
        self.seals
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                (current & F_SEAL_SEAL == 0).then_some(current | seals)
            })
            .map(|_| ())
            .map_err(|_| Errno::EPERM)
    }
    /// `F_SEAL_GROW` on `fallocate` to `end`, which tmpfs checks even with
    /// `FALLOC_FL_KEEP_SIZE`.
    pub(crate) fn check_allocate(&self, end: u64) -> Result<(), Errno> {
        if self.seals() & F_SEAL_GROW != 0 && end > self.file.stat()?.size {
            return Err(Errno::EPERM);
        }
        Ok(())
    }
    /// How much of a `len`-byte write at `start` the seals let through, as
    /// tmpfs's write_begin: none with a write seal, and with `F_SEAL_GROW`
    /// the pieces that end within the file, since Linux writes up to the
    /// largest folio ([`WRITE_PIECE`]) at a time and stops at the first
    /// piece that would grow it.
    fn writable(&self, start: u64, len: usize) -> Result<usize, Errno> {
        if len == 0 {
            return Ok(0);
        }
        let seals = self.seals();
        if seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
            return Err(Errno::EPERM);
        }
        let end = start.saturating_add(len as u64);
        if seals & F_SEAL_GROW == 0 {
            return Ok(len);
        }
        let size = self.file.stat()?.size;
        if end <= size {
            return Ok(len);
        }
        match (size / WRITE_PIECE * WRITE_PIECE).checked_sub(start) {
            Some(room) if room > 0 => Ok(room as usize),
            _ => Err(Errno::EPERM),
        }
    }
}
impl FileHandle for Memfd {
    fn operations(&self) -> paludarium_host::Operations {
        if self.is_secret() {
            paludarium_host::Operations::Neither
        } else if self.is_huge() {
            paludarium_host::Operations::Read
        } else {
            paludarium_host::Operations::Both
        }
    }
    fn write_lock(&self) -> Option<Arc<Mutex<()>>> {
        Some(Arc::clone(&self.writing))
    }
    fn position_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.position)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    /// A secret file has no `read_iter` (`FMODE_CAN_READ`, `EINVAL`), and
    /// the same for writes.
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if self.secret {
            return Err(Errno::EINVAL);
        }
        self.file.read(buf)
    }
    /// Nor does hugetlbfs have a `write_iter`.
    fn write(&self, buf: &[u8]) -> Result<usize, Errno> {
        if self.secret || self.huge.is_some() {
            return Err(Errno::EINVAL);
        }
        let start = if self.flags() & 0o2000 != 0 {
            self.file.stat()?.size
        } else {
            self.file.seek(0, 1)?
        };
        let count = self.writable(start, buf.len())?;
        self.file.write(&buf[..count])
    }
    /// A secret file has no `llseek` (`FMODE_LSEEK`, `ESPIPE`).
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        if self.secret {
            return Err(Errno::ESPIPE);
        }
        self.file.seek(offset, whence)
    }
    /// A memfd has no link; a secret file's anonymous inode has one, and
    /// counts no blocks.
    fn stat(&self) -> Result<FileStat, Errno> {
        let stat = self.file.stat()?;
        Ok(FileStat {
            inode: self.inode,
            links: u64::from(self.secret),
            blocks: if self.secret || self.huge.is_some() {
                Some(0)
            } else {
                stat.blocks
            },
            ..stat
        })
    }
    /// A secret file's size is set once: `secretmem_setattr` refuses any
    /// other once it has one (`EINVAL`). A hugetlbfs file's is whole huge
    /// pages (`hugetlbfs_setattr`, `EINVAL`), before its seals.
    fn truncate(&self, size: u64) -> Result<(), Errno> {
        let old = self.file.stat()?.size;
        if self.secret && old != 0
            || self.huge.is_some() && !size.is_multiple_of(crate::hugetlb::HUGE_PAGE)
        {
            return Err(Errno::EINVAL);
        }
        let seals = self.seals();
        if (size < old && seals & F_SEAL_SHRINK != 0) || (size > old && seals & F_SEAL_GROW != 0) {
            return Err(Errno::EPERM);
        }
        self.resize(size)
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
    /// A memfd is a tmpfs file, with tmpfs's inode flags.
    fn with_attributes(&self, f: &mut dyn FnMut(&mut u32)) -> Result<(), Errno> {
        self.file.with_attributes(f)
    }
    /// A memfd keeps the extended attributes of a tmpfs file, of every
    /// namespace tmpfs has, without the space limit a mounted tmpfs puts on
    /// them, as the kernel's own mount has none. A secret file and a
    /// hugetlbfs one keep none (`EOPNOTSUPP`).
    fn with_xattrs(&self, f: &mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno> {
        if self.secret || self.huge.is_some() {
            return Err(Errno::EOPNOTSUPP);
        }
        self.file.with_xattrs(f)
    }
    fn reopens(&self) -> bool {
        true
    }
    /// [`Memfd::reopen`], for the calls that open the file again through
    /// its link in `/proc/self/fd`, as `truncate` does.
    fn reopen(&self, flags: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        Ok(Memfd::reopen(self, flags)?)
    }
    fn cached_pages(&self, first: u64, last: u64) -> u64 {
        self.file.cached_pages(first, last)
    }
    fn dirty_page(&self, index: u64) -> bool {
        self.file.dirty_page(index)
    }
    /// A memfd is shmem's, unless it is secret or on hugetlbfs.
    fn shmem_pages(&self) -> bool {
        !self.secret && self.huge.is_none()
    }
    /// `F_SEAL_EXEC` keeps the execute bits as they are.
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        if self.seals() & F_SEAL_EXEC != 0 && (self.file.stat()?.mode ^ mode) & 0o111 != 0 {
            return Err(Errno::EPERM);
        }
        self.file.set_mode(mode)
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        self.file.set_owner(uid, gid)
    }
    fn set_times(&self, atime: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        self.file.set_times(atime, mtime)
    }
    /// A memfd is shmem's, which a tmpfs is, unless it is secret or on
    /// hugetlbfs.
    fn file_system(&self) -> Option<u64> {
        Some(if self.secret {
            SECRETMEM_MAGIC
        } else if self.huge.is_some() {
            HUGETLBFS_MAGIC
        } else {
            0x0102_1994
        })
    }
    /// A secret file has no `fsync` (`EINVAL`).
    fn sync(&self) -> Result<(), Errno> {
        if self.secret {
            return Err(Errno::EINVAL);
        }
        self.file.sync()
    }
    /// For the guest's `pread` and the like; a mapping of a secret file
    /// reads its pages from [`pages_source`].
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        if self.secret {
            return Err(Errno::EINVAL);
        }
        self.file.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        if self.secret || self.huge.is_some() {
            return Err(Errno::EINVAL);
        }
        let start = if self.flags() & 0o2000 != 0 {
            self.file.stat()?.size
        } else {
            offset
        };
        let count = self.writable(start, buf.len())?;
        self.file.write_at(offset, &buf[..count])
    }
    fn write_at_unappended(&self, offset: u64, buf: &[u8]) -> Result<usize, Errno> {
        if self.secret || self.huge.is_some() {
            return Err(Errno::EINVAL);
        }
        let count = self.writable(offset, buf.len())?;
        self.file.write_at_unappended(offset, &buf[..count])
    }
    /// A secret file has no `fallocate` (`EOPNOTSUPP`). A hugetlbfs file
    /// has no page to allocate from an empty pool (`alloc_hugetlb_folio`,
    /// `ENOSPC`).
    fn allocate(&self, offset: u64, len: u64) -> Result<(), Errno> {
        if self.secret {
            return Err(Errno::EOPNOTSUPP);
        }
        if self.huge.is_some() {
            return Err(Errno::ENOSPC);
        }
        self.file.allocate(offset, len)
    }
    fn huge_placement(&self) -> bool {
        self.file.huge_placement()
    }
    fn charge(&self, offset: u64, len: u64) -> Result<(), Errno> {
        self.file.charge(offset, len)
    }
    fn uncharge(&self, offset: u64, len: u64) {
        self.file.uncharge(offset, len);
    }
    fn fault(&self, offset: u64, order: u8, advised: Option<bool>) -> Result<(), Errno> {
        self.file.fault(offset, order, advised)
    }
    /// A shared mapping's pages reach the file whatever the seals, as the
    /// mapping existed before them or was made read-only by them.
    fn write_back(&self, offset: u64, buf: &[u8]) -> Result<(), Errno> {
        self.file.write_back(offset, buf)
    }
    /// A write seal refuses any hole, in a hugetlbfs file too, whose
    /// `hugetlbfs_punch_hole` asks before it rounds the range to whole huge
    /// pages; with no page held, what it would zero is zeros already.
    fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno> {
        if self.secret {
            return Err(Errno::EOPNOTSUPP);
        }
        if self.seals() & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
            return Err(Errno::EPERM);
        }
        self.file.zero_range(offset, len)
    }
}

/// `memfd_create(name, flags)`, in the order of Linux's: the flags, then
/// the name (at most 249 bytes, `EINVAL`). With `vm.memfd_noexec` at its
/// default of 0, a call without `MFD_EXEC` or `MFD_NOEXEC_SEAL` gets an
/// executable file. `MFD_HUGETLB` makes a file on hugetlbfs, of 2 MiB
/// pages, the default and only size (another is `ENODEV`,
/// `hugetlb_file_setup`).
pub(crate) fn memfd_create(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    let flags = a[1] as u32;
    let known = MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_HUGETLB | MFD_NOEXEC_SEAL | MFD_EXEC;
    let allowed = if flags & MFD_HUGETLB != 0 {
        known | MFD_HUGE_SIZES
    } else {
        known
    };
    if flags & !allowed != 0 || flags & (MFD_EXEC | MFD_NOEXEC_SEAL) == MFD_EXEC | MFD_NOEXEC_SEAL {
        return Err(Errno::EINVAL);
    }
    let mut name = Vec::new();
    loop {
        let mut byte = [0];
        c.mem
            .read(GuestAddr(a[0].wrapping_add(name.len() as u64)), &mut byte)
            .map_err(|_| Errno::EFAULT)?;
        if byte[0] == 0 {
            break;
        }
        name.push(byte[0]);
        if name.len() > NAME_MAX {
            return Err(Errno::EINVAL);
        }
    }
    if flags & MFD_HUGETLB != 0 && !matches!((flags & MFD_HUGE_SIZES) >> 26, 0 | 21) {
        return Err(Errno(19)); // ENODEV
    }
    let huge = flags & MFD_HUGETLB != 0;
    let fs = Arc::new(own_file_system(c));
    // A shmem file's pages are charged as they are taken
    // (`shmem_acct_blocks`); hugetlbfs's are reserved apart.
    if !huge {
        fs.set_account(crate::shmem_account::ShmemBlocks::new(
            &c.processes.shmem_charges,
        ));
    }
    let mode = if flags & MFD_NOEXEC_SEAL != 0 {
        0o666
    } else {
        0o777
    };
    drop(fs.open(PATH, 0o102, mode)?);
    // Opened again without O_CREAT, so that F_GETFL shows O_RDWR | O_LARGEFILE.
    let file = fs.open(PATH, 0o100002, 0)?;
    // Its inode belongs to the thread's filesystem IDs, as `shmem_get_inode`
    // gives it.
    let credentials = &c.process.credentials;
    file.set_owner(Some(credentials.fsuid), Some(credentials.fsgid))?;
    let seals = if flags & MFD_NOEXEC_SEAL != 0 {
        F_SEAL_EXEC
    } else if flags & MFD_ALLOW_SEALING != 0 {
        0
    } else {
        F_SEAL_SEAL
    };
    let inode = crate::files::anonymous_inode();
    // No name links it: its watches hear `IN_DELETE_SELF` once nothing
    // holds it, as the inode's eviction tells them.
    c.files
        .caches
        .notify
        .unlinked_from_start((if huge { HUGE_DEVICE } else { DEVICE }, inode));
    let memfd = Arc::new(Memfd {
        file,
        fs,
        inode,
        seals: Arc::new(AtomicU32::new(seals)),
        sealing: Arc::default(),
        writing: Arc::default(),
        position: Mutex::default(),
        name: name.into(),
        secret: false,
        charge: None,
        huge: huge.then(Arc::default),
        memory: None,
        huge_made: None,
    });
    let device = device(&memfd);
    let file =
        crate::page_cache::CoherentFile::with_device(memfd, Arc::clone(&c.files.caches), device);
    let fd = c
        .files
        .install(Arc::new(file), flags & MFD_CLOEXEC != 0, c.group.nofile())?;
    Ok(u64::from(fd))
}

/// A mapping that may write a `MFD_HUGETLB` file ([`Memfd::writable_mapping`]).
pub(crate) struct WritableMapping(Arc<AtomicUsize>);
impl Drop for WritableMapping {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

thread_local! {
    /// The RLIMIT_MEMLOCK soft limit of the process whose thread this host
    /// thread runs, as of its last system call ([`enter`]). Every guest
    /// thread has a host worker of its own (a Web Worker in WebAssembly),
    /// so the limit is never another thread's.
    static MEMLOCK: std::cell::RefCell<Option<Arc<AtomicU64>>> = const { std::cell::RefCell::new(None) };
}

/// Records, as a system call starts, the RLIMIT_MEMLOCK of the process
/// whose thread runs on this host thread: the limit a fault of a secret
/// page counts against, as Linux's `rlimit` reads the faulting task's.
pub(crate) fn enter(memlock: &Arc<AtomicU64>) {
    MEMLOCK.with(|current| {
        let mut current = current.borrow_mut();
        if !current
            .as_ref()
            .is_some_and(|known| Arc::ptr_eq(known, memlock))
        {
            *current = Some(Arc::clone(memlock));
        }
    });
}

/// The host thread runs no guest thread any more ([`crate::end_host_thread`]).
pub(crate) fn leave() {
    MEMLOCK.with(|current| current.borrow_mut().take());
}

/// The `memfd_secret` pages each user has, by kernel user ID: Linux's
/// `locked_vm` of the `user_struct`, for the whole machine.
#[derive(Default)]
pub(crate) struct SecretPages(Mutex<std::collections::BTreeMap<u32, u64>>);

impl SecretPages {
    /// Charges `user` with `pages` more if that keeps it within `limit`
    /// pages, as io_uring's `__io_account_mem` does for its registered
    /// buffers.
    pub(crate) fn charge(&self, user: u32, pages: u64, limit: u64) -> bool {
        let mut users = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let held = users.entry(user).or_default();
        if held.saturating_add(pages) > limit {
            return false;
        }
        *held += pages;
        true
    }
    /// Takes `pages` off what `user` is charged with.
    pub(crate) fn release(&self, user: u32, pages: u64) {
        let mut users = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = users.get_mut(&user) {
            *held = held.saturating_sub(pages);
        }
    }
}

/// What a secret file's pages charge: the user who made it, for each page
/// a fault brought in, until the file goes (Linux's
/// `secretmem_inode_state`). A fault past the faulting process's
/// RLIMIT_MEMLOCK, which the creator's stands for until that process makes
/// a system call, is refused (`SIGBUS`); `CAP_IPC_LOCK` gives no room.
pub(crate) struct SecretCharge {
    pages: Arc<SecretPages>,
    user: u32,
    creator: Arc<AtomicU64>,
    /// The offsets of the pages charged.
    charged: Mutex<std::collections::BTreeSet<u64>>,
}

impl SecretCharge {
    /// Whether the page at `offset` is in the file: charged before, or
    /// charged now if the user's pages stay within the limit
    /// (`__secretmem_account_pages`).
    pub(crate) fn admit(&self, offset: u64) -> bool {
        let page = offset & !4095;
        // The file's own lock, then the machine's: `Drop` takes only the
        // machine's, so the order never inverts.
        let mut charged = self.charged.lock().unwrap_or_else(PoisonError::into_inner);
        if charged.contains(&page) {
            return true;
        }
        let limit = MEMLOCK
            .with(|current| {
                current
                    .borrow()
                    .as_ref()
                    .map(|limit| limit.load(Ordering::SeqCst))
            })
            .unwrap_or_else(|| self.creator.load(Ordering::SeqCst))
            / 4096;
        let mut users = self.pages.0.lock().unwrap_or_else(PoisonError::into_inner);
        let held = users.entry(self.user).or_default();
        if *held + 1 > limit {
            return false;
        }
        *held += 1;
        charged.insert(page);
        true
    }
}

impl Drop for SecretCharge {
    /// The file goes: its pages no longer count (`secretmem_unaccount_all_folios`).
    fn drop(&mut self) {
        let count = self
            .charged
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .len() as u64;
        let mut users = self.pages.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = users.get_mut(&self.user) {
            *held = held.saturating_sub(count);
        }
    }
}

/// How much of a `len`-byte write at `start` the seals of `file` let
/// through ([`Memfd::writable`]): all of it for any other file.
pub(crate) fn admitted(file: &Arc<dyn FileHandle>, start: u64, len: usize) -> Result<usize, Errno> {
    match file
        .as_any()
        .and_then(|any| any.downcast_ref::<Memfd>())
        .filter(|memfd| !memfd.secret && memfd.huge.is_none())
    {
        Some(memfd) => memfd.writable(start, len),
        None => Ok(len),
    }
}

/// Whether `file` is a memfd with `F_SEAL_GROW`, which a copy into it meets
/// a pipeful at a time.
pub(crate) fn growth_sealed(file: &Arc<dyn FileHandle>) -> bool {
    file.as_any()
        .and_then(|any| any.downcast_ref::<Memfd>())
        .is_some_and(|memfd| memfd.seals() & F_SEAL_GROW != 0)
}

/// What a secret file's pages charge, for the mapping of `file` to take
/// its faults from; `None` for any other file.
pub(crate) fn secret_charge(file: &Arc<dyn FileHandle>) -> Option<Arc<SecretCharge>> {
    file.as_any()
        .and_then(|any| any.downcast_ref::<Memfd>())
        .and_then(|memfd| memfd.charge.clone())
}

/// What a mapping of `file` reads its pages from and writes them back to:
/// for a secret file the file itself, which the guest may not read or
/// write; else `file`.
pub(crate) fn pages_source(file: &Arc<dyn FileHandle>) -> Arc<dyn FileHandle> {
    match file
        .as_any()
        .and_then(|any| any.downcast_ref::<Memfd>())
        .filter(|memfd| memfd.secret)
    {
        Some(memfd) => Arc::clone(&memfd.file),
        None => Arc::clone(file),
    }
}

/// `memfd_secret(flags)`, as Linux's on x86-64, where secretmem is enabled:
/// `O_CLOEXEC` is the only flag (`EINVAL`). The file is a regular file of
/// size 0 and mode 0600, owned by the thread's filesystem IDs, open for
/// reading and writing, on a pseudo filesystem of its own
/// ([`SECRETMEM_MAGIC`]). Its size can be set once, by `ftruncate`, and it
/// can only be mapped shared; it cannot be read, written, sought, synced,
/// allocated, sealed or opened again ([`Memfd`]'s refusals).
pub(crate) fn memfd_secret(c: &mut Context<'_>, a: [u64; 6]) -> Result<u64, Errno> {
    const O_CLOEXEC: u32 = 0o2000000;
    let flags = a[0] as u32;
    if flags & !O_CLOEXEC != 0 {
        return Err(Errno::EINVAL);
    }
    let fs = Arc::new(own_file_system(c));
    drop(fs.open(PATH, 0o102, 0o600)?);
    let file = fs.open(PATH, 0o100002, 0)?;
    let credentials = &c.process.credentials;
    file.set_owner(Some(credentials.fsuid), Some(credentials.fsgid))?;
    let inode = crate::files::anonymous_inode();
    let charge = Arc::new(SecretCharge {
        pages: Arc::clone(&c.processes.secret_pages),
        user: credentials.uid,
        creator: Arc::clone(c.group.memlock()),
        charged: Mutex::default(),
    });
    let secret = Arc::new(Memfd {
        file,
        fs,
        inode,
        seals: Arc::new(AtomicU32::new(F_SEAL_SEAL)),
        sealing: Arc::default(),
        writing: Arc::default(),
        position: Mutex::default(),
        name: Arc::from(&b"secretmem"[..]),
        secret: true,
        charge: Some(charge),
        huge: None,
        memory: None,
        huge_made: None,
    });
    let file = crate::page_cache::CoherentFile::with_device(
        secret,
        Arc::clone(&c.files.caches),
        SECRET_DEVICE,
    );
    let fd = c
        .files
        .install(Arc::new(file), flags & O_CLOEXEC != 0, c.group.nofile())?;
    Ok(u64::from(fd))
}
