use crate::*;
pub(super) struct MemFile {
    pub(super) tree: Arc<Mutex<Tree>>,
    pub(super) node: Arc<Mutex<Node>>,
    pub(super) inode: u64,
    pub(super) owner: u64,
    pub(super) state: Mutex<(u64, u32)>,
}
impl Drop for MemFile {
    fn drop(&mut self) {
        lock(&self.node).locks.remove(&self.owner);
    }
}
impl FileHandle for MemFile {
    fn refuses_past_end(&self) -> bool {
        true
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn reopens(&self) -> bool {
        true
    }
    /// A new handle on the same node, checked as [`HostFs::open`] checks an
    /// existing file.
    fn reopen(&self, flags: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        let mut t = lock(&self.tree);
        let mut n = lock(&self.node);
        // The kernel does not open the pipe of a FIFO held by `O_PATH` alone
        // (as being implemented in docs/guide/limitations.md): it gets a
        // handle of the node, once it is known to be no directory.
        if n.mode & 0o170000 != 0o010000 || flags & 65536 != 0 {
            n.opened(flags)?;
        }
        drop(n);
        let owner = t.owner;
        t.owner += 1;
        Ok(Arc::new(MemFile {
            tree: Arc::clone(&self.tree),
            node: Arc::clone(&self.node),
            inode: self.inode,
            owner,
            state: Mutex::new((0, flags)),
        }))
    }
    fn guest_path_hint(&self) -> Option<Vec<u8>> {
        let t = lock(&self.tree);
        let mut q = VecDeque::from([(1, b"/".to_vec())]);
        while let Some((id, p)) = q.pop_front() {
            if id == self.inode {
                return Some(p);
            }
            if let Kind::Dir(children) = &lock(&*t.node(id).ok()?).kind {
                for (name, id) in children {
                    let mut next = p.clone();
                    if next.last() != Some(&b'/') {
                        next.push(b'/')
                    }
                    next.extend_from_slice(name);
                    q.push_back((*id, next));
                }
            }
        }
        None
    }
    fn read(&self, b: &mut [u8]) -> Result<usize, Errno> {
        let mut s = lock(&self.state);
        if !paludarium_host::fs::lets_read(s.1) {
            return Err(Errno::EBADF);
        }
        let n = lock(&self.node);
        let Kind::File(contents) = &n.kind else {
            return Err(Errno::EISDIR);
        };
        let count = contents.read(s.0, b);
        s.0 += count as u64;
        Ok(count)
    }
    fn read_at(&self, offset: u64, b: &mut [u8]) -> Result<usize, Errno> {
        let n = lock(&self.node);
        let Kind::File(contents) = &n.kind else {
            return Err(Errno::ENODEV);
        };
        Ok(contents.read(offset, b))
    }
    fn write_at(&self, offset: u64, b: &[u8]) -> Result<usize, Errno> {
        self.write_at_maybe_appending(offset, b, true)
    }
    fn write_at_unappended(&self, offset: u64, b: &[u8]) -> Result<usize, Errno> {
        self.write_at_maybe_appending(offset, b, false)
    }
    fn write(&self, b: &[u8]) -> Result<usize, Errno> {
        let mut s = lock(&self.state);
        if !paludarium_host::fs::lets_write(s.1) {
            return Err(Errno::EBADF);
        }
        let mut n = lock(&self.node);
        let modified = (n.clock)()?;
        let Kind::File(contents) = &mut n.kind else {
            return Err(Errno::EISDIR);
        };
        // By the position even for an append, which then goes to the end.
        fitting(s.0, b, false)?;
        let appends = s.1 & 1024 != 0;
        let start = if appends { contents.len() } else { s.0 };
        let written = contents.write(start, fitting(start, b, appends)?)?;
        // One that fails leaves the position.
        s.0 = start + written as u64;
        if written != 0 {
            n.mtime_ns = i128::from(modified);
        }
        Ok(written)
    }
    /// `lseek`, with `SEEK_DATA` and `SEEK_HOLE` as tmpfs answers them:
    /// `ENXIO` for a negative offset or one at or past the end. A directory
    /// has no end to seek from (`offset_dir_llseek`).
    fn seek(&self, off: i64, w: u32) -> Result<u64, Errno> {
        let mut s = lock(&self.state);
        let n = lock(&self.node);
        if let (3 | 4, Kind::File(contents)) = (w, &n.kind) {
            let offset = u64::try_from(off).map_err(|_| Errno(6))?;
            s.0 = contents.seek(offset, w == 3)?;
            return Ok(s.0);
        }
        let base = match w {
            0 => 0,
            1 => s.0,
            2 if !matches!(n.kind, Kind::Dir(_)) => n.stat(self.inode).size,
            _ => return Err(Errno::EINVAL),
        };
        s.0 = base
            .checked_add_signed(off)
            .filter(|v| *v <= i64::MAX as u64)
            .ok_or(Errno::EINVAL)?;
        Ok(s.0)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(lock(&self.node).stat(self.inode))
    }
    fn write_back(&self, offset: u64, b: &[u8]) -> Result<(), Errno> {
        if !self.opened_to_write() {
            return Err(Errno::EBADF);
        }
        let mut n = lock(&self.node);
        let modified = (n.clock)()?;
        let Kind::File(contents) = &mut n.kind else {
            return Err(Errno::EISDIR);
        };
        let room = usize::try_from(contents.len().saturating_sub(offset)).unwrap_or(usize::MAX);
        let b = &b[..b.len().min(room)];
        if !b.is_empty() {
            contents.write_back(offset, b)?;
            n.mtime_ns = i128::from(modified);
        }
        Ok(())
    }
    fn zero_range(&self, offset: u64, len: u64) -> Result<(), Errno> {
        if !self.opened_to_write() {
            return Err(Errno::EBADF);
        }
        let mut n = lock(&self.node);
        let modified = (n.clock)()?;
        let Kind::File(contents) = &mut n.kind else {
            return Err(Errno::EISDIR);
        };
        contents.punch(offset, len);
        n.mtime_ns = i128::from(modified);
        Ok(())
    }
    /// Allocates the pages of the range, or none with `ENOSPC` when they
    /// would take the file system past its size (the size it was mounted
    /// with, else `MEMORY_BYTES`), as tmpfs refuses to go past its size: a
    /// range longer than the size at once (`shmem_fallocate`). The file is
    /// modified then, whatever pages it had (`file_modified`).
    fn allocate(&self, offset: u64, len: u64) -> Result<(), Errno> {
        let t = lock(&self.tree);
        let used = t.used_blocks();
        let max = t.usage.max_pages();
        let mut n = lock(&self.node);
        let modified = (n.clock)()?;
        let Kind::File(contents) = &mut n.kind else {
            return Err(Errno::EISDIR);
        };
        let pages = offset.saturating_add(len).div_ceil(BLOCK) - offset / BLOCK;
        // A file system without a size (`size=0`, or none mounted) still
        // ends at the memory; `Contents::allocate` takes the pages against
        // a mount's size.
        let past_memory =
            max == 0 && used.saturating_add(contents.missing(offset, len)) > MEMORY_BYTES / BLOCK;
        if past_memory || (max != 0 && pages > max) {
            return Err(Errno(28));
        }
        contents.allocate(offset, len)?;
        n.mtime_ns = i128::from(modified);
        Ok(())
    }
    fn charge(&self, offset: u64, len: u64) -> Result<(), Errno> {
        let mut n = lock(&self.node);
        let Kind::File(contents) = &mut n.kind else {
            return Err(Errno::EISDIR);
        };
        contents.charge_holes(offset, len)
    }
    fn uncharge(&self, offset: u64, len: u64) {
        let mut n = lock(&self.node);
        if let Kind::File(contents) = &mut n.kind {
            contents.uncharge_holes(offset, len);
        }
    }
    fn fault(&self, offset: u64, order: u8, advised: Option<bool>) -> Result<(), Errno> {
        let mut n = lock(&self.node);
        let Kind::File(contents) = &mut n.kind else {
            return Err(Errno::EISDIR);
        };
        contents.fault(offset, Vma { order, advised })
    }
    fn truncate(&self, size: u64) -> Result<(), Errno> {
        if !self.opened_to_write() {
            return Err(Errno::EINVAL);
        }
        let mut n = lock(&self.node);
        let modified = (n.clock)()?;
        let Kind::File(contents) = &mut n.kind else {
            return Err(Errno::EISDIR);
        };
        contents.set_len(size);
        n.mtime_ns = i128::from(modified);
        Ok(())
    }
    fn flock(&self, op: u32) -> Result<(), Errno> {
        let kind = op & !4;
        if !matches!(kind, 1 | 2 | 8) || op & !15 != 0 {
            return Err(Errno::EINVAL);
        }
        let mut n = lock(&self.node);
        n.locks.remove(&self.owner);
        if kind == 8 {
            return Ok(());
        }
        if n.locks.values().any(|v| kind == 2 || *v == 2) {
            return Err(Errno::EAGAIN);
        }
        n.locks.insert(self.owner, kind);
        Ok(())
    }
    fn flags(&self) -> u32 {
        lock(&self.state).1
    }
    /// `F_SETFL`: `O_APPEND`, `O_NONBLOCK`, `O_DIRECT` and `O_NOATIME`
    /// change, as Linux's `setfl` keeps them.
    fn set_flags(&self, f: u32) -> Result<(), Errno> {
        const SETFL: u32 = 0o2000 | 0o4000 | 0o40000 | 0o1000000;
        let mut s = lock(&self.state);
        s.1 = (s.1 & !SETFL) | (f & SETFL);
        Ok(())
    }
    fn with_xattrs(&self, f: &mut dyn FnMut(&mut paludarium_host::Xattrs)) -> Result<(), Errno> {
        f(&mut lock(&self.node).xattrs);
        Ok(())
    }
    fn with_attributes(&self, f: &mut dyn FnMut(&mut u32)) -> Result<(), Errno> {
        lock(&self.node).with_attributes(f)
    }
    /// A file of a tmpfs mount ([`MemFs::mark_shmem`]).
    fn shmem_pages(&self) -> bool {
        lock(&self.tree).shmem
    }
    /// A file of a tmpfs mount with `huge=`.
    fn huge_placement(&self) -> bool {
        let tree = lock(&self.tree);
        tree.shmem && tree.usage.huge() != contents::Huge::Never
    }
    fn cached_pages(&self, first: u64, last: u64) -> u64 {
        match &lock(&self.node).kind {
            Kind::File(contents) => contents.resident(first, last),
            _ => 0,
        }
    }
    fn dirty_page(&self, index: u64) -> bool {
        matches!(&lock(&self.node).kind, Kind::File(contents) if contents.dirty(index))
    }
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        set_node_mode(&mut lock(&self.node), mode);
        Ok(())
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        set_node_owner(&mut lock(&self.node), uid, gid);
        Ok(())
    }
    fn set_times(&self, _atime: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        set_node_mtime(&mut lock(&self.node), mtime);
        Ok(())
    }
    /// The in-memory file system is a tmpfs.
    fn file_system(&self) -> Option<u64> {
        Some(TMPFS_MAGIC)
    }
    /// Memory needs no synchronising; files and directories both succeed.
    fn sync(&self) -> Result<(), Errno> {
        Ok(())
    }
}
/// What of a write at `pos` the file can hold. An end past the largest size is
/// a position the caller may not ask for (`EINVAL`), but an append, which goes
/// where the file ends, takes what fits, and is `EFBIG` when nothing does.
fn fitting(pos: u64, b: &[u8], appends: bool) -> Result<&[u8], Errno> {
    let room = (i64::MAX as u64).saturating_sub(pos);
    if b.len() as u64 <= room {
        return Ok(b);
    }
    match usize::try_from(room) {
        _ if !appends => Err(Errno::EINVAL),
        Ok(room) if room > 0 => Ok(&b[..room]),
        _ => Err(Errno(27)), // EFBIG
    }
}
impl MemFile {
    /// A positioned write, at the end of an `O_APPEND` file when it
    /// `appends`.
    fn write_at_maybe_appending(
        &self,
        offset: u64,
        b: &[u8],
        appends: bool,
    ) -> Result<usize, Errno> {
        let s = lock(&self.state);
        if !paludarium_host::fs::lets_write(s.1) {
            return Err(Errno::EBADF);
        }
        let mut n = lock(&self.node);
        let modified = (n.clock)()?;
        let Kind::File(contents) = &mut n.kind else {
            return Err(Errno::EISDIR);
        };
        let appends = appends && s.1 & 1024 != 0;
        let pos = if appends { contents.len() } else { offset };
        let b = fitting(pos, b, appends)?;
        let written = contents.write(pos, b)?;
        if written != 0 {
            n.mtime_ns = i128::from(modified);
        }
        Ok(written)
    }
}
