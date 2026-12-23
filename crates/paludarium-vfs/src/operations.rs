use crate::*;
impl HostFs for MemFs {
    fn open(&self, path: &[u8], flags: u32, mode: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        if flags & (64 | 65536) == 64 | 65536 {
            return Err(Errno::EINVAL);
        }
        let mut t = lock(&self.tree);
        let id = match t.resolve(path, flags & 131072 == 0) {
            Ok(id) => {
                if flags & 192 == 192 {
                    return Err(Errno::EEXIST);
                }
                id
            }
            Err(e) if e == Errno::ENOENT && flags & 64 != 0 => {
                let mut target = path.to_vec();
                let mut traversals = 0;
                loop {
                    match t.resolve(&target, false) {
                        Ok(id) => {
                            let a = t.node(id)?;
                            let n = lock(&a);
                            if let Kind::Symlink(link) = &n.kind {
                                if flags & 128 != 0 {
                                    return Err(Errno::EEXIST);
                                }
                                if flags & 131072 != 0 {
                                    return Err(Errno(40));
                                }
                                traversals += 1;
                                if traversals > 40 {
                                    return Err(Errno(40));
                                }
                                target = if link.first() == Some(&b'/') {
                                    link.clone()
                                } else {
                                    let mut p = target[..target
                                        .iter()
                                        .rposition(|b| *b == b'/')
                                        .ok_or(Errno::ENOENT)?
                                        + 1]
                                        .to_vec();
                                    p.extend_from_slice(link);
                                    p
                                };
                            } else {
                                break id;
                            }
                        }
                        Err(e) if e == Errno::ENOENT => {
                            let contents = Contents::new(&t.usage);
                            break t.insert(
                                &target,
                                Kind::File(contents),
                                0o100000 | (mode & 0o7777),
                            )?;
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            Err(e) => return Err(e),
        };
        let node = t.node(id)?;
        let mut n = lock(&node);
        // A symbolic link itself opens only as a path (`O_PATH |
        // O_NOFOLLOW`), whose `fstat` reads the link's inode however it is
        // renamed or removed since.
        const O_PATH: u32 = 0o10000000;
        if matches!(n.kind, Kind::Symlink(_)) && flags & (O_PATH | 131072) != O_PATH | 131072 {
            return Err(Errno(40));
        }
        // A socket file opens no file, as Linux's `no_open` (ENXIO); the
        // kernel opens a FIFO as a pipe before it comes here. With O_PATH
        // either opens, as only a path.
        if matches!(n.kind, Kind::Special) && flags & O_PATH == 0 {
            return Err(Errno(6));
        }
        // An object's file opens as its file system's operations say: a
        // BPF file system's map without BTF to show, and every other object
        // there, has `bpffs_obj_fops`, whose `open` is EIO.
        if matches!(n.kind, Kind::Object(_)) && flags & O_PATH == 0 {
            return Err(Errno::EIO);
        }
        if flags & 65536 != 0 && !matches!(n.kind, Kind::Dir(_)) {
            return Err(Errno::ENOTDIR);
        }
        // To write it, to cut it (`O_TRUNC`) or to create it (`O_CREAT`).
        if matches!(n.kind, Kind::Dir(_)) && flags & (3 | 512 | 64) != 0 {
            return Err(Errno::EISDIR);
        }
        if flags & 512 != 0 && matches!(n.kind, Kind::File(_)) {
            let modified = (n.clock)()?;
            let Kind::File(b) = &mut n.kind else {
                unreachable!()
            };
            b.set_len(0);
            n.mtime_ns = i128::from(modified);
        }
        drop(n);
        let owner = t.owner;
        t.owner += 1;
        Ok(Arc::new(MemFile {
            tree: Arc::clone(&self.tree),
            node,
            inode: id,
            owner,
            state: Mutex::new((0, flags)),
        }))
    }
    fn metadata(&self, path: &[u8], follow: bool) -> Result<FileStat, Errno> {
        let t = lock(&self.tree);
        let id = t.resolve(path, follow)?;
        Ok(lock(&*t.node(id)?).stat(id))
    }
    fn with_xattrs(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut paludarium_host::Xattrs),
    ) -> Result<(), Errno> {
        let t = lock(&self.tree);
        let node = t.node(t.resolve(path, follow)?)?;
        f(&mut lock(&node).xattrs);
        Ok(())
    }
    fn with_attributes(
        &self,
        path: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        let t = lock(&self.tree);
        let node = t.node(t.resolve(path, follow)?)?;
        lock(&node).with_attributes(f)
    }
    fn set_mode(&self, path: &[u8], mode: u32) -> Result<(), Errno> {
        let t = lock(&self.tree);
        let node = t.node(t.resolve(path, true)?)?;
        set_node_mode(&mut lock(&node), mode);
        Ok(())
    }
    fn set_owner(
        &self,
        path: &[u8],
        follow: bool,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), Errno> {
        let t = lock(&self.tree);
        let node = t.node(t.resolve(path, follow)?)?;
        set_node_owner(&mut lock(&node), uid, gid);
        Ok(())
    }
    fn set_times(
        &self,
        path: &[u8],
        follow: bool,
        _atime: Option<i128>,
        mtime: Option<i128>,
    ) -> Result<(), Errno> {
        let t = lock(&self.tree);
        let node = t.node(t.resolve(path, follow)?)?;
        set_node_mtime(&mut lock(&node), mtime);
        Ok(())
    }
    /// A tmpfs of [`MEMORY_BYTES`], or of the size and inodes a mount
    /// gave it: the blocks and inodes used are what the files take.
    fn statfs(&self, path: &[u8]) -> Result<FsStats, Errno> {
        let t = lock(&self.tree);
        t.resolve(path, true)?;
        let used = t.used_blocks();
        let blocks = match t.usage.max_pages() {
            0 => MEMORY_BYTES / BLOCK,
            max => max,
        };
        let files = match t.usage.max_inodes() {
            0 => 1 << 20,
            max => max,
        };
        Ok(FsStats {
            kind: TMPFS_MAGIC,
            block_size: BLOCK,
            blocks,
            blocks_free: blocks.saturating_sub(used),
            blocks_available: blocks.saturating_sub(used),
            files,
            files_free: files.saturating_sub(t.usage.inodes()),
            name_max: NAME_MAX as u64,
        })
    }
    fn mkdir(&self, path: &[u8], mode: u32) -> Result<(), Errno> {
        lock(&self.tree).insert(path, Kind::Dir(BTreeMap::new()), 0o040000 | (mode & 0o7777))?;
        Ok(())
    }
    fn make_socket(&self, path: &[u8], mode: u32) -> Result<FileStat, Errno> {
        let mut t = lock(&self.tree);
        let id = t.insert(path, Kind::Special, 0o140000 | (mode & 0o7777))?;
        Ok(lock(&*t.node(id)?).stat(id))
    }
    fn make_fifo(&self, path: &[u8], mode: u32) -> Result<FileStat, Errno> {
        let mut t = lock(&self.tree);
        let id = t.insert(path, Kind::Special, 0o010000 | (mode & 0o7777))?;
        Ok(lock(&*t.node(id)?).stat(id))
    }
    fn unlink(&self, path: &[u8], directory: bool) -> Result<(), Errno> {
        let mut t = lock(&self.tree);
        t.require_trailing_directory(path)?;
        let (p, name) = t.parent(path)?;
        let parent = t.node(p)?;
        let mut n = lock(&parent);
        let Kind::Dir(children) = &mut n.kind else {
            return Err(Errno::ENOTDIR);
        };
        let id = *children.get(&name).ok_or(Errno::ENOENT)?;
        let arc = t.node(id)?;
        let mut child = lock(&arc);
        match &child.kind {
            Kind::Dir(entries) => {
                if !directory {
                    return Err(Errno::EISDIR);
                }
                if !entries.is_empty() {
                    return Err(Errno(39));
                }
            }
            _ if directory => return Err(Errno::ENOTDIR),
            _ => {}
        }
        children.remove(&name);
        child.unnamed(p, &name);
        if directory {
            n.links -= 1;
            child.links = 0;
        } else {
            // `shmem_unlink`: a name of a file that has more gives back
            // the inode its link took.
            if child.links > 1 {
                t.usage.free_inode();
            }
            child.links = child.links.saturating_sub(1);
        }
        let orphan = child.links == 0;
        drop(child);
        drop(n);
        if orphan {
            t.nodes.remove(&id);
        }
        Ok(())
    }
    fn tmpfile(&self, dir: &[u8], flags: u32, mode: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        let mut t = lock(&self.tree);
        let at = t.resolve(dir, true)?;
        if !matches!(lock(&*t.node(at)?).kind, Kind::Dir(_)) {
            return Err(Errno::ENOTDIR);
        }
        let contents = Contents::new(&t.usage);
        let id = t.allocate(Kind::File(contents), 0o100000 | (mode & 0o7777))?;
        // In no directory, so only its open files hold it.
        let node = t.nodes.remove(&id).ok_or(Errno::ENOENT)?;
        {
            let mut n = lock(&node);
            n.links = 0;
            n.linkable = flags & 0o200 == 0;
        }
        let owner = t.owner;
        t.owner += 1;
        Ok(Arc::new(MemFile {
            tree: Arc::clone(&self.tree),
            node,
            inode: id,
            owner,
            state: Mutex::new((0, flags)),
        }))
    }
    fn link_file(&self, file: &dyn FileHandle, new: &[u8]) -> Result<(), Errno> {
        let Some(file) = file.as_any().and_then(|any| any.downcast_ref::<MemFile>()) else {
            return Err(Errno(18));
        };
        if !Arc::ptr_eq(&file.tree, &self.tree) {
            return Err(Errno(18));
        }
        let mut t = lock(&self.tree);
        {
            let n = lock(&file.node);
            if n.links == 0 && !n.linkable {
                return Err(Errno::ENOENT);
            }
        }
        let (p, name) = t.parent(new)?;
        let parent = t.node(p)?;
        let mut n = lock(&parent);
        let Kind::Dir(children) = &mut n.kind else {
            return Err(Errno::ENOTDIR);
        };
        if children.contains_key(&name) {
            return Err(Errno::EEXIST);
        }
        let mut node = lock(&file.node);
        // `shmem_link`: a file with no name yet keeps the inode it took.
        if node.links > 0 {
            t.usage.take_inode()?;
        }
        children.insert(name.clone(), file.inode);
        node.links += 1;
        node.names.push((p, name));
        node.linkable = false;
        drop(node);
        drop(n);
        t.nodes.insert(file.inode, Arc::clone(&file.node));
        Ok(())
    }
    fn link(&self, old: &[u8], new: &[u8]) -> Result<(), Errno> {
        let t = lock(&self.tree);
        let id = t.resolve(old, false)?;
        let arc = t.node(id)?;
        if matches!(lock(&arc).kind, Kind::Dir(_)) {
            return Err(Errno::EPERM);
        }
        let (p, name) = t.parent(new)?;
        let parent = t.node(p)?;
        let mut n = lock(&parent);
        let Kind::Dir(children) = &mut n.kind else {
            return Err(Errno::ENOTDIR);
        };
        if children.contains_key(&name) {
            return Err(Errno::EEXIST);
        }
        // `shmem_link`: each new name takes an inode, `ENOSPC` past them.
        t.usage.take_inode()?;
        children.insert(name.clone(), id);
        let mut node = lock(&arc);
        node.links += 1;
        node.names.push((p, name));
        Ok(())
    }
    fn symlink(&self, target: &[u8], path: &[u8]) -> Result<(), Errno> {
        validate(target)?;
        lock(&self.tree).insert(path, Kind::Symlink(target.to_vec()), 0o120777)?;
        Ok(())
    }
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        let t = lock(&self.tree);
        let id = t.resolve(path, false)?;
        match &lock(&*t.node(id)?).kind {
            Kind::Symlink(b) => Ok(b.clone()),
            _ => Err(Errno::EINVAL),
        }
    }
    fn rename(&self, old: &[u8], new: &[u8]) -> Result<(), Errno> {
        self.rename_with(old, new, 0)
    }
    /// `renameat2`'s `RENAME_NOREPLACE` (1) and `RENAME_EXCHANGE` (2);
    /// `RENAME_WHITEOUT` and anything else is `EINVAL`, as for a Linux
    /// filesystem without whiteouts.
    fn rename_with(&self, old: &[u8], new: &[u8], flags: u32) -> Result<(), Errno> {
        if flags & !3 != 0 || flags == 3 {
            return Err(Errno::EINVAL);
        }
        let mut t = lock(&self.tree);
        t.require_trailing_directory(old)?;
        if flags == 2 {
            t.require_trailing_directory(new)?;
        }
        let (op, on) = t.parent(old)?;
        let (np, nn) = t.parent(new)?;
        let oa = t.node(op)?;
        let id = match &lock(&oa).kind {
            Kind::Dir(m) => *m.get(&on).ok_or(Errno::ENOENT)?,
            _ => return Err(Errno::ENOTDIR),
        };
        let na = t.node(np)?;
        let dst = match &lock(&na).kind {
            Kind::Dir(m) => m.get(&nn).copied(),
            _ => return Err(Errno::ENOTDIR),
        };
        match (flags, dst) {
            (1, Some(_)) => return Err(Errno::EEXIST),
            (2, None) => return Err(Errno::ENOENT),
            _ => {}
        }
        if dst == Some(id) {
            return Ok(());
        }
        let src_dir = matches!(lock(&*t.node(id)?).kind, Kind::Dir(_));
        // A directory may not go into itself or below it.
        let within = |t: &Tree, dir: u64, place: u64| -> Result<bool, Errno> {
            let mut ancestors = VecDeque::from([dir]);
            while let Some(a) = ancestors.pop_front() {
                if a == place {
                    return Ok(true);
                }
                if let Kind::Dir(m) = &lock(&*t.node(a)?).kind {
                    ancestors.extend(m.values().copied())
                }
            }
            Ok(false)
        };
        if src_dir && within(&t, id, np)? {
            return Err(Errno::EINVAL);
        }
        let (from, to) = ((op, &on[..]), (np, &nn[..]));
        if flags == 2 {
            let d = dst.ok_or(Errno::ENOENT)?;
            let dst_dir = matches!(lock(&*t.node(d)?).kind, Kind::Dir(_));
            if dst_dir && within(&t, d, op)? {
                return Err(Errno::EINVAL);
            }
            lock(&*t.node(id)?).renamed(from, to);
            lock(&*t.node(d)?).renamed(to, from);
            if let Kind::Dir(m) = &mut lock(&oa).kind {
                m.insert(on, d);
            }
            if let Kind::Dir(m) = &mut lock(&na).kind {
                m.insert(nn, id);
            }
            if op != np && src_dir != dst_dir {
                let (from, to) = if src_dir { (&oa, &na) } else { (&na, &oa) };
                lock(from).links -= 1;
                lock(to).links += 1;
            }
            return Ok(());
        }
        if let Some(d) = dst {
            let a = t.node(d)?;
            let n = lock(&a);
            match &n.kind {
                Kind::Dir(m) => {
                    if !src_dir {
                        return Err(Errno::EISDIR);
                    }
                    if !m.is_empty() {
                        return Err(Errno(39));
                    }
                }
                _ if src_dir => return Err(Errno::ENOTDIR),
                _ => {}
            }
            let dst_dir = matches!(n.kind, Kind::Dir(_));
            drop(n);
            let mut removed = lock(&a);
            removed.unnamed(np, &nn);
            if dst_dir {
                removed.links = 0;
            } else {
                if removed.links > 1 {
                    t.usage.free_inode();
                }
                removed.links -= 1;
            }
            let orphan = removed.links == 0;
            drop(removed);
            if orphan {
                t.nodes.remove(&d);
            }
            if dst_dir {
                lock(&na).links -= 1;
            }
        }
        lock(&*t.node(id)?).renamed(from, to);
        if let Kind::Dir(m) = &mut lock(&oa).kind {
            m.remove(&on);
        }
        if let Kind::Dir(m) = &mut lock(&na).kind {
            m.insert(nn, id);
        }
        if src_dir && op != np {
            lock(&oa).links -= 1;
            lock(&na).links += 1;
        }
        Ok(())
    }
    fn read_dir(&self, path: &[u8]) -> Result<Vec<DirectoryEntry>, Errno> {
        let t = lock(&self.tree);
        let id = t.resolve(path, true)?;
        let a = t.node(id)?;
        let n = lock(&a);
        let Kind::Dir(m) = &n.kind else {
            return Err(Errno::ENOTDIR);
        };
        let mut out = vec![
            DirectoryEntry {
                name: b".".to_vec(),
                inode: id,
                kind: 4,
            },
            DirectoryEntry {
                name: b"..".to_vec(),
                inode: 1,
                kind: 4,
            },
        ];
        for (name, id) in m {
            let s = lock(&*t.node(*id)?).stat(*id);
            out.push(DirectoryEntry {
                name: name.clone(),
                inode: *id,
                kind: (s.mode >> 12) as u8,
            })
        }
        Ok(out)
    }
}
impl FileSystem for MemFs {
    /// The same tree through a [`MountedFs`] with no mounts, which keeps
    /// to `root`.
    fn rooted(&self, root: &[u8]) -> Option<Arc<dyn FileSystem>> {
        let same = MemFs {
            tree: Arc::clone(&self.tree),
        };
        MountedFs::new(same).rooted(root)
    }
    /// The same tree through a [`MountedFs`] with no mounts, from
    /// failfs's root.
    fn failfs_rooted(&self) -> Option<Arc<dyn FileSystem>> {
        let same = MemFs {
            tree: Arc::clone(&self.tree),
        };
        MountedFs::new(same).failfs_rooted()
    }
    fn memory_directories(&self, inode: u64) -> Option<Vec<u64>> {
        lock(&self.tree).directories_above(inode)
    }
    fn memory_paths(&self, anchor: &[u8], inode: u64) -> Vec<Vec<u8>> {
        let t = lock(&self.tree);
        match t.resolve(anchor, true) {
            Ok(_) => t.paths_of(inode),
            Err(_) => Vec::new(),
        }
    }
}
