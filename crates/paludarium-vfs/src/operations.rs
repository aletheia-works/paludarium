use crate::*;
impl HostFs for MemFs {
    fn open_as(&self, path: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        if flags & (64 | 65536) == 64 | 65536 {
            return Err(Errno::EINVAL);
        }
        let mut t = lock(&self.tree);
        // A link there is what `O_EXCL` finds.
        let follow = flags & 131072 == 0 && flags & 192 != 192;
        if flags & 192 == 192 && t.resolve(path, false).is_ok() {
            return Err(Errno::EEXIST);
        }
        let id = match t.resolve_to_make(path, follow, flags & 64 != 0) {
            Ok(id) => id,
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
                        Err(e) if e == Errno::ENOENT && ends_in_name(&target) => {
                            let contents = Contents::new(&t.usage);
                            break t.insert(
                                &target,
                                Kind::File(contents),
                                of_type(0o100000, new),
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
        n.opened(flags)?;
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
    /// gave it: the blocks and inodes used are what the files take. One held
    /// to limits ([`MemFs::limit`]) gives none for what has no limit.
    fn statfs(&self, path: &[u8]) -> Result<FsStats, Errno> {
        let t = lock(&self.tree);
        t.resolve(path, true)?;
        let used = t.used_blocks();
        let limited = t.usage.limited.load(std::sync::atomic::Ordering::SeqCst);
        let blocks = match t.usage.max_pages() {
            0 if !limited => MEMORY_BYTES / BLOCK,
            max => max,
        };
        let files = match t.usage.max_inodes() {
            0 if !limited => 1 << 20,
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
    fn mkdir_as(&self, path: &[u8], new: New) -> Result<(), Errno> {
        lock(&self.tree).insert(path, Kind::Dir(BTreeMap::new()), of_type(0o040000, new))?;
        Ok(())
    }
    fn make_socket(&self, path: &[u8], new: New) -> Result<FileStat, Errno> {
        let mut t = lock(&self.tree);
        let id = t.insert(path, Kind::Special, of_type(0o140000, new))?;
        Ok(lock(&*t.node(id)?).stat(id))
    }
    fn make_fifo(&self, path: &[u8], new: New) -> Result<FileStat, Errno> {
        let mut t = lock(&self.tree);
        let id = t.insert(path, Kind::Special, of_type(0o010000, new))?;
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
        let modified = (t.clock)()?;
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
        n.mtime_ns = i128::from(modified);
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
        drop(arc);
        if directory {
            t.directory_removed(id, p);
        } else if orphan {
            t.nodes.remove(&id);
        }
        Ok(())
    }
    fn tmpfile(&self, dir: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        let mut t = lock(&self.tree);
        let at = t.resolve(dir, true)?;
        let mut new = of_type(0o100000, new);
        {
            let dir = t.node(at)?;
            let dir = lock(&dir);
            if !matches!(dir.kind, Kind::Dir(_)) {
                return Err(Errno::ENOTDIR);
            }
            let group = (dir.mode & 0o2000 != 0).then_some(dir.owner.1);
            new.mode = new.settled(group);
            if let Some(group) = group {
                new.gid = group;
            }
        }
        let contents = Contents::new(&t.usage);
        let id = t.allocate(Kind::File(contents), new)?;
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
        if new.last() == Some(&b'/') {
            return Err(Errno::ENOENT);
        }
        let modified = (t.clock)()?;
        let mut node = lock(&file.node);
        // `shmem_link`: a file with no name yet keeps the inode it took.
        if node.links > 0 {
            t.usage.take_inode()?;
        }
        children.insert(name, file.inode);
        n.mtime_ns = i128::from(modified);
        node.links += 1;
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
        if new.last() == Some(&b'/') {
            return Err(Errno::ENOENT);
        }
        let modified = (t.clock)()?;
        // `shmem_link`: each new name takes an inode, `ENOSPC` past them.
        t.usage.take_inode()?;
        children.insert(name, id);
        n.mtime_ns = i128::from(modified);
        lock(&arc).links += 1;
        Ok(())
    }
    fn symlink_as(&self, target: &[u8], path: &[u8], new: New) -> Result<(), Errno> {
        validate_text(target)?;
        let link = New {
            mode: 0o120777,
            ..new
        };
        lock(&self.tree).insert(path, Kind::Symlink(target.to_vec()), link)?;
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
        let src_dir = matches!(lock(&*t.node(id)?).kind, Kind::Dir(_));
        // Only a directory takes a name with a slash after it.
        if flags != 2 && !src_dir && new.last() == Some(&b'/') {
            return Err(Errno::ENOTDIR);
        }
        if dst == Some(id) {
            return Ok(());
        }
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
        // Both directories are modified (`simple_rename_timestamp`).
        let modified = i128::from((t.clock)()?);
        if flags == 2 {
            let d = dst.ok_or(Errno::ENOENT)?;
            let dst_dir = matches!(lock(&*t.node(d)?).kind, Kind::Dir(_));
            if dst_dir && within(&t, d, op)? {
                return Err(Errno::EINVAL);
            }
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
            lock(&oa).mtime_ns = modified;
            lock(&na).mtime_ns = modified;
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
            drop(a);
            if dst_dir {
                t.directory_removed(d, np);
                lock(&na).links -= 1;
            } else if orphan {
                t.nodes.remove(&d);
            }
        }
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
        lock(&oa).mtime_ns = modified;
        lock(&na).mtime_ns = modified;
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
    fn removed_above(&self, inode: u64) -> Option<u64> {
        let t = lock(&self.tree);
        let node = t.removed.get(&inode)?.upgrade()?;
        let above = lock(&node).above.as_ref().map(|(above, _)| *above);
        above.filter(|above| t.removed.contains_key(above))
    }
    /// One more than the names lead to: a file with no name is in none of the
    /// tree's lists, and goes with the last that holds it.
    fn removed_in_use(&self) -> bool {
        let t = lock(&self.tree);
        t.usage.files.load(std::sync::atomic::Ordering::SeqCst) > t.nodes.len() as u64
    }
    fn kept_file(&self, path: &[u8], follow: bool) -> Option<KeptFile> {
        self.file_itself(path, follow)
    }
    fn file_itself(&self, path: &[u8], follow: bool) -> Option<KeptFile> {
        let t = lock(&self.tree);
        let node = t.node(t.resolve(path, follow).ok()?).ok()?;
        Some(KeptFile { node })
    }
    fn open_holding(
        &self,
        path: &[u8],
        flags: u32,
        new: New,
        hold: Hold<'_>,
    ) -> Result<(Arc<dyn FileHandle>, Option<u64>), Errno> {
        let same = self.rooted(b"/").ok_or(Errno::EIO)?;
        same.open_holding(path, flags, new, hold)
    }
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
    fn memory_path(&self, anchor: &[u8], inode: u64) -> Option<Vec<u8>> {
        let t = lock(&self.tree);
        t.resolve(anchor, true).ok()?;
        t.path_of(inode, &|_| true)
    }
}
