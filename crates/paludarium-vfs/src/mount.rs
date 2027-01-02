//! Compose inode-backed private files with explicit directory capabilities.
use crate::*;
use std::collections::BTreeSet;
/// How much higher the files kept in memory that show in a mount are
/// numbered (their inodes) than others, as they have that mount's device.
/// Hosts number their files from 1 on, as those kept in memory are, so that
/// without it two files would often share a device and a number.
/// - Bit 47 is in the record number of an NTFS file ID, whose sequence number
///   is above it: a volume has fewer than 2^32 records, so no ID has it set.
/// - With bit 52 a number is below 2^53, so that programs that keep one in a
///   double (Node.js, by default) tell the files apart. The low 32 bits stay
///   as they were, for those that keep only them.
///
/// A network or FUSE file system can use all 64 bits. A file there that has
/// this very number is then taken for the one kept in memory, as any file of
/// a low number was before: the two share locks, hints and cached pages.
const SHOWN_IN_A_MOUNT: u64 = 1 << 52 | 1 << 47;
pub struct MountedFs {
    shared: Arc<Shared>,
    /// Where absolute paths and links start and `..` stops for the process
    /// that sees the filesystem through this view ([`HostFs::root`]).
    root: Vec<u8>,
    /// The mount point below which this view has no mounts, so the
    /// directories they cover show ([`FileSystem::uncovered`]).
    above: Option<Vec<u8>>,
    /// Whether the root is failfs's, where no link's absolute target is
    /// found ([`FileSystem::failfs_rooted`]).
    failfs: bool,
    /// Whether every path is where a walk ended ([`FileSystem::settled`]).
    settled: bool,
}
/// What every view of one [`MountedFs`] shares.
pub struct Shared {
    base: MemFs,
    mounts: Vec<(Vec<u8>, Arc<dyn HostFs>)>,
    private_files: BTreeSet<Vec<u8>>,
    private_dirs: BTreeSet<Vec<u8>>,
    // Host storage uses confined relative targets; guests retain their namespace.
    targets: Mutex<BTreeMap<(usize, u64), Vec<u8>>>,
}
impl std::ops::Deref for MountedFs {
    type Target = Shared;
    fn deref(&self) -> &Shared {
        &self.shared
    }
}
impl MountedFs {
    fn require_trailing_directory(&self, path: &[u8]) -> Result<(), Errno> {
        if path.last() == Some(&b'/') {
            let end = path.iter().rposition(|b| *b != b'/').map_or(1, |i| i + 1);
            let p = self.resolve(&path[..end], false, false)?;
            if self.raw_metadata(&p)?.mode & 0o170000 != 0o040000 {
                return Err(Errno::ENOTDIR);
            }
        }
        Ok(())
    }
    pub fn new(base: MemFs) -> Self {
        let mut files = BTreeSet::new();
        let mut dirs = BTreeSet::new();
        {
            let tree = lock(&base.tree);
            let mut queue = VecDeque::from([(1, b"/".to_vec())]);
            while let Some((id, p)) = queue.pop_front() {
                if let Ok(node) = tree.node(id) {
                    let n = lock(&node);
                    match &n.kind {
                        Kind::Dir(children) => {
                            for (name, id) in children {
                                let mut next = p.clone();
                                if next.last() != Some(&b'/') {
                                    next.push(b'/')
                                }
                                next.extend_from_slice(name);
                                queue.push_back((*id, next));
                            }
                        }
                        _ => {
                            files.insert(p.clone());
                            let mut parent = p;
                            while let Some(pos) = parent.iter().rposition(|b| *b == b'/') {
                                parent.truncate(pos.max(1));
                                dirs.insert(parent.clone());
                                if parent == b"/" {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
        Self {
            shared: Arc::new(Shared {
                base,
                mounts: Vec::new(),
                private_files: files,
                private_dirs: dirs,
                targets: Mutex::new(BTreeMap::new()),
            }),
            root: b"/".to_vec(),
            above: None,
            failfs: false,
            settled: false,
        }
    }
    /// Mounts `fs` at `path`, before any view of this filesystem is made
    /// (`EBUSY`, 16, after).
    pub fn mount(&mut self, path: Vec<u8>, fs: Arc<dyn HostFs>) -> Result<(), Errno> {
        let shared = Arc::get_mut(&mut self.shared).ok_or(Errno(16))?; // EBUSY
        let path = normalize_path(&path)?;
        if shared.mounts.iter().any(|(p, _)| *p == path) {
            return Err(Errno::EEXIST);
        }
        let mut prefix = Vec::new();
        for part in path.split(|b| *b == b'/').filter(|p| !p.is_empty()) {
            prefix.push(b'/');
            prefix.extend_from_slice(part);
            match shared.base.mkdir(&prefix, 0o755) {
                Ok(()) => {}
                Err(e) if e == Errno::EEXIST => {
                    if shared.base.metadata(&prefix, true)?.mode & 0o170000 != 0o040000 {
                        return Err(Errno::ENOTDIR);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        shared.base.renumber_below(&path, SHOWN_IN_A_MOUNT);
        shared.mounts.push((path, fs));
        shared
            .mounts
            .sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
        Ok(())
    }
    fn route<'a>(&'a self, p: &[u8]) -> Result<(usize, &'a dyn HostFs, Vec<u8>), Errno> {
        validate(p)?;
        if !self.private_files.contains(p) {
            for (i, (root, fs)) in self.mounts.iter().enumerate() {
                if self
                    .above
                    .as_ref()
                    .is_some_and(|above| covered(root, above))
                {
                    continue;
                }
                if p == root
                    || root == b"/"
                    || p.starts_with(root) && p.get(root.len()) == Some(&b'/')
                {
                    let suffix = if root == b"/" {
                        &p[1..]
                    } else {
                        p.get(root.len() + 1..).unwrap_or(b"")
                    };
                    let relative = if suffix.is_empty() {
                        b".".to_vec()
                    } else {
                        suffix.to_vec()
                    };
                    if self.private_dirs.contains(p)
                        && fs.metadata(&relative, false) == Err(Errno::ENOENT)
                    {
                        break;
                    }
                    return Ok((i, fs.as_ref(), relative));
                }
            }
        }
        Ok((self.mounts.len(), &self.base, p.to_vec()))
    }
    /// [`FileSystem::device`] of `p`, a path with every link followed: that
    /// of the longest mount point above it, which are the first ones here.
    /// An in-memory file shown in a mount ([`Self::route`]) is on that mount,
    /// whose files have other inodes ([`SHOWN_IN_A_MOUNT`]).
    fn device_of(&self, p: &[u8]) -> u64 {
        let on = |(point, _): &(Vec<u8>, _)| {
            let hidden = (self.above.as_ref()).is_some_and(|above| covered(point, above));
            !hidden && point != b"/" && (point == p || covered(p, point))
        };
        // The root's is the first, the in-memory one or a mount that covers it.
        (self.mounts.iter().position(on)).map_or(1, |i| i as u64 + 2)
    }
    fn raw_metadata(&self, p: &[u8]) -> Result<FileStat, Errno> {
        let (i, fs, relative) = self.route(p)?;
        let mut s = fs.metadata(&relative, false)?;
        if s.mode & 0o170000 == 0o120000
            && let Some(target) = lock(&self.targets).get(&(i, s.inode))
        {
            s.size = target.len() as u64;
        }
        Ok(s)
    }
    fn raw_readlink(&self, p: &[u8]) -> Result<Vec<u8>, Errno> {
        let (i, fs, relative) = self.route(p)?;
        let s = fs.metadata(&relative, false)?;
        if s.mode & 0o170000 != 0o120000 {
            return Err(Errno::EINVAL);
        }
        if let Some(target) = lock(&self.targets).get(&(i, s.inode)) {
            return Ok(target.clone());
        }
        fs.readlink(&relative)
    }
    /// Walk components before dot-dot, and expand links in the guest namespace.
    fn resolve(&self, p: &[u8], follow: bool, missing: bool) -> Result<Vec<u8>, Errno> {
        self.resolve_end(p, follow, Last::of(missing))
            .map(|(path, _)| path)
    }
    /// [`Self::resolve`], with whether the file is there.
    fn resolve_end(&self, p: &[u8], follow: bool, last: Last) -> Result<(Vec<u8>, bool), Errno> {
        validate(p)?;
        if p[0] != b'/' {
            return Err(Errno::ENOENT);
        }
        if self.settled {
            return Ok((p.to_vec(), true));
        }
        let mut queue = Pending::new(p);
        let mut current = b"/".to_vec();
        let mut links = 0;
        // Whether the path, or a last link's text, ends in slashes, however
        // many: they ask for a directory.
        let mut slashed = p.last() == Some(&b'/');
        while let Some(part) = queue.pop_front() {
            if self.raw_metadata(&current)?.mode & 0o170000 != 0o040000 {
                return Err(Errno::ENOTDIR);
            }
            if *part == *b"." {
                continue;
            }
            if *part == *b".." {
                if current != b"/" && current != self.root {
                    let at = current.iter().rposition(|b| *b == b'/').ok_or(Errno::EIO)?;
                    current.truncate(at.max(1));
                }
                continue;
            }
            if last == Last::Made && slashed && queue.is_empty() {
                return Err(Errno::EISDIR);
            }
            validate_name(&part)?;
            let mut next = current.clone();
            if next.last() != Some(&b'/') {
                next.push(b'/')
            }
            next.extend_from_slice(&part);
            let s = match self.raw_metadata(&next) {
                Ok(s) => s,
                Err(e) if e == Errno::ENOENT && queue.is_empty() && last != Last::There => {
                    return Ok((next, false));
                }
                Err(e) => return Err(e),
            };
            if s.mode & 0o170000 == 0o120000
                && (follow || !queue.is_empty() || p.last() == Some(&b'/'))
            {
                links += 1;
                if links > 40 {
                    return Err(Errno(40));
                }
                let target = self.raw_readlink(&next)?;
                validate_text(&target)?;
                if target[0] == b'/' {
                    if self.failfs {
                        return Err(Errno::EOPNOTSUPP);
                    }
                    current.clone_from(&self.root);
                }
                slashed |= queue.is_empty() && target.last() == Some(&b'/');
                for component in target.split(|b| *b == b'/').filter(|p| !p.is_empty()).rev() {
                    queue.push_front(component.to_vec())
                }
            } else {
                current = next
            }
        }
        if slashed && self.raw_metadata(&current)?.mode & 0o170000 != 0o040000 {
            return Err(Errno::ENOTDIR);
        }
        Ok((current, true))
    }
    /// The walk of an open of `p` with the flags `f`: the path it opens or
    /// makes, and whether a file is there.
    fn opening(&self, p: &[u8], f: u32) -> Result<(Vec<u8>, bool), Errno> {
        if f & (64 | 65536) == 64 | 65536 {
            return Err(Errno::EINVAL);
        }
        if f & 192 == 192 && self.resolve_end(p, false, Last::There).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.resolve_end(p, f & 131072 == 0, Last::opened(f))
    }
}
/// Whether the mount point `root` is below `above`, not `above` itself.
fn covered(root: &[u8], above: &[u8]) -> bool {
    root != above
        && (above == b"/" || root.starts_with(above) && root.get(above.len()) == Some(&b'/'))
}
impl FileSystem for MountedFs {
    fn removed_above(&self, inode: u64) -> Option<u64> {
        self.shared.base.removed_above(inode)
    }
    fn rooted(&self, root: &[u8]) -> Option<Arc<dyn FileSystem>> {
        Some(Arc::new(MountedFs {
            shared: Arc::clone(&self.shared),
            root: root.to_vec(),
            above: self.above.clone(),
            failfs: false,
            settled: false,
        }))
    }
    fn failfs_rooted(&self) -> Option<Arc<dyn FileSystem>> {
        Some(Arc::new(MountedFs {
            shared: Arc::clone(&self.shared),
            root: b"/".to_vec(),
            above: self.above.clone(),
            failfs: true,
            settled: false,
        }))
    }
    fn settled(&self) -> Option<Arc<dyn FileSystem>> {
        Some(Arc::new(MountedFs {
            shared: Arc::clone(&self.shared),
            root: b"/".to_vec(),
            above: self.above.clone(),
            failfs: false,
            settled: true,
        }))
    }
    fn alone(&self) -> bool {
        self.mounts.is_empty()
    }
    fn uncovered(&self, point: &[u8]) -> Option<Arc<dyn FileSystem>> {
        Some(Arc::new(MountedFs {
            shared: Arc::clone(&self.shared),
            root: self.root.clone(),
            above: Some(point.to_vec()),
            failfs: self.failfs,
            settled: self.settled,
        }))
    }
    /// The in-memory root's file, where `anchor` is on that root: a path
    /// that no mount covers.
    fn memory_path(&self, anchor: &[u8], inode: u64) -> Option<Vec<u8>> {
        let base = self.mounts.len();
        let anchor = self.resolve(anchor, true, false).ok()?;
        if self.route(&anchor).ok()?.0 != base {
            return None;
        }
        lock(&self.base.tree).path_of(inode, &|p| self.route(p).is_ok_and(|(i, _, _)| i == base))
    }
    fn mounts(&self) -> Vec<MountPoint> {
        let mut out = Vec::new();
        // The root's first, as the others are on it: a mount's, which is the
        // last here, or that of the files in memory.
        let at_root = |(root, _): &&(Vec<u8>, _)| root == b"/";
        let covered = self.mounts.iter().any(|m| at_root(&m));
        let kind = if covered { "hostfs" } else { "tmpfs" };
        out.push(MountPoint::boot(0, b"/".to_vec(), kind));
        for (root, _) in self.mounts.iter().filter(|m| !at_root(m)) {
            out.push(MountPoint::boot(out.len(), root.clone(), "hostfs"));
        }
        out
    }
    fn open_on_device(
        &self,
        p: &[u8],
        f: u32,
        m: New,
    ) -> Result<(Arc<dyn FileHandle>, Option<u64>), Errno> {
        self.open_holding(p, f, m, &mut |_, _| Ok(f))
    }
    fn open_holding(
        &self,
        p: &[u8],
        f: u32,
        m: New,
        hold: Hold<'_>,
    ) -> Result<(Arc<dyn FileHandle>, Option<u64>), Errno> {
        let (p, there) = self.opening(p, f)?;
        let f = hold(&p, &|| there.then(|| self.raw_metadata(&p)).transpose())?;
        let device = self.device_of(&p);
        let (_, fs, p) = self.route(&p)?;
        Ok((fs.open_as(&p, f, m)?, Some(device)))
    }
    fn file_itself(&self, p: &[u8], follow: bool) -> Option<KeptFile> {
        let p = self.resolve(p, follow, false).ok()?;
        let (i, _, relative) = self.route(&p).ok()?;
        let memory = i == self.mounts.len();
        memory.then(|| self.shared.base.file_itself(&relative, false))?
    }
    /// Of a path that leads nowhere, by the path itself.
    fn device_at(&self, p: &[u8], follow: bool) -> u64 {
        self.resolve(p, follow, true)
            .map_or_else(|_| self.device(p), |p| self.device_of(&p))
    }
    fn metadata_on(&self, p: &[u8], follow: bool) -> Result<(FileStat, u64), Errno> {
        let p = self.resolve(p, follow, false)?;
        Ok((self.raw_metadata(&p)?, self.device_of(&p)))
    }
}
impl HostFs for MountedFs {
    fn root(&self) -> &[u8] {
        &self.root
    }
    fn open_as(&self, p: &[u8], f: u32, m: New) -> Result<Arc<dyn FileHandle>, Errno> {
        self.open_on_device(p, f, m).map(|(file, _)| file)
    }
    fn metadata(&self, p: &[u8], follow: bool) -> Result<FileStat, Errno> {
        self.raw_metadata(&self.resolve(p, follow, false)?)
    }
    fn walk_end(&self, p: &[u8], follow: bool) -> Option<(Vec<u8>, bool)> {
        self.resolve_end(p, follow, Last::Missing).ok()
    }
    fn takes_spellings(&self, p: &[u8]) -> bool {
        self.route(p)
            .is_ok_and(|(_, fs, p)| p != b"." && fs.takes_spellings(&p))
    }
    fn listed_name(&self, p: &[u8]) -> Option<Vec<u8>> {
        let (_, fs, p) = self.route(p).ok()?;
        (p != b".").then(|| fs.listed_name(&p))?
    }
    fn mkdir_as(&self, p: &[u8], m: New) -> Result<(), Errno> {
        let p = self.resolve(p, false, true)?;
        let (_, fs, p) = self.route(&p)?;
        fs.mkdir_as(&p, m)
    }
    fn make_socket(&self, p: &[u8], m: New) -> Result<FileStat, Errno> {
        let p = self.resolve(p, false, true)?;
        let (_, fs, p) = self.route(&p)?;
        fs.make_socket(&p, m)
    }
    fn tmpfile(&self, p: &[u8], f: u32, m: New) -> Result<Arc<dyn FileHandle>, Errno> {
        let p = self.resolve(p, true, false)?;
        let (_, fs, p) = self.route(&p)?;
        fs.tmpfile(&p, f, m)
    }
    fn link_file(&self, file: &dyn FileHandle, new: &[u8]) -> Result<(), Errno> {
        let new = self.resolve(new, false, true)?;
        let (_, fs, new) = self.route(&new)?;
        fs.link_file(file, &new)
    }
    fn make_fifo(&self, p: &[u8], m: New) -> Result<FileStat, Errno> {
        let p = self.resolve(p, false, true)?;
        let (_, fs, p) = self.route(&p)?;
        fs.make_fifo(&p, m)
    }
    fn unlink(&self, p: &[u8], directory: bool) -> Result<(), Errno> {
        self.require_trailing_directory(p)?;
        let p = self.resolve(p, false, false)?;
        let (i, fs, relative) = self.route(&p)?;
        let old = fs.metadata(&relative, false)?;
        fs.unlink(&relative, directory)?;
        if old.links <= 1 {
            lock(&self.targets).remove(&(i, old.inode));
        }
        Ok(())
    }
    fn link(&self, a: &[u8], b: &[u8]) -> Result<(), Errno> {
        let a = self.resolve(a, false, false)?;
        let b = self.resolve(b, false, true)?;
        let (i, fs, a) = self.route(&a)?;
        let (j, _, b) = self.route(&b)?;
        if i != j {
            return Err(Errno(18));
        }
        fs.link(&a, &b)
    }
    fn symlink_as(&self, target: &[u8], p: &[u8], new: New) -> Result<(), Errno> {
        validate_text(target)?;
        let p = self.resolve(p, false, true)?;
        let (i, fs, relative) = self.route(&p)?;
        if i == self.mounts.len() {
            return fs.symlink_as(target, &relative, new);
        }
        let root = &self.mounts[i].0;
        let stored = if target[0] != b'/' {
            target.to_vec()
        } else if target == *root
            || root == b"/"
            || target.starts_with(root) && target.get(root.len()) == Some(&b'/')
        {
            let suffix = if root == b"/" {
                &target[1..]
            } else {
                target.get(root.len() + 1..).unwrap_or(b"")
            };
            let depth = relative
                .split(|b| *b == b'/')
                .filter(|p| !p.is_empty())
                .count()
                .saturating_sub(1);
            let mut out = Vec::new();
            for _ in 0..depth {
                out.extend_from_slice(b"../")
            }
            out.extend_from_slice(suffix);
            if out.is_empty() {
                out.extend_from_slice(b".")
            }
            out
        } else {
            b".paludarium-guest-namespace-target".to_vec()
        };
        fs.symlink_as(&stored, &relative, new)?;
        let inode = fs.metadata(&relative, false)?.inode;
        lock(&self.targets).insert((i, inode), target.to_vec());
        Ok(())
    }
    fn readlink(&self, p: &[u8]) -> Result<Vec<u8>, Errno> {
        self.raw_readlink(&self.resolve(p, false, false)?)
    }
    fn rename(&self, a: &[u8], b: &[u8]) -> Result<(), Errno> {
        self.rename_with(a, b, 0)
    }
    fn rename_with(&self, a: &[u8], b: &[u8], flags: u32) -> Result<(), Errno> {
        self.require_trailing_directory(a)?;
        if flags & 2 != 0 {
            self.require_trailing_directory(b)?;
        }
        let a = self.resolve(a, false, false)?;
        let b = self.resolve(b, false, flags & 2 == 0)?;
        let (i, fs, old) = self.route(&a)?;
        let (j, _, new) = self.route(&b)?;
        if i != j {
            return Err(Errno(18));
        }
        let old_inode = fs.metadata(&old, false)?.inode;
        // An exchange keeps both files, and a refused replacement neither.
        let replaced = fs.metadata(&new, false).ok().filter(|_| flags == 0);
        fs.rename_with(&old, &new, flags)?;
        if let Some(s) = replaced
            && s.inode != old_inode
            && s.links <= 1
        {
            lock(&self.targets).remove(&(i, s.inode));
        }
        Ok(())
    }
    fn with_xattrs(
        &self,
        p: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut paludarium_host::Xattrs),
    ) -> Result<(), Errno> {
        let p = self.resolve(p, follow, false)?;
        let (_, fs, relative) = self.route(&p)?;
        fs.with_xattrs(&relative, false, f)
    }
    fn with_attributes(
        &self,
        p: &[u8],
        follow: bool,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        let p = self.resolve(p, follow, false)?;
        let (_, fs, relative) = self.route(&p)?;
        fs.with_attributes(&relative, false, f)
    }
    fn set_mode(&self, p: &[u8], mode: u32) -> Result<(), Errno> {
        let p = self.resolve(p, true, false)?;
        let (_, fs, relative) = self.route(&p)?;
        fs.set_mode(&relative, mode)
    }
    fn set_owner(
        &self,
        p: &[u8],
        follow: bool,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), Errno> {
        let p = self.resolve(p, follow, false)?;
        let (_, fs, relative) = self.route(&p)?;
        fs.set_owner(&relative, false, uid, gid)
    }
    fn set_times(
        &self,
        p: &[u8],
        follow: bool,
        atime: Option<i128>,
        mtime: Option<i128>,
    ) -> Result<(), Errno> {
        let p = self.resolve(p, follow, false)?;
        let (_, fs, relative) = self.route(&p)?;
        fs.set_times(&relative, false, atime, mtime)
    }
    fn statfs(&self, p: &[u8]) -> Result<FsStats, Errno> {
        let p = self.resolve(p, true, false)?;
        let (_, fs, relative) = self.route(&p)?;
        fs.statfs(&relative)
    }
    fn read_dir(&self, p: &[u8]) -> Result<Vec<DirectoryEntry>, Errno> {
        let p = self.resolve(p, true, false)?;
        let (_, fs, relative) = self.route(&p)?;
        // In the order the file system lists them, as on Linux: programs can
        // see it, as in the file list rsync sends.
        let mut entries = fs.read_dir(&relative)?;
        let mut positions: BTreeMap<Vec<u8>, usize> = entries
            .iter()
            .enumerate()
            .map(|(i, e)| (e.name.clone(), i))
            .collect();
        if let Ok(private) = self.base.read_dir(&p) {
            for e in private {
                let mut child = p.clone();
                if child.last() != Some(&b'/') {
                    child.push(b'/')
                }
                child.extend_from_slice(&e.name);
                match positions.get(&e.name) {
                    Some(&i) if self.private_files.contains(&child) => entries[i] = e,
                    Some(_) => {}
                    None => {
                        positions.insert(e.name.clone(), entries.len());
                        entries.push(e);
                    }
                }
            }
        }
        // A host's directory listing leaves out `.` and `..`. Both come from
        // the mounted view, so their inodes are those `stat` reports.
        entries.retain(|e| e.name != b"." && e.name != b"..");
        let parent = match p.iter().rposition(|&b| b == b'/') {
            Some(0) | None => b"/".as_slice(),
            Some(i) => &p[..i],
        };
        let mut out = vec![
            DirectoryEntry {
                name: b".".to_vec(),
                inode: self.metadata(&p, true)?.inode,
                kind: 4,
            },
            DirectoryEntry {
                name: b"..".to_vec(),
                inode: self.metadata(parent, true)?.inode,
                kind: 4,
            },
        ];
        out.extend(entries);
        Ok(out)
    }
}
#[cfg(test)]
mod mount_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    static ID: AtomicU64 = AtomicU64::new(0);
    struct Fixture {
        fs: MountedFs,
        root: std::path::PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "paludarium-files-mount-{}-{}",
                std::process::id(),
                ID.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&root).unwrap();
            let mut fs = MountedFs::new(MemFs::new());
            fs.mount(
                b"/mnt".to_vec(),
                Arc::new(paludarium_host::NativeFs::new(&root).unwrap()),
            )
            .unwrap();
            Self { fs, root }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(std::mem::replace(
                &mut self.fs,
                MountedFs::new(MemFs::new()),
            ));
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }
    #[test]
    fn mount_open_metadata() {
        let x = Fixture::new();
        x.fs.open(b"/mnt/a", 66, 0o600)
            .unwrap()
            .write(b"value")
            .unwrap();
        assert_eq!(x.fs.metadata(b"/mnt/a", true).unwrap().size, 5);
        assert_eq!(&*x.fs.read_file(b"/mnt/a").unwrap(), b"value");
    }
    #[test]
    fn mount_directory_listing() {
        let x = Fixture::new();
        assert!(
            x.fs.read_dir(b"/")
                .unwrap()
                .iter()
                .any(|e| e.name == b"mnt")
        );
        x.fs.mkdir(b"/mnt/d", 0o700).unwrap();
        x.fs.open(b"/mnt/d/a", 66, 0o600).unwrap();
        assert!(
            x.fs.read_dir(b"/mnt/d")
                .unwrap()
                .iter()
                .any(|e| e.name == b"a")
        );
        x.fs.unlink(b"/mnt/d/a", false).unwrap();
        x.fs.unlink(b"/mnt/d", true).unwrap();
    }
    #[test]
    fn mount_directory_lists_itself_and_its_parent() {
        let x = Fixture::new();
        x.fs.mkdir(b"/mnt/d", 0o700).unwrap();
        x.fs.mkdir(b"/mnt/d/e", 0o700).unwrap();
        let inode = |p: &[u8]| x.fs.metadata(p, true).unwrap().inode;
        for (path, parent) in [
            (&b"/mnt/d/e"[..], &b"/mnt/d"[..]),
            (b"/mnt/d", b"/mnt"),
            (b"/mnt", b"/"),
            (b"/", b"/"),
        ] {
            let list = x.fs.read_dir(path).unwrap();
            assert_eq!(list[0].name, b".");
            assert_eq!(list[0].inode, inode(path));
            assert_eq!(list[0].kind, 4);
            assert_eq!(list[1].name, b"..");
            assert_eq!(list[1].inode, inode(parent));
            assert_eq!(list[1].kind, 4);
            assert_eq!(list.iter().filter(|e| e.name[0] == b'.').count(), 2);
        }
    }
    #[test]
    fn mount_lists_in_the_host_order() {
        let x = Fixture::new();
        for i in 0..40 {
            std::fs::write(x.root.join(format!("f{i}")), b"").unwrap();
        }
        let host: Vec<Vec<u8>> = std::fs::read_dir(&x.root)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_encoded_bytes())
            .collect();
        let listed: Vec<Vec<u8>> =
            x.fs.read_dir(b"/mnt")
                .unwrap()
                .into_iter()
                .skip(2)
                .map(|e| e.name)
                .collect();
        assert_eq!(listed, host);
    }
    #[test]
    fn mount_link_trailing_slash() {
        let x = Fixture::new();
        let fs = &x.fs;
        fs.open(b"/mnt/a", 66, 0o600).unwrap();
        fs.mkdir(b"/mnt/d", 0o700).unwrap();
        fs.symlink(b"a/", b"/mnt/s").unwrap();
        fs.symlink(b"none/", b"/mnt/t").unwrap();
        fs.symlink(b"d/", b"/mnt/u").unwrap();
        assert_eq!(fs.metadata(b"/mnt/s", true), Err(Errno::ENOTDIR));
        assert_eq!(fs.open(b"/mnt/s", 0, 0).err(), Some(Errno::ENOTDIR));
        // O_CREAT | O_RDWR
        for link in [&b"/mnt/s"[..], b"/mnt/t"] {
            assert_eq!(fs.open(link, 0o102, 0o600).err(), Some(Errno::EISDIR));
        }
        assert_eq!(fs.metadata(b"/mnt/none", false), Err(Errno::ENOENT));
        assert!(fs.metadata(b"/mnt/u", true).is_ok());
    }
    #[test]
    fn slashes_after_links_on_a_mount() {
        let fixture = Fixture::new();
        crate::files_tests::slashes_after_links(&fixture.fs, "/mnt");
        crate::files_tests::slashes_after_dots(&fixture.fs, "/mnt");
    }
    #[test]
    fn mount_link_unlink() {
        let x = Fixture::new();
        x.fs.open(b"/mnt/a", 66, 0o600).unwrap();
        x.fs.link(b"/mnt/a", b"/mnt/b").unwrap();
        assert_eq!(x.fs.metadata(b"/mnt/a", true).unwrap().links, 2);
        x.fs.unlink(b"/mnt/a", false).unwrap();
        assert_eq!(x.fs.metadata(b"/mnt/b", true).unwrap().links, 1);
    }
    #[test]
    fn mount_symlink() {
        let x = Fixture::new();
        x.fs.open(b"/mnt/a", 66, 0o600).unwrap();
        x.fs.symlink(b"a", b"/mnt/s").unwrap();
        assert_eq!(x.fs.readlink(b"/mnt/s").unwrap(), b"a");
        assert_eq!(
            x.fs.metadata(b"/mnt/s", false).unwrap().mode & 0o170000,
            0o120000
        );
        assert!(x.fs.metadata(b"/mnt/s", true).is_ok());
    }
    #[test]
    fn mount_rename() {
        let x = Fixture::new();
        x.fs.open(b"/mnt/a", 66, 0o600)
            .unwrap()
            .write(b"a")
            .unwrap();
        x.fs.rename(b"/mnt/a", b"/mnt/b").unwrap();
        assert_eq!(&*x.fs.read_file(b"/mnt/b").unwrap(), b"a");
        assert_eq!(x.fs.metadata(b"/mnt/a", true), Err(Errno::ENOENT));
    }
    #[test]
    fn mount_cross_device() {
        let x = Fixture::new();
        x.fs.open(b"/a", 66, 0o600).unwrap();
        assert_eq!(x.fs.link(b"/a", b"/mnt/a"), Err(Errno(18)));
        assert_eq!(x.fs.rename(b"/a", b"/mnt/a"), Err(Errno(18)));
    }
    #[test]
    fn mount_duplicate() {
        let mut x = Fixture::new();
        assert_eq!(
            x.fs.mount(b"/mnt".to_vec(), Arc::new(MemFs::new())),
            Err(Errno::EEXIST)
        );
    }
    #[test]
    fn mount_prefix_boundary() {
        let x = Fixture::new();
        assert!(x.fs.open(b"/mntx/a", 66, 0o600).is_err());
        assert!(std::fs::read_dir(&x.root).unwrap().next().is_none());
    }
    #[test]
    fn mount_private_to_host_link() {
        let x = Fixture::new();
        x.fs.open(b"/mnt/a", 66, 0o600)
            .unwrap()
            .write(b"host")
            .unwrap();
        x.fs.symlink(b"/mnt/a", b"/s").unwrap();
        assert_eq!(&*x.fs.read_file(b"/s").unwrap(), b"host");
    }
    #[test]
    fn mount_host_to_private_link() {
        let x = Fixture::new();
        x.fs.open(b"/a", 66, 0o600)
            .unwrap()
            .write(b"private")
            .unwrap();
        x.fs.symlink(b"/a", b"/mnt/s").unwrap();
        assert_eq!(&*x.fs.read_file(b"/mnt/s").unwrap(), b"private");
        assert_eq!(x.fs.readlink(b"/mnt/s").unwrap(), b"/a");
        assert_eq!(x.fs.metadata(b"/mnt/s", false).unwrap().size, 2);
    }
    #[test]
    fn rooted_view_keeps_links_and_dotdot_to_its_root() {
        let x = Fixture::new();
        x.fs.mkdir(b"/mnt/jail", 0o755).unwrap();
        x.fs.mkdir(b"/mnt/jail/d", 0o755).unwrap();
        for (path, text) in [(&b"/mnt/jail/f"[..], &b"in"[..]), (b"/f", b"out")] {
            x.fs.open(path, 66, 0o600).unwrap().write(text).unwrap();
        }
        x.fs.symlink(b"/f", b"/mnt/jail/d/abs").unwrap();
        x.fs.symlink(b"../../../../f", b"/mnt/jail/d/up").unwrap();
        let jail = x.fs.rooted(b"/mnt/jail").unwrap();
        assert_eq!(jail.root(), b"/mnt/jail");
        for path in [
            &b"/mnt/jail/d/abs"[..],
            b"/mnt/jail/d/up",
            b"/mnt/jail/../../f",
        ] {
            assert_eq!(&*jail.read_file(path).unwrap(), b"in");
        }
        // A path that does not pass through the root is not held back.
        assert_eq!(&*jail.read_file(b"/mnt/../f").unwrap(), b"out");
        // The view shares the filesystem with the machine's.
        jail.mkdir(b"/mnt/jail/new", 0o755).unwrap();
        assert!(x.fs.metadata(b"/mnt/jail/new", false).is_ok());
        assert_eq!(&*x.fs.read_file(b"/mnt/jail/d/abs").unwrap(), b"out");
        let mut fs = MountedFs::new(MemFs::new());
        let _view = fs.rooted(b"/");
        assert!(fs.mount(b"/m".to_vec(), Arc::new(MemFs::new())).is_err());
    }
    #[test]
    fn failfs_view_refuses_a_links_absolute_target() {
        let x = Fixture::new();
        x.fs.mkdir(b"/mnt/d", 0o755).unwrap();
        x.fs.open(b"/mnt/d/f", 66, 0o600)
            .unwrap()
            .write(b"in")
            .unwrap();
        x.fs.symlink(b"/mnt/d/f", b"/mnt/d/abs").unwrap();
        x.fs.symlink(b"/", b"/mnt/d/slash").unwrap();
        x.fs.symlink(b"f", b"/mnt/d/rel").unwrap();
        let failfs = x.fs.failfs_rooted().unwrap();
        // A link's absolute target would start again at failfs's root,
        // which refuses every lookup.
        for path in [&b"/mnt/d/abs"[..], b"/mnt/d/slash", b"/mnt/d/abs/x"] {
            assert_eq!(failfs.metadata(path, true).unwrap_err(), Errno::EOPNOTSUPP);
            assert_eq!(failfs.read_file(path).unwrap_err(), Errno::EOPNOTSUPP);
        }
        assert!(failfs.metadata(b"/mnt/d/abs", false).is_ok());
        assert_eq!(failfs.readlink(b"/mnt/d/abs").unwrap(), b"/mnt/d/f");
        // A relative one, and `..` up to the filesystem's root, as before.
        for path in [&b"/mnt/d/rel"[..], b"/mnt/d/../../../mnt/d/f"] {
            assert_eq!(&*failfs.read_file(path).unwrap(), b"in");
        }
        // The machine's view and the rooted ones are as they were.
        assert_eq!(&*x.fs.read_file(b"/mnt/d/abs").unwrap(), b"in");
        let rooted = x.fs.rooted(b"/mnt").unwrap();
        assert_eq!(&*rooted.read_file(b"/mnt/d/rel").unwrap(), b"in");
        assert!(MemFs::new().failfs_rooted().is_some());
    }
    #[test]
    fn mount_link_dotdot_namespace() {
        let x = Fixture::new();
        x.fs.mkdir(b"/mnt/d", 0o700).unwrap();
        x.fs.open(b"/mnt/a", 66, 0o600)
            .unwrap()
            .write(b"a")
            .unwrap();
        x.fs.symlink(b"/mnt/d", b"/s").unwrap();
        assert_eq!(&*x.fs.read_file(b"/s/../a").unwrap(), b"a");
    }
    #[test]
    fn mount_cross_namespace_loop() {
        let x = Fixture::new();
        x.fs.symlink(b"/mnt/s", b"/s").unwrap();
        x.fs.symlink(b"/s", b"/mnt/s").unwrap();
        assert_eq!(x.fs.metadata(b"/s", true), Err(Errno(40)));
    }
    #[test]
    fn mount_link_lifetime() {
        let x = Fixture::new();
        x.fs.symlink(b"/a", b"/mnt/s").unwrap();
        x.fs.link(b"/mnt/s", b"/mnt/t").unwrap();
        x.fs.unlink(b"/mnt/s", false).unwrap();
        assert_eq!(x.fs.readlink(b"/mnt/t").unwrap(), b"/a");
        assert_eq!(lock(&x.fs.targets).len(), 1);
        x.fs.unlink(b"/mnt/t", false).unwrap();
        assert!(lock(&x.fs.targets).is_empty());
    }
    #[test]
    fn mount_relative_link_after_rename() {
        let x = Fixture::new();
        x.fs.mkdir(b"/mnt/d", 0o700).unwrap();
        x.fs.mkdir(b"/mnt/e", 0o700).unwrap();
        x.fs.open(b"/mnt/e/a", 66, 0o600)
            .unwrap()
            .write(b"new")
            .unwrap();
        x.fs.symlink(b"a", b"/mnt/d/s").unwrap();
        x.fs.rename(b"/mnt/d/s", b"/mnt/e/s").unwrap();
        assert_eq!(&*x.fs.read_file(b"/mnt/e/s").unwrap(), b"new");
        assert_eq!(
            std::fs::read_link(x.root.join("e/s")).unwrap(),
            std::path::PathBuf::from("a")
        );
    }
    #[test]
    fn mount_root_private_preload() {
        let x = Fixture::new();
        std::fs::write(x.root.join("program"), b"host").unwrap();
        let base = MemFs::new();
        base.open(b"/program", 66, 0o600)
            .unwrap()
            .write(b"private")
            .unwrap();
        let mut fs = MountedFs::new(base);
        fs.mount(
            b"/".to_vec(),
            Arc::new(paludarium_host::NativeFs::new(&x.root).unwrap()),
        )
        .unwrap();
        assert_eq!(&*fs.read_file(b"/program").unwrap(), b"private");
        assert_eq!(std::fs::read(x.root.join("program")).unwrap(), b"host");
        assert!(
            fs.read_dir(b"/")
                .unwrap()
                .iter()
                .any(|e| e.name == b"program")
        );
    }
    #[test]
    fn files_kept_in_memory_in_a_mount_have_numbers_of_their_own() {
        let base = MemFs::new();
        for folder in [&b"/d"[..], b"/d/in", b"/e"] {
            base.mkdir(folder, 0o755).unwrap();
        }
        for file in [&b"/d/in/f"[..], b"/e/out"] {
            drop(base.open(file, 0o102, 0o600).unwrap());
        }
        base.link(b"/d/in/f", b"/e/linked").unwrap();
        let inode = |fs: &dyn HostFs, path: &[u8]| fs.metadata(path, false).unwrap().inode;
        let before = inode(&base, b"/d/in/f");
        let outside = inode(&base, b"/e/out");
        let mut fs = MountedFs::new(base);
        fs.mount(b"/d".to_vec(), Arc::new(MemFs::new())).unwrap();
        // A second mount, above it, moves nothing twice.
        fs.mount(b"/".to_vec(), Arc::new(MemFs::new())).unwrap();
        let now = inode(&fs.base, b"/d/in/f");
        assert_eq!(now, before + SHOWN_IN_A_MOUNT);
        assert_eq!((now as f64) as u64, now);
        assert_eq!(now as u32, before as u32);
        assert_eq!(inode(&fs.base, b"/e/linked"), now);
        assert_eq!(fs.base.metadata(b"/e/linked", false).unwrap().links, 2);
        assert_eq!(inode(&fs.base, b"/e/out"), outside + SHOWN_IN_A_MOUNT);
        // One made since, in a removed one's place for example.
        drop(fs.base.open(b"/e/new", 0o102, 0o600).unwrap());
        assert!(inode(&fs.base, b"/e/new") > SHOWN_IN_A_MOUNT);
        let opened = fs.base.open(b"/d/in/f", 0, 0).unwrap();
        assert_eq!(opened.stat().unwrap().inode, now);
    }
    #[test]
    fn mount_private_nested_preload() {
        let x = Fixture::new();
        let base = MemFs::new();
        base.mkdir(b"/d", 0o700).unwrap();
        base.open(b"/d/program", 66, 0o600)
            .unwrap()
            .write(b"private")
            .unwrap();
        let mut fs = MountedFs::new(base);
        fs.mount(
            b"/".to_vec(),
            Arc::new(paludarium_host::NativeFs::new(&x.root).unwrap()),
        )
        .unwrap();
        assert_eq!(&*fs.read_file(b"/d/program").unwrap(), b"private");
        assert!(fs.read_dir(b"/").unwrap().iter().any(|e| e.name == b"d"));
        assert!(
            fs.read_dir(b"/d")
                .unwrap()
                .iter()
                .any(|e| e.name == b"program")
        );
        assert!(!x.root.join("d").exists());
    }
    #[test]
    fn read_at_keeps_position() {
        let x = Fixture::new();
        // The mounted host directory and the in-memory root.
        for path in [&b"/mnt/f"[..], b"/f"] {
            let file = x.fs.open(path, 66, 0o600).unwrap();
            file.write(b"abcdef").unwrap();
            file.seek(1, 0).unwrap();
            let mut buf = [0; 8];
            assert_eq!(file.read_at(2, &mut buf).unwrap(), 4);
            assert_eq!(&buf[..4], b"cdef");
            assert_eq!(file.read_at(9, &mut buf).unwrap(), 0);
            assert_eq!(file.read_at(1 << 62, &mut buf).unwrap(), 0);
            assert_eq!(file.seek(0, 1).unwrap(), 1);
        }
    }
    #[test]
    fn write_at_keeps_position() {
        let x = Fixture::new();
        for path in [&b"/mnt/w"[..], b"/w"] {
            let file = x.fs.open(path, 66, 0o600).unwrap();
            file.write(b"abcdef").unwrap();
            file.seek(1, 0).unwrap();
            assert_eq!(file.write_at(4, b"XYZ").unwrap(), 3);
            assert_eq!(file.seek(0, 1).unwrap(), 1);
            let mut buf = [0; 8];
            assert_eq!(file.read_at(0, &mut buf).unwrap(), 7);
            assert_eq!(&buf[..7], b"abcdXYZ");
            // Read-only, and append-mode, which appends whatever the offset.
            let read_only = x.fs.open(path, 0, 0).unwrap();
            assert_eq!(read_only.write_at(0, b"q"), Err(Errno::EBADF));
            let append = x.fs.open(path, 1026, 0).unwrap();
            assert_eq!(append.write_at(0, b"!").unwrap(), 1);
            assert_eq!(file.read_at(0, &mut buf).unwrap(), 8);
            assert_eq!(&buf, b"abcdXYZ!");
        }
    }
    /// An open names the mount its file is on as the list of the mounts does,
    /// a link into another one followed.
    #[test]
    fn an_open_names_the_mount_the_file_is_on() {
        let x = Fixture::new();
        for rooted in [false, true] {
            let mut fs = MountedFs::new(MemFs::new());
            let mut points = vec!["/a", "/longer"];
            if rooted {
                points.push("/");
            }
            for point in points {
                let host = x.root.join(format!("on{}", point.replace('/', "-")));
                std::fs::create_dir_all(host.join("longer")).unwrap();
                std::fs::create_dir_all(host.join("a")).unwrap();
                let host = Arc::new(paludarium_host::NativeFs::new(&host).unwrap());
                fs.mount(point.into(), host).unwrap();
            }
            fs.symlink(b"/longer/f", b"/l").unwrap();
            let at = |point: &[u8]| {
                let mounts = fs.mounts();
                let found = mounts.iter().find(|mount| mount.path == point);
                Some(found.unwrap().device)
            };
            for (path, point) in [("/f", "/"), ("/a/f", "/a"), ("/longer/f", "/longer")] {
                let (_, on) = fs
                    .open_on_device(path.as_bytes(), 0o102, 0o600.into())
                    .unwrap();
                assert_eq!(on, at(point.as_bytes()), "{path} {rooted}");
            }
            let (_, on) = fs.open_on_device(b"/l", 0, 0.into()).unwrap();
            assert_eq!(on, at(b"/longer"), "{rooted}");
        }
    }
}
