//! For tests here and in the kernel: a host whose directories ignore case,
//! as macOS and Windows have them, on any host.
use paludarium_host::{DirectoryEntry, FileHandle, FileStat, HostFs, New};
use paludarium_types::Errno;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Every directory ignores case but for `plain` and those below it, as each
/// of NTFS and ext4 has its own answer; with `tells` none does.
pub(crate) struct Folding<F> {
    pub(crate) files: F,
    pub(crate) tells: bool,
    /// A rename to another spelling of the same name changes nothing, as on
    /// Linux.
    pub(crate) keeps: bool,
    /// The inode number every file has, 0 for a host that gives none.
    pub(crate) inode: Option<u64>,
    /// With this, the numbers are given out again, the lowest free one first:
    /// the files that have them, by their own.
    pub(crate) reused: Option<Mutex<Vec<Option<u64>>>>,
    /// How often the host was asked for a listed name, or for its spellings.
    pub(crate) asked: Arc<AtomicUsize>,
}
fn folded(name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name).to_lowercase();
    name.replace('ß', "ss").replace("a\u{308}", "ä")
}
/// The last name of `p`.
fn last(p: &[u8]) -> &[u8] {
    p.rsplit(|&b| b == b'/').next().unwrap_or_default()
}
fn child(directory: &[u8], name: &[u8]) -> Vec<u8> {
    let slash: &[u8] = if directory == b"/" { b"" } else { b"/" };
    [directory, slash, name].concat()
}
/// The directory `p` is in.
fn above(p: &[u8]) -> &[u8] {
    match p.iter().rposition(|&b| b == b'/') {
        Some(at) if at > 0 => &p[..at],
        _ => b"/",
    }
}
impl<F: HostFs> Folding<F> {
    pub(crate) fn new(files: F, tells: bool) -> Self {
        Self {
            files,
            tells,
            keeps: false,
            inode: None,
            reused: None,
            asked: Arc::default(),
        }
    }
    fn folds(&self, directory: &[u8]) -> bool {
        !self.tells && !directory.starts_with(b"/plain")
    }
    /// The number of the file whose own is `inode`.
    fn number(&self, inode: u64) -> u64 {
        let Some(reused) = &self.reused else {
            return self.inode.unwrap_or(inode);
        };
        let mut files = reused.lock().unwrap();
        let has = |file: Option<u64>| files.iter().position(|&f| f == file);
        let at = has(Some(inode))
            .or_else(|| has(None))
            .unwrap_or(files.len());
        if at == files.len() {
            files.push(None);
        }
        files[at] = Some(inode);
        at as u64 + 1
    }
    /// Does `call`, which may take the last name of the file at `p`, whose
    /// number is free then.
    fn taking<T>(&self, p: &[u8], call: impl FnOnce() -> Result<T, Errno>) -> Result<T, Errno> {
        let was = self.files.metadata(p, false).ok();
        let done = call()?;
        let there = self.files.metadata(p, false).ok().map(|now| now.inode);
        if let (Some(reused), Some(was)) = (&self.reused, was)
            && was.links < 2
            && there != Some(was.inode)
        {
            let mut files = reused.lock().unwrap();
            files
                .iter_mut()
                .filter(|f| **f == Some(was.inode))
                .for_each(|f| *f = None);
        }
        Ok(done)
    }
    /// The path of `p`, from the mount, by the names listed.
    fn listed(&self, p: &[u8]) -> Vec<u8> {
        let mut at = b"/".to_vec();
        for name in p.split(|&b| b == b'/').filter(|name| !name.is_empty()) {
            if name == b"." {
                continue;
            }
            let names = self.files.read_dir(&at).unwrap_or_default();
            let mut names = names.into_iter().map(|e| e.name);
            let exact = self.files.metadata(&child(&at, name), false).is_ok();
            let other = (!exact && self.folds(&at))
                .then(|| names.find(|other| folded(other) == folded(name)))
                .flatten();
            at = child(&at, other.as_deref().unwrap_or(name));
        }
        at
    }
}
impl<F: HostFs> HostFs for Folding<F> {
    fn open_as(&self, p: &[u8], flags: u32, new: New) -> Result<Arc<dyn FileHandle>, Errno> {
        self.files.open_as(&self.listed(p), flags, new)
    }
    fn metadata(&self, p: &[u8], follow: bool) -> Result<FileStat, Errno> {
        let mut stat = self.files.metadata(&self.listed(p), follow)?;
        stat.inode = self.number(stat.inode);
        Ok(stat)
    }
    fn takes_spellings(&self, p: &[u8]) -> bool {
        self.asked.fetch_add(1, Ordering::SeqCst);
        // As macOS, which tells of a directory by a file that is in it.
        self.metadata(p, false).is_ok() && self.folds(above(&[b"/", p].concat()))
    }
    fn listed_name(&self, p: &[u8]) -> Option<Vec<u8>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let listed = self.listed(p);
        self.files.metadata(&listed, false).ok()?;
        (last(&listed) != last(p)).then(|| last(&listed).to_vec())
    }
    fn mkdir_as(&self, p: &[u8], new: New) -> Result<(), Errno> {
        self.files.mkdir_as(&self.listed(p), new)
    }
    fn unlink(&self, p: &[u8], directory: bool) -> Result<(), Errno> {
        let p = self.listed(p);
        self.taking(&p, || self.files.unlink(&p, directory))
    }
    fn link(&self, a: &[u8], b: &[u8]) -> Result<(), Errno> {
        self.files.link(&self.listed(a), &self.listed(b))
    }
    fn symlink_as(&self, target: &[u8], p: &[u8], new: New) -> Result<(), Errno> {
        self.files.symlink_as(target, &self.listed(p), new)
    }
    fn readlink(&self, p: &[u8]) -> Result<Vec<u8>, Errno> {
        self.files.readlink(&self.listed(p))
    }
    /// To another spelling of the same name, as macOS and Windows do it.
    fn rename(&self, a: &[u8], b: &[u8]) -> Result<(), Errno> {
        let (from, mut to) = (self.listed(a), self.listed(b));
        if from == to && !self.keeps {
            to = child(above(&to), last(b));
        }
        self.taking(&to, || self.files.rename(&from, &to))
    }
    fn rename_with(&self, a: &[u8], b: &[u8], flags: u32) -> Result<(), Errno> {
        if flags == 0 {
            return self.rename(a, b);
        }
        self.files
            .rename_with(&self.listed(a), &self.listed(b), flags)
    }
    fn set_mode(&self, p: &[u8], mode: u32) -> Result<(), Errno> {
        self.files.set_mode(&self.listed(p), mode)
    }
    fn read_dir(&self, p: &[u8]) -> Result<Vec<DirectoryEntry>, Errno> {
        self.files.read_dir(&self.listed(p))
    }
}
