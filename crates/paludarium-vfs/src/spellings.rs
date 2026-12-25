//! The names a mount is on, or a bind mount shows, in directories of the
//! host that take several spellings for one name, as upper and lower case
//! on macOS and Windows: Linux's mounts are on dentries, which a lookup by
//! any of them finds.
use crate::{FileSystem, normalize_path};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError};

/// How many names are kept before those no mount needs any more are looked
/// for.
const KEPT: usize = 256;

/// A directory's names here, each with its inode, and which inodes they are.
#[derive(Default)]
struct Names {
    inodes: HashMap<Vec<u8>, u64>,
    named: HashMap<u64, usize>,
}
impl Names {
    fn insert(&mut self, name: Vec<u8>, inode: u64) {
        self.remove(&name);
        *self.named.entry(inode).or_default() += 1;
        self.inodes.insert(name, inode);
    }
    fn remove(&mut self, name: &[u8]) {
        if let Some(inode) = self.inodes.remove(name)
            && let Some(names) = self.named.get_mut(&inode)
        {
            *names -= 1;
            if *names == 0 {
                self.named.remove(&inode);
            }
        }
    }
}
/// The names by the mount from start-up whose files they are and their
/// directory in the lower file system.
type Directories = HashMap<Vec<u8>, HashMap<Vec<u8>, Names>>;
#[derive(Default)]
struct Known {
    directories: Directories,
    /// How many names there may be before [`Spellings::crowded`].
    limit: usize,
}
/// What every table of a machine shares. It is empty on a host that tells
/// the spellings apart, where a walk only reads [`Spellings::any`].
#[derive(Default)]
pub(crate) struct Spellings {
    any: AtomicBool,
    known: RwLock<Known>,
    /// Held to read from before an operation learns names until the mount
    /// they are for is in its table, so that [`Self::retain`] keeps them.
    learning: RwLock<()>,
}
/// `name` in `directory`.
fn child(directory: &[u8], name: &[u8]) -> Vec<u8> {
    let slash: &[u8] = if directory.ends_with(b"/") { b"" } else { b"/" };
    [directory, slash, name].concat()
}
/// The directory of `path` and its last name.
fn split(path: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = path.iter().rposition(|&b| b == b'/')?;
    (at + 1 < path.len()).then(|| (&path[..at.max(1)], &path[at + 1..]))
}
impl Spellings {
    fn read(&self) -> RwLockReadGuard<'_, Known> {
        self.known.read().unwrap_or_else(PoisonError::into_inner)
    }
    fn write(&self) -> RwLockWriteGuard<'_, Known> {
        self.known.write().unwrap_or_else(PoisonError::into_inner)
    }
    /// Keeps every name learned from now on while the guard lasts. First
    /// drops those no mount needs any more, `used` giving what the mounts
    /// need ([`Self::retain`]), if there are many and nobody else is learning.
    pub(crate) fn learning(
        &self,
        used: impl FnOnce() -> Vec<(Vec<u8>, Vec<u8>)>,
    ) -> RwLockReadGuard<'_, ()> {
        if self.crowded() {
            let alone = match self.learning.try_write() {
                Ok(alone) => Some(alone),
                Err(TryLockError::Poisoned(alone)) => Some(alone.into_inner()),
                Err(TryLockError::WouldBlock) => None,
            };
            if alone.is_some() {
                self.retain(&used());
            }
        }
        self.learning.read().unwrap_or_else(PoisonError::into_inner)
    }
    pub(crate) fn any(&self) -> bool {
        self.any.load(Ordering::SeqCst)
    }
    /// The name kept here that the file `name` in `directory`, whose inode is
    /// `inode`, is listed by, if it is another spelling of it.
    pub(crate) fn kept(
        &self,
        fs: &dyn FileSystem,
        (base, directory): (&[u8], &[u8]),
        name: &[u8],
        inode: u64,
    ) -> Option<Vec<u8>> {
        {
            let known = self.read();
            let names = known.directories.get(base)?.get(directory)?;
            if names.inodes.contains_key(name) || !names.named.contains_key(&inode) {
                return None;
            }
        }
        let listed = fs.listed_name(&child(directory, name))?;
        let known = self.read();
        let names = known.directories.get(base)?.get(directory)?;
        names.inodes.contains_key(&listed).then_some(listed)
    }
    /// Keeps each name of the resolved `path` whose directory takes other
    /// spellings of it, as that directory lists it; `path` by those names. A
    /// path that `fixed` tells of keeps its last name as it is.
    pub(crate) fn learn(
        &self,
        fs: &dyn FileSystem,
        base: &[u8],
        path: &[u8],
        fixed: impl Fn(&[u8]) -> bool,
    ) -> Vec<u8> {
        let mut at = b"/".to_vec();
        for name in path.split(|&b| b == b'/').filter(|name| !name.is_empty()) {
            let typed = child(&at, name);
            if !fs.takes_spellings(&typed) || fixed(&typed) {
                at = typed;
                continue;
            }
            let listed = fs.listed_name(&typed).unwrap_or_else(|| name.to_vec());
            let next = child(&at, &listed);
            if let Ok(stat) = fs.metadata(&next, false)
                && stat.inode != 0
            {
                self.keep(fs, (base, &at), listed, stat.inode);
            }
            at = next;
        }
        at
    }
    fn keep(
        &self,
        fs: &dyn FileSystem,
        (base, directory): (&[u8], &[u8]),
        name: Vec<u8>,
        inode: u64,
    ) {
        // Another name of the same file is a link to it, or a spelling the
        // directory no longer lists.
        let others: Vec<Vec<u8>> = {
            let known = self.read();
            let names = known
                .directories
                .get(base)
                .and_then(|there| there.get(directory));
            names
                .into_iter()
                .filter(|names| names.named.contains_key(&inode))
                .flat_map(|names| &names.inodes)
                .filter(|(other, at)| **at == inode && **other != name)
                .map(|(other, _)| other.clone())
                .collect()
        };
        let gone = others.into_iter().filter(|other| {
            let other = child(directory, other);
            fs.metadata(&other, false).is_err() || fs.listed_name(&other).is_some()
        });
        let gone: Vec<Vec<u8>> = gone.collect();
        let mut known = self.write();
        let there = known.directories.entry(base.to_vec()).or_default();
        let names = there.entry(directory.to_vec()).or_default();
        for other in gone {
            names.remove(&other);
        }
        names.insert(name, inode);
        self.any.store(true, Ordering::SeqCst);
    }
    /// Keeps the names below the directory `old` below `new` too, as it was
    /// renamed to it, and with `swap` the other way round as well.
    pub(crate) fn moved(&self, base: &[u8], old: &[u8], new: &[u8], swap: bool) {
        let mut known = self.write();
        let Some(there) = known.directories.get_mut(base) else {
            return;
        };
        let mut copies = Vec::new();
        for (from, to) in [(old, new), (new, old)]
            .into_iter()
            .take(1 + usize::from(swap))
        {
            for (directory, names) in &*there {
                if crate::namespace::within(directory, from) {
                    let at = [to, &directory[from.len()..]].concat();
                    copies.push((at, names.inodes.clone()));
                }
            }
        }
        for (at, inodes) in copies {
            let names = there.entry(at).or_default();
            for (name, inode) in inodes {
                names.insert(name, inode);
            }
        }
    }
    /// Forgets the name of `path` and those below it, as it was renamed.
    pub(crate) fn forget(&self, base: &[u8], path: &[u8]) {
        if !self.any() {
            return;
        }
        let mut known = self.write();
        let Some(there) = known.directories.get_mut(base) else {
            return;
        };
        if let Some((directory, name)) = split(path)
            && let Some(names) = there.get_mut(directory)
        {
            names.remove(name);
        }
        there.retain(|directory, names| {
            !crate::namespace::within(directory, path) && !names.inodes.is_empty()
        });
        self.settled(&mut known);
    }
    fn settled(&self, known: &mut Known) {
        known.directories.retain(|_, there| !there.is_empty());
        self.any
            .store(!known.directories.is_empty(), Ordering::SeqCst);
    }
    fn count(known: &Known) -> usize {
        let there = known.directories.values().flat_map(HashMap::values);
        there.map(|names| names.inodes.len()).sum()
    }
    /// Whether so many names are kept that those of mounts that are gone
    /// should go ([`Self::retain`]).
    fn crowded(&self) -> bool {
        self.any() && {
            let known = self.read();
            Self::count(&known) > known.limit.max(KEPT)
        }
    }
    /// Keeps the names on the way to `used`, each a path of the files of a
    /// mount from start-up, alone.
    fn retain(&self, used: &[(Vec<u8>, Vec<u8>)]) {
        let mut wanted = HashSet::new();
        for (base, path) in used {
            let mut path = &path[..];
            while let Some((directory, name)) = split(path) {
                if !wanted.insert((&base[..], directory, name)) {
                    break;
                }
                path = directory;
            }
        }
        let mut known = self.write();
        let mut kept = 0;
        for (base, there) in &mut known.directories {
            there.retain(|directory, names| {
                let gone: Vec<Vec<u8>> = names
                    .inodes
                    .keys()
                    .filter(|name| !wanted.contains(&(&base[..], &directory[..], &name[..])))
                    .cloned()
                    .collect();
                kept += names.inodes.len() - gone.len();
                for name in &gone {
                    names.remove(name);
                }
                !names.inodes.is_empty()
            });
        }
        known.limit = 2 * kept;
        self.settled(&mut known);
    }
    /// How many names are kept.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        Self::count(&self.read())
    }
}
/// The last name of `path` as it is spelled there, if it has one to spell.
pub(crate) fn last_name(path: &[u8]) -> Option<&[u8]> {
    let end = path.iter().rposition(|&b| b != b'/')? + 1;
    let (_, name) = split(&path[..end])?;
    (name != b"." && name != b"..").then_some(name)
}
/// `path` with `name` as its last name.
pub(crate) fn renamed_last(path: &[u8], name: &[u8]) -> Vec<u8> {
    let path = normalize_path(path).unwrap_or_else(|_| path.to_vec());
    match split(&path) {
        Some((directory, _)) => child(directory, name),
        None => path,
    }
}
