//! The names that mounts are on, or that bind mounts show, in directories of
//! the host that take several spellings for one name, as upper and lower case
//! on macOS and Windows: Linux's mounts are on dentries, which a lookup by
//! any of them finds.
//!
//! Where a mount is, its own paths alone say, by the names it was given: a
//! walk by another spelling is led to those. [`Names`] is made from them
//! again after each change, with the number (inode) of each file named, so
//! that a walk asks the host about a spelling only for a file that is one of
//! them.
use crate::{FileSystem, normalize_path};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

/// The names of one directory that mounts are on, below or show.
#[derive(Clone, Default)]
struct Directory {
    /// Each with its file's number: none where the directory tells spellings
    /// apart, or the host gives no number.
    numbers: HashMap<Vec<u8>, Option<u64>>,
    named: HashMap<u64, Vec<Vec<u8>>>,
    /// The files among them that a mount from start-up is below: the lower
    /// file system finds it by the names it was given alone.
    fixed: HashSet<u64>,
}
/// Why a path is among the [`Names`].
enum Named {
    /// It is above a mount from start-up.
    Fixed,
    /// A mount is there.
    Place,
    /// A bind mount shows it.
    Shown,
}
/// By the mount from start-up whose files they are and their directory in
/// the lower file system.
#[derive(Default)]
pub(crate) struct Names {
    /// The changes of the mounts these take in.
    at: u64,
    directories: HashMap<Vec<u8>, HashMap<Vec<u8>, Directory>>,
    /// The directories a name was left out of, as there was no such file, each
    /// with its base.
    missing: Vec<(Vec<u8>, Vec<u8>)>,
}
impl Names {
    fn directory(&self, base: &[u8], directory: &[u8]) -> Option<&Directory> {
        self.directories.get(base)?.get(directory)
    }
    fn has(&self, base: &[u8], directory: &[u8], name: &[u8]) -> bool {
        self.directory(base, directory)
            .is_some_and(|names| names.numbers.contains_key(name))
    }
    /// Adds each name of `path` below `base`, with the number `old` has for
    /// its file, or else the one the file has now.
    pub(crate) fn add(&mut self, old: &Self, fs: &dyn FileSystem, base: &[u8], path: &[u8]) {
        self.add_all(old, fs, base, path, &Named::Place);
    }
    /// [`Self::add`] of what a bind mount shows, which may be gone: such a
    /// name is left out, as another file can have it later.
    pub(crate) fn add_shown(&mut self, old: &Self, fs: &dyn FileSystem, base: &[u8], path: &[u8]) {
        self.add_all(old, fs, base, path, &Named::Shown);
    }
    /// [`Self::add`] of the names above a mount from start-up, before any
    /// others: each spelling of one leads where it did without other mounts,
    /// so none is taken for another.
    pub(crate) fn fix(&mut self, old: &Self, fs: &dyn FileSystem, base: &[u8], path: &[u8]) {
        self.add_all(old, fs, base, path, &Named::Fixed);
    }
    fn add_all(&mut self, old: &Self, fs: &dyn FileSystem, base: &[u8], path: &[u8], why: &Named) {
        let mut at = base.to_vec();
        for name in below(base, path) {
            let next = child(&at, name);
            if !self.has(base, &at, name) {
                let known = old
                    .directory(base, &at)
                    .and_then(|names| names.numbers.get(name));
                let number = match known {
                    Some(known) => *known,
                    None => number(fs, &next),
                };
                // Its directory cannot be asked about without the file.
                let gone = || fs.metadata(&next, false).is_err();
                if known.is_none() && number.is_none() && matches!(why, Named::Shown) && gone() {
                    self.missing.push((base.to_vec(), at));
                    return;
                }
                let there = self.directories.entry(base.to_vec()).or_default();
                let names = there.entry(at).or_default();
                names.numbers.insert(name.to_vec(), number);
                if let Some(number) = number {
                    names.named.entry(number).or_default().push(name.to_vec());
                    if matches!(why, Named::Fixed) {
                        names.fixed.insert(number);
                    }
                }
            }
            at = next;
        }
    }
    /// Whether `path` is one of the names.
    pub(crate) fn has_path(&self, base: &[u8], path: &[u8]) -> bool {
        split(path).is_some_and(|(directory, name)| self.has(base, directory, name))
    }
    /// Whether a directory at or below `base` takes several spellings of a
    /// name here.
    pub(crate) fn takes_spellings(&self, base: &[u8]) -> bool {
        let there = self.directories.get(base);
        there.is_some_and(|there| there.values().any(|names| !names.named.is_empty()))
    }
    /// Whether a name in a directory above `path` had no file when these were
    /// made, which it may have by now.
    pub(crate) fn missing(&self, base: &[u8], path: &[u8]) -> bool {
        let above = |directory: &[u8]| crate::namespace::within(path, directory);
        let mut missing = self.missing.iter();
        missing.any(|(of, directory)| of == base && above(directory))
    }
    /// Whether a file named here has the number `number`: no other has a name
    /// here by another spelling ([`Self::kept`]).
    pub(crate) fn has_number(&self, number: u64) -> bool {
        let mut there = self.directories.values().flat_map(HashMap::values);
        there.any(|directory| directory.named.contains_key(&number))
    }
    /// The name here that `path`, a file whose number is `number`, has by
    /// another spelling: the host lists the two as one, where it lists each
    /// of a file's links.
    pub(crate) fn kept(
        &self,
        fs: &dyn FileSystem,
        base: &[u8],
        path: &[u8],
        number: u64,
    ) -> Option<Vec<u8>> {
        let (directory, name) = split(path)?;
        let names = self.directory(base, directory)?;
        if names.numbers.contains_key(name) || names.fixed.contains(&number) {
            return None;
        }
        let others = names.named.get(&number)?;
        let listed = fs.listed_name(path);
        let listed = listed.as_deref().unwrap_or(name);
        let same = |other: &&Vec<u8>| {
            **other == listed || fs.listed_name(&child(directory, other)).as_deref() == Some(listed)
        };
        others.iter().find(same).cloned()
    }
}
/// The number of the file at `path`, where its directory takes other
/// spellings of its name.
fn number(fs: &dyn FileSystem, path: &[u8]) -> Option<u64> {
    let takes = fs.takes_spellings(path);
    let stat = takes.then(|| fs.metadata(path, false).ok()).flatten()?;
    (stat.inode != 0).then_some(stat.inode)
}

/// What every table of a machine shares. On a host that tells the spellings
/// apart, a walk only reads [`Spellings::any`].
#[derive(Default)]
pub(crate) struct Spellings {
    any: AtomicBool,
    /// How often a table's mounts changed.
    changes: AtomicU64,
    names: RwLock<Arc<Names>>,
}
impl Spellings {
    /// Whether a mount was ever in a directory that takes several spellings.
    pub(crate) fn any(&self) -> bool {
        self.any.load(Ordering::SeqCst)
    }
    /// The mounts of a table changed.
    pub(crate) fn changed(&self) {
        self.changes.fetch_add(1, Ordering::SeqCst);
    }
    /// How often they did, from 1: the mounts of start-up are no change, and
    /// their names are to be made too.
    pub(crate) fn changes(&self) -> u64 {
        self.changes.load(Ordering::SeqCst) + 1
    }
    /// The names, as the last change but perhaps the newest left them.
    pub(crate) fn names(&self) -> Arc<Names> {
        Arc::clone(&self.names.read().unwrap_or_else(PoisonError::into_inner))
    }
    /// The names, if they are those after the last change.
    pub(crate) fn current(&self) -> Option<Arc<Names>> {
        let names = self.names();
        (names.at == self.changes()).then_some(names)
    }
    /// A call named a file. One of a name that was left out may be that, by
    /// this spelling or another: such names are looked for again.
    pub(crate) fn named(&self) {
        if self.any() && !self.names().missing.is_empty() {
            self.changed();
        }
    }
    /// The names `add` gives to an empty [`Names`], from the ones before, of
    /// the mounts as they were after `at` changes.
    pub(crate) fn made(&self, at: u64, add: impl FnOnce(&Names, &mut Names)) -> Arc<Names> {
        let mut names = self.names.write().unwrap_or_else(PoisonError::into_inner);
        if names.at < at {
            let mut new = Names {
                at,
                ..Names::default()
            };
            add(&names, &mut new);
            *names = Arc::new(new);
        }
        Arc::clone(&names)
    }
    /// Forgets which files the names of `paths` and those below them are, as
    /// a rename changed them: they are looked at again.
    pub(crate) fn forget(&self, base: &[u8], paths: [&[u8]; 2]) {
        let mut names = self.names.write().unwrap_or_else(PoisonError::into_inner);
        let mut new = Names::default();
        for (of, there) in &names.directories {
            for (at, directory) in there {
                let gone = |path: &[u8]| {
                    of == base && paths.iter().any(|p| crate::namespace::within(path, p))
                };
                let mut directory = directory.clone();
                directory.numbers.retain(|name, _| !gone(&child(at, name)));
                directory.named.retain(|_, names| {
                    names.retain(|name| !gone(&child(at, name)));
                    !names.is_empty()
                });
                let there = new.directories.entry(of.clone()).or_default();
                there.insert(at.clone(), directory);
            }
        }
        *names = Arc::new(new);
        drop(names);
        self.changed();
    }
    /// Sees whether a directory on the way to `path`, a file on the mount from
    /// start-up at `base` where a mount goes or whose files one shows, takes
    /// several spellings of its name there: `true` for the first such.
    pub(crate) fn seen(&self, fs: &dyn FileSystem, base: &[u8], path: &[u8]) -> bool {
        let mut at = base.to_vec();
        !self.any()
            && below(base, path).any(|name| {
                at = child(&at, name);
                number(fs, &at).is_some()
            })
            && !self.any.swap(true, Ordering::SeqCst)
    }
    /// How many names there are.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        let names = self.names();
        let there = names.directories.values().flat_map(HashMap::values);
        there.map(|directory| directory.numbers.len()).sum()
    }
}
/// The names of `path` below `base`, which it is in.
fn below<'a>(base: &[u8], path: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    let rest = path.get(base.len()..).unwrap_or_default();
    rest.split(|&b| b == b'/').filter(|name| !name.is_empty())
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
