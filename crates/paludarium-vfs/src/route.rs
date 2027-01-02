//! A path with where its walk starts, and the file system for such paths.
use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use paludarium_host::{DirectoryEntry, FileHandle, FileStat, FsStats, New, Xattrs};
use paludarium_types::Errno;

use crate::{FileSystem, HeldMount, MountPin, MountPoint, ReadOnly, StepUp};

/// The place of a directory on its mount, and a name in it.
type Held<'a> = (Vec<u8>, &'a [u8]);

/// Where the walk of a [`Route`]'s path starts.
#[derive(Clone)]
enum Start {
    /// At the machine's root, on top of all that is mounted.
    Root,
    /// At the first `length` bytes of the path, on `mount`, below whatever
    /// covers that directory since.
    Mount {
        mount: HeldMount,
        length: usize,
        /// The number of the directory, where it was there and is removed:
        /// whatever is there by now is another.
        removed: Option<u64>,
    },
}
/// An absolute path and where its walk starts. The path itself says nothing of
/// a directory that something was mounted on later: a program in it, or with a
/// descriptor of it, still looks names up below that mount. Its text
/// ([`Self::shown`], [`Self::into_shown`], or as a `[u8]`) says it no more, and
/// what is made of that starts at the root.
#[derive(Clone)]
pub struct Route {
    start: Start,
    path: Vec<u8>,
}
impl Route {
    /// `path` walked from the machine's root.
    #[must_use]
    pub fn from_root(path: impl Into<Vec<u8>>) -> Self {
        Self {
            start: Start::Root,
            path: path.into(),
        }
    }
    /// The directory `path` on `mount`, below what covers it. Slashes after its
    /// name are no part of it.
    #[must_use]
    pub fn on(mount: HeldMount, mut path: Vec<u8>) -> Self {
        while path.len() > 1 && path.ends_with(b"/") {
            path.pop();
        }
        let length = path.len();
        Self {
            start: Start::Mount {
                mount,
                length,
                removed: None,
            },
            path,
        }
    }
    /// The directory numbered `inode` that was at `path` on `mount` and is
    /// removed. It has no names in it, and is in the directory that it was in.
    fn removed(mount: HeldMount, path: Vec<u8>, inode: u64) -> Self {
        let mut route = Self::on(mount, path);
        if let Start::Mount { removed, .. } = &mut route.start {
            *removed = Some(inode);
        }
        route
    }
    /// Whether this is itself a removed directory that is still held, by its
    /// number ([`Walks::removed`]), and not its path alone.
    #[must_use]
    pub fn is_removed(&self) -> bool {
        self.removed_start().is_some() && self.start().is_some_and(|(_, at)| at == self.path)
    }
    pub(crate) fn removed_start(&self) -> Option<u64> {
        match self.start {
            Start::Mount { removed, .. } => removed,
            Start::Root => None,
        }
    }
    /// The path as programs are told it, and by its length: another place may
    /// have the same one.
    #[must_use]
    pub fn shown(&self) -> &[u8] {
        &self.path
    }
    /// [`Self::shown`], when the place itself is needed no more.
    #[must_use]
    pub fn into_shown(self) -> Vec<u8> {
        self.path
    }
    /// The place `rest` leads to from here, which may hold `..` and links.
    #[must_use]
    pub fn join(&self, rest: &[u8]) -> Self {
        let mut path = Vec::with_capacity(self.path.len() + 1 + rest.len());
        path.extend_from_slice(&self.path);
        if !path.ends_with(b"/") {
            path.push(b'/');
        }
        path.extend_from_slice(rest);
        Self {
            start: self.start.clone(),
            path,
        }
    }
    /// Where the walk starts, and what it looks up from there on.
    #[must_use]
    pub fn parted(&self) -> (Self, &[u8]) {
        match &self.start {
            Start::Root => (Self::from_root("/"), &self.path),
            Start::Mount { length, .. } => (self.prefix(*length), &self.path[*length..]),
        }
    }
    /// Puts a slash after the path, unless it has one.
    pub fn end_in_slash(&mut self) {
        if !self.path.ends_with(b"/") {
            self.path.push(b'/');
        }
    }
    /// Puts `text` after the path as it is, with no slash between.
    #[must_use]
    pub fn followed_by(mut self, text: &[u8]) -> Self {
        self.path.extend_from_slice(text);
        self
    }
    /// The first `length` bytes of the path, from the same start if that is
    /// in them, else from the root.
    #[must_use]
    pub fn prefix(&self, length: usize) -> Self {
        let start = match &self.start {
            Start::Mount { length: at, .. } if *at > length => Start::Root,
            start => start.clone(),
        };
        Self {
            start,
            path: self.path[..length].to_vec(),
        }
    }
    /// The directory that holds its last name, from a path without spare
    /// slashes: `/` for one in the root, and for one that names no directory,
    /// as the empty path of a file that has none.
    #[must_use]
    pub fn parent(&self) -> Self {
        match self.path.iter().rposition(|&b| b == b'/') {
            Some(end) => self.prefix(end.max(1)),
            None => Self::from_root("/"),
        }
    }
    /// The path without `.`, `..` and spare slashes, as
    /// [`crate::normalize_path`] takes them out, from the same start unless a
    /// `..` goes up to it or above.
    ///
    /// # Errors
    ///
    /// Those of [`crate::normalize_path`].
    pub fn normalized(&self) -> Result<Self, Errno> {
        let path = crate::normalize_path(&self.path)?;
        let Start::Mount { length, .. } = self.start else {
            return Ok(Self::from_root(path));
        };
        let mut at = self.prefix(length);
        for name in self.path[length..].split(|&b| b == b'/') {
            match name {
                b"" | b"." => {}
                b".." => at.climb(),
                name => at = at.join(name),
            }
        }
        Ok(at)
    }
    /// Takes the last name off a path without `.`, `..`, links and spare
    /// slashes. What is left is walked from the root once it is the directory
    /// the walk started in, or one above. That is where `..` leads if that
    /// directory itself is covered. If one above it is, the file system's `..`
    /// stays below the cover, as [`Walks::holder`] does.
    pub fn climb(&mut self) {
        let end = self.path.iter().rposition(|&b| b == b'/').unwrap_or(0);
        self.path.truncate(end.max(1));
        if matches!(self.start, Start::Mount { length, .. } if self.path.len() <= length) {
            self.start = Start::Root;
        }
    }
    /// Whether it keeps the mount a walk started on. One that keeps none is
    /// walked from the root by its text; so is one whose mount is no longer
    /// here ([`Walks::at`]).
    #[must_use]
    pub fn keeps_start(&self) -> bool {
        matches!(self.start, Start::Mount { .. })
    }
    /// The unique ID of the mount the walk starts on, if not at the root.
    #[must_use]
    pub fn starts_on(&self) -> Option<u64> {
        self.start().map(|(on, _)| on.unique())
    }
    /// The mount the walk starts on and its directory there, if not at the
    /// root.
    pub(crate) fn start(&self) -> Option<(&HeldMount, &[u8])> {
        match &self.start {
            Start::Root => None,
            Start::Mount { mount, length, .. } => Some((mount, &self.path[..*length])),
        }
    }
}
/// Its text ([`Self::shown`]), to look at: nothing here finds a file by it.
impl Deref for Route {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.path
    }
}
/// By its text alone, as `[u8]` has no start.
impl<T: AsRef<[u8]> + ?Sized> PartialEq<T> for Route {
    fn eq(&self, text: &T) -> bool {
        self.path == text.as_ref()
    }
}
/// Of one path and one start.
impl PartialEq for Route {
    fn eq(&self, other: &Self) -> bool {
        let start = |place: &Self| {
            let (on, at) = place.start()?;
            Some((on.unique(), at.len(), place.removed_start()))
        };
        self.path == other.path && start(self) == start(other)
    }
}
impl Eq for Route {}
impl fmt::Debug for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.path.escape_ascii())?;
        match self.start() {
            Some((on, at)) => write!(f, " from {} on {}", at.escape_ascii(), on.unique()),
            None => Ok(()),
        }
    }
}

/// What a [`Walks`] has its file system by.
pub trait OfFiles {
    fn files(&self) -> &dyn FileSystem;
}
impl OfFiles for Arc<dyn FileSystem> {
    fn files(&self) -> &dyn FileSystem {
        &**self
    }
}
impl OfFiles for &dyn FileSystem {
    fn files(&self) -> &dyn FileSystem {
        *self
    }
}
/// A file system whose files are found by [`Route`]s alone: a path from the
/// root has to be said to be one ([`Route::from_root`]). That is also how a
/// place is lost whose text alone was kept ([`Route::into_shown`]).
#[derive(Clone)]
pub struct Walks<F = Arc<dyn FileSystem>>(F);
impl Walks {
    #[must_use]
    pub fn new(fs: Arc<dyn FileSystem>) -> Self {
        Self(fs)
    }
    /// The file system for paths that are from the root, whatever names them.
    #[must_use]
    pub fn whole(&self) -> &Arc<dyn FileSystem> {
        &self.0
    }
    /// The file system in which [`Route::shown`] of `place` leads there. One
    /// whose mount this namespace has not is walked from the root.
    #[must_use]
    pub fn at(&self, place: &Route) -> Arc<dyn FileSystem> {
        self.started(place).unwrap_or_else(|| Arc::clone(&self.0))
    }
    /// This one where the mount of `writer` allows the changes to its file
    /// system ([`FileSystem::allowed_by`]).
    #[must_use]
    pub fn allowed_by(&self, writer: Option<&MountPin>) -> Self {
        let allowed = writer.and_then(|writer| self.0.allowed_by(writer));
        Self(allowed.unwrap_or_else(|| Arc::clone(&self.0)))
    }
    /// The directory that holds `place`, a path as [`Route::climb`] takes:
    /// unlike there, the one the file is in, also below what covers it. None
    /// for the root. Not for the root of a detached tree, which nothing holds:
    /// this gives the machine's for it. A place with no start is held by what
    /// its text tells ([`Route::parent`]): the root for one that names no
    /// directory, as the empty path of a file that has none.
    #[must_use]
    pub fn holder(&self, place: &Route) -> Option<Route> {
        if place.path == b"/" {
            return None;
        }
        let Some((on, at)) = place.start() else {
            return Some(place.parent());
        };
        let mut above = place.clone();
        above.climb();
        if place.path == at {
            if let Some(above) = self.above_removed(place) {
                return Some(above);
            }
            let held = self.0.above(on, at);
            return Some(held.map_or(above, |(on, above)| Route::on(on, above)));
        }
        // Still in the directory it starts in, or that one.
        above.start = place.start.clone();
        Some(above)
    }
    /// [`Route::normalized`], with each `..` leading where [`Self::up`] says.
    ///
    /// # Errors
    ///
    /// Those of [`crate::normalize_path`].
    pub fn normalized(&self, place: &Route) -> Result<Route, Errno> {
        let whole = place.normalized()?;
        let Some((_, start)) = place.start() else {
            return Ok(whole);
        };
        let mut at = place.prefix(start.len());
        for name in place.path[start.len()..].split(|&b| b == b'/') {
            match name {
                b"" | b"." => {}
                b".." => at = self.up(&at).unwrap_or(at),
                name => at = at.join(name),
            }
        }
        Ok(at)
    }
}
impl<'a> Walks<&'a dyn FileSystem> {
    /// The walks of a file system that is another's.
    #[must_use]
    pub fn of(fs: &'a dyn FileSystem) -> Self {
        Self(fs)
    }
}
/// The calls of a [`FileSystem`], each on a [`Route`].
impl<F: OfFiles> Walks<F> {
    /// The place at `path`, which has no symbolic link, on the mount of unique
    /// ID `on`, where another mount covers it ([`FileSystem::covered`]): none
    /// where its path alone leads there.
    #[must_use]
    pub fn covered(&self, on: u64, path: &[u8]) -> Option<Route> {
        let mount = self.0.files().covered(on, path)?;
        Some(Route::on(mount, path.to_vec()))
    }
    /// `place` on the topmost of the mounts on it, for the directory a walk
    /// started in on a mount below one that covers it since: where a `..`
    /// leads that stays there, at the root of all or of a process.
    ///
    /// None where nothing is on it, for a place with no start, which is
    /// walked from the root, and for one below the start directory: the names
    /// to it are looked up from the start and come into what covers them, so
    /// what is on its path on the start's mount may be a mount the walk is
    /// not on. None too at the root of a tree that was taken off, where a
    /// lookup stays.
    #[must_use]
    pub fn into_cover(&self, place: &Route) -> Option<Route> {
        let (on, at) = place.start()?;
        let tree_root = crate::namespace::detached(at) && !at[2..].contains(&b'/');
        if place.path != at || tree_root {
            return None;
        }
        let top = self.0.files().over(on, at)?;
        (top.unique() != on.unique()).then(|| Route::on(top, at.to_vec()))
    }
    /// Where `..` leads from `place`, a path as [`Route::climb`] takes: the
    /// directory that holds it, and on into what is mounted on that one. Like
    /// [`Route::climb`] while that directory is inside the one the walk
    /// started in; at that one and above it, the directory is the one on the
    /// mount the walk started on, whatever was mounted above it since. It is
    /// the step of a walk: what asks which directory holds a file, as a check
    /// that goes upwards does, takes [`Self::holder`], which enters no mount.
    /// It knows no root of a process either: its caller stops there.
    ///
    /// None for the root, unless the walk started there below what is mounted
    /// on it since: the step stays at the root and goes on into that. None
    /// too for a start that is on a mount here which no directory holds, as
    /// the root of a tree that was taken off, and for that root by its text,
    /// which has one name in it. A start whose mount is not
    /// here is walked by its text, and so is the step up from it.
    #[must_use]
    pub fn up(&self, place: &Route) -> Option<Route> {
        if place.path == b"/" {
            return self.into_cover(place);
        }
        let mut above = place.clone();
        above.climb();
        let Some((on, at)) = place.start() else {
            let taken_off = crate::namespace::detached(&place.path) && above.path == b"/";
            return (!taken_off).then_some(above);
        };
        if above.path.len() > at.len() {
            return Some(above);
        }
        if place.path != at {
            let top = self.0.files().over(on, at).unwrap_or_else(|| on.clone());
            return Some(Route::on(top, at.to_vec()));
        }
        if let Some(above) = self.above_removed(place) {
            return Some(above);
        }
        // One look at the mounts tells which of the three it is.
        match self.0.files().step_up(on, at) {
            StepUp::To(top, above) => Some(Route::on(top, above)),
            StepUp::Stays => None,
            // By the text, as the place is walked.
            StepUp::NotHere => Some(above),
        }
    }
    /// The directory numbered `inode` that was at `path` on the mount of unique
    /// ID `on` and is removed, where something still holds it
    /// ([`FileSystem::removed_on`]).
    #[must_use]
    pub fn removed(&self, on: u64, path: &[u8], inode: u64) -> Option<Route> {
        let mount = self.0.files().removed_on(on, path, inode)?;
        Some(Route::removed(mount, path.to_vec(), inode))
    }
    /// The directory that the removed one `place` was in, where that is removed
    /// too: by its number, as `place` keeps it.
    fn above_removed(&self, place: &Route) -> Option<Route> {
        let (on, _) = place.start()?;
        let inode = place.removed_start()?;
        let above = self.started(place)?.removed_above(inode)?;
        let mut at = place.clone();
        at.climb();
        Some(Route::removed(on.clone(), at.path, above))
    }
    /// The file system that walks from where `route` starts, if not at the root
    /// and its mount is here.
    fn started(&self, route: &Route) -> Option<Arc<dyn FileSystem>> {
        let fs = self.0.files();
        let (on, at) = route.start()?;
        match route.removed_start() {
            Some(inode) => fs.at_removed(on, at, inode),
            None => fs.below(on, at),
        }
    }
    /// `call` on the file system of [`Walks::at`] and the path there.
    fn walked<T>(&self, route: &Route, call: impl FnOnce(&dyn FileSystem, &[u8]) -> T) -> T {
        let fs = self.0.files();
        match self.started(route) {
            Some(below) => call(&*below, &route.path),
            None => call(fs, &route.path),
        }
    }
    /// The root that a `..` stays at, a path from the machine's.
    #[must_use]
    pub fn root(&self) -> &[u8] {
        self.0.files().root()
    }
    /// [`Self::root`] as the place a walk from it starts in, an absolute
    /// link's too: on its mount where [`Self::rooted`] found it from a start,
    /// else its path.
    #[must_use]
    pub fn root_place(&self) -> Route {
        let fs = self.0.files();
        let root = fs.root().to_vec();
        match fs.root_mount() {
            Some(on) if let Some(inode) = fs.root_removed() => Route::removed(on, root, inode),
            Some(on) => Route::on(on, root),
            None => Route::from_root(root),
        }
    }
    /// [`FileSystem::rooted`] at the directory `route` leads to.
    #[must_use]
    pub fn rooted(&self, route: &Route) -> Option<Arc<dyn FileSystem>> {
        self.walked(route, |fs, path| fs.rooted(path))
    }
    pub fn metadata(&self, route: &Route, follow: bool) -> Result<FileStat, Errno> {
        self.walked(route, |fs, path| fs.metadata(path, follow))
    }
    pub fn metadata_on(&self, route: &Route, follow: bool) -> Result<(FileStat, u64), Errno> {
        self.walked(route, |fs, path| fs.metadata_on(path, follow))
    }
    pub fn open(&self, route: &Route, flags: u32, mode: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        self.walked(route, |fs, path| fs.open(path, flags, mode))
    }
    /// [`HostFs::open_as`](paludarium_host::HostFs::open_as).
    pub fn open_as(
        &self,
        route: &Route,
        flags: u32,
        new: New,
    ) -> Result<Arc<dyn FileHandle>, Errno> {
        self.walked(route, |fs, path| fs.open_as(path, flags, new))
    }
    /// [`HostFs::walk_end`](paludarium_host::HostFs::walk_end), with the
    /// end as a place: from the start of `route` where that is a directory
    /// below a cover, which a walk that is told here has not left.
    pub fn walk_end(&self, route: &Route, follow: bool) -> Option<(Route, bool)> {
        let fs = self.0.files();
        match self.started(route) {
            Some(below) => {
                let (path, there) = below.walk_end(&route.path, follow)?;
                let start = route.start.clone();
                Some((Route { start, path }, there))
            }
            None => {
                let (path, there) = fs.walk_end(&route.path, follow)?;
                Some((Route::from_root(path), there))
            }
        }
    }
    pub fn mkdir_as(&self, route: &Route, new: New) -> Result<(), Errno> {
        self.walked(route, |fs, path| fs.mkdir_as(path, new))
    }
    pub fn unlink(&self, route: &Route, directory: bool) -> Result<(), Errno> {
        self.walked(route, |fs, path| fs.unlink(path, directory))
    }
    pub fn readlink(&self, route: &Route) -> Result<Vec<u8>, Errno> {
        self.walked(route, |fs, path| fs.readlink(path))
    }
    pub fn follow_link(&self, route: &Route) -> Result<Vec<u8>, Errno> {
        self.walked(route, |fs, path| fs.follow_link(path))
    }
    pub fn read_dir(&self, route: &Route) -> Result<Vec<DirectoryEntry>, Errno> {
        self.walked(route, |fs, path| fs.read_dir(path))
    }
    pub fn statfs(&self, route: &Route) -> Result<FsStats, Errno> {
        self.walked(route, |fs, path| fs.statfs(path))
    }
    pub fn make_socket(&self, route: &Route, new: New) -> Result<FileStat, Errno> {
        self.walked(route, |fs, path| fs.make_socket(path, new))
    }
    pub fn make_fifo(&self, route: &Route, new: New) -> Result<FileStat, Errno> {
        self.walked(route, |fs, path| fs.make_fifo(path, new))
    }
    pub fn tmpfile(
        &self,
        route: &Route,
        flags: u32,
        new: New,
    ) -> Result<Arc<dyn FileHandle>, Errno> {
        self.walked(route, |fs, path| fs.tmpfile(path, flags, new))
    }
    pub fn with_xattrs(
        &self,
        route: &Route,
        follow: bool,
        f: &mut dyn FnMut(&mut Xattrs),
    ) -> Result<(), Errno> {
        self.walked(route, |fs, path| fs.with_xattrs(path, follow, f))
    }
    pub fn with_attributes(
        &self,
        route: &Route,
        follow: bool,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        self.walked(route, |fs, path| fs.with_attributes(path, follow, f))
    }
    pub fn change_xattrs(
        &self,
        route: &Route,
        follow: bool,
        f: &mut dyn FnMut(&mut Xattrs),
    ) -> Result<(), Errno> {
        self.walked(route, |fs, path| fs.change_xattrs(path, follow, f))
    }
    pub fn change_attributes(
        &self,
        route: &Route,
        follow: bool,
        f: &mut dyn FnMut(&mut u32),
    ) -> Result<(), Errno> {
        self.walked(route, |fs, path| fs.change_attributes(path, follow, f))
    }
    pub fn set_mode(&self, route: &Route, mode: u32) -> Result<(), Errno> {
        self.walked(route, |fs, path| fs.set_mode(path, mode))
    }
    pub fn set_owner(
        &self,
        route: &Route,
        follow: bool,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), Errno> {
        self.walked(route, |fs, path| fs.set_owner(path, follow, uid, gid))
    }
    pub fn set_times(
        &self,
        route: &Route,
        follow: bool,
        atime: Option<i128>,
        mtime: Option<i128>,
    ) -> Result<(), Errno> {
        self.walked(route, |fs, path| fs.set_times(path, follow, atime, mtime))
    }
    pub fn device(&self, route: &Route) -> u64 {
        self.walked(route, |fs, path| fs.device(path))
    }
    pub fn device_at(&self, route: &Route, follow: bool) -> u64 {
        self.walked(route, |fs, path| fs.device_at(path, follow))
    }
    pub fn mount_id(&self, route: &Route) -> u64 {
        self.walked(route, |fs, path| fs.mount_id(path))
    }
    pub fn mount_id_at(&self, route: &Route, follow: bool) -> u64 {
        self.walked(route, |fs, path| fs.mount_id_at(path, follow))
    }
    pub fn mount_root(&self, route: &Route) -> Vec<u8> {
        self.walked(route, |fs, path| fs.mount_root(path))
    }
    pub fn held_mount(&self, route: &Route, follow: bool) -> Option<HeldMount> {
        self.walked(route, |fs, path| fs.held_mount(path, follow))
    }
    pub fn held_there(&self, route: &Route) -> Option<HeldMount> {
        self.walked(route, |fs, path| fs.held_there(path))
    }
    pub fn mount_pin(&self, route: &Route) -> Option<MountPin> {
        self.walked(route, |fs, path| fs.mount_pin(path))
    }
    pub fn statfs_flags(&self, route: &Route) -> u64 {
        self.walked(route, |fs, path| fs.statfs_flags(path))
    }
    pub fn read_only(&self, route: &Route, follow: bool) -> ReadOnly {
        self.walked(route, |fs, path| fs.read_only(path, follow))
    }
    pub fn memory_path(&self, route: &Route, inode: u64) -> Option<Vec<u8>> {
        self.walked(route, |fs, path| fs.memory_path(path, inode))
    }
    /// `call` with the file system that walks both paths, and those. Two that
    /// start in different directories are walked from the directories that hold
    /// their last names, which one file system can where those are on one mount:
    /// on two they are `EXDEV`, as in `do_renameat2` before its last lookups.
    fn both<T>(
        &self,
        (old, new): (&Route, &Route),
        call: impl FnOnce(&dyn FileSystem, &[u8], &[u8]) -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        const EXDEV: Errno = Errno(18);
        let start = |route: &Route| {
            let (on, at) = route.start()?;
            Some((on.unique(), at.to_vec(), route.removed_start()))
        };
        if start(old) == start(new) {
            return self.walked(old, |fs, _| call(fs, &old.path, &new.path));
        }
        let ((on, from), (other, to)) = (self.held_name(old)?, self.held_name(new)?);
        if on.unique() != other.unique() {
            return Err(EXDEV);
        }
        let fs = self
            .0
            .files()
            .below_either(&on, [&from.0, &to.0])
            .ok_or(EXDEV)?;
        let named = |(at, name): Held<'_>| Route::from_root(at).join(name).into_shown();
        call(&*fs, &named(from), &named(to))
    }
    /// The directory that holds the last name of `route`, by its mount and its
    /// place there, and that name with the slashes after it.
    fn held_name<'a>(&self, route: &'a Route) -> Result<(HeldMount, Held<'a>), Errno> {
        let end = route.path.iter().rposition(|&b| b != b'/').unwrap_or(0);
        let slash = route.path[..end].iter().rposition(|&b| b == b'/');
        let name = slash.map_or(0, |at| at + 1);
        let holder = route.prefix(name.max(1));
        let place = self.walked(&holder, |fs, path| fs.place(path))?;
        let (on, at) = place.ok_or(Errno(18))?; // EXDEV
        Ok((on, (at, &route.path[name..])))
    }
    pub fn link(&self, old: &Route, new: &Route) -> Result<(), Errno> {
        self.both((old, new), |fs, old, new| fs.link(old, new))
    }
    pub fn rename_with(&self, old: &Route, new: &Route, flags: u32) -> Result<(), Errno> {
        self.both((old, new), |fs, old, new| fs.rename_with(old, new, flags))
    }
    pub fn symlink_as(&self, target: &[u8], route: &Route, new: New) -> Result<(), Errno> {
        self.walked(route, |fs, path| fs.symlink_as(target, path, new))
    }
    pub fn link_file(&self, file: &dyn FileHandle, new: &Route) -> Result<(), Errno> {
        self.walked(new, |fs, path| fs.link_file(file, path))
    }
    #[must_use]
    pub fn mounts(&self) -> Vec<MountPoint> {
        self.0.files().mounts()
    }
    #[must_use]
    pub fn any_read_only(&self) -> bool {
        self.0.files().any_read_only()
    }
}

#[cfg(test)]
#[path = "route_tests.rs"]
mod tests;
