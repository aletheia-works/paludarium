//! Where a path that `mount`'s calls take leads once a link of `/proc` on
//! its way jumped to a file: a process's `cwd`, `root` or `exe`, or one in
//! its `fd` directory. Such a link leads to the file on the mount it is on,
//! which may be one of another mount namespace, whose paths name other
//! files in the caller's. So the walk keeps the namespace it is in beside
//! the path, and takes one name after the other, checking each directory
//! as it searches it. A path that goes through no such link is left to
//! [`super::mount_path`] as it is.
use super::{Generated, tasks};
use crate::permissions::{MAY_EXEC, permission};
use crate::proc::{OwnEntry, TaskEntry};
use crate::proc_mounts::View;
use crate::syscalls::Context;
use paludarium_host::FileStat;
use paludarium_types::Errno;
use paludarium_vfs::{GeneratedAt, NamespacedFs, Route};
use std::sync::Arc;
use std::sync::atomic::Ordering;

const TYPE: u32 = 0o170000;
const DIRECTORY: u32 = 0o040000;
const SYMLINK: u32 = 0o120000;
const ELOOP: Errno = Errno(40);
/// As many links as one walk follows (`MAXSYMLINKS`).
const MOST_LINKS: usize = 40;

/// Where a link the kernel generates leads.
enum Link {
    /// To a file, by its path in the mount namespace with that number.
    File(Vec<u8>, u64),
    /// To a file no path names, which its own link alone leads to.
    Unnamed,
    /// By its text, as any symbolic link.
    Text(Vec<u8>),
    /// To a program's file whose name is removed, of the caller's mount
    /// namespace or, with true, of another.
    Removed(bool),
    /// To a file, of a program or a descriptor, on no mount of a namespace: a
    /// memfd, or a file on a mount that was detached.
    Unmounted,
    /// To a directory on a mount that was unmounted: by its path in the mount
    /// namespace with this number, empty for one no path names. It is no
    /// mount's to change, but names below it are looked up.
    Left(Vec<u8>, u64),
    /// To a file of the kernel's own that is on no mount to change.
    Other,
}
/// A file the kernel generates, as the walk found it on a mount.
struct Made {
    /// Its own path, from the machine's root.
    file: Vec<u8>,
    view: Option<Arc<View>>,
    flags: u32,
}
impl Made {
    fn at(at: GeneratedAt) -> Option<Self> {
        Generated::of(&at.file).kernels().then(|| Self {
            view: View::of(at.instance, at.kept.as_ref()),
            file: at.file,
            flags: at.flags,
        })
    }
    /// The file `name` in this directory.
    fn child(&self, name: &[u8]) -> Option<Self> {
        let file = super::child_of(&self.file, name);
        Generated::of(&file).kernels().then(|| Self {
            file,
            view: self.view.clone(),
            flags: self.flags,
        })
    }
}
/// How a walk ended: with the path of a descriptor's link whose file no path
/// names, or with none where the walk is.
type Ended = Result<Option<Vec<u8>>, Unled>;
/// Why a walk leads to no file of the caller's mount namespace.
pub(super) enum Unled {
    /// It fails on the way.
    Fails(Errno),
    /// It leads to a file in another namespace, on a `shared` mount or not.
    Elsewhere { shared: bool },
}
impl From<Errno> for Unled {
    fn from(e: Errno) -> Self {
        Self::Fails(e)
    }
}
impl Unled {
    /// The errno of a call that changes a mount of the caller's.
    pub(super) fn errno(self, c: &Context<'_>) -> Errno {
        match self {
            Self::Fails(e) => e,
            Self::Elsewhere { .. } => crate::mounts::refused_elsewhere(c),
        }
    }
}
/// Where a walk is: at `path`, resolved, in the mount namespace numbered
/// `namespace`, whose files `fs` has.
struct Walk<'a, 'b> {
    c: &'a Context<'b>,
    own: u64,
    namespace: u64,
    fs: Arc<NamespacedFs>,
    path: Vec<u8>,
    made: Option<Made>,
    /// Whether a link of `/proc` jumped to a file by now.
    jumped: bool,
    /// Whether the last name's link led to a program that no path names, or to
    /// a file or directory on a mount that was unmounted.
    removed: bool,
    /// Whether that is a directory on a mount that was unmounted.
    left: bool,
}

/// Where `raw` from `dir`, its last link followed with `follow`, leads if a
/// link of `/proc` on the way jumps to a file ([`self`]): its path in the
/// caller's mount namespace, resolved but for a last link that is not
/// followed. A file in another namespace is no mount's of the caller's
/// ([`Unled::Elsewhere`]), but `ENOTDIR` first for one that
/// is no directory where a `directory` is asked for. None for any other
/// path.
pub(super) fn led(
    c: &Context<'_>,
    dir: u64,
    raw: &[u8],
    (follow, directory): (bool, bool),
) -> Ended {
    walked(c, dir, raw, (follow, directory)).0
}
/// Whether `raw` from `dir` ends at the `exe` link of a process whose
/// program is removed: a file still, which is no mount's root.
pub(super) fn to_removed(c: &Context<'_>, dir: u64, raw: &[u8], follow: bool) -> bool {
    walked(c, dir, raw, (follow, false)).1
}
/// Whether [`to_removed`] tells of a directory on a mount that was unmounted.
pub(super) fn to_left(c: &Context<'_>, dir: u64, raw: &[u8], follow: bool) -> bool {
    walk(c, dir, raw, (follow, false)).is_some_and(|(walk, _)| walk.left)
}
/// [`led`], with [`to_removed`].
fn walked(
    c: &Context<'_>,
    dir: u64,
    raw: &[u8],
    (follow, directory): (bool, bool),
) -> (Ended, bool) {
    let Some((walk, ended)) = walk(c, dir, raw, (follow, directory)) else {
        return (Ok(None), false);
    };
    let led = match ended {
        Ok(None) if walk.namespace != walk.own => Err(Unled::Elsewhere {
            shared: walk.fs.target(&walk.path).is_ok_and(|at| at.shared),
        }),
        Ok(None) => Ok(from_root(&c.files.root(), walk.path)),
        ended => ended,
    };
    (led, walk.removed)
}
/// The walk of `raw` from `dir` and how it ended, if a link of `/proc` on
/// the way jumped to a file.
fn walk<'a, 'b>(
    c: &'a Context<'b>,
    dir: u64,
    raw: &[u8],
    (follow, directory): (bool, bool),
) -> Option<(Walk<'a, 'b>, Ended)> {
    if raw.is_empty() {
        return None;
    }
    let start = if raw.first() == Some(&b'/') {
        Ok(c.files.root())
    } else {
        // Its place on the mount that shows it, whose view the walk takes.
        (c.files.named(dir, b".".to_vec())).map(Route::into_shown)
    };
    let start = paludarium_vfs::normalize_path(&start.ok()?).ok()?;
    let own = c.files.mount_table().namespace_id();
    let fs = c.files.namespaced();
    let mut walk = Walk {
        c,
        own,
        namespace: own,
        made: made_at(&fs, &c.files.root(), &start),
        fs,
        path: start,
        jumped: false,
        removed: false,
        left: false,
    };
    walk.settle();
    let ended = walk.go(raw, follow, directory);
    walk.jumped.then_some((walk, ended))
}
/// `path`, from the machine's root, as an absolute path of a process whose
/// root is `root`: none for one outside of it.
fn from_root(root: &[u8], path: Vec<u8>) -> Option<Vec<u8>> {
    if root == b"/" {
        return Some(path);
    }
    match path.strip_prefix(root)? {
        [] => Some(b"/".to_vec()),
        rest => rest.starts_with(b"/").then(|| rest.to_vec()),
    }
}
/// The file of the kernel's at the resolved `path`.
fn made_at(fs: &NamespacedFs, root: &[u8], path: &[u8]) -> Option<Made> {
    let (root, path) = (Route::from_root(root), Route::from_root(path));
    super::generated_mount_at(fs, &root, &path).and_then(Made::at)
}
/// The names of `path`, the last one first.
fn names(path: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    path.split(|&b| b == b'/')
        .rev()
        .filter(|name| !name.is_empty())
        .map(<[u8]>::to_vec)
}

impl Walk<'_, '_> {
    /// Starts at the process's own directory where the working directory is
    /// kept by the name of the link to it (`/proc/self`).
    fn settle(&mut self) {
        if self.made.is_none() || !self.stat().is_ok_and(|stat| stat.mode & TYPE == SYMLINK) {
            return;
        }
        if let Ok(Link::Text(text)) = self.generated_link() {
            self.up();
            let mut names: Vec<_> = names(&text).collect();
            while let Some(name) = names.pop() {
                self.enter(&name);
            }
        }
    }
    /// Walks `raw`: the walk is then where it leads, or this gives the path
    /// of a descriptor's link whose file no path names. It ends at a
    /// `directory`, or fails, as after a slash at the end of `raw` or of a
    /// last link's text.
    fn go(&mut self, raw: &[u8], follow: bool, directory: bool) -> Ended {
        let mut directory = directory || raw.ends_with(b"/");
        let follow = follow || directory;
        let mut pending: Vec<Vec<u8>> = names(raw).collect();
        let mut links = 0;
        while let Some(name) = pending.pop() {
            let here = self.stat()?;
            if here.mode & TYPE != DIRECTORY {
                return Err(Errno::ENOTDIR.into());
            }
            self.search(&here)?;
            match &name[..] {
                b"." => continue,
                b".." => {
                    self.up();
                    continue;
                }
                _ => {}
            }
            self.enter(&name);
            let followed = follow || !pending.is_empty();
            // What is not there has no link to follow; that is told below,
            // or by the call for a last name.
            let stat = match self.stat() {
                Ok(stat) => stat,
                Err(_) if pending.is_empty() && self.namespace == self.own => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            if stat.mode & TYPE != SYMLINK || !followed {
                continue;
            }
            links += 1;
            if links > MOST_LINKS {
                return Err(ELOOP.into());
            }
            let text = if let Some(made) = &self.made {
                if made.flags & paludarium_vfs::mount_flags::NOSYMFOLLOW != 0 {
                    return Err(ELOOP.into());
                }
                let file = made.file.clone();
                match self.generated_link()? {
                    Link::File(path, namespace) => {
                        self.jump(path, namespace)?;
                        continue;
                    }
                    Link::Left(..) if pending.is_empty() && !directory => {
                        self.jumped = true;
                        self.removed = true;
                        self.left = true;
                        return Err(Errno::EINVAL.into());
                    }
                    Link::Left(path, _) if path.is_empty() => return Err(Errno::ENOTDIR.into()),
                    Link::Left(path, namespace) => {
                        self.jumped = true;
                        self.jump(path, namespace)?;
                        continue;
                    }
                    Link::Unnamed if pending.is_empty() && !directory => return Ok(Some(file)),
                    Link::Unnamed => return Err(Errno::ENOTDIR.into()),
                    Link::Removed(_) | Link::Unmounted if directory || !pending.is_empty() => {
                        return Err(Errno::ENOTDIR.into());
                    }
                    Link::Removed(true) => {
                        return Err(Unled::Elsewhere { shared: false });
                    }
                    Link::Removed(false) => {
                        self.removed = true;
                        return Err(Errno::ENOENT.into());
                    }
                    Link::Unmounted => {
                        self.removed = true;
                        return Err(Errno::EINVAL.into());
                    }
                    Link::Other if pending.is_empty() => continue,
                    Link::Other => return Err(Errno::ENOTDIR.into()),
                    Link::Text(text) => text,
                }
            } else {
                if pending.is_empty() {
                    self.may_follow(&here, &stat)?;
                }
                self.fs().follow_link(&self.path)?
            };
            if text.first() == Some(&b'/') {
                // The caller's root, wherever the walk is.
                let root = self.c.files.root();
                self.go_to(root, self.own)?;
            } else {
                self.up();
            }
            directory |= pending.is_empty() && text.ends_with(b"/");
            pending.extend(names(&text));
        }
        // What a slash follows is a directory; one elsewhere is there too.
        if directory || self.namespace != self.own {
            let stat = self.stat()?;
            if directory && stat.mode & TYPE != DIRECTORY {
                return Err(Errno::ENOTDIR.into());
            }
        }
        Ok(None)
    }
    /// The file system of the caller, or of the namespace the walk is in.
    fn fs(&self) -> Arc<dyn paludarium_vfs::FileSystem> {
        if self.namespace == self.own {
            Arc::clone(self.c.files.fs().whole())
        } else {
            Arc::clone(&self.fs) as Arc<dyn paludarium_vfs::FileSystem>
        }
    }
    /// The root `..` stops at: the caller's, which no other namespace has.
    fn root(&self) -> Vec<u8> {
        if self.namespace == self.own {
            self.c.files.root()
        } else {
            b"/".to_vec()
        }
    }
    /// The file the walk is at, a link itself.
    fn stat(&self) -> Result<FileStat, Errno> {
        let Some(made) = &self.made else {
            return self.fs().metadata(&self.path, false);
        };
        let found = crate::proc_mounts::viewing(made.view.clone(), || {
            super::generated_stat(self.c, &Route::from_root(&made.file[..]), false)
        })?;
        Ok(found.ok_or(Errno::ENOENT)?.0)
    }
    /// `may_lookup` of the directory the walk is at, of status `stat`. A
    /// process's `fd` and `fdinfo` ask for more or less than their modes.
    fn search(&self, stat: &FileStat) -> Result<(), Errno> {
        let c = self.c;
        let plain = || permission(&c.process.credentials, stat, MAY_EXEC);
        let Some(made) = &self.made else {
            return plain();
        };
        crate::proc_mounts::viewing(made.view.clone(), || {
            match super::task_path(c, &made.file) {
                Some(at) if at.entry == TaskEntry::Descriptors => {
                    tasks::descriptors_permission(c, &tasks::find(c, &at)?, MAY_EXEC)
                }
                Some(at) if at.entry == TaskEntry::DescriptorInfos => {
                    tasks::check(c, &tasks::find(c, &at)?, at.entry)
                }
                // The caller's own, which no such path is.
                None if made.file.ends_with(b"/fd") => Ok(()),
                _ => plain(),
            }
        })
    }
    /// `may_follow_link` of the last link, `link` in the directory `parent`
    /// (`fs.protected_symlinks`).
    fn may_follow(&self, parent: &FileStat, link: &FileStat) -> Result<(), Errno> {
        if self.c.files.protected_symlinks.load(Ordering::Relaxed) != 0
            && parent.mode & 0o1002 == 0o1002
            && link.uid != self.c.process.credentials.fsuid
            && link.uid != parent.uid
        {
            return Err(Errno::EACCES);
        }
        Ok(())
    }
    /// Goes to `name` in the directory the walk is at. A mount there of
    /// other files than the kernel's covers what the kernel makes.
    fn enter(&mut self, name: &[u8]) {
        let path = super::child_of(&self.path, name);
        let at = self.fs.generated_mount_in(
            &Route::from_root(self.root()),
            &Route::from_root(&path[..]),
            false,
        );
        self.made = match at {
            Some(at) => Made::at(at),
            None if self.fs().metadata(&path, false).is_ok() => None,
            None => self.made.as_ref().and_then(|made| made.child(name)),
        };
        self.path = path;
    }
    /// Goes to the directory above: no further than the root, and than the
    /// root of a mount that is on no other.
    fn up(&mut self) {
        let alone = self
            .fs
            .target(&self.path)
            .is_ok_and(|at| at.root && at.detached);
        if self.path == self.root() || self.path == b"/" || alone {
            return;
        }
        let at = self.path.iter().rposition(|&b| b == b'/').unwrap_or(0);
        self.path.truncate(at.max(1));
        self.made = made_at(&self.fs, &self.root(), &self.path);
    }
    /// Goes to `path` in the mount namespace numbered `namespace`.
    fn go_to(&mut self, path: Vec<u8>, namespace: u64) -> Result<(), Unled> {
        if namespace != self.namespace {
            self.fs = if namespace == self.own {
                self.c.files.namespaced()
            } else {
                let table = self.c.files.mount_table().by_namespace_id(namespace);
                // One that has ended has no mount of the caller's either.
                let table = table.ok_or(Unled::Elsewhere { shared: false })?;
                self.c.files.namespaced_for(table)
            };
            self.namespace = namespace;
        }
        self.made = made_at(&self.fs, &self.root(), &path);
        self.path = path;
        Ok(())
    }
    /// `nd_jump_link` to `path` in the namespace numbered `namespace`.
    fn jump(&mut self, path: Vec<u8>, namespace: u64) -> Result<(), Unled> {
        self.go_to(super::jumped_to(path)?.into_shown(), namespace)
    }
    /// Where the link of the kernel's leads that the walk is at.
    fn generated_link(&mut self) -> Result<Link, Errno> {
        let Some(made) = &self.made else {
            return Err(Errno::ENOENT);
        };
        let (file, view) = (made.file.clone(), made.view.clone());
        crate::proc_mounts::viewing(view, || self.link_of(&file))
    }
    /// [`Self::generated_link`] of the kernel's `file`, by the numbers the
    /// proc file system it is in shows.
    fn link_of(&mut self, file: &[u8]) -> Result<Link, Errno> {
        let c = self.c;
        if let Some(crate::devices::Entry::Link(target)) = crate::devices::entry(file) {
            return Ok(Link::Text(target.to_vec()));
        }
        if file == b"/proc/self" {
            return Ok(Link::Text(super::own_number(c)?.to_string().into_bytes()));
        }
        match super::own_entry(c, file) {
            Some(entry @ (OwnEntry::Cwd | OwnEntry::Root)) => {
                self.jumped = true;
                let path = super::own_link(c, entry).ok_or(Errno::ENOENT)?;
                return Ok(Link::File(path, self.own));
            }
            Some(OwnEntry::Exe) => {
                self.jumped = true;
                return Ok(self.program(&c.group.program()));
            }
            Some(OwnEntry::Descriptor(n)) => {
                let d = c.files.starting_descriptor(u64::from(n));
                return self.descriptor(*d.map_err(|_| Errno::ENOENT)?);
            }
            Some(_) => return Ok(Link::Other),
            None => {}
        }
        let Some(at) = super::task_path(c, file) else {
            return Ok(Link::Other);
        };
        match at.entry {
            TaskEntry::Descriptor(n) => {
                let task = tasks::find(c, &at)?;
                tasks::check(c, &task, at.entry)?;
                self.descriptor(tasks::descriptor(&task, n).ok_or(Errno::ENOENT)?)
            }
            TaskEntry::Cwd | TaskEntry::Root | TaskEntry::Exe => {
                self.jumped = true;
                let task = tasks::find(c, &at)?;
                tasks::check(c, &task, at.entry)?;
                if at.entry == TaskEntry::Exe {
                    return Ok(self.program(&tasks::program(&task).ok_or(Errno::ENOENT)?));
                }
                let path = tasks::link(&task, at.entry).ok_or(Errno::ENOENT)??;
                let mounts = tasks::namespace(&task, crate::namespaces::Entry::Mnt);
                let mounts = mounts.ok_or(Errno::ENOENT)?;
                let table = crate::namespaces::mount_table(&mounts, c.files);
                Ok(Link::File(path, table.namespace_id()))
            }
            TaskEntry::ThreadLink | TaskEntry::NetLink | TaskEntry::MountsLink => {
                let task = tasks::find(c, &at)?;
                let text = tasks::link(&task, at.entry).ok_or(Errno::ENOENT)??;
                Ok(Link::Text(text))
            }
            _ => Ok(Link::Other),
        }
    }
    /// Where the link of descriptor `d` leads: to the place it was opened
    /// through, for a file the kernel generates that a mount showed.
    fn descriptor(&mut self, d: super::Descriptor) -> Result<Link, Errno> {
        let held = super::namespace_held(self.c.files, &d);
        if held.is_none() && d.file.stat()?.mode & TYPE != DIRECTORY {
            return Ok(Link::Unmounted);
        }
        if !super::shows_its_devpts(self.c.files, &d) {
            return Err(Errno::ENOENT);
        }
        let namespace = held.or(d.mount_namespace).unwrap_or(self.own);
        let path = match d.shown.clone() {
            Some(shown) => shown,
            None => match super::descriptor_place(self.c.files, d)? {
                Some(path) if !path.keeps_start() => path.into_shown(),
                // Below what covers it since: these calls go by paths.
                Some(_) => return Ok(Link::Unnamed),
                None if held.is_none() => Vec::new(),
                None => return Ok(Link::Unnamed),
            },
        };
        if held.is_none() {
            return Ok(Link::Left(path, namespace));
        }
        self.jumped = true;
        Ok(Link::File(path, namespace))
    }
    /// Where the `exe` link of a process that runs `program` leads. One in a
    /// directory that a mount covers is told as a removed one: no path leads
    /// to it. One that is itself mounted on is, as these calls go on to the
    /// mount there.
    fn program(&self, program: &crate::program_name::ProgramName) -> Link {
        if let Some(d) = program.descriptor() {
            if super::on_no_mount(&d) {
                return Link::Unmounted;
            }
            // In a tree that no path of a namespace leads to. Another link of
            // the file may have the name it lost.
            let held = super::namespace_held(self.c.files, &d);
            if d.path.starts_with(b"/\0") {
                // Only the namespace it was made in has the tree, also once
                // it is attached, where that path leads nowhere.
                if held != Some(self.own) {
                    return Link::Removed(true);
                }
                if program.removed() {
                    return Link::Removed(false);
                }
                return match super::descriptor_followed(self.c.files, d) {
                    Ok(super::Followed::Path { path, .. }) if !path.keeps_start() => {
                        Link::File(path.into_shown(), self.own)
                    }
                    _ => Link::Removed(false),
                };
            }
            if held == Some(self.own)
                && match super::descriptor_followed(self.c.files, d) {
                    Ok(super::Followed::File(_)) => true,
                    Ok(super::Followed::Path { path, .. }) => path.keeps_start(),
                    Err(_) => false,
                }
                && !program
                    .followed()
                    .is_some_and(|(path, _)| self.fs.target(&path).is_ok_and(|at| at.root))
            {
                return Link::Removed(false);
            }
        }
        match program.followed() {
            Some((path, namespace)) => Link::File(path, namespace),
            None => Link::Removed(program.namespace().is_some_and(|of| of != self.own)),
        }
    }
}
