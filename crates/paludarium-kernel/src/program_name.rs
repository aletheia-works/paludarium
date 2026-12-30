//! The name of a running program's file, as Linux's `d_path` of the
//! program's `exe_file` and of its segments' `vm_file` gives it when
//! `/proc/<pid>/exe`, `/proc/<pid>/maps` or a core's `NT_FILE` note asks:
//! the path with its symbolic links resolved, moved by each rename since
//! and marked ` (deleted)` once that name is removed.

use paludarium_host::FileHandle;
use paludarium_vfs::Route;
use std::sync::{Arc, Mutex};

/// The path of a program's file, where renames move it and removals mark
/// it ([`crate::page_cache::PageCaches::keep_place`]), with an open of the
/// file that tells whether anything still links it.
#[derive(Clone, Default)]
pub(crate) struct ProgramName {
    path: Vec<u8>,
    place: Option<Arc<Mutex<crate::page_cache::Place>>>,
    file: Option<Arc<dyn FileHandle>>,
    /// The number of the mount namespace it was opened in; none for a name
    /// that does not change.
    namespace: Option<u64>,
    /// The path the file was found at, where `path` is what the link reads.
    found: Option<Vec<u8>>,
}

impl std::fmt::Debug for ProgramName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProgramName")
            .field("path", &String::from_utf8_lossy(&self.path))
            .finish_non_exhaustive()
    }
}

impl ProgramName {
    /// A name that does not change: a memfd's link, or a removed file's
    /// path already marked.
    pub(crate) fn fixed(path: Vec<u8>) -> Self {
        Self {
            path,
            ..Self::default()
        }
    }
    /// The program `file`, which exec was given by a descriptor and no path
    /// names, with the name `name` that its link reads where its open does
    /// not tell another: found at `found`, or a memfd.
    pub(crate) fn given(name: Vec<u8>, file: Arc<dyn FileHandle>, found: Option<Vec<u8>>) -> Self {
        Self {
            path: name,
            file: Some(file),
            found: Some(found.unwrap_or_default()),
            ..Self::default()
        }
    }
    /// The program's file as a descriptor of it, for what follows the link to
    /// it: none for a program that did not open, or that ended.
    pub(crate) fn descriptor(&self) -> Option<crate::files::Descriptor> {
        let file = Arc::clone(self.file.as_ref()?);
        let mut held = crate::files::Descriptor::unnamed(file, false);
        let opened = self.found.as_ref().unwrap_or(&self.path);
        let now = self.reached().0;
        // On a mount that was detached since, the path it was opened at, as
        // for any other descriptor: a path in a tree is of one opened there.
        let detached = now.starts_with(b"/\0") && !opened.starts_with(b"/\0");
        held.path = if detached { opened.clone() } else { now };
        held.mount_namespace = self.namespace;
        Some(held)
    }
    /// The program at `path`, resolved, as exec opened it: a place the
    /// kernel keeps for it, which renames and removals move from now on,
    /// and an open of it, read-only on the host with nothing told of it,
    /// to see its links. A path that does not open keeps its name.
    pub(crate) fn of(files: &crate::files::Files, path: &Route) -> Self {
        let path = crate::files::resolved(files, path).unwrap_or_else(|| path.clone());
        let fs = files.fs();
        let place = fs.metadata_on(&path, false).ok().map(|(stat, device)| {
            files.caches.keep_place(
                &fs.at(&path),
                &files.namespaced(),
                (device, stat.inode),
                &path,
            )
        });
        let file =
            crate::inotify::unnoticed(|| crate::page_cache::nonotify(0, || fs.open(&path, 0, 0)))
                .ok();
        Self {
            path: path.into_shown(),
            place,
            file,
            namespace: Some(files.mount_table().namespace_id()),
            found: None,
        }
    }
    /// [`Self::of`] for a program that a descriptor led exec to, whose open
    /// file `by` is the one it runs from: on its mount, which the path may
    /// no longer lead to.
    pub(crate) fn led(
        files: &crate::files::Files,
        path: &Route,
        by: &crate::files::Descriptor,
    ) -> Self {
        let mut name = Self::of(files, path);
        let fs = files.fs();
        let resolved = crate::files::resolved(files, path).unwrap_or_else(|| path.clone());
        let named = fs.metadata_on(&resolved, false).ok();
        let named = named.map(|(stat, device)| (device, stat.inode));
        let held = by.file.stat().ok().map(|stat| {
            let device = fs.device_at(&Route::from_root(&by.path[..]), false);
            (device, stat.inode)
        });
        // The same file, which a script's interpreter is not.
        if named.is_some() && named == held && name.file.is_some() {
            name.file = Some(Arc::clone(&by.file));
            name.namespace = by.mount_namespace.or(name.namespace);
        }
        name
    }
    /// The program `file`, which exec opened at `place`, in the mount
    /// namespace numbered `namespace`, and which that place's name may no
    /// longer lead to.
    pub(crate) fn opened(
        place: Arc<Mutex<crate::page_cache::Place>>,
        file: Arc<dyn FileHandle>,
        namespace: u64,
    ) -> Self {
        Self {
            path: crate::page_cache::Place::at(&place).0,
            place: Some(place),
            file: Some(file),
            namespace: Some(namespace),
            found: None,
        }
    }
    /// The name as Linux's `d_path` gives it now: where its place is,
    /// marked once that name is removed (`d_unlinked`) or nothing links the
    /// file.
    ///
    /// On a mount that was detached, `d_path` names it from that mount's
    /// root.
    pub(crate) fn get(&self) -> Vec<u8> {
        let detached = self.file.as_ref().and_then(|file| file.detached_name());
        let (path, unlinked) = match detached {
            Some((name, unlinked)) => (name, unlinked || self.unlinked()),
            None => match self.shown() {
                Some((path, removed)) => (path, removed || self.unlinked()),
                None => return self.path.clone(),
            },
        };
        if unlinked {
            [&path[..], b" (deleted)"].concat()
        } else {
            path
        }
    }
    /// Where a path that follows the link to the program goes on, and the
    /// number of the mount namespace that path is in: none once the name is
    /// removed, or for a file no path names.
    pub(crate) fn followed(&self) -> Option<(Vec<u8>, u64)> {
        let namespace = self.namespace?;
        let (path, removed) = self.reached();
        (!removed && !self.unlinked()).then_some((path, namespace))
    }
    /// The number of the mount namespace the program was opened in.
    pub(crate) fn namespace(&self) -> Option<u64> {
        self.namespace
    }
    /// The name its link reads, and whether that name is removed: a rename
    /// and a removal move it, also while a mount covers it. None for a name
    /// that does not change. Only to show: [`Self::reached`] leads there.
    fn shown(&self) -> Option<(Vec<u8>, bool)> {
        match (&self.found, &self.place) {
            (Some(found), _) if found.is_empty() => None,
            (Some(_), _) => self.file.as_ref()?.dentry_path(),
            (None, Some(place)) => Some(crate::page_cache::Place::name(place)),
            (None, None) => Some((self.path.clone(), false)),
        }
    }
    /// The path that leads to the file, and whether it is removed there: in a
    /// tree that no path of a namespace leads to, with the name of that tree,
    /// which [`Self::shown`] leaves out. Empty for a memfd.
    fn reached(&self) -> (Vec<u8>, bool) {
        if let Some(found) = &self.found {
            let open = self.file.as_ref().filter(|_| !found.is_empty());
            let now = open.and_then(|file| Some((file.guest_path_hint()?, file.dentry_path()?.1)));
            return now.unwrap_or_else(|| (found.clone(), false));
        }
        match &self.place {
            Some(place) => crate::page_cache::Place::reached(place),
            None => (self.path.clone(), false),
        }
    }
    /// Whether the name it was run by is gone, also with another link of the
    /// file at that name since.
    pub(crate) fn removed(&self) -> bool {
        self.reached().1 || self.unlinked()
    }
    /// Whether nothing links the file.
    fn unlinked(&self) -> bool {
        let stat = self.file.as_ref().and_then(|file| file.stat().ok());
        stat.is_some_and(|stat| stat.links == 0)
    }
    /// What the program's segments keep while they last, naming them as
    /// this does, with `keep` besides ([`paludarium_loader::Named`]).
    pub(crate) fn keep(&self, keep: Option<paludarium_loader::Keep>) -> paludarium_loader::Keep {
        let name = self.clone();
        Arc::new(paludarium_loader::Named {
            name: Arc::new(move || Some(name.get())),
            keep,
        })
    }
}

#[cfg(test)]
mod tests {
    use paludarium_vfs::Route;
    use std::sync::Arc;

    #[test]
    fn a_program_is_named_by_its_resolved_path_moved_by_renames_and_marked_once_removed() {
        let kernel = crate::Kernel::new(Arc::new(paludarium_host::testing::RecordingHost::new()));
        let files = &kernel.files;
        let fs = files.fs();
        let fs = fs.whole();
        // O_WRONLY | O_CREAT.
        fs.open(b"/prog", 0o101, 0o755)
            .unwrap()
            .write(b"\x7fELF")
            .unwrap();
        fs.symlink(b"prog", b"/link").unwrap();
        let direct = super::ProgramName::of(files, &Route::from_root("/prog"));
        let through = super::ProgramName::of(files, &Route::from_root("/link"));
        assert_eq!(direct.get(), b"/prog");
        assert_eq!(through.get(), b"/prog");
        // A rename moves it, as `d_move` moves the dentry, a directory's
        // above it too, and the removal of the name it has then marks it.
        fs.mkdir(b"/dir", 0o755).unwrap();
        fs.rename(b"/prog", b"/dir/renamed").unwrap();
        assert_eq!(direct.get(), b"/dir/renamed");
        fs.rename(b"/dir", b"/moved").unwrap();
        assert_eq!(through.get(), b"/moved/renamed");
        fs.unlink(b"/moved/renamed", false).unwrap();
        assert_eq!(direct.get(), b"/moved/renamed (deleted)");
        assert_eq!(through.get(), b"/moved/renamed (deleted)");
        // A fixed name stays as it is.
        let fixed = super::ProgramName::fixed(b"/memfd:x (deleted)".to_vec());
        assert_eq!(fixed.get(), b"/memfd:x (deleted)");
    }
}
