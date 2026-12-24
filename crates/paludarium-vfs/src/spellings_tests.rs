//! Mounts in a host directory that takes several spellings for one name.
//! Linux's values are of a tmpfs with `casefold` on Linux 7.4.
use super::tests::{machine_with_data, tmpfs};
use super::*;
use std::sync::atomic::AtomicUsize;

const EBUSY: Errno = Errno(16);

/// A host whose directories ignore case but for `plain` and those below it,
/// as each of NTFS and ext4 has its own answer.
struct Folding {
    files: MemFs,
    /// How often the host was asked for a listed name, or for its spellings.
    asked: Arc<AtomicUsize>,
}
fn folded(name: &[u8]) -> String {
    let name = String::from_utf8_lossy(name).to_lowercase();
    name.replace('ß', "ss").replace("a\u{308}", "ä")
}
impl Folding {
    fn folds(directory: &[u8]) -> bool {
        !directory.starts_with(b"/plain")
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
            let exact = self.files.metadata(&child_path(&at, name), false).is_ok();
            let other = (!exact && Self::folds(&at))
                .then(|| names.find(|other| folded(other) == folded(name)))
                .flatten();
            at = child_path(&at, other.as_deref().unwrap_or(name));
        }
        at
    }
    fn made(&self, p: &[u8]) -> Vec<u8> {
        self.listed(p)
    }
}
impl HostFs for Folding {
    fn open(&self, p: &[u8], flags: u32, mode: u32) -> Result<Arc<dyn FileHandle>, Errno> {
        self.files.open(&self.listed(p), flags, mode)
    }
    fn metadata(&self, p: &[u8], follow: bool) -> Result<FileStat, Errno> {
        self.files.metadata(&self.listed(p), follow)
    }
    fn takes_spellings(&self, p: &[u8]) -> bool {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let p = [b"/", p].concat();
        Self::folds(&parent_path(&p))
    }
    fn listed_name(&self, p: &[u8]) -> Option<Vec<u8>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let listed = self.listed(p);
        let name = |p: &[u8]| p.rsplit(|&b| b == b'/').next().unwrap().to_vec();
        self.files.metadata(&listed, false).ok()?;
        (name(&listed) != name(p)).then(|| name(&listed))
    }
    fn mkdir(&self, p: &[u8], mode: u32) -> Result<(), Errno> {
        self.files.mkdir(&self.made(p), mode)
    }
    fn unlink(&self, p: &[u8], directory: bool) -> Result<(), Errno> {
        self.files.unlink(&self.listed(p), directory)
    }
    fn link(&self, a: &[u8], b: &[u8]) -> Result<(), Errno> {
        self.files.link(&self.listed(a), &self.made(b))
    }
    fn symlink(&self, target: &[u8], p: &[u8]) -> Result<(), Errno> {
        self.files.symlink(target, &self.made(p))
    }
    fn readlink(&self, p: &[u8]) -> Result<Vec<u8>, Errno> {
        self.files.readlink(&self.listed(p))
    }
    /// To another spelling of the same name, as macOS and Windows do it.
    fn rename(&self, a: &[u8], b: &[u8]) -> Result<(), Errno> {
        let (from, to) = (self.listed(a), self.made(b));
        let name = b.rsplit(|&b| b == b'/').next().unwrap();
        let to = if from == to {
            child_path(&parent_path(&to), name)
        } else {
            to
        };
        self.files.rename(&from, &to)
    }
    fn read_dir(&self, p: &[u8]) -> Result<Vec<DirectoryEntry>, Errno> {
        self.files.read_dir(&self.listed(p))
    }
}
/// A machine with such a host directory at `/data`, and how often it is asked.
fn machine() -> (NamespacedFs, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let host = Folding {
        files: MemFs::new(),
        asked: Arc::clone(&asked),
    };
    let base = MemFs::new();
    base.mkdir(b"/tmp", 0o755).unwrap();
    for name in [&b"/tmp/a"[..], b"/tmp/b", b"/tmp/r"] {
        base.mkdir(name, 0o755).unwrap();
    }
    let mut mounted = MountedFs::new(base);
    mounted.mount(b"/data".to_vec(), Arc::new(host)).unwrap();
    let lower: Arc<dyn FileSystem> = Arc::new(mounted);
    let fs = NamespacedFs::new(Arc::clone(&lower), MountTable::new(&*lower));
    for name in ["old", "Dir", "Dir/m", "src", "src/in", "plain", "plain/x"] {
        fs.mkdir(format!("/data/{name}").as_bytes(), 0o755).unwrap();
    }
    (fs, asked)
}
fn put(fs: &NamespacedFs, path: &str, text: &[u8]) {
    let file = fs.open(path.as_bytes(), 0o102, 0o644).unwrap();
    file.write(text).unwrap();
}
fn is_there(fs: &NamespacedFs, path: &str) -> bool {
    fs.metadata(path.as_bytes(), false).is_ok()
}
fn points(fs: &NamespacedFs) -> Vec<String> {
    let mounts = fs.mounts().into_iter().skip(2);
    mounts.map(|m| String::from_utf8(m.path).unwrap()).collect()
}

#[test]
fn a_mount_is_found_by_every_spelling() {
    let (fs, _) = machine();
    fs.mount(b"/data/old", tmpfs(0)).unwrap();
    put(&fs, "/data/old/mark", b"above");
    for path in ["/data/old/mark", "/data/OLD/mark", "/data/Old/mark"] {
        assert!(is_there(&fs, path), "{path}");
    }
    assert_eq!(fs.unlink(b"/data/OLD", true), Err(EBUSY));
    assert_eq!(fs.rename(b"/data/OLD", b"/data/new"), Err(EBUSY));
    assert_eq!(fs.rename(b"/data/src", b"/data/OLD"), Err(EBUSY));
    let target = fs.target(b"/data/oLd").unwrap();
    assert!(target.root);
    // On top by another spelling, listed as the directory lists it.
    fs.mount(b"/data/OLD", tmpfs(0)).unwrap();
    assert_eq!(points(&fs), ["/data/old", "/data/old"]);
    let top = fs.target(b"/data/old").unwrap();
    assert_ne!(top.id, target.id);
}

#[test]
fn a_mount_made_by_another_spelling_is_on_the_name_listed() {
    let (fs, _) = machine();
    fs.mount(b"/data/DIR/M", tmpfs(0)).unwrap();
    assert_eq!(points(&fs), ["/data/Dir/m"]);
    put(&fs, "/data/Dir/m/mark", b"above");
    for path in ["/data/dir/M/mark", "/data/DIR/m/../M/mark"] {
        assert!(is_there(&fs, path), "{path}");
    }
}

#[test]
fn a_directory_that_tells_spellings_apart_keeps_doing_so() {
    let (fs, _) = machine();
    fs.mount(b"/data/PLAIN/x", tmpfs(0)).unwrap();
    assert_eq!(points(&fs), ["/data/plain/x"]);
    assert!(!is_there(&fs, "/data/plain/X"));
    fs.mkdir(b"/data/plain/X", 0o755).unwrap();
    put(&fs, "/data/plain/x/mark", b"above");
    assert!(is_there(&fs, "/data/Plain/x/mark"));
    assert!(!is_there(&fs, "/data/plain/X/mark"));
    assert_eq!(fs.unlink(b"/data/plain/X", true), Ok(()));
}

#[test]
fn only_the_host_tells_what_a_spelling_names() {
    let (fs, _) = machine();
    for (name, other) in [("straße", "STRASSE"), ("ä", "A\u{308}")] {
        let name = format!("/data/{name}");
        fs.mkdir(name.as_bytes(), 0o755).unwrap();
        fs.mount(name.as_bytes(), tmpfs(0)).unwrap();
        put(&fs, &format!("{name}/mark"), b"above");
        assert!(is_there(&fs, &format!("/data/{other}/mark")), "{other}");
    }
}

#[test]
fn a_link_of_a_file_is_no_spelling_of_another() {
    let (fs, _) = machine();
    put(&fs, "/data/alpha", b"below");
    fs.link(b"/data/alpha", b"/data/beta").unwrap();
    put(&fs, "/tmp/other", b"above");
    fs.bind(b"/tmp/other", b"/data/beta", false).unwrap();
    let text = |path: &[u8]| fs.read_file(path).unwrap().to_vec();
    assert_eq!(text(b"/data/ALPHA"), b"below");
    assert_eq!(text(b"/data/BETA"), b"above");
    assert_eq!(fs.unlink(b"/data/BETA", false), Err(EBUSY));
    assert_eq!(fs.unlink(b"/data/ALPHA", false), Ok(()));
}

#[test]
fn what_a_bind_mount_shows_is_found_by_every_spelling() {
    let (fs, _) = machine();
    let other = NamespacedFs::new(Arc::clone(&fs.lower), fs.table().copy(false));
    fs.bind(b"/data/SRC", b"/tmp/a", false).unwrap();
    fs.bind(b"/data/src/IN", b"/tmp/b", false).unwrap();
    fs.mount(b"/tmp/a/IN", tmpfs(0)).unwrap();
    // Mounted on through the one, seen through the other name.
    assert_eq!(fs.unlink(b"/data/src/iN", true), Err(EBUSY));
    assert_eq!(fs.rename(b"/data/src/iN", b"/data/src/out"), Err(EBUSY));
    // One in another namespace keeps no name here, and is found.
    assert_eq!(other.mounts_elsewhere(b"/data/Src/In").len(), 1);
    other.rename(b"/data/SRC", b"/data/moved").unwrap();
    let roots: Vec<_> = fs.mounts().into_iter().map(|m| m.root).collect();
    let roots = &roots[roots.len() - 3..];
    assert!(
        roots.iter().any(|root| root.ends_with(b"/moved"))
            && roots.iter().any(|root| root.ends_with(b"/moved/in")),
        "{roots:?}"
    );
}

/// The host takes the new spelling on, and the mounts on and below the name
/// go with it.
#[test]
fn a_rename_to_another_spelling_moves_the_mounts() {
    let (fs, _) = machine();
    fs.mount(b"/data/dir/m", tmpfs(0)).unwrap();
    for (old, new, point) in [
        ("/data/Dir", "/data/DIR", "/data/DIR/m"),
        ("/data/dir", "/data/diR", "/data/diR/m"),
        ("/data/DIR", "/data/Next", "/data/Next/m"),
        ("/data/NEXT/M", "/data/next/N", "/data/Next/m"),
    ] {
        let renamed = fs.rename(old.as_bytes(), new.as_bytes());
        let busy = old.ends_with('M');
        assert_eq!(renamed, if busy { Err(EBUSY) } else { Ok(()) }, "{old}");
        assert_eq!(points(&fs), [point], "{old}");
        put(&fs, &format!("{point}/mark"), b"above");
        let other = format!("{}/mark", point.to_uppercase().replace("/DATA", "/data"));
        assert!(is_there(&fs, &other), "{other}");
    }
}

/// `..` stops at a process's root by whatever spelling it was named.
#[test]
fn a_root_by_another_spelling_is_not_left() {
    let (fs, _) = machine();
    let (inner, table) = (Arc::clone(&fs.lower), Arc::clone(fs.table()));
    let rooted = NamespacedFs::new(inner, table)
        .rooted(b"/data/DIR")
        .unwrap();
    fs.mount(b"/data/Dir/m", tmpfs(0)).unwrap();
    put(&fs, "/data/Dir/m/mark", b"above");
    let above = rooted.metadata(b"/data/DIR/m/../../old", false);
    assert_eq!(above.err(), Some(Errno::ENOENT));
    assert!(rooted.metadata(b"/data/DIR/../M/mark", false).is_ok());
}

/// A name leaves with its mount, and no walk asks the host again for one it
/// knows, or for one that is another file.
#[test]
fn the_host_is_asked_only_beside_a_mount_for_another_spelling() {
    let (fs, asked) = machine();
    let count = || asked.swap(0, Ordering::SeqCst);
    fs.mount(b"/tmp/a", tmpfs(0)).unwrap();
    assert!(is_there(&fs, "/data/OLD"));
    assert_eq!(count(), 0);
    fs.mount(b"/data/plain/x", tmpfs(0)).unwrap();
    fs.mount(b"/data/old", tmpfs(0)).unwrap();
    assert!(count() > 0);
    for path in ["/data/old", "/data/plain/x", "/data/Src", "/data/src/In"] {
        assert!(is_there(&fs, path));
    }
    assert_eq!(count(), 0);
    assert!(is_there(&fs, "/data/OLD"));
    assert_eq!(count(), 1);
    // Many come and go: the names of those that went are dropped.
    for i in 0..600 {
        let name = format!("/data/n{i}");
        fs.mkdir(name.as_bytes(), 0o755).unwrap();
        fs.mount(name.as_bytes(), tmpfs(0)).unwrap();
        let id = fs.target(name.as_bytes()).unwrap().id;
        fs.umount(id, false).unwrap();
    }
    assert!(fs.table().numbers.spellings.len() <= 258);
    assert!(is_there(&fs, "/data/OLD") && points(&fs).contains(&"/data/old".into()));
}

/// The same on the host the tests run on, where it ignores case; where it
/// does not, nothing is kept.
#[test]
fn a_mount_is_found_as_this_host_spells_it() {
    let (fs, host) = machine_with_data("spelling");
    for name in ["old", "Dir", "Dir/m", "to", "é"] {
        fs.mkdir(format!("/data/{name}").as_bytes(), 0o755).unwrap();
    }
    put(&fs, "/data/alpha", b"below");
    fs.link(b"/data/alpha", b"/data/beta").unwrap();
    put(&fs, "/data/other", b"above");
    if fs.metadata(b"/data/OLD", false).is_err() {
        fs.mount(b"/data/Dir/m", tmpfs(0)).unwrap();
        assert_eq!(fs.table().numbers.spellings.len(), 0);
        return;
    }
    fs.mount(b"/data/OLD", tmpfs(0)).unwrap();
    fs.mount(b"/data/DIR/M", tmpfs(0)).unwrap();
    fs.bind(b"/data/other", b"/data/beta", false).unwrap();
    assert_eq!(points(&fs), ["/data/old", "/data/Dir/m", "/data/beta"]);
    put(&fs, "/data/old/mark", b"above");
    assert!(is_there(&fs, "/data/Old/mark"));
    assert_eq!(fs.unlink(b"/data/OLD", true), Err(EBUSY));
    let text = |path: &[u8]| fs.read_file(path).unwrap().to_vec();
    assert_eq!(text(b"/data/alpha"), b"below");
    #[cfg(target_os = "macos")]
    assert_eq!(
        (text(b"/data/ALPHA"), text(b"/data/BETA")),
        (b"below".to_vec(), b"above".to_vec())
    );
    // `a` to `A` on this host, below which a mount is.
    fs.rename(b"/data/dir", b"/data/DIR").unwrap();
    assert!(
        points(&fs).contains(&"/data/DIR/m".into()),
        "{:?}",
        points(&fs)
    );
    put(&fs, "/data/DIR/m/mark", b"above");
    assert!(is_there(&fs, "/data/dir/M/mark"));
    drop(host);
}
