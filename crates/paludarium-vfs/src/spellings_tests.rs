//! Mounts in a host directory that takes several spellings for one name.
//! Linux's values are of a tmpfs with `casefold` on Linux 7.4.
use super::folding_host::Folding;
use super::tests::{machine_with_data, null, tmpfs};
use super::*;
use std::sync::atomic::AtomicUsize;

const EBUSY: Errno = Errno(16);

/// A machine with such a host directory at `/data`, and how often it is asked.
fn machine() -> (NamespacedFs, Arc<AtomicUsize>) {
    machine_of(Folding::new(MemFs::new(), false))
}
fn machine_of(host: Folding<MemFs>) -> (NamespacedFs, Arc<AtomicUsize>) {
    let asked = Arc::clone(&host.asked);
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
    // On top by another spelling, listed as the first.
    fs.mount(b"/data/OLD", tmpfs(0)).unwrap();
    assert_eq!(points(&fs), ["/data/old", "/data/old"]);
    let top = fs.target(b"/data/old").unwrap();
    assert_ne!(top.id, target.id);
}

#[test]
fn a_mount_made_by_another_spelling_is_found_by_each() {
    let (fs, _) = machine();
    fs.mount(b"/data/DIR/M", tmpfs(0)).unwrap();
    assert_eq!(points(&fs), ["/data/DIR/M"]);
    fs.mount(b"/data/Dir/m", tmpfs(0)).unwrap();
    assert_eq!(points(&fs), ["/data/DIR/M", "/data/DIR/M"]);
    put(&fs, "/data/Dir/m/mark", b"above");
    for path in ["/data/dir/M/mark", "/data/DIR/m/../M/mark"] {
        assert!(is_there(&fs, path), "{path}");
    }
}

#[test]
fn a_directory_that_tells_spellings_apart_keeps_doing_so() {
    let (fs, _) = machine();
    fs.mount(b"/data/PLAIN/x", tmpfs(0)).unwrap();
    assert_eq!(points(&fs), ["/data/PLAIN/x"]);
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
            && roots.iter().any(|root| root.ends_with(b"/moved/IN")),
        "{roots:?}"
    );
}

/// A call that removes what a bind mount shows is told so by any spelling of
/// it, in the mount's namespace and in another: a list of the mounts marks it
/// at once, and its last status is kept.
#[test]
fn a_bind_mounts_source_is_removed_by_every_spelling() {
    for (call, elsewhere) in [
        ("unlink", false),
        ("unlink", true),
        ("rename", false),
        ("rename", true),
    ] {
        let (fs, _) = machine();
        let other = NamespacedFs::new(Arc::clone(&fs.lower), fs.table().copy(false));
        let by = if elsewhere { &other } else { &fs };
        put(&fs, "/data/file", b"shown");
        put(&fs, "/tmp/to", b"");
        fs.bind(b"/data/file", b"/tmp/to", false).unwrap();
        put(&fs, "/data/file", b"longer than then");
        match call {
            "unlink" => by.unlink(b"/data/FILE", false).unwrap(),
            _ => by.rename(b"/data/FILE", b"/data/gone").unwrap(),
        }
        let root = fs.mounts().pop().unwrap().root;
        let deleted = root.ends_with(b"//deleted");
        assert_eq!(deleted, call == "unlink", "{call} {elsewhere}: {root:?}");
        let size = fs.metadata(b"/tmp/to", true).unwrap().size;
        assert_eq!(size, 16, "{call} {elsewhere}");
    }
}

/// What a bind mount's root is once nothing has its name, after each way its
/// source loses it: by either spelling, in the mount's namespace and in
/// another. The status is the source's own from when it lost its name, not
/// that of a file which had the name later (Linux 7.4 shows the source all
/// along, by either spelling in a directory of tmpfs that ignores case).
#[test]
fn a_bind_mounts_root_is_the_file_that_was_bound() {
    let calls: [&[&str]; 5] = [
        &["unlink"],
        &["unlink", "make", "unlink"],
        &["replace", "unlink"],
        &["unlink", "make", "replace", "unlink"],
        &["away", "back", "unlink"],
    ];
    for calls in calls {
        for (elsewhere, name) in [
            (false, "/data/file"),
            (false, "/data/FILE"),
            (true, "/data/file"),
            (true, "/data/FILE"),
        ] {
            let (fs, _) = machine();
            let other = NamespacedFs::new(Arc::clone(&fs.lower), fs.table().copy(false));
            let by = if elsewhere { &other } else { &fs };
            put(&fs, "/data/file", b"");
            put(&fs, "/tmp/to", b"");
            fs.bind(b"/data/file", b"/tmp/to", false).unwrap();
            put(&fs, "/data/file", b"bound");
            for call in calls {
                match *call {
                    "unlink" => by.unlink(name.as_bytes(), false).unwrap(),
                    "make" => put(&fs, "/data/file", b"another file"),
                    "replace" => {
                        put(&fs, "/data/new", b"a new file by its name");
                        by.rename(b"/data/new", name.as_bytes()).unwrap();
                    }
                    "away" => by.rename(name.as_bytes(), b"/data/away").unwrap(),
                    _ => by.rename(b"/data/away", name.as_bytes()).unwrap(),
                }
            }
            let what = format!("{calls:?} {elsewhere} {name}");
            let size = fs.metadata(b"/tmp/to", true).unwrap().size;
            assert_eq!(size, 5, "{what}");
            let root = fs.mounts().pop().unwrap().root;
            assert!(root.ends_with(b"//deleted"), "{what}: {root:?}");
        }
    }
}

/// Once a program outside removed the source, a later file by its name is not
/// taken for it, though the host gives that one the same number, and nor is a
/// file by another name.
#[test]
fn a_bind_mounts_root_is_no_file_the_host_numbers_alike() {
    for (looked, later) in [
        (true, "/data/file"),
        (true, "/data/new"),
        (false, "/data/new"),
    ] {
        let mut host = Folding::new(MemFs::new(), false);
        host.reused = Some(Default::default());
        let (fs, _) = machine_of(host);
        put(&fs, "/data/file", b"bound");
        put(&fs, "/tmp/to", b"");
        fs.link(b"/data/file", b"/data/link").unwrap();
        fs.bind(b"/data/file", b"/tmp/to", false).unwrap();
        let number = fs.metadata(b"/tmp/to", true).unwrap().inode;
        for name in [b"/data/file", b"/data/link"] {
            fs.lower.unlink(name, false).unwrap();
        }
        if looked {
            assert_eq!(fs.metadata(b"/tmp/to", true).unwrap().size, 5);
        }
        put(&fs, later, b"another file");
        assert_eq!(fs.metadata(later.as_bytes(), true).unwrap().inode, number);
        fs.unlink(later.as_bytes(), false).unwrap();
        let shown = fs.metadata(b"/tmp/to", true).unwrap().size;
        assert_eq!(shown, 5, "{looked} {later}");
    }
}

/// What the calls below leave, as Linux has it: the files by their numbers,
/// the bound one 0, and the names they have.
struct Model {
    folds: bool,
    modes: Vec<u32>,
    names: BTreeMap<String, usize>,
    /// The name the mount's root has, or had last.
    root: String,
    /// The mode it had when that name was first taken from it.
    kept: Option<u32>,
}
impl Model {
    fn key(&self, name: &str) -> String {
        if self.folds {
            name.to_lowercase()
        } else {
            name.to_owned()
        }
    }
    fn at(&self, name: &str) -> Option<usize> {
        self.names.get(&self.key(name)).copied()
    }
    fn put(&mut self, name: &str, file: usize) {
        self.names.insert(self.key(name), file);
    }
    fn make(&mut self, name: &str) {
        self.modes.push(0o644);
        self.put(name, self.modes.len() - 1);
    }
    fn rename(&mut self, from: &str, to: &str) {
        let (from, to) = (self.key(from), self.key(to));
        if self.names[&from] != self.names.get(&to).copied().unwrap_or(usize::MAX) {
            let file = self.names.remove(&from).unwrap();
            self.names.insert(to.clone(), file);
            if self.root == from {
                self.root = to;
            }
        }
    }
}

/// A bind mount's root loses its name only when a call takes that from the
/// file, and shows the status the file had then, also once it had the name back
/// and lost it again, and never that of another file: after each three calls,
/// by each spelling, in the mount's namespace and in another, on a host with
/// file numbers, which it may give out again, and on one with none, where the
/// status is that from when it was bound. The mode is changed by the name after
/// each.
#[test]
fn a_bind_mounts_root_has_its_status_from_when_its_name_was_taken() {
    const CALLS: [&str; 10] = [
        "itself", "respell", "link", "unlink", "restore", "make", "replace", "swap", "over", "away",
    ];
    let (mut checked, mut wrong) = (0, Vec::new());
    for row in 0..(CALLS.len().pow(3) + CALLS.len().pow(2)) * 16 {
        let [first, second, third] = [row / 16 % 10, row / 160 % 10, row / 1600].map(|call| {
            // The rows after all of three calls.
            CALLS.get(call).copied()
        });
        let calls = match (first, second, third) {
            (Some(first), Some(second), Some(third)) => vec![first, second, third],
            // Two calls more once the file lost its name and has another.
            (first, second, _) => vec!["link", "unlink", first.unwrap(), second.unwrap()],
        };
        let (elsewhere, other_name) = (row & 1 != 0, row & 2 != 0);
        let (numbers, reused) = (row & 4 != 0, row & 8 != 0);
        // Without numbers a host's spellings are not known to be one name.
        let mut host = Folding::new(MemFs::new(), !numbers);
        host.inode = (!numbers).then_some(0);
        host.reused = (numbers && reused).then(Default::default);
        let (fs, _) = machine_of(host);
        let other = NamespacedFs::new(Arc::clone(&fs.lower), fs.table().copy(false));
        let by = if elsewhere { &other } else { &fs };
        let name = if other_name && numbers {
            "FILE"
        } else {
            "file"
        };
        let path = |name: &str| format!("/data/{name}").into_bytes();
        put(&fs, "/data/file", b"");
        put(&fs, "/data/other", b"");
        put(&fs, "/tmp/to", b"");
        fs.bind(b"/data/file", b"/tmp/to", false).unwrap();
        let mut model = Model {
            folds: numbers,
            modes: vec![0o644, 0o644],
            names: BTreeMap::from([("file".into(), 0), ("other".into(), 1)]),
            root: "file".into(),
            kept: None,
        };
        let mut possible = true;
        for (step, call) in calls.iter().chain(&["unlink"]).enumerate() {
            let (file, link) = (model.at(name), model.at("link"));
            let mode = model.modes[0];
            match *call {
                "itself" if file.is_some() => {
                    by.rename(&path(name), &path(name)).unwrap();
                    by.rename(&path(name), &path(&format!("./{name}"))).unwrap();
                }
                "respell" if file.is_some() && numbers => {
                    by.rename(&path(name), &path("File")).unwrap();
                    by.rename(&path("fiLe"), &path("file")).unwrap();
                }
                "link" if file.is_some() && link.is_none() => {
                    by.link(&path(name), &path("link")).unwrap();
                    model.put("link", file.unwrap());
                }
                "unlink" if file.is_some() => {
                    by.unlink(&path(name), false).unwrap();
                    model.names.remove(&model.key(name));
                }
                "restore" if file.is_none() && link.is_some() => {
                    by.link(&path("link"), &path(name)).unwrap();
                    model.put(name, link.unwrap());
                }
                "make" if file.is_none() => {
                    put(&fs, "/data/file", b"");
                    model.make(name);
                }
                "replace" if file.is_some() => {
                    put(&fs, "/data/new", b"");
                    by.rename(b"/data/new", &path(name)).unwrap();
                    model.make(name);
                }
                "swap" if file.is_some() => {
                    by.rename_with(&path(name), b"/data/other", 2).unwrap();
                    let other = model.at("other").unwrap();
                    model.put("other", file.unwrap());
                    model.put(name, other);
                    let (here, there) = (model.key(name), "other".to_owned());
                    if model.root == here {
                        model.root = there;
                    } else if model.root == there {
                        model.root = here;
                    }
                }
                "away" if link.is_some() => {
                    let mode = 0o640 | step as u32;
                    by.set_mode(&path("link"), mode).unwrap();
                    by.unlink(&path("link"), false).unwrap();
                    model.names.remove("link");
                    model.modes[link.unwrap()] = mode;
                }
                "over" if link.is_some() => {
                    by.rename(&path("link"), &path(name)).unwrap();
                    model.rename("link", name);
                }
                _ => {
                    possible = step == calls.len();
                    if !possible {
                        break;
                    }
                }
            }
            if model.names.get(&model.root) != Some(&0) {
                model.kept.get_or_insert(if numbers { mode } else { 0o644 });
            }
            if let Some(file) = model.at(name) {
                let mode = 0o600 | step as u32;
                by.set_mode(&path(name), mode).unwrap();
                model.modes[file] = mode;
            }
        }
        // By its name, or by the one that shows it still, its status is the
        // file's own.
        let there = model.names.get(&model.root).copied();
        if possible && (there.is_none() || numbers && there == Some(0)) {
            let mode = fs.metadata(b"/tmp/to", true).unwrap().mode & 0o777;
            let right = there.map_or(model.kept.unwrap_or(0), |_| model.modes[0]);
            if mode != right {
                wrong.push((calls.clone(), elsewhere, name, numbers, reused, mode, right));
            }
            checked += 1;
        }
    }
    assert!(wrong.is_empty(), "{} of {checked}: {wrong:?}", wrong.len());
    assert!(checked > 500, "{checked}");
}

/// A name whose file was removed or replaced has the number of its new one:
/// a mount made there is found by every spelling.
#[test]
fn a_name_made_again_is_mounted_on_by_every_spelling() {
    for replaces in [false, true] {
        for point in ["/data/file", "/data/FILE"] {
            let (fs, _) = machine();
            for path in ["/data/file", "/data/new", "/tmp/to", "/tmp/y"] {
                put(&fs, path, b"");
            }
            put(&fs, "/tmp/y", b"over");
            fs.bind(b"/data/file", b"/tmp/to", false).unwrap();
            if replaces {
                fs.rename(b"/data/new", b"/data/FILE").unwrap();
            } else {
                fs.unlink(b"/data/file", false).unwrap();
                fs.metadata(b"/data/file", false).unwrap_err();
                put(&fs, "/data/file", b"");
            }
            fs.bind(b"/tmp/y", point.as_bytes(), false).unwrap();
            for name in ["/data/file", "/data/FILE", "/data/File"] {
                let size = fs.metadata(name.as_bytes(), true).unwrap().size;
                assert_eq!(size, 4, "{replaces} {point} {name}");
            }
        }
    }
}

/// A removal in a namespace of no mounts is walked only for what a bind mount
/// of another shows, not for each name ever after.
#[test]
fn a_removal_walks_only_for_what_another_namespace_shows() {
    let (fs, _) = machine();
    let other = NamespacedFs::new(Arc::clone(&fs.lower), fs.table().copy(false));
    for path in ["/data/file", "/tmp/kept", "/tmp/KEPT", "/tmp/to", "/tmp/on"] {
        put(&fs, path, b"");
    }
    other.mount(b"/data/old", tmpfs(0)).unwrap();
    other.bind(b"/tmp/kept", b"/tmp/on", false).unwrap();
    assert!(!fs.may_be_shown(b"/data/plain"));
    assert!(fs.may_be_shown(b"/tmp/kept") && !fs.may_be_shown(b"/tmp/KEPT"));
    other.bind(b"/data/file", b"/tmp/to", false).unwrap();
    assert!(fs.may_be_shown(b"/data/FILE") && !fs.may_be_shown(b"/data/plain"));
    let id = other.target(b"/tmp/to").unwrap().id;
    other.umount(id, false).unwrap();
    assert!(!fs.may_be_shown(b"/data/FILE") && !fs.may_be_shown(b"/data/file"));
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

/// A name goes with its mount, and no walk asks the host again for one it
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
    assert!(fs.names().is_some() && count() > 0);
    for path in ["/data/old", "/data/plain/x", "/data/Src", "/data/src/In"] {
        assert!(is_there(&fs, path));
    }
    assert_eq!(count(), 0);
    assert!(is_there(&fs, "/data/OLD"));
    assert_eq!(count(), 1);
    for i in 0..600 {
        let name = format!("/data/n{i}");
        fs.mkdir(name.as_bytes(), 0o755).unwrap();
        fs.mount(name.as_bytes(), tmpfs(0)).unwrap();
        let id = fs.target(name.as_bytes()).unwrap().id;
        fs.umount(id, false).unwrap();
    }
    // `tmp` and `a`, `plain` and `x`, and `old`.
    assert!(fs.names().is_some());
    assert_eq!(fs.table().numbers.spellings.len(), 5);
    assert!(is_there(&fs, "/data/OLD") && points(&fs).contains(&"/data/old".into()));
}

/// Whatever is mounted, by whatever spelling, a lookup leads where it did
/// before any mount, or to a mount made meanwhile whose name differs by its
/// case at most: never to another mount from start-up, nor to another
/// directory. Where none from start-up is beside or below, each spelling
/// finds the last one made there.
#[test]
fn only_the_new_mounts_change_where_a_name_leads() {
    let names = ["Dir", "Dir/m", "Dir/n", "Next", "old"];
    let start = ["", "Dir/n", "DIR/n", "dir/N", "Dir/m", "old", "OLD"];
    let made = [
        "", "old", "OLD", "Next", "Dir/m", "DIR/m", "DIR/M", "Dir/n", "DIR/n",
    ];
    let mut wrong = Vec::new();
    for (early, first, second) in start.iter().flat_map(|&early| {
        let pairs = made.iter().flat_map(|&a| made.iter().map(move |&b| (a, b)));
        pairs.map(move |(a, b)| (early, a, b))
    }) {
        let (host, below) = (MemFs::new(), MemFs::new());
        for name in names {
            host.mkdir(format!("/{name}").as_bytes(), 0o755).unwrap();
            let mark = format!("/{name}/{}", name.replace('/', "-"));
            host.open(mark.as_bytes(), 0o102, 0o644).unwrap();
        }
        below.open(b"/there", 0o102, 0o644).unwrap();
        let mut mounted = MountedFs::new(MemFs::new());
        let host = Folding::new(host, false);
        mounted.mount(b"/data".to_vec(), Arc::new(host)).unwrap();
        if !early.is_empty() {
            let at = format!("/data/{early}").into_bytes();
            let below = Folding::new(below, true);
            mounted.mount(at, Arc::new(below)).unwrap();
        }
        let lower: Arc<dyn FileSystem> = Arc::new(mounted);
        let fs = NamespacedFs::new(Arc::clone(&lower), MountTable::new(&*lower));
        // Which of the files that tell the directories apart is there.
        let marks: Vec<_> = (names.iter().map(|name| name.replace('/', "-")))
            .chain(["there", "first", "second"].map(String::from))
            .collect();
        let found = |fs: &dyn FileSystem, path: &str| {
            let is = |mark: &&String| {
                let path = format!("/data/{path}/{mark}");
                fs.metadata(path.as_bytes(), false).is_ok()
            };
            marks.iter().find(is).cloned().unwrap_or_default()
        };
        for (mark, at) in [("first", first), ("second", second)] {
            if !at.is_empty() {
                let at = format!("/data/{at}");
                fs.mount(at.as_bytes(), tmpfs(0)).unwrap();
                put(&fs, &format!("{at}/{mark}"), b"");
            }
        }
        let same = |a: &str, b: &str| !a.is_empty() && a.eq_ignore_ascii_case(b);
        let above = |path: &str| path.split('/').next().unwrap_or_default().to_lowercase();
        let of = |mark: &str, by: &dyn Fn(&str) -> bool| match mark {
            "first" => by(first),
            _ => mark == "second" && by(second),
        };
        for path in [
            "Dir", "DIR", "Dir/m", "Dir/M", "DIR/m", "DIR/M", "dir/m", "Dir/n", "Dir/N", "DIR/n",
            "DIR/N", "dir/n", "old", "OLD", "Next", "NEXT",
        ] {
            let (seen, before) = (found(&fs, path), found(&*lower, path));
            let last = |by: &dyn Fn(&str) -> bool| {
                let last = [("second", second), ("first", first)];
                last.into_iter()
                    .find(|(_, at)| by(at))
                    .map(|(mark, _)| mark)
            };
            let own = last(&|at| at == path);
            let any = last(&|at| same(at, path));
            let right = if above(early) == above(path) {
                // By the very name it was made with it is found on any host.
                own.is_some() && of(&seen, &|at| same(at, path))
                    || own.is_none() && { seen == before || of(&seen, &|at| same(at, path)) }
            } else {
                any.map_or(seen == before, |mark| seen == mark)
            };
            if !right {
                wrong.push(format!(
                    "from start-up {early:?}, then {first:?}, {second:?}: {path} has {seen:?}, \
                     had {before:?}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

/// After `pivot_root` and moves of the mounts from start-up, a name leads
/// where it does by the names listed on a host that tells spellings apart.
/// Above a mount from start-up it leads where it does on a host without file
/// numbers, which has its spellings told apart.
#[test]
fn moved_mounts_from_start_up_are_found_by_every_spelling() {
    /// What is done, from where and to where.
    type Step = (&'static str, &'static str, &'static str);
    // With the last names as given.
    let done: [(&str, &[Step]); 9] = [
        ("root", &[("pivot", "", "/m")]),
        ("root, spelled", &[("pivot", "", "/M")]),
        ("root twice", &[("pivot", "", "/m"), ("move", "/m", "/k")]),
        ("root, back", &[("pivot", "", "/m"), ("move", "/m", "/K")]),
        ("late", &[("pivot", "", "/m"), ("tmpfs", "", "/m/data/OLD")]),
        (
            "memory",
            &[
                ("tmpfs", "", "/tmp/b"),
                ("pivot", "", "/o"),
                ("tmpfs", "", "/o/data/OLD"),
            ],
        ),
        (
            "out",
            &[
                ("tmpfs", "", "/tmp/b"),
                ("pivot", "", "/o"),
                ("move", "/o", "/x"),
                ("tmpfs", "", "/x/data/OLD"),
            ],
        ),
        ("whole", &[("whole", "", "/old")]),
        (
            "whole, moved",
            &[("whole", "", "/OLD"), ("move", "/OLD", "/Dir/M")],
        ),
    ];
    let names = ["Dir", "Dir/m", "Dir/n", "Dir/k", "old"];
    let paths = [
        "/",
        "/m",
        "/n",
        "/k",
        "/m/data",
        "/m/data/old",
        "/m/data/Dir",
        "/m/data/Dir/m",
        "/m/data/Dir/n",
        "/k/data",
        "/k/data/old",
        "/k/data/Dir/n",
        "/o/data",
        "/o/data/old",
        "/o/data/Dir",
        "/o/data/Dir/n",
        "/x/data/old",
        "/x/data/Dir/m",
        "/x/data/Dir/n",
        "/old",
        "/old/data/old",
        "/old/data/Dir/n",
        "/Dir",
        "/Dir/m",
        "/Dir/n",
        "/Dir/m/data/old",
        "/Dir/m/data/Dir/n",
    ];
    let listed = |path: &str| {
        let name = |name: &str| match name {
            "M" | "K" | "OLD" => name.to_lowercase(),
            _ => name.to_owned(),
        };
        path.split('/').map(name).collect::<Vec<_>>().join("/")
    };
    let machine = |early: &str, tells: bool, inode: Option<u64>, steps: &[Step]| {
        let (base, host, below) = (MemFs::new(), MemFs::new(), MemFs::new());
        for name in ["tmp", "tmp/b", "data"] {
            base.mkdir(format!("/{name}").as_bytes(), 0o755).unwrap();
        }
        base.open(b"/top", 0o102, 0o644).unwrap();
        for name in names {
            host.mkdir(format!("/{name}").as_bytes(), 0o755).unwrap();
            let mark = format!("/{name}/{}", name.replace('/', "-"));
            host.open(mark.as_bytes(), 0o102, 0o644).unwrap();
        }
        host.open(b"/host", 0o102, 0o644).unwrap();
        below.open(b"/there", 0o102, 0o644).unwrap();
        let mut mounted = MountedFs::new(base);
        let mut host = Folding::new(host, tells);
        host.inode = inode;
        mounted.mount(b"/data".to_vec(), Arc::new(host)).unwrap();
        if !early.is_empty() {
            let below = Folding::new(below, true);
            mounted
                .mount(early.as_bytes().to_vec(), Arc::new(below))
                .unwrap();
        }
        let lower: Arc<dyn FileSystem> = Arc::new(mounted);
        let fs = NamespacedFs::new(Arc::clone(&lower), MountTable::new(&*lower));
        match steps[0].0 {
            "pivot" => fs.bind(b"/data/Dir", b"/tmp/b", false).unwrap(),
            "whole" => fs.bind(b"/data", b"/tmp/b", false).unwrap(),
            _ => {}
        }
        for (what, from, to) in steps {
            // By the names listed where the host tells them apart.
            let given = |path: &str| if tells { listed(path) } else { path.to_owned() };
            let (from, to) = (given(from), given(to));
            match *what {
                "pivot" | "whole" => {
                    let put = format!("/tmp/b{to}");
                    if to == "/o" {
                        fs.mkdir(put.as_bytes(), 0o755).unwrap();
                        fs.mkdir(b"/tmp/b/x", 0o755).unwrap();
                    }
                    fs.pivot_root(b"/tmp/b", Some(put.as_bytes()), b"/", &[])
                        .unwrap();
                }
                "move" => {
                    let moved = fs.move_mount(from.as_bytes(), to.as_bytes(), &[]);
                    assert!(moved.is_ok(), "{from} to {to}: {moved:?}");
                }
                _ => {
                    fs.mount(to.as_bytes(), tmpfs(0)).unwrap();
                    put(&fs, &format!("{to}/late"), b"");
                }
            }
        }
        fs
    };
    let marks: Vec<_> = (names.iter().map(|name| name.replace('/', "-")))
        .chain(["top", "host", "there", "late"].map(String::from))
        .collect();
    let found = |fs: &NamespacedFs, path: &str| {
        let is = |mark: &&String| is_there(fs, &format!("{path}/{mark}"));
        marks.iter().find(is).cloned().unwrap_or_default()
    };
    let (mut other, mut missed) = (Vec::new(), Vec::new());
    for early in ["", "/data/Dir/n"] {
        for (how, steps) in done {
            let ideal = machine(early, true, None, steps);
            let apart = machine(early, false, Some(0), steps);
            let real = machine(early, false, None, steps);
            for path in paths {
                let parts: Vec<_> = path.split('/').collect();
                // As listed, and with each of the host's names in upper case.
                for flipped in 0..1_u32 << parts.len() {
                    let on = |i: usize| flipped & 1 << i != 0;
                    let host = |part: &str| ["m", "n", "k", "old", "Dir"].contains(&part);
                    if (0..parts.len()).any(|i| on(i) && !host(parts[i])) {
                        continue;
                    }
                    let name = |(i, part): (usize, &&str)| match on(i) {
                        true => part.to_uppercase(),
                        false => (*part).to_owned(),
                    };
                    let spelled = parts.iter().enumerate().map(name).collect::<Vec<_>>();
                    let spelled = spelled.join("/");
                    let (want, was) = (found(&ideal, path), found(&apart, &spelled));
                    let seen = found(&real, &spelled);
                    let line = format!(
                        "{early:?} {how}: {spelled} has {seen:?}, not {want:?}, apart {was:?}"
                    );
                    if seen != want && seen != was {
                        other.push(line);
                    } else if seen != want && early.is_empty() {
                        missed.push(line);
                    }
                }
            }
        }
    }
    assert!(
        other.is_empty() && missed.is_empty(),
        "{} neither:\n{}\n{} missed:\n{}",
        other.len(),
        other.join("\n"),
        missed.len(),
        missed.join("\n")
    );
}

/// A mount of files the kernel generates, the first in such a directory, is
/// found by every spelling, and keeps what it is on from removal.
#[test]
fn a_generated_mount_is_found_by_every_spelling() {
    let proc = || GeneratedSource {
        kind: "proc",
        base: b"/proc".to_vec(),
        path: b"/".to_vec(),
        stat: FileStat {
            mode: 0o040_555,
            links: 2,
            ..FileStat::default()
        },
        ..null()
    };
    let kept = |fs: &NamespacedFs, how: &str| {
        assert!(fs.target(b"/data/OLD").unwrap().root, "{how}");
        assert_eq!(fs.unlink(b"/data/OLD", true), Err(EBUSY), "{how}");
        let renamed = fs.rename(b"/data/OLD", b"/data/new");
        assert_eq!(renamed, Err(EBUSY), "{how}");
    };
    let (common, from) = (CommonFlags::default, b"proc".to_vec());
    let (fs, _) = machine();
    fs.mount_generated(b"/data/old", proc(), from.clone(), 0, false, common())
        .unwrap();
    kept(&fs, "mount");
    let (fs, _) = machine();
    let shared = fs.generated_super(false, common());
    fs.mount_generated_super(b"/data/old", proc(), &shared, from, 0)
        .unwrap();
    kept(&fs, "mount of a superblock");
    let (fs, _) = machine();
    fs.bind_generated(proc(), b"/data/old", false).unwrap();
    kept(&fs, "bind");
    let (fs, _) = machine();
    put(&fs, "/data/file", b"");
    fs.bind_generated(null(), b"/data/file", false).unwrap();
    assert_eq!(fs.unlink(b"/data/FILE", false), Err(EBUSY));
}

/// Two directories change places, with the mounts below each.
#[test]
fn an_exchange_leaves_each_mount_found_by_every_spelling() {
    let (fs, _) = machine();
    for name in ["A", "A/m", "B", "B/M"] {
        fs.mkdir(format!("/data/{name}").as_bytes(), 0o755).unwrap();
    }
    fs.mount(b"/data/A/m", tmpfs(0)).unwrap();
    fs.mount(b"/data/B/M", tmpfs(0)).unwrap();
    put(&fs, "/data/A/m/first", b"");
    put(&fs, "/data/B/M/second", b"");
    fs.rename_with(b"/data/a", b"/data/b", 2).unwrap();
    assert_eq!(points(&fs), ["/data/B/m", "/data/A/M"]);
    for path in ["/data/A/m/second", "/data/A/M/second", "/data/b/M/first"] {
        assert!(is_there(&fs, path), "{path}");
    }
    // One takes the place of a directory that had a mount.
    let id = fs.target(b"/data/B/m").unwrap().id;
    fs.umount(id, false).unwrap();
    fs.unlink(b"/data/B/m", true).unwrap();
    fs.rename(b"/data/A", b"/data/B").unwrap();
    for path in ["/data/B/m/second", "/data/b/M/second"] {
        assert!(is_there(&fs, path), "{path}");
    }
}

/// A number that a host gives to another file too, as once the first is
/// gone, does not take the mount there.
#[test]
fn another_file_with_the_same_number_is_not_mounted_on() {
    let files = MemFs::new();
    let mut host = Folding::new(files.shared(), false);
    host.inode = Some(7);
    let (fs, _) = machine_of(host);
    fs.mount(b"/data/old", tmpfs(0)).unwrap();
    put(&fs, "/data/old/mark", b"");
    let seen = |name: &str| is_there(&fs, &format!("/data/{name}/mark"));
    assert!(seen("OLD") && !seen("src") && !seen("Src"));
    files.unlink(b"/old", true).unwrap();
    files.mkdir(b"/new", 0o755).unwrap();
    assert!(!seen("new") && !seen("New") && !seen("OLD"));
    files.mkdir(b"/old", 0o755).unwrap();
    assert!(seen("old"));
}

/// Without numbers a mount is found by its own spelling alone.
#[test]
fn a_host_without_file_numbers_tells_spellings_apart() {
    let mut host = Folding::new(MemFs::new(), false);
    host.inode = Some(0);
    let (fs, _) = machine_of(host);
    fs.mount(b"/data/old", tmpfs(0)).unwrap();
    put(&fs, "/data/old/mark", b"");
    assert!(is_there(&fs, "/data/old/mark"));
    assert!(is_there(&fs, "/data/OLD") && !is_there(&fs, "/data/OLD/mark"));
    fs.mount(b"/data/DIR", tmpfs(0)).unwrap();
    put(&fs, "/data/DIR/mark", b"");
    assert!(is_there(&fs, "/data/DIR/mark") && !is_there(&fs, "/data/Dir/mark"));
}

/// Another program of the host renames what is mounted on: the mount stays
/// at its path, as on a host that tells spellings apart.
#[test]
fn a_rename_by_the_host_leaves_the_mount_at_its_path() {
    let seen = |tells: bool| {
        let files = MemFs::new();
        let (fs, _) = machine_of(Folding::new(files.shared(), tells));
        fs.mount(b"/data/old", tmpfs(0)).unwrap();
        fs.mount(b"/data/Dir/m", tmpfs(0)).unwrap();
        put(&fs, "/data/old/mark", b"");
        put(&fs, "/data/Dir/m/mark", b"");
        let mut out = Vec::new();
        for (from, to) in [
            ("/old", "/gone"),
            ("/Dir", "/Next"),
            ("/gone", "/old"),
            ("/Next", "/Dir"),
        ] {
            files.rename(from.as_bytes(), to.as_bytes()).unwrap();
            for path in ["old", "gone", "Dir/m", "Next/m"] {
                out.push((from, path, is_there(&fs, &format!("/data/{path}/mark"))));
            }
        }
        (out, files, fs)
    };
    let (found, files, fs) = seen(false);
    assert_eq!(found, seen(true).0);
    // To another spelling: both still lead to the mount.
    files.rename(b"/old", b"/OLD").unwrap();
    assert!(is_there(&fs, "/data/old/mark") && is_there(&fs, "/data/OLD/mark"));
}

/// The same on the host the tests run on, where it ignores case; where it
/// does not, nothing is kept.
#[test]
fn a_mount_is_found_as_this_host_spells_it() {
    let (fs, host) = machine_with_data("other-spelling");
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
    assert_eq!(points(&fs), ["/data/OLD", "/data/DIR/M", "/data/beta"]);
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
    fs.rename(b"/data/Dir", b"/data/diR").unwrap();
    assert!(
        points(&fs).contains(&"/data/diR/M".into()),
        "{:?}",
        points(&fs)
    );
    put(&fs, "/data/DIR/m/mark", b"above");
    assert!(is_there(&fs, "/data/dir/M/mark"));
    drop(host);
}

/// The mounts from start-up in any order they were given, one of them on the
/// root or none, on hosts that tell spellings apart or not: the root's is the
/// first, no lookup goes by the order, and a mount found by one spelling is
/// found by every other one.
#[test]
fn mounts_from_start_up_are_found_in_any_order() {
    let sets: [&[&str]; 8] = [
        &[],
        &["/"],
        &["/data"],
        &["/", "/data"],
        &["/data", "/"],
        &["/data/Dir/n", "/", "/data"],
        &["/", "/data", "/data/Dir/n"],
        &["/data", "/other", "/data/Dir/n"],
    ];
    for given in sets {
        for tells in [false, true] {
            let how = format!("{given:?} {tells}");
            let mut mounted = MountedFs::new(MemFs::new());
            for point in given {
                let host = Folding::new(MemFs::new(), tells);
                mounted
                    .mount(point.as_bytes().to_vec(), Arc::new(host))
                    .unwrap();
            }
            let lower: Arc<dyn FileSystem> = Arc::new(mounted);
            let fs = NamespacedFs::new(Arc::clone(&lower), MountTable::new(&*lower));
            for name in ["/tmp", "/tmp/b", "/data", "/data/Dir", "/data/Dir/n"] {
                let _ = fs.mkdir(name.as_bytes(), 0o755);
            }
            let mounts = fs.mounts();
            fs.mount(b"/data/Dir/n", tmpfs(0)).unwrap();
            put(&fs, "/data/Dir/n/above", b"");
            assert!(is_there(&fs, "/data/Dir/n/above"), "{how}");
            let folds = |point: &str| !tells && given.contains(&point);
            // The directory `n` is in, and the one `Dir` is in.
            // A mount from start-up is itself found by its own name alone.
            let in_data = (folds("/data") || folds("/") && !given.contains(&"/data"))
                && !given.contains(&"/data/Dir/n");
            assert_eq!(is_there(&fs, "/data/Dir/N/above"), in_data, "{how}");
            assert_eq!(is_there(&fs, "/data/DIR/N/above"), in_data, "{how}");
            assert_eq!(mounts[0].path, b"/", "{how}");
            assert_eq!((mounts[0].id, mounts[0].parent), (21, 1), "{how}");
            let all = given.len() + usize::from(!given.contains(&"/"));
            assert_eq!(mounts.len(), all, "{how}");
            for m in &mounts {
                let file = joined(&m.path, b"/mark");
                let (_, on) = lower.open_on_device(&file, 0o102, 0o644.into()).unwrap();
                assert_eq!(on, Some(m.device), "{how}: {}", m.path.escape_ascii());
                assert_eq!(lower.device(&file), m.device, "{how}");
                assert!(m.parent == 1 || m.parent == 21, "{how}");
            }
        }
    }
}

/// A mount from start-up, bound to where a bind mount shows the directory it is
/// on, is found there by every spelling.
#[test]
fn a_start_up_mount_is_found_where_a_bind_shows_its_place() {
    for rooted in [false, true] {
        let host = MemFs::new();
        for name in ["/Dir", "/Dir/n"] {
            host.mkdir(name.as_bytes(), 0o755).unwrap();
        }
        host.open(b"/Dir/n/covered", 0o102, 0o644).unwrap();
        let below = MemFs::new();
        below.open(b"/there", 0o102, 0o644).unwrap();
        let mut mounted = MountedFs::new(MemFs::new());
        let host = Arc::new(Folding::new(host, false));
        mounted.mount(b"/data".to_vec(), host).unwrap();
        mounted
            .mount(b"/data/Dir/n".to_vec(), Arc::new(Folding::new(below, true)))
            .unwrap();
        if rooted {
            mounted
                .mount(b"/".to_vec(), Arc::new(Folding::new(MemFs::new(), true)))
                .unwrap();
        }
        let lower: Arc<dyn FileSystem> = Arc::new(mounted);
        let fs = NamespacedFs::new(Arc::clone(&lower), MountTable::new(&*lower));
        for name in ["/tmp", "/tmp/b"] {
            fs.mkdir(name.as_bytes(), 0o755).unwrap();
        }
        fs.bind(b"/data/Dir", b"/tmp/b", false).unwrap();
        assert!(is_there(&fs, "/tmp/b/N/covered"), "{rooted}");
        fs.bind(b"/data/Dir/n", b"/tmp/b/n", false).unwrap();
        for name in ["n", "N"] {
            let at = format!("/tmp/b/{name}");
            assert!(is_there(&fs, &format!("{at}/there")), "{rooted} {at}");
            assert!(!is_there(&fs, &format!("{at}/covered")), "{rooted}");
        }
    }
}

/// Two bind mounts, one below the other, with a mount in the directory they
/// show, from start-up or later: each place is found by every spelling, as by
/// the names listed on a host that tells spellings apart. By some spellings
/// the host's own file is there instead, as limitations.md lists: with a mount
/// from start-up in the directory, or where a source and its place spell the
/// directory in two ways.
#[test]
fn a_mount_below_a_bind_is_found_by_every_spelling() {
    /// What is done, from where and to where: with `B` for where the first
    /// bind mount shows `Dir`.
    type Step = (&'static str, &'static str, &'static str);
    let firsts: [(&str, Step); 6] = [
        ("/tmp/b", ("bind", "/data/Dir", "/tmp/b")),
        ("/tmp/b", ("bind", "/data/DIR", "/tmp/b")),
        ("/tmp/b", ("tree", "/data/Dir", "/tmp/b")),
        ("/tmp/b/Dir", ("bind", "/data", "/tmp/b")),
        ("/tmp/b/Dir", ("tree", "/data", "/tmp/b")),
        ("/tmp/b/DIR", ("bind", "/data", "/tmp/b")),
    ];
    let seconds: [&[Step]; 13] = [
        &[],
        &[("bind", "/data/Dir/n", "B/n")],
        &[("bind", "/data/Dir/n", "B/N")],
        &[("bind", "/data/Dir/n", "B/m")],
        &[("bind", "B/N", "/data/Dir/m")],
        &[("tmpfs", "", "B/N")],
        &[("tmpfs", "", "/data/DIR/M")],
        &[("tmpfs", "", "B/N"), ("tmpfs", "", "/data/Dir/m")],
        &[("bind", "/data/Dir/n", "B/n"), ("move", "B/N", "B/M")],
        &[("bind", "/data/Dir/n", "B/M"), ("move", "B/m", "B/N")],
        &[("tmpfs", "", "B/N"), ("move", "B/n", "/data/DIR/M")],
        &[("bind", "/data/Dir/n", "B/n"), ("umount", "", "B/N")],
        &[("tmpfs", "", "B/n"), ("move", "/tmp/b", "/tmp/c")],
    ];
    let listed = |path: &str| {
        let name = |name: &str| match name {
            "N" | "M" => name.to_lowercase(),
            "DIR" => "Dir".to_owned(),
            _ => name.to_owned(),
        };
        path.split('/').map(name).collect::<Vec<_>>().join("/")
    };
    let machine = |inner: &str, tells: bool, first: (&str, Step), then: &[Step]| {
        let (base, host, below) = (MemFs::new(), MemFs::new(), MemFs::new());
        for name in ["/tmp", "/tmp/b", "/tmp/c", "/data"] {
            base.mkdir(name.as_bytes(), 0o755).unwrap();
        }
        for name in ["/Dir", "/Dir/n", "/Dir/m"] {
            host.mkdir(name.as_bytes(), 0o755).unwrap();
        }
        host.open(b"/Dir/n/covered", 0o102, 0o644).unwrap();
        host.open(b"/Dir/m/plain", 0o102, 0o644).unwrap();
        below.open(b"/there", 0o102, 0o644).unwrap();
        let mut mounted = MountedFs::new(base);
        let host = Folding::new(host, tells);
        mounted.mount(b"/data".to_vec(), Arc::new(host)).unwrap();
        if inner == "start" {
            let below = Arc::new(Folding::new(below, true));
            mounted.mount(b"/data/Dir/n".to_vec(), below).unwrap();
        }
        let lower: Arc<dyn FileSystem> = Arc::new(mounted);
        let fs = NamespacedFs::new(Arc::clone(&lower), MountTable::new(&*lower));
        if inner == "late" {
            fs.mount(b"/data/Dir/n", tmpfs(0)).unwrap();
            put(&fs, "/data/Dir/n/there", b"");
        }
        let mut done = Vec::new();
        for (i, (what, from, to)) in [first.1].iter().chain(then).enumerate() {
            let given = |path: &str| {
                let path = path.replace('B', first.0);
                if tells { listed(&path) } else { path }
            };
            let (from, to) = (given(from), given(to));
            let (from, to) = (from.as_bytes(), to.as_bytes());
            done.push(match *what {
                "bind" => fs.bind(from, to, false),
                "tree" => fs.bind(from, to, true),
                "move" => fs.move_mount(from, to, &[]).map(drop),
                "umount" => fs.umount_target(to).and_then(|on| fs.umount(on.id, false)),
                _ => fs.mount(to, tmpfs(0)).map(|()| {
                    put(&fs, &format!("{}/late{i}", to.escape_ascii()), b"");
                }),
            });
        }
        (fs, done)
    };
    let marks = ["covered", "plain", "there", "late1", "late2"];
    let found = |fs: &NamespacedFs, path: &str| {
        let is = |mark: &&&str| is_there(fs, &format!("{path}/{mark}"));
        marks.iter().find(is).copied().unwrap_or_default()
    };
    let (mut wrong, mut listed_gaps) = (Vec::new(), 0);
    for inner in ["", "start", "late"] {
        for first in firsts {
            for then in seconds {
                let (ideal, wanted) = machine(inner, true, first, then);
                let (real, done) = machine(inner, false, first, then);
                let how = format!("{inner:?} {:?} {then:?}", first.1);
                // A move beside a mount from start-up is not supported.
                if wanted.last() == Some(&Err(Errno::EOPNOTSUPP)) && inner == "start" {
                    continue;
                }
                assert_eq!(done, wanted, "{how}");
                let gaps = inner == "start" || first.0.ends_with("DIR");
                for at in [
                    "/data/Dir",
                    "/data/DIR",
                    "/tmp/b",
                    "/tmp/b/Dir",
                    "/tmp/b/DIR",
                    "/tmp/c",
                ] {
                    for name in ["n", "N", "m", "M"] {
                        let path = format!("{at}/{name}");
                        let (seen, want) = (found(&real, &path), found(&ideal, &listed(&path)));
                        if seen == want {
                            continue;
                        }
                        let file = if name.eq_ignore_ascii_case("n") {
                            "covered"
                        } else {
                            "plain"
                        };
                        if gaps && seen == file {
                            listed_gaps += 1;
                        } else {
                            wrong.push(format!("{how}: {path} has {seen:?}, not {want:?}"));
                        }
                    }
                }
            }
        }
    }
    assert!(listed_gaps > 0);
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}
