//! Mounts in a host directory that takes several spellings for one name.
//! Linux's values are of a tmpfs with `casefold` on Linux 7.4.
use super::folding_host::Folding;
use super::tests::{machine_with_data, tmpfs};
use super::*;
use std::sync::atomic::AtomicUsize;

const EBUSY: Errno = Errno(16);

/// A machine with such a host directory at `/data`, and how often it is asked.
fn machine() -> (NamespacedFs, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let host = Folding {
        files: MemFs::new(),
        tells: false,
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

/// Names learned stay until the mount they are for is there, however many
/// come and go meanwhile.
#[test]
fn a_name_is_kept_until_its_mount_is_made() {
    let (fs, _) = machine();
    let learning = fs.learning();
    let entries = fs.table().snapshot();
    let old = fs.walk(&entries, b"/data/OLD", true, false, true).unwrap();
    assert_eq!(fs.learned(&entries, old).path, b"/data/old");
    for i in 0..300 {
        let name = format!("/data/n{i}");
        fs.mkdir(name.as_bytes(), 0o755).unwrap();
        fs.mount(name.as_bytes(), tmpfs(0)).unwrap();
        let id = fs.target(name.as_bytes()).unwrap().id;
        fs.umount(id, false).unwrap();
    }
    assert_eq!(fs.table().numbers.spellings.len(), 301);
    drop(learning);
    fs.mount(b"/tmp/a", tmpfs(0)).unwrap();
    assert!(!fs.table().numbers.spellings.any());
}

/// A mount from start-up is known by the name it was given alone: that name
/// still leads to it once a mount is made beside it.
#[test]
fn a_mount_from_start_up_below_another_spelling_is_still_found() {
    let (host, _) = machine();
    let below = Folding {
        files: MemFs::new(),
        tells: true,
        asked: Arc::default(),
    };
    below.files.mkdir(b"/there", 0o755).unwrap();
    let base = MemFs::new();
    let mut mounted = MountedFs::new(base);
    let folding = Folding {
        files: MemFs::new(),
        tells: false,
        asked: Arc::default(),
    };
    for name in [&b"/Dir"[..], b"/Dir/m", b"/Dir/n"] {
        folding.files.mkdir(name, 0o755).unwrap();
    }
    mounted.mount(b"/data".to_vec(), Arc::new(folding)).unwrap();
    mounted
        .mount(b"/data/DIR/n".to_vec(), Arc::new(below))
        .unwrap();
    let lower: Arc<dyn FileSystem> = Arc::new(mounted);
    let fs = NamespacedFs::new(Arc::clone(&lower), MountTable::new(&*lower));
    for path in [&b"/data/Dir/m"[..], b"/data/DIR/m"] {
        fs.mount(path, tmpfs(0)).unwrap();
        assert!(is_there(&fs, "/data/DIR/n/there"));
    }
    assert_eq!(fs.listed_path(b"/data/DIR/M"), b"/data/DIR/m");
    drop(host);
}

/// The names below a renamed directory are known by its new name before any
/// mount is there, and by the old one until the last has moved.
#[test]
fn names_below_a_renamed_directory_are_known_by_both() {
    let (fs, _) = machine();
    fs.mount(b"/data/Dir/m", tmpfs(0)).unwrap();
    let known = &fs.table().numbers.spellings;
    known.moved(b"/data", b"/data/Dir", b"/data/Next", false);
    assert_eq!(known.len(), 3);
    known.forget(b"/data", b"/data/Dir");
    assert_eq!(known.len(), 1);
}

/// Where a file is on a mount is told by the mount alone: no name is looked
/// up, which could be gone or be another file's by now.
#[test]
fn a_path_on_a_mount_is_named_by_the_mounts_point() {
    let (fs, asked) = machine();
    fs.mount(b"/data/old", tmpfs(0)).unwrap();
    fs.mkdir(b"/data/old/In", 0o755).unwrap();
    let on = fs.mount_unique(b"/data/old");
    let below = fs.mount_unique(b"/data/src");
    asked.store(0, Ordering::SeqCst);
    let named = |path: &[u8], on| fs.table().named_on(path, on);
    assert_eq!(named(b"/data/OLD/In/x", on), b"/data/old/In/x");
    assert_eq!(named(b"/data/OLD", on), b"/data/old");
    assert_eq!(named(b"/data/old/IN", on), b"/data/old/IN");
    assert_eq!(named(b"/data/OLD/x", below), b"/data/OLD/x");
    assert_eq!(named(b"/data/OLD/x", None), b"/data/OLD/x");
    assert_eq!(asked.load(Ordering::SeqCst), 0);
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
