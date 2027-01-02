use super::*;

/// The machine's filesystem with `/tmp/m`, `/tmp/m/under` and `/tmp/f`,
/// seen through a first table.
fn machine() -> (Arc<dyn FileSystem>, NamespacedFs) {
    let base = MemFs::new();
    base.mkdir(b"/tmp", 0o1777).unwrap();
    base.mkdir(b"/tmp/m", 0o755).unwrap();
    base.mkdir(b"/tmp/m/under", 0o755).unwrap();
    base.open(b"/tmp/f", 66, 0o644)
        .unwrap()
        .write(b"out")
        .unwrap();
    let lower: Arc<dyn FileSystem> = Arc::new(MountedFs::new(base));
    let table = MountTable::new(&*lower);
    let fs = NamespacedFs::new(Arc::clone(&lower), table);
    (lower, fs)
}

/// [`machine`] with the kernel's own mounts from start-up.
fn started_machine() -> NamespacedFs {
    let (_, fs) = machine();
    let source = |kind, base| generated_source(kind, base, true);
    let dev = fs.generated_super(false, CommonFlags::default());
    fs.mount_devices(
        source("proc", b"/proc"),
        (source("devtmpfs", b"/dev"), &dev),
        [
            source("devpts", b"/dev/pts"),
            source("mqueue", b"/dev/mqueue"),
        ],
        tmpfs(0),
        |_| source("sysfs", b"/sys"),
    )
    .unwrap();
    fs
}

pub(super) fn tmpfs(blocks: u64) -> NewTmpfs {
    let fs = MemFs::new();
    fs.set_mode(b"/", 0o1777).unwrap();
    NewTmpfs {
        fs,
        settings: Settings {
            blocks,
            inodes: 0,
            super_options: format!(",size={}k", blocks * 4),
            parsed: Arc::new(()),
            show: None,
        },
        read_only: false,
        common: CommonFlags::default(),
        flags: mount_flags::RELATIME,
        source: b"none".to_vec(),
        owner: None,
        kind: "tmpfs",
    }
}

#[test]
fn a_table_of_boot_mounts_is_the_lower_filesystem() {
    let (lower, fs) = machine();
    // But for what a table adds: unique IDs, and its flags.
    let listed: Vec<MountPoint> = fs
        .mounts()
        .into_iter()
        .map(|m| {
            assert!(m.unique > UNIQUE_OFFSET + 1 && m.parent_unique == UNIQUE_OFFSET + 1);
            MountPoint {
                unique: 0,
                parent_unique: 0,
                flags: 0,
                ..m
            }
        })
        .collect();
    assert_eq!(listed, lower.mounts());
    for path in [&b"/tmp/f"[..], b"/tmp/m", b"/", b"/missing"] {
        assert_eq!(fs.metadata(path, true), lower.metadata(path, true));
        assert_eq!(fs.device(path), lower.device(path));
        assert_eq!(fs.mount_id(path), lower.mount_id(path));
        assert!(fs.mount_pin(path).is_none());
    }
    assert_eq!(
        fs.read_dir(b"/tmp").unwrap(),
        lower.read_dir(b"/tmp").unwrap()
    );
    assert_eq!(fs.statfs(b"/tmp"), lower.statfs(b"/tmp"));
}

#[test]
fn a_mount_hides_what_is_under_it() {
    let (_, fs) = machine();
    let under = fs.metadata(b"/tmp/m", true).unwrap();
    fs.mount(b"/tmp/m", tmpfs(256)).unwrap();
    assert_eq!(fs.metadata(b"/tmp/m/under", true), Err(Errno::ENOENT));
    let root = fs.metadata(b"/tmp/m", true).unwrap();
    assert_eq!((root.inode, root.mode), (1, 0o041777));
    assert_ne!(root.inode, under.inode);
    fs.open(b"/tmp/m/new", 66, 0o600)
        .unwrap()
        .write(b"in")
        .unwrap();
    assert_eq!(&*fs.read_file(b"/tmp/m/new").unwrap(), b"in");
    // Its own device, its own ID, and a line in the table.
    assert_ne!(fs.device(b"/tmp/m/new"), fs.device(b"/tmp/f"));
    let mounts = fs.mounts();
    let line = mounts.last().unwrap();
    assert_eq!(line.path, b"/tmp/m");
    assert_eq!((line.kind, line.device), ("tmpfs", fs.device(b"/tmp/m")));
    assert_eq!(line.id, fs.mount_id(b"/tmp/m/new"));
    assert_eq!(line.parent, mounts[0].id);
    assert_eq!(fs.mount_root(b"/tmp/m/new"), b"/tmp/m");
    // statfs reports its size, and its type.
    let stats = fs.statfs(b"/tmp/m").unwrap();
    assert_eq!(
        (stats.kind, stats.blocks, stats.files),
        (TMPFS_MAGIC, 256, 0)
    );
    assert_eq!(stats.blocks_free, 255);
    // Gone, the directory under it is back.
    let target = fs.target(b"/tmp/m").unwrap();
    assert!(target.root && !target.boot && !target.locked);
    fs.umount(target.id, false).unwrap();
    assert!(fs.metadata(b"/tmp/m/under", true).is_ok());
    assert_eq!(fs.metadata(b"/tmp/m/new", true), Err(Errno::ENOENT));
}

#[test]
fn dotdot_leaves_a_mount_for_where_it_is_mounted() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/d", 0o755).unwrap();
    let tmp = fs.metadata(b"/tmp", true).unwrap().inode;
    assert_eq!(fs.metadata(b"/tmp/m/..", true).unwrap().inode, tmp);
    assert_eq!(fs.metadata(b"/tmp/m/d/../..", true).unwrap().inode, tmp);
    assert_eq!(&*fs.read_file(b"/tmp/m/d/../../f").unwrap(), b"out");
    // A link in the mount out of it, and one into it from outside.
    fs.symlink(b"../f", b"/tmp/m/up").unwrap();
    assert_eq!(&*fs.read_file(b"/tmp/m/up").unwrap(), b"out");
    fs.symlink(b"/tmp/m/d", b"/tmp/into").unwrap();
    fs.open(b"/tmp/into/g", 66, 0o600).unwrap();
    assert!(fs.metadata(b"/tmp/m/d/g", false).is_ok());
}

#[test]
fn slashes_after_links_among_mounts() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    crate::files_tests::slashes_after_links(&fs, "/tmp/m");
    crate::files_tests::slashes_after_dots(&fs, "/tmp/m");
    // A lookup of a file that need not be there makes none.
    fs.symlink(b"file/", b"/tmp/m/at").unwrap();
    let found = fs.memory_at(b"/tmp/m/at", true);
    assert_eq!(found.err(), Some(Errno::ENOTDIR));
    fs.symlink(b"none/", b"/tmp/m/to").unwrap();
    assert!(fs.memory_at(b"/tmp/m/to", true).unwrap().is_some());
}

#[test]
fn a_mount_on_a_mount_stacks_and_comes_off_in_turn() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/first", 66, 0o600).unwrap();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    assert_eq!(fs.metadata(b"/tmp/m/first", true), Err(Errno::ENOENT));
    let top = fs.target(b"/tmp/m").unwrap();
    assert!(fs.metadata(b"/tmp/m/..", true).is_ok());
    fs.umount(top.id, false).unwrap();
    assert!(fs.metadata(b"/tmp/m/first", true).is_ok());
}

#[test]
fn a_chroot_keeps_dotdot_and_links_at_its_root_across_mounts() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/jail", 0o755).unwrap();
    fs.open(b"/tmp/m/jail/f", 66, 0o600)
        .unwrap()
        .write(b"in")
        .unwrap();
    fs.symlink(b"/f", b"/tmp/m/jail/abs").unwrap();
    let jail = fs.rooted(b"/tmp/m/jail").unwrap();
    assert_eq!(jail.root(), b"/tmp/m/jail");
    for path in [
        &b"/tmp/m/jail/abs"[..],
        b"/tmp/m/jail/../../../f",
        b"/tmp/m/jail/f",
    ] {
        assert_eq!(&*jail.read_file(path).unwrap(), b"in", "{path:?}");
    }
    // The view shares the table.
    assert_eq!(jail.mounts(), fs.mounts());
}

#[test]
fn renames_and_links_stay_on_one_mount_and_mount_points_stay() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/a", 66, 0o600).unwrap();
    assert_eq!(fs.rename(b"/tmp/f", b"/tmp/m/f"), Err(EXDEV));
    assert_eq!(fs.link(b"/tmp/f", b"/tmp/m/f"), Err(EXDEV));
    assert_eq!(fs.rename(b"/tmp/m/a", b"/tmp/a"), Err(EXDEV));
    fs.rename(b"/tmp/m/a", b"/tmp/m/b").unwrap();
    // The mount point is in use for rmdir and rename.
    assert_eq!(fs.unlink(b"/tmp/m", true), Err(EBUSY));
    assert_eq!(fs.rename(b"/tmp/m", b"/tmp/n"), Err(EBUSY));
    fs.mkdir(b"/tmp/n", 0o755).unwrap();
    assert_eq!(fs.rename(b"/tmp/n", b"/tmp/m"), Err(EBUSY));
    // Renaming a directory above a mount moves the mount with it.
    fs.mkdir(b"/tmp/n/p", 0o755).unwrap();
    fs.mount(b"/tmp/n/p", tmpfs(0)).unwrap();
    fs.open(b"/tmp/n/p/x", 66, 0o600).unwrap();
    fs.rename(b"/tmp/n", b"/tmp/o").unwrap();
    assert!(fs.metadata(b"/tmp/o/p/x", true).is_ok());
    assert!(fs.mounts().iter().any(|m| m.path == b"/tmp/o/p"));
}

/// A tmpfs on a directory and a file bound on a file, in one of two
/// directories that show the same files, through the other: `on` and `by`.
fn stays_through(fs: &NamespacedFs, on: &[u8], by: &[u8]) {
    let (at, on) = (
        |name: &str| [by, b"/", name.as_bytes()].concat(),
        |name: &str| [on, b"/", name.as_bytes()].concat(),
    );
    fs.mkdir(&at("d"), 0o755).unwrap();
    fs.mkdir(&at("other"), 0o755).unwrap();
    for name in ["g", "plain"] {
        fs.open(&at(name), 66, 0o600).unwrap();
    }
    fs.link(&at("g"), &at("link")).unwrap();
    fs.mount(&on("d"), tmpfs(0)).unwrap();
    fs.bind(&at("plain"), &on("g"), false).unwrap();
    for (from, to, flags, error) in [
        ("d", "new", 0, EBUSY),
        ("other", "d", 0, EBUSY),
        ("other", "d", 2, EBUSY),
        ("d", "other", 2, EBUSY),
        ("g", "new", 0, EBUSY),
        ("plain", "g", 0, EBUSY),
        ("plain", "g", 2, EBUSY),
        // What Linux finds first.
        ("plain", "d", 0, Errno::EISDIR),
        ("other", "g", 0, Errno::ENOTDIR),
        ("other", "d", 1, Errno::EEXIST),
    ] {
        let out = fs.rename_with(&at(from), &at(to), flags);
        assert_eq!(out, Err(error), "{from} {to} {flags}");
    }
    assert_eq!(fs.rename(&at("d"), &at("d")), Ok(()));
    assert_eq!(fs.rename(&at("g"), &at("link")), Ok(()));
    assert_eq!(fs.unlink(&at("d"), true), Err(EBUSY));
    assert_eq!(fs.unlink(&at("d"), false), Err(Errno::EISDIR));
    assert_eq!(fs.unlink(&at("g"), false), Err(EBUSY));
    assert_eq!(fs.unlink(&at("g"), true), Err(Errno::ENOTDIR));
    // Another name of the file is no mount point.
    assert_eq!(fs.unlink(&at("link"), false), Ok(()));
    for name in ["d", "g"] {
        let id = fs.target(&on(name)).unwrap().id;
        fs.umount(id, false).unwrap();
        assert_eq!(fs.unlink(&at(name), name == "d"), Ok(()));
    }
    fs.unlink(&at("other"), true).unwrap();
    fs.unlink(&at("plain"), false).unwrap();
}
#[test]
fn a_mount_point_is_busy_through_another_mount_of_its_files() {
    // The root in memory, a directory of the host and a tmpfs.
    let (_, memory) = machine();
    let (host, _dir) = machine_with_data("busy");
    let (_, other) = machine();
    other.mount(b"/tmp/m", tmpfs(0)).unwrap();
    for (fs, source) in [
        (memory, &b"/tmp/m"[..]),
        (host, b"/data"),
        (other, b"/tmp/m"),
    ] {
        let sub = [source, b"/sub"].concat();
        fs.mkdir(&sub, 0o755).unwrap();
        for (from, bind) in [(source, &b"/tmp/b"[..]), (&sub, b"/tmp/c")] {
            fs.mkdir(bind, 0o755).unwrap();
            fs.bind(from, bind, false).unwrap();
            stays_through(&fs, bind, from);
            stays_through(&fs, from, bind);
        }
        stays_through(&fs, b"/tmp/c", b"/tmp/b/sub");
    }
}
/// The directory a mount from start-up covers is not that mount's root.
#[test]
fn a_directory_a_boot_mount_covers_is_not_its_files() {
    let (fs, _dir) = machine_with_data("covered-busy");
    fs.mkdir(b"/data/d", 0o755).unwrap();
    fs.mkdir(b"/new/b", 0o755).unwrap();
    fs.bind(b"/", b"/new/b", false).unwrap();
    fs.mkdir(b"/new/b/data/d", 0o755).unwrap();
    fs.mount(b"/data/d", tmpfs(0)).unwrap();
    assert_eq!(fs.unlink(b"/new/b/data/d", true), Ok(()));
    assert_eq!(fs.unlink(b"/data/d", true), Err(EBUSY));
}
#[test]
fn a_rename_moves_the_mounts_that_another_mount_shows_below() {
    let (_, fs) = machine();
    fs.mkdir(b"/tmp/b", 0o755).unwrap();
    fs.bind(b"/tmp/m", b"/tmp/b", false).unwrap();
    fs.mount(b"/tmp/b/under", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/top", 0o755).unwrap();
    fs.mkdir(b"/tmp/m/top/d", 0o755).unwrap();
    fs.mount(b"/tmp/b/top/d", tmpfs(0)).unwrap();
    fs.open(b"/tmp/b/top/d/x", 66, 0o600).unwrap();
    fs.rename(b"/tmp/m/top", b"/tmp/m/moved").unwrap();
    assert!(fs.metadata(b"/tmp/b/moved/d/x", true).is_ok());
    assert_eq!(fs.unlink(b"/tmp/m/moved/d", true), Err(EBUSY));
}
/// Mounts of another namespace keep no file: each is found, to go with it,
/// and one on a file that is renamed follows it.
#[test]
fn the_mounts_of_another_namespace_on_a_file_are_found() {
    let (lower, fs) = machine();
    for dir in [&b"/tmp/d"[..], b"/tmp/e", b"/tmp/new", b"/tmp/b"] {
        fs.mkdir(dir, 0o755).unwrap();
    }
    assert!(fs.mounts_elsewhere(b"/tmp/d").is_empty());
    let copy = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(false));
    copy.bind(b"/tmp", b"/tmp/b", false).unwrap();
    for on in [&b"/tmp/d"[..], b"/tmp/b/e", b"/tmp/new", b"/tmp/m"] {
        copy.mount(on, tmpfs(0)).unwrap();
    }
    copy.bind(b"/tmp/b/f", b"/tmp/f", false).unwrap();
    copy.mkdir(b"/tmp/d/in", 0o755).unwrap();
    copy.mount(b"/tmp/d/in", tmpfs(0)).unwrap();
    copy.open(b"/tmp/m/x", 66, 0o600).unwrap();
    let points = || -> Vec<Vec<u8>> { copy.mounts().into_iter().skip(1).map(|m| m.path).collect() };
    assert_eq!(points().len(), 7);
    let remove = |path: &[u8], directory| {
        let there = fs.mounts_elsewhere(path);
        assert_eq!(there.len(), 1, "{}", path.escape_ascii());
        fs.unlink(path, directory).unwrap();
        for (other, id) in there {
            other.umount(id, true).unwrap();
        }
    };
    remove(b"/tmp/d", true);
    remove(b"/tmp/e", true);
    remove(b"/tmp/f", false);
    assert_eq!(points(), [&b"/tmp/b"[..], b"/tmp/new", b"/tmp/m"]);
    fs.unlink(b"/tmp/m/under", true).unwrap();
    remove(b"/tmp/new", true);
    fs.rename(b"/tmp/m", b"/tmp/new").unwrap();
    assert_eq!(points(), [&b"/tmp/b"[..], b"/tmp/new"]);
    assert!(copy.metadata(b"/tmp/new/x", true).is_ok());
}

/// A rename between two names of one file in a tmpfs that `mount` made does
/// nothing, so it takes no mount away, and one of another file does.
#[test]
fn a_rename_that_does_nothing_replaces_no_mount() {
    let (lower, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    for name in [&b"/tmp/m/a"[..], b"/tmp/m/c"] {
        fs.open(name, 66, 0o600).unwrap();
    }
    fs.link(b"/tmp/m/a", b"/tmp/m/b").unwrap();
    let copy = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(false));
    copy.bind(b"/tmp/f", b"/tmp/m/b", false).unwrap();
    assert!(fs.mounts_replaced(b"/tmp/m/a", b"/tmp/m/b").is_empty());
    assert_eq!(fs.mounts_replaced(b"/tmp/m/c", b"/tmp/m/b").len(), 1);
    fs.rename(b"/tmp/m/a", b"/tmp/m/b").unwrap();
    assert!(fs.metadata(b"/tmp/m/a", false).is_ok());
}

/// Two mounts of one directory in a namespace of its own, which share what
/// is mounted on them: `/tmp/m` and `/tmp/b`.
fn peers() -> (NamespacedFs, NamespacedFs) {
    let (lower, fs) = machine();
    for dir in [&b"/tmp/b"[..], b"/tmp/m/from", b"/tmp/m/onto"] {
        fs.mkdir(dir, 0o755).unwrap();
    }
    let copy = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(false));
    copy.bind(b"/tmp/m", b"/tmp/m", false).unwrap();
    let id = copy.target(b"/tmp/m").unwrap().id;
    copy.change_type(id, Propagation::Shared, false).unwrap();
    copy.bind(b"/tmp/m", b"/tmp/b", false).unwrap();
    (fs, copy)
}
fn points(fs: &NamespacedFs) -> Vec<Vec<u8>> {
    let mut points: Vec<_> = fs.mounts().into_iter().skip(1).map(|m| m.path).collect();
    points.sort();
    points
}

/// A rename onto a directory another namespace has a mount on takes that
/// mount away, and not the one that moves there, on each mount that shows
/// the two.
#[test]
fn a_rename_onto_a_mount_elsewhere_keeps_the_one_that_moves() {
    let (fs, copy) = peers();
    copy.mount(b"/tmp/m/from", tmpfs(0)).unwrap();
    copy.open(b"/tmp/m/from/x", 66, 0o600).unwrap();
    copy.mount(b"/tmp/m/onto", tmpfs(0)).unwrap();
    assert_eq!(points(&copy).len(), 6);
    let gone = fs.mounts_replaced(b"/tmp/m/from", b"/tmp/m/onto");
    assert_eq!(gone.len(), 2);
    fs.rename(b"/tmp/m/from", b"/tmp/m/onto").unwrap();
    for (there, id) in gone {
        let departure = there.leaving(id, false);
        there.umount_keeping(departure, Vec::new()).unwrap();
    }
    let left = [&b"/tmp/b"[..], b"/tmp/b/onto", b"/tmp/m", b"/tmp/m/onto"];
    assert_eq!(points(&copy), left);
    for x in [&b"/tmp/b/onto/x"[..], b"/tmp/m/onto/x"] {
        assert!(copy.metadata(x, true).is_ok());
    }
}

/// What an unmount takes is found once: a mount made private meanwhile goes
/// all the same, and is there once, alone, for who is on it.
#[test]
fn a_mount_made_private_while_it_leaves_is_there_once() {
    let (_, copy) = peers();
    copy.mount(b"/tmp/m/from", tmpfs(0)).unwrap();
    let id = copy.target(b"/tmp/m/from").unwrap().id;
    let departure = copy.leaving(id, true);
    let on = [b"/tmp/b/from".to_vec()];
    let staying: Vec<_> = departure
        .tables
        .iter()
        .map(|leaving| leaving.staying(&on, &[None]))
        .collect();
    let placed = staying[0].placed[0].clone();
    assert_ne!(placed, on[0]);
    let peer = copy.target(b"/tmp/b").unwrap().id;
    copy.change_type(peer, Propagation::Private, false).unwrap();
    let pins = copy.umount_keeping(departure, staying).unwrap();
    assert_eq!(pins.len(), 1);
    assert_eq!(points(&copy), [&b"/tmp/b"[..], b"/tmp/m"]);
    assert!(copy.on_unmounted(&placed));
}

/// A mount that stays, alone, for who is on it has the flags of a remount that
/// came while it was leaving.
#[test]
fn a_mount_remounted_while_it_leaves_keeps_its_new_flags() {
    let (_, fs) = peers();
    fs.mount(b"/tmp/m/from", tmpfs(0)).unwrap();
    let id = fs.target(b"/tmp/m/from").unwrap().id;
    let departure = fs.leaving(id, false);
    let staying = departure.tables[0].staying(&[b"/tmp/m/from".to_vec()], &[None]);
    let placed = staying.placed[0].clone();
    fs.reconfigure_mount(id, mount_flags::READONLY).unwrap();
    let _pins = fs.umount_keeping(departure, vec![staying]).unwrap();
    assert!(fs.read_only(&placed, true).mount);
}

/// On a host that takes upper and lower case for the same, a rename that
/// only changes the case of a name moves the mounts on it, here too: both
/// names are one file, which Linux looks at before a mount (`vfs_rename`).
#[test]
fn a_rename_that_changes_the_case_moves_the_mounts() {
    let (fs, host) = machine_with_data("case");
    fs.mkdir(b"/data/old", 0o755).unwrap();
    if fs.metadata(b"/data/OLD", false).is_err() {
        return;
    }
    let copy = NamespacedFs::new(Arc::clone(&fs.lower), fs.table().copy(false));
    copy.mount(b"/data/old", tmpfs(0)).unwrap();
    assert!(fs.mounts_replaced(b"/data/old", b"/data/OLD").is_empty());
    fs.rename(b"/data/old", b"/data/OLD").unwrap();
    assert!(copy.mounts().iter().any(|m| m.path == b"/data/OLD"));
    fs.mount(b"/data/OLD", tmpfs(0)).unwrap();
    fs.rename(b"/data/OLD", b"/data/old").unwrap();
    for fs in [&fs, &copy] {
        assert!(fs.mounts().iter().any(|m| m.path == b"/data/old"));
    }
    drop(host);
}

/// A rename of a directory to itself, where its own cannot be listed, moves
/// no mount, with a clone of it held that has it as its root.
#[test]
#[cfg(unix)]
fn a_rename_to_itself_where_nothing_is_listed_moves_no_mount() {
    use std::os::unix::fs::PermissionsExt as _;
    let (fs, host) = machine_with_data("itself");
    for directory in [&b"/data/in"[..], b"/data/in/d"] {
        fs.mkdir(directory, 0o755).unwrap();
    }
    let _tree = fs
        .clone_tree(b"/data/in/d", false, (false, false), || Ok(Arc::new(())))
        .unwrap();
    let mode = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(host.0.join("in"), mode).unwrap();
    };
    let before = fs.mounts().len();
    mode(0o300);
    // A macOS host cannot open the directory.
    let renamed = fs.rename(b"/data/in/d", b"/data/in/d");
    mode(0o755);
    assert!(matches!(renamed, Ok(()) | Err(Errno(13))), "{renamed:?}");
    assert_eq!(fs.mounts().len(), before);
}

/// The same of a file with other links in the directory, on such a host: a
/// name that spells another link moves nothing, and a new spelling of its
/// own, in another Unicode form too, moves the mounts on it.
#[test]
fn a_rename_to_another_spelling_beside_a_link_moves_the_mounts() {
    let (fs, host) = machine_with_data("spelling");
    let (one, two) = ("/data/\u{e9}".as_bytes(), "/data/E\u{301}".as_bytes());
    let (link, linked) = ("/data/\u{f1}".as_bytes(), "/data/N\u{303}".as_bytes());
    fs.open(one, 66, 0o600).unwrap();
    if fs.metadata(two, false).is_err() {
        return;
    }
    fs.link(one, b"/data/backup").unwrap();
    fs.link(one, link).unwrap();
    fs.open(b"/tmp/file", 66, 0o600).unwrap();
    let copy = NamespacedFs::new(Arc::clone(&fs.lower), fs.table().copy(false));
    copy.bind(b"/tmp/file", one, false).unwrap();
    let on = |fs: &NamespacedFs, path: &[u8]| fs.mounts().iter().any(|m| m.path == path);
    for other in [b"/data/BACKUP", linked] {
        fs.rename(one, other).unwrap();
        assert!(on(&copy, one));
    }
    fs.rename(one, two).unwrap();
    assert!(on(&copy, two) && !on(&copy, one));
    fs.bind(b"/tmp/file", two, false).unwrap();
    fs.rename(two, linked).unwrap();
    assert!(on(&copy, two) && on(&fs, two));
    fs.rename(two, one).unwrap();
    assert!(on(&copy, one) && on(&fs, one));
    drop(host);
}

/// Two hard links whose paths differ only in case, in one directory or in
/// two, are two names where case counts: a rename of one onto the other does
/// nothing, and the mounts on them stay.
#[test]
fn a_rename_of_links_that_differ_in_case_moves_no_mount() {
    let (_, fs) = machine();
    for directory in [&b"/tmp/Dir"[..], b"/tmp/DIR"] {
        fs.mkdir(directory, 0o755).unwrap();
    }
    fs.open(b"/tmp/file", 66, 0o600).unwrap();
    fs.open(b"/tmp/Dir/a", 66, 0o600).unwrap();
    let copy = NamespacedFs::new(Arc::clone(&fs.lower), fs.table().copy(false));
    let points =
        |fs: &NamespacedFs| -> Vec<_> { fs.mounts().into_iter().map(|m| m.path).collect() };
    for new in [&b"/tmp/DIR/A"[..], b"/tmp/Dir/A"] {
        fs.link(b"/tmp/Dir/a", new).unwrap();
        copy.bind(b"/tmp/file", b"/tmp/Dir/a", false).unwrap();
        let before = points(&copy);
        fs.rename(b"/tmp/Dir/a", new).unwrap();
        assert_eq!(points(&copy), before);
        fs.metadata(b"/tmp/Dir/a", false).unwrap();
        fs.bind(b"/tmp/file", b"/tmp/Dir/a", false).unwrap();
        assert_eq!(fs.rename(b"/tmp/Dir/a", new), Ok(()));
        for fs in [&fs, &copy] {
            fs.umount(fs.target(b"/tmp/Dir/a").unwrap().id, true)
                .unwrap();
        }
    }
}

/// The directory `/data` is mounted on at start-up has files of its own,
/// which a bind mount of the root shows: a rename in `/data` moves neither
/// them nor a mount on them.
#[test]
fn a_rename_moves_nothing_at_its_path_under_a_mount_from_startup() {
    let (fs, _host) = machine_with_data("under");
    fs.bind(b"/", b"/new", false).unwrap();
    fs.mkdir(b"/data/d", 0o755).unwrap();
    fs.mkdir(b"/new/data/d", 0o755).unwrap();
    fs.mount(b"/new/data/d", tmpfs(0)).unwrap();
    let place = |path: &[u8]| fs.place_of(path).unwrap();
    let (old, new) = (place(b"/data/d"), place(b"/data/e"));
    let under = place(b"/new/data/d");
    assert!(!under.is(&old));
    assert!(under.renamed(&old, &new).is_none());
    assert!(
        fs.paths_showing(&old, &new)
            .iter()
            .all(|(at, _)| at == b"/data/d")
    );
    fs.rename(b"/data/d", b"/data/e").unwrap();
    assert!(fs.mounts().iter().any(|m| m.path == b"/new/data/d"));
}

#[test]
fn a_mount_in_use_or_covered_is_busy_unless_detached() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    let id = fs.target(b"/tmp/m").unwrap().id;
    let file = fs.open(b"/tmp/m/a", 66, 0o600).unwrap();
    file.write(b"kept").unwrap();
    let pin = fs.mount_pin(b"/tmp/m/a").unwrap();
    assert_eq!(fs.umount(id, false), Err(EBUSY));
    drop(pin);
    fs.mkdir(b"/tmp/m/d", 0o755).unwrap();
    fs.mount(b"/tmp/m/d", tmpfs(0)).unwrap();
    assert!(fs.target(b"/tmp/m").unwrap().covered);
    assert_eq!(fs.umount(id, false), Err(EBUSY));
    let pin = fs.mount_pin(b"/tmp/m/a").unwrap();
    // Detached, the mount and the one on it go; the open file stays.
    fs.umount(id, true).unwrap();
    assert_eq!(fs.mounts().len(), 1);
    let mut buf = [0; 4];
    assert_eq!(file.read_at(0, &mut buf).unwrap(), 4);
    assert_eq!(&buf, b"kept");
    drop(pin);
    assert_eq!(fs.umount(id, false), Err(Errno::EINVAL));
}

#[test]
fn ids_and_devices_stay_and_free_ones_are_reused() {
    let (lower, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/n", 0o755).unwrap();
    fs.mount(b"/tmp/n", tmpfs(0)).unwrap();
    let (m, n) = (fs.target(b"/tmp/m").unwrap(), fs.target(b"/tmp/n").unwrap());
    let n_device = fs.device(b"/tmp/n");
    assert_eq!((m.id, n.id), (22, 23));
    assert_eq!((fs.device(b"/tmp/m"), n_device), (2, 3));
    fs.umount(m.id, false).unwrap();
    // The other keeps its ID and device; the lowest free ones come next.
    assert_eq!(
        (fs.target(b"/tmp/n").unwrap().id, fs.device(b"/tmp/n")),
        (23, 3)
    );
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    assert_eq!(
        (fs.target(b"/tmp/m").unwrap().id, fs.device(b"/tmp/m")),
        (22, 2)
    );
    assert_eq!(fs.device(b"/tmp/f"), lower.device(b"/tmp/f"));
}

#[test]
fn a_copy_has_new_ids_the_same_files_and_mounts_of_its_own() {
    let (lower, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/a", 66, 0o600).unwrap();
    let copy = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    let (mine, theirs) = (fs.mounts(), copy.mounts());
    assert_eq!(mine.len(), theirs.len());
    for (a, b) in mine.iter().zip(&theirs) {
        assert_ne!(a.id, b.id);
        assert_eq!((&a.path, a.device), (&b.path, b.device));
    }
    assert_eq!(theirs[1].parent, theirs[0].id);
    assert!(copy.target(b"/tmp/m").unwrap().locked);
    assert!(copy.target(b"/").unwrap().locked);
    // The same file system, mounted in each on its own.
    assert!(copy.metadata(b"/tmp/m/a", true).is_ok());
    let id = copy.target(b"/tmp/m").unwrap().id;
    copy.umount(id, false).unwrap();
    assert!(fs.metadata(b"/tmp/m/a", true).is_ok());
    assert!(copy.metadata(b"/tmp/m/a", true).is_err());
}

#[test]
fn expire_marks_then_unmounts() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    let id = fs.target(b"/tmp/m").unwrap().id;
    assert_eq!(fs.expire(id), Err(Errno::EAGAIN));
    assert_eq!(fs.expire(id), Ok(()));
    assert!(fs.metadata(b"/tmp/m/under", true).is_ok());
}

#[test]
fn mountinfo_fields_of_a_tmpfs() {
    let (_, fs) = machine();
    let mut new = tmpfs(256);
    new.flags |= mount_flags::NOSUID | mount_flags::NOEXEC;
    fs.mount(b"/tmp/m", new).unwrap();
    let line = fs.mounts().pop().unwrap();
    assert_eq!(line.options, ",nosuid,noexec,relatime");
    assert_eq!(line.super_options, ",size=1024k");
    assert_eq!(line.source, b"none");
}

#[test]
fn a_bind_mount_shows_the_same_files_from_its_root() {
    let (lower, fs) = machine();
    fs.mkdir(b"/tmp/b", 0o755).unwrap();
    fs.bind(b"/tmp/m", b"/tmp/b", false).unwrap();
    // The directory under the source, on the same device, a mount of its own.
    assert_eq!(
        fs.metadata(b"/tmp/b/under", true).unwrap().inode,
        fs.metadata(b"/tmp/m/under", true).unwrap().inode
    );
    assert_eq!(fs.device(b"/tmp/b"), lower.device(b"/tmp/m"));
    assert_ne!(fs.mount_id(b"/tmp/b"), fs.mount_id(b"/tmp/m"));
    // A file made through one is in the other.
    fs.open(b"/tmp/b/new", 66, 0o600)
        .unwrap()
        .write(b"x")
        .unwrap();
    assert_eq!(&*lower.read_file(b"/tmp/m/new").unwrap(), b"x");
    // `..` from its root leaves it for where it is mounted.
    assert_eq!(&*fs.read_file(b"/tmp/b/../f").unwrap(), b"out");
    let line = fs.mounts().pop().unwrap();
    assert_eq!(
        (&line.path[..], &line.root[..]),
        (&b"/tmp/b"[..], &b"/tmp/m"[..])
    );
    assert_eq!(line.parent, fs.mounts()[0].id);
    // Linking or renaming across the two mounts is EXDEV.
    assert_eq!(fs.link(b"/tmp/m/new", b"/tmp/b/again"), Err(EXDEV));
    assert_eq!(fs.rename(b"/tmp/b/new", b"/tmp/m/moved"), Err(EXDEV));
    fs.rename(b"/tmp/b/new", b"/tmp/b/moved").unwrap();
    assert!(fs.metadata(b"/tmp/m/moved", true).is_ok());
    let id = fs.target(b"/tmp/b").unwrap().id;
    fs.umount(id, false).unwrap();
    assert_eq!(fs.metadata(b"/tmp/b/under", true), Err(Errno::ENOENT));
}

/// An open tells the mount it found the file on, which a lookup after it does
/// not find once another mount covers that one: kept in use, but for one from
/// start-up.
#[test]
fn an_open_tells_the_mount_its_own_way_led_to() {
    let (_, fs) = machine();
    fs.mkdir(b"/tmp/b", 0o755).unwrap();
    fs.bind(b"/tmp/m", b"/tmp/b", false).unwrap();
    fs.symlink(b"/tmp/b/made", b"/tmp/l").unwrap();
    let id = fs.mount_id(b"/tmp/b");
    for (path, flags) in [(&b"/tmp/l"[..], 0o102), (b"/tmp/b/made", 0), (b"/tmp/b", 0)] {
        let (_, on) = fs.open_held(path, flags, 0o600.into()).unwrap();
        let on = on.unwrap();
        fs.bind(b"/tmp/m", b"/tmp/b", false).unwrap();
        assert_ne!(fs.held_mount(b"/tmp/b", true).unwrap().id(), id);
        assert_eq!((on.mount.id(), on.pin.is_some()), (id, true));
        fs.umount(fs.target(b"/tmp/b").unwrap().id, false).unwrap();
    }
    let (_, on) = fs
        .open_held(b"/tmp/l", 0o400000 | 0o10000000, 0.into())
        .unwrap();
    let on = on.unwrap();
    assert_eq!(
        (on.mount.id(), on.pin.is_some()),
        (fs.mount_id(b"/"), false)
    );
}

#[test]
fn a_bind_mount_of_a_tmpfs_keeps_it_after_the_first_goes() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(256)).unwrap();
    fs.mkdir(b"/tmp/m/sub", 0o755).unwrap();
    fs.open(b"/tmp/m/sub/a", 66, 0o600)
        .unwrap()
        .write(b"in")
        .unwrap();
    fs.mkdir(b"/tmp/b", 0o755).unwrap();
    fs.bind(b"/tmp/m/sub", b"/tmp/b", false).unwrap();
    assert_eq!(fs.device(b"/tmp/b/a"), fs.device(b"/tmp/m"));
    let line = fs.mounts().pop().unwrap();
    assert_eq!((line.kind, &line.root[..]), ("tmpfs", &b"/sub"[..]));
    assert_eq!(fs.statfs(b"/tmp/b").unwrap().blocks, 256);
    // The first mount is not in use by the second.
    let first = fs.target(b"/tmp/m").unwrap().id;
    fs.umount(first, false).unwrap();
    assert_eq!(&*fs.read_file(b"/tmp/b/a").unwrap(), b"in");
    // `..` at the bind's root goes up where it is mounted, not to `/sub`'s.
    assert_eq!(&*fs.read_file(b"/tmp/b/../f").unwrap(), b"out");
}

#[test]
fn a_file_binds_onto_a_file_only() {
    let (_, fs) = machine();
    fs.open(b"/tmp/g", 66, 0o644)
        .unwrap()
        .write(b"gee")
        .unwrap();
    assert_eq!(fs.bind(b"/tmp/f", b"/tmp/m", false), Err(Errno::ENOTDIR));
    assert_eq!(fs.bind(b"/tmp/m", b"/tmp/g", false), Err(Errno::ENOTDIR));
    fs.bind(b"/tmp/f", b"/tmp/g", false).unwrap();
    assert_eq!(&*fs.read_file(b"/tmp/g").unwrap(), b"out");
    // The file under it is in use, to unlink and rename.
    assert_eq!(fs.unlink(b"/tmp/g", false), Err(EBUSY));
    assert_eq!(fs.rename(b"/tmp/g", b"/tmp/h"), Err(EBUSY));
    let id = fs.target(b"/tmp/g").unwrap().id;
    fs.umount(id, false).unwrap();
    assert_eq!(&*fs.read_file(b"/tmp/g").unwrap(), b"gee");
}

/// `/dev/null`, as the kernel tells of it to a bind mount of it.
pub(super) fn null() -> GeneratedSource {
    GeneratedSource {
        kind: "devtmpfs",
        options: "",
        device: 5,
        base: b"/dev".to_vec(),
        path: b"/null".to_vec(),
        stat: FileStat {
            inode: 4,
            mode: 0o020_666,
            rdev: 0x103,
            links: 1,
            ..FileStat::default()
        },
        flags: mount_flags::NOSUID | mount_flags::RELATIME,
        shallow: false,
        mount_namespace: None,
        instance: 0,
        kept: None,
        backing: None,
    }
}

#[test]
fn a_bind_mount_of_a_generated_file_leads_the_kernel_to_it() {
    let (lower, fs) = machine();
    assert_eq!(fs.generated(b"/tmp/f", true), None);
    // A file on a file only.
    assert_eq!(
        fs.bind_generated(null(), b"/tmp/m", false),
        Err(Errno::ENOTDIR)
    );
    fs.bind_generated(null(), b"/tmp/f", false).unwrap();
    assert_eq!(
        fs.generated(b"/tmp/f", false),
        Some((b"/dev/null".to_vec(), b"/tmp/f".to_vec()))
    );
    assert_eq!(
        fs.generated(b"/tmp/m/../f", false),
        Some((b"/dev/null".to_vec(), b"/tmp/f".to_vec()))
    );
    assert_eq!(fs.generated(b"/tmp/f/x", false), None);
    // A link to it leads there only when it is followed.
    fs.symlink(b"/tmp/f", b"/tmp/l").unwrap();
    assert_eq!(fs.generated(b"/tmp/l", false), None);
    assert_eq!(
        fs.generated(b"/tmp/l", true),
        Some((b"/dev/null".to_vec(), b"/tmp/f".to_vec()))
    );
    assert_eq!(fs.metadata(b"/tmp/f", true).unwrap().rdev, 0x103);
    // The name is the mount's place.
    assert_eq!(fs.unlink(b"/tmp/f", false), Err(EBUSY));
    let mount = fs
        .mounts()
        .into_iter()
        .find(|m| m.path == b"/tmp/f")
        .unwrap();
    assert_eq!((mount.kind, mount.device), ("devtmpfs", 5));
    assert_eq!(mount.root, b"/null");
    // A bind mount of it is another of the file; a copy of the table has it.
    fs.open(b"/tmp/g", 66, 0o644).unwrap();
    fs.bind(b"/tmp/f", b"/tmp/g", false).unwrap();
    assert_eq!(
        fs.generated(b"/tmp/g", false),
        Some((b"/dev/null".to_vec(), b"/tmp/g".to_vec()))
    );
    let copy = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    assert!(copy.generated(b"/tmp/f", false).is_some());
    let id = fs.target(b"/tmp/f").unwrap().id;
    fs.umount(id, false).unwrap();
    assert_eq!(fs.generated(b"/tmp/f", false), None);
    assert_eq!(&*fs.read_file(b"/tmp/f").unwrap(), b"out");
}

#[test]
fn a_bind_mount_of_a_generated_directory_leads_each_name_to_the_kernel() {
    let (_, fs) = machine();
    let dev = GeneratedSource {
        path: b"/".to_vec(),
        stat: FileStat {
            mode: 0o040_755,
            links: 2,
            ..FileStat::default()
        },
        ..null()
    };
    assert_eq!(
        fs.bind_generated(dev.clone(), b"/tmp/f", false),
        Err(Errno::ENOTDIR)
    );
    fs.bind_generated(dev, b"/tmp/m", false).unwrap();
    let to = |path: &[u8]| fs.generated(path, true).map(|(file, _)| file);
    assert_eq!(to(b"/tmp/m"), Some(b"/dev".to_vec()));
    assert_eq!(to(b"/tmp/m/pts/0"), Some(b"/dev/pts/0".to_vec()));
    assert_eq!(to(b"/tmp/m/pts/.."), Some(b"/dev".to_vec()));
    // `..` at its root leaves it, for where it is mounted.
    assert_eq!(to(b"/tmp/m/.."), None);
    assert_eq!(to(b"/tmp/m/../f"), None);
    assert_eq!(fs.metadata(b"/tmp/m", true).unwrap().mode, 0o040_755);
    assert_eq!(fs.metadata(b"/tmp/m/x", true).unwrap().mode, 0o040_555);
}

/// A walk for a file of the kernel's goes from where its path starts, and from
/// the process's root where a link is absolute, each below what covers it.
#[test]
fn a_generated_file_is_found_from_the_start_and_the_root() {
    let (_, fs) = machine();
    let dev = GeneratedSource {
        path: b"/".to_vec(),
        stat: FileStat {
            mode: 0o040_755,
            links: 2,
            ..FileStat::default()
        },
        ..null()
    };
    let at = b"/tmp/m";
    let start = |fs: &NamespacedFs| Route::on(fs.held_mount(at, true).unwrap(), at.to_vec());
    let (whole, text) = (Route::from_root("/"), Route::from_root(*at));
    let plain = start(&fs);
    fs.symlink(b"/null", b"/tmp/m/link").unwrap();
    fs.bind_generated(dev, at, false).unwrap();
    let kernels = start(&fs);
    let to = |root: &Route, path: &Route| {
        let found = fs.generated_in(root, path, true);
        found.map(|at| (at.file, at.place))
    };
    let null = Some((b"/dev/null".to_vec(), b"/tmp/m/null".to_vec()));
    let name = |place: &Route| place.join(b"null");
    assert_eq!(to(&whole, &name(&text)), null);
    assert_eq!(to(&whole, &name(&kernels)), null);
    assert_eq!(to(&whole, &name(&plain)), None);
    // An absolute link on the covered mount, by a root of each of the three.
    let link = plain.join(b"link");
    assert_eq!(to(&text, &link), null);
    assert_eq!(to(&kernels, &link), null);
    assert_eq!(to(&plain, &link), None);

    fs.mount(at, tmpfs(0)).unwrap();
    assert_eq!(to(&whole, &name(&text)), None);
    assert_eq!(to(&whole, &name(&kernels)), null);
    assert_eq!(to(&text, &link), None);
    assert_eq!(to(&kernels, &link), null);
    // By its text once the mount is not here.
    while fs.umount(fs.target(at).unwrap().id, false).is_ok() {}
    assert_eq!(to(&whole, &name(&kernels)), None);
}

#[test]
fn a_bind_mount_of_a_generated_file_keeps_its_locks_in_a_locked_copy() {
    let (lower, fs) = machine();
    let locked = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    locked.bind_generated(null(), b"/tmp/f", false).unwrap();
    use mount_flags::*;
    assert_eq!(
        locked.target(b"/tmp/f").unwrap().locks,
        LOCK_ATIME | LOCK_NOSUID
    );
    fs.bind_generated(null(), b"/tmp/f", false).unwrap();
    assert_eq!(fs.target(b"/tmp/f").unwrap().locks, 0);
    // The locks are those of the start-up `/dev`, locked in the copy
    // whatever mount the target is on: a new, unlocked one too.
    locked.mount(b"/tmp/m", tmpfs(0)).unwrap();
    locked.open(b"/tmp/m/f", 66, 0o600).unwrap();
    locked.bind_generated(null(), b"/tmp/m/f", false).unwrap();
    assert_eq!(
        locked.target(b"/tmp/m/f").unwrap().locks,
        LOCK_ATIME | LOCK_NOSUID
    );
}

#[test]
fn a_locked_mount_below_a_generated_directory_is_told_before_a_file_for_its_place() {
    let (lower, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    let locked = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    let directory = || GeneratedSource {
        base: b"/tmp".to_vec(),
        path: b"/".to_vec(),
        stat: FileStat {
            mode: 0o040_755,
            links: 2,
            ..FileStat::default()
        },
        ..null()
    };
    let file = b"/tmp/f";
    for (fs, recurse, error) in [
        (&locked, false, Errno::EINVAL),
        (&locked, true, Errno::ENOTDIR),
        (&fs, false, Errno::ENOTDIR),
    ] {
        assert_eq!(fs.bind_generated(directory(), file, recurse), Err(error));
    }
}

#[test]
fn a_generated_file_system_is_wholly_there_until_a_locked_mount_covers_it() {
    let (lower, fs) = machine();
    let proc = GeneratedSource {
        kind: "proc",
        options: "",
        device: 3,
        base: b"/proc".to_vec(),
        path: b"/".to_vec(),
        stat: FileStat {
            inode: 1,
            mode: 0o040_555,
            links: 2,
            ..FileStat::default()
        },
        flags: mount_flags::NOSUID | mount_flags::RELATIME,
        shallow: false,
        mount_namespace: None,
        instance: 0,
        kept: None,
        backing: None,
    };
    fs.mount_generated(
        b"/tmp/m",
        proc,
        b"proc".to_vec(),
        0,
        false,
        CommonFlags::default(),
    )
    .unwrap();
    use mount_flags::*;
    assert_eq!(fs.fully_visible("proc", RELATIME), Some(0));
    assert_eq!(fs.fully_visible("sysfs", RELATIME), None);
    // In a copy for a less privileged owner, the flags are locked: the new
    // mount keeps the access-time ones and takes the locks.
    let locked = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    assert_eq!(locked.fully_visible("proc", RELATIME), Some(LOCK_ATIME));
    assert_eq!(locked.fully_visible("proc", NOATIME), None);
    // One of a read-only superblock lets only a read-only one be made.
    let id = fs.target(b"/tmp/m").unwrap().id;
    let remade = |read_only| {
        fs.reconfigure(id, read_only, Some(NOSUID | RELATIME), None, &mut |_| {
            Ok(None)
        })
        .unwrap();
    };
    remade(true);
    assert_eq!(fs.fully_visible("proc", RELATIME), None);
    assert_eq!(
        fs.fully_visible("proc", READONLY | RELATIME),
        Some(LOCK_READONLY)
    );
    remade(false);
    // A mount on a directory in it, locked in the copy, hides part of it.
    fs.mount(b"/tmp/m/sys", tmpfs(0)).unwrap();
    assert_eq!(fs.fully_visible("proc", RELATIME), Some(0));
    let covered = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    assert_eq!(covered.fully_visible("proc", RELATIME), None);
}

#[test]
fn a_recursive_bind_copies_the_mounts_below() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m/under", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/under/in", 66, 0o600).unwrap();
    fs.mkdir(b"/tmp/m/under/deep", 0o755).unwrap();
    fs.mount(b"/tmp/m/under/deep", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/under/deep/z", 66, 0o600).unwrap();
    fs.mkdir(b"/tmp/b", 0o755).unwrap();
    fs.mkdir(b"/tmp/c", 0o755).unwrap();
    // Without MS_REC the mount on `under` stays behind.
    fs.bind(b"/tmp/m", b"/tmp/b", false).unwrap();
    assert_eq!(fs.metadata(b"/tmp/b/under/in", true), Err(Errno::ENOENT));
    fs.bind(b"/tmp/m", b"/tmp/c", true).unwrap();
    assert!(fs.metadata(b"/tmp/c/under/in", true).is_ok());
    assert!(fs.metadata(b"/tmp/c/under/deep/z", true).is_ok());
    let mounts = fs.mounts();
    let at = |p: &[u8]| mounts.iter().find(|m| m.path == p).unwrap().clone();
    let (c, under, deep) = (at(b"/tmp/c"), at(b"/tmp/c/under"), at(b"/tmp/c/under/deep"));
    assert_eq!((under.parent, deep.parent), (c.id, under.id));
    assert_eq!(under.device, at(b"/tmp/m/under").device);
    // The copies' order is the tree's.
    assert!(c.id < under.id && under.id < deep.id);
}

#[test]
fn a_bind_below_locked_mounts_needs_recursion() {
    let (lower, fs) = machine();
    fs.mount(b"/tmp/m/under", tmpfs(0)).unwrap();
    let copy = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    copy.mkdir(b"/tmp/b", 0o755).unwrap();
    assert_eq!(copy.bind(b"/tmp/m", b"/tmp/b", false), Err(Errno::EINVAL));
    // The source itself may be locked; only mounts below it count.
    copy.bind(b"/tmp/m/under", b"/tmp/b", false).unwrap();
    assert!(!copy.target(b"/tmp/b").unwrap().locked);
    copy.mkdir(b"/tmp/c", 0o755).unwrap();
    copy.bind(b"/tmp/m", b"/tmp/c", true).unwrap();
    assert!(!copy.target(b"/tmp/c").unwrap().locked);
    assert!(copy.target(b"/tmp/c/under").unwrap().locked);
}

#[test]
fn a_bind_mount_follows_a_rename_of_its_source() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/src", 0o755).unwrap();
    fs.open(b"/tmp/m/src/a", 66, 0o600).unwrap();
    fs.mkdir(b"/tmp/b", 0o755).unwrap();
    fs.bind(b"/tmp/m/src", b"/tmp/b", false).unwrap();
    fs.rename(b"/tmp/m/src", b"/tmp/m/dst").unwrap();
    assert!(fs.metadata(b"/tmp/b/a", true).is_ok());
    assert_eq!(fs.mounts().pop().unwrap().root, b"/dst");
}

/// Linux keeps the file; here only its status and the way to the mount are
/// kept, so that the mount can be taken away again.
#[test]
fn a_bind_mount_is_found_and_taken_away_once_its_source_is_removed() {
    let links = |fs: &NamespacedFs, at: &[u8]| fs.metadata(at, true).map(|s| (s.inode, s.links));
    for (directory, tmp) in [(false, false), (true, false), (false, true), (true, true)] {
        let (_, fs) = machine();
        if tmp {
            fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
        } else {
            fs.mkdir(b"/tmp/m/x", 0o755).unwrap();
        }
        fs.mkdir(b"/tmp/m/dir", 0o755).unwrap();
        for at in [&b"/tmp/to"[..], b"/tmp/again", b"/tmp/m/dir/src"] {
            if directory {
                fs.mkdir(at, 0o755).unwrap();
            } else {
                fs.open(at, 66, 0o644).unwrap().write(b"below").unwrap();
            }
        }
        fs.bind(b"/tmp/m/dir/src", b"/tmp/to", false).unwrap();
        let elsewhere = NamespacedFs::new(Arc::clone(&fs.lower), fs.table().copy(false));
        // As it is when it goes, not as it was when the mount was made.
        fs.set_mode(b"/tmp/m/dir/src", 0o700).unwrap();
        let was = fs.metadata(b"/tmp/to", true).unwrap();
        fs.unlink(b"/tmp/m/dir/src", directory).unwrap();
        fs.unlink(b"/tmp/m/dir", true).unwrap();
        for fs in [&fs, &elsewhere] {
            assert_eq!(links(fs, b"/tmp/to"), Ok((was.inode, 0)));
            assert_eq!(fs.metadata(b"/tmp/to", true).unwrap().mode, was.mode);
            assert_eq!(fs.open(b"/tmp/to", 0, 0).err(), Some(Errno::ENOENT));
            assert!(fs.mounts().pop().unwrap().root.ends_with(b"/src//deleted"));
            let beside = if tmp { &b"/tmp/m"[..] } else { b"/tmp" };
            assert_eq!(fs.statfs(b"/tmp/to"), fs.statfs(beside));
            assert_eq!(fs.unlink(b"/tmp/to", directory), Err(EBUSY));
            assert_eq!(
                fs.bind(b"/tmp/again", b"/tmp/to", false),
                Err(Errno::ENOENT)
            );
            let below = if directory {
                Errno::ENOENT
            } else {
                Errno::ENOTDIR
            };
            assert_eq!(fs.metadata(b"/tmp/to/in", true).err(), Some(below));
            assert_eq!(fs.mkdir(b"/tmp/to/in", 0o755), Err(below));
            let found = fs.umount_target(b"/tmp/to").unwrap();
            assert!(found.root);
            fs.umount(found.id, false).unwrap();
            assert_ne!(links(fs, b"/tmp/to").unwrap(), (was.inode, 0));
        }
    }
}

/// By each way a bind mount's source goes, by the guest and by the host: what
/// is gone is looked at, but neither bound, moved, attached nor mounted on.
#[test]
fn a_root_whose_source_is_gone_is_neither_bound_moved_nor_mounted_on() {
    type Way = fn(&dyn FileSystem, bool);
    let remove: Way = |fs, directory| fs.unlink(b"/tmp/m/dir/src", directory).unwrap();
    let parent: Way = |fs, directory| {
        fs.unlink(b"/tmp/m/dir/src", directory).unwrap();
        fs.unlink(b"/tmp/m/dir", true).unwrap();
    };
    let file: Way = |fs, directory| {
        fs.unlink(b"/tmp/m/dir/src", directory).unwrap();
        fs.unlink(b"/tmp/m/dir", true).unwrap();
        fs.open(b"/tmp/m/dir", 66, 0o644).unwrap();
    };
    let kept: Way = |_, _| {};
    let ways = [
        ("kept", kept, false),
        ("removed", remove, true),
        ("parent removed", parent, true),
        ("parent a file", file, true),
    ];
    for ((way, go, gone), directory, host, linked) in ways.into_iter().flat_map(|way| {
        [(true, false), (false, false), (false, true)]
            .into_iter()
            .flat_map(move |(directory, linked)| {
                [false, true].map(|host| (way, directory, host, linked))
            })
    }) {
        let told = format!("{way}, directory {directory}, by the host {host}, linked {linked}");
        let (lower, fs) = machine();
        fs.mkdir(b"/tmp/m/dir", 0o755).unwrap();
        fs.mkdir(b"/tmp/d", 0o755).unwrap();
        fs.open(b"/tmp/f", 66, 0o644).unwrap();
        for at in [&b"/tmp/to"[..], b"/tmp/again", b"/tmp/m/dir/src"] {
            if directory {
                fs.mkdir(at, 0o755).unwrap();
            } else {
                fs.open(at, 66, 0o644).unwrap();
            }
        }
        if linked {
            fs.link(b"/tmp/m/dir/src", b"/tmp/other").unwrap();
        }
        fs.bind(b"/tmp/d", b"/tmp/d", false).unwrap();
        fs.bind(b"/tmp/f", b"/tmp/f", false).unwrap();
        fs.bind(b"/tmp/m/dir/src", b"/tmp/to", false).unwrap();
        let (tree, _held) = fs
            .clone_tree(b"/tmp/m/dir/src", true, (false, false), || Ok(Arc::new(())))
            .unwrap();
        let was = fs.metadata(b"/tmp/to", true).unwrap();
        if host {
            go(&*lower, directory);
        } else {
            go(&fs, directory);
        }
        let now = fs.metadata(b"/tmp/to", true).unwrap();
        assert_eq!((now.inode, now.mode), (was.inode, was.mode), "{told}");
        if !directory {
            let links = 1 + u64::from(linked) - u64::from(gone);
            assert_eq!(now.links, links, "{told}");
        }
        assert!(fs.statfs(b"/tmp/to").is_ok(), "{told}");
        assert_eq!(
            fs.mounts().iter().any(|m| m.root.ends_with(b"//deleted")),
            gone,
            "{told}"
        );
        let mounted = |want: Errno| if gone { Err(want) } else { Ok(()) };
        for source in [&b"/tmp/d"[..], b"/tmp/f"] {
            let kind = directory == (source == b"/tmp/d");
            let want = if kind {
                mounted(Errno::ENOENT)
            } else {
                Err(Errno::EINVAL)
            };
            // Of another kind it is one or the other, by the order asked in.
            if kind || !gone {
                let got = fs.move_mount(source, b"/tmp/to", &[]).map(|_| ());
                assert_eq!(got, want, "{told}, onto it");
                if got.is_ok() {
                    fs.move_mount(b"/tmp/to", source, &[]).unwrap();
                }
            }
        }
        for source in [&b"/tmp/to"[..], &tree] {
            let got = fs.move_mount(source, b"/tmp/again", &[]).map(|_| ());
            assert_eq!(got, mounted(Errno::ENOENT), "{told}, away");
            if got.is_ok() && source == b"/tmp/to" {
                fs.move_mount(b"/tmp/again", source, &[]).unwrap();
            }
        }
        let got = fs.bind(b"/tmp/to", b"/tmp/again", false).map(|_| ());
        assert_eq!(got, mounted(Errno::ENOENT), "{told}, bound");
        let found = fs.umount_target(b"/tmp/to").unwrap();
        fs.umount(found.id, false).unwrap();
    }
}

#[test]
fn a_bind_mount_whose_source_the_host_removed_is_found_too() {
    let (lower, fs) = machine();
    fs.open(b"/tmp/src", 66, 0o644).unwrap();
    fs.open(b"/tmp/to", 66, 0o644).unwrap();
    fs.bind(b"/tmp/src", b"/tmp/to", false).unwrap();
    lower.unlink(b"/tmp/src", false).unwrap();
    // No list of mounts asks the host for each; one that is looked at is known.
    assert_eq!(fs.mounts().pop().unwrap().root, b"/tmp/src");
    assert_eq!(fs.metadata(b"/tmp/to", true).unwrap().links, 0);
    assert_eq!(fs.mounts().pop().unwrap().root, b"/tmp/src//deleted");
    // Made anew, the name is the mount's root again.
    fs.open(b"/tmp/src", 66, 0o644).unwrap();
    assert_eq!(fs.mounts().pop().unwrap().root, b"/tmp/src");
    fs.unlink(b"/tmp/src", false).unwrap();
    assert_eq!(fs.mounts().pop().unwrap().root, b"/tmp/src//deleted");
    let found = fs.umount_target(b"/tmp/to").unwrap();
    fs.umount(found.id, false).unwrap();
    assert_eq!(fs.metadata(b"/tmp/to", true).unwrap().links, 1);
}

#[test]
fn a_recursive_bind_of_the_root_copies_the_boot_mounts() {
    let base = MemFs::new();
    base.mkdir(b"/tmp", 0o1777).unwrap();
    let host =
        std::env::temp_dir().join(format!("paludarium-namespace-boot-{}", std::process::id()));
    std::fs::create_dir(&host).unwrap();
    let mut mounted = MountedFs::new(base);
    mounted
        .mount(
            b"/data".to_vec(),
            Arc::new(paludarium_host::NativeFs::new(&host).unwrap()),
        )
        .unwrap();
    mounted.mkdir(b"/data/sub", 0o755).unwrap();
    mounted
        .open(b"/data/sub/x", 66, 0o644)
        .unwrap()
        .write(b"in")
        .unwrap();
    let lower: Arc<dyn FileSystem> = Arc::new(mounted);
    let fs = NamespacedFs::new(Arc::clone(&lower), MountTable::new(&*lower));
    fs.mkdir(b"/tmp/r", 0o755).unwrap();
    fs.mkdir(b"/tmp/t", 0o755).unwrap();
    fs.bind(b"/", b"/tmp/r", true).unwrap();
    let x = fs.metadata(b"/tmp/r/data/sub/x", true).unwrap();
    assert_eq!(x, fs.metadata(b"/data/sub/x", true).unwrap());
    assert_eq!(fs.device(b"/tmp/r/data"), fs.device(b"/data"));
    // A part of a boot mount, with its root in that mount's coordinates.
    fs.bind(b"/data/sub", b"/tmp/t", false).unwrap();
    assert_eq!(fs.metadata(b"/tmp/t/x", true).unwrap(), x);
    let mounts = fs.mounts();
    let at = |p: &[u8]| mounts.iter().find(|m| m.path == p).unwrap().clone();
    let (r, copy, t) = (at(b"/tmp/r"), at(b"/tmp/r/data"), at(b"/tmp/t"));
    assert_eq!(
        (r.root.as_slice(), copy.root.as_slice()),
        (&b"/"[..], &b"/"[..])
    );
    assert_eq!(copy.parent, r.id);
    assert_eq!(copy.device, at(b"/data").device);
    assert_eq!(t.root, b"/sub");
    assert_eq!(fs.mount_id(b"/tmp/t/x"), t.id);
    assert_eq!(fs.mount_id(b"/tmp/r/data/sub"), copy.id);
    drop((fs, lower));
    std::fs::remove_dir_all(&host).unwrap();
}

/// The optional fields of the mountinfo line at `path`.
fn tags(fs: &NamespacedFs, path: &[u8]) -> String {
    fs.mounts()
        .into_iter()
        .rev()
        .find(|m| m.path == path)
        .unwrap()
        .tags
}

#[test]
fn a_read_only_mount_is_found_by_its_paths() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/d", 0o755).unwrap();
    assert!(!fs.any_read_only());
    let id = fs.target(b"/tmp/m").unwrap().id;
    fs.reconfigure_mount(id, mount_flags::READONLY | mount_flags::NOATIME)
        .unwrap();
    assert!(fs.any_read_only());
    let ro = ReadOnly {
        mount: true,
        superblock: false,
    };
    assert_eq!(fs.read_only(b"/tmp/m/d", true), ro);
    // A missing name is on its directory's mount.
    assert_eq!(fs.read_only(b"/tmp/m/new", true), ro);
    assert_eq!(fs.read_only(b"/tmp/f", true), ReadOnly::default());
    let line = fs.mounts().pop().unwrap();
    assert!(line.read_only && !line.super_read_only);
    assert_eq!(line.options, ",noatime");
    assert_eq!(fs.statfs_flags(b"/tmp/m"), 0x421);
}

#[test]
fn a_writer_keeps_a_mount_and_its_superblock_writable() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/b", 0o755).unwrap();
    fs.bind(b"/tmp/m", b"/tmp/b", false).unwrap();
    let (m, b) = (
        fs.target(b"/tmp/m").unwrap().id,
        fs.target(b"/tmp/b").unwrap().id,
    );
    fs.open(b"/tmp/m/f", 66, 0o600).unwrap();
    let writer = fs.mount_writer(b"/tmp/m/f", true).unwrap();
    assert!(writer.is_some());
    assert_eq!(fs.reconfigure_mount(m, mount_flags::READONLY), Err(EBUSY));
    // The bind mount has no writer of its own, but its superblock has.
    fs.reconfigure_mount(b, mount_flags::READONLY).unwrap();
    let mut keep = |_: InUse<'_>| Ok(None);
    assert_eq!(
        fs.reconfigure(b, true, Some(0), None, &mut keep),
        Err(EBUSY)
    );
    drop(writer);
    fs.reconfigure(b, true, Some(mount_flags::RELATIME), None, &mut keep)
        .unwrap();
    let ro = fs.read_only(b"/tmp/m", true);
    assert!(ro.mount && ro.superblock);
    let lines = fs.mounts();
    let m_line = lines.iter().find(|l| l.id == m).unwrap();
    assert!(!m_line.read_only && m_line.super_read_only);
}

/// An open that makes its file through a link on a read-only mount, into one
/// below `/dev`, makes it there.
#[test]
fn an_open_makes_a_file_where_a_link_leads_from_a_read_only_mount() {
    const MAKE: u32 = 0o101;
    let fs = started_machine();
    fs.symlink(b"/dev/shm/new", b"/tmp/link").unwrap();
    fs.symlink(b"/tmp/new", b"/tmp/own").unwrap();
    assert!(fs.fast_for(b"/tmp/link") && !fs.fast());
    let root = fs.target(b"/").unwrap().id;
    fs.reconfigure_mount(root, mount_flags::READONLY).unwrap();
    let error = |path: &[u8]| fs.open_held(path, MAKE, 0o600.into()).err();
    assert_eq!(error(b"/tmp/own"), Some(Errno(30)));
    assert_eq!(error(b"/tmp/link"), None);
    assert!(fs.metadata(b"/dev/shm/new", true).is_ok());
}

/// An open that may make a file on a read-only mount answers as on a writable
/// one, but for a name it would make there (`EROFS`): of a file system from
/// start-up, with the kernel's own mounts and without, and of a tmpfs.
#[test]
fn a_read_only_mount_refuses_only_what_a_writable_one_makes() {
    const CREAT: u32 = 0o100;
    const EXCL: u32 = 0o200;
    const DIRECTORY: u32 = 0o200000;
    const NOFOLLOW: u32 = 0o400000;
    for (fs, fast, at) in [
        (machine().1, true, "/tmp"),
        (started_machine(), false, "/tmp"),
        (started_machine(), false, "/tmp/m"),
    ] {
        assert_eq!(fs.fast(), fast);
        if at == "/tmp/m" {
            fs.mount(at.as_bytes(), tmpfs(0)).unwrap();
        }
        let long = "l".repeat(255);
        let longer = "l".repeat(256);
        let link = |name: &str, text: &str| {
            let name = format!("{at}/{name}");
            fs.symlink(text.as_bytes(), name.as_bytes()).unwrap();
        };
        fs.mkdir(format!("{at}/d").as_bytes(), 0o700).unwrap();
        fs.open(format!("{at}/file").as_bytes(), CREAT | 1, 0o600)
            .unwrap();
        for (name, text) in [
            ("loop", "loop"),
            ("to-new", "new"),
            ("by-path", &format!("{at}/d/new")),
            ("to-absent", "absent/new"),
            ("to-slash", "new/"),
            ("to-file", "file"),
            ("to-file-slash", "file/"),
            ("to-absent-slash", "absent/new/"),
            ("to-d", "d"),
            ("to-long", &long),
            // The first of 41 links to a file, and of 41 to a folder.
            ("n0", "new"),
            ("d0", "d"),
            ("d/leaf", "new"),
        ] {
            link(name, text);
        }
        for i in 1..41 {
            link(&format!("n{i}"), &format!("n{}", i - 1));
            link(&format!("d{i}"), &format!("d{}", i - 1));
        }
        let names = [
            "new",
            "new/",
            "new//",
            "new/.",
            "new/..",
            "./new",
            "d/new",
            "d/../new",
            "to-d/new",
            "file",
            "file/",
            "file/new",
            "file/new/",
            "file/..",
            "d",
            "d/",
            "d/.",
            "to-d",
            "to-d/",
            ".",
            "..",
            "",
            "absent/new",
            "absent/new/",
            "absent/../new",
            "loop",
            "loop/",
            "loop/new",
            "to-new",
            "to-new/",
            "by-path",
            "to-absent",
            "to-slash",
            "to-file",
            "to-file/",
            "to-file-slash",
            "to-absent-slash",
            "to-long",
            "n39",
            "n40",
            "n39/",
            "n40/",
            "d39/new",
            "d40/new",
            "d39/new/",
            "d40/new/",
            "d38/leaf",
            "d39/leaf",
            "d40/leaf",
        ]
        .map(str::to_owned)
        .into_iter()
        .chain([
            long.clone(),
            longer.clone(),
            format!("{long}/"),
            format!("{longer}/"),
            format!("{longer}/new"),
            format!("absent/{longer}"),
            format!("{}new", "./".repeat(2040)),
            format!("{}new", "./".repeat(2060)),
            format!("{}new/", "./".repeat(2060)),
        ]);
        let ways = [0, EXCL, NOFOLLOW, EXCL | NOFOLLOW, DIRECTORY];
        let cases: Vec<_> = names.flat_map(|n| ways.map(|w| (n.clone(), w))).collect();
        let open = |(name, way): &(String, u32)| {
            let path = format!("{at}/{name}");
            fs.open_held(path.as_bytes(), CREAT | way, 0o600.into())
                .err()
        };
        let mut made = 0;
        let wanted: Vec<_> = (cases.iter())
            .map(|case| {
                let error = open(case);
                let new = ["new", "d/new", &long]
                    .iter()
                    .any(|name| fs.unlink(format!("{at}/{name}").as_bytes(), false).is_ok());
                assert!(!new || error.is_none(), "{case:?}");
                made += u32::from(new);
                if new { Some(Errno(30)) } else { error }
            })
            .collect();
        assert!(made > 30, "{made}");
        let id = fs.target(at.as_bytes()).unwrap().id;
        fs.reconfigure_mount(id, mount_flags::READONLY).unwrap();
        let wrong: Vec<_> = (cases.iter().zip(wanted))
            .map(|(case, wanted)| (&case.0[..case.0.len().min(20)], case.1, open(case), wanted))
            .filter(|(_, _, got, wanted)| got != wanted)
            .collect();
        assert!(
            wrong.is_empty(),
            "{at}, fast {fast}: {} {wrong:x?}",
            wrong.len()
        );
    }
}

/// A remount that comes as an open is between its look at the mount and its
/// count of a writer waits for the count, however it asks.
#[test]
fn no_remount_comes_between_an_opens_look_and_its_count() {
    use std::sync::mpsc;
    type Remount = fn(&NamespacedFs, u64) -> Result<(), Errno>;
    let ways: [(&str, Remount); 4] = [
        ("bind", |fs, id| {
            fs.reconfigure_mount(id, mount_flags::READONLY)
        }),
        ("whole", |fs, id| {
            fs.reconfigure(id, true, Some(0), None, &mut |_| Ok(None))
        }),
        ("attributes", |fs, id| {
            fs.set_attributes(id, false, 0, mount_flags::READONLY, None)
        }),
        ("attributes of the tree", |fs, id| {
            let above = fs.target(b"/tmp/m").unwrap().id;
            assert_ne!(above, id);
            fs.set_attributes(above, true, 0, mount_flags::READONLY, None)
        }),
    ];
    for (name, remount) in ways {
        let (_, fs) = machine();
        fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
        fs.mkdir(b"/tmp/m/d", 0o755).unwrap();
        fs.mount(b"/tmp/m/d", tmpfs(0)).unwrap();
        fs.open(b"/tmp/m/d/f", 66, 0o600).unwrap();
        let id = fs.target(b"/tmp/m/d").unwrap().id;
        let fs = Arc::new(fs);
        let (tell, told) = mpsc::channel();
        let told = Arc::new(Mutex::new(told));
        let (there, seen) = (Arc::clone(&fs), Arc::clone(&told));
        super::BETWEEN.with(|between| {
            *between.borrow_mut() = Some(Box::new(move || {
                let (start, started) = mpsc::channel();
                std::thread::spawn(move || {
                    start.send(()).unwrap();
                    tell.send(remount(&there, id)).unwrap();
                });
                started.recv().unwrap();
                // It must not be through before the open is.
                let early = lock(&seen).recv_timeout(std::time::Duration::from_millis(100));
                assert!(early.is_err(), "{name}: {early:?}");
            }));
        });
        let writer = fs.mount_writer(b"/tmp/m/d/f", true).unwrap();
        assert!(super::BETWEEN.with(|between| between.borrow().is_none()));
        assert_eq!(lock(&told).recv().unwrap(), Err(EBUSY), "{name}");
        // Of the tree, none was changed.
        assert!(!fs.any_read_only(), "{name}");
        drop(writer);
        assert_eq!(remount(&fs, id), Ok(()), "{name}");
        let late = fs.mount_writer(b"/tmp/m/d/f", true);
        assert_eq!(late.err(), Some(Errno(30)), "{name}");
    }
}

#[test]
fn propagation_types_show_peer_groups_and_masters() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/b", 0o755).unwrap();
    let m = fs.target(b"/tmp/m").unwrap().id;
    fs.change_type(m, Propagation::Shared, false).unwrap();
    fs.bind(b"/tmp/m", b"/tmp/b", false).unwrap();
    let b = fs.target(b"/tmp/b").unwrap().id;
    assert_eq!(tags(&fs, b"/tmp/m"), " shared:1");
    assert_eq!(tags(&fs, b"/tmp/b"), " shared:1");
    fs.change_type(b, Propagation::Slave, false).unwrap();
    assert_eq!(tags(&fs, b"/tmp/b"), " master:1");
    fs.change_type(b, Propagation::Shared, false).unwrap();
    assert_eq!(tags(&fs, b"/tmp/b"), " shared:2 master:1");
    // The master's last peer goes: its slave follows its master, none.
    fs.change_type(m, Propagation::Private, false).unwrap();
    assert_eq!(tags(&fs, b"/tmp/m"), "");
    assert_eq!(tags(&fs, b"/tmp/b"), " shared:2");
    fs.change_type(b, Propagation::Unbindable, false).unwrap();
    assert_eq!(tags(&fs, b"/tmp/b"), " unbindable");
    fs.mkdir(b"/tmp/c", 0o755).unwrap();
    assert_eq!(fs.bind(b"/tmp/b", b"/tmp/c", false), Err(Errno::EINVAL));
    // Group 1 is free again, and a mount on a shared one is shared.
    fs.change_type(m, Propagation::Shared, false).unwrap();
    assert_eq!(tags(&fs, b"/tmp/m"), " shared:1");
    fs.mkdir(b"/tmp/m/d", 0o755).unwrap();
    fs.mount(b"/tmp/m/d", tmpfs(0)).unwrap();
    assert_eq!(tags(&fs, b"/tmp/m/d"), " shared:2");
    fs.change_type(m, Propagation::Private, true).unwrap();
    assert_eq!(tags(&fs, b"/tmp/m/d"), "");
}

#[test]
fn a_copy_into_another_user_namespace_is_a_locked_slave() {
    let (lower, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    let m = fs.target(b"/tmp/m").unwrap().id;
    fs.reconfigure_mount(m, mount_flags::READONLY | mount_flags::NOSUID)
        .unwrap();
    fs.change_type(m, Propagation::Shared, false).unwrap();
    let peer = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(false));
    assert_eq!(tags(&peer, b"/tmp/m"), " shared:1");
    let slave = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    assert_eq!(tags(&slave, b"/tmp/m"), " master:1");
    let found = slave.target(b"/tmp/m").unwrap();
    use mount_flags::*;
    assert_eq!(found.locks, LOCK_ATIME | LOCK_READONLY | LOCK_NOSUID);
    // The first namespace's mount goes private; a peer is left in the copy.
    fs.change_type(m, Propagation::Private, false).unwrap();
    assert_eq!(tags(&slave, b"/tmp/m"), " master:1");
    drop(peer);
    // With the last peer gone, the slave is private.
    assert_eq!(tags(&slave, b"/tmp/m"), "");
}

/// A mount whose only peers are in other namespaces becomes their slave,
/// not a private one, and what they mount still reaches it.
#[test]
fn a_copy_made_a_slave_follows_its_peers_in_another_namespace() {
    let (lower, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/d", 0o755).unwrap();
    let m = fs.target(b"/tmp/m").unwrap().id;
    fs.change_type(m, Propagation::Shared, false).unwrap();
    let copy = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(false));
    let own = copy.target(b"/tmp/m").unwrap().id;
    copy.change_type(own, Propagation::Slave, false).unwrap();
    assert_eq!(tags(&copy, b"/tmp/m"), " master:1");
    let before = (fs.table().changes(), copy.table().changes());
    fs.mount(b"/tmp/m/d", tmpfs(0)).unwrap();
    assert_eq!(tags(&copy, b"/tmp/m/d"), " master:2");
    let after = (fs.table().changes(), copy.table().changes());
    assert_eq!(after, (before.0 + 1, before.1 + 1));
    // Alone in its group now, the first one has none to follow.
    fs.change_type(m, Propagation::Slave, false).unwrap();
    assert_eq!(tags(&fs, b"/tmp/m"), "");
    assert_eq!(tags(&copy, b"/tmp/m"), "");
}

#[test]
fn an_expiry_mark_goes_with_a_use() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    let id = fs.target(b"/tmp/m").unwrap().id;
    assert_eq!(fs.expire(id), Err(Errno::EAGAIN));
    fs.metadata(b"/tmp/m", true).unwrap();
    assert_eq!(fs.expire(id), Err(Errno::EAGAIN));
    keeping_expiry(|| fs.metadata(b"/tmp/m", true)).unwrap();
    fs.expire(id).unwrap();
}

#[test]
fn a_moved_mount_takes_the_mounts_on_it_and_uncovers_its_old_place() {
    let (_, fs) = machine();
    fs.mkdir(b"/tmp/n", 0o755).unwrap();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/d", 0o755).unwrap();
    fs.mount(b"/tmp/m/d", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/d/x", 66, 0o644)
        .unwrap()
        .write(b"in")
        .unwrap();
    let (m, d) = (
        fs.target(b"/tmp/m").unwrap().id,
        fs.target(b"/tmp/m/d").unwrap().id,
    );
    let n = fs.mount_id(b"/tmp/n");
    let paths = [b"/tmp/m/d".to_vec(), b"/tmp/m".to_vec(), b"/tmp".to_vec()];
    let placed = fs.move_mount(b"/tmp/m", b"/tmp/n", &paths).unwrap();
    assert_eq!(
        placed,
        [b"/tmp/n/d".to_vec(), b"/tmp/n".to_vec(), b"/tmp".to_vec()]
    );
    assert_eq!(&*fs.read_file(b"/tmp/n/d/x").unwrap(), b"in");
    assert!(fs.metadata(b"/tmp/m/under", true).is_ok());
    let mounts = fs.mounts();
    let at = |id: u64| mounts.iter().find(|e| e.id == id).unwrap().clone();
    assert_eq!((at(m).path, at(m).parent), (b"/tmp/n".to_vec(), n));
    assert_eq!((at(d).path, at(d).parent), (b"/tmp/n/d".to_vec(), m));
    // A move onto a shared mount makes the tree shared.
    fs.mkdir(b"/tmp/s", 0o755).unwrap();
    fs.mount(b"/tmp/s", tmpfs(0)).unwrap();
    let s = fs.target(b"/tmp/s").unwrap().id;
    fs.change_type(s, Propagation::Shared, false).unwrap();
    fs.mkdir(b"/tmp/s/in", 0o755).unwrap();
    fs.move_mount(b"/tmp/n", b"/tmp/s/in", &[]).unwrap();
    assert_eq!(tags(&fs, b"/tmp/s/in"), " shared:2");
    assert_eq!(tags(&fs, b"/tmp/s/in/d"), " shared:3");
}

#[test]
fn a_move_is_checked_in_linux_order() {
    let (_, fs) = machine();
    fs.mkdir(b"/tmp/n", 0o755).unwrap();
    // Not a mount's root, then the root of the namespace.
    assert_eq!(fs.move_mount(b"/tmp", b"/tmp/n", &[]), Err(Errno::EINVAL));
    assert_eq!(fs.move_mount(b"/", b"/tmp/n", &[]), Err(Errno::EINVAL));
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/in", 0o755).unwrap();
    // A directory onto a file, onto itself and into itself.
    assert_eq!(fs.move_mount(b"/tmp/m", b"/tmp/f", &[]), Err(Errno::EINVAL));
    assert_eq!(fs.move_mount(b"/tmp/m", b"/tmp/m", &[]), Err(ELOOP));
    assert_eq!(fs.move_mount(b"/tmp/m", b"/tmp/m/in", &[]), Err(ELOOP));
    // One on a shared mount.
    fs.mount(b"/tmp/m/in", tmpfs(0)).unwrap();
    let m = fs.target(b"/tmp/m").unwrap().id;
    fs.change_type(m, Propagation::Shared, false).unwrap();
    assert_eq!(
        fs.move_mount(b"/tmp/m/in", b"/tmp/n", &[]),
        Err(Errno::EINVAL)
    );
    // An unbindable tree onto a shared mount.
    fs.change_type(m, Propagation::Unbindable, false).unwrap();
    fs.mkdir(b"/tmp/n/s", 0o755).unwrap();
    fs.mount(b"/tmp/n/s", tmpfs(0)).unwrap();
    let s = fs.target(b"/tmp/n/s").unwrap().id;
    fs.change_type(s, Propagation::Shared, false).unwrap();
    assert_eq!(
        fs.move_mount(b"/tmp/m", b"/tmp/n/s", &[]),
        Err(Errno::EINVAL)
    );
}

/// An open empties or makes a file on the mount that it took write access to,
/// though a link on its way leads elsewhere meanwhile.
#[test]
fn an_open_stays_on_the_mount_it_took_write_access_to() {
    for flags in [0o1000, 0o1001, 0o100, 0o101] {
        let (fs, _host) = machine_with_data(&format!("swapped-{flags:o}"));
        let data = fs.target(b"/data").unwrap().id;
        fs.reconfigure_mount(data, mount_flags::READONLY).unwrap();
        for (path, to) in [
            (b"/l", &b"/f"[..]),
            (b"/m", b"/data/x"),
            (b"/n", b"/data/new"),
        ] {
            fs.lower.symlink(to, path).unwrap();
        }
        fs.open(b"/f", 0o101, 0o600)
            .unwrap()
            .write(b"root")
            .unwrap();
        let lower = Arc::clone(&fs.lower);
        let other = if flags & 0o100 == 0 { b"/m" } else { b"/n" };
        super::BETWEEN.with(|between| {
            *between.borrow_mut() = Some(Box::new(move || lower.rename(other, b"/l").unwrap()));
        });
        let (file, on) = fs.open_held(b"/l", flags, 0o600.into()).unwrap();
        assert!(super::BETWEEN.with(|between| between.borrow().is_none()));
        let left = if flags & 0o1000 == 0 { 4 } else { 0 };
        assert_eq!(file.stat().unwrap().size, left, "{flags:o}");
        assert_eq!(on.unwrap().mount.id(), fs.target(b"/").unwrap().id);
        assert_eq!(fs.metadata(b"/data/x", true).unwrap().size, 4, "{flags:o}");
        assert_eq!(fs.metadata(b"/data/new", true).err(), Some(Errno::ENOENT));
    }
}
/// A regular file that takes the place of a socket meanwhile is not opened as
/// one emptied, on a read-only mount.
#[test]
fn a_file_put_in_place_of_a_socket_is_not_opened_to_empty_it() {
    const EROFS: Errno = Errno(30);
    for bound in [false, true] {
        let (_, fs) = machine();
        fs.mkdir(b"/tmp/a", 0o755).unwrap();
        if bound {
            fs.mkdir(b"/tmp/b", 0o755).unwrap();
            fs.mount(b"/tmp/a", tmpfs(0)).unwrap();
            fs.bind(b"/tmp/a", b"/tmp/b", false).unwrap();
        }
        fs.make_socket(b"/tmp/a/f", 0o600.into()).unwrap();
        fs.open(b"/tmp/a/g", 0o101, 0o600)
            .unwrap()
            .write(b"text")
            .unwrap();
        let (seen, at) = if bound {
            (&b"/tmp/b/f"[..], &b"/tmp/b"[..])
        } else {
            (&b"/tmp/a/f"[..], &b"/"[..])
        };
        let id = fs.target(at).unwrap().id;
        fs.reconfigure_mount(id, mount_flags::READONLY).unwrap();
        let fs = Arc::new(fs);
        let there = Arc::clone(&fs);
        super::BETWEEN.with(|between| {
            *between.borrow_mut() = Some(Box::new(move || {
                if bound {
                    there.rename(b"/tmp/a/g", b"/tmp/a/f").unwrap();
                } else {
                    there.lower.rename(b"/tmp/a/g", b"/tmp/a/f").unwrap();
                }
            }));
        });
        let opened = fs.open_held(seen, 0o1000, 0.into()).map(|_| ());
        assert!(super::BETWEEN.with(|between| between.borrow().is_none()));
        assert_eq!(opened, Err(EROFS), "{bound}");
        assert_eq!(fs.metadata(seen, false).unwrap().size, 4, "{bound}");
    }
}
/// A machine with `/tmp`, `/new` and a mount from start-up of a host
/// directory, named `name`, at `/data` holding `/data/x`; the directory
/// goes when the guard does.
pub(super) fn machine_with_data(name: &str) -> (NamespacedFs, HostDir) {
    let base = MemFs::new();
    base.mkdir(b"/tmp", 0o1777).unwrap();
    base.mkdir(b"/new", 0o755).unwrap();
    let host = std::env::temp_dir().join(format!(
        "paludarium-namespace-{name}-{}",
        std::process::id()
    ));
    std::fs::create_dir(&host).unwrap();
    std::fs::write(host.join("x"), b"data").unwrap();
    let mut mounted = MountedFs::new(base);
    mounted
        .mount(
            b"/data".to_vec(),
            Arc::new(paludarium_host::NativeFs::new(&host).unwrap()),
        )
        .unwrap();
    let lower: Arc<dyn FileSystem> = Arc::new(mounted);
    let fs = NamespacedFs::new(Arc::clone(&lower), MountTable::new(&*lower));
    (fs, HostDir(host))
}
/// The names in the directory at `path`, but for `.` and `..`.
fn names(fs: &NamespacedFs, path: &[u8]) -> Vec<Vec<u8>> {
    fs.read_dir(path)
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .filter(|n| n != b"." && n != b"..")
        .collect()
}
/// A host directory removed when it goes.
pub(super) struct HostDir(std::path::PathBuf);
impl Drop for HostDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn pivot_root_puts_the_old_root_under_the_new() {
    let (fs, _host) = machine_with_data("pivot");
    let lower = Arc::clone(&fs.lower);
    let boot = fs.mounts();
    let (root, data) = (boot[0].clone(), boot[1].clone());
    // A mount from start-up stays where the lower filesystem has it.
    assert!(fs.target(b"/data").unwrap().boot);
    assert_eq!(
        fs.move_mount(b"/data", b"/tmp", &[]),
        Err(Errno::EOPNOTSUPP)
    );
    fs.mount(b"/new", tmpfs(0)).unwrap();
    fs.mkdir(b"/new/old", 0o755).unwrap();
    fs.open(b"/new/file", 66, 0o644)
        .unwrap()
        .write(b"new")
        .unwrap();
    let new = fs.target(b"/new").unwrap().id;
    let paths = [
        b"/".to_vec(),
        b"/new".to_vec(),
        b"/tmp".to_vec(),
        b"/data".to_vec(),
    ];
    let placed = fs
        .pivot_root(b"/new", Some(b"/new/old"), b"/", &paths)
        .unwrap();
    assert_eq!(
        placed,
        [
            b"/".to_vec(),
            b"/".to_vec(),
            b"/old/tmp".to_vec(),
            b"/old/data".to_vec()
        ]
    );
    assert_eq!(&*fs.read_file(b"/file").unwrap(), b"new");
    assert_eq!(&*fs.read_file(b"/old/data/x").unwrap(), b"data");
    assert!(fs.metadata(b"/old/tmp", true).is_ok());
    // The old root's place under it is the new root's mount point.
    assert_eq!(names(&fs, b"/old/new"), Vec::<Vec<u8>>::new());
    let mounts = fs.mounts();
    let at = |id: u64| mounts.iter().find(|e| e.id == id).unwrap().clone();
    assert_eq!(mounts.len(), 3);
    assert_eq!((at(new).path, at(new).parent), (b"/".to_vec(), root.parent));
    assert_eq!(
        (at(root.id).path, at(root.id).parent),
        (b"/old".to_vec(), new)
    );
    assert_eq!(
        (at(data.id).path, at(data.id).parent),
        (b"/old/data".to_vec(), root.id)
    );
    assert_eq!(
        (at(root.id).root, at(data.id).root),
        (b"/".to_vec(), b"/".to_vec())
    );
    let found = fs.target(b"/").unwrap();
    assert!(found.namespace_root && found.id == new);
    // The data mount still stays; the old root goes, with it.
    assert!(fs.target(b"/old/data").unwrap().boot);
    let old = fs.target(b"/old").unwrap();
    assert!(!old.boot && !old.namespace_root);
    // A copy keeps it all.
    let copy = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(false));
    assert_eq!(&*copy.read_file(b"/old/data/x").unwrap(), b"data");
    assert_eq!(copy.mounts().len(), 3);
    // In the order `copy_tree` takes them, from the root, which their
    // unique IDs follow.
    let copied = copy.mounts();
    assert_eq!(copied[0].path, b"/");
    assert_eq!(copied[0].parent, root.parent);
    assert_eq!(copied[1].parent, copied[0].id);
    assert!(copied.windows(2).all(|w| w[0].unique < w[1].unique));
    assert_eq!(copied[0].parent_unique + 1, copied[0].unique);
    fs.umount(old.id, true).unwrap();
    assert_eq!(names(&fs, b"/old"), Vec::<Vec<u8>>::new());
    assert_eq!(fs.mounts().len(), 1);
}

#[test]
fn pivot_root_is_checked_in_linux_order() {
    let (fs, _host) = machine_with_data("pivot-order");
    fs.mount(b"/new", tmpfs(0)).unwrap();
    fs.mkdir(b"/new/old", 0o755).unwrap();
    fs.mkdir(b"/new/sub", 0o755).unwrap();
    // On the root's mount, or the root itself.
    assert_eq!(fs.pivot_root(b"/new", Some(b"/tmp"), b"/", &[]), Err(EBUSY));
    assert_eq!(
        fs.pivot_root(b"/", Some(b"/new/old"), b"/", &[]),
        Err(EBUSY)
    );
    // The same with put_old in another namespace, which nothing reaches.
    assert_eq!(fs.pivot_root(b"/", None, b"/", &[]), Err(EBUSY));
    assert_eq!(fs.pivot_root(b"/new", None, b"/", &[]), Err(Errno::EINVAL));
    // Not a mount's root.
    assert_eq!(
        fs.pivot_root(b"/new/sub", Some(b"/new/old"), b"/", &[]),
        Err(Errno::EINVAL)
    );
    // put_old not under the new root.
    assert_eq!(
        fs.pivot_root(b"/new", Some(b"/data"), b"/", &[]),
        Err(Errno::EINVAL)
    );
    // A shared new root's parent, then a locked new root.
    let new = fs.target(b"/new").unwrap().id;
    fs.change_type(new, Propagation::Shared, false).unwrap();
    assert_eq!(
        fs.pivot_root(b"/new", Some(b"/new/old"), b"/", &[]),
        Err(Errno::EINVAL)
    );
    fs.change_type(new, Propagation::Private, false).unwrap();
    let locked = NamespacedFs::new(Arc::clone(&fs.lower), fs.table().copy(true));
    assert_eq!(
        locked.pivot_root(b"/new", Some(b"/new/old"), b"/", &[]),
        Err(Errno::EINVAL)
    );
    // The new root takes over the old root's lock.
    let (first, _locked_host) = machine_with_data("pivot-locked");
    let fs = NamespacedFs::new(Arc::clone(&first.lower), first.table().copy(true));
    fs.mkdir(b"/tmp/new", 0o755).unwrap();
    fs.mount(b"/tmp/new", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/new/old", 0o755).unwrap();
    fs.pivot_root(b"/tmp/new", Some(b"/tmp/new/old"), b"/", &[])
        .unwrap();
    assert!(fs.target(b"/").unwrap().locked);
    assert!(!fs.target(b"/old").unwrap().locked);
}

/// What a table notes of its mounts for the calls on it, as it starts:
/// the first as it always did, a copy what the table it copies has noted,
/// also of a detached tree it leaves behind, and so the copy of a copy.
#[test]
fn a_table_starts_with_what_its_maker_noted() {
    let noted = |table: &MountTable| {
        [
            &table.boot_only,
            &table.generated,
            &table.generated_nosymfollow,
            &table.devices_only,
        ]
        .map(|flag| flag.load(Ordering::SeqCst))
    };
    let (_, first) = machine();
    assert_eq!(noted(first.table()), [true, false, false, false]);
    assert_eq!(
        noted(&first.table().copy(false)),
        [true, false, false, false]
    );
    assert_eq!(noted(&first.table().emptied(false)), [false; 4]);
    let fs = started_machine();
    assert_eq!(noted(fs.table()), [false, false, false, true]);
    // A detached tree is a mount elsewhere than `/proc`, `/dev` and `/sys`.
    let (tree, _pin) = fs
        .clone_tree(b"/dev/shm", true, (false, false), || Ok(Arc::new(())))
        .unwrap();
    assert!(tree.starts_with(b"/\0"));
    assert_eq!(noted(fs.table()), [false; 4]);
    // The copy leaves the tree behind, and goes by it all the same.
    let copy = fs.table().copy(false);
    assert!(copy.snapshot().iter().all(|e| !detached(&e.point)));
    assert_eq!(noted(&copy), [false; 4]);
    assert_eq!(noted(&copy.copy(true)), [false; 4]);
}
#[test]
fn a_detached_tree_is_reached_by_its_name_only_and_attaches() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/x", 66, 0o644)
        .unwrap()
        .write(b"x")
        .unwrap();
    fs.mkdir(b"/tmp/m/in", 0o755).unwrap();
    fs.mount(b"/tmp/m/in", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/in/y", 66, 0o644)
        .unwrap()
        .write(b"y")
        .unwrap();
    let listed = fs.mounts().len();
    // Without recursion the mount below is not there: its directory is.
    let (flat, pin) = fs
        .clone_tree(b"/tmp/m", true, (false, false), || Ok(Arc::new(())))
        .unwrap();
    assert!(flat.starts_with(b"/\0"));
    assert_eq!(&*fs.read_file(&[&flat[..], b"/x"].concat()).unwrap(), b"x");
    assert_eq!(
        names(&fs, &[&flat[..], b"/in"].concat()),
        Vec::<Vec<u8>>::new()
    );
    assert_eq!(fs.mounts().len(), listed);
    // `..` stays at its root.
    assert_eq!(
        fs.metadata(&[&flat[..], b"/../x"].concat(), true).unwrap(),
        fs.metadata(&[&flat[..], b"/x"].concat(), true).unwrap()
    );
    // Gone once nothing holds it.
    drop(pin);
    assert_eq!(fs.mounts().len(), listed);
    assert_eq!(fs.metadata(&flat, true), Err(Errno::ENOENT));
    // With recursion, attached by a move.
    let (tree, pin) = fs
        .clone_tree(b"/tmp/m", true, (true, false), || Ok(Arc::new(())))
        .unwrap();
    assert_eq!(
        &*fs.read_file(&[&tree[..], b"/in/y"].concat()).unwrap(),
        b"y"
    );
    fs.mkdir(b"/tmp/n", 0o755).unwrap();
    // Not onto its own tree, and not a mount below its root.
    assert_eq!(
        fs.move_mount(&tree, &[&tree[..], b"/in"].concat(), &[]),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        fs.move_mount(&[&tree[..], b"/in"].concat(), b"/tmp/n", &[]),
        Err(Errno::EINVAL)
    );
    // A mount of the namespace goes onto no detached tree.
    assert_eq!(fs.move_mount(b"/tmp/m/in", &tree, &[]), Err(Errno::EINVAL));
    fs.move_mount(&tree, b"/tmp/n", &[]).unwrap();
    drop(pin);
    assert_eq!(&*fs.read_file(b"/tmp/n/in/y").unwrap(), b"y");
    assert_eq!(fs.mounts().len(), listed + 2);
    let mounts = fs.mounts();
    let n = mounts.iter().find(|m| m.path == b"/tmp/n").unwrap();
    let below = mounts.iter().find(|m| m.path == b"/tmp/n/in").unwrap();
    assert_eq!(below.parent, n.id);
    assert_eq!(n.parent, fs.mount_id(b"/tmp"));
}

#[test]
fn set_group_joins_a_peer_group() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/d", 0o755).unwrap();
    fs.mkdir(b"/tmp/b", 0o755).unwrap();
    fs.bind(b"/tmp/m/d", b"/tmp/b", false).unwrap();
    let m = fs.target(b"/tmp/m").unwrap().id;
    // From a private mount.
    assert_eq!(
        fs.set_group(b"/tmp/m", true, b"/tmp/b", true),
        Err(Errno::EINVAL)
    );
    fs.change_type(m, Propagation::Shared, false).unwrap();
    // Not at a mount's root, then the wrong way round (`/` is wider).
    assert_eq!(
        fs.set_group(b"/tmp/m/d", true, b"/tmp/b", true),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        fs.set_group(b"/tmp/b", true, b"/tmp/m", true),
        Err(Errno::EINVAL)
    );
    // Another superblock.
    assert_eq!(
        fs.set_group(b"/tmp/m", true, b"/", true),
        Err(Errno::EINVAL)
    );
    fs.set_group(b"/tmp/m", true, b"/tmp/b", true).unwrap();
    assert_eq!(tags(&fs, b"/tmp/b"), " shared:1");
    // Only onto a private one.
    assert_eq!(
        fs.set_group(b"/tmp/m", true, b"/tmp/b", true),
        Err(Errno::EINVAL)
    );
}

#[test]
fn a_file_open_in_a_detached_tree_outlasts_the_tree() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/in", 0o755).unwrap();
    fs.mount(b"/tmp/m/in", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/in/y", 66, 0o644)
        .unwrap()
        .write(b"y")
        .unwrap();
    let (tree, pin) = fs
        .clone_tree(b"/tmp/m", true, (true, false), || Ok(Arc::new(())))
        .unwrap();
    let y = [&tree[..], b"/in/y"].concat();
    let file = fs.open(&y, 2, 0).unwrap();
    let held = fs.mount_pin(&y);
    // The tree goes with its root's last hold, as Linux's dissolves at the
    // last close of `open_tree`'s descriptor (`umount_tree` with
    // `UMOUNT_COVER`); the file on its mount below still reads and writes.
    drop(pin);
    let _ = fs.mounts();
    assert_eq!(fs.metadata(&tree, true), Err(Errno::ENOENT));
    file.write(b"z").unwrap();
    let mut out = [0; 2];
    file.seek(0, 0).unwrap();
    assert_eq!(file.read(&mut out).unwrap(), 1);
    assert_eq!(&out[..1], b"z");
    drop(held);
}

#[test]
fn a_mount_hook_hears_each_mount_that_comes_goes_or_moves() {
    use MountChange::{Attach, Detach, Move};
    let (_, fs) = machine();
    let heard = Arc::new(Mutex::new(Vec::new()));
    let hearing = Arc::clone(&heard);
    fs.table()
        .set_mount_hook(Some(Arc::new(move |changes: &[(u64, MountChange)], _| {
            lock(&hearing).push(changes.to_vec());
        })));
    let unique = |path: &[u8]| {
        fs.mounts()
            .iter()
            .find(|m| m.path == path)
            .map(|m| m.unique)
            .unwrap()
    };
    let take = || std::mem::take(&mut *lock(&heard));
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    let m = unique(b"/tmp/m");
    fs.mkdir(b"/tmp/m/in", 0o755).unwrap();
    fs.mount(b"/tmp/m/in", tmpfs(0)).unwrap();
    let inner = unique(b"/tmp/m/in");
    assert_eq!(take(), [vec![(m, Attach)], vec![(inner, Attach)]]);
    // A recursive bind takes in each copy, each before those on it.
    fs.mkdir(b"/tmp/b", 0o755).unwrap();
    fs.bind(b"/tmp/m", b"/tmp/b", true).unwrap();
    let (b, b_in) = (unique(b"/tmp/b"), unique(b"/tmp/b/in"));
    assert_eq!(take(), [vec![(b, Attach), (b_in, Attach)]]);
    // A move tells of the tree's root alone.
    fs.mkdir(b"/tmp/n", 0o755).unwrap();
    fs.move_mount(b"/tmp/b", b"/tmp/n", &[]).unwrap();
    assert_eq!(take(), [vec![(b, Move)]]);
    // A detached tree tells nothing until it is attached, and then each of
    // its mounts comes in.
    let (tree, pin) = fs
        .clone_tree(b"/tmp/m", true, (true, false), || Ok(Arc::new(())))
        .unwrap();
    assert!(take().is_empty());
    fs.mkdir(b"/tmp/c", 0o755).unwrap();
    fs.move_mount(&tree, b"/tmp/c", &[]).unwrap();
    drop(pin);
    let (c, c_in) = (unique(b"/tmp/c"), unique(b"/tmp/c/in"));
    assert_eq!(take(), [vec![(c, Attach), (c_in, Attach)]]);
    // One that goes before it is attached tells nothing.
    let (_, pin) = fs
        .clone_tree(b"/tmp/m", true, (false, false), || Ok(Arc::new(())))
        .unwrap();
    drop(pin);
    let _ = fs.mounts();
    fs.umount(fs.target(b"/tmp/m").unwrap().id, true).unwrap();
    assert_eq!(take(), [vec![(m, Detach), (inner, Detach)]]);
}

#[test]
fn a_release_hook_hears_each_mount_freed() {
    let (_, fs) = machine();
    let freed = Arc::new(Mutex::new(Vec::new()));
    let hearing = Arc::clone(&freed);
    fs.table()
        .set_release_hook(Some(Arc::new(move |id| lock(&hearing).push(id))));
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/x", 66, 0o644).unwrap();
    let id = fs.target(b"/tmp/m").unwrap().id;
    // Held by an open file, a detached mount is freed with it.
    let pin = fs.mount_pin(b"/tmp/m/x");
    fs.umount(id, true).unwrap();
    assert_eq!(*lock(&freed), Vec::<u64>::new());
    drop(pin);
    assert_eq!(*lock(&freed), [id]);
    // So is a namespace's copy when the namespace ends.
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    let copy = fs.table().copy(false);
    let copied: Vec<u64> = NamespacedFs::new(Arc::clone(&fs.lower), Arc::clone(&copy))
        .mounts()
        .iter()
        .map(|m| m.id)
        .collect();
    lock(&freed).clear();
    drop(copy);
    let mut heard = lock(&freed).clone();
    heard.sort_unstable();
    assert_eq!(heard, copied);
}

#[test]
fn a_move_beneath_puts_the_mount_under_the_topmost_one() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/a", 66, 0o644).unwrap();
    fs.mkdir(b"/tmp/n", 0o755).unwrap();
    fs.mount(b"/tmp/n", tmpfs(0)).unwrap();
    fs.open(b"/tmp/n/b", 66, 0o644).unwrap();
    let (top, below) = (
        fs.target(b"/tmp/m").unwrap().id,
        fs.target(b"/tmp/n").unwrap().id,
    );
    let parent = fs.mount_id(b"/tmp");
    let paths = [b"/tmp/n".to_vec(), b"/tmp/m".to_vec()];
    let placed = fs
        .move_mount_beneath(b"/tmp/n", true, b"/tmp/m", true, &paths)
        .unwrap();
    assert_eq!(placed, [b"/tmp/m".to_vec(), b"/tmp/m".to_vec()]);
    // The topmost mount still shows; the moved one is on its parent, and
    // the topmost on it.
    assert!(fs.metadata(b"/tmp/m/a", true).is_ok());
    assert_eq!(fs.metadata(b"/tmp/n/b", true), Err(Errno::ENOENT));
    let mounts = fs.mounts();
    let at = |id: u64| mounts.iter().find(|e| e.id == id).unwrap().clone();
    assert_eq!(
        (at(below).path, at(below).parent),
        (b"/tmp/m".to_vec(), parent)
    );
    assert_eq!((at(top).path, at(top).parent), (b"/tmp/m".to_vec(), below));
    // Its unmount uncovers the moved mount.
    fs.umount(top, false).unwrap();
    assert!(fs.metadata(b"/tmp/m/b", true).is_ok());
}

#[test]
fn a_move_beneath_is_checked_in_linux_order() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/in", 0o755).unwrap();
    fs.mkdir(b"/tmp/n", 0o755).unwrap();
    fs.mount(b"/tmp/n", tmpfs(0)).unwrap();
    let beneath = |from: &[u8], to: &[u8]| fs.move_mount_beneath(from, true, to, true, &[]);
    // Not a mount's root; the namespace's root with a source in its tree,
    // as every mount of the namespace is; from elsewhere, where Linux
    // master mounts on the mount below the root, not supported here.
    assert_eq!(beneath(b"/tmp/n", b"/tmp/m/in"), Err(Errno::EINVAL));
    assert_eq!(beneath(b"/tmp/n", b"/"), Err(Errno::EINVAL));
    let (point, _pin, _) = fs.mount_detached(tmpfs(0)).unwrap();
    assert_eq!(
        fs.move_mount_beneath(&point, true, b"/", true, &[]),
        Err(Errno::EOPNOTSUPP)
    );
    // A source in the topmost mount's tree.
    fs.mount(b"/tmp/m/in", tmpfs(0)).unwrap();
    assert_eq!(beneath(b"/tmp/m/in", b"/tmp/m"), Err(Errno::EINVAL));
    // A shared parent that would propagate a copy onto the topmost mount
    // at its root: a bind of the parent's directory onto itself.
    fs.mkdir(b"/tmp/s", 0o755).unwrap();
    fs.mount(b"/tmp/s", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/s/d", 0o755).unwrap();
    let s = fs.target(b"/tmp/s").unwrap().id;
    fs.change_type(s, Propagation::Shared, false).unwrap();
    fs.bind(b"/tmp/s/d", b"/tmp/s/d", false).unwrap();
    assert_eq!(beneath(b"/tmp/n", b"/tmp/s/d"), Err(Errno::EINVAL));
}

#[test]
fn an_empty_table_has_one_nullfs_at_its_root() {
    let (lower, fs) = machine();
    let empty = NamespacedFs::new(lower, fs.table().emptied(false));
    let root = empty.metadata(b"/", true).unwrap();
    assert_eq!(root.mode, S_IFDIR | 0o555);
    // `S_IMMUTABLE | S_NOATIME`.
    assert_eq!(root.attributes & (0x10 | 0x80), 0x10 | 0x80);
    let names: Vec<Vec<u8>> = empty
        .read_dir(b"/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(names.iter().all(|n| n == b"." || n == b".."), "{names:?}");
    assert_eq!(empty.metadata(b"/tmp", true), Err(Errno::ENOENT));
    assert_eq!(empty.statfs(b"/").unwrap().kind, crate::NULL_FS_MAGIC);
    let mounts = empty.mounts();
    assert_eq!(mounts.len(), 1);
    let m = &mounts[0];
    assert_eq!(
        (m.kind, &m.path[..], &m.root[..]),
        ("nullfs", &b"/"[..], &b"/"[..])
    );
    // The root of the namespace, on no other mount.
    assert_eq!(m.parent, m.id);
    assert_eq!(m.source, b"nullfs");
    assert_ne!(m.id, fs.mounts()[0].id);
}

#[test]
fn a_move_beneath_an_empty_namespace_s_root_goes_on_its_nullfs() {
    let (lower, fs) = machine();
    let empty = NamespacedFs::new(lower, fs.table().emptied(false));
    let (point, _pin, moved) = empty.mount_detached(tmpfs(0)).unwrap();
    // Nothing is on the nullfs, which is on no mount.
    assert_eq!(
        empty.move_mount_beneath(&point, true, b"/", true, &[]),
        Err(Errno::EINVAL)
    );
    empty.mount(b"/", tmpfs(0)).unwrap();
    let mounts = empty.mounts();
    let id = |kind: &str| mounts.iter().find(|m| m.kind == kind).unwrap().id;
    let (nullfs, top) = (id("nullfs"), id("tmpfs"));
    // A walk stays on the root, under what is mounted on it.
    assert_eq!(empty.target(b"/").unwrap().id, nullfs);
    empty
        .move_mount_beneath(&point, true, b"/", true, &[])
        .unwrap();
    let mounts = empty.mounts();
    let parent = |id: u64| mounts.iter().find(|m| m.id == id).unwrap().parent;
    assert_eq!((parent(moved), parent(top)), (nullfs, moved));
    // Its unmount leaves the moved mount on the nullfs, which stays.
    empty.umount(top, true).unwrap();
    let left: Vec<(u64, u64)> = empty.mounts().iter().map(|m| (m.id, m.parent)).collect();
    assert_eq!(left, [(nullfs, nullfs), (moved, nullfs)]);
    assert_eq!(empty.umount(nullfs, true), Err(Errno::EINVAL));
}

#[test]
fn a_move_beneath_a_locked_mount_takes_its_lock() {
    let (lower, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    let locked = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    locked.mkdir(b"/tmp/n", 0o755).unwrap();
    locked.mount(b"/tmp/n", tmpfs(0)).unwrap();
    let below = locked.target(b"/tmp/n").unwrap().id;
    let top = locked.target(b"/tmp/m").unwrap();
    assert!(top.locked);
    locked
        .move_mount_beneath(b"/tmp/n", true, b"/tmp/m", true, &[])
        .unwrap();
    // The moved mount hides what is below now, and the topmost one may go.
    let mounts = locked.mounts();
    assert!(mounts.iter().any(|e| e.id == below && e.parent != top.id));
    locked.umount(top.id, false).unwrap();
    let moved = locked.target(b"/tmp/m").unwrap();
    assert_eq!((moved.id, moved.locked), (below, true));
}

#[test]
fn a_bind_without_recursion_shows_the_directory_a_boot_mount_covers() {
    let (fs, _host) = machine_with_data("uncover");
    fs.mkdir(b"/tmp/b", 0o755).unwrap();
    fs.mkdir(b"/tmp/c", 0o755).unwrap();
    // `clone_mnt` copies the root mount alone: `/data` there is the
    // directory under the boot mount, empty, on the root's device.
    fs.bind(b"/", b"/tmp/b", false).unwrap();
    assert!(names(&fs, b"/tmp/b/data").is_empty());
    assert_eq!(fs.metadata(b"/tmp/b/data/x", true), Err(Errno::ENOENT));
    assert_eq!(fs.device(b"/tmp/b/data"), fs.device(b"/"));
    assert_ne!(fs.device(b"/data"), fs.device(b"/"));
    // With `MS_REC` the boot mount comes along, and shows its files.
    fs.bind(b"/", b"/tmp/c", true).unwrap();
    assert_eq!(names(&fs, b"/tmp/c/data"), [b"x".to_vec()]);
    assert_eq!(fs.device(b"/tmp/c/data/x"), fs.device(b"/data"));
    // The source itself is unchanged.
    assert_eq!(names(&fs, b"/data"), [b"x".to_vec()]);
}

/// Whether a file of the content `text` is at `path`.
fn holds(fs: &NamespacedFs, path: &[u8], text: &[u8]) -> bool {
    let Ok(file) = fs.open(path, 0, 0) else {
        return false;
    };
    let mut buf = vec![0; text.len() + 1];
    let n = file.read(&mut buf).unwrap();
    &buf[..n] == text
}

#[test]
fn a_mount_on_a_shared_mount_propagates_to_its_peers_and_slaves() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/d", 0o755).unwrap();
    let m = fs.target(b"/tmp/m").unwrap().id;
    fs.change_type(m, Propagation::Shared, false).unwrap();
    for dir in [&b"/tmp/p"[..], b"/tmp/s"] {
        fs.mkdir(dir, 0o755).unwrap();
        fs.bind(b"/tmp/m", dir, false).unwrap();
    }
    let s = fs.target(b"/tmp/s").unwrap().id;
    fs.change_type(s, Propagation::Slave, false).unwrap();
    // A mount on the master shows on its peer and on its slave.
    fs.mount(b"/tmp/m/d", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/d/x", 66, 0o644)
        .unwrap()
        .write(b"ex")
        .unwrap();
    assert!(holds(&fs, b"/tmp/p/d/x", b"ex"));
    assert!(holds(&fs, b"/tmp/s/d/x", b"ex"));
    let at_m = tags(&fs, b"/tmp/m/d");
    assert_eq!(tags(&fs, b"/tmp/p/d"), at_m);
    assert_eq!(tags(&fs, b"/tmp/s/d"), at_m.replace("shared", "master"));
    // An unmount there takes the copies away.
    let d = fs.target(b"/tmp/m/d").unwrap().id;
    fs.umount(d, false).unwrap();
    assert!(fs.mounts().iter().all(|l| !l.path.ends_with(b"/d")));
    // A slave's own mount does not go back to its master.
    fs.mount(b"/tmp/s/d", tmpfs(0)).unwrap();
    fs.open(b"/tmp/s/d/y", 66, 0o644).unwrap();
    assert!(fs.metadata(b"/tmp/m/d/y", false).is_err());
    assert!(fs.metadata(b"/tmp/p/d/y", false).is_err());
}

#[test]
fn a_mount_propagates_into_a_copy_of_the_namespace() {
    let (lower, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/d", 0o755).unwrap();
    let m = fs.target(b"/tmp/m").unwrap().id;
    fs.change_type(m, Propagation::Shared, false).unwrap();
    let peer = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(false));
    let slave = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    fs.mount(b"/tmp/m/d", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/d/x", 66, 0o644)
        .unwrap()
        .write(b"ex")
        .unwrap();
    assert!(holds(&peer, b"/tmp/m/d/x", b"ex"));
    assert!(holds(&slave, b"/tmp/m/d/x", b"ex"));
    assert_eq!(
        tags(&slave, b"/tmp/m/d"),
        tags(&fs, b"/tmp/m/d").replace("shared", "master")
    );
    // A mount in the peer comes back; the slave's stays its own.
    peer.mkdir(b"/tmp/m/e", 0o755).unwrap();
    peer.mount(b"/tmp/m/e", tmpfs(0)).unwrap();
    assert_eq!(tags(&fs, b"/tmp/m/e"), tags(&peer, b"/tmp/m/e"));
    slave.mkdir(b"/tmp/m/f", 0o755).unwrap();
    slave.mount(b"/tmp/m/f", tmpfs(0)).unwrap();
    assert!(fs.mounts().iter().all(|l| l.path != b"/tmp/m/f"));
    // An unmount goes to each copy.
    let d = fs.target(b"/tmp/m/d").unwrap().id;
    fs.umount(d, true).unwrap();
    for other in [&peer, &slave] {
        assert!(other.mounts().iter().all(|l| l.path != b"/tmp/m/d"));
    }
}

#[test]
fn a_propagated_unmount_leaves_a_busy_or_covered_copy() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/d", 0o755).unwrap();
    let m = fs.target(b"/tmp/m").unwrap().id;
    fs.change_type(m, Propagation::Shared, false).unwrap();
    fs.mkdir(b"/tmp/p", 0o755).unwrap();
    fs.bind(b"/tmp/m", b"/tmp/p", false).unwrap();
    let p = fs.target(b"/tmp/p").unwrap().id;
    fs.change_type(p, Propagation::Slave, false).unwrap();
    fs.mount(b"/tmp/m/d", tmpfs(0)).unwrap();
    // A file open on the copy keeps the unmount from happening.
    fs.open(b"/tmp/p/d/f", 66, 0o644).unwrap();
    let held = fs.mount_writer(b"/tmp/p/d/f", true).unwrap();
    let d = fs.target(b"/tmp/m/d").unwrap().id;
    assert!(held.is_some());
    assert_eq!(fs.umount(d, false), Err(EBUSY));
    drop(held);
    // A mount on the copy keeps the copy there.
    fs.mkdir(b"/tmp/p/d/e", 0o755).unwrap();
    fs.mount(b"/tmp/p/d/e", tmpfs(0)).unwrap();
    fs.umount(d, false).unwrap();
    assert!(fs.mounts().iter().any(|l| l.path == b"/tmp/p/d"));
    assert!(fs.mounts().iter().all(|l| l.path != b"/tmp/m/d"));
}

#[test]
fn a_propagated_unmount_takes_a_locked_copy_only_with_its_parent() {
    let (lower, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/d", 0o755).unwrap();
    let m = fs.target(b"/tmp/m").unwrap().id;
    fs.change_type(m, Propagation::Shared, false).unwrap();
    let slave = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    // Of another user namespace.
    slave.table().set_owner(Arc::new(()));
    fs.mount(b"/tmp/m/d", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/d/x", 0o755).unwrap();
    fs.mkdir(b"/tmp/m/d/y", 0o755).unwrap();
    fs.mount(b"/tmp/m/d/x", tmpfs(0)).unwrap();
    // The slave's copies are locked; one of its own keeps its copy of
    // /tmp/m/d there.
    slave.mount(b"/tmp/m/d/y", tmpfs(0)).unwrap();
    let d = fs.target(b"/tmp/m/d").unwrap().id;
    fs.umount(d, true).unwrap();
    // The copy at the unmounted place is unlocked but stays for the
    // slave's own mount on it, so the locked copy on it stays too.
    let kept: Vec<Vec<u8>> = slave.mounts().into_iter().map(|l| l.path).collect();
    assert!(kept.iter().any(|p| p == b"/tmp/m/d"));
    assert!(kept.iter().any(|p| p == b"/tmp/m/d/x"));
    // Without the slave's own mount, both go.
    let y = slave.target(b"/tmp/m/d/y").unwrap().id;
    slave.umount(y, false).unwrap();
    fs.mount(b"/tmp/m/d", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/d/x", 0o755).unwrap();
    fs.mount(b"/tmp/m/d/x", tmpfs(0)).unwrap();
    let d = fs.target(b"/tmp/m/d").unwrap().id;
    let before = slave.mounts().len();
    fs.umount(d, true).unwrap();
    assert_eq!(slave.mounts().len(), before - 2);
}

/// A table whose hook keeps what it hears, and the unique ID of the
/// topmost mount at a path.
type Heard = Arc<Mutex<Vec<(Vec<(u64, MountChange)>, bool)>>>;
fn hearing(fs: &NamespacedFs) -> Heard {
    let heard = Arc::new(Mutex::new(Vec::new()));
    let hearing = Arc::clone(&heard);
    fs.table().set_mount_hook(Some(Arc::new(
        move |changes: &[(u64, MountChange)], ended| {
            lock(&hearing).push((changes.to_vec(), ended));
        },
    )));
    heard
}
fn unique_at(fs: &NamespacedFs, path: &[u8]) -> u64 {
    fs.mounts()
        .iter()
        .rfind(|m| m.path == path)
        .map(|m| m.unique)
        .unwrap()
}

#[test]
fn pivot_root_moves_the_old_root_then_the_new_one() {
    let (_, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    fs.mkdir(b"/tmp/m/old", 0o755).unwrap();
    let (root, new) = (unique_at(&fs, b"/"), unique_at(&fs, b"/tmp/m"));
    let heard = hearing(&fs);
    fs.pivot_root(b"/tmp/m", Some(b"/tmp/m/old"), b"/", &[])
        .unwrap();
    assert_eq!(
        *lock(&heard),
        [(
            vec![(root, MountChange::Move), (new, MountChange::Move)],
            false
        )]
    );
}

#[test]
fn a_propagated_unmount_moves_what_it_slides_down_first() {
    use MountChange::{Detach, Move};
    let (_, fs) = machine();
    fs.mkdir(b"/tmp/a", 0o755).unwrap();
    fs.mkdir(b"/tmp/e", 0o755).unwrap();
    fs.mount(b"/tmp/a", tmpfs(0)).unwrap();
    let a = fs.target(b"/tmp/a").unwrap().id;
    fs.change_type(a, Propagation::Shared, false).unwrap();
    fs.bind(b"/tmp/a", b"/tmp/e", false).unwrap();
    fs.mkdir(b"/tmp/a/x", 0o755).unwrap();
    // A mount at a/x and its copy at e/x, which a private mount covers.
    fs.mount(b"/tmp/a/x", tmpfs(0)).unwrap();
    let (p, q) = (unique_at(&fs, b"/tmp/a/x"), unique_at(&fs, b"/tmp/e/x"));
    let copy = fs.target(b"/tmp/e/x").unwrap().id;
    fs.change_type(copy, Propagation::Private, false).unwrap();
    fs.mount(b"/tmp/e/x", tmpfs(0)).unwrap();
    let top = unique_at(&fs, b"/tmp/e/x");
    assert!(top != q);
    let heard = hearing(&fs);
    fs.umount(fs.target(b"/tmp/a/x").unwrap().id, true).unwrap();
    // The cover slides down onto e, then both go.
    assert_eq!(
        *lock(&heard),
        [(vec![(top, Move), (p, Detach), (q, Detach)], false)]
    );
    assert_eq!(unique_at(&fs, b"/tmp/e/x"), top);
}

#[test]
fn a_table_that_goes_takes_out_every_mount() {
    use MountChange::Detach;
    let (lower, fs) = machine();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    let copy = fs.table().copy(false);
    let other = NamespacedFs::new(lower, Arc::clone(&copy));
    let heard = hearing(&other);
    let listed = other.mounts();
    let below = listed[0].parent_unique;
    drop(listed);
    drop(other);
    drop(copy);
    let heard = lock(&heard).clone();
    assert_eq!(heard.len(), 1);
    let (changes, ended) = &heard[0];
    assert!(ended);
    assert_eq!(changes[0], (below, Detach));
    assert!(changes.iter().all(|(_, change)| *change == Detach));
    assert_eq!(changes.len(), 1 + fs.mounts().len());
}

/// A rename in one mount namespace moves the mounts below the renamed
/// directory in another namespace's table too, each at its path there, as
/// Linux's mounts are on the renamed dentry: in a copy, and with the
/// directory exchanged.
#[test]
fn a_rename_moves_the_mounts_below_it_in_every_table() {
    let (lower, fs) = machine();
    fs.mount(b"/tmp/m/under", tmpfs(0)).unwrap();
    fs.open(b"/tmp/m/under/x", 66, 0o600).unwrap();
    let copy = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(false));
    copy.rename(b"/tmp/m", b"/tmp/p").unwrap();
    for each in [&fs, &copy] {
        assert!(each.metadata(b"/tmp/p/under/x", true).is_ok());
        assert!(each.mounts().iter().any(|m| m.path == b"/tmp/p/under"));
        assert!(!each.mounts().iter().any(|m| m.path == b"/tmp/m/under"));
    }
    fs.mkdir(b"/tmp/q", 0o755).unwrap();
    fs.rename_with(b"/tmp/p", b"/tmp/q", 2).unwrap();
    for each in [&fs, &copy] {
        assert!(each.metadata(b"/tmp/q/under/x", true).is_ok());
        assert!(each.mounts().iter().any(|m| m.path == b"/tmp/q/under"));
    }
}

/// A rename in one mount namespace of a bind mount's source, or of a
/// directory above it, keeps the bind mount in another namespace on the
/// same directory, as Linux's mount holds its root dentry.
#[test]
fn a_rename_keeps_a_bind_mount_of_another_table_on_its_source() {
    let (lower, fs) = machine();
    fs.mkdir(b"/tmp/m/s", 0o755).unwrap();
    fs.mkdir(b"/tmp/b", 0o755).unwrap();
    let copy = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(false));
    copy.bind(b"/tmp/m/s", b"/tmp/b", false).unwrap();
    fs.rename(b"/tmp/m/s", b"/tmp/m/t").unwrap();
    fs.open(b"/tmp/m/t/x", 66, 0o600).unwrap();
    assert!(copy.metadata(b"/tmp/b/x", true).is_ok());
    let line = copy.mounts().pop().unwrap();
    assert_eq!(
        (&line.path[..], &line.root[..]),
        (&b"/tmp/b"[..], &b"/tmp/m/t"[..])
    );
    fs.rename(b"/tmp/m", b"/tmp/n").unwrap();
    assert!(copy.metadata(b"/tmp/b/x", true).is_ok());
    assert_eq!(copy.mounts().pop().unwrap().root, b"/tmp/n/t");
}

#[test]
fn an_ended_namespace_names_files_from_the_mount_each_is_in() {
    let (lower, fs) = machine();
    fs.mkdir(b"/tmp/dir", 0o755).unwrap();
    fs.mkdir(b"/tmp/alias", 0o755).unwrap();
    fs.bind(b"/tmp/dir", b"/tmp/alias", false).unwrap();
    fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
    // A copy into the same user namespace: each mount is detached on its
    // own, and a file on the root mount keeps its name.
    let copy = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(false));
    let table = copy.table();
    assert!(!table.ended());
    table.end();
    assert!(table.ended());
    assert_eq!(
        table.detached_point(b"/tmp/alias/f"),
        Some(b"/tmp/alias".to_vec())
    );
    assert_eq!(table.detached_point(b"/tmp/m/f"), Some(b"/tmp/m".to_vec()));
    assert_eq!(table.detached_point(b"/tmp/other"), None);
    // A locked copy (another user namespace's): each locked mount is
    // detached too.
    let locked = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    locked.table().end();
    assert_eq!(
        locked.table().detached_point(b"/tmp/alias/f"),
        Some(b"/tmp/alias".to_vec())
    );
    assert_eq!(locked.table().detached_point(b"/tmp/other"), None);
    // A mount made in the locked copy is not locked itself.
    let made = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    made.mkdir(b"/tmp/made", 0o755).unwrap();
    made.mount(b"/tmp/made", tmpfs(0)).unwrap();
    made.table().end();
    assert_eq!(
        made.table().detached_point(b"/tmp/made/f"),
        Some(b"/tmp/made".to_vec())
    );
}

fn generated_source(kind: &'static str, base: &[u8], shallow: bool) -> GeneratedSource {
    GeneratedSource {
        kind,
        options: "",
        device: 0,
        base: base.to_vec(),
        path: b"/".to_vec(),
        stat: FileStat {
            inode: 1,
            mode: 0o040_555,
            links: 2,
            ..FileStat::default()
        },
        flags: 0,
        shallow,
        mount_namespace: None,
        instance: 0,
        kept: None,
        backing: None,
    }
}
/// Of threads that mount one superblock on the same place at once, one
/// does, whichever looked the place up first.
#[test]
fn threads_do_not_mount_a_superblock_on_itself() {
    let (_, fs) = machine();
    for _ in 0..200 {
        let superblock = fs.generated_super(false, CommonFlags::default());
        let start = std::sync::Barrier::new(4);
        let mount = || {
            let source = generated_source("sysfs", b"/sys", false);
            start.wait();
            fs.mount_generated_super(b"/tmp/m", source, &superblock, b"s".to_vec(), 0)
        };
        let results: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..4).map(|_| scope.spawn(mount)).collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let busy = results.iter().filter(|r| **r == Err(EBUSY)).count();
        assert_eq!(busy, 3, "{results:?}");
        let mounted = fs.umount_target(b"/tmp/m").unwrap();
        fs.umount(mounted.id, false).unwrap();
    }
}

/// The mounts from start-up are the kernel's own, on `/proc`, `/dev` and
/// `/sys`: a call on a path that names none of them goes straight through
/// to the lower filesystem. With `/sys` (#1860) every call walked name by
/// name, which made aube's install twice as slow and its frozen install five
/// times as slow.
#[test]
fn a_path_outside_the_start_up_mounts_goes_straight_through() {
    let fs = started_machine();
    assert!(fs.fast_for(b"/tmp/f"));
    assert!(fs.fast_for(b"/tmp/m/under"));
    for path in [
        &b"/sys/kernel"[..],
        b"/tmp/sys",
        b"/proc/1",
        b"/dev/null",
        b"/tmp/../f",
    ] {
        assert!(!fs.fast_for(path), "{}", String::from_utf8_lossy(path));
    }
    assert_eq!(fs.metadata(b"/tmp/f", false).unwrap().size, 3);
    assert!(fs.metadata(b"/sys", false).is_ok());
}

/// Two reconfigurations of a superblock from two namespaces at once: the
/// later one starts from what the earlier one left, so neither's flag is
/// lost, nor is a read-only one by a call that does not name it.
#[test]
fn reconfigurations_from_two_namespaces_keep_each_others_flags() {
    use std::sync::mpsc;
    use std::time::Duration;
    let lower: Arc<dyn FileSystem> = Arc::new(MemFs::new());
    let fs = NamespacedFs::new(Arc::clone(&lower), MountTable::new(&*lower));
    fs.mkdir(b"/m", 0o755).unwrap();
    fs.mount(b"/m", tmpfs(0)).unwrap();
    let copy = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(true));
    let id = fs.target(b"/m").unwrap().id;
    let other = copy.target(b"/m").unwrap().id;
    let with = |bit: u64| {
        move |old: u64| CommonFlags {
            flags: old | bit,
            shown: format!(",{:x}", old | bit),
        }
    };
    let (inside, entered) = mpsc::channel();
    let (done, second_done) = mpsc::channel();
    let first = &fs;
    std::thread::scope(|s| {
        s.spawn(move || {
            let common = |old: u64| {
                inside.send(()).unwrap();
                // With nothing to hold it back, the second one ends here.
                let _ = second_done.recv_timeout(Duration::from_millis(300));
                with(0x10)(old)
            };
            first
                .reconfigure(id, None, None, Some(&common), &mut |_| Ok(None))
                .unwrap();
        });
        entered.recv().unwrap();
        let common = with(0x40);
        copy.reconfigure(other, true, None, Some(&common), &mut |_| Ok(None))
            .unwrap();
        let _ = done.send(());
    });
    assert_eq!(fs.statfs_flags(b"/m") & 0x51, 0x51);
    let info = fs.mounts();
    let line = info.iter().find(|m| m.path == b"/m").unwrap();
    assert_eq!(line.common_options, ",50");
}

/// The device number of a proc file system `mount` made is the next one's
/// again once its last mount is gone: a bind mount of a file in it, a copy
/// in another namespace and a file open on it keep it, and a mount that
/// fails takes none.
#[test]
fn a_generated_file_system_s_device_is_free_once_its_last_mount_goes() {
    let (lower, fs) = machine();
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
    let mount = |path: &[u8]| {
        fs.mount_generated(
            path,
            proc(),
            b"proc".to_vec(),
            0,
            false,
            CommonFlags::default(),
        )
    };
    let umount = |path: &[u8], detach| {
        let id = fs.umount_target(path).unwrap().id;
        fs.umount(id, detach).unwrap();
    };
    let device = mount(b"/tmp/m").unwrap();
    assert_eq!(mount(b"/tmp/f"), Err(Errno::ENOTDIR));
    umount(b"/tmp/m", false);
    assert_eq!(mount(b"/tmp/m"), Ok(device));
    // A bind of a file in it, which the kernel makes from what it shows.
    let mut file = null();
    (file.device, file.instance) = (device, device);
    fs.bind_generated(file, b"/tmp/f", false).unwrap();
    umount(b"/tmp/m", false);
    let second = mount(b"/tmp/m").unwrap();
    assert_ne!(second, device);
    umount(b"/tmp/f", false);
    // A copy of the table, as another mount namespace's.
    let other = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(false));
    umount(b"/tmp/m", false);
    assert_eq!(mount(b"/tmp/m"), Ok(device));
    drop(other);
    // An open file, once its mount is gone by `MNT_DETACH`.
    let pin = fs.mount_pin(b"/tmp/m").unwrap();
    umount(b"/tmp/m", true);
    assert_eq!(mount(b"/tmp/m"), Ok(second));
    drop(pin);
    let (point, pin, _, third) = fs
        .mount_detached_generated(proc(), b"proc".to_vec(), 0, false, CommonFlags::default())
        .unwrap();
    assert_eq!(third, device);
    drop((point, pin));
    umount(b"/tmp/m", false);
    assert_eq!(mount(b"/tmp/m"), Ok(device));
}

/// A bind mount of a file of a read-only proc file system shares its
/// superblock.
#[test]
fn a_bind_of_a_generated_file_shares_its_read_only_superblock() {
    let (_, fs) = machine();
    let source = GeneratedSource {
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
    let common = CommonFlags::default();
    let device = fs
        .mount_generated(b"/tmp/m", source, b"proc".to_vec(), 0, true, common)
        .unwrap();
    let mut file = null();
    (file.device, file.instance) = (device, device);
    fs.bind_generated(file, b"/tmp/f", false).unwrap();
    assert!(fs.read_only(b"/tmp/f", true).superblock);
}

/// A detached mount that nothing holds any more gives its device number to
/// a mount in another namespace too.
#[test]
fn a_detached_mount_s_device_is_free_in_every_namespace() {
    let (lower, fs) = machine();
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
    let other = NamespacedFs::new(Arc::clone(&lower), fs.table().copy(false));
    let common = CommonFlags::default;
    let (_, pin, _, device) = fs
        .mount_detached_generated(proc(), b"proc".to_vec(), 0, false, common())
        .unwrap();
    let mount =
        |path: &[u8]| other.mount_generated(path, proc(), b"proc".to_vec(), 0, false, common());
    assert_ne!(mount(b"/tmp/m"), Ok(device));
    drop(pin);
    assert_eq!(mount(b"/tmp/m"), Ok(device));
}
/// A file of a file system with no mount here is not bound (`EINVAL`), as
/// its superblock, which may be read-only, is not known.
#[test]
fn a_file_of_a_file_system_without_a_mount_is_not_bound() {
    let (_, fs) = machine();
    let file = |instance| GeneratedSource { instance, ..null() };
    assert_eq!(
        fs.bind_generated(file(9), b"/tmp/f", false).err(),
        Some(Errno::EINVAL)
    );
    assert!(fs.bind_generated(file(0), b"/tmp/f", false).is_ok());
}
#[test]
fn a_walks_end_is_its_path_without_links_there_or_not() {
    let (_, fs) = machine();
    fs.symlink(b"m", b"/tmp/dir").unwrap();
    fs.symlink(b"/tmp/dir/new", b"/tmp/last").unwrap();
    fs.symlink(b"/gone/f", b"/tmp/lost").unwrap();
    // The same with the boot mounts alone and once there is another.
    for mounted in [false, true] {
        if mounted {
            fs.mount(b"/tmp/m", tmpfs(0)).unwrap();
        }
        let end = |path: &[u8], follow| fs.walk_end(path, follow);
        let at = |path: &[u8], there| Some((path.to_vec(), there));
        assert_eq!(end(b"/tmp/dir/../f", true), at(b"/tmp/f", true));
        assert_eq!(end(b"/tmp/dir", true), at(b"/tmp/m", true));
        assert_eq!(end(b"/tmp/dir", false), at(b"/tmp/dir", true));
        assert_eq!(end(b"/tmp/dir/n", true), at(b"/tmp/m/n", false));
        assert_eq!(end(b"/tmp/last", true), at(b"/tmp/m/new", false));
        assert_eq!(end(b"/tmp/last", false), at(b"/tmp/last", true));
        assert_eq!(end(b"/tmp/lost", true), None);
        assert_eq!(end(b"/tmp/f/n", true), None);
    }
}

/// The calls that change a file or a name below `/tmp/w` by its path alone and
/// hold its mount meanwhile, with whether what each names is new. A mode, an
/// owner and an unnamed file are not among them.
type Change = fn(&NamespacedFs) -> Result<(), Errno>;
fn changes() -> Vec<(&'static str, bool, Change)> {
    const WRITE: u32 = 1;
    const CREATE: u32 = 0o100;
    const TRUNCATE: u32 = 0o1000;
    let new = |name, call: Change| (name, true, call);
    let old = |name, call: Change| (name, false, call);
    vec![
        new("mkdir", |fs| fs.mkdir(b"/tmp/w/n", 0o755)),
        new("socket", |fs| {
            fs.make_socket(b"/tmp/w/n", 0o755.into()).map(drop)
        }),
        new("fifo", |fs| {
            fs.make_fifo(b"/tmp/w/n", 0o755.into()).map(drop)
        }),
        new("symlink", |fs| fs.symlink(b"to", b"/tmp/w/n")),
        new("link", |fs| fs.link(b"/tmp/w/f", b"/tmp/w/n")),
        new("create", |fs| {
            fs.open_held(b"/tmp/w/n", WRITE | CREATE, 0o600.into())
                .map(drop)
        }),
        new("rename", |fs| fs.rename(b"/tmp/w/f", b"/tmp/w/n")),
        old("truncate", |fs| {
            fs.open_held(b"/tmp/w/f", WRITE | TRUNCATE, 0.into())
                .map(drop)
        }),
        old("truncate for reading", |fs| {
            fs.open_held(b"/tmp/w/f", TRUNCATE, 0.into()).map(drop)
        }),
        old("truncate or create", |fs| {
            fs.open_held(b"/tmp/w/f", WRITE | CREATE | TRUNCATE, 0o600.into())
                .map(drop)
        }),
        old("unlink", |fs| fs.unlink(b"/tmp/w/f", false)),
        old("rmdir", |fs| fs.unlink(b"/tmp/w/d", true)),
        old("times", |fs| fs.set_times(b"/tmp/w/f", true, None, Some(5))),
        old("a link's times", |fs| {
            fs.set_times(b"/tmp/w/l", false, None, Some(5))
        }),
        old("xattrs", |fs| {
            fs.change_xattrs(b"/tmp/w/f", true, &mut |map| {
                map.insert(b"user.a".to_vec(), Vec::new());
            })
        }),
        old("attributes", |fs| {
            fs.change_attributes(b"/tmp/w/f", true, &mut |flags| *flags |= 0x40)
        }),
    ]
}
/// A machine with `/tmp/w`, which holds a file, a directory and a link, on a
/// mount from start-up, with those of the kernel or not, or on one made later;
/// and the point of that mount.
fn writable(kind: &str) -> (NamespacedFs, &'static [u8]) {
    let fs = match kind {
        "start-up" | "later" => machine().1,
        _ => started_machine(),
    };
    fs.mkdir(b"/tmp/w", 0o755).unwrap();
    let later = kind == "later";
    if later {
        fs.mount(b"/tmp/w", tmpfs(0)).unwrap();
    }
    fs.open(b"/tmp/w/f", 0o102, 0o644)
        .unwrap()
        .write(b"in")
        .unwrap();
    fs.mkdir(b"/tmp/w/d", 0o755).unwrap();
    fs.symlink(b"f", b"/tmp/w/l").unwrap();
    (fs, if later { b"/tmp/w" } else { b"/" })
}

/// Each of those changes ([`changes`]) is refused by the mount that its own
/// walk finds, whatever the caller asked before.
#[test]
fn no_change_is_made_on_a_read_only_mount() {
    let shown = |fs: &NamespacedFs| {
        let mut names = fs.read_dir(b"/tmp/w").unwrap();
        names.sort_by(|a, b| a.name.cmp(&b.name));
        let names = names.into_iter().map(|e| e.name);
        let stats = [&b"/tmp/w/f"[..], b"/tmp/w/l"].map(|path| {
            let s = fs.metadata(path, false).unwrap();
            (s.mode, s.uid, s.size, s.mtime_ns, s.links)
        });
        let mut kept = (Vec::new(), 0);
        fs.with_xattrs(b"/tmp/w/f", true, &mut |map| {
            kept.0 = map.keys().cloned().collect();
        })
        .unwrap();
        fs.with_attributes(b"/tmp/w/f", true, &mut |flags| kept.1 = *flags)
            .unwrap();
        (names.collect::<Vec<_>>(), stats, kept)
    };
    let mut wrong = Vec::new();
    for kind in ["start-up", "beside the kernel's", "later"] {
        for (name, new, change) in changes() {
            let (fs, _) = writable(kind);
            assert_eq!(change(&fs), Ok(()), "{name}, {kind}");
            let (fs, point) = writable(kind);
            let id = fs.target(point).unwrap().id;
            fs.reconfigure_mount(id, mount_flags::READONLY).unwrap();
            let before = shown(&fs);
            let refused = change(&fs);
            if refused != Err(Errno(30)) || shown(&fs) != before {
                wrong.push((name, kind, refused));
            }
            // What is wrong with the name is told first.
            let (fs, point) = writable(kind);
            if new {
                fs.mkdir(b"/tmp/w/n", 0o755).unwrap();
            } else {
                fs.unlink(b"/tmp/w/f", false).unwrap();
                fs.unlink(b"/tmp/w/d", true).unwrap();
                fs.unlink(b"/tmp/w/l", false).unwrap();
            }
            let id = fs.target(point).unwrap().id;
            fs.reconfigure_mount(id, mount_flags::READONLY).unwrap();
            let wanted = match name {
                "rename" | "truncate or create" => Errno(30),
                "create" => Errno::EISDIR,
                _ if new => Errno::EEXIST,
                _ => Errno::ENOENT,
            };
            let told = change(&fs);
            if told != Err(wanted) {
                wrong.push((name, kind, told));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The mount stays writable from the look at it until the change is made.
#[test]
fn a_change_keeps_its_mount_writable() {
    for kind in ["start-up", "beside the kernel's", "later"] {
        let (fs, point) = writable(kind);
        let id = fs.target(point).unwrap().id;
        let mut during = Vec::new();
        let mut remount = || during.push(fs.reconfigure_mount(id, mount_flags::READONLY));
        fs.change_xattrs(b"/tmp/w/f", true, &mut |_| remount())
            .unwrap();
        fs.change_attributes(b"/tmp/w/f", true, &mut |_| remount())
            .unwrap();
        assert_eq!(during, [Err(EBUSY); 2], "{kind}");
        assert_eq!(fs.reconfigure_mount(id, mount_flags::READONLY), Ok(()));
    }
}

thread_local! {
    /// Run once after this thread's next walk for a change, before the change.
    static AFTER_WALK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}
pub(super) fn after_a_walk() {
    if let Some(run) = AFTER_WALK.with(|after| after.borrow_mut().take()) {
        run();
    }
}

/// A new name in a directory that is gone, or that a file has replaced, is told
/// of that before the mount, which became read-only too, by every call.
#[test]
fn a_new_name_is_looked_up_before_the_mount_is_asked() {
    type Make = fn(&NamespacedFs, &[u8]) -> Result<(), Errno>;
    let calls: [(&str, Make); 6] = [
        ("mkdir", |fs, at| fs.mkdir(at, 0o755)),
        ("mkfifo", |fs, at| fs.make_fifo(at, 0o644.into()).map(drop)),
        ("socket", |fs, at| {
            fs.make_socket(at, 0o644.into()).map(drop)
        }),
        ("symlink", |fs, at| fs.symlink(b"x", at)),
        ("link", |fs, at| fs.link(b"/tmp/w/f", at)),
        ("link a file", |fs, at| {
            let file = fs.open(b"/tmp/w/f", 0, 0).unwrap();
            fs.link_file(&*file, at)
        }),
    ];
    for (name, call) in &calls {
        for (dir, wanted) in [
            ("there", Errno(30)),
            ("taken", Errno::EEXIST),
            ("removed", Errno::ENOENT),
            ("a file", Errno::ENOTDIR),
        ] {
            let (fs, point) = writable("later");
            let fs = Arc::new(fs);
            let late = Arc::clone(&fs);
            let id = fs.target(point).unwrap().id;
            AFTER_WALK.with(|after| {
                *after.borrow_mut() = Some(Box::new(move || {
                    match dir {
                        "there" => {}
                        "taken" => drop(late.open(b"/tmp/w/d/n", 0o101, 0o644).unwrap()),
                        _ => late.unlink(b"/tmp/w/d", true).unwrap(),
                    }
                    if dir == "a file" {
                        late.open(b"/tmp/w/d", 0o101, 0o644).unwrap();
                    }
                    late.reconfigure_mount(id, mount_flags::READONLY).unwrap();
                }));
            });
            let out = call(&fs, b"/tmp/w/d/n");
            assert!(AFTER_WALK.with(|after| after.borrow().is_none()));
            assert_eq!(out, Err(wanted), "{name}, {dir}");
        }
    }
}

/// What is not there is told so, by a change that makes no name.
#[test]
fn a_change_of_a_missing_name_tells_that_it_is_missing() {
    let (fs, _host) = machine_with_data("missing-name");
    let none = b"/data/none";
    let missing = Err(Errno::ENOENT);
    assert_eq!(fs.change_xattrs(none, false, &mut |_| {}), missing);
    assert_eq!(fs.change_attributes(none, false, &mut |_| {}), missing);
    assert_eq!(fs.set_owner(none, false, Some(7), None), missing);
    assert_eq!(fs.set_times(none, false, None, Some(-1)), missing);
    assert_eq!(fs.unlink(none, false), missing);
    assert_eq!(fs.rename_with(b"/tmp", none, 2), missing);
}

/// A mount below a directory that a bind mount in `/dev` shows again goes with a
/// rename of that directory, where the mounts made since start-up are all in
/// `/dev`: it is found by the new name, and marked once it left what shows it.
#[test]
fn a_mount_below_a_bind_mount_in_dev_goes_with_a_rename() {
    for (to, by) in [("/tmp/a/e", Some("/dev/shm/m/e/s/f")), ("/tmp/b", None)] {
        let fs = started_machine();
        for dir in ["/tmp/a", "/tmp/a/d", "/tmp/a/d/s", "/dev/shm/m"] {
            fs.mkdir(dir.as_bytes(), 0o755).unwrap();
        }
        fs.bind(b"/tmp/a", b"/dev/shm/m", false).unwrap();
        fs.mount(b"/dev/shm/m/d/s", tmpfs(0)).unwrap();
        fs.open(b"/dev/shm/m/d/s/f", 66, 0o600).unwrap();
        fs.rename(b"/tmp/a/d", to.as_bytes()).unwrap();
        fs.mkdir(b"/tmp/a/d", 0o755).unwrap();
        fs.mkdir(b"/tmp/a/d/s", 0o755).unwrap();
        match by {
            Some(by) => {
                assert!(fs.metadata(b"/dev/shm/m/d/s/f", true).is_err(), "{to}");
                assert!(fs.metadata(by.as_bytes(), true).is_ok(), "{to}");
            }
            None => assert!(fs.table().strayed.load(Ordering::Acquire), "{to}"),
        }
    }
}
