use super::*;
use crate::{
    CommonFlags, HostFs, MemFs, MountTable, MountedFs, NamespacedFs, NewTmpfs, Settings,
    mount_flags,
};
use paludarium_types::Errno;

fn tmpfs() -> NewTmpfs {
    NewTmpfs {
        fs: MemFs::new(),
        settings: Settings {
            blocks: 0,
            inodes: 0,
            super_options: String::new(),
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

fn put(fs: &dyn FileSystem, path: &str, text: &str) {
    let file = fs.open(path.as_bytes(), 66, 0o644).unwrap();
    file.write(text.as_bytes()).unwrap();
}
/// `/a/dir` with files and directories, and its mount before `cover` covers
/// it: a bind mount of `/other`, or a mount in memory.
fn covered(bind: bool) -> (Arc<NamespacedFs>, Route) {
    let base = MemFs::new();
    let dirs = [
        "/a",
        "/a/dir",
        "/a/dir/sub",
        "/a/dir/sub/more",
        "/other",
        "/other/sub",
    ];
    for dir in dirs {
        base.mkdir(dir.as_bytes(), 0o755).unwrap();
    }
    for (path, text) in [
        ("/a/beside", "beside"),
        ("/a/dir/both", "below"),
        ("/a/dir/own", "own"),
        ("/a/dir/sub/deep", "deep below"),
        ("/a/dir/sub/more/far", "far below"),
        ("/other/both", "on top"),
        ("/other/cover", "cover"),
        ("/other/sub/deep", "deep on top"),
    ] {
        put(&base, path, text);
    }
    base.symlink(b"/a/dir/both", b"/a/dir/absolute").unwrap();
    base.symlink(b"own", b"/a/dir/relative").unwrap();
    base.symlink(b"/both", b"/a/dir/of_root").unwrap();
    base.symlink(b"/../both", b"/a/dir/up_of_root").unwrap();
    let lower: Arc<dyn FileSystem> = Arc::new(MountedFs::new(base));
    let table = MountTable::new(&*lower);
    let fs = Arc::new(NamespacedFs::new(lower, table));
    let on = fs.held_there(b"/a/dir").unwrap();
    if bind {
        fs.bind(b"/other", b"/a/dir", false).unwrap();
    } else {
        fs.mount(b"/a/dir", tmpfs()).unwrap();
        fs.mkdir(b"/a/dir/sub", 0o755).unwrap();
        for (path, text) in [
            ("/a/dir/both", "on top"),
            ("/a/dir/cover", "cover"),
            ("/a/dir/sub/deep", "deep on top"),
        ] {
            put(&*fs, path, text);
        }
    }
    (fs, Route::on(on, b"/a/dir".to_vec()))
}
fn text(walks: &Walks, place: &Route) -> Option<String> {
    let found = walks.at(place).read_file(place.shown()).ok()?;
    Some(String::from_utf8(found.to_vec()).unwrap())
}

#[test]
fn a_place_below_a_cover_is_walked_from_there_and_another_from_the_root() {
    for bind in [true, false] {
        let (fs, dir) = covered(bind);
        let walks = Walks::new(fs);
        for (name, below, top) in [
            ("both", Some("below"), Some("on top")),
            ("own", Some("own"), None),
            ("cover", None, Some("cover")),
            ("sub/deep", Some("deep below"), Some("deep on top")),
            ("./both", Some("below"), Some("on top")),
            ("relative", Some("own"), None),
            // A step back is on the cover, as an absolute link leads.
            ("sub/../both", Some("on top"), Some("on top")),
            ("../dir/both", Some("on top"), Some("on top")),
            ("../beside", Some("beside"), Some("beside")),
            ("absolute", Some("on top"), None),
        ] {
            let name = name.as_bytes();
            assert_eq!(text(&walks, &dir.join(name)).as_deref(), below, "{dir:?}");
            let root = Route::from_root(b"/a/dir".to_vec()).join(name);
            assert_eq!(text(&walks, &root).as_deref(), top, "{root:?}");
        }
    }
}

/// Whether a file may be written and which mount counts it is asked of the one
/// it is opened on.
#[test]
fn every_call_below_a_cover_is_of_the_covered_mount() {
    const FILE: &[u8] = b"/a/dir/both";
    for bind in [true, false] {
        let (fs, dir) = covered(bind);
        let under = fs.held_mount(b"/a", true).unwrap().unique();
        let below = Walks::new(Arc::clone(&fs) as _).at(&dir);
        let of = |fs: &dyn FileSystem| {
            let (file, on) = fs.open_held(FILE, 0, 0.into()).unwrap();
            let at = |held: Option<HeldMount>| held.unwrap().unique();
            (
                [
                    on.map_or_else(|| fs.mount_unique(FILE).unwrap(), |on| on.mount.unique()),
                    at(fs.held_mount(FILE, true)),
                    at(fs.held_mount(FILE, false)),
                    at(fs.held_there(FILE)),
                    fs.mount_unique(FILE).unwrap(),
                    fs.mount_writer(FILE, true).unwrap().unwrap().unique(),
                ],
                file.stat().unwrap().inode,
                fs.metadata(FILE, true).unwrap().inode,
                fs.mount_pin(FILE).map(|pin| pin.unique()),
                fs.kept_file(FILE, true).is_some(),
                fs.read_only(FILE, true).mount,
                fs.walk_end(FILE, true),
            )
        };
        let told = Some((FILE.to_vec(), true));
        let (mounts, opened, found, pin, kept, read_only, end) = of(&*below);
        assert_eq!(mounts, [under; 6]);
        assert_eq!((opened, pin, kept, read_only), (found, None, false, false));
        assert_eq!(end, told);
        let (mounts, opened, found, pin, kept, read_only, end) = of(&*fs);
        assert_eq!(mounts, [mounts[0]; 6]);
        assert_ne!(mounts[0], under);
        assert_eq!((opened, pin), (found, Some(mounts[0])));
        assert_eq!((kept, read_only, end), (!bind, false, told));
        // Those that leave the directory tell no path that would lead below.
        assert_eq!(below.walk_end(b"/a/dir/sub/../both", true), None);
        assert_eq!(below.walk_end(b"/a/dir/absolute", true), None);
    }
}

#[test]
fn calls_that_change_names_do_so_below_the_cover() {
    for bind in [true, false] {
        let (fs, dir) = covered(bind);
        let below = Walks::new(Arc::clone(&fs) as _).at(&dir);
        let there = |fs: &dyn FileSystem, name: &[u8]| {
            fs.metadata(&[b"/a/dir/", name].concat(), false).is_ok()
        };
        below.mkdir(b"/a/dir/made", 0o755).unwrap();
        put(&*below, "/a/dir/new", "new");
        below.link(b"/a/dir/new", b"/a/dir/linked").unwrap();
        below.rename(b"/a/dir/new", b"/a/dir/cover").unwrap();
        below.unlink(b"/a/dir/both", false).unwrap();
        for (name, under, top) in [
            (&b"made"[..], true, false),
            (b"linked", true, false),
            (b"new", false, false),
            (b"cover", true, true),
            (b"both", false, true),
        ] {
            let found = (there(&*below, name), there(&*fs, name));
            assert_eq!(found, (under, top), "{}", name.escape_ascii());
        }
        assert_eq!(&*fs.read_file(b"/a/dir/cover").unwrap(), b"cover");
    }
}

#[test]
fn a_step_up_leaves_the_covered_directory_and_what_holds_a_file_does_not() {
    let (fs, dir) = covered(true);
    let walks = Walks::new(Arc::clone(&fs) as _);
    let deep = dir.join(b"sub/deep");
    let sub = walks.holder(&deep).unwrap();
    assert_eq!(sub, dir.join(b"sub"));
    // The covered directory itself, whose file is there still.
    let holder = walks.holder(&sub).unwrap();
    assert_eq!(holder, dir);
    assert_eq!(
        text(&walks, &holder.join(b"both")).as_deref(),
        Some("below")
    );
    let mut up = sub.clone();
    up.climb();
    assert_eq!(up, Route::from_root(b"/a/dir".to_vec()));
    assert_ne!(up, dir);
    assert_eq!(text(&walks, &up.join(b"both")).as_deref(), Some("on top"));
    let above = walks.holder(&dir).unwrap();
    assert_eq!(above.shown(), b"/a");
    assert_eq!(
        text(&walks, &above.join(b"beside")).as_deref(),
        Some("beside")
    );
    let root = walks.holder(&above).unwrap();
    assert_eq!((root.shown(), walks.holder(&root)), (&b"/"[..], None));
    // A path that names no directory, as the empty one of a file that has
    // none, is held by the root.
    for none in ["", "name"] {
        let held = walks.holder(&Route::from_root(none)).unwrap();
        assert_eq!(held.shown(), b"/", "{none:?}");
    }
    // Out of a mount by its root, to the directory that one is in.
    let on = fs.held_mount(b"/a/dir", true).unwrap();
    let cover = Route::on(on, b"/a/dir".to_vec());
    assert_eq!(
        text(&walks, &cover.join(b"both")).as_deref(),
        Some("on top")
    );
    assert_eq!(walks.holder(&cover), Some(above));
}

#[test]
fn a_place_on_a_mount_that_is_not_here_is_walked_from_the_root() {
    let (fs, dir) = covered(true);
    let on = fs.held_mount(b"/a/dir", true).unwrap();
    let gone = Route::on(on, b"/a/dir".to_vec());
    fs.umount(fs.mount_id(b"/a/dir"), false).unwrap();
    let walks = Walks::new(fs);
    assert_eq!(text(&walks, &gone.join(b"both")).as_deref(), Some("below"));
    assert_eq!(text(&walks, &dir.join(b"both")).as_deref(), Some("below"));
    // A step up from it goes by the text too, to the file the walk finds.
    let beside = gone.join(b"../beside");
    assert_eq!(text(&walks, &beside).as_deref(), Some("beside"));
    let dots = walks.normalized(&beside).unwrap();
    assert_eq!(text(&walks, &dots).as_deref(), Some("beside"));
    assert_eq!(walks.up(&gone), Some(Route::from_root(b"/a".to_vec())));
    assert_eq!(walks.up(&gone.join(b"sub/deep")), Some(gone.join(b"sub")));
}

/// A step up at the root of a tree that was taken off stays there: no
/// directory holds it.
#[test]
fn a_step_up_at_the_root_of_a_detached_tree_stays() {
    let (fs, _) = covered(true);
    let admit = || Ok(Arc::new(()) as Arc<dyn std::any::Any + Send + Sync>);
    let (point, _pin) = fs
        .clone_tree(b"/other", true, (false, false), admit)
        .unwrap();
    let walks = Walks::new(Arc::clone(&fs) as _);
    let tree = Route::on(fs.held_mount(&point, true).unwrap(), point.clone());
    assert_eq!(text(&walks, &tree.join(b"cover")).as_deref(), Some("cover"));
    assert_eq!(walks.up(&tree), None);
    assert_eq!(walks.up(&tree.join(b"sub")), Some(tree.clone()));
    let dots = walks.normalized(&tree.join(b"sub/../../cover")).unwrap();
    assert_eq!(dots, tree.join(b"cover"));
    assert_eq!(text(&walks, &dots).as_deref(), Some("cover"));
}

#[test]
fn the_end_of_a_walk_starts_where_the_walk_did() {
    for bind in [false, true] {
        let (fs, dir) = covered(bind);
        let walks = Walks::new(fs);
        // Below the cover, where the file is and where one would be made.
        let both = dir.join(b"both");
        assert_eq!(walks.walk_end(&both, true), Some((both.clone(), true)));
        assert_eq!(text(&walks, &both).as_deref(), Some("below"));
        let new = dir.join(b"new");
        assert_eq!(walks.walk_end(&new, true), Some((new, false)));
        // A walk that leaves the directory tells no place.
        assert_eq!(walks.walk_end(&dir.join(b"sub/../both"), true), None);
        // From the root it is the path, on the cover.
        let top = Route::from_root("/a/dir/both");
        let end = walks.walk_end(&top, true).unwrap();
        assert_eq!(end, (top, true));
        assert_ne!(end.0, both);
        let new = Route::from_root("/a/dir/new");
        assert_eq!(walks.walk_end(&new, true), Some((new, false)));
    }
}

#[test]
fn a_mount_made_read_only_is_so_for_what_is_opened_on_it() {
    const FILE: &[u8] = b"/a/dir/both";
    const RDWR: u32 = 2;
    let rofs = Some(Errno(30));
    for bind in [true, false] {
        for under in [true, false] {
            let (fs, dir) = covered(bind);
            let of: &[u8] = if under { b"/a" } else { b"/a/dir" };
            let on = fs.held_mount(of, true).unwrap();
            fs.reconfigure_mount(on.id(), mount_flags::READONLY)
                .unwrap();
            let below = Walks::new(Arc::clone(&fs) as _).at(&dir);
            for (fs, read_only) in [(&*below, under), (&*fs as &dyn FileSystem, !under)] {
                let expected = if read_only { rofs } else { None };
                assert_eq!(fs.read_only(FILE, true).mount, read_only);
                assert_eq!(fs.mount_writer(FILE, true).err(), expected);
                let held = fs.held_mount(FILE, true).unwrap();
                assert_eq!(held.writer().err(), expected);
                let (_, on) = fs.open_held(FILE, RDWR, 0.into()).unwrap();
                assert_eq!(on.unwrap().mount.writer().err(), expected);
                // One that makes a file.
                let made = fs.open_held(b"/a/dir/made", 0o102, 0o600.into());
                assert_eq!(made.err(), expected, "{bind} {under}");
            }
        }
    }
}

#[test]
fn an_open_that_may_make_its_file_finds_or_makes_it_below_the_cover() {
    const CREAT_RDWR: u32 = 0o102;
    for bind in [true, false] {
        let (fs, dir) = covered(bind);
        let walks = Walks::new(Arc::clone(&fs) as _);
        for (name, before) in [
            (&b"own"[..], Some("own")),
            (b"both", Some("below")),
            (b"cover", None),
        ] {
            let place = dir.join(name);
            assert_eq!(text(&walks, &place).as_deref(), before);
            let (file, on) = walks
                .at(&place)
                .open_held(&place, CREAT_RDWR, 0o600.into())
                .unwrap();
            let on = on.map(|on| on.mount.unique());
            assert_eq!(on, fs.held_mount(b"/a", true).map(|on| on.unique()));
            file.seek(0, 2).unwrap();
            file.write(b"+").unwrap();
            let after = [before.unwrap_or_default(), "+"].concat();
            assert_eq!(text(&walks, &place), Some(after));
        }
        assert_eq!(&*fs.read_file(b"/a/dir/cover").unwrap(), b"cover");
        assert_eq!(&*fs.read_file(b"/a/dir/both").unwrap(), b"on top");
        assert_eq!(fs.metadata(b"/a/dir/own", false).err(), Some(Errno(2)));
    }
}

#[test]
fn a_call_with_two_places_takes_them_from_one_start() {
    const EXDEV: Errno = Errno(18);
    let (fs, dir) = covered(true);
    let walks = Walks::new(Arc::clone(&fs) as _);
    let root = Route::from_root("/a/dir");
    let (below, top) = (dir.join(b"own"), root.join(b"cover"));
    let (new_below, new_top) = (dir.join(b"new"), root.join(b"new"));
    for (old, new, answer) in [
        (&below, &new_top, Err(EXDEV)),
        (&top, &new_below, Err(EXDEV)),
        (&below, &new_below, Ok(())),
        (&top, &new_top, Ok(())),
    ] {
        assert_eq!(walks.link(old, new), answer, "{old:?} {new:?}");
        // To a third name, as one file's two names stay as they are.
        let from = if answer.is_ok() { new } else { old };
        let to = new.clone().followed_by(b"er");
        assert_eq!(walks.rename_with(from, &to, 0), answer, "{from:?} {to:?}");
        let moved = answer.is_ok().then(|| text(&walks, old)).flatten();
        assert_eq!(text(&walks, &to), moved, "{to:?}");
        assert_eq!(text(&walks, new), None, "{new:?}");
    }
    assert_eq!(text(&walks, &below).as_deref(), Some("own"));
    assert_eq!(text(&walks, &top).as_deref(), Some("cover"));
}

#[test]
fn a_route_keeps_its_start_while_its_path_goes_through_it() {
    let (_, dir) = covered(true);
    let deep = dir.join(b"sub/deep");
    // The start is told apart, but not from the text.
    let from_root = |path: &str| Route::from_root(path);
    assert_ne!(deep, from_root("/a/dir/sub/deep"));
    assert!(deep == b"/a/dir/sub/deep" && deep == *b"/a/dir/sub/deep".to_vec());
    assert_eq!(deep.parted(), (dir.clone(), &b"/sub/deep"[..]));
    assert_eq!(
        from_root("/a/dir").parted(),
        (from_root("/"), &b"/a/dir"[..])
    );
    assert_eq!(deep.prefix(b"/a/dir/sub".len()), dir.join(b"sub"));
    assert_eq!(deep.prefix(b"/a/dir".len()), dir);
    assert_eq!(deep.prefix(b"/a".len()), from_root("/a"));
    assert_eq!(deep.parent().parent(), dir);
    assert_eq!(dir.parent(), from_root("/a"));
    assert_eq!(from_root("/a").parent(), from_root("/"));
    assert_eq!(from_root("/").parent(), from_root("/"));
    assert_eq!(from_root("").parent(), from_root("/"));
    let on = dir.start().unwrap().0.clone();
    assert_eq!(Route::on(on, b"/a/dir//".to_vec()), dir);
    let mut slashed = dir.clone();
    slashed.end_in_slash();
    slashed.end_in_slash();
    assert_eq!(slashed, dir.clone().followed_by(b"/"));
    assert_eq!(slashed.normalized(), Ok(dir.clone()));
    for (rest, whole) in [
        (&b"./sub//deep/"[..], dir.join(b"sub/deep")),
        (b"sub/../own", from_root("/a/dir/own")),
        (b"sub/deep/../own", dir.join(b"sub/own")),
        (b"../dir/own", from_root("/a/dir/own")),
        (b"../../../b", from_root("/b")),
    ] {
        assert_eq!(dir.join(rest).normalized(), Ok(whole), "{rest:?}");
    }
    assert_eq!(from_root("/a/./b/../c").normalized(), Ok(from_root("/a/c")));
}

/// `..` from inside a covered directory comes to what covers it, and from the
/// directory itself to the one that holds it, on the mounts the walk was on:
/// what was mounted above them since is not in its way.
#[test]
fn a_step_up_goes_on_into_what_is_mounted_there() {
    for bind in [false, true] {
        let (fs, dir) = covered(bind);
        let walks = Walks::new(Arc::clone(&fs) as _);
        let both = |at: &Route| text(&walks, &at.join(b"both"));
        // Inside the directory the walk started in, as the text says.
        let deep = dir.join(b"sub/deep");
        let sub = walks.up(&deep).unwrap();
        assert_eq!(sub, dir.join(b"sub"));
        // To that directory: into its cover.
        let top = walks.up(&sub).unwrap();
        assert_eq!(top.shown(), b"/a/dir");
        assert_eq!(both(&top).as_deref(), Some("on top"));
        assert_eq!(text(&walks, &top.join(b"cover")).as_deref(), Some("cover"));
        // Above it, from the directory and from its cover.
        for from in [&dir, &top] {
            let above = walks.up(from).unwrap();
            assert_eq!(above.shown(), b"/a");
            let beside = text(&walks, &above.join(b"beside"));
            assert_eq!(beside.as_deref(), Some("beside"));
            let root = walks.up(&above).unwrap();
            assert_eq!((root.shown(), walks.up(&root)), (&b"/"[..], None));
        }
        let dots = walks.normalized(&dir.join(b"sub/./../both")).unwrap();
        assert_eq!(text(&walks, &dots).as_deref(), Some("on top"));
        let dots = walks.normalized(&dir.join(b"../dir/both")).unwrap();
        assert_eq!(text(&walks, &dots).as_deref(), Some("on top"));
        assert_eq!(walks.normalized(&dir.join(b"sub//deep")).unwrap(), deep);

        // The directory that holds it is the one of its mount, not the text
        // from the root.
        assert_eq!(walks.up(&dir), walks.holder(&dir));
        assert_ne!(walks.up(&dir), Some(Route::from_root(b"/a".to_vec())));

        // A mount on the directory above, made since: the text from the root
        // finds that one, and the step up the directory below it.
        let sub = dir.join(b"sub");
        fs.mount(b"/a", tmpfs()).unwrap();
        let dots = walks.normalized(&sub.join(b"../both")).unwrap();
        assert_eq!(text(&walks, &dots).as_deref(), Some("on top"));
        let by_text = sub.join(b"../both").normalized().unwrap();
        assert_eq!(text(&walks, &by_text), None);
        assert_eq!(text(&walks, &Route::from_root(b"/a/beside".to_vec())), None);
        let top = walks.up(&sub).unwrap();
        assert_eq!(both(&top).as_deref(), Some("on top"), "bind {bind}");
        let mut by_text = sub.clone();
        by_text.climb();
        assert_eq!(both(&by_text), None);
        // From the covered directory to the one that holds it, and into the
        // mount on that one.
        let above = walks.up(&dir).unwrap();
        assert_eq!(above.shown(), b"/a");
        assert_eq!(text(&walks, &above.join(b"beside")), None);
        assert_eq!(
            walks.holder(&dir).map(|a| text(&walks, &a.join(b"beside"))),
            Some(Some("beside".to_owned()))
        );
    }
}

/// A step up at the root a walk started on stays there, and goes on into what
/// was mounted on the root since, as a step up to it from below does. A walk
/// from the root does not go into that.
#[test]
fn a_step_up_at_a_covered_root_goes_into_its_cover() {
    let (fs, _) = covered(true);
    let walks = Walks::new(Arc::clone(&fs) as _);
    let root = Route::on(fs.held_there(b"/").unwrap(), b"/".to_vec());
    assert_eq!(walks.up(&root), None);
    fs.bind(b"/other", b"/", false).unwrap();
    let cover = |at: &Route| text(&walks, &at.join(b"cover"));
    assert_eq!(cover(&root), None);
    assert_eq!(cover(&Route::from_root(b"/".to_vec())), None);
    let beside = text(&walks, &root.join(b"a/beside"));
    assert_eq!(beside.as_deref(), Some("beside"));
    let top = walks.up(&root).unwrap();
    assert_eq!(top.shown(), b"/");
    assert_eq!(cover(&top).as_deref(), Some("cover"));
    assert_eq!(walks.up(&top), None);
    for dots in [&b"../cover"[..], b"a/../cover", b"a/../../cover"] {
        let at = walks.normalized(&root.join(dots)).unwrap();
        assert_eq!(text(&walks, &at).as_deref(), Some("cover"), "{dots:?}");
    }
}

/// Only the directory a walk started in is taken into what covers it: a
/// place below it is come to by its names, and what is mounted at its path on
/// the start's mount may lie under another mount.
#[test]
fn only_the_start_directory_is_taken_into_its_cover() {
    let (fs, dir) = covered(true);
    let walks = Walks::new(Arc::clone(&fs) as _);
    assert!(walks.into_cover(&dir).is_some());
    assert_eq!(
        walks.into_cover(&Route::from_root(b"/a/dir".to_vec())),
        None
    );
    // A mount below the start directory, and since one on that directory.
    let start = Route::on(fs.held_there(b"/other").unwrap(), b"/other".to_vec());
    fs.mount(b"/other/sub", tmpfs()).unwrap();
    put(&*fs, "/other/sub/hidden", "hidden");
    fs.mount(b"/other", tmpfs()).unwrap();
    fs.mkdir(b"/other/sub", 0o755).unwrap();
    put(&*fs, "/other/sub/seen", "seen");
    let sub = start.join(b"sub");
    assert_eq!(walks.into_cover(&sub), None);
    assert!(walks.into_cover(&start).is_some());
    // From the root the names go into the mount on `/other`, and the one on
    // `/other/sub` of the root's mount stays hidden.
    let root = Route::on(fs.held_there(b"/").unwrap(), b"/".to_vec());
    let hidden = root.join(b"other/sub");
    assert_eq!(text(&walks, &hidden.join(b"seen")).as_deref(), Some("seen"));
    assert_eq!(text(&walks, &hidden.join(b"hidden")), None);
    assert_eq!(walks.into_cover(&hidden), None);
    // The root of a tree that was taken off.
    let admit = || Ok(Arc::new(()) as Arc<dyn std::any::Any + Send + Sync>);
    let (point, _pin) = fs.clone_tree(b"/a", true, (false, false), admit).unwrap();
    let tree = Route::on(fs.held_mount(&point, true).unwrap(), point);
    assert_eq!(walks.into_cover(&tree), None);
}

/// A step up comes to where the walk itself comes by `..`, for each kind of
/// place: the file found from what [`Walks::up`] gives (from the place itself
/// where that is none) is the one found by the name after `..` from the place.
#[test]
fn a_step_up_comes_to_where_the_walk_does() {
    fn same(walks: &Walks, what: &str, place: &Route, names: &[&str], found: &[Option<&str>]) {
        let up = walks.up(place);
        for (name, found) in names.iter().zip(found) {
            let by_walk = text(walks, &place.join(format!("../{name}").as_bytes()));
            let from = up.as_ref().unwrap_or(place);
            let by_step = text(walks, &from.join(name.as_bytes()));
            assert_eq!(by_step, by_walk, "{what}: {name}");
            assert_eq!(by_walk.as_deref(), *found, "{what}: {name}");
        }
    }
    for bind in [false, true] {
        let (fs, dir) = covered(bind);
        let walks = Walks::new(Arc::clone(&fs) as _);
        let root = Route::on(fs.held_there(b"/").unwrap(), b"/".to_vec());
        let top = Route::on(fs.held_mount(b"/a/dir", true).unwrap(), b"/a/dir".to_vec());
        let plain = Route::from_root(b"/a/dir/sub".to_vec());
        let on_top = [Some("on top"), Some("cover"), None];
        let names = ["both", "cover", "own"];
        same(&walks, "no start", &plain, &names, &on_top);
        let more = dir.join(b"sub/more");
        let inside = [Some("deep below"), Some("far below")];
        same(
            &walks,
            "inside the start",
            &more,
            &["deep", "more/far"],
            &inside,
        );
        same(&walks, "to the start", &dir.join(b"sub"), &names, &on_top);
        let beside = ["beside", "dir/both", "dir/own"];
        let above = [Some("beside"), Some("on top"), None];
        same(&walks, "from the start", &dir, &beside, &above);
        same(&walks, "from its cover", &top, &beside, &above);
        let at_root = ["a/beside", "a/dir/both", "none"];
        let there = [Some("beside"), Some("on top"), None];
        same(&walks, "the root", &root, &at_root, &there);
        same(
            &walks,
            "no start, the root",
            &Route::from_root(b"/".to_vec()),
            &at_root,
            &there,
        );

        // A mount since on the directory above.
        fs.mount(b"/a", tmpfs()).unwrap();
        same(
            &walks,
            "to the start, below a later mount",
            &dir.join(b"sub"),
            &names,
            &on_top,
        );
        put(&*fs, "/a/later", "later");
        let later = ["later", "beside", "dir/both"];
        let found = [Some("later"), None, None];
        same(
            &walks,
            "from the start, into a later mount",
            &dir,
            &later,
            &found,
        );
        fs.mkdir(b"/a/dir", 0o755).unwrap();
        fs.mkdir(b"/a/dir/sub", 0o755).unwrap();
        put(&*fs, "/a/dir/both", "later too");
        let found = [Some("later too"), None, None];
        same(
            &walks,
            "no start, below a later mount",
            &plain,
            &names,
            &found,
        );

        // The root, covered since.
        fs.bind(b"/other", b"/", false).unwrap();
        let covers = ["cover", "both", "a/beside"];
        same(
            &walks,
            "a covered root",
            &root,
            &covers,
            &[Some("cover"), Some("on top"), None],
        );

        // A tree that was taken off, and a mount that is here no more.
        let admit = || Ok(Arc::new(()) as Arc<dyn std::any::Any + Send + Sync>);
        let (point, _pin) = fs
            .clone_tree(b"/other", true, (false, false), admit)
            .unwrap();
        let tree = Route::on(fs.held_mount(&point, true).unwrap(), point);
        same(
            &walks,
            "a detached root",
            &tree,
            &covers,
            &[Some("cover"), Some("on top"), None],
        );
    }
    for bind in [false, true] {
        let (fs, _) = covered(bind);
        let on = fs.held_mount(b"/a/dir", true).unwrap();
        let gone = Route::on(on, b"/a/dir".to_vec());
        fs.umount(fs.mount_id(b"/a/dir"), false).unwrap();
        let walks = Walks::new(fs);
        let names = ["beside", "dir/both", "dir/cover"];
        let found = [Some("beside"), Some("below"), None];
        same(&walks, "a mount not here", &gone, &names, &found);
    }
}

/// A file system rooted at a place that keeps the start of its walk has for its
/// root the directory found from there: an absolute link goes on in that one,
/// below what covers it, and a `..` at it goes on into the cover. Rooted by the
/// path alone it is what main has.
#[test]
fn a_root_found_from_a_start_is_the_directory_below_the_cover() {
    for bind in [false, true] {
        let (fs, dir) = covered(bind);
        let walks = Walks::new(Arc::clone(&fs) as _);
        let links = ["of_root", "up_of_root"];
        let texts = |view: &Arc<dyn FileSystem>, from: &Route| {
            let view = Walks::new(Arc::clone(view));
            links.map(|name| text(&view, &from.join(name.as_bytes())))
        };
        let some = |text: &str| Some(text.to_owned());
        let plain = Route::from_root(dir.shown());
        let by_path = walks.rooted(&plain).unwrap();
        assert_eq!(by_path.root(), b"/a/dir");
        assert!(by_path.root_mount().is_none());
        assert_eq!(Walks::new(Arc::clone(&by_path)).root_place(), plain);
        let on_top = [some("on top"), some("on top")];
        assert_eq!(texts(&by_path, &dir), on_top, "bind {bind}");

        let found = walks.rooted(&dir).unwrap();
        let own = Walks::new(Arc::clone(&found));
        assert_eq!(
            (own.root(), own.root_place()),
            (&b"/a/dir"[..], dir.clone())
        );
        let below = [some("below"), some("on top")];
        assert_eq!(texts(&found, &dir), below, "bind {bind}");
        // Its other paths are walked as they were.
        let top = plain.join(b"both");
        assert_eq!(text(&own, &top).as_deref(), Some("on top"));
        // A walk that came to the root by a link tells no place of the cover.
        assert_eq!(own.walk_end(&top, true), Some((top, true)));
        fs.symlink(b"/both", b"/a/beside_link").unwrap();
        let link = Route::from_root("/a/beside_link");
        assert_eq!(text(&own, &link).as_deref(), Some("below"));
        assert_eq!(own.walk_end(&link, true), None);
        // So is a `..` at that root: it goes on into the cover.
        fs.symlink(b"/../both", b"/a/beside_up").unwrap();
        let up = Route::from_root("/a/beside_up");
        assert_eq!(text(&own, &up).as_deref(), Some("on top"));
        let (top_view, end) = (Walks::new(by_path), Route::from_root("/a/dir/both"));
        assert_eq!(top_view.walk_end(&link, true), Some((end, true)));

        // A directory below the start, which the cover has not.
        let more = walks.rooted(&dir.join(b"sub/more")).unwrap();
        let more = Walks::new(more);
        let on = fs.held_there(b"/a").unwrap().unique();
        assert_eq!(more.whole().root_mount().map(|on| on.unique()), Some(on));
        let far = more.root_place().join(b"far");
        assert_eq!(text(&more, &far).as_deref(), Some("far below"));

        // Once the mount of the start is not here, the root is its path's.
        let top = Route::on(fs.held_mount(b"/a/dir", true).unwrap(), b"/a/dir".to_vec());
        let on_cover = Walks::new(walks.rooted(&top).unwrap());
        assert_eq!(on_cover.root_place(), top);
        fs.umount(fs.mount_id(b"/a/dir"), false).unwrap();
        assert_eq!(on_cover.root_place(), plain);
        assert_eq!(text(&on_cover, &link).as_deref(), Some("below"));
    }
}

/// A removed directory that something holds is found by its number, on a mount and on
/// the files from start-up, without a name in it: its `..` is the directory it was in,
/// by its number too once that is removed, whatever has the two names by now. It goes
/// with the last that holds it.
#[test]
fn a_removed_directory_that_is_held_is_found_by_its_number() {
    const ENOENT: Errno = Errno::ENOENT;
    let (fs, _) = covered(false);
    let walks = Walks::new(Arc::clone(&fs) as Arc<dyn FileSystem>);
    for at in ["/a/dir/new", "/new"] {
        let inner = format!("{at}/inner");
        for dir in [at, &inner] {
            fs.mkdir(dir.as_bytes(), 0o750).unwrap();
        }
        let number = |path: &str| fs.metadata(path.as_bytes(), false).unwrap().inode;
        let (outer_number, inner_number) = (number(at), number(&inner));
        let on = fs.held_there(at.as_bytes()).unwrap().unique();
        let removed = |path: &str, number| walks.removed(on, path.as_bytes(), number);
        assert!(removed(&inner, inner_number).is_none());
        let kept = fs.file_itself(inner.as_bytes(), false).unwrap();
        fs.unlink(inner.as_bytes(), true).unwrap();
        let place = removed(&inner, inner_number).unwrap();
        assert!(place.is_removed() && place == inner.as_bytes());
        let is = |place: &Route, number: u64, links: u64| {
            let found = walks.metadata(place, true).unwrap();
            assert_eq!((found.inode, found.links), (number, links), "{place:?}");
        };
        is(&place, inner_number, 0);
        fs.mkdir(inner.as_bytes(), 0o700).unwrap();
        walks.set_mode(&place, 0o711).unwrap();
        assert_eq!(walks.metadata(&place, true).unwrap().mode & 0o777, 0o711);
        assert_eq!(
            number(&inner),
            walks
                .metadata(&Route::from_root(&*inner), true)
                .unwrap()
                .inode
        );
        // Nothing is made in it, nor found.
        let name = place.join(b"name");
        assert_eq!(walks.metadata(&name, true).err(), Some(ENOENT));
        assert_eq!(walks.mkdir_as(&name, 0o755.into()), Err(ENOENT));
        assert_eq!(walks.open(&name, 0o102, 0o600).err(), Some(ENOENT));
        // Above it, by name while that is there.
        for above in [walks.up(&place).unwrap(), walks.holder(&place).unwrap()] {
            assert!(!above.is_removed());
            is(&above, outer_number, 3);
        }
        fs.unlink(inner.as_bytes(), true).unwrap();
        fs.unlink(at.as_bytes(), true).unwrap();
        fs.mkdir(at.as_bytes(), 0o700).unwrap();
        for above in [walks.up(&place).unwrap(), walks.holder(&place).unwrap()] {
            assert!(above.is_removed() && above == at.as_bytes());
            is(&above, outer_number, 0);
            assert!(!walks.up(&above).unwrap().is_removed());
        }
        drop(kept);
        assert!(removed(&inner, inner_number).is_none());
        assert!(removed(at, outer_number).is_none());
        fs.unlink(at.as_bytes(), true).unwrap();
    }
}
