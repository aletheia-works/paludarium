use crate::*;
#[test]
fn create_read_write_seek() {
    let fs = MemFs::new();
    let f = fs.open(b"/a", 66, 0o644).unwrap();
    f.write(b"abc").unwrap();
    f.seek(0, 0).unwrap();
    let mut b = [0; 4];
    assert_eq!(f.read(&mut b), Ok(3));
    assert_eq!(&b[..3], b"abc");
}
#[test]
fn links_and_unlink_lifetime() {
    let fs = MemFs::new();
    let f = fs.open(b"/a", 66, 0o644).unwrap();
    fs.link(b"/a", b"/b").unwrap();
    assert_eq!(f.stat().unwrap().links, 2);
    fs.unlink(b"/a", false).unwrap();
    f.write(b"x").unwrap();
    assert_eq!(&*fs.read_file(b"/b").unwrap(), b"x");
}
#[test]
fn symlink_component_dotdot() {
    let fs = MemFs::new();
    fs.mkdir(b"/a", 0o755).unwrap();
    fs.mkdir(b"/a/sub", 0o755).unwrap();
    fs.open(b"/a/file", 66, 0o644).unwrap();
    fs.symlink(b"/a/sub", b"/s").unwrap();
    assert!(fs.metadata(b"/s/../file", true).is_ok());
    assert_eq!(fs.metadata(b"/s", false).unwrap().mode, 0o120777);
}
#[test]
fn symlink_loop() {
    let fs = MemFs::new();
    fs.symlink(b"/b", b"/a").unwrap();
    fs.symlink(b"/a", b"/b").unwrap();
    assert_eq!(fs.metadata(b"/a", true), Err(Errno(40)));
}
#[test]
fn directory_rename_and_errors() {
    let fs = MemFs::new();
    fs.mkdir(b"/d", 0o755).unwrap();
    fs.open(b"/d/a", 66, 0o644).unwrap();
    assert_eq!(fs.unlink(b"/d", true), Err(Errno(39)));
    assert_eq!(fs.rename(b"/d", b"/d/child"), Err(Errno::EINVAL));
    fs.rename(b"/d/a", b"/d/b").unwrap();
    assert_eq!(fs.read_dir(b"/d").unwrap().len(), 3);
}
#[test]
fn flock_shared_and_release() {
    let fs = MemFs::new();
    let a = fs.open(b"/a", 66, 0o644).unwrap();
    let b = fs.open(b"/a", 2, 0).unwrap();
    a.flock(1).unwrap();
    b.flock(1).unwrap();
    assert_eq!(a.flock(6), Err(Errno::EAGAIN));
    drop(b);
    a.flock(6).unwrap();
    a.flock(8).unwrap();
}
#[test]
fn append_truncate_and_flags() {
    let fs = MemFs::new();
    let a = fs.open(b"/a", 66, 0o644).unwrap();
    a.write(b"a").unwrap();
    a.set_flags(1024).unwrap();
    a.seek(0, 0).unwrap();
    a.write(b"b").unwrap();
    assert_eq!(&*fs.read_file(b"/a").unwrap(), b"ab");
    a.truncate(5).unwrap();
    assert_eq!(a.stat().unwrap().size, 5);
    assert_eq!(a.seek(-1, 0), Err(Errno::EINVAL));
}
#[test]
fn write_back_stays_within_the_file_even_when_appending() {
    let fs = MemFs::new();
    let a = fs.open(b"/a", 66 | 1024, 0o644).unwrap();
    a.write(b"abcd").unwrap();
    a.write_back(1, b"XYZW").unwrap(); // cut at the end
    a.write_back(9, b"!").unwrap(); // past the end: nothing
    assert_eq!(&*fs.read_file(b"/a").unwrap(), b"aXYZ");
    assert_eq!(a.seek(0, 1), Ok(4));
    let read_only = fs.open(b"/a", 0, 0).unwrap();
    assert_eq!(read_only.write_back(0, b"z"), Err(Errno::EBADF));
}
#[test]
fn non_utf8_nofollow_and_invalid() {
    let fs = MemFs::new();
    fs.open(b"/\xff", 66, 0o644).unwrap();
    fs.symlink(b"/\xff", b"/s").unwrap();
    assert!(fs.open(b"/s", 131072, 0).is_err());
    assert_eq!(fs.mkdir(b"/x\0", 0), Err(Errno::EINVAL));
    assert!(fs.open(b"/\xff/child", 0, 0).is_err());
}

#[test]
fn path_missing_component_before_dotdot() {
    let fs = MemFs::new();
    assert_eq!(fs.metadata(b"/missing/../", true), Err(Errno::ENOENT));
}
#[test]
fn path_regular_before_dotdot() {
    let fs = MemFs::new();
    fs.open(b"/a", 66, 0o600).unwrap();
    assert_eq!(fs.metadata(b"/a/../", true), Err(Errno::ENOTDIR));
}
#[test]
fn path_trailing_slash() {
    let fs = MemFs::new();
    fs.open(b"/a", 66, 0o600).unwrap();
    assert_eq!(fs.metadata(b"/a/", true), Err(Errno::ENOTDIR));
}
/// A slash after a name to make asks for a directory, however many there are:
/// nothing else gets that name, and no file there is replaced.
#[test]
fn a_new_name_with_a_slash_takes_only_a_directory() {
    let fs = MemFs::new();
    let mut wrong = Vec::new();
    let names = |fs: &MemFs| {
        ["/a", "/b", "/none", "/dir"].map(|p| fs.metadata(p.as_bytes(), false).is_ok())
    };
    for path in ["/a", "/b"] {
        fs.open(path.as_bytes(), 0o102, 0o600).unwrap();
    }
    fs.mkdir(b"/dir", 0o700).unwrap();
    let before = names(&fs);
    let (a, b) = (
        fs.metadata(b"/a", false).unwrap(),
        fs.metadata(b"/b", false).unwrap(),
    );
    for slashes in ["/", "//", "///"] {
        let missing = format!("/none{slashes}").into_bytes();
        let there = format!("/b{slashes}").into_bytes();
        let own = format!("/a{slashes}").into_bytes();
        let file = fs.open(b"/a", 0, 0).unwrap();
        for (call, got, expected) in [
            (
                "rename onto a file",
                fs.rename(b"/a", &there),
                Errno::ENOTDIR,
            ),
            ("rename onto itself", fs.rename(b"/a", &own), Errno::ENOTDIR),
            ("rename", fs.rename(b"/a", &missing), Errno::ENOTDIR),
            (
                "rename to a new name",
                fs.rename_with(b"/a", &missing, 1),
                Errno::ENOTDIR,
            ),
            (
                "rename to an old name",
                fs.rename_with(b"/a", &there, 1),
                Errno::EEXIST,
            ),
            (
                "exchange",
                fs.rename_with(b"/dir", &there, 2),
                Errno::ENOTDIR,
            ),
            ("link", fs.link(b"/a", &missing), Errno::ENOENT),
            ("link onto a file", fs.link(b"/a", &there), Errno::EEXIST),
            (
                "link of a file",
                fs.link_file(&*file, &missing),
                Errno::ENOENT,
            ),
            ("symlink", fs.symlink(b"a", &missing), Errno::ENOENT),
            (
                "symlink onto a file",
                fs.symlink(b"a", &there),
                Errno::EEXIST,
            ),
            (
                "fifo",
                fs.make_fifo(&missing, 0o600.into()).map(drop),
                Errno::ENOENT,
            ),
            (
                "socket",
                fs.make_socket(&missing, 0o600.into()).map(drop),
                Errno::ENOENT,
            ),
        ] {
            if got != Err(expected) {
                wrong.push(format!("{call} {slashes}: {got:?}, not {expected:?}"));
            }
        }
        assert_eq!(names(&fs), before, "{slashes}: {wrong:#?}");
        let inodes = [b"/a", b"/b"].map(|p| fs.metadata(p, false).unwrap().inode);
        assert_eq!(inodes, [a.inode, b.inode]);
        // A directory takes it.
        fs.mkdir(&missing, 0o700).unwrap();
        fs.rename(&missing, format!("/moved{slashes}").as_bytes())
            .unwrap();
        fs.unlink(b"/moved", true).unwrap();
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
#[test]
fn link_trailing_slash() {
    let fs = MemFs::new();
    fs.open(b"/a", 66, 0o600).unwrap();
    fs.mkdir(b"/d", 0o700).unwrap();
    fs.symlink(b"a/", b"/s").unwrap();
    fs.symlink(b"none/", b"/t").unwrap();
    fs.symlink(b"d/", b"/u").unwrap();
    assert_eq!(fs.metadata(b"/s", true), Err(Errno::ENOTDIR));
    assert_eq!(fs.open(b"/s", 0, 0).err(), Some(Errno::ENOTDIR));
    // O_CREAT | O_RDWR
    for link in [&b"/s"[..], b"/t"] {
        assert_eq!(fs.open(link, 0o102, 0o600).err(), Some(Errno::EISDIR));
    }
    assert_eq!(fs.metadata(b"/none", false), Err(Errno::ENOENT));
    assert!(fs.metadata(b"/u", true).is_ok());
}
/// Every kind of name with none, one, two or three slashes after it in the
/// directory `at` of `fs`, as the path, as a link's text and by a link to that
/// link: what a lookup and an open that may make the file give. The latter
/// goes no further than a name with a slash after it, once it found the
/// directory the name is in.
pub(super) fn slashes_after_links(fs: &dyn HostFs, at: &str) {
    let path = |name: &str| format!("{at}/{name}").into_bytes();
    fs.open(&path("file"), 66, 0o600).unwrap();
    fs.mkdir(&path("dir"), 0o700).unwrap();
    for (link, text) in [
        ("to-file", "file"),
        ("to-dir", "dir"),
        ("to-none", "none"),
        ("loop", "loop"),
    ] {
        fs.symlink(text.as_bytes(), &path(link)).unwrap();
    }
    let (enoent, enotdir, eisdir, eloop) = (
        Some(Errno::ENOENT),
        Some(Errno::ENOTDIR),
        Some(Errno::EISDIR),
        Some(Errno(40)),
    );
    for (kind, named, slashed) in [
        ("none", enoent, enoent),
        ("file", None, enotdir),
        ("dir", None, None),
        ("to-file", None, enotdir),
        ("to-dir", None, None),
        ("to-none", enoent, enoent),
        ("loop", eloop, eloop),
        ("none/x", enoent, enoent),
        ("file/x", enotdir, enotdir),
        ("loop/x", eloop, eloop),
    ] {
        for slashes in 0..4 {
            let text = format!("{kind}{}", "/".repeat(slashes));
            fs.symlink(text.as_bytes(), &path("s")).unwrap();
            fs.symlink(b"s", &path("chain")).unwrap();
            let looked = if slashes == 0 { named } else { slashed };
            let above = kind.ends_with("/x");
            let stops = if above { looked } else { eisdir };
            for way in [&text[..], "s", "chain", "s/", "chain//"] {
                let given = path(way);
                let own = way == text;
                let looked = if way.ends_with('/') { slashed } else { looked };
                let row = format!("{way} {text}");
                assert_eq!(fs.metadata(&given, true).err(), looked, "{row}");
                let ends = way.ends_with('/');
                if !ends && slashes == 0 && !above {
                    continue; // It may make one.
                }
                let stops = if own || !ends { stops } else { eisdir };
                // O_CREAT | O_RDWR
                let made = fs.open(&given, 0o102, 0o600).err();
                assert_eq!(made, stops, "{row}");
                // O_CREAT | O_EXCL | O_RDWR finds the link itself, and a
                // directory: the kernel tells `dir/` from `dir/./`, which is
                // `dir/` too by now.
                let made = fs.open(&given, 0o302, 0o600).err();
                let found = if ends && looked.is_none() || !own && !ends {
                    Some(Errno::EEXIST)
                } else {
                    stops
                };
                assert_eq!(made, found, "{row}");
            }
            assert_eq!(fs.metadata(&path("none"), false).err(), enoent, "{text}");
            fs.unlink(&path("s"), false).unwrap();
            fs.unlink(&path("chain"), false).unwrap();
        }
    }
}
/// A `.` or `..` is no name, whatever slashes there are after it: it is there,
/// or what is before it is no directory. After [`slashes_after_links`].
pub(super) fn slashes_after_dots(fs: &dyn HostFs, at: &str) {
    for (before, error) in [
        ("dir", None),
        ("to-dir", None),
        ("file", Some(Errno::ENOTDIR)),
        ("to-file", Some(Errno::ENOTDIR)),
        ("none", Some(Errno::ENOENT)),
    ] {
        for dots in [".", ".."] {
            for slashes in ["", "/", "//"] {
                let path = format!("{at}/{before}/{dots}{slashes}");
                // O_CREAT | O_EXCL | O_RDWR
                let made = fs.open(path.as_bytes(), 0o302, 0o600).err();
                assert_eq!(made, error.or(Some(Errno::EEXIST)), "{path}");
                let found = fs.metadata(path.as_bytes(), true).err();
                assert_eq!(found, error, "{path}");
            }
        }
    }
}
#[test]
fn slashes_after_links_in_memory() {
    let fs = MemFs::new();
    slashes_after_links(&fs, "");
    slashes_after_dots(&fs, "");
}
#[test]
fn path_name_limit() {
    let fs = MemFs::new();
    let mut p = b"/".to_vec();
    p.extend([b'a'; 256]);
    assert_eq!(fs.metadata(&p, true), Err(Errno::ENAMETOOLONG));
}
#[test]
fn path_root_clamped() {
    let fs = MemFs::new();
    assert_eq!(fs.metadata(b"/../../", true).unwrap().inode, 1);
}
#[test]
fn path_dangling_create() {
    let fs = MemFs::new();
    fs.symlink(b"a", b"/s").unwrap();
    fs.open(b"/s", 66, 0o600).unwrap();
    assert!(fs.metadata(b"/a", true).is_ok());
}
#[test]
fn inode_directory_links() {
    let fs = MemFs::new();
    assert_eq!(fs.metadata(b"/", true).unwrap().links, 2);
    fs.mkdir(b"/d", 0o755).unwrap();
    assert_eq!(fs.metadata(b"/", true).unwrap().links, 3);
    fs.unlink(b"/d", true).unwrap();
    assert_eq!(fs.metadata(b"/", true).unwrap().links, 2);
}
#[test]
fn inode_unlink_reclaims_map() {
    let fs = MemFs::new();
    let f = fs.open(b"/a", 66, 0o600).unwrap();
    let id = f.stat().unwrap().inode;
    fs.unlink(b"/a", false).unwrap();
    assert!(!lock(&fs.tree).nodes.contains_key(&id));
    assert_eq!(f.write(b"alive"), Ok(5));
}
#[test]
fn open_readonly_write() {
    let fs = MemFs::new();
    fs.open(b"/a", 66, 0o600).unwrap();
    assert_eq!(fs.open(b"/a", 0, 0).unwrap().write(b"x"), Err(Errno::EBADF));
}
#[test]
fn open_writeonly_read() {
    let fs = MemFs::new();
    let f = fs.open(b"/a", 65, 0o600).unwrap();
    assert_eq!(f.read(&mut [0]), Err(Errno::EBADF));
}
#[test]
fn open_exclusive() {
    let fs = MemFs::new();
    fs.open(b"/a", 66, 0o600).unwrap();
    assert!(matches!(fs.open(b"/a", 194, 0o600), Err(Errno::EEXIST)));
}
#[test]
fn open_directory_flags() {
    let fs = MemFs::new();
    fs.open(b"/a", 66, 0o600).unwrap();
    assert!(matches!(fs.open(b"/a", 65536, 0), Err(Errno::ENOTDIR)));
    assert!(matches!(fs.open(b"/", 2, 0), Err(Errno::EISDIR)));
}
#[test]
fn open_truncate() {
    let fs = MemFs::new();
    fs.open(b"/a", 66, 0o600).unwrap().write(b"data").unwrap();
    fs.open(b"/a", 514, 0).unwrap();
    assert_eq!(fs.metadata(b"/a", true).unwrap().size, 0);
}
#[test]
fn open_sparse() {
    let fs = MemFs::new();
    let f = fs.open(b"/a", 66, 0o600).unwrap();
    f.seek(3, 0).unwrap();
    f.write(b"x").unwrap();
    assert_eq!(&*fs.read_file(b"/a").unwrap(), b"\0\0\0x");
}
#[test]
fn open_eof() {
    let fs = MemFs::new();
    let f = fs.open(b"/a", 66, 0o600).unwrap();
    assert_eq!(f.read(&mut [0; 4]), Ok(0));
}
#[test]
fn open_shared_lock_drop() {
    let fs = MemFs::new();
    let a = fs.open(b"/a", 66, 0o600).unwrap();
    let dup = Arc::clone(&a);
    let b = fs.open(b"/a", 2, 0).unwrap();
    a.flock(2).unwrap();
    drop(a);
    assert_eq!(b.flock(6), Err(Errno::EAGAIN));
    drop(dup);
    b.flock(6).unwrap();
}
#[test]
fn set_owner_follows_links_and_holds_for_every_name() {
    let fs = MemFs::new();
    let f = fs.open(b"/a", 66, 0o644).unwrap();
    fs.symlink(b"/a", b"/link").unwrap();
    fs.link(b"/a", b"/b").unwrap();
    let owner = |path: &[u8], follow| {
        let s = fs.metadata(path, follow).unwrap();
        (s.uid, s.gid)
    };
    assert_eq!(owner(b"/a", true), (0, 0));
    fs.set_owner(b"/link", true, Some(1000), Some(100)).unwrap();
    assert_eq!(
        (owner(b"/b", true), owner(b"/link", false)),
        ((1000, 100), (0, 0))
    );
    fs.set_owner(b"/link", false, None, Some(7)).unwrap();
    assert_eq!(owner(b"/link", false), (0, 7));
    f.set_owner(Some(5), None).unwrap();
    assert_eq!(f.stat().unwrap().uid, 5);
    assert_eq!(owner(b"/a", true), (5, 100));
    assert_eq!(fs.set_owner(b"/none", true, None, None), Err(Errno::ENOENT));
    // A set-group-ID directory gives its group to what is made in it, and
    // the bit to a directory.
    fs.mkdir(b"/d", 0o755).unwrap();
    fs.set_owner(b"/d", true, Some(1), Some(50)).unwrap();
    fs.set_mode(b"/d", 0o2755).unwrap();
    fs.mkdir(b"/d/e", 0o755).unwrap();
    fs.open(b"/d/f", 66, 0o644).unwrap();
    let e = fs.metadata(b"/d/e", true).unwrap();
    let f = fs.metadata(b"/d/f", true).unwrap();
    assert_eq!((e.uid, e.gid, e.mode), (0, 50, 0o042_755));
    assert_eq!((f.uid, f.gid, f.mode), (0, 50, 0o100_644));
    fs.mkdir(b"/g", 0o755).unwrap();
    assert_eq!(fs.metadata(b"/g", true).unwrap().gid, 0);
}
#[test]
fn set_mode_and_times_keep_the_file_type() {
    let fs = MemFs::new();
    let f = fs.open(b"/a", 66, 0o644).unwrap();
    fs.symlink(b"/a", b"/link").unwrap();
    // chmod follows a final symbolic link and keeps the file type.
    fs.set_mode(b"/link", 0o170_600).unwrap();
    assert_eq!(fs.metadata(b"/a", false).unwrap().mode, 0o100_600);
    assert_eq!(fs.metadata(b"/link", false).unwrap().mode, 0o120_777);
    f.set_mode(0o4755).unwrap();
    assert_eq!(f.stat().unwrap().mode, 0o104_755);
    fs.set_times(b"/link", true, Some(1), Some(-5)).unwrap();
    assert_eq!(fs.metadata(b"/a", false).unwrap().mtime_ns, -5);
    fs.set_times(b"/link", false, None, Some(7)).unwrap();
    assert_eq!(fs.metadata(b"/link", false).unwrap().mtime_ns, 7);
    assert_eq!(fs.metadata(b"/a", false).unwrap().mtime_ns, -5);
    f.set_times(None, None).unwrap();
    assert_eq!(f.stat().unwrap().mtime_ns, -5);
    f.set_times(Some(0), Some(9)).unwrap();
    assert_eq!(f.stat().unwrap().mtime_ns, 9);
    assert_eq!(f.sync(), Ok(()));
    assert_eq!(fs.set_mode(b"/missing", 0o600), Err(Errno::ENOENT));
    assert_eq!(
        fs.set_times(b"/missing", true, None, Some(1)),
        Err(Errno::ENOENT)
    );
}
#[test]
fn statfs_reports_a_tmpfs_with_what_the_tree_holds() {
    let fs = MemFs::new();
    let empty = fs.statfs(b"/").unwrap();
    assert_eq!((empty.kind, empty.block_size), (TMPFS_MAGIC, 4096));
    assert_eq!(empty.blocks, MEMORY_BYTES / 4096);
    let f = fs.open(b"/a", 66, 0o644).unwrap();
    f.write(&[0; 5000]).unwrap();
    let used = fs.statfs(b"/a").unwrap();
    assert_eq!(empty.blocks_free - used.blocks_free, 2);
    assert_eq!(used.blocks_available, used.blocks_free);
    assert_eq!(empty.files_free - used.files_free, 1);
    assert_eq!(used.name_max, 255);
    assert_eq!(fs.statfs(b"/missing"), Err(Errno::ENOENT));
    assert_eq!(
        fs.mounts(),
        vec![MountPoint::boot(0, b"/".to_vec(), "tmpfs")]
    );
}
mod sparse {
    use super::*;
    const SEEK_DATA: u32 = 3;
    const SEEK_HOLE: u32 = 4;
    const ENXIO: Errno = Errno(6);
    fn file() -> (MemFs, Arc<dyn FileHandle>) {
        let fs = MemFs::new();
        let f = fs.open(b"/a", 66, 0o644).unwrap();
        (fs, f)
    }
    fn blocks(f: &Arc<dyn FileHandle>) -> u64 {
        f.stat().unwrap().blocks.unwrap()
    }
    #[test]
    fn a_grown_file_is_a_hole_that_takes_nothing() {
        let (fs, f) = file();
        f.truncate(1 << 40).unwrap();
        assert_eq!(f.stat().unwrap().size, 1 << 40);
        assert_eq!(blocks(&f), 0);
        let mut b = [1u8; 8];
        assert_eq!(f.read_at(1 << 39, &mut b), Ok(8));
        assert_eq!(b, [0; 8]);
        assert_eq!(f.seek(0, SEEK_DATA), Err(ENXIO));
        assert_eq!(f.seek(5, SEEK_HOLE), Ok(5));
        let empty = MemFs::new().statfs(b"/").unwrap();
        assert_eq!(fs.statfs(b"/").unwrap().blocks_free, empty.blocks_free);
    }
    #[test]
    fn a_write_allocates_the_pages_it_touches() {
        let (fs, f) = file();
        f.write_at(1 << 20, b"x").unwrap();
        // One byte past the end of a page takes the next one too.
        f.write_at(3 * 4096 - 1, b"yz").unwrap();
        assert_eq!(f.stat().unwrap().size, (1 << 20) + 1);
        assert_eq!(blocks(&f), 3 * 8);
        let empty = MemFs::new().statfs(b"/").unwrap();
        assert_eq!(fs.statfs(b"/").unwrap().blocks_free, empty.blocks_free - 3);
        assert_eq!(f.seek(0, SEEK_DATA), Ok(2 * 4096));
        assert_eq!(f.seek(2 * 4096 + 9, SEEK_HOLE), Ok(4 * 4096));
        assert_eq!(f.seek(4 * 4096, SEEK_DATA), Ok(1 << 20));
        // The end of the file is a hole.
        assert_eq!(f.seek(1 << 20, SEEK_HOLE), Ok((1 << 20) + 1));
        assert_eq!(f.seek((1 << 20) + 1, SEEK_DATA), Err(ENXIO));
        assert_eq!(f.seek(-1, SEEK_HOLE), Err(ENXIO));
        let mut b = [0u8; 4];
        assert_eq!(f.read_at(3 * 4096 - 2, &mut b), Ok(4));
        assert_eq!(&b, b"\0yz\0");
    }
    #[test]
    fn fallocate_allocates_without_data() {
        let (_fs, f) = file();
        f.truncate(4 * 4096).unwrap();
        f.allocate(4096, 4096 + 1).unwrap();
        assert_eq!(blocks(&f), 2 * 8);
        // Allocated pages read as zeros and are still a hole.
        assert_eq!(f.seek(0, SEEK_DATA), Err(ENXIO));
        f.write_at(4096 + 5, b"a").unwrap();
        assert_eq!(blocks(&f), 2 * 8);
        assert_eq!(f.seek(0, SEEK_DATA), Ok(4096));
        assert_eq!(f.seek(4096, SEEK_HOLE), Ok(2 * 4096));
    }
    #[test]
    fn punching_frees_whole_pages_and_clears_the_rest() {
        let (_fs, f) = file();
        f.write_at(0, &[b'x'; 4 * 4096]).unwrap();
        f.zero_range(100, 2 * 4096).unwrap();
        // Page 1 is freed; pages 0 and 2 are cleared from 100 and up to 100.
        assert_eq!(blocks(&f), 3 * 8);
        assert_eq!(f.stat().unwrap().size, 4 * 4096);
        let mut b = vec![0u8; 4 * 4096];
        f.read_at(0, &mut b).unwrap();
        assert!(b[..100].iter().all(|&c| c == b'x'));
        assert!(b[100..2 * 4096 + 100].iter().all(|&c| c == 0));
        assert!(b[2 * 4096 + 100..].iter().all(|&c| c == b'x'));
        assert_eq!(f.seek(0, SEEK_HOLE), Ok(4096));
    }
    #[test]
    fn shrinking_frees_the_pages_past_the_end_and_clears_the_last() {
        let (_fs, f) = file();
        f.write_at(0, &[b'x'; 3 * 4096]).unwrap();
        f.truncate(100).unwrap();
        assert_eq!(blocks(&f), 8);
        f.truncate(3 * 4096).unwrap();
        let mut b = vec![1u8; 3 * 4096];
        f.read_at(0, &mut b).unwrap();
        assert!(b[100..].iter().all(|&c| c == 0));
        assert_eq!(blocks(&f), 8);
    }
}
mod sparse_limits {
    use super::*;
    #[test]
    fn allocating_past_the_file_system_size_is_enospc_and_allocates_nothing() {
        let fs = MemFs::new();
        let f = fs.open(b"/a", 66, 0o644).unwrap();
        assert_eq!(f.allocate(0, 1 << 40), Err(Errno(28)));
        assert_eq!(f.stat().unwrap().blocks, Some(0));
        // Up to the size it is fine, and what is held counts.
        assert_eq!(f.allocate(0, MEMORY_BYTES), Ok(()));
        let g = fs.open(b"/b", 66, 0o644).unwrap();
        assert_eq!(g.allocate(0, 1), Err(Errno(28)));
        // Allocating pages the file already has needs nothing more.
        assert_eq!(f.allocate(4096, 4096), Ok(()));
    }
    #[test]
    fn an_unlinked_open_file_keeps_its_pages_until_it_is_closed() {
        let fs = MemFs::new();
        let free = fs.statfs(b"/").unwrap().blocks_free;
        let f = fs.open(b"/a", 66, 0o644).unwrap();
        fs.unlink(b"/a", false).unwrap();
        assert_eq!(f.allocate(0, 3 << 30), Ok(()));
        assert_eq!(
            fs.statfs(b"/").unwrap().blocks_free,
            free - (3 << 30) / 4096
        );
        // Its pages still count: another 3 GiB would pass the 4 GiB.
        assert_eq!(f.allocate(3 << 30, 3 << 30), Err(Errno(28)));
        drop(f);
        assert_eq!(fs.statfs(b"/").unwrap().blocks_free, free);
    }
}
#[test]
fn a_socket_file_is_made_once_and_opens_nothing() {
    let fs = MemFs::new();
    let made = fs.make_socket(b"/s", 0o755.into()).unwrap();
    let stat = fs.metadata(b"/s", true).unwrap();
    assert_eq!(stat, made);
    assert_eq!(stat.mode, 0o140755);
    assert_eq!(stat.size, 0);
    assert_eq!(fs.make_socket(b"/s", 0o755.into()), Err(Errno::EEXIST));
    assert_eq!(
        fs.make_socket(b"/missing/s", 0o755.into()),
        Err(Errno::ENOENT)
    );
    assert_eq!(fs.open(b"/s", 0, 0).err(), Some(Errno(6)));
    let entry = fs.read_dir(b"/").unwrap();
    assert!(entry.iter().any(|e| e.name == b"s" && e.kind == 12));
    // A rename keeps the inode that finds the socket.
    fs.rename(b"/s", b"/t").unwrap();
    assert_eq!(fs.metadata(b"/t", true).unwrap().inode, made.inode);
    fs.unlink(b"/t", false).unwrap();
}
#[test]
fn rename_without_replacing_and_exchanging() {
    let fs = MemFs::new();
    let a = fs.open(b"/a", 66, 0o644).unwrap();
    a.write(b"abc").unwrap();
    fs.open(b"/b", 66, 0o644).unwrap();
    let size = |p: &[u8]| fs.metadata(p, false).map(|s| s.size);
    assert_eq!(fs.rename_with(b"/a", b"/b", 1), Err(Errno::EEXIST));
    assert_eq!(fs.rename_with(b"/a", b"/c", 2), Err(Errno::ENOENT));
    assert_eq!(fs.rename_with(b"/a", b"/b", 4), Err(Errno::EINVAL));
    assert_eq!(fs.rename_with(b"/a", b"/b", 3), Err(Errno::EINVAL));
    fs.rename_with(b"/a", b"/c", 1).unwrap();
    fs.rename_with(b"/c", b"/b", 2).unwrap();
    assert_eq!((size(b"/b"), size(b"/c")), (Ok(3), Ok(0)));
    // A directory swapped with a file in another directory moves its
    // parent's link.
    fs.mkdir(b"/d", 0o755).unwrap();
    fs.mkdir(b"/d/e", 0o755).unwrap();
    let links = |p: &[u8]| fs.metadata(p, false).unwrap().links;
    let (root, d) = (links(b"/"), links(b"/d"));
    fs.rename_with(b"/c", b"/d/e", 2).unwrap();
    assert_eq!((links(b"/") - root, d - links(b"/d")), (1, 1));
    assert_eq!(fs.metadata(b"/c", false).unwrap().mode & 0o170000, 0o040000);
    // A directory may not swap with one inside it, either way round.
    fs.mkdir(b"/c/f", 0o755).unwrap();
    assert_eq!(fs.rename_with(b"/c", b"/c/f", 2), Err(Errno::EINVAL));
    assert_eq!(fs.rename_with(b"/c/f", b"/c", 2), Err(Errno::EINVAL));
}
#[test]
fn memory_path_finds_a_linked_file_the_guest_reaches() {
    let base = MemFs::new();
    base.mkdir(b"/a", 0o755).unwrap();
    let f = base.open(b"/a/x", 66, 0o644).unwrap();
    let inode = f.stat().unwrap().inode;
    base.link(b"/a/x", b"/b").unwrap();
    // Breadth first: the shorter path, then in name order.
    assert_eq!(base.memory_path(b"/", inode), Some(b"/b".to_vec()));
    assert_eq!(base.memory_path(b"/", 1), Some(b"/".to_vec()));
    assert_eq!(base.memory_path(b"/missing", inode), None);
    base.unlink(b"/b", false).unwrap();
    assert_eq!(base.memory_path(b"/a", inode), Some(b"/a/x".to_vec()));
    // Through the mount table, the in-memory root's files where no mount
    // covers them.
    let mounted = MountedFs::new(base);
    assert_eq!(mounted.memory_path(b"/a", inode), Some(b"/a/x".to_vec()));
    assert_eq!(mounted.memory_path(b"/a/x/y", inode), None);
    assert_eq!(mounted.memory_path(b"/", 99), None);
}
#[test]
fn an_object_file_holds_its_object_until_its_last_name_goes() {
    let fs = MemFs::new();
    let object: Arc<dyn std::any::Any + Send + Sync> = Arc::new(7u32);
    let made = fs
        .make_object(b"/o", 0o640.into(), Arc::clone(&object))
        .unwrap();
    assert_eq!((made.mode, made.size, made.links), (0o100640, 0, 1));
    assert_eq!(
        fs.make_object(b"/o", 0o600.into(), Arc::clone(&object))
            .err(),
        Some(Errno::EEXIST)
    );
    let held = fs.object(b"/o", false).unwrap().unwrap();
    assert!(Arc::ptr_eq(&held, &object));
    drop(held);
    // It opens as a path alone, and nothing else is one.
    assert_eq!(fs.open(b"/o", 0, 0).err(), Some(Errno::EIO));
    assert!(fs.open(b"/o", 0o10000000, 0).is_ok());
    fs.mkdir(b"/d", 0o755).unwrap();
    assert!(fs.object(b"/d", false).unwrap().is_none());
    fs.symlink(b"o", b"/l").unwrap();
    assert!(fs.object(b"/l", true).unwrap().is_some());
    assert!(fs.object(b"/l", false).unwrap().is_none());
    fs.link(b"/o", b"/p").unwrap();
    fs.unlink(b"/o", false).unwrap();
    assert_eq!(Arc::strong_count(&object), 2);
    fs.unlink(b"/p", false).unwrap();
    assert_eq!(Arc::strong_count(&object), 1);
}
mod huge_folios {
    use super::*;
    use crate::contents::Huge;
    fn mounted(huge: Huge, pages: u64) -> MemFs {
        let fs = MemFs::new();
        fs.mark_shmem();
        fs.usage().set_limits(pages, 0);
        fs.usage().set_huge(huge);
        fs
    }
    fn blocks(f: &Arc<dyn FileHandle>) -> u64 {
        f.stat().unwrap().blocks.unwrap()
    }
    #[test]
    fn the_shown_options_give_the_policy() {
        assert_eq!(
            Huge::shown_in(",size=8k,inode64,huge=within_size"),
            Huge::WithinSize
        );
        assert_eq!(Huge::shown_in(",inode64"), Huge::Never);
        assert_eq!(Huge::shown_in(",huge=always,noswap"), Huge::Always);
    }
    #[test]
    fn a_write_takes_a_whole_folio_or_its_page_alone_when_that_does_not_fit() {
        let fs = mounted(Huge::Always, 1024);
        let f = fs.open(b"/a", 66, 0o644).unwrap();
        assert_eq!(f.write(b"x"), Ok(1));
        assert_eq!(blocks(&f), 512 * 8);
        // Its folio's other pages are data, reading zeros.
        assert_eq!(f.seek(0, 4), Ok(1));
        let small = mounted(Huge::Always, 256);
        let g = small.open(b"/a", 66, 0o644).unwrap();
        assert_eq!(g.write(b"x"), Ok(1));
        assert_eq!(blocks(&g), 8);
        // A page next to one the file has takes the largest free extent.
        assert_eq!(g.write_at(2 * 4096, b"y"), Ok(1));
        assert_eq!(blocks(&g), 3 * 8);
        let never = mounted(Huge::Never, 1024);
        let h = never.open(b"/a", 66, 0o644).unwrap();
        assert_eq!(h.write(b"x"), Ok(1));
        assert_eq!(blocks(&h), 8);
    }
    #[test]
    fn within_size_takes_a_folio_the_size_or_the_write_covers() {
        let fs = mounted(Huge::WithinSize, 0);
        let f = fs.open(b"/a", 66, 0o644).unwrap();
        assert_eq!(f.write(b"x"), Ok(1));
        assert_eq!(blocks(&f), 8);
        f.truncate(4 << 20).unwrap();
        assert_eq!(f.write_at(2 << 20, b"x"), Ok(1));
        assert_eq!(blocks(&f), (1 + 512) * 8);
        let g = fs.open(b"/b", 66, 0o644).unwrap();
        assert_eq!(g.write(&[1; 64 << 10]), Ok(64 << 10));
        assert_eq!(blocks(&g), 16 * 8);
    }
    #[test]
    fn a_fault_takes_the_folio_its_mapping_fits_and_advises() {
        let fs = mounted(Huge::Advise, 0);
        let f = fs.open(b"/a", 66, 0o644).unwrap();
        f.truncate(4 << 20).unwrap();
        assert_eq!(f.fault(0, 9, None), Ok(()));
        assert_eq!(blocks(&f), 8);
        assert_eq!(f.fault(2 << 20, 9, Some(true)), Ok(()));
        assert_eq!(blocks(&f), (1 + 512) * 8);
        let always = mounted(Huge::Always, 0);
        let g = always.open(b"/a", 66, 0o644).unwrap();
        g.truncate(4 << 20).unwrap();
        assert_eq!(g.fault(0, 4, None), Ok(()));
        assert_eq!(blocks(&g), 16 * 8);
        assert_eq!(g.fault(2 << 20, 9, Some(false)), Ok(()));
        assert_eq!(blocks(&g), 17 * 8);
    }
    #[test]
    fn a_folio_that_does_not_fit_splits_another_files_past_its_end() {
        let fs = mounted(Huge::Always, 600);
        let f = fs.open(b"/a", 66, 0o644).unwrap();
        assert_eq!(f.write(b"x"), Ok(1));
        assert_eq!(blocks(&f), 512 * 8);
        let g = fs.open(b"/b", 66, 0o644).unwrap();
        assert_eq!(g.write(&[1; 2 << 20]), Ok(2 << 20));
        assert_eq!((blocks(&f), blocks(&g)), (8, 512 * 8));
        // A folio within its file's size stays.
        let h = fs.open(b"/c", 66, 0o644).unwrap();
        assert_eq!(h.write(b"z"), Ok(1));
        assert_eq!(blocks(&h), 8);
    }
    #[test]
    fn fallocate_takes_folios_and_gives_them_back_when_the_range_does_not_fit() {
        let fs = mounted(Huge::Always, 1024);
        let f = fs.open(b"/a", 66, 0o644).unwrap();
        assert_eq!(f.allocate(0, 4096), Ok(()));
        assert_eq!(blocks(&f), 512 * 8);
        let g = fs.open(b"/b", 66, 0o644).unwrap();
        assert_eq!(g.allocate(0, 1024 * 4096), Err(Errno(28)));
        assert_eq!(blocks(&g), 0);
        assert_eq!(g.allocate(0, 1025 * 4096), Err(Errno(28)));
    }
    #[test]
    fn a_page_written_back_or_charged_past_the_size_is_enospc() {
        let fs = mounted(Huge::Never, 1);
        let f = fs.open(b"/a", 66, 0o644).unwrap();
        f.truncate(3 * 4096).unwrap();
        assert_eq!(f.charge(0, 4096), Ok(()));
        assert_eq!(f.charge(4096, 4096), Err(Errno(28)));
        assert_eq!(f.write_back(2 * 4096, b"x"), Err(Errno(28)));
        assert_eq!(f.write_back(0, b"x"), Ok(()));
        assert_eq!(f.fault(4096, 0, None), Err(Errno(28)));
        // Pages that fit only in part are ENOSPC too.
        assert_eq!(f.write_back(0, &[1; 2 * 4096]), Err(Errno(28)));
    }
}
/// A tmpfs directory's size is 40, and 20 more for each name in it
/// (`BOGO_DIRENT_SIZE`), however the names came and went.
#[test]
fn a_directorys_size_counts_its_names() {
    let fs = MemFs::new();
    let size = |p: &[u8]| fs.metadata(p, false).unwrap().size;
    assert_eq!(size(b"/"), 40);
    fs.mkdir(b"/a", 0o755).unwrap();
    fs.mkdir(b"/b", 0o755).unwrap();
    assert_eq!((size(b"/"), size(b"/a")), (80, 40));
    fs.open(b"/a/file", 66, 0o644).unwrap();
    fs.link(b"/a/file", b"/a/a-second-and-longer-name").unwrap();
    fs.symlink(b"/a/file", b"/a/link").unwrap();
    assert_eq!(size(b"/a"), 100);
    // A rename in it, out of it, and onto a name that is there.
    fs.rename(b"/a/link", b"/a/moved").unwrap();
    assert_eq!(size(b"/a"), 100);
    fs.rename(b"/a/moved", b"/b/moved").unwrap();
    assert_eq!((size(b"/a"), size(b"/b")), (80, 60));
    fs.open(b"/b/other", 66, 0o644).unwrap();
    fs.rename(b"/b/other", b"/b/moved").unwrap();
    assert_eq!(size(b"/b"), 60);
    fs.unlink(b"/b/moved", false).unwrap();
    assert_eq!(size(b"/b"), 40);
    // One removed while it is open.
    let open = fs.open(b"/b", 0o200_000, 0).unwrap();
    fs.unlink(b"/b", true).unwrap();
    assert_eq!((open.stat().unwrap().size, size(b"/")), (40, 60));
}
/// The names of a directory take no blocks, whatever its size; a symbolic
/// link takes a page where its target and NUL go past 128 bytes.
#[test]
fn directories_and_short_links_take_no_blocks() {
    let fs = MemFs::new();
    fs.mkdir(b"/d", 0o755).unwrap();
    assert_eq!(fs.metadata(b"/", true).unwrap().blocks, Some(0));
    assert_eq!(fs.metadata(b"/d", true).unwrap().blocks, Some(0));
    for (length, blocks) in [(1, 0), (127, 0), (128, 8)] {
        let path = format!("/l{length}");
        fs.symlink(&vec![b'x'; length], path.as_bytes()).unwrap();
        let link = fs.metadata(path.as_bytes(), false).unwrap();
        assert_eq!((link.size, link.blocks), (length as u64, Some(blocks)));
    }
}
/// A BPF file system's links have no size and no page, however long the
/// target, which still reads whole.
#[test]
fn a_bpf_file_systems_links_have_no_size_or_blocks() {
    let fs = MemFs::new();
    fs.mark_bpf();
    fs.symlink(&[b'x'; 200], b"/l").unwrap();
    let link = fs.metadata(b"/l", false).unwrap();
    assert_eq!((link.size, link.blocks), (0, Some(0)));
    assert_eq!(fs.readlink(b"/l").unwrap(), [b'x'; 200]);
}
/// A BPF file system's directories have no size, whatever is in them.
#[test]
fn a_bpf_file_systems_directories_have_no_size() {
    let fs = MemFs::new();
    fs.mark_bpf();
    fs.mkdir(b"/a", 0o755).unwrap();
    fs.mkdir(b"/a/b", 0o755).unwrap();
    for path in [&b"/"[..], b"/a", b"/a/b"] {
        assert_eq!(fs.metadata(path, false).unwrap().size, 0);
    }
}
/// A tmpfs directory is sought from its start and its position only
/// (`offset_dir_llseek`): it has no end, data or hole.
#[test]
fn a_directory_is_not_sought_from_its_end() {
    let fs = MemFs::new();
    fs.mkdir(b"/a", 0o755).unwrap();
    let dir = fs.open(b"/a", 0o200_000, 0).unwrap();
    assert_eq!(dir.seek(7, 0), Ok(7));
    for whence in [2, 3, 4, 5] {
        assert_eq!(dir.seek(0, whence), Err(Errno::EINVAL), "{whence}");
    }
    assert_eq!(dir.seek(-8, 1), Err(Errno::EINVAL));
    assert_eq!(dir.seek(0, 1), Ok(7));
}
