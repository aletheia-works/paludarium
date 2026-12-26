mod tests {
    use crate::*;

    #[test]
    fn placed_file_is_readable_by_path() {
        let mut fs = MemFs::new();
        fs.add_file(GuestFile::new("/hello", b"\x7fELF".to_vec()))
            .unwrap();
        assert_eq!(&*fs.read_file(b"/hello").unwrap(), b"\x7fELF");
        assert_eq!(
            fs.stat(b"/hello").unwrap(),
            Stat {
                size: 4,
                mode: 0o755
            }
        );
    }

    #[test]
    fn missing_file_is_enoent() {
        let fs = MemFs::new();
        assert_eq!(fs.read_file(b"/nope").unwrap_err(), Errno::ENOENT);
        assert_eq!(fs.read_file(b"relative").unwrap_err(), Errno::ENOENT);
        assert_eq!(fs.read_file(b"").unwrap_err(), Errno::ENOENT);
        assert_eq!(fs.read_file(b"/").unwrap_err(), Errno::EISDIR);
    }

    #[test]
    fn dot_dot_cannot_escape_the_root() {
        assert_eq!(
            normalize_path(b"/../../etc/./passwd").unwrap(),
            b"/etc/passwd"
        );
        assert_eq!(normalize_path(b"//a/b/../c/").unwrap(), b"/a/c");
        assert_eq!(normalize_path(b"/..").unwrap(), b"/");
        let mut fs = MemFs::new();
        fs.add_file(GuestFile::new("/bin/../prog", b"x".to_vec()))
            .unwrap();
        assert!(fs.read_file(b"/../../prog").is_ok());
    }

    #[test]
    fn invalid_paths_are_rejected() {
        assert_eq!(normalize_path(b"/a\0b").unwrap_err(), Errno::EINVAL);
        assert_eq!(
            normalize_path(&[b'a'; PATH_MAX]).unwrap_err(),
            Errno::ENAMETOOLONG
        );
        let mut long = b"/".to_vec();
        long.extend(std::iter::repeat_n(b'x', NAME_MAX + 1));
        assert_eq!(normalize_path(&long).unwrap_err(), Errno::ENAMETOOLONG);
    }

    #[test]
    fn duplicate_or_root_placement_fails() {
        let mut fs = MemFs::new();
        fs.add_file(GuestFile::new("/p", b"1".to_vec())).unwrap();
        assert_eq!(
            fs.add_file(GuestFile::new("/./p", b"2".to_vec())),
            Err(Errno::EEXIST)
        );
        assert_eq!(
            fs.add_file(GuestFile::new("/", b"2".to_vec())),
            Err(Errno::EISDIR)
        );
        assert_eq!(&*fs.read_file(b"/p").unwrap(), b"1");
    }
}
/// The one component that names a place under what covers it.
#[test]
fn a_covered_place_has_a_name_of_its_own() {
    use crate::{covered_name, is_covered, normalize_path, uncovered};
    let name = |rest: &[u8]| [&covered_name(7, b"/m/sub")[..], rest].concat();
    assert!(is_covered(&name(b"")) && is_covered(&name(b"/a")) && !is_covered(b"/\x007/a"));
    assert!(is_covered(&covered_name(7, b"/")));
    let normal = |rest: &[u8]| normalize_path(&name(rest)).unwrap();
    assert_eq!(normal(b"/./a//b/."), name(b"/a/b"));
    assert_eq!(normal(b"/a/b/../c"), name(b"/a/c"));
    // Back at the directory, or above it, a walk is on what covers it.
    assert_eq!(normal(b"/a/.."), b"/m/sub");
    assert_eq!(normal(b"/a/../b"), b"/m/sub/b");
    assert_eq!(normal(b"/.."), b"/m");
    assert_eq!(normal(b"/../../.."), b"/");
    assert_eq!(uncovered(name(b"")), b"/m/sub");
    assert_eq!(uncovered(name(b"/a/")), b"/m/sub/a/");
    // It is as long as the place, not as it is written.
    for (length, fits) in [(4090, true), (4091, false)] {
        let path = name(&[&b"/"[..], &b"a/".repeat(length)[..length - 1]].concat()[..length - 1]);
        assert_eq!(uncovered(path.clone()).len(), 6 + length - 1);
        assert_eq!(normalize_path(&path).is_ok(), fits, "{length}");
    }
    assert_eq!(uncovered(covered_name(7, b"/")), b"/");
    assert_eq!(
        uncovered([&covered_name(7, b"/")[..], b"/a"].concat()),
        b"/a"
    );
    assert_eq!(uncovered(b"/m/\xff".to_vec()), b"/m/\xff");
}
