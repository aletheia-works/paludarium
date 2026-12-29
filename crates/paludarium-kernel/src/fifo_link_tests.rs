//! How many names a FIFO's descriptors tell of. The expected results are Linux
//! 7.4's.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;

const OPEN: u64 = 2;
const RENAME: u64 = 82;
const MKDIR: u64 = 83;
const LINK: u64 = 86;
const UNLINK: u64 = 87;
const MKNOD: u64 = 133;
const LINKAT: u64 = 265;
const O_PATH: u64 = 0o10000000;
const AT_FDCWD: u64 = -100i64 as u64;
const AT_SYMLINK_FOLLOW: u64 = 0x400;

/// Each way the FIFO is open tells of the names it has now, none in the end,
/// and one with none is given no other.
#[test]
fn an_open_fifo_tells_how_many_names_it_has() {
    for folder in ["/tmp/a", "/tmp/m", "/dev/shm", "/dev", "/tmp/dev"] {
        let mut e = Env::new();
        if folder == "/tmp/m" {
            assert_eq!(e.mount(folder, 0), 0);
        } else if folder == "/tmp/dev" {
            assert_eq!(e.on(MKDIR, folder, [0o755, 0]), 0);
            assert_eq!(e.bind("/dev", folder), 0);
        } else if folder == "/tmp/a" {
            assert_eq!(e.on(MKDIR, folder, [0o755, 0]), 0);
        }
        let at = |name: &str| format!("{folder}/{name}");
        assert_eq!(e.on(MKDIR, &at("d"), [0o755, 0]), 0);
        for name in ["p", "over"] {
            assert_eq!(e.on(MKNOD, &at(name), [0o010644, 0]), 0);
        }
        // To read and write, for its path alone, and again by a link.
        let first = e.on(OPEN, &at("p"), [2, 0]);
        let link = format!("/proc/self/fd/{first}");
        let fds = [
            first,
            e.on(OPEN, &at("p"), [O_PATH, 0]),
            e.on(OPEN, &link, [2, 0]),
        ];
        let mut told = Vec::new();
        let mut tell = |e: &mut Env| {
            told.push(fds.map(|fd| {
                let fd = u64::try_from(fd).unwrap();
                e.k.files.descriptor(fd).unwrap().file.stat().unwrap().links
            }));
        };
        let two = |e: &mut Env, call: u64, from: &str, to: &str| {
            let (from, to) = (e.put(0, &at(from)), e.put(2, &at(to)));
            assert_eq!(e.call(call, [from, to, 0, 0, 0]), 0, "{folder}");
        };
        tell(&mut e);
        two(&mut e, LINK, "p", "q");
        tell(&mut e);
        two(&mut e, LINK, "q", "d/r");
        tell(&mut e);
        assert_eq!(e.on(UNLINK, &at("p"), [0, 0]), 0);
        tell(&mut e);
        two(&mut e, RENAME, "q", "s");
        tell(&mut e);
        // Another FIFO takes the place of one of its names.
        two(&mut e, RENAME, "over", "s");
        tell(&mut e);
        assert_eq!(e.on(UNLINK, &at("d/r"), [0, 0]), 0);
        tell(&mut e);
        let (from, to) = (e.put(0, &link), e.put(2, &at("t")));
        let linked = e.call(LINKAT, [AT_FDCWD, from, AT_FDCWD, to, AT_SYMLINK_FOLLOW]);
        assert_eq!(linked, -2, "{folder}");
        assert_eq!(told, [1, 2, 3, 2, 2, 1, 0].map(|n| [n; 3]), "{folder}");
    }
}

/// The names are those of the FIFO that was opened, whatever its path leads to
/// by the time its descriptor is made.
#[test]
fn a_fifo_whose_name_went_to_another_file_tells_its_own_names() {
    let mut e = Env::new();
    assert_eq!(e.mount("/tmp/m", 0), 0);
    let at = |name: &str| format!("/tmp/m/{name}");
    for name in ["p", "over"] {
        assert_eq!(e.on(MKNOD, &at(name), [0o010644, 0]), 0);
    }
    for (from, to) in [("p", "q"), ("over", "2"), ("over", "3"), ("over", "4")] {
        assert_eq!(e.two(LINK, &at(from), &at(to)), 0);
    }
    let path = paludarium_vfs::Route::from_root(at("p"));
    let fs = e.k.files.fs().at(&path);
    let (opened, on) = fs.metadata_on(&path, true).unwrap();
    let opened = (on, opened.inode);
    let links = || crate::page_cache::InUse::of_fifo(&*fs, &path, opened).links();
    assert_eq!(links(), Some(2));
    assert_eq!(e.two(RENAME, &at("over"), &at("p")), 0);
    assert_eq!(fs.metadata(&path, true).unwrap().links, 4);
    assert_eq!(links(), Some(1));
    assert_eq!(e.on(UNLINK, &at("q"), [0, 0]), 0);
    assert_eq!(links(), None);
}

/// Nor is a file of the same number on another file system that has the place
/// by then.
#[test]
fn a_fifo_whose_file_system_went_tells_nothing_of_the_one_there() {
    for first in ["p", "d"] {
        let mut e = Env::new();
        assert_eq!(e.mount("/tmp/m", 0), 0);
        // Its first file is the first of the other one.
        for name in [first, "p"] {
            if name == "d" {
                assert_eq!(e.on(MKDIR, "/tmp/m/d", [0o755, 0]), 0);
            } else {
                e.on(MKNOD, "/tmp/m/p", [0o010644, 0]);
            }
        }
        assert_eq!(e.two(LINK, "/tmp/m/p", "/tmp/m/q"), 0);
        assert_eq!(e.mount("/tmp/m", 0), 0);
        assert_eq!(e.on(MKNOD, "/tmp/m/p", [0o010644, 0]), 0);
        let path = paludarium_vfs::Route::from_root(b"/tmp/m/p".to_vec());
        let fs = e.k.files.fs().at(&path);
        let (opened, on) = fs.metadata_on(&path, true).unwrap();
        let links = || crate::page_cache::InUse::of_fifo(&*fs, &path, (on, opened.inode)).links();
        assert_eq!(links(), Some(1));
        assert_eq!(e.on(166, "/tmp/m", [2, 0]), 0); // umount2, MNT_DETACH
        assert_eq!(links(), None, "{first}");
    }
}

/// One of a folder of the host's tells of one name (`limitations.md`).
#[cfg(target_os = "linux")]
#[test]
fn an_open_fifo_of_a_host_folder_tells_of_one_name() {
    let (mut e, _folder) = crate::own_mount_tests::start_up("fifo-links");
    assert_eq!(e.on(MKNOD, "/data/p", [0o010644, 0]), 0);
    let fd = u64::try_from(e.on(OPEN, "/data/p", [2, 0])).unwrap();
    assert_eq!(e.two(LINK, "/data/p", "/data/q"), 0);
    let told = e.k.files.descriptor(fd).unwrap().file.stat().unwrap();
    assert_eq!(told.links, 1);
}
