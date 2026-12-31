//! A last name too long to make (`ENAMETOOLONG`), as `filename_create`
//! finds it when it looks the name up in its directory: after what is wrong
//! on the way there, and before the mount, the permission to write the
//! directory and the file a link is to have a say.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const CWD: u64 = -100i64 as u64;
const IOCTL: u64 = 16;
const CHDIR: u64 = 80;
const MKDIR: u64 = 83;
const RMDIR: u64 = 84;
const LINK: u64 = 86;
const UNLINK: u64 = 87;
const SYMLINK: u64 = 88;
const CHMOD: u64 = 90;
const LCHOWN: u64 = 94;
const SETRESUID: u64 = 117;
const MKNOD: u64 = 133;

const MS_RDONLY_REMOUNT_BIND: u64 = 1 | 32 | 4096;
const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
const FIFO: u64 = 0o010644;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EROFS: i64 = -30;
const ENAMETOOLONG: i64 = -36;
const ELOOP: i64 = -40;

/// `directory` and a name of 256 bytes in it.
fn long_in(directory: &str) -> String {
    format!("{directory}/{}", "x".repeat(256))
}

impl Env {
    /// `mkdir`, `symlink`, `mknod` of a FIFO, `link` of `old` to `new`,
    /// which may take the room of three paths, and an `open` that may make
    /// `new`, which is removed again if it did.
    fn making(&mut self, old: &str, new: &str) -> [i64; 5] {
        let (old, new) = (self.put(0, old), self.put(4, new));
        let opened = match self.call(OPEN, [new, 0o101, 0o644, 0, 0]) {
            fd if fd >= 0 => {
                assert_eq!(self.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
                assert_eq!(self.call(UNLINK, [new, 0, 0, 0, 0]), 0);
                0
            }
            error => error,
        };
        [
            opened,
            self.call(MKDIR, [new, 0o755, 0, 0, 0]),
            self.call(SYMLINK, [old, new, 0, 0, 0]),
            self.call(MKNOD, [new, FIFO, 0, 0, 0]),
            self.call(LINK, [old, new, 0, 0, 0]),
        ]
    }
    fn as_user(&mut self, uid: u64) {
        assert_eq!(self.call(SETRESUID, [uid, uid, 0, 0, 0]), 0);
    }
}

#[test]
fn a_long_name_is_told_before_a_read_only_mount() {
    let mut e = Env::new();
    assert_eq!(
        e.making("/tmp/m/f", &long_in("/tmp/m")),
        [ENAMETOOLONG; 5],
        "writable"
    );
    assert_eq!(e.mount("/tmp/m/in", MS_RDONLY_REMOUNT_BIND), 0);
    assert_eq!(
        e.making("/tmp/m/in/f", &long_in("/tmp/m/in")),
        [ENAMETOOLONG; 5]
    );
    // A name that can be is still refused by the mount, one in use is there.
    assert_eq!(e.making("/tmp/m/in/f", "/tmp/m/in/new"), [EROFS; 5]);
    assert_eq!(e.making("/tmp/m/in/f", "/tmp/m/in/l")[1..], [EEXIST; 4]);
}

#[test]
fn what_is_wrong_on_the_way_comes_before_a_long_name() {
    let mut e = Env::new();
    assert_eq!(e.mount("/tmp/m/in", MS_RDONLY_REMOUNT_BIND), 0);
    for top in ["/tmp/m", "/tmp/m/in"] {
        let (old, file) = (format!("{top}/f"), format!("{top}/f"));
        assert_eq!(
            e.making(&old, &long_in(&format!("{top}/missing"))),
            [ENOENT; 5],
            "{top}"
        );
        assert_eq!(e.making(&old, &long_in(&file)), [ENOTDIR; 5], "{top}");
    }
    // A directory the user may not search hides what is in it.
    assert_eq!(e.on(MKDIR, "/tmp/m/closed", [0o700, 0]), 0);
    assert_eq!(e.on(CHMOD, "/tmp/m", [0o777, 0]), 0);
    e.as_user(1000);
    e.make("/tmp/m/own");
    assert_eq!(
        e.making("/tmp/m/own", &long_in("/tmp/m/closed")),
        [EACCES; 5]
    );
}

/// So it does where the way goes by a symbolic link, a dot or two dots, as
/// the walk of the permissions finds it: `ld` leads to the directory `d`,
/// `none` to nothing, `l` to a file.
#[test]
fn what_is_wrong_past_a_link_or_dots_comes_before_a_long_name() {
    let mut e = Env::new();
    assert_eq!(e.two(SYMLINK, "/proc/self/cwd", "/tmp/m/cwd"), 0);
    assert_eq!(e.on(CHDIR, "/tmp/m/d", [0, 0]), 0);
    for (way, error) in [
        ("/tmp/m/ld/missing", ENOENT),
        ("/tmp/m/ld/g", ENOTDIR),
        ("/tmp/m/ld/../missing", ENOENT),
        ("/tmp/m/ld/../f", ENOTDIR),
        ("/tmp/m/d/../missing", ENOENT),
        ("/tmp/m/d/../f", ENOTDIR),
        ("/tmp/m/d/./missing", ENOENT),
        ("/tmp/m/./missing", ENOENT),
        ("/tmp/m/./f", ENOTDIR),
        ("/tmp/m/none", ENOENT),
        ("/tmp/m/none/missing", ENOENT),
        ("/tmp/m/l", ENOTDIR),
        ("/tmp/m/cwd/missing", ENOENT),
        ("/tmp/m/cwd/../ld/missing", ENOENT),
        // Nothing is wrong on these.
        ("/tmp/m/ld", ENAMETOOLONG),
        ("/tmp/m/d/../d", ENAMETOOLONG),
    ] {
        assert_eq!(e.making("/tmp/m/f", &long_in(way)), [error; 5], "{way}");
    }
}

/// A link on the way, on a mount that follows none, is where the walk stops
/// (`ELOOP`), whatever is past it.
#[test]
fn a_link_that_is_not_followed_comes_before_a_long_name() {
    let mut e = Env::new();
    assert_eq!(e.mount("/tmp/m", 32 | 4096 | 256), 0);
    for way in ["/tmp/m/ld/missing", "/tmp/m/ld"] {
        let made = e.making("/tmp/m/f", &long_in(way));
        assert_eq!(made, [ELOOP; 5], "{way}");
    }
    // With no link on the way, the mount changes nothing.
    assert_eq!(
        e.making("/tmp/m/f", &long_in("/tmp/m/d/../missing")),
        [ENOENT; 5]
    );
}

/// A directory the user may not search, before such a link and past it: the
/// first is told (`EACCES`), the second is not come to.
#[test]
fn a_closed_directory_and_a_link_that_is_not_followed() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/m/closed", [0o700, 0]), 0);
    assert_eq!(e.two(SYMLINK, "../d", "/tmp/m/closed/in"), 0);
    assert_eq!(e.on(MKDIR, "/tmp/m/d/shut", [0o700, 0]), 0);
    assert_eq!(e.on(CHMOD, "/tmp/m", [0o777, 0]), 0);
    assert_eq!(e.mount("/tmp/m", 32 | 4096 | 256), 0);
    e.as_user(1000);
    e.make("/tmp/m/own");
    let rows: Vec<[i64; 5]> = [
        "/tmp/m/closed/in",
        "/tmp/m/closed/in/missing",
        "/tmp/m/ld/shut",
        "/tmp/m/ld/shut/missing",
        "/tmp/m/d/shut",
        "/tmp/m/d/shut/missing",
    ]
    .iter()
    .map(|way| e.making("/tmp/m/own", &long_in(way)))
    .collect();
    // Past the link, the answer was `ENAMETOOLONG` before the walk told of
    // the link.
    let told = [EACCES, EACCES, ELOOP, ELOOP, EACCES, EACCES];
    assert_eq!(rows, told.map(|error| [error; 5]));
}

/// [`Env::making`] by the calls that take a directory to start in.
fn making_at(e: &mut Env, dir: u64, new: &str) -> [i64; 5] {
    let (old, new) = (e.put(0, "/tmp/m/f"), e.put(4, new));
    [
        e.call(257, [dir, new, 0o101, 0o644, 0]),
        e.call(258, [dir, new, 0o755, 0, 0]),
        e.call(266, [old, dir, new, 0, 0]),
        e.call(259, [dir, new, FIFO, 0, 0]),
        e.call(265, [CWD, old, dir, new, 0]),
    ]
}

/// `/tmp/m/d` with the directories `sub` and `other`, open and the working
/// directory.
fn held() -> (Env, u64) {
    let mut e = Env::new();
    for name in ["/tmp/m/d/sub", "/tmp/m/d/other"] {
        assert_eq!(e.on(MKDIR, name, [0o755, 0]), 0);
    }
    let fd = e.on(OPEN, "/tmp/m/d", [0o200_000, 0]) as u64;
    assert_eq!(e.on(CHDIR, "/tmp/m/d", [0, 0]), 0);
    (e, fd)
}

/// Where the walk stopped is told from a directory that is still the one
/// held, by a descriptor or as the working directory.
#[test]
fn where_a_walk_stopped_is_told_from_the_directory_that_is_held() {
    let (mut e, fd) = held();
    for dir in [fd, CWD] {
        for (way, error) in [
            ("./sub/../missing", ENOENT),
            ("./sub/../g", ENOTDIR),
            ("./sub", ENAMETOOLONG),
        ] {
            assert_eq!(making_at(&mut e, dir, &long_in(way)), [error; 5], "{way}");
        }
    }
}

/// From one a mount covers since, the walk goes by the cover and is not
/// asked: the call answers as it did before the walk told, whether the
/// cover lacks the name on the way (`sub`) or has a file by it (`other`).
#[test]
fn where_a_walk_stopped_is_not_told_from_a_covered_directory() {
    let (mut e, fd) = held();
    assert_eq!(e.mount("/tmp/m/d", 0), 0);
    e.make("/tmp/m/d/other");
    // `link` looked its new name up in the cover before, and still does.
    let l = ENAMETOOLONG;
    for dir in [fd, CWD] {
        for (way, link) in [("./sub", ENOENT), ("./other", ENOTDIR)] {
            let made = making_at(&mut e, dir, &long_in(way));
            assert_eq!(made, [l, l, l, l, link], "{way} from {}", dir as i64);
        }
    }
}

/// Nor is it asked from a directory the kernel makes, of which a cover is
/// not told: there too the call answers as it did.
#[test]
fn where_a_walk_stopped_is_not_told_from_a_directory_of_the_kernel() {
    let mut e = Env::new();
    for start in ["/dev", "/proc/self"] {
        let fd = e.on(OPEN, start, [0o200_000, 0]) as u64;
        assert_eq!(e.on(CHDIR, start, [0, 0]), 0);
        let up = if start == "/dev" { ".." } else { "../.." };
        for dir in [fd, CWD] {
            let way = format!("{up}/tmp/m/ld/missing");
            let made = making_at(&mut e, dir, &long_in(&way));
            assert_eq!(made, [ENAMETOOLONG; 5], "{start}");
        }
    }
}

/// A slash after the name is told first by an open that may make the file
/// (`EISDIR`), and a directory is made by a name with one.
#[test]
fn a_slash_after_a_long_name() {
    let mut e = Env::new();
    let long = format!("{}/", long_in("/tmp/m"));
    let [open, mkdir, ..] = e.making("/tmp/m/f", &long);
    assert_eq!((open, mkdir), (EISDIR, ENAMETOOLONG));
}

/// Through a link to a link of `/proc`, the directory is the one the call
/// itself comes to.
#[test]
fn a_long_name_through_a_link_of_proc() {
    let mut e = Env::new();
    assert_eq!(e.two(SYMLINK, "/proc/self/cwd", "/tmp/m/cwd"), 0);
    assert_eq!(e.on(CHDIR, "/tmp/m/d", [0, 0]), 0);
    assert_eq!(e.making("/tmp/m/f", "/tmp/m/cwd/new")[1], 0);
    assert_eq!(e.on(RMDIR, "/tmp/m/d/new", [0, 0]), 0);
    assert_eq!(
        e.making("/tmp/m/f", &long_in("/tmp/m/cwd")),
        [ENAMETOOLONG; 5]
    );
}

#[test]
fn a_long_name_is_told_before_the_directory_may_not_be_written() {
    let mut e = Env::new();
    e.make("/tmp/m/own");
    assert_eq!(e.on(LCHOWN, "/tmp/m/own", [1000, 1000]), 0);
    e.as_user(1000);
    // `/tmp/m/d` is root's, which others may search and not write.
    assert_eq!(e.making("/tmp/m/own", "/tmp/m/d/new"), [EACCES; 5]);
    assert_eq!(
        e.making("/tmp/m/own", &long_in("/tmp/m/d")),
        [ENAMETOOLONG; 5]
    );
}

#[test]
fn a_long_name_is_told_before_a_file_that_may_not_change() {
    let mut e = Env::new();
    let fd = e.on(OPEN, "/tmp/m/f", [0, 0]);
    assert!(fd >= 0, "{fd}");
    // FS_IMMUTABLE_FL.
    let flags = e.put(8, "");
    e.m.write(GuestAddr(flags), &0x10_u64.to_le_bytes())
        .unwrap();
    assert_eq!(e.call(IOCTL, [fd as u64, FS_IOC_SETFLAGS, flags, 0, 0]), 0);
    assert_eq!(e.two(LINK, "/tmp/m/f", "/tmp/m/new"), EPERM);
    let (old, new) = (e.put(0, "/tmp/m/f"), e.put(4, &long_in("/tmp/m")));
    assert_eq!(e.call(LINK, [old, new, 0, 0, 0]), ENAMETOOLONG);
}
