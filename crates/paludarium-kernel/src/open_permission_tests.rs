//! What an open of the kernel's files in `/dev` and `/proc` asks before it
//! opens them: the file's own permission, no directory to write, and a
//! read-only mount after the permission. The differential case
//! `kernel_opens` compares the same with Linux.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const DATA: u64 = 0x60_0000;
const OPEN: u64 = 2;
const IOCTL: u64 = 16;
const MKDIR: u64 = 83;
const SYMLINK: u64 = 88;
const CHMOD: u64 = 90;
const CHOWN: u64 = 92;
const MOUNT: u64 = 165;
const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const TIOCSPTLCK: u64 = 0x4004_5431;

const RDONLY: u64 = 0o400;
const WRONLY: u64 = 0o401;
const RDWR: u64 = 0o402;
const TRUNC: u64 = 0o1000;
const O_PATH: u64 = 0o10_000_000;
const DIRECTORY: u64 = 0o200_000;
const NOFOLLOW: u64 = 0o400_000;

const EIO: i64 = -5;
const EACCES: i64 = -13;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EROFS: i64 = -30;
const ELOOP: i64 = -40;

/// Opens `path` as user and group 1000 without capabilities.
fn as_user(e: &mut Env, path: &str, flags: u64) -> i64 {
    let root = e.t.state.credentials.clone();
    e.t.state.credentials.fsuid = 1000;
    e.t.state.credentials.fsgid = 1000;
    e.t.state.credentials.groups = Vec::new();
    e.t.state.credentials.effective = 0;
    let opened = e.open(path, flags);
    e.t.state.credentials = root;
    opened
}
fn remount(e: &mut Env, at: &str, flags: u64) {
    let at = e.put(1, at);
    assert_eq!(e.call(MOUNT, [0, at, 0, MS_REMOUNT | flags, 0]), 0);
}

#[test]
fn a_terminal_opens_for_whom_its_mode_lets() {
    let mut e = Env::new();
    let master = e.on(OPEN, "/dev/ptmx", [RDWR, 0]);
    assert!(master >= 0);
    let slave = "/dev/pts/0";
    // Its permission comes before the lock.
    assert_eq!(as_user(&mut e, slave, RDWR), EACCES);
    assert_eq!(e.open(slave, RDWR), EIO);
    e.m.write(GuestAddr(DATA + 0x5000), &[0; 4]).unwrap();
    let unlock = [master as u64, TIOCSPTLCK, DATA + 0x5000, 0, 0];
    assert_eq!(e.call(IOCTL, unlock), 0);
    // 0620, root's and the group `tty`'s: root opens it whatever it is.
    for (mode, uid, gid, read, write) in [
        (0o620, 0, 5, EACCES, EACCES),
        (0o622, 0, 5, EACCES, 0),
        (0o604, 0, 5, 0, EACCES),
        (0o620, 0, 1000, EACCES, 0),
        (0o606, 0, 1000, EACCES, EACCES),
        (0o400, 1000, 5, 0, EACCES),
        (0o600, 1000, 5, 0, 0),
    ] {
        assert_eq!(e.on(CHMOD, slave, [mode, 0]), 0);
        assert_eq!(e.on(CHOWN, slave, [uid, gid]), 0);
        let both = read.min(write);
        for (flags, want) in [
            (RDONLY, read),
            (WRONLY, write),
            (RDWR, both),
            (RDONLY | TRUNC, both),
            (O_PATH, 0),
        ] {
            let label = format!("{mode:o} {uid}:{gid} {flags:o}");
            assert_eq!(as_user(&mut e, slave, flags), want, "{label}");
            assert_eq!(e.open(slave, flags), 0, "{label}");
        }
    }
}

#[test]
fn no_directory_of_the_kernels_opens_to_write() {
    let mut e = Env::new();
    for path in [
        "/proc",
        "/proc/self",
        "/proc/1",
        "/proc/self/fd",
        "/proc/self/fdinfo",
        "/proc/self/task",
        "/proc/sys/kernel",
        "/dev",
        "/dev/fd",
        "/dev/pts",
    ] {
        for flags in [WRONLY, RDWR, RDONLY | TRUNC] {
            assert_eq!(e.open(path, flags), EISDIR, "{path} {flags:o}");
        }
        for flags in [RDONLY, O_PATH, O_PATH | RDWR] {
            assert_eq!(e.open(path, flags), 0, "{path} {flags:o}");
        }
    }
}

/// A file's permission is asked before its read-only mount, but after its
/// read-only superblock, and after the mount by an open that cuts it.
#[test]
fn a_read_only_mount_refuses_whom_the_file_lets_write() {
    // No write bit, root's alone to write, and a setting nobody writes.
    let files = ["/proc/uptime", "/proc/self/comm", "/proc/sys/kernel/ostype"];
    let by_root = [0, 0, EACCES];
    let mut e = Env::new();
    for (path, root) in files.into_iter().zip(by_root) {
        for flags in [WRONLY, WRONLY | TRUNC] {
            assert_eq!(e.open(path, flags), root, "{path} {flags:o}");
            assert_eq!(as_user(&mut e, path, flags), EACCES, "{path} {flags:o}");
        }
    }
    remount(&mut e, "/proc", MS_BIND | MS_RDONLY);
    for (path, root) in files.into_iter().zip([EROFS, EROFS, EACCES]) {
        assert_eq!(e.open(path, WRONLY), root, "{path}");
        assert_eq!(as_user(&mut e, path, WRONLY), EACCES, "{path}");
        assert_eq!(e.open(path, WRONLY | TRUNC), EROFS, "{path}");
        assert_eq!(as_user(&mut e, path, WRONLY | TRUNC), EROFS, "{path}");
    }
    remount(&mut e, "/proc", MS_BIND);
    assert_eq!(e.on(MKDIR, "/tmp/p", [0o755, 0]), 0);
    let (at, kind) = (e.put(1, "/tmp/p"), e.put(2, "proc"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    remount(&mut e, "/tmp/p", MS_RDONLY);
    for path in files {
        let path = path.replacen("/proc", "/tmp/p", 1);
        assert_eq!(e.open(&path, WRONLY), EROFS, "{path}");
        assert_eq!(as_user(&mut e, &path, WRONLY), EROFS, "{path}");
    }
}

/// A link that may not be followed, and a file that is no directory, come
/// before the permission and the mount.
#[test]
fn a_link_and_a_file_that_is_no_directory_come_first() {
    let mut e = Env::new();
    for how in [MS_BIND, MS_BIND | MS_RDONLY, MS_RDONLY] {
        remount(&mut e, "/proc", how);
        for flags in [WRONLY, RDWR, RDONLY | TRUNC, RDWR | TRUNC] {
            for (path, more, want) in [
                ("/proc/mounts", NOFOLLOW, ELOOP),
                ("/proc/self", NOFOLLOW, ELOOP),
                ("/proc/mounts", DIRECTORY, ENOTDIR),
                ("/proc/uptime", DIRECTORY, ENOTDIR),
                ("/proc/self/comm", DIRECTORY, ENOTDIR),
                ("/proc/sys/kernel/ostype", DIRECTORY, ENOTDIR),
            ] {
                let label = format!("{how} {path} {:o}", flags | more);
                assert_eq!(e.open(path, flags | more), want, "{label}");
                assert_eq!(as_user(&mut e, path, flags | more), want, "{label}");
            }
        }
    }
}

/// A symbolic link elsewhere, to the file or to its directory, opens to
/// write as the file's own path does.
#[test]
fn a_link_to_a_file_of_proc_opens_to_write_as_its_path_does() {
    let mut e = Env::new();
    let files = [
        ("/proc", "uptime"),
        ("/proc/self", "comm"),
        ("/proc/sys/kernel", "ostype"),
        ("/proc/sys/kernel", "domainname"),
    ];
    for (n, (dir, name)) in files.into_iter().enumerate() {
        assert_eq!(e.two(SYMLINK, dir, &format!("/tmp/d{n}")), 0);
        let to = format!("{dir}/{name}");
        assert_eq!(e.two(SYMLINK, &to, &format!("/tmp/n{n}")), 0);
    }
    for how in [MS_BIND, MS_BIND | MS_RDONLY, MS_RDONLY] {
        remount(&mut e, "/proc", how);
        for (n, (dir, name)) in files.into_iter().enumerate() {
            for flags in [WRONLY, RDWR, RDONLY | TRUNC, RDWR | TRUNC, RDONLY] {
                let path = format!("{dir}/{name}");
                let (root, user) = (e.open(&path, flags), as_user(&mut e, &path, flags));
                for link in [format!("/tmp/d{n}/{name}"), format!("/tmp/n{n}")] {
                    let label = format!("{how} {link} to {path} {flags:o}");
                    assert_eq!(e.open(&link, flags), root, "{label}");
                    assert_eq!(as_user(&mut e, &link, flags), user, "{label}");
                }
            }
        }
    }
}
/// A new file by a link that leaves `/proc` again goes where `..` leads from
/// the directory the kernel's own link is at, whether or not the root's file
/// system has mounts and directories of its own there.
#[test]
fn a_new_file_through_a_link_of_proc_and_up_is_beside_its_target() {
    const CHDIR: u64 = 80;
    const CREAT: u64 = 0o100;
    for mounted in [false, true] {
        let mut e = Env::new();
        for dir in ["/tmp/work", "/tmp/work/b", "/tmp/bound"] {
            assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        }
        if mounted {
            let at = e.put(1, "/tmp/bound");
            let source = e.put(2, "/tmp/work");
            assert_eq!(e.call(MOUNT, [source, at, 0, MS_BIND, 0]), 0);
        }
        assert_eq!(e.on(CHDIR, "/tmp/work/b", [0, 0]), 0);
        assert_eq!(e.two(SYMLINK, "/proc/self/cwd/..", "/tmp/up"), 0);
        assert!(e.open("/tmp/up/new", RDWR | CREAT) >= 0, "{mounted}");
        assert!(e.open("/tmp/work/new", RDONLY) >= 0, "{mounted}");
        assert!(e.open("/tmp/up/new", RDWR | CREAT) >= 0, "{mounted}");
        assert_eq!(e.open("/proc/self/new", RDWR | CREAT), -2, "{mounted}");
    }
}
/// The same out of a proc file system mounted on `/proc`, whose own names
/// are not where its links lead: `..` goes up from the working directory.
#[test]
fn a_new_file_far_up_a_link_of_a_mounted_proc_is_above_its_target() {
    const CHDIR: u64 = 80;
    const CREAT: u64 = 0o100;
    let mut e = Env::new();
    for dir in ["/tmp/work", "/tmp/work/b", "/tmp/work/b/c"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    let (kind, at) = (e.put(1, "proc"), e.put(2, "/proc"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    assert_eq!(e.on(CHDIR, "/tmp/work/b/c", [0, 0]), 0);
    assert_eq!(e.two(SYMLINK, "/proc/self/cwd/../../..", "/tmp/up"), 0);
    assert!(e.open("/tmp/up/new", RDWR | CREAT) >= 0);
    assert!(e.open("/tmp/new", RDONLY) >= 0);
    assert_eq!(e.open("/new", RDONLY), -2);
}
/// An open that may make the file does not go on from a name that a link's
/// text has a slash after: neither a closed directory nor a link there that
/// `fs.protected_symlinks` refuses is asked, as they are without the slash.
#[test]
fn a_slash_after_a_link_s_text_stops_an_open_that_makes_the_file() {
    const CREAT: u64 = 0o100;
    const EISDIR: i64 = -21;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/closed", [0o700, 0]), 0);
    assert_eq!(e.on(MKDIR, "/tmp/sticky", [0, 0]), 0);
    assert_eq!(e.on(CHMOD, "/tmp/sticky", [0o1777, 0]), 0);
    assert_eq!(e.on(CHOWN, "/tmp/sticky", [7, 7]), 0);
    let protected = &e.k.processes.sysctls.protected_symlinks;
    protected.store(1, std::sync::atomic::Ordering::Relaxed);
    for (n, (inner, to)) in [("/tmp/in", "/tmp/closed/x"), ("/tmp/sticky/in", "/tmp/x")]
        .into_iter()
        .enumerate()
    {
        assert_eq!(e.two(SYMLINK, to, inner), 0);
        for (slashes, error) in [("", EACCES), ("/", EISDIR), ("//", EISDIR)] {
            let link = format!("/tmp/s{n}{}", slashes.len());
            assert_eq!(e.two(SYMLINK, &format!("{inner}{slashes}"), &link), 0);
            let made = as_user(&mut e, &link, RDWR | CREAT);
            assert_eq!(made, error, "{inner}{slashes}");
            assert_eq!(as_user(&mut e, &link, RDONLY), EACCES, "{inner}{slashes}");
        }
    }
}
/// The same of a name in `/proc`, a link there itself: what it leads to, or that
/// it is not there, is not looked at. A directory before it is.
#[test]
fn a_slash_after_a_name_of_proc_stops_an_open_that_makes_the_file() {
    const CREAT: u64 = 0o100;
    const EISDIR: i64 = -21;
    let mut e = Env::new();
    let file = e.on(OPEN, "/tmp/file", [CREAT | RDWR, 0o666]);
    assert_eq!(e.on(CHMOD, "/tmp/file", [0o666, 0]), 0);
    assert_eq!(e.on(MKDIR, "/tmp/closed", [0o700, 0]), 0);
    let open = e.on(OPEN, "/tmp", [DIRECTORY, 0]);
    let closed = e.on(OPEN, "/tmp/closed", [DIRECTORY, 0]);
    let proc = "/proc/self/fd";
    for (n, (to, makes, opens)) in [
        (format!("{proc}/{file}"), EISDIR, ENOTDIR),
        (format!("{proc}/99"), EISDIR, -2),
        (format!("{proc}/{open}/none"), EISDIR, -2),
        (format!("{proc}/{open}/file"), EISDIR, ENOTDIR),
        (format!("{proc}/{closed}/none"), EACCES, EACCES),
        (format!("{proc}/{file}/none"), ENOTDIR, ENOTDIR),
    ]
    .into_iter()
    .enumerate()
    {
        let link = format!("/tmp/s{n}");
        assert_eq!(e.two(SYMLINK, &format!("{to}/"), &link), 0);
        assert_eq!(as_user(&mut e, &link, RDWR | CREAT), makes, "{to}");
        assert_eq!(as_user(&mut e, &link, RDONLY), opens, "{to}");
    }
}
/// What is at the end of a path, or the error of the way there.
#[derive(Clone, Copy, PartialEq)]
enum End {
    File,
    Directory,
    Nothing,
    Way(i64),
}
/// What an open with `flags` gives by the text `to`, itself or in a link that is
/// opened with or without a slash: the rule that the differential case
/// `by_proc_links_dots_more` compares with Linux. None for a file it would make.
fn opened_by(
    end: End,
    flags: u64,
    (link, slash, after): (bool, bool, bool),
    magic: bool,
) -> Option<i64> {
    const CREAT: u64 = 0o100;
    const EXCL: u64 = 0o200;
    let creates = flags & CREAT != 0;
    if link && after && creates {
        return Some(EISDIR);
    }
    if link && flags & EXCL != 0 {
        return Some(-17);
    }
    if link && flags & NOFOLLOW != 0 {
        return Some(ELOOP);
    }
    let slash = slash || after;
    Some(match end {
        End::Way(error) => error,
        _ if creates && slash => EISDIR,
        // The last link of `/proc` itself, or that it is not there.
        End::Nothing if creates => return magic.then_some(-2),
        End::Nothing => -2,
        _ if flags & EXCL != 0 => -17,
        _ if magic && flags & NOFOLLOW != 0 => ELOOP,
        End::Directory if creates => EISDIR,
        End::File if slash => ENOTDIR,
        End::File | End::Directory => 0,
    })
}
/// Every open that may make the file or not, by a path with a slash at its end
/// or without, itself or in a link or a chain of them, to a file, a directory or
/// nothing, there or past a link of `/proc` or of one mounted at another place,
/// for root and for a user who may not search the way.
#[test]
fn a_slash_is_told_of_alike_by_every_way_of_an_open() {
    const CREAT: u64 = 0o100;
    const EXCL: u64 = 0o200;
    let mut e = Env::new();
    for (dir, mode) in [("dir", 0o755), ("closed", 0o700), ("proc", 0o755)] {
        assert_eq!(e.on(MKDIR, &format!("/tmp/{dir}"), [mode, 0]), 0);
    }
    for file in ["/tmp/file", "/tmp/dir/file", "/tmp/closed/file"] {
        assert!(e.on(OPEN, file, [CREAT, 0o666]) >= 0);
        assert_eq!(e.on(CHMOD, file, [0o666, 0]), 0);
    }
    let (from, at) = (e.put(1, "/proc"), e.put(2, "/tmp/proc"));
    assert_eq!(e.call(MOUNT, [from, at, 0, MS_BIND, 0]), 0);
    let file = e.on(OPEN, "/tmp/file", [RDWR, 0]);
    let dir = e.on(OPEN, "/tmp/dir", [DIRECTORY, 0]);
    let closed = e.on(OPEN, "/tmp/closed", [DIRECTORY, 0]);
    let mut wrong = Vec::new();
    let mut rows = 0;
    for user in [false, true] {
        let way = |end| if user { End::Way(EACCES) } else { end };
        let mut ends = vec![
            ("/tmp/file".to_owned(), End::File, false),
            ("/tmp/dir".to_owned(), End::Directory, false),
            ("/tmp/none".to_owned(), End::Nothing, false),
            ("/tmp/none/x".to_owned(), End::Way(-2), false),
            ("/tmp/file/x".to_owned(), End::Way(ENOTDIR), false),
            ("/tmp/closed/file".to_owned(), way(End::File), false),
            ("/tmp/closed/none".to_owned(), way(End::Nothing), false),
        ];
        for proc in ["/proc", "/tmp/proc"] {
            let fd = format!("{proc}/self/fd");
            ends.extend([
                (format!("{proc}/version"), End::File, false),
                (format!("{proc}/version/x"), End::Way(ENOTDIR), false),
                (format!("{proc}/self/fdinfo"), End::Directory, false),
                (format!("{fd}/{file}"), End::File, true),
                (format!("{fd}/{dir}"), End::Directory, true),
                (format!("{fd}/99"), End::Nothing, true),
                (format!("{fd}/{file}/x"), End::Way(ENOTDIR), false),
                (format!("{fd}/{dir}/file"), End::File, false),
                (format!("{fd}/{dir}/none"), End::Nothing, false),
                (format!("{fd}/{closed}/file"), way(End::File), false),
                (format!("{fd}/{closed}/none"), way(End::Nothing), false),
            ]);
        }
        for (to, end, magic) in ends {
            for slashes in ["", "/", "//"] {
                let to = format!("{to}{slashes}");
                assert_eq!(e.two(SYMLINK, &to, "/tmp/link"), 0);
                assert_eq!(e.two(SYMLINK, "link", "/tmp/chain"), 0);
                for name in [&to, "/tmp/link", "/tmp/chain", "/tmp/link/", "/tmp/chain//"] {
                    let link = name != to;
                    let shape = (link, !slashes.is_empty(), link && name.ends_with('/'));
                    for flags in [0, CREAT, CREAT | EXCL, CREAT | NOFOLLOW] {
                        let Some(right) = opened_by(end, flags, shape, magic) else {
                            continue;
                        };
                        let got = if user {
                            as_user(&mut e, name, 0o400 | flags)
                        } else {
                            e.open(name, 0o400 | flags)
                        };
                        rows += 1;
                        // By a mount of `/proc` at another place other errors differ
                        // too, as limitations.md says: none opens what is denied.
                        if to.starts_with("/tmp/proc/") && (right != EACCES || got < 0) {
                            continue;
                        }
                        if got.min(0) != right {
                            let who = if user { "user" } else { "root" };
                            wrong
                                .push(format!("{who} {name} ({to}) {flags:o}: {got}, not {right}"));
                        }
                    }
                }
                for link in ["/tmp/link", "/tmp/chain"] {
                    assert_eq!(e.on(87, link, [0, 0]), 0);
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {rows}\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
/// An `openat2` that takes a regular file alone (`OPENAT2_REGULAR`) and may
/// make it is told of a slash after its name, or its link's, as any other that
/// may: `EISDIR`, before what is there.
#[test]
fn a_slash_is_told_of_before_the_kind_of_the_file() {
    const CREAT: u64 = 0o100;
    const REGULAR: u64 = 1 << 32;
    let mut e = Env::new();
    assert!(e.on(OPEN, "/tmp/file", [CREAT, 0o666]) >= 0);
    assert_eq!(e.on(MKDIR, "/tmp/closed", [0o700, 0]), 0);
    assert_eq!(e.on(MKDIR, "/tmp/dir", [0o755, 0]), 0);
    for (to, link) in [
        ("file", "/tmp/plain"),
        ("file/", "/tmp/slashed"),
        ("dir/", "/tmp/to-dir"),
        ("closed/x", "/tmp/in"),
        ("in/", "/tmp/to-in"),
        ("/proc/uptime/", "/tmp/made"),
    ] {
        assert_eq!(e.two(SYMLINK, to, link), 0);
    }
    let root = e.t.state.credentials.clone();
    let mut wrong = Vec::new();
    for user in [0, 1000] {
        if user != 0 {
            let to = root.setresgid(user, user, user).unwrap();
            e.t.state.credentials = to.setresuid(user, user, user).unwrap();
        }
        for (name, makes, opens) in [
            ("/tmp/file/", EISDIR, ENOTDIR),
            ("/tmp/file//", EISDIR, ENOTDIR),
            ("/tmp/plain/", EISDIR, ENOTDIR),
            ("/tmp/slashed", EISDIR, ENOTDIR),
            ("/tmp/slashed/", EISDIR, ENOTDIR),
            ("/tmp/to-dir", EISDIR, -134),
            ("/tmp/in/", EISDIR, if user == 0 { -2 } else { EACCES }),
            ("/tmp/to-in", EISDIR, if user == 0 { -2 } else { EACCES }),
            ("/tmp/made", EISDIR, ENOTDIR),
            ("/tmp/none/", EISDIR, -2),
        ] {
            for (flags, expected) in [(CREAT, makes), (0, opens)] {
                for resolve in [0, 2] {
                    let at = e.put(1, name);
                    let how: Vec<u8> = [REGULAR | flags, 0, resolve]
                        .iter()
                        .flat_map(|word: &u64| word.to_le_bytes())
                        .collect();
                    e.m.write(GuestAddr(DATA + 0x4000), &how).unwrap();
                    let got = e.call(437, [-100_i64 as u64, at, DATA + 0x4000, 24, 0]);
                    if got != expected {
                        wrong.push(format!(
                            "{user} {name} {flags:o} {resolve}: {got}, not {expected}"
                        ));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
/// `O_TMPFILE` with `O_NOFOLLOW` of a link is `ENOTDIR`, wherever it leads; a
/// slash after the link goes on from it.
#[test]
fn an_unnamed_file_is_made_past_no_last_link_with_o_nofollow() {
    const TMPFILE: u64 = 0o20_200_001;
    const EOPNOTSUPP: i64 = -95;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/dir", [0o755, 0]), 0);
    let mut wrong = Vec::new();
    for (to, slashed) in [
        ("/tmp/dir", 0),
        ("/tmp/dir/", 0),
        ("/proc", EOPNOTSUPP),
        ("/proc/", EOPNOTSUPP),
        ("/proc/self/fd", EOPNOTSUPP),
        ("/dev/pts", EOPNOTSUPP),
        ("/proc/uptime", ENOTDIR),
        ("/tmp/none", -2),
    ] {
        assert_eq!(e.two(SYMLINK, to, "/tmp/link"), 0);
        for (name, expected) in [("/tmp/link", ENOTDIR), ("/tmp/link/", slashed)] {
            let got = e.on(OPEN, name, [TMPFILE | NOFOLLOW, 0o600]).min(0);
            if got != expected {
                wrong.push(format!("{name} to {to}: {got}, not {expected}"));
            }
        }
        assert_eq!(e.on(87, "/tmp/link", [0, 0]), 0);
    }
    for name in ["/proc/self/cwd", "/proc/self", "/proc/self/root"] {
        let got = e.on(OPEN, name, [TMPFILE | NOFOLLOW, 0o600]).min(0);
        if got != ENOTDIR {
            wrong.push(format!("{name}: {got}, not {ENOTDIR}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
/// `O_TMPFILE` by a link that leads through one of `/proc` makes no file in a
/// directory behind one the user may not search.
#[test]
fn an_unnamed_file_is_not_made_behind_a_closed_directory() {
    const TMPFILE: u64 = 0o20_200_001;
    let mut e = Env::new();
    for (dir, mode) in [
        ("/tmp/closed", 0o755),
        ("/tmp/closed/dir", 0o777),
        ("/tmp/closed/dir/in", 0o777),
    ] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
        assert_eq!(e.on(CHMOD, dir, [mode, 0]), 0);
    }
    assert_eq!(e.on(CHMOD, "/tmp/closed", [0o700, 0]), 0);
    let fd = e.on(OPEN, "/tmp", [DIRECTORY, 0]);
    assert!(fd >= 0);
    assert_eq!(e.on(80, "/tmp", [0, 0]), 0);
    assert_eq!(e.two(SYMLINK, "/proc/self/cwd", "/tmp/closed/up"), 0);
    let mut wrong = Vec::new();
    for to in [
        format!("/proc/self/fd/{fd}/closed/dir"),
        format!("/proc/self/fd/{fd}/closed/dir/"),
        format!("/proc/self/fd/{fd}/closed/dir/in"),
        format!("/proc/self/fd/{fd}/closed/up/closed/dir"),
        format!("/proc/self/fd/{fd}/closed/up"),
        "/proc/self/cwd/closed/dir".into(),
        "/proc/self/root/tmp/closed/dir".into(),
        "/proc/self/root/tmp/closed/dir/in/..".into(),
        "/proc/thread-self/cwd/closed/dir/.".into(),
    ] {
        assert_eq!(e.two(SYMLINK, &to, "/tmp/link"), 0);
        for name in ["/tmp/link", "/tmp/link/", "/tmp/link/.", &to] {
            // Linux gives `EACCES`, which a link does not give yet.
            let got = as_user(&mut e, name, TMPFILE);
            if got >= 0 {
                wrong.push(format!("{name} to {to}: {got}"));
            }
        }
        assert_eq!(e.on(87, "/tmp/link", [0, 0]), 0);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
/// An open that may make the file, past a descriptor's link and what is after
/// it: the walk goes on from the directory the link leads to, and asks no
/// search of those above it.
#[test]
fn an_open_that_makes_goes_on_from_a_descriptor_s_directory() {
    const CREAT: u64 = 0o100;
    const EXCL: u64 = 0o200;
    const ENOENT: i64 = -2;
    const EEXIST: i64 = -17;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/closed", [0o755, 0]), 0);
    assert_eq!(e.on(MKDIR, "/tmp/closed/dir", [0o755, 0]), 0);
    let dir = e.on(OPEN, "/tmp/closed/dir", [DIRECTORY, 0]);
    let file = e.on(OPEN, "/tmp/closed/file", [CREAT, 0o666]);
    assert!(dir >= 0 && file >= 0);
    assert_eq!(e.on(CHMOD, "/tmp/closed/file", [0o666, 0]), 0);
    assert_eq!(e.on(CHMOD, "/tmp/closed", [0o700, 0]), 0);
    let root = e.t.state.credentials.clone();
    let mut wrong = Vec::new();
    for user in [0, 1000] {
        for (what, fd) in [("directory", dir), ("file", file), ("none", 99)] {
            for end in ["/.", "/./", "/.//", "//", "/", "/..", "/../"] {
                let dotted = end.contains('.');
                let to = format!("/proc/self/fd/{fd}{end}");
                assert_eq!(e.two(SYMLINK, &to, "/tmp/link"), 0);
                assert_eq!(e.two(SYMLINK, "link", "/tmp/chain"), 0);
                if user != 0 {
                    let to = root.setresgid(user, user, user).unwrap();
                    e.t.state.credentials = to.setresuid(user, user, user).unwrap();
                }
                for (name, link) in [(&*to, false), ("/tmp/link", true), ("/tmp/chain", true)] {
                    let up = user != 0 && end.contains("..");
                    let found = match what {
                        // The directory above is closed to the user.
                        "directory" if up => EACCES,
                        "directory" => 0,
                        "file" => ENOTDIR,
                        _ => ENOENT,
                    };
                    // By a link this opens it still, as limitations.md says.
                    let open = !(link && up && what == "directory");
                    let made = match (dotted, what) {
                        (true, "file" | "none") => found,
                        _ => EISDIR,
                    };
                    let alone = match (link, dotted, what) {
                        (true, ..) | (_, true, "directory") => EEXIST,
                        _ => made,
                    };
                    for (flags, expected) in [(0, found), (CREAT, made), (CREAT | EXCL, alone)] {
                        let got = e.on(OPEN, name, [flags, 0o600]).min(0);
                        if got != expected && (flags != 0 || open) {
                            wrong.push(format!(
                                "{user} {what} {end} {name} {flags:o}: {got}, not {expected}"
                            ));
                        }
                    }
                }
                e.t.state.credentials = root.clone();
                for link in ["/tmp/link", "/tmp/chain"] {
                    assert_eq!(e.on(87, link, [0, 0]), 0);
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
/// A slash or a dot after a file asks for a directory there (`ENOTDIR`), also
/// where a symbolic link leads to it through one of `/proc`, by whose text or
/// after which it is.
#[test]
fn what_is_after_a_file_past_a_descriptor_asks_for_a_directory() {
    const PAST: [(&str, u64, u64); 10] = [
        ("stat", 4, DATA + 0x5000),
        ("lstat", 6, DATA + 0x5000),
        ("access", 21, 0),
        ("truncate", 76, 0),
        ("chmod", CHMOD, 0o600),
        ("statfs", 137, DATA + 0x5000),
        ("chdir", 80, 0),
        ("open", OPEN, 0),
        ("O_PATH", OPEN, O_PATH),
        ("O_DIRECTORY", OPEN, DIRECTORY),
    ];
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/dir", [0o755, 0]), 0);
    assert!(e.on(OPEN, "/tmp/dir/f", [0o100, 0o600]) >= 0);
    assert_eq!(e.two(SYMLINK, "f/", "/tmp/dir/to-f"), 0);
    let dir = e.on(OPEN, "/tmp/dir", [DIRECTORY, 0]);
    let mut wrong = Vec::new();
    // A directory is there, by a call that follows no last link too.
    assert_eq!(
        e.two(SYMLINK, &format!("/proc/self/fd/{dir}"), "/tmp/to-dir"),
        0
    );
    for (name, made) in [("to-dir", ELOOP), ("to-dir/", EISDIR)] {
        let name = format!("/tmp/{name}");
        let got = [
            e.on(6, &name, [DATA + 0x5000, 0]),
            e.on(OPEN, &name, [0o100 | NOFOLLOW, 0o600]),
        ];
        if got != [0, made] {
            wrong.push(format!("{name}: {got:?}, not [0, {made}]"));
        }
    }
    for after in ["/f", "/f/", "/f/.", "/f/./", "/to-f", "/to-f/", "/to-f/."] {
        let to = format!("/proc/self/fd/{dir}{after}");
        assert_eq!(e.two(SYMLINK, &to, "/tmp/link"), 0);
        assert_eq!(e.two(SYMLINK, "link/", "/tmp/chain"), 0);
        for name in [&*to, "/tmp/link", "/tmp/link/", "/tmp/link/.", "/tmp/chain"] {
            // What is after the file: nothing by the first name and link.
            if after == "/f" && (name == to || name == "/tmp/link") {
                continue;
            }
            for (call, number, argument) in PAST {
                // In progress: a `.` after a last link does not have it followed.
                if call == "lstat" && name.ends_with("/.") {
                    continue;
                }
                // The link itself is there.
                let itself = name == "/tmp/link" || name == "/tmp/chain" || name.ends_with("to-f");
                let expected = if call == "lstat" && itself {
                    0
                } else {
                    ENOTDIR
                };
                let got = e.on(number, name, [argument, 0]).min(0);
                if got != expected {
                    wrong.push(format!("{call} {name} to {after}: {got}, not {expected}"));
                }
            }
        }
        for link in ["/tmp/link", "/tmp/chain"] {
            assert_eq!(e.on(87, link, [0, 0]), 0);
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
/// Slashes after a name, however many, in the path or in a link's text, count
/// once the directory the name is in is found: before that, the walk tells
/// what is wrong with the way there, to root and to a user.
#[test]
fn slashes_after_a_name_count_once_its_directory_is_found() {
    const CREAT: u64 = 0o100;
    const EXCL: u64 = 0o200;
    const NOFOLLOW: u64 = 0o400_000;
    const TMPFILE: u64 = 0o20_200_001;
    const ENOENT: i64 = -2;
    const EEXIST: i64 = -17;
    const EISDIR: i64 = -21;
    const ELOOP: i64 = -40;
    let mut e = Env::new();
    assert!(e.on(OPEN, "/tmp/file", [CREAT, 0o666]) >= 0);
    let mut row = 0;
    for (name, way) in [
        ("/tmp/x", 0),
        ("/tmp/file", 0),
        ("/tmp/none/x", ENOENT),
        ("/tmp/none/y/x", ENOENT),
        ("/tmp/file/x", ENOTDIR),
    ] {
        for slashes in ["", "/", "//"] {
            let text = format!("{name}{slashes}");
            row += 1;
            let (link, chain) = (format!("/tmp/l{row}"), format!("/tmp/c{row}"));
            assert_eq!(e.two(SYMLINK, &text, &link), 0);
            assert_eq!(e.two(SYMLINK, &link, &chain), 0);
            let stops = if way == 0 { EISDIR } else { way };
            for given in [&text, &link, &chain] {
                for user in [false, true] {
                    let own = given == &text;
                    let mut open = |flags| {
                        if user {
                            as_user(&mut e, given, flags)
                        } else {
                            e.open(given, flags)
                        }
                    };
                    let row = format!("{given} {text} user {user}");
                    let looked = match way {
                        0 if name == "/tmp/x" => ENOENT,
                        0 => ENOTDIR,
                        _ => way,
                    };
                    assert_eq!(open(TMPFILE), looked, "{row}");
                    if slashes.is_empty() && way == 0 {
                        continue; // It may make one.
                    }
                    assert_eq!(open(RDWR | CREAT), stops, "{row}");
                    let found = if own { stops } else { EEXIST };
                    assert_eq!(open(RDWR | CREAT | EXCL), found, "{row}");
                    let found = if own { stops } else { ELOOP };
                    assert_eq!(open(RDWR | CREAT | NOFOLLOW), found, "{row}");
                }
            }
        }
    }
    assert_eq!(e.open("/tmp/x", RDONLY), ENOENT);
}
/// What is wrong past a link into `/proc` is told after the search of the
/// directories before the link and the check of the link itself, and after
/// there is no descriptor free.
#[test]
fn a_link_with_a_wrong_end_is_refused_for_its_own_way_first() {
    const CREAT: u64 = 0o100;
    const SETRLIMIT: u64 = 160;
    const EMFILE: i64 = -24;
    const ENOENT: i64 = -2;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/closed", [0o700, 0]), 0);
    assert_eq!(e.on(MKDIR, "/tmp/sticky", [0, 0]), 0);
    assert_eq!(e.on(CHMOD, "/tmp/sticky", [0o1777, 0]), 0);
    assert_eq!(e.on(CHOWN, "/tmp/sticky", [7, 7]), 0);
    let ends = [
        ("/proc/self/comm/../x", ENOTDIR),
        ("/proc/none/../x", ENOENT),
        ("/proc/self/none", ENOENT),
    ];
    for (n, (to, _)) in ends.into_iter().enumerate() {
        for dir in ["closed", "sticky"] {
            assert_eq!(e.two(SYMLINK, to, &format!("/tmp/{dir}/{n}")), 0);
        }
    }
    let protect = |e: &Env, on| {
        let protected = &e.k.processes.sysctls.protected_symlinks;
        protected.store(on, std::sync::atomic::Ordering::Relaxed);
    };
    for (n, (to, error)) in ends.into_iter().enumerate() {
        let (closed, sticky) = (format!("/tmp/closed/{n}"), format!("/tmp/sticky/{n}"));
        protect(&e, 0);
        assert_eq!(e.open(&closed, RDWR | CREAT), error, "{to}");
        assert_eq!(as_user(&mut e, &closed, RDWR | CREAT), EACCES, "{to}");
        assert_eq!(as_user(&mut e, &sticky, RDWR | CREAT), error, "{to}");
        protect(&e, 1);
        assert_eq!(as_user(&mut e, &sticky, RDWR | CREAT), EACCES, "{to}");
    }
    let none = e.put(3, &"\0".repeat(16));
    assert_eq!(e.call(SETRLIMIT, [7, none, 0, 0, 0]), 0);
    for (n, (to, _)) in ends.into_iter().enumerate() {
        let closed = format!("/tmp/closed/{n}");
        assert_eq!(e.open(&closed, RDWR | CREAT), EMFILE, "{to}");
        assert_eq!(as_user(&mut e, &closed, RDWR | CREAT), EMFILE, "{to}");
    }
    // Nor is the descriptor a path starts from looked at, or an empty path.
    for (dir, name) in [(99, "x"), (99, "."), (99, ""), (-100_i64, "")] {
        for flags in [RDONLY, O_PATH, RDWR | CREAT] {
            let name = e.put(1, name);
            let got = e.call(257, [dir as u64, name, flags, 0o600, 0]);
            assert_eq!(got, EMFILE, "{dir} {flags:o}");
        }
    }
    // Nor is a link of `/proc` on the way, whatever limits the walk (`openat2`).
    for name in ["/proc/self/exe/x", "/proc/self/fd/99/x", "/tmp/none/x"] {
        assert_eq!(e.open(name, RDONLY), EMFILE, "{name}");
        assert_eq!(e.open(name, RDWR | CREAT), EMFILE, "{name}");
        for resolve in [0, 1, 2, 4, 8, 16_u64] {
            let at = e.put(1, name);
            let how = [0, 0, resolve].map(u64::to_le_bytes).concat();
            e.m.write(GuestAddr(DATA + 0x4000), &how).unwrap();
            let got = e.call(437, [-100_i64 as u64, at, DATA + 0x4000, 24, 0]);
            assert_eq!(got, EMFILE, "{name} {resolve}");
        }
    }
}
/// An open that makes its file past a link asks for the permissions of the
/// directory the link leads to, by the file's own name too, under another root as
/// well: the search of it before a read-only mount refuses the file, and the
/// writing after.
#[test]
fn a_file_is_made_past_a_link_only_where_its_directory_lets() {
    const CREAT: u64 = 0o100;
    const UNLINK: u64 = 87;
    const CHROOT: u64 = 161;
    let mut e = Env::new();
    for (dir, mode) in [
        ("links", 0o755),
        ("open", 0o777),
        ("seen", 0o755),
        ("closed", 0o700),
    ] {
        for (dir, mode) in [(dir.to_owned(), mode), (format!("ro-{dir}"), 0o755)] {
            let dir = format!("/tmp/{dir}");
            assert_eq!(e.on(MKDIR, &dir, [mode, 0]), 0);
            assert_eq!(e.on(CHMOD, &dir, [mode, 0]), 0);
        }
        let (from, at) = (
            e.put(1, &format!("/tmp/{dir}")),
            e.put(2, &format!("/tmp/ro-{dir}")),
        );
        assert_eq!(e.call(MOUNT, [from, at, 0, MS_BIND, 0]), 0);
        remount(&mut e, &format!("/tmp/ro-{dir}"), MS_BIND | MS_RDONLY);
    }
    let closed = e.on(OPEN, "/tmp/closed", [DIRECTORY, 0]);
    let proc = format!("/proc/self/fd/{closed}/new");
    let rows = [
        ("../open/new", 0, 0),
        ("../seen/new", 0, EACCES),
        ("../closed/new", 0, EACCES),
        ("../closed/none/new", -2, EACCES),
        ("../closed/new/", EISDIR, EACCES),
        ("../open/new/", EISDIR, EISDIR),
        ("../ro-open/new", EROFS, EROFS),
        ("../ro-seen/new", EROFS, EROFS),
        ("../ro-closed/new", EROFS, EACCES),
        (&proc, 0, EACCES),
    ];
    let mut wrong = Vec::new();
    for (n, (to, ..)) in rows.iter().enumerate() {
        assert_eq!(e.two(SYMLINK, to, &format!("/tmp/links/{n}")), 0);
        assert_eq!(
            e.two(SYMLINK, &n.to_string(), &format!("/tmp/links/c{n}")),
            0
        );
    }
    for root in ["/tmp", ""] {
        if root.is_empty() {
            assert_eq!(e.on(CHROOT, "/tmp", [0, 0]), 0);
        }
        for (n, &(to, by_root, by_user)) in rows.iter().enumerate() {
            let direct = to.strip_prefix("..").map(|name| format!("{root}{name}"));
            if direct.is_none() && root.is_empty() {
                continue;
            }
            let links = ["", "c"].map(|chain| format!("{root}/links/{chain}{n}"));
            for name in links.iter().chain(&direct) {
                for (user, right) in [(false, by_root), (true, by_user)] {
                    let got = if user {
                        as_user(&mut e, name, RDWR | CREAT)
                    } else {
                        e.open(name, RDWR | CREAT)
                    };
                    if got.min(0) != right {
                        wrong.push(format!("{name} ({to}), user {user}: {got}, not {right}"));
                    }
                    for dir in ["open", "seen", "closed"] {
                        let made = e.on(UNLINK, &format!("{root}/{dir}/new"), [0, 0]);
                        if made == 0 && right != 0 {
                            wrong.push(format!("{name} ({to}), user {user}: {dir}/new is made"));
                        }
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}
