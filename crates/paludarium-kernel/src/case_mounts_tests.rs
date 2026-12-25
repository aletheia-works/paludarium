//! Mounts in a host directory that takes several spellings for one name, as
//! the processes on them see them. The expected results are those of the same
//! calls by the names listed on a host that tells spellings apart, but for a
//! rename that changes the case alone, which only such hosts carry out.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use folding_host::Folding;
use paludarium_host::HostFs;
use paludarium_types::GuestAddr;
use paludarium_vfs::{MemFs, MountedFs};
use std::sync::Arc;

#[path = "../../paludarium-vfs/src/folding_host.rs"]
mod folding_host;

const OUT: u64 = 0x60_4000;
const READ: u64 = 0;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const FORK: u64 = 57;
const GETCWD: u64 = 79;
const CHDIR: u64 = 80;
const RENAME: u64 = 82;
const MKDIR: u64 = 83;
const RMDIR: u64 = 84;
const READLINK: u64 = 89;
const PIVOT_ROOT: u64 = 155;
const CHROOT: u64 = 161;
const MOUNT: u64 = 165;
const UMOUNT2: u64 = 166;
const OPENAT: u64 = 257;
const READLINKAT: u64 = 267;
const UNSHARE: u64 = 272;
const NEWNS: u64 = 0x2_0000;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MS_REC: u64 = 16384;
const DETACH: u64 = 2;

/// A process with a host directory at `/data` that holds `old`, `Dir/m` and
/// the file `Dir/plain`, and which `tells` its spellings apart or not.
fn on_host(tells: bool) -> Env {
    let files = MemFs::new();
    for name in [&b"/old"[..], b"/Dir", b"/Dir/m"] {
        files.mkdir(name, 0o755).unwrap();
    }
    files.open(b"/Dir/plain", 0o102, 0o644).unwrap();
    let host = Folding {
        files,
        tells,
        asked: Arc::default(),
    };
    let base = MemFs::new();
    base.mkdir(b"/tmp", 0o1777).unwrap();
    base.mkdir(b"/tmp/b", 0o755).unwrap();
    let mut mounted = MountedFs::new(base);
    mounted.mount(b"/data".to_vec(), Arc::new(host)).unwrap();
    let mut e = Env::new();
    e.k.files.set_file_system(Arc::new(mounted));
    e
}
fn text(e: &Env, length: i64) -> String {
    let mut bytes = vec![0; usize::try_from(length).unwrap()];
    e.m.read(GuestAddr(OUT), &mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}
fn cwd(e: &mut Env) -> String {
    let length = e.call(GETCWD, [OUT, 256, 0, 0, 0]);
    text(e, length)
}
fn named(e: &mut Env, fd: i64) -> String {
    let length = e.on(READLINK, &format!("/proc/self/fd/{fd}"), [OUT, 256]);
    text(e, length)
}

/// The root and what is under it have one spelling, whichever was entered.
#[test]
fn a_root_by_another_spelling_lists_the_mounts_below_it() {
    let mut e = on_host(false);
    let proc = e.on(OPEN, "/proc", [0o200000, 0]) as u64;
    assert_eq!(e.on(CHDIR, "/data/DIR", [0, 0]), 0);
    assert_eq!(e.on(CHROOT, "/data/DIR", [0, 0]), 0);
    assert_eq!(cwd(&mut e), "/\0");
    assert_eq!(e.mount("/M", 0), 0);
    let name = e.put(3, "self/mountinfo");
    let fd = e.call(OPENAT, [proc, name, 0, 0, 0]);
    assert!(fd >= 0, "{fd}");
    let length = e.call(READ, [fd as u64, OUT, 0x800, 0, 0]);
    let listed = text(&e, length);
    assert!(listed.contains(" / /m "), "{listed}");
}

/// What a file is on tells which mount it leaves with, though its path has
/// another spelling: with a lazy unmount, and with the removal of the
/// directory in another namespace, after which no spelling can be asked for.
#[test]
fn a_file_opened_by_another_spelling_stays_on_the_mount_that_goes() {
    let mut e = on_host(false);
    assert_eq!(e.mount("/data/old", 0), 0);
    let fd = e.on(OPEN, "/data/OLD/held", [0o102, 0o644]);
    assert!(fd >= 0, "{fd}");
    assert_eq!(e.on(CHDIR, "/data/Old", [0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "/data/OLD", [DETACH, 0]), 0);
    assert_eq!(named(&mut e, fd), "/held");
    assert_eq!(cwd(&mut e), "(unreachable)/\0");

    assert_eq!(e.on(CHDIR, "/", [0, 0]), 0);
    assert!(e.call(FORK, [0; 5]) > 0);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let mut child = Env { k, t, m };
    assert_eq!(child.call(UNSHARE, [NEWNS, 0, 0, 0, 0]), 0);
    assert_eq!(child.mount("/data/old", 0), 0);
    let fd = child.on(OPEN, "/data/OLD/held", [0o102, 0o644]);
    assert!(fd >= 0, "{fd}");
    assert_eq!(child.on(CHDIR, "/data/oLD", [0, 0]), 0);
    assert_eq!(e.on(RMDIR, "/data/Old", [0, 0]), 0);
    assert_eq!(named(&mut child, fd), "/held");
    assert_eq!(cwd(&mut child), "(unreachable)/\0");
    assert_eq!(child.stat("held"), 0);
}

/// A working directory seen through a bind mount follows a rename to another
/// spelling, as one entered by the path renamed does.
#[test]
fn a_working_directory_through_a_bind_mount_takes_the_new_spelling() {
    let mut e = on_host(false);
    let (from, to) = (e.put(3, "/data"), e.put(4, "/tmp/b"));
    assert_eq!(e.call(MOUNT, [from, to, 0, MS_BIND, 0]), 0);
    assert_eq!(e.mount("/data/Dir/m", 0), 0);
    assert_eq!(e.on(CHDIR, "/tmp/b/Dir", [0, 0]), 0);
    let (old, new) = (e.put(3, "/data/Dir"), e.put(4, "/data/DIR"));
    assert_eq!(e.call(RENAME, [old, new, 0, 0, 0]), 0);
    assert_eq!(cwd(&mut e), "/tmp/b/DIR\0");
}

/// How a test names what is on the host: each as it is listed, all of its
/// names in upper case, or only those above a mount, or only the mount's.
#[derive(Clone, Copy, Debug)]
enum Spelled {
    Listed,
    Other,
    Above,
    Last,
}
impl Spelled {
    fn of(self, path: &str) -> String {
        let name = |name: &str| {
            let changes = match name {
                "Dir" | "Next" => matches!(self, Spelled::Other | Spelled::Above),
                "m" | "old" => matches!(self, Spelled::Other | Spelled::Last),
                _ => false,
            };
            if changes {
                name.to_uppercase()
            } else {
                name.to_owned()
            }
        };
        path.split('/').map(name).collect::<Vec<_>>().join("/")
    }
}
#[derive(Clone, Copy, Debug)]
enum Change {
    Mount,
    MountOver,
    Bind,
    BindRecursive,
    BindOnto,
    Move,
    MoveAway,
    Detach,
    Unmount,
    Chroot,
    Pivot,
    Rename,
    RenameElsewhere,
    RemoveElsewhere,
}
/// What a process with files on and beside a mount at `/data/Dir/m` sees
/// after `change`, a line each: whether it was made, its working directory
/// and open files, its mounts, and what is found where.
fn seen_after(tells: bool, spelled: Spelled, change: Change) -> Vec<String> {
    let mut e = on_host(tells);
    let at = |path: &str| spelled.of(path);
    let mut other = None;
    if matches!(change, Change::RenameElsewhere | Change::RemoveElsewhere) {
        assert!(e.call(FORK, [0; 5]) > 0);
        let (mut k, t) = e.k.take_child().unwrap();
        let m = k.take_spawn_memory().unwrap();
        let mut child = Env { k, t, m };
        assert_eq!(child.call(UNSHARE, [NEWNS, 0, 0, 0, 0]), 0);
        other = Some(std::mem::replace(&mut e, child));
    }
    let proc = e.on(OPEN, "/proc", [0o200000, 0]) as u64;
    // Opened while nothing is known of the names, and once a mount is there.
    let mut fds = vec![e.on(OPEN, &at("/data/Dir/plain"), [0, 0])];
    assert_eq!(e.mount(&at("/data/Dir/m"), 0), 0);
    assert_eq!(e.on(MKDIR, &at("/data/Dir/m/sub"), [0o755, 0]), 0);
    e.make(&at("/data/Dir/m/mark"));
    fds.push(e.on(OPEN, &at("/data/Dir/plain"), [0, 0]));
    fds.push(e.on(OPEN, &at("/data/Dir/m/mark"), [0, 0]));
    assert!(fds.iter().all(|fd| *fd >= 0), "{fds:?}");
    assert_eq!(e.on(CHDIR, &at("/data/Dir/m/sub"), [0, 0]), 0);
    let mut out = Vec::new();
    let bind = |e: &mut Env, from: &str, to: &str, flags| {
        let (from, to) = (e.put(3, &at(from)), e.put(4, &at(to)));
        e.call(MOUNT, [from, to, 0, flags, 0])
    };
    let mount = "/data/Dir/m";
    let done = match change {
        Change::Mount => e.mount(&at("/data/old"), 0),
        Change::MountOver => e.mount(&at(mount), 0),
        Change::Bind => bind(&mut e, "/data/Dir", "/tmp/b", MS_BIND),
        Change::BindRecursive => bind(&mut e, "/data/Dir", "/tmp/b", MS_BIND | MS_REC),
        Change::BindOnto => bind(&mut e, "/data/Dir/m/sub", "/data/old", MS_BIND),
        Change::Move => bind(&mut e, mount, "/data/old", MS_MOVE),
        Change::MoveAway => bind(&mut e, mount, "/tmp/b", MS_MOVE),
        Change::Detach => e.on(UMOUNT2, &at(mount), [DETACH, 0]),
        Change::Unmount => {
            out.push(format!("busy {}", e.on(UMOUNT2, &at(mount), [0, 0])));
            let fd = fds.pop().unwrap() as u64;
            assert_eq!(e.call(CLOSE, [fd, 0, 0, 0, 0]), 0);
            assert_eq!(e.on(CHDIR, &at("/data/Dir"), [0, 0]), 0);
            e.on(UMOUNT2, &at(mount), [0, 0])
        }
        Change::Chroot => e.on(CHROOT, &at("/data/Dir"), [0, 0]),
        Change::Pivot => e.two(PIVOT_ROOT, &at(mount), &at("/data/Dir/m/sub")),
        Change::Rename => e.two(RENAME, &at("/data/Dir"), "/data/Next"),
        Change::RenameElsewhere => {
            other
                .as_mut()
                .unwrap()
                .two(RENAME, &at("/data/Dir"), "/data/Next")
        }
        Change::RemoveElsewhere => other.as_mut().unwrap().on(RMDIR, &at(mount), [0, 0]),
    };
    out.push(format!("done {done}"));
    out.push(format!("cwd {}", cwd(&mut e)));
    for (i, fd) in fds.iter().enumerate() {
        let name = e.put(3, &format!("self/fd/{fd}"));
        let length = e.call(READLINKAT, [proc, name, OUT, 256, 0]);
        out.push(format!("fd {i} {}", text(&e, length)));
    }
    let name = e.put(3, "self/mountinfo");
    let fd = e.call(OPENAT, [proc, name, 0, 0, 0]) as u64;
    let mut listed = String::new();
    loop {
        let length = e.call(READ, [fd, OUT, 0x800, 0, 0]);
        if length == 0 {
            break;
        }
        listed += &text(&e, length);
    }
    for line in listed.lines() {
        let words: Vec<_> = line.split(' ').collect();
        out.push(format!("mount {} {}", words[3], words[4]));
    }
    for directory in [
        "/data/Dir",
        "/data/Dir/m",
        "/data/old",
        "/data/Next",
        "/data/Next/m",
        "/tmp/b",
        "/tmp/b/m",
        "/m",
        "/sub/data/Dir",
        "/sub/data/Dir/m",
        ".",
        "..",
        "../..",
        "../../m",
        "../../old",
    ] {
        for name in ["mark", "plain", "sub"] {
            let path = format!("{directory}/{name}");
            out.push(format!("{path} {}", e.stat(&at(&path))));
        }
    }
    // What a mount is on, and no more once it left.
    for path in ["/data/Dir/m", "/data/old", "/data/Next/m", "/m"] {
        out.push(format!("rmdir {path} {}", e.on(RMDIR, &at(path), [0, 0])));
    }
    out
}

/// Whatever changes the mounts, and however the names are spelled, all is
/// as it is by the names listed on a host that tells spellings apart.
#[test]
fn every_change_of_the_mounts_is_the_same_by_every_spelling() {
    let mut wrong = Vec::new();
    for change in [
        Change::Mount,
        Change::MountOver,
        Change::Bind,
        Change::BindRecursive,
        Change::BindOnto,
        Change::Move,
        Change::MoveAway,
        Change::Detach,
        Change::Unmount,
        Change::Chroot,
        Change::Pivot,
        Change::Rename,
        Change::RenameElsewhere,
        Change::RemoveElsewhere,
    ] {
        let expected = seen_after(true, Spelled::Listed, change);
        assert!(
            expected.contains(&"done 0".into()),
            "{change:?} {expected:?}"
        );
        for spelled in [
            Spelled::Listed,
            Spelled::Other,
            Spelled::Above,
            Spelled::Last,
        ] {
            let seen = seen_after(false, spelled, change);
            assert_eq!(
                seen.len(),
                expected.len(),
                "{change:?} {spelled:?} {seen:?}"
            );
            for (seen, expected) in seen.iter().zip(&expected) {
                // A file keeps the spelling it was opened by, which another
                // mount namespace's rename does not follow (limitations.md).
                let opened = expected.starts_with("fd ") && !matches!(spelled, Spelled::Listed);
                let same = opened
                    && (matches!(change, Change::RenameElsewhere)
                        || seen.eq_ignore_ascii_case(expected));
                if seen != expected && !same {
                    wrong.push(format!("{change:?} {spelled:?}: {seen}, not {expected}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
