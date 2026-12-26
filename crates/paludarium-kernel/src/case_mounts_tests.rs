//! Mounts in a host directory that takes several spellings for one name, as
//! the processes on them see them. The expected results are those of the same
//! calls by the names listed on a host that tells spellings apart, but for a
//! rename that changes the case alone, which only such hosts carry out, for
//! the names of files and mounts, which stay as they were given, and for a
//! mount from start-up inside another (`docs/guide/limitations.md`).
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
    on_host_with(tells, false, None)
}
/// [`on_host`], where a rename to another spelling changes nothing with
/// `keeps`, and with a mount from start-up of a directory with the file
/// `there` at `start_up`.
fn on_host_with(tells: bool, keeps: bool, start_up: Option<&str>) -> Env {
    let files = MemFs::new();
    for name in [&b"/old"[..], b"/Dir", b"/Dir/m"] {
        files.mkdir(name, 0o755).unwrap();
    }
    files.open(b"/Dir/plain", 0o102, 0o644).unwrap();
    let mut host = Folding::new(files, tells);
    host.keeps = keeps;
    let base = MemFs::new();
    base.mkdir(b"/tmp", 0o1777).unwrap();
    base.mkdir(b"/tmp/b", 0o755).unwrap();
    let mut mounted = MountedFs::new(base);
    mounted.mount(b"/data".to_vec(), Arc::new(host)).unwrap();
    if let Some(at) = start_up {
        let other = MemFs::new();
        other.open(b"/there", 0o102, 0o644).unwrap();
        let at = at.as_bytes().to_vec();
        let other = Folding::new(other, true);
        mounted.mount(at, Arc::new(other)).unwrap();
    }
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

/// A root by another spelling than the one listed shows the mounts made in it.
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
    assert!(listed.contains(" / /M "), "{listed}");
}

/// What is on a mount leaves with it, all by one spelling that is not the one
/// listed: with a lazy unmount, and with the removal of the directory by
/// another spelling in another namespace.
#[test]
fn files_leave_with_a_mount_made_by_the_same_spelling() {
    let mut e = on_host(false);
    assert_eq!(e.mount("/data/OLD", 0), 0);
    let fd = e.on(OPEN, "/data/OLD/held", [0o102, 0o644]);
    assert!(fd >= 0, "{fd}");
    assert_eq!(e.on(CHDIR, "/data/OLD", [0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "/data/OLD", [DETACH, 0]), 0);
    assert_eq!(named(&mut e, fd), "/held");
    assert_eq!(cwd(&mut e), "(unreachable)/\0");

    assert_eq!(e.on(CHDIR, "/", [0, 0]), 0);
    assert!(e.call(FORK, [0; 5]) > 0);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let mut child = Env { k, t, m };
    assert_eq!(child.call(UNSHARE, [NEWNS, 0, 0, 0, 0]), 0);
    assert_eq!(child.mount("/data/OLD", 0), 0);
    let fd = child.on(OPEN, "/data/OLD/held", [0o102, 0o644]);
    assert!(fd >= 0, "{fd}");
    assert_eq!(child.on(CHDIR, "/data/OLD", [0, 0]), 0);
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

/// A child that has its mounts apart.
fn elsewhere(e: &mut Env) -> Env {
    assert!(e.call(FORK, [0; 5]) > 0);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let mut child = Env { k, t, m };
    assert_eq!(child.call(UNSHARE, [NEWNS, 0, 0, 0, 0]), 0);
    child
}

/// A directory entered by another spelling, which no mount is near, goes
/// with a rename by that spelling.
#[test]
fn a_directory_entered_by_another_spelling_goes_with_its_rename() {
    let mut e = on_host(false);
    assert_eq!(e.on(CHDIR, "/data/DIR", [0, 0]), 0);
    assert_eq!(e.two(RENAME, "/data/DIR", "/data/Next"), 0);
    assert_eq!(e.stat("plain"), 0);
    assert_eq!(cwd(&mut e), "/data/Next\0");
}

/// A rename to another spelling that the host does not carry out leaves the
/// mounts where they are; a working directory takes the new spelling, and
/// both still lead to the same files.
#[test]
fn a_rename_that_changes_nothing_keeps_the_mounts() {
    let mut e = on_host_with(false, true, None);
    assert_eq!(e.bind("/data", "/tmp/b"), 0);
    assert_eq!(e.mount("/data/Dir/m", 0), 0);
    e.make("/data/Dir/m/mark");
    assert_eq!(e.on(CHDIR, "/tmp/b/Dir", [0, 0]), 0);
    assert_eq!(e.two(RENAME, "/data/Dir", "/data/DIR"), 0);
    assert_eq!(cwd(&mut e), "/tmp/b/DIR\0");
    assert_eq!(e.stat("plain"), 0);
    assert_eq!(e.stat("/data/Dir/m/mark"), 0);
    assert_eq!(e.stat("/data/DIR/m/mark"), 0);
}

/// Entering a directory leads where a lookup of it does, beside a mount from
/// start-up that has the listed name.
#[test]
fn entering_a_directory_leads_where_its_lookup_does() {
    for start_up in ["/data/Dir/m", "/data/DIR/m"] {
        let mut e = on_host_with(false, false, Some(start_up));
        assert_eq!(e.mount("/data/old", 0), 0);
        assert_eq!(e.stat(&format!("{start_up}/there")), 0);
        for path in ["/data/Dir/m", "/data/DIR/m"] {
            let there = e.stat(&format!("{path}/there"));
            assert_eq!(e.on(CHDIR, path, [0, 0]), 0, "{start_up} {path}");
            assert_eq!(e.stat("there"), there, "{start_up} {path}");
        }
        assert_eq!(e.stat(&format!("{start_up}/there")), 0);
    }
}

/// A file opened by another spelling keeps its name when its mount goes,
/// also after another namespace renamed the directories above it.
#[test]
fn a_file_opened_by_another_spelling_keeps_its_name() {
    let mut e = on_host(false);
    let mut child = elsewhere(&mut e);
    assert_eq!(child.mount("/data/Dir/m", 0), 0);
    let fd = child.on(OPEN, "/data/DIR/m/held", [0o102, 0o644]);
    assert!(fd >= 0, "{fd}");
    assert_eq!(e.two(RENAME, "/data/Dir", "/data/old/Y"), 0);
    assert_eq!(child.on(UMOUNT2, "/data/old/Y/m", [DETACH, 0]), 0);
    let name = named(&mut child, fd);
    assert!(name.contains("/held"), "{name}");
}

/// The name a file was opened by is what its link gives, whatever root the
/// reader has.
#[test]
fn a_link_to_a_file_keeps_the_spelling_it_was_opened_by() {
    let mut e = on_host(false);
    let proc = e.on(OPEN, "/proc", [0o200000, 0]) as u64;
    let fd = e.on(OPEN, "/data/DIR/PLAIN", [0, 0]);
    assert_eq!(e.on(CHROOT, "/data/Dir", [0, 0]), 0);
    let name = e.put(3, &format!("self/fd/{fd}"));
    let length = e.call(READLINKAT, [proc, name, OUT, 256, 0]);
    let name = text(&e, length);
    assert!(name.ends_with("/PLAIN"), "{name}");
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
            if seen.len() != expected.len() {
                wrong.push(format!(
                    "{change:?} {spelled:?}: {seen:?}, not {expected:?}"
                ));
            }
            for (seen, expected) in seen.iter().zip(&expected) {
                // Files and mounts keep the spelling they were given.
                let given = ["cwd ", "fd ", "mount "]
                    .iter()
                    .any(|what| expected.starts_with(what));
                let same = given && seen.eq_ignore_ascii_case(expected);
                if seen != expected && !same {
                    wrong.push(format!("{change:?} {spelled:?}: {seen}, not {expected}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What a process on a machine with a mount from start-up at `/data/Dir/m`
/// has, with whether `/data/Dir/M` leads it there: only where another namespace
/// has a mount by that name and it has one of its own. Without one of its own,
/// what only that mount has is found by it all the same (`limitations.md`).
const MOUNTED: [(&str, bool, bool); 6] = [
    ("none", false, false),
    ("none", true, false),
    ("a bind", false, false),
    ("a bind", true, true),
    ("a tmpfs", false, false),
    ("a tmpfs", true, true),
];
/// The process and one in another namespace, which shows `/data/Dir` at
/// `/tmp/b` and has `other` on its `m`.
fn beside(other: &str, own: bool) -> (Env, Env) {
    let mut e = on_host_with(false, false, Some("/data/Dir/m"));
    let child = elsewhere(&mut e);
    if own {
        assert_eq!(e.on(MKDIR, "/tmp/own", [0o755, 0]), 0);
        assert_eq!(e.mount("/tmp/own", 0), 0);
    }
    let child = shown(child, other);
    (e, child)
}
fn shown(mut child: Env, other: &str) -> Env {
    assert_eq!(child.bind("/data/Dir", "/tmp/b"), 0);
    match other {
        "a bind" => assert_eq!(child.bind("/data/Dir/m", "/tmp/b/m"), 0),
        "a tmpfs" => assert_eq!(child.mount("/tmp/b/m", 0), 0),
        _ => {}
    }
    child
}

/// Whether a call may change a file is asked of the mount that it changes the
/// file on: with one of two mounts read-only, each call by each spelling is
/// refused where it leads to that one alone, and nothing changes there.
#[test]
fn a_change_is_allowed_by_the_mount_it_is_made_on() {
    const READ_ONLY: u64 = 1 | 32 | MS_BIND;
    const EROFS: i64 = -30;
    let mut wrong = Vec::new();
    for (other, own, leads) in MOUNTED {
        for read_only in ["/data", "/data/Dir/m"] {
            let label = format!("{other}, {own}, {read_only}");
            let (mut e, mut child) = beside(other, own);
            assert_eq!(e.on(MKDIR, "/dev/shm/dir", [0o755, 0]), 0);
            assert_eq!(e.two(88, "/dev/shm/dir", "/data/old/out"), 0);
            let found = other != "none";
            assert_eq!(e.stat("/data/Dir/M/there") == 0, found, "{label}");
            let spellings = if leads { &["M"][..] } else { &["M", "m"] };
            // A file, one just removed and a directory.
            for name in spellings {
                let at = |last: &str| format!("/data/Dir/{name}/{last}");
                e.make(&at("file"));
                e.make(&at("gone"));
                assert_eq!(e.on(87, &at("gone"), [0, 0]), 0);
                assert_eq!(e.on(MKDIR, &at("sub"), [0o755, 0]), 0);
            }
            assert_eq!(e.mount(read_only, READ_ONLY), 0);
            for name in spellings {
                let on_early = leads || *name == "m";
                let refused = on_early == (read_only != "/data");
                let at = |last: &str| format!("/data/Dir/{name}/{last}");
                let file = at("file");
                let mut done = vec![
                    ("chmod", e.on(90, &file, [0o600, 0])),
                    ("truncate", e.on(76, &file, [0, 0])),
                    ("open to write", e.on(OPEN, &file, [1, 0]).min(0)),
                    ("open to empty", e.on(OPEN, &file, [0o1001, 0]).min(0)),
                    ("open or make", e.on(OPEN, &file, [0o102, 0o644]).min(0)),
                    ("mkdir", e.on(MKDIR, &at("new"), [0o755, 0])),
                    ("mknod", e.on(133, &at("node"), [0o100_644, 0])),
                    ("create", e.on(OPEN, &at("made"), [0o102, 0o644]).min(0)),
                    (
                        "make what is gone",
                        e.on(OPEN, &at("gone"), [0o102, 0o644]).min(0),
                    ),
                    ("symlink", e.two(88, "to", &at("link"))),
                    ("link", e.two(86, &file, &at("hard"))),
                    ("rename", e.two(RENAME, &file, &at("moved"))),
                    ("rmdir", e.on(RMDIR, &at("sub"), [0, 0])),
                ];
                if on_early {
                    done.push(("chmod of its own", e.on(90, &at("there"), [0o600, 0])));
                    done.push(("open its own", e.on(OPEN, &at("there"), [0o102, 0]).min(0)));
                } else {
                    // What is on the other mount alone is changed there.
                    let got = e.on(90, &at("there"), [0o600, 0]);
                    let expected = match (found, read_only) {
                        (false, _) => -2,
                        (true, "/data") => 0,
                        (true, _) => EROFS,
                    };
                    if got != expected {
                        wrong.push(format!("{label}: chmod of the other's gave {got}"));
                    }
                }
                for (call, got) in done {
                    if got != if refused { EROFS } else { 0 } {
                        wrong.push(format!("{label}: {name} {call} gave {got}"));
                    }
                }
            }
            // Through a link to another mount, which can be written.
            let out = e.on(MKDIR, "/data/old/out/new", [0o755, 0]);
            let made = e.on(OPEN, "/data/old/out/made", [0o102, 0o644]).min(0);
            let mode = e.on(90, "/data/old/out/made", [0o600, 0]);
            if (out, made, mode) != (0, 0, 0) {
                wrong.push(format!("{label}: out {out} {made} {mode}"));
            }
            // The other namespace sees what the mount covers.
            assert_eq!(child.on(UMOUNT2, "/tmp/b", [DETACH, 0]), 0);
            assert_eq!(child.bind("/data/Dir", "/tmp/b"), 0);
            let names = [
                "file", "sub", "new", "node", "made", "gone", "link", "hard", "moved",
            ];
            for (mount, base) in [("/data", "/tmp/b/m"), ("/data/Dir/m", "/data/Dir/m")] {
                let mut there = Vec::new();
                for name in names {
                    if child.on(6, &format!("{base}/{name}"), [OUT, 0]) == 0 {
                        there.push(name);
                    }
                }
                let expected = match (leads && mount == "/data", mount == read_only) {
                    (true, _) => &[][..],
                    (false, true) => &names[..2],
                    (false, false) => &names[2..],
                };
                if there != expected {
                    wrong.push(format!("{label}: {mount} has {there:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The flags that say whether a file may be run, or is a device, are those of
/// the mount that a file is opened on, by each spelling.
#[test]
fn the_flags_of_a_path_are_those_of_the_mount_it_is_opened_on() {
    use paludarium_vfs::mount_flags::{NODEV, NOEXEC, NOSUID};
    const NOSUID_NODEV_NOEXEC: u64 = 2 | 4 | 8;
    let mut wrong = Vec::new();
    for (other, own, leads) in MOUNTED {
        let (mut e, _child) = beside(other, own);
        assert_eq!(e.mount("/data", 32 | MS_BIND | NOSUID_NODEV_NOEXEC), 0);
        for (path, on_data) in [
            ("/data/Dir/m", false),
            ("/data/Dir/M", !leads),
            ("/data/Dir/M/there", false),
            ("/data/old", true),
        ] {
            if path.ends_with("there") && other == "none" {
                assert_eq!(e.stat(path), -2, "{own}");
                continue;
            }
            let expected = if on_data { NOSUID_NODEV_NOEXEC } else { 0 };
            let fs = e.k.files.fs();
            let told = fs.statfs_flags(path.as_bytes()) & NOSUID_NODEV_NOEXEC;
            let mount = fs.held_mount(path.as_bytes(), true).unwrap();
            let bits = [(NOSUID, 2), (NODEV, 4), (NOEXEC, 8)];
            let on = bits.iter().filter(|(flag, _)| mount.flags() & flag != 0);
            let held: u64 = on.map(|(_, bit)| bit).sum();
            if (told, held) != (expected, expected) {
                wrong.push(format!("{other}, {own}: {path} {told} {held}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
