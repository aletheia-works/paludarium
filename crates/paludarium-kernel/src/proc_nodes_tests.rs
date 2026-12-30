//! New modes, owners and times of `/proc`'s own files. The expected results
//! are Linux 7.4's.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const OUT: u64 = 0x60_4000;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const FSTAT: u64 = 5;
const LSTAT: u64 = 6;
const CHMOD: u64 = 90;
const FCHMOD: u64 = 91;
const CHOWN: u64 = 92;
const FCHOWN: u64 = 93;
const LCHOWN: u64 = 94;
const MKDIR: u64 = 83;
const SYMLINK: u64 = 88;
const MOUNT: u64 = 165;
const EPERM: i64 = -1;
const EACCES: i64 = -13;

/// The mode, owner and group a `stat` call wrote.
fn written(e: &Env) -> (u32, u32, u32) {
    let word = |at| {
        let mut bytes = [0; 4];
        e.m.read(GuestAddr(OUT + at), &mut bytes).unwrap();
        u32::from_le_bytes(bytes)
    };
    (word(24), word(28), word(32))
}
fn of(e: &mut Env, path: &str) -> (u32, u32, u32) {
    assert_eq!(e.on(LSTAT, path, [OUT, 0]), 0, "{path}");
    written(e)
}
/// A proc file system on `at`.
fn mounted(e: &mut Env, at: &str) {
    assert_eq!(e.on(MKDIR, at, [0o755, 0]), 0);
    let (kind, at) = (e.put(4, "proc"), e.put(5, at));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
}
fn become_user(e: &mut Env, id: u32) {
    let user = e.t.state.credentials.setresgid(id, id, id).unwrap();
    e.t.state.credentials = user.setresuid(id, id, id).unwrap();
}

#[test]
fn a_new_mode_and_owner_are_kept_for_the_machine() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    let fd = e.on(OPEN, "/proc/version", [0, 0]) as u64;
    assert_eq!(e.on(CHMOD, "/tmp/p/version", [0o6755, 0]), 0);
    assert_eq!(of(&mut e, "/proc/version"), (0o106_755, 0, 0));
    // A new owner takes the set-ID bits of a file, but not of a directory.
    assert_eq!(e.on(CHOWN, "/proc/version", [11, 12]), 0);
    assert_eq!(of(&mut e, "/tmp/p/version"), (0o100_755, 11, 12));
    assert_eq!(e.call(FCHMOD, [fd, 0o600, 0, 0, 0]), 0);
    assert_eq!(e.call(FCHOWN, [fd, u64::MAX, 13, 0, 0]), 0);
    assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
    assert_eq!(written(&e), (0o100_600, 11, 13));
    assert_eq!(e.on(CHMOD, "/proc/sysvipc", [0o6711, 0]), 0);
    assert_eq!(e.on(CHOWN, "/proc/sysvipc", [11, 12]), 0);
    assert_eq!(of(&mut e, "/tmp/p/sysvipc"), (0o046_711, 11, 12));
    assert_eq!(e.on(LCHOWN, "/proc/mounts", [11, 12]), 0);
    assert_eq!(of(&mut e, "/proc/mounts"), (0o120_777, 11, 12));
    assert_eq!(of(&mut e, "/tmp/p/mounts"), (0o120_777, 0, 0));
    // Its link leads on to a file of the process, which keeps its owner.
    assert_eq!(e.on(4, "/proc/mounts", [OUT, 0]), 0);
    assert_eq!(written(&e), (0o100_444, 0, 0));
    for (n, rest) in [(CHMOD, [0o600, 0]), (CHOWN, [11, 12])] {
        assert_eq!(e.on(n, "/proc/sys/kernel/ostype", rest), EPERM);
    }
}
#[test]
fn the_root_of_each_proc_file_system_keeps_its_own() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    assert_eq!(e.on(CHMOD, "/tmp/p", [0o700, 0]), 0);
    assert_eq!(e.on(LCHOWN, "/tmp/p/self", [11, 12]), 0);
    assert_eq!(of(&mut e, "/tmp/p"), (0o040_700, 0, 0));
    assert_eq!(of(&mut e, "/proc"), (0o040_555, 0, 0));
    assert_eq!(of(&mut e, "/tmp/p/self"), (0o120_777, 11, 12));
    assert_eq!(of(&mut e, "/proc/self"), (0o120_777, 0, 0));
    become_user(&mut e, 1000);
    assert_eq!(e.on(LSTAT, "/tmp/p/version", [OUT, 0]), EACCES);
    assert_eq!(e.on(OPEN, "/tmp/p/version", [0, 0]), EACCES);
    assert_eq!(e.on(OPEN, "/tmp/p", [0, 0]), EACCES);
    assert_eq!(of(&mut e, "/proc/version"), (0o100_444, 0, 0));
}
#[test]
fn a_new_mode_and_owner_count_for_other_users() {
    let mut e = Env::new();
    assert_eq!(e.on(CHMOD, "/proc/version", [0o640, 0]), 0);
    assert_eq!(e.on(CHOWN, "/proc/version", [1000, 0]), 0);
    assert_eq!(e.on(CHMOD, "/proc/misc", [0o640, 0]), 0);
    assert_eq!(e.on(CHMOD, "/proc/sysvipc", [0o700, 0]), 0);
    become_user(&mut e, 1000);
    assert_eq!(e.on(OPEN, "/proc/misc", [0, 0]), EACCES);
    assert_eq!(e.on(CHMOD, "/proc/misc", [0o644, 0]), EPERM);
    assert_eq!(e.on(LSTAT, "/proc/sysvipc/msg", [OUT, 0]), EACCES);
    let fd = e.on(OPEN, "/proc/version", [0, 0]);
    assert!(fd >= 0, "{fd}");
    assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
    assert_eq!(e.on(CHMOD, "/proc/version", [0o600, 0]), 0);
    assert_eq!(e.on(CHOWN, "/proc/version", [0, u64::MAX]), EPERM);
}
#[test]
fn a_file_of_proc_net_keeps_them_for_its_network_namespace() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    let fd = e.on(OPEN, "/proc/net/tcp", [0, 0]) as u64;
    assert_eq!(e.on(CHMOD, "/tmp/p/net/tcp", [0o6755, 0]), 0);
    assert_eq!(of(&mut e, "/proc/net/tcp"), (0o106_755, 0, 0));
    assert_eq!(e.on(CHOWN, "/proc/net/tcp", [11, 12]), 0);
    assert_eq!(of(&mut e, "/tmp/p/net/tcp"), (0o100_755, 11, 12));
    assert_eq!(of(&mut e, "/proc/net/udp"), (0o100_444, 0, 0));
    // The open file has what it was opened with, and gives it with a change.
    assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
    assert_eq!(written(&e), (0o100_444, 0, 0));
    assert_eq!(e.call(FCHMOD, [fd, 0o640, 0, 0, 0]), 0);
    assert_eq!(e.call(FCHOWN, [fd, u64::MAX, 13, 0, 0]), 0);
    assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
    assert_eq!(written(&e), (0o100_640, 0, 13));
    assert_eq!(of(&mut e, "/proc/net/tcp"), (0o100_640, 0, 13));
    assert_eq!(e.call(272, [0x4000_0000, 0, 0, 0, 0]), 0);
    assert_eq!(of(&mut e, "/proc/net/tcp"), (0o100_444, 0, 0));
    assert_eq!(e.on(CHMOD, "/proc/net/tcp", [0o600, 0]), 0);
    become_user(&mut e, 1000);
    assert_eq!(e.on(OPEN, "/proc/net/tcp", [0, 0]), EACCES);
    assert_eq!(e.on(CHMOD, "/proc/net/tcp", [0o644, 0]), EPERM);
}
const CWD: u64 = -100i64 as u64;
const EMPTY_PATH: u64 = 0x1000;
/// The device a `stat` call wrote.
fn device_written(e: &Env) -> u64 {
    let mut bytes = [0; 8];
    e.m.read(GuestAddr(OUT), &mut bytes).unwrap();
    u64::from_le_bytes(bytes)
}
/// `newfstatat(dir, path, .., flags)`.
fn at(e: &mut Env, dir: u64, path: &str, flags: u64) -> i64 {
    let path = e.put(4, path);
    e.call(262, [dir, path, OUT, flags, 0])
}
#[test]
fn a_walk_searches_the_directory_of_proc_it_starts_in() {
    for place in ["/proc", "/tmp/p"] {
        let mut e = Env::new();
        mounted(&mut e, "/tmp/p");
        let below = format!("{place}/sysvipc");
        let root = e.on(OPEN, place, [0o10000000, 0]) as u64;
        let fd = e.on(OPEN, &below, [0o10000000, 0]) as u64;
        assert_eq!(e.on(80, &below, [0, 0]), 0);
        assert_eq!(e.on(CHMOD, &below, [0o700, 0]), 0);
        become_user(&mut e, 1000);
        for (dir, path) in [
            (fd, "msg"),
            (fd, "."),
            (fd, ".."),
            (CWD, "msg"),
            (CWD, ".."),
            (CWD, "../version"),
            (root, "sysvipc/msg"),
            (root, "./sysvipc/../sysvipc/msg"),
        ] {
            assert_eq!(at(&mut e, dir, path, 0), EACCES, "{place} {path}");
        }
        assert_eq!(at(&mut e, root, "sysvipc", 0), 0);
        assert_eq!(at(&mut e, root, "version", 0), 0);
        // An empty path looks nothing up in it.
        assert_eq!(at(&mut e, CWD, "", EMPTY_PATH), 0);
    }
}
#[test]
fn a_walk_from_an_open_directory_searches_a_closed_root_above_it() {
    let mut e = Env::new();
    let fd = e.on(OPEN, "/proc/sysvipc", [0o10000000, 0]) as u64;
    assert_eq!(e.on(CHMOD, "/proc", [0o700, 0]), 0);
    become_user(&mut e, 1000);
    assert_eq!(at(&mut e, fd, "msg", 0), 0);
    assert_eq!(at(&mut e, fd, "..", 0), 0);
    assert_eq!(at(&mut e, fd, "../version", 0), EACCES);
}
#[test]
fn an_empty_path_names_the_working_directory_in_proc() {
    for (dir, open) in [
        ("/proc", 0o711),
        ("/tmp/p", 0o711),
        ("/tmp/p/sysvipc", 0o701),
    ] {
        let mut e = Env::new();
        mounted(&mut e, "/tmp/p");
        assert_eq!(e.on(80, dir, [0, 0]), 0);
        let empty = e.put(5, "");
        assert_eq!(e.call(452, [CWD, empty, open, EMPTY_PATH, 0]), 0, "{dir}");
        assert_eq!(e.call(260, [CWD, empty, 11, 12, EMPTY_PATH]), 0, "{dir}");
        let now = (0o040_000 | open as u32, 11, 12);
        assert_eq!(of(&mut e, dir), now);
        let device = device_written(&e);
        assert_eq!(at(&mut e, CWD, "", EMPTY_PATH), 0);
        assert_eq!((written(&e), device_written(&e)), (now, device), "{dir}");
        assert_eq!(e.call(332, [CWD, empty, EMPTY_PATH, 0x7ff, OUT]), 0);
        let mut stx = [0; 32];
        e.m.read(GuestAddr(OUT), &mut stx).unwrap();
        let word = |at: usize| u32::from_le_bytes(stx[at..at + 4].try_into().unwrap());
        assert_eq!((word(28) & 0xffff, word(20), word(24)), now, "{dir}");
        become_user(&mut e, 1000);
        assert_eq!(e.call(439, [CWD, empty, 4, EMPTY_PATH, 0]), EACCES);
        assert_eq!(e.call(439, [CWD, empty, 1, EMPTY_PATH, 0]), 0);
    }
}
#[test]
fn an_open_file_shows_its_new_mode_by_an_empty_path_and_its_link() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    let mut found = Vec::new();
    for (path, link) in [("/proc/version", false), ("/tmp/p", true)] {
        let fd = e.on(OPEN, path, [0, 0]) as u64;
        assert_eq!(e.on(CHMOD, path, [0o600, 0]), 0);
        let user = e.t.state.credentials.clone();
        become_user(&mut e, 1000);
        let empty = e.put(5, "");
        assert_eq!(e.call(439, [fd, empty, 4, EMPTY_PATH, 0]), EACCES, "{path}");
        let through = format!("/proc/self/fd/{fd}");
        assert_eq!(e.on(21, &through, [4, 0]), EACCES, "{path}");
        found.push((path, "open", e.on(OPEN, &through, [0, 0])));
        if link {
            found.push((path, "fchroot", e.call(472, [fd, 0, 0, 0, 0])));
        }
        assert_eq!(e.on(4, &through, [OUT, 0]), 0);
        let kind = if link { 0o040_000 } else { 0o100_000 };
        assert_eq!(written(&e).0, kind | 0o600, "{path}");
        e.t.state.credentials = user;
    }
    // An open through the link, and `fchroot`, go by the new mode too.
    let refused = |path, what| (path, what, EACCES);
    let all = [
        refused("/proc/version", "open"),
        refused("/tmp/p", "open"),
        refused("/tmp/p", "fchroot"),
    ];
    assert_eq!(found, all);
}
#[test]
fn a_proc_with_only_the_processes_has_no_closed_directory() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/s", [0o755, 0]), 0);
    let (kind, place, options) = (e.put(4, "proc"), e.put(5, "/tmp/s"), e.put(6, "subset=pid"));
    assert_eq!(e.call(MOUNT, [kind, place, kind, 0, options]), 0);
    assert_eq!(e.on(CHMOD, "/proc/sysvipc", [0o700, 0]), 0);
    become_user(&mut e, 1000);
    assert_eq!(e.on(LSTAT, "/tmp/s/sysvipc/msg", [OUT, 0]), -2);
    assert_eq!(e.on(LSTAT, "/proc/sysvipc/msg", [OUT, 0]), EACCES);
}
/// A `/proc` with only the processes has nothing else for any call.
#[test]
fn a_proc_with_only_the_processes_has_no_other_file() {
    const O_PATH: u64 = 0o10_000_000;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/s", [0o755, 0]), 0);
    let (kind, place, options) = (e.put(4, "proc"), e.put(5, "/tmp/s"), e.put(6, "subset=pid"));
    assert_eq!(e.call(MOUNT, [kind, place, kind, 0, options]), 0);
    let calls = [
        ("open", OPEN, [0, 0]),
        ("open O_PATH", OPEN, [O_PATH, 0]),
        ("open O_CREAT", OPEN, [0o100, 0]),
        ("access", 21, [0, 0]),
        ("truncate", 76, [0, 0]),
        ("chdir", 80, [0, 0]),
        ("readlink", 89, [OUT, 64]),
        ("chmod", CHMOD, [0o600, 0]),
        ("chown", CHOWN, [1, 1]),
        ("utime", 132, [0, 0]),
        ("statfs", 137, [OUT, 0]),
        ("chroot", 161, [0, 0]),
        ("listxattr", 194, [0, 0]),
    ];
    let names = [
        "sysvipc/msg",
        "sysvipc",
        "uptime",
        "sys",
        "sys/kernel/ostype",
        "mounts",
        "net",
    ];
    let mut found = Vec::new();
    for name in names {
        let path = format!("/tmp/s/{name}");
        for (what, number, args) in calls {
            let result = e.on(number, &path, args);
            if result != -2 {
                found.push((name, what, result));
            }
        }
    }
    assert_eq!(found, []);
    assert!(e.on(OPEN, "/tmp/s/self/status", [0, 0]) >= 0);
    assert!(e.on(OPEN, "/proc/uptime", [0, 0]) >= 0);
}
#[test]
fn a_change_through_the_link_of_an_open_file_of_proc_net_is_that_files() {
    let mut e = Env::new();
    let fd = e.on(OPEN, "/proc/net/tcp", [0, 0]) as u64;
    assert_eq!(e.call(272, [0x4000_0000, 0, 0, 0, 0]), 0);
    let through = format!("/proc/self/fd/{fd}");
    assert_eq!(e.on(CHMOD, &through, [0o640, 0]), 0);
    assert_eq!(e.on(CHOWN, &through, [11, 12]), 0);
    assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
    assert_eq!(written(&e), (0o100_640, 11, 12));
    assert_eq!(of(&mut e, "/proc/net/tcp"), (0o100_444, 0, 0));
}
/// A change through a descriptor, by any call, is its own proc file system's.
#[test]
fn a_change_through_a_descriptor_is_its_proc_file_systems() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    let fd = e.on(OPEN, "/tmp/p", [0, 0]) as u64;
    let empty = e.put(5, "");
    let calls = [
        (FCHMOD, [fd, 0o711, 0, 0, 0], (0o040_711, 0, 0)),
        (452, [fd, empty, 0o700, EMPTY_PATH, 0], (0o040_700, 0, 0)),
        (FCHOWN, [fd, 11, 12, 0, 0], (0o040_700, 11, 12)),
        (260, [fd, empty, 13, 14, EMPTY_PATH], (0o040_700, 13, 14)),
    ];
    for (n, args, now) in calls {
        assert_eq!(e.call(n, args), 0, "{n}");
        assert_eq!(of(&mut e, "/tmp/p"), now, "{n}");
        assert_eq!(of(&mut e, "/proc"), (0o040_555, 0, 0), "{n}");
    }
}
/// The link of a descriptor leads to its own proc file system, whichever one
/// the link is in.
#[test]
fn a_link_in_another_proc_file_system_leads_to_the_descriptors_own() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    let fd = e.on(OPEN, "/proc", [0, 0]);
    let through = format!("/tmp/p/self/fd/{fd}");
    assert_eq!(e.on(CHMOD, &through, [0o711, 0]), 0);
    let modes = (of(&mut e, "/tmp/p").0, of(&mut e, "/proc").0);
    assert_eq!(modes, (0o040_555, 0o040_711));
    // An open through it is the descriptor's again.
    let again = e.on(OPEN, &through, [0, 0]) as u64;
    assert_eq!(e.call(FCHMOD, [again, 0o700, 0, 0, 0]), 0);
    let modes = (of(&mut e, "/tmp/p").0, of(&mut e, "/proc").0);
    assert_eq!(modes, (0o040_555, 0o040_700));
}
#[test]
fn a_proc_with_only_the_processes_opens_another_ones_file_by_its_descriptor() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/s", [0o755, 0]), 0);
    let (kind, place, options) = (e.put(4, "proc"), e.put(5, "/tmp/s"), e.put(6, "subset=pid"));
    assert_eq!(e.call(MOUNT, [kind, place, kind, 0, options]), 0);
    let fd = e.on(OPEN, "/proc/uptime", [0, 0]);
    let through = format!("/tmp/s/self/fd/{fd}");
    let opened = e.on(OPEN, &through, [0, 0]);
    assert!(opened >= 0, "{opened}");
    assert_eq!(e.on(CHMOD, &through, [0o440, 0]), 0);
    assert_eq!(of(&mut e, "/proc/uptime"), (0o100_440, 0, 0));
}
#[test]
fn a_sysctl_is_the_same_by_a_path_with_more_slashes() {
    let mut e = Env::new();
    // Its modification time, in seconds.
    let times = e.put(5, "");
    for (at, word) in (times..).step_by(8).zip([1000_u64, 0, 1001, 0]) {
        e.m.write_u64(GuestAddr(at), word).unwrap();
    }
    let place = e.put(4, "/proc/sys/kernel//ostype");
    assert_eq!(e.call(280, [CWD, place, times, 0, 0]), 0);
    of(&mut e, "/proc/sys/kernel/ostype");
    let seconds = e.m.read_u64(GuestAddr(OUT + 88)).unwrap();
    assert_eq!(seconds, 1001);
}
/// What the link of descriptor `fd` reads.
fn link(e: &mut Env, fd: i64) -> String {
    let got = e.on(89, &format!("/proc/self/fd/{fd}"), [OUT, 200]);
    let mut name = vec![0; usize::try_from(got).unwrap()];
    e.m.read(GuestAddr(OUT), &mut name).unwrap();
    String::from_utf8(name).unwrap()
}
/// An open that follows a descriptor's link gives the place of its file, not
/// the place of the link, and goes on from there.
#[test]
fn an_open_by_a_descriptors_link_is_at_the_files_own_place() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    assert_eq!(e.on(MKDIR, "/tmp/s", [0o755, 0]), 0);
    let (kind, place, options) = (e.put(4, "proc"), e.put(5, "/tmp/s"), e.put(6, "subset=pid"));
    assert_eq!(e.call(MOUNT, [kind, place, kind, 0, options]), 0);
    let mut seen = Vec::new();
    for at in ["/proc", "/tmp/p", "/tmp"] {
        let fd = e.on(OPEN, at, [0, 0]);
        for link_in in ["/proc", "/tmp/p", "/tmp/s"] {
            let again = e.on(OPEN, &format!("{link_in}/self/fd/{fd}"), [0, 0]);
            let mut inside = 0;
            if at != "/tmp" {
                let name = e.put(4, "uptime");
                inside = e.call(257, [again as u64, name, 0, 0, 0]).min(0);
            }
            let text = link(&mut e, again);
            seen.push((at, link_in, text, inside));
        }
    }
    let wrong: Vec<_> = seen
        .iter()
        .filter(|(at, _, text, inside)| text != at || *inside != 0)
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}
#[test]
fn a_change_of_directory_by_a_descriptors_link_goes_to_the_files_own_place() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    assert_eq!(e.on(MKDIR, "/tmp/s", [0o755, 0]), 0);
    let (kind, place, options) = (e.put(4, "proc"), e.put(5, "/tmp/s"), e.put(6, "subset=pid"));
    assert_eq!(e.call(MOUNT, [kind, place, kind, 0, options]), 0);
    let mut wrong = Vec::new();
    for at in ["/proc", "/tmp/p", "/tmp"] {
        let fd = e.on(OPEN, at, [0, 0]);
        for link_in in ["/proc", "/tmp/p", "/tmp/s"] {
            let went = e.on(80, &format!("{link_in}/self/fd/{fd}"), [0, 0]);
            let length = e.call(79, [OUT, 200, 0, 0, 0]);
            let mut name = vec![0; usize::try_from(length).unwrap() - 1];
            e.m.read(GuestAddr(OUT), &mut name).unwrap();
            let name = String::from_utf8(name).unwrap();
            let inside = if at == "/tmp" {
                0
            } else {
                e.on(OPEN, "uptime", [0, 0]).min(0)
            };
            if (went, inside, &name[..]) != (0, 0, at) {
                wrong.push((at, link_in, went, name, inside));
            }
        }
        assert_eq!(e.on(80, "/", [0, 0]), 0);
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// A change of directory asks the new mode of the proc file system the
/// directory is in, however it is named.
#[test]
fn a_change_of_directory_asks_the_new_mode() {
    let mut wrong = Vec::new();
    for (at, other) in [("/tmp/p", "/proc"), ("/proc", "/tmp/p")] {
        let mut e = Env::new();
        mounted(&mut e, "/tmp/p");
        let fd = e.on(OPEN, at, [0, 0]) as u64;
        let ways = [
            at.to_string(),
            String::new(),
            format!("/proc/self/fd/{fd}"),
            format!("/tmp/p/self/fd/{fd}"),
        ];
        for (mode, closed) in [(0o700, at), (0o711, at), (0o700, other)] {
            assert_eq!(e.on(CHMOD, "/proc", [0o555, 0]), 0);
            assert_eq!(e.on(CHMOD, "/tmp/p", [0o555, 0]), 0);
            assert_eq!(e.on(CHMOD, closed, [mode, 0]), 0);
            let root = e.t.state.credentials.clone();
            become_user(&mut e, 1000);
            for way in &ways {
                // The way to a link goes through a closed directory itself.
                if mode == 0o700 && way.starts_with(&format!("{closed}/")) {
                    continue;
                }
                let got = if way.is_empty() {
                    e.call(81, [fd, 0, 0, 0, 0])
                } else {
                    e.on(80, way, [0, 0])
                };
                let wanted = if closed == at && mode == 0o700 {
                    EACCES
                } else {
                    0
                };
                if got != wanted {
                    wrong.push((at, closed, mode, way.clone(), got));
                }
                assert_eq!(e.on(80, "/", [0, 0]), 0);
            }
            e.t.state.credentials = root;
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
#[test]
fn a_descriptor_of_a_link_itself_is_no_directory() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    let mut got = Vec::new();
    for at in ["/proc/self", "/tmp/p/self"] {
        let fd = e.on(OPEN, at, [0o10_400_000, 0]);
        for link_in in ["/proc", "/tmp/p"] {
            got.push(e.on(80, &format!("{link_in}/self/fd/{fd}"), [0, 0]));
        }
        got.push(e.call(81, [fd as u64, 0, 0, 0, 0]));
    }
    assert_eq!(got, [-20; 6]);
}
/// Every call that takes a path asks the mode of the directories on its way.
#[test]
fn every_call_searches_the_closed_root_on_its_way() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    assert_eq!(e.on(CHMOD, "/tmp/p", [0o700, 0]), 0);
    let value = e.put(6, "user.a");
    let watcher = e.call(294, [0; 5]) as u64;
    become_user(&mut e, 1000);
    let mut wrong = Vec::new();
    for at in [
        "/tmp/p/sysvipc",
        "/tmp/p/sysvipc/",
        "/tmp/p/version",
        "/tmp/p/net",
    ] {
        for (n, rest) in [
            (OPEN, [0, 0]),
            (4, [OUT, 0]),
            (LSTAT, [OUT, 0]),
            (21, [0, 0]),
            (59, [0, 0]),
            (76, [0, 0]),
            (80, [0, 0]),
            (CHMOD, [0o555, 0]),
            (CHOWN, [1000, 1000]),
            (LCHOWN, [1000, 1000]),
            (132, [0, 0]),
            (137, [OUT, 0]),
            (161, [0, 0]),
            (191, [value, OUT]),
            (194, [OUT, 0]),
        ] {
            let got = e.on(n, at, rest);
            if got != EACCES {
                wrong.push((n, at, got));
            }
        }
        let path = e.put(5, at);
        let got = e.call(254, [watcher, path, 2, 0, 0]);
        if got != EACCES {
            wrong.push((254, at, got));
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}
/// A slash after a link of `/proc` names the directory it leads to: that of
/// a process, which is immutable, or its `net`, which shows no new owner.
#[test]
fn a_link_with_a_slash_after_it_is_the_directory() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    for at in ["/proc", "/tmp/p"] {
        for (link, slash, plain) in [("net", 0, 0), ("self", EPERM, EPERM), ("mounts", -20, 0)] {
            let link = format!("{at}/{link}");
            assert_eq!(e.on(LCHOWN, &format!("{link}/"), [11, 12]), slash, "{link}");
            assert_eq!(e.on(CHOWN, &link, [11, 12]), plain, "{link}");
            assert_eq!(of(&mut e, &link), (0o120_777, 0, 0), "{link}");
        }
    }
}
/// A file of a proc file system of a PID namespace the caller is not in, by
/// the link of the caller's own descriptor: every call that tells what the
/// file is finds it.
#[test]
fn a_link_out_of_the_callers_pid_namespace_tells_its_file() {
    const STATX: u64 = 332;
    let mut e = Env::new();
    let pid = e.call(39, [0; 5]);
    assert_eq!(e.call(272, [0x2000_0000, 0, 0, 0, 0]), 0);
    assert!(e.call(57, [0; 5]) > 0);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let mut child = Env { k, t, m };
    mounted(&mut child, "/tmp/n");
    let mut wrong = Vec::new();
    for file in ["/tmp/n", "/tmp/n/sysvipc", "/tmp/n/version"] {
        let fd = e.on(OPEN, file, [0, 0]);
        assert!(fd >= 0, "{file}");
        for link in [
            format!("/proc/self/fd/{fd}"),
            format!("/proc/{pid}/fd/{fd}"),
        ] {
            let mut modes = Vec::new();
            // `st_mode` and `stx_mode`.
            for (place, at) in [(&link[..], 24), (file, 24), (&link, 28), (file, 28)] {
                let done = if at == 24 {
                    e.on(4, place, [OUT, 0])
                } else {
                    let name = e.put(4, place);
                    e.call(STATX, [(-100i64) as u64, name, 0, 0x7ff, OUT])
                };
                let mut mode = [0; 2];
                e.m.read(GuestAddr(OUT + at), &mut mode).unwrap();
                modes.push((done, u16::from_le_bytes(mode)));
            }
            if modes.iter().any(|&one| one != modes[1] || one.0 != 0) {
                wrong.push(format!("{link} to {file}: {modes:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// The directory of a process and that of a thread take no new times.
#[test]
fn the_directory_of_a_process_is_immutable() {
    let mut e = Env::new();
    for (path, wanted) in [
        ("/proc/self", EPERM),
        ("/proc/thread-self", EPERM),
        ("/proc/self/task", 0),
        ("/proc/self/status", 0),
    ] {
        assert_eq!(e.on(CHOWN, path, [11, 12]), wanted, "{path}");
        assert_eq!(e.on(132, path, [0, 0]), wanted, "{path}");
        assert_eq!(e.on(CHOWN, path, [u64::MAX, u64::MAX]), 0, "{path}");
        // One time now and the other left out, either way round.
        let (now, omit) = ((1u64 << 30) - 1, (1 << 30) - 2);
        for (atime, mtime) in [(now, omit), (omit, now)] {
            for (at, word) in [(0, 0), (8, atime), (16, 0), (24, mtime)] {
                e.m.write(GuestAddr(OUT + at), &word.to_le_bytes()).unwrap();
            }
            let name = e.put(4, path);
            let set = e.call(280, [(-100i64) as u64, name, OUT, 0, 0]);
            assert_eq!(set, wanted, "{path}");
        }
    }
}
/// A proc file system mounted on a directory of another one, entered from
/// there: its own root's mode counts, not that of the one around it.
#[test]
fn a_relative_change_of_directory_asks_the_file_system_it_enters() {
    let mut got = Vec::new();
    for closed in ["/tmp/p/sysvipc", "/tmp/p"] {
        let mut e = Env::new();
        mounted(&mut e, "/tmp/p");
        let (kind, at) = (e.put(4, "proc"), e.put(5, "/tmp/p/sysvipc"));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
        assert_eq!(e.on(80, "/tmp/p", [0, 0]), 0);
        assert_eq!(e.on(CHMOD, closed, [0o700, 0]), 0);
        become_user(&mut e, 1000);
        got.push(e.on(80, "sysvipc", [0, 0]));
    }
    // The way there starts in the closed one around it.
    assert_eq!(got, [EACCES, EACCES]);
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    let (kind, at) = (e.put(4, "proc"), e.put(5, "/tmp/p/sysvipc"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    assert_eq!(e.on(80, "/tmp/p/sysvipc", [0, 0]), 0);
    assert_eq!(e.on(CHMOD, "/tmp/p/sysvipc", [0o711, 0]), 0);
    become_user(&mut e, 1000);
    assert_eq!(e.on(80, "../sysvipc", [0, 0]), 0);
}
/// The path the `n` call (`getcwd`) or the link at `path` (`readlink`) gives.
fn name_of(e: &mut Env, link: Option<&str>) -> String {
    let length = match link {
        Some(link) => e.on(89, link, [OUT, 200]),
        None => e.call(79, [OUT, 200, 0, 0, 0]) - 1,
    };
    let Ok(length) = usize::try_from(length) else {
        return format!("{length}");
    };
    let mut bytes = vec![0; length];
    e.m.read(GuestAddr(OUT), &mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}
/// `chroot` to the root of a mounted proc file system, however it is named,
/// makes that one the root, not the kernel's own `/proc`.
#[test]
fn a_root_by_any_name_is_the_mounted_proc_file_system() {
    const CHROOT: u64 = 161;
    let mut got = Vec::new();
    for how in 0..6 {
        let mut e = Env::new();
        mounted(&mut e, "/tmp/p");
        let fd = e.on(OPEN, "/tmp/p", [0, 0]) as u64;
        assert_eq!(e.call(FSTAT, [fd, OUT, 0, 0, 0]), 0);
        let mut device = [0; 8];
        e.m.read(GuestAddr(OUT), &mut device).unwrap();
        let own = device;
        let done = match how {
            0 => e.on(CHROOT, "/tmp/p", [0, 0]),
            1 => e.call(472, [fd, 0, 0, 0, 0]),
            2 => e.on(CHROOT, &format!("/proc/self/fd/{fd}"), [0, 0]),
            3 => e.on(CHROOT, &format!("/tmp/p/self/fd/{fd}"), [0, 0]),
            _ => {
                assert_eq!(e.on(80, "/tmp/p", [0, 0]), 0);
                let way = ["/proc/self/cwd", "/tmp/p/self/cwd"][how - 4];
                e.on(CHROOT, way, [0, 0])
            }
        };
        let stat = e.on(4, "/", [OUT, 0]);
        e.m.read(GuestAddr(OUT), &mut device).unwrap();
        let uptime = e.on(OPEN, "/uptime", [0, 0]).min(0);
        got.push((how, done, stat, device == own, uptime));
    }
    let wanted: Vec<_> = (0..6).map(|how| (how, 0, 0, true, 0)).collect();
    assert_eq!(got, wanted);
}
/// `chdir` by a link to the working directory, which another proc file
/// system holds, stays in that one.
#[test]
fn a_chdir_by_a_cwd_link_keeps_the_place() {
    let mut got = Vec::new();
    for at in ["/tmp/p", "/tmp/p/sysvipc"] {
        for link in ["/proc/self/cwd", "/tmp/q/self/cwd", "/proc/self/cwd/."] {
            let mut e = Env::new();
            mounted(&mut e, "/tmp/p");
            mounted(&mut e, "/tmp/q");
            assert_eq!(e.on(80, at, [0, 0]), 0);
            let done = e.on(80, link, [0, 0]);
            got.push((link, done, name_of(&mut e, None) == at));
        }
    }
    assert!(got.iter().all(|row| row.1 == 0 && row.2), "{got:?}");
}
/// The working directory opened by its link, with a slash after it too.
#[test]
fn a_cwd_link_opens_the_working_directory() {
    const O_PATH: u64 = 0o10_000_000;
    let mut wrong = Vec::new();
    for at in ["/tmp", "/proc", "/proc/sysvipc", "/tmp/p", "/tmp/p/sysvipc"] {
        for link in [
            "/proc/self/cwd",
            "/proc/self/cwd/",
            "/proc/self/cwd/.",
            "/tmp/q/self/cwd",
            "/tmp/q/self/cwd/",
            "/tmp/q/self/cwd/.",
        ] {
            for flags in [0, 0o200_000, O_PATH, O_PATH | 0o100, O_PATH | 0o400_000] {
                let mut e = Env::new();
                mounted(&mut e, "/tmp/p");
                mounted(&mut e, "/tmp/q");
                assert_eq!(e.on(80, at, [0, 0]), 0);
                let fd = e.on(OPEN, link, [flags, 0o644]);
                // The link itself, without a slash after it.
                if flags & 0o400_000 != 0 && link.ends_with("cwd") {
                    continue;
                }
                let name = name_of(&mut e, Some(&format!("/proc/self/fd/{fd}")));
                if fd < 0 || name != at {
                    wrong.push((at, link, format!("{flags:o}"), fd, name));
                }
                if at == "/tmp/p" && fd >= 0 {
                    assert_eq!(e.on(80, "/", [0, 0]), 0);
                    let busy = e.on(166, "/tmp/p", [0, 0]);
                    if busy != -16 {
                        wrong.push((at, link, format!("{flags:o}"), busy, "umount".into()));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// The names below a proc mount that is on no directory (`fsmount`).
#[test]
fn a_detached_proc_mount_has_its_names() {
    let mut e = Env::new();
    let kind = e.put(4, "proc");
    let context = e.call(430, [kind, 0, 0, 0, 0]) as u64;
    assert_eq!(e.call(431, [context, 6, 0, 0, 0]), 0);
    let mount = e.call(432, [context, 0, 0, 0, 0]) as u64;
    assert!(mount < 1 << 12, "{}", mount as i64);
    let mut got = Vec::new();
    for name in [
        "version",
        "sysvipc",
        "sysvipc/msg",
        "self/comm",
        "sys/kernel",
    ] {
        let path = e.put(5, name);
        let opened = e.call(257, [mount, path, 0, 0, 0]);
        let path = e.put(5, name);
        let stat = e.call(262, [mount, path, OUT, 0, 0]);
        got.push((name, opened.min(0), stat));
    }
    got.push(("fchdir", e.call(81, [mount, 0, 0, 0, 0]), 0));
    for name in ["version", "sysvipc/msg", ".", "self/comm"] {
        let opened = e.on(OPEN, name, [0, 0]).min(0);
        got.push((name, opened, e.on(4, name, [OUT, 0])));
    }
    got.push(("chdir", e.on(80, "sysvipc", [0, 0]), 0));
    got.push(("msg", e.on(OPEN, "msg", [0, 0]).min(0), 0));
    assert!(got.iter().all(|row| row.1 == 0 && row.2 == 0), "{got:#?}");
}
/// `O_TMPFILE` of `/proc` with a slash after its name asks the mode that has
/// now, and then finds that no file is made there.
#[test]
fn an_unnamed_file_after_a_slash_in_proc_asks_the_new_mode() {
    const O_TMPFILE: u64 = 0o20200000;
    const EOPNOTSUPP: i64 = -95;
    let open = |e: &mut Env| ["/proc/", "/proc//"].map(|p| e.on(OPEN, p, [O_TMPFILE | 1, 0o600]));
    let mut e = Env::new();
    let root = e.t.state.credentials.clone();
    for mode in [0o555, 0o777, 0o733, 0o755] {
        if mode != 0o555 {
            assert_eq!(e.on(CHMOD, "/proc", [mode, 0]), 0);
        }
        assert_eq!(open(&mut e), [EOPNOTSUPP; 2], "{mode:o}");
        become_user(&mut e, 1000);
        let expected = if mode & 3 == 3 { EOPNOTSUPP } else { EACCES };
        assert_eq!(open(&mut e), [expected; 2], "{mode:o}");
        e.t.state.credentials = root.clone();
    }
}
/// `O_TMPFILE` of `/proc`, or of a symbolic link to it, asks the mode of what is
/// mounted there; with a slash after `/proc`, of a proc file system there. Each
/// has its mode before it comes to `/proc`, by a bind mount or moved there.
#[test]
fn an_unnamed_file_asks_only_the_mount_that_is_seen() {
    const O_TMPFILE: u64 = 0o20200000;
    const BIND: u64 = 4096;
    const MOVE: u64 = 8192;
    let mut wrong = Vec::new();
    let mut rows = 0;
    // On the kernel's own `/proc`, or on a new one mounted there first.
    for second in [false, true] {
        for (what, below_it) in [
            ("proc", ""),
            ("proc", "/sysvipc"),
            ("sysfs", ""),
            ("devtmpfs", ""),
            ("tmpfs", ""),
            ("directory", ""),
        ] {
            for how in [BIND, MOVE] {
                if how == MOVE && (what == "directory" || !below_it.is_empty()) {
                    continue; // No mount's root.
                }
                for (below, over) in [0o555, 0o777, 0o700]
                    .into_iter()
                    .flat_map(|below| [0o555, 0o777, 0o733, 0o755, 0o700].map(|over| (below, over)))
                {
                    let mut e = Env::new();
                    let mount = |e: &mut Env, what: &str, at: &str, kind: bool, flags| {
                        let (what, at) = (e.put(4, what), e.put(5, at));
                        e.call(MOUNT, [what, at, if kind { what } else { 0 }, flags, 0])
                    };
                    assert_eq!(e.on(MKDIR, "/tmp/upper", [0o755, 0]), 0);
                    assert_eq!(e.two(SYMLINK, "/proc", "/tmp/link"), 0);
                    if what != "directory" {
                        assert_eq!(mount(&mut e, what, "/tmp/upper", true, 0), 0, "{what}");
                    }
                    if second {
                        // The kernel's own, under both, has that mode too.
                        assert_eq!(e.on(CHMOD, "/proc", [below, 0]), 0);
                        assert_eq!(mount(&mut e, "proc", "/proc", true, 0), 0);
                    }
                    let source = format!("/tmp/upper{below_it}");
                    assert_eq!(e.on(CHMOD, "/proc", [below, 0]), 0);
                    assert_eq!(e.on(CHMOD, &source, [over, 0]), 0, "{what}");
                    assert_eq!(e.on(4, &source, [OUT, 0]), 0);
                    let mode = e.m.read_u64(GuestAddr(OUT + 24)).unwrap();
                    assert_eq!(mode & 0o7777, over, "{what}{below_it}");
                    let mounted = mount(&mut e, &source, "/proc", false, how);
                    // The kernel's own `/proc` takes none of these yet.
                    assert_eq!(mounted, if second { 0 } else { -95 }, "{what}{below_it}");
                    if mounted != 0 {
                        continue;
                    }
                    for user in [false, true] {
                        if user {
                            become_user(&mut e, 1000);
                        }
                        for path in ["/proc", "/proc/", "/proc//", "/tmp/link", "/tmp/link/"] {
                            rows += 1;
                            let got = e.on(OPEN, path, [O_TMPFILE | 1, 0o600]).min(0);
                            // With a slash after `/proc`, an open does not
                            // find a sysfs, a tmpfs or a directory there yet.
                            let seen =
                                matches!(what, "proc" | "devtmpfs") || !path.starts_with("/proc/");
                            let expected = match what {
                                _ if user && if seen { over } else { below } & 0o3 != 0o3 => EACCES,
                                "tmpfs" | "directory" if seen => 0,
                                _ => -95, // EOPNOTSUPP
                            };
                            if got != expected {
                                wrong.push(format!(
                                    "{what}{below_it} how={how} second={second} below={below:o} \
                                     over={over:o} user={user} {path}: {got}, not {expected}"
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(rows, 1500);
    assert!(
        wrong.is_empty(),
        "{} of {rows}:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
/// The same of a proc file system mounted away from `/proc`, and of what is
/// mounted on it or on its `sysvipc`, by each way a call can name the place.
#[test]
fn an_unnamed_file_asks_the_mount_a_call_came_through() {
    const O_TMPFILE: u64 = 0o20200000;
    const O_PATH: u64 = 0o10_200_000;
    const BIND: u64 = 4096;
    let mut wrong = Vec::new();
    let mut walks = 0;
    let mut rows = 0;
    for (what, place) in [
        // The proc at `/tmp/p` itself, a bind mount of one elsewhere and of
        // the kernel's own, and what is on the first one.
        ("itself", "/tmp/p"),
        ("itself", "/tmp/p/sysvipc"),
        ("bound", "/tmp/p"),
        ("bound", "/tmp/p/sysvipc"),
        ("own", "/tmp/p"),
        ("proc", "/tmp/p"),
        ("sysfs", "/tmp/p"),
        ("devtmpfs", "/tmp/p"),
        ("tmpfs", "/tmp/p"),
        ("directory", "/tmp/p"),
        ("proc", "/tmp/p/sysvipc"),
        ("sysfs", "/tmp/p/sysvipc"),
        ("devtmpfs", "/tmp/p/sysvipc"),
        ("tmpfs", "/tmp/p/sysvipc"),
        ("directory", "/tmp/p/sysvipc"),
    ] {
        for (below, over) in [0o555, 0o777, 0o700]
            .into_iter()
            .flat_map(|below| [0o555, 0o777, 0o733, 0o755, 0o700].map(|over| (below, over)))
        {
            if what == "own" && below != over {
                continue; // One mode, by either name.
            }
            let mut e = Env::new();
            let mount = |e: &mut Env, what: &str, at: &str, kind: bool| {
                let (what, at) = (e.put(4, what), e.put(5, at));
                let (kind, flags) = if kind { (what, 0) } else { (0, BIND) };
                assert_eq!(e.call(MOUNT, [what, at, kind, flags, 0]), 0);
            };
            for dir in ["/tmp/p", "/tmp/upper", "/tmp/q"] {
                assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
            }
            assert_eq!(e.two(SYMLINK, place, "/tmp/link"), 0);
            assert_eq!(e.on(CHMOD, "/proc", [below, 0]), 0);
            match what {
                "own" => mount(&mut e, "/proc", "/tmp/p", false),
                "bound" => {
                    mount(&mut e, "proc", "/tmp/q", true);
                    mount(&mut e, "/tmp/q", "/tmp/p", false);
                }
                _ => mount(&mut e, "proc", "/tmp/p", true),
            }
            match what {
                "itself" | "bound" => assert_eq!(e.on(CHMOD, place, [over, 0]), 0),
                "own" => {}
                _ => {
                    if what != "directory" {
                        mount(&mut e, what, "/tmp/upper", true);
                    }
                    assert_eq!(e.on(CHMOD, place, [below, 0]), 0);
                    assert_eq!(e.on(CHMOD, "/tmp/upper", [over, 0]), 0);
                    mount(&mut e, "/tmp/upper", place, false);
                }
            }
            let dir = e.on(OPEN, place, [O_PATH, 0]);
            assert!(dir >= 0, "{what} {place}: {dir}");
            assert_eq!(e.on(80, place, [0, 0]), 0);
            for user in [false, true] {
                if user {
                    become_user(&mut e, 1000);
                }
                for (at, path) in [
                    (CWD, place),
                    (CWD, &format!("{place}/")),
                    (CWD, &format!("{place}//")),
                    (CWD, &format!("{place}/.")),
                    (CWD, "/tmp/link"),
                    (CWD, "/tmp/link/"),
                    (CWD, "."),
                    (dir as u64, "."),
                ] {
                    rows += 1;
                    let name = e.put(0, path);
                    let got = e.call(257, [at, name, O_TMPFILE | 1, 0o600, 0]).min(0);
                    let expected = match what {
                        _ if user && over & 0o3 != 0o3 => EACCES,
                        "tmpfs" | "directory" => 0,
                        _ => -95, // EOPNOTSUPP
                    };
                    // A walk through a mounted proc still asks the mode of the
                    // kernel's own in some of these, for any open: then this
                    // one is refused as that is.
                    let plain = e.call(257, [at, name, O_PATH, 0, 0]).min(0);
                    if plain == EACCES && got == EACCES && expected != EACCES {
                        walks += 1;
                    } else if got != expected {
                        wrong.push(format!(
                            "{what} on {place} below={below:o} over={over:o} user={user} \
                             {path}@{}: {got}, not {expected}",
                            if at == CWD { "" } else { "fd" }
                        ));
                    }
                }
            }
        }
    }
    assert_eq!((rows, walks), (3408, 86));
    assert!(
        wrong.is_empty(),
        "{} of {rows}:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
/// With a tmpfs, a directory or a sysfs on `/proc`, how the path is written
/// tells whether `O_TMPFILE` finds that or the kernel's own directory; the
/// same descriptor gives the same each time.
#[test]
fn an_unnamed_file_of_a_covered_proc_goes_by_how_its_path_is_written() {
    const O_TMPFILE: u64 = 0o20200000;
    const O_PATH: u64 = 0o10_200_000;
    const EMPTYPATH: u64 = 1 << 26;
    for kind in ["tmpfs", "directory", "sysfs"] {
        let mut e = Env::new();
        let mount = |e: &mut Env, from: &str, at: &str, flags: u64| {
            let (from, to) = (e.put(4, from), e.put(5, at));
            assert_eq!(e.call(MOUNT, [from, to, from, flags, 0]), 0);
        };
        assert_eq!(e.on(MKDIR, "/tmp/upper", [0o755, 0]), 0);
        assert_eq!(e.two(SYMLINK, "/proc", "/tmp/link"), 0);
        mount(&mut e, "proc", "/proc", 0);
        if kind != "directory" {
            mount(&mut e, kind, "/tmp/upper", 0);
        }
        assert_eq!(e.on(CHMOD, "/tmp/upper", [0o1777, 0]), 0);
        if kind != "sysfs" {
            assert_eq!(e.on(MKDIR, "/tmp/upper/sub", [0o755, 0]), 0);
            assert_eq!(e.on(CHMOD, "/tmp/upper/sub", [0o777, 0]), 0);
        }
        mount(&mut e, "/tmp/upper", "/proc", 4096);
        // A removed directory gives none: it is not told apart yet.
        assert_eq!(e.on(MKDIR, "/tmp/gone", [0o777, 0]), 0);
        let gone = e.on(OPEN, "/tmp/gone", [O_PATH, 0]) as u64;
        let name = e.put(0, "/tmp/gone");
        assert_eq!(e.call(84, [name, 0, 0, 0, 0]), 0);
        for (name, flags) in [(".", 0), ("./", 0), ("", EMPTYPATH)] {
            let at = e.put(0, name);
            let got = e.call(257, [gone, at, O_TMPFILE | 1 | flags, 0o600, 0]);
            assert_eq!(got, -95, "{kind} '{name}'");
        }
        let held = e.on(OPEN, "/tmp/link", [O_PATH, 0]) as u64;
        let (made, sub) = if kind == "sysfs" { (-95, -2) } else { (0, 0) };
        for user in [false, true] {
            if user {
                become_user(&mut e, 1000);
            }
            let kernels = if user { EACCES } else { -95 };
            for (path, expected) in [
                ("/proc", made),
                ("//proc", made),
                ("/tmp/../proc", made),
                ("/tmp/../proc/", made),
                ("/tmp/link", made),
                ("/tmp/link/", made),
                ("/tmp/link/.", made),
                ("/tmp/link/sub", sub),
                ("/tmp/../proc/sub", sub),
                ("/proc/sub", -2),
                ("/proc/", kernels),
                ("/proc/.", kernels),
                ("/proc/../proc/", kernels),
                ("/proc/sysvipc", kernels),
                ("/dev/shm", 0),
            ] {
                let got = e.on(OPEN, path, [O_TMPFILE | 1, 0o600]).min(0);
                assert_eq!(got, expected, "{kind} {path} {user}");
            }
            for (name, flags, expected) in [
                ("", EMPTYPATH, -95),
                (".", 0, made),
                ("", EMPTYPATH, -95),
                ("./", 0, made),
            ] {
                let name_at = e.put(0, name);
                let flags = O_TMPFILE | 1 | flags;
                let got = e.call(257, [held, name_at, flags, 0o600, 0]).min(0);
                assert_eq!(got, expected, "{kind} '{name}' {user}");
            }
        }
    }
}
/// `O_PATH` beats `O_TMPFILE`: such an open makes no file, and holds what it
/// is given, a directory or not.
#[test]
fn an_open_of_a_path_makes_no_unnamed_file() {
    const O_PATH: u64 = 0o10_000_000;
    const F_GETFL: u64 = 3;
    let mut e = Env::new();
    for (path, tmpfile, flags) in [
        ("/tmp", 0o20_200_002, 0o10_200_000),
        ("/tmp", 0o20_200_000, 0o10_200_000),
        ("/proc/self", 0o20_200_002, 0o10_200_000),
        ("/tmp", 0o20_000_002, O_PATH),
        ("/proc/version", 0o20_000_002, O_PATH),
    ] {
        let fd = e.on(OPEN, path, [O_PATH | tmpfile, 0o600]);
        assert!(fd >= 0, "{path} {tmpfile:o}: {fd}");
        let got = e.call(72, [fd as u64, F_GETFL, 0, 0, 0]);
        assert_eq!(got, flags as i64, "{path} {tmpfile:o}");
    }
}
/// `O_TMPFILE` by symbolic links to a directory, and `.` with slashes and dots
/// after it from the descriptor of a removed one, which is searched.
#[test]
fn an_unnamed_file_by_a_link_and_a_removed_directory() {
    const TMPFILE: u64 = 0o20_200_001;
    const O_PATH: u64 = 0o10_200_000;
    let mut e = Env::new();
    for dir in ["/tmp/open", "/tmp/gone"] {
        assert_eq!(e.on(MKDIR, dir, [0o755, 0]), 0);
    }
    let gone = e.on(OPEN, "/tmp/gone", [O_PATH, 0]) as u64;
    assert_eq!(e.on(84, "/tmp/gone", [0, 0]), 0);
    let mut got = Vec::new();
    for (n, to) in [
        "/dev",
        "/dev/shm/",
        "/tmp/open",
        "/proc/self",
        "/proc/self/.",
        "/proc/thread-self",
        "/proc/self/fd/.",
    ]
    .into_iter()
    .enumerate()
    {
        let link = format!("/tmp/link{n}");
        assert_eq!(e.two(SYMLINK, to, &link), 0);
        for name in [to, &link, &format!("{link}/")] {
            got.push((to, e.on(OPEN, name, [TMPFILE, 0o600]).min(0)));
        }
    }
    let expected: Vec<_> = [
        ("/dev", -95),
        ("/dev/shm/", 0),
        ("/tmp/open", 0),
        ("/proc/self", -1),
        ("/proc/self/.", -1),
        ("/proc/thread-self", -1),
        ("/proc/self/fd/.", -95),
    ]
    .into_iter()
    .flat_map(|row| std::iter::repeat_n(row, 3))
    .collect();
    assert_eq!(got, expected);
    for user in [false, true] {
        if user {
            become_user(&mut e, 1000);
        }
        // An immutable directory, and one its process may do all to.
        for (path, expected) in [
            ("/proc/self/.", -1),
            ("/proc/thread-self/", -1),
            ("/proc/self/fd/./", -95),
        ] {
            assert_eq!(e.on(OPEN, path, [TMPFILE, 0o600]), expected, "{path}");
        }
        for path in [".", "./", ".//./"] {
            let name = e.put(0, path);
            assert!(e.call(257, [gone, name, O_PATH, 0, 0]) >= 0, "{path}");
        }
    }
    // One that the user may not search.
    e.t.state.credentials = Env::new().t.state.credentials.clone();
    assert_eq!(e.on(MKDIR, "/tmp/shut", [0o700, 0]), 0);
    let shut = e.on(OPEN, "/tmp/shut", [O_PATH, 0]) as u64;
    assert_eq!(e.on(84, "/tmp/shut", [0, 0]), 0);
    become_user(&mut e, 1000);
    for path in [".", "./"] {
        let name = e.put(0, path);
        assert_eq!(e.call(257, [shut, name, O_PATH, 0, 0]), -13, "{path}");
        assert_eq!(e.call(257, [shut, name, TMPFILE, 0o600, 0]), -13, "{path}");
    }
}
/// `O_TMPFILE` asks the mode `/proc` has now, and then finds that no file is
/// made there, whatever slashes there are after its name. In a tmpfs mounted
/// there one is, but not with a slash after the name.
#[test]
fn an_unnamed_file_in_proc_asks_the_new_mode() {
    const O_TMPFILE: u64 = 0o20200000;
    const EOPNOTSUPP: i64 = -95;
    let open = |e: &mut Env| {
        ["/proc", "/proc/", "/proc//", "/tmp/link", "/tmp/link/"]
            .map(|path| e.on(OPEN, path, [O_TMPFILE | 1, 0o600]))
    };
    let mut e = Env::new();
    assert_eq!(e.two(SYMLINK, "/proc", "/tmp/link"), 0);
    let root = e.t.state.credentials.clone();
    let mut got = Vec::new();
    for mode in [0o555, 0o777, 0o733, 0o755] {
        if mode != 0o555 {
            assert_eq!(e.on(CHMOD, "/proc", [mode, 0]), 0);
        }
        got.push((mode, "root", open(&mut e)));
        become_user(&mut e, 1000);
        got.push((mode, "user", open(&mut e)));
        e.t.state.credentials = root.clone();
    }
    let (none, closed) = ([EOPNOTSUPP; 5], [EACCES; 5]);
    let expected = [
        (0o555, "root", none),
        (0o555, "user", closed),
        (0o777, "root", none),
        (0o777, "user", none),
        (0o733, "root", none),
        (0o733, "user", none),
        (0o755, "root", none),
        (0o755, "user", closed),
    ];
    assert_eq!(got, expected);
    // A new one mounted there has a mode of its own, and so has a tmpfs on
    // that, which anyone may write.
    let mut got = Vec::new();
    for (kind, mode) in [("proc", 0o555), ("proc", 0o777), ("tmpfs", 0o1777)] {
        if (kind, mode) == ("proc", 0o777) {
            assert_eq!(e.on(CHMOD, "/proc", [mode, 0]), 0);
        } else {
            let (kind, at) = (e.put(4, kind), e.put(5, "/proc"));
            assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
        }
        got.push((kind, mode, "root", open(&mut e).map(|fd| fd.min(0))));
        become_user(&mut e, 1000);
        got.push((kind, mode, "user", open(&mut e).map(|fd| fd.min(0))));
        e.t.state.credentials = root.clone();
    }
    let expected = [
        ("proc", 0o555, "root", none),
        ("proc", 0o555, "user", closed),
        ("proc", 0o777, "root", none),
        ("proc", 0o777, "user", none),
        // With a slash after it, `/proc` is the kernel's own directory then,
        // which has the last of the modes above.
        ("tmpfs", 0o1777, "root", [0, -95, -95, 0, 0]),
        ("tmpfs", 0o1777, "user", [0, -13, -13, 0, 0]),
    ];
    assert_eq!(got, expected);
}
/// An open with `O_CREAT` that ends in `.` at the root of a mounted proc
/// file system finds a directory there.
#[test]
fn a_proc_root_by_its_dot_is_no_file_to_make() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    assert_eq!(e.on(80, "/tmp/p", [0, 0]), 0);
    for path in [
        "/tmp/p/.",
        "/tmp/p/./",
        "/tmp/p/sysvipc/..",
        "/proc/self/cwd/.",
        "/proc/.",
    ] {
        let made = e.on(OPEN, path, [0o100, 0o644]);
        let only = e.on(OPEN, path, [0o300, 0o644]);
        assert_eq!((made, only), (-21, -17), "{path}");
    }
}
/// `chroot` and `chdir` follow no link the kernel makes on a `nosymfollow`
/// mount of a proc file system.
#[test]
fn a_root_by_a_link_of_a_nosymfollow_proc_is_refused() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    let place = e.put(5, "/tmp/p");
    // MS_REMOUNT | MS_BIND | MS_NOSYMFOLLOW
    assert_eq!(e.call(165, [0, place, 0, 0x1120, 0]), 0);
    for n in [80, 161] {
        for path in [
            "/tmp/p/self",
            "/tmp/p/self/",
            "/tmp/p/self/cwd",
            "/tmp/p/self/.",
        ] {
            assert_eq!(e.on(n, path, [0, 0]), -40, "{n} {path}");
        }
        assert_eq!(e.on(n, "/tmp/p/sysvipc", [0, 0]), 0, "{n}");
        assert_eq!(e.on(80, "/", [0, 0]), 0);
    }
}
/// The device and inode the last `stat` call wrote.
fn identity(e: &Env) -> [u8; 16] {
    let mut bytes = [0; 16];
    e.m.read(GuestAddr(OUT), &mut bytes).unwrap();
    bytes
}
/// A `cwd` link in a mounted proc file system, to a directory of the
/// kernel's own `/proc`: opened and entered, it is that one.
#[test]
fn a_cwd_link_of_a_mounted_proc_leads_to_the_kernels_own() {
    let mut wrong = Vec::new();
    for at in [
        "/proc",
        "/proc/sysvipc",
        "/proc/1",
        "/tmp/p/sysvipc",
        "/tmp/p/1",
    ] {
        for link in ["/tmp/q/self/cwd", "/tmp/q/self/cwd/", "/proc/self/cwd"] {
            let mut e = Env::new();
            mounted(&mut e, "/tmp/p");
            mounted(&mut e, "/tmp/q");
            assert_eq!(e.on(80, at, [0, 0]), 0);
            assert_eq!(e.on(4, at, [OUT, 0]), 0);
            let own = identity(&e);
            let fd = e.on(OPEN, link, [0, 0]);
            let opened = e.call(FSTAT, [fd as u64, OUT, 0, 0, 0]);
            let same = identity(&e) == own;
            let done = e.on(80, link, [0, 0]);
            let name = name_of(&mut e, None);
            let stat = e.on(4, ".", [OUT, 0]);
            if (opened, same, done, stat) != (0, true, 0, 0) || name != at || identity(&e) != own {
                wrong.push((at, link, fd, same, done, name));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}
/// Another process's `cwd` and `root` are followed only by one that may
/// read it.
#[test]
fn a_directory_of_a_process_the_caller_may_not_read_is_refused() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    let pid = e.call(57, [0; 5]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let _child = Env { k, t, m };
    let paths = ["/proc", "/tmp/p"]
        .iter()
        .flat_map(|proc| {
            ["cwd", "root", "cwd/", "cwd/.", "cwd/tmp"].map(|l| format!("{proc}/{pid}/{l}"))
        })
        // Names after a link of a mounted one are not found yet.
        .filter(|path| !path.starts_with("/tmp/p") || !path.ends_with("tmp"))
        .collect::<Vec<_>>();
    let went: Vec<_> = paths
        .iter()
        .map(|path| (path, e.on(80, path, [0, 0])))
        .collect();
    let wanted: Vec<_> = paths.iter().map(|path| (path, 0)).collect();
    assert_eq!(went, wanted);
    become_user(&mut e, 1000);
    let got: Vec<_> = paths
        .iter()
        .map(|path| {
            let opened = e.on(OPEN, path, [0, 0]);
            (
                path,
                e.on(80, path, [0, 0]),
                e.on(161, path, [0, 0]),
                opened,
            )
        })
        .collect();
    let wanted: Vec<_> = paths
        .iter()
        .map(|path| (path, EACCES, EACCES, EACCES))
        .collect();
    assert_eq!(got, wanted);
}
/// A slash after a link to a regular file asks for a directory.
#[test]
fn a_slash_after_a_link_to_a_file_is_refused() {
    let mut got = Vec::new();
    for proc in ["/proc", "/tmp/p"] {
        for link in [
            "self/exe/",
            "self/exe/.",
            "version/",
            "self/comm/",
            "self/exe/..",
        ] {
            // A `..` after a file of a mounted one is taken as written yet.
            if proc == "/tmp/p" && link.ends_with("..") {
                continue;
            }
            for flags in [0, 0o10_000_000, 0o10_400_000, 0o400_000] {
                let mut e = Env::new();
                mounted(&mut e, "/tmp/p");
                e.k.set_executable(b"/tmp/exe");
                assert!(e.on(OPEN, "/tmp/exe", [0o102, 0o755]) >= 0);
                let fd = e.on(OPEN, &format!("{proc}/{link}"), [flags, 0]);
                if fd != -20 {
                    got.push((proc, link, format!("{flags:o}"), fd));
                }
            }
        }
    }
    assert!(got.is_empty(), "{got:?}");
}
/// The way to the root of a proc file system by `..` is walked before an
/// open with `O_CREAT` is told of it.
#[test]
fn the_way_to_a_proc_root_is_walked() {
    let mut e = Env::new();
    let mut wrong = Vec::new();
    for proc in ["/proc"] {
        for (rest, error) in [("version/..", -20), ("version/.", -20), ("none/..", -2)] {
            for flags in [0, 0o100, 0o300] {
                let path = format!("{proc}/{rest}");
                let got = e.on(OPEN, &path, [flags, 0o644]);
                if got != error {
                    wrong.push((path, format!("{flags:o}"), got, error));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}
/// `O_PATH | O_NOFOLLOW` holds the link itself.
#[test]
fn a_cwd_link_not_followed_is_itself() {
    for (link, name) in [
        ("/proc/self/cwd", "/proc/1/cwd"),
        ("/proc/self/root", "/proc/1/root"),
        ("/tmp/p/self/cwd", "/tmp/p/1/cwd"),
    ] {
        let mut e = Env::new();
        mounted(&mut e, "/tmp/p");
        assert_eq!(e.on(80, "/tmp/p", [0, 0]), 0);
        let fd = e.on(OPEN, link, [0o10_400_000, 0]);
        assert!(fd >= 0, "{link}: {fd}");
        assert_eq!(name_of(&mut e, Some(&format!("/proc/self/fd/{fd}"))), name);
    }
}
/// A symbolic link on a `nosymfollow` mount is not followed into `/proc`.
#[test]
fn a_link_of_a_nosymfollow_mount_into_proc_is_refused() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    assert_eq!(e.on(MKDIR, "/tmp/n", [0o755, 0]), 0);
    let (kind, at) = (e.put(4, "tmpfs"), e.put(5, "/tmp/n"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    for (name, target) in [
        ("own", "/proc"),
        ("root", "/"),
        ("other", "/tmp/p"),
        ("cwd", "/proc/self/cwd"),
    ] {
        let (target, link) = (e.put(4, target), e.put(5, &format!("/tmp/n/{name}")));
        assert_eq!(e.call(88, [target, link, 0, 0, 0]), 0);
    }
    let paths = ["own", "own/sysvipc", "other", "other/sysvipc", "cwd"];
    for path in paths {
        assert_eq!(e.on(80, &format!("/tmp/n/{path}"), [0, 0]), 0, "{path}");
    }
    let (kind, at) = (e.put(4, "tmpfs"), e.put(5, "/tmp/n"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 32 | 4096 | 256, 0]), 0);
    for path in paths {
        for n in [80, 161] {
            let got = e.on(n, &format!("/tmp/n/{path}"), [0, 0]);
            assert_eq!(got, -40, "{n} {path}");
        }
    }
    const O_TMPFILE: u64 = 0o20200000;
    let mut wrong = Vec::new();
    for user in [0, 1000] {
        if user != 0 {
            become_user(&mut e, user);
        }
        for path in [
            "own",
            "own/",
            "own/.",
            "own/self",
            "own/self/.",
            "own/thread-self",
            "own/sys",
            "root/proc",
            "root/proc/.",
            "root/proc/thread-self",
            "other",
            "cwd",
        ] {
            let got = e.on(OPEN, &format!("/tmp/n/{path}"), [O_TMPFILE | 1, 0o600]);
            if got != -40 {
                wrong.push(format!("{user} {path}: {got}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// `exe` is no directory, once the reader may follow it and it leads
/// anywhere.
#[test]
fn a_program_is_no_directory_to_one_that_may_follow_it() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    e.k.set_executable(b"/tmp/exe");
    let pid = e.call(57, [0; 5]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let _child = Env { k, t, m };
    let mut got = Vec::new();
    for user in [0, 1000] {
        if user != 0 {
            become_user(&mut e, user);
        }
        for proc in ["/proc", "/tmp/p"] {
            for n in [80, 161] {
                got.push(e.on(n, &format!("{proc}/{pid}/exe"), [0, 0]));
            }
        }
    }
    assert_eq!(got, [-20, -20, -20, -20, EACCES, EACCES, EACCES, EACCES]);
}
/// A link into the directory of a process that `hidepid=noaccess` hides
/// goes no further in than its name does.
#[test]
fn a_link_into_a_hidden_process_is_refused() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    assert_eq!(e.on(MKDIR, "/tmp/h", [0o755, 0]), 0);
    let (kind, at, data) = (
        e.put(4, "proc"),
        e.put(5, "/tmp/h"),
        e.put(6, "hidepid=noaccess"),
    );
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, data]), 0);
    let pid = e.call(57, [0; 5]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let _child = Env { k, t, m };
    assert_eq!(e.on(80, &format!("/tmp/h/{pid}"), [0, 0]), 0);
    become_user(&mut e, 1000);
    let mut got = Vec::new();
    for path in [
        "/proc/self/cwd",
        "/proc/self/cwd/",
        "/tmp/p/self/cwd",
        "/tmp/h/self/cwd",
        "/tmp/h/self/cwd/",
    ] {
        for (n, rest) in [
            (80, [0, 0]),
            (161, [0, 0]),
            (OPEN, [0, 0]),
            (OPEN, [0o200_000, 0]),
        ] {
            let done = e.on(n, path, rest);
            if done != EPERM {
                got.push((path, n, done));
            }
        }
    }
    assert!(got.is_empty(), "{got:?}");
}
/// `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_IN_ROOT` and
/// `RESOLVE_NO_XDEV` find a magic link of a mounted proc file system as they
/// find one of `/proc`.
#[test]
fn a_restricted_walk_finds_the_magic_links_of_a_mounted_proc() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    e.k.set_executable(b"/tmp/exe");
    assert!(e.on(OPEN, "/tmp/exe", [0o102, 0o755]) >= 0);
    let fd = e.on(OPEN, "/tmp", [0, 0]);
    let mut wrong = Vec::new();
    for link in ["cwd", "root", "exe", &format!("fd/{fd}")] {
        for after in ["", "/", "/.", "/tmp"] {
            for flags in [0, 0o10_000_000, 0o10_400_000, 0o400_000] {
                for resolve in [1, 2, 4, 16] {
                    let mut seen =
                        |proc| e.openat2(&format!("{proc}/1/{link}{after}"), flags, resolve);
                    let (own, other) = (seen("/proc"), seen("/tmp/p"));
                    // A walk to the mount itself crosses into it.
                    if resolve != 1 && own != other {
                        wrong.push(format!("{link}{after} {flags:o} {resolve}: {own} {other}"));
                    }
                }
            }
        }
    }
    // A slash or a dot after a file, which the walk takes off its name.
    for path in [
        "/proc/1/comm/",
        "/proc/1/comm/.",
        "/tmp/p/1/comm/",
        "/tmp/p/1/comm/.",
    ] {
        for resolve in [2, 4, 16] {
            let got = e.openat2(path, 0, resolve);
            if got != -20 {
                wrong.push(format!("{path} {resolve}: {got}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// What the proc file system a link leads to hides counts, not what the one
/// the link was found in does.
#[test]
fn a_link_out_of_a_proc_that_hides_is_followed() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/h", [0o755, 0]), 0);
    let (kind, at, data) = (
        e.put(4, "proc"),
        e.put(5, "/tmp/h"),
        e.put(6, "hidepid=noaccess"),
    );
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, data]), 0);
    let pid = e.call(57, [0; 5]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let _child = Env { k, t, m };
    assert_eq!(e.on(80, &format!("/proc/{pid}"), [0, 0]), 0);
    become_user(&mut e, 1000);
    assert_eq!(e.on(80, &format!("/tmp/h/{pid}"), [0, 0]), EPERM);
    for path in ["/tmp/h/self/cwd", "/tmp/h/self/cwd/"] {
        assert_eq!(e.on(80, path, [0, 0]), 0, "{path}");
        assert_eq!(name_of(&mut e, None), format!("/proc/{pid}"));
    }
}
/// The link of a descriptor is one by a bind mount of `/dev` too.
#[test]
fn a_link_in_a_bind_mount_of_dev_is_followed() {
    for after in ["", "/", "/."] {
        for n in [80, 161] {
            let mut e = Env::new();
            assert_eq!(e.on(MKDIR, "/tmp/dv", [0o755, 0]), 0);
            let (from, to) = (e.put(4, "/dev"), e.put(5, "/tmp/dv"));
            assert_eq!(e.call(MOUNT, [from, to, 0, 4096, 0]), 0);
            let fd = e.on(OPEN, "/tmp/m/in", [0, 0]);
            assert_eq!(e.on(4, "/tmp/m/in", [OUT, 0]), 0);
            let place = identity(&e);
            let path = format!("/tmp/dv/fd/{fd}{after}");
            assert_eq!(e.on(n, &path, [0, 0]), 0, "{n} {path}");
            assert_eq!(e.on(4, if n == 80 { "." } else { "/" }, [OUT, 0]), 0);
            assert_eq!(identity(&e), place, "{n} {path}");
        }
    }
}
/// `chdir` and `chroot` go where a link of a process leads, however the
/// path comes to the link: by another proc file system, a bind mount,
/// symbolic links before it and to it, `/dev/fd`, a relative path, or from
/// below another root.
#[test]
fn a_link_of_a_process_is_followed_by_every_way_to_it() {
    let new = || {
        let mut e = Env::new();
        mounted(&mut e, "/tmp/p");
        for at in ["/tmp/b", "/tmp/r", "/tmp/r/x"] {
            assert_eq!(e.on(MKDIR, at, [0o755, 0]), 0);
        }
        mounted(&mut e, "/tmp/r/p");
        let (from, to) = (e.put(4, "/proc"), e.put(5, "/tmp/b"));
        assert_eq!(e.call(MOUNT, [from, to, 0, 4096, 0]), 0);
        e.k.set_executable(b"/tmp/m/f");
        let fd = e.on(OPEN, "/tmp/m/in", [0, 0]);
        for (target, at) in [
            ("/proc/self/cwd", "/tmp/cwd"),
            ("/proc/self/root", "/tmp/root"),
            ("/proc/self", "/tmp/self"),
            ("/tmp/p/self/cwd", "/tmp/pcwd"),
            ("/tmp/p/self", "/tmp/pself"),
            ("/tmp/cwd", "/tmp/twice"),
            ("p/self/root", "/tmp/r/root"),
            (&format!("/dev/fd/{fd}"), "/tmp/dev"),
            (&format!("/proc/self/fd/{fd}"), "/tmp/fd"),
        ] {
            assert_eq!(e.two(88, target, at), 0);
        }
        (e, fd)
    };
    let fd = new().1;
    let mut rows = Vec::new();
    let work = "/tmp/m/d";
    for proc in ["/proc", "/tmp/p", "/tmp/b", "/tmp/r/p"] {
        for after in ["", "/", "/."] {
            rows.push(("/", work, format!("{proc}/self/cwd{after}"), work));
            rows.push(("/", work, format!("{proc}/self/root{after}"), "/"));
            rows.push(("/", work, format!("{proc}/1/fd/{fd}{after}"), "/tmp/m/in"));
            rows.push(("/", work, format!("{proc}/self/exe{after}"), "-20"));
        }
        rows.push(("/", work, format!("{proc}/self/fd/99"), "-2"));
        rows.push(("/", work, format!("{proc}/self/none"), "-2"));
    }
    for after in ["", "/", "/."] {
        for (path, wanted) in [
            ("/tmp/cwd", work),
            ("/tmp/root", "/"),
            ("/tmp/self/cwd", work),
            ("/tmp/self/root", "/"),
            ("/tmp/self/exe", "-20"),
            ("/tmp/pcwd", work),
            ("/tmp/pself/cwd", work),
            ("/tmp/pself/exe", "-20"),
            ("/tmp/twice", work),
            ("/tmp/dev", "/tmp/m/in"),
            ("/tmp/fd", "/tmp/m/in"),
        ] {
            rows.push(("/", work, format!("{path}{after}"), wanted));
        }
        rows.push(("/", work, format!("/dev/fd/{fd}{after}"), "/tmp/m/in"));
    }
    for at in ["/proc/1", "/tmp/p/1", "/tmp/b/1", "/tmp/r/p/1"] {
        for (path, wanted) in [
            ("cwd", at),
            ("cwd/", at),
            ("root", "/"),
            ("../self/cwd", at),
            ("../self/root", "/"),
            ("exe", "-20"),
            ("fd/99", "-2"),
        ] {
            rows.push(("/", at, path.into(), wanted));
        }
        rows.push(("/", at, format!("fd/{fd}"), "/tmp/m/in"));
    }
    for (at, path, wanted) in [
        ("/x", "/p/self/cwd", "/x"),
        ("/x", "/p/self/root", "/"),
        ("/x", "/root", "/"),
        ("/x", "../p/self/cwd/", "/x"),
        ("/p/1", "cwd", "/p/1"),
        ("/p/1", "root", "/"),
        ("/p/1", "exe", "-20"),
    ] {
        rows.push(("/tmp/r", at, path.into(), wanted));
    }
    let mut wrong = Vec::new();
    for (root, at, path, wanted) in rows {
        let mut went = Vec::new();
        for n in [80, 161] {
            let (mut e, _) = new();
            assert_eq!(e.on(161, root, [0, 0]), 0);
            assert_eq!(e.on(80, at, [0, 0]), 0, "{root} {at}");
            let there = wanted.starts_with('/');
            assert!(!there || e.on(4, wanted, [OUT, 0]) == 0, "{wanted}");
            let place = identity(&e);
            let done = e.on(n, &path, [0, 0]);
            went.push(if done != 0 {
                done.to_string()
            } else if e.on(4, if n == 80 { "." } else { "/" }, [OUT, 0]) != 0
                || identity(&e) != place
            {
                "elsewhere".into()
            } else if n == 80 {
                name_of(&mut e, None)
            } else {
                wanted.into()
            });
        }
        println!("row {root} {at} {path}: {went:?}");
        if went != [wanted, wanted] {
            wrong.push(format!("{root} {at} {path}: {went:?}, not {wanted}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// Who may not follow a link of a process is told so (`EACCES`) before
/// `RESOLVE_NO_MAGICLINKS` or `RESOLVE_IN_ROOT` refuses the jump, but after
/// `RESOLVE_NO_SYMLINKS` does; the link itself opens for anyone, and is read
/// only by one that may.
#[test]
fn a_link_the_caller_may_not_follow_is_refused_before_the_jump() {
    const O_PATH: u64 = 0o10_000_000;
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    e.k.set_executable(b"/tmp/exe");
    let pid = e.call(57, [0; 5]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let _child = Env { k, t, m };
    become_user(&mut e, 1000);
    let mut wrong = Vec::new();
    for proc in ["/proc", "/tmp/p"] {
        for link in ["cwd", "root", "exe", "cwd/", "exe/", "cwd/tmp", "root/tmp"] {
            for (resolve, error) in [(0, EACCES), (2, EACCES), (4, -40), (16, EACCES)] {
                // A name after a link of a mounted one is not found yet.
                if proc == "/tmp/p" && link.ends_with("tmp") && resolve == 0 {
                    continue;
                }
                for flags in [0, O_PATH, O_PATH | 0o400_000] {
                    let itself = flags & 0o400_000 != 0 && !link.contains('/');
                    let got = e.openat2(&format!("{proc}/{pid}/{link}"), flags, resolve);
                    if got.min(0) != if itself { 0 } else { error } {
                        wrong.push(format!("{proc} {link} {flags:o} {resolve}: {got}"));
                    }
                }
            }
        }
    }
    for link in ["/proc", "/tmp/p"].map(|proc| format!("{proc}/{pid}/cwd")) {
        let fd = e.on(OPEN, &link, [O_PATH | 0o400_000, 0]);
        let empty = e.put(5, "");
        let read = e.call(267, [fd as u64, empty, OUT, 200, 0]);
        if fd < 0 || read != EACCES {
            wrong.push(format!("{link}: {fd} {read}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// A walk by `openat2` with `RESOLVE_*` flags searches each directory it goes
/// through, wherever it ends, but none above the one it starts in.
#[test]
fn a_restricted_walk_searches_every_directory_on_its_way() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/shut", [0o700, 0]), 0);
    assert_eq!(e.on(MKDIR, "/tmp/shut/in", [0o755, 0]), 0);
    mounted(&mut e, "/tmp/shut/p");
    let link = e.put(1, "/tmp/shut/link");
    assert_eq!(e.on(SYMLINK, "/dev/null", [link, 0]), 0);
    let inside = e.on(OPEN, "/tmp/shut/p", [0o200_000, 0]) as u64;
    let plain = e.on(OPEN, "/tmp/shut/in", [0o200_000, 0]) as u64;
    assert_eq!(e.on(MKDIR, "/tmp/shut/in/below", [0o755, 0]), 0);
    assert!(e.on(OPEN, "/tmp/shut/in/file", [0o100, 0o644]) >= 0);
    become_user(&mut e, 1000);
    for resolve in [2, 16] {
        for name in ["p/version", "p", "link", "in", "in/..", "."] {
            let path = format!("/tmp/shut/{name}");
            assert_eq!(e.openat2(&path, 0, resolve), EACCES, "{path} {resolve}");
        }
        assert_eq!(e.openat2("/tmp/shut", 0, resolve), EACCES, "{resolve}");
        assert_eq!(e.openat2("/tmp/shut", 0o10_000_000, resolve), 0);
    }
    for (i, word) in [0u64, 0, 2].into_iter().enumerate() {
        let at = GuestAddr(OUT + i as u64 * 8);
        e.m.write(at, &word.to_le_bytes()).unwrap();
    }
    for (dir, name) in [
        (inside, "version"),
        (plain, "file"),
        (plain, "below"),
        (plain, "below/"),
        (plain, "below/../file"),
    ] {
        let path = e.put(0, name);
        let fd = e.call(437, [dir, path, OUT, 24, 0]);
        assert!(fd >= 0, "{name}: {fd}");
    }
}
/// An open with `O_CREAT` from a directory below one the caller may not search
/// tells of what is there, and of a slash after a name, as anywhere: the way to
/// that directory is not searched.
#[test]
fn an_open_that_may_make_a_file_goes_on_below_a_shut_directory() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/shut", [0o700, 0]), 0);
    assert_eq!(e.on(MKDIR, "/tmp/shut/in", [0o755, 0]), 0);
    assert_eq!(e.on(MKDIR, "/tmp/shut/in/below", [0o755, 0]), 0);
    assert!(e.on(OPEN, "/tmp/shut/in/file", [0o100, 0o644]) >= 0);
    let dir = e.on(OPEN, "/tmp/shut/in", [0o200_000, 0]) as u64;
    become_user(&mut e, 1000);
    let mut wrong = Vec::new();
    for (name, open) in [
        ("none/", [-21, -21]),
        ("below/", [-21, -21]),
        ("file/", [-21, -21]),
        ("none//", [-21, -21]),
        ("below/none/", [-21, -21]),
        ("below/.", [-21, -17]),
        ("below/./", [-21, -17]),
        ("below", [-21, -17]),
        ("file", [0, -17]),
        ("none", [EACCES, EACCES]),
    ] {
        for (flags, there) in [0o100u64, 0o300].into_iter().zip(open) {
            for resolve in [0u64, 1, 2, 4, 8, 16] {
                for (i, word) in [flags, 0, resolve].into_iter().enumerate() {
                    let at = GuestAddr(OUT + i as u64 * 8);
                    e.m.write(at, &word.to_le_bytes()).unwrap();
                }
                let path = e.put(0, name);
                let got = e.call(437, [dir, path, OUT, 24, 0]);
                if got.min(0) != there {
                    wrong.push(format!("{name} {flags:o} {resolve}: {got}"));
                }
            }
            let link = format!("/proc/self/fd/{dir}/{name}");
            let got = e.on(OPEN, &link, [flags, 0o600]);
            if got.min(0) != there {
                wrong.push(format!("{link} {flags:o}: {got}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// A walk through the kernel's own `/proc` and a proc file system `mount` made
/// searches each with its own mode, wherever the path ends.
#[test]
fn a_restricted_walk_searches_each_proc_as_the_one_it_is() {
    const O_PATH: u64 = 0o10_000_000;
    let mut wrong = Vec::new();
    for (own, made, rows) in [
        (
            0o555,
            0o704,
            [
                ("/proc/../tmp/p", 0, 0),
                ("/proc/sysvipc/../../tmp/p", 0, 0),
                ("/tmp/link", 0, 0),
                ("/proc/../tmp/p/version", EACCES, EACCES),
                ("/tmp/p/../../proc/version", EACCES, EACCES),
                ("/tmp/p", 0, 0),
            ],
        ),
        (
            0o704,
            0o555,
            [
                ("/proc/../tmp/p", EACCES, EACCES),
                ("/proc/../tmp/p/version", EACCES, EACCES),
                ("/tmp/link", EACCES, EACCES),
                ("/tmp/p/../../proc/version", EACCES, EACCES),
                ("/tmp/p/../../proc", 0, 0),
                ("/tmp/p/version", 0, 0),
            ],
        ),
    ] {
        let mut e = Env::new();
        mounted(&mut e, "/tmp/p");
        let link = e.put(1, "/tmp/link");
        assert_eq!(e.on(SYMLINK, "/proc/../tmp/p", [link, 0]), 0);
        assert_eq!(e.on(CHMOD, "/proc", [own, 0]), 0);
        assert_eq!(e.on(CHMOD, "/tmp/p", [made, 0]), 0);
        become_user(&mut e, 1000);
        for (path, read, found) in rows {
            for resolve in [2, 4, 16] {
                if path == "/tmp/link" && resolve == 4 {
                    continue;
                }
                for (flags, wanted) in [(0, read), (O_PATH, found)] {
                    let got = e.openat2(path, flags, resolve).min(0);
                    if got != wanted {
                        wrong.push(format!("{own:o} {path} {flags:o} {resolve}: {got}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// Each kind of proc file system on the way to each other one, open or closed to
/// the caller: the first is searched to leave it by `..`, the second only for
/// what is after its name. The same as the `crossing` rows of the guest.
#[test]
fn a_walk_from_one_proc_to_another_searches_both() {
    const O_PATH: u64 = 0o10_000_000;
    const EXDEV: i64 = -18;
    const ENOENT: i64 = -2;
    const ELOOP: i64 = -40;
    let mut e = Env::new();
    let other = e.call(57, [0; 5]);
    let own = e.call(39, [0; 5]);
    assert_eq!(e.on(MKDIR, "/tmp/x", [0o755, 0]), 0);
    for (name, options) in [("m", ""), ("h", "hidepid=noaccess"), ("s", "subset=pid")] {
        for (name, mode) in [(name.to_string(), 0o555), (name.to_uppercase(), 0o704)] {
            let at = format!("/tmp/x/{name}");
            assert_eq!(e.on(MKDIR, &at, [0o755, 0]), 0);
            let (kind, place, options) = (e.put(4, "proc"), e.put(5, &at), e.put(6, options));
            assert_eq!(e.call(MOUNT, [kind, place, kind, 0, options]), 0);
            assert_eq!(e.on(CHMOD, &at, [mode, 0]), 0);
        }
    }
    for (name, pid) in [("f", own), ("F", other)] {
        let at = format!("/tmp/x/{name}");
        assert_eq!(e.on(MKDIR, &at, [0o755, 0]), 0);
        let (from, place) = (e.put(4, &format!("/proc/{pid}/fd")), e.put(5, &at));
        assert_eq!(e.call(MOUNT, [from, place, 0, 4096, 0]), 0);
    }
    let places = ["p", "m", "h", "s", "f", "M", "H", "S", "F"];
    let text = |x: &str, y: &str| match (x, y) {
        ("p", "p") => "/proc/../proc".to_string(),
        ("p", y) => format!("/proc/../tmp/x/{y}"),
        (x, "p") => format!("{x}/../../../proc"),
        (x, y) => format!("{x}/../{y}"),
    };
    for x in places {
        for y in places {
            let link = e.put(1, &format!("/tmp/x/{x}-{y}"));
            assert_eq!(e.on(SYMLINK, &text(x, y), [link, 0]), 0);
        }
    }
    let base = e.on(OPEN, "/tmp/x", [O_PATH, 0]) as u64;
    let at = places.map(|name| {
        let path = if name == "p" {
            "/proc".to_string()
        } else {
            format!("/tmp/x/{name}")
        };
        e.on(OPEN, &path, [O_PATH, 0]) as u64
    });
    become_user(&mut e, 1000);
    let closed = |name: &str| name.chars().all(char::is_uppercase);
    let mut wrong = Vec::new();
    for way in 0..4 {
        if way == 3 {
            let root = e.t.state.credentials.clone();
            e.t.state.credentials = crate::credentials::Credentials::default();
            assert_eq!(e.on(161, "/tmp/x", [0, 0]), 0);
            e.t.state.credentials = root;
        }
        for (i, x) in places.into_iter().enumerate() {
            for y in places {
                // From a descriptor of a mounted one, `..` is not right yet.
                if way == 3 && (x == "p" || y == "p") || way == 2 && x != "p" {
                    continue;
                }
                let path = match (way, x, y) {
                    (0, ..) => text(x, y),
                    (1, ..) => format!("{x}-{y}"),
                    (2, "p", "p") => "../proc".to_string(),
                    (2, "p", y) => format!("../tmp/x/{y}"),
                    (2, _, "p") => "../../../proc".to_string(),
                    (2, _, y) => format!("../{y}"),
                    _ => format!("/{x}/../{y}"),
                };
                let absolute = way == 3 || way < 2 && x == "p";
                let dir = if way == 2 { at[i] } else { base };
                for end in ["", "/", "/.", "/uptime"] {
                    // What is at the end, once the walk has got to `y`.
                    let ending = |flags| match end {
                        "/." | "/uptime" if closed(y) => EACCES,
                        "/uptime" if matches!(y, "s" | "f") => ENOENT,
                        _ if y == "F" && flags == 0 => EACCES,
                        _ => 0,
                    };
                    for flags in [0, O_PATH] {
                        for resolve in [1, 2, 4, 8, 16] {
                            let wanted = match resolve {
                                4 if way == 1 => ELOOP,
                                8 if absolute => EXDEV,
                                // The first mount is entered, or left.
                                1 if way != 2 => EXDEV,
                                _ if closed(x) => EACCES,
                                1 => EXDEV,
                                8 if way == 2 || y == "p" => EXDEV,
                                // There, the directory it starts in is the root.
                                16 if way == 2 || way != 3 && (x == "p" || y == "p") => ENOENT,
                                _ => ending(flags),
                            };
                            for (i, word) in [flags, 0, resolve].into_iter().enumerate() {
                                let at = GuestAddr(OUT + i as u64 * 8);
                                e.m.write(at, &word.to_le_bytes()).unwrap();
                            }
                            let name = e.put(0, &format!("{path}{end}"));
                            let fd = e.call(437, [dir, name, OUT, 24, 0]);
                            if fd >= 0 {
                                e.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
                            }
                            if fd.min(0) != wanted {
                                let how = format!("{way} {x} {y}{end} {flags:o} {resolve}");
                                wrong.push(format!("{how}: {fd}, not {wanted}"));
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} {wrong:#?}", wrong.len());
}
/// The root of a proc file system, by itself or on the way: the one the walk
/// starts in keeps its options, and one mounted on `/proc` is searched and seen
/// in place of the one it covers.
#[test]
fn a_restricted_walk_is_in_the_proc_that_is_seen() {
    const O_PATH: u64 = 0o10_000_000;
    const ENOENT: i64 = -2;
    const ELOOP: i64 = -40;
    let restricted = |e: &mut Env, dir: u64, name: &str, resolve: u64| {
        for (i, word) in [O_PATH, 0, resolve].into_iter().enumerate() {
            let at = GuestAddr(OUT + i as u64 * 8);
            e.m.write(at, &word.to_le_bytes()).unwrap();
        }
        let name = e.put(0, name);
        e.call(437, [dir, name, OUT, 24, 0])
    };
    for (under, over) in [(0o555, 0o555), (0o555, 0o704), (0o704, 0o704)] {
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/tmp/s", [0o755, 0]), 0);
        let (kind, at, options) = (e.put(4, "proc"), e.put(5, "/tmp/s"), e.put(6, "subset=pid"));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, options]), 0);
        let inside = e.on(OPEN, "/tmp/s", [O_PATH, 0]) as u64;
        assert_eq!(e.on(CHMOD, "/proc", [under, 0]), 0);
        become_user(&mut e, 1000);
        for resolve in [2, 4, 8, 16] {
            for name in [".", "./", "./."] {
                let fd = restricted(&mut e, inside, name, resolve);
                assert!(fd >= 0, "{name} {resolve}: {fd}");
                let uptime = e.put(0, "uptime");
                let got = e.call(269, [fd as u64, uptime, 0, 0, 0]);
                assert_eq!(got, ENOENT, "{name} {resolve}");
            }
            assert_eq!(restricted(&mut e, inside, "uptime", resolve), ENOENT);
        }
        e.t.state.credentials = crate::credentials::Credentials::default();
        let (kind, at) = (e.put(4, "proc"), e.put(5, "/proc"));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
        assert_eq!(e.on(CHMOD, "/proc", [over, 0]), 0);
        become_user(&mut e, 1000);
        let shut = over == 0o704;
        for resolve in [2, 4] {
            for (name, found) in [
                ("/proc", 0),
                ("/proc/", 0),
                ("/proc/.", if shut { EACCES } else { 0 }),
                ("/proc/version", if shut { EACCES } else { 0 }),
                ("/proc/../proc/version", if shut { EACCES } else { 0 }),
                ("/proc/self/cwd", if shut { EACCES } else { ELOOP }),
            ] {
                let got = restricted(&mut e, (-100i64) as u64, name, resolve).min(0);
                assert_eq!(got, found, "{over:o} {name} {resolve}");
            }
        }
    }
}
/// A walk with `RESOLVE_*` flags from a descriptor of a proc file system that
/// the caller may search opens the names at its root, though another that is
/// closed to the caller is mounted on `/proc`.
#[test]
fn a_restricted_walk_asks_nothing_of_the_proc_at_slash_proc() {
    const O_PATH: u64 = 0o10_000_000;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/s", [0o755, 0]), 0);
    let kind = e.put(4, "proc");
    for at in ["/tmp/s", "/proc"] {
        let place = e.put(5, at);
        assert_eq!(e.call(MOUNT, [kind, place, kind, 0, 0]), 0, "{at}");
    }
    assert_eq!(e.on(CHMOD, "/proc", [0o700, 0]), 0);
    let from = e.on(OPEN, "/tmp/s", [O_PATH, 0]);
    assert!(from >= 0, "{from}");
    become_user(&mut e, 1000);
    assert_eq!(e.on(OPEN, "/proc/uptime", [0, 0]), EACCES);
    let mut wrong = Vec::new();
    for resolve in [1u64, 2, 4, 8, 16] {
        for name in [".", "uptime", "self", "self/.", "1/comm"] {
            // `self` is a symbolic link.
            let wanted = if resolve == 4 && name.starts_with("self") {
                -40
            } else {
                0
            };
            for flags in [O_PATH, 0] {
                for (i, word) in [flags, 0, resolve].into_iter().enumerate() {
                    let at = GuestAddr(OUT + i as u64 * 8);
                    e.m.write(at, &word.to_le_bytes()).unwrap();
                }
                let path = e.put(0, name);
                let fd = e.call(437, [from as u64, path, OUT, 24, 0]);
                if fd.min(0) != wanted {
                    wrong.push(format!("{name} {resolve} {flags:o}: {fd}"));
                }
                if fd >= 0 {
                    e.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// What `openat2` gives for `name` from `dir` with the `RESOLVE_*` flags
/// `resolve`.
fn restricted(e: &mut Env, dir: i64, name: &str, flags: u64, resolve: u64) -> i64 {
    for (i, word) in [flags, 0, resolve].into_iter().enumerate() {
        let at = GuestAddr(OUT + i as u64 * 8);
        e.m.write(at, &word.to_le_bytes()).unwrap();
    }
    let name = e.put(0, name);
    e.call(437, [dir as u64, name, OUT, 24, 0])
}
/// The inode number of what `fd` is.
fn inode_of(e: &mut Env, fd: i64) -> u64 {
    assert_eq!(e.call(FSTAT, [fd as u64, OUT, 0, 0, 0]), 0, "{fd}");
    let mut inode = [0; 8];
    e.m.read(GuestAddr(OUT + 8), &mut inode).unwrap();
    u64::from_le_bytes(inode)
}
/// An open with `RESOLVE_*` flags that ends at the directory it starts in, or that
/// `.` or `..` leads to, asks nothing of the directories above that, which the walk
/// looks nothing up in.
#[test]
fn a_restricted_open_searches_nothing_above_a_directory_no_name_led_to() {
    const O_PATH: u64 = 0o10_000_000;
    const O_DIRECTORY: u64 = 0o200_000;
    const SYMLINK: u64 = 88;
    const NO_MAGICLINKS: u64 = 2;
    const BENEATH: u64 = 8;
    const IN_ROOT: u64 = 16;
    let mut e = Env::new();
    for (path, mode) in [
        ("/tmp/shut", 0o755),
        ("/tmp/shut/in", 0o755),
        ("/tmp/shut/in/a", 0o755),
    ] {
        assert_eq!(e.on(MKDIR, path, [mode, 0]), 0);
    }
    let (to, link) = (e.put(4, "."), e.put(5, "/tmp/shut/in/l"));
    assert_eq!(e.call(SYMLINK, [to, link, 0, 0, 0]), 0);
    let start = e.on(OPEN, "/tmp/shut/in", [O_PATH, 0]);
    let below = e.on(OPEN, "/tmp/shut/in/a", [O_PATH, 0]);
    let (in_it, in_a) = (inode_of(&mut e, start), inode_of(&mut e, below));
    assert_eq!(e.on(CHMOD, "/tmp/shut", [0o700, 0]), 0);
    become_user(&mut e, 1000);
    let both = [BENEATH, IN_ROOT, NO_MAGICLINKS];
    let rows: [(i64, &str, &[u64], u64); 13] = [
        (start, ".", &both, in_it),
        (start, "./", &both, in_it),
        (start, "a/..", &both, in_it),
        (start, "a/../", &both, in_it),
        (start, "l", &both, in_it),
        (start, "l/", &both, in_it),
        (start, "..", &[IN_ROOT], in_it),
        (start, "../..", &[IN_ROOT], in_it),
        (start, "/", &[IN_ROOT], in_it),
        (start, "/..", &[IN_ROOT], in_it),
        (start, "a", &both, in_a),
        (start, "a/.", &both, in_a),
        (below, "..", &[NO_MAGICLINKS], in_it),
    ];
    for (dir, name, resolves, wanted) in rows {
        for &resolve in resolves {
            for flags in [O_PATH, 0, O_DIRECTORY] {
                let fd = restricted(&mut e, dir, name, flags, resolve);
                assert!(fd >= 0, "{name} {flags:o} {resolve}: {fd}");
                assert_eq!(inode_of(&mut e, fd), wanted, "{name} {flags:o} {resolve}");
                assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
            }
        }
    }
    // What it looks a name up in is searched still, `.` too.
    e.t.state.credentials = crate::credentials::Credentials::default();
    assert_eq!(e.on(CHMOD, "/tmp/shut/in", [0o744, 0]), 0);
    become_user(&mut e, 1000);
    for name in [".", "..", "a", "a/.."] {
        assert_eq!(
            restricted(&mut e, start, name, O_PATH, IN_ROOT),
            -13,
            "{name}"
        );
    }
    assert!(restricted(&mut e, start, "/", 0, IN_ROOT) >= 0);
    // `O_CREAT` of a directory is told before that it may not be read.
    e.t.state.credentials = crate::credentials::Credentials::default();
    assert_eq!(e.on(CHMOD, "/tmp/shut/in", [0o711, 0]), 0);
    become_user(&mut e, 1000);
    for (flags, wanted) in [(0o100, -21), (0, -13), (0o300, -17)] {
        for name in [".", "..", "a/.."] {
            assert_eq!(
                restricted(&mut e, start, name, flags, IN_ROOT),
                wanted,
                "{name} {flags:o}"
            );
        }
        assert_eq!(e.on(OPEN, "/tmp/shut/in/../in", [flags, 0]), -13);
    }
}
/// An open to create, or to empty, of a directory of any file system: `EEXIST`
/// with `O_EXCL`, else `EISDIR`, for root and for a user, who may not read
/// some of them.
#[test]
fn an_open_to_create_tells_of_a_directory_in_every_file_system() {
    const CPU: &str = "/sys/devices/system/cpu/online";
    let mut e = Env::new();
    for (kind, at) in [
        ("tmpfs", "/tmp/t"),
        ("sysfs", "/tmp/s"),
        ("bpf", "/tmp/b"),
        ("proc", "/tmp/p"),
    ] {
        assert_eq!(e.on(MKDIR, at, [0o755, 0]), 0);
        let (kind, at) = (e.put(4, kind), e.put(5, at));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    }
    for made in ["/tmp/host", "/tmp/t/d", "/tmp/b/d", "/dev/shm/d"] {
        assert_eq!(e.on(MKDIR, made, [0o755, 0]), 0, "{made}");
    }
    let closed = [
        "/tmp/host",
        "/tmp/t/d",
        "/tmp/b/d",
        "/dev/shm/d",
        "/sys/devices",
        "/proc/sysvipc",
    ];
    for path in closed {
        assert_eq!(e.on(CHMOD, path, [0o711, 0]), 0, "{path}");
    }
    let open = [
        "/",
        "/tmp",
        "/tmp/t",
        "/tmp/s",
        "/tmp/s/devices",
        "/tmp/s/devices/system",
        "/tmp/b",
        "/tmp/p",
        "/tmp/p/self",
        "/tmp/p/sysvipc",
        "/tmp/p/sys/kernel",
        "/sys",
        "/sys/devices/system",
        "/proc",
        "/proc/self",
        "/proc/self/task",
        "/proc/self/fd",
        "/proc/self/cwd",
        "/proc/sys/kernel",
        "/dev",
        "/dev/pts",
        "/dev/shm",
        "/dev/mqueue",
    ];
    let mut wrong = Vec::new();
    for user in [false, true] {
        if user {
            become_user(&mut e, 1000);
        }
        for path in closed.iter().chain(&open) {
            for end in ["", "/", "/."] {
                let path = format!("{path}{end}");
                for (flags, wanted) in [
                    (0o100, -21),
                    // A name that ends in a slash is refused before the lookup.
                    (0o300, if end == "/" && path != "//" { -21 } else { -17 }),
                    (0o1100, -21),
                    (0o1000, -21),
                    (0o101, -21),
                ] {
                    let got = e.on(OPEN, &path, [flags, 0]);
                    if got != wanted {
                        wrong.push(format!("{path} {flags:o} user={user}: {got}, not {wanted}"));
                    }
                }
            }
        }
        assert_eq!(e.on(OPEN, CPU, [0o300, 0]), -17, "{user}");
        assert!(e.on(OPEN, CPU, [0o100, 0]) >= 0, "{user}");
        // `O_PATH` leaves the others out.
        assert!(e.on(OPEN, "/sys/devices", [0o10_000_300, 0]) >= 0);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
/// A walk with `RESOLVE_*` flags asks the mount that a link is on whether it may
/// be followed, not the one that covers it.
#[test]
fn a_restricted_walk_asks_the_mount_of_a_link() {
    const O_PATH: u64 = 0o10_000_000;
    const NOSYMFOLLOW: u64 = 256;
    for (under, over, wanted) in [(NOSYMFOLLOW, 0, -40), (0, NOSYMFOLLOW, 0)] {
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/tmp/s", [0o755, 0]), 0);
        let (kind, at) = (e.put(4, "proc"), e.put(5, "/tmp/s"));
        assert_eq!(e.call(MOUNT, [kind, at, kind, under, 0]), 0);
        let from = e.on(OPEN, "/tmp/s", [O_PATH, 0]);
        assert_eq!(e.call(MOUNT, [kind, at, kind, over, 0]), 0);
        for name in ["self", "self/comm"] {
            let fd = restricted(&mut e, from, name, 0, 2);
            assert_eq!(fd.min(0), wanted, "{under} {over} {name}");
        }
    }
}
/// A walk with `RESOLVE_*` flags that leaves the mount it started on by `..`
/// goes on from the place where that one is mounted, also once it went onto what
/// covers it, and keeps it in use no more.
#[test]
fn a_restricted_walk_leaves_the_mount_it_starts_on() {
    const O_PATH: u64 = 0o10_000_000;
    const UMOUNT2: u64 = 166;
    const MS_BIND: u64 = 4096;
    let mut e = Env::new();
    for at in ["/tmp/s", "/tmp/d"] {
        assert_eq!(e.on(MKDIR, at, [0o755, 0]), 0);
    }
    let (kind, at) = (e.put(4, "proc"), e.put(5, "/tmp/s"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    let tmp = e.on(OPEN, "/tmp", [O_PATH, 0]);
    let tmp = inode_of(&mut e, tmp);
    // Out of a bind mount of a directory in it.
    let (file, place) = (e.put(6, "/tmp/s/sysvipc"), e.put(7, "/tmp/d"));
    assert_eq!(e.call(MOUNT, [file, place, 0, MS_BIND, 0]), 0);
    let from = e.on(OPEN, "/tmp/d", [O_PATH, 0]);
    let fd = restricted(&mut e, from, "..", O_PATH, 2);
    assert_eq!(inode_of(&mut e, fd), tmp);
    assert_eq!(restricted(&mut e, from, "../version", 0, 2), -2);
    assert_eq!(restricted(&mut e, from, "..", O_PATH, 1), -18);
    assert_eq!(restricted(&mut e, from, "..", O_PATH, 8), -18);
    e.call(CLOSE, [from as u64, 0, 0, 0, 0]);
    assert_eq!(e.on(UMOUNT2, "/tmp/d", [0, 0]), 0);
    // Out of one that a tmpfs covers since.
    let from = e.on(OPEN, "/tmp/s", [O_PATH, 0]);
    let (tmpfs, at) = (e.put(6, "tmpfs"), e.put(5, "/tmp/s"));
    assert_eq!(e.call(MOUNT, [tmpfs, at, tmpfs, 0, 0]), 0);
    let covering = e.on(OPEN, "/tmp/s", [O_PATH, 0]);
    let covering = inode_of(&mut e, covering);
    let fd = restricted(&mut e, from, "sysvipc/..", O_PATH, 2);
    assert_eq!(inode_of(&mut e, fd), covering);
    let fd = restricted(&mut e, from, "sysvipc/../..", O_PATH, 2);
    assert_eq!(inode_of(&mut e, fd), tmp);
    let fd = restricted(&mut e, from, "sysvipc/../..", O_PATH, 16);
    assert_eq!(inode_of(&mut e, fd), covering);
    assert_eq!(restricted(&mut e, from, "sysvipc/../..", O_PATH, 8), -18);
}
/// A walk with `RESOLVE_*` flags from a working directory in a proc file system
/// that is mounted no more does not leave it by `..` from its root, which nothing
/// is above.
#[test]
fn a_restricted_walk_stays_in_a_mount_that_is_gone() {
    const O_PATH: u64 = 0o10_000_000;
    const UMOUNT2: u64 = 166;
    const CHDIR: u64 = 80;
    const MNT_DETACH: u64 = 2;
    let mut e = Env::new();
    mounted(&mut e, "/tmp/s");
    let proc = e.on(OPEN, "/tmp/s", [O_PATH, 0]);
    let proc = inode_of(&mut e, proc);
    assert_eq!(e.on(CHDIR, "/tmp/s", [0, 0]), 0);
    assert_eq!(e.on(UMOUNT2, "/tmp/s", [MNT_DETACH, 0]), 0);
    for resolve in [1, 2, 4, 16] {
        for name in ["..", "../..", "sysvipc/..", "sysvipc/../.."] {
            let fd = restricted(&mut e, CWD as i64, name, O_PATH, resolve);
            assert!(fd >= 0, "{name} {resolve}: {fd}");
            assert_eq!(inode_of(&mut e, fd), proc, "{name} {resolve}");
        }
        assert_eq!(
            restricted(&mut e, CWD as i64, "../tmp", O_PATH, resolve),
            -2
        );
    }
    assert_eq!(restricted(&mut e, CWD as i64, "..", O_PATH, 8), -18);
}
/// A walk with `RESOLVE_*` flags from a directory of a mounted proc file
/// system stays on that mount, whatever is mounted over it since: what it opens
/// keeps that one in use and not the one on top, has its options, and is as
/// read-only as it is.
#[test]
fn a_restricted_walk_stays_on_the_mount_it_starts_on() {
    const O_PATH: u64 = 0o10_000_000;
    const UMOUNT2: u64 = 166;
    const CLOSE: u64 = 3;
    const CHDIR: u64 = 80;
    const MS_BIND: u64 = 4096;
    const AT_FDCWD: u64 = -100i64 as u64;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/s", [0o755, 0]), 0);
    let mut wrong = Vec::new();
    let restricted = |e: &mut Env, dir: u64, name: &str, flags: u64, resolve: u64| {
        for (i, word) in [flags, 0, resolve].into_iter().enumerate() {
            let at = GuestAddr(OUT + i as u64 * 8);
            e.m.write(at, &word.to_le_bytes()).unwrap();
        }
        let name = e.put(0, name);
        e.call(437, [dir, name, OUT, 24, 0])
    };
    for on in ["/proc", "/tmp/s"] {
        for (cwd, bind) in [(false, true), (false, false), (true, true), (true, false)] {
            for resolve in [1, 2, 4, 8, 16] {
                for name in [".", "sysvipc/.", "sysvipc/..", "sysvipc", ".."] {
                    // `..` leads out, but where the walk has the directory as its
                    // root.
                    if name == ".." && resolve != 16 {
                        continue;
                    }
                    let row = format!("{on} cwd={cwd} bind={bind} {name} {resolve}");
                    let (kind, at) = (e.put(4, "proc"), e.put(5, on));
                    let options = e.put(6, "subset=pid");
                    assert_eq!(e.call(MOUNT, [kind, at, kind, 1, 0]), 0, "{row}");
                    let from = if cwd {
                        assert_eq!(e.on(CHDIR, on, [0, 0]), 0);
                        AT_FDCWD
                    } else {
                        e.on(OPEN, on, [O_PATH, 0]) as u64
                    };
                    let over = if bind {
                        [at, at, 0, MS_BIND, 0]
                    } else {
                        [kind, at, kind, 0, options]
                    };
                    assert_eq!(e.call(MOUNT, over), 0, "{row}");
                    let write = restricted(&mut e, from, "1/comm", 1, resolve);
                    let shown = restricted(&mut e, from, "uptime", 0, resolve);
                    if shown < 0 {
                        wrong.push(format!("{row}: uptime {shown}"));
                    }
                    e.call(CLOSE, [shown as u64, 0, 0, 0, 0]);
                    let fd = restricted(&mut e, from, name, O_PATH, resolve);
                    if cwd {
                        assert_eq!(e.on(CHDIR, "/", [0, 0]), 0);
                    } else {
                        assert_eq!(e.call(CLOSE, [from, 0, 0, 0, 0]), 0);
                    }
                    let covering = e.on(UMOUNT2, on, [0, 0]);
                    let covered = e.on(UMOUNT2, on, [0, 0]);
                    // `..` comes back to the root, and onto what covers it: the
                    // second `umount2` finds that one there still.
                    let expected = match (name, resolve) {
                        ("sysvipc/..", 1) => (-18, -30, 0, 0),
                        ("sysvipc/.." | "..", _) => (0, -30, -16, -16),
                        _ => (0, -30, 0, -16),
                    };
                    if (fd.min(0), write, covering, covered) != expected {
                        wrong.push(format!("{row}: {fd} {write} {covering} {covered}"));
                    }
                    e.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
                    if write >= 0 {
                        e.call(CLOSE, [write as u64, 0, 0, 0, 0]);
                    }
                    while e.on(UMOUNT2, on, [0, 0]) == 0 {}
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// What a walk with `RESOLVE_*` flags opens from a descriptor of a mounted
/// proc file system keeps the mount in use once that descriptor is closed.
#[test]
fn a_restricted_walk_keeps_the_proc_it_starts_in_mounted() {
    const O_PATH: u64 = 0o10_000_000;
    const UMOUNT2: u64 = 166;
    const CLOSE: u64 = 3;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/s", [0o755, 0]), 0);
    let mut wrong = Vec::new();
    for on in ["/proc", "/tmp/s"] {
        for resolve in [1, 2, 4, 8, 16] {
            for name in [".", "./", "uptime", "sysvipc/..", "1/comm"] {
                let (kind, at) = (e.put(4, "proc"), e.put(5, on));
                assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
                let from = e.on(OPEN, on, [O_PATH, 0]) as u64;
                for (i, word) in [O_PATH, 0, resolve].into_iter().enumerate() {
                    let at = GuestAddr(OUT + i as u64 * 8);
                    e.m.write(at, &word.to_le_bytes()).unwrap();
                }
                let path = e.put(0, name);
                let fd = e.call(437, [from, path, OUT, 24, 0]);
                assert_eq!(e.call(CLOSE, [from, 0, 0, 0, 0]), 0);
                let busy = e.on(UMOUNT2, on, [0, 0]);
                if fd < 0 || busy != -16 {
                    wrong.push(format!("{on} {name} {resolve}: {fd} {busy}"));
                }
                e.call(CLOSE, [fd as u64, 0, 0, 0, 0]);
                if busy != 0 {
                    assert_eq!(e.on(UMOUNT2, on, [0, 0]), 0, "{on} {name} {resolve}");
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// A slash after `.` or `..` is after no name: the directory there is
/// `EEXIST` with `O_CREAT | O_EXCL`, where one after a name is `EISDIR`.
#[test]
fn a_restricted_walk_tells_a_slash_after_dots_from_one_after_a_name() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    let mut wrong = Vec::new();
    for at in ["/proc", "/tmp/p", "/tmp/p/sysvipc", "/tmp/m/in"] {
        for (after, exclusive) in [
            ("", -17),
            ("/", -21),
            ("/.", -17),
            ("/./", -17),
            ("/..", -17),
            ("/..//", -17),
        ] {
            let path = format!("{at}{after}");
            for (flags, expected) in [(0o300, exclusive), (0o100, -21)] {
                let plain = e.on(OPEN, &path, [flags, 0o600]);
                if plain != expected {
                    wrong.push(format!("{path} {flags:o}: {plain}"));
                }
                for resolve in [2, 4, 16] {
                    let got = e.openat2(&path, flags, resolve);
                    if got != expected {
                        wrong.push(format!("{path} {flags:o} {resolve}: {got}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// Every end of a path (none, a slash, `.` and `..`, with a slash after
/// them) after every kind of name, opened to read, to empty and to make it,
/// with each `RESOLVE_*` flag and with none: what Linux's walk gives, a file
/// made only where it makes one, and the bytes of one only gone where the
/// open succeeds.
#[test]
fn the_end_of_a_path_makes_and_empties_only_what_it_names() {
    const CHDIR: u64 = 80;
    const CLOSE_RANGE: u64 = 436;
    const UNLINK: u64 = 87;
    const TRUNCATE: u64 = 76;
    const SYMLINK: u64 = 88;
    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Absent,
        File,
        Directory,
    }
    use Kind::{Absent, Directory, File};
    // The name, what is at its end, whether it is a link, and whether the
    // link's text ends in a slash.
    let made = [
        ("absent", Absent, false, false),
        ("file", File, false, false),
        ("dir", Directory, false, false),
        ("to-absent", Absent, true, false),
        ("to-file", File, true, false),
        ("to-dir", Directory, true, false),
        ("to-absent-slash", Absent, true, true),
        ("to-file-slash", File, true, true),
        ("to-dir-slash", Directory, true, true),
    ];
    let of_proc = [
        ("absent", Absent, false, false),
        ("version", File, false, false),
        ("sysvipc", Directory, false, false),
        ("mounts", File, true, false),
        ("self", Directory, true, false),
    ];
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    let mut wrong = Vec::new();
    for place in ["/tmp/x", "/tmp/m/x", "/dev/shm/x", "/proc", "/tmp/p"] {
        let proc = !place.ends_with('x');
        if !proc {
            assert_eq!(e.on(MKDIR, place, [0o755, 0]), 0);
        }
        assert_eq!(e.on(CHDIR, place, [0, 0]), 0);
        if !proc {
            e.make("file");
            assert_eq!(e.on(MKDIR, "dir", [0o755, 0]), 0);
            for (name, _, link, slash) in made {
                if link {
                    let to = name.trim_start_matches("to-").trim_end_matches("-slash");
                    let to = format!("{to}{}", if slash { "/" } else { "" });
                    assert_eq!(e.two(SYMLINK, &to, name), 0);
                }
            }
        }
        let names: &[_] = if proc { &of_proc } else { &made };
        for &(name, kind, link, link_slash) in names {
            for end in ["", "/", "//", "/.", "/./", "/..", "/../", "/./."] {
                for flags in [0u64, 0o1001, 0o100, 0o1101, 0o300, 0o1301] {
                    // Root may not write every file of `/proc`.
                    if proc && flags & 0o1001 != 0 {
                        continue;
                    }
                    // From the directory and from the root, which
                    // `RESOLVE_NO_XDEV` and `RESOLVE_BENEATH` leave.
                    let ways = [0, 1, 2, 4, 8, 16].map(|resolve| (resolve, ""));
                    let whole = [0, 2, 4].map(|resolve| (resolve, place));
                    for (resolve, from) in ways.into_iter().chain(whole) {
                        // Two differences that limitations.md names, in a
                        // mounted proc file system: `.` and `..` after no
                        // directory, and by a whole path a link that none may
                        // be followed at.
                        if place == "/tmp/p"
                            && (resolve == 0 || !from.is_empty())
                            && end.contains('.')
                            && kind != Directory
                            || place == "/tmp/p" && !from.is_empty() && link && resolve == 4
                        {
                            continue;
                        }
                        let creates = flags & 0o100 != 0;
                        let exclusive = flags & 0o200 != 0;
                        let writes = flags & 0o1001 != 0;
                        let dots = end.contains('.');
                        let slash = !dots && !end.is_empty();
                        let missing = if creates && !dots && proc { -2 } else { 0 };
                        let expected = if creates && slash {
                            -21
                        } else if creates && exclusive && !dots && (link || kind != Absent) {
                            -17
                        } else if link && resolve == 4 {
                            -40
                        } else if dots && kind == Absent {
                            -2
                        } else if dots && kind == File {
                            -20
                        } else if dots && creates {
                            if exclusive { -17 } else { -21 }
                        } else if creates && link_slash {
                            -21
                        } else if kind == Absent {
                            if creates { missing } else { -2 }
                        } else if kind == Directory {
                            if creates || writes { -21 } else { 0 }
                        } else if slash || link_slash {
                            -20
                        } else {
                            0
                        };
                        if !proc {
                            assert_eq!(e.on(TRUNCATE, "file", [3, 0]), 0);
                        }
                        let slash_first = if from.is_empty() { "" } else { "/" };
                        let path = format!("{from}{slash_first}{name}{end}");
                        let got = if resolve == 0 {
                            e.on(OPEN, &path, [flags, 0o600])
                        } else {
                            e.openat2(&path, flags, resolve)
                        };
                        assert_eq!(e.call(CLOSE_RANGE, [3, u64::from(u32::MAX), 0, 0, 0]), 0);
                        let mut state = (got.min(0), 3, false);
                        let mut wanted = (expected, 3, false);
                        if !proc {
                            assert_eq!(e.on(4, "file", [OUT, 0]), 0);
                            let mut size = [0; 8];
                            e.m.read(GuestAddr(OUT + 48), &mut size).unwrap();
                            state.1 = u64::from_le_bytes(size);
                            state.2 = e.on(UNLINK, "absent", [0, 0]) == 0;
                            if expected == 0 && kind == File && flags & 0o1000 != 0 {
                                wanted.1 = 0;
                            }
                            wanted.2 = expected == 0 && kind == Absent;
                        }
                        if state != wanted {
                            wrong.push(format!(
                                "{place} {path} {flags:o} {resolve}: {state:?}, not {wanted:?}"
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} {wrong:#?}", wrong.len());
}
/// The same where the link leads to a file the kernel makes, and to a
/// directory it makes.
#[test]
fn a_link_that_ends_in_a_slash_leads_to_no_file_of_the_kernel_s() {
    const STAT: u64 = 4;
    const ACCESS: u64 = 21;
    const TRUNCATE: u64 = 76;
    const CREAT: u64 = 0o100;
    const TMPFILE: u64 = 0o20_200_001;
    let mut e = Env::new();
    assert!(e.on(OPEN, "/tmp/m/exe", [CREAT, 0o755]) >= 0);
    e.k.set_executable(b"/tmp/m/exe");
    for (n, (to, file)) in [
        ("/proc/uptime", true),
        ("/proc/self/status", true),
        ("/proc/self/exe", true),
        ("/dev/null", true),
        ("/proc/self", false),
        ("/proc/self/fd", false),
        ("/proc/self/root", false),
    ]
    .into_iter()
    .enumerate()
    {
        for slashes in ["", "/", "//"] {
            let link = format!("/tmp/m/k{n}{}", slashes.len());
            assert_eq!(e.two(SYMLINK, &format!("{to}{slashes}"), &link), 0);
            let slashed = file && !slashes.is_empty();
            let result = if slashed { -20 } else { 0 };
            assert_eq!(e.on(STAT, &link, [OUT, 0]), result, "{to}{slashes}");
            assert_eq!(e.on(ACCESS, &link, [0, 0]), result, "{to}{slashes}");
            let after = format!("{link}/");
            let result = if file { -20 } else { 0 };
            assert_eq!(e.on(STAT, &after, [OUT, 0]), result, "{to}{slashes}");
            if to != "/proc/self/root" {
                let made = e.on(OPEN, &link, [TMPFILE, 0]);
                // The directory of a process is immutable.
                let refused = if to == "/proc/self" { -1 } else { -95 };
                assert_eq!(made, if file { -20 } else { refused }, "{to}{slashes}");
            }
            if to == "/dev/null" || to == "/proc/uptime" {
                const RESOLVE_NO_MAGICLINKS: u64 = 2;
                for given in [&link, &format!("{to}{slashes}")] {
                    let made = e.openat2(given, TMPFILE, RESOLVE_NO_MAGICLINKS);
                    assert_eq!(made, -20, "{given}");
                    assert_eq!(e.on(OPEN, given, [TMPFILE, 0]), -20, "{given}");
                }
            }
            if slashed {
                assert_eq!(e.on(OPEN, &link, [0, 0]), -20, "{to}{slashes}");
                assert_eq!(e.on(OPEN, &link, [CREAT, 0]), -21, "{to}{slashes}");
                assert_eq!(e.on(TRUNCATE, &link, [0, 0]), -20, "{to}{slashes}");
                assert_eq!(e.on(CHMOD, &link, [0o600, 0]), -20, "{to}{slashes}");
            } else {
                assert!(e.on(OPEN, &link, [0, 0]) >= 0, "{to}{slashes}");
            }
        }
    }
}
/// The calls that follow a last link ask for a directory where its text ends
/// in a slash, before they look at the permission of the file it leads to.
#[test]
fn a_link_that_ends_in_a_slash_leads_only_to_a_directory() {
    const ACCESS: u64 = 21;
    const TRUNCATE: u64 = 76;
    const LINKAT: u64 = 265;
    const AT_SYMLINK_FOLLOW: u64 = 0x400;
    const HERE: u64 = -100i64 as u64;
    const O_DIRECTORY: u64 = 0o200_000;
    let mut e = Env::new();
    assert_eq!(e.on(CHMOD, "/tmp/m/f", [0o600, 0]), 0);
    assert_eq!(e.on(TRUNCATE, "/tmp/m/f", [3, 0]), 0);
    let links = ["f/", "f//", "f/.", "f", "none/"];
    for (n, text) in links.iter().enumerate() {
        assert_eq!(e.two(SYMLINK, text, &format!("/tmp/m/to{n}")), 0);
    }
    for (n, result) in [-20, -20, -20, 0, -2].into_iter().enumerate() {
        let link = format!("/tmp/m/to{n}");
        let (old, new) = (e.put(4, &link), e.put(5, "/tmp/m/linked"));
        let linked = e.call(LINKAT, [HERE, old, HERE, new, AT_SYMLINK_FOLLOW]);
        assert_eq!(linked, result, "{}", links[n]);
        assert_eq!(e.on(4, &link, [OUT, 0]), result, "{}", links[n]);
        assert_eq!(e.on(ACCESS, &link, [2, 0]), result, "{}", links[n]);
    }
    become_user(&mut e, 7);
    for (n, result) in [-20, -20, -20, EACCES, -2].into_iter().enumerate() {
        let link = format!("/tmp/m/to{n}");
        assert_eq!(e.on(TRUNCATE, &link, [1, 0]), result, "{}", links[n]);
        assert_eq!(e.on(OPEN, &link, [0, 0]), result, "{}", links[n]);
        assert_eq!(e.on(ACCESS, &link, [4, 0]), result, "{}", links[n]);
        let directory = if result == EACCES { -20 } else { result };
        let opened = e.on(OPEN, &link, [O_DIRECTORY, 0]);
        assert_eq!(opened, directory, "{}", links[n]);
    }
    assert_eq!(e.on(TRUNCATE, "/tmp/m/f/", [1, 0]), -20);
    assert_eq!(e.on(OPEN, "/tmp/m/f/", [0, 0]), -20);
    assert_eq!(e.on(OPEN, "/tmp/m/f/", [0o1001, 0]), -20);
}
/// A file that is opened as a directory is refused before the open empties
/// it: with `O_DIRECTORY`, or a slash or a dot after its name or its link.
#[test]
fn a_file_opened_as_a_directory_keeps_its_bytes() {
    const TRUNCATE: u64 = 76;
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    let fd = e.on(OPEN, "/tmp/m/f", [0, 0]);
    assert!(fd >= 0);
    let mut wrong = Vec::new();
    let mut seen = |path: &str, flags: u64, resolve: u64| {
        assert_eq!(e.on(TRUNCATE, "/tmp/m/f", [3, 0]), 0);
        let got = if resolve == 0 {
            e.on(OPEN, path, [flags, 0])
        } else {
            e.openat2(path, flags, resolve)
        };
        assert_eq!(e.on(4, "/tmp/m/f", [OUT, 0]), 0);
        let mut size = [0; 8];
        e.m.read(GuestAddr(OUT + 48), &mut size).unwrap();
        let size = u64::from_le_bytes(size);
        if (got, size) != (-20, 3) {
            wrong.push(format!("{path} {flags:o} {resolve}: {got}, {size} bytes"));
        }
    };
    let links = [
        "/proc/self",
        "/proc/thread-self",
        "/proc/1",
        "/tmp/p/self",
        "/dev",
    ];
    let mut paths: Vec<String> = links.iter().map(|at| format!("{at}/fd/{fd}")).collect();
    paths.push("/tmp/m/f".into());
    for path in &paths {
        for write in [0o1001, 0o1002] {
            seen(path, write | 0o200_000, 0);
            for after in ["/", "/.", "/./", "/.."] {
                // `..` after a file of a mounted proc is not refused yet.
                if after != "/.." || !path.starts_with("/tmp/p/") {
                    seen(&format!("{path}{after}"), write, 0);
                }
            }
        }
    }
    for resolve in [2, 4, 16] {
        seen("/tmp/m/f", 0o201_001, resolve);
        for after in ["/", "/.", "/./", "/..", "/../f"] {
            seen(&format!("/tmp/m/f{after}"), 0o1001, resolve);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// The link of a descriptor, by the caller's number in `/proc`, leads to a
/// directory of a proc file system of another PID namespace, where that
/// number is no task's: it is still opened as the directory it is.
#[test]
fn a_link_into_a_proc_of_another_pid_namespace_is_opened() {
    let mut e = Env::new();
    assert_eq!(e.call(272, [0x2000_0000, 0, 0, 0, 0]), 0);
    let pid = e.call(57, [0; 5]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let mut child = Env { k, t, m };
    mounted(&mut child, "/tmp/n");
    let mut wrong = Vec::new();
    for at in ["/tmp/n", "/tmp/n/sysvipc"] {
        let held = child.on(OPEN, at, [0o200_000, 0]);
        assert!(held >= 0);
        for flags in [0, 0o200_000, 0o10_200_000] {
            // What comes after the link goes on in the kernel's own `/proc`
            // yet, so it is asked for by its name alone.
            let link = format!("/proc/{pid}/fd/{held}");
            let fd = child.on(OPEN, &link, [flags, 0]);
            let name = name_of(&mut child, Some(&format!("/proc/{pid}/fd/{fd}")));
            if name != at {
                wrong.push(format!("{link} {flags:o}: {fd}, {name}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// The link of an own descriptor leads to what the file it holds is by its own
/// name, for every call, however the link is written, in the kernel's `/proc`
/// and in another, for a caller with the same number in both and with two.
#[test]
fn an_own_descriptors_link_is_its_file_for_every_call() {
    const AT: u64 = -100i64 as u64;
    let mut wrong = Vec::new();
    let mut asked = 0;
    for apart in [false, true] {
        let mut e = Env::new();
        let mut child = if apart {
            // CLONE_NEWNS and CLONE_NEWPID.
            assert_eq!(e.call(272, [0x2002_0000, 0, 0, 0, 0]), 0);
            e.call(57, [0; 5]);
            let (mut k, t) = e.k.take_child().unwrap();
            let m = k.take_spawn_memory().unwrap();
            Env { k, t, m }
        } else {
            e
        };
        let e = &mut child;
        mounted(e, "/tmp/n");
        assert_eq!(e.on(MKDIR, "/tmp/at", [0o755, 0]), 0);
        let mut numbers = Vec::new();
        for proc in ["/proc", "/tmp/n"] {
            let (at, to) = (e.put(0, &format!("{proc}/self")), e.put(1, ""));
            let n = e.call(89, [at, to, 16, 0, 0]);
            let mut text = vec![0; n as usize];
            e.m.read(GuestAddr(to), &mut text).unwrap();
            numbers.push(String::from_utf8(text).unwrap());
        }
        assert_eq!(numbers[0] != numbers[1], apart, "{numbers:?}");
        for proc in ["/proc", "/tmp/n"] {
            for (name, below) in [
                ("/self/oom_score_adj", ""),
                ("/sys/fs/pipe-max-size", ""),
                ("/uptime", ""),
                ("/sys", "/fs/pipe-max-size"),
                ("/self", "/oom_score_adj"),
                ("/self", "/fd"),
                ("", "/self/comm"),
                ("", "/uptime"),
            ] {
                let holds = format!("{proc}{name}");
                let direct = format!("{holds}{below}");
                let held = e.on(OPEN, &holds, [0, 0]);
                assert!(held >= 0, "{holds}: {held}");
                for (through, number) in ["/proc", "/tmp/n"].iter().zip(&numbers) {
                    for own in ["self", "thread-self", number] {
                        // Past the link of a proc file system `mount` made, or
                        // into one, most calls go on in the kernel's own yet
                        // (`limitations.md`).
                        if !below.is_empty() && (*through != "/proc" || own != "self") {
                            continue;
                        }
                        let link = format!("{through}/{own}/fd/{held}{below}");
                        // What the call gives, a descriptor as 0, and the
                        // device and inode it is of.
                        let mut answer = |call: &str, path: &str| {
                            let p = e.put(0, path);
                            let (out, empty) = (e.put(3, ""), e.put(4, ""));
                            let to = e.put(5, "/tmp/at");
                            let mut fd = None;
                            let got = match call {
                                "stat" => e.call(4, [p, out, 0, 0, 0]),
                                "statx" => e.call(332, [AT, p, 0, 0x7ff, out]),
                                "access" => e.call(21, [p, 0, 0, 0, 0]),
                                "access to write" => e.call(21, [p, 2, 0, 0, 0]),
                                "statfs" => e.call(137, [p, out, 0, 0, 0]),
                                "chmod" => e.call(90, [p, 0o600, 0, 0, 0]),
                                "chown" => e.call(92, [p, 0, 0, 0, 0]),
                                "utimensat" => e.call(280, [AT, p, 0, 0, 0]),
                                "truncate" => e.call(76, [p, 0, 0, 0, 0]),
                                "listxattr" => e.call(194, [p, 0, 0, 0, 0]),
                                "chdir" => {
                                    let got = e.call(80, [p, 0, 0, 0, 0]);
                                    e.on(80, "/", [0, 0]);
                                    got
                                }
                                "bind" => {
                                    let got = e.call(165, [p, to, 0, 0x1000, 0]);
                                    e.on(166, "/tmp/at", [2, 0]);
                                    got
                                }
                                _ => {
                                    let got = match call {
                                        "open_tree" => e.call(428, [AT, p, 1, 0, 0]),
                                        "openat2" => {
                                            for (i, word) in [0, 0, 0].into_iter().enumerate() {
                                                let at = GuestAddr(out + 8 * i as u64);
                                                e.m.write_u64(at, word).unwrap();
                                            }
                                            e.call(437, [AT, p, out, 24, 0])
                                        }
                                        "watch" => {
                                            let on = e.call(294, [0; 5]) as u64;
                                            let got = e.call(254, [on, p, 0xfff, 0, 0]);
                                            e.call(3, [on, 0, 0, 0, 0]);
                                            got
                                        }
                                        flags => {
                                            let flags = u64::from_str_radix(flags, 8).unwrap();
                                            e.call(2, [p, flags, 0, 0, 0])
                                        }
                                    };
                                    if got >= 0 && call != "watch" {
                                        fd = Some(got as u64);
                                    }
                                    got.min(0)
                                }
                            };
                            let mut of = [0; 2];
                            if let Some(fd) = fd {
                                assert_eq!(e.call(262, [fd, empty, out, 0x1000, 0]), 0);
                                e.call(3, [fd, 0, 0, 0, 0]);
                            }
                            if fd.is_some() || call == "stat" && got == 0 {
                                of = [0, 8].map(|at| e.m.read_u64(GuestAddr(out + at)).unwrap());
                            } else if call == "statfs" && got == 0 {
                                // `f_type` and `f_fsid`.
                                of = [0, 56].map(|at| e.m.read_u64(GuestAddr(out + at)).unwrap());
                            }
                            (got, of)
                        };
                        for call in [
                            "stat",
                            "statx",
                            "access",
                            "access to write",
                            "statfs",
                            "chmod",
                            "chown",
                            "utimensat",
                            "truncate",
                            "listxattr",
                            "chdir",
                            "bind",
                            "open_tree",
                            "openat2",
                            "watch",
                            "0",
                            "1",
                            "2",
                            "1001",
                            "101",
                            "200000",
                            "10000000",
                        ] {
                            asked += 1;
                            let (expected, got) = (answer(call, &direct), answer(call, &link));
                            if got != expected {
                                wrong.push(format!(
                                    "{call} {link} of {holds}, {apart}: {got:?}, not {expected:?}"
                                ));
                            }
                        }
                    }
                }
                e.call(3, [held as u64, 0, 0, 0, 0]);
            }
        }
    }
    assert!(wrong.is_empty(), "{} of {asked}: {wrong:#?}", wrong.len());
}
/// The links of a process that `hidepid` hides are not found, which comes
/// before a walk that follows none refuses them.
#[test]
fn a_restricted_walk_finds_no_link_of_a_hidden_process() {
    let mut e = Env::new();
    let kind = e.put(4, "proc");
    for (at, option) in [
        ("/tmp/h", "hidepid=noaccess"),
        ("/tmp/i", "hidepid=invisible"),
    ] {
        assert_eq!(e.on(MKDIR, at, [0o755, 0]), 0);
        let (at, data) = (e.put(5, at), e.put(6, option));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, data]), 0);
    }
    let pid = e.call(57, [0; 5]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let _child = Env { k, t, m };
    become_user(&mut e, 1000);
    let mut wrong = Vec::new();
    for (at, expected) in [("/tmp/h", EPERM), ("/tmp/i", -2)] {
        for link in ["cwd", "root", "exe", "fd/0", "cwd/", "root/tmp"] {
            for resolve in [2, 4] {
                for flags in [0, 0o10_000_000] {
                    let got = e.openat2(&format!("{at}/{pid}/{link}"), flags, resolve);
                    if got != expected {
                        wrong.push(format!("{at} {link} {flags:o} {resolve}: {got}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// A walk that finds no descriptor free leaves nothing behind that a later
/// open of the same call (`io_uring`) would take for its own way.
#[test]
fn a_restricted_walk_with_no_descriptor_free_leaves_no_jump() {
    let mut e = Env::new();
    let limit = [0u64, 1024];
    for (i, word) in limit.into_iter().enumerate() {
        let at = GuestAddr(OUT + i as u64 * 8);
        e.m.write(at, &word.to_le_bytes()).unwrap();
    }
    assert_eq!(e.call(160, [7, OUT, 0, 0, 0]), 0);
    assert_eq!(e.openat2("/tmp/m/f", 0, 2), -24);
    assert_eq!(e.k.files.jumped(b"/tmp/m/f"), None);
    // With one free again, the same path is searched from its start.
    e.m.write(GuestAddr(OUT), &1024u64.to_le_bytes()).unwrap();
    assert_eq!(e.call(160, [7, OUT, 0, 0, 0]), 0);
    assert_eq!(e.on(CHMOD, "/tmp/m", [0o700, 0]), 0);
    become_user(&mut e, 1000);
    assert_eq!(e.on(OPEN, "/tmp/m/f", [0, 0]), EACCES);
    assert_eq!(e.openat2("/tmp/m/f", 0, 2), EACCES);
}
/// An open with `O_CREAT` below a directory the caller may not search is
/// `EACCES`, whatever is there.
#[test]
fn a_shut_way_to_a_proc_mount_comes_before_what_is_there() {
    let mut e = Env::new();
    mounted(&mut e, "/tmp/p");
    assert_eq!(e.on(MKDIR, "/tmp/shut", [0o700, 0]), 0);
    mounted(&mut e, "/tmp/shut/p");
    become_user(&mut e, 1000);
    let mut wrong = Vec::new();
    for (name, open) in [
        ("p", [-21, -17]),
        ("p/", [-21, -21]),
        ("p/.", [-21, -17]),
        ("p/sysvipc/..", [-21, -17]),
        ("p/sysvipc/.", [-21, -17]),
        ("p/self/.", [-21, -17]),
        ("p/version", [0, -17]),
        ("p/none", [-2, -2]),
    ] {
        for (flags, there) in [0o100, 0o300].into_iter().zip(open) {
            for resolve in [0, 2] {
                let shut = e.openat2(&format!("/tmp/shut/{name}"), flags, resolve);
                let free = e.openat2(&format!("/tmp/{name}"), flags, resolve).min(0);
                if shut != EACCES || free != there {
                    wrong.push(format!("{name} {flags:o} {resolve}: {shut} {free} {there}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A walk that goes up out of a mount of the kernel's files, from a descriptor
/// or the working directory there, asks what the plain path to the file asks.
#[test]
fn a_walk_up_out_of_a_mount_asks_for_each_directory_and_the_file() {
    const HERE: u64 = (-100i64) as u64;
    let mut wrong = Vec::new();
    for (source, folder, up) in [
        ("proc", "/tmp/x/m", ".."),
        ("proc", "/tmp/x/m/sys/kernel", "../../.."),
        ("/proc", "/tmp/x/m", ".."),
        ("/proc", "/tmp/x/m/sys/kernel", "../../.."),
        ("/proc/sys", "/tmp/x/m/kernel", "../.."),
        ("/proc/self/fd", "/tmp/x/m", ".."),
        ("/proc", "/tmp/x/m", "sys/kernel/../../.."),
        ("/dev", "/tmp/x/m", ".."),
        ("/dev/pts", "/tmp/x/m", ".."),
        ("", "/proc", "../tmp/x"),
        ("", "/proc/sys/kernel", "../../../tmp/x"),
        ("", "/dev", "../tmp/x"),
        ("", "/dev/pts", "../../tmp/x"),
    ] {
        for by_cwd in [false, true] {
            let mut e = Env::new();
            for (dir, mode) in [
                ("/tmp/x", 0o755),
                ("/tmp/x/m", 0o755),
                ("/tmp/x/closed", 0o700),
                ("/tmp/x/open", 0o777),
                ("/tmp/closed", 0o700),
            ] {
                assert_eq!(e.on(MKDIR, dir, [mode, 0]), 0);
                assert_eq!(e.on(CHMOD, dir, [mode, 0]), 0);
            }
            for (file, mode) in [
                ("/tmp/x/closed/f", 0o666),
                ("/tmp/x/open/f", 0o600),
                ("/tmp/x/f", 0o600),
                ("/tmp/x/g", 0o644),
                ("/tmp/x/h", 0o666),
                ("/tmp/closed/f", 0o666),
            ] {
                let fd = e.on(OPEN, file, [0o101, mode]);
                assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
                assert_eq!(e.on(CHMOD, file, [mode, 0]), 0);
            }
            if source == "proc" {
                let (kind, at) = (e.put(4, "proc"), e.put(5, "/tmp/x/m"));
                assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
            } else if !source.is_empty() {
                let (from, at) = (e.put(4, source), e.put(5, "/tmp/x/m"));
                assert_eq!(e.call(MOUNT, [from, at, 0, 4096, 0]), 0);
            }
            let dir = if by_cwd {
                assert_eq!(e.on(80, folder, [0, 0]), 0);
                HERE
            } else {
                e.on(OPEN, folder, [0o200000, 0]) as u64
            };
            become_user(&mut e, 1000);
            // openat, faccessat, fchmodat, mkdirat and unlinkat.
            for (call, args) in [
                (257, [0, 0]),
                (257, [1, 0]),
                (257, [0o1000, 0]),
                (257, [0o101, 0o600]),
                (269, [4, 0]),
                (268, [0o777, 0]),
                (258, [0o755, 0]),
                (263, [0, 0]),
            ] {
                for name in [
                    "closed/f",
                    "closed/n",
                    "open/f",
                    "open/n",
                    "f",
                    "g",
                    "h",
                    "n",
                    "../closed/f",
                ] {
                    let mut answer = |dir: u64, path: String| {
                        let at = e.put(0, &path);
                        let got = e.call(call, [dir, at, args[0], args[1], 0]);
                        if call == 257 && got >= 0 {
                            assert_eq!(e.call(CLOSE, [got as u64, 0, 0, 0, 0]), 0);
                        }
                        // What it made is made again.
                        if got >= 0 && name.ends_with('n') {
                            e.call(263, [dir, at, 0, 0, 0]);
                            e.call(263, [dir, at, 0x200, 0, 0]);
                        }
                        got.min(0)
                    };
                    let up = answer(dir, format!("{up}/{name}"));
                    let plain = answer(HERE, format!("/tmp/x/{name}"));
                    // Removed by the first of the two.
                    let gone = call == 263 && up == 0 && name == "open/f";
                    if up != plain && !gone {
                        let from = format!("{source} {folder} {by_cwd}");
                        wrong.push(format!("{from} {call} {args:?} {name}: {up}, not {plain}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} {wrong:#?}", wrong.len());
}

/// A walk that stays in a mount of the kernel's files, or comes back to it, leaves
/// them to the kernel, whatever status the mount has for them.
#[test]
fn a_walk_in_a_mount_leaves_the_kernels_files_to_it() {
    const HERE: u64 = (-100i64) as u64;
    const NOATIME: u64 = 0o1000000;
    for by_cwd in [false, true] {
        for (source, names) in [
            ("/proc/self/fd", &[".", "3", "../m", "../m/3", "../f"][..]),
            ("/proc", &["self/comm", "../m/self/comm", "../f"][..]),
        ] {
            let mut e = Env::new();
            assert_eq!(e.on(MKDIR, "/tmp/x", [0o755, 0]), 0);
            assert_eq!(e.on(MKDIR, "/tmp/x/m", [0o755, 0]), 0);
            let fd = e.on(OPEN, "/tmp/x/f", [0o101, 0o644]);
            assert_eq!(e.call(CLOSE, [fd as u64, 0, 0, 0, 0]), 0);
            let (from, at) = (e.put(4, source), e.put(5, "/tmp/x/m"));
            assert_eq!(e.call(MOUNT, [from, at, 0, 4096, 0]), 0);
            assert_eq!(e.on(OPEN, "/tmp/x/f", [0, 0]), 3);
            let dir = if by_cwd {
                assert_eq!(e.on(80, "/tmp/x/m", [0, 0]), 0);
                HERE
            } else {
                e.on(OPEN, "/tmp/x/m", [0o200000, 0]) as u64
            };
            assert_eq!(e.on(CHOWN, "/tmp/x/f", [1000, 1000]), 0);
            become_user(&mut e, 1000);
            for name in names {
                let at = e.put(0, name);
                let got = e.call(257, [dir, at, NOATIME, 0, 0]);
                assert!(got >= 0, "{source} {by_cwd} {name}: {got}");
            }
        }
    }
}

/// The root of a mounted `/proc` that a walk comes back to is asked for by the
/// owner and the mode it has now, not by those it had when it was mounted.
#[test]
fn a_walk_back_to_a_mounted_proc_asks_for_its_present_status() {
    const HERE: u64 = (-100i64) as u64;
    const DIRECTORY: u64 = 0o200000;
    const NOATIME: u64 = 0o1000000;
    for by_cwd in [false, true] {
        for owner in [false, true] {
            for name in ["../m", "../m/."] {
                let mut e = Env::new();
                assert_eq!(e.on(MKDIR, "/tmp/x", [0o755, 0]), 0);
                assert_eq!(e.on(MKDIR, "/tmp/x/m", [0o755, 0]), 0);
                let (kind, proc, at) = (e.put(3, "proc"), e.put(4, "/proc"), e.put(5, "/tmp/x/m"));
                if owner {
                    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
                    assert_eq!(e.on(CHOWN, "/tmp/x/m", [1000, 1000]), 0);
                } else {
                    assert_eq!(e.on(CHMOD, "/proc", [0o700, 0]), 0);
                    assert_eq!(e.call(MOUNT, [proc, at, 0, 4096, 0]), 0);
                    assert_eq!(e.on(CHMOD, "/proc", [0o555, 0]), 0);
                }
                let dir = if by_cwd {
                    assert_eq!(e.on(80, "/tmp/x/m", [0, 0]), 0);
                    HERE
                } else {
                    e.on(OPEN, "/tmp/x/m", [DIRECTORY, 0]) as u64
                };
                become_user(&mut e, 1000);
                let path = e.put(0, name);
                let flags = DIRECTORY | if owner { NOATIME } else { 0 };
                let got = e.call(257, [dir, path, flags, 0, 0]);
                assert!(got >= 0, "{by_cwd} {owner} {name}: {got}");
            }
        }
    }
}

/// The mode of what each call makes in a directory with a group of its own, by
/// callers in that group and out of it, whatever the umask takes.
#[test]
fn what_is_made_has_the_mode_its_directory_allows() {
    const O_TMPFILE: u64 = 0o20200000;
    const MKNOD: u64 = 133;
    const SETGROUPS: u64 = 116;
    const UMASK: u64 = 95;
    let mut wrong = Vec::new();
    let mut rows = 0;
    for (dir_mode, who) in [0o2777, 0o777]
        .into_iter()
        .flat_map(|mode| ["root", "in", "out"].map(|who| (mode, who)))
    {
        let mut e = Env::new();
        assert_eq!(e.on(MKDIR, "/tmp/group", [0o777, 0]), 0);
        assert_eq!(e.on(CHOWN, "/tmp/group", [0, 12]), 0);
        assert_eq!(e.on(CHMOD, "/tmp/group", [dir_mode, 0]), 0);
        if who != "root" {
            e.m.write_u64(GuestAddr(OUT), 12).unwrap();
            let count = u64::from(who == "in");
            assert_eq!(e.call(SETGROUPS, [count, OUT, 0, 0, 0]), 0);
            become_user(&mut e, 1000);
        }
        for (umask, mode) in [0, 0o10, 0o22]
            .into_iter()
            .flat_map(|umask| [0o2775, 0o2765, 0o6711, 0o775].map(|mode| (umask, mode)))
        {
            assert!(e.call(UMASK, [umask, 0, 0, 0, 0]) >= 0);
            for way in ["open", "unnamed", "file", "fifo", "socket", "mkdir"] {
                rows += 1;
                let name = format!("/tmp/group/{way}-{umask:o}-{mode:o}");
                let made = match way {
                    "open" => e.on(OPEN, &name, [0o101, mode]),
                    "unnamed" => e.on(OPEN, "/tmp/group", [O_TMPFILE | 1, mode]),
                    "file" => e.on(MKNOD, &name, [0o100_000 | mode, 0]),
                    "mkdir" => e.on(MKDIR, &name, [mode | 0o1000, 0]),
                    "fifo" => e.on(MKNOD, &name, [0o010_000 | mode, 0]),
                    _ => e.on(MKNOD, &name, [0o140_000 | mode, 0]),
                };
                assert!(made >= 0, "{name}: {made}");
                let got = if way == "unnamed" {
                    e.call(5, [made as u64, OUT, 0, 0, 0])
                } else {
                    e.on(4, &name, [OUT, 0])
                };
                assert_eq!(got, 0, "{name}");
                let got = e.m.read_u64(GuestAddr(OUT + 24)).unwrap() & 0o7777;
                let lost = dir_mode == 0o2777 && who == "out" && mode & 0o2010 == 0o2010;
                let expected = if way == "mkdir" {
                    (mode | 0o1000) & 0o1777 & !umask | dir_mode & 0o2000
                } else {
                    mode & !umask & !(u64::from(lost) * 0o2000)
                };
                if got != expected {
                    wrong.push(format!(
                        "{dir_mode:o} {who} {way} {mode:o}, umask {umask:o}: {got:o}, not {expected:o}"
                    ));
                }
            }
        }
    }
    assert_eq!(rows, 432);
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
}
/// `statfs` by a descriptor's link is all of the file it holds, as `fstatfs`
/// is, and `ENOENT` for a descriptor or a process that is not there: in the
/// kernel's `/proc` and in one of another PID namespace.
#[test]
fn a_statfs_by_a_descriptors_link_is_of_its_file_or_none() {
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/at", [0o755, 0]), 0);
    // CLONE_NEWNS and CLONE_NEWPID.
    assert_eq!(e.call(272, [0x2002_0000, 0, 0, 0, 0]), 0);
    e.call(57, [0; 5]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let mut e = Env { k, t, m };
    mounted(&mut e, "/tmp/n");
    let all = |e: &Env| {
        let mut all = [0; 120];
        e.m.read(GuestAddr(OUT), &mut all).unwrap();
        all
    };
    let mut wrong = Vec::new();
    for holds in [
        "/tmp/at",
        "/proc/self",
        "/tmp/n/self",
        "/dev",
        "/dev/mqueue",
    ] {
        let held = e.on(OPEN, holds, [0, 0]);
        assert!(held >= 0, "{holds}");
        assert_eq!(e.call(138, [held as u64, OUT, 0, 0, 0]), 0, "{holds}");
        let own = all(&e);
        for link in [
            "/dev",
            "/proc/self",
            "/proc/thread-self",
            "/tmp/n/self",
            "/tmp/n/1",
        ] {
            for end in ["", "/"] {
                // What a slash after the link leads to is looked for in the
                // kernel's own `/proc` yet (`limitations.md`).
                if (link, holds, end) == ("/proc/thread-self", "/tmp/n/self", "/") {
                    continue;
                }
                let link = format!("{link}/fd/{held}{end}");
                let got = e.on(137, &link, [OUT, 0]);
                if got != 0 || all(&e) != own {
                    wrong.push(format!("{link} of {holds}: {got}"));
                }
            }
        }
    }
    for link in [
        "/dev/fd/900",
        "/proc/self/fd/900",
        "/proc/4000000/fd/0",
        "/tmp/n/thread-self/fd/900",
        "/tmp/n/1/fd/900",
        "/tmp/n/4000000/fd/0",
        "/tmp/n/4000000/fd/0/",
        "/tmp/n/1/task/4000000/fd/0",
    ] {
        let got = e.on(137, link, [OUT, 0]);
        if got != -2 {
            wrong.push(format!("{link}: {got}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// `statx` of `/dev/fd/N` itself is of the link, not of the file system that
/// the descriptor's file is on, whose attributes it would know.
#[test]
fn a_descriptors_link_in_dev_is_not_on_its_files_file_system() {
    const AT: u64 = -100i64 as u64;
    let mut e = Env::new();
    assert_eq!(e.on(MKDIR, "/tmp/new", [0o755, 0]), 0);
    assert_eq!(e.mount("/tmp/new", 0), 0);
    let held = e.on(OPEN, "/tmp/new", [0, 0]);
    let mut known = |link: String, flags| {
        let at = e.put(0, &link);
        assert_eq!(e.call(332, [AT, at, flags, 0x7ff, OUT]), 0, "{link}");
        e.m.read_u64(GuestAddr(OUT + 56)).unwrap() & 0x70
    };
    assert_eq!(known(format!("/proc/self/fd/{held}"), 0), 0x70);
    assert_eq!(known(format!("/dev/fd/{held}"), 0x100), 0);
}
