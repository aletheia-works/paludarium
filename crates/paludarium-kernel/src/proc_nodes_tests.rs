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
