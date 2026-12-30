//! `openat2` with `RESOLVE_CACHED`, which gives `EAGAIN` at a magic link it
//! would follow and finds every other name as if it were cached. Linux gives
//! `EAGAIN` wherever its walk would wait: [`NAMES_ASKED_FOR_AGAIN`] has the
//! measured rows where the two differ.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const OUT: u64 = 0x60_4000;
const NONBLOCK: u64 = 0o4000;
const PATH: u64 = 0o10_000_000;
const NOFOLLOW: u64 = 0o400_000;
const DIRECTORY: u64 = 0o200_000;

/// The rows of [`LINUX`] with a name that Linux asks for again whatever is
/// cached, `EAGAIN` there: the emulator finds these (`limitations.md`). Its
/// column of `RESOLVE_CACHED | RESOLVE_NO_XDEV` (21) is not compared either,
/// `EAGAIN` on Linux at every mount where it is `EXDEV` or found here.
const NAMES_ASKED_FOR_AGAIN: &[&str] = &[
    "/proc/version",
    "/proc/mounts",
    "/proc/net",
    "/proc/sys",
    "/proc/sys/kernel",
    "/proc/sys/kernel/ostype",
    "/dev/fd/20",
    "/proc/self/fd/20",
    "/proc/self/fd/21",
    "/proc/self/fd/99",
    "/proc/self/fdinfo/20",
    "/proc/thread-self/fd/20",
    "/proc/thread-self/fd/21",
    "/proc/thread-self/fd/99",
    "/proc/thread-self/fdinfo/20",
    "/proc/thread-self/map_files",
    "/proc/thread-self/task",
    "/proc/PID/fd/20",
    "/proc/PID/fd/21",
    "/proc/PID/fd/21/g",
    "/proc/PID/fd/99",
    "/proc/PID/fdinfo/20",
    "/proc/PID/task/PID/fd/20",
    "/proc/PID/task/PID/fd/21",
    "/proc/PID/task/PID/fd/21/g",
    "/proc/PID/task/PID/fd/99",
    "/proc/PID/task/PID/fdinfo/20",
    "/proc/PID/task/PID/map_files",
    "/proc/PID/task/PID/task",
];
/// What Linux 7.4 answered for each path: the errno of an open to read, with
/// `O_PATH`, with `O_PATH | O_NOFOLLOW`, with `O_NOFOLLOW` and with
/// `O_DIRECTORY`, for each set of `RESOLVE_*` flags (in hexadecimal). The
/// working directory holds a file `f` and a link `l` to it, descriptor 20 is
/// `f` and 21 a directory that holds `g`.
const LINUX: &str = "\
/proc: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[0 0 0 0 0]
/proc/self: 0[0 0 0 40 0] 20[0 0 0 40 0] 21[11 11 11 11 11] 22[0 0 0 40 0] 24[40 40 0 40 40]
/proc/thread-self: 0[0 0 0 40 0] 20[0 0 0 40 0] 21[11 11 11 11 11] 22[0 0 0 40 0] 24[40 40 0 40 40]
/proc/version: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/mounts: 0[0 0 0 40 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/net: 0[0 0 0 40 0] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/sys: 0[0 0 0 0 0] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/sys/kernel: 0[0 0 0 0 0] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/sys/kernel/ostype: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/dev/null: 0[0 0 0 0 20] 20[0 0 0 0 20] 21[11 11 11 11 11] 22[0 0 0 0 20] 24[0 0 0 0 20]
/dev/fd: 0[0 0 0 40 0] 20[0 0 0 40 0] 21[11 11 11 11 11] 22[0 0 0 40 0] 24[40 40 0 40 40]
/dev/fd/20: 0[0 0 0 40 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/self/status: 0[0 0 0 0 20] 20[0 0 0 0 20] 21[11 11 11 11 11] 22[0 0 0 0 20] 24[40 40 40 40 40]
/proc/self/exe: 0[0 0 0 40 20] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 40 40 40]
/proc/self/exe/: 0[20 20 20 20 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/self/cwd: 0[0 0 0 40 0] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 40 40 40]
/proc/self/cwd/f: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/self/cwd/l: 0[0 0 0 40 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/self/root: 0[0 0 0 40 0] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 40 40 40]
/proc/self/root/proc: 0[0 0 0 0 0] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/self/fd: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[40 40 40 40 40]
/proc/self/fd/20: 0[0 0 0 40 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/self/fd/21: 0[0 0 0 40 0] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/self/fd/21/g: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/self/fd/99: 0[2 2 2 2 2] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/self/fdinfo/20: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/self/ns: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[40 40 40 40 40]
/proc/self/ns/net: 0[0 0 0 40 20] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 40 40 40]
/proc/self/ns/mnt: 0[0 0 0 40 20] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 40 40 40]
/proc/self/map_files: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[40 40 40 40 40]
/proc/self/task: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[40 40 40 40 40]
/proc/self/net: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[40 40 40 40 40]
/proc/thread-self/status: 0[0 0 0 0 20] 20[0 0 0 0 20] 21[11 11 11 11 11] 22[0 0 0 0 20] 24[40 40 40 40 40]
/proc/thread-self/exe: 0[0 0 0 40 20] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 40 40 40]
/proc/thread-self/exe/: 0[20 20 20 20 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/thread-self/cwd: 0[0 0 0 40 0] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 40 40 40]
/proc/thread-self/cwd/f: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/thread-self/cwd/l: 0[0 0 0 40 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/thread-self/root: 0[0 0 0 40 0] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 40 40 40]
/proc/thread-self/root/proc: 0[0 0 0 0 0] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/thread-self/fd: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[40 40 40 40 40]
/proc/thread-self/fd/20: 0[0 0 0 40 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/thread-self/fd/21: 0[0 0 0 40 0] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/thread-self/fd/21/g: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/thread-self/fd/99: 0[2 2 2 2 2] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/thread-self/fdinfo/20: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/thread-self/ns: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[40 40 40 40 40]
/proc/thread-self/ns/net: 0[0 0 0 40 20] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 40 40 40]
/proc/thread-self/ns/mnt: 0[0 0 0 40 20] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 40 40 40]
/proc/thread-self/map_files: 0[2 2 2 2 2] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/thread-self/task: 0[2 2 2 2 2] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/thread-self/net: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[40 40 40 40 40]
/proc/PID: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[0 0 0 0 0]
/proc/PID/status: 0[0 0 0 0 20] 20[0 0 0 0 20] 21[11 11 11 11 11] 22[0 0 0 0 20] 24[0 0 0 0 20]
/proc/PID/exe: 0[0 0 0 40 20] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 0 40 40]
/proc/PID/exe/: 0[20 20 20 20 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/PID/cwd: 0[0 0 0 40 0] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 0 40 40]
/proc/PID/cwd/f: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/PID/cwd/l: 0[0 0 0 40 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/PID/root: 0[0 0 0 40 0] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 0 40 40]
/proc/PID/root/proc: 0[0 0 0 0 0] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/PID/fd: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[0 0 0 0 0]
/proc/PID/fd/20: 0[0 0 0 40 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/PID/fd/21: 0[0 0 0 40 0] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/PID/fd/21/g: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/PID/fd/99: 0[2 2 2 2 2] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/PID/fdinfo/20: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/PID/ns: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[0 0 0 0 0]
/proc/PID/ns/net: 0[0 0 0 40 20] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 0 40 40]
/proc/PID/ns/mnt: 0[0 0 0 40 20] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 0 40 40]
/proc/PID/map_files: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[0 0 0 0 0]
/proc/PID/task: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[0 0 0 0 0]
/proc/PID/net: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[0 0 0 0 0]
/proc/PID/task/PID: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[0 0 0 0 0]
/proc/PID/task/PID/status: 0[0 0 0 0 20] 20[0 0 0 0 20] 21[11 11 11 11 11] 22[0 0 0 0 20] 24[0 0 0 0 20]
/proc/PID/task/PID/exe: 0[0 0 0 40 20] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 0 40 40]
/proc/PID/task/PID/exe/: 0[20 20 20 20 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/PID/task/PID/cwd: 0[0 0 0 40 0] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 0 40 40]
/proc/PID/task/PID/cwd/f: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/PID/task/PID/cwd/l: 0[0 0 0 40 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/PID/task/PID/root: 0[0 0 0 40 0] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 0 40 40]
/proc/PID/task/PID/root/proc: 0[0 0 0 0 0] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[40 40 40 40 40]
/proc/PID/task/PID/fd: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[0 0 0 0 0]
/proc/PID/task/PID/fd/20: 0[0 0 0 40 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/PID/task/PID/fd/21: 0[0 0 0 40 0] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/PID/task/PID/fd/21/g: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/PID/task/PID/fd/99: 0[2 2 2 2 2] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/PID/task/PID/fdinfo/20: 0[0 0 0 0 20] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/PID/task/PID/ns: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[0 0 0 0 0]
/proc/PID/task/PID/ns/net: 0[0 0 0 40 20] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 0 40 40]
/proc/PID/task/PID/ns/mnt: 0[0 0 0 40 20] 20[11 11 0 40 11] 21[11 11 11 11 11] 22[11 11 0 40 11] 24[40 40 0 40 40]
/proc/PID/task/PID/map_files: 0[2 2 2 2 2] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/PID/task/PID/task: 0[2 2 2 2 2] 20[11 11 11 11 11] 21[11 11 11 11 11] 22[11 11 11 11 11] 24[11 11 11 11 11]
/proc/PID/task/PID/net: 0[0 0 0 0 0] 20[0 0 0 0 0] 21[11 11 11 11 11] 22[0 0 0 0 0] 24[0 0 0 0 0]
";

fn open2(e: &mut Env, path: &str, flags: u64, resolve: u64) -> i64 {
    open_from(e, (-100_i64) as u64, path, flags, resolve)
}
fn open_from(e: &mut Env, from: u64, path: &str, flags: u64, resolve: u64) -> i64 {
    let at = e.put(0, path);
    let how = [flags, 0, resolve].map(u64::to_le_bytes).concat();
    e.m.write(GuestAddr(OUT), &how).unwrap();
    let fd = e.call(437, [from, at, OUT, 24, 0]);
    if fd >= 0 {
        e.call(3, [fd as u64, 0, 0, 0, 0]);
    }
    -fd.min(0)
}

#[test]
fn a_walk_that_does_not_wait_answers_as_linux() {
    let mut e = Env::new();
    e.make("/tmp/exe");
    e.k.set_executable(b"/tmp/exe");
    assert_eq!(e.on(80, "/tmp/m", [0, 0]), 0);
    for (path, flags, to) in [("/tmp/m/f", 0, 20), ("/tmp/m/d", DIRECTORY, 21)] {
        let fd = e.on(2, path, [flags, 0]);
        assert!(fd >= 0, "{path}: {fd}");
        assert_eq!(e.call(33, [fd as u64, to, 0, 0, 0]), to as i64);
    }
    let pid = e.call(39, [0; 5]).to_string();
    let mut wrong = Vec::new();
    for row in LINUX.lines() {
        let (shown, answers) = row.split_once(": ").unwrap();
        if NAMES_ASKED_FOR_AGAIN.contains(&shown) {
            continue;
        }
        // Without the column of `RESOLVE_NO_XDEV`.
        let answers: Vec<&str> = answers.split(' ').collect();
        let answers = [&answers[..10], &answers[15..]].concat().join(" ");
        let path = shown.replace("PID", &pid);
        let mut ours = Vec::new();
        for resolve in [0, 0x20, 0x22, 0x24] {
            let all = [
                NONBLOCK,
                PATH,
                PATH | NOFOLLOW,
                NONBLOCK | NOFOLLOW,
                DIRECTORY,
            ]
            .map(|flags| open2(&mut e, &path, flags, resolve).to_string());
            ours.push(format!("{resolve:x}[{}]", all.join(" ")));
        }
        let ours = ours.join(" ");
        if ours != answers {
            wrong.push(format!("{shown}\n  linux {answers}\n  ours  {ours}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// An absolute path asks nothing of the descriptor it is given with, as
/// without `RESOLVE_*` flags.
#[test]
fn an_absolute_path_goes_by_no_descriptor() {
    let mut e = Env::new();
    let file = e.on(2, "/tmp/m/f", [0, 0]) as u64;
    for from in [(-1_i64) as u64, 900, file] {
        for resolve in [0x20, 0x04, 0x02, 0x24] {
            assert_eq!(
                open_from(&mut e, from, "/tmp/m/f", 0, resolve),
                0,
                "{from} {resolve:x}"
            );
        }
    }
}

/// A magic link that is there is not followed, whatever it leads to: one to a
/// directory that is removed is opened itself as without the flag.
#[test]
fn a_link_to_what_is_gone_is_there() {
    let mut e = Env::new();
    assert_eq!(e.on(83, "/tmp/m/gone", [0o755, 0]), 0);
    assert_eq!(e.on(80, "/tmp/m/gone", [0, 0]), 0);
    assert_eq!(e.on(84, "/tmp/m/gone", [0, 0]), 0);
    for resolve in [0, 0x20] {
        assert_eq!(
            open2(&mut e, "/proc/self/cwd", PATH | NOFOLLOW, resolve),
            0,
            "{resolve:x}"
        );
        assert_eq!(
            open2(&mut e, "/proc/self/cwd", NOFOLLOW, resolve),
            40,
            "{resolve:x}"
        );
    }
    assert_eq!(open2(&mut e, "/proc/self/cwd", PATH, 0x20), 11);
    assert_eq!(open2(&mut e, "/proc/self/cwd", PATH, 0x24), 40);
}

/// A file of `/proc` that is mounted elsewhere is found with the flag as
/// without it.
#[test]
fn a_file_of_proc_mounted_elsewhere_is_found() {
    let mut e = Env::new();
    e.make("/tmp/m/v");
    let (from, at) = (e.put(4, "/proc/version"), e.put(5, "/tmp/m/v"));
    // MS_BIND.
    assert_eq!(e.call(165, [from, at, 0, 0x1000, 0]), 0);
    assert_eq!(open2(&mut e, "/tmp/m/v", 0, 0x20), 0);
}

/// The namespace link of a process the caller may not look at: that the walk
/// would wait is told before who may follow the link, and after a walk that
/// follows none refuses it.
#[test]
fn a_namespace_link_waits_before_it_is_refused() {
    let mut e = Env::new();
    let pid = e.call(57, [0; 5]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let _child = Env { k, t, m };
    assert_eq!(e.call(117, [1000, 1000, 1000, 0, 0]), 0);
    let link = format!("/proc/{pid}/ns/net");
    assert_eq!(open2(&mut e, &link, 0, 0), 13);
    assert_eq!(open2(&mut e, &link, 0, 0x20), 11);
    assert_eq!(open2(&mut e, &link, 0, 0x22), 11);
    assert_eq!(open2(&mut e, &link, 0, 0x24), 40);
}

/// One link more than a walk follows is `ELOOP` whatever the last one is:
/// links are counted before a magic link is found to wait.
#[test]
fn one_link_too_many_is_counted_before_a_magic_link_waits() {
    let mut e = Env::new();
    let ends = [
        ("/proc/self/cwd", 39),
        ("/proc/self/ns/net", 39),
        ("/proc/self/cwd", 38),
    ];
    for (end, count) in ends {
        let dir = format!("/tmp/m/c{count}{}", end.len());
        assert_eq!(e.on(83, &dir, [0o755, 0]), 0);
        let mut to = end.to_string();
        for i in 0..count {
            let name = format!("{dir}/{i}");
            let (from, at) = (e.put(4, &to), e.put(5, &name));
            assert_eq!(e.call(88, [from, at, 0, 0, 0]), 0);
            to = name;
        }
        // `/proc/self` is a link too: the 40th after 39.
        let expected = if count == 39 { 40 } else { 11 };
        assert_eq!(open2(&mut e, &to, PATH, 0x20), expected, "{end} {count}");
        assert_eq!(open2(&mut e, &to, PATH, 0x22), expected, "{end} {count}");
    }
}
