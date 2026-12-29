//! Symbolic links whose text has a name longer than a file's. The expected
//! results are Linux 7.4's.
#![allow(clippy::unwrap_used)]
use crate::own_mount_tests::start_up;

const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const STAT: u64 = 4;
const LSTAT: u64 = 6;
const MKDIR: u64 = 83;
const UNLINK: u64 = 87;
const SYMLINK: u64 = 88;
const READLINK: u64 = 89;
const MOUNT: u64 = 165;
const CHDIR: u64 = 80;
const OPENAT2: u64 = 437;
const WRITE_CREAT: u64 = 0o101;
const NOENT: i64 = -2;
const NOTDIR: i64 = -20;
const ISDIR: i64 = -21;
const TOOLONG: i64 = -36;

/// Such a link is made and read as any other, and a walk tells of the name only
/// once it comes to it.
#[test]
fn a_link_may_lead_to_a_name_too_long_for_a_file() {
    let long = "n".repeat(256);
    let (mut e, _folder) = start_up("long-links");
    assert_eq!(e.on(MKDIR, "/m", [0o755, 0]), 0);
    let (at, kind) = (e.put(0, "/m"), e.put(1, "tmpfs"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    let mut wrong = Vec::new();
    for folder in ["/m", "/data", "/dev/shm"] {
        let fd = e.on(OPEN, &format!("{folder}/file"), [WRITE_CREAT, 0o600]);
        assert_eq!(e.call(CLOSE, [fd.unsigned_abs(), 0, 0, 0, 0]), 0);
        // What following it gives, and an open that may make the file.
        for (text, followed, made) in [
            ("n".repeat(255), NOENT, 3),
            (long.clone(), TOOLONG, TOOLONG),
            (format!("{long}/"), TOOLONG, ISDIR),
            (format!("absent/{long}"), NOENT, NOENT),
            (format!("{long}/child"), TOOLONG, TOOLONG),
            (format!("./{long}/.."), TOOLONG, TOOLONG),
            (format!("/{long}"), TOOLONG, TOOLONG),
            (format!("file/{long}"), NOTDIR, NOTDIR),
        ] {
            let link = format!("{folder}/link");
            let (to, name) = (e.put(0, &text), e.put(4, &link));
            let label = format!(
                "{folder}, {} bytes: {}",
                text.len(),
                &text[..text.len().min(8)]
            );
            let mut expect = |what: &str, got: i64, expected: i64| {
                if got != expected {
                    wrong.push(format!("{label}: {what} {got}, not {expected}"));
                }
            };
            expect("made", e.call(SYMLINK, [to, name, 0, 0, 0]), 0);
            let status = e.put(8, "");
            expect("itself", e.on(LSTAT, &link, [status, 0]), 0);
            let size = i64::try_from(text.len()).unwrap();
            expect("read", e.on(READLINK, &link, [status, 1024]), size);
            expect("followed", e.on(STAT, &link, [status, 0]), followed);
            expect("opened", e.on(OPEN, &link, [0, 0]), followed);
            let got = e.on(OPEN, &link, [WRITE_CREAT, 0o600]);
            expect("made by it", got, made);
            if got >= 0 {
                e.call(CLOSE, [got.unsigned_abs(), 0, 0, 0, 0]);
                expect(
                    "the file",
                    e.on(UNLINK, &format!("{folder}/{text}"), [0, 0]),
                    0,
                );
            }
            let below = format!("{link}/child");
            expect(
                "below it",
                e.on(OPEN, &below, [WRITE_CREAT, 0o600]),
                followed,
            );
            expect("a folder", e.on(MKDIR, &link, [0o700, 0]), -17);
            expect("removed", e.on(UNLINK, &link, [0, 0]), 0);
        }
    }
    assert_eq!(wrong, [""; 0]);
}

/// So does a walk through the links of `/proc`, and one of `openat2` that may not
/// go everywhere.
#[test]
fn each_walk_tells_of_a_long_name_once_it_comes_to_it() {
    let long = "n".repeat(256);
    let mut wrong = Vec::new();
    for folder in ["/m", "/data", "/dev/shm"] {
        let (mut e, _folder) = start_up(&format!("long-walks-{}", folder.len()));
        assert_eq!(e.on(MKDIR, "/m", [0o755, 0]), 0);
        let (at, kind) = (e.put(0, "/m"), e.put(1, "tmpfs"));
        assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
        let fd = e.on(OPEN, &format!("{folder}/file"), [WRITE_CREAT, 0o600]);
        assert!(fd >= 0, "{fd}");
        assert_eq!(e.on(MKDIR, &format!("{folder}/d"), [0o755, 0]), 0);
        assert_eq!(e.on(CHDIR, folder, [0, 0]), 0);
        let texts = [
            (long.clone(), TOOLONG),
            (format!("d/{long}"), TOOLONG),
            (format!("absent/{long}"), NOENT),
            (format!("absent/../{long}"), NOENT),
            (format!("file/{long}"), NOTDIR),
            (format!("file/../{long}"), NOTDIR),
            (format!("{long}/"), TOOLONG),
            (format!("d/{long}/"), TOOLONG),
            (format!("absent/{long}/"), NOENT),
        ];
        for (text, expected) in &texts {
            // A slash is told of before the name, where a file may be made.
            let slashed = text.ends_with('/') && *expected == TOOLONG;
            let made = if slashed { ISDIR } else { *expected };
            let mut links = vec![
                (text.clone(), false),
                (format!("/proc/self/cwd/{text}"), true),
            ];
            for (to, jumps) in links.drain(..) {
                let (to, name) = (e.put(0, &to), e.put(4, "link"));
                assert_eq!(e.call(SYMLINK, [to, name, 0, 0, 0]), 0);
                let status = e.put(8, "");
                let mut got = vec![("stat", e.on(STAT, "link", [status, 0]), *expected)];
                got.push(("open", e.on(OPEN, "link", [0, 0]), *expected));
                got.push(("make", e.on(OPEN, "link", [WRITE_CREAT, 0o600]), made));
                // RESOLVE_NO_XDEV, RESOLVE_BENEATH, RESOLVE_IN_ROOT.
                for (resolve, flags) in [1, 8, 0x10].map(|r| [(r, 0), (r, WRITE_CREAT)]).concat() {
                    if jumps {
                        break;
                    }
                    let (place, how) = (e.put(4, "link"), e.put(6, ""));
                    for (i, word) in [flags, if flags == 0 { 0 } else { 0o600 }, resolve]
                        .into_iter()
                        .enumerate()
                    {
                        let at = paludarium_types::GuestAddr(how + i as u64 * 8);
                        e.m.write_u64(at, word).unwrap();
                    }
                    let here = -100_i64 as u64;
                    let expected = if flags == 0 { *expected } else { made };
                    let opened = e.call(OPENAT2, [here, place, how, 24, 0]);
                    got.push(("openat2", opened, expected));
                }
                for (what, got, expected) in got {
                    if got != expected {
                        let text = text.replace(&long, "LONG");
                        wrong.push(format!("{folder}, {text}, {jumps}: {what} {got}"));
                    }
                }
                assert_eq!(e.on(UNLINK, "link", [0, 0]), 0);
            }
        }
    }
    assert_eq!(wrong, [""; 0]);
}

/// The kernel's files are left to the lookup there, wherever they are mounted.
#[test]
fn a_link_to_a_long_name_of_the_kernels_is_left_to_the_lookup_there() {
    let long = "n".repeat(256);
    let (mut e, _folder) = start_up("long-names-in-proc");
    assert_eq!(e.on(MKDIR, "/p", [0o755, 0]), 0);
    assert_eq!(e.on(MKDIR, "/v", [0o755, 0]), 0);
    let (kind, at) = (e.put(0, "proc"), e.put(1, "/p"));
    assert_eq!(e.call(MOUNT, [kind, at, kind, 0, 0]), 0);
    let (from, at) = (e.put(0, "/dev"), e.put(1, "/v"));
    assert_eq!(e.call(MOUNT, [from, at, 0, 0x1000, 0]), 0);
    let mut wrong = Vec::new();
    for (folder, text, expected) in [
        ("/", "/proc/absent/", NOENT),
        ("/", "/proc/self/", NOENT),
        ("/", "/proc/self/root/p/absent/", NOENT),
        ("/p/self", "/proc/self/cwd/", NOENT),
        ("/", "/dev/", TOOLONG),
        ("/dev", "/proc/self/cwd/", NOENT),
        ("/", "/proc/self/root/dev/", NOENT),
        ("/dev/mqueue", "/proc/self/cwd/", NOENT),
        ("/", "/proc/self/root/v/", NOENT),
        ("/v", "/proc/self/cwd/", NOENT),
    ] {
        assert_eq!(e.on(CHDIR, folder, [0, 0]), 0);
        let (to, name) = (e.put(0, &format!("{text}{long}")), e.put(4, "/link"));
        assert_eq!(e.call(SYMLINK, [to, name, 0, 0, 0]), 0);
        let status = e.put(8, "");
        let stat = e.on(STAT, "/link", [status, 0]);
        let opened = e.on(OPEN, "/link", [0, 0]);
        // Linux has the shorter limit in `/dev` alone (`limitations.md`).
        if (stat, opened) != (expected, TOOLONG) {
            wrong.push(format!("{folder}, {text}: {stat}, {opened}"));
        }
        assert_eq!(e.on(UNLINK, "/link", [0, 0]), 0);
    }
    assert_eq!(wrong, [""; 0]);
}
