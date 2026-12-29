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
const CHROOT: u64 = 161;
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

/// So does a walk through the links of `/proc`, one of `openat2` that may not go
/// everywhere, and one from another root.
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
                    for (i, word) in [flags, flags & 0o600, resolve].into_iter().enumerate() {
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
        // The `..` leaves no root.
        assert_eq!(e.on(CHROOT, folder, [0, 0]), 0);
        assert_eq!(e.on(CHDIR, "/", [0, 0]), 0);
        for (text, expected) in &texts {
            let (to, name) = (e.put(0, text), e.put(4, "/link"));
            assert_eq!(e.call(SYMLINK, [to, name, 0, 0, 0]), 0);
            let status = e.put(8, "");
            for path in [
                "/link",
                "/../link",
                "/d/../../link",
                "/link/../../d",
                "/link/../..",
            ] {
                let got = e.on(STAT, path, [status, 0]);
                if got != *expected {
                    let text = text.replace(&long, "LONG");
                    wrong.push(format!("{folder}, {text}, root: {path} {got}"));
                }
            }
            assert_eq!(e.on(UNLINK, "/link", [0, 0]), 0);
        }
        // Nor does it hide that there were too many links.
        for below in ["", &format!("/{long}")] {
            for (count, expected) in [(40, if below.is_empty() { 0 } else { TOOLONG }), (41, -40)] {
                for i in 1..=count {
                    let last = if i == count {
                        "d"
                    } else {
                        &format!("c{}", i + 1)
                    };
                    let to = format!("{last}{}", if i == 1 { below } else { "" });
                    let (to, name) = (e.put(0, &to), e.put(4, &format!("/c{i}")));
                    assert_eq!(e.call(SYMLINK, [to, name, 0, 0, 0]), 0);
                }
                let status = e.put(8, "");
                let got = e.on(STAT, "/c1/../..", [status, 0]);
                if got != expected {
                    let below = below.len();
                    wrong.push(format!("{folder}, {count} links, {below}: {got}"));
                }
                for i in 1..=count {
                    assert_eq!(e.on(UNLINK, &format!("/c{i}"), [0, 0]), 0);
                }
            }
        }
    }
    assert_eq!(wrong, [""; 0]);
}
