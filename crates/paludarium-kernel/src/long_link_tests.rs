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
