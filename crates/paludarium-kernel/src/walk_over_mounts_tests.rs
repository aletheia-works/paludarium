//! The walk of the permissions from a start that is handed in with its
//! mount, where the root of the mount namespace was covered since: the rows
//! that Linux 7.4 gave for a tmpfs on `/` and for `/` bound on itself. Only
//! the start may be below a cover; every step, by `..` also, goes on to what
//! covers the place it comes to.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use crate::permissions::walk_on;
use paludarium_vfs::Route;

const CWD: u64 = -100i64 as u64;

fn on(e: &mut Env, call: u64, path: &str) -> i64 {
    let path = e.put(0, path);
    e.call(call, [path, 0o755, 0, 0, 0])
}
fn make(e: &mut Env, path: &str) {
    let path = e.put(0, path);
    let fd = e.call(257, [CWD, path, 0o101, 0o644, 0]);
    assert!(fd >= 0, "{fd}");
    assert_eq!(e.call(3, [fd as u64, 0, 0, 0, 0]), 0);
}
/// Whether the walk of `raw` from `start` finds a file.
fn found(e: &Env, start: &Route, raw: &[u8]) -> bool {
    let creds = crate::credentials::Credentials::default();
    let found = walk_on(&e.k.files, &creds, start.clone(), raw, true, false, false);
    found.unwrap().file.is_some()
}

#[test]
fn a_step_up_to_a_covered_root_goes_on_into_its_cover() {
    for bind in [false, true] {
        let mut e = Env::new();
        assert_eq!(on(&mut e, 83, "/tmp/d"), 0);
        assert_eq!(on(&mut e, 83, "/tmp/d/sub"), 0);
        make(&mut e, "/tmp/d/under");
        let held = e.k.files.fs().held_there(&Route::from_root("/")).unwrap();
        let (source, at, kind) = (e.put(0, "/"), e.put(1, "/"), e.put(2, "tmpfs"));
        let done = if bind {
            e.call(165, [source, at, 0, 4096, 0])
        } else {
            e.call(165, [kind, at, kind, 0, 0])
        };
        assert_eq!(done, 0, "bind {bind}");
        let root = Route::on(held.clone(), b"/".to_vec());
        let tmp = Route::on(held, b"/tmp".to_vec());
        // What the root bound on itself shows is the same tree, so there a
        // name is found in the cover too: only the tmpfs tells the two apart.
        let cover = bind;
        for (start, raw, stays) in [
            // Names alone stay on the mount the walk started on.
            (&root, &b"tmp/d/under"[..], true),
            (&tmp, b"d/under", true),
            // So does a step up that comes to a directory nothing covers.
            (&root, b"tmp/d/sub/../under", true),
            (&tmp, b"d/sub/../under", true),
            // A step up at the root, or one that comes to it.
            (&root, b"../tmp/d/under", false),
            (&root, b"tmp/../tmp/d/under", false),
            (&root, b"tmp/d/../../tmp/d/under", false),
            (&tmp, b"../tmp/d/under", false),
            (&tmp, b"d/../../tmp/d/under", false),
        ] {
            let what = String::from_utf8_lossy(raw);
            assert_eq!(found(&e, start, raw), stays || cover, "bind {bind}, {what}");
        }
    }
}
