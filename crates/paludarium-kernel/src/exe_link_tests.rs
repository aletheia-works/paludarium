//! A process's `exe` link once the name of its program is removed, taken by
//! another file or covered, or its mount is detached: it leads to the program
//! still, by which other calls than those of the mounts reach it
//! ([`crate::mountpoint_tests`]).
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const OUT: u64 = 0x60_4000;
const OPEN: u64 = 2;
const STAT: u64 = 4;
const FSTAT: u64 = 5;
const ACCESS: u64 = 21;
const READLINK: u64 = 89;
const TRUNCATE: u64 = 76;
const RENAME: u64 = 82;
const LINK: u64 = 86;
const UNLINK: u64 = 87;
const CHMOD: u64 = 90;
const CHOWN: u64 = 92;
const STATFS: u64 = 137;
const UMOUNT2: u64 = 166;
const OPEN_TREE: u64 = 428;
const HERE: u64 = (-100_i64) as u64;
const PATH: u64 = 0o10_000_000;
const ETXTBSY: i64 = -26;

const PROGRAM: &str = "/tmp/m/d/prog";

fn inode(e: &Env) -> u64 {
    let mut bytes = [0; 8];
    e.m.read(GuestAddr(OUT + 8), &mut bytes).unwrap();
    u64::from_le_bytes(bytes)
}
/// What `link` reads and leads to, for the program of inode number `program`:
/// each answer that is not Linux's, whose link reads `name`.
fn wrong(e: &mut Env, link: &str, name: &str, program: u64) -> Vec<String> {
    let mut wrong = Vec::new();
    let mut is = |what: &str, got: i64, wanted: i64| {
        if got != wanted {
            wrong.push(format!("{link} {what}: {got}, not {wanted}"));
        }
    };
    let length = e.on(READLINK, link, [OUT, 200]);
    let mut read = vec![0; length.max(0) as usize];
    e.m.read(GuestAddr(OUT), &mut read).unwrap();
    is("reads", length, name.len() as i64);
    is("is named", i64::from(read == name.as_bytes()), 1);
    is("stat", e.on(STAT, link, [OUT, 0]), 0);
    is("stat of", inode(e) as i64, program as i64);
    for flags in [0, PATH] {
        let fd = e.on(OPEN, link, [flags, 0]);
        is("open", i64::from(fd >= 0), 1);
        is("fstat", e.call(FSTAT, [fd as u64, OUT, 0, 0, 0]), 0);
        is("open of", inode(e) as i64, program as i64);
    }
    for (what, flags, error) in [
        ("to write", 1, ETXTBSY),
        ("truncated", 0o1000, ETXTBSY),
        ("as a directory", 0o200_000, -20),
        ("not followed", 0o400_000, -40),
        ("made", 0o300, -17),
    ] {
        is(what, e.on(OPEN, link, [flags, 0]), error);
    }
    is("access", e.on(ACCESS, link, [4, 0]), 0);
    is("statfs", e.on(STATFS, link, [OUT, 0]), 0);
    is("chmod", e.on(CHMOD, link, [0o755, 0]), 0);
    is("chown", e.on(CHOWN, link, [0, 0]), 0);
    is("truncate", e.on(TRUNCATE, link, [0, 0]), ETXTBSY);
    let slash = format!("{link}/");
    is("slash", e.on(STAT, &slash, [OUT, 0]), -20);
    let path = e.put(0, link);
    let tree = e.call(OPEN_TREE, [HERE, path, 0, 0, 0]);
    is("open_tree", i64::from(tree >= 0), 1);
    is("tree", e.call(FSTAT, [tree as u64, OUT, 0, 0, 0]), 0);
    is("open_tree of", inode(e) as i64, program as i64);
    is("namespace", e.call(OPEN_TREE, [HERE, path, 2, 0, 0]), -20);
    wrong
}

/// A mount put on the program by its link is on the program, and the link
/// leads the calls of the mounts to it.
#[test]
fn a_mount_on_a_program_goes_by_its_link() {
    for link in ["/proc/self/exe", "/proc/1/exe"] {
        let mut e = Env::new();
        e.make(PROGRAM);
        e.make("/tmp/other");
        e.k.set_executable(PROGRAM.as_bytes());
        let leads = |e: &mut Env, path: &str| {
            assert_eq!(e.on(STAT, path, [OUT, 0]), 0, "{path}");
            inode(e)
        };
        let (program, other) = (leads(&mut e, PROGRAM), leads(&mut e, "/tmp/other"));
        assert_eq!(e.bind("/tmp/other", link), 0, "{link}");
        assert_eq!(leads(&mut e, PROGRAM), other, "{link}");
        assert_eq!(leads(&mut e, link), program, "{link}");
        assert_eq!(e.on(UMOUNT2, link, [2, 0]), 0, "{link}");
        assert_eq!(leads(&mut e, PROGRAM), program, "{link}");
    }
}
#[test]
fn a_programs_link_leads_to_it_whatever_became_of_its_name() {
    let mut all = Vec::new();
    for (change, name, copied) in [
        ("none", PROGRAM, true),
        ("removed", "/tmp/m/d/prog (deleted)", true),
        ("replaced", "/tmp/m/d/prog (deleted)", true),
        ("still linked", "/tmp/m/d/prog (deleted)", true),
        ("renamed", "/tmp/m/d/new", true),
        ("covered", PROGRAM, true),
        ("detached", "/d/prog", false),
        ("removed, detached", "/d/prog (deleted)", false),
    ] {
        let mut e = Env::new();
        e.make(PROGRAM);
        assert_eq!(e.on(STAT, PROGRAM, [OUT, 0]), 0);
        let program = inode(&e);
        e.k.set_executable(PROGRAM.as_bytes());
        let done = match change {
            "removed" => e.on(UNLINK, PROGRAM, [0, 0]),
            "replaced" => {
                e.make("/tmp/m/d/other");
                e.two(RENAME, "/tmp/m/d/other", PROGRAM)
            }
            "still linked" => {
                e.two(LINK, PROGRAM, "/tmp/m/d/second") + e.on(UNLINK, PROGRAM, [0, 0])
            }
            "renamed" => e.two(RENAME, PROGRAM, "/tmp/m/d/new"),
            "covered" => e.mount("/tmp/m/d", 0),
            "detached" => e.on(UMOUNT2, "/tmp/m", [2, 0]),
            "removed, detached" => e.on(UNLINK, PROGRAM, [0, 0]) + e.on(UMOUNT2, "/tmp/m", [2, 0]),
            _ => 0,
        };
        assert_eq!(done, 0, "{change}");
        for link in ["/proc/self/exe", "/proc/1/exe"] {
            let mut found = wrong(&mut e, link, name, program);
            // A copy of its mount, which a detached one gives none of.
            let path = e.put(0, link);
            let copy = e.call(OPEN_TREE, [HERE, path, 1, 0, 0]);
            if (copy >= 0) != copied || copy < 0 && copy != -22 {
                found.push(format!("{link} copy: {copy}"));
            }
            all.extend(found.into_iter().map(|row| format!("{change}: {row}")));
        }
    }
    assert!(all.is_empty(), "{}", all.join("\n"));
}
