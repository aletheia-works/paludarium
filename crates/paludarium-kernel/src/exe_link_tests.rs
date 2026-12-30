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
const FORK: u64 = 57;
const RENAME: u64 = 82;
const LINK: u64 = 86;
const UNLINK: u64 = 87;
const SYMLINK: u64 = 88;
const CHMOD: u64 = 90;
const CHOWN: u64 = 92;
const STATFS: u64 = 137;
const CHROOT: u64 = 161;
const UMOUNT2: u64 = 166;
const UNSHARE: u64 = 272;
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
        assert_eq!(e.two(SYMLINK, "/proc/self/exe", "/tmp/link"), 0);
        // And through a proc file system mounted elsewhere.
        assert_eq!(e.on(83, "/tmp/p", [0o755, 0]), 0); // mkdir
        let (kind, at) = (e.put(4, "proc"), e.put(5, "/tmp/p"));
        assert_eq!(e.call(165, [kind, at, kind, 0, 0]), 0);
        assert_eq!(e.two(SYMLINK, "/tmp/p/1/exe", "/tmp/through"), 0);
        for link in ["/proc/self/exe", "/proc/1/exe"] {
            let mut found = wrong(&mut e, link, name, program);
            // A copy of its mount, which a detached one gives none of, also
            // by a symbolic link that leads to that link.
            for link in [
                link,
                "/tmp/link",
                "/tmp/p/self/exe",
                "/tmp/p/1/exe",
                "/tmp/through",
            ] {
                let path = e.put(0, link);
                let copy = e.call(OPEN_TREE, [HERE, path, 1, 0, 0]);
                if (copy >= 0) != copied || copy < 0 && copy != -22 {
                    found.push(format!("{link} copy: {copy}"));
                }
                if copy >= 0 {
                    assert_eq!(e.call(FSTAT, [copy as u64, OUT, 0, 0, 0]), 0);
                    if inode(&e) != program {
                        found.push(format!("{link} copy of another file"));
                    }
                }
            }
            all.extend(found.into_iter().map(|row| format!("{change}: {row}")));
        }
    }
    assert!(all.is_empty(), "{}", all.join("\n"));
}

/// A program in a host folder is opened by the link of a process that has a
/// mount namespace or a root of its own, also on a host that opens no file
/// again but by its name.
#[test]
fn a_program_of_the_host_opens_by_the_link_of_a_process_with_other_mounts() {
    let host = std::env::temp_dir().join(format!("paludarium-exe-{}", std::process::id()));
    std::fs::create_dir_all(&host).unwrap();
    std::fs::write(host.join("prog"), b"program").unwrap();
    for apart in ["neither", "namespace", "root"] {
        let mut e = Env::new();
        let mut mounted = paludarium_vfs::MountedFs::new(paludarium_vfs::MemFs::new());
        let data = std::sync::Arc::new(paludarium_host::NativeFs::new(&host).unwrap());
        mounted.mount(b"/data".to_vec(), data).unwrap();
        e.k.files.set_file_system(std::sync::Arc::new(mounted));
        assert_eq!(e.on(STAT, "/data/prog", [OUT, 0]), 0);
        let program = inode(&e);
        e.k.set_executable(b"/data/prog");
        let pid = e.call(FORK, [0; 5]);
        assert!(pid > 0, "{pid}");
        let (mut k, t) = e.k.take_child().unwrap();
        let m = k.take_spawn_memory().unwrap();
        let mut child = Env { k, t, m };
        let done = match apart {
            "namespace" => child.call(UNSHARE, [0x2_0000, 0, 0, 0, 0]),
            "root" => child.on(CHROOT, "/data", [0, 0]),
            _ => 0,
        };
        assert_eq!(done, 0, "{apart}");
        for flags in [0, PATH] {
            let fd = e.on(OPEN, &format!("/proc/{pid}/exe"), [flags, 0]);
            assert!(fd >= 0, "{apart} {flags:o}: {fd}");
            assert_eq!(e.call(FSTAT, [fd as u64, OUT, 0, 0, 0]), 0);
            assert_eq!(inode(&e), program, "{apart} {flags:o}");
        }
    }
    std::fs::remove_dir_all(&host).unwrap();
}

/// The link of a program that exec was given while a mount covered its name
/// follows that name once the mount is gone.
#[test]
fn a_program_run_while_covered_is_named_where_its_file_is() {
    const MARKED: &str = "/tmp/m/d/prog (deleted)";
    let mut wrong = Vec::new();
    for lifted in [true, false] {
        for (change, first, last) in [
            ("remove", MARKED, MARKED),
            ("rename", "/tmp/m/new", "/tmp/m/new (deleted)"),
            ("directory", "/tmp/m/e/prog", "/tmp/m/e/prog (deleted)"),
            ("link", MARKED, MARKED),
            ("replace", MARKED, MARKED),
        ] {
            // Below a mount that covers it no name leads to the file.
            if !lifted && change != "directory" {
                continue;
            }
            let mut e = Env::new();
            e.make(PROGRAM);
            e.make("/tmp/m/other");
            let file =
                e.k.files
                    .fs()
                    .whole()
                    .open(PROGRAM.as_bytes(), 0, 0)
                    .unwrap();
            let found = Some(PROGRAM.as_bytes().to_vec());
            assert_eq!(e.bind("/tmp/m/other", PROGRAM), 0);
            let name = crate::program_name::ProgramName::given(PROGRAM.into(), file, found);
            let mut is = |wanted: &str, when: &str| {
                let got = String::from_utf8(name.get()).unwrap();
                let leads = name.descriptor().unwrap().path;
                let leads = String::from_utf8(leads).unwrap();
                if got != wanted || leads != wanted.trim_end_matches(" (deleted)") {
                    wrong.push(format!("{change} {when}: {got} {leads}, not {wanted}"));
                }
            };
            is(PROGRAM, "covered");
            if lifted {
                assert_eq!(e.on(UMOUNT2, PROGRAM, [2, 0]), 0);
                is(PROGRAM, "uncovered");
            }
            let done = match change {
                "remove" => e.on(UNLINK, PROGRAM, [0, 0]),
                "rename" => e.two(RENAME, PROGRAM, "/tmp/m/new"),
                "directory" => e.two(RENAME, "/tmp/m/d", "/tmp/m/e"),
                "link" => e.two(LINK, PROGRAM, "/tmp/m/second") + e.on(UNLINK, PROGRAM, [0, 0]),
                _ => e.two(RENAME, "/tmp/m/other", PROGRAM),
            };
            assert_eq!(done, 0, "{change}");
            is(first, "then");
            if first != last && lifted {
                assert_eq!(e.on(UNLINK, first, [0, 0]), 0);
                is(last, "removed");
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A program run from a tree that no path leads to is copied and bound by its
/// link, whichever proc file system has it, and copied once it is removed.
#[test]
fn a_program_run_from_a_tree_is_copied_by_its_link() {
    const OPENAT: u64 = 257;
    let mut wrong = Vec::new();
    for by_path in [true, false] {
        for change in ["none", "rename", "directory", "remove", "link", "anew"] {
            for closed in [false, true] {
                let mut e = Env::new();
                e.make(PROGRAM);
                e.make("/tmp/onto");
                assert_eq!(e.on(STAT, PROGRAM, [OUT, 0]), 0);
                let program = inode(&e);
                assert_eq!(e.on(83, "/tmp/p", [0o755, 0]), 0); // mkdir
                let (kind, at) = (e.put(4, "proc"), e.put(5, "/tmp/p"));
                assert_eq!(e.call(165, [kind, at, kind, 0, 0]), 0);
                let path = e.put(0, "/tmp/m");
                let tree = e.call(OPEN_TREE, [HERE, path, 1, 0, 0]) as u64;
                let path = e.put(0, "d/prog");
                let fd = e.call(OPENAT, [tree, path, 0, 0, 0]);
                let opened = e.k.files.descriptor(fd as u64).unwrap();
                let (found, file) = (opened.path, opened.file);
                assert!(found.starts_with(b"/\0"));
                let name = if by_path {
                    crate::program_name::ProgramName::of(
                        &e.k.files,
                        &paludarium_vfs::Route::from_root(&found[..]),
                    )
                } else {
                    crate::program_name::ProgramName::given(b"/d/prog".into(), file, Some(found))
                };
                e.k.group.set_executable(name);
                assert_eq!(e.call(3, [fd as u64, 0, 0, 0, 0]), 0);
                if closed {
                    assert_eq!(e.call(3, [tree, 0, 0, 0, 0]), 0);
                }
                let (done, reads) = match change {
                    "rename" => (e.two(RENAME, PROGRAM, "/tmp/m/new"), "/new"),
                    "directory" => (e.two(RENAME, "/tmp/m/d", "/tmp/m/e"), "/e/prog"),
                    "remove" => (e.on(UNLINK, PROGRAM, [0, 0]), "/d/prog (deleted)"),
                    "link" => (
                        e.two(LINK, PROGRAM, "/tmp/m/second") + e.on(UNLINK, PROGRAM, [0, 0]),
                        "/d/prog (deleted)",
                    ),
                    "anew" => (
                        e.two(LINK, PROGRAM, "/tmp/m/second")
                            + e.on(UNLINK, PROGRAM, [0, 0])
                            + e.two(LINK, "/tmp/m/second", PROGRAM),
                        "/d/prog (deleted)",
                    ),
                    _ => (0, "/d/prog"),
                };
                assert_eq!(done, 0, "{change}");
                let how = format!("by path {by_path}, {change}, closed {closed}");
                // Another namespace than the tree was made in copies nothing of
                // it.
                for elsewhere in [false, true] {
                    let how = format!("{how}, elsewhere {elsewhere}");
                    if elsewhere {
                        // Nor by a descriptor from before (`O_PATH`).
                        let exe = e.put(0, "/proc/self/exe");
                        let held = e.call(OPENAT, [HERE, exe, 0x20_0000, 0, 0]);
                        assert!(held >= 0, "{how}: {held}");
                        assert_eq!(e.call(UNSHARE, [0x2_0000, 0, 0, 0, 0]), 0);
                        let link = e.put(0, &format!("/proc/self/fd/{held}"));
                        let copy = e.call(OPEN_TREE, [HERE, link, 1, 0, 0]);
                        if copy != -22 {
                            wrong.push(format!("{how}: descriptor copy {copy}"));
                        }
                    }
                    for link in ["/proc/self/exe", "/tmp/p/self/exe", "/tmp/p/1/exe"] {
                        let length = e.on(READLINK, link, [OUT, 200]);
                        let mut read = vec![0; length.max(0) as usize];
                        e.m.read(GuestAddr(OUT), &mut read).unwrap();
                        if read != reads.as_bytes() {
                            let read = String::from_utf8_lossy(&read);
                            wrong.push(format!("{how}: {link} reads {read}"));
                        }
                        let path = e.put(0, link);
                        let copy = e.call(OPEN_TREE, [HERE, path, 1, 0, 0]);
                        let stat = e.call(FSTAT, [copy as u64, OUT, 0, 0, 0]);
                        let copied = copy >= 0 && stat == 0 && inode(&e) == program;
                        if if elsewhere { copy != -22 } else { !copied } {
                            wrong.push(format!("{how}: {link} copy {copy}"));
                        }
                        // OPEN_TREE_NAMESPACE
                        let namespace = e.call(OPEN_TREE, [HERE, path, 2, 0, 0]);
                        if namespace != -20 {
                            wrong.push(format!("{how}: {link} namespace {namespace}"));
                        }
                        let bound = e.bind(link, "/tmp/onto");
                        let wanted = match reads.ends_with(')') {
                            _ if elsewhere => -22,
                            true => -2,
                            false => 0,
                        };
                        let there = e.on(STAT, "/tmp/onto", [OUT, 0]) == 0 && inode(&e) == program;
                        if bound != wanted || there != (bound == 0) {
                            wrong.push(format!("{how}: {link} bind {bound}, there {there}"));
                        }
                        if bound == 0 {
                            assert_eq!(e.on(UMOUNT2, "/tmp/onto", [2, 0]), 0);
                        }
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What a file is on is the mount it was opened through, whoever opened it:
/// a descriptor that a process of another mount namespace made of one, which
/// a table of descriptors in common gives back, is copied and bound as the
/// first is.
#[test]
fn a_descriptor_opened_again_in_another_namespace_stays_on_its_mount() {
    let mut wrong = Vec::new();
    for change in ["none", "remove", "anew"] {
        let mut e = Env::new();
        e.make(PROGRAM);
        e.make("/tmp/onto");
        assert_eq!(e.on(STAT, PROGRAM, [OUT, 0]), 0);
        let program = inode(&e);
        assert_eq!(e.two(LINK, PROGRAM, "/tmp/m/second"), 0);
        let first = e.on(OPEN, PROGRAM, [PATH, 0]);
        let mut again = e.k.files.descriptor(first as u64).unwrap();
        // The namespace of the process that opened it again.
        again.mount_namespace = Some(u64::MAX);
        let file = again.file.clone();
        let fd = e.k.files.install(file, false, 1024).unwrap();
        e.k.files.fill(fd, again);
        let again = i64::from(fd);
        if change != "none" {
            assert_eq!(e.on(UNLINK, PROGRAM, [0, 0]), 0);
        }
        if change == "anew" {
            assert_eq!(e.two(LINK, "/tmp/m/second", PROGRAM), 0);
        }
        for fd in [first, again] {
            let link = format!("/proc/self/fd/{fd}");
            let path = e.put(0, &link);
            let copy = e.call(OPEN_TREE, [HERE, path, 1, 0, 0]);
            let stat = e.call(FSTAT, [copy as u64, OUT, 0, 0, 0]);
            if copy < 0 || stat != 0 || inode(&e) != program {
                wrong.push(format!("{change}, {}: copy {copy}", fd == first));
            }
            let bound = e.bind(&link, "/tmp/onto");
            if bound != if change == "remove" { -2 } else { 0 } {
                wrong.push(format!("{change}, {}: bind {bound}", fd == first));
            }
            if bound == 0 {
                assert_eq!(e.on(UMOUNT2, "/tmp/onto", [2, 0]), 0);
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A program and a descriptor of a tree that was attached are copied, but not
/// from another namespace, nor once the tree is unmounted; the limit of mount
/// namespaces is asked before either.
#[test]
fn a_file_of_a_tree_is_copied_while_its_mount_is_the_callers() {
    const OPENAT: u64 = 257;
    let mut wrong = Vec::new();
    for change in ["none", "remove", "anew"] {
        for (after, copied) in [
            ("attached", 0),
            ("unmounted", -22),
            ("unmounted in use", -22),
            ("unshared", -22),
        ] {
            let mut e = Env::new();
            e.make(PROGRAM);
            assert_eq!(e.on(83, "/tmp/to", [0o755, 0]), 0); // mkdir
            assert_eq!(e.two(LINK, PROGRAM, "/tmp/m/second"), 0);
            let path = e.put(0, "/tmp/m");
            let tree = e.call(OPEN_TREE, [HERE, path, 1, 0, 0]) as u64;
            let path = e.put(0, "d/prog");
            let held = e.call(OPENAT, [tree, path, PATH, 0, 0]);
            let found = e.k.files.descriptor(held as u64).unwrap().path;
            let name = crate::program_name::ProgramName::of(
                &e.k.files,
                &paludarium_vfs::Route::from_root(&found[..]),
            );
            e.k.group.set_executable(name);
            let (empty, to) = (e.put(0, ""), e.put(1, "/tmp/to"));
            assert_eq!(e.call(429, [tree, empty, HERE, to, 4]), 0); // move_mount
            if change != "none" {
                assert_eq!(e.on(UNLINK, PROGRAM, [0, 0]), 0);
            }
            if change == "anew" {
                assert_eq!(e.two(LINK, "/tmp/m/second", PROGRAM), 0);
            }
            match after {
                "unmounted" => assert_eq!(e.on(UMOUNT2, "/tmp/to", [2, 0]), 0),
                "unmounted in use" => {
                    assert_eq!(e.on(80, "/tmp/to", [0, 0]), 0); // chdir
                    assert_eq!(e.on(UMOUNT2, "/tmp/to", [2, 0]), 0);
                }
                "unshared" => assert_eq!(e.call(UNSHARE, [0x2_0000, 0, 0, 0, 0]), 0),
                _ => {}
            }
            for limited in [false, true] {
                if limited {
                    let limit = e.on(OPEN, "/proc/sys/user/max_mnt_namespaces", [1, 0]);
                    let text = e.put(1, "0");
                    assert_eq!(e.call(1, [limit as u64, text, 1, 0, 0]), 1);
                }
                for link in ["/proc/self/exe", &format!("/proc/self/fd/{held}")] {
                    let path = e.put(0, link);
                    let copy = e.call(OPEN_TREE, [HERE, path, 1, 0, 0]);
                    if copy.min(0) != if limited { -28 } else { copied } {
                        wrong.push(format!("{change}, {after}, {link}, {limited}: {copy}"));
                    }
                    // A namespace needs a directory before anything else.
                    let made = e.call(OPEN_TREE, [HERE, path, 2, 0, 0]);
                    if made != -20 {
                        wrong.push(format!("{change}, {after}, {link}, {limited}: ns {made}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The mount calls by a directory's descriptor, also past another link of `/proc`,
/// once its mount was unmounted while a working directory is on it: the
/// directory is no mount's to change, and names below it are looked up first.
#[test]
fn names_below_a_directory_of_an_unmounted_mount_are_looked_up() {
    const OPENAT: u64 = 257;
    let mut e = Env::new();
    e.make(PROGRAM);
    for path in ["/tmp/to", "/tmp/m/d/h", "/tmp/onto"] {
        assert_eq!(e.on(83, path, [0o755, 0]), 0); // mkdir
    }
    let path = e.put(0, "/tmp/m");
    let tree = e.call(OPEN_TREE, [HERE, path, 1, 0, 0]) as u64;
    let path = e.put(0, "d");
    let held = e.call(OPENAT, [tree, path, PATH, 0, 0]);
    assert!(held >= 0, "{held}");
    let (empty, to) = (e.put(0, ""), e.put(1, "/tmp/to"));
    assert_eq!(e.call(429, [tree, empty, HERE, to, 4]), 0); // move_mount
    assert_eq!(e.on(80, "/tmp/to", [0, 0]), 0); // chdir
    assert_eq!(e.on(UMOUNT2, "/tmp/to", [2, 0]), 0);
    let mut wrong = Vec::new();
    let links = ["/proc/self/fd", "/proc/self/root/proc/self/fd"];
    for (link, (below, all)) in links.into_iter().flat_map(|link| {
        [
            ("", -22),
            ("/", -22),
            ("/h", -22),
            ("/h/", -22),
            ("/none", -2),
            ("/prog/", -20),
            ("/prog/x", -20),
        ]
        .map(|row| (link, row))
    }) {
        let name = format!("{link}/{held}{below}");
        let path = e.put(0, &name);
        let got = [
            e.call(OPEN_TREE, [HERE, path, 1, 0, 0]),
            e.call(OPEN_TREE, [HERE, path, 2, 0, 0]),
            e.call(433, [HERE, path, 0, 0, 0]), // fspick
            e.on(UMOUNT2, &name, [2, 0]),
            e.bind(&name, "/tmp/onto"),
        ];
        // Nothing can be mounted there.
        let onto = e.bind("/tmp/m/d", &name);
        if got != [all; 5] || onto != if all == -20 { -20 } else { -2 } {
            wrong.push(format!("{name:?}: {got:?}, onto {onto}, not {all}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Copies of a removed file, of one another and closed in every order: each
/// counts from its call to the close of its own descriptor, whatever was
/// copied from it or opened through it.
#[test]
fn each_copy_of_a_removed_file_counts_until_it_is_closed() {
    const STEPS: u32 = 5;
    const ROOM: usize = 2;
    let mut e = Env::new();
    e.make(PROGRAM);
    let held = e.on(OPEN, PROGRAM, [PATH, 0]);
    assert_eq!(e.on(UNLINK, PROGRAM, [0, 0]), 0);
    let limit = e.on(OPEN, "/proc/sys/user/max_mnt_namespaces", [1, 0]);
    let text = e.put(1, &ROOM.to_string());
    assert_eq!(e.call(1, [limit as u64, text, 1, 0, 0]), 1);
    let mut wrong = Vec::new();
    for turn in 0..5_u32.pow(STEPS) {
        let (mut copies, mut opened, mut done) = (Vec::new(), Vec::new(), String::new());
        for step in 0..STEPS {
            let what = b"fcoxy"[(turn / 5_u32.pow(step) % 5) as usize];
            done.push(char::from(what));
            match (what, copies.last().copied()) {
                // Of the file, or of the last copy.
                (b'f' | b'c', last) => {
                    let of = if what == b'c' {
                        last.unwrap_or(held)
                    } else {
                        held
                    };
                    let path = e.put(0, &format!("/proc/self/fd/{of}"));
                    let got = e.call(OPEN_TREE, [HERE, path, 1, 0, 0]);
                    if (got >= 0) != (copies.len() < ROOM) || got < 0 && got != -28 {
                        wrong.push(format!("{done}: {got}"));
                    }
                    copies.extend((got >= 0).then_some(got));
                }
                (b'o', Some(last)) => {
                    let got = e.on(OPEN, &format!("/proc/self/fd/{last}"), [0, 0]);
                    assert!(got >= 0, "{done}: {got}");
                    opened.push(got);
                }
                (b'x', Some(_)) => {
                    let first = copies.remove(0);
                    assert_eq!(e.call(3, [first as u64, 0, 0, 0, 0]), 0);
                }
                (b'y', Some(last)) => {
                    copies.pop();
                    assert_eq!(e.call(3, [last as u64, 0, 0, 0, 0]), 0);
                }
                _ => {}
            }
        }
        for fd in copies.into_iter().chain(opened) {
            assert_eq!(e.call(3, [fd as u64, 0, 0, 0, 0]), 0);
        }
    }
    wrong.truncate(20);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A copy of a file no name is left of counts among the mount namespaces, as
/// any other copy, until its descriptor is closed.
#[test]
fn a_copy_of_a_removed_file_counts_as_a_mount_namespace() {
    const CLOSE: u64 = 3;
    const WRITE: u64 = 1;
    for anew in [false, true] {
        let mut e = Env::new();
        e.make(PROGRAM);
        e.k.set_executable(PROGRAM.as_bytes());
        assert_eq!(e.two(LINK, PROGRAM, "/tmp/m/second"), 0);
        let held = e.on(OPEN, PROGRAM, [PATH, 0]);
        assert_eq!(e.on(UNLINK, PROGRAM, [0, 0]), 0);
        if anew {
            assert_eq!(e.two(LINK, "/tmp/m/second", PROGRAM), 0);
        }
        // One besides the first namespace.
        let limit = e.on(OPEN, "/proc/sys/user/max_mnt_namespaces", [1, 0]);
        let text = e.put(1, "1");
        assert_eq!(e.call(WRITE, [limit as u64, text, 1, 0, 0]), 1);
        for link in ["/proc/self/exe", &format!("/proc/self/fd/{held}")] {
            let path = e.put(0, link);
            for _ in 0..2 {
                let copy = e.call(OPEN_TREE, [HERE, path, 1, 0, 0]);
                assert!(copy >= 0, "{link}, anew {anew}: {copy}");
                let more = e.call(OPEN_TREE, [HERE, path, 1, 0, 0]);
                assert_eq!(more, -28, "{link}, anew {anew}");
                assert_eq!(e.call(CLOSE, [copy as u64, 0, 0, 0, 0]), 0);
            }
        }
    }
}

/// The link of a program that exec was given on a detached mount tells that
/// its name was removed there since.
#[test]
fn a_program_run_from_a_detached_mount_is_named_as_removed_once_it_is() {
    let mut e = Env::new();
    assert_eq!(e.mount("/tmp/m/d", 0), 0);
    e.make(PROGRAM);
    e.make("/tmp/m/d/kept");
    assert_eq!(e.on(83, "/tmp/again", [0o755, 0]), 0); // mkdir
    assert_eq!(e.bind("/tmp/m/d", "/tmp/again"), 0);
    let file =
        e.k.files
            .fs()
            .whole()
            .open(PROGRAM.as_bytes(), 0, 0)
            .unwrap();
    assert_eq!(e.on(UMOUNT2, "/tmp/m/d", [2, 0]), 0);
    let found = Some(PROGRAM.as_bytes().to_vec());
    let name = crate::program_name::ProgramName::given(b"/prog".to_vec(), file, found);
    assert_eq!(name.get(), b"/prog");
    assert_eq!(e.on(UNLINK, "/tmp/again/prog", [0, 0]), 0);
    assert_eq!(name.get(), b"/prog (deleted)");
}

/// Every `RESOLVE_*` flag of a walk to a process's `exe` link, and each of
/// the calls that follow it, by a caller who may and one who may not: a walk
/// that takes no link says so before it asks who the caller is, and one that
/// takes none of these, stays on a mount or below a directory after.
#[test]
fn a_programs_link_is_refused_in_the_order_of_linux() {
    const NOFOLLOW: u64 = 0o400_000;
    const NO_XDEV: u64 = 1;
    const NO_MAGICLINKS: u64 = 2;
    const NO_SYMLINKS: u64 = 4;
    const BENEATH: u64 = 8;
    const IN_ROOT: u64 = 16;
    const CACHED: u64 = 32;
    let mut e = Env::new();
    assert_eq!(e.on(83, "/tmp/p", [0o755, 0]), 0);
    assert_eq!(e.on(83, "/tmp/q", [0o755, 0]), 0);
    for (at, flags) in [("/tmp/p", 0), ("/tmp/q", 256)] {
        let (kind, at) = (e.put(4, "proc"), e.put(5, at));
        assert_eq!(e.call(165, [kind, at, kind, flags, 0]), 0);
    }
    e.make("/tmp/exe");
    e.k.set_executable(b"/tmp/exe");
    let own = e.call(39, [0; 5]);
    let pid = e.call(FORK, [0; 5]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let _child = Env { k, t, m };
    let mut wrong = Vec::new();
    for may in [true, false] {
        if !may {
            assert_eq!(e.call(117, [1000, 1000, 1000, 0, 0]), 0);
        }
        for proc in ["/proc", "/tmp/p", "/tmp/q"] {
            // No link of the mount is followed.
            let shut = proc == "/tmp/q";
            let from = e.on(OPEN, proc, [0o200_000, 0]) as u64;
            for (of, may) in [(own, true), (pid, may)] {
                for slash in ["", "/"] {
                    let name = format!("{of}/exe{slash}");
                    for resolve in (0..64).filter(|r| r & (BENEATH | IN_ROOT) != 24) {
                        for flags in [0, PATH, NOFOLLOW, PATH | NOFOLLOW] {
                            let wanted = if flags & NOFOLLOW != 0 && slash.is_empty() {
                                if flags & PATH != 0 { 0 } else { -40 }
                            } else if resolve & NO_SYMLINKS != 0 || shut {
                                -40
                            } else if resolve & CACHED != 0 {
                                -11
                            } else if !may {
                                -13
                            } else if resolve & NO_MAGICLINKS != 0 {
                                -40
                            } else if resolve & (NO_XDEV | BENEATH | IN_ROOT) != 0 {
                                -18
                            } else if slash.is_empty() {
                                0
                            } else {
                                -20
                            };
                            let at = e.put(0, &name);
                            let how = [flags, 0, resolve].map(u64::to_le_bytes).concat();
                            e.m.write(GuestAddr(OUT), &how).unwrap();
                            let fd = e.call(437, [from, at, OUT, 24, 0]);
                            if fd >= 0 {
                                e.call(3, [fd as u64, 0, 0, 0, 0]);
                            }
                            if fd.min(0) != wanted {
                                wrong.push(format!(
                                    "openat2 {proc} {name} may {may} {resolve} {flags:o}: {fd}, \
                                     not {wanted}"
                                ));
                            }
                        }
                    }
                }
                let link = format!("{proc}/{of}/exe");
                let follows = if shut {
                    -40
                } else if may {
                    0
                } else {
                    -13
                };
                for (what, call, rest, wanted) in [
                    ("stat", STAT, [OUT, 0], follows),
                    ("lstat", 6, [OUT, 0], 0),
                    ("access", ACCESS, [4, 0], follows),
                    ("statfs", STATFS, [OUT, 0], follows),
                    ("readlink", READLINK, [OUT, 200], if may { 0 } else { -13 }),
                    (
                        "chdir",
                        80,
                        [0, 0],
                        if follows == 0 { -20 } else { follows },
                    ),
                ] {
                    let got = e.on(call, &link, rest).min(0);
                    if got != wanted {
                        wrong.push(format!("{what} {link} may {may}: {got}, not {wanted}"));
                    }
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
