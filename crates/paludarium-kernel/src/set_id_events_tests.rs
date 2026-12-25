//! The events of a change to a file's bytes that takes its set-ID bits or its
//! file capability with them. The expected results are Linux 7.4's.
#![allow(clippy::unwrap_used, clippy::panic)]
use crate::nosymfollow_tests::Env;
use paludarium_types::GuestAddr;

const READ: u64 = 0;
const WRITE: u64 = 1;
const OPEN: u64 = 2;
const TRUNCATE: u64 = 76;
const FTRUNCATE: u64 = 77;
const FALLOCATE: u64 = 285;
const O_TRUNC: u64 = 0o1000;
const MODIFY: u32 = 2;
const ATTRIB: u32 = 4;
const OUT: u64 = 0x60_6000;

/// A truncation and the bits it takes are one event, and a write tells of the
/// bits it takes before it tells of itself; no one hears of a capability.
#[test]
fn a_change_tells_of_the_set_id_bits_it_takes_as_linux_does() {
    const ONE: &[u32] = &[MODIFY | ATTRIB];
    const TWO: &[u32] = &[ATTRIB, MODIFY];
    let changes = [
        ("open", OPEN, 1 | O_TRUNC, ONE),
        ("open to read", OPEN, O_TRUNC, ONE),
        ("open by link", OPEN, 2 | O_TRUNC, ONE),
        ("truncate", TRUNCATE, 2, ONE),
        ("truncate, longer", TRUNCATE, 9, ONE),
        ("ftruncate", FTRUNCATE, 2, ONE),
        ("write", WRITE, 1, TWO),
        ("fallocate", FALLOCATE, 3, TWO),
        ("fallocate, longer", FALLOCATE, 100, TWO),
    ];
    let mut wrong = Vec::new();
    for (what, call, value, taken) in changes {
        for (mode, uid) in [(0o755, 1000), (0o6755, 1000), (0o755, 0), (0o6755, 0)] {
            let mut e = Env::new();
            let path = "/tmp/f";
            assert_eq!(e.on(133, path, [0o100_600, 0]), 0);
            assert_eq!(e.on(TRUNCATE, path, [5, 0]), 0);
            assert_eq!(e.on(92, path, [1000, 1000]), 0);
            assert_eq!(e.on(90, path, [mode, 0]), 0);
            // `VFS_CAP_REVISION_2`.
            let caps = [0x0200_0000u32, 1, 0, 0, 0].map(u32::to_le_bytes).concat();
            e.m.write(GuestAddr(OUT), &caps).unwrap();
            let (at, name) = (e.put(0, path), e.put(1, "security.capability"));
            assert_eq!(e.call(188, [at, name, OUT, 20, 0]), 0);
            let fd = e.on(OPEN, path, [2, 0]) as u64;
            let watch = e.call(294, [0o4000, 0, 0, 0, 0]) as u64;
            let at = e.put(0, path);
            assert!(e.call(254, [watch, at, u64::from(MODIFY | ATTRIB), 0, 0]) >= 0);
            assert_eq!(e.call(117, [uid, uid, uid, 0, 0]), 0);
            let got = match call {
                OPEN if value & 3 == 2 => e
                    .on(OPEN, &format!("/proc/self/fd/{fd}"), [value, 0])
                    .min(0),
                OPEN => e.on(OPEN, path, [value, 0]).min(0),
                TRUNCATE => e.on(TRUNCATE, path, [value, 0]),
                FTRUNCATE => e.call(FTRUNCATE, [fd, value, 0, 0, 0]),
                WRITE => e.call(WRITE, [fd, OUT, value, 0, 0]) - 1,
                _ => e.call(FALLOCATE, [fd, 0, 0, value, 0]),
            };
            assert_eq!(got, 0, "{what} {mode:o} {uid}");
            let size = e.call(READ, [watch, OUT + 0x100, 400, 0, 0]).max(0) as u64;
            let heard: Vec<u32> = (0..size / 16)
                .map(|n| e.m.read_u64(GuestAddr(OUT + 0x100 + n * 16)).unwrap() >> 32)
                .map(|mask| mask as u32)
                .collect();
            let takes = uid != 0 && mode & 0o6000 != 0;
            let expected = if takes { taken } else { &[MODIFY][..] };
            if heard != expected {
                wrong.push(format!(
                    "{what} {mode:o} {uid}: {heard:x?}, not {expected:x?}"
                ));
            }
            assert_eq!(e.call(5, [fd, OUT, 0, 0, 0]), 0);
            let left = e.m.read_u64(GuestAddr(OUT + 24)).unwrap() & 0o7777;
            assert_eq!(
                left,
                if takes { 0o755 } else { mode },
                "{what} {mode:o} {uid}"
            );
            let name = e.put(1, "security.capability");
            assert_eq!(e.call(193, [fd, name, OUT, 20, 0]), -61, "{what}");
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
/// An open that empties a file through a link into another start-up mount is
/// heard of in the file's folder, not in the link's.
#[test]
fn an_open_through_a_link_across_mounts_tells_the_files_folder_that_it_empties_it() {
    for (mode, taken) in [(0o755, MODIFY), (0o6755, MODIFY | ATTRIB)] {
        for flags in [O_TRUNC, 1 | O_TRUNC] {
            let mut e = Env::new();
            let mut mounted = paludarium_vfs::MountedFs::new(paludarium_vfs::MemFs::new());
            let data = std::sync::Arc::new(paludarium_vfs::MemFs::new());
            mounted.mount(b"/data".to_vec(), data).unwrap();
            e.k.files.set_file_system(std::sync::Arc::new(mounted));
            assert_eq!(e.on(133, "/data/f", [0o100_600, 0]), 0);
            assert_eq!(e.on(92, "/data/f", [1000, 1000]), 0);
            assert_eq!(e.on(90, "/data/f", [mode, 0]), 0);
            assert_eq!(e.on(83, "/links", [0o755, 0]), 0);
            assert_eq!(e.two(88, "/data/f", "/links/l"), 0);
            let watches = ["/data", "/links"].map(|folder| {
                let watch = e.call(294, [0o4000, 0, 0, 0, 0]) as u64;
                let at = e.put(0, folder);
                let mask = u64::from(MODIFY | ATTRIB);
                assert!(e.call(254, [watch, at, mask, 0, 0]) >= 0);
                watch
            });
            assert_eq!(e.call(105, [1000, 0, 0, 0, 0]), 0);
            assert!(e.on(OPEN, "/links/l", [flags, 0]) >= 0);
            let what = format!("{mode:o} {flags:o}");
            assert!(e.call(READ, [watches[0], OUT, 4096, 0, 0]) > 0, "{what}");
            let heard = e.m.read_u64(GuestAddr(OUT + 4)).unwrap() as u32;
            assert_eq!(heard, taken, "{what}");
            let link = e.call(READ, [watches[1], OUT, 4096, 0, 0]);
            assert_eq!(link, -11, "{what}");
        }
    }
}
