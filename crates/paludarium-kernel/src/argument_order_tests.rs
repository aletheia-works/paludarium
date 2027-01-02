//! Which error a call gives for two wrong arguments at once, and values that
//! are wrong only seemingly. The differential case `processes_argument_order`
//! has more of them.
#![allow(clippy::unwrap_used)]
use crate::nosymfollow_tests::Env;

const AT: u64 = 0x60_4000;
const NONE: u64 = 1000;
const HERE: u64 = -100_i64 as u64;
const O_PATH: u64 = 0o10_000_000;

/// Each call's number and arguments, and its error or 0 for what it does.
fn each(e: &mut Env, rows: &[(u64, [u64; 5], i64)]) {
    let wrong: Vec<_> = rows
        .iter()
        .filter_map(|&(number, a, expected)| {
            let got = e.call(number, a);
            (got != expected).then(|| format!("{number} {a:x?}: {got}, not {expected}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
fn env() -> (Env, u64, u64) {
    let mut e = Env::new();
    e.make("/tmp/file");
    assert_eq!(e.on(80, "/tmp", [0, 0]), 0);
    let file = e.on(2, "/tmp/file", [2, 0]) as u64;
    let held = e.on(2, "/tmp/file", [O_PATH, 0]) as u64;
    (e, file, held)
}

#[test]
fn a_descriptor_is_looked_up_where_linux_does() {
    let (mut e, file, held) = env();
    let rows = [
        (285, [NONE, 0x1000, 0, 0, 0], -9),
        (285, [held, 0x1000, 0, 0, 0], -9),
        (285, [file, 0x1000, 0, 0, 0], -22),
        (285, [file, 0x1000, 0, 1, 0], -95),
        (287, [held, AT, 0, 0, 0], -9),
        (287, [file, AT, 0, 0, 0], -22),
    ];
    // An offset that is not there comes before the flags of copy_file_range.
    each(&mut e, &rows);
    for (from, offset, expected) in [(NONE, 0, 9), (held, 0, 9), (file, 8, 14), (file, 0, 22)] {
        let got = e.call6(326, [from, offset, file, 0, 1, 1]);
        assert_eq!(got, -expected, "{from} {offset}");
        let got = e.call6(326, [file, 0, from, offset, 1, 1]);
        assert_eq!(got, -expected, "to {from} {offset}");
    }
    // The working directory, for `AT_FDCWD`.
    let (name, value) = (e.put(0, "user.a"), e.put(1, "b"));
    each(
        &mut e,
        &[
            (190, [HERE, name, value, 1, 0], 0),
            (193, [HERE, name, AT, 8, 0], 1),
            (190, [-1_i64 as u64, name, value, 1, 0], -9),
            (196, [HERE, AT, 0, 0, 0], -9),
            (199, [HERE, name, 0, 0, 0], -9),
        ],
    );
    let dir = e.put(2, "/tmp");
    assert_eq!(e.call(191, [dir, name, AT, 8, 0]), 1);
}

#[test]
fn what_a_path_is_comes_after_what_else_is_wrong() {
    let (mut e, ..) = env();
    for path in ["/tmp/fifo", "/tmp/socket"] {
        let mode = if path == "/tmp/fifo" {
            0o010600
        } else {
            0o140600
        };
        assert_eq!(e.on(133, path, [mode, 0]), 0);
        assert_eq!(e.on(76, path, [1, 0]), -22, "{path}");
    }
    let (file, made, empty) = (e.put(0, "file"), e.put(1, "made"), e.put(2, ""));
    each(
        &mut e,
        &[
            // statx's flags and mask, then the path; no path with
            // `AT_EMPTY_PATH` is an empty one.
            (332, [HERE, 8, 0x8000, 0x7ff, AT], -22),
            (332, [HERE, 8, 0x6000, 0x7ff, AT], -22),
            (332, [HERE, 8, 0, 0x8000_0000, AT], -22),
            (332, [HERE, 8, 0, 0x7ff, AT], -14),
            (262, [HERE, file, AT, 0x800, 0], 0),
            (262, [HERE, file, AT, 0x6000, 0], 0),
            (262, [HERE, file, AT, 0x8000, 0], -22),
            (262, [HERE, 0, AT, 0x1000, 0], 0),
            (262, [NONE, 0, AT, 0x1000, 0], -9),
            (262, [HERE, 0, AT, 0, 0], -14),
            // mknod's kind, then the path, and none of the upper bits.
            (259, [HERE, 0, 0o040000, 0, 0], -1),
            (259, [HERE, 0, 0o120000, 0, 0], -22),
            (259, [HERE, 0, 0o030000, 0, 0], -22),
            (259, [HERE, 0, 0o100600, 0, 0], -14),
            (259, [HERE, made, 0x1_0000 | 0o100600, 0, 0], 0),
            // An empty target of a link, then the new name.
            (88, [empty, 8, 0, 0, 0], -2),
            (266, [empty, NONE, file, 0, 0], -2),
            (88, [file, 8, 0, 0, 0], -14),
        ],
    );
}

#[test]
fn a_range_past_user_space_and_an_unknown_kind_of_mapping() {
    const END: u64 = 0x7fff_ffff_f000;
    let (mut e, file, _) = env();
    each(
        &mut e,
        &[
            (11, [0, 1 << 47, 0, 0, 0], -22),
            (11, [1 << 47, 1, 0, 0, 0], -22),
            (11, [END, 1, 0, 0, 0], -22),
            (11, [0xffff_ffff_ffff_f000, 1, 0, 0, 0], -22),
            (11, [END - 4096, u64::MAX, 0, 0, 0], -22),
            (11, [0, 0, 0, 0, 0], -22),
            (11, [0x1000, 1, 0, 0, 0], 0),
            // Each limit is read or written where it is said to be.
            (97, [7, 0, 0, 0, 0], -14),
            (97, [16, 0, 0, 0, 0], -22),
            (160, [7, 0, 0, 0, 0], -14),
            (160, [16, 0, 0, 0, 0], -14),
            (302, [0, 7, 0, 0, 0], 0),
            // 2^29 and 2^31 bytes are no bits at all.
            (204, [0, 1 << 29, AT, 0, 0], -22),
            (204, [0, 1 << 31, AT, 0, 0], -22),
        ],
    );
    let far = 0x7fff_ffff_ffff_f000;
    for (len, prot, flags, fd, offset, expected) in [
        (4096, 1, 0, file, 0, -22),
        (4096, 1, 0, file, far, -75),
        (4096, 1, 0, NONE, 0, -9),
        (1 << 47, 1, 0, file, 0, -12),
        (1 << 47, 1, 0x20, 0, 0, -12),
        (4096, 1, 0x20, 0, 0, -22),
        (0, 1, 0, file, far, -22),
        (4096, 1, 2, NONE, 1, -22),
    ] {
        let got = e.call6(9, [0, len, prot, flags, fd, offset]);
        assert_eq!(got, expected, "{len:#x} {flags:#x} {fd} {offset:#x}");
    }
    // `calc_vm_prot_bits` takes three bits.
    for (flags, fd) in [(0x22, 0), (2, file)] {
        assert!(e.call6(9, [0, 4096, 0x7fff_fff1, flags, fd, 0]) > 0);
    }
}
