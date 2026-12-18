//! What `BPF_PROG_TEST_RUN` gives back, pinned in `test_runs.txt`: for a
//! packet in a page and one in pages, each place and room for the packet
//! out, and each context in and out, the result, the four numbers it writes
//! to the attribute (`retval`, `data_size_out`, `duration`,
//! `ctx_size_out`), and the bytes around the packet's and the context's
//! places out, so that a line says which of two things that can be wrong a
//! program is told and what was written before it.
//!
//! The lines say that a change to the code changes nothing a program sees,
//! not that Linux does the same: the guests' cases are compared with it.
//!
//! `PALUDARIUM_BLESS=1 cargo test -p paludarium-kernel bpf_prog_tests::test_runs`
//! writes the file anew.
use std::fmt::Write as _;

use super::*;

/// The end of the caller's memory: nothing past it may be read or written.
const END: u64 = DATA + SIZE;
/// What the places out hold before a run.
const UNTOLD: u8 = 0xee;
/// A context's own size.
const CTX: usize = 192;

/// Where the packet goes out.
const PACKETS_OUT: [(&str, u64); 5] = [
    ("none", 0),
    ("out", PACKET_OUT),
    ("10 before the end", END - 10),
    ("4000 before the end", END - 4000),
    ("at the end", END),
];

/// A context in and out: its size and place in, what is put there (with
/// the byte at an offset set to 1, past its fields or in one), and its
/// size and place out.
struct Given {
    name: &'static str,
    size_in: u32,
    at_in: u64,
    one_at: Option<usize>,
    size_out: u32,
    at_out: u64,
}

const fn given(
    name: &'static str,
    (size_in, at_in): (u32, u64),
    one_at: Option<usize>,
    (size_out, at_out): (u32, u64),
) -> Given {
    Given {
        name,
        size_in,
        at_in,
        one_at,
        size_out,
        at_out,
    }
}

const FULL: u32 = CTX as u32;
const CONTEXTS: [Given; 15] = [
    given("none", (0, 0), None, (0, 0)),
    given("in and out", (FULL, CTX_IN), None, (FULL, CTX_OUT)),
    given("in only", (FULL, CTX_IN), None, (0, 0)),
    given("out only", (0, 0), None, (FULL, CTX_OUT)),
    given("out short", (FULL, CTX_IN), None, (100, CTX_OUT)),
    given("out longer", (FULL, CTX_IN), None, (200, CTX_OUT)),
    given(
        "out 100 before the end",
        (FULL, CTX_IN),
        None,
        (FULL, END - 100),
    ),
    given("out at the end", (FULL, CTX_IN), None, (FULL, END)),
    given("in short", (100, CTX_IN), None, (FULL, CTX_OUT)),
    given("in with a tail of 0", (200, CTX_IN), None, (FULL, CTX_OUT)),
    given(
        "in with a tail not 0",
        (200, CTX_IN),
        Some(195),
        (FULL, CTX_OUT),
    ),
    given("in past a page", (4097, CTX_IN), None, (FULL, CTX_OUT)),
    given(
        "in from before the memory, a tail not 0",
        (200, DATA - 8),
        Some(195),
        (FULL, CTX_OUT),
    ),
    given(
        "in to past the end",
        (200, END - 196),
        None,
        (FULL, CTX_OUT),
    ),
    given(
        "in with a field it may not give",
        (FULL, CTX_IN),
        Some(0),
        (FULL, CTX_OUT),
    ),
];

/// FNV-1a of what is in the caller's memory from `at`, `len` bytes, as far
/// as the memory goes.
fn seen(e: &Env, at: u64, len: u64) -> String {
    let from = at.clamp(DATA, END);
    let to = at.saturating_add(len).clamp(DATA, END);
    let bytes = e.get(from, (to - from) as usize);
    let hash = bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    });
    format!("{hash:016x}")
}

#[test]
fn a_test_run_gives_back_what_it_gave() {
    let mut e = Env::new();
    // cb[0] += 1; r0 = len
    let fd = e.program(&[
        ldx_w(2, 1, 48),
        add(2, 1),
        stx_w(1, 2, 48),
        ldx_w(0, 1, 0),
        exit(),
    ]);
    assert!(fd >= 0, "{fd}");
    let mut lines = String::new();
    for size in [64u32, 5000] {
        for (out_name, data_out) in PACKETS_OUT {
            for room in [0, 40, size, size + 1] {
                for ctx in &CONTEXTS {
                    e.packet([0; 6], 0x0800, size as usize);
                    // The places out, the places in and the attribute anew.
                    e.put(PACKET_OUT, &[UNTOLD; 5100]);
                    e.put(END - 0x2000, &[UNTOLD; 0x2000]);
                    e.put(CTX_OUT - 8, &[UNTOLD; 224]);
                    e.put(DATA, &[0; 0x200]);
                    let mut given = [0u8; 256];
                    given[8..12].copy_from_slice(&7u32.to_le_bytes()); // mark
                    given[48..52].copy_from_slice(&5u32.to_le_bytes()); // cb[0]
                    given[176..180].copy_from_slice(&9u32.to_le_bytes()); // gso_size
                    if let Some(at) = ctx.one_at {
                        given[at] = 1;
                    }
                    if ctx.at_in != 0 {
                        // As much of it as is in the caller's memory.
                        let start = ctx.at_in.max(DATA);
                        let skip = (start - ctx.at_in) as usize;
                        let room_in = (END - start).min(256 - skip as u64) as usize;
                        e.put(start, &given[skip..skip + room_in]);
                    }
                    let ran = e.test_run(&TestRun {
                        data_size_out: room,
                        data_out,
                        repeat: 2,
                        ctx_size_in: ctx.size_in,
                        ctx_in: ctx.at_in,
                        ctx_size_out: ctx.size_out,
                        ctx_out: ctx.at_out,
                        ..TestRun::of(fd, size)
                    });
                    let duration = e.word(ATTR + 36);
                    let packet = if data_out == 0 {
                        "-".to_string()
                    } else {
                        seen(&e, data_out - 8, u64::from(size) + 16)
                    };
                    let context = if ctx.at_out == 0 {
                        "-".to_string()
                    } else {
                        seen(&e, ctx.at_out - 8, 216)
                    };
                    writeln!(
                        lines,
                        "{size} out {out_name} room {room}, context {}: {} retval {} size {} duration {duration} ctx size {} packet {packet} context {context}",
                        ctx.name, ran.result, ran.retval, ran.size_out, ran.ctx_size_out,
                    )
                    .unwrap();
                }
            }
        }
    }
    // The attribute across a page the run may write and one it may only
    // read, so that the numbers it gives back fault from one field on:
    // which were written says in what order they go. Where the page ends
    // within a number, the bytes of it before the end say how much of it
    // a write that faults leaves.
    const MPROTECT: u64 = 10;
    const SHUT: u64 = DATA + 0x18000;
    assert_eq!(e.call(MPROTECT, [SHUT, PAGE_SIZE, 1, 0, 0, 0]), 0);
    for before in [6u64, 8, 14, 16, 38, 40, 46] {
        for with_context in [false, true] {
            let attr = SHUT - before;
            e.packet([0; 6], 0x0800, 64);
            e.put(CTX_IN, &[0; CTX]);
            let mut run = TestRun::of(fd, 64);
            if with_context {
                run = run.with_context();
            }
            let mut bytes = run.bytes();
            // Words the run would write, set apart to see which it did.
            for at in [4usize, 12, 36, 44] {
                bytes[at..at + 4].copy_from_slice(&0xeeee_eeeeu32.to_le_bytes());
            }
            if !with_context {
                bytes[44..48].fill(0);
            }
            e.put(attr, &bytes[..before as usize]);
            let mut rest = [0u8; 80];
            rest[..80 - before as usize].copy_from_slice(&bytes[before as usize..]);
            assert_eq!(e.call(MPROTECT, [SHUT, PAGE_SIZE, 3, 0, 0, 0]), 0);
            e.put(SHUT, &rest[..80 - before as usize]);
            assert_eq!(e.call(MPROTECT, [SHUT, PAGE_SIZE, 1, 0, 0, 0]), 0);
            let result = e.call(BPF, [PROG_TEST_RUN, attr, 80, 0, 0, 0]);
            let words: Vec<String> = [4u64, 12, 36, 44]
                .iter()
                .map(|&at| format!("{:x}", e.word(attr + at)))
                .collect();
            writeln!(
                lines,
                "attribute {before} before a page it may not write, context {with_context}: {result} words {}",
                words.join(" "),
            )
            .unwrap();
        }
    }
    assert_eq!(e.call(MPROTECT, [SHUT, PAGE_SIZE, 3, 0, 0, 0]), 0);
    if std::env::var_os("PALUDARIUM_BLESS").is_some() {
        std::fs::write("src/bpf_prog_tests/test_runs.txt", &lines).unwrap();
        return;
    }
    let pinned = include_str!("test_runs.txt");
    for (was, is) in pinned.lines().zip(lines.lines()) {
        assert_eq!(is, was);
    }
    assert_eq!(lines.lines().count(), pinned.lines().count());
}
