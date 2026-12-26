//! What each call that takes a structure and its size answers when the
//! structure is longer than the kernel's or lies partly in a page that is not
//! there. The expected errors are Linux 7.4's: the lines of the struct-tails
//! case (`tests/guests/processes/struct-tails.c`), which the differential
//! tests compare with Linux.
#![allow(clippy::unwrap_used)]
use super::*;
use paludarium_mmu::{MappingKind, Prot};
use paludarium_types::GuestAddr;

const PAGE: u64 = 4096;
/// The two pages a structure lies in, and one more.
const PAGES: u64 = 0x60_0000;
/// The names and what the calls write.
const NAMES: u64 = 0x70_0000;
const OUT: u64 = NAMES + PAGE;

/// The calls, the size of the structure's first version and where it holds
/// its own size.
const CALLS: [(&str, u64, Option<u64>); 15] = [
    ("openat2", 24, None),
    ("clone3", 64, None),
    ("mount_setattr", 32, None),
    ("setxattrat", 16, None),
    ("getxattrat", 16, None),
    ("file_setattr", 24, None),
    ("landlock", 8, None),
    ("addfd", 24, None),
    ("listmount", 24, Some(0)),
    ("statmount", 24, Some(0)),
    ("listns", 32, Some(0)),
    ("sched_setattr", 48, Some(0)),
    ("perf", 64, Some(4)),
    ("perf-modify", 64, Some(4)),
    ("bpf", 32, None),
];

/// The size given.
#[derive(Clone, Copy)]
enum Given {
    Short,
    Least,
    Bytes(u64),
}
use Given::{Bytes, Least, Short};

/// A page that can be written, only read, or is not there.
const W: Prot = Prot::READ_WRITE;
const R: Prot = Prot::READ;
const NO: Prot = Prot::NONE;

/// A row: the size, how many of its bytes lie before the edge of the two
/// pages (0: all), the byte that is not 0, the two pages, and each call's
/// errors for a structure it takes and for one with a wrong field, with `+`
/// where the kernel writes its own size back.
type Row = (
    &'static str,
    Given,
    u64,
    Option<u64>,
    Prot,
    Prot,
    &'static str,
);
const ROWS: [Row; 22] = [
    (
        "short",
        Short,
        1024,
        None,
        W,
        W,
        "22/22 22/22 22/22 22/22 22/22 22/22 22/22 22/22 22/22 22/22 22/22 7+/7+ 7+/7+ 7+/7+ 9/9",
    ),
    (
        "least, then no page",
        Least,
        0,
        None,
        W,
        NO,
        "0/22 0/22 0/22 2/22 2/22 2/22 0/22 2/22 0/22 2/22 0/22 0/22 0/22 22/22 9/9",
    ),
    (
        "zeros, then no page",
        Bytes(1024),
        1024,
        None,
        W,
        NO,
        "0/22 0/22 0/22 2/22 2/22 2/22 0/22 2/22 0/22 2/22 0/22 0/22 0/22 22/22 9/22",
    ),
    (
        "last byte",
        Bytes(1024),
        1024,
        Some(1023),
        W,
        NO,
        "7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7+/7+ 7+/7+ 7+/7+ 7/7",
    ),
    (
        "zeros to no page",
        Bytes(1088),
        1024,
        None,
        W,
        NO,
        "14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14",
    ),
    (
        "byte before no page",
        Bytes(1088),
        1024,
        Some(1023),
        W,
        NO,
        "7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7+/7+ 7+/7+ 7+/7+ 7/7",
    ),
    (
        "byte far before no page",
        Bytes(1088),
        1024,
        Some(512),
        W,
        NO,
        "7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7+/7+ 7+/7+ 7+/7+ 7/7",
    ),
    (
        "byte in the next page",
        Bytes(1088),
        1024,
        Some(1060),
        W,
        W,
        "7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7+/7+ 7+/7+ 7+/7+ 7/7",
    ),
    (
        "zeros in two pages",
        Bytes(1088),
        1024,
        None,
        W,
        W,
        "0/22 0/22 0/22 2/22 2/22 2/22 0/22 2/22 0/22 2/22 0/22 0/22 0/22 22/22 9/22",
    ),
    (
        "no start, zeros",
        Bytes(1024),
        7,
        None,
        NO,
        W,
        "14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14",
    ),
    (
        "no start, a byte",
        Bytes(1024),
        7,
        Some(1000),
        NO,
        W,
        "7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 14/14 14/14 14/14 14/14 14/14 14/14 7/7",
    ),
    (
        "start cut by no page",
        Bytes(1024),
        8,
        None,
        W,
        NO,
        "14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14",
    ),
    (
        "nothing there",
        Bytes(1024),
        1024,
        None,
        NO,
        NO,
        "14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14 14/14",
    ),
    (
        "read-only, a byte",
        Bytes(1024),
        1024,
        Some(1000),
        R,
        W,
        "7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7 7/7",
    ),
    (
        "read-only, zeros",
        Bytes(1024),
        1024,
        None,
        R,
        W,
        "0/22 0/22 0/22 2/22 2/22 2/22 0/22 2/22 0/22 2/22 0/22 0/22 0/22 22/22 9/22",
    ),
    (
        "read-only, short",
        Short,
        1024,
        None,
        R,
        W,
        "22/22 22/22 22/22 22/22 22/22 22/22 22/22 22/22 22/22 22/22 22/22 7/7 7/7 7/7 9/9",
    ),
    (
        "a page",
        Bytes(4096),
        2048,
        None,
        W,
        W,
        "0/22 0/22 0/22 2/22 2/22 2/22 0/22 22/22 0/22 2/22 0/22 0/22 0/22 22/22 9/22",
    ),
    (
        "a page, last byte",
        Bytes(4096),
        2048,
        Some(4095),
        W,
        W,
        "7/7 7/7 7/7 7/7 7/7 7/7 7/7 22/22 7/7 7/7 7/7 7+/7+ 7+/7+ 7+/7+ 7/7",
    ),
    (
        "over a page",
        Bytes(4097),
        2048,
        None,
        W,
        W,
        "7/7 7/7 7/7 7/7 7/7 7/7 7/7 22/22 7/7 7/7 7/7 7+/7+ 7+/7+ 7+/7+ 7/7",
    ),
    (
        "over a page, nothing there",
        Bytes(4097),
        2048,
        None,
        NO,
        NO,
        "7/7 7/7 7/7 7/7 7/7 7/7 7/7 22/22 14/14 14/14 14/14 14/14 14/14 14/14 7/7",
    ),
    (
        "short, nothing there",
        Short,
        1024,
        None,
        NO,
        NO,
        "22/22 22/22 22/22 22/22 22/22 22/22 22/22 22/22 14/14 14/14 14/14 14/14 14/14 14/14 14/14",
    ),
    (
        "size 0",
        Bytes(0),
        1024,
        None,
        W,
        W,
        "22/22 22/22 22/22 22/22 22/22 22/22 22/22 22/22 22/22 22/22 22/22 0/22 0/22 22/22 22/22",
    ),
];

/// Where a structure ends past the last address, or lies where nothing is.
const ENDS: [u64; 8] = [
    u64::MAX,
    0u64.wrapping_sub(40),
    0u64.wrapping_sub(168),
    0u64.wrapping_sub(576),
    0u64.wrapping_sub(PAGE),
    0u64.wrapping_sub(2 * PAGE),
    0,
    8,
];
/// The errors at each of them, of each call and then of bpf's of a map.
const AT_ENDS: [&str; 16] = [
    "22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7",
    "22/22/22/14/14/7 22/22/22/14/14/7 22/22/22/14/14/7 22/22/22/14/14/7 22/22/22/14/14/7 22/22/22/14/14/7 22/22/22/14/14/7 22/22/22/14/14/7",
    "22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7",
    "22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7",
    "22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7",
    "22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7",
    "22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 22/22/14/14/14/7 14/14/14/14/14/14 22/22/14/14/14/7",
    "22/22/14/14/22/22 22/22/14/14/22/22 22/22/14/14/22/22 22/22/14/14/22/22 22/22/14/14/22/22 22/22/14/14/22/22 22/22/14/14/22/22 22/22/14/14/22/22",
    "14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14",
    "14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14",
    "14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14",
    "14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 22/22/22/22/22/22 14/14/14/14/14/14",
    "14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14",
    "14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14 14/14/14/14/14/14",
    "22/14/14/14/14/7 22/14/14/14/14/7 22/14/14/14/14/7 22/14/14/14/14/7 22/14/14/14/14/7 22/14/14/14/14/7 22/14/14/14/14/7 22/14/14/14/14/7",
    "0/14/14/14/14/7 0/14/14/14/14/7 0/14/14/14/14/7 0/14/14/14/14/7 0/14/14/14/14/7 0/14/14/14/14/7 0/14/14/14/14/7 0/14/14/14/14/7",
];

struct Env {
    k: Box<Kernel>,
    t: Thread,
    m: Arc<AddressSpace>,
    listener: u64,
    counter: u64,
}

impl Env {
    fn new() -> Self {
        let k = Box::new(Kernel::new(Arc::new(
            paludarium_host::testing::RecordingHost::new(),
        )));
        k.enter_thread(1);
        let t = Thread::new(1, CpuState::new(GuestAddr(0x40_0000), GuestAddr(OUT)));
        let m = Arc::new(AddressSpace::new());
        for (at, size) in [(PAGES, 3 * PAGE), (NAMES, 3 * PAGE)] {
            m.map_shared(Some(GuestAddr(at)), size, W, MappingKind::Anonymous)
                .unwrap();
        }
        let mut e = Self {
            k,
            t,
            m,
            listener: 0,
            counter: 0,
        };
        e.put(NAMES, b"/\0/none\0user.none\0");
        // A filter of one instruction, SECCOMP_RET_ALLOW, with a listener.
        e.put(PAGES, &[0x06, 0, 0, 0, 0, 0, 0xff, 0x7f]);
        e.put(PAGES + 8, &1u64.to_le_bytes());
        e.put(PAGES + 16, &PAGES.to_le_bytes());
        e.listener = e.call(317, [1, 8, PAGES + 8, 0, 0, 0]);
        e.fill(12, PAGES, 64, false);
        e.counter = e.call(298, [PAGES, 0, u64::MAX, u64::MAX, 0, 0]);
        assert!((e.listener as i64) >= 0 && (e.counter as i64) >= 0);
        e
    }
    fn put(&self, at: u64, bytes: &[u8]) {
        self.m.write(GuestAddr(at), bytes).unwrap();
    }
    fn call(&mut self, n: u64, a: [u64; 6]) -> u64 {
        let t = &mut self.t;
        t.cpu.gpr[reg::RAX] = n;
        for (to, a) in [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8, reg::R9]
            .into_iter()
            .zip(a)
        {
            t.cpu.gpr[to] = a;
        }
        self.k
            .handle(t, &self.m, ExitReason::Syscall { rip: t.cpu.rip });
        t.cpu.gpr[reg::RAX]
    }
    /// A structure the call takes, or one with a wrong field.
    fn fill(&self, call: usize, at: u64, size: u64, wrong: bool) {
        let pick = |taken: u64, not: u64| if wrong { not } else { taken };
        let word = |i: u64, v: u64| self.put(at + 4 * i, &(v as u32).to_le_bytes());
        let double = |i: u64, v: u64| self.put(at + 8 * i, &v.to_le_bytes());
        match call {
            0 | 5 => double(0, pick(0, 1 << 40)),
            1 => double(4, pick(17, 0x100)),
            2 => double(2, pick(0, 3 << 17)),
            3 | 4 => word(3, pick(0, 8)),
            6 => double(0, pick(1, 1 << 63)),
            7 => {
                word(2, pick(0, 8));
                word(3, self.listener);
            }
            8 | 9 => double(1, pick(u64::MAX, 0)),
            10 | 11 => word(1, pick(0, if call == 10 { 1 } else { u64::MAX })),
            14 => {
                word(0, u64::MAX);
                double(5, pick(0, 1));
            }
            _ => {
                word(0, 1);
                double(5, pick(0x61, 1 << 63));
            }
        }
        if let Some(holds) = CALLS[call].2 {
            self.put(at + holds, &(size as u32).to_le_bytes());
        }
    }
    fn ask(&mut self, call: usize, at: u64, size: u64) -> u64 {
        let cwd = -100i64 as u64;
        let (root, none, xattr) = (NAMES, NAMES + 2, NAMES + 8);
        match call {
            0 => self.call(437, [cwd, root, at, size, 0, 0]),
            1 => self.call(435, [at, size, 0, 0, 0, 0]),
            2 => self.call(442, [cwd, root, 0, at, size, 0]),
            3 => self.call(463, [cwd, none, 0, xattr, at, size]),
            4 => self.call(464, [cwd, none, 0, xattr, at, size]),
            5 => self.call(469, [cwd, none, at, size, 0, 0]),
            6 => self.call(444, [at, size, 0, 0, 0, 0]),
            7 => self.call(16, [self.listener, 0x4000_2103 | size << 16, at, 0, 0, 0]),
            8 => self.call(458, [at, OUT, 4, 0, 0, 0]),
            9 => self.call(457, [at, OUT, PAGE, 0, 0, 0]),
            10 => self.call(470, [at, OUT, 4, 0, 0, 0]),
            11 => self.call(314, [0, at, 0, 0, 0, 0]),
            12 => self.call(298, [at, 0, u64::MAX, u64::MAX, 0, 0]),
            13 => self.call(16, [self.counter, 0x4008_240b, at, 0, 0, 0]),
            _ => self.call(321, [1, at, size, 0, 0, 0]),
        }
    }
    fn protect(&self, first: Prot, second: Prot) {
        for (at, prot) in [(PAGES, first), (PAGES + PAGE, second)] {
            self.m.protect_shared(GuestAddr(at), PAGE, prot).unwrap();
        }
    }
    /// The error of one row for one call, as the guest prints it.
    fn row(&mut self, call: usize, row: &Row, wrong: bool) -> String {
        let (_, given, before, one, first, second, _) = *row;
        let (_, least, holds) = CALLS[call];
        let size = match given {
            Short => least - 1,
            Least => least,
            Bytes(size) => size,
        };
        let at = PAGES + PAGE - if before == 0 { size } else { before };
        self.protect(W, W);
        self.put(PAGES, &[0; 3 * PAGE as usize]);
        self.fill(call, at, size, wrong);
        if let Some(one) = one {
            self.put(at + one, &[1]);
        }
        self.protect(first, second);
        let r = self.ask(call, at, size) as i64;
        self.protect(W, W);
        if call == 1 && r > 0 {
            drop(self.k.take_child());
        }
        let mut now = [0; 4];
        self.m
            .read(GuestAddr(at + holds.unwrap_or(0)), &mut now)
            .unwrap();
        let back = holds.is_some() && u64::from(u32::from_le_bytes(now)) != size;
        format!("{}{}", -r.min(0), if back { "+" } else { "" })
    }
}

#[test]
fn a_longer_structure_is_looked_at_from_the_first_byte_past_the_known() {
    let mut e = Env::new();
    for row in &ROWS {
        let mut told = Vec::new();
        for call in 0..CALLS.len() {
            told.push(format!(
                "{}/{}",
                e.row(call, row, false),
                e.row(call, row, true)
            ));
        }
        assert_eq!(
            told,
            row.6.split_whitespace().collect::<Vec<_>>(),
            "{}",
            row.0
        );
    }
}

/// What each call answers for a structure at each of [`ENDS`], of 0, 1, 40 and
/// 576 bytes, a page and one more.
#[test]
fn a_structure_at_the_end_of_the_addresses_is_read_as_linux_reads_it() {
    let mut e = Env::new();
    e.put(OUT, &[2, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0]);
    let map = e.call(321, [0, OUT, 16, 0, 0, 0]);
    assert!((map as i64) >= 0);
    let sizes = [0, 1, 40, 576, PAGE, PAGE + 1];
    let line = |ask: &mut dyn FnMut(u64, u64) -> u64| {
        ENDS.map(|at| {
            sizes
                .map(|size| (-(ask(at, size) as i64).min(0)).to_string())
                .join("/")
        })
        .join(" ")
    };
    for (call, (name, ..)) in CALLS.iter().enumerate() {
        let told = line(&mut |at, size| e.ask(call, at, size));
        assert_eq!(told, AT_ENDS[call], "{name}");
    }
    // What bpf tells of a map, by a structure named in another.
    let told = line(&mut |at, size| {
        e.put(OUT, &(map as u32).to_le_bytes());
        e.put(OUT + 4, &(size as u32).to_le_bytes());
        e.put(OUT + 8, &at.to_le_bytes());
        e.call(321, [15, OUT, 16, 0, 0, 0])
    });
    assert_eq!(told, AT_ENDS[CALLS.len()], "bpf info");
}

/// The receive's structure must be 0 throughout, which it looks at the same
/// way, `EINVAL` for a byte that is not: how much of it lies before the edge,
/// the byte, the two pages and the error.
#[test]
fn a_listener_s_receive_looks_at_its_structure_the_same_way() {
    let mut e = Env::new();
    for (before, one, first, second, error) in [
        (80, Some(0), W, W, 22),
        (80, Some(79), W, NO, 22),
        (40, Some(60), W, W, 22),
        (40, Some(39), W, NO, 22),
        (40, Some(0), W, NO, 22),
        (40, None, W, NO, 14),
        (40, Some(60), NO, W, 14),
        (80, None, NO, NO, 14),
    ] {
        let at = PAGES + PAGE - before;
        e.protect(W, W);
        e.put(PAGES, &[0; 3 * PAGE as usize]);
        if let Some(one) = one {
            e.put(at + one, &[1]);
        }
        e.protect(first, second);
        let r = e.call(16, [e.listener, 0xc050_2100, at, 0, 0, 0]) as i64;
        assert_eq!(-r, error, "{before} {one:?}");
    }
}
