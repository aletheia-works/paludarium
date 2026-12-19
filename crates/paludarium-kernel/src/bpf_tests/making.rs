//! What `BPF_MAP_CREATE` and `BPF_PROG_LOAD` make of their attributes,
//! pinned in `making.txt`: each thing that can be wrong, alone and with
//! each other one, so that a line says which of the two a program is told;
//! by loaders with each of the capabilities the commands ask for; and, for
//! a map of each kind, sizes at their bounds and flags two at a time.
//!
//! The lines say that a change to the code changes nothing a program sees,
//! not that Linux does the same: `bpf.c`'s cases are compared with it.
//!
//! `PALUDARIUM_BLESS=1 cargo test -p paludarium-kernel bpf_tests::making`
//! writes the file anew.
use std::fmt::Write as _;

use super::*;

const PROG_LOAD: u64 = 5;
const INSNS: u64 = DATA + 0xa00;
const GPL: u64 = DATA + 0xa80;
const TEXT: u64 = DATA + 0xb00;
/// To the page's end: master explains a refusal of the program's shape
/// after its line, which a smaller log would cut (`ENOSPC`).
const TEXT_SIZE: u32 = 0x500;
const CAP_NET_ADMIN: u64 = 1 << 12;
const CAP_PERFMON: u64 = 1 << 38;
const CAP_BPF: u64 = 1 << 39;

struct Caller {
    name: &'static str,
    /// What it may do; all for root.
    capabilities: Option<u64>,
    /// `kernel.unprivileged_bpf_disabled`.
    disabled: &'static [u8],
}

const CALLERS: [Caller; 6] = [
    Caller {
        name: "root",
        capabilities: None,
        disabled: b"2\n",
    },
    Caller {
        name: "bpf",
        capabilities: Some(CAP_BPF),
        disabled: b"2\n",
    },
    Caller {
        name: "bpf and perfmon",
        capabilities: Some(CAP_BPF | CAP_PERFMON),
        disabled: b"2\n",
    },
    Caller {
        name: "bpf and net_admin",
        capabilities: Some(CAP_BPF | CAP_NET_ADMIN),
        disabled: b"2\n",
    },
    Caller {
        name: "nobody",
        capabilities: Some(0),
        disabled: b"2\n",
    },
    Caller {
        name: "nobody, allowed",
        capabilities: Some(0),
        disabled: b"0\n",
    },
];

/// A caller's kernel, with a map of one array (descriptor 3), one exclusive
/// to a program (4) and one of maps (5) already made.
struct Run {
    k: Kernel,
    t: Thread,
    m: AddressSpace,
}

const INNER: u32 = 3;
const EXCLUSIVE: u32 = 4;
const OUTER: u32 = 5;

impl Run {
    fn new(caller: &Caller) -> Self {
        let (mut k, mut t, m) = on(Arc::new(Cpus(2)));
        m.write(GuestAddr(GPL), b"GPL\0").unwrap();
        // r0 = 0; exit
        m.write(GuestAddr(INSNS), &[0xb7, 0, 0, 0, 0, 0, 0, 0])
            .unwrap();
        m.write(GuestAddr(INSNS + 8), &[0x95, 0, 0, 0, 0, 0, 0, 0])
            .unwrap();
        let inner = map(ARRAY, 4, 8, 1, 0);
        let exclusive = map(ARRAY, 4, 8, 1, 0).word(80, GPL).half(88, 32);
        let outer = map(ARRAY_OF_MAPS, 4, 4, 1, 0).half(20, INNER);
        for (attr, fd) in [(inner, INNER), (exclusive, EXCLUSIVE), (outer, OUTER)] {
            assert_eq!(make(&mut k, &mut t, &m, attr), u64::from(fd));
        }
        let path = b"/proc/sys/kernel/unprivileged_bpf_disabled\0";
        m.write(GuestAddr(VALUE), path).unwrap();
        m.write(GuestAddr(KEY), caller.disabled).unwrap();
        let fd = syscall(&mut k, &mut t, &m, 2, [VALUE, 1, 0, 0, 0, 0]);
        assert_eq!(syscall(&mut k, &mut t, &m, 1, [fd, KEY, 2, 0, 0, 0]), 2);
        assert_eq!(syscall(&mut k, &mut t, &m, CLOSE, [fd, 0, 0, 0, 0, 0]), 0);
        if let Some(capabilities) = caller.capabilities {
            t.state.credentials.effective = capabilities;
        }
        Self { k, t, m }
    }

    /// What `command` gives for `attr`: an error, or `made`, closed again.
    fn bpf(&mut self, command: u64, attr: &Attr) -> String {
        let r = bpf(&mut self.k, &mut self.t, &self.m, command, attr);
        self.named(r)
    }

    fn named(&mut self, r: u64) -> String {
        if r < 1 << 31 {
            let close = [r, 0, 0, 0, 0, 0];
            assert_eq!(syscall(&mut self.k, &mut self.t, &self.m, CLOSE, close), 0);
            return "made".into();
        }
        let known = [
            (Errno::EPERM, "EPERM"),
            (E2BIG, "E2BIG"),
            (Errno::EBADF, "EBADF"),
            (Errno(12), "ENOMEM"),
            (Errno::EACCES, "EACCES"),
            (Errno::EFAULT, "EFAULT"),
            (Errno::EINVAL, "EINVAL"),
            (Errno::ENOSPC, "ENOSPC"),
            (ENOTSUPP, "ENOTSUPP"),
        ];
        let name = known.iter().find(|(e, _)| errno(*e) == r);
        name.map_or_else(|| format!("{}", r as i64), |(_, name)| (*name).into())
    }
}

/// Something wrong with a command's attributes: what each of the fields
/// at these offsets is instead.
type Fault = (&'static str, &'static [(usize, u32)]);

/// `attr` with `faults`; two of the flags are both set.
fn with(attr: &Attr, flags: usize, faults: &[&Fault]) -> Attr {
    let mut bytes = attr.union();
    for (at, value) in faults.iter().flat_map(|f| f.1) {
        let field = &mut bytes[*at..*at + 4];
        let mut now = [0; 4];
        now.copy_from_slice(field);
        let kept = if *at == flags {
            u32::from_le_bytes(now)
        } else {
            0
        };
        field.copy_from_slice(&(kept | value).to_le_bytes());
    }
    Attr::default().bytes(0, &bytes)
}

/// What `give` says with nothing wrong, then a line for each of `faults`:
/// what it says with that alone, and with each one after it too, the ones
/// that get the same answer together.
fn alone_and_in_pairs(
    lines: &mut String,
    what: &str,
    faults: &[Fault],
    mut give: impl FnMut(&[&Fault]) -> String,
) {
    writeln!(lines, "{what}: {}", give(&[])).unwrap();
    for (i, one) in faults.iter().enumerate() {
        let alone = give(&[one]);
        let mut others: Vec<(String, Vec<&str>)> = Vec::new();
        for two in &faults[i + 1..] {
            let answer = give(&[one, two]);
            match others.iter_mut().find(|(other, _)| *other == answer) {
                Some((_, names)) => names.push(two.0),
                None => others.push((answer, vec![two.0])),
            }
        }
        writeln!(lines, "{what}, {}: {alone}", one.0).unwrap();
        for (answer, names) in others {
            if answer != alone {
                writeln!(lines, "    {answer} with {}", names.join(", ")).unwrap();
            }
        }
    }
}

const NO: u32 = NO_FD as u32;
const DASH: u32 = u32::from_le_bytes(*b"a-b\0");
const NOWHERE: u32 = UNMAPPED as u32;

const LOAD_FAULTS: [Fault; 27] = [
    ("past the instructions", &[(4, 1_000_001)]),
    ("more than 4096", &[(4, 4097)]),
    ("no instructions", &[(4, 0)]),
    ("unknown flag", &[(44, 1 << 8)]),
    ("no token", &[(44, 1 << 16), (144, NO)]),
    ("a map for a token", &[(44, 1 << 16), (144, INNER)]),
    ("kprobe", &[(0, 2)]),
    ("sched_cls", &[(0, 3)]),
    ("cgroup_skb", &[(0, 8)]),
    ("cgroup_sock", &[(0, 9)]),
    ("tracing", &[(0, 26)]),
    ("no such type", &[(0, 1000)]),
    ("attach to no file", &[(112, NO)]),
    ("attach to a BTF ID", &[(108, 1)]),
    ("attach to many", &[(68, 59)]),
    ("another attach type", &[(68, 5)]),
    ("instructions nowhere", &[(8, NOWHERE)]),
    ("license nowhere", &[(16, NOWHERE)]),
    ("license not GPL", &[(16, GPL as u32 + 1)]),
    ("a device", &[(64, 1)]),
    ("a bad name", &[(48, DASH)]),
    ("a log with no size", &[(24, 1), (32, TEXT as u32)]),
    ("no exit", &[(4, 1)]),
    ("fd_array nowhere", &[(120, NOWHERE), (148, 1)]),
    ("signed", &[(152, NOWHERE)]),
    ("lines with no BTF", &[(104, 1), (72, NO)]),
    ("sleepable", &[(44, 1 << 4)]),
];

/// Of every map; the last are about what a map of maps holds.
const CREATE_FAULTS: [Fault; 26] = [
    ("past the last member", &[(160, 1)]),
    ("a kernel's type", &[(60, 1)]),
    ("a key's type alone", &[(52, 1)]),
    ("types of no file", &[(52, 1), (56, 1), (48, NO)]),
    ("types of a map", &[(56, 1), (48, INNER)]),
    ("map_extra", &[(64, 16)]),
    ("node 1", &[(16, F_NUMA_NODE), (24, 1)]),
    ("node 0", &[(16, F_NUMA_NODE), (24, 0)]),
    ("any node", &[(16, F_NUMA_NODE), (24, !0)]),
    ("no such type", &[(0, 99)]),
    ("a type not here", &[(0, 3)]),
    ("a key of 5", &[(4, 5)]),
    ("no key", &[(4, 0)]),
    ("no value", &[(8, 0)]),
    ("a value of 2^31", &[(8, 1 << 31)]),
    ("no entries", &[(12, 0)]),
    ("all entries", &[(12, !0)]),
    ("a device", &[(44, 1)]),
    ("no token", &[(16, F_TOKEN_FD), (76, NO)]),
    ("a map for a token", &[(16, F_TOKEN_FD), (76, INNER)]),
    ("a bad name", &[(28, DASH)]),
    ("a hash's size alone", &[(88, 32)]),
    ("a hash nowhere", &[(80, NOWHERE), (88, 32)]),
    ("both ways of access", &[(16, F_RDONLY | F_WRONLY)]),
    ("no seed", &[(16, F_ZERO_SEED)]),
    ("no preallocation", &[(16, F_NO_PREALLOC)]),
];

const INNER_FAULTS: [Fault; 12] = [
    ("holding nothing", &[(20, NO)]),
    ("holding maps of maps", &[(20, OUTER)]),
    ("holding an exclusive map", &[(20, EXCLUSIVE)]),
    ("a value of 8", &[(8, 8)]),
    ("a key of 5", &[(4, 5)]),
    ("no entries", &[(12, 0)]),
    ("all entries", &[(12, !0)]),
    ("a device", &[(44, 1)]),
    ("no token", &[(16, F_TOKEN_FD), (76, NO)]),
    ("a bad name", &[(28, DASH)]),
    ("no seed", &[(16, F_ZERO_SEED)]),
    ("for programs to read", &[(16, F_RDONLY_PROG)]),
];

/// A map of each kind that can be made.
const KINDS: [(&str, u32, u32, u32, u32); 9] = [
    ("array", ARRAY, 4, 8, 0),
    ("hash", HASH, 4, 8, 0),
    ("lru", LRU_HASH, 4, 8, 0),
    ("trie", LPM_TRIE, 8, 8, F_NO_PREALLOC),
    ("array of maps", ARRAY_OF_MAPS, 4, 4, 0),
    ("hash of maps", HASH_OF_MAPS, 4, 4, 0),
    ("queue", QUEUE, 0, 8, 0),
    ("stack", STACK, 0, 8, 0),
    ("bloom filter", BLOOM_FILTER, 0, 8, 0),
];

fn of((_, kind, key, value, flags): (&str, u32, u32, u32, u32)) -> Attr {
    map(kind, key, value, 4, flags).half(20, INNER)
}

/// Around `at`, as far as there are such numbers.
fn around(at: u32) -> [u32; 3] {
    [at.wrapping_sub(1), at, at.wrapping_add(1)]
}

fn loads(lines: &mut String) {
    let program = Attr::default()
        .half(0, 1)
        .half(4, 2)
        .word(8, INSNS)
        .word(16, GPL);
    for caller in &CALLERS {
        let mut run = Run::new(caller);
        let what = format!("{} loads", caller.name);
        alone_and_in_pairs(lines, &what, &LOAD_FAULTS, |faults| {
            let silent = run.bpf(PROG_LOAD, &with(&program, 44, faults));
            // The same with a log, where the two do not say otherwise.
            let logged = with(&program, 44, faults);
            let own = faults.iter().any(|f| f.1.iter().any(|(at, _)| *at == 32));
            let said = if own {
                String::new()
            } else {
                let logged = logged.half(24, 1).half(28, TEXT_SIZE).word(32, TEXT);
                run.m
                    .write(GuestAddr(TEXT), &[0xee; TEXT_SIZE as usize])
                    .unwrap();
                assert_eq!(run.bpf(PROG_LOAD, &logged), silent);
                let mut text = [0; TEXT_SIZE as usize];
                run.m.read(GuestAddr(TEXT), &mut text).unwrap();
                let end = text.iter().position(|&b| b == 0).unwrap_or(0);
                let text = std::str::from_utf8(&text[..end]).unwrap().to_owned();
                // The first line is the reason, if there is one before the
                // numbers.
                let reason = text.lines().next().unwrap_or("");
                let counts = reason.starts_with("processed ");
                if counts { "" } else { reason }.to_owned()
            };
            format!("{silent} {said}").trim_end().to_owned()
        });
    }
}

fn creates(lines: &mut String) {
    for caller in &CALLERS {
        let mut run = Run::new(caller);
        let mut each = |name: &str, attr: &Attr, faults: &'static [Fault]| {
            let what = format!("{} makes {name}", caller.name);
            alone_and_in_pairs(lines, &what, faults, |faults| {
                let attr = with(attr, 16, faults);
                let r = bpf_common(
                    &mut run.k,
                    &mut run.t,
                    &run.m,
                    MAP_CREATE,
                    &attr,
                    (1, 80, 20),
                );
                let given = run.named(r);
                let (said, _) = common_log(&run.m);
                format!("{given} {said}").trim_end().to_owned()
            });
        };
        for kind in [KINDS[0], KINDS[1]] {
            each(kind.0, &of(kind), &CREATE_FAULTS);
        }
        for kind in [KINDS[4], KINDS[5]] {
            each(kind.0, &of(kind), &INNER_FAULTS);
        }
    }
}

/// What each number gives, a run of them with the same answer as one.
fn runs(given: impl Iterator<Item = (u32, String)>) -> String {
    let mut runs: Vec<(u32, u32, String)> = Vec::new();
    for (value, given) in given {
        match runs.last_mut() {
            Some((_, last, same)) if *same == given => *last = value,
            _ => runs.push((value, value, given)),
        }
    }
    runs.iter()
        .fold(String::new(), |mut shown, (from, to, given)| {
            if from == to {
                write!(shown, " {from}={given}").unwrap();
            } else {
                write!(shown, " {from}..{to}={given}").unwrap();
            }
            shown
        })
}

/// Sizes at their bounds, and flags two at a time, for a map of each kind.
fn kinds(lines: &mut String) {
    // Every size near the most one allocation of the kernel takes, 4 MiB:
    // each kind has a limit of its own there.
    let near: Vec<u32> = ((1 << 22) - 400..(1 << 22) + 3).collect();
    let small: Vec<u32> = (0..10).chain(250..270).collect();
    let ends = [around(1 << 31).to_vec(), vec![!0 - 1, !0]].concat();
    // All of a queue's elements, of 8 bytes, are counted in 32 bits.
    let queue = around(u32::MAX / 8).to_vec();
    let sizes = [
        ("key_size", 4, [&small[..], &near, &ends].concat()),
        ("value_size", 8, [&small[..], &near, &ends].concat()),
        ("max_entries", 12, [&small[..10], &queue, &ends].concat()),
        ("map_extra", 64, (0..20).chain(ends.clone()).collect()),
    ];
    let flags: Vec<u32> = (0..20).map(|bit| 1 << bit).collect();
    let mut root = Vec::new();
    for caller in &CALLERS {
        let mut run = Run::new(caller);
        let mut said = Vec::new();
        for kind in KINDS {
            for (field, at, values) in &sizes {
                let given = values.iter().map(|value| {
                    let given = run.bpf(MAP_CREATE, &of(kind).half(*at, *value));
                    (*value, given)
                });
                said.push(format!("{} {field}:{}", kind.0, runs(given)));
            }
            for (i, one) in flags.iter().enumerate() {
                let given = flags[i..].iter().map(|two| {
                    let both = kind.4 | one | two;
                    (*two, run.bpf(MAP_CREATE, &of(kind).half(16, both)))
                });
                said.push(format!("{} flags {one} and{}", kind.0, runs(given)));
            }
            let given = run.bpf(MAP_CREATE, &of(kind).half(16, 0));
            said.push(format!("{} no flags: {given}", kind.0));
        }
        // The others' lines only where they are not root's.
        for line in said.iter().filter(|line| !root.contains(*line)) {
            writeln!(lines, "{} {line}", caller.name).unwrap();
        }
        if root.is_empty() {
            root = said;
        }
    }
}

#[test]
fn maps_and_programs_are_made_as_they_were() {
    let mut lines = String::new();
    loads(&mut lines);
    creates(&mut lines);
    kinds(&mut lines);
    if std::env::var_os("PALUDARIUM_BLESS").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/bpf_tests/making.txt");
        std::fs::write(path, &lines).unwrap();
        return;
    }
    let pinned = include_str!("making.txt");
    for (was, is) in pinned.lines().zip(lines.lines()) {
        assert_eq!(is, was);
    }
    assert_eq!(lines.lines().count(), pinned.lines().count());
}
