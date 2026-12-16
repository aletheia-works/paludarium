//! What the batch commands do, pinned in `batches.txt`: each on a map of
//! each kind, with nothing wrong and with each thing that can go wrong at a
//! place of its own (an element whose key or value cannot be read, or only
//! in part; a count that cannot be written; a start, flags or an element
//! the map refuses), and two of them at once. A line has what a program
//! sees afterwards: the errno, the count, `out_batch`, the keys and the
//! values given back, and what the map holds if that is something else.
//!
//! The lines say that a change to the code changes nothing a program sees,
//! not that Linux does the same: `bpf.c`'s `case_batch` is compared with it.
//!
//! `PALUDARIUM_BLESS=1 cargo test -p paludarium-kernel bpf_tests::batches`
//! writes the file anew.
use std::fmt::Write as _;

use super::*;

/// Pages with none mapped after them, so that a buffer may end anywhere:
/// the keys, the values, `out_batch`, `in_batch` and a `union bpf_attr`.
const KEYS_PAGE: u64 = 0x70_0000;
const VALUES_PAGE: u64 = 0x71_0000;
const OUT_PAGE: u64 = 0x72_0000;
const IN_PAGE: u64 = 0x73_0000;
const ATTR_PAGE: u64 = 0x74_0000;
/// What a buffer holds before the command writes it.
const UNTOUCHED: u8 = 0xee;
/// The elements a buffer has room for unless it is cut short.
const ROOM: usize = 8;
/// The keys an update or a delete names, in this order. A map holds 0 to 3
/// and has room for five, an array for four.
const NAMED: [u32; ROOM] = [3, 1, 0, 2, 5, 6, 7, 8];

#[derive(Clone, Copy)]
struct Kind {
    name: &'static str,
    number: u32,
    key: usize,
    value: usize,
    entries: u32,
    flags: u32,
}

const fn kind(name: &'static str, number: u32, value: usize, entries: u32) -> Kind {
    Kind {
        name,
        number,
        key: 4,
        value,
        entries,
        flags: 0,
    }
}

const KINDS: [Kind; 7] = [
    kind("array", ARRAY, 8, 4),
    kind("hash", HASH, 8, 5),
    kind("lru", LRU_HASH, 8, 5),
    Kind {
        key: 8,
        flags: F_NO_PREALLOC,
        ..kind("trie", LPM_TRIE, 8, 5)
    },
    kind("array of maps", ARRAY_OF_MAPS, 4, 4),
    kind("hash of maps", HASH_OF_MAPS, 4, 5),
    Kind {
        key: 0,
        ..kind("queue", QUEUE, 8, 5)
    },
];

impl Kind {
    fn of_maps(&self) -> bool {
        matches!(self.number, ARRAY_OF_MAPS | HASH_OF_MAPS)
    }
    /// The key of number `n`: a trie's is an address of its own.
    fn key(&self, n: u32) -> Vec<u8> {
        match self.key {
            0 => Vec::new(),
            4 => n.to_le_bytes().to_vec(),
            _ => [32u32.to_le_bytes(), [10, 0, 0, n as u8]].concat(),
        }
    }
}

const COMMANDS: [(&str, u64); 4] = [
    ("update", MAP_UPDATE_BATCH),
    ("delete", MAP_DELETE_BATCH),
    ("lookup", MAP_LOOKUP_BATCH),
    ("lookup and delete", MAP_LOOKUP_AND_DELETE_BATCH),
];

/// One call, and what is wrong with it.
#[derive(Clone)]
struct Call {
    what: String,
    count: u32,
    /// The elements, in halves, that the keys' and the values' buffers have
    /// memory for.
    keys: usize,
    values: usize,
    /// The bytes of `out_batch` and of `in_batch` that have memory; no
    /// `in_batch` is a null pointer.
    out: usize,
    start: Option<(u32, usize)>,
    /// Whether the count cannot be written.
    sealed: bool,
    element_flags: u64,
    flags: u64,
    /// The key and the value to have in place of those at 2.
    odd_key: Option<Vec<u8>>,
    odd_value: Option<u32>,
    /// How the descriptor the command names may be used.
    access: Access,
}

#[derive(Clone, Copy, PartialEq)]
enum Access {
    Whole,
    ReadOnly,
    WriteOnly,
    /// Whole, of a map that is frozen.
    Frozen,
}

fn plain(count: u32) -> Call {
    Call {
        what: format!("{count}"),
        count,
        keys: 2 * ROOM,
        values: 2 * ROOM,
        out: 8,
        start: None,
        sealed: false,
        element_flags: 0,
        flags: 0,
        odd_key: None,
        odd_value: None,
        access: Access::Whole,
    }
}

/// The calls by a descriptor that may not do everything, of none too, and
/// with flags no command takes, which only a command that may go on finds.
fn limited() -> impl Iterator<Item = Call> {
    let limits = [
        ("read-only", Access::ReadOnly),
        ("write-only", Access::WriteOnly),
        ("frozen", Access::Frozen),
    ];
    limits.into_iter().flat_map(|(what, access)| {
        [(4, 0), (0, 0), (4, 1)].map(|(count, flags)| Call {
            what: format!("{count} {what}, flags {flags}"),
            access,
            flags,
            ..plain(count)
        })
    })
}

/// The calls of `command` on a map of `kind`: a queue, which takes no batch,
/// has a few, and what a command has no use for is in no more than one.
fn calls(kind: &Kind, command: u64) -> Vec<Call> {
    let mut calls: Vec<Call> = [0, 1, 3, 4, 5, 6].map(plain).into();
    let reads = matches!(command, MAP_LOOKUP_BATCH | MAP_LOOKUP_AND_DELETE_BATCH);
    let mut add = |what: &str, change: &dyn Fn(&mut Call)| {
        let mut call = plain(4);
        change(&mut call);
        call.what = what.into();
        calls.push(call);
    };
    for (what, halves) in [("no", 0), ("half a", 1), ("two", 4), ("two and a half", 5)] {
        add(&format!("{what} keys"), &|c| c.keys = halves);
        if command != MAP_DELETE_BATCH {
            add(&format!("{what} values"), &|c| c.values = halves);
        }
    }
    add("one key, two values", &|c| (c.keys, c.values) = (2, 4));
    add("two keys, one value", &|c| (c.keys, c.values) = (4, 2));
    add("one key and one value", &|c| (c.keys, c.values) = (2, 2));
    let outs: &[usize] = if reads { &[0, 2, 4] } else { &[0] };
    for &out in outs {
        add(&format!("{out} bytes of out_batch"), &|c| c.out = out);
        add(&format!("{out} bytes of out_batch, two keys"), &|c| {
            (c.out, c.keys) = (out, 4);
        });
    }
    let starts: &[u32] = if reads {
        &[0, 1, 2, 3, 4, 5, 7, 8, 99]
    } else {
        &[1]
    };
    for &start in starts {
        add(&format!("from {start}"), &|c| c.start = Some((start, 8)));
        add(&format!("one from {start}"), &|c| {
            (c.count, c.start) = (1, Some((start, 8)));
        });
    }
    for bytes in [0, 2] {
        add(&format!("{bytes} bytes of in_batch"), &|c| {
            c.start = Some((1, bytes));
        });
    }
    add("none from what cannot be read", &|c| {
        (c.count, c.start) = (0, Some((1, 0)));
    });
    add("count sealed", &|c| c.sealed = true);
    add("none, count sealed", &|c| (c.count, c.sealed) = (0, true));
    add("count sealed, no keys, no in_batch", &|c| {
        (c.sealed, c.keys, c.start) = (true, 0, Some((1, 0)));
    });
    for flag in [NOEXIST, EXIST, 3, 4, 8, 16, 1 << 32, 1 << 63] {
        add(&format!("element flags {flag:#x}"), &|c| {
            c.element_flags = flag;
        });
        add(&format!("none, element flags {flag:#x}"), &|c| {
            (c.count, c.element_flags) = (0, flag);
        });
    }
    add("flags", &|c| c.flags = 1);
    add("none, flags", &|c| (c.count, c.flags) = (0, 1));
    add("flags, count sealed", &|c| (c.flags, c.sealed) = (1, true));
    if kind.number == QUEUE {
        calls.truncate(4);
    }
    if reads || kind.number == QUEUE {
        return calls;
    }
    let mut add = |what: &str, change: &dyn Fn(&mut Call)| {
        let mut call = plain(4);
        change(&mut call);
        call.what = what.into();
        calls.push(call);
    };
    add("a key of none at 2", &|c| {
        c.odd_key = Some(match kind.number {
            // A prefix longer than an address.
            LPM_TRIE => [40u32.to_le_bytes(), [10, 0, 0, 9]].concat(),
            _ => kind.key(9),
        });
    });
    add("an absent key at 2, no third value", &|c| {
        (c.odd_key, c.values) = (Some(kind.key(9)), 4);
    });
    if kind.of_maps() {
        add("no map's descriptor at 2", &|c| {
            c.odd_value = Some(NO_FD as u32);
        });
    }
    calls
}

/// The errors a batch gives, by name.
fn named(result: u64) -> String {
    let known = [
        (Errno::EPERM, "EPERM"),
        (Errno::ENOENT, "ENOENT"),
        (E2BIG, "E2BIG"),
        (Errno::EBADF, "EBADF"),
        (Errno::EFAULT, "EFAULT"),
        (EEXIST, "EEXIST"),
        (Errno::EINVAL, "EINVAL"),
        (Errno::ENOSPC, "ENOSPC"),
        (ENOTSUPP, "ENOTSUPP"),
    ];
    let name = known.iter().find(|(e, _)| errno(*e) == result);
    name.map_or_else(|| format!("{}", result as i64), |(_, name)| (*name).into())
}

/// Elements of `size` bytes as numbers, to the last one written: `-` for one
/// left as it was, its bytes for one written in part.
fn elements(bytes: &[u8], size: usize) -> String {
    let mut shown: Vec<String> = bytes
        .chunks(size)
        .map(|e| {
            let left = e.iter().filter(|&&b| b == UNTOUCHED).count();
            match e.try_into().map(u32::from_le_bytes) {
                _ if left == e.len() => "-".into(),
                _ if left > 0 || e.len() < size => format!("{e:02x?}").replace(", ", ""),
                Ok(n) => n.to_string(),
                // A value's number, or a trie's prefix and address.
                Err(_) => match e.try_into().map(u64::from_le_bytes) {
                    Ok(n) if n >> 32 == 0 => n.to_string(),
                    _ => format!("/{}.{}", e[0], e[7]),
                },
            }
        })
        .collect();
    while shown.last().is_some_and(|e| e == "-") {
        shown.pop();
    }
    shown.join(" ")
}

/// Where `len` bytes before the end of `page` start.
fn before_end(page: u64, len: usize) -> u64 {
    page + PAGE_SIZE - len as u64
}

/// The whole of `page`'s end that a buffer of `len` bytes has.
fn tail(m: &AddressSpace, page: u64, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    m.read(GuestAddr(before_end(page, len)), &mut bytes)
        .unwrap();
    bytes
}

/// What the map of `fd` holds, in the order of its next keys.
fn contents(k: &mut Kernel, t: &mut Thread, m: &AddressSpace, fd: u64, kind: &Kind) -> String {
    let mut shown = String::new();
    if kind.key == 0 {
        return shown;
    }
    for key in keys(k, t, m, fd, kind.key).0 {
        m.write(GuestAddr(VALUE), &[UNTOUCHED; 8]).unwrap();
        m.write(GuestAddr(KEY), &key).unwrap();
        let find = Attr::default()
            .half(0, fd as u32)
            .word(8, KEY)
            .word(16, VALUE);
        let r = bpf(k, t, m, MAP_LOOKUP_ELEM, &find);
        let mut value = vec![0; kind.value];
        m.read(GuestAddr(VALUE), &mut value).unwrap();
        let value = if r == 0 {
            elements(&value, kind.value)
        } else {
            named(r)
        };
        write!(shown, " {}={value}", elements(&key, kind.key)).unwrap();
    }
    shown
}

/// The line of one call of `command` on a new map of `kind`.
fn line(kind: &Kind, command: u64, call: &Call) -> String {
    let (mut k, mut t, m) = on(Arc::new(Cpus(1)));
    for page in [KEYS_PAGE, VALUES_PAGE, OUT_PAGE, IN_PAGE, ATTR_PAGE] {
        let map = [page, PAGE_SIZE, 3, 0x32, !0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, MMAP, map), page);
        m.write(GuestAddr(page), &[UNTOUCHED; PAGE_SIZE as usize])
            .unwrap();
    }
    // Two maps a map of maps may hold, which have the IDs 1 and 2: it holds
    // the first, and an update is of the second.
    let inner = [0; 2].map(|_| make(&mut k, &mut t, &m, map(ARRAY, 4, 8, 1, 0)));
    let template = if kind.of_maps() { inner[0] as u32 } else { 0 };
    let attr = map(
        kind.number,
        kind.key as u32,
        kind.value as u32,
        kind.entries,
        kind.flags,
    );
    let fd = make(&mut k, &mut t, &m, attr.half(20, template));
    let value = |n: u32, old: bool| -> Vec<u8> {
        if kind.of_maps() {
            (inner[usize::from(!old)] as u32).to_le_bytes().to_vec()
        } else {
            (u64::from(n) + if old { 100 } else { 200 })
                .to_le_bytes()
                .to_vec()
        }
    };
    for n in 0..4 {
        // An array of maps has indexes that hold none, the last one too.
        if kind.number == ARRAY_OF_MAPS && n % 2 == 1 {
            continue;
        }
        let (key, value) = (kind.key(n), value(n, true));
        let key = (kind.key != 0).then_some(&key[..]);
        let r = elem(&mut k, &mut t, &m, MAP_UPDATE_ELEM, fd, key, Some(&value));
        assert_eq!(r, 0);
    }

    let before = contents(&mut k, &mut t, &m, fd, kind);
    let again = |flags| {
        // The inner maps have the IDs 1 and 2.
        Attr::default().half(0, 3).half(8, flags)
    };
    let used = match call.access {
        Access::Whole => fd,
        Access::ReadOnly => bpf(&mut k, &mut t, &m, MAP_GET_FD_BY_ID, &again(F_RDONLY)),
        Access::WriteOnly => bpf(&mut k, &mut t, &m, MAP_GET_FD_BY_ID, &again(F_WRONLY)),
        Access::Frozen => {
            let map = Attr::default().half(0, fd as u32);
            assert_eq!(bpf(&mut k, &mut t, &m, MAP_FREEZE, &map), 0);
            fd
        }
    };
    assert!((used as i64) > 0);

    let (keys_len, values_len) = (call.keys * kind.key / 2, call.values * kind.value / 2);
    let writes = matches!(command, MAP_UPDATE_BATCH | MAP_DELETE_BATCH);
    if writes {
        let (mut keys, mut values): (Vec<_>, Vec<_>) = NAMED
            .iter()
            .map(|&n| (kind.key(n), value(n, false)))
            .unzip();
        if let Some(key) = &call.odd_key {
            keys[2].clone_from(key);
        }
        if let (Some(odd), true) = (call.odd_value, kind.of_maps()) {
            values[2] = odd.to_le_bytes().to_vec();
        }
        for (page, bytes, len) in [
            (KEYS_PAGE, keys.concat(), keys_len),
            (VALUES_PAGE, values.concat(), values_len),
        ] {
            m.write(GuestAddr(before_end(page, len)), &bytes[..len])
                .unwrap();
        }
    }
    let start = call.start.map_or(0, |(n, len)| {
        // A hash starts at a number, the others after a key.
        let mut bytes = match kind.number {
            LPM_TRIE => kind.key(n),
            _ => n.to_le_bytes().to_vec(),
        };
        bytes.resize(8, UNTOUCHED);
        let at = before_end(IN_PAGE, len);
        m.write(GuestAddr(at), &bytes[..len]).unwrap();
        at
    });
    let attr = Attr::default()
        .word(0, start)
        .word(8, before_end(OUT_PAGE, call.out))
        .word(16, before_end(KEYS_PAGE, keys_len))
        .word(24, before_end(VALUES_PAGE, values_len))
        .half(32, call.count)
        .half(36, used as u32)
        .word(40, call.element_flags)
        .word(48, call.flags);
    m.write(GuestAddr(ATTR_PAGE), &attr.union()).unwrap();
    if call.sealed {
        let seal = [ATTR_PAGE, PAGE_SIZE, PROT_READ, 0, 0, 0];
        assert_eq!(syscall(&mut k, &mut t, &m, MPROTECT, seal), 0);
    }
    let result = syscall(&mut k, &mut t, &m, BPF, [command, ATTR_PAGE, 168, 0, 0, 0]);

    let mut count = [0; 4];
    m.read(GuestAddr(ATTR_PAGE + 32), &mut count).unwrap();
    let mut line = format!("{}, count {}", named(result), u32::from_le_bytes(count));
    let out = tail(&m, OUT_PAGE, call.out);
    let given = if writes {
        // What it only reads is as it was.
        Vec::new()
    } else {
        vec![
            ("keys", tail(&m, KEYS_PAGE, keys_len), kind.key),
            ("values", tail(&m, VALUES_PAGE, values_len), kind.value),
        ]
    };
    // A trie's `out_batch` is a key, the others' 4 bytes.
    let size = kind.key.max(4);
    for (what, bytes, size) in [("out", out, size)].into_iter().chain(given) {
        let shown = elements(&bytes, size.max(1));
        if !shown.is_empty() {
            write!(line, ", {what} {shown}").unwrap();
        }
    }
    let after = contents(&mut k, &mut t, &m, fd, kind);
    if after != before {
        write!(line, ", holds{after}").unwrap();
    }
    line
}

#[test]
fn a_batch_does_what_it_did() {
    let mut lines = String::new();
    for kind in &KINDS {
        for (name, command) in COMMANDS {
            for call in calls(kind, command).into_iter().chain(limited()) {
                let line = line(kind, command, &call);
                writeln!(lines, "{} {name}, {}: {line}", kind.name, call.what).unwrap();
            }
        }
    }
    if std::env::var_os("PALUDARIUM_BLESS").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/bpf_tests/batches.txt");
        std::fs::write(path, &lines).unwrap();
        return;
    }
    let pinned = include_str!("batches.txt");
    for (was, is) in pinned.lines().zip(lines.lines()) {
        assert_eq!(is, was);
    }
    assert_eq!(lines.lines().count(), pinned.lines().count());
}
