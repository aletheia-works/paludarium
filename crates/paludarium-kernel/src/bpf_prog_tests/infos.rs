//! What `BPF_OBJ_GET_INFO_BY_FD` tells of a program and of a map, pinned in
//! `infos.txt`: the result, the length it gives back and every word it
//! changes, for each length, for each word of the caller's structure set to
//! something, and for each two things that can be wrong, so that a line
//! says which of them a program is told and what was written before it.
//!
//! The lines say that a change to the code changes nothing a program sees,
//! not that Linux does the same: the guests' cases are compared with it.
//!
//! `PALUDARIUM_BLESS=1 cargo test -p paludarium-kernel bpf_prog_tests::infos`
//! writes the file anew.
use std::fmt::Write as _;

use super::*;

const MAP_FREEZE: u64 = 22;
const PROG_BIND_MAP: u64 = 35;
const INFO_BY_FD: u64 = 15;
/// A page the kernel may write, and the one after it, which it may not
/// while it answers.
const WRITABLE: u64 = DATA + 0x20000;
const SHUT: u64 = WRITABLE + PAGE_SIZE;
/// What the structure's pointers point at, of `THERE` bytes.
const THERE_AT: u64 = WRITABLE;
const THERE: usize = 64;
const STRUCTURE: u64 = WRITABLE + 0x200;
/// An address no mapping covers.
const UNMAPPED: u64 = 0x10;
/// The bytes around the pointers' targets before the call.
const UNTOLD: [u8; THERE + 16] = [0xee; THERE + 16];
/// More than either structure has.
const SPAN: usize = 248;

/// Numbers to put in the structure: where, each, and how long.
type Words = Vec<(usize, u64, usize)>;

/// What is asked about, with the size of its structure and what a caller
/// who wants all of it puts there.
struct About {
    name: &'static str,
    fd: i64,
    size: u32,
    wants: Words,
    /// What can be wrong with the structure: a name, and the words to put.
    wrong: Vec<(&'static str, Words)>,
}

#[derive(Clone)]
struct Ask {
    info: Vec<u8>,
    len: u32,
    at: u64,
    /// The `union bpf_attr` is where the kernel may not write.
    attr: u64,
}

fn set(info: &mut [u8], words: &[(usize, u64, usize)]) {
    for &(at, value, size) in words {
        info[at..at + size].copy_from_slice(&value.to_le_bytes()[..size]);
    }
}

impl About {
    /// The structure of a caller who wants all of it, whose other bytes
    /// are `rest`, at a length that takes it whole.
    fn ask(&self, rest: u8) -> Ask {
        let mut info = vec![rest; SPAN];
        // What must be right whatever the rest is: the record sizes, unless
        // no record is asked for, and what a map's hash goes to.
        match (self.size, rest) {
            (232, 0) => {}
            (232, _) => set(&mut info, &[(132, 8, 4), (172, 16, 4), (176, 8, 4)]),
            _ => set(&mut info, &[(88, 0, 8), (96, 0, 8)]),
        }
        // What Linux has nothing for.
        info[self.size as usize - 4..].fill(0);
        set(&mut info, &self.wants);
        Ask {
            info,
            len: self.size,
            at: STRUCTURE,
            attr: ATTR,
        }
    }
}

/// What came of it: the result and the length, and the bytes there are now.
#[derive(Clone, PartialEq)]
struct Told {
    said: String,
    info: Vec<u8>,
    there: Vec<u8>,
}

fn told(e: &mut Env, fd: i64, ask: &Ask) -> Told {
    e.m.protect_shared(GuestAddr(SHUT), PAGE_SIZE, Prot::READ_WRITE)
        .unwrap();
    e.put(THERE_AT, &[0xee; THERE]);
    e.put(SHUT - 16, &[0xee; 32]);
    e.put(ask.at, &ask.info);
    let mut attr = [0u8; 16];
    set(
        &mut attr,
        &[(0, fd as u64, 4), (4, ask.len.into(), 4), (8, ask.at, 8)],
    );
    e.put(ask.attr, &attr);
    e.m.protect_shared(GuestAddr(SHUT), PAGE_SIZE, Prot::READ)
        .unwrap();
    let r = e.call(BPF, [INFO_BY_FD, ask.attr, 16, 0, 0, 0]);
    let mut there = e.get(THERE_AT, THERE);
    // Where the structure is not at the page's end, what else is.
    there.extend(if ask.at == STRUCTURE {
        e.get(SHUT - 16, 16)
    } else {
        vec![0xee; 16]
    });
    Told {
        said: format!("{r} {}", e.word(ask.attr + 4)),
        info: e.get(ask.at, SPAN),
        there,
    }
}

/// The words of `is` that are not `was`'s, as `offset=bytes`.
fn changes(was: &[u8], is: &[u8]) -> String {
    let mut line = String::new();
    for (i, (was, is)) in was.chunks(4).zip(is.chunks(4)).enumerate() {
        if was != is {
            write!(line, " {}=", i * 4).unwrap();
            is.iter().for_each(|b| write!(line, "{b:02x}").unwrap());
        }
    }
    line
}

impl Told {
    /// What an error changed, or what else is not as `usual` has it.
    fn line(&self, ask: &Ask, usual: &Told) -> String {
        let (info, there): (&[u8], &[u8]) = match self.said.starts_with('-') {
            true => (&ask.info, &UNTOLD),
            false => (&usual.info, &usual.there),
        };
        let mut line = format!("{}:{}", self.said, changes(info, &self.info));
        let there = changes(there, &self.there);
        if !there.is_empty() {
            write!(line, " there{there}").unwrap();
        }
        line
    }
}

/// The objects: a program with a name and three maps, one of them bound to
/// it later; one without either, whose license is not the GPL, of a user;
/// a hash; a bloom filter with a name; an array; and one frozen.
fn objects(e: &mut Env, host: &paludarium_host::testing::RecordingHost) -> Vec<About> {
    let boot = paludarium_host::ClockId::Boottime;
    let hash = e.map(1, 4, 8, 7, 1);
    let array = e.map(2, 4, 5, 3, 0);
    let frozen = e.map(2, 4, 5, 3, 0);
    let mut attr = [0u8; 4];
    set(&mut attr, &[(0, frozen as u64, 4)]);
    e.put(ATTR, &attr);
    assert_eq!(e.call(BPF, [MAP_FREEZE, ATTR, 4, 0, 0, 0]), 0);
    // One value, three hash functions (map_extra) and a name.
    let mut bloom = [0u8; 128];
    set(&mut bloom, &[(0, 30, 4), (8, 8, 4), (12, 1, 4), (64, 3, 8)]);
    bloom[28..33].copy_from_slice(b"bloom");
    e.put(ATTR, &bloom);
    let bloom = e.call(BPF, [0, ATTR, 128, 0, 0, 0]);
    let load = |fd: i64, dst| [i(0x18, dst, 1, 0, fd as i32), i(0, 0, 0, 0, 0)];
    let insns = [load(array, 1), load(hash, 2), [mov(0, 0), exit()]].concat();
    let mut named = ProgAttr::new(6);
    named.prog_name[..5].copy_from_slice(b"named");
    host.set_clock(boot, 5_000_000_100);
    let full = e.load_with(&insns, &named);
    let mut bind = [0u8; 12];
    set(&mut bind, &[(0, full as u64, 4), (4, frozen as u64, 4)]);
    e.put(ATTR, &bind);
    assert_eq!(e.call(BPF, [PROG_BIND_MAP, ATTR, 12, 0, 0, 0]), 0);
    let mut plain = ProgAttr::new(2);
    plain.license = MIT;
    host.set_clock(boot, 1 << 40);
    e.t.state.credentials.uid = 1000;
    let bare = e.load_with(&[mov(0, 1), exit()], &plain);
    e.t.state.credentials.uid = 0;
    for fd in [hash, array, frozen, bloom, full, bare] {
        assert!(fd >= 0, "{fd}");
    }

    let program = |name, fd| About {
        name,
        fd,
        size: 232,
        wants: vec![
            (52, 4, 4),
            (56, THERE_AT, 8),
            (180, 1, 4),
            (184, THERE_AT + 32, 8),
        ],
        wrong: vec![
            ("end", vec![(228, 1 << 24, 4)]),
            ("maps cut", vec![(56, SHUT - 6, 8)]),
            ("maps", vec![(56, UNMAPPED, 8)]),
            ("maps last", vec![(56, u64::MAX - 3, 8)]),
            ("funcs", vec![(132, 4, 4)]),
            ("lines", vec![(172, 8, 4)]),
            ("jited lines", vec![(176, 16, 4)]),
            ("tags cut", vec![(184, SHUT - 5, 8)]),
            ("tags", vec![(184, UNMAPPED, 8)]),
            ("tags last", vec![(184, u64::MAX - 3, 8)]),
        ],
    };
    let map = |name, fd| About {
        name,
        fd,
        size: 104,
        wants: vec![],
        wrong: vec![
            ("end", vec![(100, 1 << 24, 4)]),
            ("size alone", vec![(96, 32, 4)]),
            ("sha", vec![(88, THERE_AT, 8), (96, 32, 4)]),
            ("sha of none", vec![(88, THERE_AT, 8), (96, 0, 4)]),
            ("sha of 31", vec![(88, THERE_AT, 8), (96, 31, 4)]),
            ("sha cut", vec![(88, SHUT - 10, 8), (96, 32, 4)]),
            ("sha nowhere", vec![(88, UNMAPPED, 8), (96, 32, 4)]),
        ],
    };
    vec![
        program("named program", full),
        program("bare program", bare),
        map("hash", hash),
        map("bloom filter", bloom),
        map("array", array),
        map("frozen array", frozen),
    ]
}

/// One object's lines, for one caller.
fn trace(lines: &mut String, e: &mut Env, about: &About) {
    for rest in [0, 0x5a] {
        let ask = about.ask(rest);
        let untold = Told {
            said: String::new(),
            info: ask.info.clone(),
            there: UNTOLD.to_vec(),
        };
        let line = told(e, about.fd, &ask).line(&ask, &untold);
        writeln!(lines, "rest {rest:#x} {line}").unwrap();
    }
    let base = about.ask(0);
    let usual = told(e, about.fd, &base);
    // From here on a line has what is not as the first one says, and there
    // is none where all of it is; that of an error has what it changed.
    let mut tell = |name: &str, ask: &Ask| {
        let is = told(e, about.fd, ask);
        if is != usual {
            writeln!(lines, "{name} {}", is.line(ask, &usual)).unwrap();
        }
    };
    // A word is something else: each bit that may matter to the kernel.
    for at in (0..SPAN).step_by(4) {
        for value in [1, 8, 16, u32::MAX] {
            let mut ask = base.clone();
            ask.len = SPAN as u32;
            set(&mut ask.info, &[(at, value.into(), 4)]);
            tell(&format!("{at}={value:#x}"), &ask);
        }
    }
    // Two things are wrong, the last two with the memory around it.
    let around = ["cut", "fixed"];
    let names: Vec<&str> = about.wrong.iter().map(|w| w.0).chain(around).collect();
    for (i, one) in names.iter().enumerate() {
        for two in &names[i..] {
            let mut ask = base.clone();
            for name in [one, two] {
                match *name {
                    "cut" => ask.at = SHUT - 50,
                    "fixed" => ask.attr = SHUT + 0x800,
                    _ => {
                        let wrong = about.wrong.iter().find(|w| w.0 == *name).unwrap();
                        set(&mut ask.info, &wrong.1);
                    }
                }
            }
            tell(&format!("{one}, {two}"), &ask);
        }
    }
}

/// Each length, where what comes of it is not what the whole gives as far as
/// that, and a page, which is the most a length may be.
fn lengths(lines: &mut String, e: &mut Env, about: &About) {
    let mut asks = vec![("0x0", about.ask(0)), ("0x5a", about.ask(0x5a))];
    if let Some((name, words)) = about.wrong.iter().find(|w| w.0 == "sha") {
        let mut ask = about.ask(0);
        set(&mut ask.info, words);
        asks.push((name, ask));
    }
    for (name, mut ask) in asks {
        let whole = told(e, about.fd, &ask);
        // The lengths of which the same line is true, and that line.
        let mut runs: Vec<(u32, u32, String)> = vec![];
        for len in (0..=SPAN as u32).chain([4096, 4097, u32::MAX]) {
            ask.len = len;
            let is = told(e, about.fd, &ask);
            let taken = len.min(about.size) as usize;
            let mut cut = whole.info[..taken].to_vec();
            cut.extend(&ask.info[taken..]);
            let plain = Told {
                said: format!("0 {taken}"),
                info: cut,
                there: whole.there.clone(),
            };
            if is == plain {
                continue;
            }
            let line = is.line(&ask, &plain);
            // The length it gives back is the one asked for, as far as the
            // structure goes, or is not written.
            let line = line.replacen(&format!(" {taken}:"), " taken:", 1);
            let line = line.replacen(&format!(" {len}:"), " asked:", 1);
            match runs.last_mut() {
                Some((_, last, same)) if *last + 1 == len && *same == line => *last = len,
                _ => runs.push((len, len, line)),
            }
        }
        for (from, to, line) in runs {
            writeln!(lines, "{from} to {to} of {name} {line}").unwrap();
        }
    }
}

#[test]
fn what_is_told_of_programs_and_maps_is_what_it_was() {
    let mut lines = String::new();
    for caller in ["root", "nobody", "another namespace's root"] {
        let host = Arc::new(paludarium_host::testing::RecordingHost::new());
        let mut e = Env::on(host.clone());
        let objects = objects(&mut e, &host);
        match caller {
            "root" => {}
            "nobody" => e.t.state.credentials.effective = 0,
            // CLONE_NEWUSER, which maps no one.
            _ => assert_eq!(e.call(272, [0x1000_0000, 0, 0, 0, 0, 0]), 0),
        }
        for about in &objects {
            writeln!(lines, "{}, to {caller}", about.name).unwrap();
            trace(&mut lines, &mut e, about);
            lengths(&mut lines, &mut e, about);
        }
    }
    if std::env::var_os("PALUDARIUM_BLESS").is_some() {
        std::fs::write("src/bpf_prog_tests/infos.txt", &lines).unwrap();
        return;
    }
    let pinned = include_str!("infos.txt");
    for (was, is) in pinned.lines().zip(lines.lines()) {
        assert_eq!(is, was);
    }
    assert_eq!(lines.lines().count(), pinned.lines().count());
}
