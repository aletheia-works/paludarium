//! `prog_btf_fd` and `func_info` of `BPF_PROG_LOAD`. What each load answers
//! and what its log says are Linux master's own, from
//! `tests/guests/processes/bpf-prog-btf.c`; the unit tests have a row of each
//! kind, and what Linux takes and is refused here.
use super::*;

const BTF_LOAD: u64 = 18;
const BTF_GET_FD_BY_ID: u64 = 19;
const INFO_BY_FD: u64 = 15;
/// The BTF, and the records of functions.
const TYPES: u64 = DATA + 0x30000;
const RECORDS: u64 = DATA + 0x31000;
/// The ends of the memory, past which nothing can be read.
const END: u64 = DATA + SIZE;

const MAIN: u32 = 3;
const SUB: u32 = 4;
const GLOBAL_SUB: u32 = 5;

/// `int main_prog(void)`, a static `int sub(void)` and a global one.
fn btf() -> Vec<u8> {
    let strings = b"\0int\0main_prog\0sub\0";
    let types = [
        &[1, 1 << 24, 4, 0x0100_0020][..],
        &[0, 13 << 24, 1],
        &[5, 12 << 24, 2],
        &[15, 12 << 24, 2],
        &[15, 12 << 24 | 1, 2],
    ]
    .concat();
    let len = types.len() as u32 * 4;
    let header = [0x0001_eb9f, 24, 0, len, len, strings.len() as u32];
    let words = header.into_iter().chain(types);
    let mut bytes: Vec<u8> = words.flat_map(u32::to_le_bytes).collect();
    bytes.extend_from_slice(strings);
    bytes
}

fn pseudo(by: i32) -> Insn {
    i(0x85, 0, 1, 0, by)
}

/// A main program that calls one function.
fn two() -> Vec<Insn> {
    vec![pseudo(2), mov(0, 0), exit(), mov(0, 0), exit()]
}

/// A load, right until a test changes it.
struct Load {
    insns: Vec<Insn>,
    btf: i64,
    size: u32,
    count: u32,
    at: u64,
    records: Vec<u32>,
    relocations: u32,
    level: u32,
}

struct Loader {
    e: Env,
    btf: i64,
}

impl Loader {
    fn new() -> Self {
        let mut e = Env::new();
        let bytes = btf();
        e.put(TYPES, &bytes);
        let mut attr = [0; 40];
        attr[..8].copy_from_slice(&TYPES.to_le_bytes());
        attr[16..20].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        e.put(ATTR, &attr);
        let btf = e.call(BPF, [BTF_LOAD, ATTR, 40, 0, 0, 0]);
        assert!(btf >= 0, "{btf}");
        Self { e, btf }
    }

    fn good(&self) -> Load {
        Load {
            insns: two(),
            btf: self.btf,
            size: 8,
            count: 2,
            at: RECORDS,
            records: vec![0, MAIN, 3, SUB],
            relocations: 0,
            level: 1,
        }
    }

    /// The result, and the log up to the statistics.
    fn load(&mut self, load: &Load) -> (i64, String) {
        let e = &mut self.e;
        let p = ProgAttr {
            log_level: load.level,
            ..ProgAttr::logged(load.insns.len() as u32)
        };
        let mut attr = p.bytes();
        let mut put = |at: usize, v: u32| attr[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put(72, load.btf as u32);
        put(76, load.size);
        put(80, load.at as u32);
        put(88, load.count);
        put(116, load.relocations);
        let records: Vec<u8> = load.records.iter().flat_map(|w| w.to_le_bytes()).collect();
        if load.at >= RECORDS && load.at + records.len() as u64 <= END {
            e.put(load.at, &records);
        }
        e.put(INSNS, &load.insns.concat());
        e.put(LOG, &[0; 4096]);
        e.put(ATTR, &attr);
        let r = e.call(BPF, [PROG_LOAD, ATTR, 168, 0, 0, 0]);
        let log = e.get(LOG, 4096);
        let end = log.iter().position(|&b| b == 0).unwrap();
        let log = String::from_utf8(log[..end].to_vec()).unwrap();
        let end = log.find("processed ").unwrap_or(log.len());
        (r, log[..end].to_owned())
    }

    fn refused(&mut self, change: impl FnOnce(&mut Load), errno: i64, line: &str) {
        let mut load = self.good();
        change(&mut load);
        assert_eq!(self.load(&load), (-errno, line.to_owned()));
    }

    /// `bpf_prog_info`, whose records go to `OUT + 256`, `count` at most.
    fn info(&mut self, fd: i64, count: u32) -> (i64, [u32; 3], Vec<u32>) {
        let e = &mut self.e;
        let mut info = [0; 232];
        info[132..136].copy_from_slice(&8u32.to_le_bytes());
        info[136..144].copy_from_slice(&(OUT + 256).to_le_bytes());
        info[144..148].copy_from_slice(&count.to_le_bytes());
        e.put(OUT, &info);
        e.put(OUT + 256, &[0xff; 32]);
        let mut attr = [0; 16];
        attr[..4].copy_from_slice(&(fd as u32).to_le_bytes());
        attr[4..8].copy_from_slice(&232u32.to_le_bytes());
        attr[8..].copy_from_slice(&OUT.to_le_bytes());
        e.put(ATTR, &attr);
        let r = e.call(BPF, [INFO_BY_FD, ATTR, 16, 0, 0, 0]);
        let told = [128, 132, 144].map(|at| e.word(OUT + at));
        let records = (0..8).map(|n| e.word(OUT + 256 + 4 * n));
        (r, told, records.take_while(|&w| w != u32::MAX).collect())
    }
}

#[test]
fn a_btf_is_looked_at_where_something_is_said_with_it() {
    let mut l = Loader::new();
    let mut none = l.good();
    (none.count, none.btf, none.size, none.at) = (0, 999, 3, 1);
    let (fd, _) = l.load(&none);
    assert!(fd >= 0, "{fd}");
    assert_eq!(l.info(fd, 2).1, [0, 8, 0]);
    let null = l.e.open("/dev/null", 0);
    l.refused(|p| p.btf = 999, 9, "");
    l.refused(|p| p.btf = null, 22, "");
    // Before the size of a record and the instructions.
    l.refused(|p| (p.btf, p.size) = (999, 3), 9, "");
    l.refused(|p| (p.btf, p.insns[1][0]) = (999, 0xff), 9, "");
    l.refused(|p| (p.btf, p.count, p.relocations) = (999, 0, 1), 9, "");
}

#[test]
fn a_record_is_checked_in_master_s_order() {
    let mut l = Loader::new();
    for size in [0, 4, 7, 9, 253, 256, 0x8000_0008] {
        let line = format!("invalid func info rec size {size}\n");
        l.refused(|p| p.size = size, 22, &line);
    }
    l.refused(|p| p.count = 1 << 28, 12, "");
    l.refused(|p| p.at = 1, 14, "");
    // The second record is past what can be read.
    l.refused(|p| (p.at, p.records) = (END - 8, vec![0, MAIN]), 14, "");
    let tail = "nonzero tailing record in func info";
    let longer = |p: &mut Load, records: [u32; 6]| (p.size, p.records) = (12, records.to_vec());
    l.refused(|p| longer(p, [1, 0, 9, 3, SUB, 0]), 7, tail);
    l.refused(|p| longer(p, [0, MAIN, 0, 3, SUB, 9]), 7, tail);
    // The first record is wrong and so is the second's tail.
    let first = "nonzero insn_off 1 for the first func info record";
    l.refused(|p| longer(p, [1, 0, 0, 3, SUB, 9]), 22, first);
    assert_eq!(l.e.word(ATTR + 76), 12, "only a tail has the size written");
    l.refused(|p| longer(p, [0, MAIN, 1, 3, SUB, 0]), 7, tail);
    assert_eq!(l.e.word(ATTR + 76), 8);
    let place = "same or smaller insn offset (0) than previous func info record (0)";
    l.refused(|p| (p.records[2], p.records[3]) = (0, 0), 22, place);
    for (id, said) in [(0, "0"), (1, "1"), (2, "2"), (6, "6"), (u32::MAX, "-1")] {
        let line = format!("invalid type id {said} in func info");
        l.refused(|p| p.records[3] = id, 22, &line);
    }
    // Relocations have no line, and come after the functions'.
    l.refused(|p| p.relocations = 1, 22, "");
    l.refused(|p| (p.relocations, p.records[0]) = (1, 1), 22, first);
}

#[test]
fn a_tail_is_looked_at_up_to_a_page_that_is_not_there() {
    let mut l = Loader::new();
    let mut ends = |tail: u32| {
        let mut load = l.good();
        (load.size, load.count, load.at) = (252, 1, END - 12);
        load.records = vec![0, MAIN, tail];
        let refused = l.load(&load);
        (refused, l.e.word(ATTR + 76))
    };
    let line = "nonzero tailing record in func info".to_owned();
    assert_eq!(ends(1), ((-7, line), 8));
    assert_eq!(ends(0), ((-14, String::new()), 252));
    // The same for the attributes and for what an answer goes to.
    let e = &mut l.e;
    for (last, errno) in [(1, -7), (0, -14)] {
        e.put(END - 300, &[0; 300]);
        e.put(END - 1, &[last]);
        assert_eq!(e.call(BPF, [PROG_LOAD, END - 300, 400, 0, 0, 0]), errno);
        let mut attr = [0; 16];
        attr[..4].copy_from_slice(&(l.btf as u32).to_le_bytes());
        attr[4..8].copy_from_slice(&400u32.to_le_bytes());
        attr[8..].copy_from_slice(&(END - 300).to_le_bytes());
        e.put(ATTR, &attr);
        assert_eq!(e.call(BPF, [INFO_BY_FD, ATTR, 16, 0, 0, 0]), errno);
    }
}

#[test]
fn any_number_of_records_may_be_asked_for() {
    let records = [7; 24];
    // 0x2000_0000 of 8 bytes are more than 32 bits count.
    for (count, given) in [
        (0, 0),
        (1, 8),
        (3, 24),
        (4, 24),
        (1 << 29, 24),
        (u32::MAX, 24),
    ] {
        assert_eq!(
            crate::bpf_prog::first_records(&records, 8, count).len(),
            given,
            "{count}"
        );
    }
    assert!(crate::bpf_prog::first_records(&[], 8, 1 << 29).is_empty());
    let mut l = Loader::new();
    let load = l.good();
    let (fd, _) = l.load(&load);
    for count in [1 << 29, u32::MAX] {
        assert_eq!(l.info(fd, count).2, [0, MAIN, 3, SUB]);
    }
}

#[test]
fn there_is_a_record_for_each_function() {
    let mut l = Loader::new();
    let number = "number of funcs in func_info doesn't match number of subprogs\n";
    l.refused(|p| p.count = 1, 22, number);
    l.refused(|p| p.records[2] = 4, 22, number);
    let past = "call to invalid destination\n";
    l.refused(|p| p.records[2] = 5, 22, past);
    // The functions found before are there, first those that are called.
    let statistics = "verification time 0 usec\nstack depth max 0\n\
         subprog 0 (<unknown>) main insns_self 0 insns_total 0 stack 0\n";
    let called = "subprog 1 (<unknown>) static insns_self 0 insns_total 0 stack 0\n";
    l.refused(
        |p| (p.records[2], p.level) = (5, 4),
        22,
        &format!("{past}{statistics}{called}"),
    );
    l.refused(
        |p| (p.records[2], p.level, p.insns[0]) = (5, 4, pseudo(100)),
        22,
        &format!("{past}{statistics}"),
    );
    let mut load = l.good();
    load.insns[3] = pseudo(-1);
    let (r, log) = l.load(&load);
    assert_eq!(r, -22);
    assert!(
        log.starts_with("recursive call from sub() to sub()\n\n"),
        "{log}"
    );
}

#[test]
fn the_functions_have_their_names_and_are_told() {
    let mut l = Loader::new();
    let mut load = l.good();
    load.level = 4;
    let (fd, log) = l.load(&load);
    assert!(fd >= 0, "{log}");
    assert_eq!(
        log,
        "verification time 0 usec\nstack depth max 0\n\
         subprog 0 (main_prog) main insns_self 3 insns_total 5 stack 0\n\
         subprog 1 (sub) static insns_self 2 insns_total 2 stack 0\n"
    );
    let (r, [id, size, count], records) = l.info(fd, 9);
    assert_eq!((r, size, count), (0, 8, 2));
    assert!(id > 0);
    assert_eq!(records, [0, MAIN, 3, SUB]);
    assert_eq!(l.info(fd, 1).2, [0, MAIN]);
    // The program keeps the BTF.
    let by_id = |l: &mut Loader| {
        l.e.put(ATTR, &[id, 0, 0, 0].map(u32::to_le_bytes).concat());
        l.e.call(BPF, [BTF_GET_FD_BY_ID, ATTR, 16, 0, 0, 0])
    };
    let btf = l.btf;
    l.e.close(btf);
    let again = by_id(&mut l);
    assert!(again >= 0, "{again}");
    l.e.close(again);
    // Without CAP_BPF the BTF is told and the records are not.
    let all = std::mem::take(&mut l.e.t.state.credentials.effective);
    assert_eq!(l.info(fd, 9), (0, [id, 8, 0], vec![]));
    l.e.t.state.credentials.effective = all;
    l.e.close(fd);
    assert_eq!(by_id(&mut l), -2);
}

#[test]
fn a_record_is_where_its_function_is_after_the_rewrites() {
    let mut l = Loader::new();
    let mut at = |insns: Vec<Insn>, second: u32| {
        let mut load = l.good();
        load.insns = insns;
        load.records[2] = second;
        let (fd, log) = l.load(&load);
        assert!(fd >= 0, "{log}");
        l.info(fd, 9).2
    };
    // Jumps to the next are gone.
    let mut jumps = vec![i(0x05, 0, 0, 0, 0); 2];
    jumps.extend(two());
    assert_eq!(at(jumps, 5), [0, MAIN, 3, SUB]);
    // So is a function that no path comes to.
    let mut never = vec![mov(6, 0), jeq(6, 0, 1), pseudo(2)];
    never.extend(&two()[1..]);
    assert_eq!(at(never, 5), [0, MAIN]);
}

#[test]
fn what_linux_decides_by_a_function_s_type_is_not_verified_yet() {
    let mut l = Loader::new();
    let mut refused = |change: &dyn Fn(&mut Load)| {
        let mut load = l.good();
        change(&mut load);
        let (r, log) = l.load(&load);
        assert_eq!(r, -22, "{log}");
        assert!(log.contains("paludarium: "), "{log}");
    };
    refused(&|p| p.records[3] = GLOBAL_SUB);
    // A packet read in a function.
    refused(&|p| {
        p.insns = vec![
            pseudo(1),
            exit(),
            mov_reg(6, 1),
            i(0x30, 0, 0, 0, 0),
            mov(0, 7),
            exit(),
        ];
        p.records[2] = 2;
    });
    // The main program may be global.
    let mut load = l.good();
    load.records[1] = GLOBAL_SUB;
    assert!(l.load(&load).0 >= 0);
}
