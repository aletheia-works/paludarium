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
const LINES: u64 = DATA + 0x32000;
/// The ends of the memory, past which nothing can be read.
const END: u64 = DATA + SIZE;

const MAIN: u32 = 3;
const SUB: u32 = 4;
const GLOBAL_SUB: u32 = 5;

const STRINGS: &[u8] =
    b"\0int\0main_prog\0sub\0/src/file.c\0b.c\0main() {\0  \treturn\t1;\0\xe9 ?\0";
/// Where in them the names of two files and the texts are.
const FILE: u32 = 19;
const OTHER_FILE: u32 = 31;
const FIRST: u32 = 35;
const SECOND: u32 = 44;
const THIRD: u32 = 57;
/// After them a text of so many bytes, whose ends are texts too.
const LONG: u32 = 3000;

fn string_table() -> Vec<u8> {
    let long = std::iter::repeat_n(b'n', LONG as usize);
    STRINGS.iter().copied().chain(long).chain([0]).collect()
}

/// `int main_prog(void)`, a static `int sub(void)` and a global one.
fn btf() -> Vec<u8> {
    let strings = string_table();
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
    bytes.extend_from_slice(&strings);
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
    /// The lines, the size of a record and how many there are.
    lines: Vec<[u32; 4]>,
    line_size: u32,
    line_count: Option<u32>,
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
            lines: vec![],
            line_size: 16,
            line_count: None,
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
        put(92, load.line_size);
        put(96, LINES as u32);
        put(104, load.line_count.unwrap_or(load.lines.len() as u32));
        put(116, load.relocations);
        e.put(
            LINES,
            &load
                .lines
                .concat()
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect::<Vec<u8>>(),
        );
        let records: Vec<u8> = load.records.iter().flat_map(|w| w.to_le_bytes()).collect();
        if load.at >= RECORDS && load.at + records.len() as u64 <= END {
            e.put(load.at, &records);
        }
        e.put(INSNS, &load.insns.concat());
        e.put(LOG, &[0; 8192]);
        e.put(ATTR, &attr);
        let r = e.call(BPF, [PROG_LOAD, ATTR, 168, 0, 0, 0]);
        let log = e.get(LOG, 8192);
        let end = log.iter().position(|&b| b == 0).unwrap();
        // A character for each byte.
        let log: String = log[..end].iter().map(|&b| char::from(b)).collect();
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

/// A line at the start of each function of [`two`], and one more.
fn lines() -> Vec<[u32; 4]> {
    vec![
        [0, FILE, FIRST, 1 << 10 | 1],
        [1, FILE, SECOND, 2 << 10 | 5],
        [3, OTHER_FILE, SECOND, 7 << 10],
    ]
}

#[test]
fn a_line_is_checked_in_master_s_order() {
    let mut l = Loader::new();
    let mut refused = |change: &dyn Fn(&mut Load), errno, line: &str| {
        l.refused(
            |p| {
                p.lines = lines();
                change(p);
            },
            errno,
            line,
        );
    };
    for size in [0, 4, 15, 17, 256] {
        refused(&|p| p.line_size = size, 22, "");
    }
    refused(&|p| p.line_count = Some(1 << 27), 22, "");
    let tail = "nonzero tailing record in line_info";
    refused(&|p| p.line_size = 20, 7, tail);
    let place = |n, at, before| {
        format!("Invalid line_info[{n}].insn_off:{at} (prev_offset:{before} prog->len:5)\n")
    };
    refused(&|p| p.lines[1][0] = 0, 22, &place(1, 0, 0));
    refused(&|p| p.lines[0][0] = 5, 22, &place(0, 5, 0));
    refused(&|p| p.lines[2][0] = 1, 22, &place(2, 1, 1));
    // The place comes before the strings, and these before the function.
    let strings = |n| format!("Invalid line_info[{n}].line_off or .file_name_off\n");
    let end = string_table().len() as u32;
    refused(
        &|p| (p.lines[1][0], p.lines[1][1]) = (0, end),
        22,
        &place(1, 0, 0),
    );
    refused(&|p| p.lines[0][1] = end, 22, &strings(0));
    refused(
        &|p| (p.lines[2][0], p.lines[2][2]) = (4, u32::MAX),
        22,
        &strings(2),
    );
    let half = "Invalid insn code at line_info[1].insn_off\n";
    refused(&|p| p.insns[1][0] = 0, 22, half);
    refused(
        &|p| (p.lines[0][0], p.lines[1][0]) = (1, 2),
        22,
        "missing bpf_line_info for func#0\n",
    );
    refused(
        &|p| p.lines[2][0] = 4,
        22,
        "missing bpf_line_info for func#1\n",
    );
    let more = "missing bpf_line_info for 1 funcs starting from func#1\n";
    refused(&|p| p.lines.truncate(2), 22, more);
    // The functions come first.
    let first = "nonzero insn_off 1 for the first func info record";
    refused(&|p| (p.records[0], p.lines[0][0]) = (1, 9), 22, first);
    // The end of the last string is a string.
    let mut load = l.good();
    load.lines = lines();
    load.lines[1][2] = end - 1;
    assert!(l.load(&load).0 >= 0);
}

#[test]
fn the_log_has_the_lines_of_the_source() {
    let mut l = Loader::new();
    let mut load = l.good();
    load.insns = vec![pseudo(1), exit(), mov(6, 1), mov_reg(0, 5), exit()];
    load.records[2] = 2;
    load.lines = vec![
        [0, FILE, FIRST, 1 << 10 | 1],
        [2, FILE, THIRD, 8 << 10 | 1],
        [3, FILE, SECOND, 9 << 10 | 4],
    ];
    let (r, log) = l.load(&load);
    assert_eq!(r, -13);
    let (trace, explained) = log.split_once("\nVerification failed").unwrap();
    assert_eq!(
        trace,
        "0: R10=fp0\n; main() { @ file.c:1\n0: (85) call pc+1\ncaller:\n R10=fp0\ncallee:\n \
         frame1: R10=fp0\n2: frame1: R10=fp0\n; \u{e9} ? @ file.c:8\n2: (b7) r6 = 1\
         \u{20}                       ; frame1: R6=1\n; return\t1; @ file.c:9\n\
         3: (bf) r0 = r5\nR5 !read_ok\n"
    );
    let place = "\nAt:\n  sub @ file.c:9:4\n  Source context:\n       7 | ...\n\
        \u{20}      8 | \u{e9} ?\n  >>>  9 |         return  1;\n\
        \u{20}        |         ^-- error: R5 is not readable\n\
        \u{20}     10 | ...\n      11 | ...\n  Instruction context:\n";
    assert!(explained.contains(place), "{explained}");
    // No name of a file: the number of the instruction, as with no lines.
    load.lines[2][1] = 0;
    let bare = "\nAt:\n  insn 3\n       | ^-- error: R5 is not readable\n  Instruction";
    let (_, log) = l.load(&load);
    assert!(log.contains(bare), "{log}");
    assert!(log.contains("\n; return\t1; @ :9\n"), "{log}");
}

#[test]
fn a_piece_of_the_log_is_cut_with_its_newline() {
    let mut l = Loader::new();
    let mut load = l.good();
    load.count = 1;
    load.insns = vec![call(7), mov_reg(6, 5), exit()];
    let end = string_table().len() as u32 - 1;
    let mut log = |file: u32, text: u32| {
        load.lines = vec![[0, file, text, 1 << 10 | 1]];
        l.load(&load)
    };
    let n = |count: usize| "n".repeat(count);
    let after = "0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n1: (bf) r6 = r5\n";
    // The text is a piece of its own, and the place after it another.
    for (size, kept) in [(2046, 2046), (2047, 2047), (2048, 2047), (LONG, 2047)] {
        let (r, log) = log(FILE, end - size);
        assert_eq!(r, -13);
        let said = format!("\n; {} @ file.c:1\n{after}", n(kept));
        assert!(log.contains(&said), "{size}: {log}");
    }
    // What is said of the place in the trace, and in the explanation.
    for (size, traced, place) in [
        (
            2028,
            format!("{}:1\n", n(2028)),
            format!("{}:1:1\n", n(2028)),
        ),
        (2029, format!("{}:1\n", n(2029)), format!("{}:1:1", n(2029))),
        (2041, format!("{}:1\n", n(2041)), n(2033)),
        (2042, format!("{}:1", n(2042)), n(2033)),
        (LONG, n(2044), n(2033)),
    ] {
        let (_, log) = log(end - size, FIRST);
        let traced = format!("\n; main() {{ @ {traced}{after}");
        assert!(log.contains(&traced), "{size}: {log}");
        let place = format!("\nAt:\n  main_prog @ {place}  Source context:\n");
        assert!(log.contains(&place), "{size}: {log}");
    }
}

#[test]
fn a_line_stays_said_though_the_text_goes_back() {
    let mut l = Loader::new();
    // The way that ends first is the one of the instruction after the jump.
    let mut trace = |lines: &[u32]| {
        let mut load = l.good();
        load.count = 0;
        load.insns = vec![call(7), jeq(0, 0, 1), mov(6, 1), mov_reg(0, 6), exit()];
        let numbered = std::iter::zip(lines, 1..);
        load.lines = numbered
            .map(|(&at, n)| [at, FILE, FIRST, n << 10])
            .collect();
        let (r, log) = l.load(&load);
        assert_eq!(r, -13, "{log}");
        log.split_once("\nR6 !read_ok").unwrap().0.to_owned()
    };
    let begin = "0: R1=ctx() R10=fp0\n; main() { @ file.c:1\n\
        0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
        1: (15) if r0 == 0x0 goto pc+1 3: R10=fp0\n";
    let end = "3: (bf) r0 = r6";
    assert_eq!(trace(&[0]), format!("{begin}{end}"));
    assert_eq!(trace(&[0, 3]), format!("{begin}{end}"));
    assert_eq!(
        trace(&[0, 4]),
        format!("{begin}; main() {{ @ file.c:1\n{end}")
    );
}

#[test]
fn a_line_is_where_its_instruction_is_after_the_rewrites() {
    let mut l = Loader::new();
    let mut after = |insns: Vec<Insn>, lines: &[u32]| {
        let mut load = l.good();
        load.count = 0;
        load.insns = insns;
        let numbered = std::iter::zip(lines, 1..);
        load.lines = numbered
            .map(|(&at, n)| [at, FILE, FIRST, n << 10])
            .collect();
        let (fd, log) = l.load(&load);
        assert!(fd >= 0, "{log}");
        let e = &mut l.e;
        let mut info = [0; 232];
        info[172..176].copy_from_slice(&16u32.to_le_bytes());
        info[152..160].copy_from_slice(&(OUT + 256).to_le_bytes());
        info[148..152].copy_from_slice(&u32::MAX.to_le_bytes());
        e.put(OUT, &info);
        let mut attr = [0; 16];
        attr[..4].copy_from_slice(&(fd as u32).to_le_bytes());
        attr[4..8].copy_from_slice(&232u32.to_le_bytes());
        attr[8..].copy_from_slice(&OUT.to_le_bytes());
        e.put(ATTR, &attr);
        assert_eq!(e.call(BPF, [INFO_BY_FD, ATTR, 16, 0, 0, 0]), 0);
        let count = e.word(OUT + 148);
        (0..u64::from(count))
            .map(|n| [0, 12].map(|at| e.word(OUT + 256 + 16 * n + at)))
            .map(|[at, place]| (at, place >> 10))
            .collect::<Vec<_>>()
    };
    let jump = |by| i(0x05, 0, 0, by, 0);
    // The last of those gone goes on to the next, if that has none.
    let jumps = vec![jump(0), mov(0, 0), jump(0), exit()];
    assert_eq!(after(jumps.clone(), &[0, 1, 2, 3]), [(0, 2), (1, 4)]);
    assert_eq!(after(jumps, &[0, 2]), [(0, 1), (1, 2)]);
    let taken = vec![
        mov(6, 0),
        jeq(6, 0, 2),
        mov(0, 1),
        exit(),
        mov(0, 0),
        exit(),
    ];
    assert_eq!(after(taken.clone(), &[0, 1, 2]), [(0, 1), (1, 3)]);
    assert_eq!(
        after(taken.clone(), &[0, 1, 2, 5]),
        [(0, 1), (1, 3), (2, 4)]
    );
    // Nothing is left for the last one to go on to.
    let mut never = taken;
    never[0] = mov(6, 1);
    assert_eq!(after(never, &[0, 5]), [(0, 1)]);
    // An instruction written out as more: its line is at the first.
    let divides = vec![
        mov(0, 7),
        mov(2, 3),
        i(0x3f, 0, 2, 0, 0),
        i(0x9f, 0, 2, 0, 0),
        exit(),
    ];
    assert_eq!(
        after(divides, &[0, 1, 2, 3, 4]),
        [(0, 1), (1, 2), (2, 3), (6, 4), (8, 5)]
    );
}
