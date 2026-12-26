//! Which error an exec gives as a strict overcommit runs out among its
//! strings. The expected errors are Linux 7.4's, of the same files and strings
//! in a virtual machine of its own: the machine's settings are not a
//! differential test's to change. What needs no such setting is in the
//! exec-strings case (`tests/guests/processes/exec-strings.c`), whose letters
//! these are.
#![allow(clippy::unwrap_used)]
use super::*;
use paludarium_mmu::{MappingKind, Prot};
use paludarium_types::GuestAddr;

const PAGE: u64 = 4096;
const MAX: u64 = 32 * PAGE;
/// The vectors, and the names and what the calls write.
const VECTORS: u64 = 0x50_0000;
const TEXT: u64 = VECTORS + PAGE;
/// Where the strings lie, each before pages that are not there.
const STRINGS: u64 = 0x100_0000;
const EACH: u64 = 0x10_0000;
const BASE: &str = "/tmp/exec-strings-XXXXXX";

/// The arguments and, after the bar, the environment.
const CALLS: [&str; 17] = [
    "", "g", "x", "b", "l", "xb", "bx", "ux", "xu", "lx", "xl", "xx", "b|x", "x|b", "x|x", "l|x",
    "x|l",
];
/// The pages there is room for and the error of each call.
const ROWS: [(u64, &str); 8] = [
    (0, "12/12/12/12/12/12/12/12/12/12/12/12/12/12/12/12/12"),
    (1, "8/8/7/14/7/14/7/7/14/7/7/7/7/14/7/7/7"),
    (2, "8/8/7/14/7/14/7/7/14/7/7/7/7/14/7/7/7"),
    (3, "8/8/7/14/7/14/7/7/14/7/7/7/7/14/7/7/7"),
    (8, "8/8/7/14/7/14/7/7/14/7/7/7/7/14/7/7/7"),
    (24, "8/8/8/14/7/14/14/14/14/7/7/7/14/14/7/7/7"),
    (40, "8/8/8/14/7/14/14/14/14/7/7/7/14/14/7/7/7"),
    (64, "8/8/8/14/7/14/14/14/14/7/7/7/14/14/7/7/7"),
];
/// The errors with room for 1, 2, 3 and 64 pages.
const FEW: [(&str, &str); 11] = [
    ("script", "8/8/8/8"),
    ("script, a page full", "7/8/8/8"),
    ("script, too many", "7/7/7/8"),
    ("script, a bad string", "14/14/14/14"),
    ("lost script", "2/2/2/2"),
    ("lost script, a page full", "7/2/2/2"),
    ("program, a page full", "8/8/8/8"),
    ("program, too many", "7/7/7/8"),
    ("a long name", "7/8/8/8"),
    ("a long name, a bad string", "7/14/14/14"),
    ("a long name, a bad string in the environment", "7/14/14/14"),
];
/// The same of a program run by its descriptor: one a path names, and a memfd.
/// The vectors are of no string, "g", "x" and "b", and the second flags check
/// alone (`AT_EXECVE_CHECK`).
const DESCRIPTORS: [(&str, &str); 16] = [
    ("descriptor 0, vector 0, flags 1000", "8/8/8/8"),
    ("descriptor 0, vector 0, flags 11000", "0/0/0/0"),
    ("descriptor 0, vector 1, flags 1000", "8/8/8/8"),
    ("descriptor 0, vector 1, flags 11000", "0/0/0/0"),
    ("descriptor 0, vector 2, flags 1000", "7/7/7/8"),
    ("descriptor 0, vector 2, flags 11000", "7/7/7/0"),
    ("descriptor 0, vector 3, flags 1000", "14/14/14/14"),
    ("descriptor 0, vector 3, flags 11000", "14/14/14/14"),
    ("descriptor 1, vector 0, flags 1000", "8/8/8/8"),
    ("descriptor 1, vector 0, flags 11000", "0/0/0/0"),
    ("descriptor 1, vector 1, flags 1000", "8/8/8/8"),
    ("descriptor 1, vector 1, flags 11000", "0/0/0/0"),
    ("descriptor 1, vector 2, flags 1000", "7/7/7/8"),
    ("descriptor 1, vector 2, flags 11000", "7/7/7/0"),
    ("descriptor 1, vector 3, flags 1000", "14/14/14/14"),
    ("descriptor 1, vector 3, flags 11000", "14/14/14/14"),
];

struct Env {
    k: Box<Kernel>,
    t: Thread,
    m: Arc<AddressSpace>,
}

impl Env {
    fn new() -> Self {
        let mut fs = paludarium_vfs::MemFs::new();
        let interpreted = |by: &str| format!("#!{by} {}\n", "a".repeat(100)).into_bytes();
        for (name, bytes) in [
            ("program", b"nothing known".to_vec()),
            ("script", interpreted(&format!("{BASE}/program"))),
            ("lost", interpreted("/no/such")),
        ] {
            fs.add_file(paludarium_vfs::GuestFile::new(
                format!("{BASE}/{name}").as_str(),
                bytes,
            ))
            .unwrap();
        }
        let k = Kernel::new(Arc::new(paludarium_host::testing::RecordingHost::new()))
            .with_file_system(Arc::new(fs));
        let k = Box::new(k);
        k.enter_thread(1);
        let t = Thread::new(1, CpuState::new(GuestAddr(0x40_0000), GuestAddr(TEXT)));
        let m = Arc::new(AddressSpace::new());
        let map = |at, size| {
            let rw = Prot::READ.union(Prot::WRITE);
            m.map_shared(Some(GuestAddr(at)), size, rw, MappingKind::Anonymous)
                .unwrap();
        };
        map(VECTORS, 4 * PAGE);
        let mut e = Self { k, t, m };
        for (index, (letter, size, ends)) in [
            ('g', 5, true),
            ('l', MAX + 1, true),
            ('u', 100_000, false),
            ('x', 70_000, true),
        ]
        .into_iter()
        .enumerate()
        {
            let at = STRINGS + EACH * index as u64;
            e.m.map_shared(
                Some(GuestAddr(at)),
                size.next_multiple_of(PAGE),
                Prot::READ.union(Prot::WRITE),
                MappingKind::Anonymous,
            )
            .unwrap();
            let mut text = vec![b's'; size as usize];
            if ends {
                text[size as usize - 1] = 0;
            }
            assert_eq!(e.string(letter), at + size.next_multiple_of(PAGE) - size);
            e.put(e.string(letter), &text);
        }
        // RLIMIT_STACK, whose quarter is the 128 KiB the strings have.
        e.put(TEXT, &(512u64 << 10).to_le_bytes());
        e.put(TEXT + 8, &u64::MAX.to_le_bytes());
        assert_eq!(e.call(160, [3, TEXT, 0, 0, 0, 0]), 0);
        e.write("user_reserve_kbytes", 0);
        e.write("admin_reserve_kbytes", 0);
        e.write("overcommit_kbytes", 1 << 40);
        e.write("overcommit_memory", 2);
        e
    }
    fn string(&self, letter: char) -> u64 {
        let (index, size) = match letter {
            'g' => (0, 5),
            'l' => (1, MAX + 1),
            'u' => (2, 100_000),
            'x' => (3, 70_000),
            _ => return 8,
        };
        STRINGS + EACH * index + (PAGE - size % PAGE) % PAGE
    }
    fn put(&self, at: u64, bytes: &[u8]) {
        self.m.write(GuestAddr(at), bytes).unwrap();
    }
    fn call(&mut self, n: u64, a: [u64; 6]) -> i64 {
        let t = &mut self.t;
        t.cpu.gpr[reg::RAX] = n;
        for (to, a) in [reg::RDI, reg::RSI, reg::RDX, reg::R10, reg::R8, reg::R9]
            .into_iter()
            .zip(a)
        {
            t.cpu.gpr[to] = a;
        }
        let charged = matches!(n, 59 | 322).then(|| self.k.processes.committed_pages());
        self.k
            .handle(t, &self.m, ExitReason::Syscall { rip: t.cpu.rip });
        // An exec that fails, or only checks, leaves nothing charged.
        if let Some(charged) = charged {
            assert_eq!(self.k.processes.committed_pages(), charged);
        }
        t.cpu.gpr[reg::RAX] as i64
    }
    fn write(&mut self, name: &str, value: u64) {
        self.put(TEXT, format!("/proc/sys/vm/{name}\0").as_bytes());
        let fd = self.call(2, [TEXT, 1, 0, 0, 0, 0]);
        let text = value.to_string();
        self.put(TEXT, text.as_bytes());
        let size = text.len() as u64;
        let wrote = self.call(1, [fd as u64, TEXT, size, 0, 0, 0]);
        assert_eq!(wrote, size as i64, "{name}");
        assert_eq!(self.call(3, [fd as u64, 0, 0, 0, 0, 0]), 0);
    }
    /// Lets the machine charge this many pages more.
    fn room(&mut self, pages: u64) {
        let limit = self.k.processes.committed_pages() + pages + 1;
        self.write("overcommit_kbytes", limit * 4);
    }
    /// The vectors of `strings`, the environment's after a bar, and `more` at
    /// the end of the arguments.
    fn vectors(&self, strings: &str, more: Option<u64>) -> (u64, u64) {
        let (argv, envp) = strings.split_once('|').unwrap_or((strings, ""));
        for (at, letters, more) in [(VECTORS, argv, more), (VECTORS + 64, envp, None)] {
            let pointers = letters.chars().map(|letter| self.string(letter));
            for (i, pointer) in pointers.chain(more).chain([0]).enumerate() {
                self.put(at + 8 * i as u64, &pointer.to_le_bytes());
            }
        }
        (VECTORS, VECTORS + 64)
    }
    fn exec(&mut self, name: &str, strings: &str, more: Option<u64>) -> i64 {
        self.put(TEXT, format!("{name}\0").as_bytes());
        let (argv, envp) = self.vectors(strings, more);
        -self.call(59, [TEXT, argv, envp, 0, 0, 0])
    }
}

fn joined(errors: impl IntoIterator<Item = i64>) -> String {
    let errors: Vec<_> = errors.into_iter().map(|error| error.to_string()).collect();
    errors.join("/")
}

/// Each string is taken whole, its pages charged, before the one ahead of it
/// is looked at.
#[test]
fn a_strict_overcommit_weighs_each_string_as_it_is_taken() {
    let mut e = Env::new();
    for (pages, errors) in ROWS {
        e.room(pages);
        let got = CALLS.map(|strings| e.exec(&format!("{BASE}/program"), strings, None));
        assert_eq!(joined(got), errors, "room for {pages}");
    }
}

/// The program's name is the first of them, and what a script adds comes
/// before its interpreter is looked for.
#[test]
fn a_strict_overcommit_weighs_a_name_and_what_a_script_adds() {
    let mut e = Env::new();
    // Fills the first page but for 39 bytes.
    let filler = TEXT + PAGE;
    let size = 4048 - BASE.len() - "/script".len() - 3;
    e.put(filler, &vec![b'f'; size]);
    let mut long = BASE.to_string();
    while long.len() + 2 <= 4090 - "/program".len() {
        long += "/.";
    }
    let (program, script, lost, long) = (
        format!("{BASE}/program"),
        format!("{BASE}/script"),
        format!("{BASE}/lost"),
        long + "/program",
    );
    let calls = [
        (&script, "g", None),
        (&script, "g", Some(filler)),
        (&script, "x", None),
        (&script, "b", None),
        (&lost, "g", None),
        (&lost, "g", Some(filler)),
        (&program, "g", Some(filler)),
        (&program, "x", None),
        (&long, "g", None),
        (&long, "b", None),
        (&long, "g|b", None),
    ];
    for ((what, errors), (name, strings, more)) in FEW.into_iter().zip(calls) {
        let got = [1, 2, 3, 64].map(|pages| {
            e.room(pages);
            e.exec(name, strings, more)
        });
        assert_eq!(joined(got), errors, "{what}");
    }
}

/// A program run by its descriptor, and a check, take their strings the same
/// way.
#[test]
fn a_strict_overcommit_weighs_the_strings_of_a_descriptor_and_a_check() {
    let mut e = Env::new();
    e.put(TEXT, format!("{BASE}/program\0").as_bytes());
    let named = e.call(2, [TEXT, 0, 0, 0, 0, 0]);
    let memory = e.call(319, [TEXT, 0, 0, 0, 0, 0]);
    e.put(TEXT, b"nothing known");
    assert_eq!(e.call(1, [memory as u64, TEXT, 13, 0, 0, 0]), 13);
    let mut rows = DESCRIPTORS.into_iter();
    for fd in [named, memory] {
        for strings in ["", "g", "x", "b"] {
            for flags in [0x1000, 0x1_1000] {
                let (what, errors) = rows.next().unwrap();
                let got = [1, 2, 3, 64].map(|pages| {
                    e.room(pages);
                    e.put(TEXT, b"\0");
                    let (argv, envp) = e.vectors(strings, None);
                    -e.call(322, [fd as u64, TEXT, argv, envp, flags, 0])
                });
                assert_eq!(joined(got), errors, "{what}");
            }
        }
    }
}
