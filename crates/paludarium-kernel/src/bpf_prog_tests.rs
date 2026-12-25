//! `BPF_PROG_LOAD` and socket filters through the system call interface:
//! the checks of the load's arguments, the verifier's decisions and the
//! line of its log that says why, a loaded program's file and fdinfo, the
//! log's own arguments, and filters attached to AF_UNIX datagram sockets
//! with `SO_ATTACH_BPF`, run on what they receive. The expected values are
//! the lines of the bpf-prog-load case of `tests/guests/processes/bpf.c`
//! and of the bpf-prog-verify and bpf-prog-attach cases of
//! `tests/guests/processes/bpf-prog.c`, which the differential tests
//! compare with Linux. The tests make the guests' calls in their order;
//! bpf-prog-attach's sends after a shutdown and to a socket connected
//! elsewhere stay with the differential tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use paludarium_mmu::{MappingKind, Prot};
use paludarium_types::{GuestAddr, PAGE_SIZE};

mod functions;
mod infos;
mod test_runs;

const DATA: u64 = 0x600000;
const SIZE: u64 = 0x40000;
/// A `union bpf_attr`, a path, what a call reads or writes, a message and
/// what is received.
const ATTR: u64 = DATA;
const PATH: u64 = DATA + 0x200;
const ARG: u64 = DATA + 0x300;
const OUT: u64 = DATA + 0x400;
const IN: u64 = DATA + 0x500;
const LINK: u64 = DATA + 0x600;
const TEXT: u64 = DATA + 0x800;
/// The licenses, and the instructions of a program.
const GPL: u64 = DATA + 0xc00;
const MIT: u64 = DATA + 0xc10;
const INSNS: u64 = DATA + 0x1000;
/// The guests' `log_text`, of 65536 bytes.
const LOG: u64 = DATA + 0x10000;
const LOG_SIZE: u32 = 0x10000;

const READ: u64 = 0;
const OPEN: u64 = 2;
const CLOSE: u64 = 3;
const PIPE: u64 = 22;
const SENDTO: u64 = 44;
const RECVFROM: u64 = 45;
const SOCKETPAIR: u64 = 53;
const SETSOCKOPT: u64 = 54;
const GETSOCKOPT: u64 = 55;
const FORK: u64 = 57;
const WAIT4: u64 = 61;
const FCNTL: u64 = 72;
const READLINK: u64 = 89;
const SETRESUID: u64 = 117;
const BPF: u64 = 321;

const PROG_LOAD: u64 = 5;
const PROG_SOCKET_FILTER: u32 = 1;
const PROG_TOKEN_FD: u32 = 1 << 16;
const F_SLEEPABLE: u32 = 1 << 4;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_NOSIGNAL: u64 = 0x4000;
const SOL_SOCKET: u64 = 1;
const SO_GET_FILTER: u64 = 26;
const SO_DETACH_FILTER: u64 = 27;
const SO_LOCK_FILTER: u64 = 44;
const SO_BPF_EXTENSIONS: u64 = 48;
const SO_ATTACH_BPF: u64 = 50;
const LOOKUP: i32 = 1;
const LOAD_BYTES: i32 = 26;
const LOAD_BYTES_RELATIVE: i32 = 68;

/// A `struct bpf_insn`.
type Insn = [u8; 8];

fn i(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Insn {
    let mut b = [0; 8];
    b[0] = code;
    b[1] = dst | src << 4;
    b[2..4].copy_from_slice(&off.to_le_bytes());
    b[4..8].copy_from_slice(&imm.to_le_bytes());
    b
}
fn mov(dst: u8, imm: i32) -> Insn {
    i(0xb7, dst, 0, 0, imm)
}
fn mov_reg(dst: u8, src: u8) -> Insn {
    i(0xbf, dst, src, 0, 0)
}
fn exit() -> Insn {
    i(0x95, 0, 0, 0, 0)
}
fn stx_dw(dst: u8, src: u8, off: i16) -> Insn {
    i(0x7b, dst, src, off, 0)
}
fn stx_w(dst: u8, src: u8, off: i16) -> Insn {
    i(0x63, dst, src, off, 0)
}
fn ldx_dw(dst: u8, src: u8, off: i16) -> Insn {
    i(0x79, dst, src, off, 0)
}
fn ldx_w(dst: u8, src: u8, off: i16) -> Insn {
    i(0x61, dst, src, off, 0)
}
fn ldx_b(dst: u8, src: u8, off: i16) -> Insn {
    i(0x71, dst, src, off, 0)
}
fn st_b(dst: u8, off: i16, imm: i32) -> Insn {
    i(0x72, dst, 0, off, imm)
}
fn st_w(dst: u8, off: i16, imm: i32) -> Insn {
    i(0x62, dst, 0, off, imm)
}
fn add(dst: u8, imm: i32) -> Insn {
    i(0x07, dst, 0, 0, imm)
}
fn call(id: i32) -> Insn {
    i(0x85, 0, 0, 0, id)
}
fn jeq(dst: u8, imm: i32, off: i16) -> Insn {
    i(0x15, dst, 0, off, imm)
}
/// The guest's `LD64`: `dst = v`, in two instructions.
fn ld64(dst: u8, v: i64) -> [Insn; 2] {
    [
        i(0x18, dst, 0, 0, v as i32),
        i(0, 0, 0, 0, ((v as u64) >> 32) as i32),
    ]
}
/// The guest's `KEY4`: a key of 0 at fp-4, the map of `fd` in R1 and R2
/// pointing at the key.
fn key4(fd: i64) -> [Insn; 5] {
    [
        st_w(10, -4, 0),
        i(0x18, 1, 1, 0, fd as i32),
        i(0, 0, 0, 0, 0),
        mov_reg(2, 10),
        add(2, -4),
    ]
}

/// The guests' `struct prog_attr`, 168 bytes.
#[derive(Clone)]
struct ProgAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
    attach_btf_id: u32,
    attach_prog_fd: u32,
    fd_array: u64,
    prog_token_fd: i32,
    fd_array_cnt: u32,
}

impl ProgAttr {
    /// bpf.c's `prog`: a socket filter of 2 instructions, GPL, no log.
    fn new(count: u32) -> Self {
        Self {
            prog_type: PROG_SOCKET_FILTER,
            insn_cnt: count,
            insns: INSNS,
            license: GPL,
            log_level: 0,
            log_size: 0,
            log_buf: 0,
            prog_flags: 0,
            prog_name: [0; 16],
            prog_ifindex: 0,
            expected_attach_type: 0,
            attach_btf_id: 0,
            attach_prog_fd: 0,
            fd_array: 0,
            prog_token_fd: 0,
            fd_array_cnt: 0,
        }
    }

    /// bpf-prog.c's `attr`: the same with the log of level 1 in
    /// `log_text`.
    fn logged(count: u32) -> Self {
        Self {
            log_level: 1,
            log_buf: LOG,
            log_size: LOG_SIZE,
            ..Self::new(count)
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut b = vec![0; 168];
        let mut put32 = |at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put32(0, self.prog_type);
        put32(4, self.insn_cnt);
        put32(24, self.log_level);
        put32(28, self.log_size);
        put32(44, self.prog_flags);
        put32(64, self.prog_ifindex);
        put32(68, self.expected_attach_type);
        put32(108, self.attach_btf_id);
        put32(112, self.attach_prog_fd);
        put32(144, self.prog_token_fd as u32);
        put32(148, self.fd_array_cnt);
        b[8..16].copy_from_slice(&self.insns.to_le_bytes());
        b[16..24].copy_from_slice(&self.license.to_le_bytes());
        b[32..40].copy_from_slice(&self.log_buf.to_le_bytes());
        b[48..64].copy_from_slice(&self.prog_name);
        b[120..128].copy_from_slice(&self.fd_array.to_le_bytes());
        b
    }
}

/// A process's thread, as root, and the lines it prints.
struct Env {
    k: Box<Kernel>,
    t: Thread,
    m: Arc<AddressSpace>,
    lines: Vec<String>,
}

impl Env {
    fn new() -> Self {
        Self::on(Arc::new(paludarium_host::testing::RecordingHost::new()))
    }

    fn on(host: Arc<paludarium_host::testing::RecordingHost>) -> Self {
        let k = Box::new(Kernel::new(host));
        k.enter_thread(1);
        let t = Thread::new(
            1,
            CpuState::new(GuestAddr(0x400000), GuestAddr(DATA + SIZE)),
        );
        let m = Arc::new(AddressSpace::new());
        m.map_shared(
            Some(GuestAddr(DATA)),
            SIZE,
            Prot::READ_WRITE,
            MappingKind::Anonymous,
        )
        .unwrap();
        m.write(GuestAddr(GPL), b"GPL\0").unwrap();
        m.write(GuestAddr(MIT), b"MIT\0").unwrap();
        Self {
            k,
            t,
            m,
            lines: Vec::new(),
        }
    }

    /// A call's result, or `-errno`.
    fn call(&mut self, n: u64, a: [u64; 6]) -> i64 {
        let t = &mut self.t;
        t.cpu.gpr[reg::RAX] = n;
        t.cpu.gpr[reg::RDI] = a[0];
        t.cpu.gpr[reg::RSI] = a[1];
        t.cpu.gpr[reg::RDX] = a[2];
        t.cpu.gpr[reg::R10] = a[3];
        t.cpu.gpr[reg::R8] = a[4];
        t.cpu.gpr[reg::R9] = a[5];
        self.k
            .handle(t, &self.m, ExitReason::Syscall { rip: t.cpu.rip });
        t.cpu.gpr[reg::RAX] as i64
    }

    fn say(&mut self, line: String) {
        self.lines.push(line);
    }

    fn put(&self, at: u64, bytes: &[u8]) {
        self.m.write(GuestAddr(at), bytes).unwrap();
    }

    fn get(&self, at: u64, len: usize) -> Vec<u8> {
        let mut bytes = vec![0; len];
        self.m.read(GuestAddr(at), &mut bytes).unwrap();
        bytes
    }

    fn word(&self, at: u64) -> u32 {
        u32::from_le_bytes(self.get(at, 4).try_into().unwrap())
    }

    fn open(&mut self, path: &str, flags: u64) -> i64 {
        let mut bytes = path.as_bytes().to_vec();
        bytes.push(0);
        self.put(PATH, &bytes);
        self.call(OPEN, [PATH, flags, 0, 0, 0, 0])
    }

    fn close(&mut self, fd: i64) {
        assert_eq!(self.call(CLOSE, [fd as u64, 0, 0, 0, 0, 0]), 0);
    }

    /// `BPF_PROG_LOAD` of `p` with `insns` at `INSNS`.
    fn load_with(&mut self, insns: &[Insn], p: &ProgAttr) -> i64 {
        self.put(INSNS, &insns.concat());
        self.put(ATTR, &p.bytes());
        self.call(BPF, [PROG_LOAD, ATTR, 168, 0, 0, 0])
    }

    /// bpf.c's `load`: r0 = 0; exit, as `p` gives it.
    fn load(&mut self, name: &str, p: &ProgAttr) {
        let r = self.load_with(&[mov(0, 0), exit()], p);
        self.say(format!("{name} {r}"));
    }

    /// bpf-prog.c's `map`.
    fn map(&mut self, kind: u32, key: u32, value: u32, entries: u32, flags: u32) -> i64 {
        let mut a = [0u8; 128];
        for (n, v) in [kind, key, value, entries, flags].into_iter().enumerate() {
            a[n * 4..n * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        self.put(ATTR, &a);
        self.call(BPF, [0, ATTR, 128, 0, 0, 0])
    }

    /// bpf-prog.c's `exclusive`: an array of one value made with the
    /// `excl_prog_hash` `hash`.
    fn exclusive(&mut self, hash: &[u8; 32]) -> i64 {
        self.put(IN, hash);
        let mut a = [0u8; 128];
        for (n, v) in [2u32, 4, 8, 1].into_iter().enumerate() {
            a[n * 4..n * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        a[80..88].copy_from_slice(&IN.to_le_bytes());
        a[88..92].copy_from_slice(&32u32.to_le_bytes());
        self.put(ATTR, &a);
        self.call(BPF, [0, ATTR, 128, 0, 0, 0])
    }

    /// bpf-prog.c's `reason`: the log's line before "processed ", or
    /// before master's explanation.
    fn reason(&mut self) {
        let log = self.get(LOG, LOG_SIZE as usize);
        let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
        let text = &log[..end];
        let found = text
            .windows(10)
            .position(|w| w == b"processed ")
            .filter(|&at| at == 0 || text[at - 1] == b'\n');
        let Some(at) = found else {
            self.say("  log -".to_string());
            return;
        };
        // Master explains a refusal after its line, from an empty line and
        // "Verification failed: " on.
        let marker = b"\n\nVerification failed: ";
        let end = text
            .windows(marker.len())
            .position(|w| w == marker)
            .filter(|&e| e < at)
            .unwrap_or(at.saturating_sub(1));
        let start = text[..end]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |n| n + 1);
        let line = String::from_utf8_lossy(&text[start..end]).into_owned();
        self.say(format!("  log {line}"));
    }

    /// bpf-prog.c's `fdinfo`.
    fn fdinfo(&mut self, fd: i64) {
        let f = self.open(&format!("/proc/self/fdinfo/{fd}"), 0);
        let n = if f < 0 {
            -1
        } else {
            self.call(READ, [f as u64, TEXT, 1023, 0, 0, 0])
        };
        if f >= 0 {
            self.close(f);
        }
        if n < 0 {
            self.say("  fdinfo unreadable".to_string());
            return;
        }
        let text = String::from_utf8(self.get(TEXT, n as usize)).unwrap();
        for line in text.split('\n').filter(|l| !l.is_empty()) {
            if line.starts_with("prog_type:")
                || line.starts_with("prog_tag:")
                || line.starts_with("memlock:")
            {
                self.say(format!("  {line}"));
            }
        }
        let mut path = format!("/proc/self/fd/{fd}").into_bytes();
        path.push(0);
        self.put(PATH, &path);
        let n = self.call(READLINK, [PATH, LINK, 63, 0, 0, 0]);
        let link = if n < 0 {
            "?".to_string()
        } else {
            String::from_utf8(self.get(LINK, n as usize)).unwrap()
        };
        let fl = self.call(FCNTL, [fd as u64, 3, 0, 0, 0, 0]) & 3;
        let fd_flags = self.call(FCNTL, [fd as u64, 1, 0, 0, 0, 0]);
        self.say(format!("  link {link} flags {fl:#x} fd flags {fd_flags}"));
    }

    /// bpf-prog.c's `run`.
    fn run(&mut self, name: &str, insns: &[Insn], p: &ProgAttr) {
        self.put(LOG, &vec![0; LOG_SIZE as usize]);
        let fd = self.load_with(insns, p);
        if fd < 0 {
            self.say(format!("{name}: {fd}"));
            self.reason();
            return;
        }
        self.say(format!("{name}: loaded"));
        self.fdinfo(fd);
        self.close(fd);
    }

    /// bpf-prog.c's `LOAD`.
    fn verify(&mut self, name: &str, insns: &[Insn]) {
        self.run(name, insns, &ProgAttr::logged(insns.len() as u32));
    }

    /// bpf-prog.c's `load` and `PROGRAM`: a descriptor, or the error.
    fn program(&mut self, insns: &[Insn]) -> i64 {
        self.load_with(insns, &ProgAttr::logged(insns.len() as u32))
    }

    fn pair(&mut self) -> (i64, i64) {
        // AF_UNIX, SOCK_DGRAM.
        assert_eq!(self.call(SOCKETPAIR, [1, 2, 0, ARG, 0, 0]), 0);
        (i64::from(self.word(ARG)), i64::from(self.word(ARG + 4)))
    }

    /// `setsockopt` at `SOL_SOCKET` of `value`, its `len` bytes.
    fn set(&mut self, sock: i64, name: u64, value: &[u8]) -> i64 {
        self.put(ARG, value);
        self.call(
            SETSOCKOPT,
            [sock as u64, SOL_SOCKET, name, ARG, value.len() as u64, 0],
        )
    }

    /// bpf-prog.c's `attach`.
    fn attach(&mut self, sock: i64, prog: i64) -> i64 {
        self.set(sock, SO_ATTACH_BPF, &(prog as i32).to_le_bytes())
    }

    /// bpf-prog.c's `option`.
    fn option(&mut self, sock: i64, name: u64, value: i32) -> i64 {
        self.set(sock, name, &value.to_le_bytes())
    }

    /// bpf-prog.c's `get`.
    fn get_option(&mut self, name: &str, sock: i64, option: u64) {
        self.put(ARG, &(-1i32).to_le_bytes());
        self.put(ARG + 8, &4u32.to_le_bytes());
        let r = self.call(
            GETSOCKOPT,
            [sock as u64, SOL_SOCKET, option, ARG, ARG + 8, 0],
        );
        if r < 0 {
            self.say(format!("{name} {r}"));
        } else {
            let value = self.word(ARG) as i32;
            let len = self.word(ARG + 8);
            self.say(format!("{name} value {value} len {len}"));
        }
    }

    fn send(&mut self, sock: i64, at: u64, len: u64, flags: u64) -> i64 {
        self.call(SENDTO, [sock as u64, at, len, flags, 0, 0])
    }

    fn recv(&mut self, sock: i64) -> i64 {
        self.call(RECVFROM, [sock as u64, IN, 64, MSG_DONTWAIT, 0, 0])
    }

    /// bpf-prog.c's `through`.
    fn through(&mut self, name: &str, a: i64, b: i64, len: u64) {
        let out: Vec<u8> = (0..64).collect();
        self.put(OUT, &out);
        let sent = self.send(a, OUT, len, MSG_DONTWAIT | MSG_NOSIGNAL);
        let got = self.recv(b);
        let mut line = format!("{name} sent {sent}");
        if got < 0 {
            line += &format!(" received {got}");
        } else {
            line += &format!(" received {got}:");
            for byte in self.get(IN, got as usize) {
                line += &format!(" {byte}");
            }
        }
        self.say(line);
    }
}

/// Compares the lines a case printed with Linux's, printing them all when
/// one differs.
fn check(lines: &[String], expected: &[&str]) {
    if lines != expected {
        for line in lines {
            println!("{line}");
        }
    }
    assert_eq!(lines, expected);
}

/// bpf-prog-load: each argument wrong in one way, and a process without
/// `CAP_BPF`.
#[test]
fn bpf_prog_load_checks_its_arguments() {
    let mut e = Env::new();
    let null = e.open("/dev/null", 0);
    let mut p = ProgAttr::new(2);
    p.prog_flags = 1 << 8;
    e.load("unknown flag", &p);
    let mut p = ProgAttr::new(2);
    p.prog_flags = PROG_TOKEN_FD;
    p.prog_token_fd = 1000;
    e.load("token flag without a descriptor", &p);
    p.prog_token_fd = null as i32;
    e.load("token flag with another file", &p);
    let mut p = ProgAttr::new(0);
    e.load("no instructions", &p);
    p.insn_cnt = 1_000_001;
    e.load("more than the complexity limit", &p);
    let mut p = ProgAttr::new(2);
    p.attach_prog_fd = null as u32;
    e.load("attach to another file", &p);
    let mut p = ProgAttr::new(2);
    p.attach_btf_id = 1;
    e.load("attach BTF ID", &p);
    let mut p = ProgAttr::new(2);
    p.insns = 8;
    e.load("instructions at no memory", &p);
    let mut p = ProgAttr::new(2);
    p.license = 8;
    e.load("license at no memory", &p);
    let mut p = ProgAttr::new(2);
    p.prog_type = 1000;
    e.load("unknown type", &p);
    let mut p = ProgAttr::new(2);
    p.prog_name[..9].copy_from_slice(b"bad-name\0");
    e.load("name with a dash", &p);
    let mut p = ProgAttr::new(2);
    p.log_buf = LOG;
    p.log_level = 1;
    e.load("log buffer without a size", &p);
    e.close(null);

    // Without CAP_BPF, kernel.unprivileged_bpf_disabled (2) keeps every
    // load out, before its size is looked at.
    let pid = e.call(FORK, [0; 6]);
    let (mut k, t) = e.k.take_child().unwrap();
    let m = k.take_spawn_memory().unwrap();
    let mut child = Env {
        k,
        t,
        m,
        lines: Vec::new(),
    };
    assert_eq!(child.call(SETRESUID, [65534, 65534, 65534, 0, 0, 0]), 0);
    child.load("unprivileged socket filter", &ProgAttr::new(2));
    child.load("unprivileged no instructions", &ProgAttr::new(0));
    e.lines.append(&mut child.lines);
    child.k.finish_thread(&mut child.t, &child.m);
    child.k.complete_process(ExitStatus::Exited(0));
    assert_eq!(e.call(WAIT4, [pid as u64, ARG, 0, 0, 0, 0]), pid);
    let status = e.word(ARG);
    e.say(format!("child status {status}"));
    check(
        &e.lines,
        &[
            "unknown flag -22",
            "token flag without a descriptor -9",
            "token flag with another file -22",
            "no instructions -7",
            "more than the complexity limit -7",
            "attach to another file -22",
            "attach BTF ID -22",
            "instructions at no memory -14",
            "license at no memory -14",
            "unknown type -22",
            "name with a dash -22",
            "log buffer without a size -22",
            "unprivileged socket filter -1",
            "unprivileged no instructions -1",
            "child status 0",
        ],
    );
}

/// bpf-prog-verify: programs of registers, jumps and the stack that the
/// verifier takes or refuses, and the log's arguments.
#[test]
fn bpf_prog_verify_takes_and_refuses_programs() {
    let mut e = Env::new();
    let [first, second] = ld64(0, 1 << 32 | 2);
    // Programs it takes.
    e.verify("return 0", &[mov(0, 0), exit()]);
    e.verify("return the frame pointer", &[mov_reg(0, 10), exit()]);
    e.verify("64-bit constant", &[first, second, exit()]);
    e.verify(
        "pointer spilled and filled",
        &[stx_dw(10, 10, -8), ldx_dw(0, 10, -8), exit()],
    );
    e.verify("stack never written", &[ldx_dw(0, 10, -512), exit()]);
    e.verify(
        "byte at an odd offset",
        &[st_b(10, -3, 1), ldx_b(0, 10, -3), exit()],
    );
    e.verify(
        "moved stack pointer",
        &[
            mov_reg(1, 10),
            add(1, -16),
            mov(2, 7),
            stx_dw(1, 2, 8),
            ldx_dw(0, 10, -8),
            exit(),
        ],
    );
    e.verify(
        "known scalar plus frame pointer",
        &[
            mov(1, -8),
            i(0x0f, 1, 10, 0, 0),
            mov(0, 0),
            stx_dw(1, 0, 0),
            exit(),
        ],
    );
    e.verify(
        "pointer less pointer",
        &[mov_reg(0, 10), i(0x1f, 0, 1, 0, 0), exit()],
    );
    // The jump is known not to be taken, so the read through R0 is never
    // reached.
    e.verify(
        "known branch",
        &[mov(0, 0), i(0x15, 0, 0, 1, 0), ldx_dw(1, 0, 0), exit()],
    );
    e.verify(
        "unknown branch",
        &[ldx_dw(0, 10, -8), i(0x25, 0, 0, 1, 5), mov(0, 1), exit()],
    );
    e.verify(
        "arithmetic",
        &[
            mov(1, 3),
            i(0x27, 1, 0, 0, 4),
            i(0x17, 1, 0, 0, 2),
            i(0x67, 1, 0, 0, 1),
            i(0xb4, 2, 0, 0, -1),
            i(0x74, 2, 0, 0, 28),
            i(0x3f, 1, 2, 0, 0),
            i(0x9f, 1, 2, 0, 0),
            i(0x87, 1, 0, 0, 0),
            i(0xdc, 1, 0, 0, 16),
            i(0xbc, 0, 1, 0, 0),
            exit(),
        ],
    );

    // Programs it refuses.
    e.verify("no return value", &[exit()]);
    e.verify("unknown opcode", &[i(0x8c, 0, 0, 0, 0), exit()]);
    e.verify("jump out of range", &[mov(0, 0), i(0x05, 0, 0, 5, 0)]);
    e.verify("no exit at the end", &[mov(0, 0)]);
    e.verify("unreachable", &[mov(0, 0), exit(), exit()]);
    e.verify(
        "bad second half",
        &[i(0x18, 0, 0, 0, 0), i(0, 1, 0, 0, 0), exit()],
    );
    e.verify("exit with a source", &[mov(0, 0), i(0x95, 0, 2, 0, 0)]);
    e.verify(
        "division by zero",
        &[mov(0, 0), i(0x37, 0, 0, 0, 0), exit()],
    );
    e.verify("shift by 64", &[mov(0, 0), i(0x67, 0, 0, 0, 64), exit()]);
    e.verify(
        "32-bit shift by 32",
        &[mov(0, 0), i(0x64, 0, 0, 0, 32), exit()],
    );
    e.verify("write the frame pointer", &[mov(10, 0), mov(0, 0), exit()]);
    e.verify("read an unwritten register", &[mov_reg(0, 3), exit()]);
    e.verify(
        "below the stack",
        &[mov(0, 0), stx_dw(10, 0, -2056), exit()],
    );
    e.verify("at the frame pointer", &[ldx_dw(0, 10, 0), exit()]);
    e.verify("misaligned", &[mov(0, 0), stx_dw(10, 0, -4), exit()]);
    e.verify(
        "misaligned through a moved pointer",
        &[mov_reg(1, 10), add(1, -6), ldx_w(0, 1, 0), exit()],
    );
    e.verify(
        "part of a spilled pointer",
        &[stx_dw(10, 10, -8), ldx_w(0, 10, -8), exit()],
    );
    e.verify(
        "pointer spilled in part",
        &[stx_w(10, 10, -8), mov(0, 0), exit()],
    );
    e.verify(
        "subtract from the stack pointer",
        &[mov_reg(1, 10), i(0x17, 1, 0, 0, 8), mov(0, 0), exit()],
    );
    e.verify(
        "32-bit pointer addition",
        &[mov_reg(1, 10), i(0x04, 1, 0, 0, 2), mov(0, 0), exit()],
    );
    e.verify(
        "pointer plus pointer",
        &[mov_reg(1, 10), i(0x0f, 1, 10, 0, 0), mov(0, 0), exit()],
    );
    e.verify(
        "scalar less pointer",
        &[mov(1, 8), i(0x1f, 1, 10, 0, 0), mov(0, 0), exit()],
    );
    e.verify(
        "pointer far out",
        &[mov_reg(1, 10), add(1, 1 << 29), mov(0, 0), exit()],
    );
    e.verify(
        "read through a scalar",
        &[mov(1, 0), ldx_dw(0, 1, 0), exit()],
    );
    e.verify(
        "unknown branch to a bad read",
        &[
            ldx_dw(0, 10, -8),
            i(0x15, 0, 0, 1, 0),
            ldx_dw(1, 0, 0),
            exit(),
        ],
    );

    let ret0 = [mov(0, 0), exit()];
    let mut p = ProgAttr::logged(2);
    p.prog_flags = F_SLEEPABLE;
    e.run("sleepable", &ret0, &p);
    let mut p = ProgAttr::logged(2);
    p.prog_name[..9].copy_from_slice(b"filter.1\0");
    p.license = MIT;
    p.expected_attach_type = 5;
    e.run("named, not GPL, an attach type", &ret0, &p);

    // The log's arguments.
    let mut p = ProgAttr::logged(1);
    p.log_size = 8;
    e.run("log too small for a refusal", &[exit()], &p);
    let mut p = ProgAttr::logged(2);
    p.log_size = 8;
    e.run("log too small for a load", &ret0, &p);
    let mut p = ProgAttr::logged(2);
    p.log_buf = 8;
    p.log_size = 64;
    e.run("log at no memory", &ret0, &p);
    let mut p = ProgAttr::logged(2);
    p.log_level = 16;
    e.run("log level 16", &ret0, &p);
    let mut p = ProgAttr::logged(2);
    p.log_level = 0;
    p.log_buf = 0;
    p.log_size = 0;
    e.run("no log", &ret0, &p);
    let mut p = ProgAttr::logged(2);
    p.prog_ifindex = 1;
    e.run("bound to a device", &ret0, &p);
    check(
        &e.lines,
        &[
            "return 0: loaded",
            "  prog_type:\t1",
            "  prog_tag:\t59f4a931744dcdc6",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "return the frame pointer: loaded",
            "  prog_type:\t1",
            "  prog_tag:\tcd22247f2f07e227",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "64-bit constant: loaded",
            "  prog_type:\t1",
            "  prog_tag:\t95d83d83f6d7ecff",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "pointer spilled and filled: loaded",
            "  prog_type:\t1",
            "  prog_tag:\t137a457292c80233",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "stack never written: loaded",
            "  prog_type:\t1",
            "  prog_tag:\t8b93d1e6d6af1176",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "byte at an odd offset: loaded",
            "  prog_type:\t1",
            "  prog_tag:\t3914695aa6f2bc8f",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "moved stack pointer: loaded",
            "  prog_type:\t1",
            "  prog_tag:\tbfdb37b0074af6ca",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "known scalar plus frame pointer: loaded",
            "  prog_type:\t1",
            "  prog_tag:\tff4620337629143a",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "pointer less pointer: loaded",
            "  prog_type:\t1",
            "  prog_tag:\t30d6a86fc2162cc0",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "known branch: loaded",
            "  prog_type:\t1",
            "  prog_tag:\te4ac7b399c188c2b",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "unknown branch: loaded",
            "  prog_type:\t1",
            "  prog_tag:\td57f029543dc1d78",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "arithmetic: loaded",
            "  prog_type:\t1",
            "  prog_tag:\tdfaea350a3b69e36",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "no return value: -13",
            "  log R0 !read_ok",
            "unknown opcode: -22",
            "  log unknown opcode 8c",
            "jump out of range: -22",
            "  log jump out of range from insn 1 to 7",
            "no exit at the end: -22",
            "  log last insn is not an exit or jmp",
            "unreachable: -22",
            "  log unreachable insn 2",
            "bad second half: -22",
            "  log invalid bpf_ld_imm64 insn",
            "exit with a source: -22",
            "  log BPF_EXIT uses reserved fields",
            "division by zero: -22",
            "  log div by zero",
            "shift by 64: -22",
            "  log invalid shift 64",
            "32-bit shift by 32: -22",
            "  log invalid shift 32",
            "write the frame pointer: -13",
            "  log frame pointer is read only",
            "read an unwritten register: -13",
            "  log R3 !read_ok",
            "below the stack: -13",
            "  log invalid write to stack R10 off=-2056 size=8",
            "at the frame pointer: -13",
            "  log invalid read from stack R10 off=0 size=8",
            "misaligned: -13",
            "  log misaligned stack access off 0+-4 size 8",
            "misaligned through a moved pointer: -13",
            "  log misaligned stack access off -6+0 size 4",
            "part of a spilled pointer: -13",
            "  log invalid size of register fill",
            "pointer spilled in part: -13",
            "  log invalid size of register spill",
            "subtract from the stack pointer: -13",
            "  log R1 subtraction from stack pointer prohibited",
            "32-bit pointer addition: -13",
            "  log R1 32-bit pointer arithmetic prohibited",
            "pointer plus pointer: -13",
            "  log R1 pointer += pointer prohibited",
            "scalar less pointer: -13",
            "  log R1 tried to subtract pointer from scalar",
            "pointer far out: -22",
            "  log math between fp pointer and 536870912 is not allowed",
            "read through a scalar: -13",
            "  log R1 invalid mem access 'scalar'",
            "unknown branch to a bad read: -13",
            "  log R0 invalid mem access 'scalar'",
            "sleepable: -22",
            "  log Program of this type cannot be sleepable",
            "named, not GPL, an attach type: loaded",
            "  prog_type:\t1",
            "  prog_tag:\t59f4a931744dcdc6",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "log too small for a refusal: -28",
            "  log -",
            "log too small for a load: -28",
            "  log -",
            "log at no memory: -14",
            "  log -",
            "log level 16: -22",
            "  log -",
            "no log: loaded",
            "  prog_type:\t1",
            "  prog_tag:\t59f4a931744dcdc6",
            "  memlock:\t4096",
            "  link anon_inode:bpf-prog flags 0x2 fd flags 1",
            "bound to a device: -22",
            "  log -",
        ],
    );
}

/// bpf-prog-attach, to its division and remainder: `SO_ATTACH_BPF` and the
/// other filter options' errors, filters that drop, keep part of or read a
/// datagram, a locked filter, a map that counts, and the results of
/// division and remainder by 0 and -1.
#[test]
fn bpf_prog_attach_filters_datagrams() {
    let mut e = Env::new();
    let (a, b) = e.pair();
    let drop = e.program(&[mov(0, 0), exit()]);
    let keep3 = e.program(&[mov(0, 3), exit()]);
    let all = e.program(&[mov(0, -1), exit()]);
    let loaded = drop >= 0 && keep3 >= 0 && all >= 0;
    e.say(format!("loaded {}", loaded as i32));
    let m = e.map(2, 4, 8, 1, 0);
    assert_eq!(e.call(PIPE, [ARG, 0, 0, 0, 0, 0]), 0);
    let pipe = i64::from(e.word(ARG));

    let r = e.set(b, SO_ATTACH_BPF, &(drop as u64).to_le_bytes());
    e.say(format!("attach len 8 {r}"));
    let r = e.set(b, SO_ATTACH_BPF, &(drop as i32).to_le_bytes()[..2]);
    e.say(format!("attach len 2 {r}"));
    let r = e.attach(b, 1000);
    e.say(format!("attach no fd {r}"));
    let r = e.attach(b, -1);
    e.say(format!("attach -1 {r}"));
    let r = e.attach(b, m);
    e.say(format!("attach map {r}"));
    let r = e.attach(b, pipe);
    e.say(format!("attach pipe {r}"));
    let r = e.option(b, SO_DETACH_FILTER, 0);
    e.say(format!("detach none {r}"));
    e.get_option("get filter none", b, SO_GET_FILTER);
    e.get_option("lock filter", b, SO_LOCK_FILTER);
    e.get_option("bpf extensions", b, SO_BPF_EXTENSIONS);

    e.through("no filter", a, b, 5);
    let r = e.attach(b, drop);
    e.say(format!("attach drop {r}"));
    e.get_option("get filter bpf", b, SO_GET_FILTER);
    e.through("drop", a, b, 5);
    e.through("drop empty", a, b, 0);
    e.through("other way", b, a, 5);
    let r = e.attach(b, keep3);
    e.say(format!("attach keep 3 {r}"));
    e.through("keep 3", a, b, 5);
    e.through("keep 3 of 2", a, b, 2);
    let r = e.attach(b, all);
    e.say(format!("attach all {r}"));
    e.through("keep all", a, b, 5);
    // The descriptor may go: the socket keeps the program.
    e.close(all);
    e.through("closed program", a, b, 4);

    let r = e.option(b, SO_LOCK_FILTER, 1);
    e.say(format!("lock {r}"));
    e.get_option("lock filter locked", b, SO_LOCK_FILTER);
    let r = e.attach(b, drop);
    e.say(format!("attach locked {r}"));
    let r = e.option(b, SO_DETACH_FILTER, 0);
    e.say(format!("detach locked {r}"));
    let r = e.option(b, SO_LOCK_FILTER, 0);
    e.say(format!("unlock locked {r}"));
    let r = e.option(b, SO_LOCK_FILTER, 1);
    e.say(format!("lock again {r}"));
    e.through("still all", a, b, 4);

    let (c, d) = e.pair();
    e.attach(d, keep3);
    let r = e.option(d, SO_DETACH_FILTER, 0);
    e.say(format!("detach {r}"));
    let r = e.option(d, SO_DETACH_FILTER, 0);
    e.say(format!("detach twice {r}"));
    e.through("detached", c, d, 5);

    // R0 = the first byte of the message: its length kept.
    let first = e.program(&[
        mov_reg(6, 1),
        mov(2, 0),
        mov_reg(3, 10),
        add(3, -8),
        mov(4, 1),
        call(LOAD_BYTES),
        jeq(0, 0, 2),
        mov(0, 1),
        exit(),
        ldx_b(0, 10, -8),
        exit(),
    ]);
    let r = e.attach(d, first);
    e.say(format!("attach first byte {r}"));
    e.put(OUT, &[4, 9, 8, 7, 6, 5]);
    let sent = e.send(c, OUT, 6, 0);
    let got = e.recv(d);
    e.say(format!("first byte sent {sent} received {got}"));
    // Past the end: EFAULT, and 1 byte kept.
    let past = e.program(&[
        mov_reg(6, 1),
        mov(2, 4),
        mov_reg(3, 10),
        add(3, -8),
        mov(4, 4),
        call(LOAD_BYTES),
        jeq(0, 0, 2),
        mov(0, 1),
        exit(),
        mov(0, 2),
        exit(),
    ]);
    let r = e.attach(d, past);
    e.say(format!("attach past {r}"));
    e.through("past the end", c, d, 6);
    e.through("not past the end", c, d, 8);
    // The relative form: from the network header, the message's start; the
    // MAC header is not set, EFAULT. R0 = the byte at 2, or 1.
    let relative = |e: &mut Env, base: i32| {
        e.program(&[
            mov(2, 2),
            mov_reg(3, 10),
            add(3, -8),
            mov(4, 1),
            mov(5, base),
            call(LOAD_BYTES_RELATIVE),
            jeq(0, 0, 2),
            mov(0, 1),
            exit(),
            ldx_b(0, 10, -8),
            exit(),
        ])
    };
    let net = relative(&mut e, 1);
    let mac = relative(&mut e, 0);
    let r = e.attach(d, net);
    e.say(format!("attach net {r}"));
    e.through("network header", c, d, 6);
    let r = e.attach(d, mac);
    e.say(format!("attach mac {r}"));
    e.through("mac header", c, d, 6);
    // The context: len, and cb[0] written then read.
    let len = e.program(&[ldx_w(0, 1, 0), add(0, -1), exit()]);
    let r = e.attach(d, len);
    e.say(format!("attach len {r}"));
    e.through("len less 1", c, d, 6);
    let cb = e.program(&[st_w(1, 48, 2), ldx_w(0, 1, 48), exit()]);
    let r = e.attach(d, cb);
    e.say(format!("attach cb {r}"));
    e.through("cb", c, d, 6);

    // A map counts the messages: value[0] += 1 each time; keep all.
    let counter = e.map(2, 4, 8, 1, 0);
    let mut count = key4(counter).to_vec();
    count.extend([
        call(LOOKUP),
        jeq(0, 0, 3),
        ldx_dw(1, 0, 0),
        add(1, 1),
        stx_dw(0, 1, 0),
        mov(0, -1),
        exit(),
    ]);
    let count = e.program(&count);
    let r = e.attach(d, count);
    e.say(format!("attach count {r}"));
    for _ in 0..3 {
        e.through("counted", c, d, 1);
    }
    // BPF_MAP_LOOKUP_ELEM of key 0.
    e.put(TEXT, &0u32.to_le_bytes());
    e.put(TEXT + 8, &0u64.to_le_bytes());
    let mut a = (counter as u32).to_le_bytes().to_vec();
    a.extend([0; 4]);
    a.extend(TEXT.to_le_bytes());
    a.extend((TEXT + 8).to_le_bytes());
    a.extend(0u64.to_le_bytes());
    e.put(ATTR, &a);
    let r = e.call(BPF, [1, ATTR, 32, 0, 0, 0]);
    let value = e.m.read_u64(GuestAddr(TEXT + 8)).unwrap();
    e.say(format!("count lookup {r} value {value}"));

    // Division and remainder, as the bytes kept (of 64) show.
    let ops: [(&str, u8, i16, i64, i64); 14] = [
        ("div 0", 0x3f, 0, 7, 0),
        ("mod 0", 0x9f, 0, 7, 0),
        ("div32 0", 0x3c, 0, 7, 0),
        ("mod32 0", 0x9c, 0, 0x1_0000_0007, 0),
        ("sdiv -1", 0x3f, 1, -7, -1),
        ("smod -1", 0x9f, 1, 7, -1),
        ("sdiv 0", 0x3f, 1, 7, 0),
        ("smod 0", 0x9f, 1, 7, 0),
        ("sdiv32 -7 2", 0x3c, 1, -7, 2),
        ("smod32 -7 -2", 0x9c, 1, 7, -2),
        ("sdiv32 -1", 0x3c, 1, -9, -1),
        ("smod32 0", 0x9c, 1, 0x1_0000_0009, 0),
        ("div large", 0x3f, 0, -1, 0x100_0000_0000),
        ("lsh 65", 0x6f, 0, 1, 65),
    ];
    for (name, op, off, x, y) in ops {
        let (s, r) = e.pair();
        let mut insns = ld64(0, x).to_vec();
        insns.extend(ld64(2, y));
        insns.extend([i(op, 0, 2, off, 0), exit()]);
        let prog = e.program(&insns);
        if prog < 0 {
            e.say(format!("{name} load {prog}"));
            continue;
        }
        e.attach(r, prog);
        e.put(OUT, &[0; 64]);
        e.send(s, OUT, 64, 0);
        let got = e.recv(r);
        e.say(format!("{name} kept {got}"));
        e.close(prog);
        e.close(s);
        e.close(r);
    }
    check(
        &e.lines,
        &[
            "loaded 1",
            "attach len 8 -22",
            "attach len 2 -22",
            "attach no fd -9",
            "attach -1 -9",
            "attach map -22",
            "attach pipe -22",
            "detach none -2",
            "get filter none value -1 len 0",
            "lock filter value 0 len 4",
            "bpf extensions value 64 len 4",
            "no filter sent 5 received 5: 0 1 2 3 4",
            "attach drop 0",
            "get filter bpf -13",
            "drop sent 5 received -11",
            "drop empty sent 0 received -11",
            "other way sent 5 received 5: 0 1 2 3 4",
            "attach keep 3 0",
            "keep 3 sent 5 received 3: 0 1 2",
            "keep 3 of 2 sent 2 received 2: 0 1",
            "attach all 0",
            "keep all sent 5 received 5: 0 1 2 3 4",
            "closed program sent 4 received 4: 0 1 2 3",
            "lock 0",
            "lock filter locked value 1 len 4",
            "attach locked -1",
            "detach locked -1",
            "unlock locked -1",
            "lock again 0",
            "still all sent 4 received 4: 0 1 2 3",
            "detach 0",
            "detach twice -2",
            "detached sent 5 received 5: 0 1 2 3 4",
            "attach first byte 0",
            "first byte sent 6 received 4",
            "attach past 0",
            "past the end sent 6 received 1: 0",
            "not past the end sent 8 received 2: 0 1",
            "attach net 0",
            "network header sent 6 received 2: 0 1",
            "attach mac 0",
            "mac header sent 6 received 1: 0",
            "attach len 0",
            "len less 1 sent 6 received 5: 0 1 2 3 4",
            "attach cb 0",
            "cb sent 6 received 2: 0 1",
            "attach count 0",
            "counted sent 1 received 1: 0",
            "counted sent 1 received 1: 0",
            "counted sent 1 received 1: 0",
            "count lookup 0 value 3",
            "div 0 kept -11",
            "mod 0 kept 7",
            "div32 0 kept -11",
            "mod32 0 kept 7",
            "sdiv -1 kept 7",
            "smod -1 kept -11",
            "sdiv 0 kept -11",
            "smod 0 kept 7",
            "sdiv32 -7 2 kept 64",
            "smod32 -7 -2 kept 1",
            "sdiv32 -1 kept 9",
            "smod32 0 kept 9",
            "div large kept 64",
            "lsh 65 kept 2",
        ],
    );
}

/// Where `BPF_PROG_TEST_RUN`'s packet and context go in and out.
const PACKET_IN: u64 = DATA + 0x20000;
const PACKET_OUT: u64 = DATA + 0x30000;
const CTX_IN: u64 = DATA + 0x700;
const CTX_OUT: u64 = DATA + 0x900;
const PROG_TEST_RUN: u64 = 10;

/// `attr->test`, 80 bytes.
#[derive(Clone, Copy, Default)]
struct TestRun {
    prog_fd: u32,
    data_size_in: u32,
    data_size_out: u32,
    data_in: u64,
    data_out: u64,
    repeat: u32,
    ctx_size_in: u32,
    ctx_size_out: u32,
    ctx_in: u64,
    ctx_out: u64,
    flags: u32,
    cpu: u32,
}

impl TestRun {
    /// A run of `fd` on `size` bytes at `PACKET_IN`, out to `PACKET_OUT`.
    fn of(fd: i64, size: u32) -> Self {
        Self {
            prog_fd: fd as u32,
            data_size_in: size,
            data_in: PACKET_IN,
            data_out: PACKET_OUT,
            ..Self::default()
        }
    }

    /// With a context of 192 bytes at `CTX_IN` and `CTX_OUT`.
    fn with_context(self) -> Self {
        Self {
            ctx_size_in: 192,
            ctx_size_out: 192,
            ctx_in: CTX_IN,
            ctx_out: CTX_OUT,
            ..self
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut b = vec![0; 80];
        let mut put32 = |at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put32(0, self.prog_fd);
        put32(8, self.data_size_in);
        put32(12, self.data_size_out);
        put32(32, self.repeat);
        put32(40, self.ctx_size_in);
        put32(44, self.ctx_size_out);
        put32(64, self.flags);
        put32(68, self.cpu);
        b[16..24].copy_from_slice(&self.data_in.to_le_bytes());
        b[24..32].copy_from_slice(&self.data_out.to_le_bytes());
        b[48..56].copy_from_slice(&self.ctx_in.to_le_bytes());
        b[56..64].copy_from_slice(&self.ctx_out.to_le_bytes());
        b
    }
}

/// What a run gave: its result, `retval`, `data_size_out` and
/// `ctx_size_out`.
#[derive(Debug, PartialEq, Eq)]
struct Ran {
    result: i64,
    retval: u32,
    size_out: u32,
    ctx_size_out: u32,
}

impl Env {
    fn test_run(&mut self, run: &TestRun) -> Ran {
        self.put(ATTR, &run.bytes());
        let result = self.call(BPF, [PROG_TEST_RUN, ATTR, 80, 0, 0, 0]);
        Ran {
            result,
            retval: self.word(ATTR + 4),
            size_out: self.word(ATTR + 12),
            ctx_size_out: self.word(ATTR + 44),
        }
    }

    /// A packet of `size` bytes to `destination`, of Ethernet type `kind`,
    /// whose byte `n` past the Ethernet header is `n`.
    fn packet(&self, destination: [u8; 6], kind: u16, size: usize) {
        let mut b: Vec<u8> = destination.to_vec();
        b.extend([0x02, 0, 0, 0, 0, 1]);
        b.extend(kind.to_be_bytes());
        b.extend((0..size - 14).map(|n| n as u8));
        self.put(PACKET_IN, &b);
    }
}

/// `r0 = *(u32 *)(r1 + off); exit`: a program that gives a context field.
fn field(off: i16) -> [Insn; 2] {
    [ldx_w(0, 1, off), exit()]
}

/// The run's own socket is owned by root of the user namespace that owns
/// the network namespace, as that namespace sees it (`sock_init_data`,
/// `bpf_get_socket_uid`): the overflow ID while it maps no root, then 0.
#[test]
fn a_test_run_s_socket_is_root_s_of_the_network_namespace_s_users() {
    const WRITE: u64 = 1;
    const UNSHARE: u64 = 272;
    const CLONE_NEWUSER: u64 = 0x1000_0000;
    const CLONE_NEWNET: u64 = 0x4000_0000;
    const O_WRONLY: u64 = 1;
    let mut e = Env::new();
    let uid = e.program(&[call(47), exit()]);
    assert!(uid >= 0, "{uid}");
    e.packet([0; 6], 0x0800, 64);
    assert_eq!(e.test_run(&TestRun::of(uid, 64)).retval, 0);
    assert_eq!(
        e.call(UNSHARE, [CLONE_NEWUSER | CLONE_NEWNET, 0, 0, 0, 0, 0]),
        0
    );
    assert_eq!(e.test_run(&TestRun::of(uid, 64)).retval, 65534);
    let map = e.open("/proc/self/uid_map", O_WRONLY);
    assert!(map >= 0, "{map}");
    e.put(IN, b"0 0 1");
    assert_eq!(e.call(WRITE, [map as u64, IN, 5, 0, 0, 0]), 5);
    e.close(map);
    assert_eq!(e.test_run(&TestRun::of(uid, 64)).retval, 0);
}

/// `BPF_PROG_TEST_RUN` of a socket filter runs it on the packet after its
/// Ethernet header, as the loopback receives it, and gives back its
/// result, the packet with that header zeroed, and its size.
#[test]
fn a_test_run_runs_a_filter_on_a_packet_after_its_ethernet_header() {
    let mut e = Env::new();
    let len = e.program(&field(0));
    assert!(len >= 0, "{len}");
    e.packet([0; 6], 0x0800, 64);
    let ran = e.test_run(&TestRun::of(len, 64));
    assert_eq!(
        ran,
        Ran {
            result: 0,
            retval: 50,
            size_out: 64,
            ctx_size_out: 0
        }
    );
    let mut expected = vec![0; 14];
    expected.extend(0..50);
    assert_eq!(e.get(PACKET_OUT, 64), expected);
    // The loopback's address is all zeros, and so is its broadcast
    // address: every group's address is a multicast one.
    let pkt_type = e.program(&field(4));
    for (destination, kind) in [
        ([0; 6], 0),
        ([0xff; 6], 2),
        ([0x01, 0, 0x5e, 0, 0, 1], 2),
        ([0x02, 0, 0, 0, 0, 2], 3),
    ] {
        e.packet(destination, 0x0800, 34);
        assert_eq!(e.test_run(&TestRun::of(pkt_type, 34)).retval, kind);
    }
    // The protocol, in network order; a length in the type is 802.2's.
    let protocol = e.program(&field(16));
    for (kind, expected) in [
        (0x0800, 0x0008),
        (0x86dd, 0xdd86),
        (0x0600, 0x0006),
        (0x05ff, 0x0400),
        (0xffff, 0xffff),
    ] {
        e.packet([0; 6], kind, 60);
        assert_eq!(e.test_run(&TestRun::of(protocol, 60)).retval, expected);
    }
}

/// The checks of `bpf_prog_test_run` and `bpf_prog_test_run_skb`, in their
/// order.
#[test]
fn a_test_run_checks_its_arguments() {
    let mut e = Env::new();
    let fd = e.program(&[mov(0, 1), exit()]);
    let map = e.map(2, 4, 8, 1, 0);
    e.packet([0; 6], 0x0800, 64);
    let ok = TestRun::of(fd, 64);
    let result = |e: &mut Env, run: TestRun| e.test_run(&run).result;
    assert_eq!(result(&mut e, ok), 0);
    // A context's size without its address, or the other way.
    for run in [
        TestRun {
            ctx_size_in: 4,
            ..ok
        },
        TestRun {
            ctx_in: CTX_IN,
            ..ok
        },
        TestRun {
            ctx_size_out: 4,
            ..ok
        },
        TestRun {
            ctx_out: CTX_OUT,
            ..ok
        },
    ] {
        assert_eq!(result(&mut e, run), -22);
    }
    assert_eq!(result(&mut e, TestRun { prog_fd: 99, ..ok }), -9);
    assert_eq!(
        result(
            &mut e,
            TestRun {
                prog_fd: map as u32,
                ..ok
            }
        ),
        -22
    );
    // Flags other than BPF_F_TEST_SKB_CHECKSUM_COMPLETE, a processor, and
    // fewer bytes than an Ethernet header.
    for run in [
        TestRun { flags: 1, ..ok },
        TestRun { flags: 2, ..ok },
        TestRun { cpu: 1, ..ok },
        TestRun {
            data_size_in: 13,
            ..ok
        },
    ] {
        assert_eq!(result(&mut e, run), -22);
    }
    assert_eq!(result(&mut e, TestRun { flags: 4, ..ok }), 0);
    // An IPv4 or IPv6 packet shorter than its header (master), and an ARP
    // one, which has no header to check.
    assert_eq!(
        result(
            &mut e,
            TestRun {
                data_size_in: 14,
                ..ok
            }
        ),
        -22
    );
    e.packet([0; 6], 0x0806, 14);
    assert_eq!(result(&mut e, TestRun::of(fd, 14)), 0);
    e.packet([0; 6], 0x0800, 33);
    assert_eq!(result(&mut e, TestRun::of(fd, 33)), -22);
    e.packet([0; 6], 0x86dd, 53);
    assert_eq!(result(&mut e, TestRun::of(fd, 53)), -22);
    e.packet([0; 6], 0x86dd, 54);
    assert_eq!(result(&mut e, TestRun::of(fd, 54)), 0);
    // More pages than MAX_SKB_FRAGS: a page less its head and tailroom,
    // then 17 more.
    let most = 3712 + 17 * 4096;
    assert_eq!(result(&mut e, TestRun::of(fd, most + 1)), -12);
    // Data that cannot be read.
    assert_eq!(
        result(
            &mut e,
            TestRun {
                data_in: 0x1000,
                ..ok
            }
        ),
        -14
    );
    // A context past struct __sk_buff must be zeros there (E2BIG); of its
    // fields only some may be set; wire_len must not be shorter than the
    // packet; a device must be there.
    e.packet([0; 6], 0x0800, 64);
    let with = ok.with_context();
    let context = |e: &mut Env, at: usize, value: u32, run: TestRun| {
        let mut ctx = [0u8; 200];
        ctx[at..at + 4].copy_from_slice(&value.to_le_bytes());
        e.put(CTX_IN, &ctx);
        result(e, run)
    };
    assert_eq!(
        context(
            &mut e,
            196,
            1,
            TestRun {
                ctx_size_in: 200,
                ..with
            }
        ),
        -7
    );
    assert_eq!(
        context(
            &mut e,
            196,
            0,
            TestRun {
                ctx_size_in: 200,
                ..with
            }
        ),
        0
    );
    assert_eq!(context(&mut e, 0, 1, with), -22);
    assert_eq!(context(&mut e, 68, 1, with), -22);
    assert_eq!(context(&mut e, 8, 1, with), 0);
    assert_eq!(context(&mut e, 160, 49, with), -22);
    assert_eq!(context(&mut e, 160, 50, with), 0);
    assert_eq!(context(&mut e, 160, 65537, with), -22);
    assert_eq!(context(&mut e, 164, 65536, with), -22);
    assert_eq!(context(&mut e, 40, 5, with), -19);
    assert_eq!(context(&mut e, 76, 1, with), -22);
    assert_eq!(context(&mut e, 80, 65, with), -22);
    // Too little room for the packet or the context: ENOSPC, with the
    // sizes written.
    e.put(CTX_IN, &[0; 200]);
    let ran = e.test_run(&TestRun {
        data_size_out: 20,
        ..ok
    });
    assert_eq!((ran.result, ran.size_out), (-28, 64));
    let ran = e.test_run(&TestRun {
        ctx_size_out: 100,
        ..with
    });
    assert_eq!((ran.result, ran.ctx_size_out), (-28, 192));
}

/// The context's `cb[]` reaches the program, which may change it for the
/// next of `repeat` runs and for the context that comes back, with the
/// other fields Linux gives back.
#[test]
fn a_test_run_s_context_goes_in_and_comes_back() {
    let mut e = Env::new();
    // cb[0] += 1; r0 = cb[0]
    let fd = e.program(&[
        ldx_w(2, 1, 48),
        add(2, 1),
        stx_w(1, 2, 48),
        mov_reg(0, 2),
        exit(),
    ]);
    e.packet([0; 6], 0x0800, 64);
    let mut ctx = [0u8; 192];
    let mut put = |at: usize, v: u32| ctx[at..at + 4].copy_from_slice(&v.to_le_bytes());
    put(8, 7); // mark
    put(48, 5); // cb[0]
    put(176, 9); // gso_size
    e.put(CTX_IN, &ctx);
    let ran = e.test_run(&TestRun {
        repeat: 3,
        ..TestRun::of(fd, 64).with_context()
    });
    assert_eq!((ran.result, ran.retval, ran.ctx_size_out), (0, 8, 192));
    let out = e.get(CTX_OUT, 192);
    let at = |n: usize| u32::from_le_bytes(out[n..n + 4].try_into().unwrap());
    // mark, ifindex (the loopback's), cb[0], wire_len and gso_size.
    assert_eq!([at(8), at(40), at(48), at(160), at(176)], [7, 1, 8, 50, 9]);
}

/// A packet past what its linear part takes goes in pages, and comes back
/// whole, or as much as `data_size_out` takes, its linear part first.
#[test]
fn a_test_run_s_packet_may_be_in_pages() {
    let mut e = Env::new();
    let len = e.program(&field(0));
    e.packet([0; 6], 0x0800, 5000);
    let ran = e.test_run(&TestRun::of(len, 5000));
    assert_eq!((ran.result, ran.retval, ran.size_out), (0, 4986, 5000));
    let mut expected = vec![0; 14];
    expected.extend((0..4986).map(|n| n as u8));
    assert_eq!(e.get(PACKET_OUT, 5000), expected);
    // data_end makes the linear part 34 bytes long; 40 bytes come back.
    let mut ctx = [0u8; 192];
    ctx[80..84].copy_from_slice(&34u32.to_le_bytes());
    e.put(CTX_IN, &ctx);
    e.put(PACKET_OUT, &[0xee; 64]);
    let ran = e.test_run(&TestRun {
        data_size_out: 40,
        ..TestRun::of(len, 64).with_context()
    });
    assert_eq!((ran.result, ran.retval, ran.size_out), (-28, 50, 64));
    let out = e.get(PACKET_OUT, 41);
    assert_eq!(out[..14], [0; 14]);
    assert_eq!(out[14..40], (0..26).collect::<Vec<u8>>()[..]);
    assert_eq!(out[40], 0xee);
}

/// A packet copied out to a `data_out` that runs off the caller's memory
/// is written up to the page that faults, as Linux's copy leaves it, and
/// the run is EFAULT with its size, result and time not written.
#[test]
fn a_test_run_s_copy_out_stops_at_the_page_that_faults() {
    let mut e = Env::new();
    let len = e.program(&field(0));
    e.packet([0; 6], 0x0800, 64);
    let end = DATA + SIZE;
    e.put(end - 10, &[0xee; 10]);
    let ran = e.test_run(&TestRun {
        data_out: end - 10,
        ..TestRun::of(len, 64)
    });
    // A size of 64 and a result of 50 were not written.
    assert_eq!((ran.result, ran.retval, ran.size_out), (-14, 0, 0));
    // The Ethernet header comes back as zeros, over the 0xee bytes.
    assert_eq!(e.get(end - 10, 10), [0; 10]);
    // A packet in pages, copied out to 4,000 bytes before the page: past
    // its linear part, into its pages.
    e.packet([0; 6], 0x0800, 5000);
    e.put(end - 4000, &[0xee; 4000]);
    let ran = e.test_run(&TestRun {
        data_out: end - 4000,
        ..TestRun::of(len, 5000)
    });
    assert_eq!((ran.result, ran.size_out), (-14, 0));
    let mut expected = vec![0; 14];
    expected.extend((0..3986).map(|n| n as u8));
    assert_eq!(e.get(end - 4000, 4000), expected);
    // A context copied out the same way.
    e.put(CTX_IN, &[0; 192]);
    let ran = e.test_run(&TestRun {
        ctx_out: end - 100,
        ..TestRun::of(len, 64).with_context()
    });
    // Its first 100 bytes, with the loopback's ifindex at 40; its size
    // is the one given.
    assert_eq!((ran.result, ran.ctx_size_out), (-14, 192));
    assert_eq!(e.get(end - 100 + 40, 4), 1u32.to_le_bytes());
}

/// bpf-prog-maps' rows of a map named by its index in `fd_array`: the
/// descriptor is read from the loader's memory as the instruction names
/// it.
#[test]
fn a_program_names_a_map_by_its_index_in_fd_array() {
    let mut e = Env::new();
    let map = e.map(2, 4, 8, 1, 0);
    assert!(map >= 0);
    let mut fds = (map as i32).to_le_bytes().to_vec();
    fds.extend(1000i32.to_le_bytes());
    e.put(IN, &fds);
    let idx = |index: i32| [i(0x18, 1, 5, 0, index), i(0, 0, 0, 0, 0)];
    let load = |e: &mut Env, index: i32, fd_array: u64| {
        let [first, second] = idx(index);
        let p = ProgAttr {
            fd_array,
            ..ProgAttr::new(4)
        };
        e.load_with(&[first, second, mov(0, 0), exit()], &p)
    };
    let prog = load(&mut e, 0, IN);
    assert!(prog >= 0, "{prog}");
    e.close(prog);
    // EBADF for the descriptor 1000, EPROTO with no fd_array, EFAULT for
    // an index past the memory.
    assert_eq!(load(&mut e, 1, IN), -9);
    assert_eq!(load(&mut e, 0, 0), -71);
    assert_eq!(load(&mut e, 1, DATA + SIZE - 4), -14);
}

/// bpf-prog-maps' rows of a continuous `fd_array` (with `fd_array_cnt`):
/// every entry is bound as the load starts, before the signature and the
/// instructions.
#[test]
fn a_program_binds_a_continuous_fd_array_as_it_loads() {
    let mut e = Env::new();
    let map = e.map(2, 4, 8, 1, 0);
    assert!(map >= 0);
    let mut fds = (map as i32).to_le_bytes().to_vec();
    fds.extend(1000i32.to_le_bytes());
    e.put(IN, &fds);
    let load = |e: &mut Env, insns: &[Insn], fd_array: u64, fd_array_cnt: u32| {
        let p = ProgAttr {
            fd_array,
            fd_array_cnt,
            ..ProgAttr::new(insns.len() as u32)
        };
        e.load_with(insns, &p)
    };
    let by_index = [i(0x18, 1, 5, 0, 0), i(0, 0, 0, 0, 0), mov(0, 0), exit()];
    let prog = load(&mut e, &by_index, IN, 1);
    assert!(prog >= 0, "{prog}");
    e.close(prog);
    // A map no instruction names is bound all the same.
    let prog = load(&mut e, &[mov(0, 0), exit()], IN, 1);
    assert!(prog >= 0, "{prog}");
    e.close(prog);
    // EBADF for the descriptor 1000, before an instruction that is no
    // instruction; EFAULT for an entry past the memory, after the map
    // before it.
    assert_eq!(load(&mut e, &[i(0xff, 0, 0, 0, 0)], IN, 2), -9);
    e.put(DATA + SIZE - 4, &(map as i32).to_le_bytes());
    assert_eq!(load(&mut e, &[mov(0, 0), exit()], DATA + SIZE - 4, 2), -14);
    // Master's: no array is EINVAL, a count past 4096 E2BIG and an index
    // past the count EINVAL.
    assert_eq!(load(&mut e, &[mov(0, 0), exit()], 0, 1), -22);
    assert_eq!(load(&mut e, &[mov(0, 0), exit()], IN, 4097), -7);
    let past = [i(0x18, 1, 5, 0, 1), i(0, 0, 0, 0, 0), mov(0, 0), exit()];
    assert_eq!(load(&mut e, &past, IN, 1), -22);
}

/// bpf-prog-maps' `BPF_PROG_BIND_MAP` rows: a bound map stays while the
/// program is there, though its own descriptor is closed, and goes with
/// the program.
#[test]
fn a_bound_map_lasts_as_long_as_its_program() {
    const MAP_GET_NEXT_ID: u64 = 12;
    const MAP_GET_FD_BY_ID: u64 = 14;
    const PROG_BIND_MAP: u64 = 35;
    let mut e = Env::new();
    let bind = |e: &mut Env, prog: i64, map: i64, flags: u32| {
        let mut a = [0u8; 16];
        a[0..4].copy_from_slice(&(prog as u32).to_le_bytes());
        a[4..8].copy_from_slice(&(map as u32).to_le_bytes());
        a[8..12].copy_from_slice(&flags.to_le_bytes());
        e.put(ATTR, &a);
        e.call(BPF, [PROG_BIND_MAP, ATTR, 16, 0, 0, 0])
    };
    let first_id = |e: &mut Env| {
        e.put(ATTR, &[0; 8]);
        match e.call(BPF, [MAP_GET_NEXT_ID, ATTR, 8, 0, 0, 0]) {
            0 => Some(e.word(ATTR + 4)),
            _ => None,
        }
    };
    let prog = e.load_with(&[mov(0, 0), exit()], &ProgAttr::new(2));
    assert!(prog >= 0, "{prog}");
    let map = e.map(2, 4, 8, 1, 0);
    assert!(map >= 0);
    let id = first_id(&mut e).unwrap();
    // flags, then the program's descriptor, then the map's.
    assert_eq!(bind(&mut e, prog, map, 1), -22);
    assert_eq!(bind(&mut e, 1000, map, 0), -9);
    assert_eq!(bind(&mut e, map, map, 0), -22);
    assert_eq!(bind(&mut e, prog, 1000, 0), -9);
    assert_eq!(bind(&mut e, prog, prog, 0), -22);
    e.put(ATTR, &[0; 16]);
    e.put(ATTR + 12, &[1]);
    assert_eq!(e.call(BPF, [PROG_BIND_MAP, ATTR, 16, 0, 0, 0]), -22);
    // Bound twice, kept once.
    assert_eq!(bind(&mut e, prog, map, 0), 0);
    assert_eq!(bind(&mut e, prog, map, 0), 0);
    e.close(map);
    assert_eq!(first_id(&mut e), Some(id));
    e.put(ATTR, &[0; 12]);
    e.put(ATTR, &id.to_le_bytes());
    let again = e.call(BPF, [MAP_GET_FD_BY_ID, ATTR, 12, 0, 0, 0]);
    assert!(again >= 0, "{again}");
    e.close(again);
    e.close(prog);
    assert_eq!(first_id(&mut e), None);
}

/// The instructions as the program gives them to `digest`.
fn digest(insns: &[Insn]) -> [u8; 32] {
    let insns: Vec<_> = insns
        .iter()
        .map(|&b| crate::bpf_verifier::Insn::decode(b))
        .collect();
    crate::bpf_prog::digest(&insns)
}

/// The log of master's `struct bpf_common_attr`: the verifier's where the
/// program's attributes have none, and the same one where both have.
#[test]
fn the_common_attributes_give_a_log() {
    let mut e = Env::new();
    // r0 is not set.
    let load = |e: &mut Env, p: &ProgAttr, level: u32, size: u32| {
        let mut common = [0u8; 20];
        common[..8].copy_from_slice(&LOG.to_le_bytes());
        common[8..12].copy_from_slice(&size.to_le_bytes());
        common[12..16].copy_from_slice(&level.to_le_bytes());
        e.put(INSNS, &[exit()].concat());
        e.put(ATTR, &p.bytes());
        e.put(IN, &common);
        e.put(LOG, &[0; 64]);
        e.call(BPF, [PROG_LOAD | 1 << 16, ATTR, 168, IN, 20, 0])
    };
    let word = |e: &Env, at: u64| {
        let mut b = [0; 4];
        e.m.read(GuestAddr(at), &mut b).unwrap();
        u32::from_le_bytes(b)
    };
    let (acces, einval) = (-13, -22);
    assert_eq!(load(&mut e, &ProgAttr::new(1), 1, LOG_SIZE), acces);
    let mut text = [0; 45];
    e.m.read(GuestAddr(LOG), &mut text).unwrap();
    assert_eq!(&text, b"0: R1=ctx() R10=fp0\n0: (95) exit\nR0 !read_ok\n");
    // Its length goes to the structure the log is of.
    assert_ne!(word(&e, IN + 16), 0);
    assert_eq!(word(&e, ATTR + 140), 0);
    assert_eq!(load(&mut e, &ProgAttr::logged(1), 1, LOG_SIZE), acces);
    assert_eq!(word(&e, IN + 16), 0);
    assert_ne!(word(&e, ATTR + 140), 0);
    // Two logs, and one that is not valid.
    assert_eq!(load(&mut e, &ProgAttr::logged(1), 2, LOG_SIZE), einval);
    assert_eq!(load(&mut e, &ProgAttr::logged(1), 1, LOG_SIZE - 1), einval);
    assert_eq!(load(&mut e, &ProgAttr::new(1), 0, LOG_SIZE), einval);
}

/// Two pages, the second of which no one may write, with nothing mapped on
/// either side of them.
const ISLAND: u64 = 0x70_0000;
const READ_ONLY: u64 = ISLAND + PAGE_SIZE;

impl Env {
    /// `READ_ONLY` holds `tail` at its start.
    fn island(&self, tail: &[u8]) {
        let pages = 2 * PAGE_SIZE;
        self.m
            .map_shared(
                Some(GuestAddr(ISLAND)),
                pages,
                Prot::READ_WRITE,
                MappingKind::Anonymous,
            )
            .unwrap();
        self.put(READ_ONLY, tail);
        self.m
            .protect_shared(GuestAddr(READ_ONLY), PAGE_SIZE, Prot::READ)
            .unwrap();
    }
}

/// A `struct bpf_common_attr` of a log, without its last member.
fn common(level: u32, buf: u64, size: u32) -> [u8; 16] {
    let mut b = [0; 16];
    b[..8].copy_from_slice(&buf.to_le_bytes());
    b[8..12].copy_from_slice(&size.to_le_bytes());
    b[12..].copy_from_slice(&level.to_le_bytes());
    b
}

const WITH_COMMON: u64 = 1 << 16;
const E2BIG: i64 = -7;
const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;

/// What is wrong with the two structures of a call comes before the command,
/// the union's faults before the common attributes': in each row all that is
/// wrong in the rows after it is wrong too, or could be.
#[test]
fn a_call_gives_the_first_fault_of_its_structures() {
    let mut e = Env::new();
    e.island(&[]);
    let end = ISLAND + 2 * PAGE_SIZE;
    e.put(ISLAND + 200, &[1]);
    let no_command = 1000 | WITH_COMMON;
    for (what, attr, size, common, common_size, gives) in [
        ("union of more than a page", 8, 4097, 8, 4097, E2BIG),
        ("its tail not there", end - 168, 169, 8, 4097, EFAULT),
        // The union starts before the island, and its tail is in it.
        ("its tail not 0", ISLAND - 8, 209, 8, 4097, E2BIG),
        ("it is not there", ISLAND - 8, 200, 8, 4097, EFAULT),
        ("common of more than a page", ISLAND, 168, 8, 4097, E2BIG),
        ("its tail not there", ISLAND, 168, end - 20, 21, EFAULT),
        ("its tail not 0", ISLAND, 168, ISLAND - 8, 209, E2BIG),
        ("it is not there", ISLAND, 168, ISLAND - 8, 20, EFAULT),
        ("no such command", ISLAND, 168, ISLAND, 20, EINVAL),
        ("nor with nothing given", 0, 0, 0, 0, EINVAL),
    ] {
        let args = [no_command, attr, size, common, common_size, 0];
        assert_eq!(e.call(BPF, args), gives, "{what}");
    }
    // Without the flag the last two arguments are not looked at.
    e.put(ATTR, &[0; 168]);
    e.put(ATTR, &[2, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0, 1]);
    let fd = e.call(BPF, [0, ATTR, 168, 8, 4097, 0]);
    assert!(fd >= 0, "{fd}");
}

/// What becomes of the log comes before what becomes of the command: where
/// its length cannot be written, then where its text cannot, then one that
/// is too short, then the command's own error. `log_true_size` is the whole
/// text's, with its NUL, in each.
#[test]
fn a_log_s_fault_comes_before_the_command_s() {
    let mut e = Env::new();
    let line = "Invalid map_extra.\n";
    let whole = line.len() as u32 + 1;
    // The last member of the one at the island's end is read only.
    e.island(&[]);
    let split = READ_ONLY - 16;
    let map = |extra: u8| {
        let mut a = [0u8; 168];
        a[..13].copy_from_slice(&[2, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0, 1]);
        a[64] = extra;
        a
    };
    let mut create = |extra: u8, at: u64, level: u32, buf: u64, size: u32| {
        e.put(ATTR, &map(extra));
        e.put(at, &common(level, buf, size));
        e.put(LOG, &[0xee; 64]);
        let r = e.call(BPF, [WITH_COMMON, ATTR, 168, at, 20, 0]);
        (r, e.word(at + 16), e.get(LOG, 24))
    };
    let held = |text: &str| {
        let mut b = text.as_bytes().to_vec();
        b.push(0);
        b.resize(24, 0xee);
        b
    };
    assert_eq!(create(1, split, 1, LOG, 8), (EFAULT, 0, held("extra.\n")));
    assert_eq!(create(1, IN, 1, 8, 64), (EFAULT, whole, vec![0xee; 24]));
    assert_eq!(create(1, IN, 1, LOG, 8), (ENOSPC, whole, held("extra.\n")));
    // BPF_LOG_FIXED, 8: the start of the text, not its end.
    assert_eq!(create(1, IN, 9, LOG, 8), (ENOSPC, whole, held("Invalid")));
    // Just too short, and just long enough.
    let end = held(&line[1..]);
    assert_eq!(create(1, IN, 1, LOG, whole - 1), (ENOSPC, whole, end));
    assert_eq!(create(1, IN, 1, LOG, whole), (EINVAL, whole, held(line)));
    // A level with no buffer only counts.
    let none = vec![0xee; 24];
    assert_eq!(create(1, IN, 1, 0, 0), (EINVAL, whole, none.clone()));
    assert_eq!(create(1, IN, 0, 0, 0), (EINVAL, 0, none.clone()));

    // A map that could be made is not there where its log's length cannot
    // be written: no descriptor, and no ID.
    assert_eq!(create(0, split, 1, LOG, 8), (EFAULT, 0, none.clone()));
    let next_id = |e: &mut Env, command: u64| {
        e.put(ATTR, &[0; 12]);
        e.call(BPF, [command, ATTR, 12, 0, 0, 0])
    };
    assert_eq!(next_id(&mut e, 12), -2);
    assert_eq!(e.map(2, 4, 8, 1, 0), 3);
    // Both ways of access are refused after the log.
    let both = {
        let mut a = map(0);
        a[16] = 1 << 3 | 1 << 4;
        a
    };
    for (at, gives) in [(split, EFAULT), (IN, EINVAL)] {
        e.put(ATTR, &both);
        e.put(at, &common(1, LOG, 64));
        assert_eq!(e.call(BPF, [WITH_COMMON, ATTR, 168, at, 20, 0]), gives);
    }
    assert_eq!(e.word(IN + 16), 0);

    // So for a program: one that is taken, with a log too short.
    e.put(IN, &common(1, LOG, 8));
    e.put(INSNS, &[mov(0, 0), exit()].concat());
    e.put(ATTR, &ProgAttr::new(2).bytes());
    let load = PROG_LOAD | WITH_COMMON;
    assert_eq!(e.call(BPF, [load, ATTR, 168, IN, 20, 0]), ENOSPC);
    e.put(split, &common(1, LOG, LOG_SIZE));
    assert_eq!(e.call(BPF, [load, ATTR, 168, split, 20, 0]), EFAULT);
    assert_eq!(next_id(&mut e, 11), -2);
}

/// The lines of a map's attributes that a program cannot mistake for
/// another's, with more than one wrong: the first is the one logged.
#[test]
fn a_map_s_first_wrong_attribute_is_the_one_logged() {
    let mut e = Env::new();
    let null = e.open("/dev/null", 0) as u32;
    type Fields<'a> = &'a [(usize, u32)];
    // Each field is wrong alone; every row but the last leaves the rows
    // after it wrong too. 16 is the flags: a token (1 << 16), a node.
    let rows: [(Fields<'_>, i64, &str); 13] = [
        (&[(160, 1)], EINVAL, "Invalid attr.\n"),
        (
            &[(60, 1), (52, 1)],
            EINVAL,
            "btf_vmlinux_value_type_id can only be used with struct_ops maps.\n",
        ),
        (
            &[(0, 26), (60, 1), (52, 1)],
            EINVAL,
            "btf_vmlinux_value_type_id is mutually exclusive with btf_key_type_id and \
             btf_value_type_id.\n",
        ),
        (&[(52, 1), (64, 1)], EINVAL, "Invalid btf_value_type_id.\n"),
        (&[(64, 1), (16, 4), (24, 9)], EINVAL, "Invalid map_extra.\n"),
        (&[(16, 4), (24, 9), (0, 99)], EINVAL, "Invalid numa_node.\n"),
        (&[(0, 99), (4, 5)], EINVAL, "Invalid map_type.\n"),
        // The type's own checks have no line.
        (&[(4, 5), (16, 1 << 16), (76, 999)], EINVAL, ""),
        (
            &[(16, 1 << 16), (76, 999), (28, 45)],
            EBADF,
            "Invalid map_token_fd.\n",
        ),
        (
            &[(28, 45), (52, 1), (56, 1), (48, 999)],
            EINVAL,
            "Invalid map_name.\n",
        ),
        (
            &[(52, 1), (56, 1), (48, 999), (88, 1)],
            EBADF,
            "Invalid btf_fd.\n",
        ),
        (&[(52, 1), (56, 1), (48, null)], EINVAL, "Invalid btf_fd.\n"),
        (&[(88, 32)], EINVAL, "Invalid excl_prog_hash_size.\n"),
    ];
    for (wrong, gives, line) in rows {
        let mut a = [0u8; 168];
        a[..13].copy_from_slice(&[2, 0, 0, 0, 4, 0, 0, 0, 8, 0, 0, 0, 1]);
        for &(at, v) in wrong {
            a[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        e.put(ATTR, &a);
        e.put(IN, &common(1, LOG, 128));
        e.put(LOG, &[0; 128]);
        let r = e.call(BPF, [WITH_COMMON, ATTR, 168, IN, 20, 0]);
        let log = e.get(LOG, 128);
        let end = log.iter().position(|&b| b == 0).unwrap();
        let logged = std::str::from_utf8(&log[..end]).unwrap();
        assert_eq!((r, logged), (gives, line), "{wrong:?}");
    }
}

/// Which of a load's two logs is written, and which is told the length: the
/// one with a buffer, or the program's own where neither or both have one.
#[test]
fn a_load_s_log_is_the_one_with_a_buffer() {
    let mut e = Env::new();
    const NONE: (u32, u64, u32) = (0, 0, 0);
    const COUNTS: (u32, u64, u32) = (1, 0, 0);
    const WHOLE: (u32, u64, u32) = (1, LOG, LOG_SIZE);
    #[derive(Debug, PartialEq)]
    enum Told {
        Neither,
        Own,
        Shared,
    }
    let refused = -13;
    for (own, shared, gives, told) in [
        (NONE, NONE, refused, Told::Neither),
        (COUNTS, NONE, refused, Told::Own),
        (NONE, COUNTS, refused, Told::Neither),
        (COUNTS, COUNTS, refused, Told::Own),
        (WHOLE, NONE, refused, Told::Own),
        (WHOLE, COUNTS, refused, Told::Own),
        (NONE, WHOLE, refused, Told::Shared),
        (COUNTS, WHOLE, refused, Told::Shared),
        (WHOLE, WHOLE, refused, Told::Own),
        // Not the same log: the level, the buffer, the size.
        (WHOLE, (2, LOG, LOG_SIZE), EINVAL, Told::Neither),
        (WHOLE, (1, LOG + 1, LOG_SIZE), EINVAL, Told::Neither),
        (WHOLE, (1, LOG, LOG_SIZE - 1), EINVAL, Told::Neither),
        // No log at all, beside one that is.
        ((0, LOG, 8), WHOLE, EINVAL, Told::Neither),
        ((1, LOG, 0), WHOLE, EINVAL, Told::Neither),
        ((1, 0, 8), WHOLE, EINVAL, Told::Neither),
        ((16, 0, 0), WHOLE, EINVAL, Told::Neither),
        (WHOLE, (16, 0, 0), EINVAL, Told::Neither),
        ((1, LOG, 1 << 30), NONE, EINVAL, Told::Neither),
    ] {
        let p = ProgAttr {
            log_level: own.0,
            log_buf: own.1,
            log_size: own.2,
            ..ProgAttr::new(1)
        };
        // R0 is not set.
        e.put(INSNS, &exit());
        e.put(ATTR, &p.bytes());
        e.put(IN, &common(shared.0, shared.1, shared.2));
        e.put(IN + 16, &[0; 4]);
        let r = e.call(BPF, [PROG_LOAD | WITH_COMMON, ATTR, 168, IN, 20, 0]);
        let is = match (e.word(ATTR + 140), e.word(IN + 16)) {
            (0, 0) => Told::Neither,
            (_, 0) => Told::Own,
            (0, _) => Told::Shared,
            both => panic!("{both:?}"),
        };
        assert_eq!((r, is), (gives, told), "{own:?} {shared:?}");
    }
    // A union that ends before the member is told nothing.
    e.put(ATTR, &ProgAttr::logged(1).bytes());
    e.put(ATTR + 140, &[0xee; 4]);
    assert_eq!(e.call(BPF, [PROG_LOAD, ATTR, 140, 0, 0, 0]), refused);
    assert_eq!(e.word(ATTR + 140), 0xeeee_eeee);
}

/// A program refused before its instructions are begun with has the reason
/// alone in its log, without the statistics, as in master (7.0 writes them
/// too).
#[test]
fn a_refusal_before_the_instructions_logs_no_statistics() {
    let mut e = Env::new();
    let mut log = |insns: &[Insn], fd_array: u64, level: u32| {
        e.put(IN, &1000i32.to_le_bytes());
        e.put(LOG, &[0; 2048]);
        let p = ProgAttr {
            fd_array,
            fd_array_cnt: u32::from(fd_array != 0),
            log_level: level,
            ..ProgAttr::logged(insns.len() as u32)
        };
        let r = e.load_with(insns, &p);
        let text = e.get(LOG, 2048);
        let end = text.iter().position(|&b| b == 0).unwrap();
        (r, String::from_utf8(text[..end].to_vec()).unwrap())
    };
    let program = [mov(0, 0), exit()];
    // 1: the log, 4: the statistics.
    for level in [1, 5] {
        assert_eq!(
            log(&program, IN, level),
            (
                -9,
                "fd 1000 is not pointing to valid bpf_map or btf\n".into()
            )
        );
        assert_eq!(log(&program, 8, level), (-14, String::new()));
        assert_eq!(
            log(&[mov(0, 0), i(0x18, 0, 0, 0, 0)], 0, level),
            (-22, "invalid bpf_ld_imm64 insn\n".into())
        );
    }
    // A refusal on a path has them, after master's explanation.
    let (r, text) = log(&[exit()], 0, 1);
    assert_eq!(r, -13);
    assert!(
        text.starts_with("0: R1=ctx() R10=fp0\n0: (95) exit\nR0 !read_ok\n\nVerification failed: ")
            && text.contains("\nprocessed 1 insns "),
        "{text}"
    );
}

/// With `BPF_LOG_STATS`, a line for each function after the most stack a
/// chain of calls takes, as master writes them (c2e6c7de8830): what it
/// processed itself and with its callees, and its stack. They are written
/// for a refusal too, of the functions found by then.
#[test]
fn the_statistics_give_each_function_s_share() {
    let mut e = Env::new();
    let mut log = |insns: &[Insn]| {
        e.put(LOG, &[0; 1024]);
        let p = ProgAttr {
            log_level: 4,
            ..ProgAttr::logged(insns.len() as u32)
        };
        let r = e.load_with(insns, &p);
        let text = e.get(LOG, 1024);
        let end = text.iter().position(|&b| b == 0).unwrap();
        let text = String::from_utf8(text[..end].to_vec()).unwrap();
        let tail = |n| {
            format!(
                "processed {n} insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n"
            )
        };
        (r.signum(), text, tail)
    };
    let to = |by: i32| i(0x85, 0, 1, 0, by);
    // The function, called twice, after the main program.
    let (r, text, tail) = log(&[
        st_w(10, -8, 1),
        to(3),
        to(2),
        mov(0, 0),
        exit(),
        st_w(10, -16, 1),
        mov(0, 1),
        exit(),
    ]);
    assert_eq!(r, 1);
    assert_eq!(
        text,
        "verification time 0 usec\nstack depth max 32\n\
         subprog 0 (<unknown>) main insns_self 5 insns_total 11 stack 8\n\
         subprog 1 (<unknown>) static insns_self 6 insns_total 6 stack 16\n"
            .to_owned()
            + &tail(11)
    );
    // Refused in the function, which reads R6: what was processed until
    // then.
    let (r, text, tail) = log(&[to(2), mov(0, 0), exit(), mov_reg(0, 6), exit()]);
    assert_eq!(r, -1);
    assert_eq!(
        text,
        "R6 !read_ok\nverification time 0 usec\nstack depth max 0\n\
         subprog 0 (<unknown>) main insns_self 1 insns_total 2 stack 0\n\
         subprog 1 (<unknown>) static insns_self 1 insns_total 1 stack 0\n"
            .to_owned()
            + &tail(2)
    );
    // Refused while the functions are found: those before, with nothing.
    let (r, text, tail) = log(&[to(2), to(-10), exit(), mov(0, 0), exit()]);
    assert_eq!(r, -1);
    assert_eq!(
        text,
        "call to invalid destination\nverification time 0 usec\nstack depth max 0\n\
         subprog 0 (<unknown>) main insns_self 0 insns_total 0 stack 0\n\
         subprog 1 (<unknown>) static insns_self 0 insns_total 0 stack 0\n"
            .to_owned()
            + &tail(0)
    );
}

/// Master names the call that closes a circle of calls as it meets it:
/// from the first function, each function's calls in the order a walk of
/// its instructions finishes them, the last first in a straight line. Here
/// the main program's second call, to the first function, comes before its
/// first, so the circle is closed by the second function's call (6), not
/// the first function's (4).
#[test]
fn a_circle_of_calls_is_explained_where_master_closes_it() {
    let mut e = Env::new();
    let to = |by: i32| i(0x85, 0, 1, 0, by);
    let insns = [
        to(5),
        to(2),
        mov(0, 0),
        exit(),
        to(1),
        exit(),
        to(-3),
        exit(),
    ];
    e.put(LOG, &[0; 2048]);
    let p = ProgAttr {
        log_level: 1,
        ..ProgAttr::logged(insns.len() as u32)
    };
    assert_eq!(e.load_with(&insns, &p), -22);
    let text = e.get(LOG, 2048);
    let end = text.iter().position(|&b| b == 0).unwrap();
    let text = String::from_utf8(text[..end].to_vec()).unwrap();
    assert_eq!(
        text,
        "recursive call from () to ()\n\
         \nVerification failed: Program Structure: Recursive subprogram call\n\
         \nReason:\n  \
         This bpf2bpf call would make the subprogram call graph recursive. The verifier requires a finite,\n  \
         acyclic call graph so it can bound stack depth and analysis.\n\
         \nAt:\n  insn 6\n       | ^-- error: recursive subprogram call\n  \
         Instruction context:\n      4 | (85) call pc+1\n      5 | (95) exit\n  >>> 6 | (85) call pc-3\n      \
         7 | (95) exit\n\
         \nSuggestion:\n  \
         Rewrite the recursion as an explicit bounded loop, or split the logic so subprogram calls do not\n  \
         form a cycle.\n\
         \nprocessed 0 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n"
    );
}

/// At level 1 master explains a refusal of a path's registers or memory
/// with what the path did before that led to it (its "causal path"): each
/// branch it took, and what happened to the register, back through the
/// moves that copied it and to the value that did not read the one before.
/// Past 64 of those, the first and last 32. The texts are master's.
#[test]
fn a_refusal_on_a_path_is_explained_with_what_led_to_it() {
    let mut e = Env::new();
    let array = e.map(2, 4, 8, 1, 0);
    let hash = e.map(1, 4, 8, 1, 0);
    let mut explained = |insns: &[Insn]| -> String {
        e.put(LOG, &[0; LOG_SIZE as usize]);
        let p = ProgAttr::logged(insns.len() as u32);
        assert_eq!(e.load_with(insns, &p), -13);
        let text = e.get(LOG, LOG_SIZE as usize);
        let end = text.iter().position(|&b| b == 0).unwrap();
        let text = String::from_utf8(text[..end].to_vec()).unwrap();
        let from = text.find("Verification failed: ").unwrap();
        let to = text.find("\nprocessed ").unwrap();
        text[from..to].to_owned()
    };
    let adds = |n: usize| {
        let mut p = vec![mov(1, 0)];
        p.extend(std::iter::repeat_n(add(1, 1), n));
        p.extend([ldx_w(0, 1, 0), exit()]);
        p
    };
    // Master writes a map's BPF_LD_IMM64 with the map's kernel address,
    // here with its descriptor.
    let address = |text: &str| text.replace("0xffff8aa30fef4000", &format!("{array:#x}"));
    // a register never written
    assert_eq!(
        explained(&[mov_reg(0, 2), exit()]),
        address(
            r#"Verification failed: Register Type Safety: Unreadable register

Reason:
  R2 has never been initialized on this path, so the verifier cannot use it as an input.

At:
  insn 0
       | ^-- error: R2 is not readable
  Instruction context:
  >>> 0 | (bf) r0 = r2
      1 | (95) exit

Causal path:
  no retained diagnostic events on this path

Suggestion:
  Initialize R2 on every path before this instruction.
"#
        )
    );
    // R0 at the exit
    assert_eq!(
        explained(&[exit()]),
        address(
            r#"Verification failed: Register Type Safety: Unreadable register

Reason:
  R0 has never been initialized on this path, so the verifier cannot use it as an input.

At:
  insn 0
       | ^-- error: R0 is not readable
  Instruction context:
  >>> 0 | (95) exit

Causal path:
  no retained diagnostic events on this path

Suggestion:
  Initialize R0 on every path before this instruction.
"#
        )
    );
    // a register a call clobbers
    assert_eq!(
        explained(&[mov(2, 1), call(7), mov_reg(0, 2), exit()]),
        address(
            r#"Verification failed: Register Type Safety: Unreadable register

Reason:
  R2 is not readable here. A previous operation invalidated this register, so the verifier cannot
  use it as an input.

At:
  insn 2
       | ^-- error: R2 is not readable
  Instruction context:
      0 | (b7) r2 = 1
      1 | (85) call bpf_get_prandom_u32#7
  >>> 2 | (bf) r0 = r2
      3 | (95) exit

Causal path:
  insn 0
       | ^-- update: R2 changed from uninitialized value to integer scalar value 1
  Instruction context:
  >>> 0 | (b7) r2 = 1
      1 | (85) call bpf_get_prandom_u32#7
      2 | (bf) r0 = r2

  insn 1
       | ^-- invalidated: R2: call invalidated this caller-saved register; previous value was
       |     integer scalar value 1
  Instruction context:
      0 | (b7) r2 = 1
  >>> 1 | (85) call bpf_get_prandom_u32#7
      2 | (bf) r0 = r2
      3 | (95) exit

Suggestion:
  Avoid using the register after it is invalidated, or initialize it again before this instruction.
"#
        )
    );
    // a register written on one way only
    assert_eq!(
        explained(&[call(7), jeq(0, 0, 1), mov(3, 1), mov_reg(0, 3), exit()]),
        address(
            r#"Verification failed: Register Type Safety: Unreadable register

Reason:
  R3 has never been initialized on this path, so the verifier cannot use it as an input.

At:
  insn 3
       | ^-- error: R3 is not readable
  Instruction context:
      1 | (15) if r0 == 0x0 goto pc+1
      2 | (b7) r3 = 1
  >>> 3 | (bf) r0 = r3
      4 | (95) exit

Causal path:
  insn 1
       | ^-- branch: took the true branch of this conditional, goto followed
  Instruction context:
      0 | (85) call bpf_get_prandom_u32#7
  >>> 1 | (15) if r0 == 0x0 goto pc+1
      2 | (b7) r3 = 1
      3 | (bf) r0 = r3

Suggestion:
  Initialize R3 on every path before this instruction.
"#
        )
    );
    // a scalar for the context
    assert_eq!(
        explained(&[mov(1, 1), call(46), exit()]),
        address(
            r#"Verification failed: Call Type Safety: Invalid call argument

Reason:
  The first argument (R1) to bpf_get_socket_cookie does not satisfy the verifier contract: it has
  type scalar, but this argument accepts ctx.

At:
  insn 1
       | ^-- error: invalid first argument (R1) for bpf_get_socket_cookie
  Instruction context:
      0 | (b7) r1 = 1
  >>> 1 | (85) call bpf_get_socket_cookie#46
      2 | (95) exit

Causal path:
  insn 0
       | ^-- update: R1 changed from context pointer at offset 0 to integer scalar value 1
  Instruction context:
  >>> 0 | (b7) r1 = 1
      1 | (85) call bpf_get_socket_cookie#46
      2 | (95) exit

Suggestion:
  Pass the original program context pointer or preserve it before modifying registers.
"#
        )
    );
    // a scalar read through
    assert_eq!(
        explained(&[mov(1, 0), ldx_w(0, 1, 0), exit()]),
        address(
            r#"Verification failed: Register Type Safety: Invalid dereference

Reason:
  R1 is an integer scalar here, not a pointer to memory.

At:
  insn 1
       | ^-- error: invalid dereference of R1 (an integer scalar)
  Instruction context:
      0 | (b7) r1 = 0
  >>> 1 | (61) r0 = *(u32 *)(r1 +0)
      2 | (95) exit

Causal path:
  insn 0
       | ^-- update: R1 changed from context pointer at offset 0 to integer scalar value 0
  Instruction context:
  >>> 0 | (b7) r1 = 0
      1 | (61) r0 = *(u32 *)(r1 +0)
      2 | (95) exit

Suggestion:
  Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar
  arithmetic, helper calls, or other operations that can invalidate it.
"#
        )
    );
    // a scalar moved and read through
    assert_eq!(
        explained(&[call(7), mov_reg(1, 0), add(1, 8), ldx_w(0, 1, 0), exit()]),
        address(
            r#"Verification failed: Register Type Safety: Invalid dereference

Reason:
  R1 is an integer scalar here, not a pointer to memory.

At:
  insn 3
       | ^-- error: invalid dereference of R1 (an integer scalar)
  Instruction context:
      1 | (bf) r1 = r0
      2 | (07) r1 += 8
  >>> 3 | (61) r0 = *(u32 *)(r1 +0)
      4 | (95) exit

Causal path:
  insn 0
       | ^-- update: R0 changed from uninitialized value to integer scalar with unknown value
  Instruction context:
  >>> 0 | (85) call bpf_get_prandom_u32#7
      1 | (bf) r1 = r0
      2 | (07) r1 += 8

  insn 1
       | ^-- update: R1 changed from uninitialized value to integer scalar with unknown value
  Instruction context:
      0 | (85) call bpf_get_prandom_u32#7
  >>> 1 | (bf) r1 = r0
      2 | (07) r1 += 8
      3 | (61) r0 = *(u32 *)(r1 +0)

Suggestion:
  Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar
  arithmetic, helper calls, or other operations that can invalidate it.
"#
        )
    );
    // past the value
    assert_eq!(
        explained(
            &[
                &key4(array)[..],
                &[call(1), jeq(0, 0, 1), ldx_dw(0, 0, 8), exit()]
            ]
            .concat()
        ),
        address(
            r#"Verification failed: Memory Safety: Access outside bounds

Reason:
  The verifier cannot prove offset + access_size <= object_size. Here, the minimal bound for a
  memory access is 8 and is outside of the object of size 8. R0 is map_value; offset is constant 8;
  access_size is 8; object_size is 8.

At:
  insn 7
       | ^-- error: access may be outside object bounds
  Instruction context:
      5 | (85) call bpf_map_lookup_elem#1
      6 | (15) if r0 == 0x0 goto pc+1
  >>> 7 | (79) r0 = *(u64 *)(r0 +8)
      8 | (95) exit

Causal path:
  insn 5
       | ^-- update: R0 changed from uninitialized value to map value at offset 0
  Instruction context:
      3 | (bf) r2 = r10
      4 | (07) r2 += -4
  >>> 5 | (85) call bpf_map_lookup_elem#1
      6 | (15) if r0 == 0x0 goto pc+1
      7 | (79) r0 = *(u64 *)(r0 +8)

  insn 6
       | ^-- branch: took the false branch of this conditional, goto not followed
  Instruction context:
      4 | (07) r2 += -4
      5 | (85) call bpf_map_lookup_elem#1
  >>> 6 | (15) if r0 == 0x0 goto pc+1
      7 | (79) r0 = *(u64 *)(r0 +8)
      8 | (95) exit

Suggestion:
  Add or adjust a bounds check that proves offset + access_size stays within the object.
"#
        )
    );
    // past the value moved
    assert_eq!(
        explained(
            &[
                &key4(array)[..],
                &[call(1), jeq(0, 0, 2), add(0, 4), ldx_dw(0, 0, 0), exit()]
            ]
            .concat()
        ),
        address(
            r#"Verification failed: Memory Safety: Access outside bounds

Reason:
  The verifier cannot prove offset + access_size <= object_size. Here, the minimal bound for a
  memory access is 4 and is outside of the object of size 8. R0 is map_value; offset is constant 4;
  access_size is 8; object_size is 8.

At:
  insn 8
       | ^-- error: access may be outside object bounds
  Instruction context:
      6 | (15) if r0 == 0x0 goto pc+2
      7 | (07) r0 += 4
  >>> 8 | (79) r0 = *(u64 *)(r0 +0)
      9 | (95) exit

Causal path:
  insn 5
       | ^-- update: R0 changed from uninitialized value to map value at offset 0
  Instruction context:
      3 | (bf) r2 = r10
      4 | (07) r2 += -4
  >>> 5 | (85) call bpf_map_lookup_elem#1
      6 | (15) if r0 == 0x0 goto pc+2
      7 | (07) r0 += 4

  insn 6
       | ^-- branch: took the false branch of this conditional, goto not followed
  Instruction context:
      4 | (07) r2 += -4
      5 | (85) call bpf_map_lookup_elem#1
  >>> 6 | (15) if r0 == 0x0 goto pc+2
      7 | (07) r0 += 4
      8 | (79) r0 = *(u64 *)(r0 +0)

  insn 7
       | ^-- update: R0 changed from map value at offset 0 to map value at offset 4
  Instruction context:
      5 | (85) call bpf_map_lookup_elem#1
      6 | (15) if r0 == 0x0 goto pc+2
  >>> 7 | (07) r0 += 4
      8 | (79) r0 = *(u64 *)(r0 +0)
      9 | (95) exit

Suggestion:
  Add or adjust a bounds check that proves offset + access_size stays within the object.
"#
        )
    );
    // the value at an index
    assert_eq!(
        explained(
            &[
                &key4(array)[..],
                &[
                    call(1),
                    jeq(0, 0, 5),
                    mov_reg(6, 0),
                    call(7),
                    i(0x57, 0, 0, 0, 15),
                    i(0x0f, 6, 0, 0, 0),
                    ldx_dw(0, 6, 0),
                    exit()
                ]
            ]
            .concat()
        ),
        address(
            r#"Verification failed: Memory Safety: Access outside bounds

Reason:
  The verifier cannot prove offset + access_size <= object_size. Here, the maximal bound for a
  memory access is 23: start 15 + access_size 8, beyond object_size 8. R6 is map_value; offset is
  variable: known bits 0x0, unknown mask 0xf; signed range [0, 15], unsigned range [0, 15];
  access_size is 8; object_size is 8.

At:
  insn 11
       | ^-- error: access may be outside object bounds
  Instruction context:
       9 | (57) r0 &= 15
      10 | (0f) r6 += r0
  >>> 11 | (79) r0 = *(u64 *)(r6 +0)
      12 | (95) exit

Causal path:
  insn 5
       | ^-- update: R0 changed from uninitialized value to map value at offset 0
  Instruction context:
       3 | (bf) r2 = r10
       4 | (07) r2 += -4
  >>>  5 | (85) call bpf_map_lookup_elem#1
       6 | (15) if r0 == 0x0 goto pc+5
       7 | (bf) r6 = r0

  insn 6
       | ^-- branch: took the false branch of this conditional, goto not followed
  Instruction context:
       4 | (07) r2 += -4
       5 | (85) call bpf_map_lookup_elem#1
  >>>  6 | (15) if r0 == 0x0 goto pc+5
       7 | (bf) r6 = r0
       8 | (85) call bpf_get_prandom_u32#7

  insn 7
       | ^-- update: R6 changed from uninitialized value to map value at offset 0
  Instruction context:
       5 | (85) call bpf_map_lookup_elem#1
       6 | (15) if r0 == 0x0 goto pc+5
  >>>  7 | (bf) r6 = r0
       8 | (85) call bpf_get_prandom_u32#7
       9 | (57) r0 &= 15

  insn 10
       | ^-- update: R6 changed from map value at offset 0 to map value with variable offset: known
       |     bits 0x0, unknown mask 0xf, signed range [0, 15], unsigned range [0, 15]
  Instruction context:
       8 | (85) call bpf_get_prandom_u32#7
       9 | (57) r0 &= 15
  >>> 10 | (0f) r6 += r0
      11 | (79) r0 = *(u64 *)(r6 +0)
      12 | (95) exit

Suggestion:
  Add or adjust a bounds check that proves offset + access_size stays within the object.
"#
        )
    );
    // the map's pointer moved
    assert_eq!(
        explained(&[
            i(0x18, 1, 1, 0, array as i32),
            i(0, 0, 0, 0, 0),
            add(1, 8),
            mov(0, 0),
            exit()
        ]),
        address(
            r#"Verification failed: Register Type Safety: Pointer arithmetic is not allowed

Reason:
  R1 holds map_ptr. This pointer kind does not allow offset arithmetic.

At:
  insn 2
       | ^-- error: pointer arithmetic is not allowed
  Instruction context:
      0 | (18) r1 = 0xffff8aa30fef4000
  >>> 2 | (07) r1 += 8
      3 | (b7) r0 = 0
      4 | (95) exit

Causal path:
  insn 0
       | ^-- update: R1 changed from integer scalar with unknown value to map pointer
  Instruction context:
  >>> 0 | (18) r1 = 0xffff8aa30fef4000
      2 | (07) r1 += 8

Suggestion:
  Do not change this pointer's offset; use it only in operations accepted for its kind.
"#
        )
    );
    // a key of a scalar
    assert_eq!(
        explained(&[
            i(0x18, 1, 1, 0, array as i32),
            i(0, 0, 0, 0, 0),
            mov(2, 0),
            call(1),
            mov(0, 0),
            exit()
        ]),
        address(
            r#"Verification failed: Call Type Safety: Invalid call argument

Reason:
  The second argument (R2) to bpf_map_lookup_elem does not satisfy the verifier contract: the
  pointer may be NULL, but this call requires a non-NULL pointer.

At:
  insn 3
       | ^-- error: invalid second argument (R2) for bpf_map_lookup_elem
  Instruction context:
      2 | (b7) r2 = 0
  >>> 3 | (85) call bpf_map_lookup_elem#1
      4 | (b7) r0 = 0
      5 | (95) exit

Causal path:
  insn 2
       | ^-- update: R2 changed from uninitialized value to integer scalar value 0
  Instruction context:
      0 | (18) r1 = 0xffff8aa30fef4000
  >>> 2 | (b7) r2 = 0
      3 | (85) call bpf_map_lookup_elem#1
      4 | (b7) r0 = 0

Suggestion:
  Add a NULL check and make the call only on the non-NULL path.
"#
        )
    );
    // a constant over a constant
    assert_eq!(
        explained(&[mov(1, 1), mov(1, 2), ldx_w(0, 1, 0), exit()]),
        address(
            r#"Verification failed: Register Type Safety: Invalid dereference

Reason:
  R1 is an integer scalar here, not a pointer to memory.

At:
  insn 2
       | ^-- error: invalid dereference of R1 (an integer scalar)
  Instruction context:
      0 | (b7) r1 = 1
      1 | (b7) r1 = 2
  >>> 2 | (61) r0 = *(u32 *)(r1 +0)
      3 | (95) exit

Causal path:
  insn 1
       | ^-- update: R1 changed from integer scalar value 1 to integer scalar value 2
  Instruction context:
      0 | (b7) r1 = 1
  >>> 1 | (b7) r1 = 2
      2 | (61) r0 = *(u32 *)(r1 +0)
      3 | (95) exit

Suggestion:
  Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar
  arithmetic, helper calls, or other operations that can invalidate it.
"#
        )
    );
    // a call's result over a constant
    assert_eq!(
        explained(&[mov(0, 1), call(7), mov_reg(1, 0), ldx_w(0, 1, 0), exit()]),
        address(
            r#"Verification failed: Register Type Safety: Invalid dereference

Reason:
  R1 is an integer scalar here, not a pointer to memory.

At:
  insn 3
       | ^-- error: invalid dereference of R1 (an integer scalar)
  Instruction context:
      1 | (85) call bpf_get_prandom_u32#7
      2 | (bf) r1 = r0
  >>> 3 | (61) r0 = *(u32 *)(r1 +0)
      4 | (95) exit

Causal path:
  insn 1
       | ^-- update: R0 changed from integer scalar value 1 to integer scalar with unknown value
  Instruction context:
      0 | (b7) r0 = 1
  >>> 1 | (85) call bpf_get_prandom_u32#7
      2 | (bf) r1 = r0
      3 | (61) r0 = *(u32 *)(r1 +0)

  insn 2
       | ^-- update: R1 changed from uninitialized value to integer scalar with unknown value
  Instruction context:
      0 | (b7) r0 = 1
      1 | (85) call bpf_get_prandom_u32#7
  >>> 2 | (bf) r1 = r0
      3 | (61) r0 = *(u32 *)(r1 +0)
      4 | (95) exit

Suggestion:
  Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar
  arithmetic, helper calls, or other operations that can invalidate it.
"#
        )
    );
    // a load over a constant
    assert_eq!(
        explained(&[mov(6, 1), ldx_w(6, 1, 0), ldx_w(0, 6, 0), exit()]),
        address(
            r#"Verification failed: Register Type Safety: Invalid dereference

Reason:
  R6 is an integer scalar here, not a pointer to memory.

At:
  insn 2
       | ^-- error: invalid dereference of R6 (an integer scalar)
  Instruction context:
      0 | (b7) r6 = 1
      1 | (61) r6 = *(u32 *)(r1 +0)
  >>> 2 | (61) r0 = *(u32 *)(r6 +0)
      3 | (95) exit

Causal path:
  insn 1
       | ^-- update: R6 changed from integer scalar value 1 to integer scalar with signed range [0,
       |     4294967295], unsigned range [0, 4294967295]
  Instruction context:
      0 | (b7) r6 = 1
  >>> 1 | (61) r6 = *(u32 *)(r1 +0)
      2 | (61) r0 = *(u32 *)(r6 +0)
      3 | (95) exit

Suggestion:
  Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar
  arithmetic, helper calls, or other operations that can invalidate it.
"#
        )
    );
    // a copy over a constant
    assert_eq!(
        explained(&[mov(1, 1), mov(2, 5), mov_reg(1, 2), ldx_w(0, 1, 0), exit()]),
        address(
            r#"Verification failed: Register Type Safety: Invalid dereference

Reason:
  R1 is an integer scalar here, not a pointer to memory.

At:
  insn 3
       | ^-- error: invalid dereference of R1 (an integer scalar)
  Instruction context:
      1 | (b7) r2 = 5
      2 | (bf) r1 = r2
  >>> 3 | (61) r0 = *(u32 *)(r1 +0)
      4 | (95) exit

Causal path:
  insn 1
       | ^-- update: R2 changed from uninitialized value to integer scalar value 5
  Instruction context:
      0 | (b7) r1 = 1
  >>> 1 | (b7) r2 = 5
      2 | (bf) r1 = r2
      3 | (61) r0 = *(u32 *)(r1 +0)

  insn 2
       | ^-- update: R1 changed from integer scalar value 1 to integer scalar value 5
  Instruction context:
      0 | (b7) r1 = 1
      1 | (b7) r2 = 5
  >>> 2 | (bf) r1 = r2
      3 | (61) r0 = *(u32 *)(r1 +0)
      4 | (95) exit

Suggestion:
  Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar
  arithmetic, helper calls, or other operations that can invalidate it.
"#
        )
    );
    // an add of a register
    assert_eq!(
        explained(&[
            mov(1, 1),
            mov(2, 5),
            i(0x0f, 1, 2, 0, 0),
            ldx_w(0, 1, 0),
            exit()
        ]),
        address(
            r#"Verification failed: Register Type Safety: Invalid dereference

Reason:
  R1 is an integer scalar here, not a pointer to memory.

At:
  insn 3
       | ^-- error: invalid dereference of R1 (an integer scalar)
  Instruction context:
      1 | (b7) r2 = 5
      2 | (0f) r1 += r2
  >>> 3 | (61) r0 = *(u32 *)(r1 +0)
      4 | (95) exit

Causal path:
  insn 0
       | ^-- update: R1 changed from context pointer at offset 0 to integer scalar value 1
  Instruction context:
  >>> 0 | (b7) r1 = 1
      1 | (b7) r2 = 5
      2 | (0f) r1 += r2

  insn 2
       | ^-- update: R1 changed from integer scalar value 1 to integer scalar value 6
  Instruction context:
      0 | (b7) r1 = 1
      1 | (b7) r2 = 5
  >>> 2 | (0f) r1 += r2
      3 | (61) r0 = *(u32 *)(r1 +0)
      4 | (95) exit

Suggestion:
  Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar
  arithmetic, helper calls, or other operations that can invalidate it.
"#
        )
    );
    // a register cleared by a call, then set
    assert_eq!(
        explained(&[
            mov(2, 1),
            call(7),
            mov(2, 3),
            mov_reg(1, 2),
            ldx_w(0, 1, 0),
            exit()
        ]),
        address(
            r#"Verification failed: Register Type Safety: Invalid dereference

Reason:
  R1 is an integer scalar here, not a pointer to memory.

At:
  insn 4
       | ^-- error: invalid dereference of R1 (an integer scalar)
  Instruction context:
      2 | (b7) r2 = 3
      3 | (bf) r1 = r2
  >>> 4 | (61) r0 = *(u32 *)(r1 +0)
      5 | (95) exit

Causal path:
  insn 2
       | ^-- update: R2 changed from uninitialized value to integer scalar value 3
  Instruction context:
      0 | (b7) r2 = 1
      1 | (85) call bpf_get_prandom_u32#7
  >>> 2 | (b7) r2 = 3
      3 | (bf) r1 = r2
      4 | (61) r0 = *(u32 *)(r1 +0)

  insn 3
       | ^-- update: R1 changed from uninitialized value to integer scalar value 3
  Instruction context:
      1 | (85) call bpf_get_prandom_u32#7
      2 | (b7) r2 = 3
  >>> 3 | (bf) r1 = r2
      4 | (61) r0 = *(u32 *)(r1 +0)
      5 | (95) exit

Suggestion:
  Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar
  arithmetic, helper calls, or other operations that can invalidate it.
"#
        )
    );
    // the stack's pointer moved
    assert_eq!(
        explained(&[mov_reg(2, 10), add(2, -8), call(7), mov_reg(0, 2), exit()]),
        address(
            r#"Verification failed: Register Type Safety: Unreadable register

Reason:
  R2 is not readable here. A previous operation invalidated this register, so the verifier cannot
  use it as an input.

At:
  insn 3
       | ^-- error: R2 is not readable
  Instruction context:
      1 | (07) r2 += -8
      2 | (85) call bpf_get_prandom_u32#7
  >>> 3 | (bf) r0 = r2
      4 | (95) exit

Causal path:
  insn 0
       | ^-- update: R2 changed from uninitialized value to stack pointer at offset 0
  Instruction context:
  >>> 0 | (bf) r2 = r10
      1 | (07) r2 += -8
      2 | (85) call bpf_get_prandom_u32#7

  insn 1
       | ^-- update: R2 changed from stack pointer at offset 0 to stack pointer at offset -8
  Instruction context:
      0 | (bf) r2 = r10
  >>> 1 | (07) r2 += -8
      2 | (85) call bpf_get_prandom_u32#7
      3 | (bf) r0 = r2

  insn 2
       | ^-- invalidated: R2: call invalidated this caller-saved register; previous value was stack
       |     pointer at offset -8
  Instruction context:
      0 | (bf) r2 = r10
      1 | (07) r2 += -8
  >>> 2 | (85) call bpf_get_prandom_u32#7
      3 | (bf) r0 = r2
      4 | (95) exit

Suggestion:
  Avoid using the register after it is invalidated, or initialize it again before this instruction.
"#
        )
    );
    // a 32-bit constant
    assert_eq!(
        explained(&[i(0xb4, 2, 0, 0, -1), call(7), mov_reg(0, 2), exit()]),
        address(
            r#"Verification failed: Register Type Safety: Unreadable register

Reason:
  R2 is not readable here. A previous operation invalidated this register, so the verifier cannot
  use it as an input.

At:
  insn 2
       | ^-- error: R2 is not readable
  Instruction context:
      0 | (b4) w2 = -1
      1 | (85) call bpf_get_prandom_u32#7
  >>> 2 | (bf) r0 = r2
      3 | (95) exit

Causal path:
  insn 0
       | ^-- update: R2 changed from uninitialized value to integer scalar value 4294967295
  Instruction context:
  >>> 0 | (b4) w2 = -1
      1 | (85) call bpf_get_prandom_u32#7
      2 | (bf) r0 = r2

  insn 1
       | ^-- invalidated: R2: call invalidated this caller-saved register; previous value was
       |     integer scalar value 4294967295
  Instruction context:
      0 | (b4) w2 = -1
  >>> 1 | (85) call bpf_get_prandom_u32#7
      2 | (bf) r0 = r2
      3 | (95) exit

Suggestion:
  Avoid using the register after it is invalidated, or initialize it again before this instruction.
"#
        )
    );
    // a signed range
    assert_eq!(
        explained(&[
            call(7),
            mov_reg(2, 0),
            i(0x57, 2, 0, 0, 15),
            add(2, -8),
            call(7),
            mov_reg(0, 2),
            exit()
        ]),
        address(
            r#"Verification failed: Register Type Safety: Unreadable register

Reason:
  R2 is not readable here. A previous operation invalidated this register, so the verifier cannot
  use it as an input.

At:
  insn 5
       | ^-- error: R2 is not readable
  Instruction context:
      3 | (07) r2 += -8
      4 | (85) call bpf_get_prandom_u32#7
  >>> 5 | (bf) r0 = r2
      6 | (95) exit

Causal path:
  insn 0
       | ^-- update: R0 changed from uninitialized value to integer scalar with unknown value
  Instruction context:
  >>> 0 | (85) call bpf_get_prandom_u32#7
      1 | (bf) r2 = r0
      2 | (57) r2 &= 15

  insn 1
       | ^-- update: R2 changed from uninitialized value to integer scalar with unknown value
  Instruction context:
      0 | (85) call bpf_get_prandom_u32#7
  >>> 1 | (bf) r2 = r0
      2 | (57) r2 &= 15
      3 | (07) r2 += -8

  insn 2
       | ^-- update: R2 changed from integer scalar with unknown value to integer scalar with signed
       |     range [0, 15], unsigned range [0, 15]
  Instruction context:
      0 | (85) call bpf_get_prandom_u32#7
      1 | (bf) r2 = r0
  >>> 2 | (57) r2 &= 15
      3 | (07) r2 += -8
      4 | (85) call bpf_get_prandom_u32#7

  insn 3
       | ^-- update: R2 changed from integer scalar with signed range [0, 15], unsigned range [0,
       |     15] to integer scalar with signed range [-8, 7], unsigned range [0, U64_MAX]
  Instruction context:
      1 | (bf) r2 = r0
      2 | (57) r2 &= 15
  >>> 3 | (07) r2 += -8
      4 | (85) call bpf_get_prandom_u32#7
      5 | (bf) r0 = r2

  insn 4
       | ^-- invalidated: R2: call invalidated this caller-saved register; previous value was
       |     integer scalar with signed range [-8, 7], unsigned range [0, U64_MAX]
  Instruction context:
      2 | (57) r2 &= 15
      3 | (07) r2 += -8
  >>> 4 | (85) call bpf_get_prandom_u32#7
      5 | (bf) r0 = r2
      6 | (95) exit

Suggestion:
  Avoid using the register after it is invalidated, or initialize it again before this instruction.
"#
        )
    );
    // a hash's value before its check
    assert_eq!(
        explained(
            &[
                &key4(hash)[..],
                &[call(1), mov_reg(2, 0), call(7), mov_reg(0, 2), exit()]
            ]
            .concat()
        ),
        address(
            r#"Verification failed: Register Type Safety: Unreadable register

Reason:
  R2 is not readable here. A previous operation invalidated this register, so the verifier cannot
  use it as an input.

At:
  insn 8
       | ^-- error: R2 is not readable
  Instruction context:
      6 | (bf) r2 = r0
      7 | (85) call bpf_get_prandom_u32#7
  >>> 8 | (bf) r0 = r2
      9 | (95) exit

Causal path:
  insn 5
       | ^-- update: R0 changed from uninitialized value to nullable map value at offset 0
  Instruction context:
      3 | (bf) r2 = r10
      4 | (07) r2 += -4
  >>> 5 | (85) call bpf_map_lookup_elem#1
      6 | (bf) r2 = r0
      7 | (85) call bpf_get_prandom_u32#7

  insn 6
       | ^-- update: R2 changed from uninitialized value to nullable map value at offset 0
  Instruction context:
      4 | (07) r2 += -4
      5 | (85) call bpf_map_lookup_elem#1
  >>> 6 | (bf) r2 = r0
      7 | (85) call bpf_get_prandom_u32#7
      8 | (bf) r0 = r2

  insn 7
       | ^-- invalidated: R2: call invalidated this caller-saved register; previous value was
       |     nullable map value at offset 0
  Instruction context:
      5 | (85) call bpf_map_lookup_elem#1
      6 | (bf) r2 = r0
  >>> 7 | (85) call bpf_get_prandom_u32#7
      8 | (bf) r0 = r2
      9 | (95) exit

Suggestion:
  Avoid using the register after it is invalidated, or initialize it again before this instruction.
"#
        )
    );
    // 70 adds
    assert_eq!(
        explained(&adds(70)),
        address(
            r#"Verification failed: Register Type Safety: Invalid dereference

Reason:
  R1 is an integer scalar here, not a pointer to memory.

At:
  insn 71
       | ^-- error: invalid dereference of R1 (an integer scalar)
  Instruction context:
      69 | (07) r1 += 1
      70 | (07) r1 += 1
  >>> 71 | (61) r0 = *(u32 *)(r1 +0)
      72 | (95) exit

Causal path:
  insn 0
       | ^-- update: R1 changed from context pointer at offset 0 to integer scalar value 0
  Instruction context:
  >>>  0 | (b7) r1 = 0
       1 | (07) r1 += 1
       2 | (07) r1 += 1

  insn 1
       | ^-- update: R1 changed from integer scalar value 0 to integer scalar value 1
  Instruction context:
       0 | (b7) r1 = 0
  >>>  1 | (07) r1 += 1
       2 | (07) r1 += 1
       3 | (07) r1 += 1

  insn 2
       | ^-- update: R1 changed from integer scalar value 1 to integer scalar value 2
  Instruction context:
       0 | (b7) r1 = 0
       1 | (07) r1 += 1
  >>>  2 | (07) r1 += 1
       3 | (07) r1 += 1
       4 | (07) r1 += 1

  insn 3
       | ^-- update: R1 changed from integer scalar value 2 to integer scalar value 3
  Instruction context:
       1 | (07) r1 += 1
       2 | (07) r1 += 1
  >>>  3 | (07) r1 += 1
       4 | (07) r1 += 1
       5 | (07) r1 += 1

  insn 4
       | ^-- update: R1 changed from integer scalar value 3 to integer scalar value 4
  Instruction context:
       2 | (07) r1 += 1
       3 | (07) r1 += 1
  >>>  4 | (07) r1 += 1
       5 | (07) r1 += 1
       6 | (07) r1 += 1

  insn 5
       | ^-- update: R1 changed from integer scalar value 4 to integer scalar value 5
  Instruction context:
       3 | (07) r1 += 1
       4 | (07) r1 += 1
  >>>  5 | (07) r1 += 1
       6 | (07) r1 += 1
       7 | (07) r1 += 1

  insn 6
       | ^-- update: R1 changed from integer scalar value 5 to integer scalar value 6
  Instruction context:
       4 | (07) r1 += 1
       5 | (07) r1 += 1
  >>>  6 | (07) r1 += 1
       7 | (07) r1 += 1
       8 | (07) r1 += 1

  insn 7
       | ^-- update: R1 changed from integer scalar value 6 to integer scalar value 7
  Instruction context:
       5 | (07) r1 += 1
       6 | (07) r1 += 1
  >>>  7 | (07) r1 += 1
       8 | (07) r1 += 1
       9 | (07) r1 += 1

  insn 8
       | ^-- update: R1 changed from integer scalar value 7 to integer scalar value 8
  Instruction context:
       6 | (07) r1 += 1
       7 | (07) r1 += 1
  >>>  8 | (07) r1 += 1
       9 | (07) r1 += 1
      10 | (07) r1 += 1

  insn 9
       | ^-- update: R1 changed from integer scalar value 8 to integer scalar value 9
  Instruction context:
       7 | (07) r1 += 1
       8 | (07) r1 += 1
  >>>  9 | (07) r1 += 1
      10 | (07) r1 += 1
      11 | (07) r1 += 1

  insn 10
       | ^-- update: R1 changed from integer scalar value 9 to integer scalar value 10
  Instruction context:
       8 | (07) r1 += 1
       9 | (07) r1 += 1
  >>> 10 | (07) r1 += 1
      11 | (07) r1 += 1
      12 | (07) r1 += 1

  insn 11
       | ^-- update: R1 changed from integer scalar value 10 to integer scalar value 11
  Instruction context:
       9 | (07) r1 += 1
      10 | (07) r1 += 1
  >>> 11 | (07) r1 += 1
      12 | (07) r1 += 1
      13 | (07) r1 += 1

  insn 12
       | ^-- update: R1 changed from integer scalar value 11 to integer scalar value 12
  Instruction context:
      10 | (07) r1 += 1
      11 | (07) r1 += 1
  >>> 12 | (07) r1 += 1
      13 | (07) r1 += 1
      14 | (07) r1 += 1

  insn 13
       | ^-- update: R1 changed from integer scalar value 12 to integer scalar value 13
  Instruction context:
      11 | (07) r1 += 1
      12 | (07) r1 += 1
  >>> 13 | (07) r1 += 1
      14 | (07) r1 += 1
      15 | (07) r1 += 1

  insn 14
       | ^-- update: R1 changed from integer scalar value 13 to integer scalar value 14
  Instruction context:
      12 | (07) r1 += 1
      13 | (07) r1 += 1
  >>> 14 | (07) r1 += 1
      15 | (07) r1 += 1
      16 | (07) r1 += 1

  insn 15
       | ^-- update: R1 changed from integer scalar value 14 to integer scalar value 15
  Instruction context:
      13 | (07) r1 += 1
      14 | (07) r1 += 1
  >>> 15 | (07) r1 += 1
      16 | (07) r1 += 1
      17 | (07) r1 += 1

  insn 16
       | ^-- update: R1 changed from integer scalar value 15 to integer scalar value 16
  Instruction context:
      14 | (07) r1 += 1
      15 | (07) r1 += 1
  >>> 16 | (07) r1 += 1
      17 | (07) r1 += 1
      18 | (07) r1 += 1

  insn 17
       | ^-- update: R1 changed from integer scalar value 16 to integer scalar value 17
  Instruction context:
      15 | (07) r1 += 1
      16 | (07) r1 += 1
  >>> 17 | (07) r1 += 1
      18 | (07) r1 += 1
      19 | (07) r1 += 1

  insn 18
       | ^-- update: R1 changed from integer scalar value 17 to integer scalar value 18
  Instruction context:
      16 | (07) r1 += 1
      17 | (07) r1 += 1
  >>> 18 | (07) r1 += 1
      19 | (07) r1 += 1
      20 | (07) r1 += 1

  insn 19
       | ^-- update: R1 changed from integer scalar value 18 to integer scalar value 19
  Instruction context:
      17 | (07) r1 += 1
      18 | (07) r1 += 1
  >>> 19 | (07) r1 += 1
      20 | (07) r1 += 1
      21 | (07) r1 += 1

  insn 20
       | ^-- update: R1 changed from integer scalar value 19 to integer scalar value 20
  Instruction context:
      18 | (07) r1 += 1
      19 | (07) r1 += 1
  >>> 20 | (07) r1 += 1
      21 | (07) r1 += 1
      22 | (07) r1 += 1

  insn 21
       | ^-- update: R1 changed from integer scalar value 20 to integer scalar value 21
  Instruction context:
      19 | (07) r1 += 1
      20 | (07) r1 += 1
  >>> 21 | (07) r1 += 1
      22 | (07) r1 += 1
      23 | (07) r1 += 1

  insn 22
       | ^-- update: R1 changed from integer scalar value 21 to integer scalar value 22
  Instruction context:
      20 | (07) r1 += 1
      21 | (07) r1 += 1
  >>> 22 | (07) r1 += 1
      23 | (07) r1 += 1
      24 | (07) r1 += 1

  insn 23
       | ^-- update: R1 changed from integer scalar value 22 to integer scalar value 23
  Instruction context:
      21 | (07) r1 += 1
      22 | (07) r1 += 1
  >>> 23 | (07) r1 += 1
      24 | (07) r1 += 1
      25 | (07) r1 += 1

  insn 24
       | ^-- update: R1 changed from integer scalar value 23 to integer scalar value 24
  Instruction context:
      22 | (07) r1 += 1
      23 | (07) r1 += 1
  >>> 24 | (07) r1 += 1
      25 | (07) r1 += 1
      26 | (07) r1 += 1

  insn 25
       | ^-- update: R1 changed from integer scalar value 24 to integer scalar value 25
  Instruction context:
      23 | (07) r1 += 1
      24 | (07) r1 += 1
  >>> 25 | (07) r1 += 1
      26 | (07) r1 += 1
      27 | (07) r1 += 1

  insn 26
       | ^-- update: R1 changed from integer scalar value 25 to integer scalar value 26
  Instruction context:
      24 | (07) r1 += 1
      25 | (07) r1 += 1
  >>> 26 | (07) r1 += 1
      27 | (07) r1 += 1
      28 | (07) r1 += 1

  insn 27
       | ^-- update: R1 changed from integer scalar value 26 to integer scalar value 27
  Instruction context:
      25 | (07) r1 += 1
      26 | (07) r1 += 1
  >>> 27 | (07) r1 += 1
      28 | (07) r1 += 1
      29 | (07) r1 += 1

  insn 28
       | ^-- update: R1 changed from integer scalar value 27 to integer scalar value 28
  Instruction context:
      26 | (07) r1 += 1
      27 | (07) r1 += 1
  >>> 28 | (07) r1 += 1
      29 | (07) r1 += 1
      30 | (07) r1 += 1

  insn 29
       | ^-- update: R1 changed from integer scalar value 28 to integer scalar value 29
  Instruction context:
      27 | (07) r1 += 1
      28 | (07) r1 += 1
  >>> 29 | (07) r1 += 1
      30 | (07) r1 += 1
      31 | (07) r1 += 1

  insn 30
       | ^-- update: R1 changed from integer scalar value 29 to integer scalar value 30
  Instruction context:
      28 | (07) r1 += 1
      29 | (07) r1 += 1
  >>> 30 | (07) r1 += 1
      31 | (07) r1 += 1
      32 | (07) r1 += 1

  insn 31
       | ^-- update: R1 changed from integer scalar value 30 to integer scalar value 31
  Instruction context:
      29 | (07) r1 += 1
      30 | (07) r1 += 1
  >>> 31 | (07) r1 += 1
      32 | (07) r1 += 1
      33 | (07) r1 += 1

  7 intermediate causal-history events omitted

  insn 39
       | ^-- update: R1 changed from integer scalar value 38 to integer scalar value 39
  Instruction context:
      37 | (07) r1 += 1
      38 | (07) r1 += 1
  >>> 39 | (07) r1 += 1
      40 | (07) r1 += 1
      41 | (07) r1 += 1

  insn 40
       | ^-- update: R1 changed from integer scalar value 39 to integer scalar value 40
  Instruction context:
      38 | (07) r1 += 1
      39 | (07) r1 += 1
  >>> 40 | (07) r1 += 1
      41 | (07) r1 += 1
      42 | (07) r1 += 1

  insn 41
       | ^-- update: R1 changed from integer scalar value 40 to integer scalar value 41
  Instruction context:
      39 | (07) r1 += 1
      40 | (07) r1 += 1
  >>> 41 | (07) r1 += 1
      42 | (07) r1 += 1
      43 | (07) r1 += 1

  insn 42
       | ^-- update: R1 changed from integer scalar value 41 to integer scalar value 42
  Instruction context:
      40 | (07) r1 += 1
      41 | (07) r1 += 1
  >>> 42 | (07) r1 += 1
      43 | (07) r1 += 1
      44 | (07) r1 += 1

  insn 43
       | ^-- update: R1 changed from integer scalar value 42 to integer scalar value 43
  Instruction context:
      41 | (07) r1 += 1
      42 | (07) r1 += 1
  >>> 43 | (07) r1 += 1
      44 | (07) r1 += 1
      45 | (07) r1 += 1

  insn 44
       | ^-- update: R1 changed from integer scalar value 43 to integer scalar value 44
  Instruction context:
      42 | (07) r1 += 1
      43 | (07) r1 += 1
  >>> 44 | (07) r1 += 1
      45 | (07) r1 += 1
      46 | (07) r1 += 1

  insn 45
       | ^-- update: R1 changed from integer scalar value 44 to integer scalar value 45
  Instruction context:
      43 | (07) r1 += 1
      44 | (07) r1 += 1
  >>> 45 | (07) r1 += 1
      46 | (07) r1 += 1
      47 | (07) r1 += 1

  insn 46
       | ^-- update: R1 changed from integer scalar value 45 to integer scalar value 46
  Instruction context:
      44 | (07) r1 += 1
      45 | (07) r1 += 1
  >>> 46 | (07) r1 += 1
      47 | (07) r1 += 1
      48 | (07) r1 += 1

  insn 47
       | ^-- update: R1 changed from integer scalar value 46 to integer scalar value 47
  Instruction context:
      45 | (07) r1 += 1
      46 | (07) r1 += 1
  >>> 47 | (07) r1 += 1
      48 | (07) r1 += 1
      49 | (07) r1 += 1

  insn 48
       | ^-- update: R1 changed from integer scalar value 47 to integer scalar value 48
  Instruction context:
      46 | (07) r1 += 1
      47 | (07) r1 += 1
  >>> 48 | (07) r1 += 1
      49 | (07) r1 += 1
      50 | (07) r1 += 1

  insn 49
       | ^-- update: R1 changed from integer scalar value 48 to integer scalar value 49
  Instruction context:
      47 | (07) r1 += 1
      48 | (07) r1 += 1
  >>> 49 | (07) r1 += 1
      50 | (07) r1 += 1
      51 | (07) r1 += 1

  insn 50
       | ^-- update: R1 changed from integer scalar value 49 to integer scalar value 50
  Instruction context:
      48 | (07) r1 += 1
      49 | (07) r1 += 1
  >>> 50 | (07) r1 += 1
      51 | (07) r1 += 1
      52 | (07) r1 += 1

  insn 51
       | ^-- update: R1 changed from integer scalar value 50 to integer scalar value 51
  Instruction context:
      49 | (07) r1 += 1
      50 | (07) r1 += 1
  >>> 51 | (07) r1 += 1
      52 | (07) r1 += 1
      53 | (07) r1 += 1

  insn 52
       | ^-- update: R1 changed from integer scalar value 51 to integer scalar value 52
  Instruction context:
      50 | (07) r1 += 1
      51 | (07) r1 += 1
  >>> 52 | (07) r1 += 1
      53 | (07) r1 += 1
      54 | (07) r1 += 1

  insn 53
       | ^-- update: R1 changed from integer scalar value 52 to integer scalar value 53
  Instruction context:
      51 | (07) r1 += 1
      52 | (07) r1 += 1
  >>> 53 | (07) r1 += 1
      54 | (07) r1 += 1
      55 | (07) r1 += 1

  insn 54
       | ^-- update: R1 changed from integer scalar value 53 to integer scalar value 54
  Instruction context:
      52 | (07) r1 += 1
      53 | (07) r1 += 1
  >>> 54 | (07) r1 += 1
      55 | (07) r1 += 1
      56 | (07) r1 += 1

  insn 55
       | ^-- update: R1 changed from integer scalar value 54 to integer scalar value 55
  Instruction context:
      53 | (07) r1 += 1
      54 | (07) r1 += 1
  >>> 55 | (07) r1 += 1
      56 | (07) r1 += 1
      57 | (07) r1 += 1

  insn 56
       | ^-- update: R1 changed from integer scalar value 55 to integer scalar value 56
  Instruction context:
      54 | (07) r1 += 1
      55 | (07) r1 += 1
  >>> 56 | (07) r1 += 1
      57 | (07) r1 += 1
      58 | (07) r1 += 1

  insn 57
       | ^-- update: R1 changed from integer scalar value 56 to integer scalar value 57
  Instruction context:
      55 | (07) r1 += 1
      56 | (07) r1 += 1
  >>> 57 | (07) r1 += 1
      58 | (07) r1 += 1
      59 | (07) r1 += 1

  insn 58
       | ^-- update: R1 changed from integer scalar value 57 to integer scalar value 58
  Instruction context:
      56 | (07) r1 += 1
      57 | (07) r1 += 1
  >>> 58 | (07) r1 += 1
      59 | (07) r1 += 1
      60 | (07) r1 += 1

  insn 59
       | ^-- update: R1 changed from integer scalar value 58 to integer scalar value 59
  Instruction context:
      57 | (07) r1 += 1
      58 | (07) r1 += 1
  >>> 59 | (07) r1 += 1
      60 | (07) r1 += 1
      61 | (07) r1 += 1

  insn 60
       | ^-- update: R1 changed from integer scalar value 59 to integer scalar value 60
  Instruction context:
      58 | (07) r1 += 1
      59 | (07) r1 += 1
  >>> 60 | (07) r1 += 1
      61 | (07) r1 += 1
      62 | (07) r1 += 1

  insn 61
       | ^-- update: R1 changed from integer scalar value 60 to integer scalar value 61
  Instruction context:
      59 | (07) r1 += 1
      60 | (07) r1 += 1
  >>> 61 | (07) r1 += 1
      62 | (07) r1 += 1
      63 | (07) r1 += 1

  insn 62
       | ^-- update: R1 changed from integer scalar value 61 to integer scalar value 62
  Instruction context:
      60 | (07) r1 += 1
      61 | (07) r1 += 1
  >>> 62 | (07) r1 += 1
      63 | (07) r1 += 1
      64 | (07) r1 += 1

  insn 63
       | ^-- update: R1 changed from integer scalar value 62 to integer scalar value 63
  Instruction context:
      61 | (07) r1 += 1
      62 | (07) r1 += 1
  >>> 63 | (07) r1 += 1
      64 | (07) r1 += 1
      65 | (07) r1 += 1

  insn 64
       | ^-- update: R1 changed from integer scalar value 63 to integer scalar value 64
  Instruction context:
      62 | (07) r1 += 1
      63 | (07) r1 += 1
  >>> 64 | (07) r1 += 1
      65 | (07) r1 += 1
      66 | (07) r1 += 1

  insn 65
       | ^-- update: R1 changed from integer scalar value 64 to integer scalar value 65
  Instruction context:
      63 | (07) r1 += 1
      64 | (07) r1 += 1
  >>> 65 | (07) r1 += 1
      66 | (07) r1 += 1
      67 | (07) r1 += 1

  insn 66
       | ^-- update: R1 changed from integer scalar value 65 to integer scalar value 66
  Instruction context:
      64 | (07) r1 += 1
      65 | (07) r1 += 1
  >>> 66 | (07) r1 += 1
      67 | (07) r1 += 1
      68 | (07) r1 += 1

  insn 67
       | ^-- update: R1 changed from integer scalar value 66 to integer scalar value 67
  Instruction context:
      65 | (07) r1 += 1
      66 | (07) r1 += 1
  >>> 67 | (07) r1 += 1
      68 | (07) r1 += 1
      69 | (07) r1 += 1

  insn 68
       | ^-- update: R1 changed from integer scalar value 67 to integer scalar value 68
  Instruction context:
      66 | (07) r1 += 1
      67 | (07) r1 += 1
  >>> 68 | (07) r1 += 1
      69 | (07) r1 += 1
      70 | (07) r1 += 1

  insn 69
       | ^-- update: R1 changed from integer scalar value 68 to integer scalar value 69
  Instruction context:
      67 | (07) r1 += 1
      68 | (07) r1 += 1
  >>> 69 | (07) r1 += 1
      70 | (07) r1 += 1
      71 | (61) r0 = *(u32 *)(r1 +0)

  insn 70
       | ^-- update: R1 changed from integer scalar value 69 to integer scalar value 70
  Instruction context:
      68 | (07) r1 += 1
      69 | (07) r1 += 1
  >>> 70 | (07) r1 += 1
      71 | (61) r0 = *(u32 *)(r1 +0)
      72 | (95) exit

Suggestion:
  Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar
  arithmetic, helper calls, or other operations that can invalidate it.
"#
        )
    );
    // A jump master decides before the walk, from the numbers moved and
    // added, is listed as the plain jump it became, here one of 0, and is
    // no event.
    assert_eq!(
        explained(&[
            mov(1, 0),
            mov(2, 0x7fff_ffff),
            add(2, 1),
            jeq(2, 0, 1),
            mov(9, 0),
            ldx_w(0, 1, 0),
            exit(),
        ]),
        r#"Verification failed: Register Type Safety: Invalid dereference

Reason:
  R1 is an integer scalar here, not a pointer to memory.

At:
  insn 5
       | ^-- error: invalid dereference of R1 (an integer scalar)
  Instruction context:
      3 | (05) goto pc+0
      4 | (b7) r9 = 0
  >>> 5 | (61) r0 = *(u32 *)(r1 +0)
      6 | (95) exit

Causal path:
  insn 0
       | ^-- update: R1 changed from context pointer at offset 0 to integer scalar value 0
  Instruction context:
  >>> 0 | (b7) r1 = 0
      1 | (b7) r2 = 2147483647
      2 | (07) r2 += 1

Suggestion:
  Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar
  arithmetic, helper calls, or other operations that can invalidate it.
"#
    );
}

/// A refusal about a register's type, by master's text but for the
/// instructions it lists, its lines joined: a pointer that may be NULL
/// read through or moved, 32-bit arithmetic, a pointer taken from a
/// number, an offset too far, and the context moved and read through.
#[test]
fn a_refusal_of_a_register_s_type_is_explained() {
    let mut e = Env::new();
    let (array, hash) = (e.map(2, 4, 8, 1, 0), e.map(1, 4, 8, 1, 0));
    let mut of = [0u8; 128];
    for (n, v) in [12, 4, 4, 2, 0, array as u32].into_iter().enumerate() {
        of[n * 4..n * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    e.put(ATTR, &of);
    let outer = e.call(BPF, [0, ATTR, 128, 0, 0, 0]);
    let rows: &[(&str, Vec<Insn>, i64, &str)] = &[
        (
            "null value read",
            [
                &key4(hash)[..],
                &[call(1), i(0x79, 0, 0, 0, 0), mov(0, 0), exit()][..],
            ]
            .concat(),
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R0 may be NULL here (a nullable map value pointer). The program could dereference NULL on this path, so the verifier cannot prove this access is safe. At: insn 6 ^-- error: invalid dereference of R0 (a nullable map value pointer) Causal path: insn 5 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 Suggestion: Add a NULL check before the access and dereference the pointer only on the non-NULL path.",
        ),
        (
            "stack pointer minus",
            vec![mov_reg(1, 10), i(0x17, 1, 0, 0, 8), mov(0, 0), exit()],
            -13,
            "Verification failed: Register Type Safety: Subtraction from stack pointer Reason: R1 is a stack pointer. The verifier does not allow BPF_SUB to move stack pointers. At: insn 1 ^-- error: subtraction from stack pointer Causal path: insn 0 ^-- update: R1 changed from context pointer at offset 0 to stack pointer at offset 0 Suggestion: Use addition from R10 to form stack addresses within the tracked stack frame.",
        ),
        (
            "add of a far range",
            vec![
                mov_reg(6, 1),
                call(7),
                i(0x67, 0, 0, 0, 32),
                i(0xc7, 0, 0, 0, 1),
                i(0x0f, 6, 0, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -22,
            "Verification failed: Register Type Safety: Pointer offset is not safe Reason: The scalar offset used with R6 is unbounded or outside the verifier's safe pointer-offset range [-536870912, 536870912]. At: insn 4 ^-- error: pointer offset is not safe Causal path: insn 0 ^-- update: R6 changed from uninitialized value to context pointer at offset 0 Suggestion: Clamp or bounds-check the scalar offset before applying it to the pointer.",
        ),
        (
            "context moved",
            vec![add(1, 4), ldx_w(0, 1, 0), exit()],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R1 has offset 4 here, but this pointer type must be dereferenced in its original form. At: insn 1 ^-- error: dereference requires the original a context pointer pointer Causal path: insn 0 ^-- update: R1 changed from context pointer at offset 0 to context pointer at offset 4 Suggestion: Preserve the original pointer in another register, or use only offsets this pointer type permits before dereferencing it.",
        ),
        (
            "null map read",
            [
                &key4(outer)[..],
                &[call(1), ldx_w(0, 0, 0), mov(0, 0), exit()][..],
            ]
            .concat(),
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R0 may be NULL here (map_ptr_or_null). The program could dereference NULL on this path, so the verifier cannot prove this access is safe. At: insn 6 ^-- error: invalid dereference of R0 (map_ptr_or_null) Causal path: insn 5 ^-- update: R0 changed from uninitialized value to map pointer Suggestion: Add a NULL check before the access and dereference the pointer only on the non-NULL path.",
        ),
        (
            "null map moved",
            [
                &key4(outer)[..],
                &[call(1), add(0, 8), mov(0, 0), exit()][..],
            ]
            .concat(),
            -13,
            "Verification failed: Register Type Safety: Pointer arithmetic before NULL check Reason: R0 may be NULL (map_ptr_or_null). Pointer arithmetic is allowed only after the program proves the pointer is non-NULL on this path. At: insn 6 ^-- error: pointer arithmetic before NULL check Causal path: insn 5 ^-- update: R0 changed from uninitialized value to map pointer Suggestion: Make sure that a NULL check precedes any arithmetic performed on the pointer.",
        ),
        (
            "null value added to a number",
            [
                &key4(hash)[..],
                &[call(1), mov(6, 1), i(0x0f, 6, 0, 0, 0), mov(0, 0), exit()][..],
            ]
            .concat(),
            -13,
            "Verification failed: Register Type Safety: Pointer arithmetic before NULL check Reason: R0 may be NULL (map_value_or_null). Pointer arithmetic is allowed only after the program proves the pointer is non-NULL on this path. At: insn 7 ^-- error: pointer arithmetic before NULL check Causal path: insn 5 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 Suggestion: Make sure that a NULL check precedes any arithmetic performed on the pointer.",
        ),
        (
            "null value, 32-bit add to a number",
            [
                &key4(hash)[..],
                &[call(1), mov(6, 1), i(0x0c, 6, 0, 0, 0), mov(0, 0), exit()][..],
            ]
            .concat(),
            -13,
            "Verification failed: Register Type Safety: 32-bit pointer arithmetic Reason: R0 holds a nullable map value pointer. 32-bit ALU operations on pointers discard pointer tracking, so the verifier cannot keep the result as a safe pointer. At: insn 7 ^-- error: 32-bit pointer arithmetic Causal path: insn 5 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 Suggestion: Use a 64-bit ALU instruction with an allowed, bounded scalar offset.",
        ),
        (
            "null value multiplied",
            [
                &key4(hash)[..],
                &[call(1), i(0x27, 0, 0, 0, 2), mov(0, 0), exit()][..],
            ]
            .concat(),
            -13,
            "Verification failed: Register Type Safety: Pointer arithmetic before NULL check Reason: R0 may be NULL (map_value_or_null). Pointer arithmetic is allowed only after the program proves the pointer is non-NULL on this path. At: insn 6 ^-- error: pointer arithmetic before NULL check Causal path: insn 5 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 Suggestion: Make sure that a NULL check precedes any arithmetic performed on the pointer.",
        ),
        (
            "value, 32-bit add",
            [
                &key4(hash)[..],
                &[
                    call(1),
                    jeq(0, 0, 1),
                    i(0x04, 0, 0, 0, 1),
                    mov(0, 0),
                    exit(),
                ][..],
            ]
            .concat(),
            -13,
            "Verification failed: Register Type Safety: 32-bit pointer arithmetic Reason: R0 holds a map value pointer. 32-bit ALU operations on pointers discard pointer tracking, so the verifier cannot keep the result as a safe pointer. At: insn 7 ^-- error: 32-bit pointer arithmetic Causal path: insn 5 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 6 ^-- branch: took the false branch of this conditional, goto not followed Suggestion: Use a 64-bit ALU instruction with an allowed, bounded scalar offset.",
        ),
        (
            "map, 32-bit add",
            vec![
                i(0x18, 1, 1, 0, array as i32),
                i(0, 0, 0, 0, 0),
                i(0x04, 1, 0, 0, 1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: 32-bit pointer arithmetic Reason: R1 holds map_ptr. 32-bit ALU operations on pointers discard pointer tracking, so the verifier cannot keep the result as a safe pointer. At: insn 2 ^-- error: 32-bit pointer arithmetic Causal path: insn 0 ^-- update: R1 changed from integer scalar with unknown value to map pointer Suggestion: Use a 64-bit ALU instruction with an allowed, bounded scalar offset.",
        ),
        (
            "number, 32-bit add of the context",
            vec![mov(2, 1), i(0x0c, 2, 1, 0, 0), mov(0, 0), exit()],
            -13,
            "Verification failed: Register Type Safety: 32-bit pointer arithmetic Reason: R1 holds a context pointer. 32-bit ALU operations on pointers discard pointer tracking, so the verifier cannot keep the result as a safe pointer. At: insn 1 ^-- error: 32-bit pointer arithmetic Causal path: no retained diagnostic events on this path Suggestion: Use a 64-bit ALU instruction with an allowed, bounded scalar offset.",
        ),
        (
            "number less a value",
            [
                &key4(hash)[..],
                &[
                    call(1),
                    jeq(0, 0, 1),
                    mov(6, 1),
                    i(0x1f, 6, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ][..],
            ]
            .concat(),
            -13,
            "Verification failed: Register Type Safety: Pointer subtracted from scalar Reason: This operation subtracts pointer register R0 from scalar register R6. The verifier only tracks pointer-minus-scalar arithmetic for allowed pointer types. At: insn 8 ^-- error: pointer subtracted from scalar Causal path: insn 5 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 6 ^-- branch: took the false branch of this conditional, goto not followed Suggestion: Keep the pointer as the base; only add or subtract bounded scalars when permitted.",
        ),
        (
            "number less a map",
            vec![
                i(0x18, 1, 1, 0, array as i32),
                i(0, 0, 0, 0, 0),
                mov(2, 1),
                i(0x1f, 2, 1, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Pointer arithmetic is not allowed Reason: R1 holds map_ptr. This pointer kind does not allow offset arithmetic. At: insn 3 ^-- error: pointer arithmetic is not allowed Causal path: insn 0 ^-- update: R1 changed from integer scalar with unknown value to map pointer Suggestion: Do not change this pointer's offset; use it only in operations accepted for its kind.",
        ),
        (
            "number plus a map",
            vec![
                i(0x18, 1, 1, 0, array as i32),
                i(0, 0, 0, 0, 0),
                mov(2, 1),
                i(0x0f, 2, 1, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Pointer arithmetic is not allowed Reason: R1 holds map_ptr. This pointer kind does not allow offset arithmetic. At: insn 3 ^-- error: pointer arithmetic is not allowed Causal path: insn 0 ^-- update: R1 changed from integer scalar with unknown value to map pointer Suggestion: Do not change this pointer's offset; use it only in operations accepted for its kind.",
        ),
        (
            "far number less the context",
            vec![mov(2, 0x20000000), i(0x1f, 2, 1, 0, 0), mov(0, 0), exit()],
            -22,
            "Verification failed: Register Type Safety: Pointer offset is not safe Reason: The scalar offset used with R1 is unbounded or outside the verifier's safe pointer-offset range [-536870912, 536870912]. At: insn 1 ^-- error: pointer offset is not safe Causal path: no retained diagnostic events on this path Suggestion: Clamp or bounds-check the scalar offset before applying it to the pointer.",
        ),
        (
            "any number plus the context",
            vec![
                mov_reg(6, 1),
                call(7),
                i(0x0f, 0, 6, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -22,
            "Verification failed: Register Type Safety: Pointer offset is not safe Reason: The scalar offset used with R6 is unbounded or outside the verifier's safe pointer-offset range [-536870912, 536870912]. At: insn 2 ^-- error: pointer offset is not safe Causal path: insn 0 ^-- update: R6 changed from uninitialized value to context pointer at offset 0 Suggestion: Clamp or bounds-check the scalar offset before applying it to the pointer.",
        ),
        (
            "value, two adds to a far one",
            [
                &key4(hash)[..],
                &[
                    call(1),
                    jeq(0, 0, 1),
                    add(0, 0x1fffffff),
                    add(0, 0x1fffffff),
                    mov(0, 0),
                    exit(),
                ][..],
            ]
            .concat(),
            -22,
            "Verification failed: Register Type Safety: Pointer offset is not safe Reason: After this arithmetic, R0 would be outside the verifier's safe offset range [-536870912, 536870912] for a map value pointer. At: insn 8 ^-- error: pointer offset is not safe Causal path: insn 5 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 6 ^-- branch: took the false branch of this conditional, goto not followed insn 7 ^-- update: R0 changed from map value at offset 0 to map value at offset 536870911 Suggestion: Tighten the scalar bounds before the arithmetic so the resulting pointer remains within the allowed range.",
        ),
        (
            "number plus a far context",
            vec![
                add(1, 0x1fffffff),
                mov(2, 0x1fffffff),
                i(0x0f, 2, 1, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -22,
            "Verification failed: Register Type Safety: Pointer offset is not safe Reason: After this arithmetic, R2 would be outside the verifier's safe offset range [-536870912, 536870912] for a context pointer. At: insn 2 ^-- error: pointer offset is not safe Causal path: insn 0 ^-- update: R1 changed from context pointer at offset 0 to context pointer at offset 536870911 Suggestion: Tighten the scalar bounds before the arithmetic so the resulting pointer remains within the allowed range.",
        ),
        (
            "context moved for BPF_LD_ABS",
            vec![
                mov_reg(6, 1),
                add(6, 4),
                i(0x30, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R6 has offset 4 here, but this pointer type must be dereferenced in its original form. At: insn 2 ^-- error: dereference requires the original a context pointer pointer Causal path: insn 0 ^-- update: R6 changed from uninitialized value to context pointer at offset 0 insn 1 ^-- update: R6 changed from context pointer at offset 0 to context pointer at offset 4 Suggestion: Preserve the original pointer in another register, or use only offsets this pointer type permits before dereferencing it.",
        ),
        (
            "context moved, copied and read",
            vec![add(1, 4), mov_reg(6, 1), ldx_w(0, 6, 0), mov(0, 0), exit()],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R6 has offset 4 here, but this pointer type must be dereferenced in its original form. At: insn 2 ^-- error: dereference requires the original a context pointer pointer Causal path: insn 0 ^-- update: R1 changed from context pointer at offset 0 to context pointer at offset 4 insn 1 ^-- update: R6 changed from uninitialized value to context pointer at offset 4 Suggestion: Preserve the original pointer in another register, or use only offsets this pointer type permits before dereferencing it.",
        ),
    ];
    assert_explained(&mut e, rows);
}

/// Asserts the errno and the explanation of each program: the text but for
/// the instructions it lists, its lines joined.
fn assert_explained(e: &mut Env, rows: &[(&str, Vec<Insn>, i64, &str)]) {
    let mut differ = Vec::new();
    for (name, insns, errno, want) in rows {
        e.put(LOG, &[0; LOG_SIZE as usize]);
        let got = e.load_with(insns, &ProgAttr::logged(insns.len() as u32));
        assert_eq!(got, *errno, "{name}");
        let text = e.get(LOG, LOG_SIZE as usize);
        let end = text.iter().position(|&b| b == 0).unwrap();
        let text = String::from_utf8(text[..end].to_vec()).unwrap();
        let Some(from) = text.find("Verification failed: ") else {
            differ.push(format!("{name}: no explanation: {text}"));
            continue;
        };
        let to = text.find("\nprocessed ").unwrap();
        let listed = |line: &&str| {
            let line = line.trim_start().trim_start_matches(">>>").trim_start();
            let number = line.split(" | ").next().unwrap();
            line == "Instruction context:" || number.parse::<u32>().is_ok()
        };
        let text: Vec<&str> = text[from..to]
            .lines()
            .filter(|line| !listed(line))
            .flat_map(str::split_whitespace)
            .filter(|word| *word != "|")
            .collect();
        let text = text.join(" ");
        if text != *want {
            differ.push(format!("{name}:\n  here   {text}\n  master {want}"));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// An AND of -1 or 0 is a change on the way with -1 alone: master lists none
/// on the way with 0. The texts are master's.
#[test]
fn the_way_with_0_of_an_and_has_no_change() {
    let rows: &[(&str, Vec<Insn>, i64, &str)] = &[
        (
            "on with -1",
            vec![
                call(7),
                mov_reg(6, 0),
                i(0xc7, 6, 0, 0, 63),
                i(0x57, 6, 0, 0, 8),
                i(0x15, 6, 0, 1, 0),
                ldx_w(0, 6, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: \
             R6 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- \
             error: invalid dereference of R6 (an integer scalar) Causal path: insn 0 \
             ^-- update: R0 changed from uninitialized value to integer scalar with \
             unknown value insn 1 ^-- update: R6 changed from uninitialized value to \
             integer scalar with unknown value insn 2 ^-- update: R6 changed from \
             integer scalar with unknown value to integer scalar with signed range \
             [-1, 0], unsigned range [0, U64_MAX] insn 3 ^-- update: R6 changed from \
             integer scalar with signed range [-1, 0], unsigned range [0, U64_MAX] to \
             integer scalar value 8 insn 4 ^-- branch: took the false branch of this \
             conditional, goto not followed Suggestion: Preserve a pointer-valued \
             register where needed, or reload and revalidate the pointer after scalar \
             arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "then with 0",
            vec![
                call(7),
                mov_reg(6, 0),
                i(0xc7, 6, 0, 0, 63),
                i(0x57, 6, 0, 0, 64),
                i(0x45, 6, 0, 1, 0x40),
                ldx_w(0, 6, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: \
             R6 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- \
             error: invalid dereference of R6 (an integer scalar) Causal path: insn 0 \
             ^-- update: R0 changed from uninitialized value to integer scalar with \
             unknown value insn 1 ^-- update: R6 changed from uninitialized value to \
             integer scalar with unknown value insn 2 ^-- update: R6 changed from \
             integer scalar with unknown value to integer scalar with signed range \
             [-1, 0], unsigned range [0, U64_MAX] insn 4 ^-- branch: took the false \
             branch of this conditional, goto not followed Suggestion: Preserve a \
             pointer-valued register where needed, or reload and revalidate the \
             pointer after scalar arithmetic, helper calls, or other operations that \
             can invalidate it.",
        ),
    ];
    assert_explained(&mut Env::new(), rows);
}

/// A value kept on the stack is followed into its slot, and from there to
/// the register stored, by master's text for each way a slot is written,
/// read, broken or forgotten; and an access that may be out of bounds.
#[test]
fn a_value_kept_on_the_stack_is_followed() {
    let mut e = Env::new();
    let hash = e.map(1, 4, 8, 1, 0);
    let queue = e.map(22, 0, 8, 1, 0);
    let rows: &[(&str, Vec<Insn>, i64, &str)] = &[
        (
            "context spilled and filled",
            vec![
                i(0x7b, 10, 1, -8, 0),
                i(0x79, 2, 10, -8, 0),
                add(2, 4),
                ldx_w(0, 2, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 has offset 4 here, but this pointer type must be dereferenced in its original form. At: insn 3 ^-- error: dereference requires the original a context pointer pointer Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to context pointer at offset 0 insn 1 ^-- update: R2 changed from uninitialized value to context pointer at offset 0 insn 2 ^-- update: R2 changed from context pointer at offset 0 to context pointer at offset 4 Suggestion: Preserve the original pointer in another register, or use only offsets this pointer type permits before dereferencing it.",
        ),
        (
            "stack pointer spilled and filled",
            vec![
                i(0x7b, 10, 10, -8, 0),
                i(0x79, 2, 10, -8, 0),
                i(0x17, 2, 0, 0, 8),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Subtraction from stack pointer Reason: R2 is a stack pointer. The verifier does not allow BPF_SUB to move stack pointers. At: insn 2 ^-- error: subtraction from stack pointer Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to stack pointer at offset 0 insn 1 ^-- update: R2 changed from uninitialized value to stack pointer at offset 0 Suggestion: Use addition from R10 to form stack addresses within the tracked stack frame.",
        ),
        (
            "null value spilled and filled",
            [
                &key4(hash)[..],
                &[
                    call(1),
                    i(0x7b, 10, 0, -16, 0),
                    i(0x79, 2, 10, -16, 0),
                    i(0x79, 0, 2, 0, 0),
                    mov(0, 0),
                    exit(),
                ][..],
            ]
            .concat(),
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 may be NULL here (a nullable map value pointer). The program could dereference NULL on this path, so the verifier cannot prove this access is safe. At: insn 8 ^-- error: invalid dereference of R2 (a nullable map value pointer) Causal path: insn 5 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 6 ^-- spilled: stack slot fp-16 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- update: R2 changed from uninitialized value to nullable map value at offset 0 Suggestion: Add a NULL check before the access and dereference the pointer only on the non-NULL path.",
        ),
        (
            "null value checked, spilled and filled",
            [
                &key4(hash)[..],
                &[
                    call(1),
                    jeq(0, 0, 3),
                    i(0x7b, 10, 0, -16, 0),
                    i(0x79, 2, 10, -16, 0),
                    i(0x79, 0, 2, 8, 0),
                    mov(0, 0),
                    exit(),
                ][..],
            ]
            .concat(),
            -13,
            "Verification failed: Memory Safety: Access outside bounds Reason: The verifier cannot prove offset + access_size <= object_size. Here, the minimal bound for a memory access is 8 and is outside of the object of size 8. R2 is map_value; offset is constant 8; access_size is 8; object_size is 8. At: insn 9 ^-- error: access may be outside object bounds Causal path: insn 5 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 6 ^-- branch: took the false branch of this conditional, goto not followed insn 7 ^-- spilled: stack slot fp-16 changed from uninitialized value to map value at offset 0 insn 8 ^-- update: R2 changed from uninitialized value to map value at offset 0 Suggestion: Add or adjust a bounds check that proves offset + access_size stays within the object.",
        ),
        (
            "null value spilled, checked and filled",
            [
                &key4(hash)[..],
                &[
                    call(1),
                    i(0x7b, 10, 0, -16, 0),
                    jeq(0, 0, 2),
                    i(0x79, 2, 10, -16, 0),
                    i(0x79, 0, 2, 8, 0),
                    mov(0, 0),
                    exit(),
                ][..],
            ]
            .concat(),
            -13,
            "Verification failed: Memory Safety: Access outside bounds Reason: The verifier cannot prove offset + access_size <= object_size. Here, the minimal bound for a memory access is 8 and is outside of the object of size 8. R2 is map_value; offset is constant 8; access_size is 8; object_size is 8. At: insn 9 ^-- error: access may be outside object bounds Causal path: insn 5 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 6 ^-- spilled: stack slot fp-16 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R2 changed from uninitialized value to map value at offset 0 Suggestion: Add or adjust a bounds check that proves offset + access_size stays within the object.",
        ),
        (
            "any number spilled and filled",
            vec![
                call(7),
                i(0x7b, 10, 0, -8, 0),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- update: R0 changed from uninitialized value to integer scalar with unknown value insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar with unknown value insn 2 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "any number, its low half spilled",
            vec![
                call(7),
                i(0x63, 10, 0, -8, 0),
                i(0x61, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- update: R0 changed from uninitialized value to integer scalar with unknown value insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar with unknown value insn 2 ^-- update: R2 changed from uninitialized value to integer scalar with signed range [0, 4294967295], unsigned range [0, 4294967295] Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a number, its low half spilled",
            vec![
                mov(6, 5),
                i(0x63, 10, 6, -8, 0),
                i(0x61, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- update: R6 changed from uninitialized value to integer scalar value 5 insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a number, one byte spilled",
            vec![
                mov(6, 5),
                i(0x73, 10, 6, -8, 0),
                i(0x71, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- update: R6 changed from uninitialized value to integer scalar value 5 insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a byte of any number stored",
            vec![
                call(7),
                i(0x73, 10, 0, -8, 0),
                i(0x71, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- update: R0 changed from uninitialized value to integer scalar with unknown value insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar with unknown value insn 2 ^-- update: R2 changed from uninitialized value to integer scalar with signed range [0, 255], unsigned range [0, 255] Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a half in the upper part of a slot",
            vec![
                st_w(10, -4, 5),
                i(0x61, 2, 10, -4, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 2 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- update: R2 changed from uninitialized value to integer scalar with signed range [0, 4294967295], unsigned range [0, 4294967295] Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a register in the upper part of a slot",
            vec![
                mov(6, 5),
                i(0x63, 10, 6, -4, 0),
                i(0x61, 2, 10, -4, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 2 ^-- update: R2 changed from uninitialized value to integer scalar with signed range [0, 4294967295], unsigned range [0, 4294967295] Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "both halves, the lower read",
            vec![
                st_w(10, -8, 5),
                st_w(10, -4, 6),
                i(0x61, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar with signed range [0, 4294967295], unsigned range [0, 4294967295] Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "both halves, the upper read",
            vec![
                st_w(10, -8, 5),
                st_w(10, -4, 6),
                i(0x61, 2, 10, -4, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar with signed range [0, 4294967295], unsigned range [0, 4294967295] Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "both halves, all read",
            vec![
                st_w(10, -8, 5),
                st_w(10, -4, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a spill, its upper half read",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x61, 2, 10, -4, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 2 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 1 ^-- update: R2 changed from uninitialized value to integer scalar with signed range [0, 4294967295], unsigned range [0, 4294967295] Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a half of 0",
            vec![
                st_w(10, -8, 0),
                i(0x61, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 2 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 0 insn 1 ^-- update: R2 changed from uninitialized value to integer scalar value 0 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a slot never written",
            vec![
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 1 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "another slot written",
            vec![
                i(0x7a, 10, 0, -16, 5),
                i(0x7a, 10, 0, -8, 5),
                i(0x79, 2, 10, -16, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-16 changed from uninitialized value to integer scalar value 5 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "the same number stored twice",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -8, 5),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 5 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "two numbers stored",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "the context over a number",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x7b, 10, 1, -8, 0),
                i(0x79, 2, 10, -8, 0),
                add(2, 4),
                ldx_w(0, 2, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 has offset 4 here, but this pointer type must be dereferenced in its original form. At: insn 4 ^-- error: dereference requires the original a context pointer pointer Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to context pointer at offset 0 insn 2 ^-- update: R2 changed from uninitialized value to context pointer at offset 0 insn 3 ^-- update: R2 changed from context pointer at offset 0 to context pointer at offset 4 Suggestion: Preserve the original pointer in another register, or use only offsets this pointer type permits before dereferencing it.",
        ),
        (
            "a byte over the context",
            vec![
                i(0x7b, 10, 1, -8, 0),
                i(0x72, 10, 0, -8, 1),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from context pointer at offset 0 to integer scalar value 1 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a register's byte over a number",
            vec![
                mov(6, 7),
                i(0x7a, 10, 0, -8, 5),
                i(0x73, 10, 6, -4, 0),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- update: R6 changed from uninitialized value to integer scalar value 7 insn 2 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a half over a number, the half read",
            vec![
                i(0x7a, 10, 0, -8, 5),
                st_w(10, -8, 6),
                i(0x61, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a number over a byte",
            vec![
                i(0x72, 10, 0, -8, 1),
                i(0x7a, 10, 0, -8, 5),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from integer scalar value 1 to integer scalar value 5 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a byte over a byte",
            vec![
                i(0x72, 10, 0, -8, 1),
                i(0x72, 10, 0, -8, 2),
                i(0x71, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from integer scalar value 1 to integer scalar value 2 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 2 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a copied register spilled",
            vec![
                mov(6, 5),
                mov_reg(7, 6),
                i(0x7b, 10, 7, -8, 0),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- update: R6 changed from uninitialized value to integer scalar value 5 insn 1 ^-- update: R7 changed from uninitialized value to integer scalar value 5 insn 2 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a filled register spilled again",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x79, 6, 10, -8, 0),
                i(0x7b, 10, 6, -16, 0),
                i(0x79, 2, 10, -16, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 1 ^-- update: R6 changed from uninitialized value to integer scalar value 5 insn 2 ^-- spilled: stack slot fp-16 changed from uninitialized value to integer scalar value 5 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a filled register changed",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x79, 2, 10, -8, 0),
                add(2, 1),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 1 ^-- update: R2 changed from uninitialized value to integer scalar value 5 insn 2 ^-- update: R2 changed from integer scalar value 5 to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a filled register copied",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x79, 6, 10, -8, 0),
                mov_reg(2, 6),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 1 ^-- update: R6 changed from uninitialized value to integer scalar value 5 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a slot written after the fill",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x79, 2, 10, -8, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 1 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a slot through a copied pointer",
            vec![
                mov_reg(6, 10),
                add(6, -8),
                i(0x7a, 6, 0, 0, 5),
                i(0x79, 2, 6, 0, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 2 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "an atomic add to the slot",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov(6, 1),
                i(0xdb, 10, 6, -8, 0),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- update: R6 changed from uninitialized value to integer scalar value 1 insn 2 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a 32-bit atomic add to the slot",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov(6, 1),
                i(0xc3, 10, 6, -8, 0),
                i(0x61, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- update: R6 changed from uninitialized value to integer scalar value 1 insn 2 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar with signed range [0, 4294967295], unsigned range [0, 4294967295] Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a fetching add, the slot read",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov(6, 1),
                i(0xdb, 10, 6, -8, 1),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 2 ^-- update: R6 changed from integer scalar with unknown value to integer scalar value 5 insn 2 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a store-release to the slot",
            vec![
                mov(6, 5),
                i(0xdb, 10, 6, -8, 0x110),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- update: R6 changed from uninitialized value to integer scalar value 5 insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a compare and exchange, the slot read",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov(0, 5),
                mov(6, 1),
                i(0xdb, 10, 6, -8, 0xf1),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 2 ^-- update: R6 changed from uninitialized value to integer scalar value 1 insn 3 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 4 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a slot and a branch",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                jeq(0, 0, 0),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a slot written on one way",
            vec![
                call(7),
                i(0x7a, 10, 0, -8, 5),
                jeq(0, 0, 1),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 3 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 4 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a slot not read again, a branch, written",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                jeq(0, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 3 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 4 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a slot not read again, a helper, written",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 2 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a number learned after its spill",
            vec![
                call(7),
                i(0x7b, 10, 0, -8, 0),
                i(0x55, 0, 0, 2, 5),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- update: R0 changed from uninitialized value to integer scalar with unknown value insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar with unknown value insn 2 ^-- branch: took the false branch of this conditional, goto not followed insn 3 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a helper writes the slot",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 8),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 7 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 5 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 6 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a helper writes half of the slot",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 4),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 7 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 5 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 6 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a helper writes a slot not written",
            vec![
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 8),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 6 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 5 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a store at an index",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(6, 10),
                add(6, -16),
                i(0x0f, 6, 0, 0, 0),
                i(0x7a, 6, 0, 0, 1),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 8 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 6 ^-- invalidated: variable-offset stack write may affect bytes fp-16 through fp-1 insn 7 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a load at an index",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -16, 5),
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(6, 10),
                add(6, -16),
                i(0x0f, 6, 0, 0, 0),
                i(0x79, 2, 6, 0, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 8 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 7 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function writes the caller's slot",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(1, 10),
                add(1, -8),
                i(0x85, 0, 1, 0, 4),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 1, 0, 0, 6),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 8 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 4 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function writes the caller's slot, a register",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(1, 10),
                add(1, -8),
                i(0x85, 0, 1, 0, 4),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov(3, 6),
                i(0x7b, 1, 3, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 8 ^-- update: R3 changed from uninitialized value to integer scalar value 6 insn 9 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 4 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function writes its own slot",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x85, 0, 1, 0, 4),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -8, 6),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function reads the caller's slot",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(1, 10),
                add(1, -8),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x79, 2, 1, 0, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 7 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 6 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function returns the caller's slot",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(1, 10),
                add(1, -8),
                i(0x85, 0, 1, 0, 4),
                mov_reg(2, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                i(0x79, 0, 1, 0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 8 ^-- update: R0 changed from uninitialized value to integer scalar value 5 insn 9 ^-- update: R0 changed from uninitialized value to integer scalar value 5 insn 4 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function returns its own slot",
            vec![
                i(0x85, 0, 1, 0, 4),
                mov_reg(2, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -8, 5),
                i(0x79, 0, 10, -8, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 2 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 5 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 6 ^-- update: R0 changed from uninitialized value to integer scalar value 5 insn 7 ^-- update: R0 changed from uninitialized value to integer scalar value 5 insn 1 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a slot across a function",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x85, 0, 1, 0, 4),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "signed load of a byte",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x91, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 2 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 1 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a constant spilled in 64 bits",
            vec![
                i(0x7a, 10, 0, -8, -1),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 2 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value -1 insn 1 ^-- update: R2 changed from uninitialized value to integer scalar value -1 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a context unreadable after its fill",
            vec![
                i(0x7b, 10, 1, -8, 0),
                i(0x79, 1, 10, -8, 0),
                call(7),
                ldx_w(0, 1, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Unreadable register Reason: R1 is not readable here. A previous operation invalidated this register, so the verifier cannot use it as an input. At: insn 3 ^-- error: R1 is not readable Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to context pointer at offset 0 insn 1 ^-- update: R1 changed from context pointer at offset 0 to context pointer at offset 0 insn 2 ^-- invalidated: R1: call invalidated this caller-saved register; previous value was context pointer at offset 0 Suggestion: Avoid using the register after it is invalidated, or initialize it again before this instruction.",
        ),
        (
            "value at a negative number, written",
            [
                &key4(hash)[..],
                &[
                    call(1),
                    jeq(0, 0, 6),
                    mov_reg(6, 0),
                    call(7),
                    i(0x57, 0, 0, 0, 15),
                    i(0x17, 0, 0, 0, 8),
                    i(0x0f, 6, 0, 0, 0),
                    i(0x7a, 6, 0, 0, 1),
                    mov(0, 0),
                    exit(),
                ][..],
            ]
            .concat(),
            -13,
            "Verification failed: Memory Safety: Access outside bounds Reason: The verifier cannot prove offset + access_size <= object_size. Here, the minimal bound for a memory access is a negative value: -8. R6 is map_value; offset is variable: known bits 0x0, unknown mask 0xffffffffffffffff; signed range [-8, 7], unsigned range [0, U64_MAX]; access_size is 8; object_size is 8. At: insn 12 ^-- error: access may be outside object bounds Causal path: insn 5 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 6 ^-- branch: took the false branch of this conditional, goto not followed insn 7 ^-- update: R6 changed from uninitialized value to map value at offset 0 insn 11 ^-- update: R6 changed from map value at offset 0 to map value with variable offset: known bits 0x0, unknown mask 0xffffffffffffffff, signed range [-8, 7], unsigned range [0, U64_MAX] Suggestion: Add or adjust a bounds check that proves offset + access_size stays within the object.",
        ),
        (
            "value at a far index for a key",
            [
                &key4(hash)[..],
                &[
                    call(1),
                    jeq(0, 0, 9),
                    mov_reg(6, 0),
                    call(7),
                    i(0x67, 0, 0, 0, 32),
                    i(0x77, 0, 0, 0, 32),
                    i(0x0f, 6, 0, 0, 0),
                    i(0x18, 1, 1, 0, hash as i32),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 6),
                    call(1),
                    mov(0, 0),
                    exit(),
                ][..],
            ]
            .concat(),
            -13,
            "Verification failed: Memory Safety: Access outside bounds Reason: The verifier cannot prove offset + access_size <= object_size. Here, the maximal bound for a memory access is 4294967295 and exceeds maximum allowed offset of 536870912. R2 is map_value; offset is variable: known bits 0x0, unknown mask 0xffffffff; signed range [0, 4294967295], unsigned range [0, 4294967295]; access_size is 4; object_size is 8. At: insn 15 ^-- error: access may be outside object bounds Causal path: insn 5 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 6 ^-- branch: took the false branch of this conditional, goto not followed insn 7 ^-- update: R6 changed from uninitialized value to map value at offset 0 insn 11 ^-- update: R6 changed from map value at offset 0 to map value with variable offset: known bits 0x0, unknown mask 0xffffffff, signed range [0, 4294967295], unsigned range [0, 4294967295] insn 14 ^-- update: R2 changed from uninitialized value to map value with variable offset: known bits 0x0, unknown mask 0xffffffff, signed range [0, 4294967295], unsigned range [0, 4294967295] Suggestion: Add or adjust a bounds check that proves offset + access_size stays within the object.",
        ),
        (
            "upper half read, then written",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                i(0x61, 7, 10, -4, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 3 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 4 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "lower half read, then written",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                i(0x61, 7, 10, -8, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 3 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 4 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "lower half written, then read",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                st_w(10, -8, 6),
                i(0x61, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 2 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "lower half written, then all read",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                st_w(10, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 2 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "both halves written, then all read",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                st_w(10, -8, 6),
                st_w(10, -4, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 3 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 6 insn 4 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a byte written, then read",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                i(0x72, 10, 0, -8, 6),
                i(0x71, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 2 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "forgotten, its upper half written, that read",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                st_w(10, -4, 6),
                i(0x61, 2, 10, -4, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar with signed range [0, 4294967295], unsigned range [0, 4294967295] Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "forgotten, an upper byte written, all read",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                i(0x72, 10, 0, -4, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 2 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "forgotten, a helper writes it",
            vec![
                mov_reg(9, 1),
                i(0x7a, 10, 0, -8, 5),
                call(7),
                mov_reg(1, 9),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 8),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 10 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 9 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "forgotten, a helper writes half",
            vec![
                mov_reg(9, 1),
                i(0x7a, 10, 0, -8, 5),
                call(7),
                mov_reg(1, 9),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 4),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 10 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 9 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a helper writes at an index",
            vec![
                mov_reg(9, 1),
                i(0x7a, 10, 0, -8, 5),
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(6, 10),
                add(6, -16),
                i(0x0f, 6, 0, 0, 0),
                mov_reg(1, 9),
                mov(2, 0),
                mov_reg(3, 6),
                mov(4, 8),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 13 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 12 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a store at an index, no spill",
            vec![
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(6, 10),
                add(6, -16),
                i(0x0f, 6, 0, 0, 0),
                i(0x7a, 6, 0, 0, 1),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 7 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 5 ^-- invalidated: variable-offset stack write may affect bytes fp-16 through fp-1 insn 6 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a store at an index elsewhere",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(6, 10),
                add(6, -32),
                i(0x0f, 6, 0, 0, 0),
                i(0x7a, 6, 0, 0, 1),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 8 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 7 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a store at an index, then a number",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(6, 10),
                add(6, -16),
                i(0x0f, 6, 0, 0, 0),
                i(0x7a, 6, 0, 0, 1),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 9 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 7 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 8 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a byte at an index",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(6, 10),
                add(6, -16),
                i(0x0f, 6, 0, 0, 0),
                i(0x72, 6, 0, 0, 1),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 8 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 6 ^-- invalidated: variable-offset stack write may affect bytes fp-16 through fp-8 insn 7 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "0 at an index over 0",
            vec![
                i(0x7a, 10, 0, -8, 0),
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(6, 10),
                add(6, -16),
                i(0x0f, 6, 0, 0, 0),
                i(0x7a, 6, 0, 0, 0),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 8 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 0 insn 6 ^-- invalidated: variable-offset stack write may affect bytes fp-16 through fp-1 insn 7 ^-- update: R2 changed from uninitialized value to integer scalar value 0 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a branch, a load at an index",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -16, 5),
                call(7),
                jeq(0, 3, 1),
                mov(7, 1),
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(6, 10),
                add(6, -16),
                i(0x0f, 6, 0, 0, 0),
                i(0x79, 2, 6, 0, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 11 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 10 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a known jump on to the next",
            vec![
                mov(6, 1),
                jeq(6, 1, 0),
                mov(2, 1),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 3 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 1 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a jump on to the next, a number learned",
            vec![
                mov(2, 1),
                call(7),
                jeq(0, 7, 0),
                mov_reg(2, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- update: R0 changed from uninitialized value to integer scalar with unknown value insn 3 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function writes, then reads",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(1, 10),
                add(1, -8),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x7a, 1, 0, 0, 6),
                i(0x79, 2, 1, 0, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 8 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 6 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 7 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function reads, writes, reads",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(1, 10),
                add(1, -8),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x79, 3, 1, 0, 0),
                i(0x7a, 1, 0, 0, 6),
                i(0x79, 2, 1, 0, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 9 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 7 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 8 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function reads, calls, writes, reads",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(1, 10),
                add(1, -8),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov_reg(6, 1),
                i(0x79, 3, 6, 0, 0),
                call(7),
                i(0x7a, 6, 0, 0, 6),
                i(0x79, 2, 6, 0, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 11 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 9 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 10 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function calls, writes; the caller reads",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(1, 10),
                add(1, -8),
                i(0x85, 0, 1, 0, 4),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov_reg(6, 1),
                call(7),
                i(0x7a, 6, 0, 0, 6),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 10 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 4 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function calls, reads",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(1, 10),
                add(1, -8),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov_reg(6, 1),
                call(7),
                i(0x79, 2, 6, 0, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 9 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 8 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function writes the slot above",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -16, 7),
                mov_reg(1, 10),
                add(1, -16),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x79, 3, 1, 0, 0),
                i(0x7a, 1, 0, 8, 6),
                i(0x79, 2, 1, 8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 10 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 8 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 9 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function stores at an index",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(1, 10),
                add(1, -8),
                i(0x85, 0, 1, 0, 4),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov_reg(6, 1),
                call(7),
                i(0x57, 0, 0, 0, 8),
                i(0x1f, 6, 0, 0, 0),
                i(0x7a, 6, 0, 0, 1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Subtraction from stack pointer Reason: R6 is a stack pointer. The verifier does not allow BPF_SUB to move stack pointers. At: insn 11 ^-- error: subtraction from stack pointer Causal path: insn 8 ^-- update: R6 changed from uninitialized value to stack pointer at offset -8 Suggestion: Use addition from R10 to form stack addresses within the tracked stack frame.",
        ),
        (
            "a function in a function writes",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(1, 10),
                add(1, -8),
                i(0x85, 0, 1, 0, 4),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov(3, 6),
                i(0x7b, 1, 3, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 11 ^-- update: R3 changed from uninitialized value to integer scalar value 6 insn 12 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 4 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "the pointer kept on the stack",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(6, 10),
                add(6, -8),
                i(0x7b, 10, 6, -16, 0),
                call(7),
                i(0x79, 6, 10, -16, 0),
                i(0x79, 7, 6, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 9 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 7 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 8 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a load at an index, then written",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(6, 10),
                add(6, -16),
                i(0x0f, 6, 0, 0, 0),
                i(0x79, 7, 6, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 9 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 7 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 8 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a load at an index elsewhere, then written",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -24, 1),
                i(0x7a, 10, 0, -32, 1),
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(6, 10),
                add(6, -32),
                i(0x0f, 6, 0, 0, 0),
                i(0x79, 7, 6, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 11 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 9 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 10 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "the pointer moved by a register",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                mov_reg(6, 10),
                mov(3, -8),
                i(0x0f, 6, 3, 0, 0),
                i(0x79, 7, 6, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 8 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 6 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 7 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "the pointer moved by a register elsewhere",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -16, 1),
                call(7),
                mov_reg(6, 10),
                mov(3, -16),
                i(0x0f, 6, 3, 0, 0),
                i(0x79, 7, 6, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 9 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 7 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 8 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "the pointer of two ways",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -16, 1),
                call(7),
                mov_reg(6, 10),
                add(6, -8),
                jeq(0, 0, 1),
                add(6, -8),
                i(0x79, 7, 6, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 10 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 8 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 9 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "the pointer of two ways elsewhere",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -16, 1),
                i(0x7a, 10, 0, -24, 1),
                call(7),
                mov_reg(6, 10),
                add(6, -16),
                jeq(0, 0, 1),
                add(6, -8),
                i(0x79, 7, 6, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 11 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 9 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 10 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "forgotten at a jump's landing",
            vec![
                i(0x7a, 10, 0, -8, 5),
                i(0x05, 0, 0, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 4 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 2 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 3 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "an atomic add between",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                mov(6, 1),
                i(0xdb, 10, 6, -8, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 6 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 4 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 5 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a fetching add between",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                mov(6, 1),
                i(0xdb, 10, 6, -8, 1),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 6 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 4 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 5 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "forgotten twice",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                i(0x7a, 10, 0, -8, 6),
                call(7),
                i(0x7a, 10, 0, -8, 5),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 6 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 4 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 5 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a pointer of 3 places elsewhere",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                mov_reg(6, 10),
                add(6, -16),
                jeq(0, 1, 1),
                add(6, -8),
                jeq(0, 2, 1),
                add(6, -8),
                i(0x79, 7, 6, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 11 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 9 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 10 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a pointer of 4 places elsewhere",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                mov_reg(6, 10),
                add(6, -16),
                jeq(0, 1, 1),
                add(6, -8),
                jeq(0, 2, 1),
                add(6, -8),
                jeq(0, 3, 1),
                add(6, -8),
                i(0x79, 7, 6, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 13 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 11 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 12 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a pointer of 5 places elsewhere",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                mov_reg(6, 10),
                add(6, -16),
                jeq(0, 1, 1),
                add(6, -8),
                jeq(0, 2, 1),
                add(6, -8),
                jeq(0, 3, 1),
                add(6, -8),
                jeq(0, 4, 1),
                add(6, -8),
                i(0x79, 7, 6, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 15 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 13 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 14 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a pointer elsewhere kept on the stack",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(6, 10),
                add(6, -24),
                i(0x7b, 10, 6, -16, 0),
                call(7),
                i(0x79, 6, 10, -16, 0),
                i(0x79, 7, 6, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 9 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 7 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 8 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a helper writes at an index, nothing forgotten",
            vec![
                i(0x7a, 10, 0, -8, 5),
                ldx_w(0, 1, 0),
                i(0x57, 0, 0, 0, 8),
                mov_reg(6, 10),
                add(6, -16),
                i(0x0f, 6, 0, 0, 0),
                mov(2, 0),
                mov_reg(3, 6),
                mov(4, 8),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 11 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 10 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a helper writes at an index, then a number",
            vec![
                i(0x7a, 10, 0, -8, 5),
                ldx_w(0, 1, 0),
                i(0x57, 0, 0, 0, 8),
                mov_reg(6, 10),
                add(6, -16),
                i(0x0f, 6, 0, 0, 0),
                mov(2, 0),
                mov_reg(3, 6),
                mov(4, 8),
                call(26),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 12 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 10 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 11 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function stores at an index",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(2, 10),
                add(2, -16),
                i(0x85, 0, 1, 0, 4),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                ldx_w(0, 1, 0),
                i(0x57, 0, 0, 0, 8),
                i(0x0f, 2, 0, 0, 0),
                i(0x7a, 2, 0, 0, 1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 11 ^-- invalidated: variable-offset stack write may affect bytes fp-16 through fp-1 insn 4 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function loads at an index, then writes",
            vec![
                i(0x7a, 10, 0, -8, 5),
                mov_reg(2, 10),
                add(2, -16),
                i(0x85, 0, 1, 0, 4),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                ldx_w(0, 1, 0),
                i(0x57, 0, 0, 0, 8),
                mov_reg(3, 2),
                i(0x0f, 3, 0, 0, 0),
                i(0x79, 4, 3, 0, 0),
                mov(5, 6),
                i(0x7b, 2, 5, 8, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 5 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 13 ^-- update: R5 changed from uninitialized value to integer scalar value 6 insn 14 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 4 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a helper writes with a size of a register",
            vec![
                mov_reg(9, 1),
                i(0x7a, 10, 0, -8, 5),
                call(7),
                mov_reg(1, 9),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(5, 8),
                mov_reg(4, 5),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 11 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 10 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a helper writes a map's value",
            [
                &key4(hash)[..],
                &[
                    call(7),
                    i(0x18, 1, 1, 0, queue as i32),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    add(2, -8),
                    call(88),
                    i(0x79, 2, 10, -8, 0),
                    i(0x79, 0, 2, 0, 0),
                    mov(0, 0),
                    exit(),
                ][..],
            ]
            .concat(),
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 12 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 11 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a forgotten slot, popped into",
            vec![
                i(0x7a, 10, 0, -8, 5),
                call(7),
                i(0x18, 1, 1, 0, queue as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -8),
                call(88),
                i(0x79, 2, 10, -8, 0),
                i(0x79, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 8 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 7 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a slot popped into, the map given to the function",
            vec![
                i(0x18, 1, 1, 0, queue as i32),
                i(0, 0, 0, 0, 0),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov_reg(7, 1),
                i(0x7a, 10, 0, -8, 5),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                mov_reg(2, 10),
                add(2, -8),
                mov_reg(1, 7),
                call(88),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 15 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 13 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 14 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a pointer kept by a store, back by a load-acquire",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -32),
                i(0x7b, 10, 3, -16, 0),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                i(0xdb, 4, 10, -16, 0x100),
                i(0x79, 5, 4, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 12 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 10 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 11 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a pointer kept by a store-release, back by a load",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -32),
                i(0xdb, 10, 3, -16, 0x110),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x79, 5, 4, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 12 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 10 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 11 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a load-acquire through a pointer",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -32),
                i(0x7b, 10, 3, -16, 0),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                i(0x79, 4, 10, -16, 0),
                i(0xdb, 5, 4, 0, 0x100),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 12 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 10 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 11 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "an unused pointer in R5 of a helper",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -32),
                i(0x7b, 10, 3, -16, 0),
                mov_reg(5, 10),
                add(5, -64),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x79, 5, 4, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 14 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 12 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 13 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a helper writes beside the kept pointer",
            vec![
                mov_reg(6, 1),
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -32),
                i(0x7b, 10, 3, -16, 0),
                mov_reg(1, 6),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -64),
                mov(4, 8),
                call(26),
                jeq(0, 3, 1),
                mov(8, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x79, 5, 4, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 18 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 16 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 17 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function given a pointer beside it",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -32),
                i(0x7b, 10, 3, -16, 0),
                i(0x7a, 10, 0, -64, 1),
                mov_reg(1, 10),
                add(1, -64),
                i(0x85, 0, 1, 0, 9),
                jeq(0, 3, 1),
                mov(8, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x79, 5, 4, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                i(0x79, 0, 1, 0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 15 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 13 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 14 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a length copied in 32 bits",
            vec![
                mov_reg(6, 1),
                i(0x7a, 10, 0, -8, 5),
                mov(7, 8),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                mov_reg(1, 6),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                i(0xbc, 4, 7, 0, 0),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 13 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 4 ^-- branch: took the false branch of this conditional, goto not followed insn 12 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a length copied with its sign, 8 bits",
            vec![
                mov_reg(6, 1),
                i(0x7a, 10, 0, -8, 5),
                mov(7, 8),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                mov_reg(1, 6),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                i(0xbf, 4, 7, 8, 0),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 13 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 4 ^-- branch: took the false branch of this conditional, goto not followed insn 12 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a length added to",
            vec![
                mov_reg(6, 1),
                i(0x7a, 10, 0, -8, 5),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                mov_reg(1, 6),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 5),
                add(4, 3),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 13 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 3 ^-- branch: took the false branch of this conditional, goto not followed insn 12 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a length multiplied",
            vec![
                mov_reg(6, 1),
                i(0x7a, 10, 0, -8, 5),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                mov_reg(1, 6),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 4),
                i(0x27, 4, 0, 0, 2),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 13 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 11 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 12 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a length of 64 bits",
            vec![
                mov_reg(6, 1),
                i(0x7a, 10, 0, -8, 5),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                mov_reg(1, 6),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                i(0x18, 4, 0, 0, 8),
                i(0, 0, 0, 0, 0),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 13 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 3 ^-- branch: took the false branch of this conditional, goto not followed insn 12 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a length given to a function",
            vec![
                mov(2, 8),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov_reg(6, 1),
                mov_reg(7, 2),
                i(0x7a, 10, 0, -8, 5),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                mov_reg(1, 6),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov_reg(4, 7),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 17 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 15 ^-- invalidated: stack slot fp-8: a later stack write overwrote this spilled value; previous value was integer scalar value 5 insn 16 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function reads the kept slot",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -32),
                i(0x7b, 10, 3, -16, 0),
                mov_reg(1, 10),
                add(1, -16),
                i(0x85, 0, 1, 0, 10),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x79, 5, 4, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                i(0x79, 0, 1, 0, 0),
                mov(0, 7),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 15 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 13 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 14 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a length anded by a register",
            vec![
                mov_reg(6, 1),
                i(0x7a, 10, 0, -8, 5),
                mov(7, 8),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                mov_reg(1, 6),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 15),
                i(0x5f, 4, 7, 0, 0),
                call(26),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 14 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 1 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 4 ^-- branch: took the false branch of this conditional, goto not followed insn 13 ^-- update: R2 changed from uninitialized value to integer scalar with unknown value Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a map's value put over a kept pointer by a function",
            vec![
                mov_reg(8, 1),
                i(0x7a, 10, 0, -40, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -40),
                call(1),
                i(0x55, 0, 0, 2, 0),
                mov(0, 0),
                exit(),
                mov_reg(9, 0),
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -8),
                i(0x7b, 10, 3, -16, 0),
                mov_reg(1, 10),
                add(1, -16),
                mov_reg(2, 9),
                i(0x85, 0, 1, 0, 11),
                call(7),
                jeq(0, 3, 1),
                mov(7, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 5, 10, -8, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7b, 1, 2, 0, 0),
                mov(0, 7),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 28 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 26 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 27 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a map's value beside a kept pointer",
            vec![
                mov_reg(8, 1),
                i(0x7a, 10, 0, -40, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -40),
                call(1),
                i(0x55, 0, 0, 2, 0),
                mov(0, 0),
                exit(),
                mov_reg(9, 0),
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -8),
                i(0x7b, 10, 3, -16, 0),
                i(0x7b, 10, 9, -24, 0),
                call(7),
                jeq(0, 3, 1),
                mov(7, 0),
                i(0x79, 4, 10, -24, 0),
                i(0x79, 5, 4, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 24 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 22 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 23 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "written through the kept pointer",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -8),
                i(0x7b, 10, 3, -16, 0),
                call(7),
                jeq(0, 3, 1),
                mov(7, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 11 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 9 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 9 insn 10 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept on one way only, fp-8, written",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -16, 1),
                mov_reg(3, 10),
                add(3, -8),
                mov_reg(6, 3),
                call(7),
                jeq(0, 9, 1),
                i(0x7b, 10, 6, -16, 0),
                call(7),
                jeq(0, 3, 1),
                mov(7, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 15 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 13 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 9 insn 14 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept on one way only, fp-32, read",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -16, 1),
                mov_reg(3, 10),
                add(3, -32),
                mov_reg(6, 3),
                call(7),
                jeq(0, 9, 1),
                i(0x7b, 10, 6, -16, 0),
                call(7),
                jeq(0, 3, 1),
                mov(7, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x79, 5, 4, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 16 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 14 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 15 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: in a register on one way, a number on the other, fp-8, written",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(6, 10),
                add(6, -8),
                call(7),
                jeq(0, 9, 1),
                i(0x05, 0, 0, 1, 0),
                mov(6, 9),
                call(7),
                jeq(0, 3, 1),
                mov(7, 0),
                mov_reg(4, 6),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 14 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 12 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 9 insn 13 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: in a register on one way, a number on the other, fp-32, read",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(6, 10),
                add(6, -32),
                call(7),
                jeq(0, 9, 1),
                i(0x05, 0, 0, 1, 0),
                mov(6, 9),
                call(7),
                jeq(0, 3, 1),
                mov(7, 0),
                mov_reg(4, 6),
                i(0x79, 5, 4, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 15 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 13 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 14 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: loaded from one of two places, fp-8, read",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -8),
                i(0x7b, 10, 3, -16, 0),
                i(0x7b, 10, 3, -24, 0),
                call(7),
                mov_reg(6, 10),
                add(6, -24),
                jeq(0, 9, 1),
                add(6, 8),
                call(7),
                jeq(0, 3, 1),
                mov(7, 0),
                i(0x79, 4, 6, 0, 0),
                i(0x79, 5, 4, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 18 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 16 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 17 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "another pointer put at one of two places, fp-8, written",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -24, 1),
                mov_reg(3, 10),
                add(3, -8),
                i(0x7b, 10, 3, -16, 0),
                mov_reg(7, 10),
                add(7, -8),
                call(7),
                mov_reg(5, 10),
                add(5, -16),
                jeq(0, 3, 1),
                add(5, -8),
                i(0x05, 0, 0, 0, 0),
                i(0x7a, 10, 0, -48, 0),
                i(0x7b, 5, 7, 0, 0),
                call(7),
                jeq(0, 3, 1),
                mov(7, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 22 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 20 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 9 insn 21 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a pointer first put at one of two places, fp-8, written",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -24, 1),
                i(0x7a, 10, 0, -16, 1),
                mov_reg(7, 10),
                add(7, -8),
                call(7),
                mov_reg(5, 10),
                add(5, -24),
                jeq(0, 3, 1),
                add(5, 8),
                i(0x7b, 5, 7, 0, 0),
                call(7),
                jeq(0, 3, 1),
                mov(7, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 18 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 16 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 9 insn 17 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: in a function, its caller's pointer, fp-8, written",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(1, 10),
                add(1, -8),
                mov_reg(2, 10),
                add(2, -8),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov_reg(6, 1),
                mov_reg(7, 2),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                mov_reg(4, 6),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 2, 7, 0, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 17 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 15 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 9 insn 16 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function that does nothing, fp-8, written",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -8),
                i(0x7b, 10, 3, -16, 0),
                i(0x85, 0, 1, 0, 9),
                call(7),
                jeq(0, 3, 1),
                mov(7, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 7),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 12 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 10 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 9 insn 11 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function called after the paths meet, fp-8, written",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -8),
                i(0x7b, 10, 3, -16, 0),
                call(7),
                jeq(0, 3, 1),
                mov(7, 0),
                i(0x85, 0, 1, 0, 6),
                i(0x79, 4, 10, -16, 0),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 7),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 12 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 10 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 9 insn 11 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: in a register over a function, fp-8, written",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(6, 10),
                add(6, -8),
                i(0x85, 0, 1, 0, 9),
                call(7),
                jeq(0, 3, 1),
                mov(7, 0),
                mov_reg(4, 6),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 7),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 11 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 9 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 9 insn 10 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: in a function given a pointer beside, fp-8, written",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -24, 1),
                mov_reg(3, 10),
                add(3, -8),
                i(0x7b, 10, 3, -16, 0),
                mov_reg(1, 10),
                add(1, -24),
                mov_reg(2, 10),
                add(2, -8),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov_reg(6, 1),
                mov_reg(7, 2),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                i(0x79, 4, 6, 8, 0),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 2, 7, 0, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 21 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 19 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 9 insn 20 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: in a function given a pointer beside, fp-32, read",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                i(0x7a, 10, 0, -24, 1),
                mov_reg(3, 10),
                add(3, -32),
                i(0x7b, 10, 3, -16, 0),
                mov_reg(1, 10),
                add(1, -24),
                mov_reg(2, 10),
                add(2, -8),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov_reg(6, 1),
                mov_reg(7, 2),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                i(0x79, 4, 6, 8, 0),
                i(0x79, 5, 4, 0, 0),
                i(0x7a, 7, 0, 0, 6),
                i(0x79, 2, 7, 0, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 22 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 20 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 21 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function that keeps a pointer over a call, fp-8, written",
            vec![
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(1, 10),
                add(1, -8),
                mov_reg(2, 10),
                add(2, -8),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov_reg(7, 2),
                i(0x7b, 10, 1, -16, 0),
                i(0x85, 0, 1, 0, 9),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 2, 7, 0, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 7),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 18 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 16 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 9 insn 17 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: call, kept again, a jump that meets, load",
            vec![
                i(0x61, 6, 1, 0, 0),
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -8),
                i(0x7b, 10, 3, -16, 0),
                i(0x85, 0, 1, 0, 11),
                mov_reg(3, 10),
                add(3, -8),
                i(0x7b, 10, 3, -16, 0),
                jeq(6, 3, 1),
                mov(7, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 7),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 15 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 13 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 9 insn 14 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "a function's own pointer to itself, call, a jump that meets, load",
            vec![
                i(0x61, 6, 1, 0, 0),
                i(0x7a, 10, 0, -32, 1),
                i(0x7a, 10, 0, -8, 5),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(7, 10),
                add(7, -8),
                mov_reg(3, 10),
                add(3, -8),
                i(0x7b, 10, 3, -16, 0),
                i(0x85, 0, 1, 0, 9),
                call(7),
                jeq(0, 3, 1),
                mov(8, 0),
                i(0x79, 4, 10, -16, 0),
                i(0x7a, 4, 0, 0, 9),
                i(0x79, 2, 7, 0, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 7),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 19 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 17 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 9 insn 18 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: put at one of 5 places, fp-8, read",
            vec![
                i(0x61, 6, 1, 0, 0),
                i(0x7a, 10, 0, -72, 1),
                i(0x7a, 10, 0, -16, 0),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -8),
                mov_reg(4, 10),
                add(4, -48),
                jeq(6, 1, 7),
                add(4, 8),
                jeq(6, 2, 5),
                add(4, 8),
                jeq(6, 3, 3),
                add(4, 8),
                jeq(6, 4, 1),
                add(4, 8),
                i(0x7b, 4, 3, 0, 0),
                i(0x79, 5, 10, -16, 0),
                i(0x79, 0, 5, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 21 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 19 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 20 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: put over one kept, at one of 5 places, fp-8, read",
            vec![
                i(0x61, 6, 1, 0, 0),
                i(0x7a, 10, 0, -72, 1),
                i(0x7a, 10, 0, -16, 0),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -72),
                i(0x7b, 10, 3, -16, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov_reg(4, 10),
                add(4, -48),
                jeq(6, 1, 7),
                add(4, 8),
                jeq(6, 2, 5),
                add(4, 8),
                jeq(6, 3, 3),
                add(4, 8),
                jeq(6, 4, 1),
                add(4, 8),
                i(0x7b, 4, 3, 0, 0),
                i(0x79, 5, 10, -16, 0),
                i(0x79, 0, 5, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 24 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 22 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 23 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: the same kept there before, at one of 5 places, fp-8, written",
            vec![
                i(0x61, 6, 1, 0, 0),
                i(0x7a, 10, 0, -72, 1),
                i(0x7a, 10, 0, -16, 0),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -8),
                i(0x7b, 10, 3, -16, 0),
                mov_reg(4, 10),
                add(4, -48),
                jeq(6, 1, 7),
                add(4, 8),
                jeq(6, 2, 5),
                add(4, 8),
                jeq(6, 3, 3),
                add(4, 8),
                jeq(6, 4, 1),
                add(4, 8),
                i(0x7b, 4, 3, 0, 0),
                i(0x79, 5, 10, -16, 0),
                i(0x7a, 5, 0, 0, 9),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 21 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 19 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 9 insn 20 ^-- update: R2 changed from uninitialized value to integer scalar value 9 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: put at one of 5 places, loaded beside them, fp-8, read",
            vec![
                i(0x61, 6, 1, 0, 0),
                i(0x7a, 10, 0, -72, 1),
                i(0x7a, 10, 0, -16, 0),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -72),
                i(0x7b, 10, 3, -64, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov_reg(4, 10),
                add(4, -48),
                jeq(6, 1, 7),
                add(4, 8),
                jeq(6, 2, 5),
                add(4, 8),
                jeq(6, 3, 3),
                add(4, 8),
                jeq(6, 4, 1),
                add(4, 8),
                i(0x7b, 4, 3, 0, 0),
                i(0x79, 5, 10, -64, 0),
                i(0x79, 0, 5, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 24 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 22 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 23 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: put at one of 5 places, a number put there after, fp-8, read",
            vec![
                i(0x61, 6, 1, 0, 0),
                i(0x7a, 10, 0, -72, 1),
                i(0x7a, 10, 0, -16, 0),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -8),
                mov_reg(4, 10),
                add(4, -48),
                jeq(6, 1, 7),
                add(4, 8),
                jeq(6, 2, 5),
                add(4, 8),
                jeq(6, 3, 3),
                add(4, 8),
                jeq(6, 4, 1),
                add(4, 8),
                i(0x7b, 4, 3, 0, 0),
                mov_reg(3, 10),
                add(3, -72),
                i(0x7b, 10, 3, -16, 0),
                i(0x79, 5, 10, -16, 0),
                i(0x79, 0, 5, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 24 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 22 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 6 insn 23 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
        (
            "kept: loaded from one of 5 places, fp-72, read",
            vec![
                i(0x61, 6, 1, 0, 0),
                i(0x7a, 10, 0, -72, 1),
                i(0x7a, 10, 0, -16, 0),
                i(0x7a, 10, 0, -8, 5),
                mov_reg(3, 10),
                add(3, -72),
                i(0x7b, 10, 3, -16, 0),
                mov_reg(4, 10),
                add(4, -48),
                jeq(6, 1, 7),
                add(4, 8),
                jeq(6, 2, 5),
                add(4, 8),
                jeq(6, 3, 3),
                add(4, 8),
                jeq(6, 4, 1),
                add(4, 8),
                i(0x79, 5, 4, 0, 0),
                i(0x79, 0, 5, 0, 0),
                i(0x7a, 10, 0, -8, 6),
                i(0x79, 2, 10, -8, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 is an integer scalar here, not a pointer to memory. At: insn 21 ^-- error: invalid dereference of R2 (an integer scalar) Causal path: insn 19 ^-- spilled: stack slot fp-8 changed from integer scalar value 5 to integer scalar value 6 insn 20 ^-- update: R2 changed from uninitialized value to integer scalar value 6 Suggestion: Preserve a pointer-valued register where needed, or reload and revalidate the pointer after scalar arithmetic, helper calls, or other operations that can invalidate it.",
        ),
    ];
    assert_explained(&mut e, rows);
}

/// Past the kept events, a register no kept one tells of may have been
/// unreadable from the start or since a call: master says neither.
#[test]
fn an_unreadable_register_past_the_kept_events_may_have_been_either() {
    const BIG: u64 = 0x1000_0000;
    let mut e = Env::new();
    e.m.map_shared(
        Some(GuestAddr(BIG)),
        0x40_0000,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    let mut reason = |adds: usize, first: &[Insn], last: &[Insn]| -> String {
        let mut insns = first.to_vec();
        insns.extend(std::iter::repeat_n(add(0, 1), adds));
        insns.extend(last);
        e.m.write(GuestAddr(BIG), &insns.concat()).unwrap();
        e.put(LOG, &[0; LOG_SIZE as usize]);
        let p = ProgAttr {
            insns: BIG,
            ..ProgAttr::logged(insns.len() as u32)
        };
        e.put(ATTR, &p.bytes());
        let got = e.call(BPF, [PROG_LOAD, ATTR, 168, 0, 0, 0]);
        // The trace of many fills the log, which has its end.
        assert_eq!(got, if adds > 9 { -28 } else { -13 });
        let text = e.get(LOG, LOG_SIZE as usize);
        let end = text.iter().position(|&b| b == 0).unwrap();
        let text = String::from_utf8(text[..end].to_vec()).unwrap();
        let from = text.find("Reason:\n").unwrap() + 8;
        let reason = &text[from..text.find("\nAt:").unwrap()];
        reason.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let either = "R9 is not readable here. It may never have been initialized, or an earlier \
                  operation may have invalidated it.";
    let taken = "R3 is not readable here. A previous operation invalidated this register, so \
                 the verifier cannot use it as an input.";
    let zero = [mov(3, 0), mov(0, 0)];
    let never = [i(0xbf, 2, 9, 0, 0), exit()];
    // R3 = 0 and R0 = 0 are events too.
    assert!(reason(9, &zero, &never).starts_with("R9 has never been initialized on this path"));
    assert_eq!(reason(441_515, &zero, &never), either);
    let call = [call(7), i(0xbf, 2, 3, 0, 0), exit()];
    assert_eq!(reason(441_515, &zero, &call), taken);
    // The same in a function that began after them.
    let called = [&[i(0x85, 0, 1, 0, 1), exit()], &never[..]].concat();
    assert!(reason(9, &zero, &called).starts_with("R9 has never been initialized on this path"));
    assert_eq!(reason(441_515, &zero, &called), either);
}

/// Master keeps a path's newest 441505 events, of every register, for its
/// explanation: a walk back stops at the oldest kept, and the causal path
/// ends, right after its last event, with how many it left out, also when
/// the walk ended among those kept. Texts from master's output.
#[test]
fn a_path_past_the_kept_events_says_how_many_it_left_out() {
    const BIG: u64 = 0x1000_0000;
    let mut e = Env::new();
    e.m.map_shared(
        Some(GuestAddr(BIG)),
        0x40_0000,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    let mut causal = |insns: &[Insn]| -> String {
        e.m.write(GuestAddr(BIG), &insns.concat()).unwrap();
        e.put(LOG, &[0; LOG_SIZE as usize]);
        let p = ProgAttr {
            insns: BIG,
            ..ProgAttr::logged(insns.len() as u32)
        };
        e.put(ATTR, &p.bytes());
        // The trace fills the log, which has its end.
        assert_eq!(e.call(BPF, [PROG_LOAD, ATTR, 168, 0, 0, 0]), -28);
        let text = e.get(LOG, LOG_SIZE as usize);
        let end = text.iter().position(|&b| b == 0).unwrap();
        let text = String::from_utf8(text[..end].to_vec()).unwrap();
        text[text.find("Causal path:").unwrap()..text.find("Suggestion:").unwrap()].to_owned()
    };
    // R1 = 0 and 441505 adds: its first event, the context it was, is the
    // one left out.
    let mut p = vec![mov(1, 0)];
    p.extend(std::iter::repeat_n(add(1, 1), 441_505));
    p.extend([ldx_w(0, 1, 0), exit()]);
    let text = causal(&p);
    assert!(
        text.starts_with(
            "Causal path:
  insn 1
       | ^-- update: R1 changed from integer scalar value 0 to integer scalar value 1
  Instruction context:
           0 | (b7) r1 = 0
  >>>      1 | (07) r1 += 1
           2 | (07) r1 += 1
           3 | (07) r1 += 1

"
        ),
        "{text}"
    );
    assert!(
        text.contains("\n\n  441441 intermediate causal-history events omitted\n\n  insn 441474\n"),
        "{text}"
    );
    assert!(
        text.ends_with(
            "
  insn 441505
       | ^-- update: R1 changed from integer scalar value 441504 to integer scalar value 441505
  Instruction context:
      441503 | (07) r1 += 1
      441504 | (07) r1 += 1
  >>> 441505 | (07) r1 += 1
      441506 | (61) r0 = *(u32 *)(r1 +0)
      441507 | (95) exit
  1 older causal-history event not retained because diagnostic event storage reached capacity

"
        ),
        "{text}"
    );
    // R2's 441506 events fill the storage; R1's two are kept.
    let mut p = vec![mov(2, 0)];
    p.extend(std::iter::repeat_n(add(2, 1), 441_505));
    p.extend([mov(1, 0), add(1, 1), ldx_w(0, 1, 0), exit()]);
    assert_eq!(
        causal(&p),
        "Causal path:
  insn 441506
       | ^-- update: R1 changed from context pointer at offset 0 to integer scalar value 0
  Instruction context:
      441504 | (07) r2 += 1
      441505 | (07) r2 += 1
  >>> 441506 | (b7) r1 = 0
      441507 | (07) r1 += 1
      441508 | (61) r0 = *(u32 *)(r1 +0)

  insn 441507
       | ^-- update: R1 changed from integer scalar value 0 to integer scalar value 1
  Instruction context:
      441505 | (07) r2 += 1
      441506 | (b7) r1 = 0
  >>> 441507 | (07) r1 += 1
      441508 | (61) r0 = *(u32 *)(r1 +0)
      441509 | (95) exit
  3 older causal-history events not retained because diagnostic event storage reached capacity

"
    );
    // A function's call is no event, and its return, which sets R0, is
    // one: with its R0 = 0, R1 = 0 and 441502 adds they fill the storage,
    // and one add more leaves out the oldest.
    let left_out = |text: &str| -> Option<String> {
        text.lines()
            .find(|l| l.contains("not retained"))
            .map(|l| l.trim_start().to_owned())
    };
    let mut called = |adds: usize| -> Option<String> {
        let mut p = vec![i(0x85, 0, 1, 0, adds as i32 + 3), mov(1, 0)];
        p.extend(std::iter::repeat_n(add(1, 1), adds));
        p.extend([ldx_w(0, 1, 0), exit(), mov(0, 0), exit()]);
        left_out(&causal(&p))
    };
    assert_eq!(called(441_502), None);
    assert_eq!(
        called(441_503).as_deref(),
        Some(
            "1 older causal-history event not retained because diagnostic event storage reached \
             capacity"
        )
    );
    // Nor does the call count the R0 that the function's exit reads.
    let mut read = |adds: usize| -> Option<String> {
        let mut p = vec![mov(0, 0), i(0x85, 0, 1, 0, adds as i32 + 3), mov(1, 0)];
        p.extend(std::iter::repeat_n(add(1, 1), adds));
        p.extend([ldx_w(0, 1, 0), exit(), exit()]);
        left_out(&causal(&p))
    };
    assert_eq!(read(441_502), None);
    assert!(read(441_503).is_some_and(|line| line.starts_with("1 older")));
}

/// Master lists a conditional jump whose way the walk knows by the way the
/// step took, also when another register is walked, and also for a jump
/// of 0 whose two ways meet. One it decided before the walk from the
/// numbers in registers is a plain jump by then, and no event.
/// An atomic operation's fetch, a value read from memory, ends the walk
/// back of the register as a load does, and names any value as the one
/// before (master lists what the slot was given too, not done here yet).
#[test]
fn a_known_jump_and_a_fetch_are_named_as_they_went() {
    let mut e = Env::new();
    let array = e.map(2, 4, 8, 1, 0);
    let mut marks = |insns: &[Insn]| -> Vec<String> {
        e.put(LOG, &[0; LOG_SIZE as usize]);
        assert_eq!(
            e.load_with(insns, &ProgAttr::logged(insns.len() as u32)),
            -13
        );
        let text = e.get(LOG, LOG_SIZE as usize);
        let end = text.iter().position(|&b| b == 0).unwrap();
        let text = String::from_utf8(text[..end].to_vec()).unwrap();
        let causes = &text[text.find("Causal path:").unwrap()..text.find("Suggestion:").unwrap()];
        causes
            .lines()
            .filter_map(|l| l.trim_start().strip_prefix("| ^-- "))
            .map(str::to_owned)
            .collect()
    };
    // A jump master writes as a plain one before the walk is no event; a
    // number it does not follow (a 64-bit -1) leaves the jump a branch,
    // which the walk decides.
    let set = "update: R1 changed from context pointer at offset 0 to integer scalar value 0";
    let tail = |imm: i32| [jeq(2, imm, 1), mov(9, 0), ldx_w(0, 1, 0), exit()];
    let mut p = vec![mov(1, 0), mov(2, 0x7fff_ffff), add(2, 1)];
    p.extend(tail(0));
    assert_eq!(marks(&p), [set]);
    let mut p = vec![mov(1, 0), mov(2, -1)];
    p.extend(tail(-1));
    assert_eq!(
        marks(&p),
        [
            set,
            "branch: took the true branch of this conditional, goto followed"
        ]
    );
    // A lookup's result cannot be null here, so its check is listed,
    // while R6 is walked.
    let mut p = vec![mov(6, 0)];
    p.extend(key4(array));
    p.extend([call(1), jeq(0, 0, 1), mov(9, 0), ldx_w(0, 6, 0), exit()]);
    assert_eq!(
        marks(&p),
        [
            "update: R6 changed from uninitialized value to integer scalar value 0",
            "branch: took the false branch of this conditional, goto not followed",
        ]
    );
    // A check of 0 of it, whose two ways meet, is none.
    let mut p = key4(array).to_vec();
    p.extend([call(1), i(0x55, 0, 0, 0, 0), ldx_dw(0, 0, 8), exit()]);
    assert_eq!(marks(&p).len(), 1);
    // R1 gets the 0 stored at fp-8 fetched and added to: the walk goes on
    // to what stored it, and leaves out the two constants.
    assert_eq!(
        marks(&[
            i(0x7a, 10, 0, -8, 0),
            mov(1, 1),
            mov(1, 2),
            i(0xdb, 10, 1, -8, 0x01),
            ldx_w(0, 1, 0),
            exit(),
        ]),
        [
            "spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 0",
            "update: R1 changed from integer scalar with unknown value to integer scalar value 0"
        ]
    );
}

/// A helper's argument that is refused is explained by master's text for
/// each kind of argument and of what is wrong with it.
#[test]
fn a_refused_argument_of_a_helper_is_explained() {
    let mut e = Env::new();
    let (array, hash) = (e.map(2, 4, 8, 1, 0), e.map(1, 4, 8, 1, 0));
    let (queue, progs) = (e.map(22, 0, 8, 1, 0), e.map(3, 4, 4, 1, 0));
    let mut of = [0u8; 128];
    for (n, v) in [12, 4, 4, 2, 0, array as u32].into_iter().enumerate() {
        of[n * 4..n * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    e.put(ATTR, &of);
    let outer = e.call(BPF, [0, ATTR, 128, 0, 0, 0]);
    // BPF_F_RDONLY_PROG.
    let (readonly, readonly_hash) = (e.map(2, 4, 8, 1, 0x80), e.map(1, 4, 8, 1, 0x80));
    let rows: &[(&str, Vec<Insn>, i64, &str)] = &[
        (
            "stack for the map",
            vec![
                mov_reg(1, 10),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The first argument (R1) to bpf_map_lookup_elem does not satisfy the verifier contract: it has type fp, but this argument accepts map_ptr. At: insn 3 ^-- error: invalid first argument (R1) for bpf_map_lookup_elem Causal path: insn 0 ^-- update: R1 changed from context pointer at offset 0 to stack pointer at offset 0 Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "map for the key",
            vec![
                i(0x18, 1, 1, 0, array as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 1),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The second argument (R2) to bpf_map_lookup_elem does not satisfy the verifier contract: it has type map_ptr, but this argument accepts fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_, ctx. At: insn 3 ^-- error: invalid second argument (R2) for bpf_map_lookup_elem Causal path: insn 0 ^-- update: R1 changed from integer scalar with unknown value to map pointer insn 2 ^-- update: R2 changed from uninitialized value to map pointer Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "number for the key",
            vec![
                mov(2, 5),
                i(0x18, 1, 1, 0, array as i32),
                i(0, 0, 0, 0, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The second argument (R2) to bpf_map_lookup_elem does not satisfy the verifier contract: it has type scalar, but this argument accepts fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_, ctx. At: insn 3 ^-- error: invalid second argument (R2) for bpf_map_lookup_elem Causal path: insn 0 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "0 for the map",
            vec![mov(1, 0), mov_reg(2, 10), call(1), mov(0, 0), exit()],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The first argument (R1) to bpf_map_lookup_elem does not satisfy the verifier contract: the pointer may be NULL, but this call requires a non-NULL pointer. At: insn 2 ^-- error: invalid first argument (R1) for bpf_map_lookup_elem Causal path: insn 0 ^-- update: R1 changed from context pointer at offset 0 to integer scalar value 0 Suggestion: Add a NULL check and make the call only on the non-NULL path.",
        ),
        (
            "size of 0",
            vec![
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 0),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The fourth argument (R4) to bpf_skb_load_bytes does not satisfy the verifier contract: the memory size in R4 may be zero, but the function requires a non-zero size. At: insn 4 ^-- error: invalid fourth argument (R4) for bpf_skb_load_bytes Causal path: insn 3 ^-- update: R4 changed from uninitialized value to integer scalar value 0 Suggestion: Ensure the memory size is non-zero before this call.",
        ),
        (
            "size below 0",
            vec![
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, -1),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The fourth argument (R4) to bpf_skb_load_bytes does not satisfy the verifier contract: the memory size in R4 may be negative because its signed minimum is -1. At: insn 4 ^-- error: invalid fourth argument (R4) for bpf_skb_load_bytes Causal path: insn 3 ^-- update: R4 changed from uninitialized value to integer scalar value -1 Suggestion: Constrain the memory size to a non-negative value smaller than BPF_MAX_VAR_SIZ before this call.",
        ),
        (
            "size of any number",
            vec![
                mov_reg(6, 1),
                call(7),
                mov_reg(4, 0),
                mov_reg(1, 6),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The fourth argument (R4) to bpf_skb_load_bytes does not satisfy the verifier contract: the memory size in R4 may be negative because its signed minimum is -9223372036854775808. At: insn 7 ^-- error: invalid fourth argument (R4) for bpf_skb_load_bytes Causal path: insn 1 ^-- update: R0 changed from uninitialized value to integer scalar with unknown value insn 2 ^-- update: R4 changed from uninitialized value to integer scalar with unknown value Suggestion: Constrain the memory size to a non-negative value smaller than BPF_MAX_VAR_SIZ before this call.",
        ),
        (
            "size past the stack",
            vec![
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 16),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -22,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it is the memory pointer in a memory/length pair with R4, but R3 does not provide a verifier-accessible range of the requested length. At: insn 4 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 1 ^-- update: R3 changed from uninitialized value to stack pointer at offset 0 insn 2 ^-- update: R3 changed from stack pointer at offset 0 to stack pointer at offset -8 Suggestion: Pass a stack, map, context, or other verifier-known memory pointer, and keep the paired length within that object.",
        ),
        (
            "pointer for the size",
            vec![
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov_reg(4, 10),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The fourth argument (R4) to bpf_skb_load_bytes does not satisfy the verifier contract: it has type fp, but this argument accepts scalar. At: insn 4 ^-- error: invalid fourth argument (R4) for bpf_skb_load_bytes Causal path: insn 3 ^-- update: R4 changed from uninitialized value to stack pointer at offset 0 Suggestion: Pass an integer scalar length for this memory argument.",
        ),
        (
            "context for the buffer",
            vec![
                mov(2, 0),
                mov_reg(3, 1),
                mov(4, 4),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it is the memory pointer in a memory/length pair with R4, but R3 does not provide a verifier-accessible range of the requested length. At: insn 3 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 1 ^-- update: R3 changed from uninitialized value to context pointer at offset 0 Suggestion: Pass a stack, map, context, or other verifier-known memory pointer, and keep the paired length within that object.",
        ),
        (
            "null map passed for the map",
            vec![
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, outer as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                mov_reg(1, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The first argument (R1) to bpf_map_lookup_elem does not satisfy the verifier contract: the pointer may be NULL, but this call requires a non-NULL pointer. At: insn 9 ^-- error: invalid first argument (R1) for bpf_map_lookup_elem Causal path: insn 5 ^-- update: R0 changed from uninitialized value to map pointer insn 6 ^-- update: R1 changed from uninitialized value to map pointer Suggestion: Add a NULL check and make the call only on the non-NULL path.",
        ),
        (
            "key from a slot, number for the map",
            vec![
                i(0x7a, 10, 0, -8, 5),
                ldx_dw(1, 10, -8),
                mov_reg(2, 10),
                add(2, -8),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The first argument (R1) to bpf_map_lookup_elem does not satisfy the verifier contract: it has type scalar, but this argument accepts map_ptr. At: insn 4 ^-- error: invalid first argument (R1) for bpf_map_lookup_elem Causal path: insn 0 ^-- spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 5 insn 1 ^-- update: R1 changed from context pointer at offset 0 to integer scalar value 5 Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "push, number for the map",
            vec![mov(1, 5), call(87), mov(0, 0), exit()],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The first argument (R1) to bpf_map_push_elem does not satisfy the verifier contract: it has type scalar, but this argument accepts map_ptr. At: insn 1 ^-- error: invalid first argument (R1) for bpf_map_push_elem Causal path: insn 0 ^-- update: R1 changed from context pointer at offset 0 to integer scalar value 5 Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "tail call, number for the map",
            vec![mov(2, 5), mov(3, 0), call(12), mov(0, 0), exit()],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The second argument (R2) to bpf_tail_call does not satisfy the verifier contract: it has type scalar, but this argument accepts map_ptr. At: insn 2 ^-- error: invalid second argument (R2) for bpf_tail_call Causal path: insn 0 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "tail call, context for the map",
            vec![mov_reg(2, 1), mov(3, 0), call(12), mov(0, 0), exit()],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The second argument (R2) to bpf_tail_call does not satisfy the verifier contract: it has type ctx, but this argument accepts map_ptr. At: insn 2 ^-- error: invalid second argument (R2) for bpf_tail_call Causal path: insn 0 ^-- update: R2 changed from uninitialized value to context pointer at offset 0 Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "tail call, 0 for the map",
            vec![mov(2, 0), mov(3, 0), call(12), mov(0, 0), exit()],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The second argument (R2) to bpf_tail_call does not satisfy the verifier contract: the pointer may be NULL, but this call requires a non-NULL pointer. At: insn 2 ^-- error: invalid second argument (R2) for bpf_tail_call Causal path: insn 0 ^-- update: R2 changed from uninitialized value to integer scalar value 0 Suggestion: Add a NULL check and make the call only on the non-NULL path.",
        ),
        (
            "value for the map",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 4),
                mov_reg(1, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The first argument (R1) to bpf_map_lookup_elem does not satisfy the verifier contract: it has type map_value, but this argument accepts map_ptr. At: insn 11 ^-- error: invalid first argument (R1) for bpf_map_lookup_elem Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R1 changed from uninitialized value to map value at offset 0 Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "context moved for the key",
            vec![
                mov_reg(2, 1),
                add(2, 4),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R2 has offset 4 here, but this pointer type must be dereferenced in its original form. At: insn 4 ^-- error: dereference requires the original a context pointer pointer Causal path: insn 0 ^-- update: R2 changed from uninitialized value to context pointer at offset 0 insn 1 ^-- update: R2 changed from context pointer at offset 0 to context pointer at offset 4 Suggestion: Preserve the original pointer in another register, or use only offsets this pointer type permits before dereferencing it.",
        ),
        (
            "0 for the key",
            vec![
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov(2, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The second argument (R2) to bpf_map_lookup_elem does not satisfy the verifier contract: the pointer may be NULL, but this call requires a non-NULL pointer. At: insn 3 ^-- error: invalid second argument (R2) for bpf_map_lookup_elem Causal path: insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 0 Suggestion: Add a NULL check and make the call only on the non-NULL path.",
        ),
        (
            "unread key",
            vec![
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Unreadable register Reason: R2 has never been initialized on this path, so the verifier cannot use it as an input. At: insn 2 ^-- error: R2 is not readable Causal path: no retained diagnostic events on this path Suggestion: Initialize R2 on every path before this instruction.",
        ),
        (
            "key at any index",
            vec![
                call(7),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -8),
                i(0x0f, 2, 0, 0, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -22,
            "Verification failed: Register Type Safety: Pointer offset is not safe Reason: The scalar offset used with R2 is unbounded or outside the verifier's safe pointer-offset range [-536870912, 536870912]. At: insn 5 ^-- error: pointer offset is not safe Causal path: insn 3 ^-- update: R2 changed from uninitialized value to stack pointer at offset 0 insn 4 ^-- update: R2 changed from stack pointer at offset 0 to stack pointer at offset -8 Suggestion: Clamp or bounds-check the scalar offset before applying it to the pointer.",
        ),
        (
            "key that may be null",
            vec![
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                mov_reg(2, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The second argument (R2) to bpf_map_lookup_elem does not satisfy the verifier contract: the pointer may be NULL, but this call requires a non-NULL pointer. At: insn 9 ^-- error: invalid second argument (R2) for bpf_map_lookup_elem Causal path: insn 5 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 6 ^-- update: R2 changed from uninitialized value to nullable map value at offset 0 Suggestion: Add a NULL check and make the call only on the non-NULL path.",
        ),
        (
            "key past a value",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 5),
                mov_reg(2, 0),
                add(2, 6),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Memory Safety: Access outside bounds Reason: The verifier cannot prove offset + access_size <= object_size. Here, the minimal bound for a memory access is 6 and is outside of the object of size 8. R2 is map_value; offset is constant 6; access_size is 4; object_size is 8. At: insn 12 ^-- error: access may be outside object bounds Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R2 changed from uninitialized value to map value at offset 0 insn 9 ^-- update: R2 changed from map value at offset 0 to map value at offset 6 Suggestion: Add or adjust a bounds check that proves offset + access_size stays within the object.",
        ),
        (
            "key below a value",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 5),
                mov_reg(2, 0),
                add(2, -4),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Memory Safety: Access outside bounds Reason: The verifier cannot prove offset + access_size <= object_size. Here, the minimal bound for a memory access is a negative value: -4. R2 is map_value; offset is constant -4; access_size is 4; object_size is 8. At: insn 12 ^-- error: access may be outside object bounds Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R2 changed from uninitialized value to map value at offset 0 insn 9 ^-- update: R2 changed from map value at offset 0 to map value at offset -4 Suggestion: Add or adjust a bounds check that proves offset + access_size stays within the object.",
        ),
        (
            "key at an index past a value",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 8),
                mov_reg(6, 0),
                call(7),
                i(0x57, 0, 0, 0, 7),
                i(0x0f, 6, 0, 0, 0),
                mov_reg(2, 6),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Memory Safety: Access outside bounds Reason: The verifier cannot prove offset + access_size <= object_size. Here, the maximal bound for a memory access is 11: start 7 + access_size 4, beyond object_size 8. R2 is map_value; offset is variable: known bits 0x0, unknown mask 0x7; signed range [0, 7], unsigned range [0, 7]; access_size is 4; object_size is 8. At: insn 15 ^-- error: access may be outside object bounds Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R6 changed from uninitialized value to map value at offset 0 insn 11 ^-- update: R6 changed from map value at offset 0 to map value with variable offset: known bits 0x0, unknown mask 0x7, signed range [0, 7], unsigned range [0, 7] insn 12 ^-- update: R2 changed from uninitialized value to map value with variable offset: known bits 0x0, unknown mask 0x7, signed range [0, 7], unsigned range [0, 7] Suggestion: Add or adjust a bounds check that proves offset + access_size stays within the object.",
        ),
        (
            "key at any index of a value",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 7),
                mov_reg(6, 0),
                call(7),
                i(0x0f, 6, 0, 0, 0),
                mov_reg(2, 6),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -22,
            "Verification failed: Register Type Safety: Pointer offset is not safe Reason: The scalar offset used with R6 is unbounded or outside the verifier's safe pointer-offset range [-536870912, 536870912]. At: insn 10 ^-- error: pointer offset is not safe Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R6 changed from uninitialized value to map value at offset 0 Suggestion: Clamp or bounds-check the scalar offset before applying it to the pointer.",
        ),
        (
            "update, number for the value",
            vec![
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                mov(3, 5),
                mov(4, 0),
                call(2),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_map_update_elem does not satisfy the verifier contract: it has type scalar, but this argument accepts fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_, ctx. At: insn 7 ^-- error: invalid third argument (R3) for bpf_map_update_elem Causal path: insn 5 ^-- update: R3 changed from uninitialized value to integer scalar value 5 Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "update, 0 for the value",
            vec![
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                mov(3, 0),
                mov(4, 0),
                call(2),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_map_update_elem does not satisfy the verifier contract: the pointer may be NULL, but this call requires a non-NULL pointer. At: insn 7 ^-- error: invalid third argument (R3) for bpf_map_update_elem Causal path: insn 5 ^-- update: R3 changed from uninitialized value to integer scalar value 0 Suggestion: Add a NULL check and make the call only on the non-NULL path.",
        ),
        (
            "update, map for the value",
            vec![
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                mov_reg(3, 1),
                mov(4, 0),
                call(2),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_map_update_elem does not satisfy the verifier contract: it has type map_ptr, but this argument accepts fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_, ctx. At: insn 7 ^-- error: invalid third argument (R3) for bpf_map_update_elem Causal path: insn 1 ^-- update: R1 changed from integer scalar with unknown value to map pointer insn 5 ^-- update: R3 changed from uninitialized value to map pointer Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "update, value past a value",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 10),
                mov_reg(6, 0),
                add(6, 4),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                mov_reg(3, 6),
                mov(4, 0),
                call(2),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Memory Safety: Access outside bounds Reason: The verifier cannot prove offset + access_size <= object_size. Here, the minimal bound for a memory access is 4 and is outside of the object of size 8. R3 is map_value; offset is constant 4; access_size is 8; object_size is 8. At: insn 17 ^-- error: access may be outside object bounds Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R6 changed from uninitialized value to map value at offset 0 insn 9 ^-- update: R6 changed from map value at offset 0 to map value at offset 4 insn 15 ^-- update: R3 changed from uninitialized value to map value at offset 4 Suggestion: Add or adjust a bounds check that proves offset + access_size stays within the object.",
        ),
        (
            "update, unread flags",
            vec![
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                mov_reg(3, 10),
                add(3, -8),
                call(2),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Unreadable register Reason: R4 has never been initialized on this path, so the verifier cannot use it as an input. At: insn 7 ^-- error: R4 is not readable Causal path: no retained diagnostic events on this path Suggestion: Initialize R4 on every path before this instruction.",
        ),
        (
            "push, number for the value",
            vec![
                i(0x18, 1, 1, 0, queue as i32),
                i(0, 0, 0, 0, 0),
                mov(2, 5),
                mov(3, 0),
                call(87),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The second argument (R2) to bpf_map_push_elem does not satisfy the verifier contract: it has type scalar, but this argument accepts fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_, ctx. At: insn 4 ^-- error: invalid second argument (R2) for bpf_map_push_elem Causal path: insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "pop, number for the value",
            vec![
                i(0x18, 1, 1, 0, queue as i32),
                i(0, 0, 0, 0, 0),
                mov(2, 5),
                call(88),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The second argument (R2) to bpf_map_pop_elem does not satisfy the verifier contract: it has type scalar, but this argument accepts fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_, ctx. At: insn 3 ^-- error: invalid second argument (R2) for bpf_map_pop_elem Causal path: insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "pop, 0 for the value",
            vec![
                i(0x18, 1, 1, 0, queue as i32),
                i(0, 0, 0, 0, 0),
                mov(2, 0),
                call(88),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The second argument (R2) to bpf_map_pop_elem does not satisfy the verifier contract: the pointer may be NULL, but this call requires a non-NULL pointer. At: insn 3 ^-- error: invalid second argument (R2) for bpf_map_pop_elem Causal path: insn 2 ^-- update: R2 changed from uninitialized value to integer scalar value 0 Suggestion: Add a NULL check and make the call only on the non-NULL path.",
        ),
        (
            "pop, value past a value",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 5),
                mov_reg(2, 0),
                add(2, 4),
                i(0x18, 1, 1, 0, queue as i32),
                i(0, 0, 0, 0, 0),
                call(88),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Memory Safety: Access outside bounds Reason: The verifier cannot prove offset + access_size <= object_size. Here, the minimal bound for a memory access is 4 and is outside of the object of size 8. R2 is map_value; offset is constant 4; access_size is 8; object_size is 8. At: insn 12 ^-- error: access may be outside object bounds Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R2 changed from uninitialized value to map value at offset 0 insn 9 ^-- update: R2 changed from map value at offset 0 to map value at offset 4 Suggestion: Add or adjust a bounds check that proves offset + access_size stays within the object.",
        ),
        (
            "number for the buffer",
            vec![mov(2, 0), mov(3, 5), mov(4, 8), call(26), mov(0, 0), exit()],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it has type scalar, but this argument accepts fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_, ctx. At: insn 3 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 1 ^-- update: R3 changed from uninitialized value to integer scalar value 5 Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "0 for the buffer",
            vec![mov(2, 0), mov(3, 0), mov(4, 8), call(26), mov(0, 0), exit()],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: the pointer may be NULL, but this call requires a non-NULL pointer. At: insn 3 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 1 ^-- update: R3 changed from uninitialized value to integer scalar value 0 Suggestion: Add a NULL check and make the call only on the non-NULL path.",
        ),
        (
            "map for the buffer",
            vec![
                mov(2, 0),
                i(0x18, 3, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov(4, 8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it has type map_ptr, but this argument accepts fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_, ctx. At: insn 4 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 1 ^-- update: R3 changed from integer scalar with unknown value to map pointer Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "context moved for the buffer",
            vec![
                mov(2, 0),
                mov_reg(3, 1),
                add(3, 4),
                mov(4, 8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Invalid dereference Reason: R3 has offset 4 here, but this pointer type must be dereferenced in its original form. At: insn 4 ^-- error: dereference requires the original a context pointer pointer Causal path: insn 1 ^-- update: R3 changed from uninitialized value to context pointer at offset 0 insn 2 ^-- update: R3 changed from context pointer at offset 0 to context pointer at offset 4 Suggestion: Preserve the original pointer in another register, or use only offsets this pointer type permits before dereferencing it.",
        ),
        (
            "buffer that may be null",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                mov_reg(3, 0),
                mov_reg(1, 9),
                mov(2, 0),
                mov(4, 8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: the pointer may be NULL, but this call requires a non-NULL pointer. At: insn 11 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- update: R3 changed from uninitialized value to nullable map value at offset 0 Suggestion: Add a NULL check and make the call only on the non-NULL path.",
        ),
        (
            "buffer past a value",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 6),
                mov_reg(3, 0),
                add(3, 4),
                mov_reg(1, 9),
                mov(2, 0),
                mov(4, 8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Memory Safety: Access outside bounds Reason: The verifier cannot prove offset + access_size <= object_size. Here, the minimal bound for a memory access is 4 and is outside of the object of size 8. R3 is map_value; offset is constant 4; access_size is 8; object_size is 8. At: insn 13 ^-- error: access may be outside object bounds Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R3 changed from uninitialized value to map value at offset 0 insn 9 ^-- update: R3 changed from map value at offset 0 to map value at offset 4 Suggestion: Add or adjust a bounds check that proves offset + access_size stays within the object. R3 and R4 memory, len pair leads to invalid memory access Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it is the memory pointer in a memory/length pair with R4, but R3 does not provide a verifier-accessible range of the requested length. At: insn 13 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R3 changed from uninitialized value to map value at offset 0 insn 9 ^-- update: R3 changed from map value at offset 0 to map value at offset 4 Suggestion: Pass a stack, map, context, or other verifier-known memory pointer, and keep the paired length within that object.",
        ),
        (
            "8 bytes loaded into a read-only value",
            vec![
                mov_reg(6, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, readonly as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 5),
                mov_reg(3, 0),
                mov_reg(1, 6),
                mov(2, 0),
                mov(4, 8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it is the memory pointer in a memory/length pair with R4, but R3 does not provide a verifier-accessible range of the requested length. At: insn 12 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 6 ^-- update: R0 changed from uninitialized value to map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R3 changed from uninitialized value to map value at offset 0 Suggestion: Pass a stack, map, context, or other verifier-known memory pointer, and keep the paired length within that object.",
        ),
        (
            "8 bytes loaded into a hash's read-only value",
            vec![
                mov_reg(6, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, readonly_hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 5),
                mov_reg(3, 0),
                mov_reg(1, 6),
                mov(2, 0),
                mov(4, 8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it is the memory pointer in a memory/length pair with R4, but R3 does not provide a verifier-accessible range of the requested length. At: insn 12 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R3 changed from uninitialized value to map value at offset 0 Suggestion: Pass a stack, map, context, or other verifier-known memory pointer, and keep the paired length within that object.",
        ),
        (
            "buffer below a value",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 6),
                mov_reg(3, 0),
                add(3, -4),
                mov_reg(1, 9),
                mov(2, 0),
                mov(4, 8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Memory Safety: Access outside bounds Reason: The verifier cannot prove offset + access_size <= object_size. Here, the minimal bound for a memory access is a negative value: -4. R3 is map_value; offset is constant -4; access_size is 8; object_size is 8. At: insn 13 ^-- error: access may be outside object bounds Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R3 changed from uninitialized value to map value at offset 0 insn 9 ^-- update: R3 changed from map value at offset 0 to map value at offset -4 Suggestion: Add or adjust a bounds check that proves offset + access_size stays within the object. R3 and R4 memory, len pair leads to invalid memory access Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it is the memory pointer in a memory/length pair with R4, but R3 does not provide a verifier-accessible range of the requested length. At: insn 13 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R3 changed from uninitialized value to map value at offset 0 insn 9 ^-- update: R3 changed from map value at offset 0 to map value at offset -4 Suggestion: Pass a stack, map, context, or other verifier-known memory pointer, and keep the paired length within that object.",
        ),
        (
            "buffer below the stack",
            vec![
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -2056),
                mov(4, 8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it is the memory pointer in a memory/length pair with R4, but R3 does not provide a verifier-accessible range of the requested length. At: insn 4 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 1 ^-- update: R3 changed from uninitialized value to stack pointer at offset 0 insn 2 ^-- update: R3 changed from stack pointer at offset 0 to stack pointer at offset -2056 Suggestion: Pass a stack, map, context, or other verifier-known memory pointer, and keep the paired length within that object.",
        ),
        (
            "buffer at an index past the stack",
            vec![
                mov_reg(9, 1),
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(3, 10),
                add(3, -8),
                i(0x0f, 3, 0, 0, 0),
                mov_reg(1, 9),
                mov(2, 0),
                mov(4, 8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -22,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it is the memory pointer in a memory/length pair with R4, but R3 does not provide a verifier-accessible range of the requested length. At: insn 9 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 3 ^-- update: R3 changed from uninitialized value to stack pointer at offset 0 insn 4 ^-- update: R3 changed from stack pointer at offset 0 to stack pointer at offset -8 insn 5 ^-- update: R3 changed from stack pointer at offset -8 to stack pointer with variable offset: known bits 0x0, unknown mask 0xfffffffffffffff8, signed range [-8, 0], unsigned range [0, U64_MAX] Suggestion: Pass a stack, map, context, or other verifier-known memory pointer, and keep the paired length within that object.",
        ),
        (
            "buffer at any index",
            vec![
                mov_reg(9, 1),
                call(7),
                mov_reg(3, 10),
                add(3, -8),
                i(0x0f, 3, 0, 0, 0),
                mov_reg(1, 9),
                mov(2, 0),
                mov(4, 8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -22,
            "Verification failed: Register Type Safety: Pointer offset is not safe Reason: The scalar offset used with R3 is unbounded or outside the verifier's safe pointer-offset range [-536870912, 536870912]. At: insn 4 ^-- error: pointer offset is not safe Causal path: insn 2 ^-- update: R3 changed from uninitialized value to stack pointer at offset 0 insn 3 ^-- update: R3 changed from stack pointer at offset 0 to stack pointer at offset -8 Suggestion: Clamp or bounds-check the scalar offset before applying it to the pointer.",
        ),
        (
            "unread size",
            vec![
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Unreadable register Reason: R4 has never been initialized on this path, so the verifier cannot use it as an input. At: insn 3 ^-- error: R4 is not readable Causal path: no retained diagnostic events on this path Suggestion: Initialize R4 on every path before this instruction.",
        ),
        (
            "unread offset",
            vec![
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Unreadable register Reason: R2 has never been initialized on this path, so the verifier cannot use it as an input. At: insn 3 ^-- error: R2 is not readable Causal path: no retained diagnostic events on this path Suggestion: Initialize R2 on every path before this instruction.",
        ),
        (
            "size that may be 0",
            vec![
                mov_reg(9, 1),
                call(7),
                i(0x57, 0, 0, 0, 7),
                mov_reg(4, 0),
                mov_reg(1, 9),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The fourth argument (R4) to bpf_skb_load_bytes does not satisfy the verifier contract: the memory size in R4 may be zero, but the function requires a non-zero size. At: insn 8 ^-- error: invalid fourth argument (R4) for bpf_skb_load_bytes Causal path: insn 1 ^-- update: R0 changed from uninitialized value to integer scalar with unknown value insn 2 ^-- update: R0 changed from integer scalar with unknown value to integer scalar with signed range [0, 7], unsigned range [0, 7] insn 3 ^-- update: R4 changed from uninitialized value to integer scalar with signed range [0, 7], unsigned range [0, 7] Suggestion: Ensure the memory size is non-zero before this call.",
        ),
        (
            "size that may be past the stack",
            vec![
                mov_reg(9, 1),
                call(7),
                i(0x57, 0, 0, 0, 15),
                add(0, 1),
                mov_reg(4, 0),
                mov_reg(1, 9),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -22,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it is the memory pointer in a memory/length pair with R4, but R3 does not provide a verifier-accessible range of the requested length. At: insn 9 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 7 ^-- update: R3 changed from uninitialized value to stack pointer at offset 0 insn 8 ^-- update: R3 changed from stack pointer at offset 0 to stack pointer at offset -8 Suggestion: Pass a stack, map, context, or other verifier-known memory pointer, and keep the paired length within that object.",
        ),
        (
            "size too large",
            vec![
                mov_reg(9, 1),
                call(7),
                i(0x57, 0, 0, 0, 0x7fffffff),
                add(0, 1),
                mov_reg(4, 0),
                mov_reg(1, 9),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The fourth argument (R4) to bpf_skb_load_bytes does not satisfy the verifier contract: the memory size in R4 may reach 2147483648 bytes, but variable memory accesses must stay below 536870912 bytes. At: insn 9 ^-- error: invalid fourth argument (R4) for bpf_skb_load_bytes Causal path: insn 1 ^-- update: R0 changed from uninitialized value to integer scalar with unknown value insn 2 ^-- update: R0 changed from integer scalar with unknown value to integer scalar with signed range [0, 2147483647], unsigned range [0, 2147483647] insn 3 ^-- update: R0 changed from integer scalar with signed range [0, 2147483647], unsigned range [0, 2147483647] to integer scalar with signed range [1, 2147483648], unsigned range [1, 2147483648] insn 4 ^-- update: R4 changed from uninitialized value to integer scalar with signed range [1, 2147483648], unsigned range [1, 2147483648] Suggestion: Constrain the memory size to a non-negative value smaller than BPF_MAX_VAR_SIZ before this call.",
        ),
        (
            "size of a large number",
            vec![
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 0x7fffffff),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The fourth argument (R4) to bpf_skb_load_bytes does not satisfy the verifier contract: the memory size in R4 may reach 2147483647 bytes, but variable memory accesses must stay below 536870912 bytes. At: insn 4 ^-- error: invalid fourth argument (R4) for bpf_skb_load_bytes Causal path: insn 3 ^-- update: R4 changed from uninitialized value to integer scalar value 2147483647 Suggestion: Constrain the memory size to a non-negative value smaller than BPF_MAX_VAR_SIZ before this call.",
        ),
        (
            "context for the size",
            vec![
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov_reg(4, 1),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The fourth argument (R4) to bpf_skb_load_bytes does not satisfy the verifier contract: it has type ctx, but this argument accepts scalar. At: insn 4 ^-- error: invalid fourth argument (R4) for bpf_skb_load_bytes Causal path: insn 3 ^-- update: R4 changed from uninitialized value to context pointer at offset 0 Suggestion: Pass an integer scalar length for this memory argument.",
        ),
        (
            "map for the size",
            vec![
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                i(0x18, 4, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The fourth argument (R4) to bpf_skb_load_bytes does not satisfy the verifier contract: it has type map_ptr, but this argument accepts scalar. At: insn 5 ^-- error: invalid fourth argument (R4) for bpf_skb_load_bytes Causal path: insn 3 ^-- update: R4 changed from integer scalar with unknown value to map pointer Suggestion: Pass an integer scalar length for this memory argument.",
        ),
        (
            "size of 0, relative",
            vec![
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 0),
                mov(5, 0),
                call(68),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The fourth argument (R4) to bpf_skb_load_bytes_relative does not satisfy the verifier contract: the memory size in R4 may be zero, but the function requires a non-zero size. At: insn 5 ^-- error: invalid fourth argument (R4) for bpf_skb_load_bytes_relative Causal path: insn 3 ^-- update: R4 changed from uninitialized value to integer scalar value 0 Suggestion: Ensure the memory size is non-zero before this call.",
        ),
        (
            "size past the stack, relative",
            vec![
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 16),
                mov(5, 0),
                call(68),
                mov(0, 0),
                exit(),
            ],
            -22,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes_relative does not satisfy the verifier contract: it is the memory pointer in a memory/length pair with R4, but R3 does not provide a verifier-accessible range of the requested length. At: insn 5 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes_relative Causal path: insn 1 ^-- update: R3 changed from uninitialized value to stack pointer at offset 0 insn 2 ^-- update: R3 changed from stack pointer at offset 0 to stack pointer at offset -8 Suggestion: Pass a stack, map, context, or other verifier-known memory pointer, and keep the paired length within that object.",
        ),
        (
            "unread header, relative",
            vec![
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 8),
                call(68),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Register Type Safety: Unreadable register Reason: R5 has never been initialized on this path, so the verifier cannot use it as an input. At: insn 4 ^-- error: R5 is not readable Causal path: no retained diagnostic events on this path Suggestion: Initialize R5 on every path before this instruction.",
        ),
        (
            "size past a value",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 5),
                mov_reg(3, 0),
                mov_reg(1, 9),
                mov(2, 0),
                mov(4, 16),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Memory Safety: Access outside bounds Reason: The verifier cannot prove offset + access_size <= object_size. Here, the minimal bound for a memory access is 0 and is outside of the object of size 8. R3 is map_value; offset is constant 0; access_size is 16; object_size is 8. At: insn 12 ^-- error: access may be outside object bounds Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R3 changed from uninitialized value to map value at offset 0 Suggestion: Add or adjust a bounds check that proves offset + access_size stays within the object. R3 and R4 memory, len pair leads to invalid memory access Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it is the memory pointer in a memory/length pair with R4, but R3 does not provide a verifier-accessible range of the requested length. At: insn 12 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 6 ^-- update: R0 changed from uninitialized value to nullable map value at offset 0 insn 7 ^-- branch: took the false branch of this conditional, goto not followed insn 8 ^-- update: R3 changed from uninitialized value to map value at offset 0 Suggestion: Pass a stack, map, context, or other verifier-known memory pointer, and keep the paired length within that object.",
        ),
        (
            "size from the stack",
            vec![
                i(0x7a, 10, 0, -16, 16),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                ldx_dw(4, 10, -16),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -22,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it is the memory pointer in a memory/length pair with R4, but R3 does not provide a verifier-accessible range of the requested length. At: insn 5 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 2 ^-- update: R3 changed from uninitialized value to stack pointer at offset 0 insn 3 ^-- update: R3 changed from stack pointer at offset 0 to stack pointer at offset -8 Suggestion: Pass a stack, map, context, or other verifier-known memory pointer, and keep the paired length within that object.",
        ),
        (
            "0 for the context",
            vec![mov(1, 0), call(46), mov(0, 0), exit()],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The first argument (R1) to bpf_get_socket_cookie does not satisfy the verifier contract: the pointer may be NULL, but this call requires a non-NULL pointer. At: insn 1 ^-- error: invalid first argument (R1) for bpf_get_socket_cookie Causal path: insn 0 ^-- update: R1 changed from context pointer at offset 0 to integer scalar value 0 Suggestion: Add a NULL check and make the call only on the non-NULL path.",
        ),
        (
            "stack for the context",
            vec![mov_reg(1, 10), call(46), mov(0, 0), exit()],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The first argument (R1) to bpf_get_socket_cookie does not satisfy the verifier contract: it has type fp, but this argument accepts ctx. At: insn 1 ^-- error: invalid first argument (R1) for bpf_get_socket_cookie Causal path: insn 0 ^-- update: R1 changed from context pointer at offset 0 to stack pointer at offset 0 Suggestion: Pass the original program context pointer or preserve it before modifying registers.",
        ),
        (
            "map for the context",
            vec![
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                call(46),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The first argument (R1) to bpf_get_socket_cookie does not satisfy the verifier contract: it has type map_ptr, but this argument accepts ctx. At: insn 2 ^-- error: invalid first argument (R1) for bpf_get_socket_cookie Causal path: insn 0 ^-- update: R1 changed from integer scalar with unknown value to map pointer Suggestion: Pass the original program context pointer or preserve it before modifying registers.",
        ),
        (
            "load bytes, number for the context",
            vec![
                mov(1, 5),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The first argument (R1) to bpf_skb_load_bytes does not satisfy the verifier contract: it has type scalar, but this argument accepts ctx. At: insn 5 ^-- error: invalid first argument (R1) for bpf_skb_load_bytes Causal path: insn 0 ^-- update: R1 changed from context pointer at offset 0 to integer scalar value 5 Suggestion: Pass the original program context pointer or preserve it before modifying registers.",
        ),
        (
            "tail call, number for the context",
            vec![
                mov(1, 5),
                i(0x18, 2, 1, 0, progs as i32),
                i(0, 0, 0, 0, 0),
                mov(3, 0),
                call(12),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The first argument (R1) to bpf_tail_call does not satisfy the verifier contract: it has type scalar, but this argument accepts ctx. At: insn 4 ^-- error: invalid first argument (R1) for bpf_tail_call Causal path: insn 0 ^-- update: R1 changed from context pointer at offset 0 to integer scalar value 5 Suggestion: Pass the original program context pointer or preserve it before modifying registers.",
        ),
        (
            "cookie, stack for the context",
            vec![mov_reg(1, 10), call(122), mov(0, 0), exit()],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The first argument (R1) to bpf_get_netns_cookie does not satisfy the verifier contract: it has type fp, but this argument accepts ctx. At: insn 1 ^-- error: invalid first argument (R1) for bpf_get_netns_cookie Causal path: insn 0 ^-- update: R1 changed from context pointer at offset 0 to stack pointer at offset 0 Suggestion: Pass the original program context pointer or preserve it before modifying registers.",
        ),
        (
            "BPF_LD_ABS, unread context",
            vec![i(0x30, 0, 0, 0, 0), mov(0, 0), exit()],
            -13,
            "Verification failed: Register Type Safety: Unreadable register Reason: R6 has never been initialized on this path, so the verifier cannot use it as an input. At: insn 0 ^-- error: R6 is not readable Causal path: no retained diagnostic events on this path Suggestion: Initialize R6 on every path before this instruction.",
        ),
        (
            "BPF_LD_IND, unread index",
            vec![mov_reg(6, 1), i(0x50, 0, 2, 0, 0), mov(0, 0), exit()],
            -13,
            "Verification failed: Register Type Safety: Unreadable register Reason: R2 has never been initialized on this path, so the verifier cannot use it as an input. At: insn 1 ^-- error: R2 is not readable Causal path: no retained diagnostic events on this path Suggestion: Initialize R2 on every path before this instruction.",
        ),
        (
            "a function, number for the key",
            vec![
                i(0x7a, 10, 0, -8, 5),
                ldx_dw(1, 10, -8),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov_reg(2, 1),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The second argument (R2) to bpf_map_lookup_elem does not satisfy the verifier contract: it has type scalar, but this argument accepts fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_, ctx. At: insn 8 ^-- error: invalid second argument (R2) for bpf_map_lookup_elem Causal path: insn 5 ^-- update: R2 changed from uninitialized value to integer scalar value 5 Suggestion: Pass a value with one of the accepted pointer or scalar types for this call.",
        ),
        (
            "a function, its caller's stack past the end",
            vec![
                mov_reg(2, 1),
                mov_reg(1, 10),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov_reg(3, 1),
                mov_reg(1, 2),
                mov(2, 0),
                mov(4, 8),
                call(26),
                mov(0, 0),
                exit(),
            ],
            -13,
            "Verification failed: Call Type Safety: Invalid call argument Reason: The third argument (R3) to bpf_skb_load_bytes does not satisfy the verifier contract: it is the memory pointer in a memory/length pair with R4, but R3 does not provide a verifier-accessible range of the requested length. At: insn 9 ^-- error: invalid third argument (R3) for bpf_skb_load_bytes Causal path: insn 5 ^-- update: R3 changed from uninitialized value to stack pointer at offset 0 Suggestion: Pass a stack, map, context, or other verifier-known memory pointer, and keep the paired length within that object.",
        ),
    ];
    assert_explained(&mut e, rows);
}

/// What master refuses with a line and no explanation has none here.
#[test]
fn a_refusal_master_does_not_explain_has_no_explanation() {
    let mut e = Env::new();
    let (hash, queue) = (e.map(1, 4, 8, 1, 0), e.map(22, 0, 8, 1, 0));
    let progs = e.map(3, 4, 4, 1, 0);
    // BPF_F_RDONLY_PROG.
    let (readonly, readqueue) = (e.map(1, 4, 8, 1, 0x80), e.map(22, 0, 8, 1, 0x80));
    // BPF_F_WRONLY_PROG.
    let writeonly = e.map(1, 4, 8, 1, 0x100);
    let array = e.map(2, 4, 8, 1, 0);
    let rows: &[(&str, Vec<Insn>, i64)] = &[
        (
            "tail call, hash for the map",
            vec![
                i(0x18, 2, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov(3, 0),
                call(12),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "lookup in a program array",
            vec![
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, progs as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "pop from a hash",
            vec![
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -8),
                call(88),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "delete from a read-only map",
            vec![
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, readonly as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(3),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "pop from a read-only map",
            vec![
                i(0x18, 1, 1, 0, readqueue as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -8),
                call(88),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "context for the key",
            vec![
                mov_reg(2, 1),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "key past the stack",
            vec![
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -2),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "key at the frame pointer",
            vec![
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "key below the stack",
            vec![
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -2052),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "key at an index past the stack",
            vec![
                call(7),
                i(0x57, 0, 0, 0, 8),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -8),
                i(0x0f, 2, 0, 0, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "key of a queue",
            vec![
                i(0x18, 1, 1, 0, queue as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -8),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "update, value past the stack",
            vec![
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                mov_reg(3, 10),
                add(3, -4),
                mov(4, 0),
                call(2),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "push, value past the stack",
            vec![
                i(0x18, 1, 1, 0, queue as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                mov(3, 0),
                call(87),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "pop, context for the value",
            vec![
                mov_reg(2, 1),
                i(0x18, 1, 1, 0, queue as i32),
                i(0, 0, 0, 0, 0),
                call(88),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "pop, value past the stack",
            vec![
                i(0x18, 1, 1, 0, queue as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(88),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "peek, value past the stack",
            vec![
                i(0x18, 1, 1, 0, queue as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(89),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "BPF_LD_ABS, number for the context",
            vec![mov(6, 5), i(0x30, 0, 0, 0, 0), mov(0, 0), exit()],
            -22,
        ),
        (
            "atomic on the context",
            vec![mov(2, 1), i(0xdb, 1, 2, 0, 0), mov(0, 0), exit()],
            -13,
        ),
        (
            "load-acquire of the context",
            vec![i(0xdb, 2, 1, 0, 0x100), mov(0, 0), exit()],
            -13,
        ),
        (
            "pointer plus pointer",
            vec![i(0x0f, 1, 10, 0, 0), mov(0, 0), exit()],
            -13,
        ),
        (
            "pointer times pointer",
            vec![i(0x2f, 1, 10, 0, 0), mov(0, 0), exit()],
            -13,
        ),
        (
            "frame pointer written",
            vec![mov(10, 0), mov(0, 0), exit()],
            -13,
        ),
        (
            "frame pointer added to",
            vec![add(10, 8), mov(0, 0), exit()],
            -13,
        ),
        (
            "BPF_LD_ABS without the context",
            vec![mov(6, 0), i(0x30, 0, 0, 0, 0), exit()],
            -22,
        ),
        (
            "stack pointer returned",
            vec![
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov_reg(0, 10),
                exit(),
            ],
            -22,
        ),
        (
            "map read below",
            vec![
                i(0x18, 1, 1, 0, array as i32),
                i(0, 0, 0, 0, 0),
                ldx_w(0, 1, -4),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "map written",
            vec![
                i(0x18, 1, 1, 0, array as i32),
                i(0, 0, 0, 0, 0),
                i(0x62, 1, 0, 0, 1),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "stack write below",
            vec![i(0x7a, 10, 0, -520, 0), mov(0, 0), exit()],
            0,
        ),
        (
            "stack write above",
            vec![i(0x7a, 10, 0, 0, 0), mov(0, 0), exit()],
            -13,
        ),
        (
            "stack write across the top",
            vec![i(0x7a, 10, 0, -4, 0), mov(0, 0), exit()],
            -13,
        ),
        ("stack read below", vec![ldx_dw(0, 10, -520), exit()], 0),
        ("stack read above", vec![ldx_dw(0, 10, 8), exit()], -13),
        (
            "stack read through a copy",
            vec![mov_reg(2, 10), add(2, 8), ldx_dw(0, 2, 0), exit()],
            -13,
        ),
        (
            "stack read at an index",
            vec![
                call(7),
                i(0x57, 0, 0, 0, 15),
                mov_reg(2, 10),
                i(0x0f, 2, 0, 0, 0),
                ldx_dw(0, 2, 0),
                exit(),
            ],
            -13,
        ),
        (
            "stack write at an index",
            vec![
                call(7),
                i(0x57, 0, 0, 0, 15),
                mov_reg(2, 10),
                i(0x0f, 2, 0, 0, 0),
                i(0x7a, 2, 0, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "stack read at an unbounded index",
            vec![
                call(7),
                i(0xbc, 0, 0, 0, 0),
                mov_reg(2, 10),
                i(0x0f, 2, 0, 0, 0),
                ldx_dw(0, 2, 0),
                exit(),
            ],
            -13,
        ),
        (
            "pointer spilled in part",
            vec![stx_w(10, 1, -8), mov(0, 0), exit()],
            -13,
        ),
        (
            "pointer filled in part",
            vec![i(0x7b, 10, 1, -8, 0), ldx_w(0, 10, -8), exit()],
            -13,
        ),
        (
            "pointer filled across",
            vec![
                i(0x7b, 10, 1, -8, 0),
                i(0x7a, 10, 0, -16, 0),
                ldx_dw(0, 10, -12),
                exit(),
            ],
            -13,
        ),
        (
            "stack pointer into the caller",
            vec![
                mov_reg(1, 10),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x7b, 1, 10, -8, 0),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "context written",
            vec![i(0x62, 1, 0, 0, 1), mov(0, 0), exit()],
            -13,
        ),
        ("context past its end", vec![ldx_w(0, 1, 4096), exit()], -13),
        ("context below", vec![ldx_w(0, 1, -4), exit()], -13),
        (
            "context moved below",
            vec![add(1, -4), ldx_w(0, 1, 0), exit()],
            -13,
        ),
        (
            "context at an index",
            vec![
                mov_reg(6, 1),
                call(7),
                i(0x57, 0, 0, 0, 4),
                i(0x0f, 6, 0, 0, 0),
                ldx_w(0, 6, 0),
                exit(),
            ],
            -13,
        ),
        (
            "value past the stack",
            vec![
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, array as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                mov_reg(3, 10),
                add(3, -4),
                mov(4, 0),
                call(2),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "array popped",
            vec![
                i(0x18, 1, 1, 0, array as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -8),
                call(88),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "division by 0",
            vec![mov(0, 1), i(0x37, 0, 0, 0, 0), exit()],
            -22,
        ),
        (
            "shift past 64",
            vec![mov(0, 1), i(0x67, 0, 0, 0, 64), exit()],
            -22,
        ),
        (
            "a register past R10",
            vec![mov(11, 0), mov(0, 0), exit()],
            -22,
        ),
        (
            "an unknown opcode",
            vec![i(0xff, 0, 0, 0, 0), mov(0, 0), exit()],
            -22,
        ),
        ("a reserved field", vec![i(0xb7, 0, 0, 1, 0), exit()], -22),
        (
            "calls with too much stack",
            vec![
                i(0x7a, 10, 0, -512, 0),
                i(0x85, 0, 1, 0, 1),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                i(0x85, 0, 1, 0, 1),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                i(0x85, 0, 1, 0, 1),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                i(0x85, 0, 1, 0, 1),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "a call out of the program",
            vec![i(0x85, 0, 1, 0, 100), mov(0, 0), exit()],
            -22,
        ),
        (
            "half a 64-bit constant",
            vec![i(0x18, 0, 0, 0, 1), mov(0, 0), mov(0, 0), exit()],
            -22,
        ),
        (
            "a 64-bit constant with an offset",
            vec![i(0x18, 0, 0, 1, 1), i(0, 0, 0, 0, 0), mov(0, 0), exit()],
            -22,
        ),
        (
            "a 64-bit constant of an unknown kind",
            vec![i(0x18, 0, 9, 0, 1), i(0, 0, 0, 0, 0), mov(0, 0), exit()],
            -22,
        ),
        (
            "a map of a bad descriptor",
            vec![i(0x18, 1, 1, 0, 9999), i(0, 0, 0, 0, 0), mov(0, 0), exit()],
            -9,
        ),
        (
            "a value of a hash",
            vec![
                i(0x18, 1, 2, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "a value past the array",
            vec![
                i(0x18, 1, 2, 0, array as i32),
                i(0, 0, 0, 0, 100),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "an address space cast",
            vec![mov_reg(2, 10), i(0xbf, 2, 2, 1, 5), mov(0, 0), exit()],
            -22,
        ),
        (
            "an address space cast without an arena",
            vec![mov_reg(2, 10), i(0xbf, 2, 2, 1, 1), mov(0, 0), exit()],
            -22,
        ),
        (
            "may_goto with a number",
            vec![i(0xe5, 0, 0, 0, 1), mov(0, 0), exit()],
            -22,
        ),
        (
            "an unknown atomic operation",
            vec![
                mov(1, 1),
                i(0x7a, 10, 0, -8, 1),
                i(0xdb, 10, 1, -8, 0x22),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "an atomic operation on a byte",
            vec![
                mov(1, 1),
                i(0x7a, 10, 0, -8, 1),
                i(0xd3, 10, 1, -8, 0),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "an unknown helper",
            vec![call(9999), mov(0, 0), exit()],
            -22,
        ),
        (
            "a tail call in a function",
            vec![
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x18, 2, 1, 0, progs as i32),
                i(0, 0, 0, 0, 0),
                mov(3, 0),
                call(12),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "BPF_LD_ABS in a function",
            vec![
                mov_reg(6, 1),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov_reg(6, 1),
                i(0x30, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "too many frames",
            vec![
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
            0,
        ),
        (
            "a byte off the stack's alignment",
            vec![mov(1, 1), i(0x7b, 10, 1, -7, 0), mov(0, 0), exit()],
            -13,
        ),
        (
            "a program array read",
            vec![
                i(0x18, 1, 1, 0, progs as i32),
                i(0, 0, 0, 0, 0),
                ldx_w(0, 1, 0),
                mov(0, 0),
                exit(),
            ],
            0,
        ),
        (
            "a read-only value written",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, readonly as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 1),
                i(0x7a, 0, 0, 0, 1),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "a write-only value read",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, writeonly as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 1),
                ldx_dw(0, 0, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "pop into a read-only value",
            vec![
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, readonly as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 4),
                mov_reg(2, 0),
                i(0x18, 1, 1, 0, queue as i32),
                i(0, 0, 0, 0, 0),
                call(88),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "push from a write-only value",
            vec![
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, writeonly as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 5),
                mov_reg(2, 0),
                i(0x18, 1, 1, 0, queue as i32),
                i(0, 0, 0, 0, 0),
                mov(3, 0),
                call(87),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "lookup by a key in a write-only value",
            vec![
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, writeonly as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 4),
                mov_reg(2, 0),
                i(0x18, 1, 1, 0, array as i32),
                i(0, 0, 0, 0, 0),
                call(1),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "a pointer stored in a value",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 1),
                i(0x7b, 0, 10, 0, 0),
                mov(0, 0),
                exit(),
            ],
            0,
        ),
        (
            "a pointer added to a value atomically",
            vec![
                mov_reg(9, 1),
                i(0x62, 10, 0, -4, 0),
                i(0x18, 1, 1, 0, hash as i32),
                i(0, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -4),
                call(1),
                jeq(0, 0, 1),
                i(0xdb, 0, 10, 0, 0),
                mov(0, 0),
                exit(),
            ],
            0,
        ),
        (
            "one load, two kinds of pointer",
            vec![
                mov_reg(6, 1),
                call(7),
                mov_reg(2, 6),
                jeq(0, 0, 2),
                i(0x7a, 10, 0, -8, 1),
                mov_reg(2, 10),
                ldx_w(0, 2, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "one load, the context and a value's stack",
            vec![
                i(0x7a, 10, 0, -8, 1),
                mov_reg(6, 1),
                call(7),
                mov_reg(2, 6),
                jeq(0, 0, 2),
                mov_reg(2, 10),
                add(2, -8),
                ldx_w(0, 2, 0),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "the stack at a far index",
            vec![
                call(7),
                i(0x57, 0, 0, 0, 0x1ffffff8),
                mov_reg(2, 10),
                i(0x0f, 2, 0, 0, 0),
                i(0x0f, 2, 0, 0, 0),
                ldx_dw(0, 2, 0),
                mov(0, 0),
                exit(),
            ],
            -13,
        ),
        (
            "the stack written at a far index",
            vec![
                call(7),
                i(0x57, 0, 0, 0, 0x1ffffff8),
                mov_reg(2, 10),
                i(0x0f, 2, 0, 0, 0),
                i(0x7a, 2, 0, -8, 1),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "the stack read at an index past it",
            vec![
                i(0x7a, 10, 0, -8, 1),
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(2, 10),
                add(2, -8),
                i(0x0f, 2, 0, 0, 0),
                ldx_dw(0, 2, 0),
                mov(0, 0),
                exit(),
            ],
            -22,
        ),
        (
            "the stack below its end, read",
            vec![ldx_dw(0, 10, -2056), mov(0, 0), exit()],
            -13,
        ),
        (
            "the stack below its end, written",
            vec![i(0x7a, 10, 0, -2056, 1), mov(0, 0), exit()],
            -13,
        ),
        (
            "a pointer negated",
            vec![i(0x87, 1, 0, 0, 0), mov(0, 0), mov(0, 0), exit()],
            0,
        ),
        (
            "a pointer shifted",
            vec![i(0x67, 1, 0, 0, 1), mov(0, 0), exit()],
            0,
        ),
        (
            "a pointer's bytes swapped",
            vec![i(0xdc, 1, 0, 0, 16), mov(0, 0), exit()],
            0,
        ),
        (
            "a pointer anded",
            vec![mov_reg(2, 10), i(0x57, 2, 0, 0, -8), mov(0, 0), exit()],
            0,
        ),
        (
            "a pointer compared with a pointer",
            vec![mov_reg(2, 10), i(0x1d, 1, 2, 0, 0), mov(0, 0), exit()],
            0,
        ),
        (
            "a pointer taken from another",
            vec![mov_reg(2, 10), i(0x1f, 2, 1, 0, 0), mov(0, 0), exit()],
            0,
        ),
        (
            "a pointer taken from one of its kind",
            vec![mov_reg(2, 10), i(0x1f, 2, 10, 0, 0), mov(0, 0), exit()],
            0,
        ),
        ("a pointer returned", vec![mov_reg(0, 1), exit()], 0),
        (
            "a map returned",
            vec![i(0x18, 0, 1, 0, hash as i32), i(0, 0, 0, 0, 0), exit()],
            0,
        ),
        (
            "a pointer in the socket's mark",
            vec![i(0x7b, 1, 10, 48, 0), mov(0, 0), exit()],
            0,
        ),
        (
            "the context stored through",
            vec![
                mov(2, 1),
                i(0x63, 1, 2, 48, 0),
                i(0x63, 1, 10, 48, 0),
                mov(0, 0),
                exit(),
            ],
            0,
        ),
    ];
    let mut differ = Vec::new();
    for (name, insns, errno) in rows {
        e.put(LOG, &[0; LOG_SIZE as usize]);
        let got = e.load_with(insns, &ProgAttr::logged(insns.len() as u32));
        let text = e.get(LOG, LOG_SIZE as usize);
        let end = text.iter().position(|&b| b == 0).unwrap();
        let text = String::from_utf8_lossy(&text[..end]);
        if got.min(0) != *errno || text.contains("Verification failed") {
            differ.push(format!("{name}: {got}, not {errno}: {text}"));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// At level 1 the log has the walk's trace before a refusal, of the path
/// it is on alone, and takes it back once a program is taken: its length is
/// the longest it was, and the buffer keeps what was past the end. Texts and
/// lengths from master's logs.
#[test]
fn the_log_has_the_trace_of_the_refused_path_alone() {
    let mut e = Env::new();
    let mut load = |insns: &[Insn], level: u32, size: u32| {
        e.put(LOG, &[0xee; 4096]);
        let p = ProgAttr {
            log_level: level,
            log_size: size,
            ..ProgAttr::logged(insns.len() as u32)
        };
        let r = e.load_with(insns, &p);
        let text = e.get(LOG, 4096);
        let end = text.iter().rposition(|&b| b != 0xee).map_or(0, |i| i + 1);
        let mut length = [0; 4];
        e.m.read(GuestAddr(ATTR + 140), &mut length).unwrap();
        (r.min(0), u32::from_le_bytes(length), text[..end].to_vec())
    };
    let processed = |n: u32| {
        format!(
            "processed {n} insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n\0"
        )
    };
    let function = |off: i32| i(0x85, 0, 1, 0, off);
    let two_ways = [call(7), jeq(0, 0, 1), mov(3, 1), mov(0, 0), exit()];
    let differ = [call(7), jeq(0, 0, 2), mov(0, 1), exit(), mov(0, 0), exit()];
    let unread = [mov(3, 1), mov(4, 2), call(7), mov(0, 0), exit()];
    let taken: [(&[Insn], u32, u32, &str); 4] = [
        (
            &[mov(0, 1), add(0, 2), exit()],
            3,
            124,
            "     ; R0=3\n2: (95) exit\n\0",
        ),
        (
            &two_ways,
            7,
            229,
            "pc+1 3: R10=fp0\n3: (b7) r0 = 0                        ; R0=0\n4: (95) exit\n\0\
             (b7) r0 = 0                        ; R0=0\n4: (95) exit\n\0",
        ),
        (
            &differ,
            6,
            189,
            "pc+2 4: R10=fp0\n4: (b7) r0 = 0                        ; R0=0\n5: (95) exit\n\0\
             1\n3: (95) exit\n\0",
        ),
        (
            &unread,
            5,
            209,
            "     ; R4=2\n2: (85) call bpf_get_prandom_u32#7    ;\n\
             3: (b7) r0 = 0                        ; R0=0\n4: (95) exit\n\0",
        ),
    ];
    for (insns, n, length, left) in taken {
        let (r, told, text) = load(insns, 1, 4096);
        let text = String::from_utf8(text).unwrap();
        assert_eq!((r, told, text), (0, length, processed(n) + left));
        // Not all of it fitted, though what is left would.
        assert_eq!(load(insns, 1, 110).0, -28);
    }
    // A jump more than may be left to come back to: its line tells nothing.
    // The log does not hold all of it, which is what is returned.
    let mut many = vec![i(0x4d, 0, 0, 0, 0); 8195];
    (many[0], many[8194]) = (call(7), exit());
    let (r, _, text) = load(&many, 1, 4096);
    let text = String::from_utf8(text).unwrap();
    let end = "\n8192: (4d) if r0 & r0 goto pc+0       ; R0=scalar()\n8193: (4d) if r0 & r0 goto pc+0\nThe sequence of 8193 jumps is too complex.\n";
    assert_eq!((r, text.contains(end)), (-28, true));
    // Nearly all instructions end their line themselves, so the limit is met
    // right after one: no empty line comes before the reason.
    for (one, last) in [
        (i(0x05, 0, 0, 0, 0), ": (05) goto pc+0"),
        (
            i(0x25, 6, 0, 0, 0x7fff_ffff),
            ": (25) if r6 > 0x7fffffff goto pc+0        ; R6=0x",
        ),
    ] {
        let mut ways = vec![call(7), mov_reg(8, 0), mov(6, 0)];
        for bit in 0..20 {
            ways.extend([i(0x45, 8, 0, 1, 1 << bit), i(0x47, 6, 0, 0, 1 << bit)]);
            ways.extend([one; 16]);
        }
        ways.extend([i(0x25, 6, 0, 0, 0x7fff_ffff), mov(0, 0), exit()]);
        // The end of the text alone is left.
        let (r, _, text) = load(&ways, 1, 512);
        let text = String::from_utf8(text).unwrap();
        let mut lines = text
            .lines()
            .skip_while(|line| !line.contains(last))
            .skip_while(|line| line.contains(last));
        let reason = Some("BPF program is too large. Processed 1000001 insn");
        assert_eq!((r, lines.next()), (-28, reason), "{text}");
    }
    let refused: [(&[Insn], &str); 22] = [
        (
            &[call(7), jeq(0, 0, 1), ldx_w(0, 0, 0), mov(0, 0), exit()],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (15) if r0 == 0x0 goto pc+1        ; R0=scalar(umin=1)\n\
             2: (61) r0 = *(u32 *)(r0 +0)\n\
             R0 invalid mem access 'scalar'\n",
        ),
        (
            &[
                call(7),
                jeq(0, 0, 2),
                mov(0, 1),
                exit(),
                ldx_w(0, 0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (15) if r0 == 0x0 goto pc+2 4: R0=0 R10=fp0\n\
             4: (61) r0 = *(u32 *)(r0 +0)\n\
             R0 invalid mem access 'scalar'\n",
        ),
        (
            &[
                call(7),
                jeq(0, 0, 1),
                mov(3, 1),
                mov(4, 2),
                ldx_w(0, 4, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (15) if r0 == 0x0 goto pc+1        ; R0=scalar(umin=1)\n\
             2: (b7) r3 = 1                        ;\n\
             3: (b7) r4 = 2                        ; R4=2\n\
             4: (61) r0 = *(u32 *)(r4 +0)\n\
             R4 invalid mem access 'scalar'\n",
        ),
        (
            &[
                i(0x7a, 10, 0, -8, 5),
                call(7),
                jeq(0, 0, 2),
                mov(0, 0),
                exit(),
                ldx_dw(2, 10, -8),
                ldx_dw(0, 2, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (7a) *(u64 *)(r10 -8) = 5          ; R10=fp0 fp-8=5\n\
             1: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             2: (15) if r0 == 0x0 goto pc+2 5: R10=fp0 fp-8=5\n\
             5: (79) r2 = *(u64 *)(r10 -8)         ; R2=5 R10=fp0 fp-8=5\n\
             6: (79) r0 = *(u64 *)(r2 +0)\n\
             R2 invalid mem access 'scalar'\n",
        ),
        (
            &[
                mov(6, 3),
                call(7),
                jeq(0, 0, 2),
                mov(0, 0),
                exit(),
                function(2),
                ldx_w(0, 6, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (b7) r6 = 3                        ; R6=3\n\
             1: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             2: (15) if r0 == 0x0 goto pc+2 5: R6=3 R10=fp0\n\
             5: (85) call pc+2\n\
             caller:\n R6=3 R10=fp0\ncallee:\n frame1: R10=fp0\n\
             8: frame1: R10=fp0\n\
             8: (b7) r0 = 0                        ; frame1: R0=0\n\
             9: (95) exit\n\
             returning from callee:\n frame1: R0=0 R10=fp0\nto caller at 6:\n R0=0 R6=3 R10=fp0\n\
             6: (61) r0 = *(u32 *)(r6 +0)\n\
             R6 invalid mem access 'scalar'\n",
        ),
        // A slot of zeros, one of nothing, read at an index.
        (
            &[
                i(0x7a, 10, 0, -16, 0),
                call(7),
                i(0x57, 0, 0, 0, 8),
                mov_reg(2, 10),
                add(2, -16),
                i(0x0f, 2, 0, 0, 0),
                ldx_dw(3, 2, 0),
                ldx_dw(4, 10, -16),
                ldx_w(0, 9, 0),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (7a) *(u64 *)(r10 -16) = 0         ; R10=fp0 fp-16=0\n\
             1: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             2: (57) r0 &= 8                       ; R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=8,var_off=(0x0; 0x8))\n\
             3: (bf) r2 = r10                      ; R2=fp0 R10=fp0\n\
             4: (07) r2 += -16                     ; R2=fp-16\n\
             5: (0f) r2 += r0                      ; R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=8,var_off=(0x0; 0x8)) R2=fp(smin=smin32=-16,smax=smax32=-8,umin=0xfffffffffffffff0,umax=0xfffffffffffffff8,umin32=0xfffffff0,umax32=0xfffffff8,var_off=(0xfffffffffffffff0; 0x8))\n\
             6: (79) r3 = *(u64 *)(r2 +0)          ; R2=fp(smin=smin32=-16,smax=smax32=-8,umin=0xfffffffffffffff0,umax=0xfffffffffffffff8,umin32=0xfffffff0,umax32=0xfffffff8,var_off=(0xfffffffffffffff0; 0x8)) R3=scalar() fp-16=0\n\
             7: (79) r4 = *(u64 *)(r10 -16)        ; R4=0 R10=fp0 fp-16=0\n\
             8: (61) r0 = *(u32 *)(r9 +0)\n\
             R9 !read_ok\n",
        ),
        // A number not 0 with bits of itself.
        (
            &[
                call(7),
                i(0x47, 0, 0, 0, 1),
                mov_reg(6, 0),
                i(0x4d, 0, 0, 1, 0),
                mov(7, 1),
                mov_reg(8, 6),
                ldx_w(0, 9, 0),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (47) r0 |= 1                       ; R0=scalar(umin=umin32=1,var_off=(0x1; 0xfffffffffffffffe))\n\
             2: (bf) r6 = r0                       ; R0=scalar(id=1,umin=umin32=1,var_off=(0x1; 0xfffffffffffffffe)) R6=scalar(id=1,umin=umin32=1,var_off=(0x1; 0xfffffffffffffffe))\n\
             3: (4d) if r0 & r0 goto pc+1          ; R0=scalar(id=1,umin=umin32=1,var_off=(0x1; 0xfffffffffffffffe)) R6=scalar(id=1,umin=umin32=1,var_off=(0x1; 0xfffffffffffffffe))\n\
             4: (b7) r7 = 1                        ;\n\
             5: (bf) r8 = r6                       ; R6=scalar(id=1,umin=umin32=1,var_off=(0x1; 0xfffffffffffffffe)) R8=scalar(id=1,umin=umin32=1,var_off=(0x1; 0xfffffffffffffffe))\n\
             6: (61) r0 = *(u32 *)(r9 +0)\n\
             R9 !read_ok\n",
        ),
        // Three copies, one with bits of itself.
        (
            &[
                call(7),
                mov_reg(6, 0),
                mov_reg(7, 0),
                i(0x4d, 6, 6, 1, 0),
                mov(1, 1),
                mov_reg(1, 6),
                mov_reg(2, 7),
                mov_reg(3, 0),
                ldx_w(0, 9, 0),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (bf) r6 = r0                       ; R0=scalar(id=1) R6=scalar(id=1)\n\
             2: (bf) r7 = r0                       ; R0=scalar(id=1) R7=scalar(id=1)\n\
             3: (4d) if r6 & r6 goto pc+1          ; R0=scalar(id=1) R6=scalar(id=1)\n\
             4: (b7) r1 = 1                        ;\n\
             5: (bf) r1 = r6                       ; R1=scalar(id=1) R6=scalar(id=1)\n\
             6: (bf) r2 = r7                       ; R2=scalar(id=2) R7=scalar(id=2)\n\
             7: (bf) r3 = r0                       ; R0=scalar(id=1) R3=scalar(id=1)\n\
             8: (61) r0 = *(u32 *)(r9 +0)\n\
             R9 !read_ok\n",
        ),
        // A caller's copies, two read after.
        (
            &[
                call(7),
                mov_reg(6, 0),
                mov_reg(7, 0),
                mov_reg(8, 0),
                mov_reg(9, 0),
                mov_reg(1, 0),
                mov_reg(2, 0),
                i(0x85, 0, 1, 0, 6),
                mov_reg(1, 6),
                mov_reg(2, 7),
                mov(9, 1),
                ldx_w(0, 9, 0),
                mov(0, 0),
                exit(),
                mov_reg(3, 1),
                i(0x25, 2, 0, 1, 10),
                mov(5, 1),
                mov_reg(4, 1),
                mov_reg(4, 3),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (bf) r6 = r0                       ; R0=scalar(id=1) R6=scalar(id=1)\n\
             2: (bf) r7 = r0                       ; R0=scalar(id=1) R7=scalar(id=1)\n\
             3: (bf) r8 = r0                       ; R0=scalar(id=1) R8=scalar(id=1)\n\
             4: (bf) r9 = r0                       ; R0=scalar(id=1) R9=scalar(id=1)\n\
             5: (bf) r1 = r0                       ; R0=scalar(id=1) R1=scalar(id=1)\n\
             6: (bf) r2 = r0                       ; R2=scalar(id=1)\n\
             7: (85) call pc+6\n\
             caller:\n R6=scalar(id=1) R7=scalar(id=1) R10=fp0\n\
             callee:\n frame1: R1=scalar(id=1) R2=scalar(id=1) R10=fp0\n\
             14: frame1: R1=scalar(id=1) R2=scalar(id=1) R10=fp0\n\
             14: (bf) r3 = r1                      ; frame1: R1=scalar(id=1) R3=scalar(id=1)\n\
             15: (25) if r2 > 0xa goto pc+1        ; frame1: R1=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf)) R2=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf)) R3=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf))\n\
             16: (b7) r5 = 1                       ; frame1:\n\
             17: (bf) r4 = r1                      ; frame1: R1=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf)) R4=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf))\n\
             18: (bf) r4 = r3                      ; frame1: R3=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf)) R4=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf))\n\
             19: (b7) r0 = 0                       ; frame1: R0=0\n\
             20: (95) exit\n\
             returning from callee:\n frame1: R0=0 R1=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf)) R3=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf)) R4=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf)) R10=fp0\n\
             to caller at 8:\n R0=0 R6=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf)) R7=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf)) R10=fp0\n\
             8: (bf) r1 = r6                       ; R1=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf)) R6=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf))\n\
             9: (bf) r2 = r7                       ; R2=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf)) R7=scalar(id=1,smin=smin32=0,smax=umax=smax32=umax32=10,var_off=(0x0; 0xf))\n\
             10: (b7) r9 = 1                       ; R9=1\n\
             11: (61) r0 = *(u32 *)(r9 +0)\n\
             R9 invalid mem access 'scalar'\n",
        ),
        // A pointer added to a slot.
        (
            &[
                i(0xbf, 6, 1, 0, 0),
                i(0x7a, 10, 0, -8, 1),
                i(0x7a, 10, 0, -16, 0),
                i(0xbf, 9, 10, 0, 0),
                i(0xbf, 7, 10, 0, 0),
                i(0xbf, 0, 10, 0, 0),
                i(0xc3, 9, 7, -8, 1),
                i(0x25, 7, 0, 1, -1),
                i(0x71, 3, 7, 0, 0),
                i(0xb7, 0, 0, 0, 0),
                i(0x95, 0, 0, 0, 0),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (bf) r6 = r1                       ; R1=ctx() R6=ctx()\n\
             1: (7a) *(u64 *)(r10 -8) = 1          ; R10=fp0 fp-8=1\n\
             2: (7a) *(u64 *)(r10 -16) = 0         ; R10=fp0 fp-16=0\n\
             3: (bf) r9 = r10                      ; R9=fp0 R10=fp0\n\
             4: (bf) r7 = r10                      ; R7=fp0 R10=fp0\n\
             5: (bf) r0 = r10                      ; R0=fp0 R10=fp0\n\
             6: (c3) r7 = atomic_fetch_add((u32 *)(r9 -8), r7)     ; R7=1\n\
             7: (25) if r7 > 0xffffffff goto pc+1          ; R7=1\n\
             8: (71) r3 = *(u8 *)(r7 +0)\n\
             R7 invalid mem access 'scalar'\n",
        ),
        // A slot below 512 bytes, 8 bytes of it changed.
        (
            &[
                i(0xbf, 6, 1, 0, 0),
                i(0x7a, 10, 0, -8, 1),
                i(0x7a, 10, 0, -16, 0),
                i(0xbf, 9, 10, 0, 0),
                i(0xb7, 7, 0, 0, 63),
                i(0xbf, 0, 10, 0, 0),
                i(0xdb, 9, 7, -520, 161),
                i(0x56, 7, 0, 1, 1),
                i(0x71, 3, 7, 0, 0),
                i(0xb7, 0, 0, 0, 0),
                i(0x95, 0, 0, 0, 0),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (bf) r6 = r1                       ; R1=ctx() R6=ctx()\n\
             1: (7a) *(u64 *)(r10 -8) = 1          ; R10=fp0 fp-8=1\n\
             2: (7a) *(u64 *)(r10 -16) = 0         ; R10=fp0 fp-16=0\n\
             3: (bf) r9 = r10                      ; R9=fp0 R10=fp0\n\
             4: (b7) r7 = 63                       ; R7=63\n\
             5: (bf) r0 = r10                      ; R0=fp0 R10=fp0\n\
             6: (db) r7 = atomic64_fetch_xor((u64 *)(r9 -520), r7)         ; R7=scalar() fp-520=mmmmmmmm\n\
             7: (56) if w7 != 0x1 goto pc+1        ; R7=scalar(smin=0x8000000000000001,smax=0x7fffffff00000001,smin32=umin32=1,smax32=umax32=1,var_off=(0x1; 0xffffffff00000000))\n\
             8: (71) r3 = *(u8 *)(r7 +0)\n\
             R7 invalid mem access 'scalar'\n",
        ),
        // An atomic whose address gets the value.
        (
            &[
                i(0xbf, 6, 1, 0, 0),
                i(0x7a, 10, 0, -8, 1),
                i(0x7a, 10, 0, -16, 0),
                i(0x61, 8, 6, 0, 0),
                i(0x57, 8, 0, 0, 24),
                i(0xbf, 9, 10, 0, 0),
                i(0x7, 9, 0, 0, -64),
                i(0xf, 9, 8, 0, 0),
                i(0xb7, 7, 0, 0, 8),
                i(0xb7, 0, 0, 0, 3),
                i(0xdb, 9, 9, 0, 65),
                i(0x25, 9, 0, 1, -1),
                i(0x71, 3, 9, 0, 0),
                i(0xb7, 0, 0, 0, 0),
                i(0x95, 0, 0, 0, 0),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (bf) r6 = r1                       ; R1=ctx() R6=ctx()\n\
             1: (7a) *(u64 *)(r10 -8) = 1          ; R10=fp0 fp-8=1\n\
             2: (7a) *(u64 *)(r10 -16) = 0         ; R10=fp0 fp-16=0\n\
             3: (61) r8 = *(u32 *)(r6 +0)          ; R6=ctx() R8=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff))\n\
             4: (57) r8 &= 24                      ; R8=scalar(smin=smin32=0,smax=umax=smax32=umax32=24,var_off=(0x0; 0x18))\n\
             5: (bf) r9 = r10                      ; R9=fp0 R10=fp0\n\
             6: (07) r9 += -64                     ; R9=fp-64\n\
             7: (0f) r9 += r8                      ; R8=scalar(smin=smin32=0,smax=umax=smax32=umax32=24,var_off=(0x0; 0x18)) R9=fp(smin=smin32=-64,smax=smax32=-40,umin=0xffffffffffffffc0,umax=0xffffffffffffffd8,umin32=0xffffffc0,umax32=0xffffffd8,var_off=(0xffffffffffffffc0; 0x18))\n\
             8: (b7) r7 = 8                        ; R7=8\n\
             9: (b7) r0 = 3                        ; R0=3\n\
             10: (db) r9 = atomic64_fetch_or((u64 *)(r9 +0), r9)\n\
             misaligned access off (0x0; 0xffffffffffffffff)+0 size 8\n",
        ),
        // A call of a function reads what the function does of its arguments.
        (
            &[
                i(0x61, 6, 1, 0, 0),
                mov(7, 7),
                mov(1, 1),
                mov(2, 2),
                mov(3, 3),
                mov(4, 4),
                mov(5, 5),
                jeq(6, 3, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 4),
                mov(2, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 7),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (61) r6 = *(u32 *)(r1 +0)          ; R1=ctx() R6=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff))\n\
             1: (b7) r7 = 7                        ; R7=7\n\
             2: (b7) r1 = 1                        ; R1=1\n\
             3: (b7) r2 = 2                        ; R2=2\n\
             4: (b7) r3 = 3                        ; R3=3\n\
             5: (b7) r4 = 4                        ; R4=4\n\
             6: (b7) r5 = 5                        ;\n\
             7: (15) if r6 == 0x3 goto pc+2 10: R10=fp0\n\
             10: (85) call pc+4\n\
             caller:\n\
             \x20R10=fp0\n\
             callee:\n\
             \x20frame1: R10=fp0\n\
             15: frame1: R10=fp0\n\
             15: (b7) r0 = 7                       ; frame1: R0=7\n\
             16: (95) exit\n\
             returning from callee:\n\
             \x20frame1: R0=7 R10=fp0\n\
             to caller at 11:\n\
             \x20R0=7 R10=fp0\n\
             11: (b7) r2 = 0                       ; R2=0\n\
             12: (61) r0 = *(u32 *)(r2 +0)\n\
             R2 invalid mem access 'scalar'\n",
        ),
        (
            &[
                i(0x61, 6, 1, 0, 0),
                mov(7, 7),
                mov(1, 1),
                mov(2, 2),
                mov(3, 3),
                mov(4, 4),
                mov(5, 5),
                jeq(6, 3, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 4),
                mov(2, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov_reg(0, 2),
                i(0x0f, 0, 4, 0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (61) r6 = *(u32 *)(r1 +0)          ; R1=ctx() R6=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff))\n\
             1: (b7) r7 = 7                        ; R7=7\n\
             2: (b7) r1 = 1                        ; R1=1\n\
             3: (b7) r2 = 2                        ; R2=2\n\
             4: (b7) r3 = 3                        ; R3=3\n\
             5: (b7) r4 = 4                        ; R4=4\n\
             6: (b7) r5 = 5                        ;\n\
             7: (15) if r6 == 0x3 goto pc+2 10: R2=2 R4=4 R10=fp0\n\
             10: (85) call pc+4\n\
             caller:\n\
             \x20R10=fp0\n\
             callee:\n\
             \x20frame1: R2=2 R4=4 R10=fp0\n\
             15: frame1: R2=2 R4=4 R10=fp0\n\
             15: (bf) r0 = r2                      ; frame1: R0=2 R2=2\n\
             16: (0f) r0 += r4                     ; frame1: R0=6 R4=4\n\
             17: (95) exit\n\
             returning from callee:\n\
             \x20frame1: R0=6 R2=2 R4=4 R10=fp0\n\
             to caller at 11:\n\
             \x20R0=6 R10=fp0\n\
             11: (b7) r2 = 0                       ; R2=0\n\
             12: (61) r0 = *(u32 *)(r2 +0)\n\
             R2 invalid mem access 'scalar'\n",
        ),
        (
            &[
                i(0x61, 6, 1, 0, 0),
                mov(7, 7),
                mov(1, 1),
                mov(2, 2),
                mov(3, 3),
                mov(4, 4),
                mov(5, 5),
                jeq(6, 3, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 4),
                mov(2, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov(2, 1),
                mov_reg(0, 2),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (61) r6 = *(u32 *)(r1 +0)          ; R1=ctx() R6=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff))\n\
             1: (b7) r7 = 7                        ; R7=7\n\
             2: (b7) r1 = 1                        ; R1=1\n\
             3: (b7) r2 = 2                        ; R2=2\n\
             4: (b7) r3 = 3                        ; R3=3\n\
             5: (b7) r4 = 4                        ; R4=4\n\
             6: (b7) r5 = 5                        ;\n\
             7: (15) if r6 == 0x3 goto pc+2 10: R10=fp0\n\
             10: (85) call pc+4\n\
             caller:\n\
             \x20R10=fp0\n\
             callee:\n\
             \x20frame1: R10=fp0\n\
             15: frame1: R10=fp0\n\
             15: (b7) r2 = 1                       ; frame1: R2=1\n\
             16: (bf) r0 = r2                      ; frame1: R0=1 R2=1\n\
             17: (95) exit\n\
             returning from callee:\n\
             \x20frame1: R0=1 R2=1 R10=fp0\n\
             to caller at 11:\n\
             \x20R0=1 R10=fp0\n\
             11: (b7) r2 = 0                       ; R2=0\n\
             12: (61) r0 = *(u32 *)(r2 +0)\n\
             R2 invalid mem access 'scalar'\n",
        ),
        (
            &[
                i(0x61, 6, 1, 0, 0),
                mov(7, 7),
                mov(1, 1),
                mov(2, 2),
                mov(3, 3),
                mov(4, 4),
                mov(5, 5),
                jeq(6, 3, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 4),
                mov(2, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                jeq(1, 3, 1),
                mov(2, 1),
                mov_reg(0, 2),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (61) r6 = *(u32 *)(r1 +0)          ; R1=ctx() R6=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff))\n\
             1: (b7) r7 = 7                        ; R7=7\n\
             2: (b7) r1 = 1                        ; R1=1\n\
             3: (b7) r2 = 2                        ; R2=2\n\
             4: (b7) r3 = 3                        ; R3=3\n\
             5: (b7) r4 = 4                        ; R4=4\n\
             6: (b7) r5 = 5                        ;\n\
             7: (15) if r6 == 0x3 goto pc+2 10: R1=1 R2=2 R10=fp0\n\
             10: (85) call pc+4\n\
             caller:\n\
             \x20R10=fp0\n\
             callee:\n\
             \x20frame1: R1=1 R2=2 R10=fp0\n\
             15: frame1: R1=1 R2=2 R10=fp0\n\
             15: (b7) r0 = 0                       ; frame1:\n\
             16: (15) if r1 == 0x3 goto pc+1       ; frame1: R1=1\n\
             17: (b7) r2 = 1                       ; frame1: R2=1\n\
             18: (bf) r0 = r2                      ; frame1: R0=1 R2=1\n\
             19: (95) exit\n\
             returning from callee:\n\
             \x20frame1: R0=1 R2=1 R10=fp0\n\
             to caller at 11:\n\
             \x20R0=1 R10=fp0\n\
             11: (b7) r2 = 0                       ; R2=0\n\
             12: (61) r0 = *(u32 *)(r2 +0)\n\
             R2 invalid mem access 'scalar'\n",
        ),
        (
            &[
                i(0x61, 6, 1, 0, 0),
                mov(7, 7),
                mov(1, 1),
                mov(2, 2),
                mov(3, 3),
                mov(4, 4),
                mov(5, 5),
                jeq(6, 3, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 4),
                mov(2, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                jeq(0, 0, 1),
                mov_reg(0, 4),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (61) r6 = *(u32 *)(r1 +0)          ; R1=ctx() R6=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff))\n\
             1: (b7) r7 = 7                        ; R7=7\n\
             2: (b7) r1 = 1                        ; R1=1\n\
             3: (b7) r2 = 2                        ; R2=2\n\
             4: (b7) r3 = 3                        ; R3=3\n\
             5: (b7) r4 = 4                        ; R4=4\n\
             6: (b7) r5 = 5                        ;\n\
             7: (15) if r6 == 0x3 goto pc+2 10: R10=fp0\n\
             10: (85) call pc+4\n\
             caller:\n\
             \x20R10=fp0\n\
             callee:\n\
             \x20frame1: R10=fp0\n\
             15: frame1: R10=fp0\n\
             15: (b7) r0 = 0                       ; frame1: R0=0\n\
             16: (05) goto pc+1\n\
             18: (95) exit\n\
             returning from callee:\n\
             \x20frame1: R0=0 R10=fp0\n\
             to caller at 11:\n\
             \x20R0=0 R10=fp0\n\
             11: (b7) r2 = 0                       ; R2=0\n\
             12: (61) r0 = *(u32 *)(r2 +0)\n\
             R2 invalid mem access 'scalar'\n",
        ),
        (
            &[
                i(0x61, 6, 1, 0, 0),
                mov(7, 7),
                mov(1, 1),
                mov(2, 2),
                mov(3, 3),
                mov(4, 4),
                mov(5, 5),
                jeq(6, 3, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 4),
                mov(2, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 1),
                exit(),
                mov_reg(0, 3),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (61) r6 = *(u32 *)(r1 +0)          ; R1=ctx() R6=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff))\n\
             1: (b7) r7 = 7                        ; R7=7\n\
             2: (b7) r1 = 1                        ; R1=1\n\
             3: (b7) r2 = 2                        ; R2=2\n\
             4: (b7) r3 = 3                        ; R3=3\n\
             5: (b7) r4 = 4                        ; R4=4\n\
             6: (b7) r5 = 5                        ;\n\
             7: (15) if r6 == 0x3 goto pc+2 10: R3=3 R10=fp0\n\
             10: (85) call pc+4\n\
             caller:\n\
             \x20R10=fp0\n\
             callee:\n\
             \x20frame1: R3=3 R10=fp0\n\
             15: frame1: R3=3 R10=fp0\n\
             15: (85) call pc+1\n\
             caller:\n\
             \x20frame1: R10=fp0\n\
             callee:\n\
             \x20frame2: R3=3 R10=fp0\n\
             17: frame2: R3=3 R10=fp0\n\
             17: (bf) r0 = r3                      ; frame2: R0=3 R3=3\n\
             18: (95) exit\n\
             returning from callee:\n\
             \x20frame2: R0=3 R3=3 R10=fp0\n\
             to caller at 16:\n\
             \x20frame1: R0=3 R10=fp0\n\
             16: (95) exit\n\
             returning from callee:\n\
             \x20frame1: R0=3 R10=fp0\n\
             to caller at 11:\n\
             \x20R0=3 R10=fp0\n\
             11: (b7) r2 = 0                       ; R2=0\n\
             12: (61) r0 = *(u32 *)(r2 +0)\n\
             R2 invalid mem access 'scalar'\n",
        ),
        (
            &[
                i(0x61, 6, 1, 0, 0),
                mov(7, 7),
                mov(1, 1),
                mov(2, 2),
                mov(3, 3),
                mov(4, 4),
                mov(5, 5),
                jeq(6, 3, 2),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 4),
                mov(2, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                mov(3, 0),
                i(0x85, 0, 1, 0, 1),
                exit(),
                mov_reg(0, 3),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (61) r6 = *(u32 *)(r1 +0)          ; R1=ctx() R6=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff))\n\
             1: (b7) r7 = 7                        ; R7=7\n\
             2: (b7) r1 = 1                        ; R1=1\n\
             3: (b7) r2 = 2                        ; R2=2\n\
             4: (b7) r3 = 3                        ; R3=3\n\
             5: (b7) r4 = 4                        ; R4=4\n\
             6: (b7) r5 = 5                        ;\n\
             7: (15) if r6 == 0x3 goto pc+2 10: R10=fp0\n\
             10: (85) call pc+4\n\
             caller:\n\
             \x20R10=fp0\n\
             callee:\n\
             \x20frame1: R10=fp0\n\
             15: frame1: R10=fp0\n\
             15: (b7) r3 = 0                       ; frame1: R3=0\n\
             16: (85) call pc+1\n\
             caller:\n\
             \x20frame1: R10=fp0\n\
             callee:\n\
             \x20frame2: R3=0 R10=fp0\n\
             18: frame2: R3=0 R10=fp0\n\
             18: (bf) r0 = r3                      ; frame2: R0=0 R3=0\n\
             19: (95) exit\n\
             returning from callee:\n\
             \x20frame2: R0=0 R3=0 R10=fp0\n\
             to caller at 17:\n\
             \x20frame1: R0=0 R10=fp0\n\
             17: (95) exit\n\
             returning from callee:\n\
             \x20frame1: R0=0 R10=fp0\n\
             to caller at 11:\n\
             \x20R0=0 R10=fp0\n\
             11: (b7) r2 = 0                       ; R2=0\n\
             12: (61) r0 = *(u32 *)(r2 +0)\n\
             R2 invalid mem access 'scalar'\n",
        ),
        (
            &[
                i(0x85, 0, 1, 0, 4),
                mov(2, 0),
                i(0x61, 0, 2, 0, 0),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, 1),
                exit(),
                mov(0, 7),
                exit(),
            ],
            "0: R10=fp0\n\
             0: (85) call pc+4\n\
             caller:\n\
             \x20R10=fp0\n\
             callee:\n\
             \x20frame1: R10=fp0\n\
             5: frame1: R10=fp0\n\
             5: (85) call pc+1\n\
             caller:\n\
             \x20frame1: R10=fp0\n\
             callee:\n\
             \x20frame2: R10=fp0\n\
             7: frame2: R10=fp0\n\
             7: (b7) r0 = 7                        ; frame2: R0=7\n\
             8: (95) exit\n\
             returning from callee:\n\
             \x20frame2: R0=7 R10=fp0\n\
             to caller at 6:\n\
             \x20frame1: R0=7 R10=fp0\n\
             6: (95) exit\n\
             returning from callee:\n\
             \x20frame1: R0=7 R10=fp0\n\
             to caller at 1:\n\
             \x20R0=7 R10=fp0\n\
             1: (b7) r2 = 0                        ; R2=0\n\
             2: (61) r0 = *(u32 *)(r2 +0)\n\
             R2 invalid mem access 'scalar'\n",
        ),
        // A function that begins with a jump.
        (
            &[
                mov(0, 0),
                function(3),
                mov_reg(0, 5),
                mov(0, 0),
                exit(),
                i(0x05, 0, 0, 0, 0),
                function(2),
                mov(0, 0),
                exit(),
                mov(0, 0),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (b7) r0 = 0                        ;\n\
             1: (85) call pc+3\n\
             caller:\n\
             \x20R10=fp0\n\
             callee:\n\
             \x20frame1: R10=fp0\n\
             5: frame1: R10=fp0\n\
             5: (05) goto pc+0\n\
             6: (85) call pc+2\n\
             caller:\n\
             \x20frame1: R10=fp0\n\
             callee:\n\
             \x20frame2: R10=fp0\n\
             9: frame2: R10=fp0\n\
             9: (b7) r0 = 0                        ; frame2: R0=0\n\
             10: (b7) r0 = 0                       ; frame2: R0=0\n\
             11: (95) exit\n\
             returning from callee:\n\
             \x20frame2: R0=0 R10=fp0\n\
             to caller at 7:\n\
             \x20frame1: R0=0 R10=fp0\n\
             7: (b7) r0 = 0                        ; frame1: R0=0\n\
             8: (95) exit\n\
             returning from callee:\n\
             \x20frame1: R0=0 R10=fp0\n\
             to caller at 2:\n\
             \x20R0=0 R10=fp0\n\
             2: (bf) r0 = r5\n\
             R5 !read_ok\n",
        ),
        // Refused before the walk.
        (
            &[
                call(7),
                i(0x05, 0, 0, 1, 0),
                mov(0, 9),
                jeq(0, 0, 1),
                exit(),
                mov(1, 1),
                ldx_w(0, 1, 0),
                exit(),
            ],
            "unreachable insn 2\n",
        ),
    ];
    for (insns, trace) in refused {
        let (r, told, text) = load(insns, 1, 4096);
        let text = String::from_utf8(text).unwrap();
        assert!(r < 0 && told as usize == text.len(), "{r} {told}: {text}");
        // Not each refusal is explained.
        let end = text.find("\nVerification failed: ");
        let end = end.or_else(|| text.find("processed ")).unwrap();
        assert_eq!(&text[..end], trace);
    }
}

/// What a slot shows once nothing reads one of its halves: a number known to
/// be 0 stays while its high half is read. The lines are master's.
#[test]
fn a_slot_shows_what_is_left_of_its_halves() {
    let mut e = Env::new();
    let rows: [(&str, Vec<Insn>, &str); 8] = [
        (
            "0, its high half read",
            vec![
                mov(6, 0),
                i(0x7b, 10, 6, -8, 0),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                i(0x61, 5, 10, -4, 0),
                mov_reg(4, 3),
                mov(0, 0),
                exit(),
            ],
            "3: (15) if r0 == 0x1 goto pc+1 5: R10=fp0 fp-8=0",
        ),
        (
            "5, its high half read",
            vec![
                mov(6, 5),
                i(0x7b, 10, 6, -8, 0),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                i(0x61, 5, 10, -4, 0),
                mov_reg(4, 3),
                mov(0, 0),
                exit(),
            ],
            "3: (15) if r0 == 0x1 goto pc+1 5: R10=fp0 fp-8=mmmmpppp",
        ),
        (
            "5, its low half read",
            vec![
                mov(6, 5),
                i(0x7b, 10, 6, -8, 0),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                i(0x61, 5, 10, -8, 0),
                mov_reg(4, 3),
                mov(0, 0),
                exit(),
            ],
            "3: (15) if r0 == 0x1 goto pc+1 5: R10=fp0 fp-8=pppp5",
        ),
        (
            "4 bytes of 0, the other half read",
            vec![
                i(0x62, 10, 0, -8, 0),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                i(0x61, 5, 10, -4, 0),
                mov_reg(4, 3),
                mov(0, 0),
                exit(),
            ],
            "2: (15) if r0 == 0x1 goto pc+1 4: R10=fp0 fp-8=????0",
        ),
        (
            "4 bytes of 5, the other half read",
            vec![
                i(0x62, 10, 0, -8, 5),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                i(0x61, 5, 10, -4, 0),
                mov_reg(4, 3),
                mov(0, 0),
                exit(),
            ],
            "2: (15) if r0 == 0x1 goto pc+1 4: R10=fp0",
        ),
        (
            "a number of 32 bits, its low half read",
            vec![
                call(7),
                i(0xbc, 6, 0, 0, 0),
                i(0x7b, 10, 6, -8, 0),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                i(0x61, 5, 10, -8, 0),
                mov_reg(4, 3),
                mov(0, 0),
                exit(),
            ],
            "4: (15) if r0 == 0x1 goto pc+1 6: R10=fp0 fp-8=ppppscalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff))",
        ),
        (
            "0 with a byte written, its high half read",
            vec![
                i(0x7a, 10, 0, -8, 0),
                i(0x72, 10, 0, -8, 5),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                i(0x61, 5, 10, -4, 0),
                mov_reg(4, 3),
                mov(0, 0),
                exit(),
            ],
            "3: (15) if r0 == 0x1 goto pc+1 5: R10=fp0 fp-8=mmmmpppp",
        ),
        (
            "0, its high half gone through",
            vec![
                mov(6, 0),
                i(0x7b, 10, 6, -8, 0),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                i(0x61, 5, 10, -4, 0),
                i(0x61, 0, 5, 0, 0),
                exit(),
            ],
            "5: (61) r5 = *(u32 *)(r10 -4)         ; R5=0 R10=fp0 fp-8=0",
        ),
    ];
    for (name, insns, line) in rows {
        e.put(LOG, &[0; LOG_SIZE as usize]);
        let got = e.load_with(&insns, &ProgAttr::logged(insns.len() as u32));
        assert_eq!(got, -13, "{name}");
        let text = e.get(LOG, LOG_SIZE as usize);
        let end = text.iter().position(|&b| b == 0).unwrap();
        let text = String::from_utf8(text[..end].to_vec()).unwrap();
        assert!(text.lines().any(|l| l == line), "{name}: {text}");
    }
}

/// What a write to a slot says it held before: a 0 is kept while its high
/// half is read, other numbers only while their low half is. The lines are
/// master's.
#[test]
fn a_write_names_what_was_left_in_the_slot() {
    let mut e = Env::new();
    let rows: [(&str, Vec<Insn>, &str); 4] = [
        (
            "a write over a 0 whose high half was read",
            vec![
                mov(6, 0),
                i(0x7b, 10, 6, -8, 0),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                i(0x61, 5, 10, -4, 0),
                mov(7, 7),
                i(0x7b, 10, 7, -8, 0),
                i(0x79, 5, 10, -8, 0),
                i(0x61, 0, 5, 0, 0),
                exit(),
            ],
            "spilled: stack slot fp-8 changed from integer scalar value 0 to integer scalar value 7",
        ),
        (
            "a write over a 5 whose high half was read",
            vec![
                mov(6, 5),
                i(0x7b, 10, 6, -8, 0),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                i(0x61, 5, 10, -4, 0),
                mov(7, 7),
                i(0x7b, 10, 7, -8, 0),
                i(0x79, 5, 10, -8, 0),
                i(0x61, 0, 5, 0, 0),
                exit(),
            ],
            "spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 7",
        ),
        (
            "a write over a 0 not read once ways met",
            vec![
                mov(6, 0),
                i(0x7b, 10, 6, -8, 0),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                i(0x61, 5, 10, -4, 0),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                mov(7, 7),
                i(0x7b, 10, 7, -8, 0),
                i(0x79, 5, 10, -8, 0),
                i(0x61, 0, 5, 0, 0),
                exit(),
            ],
            "spilled: stack slot fp-8 changed from uninitialized value to integer scalar value 7",
        ),
        (
            "a write over 4 bytes of 0, the other half read",
            vec![
                i(0x62, 10, 0, -8, 0),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                i(0x61, 5, 10, -4, 0),
                mov(7, 7),
                i(0x63, 10, 7, -8, 0),
                i(0x61, 5, 10, -8, 0),
                i(0x61, 0, 5, 0, 0),
                exit(),
            ],
            "spilled: stack slot fp-8 changed from integer scalar value 0 to integer scalar value 7",
        ),
    ];
    for (name, insns, line) in rows {
        e.put(LOG, &[0; LOG_SIZE as usize]);
        let got = e.load_with(&insns, &ProgAttr::logged(insns.len() as u32));
        assert_eq!(got, -13, "{name}");
        let text = e.get(LOG, LOG_SIZE as usize);
        let end = text.iter().position(|&b| b == 0).unwrap();
        let text = String::from_utf8(text[..end].to_vec()).unwrap();
        assert!(text.lines().any(|l| l.ends_with(line)), "{name}: {text}");
    }
}

/// A function named by a `BPF_LD_IMM64`, as a callback is, in a program
/// with no BTF: refused where a path comes to it, and followed as a call is
/// by the checks before and after the walk. The verdicts and lines are
/// master's.
#[test]
fn a_function_is_referred_to_only_where_no_path_comes() {
    let mut e = Env::new();
    let rows: [(&str, i64, &str, Vec<Insn>); 25] = [
        (
            "never used",
            -22,
            "missing btf func_info",
            vec![
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "to the main program",
            -22,
            "unreachable insn 4",
            vec![
                i(24, 2, 4, 0, -1),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "to past the end",
            -22,
            "call to invalid destination",
            vec![
                i(24, 2, 4, 0, 5),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "its offset set",
            -22,
            "BPF_LD_IMM64 uses reserved fields",
            vec![
                i(24, 2, 4, 1, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "its second half's imm set",
            -22,
            "missing btf func_info",
            vec![
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 1),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "in R10",
            -13,
            "frame pointer is read only",
            vec![
                i(24, 10, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "on a way known never taken",
            0,
            "",
            vec![
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "on a way known never taken, to the main program",
            -22,
            "recursive call from () to ()",
            vec![
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, -3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "on a way known never taken, called too",
            0,
            "",
            vec![
                i(0x85, 0, 1, 0, 6),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "on a way only the walk knows is not taken",
            -22,
            "missing btf func_info",
            vec![
                call(7),
                i(0xbf, 6, 0, 0, 0),
                i(0x5f, 6, 0, 0, 0),
                mov(6, 0),
                i(0xbf, 7, 10, 0, 0),
                i(0x15, 7, 0, 1, 0),
                i(5, 0, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "a function that has an instruction no way comes to, never taken",
            -22,
            "unreachable insn 8",
            vec![
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
                exit(),
            ],
        ),
        (
            "a function that calls itself, never taken",
            -22,
            "recursive call from () to ()",
            vec![
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x85, 0, 1, 0, -1),
                exit(),
            ],
        ),
        (
            "a function that refers to itself",
            -22,
            "missing btf func_info",
            vec![
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(24, 2, 4, 0, -1),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "in a function called",
            -22,
            "missing btf func_info",
            vec![
                i(0x85, 0, 1, 0, 1),
                exit(),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "in a function called, never taken",
            0,
            "",
            vec![
                i(0x85, 0, 1, 0, 1),
                exit(),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "after a register never written",
            -13,
            "R9 !read_ok",
            vec![
                i(0xbf, 3, 9, 0, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "a jump into its second half",
            -22,
            "jump into the middle of ldimm64 insn 2",
            vec![
                call(7),
                i(0x15, 0, 0, 1, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "a chain of references never taken, 4 functions of 512 bytes called, 0 in the main program",
            0,
            "",
            vec![
                i(0x85, 0, 1, 0, 5),
                i(0x85, 0, 1, 0, 11),
                i(0x85, 0, 1, 0, 17),
                i(0x85, 0, 1, 0, 23),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "a chain of references never taken, 4 functions of 512 bytes called, 8 in the main program",
            -13,
            "combined stack size of 5 calls is 2064. Too large",
            vec![
                i(0x7a, 10, 0, -8, 0),
                i(0x85, 0, 1, 0, 5),
                i(0x85, 0, 1, 0, 11),
                i(0x85, 0, 1, 0, 17),
                i(0x85, 0, 1, 0, 23),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "a circle of a call and a reference",
            -22,
            "recursive call from () to ()",
            vec![
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(6, 0),
                i(0x15, 6, 0, 1, 0),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, -8),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "a circle come to from its second function",
            -22,
            "recursive call from () to ()",
            vec![
                mov(6, 0),
                i(0x15, 6, 0, 4, 0),
                i(24, 2, 4, 0, 11),
                i(0, 0, 0, 0, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, -9),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "a circle, then a chain too large",
            -22,
            "recursive call from () to ()",
            vec![
                i(0x7a, 10, 0, -16, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 8),
                i(0, 0, 0, 0, 0),
                i(0x85, 0, 1, 0, 12),
                i(0x85, 0, 1, 0, 18),
                i(0x85, 0, 1, 0, 24),
                i(0x85, 0, 1, 0, 30),
                i(0x85, 0, 1, 0, 36),
                mov(0, 0),
                exit(),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, -3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "a chain that is a circle past the stack's size",
            -22,
            "recursive call from () to ()",
            vec![
                i(0x7a, 10, 0, -16, 0),
                i(0x85, 0, 1, 0, 4),
                i(0x85, 0, 1, 0, 10),
                i(0x85, 0, 1, 0, 16),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, -18),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "a function called that refers to one of 512 bytes called",
            0,
            "",
            vec![
                i(0x85, 0, 1, 0, 3),
                i(0x85, 0, 1, 0, 9),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -256, 0),
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(24, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                i(0x7a, 10, 0, -512, 0),
                mov(0, 0),
                exit(),
            ],
        ),
        // Its second call is skipped by a jump decided beforehand.
        (
            "two functions in a circle of calls never taken",
            -22,
            "recursive call from () to ()",
            vec![
                mov(6, 0),
                i(0x15, 6, 0, 2, 0),
                i(0x18, 2, 4, 0, 3),
                i(0, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
                mov(6, 0),
                i(0x15, 6, 0, 1, 0),
                i(0x85, 0, 1, 0, 2),
                mov(0, 0),
                exit(),
                mov(6, 0),
                i(0x15, 6, 0, 1, 0),
                i(0x85, 0, 1, 0, -8),
                mov(0, 0),
                exit(),
            ],
        ),
    ];
    for (name, verdict, line, insns) in rows {
        e.put(LOG, &[0; LOG_SIZE as usize]);
        let got = e.load_with(&insns, &ProgAttr::logged(insns.len() as u32));
        assert_eq!(got.min(0), verdict, "{name}");
        if got >= 0 {
            continue;
        }
        let text = e.get(LOG, LOG_SIZE as usize);
        let end = text.iter().position(|&b| b == 0).unwrap();
        let text = String::from_utf8(text[..end].to_vec()).unwrap();
        // The line before the explanation, or before the counts.
        let lines = text
            .lines()
            .take_while(|l| !l.is_empty() && !l.starts_with("processed "));
        assert_eq!(lines.last(), Some(line), "{name}: {text}");
    }
}

/// The trace decides nothing, whatever the ways do; the log's length is
/// the longest the text was, ways that end where another was before them
/// included; and what is written stays in the buffer, up to a page that
/// faults. From master's logs.
#[test]
fn the_trace_only_writes() {
    let mut e = Env::new();
    let array = e.map(2, 4, 8, 1, 0) as i32;
    // None: master ends one of its ways sooner.
    let taken: [(&str, Option<u32>, Vec<Insn>); 3] = [
        (
            "a key in half a slot, ways meet",
            None,
            vec![
                call(7),
                i(0xbc, 6, 0, 0, 0),
                i(0x63, 10, 6, -8, 0),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                call(7),
                i(0x15, 0, 0, 1, 1),
                mov(3, 1),
                i(0x55, 6, 0, 6, 0),
                i(0x18, 1, 1, 0, array),
                i(0x00, 0, 0, 0, 0),
                mov_reg(2, 10),
                add(2, -8),
                call(1),
                i(0x61, 0, 0, 0, 0),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "a longer way second",
            Some(303),
            vec![
                call(7),
                i(0x15, 0, 0, 2, 0),
                mov(0, 0),
                i(0x05, 0, 0, 3, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                exit(),
            ],
        ),
        (
            "a longer way second, after eight",
            Some(1008),
            vec![
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                call(7),
                i(0x15, 0, 0, 2, 0),
                mov(0, 0),
                i(0x05, 0, 0, 12, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                mov(0, 0),
                exit(),
            ],
        ),
    ];
    for (name, length, insns) in taken {
        let n = insns.len() as u32;
        for p in [ProgAttr::new(n), ProgAttr::logged(n)] {
            let level = p.log_level;
            assert!(e.load_with(&insns, &p) >= 0, "{name} at level {level}");
        }
        if let Some(length) = length {
            assert_eq!(e.word(ATTR + 140), length, "{name}");
        }
    }
    let two_ways = [call(7), jeq(0, 0, 1), mov(3, 1), mov(0, 0), exit()];
    const PAGES: u64 = 0x7000_0000;
    let anonymous = MappingKind::Anonymous;
    let at = Some(GuestAddr(PAGES));
    e.m.map_shared(at, 0x4000, Prot::READ_WRITE, anonymous)
        .unwrap();
    // The level, the size, the bytes before the page that faults, what it
    // returns, and what is left there.
    let left = [
        (
            1,
            112,
            112,
            -28,
            "processed 7 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n\0R0=0\n3: R10=fp",
        ),
        (
            1,
            229,
            229,
            0,
            "processed 7 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n\0pc+1 3: R10=fp0\n3: (b7) r0 = 0                        ; R0=0\n4: (95) exit\n\0(b7) r0 = 0                        ; R0=0\n4: (95) exit\n\0",
        ),
        (
            1,
            4096,
            180,
            -14,
            "0: R1=ctx() R10=fp0\n0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n1: (15) if r0 == 0x0 goto pc+1        ; R0=scalar(umin=1)\n2: (b7) r3 = 1                        ;\n3: (b7) r0",
        ),
        (
            9,
            112,
            112,
            -28,
            "processed 7 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n\0pc+1 3: R10=f\0",
        ),
        (
            9,
            4096,
            180,
            -14,
            "0: R1=ctx() R10=fp0\n0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n1: (15) if r0 == 0x0 goto pc+1        ; R0=scalar(umin=1)\n2: (b7) r3 = 1                        ;\n3: (b7) r0",
        ),
    ];
    for (level, size, mapped, returns, left) in left {
        let log = PAGES + 0x4000 - mapped;
        e.put(log, &vec![0; mapped as usize]);
        let p = ProgAttr {
            log_level: level,
            log_size: size,
            log_buf: log,
            ..ProgAttr::logged(5)
        };
        assert_eq!(
            e.load_with(&two_ways, &p).min(0),
            returns,
            "{level} {size} {mapped}"
        );
        assert_eq!(e.word(ATTR + 140), 229);
        let text = String::from_utf8(e.get(log, mapped as usize)).unwrap();
        assert_eq!(text, left, "{level} {size} {mapped}");
    }
}

/// A number copied through every slot of a frame, each long before the
/// next: what each held is worked out along the whole program, up to a
/// limit on the work, so the refusal stays quick to explain.
#[test]
fn a_long_walk_through_the_stack_is_bounded() {
    const BIG: u64 = 0x1000_0000;
    let mut e = Env::new();
    e.m.map_shared(
        Some(GuestAddr(BIG)),
        0x40_0000,
        Prot::READ_WRITE,
        MappingKind::Anonymous,
    )
    .unwrap();
    let mut p = vec![call(7), mov_reg(6, 0), mov(2, 0)];
    p.extend((1..=250).map(|slot| i(0x7a, 10, 0, -8 * slot, 1)));
    for slot in 1..250 {
        p.extend([ldx_dw(1, 10, -8 * slot), i(0x7b, 10, 1, -8 * slot - 8, 0)]);
        for k in 0..16 {
            p.extend([jeq(6, k, 1), add(2, 0)]);
        }
        p.extend(std::iter::repeat_n(mov(2, 0), 1_500));
    }
    p.extend([ldx_dw(1, 10, -2000), ldx_w(0, 1, 0), exit()]);
    e.m.write(GuestAddr(BIG), &p.concat()).unwrap();
    for log_level in [4, 1] {
        let attr = ProgAttr {
            insns: BIG,
            log_level,
            ..ProgAttr::logged(p.len() as u32)
        };
        e.put(ATTR, &attr.bytes());
        // At level 1 the trace fills the log, which has its end.
        let want = if log_level == 1 { -28 } else { -13 };
        assert_eq!(e.call(BPF, [PROG_LOAD, ATTR, 168, 0, 0, 0]), want);
        let text = e.get(LOG, LOG_SIZE as usize);
        let end = text.iter().position(|&b| b == 0).unwrap();
        let text = String::from_utf8(text[..end].to_vec()).unwrap();
        assert!(text.contains("R1 invalid mem access 'scalar'"), "{text}");
        let from = |slot: i32, old: &str| {
            text.contains(&format!(
                "spilled: stack slot fp-{} changed from {old} to",
                8 * slot
            ))
        };
        // The last slot is asked for first, and the first past the limit.
        assert_eq!(from(250, "uninitialized value"), log_level == 1, "{text}");
        assert_eq!(from(2, "integer scalar value 1"), log_level == 1, "{text}");
    }
}

/// At level 1, master explains a refusal of the program's shape or of a
/// helper the type may not use after its line (5ad746166341): its kind,
/// why, the instruction with the two before and after it, and what to do.
/// At level 4 alone it does not.
#[test]
fn a_refusal_of_the_shape_or_a_helper_is_explained_at_level_1() {
    let mut e = Env::new();
    let mut log = |insns: &[Insn], level: u32| {
        e.put(LOG, &[0; 2048]);
        let p = ProgAttr {
            log_level: level,
            ..ProgAttr::logged(insns.len() as u32)
        };
        let r = e.load_with(insns, &p);
        let text = e.get(LOG, 2048);
        let end = text.iter().position(|&b| b == 0).unwrap();
        (r, String::from_utf8(text[..end].to_vec()).unwrap())
    };
    let tail = |n: u32| {
        format!(
            "processed {n} insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0\n"
        )
    };
    let out_of_range = [i(0x05, 0, 0, 5, 0), mov(0, 0), exit()];
    assert_eq!(
        log(&out_of_range, 1),
        (
            -22,
            "jump out of range from insn 0 to 6\n\
             \nVerification failed: Program Structure: Jump out of range\n\
             \nReason:\n  \
             Instruction 0 jumps to instruction 6, but subprogram 0 only contains instructions 0 through 2. A\n  \
             branch target must stay inside the same subprogram.\n\
             \nAt:\n  insn 0\n       | ^-- error: jump out of range\n  \
             Instruction context:\n  >>> 0 | (05) goto pc+5\n      1 | (b7) r0 = 0\n      2 | (95) exit\n\
             \nSuggestion:\n  \
             Keep branch targets within the same subprogram, or use an explicit subprogram call.\n\n"
                .to_owned()
                + &tail(0)
        )
    );
    // Not without level 1.
    assert_eq!(
        log(&out_of_range, 4).1,
        "jump out of range from insn 0 to 6\nverification time 0 usec\nstack depth max 0\n\
         subprog 0 (<unknown>) main insns_self 0 insns_total 0 stack 0\n"
            .to_owned()
            + &tail(0)
    );
    assert_eq!(
        log(&[call(9), mov(0, 0), exit()], 1),
        (
            -22,
            "0: R1=ctx() R10=fp0\n0: (85) call bpf_skb_store_bytes#9\n\
             program of this type cannot use helper bpf_skb_store_bytes#9\n\
             \nVerification failed: Policy: Operation is not allowed\n\
             \nReason:\n  \
             The helper bpf_skb_store_bytes#9 is not allowed: this program type does not allow the helper.\n\
             \nAt:\n  insn 0\n       | ^-- error: policy check failed for helper bpf_skb_store_bytes#9\n  \
             Instruction context:\n  >>> 0 | (85) call bpf_skb_store_bytes#9\n      1 | (b7) r0 = 0\n      \
             2 | (95) exit\n\
             \nSuggestion:\n  \
             Use a helper allowed for this program type, or move the logic to a compatible program type.\n\n"
                .to_owned()
                + &tail(1)
        )
    );
    // The numbers as wide as the last's, and no line past the end.
    let mut far = vec![mov(0, 0); 11];
    far.extend([exit(), exit()]);
    assert_eq!(
        log(&far, 1),
        (
            -22,
            "unreachable insn 12\n\
             \nVerification failed: Program Structure: Unreachable instruction\n\
             \nReason:\n  Instruction 12 is not reachable from the program entry point.\n\
             \nAt:\n  insn 12\n       | ^-- error: unreachable instruction\n  \
             Instruction context:\n      10 | (b7) r0 = 0\n      11 | (95) exit\n  >>> 12 | (95) exit\n\
             \nSuggestion:\n  \
             Remove the unreachable instruction or add valid control flow that reaches it.\n\n"
                .to_owned()
                + &tail(0)
        )
    );
}

/// `insns` loaded with `fds` as the `fd_array`, `cnt` of them bound as the
/// load starts: the result, and the log's line for a refusal.
fn load_bound(e: &mut Env, insns: &[Insn], fds: &[i64], cnt: u32) -> (i64, String) {
    let bytes: Vec<u8> = fds
        .iter()
        .flat_map(|&fd| (fd as i32).to_le_bytes())
        .collect();
    e.put(IN, &bytes);
    let p = ProgAttr {
        fd_array: IN,
        fd_array_cnt: cnt,
        ..ProgAttr::logged(insns.len() as u32)
    };
    let r = e.load_with(insns, &p);
    if r >= 0 {
        e.close(r);
        return (0, String::new());
    }
    e.reason();
    (r, e.lines.pop().unwrap())
}

const OTHER_HASH: &str = "  log program's hash doesn't match map's excl_prog_hash";

/// bpf-prog-excl's rows: a map made with `excl_prog_hash` is the program's
/// of that SHA-256 alone.
#[test]
fn an_exclusive_map_is_for_the_program_of_its_hash() {
    let mut e = Env::new();
    let by_fd = |fd: i64, r0: i32| {
        [
            i(0x18, 1, 1, 0, fd as i32),
            i(0, 0, 0, 0, 0),
            mov(0, r0),
            exit(),
        ]
    };
    // The guest's BY_FD: the hash has no descriptor in it.
    let hash = digest(&by_fd(3, 0));
    assert_eq!(
        hash.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "0bd0168676c7c779bf913a1998c82d13dda46d601363c5a519f463257f0a5a4b"
    );
    let map = e.exclusive(&hash);
    assert!(map >= 0, "{map}");
    assert_eq!(load_bound(&mut e, &by_fd(map, 0), &[], 0).0, 0);
    assert_eq!(
        load_bound(&mut e, &by_fd(map, 1), &[], 0),
        (-13, OTHER_HASH.into())
    );
    // An index in fd_array counts in the hash.
    let by_index = |index| [i(0x18, 1, 5, 0, index), i(0, 0, 0, 0, 0), mov(0, 0), exit()];
    let map = e.exclusive(&digest(&by_index(0)));
    assert_eq!(load_bound(&mut e, &by_index(0), &[map, map], 0).0, 0);
    assert_eq!(
        load_bound(&mut e, &by_index(1), &[map, map], 0),
        (-13, OTHER_HASH.into())
    );
}

/// Where master (55f17779d649) and the test machines' Linux 7.0 decide
/// otherwise, which the differential test so leaves out: 7.0 refuses the
/// first with `EACCES`, takes the second, and gives the hash's line in the
/// third.
#[test]
fn an_exclusive_maps_hash_is_compared_after_the_instructions() {
    let mut e = Env::new();
    let plain = [mov(0, 0), exit()];
    // Bound by fd_array_cnt alone, with the program's hash.
    let map = e.exclusive(&digest(&plain));
    assert_eq!(load_bound(&mut e, &plain, &[map], 1).0, 0);
    assert_eq!(
        load_bound(&mut e, &[mov(0, 1), exit()], &[map], 1),
        (-13, OTHER_HASH.into())
    );
    // Bound so with a hash of zeros, which is no program's.
    let zeros = e.exclusive(&[0; 32]);
    assert_eq!(
        load_bound(&mut e, &plain, &[zeros], 1),
        (-13, OTHER_HASH.into())
    );
    // Another program's map, then an instruction that is none.
    let named = [
        i(0x18, 1, 1, 0, map as i32),
        i(0, 0, 0, 0, 0),
        i(0xff, 0, 0, 0, 0),
        exit(),
    ];
    assert_eq!(
        load_bound(&mut e, &named, &[], 0),
        (-22, "  log unknown opcode ff".into())
    );
    // The hash comes before the program's shape: this one ends in a jump
    // past its end.
    let open = [
        i(0x18, 1, 1, 0, map as i32),
        i(0, 0, 0, 0, 0),
        i(0x05, 0, 0, -1, 0),
        exit(),
    ];
    assert_eq!(load_bound(&mut e, &open, &[], 0), (-13, OTHER_HASH.into()));
}

/// bpf-prog-maps' rows of a map only `fd_array_cnt` binds: it is among the
/// program's map IDs, once however often it is listed, stays while the
/// program is there and goes with it.
#[test]
fn a_map_only_fd_array_binds_lasts_as_long_as_its_program() {
    const MAP_GET_NEXT_ID: u64 = 12;
    const OBJ_GET_INFO_BY_FD: u64 = 15;
    let mut e = Env::new();
    let first_id = |e: &mut Env| {
        e.put(ATTR, &[0; 8]);
        match e.call(BPF, [MAP_GET_NEXT_ID, ATTR, 8, 0, 0, 0]) {
            0 => Some(e.word(ATTR + 4)),
            _ => None,
        }
    };
    let map = e.map(2, 4, 8, 1, 0);
    assert!(map >= 0);
    let id = first_id(&mut e).unwrap();
    e.put(IN, &[(map as i32).to_le_bytes(); 2].concat());
    let p = ProgAttr {
        fd_array: IN,
        fd_array_cnt: 2,
        ..ProgAttr::new(2)
    };
    let prog = e.load_with(&[mov(0, 0), exit()], &p);
    assert!(prog >= 0, "{prog}");
    // nr_map_ids at 52 and map_ids at 56, which asks for two.
    e.put(IN, &[0; 8]);
    e.put(OUT, &[0; 232]);
    e.put(OUT + 52, &2u32.to_le_bytes());
    e.put(OUT + 56, &IN.to_le_bytes());
    let mut a = [0u8; 16];
    a[0..4].copy_from_slice(&(prog as u32).to_le_bytes());
    a[4..8].copy_from_slice(&232u32.to_le_bytes());
    a[8..16].copy_from_slice(&OUT.to_le_bytes());
    e.put(ATTR, &a);
    assert_eq!(e.call(BPF, [OBJ_GET_INFO_BY_FD, ATTR, 16, 0, 0, 0]), 0);
    assert_eq!((e.word(OUT + 52), e.word(IN), e.word(IN + 4)), (1, id, 0));
    e.close(map);
    assert_eq!(first_id(&mut e), Some(id));
    e.close(prog);
    assert_eq!(first_id(&mut e), None);
}

/// `bpf_tail_call` goes to the program at the index, at most 33 times in a
/// run, and goes on past the end or at an empty slot; the verifier checks
/// its arguments, and R0 is not set by it.
#[test]
fn a_tail_call_goes_to_the_program_at_the_index_at_most_33_times() {
    const PROG_ARRAY: u32 = 3;
    let mut e = Env::new();
    let count = e.map(2, 4, 8, 1, 0);
    let jumps = e.map(PROG_ARRAY, 4, 4, 2, 0);
    assert!(count >= 0 && jumps >= 0, "{count} {jumps}");
    let log = |e: &mut Env| {
        let log = e.get(LOG, LOG_SIZE as usize);
        String::from_utf8_lossy(&log[..log.iter().position(|&b| b == 0).unwrap()]).into_owned()
    };
    let load = |e: &mut Env, insns: &[Insn]| {
        e.put(LOG, &[0; LOG_SIZE as usize]);
        e.load_with(insns, &ProgAttr::logged(insns.len() as u32))
    };
    // A program that adds 1 to the count, then calls the program at the
    // index R3 is given by `index`, and gives 7 if it comes back.
    let counting = |index: &[Insn]| {
        let mut p = vec![mov_reg(6, 1)];
        p.extend(key4(count));
        p.extend([
            call(1),
            jeq(0, 0, 3),
            ldx_dw(1, 0, 0),
            add(1, 1),
            stx_dw(0, 1, 0),
            mov_reg(1, 6),
            i(0x18, 2, 1, 0, jumps as i32),
            i(0, 0, 0, 0, 0),
        ]);
        p.extend(index);
        p.extend([call(12), mov(0, 7), exit()]);
        p
    };
    let runs = |e: &mut Env, program: i64| {
        e.put(ATTR, &[0; 32]);
        e.put(IN, &0u32.to_le_bytes());
        let mut a = [0u8; 32];
        a[..4].copy_from_slice(&(count as u32).to_le_bytes());
        a[8..16].copy_from_slice(&IN.to_le_bytes());
        a[16..24].copy_from_slice(&OUT.to_le_bytes());
        // The count before and after the run.
        e.put(ATTR, &a);
        assert_eq!(e.call(BPF, [1, ATTR, 32, 0, 0, 0]), 0);
        let before = e.get(OUT, 8);
        e.packet([0; 6], 0x0806, 64);
        let ran = e.test_run(&TestRun::of(program, 64));
        assert_eq!(ran.result, 0);
        e.put(ATTR, &a);
        assert_eq!(e.call(BPF, [1, ATTR, 32, 0, 0, 0]), 0);
        let after = u64::from_le_bytes(e.get(OUT, 8).try_into().unwrap());
        let before = u64::from_le_bytes(before.try_into().unwrap());
        (ran.retval, after - before)
    };
    let to_itself = load(&mut e, &counting(&[mov(3, 0)]));
    assert!(to_itself >= 0, "{to_itself}: {}", log(&mut e));
    // The array's slot 0 holds it: it runs once and 33 times again, then
    // goes on.
    e.put(IN, &0u32.to_le_bytes());
    e.put(OUT, &(to_itself as u32).to_le_bytes());
    let mut a = [0u8; 32];
    a[..4].copy_from_slice(&(jumps as u32).to_le_bytes());
    a[8..16].copy_from_slice(&IN.to_le_bytes());
    a[16..24].copy_from_slice(&OUT.to_le_bytes());
    e.put(ATTR, &a);
    assert_eq!(e.call(BPF, [2, ATTR, 32, 0, 0, 0]), 0);
    assert_eq!(runs(&mut e, to_itself), (7, 34));
    // An empty slot, an index past the end, and one whose low 32 bits are
    // 0, which is the index: the program there runs 33 times after it.
    let empty = load(&mut e, &counting(&[mov(3, 1)]));
    assert_eq!(runs(&mut e, empty), (7, 1));
    let past = load(&mut e, &counting(&[mov(3, 2)]));
    assert_eq!(runs(&mut e, past), (7, 1));
    let wide = load(&mut e, &counting(&ld64(3, 1 << 32)));
    assert_eq!(runs(&mut e, wide), (7, 34));
    // R0 is not set by the call.
    let mut no_r0 = counting(&[mov(3, 0)]);
    no_r0.remove(no_r0.len() - 2);
    assert_eq!(load(&mut e, &no_r0), -13);
    assert!(log(&mut e).contains("\nR0 !read_ok\n"), "{}", log(&mut e));
    // The arguments: the context, a map, and anything.
    let mut not_context = counting(&[mov(3, 0)]);
    not_context[11] = mov(1, 1);
    assert_eq!(load(&mut e, &not_context), -13);
    let line = log(&mut e);
    assert!(line.contains("\nR1 type=scalar expected=ctx\n"), "{line}");
    let mut no_index = counting(&[]);
    no_index.insert(0, mov(3, 0));
    assert_eq!(load(&mut e, &no_index), -13);
    assert!(log(&mut e).contains("\nR3 !read_ok\n"), "{}", log(&mut e));
    // A map of another type: a line Linux ends with no newline.
    let mut other_map = counting(&[mov(3, 0)]);
    other_map[12] = i(0x18, 2, 1, 0, count as i32);
    assert_eq!(load(&mut e, &other_map), -22);
    let line = log(&mut e);
    assert!(
        line.contains("\nexpected prog array map for tail callprocessed "),
        "{line}"
    );
}

/// A program array (`BPF_MAP_TYPE_PROG_ARRAY`) holds programs by index,
/// given by their descriptors and looked up as their IDs. The first program
/// it meets, as a value or as a program that names it, is its owner, whose
/// type and attach type every other must have. It is no template of a map
/// of maps, has no batch commands, is no map a helper but bpf_tail_call
/// takes, and lets go of its programs when its last descriptor goes.
#[test]
fn a_program_array_holds_programs_like_its_first() {
    const PROG_ARRAY: u32 = 3;
    const MAP_LOOKUP_ELEM: u64 = 1;
    const MAP_UPDATE_ELEM: u64 = 2;
    const MAP_DELETE_ELEM: u64 = 3;
    const MAP_GET_FD_BY_ID: u64 = 14;
    const MAP_LOOKUP_BATCH: u64 = 24;
    const ENOTSUPP: i64 = -524;
    let mut e = Env::new();
    // Its values are descriptors, which a program cannot read or write, and
    // it is not mapped.
    assert_eq!(e.map(PROG_ARRAY, 4, 8, 2, 0), -22);
    assert_eq!(e.map(PROG_ARRAY, 4, 4, 2, 1 << 7), -22);
    assert_eq!(e.map(PROG_ARRAY, 4, 4, 2, 1 << 10), -22);
    let array = e.map(PROG_ARRAY, 4, 4, 2, 0);
    assert!(array >= 0, "{array}");
    let elem = |e: &mut Env, command: u64, fd: i64, key: u32, value: Option<u32>, flags: u64| {
        e.put(IN, &key.to_le_bytes());
        e.put(OUT, &value.unwrap_or(0).to_le_bytes());
        let mut a = [0u8; 32];
        a[..4].copy_from_slice(&(fd as u32).to_le_bytes());
        a[8..16].copy_from_slice(&IN.to_le_bytes());
        // A deletion's attributes end at the key.
        if command != MAP_DELETE_ELEM {
            a[16..24].copy_from_slice(&OUT.to_le_bytes());
        }
        a[24..].copy_from_slice(&flags.to_le_bytes());
        e.put(ATTR, &a);
        e.call(BPF, [command, ATTR, 32, 0, 0, 0])
    };
    let fdinfo = |e: &mut Env, fd: i64| {
        let f = e.open(&format!("/proc/self/fdinfo/{fd}"), 0);
        assert!(f >= 0, "{f}");
        let n = e.call(READ, [f as u64, TEXT, 1023, 0, 0, 0]);
        e.close(f);
        String::from_utf8(e.get(TEXT, n as usize)).unwrap()
    };
    let field = |text: &str, name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.trim_start_matches(['\t', ':']).to_owned())
    };
    let ret0 = [mov(0, 0), exit()];
    let program = e.load_with(&ret0, &ProgAttr::new(2));
    assert!(program >= 0, "{program}");
    let id = field(&fdinfo(&mut e, program), "prog_id").unwrap();
    // bpf_fd_array_map_update_elem: BPF_ANY alone, an index in range, then
    // a program's descriptor.
    let program_fd = Some(program as u32);
    assert_eq!(elem(&mut e, MAP_UPDATE_ELEM, array, 0, program_fd, 1), -22);
    assert_eq!(elem(&mut e, MAP_UPDATE_ELEM, array, 2, program_fd, 0), -7);
    assert_eq!(
        elem(&mut e, MAP_UPDATE_ELEM, array, 0, Some(array as u32), 0),
        -22
    );
    assert_eq!(elem(&mut e, MAP_UPDATE_ELEM, array, 0, Some(999), 0), -9);
    // No owner yet.
    assert_eq!(field(&fdinfo(&mut e, array), "owner_prog_type"), None);
    assert_eq!(elem(&mut e, MAP_UPDATE_ELEM, array, 0, program_fd, 0), 0);
    let info = fdinfo(&mut e, array);
    assert_eq!(field(&info, "owner_prog_type").as_deref(), Some("1"));
    assert_eq!(field(&info, "owner_jited").as_deref(), Some("0"));
    assert_eq!(elem(&mut e, MAP_LOOKUP_ELEM, array, 0, None, 0), 0);
    assert_eq!(e.word(OUT).to_string(), id);
    assert_eq!(elem(&mut e, MAP_LOOKUP_ELEM, array, 1, None, 0), -2);
    // Another attach type is not like the owner, as a value or as a
    // program that names the array.
    let other = e.load_with(
        &ret0,
        &ProgAttr {
            expected_attach_type: 5,
            ..ProgAttr::new(2)
        },
    );
    assert!(other >= 0, "{other}");
    assert_eq!(
        elem(&mut e, MAP_UPDATE_ELEM, array, 1, Some(other as u32), 0),
        -22
    );
    let names = [
        i(0x18, 1, 1, 0, array as i32),
        i(0, 0, 0, 0, 0),
        mov(0, 0),
        exit(),
    ];
    assert_eq!(
        e.load_with(
            &names,
            &ProgAttr {
                expected_attach_type: 5,
                ..ProgAttr::new(4)
            }
        ),
        -22
    );
    let naming = e.load_with(&names, &ProgAttr::new(4));
    assert!(naming >= 0, "{naming}");
    // A helper other than bpf_tail_call takes no program array.
    e.put(LOG, &[0; 1024]);
    let mut lookup = key4(array).to_vec();
    lookup.extend([i(0x85, 0, 0, 0, 1), mov(0, 0), exit()]);
    assert_eq!(
        e.load_with(&lookup, &ProgAttr::logged(lookup.len() as u32)),
        -22
    );
    let log = e.get(LOG, 1024);
    let log =
        String::from_utf8_lossy(&log[..log.iter().position(|&b| b == 0).unwrap()]).into_owned();
    assert!(
        log.contains("\ncannot pass map_type 3 into func bpf_map_lookup_elem#1\n"),
        "{log}"
    );
    // fd_array_map_delete_elem.
    assert_eq!(elem(&mut e, MAP_DELETE_ELEM, array, 2, None, 0), -7);
    assert_eq!(elem(&mut e, MAP_DELETE_ELEM, array, 1, None, 0), -2);
    assert_eq!(elem(&mut e, MAP_DELETE_ELEM, array, 0, None, 0), 0);
    assert_eq!(elem(&mut e, MAP_LOOKUP_ELEM, array, 0, None, 0), -2);
    // No batch commands, and no template of a map of maps.
    let mut batch = [0u8; 56];
    batch[16..24].copy_from_slice(&IN.to_le_bytes());
    batch[24..32].copy_from_slice(&OUT.to_le_bytes());
    batch[32..36].copy_from_slice(&1u32.to_le_bytes());
    batch[36..40].copy_from_slice(&(array as u32).to_le_bytes());
    e.put(ATTR, &batch);
    assert_eq!(e.call(BPF, [MAP_LOOKUP_BATCH, ATTR, 56, 0, 0, 0]), ENOTSUPP);
    let mut a = [0u8; 128];
    for (n, v) in [12u32, 4, 4, 1, 0, array as u32].into_iter().enumerate() {
        a[n * 4..n * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    e.put(ATTR, &a);
    assert_eq!(e.call(BPF, [0, ATTR, 128, 0, 0, 0]), ENOTSUPP);
    // prog_array_map_clear: the last descriptor lets go of the programs,
    // though the program that names it keeps the array.
    assert_eq!(elem(&mut e, MAP_UPDATE_ELEM, array, 0, program_fd, 0), 0);
    let map_id: u32 = field(&fdinfo(&mut e, array), "map_id")
        .unwrap()
        .parse()
        .unwrap();
    e.close(array);
    e.put(ATTR, &[0; 12]);
    e.put(ATTR, &map_id.to_le_bytes());
    let again = e.call(BPF, [MAP_GET_FD_BY_ID, ATTR, 12, 0, 0, 0]);
    assert!(again >= 0, "{again}");
    assert_eq!(elem(&mut e, MAP_LOOKUP_ELEM, again, 0, None, 0), -2);
    // The owner stays.
    assert_eq!(
        field(&fdinfo(&mut e, again), "owner_prog_type").as_deref(),
        Some("1")
    );
}

#[test]
fn a_program_is_found_by_its_id_while_it_is_there() {
    const PROG_GET_NEXT_ID: u64 = 11;
    const PROG_GET_FD_BY_ID: u64 = 13;
    const F_GETFD: u64 = 1;
    let mut e = Env::new();
    // The descriptor's fdinfo names its program's ID.
    let id_of = |e: &mut Env, fd: i64| {
        let f = e.open(&format!("/proc/self/fdinfo/{fd}"), 0);
        assert!(f >= 0, "{f}");
        let n = e.call(READ, [f as u64, TEXT, 1023, 0, 0, 0]);
        e.close(f);
        let text = String::from_utf8(e.get(TEXT, n as usize)).unwrap();
        text.lines()
            .find_map(|l| l.strip_prefix("prog_id:\t"))
            .unwrap()
            .parse::<u32>()
            .unwrap()
    };
    let next_id = |e: &mut Env, start: u32| {
        e.put(ATTR, &[0; 8]);
        e.put(ATTR, &start.to_le_bytes());
        match e.call(BPF, [PROG_GET_NEXT_ID, ATTR, 8, 0, 0, 0]) {
            0 => Ok(e.word(ATTR + 4)),
            r => Err(r),
        }
    };
    let by_id = |e: &mut Env, id: u32| {
        e.put(ATTR, &[0; 12]);
        e.put(ATTR, &id.to_le_bytes());
        e.call(BPF, [PROG_GET_FD_BY_ID, ATTR, 12, 0, 0, 0])
    };
    let first = e.load_with(&[mov(0, 0), exit()], &ProgAttr::new(2));
    let second = e.load_with(&[mov(0, 1), exit()], &ProgAttr::new(2));
    assert!(first >= 0 && second >= 0, "{first} {second}");
    let (a, b) = (id_of(&mut e, first), id_of(&mut e, second));
    // A map's ID is no program's: the two count apart.
    let map = e.map(2, 4, 8, 1, 0);
    assert!(map >= 0);
    assert_eq!(next_id(&mut e, 0), Ok(a));
    assert_eq!(next_id(&mut e, a), Ok(b));
    assert_eq!(next_id(&mut e, b), Err(-2));
    assert_eq!(next_id(&mut e, 0x7fff_ffff), Err(-22));
    e.put(ATTR, &[0; 8]);
    e.put(ATTR + 4, &[1]);
    assert_eq!(e.call(BPF, [PROG_GET_NEXT_ID, ATTR, 8, 0, 0, 0]), 0);
    // No field past prog_id: open_flags, which a map's ID takes, is EINVAL.
    e.put(ATTR, &[0; 12]);
    e.put(ATTR, &a.to_le_bytes());
    e.put(ATTR + 8, &[1]);
    assert_eq!(e.call(BPF, [PROG_GET_FD_BY_ID, ATTR, 12, 0, 0, 0]), -22);
    assert_eq!(by_id(&mut e, 0), -2);
    assert_eq!(by_id(&mut e, b + 1000), -2);
    // A new descriptor of the same program, close-on-exec.
    let again = by_id(&mut e, a);
    assert!(again >= 0, "{again}");
    assert_eq!(id_of(&mut e, again), a);
    assert_eq!(e.call(FCNTL, [again as u64, F_GETFD, 0, 0, 0, 0]), 1);
    // The program stays while a descriptor has it.
    e.close(first);
    assert_eq!(next_id(&mut e, 0), Ok(a));
    e.close(again);
    assert_eq!(next_id(&mut e, 0), Ok(b));
    assert_eq!(by_id(&mut e, a), -2);
    // CAP_SYS_ADMIN alone, after the attributes are checked.
    e.t.state.credentials.effective = 0;
    assert_eq!(next_id(&mut e, 0), Err(-1));
    assert_eq!(by_id(&mut e, b), -1);
    assert_eq!(next_id(&mut e, 0x7fff_ffff), Err(-22));
}

#[test]
fn a_programs_information_is_what_linux_gives_without_a_jit() {
    const OBJ_GET_INFO_BY_FD: u64 = 15;
    const PROG_BIND_MAP: u64 = 35;
    // struct bpf_prog_info: its size, and the end of attach_btf_id.
    const SIZE: u32 = 232;
    const KNOWN: u64 = 228;
    let host = Arc::new(paludarium_host::testing::RecordingHost::new());
    let boot = paludarium_host::ClockId::Boottime;
    host.set_clock(boot, 5_000_000_100);
    let mut e = Env::on(host.clone());
    let info = |e: &mut Env, fd: i64, len: u32| {
        let mut a = [0u8; 16];
        a[0..4].copy_from_slice(&(fd as u32).to_le_bytes());
        a[4..8].copy_from_slice(&len.to_le_bytes());
        a[8..16].copy_from_slice(&OUT.to_le_bytes());
        e.put(ATTR, &a);
        e.call(BPF, [OBJ_GET_INFO_BY_FD, ATTR, 16, 0, 0, 0])
    };
    let half = |e: &Env, at: u64| e.word(OUT + at);
    let map_id = |e: &mut Env, fd: i64| {
        e.put(OUT, &[0; SIZE as usize]);
        assert_eq!(info(e, fd, 8), 0);
        e.word(OUT + 4)
    };
    let used = e.map(2, 4, 8, 1, 0);
    let bound = e.map(2, 4, 8, 1, 0);
    let (used_id, bound_id) = (map_id(&mut e, used), map_id(&mut e, bound));
    let mut p = ProgAttr::new(4);
    p.prog_name[..5].copy_from_slice(b"named");
    let insns = [
        i(0x18, 1, 1, 0, used as i32),
        i(0, 0, 0, 0, 0),
        mov(0, 0),
        exit(),
    ];
    let prog = e.load_with(&insns, &p);
    assert!(prog >= 0, "{prog}");
    host.set_clock(boot, 9_000_000_000);
    let mut b = [0u8; 12];
    b[0..4].copy_from_slice(&(prog as u32).to_le_bytes());
    b[4..8].copy_from_slice(&(bound as u32).to_le_bytes());
    e.put(ATTR, &b);
    assert_eq!(e.call(BPF, [PROG_BIND_MAP, ATTR, 12, 0, 0, 0]), 0);
    // The caller's own fields: two map IDs asked for, and a prog_tags of
    // one.
    let ask = |e: &mut Env| {
        e.put(OUT, &[0; SIZE as usize]);
        e.put(OUT + 52, &2u32.to_le_bytes());
        e.put(OUT + 56, &ARG.to_le_bytes());
        e.put(OUT + 180, &1u32.to_le_bytes());
        e.put(OUT + 184, &IN.to_le_bytes());
        e.put(ARG, &[0; 8]);
        e.put(IN, &[0; 8]);
    };
    ask(&mut e);
    assert_eq!(info(&mut e, prog, SIZE), 0);
    assert_eq!(e.word(ATTR + 4), SIZE);
    assert_eq!(half(&e, 0), PROG_SOCKET_FILTER);
    let id = half(&e, 4);
    assert!(id > 0);
    let tag = e.get(OUT + 8, 8);
    assert_eq!(e.get(IN, 8), tag);
    assert_ne!(tag, [0; 8]);
    // No JIT and no instructions given back: both lengths 0, one
    // function.
    assert_eq!((half(&e, 16), half(&e, 20)), (0, 0));
    // load_time: the boot-time clock as the program was loaded.
    assert_eq!(e.get(OUT + 40, 8), 5_000_000_100u64.to_le_bytes());
    assert_eq!(half(&e, 48), 0, "created_by_uid");
    assert_eq!(half(&e, 52), 2);
    assert_eq!((e.word(ARG), e.word(ARG + 4)), (used_id, bound_id));
    assert_eq!(&e.get(OUT + 64, 16)[..6], b"named\0");
    assert_eq!(half(&e, 84) & 1, 1, "gpl_compatible");
    assert_eq!((half(&e, 104), half(&e, 108)), (1, 1));
    // bpf_func_info, bpf_line_info and a jited line's sizes.
    assert_eq!((half(&e, 132), half(&e, 172), half(&e, 176)), (8, 16, 8));
    assert_eq!(half(&e, 180), 1);
    // The verifier counts the two-slot map load once.
    assert_eq!(half(&e, 216), 3, "verified_insns");
    // One map ID asked for: one written, both counted.
    ask(&mut e);
    e.put(OUT + 52, &1u32.to_le_bytes());
    assert_eq!(info(&mut e, prog, SIZE), 0);
    assert_eq!(
        (half(&e, 52), e.word(ARG), e.word(ARG + 4)),
        (2, used_id, 0)
    );
    // A shorter structure is written to its length.
    ask(&mut e);
    assert_eq!(info(&mut e, prog, 8), 0);
    assert_eq!((e.word(ATTR + 4), half(&e, 4), half(&e, 52)), (8, id, 2));
    // Past attach_btf_id, the caller's bytes must be 0 (E2BIG), as far as
    // it says; the padding after it too, as master and the test machines
    // check.
    ask(&mut e);
    e.put(OUT + KNOWN, &[1]);
    assert_eq!(info(&mut e, prog, SIZE), -7);
    ask(&mut e);
    e.put(OUT + 300, &[1]);
    assert_eq!(info(&mut e, prog, 301), -7);
    assert_eq!(info(&mut e, prog, 300), 0);
    assert_eq!(e.word(ATTR + 4), SIZE);
    // A record size other than Linux's is EINVAL.
    ask(&mut e);
    e.put(OUT + 132, &4u32.to_le_bytes());
    assert_eq!(info(&mut e, prog, SIZE), -22);
    // Without CAP_BPF, the lengths and counts of what is dumped are 0, and
    // what comes after them is the caller's.
    e.t.state.credentials.effective = 0;
    ask(&mut e);
    assert_eq!(info(&mut e, prog, SIZE), 0);
    assert_eq!((half(&e, 104), half(&e, 108), half(&e, 180)), (0, 0, 1));
    assert_eq!(e.get(IN, 8), [0; 8]);
    assert_eq!((half(&e, 4), half(&e, 52)), (id, 2));
}

/// `BPF_OBJ_PIN` keeps a program, with the maps it uses, in a file of a BPF
/// file system, and `BPF_OBJ_GET` opens it again, read and write whatever
/// access it asks the file for (`bpf_obj_get_user`).
#[test]
fn a_pinned_program_stays_with_its_maps_until_its_last_name_goes() {
    const MKDIR: u64 = 83;
    const UNLINK: u64 = 87;
    const CHMOD: u64 = 90;
    const MOUNT: u64 = 165;
    const UMOUNT: u64 = 166;
    const OBJ_PIN: u64 = 6;
    const OBJ_GET: u64 = 7;
    const PROG_GET_FD_BY_ID: u64 = 13;
    const MAP_GET_FD_BY_ID: u64 = 14;
    const RDONLY: u32 = 1 << 3;
    const WRONLY: u32 = 1 << 4;
    const F_GETFD: u64 = 1;
    const F_GETFL: u64 = 3;
    let mut e = Env::new();
    let path = |e: &mut Env, text: &str| e.put(PATH, format!("{text}\0").as_bytes());
    let object = |e: &mut Env, command: u64, name: &str, fd: i64, flags: u32| {
        path(e, name);
        let mut a = [0u8; 20];
        a[0..8].copy_from_slice(&PATH.to_le_bytes());
        a[8..12].copy_from_slice(&(fd as u32).to_le_bytes());
        a[12..16].copy_from_slice(&flags.to_le_bytes());
        e.put(ATTR, &a);
        e.call(BPF, [command, ATTR, 20, 0, 0, 0])
    };
    let by_id = |e: &mut Env, command: u64, id: u32| {
        e.put(ATTR, &[0; 12]);
        e.put(ATTR, &id.to_le_bytes());
        e.call(BPF, [command, ATTR, 12, 0, 0, 0])
    };
    let fdinfo = |e: &mut Env, fd: i64| {
        let f = e.open(&format!("/proc/self/fdinfo/{fd}"), 0);
        let n = e.call(READ, [f as u64, TEXT, 1023, 0, 0, 0]);
        e.close(f);
        String::from_utf8(e.get(TEXT, n as usize)).unwrap()
    };
    let number = |text: &str, name: &str| -> u32 {
        let line = text.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        line.trim().parse().unwrap()
    };
    path(&mut e, "/pins");
    e.put(ARG, b"bpf\0");
    assert_eq!(e.call(MKDIR, [PATH, 0o755, 0, 0, 0, 0]), 0);
    assert_eq!(e.call(MOUNT, [ARG, PATH, ARG, 0, 0, 0]), 0);

    let map = e.map(2, 4, 8, 1, 0);
    let map_id = number(&fdinfo(&mut e, map), "map_id:");
    let insns = [
        i(0x18, 1, 1, 0, map as i32),
        i(0, 0, 0, 0, 0),
        mov(0, 0),
        exit(),
    ];
    let prog = e.load_with(&insns, &ProgAttr::new(4));
    assert!(prog >= 0, "{prog}");
    let info = fdinfo(&mut e, prog);
    let id = number(&info, "prog_id:");

    assert_eq!(object(&mut e, OBJ_PIN, "/pins/p", prog, 0), 0);
    assert_eq!(object(&mut e, OBJ_PIN, "/pins/p", prog, 0), -17);
    assert_eq!(object(&mut e, OBJ_PIN, "/pins/q", prog, RDONLY), -22);
    assert_eq!(object(&mut e, OBJ_PIN, "/pins/m", map, 0), 0);
    assert_eq!(e.open("/pins/p", 0), -5);

    // Each access asks the file for itself; the descriptor is the same.
    for flags in [0, RDONLY, WRONLY] {
        let got = object(&mut e, OBJ_GET, "/pins/p", 0, flags);
        assert!(got >= 0, "{flags:#x}: {got}");
        assert_eq!(fdinfo(&mut e, got), info);
        assert_eq!(e.call(FCNTL, [got as u64, F_GETFL, 0, 0, 0, 0]) & 3, 2);
        assert_eq!(e.call(FCNTL, [got as u64, F_GETFD, 0, 0, 0, 0]), 1);
        e.close(got);
    }
    assert_eq!(object(&mut e, OBJ_GET, "/pins/p", 0, RDONLY | WRONLY), -22);

    // The file gives what was pinned there, a program or a map.
    let (a, _) = e.pair();
    let got = object(&mut e, OBJ_GET, "/pins/m", 0, 0);
    assert_eq!(number(&fdinfo(&mut e, got), "map_id:"), map_id);
    assert_eq!(e.attach(a, got), -22);
    e.close(got);
    let got = object(&mut e, OBJ_GET, "/pins/p", 0, 0);
    assert_eq!(e.attach(a, got), 0);
    assert_eq!(e.set(a, SO_DETACH_FILTER, &[0; 4]), 0);
    e.close(got);

    // The name alone keeps the program and the map it uses.
    path(&mut e, "/pins/m");
    assert_eq!(e.call(UNLINK, [PATH, 0, 0, 0, 0, 0]), 0);
    e.close(map);
    e.close(prog);
    for (command, id) in [(PROG_GET_FD_BY_ID, id), (MAP_GET_FD_BY_ID, map_id)] {
        let kept = by_id(&mut e, command, id);
        assert!(kept >= 0, "{command}: {kept}");
        e.close(kept);
    }
    // A descriptor keeps it once the name is gone.
    let got = object(&mut e, OBJ_GET, "/pins/p", 0, 0);
    path(&mut e, "/pins/p");
    assert_eq!(e.call(UNLINK, [PATH, 0, 0, 0, 0, 0]), 0);
    assert_eq!(object(&mut e, OBJ_GET, "/pins/p", 0, 0), -2);
    let kept = by_id(&mut e, PROG_GET_FD_BY_ID, id);
    assert!(kept >= 0, "{kept}");
    e.close(kept);
    // Pinned again from it, until the file system goes.
    assert_eq!(object(&mut e, OBJ_PIN, "/pins/again", got, 0), 0);
    e.close(got);
    let kept = by_id(&mut e, PROG_GET_FD_BY_ID, id);
    assert!(kept >= 0, "{kept}");
    e.close(kept);

    // Another user needs the access asked for, and no capability.
    path(&mut e, "/pins/again");
    assert_eq!(e.call(CHMOD, [PATH, 0o644, 0, 0, 0, 0]), 0);
    let root = e.t.state.credentials.clone();
    assert_eq!(e.call(SETRESUID, [u64::MAX, 1000, u64::MAX, 0, 0, 0]), 0);
    assert_eq!(object(&mut e, OBJ_GET, "/pins/again", 0, 0), -13);
    assert_eq!(object(&mut e, OBJ_GET, "/pins/again", 0, WRONLY), -13);
    let got = object(&mut e, OBJ_GET, "/pins/again", 0, RDONLY);
    assert!(got >= 0, "{got}");
    assert_eq!(e.call(FCNTL, [got as u64, F_GETFL, 0, 0, 0, 0]) & 3, 2);
    assert_eq!(object(&mut e, OBJ_PIN, "/pins/theirs", got, 0), 0);
    e.close(got);
    e.t.state.credentials = root;

    path(&mut e, "/pins");
    assert_eq!(e.call(UMOUNT, [PATH, 0, 0, 0, 0, 0]), 0);
    assert_eq!(by_id(&mut e, PROG_GET_FD_BY_ID, id), -2);
    assert_eq!(by_id(&mut e, MAP_GET_FD_BY_ID, map_id), -2);
}

/// What the causal path of a refused program names, by its marks.
fn causes_of(e: &mut Env, insns: &[Insn]) -> Vec<String> {
    e.put(LOG, &[0; LOG_SIZE as usize]);
    assert_eq!(
        e.load_with(insns, &ProgAttr::logged(insns.len() as u32)),
        -13
    );
    let text = e.get(LOG, LOG_SIZE as usize);
    let end = text.iter().position(|&b| b == 0).unwrap();
    let text = String::from_utf8(text[..end].to_vec()).unwrap();
    let causes = &text[text.find("Causal path:").unwrap()..text.find("Suggestion:").unwrap()];
    // A mark and the lines it goes on in, which are indented more.
    let mut marks: Vec<String> = Vec::new();
    let mut on = false;
    for line in causes.lines().map(str::trim_start) {
        if let Some(mark) = line.strip_prefix("| ^-- ") {
            marks.push(mark.to_owned());
            on = true;
        } else if let Some(more) = line.strip_prefix("|     ").filter(|_| on) {
            let mark = marks.last_mut().unwrap();
            mark.push(' ');
            mark.push_str(more.trim_start());
        } else {
            on = false;
        }
    }
    marks
}

/// Master names as the value before a write the one the register held, or
/// an uninitialized value where it had forgotten it. A function's walk back
/// ends in it if anything happened to the register there, and a caller's goes on over the call. Texts from
/// master's output.
#[test]
fn a_value_before_a_write_is_the_one_master_has_not_forgotten() {
    let mut e = Env::new();
    let mut marks = |insns: &[Insn]| causes_of(&mut e, insns);
    let f = |off: i32| i(0x85, 0, 1, 0, off);
    let read = |reg: u8| ldx_w(0, reg, 0);
    let update = |reg: u8, old: &str, new: i64| {
        let old = match old {
            "" => "uninitialized value".to_owned(),
            v => format!("integer scalar value {v}"),
        };
        format!("update: R{reg} changed from {old} to integer scalar value {new}")
    };
    let rows: &[(&str, Vec<Insn>, Vec<String>)] = &[
        (
            "callee R1, the context",
            vec![f(2), mov(0, 0), exit(), mov(1, 0), read(1), exit()],
            vec![update(1, "", 0)],
        ),
        (
            "callee R2, a number",
            vec![
                mov(2, 4),
                f(2),
                mov(0, 0),
                exit(),
                mov(2, 0),
                read(2),
                exit(),
            ],
            vec![update(2, "", 0)],
        ),
        (
            "callee R5, a number",
            vec![
                mov(5, 4),
                f(2),
                mov(0, 0),
                exit(),
                mov(5, 0),
                read(5),
                exit(),
            ],
            vec![update(5, "", 0)],
        ),
        (
            "callee R1 written twice",
            vec![
                f(2),
                mov(0, 0),
                exit(),
                mov(1, 0),
                add(1, 1),
                read(1),
                exit(),
            ],
            vec![update(1, "", 0), update(1, "0", 1)],
        ),
        (
            "callee R1 added to",
            vec![
                mov(1, 5),
                f(2),
                mov(0, 0),
                exit(),
                add(1, 1),
                read(1),
                exit(),
            ],
            vec![update(1, "5", 6)],
        ),
        (
            "callee copy of an argument",
            vec![
                mov(2, 4),
                f(2),
                mov(0, 0),
                exit(),
                mov_reg(1, 2),
                read(1),
                exit(),
            ],
            vec![update(1, "", 4)],
        ),
        (
            "callee R6",
            vec![
                mov(6, 1),
                f(2),
                mov(0, 0),
                exit(),
                mov(6, 0),
                read(6),
                exit(),
            ],
            vec![update(6, "", 0)],
        ),
        (
            "two calls deep",
            vec![f(1), exit(), f(1), exit(), mov(1, 0), read(1), exit()],
            vec![update(1, "", 0)],
        ),
        (
            "caller R6 after the call",
            vec![
                mov(6, 1),
                f(3),
                mov(6, 0),
                read(6),
                exit(),
                mov(0, 0),
                exit(),
            ],
            vec![update(6, "", 0)],
        ),
        (
            "caller R2 after the call",
            vec![
                mov(2, 4),
                f(3),
                mov(2, 0),
                read(2),
                exit(),
                mov(0, 0),
                exit(),
            ],
            vec![update(2, "", 0)],
        ),
        (
            "middle R6 after the call",
            vec![
                f(1),
                exit(),
                mov(6, 1),
                f(3),
                mov(6, 0),
                read(6),
                exit(),
                mov(0, 0),
                exit(),
            ],
            vec![update(6, "", 0)],
        ),
        (
            "callee mov twice",
            vec![
                f(2),
                mov(0, 0),
                exit(),
                mov(1, 0),
                mov(1, 1),
                read(1),
                exit(),
            ],
            vec![update(1, "0", 1)],
        ),
        (
            "callee R1 second, after R2",
            vec![
                f(2),
                mov(0, 0),
                exit(),
                mov(2, 0),
                mov(1, 0),
                read(1),
                exit(),
            ],
            vec![update(1, "", 0)],
        ),
        (
            "callee mov after add",
            vec![
                mov(1, 5),
                f(2),
                mov(0, 0),
                exit(),
                add(1, 1),
                mov(1, 0),
                read(1),
                exit(),
            ],
            vec![update(1, "6", 0)],
        ),
        (
            "callee add after mov of another",
            vec![
                mov(1, 5),
                f(2),
                mov(0, 0),
                exit(),
                mov(2, 0),
                add(1, 1),
                read(1),
                exit(),
            ],
            vec![update(1, "5", 6)],
        ),
        (
            "caller mov twice, no call",
            vec![mov(6, 1), mov(6, 0), read(6), exit()],
            vec![update(6, "1", 0)],
        ),
        (
            "caller mov a step after the call",
            vec![
                mov(6, 1),
                f(4),
                mov(7, 0),
                mov(6, 0),
                read(6),
                exit(),
                mov(0, 0),
                exit(),
            ],
            vec![update(6, "", 0)],
        ),
        (
            "caller add after the call",
            vec![
                mov(6, 1),
                f(3),
                add(6, 1),
                read(6),
                exit(),
                mov(0, 0),
                exit(),
            ],
            vec![update(6, "", 1), update(6, "1", 2)],
        ),
        (
            "caller mov after a helper",
            vec![mov(6, 1), call(7), mov(6, 0), read(6), exit()],
            vec![update(6, "", 0)],
        ),
        (
            "caller mov twice after the call",
            vec![
                mov(6, 1),
                f(4),
                mov(6, 2),
                mov(6, 0),
                read(6),
                exit(),
                mov(0, 0),
                exit(),
            ],
            vec![update(6, "2", 0)],
        ),
        (
            "callee copy then mov",
            vec![
                mov(2, 4),
                f(2),
                mov(0, 0),
                exit(),
                mov_reg(1, 2),
                mov(1, 0),
                read(1),
                exit(),
            ],
            vec![update(1, "4", 0)],
        ),
    ];
    for (name, insns, want) in rows {
        assert_eq!(&marks(insns), want, "{name}");
    }
    // A number written again over what the function gave nothing is an
    // update, though the register held it.
    let passed = [
        mov(1, 0),
        f(2),
        mov(0, 0),
        exit(),
        mov(1, 0),
        read(1),
        exit(),
    ];
    assert_eq!(marks(&passed), [update(1, "", 0)]);
    let kept = [mov(6, 1), call(7), mov(6, 1), read(6), exit()];
    assert_eq!(marks(&kept), [update(6, "", 1)]);
    // A caller's walk leaves out what the function did to its own R6, and
    // lists the branches it took; a function's walk stops where it began,
    // before its caller's branches.
    let own = [
        mov(6, 1),
        f(3),
        add(6, 1),
        read(6),
        exit(),
        mov(6, 7),
        mov(0, 0),
        exit(),
    ];
    assert_eq!(marks(&own), [update(6, "", 1), update(6, "1", 2)]);
    let branch = "branch: took the false branch of this conditional, goto not followed";
    let len = ldx_w(2, 1, 0);
    let below = [
        mov(6, 0),
        f(3),
        add(6, 1),
        read(6),
        exit(),
        len,
        jeq(2, 0, 1),
        mov(0, 0),
        mov(0, 0),
        exit(),
    ];
    assert_eq!(
        marks(&below),
        [update(6, "", 0), branch.to_owned(), update(6, "0", 1)]
    );
    let above = [
        len,
        jeq(2, 0, 1),
        mov(9, 0),
        mov(1, 5),
        f(2),
        mov(0, 0),
        exit(),
        add(1, 1),
        read(1),
        exit(),
    ];
    assert_eq!(marks(&above), [update(1, "5", 6)]);
    // A return is an update of the caller's R0 at the function's exit,
    // where nothing was, and the walk goes on in the function's R0.
    let third = [update(0, "", 3), update(0, "", 3)];
    let plus = |rest: &[String]| [&third[..], rest].concat();
    let r0 = |insns: &[Insn]| [insns, &[mov(0, 3), exit()]].concat();
    let fourth = [update(0, "", 3), update(0, "3", 4), update(0, "", 4)];
    let nothing = "update: R0 changed from uninitialized value to uninitialized value";
    let unknown =
        "update: R0 changed from uninitialized value to integer scalar with unknown value";
    let learned = i(0x55, 6, 0, 1, 5);
    let rows: &[(&str, Vec<Insn>, Vec<String>)] = &[
        ("a result", r0(&[f(2), read(0), exit()]), third.to_vec()),
        (
            "a result added to",
            r0(&[f(3), add(0, 1), read(0), exit()]),
            plus(&[update(0, "3", 4)]),
        ),
        (
            "a result copied",
            r0(&[f(3), mov_reg(6, 0), read(6), exit()]),
            plus(&[update(6, "", 3)]),
        ),
        (
            "a result over a number",
            r0(&[mov(0, 9), f(2), read(0), exit()]),
            third.to_vec(),
        ),
        (
            "a result, the same",
            r0(&[mov(0, 3), f(2), read(0), exit()]),
            third.to_vec(),
        ),
        (
            "a result written over",
            r0(&[f(3), mov(0, 1), read(0), exit()]),
            vec![update(0, "", 1)],
        ),
        (
            "added to in it",
            vec![f(2), read(0), exit(), mov(0, 3), add(0, 1), exit()],
            fourth.to_vec(),
        ),
        (
            "no R0 set",
            vec![f(2), read(0), exit(), exit()],
            vec![nothing.into()],
        ),
        (
            "a branch in it",
            vec![
                f(2),
                read(0),
                exit(),
                ldx_w(2, 1, 0),
                mov(0, 3),
                jeq(2, 0, 1),
                add(0, 1),
                exit(),
            ],
            vec![
                update(0, "", 3),
                branch.into(),
                update(0, "3", 4),
                update(0, "", 4),
            ],
        ),
        (
            "moved twice",
            vec![mov(6, 1), mov(6, 1), read(6), exit()],
            vec![update(6, "1", 1)],
        ),
        (
            "copied after a helper",
            vec![
                mov(6, 1),
                mov(7, 1),
                call(7),
                mov_reg(6, 7),
                read(6),
                exit(),
            ],
            vec![update(7, "", 1), update(6, "", 1)],
        ),
        (
            "a second helper's result",
            vec![call(7), call(7), read(0), exit()],
            vec![unknown.into()],
        ),
        (
            "a helper's result over a number",
            vec![mov(0, 5), call(7), read(0), exit()],
            vec![unknown.replace("uninitialized value", "integer scalar value 5")],
        ),
        (
            "a helper's result moved over",
            vec![call(7), mov(0, 5), read(0), exit()],
            vec![update(0, "", 5)],
        ),
        (
            "learned, written over",
            vec![ldx_w(6, 1, 0), learned, mov(6, 0), read(6), exit()],
            vec![update(6, "5", 0)],
        ),
        (
            "the next function's",
            vec![
                f(4),
                mov(1, 5),
                f(7),
                mov(0, 0),
                exit(),
                ldx_w(2, 1, 0),
                jeq(2, 0, 1),
                mov(0, 0),
                mov(0, 0),
                exit(),
                add(1, 1),
                read(1),
                exit(),
            ],
            vec![update(1, "5", 6)],
        ),
        (
            "two calls deep",
            vec![
                mov(6, 0),
                f(3),
                add(6, 1),
                read(6),
                exit(),
                f(1),
                exit(),
                ldx_w(2, 1, 0),
                jeq(2, 0, 1),
                mov(0, 0),
                mov(0, 0),
                exit(),
            ],
            vec![update(6, "", 0), branch.into(), update(6, "0", 1)],
        ),
        (
            "cleared in a function",
            vec![mov(2, 4), f(2), read(2), exit(), call(7), exit()],
            vec![update(2, "", 4)],
        ),
    ];
    for (name, insns, want) in rows {
        assert_eq!(&marks(insns), want, "{name}");
    }
    // Master forgets a register no way on reads, where a function called
    // begins, after a call, at a conditional jump and where a jump lands.
    let rows: &[(&str, Vec<Insn>, &[&str])] = &[
        (
            "learned in a function, written over",
            vec![
                ldx_w(1, 1, 0),
                f(2),
                mov(0, 0),
                exit(),
                i(0x55, 1, 0, 1, 5),
                mov(1, 0),
                read(1),
                exit(),
            ],
            &["update: R1 changed from integer scalar value 5 to integer scalar value 0"],
        ),
        (
            "0 added, then written over",
            vec![mov(6, 5), call(7), add(6, 0), mov(6, 1), read(6), exit()],
            &["update: R6 changed from integer scalar value 5 to integer scalar value 1"],
        ),
        (
            "read by a move",
            vec![
                mov(6, 5),
                call(7),
                mov_reg(7, 6),
                mov(6, 1),
                read(6),
                exit(),
            ],
            &["update: R6 changed from integer scalar value 5 to integer scalar value 1"],
        ),
        (
            "read as a pointer",
            vec![
                mov_reg(6, 1),
                call(7),
                ldx_w(2, 6, 0),
                mov(6, 1),
                read(6),
                exit(),
            ],
            &["update: R6 changed from context pointer at offset 0 to integer scalar value 1"],
        ),
        (
            "compared, nothing learned",
            vec![
                ldx_w(6, 1, 0),
                call(7),
                jeq(6, 7, 1),
                mov(9, 0),
                mov(6, 1),
                read(6),
                exit(),
            ],
            &["update: R6 changed from uninitialized value to integer scalar value 1"],
        ),
        (
            "a copy of it compared",
            vec![
                ldx_w(6, 1, 0),
                mov_reg(7, 6),
                call(7),
                i(0x55, 7, 0, 1, 5),
                mov(6, 1),
                read(6),
                exit(),
            ],
            &["update: R6 changed from integer scalar value 5 to integer scalar value 1"],
        ),
        (
            "the way taken learned",
            vec![
                ldx_w(6, 1, 0),
                call(7),
                jeq(6, 5, 2),
                mov(0, 0),
                exit(),
                mov(6, 1),
                read(6),
                exit(),
            ],
            &["update: R6 changed from uninitialized value to integer scalar value 1"],
        ),
        (
            "a helper's result learned",
            vec![call(7), i(0x55, 0, 0, 1, 5), mov(0, 1), read(0), exit()],
            &["update: R0 changed from integer scalar value 5 to integer scalar value 1"],
        ),
        (
            "a packet load after a helper",
            vec![mov_reg(6, 1), call(7), i(0x20, 0, 0, 0, 0), read(0), exit()],
            &[
                "update: R0 changed from integer scalar with unknown value to integer scalar with unknown value",
            ],
        ),
        (
            "dead at a jump itself",
            vec![
                ldx_w(7, 1, 0),
                mov(6, 5),
                jeq(7, 3, 2),
                mov(6, 1),
                read(6),
                mov(6, 2),
                read(6),
                exit(),
            ],
            &["update: R6 changed from uninitialized value to integer scalar value 1"],
        ),
        (
            "read where the jump goes",
            vec![
                ldx_w(7, 1, 0),
                mov(6, 5),
                jeq(7, 3, 2),
                mov(6, 1),
                read(6),
                read(6),
                exit(),
            ],
            &["update: R6 changed from integer scalar value 5 to integer scalar value 1"],
        ),
        (
            "dead at a goto's target",
            vec![
                ldx_w(7, 1, 0),
                mov(6, 5),
                jeq(7, 3, 2),
                mov(9, 0),
                i(0x05, 0, 0, 1, 0),
                mov(9, 0),
                mov(6, 1),
                read(6),
                exit(),
            ],
            &["update: R6 changed from uninitialized value to integer scalar value 1"],
        ),
        (
            "read only where a known jump never goes",
            vec![
                mov(7, 5),
                mov(6, 5),
                call(7),
                mov(7, 5),
                i(0x55, 7, 0, 2, 5),
                mov(6, 1),
                read(6),
                read(6),
                exit(),
            ],
            &["update: R6 changed from uninitialized value to integer scalar value 1"],
        ),
        (
            "read only where a jump known on the walk never goes",
            vec![
                mov(6, 5),
                call(7),
                jeq(10, 0, 2),
                mov(6, 1),
                read(6),
                read(6),
                exit(),
            ],
            &["update: R6 changed from integer scalar value 5 to integer scalar value 1"],
        ),
        (
            "R1 dead at a target, then a helper of no argument",
            vec![
                ldx_w(7, 1, 0),
                mov(1, 5),
                jeq(7, 3, 1),
                mov(9, 0),
                call(7),
                read(1),
                exit(),
            ],
            &[
                "update: R1 changed from context pointer at offset 0 to integer scalar value 5",
                "branch: took the false branch of this conditional, goto not followed",
            ],
        ),
        (
            "R4 passed at a target to a helper of four",
            vec![
                mov_reg(6, 1),
                i(0x7a, 10, 0, -8, 0),
                ldx_w(7, 1, 0),
                mov_reg(1, 6),
                mov(2, 0),
                mov_reg(3, 10),
                add(3, -8),
                mov(4, 4),
                jeq(7, 3, 1),
                mov(9, 0),
                call(26),
                read(4),
                exit(),
            ],
            &[
                "update: R4 changed from uninitialized value to integer scalar value 4",
                "branch: took the false branch of this conditional, goto not followed",
                "invalidated: R4: call invalidated this caller-saved register; previous value was integer scalar value 4",
            ],
        ),
        (
            "R2 before a packet load at a target",
            vec![
                mov_reg(6, 1),
                ldx_w(8, 1, 0),
                mov(2, 5),
                jeq(8, 3, 1),
                mov(9, 0),
                i(0x20, 0, 0, 0, 0),
                read(2),
                exit(),
            ],
            &[
                "update: R2 changed from uninitialized value to integer scalar value 5",
                "branch: took the false branch of this conditional, goto not followed",
                "invalidated: R2: call invalidated this caller-saved register; previous value was integer scalar value 5",
            ],
        ),
        (
            "xored with itself",
            vec![mov(6, 5), call(7), i(0xaf, 6, 6, 0, 0), read(6), exit()],
            &[
                "update: R6 changed from uninitialized value to integer scalar value 5",
                "update: R6 changed from integer scalar value 5 to integer scalar value 0",
            ],
        ),
        (
            "a constant of 64 bits over a number",
            vec![
                mov(6, 5),
                i(0x18, 6, 0, 0, 3),
                i(0, 0, 0, 0, 0),
                read(6),
                exit(),
            ],
            &[
                "update: R6 changed from integer scalar with unknown value to integer scalar value 3",
            ],
        ),
    ];
    for (name, insns, want) in rows {
        assert_eq!(&marks(insns), want, "{name}");
    }
    // A fetch names any value as the one before. Master lists what the
    // slot was given too, which is not done here yet.
    let store = i(0x7a, 10, 0, -8, 0);
    for (reg, op) in [(2, 1), (2, 0xe1), (0, 0xf1)] {
        let insns = [
            store,
            mov(0, 0),
            mov(2, 5),
            i(0xdb, 10, 2, -8, op),
            read(reg),
            exit(),
        ];
        let want = format!(
            "update: R{reg} changed from integer scalar with unknown value to integer scalar value 0"
        );
        assert_eq!(marks(&insns).last(), Some(&want), "{op:#x}");
    }
}

/// An AND or an OR of a value that is -1 or 0 with a known number goes two
/// ways: on with -1, and with 0 once that way ended. Texts from master's
/// output.
#[test]
fn an_and_of_minus_one_or_zero_goes_two_ways() {
    let mut e = Env::new();
    let refused: Vec<(&str, Vec<Insn>, &str)> = vec![
        (
            "-1 or 0 & 8, 64 bits",
            vec![
                call(7),
                mov_reg(6, 0),
                i(0xc7, 6, 0, 0, 63),
                i(0x57, 6, 0, 0, 8),
                i(0x15, 6, 0, 1, 0),
                ldx_w(0, 6, 0),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (bf) r6 = r0                       ; R0=scalar(id=1) R6=scalar(id=1)\n\
             2: (c7) r6 s>>= 63                    ; R6=scalar(smin=smin32=-1,smax=smax32=0)\n\
             3: (57) r6 &= 8                       ; R6=8\n\
             4: (15) if r6 == 0x0 goto pc+1        ; R6=8\n\
             5: (61) r0 = *(u32 *)(r6 +0)\n\
             R6 invalid mem access 'scalar'\n",
        ),
        (
            "low by jumps | 8, 64 bits",
            vec![
                call(7),
                mov_reg(6, 0),
                i(0x66, 6, 0, 5, 0),
                i(0xc6, 6, 0, 4, -1),
                i(0x47, 6, 0, 0, 8),
                i(0x16, 6, 0, 2, 8),
                ldx_w(0, 6, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (bf) r6 = r0                       ; R6=scalar(id=1)\n\
             2: (66) if w6 s> 0x0 goto pc+5        ; R6=scalar(id=1,smax32=0)\n\
             3: (c6) if w6 s< 0xffffffff goto pc+4         ; R6=scalar(id=1,smin32=-1,smax32=0)\n\
             4: (47) r6 |= 8                       ; R6=scalar(smin=0x80000000ffffffff,smin32=-1,smax32=-1,umin32=0xffffffff,var_off=(0xffffffff; 0xffffffff00000000))\n\
             5: (16) if w6 == 0x8 goto pc+2        ; R6=scalar(smin=0x80000000ffffffff,smin32=-1,smax32=-1,umin32=0xffffffff,var_off=(0xffffffff; 0xffffffff00000000))\n\
             6: (61) r0 = *(u32 *)(r6 +0)\n\
             R6 invalid mem access 'scalar'\n",
        ),
        (
            "-1 or 0 & 64, 64 bits",
            vec![
                call(7),
                mov_reg(6, 0),
                i(0xc7, 6, 0, 0, 63),
                i(0x57, 6, 0, 0, 64),
                i(0x45, 6, 0, 1, 0x40),
                ldx_w(0, 6, 0),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (bf) r6 = r0                       ; R0=scalar(id=1) R6=scalar(id=1)\n\
             2: (c7) r6 s>>= 63                    ; R6=scalar(smin=smin32=-1,smax=smax32=0)\n\
             3: (57) r6 &= 64 4: R6=0 R10=fp0\n\
             4: (45) if r6 & 0x40 goto pc+1        ; R6=0\n\
             5: (61) r0 = *(u32 *)(r6 +0)\n\
             R6 invalid mem access 'scalar'\n",
        ),
        (
            "low by jumps & -8, 64 bits",
            vec![
                call(7),
                mov_reg(6, 0),
                i(0x66, 6, 0, 5, 0),
                i(0xc6, 6, 0, 4, -1),
                i(0x57, 6, 0, 0, -8),
                i(0x16, 6, 0, 2, -8),
                ldx_w(0, 6, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (bf) r6 = r0                       ; R6=scalar(id=1)\n\
             2: (66) if w6 s> 0x0 goto pc+5        ; R6=scalar(id=1,smax32=0)\n\
             3: (c6) if w6 s< 0xffffffff goto pc+4         ; R6=scalar(id=1,smin32=-1,smax32=0)\n\
             4: (57) r6 &= -8 5: R6=scalar(smax=0x7fffffff00000000,smin32=0,smax32=umax32=0,var_off=(0x0; 0xffffffff00000000)) R10=fp0\n\
             5: (16) if w6 == 0xfffffff8 goto pc+2         ; R6=scalar(smax=0x7fffffff00000000,smin32=0,smax32=umax32=0,var_off=(0x0; 0xffffffff00000000))\n\
             6: (61) r0 = *(u32 *)(r6 +0)\n\
             R6 invalid mem access 'scalar'\n",
        ),
        (
            "low by jumps | 8, 64 bits",
            vec![
                call(7),
                mov_reg(6, 0),
                i(0x66, 6, 0, 5, 0),
                i(0xc6, 6, 0, 4, -1),
                i(0x47, 6, 0, 0, 8),
                i(0x16, 6, 0, 2, -1),
                ldx_w(0, 6, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (bf) r6 = r0                       ; R6=scalar(id=1)\n\
             2: (66) if w6 s> 0x0 goto pc+5        ; R6=scalar(id=1,smax32=0)\n\
             3: (c6) if w6 s< 0xffffffff goto pc+4         ; R6=scalar(id=1,smin32=-1,smax32=0)\n\
             4: (47) r6 |= 8 5: R6=scalar(umin=smin32=umin32=8,umax=0xffffffff00000008,smax32=umax32=8,var_off=(0x8; 0xffffffff00000000)) R10=fp0\n\
             5: (16) if w6 == 0xffffffff goto pc+2         ; R6=scalar(umin=smin32=umin32=8,umax=0xffffffff00000008,smax32=umax32=8,var_off=(0x8; 0xffffffff00000000))\n\
             6: (61) r0 = *(u32 *)(r6 +0)\n\
             R6 invalid mem access 'scalar'\n",
        ),
        (
            "& with a copy read",
            vec![
                call(7),
                mov_reg(6, 0),
                i(0xc7, 6, 0, 0, 63),
                mov_reg(7, 6),
                i(0x57, 6, 0, 0, 0x40),
                i(0x45, 6, 0, 1, 0x40),
                ldx_w(0, 7, 0),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (bf) r6 = r0                       ; R0=scalar(id=1) R6=scalar(id=1)\n\
             2: (c7) r6 s>>= 63                    ; R6=scalar(smin=smin32=-1,smax=smax32=0)\n\
             3: (bf) r7 = r6                       ; R6=scalar(id=2,smin=smin32=-1,smax=smax32=0) R7=scalar(id=2,smin=smin32=-1,smax=smax32=0)\n\
             4: (57) r6 &= 64 5: R6=0 R7=scalar(smin=smin32=-1,smax=smax32=0) R10=fp0\n\
             5: (45) if r6 & 0x40 goto pc+1        ; R6=0\n\
             6: (61) r0 = *(u32 *)(r7 +0)\n\
             R7 invalid mem access 'scalar'\n",
        ),
        (
            "& of two",
            vec![
                call(7),
                mov_reg(6, 0),
                i(0xc7, 6, 0, 0, 63),
                call(7),
                mov_reg(7, 0),
                i(0xc7, 7, 0, 0, 63),
                i(0x57, 6, 0, 0, 0x40),
                i(0x57, 7, 0, 0, 0x40),
                i(0x4f, 6, 7, 0, 0),
                i(0x45, 6, 0, 1, 0x40),
                ldx_w(0, 6, 0),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (bf) r6 = r0                       ; R0=scalar(id=1) R6=scalar(id=1)\n\
             2: (c7) r6 s>>= 63                    ; R6=scalar(smin=smin32=-1,smax=smax32=0)\n\
             3: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             4: (bf) r7 = r0                       ; R0=scalar(id=2) R7=scalar(id=2)\n\
             5: (c7) r7 s>>= 63                    ; R7=scalar(smin=smin32=-1,smax=smax32=0)\n\
             6: (57) r6 &= 64 7: R0=scalar(id=2) R6=0 R7=scalar(smin=smin32=-1,smax=smax32=0) R10=fp0\n\
             7: (57) r7 &= 64 8: R0=scalar(id=2) R6=0 R7=0 R10=fp0\n\
             8: (4f) r6 |= r7                      ; R6=0\n\
             9: (45) if r6 & 0x40 goto pc+1        ; R6=0\n\
             10: (61) r0 = *(u32 *)(r6 +0)\n\
             R6 invalid mem access 'scalar'\n",
        ),
        (
            "& by a register known in 32 bits, 32 bits",
            vec![
                call(7),
                mov_reg(7, 0),
                i(0x56, 7, 0, 9, 8),
                call(7),
                mov_reg(6, 0),
                i(0xc7, 6, 0, 0, 63),
                i(0x5c, 6, 7, 0, 0),
                i(0x15, 6, 0, 3, 0),
                ldx_w(0, 6, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ],
            "0: R1=ctx() R10=fp0\n\
             0: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             1: (bf) r7 = r0                       ; R0=scalar(id=1) R7=scalar(id=1)\n\
             2: (56) if w7 != 0x8 goto pc+9        ; R0=scalar(id=1,smin=0x8000000000000008,smax=0x7fffffff00000008,smin32=umin32=8,smax32=umax32=8,var_off=(0x8; 0xffffffff00000000)) R7=scalar(id=1,smin=0x8000000000000008,smax=0x7fffffff00000008,smin32=umin32=8,smax32=umax32=8,var_off=(0x8; 0xffffffff00000000))\n\
             3: (85) call bpf_get_prandom_u32#7    ; R0=scalar()\n\
             4: (bf) r6 = r0                       ; R0=scalar(id=2) R6=scalar(id=2)\n\
             5: (c7) r6 s>>= 63                    ; R6=scalar(smin=smin32=-1,smax=smax32=0)\n\
             6: (5c) w6 &= w7                      ; R6=scalar(smin=smin32=0,smax=umax=smax32=umax32=8,var_off=(0x0; 0x8))\n\
             7: (15) if r6 == 0x0 goto pc+3        ; R6=8\n\
             8: (61) r0 = *(u32 *)(r6 +0)\n\
             R6 invalid mem access 'scalar'\n",
        ),
    ];
    for (name, insns, want) in refused {
        e.put(LOG, &[0; LOG_SIZE as usize]);
        let got = e.load_with(&insns, &ProgAttr::logged(insns.len() as u32));
        assert_eq!(got, -13, "{name}");
        let text = e.get(LOG, LOG_SIZE as usize);
        let end = text.iter().position(|&b| b == 0).unwrap();
        let text = String::from_utf8(text[..end].to_vec()).unwrap();
        let end = text.find("\nVerification failed").unwrap();
        let lines = text[..end].lines().map(str::trim_end);
        let text: String = lines.flat_map(|line| [line, "\n"]).collect();
        assert_eq!(text, want, "{name}");
    }
    // Each way is known, so the read past the jumps is never come to.
    let taken: [Vec<Insn>; 3] = [
        vec![
            call(7),
            mov_reg(6, 0),
            i(0xc7, 6, 0, 0, 63),
            i(0x57, 6, 0, 0, 8),
            i(0x15, 6, 0, 2, 0),
            i(0x15, 6, 0, 1, 8),
            ldx_w(0, 6, 0),
            mov_reg(9, 6),
            mov(0, 0),
            exit(),
        ],
        vec![
            call(7),
            mov_reg(6, 0),
            i(0xc7, 6, 0, 0, 63),
            i(0x47, 6, 0, 0, 8),
            i(0x15, 6, 0, 2, 8),
            i(0x15, 6, 0, 1, -1),
            ldx_w(0, 6, 0),
            mov_reg(9, 6),
            mov(0, 0),
            exit(),
        ],
        vec![
            call(7),
            i(0xbc, 6, 0, 0, 0),
            i(0xc4, 6, 0, 0, 31),
            i(0x57, 6, 0, 0, 8),
            i(0x15, 6, 0, 2, 0),
            i(0x15, 6, 0, 1, 8),
            ldx_w(0, 6, 0),
            mov_reg(9, 6),
            mov(0, 0),
            exit(),
        ],
    ];
    for insns in taken {
        assert!(e.load_with(&insns, &ProgAttr::logged(insns.len() as u32)) >= 0);
    }
}

/// The causal path begins at the first event of the register in the function
/// whose it is. Without one it has the branches of the callers, and nothing
/// else of theirs. A call takes the registers that the function reads. Rows
/// from Linux 7.4's answers to the guest bpf-prog-btf.
#[test]
fn a_causal_path_begins_at_the_registers_first_event() {
    let mut e = Env::new();
    let f = |off: i32| i(0x85, 0, 1, 0, off);
    let read = |reg: u8| ldx_w(3, reg, 0);
    // A branch, the register set, and a call of what is given.
    let mut called = |reg: u8, set: bool, function: &[Insn]| {
        let mut p = vec![ldx_w(7, 1, 0), jeq(7, 0, 1), mov(9, 0)];
        p.extend(set.then_some(mov(reg, 5)));
        p.extend([f(2), mov(0, 0), exit()]);
        p.extend_from_slice(function);
        p.extend([mov(0, 0), exit()]);
        causes_of(&mut e, &p)
    };
    let branch = "branch: took the false branch of this conditional, goto not followed";
    let taken = |reg| {
        format!(
            "invalidated: R{reg}: call invalidated this caller-saved register; previous value was \
             integer scalar value 5"
        )
    };
    let to = |reg, old: &str, new| {
        format!("update: R{reg} changed from {old} to integer scalar value {new}")
    };
    let five = "integer scalar value 5";
    let own = [ldx_w(8, 10, -8), jeq(8, 0, 1), mov(9, 0)];
    let after = |rest: &[Insn]| [&own[..], rest].concat();
    for (reg, set) in [(0, false), (0, true), (2, false), (6, false), (6, true)] {
        assert_eq!(called(reg, set, &[read(reg)]), [branch], "R{reg}");
        assert_eq!(called(reg, set, &after(&[read(reg)])), [branch, branch]);
    }
    for reg in [1, 2] {
        let [mut one, copy] = [add(reg, 1), mov_reg(8, reg)].map(|insn| vec![insn]);
        assert_eq!(called(reg, true, &[read(reg)]), [branch]);
        assert_eq!(called(reg, true, &after(&[read(reg)])), [branch, branch]);
        one.push(read(reg));
        let first = to(reg, five, 6);
        assert_eq!(called(reg, true, &one), [first.as_str()]);
        assert_eq!(called(reg, true, &after(&one)), [first.as_str()]);
        let twice = [&own[..], &[add(reg, 1)], &own, &one].concat();
        let second = to(reg, "integer scalar value 6", 7);
        assert_eq!(
            called(reg, true, &twice),
            [first.as_str(), branch, second.as_str()]
        );
        let copied = [&after(&copy)[..], &[read(8)]].concat();
        let its = to(8, "uninitialized value", 5);
        assert_eq!(called(reg, true, &copied), [its]);
        let gone = after(&[mov_reg(9, reg), call(7), read(reg)]);
        assert_eq!(called(reg, true, &gone), [taken(reg)]);
        // Nothing of it is known where only what is after a helper reads it.
        assert_eq!(called(reg, true, &[call(7), read(reg)]), [branch]);
    }
    // What is left to the caller: only a function that reads one takes it.
    let mut left = |function: &[Insn]| {
        let mut p = vec![mov(2, 5), f(2), mov_reg(0, 2), exit()];
        p.extend_from_slice(function);
        p.extend([mov(0, 0), exit()]);
        causes_of(&mut e, &p)
    };
    let given = to(2, "uninitialized value", 5);
    assert_eq!(left(&[]), [given.as_str()]);
    assert_eq!(left(&[call(7)]), [given.as_str()]);
    assert_eq!(left(&[mov_reg(0, 2)]), [given, taken(2)]);
    // The main program's own register begins at its first event too.
    let moved =
        "update: R1 changed from context pointer at offset 0 to context pointer at offset 1";
    let own_way = |rest: &[Insn]| {
        let mut p = vec![ldx_w(7, 1, 0), jeq(7, 0, 1), mov(9, 0)];
        p.extend_from_slice(rest);
        p.extend([ldx_w(3, 1, 1), mov(0, 0), exit()]);
        p
    };
    assert_eq!(causes_of(&mut e, &own_way(&[add(1, 1)])), [moved]);
    assert_eq!(causes_of(&mut e, &own_way(&[call(7)])), [branch]);
}
