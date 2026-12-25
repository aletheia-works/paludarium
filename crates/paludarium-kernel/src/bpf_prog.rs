//! `BPF_PROG_LOAD`, in the order of Linux's `bpf_prog_load`
//! (`kernel/bpf/syscall.c`) and its `bpf_check`, with their errors, for
//! `BPF_PROG_TYPE_SOCKET_FILTER`: its arguments, the verifier
//! ([`crate::bpf_verifier`]) with its log, the program's ID and its file
//! (`anon_inode:bpf-prog`) with fdinfo, and a new file of a program by its
//! ID (`BPF_PROG_GET_FD_BY_ID`). The order is master's, where the
//! x86-64 test machines' kernel (Ubuntu's Linux 7.0) differs: master
//! checks the log's arguments before all else, 7.0 as the verifier starts.
//!
//! Every other program type Linux knows is refused with `EINVAL`, as a
//! kernel built without it refuses it (`find_prog_type` finds no ops),
//! after the checks of its arguments that come before.
//!
//! A socket filter runs once `SO_ATTACH_BPF` attaches it to an AF_UNIX
//! datagram or packet socket ([`sk_filter`]), in the interpreter
//! ([`crate::bpf_interp`]).
//!
//! Where the emulator refuses what Linux takes (the safe direction):
//! - a loader without `CAP_PERFMON` gets `EPERM` once its program's type
//!   is known, as the verifier here has only the privileged rules (Linux
//!   lets one with `CAP_BPF` alone, or anyone when
//!   `kernel.unprivileged_bpf_disabled` is 0, load a socket filter, and
//!   checks it more strictly);
//! - of what a program's BTF is for, only its functions are taken
//!   ([`functions`]), not its lines, and CO-RE relocations and a signature
//!   are refused: the emulator has no keys. An `fd_array` holds maps alone;
//! - what the verifier does not check yet ([`crate::bpf_verifier`]).
//!
//! The log gets the line of the check that refuses a program and the
//! `processed ... insns` line, and at log level 1 master's trace of the
//! refused path before them. The trace of each state (level 2) is not
//! written yet.
use crate::bpf_ids::Ids;
use crate::bpf_info::Asked;
use crate::bpf_log::Log;
use crate::bpf_verifier::{self, Insn, Options, Sink};
use crate::syscalls::Context;
use paludarium_host::{FileHandle, FileStat};
use paludarium_types::{Errno, GuestAddr, PAGE_SIZE};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

mod functions;

const E2BIG: Errno = Errno(7);
const CAP_NET_ADMIN: u64 = 1 << 12;
const CAP_SYS_ADMIN: u64 = 1 << 21;
const CAP_PERFMON: u64 = 1 << 38;
const CAP_BPF: u64 = 1 << 39;
const O_RDWR: u32 = 2;

/// `BPF_PROG_LOAD`'s last field, `keyring_id`, ends the union: every byte
/// of it is a field (`BPF_PROG_LOAD_LAST_FIELD`).
const LAST_FIELD_END: usize = 168;
/// The program flags `bpf_prog_load` takes.
mod flag {
    pub const STRICT_ALIGNMENT: u32 = 1 << 0;
    pub const ANY_ALIGNMENT: u32 = 1 << 1;
    pub const TEST_RND_HI32: u32 = 1 << 2;
    pub const TEST_STATE_FREQ: u32 = 1 << 3;
    pub const SLEEPABLE: u32 = 1 << 4;
    pub const XDP_HAS_FRAGS: u32 = 1 << 5;
    pub const XDP_DEV_BOUND_ONLY: u32 = 1 << 6;
    pub const TEST_REG_INVARIANTS: u32 = 1 << 7;
    pub const TOKEN_FD: u32 = 1 << 16;
    pub const KNOWN: u32 = STRICT_ALIGNMENT
        | ANY_ALIGNMENT
        | TEST_STATE_FREQ
        | SLEEPABLE
        | TEST_RND_HI32
        | XDP_HAS_FRAGS
        | XDP_DEV_BOUND_ONLY
        | TEST_REG_INVARIANTS
        | TOKEN_FD;
}

/// `BPF_MAXINSNS`, without `CAP_BPF`, and `BPF_COMPLEXITY_LIMIT_INSNS`,
/// with it.
const MAX_INSNS: u32 = 4096;
const COMPLEXITY_LIMIT_INSNS: u32 = 1_000_000;
/// The size of one instruction, `struct bpf_insn`.
const INSN_SIZE: u64 = 8;
/// The license buffer, of which `bpf_prog_load` copies up to one byte less.
const LICENSE: usize = 128;
/// `offsetof(struct bpf_prog, insns)` on x86-64, in 7.0 and master: the
/// program's memory is that and its instructions, in pages
/// (`bpf_prog_size`).
const PROG_HEADER: u64 = 96;

/// `enum bpf_prog_type`.
mod kind {
    pub const SOCKET_FILTER: u32 = 1;
    pub const KPROBE: u32 = 2;
    pub const SCHED_CLS: u32 = 3;
    pub const SCHED_ACT: u32 = 4;
    pub const TRACEPOINT: u32 = 5;
    pub const XDP: u32 = 6;
    pub const PERF_EVENT: u32 = 7;
    pub const CGROUP_SKB: u32 = 8;
    pub const CGROUP_SOCK: u32 = 9;
    pub const LWT_IN: u32 = 10;
    pub const LWT_OUT: u32 = 11;
    pub const LWT_XMIT: u32 = 12;
    pub const SOCK_OPS: u32 = 13;
    pub const SK_SKB: u32 = 14;
    pub const CGROUP_DEVICE: u32 = 15;
    pub const SK_MSG: u32 = 16;
    pub const RAW_TRACEPOINT: u32 = 17;
    pub const CGROUP_SOCK_ADDR: u32 = 18;
    pub const LWT_SEG6LOCAL: u32 = 19;
    pub const FLOW_DISSECTOR: u32 = 22;
    pub const CGROUP_SYSCTL: u32 = 23;
    pub const RAW_TRACEPOINT_WRITABLE: u32 = 24;
    pub const CGROUP_SOCKOPT: u32 = 25;
    pub const TRACING: u32 = 26;
    pub const STRUCT_OPS: u32 = 27;
    pub const EXT: u32 = 28;
    pub const LSM: u32 = 29;
    pub const NETFILTER: u32 = 32;
}

/// Master's `is_tracing_multi` attach types (`BPF_TRACE_FENTRY_MULTI`,
/// `BPF_TRACE_FEXIT_MULTI`, `BPF_TRACE_FSESSION_MULTI`), which only a
/// tracing program may have; 7.0 does not know them.
const TRACING_MULTI: [u32; 3] = [59, 60, 61];

fn word(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or([0; 8]))
}
fn half(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap_or([0; 4]))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `bpf_token_capable` without a token: the capability, or `CAP_SYS_ADMIN`
/// in its place (`bpf_ns_capable`).
fn capable(c: &Context<'_>, cap: u64) -> bool {
    let credentials = &c.process.credentials;
    credentials.capable(cap) || credentials.capable(CAP_SYS_ADMIN)
}

/// `is_net_admin_prog_type`: the types that also need `CAP_NET_ADMIN`.
fn net_admin(kind: u32) -> bool {
    matches!(
        kind,
        kind::SCHED_CLS
            | kind::SCHED_ACT
            | kind::XDP
            | kind::LWT_IN
            | kind::LWT_OUT
            | kind::LWT_XMIT
            | kind::LWT_SEG6LOCAL
            | kind::SK_SKB
            | kind::SK_MSG
            | kind::FLOW_DISSECTOR
            | kind::CGROUP_DEVICE
            | kind::CGROUP_SOCK
            | kind::CGROUP_SOCK_ADDR
            | kind::CGROUP_SOCKOPT
            | kind::CGROUP_SYSCTL
            | kind::SOCK_OPS
            | kind::EXT
            | kind::NETFILTER
    )
}

/// `is_perfmon_prog_type`: the types that also need `CAP_PERFMON`.
fn perfmon(kind: u32) -> bool {
    matches!(
        kind,
        kind::KPROBE
            | kind::TRACEPOINT
            | kind::PERF_EVENT
            | kind::RAW_TRACEPOINT
            | kind::RAW_TRACEPOINT_WRITABLE
            | kind::TRACING
            | kind::LSM
            | kind::STRUCT_OPS
            | kind::EXT
    )
}

/// `copy_from_bpfptr` of the instructions: `EFAULT` unless every byte can
/// be read. Read a page at a time, as the count may be large.
fn instructions(c: &Context<'_>, at: u64, count: u32) -> Result<Vec<Insn>, Errno> {
    let len = u64::from(count) * INSN_SIZE;
    let mut bytes = vec![0; len as usize];
    for (i, chunk) in bytes.chunks_mut(PAGE_SIZE as usize).enumerate() {
        c.mem
            .read(GuestAddr(at.wrapping_add(i as u64 * PAGE_SIZE)), chunk)
            .map_err(|_| Errno::EFAULT)?;
    }
    Ok(bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|&b| Insn::decode(b))
        .collect())
}

/// `strncpy_from_bpfptr` of the license, up to `LICENSE - 1` bytes:
/// `EFAULT` for a byte before its end that cannot be read.
fn license(c: &Context<'_>, at: u64) -> Result<Vec<u8>, Errno> {
    let mut text = Vec::new();
    for i in 0..LICENSE as u64 - 1 {
        let mut byte = [0];
        c.mem
            .read(GuestAddr(at.wrapping_add(i)), &mut byte)
            .map_err(|_| Errno::EFAULT)?;
        if byte[0] == 0 {
            break;
        }
        text.push(byte[0]);
    }
    Ok(text)
}

/// `license_is_gpl_compatible`, which decides the `gpl_only` helpers.
fn gpl_compatible(license: &[u8]) -> bool {
    [
        &b"GPL"[..],
        b"GPL v2",
        b"GPL and additional rights",
        b"Dual BSD/GPL",
        b"Dual MIT/GPL",
        b"Dual MPL/GPL",
    ]
    .contains(&license)
}

/// `BPF_PROG_LOAD`: what is wrong with the attributes and what the loader
/// may not do, then the program and its license as they are read, then what
/// the emulator has no programs for. What the verifier says goes to `log`,
/// which the caller has found to make sense before anything here is looked
/// at, as in master. `func_info_rec_size` and `line_info_rec_size` are at
/// `record_sizes_at` in the loader's own attributes.
pub(crate) fn load(
    c: &mut Context<'_>,
    attr: &[u8],
    record_sizes_at: [Option<u64>; 2],
    log: &Log,
) -> Result<u64, Errno> {
    let kind = half(attr, 0);
    let insn_cnt = half(attr, 4);
    let prog_flags = half(attr, 44);
    may_load(c, attr)?;
    let insns = instructions(c, word(attr, 8), insn_cnt)?;
    let gpl = gpl_compatible(&license(c, word(attr, 16))?);
    // Socket filters alone are loaded here, and none is bound to a device.
    if half(attr, 64) != 0 || kind != kind::SOCKET_FILTER {
        return Err(Errno::EINVAL);
    }
    let name = crate::bpf::name(&attr[48..64])?;
    // The verifier here has a privileged loader's rules only.
    if !capable(c, CAP_PERFMON) {
        return Err(Errno::EPERM);
    }
    let options = Options {
        sleepable: prog_flags & flag::SLEEPABLE != 0,
        strict_alignment: prog_flags & flag::STRICT_ALIGNMENT != 0
            && prog_flags & flag::ANY_ALIGNMENT == 0,
        test_reg_invariants: prog_flags & flag::TEST_REG_INVARIANTS != 0,
        rnd_hi32: prog_flags & flag::TEST_RND_HI32 != 0,
        explain: log.wants_explanations(),
    };
    let mut btf = None;
    let (verified, maps) = verify(c, attr, record_sizes_at, log, &insns, options, &mut btf)?;
    // bpf_check_tail_call: a program array it names takes it as its owner,
    // or one like its owner (`EINVAL`).
    let attach = half(attr, 68);
    if !maps.iter().all(|map| map.admit(kind, attach)) {
        return Err(Errno::EINVAL);
    }
    let places = std::iter::zip(&verified.starts, &verified.functions);
    let typed = btf.map(|btf| functions::Typed {
        btf,
        records: places
            .filter_map(|(&at, f)| Some([at as u32, f.declared.as_ref()?.type_id]))
            .collect(),
        lines: verified.lines,
    });
    let program = c.processes.bpf_progs.publish(|id| Program {
        id,
        kind,
        attach,
        tag: tag(&insns),
        // bpf_prog_alloc of the instructions as loaded, which the
        // rewrites' bpf_prog_realloc only grows.
        pages: prog_size(insn_cnt as usize)
            .max(prog_size(verified.len))
            .div_ceil(PAGE_SIZE),
        len: verified.len,
        verified: verified.processed,
        gpl,
        name,
        uid: c.process.credentials.uid,
        load_time: c
            .host
            .clock(paludarium_host::ClockId::Boottime)
            .unwrap_or(0),
        insns,
        maps,
        bound: Mutex::new(Vec::new()),
        loads: verified.loads,
        typed,
        ids: Arc::clone(&c.processes.bpf_progs),
    })?;
    new_fd(c, program)
}

/// The first reason not to look at the program at all.
fn may_load(c: &Context<'_>, attr: &[u8]) -> Result<(), Errno> {
    let kind = half(attr, 0);
    let insn_cnt = half(attr, 4);
    let prog_flags = half(attr, 44);
    let trusted = capable(c, CAP_BPF);
    let for_anyone = c.processes.sysctls.unprivileged_bpf_disabled() == 0;
    let most = if trusted {
        COMPLEXITY_LIMIT_INSNS
    } else {
        MAX_INSNS
    };
    let unprivileged = matches!(kind, kind::SOCKET_FILTER | kind::CGROUP_SKB);
    let attached = [
        // What it would attach to: a program, or else a type of the
        // kernel's BTF, which there is none of here.
        half(attr, 112) != 0,
        half(attr, 108) != 0,
        TRACING_MULTI.contains(&half(attr, 68)),
    ];
    crate::bpf::first(&[
        (
            crate::bpf::check_attr(attr, LAST_FIELD_END).is_err(),
            Errno::EINVAL,
        ),
        (prog_flags & !flag::KNOWN != 0, Errno::EINVAL),
        // A token would grant what it allows in place of the capabilities,
        // and there are none here.
        (
            prog_flags & flag::TOKEN_FD != 0,
            crate::bpf::not_an_object(c, half(attr, 144)),
        ),
        (!trusted && !for_anyone, Errno::EPERM),
        (!(1..=most).contains(&insn_cnt), E2BIG),
        (!trusted && !unprivileged, Errno::EPERM),
        (net_admin(kind) && !capable(c, CAP_NET_ADMIN), Errno::EPERM),
        (perfmon(kind) && !capable(c, CAP_PERFMON), Errno::EPERM),
        (attached.contains(&true), Errno::EINVAL),
    ])
}

/// `bpf_prog_new_fd`: a descriptor of `program`, read and write,
/// close-on-exec.
pub(crate) fn new_fd(c: &mut Context<'_>, program: Arc<Program>) -> Result<u64, Errno> {
    c.files
        .install(
            Arc::new(ProgFile {
                program,
                status: Default::default(),
            }),
            true,
            c.group.nofile(),
        )
        .map(u64::from)
}

/// `BPF_PROG_GET_FD_BY_ID`: a new descriptor of the program with
/// `prog_id`, while it is there (`ENOENT`, as for ID 0), for
/// `CAP_SYS_ADMIN` alone (`bpf_prog_get_fd_by_id`). Unlike a map's, it
/// takes no `open_flags`: a byte past `prog_id` is `EINVAL`.
pub(crate) fn fd_by_id(c: &mut Context<'_>, attr: &[u8]) -> Result<u64, Errno> {
    // BPF_PROG_GET_FD_BY_ID_LAST_FIELD is prog_id.
    crate::bpf::check_attr(attr, 4)?;
    if !c.process.credentials.capable(CAP_SYS_ADMIN) {
        return Err(Errno::EPERM);
    }
    let id = crate::bpf::half(attr, 0);
    let program = c.processes.bpf_progs.find(id).ok_or(Errno::ENOENT)?;
    new_fd(c, program)
}

/// The maps a program being loaded names, and those the verifier found
/// (each by its ID), which the program keeps if it is taken.
struct ProgramMaps<'a, 'c> {
    c: &'a Context<'c>,
    /// The loader's `fd_array`, 0 for none.
    fd_array: u64,
    /// The loader's `fd_array_cnt`.
    fd_array_cnt: u32,
    named: Vec<(u32, Arc<crate::bpf::Map>)>,
}

impl bpf_verifier::Maps for ProgramMaps<'_, '_> {
    fn map(&mut self, fd: i32) -> Result<bpf_verifier::MapShape, Errno> {
        let (map, shape) = crate::bpf::program_map(self.c, fd as u32)?;
        self.named.push((shape.id, map));
        Ok(shape)
    }

    fn has_fd_array(&self) -> bool {
        self.fd_array != 0
    }

    fn fd_array_cnt(&self) -> u32 {
        self.fd_array_cnt
    }

    /// `copy_from_bpfptr_offset` of the entry at `index`, which the
    /// verifier asks for each entry of a continuous array and each
    /// instruction naming an index in another.
    fn fd_at(&mut self, index: u32) -> Result<i32, Errno> {
        let mut fd = [0; 4];
        let at = self.fd_array.wrapping_add(u64::from(index) * 4);
        self.c
            .mem
            .read(GuestAddr(at), &mut fd)
            .map(|()| i32::from_le_bytes(fd))
            .map_err(|_| Errno::EFAULT)
    }
}

/// `bpf_check` from the log on: the arguments only the verifier reads,
/// the verifier, and the log with `log_true_size`. Gives the maps the
/// program uses, which it keeps.
fn verify(
    c: &Context<'_>,
    attr: &[u8],
    record_sizes_at: [Option<u64>; 2],
    log: &Log,
    insns: &[Insn],
    options: Options,
    btf: &mut Option<Arc<crate::bpf_btf::Btf>>,
) -> Result<(bpf_verifier::Verified, Vec<Arc<crate::bpf::Map>>), Errno> {
    let mut lines: Vec<String> = Vec::new();
    // The trace is there before the reason a path is refused for.
    let mut writer = log.writer(c);
    let mut maps = ProgramMaps {
        c,
        fd_array: word(attr, 120),
        fd_array_cnt: half(attr, 148),
        named: Vec::new(),
    };
    let result = if bpf_verifier::ends_in_half(insns) {
        Err(bpf_verifier::Rejection {
            errno: Errno::EINVAL,
            line: "invalid bpf_ld_imm64 insn".into(),
            processed: None,
            max_stack_depth: 0,
            functions: Vec::new(),
            report: None,
            wired: None,
            source: Box::default(),
        })
    } else {
        let sink = log.wants_trace().then_some(&mut writer as &mut dyn Sink);
        bpf_verifier::check_after(
            insns,
            options,
            &mut maps,
            || late(c, attr, record_sizes_at, insns, btf),
            sink,
        )
    };
    let result = result.inspect_err(|rejection| {
        // Master's explanation, which begins and ends with an empty line
        // (the lines are joined with the newline it ends in).
        let text = |report: &bpf_verifier::Report| {
            let text = report.text(
                rejection.wired.as_deref().unwrap_or(insns),
                &rejection.source,
            );
            text.strip_suffix('\n').unwrap_or(&text).to_owned()
        };
        let report = rejection
            .report
            .as_ref()
            .filter(|_| log.wants_explanations());
        let mut line = rejection.line.as_str();
        if let Some((bytes, first)) = report.and_then(|report| report.first.as_ref()) {
            let (own, rest) = line.split_at(*bytes);
            lines.extend([own.to_owned(), text(first)]);
            line = rest.strip_prefix('\n').unwrap_or(rest);
        }
        if !line.is_empty() {
            lines.push(line.to_owned());
        }
        if let Some(report) = report {
            lines.push(text(report));
        }
    });
    let (processed, max, functions) = match &result {
        Ok(v) => (Some(v.processed), v.max_stack_depth, &v.functions),
        Err(r) => (r.processed, r.max_stack_depth, &r.functions),
    };
    if processed.is_some() && log.wants_statistics() {
        lines.push("verification time 0 usec".into());
        // The most a chain of calls takes (`max_stack_depth`), and a line
        // for each function, as master writes them (c2e6c7de8830); the
        // test machines' 7.0 has each function's stack on this line, before
        // the most. A function's name comes from its program's BTF.
        lines.push(format!("stack depth max {max}"));
        for (i, f) in functions.iter().enumerate() {
            let kind = match &f.declared {
                _ if i == 0 => "main",
                Some(f) if f.global => "global",
                _ => "static",
            };
            let name = f.declared.as_ref().map_or("<unknown>", |f| &f.name);
            lines.push(format!(
                "subprog {i} ({name}) {kind} insns_self {} insns_total {} stack {}",
                f.own, f.total, f.stack
            ));
        }
    }
    // print_verification_stats: no states are kept to prune with (the
    // walk's memo is not that). Master has none where it refuses the
    // program before it begins with the instructions; 7.0 has them always.
    if let Some(processed) = processed {
        lines.push(format!(
            "processed {processed} insns (limit {COMPLEXITY_LIMIT_INSNS}) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0"
        ));
    }
    let mut text = String::new();
    for line in &lines {
        // A line Linux ends with no newline runs into the next.
        match line.strip_suffix(bpf_verifier::UNENDED) {
            Some(open) => text.push_str(open),
            None => {
                text.push_str(line);
                text.push('\n');
            }
        }
    }
    // Each character is a byte: a name in a BTF may have any that can be
    // printed in Latin-1, and all else here is ASCII.
    let bytes: Vec<u8> = text.chars().map(|c| c as u8).collect();
    writer.write_bytes(&bytes);
    let verified = writer.leave(result.map_err(|r| r.errno))?;
    let used = verified
        .maps
        .iter()
        .filter_map(|id| {
            maps.named
                .iter()
                .find(|(i, _)| i == id)
                .map(|(_, m)| Arc::clone(m))
        })
        .collect();
    Ok((verified, used))
}

/// What `bpf_check` looks at after `process_fd_array` and before the
/// instructions: the signature (master's place), which there are no keys
/// for here, and the BTF with what is said with it.
fn late<'a>(
    c: &'a Context<'_>,
    attr: &'a [u8],
    record_sizes_at: [Option<u64>; 2],
    insns: &'a [Insn],
    btf: &mut Option<Arc<crate::bpf_btf::Btf>>,
) -> Result<bpf_verifier::Late<'a>, (Errno, String)> {
    if word(attr, 152) != 0 {
        let line = "paludarium: signed programs are not verified yet";
        return Err((Errno::EINVAL, line.to_owned()));
    }
    functions::read(c, attr, record_sizes_at, insns, btf)
}

/// A program's tag: the first 8 bytes of its [`digest`].
fn tag(insns: &[Insn]) -> [u8; 8] {
    let mut out = [0; 8];
    out.copy_from_slice(&digest(insns)[..8]);
    out
}

/// A program's hash, which a map's `excl_prog_hash` names: the SHA-256 of
/// its instructions, 8 bytes each as the program gave them, except that no map's descriptor
/// counts. A 16-byte load of a map (`BPF_LD | BPF_IMM | BPF_DW` whose
/// source is 1, a map's descriptor, or 2, a value in one) counts with its
/// immediate as 0, and so does the instruction after it when that is a
/// bare second half (its fields all 0 but the immediate). The slot after
/// such a load is its second half whatever it holds, so it never counts
/// as a map load itself.
pub(crate) fn digest(insns: &[Insn]) -> [u8; 32] {
    let map_load = |insn: &Insn| insn.code == 0x18 && matches!(insn.src, 1 | 2);
    let bare = |insn: &Insn| (insn.code, insn.dst, insn.src, insn.off) == (0, 0, 0, 0);
    let mut counted = insns.to_vec();
    let mut at = 0;
    while let Some(insn) = counted.get_mut(at) {
        if !map_load(insn) {
            at += 1;
            continue;
        }
        insn.imm = 0;
        if let Some(second) = counted.get_mut(at + 1)
            && bare(second)
        {
            second.imm = 0;
        }
        at += 2;
    }
    let bytes: Vec<u8> = counted
        .iter()
        .flat_map(|insn| {
            let [o0, o1] = insn.off.to_le_bytes();
            let [i0, i1, i2, i3] = insn.imm.to_le_bytes();
            [insn.code, insn.src << 4 | insn.dst, o0, o1, i0, i1, i2, i3]
        })
        .collect();
    crate::sha256::sha256(&bytes)
}

/// A loaded program: Linux's `struct bpf_prog` with its `aux`.
pub(crate) struct Program {
    id: u32,
    kind: u32,
    /// `expected_attach_type`, which a program array's programs share.
    attach: u32,
    tag: [u8; 8],
    /// `prog->pages`.
    pages: u64,
    /// `prog->len`, after the verifier's rewrites.
    len: usize,
    /// `aux->verified_insns`.
    verified: u32,
    /// `gpl_compatible`.
    gpl: bool,
    /// `aux->name`.
    name: [u8; 16],
    /// The loader's real user ID (`aux->user`), as the kernel counts it.
    uid: u32,
    /// The boot-time clock as it was loaded (`aux->load_time`), in ns.
    load_time: u64,
    /// The instructions, for the interpreter.
    insns: Vec<Insn>,
    /// `aux->used_maps`, which the program keeps while it is there.
    maps: Vec<Arc<crate::bpf::Map>>,
    /// The maps `BPF_PROG_BIND_MAP` added to `aux->used_maps` after the
    /// load, which no instruction names: the program keeps them too.
    bound: Mutex<Vec<Arc<crate::bpf::Map>>>,
    /// Each `BPF_LD_IMM64` of a map, as the verifier resolved it: the map's
    /// index in `maps`, and the offset of a `BPF_PSEUDO_MAP_VALUE`.
    loads: BTreeMap<usize, (u8, Option<u32>)>,
    /// Its BTF, which is there while the program is.
    typed: Option<functions::Typed>,
    ids: Arc<Ids<Program>>,
}

impl Program {
    pub(crate) fn id(&self) -> u32 {
        self.id
    }
    /// What a program array asks of it: its type and attach type.
    pub(crate) fn owner_key(&self) -> (u32, u32) {
        (self.kind, self.attach)
    }
    /// `BPF_PROG_BIND_MAP`'s part in `bpf_prog_bind_map`: `map` joins the
    /// program's maps unless it is one of them already.
    pub(crate) fn bind(&self, map: Arc<crate::bpf::Map>) {
        let mut bound = lock(&self.bound);
        if !self
            .maps
            .iter()
            .chain(bound.iter())
            .any(|m| Arc::ptr_eq(m, &map))
        {
            bound.push(map);
        }
    }

    /// `bpf_prog_size` of the program as `sk_attach_bpf` charges it to the
    /// socket: of its instructions after Linux's rewrites, which only
    /// their number is made of here.
    pub(crate) fn filter_size(&self) -> u64 {
        prog_size(self.len)
    }

    /// What the interpreter runs of it.
    pub(crate) fn code(&self) -> crate::bpf_interp::Program<'_> {
        crate::bpf_interp::Program {
            insns: &self.insns,
            maps: &self.maps,
            loads: &self.loads,
        }
    }

    /// Runs the socket filter on `packet`: the bytes to keep (`R0`, as
    /// `bpf_prog_run` gives it, 32 bits). A load or store the verifier
    /// should have refused stops it, which drops the packet.
    pub(crate) fn run(
        &self,
        packet: &crate::bpf_interp::Packet<'_>,
        kernel: &mut dyn crate::bpf_interp::Kernel,
    ) -> u32 {
        let program = crate::bpf_interp::Program {
            insns: &self.insns,
            maps: &self.maps,
            loads: &self.loads,
        };
        let result = crate::bpf_interp::run(&program, packet, kernel);
        // The fuzz targets build without debug assertions.
        assert!(
            !cfg!(any(debug_assertions, feature = "fuzzing")) || result.is_ok(),
            "a verified program faulted"
        );
        result.map_or(0, |r0| r0 as u32)
    }

    /// [`Self::run`], as `BPF_PROG_TEST_RUN` runs it: `R0` and the
    /// packet's `cb[]` after it. A fault leaves `cb[]` as it was.
    pub(crate) fn run_with_cb(
        &self,
        packet: &crate::bpf_interp::Packet<'_>,
        kernel: &mut dyn crate::bpf_interp::Kernel,
    ) -> (u32, [u8; 20]) {
        let program = crate::bpf_interp::Program {
            insns: &self.insns,
            maps: &self.maps,
            loads: &self.loads,
        };
        let result = crate::bpf_interp::run_with_cb(&program, packet, kernel);
        assert!(
            !cfg!(any(debug_assertions, feature = "fuzzing")) || result.is_ok(),
            "a verified program faulted"
        );
        result.map_or((0, packet.skb.cb), |(r0, cb)| (r0 as u32, cb))
    }

    /// Whether it is a socket filter, the one type `BPF_PROG_TEST_RUN`
    /// runs here (`sk_filter_prog_ops.test_run`).
    pub(crate) fn is_socket_filter(&self) -> bool {
        self.kind == kind::SOCKET_FILTER
    }
}

/// `bpf_prog_size`: what a program of `insns` instructions takes, and what
/// a socket is charged for it as its filter.
pub(crate) fn prog_size(insns: usize) -> u64 {
    PROG_HEADER + INSN_SIZE * insns as u64
}

/// A socket's filter (`sk_filter->prog`): a program `SO_ATTACH_BPF` gave,
/// or a classic one `SO_ATTACH_FILTER` gave, converted.
#[derive(Clone)]
pub(crate) enum Attached {
    Program(Arc<Program>),
    Classic(Arc<crate::bpf_classic::Classic>),
}

impl Attached {
    /// What the socket is charged for it (`sk_filter_charge`).
    pub(crate) fn filter_size(&self) -> u64 {
        match self {
            Attached::Program(p) => p.filter_size(),
            Attached::Classic(c) => c.filter_size(),
        }
    }

    /// The classic program as given (`orig_prog`), which a program
    /// `SO_ATTACH_BPF` gave has none of.
    pub(crate) fn classic(&self) -> Option<&crate::bpf_classic::Classic> {
        match self {
            Attached::Program(_) => None,
            Attached::Classic(c) => Some(c),
        }
    }

    /// Runs the program on `packet`: the bytes of it to keep, or 0 to
    /// drop it.
    pub(crate) fn run(
        &self,
        packet: &crate::bpf_interp::Packet<'_>,
        kernel: &mut dyn crate::bpf_interp::Kernel,
    ) -> u32 {
        let classic = match self {
            Attached::Program(p) => return p.run(packet, kernel),
            Attached::Classic(c) => c,
        };
        let program = crate::bpf_interp::Program {
            insns: &classic.insns,
            maps: &[],
            loads: &BTreeMap::new(),
        };
        let result = crate::bpf_interp::run(&program, packet, kernel);
        assert!(
            !cfg!(any(debug_assertions, feature = "fuzzing")) || result.is_ok(),
            "a converted classic program faulted"
        );
        result.map_or(0, |r0| r0 as u32)
    }
}

/// How many of an AF_UNIX datagram's `len` bytes `unix_dgram_sendmsg` puts
/// in page fragments: none up to `SKB_MAX_ALLOC` ([`crate::skb::MAX_ALLOC`]),
/// the most it keeps in its linear part, else what is past it in whole
/// pages, at most `MAX_SKB_FRAGS` of them ([`crate::skb::MAX_FRAGS_SIZE`]).
pub(crate) fn unix_paged(len: usize) -> usize {
    use crate::skb::{MAX_ALLOC, MAX_FRAGS_SIZE, PAGE};
    if len <= MAX_ALLOC {
        return 0;
    }
    (len - MAX_ALLOC).min(MAX_FRAGS_SIZE).next_multiple_of(PAGE)
}

/// How many of an AF_UNIX message's `len` bytes are in its linear part:
/// what [`unix_paged`] leaves.
fn unix_linear(len: usize) -> usize {
    len.saturating_sub(unix_paged(len))
}

/// The kernel around a socket filter as an AF_UNIX send runs it
/// (`sk_filter_trim_cap`): the sending task, and the receiving socket as
/// `skb->sk`.
pub(crate) struct Receiving<'a> {
    pub(crate) host: Option<&'a Arc<dyn paludarium_host::Host>>,
    /// The sending task's real user and group IDs.
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    /// The socket the message is for, and its owner (`sk_uid`).
    pub(crate) socket: FilterSocket,
    pub(crate) owner: u32,
}

/// The socket a filter runs for (`skb->sk`).
#[derive(Clone)]
pub(crate) enum FilterSocket {
    Unix(std::sync::Weak<crate::unix::UnixSocket>),
    Inet(std::sync::Weak<crate::inet::InetSocket>),
    /// The socket `BPF_PROG_TEST_RUN` makes for its run (`bpf_dummy_proto`),
    /// which has a cookie of its own once asked for one, in the caller's
    /// network namespace, of the cookie it has.
    Lone(Arc<std::sync::OnceLock<u64>>, u64),
}

impl FilterSocket {
    /// Its cookie (`__sock_gen_cookie`), or 0 when it is gone.
    fn cookie(&self) -> u64 {
        match self {
            FilterSocket::Unix(s) => s.upgrade().map_or(0, |s| s.cookie()),
            FilterSocket::Inet(s) => s.upgrade().map_or(0, |s| s.cookie()),
            FilterSocket::Lone(cookie, _) => *cookie.get_or_init(crate::sockets::new_cookie),
        }
    }
    /// Its network namespace's cookie (`sock_net(sk)->net_cookie`); the
    /// first namespace's, which has no network of its own here, for an
    /// AF_UNIX socket made without one.
    fn net_cookie(&self) -> u64 {
        let first = crate::namespaces::NET_NS_INIT_ID;
        match self {
            FilterSocket::Unix(s) => s
                .upgrade()
                .and_then(|s| s.network().map(|n| n.cookie()))
                .unwrap_or(first),
            FilterSocket::Inet(s) => s.upgrade().map_or(first, |s| s.network().cookie()),
            FilterSocket::Lone(_, net) => *net,
        }
    }
}

impl crate::bpf_interp::Kernel for Receiving<'_> {
    /// `CLOCK_TAI` runs as the real time, and the coarse clock as the fine
    /// one.
    fn clock(&mut self, clock: crate::bpf_interp::Clock) -> u64 {
        use crate::bpf_interp::Clock;
        let id = match clock {
            Clock::Monotonic | Clock::MonotonicCoarse => paludarium_host::ClockId::Monotonic,
            Clock::Boot => paludarium_host::ClockId::Boottime,
            Clock::Tai => paludarium_host::ClockId::Realtime,
        };
        self.host.and_then(|h| h.clock(id).ok()).unwrap_or(0)
    }
    fn random(&mut self) -> u32 {
        let mut b = [0; 4];
        if let Some(h) = self.host {
            let _ = h.random_bytes(&mut b);
        }
        u32::from_le_bytes(b)
    }
    /// The emulator runs on one processor.
    fn processor(&mut self) -> u32 {
        0
    }
    fn pid_tgid(&mut self) -> u64 {
        let (pid, tid) = crate::proc::caller();
        u64::from(pid) << 32 | u64::from(tid)
    }
    fn uid_gid(&mut self) -> u64 {
        u64::from(self.gid) << 32 | u64::from(self.uid)
    }
    fn socket_cookie(&mut self) -> u64 {
        self.socket.cookie()
    }
    fn socket_uid(&mut self) -> u32 {
        self.owner
    }
    /// `bpf_get_netns_cookie`: the socket's namespace's, or with no
    /// context the first namespace's (`init_net`).
    fn netns_cookie(&mut self, of_socket: bool) -> u64 {
        if of_socket {
            self.socket.net_cookie()
        } else {
            crate::namespaces::NET_NS_INIT_ID
        }
    }
}

/// `sk_filter` of an AF_UNIX message, `sk_filter_trim_cap` with a cap of 1:
/// how many of its bytes the receiving socket keeps, or `None` when the
/// filter drops it.
pub(crate) fn sk_filter(
    program: &Attached,
    buf: &[u8],
    kernel: &mut Receiving<'_>,
) -> Option<usize> {
    let packet = crate::bpf_interp::Packet::message(buf, unix_linear(buf.len()));
    match program.run(&packet, kernel) {
        0 => None,
        keep => Some(buf.len().min(keep as usize)),
    }
}

/// `bpf_prog_get_type(fd, BPF_PROG_TYPE_SOCKET_FILTER)`, as `SO_ATTACH_BPF`
/// takes it: `EBADF` for no descriptor, `EINVAL` for a file that is no
/// program or a program of another type.
pub(crate) fn socket_filter(c: &Context<'_>, fd: u32) -> Result<Arc<Program>, Errno> {
    let file = c.files.descriptor(u64::from(fd))?.file;
    match of(&file) {
        Some(p) if p.program.kind == kind::SOCKET_FILTER => Ok(Arc::clone(&p.program)),
        _ => Err(Errno::EINVAL),
    }
}

/// `bpf_prog_get(fd)`: the program of a descriptor, `EBADF` for no
/// descriptor and `EINVAL` for a file that is no program.
pub(crate) fn program(c: &Context<'_>, fd: u32) -> Result<Arc<Program>, Errno> {
    let file = c.files.descriptor(u64::from(fd))?.file;
    of(&file)
        .map(|p| Arc::clone(&p.program))
        .ok_or(Errno::EINVAL)
}

impl Drop for Program {
    fn drop(&mut self) {
        self.ids.free(self.id);
    }
}

/// The open file: Linux's `bpf-prog`.
pub(crate) struct ProgFile {
    program: Arc<Program>,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
}

fn of(file: &Arc<dyn FileHandle>) -> Option<&ProgFile> {
    file.as_any()?.downcast_ref::<ProgFile>()
}

/// The program of `file`, if it is a program's.
pub(crate) fn of_file(file: &Arc<dyn FileHandle>) -> Option<Arc<Program>> {
    of(file).map(|p| Arc::clone(&p.program))
}

/// The fields of `struct bpf_prog_info` that are told or asked with; the
/// rest (`netns_dev`, `line_info`, ...) stay the caller's.
mod field {
    use crate::bpf_info::Field;
    pub(super) const TYPE: Field = 0..4;
    pub(super) const ID: Field = 4..8;
    pub(super) const TAG: Field = 8..16;
    pub(super) const JITED_LEN: Field = 16..20;
    pub(super) const XLATED_LEN: Field = 20..24;
    pub(super) const LOAD_TIME: Field = 40..48;
    pub(super) const CREATED_BY_UID: Field = 48..52;
    pub(super) const MAP_COUNT: Field = 52..56;
    pub(super) const MAP_IDS: Field = 56..64;
    pub(super) const NAME: Field = 64..80;
    /// `gpl_compatible`, the low bit of a word whose others are the
    /// caller's.
    pub(super) const GPL: Field = 84..88;
    pub(super) const KSYM_COUNT: Field = 104..108;
    pub(super) const FUNC_LEN_COUNT: Field = 108..112;
    pub(super) const KSYMS: Field = 112..120;
    pub(super) const FUNC_LENS: Field = 120..128;
    pub(super) const BTF_ID: Field = 128..132;
    pub(super) const FUNC_INFO_SIZE: Field = 132..136;
    pub(super) const FUNC_INFO: Field = 136..144;
    pub(super) const FUNC_INFO_COUNT: Field = 144..148;
    pub(super) const LINE_INFO_COUNT: Field = 148..152;
    pub(super) const LINE_INFO: Field = 152..160;
    pub(super) const JITED_LINE_COUNT: Field = 168..172;
    pub(super) const LINE_INFO_SIZE: Field = 172..176;
    pub(super) const JITED_LINE_SIZE: Field = 176..180;
    pub(super) const TAG_COUNT: Field = 180..184;
    pub(super) const TAGS: Field = 184..192;
    /// `run_time_ns`, `run_cnt` and `recursion_misses`.
    pub(super) const STATISTICS: Field = 192..216;
    pub(super) const VERIFIED_INSNS: Field = 216..220;
    /// The last one, after which there is padding.
    pub(super) const ATTACH_BTF_ID: Field = 224..228;
    pub(super) const SIZE: usize = 232;

    /// Each kind of record: how many, of what size, and the size Linux's
    /// have (`struct bpf_func_info`, `struct bpf_line_info` and an address).
    pub(super) const RECORDS: [(Field, Field, u32); 3] = [
        (FUNC_INFO_COUNT, FUNC_INFO_SIZE, 8),
        (LINE_INFO_COUNT, LINE_INFO_SIZE, 16),
        (JITED_LINE_COUNT, JITED_LINE_SIZE, 8),
    ];
}

/// `BPF_OBJ_GET_INFO_BY_FD` of a program, as a Linux without a JIT answers
/// it: the caller's structure goes back with what is known of the program
/// in it. Bytes past `attach_btf_id` that are not 0 are `E2BIG` (master's
/// check, which the test machines' kernel has too; 7.0 checks from the end
/// of the structure).
///
/// What goes elsewhere, or is refused, comes first, in this order:
///
/// - The maps' IDs fill as many of `map_ids` as `nr_map_ids` asks for, in
///   the order the program took them, those `BPF_PROG_BIND_MAP` added last.
/// - A record size that is not Linux's is `EINVAL`, but for 0 with no
///   records asked for.
/// - The one function's tag goes to `prog_tags`, if any is asked for, and
///   the caller has `CAP_BPF`.
/// - As many of the functions' records as are asked for go to `func_info`,
///   for the same callers.
///
/// Of what can be dumped, a caller without `CAP_BPF` is told there is
/// nothing. Another is told of one function that was not compiled: one
/// kernel symbol and one function length, whose arrays become 0 if asked
/// for, as for a caller who may not see kernel addresses. The instructions
/// as the verifier left them are given to no one. The run counts are 0, as
/// statistics are never on here.
pub(crate) fn info(
    c: &mut Context<'_>,
    program: &Program,
    attr: &[u8],
    at: u64,
) -> Result<u64, Errno> {
    let mut asked = Asked::new(c, attr, field::SIZE, field::ATTACH_BTF_ID.end)?;
    asked.read_all(c)?;
    let dumps = capable(c, CAP_BPF);

    let bound = lock(&program.bound).clone();
    let maps: Vec<u32> = program.maps.iter().chain(&bound).map(|m| m.id()).collect();
    let ids = asked.address(&field::MAP_IDS);
    let wanted = asked.number(&field::MAP_COUNT) as usize;
    for (n, id) in (0..).zip(&maps).take(wanted) {
        crate::bpf::write(c, ids.wrapping_add(4 * n), &id.to_le_bytes())?;
    }
    for (count, size, linux) in field::RECORDS {
        let is_asked = (asked.number(&count), asked.number(&size));
        if is_asked != (0, 0) && is_asked.1 != linux {
            return Err(Errno::EINVAL);
        }
    }
    if dumps && asked.number(&field::TAG_COUNT) != 0 {
        crate::bpf::copy_partly(c, asked.address(&field::TAGS), &program.tag)?;
    }
    let typed = program.typed.as_ref().filter(|_| dumps);
    let [funcs, lines] = typed.map_or([Vec::new(), Vec::new()], functions::Typed::bytes);
    for (records, size, count, place) in [
        (&funcs, 8, field::FUNC_INFO_COUNT, field::FUNC_INFO),
        (&lines, 16, field::LINE_INFO_COUNT, field::LINE_INFO),
    ] {
        let records = first_records(records, size, asked.number(&count));
        crate::bpf::copy_partly(c, asked.address(&place), records)?;
    }

    let flags = asked.number(&field::GPL) & !1 | u32::from(program.gpl);
    let arrays = [
        (field::KSYM_COUNT, field::KSYMS),
        (field::FUNC_LEN_COUNT, field::FUNC_LENS),
    ];
    let hidden = arrays.map(|(count, array)| (dumps && asked.number(&count) != 0).then_some(array));
    let functions = u32::from(dumps);
    let mut told = asked.answer();
    told.numbers([
        (field::TYPE, program.kind),
        (field::ID, program.id),
        (field::CREATED_BY_UID, c.shown_uid(program.uid)),
        (field::MAP_COUNT, maps.len() as u32),
        (field::GPL, flags),
        (field::VERIFIED_INSNS, program.verified),
        (field::JITED_LEN, 0),
        (field::XLATED_LEN, 0),
        (field::KSYM_COUNT, functions),
        (field::FUNC_LEN_COUNT, functions),
    ]);
    told.bytes(field::TAG, &program.tag);
    told.bytes(field::LOAD_TIME, &program.load_time.to_le_bytes());
    told.bytes(field::NAME, &program.name);
    told.zero(field::STATISTICS);
    for (count, size, linux) in field::RECORDS {
        told.numbers([(count, 0), (size, linux)]);
    }
    told.numbers([
        (field::FUNC_INFO_COUNT, (funcs.len() / 8) as u32),
        (field::LINE_INFO_COUNT, (lines.len() / 16) as u32),
    ]);
    if let Some(typed) = &program.typed {
        told.numbers([(field::BTF_ID, typed.btf.id())]);
    }
    hidden
        .into_iter()
        .flatten()
        .for_each(|array| told.zero(array));
    if dumps {
        told.numbers([(field::ATTACH_BTF_ID, 0), (field::TAG_COUNT, 1)]);
    }
    told.give(c, at)
}

/// The first `count` of the `records` of `size` bytes, or all of them.
/// The bytes of all that a caller may ask for can be more than a `usize`
/// counts where it has 32 bits.
pub(crate) fn first_records(records: &[u8], size: usize, count: u32) -> &[u8] {
    let there = records.len() / size;
    let count = usize::try_from(count).map_or(there, |count| count.min(there));
    &records[..count * size]
}

/// What `/proc/self/fdinfo` adds for a program, as Linux's
/// `bpf_prog_show_fdinfo`. Nothing is compiled or run, so `prog_jited` and
/// the statistics are 0.
pub(crate) fn fdinfo(file: &Arc<dyn FileHandle>) -> Option<Vec<u8>> {
    let p = &of(file)?.program;
    let tag: String = p.tag.iter().map(|b| format!("{b:02x}")).collect();
    Some(
        format!(
            "prog_type:\t{}\nprog_jited:\t0\nprog_tag:\t{tag}\nmemlock:\t{}\nprog_id:\t{}\nrun_time_ns:\t0\nrun_cnt:\t0\nrecursion_misses:\t0\nverified_insns:\t{}\n",
            p.kind,
            p.pages * PAGE_SIZE,
            p.id,
            p.verified
        )
        .into_bytes(),
    )
}

impl FileHandle for ProgFile {
    fn operations(&self) -> paludarium_host::Operations {
        paludarium_host::Operations::Refusing
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    /// `bpf_dummy_read`.
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    /// `bpf_dummy_write`.
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Ok(0)
    }
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(crate::files::anon_inode_stat())
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.status.of(O_RDWR)
    }
    /// `F_SETFL`, as Linux's `setfl`.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_capability_lists_are_linuxs() {
        assert!(net_admin(kind::XDP) && net_admin(kind::EXT) && net_admin(kind::NETFILTER));
        assert!(!net_admin(kind::SOCKET_FILTER) && !net_admin(kind::CGROUP_SKB));
        // SK_REUSEPORT (21) needs CAP_BPF only.
        assert!(!net_admin(21) && !perfmon(21));
        assert!(perfmon(kind::KPROBE) && perfmon(kind::EXT) && !perfmon(kind::XDP));
    }

    #[test]
    fn a_datagram_s_linear_part_is_what_its_pages_leave() {
        // As `truesize` counts the same datagrams: whole, then past
        // SKB_MAX_ALLOC the rest after whole pages, at most 17 of them.
        let expected = [
            (0, 0),
            (16064, 16064),
            (16065, 11969),
            (85696, 16064),
            (85697, 16065),
            (212_960, 143_328),
        ];
        for (len, linear) in expected {
            assert_eq!(unix_linear(len), linear, "{len} bytes");
        }
    }

    #[test]
    fn the_known_flags_are_linuxs() {
        assert_eq!(flag::KNOWN, 0x1_00ff);
    }

    #[test]
    fn a_tag_leaves_out_the_descriptors_of_maps() {
        let insn = |code, src, imm| Insn {
            code,
            dst: 1,
            src,
            off: 0,
            imm,
        };
        let pair = |fd| {
            vec![
                insn(0x18, 1, fd),
                Insn {
                    code: 0,
                    dst: 0,
                    src: 0,
                    off: 0,
                    imm: 0,
                },
            ]
        };
        assert_eq!(tag(&pair(3)), tag(&pair(9)));
        assert_ne!(
            tag(&[insn(0x18, 0, 3), insn(0, 0, 0)]),
            tag(&[insn(0x18, 0, 9), insn(0, 0, 0)])
        );
    }

    /// Tags of programs around map loads, pinned as they were before the
    /// tag was written in its own way: which immediates count, and which
    /// instruction is taken as a map load's second half.
    #[test]
    fn tags_of_programs_around_map_loads_are_pinned() {
        let i = |code: u8, dst: u8, src: u8, off: i16, imm: i32| Insn {
            code,
            dst,
            src,
            off,
            imm,
        };
        let bare = |imm| i(0, 0, 0, 0, imm);
        let exit = i(0x95, 0, 0, 0, 0);
        let programs: Vec<Vec<Insn>> = vec![
            vec![exit],
            vec![i(0xb7, 0, 0, 0, 7), exit],
            // A map by descriptor and by value, with a second half.
            vec![i(0x18, 1, 1, 0, 5), bare(9), exit],
            vec![i(0x18, 1, 2, 0, 5), bare(9), exit],
            // Other sources keep their immediates.
            vec![i(0x18, 1, 0, 0, 5), bare(9), exit],
            vec![i(0x18, 1, 3, 0, 5), bare(9), exit],
            vec![i(0x18, 1, 4, 0, 5), bare(9), exit],
            // A second half that is not bare keeps its immediate.
            vec![i(0x18, 1, 1, 0, 5), i(0, 1, 0, 0, 9), exit],
            vec![i(0x18, 1, 1, 0, 5), i(0, 0, 0, 1, 9), exit],
            vec![i(0x18, 1, 1, 0, 5), i(0x18, 1, 1, 0, 9), bare(4), exit],
            // Two map loads in a row, and one at the end.
            vec![
                i(0x18, 1, 1, 0, 5),
                bare(9),
                i(0x18, 2, 2, 0, 6),
                bare(8),
                exit,
            ],
            vec![exit, i(0x18, 1, 1, 0, 5)],
            // A bare instruction with no map load before it.
            vec![bare(3), exit],
        ];
        let tags: Vec<String> = programs
            .iter()
            .map(|p| tag(p).iter().map(|b| format!("{b:02x}")).collect())
            .collect();
        assert_eq!(tags, PINNED_TAGS);
    }
    const PINNED_TAGS: [&str; 13] = [
        "e1425229c865ac8b",
        "9efe8873120741b3",
        "846a7cf7f6566d88",
        "28c7446ad861bb21",
        "041926e44dc4d9bf",
        "bef723e0b05f433b",
        "20c4e3b7532641e1",
        "48f87ba874b3e293",
        "0f759d5078c0296d",
        "fc9fac9e34be4af4",
        "79dea481a1d8ade3",
        "303b33b78f34226a",
        "4a435f1781ec819c",
    ];

    #[test]
    fn the_gpl_compatible_licenses_are_linuxs() {
        assert!(gpl_compatible(b"GPL") && gpl_compatible(b"Dual BSD/GPL"));
        assert!(!gpl_compatible(b"MIT") && !gpl_compatible(b"GPL "));
    }
}
