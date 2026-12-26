//! The verifier of `BPF_PROG_LOAD`, for `BPF_PROG_TYPE_SOCKET_FILTER`, as
//! Linux's `kernel/bpf/verifier.c` and, in master, `cfg.c` check a
//! program: its structure first (`check_subprogs`, the checks of every
//! instruction's fields in `check_and_resolve_insns`, `check_cfg`), then
//! every path from the first instruction (`do_check`), with the state of
//! the registers and of the stack along it.
//!
//! The rule is that a program Linux rejects is never accepted. "Linux" is
//! two kernels here: master, which the checks follow, and the x86-64 test
//! machines' Linux 7.0. Where they decide differently, the program is
//! rejected, so that the emulator accepts only what both accept, but for
//! the stack, the calls, the exits, how far a pointer may be moved, what
//! is known of a number and the arithmetic below, which are master's.
//!
//! An operation on a pointer other than an addition or a subtraction makes
//! a number of it, of which nothing is known (7.0 refuses it). The loader
//! may see pointers' values anyway (`allow_ptr_leaks`), and a number is
//! never an address: every access through it is refused.
//!
//! Every function is static but the main program, as one that the
//! program's BTF says is global is refused: a call gives the
//! callee a frame of its own, up to 16 frames, whose stacks add up to 2048
//! bytes, each rounded up to 16, as master has it with its x86-64 JIT
//! (`MAX_BPF_STACK_JIT`; 7.0 takes 8 frames and 512 bytes). A recursive call
//! is refused before the walk, as master does (7.0 refuses it as the walk
//! goes 9 frames deep, `E2BIG`). An exit may be master's `unwind_exit`,
//! which in the main program is any other exit.
//!
//! The log lines are master's where the two kernels word them differently
//! (a misaligned access, a sleepable program); unit tests check those.
//! Master also writes a diagnostic after some errors at log level 1 or
//! more; that is not written here.
//!
//! What the verifier here does not do is a gap of the safe direction: it
//! rejects programs Linux accepts, and never the other way round.
//! - What is known of a scalar ([`scalar`]: its known bits and the values
//!   it and its low half may have) is never more than master knows, and
//!   less in places: so a jump decided here is decided by master the same
//!   way, and one master decides may be walked both ways here.
//! - No state is pruned: every path is counted, against the same limit of
//!   1,000,000 instructions and 8,192 pending branches, which Linux's
//!   pruning only keeps it further from. A path that reaches a state one
//!   was in before is counted without being walked again ([`Memo`]).
//! - A lookup's result is null until the program compares it with 0 in a
//!   64-bit `BPF_JEQ` or `BPF_JNE`, the immediate or a register known to
//!   be 0, or with a pointer that cannot be null, unless it is an array's
//!   element by a key the stack holds as Linux knows it
//!   (`get_constant_map_key`).
//! - Rejected outright, with a line of the emulator's own ("paludarium:
//!   ..."; a helper call's starts "unknown func", which tells libbpf and
//!   bpftool the helper is not there): the helpers a socket filter may
//!   call other than the map helpers (push, pop and peek too),
//!   `bpf_skb_load_bytes`, `bpf_skb_load_bytes_relative`,
//!   `bpf_get_socket_cookie`, `bpf_get_socket_uid`, `bpf_get_netns_cookie`
//!   and those of no arguments (the clocks, `bpf_get_prandom_u32`, the
//!   processor and NUMA node, the current task's IDs),
//!   `bpf_get_netns_cookie` of a scalar not known to be 0, kfuncs, the
//!   context's socket pointer (`__sk_buff.sk`), the pointers of a map's own
//!   struct and what is past its name ([`MAP_MEMBERS`]), BTF IDs in
//!   `BPF_LD_IMM64`, `may_goto`, indirect jumps, a back-edge (Linux takes
//!   a bounded loop from a privileged loader), and
//!   `BPF_F_TEST_REG_INVARIANTS` with a conditional jump.
//! - The loader has `CAP_BPF` and `CAP_PERFMON` ([`crate::bpf_prog`]
//!   refuses others), so the verifier allows what Linux allows them:
//!   pointer leaks, uninitialized stack reads and no Spectre sanitizing.
pub(crate) use crate::bpf_explain::Report;
use crate::bpf_lines::{Line, Lines, Source};
use history::{About, Event, Forgotten, History, NoSize, Past, Path, TAKEN_TYPES, Touched};
use paludarium_types::Errno;
use std::rc::Rc;
use std::sync::Arc;

mod constant;
mod history;
#[cfg(test)]
mod pins;
mod rewrite;
mod scalar;
mod trace;
mod unread;
mod unread_slots;

use scalar::{Cond, Op, Outcome, Scalar, Width};
pub(crate) use trace::Sink;
use trace::{Mark, Shown, Trace};

const EACCES: Errno = Errno(13);
const EPROTO: Errno = Errno(71);
/// The kernel's own `ENOTSUPP`, which reaches user space as it is.
const ENOTSUPP: Errno = Errno(524);
const E2BIG: Errno = Errno(7);

/// `BPF_COMPLEXITY_LIMIT_INSNS`.
const COMPLEXITY_LIMIT_INSNS: u32 = 1_000_000;
/// `BPF_COMPLEXITY_LIMIT_JMP_SEQ`.
const COMPLEXITY_LIMIT_JMP_SEQ: usize = 8192;
/// The most states [`Memo`] keeps, with those it is walking from.
const MEMO_STATES: usize = 1024;
/// Master's `MAX_BPF_STACK_JIT` (`bpf_prog_stack_limit`): a frame's stack,
/// and a chain of calls' together. Its smaller limit, 512, is for a program
/// that calls `bpf_clone_redirect`, which a socket filter may not.
const MAX_STACK: i64 = 2048;
/// `BPF_MAX_VAR_OFF`.
pub(crate) const MAX_VAR_OFF: i64 = 1 << 29;
/// `BPF_MAX_VAR_SIZ`.
const MAX_VAR_SIZE: u64 = 1 << 29;
/// The largest number `tnum_strn` writes in decimal, `S16_MAX`,
/// by master's logs.
const UNUM_MAX_DECIMAL: u64 = 0x7fff;
/// `MAX_BPF_REG`: R0 to R10.
const REGS: usize = 11;
/// The frame pointer, R10.
const FP: usize = 10;

mod class {
    pub const LD: u8 = 0x00;
    pub const LDX: u8 = 0x01;
    pub const ST: u8 = 0x02;
    pub const STX: u8 = 0x03;
    pub const ALU: u8 = 0x04;
    pub const JMP: u8 = 0x05;
    pub const JMP32: u8 = 0x06;
    pub const ALU64: u8 = 0x07;
}

mod size {
    pub const W: u8 = 0x00;
    pub const H: u8 = 0x08;
    pub const B: u8 = 0x10;
    pub const DW: u8 = 0x18;
}

mod mode {
    pub const IMM: u8 = 0x00;
    pub const ABS: u8 = 0x20;
    pub const IND: u8 = 0x40;
    pub const MEM: u8 = 0x60;
    pub const MEMSX: u8 = 0x80;
    pub const ATOMIC: u8 = 0xc0;
}

/// `BPF_K` and `BPF_X`, which for `BPF_END` are `BPF_TO_LE` and
/// `BPF_TO_BE`.
const X: u8 = 0x08;

/// The operations of a `BPF_ATOMIC`, in its `imm`.
mod atomic {
    pub const ADD: i32 = 0x00;
    pub const OR: i32 = 0x40;
    pub const AND: i32 = 0x50;
    pub const XOR: i32 = 0xa0;
    /// `BPF_FETCH`: the old value goes to the source register.
    pub const FETCH: i32 = 0x01;
    pub const XCHG: i32 = 0xe0 | FETCH;
    pub const CMPXCHG: i32 = 0xf0 | FETCH;
    pub const LOAD_ACQ: i32 = 0x100;
    pub const STORE_REL: i32 = 0x110;

    /// The register that the operation `op` of memory and the register
    /// `src` leaves the old value in, if any; `None` for no operation.
    pub fn old(op: i32, src: u8) -> Option<Option<u8>> {
        Some(match op {
            ADD | OR | AND | XOR => None,
            CMPXCHG => Some(0),
            XCHG => Some(src),
            _ if matches!(op & !FETCH, ADD | OR | AND | XOR) => Some(src),
            _ => return None,
        })
    }
}

mod alu {
    pub const ADD: u8 = 0x00;
    pub const SUB: u8 = 0x10;
    pub const MUL: u8 = 0x20;
    pub const DIV: u8 = 0x30;
    pub const OR: u8 = 0x40;
    pub const AND: u8 = 0x50;
    pub const LSH: u8 = 0x60;
    pub const RSH: u8 = 0x70;
    pub const NEG: u8 = 0x80;
    pub const MOD: u8 = 0x90;
    pub const XOR: u8 = 0xa0;
    pub const MOV: u8 = 0xb0;
    pub const ARSH: u8 = 0xc0;
    pub const END: u8 = 0xd0;
    /// The operations of two operands, with `BPF_K` and `BPF_X` both.
    pub const BINARY: [u8; 12] = [ADD, SUB, MUL, DIV, OR, AND, LSH, RSH, MOD, XOR, MOV, ARSH];
}

mod jmp {
    pub const JA: u8 = 0x00;
    pub const JEQ: u8 = 0x10;
    pub const JGT: u8 = 0x20;
    pub const JGE: u8 = 0x30;
    pub const JSET: u8 = 0x40;
    pub const JNE: u8 = 0x50;
    pub const JSGT: u8 = 0x60;
    pub const JSGE: u8 = 0x70;
    pub const CALL: u8 = 0x80;
    pub const EXIT: u8 = 0x90;
    pub const JLT: u8 = 0xa0;
    pub const JLE: u8 = 0xb0;
    pub const JSLT: u8 = 0xc0;
    pub const JSLE: u8 = 0xd0;
    pub const JCOND: u8 = 0xe0;
    pub const CONDITIONS: [u8; 11] = [JEQ, JGT, JGE, JSET, JNE, JSGT, JSGE, JLT, JLE, JSLT, JSLE];
}

/// `BPF_PSEUDO_*`, in `src_reg`.
mod pseudo {
    pub const MAP_FD: u8 = 1;
    pub const MAP_VALUE: u8 = 2;
    pub const BTF_ID: u8 = 3;
    pub const FUNC: u8 = 4;
    pub const MAP_IDX: u8 = 5;
    pub const MAP_IDX_VALUE: u8 = 6;
    pub const CALL: u8 = 1;
    pub const KFUNC_CALL: u8 = 2;
}

/// `BPF_ADDR_SPACE_CAST`, in a 64-bit `BPF_MOV`'s `off`.
const ADDR_SPACE_CAST: i16 = 1;

/// One `struct bpf_insn`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Insn {
    pub(crate) code: u8,
    pub(crate) dst: u8,
    pub(crate) src: u8,
    pub(crate) off: i16,
    pub(crate) imm: i32,
}

impl Insn {
    pub(crate) fn decode(b: [u8; 8]) -> Insn {
        Insn {
            code: b[0],
            dst: b[1] & 0x0f,
            src: b[1] >> 4,
            off: i16::from_le_bytes([b[2], b[3]]),
            imm: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }
    fn class(self) -> u8 {
        self.code & 0x07
    }
    fn op(self) -> u8 {
        self.code & 0xf0
    }
    fn mode(self) -> u8 {
        self.code & 0xe0
    }
    fn size(self) -> u8 {
        self.code & 0x18
    }
    fn x(self) -> bool {
        self.code & X != 0
    }
    fn jumps(self) -> bool {
        matches!(self.class(), class::JMP | class::JMP32)
    }
    /// `bpf_is_ldimm64`.
    fn ldimm64(self) -> bool {
        self.code == class::LD | mode::IMM | size::DW
    }
    /// Whether it calls a function of the program.
    fn calls_function(self) -> bool {
        self.code == class::JMP | jmp::CALL && self.src == pseudo::CALL
    }
    /// Whether it names a function of the program, `imm` instructions after
    /// the one that follows it: to call it, or as a callback of a helper.
    fn names_function(self) -> bool {
        self.calls_function() || self.ldimm64() && self.src == pseudo::FUNC
    }
    /// `bpf_jmp_offset`: a 32-bit `BPF_JA` jumps by `imm`.
    fn jump(self) -> i64 {
        if self.code == class::JMP32 | jmp::JA {
            i64::from(self.imm)
        } else {
            i64::from(self.off)
        }
    }
}

/// What the loader asked for that the checks depend on.
#[derive(Clone, Copy, Default)]
pub(crate) struct Options {
    /// `BPF_F_SLEEPABLE`.
    pub(crate) sleepable: bool,
    /// `BPF_F_STRICT_ALIGNMENT` without `BPF_F_ANY_ALIGNMENT`.
    pub(crate) strict_alignment: bool,
    /// `BPF_F_TEST_REG_INVARIANTS`.
    pub(crate) test_reg_invariants: bool,
    /// `BPF_F_TEST_RND_HI32`, which only the rewrites' length depends on
    /// here ([`rewrite`]).
    pub(crate) rnd_hi32: bool,
    /// Whether a refusal of a path is to be explained, which takes work
    /// only the log shows.
    pub(crate) explain: bool,
}

/// What the verifier needs of a map a program names by its descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MapShape {
    /// The map's ID, which tells two descriptors of one map apart from two
    /// maps (`used_maps` holds each map once).
    pub(crate) id: u32,
    pub(crate) kind: u32,
    pub(crate) key_size: u32,
    pub(crate) value_size: u32,
    pub(crate) max_entries: u32,
    pub(crate) flags: u32,
    /// The `excl_prog_hash` it was made with: the SHA-256 of the one
    /// program that may use it.
    pub(crate) exclusive: Option<[u8; 32]>,
    /// `bypass_spec_v1`: made by a loader with `CAP_PERFMON`, so an
    /// array's inlined lookup has no index mask.
    pub(crate) bypass_spec: bool,
    /// A map of maps' `inner_map_meta`: what the maps it holds are like.
    pub(crate) inner: Option<InnerShape>,
}

/// A map of maps' `inner_map_meta`, as `bpf_map_meta_alloc` copies it
/// from the map of `inner_map_fd`: its type, sizes and flags, and for an
/// array `bypass_spec_v1` too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InnerShape {
    pub(crate) kind: u32,
    pub(crate) key_size: u32,
    pub(crate) value_size: u32,
    pub(crate) max_entries: u32,
    pub(crate) flags: u32,
    pub(crate) bypass_spec: bool,
}

/// The index past `used_maps` from which a map's index stands for the
/// `inner_map_meta` of the map that many below it: the map a lookup in a
/// map of maps gives.
const INNER: u8 = MAX_USED_MAPS as u8;

/// The bit of a lookup's result ([`Ptr::MaybeNull`]) that makes it a map
/// of maps', which is the map of the index in the other bits once it is
/// not null.
const MAP_OF_MAPS: u8 = 0x80;

/// The sizes of the map the BPF_LD_IMM64 at `at` names, and else the most
/// that any of `maps`, or a map one of them holds, has.
fn map_sizes(
    loads: &std::collections::BTreeMap<usize, (u8, Option<u32>)>,
    maps: &[MapShape],
    at: Option<usize>,
) -> unread_slots::MapSizes {
    let named = at.and_then(|at| match loads.get(&at) {
        Some(&(map, None)) => Some(shape_of(maps, map)),
        _ => None,
    });
    if let Some(MapShape {
        key_size,
        value_size,
        ..
    }) = named
    {
        return unread_slots::MapSizes {
            key: key_size,
            value: value_size,
        };
    }
    let all = maps.iter().flat_map(|map| {
        let held = map.inner.map(|inner| (inner.key_size, inner.value_size));
        held.into_iter().chain([(map.key_size, map.value_size)])
    });
    let (key, value) = all.fold((0, 0), |(k, v), (key, value)| (k.max(key), v.max(value)));
    unread_slots::MapSizes { key, value }
}

/// The shape of the map of index `map`: one of `maps`, or the
/// `inner_map_meta` of one ([`INNER`]).
fn shape_of(maps: &[MapShape], map: u8) -> MapShape {
    if map < INNER {
        return maps[usize::from(map)];
    }
    let outer = maps[usize::from(map - INNER)];
    // Only a map of maps' lookup gives such an index.
    let Some(inner) = outer.inner else {
        return outer;
    };
    MapShape {
        id: outer.id,
        kind: inner.kind,
        key_size: inner.key_size,
        value_size: inner.value_size,
        max_entries: inner.max_entries,
        flags: inner.flags,
        exclusive: None,
        bypass_spec: inner.bypass_spec,
        inner: None,
    }
}

/// The struct a map of the type `kind` is, as its ops' `map_btf_id` names
/// it, which every type here has; `None` for a type the verifier knows no
/// struct of.
fn map_struct(kind: u32) -> Option<&'static str> {
    match kind {
        map_type::ARRAY | map_type::ARRAY_OF_MAPS | map_type::PROG_ARRAY => Some("bpf_array"),
        map_type::HASH | map_type::LRU_HASH | map_type::HASH_OF_MAPS => Some("bpf_htab"),
        map_type::LPM_TRIE => Some("lpm_trie"),
        map_type::QUEUE | map_type::STACK => Some("bpf_queue_stack"),
        map_type::BLOOM_FILTER => Some("bpf_bloom_filter"),
        _ => None,
    }
}

/// What a read of a map's struct reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Member {
    /// A number, or bytes of an array of them.
    Scalar,
    /// A pointer member whole, which Linux gives a `PTR_TO_BTF_ID` of.
    Pointer,
}

/// A member of `struct bpf_map`: its name, offset, size, and whether it is
/// a pointer.
pub(crate) struct MapMember(pub(crate) &'static str, pub(crate) u32, u32, bool);

/// `struct bpf_map` on x86-64 as Linux master lays it out (v7.4), the
/// one place the emulator keeps it: the members up to the name, which a
/// program may read ([`map_member`]) and [`crate::bpf`] fills
/// (`Map::prog_struct`), with no hole between two, and its size
/// ([`MAP_SIZE`]), which the maps' memory counts start from.
///
/// It is the struct of a kernel with `CONFIG_SECURITY` and `CONFIG_MEMCG`,
/// as distributions build it, whose pointers come before `map_type` and the
/// name. The test machines' Linux 7.0, Ubuntu's, differs: it carries `u32
/// excl` after the SHA-256, from Linux 7.2's 0fb6c9ed6493 ("libbpf: Reject
/// non-exclusive metadata maps in the signed loader"), which 7.3 removed
/// again (a2d784869a0f), so its members from `ops` on are 8 bytes further.
pub(crate) const MAP_MEMBERS: [MapMember; 19] = [
    MapMember("sha", 0, 32, false),
    MapMember("ops", 32, 8, true),
    MapMember("inner_map_meta", 40, 8, true),
    MapMember("security", 48, 8, true),
    MapMember("map_type", 56, 4, false),
    MapMember("key_size", 60, 4, false),
    MapMember("value_size", 64, 4, false),
    MapMember("max_entries", 68, 4, false),
    MapMember("map_extra", 72, 8, false),
    MapMember("map_flags", 80, 4, false),
    MapMember("id", 84, 4, false),
    MapMember("record", 88, 8, true),
    MapMember("numa_node", 96, 4, false),
    MapMember("btf_key_type_id", 100, 4, false),
    MapMember("btf_value_type_id", 104, 4, false),
    MapMember("btf_vmlinux_value_type_id", 108, 4, false),
    MapMember("btf", 112, 8, true),
    MapMember("objcg", 120, 8, true),
    MapMember("name", 128, 16, false),
];

/// `sizeof(struct bpf_map)` of Linux master, as v7.4 counts it in the
/// memory of its maps. Upstream v7.0 has 288 too: master's `unsigned long
/// user` (a04286f6d828) takes the room its `struct mutex` gave up, which has
/// a pointer where 7.0's has a list. Ubuntu's 7.0 has 296. The members after
/// the name (the mutex, the counts) are not described here.
pub(crate) const MAP_SIZE: u64 = 288;

/// The offset of the member `name` of [`MAP_MEMBERS`].
pub(crate) fn map_member_offset(name: &str) -> usize {
    MAP_MEMBERS
        .iter()
        .find(|m| m.0 == name)
        .map_or(usize::MAX, |m| m.1 as usize)
}

/// Where [`MAP_MEMBERS`] end: the end of the name.
pub(crate) const MAP_MEMBERS_END: usize = 144;

/// `btf_struct_walk` of `bytes` at `off` into a map's struct, whose first
/// member is the `struct bpf_map` the walk goes into: a read within one
/// member, a number anywhere within it (an array of them is one), a
/// pointer only whole.
fn map_member(off: u32, bytes: u32) -> Checked<Member> {
    let Some(MapMember(name, start, size, pointer)) = MAP_MEMBERS.iter().find(|m| off < m.1 + m.2)
    else {
        return gap("the members of struct bpf_map past its name");
    };
    let end = start + size;
    if *pointer {
        if bytes != *size || off != *start {
            return refuse(
                EACCES,
                format!(
                    "cannot access ptr member {name} with moff {start} in struct bpf_map \
                     with off {off} size {bytes}"
                ),
            );
        }
        return Ok(Member::Pointer);
    }
    if off + bytes > end {
        return refuse(
            EACCES,
            format!(
                "access beyond the end of member {name} (mend:{end}) in struct bpf_map \
                 with off {off} size {bytes}"
            ),
        );
    }
    Ok(Member::Scalar)
}

/// The maps a program may name: by descriptor, and by index in the
/// loader's `fd_array`. A closure is the maps by descriptor alone, with no
/// `fd_array`, so every method past [`Maps::map`] gives that by default.
pub(crate) trait Maps {
    /// `__bpf_map_get` of a descriptor: the map's shape, or `EBADF` for no
    /// descriptor and `EINVAL` for one of no map.
    fn map(&mut self, fd: i32) -> Result<MapShape, Errno>;
    /// Whether the loader gave an `fd_array`.
    fn has_fd_array(&self) -> bool {
        false
    }
    /// The loader's `fd_array_cnt`.
    fn fd_array_cnt(&self) -> u32 {
        0
    }
    /// The descriptor at `index` in the loader's `fd_array`, or `EFAULT`
    /// where it cannot be read.
    fn fd_at(&mut self, index: u32) -> Result<i32, Errno> {
        let _ = index;
        Err(Errno::EFAULT)
    }
}

impl<F: FnMut(i32) -> Result<MapShape, Errno>> Maps for F {
    fn map(&mut self, fd: i32) -> Result<MapShape, Errno> {
        self(fd)
    }
}

/// `MAX_USED_MAPS`.
pub(crate) const MAX_USED_MAPS: usize = 64;

/// Master's `MAX_FD_ARRAY_CNT`.
const MAX_FD_ARRAY_CNT: u32 = 4096;

mod map_type {
    pub const HASH: u32 = 1;
    pub const ARRAY: u32 = 2;
    pub const PROG_ARRAY: u32 = 3;
    pub const LRU_HASH: u32 = 9;
    pub const LPM_TRIE: u32 = 11;
    pub const ARRAY_OF_MAPS: u32 = 12;
    pub const HASH_OF_MAPS: u32 = 13;
    pub const QUEUE: u32 = 22;
    pub const STACK: u32 = 23;
    pub const BLOOM_FILTER: u32 = 30;
}

/// The map flags a program's access depends on (`bpf_map_flags_to_cap`).
const F_RDONLY_PROG: u32 = 1 << 7;
/// `BPF_F_INNER_MAP`: an array that may stand for the arrays of a map of
/// maps, whose sizes differ.
const F_INNER_MAP: u32 = 1 << 12;
const F_WRONLY_PROG: u32 = 1 << 8;

/// The helpers in range, `enum bpf_func_id`.
mod func {
    pub const MAP_LOOKUP_ELEM: i32 = 1;
    pub const TAIL_CALL: i32 = 12;
    pub const MAP_UPDATE_ELEM: i32 = 2;
    pub const MAP_DELETE_ELEM: i32 = 3;
    pub const KTIME_GET_NS: i32 = 5;
    pub const GET_PRANDOM_U32: i32 = 7;
    pub const GET_SMP_PROCESSOR_ID: i32 = 8;
    pub const GET_CURRENT_PID_TGID: i32 = 14;
    pub const GET_CURRENT_UID_GID: i32 = 15;
    pub const SKB_LOAD_BYTES: i32 = 26;
    pub const GET_NUMA_NODE_ID: i32 = 42;
    pub const GET_SOCKET_COOKIE: i32 = 46;
    pub const GET_SOCKET_UID: i32 = 47;
    pub const SKB_LOAD_BYTES_RELATIVE: i32 = 68;
    pub const MAP_PUSH_ELEM: i32 = 87;
    pub const MAP_POP_ELEM: i32 = 88;
    pub const MAP_PEEK_ELEM: i32 = 89;
    pub const GET_NETNS_COOKIE: i32 = 122;
    pub const KTIME_GET_BOOT_NS: i32 = 125;
    pub const KTIME_GET_COARSE_NS: i32 = 160;
    pub const KTIME_GET_TAI_NS: i32 = 208;
}

/// The names of `enum bpf_func_id`, by ID, without the `bpf_` that
/// `func_id_name` puts before each: the helpers Linux 7.0 knows
/// (`__BPF_FUNC_MAX_ID` is 212).
const HELPER_NAMES: &str = "\
    unspec map_lookup_elem map_update_elem map_delete_elem probe_read ktime_get_ns \
    trace_printk get_prandom_u32 get_smp_processor_id skb_store_bytes \
    l3_csum_replace l4_csum_replace tail_call clone_redirect get_current_pid_tgid \
    get_current_uid_gid get_current_comm get_cgroup_classid skb_vlan_push \
    skb_vlan_pop skb_get_tunnel_key skb_set_tunnel_key perf_event_read redirect \
    get_route_realm perf_event_output skb_load_bytes get_stackid csum_diff \
    skb_get_tunnel_opt skb_set_tunnel_opt skb_change_proto skb_change_type \
    skb_under_cgroup get_hash_recalc get_current_task probe_write_user \
    current_task_under_cgroup skb_change_tail skb_pull_data csum_update \
    set_hash_invalid get_numa_node_id skb_change_head xdp_adjust_head probe_read_str \
    get_socket_cookie get_socket_uid set_hash setsockopt skb_adjust_room \
    redirect_map sk_redirect_map sock_map_update xdp_adjust_meta \
    perf_event_read_value perf_prog_read_value getsockopt override_return \
    sock_ops_cb_flags_set msg_redirect_map msg_apply_bytes msg_cork_bytes \
    msg_pull_data bind xdp_adjust_tail skb_get_xfrm_state get_stack \
    skb_load_bytes_relative fib_lookup sock_hash_update msg_redirect_hash \
    sk_redirect_hash lwt_push_encap lwt_seg6_store_bytes lwt_seg6_adjust_srh \
    lwt_seg6_action rc_repeat rc_keydown skb_cgroup_id get_current_cgroup_id \
    get_local_storage sk_select_reuseport skb_ancestor_cgroup_id sk_lookup_tcp \
    sk_lookup_udp sk_release map_push_elem map_pop_elem map_peek_elem msg_push_data \
    msg_pop_data rc_pointer_rel spin_lock spin_unlock sk_fullsock tcp_sock \
    skb_ecn_set_ce get_listener_sock skc_lookup_tcp tcp_check_syncookie \
    sysctl_get_name sysctl_get_current_value sysctl_get_new_value \
    sysctl_set_new_value strtol strtoul sk_storage_get sk_storage_delete send_signal \
    tcp_gen_syncookie skb_output probe_read_user probe_read_kernel \
    probe_read_user_str probe_read_kernel_str tcp_send_ack send_signal_thread \
    jiffies64 read_branch_records get_ns_current_pid_tgid xdp_output \
    get_netns_cookie get_current_ancestor_cgroup_id sk_assign ktime_get_boot_ns \
    seq_printf seq_write sk_cgroup_id sk_ancestor_cgroup_id ringbuf_output \
    ringbuf_reserve ringbuf_submit ringbuf_discard ringbuf_query csum_level \
    skc_to_tcp6_sock skc_to_tcp_sock skc_to_tcp_timewait_sock \
    skc_to_tcp_request_sock skc_to_udp6_sock get_task_stack load_hdr_opt \
    store_hdr_opt reserve_hdr_opt inode_storage_get inode_storage_delete d_path \
    copy_from_user snprintf_btf seq_printf_btf skb_cgroup_classid redirect_neigh \
    per_cpu_ptr this_cpu_ptr redirect_peer task_storage_get task_storage_delete \
    get_current_task_btf bprm_opts_set ktime_get_coarse_ns ima_inode_hash \
    sock_from_file check_mtu for_each_map_elem snprintf sys_bpf \
    btf_find_by_name_kind sys_close timer_init timer_set_callback timer_start \
    timer_cancel get_func_ip get_attach_cookie task_pt_regs get_branch_snapshot \
    trace_vprintk skc_to_unix_sock kallsyms_lookup_name find_vma loop strncmp \
    get_func_arg get_func_ret get_func_arg_cnt get_retval set_retval \
    xdp_get_buff_len xdp_load_bytes xdp_store_bytes copy_from_user_task \
    skb_set_tstamp ima_file_hash kptr_xchg map_lookup_percpu_elem skc_to_mptcp_sock \
    dynptr_from_mem ringbuf_reserve_dynptr ringbuf_submit_dynptr \
    ringbuf_discard_dynptr dynptr_read dynptr_write dynptr_data \
    tcp_raw_gen_syncookie_ipv4 tcp_raw_gen_syncookie_ipv6 \
    tcp_raw_check_syncookie_ipv4 tcp_raw_check_syncookie_ipv6 ktime_get_tai_ns \
    user_ringbuf_drain cgrp_storage_get cgrp_storage_delete";

/// `func_id_name`, or `None` for an ID out of range.
pub(crate) fn helper_name(id: i32) -> Option<&'static str> {
    HELPER_NAMES
        .split_whitespace()
        .nth(usize::try_from(id).ok()?)
}

/// Whether `sk_filter_func_proto` gives a helper to a loader with
/// `CAP_BPF` and `CAP_PERFMON`: its own, then `bpf_sk_base_func_proto`'s
/// and `bpf_base_func_proto`'s (the same in master).
fn socket_filter_helper(id: i32) -> bool {
    matches!(
        id,
        // sk_filter_func_proto.
        25 | 26 | 46 | 47 | 68 | 122
        // bpf_sk_base_func_proto.
        | 136..=140 | 160 | 178 | 196
        // bpf_base_func_proto, for every loader.
        | 1..=3 | 5 | 7 | 8 | 12 | 14 | 15 | 42 | 87..=89 | 105 | 106 | 120 | 125
        | 130..=134 | 182 | 195 | 208
        // With CAP_BPF.
        | 17 | 37 | 80 | 93 | 94 | 118 | 123 | 153 | 154 | 156 | 157 | 164 | 169..=172
        | 181 | 194 | 197..=203 | 209..=211
        // With CAP_PERFMON.
        | 6 | 16 | 22 | 35 | 55 | 109 | 112..=115 | 117 | 141 | 148 | 149 | 158 | 165
        | 175..=177 | 180 | 191
    )
}

/// The offsets in `struct __sk_buff` that a socket filter's access to it
/// depends on.
mod skb {
    pub const SIZE: i64 = 192;
    /// `cb[0]` to the end of `cb[4]`.
    pub const CB: std::ops::Range<i64> = 48..68;
    /// `sk`, a pointer.
    pub const SK: std::ops::Range<i64> = 168..176;
}

/// What a valid access to the context gives.
enum Field {
    Scalar,
    /// `__sk_buff.sk`, `PTR_TO_SOCK_COMMON_OR_NULL`.
    Socket,
}

/// `sk_filter_is_valid_access` and `bpf_skb_is_valid_access` (the same in
/// master) of `size` bytes at `off`.
fn context_field(off: i64, size: i64, write: bool) -> Option<Field> {
    // A socket filter's own refusals: tc_classid, data, data_end, family
    // to local_port, data_meta, tstamp, wire_len and hwtstamp.
    if matches!(off, 72..=83 | 88..=143 | 152..=163 | 184..=191) {
        return None;
    }
    if write && !skb::CB.contains(&off) {
        return None;
    }
    if !(0..skb::SIZE).contains(&off) || off % size != 0 {
        return None;
    }
    match off {
        _ if skb::CB.contains(&off) => (off + size <= skb::CB.end).then_some(Field::Scalar),
        // flow_keys, tstamp_type and the padding after it.
        144..=151 | 180..=183 => None,
        _ if skb::SK.contains(&off) => (size == 8).then_some(Field::Socket),
        // The rest are 4-byte fields that may be read narrower
        // (bpf_ctx_narrow_access_ok).
        _ => (size <= 4).then_some(Field::Scalar),
    }
}

/// A program that passed.
#[derive(Debug)]
pub(crate) struct Verified {
    /// `insn_processed`, which fdinfo's `verified_insns` gives.
    pub(crate) processed: u32,
    /// The instructions walked, as [`Memo`] counts some unwalked.
    #[cfg(test)]
    pub(crate) walked: u32,
    /// The stack each function uses (`stack_depth`), in bytes, rounded up
    /// to 8, the main program's first.
    #[cfg(test)]
    pub(crate) stack_depth: Vec<u32>,
    /// `max_stack_depth`: the most stack a chain of calls takes.
    pub(crate) max_stack_depth: u32,
    /// What each function took, the main program's first.
    pub(crate) functions: Vec<Function>,
    /// The maps the program uses (`used_maps`), by ID.
    pub(crate) maps: Vec<u32>,
    /// Each `BPF_LD_IMM64` of a map: the map's index in `maps`, and the
    /// offset in the value of a `BPF_PSEUDO_MAP_VALUE`.
    pub(crate) loads: std::collections::BTreeMap<usize, (u8, Option<u32>)>,
    /// `prog->len` after Linux's rewrites ([`rewrite`]), which the
    /// program's memory grows to and its socket is charged for.
    pub(crate) len: usize,
    /// Where each of `functions` is after them.
    pub(crate) starts: Vec<usize>,
    /// The lines that are left, where they are after them.
    pub(crate) lines: Vec<Line>,
}

/// Why a program is refused: the error and the line the log gets.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Rejection {
    pub(crate) errno: Errno,
    pub(crate) line: String,
    /// `insn_processed` when it was refused; none where the verifier had
    /// not begun with the instructions (master's `err_prep`), as the log
    /// then has no statistics.
    pub(crate) processed: Option<u32>,
    pub(crate) max_stack_depth: u32,
    /// What each function known by then took, the main program's first.
    pub(crate) functions: Vec<Function>,
    /// What master writes after the line at log level 1, where it is here.
    pub(crate) report: Option<Box<Report>>,
    /// The program as the walk had it, where master wrote some of its
    /// conditional jumps as plain ones first ([`constant`]); the
    /// explanation lists these instructions.
    pub(crate) wired: Option<Vec<Insn>>,
    /// Where its instructions come from, as far as that was known by then.
    pub(crate) source: Box<Source>,
}

/// A function's share of the walk (`bpf_subprog_info`), which master's
/// log statistics give a line each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Function {
    /// What the loader says of it ([`Late::declared`]).
    pub(crate) declared: Option<Declared>,
    /// The instructions processed in the function itself (`insns_self`).
    pub(crate) own: u32,
    /// Those processed while it was on the path's chain of calls, its
    /// callees' with its own (`insns_total`).
    pub(crate) total: u32,
    /// The stack its frames used, rounded up to 8 (`stack_depth`).
    pub(crate) stack: u32,
}

/// A function as the loader declares it (`func_info`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Declared {
    /// Its first instruction.
    pub(crate) at: u32,
    /// The ID of its type, and what that says: its name, each byte a
    /// character, and whether other programs may call it.
    pub(crate) type_id: u32,
    pub(crate) name: std::rc::Rc<str>,
    pub(crate) global: bool,
}

/// What a load has besides the instructions.
#[derive(Default)]
pub(crate) struct Late<'a> {
    /// The functions in the order of their places, if the loader says.
    pub(crate) declared: Option<Vec<Declared>>,
    /// Reads the lines of the source, if the loader gives any, once it is
    /// known where the functions start.
    pub(crate) lines: Option<Box<ReadLines<'a>>>,
}

/// [`Late::lines`]: gets where each function starts.
pub(crate) type ReadLines<'a> = dyn FnOnce(&[usize]) -> Result<Lines, (Errno, String)> + 'a;

/// Why a check refused: the error, the line the log gets, and what master
/// writes after it, for the refusals it is written for here.
#[derive(Debug, PartialEq, Eq)]
struct Refused {
    errno: Errno,
    line: String,
    report: Option<Box<Report>>,
    /// What a refusal of a path's registers or memory is about, which its
    /// explanation is written from where the path is (`About::report`).
    about: Option<Box<About>>,
}

type Checked<T> = Result<T, Refused>;

fn refuse<T>(errno: Errno, line: impl Into<String>) -> Checked<T> {
    Err(Refused {
        errno,
        line: line.into(),
        report: None,
        about: None,
    })
}

/// A refusal of a path's registers or memory, which master explains.
fn refuse_about<T>(errno: Errno, line: impl Into<String>, about: About) -> Checked<T> {
    Err(Refused {
        errno,
        line: line.into(),
        report: None,
        about: Some(Box::new(about)),
    })
}

/// The end of a refusal's line that Linux writes with no newline: the
/// next line of the log goes on from it.
pub(crate) const UNENDED: char = '\u{0}';

/// A refusal with what master writes after its line.
fn refuse_explained<T>(errno: Errno, line: impl Into<String>, report: Report) -> Checked<T> {
    Err(Refused {
        errno,
        line: line.into(),
        report: Some(Box::new(report)),
        about: None,
    })
}

/// What the emulator does not verify yet, which Linux may take.
fn gap<T>(what: &str) -> Checked<T> {
    refuse(
        Errno::EINVAL,
        format!("paludarium: {what} are not verified yet"),
    )
}

/// `bpf_check`'s first check of the instructions, which comes before
/// `process_fd_array` and the rest ([`crate::bpf_prog`] makes it): the
/// last one may not be the first half of a BPF_LD_IMM64.
pub(crate) fn ends_in_half(insns: &[Insn]) -> bool {
    insns.last().is_some_and(|i| i.ldimm64())
}

/// `bpf_check` for a socket filter, from the checks of the instructions on,
/// for a program [`ends_in_half`] took. `BPF_PROG_LOAD` refuses no
/// instructions at all (`E2BIG`) before it gets here.
#[cfg(test)]
pub(crate) fn check(
    insns: &[Insn],
    options: Options,
    maps: &mut dyn Maps,
) -> Result<Verified, Rejection> {
    check_after(insns, options, maps, || Ok(Late::default()), None)
}

/// [`check`] with `process_fd_array` first, then `late`: the checks
/// `bpf_check` makes between it and the instructions. `sink` gets the
/// walk's trace ([`trace`]) of a program refused in it.
pub(crate) fn check_after<'a>(
    insns: &[Insn],
    options: Options,
    maps: &mut dyn Maps,
    late: impl FnOnce() -> Result<Late<'a>, (Errno, String)>,
    sink: Option<&mut dyn Sink>,
) -> Result<Verified, Rejection> {
    debug_assert!(!insns.is_empty() && !ends_in_half(insns));
    let mut walk = Walk {
        checks: Checks {
            seen: vec![false; insns.len()],
            zext: vec![false; insns.len()],
            ..Checks::default()
        },
        slot_effort: unread_slots::EFFORT,
        ..Walk::default()
    };
    if let Err(Refused {
        errno,
        line,
        report,
        ..
    }) = walk.checks.bind_fd_array(options, maps)
    {
        return Err(Rejection {
            errno,
            line,
            processed: None,
            max_stack_depth: 0,
            functions: Vec::new(),
            report,
            wired: None,
            source: Box::default(),
        });
    }
    let mut wired = None;
    let mut removed = false;
    let result = late()
        .or_else(|(errno, line)| refuse(errno, line))
        .and_then(|late| structure(insns, options, maps, late, &mut walk, &mut wired))
        .and_then(|()| {
            walk.meets = unread::meets(insns, &walk.checks.starts);
            let wired = wired.as_deref().unwrap_or(insns);
            let start = sink.is_some().then(|| walk.clone());
            let result = walk.walk(wired, options, &mut None);
            if let (Some(sink), Some(start)) = (sink, start) {
                start.trace(wired, insns, options, sink, (&result, &walk.taken));
            }
            result
        })
        .and_then(|()| walk.max_stack_depth(wired.as_deref().unwrap_or(insns)))
        .and_then(|()| {
            // The functions no path came to go first.
            removed = true;
            let facts = walk.facts(wired.as_deref().unwrap_or(insns), options);
            let lines: Vec<usize> = walk.records().iter().map(|line| line.at as usize).collect();
            rewrite::after(&facts, &walk.checks.starts, &lines)
        });
    match result {
        Ok(after) => Ok(Verified {
            processed: walk.taken.processed,
            #[cfg(test)]
            walked: walk.walked,
            #[cfg(test)]
            stack_depth: walk
                .checks
                .depth
                .iter()
                .map(|d| d.div_ceil(8) * 8)
                .collect(),
            max_stack_depth: walk.max_depth,
            functions: walk.kept_functions(),
            maps: walk.checks.maps.iter().map(|m| m.id).collect(),
            loads: std::mem::take(&mut walk.checks.loads),
            len: after.len,
            starts: after.starts,
            lines: after
                .lines
                .into_iter()
                .map(|(line, at)| Line {
                    at: at as u32,
                    ..walk.records()[line]
                })
                .collect(),
        }),
        Err(Refused {
            errno,
            line,
            report,
            ..
        }) => Err(Rejection {
            errno,
            line,
            processed: Some(walk.taken.processed),
            max_stack_depth: walk.max_depth,
            functions: if removed {
                walk.kept_functions()
            } else {
                walk.functions()
            },
            report,
            wired,
            source: Box::new(Source {
                starts: walk.checks.starts,
                declared: walk.checks.declared,
                lines: walk.lines,
            }),
        }),
    }
}

/// The checks before any path is walked, in master's order. `wired` gets
/// the program with the jumps decided beforehand, if there are any
/// ([`constant::wire`]).
fn structure(
    insns: &[Insn],
    options: Options,
    maps: &mut dyn Maps,
    late: Late<'_>,
    walk: &mut Walk,
    wired: &mut Option<Vec<Insn>>,
) -> Checked<()> {
    // add_subprogs, then kfuncs.
    // Those found before a refusal stay, with nothing taken.
    let declared = late.declared.as_deref();
    let found = add_subprogs(insns, declared.unwrap_or_default(), &mut walk.checks.starts);
    walk.checks.depth = vec![0; walk.checks.starts.len()];
    walk.taken.functions = vec![[0; 2]; walk.checks.starts.len()];
    found?;
    if let Some(declared) = declared {
        if declared.len() != walk.checks.starts.len() {
            return refuse(
                Errno::EINVAL,
                "number of funcs in func_info doesn't match number of subprogs",
            );
        }
        walk.checks.declared = declared.to_vec();
    }
    for insn in insns {
        if insn.code == class::JMP | jmp::CALL && insn.src == pseudo::KFUNC_CALL {
            return gap("kfuncs");
        }
    }
    // Before the lines and the shape of the functions, as in master
    // (c26e97721b17).
    abnormal_return(insns, &walk.checks.starts, !walk.checks.declared.is_empty())?;
    if let Some(read) = late.lines {
        let lines = read(&walk.checks.starts).or_else(|(errno, line)| refuse(errno, line))?;
        walk.lines = Some(Arc::new(lines));
    }
    subprogs(insns, &walk.checks.starts)?;
    if walk.checks.declared.iter().skip(1).any(|f| f.global) {
        return gap("global functions");
    }
    let mut i = 0;
    while i < insns.len() {
        // A BPF_LD_IMM64's second half is checked with its first.
        i += fields(insns, i, options, maps, &mut walk.checks)?;
    }
    exclusive_maps(insns, &walk.checks.maps)?;
    let back_edge = cfg(insns)?;
    *wired = constant::wire(insns, &walk.checks.starts);
    no_recursion(wired.as_deref().unwrap_or(insns), &walk.checks)?;
    if let Some((from, to)) = back_edge {
        return refuse(Errno::EINVAL, format!("back-edge from insn {from} to {to}"));
    }
    // check_attach_btf_id: a socket filter cannot sleep. Master's words
    // (8cfb77d30920).
    if options.sleepable {
        return refuse(Errno::EINVAL, "Program of this type cannot be sleepable");
    }
    if options.test_reg_invariants
        && insns
            .iter()
            .any(|i| i.jumps() && !matches!(i.op(), jmp::JA | jmp::CALL | jmp::EXIT))
    {
        return gap("register invariants (BPF_F_TEST_REG_INVARIANTS) of conditional jumps");
    }
    Ok(())
}

/// Refuses a program that has a map made for another one
/// (`excl_prog_hash`), whether an instruction names the map or only the
/// `fd_array` binds it.
///
/// The place is master's (55f17779d649). Linux 7.0 compares as it adds
/// each map, so before the instructions after the one naming it, and for
/// a map `fd_array_cnt` binds before the program has its hash, with 32
/// zero bytes in its stead.
fn exclusive_maps(insns: &[Insn], maps: &[MapShape]) -> Checked<()> {
    if maps.iter().all(|m| m.exclusive.is_none()) {
        return Ok(());
    }
    let digest = crate::bpf_prog::digest(insns);
    if maps
        .iter()
        .any(|m| m.exclusive.is_some_and(|hash| hash != digest))
    {
        return refuse(EACCES, "program's hash doesn't match map's excl_prog_hash");
    }
    Ok(())
}

/// `BPF_MAX_SUBPROGS`.
const MAX_SUBPROGS: usize = 256;
/// Master's `BPF_UNWIND_EXIT`, the `src_reg` of an exit that goes on where
/// the caller's `unwind_goto` (`BPF_UNWIND_GOTO`, the same number) says.
const UNWIND: i32 = 1;
/// Master's `MAX_CALL_FRAMES`.
const MAX_CALL_FRAMES: usize = 16;

/// `add_subprogs`: where each function starts, in order, the main
/// program's at 0 and one at each target of a `BPF_PSEUDO_CALL` or a
/// `BPF_PSEUDO_FUNC`, and after those one where each of `declared` is.
/// The loader has `CAP_BPF`.
fn add_subprogs(insns: &[Insn], declared: &[Declared], starts: &mut Vec<usize>) -> Checked<()> {
    starts.push(0);
    let named = insns.iter().enumerate();
    let named = named
        .filter(|(_, insn)| insn.names_function())
        .map(|(i, insn)| i as i64 + i64::from(insn.imm) + 1);
    for to in named.chain(declared.iter().map(|f| i64::from(f.at))) {
        if to < 0 || to >= insns.len() as i64 {
            return refuse(Errno::EINVAL, "call to invalid destination");
        }
        let to = to as usize;
        if let Err(at) = starts.binary_search(&to) {
            if starts.len() >= MAX_SUBPROGS {
                return refuse(E2BIG, "too many subprograms");
            }
            starts.insert(at, to);
        }
    }
    Ok(())
}

/// The instructions of function `f`.
fn body(starts: &[usize], n: usize, f: usize) -> std::ops::Range<usize> {
    starts[f]..starts.get(f + 1).copied().unwrap_or(n)
}

/// `check_subprogs`: jumps stay in their function, and each function's
/// last instruction is an exit or a jump.
fn subprogs(insns: &[Insn], starts: &[usize]) -> Checked<()> {
    for f in 0..starts.len() {
        let range = body(starts, insns.len(), f);
        for i in range.clone() {
            let insn = insns[i];
            if insn.jumps() && !matches!(insn.op(), jmp::CALL | jmp::EXIT) {
                let to = i as i64 + insn.jump() + 1;
                if to < range.start as i64 || to >= range.end as i64 {
                    return refuse_explained(
                        Errno::EINVAL,
                        format!("jump out of range from insn {i} to {to}"),
                        Report::structure(
                            i,
                            "jump out of range",
                            format!(
                                "Instruction {i} jumps to instruction {to}, but subprogram {f} only \
                                 contains instructions {} through {}. A branch target must stay \
                                 inside the same subprogram.",
                                range.start,
                                range.end - 1
                            ),
                            "Keep branch targets within the same subprogram, or use an explicit \
                             subprogram call.",
                        ),
                    );
                }
            }
        }
        let last = insns[range.end - 1].code;
        if last != class::JMP | jmp::EXIT
            && last != class::JMP32 | jmp::JA
            && last != class::JMP | jmp::JA
        {
            let i = range.end - 1;
            return refuse_explained(
                Errno::EINVAL,
                "last insn is not an exit or jmp",
                Report::structure(
                    i,
                    "subprogram can fall through",
                    format!(
                        "Subprogram {f} reaches its last instruction {i} without an exit or jump, \
                         so control could continue into the next subprogram."
                    ),
                    "End each subprogram with an exit or an explicit jump that keeps control flow \
                     inside the subprogram.",
                ),
            );
        }
    }
    Ok(())
}

/// No function but the main program may use `BPF_LD_ABS` or `BPF_LD_IND`,
/// or call `bpf_tail_call`, where no BTF says what it returns: each may
/// return from it.
fn abnormal_return(insns: &[Insn], starts: &[usize], declared: bool) -> Checked<()> {
    let packet = |i: &Insn| i.class() == class::LD && matches!(i.mode(), mode::ABS | mode::IND);
    let tail =
        |i: &Insn| i.code == class::JMP | jmp::CALL && i.src == 0 && i.imm == func::TAIL_CALL;
    for f in 1..starts.len() {
        let body = &insns[body(starts, insns.len(), f)];
        let what = if body.iter().any(packet) {
            "LD_ABS"
        } else if body.iter().any(tail) {
            "tail_call"
        } else {
            continue;
        };
        if declared {
            return gap(&format!("functions with {what}"));
        }
        return refuse(
            Errno::EINVAL,
            format!("{what} is not allowed in subprogs without BTF"),
        );
    }
    Ok(())
}

/// `bpf_opcode_in_insntable`, master's (which also has `BPF_CALL|BPF_X`).
fn known(code: u8) -> bool {
    let op = code & 0xf0;
    match code & 0x07 {
        class::ALU => alu::BINARY.contains(&op) || code == class::ALU | alu::NEG || op == alu::END,
        class::ALU64 => {
            alu::BINARY.contains(&op)
                || code == class::ALU64 | alu::NEG
                || code == class::ALU64 | alu::END
        }
        class::JMP => {
            jmp::CONDITIONS.contains(&op)
                || code == class::JMP | jmp::CALL
                || code == class::JMP | jmp::EXIT
                || code == class::JMP | jmp::JA
                // UAPI-exposed: an indirect jump, may_goto, and master's
                // indirect call.
                || code == class::JMP | jmp::JA | X
                || code == class::JMP | jmp::JCOND
                || code == class::JMP | jmp::CALL | X
        }
        class::JMP32 => jmp::CONDITIONS.contains(&op) || code == class::JMP32 | jmp::JA,
        class::STX => matches!(code & 0xe0, mode::MEM | mode::ATOMIC),
        class::ST => code & 0xe0 == mode::MEM,
        class::LDX => {
            code & 0xe0 == mode::MEM || (code & 0xe0 == mode::MEMSX && code & 0x18 != size::DW)
        }
        _ => {
            code == class::LD | mode::IMM | size::DW
                || (matches!(code & 0xe0, mode::ABS | mode::IND) && code & 0x18 != size::DW)
        }
    }
}

/// `check_and_resolve_insns` for the instruction at `i`: its registers,
/// a BPF_LD_IMM64's second half, the opcode, and the other fields
/// ([`insn_fields`]).
/// Gives how many instructions it took.
fn fields(
    insns: &[Insn],
    i: usize,
    options: Options,
    maps: &mut dyn Maps,
    checks: &mut Checks,
) -> Checked<usize> {
    let insn = insns[i];
    if usize::from(insn.dst) >= REGS {
        return refuse(Errno::EINVAL, format!("R{} is invalid", insn.dst));
    }
    if usize::from(insn.src) >= REGS {
        return refuse(Errno::EINVAL, format!("R{} is invalid", insn.src));
    }
    if insn.ldimm64() {
        let next = insns.get(i + 1);
        if next.is_none_or(|n| n.code != 0 || n.dst != 0 || n.src != 0 || n.off != 0) {
            return refuse(Errno::EINVAL, "invalid bpf_ld_imm64 insn");
        }
        // Master's place; 7.0 refuses it as it walks the instruction.
        if insn.off != 0 {
            return refuse(Errno::EINVAL, "BPF_LD_IMM64 uses reserved fields");
        }
        let second = next.map_or(0, |n| n.imm);
        match insn.src {
            0 => return Ok(2),
            pseudo::BTF_ID => return gap("BTF IDs in BPF_LD_IMM64"),
            // Its target has been looked at (add_subprogs), and its second
            // half may be any number.
            pseudo::FUNC => return Ok(2),
            pseudo::MAP_VALUE | pseudo::MAP_IDX_VALUE => {}
            pseudo::MAP_FD | pseudo::MAP_IDX if second == 0 => {}
            _ => return refuse(Errno::EINVAL, "unrecognized bpf_ld_imm64 insn"),
        }
        let map = if matches!(insn.src, pseudo::MAP_IDX | pseudo::MAP_IDX_VALUE) {
            checks.map_at(insn.imm as u32, options, maps)?
        } else {
            checks.use_map(insn.imm, options, maps)?
        };
        let value = if matches!(insn.src, pseudo::MAP_VALUE | pseudo::MAP_IDX_VALUE) {
            // map_direct_value_addr: an array of one element alone.
            let shape = checks.maps[usize::from(map)];
            let off = second as u32;
            if shape.kind != map_type::ARRAY {
                return refuse(
                    Errno::EINVAL,
                    "no direct value access support for this map type",
                );
            }
            let errno = if shape.max_entries != 1 {
                Some(ENOTSUPP)
            } else if off >= shape.value_size {
                Some(Errno::EINVAL)
            } else {
                None
            };
            if let Some(errno) = errno {
                return refuse(
                    errno,
                    format!(
                        "invalid access to map value pointer, value_size={} off={off}",
                        shape.value_size
                    ),
                );
            }
            Some(off)
        } else {
            None
        };
        checks.loads.insert(i, (map, value));
        return Ok(2);
    }
    if !known(insn.code) {
        return refuse(Errno::EINVAL, format!("unknown opcode {:02x}", insn.code));
    }
    insn_fields(insn).map(|()| 1)
}

/// The values a field may hold: any, or one of these.
type Values = Option<&'static [i32]>;
const ANY: Values = None;
const ZERO: Values = Some(&[0]);

/// What the fields of an instruction Linux knows the code of may hold.
enum Rule {
    /// Each of `src_reg`, `dst_reg`, `off` and `imm` in its values, or
    /// "`name` uses reserved fields".
    Fields {
        name: &'static str,
        src: Values,
        dst: Values,
        off: Values,
        imm: Values,
    },
    /// "`name` uses reserved fields", whatever the fields hold.
    Never(&'static str),
    /// Any fields: the walk checks them, as Linux's `check_atomic` does
    /// ([`Checks::atomic`]), so none is refused here.
    Walked,
    /// A 64-bit `BPF_MOV` of a register with `off` [`ADDR_SPACE_CAST`]:
    /// `imm` names the address spaces, 1 to 0 or 0 to 1.
    AddrSpaceCast,
    /// `may_goto`, and `unwind_goto`, whose `src_reg` is [`UNWIND`]:
    /// `BPF_JMP | BPF_JCOND`, with no other register and an `imm` of 0, or "invalid may_goto imm".
    MayGoto,
}

/// The rule for `insn`'s fields. A source register goes with `BPF_X`, and
/// an `imm` with `BPF_K`; what each instruction takes besides is its own.
fn rule(insn: Insn) -> Rule {
    let fields = |name, src, dst, off, imm| Rule::Fields {
        name,
        src,
        dst,
        off,
        imm,
    };
    let wide = matches!(insn.class(), class::ALU64 | class::JMP);
    let x = insn.x();
    // The operand an operation does not have is 0.
    let (src, imm) = if x { (ANY, ZERO) } else { (ZERO, ANY) };
    match insn.class() {
        class::ALU | class::ALU64 => match insn.op() {
            alu::NEG if x => Rule::Never("BPF_NEG"),
            alu::NEG => fields("BPF_NEG", ZERO, ANY, ZERO, ZERO),
            alu::END if wide && x => Rule::Never("BPF_END"),
            alu::END => fields("BPF_END", ZERO, ANY, ZERO, Some(&[16, 32, 64])),
            // A move of a register may sign-extend its 8, 16 or 32 bits.
            alu::MOV if x && wide && insn.off == ADDR_SPACE_CAST => Rule::AddrSpaceCast,
            alu::MOV if x && wide => fields("BPF_MOV", ANY, ANY, Some(&[0, 8, 16, 32]), ZERO),
            alu::MOV if x => fields("BPF_MOV", ANY, ANY, Some(&[0, 8, 16]), ZERO),
            alu::MOV => fields("BPF_MOV", ZERO, ANY, ZERO, ANY),
            // A division and a remainder may be signed.
            alu::DIV | alu::MOD => fields("BPF_ALU", src, ANY, Some(&[0, 1]), imm),
            _ => fields("BPF_ALU", src, ANY, ZERO, imm),
        },
        class::LDX if matches!(insn.mode(), mode::MEM | mode::MEMSX) => {
            fields("BPF_LDX", ANY, ANY, ANY, ZERO)
        }
        class::LDX => Rule::Never("BPF_LDX"),
        class::STX if insn.mode() == mode::ATOMIC => Rule::Walked,
        class::STX if insn.mode() == mode::MEM => fields("BPF_STX", ANY, ANY, ANY, ZERO),
        class::STX => Rule::Never("BPF_STX"),
        class::ST if insn.mode() == mode::MEM => fields("BPF_ST", ZERO, ANY, ANY, ANY),
        class::ST => Rule::Never("BPF_ST"),
        class::JMP | class::JMP32 => match insn.op() {
            // `callx`, of the register in dst_reg.
            jmp::CALL if insn.code == class::JMP | jmp::CALL | X => {
                fields("BPF_CALL|BPF_X", ZERO, ANY, ZERO, ZERO)
            }
            jmp::CALL if x || !wide => Rule::Never("BPF_CALL"),
            // A kfunc's `off` names the BTF it is in.
            jmp::CALL if insn.src == pseudo::KFUNC_CALL => fields("BPF_CALL", ANY, ZERO, ANY, ANY),
            jmp::CALL => fields("BPF_CALL", Some(&[0, pseudo::CALL as i32]), ZERO, ZERO, ANY),
            jmp::JA if x => fields("BPF_JA|BPF_X", ZERO, ANY, ZERO, ZERO),
            // `gotol` jumps by its `imm`, and `ja` by its `off`.
            jmp::JA if wide => fields("BPF_JA", ZERO, ZERO, ANY, ZERO),
            jmp::JA => fields("BPF_JA", ZERO, ZERO, ZERO, ANY),
            jmp::EXIT if x || !wide => Rule::Never("BPF_EXIT"),
            jmp::EXIT => fields("BPF_EXIT", Some(&[0, UNWIND]), ZERO, ANY, ZERO),
            jmp::JCOND => Rule::MayGoto,
            _ => fields("BPF_JMP/JMP32", src, ANY, ANY, imm),
        },
        // BPF_LD_ABS and BPF_LD_IND: a BPF_LD_IMM64 has been dealt with.
        _ if insn.size() == size::DW => Rule::Never("BPF_LD_[ABS|IND]"),
        _ if insn.mode() == mode::ABS => fields("BPF_LD_[ABS|IND]", ZERO, ZERO, ZERO, ANY),
        _ => fields("BPF_LD_[ABS|IND]", ANY, ZERO, ZERO, ANY),
    }
}

/// Refuses an instruction whose fields hold what its [`rule`] does not
/// take.
fn insn_fields(insn: Insn) -> Checked<()> {
    let holds = |values: Values, value: i32| values.is_none_or(|v| v.contains(&value));
    let reserved = |name: &str| refuse(Errno::EINVAL, format!("{name} uses reserved fields"));
    match rule(insn) {
        Rule::Fields {
            name,
            src,
            dst,
            off,
            imm,
        } => {
            let taken = holds(src, i32::from(insn.src))
                && holds(dst, i32::from(insn.dst))
                && holds(off, i32::from(insn.off))
                && holds(imm, insn.imm);
            if taken { Ok(()) } else { reserved(name) }
        }
        Rule::Never(name) => reserved(name),
        Rule::Walked => Ok(()),
        Rule::AddrSpaceCast if matches!(insn.imm, 1 | 0x1_0000) => Ok(()),
        Rule::AddrSpaceCast => refuse(
            Errno::EINVAL,
            "addr_space_cast insn can only convert between address space 1 and 0",
        ),
        Rule::MayGoto
            if insn.code == class::JMP | jmp::JCOND
                && i32::from(insn.src) <= UNWIND
                && insn.dst == 0
                && insn.imm == 0 =>
        {
            Ok(())
        }
        Rule::MayGoto => refuse(Errno::EINVAL, format!("invalid may_goto imm {}", insn.imm)),
    }
}

/// The calls and references each function makes, in the order of its
/// instructions: where, and to which function.
fn links(insns: &[Insn], starts: &[usize]) -> Vec<Vec<(usize, usize)>> {
    let links = |f: usize| {
        body(starts, insns.len(), f)
            .filter(|&i| insns[i].names_function())
            .map(|i| (i, named(insns, starts, i)))
            .collect()
    };
    (0..starts.len()).map(links).collect()
}

/// The function the call or reference at `i` names.
fn named(insns: &[Insn], starts: &[usize], i: usize) -> usize {
    let start = (i as i64 + i64::from(insns[i].imm) + 1) as usize;
    starts.binary_search(&start).unwrap_or(0)
}

/// Why a circle that the call or reference at `at` closes is refused, from
/// a function to another, which `declared` may have names for.
fn recursive<T>(at: usize, what: &str, declared: &[Declared], ends: [usize; 2]) -> Checked<T> {
    let [from, to] = ends.map(|f| declared.get(f).map_or("", |f| &f.name));
    refuse_explained(
        Errno::EINVAL,
        format!("recursive call from {from}() to {to}()"),
        Report::structure(
            at,
            "recursive subprogram call",
            format!(
                "This {what} would make the subprogram call graph recursive. The verifier \
                 requires a finite, acyclic call graph so it can bound stack depth and analysis."
            ),
            "Rewrite the recursion as an explicit bounded loop, or split the logic so subprogram \
             calls do not form a cycle.",
        ),
    )
}

/// Refuses a function that calls itself, directly or through others, in any
/// instruction a jump decided beforehand does not skip, whether or not a
/// path takes it (master's `sort_subprogs_topo`). Each function is entered from the first not yet
/// entered, and its calls are tried in the order a walk of its instructions
/// finishes them ([`finish_order`]): the first call to a function still
/// being entered is the one named, and the one master explains. A reference to a function is not
/// followed here, nor is a call so skipped, but both are after the walk
/// ([`Walk::max_stack_depth`]).
fn no_recursion(insns: &[Insn], checks: &Checks) -> Checked<()> {
    let starts = &checks.starts;
    #[derive(Clone, Copy, PartialEq)]
    enum Entered {
        Not,
        Open,
        Done,
    }
    let calls: Vec<Vec<(usize, usize)>> = (0..starts.len())
        .map(|f| {
            finish_order(insns, starts, f)
                .into_iter()
                .filter(|&i| insns[i].calls_function())
                .map(|i| (i, named(insns, starts, i)))
                .collect()
        })
        .collect();
    let mut entered = vec![Entered::Not; starts.len()];
    for first in 0..starts.len() {
        if entered[first] != Entered::Not {
            continue;
        }
        entered[first] = Entered::Open;
        let mut open = vec![first];
        while let Some(&f) = open.last() {
            let next = calls[f]
                .iter()
                .copied()
                .find(|&(_, g)| entered[g] != Entered::Done);
            match next {
                Some((at, g)) if entered[g] == Entered::Open => {
                    return recursive(at, "bpf2bpf call", &checks.declared, [f, g]);
                }
                Some((_, g)) => {
                    entered[g] = Entered::Open;
                    open.push(g);
                }
                None => {
                    entered[f] = Entered::Done;
                    open.pop();
                }
            }
        }
    }
    Ok(())
}

/// The instructions of function `f` that a walk from its start reaches, in
/// the order it finishes them: from each it goes first to the next
/// instruction, unless it is an exit or an unconditional jump, then to
/// where it jumps; a packet load (`BPF_LD_ABS`, `BPF_LD_IND`) may also
/// leave the function, by its last exit. A call is not followed into its
/// function.
fn finish_order(insns: &[Insn], starts: &[usize], f: usize) -> Vec<usize> {
    let range = body(starts, insns.len(), f);
    let last_exit = range
        .clone()
        .rev()
        .find(|&i| insns[i].jumps() && insns[i].op() == jmp::EXIT);
    let next = |at: usize| -> Vec<usize> {
        let insn = insns[at];
        let mut to = Vec::with_capacity(3);
        let here = at as i64;
        let jumps = insn.jumps() && insn.op() != jmp::CALL;
        let ends = jumps && matches!(insn.op(), jmp::EXIT | jmp::JA);
        if !ends {
            to.push(here + if insn.ldimm64() { 2 } else { 1 });
        }
        if jumps && insn.op() != jmp::EXIT {
            to.push(here + insn.jump() + 1);
        }
        if insn.class() == class::LD && matches!(insn.mode(), mode::ABS | mode::IND) {
            to.extend(last_exit.map(|e| e as i64));
        }
        to.into_iter()
            .filter_map(|t| usize::try_from(t).ok().filter(|&t| t < insns.len()))
            .collect()
    };
    let mut seen = vec![false; insns.len()];
    let mut done = Vec::new();
    let mut path = vec![(range.start, next(range.start), 0)];
    seen[range.start] = true;
    while let Some((at, ways, taken)) = path.last_mut() {
        let Some(to) = ways.get(*taken).copied() else {
            done.push(*at);
            path.pop();
            continue;
        };
        *taken += 1;
        if !seen[to] {
            seen[to] = true;
            path.push((to, next(to), 0));
        }
    }
    done
}

/// The check of the program's shape, before any path is walked: from the
/// first instruction, every instruction is reached by following jumps,
/// calls and fall-throughs; none is reached again while the way to it is
/// still being followed (a loop, which is refused here; Linux takes a
/// bounded one from a privileged loader); no jump lands on the second half
/// of a BPF_LD_IMM64; and every instruction but those second halves is
/// reached.
///
/// The ways out of an instruction are followed one at a time and each to
/// its end before the next, the fall-through first (after a call, the
/// instructions that follow it before the function): which loop is named
/// when there are several follows from that order. As Linux goes on past
/// a loop, an instruction no way reaches, a jump into a BPF_LD_IMM64 and
/// a recursive call ([`no_recursion`]) are named before it.
fn cfg(insns: &[Insn]) -> Checked<Option<(usize, usize)>> {
    #[derive(Clone, Copy, PartialEq)]
    enum Seen {
        Not,
        /// On the way being followed.
        Open,
        /// Every way out of it followed.
        Done,
    }
    /// A way out of an instruction: where it leads, and whether it is a
    /// call or a reference, whose function may be one the way is in
    /// ([`no_recursion`]).
    #[derive(Clone, Copy)]
    struct Way {
        to: i64,
        call: bool,
    }
    /// An instruction on the way being followed, with its ways out and how
    /// many of them have been taken.
    struct Step {
        at: usize,
        ways: [Option<Way>; 2],
        taken: usize,
    }
    let ways = |at: usize| -> Checked<[Option<Way>; 2]> {
        let insn = insns[at];
        let here = at as i64;
        let plain = |to: i64| Some(Way { to, call: false });
        if !insn.jumps() {
            let width = if insn.ldimm64() { 2 } else { 1 };
            let named = insn.names_function().then(|| Way {
                to: here + i64::from(insn.imm) + 1,
                call: true,
            });
            return Ok([plain(here + width), named]);
        }
        Ok(match insn.op() {
            jmp::EXIT => [None, None],
            jmp::CALL if insn.src == pseudo::CALL => [
                plain(here + 1),
                Some(Way {
                    to: here + i64::from(insn.imm) + 1,
                    call: true,
                }),
            ],
            jmp::CALL => [plain(here + 1), None],
            jmp::JA if insn.x() => return gap("indirect jumps"),
            jmp::JA => [plain(here + insn.jump() + 1), None],
            _ => [plain(here + 1), plain(here + i64::from(insn.off) + 1)],
        })
    };
    let n = insns.len();
    let mut seen = vec![Seen::Not; n];
    seen[0] = Seen::Open;
    // The first loop found, which is refused once every other check has
    // passed.
    let mut back_edge = None;
    let mut path = vec![Step {
        at: 0,
        ways: ways(0)?,
        taken: 0,
    }];
    while let Some(step) = path.last_mut() {
        let from = step.at;
        let Some(way) = step.ways.get(step.taken).copied().flatten() else {
            seen[from] = Seen::Done;
            path.pop();
            continue;
        };
        step.taken += 1;
        // The earlier checks keep jumps and calls in the program.
        let Some(to) = usize::try_from(way.to).ok().filter(|&to| to < n) else {
            return refuse_explained(
                Errno::EINVAL,
                format!("jump out of range from insn {from} to {}", way.to),
                Report::structure(
                    from,
                    "jump out of range",
                    format!(
                        "Instruction {from} jumps to instruction {}, but the program only contains \
                         instructions 0 through {}.",
                        way.to,
                        n - 1
                    ),
                    "Keep branch targets inside the program.",
                ),
            );
        };
        match seen[to] {
            Seen::Not => {
                seen[to] = Seen::Open;
                path.push(Step {
                    at: to,
                    ways: ways(to)?,
                    taken: 0,
                });
            }
            // Linux takes the loop from a privileged loader and goes on;
            // the walk refuses it here, after the checks below.
            Seen::Open if !way.call => {
                back_edge.get_or_insert((from, to));
            }
            Seen::Open | Seen::Done => {}
        }
    }
    let mut at = 0;
    while at < n {
        if seen[at] != Seen::Done {
            return refuse_explained(
                Errno::EINVAL,
                format!("unreachable insn {at}"),
                Report::structure(
                    at,
                    "unreachable instruction",
                    format!("Instruction {at} is not reachable from the program entry point."),
                    "Remove the unreachable instruction or add valid control flow that reaches it.",
                ),
            );
        }
        if insns[at].ldimm64() {
            if seen[at + 1] != Seen::Not {
                return refuse_explained(
                    Errno::EINVAL,
                    format!("jump into the middle of ldimm64 insn {at}"),
                    Report::structure(
                        at,
                        "jump into ldimm64 immediate",
                        format!(
                            "Control flow reaches the second half of the ldimm64 instruction pair \
                             that starts at instruction {at}."
                        ),
                        "Target the first instruction of the ldimm64 pair, or restructure the \
                         jump target.",
                    ),
                );
            }
            at += 1;
        }
        at += 1;
    }
    Ok(back_edge)
}

/// What a register holds: Linux's `enum bpf_reg_type`, for the types in
/// range, with a pointer's fixed offset (`reg->off`), and what the verifier
/// knows of a scalar and the copies it is one of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Reg {
    NotInit,
    Scalar(Scalar, Link),
    Ptr(Ptr, i32),
}

/// The copies of one value a scalar is one of (`reg->id`): the registers
/// and spills a move, a spill or a fill made of it, which hold the value
/// still, or the value plus a constant (`add`). What a jump tells of one
/// is what every other copy is told, moved by the difference of their
/// constants ([`State::sync`]). `id` names them, 0 none.
///
/// A narrower move, spill or fill of a value that may not fit in it is no
/// copy, and leaves the one it is made of as it was: master's log gives it
/// no ID.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct Link {
    id: u32,
    add: Add,
}

/// The constant a copy holds more than the value (`BPF_ADD_CONST32` or
/// `BPF_ADD_CONST64` with `reg->delta`): one 64-bit addition or
/// subtraction of a constant, or one 32-bit one of a value below 2^32.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Add {
    /// The value itself.
    #[default]
    None,
    W32(i32),
    W64(i32),
}

impl Add {
    /// The constant, 0 for the value itself.
    fn delta(self) -> i64 {
        match self {
            Add::None => 0,
            Add::W32(d) | Add::W64(d) => i64::from(d),
        }
    }
}

impl Link {
    /// One of no copies.
    const NONE: Link = Link {
        id: 0,
        add: Add::None,
    };
    /// The same copies, or none where the value may not fit.
    fn if_fits(self, fits: bool) -> Link {
        if fits { self } else { Link::NONE }
    }
    /// Whether what a jump tells of this copy is told to `copy` too.
    fn told(self, copy: Link) -> bool {
        self.id != 0 && self.id == copy.id && self.tells(Scalar::ANY, copy).is_some()
    }
    /// What is known of `copy`, a copy of the same value, where this one is
    /// `now`: the same if they hold the same, and else `now` moved by what
    /// their constants are apart, in 32 bits if either was added in 32.
    /// Nothing where one was added in 32 bits and the other in 64, as what
    /// they are apart then depends on the value.
    fn tells(self, now: Scalar, copy: Link) -> Option<(Scalar, Link)> {
        let width = match (self.add, copy.add) {
            (Add::W32(_), Add::W64(_)) | (Add::W64(_), Add::W32(_)) => return None,
            (Add::W32(_), _) | (_, Add::W32(_)) => Width::W32,
            _ => Width::W64,
        };
        let apart = copy.add.delta() - self.add.delta();
        if apart == 0 {
            return Some((now, self));
        }
        let moved = Scalar::binary(Op::Add, width, now, Scalar::exact(apart as u64));
        Some((moved.unwrap_or(Scalar::ANY), copy))
    }
}

/// The most copies a jump tells what it tells of the registers it compares
/// (`BPF_LINKED_REGS_MAX`). The copies past them are no copies then
/// ([`State::cap_copies`]).
const LINKED_REGS: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Ptr {
    /// `PTR_TO_CTX`, the `struct __sk_buff` R1 starts with, at the
    /// register's fixed offset plus a variable one, as [`Ptr::Value`]'s,
    /// which no access or helper takes.
    Ctx(Scalar),
    /// `PTR_TO_STACK`, from the frame pointer of the frame of this number
    /// (`frameno`, 0 the main program's), at the register's fixed offset
    /// plus a variable one, as [`Ptr::Value`]'s.
    Stack(u8, Scalar),
    /// `CONST_PTR_TO_MAP`, the map of an index into `used_maps`, or from
    /// [`INNER`] on the `inner_map_meta` of one.
    Map(u8),
    /// `PTR_TO_MAP_VALUE`, into a value of the map, at the register's
    /// fixed offset plus a variable one (`var_off` and the bounds), which
    /// a scalar the verifier does not know moved it by ([`FIXED`] where
    /// none did), and the ID of the lookup's result it was.
    Value(u8, Scalar, Lookup),
    /// `PTR_TO_MAP_VALUE | PTR_MAYBE_NULL`, a lookup's result before the
    /// program compares it with 0, with the ID every copy of it shares; with
    /// [`MAP_OF_MAPS`], a map of maps' lookup's,
    /// `CONST_PTR_TO_MAP | PTR_MAYBE_NULL` of the map of the other bits.
    MaybeNull(u8, u32),
}

/// The ID of the lookup's result a value was before its null check, which
/// only the log tells (0 none): no part of what the pointer is.
#[derive(Clone, Copy, Debug, Default)]
struct Lookup(u32);

impl PartialEq for Lookup {
    fn eq(&self, _: &Lookup) -> bool {
        true
    }
}
impl Eq for Lookup {}
impl std::hash::Hash for Lookup {
    fn hash<H: std::hash::Hasher>(&self, _: &mut H) {}
}

impl Ptr {
    /// `reg_type_str`.
    fn name(self) -> &'static str {
        match self {
            Ptr::Ctx(_) => "ctx",
            Ptr::Stack(..) => "fp",
            Ptr::Map(_) => "map_ptr",
            Ptr::Value(..) => "map_value",
            Ptr::MaybeNull(map, _) if map & MAP_OF_MAPS != 0 => "map_ptr_or_null",
            Ptr::MaybeNull(..) => "map_value_or_null",
        }
    }
    /// The variable offset.
    fn variable(self) -> Scalar {
        match self {
            Ptr::Ctx(var) | Ptr::Stack(_, var) | Ptr::Value(_, var, _) => var,
            Ptr::Map(_) | Ptr::MaybeNull(..) => FIXED,
        }
    }
    /// The same pointer at the variable offset `var`, where it may have one.
    fn at(self, var: Scalar) -> Ptr {
        match self {
            Ptr::Ctx(_) => Ptr::Ctx(var),
            Ptr::Stack(frame, _) => Ptr::Stack(frame, var),
            Ptr::Value(map, _, id) => Ptr::Value(map, var, id),
            Ptr::Map(_) | Ptr::MaybeNull(..) => self,
        }
    }
    /// `mark_ptr_not_null_reg` of a lookup's result of `map`: a pointer to
    /// a value, or to the map a map of maps holds.
    fn not_null(map: u8, id: u32) -> Ptr {
        if map & MAP_OF_MAPS != 0 {
            Ptr::Map(map & !MAP_OF_MAPS)
        } else {
            Ptr::Value(map, FIXED, Lookup(id))
        }
    }
}

/// A scalar the verifier knows nothing of.
const UNKNOWN: Reg = Reg::Scalar(Scalar::ANY, Link::NONE);

/// The variable offset of a pointer that no unknown scalar moved: 0.
const FIXED: Scalar = Scalar::ZERO;

/// The scalar `v`.
fn value(v: u64) -> Reg {
    Reg::Scalar(Scalar::exact(v), Link::NONE)
}

/// A scalar of no copies.
fn scalar(v: Scalar) -> Reg {
    Reg::Scalar(v, Link::NONE)
}

/// A scalar known to be 0.
fn is_zero(reg: Reg) -> bool {
    matches!(reg, Reg::Scalar(v, _) if v.known() == Some(0))
}

/// `reg_type_str` of a register.
fn reg_name(reg: Reg) -> &'static str {
    match reg {
        Reg::NotInit => "?",
        Reg::Scalar(..) => "scalar",
        Reg::Ptr(p, _) => p.name(),
    }
}

/// An 8-byte stack slot as its `slot_type` has it: a register spilled
/// whole (`STACK_SPILL`); a scalar spilled into its first `size` bytes,
/// an aligned store narrower than the slot, whose value a read from its
/// start takes; or bytes a read takes as a scalar. A privileged loader
/// may read slots never written (`allow_uninit_stack`), so those are bytes
/// too. `zeros` has bit `i` set where `slot_type[i]` is `STACK_ZERO`,
/// which a store of 0 that is no spill makes: byte `i` is the one `i + 1`
/// below the slot's top. A narrower spill keeps the register's whole value,
/// as Linux does, and is one of its copies (`link`) when the value fits in
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Slot {
    Bytes(u8),
    Spill(Reg),
    Narrow {
        value: Scalar,
        size: u8,
        zeros: u8,
        link: Link,
    },
}

impl Slot {
    /// A slot never written.
    const FRESH: Slot = Slot::Bytes(0);
    /// The bytes that are `STACK_SPILL`.
    fn spilled(self) -> u8 {
        match self {
            Slot::Bytes(_) => 0,
            Slot::Spill(_) => 0xff,
            Slot::Narrow { size, .. } => spill_bytes(size),
        }
    }
    /// Whether it holds one of a scalar's copies.
    fn linked(&self) -> bool {
        matches!(
            self,
            Slot::Spill(Reg::Scalar(_, link)) | Slot::Narrow { link, .. } if link.id != 0
        )
    }
    /// The bytes that are `STACK_ZERO`.
    fn zeros(self) -> u8 {
        match self {
            Slot::Bytes(zeros) | Slot::Narrow { zeros, .. } => zeros,
            Slot::Spill(_) => 0,
        }
    }
    /// The bytes a read takes as 0: those that are `STACK_ZERO`, and those
    /// of a spill of a scalar the verifier knows is 0, which master takes
    /// as bytes of 0 too (69fdbe63e169). Linux 7.0 takes only the former.
    fn zero_bytes(self) -> u8 {
        self.zeros() | if self.holds_zero() { self.spilled() } else { 0 }
    }
    /// Whether it is a spill of a scalar.
    fn holds_a_number(&self) -> bool {
        matches!(self, Slot::Spill(Reg::Scalar(..)) | Slot::Narrow { .. })
    }
    /// Whether it is a spill of a scalar known to be 0.
    fn holds_zero(self) -> bool {
        matches!(
            self,
            Slot::Spill(Reg::Scalar(value, _)) | Slot::Narrow { value, .. }
                if value.known() == Some(0)
        )
    }
}

/// The bytes `save_register_state` makes `STACK_SPILL` for a spill of
/// `size`: from `slot_type[7]`, the slot's lowest address, up.
fn spill_bytes(size: u8) -> u8 {
    (0xff_u16 << (8 - size)) as u8
}

/// The bit of the byte at `at` in its slot's `slot_type`.
fn slot_byte(at: i64) -> u8 {
    1 << ((-at - 1) % 8)
}

/// A frame's stack, by 8-byte slot from the frame pointer down, as far as
/// it was used: the slots past those are [`Slot::FRESH`]. The states of
/// paths that left it as it was share it.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
struct Stack(Rc<Vec<Slot>>);

impl Stack {
    /// The slot of the byte at `at` below the frame pointer.
    fn index(at: i64) -> usize {
        ((-at - 1) / 8) as usize
    }
    fn slot(&self, at: i64) -> Slot {
        self.0.get(Self::index(at)).copied().unwrap_or(Slot::FRESH)
    }
    fn slot_mut(&mut self, at: i64) -> &mut Slot {
        let index = Self::index(at);
        let slots = Rc::make_mut(&mut self.0);
        if slots.len() <= index {
            slots.resize(index + 1, Slot::FRESH);
        }
        &mut slots[index]
    }
    /// Every slot, if one of them is `wanted`; else none, and the stack
    /// stays shared.
    fn slots_if(&mut self, wanted: impl Fn(&Slot) -> bool) -> &mut [Slot] {
        if self.0.iter().any(wanted) {
            Rc::make_mut(&mut self.0).as_mut_slice()
        } else {
            &mut []
        }
    }
    /// Without the fresh slots at its end, so that equal stacks compare
    /// equal.
    fn trim(&mut self) {
        let used = self
            .0
            .iter()
            .rposition(|&s| s != Slot::FRESH)
            .map_or(0, |i| i + 1);
        if used < self.0.len() {
            Rc::make_mut(&mut self.0).truncate(used);
        }
    }
}

/// Each register's `subreg_def`: the instruction that wrote its low 32
/// bits only, if the last write did and nothing has read it as 64 bits
/// since.
type Subreg = [Option<u32>; REGS];

/// A frame below the current one: the caller's registers as the call
/// left them, its stack, its function and where it goes on.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Caller {
    regs: [Reg; REGS],
    subreg: Subreg,
    stack: Stack,
    subprog: usize,
    ret: usize,
}

/// A path's state (`bpf_verifier_state`): the current frame's registers,
/// stack and function, and the frames of its callers, as many as its
/// number (`curframe`).
#[derive(Clone, PartialEq, Eq, Hash)]
struct State {
    insn: usize,
    regs: [Reg; REGS],
    subreg: Subreg,
    stack: Stack,
    subprog: usize,
    callers: Vec<Caller>,
    /// What the path did, for an explanation; no part of its identity.
    history: History,
    /// The registers of the current frame master has forgotten, for an
    /// explanation; no part of its identity ([`unread`]).
    forgotten: Forgotten,
    /// What the trace shows of it; no part of its identity.
    shown: Shown,
    /// The last ID given to a value on any way; no part of its identity.
    ids: u32,
}

impl State {
    /// Each scalar's copies, in a register or spilled, in the order Linux
    /// collects them (`collect_linked_regs`): the current frame first and
    /// its callers' down to the first, in each the registers but the frame
    /// pointer, then the stack's slots from its top (of a stack with no
    /// copies, none).
    fn each_link(&mut self, mut f: impl FnMut(&mut Link, Option<&mut Scalar>)) {
        let frames = std::iter::once((&mut self.regs, &mut self.stack)).chain(
            self.callers
                .iter_mut()
                .rev()
                .map(|caller| (&mut caller.regs, &mut caller.stack)),
        );
        for (regs, stack) in frames {
            for reg in &mut regs[..FP] {
                if let Reg::Scalar(v, link) = reg {
                    f(link, Some(v));
                }
            }
            for slot in stack.slots_if(Slot::linked) {
                match slot {
                    Slot::Spill(Reg::Scalar(v, link)) => f(link, Some(v)),
                    Slot::Narrow { value, link, .. } => f(link, Some(value)),
                    _ => {}
                }
            }
        }
    }
    /// An ID no copies have.
    fn fresh_link(&mut self) -> u32 {
        self.ids += 1;
        self.ids
    }
    /// `assign_scalar_id_before_mov`: register `r` is copied, so a scalar
    /// not known becomes one of copies if it was not, or of new ones if it
    /// was the value plus a constant; the copy's link. Nothing of it where
    /// the value may not fit in the copy.
    fn copy_of(&mut self, r: usize, fits: bool) -> Link {
        let Reg::Scalar(v, link) = self.regs[r] else {
            return Link::NONE;
        };
        if !fits {
            return Link::NONE;
        }
        if link.id != 0 && link.add == Add::None {
            return link;
        }
        let link = if v.known().is_some() {
            Link::NONE
        } else {
            Link {
                id: self.fresh_link(),
                add: Add::None,
            }
        };
        self.regs[r] = Reg::Scalar(v, link);
        link
    }
    /// `collect_linked_regs` at a conditional jump, whether or not it is
    /// taken (as master does it): the copies of the source's, then of the
    /// destination's, past the most a jump tells, are none from then on.
    fn cap_copies(&mut self, insn: Insn) {
        let id = |reg: Reg| match reg {
            Reg::Scalar(_, link) if link.id != 0 => Some(link.id),
            _ => None,
        };
        let src = insn.x().then(|| id(self.regs[usize::from(insn.src)]));
        let dst = id(self.regs[usize::from(insn.dst)]);
        let mut count = 0;
        for id in [src.flatten(), dst].into_iter().flatten() {
            self.each_link(|link, _| {
                if link.id == id {
                    if count < LINKED_REGS {
                        count += 1;
                    } else {
                        *link = Link::NONE;
                    }
                }
            });
        }
    }
    /// What a jump told of the registers it compares, told to their
    /// copies too, in every frame: the source's first, then the
    /// destination's.
    fn sync(&mut self, insn: Insn) {
        let src = insn.x().then_some(insn.src);
        for r in [src, Some(insn.dst)].into_iter().flatten() {
            let Reg::Scalar(now, from) = self.regs[usize::from(r)] else {
                continue;
            };
            if from.id == 0 {
                continue;
            }
            self.each_link(|copy, v| {
                if let Some(v) = v
                    && copy.id == from.id
                {
                    (*v, *copy) = from.tells(now, *copy).unwrap_or((*v, *copy));
                }
            });
        }
    }
    /// The state with its copies' IDs numbered in the order they are met:
    /// what a path does depends on which copies are of one value, not on
    /// the numbers, nor on how far down it wrote nothing it can tell.
    fn canonical(&self) -> State {
        let mut state = self.clone();
        state.history = History::default();
        state.forgotten = Forgotten::default();
        state.shown = Shown::default();
        state.ids = 0;
        state.stack.trim();
        for caller in &mut state.callers {
            caller.stack.trim();
        }
        let mut seen: Vec<u32> = Vec::new();
        state.each_link(|link, _| {
            if link.id != 0 {
                let at = match seen.iter().position(|&id| id == link.id) {
                    Some(at) => at,
                    None => {
                        seen.push(link.id);
                        seen.len() - 1
                    }
                };
                link.id = at as u32 + 1;
            }
        });
        state
    }
    /// The current frame's number.
    fn frame(&self) -> u8 {
        self.callers.len() as u8
    }
    /// The stack of frame `frame` and its function.
    fn stack_of(&mut self, frame: u8) -> (&mut Stack, usize) {
        match self.callers.get_mut(usize::from(frame)) {
            Some(caller) => (&mut caller.stack, caller.subprog),
            None => (&mut self.stack, self.subprog),
        }
    }
    /// What a stack slot holds at its low end, if a spill.
    fn held(&self, slot: history::Slot) -> Option<Reg> {
        let stack = match self.callers.get(usize::from(slot.frame)) {
            Some(caller) => &caller.stack,
            None => &self.stack,
        };
        match *stack.0.get(usize::from(slot.index))? {
            Slot::Bytes(_) => None,
            Slot::Spill(reg) => Some(reg),
            Slot::Narrow { value, link, .. } => Some(Reg::Scalar(value, link)),
        }
    }
    /// `mark_ptr_or_null_regs`: every copy of the lookup's result `id`, in
    /// a register or spilled, in any frame, is 0 (a scalar) or a pointer to
    /// a value.
    fn null_check(&mut self, id: u32, null: bool) {
        let mark = |reg: &mut Reg| {
            if let Reg::Ptr(Ptr::MaybeNull(map, i), _) = *reg
                && i == id
            {
                *reg = if null {
                    value(0)
                } else {
                    Reg::Ptr(Ptr::not_null(map, id), 0)
                };
            }
        };
        let frames = std::iter::once((&mut self.regs, &mut self.stack)).chain(
            self.callers
                .iter_mut()
                .map(|caller| (&mut caller.regs, &mut caller.stack)),
        );
        for (regs, stack) in frames {
            regs.iter_mut().for_each(mark);
            let held = |slot: &Slot| matches!(slot, Slot::Spill(Reg::Ptr(Ptr::MaybeNull(_, i), _)) if *i == id);
            for slot in stack.slots_if(held) {
                if let Slot::Spill(reg) = slot {
                    mark(reg);
                }
            }
        }
    }
}

/// `bpf_alu_string`.
fn alu_name(op: u8) -> &'static str {
    match op {
        alu::ADD => "+=",
        alu::SUB => "-=",
        alu::MUL => "*=",
        alu::DIV => "/=",
        alu::OR => "|=",
        alu::AND => "&=",
        alu::LSH => "<<=",
        alu::RSH => ">>=",
        alu::NEG => "neg",
        alu::MOD => "%=",
        alu::XOR => "^=",
        alu::MOV => "=",
        alu::ARSH => "s>>=",
        _ => "endian",
    }
}

/// What a store writes: a register, a BPF_ST's immediate, or a value the
/// verifier does not follow (a `BPF_ATOMIC`'s, whose `value_regno` is -1).
#[derive(Clone, Copy)]
enum Store {
    Reg(Reg),
    Imm(i32),
    Bytes,
}

/// How an instruction leaves a state.
enum Step {
    Next(usize),
    /// A conditional jump whose way is known: where it goes, and whether
    /// that is its target (taken), which the history keeps as a branch.
    Decided(usize, bool),
    /// The fall-through, the target, and what the jump tells on each side.
    Branch(usize, usize, Learn),
    /// The next instruction, and the other way there ([`split`]).
    Split(Box<State>),
    Exit,
}

/// What a conditional jump tells of a lookup's result or of scalars.
#[derive(Clone, Copy)]
enum Learn {
    Nothing,
    /// The jump's comparison of scalars holds on the target's side, and
    /// not on the other ([`refine`]).
    Compare(Insn),
    /// The result of this ID is 0 on the target's side (`true`) or the
    /// other, and a value on the other side (`mark_ptr_or_null_regs`).
    Null(u32, bool),
    /// The register is a value, not null, on the target's side (`true`)
    /// or the other (`mark_ptr_not_null_reg`): it equals a pointer that
    /// cannot be null there.
    NotNull(u8, bool),
}

impl Learn {
    /// Tells `target` and `fall`, the states on the two ways of a jump.
    fn tell(self, target: &mut State, fall: &mut State) {
        match self {
            Learn::Nothing => {}
            Learn::Compare(insn) => {
                refine(target, insn, true);
                refine(fall, insn, false);
            }
            Learn::Null(id, on_target) => {
                target.null_check(id, on_target);
                fall.null_check(id, !on_target);
            }
            Learn::NotNull(r, on_target) => {
                let s = if on_target { target } else { fall };
                let reg = &mut s.regs[usize::from(r)];
                if let Reg::Ptr(Ptr::MaybeNull(map, id), base) = *reg {
                    *reg = Reg::Ptr(Ptr::not_null(map, id), base);
                }
            }
        }
    }
}

/// The paths from states walked before, so that a path that reaches one
/// again is not walked again: its instructions are counted as if it were,
/// and it leaves the walk as it did, for what a path does depends on its
/// state alone. As no instruction is walked twice on a path (there are no
/// loops), what is walked from a state ends when the branches pending
/// before it are all that is left. Only where a jump lands, where paths
/// meet, is a state looked for.
///
/// It is the emulator's own: Linux prunes a path whose state an explored
/// one covers, which changes `insn_processed` (fdinfo's `verified_insns`)
/// and how soon the limits are reached, by rules it does not document.
/// Here those stay as they are without pruning: a state is reached again
/// only where it is the same in every respect, and its paths are counted
/// whole, past a limit not at all.
struct Memo {
    /// Where a jump lands.
    targets: Vec<bool>,
    /// From each state walked whole: the instructions processed, and the
    /// most branches that were pending at once beyond those before it.
    walked: std::collections::HashMap<State, (Taken, usize)>,
    /// The states being walked from, the latest last: when it began
    /// (what was taken by then), the branches pending then, and the most
    /// since.
    open: Vec<(State, Taken, usize, usize)>,
}

/// Whether a state is looked for among those walked whole, and whether it
/// is to be one of them if not.
#[derive(Clone, Copy)]
struct Kept {
    ask: bool,
    begin: bool,
}

/// The instructions processed, in all and by each function: what it
/// processed itself and while on the chain of calls.
#[derive(Clone, Default)]
struct Taken {
    processed: u32,
    functions: Vec<[u32; 2]>,
}

impl Taken {
    /// An instruction of `state`'s function processed: its own, and one
    /// more of each function on the chain of calls (account_processed_insn,
    /// whose subtotals add up to that, each instruction once).
    fn count(&mut self, state: &State) {
        self.processed += 1;
        self.functions[state.subprog][0] += 1;
        let chain = std::iter::once(state.subprog).chain(state.callers.iter().map(|c| c.subprog));
        for f in chain {
            self.functions[f][1] += 1;
        }
    }

    /// What was taken from `before` to `self`.
    fn since(&self, before: &Taken) -> Taken {
        Taken {
            processed: self.processed - before.processed,
            functions: std::iter::zip(&self.functions, &before.functions)
                .map(|(now, then)| [now[0] - then[0], now[1] - then[1]])
                .collect(),
        }
    }
}

impl Memo {
    fn new(insns: &[Insn]) -> Memo {
        let mut targets = vec![false; insns.len()];
        for (i, insn) in insns.iter().enumerate() {
            if insn.jumps() && !matches!(insn.op(), jmp::CALL | jmp::EXIT) {
                let to = i as i64 + insn.jump() + 1;
                if let Some(t) = usize::try_from(to).ok().and_then(|to| targets.get_mut(to)) {
                    *t = true;
                }
            }
        }
        Memo {
            targets,
            walked: std::collections::HashMap::new(),
            open: Vec::new(),
        }
    }

    /// Whether states are kept where a jump lands: at each of them.
    fn kept(&self, at: usize) -> Kept {
        let lands = self.targets[at];
        Kept {
            ask: lands,
            begin: lands,
        }
    }

    /// The instructions the paths from `state` process, if it was walked
    /// before and they stay within the limits; if not, it begins to be
    /// walked from, while there is room.
    fn reached(
        &mut self,
        state: &State,
        taken: &Taken,
        pending: usize,
        kept: Kept,
    ) -> Option<&Taken> {
        if !kept.ask {
            return None;
        }
        let state = &state.canonical();
        if let Some((count, deepest)) = self.walked.get(state) {
            let deepest = *deepest;
            if taken.processed + count.processed > COMPLEXITY_LIMIT_INSNS
                || pending + deepest > COMPLEXITY_LIMIT_JMP_SEQ
            {
                return None;
            }
            self.pushed(pending + deepest);
            return self.walked.get(state).map(|(count, _)| count);
        }
        if kept.begin && self.walked.len() + self.open.len() < MEMO_STATES {
            self.open
                .push((state.clone(), taken.clone(), pending, pending));
        }
        None
    }

    /// A branch was left for later: `pending` are waiting.
    fn pushed(&mut self, pending: usize) {
        if let Some(open) = self.open.last_mut() {
            open.3 = open.3.max(pending);
        }
    }

    /// A path ended with `pending` branches waiting: the states whose
    /// paths were all walked are kept.
    fn exit(&mut self, taken: &Taken, pending: usize) {
        while let Some((_, _, before, _)) = self.open.last()
            && *before == pending
        {
            let Some((state, began, before, deepest)) = self.open.pop() else {
                break;
            };
            self.pushed(deepest);
            self.walked
                .insert(state, (taken.since(&began), deepest - before));
        }
    }
}

/// What the checks of the instructions know of the program and what they
/// leave for the ones after them, whatever leads them through it: they take
/// a state before an instruction to those after it ([`Checks::step`]), and
/// neither choose the instruction nor remember the way there.
#[derive(Clone, Default)]
struct Checks {
    /// Where each function starts (`subprog_info`), the main program's
    /// first.
    starts: Vec<usize>,
    /// What the loader says of each, or nothing.
    declared: Vec<Declared>,
    /// The deepest stack byte each function's frames accessed
    /// (`stack_depth`).
    depth: Vec<u32>,
    /// `used_maps`.
    maps: Vec<MapShape>,
    /// A continuous `fd_array` (one with `fd_array_cnt`): each entry's map,
    /// by its index in `maps`. Master's `fd_array`.
    slots: Option<Vec<u8>>,
    /// Each BPF_LD_IMM64 of a map: its index in `maps`, and the offset in
    /// the value of a `BPF_PSEUDO_MAP_VALUE`.
    loads: std::collections::BTreeMap<usize, (u8, Option<u32>)>,
    /// `id_gen`.
    ids: u32,
    /// Each load or store reached so far, and whether through the context
    /// (`insn_aux_data`'s `ptr_type`, which tells only that apart).
    through_ctx: std::collections::BTreeMap<usize, bool>,
    /// The instructions reached (`insn_aux_data`'s `seen`).
    seen: Vec<bool>,
    /// The 32-bit definitions an instruction read as 64 bits
    /// (`zext_dst`, which `mark_insn_zext` sets).
    zext: Vec<bool>,
    /// Each `bpf_map_lookup_elem` reached: the map it looked up, or none
    /// if paths looked up different ones (`map_ptr_state`, poisoned).
    lookups: std::collections::BTreeMap<usize, Option<u8>>,
    /// What the instruction being checked did to the stacks so far.
    touched: Touched,
}

/// The walk of every path, and what was found on it.
#[derive(Clone, Default)]
struct Walk {
    checks: Checks,
    /// `insn_processed`, and each function's share.
    taken: Taken,
    /// The instructions walked, which [`Memo`] keeps below `processed`.
    #[cfg(test)]
    walked: u32,
    /// The lines the loader says, in the order of their places.
    lines: Option<Arc<Lines>>,
    /// The deepest chain of calls' stack, each function's rounded up to 16
    /// (`max_stack_depth`), once `check_max_stack_depth` has run.
    max_depth: u32,
    /// Where each slot asked about is read, and how much more may be
    /// looked at for all of them together: past that, a slot is taken as
    /// read, and keeps what it holds.
    slot_reads: unread_slots::Reads,
    slot_effort: usize,
    /// What is known of the program, once a slot is asked about.
    known: Option<unread_slots::Known>,
    /// Where paths may meet ([`unread::meets`]).
    meets: Vec<bool>,
}

impl Walk {
    fn records(&self) -> &[Line] {
        self.lines.as_deref().map_or(&[], |lines| &lines.records)
    }

    /// What master forgets of a number a slot holds, where paths may meet
    /// (found by the half-slot trials of 2026-12-24, run on 7.4): all of it
    /// where no way on reads its low 4 bytes, unless it is known to be 0 and
    /// the high ones are read, when it is one of its copies still; and of a
    /// number spilled whole the high 4 bytes, where only those are not
    /// read. A slot whose reads take too long to tell stays as it is.
    // Apart from the walk's loop, whose every step it would slow.
    #[inline(never)]
    fn forget_slots(&mut self, insns: &[Insn], s: &mut State) {
        /// How many slots a block has.
        const SLOTS: usize = unread_slots::BLOCK / 2;
        let (at, last) = (s.insn, s.frame());
        let (starts, meets) = (&self.checks.starts, &self.meets);
        let (loads, maps) = (&self.checks.loads, &self.checks.maps);
        let map_sizes = |at: Option<usize>| map_sizes(loads, maps, at);
        let calls = s.callers.iter().map(|caller| caller.ret - 1);
        self.slot_reads.within(calls);
        for frame in 0..=last {
            let stack = s.stack_of(frame).0;
            for (n, first) in (0..stack.0.len()).step_by(SLOTS).enumerate() {
                let slots = &stack.0[first..stack.0.len().min(first + SLOTS)];
                let block = (frame, n);
                let read = match self.slot_reads.known(block, at) {
                    Some(read) => read,
                    None if !slots.iter().any(Slot::holds_a_number) => continue,
                    None => {
                        let ask = || {
                            let known = self.known.take();
                            let known =
                                known.unwrap_or_else(|| unread_slots::Known::new(insns, starts));
                            let mut program = unread_slots::Program::with(
                                insns,
                                starts,
                                meets,
                                &map_sizes,
                                known,
                                self.slot_effort,
                            );
                            let read = program.read(block);
                            self.slot_effort = program.effort;
                            self.known = Some(program.known);
                            read
                        };
                        self.slot_reads.read(block, at, ask)
                    }
                };
                // Of each slot some of which is not read, two bits: its
                // high half's, then its low one's.
                let mut unread = !read;
                while unread != 0 {
                    let nth = unread.trailing_zeros() as usize / 2;
                    let halves = unread >> (2 * nth) & 3;
                    unread &= !(3 << (2 * nth));
                    let Some(&slot) = stack.0.get(first + nth) else {
                        break;
                    };
                    let (low_read, high_read) = (halves & 2 == 0, halves & 1 == 0);
                    let left = match slot {
                        _ if !slot.holds_a_number() => continue,
                        _ if !low_read && !(high_read && slot.holds_zero()) => {
                            Slot::Bytes(slot.zeros() & !spill_bytes(4))
                        }
                        // Its copies' link goes with it.
                        Slot::Spill(Reg::Scalar(value, link)) if !high_read => Slot::Narrow {
                            value,
                            size: 4,
                            zeros: 0,
                            link,
                        },
                        _ => continue,
                    };
                    *stack.slot_mut(-8 * ((first + nth) as i64 + 1)) = left;
                }
            }
        }
    }

    /// Goes through the paths once more, only to write what they do: what
    /// the text shows of the values follows from what master forgets of
    /// them, which must decide nothing. `went` is how the walk itself went,
    /// from this same start. Where the two do not go alike there is no
    /// trace. `given` is the program before [`constant::wire`].
    fn trace(
        mut self,
        insns: &[Insn],
        given: &[Insn],
        options: Options,
        sink: &mut dyn Sink,
        went: (&Checked<()>, &Taken),
    ) {
        let (starts, meets) = (self.checks.starts.clone(), self.meets.clone());
        // What each lookup's instruction names, which the walk does not
        // change.
        let (loads, maps) = (self.checks.loads.clone(), self.checks.maps.clone());
        let lines = self.lines.clone();
        let map_sizes = |at: Option<usize>| map_sizes(&loads, &maps, at);
        let program = unread_slots::Program::new(insns, &starts, &meets, &map_sizes);
        let mut trace = Some(Trace::new(
            insns,
            given,
            &meets,
            program,
            (lines.as_deref(), sink),
        ));
        let quiet = Options {
            explain: false,
            ..options
        };
        let result = self.walk(insns, quiet, &mut trace);
        let refused = |result: &Checked<()>| {
            let refused = result.as_ref().err();
            refused.map(|refused| (refused.errno, refused.line.clone()))
        };
        let (known, taken) = went;
        let alike = refused(&result) == refused(known) && self.taken.processed == taken.processed;
        if let Some(mut trace) = trace {
            if alike && result.is_err() {
                trace.end_line();
            } else {
                // What is refused after the walk has no trace either.
                trace.back_to(Mark::default());
            }
        }
    }

    /// `do_check`: every path from the first instruction, the fall-through
    /// first and the jumps' targets after, last pushed first, with their
    /// trace.
    fn walk(
        &mut self,
        insns: &[Insn],
        options: Options,
        trace: &mut Option<Trace<'_>>,
    ) -> Checked<()> {
        let mut regs = [Reg::NotInit; REGS];
        regs[1] = Reg::Ptr(Ptr::Ctx(FIXED), 0);
        regs[FP] = Reg::Ptr(Ptr::Stack(0, FIXED), 0);
        let mut state = State {
            insn: 0,
            regs,
            subreg: [None; REGS],
            stack: Stack::default(),
            subprog: 0,
            callers: Vec::new(),
            history: History::default(),
            forgotten: Forgotten::default(),
            shown: Shown::default(),
            ids: 0,
        };
        let mut pending: Vec<(State, Mark)> = Vec::new();
        let mut memo = Memo::new(insns);
        let forgotten = unread::forgotten(insns, &self.meets);
        loop {
            // A state walked before from here: its paths are counted, and
            // left as a path's exit leaves them.
            let kept = match trace {
                Some(trace) => trace.kept(state.insn, self.taken.processed + 1),
                None => memo.kept(state.insn),
            };
            let done = match memo.reached(&state, &self.taken, pending.len(), kept) {
                Some(count) => {
                    self.taken.processed += count.processed;
                    for (now, more) in std::iter::zip(&mut self.taken.functions, &count.functions) {
                        now[0] += more[0];
                        now[1] += more[1];
                    }
                    true
                }
                None => false,
            };
            if done {
                if let Some(trace) = trace {
                    trace.stopped(&state);
                }
                memo.exit(&self.taken, pending.len());
                match pending.pop() {
                    Some((next, mark)) => {
                        if let Some(trace) = trace {
                            trace.back_to(mark);
                        }
                        state = next;
                    }
                    None => return Ok(()),
                }
                continue;
            }
            self.taken.count(&state);
            #[cfg(test)]
            {
                self.walked += 1;
            }
            if self.taken.processed > COMPLEXITY_LIMIT_INSNS {
                return refuse(
                    E2BIG,
                    format!(
                        "BPF program is too large. Processed {} insn",
                        self.taken.processed
                    ),
                );
            }
            let (at, frame) = (state.insn, state.frame());
            state.forgotten.0 |= forgotten[at];
            // A register nothing reads any more is no copy.
            for (reg, value) in state.regs[..FP].iter_mut().enumerate() {
                if let Reg::Scalar(_, link) = value
                    && forgotten[at] & (1 << reg) != 0
                {
                    *link = Link::NONE;
                }
            }
            if self.meets[at] {
                self.forget_slots(insns, &mut state);
            }
            let returning = trace.as_mut().and_then(|trace| {
                trace.arrive(&mut state, &self.checks.maps, self.taken.processed);
                let insn = insns[at];
                let returns = insn.jumps() && insn.op() == jmp::EXIT && frame > 0;
                returns.then(|| Trace::frame(&state, &self.checks.maps))
            });
            let before = state.regs;
            let step = match self.checks.step(insns, &mut state, options) {
                Ok(step) => step,
                Err(mut refused) => {
                    if let Some(about) = refused.about.take().filter(|_| options.explain) {
                        let map_sizes = |at: Option<usize>| {
                            map_sizes(&self.checks.loads, &self.checks.maps, at)
                        };
                        let path = Path {
                            insns,
                            starts: &self.checks.starts,
                            meets: &self.meets,
                            map_sizes: &map_sizes,
                            at,
                            frame,
                        };
                        refused.report = Some(Box::new(about.report(&state.history, &path)));
                    }
                    return Err(refused);
                }
            };
            let step = match step {
                Step::Split(mut other) => {
                    // Its history gets no change: master explains a refusal
                    // on this way without the AND or OR (rows of 2026-12-23).
                    other.insn = at + 1;
                    Trace::waits(&mut other);
                    pending.push((*other, trace.as_ref().map(Trace::here).unwrap_or_default()));
                    memo.pushed(pending.len());
                    few_enough(pending.len())?;
                    Step::Next(at + 1)
                }
                step => step,
            };
            match step {
                Step::Split(_) => {}
                Step::Next(next) => {
                    let insn = insns[at];
                    if state.frame() == frame {
                        let now = state.regs;
                        let read = self.checks.touched.read;
                        state
                            .history
                            .record(at, insn, &before, &now, &mut state.forgotten, read);
                        let mut history = std::mem::take(&mut state.history);
                        history
                            .record_stack(at, insn, &self.checks.touched, |slot| state.held(slot));
                        state.history = history;
                    }
                    if state.frame() > frame {
                        // Nothing but an explanation asks for it.
                        if options.explain {
                            let unread = Forgotten(forgotten[next]);
                            state.history.called(at, &before, unread);
                        }
                    } else if state.frame() < frame {
                        state.history.push(at, Event::Returned(state.regs[0]));
                    }
                    if state.frame() != frame {
                        state.forgotten = Forgotten::default();
                    }
                    state.insn = next;
                    if let Some(trace) = trace {
                        if state.frame() > frame {
                            trace.entered(&mut state, &self.checks.maps);
                        } else if state.frame() < frame {
                            trace.returned(
                                &returning.unwrap_or_default(),
                                &mut state,
                                &self.checks.maps,
                            );
                        } else {
                            trace.done(&mut state, insn, &before, &self.checks.touched);
                        }
                    }
                }
                // It goes one way only, which master names as it names
                // either way of a fork.
                Step::Decided(next, taken) => {
                    state.history.push(at, Event::Branch { taken });
                    state.insn = next;
                    if let Some(trace) = trace {
                        // Copies past those a jump tells are none now, which
                        // is not listed.
                        let now = state.regs;
                        trace.done(&mut state, insns[at], &now, &self.checks.touched);
                        trace.went_on(&mut state, &self.checks.maps);
                    }
                }
                Step::Branch(fall, target, learn) => {
                    let fork = trace.is_some().then(|| state.clone());
                    let mut other = state.clone();
                    other.insn = target;
                    other.history.push(at, Event::Branch { taken: true });
                    state.history.push(at, Event::Branch { taken: false });
                    learn.tell(&mut other, &mut state);
                    // What it told of a lookup's result is not listed, but
                    // in the registers compared.
                    let forks = match (&fork, learn) {
                        (Some(_), Learn::Null(..) | Learn::NotNull(..)) => {
                            Some((other.clone(), state.clone()))
                        }
                        (Some(fork), _) => Some((fork.clone(), fork.clone())),
                        _ => None,
                    };
                    let jump = insns[state.insn];
                    other.sync(jump);
                    state.sync(jump);
                    if let Some((there, here)) = &forks {
                        Trace::branched(&mut other, jump, there, true);
                        Trace::branched(&mut state, jump, here, false);
                    }
                    pending.push((other, trace.as_ref().map(Trace::here).unwrap_or_default()));
                    memo.pushed(pending.len());
                    // Before the jump's line tells anything of it.
                    few_enough(pending.len())?;
                    if let Some(trace) = trace {
                        trace.went_on(&mut state, &self.checks.maps);
                    }
                    state.insn = fall;
                }
                Step::Exit => {
                    memo.exit(&self.taken, pending.len());
                    if let Some(trace) = trace {
                        trace.end_line();
                    }
                    match pending.pop() {
                        Some((next, mark)) => {
                            if let Some(trace) = trace {
                                trace.back_to(mark);
                            }
                            state = next;
                        }
                        None => return Ok(()),
                    }
                }
            }
        }
    }

    /// What the rewrites after the walk depend on.
    fn facts<'a>(&'a self, insns: &'a [Insn], options: Options) -> rewrite::Facts<'a> {
        rewrite::Facts {
            insns,
            seen: &self.checks.seen,
            through_ctx: &self.checks.through_ctx,
            lookups: &self.checks.lookups,
            maps: &self.checks.maps,
            zext: &self.checks.zext,
            rnd_hi32: options.rnd_hi32,
        }
    }

    /// What each function found took, the main program's first.
    fn functions(&self) -> Vec<Function> {
        std::iter::zip(&self.taken.functions, &self.checks.depth)
            .enumerate()
            .map(|(f, (&[own, total], depth))| Function {
                declared: self.checks.declared.get(f).cloned(),
                own,
                total,
                stack: depth.div_ceil(8) * 8,
            })
            .collect()
    }

    /// The functions left once the stack is checked: one no path came to is
    /// removed with its instructions, before the other rewrites.
    fn kept_functions(&self) -> Vec<Function> {
        std::iter::zip(self.functions(), &self.checks.starts)
            .filter(|&(_, &start)| self.checks.seen[start])
            .map(|(function, _)| function)
            .collect()
    }

    /// `check_max_stack_depth`, after the walk: along every chain of calls
    /// and references from the main program, in the instructions' order,
    /// whether or not a path took them, no function comes twice, each one's
    /// stack rounded up to 16 bytes, as Linux does with the JIT on, adds up
    /// to [`MAX_STACK`] bytes at most, and no chain is more than
    /// [`MAX_CALL_FRAMES`] frames deep. A chain is followed only where it
    /// may be refused, so that the first one that is is the one Linux
    /// finds.
    fn max_stack_depth(&mut self, insns: &[Insn]) -> Checked<()> {
        let n = self.checks.starts.len();
        let round =
            |f: usize| i64::from((self.checks.depth[f].div_ceil(8) * 8).next_multiple_of(16));
        let links = links(insns, &self.checks.starts);
        // For each function at each frame (1 the main program's), the
        // deepest stack of the chains below it and whether one of them goes
        // past the most frames, as one that is a circle does.
        let mut below = vec![[None::<(i64, bool)>; MAX_CALL_FRAMES + 1]; n];
        fn measure(
            f: usize,
            frame: usize,
            links: &[Vec<(usize, usize)>],
            round: &dyn Fn(usize) -> i64,
            below: &mut [[Option<(i64, bool)>; MAX_CALL_FRAMES + 1]],
        ) -> (i64, bool) {
            if let Some(m) = below[f][frame] {
                return m;
            }
            let mut m = (round(f), false);
            if frame >= MAX_CALL_FRAMES {
                m.1 = !links[f].is_empty();
            } else {
                for &(_, g) in &links[f] {
                    let (depth, deep) = measure(g, frame + 1, links, round, below);
                    m = (m.0.max(round(f) + depth), m.1 || deep);
                }
            }
            below[f][frame] = Some(m);
            m
        }
        // `chain` has the functions down to `f`, each with the stack to its end.
        fn walk(
            f: usize,
            chain: &mut Vec<(usize, i64)>,
            links: &[Vec<(usize, usize)>],
            round: &dyn Fn(usize) -> i64,
            below: &mut [[Option<(i64, bool)>; MAX_CALL_FRAMES + 1]],
            max: &mut i64,
            declared: &[Declared],
        ) -> Checked<()> {
            let depth = chain.last().map_or(0, |&(_, depth)| depth) + round(f);
            chain.push((f, depth));
            let frames = chain.len();
            *max = (*max).max(depth);
            if depth > MAX_STACK {
                return refuse(
                    EACCES,
                    format!("combined stack size of {frames} calls is {depth}. Too large"),
                );
            }
            for &(at, g) in &links[f] {
                if chain.iter().any(|&(f, _)| f == g) {
                    return recursive(at, "call or callback", declared, [f, g]);
                }
                if frames >= MAX_CALL_FRAMES {
                    return refuse(
                        E2BIG,
                        format!("the call stack of {frames} frames is too deep !"),
                    );
                }
                // A chain that cannot fail adds only its deepest stack to
                // the maximum, as Linux's walk of it would.
                let (d, deep) = measure(g, frames + 1, links, round, below);
                if depth + d <= MAX_STACK && !deep {
                    *max = (*max).max(depth + d);
                    continue;
                }
                walk(g, chain, links, round, below, max, declared)?;
            }
            chain.pop();
            Ok(())
        }
        let mut max = 0;
        let chain = &mut Vec::new();
        let declared = &self.checks.declared;
        let result = walk(0, chain, &links, &round, &mut below, &mut max, declared);
        self.max_depth = max as u32;
        result
    }
}

impl Checks {
    /// Keeps what the slots of the bytes from `least` to `end` of a frame
    /// hold, which the instruction is about to write.
    fn touch(&mut self, s: &State, frame: u8, least: i64, end: i64) {
        self.touched.bytes.push((frame, least, end, true));
        for index in Stack::index(end - 1)..=Stack::index(least) {
            let slot = history::Slot {
                frame,
                index: index as u8,
            };
            self.touched.write(slot, s.held(slot));
        }
    }

    /// `add_used_map`: the map of `fd`, as [`Checks::add_map`] adds it.
    fn use_map(&mut self, fd: i32, options: Options, maps: &mut dyn Maps) -> Checked<u8> {
        match maps.map(fd) {
            Ok(shape) => self.add_map(shape, options),
            Err(errno) => refuse(errno, format!("fd {fd} is not pointing to valid bpf_map")),
        }
    }

    /// `process_fd_array`. With `fd_array_cnt` every entry is bound before
    /// the instructions are read, each a map or a BTF (the emulator has
    /// none); without it each index is read as an instruction names it
    /// ([`Checks::map_at`]).
    fn bind_fd_array(&mut self, options: Options, maps: &mut dyn Maps) -> Checked<()> {
        let cnt = maps.fd_array_cnt();
        if cnt == 0 {
            return Ok(());
        }
        // Master's lines; 7.0 reads the array at 0 (EFAULT) and takes up to
        // U32_MAX / 4 entries.
        if !maps.has_fd_array() {
            return refuse(
                Errno::EINVAL,
                format!("fd_array_cnt {cnt} without fd_array is invalid"),
            );
        }
        if cnt > MAX_FD_ARRAY_CNT {
            return refuse(
                E2BIG,
                format!("fd_array has too many entries ({cnt}, max {MAX_FD_ARRAY_CNT})"),
            );
        }
        let mut slots = Vec::new();
        for index in 0..cnt {
            let fd = match maps.fd_at(index) {
                Ok(fd) => fd,
                Err(errno) => return refuse(errno, ""),
            };
            let map = match maps.map(fd) {
                Ok(shape) => self.add_map(shape, options)?,
                Err(errno) => {
                    return refuse(
                        errno,
                        format!("fd {fd} is not pointing to valid bpf_map or btf"),
                    );
                }
            };
            slots.push(map);
        }
        self.slots = Some(slots);
        Ok(())
    }

    /// `fd_array_get_map_idx`: the map at `index` in the loader's
    /// `fd_array`. The index is master's u32; 7.0 scales the s32 instead,
    /// so a negative one reads before the array there, and it reads a
    /// continuous array past its count too.
    fn map_at(&mut self, index: u32, options: Options, maps: &mut dyn Maps) -> Checked<u8> {
        if let Some(slots) = &self.slots {
            // Every entry is a map here, so none is "fd_idx %u is not a map".
            return match slots.get(index as usize) {
                Some(&map) => Ok(map),
                None => refuse(
                    Errno::EINVAL,
                    format!("fd_idx {index} out of bounds, fd_array_cnt {}", slots.len()),
                ),
            };
        }
        if !maps.has_fd_array() {
            return refuse(EPROTO, "fd_idx without fd_array is invalid");
        }
        match maps.fd_at(index) {
            Ok(fd) => self.use_map(fd, options, maps),
            Err(errno) => refuse(errno, ""),
        }
    }

    /// `__add_used_map`: the map once however many times the program
    /// names it, and `check_map_prog_compatibility`.
    fn add_map(&mut self, shape: MapShape, options: Options) -> Checked<u8> {
        if let Some(i) = self.maps.iter().position(|m| m.id == shape.id) {
            return Ok(i as u8);
        }
        if self.maps.len() >= MAX_USED_MAPS {
            return refuse(
                E2BIG,
                format!(
                    "The total number of maps per program has reached the limit of {MAX_USED_MAPS}"
                ),
            );
        }
        // A sleepable program, which is refused later anyway, uses only
        // the types 7.0 lists.
        if options.sleepable
            && !matches!(
                shape.kind,
                map_type::HASH
                    | map_type::LRU_HASH
                    | map_type::ARRAY
                    | map_type::ARRAY_OF_MAPS
                    | map_type::HASH_OF_MAPS
                    | map_type::QUEUE
                    | map_type::STACK
            )
        {
            return refuse(
                Errno::EINVAL,
                "Sleepable programs can only use array, hash, ringbuf and local storage maps",
            );
        }
        self.maps.push(shape);
        Ok((self.maps.len() - 1) as u8)
    }

    /// The instruction `s` is before, which leaves it as it is after it:
    /// `sanitize_mark_insn_seen`, the instruction's checks, and the 32-bit
    /// definitions it reads as 64 bits and makes. What it did to the stacks
    /// is in `touched`.
    fn step(&mut self, insns: &[Insn], s: &mut State, options: Options) -> Checked<Step> {
        let i = s.insn;
        let insn = insns[i];
        self.touched.clear();
        s.ids = self.ids;
        self.seen[i] = true;
        if insn.ldimm64() {
            self.seen[i + 1] = true;
        }
        self.subreg_reads(s, insn);
        let other = split(s, insn);
        let step = self.check_insn(insns, s, options)?;
        subreg_defs(s, insn, i);
        self.ids = self.ids.max(s.ids);
        let Some(mut other) = other else {
            return Ok(step);
        };
        alu_op(&mut other, insn)?;
        subreg_defs(&mut other, insn, i);
        Ok(Step::Split(other))
    }

    /// `do_check_insn`.
    fn check_insn(&mut self, insns: &[Insn], s: &mut State, options: Options) -> Checked<Step> {
        let i = s.insn;
        let insn = insns[i];
        let next = Step::Next(i + 1);
        match insn.class() {
            class::ALU | class::ALU64 => {
                alu_op(s, insn)?;
                Ok(next)
            }
            class::LDX => {
                self.load(s, insn, i, options)?;
                Ok(next)
            }
            class::STX => {
                if insn.mode() == mode::ATOMIC {
                    self.atomic(s, insn, i, options)?;
                } else {
                    self.store(s, insn, i, options)?;
                }
                Ok(next)
            }
            class::ST => {
                read_ok(s, insn.dst)?;
                let value = Store::Imm(insn.imm);
                let pointer = s.regs[usize::from(insn.dst)];
                self.access(s, insn.dst, insn.off, insn.size(), Some(value), options)?;
                self.same_pointers(i, pointer)?;
                Ok(next)
            }
            class::JMP | class::JMP32 => self.jmp_op(insns, s, i),
            _ => {
                if insn.mode() != mode::IMM {
                    ld_abs(s, insn)?;
                    return Ok(next);
                }
                // check_ld_imm: a 64-bit constant, a map or a map's value.
                write_ok(insn.dst)?;
                if insn.src == pseudo::FUNC {
                    // Only a static function may be a callback, which the
                    // program's BTF says.
                    if !self.declared.is_empty() {
                        return gap("references to functions");
                    }
                    return refuse(Errno::EINVAL, "missing btf func_info");
                }
                let low = u64::from(insn.imm as u32);
                let high = u64::from(insns[i + 1].imm as u32);
                s.regs[usize::from(insn.dst)] = match self.loads.get(&i) {
                    None => value(high << 32 | low),
                    Some(&(map, None)) => Reg::Ptr(Ptr::Map(map), 0),
                    Some(&(map, Some(off))) => {
                        Reg::Ptr(Ptr::Value(map, FIXED, Lookup::default()), off as i32)
                    }
                };
                Ok(Step::Next(i + 2))
            }
        }
    }

    /// `check_load_mem`: the instruction at `i` loads the destination from
    /// the memory at the source.
    fn load(&mut self, s: &mut State, insn: Insn, i: usize, options: Options) -> Checked<()> {
        read_ok(s, insn.src)?;
        write_ok(insn.dst)?;
        let pointer = s.regs[usize::from(insn.src)];
        let value = self.access(s, insn.src, insn.off, insn.size(), None, options)?;
        let signed = insn.class() == class::LDX && insn.mode() == mode::MEMSX;
        s.regs[usize::from(insn.dst)] = narrowed(value, insn.size(), signed);
        self.same_pointers(i, pointer)
    }

    /// `check_store_reg`: the instruction at `i` stores the source into the
    /// memory at the destination.
    fn store(&mut self, s: &mut State, insn: Insn, i: usize, options: Options) -> Checked<()> {
        read_ok(s, insn.src)?;
        read_ok(s, insn.dst)?;
        // A scalar spilled from a slot's start is a copy of it, if the
        // spill holds all its value.
        if let Reg::Ptr(Ptr::Stack(_, var), base) = s.regs[usize::from(insn.dst)]
            && var.known() == Some(0)
            && (i64::from(base) + i64::from(insn.off)) % 8 == 0
        {
            let bits = match insn.size() {
                size::B => 8,
                size::H => 16,
                size::W => 32,
                _ => 64,
            };
            let fits = match s.regs[usize::from(insn.src)] {
                Reg::Scalar(v, _) => bits == 64 || v.fits(bits),
                _ => true,
            };
            s.copy_of(usize::from(insn.src), fits);
        }
        let value = Store::Reg(s.regs[usize::from(insn.src)]);
        let pointer = s.regs[usize::from(insn.dst)];
        self.access(s, insn.dst, insn.off, insn.size(), Some(value), options)?;
        self.same_pointers(i, pointer)
    }

    /// `check_atomic`: the operation, then `check_atomic_rmw`,
    /// `check_atomic_load` or `check_atomic_store`.
    ///
    /// A read-modify-write is 4 or 8 bytes. Its registers are read, the
    /// destination may not be the context, the register the old value goes
    /// to (the source with `BPF_FETCH`, R0 for `BPF_CMPXCHG`) is unknown
    /// from then on, even when it is the destination, and the memory is
    /// read and then written, always aligned (`strict_alignment_once`).
    /// The loader may leak pointers, so the source and R0 may be pointers.
    /// Master and 7.0 check it alike.
    ///
    /// A load-acquire or store-release, of any size, is checked as a load
    /// or a store is, always aligned, and may not go through the context
    /// (`atomic_ptr_type_ok`). Master refuses the context for a load once
    /// the source is read, before the load, and the test machines' 7.0
    /// does too; 7.0 as released refuses it after the load, which also
    /// lets a load into the register it loads from through. A store is
    /// refused after it is checked, in both.
    fn atomic(&mut self, s: &mut State, insn: Insn, i: usize, options: Options) -> Checked<()> {
        let aligned = Options {
            strict_alignment: true,
            ..options
        };
        let ctx = |s: &State, r: u8| matches!(s.regs[usize::from(r)], Reg::Ptr(Ptr::Ctx(_), _));
        let not_allowed = |what: &str, r: u8| {
            refuse(
                EACCES,
                format!(
                    "BPF_ATOMIC {what} R{r} {} is not allowed",
                    Ptr::Ctx(FIXED).name()
                ),
            )
        };
        match insn.imm {
            atomic::LOAD_ACQ => {
                read_ok(s, insn.src)?;
                if ctx(s, insn.src) {
                    return not_allowed("loads from", insn.src);
                }
                return self.load(s, insn, i, aligned);
            }
            atomic::STORE_REL => {
                self.store(s, insn, i, aligned)?;
                return if ctx(s, insn.dst) {
                    not_allowed("stores into", insn.dst)
                } else {
                    Ok(())
                };
            }
            _ => {}
        }
        // The register that gets what the memory held.
        let Some(old) = atomic::old(insn.imm, insn.src) else {
            return refuse(
                Errno::EINVAL,
                format!(
                    "BPF_ATOMIC uses invalid atomic opcode {:02x}",
                    insn.imm as u32
                ),
            );
        };
        let bytes = match insn.size() {
            size::W => 4,
            size::DW => 8,
            _ => return refuse(Errno::EINVAL, "invalid atomic operand size"),
        };
        read_ok(s, insn.src)?;
        read_ok(s, insn.dst)?;
        if insn.imm == atomic::CMPXCHG {
            // What it compares with.
            read_ok(s, 0)?;
        }
        if ctx(s, insn.dst) {
            return not_allowed("stores into", insn.dst);
        }
        if let Some(r) = old {
            write_ok(r)?;
        }
        match s.regs[usize::from(insn.dst)] {
            // Lost already, as below.
            _ if old == Some(insn.dst) => {}
            // A map's fields are read, then refused as written to, whatever
            // the read gives.
            Reg::Ptr(Ptr::Map(map), _) => {
                for write in [false, true] {
                    self.map_access(insn.dst, map, insn.off, bytes, write, aligned)?;
                }
            }
            // The first read goes to no register, which the stack refuses
            // at a variable offset, once the alignment and the bounds pass.
            Reg::Ptr(Ptr::Stack(_, var), base) if var.known().is_none() => {
                self.access(s, insn.dst, insn.off, insn.size(), None, aligned)?;
                return refuse(
                    EACCES,
                    format!(
                        "variable offset stack pointer cannot be passed into helper function; \
                         var_off={} off={} size={bytes}",
                        tnum(var),
                        i64::from(base) + i64::from(insn.off)
                    ),
                );
            }
            _ => {}
        }
        // The register is lost before the memory is looked at, which shows
        // where it is the memory's own pointer.
        let gets = |s: &mut State, value: Reg| {
            if let Some(r) = old {
                s.regs[usize::from(r)] = value;
            }
        };
        gets(s, UNKNOWN);
        let held = self.access(s, insn.dst, insn.off, insn.size(), None, aligned)?;
        gets(s, narrowed(held, insn.size(), false));
        let new = Some(Store::Bytes);
        self.access(s, insn.dst, insn.off, insn.size(), new, aligned)?;
        Ok(())
    }

    /// `check_mem_access` through the register `ptr` at `off`: a read
    /// gives the value, a write stores `value`.
    fn access(
        &mut self,
        s: &mut State,
        ptr: u8,
        off: i16,
        width: u8,
        value: Option<Store>,
        options: Options,
    ) -> Checked<Reg> {
        let bytes: i64 = match width {
            size::B => 1,
            size::H => 2,
            size::W => 4,
            _ => 8,
        };
        let reg = s.regs[usize::from(ptr)];
        match reg {
            Reg::Ptr(Ptr::Stack(frame, var), base) if var.known().is_none() => {
                let total = i64::from(base) + i64::from(off);
                // check_ptr_alignment: stack accesses are always strict.
                if bytes > 1 {
                    let at = Scalar::moved(Op::Add, var, Scalar::exact(total as u64))
                        .unwrap_or(Scalar::ANY);
                    let (known, unknown) = at.bits();
                    if (known | unknown) & (bytes as u64 - 1) != 0 {
                        return refuse(
                            EACCES,
                            format!(
                                "misaligned stack access off {}+{off} size {bytes}",
                                tnum(moved_by(var, base))
                            ),
                        );
                    }
                }
                let (least, end) = var_stack_bounds(ptr, var, total, bytes, value.is_some())?;
                if value.is_some() {
                    self.touched.somewhere = Some((frame, least, end));
                    self.touched.bytes.push((frame, least, end, true));
                }
                let (stack, subprog) = s.stack_of(frame);
                self.deepen(subprog, -least);
                if value.is_none() {
                    // It reads upwards as far as it finds 0.
                    let zero = |&at: &i64| stack.slot(at).zero_bytes() & slot_byte(at) != 0;
                    let zeros = (least..end - 1).take_while(zero).count() as i64;
                    for index in Stack::index(least + zeros)..=Stack::index(least) {
                        self.touched.loaded.push((frame, -8 * index as i64 - 1));
                    }
                }
                match value {
                    Some(value) => {
                        stack_write_var(stack, least, end, value);
                        Ok(Reg::NotInit)
                    }
                    None => Ok(stack_read_var(stack, least, end)),
                }
            }
            Reg::Ptr(Ptr::Stack(frame, var), base) => {
                let base = base + var.known().unwrap_or(0) as i32;
                let total = i64::from(base) + i64::from(off);
                // check_ptr_alignment: stack accesses are always strict.
                if bytes > 1 && total % bytes != 0 {
                    return refuse(
                        EACCES,
                        format!(
                            "misaligned stack access off {}+{off} size {bytes}",
                            known_value(i64::from(base) as u64)
                        ),
                    );
                }
                let what = if value.is_some() {
                    " write to"
                } else {
                    " read from"
                };
                if !(-MAX_STACK..=-1).contains(&total) {
                    return refuse(
                        EACCES,
                        format!("invalid{what} stack R{ptr} off={total} size={bytes}"),
                    );
                }
                if total + bytes > 0 {
                    return refuse(
                        Errno::EINVAL,
                        format!("invalid{what} stack R{ptr} off={total} size={bytes}"),
                    );
                }
                let caller = frame != s.frame();
                let mut ids = s.ids;
                if value.is_some() {
                    self.touch(s, frame, total, total + bytes);
                } else {
                    self.touched.read = Some(history::Slot {
                        frame,
                        index: Stack::index(total) as u8,
                    });
                    self.touched.loaded.push((frame, total));
                }
                let (stack, subprog) = s.stack_of(frame);
                self.deepen(subprog, -total);
                match value {
                    Some(value) => {
                        stack_write(stack, caller, total, bytes, value)?;
                        Ok(Reg::NotInit)
                    }
                    None => {
                        let read = stack_read(stack, total, bytes, &mut ids);
                        s.ids = ids;
                        read
                    }
                }
            }
            Reg::Ptr(Ptr::Ctx(var), base) => {
                // check_ptr_alignment, of the variable offset's known bits
                // plus the fixed ones, check_ptr_off_reg, check_ctx_access.
                let total = i64::from(base) + i64::from(off);
                if options.strict_alignment && bytes > 1 {
                    let at = Scalar::moved(Op::Add, var, Scalar::exact(total as u64))
                        .unwrap_or(Scalar::ANY);
                    let (known, unknown) = at.bits();
                    if (known | unknown) & (bytes as u64 - 1) != 0 {
                        return refuse(
                            EACCES,
                            format!(
                                "misaligned context access off {}+{off} size {bytes}",
                                tnum(moved_by(var, base))
                            ),
                        );
                    }
                }
                ctx_offset(ptr, base, var)?;
                match context_field(total, bytes, value.is_some()) {
                    None => refuse(
                        EACCES,
                        format!("invalid bpf_context access off={total} size={bytes}"),
                    ),
                    Some(Field::Socket) => gap("the context's socket pointers"),
                    Some(Field::Scalar) if value.is_some() => Ok(Reg::NotInit),
                    Some(Field::Scalar) => Ok(UNKNOWN),
                }
            }
            Reg::Ptr(Ptr::Map(map), _) => {
                match self.map_access(ptr, map, off, bytes, value.is_some(), options)? {
                    Member::Scalar => Ok(UNKNOWN),
                    Member::Pointer => gap("the pointer members of struct bpf_map"),
                }
            }
            Reg::Ptr(p @ Ptr::MaybeNull(..), base) => {
                // check_generic_ptr_alignment, with no word for the type.
                let total = i64::from(base) + i64::from(off);
                if options.strict_alignment && bytes > 1 && total % bytes != 0 {
                    return refuse(
                        EACCES,
                        format!(
                            "misaligned access off {}+{off} size {bytes}",
                            known_value(i64::from(base) as u64)
                        ),
                    );
                }
                refuse_about(
                    EACCES,
                    format!("R{ptr} invalid mem access '{}'", p.name()),
                    About::NullDeref { reg: ptr, ptr: p },
                )
            }
            Reg::Ptr(Ptr::Value(map, var, _), base) => {
                let total = i64::from(base) + i64::from(off);
                // check_generic_ptr_alignment: the known bits of the
                // variable offset plus the fixed ones.
                if options.strict_alignment && bytes > 1 {
                    let at = Scalar::moved(Op::Add, var, Scalar::exact(total as u64))
                        .unwrap_or(Scalar::ANY);
                    let (known, unknown) = at.bits();
                    if (known | unknown) & (bytes as u64 - 1) != 0 {
                        return refuse(
                            EACCES,
                            format!(
                                "misaligned value access off {}+{off} size {bytes}",
                                tnum(moved_by(var, base))
                            ),
                        );
                    }
                }
                let write = value.is_some();
                self.value_access(ptr, map, moved_by(var, base), i64::from(off), bytes, write)?;
                Ok(UNKNOWN)
            }
            Reg::Scalar(scalar, _) => {
                if options.strict_alignment && bytes > 1 {
                    match scalar.known() {
                        Some(v) if v.wrapping_add(off as i64 as u64) % bytes as u64 == 0 => {}
                        Some(v) => {
                            return refuse(
                                EACCES,
                                format!(
                                    "misaligned access off {}+{off} size {bytes}",
                                    known_value(v)
                                ),
                            );
                        }
                        None => {
                            let (known, unknown) = scalar.bits();
                            return refuse(
                                EACCES,
                                format!(
                                    "misaligned access off ({known:#x}; {unknown:#x})+{off} size {bytes}"
                                ),
                            );
                        }
                    }
                }
                refuse_about(
                    EACCES,
                    format!("R{ptr} invalid mem access 'scalar'"),
                    About::Deref(ptr),
                )
            }
            Reg::NotInit => {
                refuse_about(EACCES, format!("R{ptr} !read_ok"), About::Unreadable(ptr))
            }
        }
    }

    /// `check_ptr_to_map_access` of `bytes` at `off` through the register
    /// `r`, a pointer to the map of the index `map`, once
    /// `check_ptr_alignment` has passed: the map's own struct, which is
    /// read only, as the kernel's BTF describes it ([`map_member`]). The
    /// loader has `CAP_PERFMON`, which the access needs.
    fn map_access(
        &self,
        r: u8,
        map: u8,
        off: i16,
        bytes: i64,
        write: bool,
        options: Options,
    ) -> Checked<Member> {
        // check_generic_ptr_alignment, with no word for the type; the
        // register's offset is 0, as nothing moves a map's pointer.
        if options.strict_alignment && bytes > 1 && i64::from(off) % bytes != 0 {
            return refuse(
                EACCES,
                format!("misaligned access off 0+{off} size {bytes}"),
            );
        }
        let kind = shape_of(&self.maps, map).kind;
        let Some(name) = map_struct(kind) else {
            return refuse(
                ENOTSUPP,
                format!("map_ptr access not supported for map type {kind}"),
            );
        };
        if off < 0 {
            return refuse(
                EACCES,
                format!("R{r} is {name} invalid negative access: off={off}"),
            );
        }
        if write {
            return refuse(EACCES, format!("only read from {name} is supported"));
        }
        map_member(off as u32, bytes as u32)
    }

    /// `check_map_access_type` and `check_map_access` of `bytes` at `off`
    /// past the pointer in the register `r` to a value of the map, which
    /// may be at any of `at` (the offset it was moved by, fixed and
    /// variable in one, as master keeps it): what `BPF_F_RDONLY_PROG` and
    /// `BPF_F_WRONLY_PROG` forbid, named at the least offset, and the
    /// value's bounds, which the least and the greatest offset must keep
    /// (`check_mem_region_access`, with a second line). Linux 7.0 keeps
    /// the fixed part apart, so it names the fixed offset alone, and its
    /// greatest offset is the variable part's, unsigned: where that part
    /// may be negative it takes no access, and a constant added after it
    /// counts in neither.
    fn value_access(
        &self,
        r: u8,
        map: u8,
        at: Scalar,
        off: i64,
        bytes: i64,
        write: bool,
    ) -> Checked<()> {
        let shape = shape_of(&self.maps, map);
        let size = i64::from(shape.value_size);
        // All that the pointer may be at, from the least to the greatest.
        let (_, above, below) = at.bounds();
        let (keeps_out, way) = if write {
            (F_RDONLY_PROG, "write into")
        } else {
            (F_WRONLY_PROG, "read from")
        };
        if shape.flags & keeps_out != 0 {
            return refuse(
                EACCES,
                format!(
                    "{way} map forbidden, value_size={size} off={} size={bytes}",
                    below.wrapping_add(off)
                ),
            );
        }
        let least = off.saturating_add(below);
        let most = off.saturating_add_unsigned(above);
        let inside = |at: i64| bytes > 0 && (0..=size - bytes).contains(&at);
        let outside = |at: i64, end: &str| {
            format!(
                "invalid access to map value, value_size={size} off={at} size={bytes}\nR{r} {end} value is outside of the allowed memory range"
            )
        };
        let bounds = |past: Past| About::Bounds {
            reg: r,
            size,
            bytes,
            var: at,
            off,
            past,
        };
        let (line, past) = if below < 0 && !(0..=i64::from(i32::MAX)).contains(&least) {
            let line = format!(
                "R{r} min value is negative, either use unsigned index or do a if (index >=0) check."
            );
            (line, Past::Negative(below))
        } else if !inside(least) {
            return refuse_about(EACCES, outside(least, "min"), bounds(Past::Least(least)));
        } else if above >= MAX_VAR_OFF as u64 {
            let line =
                format!("R{r} unbounded memory access, make sure to bounds check any such access");
            (line, Past::Unbounded(above))
        } else if !inside(most) {
            return refuse_about(EACCES, outside(most, "max"), bounds(Past::Most(most)));
        } else {
            return Ok(());
        };
        refuse_about(EACCES, line, bounds(past))
    }

    /// `check_helper_mem_access` of a helper's argument in `r`, which
    /// reads `bytes`: on the stack, or in a map's value.
    fn helper_read(&mut self, s: &mut State, r: u8, bytes: u32) -> Checked<()> {
        pointer_arg(s, r)?;
        let bytes = i64::from(bytes);
        // A queue's, a stack's or a bloom filter's key has no bytes, which
        // the stack refuses before its bounds (and a value with them).
        if bytes == 0 && matches!(s.regs[usize::from(r)], Reg::Ptr(Ptr::Stack(..), _)) {
            return refuse(EACCES, "invalid zero-sized read");
        }
        match s.regs[usize::from(r)] {
            // check_stack_range_initialized: a privileged loader may pass
            // bytes it never wrote, and spills, at any offset the pointer
            // may have.
            Reg::Ptr(Ptr::Stack(frame, var), base) if var.known().is_none() => {
                let (least, _) = var_stack_bounds(r, var, i64::from(base), bytes, false)?;
                let subprog = s.stack_of(frame).1;
                self.deepen(subprog, -least);
                Ok(())
            }
            Reg::Ptr(Ptr::Stack(frame, var), base) => {
                let base = i64::from(base) + var.known().unwrap_or(0) as i64;
                if !(-MAX_STACK..=-1).contains(&base) {
                    return refuse(
                        EACCES,
                        format!("invalid read from stack R{r} off={base} size={bytes}"),
                    );
                }
                if base + bytes > 0 {
                    return refuse(
                        Errno::EINVAL,
                        format!("invalid read from stack R{r} off={base} size={bytes}"),
                    );
                }
                let subprog = s.stack_of(frame).1;
                self.deepen(subprog, -base);
                Ok(())
            }
            Reg::Ptr(Ptr::Value(map, var, _), base) => {
                self.value_access(r, map, moved_by(var, base), 0, bytes, false)
            }
            Reg::Ptr(Ptr::Ctx(var), off) => context_memory(r, off, var),
            reg => memory_type(r, reg),
        }
    }

    /// `check_helper_call` of a helper in range: its arguments, then R1 to
    /// R5 are gone and R0 is the result.
    fn helper(&mut self, s: &mut State, id: i32) -> Checked<()> {
        let Some(name) = helper_name(id) else {
            return refuse(Errno::EINVAL, format!("invalid func unknown#{id}"));
        };
        let result = match id {
            func::MAP_LOOKUP_ELEM | func::MAP_UPDATE_ELEM | func::MAP_DELETE_ELEM => {
                self.map_helper(s, id)?
            }
            func::MAP_PUSH_ELEM | func::MAP_POP_ELEM | func::MAP_PEEK_ELEM => {
                self.queue_helper(s, id)?;
                UNKNOWN
            }
            func::TAIL_CALL => {
                self.tail_call(s)?;
                // It returns nothing: R0 is not set.
                Reg::NotInit
            }
            func::SKB_LOAD_BYTES | func::SKB_LOAD_BYTES_RELATIVE => {
                self.load_bytes(s, id == func::SKB_LOAD_BYTES_RELATIVE)?;
                UNKNOWN
            }
            func::GET_SOCKET_COOKIE | func::GET_SOCKET_UID => {
                ctx_arg(s, 1, false)?;
                UNKNOWN
            }
            func::GET_NETNS_COOKIE => {
                ctx_arg(s, 1, true)?;
                UNKNOWN
            }
            func::KTIME_GET_NS
            | func::GET_PRANDOM_U32
            | func::GET_SMP_PROCESSOR_ID
            | func::GET_CURRENT_PID_TGID
            | func::GET_CURRENT_UID_GID
            | func::GET_NUMA_NODE_ID
            | func::KTIME_GET_BOOT_NS
            | func::KTIME_GET_COARSE_NS
            | func::KTIME_GET_TAI_NS => UNKNOWN,
            // libbpf and bpftool take a helper as there unless the log
            // says "unknown func" (or Linux's other words for one a type
            // cannot use), so the line starts with Linux's for an unknown
            // helper.
            _ if socket_filter_helper(id) => {
                return refuse(
                    Errno::EINVAL,
                    format!(
                        "unknown func bpf_{name}#{id} (paludarium: this helper is not verified yet)"
                    ),
                );
            }
            _ => {
                return refuse_explained(
                    Errno::EINVAL,
                    format!("program of this type cannot use helper bpf_{name}#{id}"),
                    Report::policy(
                        s.insn,
                        &format!("helper bpf_{name}#{id}"),
                        "this program type does not allow the helper",
                        "Use a helper allowed for this program type, or move the logic to a \
                         compatible program type.",
                    ),
                );
            }
        };
        // The caller-saved registers.
        s.regs[1..=5].fill(Reg::NotInit);
        s.regs[0] = result;
        Ok(())
    }

    /// `check_func_arg` of `ARG_CONST_MAP_PTR` in R1: the map.
    fn map_arg(s: &State) -> Checked<u8> {
        map_in(s, 1)
    }

    /// `bpf_tail_call(ctx, prog_array, index)`'s arguments: the context, a
    /// program array, and anything. A map of another type has a line of
    /// its own, which Linux ends with no newline, before the check that
    /// the map and the helper go together. Taken, the call leaves the main
    /// program as its exit does; not taken, it goes on to the next
    /// instruction with the packet's pointers as they were. A tail call
    /// in a program of functions is taken as by a kernel that compiles
    /// programs (as the test machines' does), where it may be; in a
    /// function but the main program it is refused before (no BTF). No
    /// helper here takes a reference that it would leak.
    fn tail_call(&mut self, s: &mut State) -> Checked<()> {
        ctx_arg(s, 1, false)?;
        let map = map_in(s, 2)?;
        read_ok(s, 3)?;
        if shape_of(&self.maps, map).kind != map_type::PROG_ARRAY {
            return refuse(
                Errno::EINVAL,
                format!("expected prog array map for tail call{UNENDED}"),
            );
        }
        Ok(())
    }

    /// The map helpers' arguments, and the lookup's result. A queue's, a
    /// stack's and a bloom filter's key has no bytes, which the key's
    /// check refuses before `check_map_func_compatibility` would.
    fn map_helper(&mut self, s: &mut State, id: i32) -> Checked<Reg> {
        let map = Self::map_arg(s)?;
        let shape = shape_of(&self.maps, map);
        let of_maps = matches!(shape.kind, map_type::ARRAY_OF_MAPS | map_type::HASH_OF_MAPS);
        // ARG_PTR_TO_MAP_KEY, and ARG_PTR_TO_MAP_VALUE and ARG_ANYTHING.
        self.helper_read(s, 2, shape.key_size)?;
        // can_elide_value_nullness: an array's (no per-CPU ones here), but
        // not one of BPF_F_INNER_MAP, whose size need not be the size of
        // the array it stands for (master's 53040a81ae57).
        let key = match s.regs[2] {
            Reg::Ptr(Ptr::Stack(frame, FIXED), at)
                if shape.kind == map_type::ARRAY && shape.flags & F_INNER_MAP == 0 =>
            {
                constant_key(s.stack_of(frame).0, i64::from(at), shape.key_size)
            }
            _ => None,
        };
        if id == func::MAP_UPDATE_ELEM {
            self.helper_read(s, 3, shape.value_size)?;
            read_ok(s, 4)?;
        }
        // record_func_map.
        if id != func::MAP_LOOKUP_ELEM && shape.flags & F_RDONLY_PROG != 0 {
            return refuse(EACCES, "write into map forbidden");
        }
        // check_map_func_compatibility: a map of maps' only helper here is
        // the lookup, and a program array's is bpf_tail_call.
        if of_maps && id != func::MAP_LOOKUP_ELEM || shape.kind == map_type::PROG_ARRAY {
            return incompatible(shape.kind, id);
        }
        Ok(if id == func::MAP_LOOKUP_ELEM {
            // record_func_map: a lookup of two maps is not inlined.
            self.lookups
                .entry(s.insn)
                .and_modify(|m| {
                    if *m != Some(map) {
                        *m = None;
                    }
                })
                .or_insert(Some(map));
            // A map of maps' gives the map at the key, or null: master's
            // CONST_PTR_TO_MAP | PTR_MAYBE_NULL of its inner_map_meta
            // (refine_map_lookup_value), where 7.0 keeps
            // PTR_TO_MAP_VALUE_OR_NULL until the null check makes it the
            // same map; as in bpf, it does as master.
            if of_maps {
                self.ids += 1;
                return Ok(Reg::Ptr(
                    Ptr::MaybeNull((map + INNER) | MAP_OF_MAPS, self.ids),
                    0,
                ));
            }
            // An element of a key in range is there.
            if key.is_some_and(|key| (0..i64::from(shape.max_entries)).contains(&(key as i64))) {
                return Ok(Reg::Ptr(Ptr::Value(map, FIXED, Lookup::default()), 0));
            }
            self.ids += 1;
            Reg::Ptr(Ptr::MaybeNull(map, self.ids), 0)
        } else {
            UNKNOWN
        })
    }

    /// The arguments of `bpf_map_push_elem(map, value, flags)`, which
    /// reads the value, and of `bpf_map_pop_elem(map, value)` and
    /// `bpf_map_peek_elem(map, value)`, whose value is
    /// `ARG_PTR_TO_MAP_VALUE | MEM_UNINIT | MEM_WRITE`: written as
    /// `bpf_skb_load_bytes` writes, even a bloom filter's, which the
    /// helper only reads. Then `record_func_map`, and
    /// `check_map_func_compatibility`: pop is a queue's or a stack's, push
    /// and peek a bloom filter's too.
    fn queue_helper(&mut self, s: &mut State, id: i32) -> Checked<()> {
        let map = Self::map_arg(s)?;
        let shape = shape_of(&self.maps, map);
        let bytes = i64::from(shape.value_size);
        let written = if id == func::MAP_PUSH_ELEM {
            self.helper_read(s, 2, shape.value_size)?;
            read_ok(s, 3)?;
            None
        } else {
            pointer_arg(s, 2)?;
            self.helper_write(s, 2, bytes)?
        };
        if id != func::MAP_PEEK_ELEM && shape.flags & F_RDONLY_PROG != 0 {
            return refuse(EACCES, "write into map forbidden");
        }
        self.raw_writes(s, written, bytes)?;
        let fits = match id {
            func::MAP_POP_ELEM => matches!(shape.kind, map_type::QUEUE | map_type::STACK),
            _ => matches!(
                shape.kind,
                map_type::QUEUE | map_type::STACK | map_type::BLOOM_FILTER
            ),
        };
        if !fits {
            return incompatible(shape.kind, id);
        }
        Ok(())
    }

    /// `check_helper_mem_access` of `bytes` a helper writes at the pointer
    /// in `r`, a stack's or a value's: the stack's place to write a byte
    /// at a time after every argument (the raw mode), if its offset is
    /// known. A variable offset drops the raw mode: each byte the helper
    /// may write is checked as one it reads, and is left one the program
    /// does not know (clobber).
    fn helper_write(&mut self, s: &mut State, r: u8, bytes: i64) -> Checked<Option<(u8, i64)>> {
        match s.regs[usize::from(r)] {
            Reg::Ptr(Ptr::Stack(frame, var), base) if var.known().is_none() => {
                let (least, end) = var_stack_bounds(r, var, i64::from(base), bytes, true)?;
                // Master lists no such write.
                let (stack, subprog) = s.stack_of(frame);
                self.deepen(subprog, -least);
                stack_clobber(stack, least, end);
                self.touched.bytes.push((frame, least, end, false));
                Ok(None)
            }
            Reg::Ptr(Ptr::Stack(frame, var), base) => {
                // check_stack_access_within_bounds.
                let base = i64::from(base) + var.known().unwrap_or(0) as i64;
                if !(-MAX_STACK..=-1).contains(&base) {
                    return refuse(
                        EACCES,
                        format!("invalid write to stack R{r} off={base} size={bytes}"),
                    );
                }
                if base + bytes > 0 {
                    return refuse(
                        Errno::EINVAL,
                        format!("invalid write to stack R{r} off={base} size={bytes}"),
                    );
                }
                Ok(Some((frame, base)))
            }
            Reg::Ptr(Ptr::Value(map, var, _), base) => {
                self.value_access(r, map, moved_by(var, base), 0, bytes, true)?;
                Ok(None)
            }
            Reg::Ptr(Ptr::Ctx(var), off) => context_memory(r, off, var).map(|()| None),
            reg => memory_type(r, reg).map(|()| None),
        }
    }

    /// The raw mode's writes, a byte at a time, after every argument
    /// (master's `mark_raw_stack`): the bytes are bytes the program may
    /// read, and a spill they touch is gone.
    fn raw_writes(&mut self, s: &mut State, written: Option<(u8, i64)>, bytes: i64) -> Checked<()> {
        if let Some((frame, base)) = written {
            if bytes > 0 {
                self.touch(s, frame, base, base + bytes);
            }
            let (stack, subprog) = s.stack_of(frame);
            self.deepen(subprog, -base);
            for at in base..base + bytes {
                stack_write(stack, false, at, 1, Store::Bytes)?;
            }
        }
        Ok(())
    }

    /// The arguments of `bpf_skb_load_bytes(ctx, offset, to, len)` and of
    /// `bpf_skb_load_bytes_relative`, which adds `start_header`: `to` is
    /// `ARG_PTR_TO_UNINIT_MEM` and `len` its `ARG_CONST_SIZE`, whose bytes
    /// the helper writes. A length the verifier does not know is taken by
    /// its bounds: none may be negative or 0, and the memory must hold the
    /// greatest, all of whose bytes the helper may have written. After the
    /// reason to refuse the two, Linux master names them in a line more.
    fn load_bytes(&mut self, s: &mut State, relative: bool) -> Checked<()> {
        ctx_arg(s, 1, false)?;
        read_ok(s, 2)?;
        pointer_arg(s, 3)?;
        // The type of `to`, and the offset of a context there, whose memory
        // is refused with the size's checks ([`context_memory`]).
        match s.regs[3] {
            Reg::Ptr(Ptr::Stack(..) | Ptr::Value(..), _) => {}
            Reg::Ptr(Ptr::Ctx(var), off) => ctx_offset(3, off, var)?,
            to => return memory_type(3, to),
        }
        // check_reg_type and check_mem_size_reg of the size.
        read_ok(s, 4)?;
        let (least, len, smin) = match s.regs[4] {
            Reg::Scalar(len, _) => len.bounds(),
            reg => {
                return refuse_about(
                    EACCES,
                    format!("R4 type={} expected=scalar", reg_name(reg)),
                    About::Argument {
                        reg: 4,
                        got: reg_name(reg),
                        takes: "scalar",
                        suggestion: "Pass an integer scalar length for this memory argument.",
                    },
                );
            }
        };
        let sized = if smin < 0 {
            refuse_about(
                EACCES,
                "R4 min value is negative, either use unsigned or 'var &= const'",
                About::Size {
                    reg: 4,
                    not: NoSize::Negative(smin),
                },
            )
        } else if least == 0 {
            // Linux prints the bounds as signed numbers.
            refuse_about(
                EACCES,
                format!("R4 invalid zero-sized read: u64=[0,{}]", len as i64),
                About::Size {
                    reg: 4,
                    not: NoSize::Zero,
                },
            )
        } else if len >= MAX_VAR_SIZE {
            refuse_about(
                EACCES,
                "R4 unbounded memory access, use 'var &= const' or 'if (var < const)'",
                About::Size {
                    reg: 4,
                    not: NoSize::Large(len),
                },
            )
        } else {
            self.helper_write(s, 3, len as i64).map_err(|mut refused| {
                // Master explains a value's bounds, and then the pair.
                let first = refused
                    .about
                    .take()
                    .map(|about| (refused.line.len(), about));
                refused.about = Some(Box::new(About::Memory {
                    reg: 3,
                    size: 4,
                    first,
                }));
                refused
            })
        };
        let written = sized.map_err(|mut refused| {
            let pair = "R3 and R4 memory, len pair leads to invalid memory access";
            refused.line = format!("{}\n{pair}", refused.line);
            refused
        })?;
        let len = len as i64;
        if relative {
            read_ok(s, 5)?;
        }
        self.raw_writes(s, written, len)
    }

    /// `mark_insn_zext` of what `check_reg_arg` reads of `insn` as 64
    /// bits (`is_reg64`): the instruction that wrote a register's low half
    /// only has it zero-extended. A pointer's last write is 64 bits, so its
    /// reads mark nothing whatever their width.
    fn subreg_reads(&mut self, s: &mut State, insn: Insn) {
        let main = s.callers.is_empty();
        let mut read = |r: u8| {
            if let Some(def) = s.subreg[usize::from(r)].take() {
                self.zext[def as usize] = true;
            }
        };
        let dw = insn.size() == size::DW;
        match insn.class() {
            class::ALU | class::ALU64 if reg64(insn) => match insn.op() {
                alu::NEG | alu::END => read(insn.dst),
                alu::MOV if insn.x() => read(insn.src),
                alu::MOV => {}
                _ => {
                    if insn.x() {
                        read(insn.src);
                    }
                    read(insn.dst);
                }
            },
            // A store's or an atomic's source, and a compare-and-exchange's
            // R0, as wide as the operand.
            class::STX if dw && insn.mode() == mode::ATOMIC => match insn.imm {
                atomic::LOAD_ACQ => {}
                atomic::CMPXCHG => {
                    read(insn.src);
                    read(0);
                }
                _ => read(insn.src),
            },
            class::STX if dw => read(insn.src),
            class::JMP => match insn.op() {
                // check_func_arg reads the helper's arguments.
                jmp::CALL if insn.src == 0 => {
                    for r in 1..=helper_params(insn.imm).unwrap_or(0) {
                        read(r);
                    }
                }
                // check_return_code reads the main program's R0; a callee's
                // goes back to its caller unread.
                jmp::EXIT if main => read(0),
                jmp::CALL | jmp::EXIT | jmp::JA | jmp::JCOND => {}
                _ => {
                    if insn.x() {
                        read(insn.src);
                    }
                    read(insn.dst);
                }
            },
            // BPF_LD_IND's register, of any width.
            class::LD if insn.mode() == mode::IND => read(insn.src),
            _ => {}
        }
    }

    /// `save_aux_ptr_type` of the pointer a load or store at `i` went
    /// through: an instruction may not go through the context on one path
    /// and another pointer on another.
    fn same_pointers(&mut self, i: usize, pointer: Reg) -> Checked<()> {
        let ctx = matches!(pointer, Reg::Ptr(Ptr::Ctx(_), _));
        match self.through_ctx.insert(i, ctx) {
            Some(before) if before != ctx => refuse(
                Errno::EINVAL,
                "same insn cannot be used with different pointers",
            ),
            _ => Ok(()),
        }
    }

    /// The jumps: `BPF_JA`, `BPF_EXIT`, a call, and `check_cond_jmp_op`.
    fn jmp_op(&mut self, insns: &[Insn], s: &mut State, i: usize) -> Checked<Step> {
        let insn = insns[i];
        if insn.op() == jmp::CALL && insn.src == pseudo::CALL {
            return self.call(s, insn, i);
        }
        if insn.op() == jmp::CALL {
            self.helper(s, insn.imm)?;
            return Ok(Step::Next(i + 1));
        }
        if insn.op() == jmp::EXIT && !s.callers.is_empty() {
            return func_exit(s, insn);
        }
        jmp_op(s, insn, i)
    }

    /// `check_func_call` of a static function, the only kind without BTF
    /// (`setup_func_entry`, `set_callee_state`): the callee's frame gets
    /// R1 to R5 and a frame pointer of its own, and the caller's R0 to R5
    /// are gone.
    fn call(&mut self, s: &mut State, insn: Insn, i: usize) -> Checked<Step> {
        let start = (i as i64 + i64::from(insn.imm) + 1) as usize;
        let subprog = self
            .starts
            .binary_search(&start)
            .or_else(|_| refuse(Errno::EFAULT, ""))?;
        let frame = s.callers.len();
        if frame + 1 >= MAX_CALL_FRAMES {
            return refuse(
                E2BIG,
                format!("the call stack of {} frames is too deep", frame + 2),
            );
        }
        let mut regs = [Reg::NotInit; REGS];
        regs[1..=5].copy_from_slice(&s.regs[1..=5]);
        regs[FP] = Reg::Ptr(Ptr::Stack(frame as u8 + 1, FIXED), 0);
        let mut caller = std::mem::replace(&mut s.regs, regs);
        caller[0..=5].fill(Reg::NotInit);
        // The arguments keep their subreg_def, which a read in the callee
        // marks.
        let mut subreg = [None; REGS];
        subreg[1..=5].copy_from_slice(&s.subreg[1..=5]);
        let mut caller_subreg = std::mem::replace(&mut s.subreg, subreg);
        caller_subreg[0..=5].fill(None);
        s.callers.push(Caller {
            regs: caller,
            subreg: caller_subreg,
            stack: std::mem::take(&mut s.stack),
            subprog: std::mem::replace(&mut s.subprog, subprog),
            ret: i + 1,
        });
        Ok(Step::Next(start))
    }

    /// `grow_stack_state`: the frames of `subprog` reach `bytes` below
    /// their frame pointer.
    fn deepen(&mut self, subprog: usize, bytes: i64) {
        let depth = &mut self.depth[subprog];
        *depth = (*depth).max(bytes as u32);
    }
}

/// Master's `tnum_strn` of a known value: in decimal up to
/// `UNUM_MAX_DECIMAL`, and from `SNUM_MIN_DECIMAL`, -32768, up to -1, which
/// 7.0 writes in hexadecimal as any other. The kernel's `%#llx` writes 0 as
/// `0x0`, unlike C's.
fn known_value(v: u64) -> String {
    if v <= UNUM_MAX_DECIMAL {
        v.to_string()
    } else if let Ok(v) = i16::try_from(v as i64) {
        v.to_string()
    } else {
        format!("{v:#x}")
    }
}

/// `__check_ptr_off_reg` of the context in `r`, whose offset must be 0.
/// Its fixed offset `off` and variable one `var` are one offset, as in
/// master (022ac0750883): one it does not know is refused first, by its
/// bits, and then one below 0 or above it, by its value. Linux 7.0 keeps
/// the two apart and names the fixed one first.
fn ctx_offset(r: u8, off: i32, var: Scalar) -> Checked<()> {
    let at = moved_by(var, off);
    let Some(value) = at.known() else {
        return refuse(
            EACCES,
            format!("variable ctx access var_off={} disallowed", tnum(at)),
        );
    };
    match value as i64 {
        0 => Ok(()),
        off @ ..0 => refuse(
            EACCES,
            format!("negative offset ctx ptr R{r} off={off} disallowed"),
        ),
        off => refuse_about(
            EACCES,
            format!("dereference of modified ctx ptr R{r} off={off} disallowed"),
            About::Moved { reg: r, off },
        ),
    }
}

/// `check_func_arg` of `ARG_PTR_TO_CTX` in `r`, or of
/// `ARG_PTR_TO_CTX_OR_NULL` when `nullable`, which takes 0 too.
fn ctx_arg(s: &State, r: u8, nullable: bool) -> Checked<()> {
    if nullable {
        read_ok(s, r)?;
    } else {
        pointer_arg(s, r)?;
    }
    match s.regs[usize::from(r)] {
        reg if nullable && is_zero(reg) => Ok(()),
        // Linux may know it is 0.
        Reg::Scalar(..) if nullable => gap("helper arguments the verifier does not know are 0"),
        Reg::Ptr(Ptr::Ctx(var), off) => ctx_offset(r, off, var),
        reg => refuse_about(
            EACCES,
            format!("R{r} type={} expected=ctx", reg_name(reg)),
            About::Argument {
                reg: r,
                got: reg_name(reg),
                takes: "ctx",
                suggestion: "Pass the original program context pointer or preserve it before \
                             modifying registers.",
            },
        ),
    }
}

/// A register a helper takes for a pointer that is there: one that holds 0,
/// or a pointer not yet checked for null, is refused whatever the helper
/// wants it to point at (Linux master's line; 7.0 names the type).
fn pointer_arg(s: &State, r: u8) -> Checked<()> {
    read_ok(s, r)?;
    let reg = s.regs[usize::from(r)];
    if is_zero(reg) || matches!(reg, Reg::Ptr(Ptr::MaybeNull(..), _)) {
        return refuse_about(
            EACCES,
            format!("Possibly NULL pointer passed to trusted R{r}"),
            About::Null(r),
        );
    }
    Ok(())
}

/// `check_reg_type` of a memory argument in `r` that is none of the types
/// in range (`mem_types`). Master's list ends with the context, which 7.0's
/// has not: see [`context_memory`].
fn memory_type(r: u8, reg: Reg) -> Checked<()> {
    const TAKES: &str =
        "fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_, ctx";
    refuse_about(
        EACCES,
        format!("R{r} type={} expected={TAKES}", reg_name(reg)),
        About::Argument {
            reg: r,
            got: reg_name(reg),
            takes: TAKES,
            suggestion: TAKEN_TYPES,
        },
    )
}

/// The context in `r` for a helper's memory, as master has it: its type is
/// one a memory argument may have, so its offset is checked as any
/// pointer's an argument holds, and only then is it refused for memory of
/// a socket filter (`check_helper_mem_access`; a `BPF_PROG_TYPE_SYSCALL`
/// program's context would be taken, and none is loaded here). 7.0 refuses
/// it at once by its type, with the list [`memory_type`] gives.
fn context_memory(r: u8, off: i32, var: Scalar) -> Checked<()> {
    ctx_offset(r, off, var)?;
    refuse(EACCES, format!("R{r} type=ctx expected=fp"))
}

/// `check_ld_abs` of a socket filter's `BPF_LD_ABS` or `BPF_LD_IND`, whose
/// fields [`insn_fields`] checked (where master does; 7.0 checks them
/// here, after the program type, which a socket filter passes): a call of
/// a helper that loads the packet's bytes at `imm`, or at `src + imm`,
/// from the context in R6, into R0, and clobbers R1 to R5.
fn ld_abs(s: &mut State, insn: Insn) -> Checked<()> {
    const CTX: u8 = 6;
    read_ok(s, CTX)?;
    // check_resource_leak: no helper that takes a reference or a lock is
    // verified yet, so none is held.
    let Reg::Ptr(Ptr::Ctx(var), off) = s.regs[usize::from(CTX)] else {
        return refuse(
            Errno::EINVAL,
            "at the time of BPF_LD_ABS|IND R6 != pointer to skb",
        );
    };
    if insn.mode() == mode::IND {
        read_ok(s, insn.src)?;
    }
    // check_ptr_off_reg.
    ctx_offset(CTX, off, var)?;
    s.regs[1..=5].fill(Reg::NotInit);
    s.regs[0] = UNKNOWN;
    Ok(())
}

/// `check_func_arg` of `ARG_CONST_MAP_PTR` in `r`: the map.
fn map_in(s: &State, r: u8) -> Checked<u8> {
    pointer_arg(s, r)?;
    match s.regs[usize::from(r)] {
        Reg::Ptr(Ptr::Map(map), _) => Ok(map),
        reg => refuse_about(
            EACCES,
            format!("R{r} type={} expected=map_ptr", reg_name(reg)),
            About::Argument {
                reg: r,
                got: reg_name(reg),
                takes: "map_ptr",
                suggestion: TAKEN_TYPES,
            },
        ),
    }
}

/// `check_reg_arg` of a source: the register has been written.
fn read_ok(s: &State, r: u8) -> Checked<()> {
    if s.regs[usize::from(r)] == Reg::NotInit {
        return refuse_about(EACCES, format!("R{r} !read_ok"), About::Unreadable(r));
    }
    Ok(())
}

/// `check_reg_arg` of a destination: not the frame pointer.
fn write_ok(r: u8) -> Checked<()> {
    if usize::from(r) == FP {
        return refuse(EACCES, "frame pointer is read only");
    }
    Ok(())
}

/// `check_stack_write_fixed_off` of `bytes` at `at`, for a privileged
/// loader: a scalar register or an immediate stored at the start of a
/// slot is spilled (`save_register_state`), a pointer only whole, and
/// anything else leaves bytes, of 0 (`STACK_ZERO`) when a known 0 is
/// stored, and takes the spill a slot held. A pointer to a stack may not
/// go into a caller's frame (`caller`).
fn stack_write(stack: &mut Stack, caller: bool, at: i64, bytes: i64, value: Store) -> Checked<()> {
    let aligned = at % 8 == 0;
    let old = stack.slot(at);
    // The bytes of a narrower spill: the rest keep STACK_ZERO
    // (mark_stack_slot_misc), and a spill's become STACK_MISC.
    // A narrower spill is a copy of the register only if the value fits
    // in it (`get_reg_width`).
    let spill = |value: Scalar, link: Link| {
        if bytes == 8 {
            Slot::Spill(Reg::Scalar(value, link))
        } else {
            let size = bytes as u8;
            Slot::Narrow {
                value,
                size,
                zeros: old.zeros() & !spill_bytes(size),
                link: link.if_fits(value.fits(u32::from(size) * 8)),
            }
        }
    };
    let stored = match value {
        Store::Reg(Reg::Ptr(..)) if bytes != 8 => {
            return refuse(EACCES, "invalid size of register spill");
        }
        Store::Reg(Reg::Ptr(Ptr::Stack(..), _)) if caller => {
            return refuse(
                Errno::EINVAL,
                "cannot spill pointers to stack into stack frame of the caller",
            );
        }
        Store::Reg(reg @ Reg::Ptr(..)) => Slot::Spill(reg),
        Store::Reg(Reg::Scalar(value, link)) if aligned => spill(value, link),
        Store::Imm(imm) if aligned => spill(Scalar::exact(i64::from(imm) as u64), Link::NONE),
        _ => {
            // A spill is scrubbed whole (scrub_spilled_slot: its STACK_ZERO
            // bytes too), then the bytes stored are marked.
            let kept = if old.spilled() != 0 { 0 } else { old.zeros() };
            let marked = (at..at + bytes).fold(0, |m, at| m | slot_byte(at));
            let zero =
                matches!(value, Store::Reg(reg) if is_zero(reg)) || matches!(value, Store::Imm(0));
            Slot::Bytes(if zero { kept | marked } else { kept & !marked })
        }
    };
    *stack.slot_mut(at) = stored;
    Ok(())
}

/// The key of `size` bytes at `at` that the stack holds, if it is known
/// and lies in one slot: bytes that are each 0, or a spilled number that
/// ends where the key does. Such a number is the key as a whole, even where
/// the key is only its upper bytes: Linux takes it so.
fn constant_key(stack: &Stack, at: i64, size: u32) -> Option<u64> {
    let slot = stack.slot(at);
    // Of the slot's bytes, by address.
    let start = at.rem_euclid(8) as u32;
    let end = start + size;
    if end > 8 {
        return None;
    }
    if (i64::from(start)..i64::from(end)).all(|byte| slot.zeros() & slot_byte(byte - 8) != 0) {
        return Some(0);
    }
    let (number, its_end) = match slot {
        Slot::Spill(Reg::Scalar(number, _)) => (number, 8),
        Slot::Narrow { value, size, .. } => (value, u32::from(size)),
        _ => return None,
    };
    if end == its_end { number.known() } else { None }
}

/// `tnum_strn` of a variable offset: the value if it is known, else its
/// known bits and its unknown ones.
fn tnum(var: Scalar) -> String {
    match var.known() {
        Some(v) => known_value(v),
        None => {
            let (known, unknown) = var.bits();
            format!("({known:#x}; {unknown:#x})")
        }
    }
}

/// The variable offset `var` of a pointer moved by the fixed one `base`
/// too: the one offset master keeps for a pointer (022ac0750883), where 7.0
/// keeps the two apart.
fn moved_by(var: Scalar, base: i32) -> Scalar {
    Scalar::moved(Op::Add, var, Scalar::exact(i64::from(base) as u64)).unwrap_or(Scalar::ANY)
}

/// `check_map_func_compatibility`'s refusal of a map of type `kind` for
/// the helper `id`.
fn incompatible<T>(kind: u32, id: i32) -> Checked<T> {
    refuse(
        Errno::EINVAL,
        format!(
            "cannot pass map_type {kind} into func bpf_{}#{id}",
            helper_name(id).unwrap_or("unknown")
        ),
    )
}

/// `check_stack_access_within_bounds` of `bytes` at the pointer in `ptr`
/// plus `total`, moved by `var`, which the verifier does not know: the
/// bytes from its least offset to past its greatest, which must be in the
/// stack. `write` says what the lines call the access.
fn var_stack_bounds(
    ptr: u8,
    var: Scalar,
    total: i64,
    bytes: i64,
    write: bool,
) -> Checked<(i64, i64)> {
    let what = if write { " write to" } else { " read from" };
    let (smin, smax) = var.signed();
    if smax >= MAX_VAR_OFF || smin <= -MAX_VAR_OFF {
        return refuse(
            EACCES,
            format!("invalid unbounded variable-offset{what} stack R{ptr}"),
        );
    }
    let (least, end) = (smin + total, smax + total + bytes);
    let invalid = || {
        format!(
            "invalid variable-offset{what} stack R{ptr} var_off={} off={total} size={bytes}",
            tnum(var)
        )
    };
    if !(-MAX_STACK..=-1).contains(&least) {
        return refuse(EACCES, invalid());
    }
    if end > 0 {
        return refuse(Errno::EINVAL, invalid());
    }
    Ok((least, end))
}

/// `check_stack_range_initialized`'s clobber of the bytes from `least` to
/// `end`, which a helper may write at a variable offset: each is left a
/// byte the program does not know (`STACK_MISC`). A spill whose own
/// (`STACK_SPILL`) bytes any of them touches is scrubbed whole; a narrower
/// spill stays where only the other bytes of its slot are touched, as
/// those are written as bytes of their own, in 7.0 and master alike.
fn stack_clobber(stack: &mut Stack, least: i64, end: i64) {
    for at in least..end {
        let byte = slot_byte(at);
        let slot = stack.slot_mut(at);
        *slot = match *slot {
            Slot::Bytes(zeros) => Slot::Bytes(zeros & !byte),
            Slot::Narrow {
                value,
                size,
                zeros,
                link,
            } if spill_bytes(size) & byte == 0 => Slot::Narrow {
                value,
                size,
                zeros: zeros & !byte,
                link,
            },
            Slot::Spill(_) | Slot::Narrow { .. } => Slot::Bytes(0),
        };
    }
}

/// `check_stack_write_var_off` of the bytes from `least` to `end`, any of
/// which the store may write, for a privileged loader, which may write
/// over bytes never written and spills. Each is left a byte the program
/// does not know (`STACK_MISC`), or one of 0 if it was and the store
/// writes 0. A spill of 0 keeps the bytes of it 0 is written over; a spill
/// written over otherwise is scrubbed whole first, its `STACK_ZERO` bytes
/// too, as master and the runners' kernel (Ubuntu's 7.0) do. The v7.0 tag
/// leaves its other bytes `STACK_SPILL` with no register in them.
fn stack_write_var(stack: &mut Stack, least: i64, end: i64, value: Store) {
    let zero = matches!(value, Store::Reg(reg) if is_zero(reg)) || matches!(value, Store::Imm(0));
    for at in least..end {
        let byte = slot_byte(at);
        let slot = stack.slot_mut(at);
        let spill_of_zero = match *slot {
            Slot::Spill(Reg::Scalar(v, _)) | Slot::Narrow { value: v, .. } => v.known() == Some(0),
            _ => false,
        };
        *slot = match *slot {
            Slot::Bytes(zeros) => Slot::Bytes(if zero { zeros } else { zeros & !byte }),
            old if zero && spill_of_zero && old.spilled() & byte != 0 => old,
            _ => Slot::Bytes(0),
        };
    }
}

/// `check_stack_read_var_off` of the bytes from `least` to `end`, for a
/// privileged loader, which may read bytes never written and spills: 0 if
/// every one is 0 ([`Slot::zero_bytes`]), as master, and unknown if not.
/// Linux 7.0 knows the read as 0 only if every byte is `STACK_ZERO`.
fn stack_read_var(stack: &Stack, least: i64, end: i64) -> Reg {
    let zero = (least..end).all(|at| stack.slot(at).zero_bytes() & slot_byte(at) != 0);
    if zero { value(0) } else { UNKNOWN }
}

/// `check_stack_read_fixed_off` of `bytes` at `at`, for a privileged
/// loader. A pointer comes back only whole. A scalar spill comes back
/// from its start when the read is no wider than the spill
/// (`bpf_stack_narrow_access_ok`), and the load narrows it; a read of
/// bytes each 0 ([`Slot::zero_bytes`]) is 0, as master, and anything else
/// is unknown. Linux 7.0 knows it as 0 only if its bytes are all
/// `STACK_ZERO` or all a spill of 0, not some of each.
///
/// A fill is a copy of the spill, which becomes one of copies (with the ID
/// after `ids`) if it was not, or of new ones if it was the value plus a
/// constant: of 8 bytes, or of 4 bytes from a 4-byte spill of a value that
/// fits in 32 bits. A narrower fill is one of the spill's copies if the
/// value fits in it, and none if it does not (`get_reg_width`).
fn stack_read(stack: &mut Stack, at: i64, bytes: i64, ids: &mut u32) -> Checked<Reg> {
    let slot = stack.slot(at);
    let fresh = |ids: &mut u32| {
        *ids += 1;
        Link {
            id: *ids,
            add: Add::None,
        }
    };
    let read = (at..at + bytes).fold(0, |m, at| m | slot_byte(at));
    let known = |known: bool| Ok(if known { value(0) } else { UNKNOWN });
    let held = match slot {
        Slot::Bytes(zeros) => return known(zeros & read == read),
        Slot::Spill(reg @ Reg::Ptr(..)) => {
            if bytes != 8 {
                return refuse(EACCES, "invalid size of register fill");
            }
            return Ok(reg);
        }
        Slot::Spill(Reg::Scalar(v, link)) if bytes == 8 => {
            // A spill of the value plus a constant becomes one of new
            // copies, or of none if it is known.
            let reg = if link.id == 0 || link.add != Add::None {
                let link = if v.known().is_none() {
                    fresh(ids)
                } else {
                    Link::NONE
                };
                let reg = Reg::Scalar(v, link);
                *stack.slot_mut(at) = Slot::Spill(reg);
                reg
            } else {
                Reg::Scalar(v, link)
            };
            return Ok(reg);
        }
        Slot::Spill(reg) if bytes == 8 => return Ok(reg),
        Slot::Spill(Reg::Scalar(scalar, link)) => (scalar, link),
        Slot::Narrow {
            value, size, link, ..
        } => {
            let mut link = link;
            if at % 8 == 0 && bytes == 4 && size == 4 && (link.id == 0 || link.add != Add::None) {
                link = if value.fits(32) && value.known().is_none() {
                    fresh(ids)
                } else {
                    Link::NONE
                };
                if let Slot::Narrow { link: kept, .. } = stack.slot_mut(at) {
                    *kept = link;
                }
            }
            (value, link)
        }
        Slot::Spill(Reg::NotInit) => (Scalar::ANY, Link::NONE),
    };
    let spilled = slot.spilled();
    if bytes <= i64::from(spilled.count_ones()) && at % 8 == 0 {
        let (value, link) = held;
        let link = link.if_fits(value.fits(bytes as u32 * 8));
        return Ok(Reg::Scalar(value, link));
    }
    known(slot.zero_bytes() & read == read)
}

/// A load of `width`, as Linux leaves the register: the value's low
/// bytes, zero-extended, or for `BPF_MEMSX` sign-extended
/// ([`Scalar::sign_extended`]).
fn narrowed(reg: Reg, width: u8, signed: bool) -> Reg {
    let bytes = match width {
        size::B => 1,
        size::H => 2,
        size::W => 4,
        _ => return reg,
    };
    let Reg::Scalar(v, link) = reg else {
        return reg;
    };
    // A copy stays one if the load leaves its value as it is.
    let kept = link.if_fits(v.fits(bytes * 8 - u32::from(signed)));
    let v = if signed {
        v.sign_extended(bytes, Width::W64)
    } else {
        v.truncated(bytes)
    };
    Reg::Scalar(v, kept)
}

/// Whether the ways left for later are not too many.
fn few_enough(pending: usize) -> Checked<()> {
    if pending > COMPLEXITY_LIMIT_JMP_SEQ {
        return refuse(
            E2BIG,
            format!("The sequence of {pending} jumps is too complex."),
        );
    }
    Ok(())
}

/// An AND or an OR of a value that is -1 or 0, by its signed bounds or those
/// of its low half, with a known number goes two ways in master (rows of
/// 2026-12-23, on 7.4): on with -1, which `s` has then, and with 0 later,
/// which is given back. What is not known of the high half stays so on both,
/// so the two have every value between them.
fn split(s: &mut State, insn: Insn) -> Option<Box<State>> {
    let math = matches!(insn.class(), class::ALU | class::ALU64);
    if !math || !matches!(insn.op(), alu::AND | alu::OR) {
        return None;
    }
    let known = match s.regs[usize::from(insn.src)] {
        _ if !insn.x() => true,
        Reg::Scalar(by, _) => by.known().is_some(),
        _ => false,
    };
    let dst = usize::from(insn.dst);
    let Reg::Scalar(v, link) = s.regs[dst] else {
        return None;
    };
    let ways = if !known {
        return None;
    } else if v.signed() == (-1, 0) {
        [Scalar::exact(u64::MAX), Scalar::ZERO]
    } else if v.low_bounds().0 == (-1, 0) {
        let low = |is| Scalar::holds(Cond::Eq, Width::W32, v, Scalar::exact(is)).map(|(v, _)| v);
        [low(u64::from(u32::MAX))?, low(0)?]
    } else {
        return None;
    };
    let mut other = Box::new(s.clone());
    s.regs[dst] = Reg::Scalar(ways[0], link);
    other.regs[dst] = Reg::Scalar(ways[1], link);
    Some(other)
}

/// `check_alu_op`.
fn alu_op(s: &mut State, insn: Insn) -> Checked<()> {
    let op = insn.op();
    let wide = insn.class() == class::ALU64;
    let dst = usize::from(insn.dst);
    match op {
        alu::NEG | alu::END => {
            read_ok(s, insn.dst)?;
            match s.regs[dst] {
                Reg::Scalar(v, link) => {
                    write_ok(insn.dst)?;
                    s.regs[dst] = if op == alu::NEG {
                        // A negation is 0 - x, as Linux makes it: the
                        // subtraction's bounds and known bits.
                        match v.known() {
                            Some(v) if wide => value(v.wrapping_neg()),
                            Some(v) => value(u64::from((v as u32).wrapping_neg())),
                            None => {
                                let w = if wide { Width::W64 } else { Width::W32 };
                                Scalar::binary(Op::Sub, w, Scalar::exact(0), v)
                                    .map_or(UNKNOWN, scalar)
                            }
                        }
                    } else {
                        // A byte swap: always for BPF_ALU64 (bswap), and
                        // for BPF_TO_BE on this little-endian machine;
                        // BPF_TO_LE only truncates.
                        let swap = wide || insn.x();
                        let size = u32::try_from(insn.imm).unwrap_or(64);
                        // Only a conversion that leaves the value as it is
                        // (to little-endian of 64 bits) keeps its copies.
                        let kept = if swap || size < 64 { Link::NONE } else { link };
                        Reg::Scalar(v.byte_swapped(size, swap), kept)
                    };
                }
                _ => {
                    // A pointer becomes an unknown scalar, or the frame
                    // pointer refuses the write.
                    write_ok(insn.dst)?;
                    s.regs[dst] = UNKNOWN;
                }
            }
            Ok(())
        }
        alu::MOV => {
            if insn.x() {
                if wide && insn.off == ADDR_SPACE_CAST {
                    return refuse(
                        Errno::EINVAL,
                        "addr_space_cast insn can only be used in a program that has an associated arena",
                    );
                }
                read_ok(s, insn.src)?;
            }
            write_ok(insn.dst)?;
            let moved = if insn.x() {
                // A copy of a scalar is one of its copies, if the move
                // leaves the value as it is: a 32-bit move of a value
                // below 2^32, a sign extension of a value whose sign bit
                // is clear.
                let src = usize::from(insn.src);
                match (wide, insn.off, s.regs[src]) {
                    (true, 0, Reg::Scalar(..)) => {
                        s.copy_of(src, true);
                        s.regs[src]
                    }
                    (true, 0, src) => src,
                    (false, 0, Reg::Scalar(v, _)) => {
                        let link = s.copy_of(src, v.fits(32));
                        Reg::Scalar(v.zero_extended(), link)
                    }
                    // A sign extension of 8, 16 or 32 bits to 64, or of
                    // 8 or 16 to 32, zero-extended then.
                    (true, off @ (8 | 16 | 32), Reg::Scalar(v, _)) => {
                        let link = s.copy_of(src, v.fits(off as u32 - 1));
                        Reg::Scalar(v.sign_extended(off as u32 / 8, Width::W64), link)
                    }
                    (false, off @ (8 | 16), Reg::Scalar(v, _)) => {
                        let link = s.copy_of(src, v.fits(off as u32 - 1));
                        Reg::Scalar(v.sign_extended(off as u32 / 8, Width::W32), link)
                    }
                    // A pointer's low half or sign extension.
                    _ => UNKNOWN,
                }
            } else if wide {
                value(i64::from(insn.imm) as u64)
            } else {
                value(u64::from(insn.imm as u32))
            };
            s.regs[dst] = moved;
            Ok(())
        }
        _ => {
            if insn.x() {
                read_ok(s, insn.src)?;
            }
            read_ok(s, insn.dst)?;
            if matches!(op, alu::DIV | alu::MOD) && !insn.x() && insn.imm == 0 {
                return refuse(Errno::EINVAL, "div by zero");
            }
            if matches!(op, alu::LSH | alu::RSH | alu::ARSH) && !insn.x() {
                let bits = if wide { 64 } else { 32 };
                if insn.imm < 0 || insn.imm >= bits {
                    return refuse(Errno::EINVAL, format!("invalid shift {}", insn.imm));
                }
            }
            write_ok(insn.dst)?;
            let d = s.regs[dst];
            let src = if insn.x() {
                s.regs[usize::from(insn.src)]
            } else {
                value(i64::from(insn.imm) as u64)
            };
            s.regs[dst] = match (d, src) {
                (Reg::Ptr(..), Reg::Ptr(..)) => {
                    if op == alu::SUB {
                        UNKNOWN
                    } else {
                        return refuse(
                            EACCES,
                            format!("R{dst} pointer {} pointer prohibited", alu_name(op)),
                        );
                    }
                }
                (Reg::Scalar(v, _), Reg::Ptr(p, off)) => pointer_math(insn, p, off, v, true)?,
                (Reg::Ptr(p, off), Reg::Scalar(v, _)) => pointer_math(insn, p, off, v, false)?,
                (Reg::Scalar(a, link), Reg::Scalar(b, _)) => match scalar_math(insn, a, b) {
                    Reg::Scalar(v, _) if matches!(op, alu::ADD | alu::SUB) => {
                        Reg::Scalar(v, added(insn, link, a, b))
                    }
                    reg => reg,
                },
                _ => UNKNOWN,
            };
            Ok(())
        }
    }
}

/// The copies a scalar `before` plus or minus `by` is one of, as Linux
/// keeps them for a privileged loader (`BPF_ADD_CONST`): those of the
/// value, plus the constant, if it was the value itself and `by` is a
/// constant of 32 bits (in a 32-bit operation, of a value below 2^32);
/// otherwise none, as for `r += r`.
fn added(insn: Insn, link: Link, before: Scalar, by: Scalar) -> Link {
    if link.id == 0 || link.add != Add::None || (insn.x() && insn.src == insn.dst) {
        return Link::NONE;
    }
    let wide = insn.class() == class::ALU64;
    let constant = if wide { by.known() } else { by.low_known() };
    let Some(constant) = constant else {
        return Link::NONE;
    };
    let off = if wide {
        match i32::try_from(constant as i64) {
            Ok(off) => off,
            Err(_) => return Link::NONE,
        }
    } else if before.fits(32) {
        constant as u32 as i32
    } else {
        return Link::NONE;
    };
    let off = if insn.op() == alu::SUB {
        match off.checked_neg() {
            Some(off) => off,
            None => return Link::NONE,
        }
    } else {
        off
    };
    Link {
        add: if wide { Add::W64(off) } else { Add::W32(off) },
        ..link
    }
}

/// What an operation of a pointer and a scalar gives (`scalar` is the
/// destination when `scalar_is_dst`), for a privileged loader. Only a 64-bit
/// sum or difference is still a pointer ([`moved_pointer`]); a 32-bit sum is
/// refused, and all else is a number the verifier does not know, as in
/// master (7.0 refuses what is neither sum nor difference).
///
/// That is safe whatever the number is: it is no address to any later
/// check, and a privileged loader may have a pointer's bits as a number
/// anyway, by a 32-bit difference. What may not be moved may not be made a
/// number either, but for that difference.
fn pointer_math(
    insn: Insn,
    ptr: Ptr,
    base: i32,
    scalar: Scalar,
    scalar_is_dst: bool,
) -> Checked<Reg> {
    let dst = insn.dst;
    let reg = if scalar_is_dst { insn.src } else { dst };
    let adds_nothing = insn.op() == alu::ADD && scalar.known() == Some(0);
    let fixed_in_place = match ptr {
        Ptr::MaybeNull(..) => Some(", null-check it first"),
        Ptr::Map(_) if !adds_nothing => Some(""),
        _ => None,
    };
    match (insn.op(), insn.class() == class::ALU64, fixed_in_place) {
        (alu::SUB, false, _) => Ok(UNKNOWN),
        (alu::ADD, false, _) => refuse_about(
            EACCES,
            format!("R{dst} 32-bit pointer arithmetic prohibited"),
            About::Narrow { reg, ptr },
        ),
        (_, _, Some(advice)) => {
            let line = format!(
                "R{dst} pointer arithmetic on {} prohibited{advice}",
                ptr.name()
            );
            match ptr {
                Ptr::Map(_) => refuse_about(
                    EACCES,
                    line,
                    About::Arithmetic {
                        reg,
                        kind: ptr.name(),
                    },
                ),
                _ => refuse_about(
                    EACCES,
                    line,
                    About::BeforeNullCheck {
                        reg,
                        kind: ptr.name(),
                    },
                ),
            }
        }
        (alu::ADD | alu::SUB, true, None) => moved_pointer(insn, ptr, base, scalar, scalar_is_dst),
        _ => Ok(UNKNOWN),
    }
}

/// Whether an offset is one a pointer may have: within `BPF_MAX_VAR_OFF` of 0.
fn near(off: i64) -> bool {
    -MAX_VAR_OFF < off && off < MAX_VAR_OFF
}

/// `ptr` at `base` with `by` added to it or taken from it. A known number
/// moves the fixed offset, another the variable one.
///
/// As in master, what `by` may be at least must be near 0, and so must the
/// least offset of the pointer moved, fixed and variable together. (7.0
/// asks it of each of the two, so it refuses two far ones that make a near
/// one, and takes two near ones that make a far one.) An offset that may
/// pass the greatest number has no least one, so it is refused too. The
/// greatest offset is asked where the pointer is used.
fn moved_pointer(insn: Insn, ptr: Ptr, base: i32, by: Scalar, by_is_dst: bool) -> Checked<Reg> {
    let name = ptr.name();
    let reg = if by_is_dst { insn.src } else { insn.dst };
    let far = |line: String| refuse_about(Errno::EINVAL, line, About::FarNumber(reg));
    match (by.known(), by.signed().0) {
        (Some(v), _) if !near(v as i64) => {
            return far(format!(
                "math between {name} pointer and {} is not allowed",
                v as i64
            ));
        }
        (Some(_), _) => {}
        (None, i64::MIN) => {
            return far(format!(
                "math between {name} pointer and register with unbounded min value is not allowed"
            ));
        }
        (None, least) if !near(least) => {
            return far(format!(
                "value {least} makes {name} pointer be out of bounds"
            ));
        }
        (None, _) => {}
    }
    let sub = insn.op() == alu::SUB;
    if sub && by_is_dst {
        return refuse_about(
            EACCES,
            format!("R{} tried to subtract pointer from scalar", insn.dst),
            About::FromNumber {
                ptr: insn.src,
                number: insn.dst,
            },
        );
    }
    if sub && matches!(ptr, Ptr::Stack(..)) {
        return refuse_about(
            EACCES,
            format!("R{} subtraction from stack pointer prohibited", insn.dst),
            About::FromStack(insn.dst),
        );
    }
    let how = if sub { Op::Sub } else { Op::Add };
    let moved = |off: Scalar, by| Scalar::moved(how, off, by).unwrap_or(Scalar::ANY);
    // Master keeps one offset and adds each step to it in turn, whose known
    // bits depend on the order of the steps. While the offset is known it
    // is the fixed one here; once it is not, the fixed one joins the
    // variable one, and each later step is added to the whole.
    let (base, var) = match (ptr.variable().known(), by.known()) {
        (Some(_), Some(v)) if sub => (i64::from(base) - v as i64, ptr.variable()),
        (Some(_), Some(v)) => (i64::from(base) + v as i64, ptr.variable()),
        (Some(k), None) => (
            0,
            moved(Scalar::exact((i64::from(base) + k as i64) as u64), by),
        ),
        (None, _) => (0, moved(moved_by(ptr.variable(), base), by)),
    };
    let whole = Scalar::moved(Op::Add, var, Scalar::exact(base as u64)).unwrap_or(Scalar::ANY);
    let least = whole.signed().0;
    if !near(least) {
        return refuse_about(
            Errno::EINVAL,
            format!("{name} pointer offset {least} is not allowed"),
            About::FarPointer {
                from: reg,
                reg: insn.dst,
                ptr,
            },
        );
    }
    // A far fixed offset that the variable one makes near is kept in it.
    let (base, var) = if near(base) { (base, var) } else { (0, whole) };
    Ok(Reg::Ptr(ptr.at(var), base as i32))
}

/// `reg_not_null` of a pointer here: a value's or a map's. Master also
/// asks that the bounds of the whole offset be within `BPF_MAX_VAR_OFF`
/// of 0, as a variable one may wrap it to 0, where 7.0 does not; as where
/// the two decide differently, it does as master, which walks both ways
/// of the jump and learns nothing from it.
fn not_null(reg: Reg) -> bool {
    match reg {
        Reg::Ptr(Ptr::Map(_), _) => true,
        Reg::Ptr(Ptr::Value(_, var, _), off) => {
            let (smin, smax) = var.signed();
            let off = i64::from(off);
            off.saturating_add(smin) > -MAX_VAR_OFF && off.saturating_add(smax) < MAX_VAR_OFF
        }
        _ => false,
    }
}

/// An operation of two scalars: of two known values, the value, where
/// Linux's known bits give it exactly; of others, and of a division or a
/// remainder (whose value Linux has from its interval), what
/// [`Scalar::binary`] follows of it, and an unknown value for the rest.
fn scalar_math(insn: Insn, a: Scalar, b: Scalar) -> Reg {
    if let (Some(a), Some(b)) = (a.known(), b.known())
        && !matches!(insn.op(), alu::DIV | alu::MOD)
    {
        return constant_math(insn, a, b).map_or(UNKNOWN, value);
    }
    let w = if insn.class() == class::ALU64 {
        Width::W64
    } else {
        Width::W32
    };
    let op = match insn.op() {
        alu::ADD => Op::Add,
        alu::SUB => Op::Sub,
        alu::MUL => Op::Mul,
        alu::AND => Op::And,
        alu::OR => Op::Or,
        alu::XOR => Op::Xor,
        alu::LSH => Op::Lsh,
        alu::RSH => Op::Rsh,
        alu::ARSH => Op::Arsh,
        alu::DIV => Op::Div {
            signed: insn.off == 1,
        },
        alu::MOD => Op::Mod {
            signed: insn.off == 1,
        },
        _ => return UNKNOWN,
    };
    Scalar::binary(op, w, a, b).map_or(UNKNOWN, scalar)
}

/// The value of an operation of two known values, where Linux's tnum
/// gives it exactly; any other is unknown here.
fn constant_math(insn: Insn, a: u64, b: u64) -> Option<u64> {
    let wide = insn.class() == class::ALU64;
    let bits = if wide { 64 } else { 32 };
    let op = insn.op();
    // is_safe_to_compute_dst_reg_range: a shift by a register is known
    // only when all of its 64 bits are below the width.
    if matches!(op, alu::LSH | alu::RSH | alu::ARSH) && b >= bits {
        return None;
    }
    if wide {
        Some(match op {
            alu::ADD => a.wrapping_add(b),
            alu::SUB => a.wrapping_sub(b),
            alu::MUL => a.wrapping_mul(b),
            alu::AND => a & b,
            alu::OR => a | b,
            alu::XOR => a ^ b,
            alu::LSH => a << b,
            alu::RSH => a >> b,
            alu::ARSH => ((a as i64) >> b) as u64,
            _ => return None,
        })
    } else {
        let (a, b) = (a as u32, b as u32);
        Some(u64::from(match op {
            alu::ADD => a.wrapping_add(b),
            alu::SUB => a.wrapping_sub(b),
            alu::MUL => a.wrapping_mul(b),
            alu::AND => a & b,
            alu::OR => a | b,
            alu::XOR => a ^ b,
            alu::LSH => a << b,
            alu::RSH => a >> b,
            alu::ARSH => ((a as i32) >> b) as u32,
            _ => return None,
        }))
    }
}

/// The jumps: `BPF_JA`, `BPF_EXIT`, a call, and `check_cond_jmp_op`.
fn jmp_op(s: &mut State, insn: Insn, i: usize) -> Checked<Step> {
    match insn.op() {
        jmp::CALL => unreachable!("Checks::jmp_op calls the helpers"),
        jmp::JA if insn.x() => gap("indirect jumps"),
        jmp::JA => Ok(Step::Next((i as i64 + insn.jump() + 1) as usize)),
        jmp::EXIT => {
            // check_return_code: R0 is readable; a socket filter's may be
            // any value, and a privileged loader's a pointer.
            read_ok(s, 0)?;
            Ok(Step::Exit)
        }
        jmp::JCOND => gap("may_goto and unwind_goto"),
        op => {
            read_ok(s, insn.dst)?;
            if insn.x() {
                read_ok(s, insn.src)?;
            }
            s.cap_copies(insn);
            let b = if insn.x() {
                s.regs[usize::from(insn.src)]
            } else {
                value(i64::from(insn.imm) as u64)
            };
            let target = (i as i64 + i64::from(insn.off) + 1) as usize;
            let a = s.regs[usize::from(insn.dst)];
            match (a, b) {
                // is_branch_taken of two scalars, from what is known of
                // them; else both ways, each knowing what the jump tells.
                (Reg::Scalar(x, _), Reg::Scalar(y, _)) => {
                    let w = if insn.class() == class::JMP32 {
                        Width::W32
                    } else {
                        Width::W64
                    };
                    // A register against itself needs no more to be known.
                    let itself = insn.x() && insn.dst == insn.src;
                    let outcome = match op {
                        jmp::JEQ | jmp::JGE | jmp::JLE | jmp::JSGE | jmp::JSLE if itself => {
                            Outcome::Always
                        }
                        jmp::JNE | jmp::JGT | jmp::JLT | jmp::JSGT | jmp::JSLT if itself => {
                            Outcome::Never
                        }
                        jmp::JSET if itself && x.never_zero(w) => Outcome::Always,
                        _ => Scalar::compare(cond(op), w, x, y),
                    };
                    Ok(match outcome {
                        Outcome::Always => Step::Decided(target, true),
                        Outcome::Never => Step::Decided(i + 1, false),
                        Outcome::Either => Step::Branch(i + 1, target, Learn::Compare(insn)),
                    })
                }
                // is_branch_taken: a pointer that cannot be null
                // ([`not_null`]) is not 0. Master predicts no 32-bit
                // comparison of one (e51179a4e098), as its low half may be
                // 0.
                (p @ Reg::Ptr(..), zero @ Reg::Scalar(..))
                | (zero @ Reg::Scalar(..), p @ Reg::Ptr(..))
                    if not_null(p)
                        && is_zero(zero)
                        && insn.class() == class::JMP
                        && matches!(op, jmp::JEQ | jmp::JNE) =>
                {
                    Ok(if op == jmp::JNE {
                        Step::Decided(target, true)
                    } else {
                        Step::Decided(i + 1, false)
                    })
                }
                // A 64-bit comparison of a lookup's result with 0, the
                // immediate or, as in master (2f4cb53eed44), a register
                // known to be 0, tells whether it is null. 7.0 learns it
                // from the immediate only.
                (Reg::Ptr(Ptr::MaybeNull(_, id), _), zero)
                    if insn.class() == class::JMP
                        && is_zero(zero)
                        && matches!(op, jmp::JEQ | jmp::JNE) =>
                {
                    Ok(Step::Branch(i + 1, target, Learn::Null(id, op == jmp::JEQ)))
                }
                // A 64-bit comparison of a lookup's result with a pointer
                // that cannot be null ([`not_null`]) tells it is not null
                // where they are equal, as in master (d3ef6c097ba0). 7.0
                // also learns it from any other pointer, such as the
                // stack's.
                (Reg::Ptr(Ptr::MaybeNull(..), _), p @ Reg::Ptr(..))
                | (p @ Reg::Ptr(..), Reg::Ptr(Ptr::MaybeNull(..), _))
                    if not_null(p)
                        && insn.class() == class::JMP
                        && matches!(op, jmp::JEQ | jmp::JNE) =>
                {
                    let r = if matches!(a, Reg::Ptr(Ptr::MaybeNull(..), _)) {
                        insn.dst
                    } else {
                        insn.src
                    };
                    Ok(Step::Branch(
                        i + 1,
                        target,
                        Learn::NotNull(r, op == jmp::JEQ),
                    ))
                }
                _ => Ok(Step::Branch(i + 1, target, Learn::Nothing)),
            }
        }
    }
}

/// `is_reg64` of an ALU instruction's registers: a 64-bit operation's,
/// but for a 16- or 32-bit byte swap, and a 32-bit one's only for a
/// conversion of 64 bits.
fn reg64(insn: Insn) -> bool {
    let swap = insn.op() == alu::END;
    if insn.class() == class::ALU64 {
        !(swap && matches!(insn.imm, 16 | 32))
    } else {
        swap && insn.imm == 64
    }
}

/// `insn_def_regno` and `insn_has_def32`: the register an instruction
/// writes, and whether only its low 32 bits.
fn def32(insn: Insn) -> Option<(u8, bool)> {
    let narrow = insn.size() != size::DW;
    match insn.class() {
        class::JMP | class::JMP32 | class::ST => None,
        class::STX if insn.mode() != mode::ATOMIC => None,
        class::STX => match insn.imm {
            atomic::CMPXCHG => Some((0, narrow)),
            atomic::LOAD_ACQ => Some((insn.dst, narrow)),
            op if op & atomic::FETCH != 0 => Some((insn.src, narrow)),
            _ => None,
        },
        class::ALU | class::ALU64 => Some((insn.dst, !reg64(insn))),
        class::LDX => Some((insn.dst, narrow && insn.mode() != mode::MEMSX)),
        // BPF_LD_ABS and BPF_LD_IND load 32 bits into R0.
        _ => Some((insn.dst, insn.mode() != mode::IMM)),
    }
}

/// The `subreg_def` an instruction at `i` leaves: its destination's
/// (`check_reg_arg` of `DST_OP`), and none for a helper's R0 and the
/// registers a call or `BPF_LD_ABS` takes. A call to a function and an
/// exit from one move theirs with the frames.
fn subreg_defs(s: &mut State, insn: Insn, i: usize) {
    if insn.class() == class::JMP {
        if insn.op() == jmp::CALL && insn.src == 0 {
            s.subreg[0..=5].fill(None);
        }
        return;
    }
    if insn.class() == class::LD && insn.mode() != mode::IMM {
        s.subreg[1..=5].fill(None);
    }
    if let Some((r, narrow)) = def32(insn) {
        s.subreg[usize::from(r)] = narrow.then_some(i as u32);
    }
}

/// How many arguments a helper verified here takes (`arg1_type` to
/// `arg5_type` that are not `ARG_DONTCARE`); none returns `void`.
fn helper_params(id: i32) -> Option<u8> {
    match id {
        func::MAP_LOOKUP_ELEM | func::MAP_DELETE_ELEM => Some(2),
        func::MAP_UPDATE_ELEM | func::SKB_LOAD_BYTES => Some(4),
        func::SKB_LOAD_BYTES_RELATIVE => Some(5),
        func::GET_SOCKET_COOKIE | func::GET_SOCKET_UID | func::GET_NETNS_COOKIE => Some(1),
        func::KTIME_GET_NS
        | func::GET_PRANDOM_U32
        | func::GET_SMP_PROCESSOR_ID
        | func::GET_CURRENT_PID_TGID
        | func::GET_CURRENT_UID_GID
        | func::GET_NUMA_NODE_ID
        | func::KTIME_GET_BOOT_NS
        | func::KTIME_GET_COARSE_NS
        | func::KTIME_GET_TAI_NS => Some(0),
        _ => None,
    }
}

/// `prepare_func_exit`: the callee's R0, which may not point into a stack,
/// goes back to its caller, after the call. An `unwind_exit` needs an
/// `unwind_goto` there, which the walk does not take (`jmp_op`), so it is
/// refused either way.
fn func_exit(s: &mut State, insn: Insn) -> Checked<Step> {
    let r0 = s.regs[0];
    if let Reg::Ptr(Ptr::Stack(..), _) = r0 {
        return refuse(Errno::EINVAL, "cannot return stack pointer to the caller");
    }
    // Checks::jmp_op comes here only from a callee.
    let Some(caller) = s.callers.pop() else {
        return refuse(Errno::EFAULT, "");
    };
    if i32::from(insn.src) == UNWIND {
        return refuse(
            Errno::EINVAL,
            format!(
                "unwind_exit, but no unwind_goto after the call at insn {}",
                caller.ret - 1
            ),
        );
    }
    let r0_subreg = s.subreg[0];
    s.regs = caller.regs;
    s.regs[0] = r0;
    s.subreg = caller.subreg;
    s.subreg[0] = r0_subreg;
    s.stack = caller.stack;
    s.subprog = caller.subprog;
    Ok(Step::Next(caller.ret))
}

/// The condition of a conditional jump's operation.
fn cond(op: u8) -> Cond {
    match op {
        jmp::JEQ => Cond::Eq,
        jmp::JNE => Cond::Ne,
        jmp::JSET => Cond::Set,
        jmp::JGT => Cond::Gt,
        jmp::JGE => Cond::Ge,
        jmp::JLT => Cond::Lt,
        jmp::JLE => Cond::Le,
        jmp::JSGT => Cond::Sgt,
        jmp::JSGE => Cond::Sge,
        jmp::JSLT => Cond::Slt,
        _ => Cond::Sle,
    }
}

/// `regs_refine_cond_op` of a comparison of scalars, 64-bit or 32-bit, on
/// the side where it `holds` or the other: what it tells of each
/// register. Nothing is learnt of a register compared with itself.
fn refine(s: &mut State, insn: Insn, holds: bool) {
    if insn.x() && insn.src == insn.dst {
        return;
    }
    let w = if insn.class() == class::JMP32 {
        Width::W32
    } else {
        Width::W64
    };
    let c = if holds {
        cond(insn.op())
    } else {
        cond(insn.op()).negated()
    };
    let (dst, src) = (usize::from(insn.dst), usize::from(insn.src));
    let Reg::Scalar(a, la) = s.regs[dst] else {
        return;
    };
    let (b, lb) = if insn.x() {
        let Reg::Scalar(b, lb) = s.regs[src] else {
            return;
        };
        (b, lb)
    } else {
        (Scalar::exact(i64::from(insn.imm) as u64), Link::NONE)
    };
    // A side nothing can take is walked with what was known before it.
    let (a, b) = Scalar::holds(c, w, a, b).unwrap_or((a, b));
    s.regs[dst] = Reg::Scalar(a, la);
    if insn.x() {
        s.regs[src] = Reg::Scalar(b, lb);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn i(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Insn {
        Insn {
            code,
            dst,
            src,
            off,
            imm,
        }
    }
    /// `r = imm`, 64-bit.
    fn mov(dst: u8, imm: i32) -> Insn {
        i(0xb7, dst, 0, 0, imm)
    }
    /// `dst = src`, 64-bit.
    fn mov_reg(dst: u8, src: u8) -> Insn {
        i(0xbf, dst, src, 0, 0)
    }
    fn exit() -> Insn {
        i(0x95, 0, 0, 0, 0)
    }
    fn stx_dw(dst: u8, src: u8, off: i16) -> Insn {
        i(0x7b, dst, src, off, 0)
    }
    fn ldx(size: u8, dst: u8, src: u8, off: i16) -> Insn {
        i(0x61 | size, dst, src, off, 0)
    }
    /// The maps of the tests, by descriptor: 3 an array of one 8-byte
    /// value with 4-byte keys, 4 a hash with 8-byte keys and values, 5 a
    /// read-only array, 6 a queue, 8 a bloom filter of 4-byte values, 10 an
    /// array of four, 11 the same with `BPF_F_INNER_MAP`, 12 an array of
    /// maps of arrays like 10, 13 a hash of maps of read-only hashes like
    /// 4, 14 an array of 16-byte values, 15 a hash with 16-byte keys; any
    /// other is no map.
    fn maps(fd: i32) -> Result<MapShape, Errno> {
        let shape = |id, kind, key_size, value_size, max_entries, flags| MapShape {
            id,
            kind,
            key_size,
            value_size,
            max_entries,
            flags,
            exclusive: None,
            bypass_spec: kind == map_type::ARRAY,
            inner: None,
        };
        let of = |shape: MapShape, inner: MapShape| MapShape {
            inner: Some(InnerShape {
                kind: inner.kind,
                key_size: inner.key_size,
                value_size: inner.value_size,
                max_entries: inner.max_entries,
                flags: inner.flags,
                bypass_spec: inner.bypass_spec,
            }),
            ..shape
        };
        match fd {
            3 => Ok(shape(30, map_type::ARRAY, 4, 8, 1, 0)),
            4 => Ok(shape(40, map_type::HASH, 8, 8, 16, 0)),
            5 => Ok(shape(50, map_type::ARRAY, 4, 8, 1, F_RDONLY_PROG)),
            6 => Ok(shape(60, map_type::QUEUE, 0, 8, 4, 0)),
            8 => Ok(shape(80, map_type::BLOOM_FILTER, 0, 4, 8, 0)),
            10 => Ok(shape(100, map_type::ARRAY, 4, 8, 4, 0)),
            11 => Ok(shape(110, map_type::ARRAY, 4, 8, 4, F_INNER_MAP)),
            12 => Ok(of(
                shape(120, map_type::ARRAY_OF_MAPS, 4, 4, 2, 0),
                shape(0, map_type::ARRAY, 4, 8, 4, 0),
            )),
            13 => Ok(of(
                shape(130, map_type::HASH_OF_MAPS, 4, 4, 2, 0),
                shape(0, map_type::HASH, 8, 8, 16, F_RDONLY_PROG),
            )),
            14 => Ok(shape(140, map_type::ARRAY, 4, 16, 1, 0)),
            15 => Ok(shape(150, map_type::HASH, 16, 8, 1, 0)),
            7 => Err(Errno::EINVAL),
            _ => Err(Errno::EBADF),
        }
    }
    fn verify(insns: &[Insn], options: Options) -> Result<Verified, Rejection> {
        check(insns, options, &mut maps)
    }
    fn ok(insns: &[Insn]) -> u32 {
        match verify(insns, Options::default()) {
            Ok(v) => v.processed,
            Err(r) => panic!("refused: {} ({:?})", r.line, r.errno),
        }
    }
    fn refused(insns: &[Insn]) -> (Errno, String) {
        let r = verify(insns, Options::default()).expect_err("accepted");
        (r.errno, r.line)
    }

    /// The refusal of a helper's memory in R3 and its size in R4: the
    /// reason, then the line Linux master adds to it (since ab7fff217fd1;
    /// the test machines' Linux 7.0 has none).
    fn paired(errno: Errno, reason: &str) -> (Errno, String) {
        let pair = "R3 and R4 memory, len pair leads to invalid memory access";
        (errno, format!("{reason}\n{pair}"))
    }

    /// The refusal of a 0, or of what may be null, for a pointer in `r`, as
    /// Linux master words it since 750f3770809a (7.0 names its type).
    fn null(r: u8) -> (Errno, String) {
        (
            EACCES,
            format!("Possibly NULL pointer passed to trusted R{r}"),
        )
    }

    /// A digest of what the checks of each instruction's fields decide:
    /// every code with registers, offsets and immediates at the edges the
    /// checks look at, alone before `r0 = 0; exit` and, for a 64-bit load,
    /// with its second half. A refusal of the field checks counts its errno
    /// and line; anything else (taken, or refused later) only that it got
    /// past them, so that the walk's own messages do not change it.
    #[test]
    fn the_field_checks_decide_as_they_did() {
        let field_check = |line: &str| {
            [
                "uses reserved fields",
                "unknown opcode",
                " is invalid",
                "bpf_ld_imm64",
                "BPF_LD_IMM64",
                "addr_space_cast",
                "may_goto imm",
                "fd_idx",
                "paludarium: ",
            ]
            .iter()
            .any(|p| line.contains(p))
        };
        let mut digest = 0xcbf2_9ce4_8422_2325u64;
        let mut fnv = |bytes: &[u8]| {
            for &b in bytes {
                digest ^= u64::from(b);
                digest = digest.wrapping_mul(0x0100_0000_01b3);
            }
        };
        let mut refusals = 0;
        for code in 0..=u8::MAX {
            for dst in [0, 1, 10, 11] {
                for src in [0, 1, 2, 3, 4, 10, 11] {
                    for off in [0, 1, 2, 8, 16, 32, -1] {
                        for imm in [0, 1, 2, 8, 16, 32, 64, 1 << 16, -1] {
                            let insn = i(code, dst, src, off, imm);
                            let mut program = vec![insn];
                            if insn.ldimm64() {
                                program.push(i(0, 0, 0, 0, 0));
                            }
                            program.extend([mov(0, 0), exit()]);
                            let outcome = match verify(&program, Options::default()) {
                                Err(r) if field_check(&r.line) => {
                                    refusals += 1;
                                    format!("{} {}", r.errno.0, r.line)
                                }
                                _ => String::from("past"),
                            };
                            fnv(&[code, dst, src]);
                            fnv(&off.to_le_bytes());
                            fnv(&imm.to_le_bytes());
                            fnv(outcome.as_bytes());
                        }
                    }
                }
            }
        }
        // Of 451,584 instructions, made before the checks were written anew,
        // less 8 refusals: the exit whose source is 1 at each of the 7
        // offsets, and an unwind_goto back to itself, which is a back-edge.
        // Less 227 of the 252 references to a function, too: 224 whose
        // function is not in the program or leaves one that does not end in
        // an exit, which is found before, and the 3 to the main program with
        // no other fault; the other 25 to it have an offset, or R11.
        assert_eq!((digest, refusals), (0x64e8_1dcb_7c00_fd07, 383_182));
    }

    /// The programs of bpf-prog-ranges: in the first 24, what is known of
    /// R2 decides the jump that skips, or falls short of, the read through
    /// it; in the others, neither kernel knows enough, so the read is
    /// reached.
    #[test]
    fn the_bounds_decide_jumps_as_bpf_prog_ranges_has_them() {
        let programs: Vec<(&str, Vec<Insn>)> = vec![
            (
                "32-bit load below 2^32",
                vec![
                    mov(0, 0),
                    ldx(0x00, 2, 1, 8),
                    mov(3, 1),
                    i(0x67, 3, 0, 0, 32),
                    i(0xad, 2, 3, 1, 0),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "byte load at most 255",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    i(0xb5, 2, 0, 1, 255),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "byte load not above 255",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    i(0x25, 2, 0, 1, 255),
                    exit(),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "byte load signed above -1",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    i(0x65, 2, 0, 1, -1),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "and of 7",
                vec![
                    mov(0, 0),
                    ldx(0x00, 2, 1, 8),
                    i(0x57, 2, 0, 0, 7),
                    i(0x25, 2, 0, 1, 7),
                    exit(),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "right shift by 60",
                vec![
                    mov(0, 0),
                    ldx(0x18, 2, 10, -8),
                    i(0x77, 2, 0, 0, 60),
                    i(0xa5, 2, 0, 1, 16),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "arithmetic right shift by 56",
                vec![
                    mov(0, 0),
                    ldx(0x18, 2, 10, -8),
                    i(0xc7, 2, 0, 0, 56),
                    i(0xc5, 2, 0, 1, 128),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "or of 1",
                vec![
                    mov(0, 0),
                    ldx(0x00, 2, 1, 8),
                    i(0x47, 2, 0, 0, 1),
                    i(0x45, 2, 0, 1, 1),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "left shift by 1",
                vec![
                    mov(0, 0),
                    ldx(0x00, 2, 1, 8),
                    i(0x67, 2, 0, 0, 1),
                    i(0x45, 2, 0, 1, 1),
                    exit(),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "left shift of a byte",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    i(0x67, 2, 0, 0, 4),
                    i(0xb5, 2, 0, 1, 4080),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "byte plus 10",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    i(0x07, 2, 0, 0, 10),
                    i(0xb5, 2, 0, 1, 265),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "byte plus 10 at least 10",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    i(0x07, 2, 0, 0, 10),
                    i(0x35, 2, 0, 1, 10),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "byte less a byte",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    ldx(0x10, 3, 10, -16),
                    i(0x1f, 2, 3, 0, 0),
                    i(0xc5, 2, 0, 1, 256),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "byte times byte",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    mov_reg(3, 2),
                    i(0x2f, 2, 3, 0, 0),
                    i(0xb5, 2, 0, 1, 65025),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "32-bit add",
                vec![
                    mov(0, 0),
                    ldx(0x18, 2, 10, -8),
                    i(0x04, 2, 0, 0, 1),
                    mov(3, 1),
                    i(0x67, 3, 0, 0, 32),
                    i(0xad, 2, 3, 1, 0),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "32-bit move",
                vec![
                    mov(0, 0),
                    ldx(0x18, 2, 10, -8),
                    i(0xbc, 2, 2, 0, 0),
                    mov(3, 1),
                    i(0x67, 3, 0, 0, 32),
                    i(0xad, 2, 3, 1, 0),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "32-bit jump on an and",
                vec![
                    mov(0, 0),
                    ldx(0x18, 2, 10, -8),
                    i(0x57, 2, 0, 0, 255),
                    i(0xb6, 2, 0, 1, 255),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "copy",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    mov_reg(4, 2),
                    mov_reg(2, 4),
                    i(0xb5, 2, 0, 1, 255),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "spill and fill",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    stx_dw(10, 2, -16),
                    ldx(0x18, 2, 10, -16),
                    i(0xb5, 2, 0, 1, 255),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "after a comparison",
                vec![
                    mov(0, 0),
                    ldx(0x00, 2, 1, 8),
                    i(0x25, 2, 0, 3, 10),
                    i(0x25, 2, 0, 1, 20),
                    exit(),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "after a signed comparison",
                vec![
                    mov(0, 0),
                    ldx(0x18, 2, 10, -8),
                    i(0x65, 2, 0, 4, 10),
                    i(0xc5, 2, 0, 3, -10),
                    i(0x65, 2, 0, 1, 10),
                    exit(),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "after an equality",
                vec![
                    mov(0, 0),
                    ldx(0x00, 2, 1, 8),
                    i(0x55, 2, 0, 2, 5),
                    i(0x15, 2, 0, 1, 5),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "after a comparison of registers",
                vec![
                    mov(0, 0),
                    ldx(0x00, 2, 1, 8),
                    i(0x57, 2, 0, 0, 7),
                    ldx(0x00, 3, 1, 0),
                    i(0x2d, 3, 2, 3, 0),
                    i(0x25, 3, 0, 1, 7),
                    exit(),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "the other side of a comparison",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    i(0xa5, 2, 0, 2, 100),
                    i(0x35, 2, 0, 1, 100),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "32-bit load compared",
                vec![
                    mov(0, 0),
                    ldx(0x00, 2, 1, 8),
                    i(0x25, 2, 0, 1, 100),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "64-bit add that may wrap",
                vec![
                    mov(0, 0),
                    ldx(0x18, 2, 10, -8),
                    i(0x07, 2, 0, 0, 1),
                    i(0x25, 2, 0, 1, 0),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "and of an unknown",
                vec![
                    mov(0, 0),
                    ldx(0x00, 2, 1, 8),
                    ldx(0x00, 3, 1, 0),
                    i(0x5f, 2, 3, 0, 0),
                    i(0xb5, 2, 0, 1, 7),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "left shift past the top",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    i(0x67, 2, 0, 0, 60),
                    i(0xb5, 2, 0, 1, 255),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "32-bit jump on a 64-bit bound",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    i(0x67, 2, 0, 0, 28),
                    i(0xb6, 2, 0, 1, 0x7fffffff),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
            (
                "not equal tells nothing",
                vec![
                    mov(0, 0),
                    ldx(0x10, 2, 10, -8),
                    i(0x15, 2, 0, 2, 5),
                    i(0x55, 2, 0, 1, 5),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                ],
            ),
        ];
        for (n, (name, program)) in programs.iter().enumerate() {
            let got = verify(program, Options::default());
            if n < 24 {
                assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
            } else {
                let r = got.expect_err(name);
                assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
            }
        }
    }

    /// `BPF_NEG` of a value the verifier does not know is 0 - x, as
    /// Linux's `adjust_scalar_min_max_vals` makes it: the bounds and known
    /// bits of the subtraction (bpf-prog-ranges has the same programs).
    #[test]
    fn a_negation_is_zero_minus_the_value() {
        let byte = || ldx(0x10, 2, 10, -8);
        let word = || ldx(0x18, 2, 10, -8);
        let trap = || ldx(0x10, 0, 2, 0);
        // A 32-bit jump bounds R2's low half to [0, 100], then a 32-bit
        // negation makes it [-100, 0] signed (its known bits alone would
        // allow -127): the read is reached only if the signed 32-bit jump
        // below `imm` is taken.
        let low_half = |imm: i32| {
            vec![
                mov(0, 0),
                word(),
                i(0x26, 2, 0, 5, 100),
                i(0x84, 2, 0, 0, 0),
                i(0xc6, 2, 0, 1, imm),
                exit(),
                trap(),
                exit(),
                exit(),
            ]
        };
        let taken: Vec<(&str, Vec<Insn>)> = vec![
            (
                "negated byte at most 0",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0x87, 2, 0, 0, 0),
                    i(0xd5, 2, 0, 1, 0),
                    trap(),
                    exit(),
                ],
            ),
            (
                "negated byte at least -255",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0x87, 2, 0, 0, 0),
                    i(0x75, 2, 0, 1, -255),
                    trap(),
                    exit(),
                ],
            ),
            (
                "32-bit negation below 2^32",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0x84, 2, 0, 0, 0),
                    mov(3, 1),
                    i(0x67, 3, 0, 0, 32),
                    i(0xad, 2, 3, 1, 0),
                    trap(),
                    exit(),
                ],
            ),
            (
                "32-bit negation of a word below 2^32",
                vec![
                    mov(0, 0),
                    word(),
                    i(0x84, 2, 0, 0, 0),
                    mov(3, 1),
                    i(0x67, 3, 0, 0, 32),
                    i(0xad, 2, 3, 1, 0),
                    trap(),
                    exit(),
                ],
            ),
            (
                "32-bit negation of a word's bounded low half",
                low_half(-100),
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let reached: Vec<(&str, Vec<Insn>)> = vec![
            (
                "negated word compared",
                vec![
                    mov(0, 0),
                    ldx(0x18, 2, 10, -8),
                    i(0x87, 2, 0, 0, 0),
                    i(0xd5, 2, 0, 1, 0),
                    trap(),
                    exit(),
                ],
            ),
            (
                "32-bit negation of a word compared",
                vec![
                    mov(0, 0),
                    word(),
                    i(0x84, 2, 0, 0, 0),
                    i(0xd5, 2, 0, 1, 0),
                    trap(),
                    exit(),
                ],
            ),
            (
                "32-bit negation of a word's bounded low half, one less",
                low_half(-99),
            ),
            (
                "negated byte may be -255",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0x87, 2, 0, 0, 0),
                    i(0x75, 2, 0, 1, -254),
                    trap(),
                    exit(),
                ],
            ),
        ];
        for (name, program) in &reached {
            let r = verify(program, Options::default()).expect_err(name);
            assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
        }
    }

    /// What `!=` and `BPF_JSET` with a known value teach, as Linux's
    /// `regs_refine_cond_op` has it: `!=` a bound moves that bound, a set
    /// bit alone is known set, and bits not set are known clear, the
    /// bounds made again from the bits alone (bpf-prog-ranges has the same
    /// programs).
    #[test]
    fn not_equal_and_bit_tests_teach_what_linux_learns() {
        let byte = || ldx(0x10, 2, 10, -8);
        let mark = || ldx(0x00, 2, 1, 8);
        let trap = || ldx(0x10, 0, 2, 0);
        let taken: Vec<(&str, Vec<Insn>)> = vec![
            (
                "not 0, at least 1",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0x15, 2, 0, 2, 0),
                    i(0x35, 2, 0, 1, 1),
                    trap(),
                    exit(),
                ],
            ),
            (
                "not 255, at most 254",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0x15, 2, 0, 2, 255),
                    i(0xb5, 2, 0, 1, 254),
                    trap(),
                    exit(),
                ],
            ),
            (
                "bit 2 set, at least 4",
                vec![
                    mov(0, 0),
                    mark(),
                    i(0x45, 2, 0, 1, 4),
                    exit(),
                    i(0x35, 2, 0, 1, 4),
                    trap(),
                    exit(),
                ],
            ),
            (
                "high nibble clear, at most 15",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0x45, 2, 0, 2, 0xf0),
                    i(0xb5, 2, 0, 1, 15),
                    trap(),
                    exit(),
                ],
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let reached: Vec<(&str, Vec<Insn>)> = vec![
            (
                "not 5 tells nothing inside",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0x15, 2, 0, 2, 5),
                    i(0x55, 2, 0, 1, 5),
                    trap(),
                    exit(),
                ],
            ),
            (
                "two bits, one set tells nothing",
                vec![
                    mov(0, 0),
                    mark(),
                    i(0x45, 2, 0, 1, 6),
                    exit(),
                    i(0x35, 2, 0, 1, 2),
                    trap(),
                    exit(),
                ],
            ),
            (
                "bits not set forget the bounds",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0x25, 2, 0, 3, 100),
                    i(0x45, 2, 0, 2, 1),
                    i(0xb5, 2, 0, 1, 100),
                    trap(),
                    exit(),
                ],
            ),
        ];
        for (name, program) in &reached {
            let r = verify(program, Options::default()).expect_err(name);
            assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
        }
    }

    /// `BPF_END` as Linux's `scalar_byte_swap` leaves a register: the
    /// known bits swapped where the bytes are, the bounds forgotten, a 16-
    /// or 32-bit size truncated, and the bounds made again from the bits
    /// (bpf-prog-ranges has the same programs).
    #[test]
    fn a_byte_swap_keeps_what_its_bits_tell() {
        let byte = || ldx(0x10, 2, 10, -8);
        let word = || ldx(0x18, 2, 10, -8);
        let mark = || ldx(0x00, 2, 1, 8);
        let trap = || ldx(0x10, 0, 2, 0);
        let two32 = || [mov(3, 1), i(0x67, 3, 0, 0, 32)];
        let taken: Vec<(&str, Vec<Insn>)> = vec![
            (
                "byte swapped 16, at most 0xff00",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0xd7, 2, 0, 0, 16),
                    i(0xb5, 2, 0, 1, 0xff00),
                    trap(),
                    exit(),
                ],
            ),
            (
                "byte swapped 16, low byte clear",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0xd7, 2, 0, 0, 16),
                    i(0x45, 2, 0, 1, 0xff),
                    exit(),
                    trap(),
                    exit(),
                ],
            ),
            (
                "to_le 16 of a word below 2^16",
                vec![
                    mov(0, 0),
                    word(),
                    i(0xd4, 2, 0, 0, 16),
                    i(0xb5, 2, 0, 1, 0xffff),
                    trap(),
                    exit(),
                ],
            ),
            (
                "bswap64 of a 32-bit load, low half clear",
                vec![
                    mov(0, 0),
                    mark(),
                    i(0xd7, 2, 0, 0, 64),
                    i(0x45, 2, 0, 1, 0x7fff_ffff),
                    exit(),
                    trap(),
                    exit(),
                ],
            ),
            ("to_be 32 of a byte below 2^32", {
                let mut p = vec![mov(0, 0), byte(), i(0xdc, 2, 0, 0, 32)];
                p.extend(two32());
                p.extend([i(0xad, 2, 3, 1, 0), trap(), exit()]);
                p
            }),
            (
                "a known value swapped",
                vec![
                    mov(0, 0),
                    mov(2, 0x0102),
                    i(0xd7, 2, 0, 0, 16),
                    i(0x15, 2, 0, 1, 0x0201),
                    trap(),
                    exit(),
                ],
            ),
            (
                "to_le 64 keeps the bounds",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0xd4, 2, 0, 0, 64),
                    i(0xb5, 2, 0, 1, 255),
                    trap(),
                    exit(),
                ],
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let reached: Vec<(&str, Vec<Insn>)> = vec![(
            "byte swap of a word is any 16 bits",
            vec![
                mov(0, 0),
                word(),
                i(0xd7, 2, 0, 0, 16),
                i(0xb5, 2, 0, 1, 0xff00),
                trap(),
                exit(),
            ],
        )];
        for (name, program) in &reached {
            let r = verify(program, Options::default()).expect_err(name);
            assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
        }
    }

    /// A sign-extending move or load keeps what Linux keeps: a known
    /// value's sign extension, an interval whose ends sign-extend to one
    /// sign, or else any value of the size's signed range (bpf-prog-ranges
    /// has the same programs).
    #[test]
    fn a_sign_extension_keeps_what_linux_keeps() {
        let byte = || ldx(0x10, 2, 10, -8);
        let word = || ldx(0x18, 2, 10, -8);
        let trap = || ldx(0x10, 0, 2, 0);
        let movsx = |off: i16| i(0xbf, 2, 2, off, 0);
        let taken: Vec<(&str, Vec<Insn>)> = vec![
            (
                "movsx8 of a byte up to 127",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0x57, 2, 0, 0, 127),
                    movsx(8),
                    i(0xb5, 2, 0, 1, 127),
                    trap(),
                    exit(),
                ],
            ),
            (
                "movsx8 of a byte at least -128",
                vec![
                    mov(0, 0),
                    byte(),
                    movsx(8),
                    i(0x75, 2, 0, 1, -128),
                    trap(),
                    exit(),
                ],
            ),
            (
                "movsx8 of a byte at most 127",
                vec![
                    mov(0, 0),
                    byte(),
                    movsx(8),
                    i(0xd5, 2, 0, 1, 127),
                    trap(),
                    exit(),
                ],
            ),
            (
                "ldsx of a stack byte at least -128",
                vec![
                    mov(0, 0),
                    i(0x91, 2, 10, -8, 0),
                    i(0x75, 2, 0, 1, -128),
                    trap(),
                    exit(),
                ],
            ),
            (
                "32-bit movsx8 below 2^32",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0xbc, 2, 2, 8, 0),
                    mov(3, 1),
                    i(0x67, 3, 0, 0, 32),
                    i(0xad, 2, 3, 1, 0),
                    trap(),
                    exit(),
                ],
            ),
            (
                "a known value sign-extended",
                vec![
                    mov(0, 0),
                    mov(2, 0x80),
                    movsx(8),
                    i(0x15, 2, 0, 1, -128),
                    trap(),
                    exit(),
                ],
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let reached: Vec<(&str, Vec<Insn>)> = vec![(
            "movsx8 of a word is any byte",
            vec![
                mov(0, 0),
                word(),
                movsx(8),
                i(0x75, 2, 0, 1, 0),
                trap(),
                exit(),
            ],
        )];
        for (name, program) in &reached {
            let r = verify(program, Options::default()).expect_err(name);
            assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
        }
    }

    #[test]
    fn a_division_by_a_known_value_keeps_what_linux_keeps() {
        let byte = || ldx(0x10, 2, 10, -8);
        let word = || ldx(0x18, 2, 10, -8);
        let trap = || ldx(0x10, 0, 2, 0);
        let movsx8 = || i(0xbf, 2, 2, 8, 0);
        let taken: Vec<(&str, Vec<Insn>)> = vec![
            (
                "a remainder by 16 is at most 15",
                vec![
                    mov(0, 0),
                    word(),
                    i(0x97, 2, 0, 0, 16),
                    i(0xb5, 2, 0, 1, 15),
                    trap(),
                    exit(),
                ],
            ),
            (
                "a byte's remainder by 1000 is the byte",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0x97, 2, 0, 0, 1000),
                    i(0xb5, 2, 0, 1, 255),
                    trap(),
                    exit(),
                ],
            ),
            (
                "a byte's quotient by 16 is at most 15",
                vec![
                    mov(0, 0),
                    byte(),
                    i(0x37, 2, 0, 0, 16),
                    i(0xb5, 2, 0, 1, 15),
                    trap(),
                    exit(),
                ],
            ),
            (
                "a known quotient, then a known remainder",
                vec![
                    mov(0, 0),
                    mov(2, 64),
                    i(0x37, 2, 0, 0, 0x7fff_ffff),
                    i(0xb4, 3, 0, 0, -8),
                    i(0x9f, 2, 3, 0, 0),
                    i(0x55, 2, 0, 1, 255),
                    trap(),
                    exit(),
                ],
            ),
            (
                "a 32-bit remainder of -1 by 7 is below 7",
                vec![
                    mov(0, 0),
                    mov(2, -1),
                    i(0x94, 2, 0, 0, 7),
                    i(0xa5, 2, 0, 1, 63),
                    trap(),
                    exit(),
                ],
            ),
            (
                "a signed quotient by -2 is at most 64",
                vec![
                    mov(0, 0),
                    byte(),
                    movsx8(),
                    i(0x37, 2, 0, 1, -2),
                    i(0xd5, 2, 0, 1, 64),
                    trap(),
                    exit(),
                ],
            ),
            (
                "a signed remainder by 10 is at least -9",
                vec![
                    mov(0, 0),
                    byte(),
                    movsx8(),
                    i(0x97, 2, 0, 1, 10),
                    i(0x75, 2, 0, 1, -9),
                    trap(),
                    exit(),
                ],
            ),
            (
                "a division by a register of 0 is 0",
                vec![
                    mov(0, 0),
                    word(),
                    mov(3, 0),
                    i(0x3f, 2, 3, 0, 0),
                    i(0x15, 2, 0, 1, 0),
                    trap(),
                    exit(),
                ],
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let reached: Vec<(&str, Vec<Insn>)> = vec![
            (
                "a remainder by 16 may be 15",
                vec![
                    mov(0, 0),
                    word(),
                    i(0x97, 2, 0, 0, 16),
                    i(0xa5, 2, 0, 1, 15),
                    trap(),
                    exit(),
                ],
            ),
            (
                "a quotient by a divisor not known is any value",
                vec![
                    mov(0, 0),
                    byte(),
                    ldx(0x10, 3, 10, -16),
                    i(0x3f, 2, 3, 0, 0),
                    i(0xb5, 2, 0, 1, 255),
                    trap(),
                    exit(),
                ],
            ),
        ];
        for (name, program) in &reached {
            let r = verify(program, Options::default()).expect_err(name);
            assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
        }
    }

    #[test]
    fn a_product_keeps_what_linux_keeps() {
        let byte = || ldx(0x10, 2, 10, -8);
        let word = || ldx(0x18, 2, 10, -8);
        let trap = || ldx(0x10, 0, 2, 0);
        let movsx8 = || i(0xbf, 2, 2, 8, 0);
        let taken: Vec<(&str, Vec<Insn>)> = vec![
            (
                "a signed byte times -3 is at most 384",
                vec![
                    mov(0, 0),
                    byte(),
                    movsx8(),
                    i(0x27, 2, 0, 0, -3),
                    i(0xd5, 2, 0, 1, 384),
                    trap(),
                    exit(),
                ],
            ),
            (
                "a signed byte squared is at least -16256",
                vec![
                    mov(0, 0),
                    byte(),
                    movsx8(),
                    mov_reg(3, 2),
                    i(0x2f, 2, 3, 0, 0),
                    i(0x75, 2, 0, 1, -16256),
                    trap(),
                    exit(),
                ],
            ),
            (
                "a 32-bit product of 17 bits by 3",
                vec![
                    mov(0, 0),
                    word(),
                    i(0x54, 2, 0, 0, 0x1ffff),
                    i(0x24, 2, 0, 0, 3),
                    i(0xb5, 2, 0, 1, 393_213),
                    trap(),
                    exit(),
                ],
            ),
            (
                "a 64-bit product of 34 bits by 4 is below 2^36",
                vec![
                    mov(0, 0),
                    word(),
                    i(0x77, 2, 0, 0, 30),
                    i(0x27, 2, 0, 0, 4),
                    i(0x77, 2, 0, 0, 36),
                    i(0x15, 2, 0, 1, 0),
                    trap(),
                    exit(),
                ],
            ),
            (
                "any value times 4 has its low 2 bits clear",
                vec![
                    mov(0, 0),
                    word(),
                    i(0x27, 2, 0, 0, 4),
                    i(0x45, 2, 0, 1, 3),
                    exit(),
                    trap(),
                    exit(),
                ],
            ),
            (
                "an odd value times 3 is odd",
                vec![
                    mov(0, 0),
                    word(),
                    i(0x47, 2, 0, 0, 1),
                    i(0x27, 2, 0, 0, 3),
                    i(0x45, 2, 0, 1, 1),
                    trap(),
                    exit(),
                ],
            ),
            (
                "a 32-bit product by 6 is even",
                vec![
                    mov(0, 0),
                    word(),
                    i(0x24, 2, 0, 0, 6),
                    i(0x45, 2, 0, 1, 1),
                    exit(),
                    trap(),
                    exit(),
                ],
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let reached: Vec<(&str, Vec<Insn>)> = vec![
            (
                "a product that may overflow is any value",
                vec![
                    mov(0, 0),
                    word(),
                    i(0x77, 2, 0, 0, 1),
                    i(0x27, 2, 0, 0, 4),
                    i(0x75, 2, 0, 1, 0),
                    trap(),
                    exit(),
                ],
            ),
            (
                "any value times 3 may be odd",
                vec![
                    mov(0, 0),
                    word(),
                    i(0x27, 2, 0, 0, 3),
                    i(0x45, 2, 0, 1, 1),
                    exit(),
                    trap(),
                    exit(),
                ],
            ),
        ];
        for (name, program) in &reached {
            let r = verify(program, Options::default()).expect_err(name);
            assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
        }
    }

    #[test]
    fn a_32_bit_jump_narrows_what_linux_narrows() {
        let word32 = || ldx(0x00, 2, 10, -8);
        let word = || ldx(0x18, 2, 10, -8);
        let trap = || ldx(0x10, 0, 2, 0);
        let movsx32 = || i(0xbf, 2, 2, 32, 0);
        let taken: Vec<(&str, Vec<Insn>)> = vec![
            (
                "a 32-bit bound of a 32-bit load bounds the register",
                vec![
                    mov(0, 0),
                    word32(),
                    i(0x26, 2, 0, 4, 100),
                    i(0x25, 2, 0, 1, 100),
                    exit(),
                    trap(),
                    exit(),
                    exit(),
                ],
            ),
            (
                "a sign-extended word not negative in 32 bits is not negative",
                vec![
                    mov(0, 0),
                    word32(),
                    movsx32(),
                    i(0xc6, 2, 0, 4, 0),
                    i(0xc5, 2, 0, 1, 0),
                    exit(),
                    trap(),
                    exit(),
                    exit(),
                ],
            ),
            (
                "a low half above 5 moves the least value",
                vec![
                    mov(0, 0),
                    word(),
                    i(0xb6, 2, 0, 4, 5),
                    i(0x15, 2, 0, 1, 0),
                    exit(),
                    trap(),
                    exit(),
                    exit(),
                ],
            ),
            (
                "a low half equal to 7 has bit 3 clear",
                vec![
                    mov(0, 0),
                    word(),
                    i(0x56, 2, 0, 4, 7),
                    i(0x45, 2, 0, 1, 8),
                    exit(),
                    trap(),
                    exit(),
                    exit(),
                ],
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let reached: Vec<(&str, Vec<Insn>)> = vec![(
            "a 32-bit bound leaves the upper half of a word unknown",
            vec![
                mov(0, 0),
                word(),
                i(0x26, 2, 0, 4, 100),
                i(0x25, 2, 0, 1, 100),
                exit(),
                trap(),
                exit(),
                exit(),
            ],
        )];
        for (name, program) in &reached {
            let r = verify(program, Options::default()).expect_err(name);
            assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
        }
    }

    #[test]
    fn a_jump_tells_the_copies_what_it_tells() {
        let word32 = || ldx(0x00, 2, 10, -8);
        let word = || ldx(0x18, 2, 10, -8);
        let byte = || ldx(0x10, 2, 10, -8);
        let trap = |r| ldx(0x10, 0, r, 0);
        // R3 is compared; the read through R2 is reached only if R2 may be
        // above 100.
        let after = |copy: Vec<Insn>| {
            let mut program = vec![mov(0, 0)];
            program.extend(copy);
            program.extend([
                i(0x25, 3, 0, 4, 100),
                i(0x25, 2, 0, 1, 100),
                exit(),
                trap(2),
                exit(),
                exit(),
            ]);
            program
        };
        let taken = [
            ("a copy", after(vec![word(), mov_reg(3, 2)])),
            (
                "a 32-bit copy of a 32-bit load",
                after(vec![word32(), i(0xbc, 3, 2, 0, 0)]),
            ),
            (
                "a fill of a spill",
                after(vec![word(), stx_dw(10, 2, -16), ldx(0x18, 3, 10, -16)]),
            ),
            (
                "a copy of a copy",
                after(vec![word(), mov_reg(4, 2), mov_reg(3, 4)]),
            ),
            (
                "a copy plus 0",
                after(vec![word(), mov_reg(3, 2), i(0x07, 3, 0, 0, 0)]),
            ),
            // R3 is R2 + 5, so R3 <= 100 tells R2 <= 95.
            (
                "a copy plus a constant",
                after(vec![byte(), mov_reg(3, 2), i(0x07, 3, 0, 0, 5)]),
            ),
            (
                "a copy minus a constant",
                after(vec![byte(), mov_reg(3, 2), i(0x17, 3, 0, 0, -5)]),
            ),
            (
                "a 32-bit copy plus a constant",
                after(vec![byte(), mov_reg(3, 2), i(0x04, 3, 0, 0, 5)]),
            ),
            (
                "a copy plus a constant register",
                after(vec![byte(), mov_reg(3, 2), mov(4, 5), i(0x0f, 3, 4, 0, 0)]),
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        // Two copies compared, R2 and R3 = R2 + 5: what is known of the source,
        // at most 254, is told first, so R2 is at most 249, though as the
        // destination it was known to be up to 255.
        let both = [
            mov(0, 0),
            byte(),
            mov_reg(3, 2),
            i(0x07, 3, 0, 0, 5),
            i(0x2d, 2, 3, 1, 0),
            exit(),
            i(0x25, 2, 0, 1, 249),
            exit(),
            trap(2),
            exit(),
        ];
        assert!(verify(&both, Options::default()).is_ok());
        // A copy compared, and its spill filled after: the spill is told.
        let filled = [
            mov(0, 0),
            word(),
            stx_dw(10, 2, -16),
            i(0x25, 2, 0, 5, 100),
            ldx(0x18, 2, 10, -16),
            i(0x25, 2, 0, 1, 100),
            exit(),
            trap(2),
            exit(),
            exit(),
        ];
        assert!(verify(&filled, Options::default()).is_ok());
        let reached = [
            (
                "a copy changed after",
                after(vec![word(), mov_reg(3, 2), i(0x47, 3, 0, 0, 0)]),
            ),
            (
                "a 32-bit copy of a word",
                after(vec![word(), i(0xbc, 3, 2, 0, 0)]),
            ),
            // A second constant ends the copy.
            (
                "a copy plus two constants",
                after(vec![
                    byte(),
                    mov_reg(3, 2),
                    i(0x07, 3, 0, 0, 5),
                    i(0x07, 3, 0, 0, 0),
                ]),
            ),
            // A copy of a copy plus a constant is a copy of that one only.
            (
                "a copy of a copy plus a constant",
                after(vec![
                    byte(),
                    mov_reg(4, 2),
                    i(0x07, 4, 0, 0, 5),
                    mov_reg(3, 4),
                ]),
            ),
            // A copy plus a constant of 32 bits is told nothing by one of
            // 64: R3 <= 100 tells R2, not R4.
            (
                "a 64-bit copy plus a constant beside a 32-bit one",
                vec![
                    mov(0, 0),
                    byte(),
                    mov_reg(3, 2),
                    i(0x04, 3, 0, 0, 5),
                    mov_reg(4, 2),
                    i(0x07, 4, 0, 0, 5),
                    i(0x25, 3, 0, 4, 100),
                    i(0x25, 4, 0, 1, 105),
                    exit(),
                    trap(4),
                    exit(),
                    exit(),
                ],
            ),
            // Five copies are told: the sixth, R7, is told nothing.
            (
                "a sixth copy",
                vec![
                    mov(0, 0),
                    word(),
                    mov_reg(3, 2),
                    mov_reg(4, 2),
                    mov_reg(5, 2),
                    mov_reg(6, 2),
                    mov_reg(7, 2),
                    i(0x25, 2, 0, 8, 100),
                    mov_reg(0, 3),
                    mov_reg(0, 4),
                    mov_reg(0, 5),
                    mov_reg(0, 6),
                    i(0x25, 7, 0, 1, 100),
                    exit(),
                    trap(7),
                    exit(),
                    exit(),
                ],
            ),
        ];
        for (name, program) in &reached {
            let r = verify(program, Options::default()).expect_err(name);
            assert!(
                r.line.ends_with("invalid mem access 'scalar'"),
                "{name}: {}",
                r.line
            );
        }
    }

    #[test]
    fn only_the_copies_master_counts_are_told() {
        // R2 or R3 is read through where the copy is not told, or where
        // telling it leaves less known: the rows of `bpf-prog-copies`.
        let taken = [
            (
                "a sixth copy beside one nothing reads",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0xbf, 3, 2, 0, 0),
                    i(0xbf, 4, 2, 0, 0),
                    i(0xbf, 5, 2, 0, 0),
                    i(0xbf, 6, 2, 0, 0),
                    i(0xbf, 7, 2, 0, 0),
                    i(0x25, 2, 0, 7, 100),
                    i(0xbf, 0, 3, 0, 0),
                    i(0xbf, 0, 4, 0, 0),
                    i(0xbf, 0, 5, 0, 0),
                    i(0x25, 7, 0, 1, 100),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 0, 7, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a copy plus 5 moved where it may not fit",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0x77, 2, 0, 0, 20),
                    i(0xbf, 3, 2, 0, 0),
                    i(0x7, 3, 0, 0, 5),
                    i(0xbc, 4, 3, 0, 0),
                    i(0x25, 3, 0, 4, 100),
                    i(0x25, 2, 0, 1, 95),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a copy plus 5 spilled where it may not fit",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0x77, 2, 0, 0, 20),
                    i(0xbf, 3, 2, 0, 0),
                    i(0x7, 3, 0, 0, 5),
                    i(0x63, 10, 3, -16, 0),
                    i(0x25, 3, 0, 4, 100),
                    i(0x25, 2, 0, 1, 95),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let refused = [
            (
                "a sixth copy",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0xbf, 3, 2, 0, 0),
                    i(0xbf, 4, 2, 0, 0),
                    i(0xbf, 5, 2, 0, 0),
                    i(0xbf, 6, 2, 0, 0),
                    i(0xbf, 7, 2, 0, 0),
                    i(0x25, 2, 0, 8, 100),
                    i(0xbf, 0, 3, 0, 0),
                    i(0xbf, 0, 4, 0, 0),
                    i(0xbf, 0, 5, 0, 0),
                    i(0xbf, 0, 6, 0, 0),
                    i(0x25, 7, 0, 1, 100),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 0, 7, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a sixth copy, in a slot",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0xbf, 3, 2, 0, 0),
                    i(0xbf, 4, 2, 0, 0),
                    i(0xbf, 5, 2, 0, 0),
                    i(0x7b, 10, 2, -16, 0),
                    i(0x7b, 10, 2, -24, 0),
                    i(0x25, 2, 0, 9, 100),
                    i(0xbf, 0, 3, 0, 0),
                    i(0xbf, 0, 4, 0, 0),
                    i(0xbf, 0, 5, 0, 0),
                    i(0x79, 0, 10, -16, 0),
                    i(0x79, 3, 10, -24, 0),
                    i(0x25, 3, 0, 1, 100),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 0, 3, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "copies nothing reads beside those a 32-bit sum made",
                vec![
                    i(0xbf, 6, 1, 0, 0),
                    i(0xb7, 0, 0, 0, 0),
                    i(0x71, 2, 10, -8, 0),
                    i(0xbf, 3, 2, 0, 0),
                    i(0x14, 3, 0, 0, 100),
                    i(0xbf, 4, 2, 0, 0),
                    i(0x4, 4, 0, 0, 2147483647),
                    i(0xb7, 5, 0, 0, 50),
                    i(0xbf, 7, 2, 0, 0),
                    i(0x14, 7, 0, 0, 0),
                    i(0xbf, 8, 2, 0, 0),
                    i(0x4, 8, 0, 0, 0),
                    i(0xbc, 9, 2, 0, 0),
                    i(0x45, 4, 0, 1, 105),
                    i(0x5, 0, 0, 1, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x2d, 3, 2, 1, 0),
                    i(0x5, 0, 0, 1, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x15, 2, 0, 1, 105),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 3, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "three copies, one nothing reads, two compared",
                vec![
                    i(0xbf, 6, 1, 0, 0),
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0xbf, 3, 2, 0, 0),
                    i(0x17, 3, 0, 0, 2147483647),
                    i(0xbf, 4, 2, 0, 0),
                    i(0xb7, 5, 0, 0, 50),
                    i(0x2d, 4, 3, 1, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0xa5, 4, 0, 1, 1),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 3, 4, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a copy plus a constant spilled where it may not fit, compared",
                vec![
                    i(0xbf, 6, 1, 0, 0),
                    i(0xb7, 0, 0, 0, 0),
                    i(0x61, 2, 6, 0, 0),
                    i(0xbf, 3, 2, 0, 0),
                    i(0xbf, 4, 2, 0, 0),
                    i(0x7, 4, 0, 0, 2147483647),
                    i(0x63, 10, 4, -16, 0),
                    i(0xb7, 5, 0, 0, 50),
                    i(0x6d, 2, 4, 1, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0xb5, 2, 0, 1, 100),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 3, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
        ];
        for (name, program) in &refused {
            let r = verify(program, Options::default()).expect_err(name);
            assert!(
                r.line.ends_with("invalid mem access 'scalar'"),
                "{name}: {}",
                r.line
            );
        }
    }

    #[test]
    fn a_register_against_itself_decides_as_master_s() {
        // R2 is read through where the jump is not decided, or the sixth
        // copy not told: rows of `bpf-prog-copies`.
        let taken = [
            (
                "a word equal to itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0x1d, 2, 2, 1, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a word at least itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0x3d, 2, 2, 1, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a word at most itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0xbd, 2, 2, 1, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a word signed at least itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0x7d, 2, 2, 1, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a word signed at most itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0xdd, 2, 2, 1, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a word not equal to itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0x5d, 2, 2, 1, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a word above itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0x2d, 2, 2, 1, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a word below itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0xad, 2, 2, 1, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a word signed above itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0x6d, 2, 2, 1, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a word signed below itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0xcd, 2, 2, 1, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a word's low half equal to itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0x1e, 2, 2, 1, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a word's low half above itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0x2e, 2, 2, 1, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a byte plus 5 with bits of itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x71, 2, 10, -8, 0),
                    i(0x7, 2, 0, 0, 5),
                    i(0x4d, 2, 2, 1, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a number below 0 with bits of itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0x47, 2, 0, 0, -8),
                    i(0x4d, 2, 2, 1, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a sixth copy beside a slot nothing reads",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0xbf, 3, 2, 0, 0),
                    i(0xbf, 4, 2, 0, 0),
                    i(0xbf, 5, 2, 0, 0),
                    i(0x7b, 10, 2, -16, 0),
                    i(0x7b, 10, 2, -24, 0),
                    i(0x25, 2, 0, 8, 100),
                    i(0xbf, 0, 3, 0, 0),
                    i(0xbf, 0, 4, 0, 0),
                    i(0xbf, 0, 5, 0, 0),
                    i(0x79, 3, 10, -24, 0),
                    i(0x25, 3, 0, 1, 100),
                    i(0x95, 0, 0, 0, 0),
                    i(0x71, 0, 3, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let refused = [
            (
                "a word with a bit set with bits of itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x79, 2, 10, -8, 0),
                    i(0x47, 2, 0, 0, 1),
                    i(0x4d, 2, 2, 1, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
            (
                "a byte with bits of itself",
                vec![
                    i(0xb7, 0, 0, 0, 0),
                    i(0x71, 2, 10, -8, 0),
                    i(0x4d, 2, 2, 1, 0),
                    i(0x71, 0, 2, 0, 0),
                    i(0x95, 0, 0, 0, 0),
                ],
            ),
        ];
        for (name, program) in &refused {
            let r = verify(program, Options::default()).expect_err(name);
            assert!(
                r.line.ends_with("invalid mem access 'scalar'"),
                "{name}: {}",
                r.line
            );
        }
    }

    #[test]
    fn a_copy_plus_a_constant_is_told_as_bpf_prog_ranges_has_it() {
        let byte = || ldx(0x10, 2, 10, -8);
        // The prefix, a jump to the end, then a read through R2 reached
        // only if `never` is taken.
        let never = |prefix: Vec<Insn>, compare: Insn, never: Insn| {
            let mut program = vec![mov(0, 0), byte(), mov_reg(3, 2)];
            program.extend(prefix);
            program.extend([compare, never, exit(), ldx(0x10, 0, 2, 0), exit(), exit()]);
            program
        };
        let taken = [
            (
                "original of a compared copy plus 5",
                never(
                    vec![i(0x07, 3, 0, 0, 5)],
                    i(0x25, 3, 0, 4, 100),
                    i(0x25, 2, 0, 1, 95),
                ),
            ),
            (
                "original of a compared 32-bit copy plus 5",
                never(
                    vec![i(0x04, 3, 0, 0, 5)],
                    i(0x25, 3, 0, 4, 100),
                    i(0x25, 2, 0, 1, 95),
                ),
            ),
            (
                "copy minus 5 of a compared original",
                never(
                    vec![i(0x17, 3, 0, 0, 5)],
                    i(0x25, 2, 0, 4, 50),
                    i(0x65, 3, 0, 1, 45),
                ),
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let refused = [
            (
                "copy plus two constants",
                never(
                    vec![i(0x07, 3, 0, 0, 5), i(0x07, 3, 0, 0, 1)],
                    i(0x25, 3, 0, 4, 100),
                    i(0x25, 2, 0, 1, 100),
                ),
            ),
            (
                "64-bit copy plus 5 beside a 32-bit one",
                never(
                    vec![i(0x04, 3, 0, 0, 5), mov_reg(4, 2), i(0x07, 4, 0, 0, 5)],
                    i(0x25, 3, 0, 4, 100),
                    i(0x25, 4, 0, 1, 105),
                ),
            ),
        ];
        for (name, program) in &refused {
            let r = verify(program, Options::default()).expect_err(name);
            assert!(
                r.line.ends_with("invalid mem access 'scalar'"),
                "{name}: {}",
                r.line
            );
        }
    }

    #[test]
    fn a_narrower_spill_is_told_as_bpf_prog_ranges_has_it() {
        let byte = || ldx(0x10, 2, 10, -8);
        let word = || ldx(0x18, 2, 10, -8);
        let mark = || ldx(0x00, 2, 1, 8);
        let stx_w = |off| i(0x63, 10, 2, off, 0);
        let stx_b = |off| i(0x73, 10, 2, off, 0);
        // R3 is compared; the read through R2 is reached only if R2 may be
        // above 100.
        let after = |copy: Vec<Insn>| {
            let mut program = vec![mov(0, 0)];
            program.extend(copy);
            program.extend([
                i(0x25, 3, 0, 4, 100),
                i(0x25, 2, 0, 1, 100),
                exit(),
                ldx(0x10, 0, 2, 0),
                exit(),
                exit(),
            ]);
            program
        };
        let taken = [
            (
                "fill of a compared byte spill",
                vec![
                    mov(0, 0),
                    byte(),
                    stx_b(-16),
                    i(0x25, 2, 0, 5, 100),
                    ldx(0x10, 2, 10, -16),
                    i(0x25, 2, 0, 1, 100),
                    exit(),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                    exit(),
                ],
            ),
            (
                "original of a compared 4-byte fill",
                after(vec![mark(), stx_w(-16), ldx(0x00, 3, 10, -16)]),
            ),
            (
                "original of a compared byte fill of a 4-byte spill",
                after(vec![byte(), stx_w(-16), ldx(0x10, 3, 10, -16)]),
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let refused = [
            (
                "byte spill of a word",
                after(vec![word(), stx_b(-16), ldx(0x10, 3, 10, -16)]),
            ),
            (
                "byte fill of a 32-bit spill",
                after(vec![mark(), stx_w(-16), ldx(0x10, 3, 10, -16)]),
            ),
            // R3 is R2 plus 0, so the jump makes the spill one of them
            // plus 0; a 4-byte fill then makes it and R4 new copies, so
            // R4 tells R2 nothing.
            (
                "4-byte fill of a spill told by a copy plus 0",
                vec![
                    mov(0, 0),
                    byte(),
                    stx_w(-16),
                    mov_reg(3, 2),
                    i(0x07, 3, 0, 0, 0),
                    i(0x25, 3, 0, 6, 100),
                    ldx(0x00, 4, 10, -16),
                    i(0x25, 4, 0, 4, 50),
                    i(0x25, 2, 0, 1, 50),
                    exit(),
                    ldx(0x10, 0, 2, 0),
                    exit(),
                    exit(),
                ],
            ),
            // Linux 7.0 keeps a sign-extending fill one of the copies,
            // master only when its sign bit is clear: as master, R3 tells
            // R2 nothing.
            (
                "sign-extending fill of a byte spill",
                after(vec![byte(), stx_b(-16), i(0x91, 3, 10, -16, 0)]),
            ),
        ];
        for (name, program) in &refused {
            let r = verify(program, Options::default()).expect_err(name);
            assert!(
                r.line.ends_with("invalid mem access 'scalar'"),
                "{name}: {}",
                r.line
            );
        }
    }

    #[test]
    fn a_32_bit_jump_s_bounds_are_kept_as_bpf_prog_ranges_has_them() {
        let word = || ldx(0x18, 2, 10, -8);
        // The read through R2 is reached only if the last jump is taken.
        let never = |code: u8, dst: u8, imm: i32| {
            vec![i(code, dst, 0, 1, imm), exit(), ldx(0x10, 0, 2, 0), exit()]
        };
        // A first 32-bit jump of R2 skips `then` and the last jump.
        let after = |first: Insn, then: Vec<Insn>, last: Vec<Insn>| {
            let mut first = first;
            first.off = (then.len() + last.len()) as i16;
            let mut program = vec![mov(0, 0), word(), first];
            program.extend(then);
            program.extend(last);
            program.push(exit());
            program
        };
        let taken: Vec<(&str, Vec<Insn>)> = vec![
            (
                "32-bit bound of a word, compared again",
                after(i(0x26, 2, 0, 0, 100), vec![], never(0x26, 2, 100)),
            ),
            (
                "signed 32-bit bound of a word, compared again",
                after(i(0x66, 2, 0, 0, 100), vec![], never(0x66, 2, 100)),
            ),
            (
                "32-bit move of a word's bounded low half",
                after(
                    i(0x26, 2, 0, 0, 100),
                    vec![i(0xbc, 2, 2, 0, 0)],
                    never(0x25, 2, 100),
                ),
            ),
            (
                "32-bit sum of a word's bounded low half",
                after(
                    i(0x26, 2, 0, 0, 100),
                    vec![i(0x04, 2, 0, 0, 1)],
                    never(0x26, 2, 101),
                ),
            ),
            (
                "fill of a word with a bounded low half",
                after(
                    i(0x26, 2, 0, 0, 100),
                    vec![stx_dw(10, 2, -16), ldx(0x18, 3, 10, -16)],
                    never(0x26, 3, 100),
                ),
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let refused: Vec<(&str, Vec<Insn>)> = vec![
            (
                "unsigned 32-bit jump after a signed bound",
                after(i(0x66, 2, 0, 0, 100), vec![], never(0x26, 2, 100)),
            ),
            (
                "64-bit jump after a 32-bit bound of a word",
                after(i(0x26, 2, 0, 0, 100), vec![], never(0x25, 2, 100)),
            ),
        ];
        for (name, program) in &refused {
            let r = verify(program, Options::default()).expect_err(name);
            assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
        }
    }

    #[test]
    fn a_64_bit_operation_works_out_the_low_half_as_bpf_prog_ranges_has_it() {
        let word = || ldx(0x18, 2, 10, -8);
        // The read through R2 is reached only if the last jump is taken.
        let never = |code: u8, dst: u8, imm: i32| {
            vec![i(code, dst, 0, 1, imm), exit(), ldx(0x10, 0, 2, 0), exit()]
        };
        // A 32-bit jump bounds R2's low half to 100 and skips the rest.
        let after = |then: Vec<Insn>, last: Vec<Insn>| {
            let skip = (then.len() + last.len()) as i16;
            let mut program = vec![mov(0, 0), word(), i(0x26, 2, 0, skip, 100)];
            program.extend(then);
            program.extend(last);
            program.push(exit());
            program
        };
        let taken: Vec<(&str, Vec<Insn>)> = vec![
            (
                "64-bit sum of a word's bounded low half",
                after(vec![i(0x07, 2, 0, 0, 1)], never(0x26, 2, 101)),
            ),
            (
                "64-bit product of a word's bounded low half",
                after(vec![i(0x27, 2, 0, 0, 3)], never(0x26, 2, 300)),
            ),
            (
                "64-bit or of a word's bounded low half",
                after(vec![i(0x47, 2, 0, 0, 1)], never(0x26, 2, 127)),
            ),
            (
                "4-byte fill of a word with a bounded low half",
                after(
                    vec![stx_dw(10, 2, -16), ldx(0x00, 3, 10, -16)],
                    never(0x25, 3, 100),
                ),
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let refused: Vec<(&str, Vec<Insn>)> = vec![
            (
                "64-bit shift right of a word's bounded low half",
                after(vec![i(0x77, 2, 0, 0, 1)], never(0x26, 2, 50)),
            ),
            (
                "64-bit sum of a word's bounded low half, wrapping",
                after(vec![i(0x07, 2, 0, 0, -1)], never(0x26, 2, 99)),
            ),
        ];
        for (name, program) in &refused {
            let r = verify(program, Options::default()).expect_err(name);
            assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
        }
    }

    #[test]
    fn a_64_bit_left_shift_works_out_the_low_half_as_bpf_prog_ranges_has_it() {
        let word = || ldx(0x18, 2, 10, -8);
        // The read through R2 is reached only if the last jump is taken.
        let never = |code: u8, dst: u8, imm: i32| {
            vec![i(code, dst, 0, 1, imm), exit(), ldx(0x10, 0, 2, 0), exit()]
        };
        // A 32-bit jump bounds R2's low half to 100, a 64-bit left shift
        // by `k` follows, and a 32-bit jump of `bound` ends it.
        let shifted = |k: i32, bound: i32| {
            let last = never(0x26, 2, bound);
            let skip = 1 + last.len() as i16;
            let mut program = vec![mov(0, 0), word(), i(0x26, 2, 0, skip, 100)];
            program.push(i(0x67, 2, 0, 0, k));
            program.extend(last);
            program.push(exit());
            program
        };
        let taken = [
            ("by 2", shifted(2, 400)),
            ("by 24, the top bit still clear", shifted(24, 100 << 24)),
            ("by 32, a low half of zeros", shifted(32, 0)),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        // By 25 the greatest value would reach the top bit, so only the
        // known bits are left: up to 127 << 25.
        let refused = [
            ("by 25", shifted(25, (100u32 << 25) as i32)),
            ("by 2, one less", shifted(2, 399)),
        ];
        for (name, program) in &refused {
            let r = verify(program, Options::default()).expect_err(name);
            assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
        }
    }

    #[test]
    fn a_64_bit_conversion_s_low_half_is_as_bpf_prog_ranges_has_it() {
        let word = || ldx(0x18, 2, 10, -8);
        // The read through R2 is reached only if the last jump is taken.
        let never = |code: u8, dst: u8, imm: i32| {
            vec![i(code, dst, 0, 1, imm), exit(), ldx(0x10, 0, 2, 0), exit()]
        };
        // A 32-bit jump bounds R2's low half to `bound` and skips the rest.
        let after = |bound: i32, then: Vec<Insn>, last: Vec<Insn>| {
            let skip = (then.len() + last.len()) as i16;
            let mut program = vec![mov(0, 0), word(), i(0x26, 2, 0, skip, bound)];
            program.extend(then);
            program.extend(last);
            program.push(exit());
            program
        };
        let taken: Vec<(&str, Vec<Insn>)> = vec![
            // 0 - x in 32 bits: from -100 to 0.
            (
                "64-bit negation",
                after(100, vec![i(0x87, 2, 0, 0, 0)], never(0x66, 2, 0)),
            ),
            (
                "conversion to little-endian of 32 bits",
                after(100, vec![i(0xd4, 2, 0, 0, 32)], never(0x25, 2, 100)),
            ),
        ];
        for (name, program) in &taken {
            let got = verify(program, Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let refused: Vec<(&str, Vec<Insn>)> = vec![
            // Up to 200 is outside a byte's signed range: any byte's value.
            (
                "64-bit sign-extending move of a byte, beyond its range",
                after(200, vec![i(0xbf, 2, 2, 8, 0)], never(0x25, 2, 100)),
            ),
            // Linux forgets a 64-bit quotient's low half.
            (
                "64-bit division",
                after(100, vec![i(0x37, 2, 0, 0, 2)], never(0x26, 2, 50)),
            ),
            (
                "64-bit negation, one less",
                after(100, vec![i(0x87, 2, 0, 0, 0)], never(0x66, 2, -1)),
            ),
        ];
        for (name, program) in &refused {
            let r = verify(program, Options::default()).expect_err(name);
            assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
        }
    }

    /// The rows of the guest's `bpf-prog-arcs` and the ones `bpf-prog-ranges`
    /// has beside them: what one arc of values tells of a scalar, as master
    /// keeps it. Each reads through R2 where the jump it is about goes the
    /// other way.
    #[test]
    fn an_arc_of_values_tells_what_bpf_prog_arcs_has_it_tell() {
        let word = || ldx(0x18, 2, 10, -8);
        let byte = || ldx(0x10, 2, 10, -8);
        let mark = || ldx(0x00, 2, 1, 8);
        let add = |dst: u8, imm: i32| i(0x07, dst, 0, 0, imm);
        // The last jump, `code` of R2 and `imm` or `src`, is always taken,
        // or never is; before it, jumps that reach `out` end the program.
        let always =
            |code: u8, src: u8, imm: i32| vec![i(code, 2, src, 1, imm), ldx(0x10, 0, 2, 0), exit()];
        let never = |code: u8, src: u8, imm: i32| {
            vec![i(code, 2, src, 1, imm), exit(), ldx(0x10, 0, 2, 0), exit()]
        };
        let program = |parts: &[Vec<Insn>]| {
            let mut all = vec![mov(0, 0)];
            all.extend(parts.iter().flatten());
            let end = all.len() as i16;
            if all.iter().any(|insn| insn.off == OUT) {
                all.push(exit());
            }
            for (at, insn) in all.iter_mut().enumerate() {
                if insn.off == OUT {
                    insn.off = end - at as i16 - 1;
                }
            }
            all
        };
        const OUT: i16 = i16::MAX;
        // r3 = 1 << 32, r4 = r3 + 16.
        let two32 = || {
            vec![
                mov(3, 1),
                i(0x67, 3, 0, 0, 32),
                i(0xbf, 4, 3, 0, 0),
                add(4, 16),
            ]
        };
        // Master and 7.0 take these.
        let both: Vec<(&str, Vec<Vec<Insn>>)> = vec![
            (
                "equal, a low half below",
                vec![vec![word(), i(0x26, 2, 0, OUT, 100)], never(0x15, 0, 110)],
            ),
            (
                "not equal, a low half below",
                vec![vec![word(), i(0x26, 2, 0, OUT, 100)], always(0x55, 0, 110)],
            ),
            (
                "bits of a known 0",
                vec![vec![mov(2, 0), ldx(0x00, 3, 1, 8)], never(0x4d, 3, 0)],
            ),
            (
                "bits of a known 1 and an odd number",
                vec![
                    vec![mov(2, 1), ldx(0x00, 3, 1, 8), i(0x47, 3, 0, 0, 1)],
                    always(0x4d, 3, 0),
                ],
            ),
            (
                "equal, bits that differ",
                vec![vec![mark(), i(0x47, 2, 0, 0, 1)], never(0x15, 0, 4)],
            ),
            (
                "the one multiple of 16 from 10 to 20",
                vec![
                    vec![
                        mark(),
                        i(0x57, 2, 0, 0, 0xf0),
                        i(0x25, 2, 0, OUT, 20),
                        i(0xa5, 2, 0, OUT, 10),
                    ],
                    always(0x15, 0, 16),
                ],
            ),
            (
                "a low half's sign extended by two shifts",
                vec![
                    vec![
                        word(),
                        i(0x66, 2, 0, OUT, 100),
                        i(0x67, 2, 0, 0, 32),
                        i(0xc7, 2, 0, 0, 32),
                    ],
                    never(0x65, 0, 100),
                ],
            ),
        ];
        // Master takes these, 7.0 does not.
        let master: Vec<(&str, Vec<Vec<Insn>>)> = vec![
            (
                "past the least number and back",
                vec![
                    vec![word(), i(0x65, 2, 0, OUT, 7), add(2, -1), add(2, 1)],
                    never(0x65, 0, 7),
                ],
            ),
            (
                "a stack pointer moved by up to the greatest number",
                vec![vec![
                    i(0xbf, 3, 10, 0, 0),
                    add(3, -16),
                    byte(),
                    i(0x57, 2, 0, 0, 7),
                    add(2, 7),
                    i(0x0f, 3, 2, 0, 0),
                    word(),
                    i(0xc5, 2, 0, OUT, 8),
                    i(0x0f, 3, 2, 0, 0),
                ]],
            ),
            (
                "a least value whose low half is none of the low half's",
                vec![
                    two32(),
                    vec![
                        word(),
                        i(0xa5, 2, 0, OUT, 80),
                        i(0x2d, 2, 4, OUT, 0),
                        i(0x26, 2, 0, OUT, 16),
                    ],
                    always(0x3d, 3, 0),
                ],
            ),
            (
                "not 5 of any number",
                vec![vec![word(), i(0x15, 2, 0, OUT, 5)], always(0x55, 0, 5)],
            ),
            (
                "not 5 of any low half",
                vec![vec![word(), i(0x16, 2, 0, OUT, 5)], always(0x56, 0, 5)],
            ),
            (
                "64-bit sign-extending move of a byte",
                vec![
                    vec![word(), i(0x26, 2, 0, OUT, 100), i(0xbf, 2, 2, 8, 0)],
                    never(0x25, 0, 100),
                ],
            ),
            (
                "64-bit sign-extending move of 32 bits",
                vec![
                    vec![word(), i(0x26, 2, 0, OUT, 100), i(0xbf, 2, 2, 32, 0)],
                    never(0x25, 0, 100),
                ],
            ),
            (
                "sign-extending byte load of a spilled word",
                vec![
                    vec![
                        word(),
                        i(0x26, 2, 0, OUT, 100),
                        stx_dw(10, 2, -16),
                        i(0x91, 2, 10, -16, 0),
                    ],
                    never(0x25, 0, 100),
                ],
            ),
        ];
        // 7.0 takes these, master does not: -5 to -1 and 95 to 250 are kept
        // as the shorter arc over both, from -5 to 250.
        let neither: Vec<(&str, Vec<Vec<Insn>>)> = vec![
            (
                "from 95 up, of -5 to 250",
                vec![
                    vec![byte(), add(2, -5), i(0xa5, 2, 0, OUT, 95)],
                    always(0x25, 0, 45),
                ],
            ),
            (
                "from 95 up in 32 bits, of -5 to 250",
                vec![
                    vec![byte(), i(0x04, 2, 0, 0, -5), i(0xa6, 2, 0, OUT, 95)],
                    always(0x26, 0, 45),
                ],
            ),
        ];
        for (name, parts) in both.iter().chain(&master) {
            let got = verify(&program(parts), Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        for (name, parts) in &neither {
            let r = verify(&program(parts), Options::default()).expect_err(name);
            assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
        }
    }

    /// The programs of `bpf_prog_steps`, which master takes and 7.0 does
    /// not, and those where master forgets the step, as here.
    #[test]
    fn a_step_tells_what_bpf_prog_steps_has_it_tell() {
        let byte = || ldx(0x10, 2, 10, -8);
        let word = || ldx(0x18, 2, 10, -8);
        // R2 is from `start`, then up to `most` by a jump that ends the
        // program, and then a jump past `limit` that must not be taken.
        let program = |start: Vec<Insn>, jgt: u8, most: i32, limit: i32| {
            let mut all = vec![mov(0, 0)];
            all.extend(start);
            all.extend([
                i(jgt, 2, 0, 1, most),
                i(jgt, 2, 0, 1, limit),
                exit(),
                ldx(0x10, 0, 2, 0),
                exit(),
            ]);
            all
        };
        let taken = [
            (
                "a byte times 12",
                vec![byte(), i(0x27, 2, 0, 0, 12)],
                0x25,
                96,
            ),
            (
                "plus 5",
                vec![byte(), i(0x27, 2, 0, 0, 12), i(0x07, 2, 0, 0, 5)],
                0x25,
                89,
            ),
            (
                "plus -5",
                vec![byte(), i(0x27, 2, 0, 0, 12), i(0x07, 2, 0, 0, -5)],
                0x25,
                91,
            ),
            (
                "times 3, << 2",
                vec![byte(), i(0x27, 2, 0, 0, 3), i(0x67, 2, 0, 0, 2)],
                0x25,
                96,
            ),
            (
                "times 12 in 32 bits",
                vec![byte(), i(0x24, 2, 0, 0, 12)],
                0x26,
                96,
            ),
        ];
        for (name, start, jgt, limit) in taken {
            let got = verify(&program(start, jgt, 100, limit), Options::default());
            assert!(got.is_ok(), "{name}: {:?}", got.err().map(|r| r.line));
        }
        let refused = [
            // A subtraction forgets it.
            (
                "less 5",
                vec![byte(), i(0x27, 2, 0, 0, 12), i(0x17, 2, 0, 0, 5)],
                0x25,
                91,
            ),
            // A 64-bit product past the greatest number forgets it.
            (
                "a word times 12 in 32 bits",
                vec![word(), i(0x24, 2, 0, 0, 12)],
                0x26,
                96,
            ),
            // A product by a number not known has none.
            ("times itself", vec![byte(), i(0x2f, 2, 2, 0, 0)], 0x25, 96),
        ];
        for (name, start, jgt, limit) in refused {
            let r = verify(&program(start, jgt, 100, limit), Options::default()).expect_err(name);
            assert_eq!(r.line, "R2 invalid mem access 'scalar'", "{name}");
        }
        // A stack pointer moved by 12x up to 95, at most 84: 4 bytes at
        // fp - 88 + 84 end at fp; at 92, which the bits allow, they would not.
        let moved = [
            mov(0, 0),
            i(0xbf, 3, 10, 0, 0),
            i(0x07, 3, 0, 0, -88),
            byte(),
            i(0x27, 2, 0, 0, 12),
            i(0x25, 2, 0, 2, 95),
            i(0x0f, 3, 2, 0, 0),
            i(0x63, 3, 0, 0, 0),
            exit(),
        ];
        let got = verify(&moved, Options::default());
        assert!(got.is_ok(), "{:?}", got.err().map(|r| r.line));
    }

    #[test]
    fn a_constant_return_loads() {
        assert_eq!(ok(&[mov(0, 0), exit()]), 2);
        // A 64-bit constant counts once.
        assert_eq!(ok(&[i(0x18, 0, 0, 0, 1), i(0, 0, 0, 0, 2), exit()]), 2);
    }

    #[test]
    fn r0_must_be_written_before_the_exit() {
        assert_eq!(refused(&[exit()]), (EACCES, "R0 !read_ok".into()));
        // A privileged loader may return a pointer.
        ok(&[mov_reg(0, 10), exit()]);
    }

    #[test]
    fn the_structure_is_checked_first() {
        let einval = |line: &str| (Errno::EINVAL, line.to_string());
        assert_eq!(
            refused(&[i(0x8c, 0, 0, 0, 0), exit()]),
            einval("unknown opcode 8c")
        );
        assert_eq!(
            refused(&[mov(0, 0), i(0x05, 0, 0, 5, 0)]),
            einval("jump out of range from insn 1 to 7")
        );
        assert_eq!(
            refused(&[mov(0, 0)]),
            einval("last insn is not an exit or jmp")
        );
        assert_eq!(
            refused(&[mov(0, 0), exit(), exit()]),
            einval("unreachable insn 2")
        );
        assert_eq!(
            refused(&[mov(0, 0), i(0x05, 0, 0, -2, 0)]),
            einval("back-edge from insn 1 to 0")
        );
        assert!(ends_in_half(&[mov(0, 0), i(0x18, 0, 0, 0, 0)]));
        assert!(!ends_in_half(&[i(0x18, 0, 0, 0, 0), i(0, 0, 0, 0, 0)]));
        assert_eq!(
            refused(&[i(0x18, 0, 0, 0, 0), i(0, 1, 0, 0, 0), exit()]),
            einval("invalid bpf_ld_imm64 insn")
        );
        assert_eq!(
            refused(&[i(0x18, 0, 0, 1, 0), i(0, 0, 0, 0, 0), exit()]),
            einval("BPF_LD_IMM64 uses reserved fields")
        );
        assert_eq!(
            refused(&[i(0x18, 0, 7, 0, 0), i(0, 0, 0, 0, 0), exit()]),
            einval("unrecognized bpf_ld_imm64 insn")
        );
        assert_eq!(
            refused(&[
                mov(0, 0),
                i(0x15, 0, 0, 1, 0),
                i(0x18, 0, 0, 0, 0),
                i(0, 0, 0, 0, 0),
                exit()
            ]),
            einval("jump into the middle of ldimm64 insn 2")
        );
        assert_eq!(
            refused(&[mov(0, 0), i(0x95, 0, 2, 0, 0)]),
            einval("BPF_EXIT uses reserved fields")
        );
        assert_eq!(refused(&[mov(11, 0), exit()]), einval("R11 is invalid"));
        assert_eq!(
            refused(&[mov(0, 0), i(0x37, 0, 0, 0, 0), exit()]),
            einval("div by zero")
        );
        assert_eq!(
            refused(&[mov(0, 0), i(0x67, 0, 0, 0, 64), exit()]),
            einval("invalid shift 64")
        );
        assert_eq!(
            refused(&[mov(0, 0), i(0x64, 0, 0, 0, 32), exit()]),
            einval("invalid shift 32")
        );
    }

    #[test]
    fn the_frame_pointer_is_read_only() {
        assert_eq!(
            refused(&[mov(10, 0), mov(0, 0), exit()]),
            (EACCES, "frame pointer is read only".into())
        );
        assert_eq!(
            refused(&[i(0x07, 10, 0, 0, -8), mov(0, 0), exit()]),
            (EACCES, "frame pointer is read only".into())
        );
    }

    #[test]
    fn a_pointer_spilled_whole_comes_back() {
        ok(&[stx_dw(10, 10, -8), ldx(0x18, 0, 10, -8), exit()]);
        assert_eq!(
            refused(&[stx_dw(10, 10, -8), ldx(0x00, 0, 10, -8), exit()]),
            (EACCES, "invalid size of register fill".into())
        );
        assert_eq!(
            refused(&[i(0x63, 10, 10, -8, 0), mov(0, 0), exit()]),
            (EACCES, "invalid size of register spill".into())
        );
        // A scalar written over part of it leaves a number.
        ok(&[
            stx_dw(10, 10, -8),
            mov(1, 0),
            i(0x63, 10, 1, -4, 0),
            ldx(0x18, 0, 10, -8),
            i(0x27, 0, 0, 0, 3),
            exit(),
        ]);
        // So does a stack slot never written, for a privileged loader.
        ok(&[ldx(0x18, 0, 10, -512), exit()]);
    }

    /// Whether the verifier knows the value `load` reads into R0 after
    /// `stores` to be `value`: if it does, the read through R0 that a jump
    /// on it skips is never reached.
    fn reads_as(stores: &[Insn], load: Insn, value: i32) -> bool {
        let mut insns = stores.to_vec();
        insns.extend([load, i(0x15, 0, 0, 1, value), ldx(0x18, 1, 0, 0), exit()]);
        match verify(&insns, Options::default()) {
            Ok(_) => true,
            Err(r) if r.line == "R0 invalid mem access 'scalar'" => false,
            Err(r) => panic!("refused: {} ({:?})", r.line, r.errno),
        }
    }

    #[test]
    fn the_stacks_zeros_and_narrow_spills_are_known() {
        const W: u8 = 0x00;
        const H: u8 = 0x08;
        const B: u8 = 0x10;
        const DW: u8 = 0x18;
        let st = |size: u8, off: i16, imm: i32| i(0x62 | size, 10, 0, off, imm);
        // 0x1_0000_0005 in R1.
        let wide = [mov(1, 1), i(0x67, 1, 0, 0, 32), i(0x07, 1, 0, 0, 5)];
        let spilled = [&wide[..], &[stx_dw(10, 1, -8)]].concat();
        // Bytes of 0 that are no spill, and bytes never written.
        assert!(reads_as(&[st(W, -4, 0)], ldx(W, 0, 10, -4), 0));
        assert!(reads_as(&[st(W, -4, 0)], ldx(H, 0, 10, -2), 0));
        assert!(!reads_as(&[st(B, -1, 0)], ldx(H, 0, 10, -2), 0));
        assert!(!reads_as(&[], ldx(W, 0, 10, -4), 0));
        // An 8-byte spill from its start, narrowed by the load.
        assert!(reads_as(&spilled, ldx(W, 0, 10, -8), 5));
        assert!(reads_as(&spilled, ldx(B, 0, 10, -8), 5));
        assert!(!reads_as(&spilled, ldx(W, 0, 10, -4), 0));
        assert!(!reads_as(&spilled, ldx(W, 0, 10, -4), 1));
        // Off its start, a spill is known only as 0.
        assert!(reads_as(&[st(DW, -8, 0)], ldx(W, 0, 10, -4), 0));
        assert!(reads_as(&[st(DW, -8, 0)], ldx(B, 0, 10, -1), 0));
        // A narrower spill, from its start and no wider than itself.
        assert!(reads_as(&[st(W, -8, 7)], ldx(W, 0, 10, -8), 7));
        assert!(reads_as(&[st(W, -8, 7)], ldx(H, 0, 10, -8), 7));
        assert!(!reads_as(&[st(W, -8, 7)], ldx(DW, 0, 10, -8), 7));
        assert!(!reads_as(&[st(W, -8, 7)], ldx(H, 0, 10, -6), 0));
        let w = [mov(1, 0x1234), i(0x63, 10, 1, -8, 0)];
        assert!(reads_as(&w, ldx(B, 0, 10, -8), 0x34));
        // Sign-extended by BPF_MEMSX, zero-extended otherwise.
        assert!(reads_as(&[st(W, -8, -1)], ldx(B, 0, 10, -8), 0xff));
        assert!(reads_as(&[st(W, -8, -1)], i(0x81 | B, 0, 10, -8, 0), -1));
        assert!(reads_as(&[st(W, -8, -1)], i(0x81 | W, 0, 10, -8, 0), -1));
        assert!(!reads_as(&[st(W, -8, -1)], ldx(W, 0, 10, -8), -1));
        // Zeros above a narrower spill of 0, read with it: master knows
        // them as 0 (69fdbe63e169), 7.0 does not. Not over a spill of 1.
        assert!(reads_as(
            &[st(W, -4, 0), st(W, -8, 0)],
            ldx(DW, 0, 10, -8),
            0
        ));
        assert!(!reads_as(
            &[st(W, -4, 0), st(W, -8, 1)],
            ldx(DW, 0, 10, -8),
            0
        ));
        let zero_spill = [st(W, -4, 0), mov(1, 0), i(0x63, 10, 1, -8, 0)];
        assert!(reads_as(&zero_spill, ldx(DW, 0, 10, -8), 0));
        assert!(reads_as(&zero_spill, ldx(H, 0, 10, -6), 0));
        // An atomic's old value is a load of its size.
        let fetch = [&spilled[..], &[mov(2, 0), i(0xc3, 10, 2, -8, 0x01)]].concat();
        assert!(reads_as(&fetch, mov_reg(0, 2), 5));
        // What it writes leaves bytes it does not know.
        let after = [&spilled[..], &[mov(2, 0), i(0xc3, 10, 2, -8, 0x00)]].concat();
        assert!(!reads_as(&after, ldx(W, 0, 10, -8), 5));
    }

    #[test]
    fn the_stack_is_2048_aligned_bytes_below_the_frame() {
        assert_eq!(
            refused(&[mov(0, 0), stx_dw(10, 0, -2056), exit()]),
            (EACCES, "invalid write to stack R10 off=-2056 size=8".into())
        );
        assert_eq!(
            refused(&[ldx(0x18, 0, 10, 0), exit()]),
            (EACCES, "invalid read from stack R10 off=0 size=8".into())
        );
        assert_eq!(
            refused(&[mov(0, 0), stx_dw(10, 0, -4), exit()]),
            (EACCES, "misaligned stack access off 0+-4 size 8".into())
        );
        assert_eq!(
            refused(&[
                mov_reg(1, 10),
                i(0x07, 1, 0, 0, -6),
                ldx(0x00, 0, 1, 0),
                exit()
            ]),
            (EACCES, "misaligned stack access off -6+0 size 4".into())
        );
        // Past the 512 bytes 7.0 has, what was written is read back.
        ok(&[
            mov(2, 7),
            stx_dw(10, 2, -2048),
            ldx(0x18, 3, 10, -2048),
            mov(0, 0),
            i(0x15, 3, 0, 1, 7),
            mov_reg(0, 9),
            exit(),
        ]);
        // A pointer the program moves keeps its offset.
        ok(&[
            mov_reg(1, 10),
            i(0x07, 1, 0, 0, -16),
            mov(2, 7),
            stx_dw(1, 2, 8),
            ldx(0x18, 0, 10, -8),
            exit(),
        ]);
    }

    #[test]
    fn a_known_value_is_in_decimal_where_it_is_small() {
        for (v, text) in [
            (0, "0"),
            (0x7fff, "32767"),
            (0x8000, "0x8000"),
            (0x1_0000, "0x10000"),
            (-1, "-1"),
            (-32768, "-32768"),
            (-32769, "0xffffffffffff7fff"),
        ] {
            assert_eq!(known_value(i64::from(v) as u64), text);
        }
    }

    #[test]
    fn pointer_arithmetic_is_linux_master_s() {
        let eacces = |line: &str| (EACCES, line.to_string());
        assert_eq!(
            refused(&[mov_reg(1, 10), i(0x17, 1, 0, 0, 8), mov(0, 0), exit()]),
            eacces("R1 subtraction from stack pointer prohibited")
        );
        // Any other operation makes a number of the pointer, 64-bit or not,
        // by a number or on one, however great; 7.0 refuses each.
        for op in [
            alu::MUL,
            alu::DIV,
            alu::MOD,
            alu::AND,
            alu::OR,
            alu::XOR,
            alu::LSH,
            alu::RSH,
            alu::ARSH,
        ] {
            for class in [class::ALU, class::ALU64] {
                let by_imm = [mov_reg(2, 10), i(class | op, 2, 0, 0, 3)];
                let by_reg = [mov_reg(2, 10), mov(3, 3), i(class | op | X, 2, 3, 0, 0)];
                let on_number = [mov(2, 3), i(class | op | X, 2, 10, 0, 0)];
                for p in [&by_imm[..], &by_reg, &on_number] {
                    ok(&[p, &[mov_reg(0, 2), exit()]].concat());
                    // It is no address, and nothing is known of it.
                    assert_eq!(
                        refused(&[p, &[ldx(0x10, 0, 2, 0), exit()]].concat()),
                        eacces("R2 invalid mem access 'scalar'")
                    );
                    let equal = [i(0x15, 2, 0, 1, 0), mov_reg(0, 9), mov(0, 0), exit()];
                    assert_eq!(refused(&[p, &equal].concat()), eacces("R9 !read_ok"));
                }
            }
        }
        ok(&[
            mov_reg(1, 10),
            i(0x57, 1, 0, 0, i32::MAX),
            mov(0, 0),
            exit(),
        ]);
        // Two pointers are still refused, and so is a shift past the width.
        assert_eq!(
            refused(&[mov_reg(1, 10), i(0x2f, 1, 10, 0, 0), mov(0, 0), exit()]),
            eacces("R1 pointer *= pointer prohibited")
        );
        assert_eq!(
            refused(&[mov_reg(1, 10), i(0x67, 1, 0, 0, 64), mov(0, 0), exit()]),
            (Errno::EINVAL, "invalid shift 64".into())
        );
        assert_eq!(
            refused(&[mov_reg(1, 10), i(0x04, 1, 0, 0, 2), mov(0, 0), exit()]),
            eacces("R1 32-bit pointer arithmetic prohibited")
        );
        assert_eq!(
            refused(&[mov_reg(1, 10), i(0x0f, 1, 10, 0, 0), mov(0, 0), exit()]),
            eacces("R1 pointer += pointer prohibited")
        );
        assert_eq!(
            refused(&[mov(1, 8), i(0x1f, 1, 10, 0, 0), mov(0, 0), exit()]),
            eacces("R1 tried to subtract pointer from scalar")
        );
        assert_eq!(
            refused(&[mov_reg(1, 10), i(0x07, 1, 0, 0, 1 << 29), mov(0, 0), exit()]),
            (
                Errno::EINVAL,
                "math between fp pointer and 536870912 is not allowed".into()
            )
        );
        // Pointers less pointers, and 32-bit differences, are numbers.
        ok(&[mov_reg(0, 10), i(0x1f, 0, 1, 0, 0), exit()]);
        ok(&[mov_reg(0, 10), i(0x14, 0, 0, 0, 1), exit()]);
        // A known scalar plus the frame pointer is a stack pointer.
        ok(&[
            mov(1, -8),
            i(0x0f, 1, 10, 0, 0),
            mov(0, 0),
            stx_dw(1, 0, 0),
            exit(),
        ]);
    }

    #[test]
    fn a_scalar_is_no_pointer() {
        assert_eq!(
            refused(&[mov(1, 0), ldx(0x18, 0, 1, 0), exit()]),
            (EACCES, "R1 invalid mem access 'scalar'".into())
        );
    }

    #[test]
    fn a_branch_both_operands_know_goes_one_way() {
        // The fall-through would read through a scalar.
        ok(&[mov(0, 0), i(0x15, 0, 0, 1, 0), ldx(0x18, 1, 0, 0), exit()]);
        // Not knowing R0, both ways are walked.
        assert_eq!(
            refused(&[
                ldx(0x18, 0, 10, -8),
                i(0x15, 0, 0, 1, 0),
                ldx(0x18, 1, 0, 0),
                exit()
            ]),
            (EACCES, "R0 invalid mem access 'scalar'".into())
        );
        // A 32-bit jump compares the low halves.
        ok(&[
            i(0x18, 0, 0, 0, 5),
            i(0, 0, 0, 0, 1),
            i(0x16, 0, 0, 1, 5),
            ldx(0x18, 1, 0, 0),
            exit(),
        ]);
    }

    #[test]
    fn known_values_follow_the_operations() {
        // (3 * 4 - 2) << 1 == 20, 32-bit -1 >> 28 == 15.
        ok(&[
            mov(1, 3),
            i(0x27, 1, 0, 0, 4),
            i(0x17, 1, 0, 0, 2),
            i(0x67, 1, 0, 0, 1),
            i(0x55, 1, 0, 2, 20),
            i(0xb4, 2, 0, 0, -1),
            i(0x74, 2, 0, 0, 28),
            i(0x55, 2, 0, 1, 15),
            mov(0, 0),
            exit(),
        ]);
        // 8 / 2 == 4, from the interval as Linux has it, so the read
        // of a scalar is never reached.
        ok(&[
            mov(1, 8),
            i(0x37, 1, 0, 0, 2),
            i(0x15, 1, 0, 1, 4),
            ldx(0x18, 0, 1, 0),
            mov(0, 0),
            exit(),
        ]);
    }

    #[test]
    fn what_is_not_verified_yet_is_refused() {
        let gap = |insns: &[Insn]| {
            let (errno, line) = refused(insns);
            assert_eq!(errno, Errno::EINVAL);
            assert!(line.contains("paludarium: "), "{line}");
        };
        // bpf_perf_event_output, which Linux gives a socket filter.
        gap(&[i(0x85, 0, 0, 0, 25), exit()]);
        // A kfunc.
        gap(&[i(0x85, 0, 2, 0, 1), exit()]);
        // The context's socket.
        gap(&[ldx(0x18, 0, 1, 168), exit()]);
        // A pointer member of a map a map of maps holds.
        let ops = map_member_offset("ops") as i16;
        gap(&[
            lookup(12),
            vec![
                i(0x15, 0, 0, 2, 0),
                ldx(size::DW, 1, 0, ops),
                mov(0, 0),
                exit(),
            ],
        ]
        .concat());
    }

    #[test]
    fn a_map_s_own_struct_is_read_as_the_kernel_s_btf_describes_it() {
        let member = |name: &str| {
            let m = MAP_MEMBERS.iter().find(|m| m.0 == name).expect(name);
            (m.1 as i16, m.2)
        };
        let width = |bytes: u32| match bytes {
            1 => size::B,
            2 => size::H,
            4 => size::W,
            _ => size::DW,
        };
        let through = |fd: i32, then: &[Insn]| [ld_map(1, fd).as_slice(), then].concat();
        let read = |fd: i32, w: u8, off: i16| through(fd, &[ldx(w, 0, 1, off), exit()]);
        // Every number whole, read into R0 as one the verifier does not
        // know, narrowed to its width; the SHA-256 and the name byte by
        // byte or 8 at once.
        for m in MAP_MEMBERS.iter().filter(|m| !m.3 && m.2 <= 8) {
            ok(&read(3, width(m.2), m.1 as i16));
        }
        ok(&read(3, size::B, 0));
        ok(&read(3, size::DW, 24));
        let (name, _) = member("name");
        ok(&read(4, size::DW, name + 8));
        // The map a map of maps holds is read as its inner map's struct.
        let (max_entries, _) = member("max_entries");
        ok(&[
            lookup(12),
            vec![i(0x15, 0, 0, 1, 0), ldx(size::W, 0, 0, max_entries), exit()],
        ]
        .concat());
        // A number read past its end, and a pointer read in part.
        assert_eq!(
            refused(&read(3, size::W, 30)),
            (
                EACCES,
                "access beyond the end of member sha (mend:32) in struct bpf_map with off 30 \
                 size 4"
                    .into()
            )
        );
        assert_eq!(
            refused(&read(3, size::DW, name + 12)),
            (
                EACCES,
                format!(
                    "access beyond the end of member name (mend:{}) in struct bpf_map with off \
                     {} size 8",
                    name + 16,
                    name + 12
                )
            )
        );
        let (ops, _) = member("ops");
        assert_eq!(
            refused(&read(3, size::W, ops)),
            (
                EACCES,
                format!(
                    "cannot access ptr member ops with moff {ops} in struct bpf_map with off \
                     {ops} size 4"
                )
            )
        );
        assert_eq!(
            refused(&read(3, size::W, ops + 4)),
            (
                EACCES,
                format!(
                    "cannot access ptr member ops with moff {ops} in struct bpf_map with off {} \
                     size 4",
                    ops + 4
                )
            )
        );
        // The layout, which Linux master gives: every member right after the
        // one before it, and its end where the name ends.
        for pair in MAP_MEMBERS.windows(2) {
            let (a, b) = (&pair[0], &pair[1]);
            assert!(a.1 + a.2 == b.1 && b.1 % b.2.min(8) == 0, "{} {}", a.0, b.0);
        }
        let last = &MAP_MEMBERS[MAP_MEMBERS.len() - 1];
        assert_eq!((last.1 + last.2) as usize, MAP_MEMBERS_END);
        assert_eq!((member("ops").0, member("name").0), (32, 128));
        // A pointer read whole, and what comes after the name.
        let (errno, line) = refused(&read(3, size::DW, ops));
        assert_eq!(errno, Errno::EINVAL);
        assert!(line.contains("pointer members of struct bpf_map"), "{line}");
        let (errno, line) = refused(&read(3, size::DW, name + 16));
        assert_eq!(errno, Errno::EINVAL);
        assert!(line.contains("past its name"), "{line}");
        // Below the struct, by each type's struct name.
        for (fd, name) in [
            (3, "bpf_array"),
            (4, "bpf_htab"),
            (6, "bpf_queue_stack"),
            (8, "bpf_bloom_filter"),
            (12, "bpf_array"),
            (13, "bpf_htab"),
        ] {
            assert_eq!(
                refused(&read(fd, size::DW, -8)),
                (
                    EACCES,
                    format!("R1 is {name} invalid negative access: off=-8")
                )
            );
            // A store, after the offset's sign.
            assert_eq!(
                refused(&through(fd, &[i(0x7a, 1, 0, 0, 0), mov(0, 0), exit()])),
                (EACCES, format!("only read from {name} is supported"))
            );
            assert_eq!(
                refused(&through(fd, &[i(0x7a, 1, 0, -8, 0), mov(0, 0), exit()])),
                (
                    EACCES,
                    format!("R1 is {name} invalid negative access: off=-8")
                )
            );
        }
        // An atomic operation reads, then is refused as a store, even of a
        // pointer it reads whole; what the read refuses comes first.
        let atomic = |off: i16| through(3, &[mov(2, 1), i(0xdb, 1, 2, off, 0), mov(0, 0), exit()]);
        for off in [0, ops] {
            assert_eq!(
                refused(&atomic(off)),
                (EACCES, "only read from bpf_array is supported".into())
            );
        }
        let atomic_w = through(3, &[mov(2, 1), i(0xc3, 1, 2, ops, 0), mov(0, 0), exit()]);
        assert_eq!(
            refused(&atomic_w),
            (
                EACCES,
                format!(
                    "cannot access ptr member ops with moff {ops} in struct bpf_map with off \
                     {ops} size 4"
                )
            )
        );
        // An atomic operation's alignment is strict, and a read's with
        // BPF_F_STRICT_ALIGNMENT.
        assert_eq!(
            refused(&atomic(4)),
            (EACCES, "misaligned access off 0+4 size 8".into())
        );
        let strict = Options {
            strict_alignment: true,
            ..Options::default()
        };
        let r = verify(&read(3, size::W, 2), strict).expect_err("accepted");
        assert_eq!(
            (r.errno, r.line.as_str()),
            (EACCES, "misaligned access off 0+2 size 4")
        );
        assert!(verify(&read(3, size::B, 3), strict).is_ok());
    }

    #[test]
    fn a_map_of_maps_lookup_gives_a_map_of_its_inner_map_s_shape() {
        let eacces = |line: &str| (EACCES, line.to_string());
        // `then` after a lookup in the map of maps `fd` and its null
        // check, with R1 the map it gave and R2 fp-16, where 8 bytes of 0
        // are: a 4-byte spill of 0, which an array's key may be, over a
        // store of 0.
        let inner = |fd: i32, then: &[Insn]| {
            let mut p = vec![i(0x62, 10, 0, -12, 0), i(0x62, 10, 0, -16, 0)];
            p.extend(lookup(fd));
            p.extend([
                i(0x15, 0, 0, then.len() as i16 + 3, 0),
                mov_reg(1, 0),
                mov_reg(2, 10),
            ]);
            p.extend_from_slice(&[&[i(0x07, 2, 0, 0, -16)], then].concat());
            p.extend([mov(0, 0), exit()]);
            p
        };
        // An array's lookup of a key in range gives its value, as the
        // array of maps holds arrays of four 8-byte values.
        let array = inner(12, &[call(1), ldx(size::DW, 0, 0, 0)]);
        let v = verify(&array, Options::default()).unwrap();
        // array_of_map_gen_lookup with the index mask (11 for the call),
        // and array_map_gen_lookup without (7).
        assert_eq!(v.len, array.len() + 10 + 6);
        // A hash's may be null, and the hash of maps holds read-only ones.
        assert_eq!(
            refused(&inner(13, &[call(1), ldx(size::DW, 0, 0, 0)])),
            eacces("R0 invalid mem access 'map_value_or_null'")
        );
        ok(&inner(13, &[call(1)]));
        assert_eq!(
            refused(&inner(13, &[mov_reg(3, 2), mov(4, 0), call(2)])),
            eacces("write into map forbidden")
        );
        // Before its null check, the result is no map, nor moved.
        let unchecked = |then: &[Insn]| [lookup(12), then.to_vec(), vec![exit()]].concat();
        assert_eq!(
            refused(&unchecked(&[ldx(size::W, 0, 0, 0)])),
            eacces("R0 invalid mem access 'map_ptr_or_null'")
        );
        assert_eq!(
            refused(&unchecked(&[i(0x07, 0, 0, 0, 8)])),
            eacces("R0 pointer arithmetic on map_ptr_or_null prohibited, null-check it first")
        );
        assert_eq!(
            refused(&unchecked(&[
                mov_reg(1, 0),
                mov_reg(2, 10),
                i(0x07, 2, 0, 0, -4),
                call(1)
            ])),
            eacces("Possibly NULL pointer passed to trusted R1")
        );
        // After it, the map is no number.
        assert_eq!(
            refused(&inner(12, &[i(0x07, 1, 0, 0, 8)])),
            eacces("R1 pointer arithmetic on map_ptr prohibited")
        );
        // What each operation makes of either, 64-bit or not. Only a 32-bit
        // difference is a number, and only the map plus 0 is still the map.
        let wide = "32-bit pointer arithmetic prohibited";
        let null = "pointer arithmetic on map_ptr_or_null prohibited, null-check it first";
        let map = "pointer arithmetic on map_ptr prohibited";
        let on = |r: i32, line: &str| eacces(&format!("R{r} {line}"));
        for imm in [0, 3] {
            for op in [alu::ADD, alu::SUB, alu::MUL, alu::AND, alu::XOR, alu::LSH] {
                for class in [class::ALU, class::ALU64] {
                    let insn = |r: u8| [i(class | op, r, 0, 0, imm)];
                    let (or_null, checked) = (unchecked(&insn(0)), inner(12, &insn(1)));
                    match (op, class) {
                        (alu::ADD, class::ALU) => {
                            assert_eq!(refused(&or_null), on(0, wide));
                            assert_eq!(refused(&checked), on(1, wide));
                        }
                        (alu::SUB, class::ALU) => {
                            ok(&or_null);
                            ok(&checked);
                        }
                        _ => {
                            assert_eq!(refused(&or_null), on(0, null));
                            if op == alu::ADD && imm == 0 {
                                ok(&checked);
                            } else {
                                assert_eq!(refused(&checked), on(1, map));
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_queue_s_a_stack_s_and_a_bloom_filter_s_helpers_are_checked() {
        // `then` after the helper `id` of the map `fd` with R2 = fp + `at`
        // (and R3 = 0), after `before`.
        let helper = |before: &[Insn], fd: i32, id: i32, at: i32, then: &[Insn]| {
            let mut p = before.to_vec();
            p.extend(ld_map(1, fd));
            p.extend([mov_reg(2, 10), i(0x07, 2, 0, 0, at), mov(3, 0), call(id)]);
            p.extend_from_slice(then);
            p
        };
        let done = [mov(0, 0), exit()];
        let value = [stx_dw(10, 10, -8)];
        let einval = |line: &str| (Errno::EINVAL, line.to_string());
        let eacces = |line: &str| (EACCES, line.to_string());
        // Push reads the value; pop and peek write it, so a value never
        // written may be given, and the bytes are the program's after.
        ok(&helper(&value, 6, 87, -8, &done));
        ok(&helper(&[], 6, 88, -8, &[ldx(size::DW, 0, 10, -8), exit()]));
        ok(&helper(&[], 6, 89, -8, &done));
        ok(&helper(&[i(0x62, 10, 0, -4, 0)], 8, 87, -4, &done));
        ok(&helper(&[], 8, 89, -4, &done));
        // A spilled pointer the helper writes over is a scalar.
        assert_eq!(
            refused(&helper(
                &[stx_dw(10, 1, -8)],
                6,
                88,
                -8,
                &[ldx(size::DW, 1, 10, -8), ldx(size::W, 0, 1, 0), exit()]
            )),
            eacces("R1 invalid mem access 'scalar'")
        );
        // The value must fit in the stack.
        assert_eq!(
            refused(&helper(&[], 6, 88, -4, &done)),
            einval("invalid write to stack R2 off=-4 size=8")
        );
        // check_map_func_compatibility, after the arguments.
        assert_eq!(
            refused(&helper(&[], 8, 88, -4, &done)),
            einval("cannot pass map_type 30 into func bpf_map_pop_elem#88")
        );
        assert_eq!(
            refused(&helper(&value, 4, 87, -8, &done)),
            einval("cannot pass map_type 1 into func bpf_map_push_elem#87")
        );
        assert_eq!(
            refused(&helper(&[], 3, 89, -8, &done)),
            einval("cannot pass map_type 2 into func bpf_map_peek_elem#89")
        );
        // A map of maps' update, and a queue's or a bloom filter's key,
        // which has no bytes.
        let mut update = vec![i(0x62, 10, 0, -4, 0), i(0x62, 10, 0, -8, 0)];
        update.extend(ld_map(1, 12));
        update.extend([
            mov_reg(2, 10),
            i(0x07, 2, 0, 0, -4),
            mov_reg(3, 10),
            i(0x07, 3, 0, 0, -8),
            mov(4, 0),
            call(2),
            exit(),
        ]);
        assert_eq!(
            refused(&update),
            einval("cannot pass map_type 12 into func bpf_map_update_elem#2")
        );
        for fd in [6, 8] {
            assert_eq!(
                refused(&[lookup(fd), vec![exit()]].concat()),
                eacces("invalid zero-sized read")
            );
        }
    }

    #[test]
    fn a_sleepable_socket_filter_is_refused() {
        let options = Options {
            sleepable: true,
            ..Options::default()
        };
        let r = verify(&[mov(0, 0), exit()], options).expect_err("accepted");
        assert_eq!(r.errno, Errno::EINVAL);
        assert!(r.line.ends_with("cannot be sleepable"));
    }

    #[test]
    fn the_walk_stops_at_the_pending_branch_limit() {
        // Each unknown jump leaves its target to walk later: `r0 & r0`,
        // which teaches nothing of R0, where `r0 == 0` would leave R0 not
        // 0 on the path that goes on, deciding every later one.
        let mut insns = vec![ldx(0x18, 0, 10, -8)];
        for _ in 0..=COMPLEXITY_LIMIT_JMP_SEQ {
            insns.push(i(0x4d, 0, 0, 0, 0));
        }
        insns.push(exit());
        let r = verify(&insns, Options::default()).expect_err("accepted");
        assert_eq!(r.errno, E2BIG);
        assert_eq!(r.line, "The sequence of 8193 jumps is too complex.");
    }

    /// A program whose paths fork, every jump walked both ways:
    /// - `r2 = skb->len`, a value the verifier does not know;
    /// - `forks` times `if r2 & r2 goto +1`, over `r3 = 1` when `meet`
    ///   (R3 is 1 already, so both ways meet in one state), or else over
    ///   `r0 |= 1` after `r0 <<= 1` (R0 is then different on each path,
    ///   so no two meet);
    /// - a call of a function, placed after the main program's `exit`,
    ///   that forks `inner` more times the same way (`meet` applies to it
    ///   too). Each path of the caller walks all of the function's paths.
    ///
    /// A jump of a register with itself teaches neither Linux nor this
    /// verifier anything of it, so each fork stays undecided and the paths
    /// that meet are in one state; `if r2 & 1` would leave bit 0 known on
    /// each path, deciding every later one.
    fn forks(forks: usize, inner: usize, meet: bool) -> Vec<Insn> {
        let fork = |p: &mut Vec<Insn>, n: usize| {
            for _ in 0..n {
                if !meet {
                    p.push(i(0x67, 0, 0, 0, 1));
                }
                p.push(i(0x4d, 2, 2, 1, 0));
                p.push(if meet { mov(3, 1) } else { i(0x47, 0, 0, 0, 1) });
            }
        };
        let mut p = vec![mov(0, 0), mov(3, 1), ldx(0x61, 2, 1, 0)];
        fork(&mut p, forks);
        // The call of the function after the main program's exit.
        p.extend([i(0x85, 0, 1, 0, 1), exit()]);
        p.extend([mov(0, 0), mov(3, 1)]);
        fork(&mut p, inner);
        p.push(exit());
        p
    }

    /// How many instructions the walk counts of programs whose paths fork,
    /// and where it stops, whether or not the paths meet again in a state
    /// one of them was in: `processed`, fdinfo's `verified_insns`, and the
    /// limit's line.
    #[test]
    fn forking_paths_are_counted_as_pinned() {
        let got: Vec<_> = [
            (4, 2, false),
            (4, 2, true),
            (12, 3, false),
            (12, 3, true),
            (14, 0, true),
            (16, 0, true),
            (16, 0, false),
            (17, 0, true),
            (20, 2, true),
            (20, 2, false),
        ]
        .into_iter()
        .map(
            |(n, inner, meet)| match verify(&forks(n, inner, meet), Options::default()) {
                Ok(v) => format!("{n} {inner} {meet}: ok {}", v.processed),
                Err(r) => format!("{n} {inner} {meet}: {:?} {}", r.errno, r.line),
            },
        )
        .collect();
        assert_eq!(
            got,
            [
                "4 2 false: ok 368",
                "4 2 true: ok 305",
                "12 3 false: ok 176128",
                "12 3 true: ok 143361",
                "14 0 true: ok 114689",
                "16 0 true: ok 458753",
                "16 0 false: ok 524288",
                "17 0 true: ok 917505",
                "20 2 true: Errno(7) BPF program is too large. Processed 1000001 insn",
                "20 2 false: Errno(7) BPF program is too large. Processed 1000001 insn",
            ]
        );
    }

    /// Paths that meet again in a state walked from before are counted,
    /// not walked again; those that do not are all walked.
    #[test]
    fn a_state_walked_from_before_is_not_walked_again() {
        let ok = |n, inner, meet| verify(&forks(n, inner, meet), Options::default()).unwrap();
        let apart = ok(16, 0, false);
        assert_eq!(apart.processed, 524_288);
        assert_eq!(apart.walked, apart.processed);
        let met = ok(17, 0, true);
        assert_eq!(met.processed, 917_505);
        assert!(met.walked < 200, "{}", met.walked);
        let called = ok(12, 3, true);
        assert_eq!(called.processed, 143_361);
        assert!(called.walked < 200, "{}", called.walked);
    }

    /// Each function's share of what was processed, walked or counted: the
    /// main program's whole is all of it, its own and the function's add
    /// up to all of it, and the function, which calls none, has as much
    /// in its whole as of its own.
    #[test]
    fn each_function_s_share_adds_up_to_what_was_processed() {
        for (n, inner, meet) in [(4, 2, false), (4, 2, true), (12, 3, true), (16, 0, false)] {
            let v = verify(&forks(n, inner, meet), Options::default()).unwrap();
            let [main, called] = &v.functions[..] else {
                panic!("{:?}", v.functions)
            };
            assert_eq!(main.total, v.processed, "{n} {inner} {meet}");
            assert_eq!(main.own + called.own, v.processed, "{n} {inner} {meet}");
            assert_eq!(called.total, called.own, "{n} {inner} {meet}");
            assert!(called.own > 0, "{n} {inner} {meet}");
        }
    }

    /// `r = map fd`, two instructions.
    fn ld_map(dst: u8, fd: i32) -> [Insn; 2] {
        [i(0x18, dst, 1, 0, fd), i(0, 0, 0, 0, 0)]
    }
    fn call(id: i32) -> Insn {
        i(0x85, 0, 0, 0, id)
    }
    /// A lookup of the key 0 at fp-4 in the map of `fd`, leaving R0.
    fn lookup(fd: i32) -> Vec<Insn> {
        let mut v = vec![i(0x62, 10, 0, -4, 0)];
        v.extend(ld_map(1, fd));
        v.extend([mov_reg(2, 10), i(0x07, 2, 0, 0, -4), call(1)]);
        v
    }
    /// A lookup of the key `stores` leave at `at`.
    fn lookup_at(fd: i32, stores: &[Insn], at: i32) -> Vec<Insn> {
        let mut v = stores.to_vec();
        v.extend(ld_map(1, fd));
        v.extend([mov_reg(2, 10), i(0x07, 2, 0, 0, at), call(1)]);
        v
    }
    /// A lookup of a key of 1 stored where the verifier does not know it
    /// (`STACK_MISC`), so its result may be null even in an array.
    fn unknown_key(fd: i32) -> Vec<Insn> {
        lookup_at(fd, &[i(0x62, 10, 0, -4, 1)], -4)
    }

    /// A register that only a function before the one called reads is still
    /// a copy when a jump tells its number.
    #[test]
    fn a_copy_a_function_before_the_one_called_reads_is_told() {
        ok(&[
            call(7),
            i(0xbc, 6, 0, 0, 0),
            mov_reg(3, 6),
            i(0x55, 6, 0, 1, 0),
            i(0x85, 0, 1, 0, 6),
            mov(0, 0),
            exit(),
            // Reads R9, which nothing wrote, unless R3 is known to be 0.
            i(0x15, 3, 0, 1, 0),
            mov_reg(0, 9),
            mov(0, 0),
            exit(),
            i(0x85, 0, 1, 0, -5),
            exit(),
        ]);
    }

    /// Where ways may meet, a number in a slot is forgotten if nothing reads
    /// its low 4 bytes, unless it is known to be 0, and is one of 4 bytes if
    /// nothing reads the high ones. What each gives is master's.
    #[test]
    fn a_half_of_a_slot_nothing_reads_is_forgotten() {
        const ARRAY: i32 = 3;
        let rows: [(&str, Option<&str>, Vec<Insn>); 18] = [
            (
                "all of a 0, a key in its low half",
                Some("R0 invalid mem access 'map_value_or_null'"),
                vec![
                    mov(6, 0),
                    i(0x7b, 10, 6, -8, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0x00, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -8),
                    call(1),
                    i(0x61, 0, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "the same, once ways meet",
                None,
                vec![
                    mov(6, 0),
                    i(0x7b, 10, 6, -8, 0),
                    call(7),
                    i(0x15, 0, 0, 1, 1),
                    mov(3, 1),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0x00, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -8),
                    call(1),
                    i(0x61, 0, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "the same of an immediate",
                None,
                vec![
                    i(0x7a, 10, 0, -8, 0),
                    call(7),
                    i(0x15, 0, 0, 1, 1),
                    mov(3, 1),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0x00, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -8),
                    call(1),
                    i(0x61, 0, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "all of a 0, a key in its high half, once ways meet",
                None,
                vec![
                    mov(6, 0),
                    i(0x7b, 10, 6, -8, 0),
                    call(7),
                    i(0x15, 0, 0, 1, 1),
                    mov(3, 1),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0x00, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -4),
                    call(1),
                    i(0x61, 0, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "all of 1 << 32, a key in its low half, once ways meet",
                Some("R0 invalid mem access 'map_value_or_null'"),
                vec![
                    mov(6, 1),
                    i(0x67, 6, 0, 0, 32),
                    i(0x7b, 10, 6, -8, 0),
                    call(7),
                    i(0x15, 0, 0, 1, 1),
                    mov(3, 1),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0x00, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -8),
                    call(1),
                    i(0x61, 0, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "all of a number told to be 0, a key in its low half",
                None,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    i(0x7b, 10, 6, -8, 0),
                    i(0x55, 6, 0, 6, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0x00, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -8),
                    call(1),
                    i(0x61, 0, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "the same, a key in its high half",
                Some("R0 invalid mem access 'map_value_or_null'"),
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    i(0x7b, 10, 6, -8, 0),
                    i(0x55, 6, 0, 6, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0x00, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -4),
                    call(1),
                    i(0x61, 0, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "the same, its high half read",
                Some("R9 !read_ok"),
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    i(0x7b, 10, 6, -8, 0),
                    i(0x55, 6, 0, 3, 0),
                    i(0x61, 1, 10, -4, 0),
                    i(0x15, 1, 0, 1, 0),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "all of a number of 64 bits told to be 0, a key in its low half",
                None,
                vec![
                    call(5),
                    mov_reg(6, 0),
                    i(0x7b, 10, 6, -8, 0),
                    i(0x55, 6, 0, 6, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0x00, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -8),
                    call(1),
                    i(0x61, 0, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "the same, its high half read",
                Some("R9 !read_ok"),
                vec![
                    call(5),
                    mov_reg(6, 0),
                    i(0x7b, 10, 6, -8, 0),
                    i(0x55, 6, 0, 3, 0),
                    i(0x61, 1, 10, -4, 0),
                    i(0x15, 1, 0, 1, 0),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "the high half of a pointer read, once ways meet",
                Some("invalid size of register fill"),
                vec![
                    i(0x7b, 10, 10, -8, 0),
                    call(7),
                    i(0x15, 0, 0, 1, 1),
                    mov(3, 1),
                    i(0x61, 3, 10, -4, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "a key in a caller's low half, where ways meet",
                None,
                vec![
                    mov(6, 0),
                    i(0x7b, 10, 6, -8, 0),
                    mov_reg(1, 10),
                    i(0x07, 1, 0, 0, -8),
                    i(0x85, 0, 1, 0, 2),
                    mov(0, 0),
                    exit(),
                    mov_reg(6, 1),
                    call(7),
                    i(0x15, 0, 0, 1, 1),
                    mov(3, 1),
                    mov_reg(2, 6),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0x00, 0, 0, 0, 0),
                    call(1),
                    i(0x61, 0, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "the same, its high half read after the return",
                Some("R0 invalid mem access 'map_value_or_null'"),
                vec![
                    mov(6, 0),
                    i(0x7b, 10, 6, -8, 0),
                    mov_reg(1, 10),
                    i(0x07, 1, 0, 0, -8),
                    i(0x85, 0, 1, 0, 3),
                    i(0x61, 3, 10, -4, 0),
                    mov(0, 0),
                    exit(),
                    mov_reg(6, 1),
                    call(7),
                    i(0x15, 0, 0, 1, 1),
                    mov(3, 1),
                    mov_reg(2, 6),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0x00, 0, 0, 0, 0),
                    call(1),
                    i(0x61, 0, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "a number of 64 bits, its low half read back",
                Some("R9 !read_ok"),
                vec![
                    call(5),
                    mov_reg(6, 0),
                    i(0x7b, 10, 6, -8, 0),
                    call(7),
                    i(0x15, 0, 0, 1, 1),
                    mov(3, 1),
                    i(0x61, 1, 10, -8, 0),
                    i(0x55, 1, 0, 2, 0),
                    i(0x15, 6, 0, 1, 0),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "four copies told to be 0 and read, not read again, then two numbers told alike",
                None,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    i(0x7b, 10, 6, -8, 0),
                    i(0x7b, 10, 6, -16, 0),
                    i(0x7b, 10, 6, -24, 0),
                    i(0x7b, 10, 6, -32, 0),
                    i(0x15, 6, 0, 2, 0),
                    mov(0, 0),
                    exit(),
                    i(0x61, 5, 10, -8, 0),
                    i(0x61, 5, 10, -16, 0),
                    i(0x61, 5, 10, -24, 0),
                    i(0x61, 5, 10, -32, 0),
                    call(7),
                    i(0xbc, 7, 0, 0, 0),
                    mov_reg(8, 7),
                    i(0x1d, 7, 6, 2, 0),
                    mov(0, 0),
                    exit(),
                    i(0x15, 8, 0, 1, 0),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "the same, their high halves read after",
                Some("R9 !read_ok"),
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    i(0x7b, 10, 6, -8, 0),
                    i(0x7b, 10, 6, -16, 0),
                    i(0x7b, 10, 6, -24, 0),
                    i(0x7b, 10, 6, -32, 0),
                    i(0x15, 6, 0, 2, 0),
                    mov(0, 0),
                    exit(),
                    i(0x61, 5, 10, -8, 0),
                    i(0x61, 5, 10, -16, 0),
                    i(0x61, 5, 10, -24, 0),
                    i(0x61, 5, 10, -32, 0),
                    call(7),
                    i(0xbc, 7, 0, 0, 0),
                    mov_reg(8, 7),
                    i(0x1d, 7, 6, 2, 0),
                    mov(0, 0),
                    exit(),
                    i(0x15, 8, 0, 1, 0),
                    mov_reg(3, 9),
                    i(0x61, 5, 10, -4, 0),
                    i(0x61, 5, 10, -12, 0),
                    i(0x61, 5, 10, -20, 0),
                    i(0x61, 5, 10, -28, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "the same, of 4 bytes each",
                Some("R9 !read_ok"),
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    i(0x63, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x63, 10, 6, -24, 0),
                    i(0x63, 10, 6, -32, 0),
                    i(0x15, 6, 0, 2, 0),
                    mov(0, 0),
                    exit(),
                    i(0x61, 5, 10, -8, 0),
                    i(0x61, 5, 10, -16, 0),
                    i(0x61, 5, 10, -24, 0),
                    i(0x61, 5, 10, -32, 0),
                    call(7),
                    i(0xbc, 7, 0, 0, 0),
                    mov_reg(8, 7),
                    i(0x1d, 7, 6, 2, 0),
                    mov(0, 0),
                    exit(),
                    i(0x15, 8, 0, 1, 0),
                    mov_reg(3, 9),
                    i(0x61, 5, 10, -4, 0),
                    i(0x61, 5, 10, -12, 0),
                    i(0x61, 5, 10, -20, 0),
                    i(0x61, 5, 10, -28, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "the same of 5, 8 bytes each",
                None,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    i(0x7b, 10, 6, -8, 0),
                    i(0x7b, 10, 6, -16, 0),
                    i(0x7b, 10, 6, -24, 0),
                    i(0x7b, 10, 6, -32, 0),
                    i(0x15, 6, 0, 2, 5),
                    mov(0, 0),
                    exit(),
                    i(0x61, 5, 10, -8, 0),
                    i(0x61, 5, 10, -16, 0),
                    i(0x61, 5, 10, -24, 0),
                    i(0x61, 5, 10, -32, 0),
                    call(7),
                    i(0xbc, 7, 0, 0, 0),
                    mov_reg(8, 7),
                    i(0x1d, 7, 6, 2, 0),
                    mov(0, 0),
                    exit(),
                    i(0x15, 8, 0, 1, 5),
                    mov_reg(3, 9),
                    i(0x61, 5, 10, -4, 0),
                    i(0x61, 5, 10, -12, 0),
                    i(0x61, 5, 10, -20, 0),
                    i(0x61, 5, 10, -28, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
        ];
        for (name, line, program) in rows {
            let refused = verify(&program, Options::default()).err();
            assert_eq!(refused.map(|r| r.line).as_deref(), line, "{name}");
        }
    }

    /// What a map's helper is to read of the stack is read: such a slot
    /// is one of the copies a jump tells, whose key is then known, and
    /// counts among the five.
    #[test]
    fn a_slot_a_helper_reads_is_one_of_the_copies_told() {
        const ARRAY: i32 = 3;
        const QUEUE: i32 = 6;
        // With keys of 4 bytes and values of another size.
        const OTHER: i32 = 14;
        // With keys of 16.
        const WIDE: i32 = 15;
        let rows = [
            (
                "a key in the slot of the fifth copy",
                true,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x63, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 7, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -8),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    ldx(0x00, 3, 10, -16),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "a key in the slot of a sixth, nothing reads the fifth's",
                true,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x63, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 6, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -16),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "a key in the slot of a sixth, the fifth's a key looked up",
                false,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x63, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 11, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -8),
                    call(1),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -16),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "a key in the slot of a sixth, the fifth's a key deleted",
                false,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x63, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 11, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -8),
                    call(3),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -16),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "a key in the slot of a sixth, the fifth's a key updated",
                false,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x63, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 15, 0),
                    i(0x7a, 10, 0, -24, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -8),
                    mov_reg(3, 10),
                    i(0x07, 3, 0, 0, -24),
                    mov(4, 0),
                    call(2),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -16),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "a key in the slot of a sixth, the fifth's a value put in",
                false,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x7b, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 15, 0),
                    i(0x7a, 10, 0, -24, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -24),
                    mov_reg(3, 10),
                    i(0x07, 3, 0, 0, -8),
                    mov(4, 0),
                    call(2),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -16),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "a key in the slot of a sixth, the fifth's a value pushed",
                false,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x7b, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 12, 0),
                    i(0x18, 1, 1, 0, QUEUE),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -8),
                    mov(3, 0),
                    call(87),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -16),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "a key in the slot of a sixth, looked up in a function",
                true,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x63, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 5, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -16),
                    i(0x85, 0, 1, 0, 5),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "the same, the fifth read after",
                false,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x63, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 6, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -16),
                    i(0x85, 0, 1, 0, 6),
                    ldx(0x00, 3, 10, -8),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "a key in the slot of a sixth, the map from a slot",
                true,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    i(0x7b, 10, 1, -24, 0),
                    i(0x63, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 5, 0),
                    ldx(0x18, 1, 10, -24),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -16),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "the same, in a function given the slot",
                true,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    i(0x7b, 10, 1, -24, 0),
                    i(0x63, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 2, 0),
                    mov_reg(1, 10),
                    i(0x85, 0, 1, 0, 5),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                    mov_reg(2, 1),
                    i(0x07, 2, 0, 0, -16),
                    ldx(0x18, 1, 1, -24),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "a key in the slot of a sixth, for either of two maps",
                true,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x63, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 11, 0),
                    call(7),
                    i(0x15, 0, 0, 3, 1),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    i(5, 0, 0, 2, 0),
                    i(0x18, 1, 1, 0, OTHER),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -16),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "a key in the slot of a sixth, the map from a slot a function put it in",
                true,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x63, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 10, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -24),
                    i(0x85, 0, 1, 0, 10),
                    ldx(0x18, 1, 10, -24),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -16),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                    i(0x7b, 2, 1, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
            (
                "a key in the slot of a sixth, the fifth's a wider key, of a map a function's function put in a slot",
                false,
                vec![
                    call(7),
                    i(0xbc, 6, 0, 0, 0),
                    mov_reg(7, 6),
                    mov_reg(8, 6),
                    mov_reg(9, 6),
                    i(0x7a, 10, 0, -8, 0),
                    i(0x7a, 10, 0, -16, 0),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    i(0x7b, 10, 1, -24, 0),
                    i(0x63, 10, 6, -8, 0),
                    i(0x63, 10, 6, -16, 0),
                    i(0x55, 6, 0, 13, 0),
                    mov_reg(1, 10),
                    i(0x07, 1, 0, 0, -24),
                    i(0x85, 0, 1, 0, 15),
                    ldx(0x18, 1, 10, -24),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -16),
                    call(1),
                    i(0x18, 1, 1, 0, ARRAY),
                    i(0, 0, 0, 0, 0),
                    mov_reg(2, 10),
                    i(0x07, 2, 0, 0, -16),
                    call(1),
                    ldx(0x00, 0, 0, 0),
                    mov_reg(3, 7),
                    mov_reg(3, 8),
                    mov_reg(3, 9),
                    mov(0, 0),
                    exit(),
                    i(0x85, 0, 1, 0, 2),
                    mov(0, 0),
                    exit(),
                    i(0x18, 2, 1, 0, WIDE),
                    i(0, 0, 0, 0, 0),
                    i(0x7b, 1, 2, 0, 0),
                    mov(0, 0),
                    exit(),
                ],
            ),
        ];
        for (name, taken, program) in rows {
            let refused = verify(&program, Options::default()).err();
            let line = refused.map(|r| r.line);
            let null = "R0 invalid mem access 'map_value_or_null'";
            assert_eq!(line.as_deref(), (!taken).then_some(null), "{name}");
        }
    }

    #[test]
    fn an_arrays_element_of_a_key_the_stack_holds_is_there() {
        let read = [ldx(0x18, 0, 0, 0), exit()];
        let null = || {
            (
                EACCES,
                "R0 invalid mem access 'map_value_or_null'".to_string(),
            )
        };
        let check = |stores: &[Insn], at: i32, fd: i32| {
            let mut p = lookup_at(fd, stores, at);
            p.extend(read);
            verify(&p, Options::default())
                .map(|_| ())
                .map_err(|r| (r.errno, r.line))
        };
        // A 0 stored off a slot's start is STACK_ZERO, from an immediate or
        // a register.
        assert_eq!(check(&[i(0x62, 10, 0, -4, 0)], -4, 3), Ok(()));
        assert_eq!(check(&[mov(1, 0), i(0x63, 10, 1, -4, 0)], -4, 3), Ok(()));
        // A 32-bit spill at a slot's start, of a key in range or not.
        assert_eq!(check(&[i(0x62, 10, 0, -8, 3)], -8, 10), Ok(()));
        assert_eq!(check(&[i(0x62, 10, 0, -8, 4)], -8, 10), Err(null()));
        assert_eq!(check(&[i(0x62, 10, 0, -8, -1)], -8, 10), Err(null()));
        assert_eq!(check(&[mov(1, 2), i(0x63, 10, 1, -8, 0)], -8, 10), Ok(()));
        // A spill of 8 bytes is not of the key's size from its start, but
        // from the slot's middle it is: the whole register is the key.
        assert_eq!(check(&[i(0x7a, 10, 0, -8, 0)], -8, 10), Err(null()));
        assert_eq!(check(&[i(0x7a, 10, 0, -8, 2)], -4, 10), Ok(()));
        let big = [i(0x18, 1, 0, 0, 0), i(0, 0, 0, 0, 1), stx_dw(10, 1, -8)];
        assert_eq!(check(&big, -4, 10), Err(null()));
        // An unknown value, or one byte of it, and a key past its slot's
        // zeros.
        assert_eq!(check(&[i(0x62, 10, 0, -4, 2)], -4, 10), Err(null()));
        let partly = [i(0x62, 10, 0, -4, 0), i(0x72, 10, 0, -2, 1)];
        assert_eq!(check(&partly, -4, 10), Err(null()));
        let crossing = [i(0x7a, 10, 0, -16, 0), i(0x62, 10, 0, -4, 0)];
        assert_eq!(check(&crossing, -10, 10), Err(null()));
        // A store that is no spill takes the spill's zeros too; a narrower
        // spill keeps the rest's.
        let scrubbed = [
            i(0x62, 10, 0, -4, 0),
            i(0x62, 10, 0, -8, 1),
            i(0x72, 10, 0, -6, 0),
        ];
        assert_eq!(check(&scrubbed, -4, 10), Err(null()));
        let kept = [i(0x62, 10, 0, -4, 0), i(0x72, 10, 0, -8, 1)];
        assert_eq!(check(&kept, -4, 10), Ok(()));
        // Not a hash's, nor an inner map's, whose size is not the arrays'.
        assert_eq!(check(&[i(0x62, 10, 0, -4, 0)], -4, 11), Err(null()));
        let hash = [i(0x7a, 10, 0, -8, 0)];
        assert_eq!(check(&hash, -8, 4), Err(null()));
        // What bpf_skb_load_bytes writes over the key is unknown.
        let mut p = vec![
            mov_reg(6, 1),
            i(0x62, 10, 0, -4, 0),
            mov_reg(1, 6),
            mov(2, 0),
        ];
        p.extend([mov_reg(3, 10), i(0x07, 3, 0, 0, -4), mov(4, 1), call(26)]);
        assert_eq!(check(&p, -4, 10), Err(null()));
        // The key in a caller's frame.
        let mut p = vec![i(0x62, 10, 0, -4, 0), mov_reg(2, 10), i(0x07, 2, 0, 0, -4)];
        p.extend([i(0x85, 0, 1, 0, 1), exit()]);
        p.extend(ld_map(1, 10));
        p.extend([call(1)]);
        p.extend(read);
        ok(&p);
    }

    #[test]
    fn a_pointer_that_cannot_be_null_is_not_0() {
        // The 0 side, past the value, is never walked.
        let past = [ldx(0x18, 0, 0, 8), exit()];
        let mut p = lookup(3);
        p.extend([i(0x15, 0, 0, 2, 0), ldx(0x18, 0, 0, 0), exit()]);
        p.extend(past);
        ok(&p);
        let mut p = lookup(3);
        p.extend([i(0x55, 0, 0, 2, 0)]);
        p.extend(past);
        p.extend([ldx(0x18, 0, 0, 0), exit()]);
        ok(&p);
        // 0 in a register, on either side.
        let mut p = lookup(3);
        p.extend([mov(1, 0), i(0x1d, 1, 0, 2, 0), ldx(0x18, 0, 0, 0), exit()]);
        p.extend(past);
        ok(&p);
        // A map's pointer.
        let mut p = ld_map(1, 3).to_vec();
        p.extend([i(0x15, 1, 0, 1, 0), mov(0, 0), exit()]);
        assert_eq!(ok(&p), 4);
        // Master does not predict a 32-bit comparison.
        let mut p = lookup(3);
        p.extend([i(0x16, 0, 0, 2, 0), ldx(0x18, 0, 0, 0), exit()]);
        p.extend(past);
        assert_eq!(
            refused(&p).1,
            "invalid access to map value, value_size=8 off=8 size=8\nR0 min value is outside of the allowed memory range"
        );
    }

    #[test]
    fn atomics_are_checked_as_check_atomic_does() {
        const W: u8 = 0xc3;
        const DW: u8 = 0xdb;
        let einval = |line: &str| (Errno::EINVAL, line.to_string());
        let eacces = |line: &str| (EACCES, line.to_string());
        // fp-8 = 1; r1 = 1; then `last`, and exit with 0.
        let with = |last: &[Insn]| {
            let mut p = vec![mov(1, 1), stx_dw(10, 1, -8)];
            p.extend_from_slice(last);
            p.extend([mov(0, 0), exit()]);
            p
        };
        for imm in [0x00, 0x01, 0x40, 0x41, 0x50, 0x51, 0xa0, 0xa1, 0xe1] {
            ok(&with(&[i(DW, 10, 1, -8, imm)]));
            ok(&with(&[i(W, 10, 1, -4, imm)]));
        }
        ok(&with(&[mov(0, 1), i(DW, 10, 1, -8, 0xf1)]));
        // The operation, then its size.
        assert_eq!(
            refused(&with(&[i(DW, 10, 1, -8, 0x02)])),
            einval("BPF_ATOMIC uses invalid atomic opcode 02")
        );
        assert_eq!(
            refused(&with(&[i(DW, 10, 1, -8, -1)])),
            einval("BPF_ATOMIC uses invalid atomic opcode ffffffff")
        );
        assert_eq!(
            refused(&with(&[i(0xd3, 10, 1, -8, 0x01)])),
            einval("invalid atomic operand size")
        );
        assert_eq!(
            refused(&with(&[i(0xcb, 10, 1, -8, 0x07)])),
            einval("BPF_ATOMIC uses invalid atomic opcode 07")
        );
        // The source, the destination, and R0 for CMPXCHG must be written.
        assert_eq!(
            refused(&with(&[i(DW, 10, 2, -8, 0)])),
            eacces("R2 !read_ok")
        );
        assert_eq!(refused(&with(&[i(DW, 3, 1, -8, 0)])), eacces("R3 !read_ok"));
        assert_eq!(
            refused(&[mov(1, 1), stx_dw(10, 1, -8), i(DW, 10, 1, -8, 0xf1), exit()]),
            eacces("R0 !read_ok")
        );
        // Not into the context, even into cb[].
        assert_eq!(
            refused(&[mov(2, 1), i(W, 1, 2, 48, 0), mov(0, 0), exit()]),
            eacces("BPF_ATOMIC stores into R1 ctx is not allowed")
        );
        // Aligned on the stack and in a map's value, unasked.
        assert_eq!(
            refused(&with(&[i(DW, 10, 1, -12, 0)])),
            eacces("misaligned stack access off 0+-12 size 8")
        );
        let mut p = lookup(3);
        p.extend([
            i(0x15, 0, 0, 3, 0),
            mov(1, 1),
            i(W, 0, 1, 2, 0x01),
            mov(0, 0),
            exit(),
        ]);
        assert_eq!(
            refused(&p),
            eacces("misaligned value access off 0+2 size 4")
        );
        let mut p = lookup(3);
        p.extend([
            i(0x15, 0, 0, 3, 0),
            mov(1, 1),
            i(W, 0, 1, 4, 0x01),
            mov(0, 0),
            exit(),
        ]);
        ok(&p);
        // A hash's lookup result before its check, which Linux too takes to
        // be null (an array's of a constant key it knows is not).
        let mut p = vec![i(0x7a, 10, 0, -8, 0)];
        p.extend(ld_map(1, 4));
        p.extend([mov_reg(2, 10), i(0x07, 2, 0, 0, -8), call(1)]);
        p.extend([mov(1, 1), i(W, 0, 1, 2, 0), mov(0, 0), exit()]);
        assert_eq!(refused(&p), eacces("misaligned access off 0+2 size 4"));
        // A read-only value is read, then refused the write.
        let mut p = lookup(5);
        p.extend([
            i(0x15, 0, 0, 3, 0),
            mov(1, 1),
            i(DW, 0, 1, 0, 0),
            mov(0, 0),
            exit(),
        ]);
        assert_eq!(
            refused(&p),
            eacces("write into map forbidden, value_size=8 off=0 size=8")
        );
        assert_eq!(
            refused(&with(&[i(DW, 10, 1, 0, 0)])),
            eacces("invalid read from stack R10 off=0 size=8")
        );
        // The old value's register is written before the memory is read:
        // as the destination it is then a scalar Linux knows nothing of,
        // which is not aligned.
        assert_eq!(
            refused(&with(&[i(DW, 10, 10, -8, 0x01)])),
            eacces("frame pointer is read only")
        );
        let unknown = "misaligned access off (0x0; 0xffffffffffffffff)+-8 size 8";
        assert_eq!(
            refused(&with(&[mov_reg(2, 10), i(DW, 2, 2, -8, 0x01)])),
            eacces(unknown)
        );
        assert_eq!(
            refused(&with(&[mov_reg(0, 10), i(DW, 0, 1, -8, 0xf1)])),
            eacces(unknown)
        );
        // It takes what the stack holds, here a pointer, and leaves the
        // slot bytes.
        let p = [
            stx_dw(10, 10, -8),
            mov(1, 0),
            i(DW, 10, 1, -8, 0x01),
            ldx(size::DW, 0, 1, -16),
            ldx(size::DW, 2, 10, -8),
            ldx(size::DW, 0, 2, 0),
            exit(),
        ];
        assert_eq!(refused(&p), eacces("R2 invalid mem access 'scalar'"));
        ok(&p[..4].iter().copied().chain([exit()]).collect::<Vec<_>>());
        assert_eq!(
            refused(&[
                stx_dw(10, 10, -8),
                mov(1, 0),
                i(W, 10, 1, -8, 0x01),
                mov(0, 0),
                exit()
            ]),
            eacces("invalid size of register fill")
        );
        // A pointer may be the source.
        ok(&with(&[i(DW, 10, 10, -8, 0x00)]));
    }

    #[test]
    fn load_acquire_and_store_release_are_checked_as_linux_does() {
        const ACQ: i32 = 0x100;
        const REL: i32 = 0x110;
        let eacces = |line: &str| (EACCES, line.to_string());
        let with = |last: &[Insn]| {
            let mut p = vec![mov(1, 1)];
            p.extend_from_slice(last);
            p.extend([mov(0, 0), exit()]);
            p
        };
        // Every size, on the stack.
        for (code, off) in [(0xd3, -1), (0xcb, -4), (0xc3, -8), (0xdb, -8)] {
            ok(&with(&[i(code, 10, 1, off, REL), i(code, 2, 10, off, ACQ)]));
        }
        // Registers as a load's and a store's.
        assert_eq!(
            refused(&with(&[i(0xdb, 2, 3, -8, ACQ)])),
            eacces("R3 !read_ok")
        );
        assert_eq!(
            refused(&with(&[i(0xdb, 10, 10, -8, ACQ)])),
            eacces("frame pointer is read only")
        );
        assert_eq!(
            refused(&with(&[i(0xdb, 10, 3, -8, REL)])),
            eacces("R3 !read_ok")
        );
        // Always aligned, in a map's value too.
        for imm in [ACQ, REL] {
            let (dst, src) = if imm == ACQ { (1, 0) } else { (0, 1) };
            let mut p = lookup(3);
            p.extend([i(0x15, 0, 0, 3, 0), mov(1, 1), i(0xc3, dst, src, 2, imm)]);
            p.extend([mov(0, 0), exit()]);
            assert_eq!(
                refused(&p),
                eacces("misaligned value access off 0+2 size 4")
            );
        }
        // A read-only value can be loaded from, not stored into.
        let mut p = lookup(5);
        p.extend([i(0x15, 0, 0, 3, 0), mov(1, 1), i(0xdb, 1, 0, 0, ACQ)]);
        p.extend([mov(0, 0), exit()]);
        ok(&p);
        let n = p.len();
        p[n - 3] = i(0xdb, 0, 1, 0, REL);
        assert_eq!(
            refused(&p),
            eacces("write into map forbidden, value_size=8 off=0 size=8")
        );
        // Not through the context: a load is refused before the access,
        // into the register it loads from too, and a store after it.
        for (dst, off) in [(2, 0), (2, 2), (1, 0), (1, 2), (10, 0)] {
            assert_eq!(
                refused(&[i(0xc3, dst, 1, off, ACQ), mov(0, 0), exit()]),
                eacces("BPF_ATOMIC loads from R1 ctx is not allowed")
            );
        }
        assert_eq!(
            refused(&[mov(2, 1), i(0xc3, 1, 2, 48, REL), mov(0, 0), exit()]),
            eacces("BPF_ATOMIC stores into R1 ctx is not allowed")
        );
        assert_eq!(
            refused(&[mov(2, 1), i(0xc3, 1, 2, 0, REL), mov(0, 0), exit()]),
            eacces("invalid bpf_context access off=0 size=4")
        );
        // A pointer stored is loaded back, whole only.
        let p = [
            i(0xdb, 10, 10, -8, REL),
            i(0xdb, 2, 10, -8, ACQ),
            ldx(size::DW, 0, 2, -16),
            exit(),
        ];
        ok(&p);
        assert_eq!(
            refused(&[
                i(0xdb, 10, 10, -8, REL),
                i(0xc3, 2, 10, -8, ACQ),
                mov(0, 0),
                exit()
            ]),
            eacces("invalid size of register fill")
        );
    }

    #[test]
    fn a_lookup_equal_to_a_pointer_that_cannot_be_null_is_not_null() {
        const NULL: &str = "R6 invalid mem access 'map_value_or_null'";
        // R6 the result of a lookup of a key it does not know; `setup`
        // puts the pointer to compare it with in R1, then `cmp` jumps
        // over the read through R6 if they are not equal.
        let program = |setup: &[Insn], cmp: Insn, read: u8| {
            let mut p = unknown_key(3);
            p.push(mov_reg(6, 0));
            p.extend(setup);
            p.extend([cmp, ldx(0x18, 0, read, 0), exit()]);
            p
        };
        let map = ld_map(1, 3);
        // An array's value of a key the stack holds cannot be null.
        let value = [lookup(3), vec![mov_reg(1, 0)]].concat();
        let jne = |dst: u8, src: u8| i(0x5d, dst, src, 1, 0);
        ok(&program(&map, jne(6, 1), 6));
        ok(&program(&map, jne(1, 6), 6));
        ok(&program(&value, jne(6, 1), 6));
        // if r6 == r1 goto read; exit
        let mut p = unknown_key(3);
        p.push(mov_reg(6, 0));
        p.extend(map);
        p.extend([i(0x1d, 6, 1, 1, 0), exit(), ldx(0x18, 0, 6, 0), exit()]);
        ok(&p);
        // Where they are not equal, it is not known.
        let mut p = unknown_key(3);
        p.push(mov_reg(6, 0));
        p.extend(map);
        p.extend([i(0x5d, 6, 1, 1, 0), exit(), ldx(0x18, 0, 6, 0), exit()]);
        assert_eq!(refused(&p).1, NULL);
        // Only the register compared learns it, not its copies.
        let copy = [&map[..], &[mov_reg(7, 6)]].concat();
        assert_eq!(
            refused(&program(&copy, jne(6, 1), 7)).1,
            "R7 invalid mem access 'map_value_or_null'"
        );
        // Not from a 32-bit comparison, another lookup's result or the
        // stack pointer (7.0 learns it, master does not: d3ef6c097ba0).
        assert_eq!(refused(&program(&map, i(0x5e, 6, 1, 1, 0), 6)).1, NULL);
        let other = [unknown_key(3), vec![mov_reg(1, 0)]].concat();
        assert_eq!(refused(&program(&other, jne(6, 1), 6)).1, NULL);
        assert_eq!(refused(&program(&[mov_reg(1, 10)], jne(6, 1), 6)).1, NULL);
    }

    #[test]
    fn a_lookup_compared_with_a_register_known_to_be_0_is_null_checked() {
        const NULL: &str = "R6 invalid mem access 'map_value_or_null'";
        // R6 the result of a lookup of a key it does not know, and its
        // copy in R7; `setup` puts what to compare it with in R1, then
        // `cmp` jumps over the read through `read` where R6 is 0.
        let program = |setup: &[Insn], cmp: Insn, read: u8| {
            let mut p = unknown_key(3);
            p.extend([mov_reg(6, 0), mov_reg(7, 0)]);
            p.extend(setup);
            p.extend([cmp, ldx(0x18, 0, read, 0), exit()]);
            p
        };
        let zero = [mov(1, 0)];
        // Master learns it from a register known to be 0 as from the
        // immediate (2f4cb53eed44), for every copy; 7.0 does not.
        ok(&program(&zero, i(0x1d, 6, 1, 1, 0), 6));
        ok(&program(&zero, i(0x1d, 6, 1, 1, 0), 7));
        // A value 0 the verifier works out is known as well.
        let worked_out = [mov(1, 5), i(0x57, 1, 0, 0, 8)];
        ok(&program(&worked_out, i(0x1d, 6, 1, 1, 0), 6));
        // if r6 != r1 goto read; exit
        let mut p = unknown_key(3);
        p.extend([mov_reg(6, 0), mov(1, 0)]);
        p.extend([i(0x5d, 6, 1, 1, 0), exit(), ldx(0x18, 0, 6, 0), exit()]);
        ok(&p);
        // Not where the register may be another value, the lookup's
        // result is the source, or the comparison is of 32 bits.
        let unknown = [call(7), mov_reg(1, 0)];
        assert_eq!(refused(&program(&unknown, i(0x1d, 6, 1, 1, 0), 6)).1, NULL);
        assert_eq!(refused(&program(&zero, i(0x1d, 1, 6, 1, 0), 6)).1, NULL);
        assert_eq!(refused(&program(&zero, i(0x1e, 6, 1, 1, 0), 6)).1, NULL);
        // Where they are equal it is 0, and nothing may be read through it.
        let mut p = unknown_key(3);
        p.extend([mov_reg(6, 0), mov(1, 0)]);
        p.extend([i(0x5d, 6, 1, 1, 0), ldx(0x18, 0, 6, 0), exit()]);
        assert_eq!(refused(&p).1, "R6 invalid mem access 'scalar'");
        // A register 0 on one path and 1 on another tells nothing on the
        // other: the read is refused there, as master refuses it once it
        // marks the register precise (6aed0134d3cd).
        let mut p = vec![call(7), mov(6, 1), i(0x15, 0, 0, 1, 0), mov(6, 0)];
        p.extend(unknown_key(3));
        p.extend([i(0x1d, 0, 6, 1, 0), ldx(0x71, 0, 0, 0), exit()]);
        assert_eq!(refused(&p).1, "R0 invalid mem access 'map_value_or_null'");
    }

    #[test]
    fn a_lookup_must_be_null_checked() {
        let mut p = unknown_key(3);
        p.extend([ldx(0x18, 0, 0, 0), exit()]);
        assert_eq!(
            refused(&p),
            (EACCES, "R0 invalid mem access 'map_value_or_null'".into())
        );
        // if r0 == 0 goto exit; r0 = *(u64 *)(r0 + 0)
        let mut p = unknown_key(3);
        p.extend([i(0x15, 0, 0, 1, 0), ldx(0x18, 0, 0, 0), exit()]);
        ok(&p);
        // A copy spilled before the check is checked with it.
        let mut p = unknown_key(3);
        p.extend([
            stx_dw(10, 0, -16),
            i(0x55, 0, 0, 2, 0),
            mov(0, 0),
            exit(),
            ldx(0x18, 1, 10, -16),
            ldx(0x18, 0, 1, 0),
            exit(),
        ]);
        ok(&p);
        // A 32-bit comparison does not tell.
        let mut p = unknown_key(3);
        p.extend([i(0x16, 0, 0, 1, 0), ldx(0x18, 0, 0, 0), exit()]);
        assert_eq!(refused(&p).1, "R0 invalid mem access 'map_value_or_null'");
        let mut p = unknown_key(3);
        p.extend([i(0x07, 0, 0, 0, 1), exit()]);
        assert_eq!(
            refused(&p),
            (
                EACCES,
                "R0 pointer arithmetic on map_value_or_null prohibited, null-check it first".into()
            )
        );
    }

    #[test]
    fn a_maps_value_has_its_bounds_and_access() {
        let mut p = lookup(3);
        p.extend([i(0x15, 0, 0, 1, 0), ldx(0x18, 0, 0, 4), exit()]);
        assert_eq!(
            refused(&p),
            (
                EACCES,
                "invalid access to map value, value_size=8 off=4 size=8\nR0 min value is outside of the allowed memory range".into()
            )
        );
        let mut p = lookup(5);
        p.extend([i(0x15, 0, 0, 1, 0), i(0x7a, 0, 0, 0, 1), exit()]);
        assert_eq!(
            refused(&p),
            (
                EACCES,
                "write into map forbidden, value_size=8 off=0 size=8".into()
            )
        );
        // The direct value of an array of one element.
        let mut p = vec![i(0x18, 1, 2, 0, 3), i(0, 0, 0, 0, 4)];
        p.extend([ldx(0x00, 0, 1, 0), exit()]);
        ok(&p);
        let mut p = vec![i(0x18, 1, 2, 0, 3), i(0, 0, 0, 0, 8)];
        p.extend([mov(0, 0), exit()]);
        assert_eq!(
            refused(&p),
            (
                Errno::EINVAL,
                "invalid access to map value pointer, value_size=8 off=8".into()
            )
        );
        let mut p = vec![i(0x18, 1, 2, 0, 4), i(0, 0, 0, 0, 0)];
        p.extend([mov(0, 0), exit()]);
        assert_eq!(
            refused(&p),
            (
                Errno::EINVAL,
                "no direct value access support for this map type".into()
            )
        );
    }

    #[test]
    fn a_map_is_named_by_its_descriptor() {
        let mut p = ld_map(1, 9).to_vec();
        p.extend([mov(0, 0), exit()]);
        assert_eq!(
            refused(&p),
            (Errno::EBADF, "fd 9 is not pointing to valid bpf_map".into())
        );
        let mut p = ld_map(1, 7).to_vec();
        p.extend([mov(0, 0), exit()]);
        assert_eq!(refused(&p).0, Errno::EINVAL);
        let mut p = vec![i(0x18, 1, 5, 0, 0), i(0, 0, 0, 0, 0)];
        p.extend([mov(0, 0), exit()]);
        assert_eq!(
            refused(&p),
            (EPROTO, "fd_idx without fd_array is invalid".into())
        );
        // The map pointer itself takes only += 0.
        let mut p = ld_map(1, 3).to_vec();
        p.extend([i(0x07, 1, 0, 0, 0), i(0x07, 1, 0, 0, 8), mov(0, 0), exit()]);
        assert_eq!(
            refused(&p),
            (EACCES, "R1 pointer arithmetic on map_ptr prohibited".into())
        );
        // One map named twice is one map.
        let mut p = ld_map(1, 3).to_vec();
        p.extend(ld_map(2, 3));
        p.extend([mov(0, 0), exit()]);
        assert_eq!(
            verify(&p, Options::default()).map(|v| v.maps).ok(),
            Some(vec![30])
        );
    }

    /// The tests' maps with an `fd_array` that ends where it can no longer
    /// be read, of `fd_array_cnt` `.1`; `None` for no array with that count.
    struct FdArray(Option<&'static [i32]>, u32);

    impl Maps for FdArray {
        fn map(&mut self, fd: i32) -> Result<MapShape, Errno> {
            maps(fd)
        }
        fn has_fd_array(&self) -> bool {
            self.0.is_some()
        }
        fn fd_array_cnt(&self) -> u32 {
            self.1
        }
        fn fd_at(&mut self, index: u32) -> Result<i32, Errno> {
            self.0
                .and_then(|a| a.get(index as usize).copied())
                .ok_or(Errno::EFAULT)
        }
    }

    #[test]
    fn a_map_is_named_by_its_index_in_fd_array() {
        let run = |insns: &[Insn]| {
            check(
                insns,
                Options::default(),
                &mut FdArray(Some(&[9, 3, 4, 7]), 0),
            )
        };
        let refused = |insns: &[Insn]| {
            let r = run(insns).expect_err("accepted");
            (r.errno, r.line)
        };
        let idx = |dst: u8, index: i32| [i(0x18, dst, 5, 0, index), i(0, 0, 0, 0, 0)];
        let idx_value =
            |dst: u8, index: i32, off: i32| [i(0x18, dst, 6, 0, index), i(0, 0, 0, 0, off)];
        // The descriptor at the index names the map, and the same map by
        // its descriptor is the same map.
        let mut p = idx(1, 1).to_vec();
        p.extend(ld_map(2, 3));
        p.extend([mov(0, 0), exit()]);
        assert_eq!(run(&p).map(|v| v.maps).ok(), Some(vec![30]));
        // A map's descriptor read from it is checked as one in the
        // instruction is.
        let mut p = idx(1, 0).to_vec();
        p.extend([mov(0, 0), exit()]);
        assert_eq!(
            refused(&p),
            (Errno::EBADF, "fd 9 is not pointing to valid bpf_map".into())
        );
        let mut p = idx(1, 3).to_vec();
        p.extend([mov(0, 0), exit()]);
        assert_eq!(
            refused(&p),
            (
                Errno::EINVAL,
                "fd 7 is not pointing to valid bpf_map".into()
            )
        );
        // Past what can be read: EFAULT, and no line.
        for index in [4, -1] {
            let mut p = idx(1, index).to_vec();
            p.extend([mov(0, 0), exit()]);
            assert_eq!(refused(&p), (Errno::EFAULT, String::new()), "{index}");
        }
        // A map pointer has no second immediate.
        let mut p = vec![i(0x18, 1, 5, 0, 1), i(0, 0, 0, 0, 4)];
        p.extend([mov(0, 0), exit()]);
        assert_eq!(
            refused(&p),
            (Errno::EINVAL, "unrecognized bpf_ld_imm64 insn".into())
        );
        // A value's address in the array of one, read as the map's value.
        let mut p = idx_value(1, 1, 4).to_vec();
        p.extend([ldx(size::W, 0, 1, 0), exit()]);
        assert!(run(&p).is_ok());
        let mut p = idx_value(1, 1, 4).to_vec();
        p.extend([ldx(size::DW, 0, 1, 0), exit()]);
        assert!(
            refused(&p)
                .1
                .starts_with("invalid access to map value, value_size=8 off=4 size=8\n"),
        );
        let mut p = idx_value(1, 1, 8).to_vec();
        p.extend([mov(0, 0), exit()]);
        assert_eq!(
            refused(&p),
            (
                Errno::EINVAL,
                "invalid access to map value pointer, value_size=8 off=8".into()
            )
        );
        let mut p = idx_value(1, 2, 0).to_vec();
        p.extend([mov(0, 0), exit()]);
        assert_eq!(
            refused(&p),
            (
                Errno::EINVAL,
                "no direct value access support for this map type".into()
            )
        );
    }

    #[test]
    fn a_continuous_fd_array_is_bound_before_the_instructions() {
        let run = |array: Option<&'static [i32]>, cnt: u32, insns: &[Insn]| {
            check(insns, Options::default(), &mut FdArray(array, cnt))
        };
        let refused = |array, cnt, insns: &[Insn]| {
            let r = run(array, cnt, insns).expect_err("accepted");
            (r.errno, r.line)
        };
        let idx = |dst: u8, index: i32| [i(0x18, dst, 5, 0, index), i(0, 0, 0, 0, 0)];
        let bare = [mov(0, 0), exit()];
        // Every map in it is used, in its order, whether or not an
        // instruction names it; a map twice is one.
        assert_eq!(
            run(Some(&[4, 3, 4]), 3, &bare).map(|v| v.maps).ok(),
            Some(vec![40, 30])
        );
        let mut p = idx(1, 1).to_vec();
        p.extend(ld_map(2, 3));
        p.extend(idx(3, 2));
        p.extend(bare);
        let v = run(Some(&[4, 3, 4]), 3, &p).expect("refused");
        assert_eq!(v.maps, vec![40, 30]);
        assert_eq!(v.loads.values().map(|l| l.0).collect::<Vec<_>>(), [1, 1, 0]);
        // An entry of no map nor BTF, or past what can be read, before any
        // instruction is read.
        let late = [i(0xff, 0, 0, 0, 0)];
        assert_eq!(
            refused(Some(&[3, 7]), 2, &late),
            (
                Errno::EINVAL,
                "fd 7 is not pointing to valid bpf_map or btf".into()
            )
        );
        assert_eq!(
            refused(Some(&[9]), 1, &late),
            (
                Errno::EBADF,
                "fd 9 is not pointing to valid bpf_map or btf".into()
            )
        );
        assert_eq!(
            refused(Some(&[3]), 2, &late),
            (Errno::EFAULT, String::new())
        );
        // Master's lines where 7.0 differs: a count with no array (EFAULT
        // there), one past 4096 (7.0 reads up to U32_MAX / 4), and an index
        // past the count (which 7.0 reads from past the entries).
        assert_eq!(
            refused(None, 1, &late),
            (
                Errno::EINVAL,
                "fd_array_cnt 1 without fd_array is invalid".into()
            )
        );
        assert_eq!(
            refused(Some(&[3; 4097]), 4097, &late),
            (
                E2BIG,
                "fd_array has too many entries (4097, max 4096)".into()
            )
        );
        assert!(run(Some(&[3; 4096]), 4096, &bare).is_ok());
        let mut p = idx(1, 1).to_vec();
        p.extend(bare);
        assert_eq!(
            refused(Some(&[3, 4]), 1, &p),
            (
                Errno::EINVAL,
                "fd_idx 1 out of bounds, fd_array_cnt 1".into()
            )
        );
        // More than 64 maps.
        let many: &'static [i32] = Box::leak((0..65).map(|n| 100 + n).collect());
        let mut lots = |fd: i32| -> Result<MapShape, Errno> {
            let mut shape = maps(3)?;
            shape.id = fd as u32;
            Ok(shape)
        };
        struct Lots<'a>(
            &'a mut dyn FnMut(i32) -> Result<MapShape, Errno>,
            &'static [i32],
        );
        impl Maps for Lots<'_> {
            fn map(&mut self, fd: i32) -> Result<MapShape, Errno> {
                (self.0)(fd)
            }
            fn has_fd_array(&self) -> bool {
                true
            }
            fn fd_array_cnt(&self) -> u32 {
                self.1.len() as u32
            }
            fn fd_at(&mut self, index: u32) -> Result<i32, Errno> {
                Ok(self.1[index as usize])
            }
        }
        let r = check(&bare, Options::default(), &mut Lots(&mut lots, many)).expect_err("accepted");
        assert_eq!(
            (r.errno, r.line),
            (
                E2BIG,
                "The total number of maps per program has reached the limit of 64".into()
            )
        );
    }

    #[test]
    fn the_map_helpers_check_their_arguments() {
        // update(map, key, value, flags), then the arguments are gone.
        let mut p = vec![stx_dw(10, 10, -8), i(0x62, 10, 0, -12, 0)];
        p.extend(ld_map(1, 3));
        p.extend([
            mov_reg(2, 10),
            i(0x07, 2, 0, 0, -12),
            mov_reg(3, 10),
            i(0x07, 3, 0, 0, -8),
            mov(4, 0),
            call(2),
            mov_reg(0, 1),
            exit(),
        ]);
        assert_eq!(refused(&p), (EACCES, "R1 !read_ok".into()));
        let n = p.len();
        p[n - 2] = mov(0, 0);
        ok(&p);
        // The key must be within the stack.
        let mut p = ld_map(1, 4).to_vec();
        p.extend([
            mov_reg(2, 10),
            i(0x07, 2, 0, 0, -4),
            call(1),
            mov(0, 0),
            exit(),
        ]);
        assert_eq!(
            refused(&p),
            (
                Errno::EINVAL,
                "invalid read from stack R2 off=-4 size=8".into()
            )
        );
        assert_eq!(refused(&[mov(1, 0), mov(2, 0), call(1), exit()]), null(1));
        assert_eq!(
            refused(&[mov(1, 8), mov(2, 0), call(1), exit()]),
            (EACCES, "R1 type=scalar expected=map_ptr".into())
        );
        // A key of 0, and one that is a lookup's result no jump checked.
        let mut p = ld_map(1, 3).to_vec();
        p.extend([mov(2, 0), call(1), mov(0, 0), exit()]);
        assert_eq!(refused(&p), null(2));
        let mut p = unknown_key(3);
        p.push(mov_reg(2, 0));
        p.extend(ld_map(1, 3));
        p.extend([call(1), mov(0, 0), exit()]);
        assert_eq!(refused(&p), null(2));
        let mut p = vec![i(0x62, 10, 0, -4, 0)];
        p.extend(ld_map(1, 5));
        p.extend([mov_reg(2, 10), i(0x07, 2, 0, 0, -4), call(3), exit()]);
        assert_eq!(refused(&p), (EACCES, "write into map forbidden".into()));
    }

    #[test]
    fn the_context_is_a_socket_filters_sk_buff() {
        let invalid = |off: i64, size: i64| {
            (
                EACCES,
                format!("invalid bpf_context access off={off} size={size}"),
            )
        };
        ok(&[ldx(size::W, 0, 1, 0), exit()]);
        ok(&[ldx(size::H, 0, 1, 6), ldx(size::B, 2, 1, 11), exit()]);
        ok(&[i(0x62, 1, 0, 48, 7), ldx(size::DW, 0, 1, 56), exit()]);
        ok(&[mov(2, 1), stx_dw(1, 2, 56), ldx(size::W, 0, 1, 64), exit()]);
        ok(&[ldx(size::W, 0, 1, 176), exit()]);
        assert_eq!(refused(&[ldx(size::W, 0, 1, 192), exit()]), invalid(192, 4));
        assert_eq!(refused(&[ldx(size::W, 0, 1, 76), exit()]), invalid(76, 4));
        assert_eq!(refused(&[ldx(size::DW, 0, 1, 0), exit()]), invalid(0, 8));
        assert_eq!(refused(&[ldx(size::W, 0, 1, 2), exit()]), invalid(2, 4));
        assert_eq!(refused(&[ldx(size::B, 0, 1, 180), exit()]), invalid(180, 1));
        assert_eq!(
            refused(&[ldx(size::DW, 0, 1, 144), exit()]),
            invalid(144, 8)
        );
        assert_eq!(refused(&[ldx(size::W, 0, 1, 92), exit()]), invalid(92, 4));
        // bpf_ctx_range_ptr: every offset of sk is sk, which is read whole.
        assert_eq!(refused(&[ldx(size::W, 0, 1, 168), exit()]), invalid(168, 4));
        assert_eq!(refused(&[ldx(size::W, 0, 1, 172), exit()]), invalid(172, 4));
        assert_eq!(refused(&[ldx(size::B, 0, 1, 175), exit()]), invalid(175, 1));
        assert_eq!(
            refused(&[mov(2, 1), i(0x63, 1, 2, 0, 0), mov(0, 0), exit()]),
            invalid(0, 4)
        );
        assert_eq!(
            refused(&[mov(2, 1), stx_dw(1, 2, 64), mov(0, 0), exit()]),
            invalid(64, 8)
        );
        // Only the context as it came may be read through.
        assert_eq!(
            refused(&[i(0x07, 1, 0, 0, 4), ldx(size::W, 0, 1, 0), exit()]),
            (
                EACCES,
                "dereference of modified ctx ptr R1 off=4 disallowed".into()
            )
        );
        assert_eq!(
            refused(&[i(0x07, 1, 0, 0, -4), ldx(size::W, 0, 1, 4), exit()]),
            (
                EACCES,
                "negative offset ctx ptr R1 off=-4 disallowed".into()
            )
        );
        ok(&[
            i(0x07, 1, 0, 0, 4),
            i(0x07, 1, 0, 0, -4),
            ldx(size::W, 0, 1, 0),
            exit(),
        ]);
        // One load through the context on a path and the stack on another.
        assert_eq!(
            refused(&[
                mov_reg(2, 1),
                ldx(size::DW, 0, 10, -8),
                i(0x15, 0, 0, 2, 0),
                mov_reg(2, 10),
                i(0x07, 2, 0, 0, -16),
                ldx(size::W, 0, 2, 0),
                exit(),
            ]),
            (
                Errno::EINVAL,
                "same insn cannot be used with different pointers".into()
            )
        );
        let strict = Options {
            strict_alignment: true,
            ..Options::default()
        };
        let r = verify(&[ldx(size::H, 0, 1, 5), exit()], strict).expect_err("accepted");
        assert_eq!(r.line, "misaligned context access off 0+5 size 2");
    }

    #[test]
    fn ld_abs_and_ld_ind_are_checked_as_check_ld_abs_does() {
        let einval = |line: &str| (Errno::EINVAL, line.to_string());
        let eacces = |line: &str| (EACCES, line.to_string());
        let abs = |size: u8, imm: i32| i(0x20 | size, 0, 0, 0, imm);
        let ind = |size: u8, src: u8, imm: i32| i(0x40 | size, 0, src, 0, imm);
        let ctx = mov_reg(6, 1);
        // Each size, from the context in R6, and R0 is a scalar after it.
        for size in [size::W, size::H, size::B] {
            ok(&[ctx, abs(size, 0), exit()]);
            ok(&[ctx, mov(7, 3), ind(size, 7, -1), exit()]);
            ok(&[ctx, ind(size, 6, 0), exit()]);
            ok(&[ctx, ind(size, 10, 0), exit()]);
            ok(&[
                ctx,
                abs(size, -0x10_0000),
                mov_reg(2, 0),
                mov_reg(0, 2),
                exit(),
            ]);
        }
        // R6 to R9 stay; R1 to R5 do not.
        ok(&[
            ctx,
            mov(9, 1),
            abs(size::B, 0),
            mov_reg(0, 9),
            ldx(size::W, 2, 6, 0),
            exit(),
        ]);
        for r in 1..=5 {
            assert_eq!(
                refused(&[ctx, abs(size::B, 0), mov_reg(0, r), exit()]),
                eacces(&format!("R{r} !read_ok"))
            );
        }
        // R6 must be the context, at its start.
        assert_eq!(refused(&[abs(size::B, 0), exit()]), eacces("R6 !read_ok"));
        let skb = "at the time of BPF_LD_ABS|IND R6 != pointer to skb";
        assert_eq!(refused(&[mov(6, 0), abs(size::B, 0), exit()]), einval(skb));
        assert_eq!(
            refused(&[mov_reg(6, 10), abs(size::W, 0), exit()]),
            einval(skb)
        );
        let mut lookup = lookup(3);
        lookup.extend([mov_reg(6, 0), abs(size::B, 0), exit()]);
        assert_eq!(refused(&lookup), einval(skb));
        assert_eq!(
            refused(&[ctx, i(0x07, 6, 0, 0, 4), abs(size::B, 0), exit()]),
            eacces("dereference of modified ctx ptr R6 off=4 disallowed")
        );
        assert_eq!(
            refused(&[ctx, i(0x07, 6, 0, 0, -4), ind(size::B, 1, 0), exit()]),
            eacces("negative offset ctx ptr R6 off=-4 disallowed")
        );
        // The source is checked after R6's type and before its offset.
        assert_eq!(
            refused(&[ctx, ind(size::B, 7, 0), exit()]),
            eacces("R7 !read_ok")
        );
        assert_eq!(
            refused(&[mov(6, 0), ind(size::B, 7, 0), exit()]),
            einval(skb)
        );
        assert_eq!(
            refused(&[ctx, i(0x07, 6, 0, 0, 4), ind(size::B, 7, 0), exit()]),
            eacces("R7 !read_ok")
        );
        // The fields, before any path is walked.
        let reserved = einval("BPF_LD_[ABS|IND] uses reserved fields");
        assert_eq!(refused(&[i(0x30, 1, 0, 0, 0), exit()]), reserved);
        assert_eq!(refused(&[i(0x30, 0, 0, 1, 0), exit()]), reserved);
        assert_eq!(refused(&[i(0x30, 0, 1, 0, 0), exit()]), reserved);
        assert_eq!(
            refused(&[i(0x38, 0, 0, 0, 0), exit()]),
            einval("unknown opcode 38")
        );
        assert_eq!(
            refused(&[i(0x58, 0, 1, 0, 0), exit()]),
            einval("unknown opcode 58")
        );
    }

    /// A call of the function `by` instructions after it.
    fn call_by(by: i32) -> Insn {
        i(0x85, 0, 1, 0, by)
    }
    fn stack_depth(insns: &[Insn]) -> Vec<u32> {
        verify(insns, Options::default()).unwrap().stack_depth
    }

    #[test]
    fn functions_are_found_and_checked_before_the_walk() {
        let einval = |line: &str| (Errno::EINVAL, line.to_string());
        // add_subprogs.
        assert_eq!(
            refused(&[call_by(1), exit()]),
            einval("call to invalid destination")
        );
        assert_eq!(
            refused(&[call_by(-2), exit()]),
            einval("call to invalid destination")
        );
        let mut many = Vec::new();
        for k in 0..256 {
            many.push(call_by(257 + k));
        }
        many.push(mov(0, 0));
        many.push(exit());
        for _ in 0..256 {
            many.extend([mov(0, 0), exit()]);
        }
        assert_eq!(refused(&many), (E2BIG, "too many subprograms".into()));
        // check_subprogs: a jump into another function, and one that falls
        // into the next.
        assert_eq!(
            refused(&[call_by(2), mov(0, 0), i(0x05, 0, 0, 1, 0), exit(), exit()]),
            einval("jump out of range from insn 2 to 4")
        );
        assert_eq!(
            refused(&[call_by(1), exit(), mov(0, 0)]),
            einval("last insn is not an exit or jmp")
        );
        assert_eq!(
            refused(&[call_by(2), mov(0, 0), mov(1, 0), exit()]),
            einval("last insn is not an exit or jmp")
        );
        // What may return from a function, with no BTF; it is refused before
        // a jump out of the function, or an end that falls through (7.0 says
        // those first).
        assert_eq!(
            refused(&[
                call_by(1),
                exit(),
                i(0x30, 0, 0, 0, 0),
                i(0x05, 0, 0, -3, 0),
                exit()
            ]),
            einval("LD_ABS is not allowed in subprogs without BTF")
        );
        assert_eq!(
            refused(&[call_by(1), exit(), i(0x85, 0, 0, 0, 12)]),
            einval("tail_call is not allowed in subprogs without BTF")
        );
        assert_eq!(
            refused(&[
                call_by(1),
                exit(),
                mov_reg(6, 1),
                i(0x30, 0, 0, 0, 0),
                exit()
            ]),
            einval("LD_ABS is not allowed in subprogs without BTF")
        );
        assert_eq!(
            refused(&[call_by(1), exit(), i(0x85, 0, 0, 0, 12), exit()]),
            einval("tail_call is not allowed in subprogs without BTF")
        );
        // check_cfg: code no path reaches, with a call in it; and recursion,
        // direct or not, which 7.0 refuses as the walk goes 9 frames deep.
        assert_eq!(
            refused(&[mov(0, 0), exit(), mov(0, 0), call_by(-4), exit()]),
            einval("unreachable insn 2")
        );
        let recursive = einval("recursive call from () to ()");
        assert_eq!(
            refused(&[call_by(1), exit(), call_by(-1), exit()]),
            recursive
        );
        assert_eq!(
            refused(&[call_by(1), exit(), call_by(1), exit(), call_by(-3), exit()]),
            recursive
        );
        assert_eq!(
            refused(&[call_by(1), exit(), mov(0, 0), call_by(-4), exit()]),
            recursive
        );
        // Recursion where the walk does not go.
        assert_eq!(
            refused(&[
                mov(0, 0),
                i(0x15, 0, 0, 1, 0),
                call_by(1),
                exit(),
                call_by(-1),
                exit(),
            ]),
            recursive
        );
        // A jump back is still a back-edge, once every insn is reached.
        assert_eq!(
            refused(&[mov(0, 0), i(0x15, 0, 0, 1, 0), i(0x05, 0, 0, -3, 0), exit()]),
            einval("back-edge from insn 2 to 0")
        );
        assert_eq!(
            refused(&[mov(0, 0), i(0x05, 0, 0, -2, 0), exit()]),
            einval("unreachable insn 2")
        );
    }

    #[test]
    fn the_jumps_are_followed_depth_first_from_the_first_insn() {
        let einval = |line: &str| (Errno::EINVAL, line.to_string());
        let ja = |off: i16| i(0x05, 0, 0, off, 0);
        let jeq = |off: i16| i(0x15, 0, 0, off, 0);
        // A jump to an insn already followed to its end, forward or back,
        // is no back-edge, and one to the insn itself is. (R0 is not known
        // in the second, so that both sides of each jump are walked.)
        ok(&[mov(0, 0), jeq(1), mov(0, 1), exit()]);
        let unknown = i(0x79, 0, 10, -8, 0);
        ok(&[unknown, jeq(1), exit(), jeq(-2), exit()]);
        assert_eq!(
            refused(&[mov(0, 0), ja(-1)]),
            einval("back-edge from insn 1 to 1")
        );
        // Of two back-edges, the one on the path that falls through is
        // found first; code no path reaches is named before either, as
        // Linux, which takes the loops, goes on past them.
        assert_eq!(
            refused(&[mov(0, 0), jeq(1), ja(-3), jeq(1), ja(-5), exit()]),
            einval("back-edge from insn 2 to 0")
        );
        assert_eq!(
            refused(&[mov(0, 0), jeq(1), ja(-3), ja(-4), exit()]),
            einval("unreachable insn 4")
        );
        assert_eq!(
            refused(&[mov(0, 0), jeq(1), exit(), ja(-4)]),
            einval("back-edge from insn 3 to 0")
        );
        assert_eq!(
            refused(&[mov(0, 0), ja(-2), exit()]),
            einval("unreachable insn 2")
        );
        // After a call, the insns that follow it come before the function.
        assert_eq!(
            refused(&[call_by(3), jeq(1), ja(-3), exit(), ja(-1)]),
            einval("back-edge from insn 2 to 0")
        );
        assert_eq!(
            refused(&[call_by(2), mov(0, 0), exit(), ja(-1)]),
            einval("back-edge from insn 3 to 3")
        );
        // A jump back into a 64-bit constant follows its second half as an
        // insn, which leads back to the jump: a loop, which Linux takes and
        // goes on to find the jump into the constant (bpf-prog-cfg).
        assert_eq!(
            refused(&[mov(0, 0), i(0x18, 1, 0, 0, 0), i(0, 0, 0, 0, 0), ja(-2)]),
            einval("jump into the middle of ldimm64 insn 1")
        );
        // A 32-bit BPF_JA jumps by its imm.
        assert_eq!(
            refused(&[mov(0, 0), i(0x06, 0, 0, 0, 1), mov(0, 1), exit()]),
            einval("unreachable insn 2")
        );
        ok(&[mov(0, 0), i(0x06, 0, 0, 0, 0), exit()]);
    }

    #[test]
    fn a_call_passes_r1_to_r5_and_gets_r0() {
        let eacces = |line: &str| (EACCES, line.to_string());
        // The callee reads R1 to R5 and returns R0; the caller keeps R6 to R9
        // and loses R1 to R5.
        let callee = [mov_reg(0, 1), i(0x0f, 0, 5, 0, 0), exit()];
        let program = |after: Insn| {
            let mut p = vec![mov(1, 1), mov(5, 5), mov(6, 6), call_by(2), after, exit()];
            p.extend(callee);
            p
        };
        ok(&program(mov_reg(0, 6)));
        ok(&program(i(0x07, 0, 0, 0, 1)));
        for r in 1..=5 {
            assert_eq!(
                refused(&program(mov_reg(0, r))),
                eacces(&format!("R{r} !read_ok"))
            );
        }
        // R0 and R6 to R9 are not the callee's to read, nor an argument the
        // caller did not write.
        for (r, set) in [(0, 1), (6, 1), (9, 1), (2, 1)] {
            let p = [mov(set, 1), call_by(1), exit(), mov_reg(0, r), exit()];
            assert_eq!(refused(&p), eacces(&format!("R{r} !read_ok")));
        }
        // The callee's own R0 must be written before the caller reads it.
        assert_eq!(
            refused(&[call_by(1), exit(), exit()]),
            eacces("R0 !read_ok")
        );
        ok(&[call_by(2), mov(0, 0), exit(), exit()]);
    }

    #[test]
    fn a_callee_s_frame_is_its_own() {
        // The callee's frame pointer is its own stack; a pointer to the
        // caller's reaches the caller's, whose slot keeps its spill.
        ok(&[
            mov_reg(1, 10),
            i(0x07, 1, 0, 0, -8),
            stx_dw(1, 1, 0),
            call_by(2),
            ldx(size::DW, 0, 10, -8),
            exit(),
            // A spill of a scalar into the caller's slot, then a read.
            mov(2, 7),
            stx_dw(1, 2, 0),
            ldx(size::DW, 0, 1, 0),
            stx_dw(10, 0, -16),
            exit(),
        ]);
        // A pointer to a stack may not go into the caller's frame, even
        // the caller's own frame pointer.
        assert_eq!(
            refused(&[
                mov_reg(1, 10),
                i(0x07, 1, 0, 0, -8),
                call_by(2),
                mov(0, 0),
                exit(),
                stx_dw(1, 10, 0),
                mov(0, 0),
                exit(),
            ]),
            (
                Errno::EINVAL,
                "cannot spill pointers to stack into stack frame of the caller".into()
            )
        );
        // A callee may not return a pointer to a stack.
        assert_eq!(
            refused(&[call_by(2), mov(0, 0), exit(), mov_reg(0, 10), exit()]),
            (
                Errno::EINVAL,
                "cannot return stack pointer to the caller".into()
            )
        );
        assert_eq!(
            refused(&[
                mov_reg(1, 10),
                call_by(2),
                mov(0, 0),
                exit(),
                mov_reg(0, 1),
                exit()
            ]),
            (
                Errno::EINVAL,
                "cannot return stack pointer to the caller".into()
            )
        );
        // Each function's stack depth is its own frames', rounded to 8,
        // and a pointer into the caller's counts for the caller.
        assert_eq!(
            stack_depth(&[
                i(0x7a, 10, 0, -8, 0),
                mov_reg(1, 10),
                call_by(2),
                mov(0, 0),
                exit(),
                i(0x72, 1, 0, -40, 0),
                i(0x72, 10, 0, -3, 0),
                mov(0, 0),
                exit(),
            ]),
            vec![40, 8]
        );
    }

    #[test]
    fn an_exit_may_unwind_from_the_main_program() {
        // Master's unwind_exit, an exit whose source is 1.
        let unwind = i(0x95, 0, 1, 0, 0);
        let einval = |line: &str| (Errno::EINVAL, line.to_string());
        ok(&[mov(0, 0), unwind]);
        assert_eq!(
            refused(&[mov(0, 0), i(0x95, 0, 2, 0, 0)]),
            einval("BPF_EXIT uses reserved fields")
        );
        assert_eq!(
            refused(&[mov(1, 0), call_by(2), mov(0, 0), exit(), mov(0, 0), unwind]),
            einval("unwind_exit, but no unwind_goto after the call at insn 1")
        );
        // unwind_goto, which Linux takes after a call, is not verified here.
        let goto = i(0xe5, 0, 1, 0, 0);
        assert_eq!(
            refused(&[call_by(3), goto, mov(0, 0), exit(), mov(0, 0), exit()]),
            einval("paludarium: may_goto and unwind_goto are not verified yet")
        );
    }

    #[test]
    fn the_calls_go_16_frames_and_2048_bytes_deep_at_most() {
        // A chain of `n` functions, each calling the next, each with `bytes`
        // of its stack written.
        let chain = |n: usize, bytes: i16| {
            let mut p = Vec::new();
            for f in 0..n {
                if bytes > 0 {
                    p.push(i(0x72, 10, 0, -bytes, 0));
                }
                if f + 1 < n {
                    p.push(call_by(2));
                }
                p.extend([mov(0, 0), exit()]);
            }
            p
        };
        ok(&chain(16, 0));
        assert_eq!(
            refused(&chain(17, 0)),
            (E2BIG, "the call stack of 17 frames is too deep".into())
        );
        // 128 bytes each: sixteen frames take 2048.
        ok(&chain(16, 128));
        // As deep in code the walk does not take.
        let untaken = [
            &[
                mov(0, 0),
                i(0x15, 0, 0, 2, 0),
                call_by(2),
                mov(0, 0),
                exit(),
            ][..],
            &chain(16, 0)[..],
        ]
        .concat();
        assert_eq!(
            refused(&untaken),
            (E2BIG, "the call stack of 16 frames is too deep !".into())
        );
        assert_eq!(stack_depth(&chain(2, 100)), vec![104, 104]);
        // max_stack_depth: the deepest chain, each function's rounded to 16.
        let max = |p: &[Insn]| verify(p, Options::default()).unwrap().max_stack_depth;
        assert_eq!(max(&chain(2, 100)), 224);
        assert_eq!(max(&[i(0x72, 10, 0, -3, 0), mov(0, 0), exit()]), 16);
        assert_eq!(
            max(&[
                call_by(3),
                call_by(5),
                mov(0, 0),
                exit(),
                i(0x72, 10, 0, -100, 0),
                mov(0, 0),
                exit(),
                mov(0, 0),
                exit(),
            ]),
            112
        );
        // 304 each: seven frames take 2128. 7.0 takes 512 bytes.
        ok(&chain(5, 100));
        assert_eq!(
            refused(&chain(7, 300)),
            (
                EACCES,
                "combined stack size of 7 calls is 2128. Too large".into()
            )
        );
        ok(&chain(6, 300));
        // 8 bytes round to 16 for the JIT.
        assert_eq!(
            refused(&[
                i(0x72, 10, 0, -2040, 0),
                call_by(2),
                mov(0, 0),
                exit(),
                i(0x72, 10, 0, -1, 0),
                mov(0, 0),
                exit(),
            ]),
            (
                EACCES,
                "combined stack size of 2 calls is 2064. Too large".into()
            )
        );
        // A function the walk never enters uses no stack.
        assert_eq!(
            stack_depth(&[
                i(0x72, 10, 0, -512, 0),
                mov(0, 0),
                i(0x15, 0, 0, 1, 0),
                call_by(2),
                mov(0, 0),
                exit(),
                i(0x72, 10, 0, -1, 0),
                mov(0, 0),
                exit(),
            ]),
            vec![512, 0]
        );
    }

    #[test]
    fn the_socket_filter_helpers_check_their_arguments() {
        // The helpers of no arguments.
        ok(&[
            call(5),
            call(7),
            call(8),
            call(14),
            call(15),
            call(42),
            call(125),
            call(160),
            call(208),
            exit(),
        ]);
        ok(&[mov_reg(6, 1), call(46), mov_reg(1, 6), call(47), exit()]);
        ok(&[call(122), mov(1, 0), call(122), exit()]);
        assert_eq!(refused(&[mov(1, 0), call(46), exit()]), null(1));
        assert_eq!(
            refused(&[mov(1, 8), call(46), exit()]),
            (EACCES, "R1 type=scalar expected=ctx".into())
        );
        assert_eq!(
            refused(&[i(0x07, 1, 0, 0, 8), call(46), exit()]),
            (
                EACCES,
                "dereference of modified ctx ptr R1 off=8 disallowed".into()
            )
        );
        assert_eq!(
            refused(&[call(9), exit()]),
            (
                Errno::EINVAL,
                "program of this type cannot use helper bpf_skb_store_bytes#9".into()
            )
        );
        assert_eq!(
            refused(&[call(212), exit()]),
            (Errno::EINVAL, "invalid func unknown#212".into())
        );
        assert_eq!(
            refused(&[call(-1), exit()]),
            (Errno::EINVAL, "invalid func unknown#-1".into())
        );
        // bpf_skb_load_bytes(ctx, offset, to, len).
        let load = |to: &[Insn], len: Insn| {
            let mut p = vec![mov(2, 0)];
            p.extend_from_slice(to);
            p.extend([len, call(26), ldx(size::DW, 0, 10, -16), exit()]);
            p
        };
        let fp = |off| [mov_reg(3, 10), i(0x07, 3, 0, 0, off)];
        ok(&load(&fp(-16), mov(4, 16)));
        ok(&load(&fp(-512), mov(4, 512)));
        assert_eq!(
            refused(&load(&fp(-8), mov(4, 16))),
            paired(Errno::EINVAL, "invalid write to stack R3 off=-8 size=16")
        );
        assert_eq!(
            refused(&load(&fp(-2056), mov(4, 8))),
            paired(EACCES, "invalid write to stack R3 off=-2056 size=8")
        );
        assert_eq!(
            refused(&load(&fp(-16), mov(4, 0))),
            paired(EACCES, "R4 invalid zero-sized read: u64=[0,0]")
        );
        assert_eq!(
            refused(&load(&fp(-16), mov(4, -1))),
            paired(
                EACCES,
                "R4 min value is negative, either use unsigned or 'var &= const'"
            )
        );
        assert_eq!(
            refused(&load(&fp(-16), mov(4, 1 << 29))),
            paired(
                EACCES,
                "R4 unbounded memory access, use 'var &= const' or 'if (var < const)'"
            )
        );
        assert_eq!(
            refused(&load(&fp(-16), mov_reg(4, 10))),
            (EACCES, "R4 type=fp expected=scalar".into())
        );
        assert_eq!(refused(&load(&[mov(3, 0)], mov(4, 8))), null(3));
        // Before the size, whatever is wrong with it.
        assert_eq!(refused(&load(&[mov(3, 0)], mov(4, 0))), null(3));
        assert_eq!(
            refused(&load(&[mov(3, 8)], mov(4, 8))),
            (
                EACCES,
                "R3 type=scalar expected=fp, pkt, pkt_meta, map_key, map_value, mem, ringbuf_mem, buf, trusted_ptr_, ctx".into()
            )
        );
        // The context is memory of a type a helper takes, so master checks
        // its offset with the argument, and refuses it with the size, for
        // its bytes (7.0 refuses it by its type).
        assert_eq!(
            refused(&load(&[mov_reg(3, 1)], mov(4, 8))),
            paired(EACCES, "R3 type=ctx expected=fp")
        );
        assert_eq!(
            refused(&load(&[mov_reg(3, 1), i(0x07, 3, 0, 0, 8)], mov(4, 0))),
            (
                EACCES,
                "dereference of modified ctx ptr R3 off=8 disallowed".into()
            )
        );
        // A map's key may not be the context either.
        let key = |moved: i32| {
            let mut q = vec![mov_reg(6, 1), i(0x07, 6, 0, 0, moved)];
            q.extend(ld_map(1, 4));
            q.extend([mov_reg(2, 6), call(1), mov(0, 0), exit()]);
            refused(&q)
        };
        assert_eq!(key(0), (EACCES, "R2 type=ctx expected=fp".into()));
        assert_eq!(
            key(8),
            (
                EACCES,
                "dereference of modified ctx ptr R2 off=8 disallowed".into()
            )
        );
        // Into a value, which must be writable; the relative form takes a
        // fifth argument.
        let mut p = vec![mov_reg(6, 1), i(0x62, 10, 0, -4, 0)];
        p.extend(ld_map(1, 5));
        p.extend([
            mov_reg(2, 10),
            i(0x07, 2, 0, 0, -4),
            call(1),
            i(0x15, 0, 0, 5, 0),
            mov_reg(3, 0),
            mov_reg(1, 6),
            mov(2, 0),
            mov(4, 8),
            call(26),
            mov(0, 0),
            exit(),
        ]);
        assert_eq!(
            refused(&p),
            paired(
                EACCES,
                "write into map forbidden, value_size=8 off=0 size=8"
            )
        );
        p[2] = i(0x18, 1, 1, 0, 3);
        ok(&p);
        assert_eq!(
            refused(&[
                mov(2, 0),
                mov_reg(3, 10),
                i(0x07, 3, 0, 0, -8),
                mov(4, 8),
                call(68),
                exit(),
            ]),
            (EACCES, "R5 !read_ok".into())
        );
    }

    #[test]
    fn a_length_not_known_is_taken_by_its_bounds() {
        // bpf_skb_load_bytes(ctx, 0, fp + to, len) where len is a random
        // number as `bound` leaves it, after `before`, then `after`.
        let load = |before: &[Insn], bound: &[Insn], to: i32, after: &[Insn]| {
            let mut p = vec![mov_reg(6, 1)];
            p.extend_from_slice(before);
            p.extend([call(7), mov_reg(4, 0)]);
            p.extend_from_slice(bound);
            p.extend([
                mov_reg(1, 6),
                mov(2, 0),
                mov_reg(3, 10),
                i(0x07, 3, 0, 0, to),
                call(26),
            ]);
            p.extend_from_slice(after);
            p
        };
        let and = |mask| i(0x57, 4, 0, 0, mask);
        let plus_one = i(0x07, 4, 0, 0, 1);
        let read = [ldx(size::DW, 0, 10, -16), exit()];
        ok(&load(&[], &[and(15), plus_one], -16, &read));
        ok(&load(&[], &[and(7), plus_one], -8, &read[1..]));
        // Each byte up to the greatest length is unknown after the call,
        // past the least too; a byte past the greatest keeps its zero.
        let zero = |off| [i(0x7a, 10, 0, off, 0)];
        let zero_at = |off| {
            [
                ldx(size::DW, 5, 10, off),
                i(0x15, 5, 0, 1, 0),
                ldx(size::W, 0, 5, 0),
                mov(0, 0),
                exit(),
            ]
        };
        ok(&load(&zero(-24), &[and(15), plus_one], -16, &zero_at(-24)));
        assert_eq!(
            refused(&load(&zero(-8), &[and(15), plus_one], -16, &zero_at(-8))),
            (EACCES, "R5 invalid mem access 'scalar'".into())
        );
        assert_eq!(
            refused(&load(&[], &[and(15)], -16, &read)),
            paired(EACCES, "R4 invalid zero-sized read: u64=[0,15]")
        );
        assert_eq!(
            refused(&load(&[], &[], -16, &read)),
            paired(
                EACCES,
                "R4 min value is negative, either use unsigned or 'var &= const'"
            )
        );
        assert_eq!(
            refused(&load(&[], &[and((1 << 29) - 1), plus_one], -16, &read)),
            paired(
                EACCES,
                "R4 unbounded memory access, use 'var &= const' or 'if (var < const)'"
            )
        );
        assert_eq!(
            refused(&load(&[], &[and(15), plus_one], -8, &read)),
            paired(Errno::EINVAL, "invalid write to stack R3 off=-8 size=16")
        );
        // Into a value of 8 bytes.
        let value = |mask| {
            let mut p = vec![mov_reg(6, 1), i(0x62, 10, 0, -4, 0)];
            p.extend(ld_map(1, 3));
            p.extend([
                mov_reg(2, 10),
                i(0x07, 2, 0, 0, -4),
                call(1),
                i(0x15, 0, 0, 9, 0),
                mov_reg(7, 0),
                call(7),
                mov_reg(4, 0),
                and(mask),
                plus_one,
                mov_reg(3, 7),
                mov_reg(1, 6),
                mov(2, 0),
                call(26),
                mov(0, 0),
                exit(),
            ]);
            p
        };
        ok(&value(7));
        assert_eq!(
            refused(&value(15)),
            paired(
                EACCES,
                "invalid access to map value, value_size=8 off=0 size=16\nR3 min value is outside of the allowed memory range"
            )
        );
    }

    #[test]
    fn a_value_s_pointer_moved_by_an_unknown_scalar_keeps_its_bounds() {
        // r6 = the 8-byte value of map 3 (`fixed` past its start); r1 = a
        // random number as `index` leaves it; r6 += r1; then `then`.
        let moved = |fixed: i32, index: &[Insn], then: &[Insn]| {
            let mut p = lookup(3);
            p.extend([
                mov_reg(6, 0),
                i(0x07, 6, 0, 0, fixed),
                call(7),
                mov_reg(1, 0),
            ]);
            p.extend_from_slice(index);
            p.push(i(0x0f, 6, 1, 0, 0));
            p.extend_from_slice(then);
            p
        };
        let and = |mask| i(0x57, 1, 0, 0, mask);
        let low = i(0xbc, 1, 1, 0, 0);
        let byte = [ldx(size::B, 0, 6, 0), exit()];
        let einval = |line: &str| (Errno::EINVAL, line.to_string());
        let eacces = |line: &str| (EACCES, line.to_string());
        ok(&moved(0, &[and(7)], &byte));
        ok(&moved(
            1,
            &[and(3)],
            &[i(0x0f, 6, 1, 0, 0), ldx(size::B, 0, 6, 0), exit()],
        ));
        // A store, and an index added to the pointer (scalar += pointer).
        ok(&moved(
            0,
            &[and(7)],
            &[i(0x72, 6, 0, 0, 1), mov(0, 0), exit()],
        ));
        let mut added = lookup(3);
        added.extend([
            mov_reg(6, 0),
            call(7),
            mov_reg(1, 0),
            and(7),
            i(0x0f, 1, 6, 0, 0),
            ldx(size::B, 0, 1, 0),
            exit(),
        ]);
        ok(&added);
        // Every offset the index may give must keep the access in the value.
        assert_eq!(
            refused(&moved(0, &[and(7)], &[ldx(size::H, 0, 6, 0), exit()])),
            eacces(
                "invalid access to map value, value_size=8 off=7 size=2\nR6 max value is outside of the allowed memory range"
            )
        );
        assert_eq!(
            refused(&moved(4, &[and(7)], &[ldx(size::B, 0, 6, -8), exit()])),
            eacces(
                "invalid access to map value, value_size=8 off=-4 size=1\nR6 min value is outside of the allowed memory range"
            )
        );
        assert_eq!(
            refused(&moved(0, &[low], &byte)),
            eacces("R6 unbounded memory access, make sure to bounds check any such access")
        );
        // An index that may be negative: refused before the access, or
        // taken where a constant keeps the sum at least 0, as master, with
        // one offset, takes it: -4 to 3 and 4 are 0 to 7. An index and a
        // constant whose sum may be negative have no greatest offset
        // unsigned, even where the read's offset brings it back. Linux 7.0
        // keeps the constant apart and decides each the other way.
        assert_eq!(
            refused(&moved(0, &[and(7), i(0x07, 1, 0, 0, -4)], &byte)),
            eacces(
                "R6 min value is negative, either use unsigned index or do a if (index >=0) check."
            )
        );
        ok(&moved(4, &[and(7), i(0x07, 1, 0, 0, -4)], &byte));
        assert_eq!(
            refused(&moved(-4, &[and(3)], &[ldx(size::B, 0, 6, 4), exit()])),
            eacces("R6 unbounded memory access, make sure to bounds check any such access")
        );
        // A pointer moved below the value is negative at its least, where
        // 7.0 names the access outside the value.
        assert_eq!(
            refused(&moved(-8, &[and(0)], &byte)),
            eacces(
                "R6 min value is negative, either use unsigned index or do a if (index >=0) check."
            )
        );
        // A read-only value written at an index from 2 to 5 is named at
        // the least offset, 2; 7.0 names the fixed one, 0.
        let mut p = lookup(5);
        p.extend([
            i(0x15, 0, 0, 7, 0),
            mov_reg(6, 0),
            call(7),
            mov_reg(1, 0),
            and(3),
            i(0x07, 1, 0, 0, 2),
            i(0x0f, 6, 1, 0, 0),
            i(0x72, 6, 0, 0, 1),
            mov(0, 0),
            exit(),
        ]);
        assert_eq!(
            refused(&p),
            eacces("write into map forbidden, value_size=8 off=2 size=1")
        );
        // The checks of the scalar and of the pointer it moves.
        assert_eq!(
            refused(&moved(0, &[i(0x67, 1, 0, 0, 32)], &byte)),
            einval(
                "math between map_value pointer and register with unbounded min value is not allowed"
            )
        );
        assert_eq!(
            refused(&moved(0, &[low, i(0x07, 1, 0, 0, 1 << 29)], &byte)),
            einval("value 536870912 makes map_value pointer be out of bounds")
        );
        // It is the whole offset that must be near 0. A fixed part and a
        // variable one near it apart but not together: 7.0 takes it.
        assert_eq!(
            refused(&moved(
                (1 << 29) - 8,
                &[and(7), i(0x07, 1, 0, 0, 8)],
                &[mov(0, 0), exit()]
            )),
            einval("map_value pointer offset 536870912 is not allowed")
        );
        // The other way round, 7.0 refuses it: far parts, both ways, whose
        // whole is never far. The index is added four times, so it is the
        // value's byte from 0 to 4 that `last` is after.
        let there_and_back = |last: i16| {
            let far = (1 << 29) - 1;
            let mut then = vec![i(0x07, 6, 0, 0, far)];
            for _ in 0..3 {
                then.extend([i(0x0f, 6, 1, 0, 0), i(0x07, 6, 0, 0, far)]);
            }
            then.extend([ldx(size::B, 0, 6, last), exit()]);
            moved(0, &[and(1), i(0x07, 1, 0, 0, -far)], &then)
        };
        ok(&there_and_back(3));
        assert_eq!(
            refused(&there_and_back(4)),
            eacces(
                "invalid access to map value, value_size=8 off=8 size=1\nR6 max value is outside of the allowed memory range"
            )
        );
        // An offset that may pass the greatest number has no least one; 7.0
        // asks nothing of the greatest.
        let half = i(0x77, 1, 0, 0, 1);
        let end = [mov(0, 0), exit()];
        ok(&moved(0, &[half], &end));
        assert_eq!(
            refused(&moved(8, &[half], &end)),
            einval("map_value pointer offset -9223372036854775808 is not allowed")
        );
        // Far below, by a number taken from it (7.0: "value %lld makes
        // map_value pointer be out of bounds").
        let mut taken = vec![ldx(size::DW, 1, 10, -64), half, i(0x1f, 6, 1, 0, 0)];
        taken.extend(end);
        assert_eq!(
            refused(&moved(0, &[and(7)], &taken)),
            einval("map_value pointer offset -9223372036854775807 is not allowed")
        );
        // Subtracting an index leaves 7.0 no unsigned bounds.
        assert_eq!(
            refused(&moved(
                7,
                &[and(7)],
                &[
                    i(0x1f, 6, 1, 0, 0),
                    i(0x1f, 6, 1, 0, 0),
                    ldx(size::B, 0, 6, 0),
                    exit()
                ]
            )),
            eacces(
                "R6 min value is negative, either use unsigned index or do a if (index >=0) check."
            )
        );
        // A helper's argument: the key of map 3 is 4 bytes.
        let key = |mask| {
            moved(
                0,
                &[and(mask)],
                &[
                    mov_reg(2, 6),
                    i(0x18, 1, 1, 0, 3),
                    i(0, 0, 0, 0, 0),
                    call(1),
                    mov(0, 0),
                    exit(),
                ],
            )
        };
        ok(&key(4));
        assert_eq!(
            refused(&key(7)),
            eacces(
                "invalid access to map value, value_size=8 off=7 size=4\nR2 max value is outside of the allowed memory range"
            )
        );
        // A pointer within the bounds is not null, so the jump goes one
        // way; past them, master walks both, as here.
        let null = |index: &[Insn]| {
            moved(
                0,
                index,
                &[
                    i(0x15, 6, 0, 2, 0),
                    mov(0, 0),
                    exit(),
                    ldx(size::DW, 0, 9, 0),
                    exit(),
                ],
            )
        };
        ok(&null(&[and(7)]));
        assert_eq!(refused(&null(&[low])), eacces("R9 !read_ok"));
        // Strict alignment, of the known bits.
        let strict = Options {
            strict_alignment: true,
            ..Options::default()
        };
        let word = |mask| moved(0, &[and(mask)], &[ldx(size::W, 0, 6, 0), exit()]);
        verify(&word(4), strict).expect("refused");
        let r = verify(&word(6), strict).expect_err("accepted");
        assert_eq!(r.line, "misaligned value access off (0x0; 0x6)+0 size 4");
    }

    #[test]
    fn a_context_s_fixed_and_variable_offsets_are_checked_as_one() {
        // r6 = the context moved by `by`, then by r0 as `index` leaves a
        // random number; then a load from it.
        let moved = |by: i32, index: &[Insn]| {
            let mut p = vec![mov_reg(6, 1), i(0x07, 6, 0, 0, by), call(7)];
            p.extend_from_slice(index);
            p.extend([i(0x0f, 6, 0, 0, 0), ldx(size::W, 0, 6, 0), exit()]);
            p
        };
        let eacces = |line: &str| (EACCES, line.to_string());
        // Master refuses an offset it does not know first, by bits that
        // hold the fixed offset too; Linux 7.0 names the fixed offset.
        let bit = [i(0x57, 0, 0, 0, 4)];
        assert_eq!(
            refused(&moved(8, &bit)),
            eacces("variable ctx access var_off=(0x8; 0x4) disallowed")
        );
        assert_eq!(
            refused(&moved(-8, &bit)),
            eacces("variable ctx access var_off=(0xfffffffffffffff8; 0x4) disallowed")
        );
        // A number it knows is part of the one offset, which is named by
        // its value.
        let to = |n: i32| [i(0x57, 0, 0, 0, 0), i(0x07, 0, 0, 0, n)];
        assert_eq!(
            refused(&moved(0, &to(4))),
            eacces("dereference of modified ctx ptr R6 off=4 disallowed")
        );
        assert_eq!(
            refused(&moved(8, &to(-12))),
            eacces("negative offset ctx ptr R6 off=-4 disallowed")
        );
        ok(&moved(8, &to(-8)));
    }

    #[test]
    fn a_context_s_pointer_moved_by_an_unknown_scalar_is_taken_by_nothing() {
        // r6 = the context; r0 = a random number as `index` leaves it;
        // r6 += r0; then `then`.
        let moved = |index: &[Insn], then: &[Insn]| {
            let mut p = vec![mov_reg(6, 1), call(7)];
            p.extend_from_slice(index);
            p.push(i(0x0f, 6, 0, 0, 0));
            p.extend_from_slice(then);
            p
        };
        let and = i(0x57, 0, 0, 0, 7);
        let einval = |line: &str| (Errno::EINVAL, line.to_string());
        let eacces = |line: &str| (EACCES, line.to_string());
        let variable = eacces("variable ctx access var_off=(0x0; 0x7) disallowed");
        // The arithmetic is taken; an access, a helper or BPF_LD_ABS is not.
        ok(&moved(&[and], &[mov(0, 0), exit()]));
        assert_eq!(
            refused(&moved(&[and], &[ldx(size::W, 0, 6, 0), exit()])),
            variable
        );
        assert_eq!(
            refused(&moved(
                &[and],
                &[
                    mov_reg(1, 6),
                    mov(2, 0),
                    mov_reg(3, 10),
                    i(0x07, 3, 0, 0, -8),
                    mov(4, 4),
                    call(26),
                    exit()
                ]
            )),
            variable
        );
        assert_eq!(
            refused(&moved(&[and], &[i(0x20, 0, 0, 0, 0), exit()])),
            variable
        );
        // Master checks the one offset, unknown, first; 7.0 the fixed one.
        assert_eq!(
            refused(&moved(
                &[and],
                &[i(0x07, 6, 0, 0, 4), ldx(size::W, 0, 6, 0), exit()]
            )),
            eacces("variable ctx access var_off=(0x0; 0xf) disallowed")
        );
        // Strict alignment, of the known bits, comes first.
        let strict = Options {
            strict_alignment: true,
            ..Options::default()
        };
        let r =
            verify(&moved(&[and], &[ldx(size::W, 0, 6, 0), exit()]), strict).expect_err("accepted");
        assert_eq!(r.line, "misaligned context access off (0x0; 0x7)+0 size 4");
        // The scalar's checks.
        assert_eq!(
            refused(&moved(&[i(0x67, 0, 0, 0, 32)], &[mov(0, 0), exit()])),
            einval("math between ctx pointer and register with unbounded min value is not allowed")
        );
    }

    #[test]
    fn a_stack_s_pointer_moved_by_an_unknown_scalar_reaches_each_byte_it_may() {
        // r6 = fp + `fixed`; r0 = a random number as `index` leaves it;
        // r6 += r0; then `then`.
        let moved = |fixed: i32, index: &[Insn], then: &[Insn]| {
            let mut p = vec![mov_reg(6, 10), i(0x07, 6, 0, 0, fixed), call(7)];
            p.extend_from_slice(index);
            p.push(i(0x0f, 6, 0, 0, 0));
            p.extend_from_slice(then);
            p
        };
        let and = |mask| i(0x57, 0, 0, 0, mask);
        let byte = [ldx(size::B, 0, 6, 0), exit()];
        let einval = |line: &str| (Errno::EINVAL, line.to_string());
        let eacces = |line: &str| (EACCES, line.to_string());
        // A privileged loader may read bytes never written, and write any.
        ok(&moved(-16, &[and(7)], &byte));
        ok(&moved(
            -16,
            &[and(7)],
            &[i(0x72, 6, 0, 0, 1), mov(0, 0), exit()],
        ));
        // An index that may be negative, as the bytes stay in the stack.
        ok(&moved(-16, &[and(7), i(0x07, 0, 0, 0, -4)], &byte));
        // A read is 0 if every byte it may take is STACK_ZERO: here the
        // bytes from fp-15 to fp-12, which stores of 0 that are no spills
        // make; a store of 0 at the index keeps them so, one of 1 does not.
        let zeros = |n: i16, store: Option<i32>| {
            let mut then: Vec<Insn> = (0..n).map(|k| i(0x72, 10, 0, -15 + k, 0)).collect();
            if let Some(imm) = store {
                then.push(i(0x72, 6, 0, 0, imm));
            }
            then.extend([
                ldx(size::B, 0, 6, 0),
                i(0x55, 0, 0, 2, 0),
                mov(0, 0),
                exit(),
                ldx(size::DW, 0, 9, 0),
                exit(),
            ]);
            moved(-15, &[and(3)], &then)
        };
        ok(&zeros(4, None));
        ok(&zeros(4, Some(0)));
        assert_eq!(refused(&zeros(3, None)), eacces("R9 !read_ok"));
        assert_eq!(refused(&zeros(4, Some(1))), eacces("R9 !read_ok"));
        // Master takes a spill of 0 as bytes of 0 (69fdbe63e169), alone or
        // with STACK_ZERO ones, where 7.0 does not; a spill of 1 is not.
        let spilled = |spill: i32, index: i32, zeros: bool| {
            let mut then = vec![mov(1, spill), i(0x7b, 10, 1, -16, 0)];
            if zeros {
                then.extend([i(0x62, 10, 0, -4, 0), i(0x62, 10, 0, -8, 0)]);
            }
            then.extend([
                ldx(size::B, 0, 6, 0),
                i(0x55, 0, 0, 2, 0),
                mov(0, 0),
                exit(),
                ldx(size::DW, 0, 9, 0),
                exit(),
            ]);
            moved(-16, &[and(index)], &then)
        };
        ok(&spilled(0, 7, false));
        ok(&spilled(0, 15, true));
        assert_eq!(refused(&spilled(0, 15, false)), eacces("R9 !read_ok"));
        assert_eq!(refused(&spilled(1, 7, false)), eacces("R9 !read_ok"));
        // The stack is as deep as the least byte the index may reach.
        let (_, depth) = rewritten(&moved(-40, &[and(7)], &byte), Options::default());
        assert_eq!(depth[0], 40);
        // Every byte the index may reach must be in the stack.
        assert_eq!(
            refused(&moved(-16, &[i(0xbc, 0, 0, 0, 0)], &byte)),
            eacces("invalid unbounded variable-offset read from stack R6")
        );
        // As in master, the offset is one, the frame pointer's -2048 with
        // the index (which cannot carry past bit 11, so the high bits stay
        // known), and the line's own is the instruction's; 7.0 writes "var_off=(0x0; 0x7)
        // off=-2056".
        assert_eq!(
            refused(&moved(-2048, &[and(7)], &[ldx(size::B, 0, 6, -8), exit()])),
            eacces(
                "invalid variable-offset read from stack R6 var_off=(0xfffffffffffff800; 0x7) off=-8 size=1"
            )
        );
        assert_eq!(
            refused(&moved(-4, &[and(7)], &byte)),
            einval(
                "invalid variable-offset read from stack R6 var_off=(0x0; 0xffffffffffffffff) off=0 size=1"
            )
        );
        assert_eq!(
            refused(&moved(
                -4,
                &[and(7)],
                &[i(0x72, 6, 0, 0, 1), mov(0, 0), exit()]
            )),
            einval(
                "invalid variable-offset write to stack R6 var_off=(0x0; 0xffffffffffffffff) off=0 size=1"
            )
        );
        // Stack accesses are always strictly aligned, by the known bits.
        ok(&moved(-16, &[and(4)], &[ldx(size::W, 0, 6, 0), exit()]));
        assert_eq!(
            refused(&moved(-16, &[and(7)], &[ldx(size::W, 0, 6, 0), exit()])),
            eacces("misaligned stack access off (0xfffffffffffffff0; 0x7)+0 size 4")
        );
        // The checks of the scalar, and a stack pointer's subtraction.
        assert_eq!(
            refused(&moved(-16, &[i(0x67, 0, 0, 0, 32)], &byte)),
            einval("math between fp pointer and register with unbounded min value is not allowed")
        );
        let mut sub = moved(-16, &[and(7)], &byte);
        sub[4] = i(0x1f, 6, 0, 0, 0);
        assert_eq!(
            refused(&sub),
            eacces("R6 subtraction from stack pointer prohibited")
        );
        // An atomic operation's first read goes to no register, which is
        // refused, after the alignment and the bounds.
        let atomic = |mask: i32, off: i16, op: i32| {
            moved(
                -16,
                &[and(mask)],
                &[mov(1, 1), i(0xdb, 6, 1, off, op), mov(0, 0), exit()],
            )
        };
        assert_eq!(
            refused(&atomic(8, 0, 0)),
            eacces(
                "variable offset stack pointer cannot be passed into helper function; \
                 var_off=(0xfffffffffffffff0; 0x8) off=0 size=8"
            )
        );
        assert_eq!(
            refused(&atomic(8, -8, 0x01)),
            eacces(
                "variable offset stack pointer cannot be passed into helper function; \
                 var_off=(0xfffffffffffffff0; 0x8) off=-8 size=8"
            )
        );
        assert_eq!(
            refused(&atomic(4, 0, 0)),
            eacces("misaligned stack access off (0xfffffffffffffff0; 0x4)+0 size 8")
        );
        assert_eq!(
            refused(&atomic(8, 8, 0)),
            einval(
                "invalid variable-offset read from stack R6 var_off=(0xfffffffffffffff0; 0x8) off=8 size=8"
            )
        );
        // The fetched register is checked for a write first.
        let mut fp = atomic(8, 0, 0x01);
        fp[6] = i(0xdb, 6, 10, 0, 0x01);
        assert_eq!(refused(&fp), eacces("frame pointer is read only"));
        // A store over a spill: `spill` at fp-16, then a byte stored at
        // fp`fixed` plus an index of `mask`, then `then`.
        let over = |spill: Insn, fixed: i32, mask: i32, imm: i32, then: &[Insn]| {
            let mut p = moved(fixed, &[and(mask)], &[spill, i(0x72, 6, 0, 0, imm)]);
            p.extend_from_slice(then);
            p.extend([mov(0, 0), exit()]);
            p
        };
        let pointer = i(0x7b, 10, 6, -16, 0);
        let fill = |width: u8, off: i16| ldx(width, 0, 10, off);
        // A spill written over is scrubbed whole, as master and the
        // runners' kernel do: every byte of it is one the program does not
        // know, whichever bytes the store reaches.
        for (fixed, mask) in [(-16, 7), (-16, 3), (-12, 3)] {
            for then in [fill(size::DW, -16), fill(size::W, -16), fill(size::W, -12)] {
                ok(&over(pointer, fixed, mask, 1, &[then]));
            }
        }
        ok(&over(
            pointer,
            -16,
            3,
            1,
            &[i(0x07, 6, 0, 0, 4), ldx(size::B, 0, 6, 0)],
        ));
        // A spill of 0 keeps the bytes 0 is stored over, so a fill of it is
        // 0 still, which a value's pointer may be moved by; a narrower one
        // with a byte past it written is scrubbed, and its fill is no
        // number the verifier knows.
        let moved_by = |width: u8| {
            [
                fill(width, -16),
                i(0x18, 1, 2, 0, 3),
                i(0, 0, 0, 0, 0),
                i(0x0f, 1, 0, 0, 0),
                ldx(size::DW, 0, 1, 0),
            ]
        };
        ok(&over(
            i(0x7a, 10, 0, -16, 0),
            -16,
            7,
            0,
            &moved_by(size::DW),
        ));
        ok(&over(i(0x62, 10, 0, -16, 0), -16, 3, 0, &moved_by(size::W)));
        assert_eq!(
            refused(&over(i(0x62, 10, 0, -16, 0), -16, 7, 0, &moved_by(size::W))).0,
            EACCES
        );
    }

    #[test]
    fn a_stack_s_pointer_at_a_variable_offset_goes_to_a_helper() {
        let einval = |line: &str| (Errno::EINVAL, line.to_string());
        let eacces = |line: &str| (EACCES, line.to_string());
        // r6 = fp + `fixed` + a random number and `mask`; a lookup of the
        // key at r6 in the map of `fd`; then `then`.
        let lookup = |fixed: i32, mask: i32, fd: i32, then: &[Insn]| {
            let mut p = vec![
                mov_reg(6, 10),
                i(0x07, 6, 0, 0, fixed),
                call(7),
                i(0x57, 0, 0, 0, mask),
                i(0x0f, 6, 0, 0, 0),
                mov_reg(2, 6),
            ];
            p.extend(ld_map(1, fd));
            p.push(call(1));
            p.extend_from_slice(then);
            p
        };
        let done = [mov(0, 0), exit()];
        // Every byte the key may take is read, from anything a privileged
        // loader may pass.
        ok(&lookup(-16, 7, 4, &done));
        let (_, depth) = rewritten(&lookup(-40, 7, 4, &done), Options::default());
        assert_eq!(depth[0], 40);
        // The verifier knows no key at a variable offset
        // (get_constant_map_key), so even a lookup in an array of keys all
        // 0 may give NULL.
        let mut zeros = vec![i(0x7a, 10, 0, -16, 0), i(0x7a, 10, 0, -8, 0)];
        zeros.extend(lookup(-16, 4, 10, &[ldx(size::DW, 0, 0, 0), exit()]));
        assert_eq!(
            refused(&zeros),
            eacces("R0 invalid mem access 'map_value_or_null'")
        );
        // check_stack_access_within_bounds of every offset it may have.
        assert_eq!(
            refused(&lookup(-8, 7, 4, &done)),
            // 7.0: "var_off=(0x0; 0x7) off=-8".
            einval(
                "invalid variable-offset read from stack R2 var_off=(0xfffffffffffffff8; 0x7) off=0 size=8"
            )
        );
        assert_eq!(
            refused(&lookup(-2052, 7, 4, &done)),
            eacces(
                "invalid variable-offset read from stack R2 var_off=(0xfffffffffffff000; 0xfff) off=0 size=8"
            )
        );
        let mut unbounded = lookup(-16, 7, 4, &done);
        unbounded[3] = i(0xbc, 0, 0, 0, 0);
        assert_eq!(
            refused(&unbounded),
            eacces("invalid unbounded variable-offset read from stack R2")
        );

        // bpf_skb_load_bytes(ctx, 0, fp + `fixed` + a random number and
        // `mask`, 1) after `before`, then `then`; R7 keeps the context.
        let load = |before: &[Insn], fixed: i32, mask: i32, then: &[Insn]| {
            let mut p = vec![mov_reg(7, 1)];
            p.extend_from_slice(before);
            p.extend([
                mov_reg(6, 10),
                i(0x07, 6, 0, 0, fixed),
                call(7),
                i(0x57, 0, 0, 0, mask),
                i(0x0f, 6, 0, 0, 0),
                mov_reg(1, 7),
                mov(2, 0),
                mov_reg(3, 6),
                mov(4, 1),
                call(26),
            ]);
            p.extend_from_slice(then);
            p
        };
        ok(&load(&[], -16, 7, &done));
        // Each byte the helper may write is one the program does not know
        // after the call: the zeros at fp-15 to fp-13 are gone, the one at
        // fp-12 is not.
        let zeros: Vec<Insn> = (-15..=-12).map(|off| i(0x72, 10, 0, off, 0)).collect();
        let zero_at = |off| {
            [
                ldx(size::B, 0, 10, off),
                i(0x55, 0, 0, 2, 0),
                mov(0, 0),
                exit(),
                ldx(size::DW, 0, 9, 0),
                exit(),
            ]
        };
        ok(&load(&zeros, -16, 3, &zero_at(-12)));
        assert_eq!(
            refused(&load(&zeros, -16, 3, &zero_at(-13))),
            eacces("R9 !read_ok")
        );
        // A spill whose own bytes any of them touches is scrubbed whole:
        // the context spilled at fp-16 comes back a scalar, and one at
        // fp-24 stays.
        let spill = |at: i16| {
            load(
                &[stx_dw(10, 7, at)],
                -16,
                7,
                &[ldx(size::DW, 1, 10, at), ldx(size::W, 0, 1, 0), exit()],
            )
        };
        ok(&spill(-24));
        assert_eq!(
            refused(&spill(-16)),
            eacces("R1 invalid mem access 'scalar'")
        );
        // A 4-byte spill of 0 at fp-8 stays where only the other bytes of
        // its slot are touched, and is scrubbed where its own are.
        let narrow = |fixed: i32| {
            load(
                &[mov(2, 0), i(0x63, 10, 2, -8, 0)],
                fixed,
                3,
                &[
                    ldx(size::W, 0, 10, -8),
                    i(0x55, 0, 0, 2, 0),
                    mov(0, 0),
                    exit(),
                    ldx(size::DW, 0, 9, 0),
                    exit(),
                ],
            )
        };
        ok(&narrow(-4));
        assert_eq!(refused(&narrow(-5)), eacces("R9 !read_ok"));
        // The bounds are checked as a write's.
        assert_eq!(
            refused(&load(&[], -4, 7, &done)),
            paired(
                Errno::EINVAL,
                "invalid variable-offset write to stack R3 var_off=(0x0; 0xffffffffffffffff) off=0 size=1"
            )
        );
    }

    fn rewritten(insns: &[Insn], options: Options) -> (usize, Vec<u32>) {
        match verify(insns, options) {
            Ok(v) => (v.len, v.stack_depth),
            Err(r) => panic!("refused: {} ({:?})", r.line, r.errno),
        }
    }

    #[test]
    fn the_rewrites_make_the_program_as_long_as_linux_s() {
        let options = Options::default();
        let len = |insns: &[Insn]| rewritten(insns, options).0;
        // r0 = 1; r1 = 2; r0 /= r1 gets its check of 0.
        assert_eq!(len(&[mov(0, 1), mov(1, 2), i(0x3f, 0, 1, 0, 0), exit()]), 7);
        // A known branch: the move it jumps over and the jump go.
        assert_eq!(len(&[mov(0, 0), i(0x15, 0, 0, 1, 0), mov(0, 1), exit()]), 2);
        // The context's len, its second byte, and vlan_present.
        let ctx = |insn| len(&[insn, mov(0, 0), exit()]) - 2;
        assert_eq!(ctx(i(0x61, 2, 1, 0, 0)), 1);
        assert_eq!(ctx(i(0x71, 2, 1, 1, 0)), 3);
        assert_eq!(ctx(i(0x61, 2, 1, 20, 0)), 3);
        // A lookup of an array of a creator with CAP_PERFMON, and of a
        // hash, inlined.
        let mut insns = lookup(3);
        insns.extend([mov(0, 0), exit()]);
        assert_eq!(len(&insns), insns.len() + 6);
        let mut insns = vec![i(0x7a, 10, 0, -8, 0)];
        insns.extend(ld_map(1, 4));
        insns.extend([
            mov_reg(2, 10),
            i(0x07, 2, 0, 0, -8),
            call(1),
            mov(0, 0),
            exit(),
        ]);
        assert_eq!(len(&insns), insns.len() + 2);
        // A 32-bit cmpxchg's R0 read as 64 bits by the exit is
        // zero-extended; one written over first is not.
        let cmpxchg = [
            i(0x7a, 10, 0, -8, 0),
            mov(0, 0),
            mov(2, 0),
            i(0xc3, 10, 2, -8, 0xf1),
        ];
        let mut insns = cmpxchg.to_vec();
        insns.push(exit());
        assert_eq!(len(&insns), 6);
        insns.insert(4, i(0xb4, 0, 0, 0, 1));
        assert_eq!(len(&insns), 6);
        // With BPF_F_TEST_RND_HI32, a 32-bit result nothing reads as 64
        // bits gets three more.
        let rnd = Options {
            rnd_hi32: true,
            ..options
        };
        let insns = [i(0xb4, 0, 0, 0, 1), i(0xb4, 0, 0, 0, 2), exit()];
        assert_eq!(rewritten(&insns, rnd).0, 6);
        assert_eq!(rewritten(&insns, options).0, 3);
    }

    #[test]
    fn a_fastcall_spill_and_fill_stay_with_their_stack() {
        // A socket filter's bpf_get_smp_processor_id is
        // bpf_get_raw_smp_processor_id_proto, which has no bpf_fastcall:
        // the pair around it stays, and only the call is inlined.
        let insns = [
            i(0x7b, 10, 1, -8, 0),
            call(8),
            i(0x79, 1, 10, -8, 0),
            mov(0, 0),
            exit(),
        ];
        assert_eq!(rewritten(&insns, Options::default()), (7, vec![8]));
    }

    #[test]
    fn a_rewrite_whose_jump_no_longer_reaches_is_enomem() {
        // r2 = len; if r2 == 0 goto +32767 over a division and moves.
        let mut insns = vec![
            i(0x61, 2, 1, 0, 0),
            mov(0, 1),
            i(0x15, 2, 0, i16::MAX, 0),
            i(0x3f, 0, 2, 0, 0),
        ];
        insns.resize(3 + i16::MAX as usize, mov(0, 1));
        insns.push(exit());
        let r = verify(&insns, Options::default()).expect_err("accepted");
        assert_eq!(
            (r.errno, r.line.as_str()),
            (
                Errno::ENOMEM,
                "insn 3 cannot be patched due to 16-bit range"
            )
        );
        assert_eq!(r.functions.len(), 1);
        // A function no path comes to is gone before the rewrites, one
        // that is called is not.
        let skipped = [mov(6, 0), i(0x15, 6, 0, 1, 0)];
        for (before, functions) in [(&skipped[..], 1), (&[], 2)] {
            let mut p = before.to_vec();
            p.push(call_by(0));
            p.insert(0, i(0xbf, 7, 1, 0, 0));
            p.push(i(0xbf, 1, 7, 0, 0));
            p.extend(&insns);
            let at = p.len() - insns.len() - 2;
            p[at].imm = insns.len() as i32 + 1;
            p.extend([mov(0, 0), exit()]);
            let r = verify(&p, Options::default()).expect_err("accepted");
            assert_eq!((r.errno, r.functions.len()), (Errno::ENOMEM, functions));
        }
        // A jump that still reaches.
        insns[2].off = i16::MAX - 3;
        assert_eq!(
            verify(&insns, Options::default()).map(|v| v.len),
            Ok(insns.len() + 3)
        );
    }

    #[test]
    fn every_context_field_the_verifier_takes_has_its_rewrite() {
        // rewrite::ctx_access ends in unreachable! for an offset it does
        // not know: every read context_field takes is one it knows.
        for off in 0..skb::SIZE + 8 {
            for bytes in [1, 2, 4, 8] {
                if let Some(Field::Scalar) = context_field(off, bytes, false) {
                    let code = match bytes {
                        1 => 0x71,
                        2 => 0x69,
                        4 => 0x61,
                        _ => 0x79,
                    };
                    let insns = [i(code, 0, 1, off as i16, 0), exit()];
                    assert!(verify(&insns, Options::default()).is_ok(), "{off} {bytes}");
                }
            }
        }
    }
}
