//! io_uring's BPF filters (`IORING_REGISTER_BPF_FILTER`), a ring's and a
//! task's, as Linux master's `io_uring/bpf_filter.c` has them: classic BPF
//! programs, checked as seccomp's are, that a request of their operation
//! runs once it is prepared. Each sees a `struct io_uring_bpf_ctx`: the
//! request's `user_data`, operation and flags, for an open or a socket
//! what it opens, and for a connection where it goes. The request goes on
//! only if every program of its operation gives something other than 0;
//! else it fails with `EACCES`.

use std::sync::Arc;

use paludarium_types::{Errno, GuestAddr};

use super::{OP_LAST, fs, net};
use crate::bpf_classic::{self, SockFilter};
use crate::seccomp::{self, Op};
use crate::syscalls::Context;

pub(super) const REGISTER_BPF_FILTER: u64 = 37;

/// `IO_URING_BPF_CMD_FILTER`, the only command.
const CMD_FILTER: u16 = 1;
/// `IO_URING_BPF_FILTER_DENY_REST`: every operation that has no filter yet
/// is refused from now on.
const DENY_REST: u32 = 1;
/// `IO_URING_BPF_FILTER_SZ_STRICT`: an operation's data must have the size
/// the program expects (`EMSGSIZE`).
const SZ_STRICT: u32 = 2;
/// `sizeof(struct io_uring_bpf)`.
const REGISTRATION_SIZE: usize = 72;
/// `sizeof(struct io_uring_bpf_ctx)`, what a program looks at.
const CTX_SIZE: usize = 40;
/// `SQE_VALID_FLAGS`, the request flags a program sees.
const SQE_VALID_FLAGS: u8 = 0x7f;
/// `IOSQE_ASYNC`, which a request a drain or its `prep` hands to io-wq has
/// too (`REQ_F_FORCE_ASYNC`).
const IOSQE_ASYNC: u8 = 1 << 4;
/// `EMSGSIZE`.
const EMSGSIZE: Errno = Errno(90);

/// One of an operation's filters, newest first.
#[derive(Clone)]
enum Filter {
    Program(Arc<[Op]>),
    /// `dummy_filter`, which `IO_URING_BPF_FILTER_DENY_REST` puts where
    /// there was none: the operation is refused.
    Deny,
}

/// `struct io_bpf_filters`: each operation's filters, which a ring set up
/// by a task with filters, and a task forked from one, share until either
/// adds one (copy on write, as Linux master's 50b617ba788e has it for the
/// one copied from too).
#[derive(Clone, Default)]
pub(crate) struct Filters(Option<Arc<Vec<Vec<Filter>>>>);

impl std::fmt::Debug for Filters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .0
            .as_ref()
            .map_or(0, |table| table.iter().map(Vec::len).sum());
        write!(f, "Filters({count})")
    }
}

impl PartialEq for Filters {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for Filters {}

/// `filter_pdu_size`: how many bytes of an operation's own data its
/// requests give a program, after the common 16.
fn pdu_size(opcode: u8) -> u8 {
    match opcode {
        fs::OP_OPENAT | fs::OP_OPENAT2 => 24,
        net::OP_SOCKET => 12,
        net::OP_CONNECT => 24,
        _ => 0,
    }
}

/// `io_register_bpf_filter`: reads a `struct io_uring_bpf` (`EFAULT`), with
/// the filter command and nothing reserved (`EINVAL`), of an operation
/// there is (`EINVAL`), with known flags (`EINVAL`) and 1 to 4096
/// instructions (`EINVAL`). The size of the operation's data must be what
/// the caller gives, or with `SZ_STRICT` less (`EMSGSIZE`); either way,
/// the caller's `struct io_uring_bpf_filter` gets the size back first
/// (`EFAULT`). Then the program is read (`EINVAL` for none, `EFAULT`) and
/// checked as a seccomp filter is, but over the 40 bytes of `struct
/// io_uring_bpf_ctx` (`EINVAL`), and goes first among the operation's
/// filters. A failure leaves the filters as they were.
pub(super) fn register(c: &Context<'_>, filters: &mut Filters, arg: u64) -> Result<u64, Errno> {
    let mut reg = [0; REGISTRATION_SIZE];
    c.mem
        .read(GuestAddr(arg), &mut reg)
        .map_err(|_| Errno::EFAULT)?;
    let u32_at = |at: usize| u32::from_le_bytes([reg[at], reg[at + 1], reg[at + 2], reg[at + 3]]);
    let cmd_type = u16::from_le_bytes([reg[0], reg[1]]);
    if cmd_type != CMD_FILTER || reg[2..8].iter().any(|&b| b != 0) {
        return Err(Errno::EINVAL);
    }
    let opcode = u32_at(8);
    let flags = u32_at(12);
    let len = u32_at(16) as usize;
    let given = reg[20];
    let program = u64::from_le_bytes(reg[24..32].try_into().unwrap_or_default());
    if opcode >= u32::from(OP_LAST) || flags & !(DENY_REST | SZ_STRICT) != 0 {
        return Err(Errno::EINVAL);
    }
    if reg[21..24].iter().any(|&b| b != 0) || reg[32..].iter().any(|&b| b != 0) {
        return Err(Errno::EINVAL);
    }
    if len == 0 || len > bpf_classic::MAX_INSNS {
        return Err(Errno::EINVAL);
    }
    let opcode = opcode as u8;
    let size = pdu_size(opcode);
    let fits = given == size || (flags & SZ_STRICT == 0 && given < size);
    reg[20] = size;
    c.mem
        .write(GuestAddr(arg.wrapping_add(8)), &reg[8..])
        .map_err(|_| Errno::EFAULT)?;
    if !fits {
        return Err(EMSGSIZE);
    }
    // `bpf_prog_create_from_user`.
    if program == 0 {
        return Err(Errno::EINVAL);
    }
    let mut raw = vec![0; len * 8];
    c.mem
        .read(GuestAddr(program), &mut raw)
        .map_err(|_| Errno::EFAULT)?;
    let insns: Vec<SockFilter> = raw
        .as_chunks::<8>()
        .0
        .iter()
        .map(|b| SockFilter::decode(*b))
        .collect();
    let program: Arc<[Op]> = seccomp::prepare_over(&insns, CTX_SIZE as u32)?.into();
    let table = Arc::make_mut(
        filters
            .0
            .get_or_insert_with(|| Arc::new(vec![Vec::new(); usize::from(OP_LAST)])),
    );
    table[usize::from(opcode)].insert(0, Filter::Program(program));
    if flags & DENY_REST != 0 {
        for chain in table.iter_mut().filter(|chain| chain.is_empty()) {
            chain.push(Filter::Deny);
        }
    }
    Ok(0)
}

/// What a request gives its operation's filters.
pub(super) struct Seen<'a> {
    pub(super) user_data: u64,
    pub(super) opcode: u8,
    /// Its flags, with `IOSQE_ASYNC` if it goes to io-wq as Linux sets it
    /// up to (`REQ_F_FORCE_ASYNC`).
    pub(super) flags: u8,
    pub(super) forced_async: bool,
    /// Its work, once it is prepared: none for a ring's message without a
    /// ring.
    pub(super) work: Option<&'a super::Work>,
}

impl Filters {
    /// `__io_uring_run_bpf_filters`: `EACCES` if a filter of the request's
    /// operation refuses it, newest first, after the data they look at is
    /// filled in (`io_uring_populate_bpf_ctx`).
    pub(super) fn run(&self, seen: &Seen<'_>) -> Result<(), Errno> {
        let Some(table) = &self.0 else {
            return Ok(());
        };
        let chain = &table[usize::from(seen.opcode)];
        if chain.is_empty() {
            return Ok(());
        }
        let mut ctx = [0u8; CTX_SIZE];
        ctx[..8].copy_from_slice(&seen.user_data.to_le_bytes());
        ctx[8] = seen.opcode;
        let async_flag = if seen.forced_async { IOSQE_ASYNC } else { 0 };
        ctx[9] = (seen.flags | async_flag) & SQE_VALID_FLAGS;
        ctx[10] = pdu_size(seen.opcode);
        match seen.work {
            Some(super::Work::Fs(work)) => {
                if let Some(how) = fs::open_how(work) {
                    for (i, value) in how.into_iter().enumerate() {
                        ctx[16 + 8 * i..24 + 8 * i].copy_from_slice(&value.to_le_bytes());
                    }
                }
            }
            Some(super::Work::Net(work)) => {
                if let Some(args) = net::socket_args(work) {
                    for (i, value) in args.into_iter().enumerate() {
                        ctx[16 + 4 * i..20 + 4 * i].copy_from_slice(&value.to_le_bytes());
                    }
                } else if let Some(args) = net::connect_args(work) {
                    ctx[16..].copy_from_slice(&args);
                }
            }
            _ => {}
        }
        for filter in chain {
            match filter {
                Filter::Deny => return Err(Errno::EACCES),
                Filter::Program(program) => {
                    if seccomp::execute(program, &ctx) == 0 {
                        return Err(Errno::EACCES);
                    }
                }
            }
        }
        Ok(())
    }
}
