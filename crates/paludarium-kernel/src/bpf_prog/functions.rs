//! The functions and the lines of a program as its loader declares them:
//! `func_info` and `line_info` of `BPF_PROG_LOAD`. The first is a record of
//! 8 bytes for each function, which has where it begins and the ID of its
//! type in the BTF of `prog_btf_fd`; the second one of 16 bytes for each
//! line of the source, whose strings are in the same BTF
//! (`Documentation/bpf/btf.rst`).
//!
//! Which error comes first and the words of the log are what Linux master
//! answered (`tests/guests/processes/bpf-prog-btf.c`).
use super::{E2BIG, half, word};
use crate::bpf_btf::Btf;
use crate::bpf_lines::{Line, Lines};
use crate::bpf_verifier::{Declared, Insn, Late, ReadLines, UNENDED};
use crate::syscalls::Context;
use paludarium_types::{Errno, GuestAddr};
use std::sync::Arc;

/// `struct bpf_func_info`.
const RECORD: u32 = 8;
/// `struct bpf_line_info`.
const LINE_RECORD: u32 = 16;
/// The largest record a loader may have, as a later Linux's may be longer.
const LARGEST_RECORD: u32 = 252;
/// As many records and more there is no memory for.
const TOO_MANY: u32 = 1 << 28;
/// The same for the lines, which are refused as wrong.
const TOO_MANY_LINES: u32 = 1 << 27;

/// What a program keeps of its BTF.
pub(super) struct Typed {
    pub(super) btf: Arc<Btf>,
    /// Its records, each where its function is after the rewrites.
    pub(super) records: Vec<[u32; 2]>,
    /// Its lines, where each begins after them.
    pub(super) lines: Vec<Line>,
}

impl Typed {
    /// The records as `struct bpf_func_info` has them, and the lines as
    /// `struct bpf_line_info` does.
    pub(super) fn bytes(&self) -> [Vec<u8>; 2] {
        let bytes = |words: Vec<u32>| words.into_iter().flat_map(u32::to_le_bytes).collect();
        [
            bytes(self.records.concat()),
            bytes(self.lines.iter().flat_map(|line| line.words()).collect()),
        ]
    }
}

/// Reads what a load has besides its instructions. Its BTF is looked at,
/// and put in `btf`, only where something in the load is said with it.
/// `func_info_rec_size` and `line_info_rec_size` are at `record_sizes_at`
/// in the loader's attributes.
pub(super) fn read<'a>(
    c: &'a Context<'_>,
    attr: &'a [u8],
    [func_size_at, line_size_at]: [Option<u64>; 2],
    insns: &'a [Insn],
    btf: &mut Option<Arc<Btf>>,
) -> Result<Late<'a>, (Errno, String)> {
    let (functions, lines, relocations) = (half(attr, 88), half(attr, 104), half(attr, 116));
    if (functions, lines, relocations) == (0, 0, 0) {
        return Ok(Late::default());
    }
    let silent = |errno| (errno, String::new());
    let given = crate::bpf_btf::given(c, half(attr, 72)).map_err(silent)?;
    let declared = match functions {
        0 => None,
        _ => Some(records(c, attr, func_size_at, &given)?),
    };
    *btf = Some(Arc::clone(&given));
    if relocations != 0 {
        return Err(silent(Errno::EINVAL));
    }
    let read = (lines != 0).then_some(move |starts: &[usize]| {
        let records = line_records(c, attr, line_size_at, insns, starts, &given)?;
        Ok(Lines::new(records, given))
    });
    Ok(Late {
        declared,
        lines: read.map(|read| Box::new(read) as Box<ReadLines<'a>>),
    })
}

/// One record of `known` bytes, of which the loader's have `size`.
/// Something past what is known is `E2BIG` with `line`, and the loader is
/// told the size of a record at `size_at`.
fn record<const N: usize>(
    c: &Context<'_>,
    (at, size): (u64, u32),
    size_at: Option<u64>,
    line: &str,
) -> Result<[u8; N], (Errno, String)> {
    match crate::bpf::tail_zero(c, at, N, size as usize) {
        Ok(()) => {}
        Err(E2BIG) => {
            let known = (N as u32).to_le_bytes();
            let told = size_at.is_none_or(|to| c.mem.write(GuestAddr(to), &known).is_ok());
            return Err((if told { E2BIG } else { Errno::EFAULT }, line.to_owned()));
        }
        Err(errno) => return Err((errno, String::new())),
    }
    let mut record = [0; N];
    match c.mem.read(GuestAddr(at), &mut record) {
        Ok(()) => Ok(record),
        Err(_) => Err((Errno::EFAULT, String::new())),
    }
}

/// Whether a loader's records may be of `size` bytes, where Linux's are of
/// `known`.
fn size_taken(size: u32, known: u32) -> bool {
    (known..=LARGEST_RECORD).contains(&size) && size.is_multiple_of(4)
}

/// The lines of the source: where each begins, after the one before it,
/// and one for the start of each function at least.
fn line_records(
    c: &Context<'_>,
    attr: &[u8],
    size_at: Option<u64>,
    insns: &[Insn],
    starts: &[usize],
    btf: &Btf,
) -> Result<Vec<Line>, (Errno, String)> {
    let refuse = |line: String| Err((Errno::EINVAL, line));
    let (size, from, count) = (half(attr, 92), word(attr, 96), half(attr, 104));
    if count >= TOO_MANY_LINES || !size_taken(size, LINE_RECORD) {
        return refuse(String::new());
    }
    let mut lines: Vec<Line> = Vec::new();
    // How many of the functions have the line they start with.
    let mut begun = 0;
    for n in 0..count {
        let from = from.wrapping_add(u64::from(n) * u64::from(size));
        let tail = format!("nonzero tailing record in line_info{UNENDED}");
        let record: [u8; LINE_RECORD as usize] = record(c, (from, size), size_at, &tail)?;
        let line = Line {
            at: half(&record, 0),
            file: half(&record, 4),
            text: half(&record, 8),
            place: half(&record, 12),
        };
        let (at, before) = (line.at, lines.last().map(|line| line.at));
        let Some(insn) = insns
            .get(at as usize)
            .filter(|_| before.is_none_or(|before| before < at))
        else {
            return refuse(format!(
                "Invalid line_info[{n}].insn_off:{at} (prev_offset:{} prog->len:{})",
                before.unwrap_or(0),
                insns.len()
            ));
        };
        // As the second half of a BPF_LD_IMM64 has none.
        if insn.code == 0 {
            return refuse(format!("Invalid insn code at line_info[{n}].insn_off"));
        }
        if btf.string(line.text).is_none() || btf.string(line.file).is_none() {
            return refuse(format!("Invalid line_info[{n}].line_off or .file_name_off"));
        }
        match starts.get(begun) {
            Some(&start) if start == at as usize => begun += 1,
            Some(&start) if start < at as usize => {
                return refuse(format!("missing bpf_line_info for func#{begun}"));
            }
            _ => {}
        }
        lines.push(line);
    }
    match starts.len() - begun {
        0 => Ok(lines),
        more => refuse(format!(
            "missing bpf_line_info for {more} funcs starting from func#{begun}"
        )),
    }
}

fn records(
    c: &Context<'_>,
    attr: &[u8],
    record_size_at: Option<u64>,
    btf: &Btf,
) -> Result<Vec<Declared>, (Errno, String)> {
    const EINVAL: Errno = Errno::EINVAL;
    let (size, at, count) = (half(attr, 76), word(attr, 80), half(attr, 88));
    if !size_taken(size, RECORD) {
        return Err((EINVAL, format!("invalid func info rec size {size}")));
    }
    if count >= TOO_MANY {
        return Err((Errno::ENOMEM, String::new()));
    }
    // The lines have no end, so what the log has next goes on from them.
    let unended = |errno, line: String| Err((errno, format!("{line}{UNENDED}")));
    let mut functions: Vec<Declared> = Vec::new();
    for n in 0..count {
        let at = at.wrapping_add(u64::from(n) * u64::from(size));
        let tail = format!("nonzero tailing record in func info{UNENDED}");
        let record: [u8; RECORD as usize] = record(c, (at, size), record_size_at, &tail)?;
        let (at, type_id) = (half(&record, 0), half(&record, 4));
        match functions.last() {
            None if at != 0 => {
                let line = format!("nonzero insn_off {at} for the first func info record");
                return unended(EINVAL, line);
            }
            Some(Declared { at: before, .. }) if at <= *before => {
                let line = format!(
                    "same or smaller insn offset ({at}) than previous func info record ({before})"
                );
                return unended(EINVAL, line);
            }
            _ => {}
        }
        let Some(function) = btf.function(type_id) else {
            let line = format!("invalid type id {} in func info", type_id as i32);
            return unended(EINVAL, line);
        };
        let name: String = function.name.iter().map(|&b| char::from(b)).collect();
        functions.push(Declared {
            at,
            type_id,
            name: name.into(),
            global: function.global,
        });
    }
    Ok(functions)
}
