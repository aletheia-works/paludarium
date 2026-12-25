//! The functions of a program as its loader declares them: `func_info` of
//! `BPF_PROG_LOAD`, a record of 8 bytes for each, which has where the
//! function begins and the ID of its type in the BTF of `prog_btf_fd`
//! (`Documentation/bpf/btf.rst`).
//!
//! Which error comes first and the words of the log are what Linux master
//! answered (`tests/guests/processes/bpf-prog-btf.c`).
use super::{E2BIG, half, word};
use crate::bpf_btf::Btf;
use crate::bpf_verifier::{Declared, Late, UNENDED};
use crate::syscalls::Context;
use paludarium_types::{Errno, GuestAddr};
use std::sync::Arc;

/// `struct bpf_func_info`.
const RECORD: u32 = 8;
/// The largest record a loader may have, as a later Linux's may be longer.
const LARGEST_RECORD: u32 = 252;
/// As many records and more there is no memory for.
const TOO_MANY: u32 = 1 << 28;

/// What a program keeps of its BTF.
pub(super) struct Typed {
    pub(super) btf: Arc<Btf>,
    /// Its records, each where its function is after the rewrites.
    pub(super) records: Vec<[u32; 2]>,
}

impl Typed {
    /// The records as `struct bpf_func_info` has them.
    pub(super) fn bytes(&self) -> Vec<u8> {
        let words = self.records.iter().flatten();
        words.flat_map(|word| word.to_le_bytes()).collect()
    }
}

/// Reads what a load has besides its instructions. Its BTF is looked at,
/// and put in `btf`, only where something in the load is said with it.
/// `func_info_rec_size` is at `record_size_at` in the loader's attributes.
pub(super) fn read(
    c: &Context<'_>,
    attr: &[u8],
    record_size_at: Option<u64>,
    btf: &mut Option<Arc<Btf>>,
) -> Result<Late, (Errno, String)> {
    let (functions, lines, relocations) = (half(attr, 88), half(attr, 104), half(attr, 116));
    if (functions, lines, relocations) == (0, 0, 0) {
        return Ok(Late::default());
    }
    let silent = |errno| (errno, String::new());
    let given = crate::bpf_btf::given(c, half(attr, 72)).map_err(silent)?;
    let declared = match functions {
        0 => None,
        _ => Some(records(c, attr, record_size_at, &given)?),
    };
    *btf = Some(given);
    if relocations != 0 {
        return Err(silent(Errno::EINVAL));
    }
    let refusal = (lines != 0).then(|| {
        let line = "paludarium: line info (line_info) is not taken yet";
        (Errno::EINVAL, line.to_owned())
    });
    Ok(Late { declared, refusal })
}

fn records(
    c: &Context<'_>,
    attr: &[u8],
    record_size_at: Option<u64>,
    btf: &Btf,
) -> Result<Vec<Declared>, (Errno, String)> {
    const EINVAL: Errno = Errno::EINVAL;
    let (size, at, count) = (half(attr, 76), word(attr, 80), half(attr, 88));
    if !(RECORD..=LARGEST_RECORD).contains(&size) || size % 4 != 0 {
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
        match crate::bpf::tail_zero(c, at, RECORD as usize, size as usize) {
            Ok(()) => {}
            Err(E2BIG) => {
                // The loader is told the size of a record here.
                let told = record_size_at
                    .is_none_or(|to| c.mem.write(GuestAddr(to), &RECORD.to_le_bytes()).is_ok());
                let errno = if told { E2BIG } else { Errno::EFAULT };
                return unended(errno, "nonzero tailing record in func info".into());
            }
            Err(errno) => return Err((errno, String::new())),
        }
        let mut record = [0; RECORD as usize];
        c.mem
            .read(GuestAddr(at), &mut record)
            .map_err(|_| (Errno::EFAULT, String::new()))?;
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
