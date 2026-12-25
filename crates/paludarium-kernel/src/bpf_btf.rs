//! BTF, the types of a program and its maps (`Documentation/bpf/btf.rst`,
//! `include/uapi/linux/btf.h`): `BPF_BTF_LOAD` with the check of what it is
//! given ([`check`], [`walk`]), and the object that a descriptor of it
//! holds, with its ID and its `BPF_OBJ_GET_INFO_BY_FD`.
//!
//! Which error comes first and the words of the log are what Linux master
//! answered (`tests/guests/processes/bpf-prog.c`, the test below). It has
//! the kernel's own types as the first of its BTFs; there are none here.
use crate::bpf::{check_attr, copy_partly, half, not_an_object, word};
use crate::bpf_ids::Ids;
use crate::bpf_info::Asked;
use crate::bpf_log::Log;
use crate::syscalls::Context;
use paludarium_host::{FileHandle, FileStat};
use paludarium_types::{Errno, GuestAddr};

use std::sync::Arc;

mod check;
mod walk;

/// `struct btf_type`, which every type begins with.
const ONCE: usize = 12;

/// What a type is (`BTF_KIND_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum Kind {
    Int = 1,
    Ptr,
    Array,
    Struct,
    Union,
    Enum,
    Fwd,
    Typedef,
    Volatile,
    Const,
    Restrict,
    Func,
    FuncProto,
    Var,
    Datasec,
    Float,
    DeclTag,
    TypeTag,
    Enum64,
    LocParam,
    LocProto,
    Locsec,
}

/// Every kind in the order of its number, from 1 on: its name in the log,
/// the bytes it has after [`ONCE`], and those of each part it counts.
const KINDS: [(Kind, &str, usize, usize); 22] = [
    (Kind::Int, "INT", 4, 0),
    (Kind::Ptr, "PTR", 0, 0),
    (Kind::Array, "ARRAY", 12, 0),
    (Kind::Struct, "STRUCT", 0, 12),
    (Kind::Union, "UNION", 0, 12),
    (Kind::Enum, "ENUM", 0, 8),
    (Kind::Fwd, "FWD", 0, 0),
    (Kind::Typedef, "TYPEDEF", 0, 0),
    (Kind::Volatile, "VOLATILE", 0, 0),
    (Kind::Const, "CONST", 0, 0),
    (Kind::Restrict, "RESTRICT", 0, 0),
    (Kind::Func, "FUNC", 0, 0),
    (Kind::FuncProto, "FUNC_PROTO", 0, 8),
    (Kind::Var, "VAR", 4, 0),
    (Kind::Datasec, "DATASEC", 0, 12),
    (Kind::Float, "FLOAT", 0, 0),
    (Kind::DeclTag, "DECL_TAG", 4, 0),
    (Kind::TypeTag, "TYPE_TAG", 0, 0),
    (Kind::Enum64, "ENUM64", 0, 12),
    (Kind::LocParam, "LOC_PARAM", 4, 4),
    (Kind::LocProto, "LOC_PROTO", 0, 4),
    (Kind::Locsec, "LOCSEC", 0, 12),
];

impl Kind {
    fn of(number: u32) -> Option<Self> {
        let n = (number as usize).checked_sub(1)?;
        KINDS.get(n).map(|k| k.0)
    }

    fn name(self) -> &'static str {
        KINDS[self as usize - 1].1
    }

    fn sizes(self) -> (usize, usize) {
        let (_, _, once, each) = KINDS[self as usize - 1];
        (once, each)
    }

    /// The bytes after [`ONCE`] of a type that counts `count` parts.
    fn more(self, count: u32) -> usize {
        let (once, each) = self.sizes();
        once + each * count as usize
    }
}

/// A type of a BTF, as its bytes have it.
struct Type<'a> {
    id: u32,
    name: u32,
    info: u32,
    kind: Kind,
    /// Its size, or the ID of the type it refers to.
    size: u32,
    /// What comes after the first [`ONCE`] bytes.
    more: &'a [u8],
}

impl Type<'_> {
    /// How many parts it has (`vlen`).
    fn count(&self) -> u32 {
        self.info & 0xff_ffff
    }

    /// Its `kind_flag`.
    fn flagged(&self) -> bool {
        self.info >> 31 != 0
    }

    /// The `n`th number after the first [`ONCE`] bytes.
    fn word(&self, n: usize) -> u32 {
        half(self.more, n * 4)
    }
}

/// The type `id` of those that begin where `at` says; none for `void`, which
/// is 0, and past the last.
fn type_at<'a>(data: &'a [u8], at: &[u32], id: u32) -> Option<Type<'a>> {
    let from = &data[*at.get(id as usize).filter(|_| id != 0)? as usize..];
    let info = half(from, 4);
    let kind = Kind::of(info >> 24 & 0x7f)?;
    Some(Type {
        id,
        name: half(from, 0),
        info,
        kind,
        size: half(from, 8),
        more: &from[ONCE..ONCE + kind.more(info & 0xff_ffff)],
    })
}

fn until_nul(text: &[u8]) -> &[u8] {
    text.split(|&b| b == 0).next().unwrap_or_default()
}

/// A BTF that was taken.
struct Types {
    data: Vec<u8>,
    /// Where in it each type begins, by its ID, and the strings.
    at: Vec<u32>,
    strings: std::ops::Range<usize>,
}

/// `BTF_FUNC_GLOBAL`, a function's linkage.
const GLOBAL: u32 = 1;

const CAP_BPF: u64 = 1 << 39;
const CAP_SYS_ADMIN: u64 = 1 << 21;
const E2BIG: Errno = Errno(7);
const ESPIPE: Errno = Errno(29);
/// `BPF_F_TOKEN_FD`.
const TOKEN_FD: u32 = 1 << 16;
/// The largest BTF there may be.
const MAX_SIZE: u32 = 16 << 20;

/// A BTF with its ID, which descriptors hold.
pub(crate) struct Btf {
    id: u32,
    types: Types,
    ids: Arc<Ids<Btf>>,
}

impl Drop for Btf {
    fn drop(&mut self) {
        self.ids.free(self.id);
    }
}

/// `BPF_BTF_LOAD`: a descriptor of the BTF of `btf_size` bytes at `btf`.
/// A refused one, or one whose log could not be left, takes no ID.
pub(crate) fn load(c: &mut Context<'_>, attr: &[u8], log: &Log) -> Result<u64, Errno> {
    // Who may not load it is not told how long the log would be.
    let size = allowed_size(c, attr)?;
    let mut writer = log.writer(c);
    let checked = crate::bpf::read_bytes(c, word(attr, 0), size).and_then(|data| {
        let mut to = |text: &[u8]| writer.write_bytes(text);
        let to = log.is_asked().then_some(&mut to as &mut dyn FnMut(&[u8]));
        check::check(data, &mut check::Report { to })
    });
    let types = writer.leave(checked)?;
    let ids = Arc::clone(&c.processes.bpf_btfs);
    let btf = c.processes.bpf_btfs.publish(|id| Btf { id, types, ids })?;
    new_fd(c, btf)
}

/// The size of the BTF to load, where the caller may load one so large.
fn allowed_size(c: &Context<'_>, attr: &[u8]) -> Result<u32, Errno> {
    let (size, flags) = (half(attr, 16), half(attr, 32));
    if flags & TOKEN_FD != 0 {
        // No file is a BPF token.
        return Err(not_an_object(c, half(attr, 36)));
    }
    if !c.process.credentials.capable(CAP_BPF) && !c.process.credentials.capable(CAP_SYS_ADMIN) {
        return Err(Errno::EPERM);
    }
    if size > MAX_SIZE {
        return Err(E2BIG);
    }
    Ok(size)
}

/// What is wrong with the attributes of a load, before its log is looked
/// at: something past `btf_token_fd`, or a flag there is not.
pub(crate) fn check_load(attr: &[u8]) -> Result<(), Errno> {
    check_attr(attr, 40)?;
    if half(attr, 32) & !TOKEN_FD != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// `BPF_BTF_GET_FD_BY_ID`: a new descriptor of the BTF with this ID, for
/// `CAP_SYS_ADMIN` alone.
pub(crate) fn fd_by_id(c: &mut Context<'_>, attr: &[u8]) -> Result<u64, Errno> {
    // Past fd_by_id_token_fd.
    check_attr(attr, 16)?;
    let flags = half(attr, 8);
    if flags & !TOKEN_FD != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & TOKEN_FD != 0 {
        return Err(not_an_object(c, half(attr, 12)));
    }
    if !c.process.credentials.capable(CAP_SYS_ADMIN) {
        return Err(Errno::EPERM);
    }
    let btf = c.processes.bpf_btfs.find(half(attr, 0));
    new_fd(c, btf.ok_or(Errno::ENOENT)?)
}

/// The BTF a descriptor holds: `EBADF` for none, `EINVAL` for another file.
pub(crate) fn given(c: &Context<'_>, fd: u32) -> Result<Arc<Btf>, Errno> {
    let file = c.files.descriptor(u64::from(fd))?.file;
    of_file(&file).map(Arc::clone).ok_or(Errno::EINVAL)
}

/// A function's type in a BTF.
pub(crate) struct Function<'a> {
    pub(crate) name: &'a [u8],
    pub(crate) global: bool,
}

impl Btf {
    pub(crate) fn id(&self) -> u32 {
        self.id
    }

    /// The function that type `id` is, if it is one.
    pub(crate) fn function(&self, id: u32) -> Option<Function<'_>> {
        let Types { data, at, strings } = &self.types;
        let t = type_at(data, at, id).filter(|t| t.kind == Kind::Func)?;
        Some(Function {
            name: until_nul(&data[strings.start + t.name as usize..]),
            global: t.count() == GLOBAL,
        })
    }

    /// The string at `at` in the BTF's, or none where they end before.
    pub(crate) fn string(&self, at: u32) -> Option<&[u8]> {
        let strings = &self.types.data[self.types.strings.clone()];
        strings
            .get(at as usize..)
            .filter(|s| !s.is_empty())
            .map(until_nul)
    }
}

fn new_fd(c: &mut Context<'_>, btf: Arc<Btf>) -> Result<u64, Errno> {
    let file = BtfFile {
        btf,
        status: Default::default(),
    };
    c.files
        .install(Arc::new(file), true, c.group.nofile())
        .map(u64::from)
}

/// The open file of a BTF, which can only be asked about.
pub(crate) struct BtfFile {
    btf: Arc<Btf>,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
}

/// The BTF of `file`, if it is a BTF's.
pub(crate) fn of_file(file: &Arc<dyn FileHandle>) -> Option<&Arc<Btf>> {
    let file = file.as_any()?.downcast_ref::<BtfFile>()?;
    Some(&file.btf)
}

/// What its fdinfo has of a BTF.
pub(crate) fn fdinfo(file: &Arc<dyn FileHandle>) -> Option<Vec<u8>> {
    Some(format!("btf_id:\t{}\n", of_file(file)?.id).into_bytes())
}

/// `struct bpf_btf_info`.
mod field {
    use crate::bpf_info::Field;
    pub(super) const BTF: Field = 0..8;
    pub(super) const BTF_SIZE: Field = 8..12;
    pub(super) const ID: Field = 12..16;
    pub(super) const NAME: Field = 16..24;
    pub(super) const NAME_LEN: Field = 24..28;
    pub(super) const KERNEL_BTF: Field = 28..32;
    pub(super) const SIZE: usize = 32;
}

/// `BPF_OBJ_GET_INFO_BY_FD` of a BTF: as much of its bytes as `btf_size`
/// asks for go to `btf`, and an empty name to `name`, as only the kernel's
/// own have one.
pub(crate) fn info(c: &Context<'_>, btf: &Btf, attr: &[u8], at: u64) -> Result<u64, Errno> {
    let mut asked = Asked::new(c, attr, field::SIZE, field::SIZE)?;
    asked.read_all(c)?;
    let data = &btf.types.data;
    let wanted = asked.number(&field::BTF_SIZE) as usize;
    copy_partly(
        c,
        asked.address(&field::BTF),
        &data[..wanted.min(data.len())],
    )?;
    let (name, name_len) = (asked.address(&field::NAME), asked.number(&field::NAME_LEN));
    if (name == 0) != (name_len == 0) {
        return Err(Errno::EINVAL);
    }
    if name != 0 {
        c.mem
            .write(GuestAddr(name), &[0])
            .map_err(|_| Errno::EFAULT)?;
    }
    let mut told = asked.answer();
    told.numbers([
        (field::BTF_SIZE, data.len() as u32),
        (field::ID, btf.id),
        (field::NAME_LEN, 0),
        (field::KERNEL_BTF, 0),
    ]);
    told.give(c, at)
}

impl FileHandle for BtfFile {
    fn operations(&self) -> paludarium_host::Operations {
        paludarium_host::Operations::Neither
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    fn read(&self, _: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }
    fn write(&self, _: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EBADF)
    }
    fn seek(&self, _: i64, _: u32) -> Result<u64, Errno> {
        Err(ESPIPE)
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
        self.status.of(0)
    }
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::check::{Report, check};
    use paludarium_types::Errno;

    /// BTFs that Linux master was given and what it answered, one a line: the
    /// error, 0 for none, the FNV-1a hash of the log at level 1, the BTF, and
    /// the log's last line.
    const MEASURED: &str = include_str!("bpf_btf/measured.txt");

    fn bytes(hex: &str) -> Vec<u8> {
        let digits = hex.as_bytes().chunks(2);
        digits
            .filter_map(|two| u8::from_str_radix(std::str::from_utf8(two).ok()?, 16).ok())
            .collect()
    }

    #[test]
    fn every_btf_is_answered_as_master_answers_it() {
        for line in MEASURED.lines() {
            let mut fields = line.splitn(4, ' ');
            let mut field = || fields.next().unwrap_or_default();
            let (errno, hash, btf, last) = (field(), field(), bytes(field()), field());
            let mut log = Vec::new();
            let mut to = |text: &[u8]| log.extend_from_slice(text);
            let logged = check(btf.clone(), &mut Report { to: Some(&mut to) }).err();
            let silent = check(btf, &mut Report { to: None }).err();
            assert_eq!(logged, silent, "{last}");
            assert_eq!(logged.map_or(0, |Errno(e)| e).to_string(), errno, "{last}");
            let sum = log.iter().fold(0xcbf2_9ce4_8422_2325_u64, |sum, &byte| {
                (sum ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
            });
            let text = String::from_utf8_lossy(&log);
            assert_eq!(format!("{sum:x}"), hash, "{last}\n{text}");
        }
    }

    #[test]
    fn there_are_as_many_types_as_master_takes() {
        // Pointers to void, in a BTF with the empty name alone.
        let pointers = |n: u32| {
            let len = n * 12;
            let header = [0x0001_eb9f, 24, 0, len, len, 1];
            let pointer = [0, 2 << 24, 0];
            let words = header
                .into_iter()
                .chain(pointer.into_iter().cycle().take(n as usize * 3));
            let mut btf: Vec<u8> = words.flat_map(u32::to_le_bytes).collect();
            btf.push(0);
            check(btf, &mut Report { to: None }).err()
        };
        assert_eq!(pointers(1_048_574), None);
        assert_eq!(pointers(1_048_575), Some(super::E2BIG));
    }
}
