//! The structures of `BPF_OBJ_GET_INFO_BY_FD`, `struct bpf_prog_info` and
//! `struct bpf_map_info`, by their fields: what the caller asks with one
//! ([`Asked`]), and what it is told in its place ([`Told`]).
use crate::bpf::{copy_partly, half, tail_zero, word, write};
use crate::syscalls::Context;
use paludarium_types::{Errno, GuestAddr};
use std::ops::Range;

/// A field, by where it is in its structure: of 4 or 8 bytes where it is a
/// number, little-endian.
pub(crate) type Field = Range<usize>;

/// A caller's structure: where it is, and the bytes of it that were read,
/// the rest 0.
pub(crate) struct Asked {
    at: u64,
    len: usize,
    bytes: Vec<u8>,
}

impl Asked {
    /// The structure `attr` names, of which Linux has `size` bytes and the
    /// last field ends at `known`: what the caller has past that must be 0
    /// ([`tail_zero`]). Nothing of the rest is read yet.
    pub(crate) fn new(
        c: &Context<'_>,
        attr: &[u8],
        size: usize,
        known: usize,
    ) -> Result<Self, Errno> {
        let (len, at) = (half(attr, 4) as usize, word(attr, 8));
        tail_zero(c, at, known, len)?;
        Ok(Self {
            at,
            len: len.min(size),
            bytes: vec![0; size],
        })
    }

    /// Reads all of it, as far as its length goes.
    pub(crate) fn read_all(&mut self, c: &Context<'_>) -> Result<(), Errno> {
        self.read(c, 0..self.len)
    }

    /// Reads a field, if the length takes the whole of it.
    pub(crate) fn read_field(&mut self, c: &Context<'_>, field: Field) -> Result<(), Errno> {
        if field.end > self.len {
            return Ok(());
        }
        self.read(c, field)
    }

    fn read(&mut self, c: &Context<'_>, part: Range<usize>) -> Result<(), Errno> {
        let from = GuestAddr(self.at.wrapping_add(part.start as u64));
        c.mem
            .read(from, &mut self.bytes[part])
            .map_err(|_| Errno::EFAULT)
    }

    /// The number in a field of 4 bytes.
    pub(crate) fn number(&self, field: &Field) -> u32 {
        half(&self.bytes, field.start)
    }

    /// The address in a field of 8 bytes.
    pub(crate) fn address(&self, field: &Field) -> u64 {
        word(&self.bytes, field.start)
    }

    /// The answer, which is what was read until it is told otherwise.
    pub(crate) fn answer(self) -> Told {
        Told(self)
    }
}

/// What goes back in the place of an [`Asked`].
pub(crate) struct Told(Asked);

impl Told {
    pub(crate) fn bytes(&mut self, field: Field, bytes: &[u8]) {
        self.0.bytes[field].copy_from_slice(bytes);
    }

    pub(crate) fn numbers<const N: usize>(&mut self, fields: [(Field, u32); N]) {
        for (field, number) in fields {
            self.bytes(field, &number.to_le_bytes());
        }
    }

    pub(crate) fn zero(&mut self, field: Field) {
        self.0.bytes[field].fill(0);
    }

    /// Writes it as far as its length goes, and then that length to the
    /// `union bpf_attr` at `attr`.
    pub(crate) fn give(self, c: &Context<'_>, attr: u64) -> Result<u64, Errno> {
        let Asked { at, len, bytes } = self.0;
        copy_partly(c, at, &bytes[..len])?;
        write(c, attr.wrapping_add(4), &(len as u32).to_le_bytes())?;
        Ok(0)
    }
}
