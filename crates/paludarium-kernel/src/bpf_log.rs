//! The text a `bpf(2)` command leaves its caller: where the caller wants
//! it, what of it fits there, and what becomes of the command when it
//! cannot be left.
//!
//! A command leaves its words once it has them all, with [`Log::leave`], or
//! as they come, with a [`Writer`]. Which [`Place`] they go to is settled before the command
//! starts, as a place that makes no sense is an error of its own.
use crate::bpf_verifier::Sink;
use crate::syscalls::Context;
use paludarium_types::{Errno, GuestAddr};
use std::borrow::Cow;

const ENOSPC: Errno = Errno(28);

/// `BPF_LOG_STATS` and `BPF_LOG_FIXED`, and every bit a level may have.
const LEVEL1: u32 = 1;
const LEVEL2: u32 = 2;
const STATS: u32 = 4;
const FIXED: u32 = 8;
const LEVELS: u32 = 15;

/// Where a caller asks for text, as one of its structures says: `log_level`,
/// `log_buf`, `log_size`, and the address of `log_true_size` where the
/// structure it gave has that member. All zeros asks for none.
#[derive(Clone, Copy, Default)]
pub(crate) struct Place {
    pub(crate) level: u32,
    pub(crate) buf: u64,
    pub(crate) size: u32,
    pub(crate) length_at: Option<u64>,
}

impl Place {
    /// A level of known bits, and either no buffer, of size 0, or one of 1
    /// byte to just under 1 GiB with a level that is not 0.
    fn makes_sense(&self) -> bool {
        let buffer = match (self.buf, self.size) {
            (0, 0) => true,
            (0, _) | (_, 0) => false,
            (_, size) => size < 1 << 30 && self.level != 0,
        };
        buffer && self.level & !LEVELS == 0
    }
}

/// Where one command's text goes.
pub(crate) struct Log(Place);

impl Log {
    /// The log of a command whose caller named `places`, its own before
    /// those common to every command: the one with a buffer, or the first
    /// where none has. A place that makes no sense is `EINVAL`, and so are
    /// two buffers that are not the same one, taken the same way.
    pub(crate) fn among(places: &[Place]) -> Result<Log, Errno> {
        let text = |p: &Place| (p.level, p.buf, p.size);
        let mut buffers = places.iter().filter(|p| p.buf != 0);
        let chosen = buffers.next().or(places.first());
        let agree = buffers.all(|p| Some(text(p)) == chosen.map(text));
        if !agree || !places.iter().all(Place::makes_sense) {
            return Err(Errno::EINVAL);
        }
        Ok(Log(chosen.copied().unwrap_or_default()))
    }

    /// Whether the caller asks for any text.
    pub(crate) fn is_asked(&self) -> bool {
        self.0.level != 0
    }

    /// Whether the caller asks for level 1 (`BPF_LOG_LEVEL1`), at which
    /// master explains a refusal after its line.
    pub(crate) fn wants_explanations(&self) -> bool {
        self.0.level & LEVEL1 != 0
    }

    /// Whether the caller asks for the walk's trace as level 1 has it. What
    /// level 2 (`BPF_LOG_LEVEL2`) has in its place is not here yet.
    pub(crate) fn wants_trace(&self) -> bool {
        self.0.level & (LEVEL1 | LEVEL2) == LEVEL1
    }

    /// Whether the caller asks for the verifier's statistics.
    pub(crate) fn wants_statistics(&self) -> bool {
        self.0.level & STATS != 0
    }

    /// Leaves `text`, and gives what [`Writer::leave`] does.
    pub(crate) fn leave<T>(
        &self,
        c: &Context<'_>,
        text: &str,
        outcome: Result<T, Errno>,
    ) -> Result<T, Errno> {
        let mut writer = self.writer(c);
        writer.write_bytes(text.as_bytes());
        writer.leave(outcome)
    }

    /// For a text that comes piece by piece.
    pub(crate) fn writer<'a>(&self, c: &'a Context<'a>) -> Writer<'a> {
        Writer {
            c,
            place: self.0,
            first: 0,
            emptied: false,
            end: 0,
            longest: 0,
            faulted: false,
        }
    }
}

/// The text on its way to the caller's buffer, which is the only place it
/// is kept: it may be far longer than what it goes to. Places in it are
/// counted in bytes from its start.
pub(crate) struct Writer<'a> {
    c: &'a Context<'a>,
    place: Place,
    /// The first byte the buffer still has. Text that does not fit loses
    /// its start, as each byte goes where the one a buffer's size before it
    /// was, but in a fixed log, which is full then.
    first: u64,
    /// Whether nothing is held since the text went back.
    emptied: bool,
    end: u64,
    /// The longest the text was.
    longest: u64,
    faulted: bool,
}

impl Sink for Writer<'_> {
    fn write(&mut self, text: &[u8]) {
        self.write_bytes(text);
    }

    fn back_to(&mut self, at: u64) {
        if at < self.end {
            self.end = at;
            self.emptied |= at < self.first;
            self.first = self.first.min(at);
            if self.place.buf != 0 && !self.emptied {
                self.close();
            }
        }
    }
}

impl Writer<'_> {
    /// Text of any bytes, as the names in a BTF may have.
    pub(crate) fn write_bytes(&mut self, text: &[u8]) {
        if self.place.level == 0 || text.is_empty() {
            return;
        }
        let (size, start) = (u64::from(self.place.size), self.end);
        self.end += text.len() as u64;
        self.longest = self.longest.max(self.end);
        if self.place.buf == 0 {
            return;
        }
        if self.place.level & FIXED != 0 {
            let last = size - 1;
            let room = last.saturating_sub(start).min(text.len() as u64);
            self.put(start.min(last), &text[..room as usize]);
        } else {
            // Where the text went back to before all that is held, a single
            // byte is counted but not written, and is not held either.
            if std::mem::take(&mut self.emptied) && text.len() == 1 {
                self.first = self.end;
                return;
            }
            let mut left = text;
            let mut at = start % size;
            while !left.is_empty() {
                let (piece, rest) = left.split_at(left.len().min((size - at) as usize));
                self.put(at, piece);
                (left, at) = (rest, 0);
            }
            self.first = self.first.max((self.end + 1).saturating_sub(size));
        }
        self.close();
    }

    /// The NUL after the text.
    fn close(&mut self) {
        let size = u64::from(self.place.size);
        let at = if self.place.level & FIXED != 0 {
            self.end.min(size - 1)
        } else {
            self.end % size
        };
        self.put(at, &[0]);
    }

    /// Writes into the buffer, until something there cannot be written.
    fn put(&mut self, at: u64, bytes: &[u8]) {
        self.faulted = self.faulted || self.c.copy_out(self.place.buf + at, bytes) != bytes.len();
    }

    /// Has the text begin where the buffer does, and gives `outcome`, the
    /// command's, unless something went wrong with the log. Of that, what
    /// comes first here is what the caller gets: its length could not be
    /// told (`EFAULT`), the text could not be written (`EFAULT`), or not
    /// all of it fitted (`ENOSPC`), at the longest it was.
    ///
    /// The length is that with its NUL, whatever fitted, and 0 where there
    /// was no text or no level. No text leaves the buffer as it was.
    pub(crate) fn leave<T>(mut self, outcome: Result<T, Errno>) -> Result<T, Errno> {
        let place = self.place;
        let length = match self.longest {
            0 => 0,
            longest => longest + 1,
        };
        let mut fault = None;
        if place.buf != 0 {
            let size = u64::from(place.size);
            let by = self.first % size;
            if by != 0 {
                self.turn(0, by);
                self.turn(by, size);
                self.turn(0, size);
            }
            if self.faulted {
                fault = Some(Errno::EFAULT);
            } else if length > size {
                fault = Some(ENOSPC);
            }
        }
        if let Some(at) = place.length_at {
            let told = u32::try_from(length).unwrap_or(u32::MAX).to_le_bytes();
            if self.c.mem.write(GuestAddr(at), &told).is_err() {
                fault = Some(Errno::EFAULT);
            }
        }
        fault.map_or(outcome, Err)
    }

    /// Turns the buffer's bytes from `from` to `to` around.
    fn turn(&mut self, mut from: u64, mut to: u64) {
        const PIECE: usize = 4096;
        while to - from > 1 && !self.faulted {
            let n = ((to - from) / 2).min(PIECE as u64);
            let (mut low, mut high) = ([0; PIECE], [0; PIECE]);
            let (low, high) = (&mut low[..n as usize], &mut high[..n as usize]);
            for (at, bytes) in [(from, &mut *low), (to - n, &mut *high)] {
                let read = self.c.mem.read(GuestAddr(self.place.buf + at), bytes);
                self.faulted |= read.is_err();
                bytes.reverse();
            }
            if !self.faulted {
                self.put(from, high);
                self.put(to - n, low);
            }
            (from, to) = (from + n, to - n);
        }
    }
}

/// Why a command is refused: its error, and what its log says of it, which
/// is nothing for most.
pub(crate) struct Refusal {
    pub(crate) errno: Errno,
    pub(crate) text: Cow<'static, str>,
}

impl Refusal {
    pub(crate) fn new(errno: Errno, text: impl Into<Cow<'static, str>>) -> Refusal {
        Refusal {
            errno,
            text: text.into(),
        }
    }
}

impl From<Errno> for Refusal {
    fn from(errno: Errno) -> Refusal {
        Refusal::new(errno, "")
    }
}
