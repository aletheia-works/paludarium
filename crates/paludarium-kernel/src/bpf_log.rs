//! The text a `bpf(2)` command leaves its caller: where the caller wants
//! it, what of it fits there, and what becomes of the command when it
//! cannot be left.
//!
//! A command collects its words whole and leaves them once, with
//! [`Log::leave`]. Which [`Place`] they go to is settled before the command
//! starts, as a place that makes no sense is an error of its own.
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

    /// What lands in the buffer of `text`, one after the other from its
    /// start. Text that fits is there at once, with its NUL. Of longer text
    /// the start fills the buffer first. Then a fixed log has that start cut
    /// for its NUL, and any other the end of the text. Each matters only
    /// where the buffer runs into memory that cannot be written.
    fn writes(&self, text: &[u8]) -> Vec<Vec<u8>> {
        let ended = |part: &[u8]| [part, &[0]].concat();
        let size = self.size as usize;
        if text.len() < size {
            return vec![ended(text)];
        }
        let kept = if self.level & FIXED != 0 {
            &text[..size - 1]
        } else {
            &text[text.len() + 1 - size..]
        };
        vec![text[..size].to_vec(), ended(kept)]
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

    /// Leaves `text`, and gives `outcome`, the command's, unless something
    /// went wrong with the log. Of that, what comes first here is what the
    /// caller gets: its length could not be told (`EFAULT`), the text could
    /// not be written (`EFAULT`), or not all of it fitted (`ENOSPC`).
    ///
    /// The length is the whole text's with its NUL, whatever fitted, and 0
    /// where there is no text or no level. No text leaves the buffer as it
    /// was.
    pub(crate) fn leave<T>(
        &self,
        c: &Context<'_>,
        text: &str,
        outcome: Result<T, Errno>,
    ) -> Result<T, Errno> {
        self.leave_over(c, text.as_bytes().to_vec(), text.len(), outcome)
    }

    /// [`Log::leave`] of the first `end` bytes of `written`, the rest being
    /// what a longer text had there before it was taken back, all of which
    /// had to fit: the length is the longest the text was.
    pub(crate) fn leave_over<T>(
        &self,
        c: &Context<'_>,
        written: Vec<u8>,
        end: usize,
        outcome: Result<T, Errno>,
    ) -> Result<T, Errno> {
        let place = &self.0;
        let silent = written.is_empty() || place.level == 0;
        let length = if silent { 0 } else { written.len() + 1 };
        let mut fault = None;
        if !silent && place.buf != 0 {
            let text = if length > place.size as usize {
                &written[..end]
            } else {
                &written[..]
            };
            let written = place
                .writes(text)
                .iter()
                .all(|part| c.copy_out(place.buf, part) == part.len());
            if !written {
                fault = Some(Errno::EFAULT);
            } else if length > place.size as usize {
                fault = Some(ENOSPC);
            }
        }
        if let Some(at) = place.length_at {
            let told = u32::try_from(length).unwrap_or(u32::MAX).to_le_bytes();
            if c.mem.write(GuestAddr(at), &told).is_err() {
                fault = Some(Errno::EFAULT);
            }
        }
        fault.map_or(outcome, Err)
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
