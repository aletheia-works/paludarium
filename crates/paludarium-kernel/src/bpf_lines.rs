//! The lines of the source that a program was made from, as its loader
//! gives them with it: `line_info` of `BPF_PROG_LOAD`, whose records name
//! strings of the program's BTF (`Documentation/bpf/btf.rst`). The
//! verifier's log has them beside the instructions.
//!
//! How the log writes them is what Linux master's logs were seen to have
//! (`tests/guests/processes/bpf-prog-btf.c`).
//!
//! A text here has a character for each byte, as the log is made of them.
use crate::bpf_btf::Btf;
use crate::bpf_verifier::Declared;
use std::ops::Range;
use std::sync::Arc;

/// Where a line of the source begins (`struct bpf_line_info`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Line {
    /// Its first instruction.
    pub(crate) at: u32,
    /// The name of its file and its text, in the strings of the BTF.
    pub(crate) file: u32,
    pub(crate) text: u32,
    /// Its number, and in the [`COLUMN_BITS`] lowest bits the column.
    pub(crate) place: u32,
}

const COLUMN_BITS: u32 = 10;

impl Line {
    pub(crate) fn number(self) -> u32 {
        self.place >> COLUMN_BITS
    }

    fn column(self) -> u32 {
        self.place & ((1 << COLUMN_BITS) - 1)
    }

    /// The record as Linux has it.
    pub(crate) fn words(self) -> [u32; 4] {
        [self.at, self.file, self.text, self.place]
    }
}

/// The lines of a program, in the order of their instructions.
pub(crate) struct Lines {
    pub(crate) records: Vec<Line>,
    btf: Arc<Btf>,
}

impl std::fmt::Debug for Lines {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.records.fmt(f)
    }
}

impl PartialEq for Lines {
    fn eq(&self, other: &Lines) -> bool {
        self.records == other.records && self.btf.id() == other.btf.id()
    }
}
impl Eq for Lines {}

/// The columns a line is cut to with its number and what is around that,
/// and what it ends in then.
const WIDTH: usize = 90;
/// The marker before a number, and the bar after it.
const MARGINS: usize = 9;
const CUT: &str = "...";
/// The most bytes of a piece of the log, what is past them left out, the
/// newline too. Only the names and texts of lines get there.
const PIECE: usize = 2047;
/// Where the tabs stop.
const TAB: usize = 8;

fn is_blank(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == 0x0b
}

fn characters(bytes: &[u8]) -> String {
    bytes.iter().map(|&byte| char::from(byte)).collect()
}

/// `text`, as long as a piece of the log may be.
fn piece(mut text: String) -> String {
    if let Some((end, _)) = text.char_indices().nth(PIECE) {
        text.truncate(end);
    }
    text
}

/// `text` with spaces for its tabs.
fn without_tabs(text: &[u8]) -> String {
    let mut out = String::new();
    let mut column = 0;
    for &byte in text {
        let width = if byte == b'\t' { TAB - column % TAB } else { 1 };
        match byte {
            b'\t' => out.extend(std::iter::repeat_n(' ', width)),
            _ => out.push(char::from(byte)),
        }
        column += width;
    }
    out
}

impl Lines {
    pub(crate) fn new(records: Vec<Line>, btf: Arc<Btf>) -> Lines {
        Lines { records, btf }
    }

    /// The line of the instruction at `at`: the last that begins by then.
    pub(crate) fn of(&self, at: usize) -> Option<Line> {
        let after = self.records.partition_point(|line| line.at as usize <= at);
        Some(self.records[after.checked_sub(1)?])
    }

    fn string(&self, at: u32) -> &[u8] {
        self.btf.string(at).unwrap_or_default()
    }

    /// The name of a line's file, all of it.
    fn file(&self, line: Line) -> &[u8] {
        self.string(line.file)
    }

    /// The same without its directories.
    fn base_name(&self, line: Line) -> String {
        let name = self.file(line).rsplit(|&byte| byte == b'/').next();
        characters(name.unwrap_or_default())
    }

    /// Whether two lines are the same one for the trace, which goes by
    /// where they are and not by what they say.
    pub(crate) fn alike(&self, a: Line, b: Line) -> bool {
        a.number() == b.number() && self.file(a) == self.file(b)
    }

    /// What the trace has before a line's first instruction.
    pub(crate) fn traced(&self, line: Line) -> String {
        let text = self.string(line.text);
        let start = text.iter().position(|&byte| !is_blank(byte));
        let text = piece(characters(&text[start.unwrap_or(text.len())..]));
        let (file, number) = (self.base_name(line), line.number());
        format!("; {text}{}", piece(format!(" @ {file}:{number}\n")))
    }
}

/// What is known of where a program's instructions come from, for the
/// explanation of a refusal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Source {
    /// Where each function starts, and what the loader says of each, or
    /// nothing.
    pub(crate) starts: Vec<usize>,
    pub(crate) declared: Vec<Declared>,
    pub(crate) lines: Option<Arc<Lines>>,
}

/// The lines of the source written before and after the one that an
/// explanation is about.
const AROUND: i64 = 2;

impl Source {
    /// The function that has the instruction at `at`.
    fn function(&self, at: usize) -> usize {
        self.starts.partition_point(|&start| start <= at).max(1) - 1
    }

    /// The instructions of function `f`.
    fn body(&self, f: usize) -> Range<usize> {
        let start = self.starts.get(f).copied().unwrap_or(0);
        start..self.starts.get(f + 1).copied().unwrap_or(usize::MAX)
    }

    /// The place of the instruction at `at` and, where the source is known,
    /// the lines around it, with `mark` under the one it is of: as the
    /// place alone has it, or with another margin. `mark` gets how wide the
    /// line's number is and how far its text goes in.
    pub(crate) fn place(
        &self,
        at: usize,
        mark: impl Fn(Option<(usize, usize)>) -> String,
    ) -> String {
        let named = self.lines.as_deref().and_then(|lines| {
            let line = lines.of(at)?;
            Some((lines, line, lines.base_name(line))).filter(|(.., file)| !file.is_empty())
        });
        let Some((lines, line, file)) = named else {
            return format!("  insn {at}\n{}", mark(None));
        };
        let f = self.function(at);
        let name = self.declared.get(f).map(|f| format!("{} @ ", f.name));
        let mut out = piece(format!(
            "  {}{file}:{}:{}\n",
            name.unwrap_or_default(),
            line.number(),
            line.column()
        ));
        let text = lines.string(line.text);
        if text.is_empty() {
            return out + &mark(None);
        }
        let body = self.body(f);
        let near = |number: i64| {
            let of_it = lines.records.iter().filter(|other| {
                body.contains(&(other.at as usize))
                    && i64::from(other.number()) == number
                    && lines.file(**other) == lines.file(line)
            });
            of_it
                .map(|other| lines.string(other.text))
                .find(|text| !text.is_empty())
        };
        let number = i64::from(line.number());
        let digits = (number + AROUND).to_string().len();
        let width = WIDTH - MARGINS - digits;
        out += "  Source context:\n";
        for n in number - AROUND..=number + AROUND {
            if n < 1 {
                out += "  \n";
            } else {
                let mut text = near(n).map_or_else(|| CUT.to_owned(), without_tabs);
                if text.chars().count() > width {
                    text = text.chars().take(width - CUT.len()).collect::<String>() + CUT;
                }
                let marker = if n == number { ">>> " } else { "    " };
                out += &format!("  {marker}{n:>digits$} | {text}\n");
            }
            if n == number {
                let blanks = text.iter().take_while(|&&byte| is_blank(byte)).count();
                let indent = without_tabs(&text[..blanks]).len();
                // No further in than the last column of a text.
                out += &mark(Some((digits, indent.min(width - 1))));
            }
        }
        out
    }
}
