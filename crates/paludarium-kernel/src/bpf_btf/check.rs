//! What a BTF must be to be taken: its header and sections, each of its
//! types by itself, and then what the types refer to. The rules are those of
//! `Documentation/bpf/btf.rst`; where it leaves something open (which of two
//! faults is told, and with what words), they are what Linux master answered.
use super::{Kind, ONCE, Type};
use paludarium_types::Errno;
use std::collections::BTreeMap;
use std::io::Write;

pub(super) const EEXIST: Errno = Errno(17);
pub(super) const E2BIG: Errno = Errno(7);
const ENOTSUPP: Errno = Errno(524);

const MAGIC: u32 = 0xeb9f;
const VERSION: u32 = 1;
/// `struct btf_header` in full, and without the layout section's members.
const HEADER: usize = 32;
/// `BTF_MAX_TYPE`: there are fewer types than this, `void` among them.
const MAX_TYPES: usize = 0xf_ffff;
/// How many types deep a walk along references may go.
pub(super) const MAX_DEPTH: usize = 32;
/// The most a log takes of one piece of text.
const PIECE: usize = 2047;

/// What takes a piece of the log.
pub(super) type Taker<'a> = &'a mut dyn FnMut(&[u8]);

/// The log of a check: pieces of text, which are bytes, as the names in a
/// BTF may be any. They are only put together where someone reads them.
pub(super) struct Report<'a> {
    pub(super) to: Option<Taker<'a>>,
}

impl Report<'_> {
    fn say(&mut self, put_together: impl FnOnce(&mut Vec<u8>) -> std::io::Result<()>) {
        let Some(to) = &mut self.to else { return };
        let mut piece = Vec::new();
        if put_together(&mut piece).is_ok() {
            piece.truncate(PIECE);
            to(&piece);
        }
    }

    /// The last words on a BTF that is refused with `errno`.
    fn refuse<T>(&mut self, errno: Errno, why: std::fmt::Arguments<'_>) -> Result<T, Errno> {
        self.say(|text| text.write_fmt(why));
        Err(errno)
    }
}

/// Where a section is, from the end of the header on.
#[derive(Clone, Copy)]
struct Section {
    at: u32,
    len: u32,
}

/// Checks the header and gives the type and the string section, as places in
/// `data`.
fn sections(data: &[u8], report: &mut Report<'_>) -> Result<[std::ops::Range<usize>; 2], Errno> {
    const EINVAL: Errno = Errno::EINVAL;
    let number = |at: usize| super::half(data, at);
    if data.len() < 8 {
        return report.refuse(EINVAL, format_args!("hdr_len not found"));
    }
    let len = number(4) as usize;
    let Some(given) = data.get(..len) else {
        return report.refuse(EINVAL, format_args!("btf_header not found"));
    };
    let (known, newer) = given.split_at(len.min(HEADER));
    if newer.iter().any(|&b| b != 0) {
        return report.refuse(E2BIG, format_args!("Unsupported btf_header"));
    }
    // A header may be an older, shorter one.
    let mut header = [0; HEADER];
    header[..known.len()].copy_from_slice(known);
    let number = |at: usize| super::half(&header, at);
    let (magic, version, flags) = (number(0) & 0xffff, header[2], header[3]);
    let section = |at: usize| Section {
        at: number(at),
        len: number(at + 4),
    };
    let (types, strings, layout) = (section(8), section(16), section(24));
    report.say(|text| {
        writeln!(text, "magic: {magic:#x}")?;
        writeln!(text, "version: {version}")?;
        writeln!(text, "flags: {flags:#x}")?;
        writeln!(text, "hdr_len: {}", number(4))?;
        writeln!(text, "type_off: {}\ntype_len: {}", types.at, types.len)?;
        writeln!(text, "str_off: {}\nstr_len: {}", strings.at, strings.len)?;
        if len >= HEADER {
            writeln!(
                text,
                "layout_off: {}\nlayout_len: {}",
                layout.at, layout.len
            )?;
        }
        writeln!(text, "btf_total_size: {}", data.len())
    });
    if magic != MAGIC {
        return report.refuse(EINVAL, format_args!("Invalid magic"));
    }
    if u32::from(version) != VERSION {
        return report.refuse(ENOTSUPP, format_args!("Unsupported version"));
    }
    if flags != 0 {
        return report.refuse(ENOTSUPP, format_args!("Unsupported flags"));
    }
    let room = data.len() - len;
    if room == 0 {
        return report.refuse(EINVAL, format_args!("No data"));
    }
    let mut all = vec![types, strings];
    if layout.len != 0 {
        all.push(layout);
    }
    if let Err(why) = side_by_side(all, room as u32) {
        return report.refuse(EINVAL, format_args!("{why}"));
    }
    let place = |s: Section| len + s.at as usize..len + s.at as usize + s.len as usize;
    let words = &data[place(strings)];
    let end = strings.at + strings.len;
    for (wrong, why) in [
        (
            end as usize != room && len < HEADER,
            "String section is not at the end",
        ),
        (
            words.first() != Some(&0) || words.last() != Some(&0),
            "Invalid string section",
        ),
        (
            layout.len != 0 && layout.at % 4 != 0,
            "Unaligned layout_off",
        ),
        (matches!(layout.len, 1..=3), "Layout section is too small"),
        (layout.len % 4 != 0, "layout_len is not multiple of 4"),
        (types.at % 4 != 0, "Unaligned type_off"),
        (types.len == 0, "No type found"),
    ] {
        if wrong {
            return report.refuse(EINVAL, format_args!("{why}"));
        }
    }
    Ok([place(types), place(strings)])
}

/// Whether the sections, in the order they are in, fill the `room` after the
/// header with nothing between them.
fn side_by_side(mut all: Vec<Section>, room: u32) -> Result<(), &'static str> {
    // By where they begin and then by length, as differences of 32 bits tell.
    let sign = |a: u32, b: u32| (a.wrapping_sub(b) as i32).signum();
    for last in (1..all.len()).rev() {
        for n in 0..last {
            let (a, b) = (all[n], all[n + 1]);
            if (sign(a.at, b.at), sign(a.len, b.len)) > (0, 0) {
                all.swap(n, n + 1);
            }
        }
    }
    let mut end = 0;
    for section in all {
        if section.at > room {
            return Err("Invalid section offset");
        }
        if section.at > end {
            return Err("Unsupported section found");
        }
        if section.at < end {
            return Err("Section overlap found");
        }
        if section.len > room - end {
            return Err("Total section length too long");
        }
        end += section.len;
    }
    if end < room {
        return Err("Unsupported section found");
    }
    Ok(())
}

/// What a type must be by itself, and what is said of one that is not.
type Rule = (fn(&Checked<'_>, &Type<'_>) -> bool, &'static str);

const NO_COUNT: Rule = (|_, t| t.count() == 0, "vlen != 0");
const NO_FLAG: Rule = (|_, t| !t.flagged(), "Invalid btf_info kind_flag");
const NAMED: Rule = (|all, t| all.is_word(t.name), "Invalid name");
const NAMED_OR_NOT: Rule = (|all, t| t.name == 0 || all.is_word(t.name), "Invalid name");
/// A tag's, which may be any text.
const TEXT: Rule = (|all, t| all.is_text(t.name), "Invalid name");
const NAMELESS: Rule = (|_, t| t.name == 0, "Invalid name");
/// The ID of a type, or 0 for `void`.
const REFERS: Rule = (
    |_, t| t.size == 0 || may_be_a_type(t.size),
    "Invalid type_id",
);

/// Whether there may be a type `id` at all, as far as one alone tells.
fn may_be_a_type(id: u32) -> bool {
    id != 0 && id as usize <= MAX_TYPES
}

/// The rules of each kind, in the order master goes by.
fn rules(kind: Kind) -> &'static [Rule] {
    match kind {
        Kind::Struct | Kind::Union => &[NAMED_OR_NOT],
        Kind::Int => &[NO_COUNT, NO_FLAG],
        Kind::Ptr | Kind::Volatile | Kind::Const | Kind::Restrict => {
            &[NO_COUNT, NO_FLAG, REFERS, NAMELESS]
        }
        Kind::Typedef => &[NO_COUNT, NO_FLAG, REFERS, NAMED],
        Kind::Var => &[NO_COUNT, NO_FLAG, NAMED],
        Kind::TypeTag => &[NO_COUNT, REFERS, TEXT],
        Kind::Array => &[
            NAMELESS,
            NO_COUNT,
            NO_FLAG,
            (|_, t| t.size == 0, "size != 0"),
        ],
        Kind::Enum | Kind::Enum64 => &[
            (|_, t| matches!(t.size, 1 | 2 | 4 | 8), "Unexpected size"),
            NAMED_OR_NOT,
        ],
        Kind::Fwd => &[NO_COUNT, (|_, t| t.size == 0, "type != 0"), NAMED],
        Kind::Func => &[
            NAMED,
            (|_, t| t.count() <= 1, "Invalid func linkage"),
            NO_FLAG,
        ],
        Kind::FuncProto => &[NAMELESS, NO_FLAG],
        Kind::Datasec => &[(|_, t| t.size != 0, "size == 0"), NO_FLAG, NAMED],
        Kind::Float => &[
            NO_COUNT,
            NO_FLAG,
            (
                |_, t| matches!(t.size, 2 | 4 | 8 | 12 | 16),
                "Invalid type_size",
            ),
        ],
        Kind::DeclTag => &[(|all, t| all.is_text(t.name), "Invalid value"), NO_COUNT],
        Kind::LocParam => &[
            // An address may be one in the section of this name.
            (
                |all, t| t.name == 0 || t.word(0) & ADDR != 0 && all.is_word(t.name),
                "Invalid name",
            ),
            (|_, t| matches!(t.size, 1..=16), "Unexpected size"),
            NO_FLAG,
        ],
        Kind::LocProto => &[NAMELESS, NO_FLAG],
        Kind::Locsec => &[NO_FLAG, NAMED],
    }
}

/// Why a type or a part of it is not taken.
type Fault = &'static str;

/// The types of a BTF that is being checked.
pub(super) struct Checked<'a> {
    data: &'a [u8],
    strings: &'a [u8],
    /// A bit for each byte of `strings` that no name has in it.
    stops: Vec<u64>,
    /// Where each type is in `data`, `void`'s in front.
    pub(super) at: Vec<u32>,
    /// Which walk along references a type is part of ([`State`]).
    pub(super) state: Vec<State>,
    /// The type a chain of typedefs and qualifiers ends at.
    pub(super) ends: Vec<u32>,
    /// How large an array is, and 0 for the rest.
    pub(super) arrays: Vec<u32>,
    /// The first argument without a name of the prototypes that were asked.
    pub(super) nameless: BTreeMap<u32, Option<u32>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum State {
    New,
    /// On the walk that is under way.
    Entered,
    Settled,
}

/// Checks `data` as `BPF_BTF_LOAD` does.
pub(super) fn check(data: Vec<u8>, report: &mut Report<'_>) -> Result<super::Types, Errno> {
    let [section, words] = sections(&data, report)?;
    let strings = &data[words.clone()];
    let bits = |bytes: &[u8]| {
        bytes.iter().rev().fold(0, |bits, &b| {
            bits << 1 | u64::from(!matches!(b, 32..=126 | 160..))
        })
    };
    let mut types = Checked {
        data: &data,
        strings,
        stops: strings.chunks(64).map(bits).collect(),
        at: vec![0],
        state: Vec::new(),
        ends: Vec::new(),
        arrays: Vec::new(),
        nameless: BTreeMap::new(),
    };
    types.each_alone(section, report)?;
    types.state = vec![State::New; types.at.len()];
    types.ends = (0..types.at.len() as u32).collect();
    types.arrays = vec![0; types.at.len()];
    types.together(report)?;
    Ok(super::Types {
        at: types.at,
        strings: words.start,
        data,
    })
}

impl<'a> Checked<'a> {
    pub(super) fn get(&self, id: u32) -> Option<Type<'a>> {
        super::type_at(self.data, &self.at, id)
    }

    /// The name at `offset`: `(anon)` for none. A long one is cut, as many
    /// types may be of one name and as no piece of the log has more of it.
    fn name(&self, offset: u32) -> &'a [u8] {
        const MOST: usize = 2048;
        match (offset, self.strings.get(offset as usize..)) {
            (0, _) => b"(anon)",
            (_, Some(from)) if !from.is_empty() => super::until_nul(&from[..from.len().min(MOST)]),
            _ => b"(invalid-name-offset)",
        }
    }

    pub(super) fn is_name(&self, offset: u32) -> bool {
        (offset as usize) < self.strings.len()
    }

    /// Whether there is a text at `offset`, of at least a byte.
    fn is_text(&self, offset: u32) -> bool {
        offset != 0 && self.is_name(offset) && !self.name(offset).is_empty()
    }

    /// Whether the text at `offset` may be a name: not too long a one, of
    /// characters that can be printed in Latin-1. Many types may be of one
    /// long name, so whole words of `stops` are looked at.
    pub(super) fn is_word(&self, offset: u32) -> bool {
        const LONGEST: usize = 4096;
        let from = offset as usize;
        let mut kept = !0 << (from % 64);
        for (n, stops) in (from / 64..).zip(self.stops.iter().skip(from / 64)) {
            if stops & kept != 0 {
                let end = n * 64 + (stops & kept).trailing_zeros() as usize;
                return offset != 0
                    && self.strings[end] == 0
                    && (1..=LONGEST).contains(&(end - from));
            }
            if n * 64 > from + LONGEST {
                break;
            }
            kept = !0;
        }
        false
    }

    /// The first pass: every type by itself, one after the other.
    fn each_alone(
        &mut self,
        section: std::ops::Range<usize>,
        report: &mut Report<'_>,
    ) -> Result<(), Errno> {
        const EINVAL: Errno = Errno::EINVAL;
        let mut at = section.start;
        while at < section.end {
            let id = self.at.len();
            let left = section.end - at;
            if left < ONCE {
                return report.refuse(
                    EINVAL,
                    format_args!("[{id}] meta_left:{left} meta_needed:{ONCE}"),
                );
            }
            let (name, info) = (super::half(self.data, at), super::half(self.data, at + 4));
            let number = info >> 24 & 0x7f;
            let Some(kind) = Kind::of(number) else {
                return report.refuse(EINVAL, format_args!("[{id}] Invalid kind:{number}"));
            };
            if !self.is_name(name) {
                return report.refuse(EINVAL, format_args!("[{id}] Invalid name_offset:{name}"));
            }
            let needed = kind.more(info & 0xff_ffff);
            let left = left - ONCE;
            if left < needed {
                report.say(|text| {
                    write!(text, "[{id}] {} ", kind.name())?;
                    text.write_all(self.name(name))?;
                    writeln!(text, " meta_left:{left} meta_needed:{needed}")
                });
                return Err(EINVAL);
            }
            self.at.push(at as u32);
            let Some(t) = self.get(id as u32) else {
                return Err(EINVAL);
            };
            self.alone(&t, report)?;
            if id >= MAX_TYPES {
                return report.refuse(E2BIG, format_args!("Exceeded max num of types"));
            }
            at += ONCE + needed;
        }
        Ok(())
    }

    fn alone(&self, t: &Type<'_>, report: &mut Report<'_>) -> Result<(), Errno> {
        const EINVAL: Errno = Errno::EINVAL;
        if let Some((_, why)) = rules(t.kind).iter().find(|(holds, _)| !holds(self, t)) {
            return self.refuse_type(t, report, EINVAL, why);
        }
        match t.kind {
            Kind::Int => return self.int_alone(t, report),
            Kind::Array => {
                for (id, why) in [(t.word(0), "Invalid elem"), (t.word(1), "Invalid index")] {
                    if !may_be_a_type(id) {
                        return self.refuse_type(t, report, EINVAL, why);
                    }
                }
            }
            Kind::Var if !may_be_a_type(t.size) => {
                return self.refuse_type(t, report, EINVAL, "Invalid type_id");
            }
            Kind::Var if t.word(0) > 1 => {
                return self.refuse_type(t, report, EINVAL, "Linkage not supported");
            }
            Kind::DeclTag if (t.word(0) as i32) < -1 => {
                return self.refuse_type(t, report, EINVAL, "Invalid component_idx");
            }
            Kind::LocParam => {
                if let Err(why) = location(t) {
                    return self.refuse_type(t, report, EINVAL, why);
                }
            }
            _ => {}
        }
        // Master tells of a section of locations only by its locations.
        if t.kind != Kind::Locsec {
            self.tell_type(t, report);
        }
        let mut end = 0;
        for part in t.parts() {
            let fault = match t.kind {
                Kind::Struct | Kind::Union => self.member_alone(t, part, &mut end),
                Kind::Enum | Kind::Enum64 => {
                    if !self.is_name(part.word(0)) {
                        let name = part.word(0);
                        return report.refuse(EINVAL, format_args!("\tInvalid name_offset:{name}"));
                    }
                    if !self.is_word(part.word(0)) {
                        return self.refuse_type(t, report, EINVAL, "Invalid name");
                    }
                    None
                }
                Kind::Datasec => variable_alone(t, part, &mut end),
                Kind::Locsec if !may_be_a_type(part.word(0)) => Some("Invalid func".to_owned()),
                Kind::Locsec if !may_be_a_type(part.word(1)) => {
                    Some("Invalid loc_proto".to_owned())
                }
                Kind::Locsec => None,
                _ => return Ok(()),
            };
            self.tell_part(t, part, fault.as_deref(), report);
            if fault.is_some() {
                return Err(EINVAL);
            }
        }
        Ok(())
    }

    fn int_alone(&self, t: &Type<'_>, report: &mut Report<'_>) -> Result<(), Errno> {
        let int = Int::of(t);
        let last = int.last();
        if t.word(0) >> 28 != 0 {
            report.say(|text| {
                self.begin(t, text)?;
                writeln!(text, "Invalid int_data:{:x}", t.word(0))
            });
            return Err(Errno::EINVAL);
        }
        if last > 128 {
            return self.refuse_type(t, report, Errno::EINVAL, "nr_bits exceeds 128");
        }
        if last.div_ceil(8) > t.size {
            return self.refuse_type(t, report, Errno::EINVAL, "nr_bits exceeds type_size");
        }
        if !matches!(int.encoding, 0 | 1 | 2 | 4) {
            return self.refuse_type(t, report, ENOTSUPP, "Unsupported encoding");
        }
        self.tell_type(t, report);
        Ok(())
    }

    /// A member of a struct or union; `end` is where the one before it
    /// begins.
    fn member_alone(&self, t: &Type<'_>, member: Part<'_>, end: &mut u32) -> Option<String> {
        let (name, id, at) = (member.word(0), member.word(1), member.place(t));
        if !self.is_name(name) {
            return Some(format!("Invalid member name_offset:{name}"));
        }
        if name != 0 && !self.is_word(name) {
            return Some("Invalid name".to_owned());
        }
        if !may_be_a_type(id) {
            return Some("Invalid type_id".to_owned());
        }
        if t.kind == Kind::Union && at != 0 || at < *end {
            return Some("Invalid member bits_offset".to_owned());
        }
        if at.div_ceil(8) > t.size {
            return Some("Member bits_offset exceeds its struct size".to_owned());
        }
        *end = at;
        None
    }
}

/// A variable of a section; `end` is where the one before it ends.
fn variable_alone(t: &Type<'_>, variable: Part<'_>, end: &mut u32) -> Option<String> {
    let (id, at, size) = (variable.word(0), variable.word(1), variable.word(2));
    let why = if !may_be_a_type(id) {
        "Invalid type_id"
    } else if at < *end || at >= t.size {
        "Invalid offset"
    } else if size == 0 || size > t.size {
        "Invalid size"
    } else if size > t.size - at {
        "Invalid offset+size"
    } else {
        *end = at + size;
        return None;
    };
    Some(why.to_owned())
}

/// The flag of a location's parameter that is an address.
const ADDR: u32 = 4;

/// Whether the flags of a location's parameter go together, and with as many
/// values as it has.
fn location(t: &Type<'_>) -> Result<(), Fault> {
    const SIGNED: u32 = 1;
    const CONST: u32 = 2;
    const REG: u32 = 8;
    const DEREF: u32 = 16;
    const OFFSET: u32 = 32;
    let flags = t.word(0);
    if t.count() == 0 {
        return Err("Invalid vlen");
    }
    let counts = if flags & !(SIGNED | ADDR) == CONST {
        // A number of up to 8 bytes; no count is right for a larger one.
        let words = t.size.div_ceil(4);
        if words > 2 {
            return Err("Invalid vlen");
        }
        words..=words
    } else if flags == REG || flags == ADDR | CONST | DEREF {
        1..=2
    } else if flags == REG | DEREF {
        1..=1
    } else if flags & !(SIGNED | DEREF) == REG | OFFSET {
        2..=3
    } else {
        return Err("Invalid flags");
    };
    if counts.contains(&t.count()) {
        Ok(())
    } else {
        Err("Invalid vlen")
    }
}

/// The data of an integer type.
pub(super) struct Int {
    encoding: u32,
    from: u32,
    bits: u32,
}

impl Int {
    pub(super) fn of(t: &Type<'_>) -> Self {
        let data = t.word(0);
        Self {
            encoding: data >> 24 & 0xf,
            from: data >> 16 & 0xff,
            bits: data & 0xff,
        }
    }

    /// The bits up to its last.
    pub(super) fn last(&self) -> u32 {
        self.from + self.bits
    }

    /// Whether it is a number of whole bytes, 1 to 16 of them, which may be
    /// fewer than its type has.
    pub(super) fn is_regular(t: &Type<'_>) -> bool {
        let int = Self::of(t);
        int.from == 0 && matches!(int.bits, 8 | 16 | 32 | 64 | 128)
    }
}

/// One of the parts a type has as many of as it counts.
#[derive(Clone, Copy)]
pub(super) struct Part<'a>(pub(super) &'a [u8]);

impl Part<'_> {
    pub(super) fn word(self, n: usize) -> u32 {
        super::half(self.0, n * 4)
    }

    /// The bit a member of `of` begins at, and how many bits it has where
    /// it says so.
    pub(super) fn place(self, of: &Type<'_>) -> u32 {
        if of.flagged() {
            self.word(2) & 0xff_ffff
        } else {
            self.word(2)
        }
    }

    pub(super) fn bits(self, of: &Type<'_>) -> u32 {
        if of.flagged() { self.word(2) >> 24 } else { 0 }
    }
}

impl<'a> Type<'a> {
    pub(super) fn parts(&self) -> impl Iterator<Item = Part<'a>> + use<'a> {
        self.parts_from(0)
    }

    /// Its parts but for the first `done`.
    pub(super) fn parts_from(&self, done: usize) -> impl Iterator<Item = Part<'a>> + use<'a> {
        let (once, each) = self.kind.sizes();
        self.more[once + each * done..]
            .chunks_exact(each.max(1))
            .map(Part)
    }
}

/// The words.
impl Checked<'_> {
    fn begin(&self, t: &Type<'_>, text: &mut Vec<u8>) -> std::io::Result<()> {
        write!(text, "[{}] {} ", t.id, t.kind.name())?;
        text.write_all(self.name(t.name))?;
        write!(text, " ")
    }

    pub(super) fn refuse_type<T>(
        &self,
        t: &Type<'_>,
        report: &mut Report<'_>,
        errno: Errno,
        why: &str,
    ) -> Result<T, Errno> {
        self.tell(t, Some(why), report);
        Err(errno)
    }

    pub(super) fn tell_type(&self, t: &Type<'_>, report: &mut Report<'_>) {
        self.tell(t, None, report);
    }

    /// A type's line, and what is wrong with it.
    fn tell(&self, t: &Type<'_>, fault: Option<&str>, report: &mut Report<'_>) {
        if report.to.is_none() {
            return;
        }
        report.say(|text| self.begin(t, text));
        self.details(t, report);
        report.say(|text| match fault {
            Some(why) => writeln!(text, " {why}"),
            None => writeln!(text),
        });
    }

    fn details(&self, t: &Type<'_>, report: &mut Report<'_>) {
        let (count, size) = (t.count(), t.size);
        match t.kind {
            Kind::Int => {
                let int = Int::of(t);
                let encoding = match int.encoding {
                    0 => "(none)",
                    1 => "SIGNED",
                    2 => "CHAR",
                    4 => "BOOL",
                    _ => "UNKN",
                };
                report.say(|text| {
                    write!(
                        text,
                        "size={size} bits_offset={} nr_bits={} encoding={encoding}",
                        int.from, int.bits
                    )
                });
            }
            Kind::Ptr
            | Kind::Typedef
            | Kind::Volatile
            | Kind::Const
            | Kind::Restrict
            | Kind::Func
            | Kind::TypeTag => report.say(|text| write!(text, "type_id={size}")),
            Kind::Fwd => {
                let of = if t.flagged() { "union" } else { "struct" };
                report.say(|text| write!(text, "{of}"));
            }
            Kind::Array => report.say(|text| {
                write!(
                    text,
                    "type_id={} index_type_id={} nr_elems={}",
                    t.word(0),
                    t.word(1),
                    t.word(2)
                )
            }),
            Kind::Struct | Kind::Union | Kind::Enum | Kind::Enum64 | Kind::Datasec => {
                report.say(|text| write!(text, "size={size} vlen={count}"));
            }
            Kind::Float => report.say(|text| write!(text, "size={size}")),
            Kind::Var => {
                report.say(|text| write!(text, "type_id={size} linkage={}", t.word(0)));
            }
            Kind::DeclTag => {
                report.say(|text| write!(text, "type={size} component_idx={}", t.word(0) as i32))
            }
            Kind::FuncProto => self.arguments(t, report),
            Kind::LocParam => {
                report.say(|text| write!(text, "size={size} vlen={count} flags={:#x}", t.word(0)));
                for value in t.parts() {
                    report.say(|text| write!(text, ", {}", value.word(0)));
                }
            }
            Kind::LocProto => {
                report.say(|text| write!(text, "vlen={count}"));
                for parameter in t.parts() {
                    report.say(|text| write!(text, ", {}", parameter.word(0)));
                }
            }
            Kind::Locsec => report.say(|text| write!(text, "vlen={count}")),
        }
    }

    fn arguments(&self, t: &Type<'_>, report: &mut Report<'_>) {
        report.say(|text| write!(text, "return={} args=(", t.size));
        if t.count() == 0 {
            report.say(|text| write!(text, "void"));
        }
        for (n, argument) in (1..).zip(t.parts()) {
            let (name, id) = (argument.word(0), argument.word(1));
            report.say(|text| {
                if n > 1 {
                    write!(text, ", ")?;
                }
                if n == t.count() && id == 0 {
                    return write!(text, "vararg");
                }
                write!(text, "{id} ")?;
                text.write_all(self.name(name))
            });
        }
        report.say(|text| write!(text, ")"));
    }

    /// The line of a part of `t`, and what is wrong with it.
    pub(super) fn tell_part(
        &self,
        t: &Type<'_>,
        part: Part<'_>,
        fault: Option<&str>,
        report: &mut Report<'_>,
    ) {
        report.say(|text| {
            let (a, b, c) = (
                part.word(0),
                part.word(1),
                part.0.get(8..).map_or(0, |_| part.word(2)),
            );
            write!(text, "\t")?;
            match t.kind {
                Kind::Struct | Kind::Union => {
                    text.write_all(self.name(a))?;
                    write!(text, " type_id={b}")?;
                    if t.flagged() {
                        write!(text, " bitfield_size={}", part.bits(t))?;
                    }
                    write!(text, " bits_offset={}", part.place(t))
                }
                Kind::Enum => {
                    text.write_all(self.name(a))?;
                    if t.flagged() {
                        writeln!(text, " val={}", b as i32)
                    } else {
                        writeln!(text, " val={b}")
                    }
                }
                Kind::Enum64 => {
                    let value = u64::from(c) << 32 | u64::from(b);
                    text.write_all(self.name(a))?;
                    if t.flagged() {
                        writeln!(text, " val={}", value as i64)
                    } else {
                        writeln!(text, " val={value}")
                    }
                }
                Kind::Datasec => write!(text, " type_id={a} offset={b} size={c}"),
                _ => write!(text, " func={a} loc_proto={b} offset={c}"),
            }
        });
        // A value's line is one piece, so that a long name cuts its end off.
        if matches!(t.kind, Kind::Enum | Kind::Enum64) {
            return;
        }
        report.say(|text| match fault {
            Some(why) => writeln!(text, " {why}"),
            None => writeln!(text),
        });
    }
}
