//! The second pass over a BTF's types: what each refers to, and through that
//! as far as it matters to it; first the structures, unions and arrays in the
//! order of their IDs, then all the others in that order.
use super::check::{Checked, E2BIG, EEXIST, Int, MAX_DEPTH, Part, Report, State};
use super::{Kind, Type};
use paludarium_types::Errno;

/// What a walk that began at some type still goes through. A type may refer
/// to itself through a pointer to a structure, so that a walk ends at one of
/// the two, whichever it met second.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Through {
    All,
    Pointers,
    Structures,
}

/// A type that a walk is at, and how many of its parts are done.
struct Step {
    id: u32,
    done: usize,
}

/// What a step comes to.
enum Next {
    /// The type of this ID must be settled first.
    Enter(u32),
    /// The type is settled, and a chain through it ends at that of this ID.
    Settled(u32),
}

fn is_structure(kind: Kind) -> bool {
    matches!(kind, Kind::Struct | Kind::Union | Kind::Array)
}

/// A typedef or a qualifier: the same type under it.
fn is_alias(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Typedef | Kind::Volatile | Kind::Const | Kind::Restrict | Kind::TypeTag
    )
}

impl Checked<'_> {
    pub(super) fn together(&mut self, report: &mut Report<'_>) -> Result<(), Errno> {
        const EINVAL: Errno = Errno::EINVAL;
        // From one of these a walk goes on until it ends at a pointer, so
        // that it finds any that has itself in it.
        for id in 1..self.at.len() as u32 {
            if self.kind(id).is_some_and(is_structure) {
                self.settle(id, report)?;
            }
        }
        for id in 1..self.at.len() as u32 {
            self.settle(id, report)?;
            let Some(t) = self.get(id) else { continue };
            let fault = match t.kind {
                Kind::FuncProto => self.prototype_fault(&t, report)?,
                Kind::LocProto if t.size != 0 => Some("Invalid loc_proto type".to_owned()),
                Kind::Locsec if t.size != 0 => Some("Invalid locsec type".to_owned()),
                Kind::LocProto => t
                    .parts()
                    .position(|p| p.word(0) != 0 && self.kind(p.word(0)) != Some(Kind::LocParam))
                    .map(|n| format!("Invalid loc_param#{}", n + 1)),
                Kind::Locsec => t.parts().enumerate().find_map(|(n, place)| {
                    if !self.is_function(place.word(0)) {
                        Some(format!("Invalid func#{}", n + 1))
                    } else if self.kind(place.word(1)) != Some(Kind::LocProto) {
                        Some(format!("Invalid loc_proto#{}", n + 1))
                    } else if self.taken_by(place.word(0)) != self.count(place.word(1)) {
                        Some(format!("Mismatched vlen for loc_proto#{}", n + 1))
                    } else {
                        None
                    }
                }),
                _ => None,
            };
            if let Some(why) = fault {
                return self.refuse_type(&t, report, EINVAL, &why);
            }
        }
        Ok(())
    }

    fn kind(&self, id: u32) -> Option<Kind> {
        self.get(id).map(|t| t.kind)
    }

    /// How many parts the type `id` has.
    fn count(&self, id: u32) -> u32 {
        self.get(id).map_or(0, |t| t.count())
    }

    /// How many arguments the function `id` has.
    fn taken_by(&self, id: u32) -> u32 {
        self.get(id).map_or(0, |function| self.count(function.size))
    }

    /// Whether `id` is a function with a prototype.
    fn is_function(&self, id: u32) -> bool {
        self.get(id)
            .is_some_and(|t| t.kind == Kind::Func && self.kind(t.size) == Some(Kind::FuncProto))
    }

    /// Whether something can be of type `id`, before what that refers to is
    /// looked at.
    fn is_usable(&self, id: u32) -> bool {
        !matches!(
            self.kind(id),
            None | Some(Kind::Var | Kind::Datasec | Kind::DeclTag)
        )
    }

    /// The type that `id` ends at, through its typedefs and qualifiers.
    fn end(&self, id: u32) -> Option<Type<'_>> {
        self.get(*self.ends.get(id as usize)?)
    }

    /// The bytes that something of type `id` takes; none where there is
    /// nothing of such a type.
    fn size(&self, id: u32) -> Option<u32> {
        if self.kind(id) == Some(Kind::Var) {
            return None;
        }
        let end = self.end(id)?;
        match end.kind {
            Kind::Int | Kind::Struct | Kind::Union | Kind::Enum | Kind::Enum64 | Kind::Float => {
                Some(end.size)
            }
            Kind::Ptr => Some(8),
            Kind::Array => Some(self.arrays[end.id as usize]),
            _ => None,
        }
    }

    /// How many parts there are that a tag's component may be of; none for
    /// what no tag is for.
    fn tag_parts(&self, tag: &Type<'_>) -> Option<u32> {
        let target = self.get(tag.size)?;
        match target.kind {
            Kind::Struct | Kind::Union => Some(target.count()),
            Kind::Func => Some(self.count(target.size)),
            Kind::Var | Kind::Typedef => Some(0),
            _ => None,
        }
    }

    /// What a prototype returns and takes must have a size; of nothing are
    /// only a return, and the last argument, which stands for any more.
    fn prototype_fault(
        &mut self,
        t: &Type<'_>,
        report: &mut Report<'_>,
    ) -> Result<Option<String>, Errno> {
        if t.size != 0 {
            if !self.is_usable(t.size) {
                return Ok(Some("Invalid return type".to_owned()));
            }
            self.settle(t.size, report)?;
            if self.size(t.size).is_none() {
                return Ok(Some("Invalid return type".to_owned()));
            }
        }
        let mut arguments: Vec<_> = (1..).zip(t.parts()).collect();
        // The last one may stand for any more, and is looked at first.
        if let Some(&(n, last)) = arguments.last().filter(|(_, last)| last.word(1) == 0) {
            if last.word(0) != 0 {
                return Ok(Some(format!("Invalid arg#{n}")));
            }
            arguments.pop();
        }
        for (n, argument) in arguments {
            let (name, id) = (argument.word(0), argument.word(1));
            let good = self.is_usable(id) && (name == 0 || self.is_word(name));
            if good {
                self.settle(id, report)?;
            }
            if !good || self.size(id).is_none() {
                return Ok(Some(format!("Invalid arg#{n}")));
            }
        }
        Ok(None)
    }

    /// Whether a walk that goes `through` some types has to enter `id`.
    fn is_open(&self, id: u32, through: Through) -> bool {
        let Some(kind) = self.kind(id) else {
            return false;
        };
        let refers = is_alias(kind)
            || is_structure(kind)
            || matches!(
                kind,
                Kind::Ptr | Kind::Var | Kind::Datasec | Kind::Func | Kind::DeclTag
            );
        refers
            && self.state[id as usize] != State::Settled
            && match through {
                Through::All => true,
                Through::Pointers => !is_structure(kind) && kind != Kind::Func,
                Through::Structures => !matches!(kind, Kind::Ptr | Kind::Func),
            }
    }

    /// The pointer that the settled alias `id` ends at, where that is still
    /// to be entered: the walk of a structure settles an alias of a pointer
    /// before the pointer.
    fn open_end(&self, id: u32, through: Through) -> Option<u32> {
        let end = *self.ends.get(id as usize)?;
        self.is_open(end, through).then_some(end)
    }

    /// The first argument of the prototype `id` that has a type and no name,
    /// from 1 on. Many functions may be of one long prototype, so it is
    /// looked for once.
    fn nameless(&mut self, id: u32) -> Option<u32> {
        if let Some(&known) = self.nameless.get(&id) {
            return known;
        }
        let first = self.get(id).and_then(|prototype| {
            (1..)
                .zip(prototype.parts())
                .find(|(_, argument)| argument.word(0) == 0 && argument.word(1) != 0)
                .map(|(n, _)| n)
        });
        self.nameless.insert(id, first);
        first
    }

    /// Walks along what `root` refers to, until all that is settled.
    fn settle(&mut self, root: u32, report: &mut Report<'_>) -> Result<(), Errno> {
        let mut through = Through::All;
        let mut walk: Vec<Step> = Vec::new();
        let mut enter = self.is_open(root, through).then_some(root);
        loop {
            if let Some(id) = enter.take() {
                let refused = if walk.len() == MAX_DEPTH {
                    let why = format!("Exceeded max resolving depth:{MAX_DEPTH}");
                    Some((E2BIG, why))
                } else if self.state[id as usize] == State::Entered {
                    Some((EEXIST, "Loop detected".to_owned()))
                } else {
                    None
                };
                if let (Some((errno, why)), Some(t)) = (refused, self.get(root)) {
                    return self.refuse_type(&t, report, errno, &why);
                }
                self.state[id as usize] = State::Entered;
                if through == Through::All {
                    through = match self.kind(id) {
                        Some(Kind::Ptr) => Through::Pointers,
                        Some(kind) if is_structure(kind) => Through::Structures,
                        _ => through,
                    };
                }
                walk.push(Step { id, done: 0 });
            }
            let Some(step) = walk.last_mut() else {
                return Ok(());
            };
            let (id, done) = (step.id, &mut step.done);
            let Some(t) = self.get(id) else {
                return Err(Errno::EINVAL);
            };
            match self.step(&t, done, through, report)? {
                Next::Enter(id) => enter = Some(id),
                Next::Settled(end) => {
                    self.ends[id as usize] = end;
                    self.state[id as usize] = State::Settled;
                    walk.pop();
                }
            }
        }
    }

    fn step(
        &mut self,
        t: &Type<'_>,
        done: &mut usize,
        through: Through,
        report: &mut Report<'_>,
    ) -> Result<Next, Errno> {
        const EINVAL: Errno = Errno::EINVAL;
        let bad_id = "Invalid type_id";
        match t.kind {
            Kind::Array => {
                for (id, why) in [(t.word(1), "Invalid index"), (t.word(0), "Invalid elem")] {
                    if !self.is_usable(id) || self.kind(id) == Some(Kind::Func) {
                        return self.refuse_type(t, report, EINVAL, why);
                    }
                    if self.is_open(id, through) {
                        return Ok(Next::Enter(id));
                    }
                    let end = self.end(id);
                    let int = end.filter(|e| e.kind == Kind::Int);
                    let regular = int.as_ref().is_some_and(Int::is_regular);
                    if why == "Invalid index" && !regular || self.size(id).is_none() {
                        return self.refuse_type(t, report, EINVAL, why);
                    }
                    if int.is_some() && !regular {
                        return self.refuse_type(t, report, EINVAL, "Invalid array of int");
                    }
                }
                let element = self.size(t.word(0)).unwrap_or(0);
                let Some(size) = element.checked_mul(t.word(2)) else {
                    return self.refuse_type(t, report, EINVAL, "Array size overflows U32_MAX");
                };
                self.arrays[t.id as usize] = size;
                Ok(Next::Settled(t.id))
            }
            Kind::Struct | Kind::Union => {
                for member in t.parts_from(*done) {
                    let id = member.word(1);
                    let usable = self.is_usable(id) && self.kind(id) != Some(Kind::Func);
                    if usable && self.is_open(id, through) {
                        return Ok(Next::Enter(id));
                    }
                    if let Some((why, id)) = self.member_fault(t, member) {
                        self.tell_type(t, report);
                        let mut told = [0; 12];
                        told.copy_from_slice(member.0);
                        told[4..8].copy_from_slice(&id.to_le_bytes());
                        self.tell_part(t, Part(&told), Some(why), report);
                        return Err(EINVAL);
                    }
                    *done += 1;
                }
                Ok(Next::Settled(t.id))
            }
            Kind::Datasec => {
                for variable in t.parts_from(*done) {
                    let id = variable.word(0);
                    let fault = if self.kind(id) != Some(Kind::Var) {
                        Some("Not a VAR kind member")
                    } else if self.is_open(id, through) {
                        return Ok(Next::Enter(id));
                    } else {
                        None
                    };
                    if fault.is_some() {
                        self.tell_type(t, report);
                        self.tell_part(t, variable, fault, report);
                        return Err(EINVAL);
                    }
                    *done += 1;
                }
                Ok(Next::Settled(t.id))
            }
            Kind::Var => {
                let id = t.size;
                if !self.is_usable(id) {
                    return self.refuse_type(t, report, EINVAL, bad_id);
                }
                if self.is_open(id, through) {
                    return Ok(Next::Enter(id));
                }
                if let Some(end) = self.open_end(id, through) {
                    return Ok(Next::Enter(end));
                }
                if self.size(id).is_none() {
                    return self.refuse_type(t, report, EINVAL, bad_id);
                }
                Ok(Next::Settled(self.ends[id as usize]))
            }
            Kind::Func => {
                if !self.is_function(t.id) {
                    return self.refuse_type(t, report, EINVAL, bad_id);
                }
                // What other files can call has names for its arguments, but
                // for one that stands for any.
                if t.count() != 0
                    && let Some(n) = self.nameless(t.size)
                {
                    let why = format!("Invalid arg#{n}");
                    return self.refuse_type(t, report, EINVAL, &why);
                }
                Ok(Next::Settled(t.id))
            }
            Kind::DeclTag => {
                if self.tag_parts(t).is_none() {
                    return self.refuse_type(t, report, EINVAL, bad_id);
                }
                if self.is_open(t.size, through) {
                    return Ok(Next::Enter(t.size));
                }
                let component = t.word(0) as i32;
                if component >= 0 && Some(component as u32) >= self.tag_parts(t) {
                    return self.refuse_type(t, report, EINVAL, "Invalid component_idx");
                }
                Ok(Next::Settled(t.id))
            }
            _ => {
                // A pointer or an alias.
                let id = t.size;
                let none = matches!(
                    self.kind(id),
                    Some(
                        Kind::Var
                            | Kind::Datasec
                            | Kind::DeclTag
                            | Kind::LocParam
                            | Kind::LocProto
                            | Kind::Locsec
                    )
                ) || id != 0 && self.kind(id).is_none();
                // Past a pointer or a structure a walk enters no function, so
                // that one must be settled already.
                let bad_function = self.kind(id) == Some(Kind::Func)
                    && self.state[id as usize] != State::Settled
                    && !self.is_open(id, through);
                if none || bad_function {
                    return self.refuse_type(t, report, EINVAL, bad_id);
                }
                if self.is_open(id, through) {
                    return Ok(Next::Enter(id));
                }
                if t.kind == Kind::Ptr
                    && let Some(end) = self.open_end(id, through)
                {
                    return Ok(Next::Enter(end));
                }
                Ok(Next::Settled(if t.kind == Kind::Ptr {
                    t.id
                } else {
                    self.ends[id as usize]
                }))
            }
        }
    }

    /// What is wrong with a member, whose type is settled, and the type it
    /// is told with.
    fn member_fault(&self, t: &Type<'_>, member: Part<'_>) -> Option<(&'static str, u32)> {
        let id = member.word(1);
        let (Some(end), Some(size)) = (self.end(id), self.size(id)) else {
            return Some(("Invalid member", id));
        };
        self.place_fault(t, member, &end, size)
            .map(|why| (why, end.id))
    }

    /// What is wrong with the place of a member that is an `end` of `size`
    /// bytes.
    fn place_fault(
        &self,
        t: &Type<'_>,
        member: Part<'_>,
        end: &Type<'_>,
        size: u32,
    ) -> Option<&'static str> {
        let (at, width) = (member.place(t), member.bits(t));
        let within = |bits: u64| u64::from(at) + bits <= u64::from(t.size) * 8;
        let outside = "Member exceeds struct_size";
        // A field of any bits of a number, which is copied from the byte that
        // it begins in, 128 bits at most.
        let field = |bits: u32| {
            if at % 8 + bits > 128 {
                return Some("nr_copy_bits exceeds 128");
            }
            (!within(bits.into())).then_some(outside)
        };
        if end.kind == Kind::Int && !t.flagged() {
            return field(Int::of(end).last());
        }
        if end.kind == Kind::Int && !Int::is_regular(end) {
            return Some("Invalid member base type");
        }
        // An int takes its own bits, which may be fewer than its bytes have.
        let bits = if end.kind == Kind::Int {
            Int::of(end).last().into()
        } else {
            u64::from(size) * 8
        };
        if width != 0 {
            let of_a_number = matches!(end.kind, Kind::Int | Kind::Enum | Kind::Enum64);
            let most = if end.kind == Kind::Int { bits } else { 32 };
            if !of_a_number || u64::from(width) > most {
                return Some("Invalid member bitfield_size");
            }
            return field(width);
        }
        match end.kind {
            Kind::Int if at % 8 != 0 => return Some("Invalid member offset"),
            Kind::Float if at % (size.min(8) * 8) != 0 => {
                return Some("Member is not properly aligned");
            }
            _ if at % 8 != 0 => return Some("Member is not byte aligned"),
            _ => {}
        }
        (!within(bits)).then_some(outside)
    }
}
