//! A file generated record by record as it is read, as Linux's `seq_file`
//! serves one (`seq_read_iter`, `traverse`, `seq_lseek`): each `read` asks
//! its [`Records`] for the records of that moment from where the reader
//! had got to, so a reader sees what is there when it reads, not what was
//! there when it opened the file. `/proc/sysvipc`'s files are these
//! ([`crate::ipc::proc_record`]), and so are a process's `maps`, `smaps`,
//! `smaps_rollup` and `io` ([`crate::proc::maps_file`],
//! [`crate::proc::single_file`]).
use paludarium_host::{FileHandle, FileStat};
use paludarium_types::Errno;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

/// How much a `read` gathers: Linux's `seq_file` buffer, one page until a
/// single record needs more.
const BUFFER: usize = 4096;

/// `POLLIN | POLLRDNORM`, what a poll gives of a file that tells of
/// changes ([`SeqFile::telling`]) when there are none.
const READABLE_POLLMASK: u32 = 0x41;

/// The records of a file, as Linux's `seq_operations` walk them.
pub(crate) trait Records: Send + Sync {
    /// The record at `index` or, with none there, the first after it, and
    /// the index of the one after that (`start` or `next`, then `show`);
    /// `None` past the last; an error is what `show` failed with.
    fn record(&self, index: u64) -> Result<Option<(Vec<u8>, u64)>, Errno>;
    /// [`Self::record`], its text put at the end of `out`: the index of the
    /// one after it. What `out` has after it when it fails is not told.
    fn record_into(&self, index: u64, out: &mut Vec<u8>) -> Result<Option<u64>, Errno> {
        Ok(self.record(index)?.map(|(record, after)| {
            if out.is_empty() {
                *out = record;
            } else {
                out.extend_from_slice(&record);
            }
            after
        }))
    }
    /// What each read that makes records does first, about to make the one at
    /// `index` (`start`): an error fails it.
    fn start(&self, _index: u64) -> Result<(), Errno> {
        Ok(())
    }
    /// The records as they are now, for those whose `start` locks them until
    /// `stop`; otherwise each is as it is when it is reached.
    fn held(&self) -> Option<Box<dyn Records>> {
        None
    }
}

/// The records of a [`Records::held`]: each index's, or nothing for one that
/// `show` skips.
pub(crate) struct Held(pub Vec<Vec<u8>>);
impl Records for Held {
    fn record(&self, index: u64) -> Result<Option<(Vec<u8>, u64)>, Errno> {
        let shown = (0..)
            .zip(&self.0)
            .skip(usize::try_from(index).unwrap_or(usize::MAX))
            .find(|(_, record)| !record.is_empty());
        Ok(shown.map(|(at, record)| (record.clone(), at + 1)))
    }
}

/// Records that are the lines of a text made again for each read, as a
/// file whose `show` writes one line for each thing there is then: the
/// mounts of a mount namespace, the extents of an ID map. The lines of one
/// read are of one text, as Linux's `start` locks what they tell of until
/// `stop` (`namespace_sem` for the mounts), and making it once keeps a read
/// of many lines from making all of them for each.
pub(crate) struct Lines<F>(pub F);
impl<F: Fn() -> Vec<u8> + Send + Sync> Records for Lines<F> {
    fn record(&self, index: u64) -> Result<Option<(Vec<u8>, u64)>, Errno> {
        let text = (self.0)();
        let line = usize::try_from(index)
            .ok()
            .and_then(|index| text.split_inclusive(|&b| b == b'\n').nth(index));
        Ok(line.map(|line| (line.to_vec(), index + 1)))
    }
    fn held(&self) -> Option<Box<dyn Records>> {
        let text = (self.0)();
        let lines = text.split_inclusive(|&b| b == b'\n');
        Some(Box::new(Held(lines.map(<[u8]>::to_vec).collect())))
    }
}

/// The write operation of a file of a process's `/proc` directory that has
/// one, as a `proc_write` handler: given the bytes and the file position,
/// the count it took and the position it leaves (Linux's `*ppos`).
pub(crate) type Writer = Box<Write>;
type Write = dyn Fn(&[u8], u64) -> Result<(usize, u64), Errno> + Send + Sync;

/// Opens a file again, for an opener of that user namespace with those flags.
pub(crate) type Again = Box<dyn Fn(crate::users::UserNs, u32) -> SeqFile + Send + Sync>;

/// How often what a file shows changed.
pub(crate) type Changes = Box<dyn Fn() -> u64 + Send + Sync>;

/// The furthest position `generic_file_llseek` gives a file of `/proc`:
/// its file system keeps the `s_maxbytes` each starts with
/// (`MAX_NON_LFS`).
pub(crate) const PROC_LARGEST: u64 = 0x7fff_ffff;
/// Where an `lseek` takes a file of size 0 that is at `position`, as
/// Linux's `generic_file_llseek` and `default_llseek` find it: `SEEK_END`
/// goes from 0, and `SEEK_DATA` and `SEEK_HOLE` are `ENXIO` wherever they
/// start, a negative offset too, as a file of no bytes has neither. Before
/// the start or past `largest` is `EINVAL`.
pub(crate) fn empty_file_seek(
    position: u64,
    (offset, whence): (i64, u32),
    largest: u64,
) -> Result<u64, Errno> {
    let base = match whence {
        0 | 2 => 0,
        // Where it is, which is not checked.
        1 if offset == 0 => return Ok(position),
        1 => position,
        3 | 4 => return Err(Errno(6)), // ENXIO
        _ => return Err(Errno::EINVAL),
    };
    base.checked_add_signed(offset)
        .filter(|&target| target <= largest)
        .ok_or(Errno::EINVAL)
}

/// Where a reader has got to, as Linux's `struct seq_file` keeps it.
struct State {
    /// The bytes gathered but not yet read (`buf`, `count`).
    pending: Vec<u8>,
    /// How far into `pending` the reader is (`from`).
    from: usize,
    /// The index of the next record to gather (`index`).
    next: u64,
    /// The file position (`f_pos`).
    position: u64,
    /// The size of the buffer, which a long record doubles (`size`).
    buffer: usize,
    /// The position the records are read up to (`read_pos`), from which a
    /// read anywhere else walks there first: a write moves the position away
    /// from it, and a positioned read moves it alone. `None` when even a read
    /// from the position it had walks again.
    walked: Option<u64>,
}

/// A file served from its [`Records`] as it is read, of size 0. A
/// system-wide one, as a `proc_create` file is, gives `EIO` for a write, as
/// `proc_reg_write` does without a `proc_write`; one of a process's `/proc`
/// directory ([`Self::of_task`]) has no write operation at all (`EINVAL`).
pub(crate) struct SeqFile {
    /// Its `f_pos_lock` ([`FileHandle::position_lock`]).
    position_lock: Mutex<()>,
    records: Arc<dyn Records>,
    /// The access mode it was opened with (`O_RDONLY`, `O_WRONLY` or
    /// `O_RDWR`), which `F_GETFL` shows and a read or write checks.
    access: u32,
    writable: bool,
    /// Its write operation, if it has one ([`Self::writing`]).
    writer: Option<Arc<Write>>,
    /// How many of the bytes of a write, of that count at that position, its
    /// operation reads, or the error it gives before it reads any
    /// ([`Self::reading`]).
    reads: Arc<dyn Fn(usize, u64) -> Result<usize, Errno> + Send + Sync>,
    /// What a write on a descriptor open for writing gives.
    unwritable: Errno,
    /// Whether Linux makes it with `seq_open`, which clears `FMODE_PWRITE`
    /// so that a `pwrite` is `ESPIPE`; `cmdline` and `environ` have read
    /// operations of their own instead ([`Self::not_seq_opened`]).
    seq_opened: bool,
    /// The furthest an `lseek` goes in one not so opened
    /// ([`empty_file_seek`]).
    largest: u64,
    /// What `fstat` shows but the owner.
    stat: FileStat,
    /// Its inode's owner, for a file of a process's `/proc` directory
    /// ([`crate::proc::Owners`]).
    owner: Option<crate::proc::Owner>,
    /// Its mode and owner, for a file of `/proc/net`, which keeps new ones.
    kept: Option<Arc<crate::proc_nodes::Opened>>,
    /// How such a file is opened again ([`Self::reopened_by`]).
    again: Option<Again>,
    /// What a poll of it tells of, if it has one ([`Self::telling`]), and
    /// the change it was open at or a poll last told of, which a `dup` and
    /// a child share.
    changes: Option<(Changes, AtomicU64)>,
    state: Mutex<State>,
    /// The position a read or a seek last left ([`State::position`]), which
    /// is told without waiting for one going on: an `fdinfo` that its own
    /// number is a descriptor of shows its own (Linux's `f_pos`).
    at: AtomicU64,
    /// What `F_SETFL` set on it ([`crate::files::StatusFlags`]).
    status: crate::files::StatusFlags,
}
impl SeqFile {
    pub(crate) fn open(records: Box<dyn Records>, flags: u32) -> Self {
        Self::of(Arc::from(records), flags)
    }
    fn of(records: Arc<dyn Records>, flags: u32) -> Self {
        let path_only = flags & crate::files::O_PATH != 0;
        Self {
            position_lock: Mutex::default(),
            status: crate::files::StatusFlags::opened(flags),
            records,
            // `O_PATH` opens for nothing.
            access: if path_only {
                crate::files::O_PATH
            } else {
                flags & 3
            },
            writable: !path_only && paludarium_host::fs::lets_write(flags),
            writer: None,
            reads: Arc::new(|count, _| Ok(count)),
            unwritable: Errno::EIO,
            seq_opened: true,
            largest: PROC_LARGEST,
            stat: crate::proc::entry_stat(),
            owner: None,
            kept: None,
            again: None,
            changes: None,
            at: AtomicU64::new(0),
            state: Mutex::new(State {
                pending: Vec::new(),
                from: 0,
                next: 0,
                position: 0,
                buffer: BUFFER,
                walked: Some(0),
            }),
        }
    }
    /// The same, which is the system-wide file `entry`.
    pub(crate) fn of_entry(self, entry: crate::proc::SystemEntry) -> Self {
        Self {
            stat: entry.stat(),
            ..self
        }
    }
    /// A file of a process's `/proc` directory, whose `fstat` shows `stat`
    /// with `owner`'s user and group, and which has no write operation.
    pub(crate) fn of_task(
        records: Box<dyn Records>,
        flags: u32,
        stat: FileStat,
        owner: crate::proc::Owner,
    ) -> Self {
        Self {
            unwritable: Errno::EINVAL,
            stat,
            owner: Some(owner),
            ..Self::open(records, flags)
        }
    }
    /// The same, opened again by `again`.
    pub(crate) fn reopened_by(self, again: Again) -> Self {
        Self {
            again: Some(again),
            ..self
        }
    }
    /// The same, for a file of `/proc/net`, which keeps a new mode and
    /// owner in `kept`.
    pub(crate) fn keeping(self, kept: Arc<crate::proc_nodes::Opened>) -> Self {
        Self {
            kept: Some(kept),
            ..self
        }
    }
    /// The same, whose writes give `error`.
    pub(crate) fn refusing_writes(self, error: Errno) -> Self {
        Self {
            unwritable: error,
            ..self
        }
    }
    /// Its write operation from `offset`: the count, and the position it
    /// leaves.
    fn write_from(&self, offset: u64, b: &[u8]) -> Result<(usize, u64), Errno> {
        if !self.writable {
            return Err(Errno::EBADF);
        }
        self.writer.as_ref().ok_or(self.unwritable)?(b, offset)
    }
    /// The same, with `writer` as its write operation, as `comm`,
    /// `uid_map`, `gid_map` and `setgroups` have one.
    pub(crate) fn writing(self, writer: Writer) -> Self {
        Self {
            writer: Some(Arc::from(writer)),
            ..self
        }
    }
    /// The same, whose write operation reads only as much as `reads` says.
    pub(crate) fn reading(
        self,
        reads: impl Fn(usize, u64) -> Result<usize, Errno> + Send + Sync + 'static,
    ) -> Self {
        Self {
            reads: Arc::new(reads),
            ..self
        }
    }
    /// The same, with a poll that tells once of `changes` made from now on.
    pub(crate) fn telling(self, changes: Changes) -> Self {
        let seen = AtomicU64::new(changes());
        Self {
            changes: Some((changes, seen)),
            ..self
        }
    }
    /// The same, for a file Linux does not open with `seq_open`, whose
    /// `pwrite` checks its access mode and write operation as a `write`
    /// does, and whose `lseek` is `generic_file_llseek`.
    pub(crate) fn not_seq_opened(self) -> Self {
        Self {
            seq_opened: false,
            ..self
        }
    }
    /// The same, whose `lseek` is `default_llseek`, which goes to any
    /// position, as `oom_score_adj`'s is.
    pub(crate) fn seeking_anywhere(self) -> Self {
        Self {
            largest: i64::MAX.unsigned_abs(),
            ..self
        }
    }
    /// Gathers whole records until `wanted` bytes are there or one more
    /// would fill the buffer, as `seq_read_iter` does; the first always
    /// goes in, the buffer doubling until it fits. A record that fails
    /// ends the gathering, and fails the read when it is the first.
    fn gather(&self, state: &mut State, wanted: usize) -> Result<(), Errno> {
        state.pending.clear();
        state.from = 0;
        self.records.start(state.next)?;
        let held = self.records.held();
        let records = held.as_deref().unwrap_or(&*self.records);
        loop {
            let before = state.pending.len();
            let after = match records.record_into(state.next, &mut state.pending) {
                Ok(Some(after)) => after,
                Ok(None) => return Ok(()),
                Err(e) => {
                    state.pending.truncate(before);
                    return if before == 0 { Err(e) } else { Ok(()) };
                }
            };
            if before == 0 {
                while state.pending.len() >= state.buffer {
                    state.buffer *= 2;
                }
            } else if state.pending.len() >= state.buffer {
                state.pending.truncate(before);
                return Ok(());
            }
            state.next = after;
            if state.pending.len() >= wanted {
                return Ok(());
            }
        }
    }
    /// As Linux's `seq_lseek`: from the start or the current position,
    /// never the end, which it does not know. A walk that a record fails
    /// leaves it at the start. One not opened with `seq_open` goes as a
    /// file of size 0 does ([`empty_file_seek`]), and makes nothing until
    /// it is read. A guest's `lseek` (`walks`) to where a write left the
    /// position walks there too, which the kernel's own asking does not.
    fn seek_to(&self, offset: i64, whence: u32, walks: bool) -> Result<u64, Errno> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let result = self.seek_in(&mut state, offset, whence, walks);
        self.at.store(state.position, Ordering::SeqCst);
        result
    }
    /// [`Self::seek_to`] of the open file's own `state`.
    fn seek_in(
        &self,
        state: &mut State,
        offset: i64,
        whence: u32,
        walks: bool,
    ) -> Result<u64, Errno> {
        if !self.seq_opened {
            let target = empty_file_seek(state.position, (offset, whence), self.largest)?;
            self.move_in(state, target);
            return Ok(target);
        }
        let base = match whence {
            0 => 0,
            1 => state.position,
            _ => return Err(Errno::EINVAL),
        };
        let target = base.checked_add_signed(offset).ok_or(Errno::EINVAL)?;
        if i64::try_from(target).is_err() {
            return Err(Errno::EINVAL);
        }
        if (walks || target != state.position)
            && state.walked != Some(target)
            && let Err(e) = self.walk_to(state, target)
        {
            self.walk_to(state, 0)?;
            state.position = 0;
            return Err(e);
        }
        state.position = target;
        Ok(target)
    }
    /// Moves the position of the open file's own `state` to `target`, where
    /// the next read walks.
    fn move_in(&self, state: &mut State, target: u64) {
        if target != state.position {
            state.position = target;
            if !self.seq_opened {
                state.walked = None;
            }
        }
    }
    /// A read of some bytes at `from` in the open file's own `state`, which
    /// leaves the position alone. One with a read operation of its own makes
    /// its text again for each, not only for one from the start.
    fn read_from(&self, state: &mut State, from: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        if !self.seq_opened {
            state.walked = None;
        }
        // Where the records are not read up to, they are walked there first,
        // as `seq_read_iter` does `traverse` when `ki_pos` is not
        // `read_pos`; a walk that fails starts over and fails the read.
        if state.walked != Some(from)
            && let Err(e) = self.walk_to(state, from)
        {
            // One with a read operation of its own walks again next time.
            if self.seq_opened {
                self.walk_to(state, 0)?;
            }
            return Err(e);
        }
        // A read from the start starts the records over.
        if from == 0 {
            state.pending.clear();
            state.from = 0;
            state.next = 0;
        }
        let mut copied = 0;
        let waiting = &state.pending[state.from..];
        if !waiting.is_empty() {
            copied = buf.len().min(waiting.len());
            buf[..copied].copy_from_slice(&waiting[..copied]);
            state.from += copied;
            if state.from < state.pending.len() {
                state.walked = Some(from + copied as u64);
                return Ok(copied);
            }
        }
        // With what was left all read, the next record is gathered now,
        // even when the reader has no room left for it.
        if let Err(e) = self.gather(state, buf.len() - copied)
            && copied == 0
        {
            return Err(e);
        }
        let count = (buf.len() - copied).min(state.pending.len());
        buf[copied..copied + count].copy_from_slice(&state.pending[..count]);
        state.from = count;
        copied += count;
        state.walked = Some(from + copied as u64);
        Ok(copied)
    }
    /// Starts over and walks to `offset`, as Linux's `traverse`: past the
    /// end it only reads nothing, and a record that fails fails it.
    fn walk_to(&self, state: &mut State, offset: u64) -> Result<(), Errno> {
        state.walked = None;
        self.walk(state, offset)?;
        state.walked = Some(offset);
        Ok(())
    }
    fn walk(&self, state: &mut State, offset: u64) -> Result<(), Errno> {
        state.pending.clear();
        state.from = 0;
        state.next = 0;
        if offset == 0 {
            return Ok(());
        }
        self.records.start(state.next)?;
        let held = self.records.held();
        let records = held.as_deref().unwrap_or(&*self.records);
        let mut reached = 0;
        while let Some((record, after)) = records.record(state.next)? {
            state.next = after;
            let length = record.len() as u64;
            if reached + length > offset {
                state.from = (offset - reached) as usize;
                state.pending = record;
                return Ok(());
            }
            reached += length;
            if reached == offset {
                return Ok(());
            }
        }
        Ok(())
    }
}
/// Whether `file` is one of these, whose reads its size of 0 does not
/// bound.
pub(crate) fn is_file(file: &dyn std::any::Any) -> bool {
    file.is::<SeqFile>()
}
/// A `pread` of `file` at `offset`, if it is one of these opened with
/// `seq_open`: its position stays, whatever becomes of the read.
pub(crate) fn read_at(
    file: &dyn std::any::Any,
    offset: u64,
    buf: &mut [u8],
) -> Option<Result<usize, Errno>> {
    let file = file
        .downcast_ref::<SeqFile>()
        .filter(|file| file.seq_opened)?;
    if buf.is_empty() {
        return Some(Ok(0));
    }
    let mut state = file.state.lock().unwrap_or_else(PoisonError::into_inner);
    Some(file.read_from(&mut state, offset, buf))
}
/// Whether `file` is one of these opened with `seq_open`, which takes no
/// `pwrite` whatever its access mode.
pub(crate) fn seq_opened(file: &dyn std::any::Any) -> bool {
    file.downcast_ref::<SeqFile>()
        .is_some_and(|file| file.seq_opened)
}
/// The open file `file` of `/proc/net` opened again with `flags` by an opener
/// whose user namespace is `user`: of the same inode, whose network
/// namespace it shows whatever has become of the task it was opened of.
pub(crate) fn opened_again(
    file: &dyn FileHandle,
    user: crate::users::UserNs,
    flags: u32,
) -> Option<SeqFile> {
    let again = file.as_any()?.downcast_ref::<SeqFile>()?.again.as_ref()?;
    Some(again(user, flags))
}
/// The open file `file` of a process's directory opened again with `flags`:
/// of the same inode, with the operations it has, which answer for the task
/// it was opened of, gone or not.
pub(crate) fn of_the_same_task(file: &dyn std::any::Any, flags: u32) -> Option<SeqFile> {
    let held = file.downcast_ref::<SeqFile>()?;
    Some(SeqFile {
        writer: held.writer.clone(),
        reads: Arc::clone(&held.reads),
        unwritable: held.unwritable,
        seq_opened: held.seq_opened,
        largest: held.largest,
        stat: held.stat,
        owner: held.owner.clone(),
        ..SeqFile::of(Arc::clone(&held.records), flags)
    })
}
/// Whether `file` keeps a new mode and owner itself ([`SeqFile::keeping`]).
pub(crate) fn keeps(file: &dyn FileHandle) -> bool {
    file.as_any()
        .and_then(|any| any.downcast_ref::<SeqFile>())
        .is_some_and(|file| file.kept.is_some())
}
/// The inode of `file`, if it is one of these of a process's `/proc`
/// directory ([`crate::proc::task_inode`]).
pub(crate) fn task_inode(file: &dyn std::any::Any) -> Option<&crate::proc::Owner> {
    file.downcast_ref::<SeqFile>()?.owner.as_ref()
}
/// Whether `file` is one of these that has no write operation at all, not
/// one that refuses every write.
pub(crate) fn cannot_write(file: &dyn std::any::Any) -> bool {
    file.downcast_ref::<SeqFile>()
        .is_some_and(|file| file.writer.is_none() && file.unwritable == Errno::EINVAL)
}
/// What the write operation of `file`, if it is one of these, gives for
/// `bytes` at `offset`, leaving the file's own position alone: the count,
/// and the position after them, which is the operation's to move.
pub(crate) fn write_from(
    file: &dyn std::any::Any,
    offset: u64,
    bytes: &[u8],
) -> Option<Result<(usize, u64), Errno>> {
    file.downcast_ref::<SeqFile>()
        .map(|file| file.write_from(offset, bytes))
}
/// How many of the `count` bytes of a write at `position` the write
/// operation of `file`, if it is one of these, reads: none without one.
pub(crate) fn reads(
    file: &dyn std::any::Any,
    count: usize,
    position: u64,
) -> Option<Result<usize, Errno>> {
    file.downcast_ref::<SeqFile>().map(|file| {
        if file.writer.is_none() {
            return Ok(0);
        }
        (file.reads)(count, position)
    })
}
/// A guest's `lseek` of `file`, if it is one of these.
pub(crate) fn lseek(
    file: &dyn std::any::Any,
    offset: i64,
    whence: u32,
) -> Option<Result<u64, Errno>> {
    let file = file.downcast_ref::<SeqFile>()?;
    Some(file.seek_to(offset, whence, true))
}
/// Moves the position of `file` to `position` as its own write does, where
/// the next read walks to: whether it is one of these.
pub(crate) fn move_to(file: &dyn std::any::Any, position: u64) -> bool {
    let Some(file) = file.downcast_ref::<SeqFile>() else {
        return false;
    };
    let mut state = file.state.lock().unwrap_or_else(PoisonError::into_inner);
    file.move_in(&mut state, position);
    file.at.store(position, Ordering::SeqCst);
    true
}
/// Whether a poll of `file` tells of changes ([`SeqFile::telling`]).
pub(crate) fn tells(file: &dyn FileHandle) -> bool {
    file.as_any()
        .and_then(|any| any.downcast_ref::<SeqFile>())
        .is_some_and(|file| file.changes.is_some())
}
/// A poll found `file`'s generation at `generation`
/// ([`FileHandle::readiness`]) and told of what changed until then, which
/// the next one does not again.
pub(crate) fn polled(file: &dyn FileHandle, generation: u64) {
    if let Some((_, seen)) = file
        .as_any()
        .and_then(|any| any.downcast_ref::<SeqFile>())
        .and_then(|file| file.changes.as_ref())
    {
        seen.store(generation - 1, Ordering::SeqCst);
    }
}
/// Keeps the last `n` bytes a read of `file` took for the next read, as
/// `seq_read_iter` keeps what it could not copy in its buffer; false when
/// `file` is not one of these or the bytes are no longer held.
pub(crate) fn give_back(file: &dyn std::any::Any, n: usize) -> bool {
    let Some(file) = file.downcast_ref::<SeqFile>() else {
        return false;
    };
    let mut state = file.state.lock().unwrap_or_else(PoisonError::into_inner);
    if n > state.from || state.position < n as u64 {
        return false;
    }
    state.from -= n;
    state.position -= n as u64;
    state.walked = state.walked.and_then(|walked| walked.checked_sub(n as u64));
    file.at.store(state.position, Ordering::SeqCst);
    true
}
impl FileHandle for SeqFile {
    fn operations(&self) -> paludarium_host::Operations {
        if cannot_write(self) {
            paludarium_host::Operations::Read
        } else {
            paludarium_host::Operations::Both
        }
    }
    fn position_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.position_lock)
    }
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
    /// One whose poll tells of changes ([`Self::telling`]) can always be
    /// read, never written, and has an error and an exceptional condition
    /// once it changed. The changes are the generations. Another has no
    /// poll (`EPERM`).
    fn readiness(&self) -> Result<(u32, u64, u64), Errno> {
        let (changes, seen) = self.changes.as_ref().ok_or(Errno::EPERM)?;
        let now = changes();
        let mask = if now == seen.load(Ordering::SeqCst) {
            READABLE_POLLMASK
        } else {
            crate::events::CHANGED_POLLMASK
        };
        Ok((mask, now + 1, now + 1))
    }
    fn read(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        if buf.is_empty() {
            // A task's file with a read operation of its own asks for the
            // task first.
            if !self.seq_opened && self.owner.is_some() {
                self.records.record(0)?;
            }
            return Ok(0);
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let position = state.position;
        let read = self.read_from(&mut state, position, buf)?;
        state.position += read as u64;
        self.at.store(state.position, Ordering::SeqCst);
        Ok(read)
    }
    /// Its write operation, from the file position; otherwise it has no
    /// `proc_write` (`EIO`) or no write operation (`EINVAL`), or `EBADF` on
    /// a descriptor opened read-only.
    fn write(&self, b: &[u8]) -> Result<usize, Errno> {
        if !self.writable {
            return Err(Errno::EBADF);
        }
        let Some(writer) = &self.writer else {
            return Err(self.unwritable);
        };
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (count, position) = writer(b, state.position)?;
        self.move_in(&mut state, position);
        self.at.store(position, Ordering::SeqCst);
        Ok(count)
    }
    /// One not opened with `seq_open` writes through its position
    /// (`ENODEV`), or, where no `lseek` goes, from there. Where `seq_open`
    /// leaves nowhere to `pwrite`, that is `ESPIPE` before this is asked.
    fn write_at(&self, offset: u64, b: &[u8]) -> Result<usize, Errno> {
        if !self.seq_opened && offset <= self.largest {
            return Err(Errno::ENODEV);
        }
        self.write_from(offset, b).map(|(count, _)| count)
    }
    /// Through its position (`ENODEV`), or nothing from where no `lseek`
    /// goes.
    fn read_at(&self, offset: u64, _: &mut [u8]) -> Result<usize, Errno> {
        if !self.seq_opened && offset > self.largest {
            return Ok(0);
        }
        Err(Errno::ENODEV)
    }
    fn seek(&self, offset: i64, whence: u32) -> Result<u64, Errno> {
        if (offset, whence) == (0, 1) {
            return Ok(self.at.load(Ordering::SeqCst));
        }
        self.seek_to(offset, whence, false)
    }
    /// Size 0, as Linux's `/proc`: a reader goes by what `read` gives.
    fn stat(&self) -> Result<FileStat, Errno> {
        Ok(match (&self.kept, &self.owner) {
            (Some(kept), _) => kept.stat(),
            (None, Some(owner)) => crate::proc::owned(self.stat, owner),
            (None, None) => self.stat,
        })
    }
    fn set_mode(&self, mode: u32) -> Result<(), Errno> {
        self.kept
            .as_ref()
            .ok_or(Errno::EPERM)?
            .change(crate::proc_nodes::Changed {
                mode: Some(mode),
                ..Default::default()
            });
        Ok(())
    }
    fn set_owner(&self, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
        self.kept
            .as_ref()
            .ok_or(Errno::EPERM)?
            .change(crate::proc_nodes::Changed {
                uid,
                gid,
                ..Default::default()
            });
        Ok(())
    }
    fn set_times(&self, _: Option<i128>, mtime: Option<i128>) -> Result<(), Errno> {
        self.kept
            .as_ref()
            .ok_or(Errno::EPERM)?
            .change(crate::proc_nodes::Changed {
                mtime_ns: mtime,
                ..Default::default()
            });
        Ok(())
    }
    fn truncate(&self, _: u64) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }
    fn flock(&self, _: u32) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }
    fn flags(&self) -> u32 {
        self.status.of(self.access)
    }
    /// `F_SETFL`, as Linux's `setfl`.
    fn set_flags(&self, flags: u32) -> Result<(), Errno> {
        self.status.set(flags);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Records `"<n>\n"` for each number in the shared list, by their
    /// place in it.
    struct Numbers(Arc<Mutex<Vec<u32>>>);
    /// A list that starts with this fails every record.
    const FAILS: u32 = u32::MAX;
    impl Records for Numbers {
        fn record(&self, index: u64) -> Result<Option<(Vec<u8>, u64)>, Errno> {
            let numbers = self.0.lock().unwrap();
            if numbers.first() == Some(&FAILS) {
                return Err(Errno::EACCES);
            }
            let number = usize::try_from(index).ok().and_then(|i| numbers.get(i));
            Ok(number.map(|number| (format!("{number}\n").into_bytes(), index + 1)))
        }
    }
    fn file(numbers: &[u32]) -> (SeqFile, Arc<Mutex<Vec<u32>>>) {
        let shared = Arc::new(Mutex::new(numbers.to_vec()));
        let file = SeqFile::open(Box::new(Numbers(shared.clone())), 0);
        (file, shared)
    }
    fn read(file: &SeqFile, count: usize) -> Vec<u8> {
        let mut buf = vec![0; count];
        let n = file.read(&mut buf).unwrap();
        buf.truncate(n);
        buf
    }

    /// A read of [`Lines`] makes the text once, however many lines it takes,
    /// and each read makes it anew.
    #[test]
    fn the_lines_of_one_read_are_of_one_text() {
        let made = Arc::new(Mutex::new(0u32));
        let count = Arc::clone(&made);
        let text = move || {
            let mut made = count.lock().unwrap();
            *made += 1;
            (0..100)
                .map(|line| format!("{line} of {made}\n"))
                .collect::<String>()
                .into_bytes()
        };
        let file = SeqFile::open(Box::new(Lines(text)), 0);
        let all = |made: u32| {
            (0..100)
                .map(|line| format!("{line} of {made}\n"))
                .collect::<String>()
        };
        assert_eq!(read(&file, 4096), all(1).as_bytes());
        assert_eq!(*made.lock().unwrap(), 1);
        // The next read looks again, and finds the first hundred lines read.
        assert_eq!(read(&file, 4096), b"");
        assert_eq!(*made.lock().unwrap(), 2);
        let again = SeqFile::open(Box::new(Lines(|| b"a\nb\n".to_vec())), 0);
        assert_eq!(read(&again, 2), b"a\n");
        assert_eq!(read(&again, 2), b"b\n");
    }

    #[test]
    fn a_read_sees_the_records_of_that_moment_from_where_it_had_got_to() {
        let (file, numbers) = file(&[1, 2, 3]);
        // The first record and part of the second: the rest of that one
        // stays as it was gathered.
        assert_eq!(read(&file, 3), b"1\n2");
        numbers.lock().unwrap()[1] = 9;
        numbers.lock().unwrap().push(4);
        assert_eq!(read(&file, 100), b"\n3\n4\n");
        assert_eq!(read(&file, 100), b"");
        // From the start again, everything as it is now.
        assert_eq!(file.seek(0, 0), Ok(0));
        assert_eq!(read(&file, 100), b"1\n9\n3\n4\n");
    }

    /// A read elsewhere, whatever becomes of it, leaves the position and what
    /// the next read there gives; one of no bytes asks for nothing.
    #[test]
    fn a_positioned_read_leaves_the_position_alone() {
        let (file, numbers) = file(&[1, 2, 3]);
        let read_at = |offset, count: usize| {
            let mut buf = vec![0; count];
            let read = super::read_at(&file, offset, &mut buf).unwrap();
            read.map(|n| buf[..n].to_vec())
        };
        assert_eq!(read(&file, 3), b"1\n2");
        for (offset, count, expected) in [
            (0, 2, &b"1\n"[..]),
            (4, 100, b"3\n"),
            (0, 100, b"1\n2\n3\n"),
            (100, 5, b""),
            (100, 0, b""),
        ] {
            assert_eq!(read_at(offset, count).unwrap(), expected, "{offset}");
            assert_eq!(file.seek(0, 1), Ok(3), "{offset}");
        }
        for offset in [0, 5] {
            numbers.lock().unwrap()[0] = FAILS;
            assert_eq!(read_at(offset, 5), Err(Errno::EACCES), "{offset}");
            assert_eq!(read_at(offset, 0).unwrap(), b"", "{offset}");
            assert_eq!(file.seek(0, 1), Ok(3), "{offset}");
            numbers.lock().unwrap()[0] = 1;
        }
        assert_eq!(read(&file, 100), b"\n3\n");
        assert_eq!(file.seek(0, 1), Ok(6));
        // A guest's `lseek` to where it is walks there from where the read
        // ended: a failure is its own, and leaves it at the start.
        assert_eq!(read_at(0, 2).unwrap(), b"1\n");
        assert_eq!(lseek(&file, 0, 1), Some(Ok(6)));
        numbers.lock().unwrap()[0] = FAILS;
        assert_eq!(read_at(2, 2), Err(Errno::EACCES));
        assert_eq!(lseek(&file, 0, 1), Some(Err(Errno::EACCES)));
        assert_eq!(lseek(&file, 0, 1), Some(Ok(0)));
    }

    #[test]
    fn a_read_gathers_the_next_record_even_with_no_room_left() {
        let (file, numbers) = file(&[1, 2]);
        assert_eq!(read(&file, 1), b"1");
        // What was left fills the read exactly; the next record is
        // gathered then, so a later change does not show.
        assert_eq!(read(&file, 1), b"\n");
        numbers.lock().unwrap()[1] = 7;
        assert_eq!(read(&file, 100), b"2\n");
    }

    #[test]
    fn a_read_stops_at_a_page_of_whole_records() {
        let (file, _) = file(&(0..2000).collect::<Vec<_>>());
        let first = read(&file, 1 << 20);
        assert!(first.len() < BUFFER && first.ends_with(b"\n"));
        assert!(BUFFER - first.len() <= "1999\n".len());
        assert_eq!(read(&file, 0), b"");
    }

    #[test]
    fn a_seek_walks_from_the_start_and_never_from_the_end() {
        let (file, numbers) = file(&[10, 20, 30]);
        assert_eq!(file.seek(4, 0), Ok(4));
        numbers.lock().unwrap()[2] = 40;
        assert_eq!(read(&file, 100), b"0\n40\n");
        assert_eq!(file.seek(-4, 1), Ok(5));
        assert_eq!(read(&file, 100), b"\n40\n");
        assert_eq!(file.seek(0, 2), Err(Errno::EINVAL));
        assert_eq!(file.seek(-100, 1), Err(Errno::EINVAL));
        assert_eq!(file.seek(100, 0), Ok(100));
        assert_eq!(read(&file, 100), b"");
    }

    #[test]
    fn it_is_a_system_wide_file_of_size_0_that_cannot_be_written() {
        let (file, _) = file(&[1]);
        assert_eq!(file.stat().unwrap().size, 0);
        assert_eq!(file.write(b"x"), Err(Errno::EBADF));
        let numbers = Arc::new(Mutex::new(Vec::new()));
        let writable = SeqFile::open(Box::new(Numbers(numbers)), 1);
        assert_eq!(writable.write(b"x"), Err(Errno::EIO));
    }

    #[test]
    fn a_failing_record_fails_the_read_or_seek_that_reaches_it_first() {
        let (file, numbers) = file(&[FAILS, 1]);
        assert_eq!(read(&file, 0), b"");
        assert_eq!(file.read(&mut [0; 10]), Err(Errno::EACCES));
        // A walk that fails leaves the file at the start.
        assert_eq!(file.seek(1, 0), Err(Errno::EACCES));
        assert_eq!(file.seek(0, 1), Ok(0));
        numbers.lock().unwrap()[0] = 5;
        assert_eq!(read(&file, 2), b"5\n");
        // From the start again, the first record fails again.
        numbers.lock().unwrap()[0] = FAILS;
        assert_eq!(file.seek(0, 0), Ok(0));
        assert_eq!(file.read(&mut [0; 10]), Err(Errno::EACCES));
    }

    #[test]
    fn a_file_of_a_process_has_its_owner_and_no_write_operation() {
        let owner = crate::proc::Owner::default();
        *owner.lock().unwrap() = (7, 8);
        let numbers = Arc::new(Mutex::new(vec![1]));
        let stat = crate::proc::private_stat(0);
        let file = SeqFile::of_task(Box::new(Numbers(numbers)), 2, stat, owner);
        let shown = file.stat().unwrap();
        assert_eq!((shown.uid, shown.gid, shown.mode), (7, 8, stat.mode));
        assert_eq!(file.write(b"x"), Err(Errno::EINVAL));
        assert_eq!(read(&file, 10), b"1\n");
        assert_eq!(file.flags(), 2);
    }

    #[test]
    fn a_write_operation_moves_the_position_the_next_read_walks_to() {
        let numbers = Arc::new(Mutex::new(vec![10, 20]));
        let shared = numbers.clone();
        let stat = crate::proc::private_stat(0);
        let file = SeqFile::of_task(Box::new(Numbers(numbers)), 2, stat, Default::default())
            .writing(Box::new(move |b, at| {
                if at != 0 {
                    return Err(Errno::EINVAL);
                }
                shared.lock().unwrap().push(b.len() as u32);
                Ok((b.len(), b.len() as u64))
            }));
        assert_eq!(file.write(b"abc"), Ok(3));
        // Three bytes in, among the records as they are now.
        assert_eq!(read(&file, 100), b"20\n3\n");
        assert_eq!(file.write(b"x"), Err(Errno::EINVAL));
        // From an offset of the caller's, the file's position stays.
        let from = |at| write_from(&file, at, b"");
        assert_eq!(from(0), Some(Ok((0, 0))));
        assert_eq!(from(3), Some(Err(Errno::EINVAL)));
        assert_eq!(file.seek(0, 0), Ok(0));
        assert_eq!(read(&file, 100), b"10\n20\n3\n0\n");
        // `cmdline` and `environ` write through the position instead.
        let other = SeqFile::of_task(
            Box::new(Numbers(Default::default())),
            2,
            stat,
            Default::default(),
        );
        assert_eq!(other.not_seq_opened().write_at(0, b"x"), Err(Errno::ENODEV));
    }
    /// Records held for each gather: reaching one by itself takes the first
    /// away.
    struct Changing(Arc<Mutex<Vec<Vec<u8>>>>);
    impl Records for Changing {
        fn record(&self, index: u64) -> Result<Option<(Vec<u8>, u64)>, Errno> {
            let mut now = self.0.lock().unwrap();
            now.remove(0);
            Held(now.clone()).record(index)
        }
        fn held(&self) -> Option<Box<dyn Records>> {
            Some(Box::new(Held(self.0.lock().unwrap().clone())))
        }
    }
    #[test]
    fn held_records_stay_for_a_whole_gather() {
        let list = [&b"a\n"[..], b"", b"b\n", b"c\n"].map(<[u8]>::to_vec);
        let list = Arc::new(Mutex::new(list.to_vec()));
        let file = SeqFile::open(Box::new(Changing(Arc::clone(&list))), 0);
        let mut buf = [0; 16];
        let n = file.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"a\nb\nc\n");
        // The next read starts where the last gather ended.
        list.lock().unwrap().push(b"d\n".to_vec());
        let n = file.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"d\n");
        assert_eq!(file.read(&mut buf), Ok(0));
    }
}
