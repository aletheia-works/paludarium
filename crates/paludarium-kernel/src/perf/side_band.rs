//! The side-band records, as Linux's `kernel/events/core.c` writes them
//! to the buffers of the events that ask for them: `PERF_RECORD_MMAP` and
//! `MMAP2` of a mapping (`perf_event_mmap`), `COMM` of a new name
//! (`perf_event_comm`), `FORK` and `EXIT` of a task
//! (`perf_event_task`), `NAMESPACES` of a task's namespaces
//! (`perf_event_namespaces`), and `SWITCH` or `SWITCH_CPU_WIDE` of a
//! thread that went to sleep and runs again (`perf_event_switch`). Each
//! goes to the enabled events of the CPU of the thread that writes it and
//! those that count it (`perf_iterate_sb`), through the buffer that event
//! writes to, with the `sample_id` of that thread.

use super::sample::{Who, header, put};
use super::{Event, Events, bit, lock};
use crate::ThreadGroup;
use paludarium_mmu::{AddressSpace, Vma, vm};
use std::sync::Arc;
use std::sync::atomic::Ordering;

const RECORD_MMAP: u32 = 1;
const RECORD_COMM: u32 = 3;
const RECORD_EXIT: u32 = 4;
const RECORD_FORK: u32 = 7;
const RECORD_MMAP2: u32 = 10;
const RECORD_SWITCH: u32 = 14;
const RECORD_SWITCH_CPU_WIDE: u32 = 15;
const RECORD_NAMESPACES: u32 = 16;

const MISC_USER: u16 = 2;
const MISC_COMM_EXEC: u16 = 1 << 13;
const MISC_MMAP_DATA: u16 = 1 << 13;
const MISC_MMAP_BUILD_ID: u16 = 1 << 14;
const MISC_SWITCH_OUT: u16 = 1 << 13;

const PROT_READ: u32 = 1;
const PROT_WRITE: u32 = 2;
const PROT_EXEC: u32 = 4;
const MAP_SHARED: u32 = 1;
const MAP_PRIVATE: u32 = 2;
const MAP_LOCKED: u32 = 0x2000;

/// Whether `attr` asks for any side-band record
/// (`account_pmu_sb_event`'s and `perf_event_task_match`'s bits).
pub(super) fn asks(attr: &super::Attr) -> bool {
    [bit::MMAP, bit::COMM, bit::TASK, bit::MMAP_DATA, bit::MMAP2]
        .iter()
        .any(|&b| attr.flag(b))
}

/// Whether `attr` is of an event that takes side-band records of the CPU
/// (`account_pmu_sb_event`): one that asks for those [`asks`] gives, or for
/// `namespaces` or `context_switch`, which a task's records do not go to.
pub(super) fn attached(attr: &super::Attr) -> bool {
    asks(attr) || attr.flag(bit::NAMESPACES) || attr.flag(bit::CONTEXT_SWITCH)
}

/// Whether an event that asks for side-band records has been opened, so
/// that the hooks look for receivers only then (Linux's
/// `nr_mmap_events`, `nr_comm_events` and `nr_task_events`).
pub(crate) fn wanted(events: &Events) -> bool {
    events.side_band.load(Ordering::Relaxed)
}

/// Whether an event that asks for any of `kinds` is open on the machine,
/// enabled or not (`nr_mmap_events` and the others).
fn open(events: &Events, kinds: &[u32]) -> bool {
    wanted(events)
        && lock(&events.lists)
            .asking
            .iter()
            .filter_map(super::event)
            .any(|event| kinds.iter().any(|&kind| event.attr.flag(kind)))
}
/// Whether an event with `context_switch` has been opened
/// (`nr_switch_events`), so that a thread's sleeps are looked for.
pub(crate) fn switches(events: &Events) -> bool {
    events.switches.load(Ordering::Relaxed)
}

/// Whether the records of mappings are written (`perf_event_mmap`), which
/// `mmap2` alone does not have done.
fn maps(events: &Events) -> bool {
    open(events, &[bit::MMAP, bit::MMAP_DATA])
}
/// Whether those of tasks are (`perf_event_task`).
fn tasks(events: &Events) -> bool {
    open(events, &[bit::COMM, bit::MMAP, bit::MMAP_DATA, bit::TASK])
}

/// The enabled events of the CPU of `who`, and then those that count thread
/// `tid` of `group`, that `wants` picks (`perf_iterate_sb`).
fn receivers(
    events: &Events,
    group: &ThreadGroup,
    tid: u32,
    who: &Who,
    wants: impl Fn(&super::Attr) -> bool,
) -> Vec<Arc<Event>> {
    let mut all = on_cpu(events, who, &wants);
    all.extend(of_task(events, group, tid, who, wants));
    all
}
/// Those of the events of the CPU (`perf_iterate_sb_cpu`), the latest
/// first, as `attach_sb_event` puts each before the others.
fn on_cpu(events: &Events, who: &Who, wants: impl Fn(&super::Attr) -> bool) -> Vec<Arc<Event>> {
    if !wanted(events) {
        return Vec::new();
    }
    lock(&events.lists)
        .side_band
        .iter()
        .rev()
        .filter_map(super::event)
        .filter(|event| wants(&event.attr) && takes(event, who))
        .collect()
}
/// Those that count thread `tid` of `group` (`perf_iterate_ctx`), the
/// latest first, as `list_add_event` puts each before the others.
fn of_task(
    events: &Events,
    group: &ThreadGroup,
    tid: u32,
    who: &Who,
    wants: impl Fn(&super::Attr) -> bool,
) -> Vec<Arc<Event>> {
    if !wanted(events) {
        return Vec::new();
    }
    lock(&events.lists)
        .counting
        .iter()
        .rev()
        .filter_map(super::event)
        .filter(|event| wants(&event.attr) && event.counts(group, tid) && takes(event, who))
        .collect()
}
/// Whether `event` takes records that `who` writes: it is enabled, and of
/// the CPU `who` is on if it is of one (`event_filter_match`).
fn takes(event: &Event, who: &Who) -> bool {
    if event.cpu >= 0 && event.cpu as u32 != who.cpu {
        return false;
    }
    let state = lock(&event.state);
    state.enabled && !state.removed
}

impl Event {
    /// Writes a record of `kind` and `misc` with `body` after its header
    /// and the `sample_id` of `who` after that, to the buffer the event
    /// writes to; a wakeup it makes signals for `O_ASYNC` as one of a
    /// sample does (`perf_output_wakeup`'s `pending_kill`).
    pub(super) fn side_band(self: &Arc<Self>, kind: u32, misc: u16, body: &[u8], who: &Who) {
        self.side_band_of(kind, misc, body, who, self.stream_id);
    }
    /// The same, by the event of ID `stream` ([`Self::id_sample_of`]).
    fn side_band_of(self: &Arc<Self>, kind: u32, misc: u16, body: &[u8], who: &Who, stream: u64) {
        let Some(top) = self.top() else {
            return;
        };
        let Some(rb) = lock(&top.rb).clone() else {
            return;
        };
        let trailer = self.id_sample_of(who, stream);
        let size = 8 + body.len() + trailer.len();
        let mut record = Vec::with_capacity(size);
        header(&mut record, kind, misc, size);
        record.extend_from_slice(body);
        record.extend_from_slice(&trailer);
        if rb.output(&top, &record, &[], 1, &trailer, 0) {
            top.signal_owner(0, false, true);
        }
    }
}

/// A name as `perf_event_comm_event` and `perf_event_mmap_event` copy it:
/// up to its NUL, with a NUL after it and up to the next 8 bytes.
fn padded(name: &[u8]) -> Vec<u8> {
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    let mut out = name[..end].to_vec();
    out.push(0);
    out.resize(out.len().next_multiple_of(8), 0);
    out
}

/// `perf_event_comm`: thread `tid` of process `pid` is named `name`, by
/// thread `who` of `group` (itself, or a writer of its `comm`), and for
/// `exec` by an `execve` (`PERF_RECORD_MISC_COMM_EXEC`).
pub(crate) fn comm(
    events: &Events,
    group: &ThreadGroup,
    who: &Who,
    (pid, tid): (u32, u32),
    name: &[u8],
    exec: bool,
) {
    comm_from(events, group, who.tid, who, (pid, tid), name, exec);
}

/// What a ring's worker inherited of the events of the thread that made it:
/// for each the ID of that event and of the worker's own, which has the
/// buffer and the state of the event opened.
pub(crate) type WorkerEvents = Arc<Vec<(u64, u64)>>;

/// Those a worker that thread `tid` of `group` makes now inherits, as any
/// thread it made would ([`super::inherit`]). No such events are kept, since
/// there is no such task: only their IDs are.
pub(crate) fn inherited_by_worker(events: &Events, group: &ThreadGroup, tid: u32) -> WorkerEvents {
    if !wanted(events) {
        return Arc::default();
    }
    let lists = lock(&events.lists);
    let inherited = lists
        .counting
        .iter()
        .filter_map(super::event)
        .filter(|event| {
            event.attr.flag(bit::INHERIT) && event.counts(group, tid) && !lock(&event.state).removed
        })
        .map(|event| (event.stream_id, super::take_id()));
    Arc::new(inherited.collect())
}

/// The same, by a ring's worker `who` that has the events `inherited`, and is
/// counted by no others but its CPU's.
pub(crate) fn comm_by_worker(
    events: &Events,
    inherited: &[(u64, u64)],
    who: &Who,
    (pid, tid): (u32, u32),
    name: &[u8],
) {
    let told = on_cpu(events, who, |attr| attr.flag(bit::COMM));
    renamed(&told, |event| event.stream_id, who, (pid, tid), name, 0);
    if inherited.is_empty() {
        return;
    }
    let own = |event: &Event| {
        let own = inherited.iter().find(|own| own.0 == event.stream_id);
        own.map_or(0, |own| own.1)
    };
    let told: Vec<_> = lock(&events.lists)
        .counting
        .iter()
        .rev()
        .filter_map(super::event)
        .filter(|event| event.attr.flag(bit::COMM) && own(event) != 0 && takes(event, who))
        .collect();
    renamed(&told, own, who, (pid, tid), name, 0);
}

/// The same, to the events that count thread `counted` of `group`.
fn comm_from(
    events: &Events,
    group: &ThreadGroup,
    counted: u32,
    who: &Who,
    (pid, tid): (u32, u32),
    name: &[u8],
    exec: bool,
) {
    let misc = if exec { MISC_COMM_EXEC } else { 0 };
    let told = receivers(events, group, counted, who, |attr| attr.flag(bit::COMM));
    renamed(&told, |event| event.stream_id, who, (pid, tid), name, misc);
}

/// Writes the `PERF_RECORD_COMM` of thread `tid`'s `name` to `told`, each by
/// the event of ID `stream`.
fn renamed(
    told: &[Arc<Event>],
    stream: impl Fn(&Event) -> u64,
    who: &Who,
    (pid, tid): (u32, u32),
    name: &[u8],
    misc: u16,
) {
    let name = padded(&name[..name.len().min(15)]);
    for event in told {
        let mut body = event.pid_tid_of(pid, tid).to_vec();
        body.extend_from_slice(&name);
        event.side_band_of(RECORD_COMM, misc, &body, who, stream(event));
    }
}

/// The `sleeps` of thread `who` of `group` since it last ran its code,
/// each a switch out of the CPU and back in: a `PERF_RECORD_SWITCH` with
/// `PERF_RECORD_MISC_SWITCH_OUT` and one without it, to the enabled events
/// with `context_switch` of the CPU and those that count the thread, as
/// `perf_event_task_sched_out` and `perf_event_task_sched_in` write them.
/// Both are written as it runs again, the `sleeps` given as runs of the
/// CPU each was on and their number: each out on the CPU of its sleep and
/// each in on that of the next, the last on the CPU `who` is on now, as
/// another thread's `sched_setaffinity` may have moved it while it slept.
/// A thread that `started` was switched in for its first run, which comes
/// first, alone, as its `clone` made it: inherited events take that of a
/// new thread or child, and those opened before it, of a smaller ID than
/// `started` gives, but none opened since. An
/// event of a CPU takes `SWITCH_CPU_WIDE`, which gives the thread that ran
/// instead, here the idle task (0): no other guest thread takes the CPU
/// from a sleeping one. A sleeping thread is not runnable, so no switch is
/// a preemption (`PERF_RECORD_MISC_SWITCH_OUT_PREEMPT`).
pub(crate) fn switched(
    events: &Events,
    group: &ThreadGroup,
    who: &Who,
    started: Option<u64>,
    sleeps: &[(u32, u64)],
) {
    if started.is_none() && sleeps.is_empty() || !switches(events) {
        return;
    }
    let wants = |attr: &super::Attr| attr.flag(bit::CONTEXT_SWITCH);
    // The receivers of each CPU, looked up once.
    let mut of_cpu: Vec<(u32, Vec<Arc<Event>>)> = Vec::new();
    let mut write = |misc: u16, cpu: u32, before: u64| {
        let writer = Who { cpu, ..*who };
        let at = match of_cpu.iter().position(|(on, _)| *on == cpu) {
            Some(at) => at,
            None => {
                of_cpu.push((cpu, receivers(events, group, who.tid, &writer, wants)));
                of_cpu.len() - 1
            }
        };
        for event in of_cpu[at].1.iter().filter(|e| e.stream_id < before) {
            if matches!(event.target, super::Target::Cpu) {
                let idle = event.pid_tid_of(0, 0);
                event.side_band(RECORD_SWITCH_CPU_WIDE, misc, &idle, &writer);
            } else {
                event.side_band(RECORD_SWITCH, misc, &[], &writer);
            }
        }
    };
    if let Some(before) = started {
        write(0, who.cpu, before);
    }
    let mut each = sleeps
        .iter()
        .flat_map(|&(cpu, n)| std::iter::repeat_n(cpu, usize::try_from(n).unwrap_or(usize::MAX)))
        .peekable();
    while let Some(cpu) = each.next() {
        write(MISC_SWITCH_OUT, cpu, u64::MAX);
        write(0, each.peek().copied().unwrap_or(who.cpu), u64::MAX);
    }
}

/// `perf_event_namespaces`: thread `tid` of process `pid` is in
/// `namespaces`, as thread `who` of `group` made it (`fork`) or as it
/// changed them itself (`unshare` and `setns`). Each event with
/// `namespaces` takes its IDs as the event's PID namespace numbers them
/// and the device and inode of its `/proc/<pid>/ns` file of each kind, in
/// the order of the record's indexes: net, uts, ipc, pid, user, mnt and
/// cgroup.
pub(crate) fn namespaces(
    events: &Events,
    group: &ThreadGroup,
    who: &Who,
    (pid, tid): (u32, u32),
    namespaces: &crate::namespaces::Namespaces,
) {
    if !wanted(events) {
        return;
    }
    let kinds = [
        &namespaces.net,
        &namespaces.uts,
        &namespaces.ipc,
        &namespaces.pid,
        &namespaces.user,
        &namespaces.mnt,
        &namespaces.cgroup,
    ];
    let mut links = Vec::with_capacity(8 + 16 * kinds.len());
    put(&mut links, kinds.len() as u64);
    for namespace in kinds {
        put(&mut links, crate::namespaces::DEVICE);
        put(&mut links, u64::from(namespace.inode));
    }
    for event in receivers(events, group, who.tid, who, |attr| {
        attr.flag(bit::NAMESPACES)
    }) {
        let mut body = event.pid_tid_of(pid, tid).to_vec();
        body.extend_from_slice(&links);
        event.side_band(RECORD_NAMESPACES, 0, &body, who);
    }
}

/// `perf_event_fork`: thread `who` of `group` made thread `child_tid` of
/// process `child_pid`.
pub(super) fn fork(
    events: &Events,
    group: &ThreadGroup,
    who: &Who,
    child_pid: u32,
    child_tid: u32,
) {
    if !tasks(events) {
        return;
    }
    for event in receivers(events, group, who.tid, who, asks) {
        // `pid`, `ppid`, `tid`, `ptid`.
        let mut body = event.pid_tid_of(child_pid, who.pid).to_vec();
        body.extend_from_slice(&event.pid_tid_of(child_tid, who.tid));
        put(&mut body, event.clock_now());
        event.side_band(RECORD_FORK, 0, &body, who);
    }
}

/// `perf_event_exit_task`'s `PERF_RECORD_EXIT`: thread `who` of `group`
/// ends, a thread of the process whose parent is `ppid`, which the record
/// gives as both the parent process and thread (`real_parent`). First to
/// the events that count it, alone.
pub(super) fn exit(events: &Events, group: &ThreadGroup, who: &Who, ppid: u32) {
    if !tasks(events) {
        return;
    }
    for event in of_task(events, group, who.tid, who, asks) {
        exited(&event, who, ppid);
    }
}
/// The same, to the events of its CPU.
pub(super) fn exit_on_cpu(events: &Events, who: &Who, ppid: u32) {
    if !tasks(events) {
        return;
    }
    for event in on_cpu(events, who, asks) {
        exited(&event, who, ppid);
    }
}
fn exited(event: &Arc<Event>, who: &Who, ppid: u32) {
    // `pid`, `ppid`, `tid`, `ptid`.
    let mut body = event.pid_tid_of(who.pid, ppid).to_vec();
    body.extend_from_slice(&event.pid_tid_of(who.tid, ppid));
    put(&mut body, event.clock_now());
    event.side_band(RECORD_EXIT, 0, &body, who);
}

/// What a VMA's records say of it: `perf_event_mmap_event`'s.
struct Mapping {
    start: u64,
    len: u64,
    pgoff: u64,
    exec: bool,
    major: u32,
    minor: u32,
    inode: u64,
    prot: u32,
    flags: u32,
    name: Vec<u8>,
    /// Its file's build ID, when an event that asks for one would write
    /// it ([`super::build_id`]).
    build_id: Option<super::build_id::BuildId>,
}

impl Mapping {
    /// `vma` of an address space whose stack starts at `start_stack`,
    /// its file named as `d_path` gives it from `root`, and named the heap
    /// for `heap` (`vma_is_initial_heap`).
    fn of(vma: &Vma, start_stack: u64, root: &[u8], heap: bool) -> Self {
        let (device, inode) = vma.identity;
        // `MAJOR` and `MINOR` of the device `stat` encodes.
        let (major, mut minor) = paludarium_types::device_numbers(device);
        let name: Vec<u8> = match &vma.file {
            Some(file) if file.source => {
                let name = file.name.as_deref().unwrap_or_default();
                crate::files::seen_from(root, name).unwrap_or_else(|| name.to_vec())
            }
            Some(_) => {
                // Shared anonymous memory's file, on Linux's first device.
                minor = 1;
                b"/dev/zero (deleted)".to_vec()
            }
            None if heap => b"[heap]".to_vec(),
            None if vma.start <= start_stack && vma.end >= start_stack => b"[stack]".to_vec(),
            None => b"//anon".to_vec(),
        };
        let flag = |f: u64, p: u32| if vma.flags & f != 0 { p } else { 0 };
        let mut flags = if vma.flags & vm::MAYSHARE != 0 {
            MAP_SHARED
        } else {
            MAP_PRIVATE
        };
        flags |= flag(vm::LOCKED, MAP_LOCKED);
        Self {
            start: vma.start,
            len: vma.end - vma.start,
            // `vm_pgoff`: a file's offset, and for private anonymous
            // memory its address.
            pgoff: if vma.file.is_some() {
                vma.offset
            } else {
                vma.start
            },
            exec: vma.flags & vm::EXEC != 0,
            major,
            minor,
            inode,
            prot: flag(vm::READ, PROT_READ)
                | flag(vm::WRITE, PROT_WRITE)
                | flag(vm::EXEC, PROT_EXEC),
            flags,
            name: padded(&name),
            build_id: None,
        }
    }
    /// `perf_event_mmap_match`.
    fn wanted_by(&self, attr: &super::Attr) -> bool {
        if self.exec {
            attr.flag(bit::MMAP) || attr.flag(bit::MMAP2)
        } else {
            attr.flag(bit::MMAP_DATA)
        }
    }
    /// `perf_event_mmap_output` for `event`, by thread `who`: the file's
    /// build ID is given only to an `mmap2` event with `build_id`, in place
    /// of the device and inode (`PERF_RECORD_MISC_MMAP_BUILD_ID`), and the
    /// inode's generation is 0.
    fn write(&self, event: &Arc<Event>, who: &Who) {
        let mut body = event.pid_tid_of(who.pid, who.tid).to_vec();
        put(&mut body, self.start);
        put(&mut body, self.len);
        put(&mut body, self.pgoff);
        let mut misc = MISC_USER;
        if !self.exec {
            misc |= MISC_MMAP_DATA;
        }
        let kind = if event.attr.flag(bit::MMAP2) {
            // With `build_id`, the build ID in place of the device and
            // inode: its size, three bytes of zeros and `BUILD_ID_SIZE_MAX`
            // bytes.
            match self.build_id.filter(|_| event.attr.flag(bit::BUILD_ID)) {
                Some((size, id)) => {
                    misc |= MISC_MMAP_BUILD_ID;
                    body.extend([size, 0, 0, 0]);
                    body.extend(id);
                }
                None => {
                    body.extend(self.major.to_le_bytes());
                    body.extend(self.minor.to_le_bytes());
                    put(&mut body, self.inode);
                    put(&mut body, 0);
                }
            }
            body.extend(self.prot.to_le_bytes());
            body.extend(self.flags.to_le_bytes());
            RECORD_MMAP2
        } else {
            RECORD_MMAP
        };
        body.extend_from_slice(&self.name);
        event.side_band(kind, misc, &body, who);
    }
}

/// Where a thread's records of its mappings come from: its address space,
/// its group's stack and its process's root.
pub(crate) struct Space<'a> {
    pub(crate) group: &'a ThreadGroup,
    pub(crate) who: Who,
    pub(crate) mem: &'a AddressSpace,
    pub(crate) root: &'a [u8],
}

impl Space<'_> {
    /// The enabled events of the thread's CPU and those that count it that
    /// want some record of a mapping, `None` for none or while no event with
    /// `mmap` or `mmap_data` is open.
    fn receivers(&self, events: &Events) -> Option<Vec<Arc<Event>>> {
        if !maps(events) {
            return None;
        }
        let wants = |attr: &super::Attr| {
            attr.flag(bit::MMAP) || attr.flag(bit::MMAP2) || attr.flag(bit::MMAP_DATA)
        };
        let events = receivers(events, self.group, self.who.tid, &self.who, wants);
        (!events.is_empty()).then_some(events)
    }
    /// The records of `vmas` to `events`, each to those that want it; with
    /// `old_break`, the break was there when they were written, as `brk`
    /// sets the new one only after `do_brk_flags`.
    fn write(
        &self,
        events: &[Arc<Event>],
        vmas: impl IntoIterator<Item = Vma>,
        old_break: Option<u64>,
    ) {
        let start_stack = self.group.start_stack();
        // `perf_event_mmap_event` parses the file's build ID while an event
        // with `build_id` is open (`nr_build_id_events`).
        let build_ids = events.iter().any(|event| event.attr.flag(bit::BUILD_ID));
        let view = self.mem.view();
        for vma in vmas {
            let heap = vma.heap && old_break.is_none_or(|old| vma.start < old);
            let mut mapping = Mapping::of(&vma, start_stack, self.root, heap);
            if build_ids && vma.file.as_ref().is_some_and(|file| file.source) {
                mapping.build_id = view
                    .vma_source(vma.start)
                    .and_then(|source| super::build_id::parse(&*source));
            }
            Self::write_one(events, &mapping, &self.who);
        }
    }
    fn write_one(events: &[Arc<Event>], mapping: &Mapping, who: &Who) {
        for event in events.iter().filter(|event| mapping.wanted_by(&event.attr)) {
            mapping.write(event, who);
        }
    }
    /// The VMAs that cover any of `start..end`, in order.
    fn vmas(&self, start: u64, end: u64) -> Vec<Vma> {
        let view = self.mem.view();
        let mut out = Vec::new();
        let mut at = start;
        while at < end {
            let Some(vma) = view.vma_from(at) else {
                break;
            };
            if vma.start >= end {
                break;
            }
            at = vma.end;
            out.push(vma);
        }
        out
    }
}

/// `perf_event_mmap` of the VMA that now holds `addr`, as `mmap`, `brk`'s
/// growth (from `old_break`), `shmat` and `remap_file_pages` make it: the
/// whole VMA, as it merged with its neighbours.
pub(crate) fn mapped(events: &Events, space: &Space<'_>, addr: u64, old_break: Option<u64>) {
    let Some(receivers) = space.receivers(events) else {
        return;
    };
    let vma = space
        .mem
        .view()
        .vma_from(addr)
        .filter(|vma| vma.start <= addr);
    space.write(&receivers, vma, old_break);
}

/// The protections of the VMAs over `start..end` before `mprotect`
/// changes them, for [`reprotected`]; `None` when no event wants them.
pub(crate) fn protections(
    events: &Events,
    space: &Space<'_>,
    start: u64,
    end: u64,
) -> Option<Vec<(u64, u64, u64)>> {
    space.receivers(events)?;
    Some(
        space
            .vmas(start, end)
            .into_iter()
            .map(|vma| {
                (
                    vma.start.max(start),
                    vma.end.min(end),
                    vma.flags & PROTECTION,
                )
            })
            .collect(),
    )
}

/// `vm_flags`' protection bits.
const PROTECTION: u64 = vm::READ | vm::WRITE | vm::EXEC;

/// `mprotect_fixup`'s `perf_event_mmap`, one for each VMA over `start..end`
/// whose protection the call changed, as it was then: merged with those
/// before it, which the call is done with, and with the next only if that
/// had the new protection already.
pub(crate) fn reprotected(
    events: &Events,
    space: &Space<'_>,
    start: u64,
    end: u64,
    before: Option<Vec<(u64, u64, u64)>>,
) {
    let Some(before) = before else {
        return;
    };
    let Some(receivers) = space.receivers(events) else {
        return;
    };
    let now = space.vmas(start, end);
    let changed = before
        .iter()
        .enumerate()
        .filter_map(|(i, &(from, to, flags))| {
            let vma = now.iter().find(|vma| vma.start <= from && vma.end >= to)?;
            if flags == vma.flags & PROTECTION {
                return None;
            }
            let next = before.get(i + 1).filter(|next| next.0 == to);
            let end = match next {
                // Still to be changed, or another VMA for good.
                Some(next) if next.2 != vma.flags & PROTECTION || vma.end == to => to,
                // The range may end within it.
                Some(next) if next.1 < end => next.1,
                Some(_) | None => vma.end,
            };
            Some(Vma { end, ..vma.clone() })
        });
    space.write(&receivers, changed, None);
}

/// What an `execve` writes as it begins the new program: `COMM` of the
/// program's name (`begin_new_exec`'s `__set_task_comm`).
pub(super) fn exec_comm(events: &Events, space: &Space<'_>, counted: u32, name: &[u8]) {
    let who = space.who;
    comm_from(
        events,
        space.group,
        counted,
        &who,
        (who.pid, who.tid),
        name,
        true,
    );
}

/// What an `execve` writes once it has loaded the program: the new address
/// space's mappings. First come the stack's two of `setup_arg_pages`: its
/// `mprotect_fixup` of the temporary stack, at the top of user space and
/// holding the arguments, before the stack has a name (`//anon`), and its
/// growth to where it is (`[stack]`). The loader's mappings follow in the
/// order of their addresses.
pub(super) fn exec_maps(events: &Events, space: &Space<'_>, counted: u32) {
    let who = space.who;
    if !maps(events) {
        return;
    }
    let wants = |attr: &super::Attr| {
        attr.flag(bit::MMAP) || attr.flag(bit::MMAP2) || attr.flag(bit::MMAP_DATA)
    };
    let receivers = receivers(events, space.group, counted, &who, wants);
    if receivers.is_empty() {
        return;
    }
    let start_stack = space.group.start_stack();
    let (stack, rest): (Vec<Vma>, Vec<Vma>) = space
        .vmas(0, u64::MAX)
        .into_iter()
        .partition(|vma| vma.file.is_none() && vma.start <= start_stack && vma.end >= start_stack);
    for vma in &stack {
        // Linux's `STACK_TOP_MAX` with 4-level page tables.
        const TOP: u64 = 0x7fff_ffff_f000;
        let len = vma
            .end
            .saturating_sub(start_stack & !0xfff)
            .clamp(4096, TOP);
        let temporary = Vma {
            start: TOP - len,
            end: TOP,
            ..vma.clone()
        };
        let mapping = Mapping::of(&temporary, 0, space.root, false);
        Space::write_one(&receivers, &mapping, &who);
    }
    space.write(
        &receivers,
        stack.into_iter().chain(specials_last(rest)),
        None,
    );
}

/// `vmas` with the special mappings last, in the order Linux's `map_vdso`
/// installs them: `[vdso]`, `[vvar]`, then `[vvar_vclock]`.
fn specials_last(vmas: Vec<Vma>) -> Vec<Vma> {
    let rank = |vma: &Vma| {
        let name = vma.file.as_ref().and_then(|file| file.name.as_deref());
        [b"[vdso]".as_slice(), b"[vvar]", b"[vvar_vclock]"]
            .iter()
            .position(|special| name == Some(*special))
    };
    let (mut special, mut vmas): (Vec<Vma>, Vec<Vma>) =
        vmas.into_iter().partition(|vma| rank(vma).is_some());
    special.sort_by_key(rank);
    vmas.append(&mut special);
    vmas
}

#[cfg(test)]
mod tests {
    use super::*;
    use paludarium_mmu::{MappedFile, Prot};

    fn vma(start: u64, end: u64, flags: u64, file: Option<MappedFile>) -> Vma {
        Vma {
            start,
            end,
            prot: Prot::READ,
            shared: flags & vm::MAYSHARE != 0,
            offset: file.as_ref().map_or(0, |file| file.offset),
            file,
            identity: (0x803, 42),
            heap: false,
            flags,
            anon_name: None,
        }
    }

    #[test]
    fn the_special_mappings_come_last_in_the_order_they_are_installed() {
        let named = |start: u64, name: &[u8]| {
            let file = MappedFile {
                name: Some(name.to_vec()),
                source: true,
                offset: 0,
            };
            vma(start, start + 0x1000, vm::READ, Some(file))
        };
        // By address, with a mapping above them.
        let vmas = specials_last(vec![
            named(0x1000, b"/bin/x"),
            vma(0x2000, 0x3000, vm::READ, None),
            named(0x4000, b"[vvar]"),
            named(0x5000, b"[vvar_vclock]"),
            named(0x6000, b"[vdso]"),
            named(0x7000, b"/lib/ld.so"),
        ]);
        let starts: Vec<u64> = vmas.iter().map(|vma| vma.start).collect();
        assert_eq!(starts, [0x1000, 0x2000, 0x7000, 0x6000, 0x4000, 0x5000]);
        // Their records name them.
        let m = Mapping::of(&vmas[3], 0, b"/", false);
        assert_eq!(m.name, padded(b"[vdso]"));
    }

    #[test]
    fn a_name_ends_with_a_nul_and_fills_its_last_8_bytes() {
        assert_eq!(padded(b"abc"), b"abc\0\0\0\0\0");
        assert_eq!(padded(b"1234567"), b"1234567\0");
        assert_eq!(padded(b"12345678"), b"12345678\0\0\0\0\0\0\0\0");
        assert_eq!(padded(b"ab\0cd"), b"ab\0\0\0\0\0\0");
    }

    #[test]
    fn private_anonymous_memory_is_at_its_own_address_and_named_anon() {
        let m = Mapping::of(
            &vma(0x10000, 0x13000, vm::READ | vm::WRITE, None),
            0,
            b"/",
            false,
        );
        assert_eq!((m.start, m.len, m.pgoff), (0x10000, 0x3000, 0x10000));
        assert_eq!(
            (m.prot, m.flags, m.exec),
            (PROT_READ | PROT_WRITE, MAP_PRIVATE, false)
        );
        assert_eq!(m.name, padded(b"//anon"));
        let stack = Mapping::of(&vma(0x10000, 0x13000, vm::READ, None), 0x12000, b"/", false);
        assert_eq!(stack.name, padded(b"[stack]"));
    }

    #[test]
    fn a_file_has_its_offset_device_inode_and_path_from_the_root() {
        let file = MappedFile {
            name: Some(b"/jail/lib/x".to_vec()),
            source: true,
            offset: 0x2000,
        };
        let flags = vm::READ | vm::EXEC | vm::MAYSHARE | vm::LOCKED;
        let m = Mapping::of(
            &vma(0x40_0000, 0x40_1000, flags, Some(file)),
            0,
            b"/jail",
            false,
        );
        assert_eq!(m.pgoff, 0x2000);
        assert_eq!((m.major, m.minor, m.inode), (8, 3, 42));
        let big = Vma {
            identity: (0x0000_1234_5678_9abc, 1),
            ..vma(0, 0x1000, vm::READ, None)
        };
        let wide = Mapping::of(&big, 0, b"/", false);
        // glibc's `major` (bits 8 to 19 and 44 up) and `minor` (bits 0 to 7
        // and 20 to 43), the split `stat` and /proc/<pid>/maps give too.
        assert_eq!((wide.major, wide.minor), (0x189a, 0x2345_67bc));
        assert_eq!(
            (wide.major, wide.minor),
            paludarium_types::device_numbers(big.identity.0)
        );
        assert_eq!(
            (m.prot, m.flags, m.exec),
            (PROT_READ | PROT_EXEC, MAP_SHARED | MAP_LOCKED, true)
        );
        assert_eq!(m.name, padded(b"/lib/x"));
        let shared = MappedFile {
            name: None,
            source: false,
            offset: 0,
        };
        // Its file's device is 0, as the memory gives it.
        let anonymous = Vma {
            identity: (0, 7),
            ..vma(0, 0x1000, vm::READ | vm::MAYSHARE, Some(shared))
        };
        let m = Mapping::of(&anonymous, 0, b"/", false);
        // On the device /proc/<pid>/maps gives it: Linux's first unnamed
        // one, of the tmpfs `shmem_zero_setup` puts its file on.
        assert_eq!(
            (m.major, m.minor, m.inode, &m.name[..]),
            (0, 1, 7, &padded(b"/dev/zero (deleted)")[..])
        );
    }
}
