//! FIFOs (named pipes), as Linux's `fifo_open` opens them: every open of one
//! node, in any process, joins the same pipe while some description of it is
//! open, and a new pipe starts once none is. An open for reading waits for a
//! writer and one for writing waits for a reader, unless it is nonblocking
//! (a writer then gets `ENXIO` when there is no reader) or opens both ends.
use crate::sockets::{PipeEnd, Stamp};
use crate::syscalls::Context;
use paludarium_host::{ClockId, FileHandle, FileStat};
use paludarium_types::Errno;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

const NONBLOCK: u32 = 0o4000;
const ENXIO: Errno = Errno(6);

/// The FIFOs of the machine, by the device and inode of their node.
#[derive(Default)]
pub(crate) struct Fifos {
    open: Mutex<HashMap<(u64, u64), Fifo>>,
    /// The nodes that `O_PATH` descriptors hold ([`node_of`]).
    nodes: Mutex<Vec<Weak<Node>>>,
}

#[derive(Default)]
struct Fifo {
    /// The open descriptions of the FIFO's pipe.
    descriptions: Vec<Weak<PipeEnd>>,
    /// How many times it was opened for reading and for writing, which an
    /// open waiting for the other end watches (Linux's `r_counter` and
    /// `w_counter`): an end that opened and closed again still ends the wait.
    readers: u64,
    writers: u64,
}
impl Fifo {
    fn live(&mut self) -> Vec<Arc<PipeEnd>> {
        self.descriptions.retain(|d| d.strong_count() != 0);
        self.descriptions.iter().filter_map(Weak::upgrade).collect()
    }
    /// Whether an open description reads (`reading`) or writes it.
    fn has(&mut self, reading: bool) -> bool {
        self.live().iter().any(|d| match d.flags() & 3 {
            0 => reading,
            1 => !reading,
            _ => true,
        })
    }
}

impl Fifos {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(u64, u64), Fifo>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Lists `node` for a file handle to find.
    fn list(&self, node: Node) -> Arc<Node> {
        let node = Arc::new(node);
        let mut nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        nodes.retain(|n| n.strong_count() != 0);
        nodes.push(Arc::downgrade(&node));
        node
    }
    /// Changes the status that each held node of the FIFO `key` shows, as it
    /// is one inode on Linux.
    fn change(&self, key: (u64, u64), change: &dyn Fn(&mut FileStat)) {
        let nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        let held: Vec<_> = nodes.iter().filter_map(Weak::upgrade).collect();
        drop(nodes);
        for node in held.iter().filter(|node| node.key == key) {
            node.change(change);
        }
    }
    /// A node of the FIFO `key` that a descriptor holds.
    fn held(&self, key: (u64, u64)) -> Option<Arc<Node>> {
        let nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        let held: Vec<_> = nodes.iter().filter_map(Weak::upgrade).collect();
        // The last use of one ends outside the lock.
        drop(nodes);
        held.into_iter().find(|node| node.key == key)
    }
}

/// Shows the modification time `mtime` set on the node `key` in the
/// FIFO's open ends and held nodes too, as they are that node's inode on
/// Linux.
pub(crate) fn set_times(c: &Context<'_>, key: (u64, u64), mtime: Option<i128>) {
    let fifos = c.processes.fifos();
    let mut table = fifos.lock();
    if let Some(end) = table.get_mut(&key).and_then(|f| f.live().pop()) {
        let _ = end.set_times(None, mtime);
    }
    drop(table);
    if let Some(mtime) = mtime {
        fifos.change(key, &|stat| stat.mtime_ns = mtime);
        c.files.caches.change_kept(key, |file| {
            let _ = file.set_times(None, Some(mtime));
        });
    }
}

/// Shows the mode and owner the node `key` now has in the FIFO's open
/// ends and held nodes too, as they are that node's inode on Linux.
pub(crate) fn set_attributes(c: &Context<'_>, key: (u64, u64), node: &FileStat) {
    let fifos = c.processes.fifos();
    let mut table = fifos.lock();
    if let Some(end) = table.get_mut(&key).and_then(|f| f.live().pop()) {
        let _ = end.set_owner(Some(node.uid), Some(node.gid));
        let _ = end.set_mode(node.mode & 0o7777);
    }
    drop(table);
    fifos.change(key, &|stat| {
        (stat.mode, stat.uid, stat.gid) = (node.mode, node.uid, node.gid);
    });
    c.files.caches.change_kept(key, |file| {
        let _ = file.set_owner(Some(node.uid), Some(node.gid));
        let _ = file.set_mode(node.mode & 0o7777);
    });
}

/// An open description of the FIFO whose node is `key`, and its name, for a
/// file handle to open it again ([`reopen`]).
pub(crate) fn description(
    c: &Context<'_>,
    key: (u64, u64),
) -> Option<(Arc<dyn FileHandle>, Vec<u8>)> {
    let fifos = c.processes.fifos();
    let live = fifos.lock().get_mut(&key)?.live();
    live.into_iter().find_map(|end| {
        let name = end.closing()?.name();
        Some((end as Arc<dyn FileHandle>, name))
    })
}

/// Opens the FIFO at `path`, whose node, `key` on its device, has the
/// status `node`, with the access and `O_NONBLOCK` of `flags`. Its inotify
/// watches hear of the open once it is done, and later of its close.
pub(crate) fn open(
    c: &mut Context<'_>,
    path: &[u8],
    key: (u64, u64),
    node: &FileStat,
    flags: u32,
) -> Result<Arc<dyn FileHandle>, Errno> {
    // The node the lookup found stays in use while the open waits for the
    // other end, until the kernel keeps its open of it
    // ([`crate::page_cache::PageCaches::looked_up`]).
    let _lookup = c.files.caches.looked_up(key, node);
    // It is on the mount the lookup came to, however that one or the
    // names change while the open waits.
    let (fs, space) = (c.files.fs(), c.files.namespaced());
    let place = c.files.caches.keep_place(&fs, &space, key, path);
    let on = Some(Arc::new(crate::page_cache::OnMount {
        pin: fs.mount_pin(path),
        space,
    }));
    let opened = join(c, path, key, node, flags);
    let closing = opened.as_ref().ok().and_then(|_| {
        let place = Arc::clone(&place);
        crate::inotify::Closing::opened(&c.files.caches, (&fs, on), place, key.0, node, flags)
    });
    if closing.is_none() {
        // A name lost while the open waited left the node to this place.
        c.files.caches.let_go_of(key, place);
    }
    let description = opened?;
    if let Some(closing) = closing {
        description.notify_close(closing);
    }
    Ok(description)
}
/// Opens again the FIFO a path opened as `file`, as an open of
/// `/proc/self/fd` reaches its dentry: [`open`] of the node, whatever names
/// it now, with its `IN_OPEN` at the same place, or as a file handle decoded
/// on the mount `on` does. `None` for another file.
pub(crate) fn reopen(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    on: Option<&Arc<crate::page_cache::OnMount>>,
    node: &FileStat,
    flags: u32,
) -> Option<Result<Arc<dyn FileHandle>, Errno>> {
    let end = file.as_any()?.downcast_ref::<PipeEnd>()?;
    let closing = end.closing()?;
    let key = (closing.device(), node.inode);
    // The pipe is open here, so it has its stamp already.
    Some(join(c, b"", key, node, flags).map(|description| {
        if let Some(again) = closing.again(&c.files.caches, on, flags) {
            description.notify_close(again);
        }
        description as Arc<dyn FileHandle>
    }))
}
/// The node alone of the FIFO that `file` is an open end of, for an `O_PATH`
/// open on the mount `on`: it keeps the node, and no end of the pipe.
pub(crate) fn node_of(
    c: &Context<'_>,
    file: &Arc<dyn FileHandle>,
    on: Option<Arc<crate::page_cache::OnMount>>,
) -> Option<Arc<Node>> {
    let end = file.as_any()?.downcast_ref::<PipeEnd>()?;
    let closing = end.closing()?;
    let stat = file.stat().ok()?;
    Some(c.processes.fifos().list(Node {
        caches: Arc::clone(&c.files.caches),
        key: (closing.device(), stat.inode),
        place: closing.place(),
        on: on.or_else(|| closing.on()),
        stat: Mutex::new(stat),
    }))
}
/// The node of the FIFO `key` that only such a descriptor holds, as a file
/// handle decoded on the mount `on` finds it.
pub(crate) fn held_node(
    c: &Context<'_>,
    key: (u64, u64),
    on: Option<Arc<crate::page_cache::OnMount>>,
) -> Option<Arc<Node>> {
    let fifos = c.processes.fifos();
    let held = fifos.held(key)?;
    Some(fifos.list(Node {
        caches: Arc::clone(&held.caches),
        key,
        place: Arc::clone(&held.place),
        on: on.or_else(|| held.on()),
        stat: Mutex::new(held.stat()),
    }))
}
/// A FIFO's node, which an `O_PATH` descriptor holds ([`node_of`]).
pub(crate) struct Node {
    caches: Arc<crate::page_cache::PageCaches>,
    key: (u64, u64),
    place: Arc<Mutex<crate::page_cache::Place>>,
    on: Option<Arc<crate::page_cache::OnMount>>,
    stat: Mutex<FileStat>,
}
impl Node {
    pub(crate) fn device(&self) -> u64 {
        self.key.0
    }
    pub(crate) fn on(&self) -> Option<Arc<crate::page_cache::OnMount>> {
        self.on.clone()
    }
    pub(crate) fn name(&self) -> (Vec<u8>, bool) {
        crate::page_cache::Place::name(&self.place)
    }
    pub(crate) fn stat(&self) -> FileStat {
        *self.stat.lock().unwrap_or_else(PoisonError::into_inner)
    }
    /// Changes the status it shows; [`set_attributes`] and [`set_times`] tell
    /// the FIFO's other nodes and its ends.
    pub(crate) fn change(&self, change: impl FnOnce(&mut FileStat)) {
        change(&mut self.stat.lock().unwrap_or_else(PoisonError::into_inner));
    }
}
impl Drop for Node {
    fn drop(&mut self) {
        let place = std::mem::take(&mut self.place);
        self.caches.let_go_of(self.key, place);
    }
}
/// Opens the FIFO `key`, of status `node`, which its mount shows no name of
/// and which has no open end: as [`open`] on the mount `on`, told at its last
/// place, or else at `path`.
pub(crate) fn open_nameless(
    c: &mut Context<'_>,
    (key, path): ((u64, u64), &[u8]),
    on: Arc<crate::page_cache::OnMount>,
    node: &FileStat,
    flags: u32,
) -> Result<Arc<dyn FileHandle>, Errno> {
    let description = join(c, b"", key, node, flags)?;
    let fs = c.files.fs();
    let caches = &c.files.caches;
    if let Some(closing) = caches.nameless_fifo(key, (&fs, path), on, node, flags) {
        description.notify_close(closing);
    }
    Ok(description)
}
/// What stamps the time of a write on the FIFO at `path`, whose node
/// `node` describes: the coarse time now ([`coarse_now`]), unless the FIFO
/// shows it already (Linux's `inode_needs_update_time`), which its node,
/// `key`, takes too while `path` still names it or a descriptor holds it, as
/// the node is the pipe's inode on Linux. No `IN_ATTRIB` reports it, as the
/// write's own event does.
fn stamp(c: &Context<'_>, path: &[u8], key: (u64, u64), node: &FileStat) -> Stamp {
    let fifos = Arc::downgrade(&c.processes.fifos());
    let host = Arc::clone(c.shared_host);
    let fs = c.files.fs();
    let caches = Arc::clone(&c.files.caches);
    let path = path.to_vec();
    let inode = node.inode;
    Box::new(move |shown| {
        let now = coarse_now(&*host)?;
        if now == shown {
            return None;
        }
        if fs.metadata(&path, false).is_ok_and(|n| n.inode == inode) {
            let _ = crate::inotify::unnoticed(|| fs.set_times(&path, false, None, Some(now)));
        } else {
            caches.change_kept(key, |file| {
                let _ = file.set_times(None, Some(now));
            });
        }
        if let Some(fifos) = fifos.upgrade() {
            fifos.change(key, &|stat| stat.mtime_ns = now);
        }
        Some(now)
    })
}
/// The time of day on `host`'s clock, in whole ticks as Linux's
/// `current_time` gives an inode's times.
pub(crate) fn coarse_now(host: &dyn paludarium_host::Host) -> Option<i128> {
    let now = host.clock(ClockId::Realtime).ok()?;
    Some(i128::from(now - now % crate::threads::TICK_NSEC))
}
/// The description [`open`] makes, once the other end is there.
fn join(
    c: &mut Context<'_>,
    path: &[u8],
    key: (u64, u64),
    node: &FileStat,
    flags: u32,
) -> Result<Arc<PipeEnd>, Errno> {
    let access = flags & 3;
    if access == 3 {
        return Err(Errno::EINVAL);
    }
    let nonblocking = flags & NONBLOCK != 0;
    let fifos = c.processes.fifos();
    let (description, waiting_for) = {
        let mut table = fifos.lock();
        // Forget the FIFOs nothing has open, but this one.
        table.retain(|k, fifo| *k == key || !fifo.live().is_empty());
        let fifo = table.entry(key).or_default();
        // A writer that would wait for a reader that is not there: ENXIO.
        if access == 1 && nonblocking && !fifo.has(true) {
            return Err(ENXIO);
        }
        let description = match fifo.live().first() {
            Some(open) => open.open_again(flags)?,
            None => {
                let [reader, _] = PipeEnd::fifo(node, Arc::clone(&c.files.readiness))?;
                reader.stamp_writes(stamp(c, path, key, node));
                // Past the hard page limit: `ENOMEM`, as `fifo_open`.
                reader
                    .start_within(
                        c.processes.sysctls.pipe_max_size(),
                        crate::sockets::PipeMaker::of(&c.process.credentials),
                        &c.processes.sysctls.pipe_pages,
                    )
                    .map_err(|()| Errno::ENOMEM)?;
                reader.open_again(flags)?
            }
        };
        if access != 1 {
            fifo.readers += 1;
        }
        if access != 0 {
            fifo.writers += 1;
        }
        fifo.descriptions.push(Arc::downgrade(&description));
        // Reading waits for a writer, and writing for a reader, unless the
        // other end is open now or the open does not block.
        let waiting_for = match access {
            0 if !nonblocking && !fifo.has(false) => Some((false, fifo.writers)),
            1 if !fifo.has(true) => Some((true, fifo.readers)),
            _ => None,
        };
        (description, waiting_for)
    };
    let Some((reader, seen)) = waiting_for else {
        return Ok(description);
    };
    loop {
        {
            let mut table = fifos.lock();
            let fifo = table.entry(key).or_default();
            let count = if reader { fifo.readers } else { fifo.writers };
            if count != seen || fifo.has(reader) {
                return Ok(description);
            }
        }
        // A signal ends the wait, and the description with it.
        crate::files::pause_for_lock(c)?;
    }
}
