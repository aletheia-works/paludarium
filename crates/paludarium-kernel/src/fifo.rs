//! FIFOs (named pipes), as Linux's `fifo_open` opens them: every open of one
//! node, in any process, joins the same pipe while some description of it is
//! open, and a new pipe starts once none is. An open for reading waits for a
//! writer and one for writing waits for a reader, unless it is nonblocking
//! (a writer then gets `ENXIO` when there is no reader) or opens both ends.
use crate::sockets::{PipeEnd, Stamp};
use crate::syscalls::Context;
use paludarium_host::{ClockId, FileHandle, FileStat};
use paludarium_types::Errno;
use paludarium_vfs::Route;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

const NONBLOCK: u32 = 0o4000;
const ENXIO: Errno = Errno(6);

/// The FIFOs of the machine, by the device and inode of their node.
#[derive(Default)]
pub(crate) struct Fifos(Mutex<HashMap<(u64, u64), Fifo>>);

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
        self.live().iter().any(|d| {
            if reading {
                d.opened_to_read()
            } else {
                d.opened_to_write()
            }
        })
    }
}

impl Fifos {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(u64, u64), Fifo>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Shows the modification time `mtime` set on the node `key` in the
/// FIFO's open ends too, as they are that node's inode on Linux.
pub(crate) fn set_times(c: &Context<'_>, key: (u64, u64), mtime: Option<i128>) {
    let fifos = c.processes.fifos();
    let mut table = fifos.lock();
    if let Some(end) = table.get_mut(&key).and_then(|f| f.live().pop()) {
        let _ = end.set_times(None, mtime);
    }
}

/// Shows the mode and owner the node `key` now has in the FIFO's open
/// ends too, as they are that node's inode on Linux.
pub(crate) fn set_attributes(c: &Context<'_>, key: (u64, u64), node: &FileStat) {
    let fifos = c.processes.fifos();
    let mut table = fifos.lock();
    if let Some(end) = table.get_mut(&key).and_then(|f| f.live().pop()) {
        let _ = end.set_owner(Some(node.uid), Some(node.gid));
        let _ = end.set_mode(node.mode & 0o7777);
    }
}

/// Opens the FIFO at `path`, whose node, `key` on its device, has the
/// status `node`, with the access and `O_NONBLOCK` of `flags`. Its inotify
/// watches hear of the open once it is done, and later of its close.
pub(crate) fn open(
    c: &mut Context<'_>,
    path: &Route,
    key: (u64, u64),
    node: &FileStat,
    flags: u32,
) -> Result<Arc<dyn FileHandle>, Errno> {
    // The node the lookup found stays in use while the open waits for the
    // other end, until the kernel keeps its open of it
    // ([`crate::page_cache::PageCaches::looked_up`]).
    let _lookup = c.files.caches.looked_up(key, node);
    let mount = c.files.fs().held_mount(path, true);
    // That keeps its mount and itself in use too, whatever has its name by the
    // time the open is over.
    let in_use = crate::page_cache::InUse::of_fifo(&*c.files.fs().at(path), path);
    c.files.let_go_of_starts();
    #[cfg(test)]
    crate::page_cache::before_writer();
    let description = join(c, path, key, node, flags)?;
    if let Some(closing) = crate::inotify::Closing::opened(
        &c.files.caches,
        &c.files.fs().at(path),
        &c.files.namespaced(),
        path,
        key.0,
        node,
        flags,
    ) {
        description.notify_close(closing.on(mount).holding(in_use));
    }
    Ok(description)
}
/// Opens again the FIFO a path opened as `file`, as an open of
/// `/proc/self/fd` reaches its dentry: [`open`] of the node, whatever names
/// it now, with its `IN_OPEN` at the same place. `None` for another file.
pub(crate) fn reopen(
    c: &mut Context<'_>,
    file: &Arc<dyn FileHandle>,
    node: &FileStat,
    flags: u32,
) -> Option<Result<Arc<dyn FileHandle>, Errno>> {
    let end = file.as_any()?.downcast_ref::<PipeEnd>()?;
    let closing = end.closing()?;
    let key = (closing.device(), node.inode);
    // The pipe is open here, so it has its stamp already.
    Some(
        join(c, &Route::from_root(""), key, node, flags).map(|description| {
            if let Some(again) = closing.again(&c.files.caches, flags) {
                description.notify_close(again);
            }
            description as Arc<dyn FileHandle>
        }),
    )
}
/// What stamps the time of a write on the FIFO at `path`, whose node is
/// `key`: the coarse time now ([`coarse_now`]), unless the FIFO
/// shows it already (Linux's `inode_needs_update_time`), which its node
/// takes too while `path` still names it, as the node is the pipe's inode
/// on Linux. No `IN_ATTRIB` reports it, as the write's own event does. A write
/// by an open on a read-only mount changes no time, wherever `path` is.
/// The pipe may outlive the open, so it keeps the path's text alone.
fn stamp(c: &Context<'_>, path: &Route, key: (u64, u64)) -> Stamp {
    let host = Arc::clone(c.shared_host);
    let fs = c.files.fs();
    let path = Route::from_root(path.shown());
    Box::new(move |shown, mount| {
        let now = coarse_now(&*host)?;
        if now == shown {
            return None;
        }
        // `file_update_time`'s, of the mount of the file that is written.
        let writes = mount.map(paludarium_vfs::HeldMount::writer);
        let writes = writes.transpose().ok()?;
        let node = fs.metadata_on(&path, false);
        if node.is_ok_and(|(node, device)| (device, node.inode) == key) {
            let fs = fs.allowed_by(writes.as_ref());
            let _ = crate::inotify::unnoticed(|| fs.set_times(&path, false, None, Some(now)));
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
    path: &Route,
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
                reader.stamp_writes(stamp(c, path, key));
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
