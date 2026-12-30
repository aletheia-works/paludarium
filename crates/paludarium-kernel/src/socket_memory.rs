//! What the sockets' buffers take of the session's memory limit
//! (`limits.memory`), as a cgroup counts them on Linux
//! (`mem_cgroup_sk_charge`, and `GFP_KERNEL_ACCOUNT` for `AF_UNIX`): the
//! bytes a socket holds count from when they are queued until they are read
//! or dropped, with what Linux's buffers take besides.
//!
//! A send that does not fit ends its process with `SIGKILL`, as a page that
//! does not fit does, and Linux's OOM killer. What no running process sent
//! (a timer's, the kernel's own answers) is dropped, as for a full buffer,
//! and what the host has for a connection waits there, but for its first 16 KiB.
//!
//! What a `poll` of many entries keeps while it waits counts too, where Linux
//! has only the machine's own memory for it: `ENOMEM`, and the process goes on.
//! A `poll` that keeps no more than 16 KiB in all counts past a full limit, as
//! a connection's first bytes do, so that their reader still learns of them;
//! one that keeps more has to fit, all of it.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use paludarium_host::net::{Memory, Stream};
use paludarium_mmu::MemoryMeter;
use paludarium_types::Errno;

/// A session's memory limit, as its sockets count against it.
#[derive(Debug)]
pub(crate) struct SocketMemory {
    meter: Arc<MemoryMeter>,
    /// The connections whose bytes wait at the host for memory.
    starved: Mutex<Vec<Weak<Stream>>>,
    any_starved: AtomicBool,
    /// The least that one of them needs.
    need: AtomicUsize,
}
impl SocketMemory {
    pub(crate) fn new(meter: Arc<MemoryMeter>) -> Self {
        Self {
            meter,
            starved: Mutex::default(),
            any_starved: AtomicBool::new(false),
            need: AtomicUsize::new(usize::MAX),
        }
    }
    /// Counts `bytes` until the guard goes; `None` where they do not fit.
    pub(crate) fn hold(self: &Arc<Self>, bytes: usize) -> Option<HeldBytes> {
        self.take(bytes).then(|| HeldBytes {
            memory: Some(Arc::clone(self)),
            bytes,
        })
    }
    /// Counts `bytes` until the guard goes, past the limit if need be.
    pub(crate) fn hold_past(self: &Arc<Self>, bytes: usize) -> HeldBytes {
        self.take_past(bytes);
        HeldBytes {
            memory: Some(Arc::clone(self)),
            bytes,
        }
    }
    /// Has the connections whose bytes wait for memory try again, once no
    /// more counts than the limit and what one of them needs fits, whoever
    /// gave memory back: another connection, the guest that unmaps some, or
    /// a process that ends. Every checkpoint and wait of the session's
    /// threads does this, a wait within 10 ms. Called with no lock held.
    pub(crate) fn relieve(&self) {
        if !self.any_starved.load(Ordering::SeqCst) {
            return;
        }
        let need = self.need.load(Ordering::SeqCst) as u64;
        if self.meter.used().saturating_add(need) > self.meter.max() {
            return;
        }
        let starved = {
            let mut starved = self.starved.lock().unwrap_or_else(PoisonError::into_inner);
            self.any_starved.store(false, Ordering::SeqCst);
            self.need.store(usize::MAX, Ordering::SeqCst);
            std::mem::take(&mut *starved)
        };
        for stream in starved.iter().filter_map(Weak::upgrade) {
            stream.relieve();
        }
    }
}
impl Memory for SocketMemory {
    fn take(&self, bytes: usize) -> bool {
        self.meter.take(bytes as u64)
    }
    fn take_past(&self, bytes: usize) {
        self.meter.take_past(bytes as u64);
    }
    fn give(&self, bytes: usize) {
        self.meter.give(bytes as u64);
    }
    fn room(&self) -> usize {
        let room = self.meter.max().saturating_sub(self.meter.used());
        usize::try_from(room).unwrap_or(usize::MAX)
    }
    fn starved(&self, stream: Weak<Stream>, need: usize) {
        let mut starved = self.starved.lock().unwrap_or_else(PoisonError::into_inner);
        starved.retain(|known| known.strong_count() > 0);
        if !starved.iter().any(|known| known.ptr_eq(&stream)) {
            starved.push(stream);
        }
        self.need.fetch_min(need, Ordering::SeqCst);
        self.any_starved.store(true, Ordering::SeqCst);
    }
}

/// Bytes a queue holds, which count against the limit until they go with it.
/// A copy, as a peek takes, counts nothing; nor does one without a limit.
#[derive(Default)]
pub(crate) struct HeldBytes {
    memory: Option<Arc<SocketMemory>>,
    bytes: usize,
}
impl HeldBytes {
    /// Counts `new` bytes for `old` of its own against `memory`. The running
    /// process ends where they do not fit ([`over`]), and it counts what it
    /// did.
    pub(crate) fn resize(
        &mut self,
        memory: &Arc<SocketMemory>,
        old: usize,
        new: usize,
    ) -> Result<(), Errno> {
        if new <= old {
            self.shrink(self.bytes - (old - new));
            return Ok(());
        }
        if !memory.meter.take((new - old) as u64) {
            return Err(over());
        }
        self.memory.get_or_insert_with(|| Arc::clone(memory));
        self.bytes += new - old;
        Ok(())
    }
    /// Counts `bytes` from now on, of the more it did.
    pub(crate) fn shrink(&mut self, bytes: usize) {
        if let Some(memory) = &self.memory
            && bytes < self.bytes
        {
            memory.give(self.bytes - bytes);
            self.bytes = bytes;
        }
    }
    /// Counts `bytes` more; whether they fit.
    pub(crate) fn grow(&mut self, bytes: usize) -> bool {
        let fits = self.memory.as_ref().is_none_or(|memory| memory.take(bytes));
        if fits {
            self.bytes += bytes;
        }
        fits
    }
    /// Hands `bytes` of its own to another guard, which counts them from now
    /// on.
    pub(crate) fn split(&mut self, bytes: usize) -> Self {
        if self.memory.is_none() {
            return Self::default();
        }
        debug_assert!(bytes <= self.bytes);
        self.bytes -= bytes;
        Self {
            memory: self.memory.clone(),
            bytes,
        }
    }
    /// Counts its bytes no more, and gives what counts as many again, where
    /// they fit by then.
    pub(crate) fn let_go(self) -> impl FnOnce() -> Option<Self> {
        let (memory, bytes) = (self.memory.clone(), self.bytes);
        drop(self);
        move || match memory {
            Some(memory) => memory.hold(bytes),
            None => Some(Self::default()),
        }
    }
}
impl Clone for HeldBytes {
    fn clone(&self) -> Self {
        Self::default()
    }
}
impl std::fmt::Debug for HeldBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.memory.as_ref().map(|_| self.bytes).fmt(f)
    }
}
impl Drop for HeldBytes {
    fn drop(&mut self) {
        if let Some(memory) = &self.memory {
            memory.give(self.bytes);
        }
    }
}

thread_local! {
    /// The call this thread runs sent what did not fit.
    static OVER: Cell<bool> = const { Cell::new(false) };
    /// What this thread does now is no send of the running process.
    static NOBODYS: Cell<bool> = const { Cell::new(false) };
}
/// The running process sent what did not fit: it ends before it runs again
/// ([`take_over`]). `ENOMEM`, for the call to give up with.
pub(crate) fn over() -> Errno {
    if !NOBODYS.get() {
        OVER.set(true);
    }
    Errno::ENOMEM
}
/// Whether the call this thread ran sent what did not fit.
pub(crate) fn take_over() -> bool {
    OVER.replace(false)
}
/// Whether it did, which stays to be taken ([`take_over`]): the call waits
/// for nothing more.
pub(crate) fn is_over() -> bool {
    OVER.get()
}
/// Runs `f`, which sends for no running process: what a timer sends, or a
/// neighbour that answers lets go.
pub(crate) fn for_nobody<R>(f: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            NOBODYS.set(self.0);
        }
    }
    let _restore = Restore(NOBODYS.replace(true));
    f()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    struct Kicks(AtomicU64);
    impl paludarium_host::net::Driver for Kicks {
        fn kick(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    /// A stream with something to come that found no memory for it.
    fn starved(memory: &Arc<SocketMemory>) -> (Arc<Stream>, Arc<Kicks>) {
        let stream = Stream::new("127.0.0.1:80".parse().unwrap());
        stream.set_memory(Arc::clone(memory) as Arc<dyn Memory>);
        stream.connected(None);
        let kicks = Arc::new(Kicks(AtomicU64::new(0)));
        stream.set_driver(Arc::clone(&kicks) as Arc<dyn paludarium_host::net::Driver>);
        // The 16 KiB it always takes, and no more.
        assert_eq!(stream.receive(&[7; 0x4001]), 0x4000);
        (stream, kicks)
    }

    #[test]
    fn pages_the_guest_gives_back_relieve_one_that_waits() {
        let meter = Arc::new(MemoryMeter::new(0x5000));
        let memory = Arc::new(SocketMemory::new(Arc::clone(&meter)));
        assert!(meter.take(0x5000));
        let (_stream, kicks) = starved(&memory);
        memory.relieve();
        assert_eq!(kicks.0.load(Ordering::SeqCst), 0);
        // As `munmap` does: the 16 KiB it took went past the limit.
        meter.give(0x4000);
        memory.relieve();
        assert_eq!(kicks.0.load(Ordering::SeqCst), 0);
        meter.give(4096);
        memory.relieve();
        assert_eq!(kicks.0.load(Ordering::SeqCst), 1);
        memory.relieve();
        assert_eq!(kicks.0.load(Ordering::SeqCst), 1);
    }
    /// A connection to the host, over the limit with its first bytes to
    /// read, reads on as soon as the limit is no longer passed, to the byte,
    /// however the memory was given back; not before.
    #[test]
    fn one_that_waits_at_the_limit_reads_on_at_the_limit_to_the_byte() {
        use std::io::Write;
        const MAX: u64 = 100 * 4096;
        for by_the_guest in [true, false] {
            let meter = Arc::new(MemoryMeter::new(MAX));
            let memory = Arc::new(SocketMemory::new(Arc::clone(&meter)));
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let limit = Arc::clone(&memory) as Arc<dyn Memory>;
            meter.take_past(MAX);
            let address = listener.local_addr().unwrap();
            let stream = paludarium_host::Host::connect(
                &paludarium_host::NativeHost::new(),
                address,
                Some(limit),
            )
            .unwrap();
            listener
                .accept()
                .unwrap()
                .0
                .write_all(&[7; 0x5000])
                .unwrap();
            let until = |done: &dyn Fn() -> bool| {
                let start = std::time::Instant::now();
                while !done() {
                    assert!(start.elapsed().as_secs() < 10, "timed out");
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            };
            until(&|| memory.any_starved.load(Ordering::SeqCst));
            assert_eq!((stream.queued().0, meter.used()), (0x4000, MAX + 0x4000));
            let give = |bytes: u64| {
                if by_the_guest {
                    meter.give(bytes);
                } else {
                    memory.give(bytes as usize);
                }
            };
            give(0x4000 - 1);
            memory.relieve();
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert_eq!(stream.queued().0, 0x4000);
            give(1);
            memory.relieve();
            until(&|| stream.queued().0 == 0x5000);
            until(&|| stream.readiness().read_closed);
        }
    }
    #[test]
    fn a_stream_that_went_is_not_kept_to_be_relieved() {
        let memory = Arc::new(SocketMemory::new(Arc::new(MemoryMeter::new(0))));
        for _ in 0..3 {
            drop(starved(&memory));
        }
        let (_stream, _kicks) = starved(&memory);
        assert_eq!(memory.starved.lock().unwrap().len(), 1);
    }
}
