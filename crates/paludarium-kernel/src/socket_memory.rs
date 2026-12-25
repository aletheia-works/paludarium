//! What the sockets' buffers take of the session's memory limit
//! (`limits.memory`), as a cgroup counts them on Linux
//! (`mem_cgroup_sk_charge`, and `GFP_KERNEL_ACCOUNT` for `AF_UNIX`): the
//! bytes a socket holds count from when they are queued until they are read
//! or dropped, with what Linux's buffers take besides; those of a TCP
//! connection as whole pages, unless it is one to the host, whose do not
//! count yet.
//!
//! A send that does not fit ends its process with `SIGKILL`, as a page that
//! does not fit does, and Linux's OOM killer.

use std::cell::Cell;
use std::sync::Arc;

use paludarium_mmu::MemoryMeter;
use paludarium_types::Errno;

/// A session's memory limit, as its sockets count against it.
pub(crate) struct SocketMemory {
    meter: Arc<MemoryMeter>,
}
impl SocketMemory {
    pub(crate) fn new(meter: Arc<MemoryMeter>) -> Self {
        Self { meter }
    }
    /// Counts `bytes` until the guard goes; `None` where they do not fit.
    pub(crate) fn hold(self: &Arc<Self>, bytes: usize) -> Option<HeldBytes> {
        self.meter.take(bytes as u64).then(|| HeldBytes {
            memory: Some(Arc::clone(self)),
            bytes,
        })
    }
}

/// What a connection's stream counts itself.
impl paludarium_host::net::Memory for SocketMemory {
    fn take(&self, bytes: usize) -> bool {
        self.meter.take(bytes as u64)
    }
    fn take_past(&self, bytes: usize) {
        self.meter.take_past(bytes as u64);
    }
    fn give(&self, bytes: usize) {
        self.meter.give(bytes as u64);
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
    /// Counts `bytes` from now on, of the more it did.
    pub(crate) fn shrink(&mut self, bytes: usize) {
        if let Some(memory) = &self.memory
            && bytes < self.bytes
        {
            memory.meter.give((self.bytes - bytes) as u64);
            self.bytes = bytes;
        }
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
            memory.meter.give(self.bytes as u64);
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
