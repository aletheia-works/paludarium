//! What the sockets' buffers take of the session's memory limit
//! (`limits.memory`), as a cgroup counts them on Linux
//! (`GFP_KERNEL_ACCOUNT` for `AF_UNIX`): the bytes a socket holds count
//! from when they are queued until they are read or dropped, with what
//! Linux's buffers take besides. `AF_UNIX` sockets count so far.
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

/// Bytes a queue holds, which count against the limit until they go with it;
/// none without a limit.
#[derive(Default)]
pub(crate) struct HeldBytes {
    memory: Option<Arc<SocketMemory>>,
    bytes: usize,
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
}
/// The running process sent what did not fit: it ends before it runs again
/// ([`take_over`]). `ENOMEM`, for the call to give up with.
pub(crate) fn over() -> Errno {
    OVER.set(true);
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
