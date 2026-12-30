//! The limits and defaults of a socket's buffers, the files of
//! `/proc/sys/net/core`. They are the machine's: all network namespaces
//! share them, and only the first one's files take a write.

use paludarium_types::Errno;
use std::sync::atomic::{AtomicI32, Ordering};

/// Linux master's `net.core.wmem_max` and `rmem_max` at first.
const MAX: i32 = 4 << 20;
/// `net.core.wmem_default` and `rmem_default` at first.
const DEFAULT: i32 = 212_992;
/// `SOCK_MIN_SNDBUF` and `SOCK_MIN_RCVBUF`.
const LEAST_SEND: i32 = 4608;
const LEAST_RECEIVE: i32 = 2304;

/// A file of `/proc/sys/net/core`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum File {
    ReceiveDefault,
    ReceiveMax,
    SendDefault,
    SendMax,
}

/// The files by name.
pub(crate) const FILES: [(&[u8], File); 4] = [
    (b"rmem_default", File::ReceiveDefault),
    (b"rmem_max", File::ReceiveMax),
    (b"wmem_default", File::SendDefault),
    (b"wmem_max", File::SendMax),
];

/// What a new socket's buffers are, but for TCP's, and what `SO_SNDBUF` and
/// `SO_RCVBUF` take, whatever the kind of socket.
pub(crate) struct BufferLimits {
    send_default: AtomicI32,
    send_max: AtomicI32,
    receive_default: AtomicI32,
    receive_max: AtomicI32,
}

impl Default for BufferLimits {
    fn default() -> Self {
        Self {
            send_default: AtomicI32::new(DEFAULT),
            send_max: AtomicI32::new(MAX),
            receive_default: AtomicI32::new(DEFAULT),
            receive_max: AtomicI32::new(MAX),
        }
    }
}

impl BufferLimits {
    /// The value `file` shows, and the least a write of it takes.
    pub(crate) fn of(&self, file: File) -> (&AtomicI32, i32) {
        match file {
            File::ReceiveDefault => (&self.receive_default, LEAST_RECEIVE),
            File::ReceiveMax => (&self.receive_max, LEAST_RECEIVE),
            File::SendDefault => (&self.send_default, LEAST_SEND),
            File::SendMax => (&self.send_max, LEAST_SEND),
        }
    }

    pub(crate) fn get(&self, file: File) -> i32 {
        self.of(file).0.load(Ordering::Relaxed)
    }

    /// The buffers to send and to receive that a new socket starts with.
    pub(crate) fn defaults(&self) -> [i32; 2] {
        [self.get(File::SendDefault), self.get(File::ReceiveDefault)]
    }

    /// The send buffer a socket keeps for `SO_SNDBUF` of `value`, or for
    /// `SO_SNDBUFFORCE` (`forced`), which no maximum holds back.
    pub(crate) fn send(&self, value: i32, forced: bool) -> i32 {
        let max = self.get(File::SendMax).cast_unsigned();
        kept(value, (!forced).then_some(max), LEAST_SEND)
    }

    /// The receive buffer a socket keeps for `SO_RCVBUF` of `value`, or for
    /// `SO_RCVBUFFORCE` (`forced`).
    pub(crate) fn receive(&self, value: i32, forced: bool) -> i32 {
        let max = self.get(File::ReceiveMax).cast_unsigned();
        kept(value, (!forced).then_some(max), LEAST_RECEIVE)
    }
}

/// Whether `credentials` may use `SO_SNDBUFFORCE` and `SO_RCVBUFFORCE`:
/// `CAP_NET_ADMIN` over the machine, not over the socket's own network
/// namespace (`EPERM`).
pub(crate) fn may_force(credentials: &crate::credentials::Credentials) -> Result<(), Errno> {
    const CAP_NET_ADMIN: u64 = 1 << 12;
    if credentials.capable(CAP_NET_ADMIN) {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}

/// `value` as a buffer size: at most `max`, which a negative one is past
/// (without a `max` it is 0), and half of `INT_MAX`, doubled for Linux's
/// bookkeeping, and at least `least`.
fn kept(value: i32, max: Option<u32>, least: i32) -> i32 {
    let value = match max {
        Some(max) => value.cast_unsigned().min(max),
        None => value.max(0).cast_unsigned(),
    };
    (value.min(i32::MAX.cast_unsigned() / 2) * 2)
        .cast_signed()
        .max(least)
}
