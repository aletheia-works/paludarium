//! The limits on a socket's buffers, Linux's `net.core.wmem_max` and
//! `rmem_max`. They are the machine's: all network namespaces share them.

use std::sync::atomic::{AtomicU32, Ordering};

/// Linux master's `net.core.wmem_max` and `rmem_max` at first.
const MAX: u32 = 4 << 20;
/// `SOCK_MIN_SNDBUF` and `SOCK_MIN_RCVBUF`.
const LEAST_SEND: i32 = 4608;
const LEAST_RECEIVE: i32 = 2304;

/// What `SO_SNDBUF` and `SO_RCVBUF` take, whatever the kind of socket.
pub(crate) struct BufferLimits {
    /// `net.core.wmem_max`.
    send_max: AtomicU32,
    /// `net.core.rmem_max`.
    receive_max: AtomicU32,
}

impl Default for BufferLimits {
    fn default() -> Self {
        Self {
            send_max: AtomicU32::new(MAX),
            receive_max: AtomicU32::new(MAX),
        }
    }
}

impl BufferLimits {
    /// The send buffer a socket keeps for `SO_SNDBUF` of `value`, or for
    /// `SO_SNDBUFFORCE` (`forced`), which no maximum holds back.
    pub(crate) fn send(&self, value: i32, forced: bool) -> i32 {
        let max = self.send_max.load(Ordering::Relaxed);
        kept(value, (!forced).then_some(max), LEAST_SEND)
    }

    /// The receive buffer a socket keeps for `SO_RCVBUF` of `value`, or for
    /// `SO_RCVBUFFORCE` (`forced`).
    pub(crate) fn receive(&self, value: i32, forced: bool) -> i32 {
        let max = self.receive_max.load(Ordering::Relaxed);
        kept(value, (!forced).then_some(max), LEAST_RECEIVE)
    }
}

/// `value` as a buffer size: at most `max`, which a negative one is past,
/// doubled for Linux's bookkeeping, and at least `least`.
fn kept(value: i32, max: Option<u32>, least: i32) -> i32 {
    let value = value.cast_unsigned();
    let value = max.map_or(value, |max| value.min(max));
    i32::try_from(value.saturating_mul(2))
        .unwrap_or(i32::MAX)
        .max(least)
}
