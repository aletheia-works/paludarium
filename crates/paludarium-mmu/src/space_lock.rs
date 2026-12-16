//! The lock that an address space's operations take one after another, and
//! which type of mutex it is on each host.
//!
//! On macOS and in WebAssembly it is [`turns::TurnMutex`]: there a thread
//! that slept for a plain `Mutex` waited 79 ms and 7.5 ms beside one that
//! kept calling `madvise` or `mmap`, and with turns 4 ms and 2 ms. Linux
//! keeps the plain one: its longest wait was 1 ms, and turns made four
//! threads that map and touch pages 13% slower and doubled the time of
//! calls beside such a thread (run 49763626625 of the fork
//! Marukome0743/paludarium). So does Windows, where neither was measured.
#[cfg(any(target_vendor = "apple", target_arch = "wasm32"))]
pub(crate) use turns::{TurnGuard as SpaceGuard, TurnMutex as SpaceMutex};

#[cfg(not(any(target_vendor = "apple", target_arch = "wasm32")))]
pub(crate) use plain::{PlainGuard as SpaceGuard, PlainMutex as SpaceMutex};

// Its tests run on every host.
#[cfg(any(test, target_vendor = "apple", target_arch = "wasm32"))]
mod turns;

#[cfg(not(any(target_vendor = "apple", target_arch = "wasm32")))]
mod plain {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    pub(crate) type PlainGuard<'a> = MutexGuard<'a, ()>;

    #[derive(Debug, Default)]
    pub(crate) struct PlainMutex(Mutex<()>);

    impl PlainMutex {
        /// The lock, which its holder must not ask for again.
        #[inline]
        pub(crate) fn lock(&self) -> PlainGuard<'_> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }
}
