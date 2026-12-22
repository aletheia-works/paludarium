//! The stops armed in WebAssembly, by number ([`crate::Host::arm_stop`]):
//! the coordinator keeps the timer, which may only name a stop, never point
//! at it, and calls [`fire`] with the number when it runs out. A stop taken
//! back first is gone from the table, so a timer that runs out as it is
//! taken back calls nothing.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

type Stop = Arc<dyn Fn() + Send + Sync>;

static NEXT: AtomicU32 = AtomicU32::new(1);

fn table() -> &'static Mutex<BTreeMap<u32, Stop>> {
    static TABLE: OnceLock<Mutex<BTreeMap<u32, Stop>>> = OnceLock::new();
    TABLE.get_or_init(Mutex::default)
}

/// Keeps `stop` under a number of its own, never 0.
pub(crate) fn keep(stop: Stop) -> u32 {
    let mut id = NEXT.fetch_add(1, Ordering::Relaxed);
    if id == 0 {
        id = NEXT.fetch_add(1, Ordering::Relaxed);
    }
    table()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(id, stop);
    id
}

/// Takes stop `id` back; whether it was still kept.
pub(crate) fn take_back(id: u32) -> bool {
    table()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&id)
        .is_some()
}

/// Calls stop `id` once, if it is still kept.
pub fn fire(id: u32) {
    let stop = table()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&id);
    if let Some(stop) = stop {
        stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn counter() -> (Arc<AtomicUsize>, Stop) {
        let count = Arc::new(AtomicUsize::new(0));
        let add = Arc::clone(&count);
        (
            count,
            Arc::new(move || {
                add.fetch_add(1, Ordering::SeqCst);
            }),
        )
    }

    #[test]
    fn a_kept_stop_is_called_once() {
        let (count, stop) = counter();
        let id = keep(stop);
        assert_ne!(id, 0);
        fire(id);
        fire(id);
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert!(!take_back(id));
    }

    #[test]
    fn a_stop_taken_back_is_not_called() {
        let (count, stop) = counter();
        let id = keep(stop);
        assert!(take_back(id));
        fire(id);
        assert_eq!(count.load(Ordering::SeqCst), 0);
        // Nor is a number never given.
        fire(u32::MAX);
    }
}
