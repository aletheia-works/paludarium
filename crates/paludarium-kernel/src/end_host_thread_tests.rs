//! What [`crate::end_host_thread`] lets go of, one thread-local at a time:
//! in WebAssembly, one it forgot would stay in memory for each execution.
//! Those only their own module can look into are tested there.

use crate::{ThreadGroup, end_host_thread, fanotify, memfd, processes::Processes};
use std::sync::{Arc, atomic::AtomicU64};

#[test]
fn the_limit_of_the_process_goes() {
    let limit = Arc::new(AtomicU64::new(0));
    std::thread::scope(|scope| {
        scope.spawn(|| {
            memfd::enter(&limit);
            assert_eq!(Arc::strong_count(&limit), 2);
            end_host_thread();
            assert_eq!(Arc::strong_count(&limit), 1);
        });
    });
}

#[test]
fn the_machine_goes() {
    let machine = Arc::new(Processes::new(Arc::new(ThreadGroup::default())));
    let before = Arc::weak_count(&machine);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            fanotify::machine(&machine);
            assert_eq!(Arc::weak_count(&machine), before + 1);
            end_host_thread();
            assert_eq!(Arc::weak_count(&machine), before);
        });
    });
}
