//! One host thread that calls stops at their times on the monotonic clock
//! ([`crate::Host::arm_stop`]), as Linux's high-resolution timers interrupt
//! a running task: a run of guest code that is to end at a time, such as a
//! deadline task's as its runtime runs out, ends then, not at its next
//! system call.

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use crate::ArmedStop;

type Stop = Arc<dyn Fn() + Send + Sync>;

/// The stops still to be called, by their time and the order they were
/// armed in.
#[derive(Default)]
struct Timers {
    due: BTreeMap<(Instant, u64), Stop>,
    armed: u64,
}

struct Service {
    timers: Mutex<Timers>,
    changed: Condvar,
}

/// The service, whose thread starts with the first stop armed: `None`
/// where the host would not start it.
fn service() -> Option<&'static Service> {
    static SERVICE: OnceLock<Option<&'static Service>> = OnceLock::new();
    *SERVICE.get_or_init(|| {
        let service: &'static Service = Box::leak(Box::new(Service {
            timers: Mutex::default(),
            changed: Condvar::new(),
        }));
        std::thread::Builder::new()
            .name("paludarium-stop-timer".into())
            .spawn(move || {
                // Linux lets a thread's timed waits end up to 50 us late to
                // save wake-ups; one that did would make each stop as late.
                #[cfg(target_os = "linux")]
                let _ = rustix::thread::set_current_timer_slack(std::num::NonZeroU64::new(1));
                run(service);
            })
            .ok()
            .map(|_| service)
    })
}

fn run(service: &Service) {
    let mut timers = service
        .timers
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    loop {
        let now = Instant::now();
        match timers.due.first_key_value().map(|(&key, _)| key) {
            Some(key) if key.0 <= now => {
                let stop = timers.due.remove(&key);
                drop(timers);
                if let Some(stop) = stop {
                    stop();
                }
                timers = service
                    .timers
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
            }
            Some(key) => {
                timers = service
                    .changed
                    .wait_timeout(timers, key.0 - now)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            None => {
                timers = service
                    .changed
                    .wait(timers)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        }
    }
}

/// Calls `stop` once `after` has passed, unless what is returned goes
/// first; `None` for a time too far to keep, or with no thread to keep it.
pub(crate) fn arm(after: Duration, stop: Stop) -> Option<Box<dyn ArmedStop>> {
    let at = Instant::now().checked_add(after)?;
    let service = service()?;
    let mut timers = service
        .timers
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let key = (at, timers.armed);
    timers.armed += 1;
    let first = timers.due.first_key_value().is_none_or(|(&k, _)| key < k);
    timers.due.insert(key, stop);
    drop(timers);
    if first {
        service.changed.notify_one();
    }
    Some(Box::new(Armed(service, key)))
}

/// A stop armed and not yet called: it is taken back as this goes.
struct Armed(&'static Service, (Instant, u64));

impl ArmedStop for Armed {}

impl Drop for Armed {
    fn drop(&mut self) {
        self.0
            .timers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .due
            .remove(&self.1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn flag_stop() -> (Arc<AtomicBool>, Stop) {
        let flag = Arc::new(AtomicBool::new(false));
        let set = Arc::clone(&flag);
        (flag, Arc::new(move || set.store(true, Ordering::SeqCst)))
    }

    #[test]
    fn a_stop_is_called_once_its_time_has_passed() {
        let (flag, stop) = flag_stop();
        let start = Instant::now();
        let _armed = arm(Duration::from_millis(20), stop).unwrap();
        while !flag.load(Ordering::SeqCst) {
            assert!(start.elapsed() < Duration::from_secs(10), "never called");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(start.elapsed() >= Duration::from_millis(20));
    }

    #[test]
    fn a_stop_taken_back_is_not_called() {
        let (flag, stop) = flag_stop();
        drop(arm(Duration::from_millis(10), stop).unwrap());
        // A later one is called, so the service has passed the first's time.
        let (later, stop) = flag_stop();
        let _armed = arm(Duration::from_millis(40), stop).unwrap();
        let start = Instant::now();
        while !later.load(Ordering::SeqCst) {
            assert!(start.elapsed() < Duration::from_secs(10), "never called");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!flag.load(Ordering::SeqCst));
    }

    #[test]
    fn a_sooner_stop_armed_later_is_called_first() {
        let (far, stop) = flag_stop();
        let _far = arm(Duration::from_secs(3600), stop).unwrap();
        let (near, stop) = flag_stop();
        let _near = arm(Duration::from_millis(5), stop).unwrap();
        let start = Instant::now();
        while !near.load(Ordering::SeqCst) {
            assert!(start.elapsed() < Duration::from_secs(10), "never called");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!far.load(Ordering::SeqCst));
        assert!(arm(Duration::MAX, Arc::new(|| {})).is_none());
    }
}
