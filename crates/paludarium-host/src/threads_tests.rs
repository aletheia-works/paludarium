use super::*;
use std::sync::{Arc, atomic::AtomicBool};
#[test]
fn spawn_join() {
    let v = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let w = v.clone();
    NativeHost
        .spawn_thread(Box::new(move || {
            w.store(7, std::sync::atomic::Ordering::SeqCst);
        }))
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(v.load(std::sync::atomic::Ordering::SeqCst), 7);
}
#[test]
fn wake_before_wait() {
    let t = WaitToken::default();
    NativeHost.wake(&t);
    assert_eq!(
        NativeHost.wait_on(&t, 0, None, &AtomicBool::new(false)),
        Ok(WaitOutcome::Complete)
    );
}
#[test]
fn cancelled_wait() {
    assert_eq!(
        NativeHost.wait_on(&WaitToken::default(), 0, None, &AtomicBool::new(true)),
        Ok(WaitOutcome::Interrupted)
    );
}
#[test]
fn expired_wait() {
    assert_eq!(
        NativeHost.wait_on(
            &WaitToken::default(),
            0,
            Some((ClockId::Monotonic, 0)),
            &AtomicBool::new(false)
        ),
        Ok(WaitOutcome::Complete)
    );
}
#[test]
fn multiple_notifications() {
    let t = WaitToken::default();
    t.notify();
    t.notify();
    assert_eq!(t.value(), 2);
}
#[test]
fn worker_panic_is_error() {
    assert_eq!(
        NativeHost
            .spawn_thread(Box::new(|| panic!("worker test")))
            .unwrap()
            .join(),
        Err(Errno::EIO)
    );
}
#[test]
fn wake_during_wait() {
    let t = Arc::new(WaitToken::default());
    let w = t.clone();
    let h = NativeHost
        .spawn_thread(Box::new(move || w.notify()))
        .unwrap();
    assert_eq!(
        NativeHost.wait_on(&t, 0, None, &AtomicBool::new(false)),
        Ok(WaitOutcome::Complete)
    );
    h.join().unwrap();
}
/// A change beside a thread that goes to sleep wakes it or keeps it awake,
/// wherever in either of the two the other comes: a wake-up lost shows as a
/// sleep of the whole time, which a wait of the emulator would hide by looking
/// again.
#[cfg(debug_assertions)]
#[test]
fn a_change_beside_a_thread_going_to_sleep_is_not_lost() {
    use crate::testing::{between, sleep_once};
    const LONG: u64 = 20_000_000_000;
    let long_enough = || std::thread::sleep(std::time::Duration::from_millis(50));
    // All of a change in the middle of going to sleep.
    let token = Arc::new(WaitToken::default());
    let changes = Arc::clone(&token);
    between(Box::new(move || {
        std::thread::spawn(move || changes.notify()).join().unwrap();
    }));
    assert!(sleep_once(&token, 0, LONG), "in the middle of a sleep");
    // All of going to sleep in the middle of a change.
    let token = Arc::new(WaitToken::default());
    let (sleeps, watched) = (Arc::clone(&token), Arc::clone(&token));
    let (tell, told) = std::sync::mpsc::channel();
    between(Box::new(move || {
        let sleeper = std::thread::spawn(move || sleep_once(&sleeps, 0, LONG));
        while watched.sleepers() == 0 && !sleeper.is_finished() {
            std::thread::yield_now();
        }
        long_enough();
        tell.send(sleeper).unwrap();
    }));
    token.notify();
    assert!(
        told.recv().unwrap().join().unwrap(),
        "in the middle of a change"
    );
    // A change once it sleeps, and one of several that sleep.
    let token = Arc::new(WaitToken::default());
    let sleepers = [(); 3].map(|()| {
        let token = Arc::clone(&token);
        std::thread::spawn(move || sleep_once(&token, 0, LONG))
    });
    while token.sleepers() < 3 {
        std::thread::yield_now();
    }
    long_enough();
    token.notify();
    assert!(sleepers.into_iter().all(|s| s.join().unwrap()), "asleep");
    assert_eq!(token.sleepers(), 0);
}
